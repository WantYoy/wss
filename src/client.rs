use core::str;
use std::io::SeekFrom;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::{BufMut, Bytes, BytesMut};
use http_body::{Body as HttpBody, Frame, SizeHint};
use indicatif::{ProgressBar, ProgressStyle};
use reqwest::header::{
    ACCEPT_LANGUAGE, CONTENT_LENGTH, CONTENT_TYPE, HeaderMap, HeaderValue, ORIGIN, REFERER,
    USER_AGENT,
};
use reqwest::{Body, Client, Method};
use serde::{Deserialize, Serialize};
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufWriter, ReadBuf};
use tokio::task::JoinSet;

use crate::crypto::{FileHashes, calc_a_code};

pub const BASE_URL: &str = "https://www.wenshushu.cn";
pub const USER_AGENT_VALUE: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36";
// pub const PROD_HEADER: &str = "com.wenshushu.web.pc";

#[derive(Deserialize)]
pub struct ApiResponse<T> {
    pub code: i32,
    pub message: String,
    #[serde(default)]
    pub data: T,
}

impl<T: Default> Default for ApiResponse<T> {
    fn default() -> Self {
        Self {
            code: -1,
            message: String::new(),
            data: T::default(),
        }
    }
}

/// Strongly ordered payload matching the captured `addsend` JSON field order for A-code signing.
#[derive(Debug, Serialize)]
pub struct TaskPayload {
    pub sender: String,
    pub remark: String,
    #[serde(rename = "isextension")]
    pub is_extension: bool,
    pub pwd: String,
    pub expire: String,
    pub recvs: Vec<String>,
    pub file_size: u64,
    pub file_count: u32,
    #[serde(rename = "notSaveTo")]
    pub not_save_to: bool,
    #[serde(rename = "trafficStatus")]
    pub traffic_status: i32,
    pub task_traffic_limit: String,
    #[serde(rename = "downPreCountLimit")]
    pub down_pre_count_limit: i32,
    #[serde(rename = "notDownload")]
    pub not_download: bool,
    #[serde(rename = "notPreview")]
    pub not_preview: bool,
    #[serde(rename = "fileDisplay")]
    pub file_display: i32,
}

#[derive(Serialize)]
struct AnonymousLoginPayload<'a> {
    dev_info: &'a str,
}

#[derive(Default, Deserialize)]
struct LoginData {
    #[serde(default)]
    token: String,
}

#[derive(Default, Deserialize)]
struct TimeData {
    #[serde(default)]
    time: String,
}

#[derive(Default, Deserialize)]
struct TaskData {
    #[serde(default)]
    tid: String,
    #[serde(default)]
    bid: String,
    #[serde(default)]
    ufileid: String,
}

#[derive(Serialize)]
struct UpidPayload<'a> {
    preid: &'a str,
    boxid: &'a str,
    linkid: &'a str,
    utype: &'a str,
    #[serde(rename = "originUpid")]
    origin_upid: &'a str,
    length: u64,
    count: u32,
}

#[derive(Default, Deserialize)]
struct UpidData {
    #[serde(rename = "upId", default)]
    up_id: String,
}

#[derive(Serialize)]
struct FastPayload<'a> {
    hash: FastHash<'a>,
    uf: FastUf<'a>,
    #[serde(rename = "upId")]
    up_id: &'a str,
}

#[derive(Serialize)]
struct FastHash<'a> {
    cm1: &'a str,
    cs1: &'a str,
    cm: &'a str,
}

#[derive(Serialize)]
struct FastUf<'a> {
    name: &'a str,
    boxid: &'a str,
    preid: &'a str,
}

#[derive(Default, Deserialize)]
struct FastData {
    #[serde(default)]
    status: i32,
}

#[derive(Serialize)]
struct PsurlPayload<'a> {
    ispart: bool,
    fname: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    partnu: Option<usize>,
    fsize: u64,
    #[serde(rename = "upId")]
    up_id: &'a str,
}

#[derive(Default, Deserialize)]
struct PsurlData {
    #[serde(default)]
    url: String,
}

#[derive(Serialize)]
struct CompletePayload<'a> {
    ispart: bool,
    fname: &'a str,
    location: CompleteLocation<'a>,
    #[serde(rename = "upId")]
    up_id: &'a str,
}

#[derive(Serialize)]
struct CompleteLocation<'a> {
    boxid: &'a str,
    preid: &'a str,
}

#[derive(Serialize)]
struct ProcessPayload<'a> {
    #[serde(rename = "processId")]
    process_id: &'a str,
}

#[derive(Default, Deserialize)]
struct ProcessData {
    #[serde(default)]
    pro: i32,
    #[serde(default)]
    rst: String,
}

#[derive(Serialize)]
struct CopySendPayload<'a> {
    tid: &'a str,
    bid: &'a str,
    ufileid: &'a str,
}

#[derive(Serialize)]
struct GetCodePayload<'a> {
    tid: &'a str,
    is_create: bool,
}

#[derive(Default, Deserialize)]
pub struct FinalData {
    #[serde(default)]
    pub public_url: String,
    #[serde(default)]
    pub social_url: String,
    #[serde(default)]
    pub mgr_url: String,
}

#[derive(Serialize)]
pub struct SocialTokenPayload<'a> {
    pub token: &'a str,
}

#[derive(Serialize)]
pub struct CodePayload<'a> {
    pub code: &'a str,
}

#[derive(Default, Deserialize)]
pub struct RealTidData {
    #[serde(default)]
    pub tid: String,
}

#[derive(Serialize)]
pub struct MgrTaskPayload<'a> {
    pub tid: &'a str,
    pub password: &'a str,
    pub ufileid: &'a str,
}

#[derive(Default, Deserialize)]
pub struct TaskDetailsData {
    #[serde(default)]
    pub ufileid: String,
    #[serde(default)]
    pub boxid: String,
    #[serde(default)]
    pub file_count: String,
    #[serde(default)]
    pub need_pwd: bool,
    // #[serde(default)]
    // pub file_size: String,
}

#[derive(Serialize)]
pub struct NListPayload<'a> {
    pub start: i32,
    pub sort: SortDetail,
    pub bid: &'a str,
    pub pid: &'a str,
    pub options: OptionsDetail,
    pub size: i32,
}

#[derive(Default, Deserialize)]
pub struct FileListData {
    #[serde(default, rename = "fileList")]
    pub file_list: Vec<FileItem>,
}

#[derive(Deserialize)]
pub struct FileItem {
    pub fid: String,
    #[serde(rename = "type")]
    pub file_type: i32, // 1 是文件, 2 是文件夹

    // pub linkid: String,
    // pub status: i32,             // 数字 0
    // pub bid: String,
    // pub pid: String,
    // pub pin: i32,                // 数字 0
    pub fname: String,
    // pub title: String,           // 空串也保留，不用 Option
    // pub photo: String,
    // pub intro: String,
    // #[serde(rename = "updatedAt")]
    // pub updated_at: String, // JSON 是字符串 "1796206600"

    // pub owner: String,
    // pub size: String, // JSON 是字符串 "2144924"
    // pub uploader: String,
    // pub icon: String,            // JSON 是字符串 "9"，不是数字
    // pub preview: String,
    // pub t: String,
    // pub filenu: i32, // 文件是 1, 文件夹是 文件夹下文件的数量
}

pub struct SortDetail;
impl serde::Serialize for SortDetail {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("SortDetail", 1)?;
        st.serialize_field("name", "asc")?;
        st.end()
    }
}

pub struct OptionsDetail;
impl serde::Serialize for OptionsDetail {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("OptionsDetail", 1)?;
        st.serialize_field("uploader", "true")?;
        st.end()
    }
}

#[derive(Serialize)]
pub struct ZipPayload<'a> {
    pub ids: [&'a str; 1], // 一般只有一个元素
    pub bid: &'a str,
    pub pid: &'a str,        // 恒为 ""
    pub name: &'a str,       // 恒为 ""
    pub task_type: &'a str,  // 恒为 "compress_download"
    pub compress_level: i32, // 恒为 -1
}

#[derive(Default, Deserialize)]
struct ZipProcessData {
    #[serde(default)]
    list: [ZipProcessDataItem; 1],
}

#[derive(Default, Deserialize)]
struct ZipProcessDataItem {
    #[serde(default)]
    pro: i32,
    #[serde(default)]
    rst: String,
    #[serde(default)]
    name: String,
}

#[derive(Default, Deserialize)]
pub struct ProcessIdData {
    #[serde(default, rename = "processId")]
    pub process_id: String,
}

#[derive(Serialize)]
pub struct ZipProcessPayload<'a> {
    uid: &'a str,
    #[serde(rename = "processIds")]
    process_ids: [&'a str; 1],
}

#[derive(Serialize)]
pub struct SignPayload<'a> {
    ufileid: &'a str,
    #[serde(rename = "type")]
    download_type: i32,
}

#[derive(Default, Deserialize)]
pub struct UrlData {
    #[serde(default)]
    url: String,
}

/// Final upload output including optional pickup code.
pub struct FinalResult {
    pub links: FinalData,
    pub pickup_code: Option<String>,
}

/// A single hashed file ready to be uploaded in a send task.
pub struct UploadItem<'a> {
    pub file_path: &'a Path,
    pub upload_name: &'a str,
    pub file_size: u64,
    pub hashes: &'a FileHashes,
}

/// Options for creating a Wenshushu send task.
pub struct UploadOptions {
    pub sender: String,
    pub remark: String,
    pub pwd: String,
    pub fetch_code: bool,
}

/// Parses the response body of `POST /ap/task/get_code`.
fn parse_get_code_response(resp: &[u8]) -> Result<String> {
    let val: serde_json::Value = serde_json::from_slice(resp).context("解析取件码响应失败")?;
    if let Some(code) = val.get("code").and_then(|v| v.as_i64())
        && code != 0
    {
        let msg = val
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("未知错误");
        bail!("获取取件码失败 ({code}): {msg}");
    }

    if let Some(data) = val.get("data") {
        if let Some(s) = data.as_str() {
            return Ok(s.to_string());
        }
        for key in ["code", "fetch_code", "get_code"] {
            if let Some(s) = data.get(key).and_then(|v| v.as_str()) {
                return Ok(s.to_string());
            }
        }
        return Ok(data.to_string());
    }

    Ok(String::from_utf8_lossy(resp).into_owned())
}

const UPLOAD_CHUNK_SIZE: usize = 256 * 1024;
const PART_SIZE: u64 = 2 * 1024 * 1024;
const MAX_CONCURRENT_PARTS: usize = 4;

fn create_progress_bar(total_bytes: u64) -> ProgressBar {
    let bar = ProgressBar::new(total_bytes);
    let style = ProgressStyle::with_template(
        "{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})",
    )
    .unwrap_or_else(|_| ProgressStyle::default_bar())
    .progress_chars("#>-");
    bar.set_style(style);
    bar.enable_steady_tick(Duration::from_millis(200));
    bar
}

/// Async streaming `http_body::Body` that tracks uploaded bytes via `indicatif::ProgressBar`.
struct ProgressFileBody<R> {
    reader: R,
    remaining: u64,
    bar: ProgressBar,
    buf: BytesMut,
}

impl<R> ProgressFileBody<R> {
    fn new(reader: R, file_size: u64, bar: ProgressBar) -> Self {
        let initial_cap = (UPLOAD_CHUNK_SIZE as u64).min(file_size) as usize;
        Self {
            reader,
            remaining: file_size,
            bar,
            buf: BytesMut::with_capacity(initial_cap),
        }
    }
}

impl<R: AsyncRead + Unpin> HttpBody for ProgressFileBody<R> {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }

        let want = (UPLOAD_CHUNK_SIZE as u64).min(this.remaining) as usize;
        if this.buf.capacity() < want {
            this.buf.reserve(want);
        }

        let spare = this.buf.spare_capacity_mut();
        let max_read = spare.len().min(want);
        let mut read_buf = ReadBuf::uninit(&mut spare[..max_read]);

        match Pin::new(&mut this.reader).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                if n == 0 {
                    this.remaining = 0;
                    Poll::Ready(None)
                } else {
                    // SAFETY: `poll_read` 已保证将前 `n` 字节初始化完毕
                    unsafe { this.buf.advance_mut(n) };
                    let data = this.buf.split().freeze();
                    let n_u64 = n as u64;
                    this.remaining = this.remaining.saturating_sub(n_u64);
                    this.bar.inc(n_u64);
                    Poll::Ready(Some(Ok(Frame::data(data))))
                }
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }
}

#[derive(Clone)]
/// HTTP client wrapper for Wenshushu API and COS upload.
pub struct WssClient {
    http: Client,
    cos_http: Client,
    token: String,
}

impl WssClient {
    pub fn new(no_proxy: bool) -> Result<Self> {
        let mut default_headers = HeaderMap::new();
        default_headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_VALUE));
        default_headers.insert(ORIGIN, HeaderValue::from_static(BASE_URL));
        default_headers.insert(
            REFERER,
            HeaderValue::from_static("https://www.wenshushu.cn/"),
        );
        default_headers.insert(ACCEPT_LANGUAGE, HeaderValue::from_static("en-US, en;q=0.9"));
        let mut http_builder = Client::builder()
            .default_headers(default_headers)
            .timeout(Duration::from_secs(30));
        let mut cos_builder = Client::builder()
            // .http1_only()
            // .http2_adaptive_window(true)
            .tcp_nodelay(true)
            .connect_timeout(Duration::from_secs(30))
            .timeout(Duration::from_secs(600));

        if no_proxy {
            http_builder = http_builder.no_proxy();
            cos_builder = cos_builder.no_proxy();
        }

        let http = http_builder.build().context("初始化 HTTP 客户端失败")?;
        let cos_http = cos_builder.build().context("初始化 COS 上传客户端失败")?;
        Ok(Self {
            http,
            cos_http,
            token: String::new(),
        })
    }

    async fn post_json<T: Serialize + ?Sized>(
        &self,
        path: &str,
        body: Option<&T>,
        custom_headers: &[(&str, &str)],
    ) -> Result<Bytes> {
        // 序列化
        let payload = match body {
            Some(b) => Some(serde_json::to_vec(b)?),
            None => None,
        };
        // println!("Payload: {}", String::from_utf8_lossy(&payload.as_ref().unwrap().clone()));
        let mut headers: Vec<(&str, &str)> = Vec::with_capacity(custom_headers.len() + 1);
        headers.extend_from_slice(custom_headers);
        headers.push((CONTENT_TYPE.as_str(), "application/json"));
        self.execute_request(Method::POST, path, payload, &headers)
            .await
    }

    async fn get(&self, path: &str, custom_headers: &[(&str, &str)]) -> Result<Bytes> {
        self.execute_request(Method::GET, path, None, custom_headers)
            .await
    }

    async fn execute_request(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        custom_headers: &[(&str, &str)],
    ) -> Result<Bytes> {
        let url = format!("{BASE_URL}{path}");
        let mut req = self.http.request(method, &url);
        // headers.insert(
        //     HeaderName::from_static("prod"),
        //     HeaderValue::from_static(PROD_HEADER),
        // );
        // headers.insert(
        //     HeaderName::from_static("sec-ch-ua"),
        //     HeaderValue::from_static(
        //         "\"Not;A=Brand\";v=\"8\", \"Chromium\";v=\"150\", \"Google Chrome\";v=\"150\"",
        //     ),
        // );
        // headers.insert(
        //     HeaderName::from_static("sec-ch-ua-mobile"),
        //     HeaderValue::from_static("?0"),
        // );
        // headers.insert(
        //     HeaderName::from_static("sec-ch-ua-platform"),
        //     HeaderValue::from_static("\"Linux\""),
        // );

        // 只按需附加动态请求头，不再手动 new HeaderMap
        if !self.token.is_empty() {
            req = req.header("X-TOKEN", &self.token);
        }

        for &(k, v) in custom_headers {
            req = req.header(k, v);
        }

        if let Some(bytes) = body {
            req = req.body(bytes);
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("请求 {path} 失败"))?;

        let status = resp.status();

        let bytes = resp
            .bytes()
            .await
            .with_context(|| format!("读取 {path} 响应体失败"))?;

        if !status.is_success() {
            bail!(
                "请求 {path} 返回错误状态 {}: {}",
                status.as_u16(),
                String::from_utf8_lossy(&bytes)
            );
        }

        Ok(bytes)
    }

    async fn anonymous_login(&self) -> Result<String> {
        let login_payload = AnonymousLoginPayload { dev_info: "{}" };
        let resp = self
            .post_json("/ap/login/anonymous", Some(&login_payload), &[])
            .await
            .context("登录失败")?;
        let login_resp: ApiResponse<LoginData> = serde_json::from_slice(&resp).unwrap_or_default();
        // println!("响应: {}", String::from_utf8_lossy(&resp));
        if login_resp.code != 0 || login_resp.data.token.is_empty() {
            bail!("登录失败，响应: {}", String::from_utf8_lossy(&resp));
        }

        Ok(login_resp.data.token)
    }

    async fn upload_part_to_cos(
        &self,
        upload_url: &str,
        file_path: &Path,
        offset: u64,
        part_size: u64,
        bar: ProgressBar,
    ) -> Result<()> {
        let mut file = File::open(file_path)
            .await
            .with_context(|| format!("打开文件失败: {}", file_path.display()))?;

        if offset > 0 {
            file.seek(SeekFrom::Start(offset))
                .await
                .with_context(|| format!("定位文件偏移失败: offset={offset}"))?;
        }

        let reader = file.take(part_size);
        let body = Body::wrap(ProgressFileBody::new(reader, part_size, bar));

        let resp = self
            .cos_http
            .put(upload_url)
            .header(CONTENT_LENGTH, part_size)
            .header(CONTENT_TYPE, "binary/octet-stream")
            .header(USER_AGENT, USER_AGENT_VALUE)
            .body(body)
            .send()
            .await
            .context("COS PUT 请求失败")?;

        let status = resp.status();
        if status.as_u16() != 200 {
            let resp_body = resp.text().await.unwrap_or_default();
            bail!("COS 上传失败，状态码 {}: {}", status.as_u16(), resp_body);
        }

        Ok(())
    }

    async fn upload_to_cos(
        &self,
        upload_url: &str,
        file_path: &Path,
        file_size: u64,
    ) -> Result<()> {
        let bar = create_progress_bar(file_size);
        if let Err(err) = self
            .upload_part_to_cos(upload_url, file_path, 0, file_size, bar.clone())
            .await
        {
            bar.abandon();
            return Err(err);
        }

        bar.finish();
        Ok(())
    }

    /// Executes the full Wenshushu upload workflow for one or more files.
    pub async fn upload_items(
        &mut self,
        items: &[UploadItem<'_>],
        opts: UploadOptions,
    ) -> Result<FinalResult> {
        if items.is_empty() {
            bail!("没有可上传的文件");
        }
        let total_size: u64 = items.iter().map(|item| item.file_size).sum();
        let file_count = u32::try_from(items.len()).context("文件数量超出范围")?;

        // 1. 匿名登录获取 Token
        println!("[步骤 1] 正在请求匿名登录...");
        let token = self.anonymous_login().await?;

        println!("会话 Token: {}", token);
        self.token = token;

        // 2. 同步服务器时间
        println!("[步骤 2] 正在同步服务器时间...");
        let resp = self.get("/ag/time", &[]).await.context("获取时间失败")?;
        let time_resp: ApiResponse<TimeData> =
            serde_json::from_slice(&resp).context("解析服务器时间失败")?;
        let req_time = time_resp.data.time;
        println!("服务器时间戳: {req_time}");

        // 3. 构建严格保序的 Payload 并执行 A-code 签名
        println!("[步骤 3] 动态计算 A-code 并提交发送任务...");
        let task_payload = TaskPayload {
            sender: opts.sender,
            remark: opts.remark,
            is_extension: false,
            pwd: opts.pwd,
            expire: "1".to_string(),
            recvs: vec!["social".to_string(), "public".to_string()],
            file_size: total_size,
            file_count,
            not_save_to: false,
            traffic_status: 0,
            task_traffic_limit: String::new(),
            down_pre_count_limit: 0,
            not_download: false,
            not_preview: false,
            file_display: 0,
        };
        let task_bytes = serde_json::to_vec(&task_payload).context("序列化 Payload 失败")?;

        let a_code = calc_a_code(&task_bytes, &self.token, &req_time, USER_AGENT_VALUE)
            .context("A-code 动态计算失败")?;
        println!("计算得出的 A-code: {a_code}");

        let task_headers = [("A-code", a_code.as_str()), ("Req-Time", req_time.as_str())];
        let resp = self
            .post_json("/ap/task/addsend", Some(&task_payload), &task_headers)
            .await
            .context("任务注册请求失败")?;

        println!("响应: {}", String::from_utf8_lossy(&resp));

        let task_resp: ApiResponse<TaskData> =
            serde_json::from_slice(&resp).context("解析任务响应失败")?;
        if task_resp.code != 0 {
            bail!("任务创建失败 ({}): {}", task_resp.code, task_resp.message);
        }
        println!(
            "任务创建成功: TID={}, BID={}",
            task_resp.data.tid, task_resp.data.bid
        );

        // 4. 获取 UpId
        println!("[步骤 4] 获取 Session upId...");
        let upid_payload = UpidPayload {
            preid: &task_resp.data.ufileid,
            boxid: &task_resp.data.bid,
            linkid: &task_resp.data.tid,
            utype: "sendcopy",
            origin_upid: "",
            length: total_size,
            count: file_count,
        };
        let resp = self
            .post_json("/ap/uploadv2/getupid", Some(&upid_payload), &[])
            .await
            .context("获取 upId 失败")?;
        let upid_resp: ApiResponse<UpidData> =
            serde_json::from_slice(&resp).context("解析 upId 响应失败")?;

        // 5. 逐文件秒传比对与物理直传
        for (idx, item) in items.iter().enumerate() {
            println!(
                "[步骤 5] ({}/{}) 校验快传(秒传): {}",
                idx + 1,
                items.len(),
                item.upload_name
            );
            let fast_payload = FastPayload {
                hash: FastHash {
                    cm1: &item.hashes.cm1,
                    cs1: &item.hashes.cs1,
                    cm: &item.hashes.cm,
                },
                uf: FastUf {
                    name: item.upload_name,
                    boxid: &task_resp.data.bid,
                    preid: &task_resp.data.ufileid,
                },
                up_id: &upid_resp.data.up_id,
            };

            let resp = self
                .post_json("/ap/uploadv2/fast", Some(&fast_payload), &[])
                .await
                .context("快传检测出错")?;
            let fast_resp: ApiResponse<FastData> =
                serde_json::from_slice(&resp).unwrap_or_default();
            println!("{}", String::from_utf8_lossy(&resp));

            if fast_resp.data.status == 1 {
                println!(">> 命中秒传，跳过实体物理传输。");
            } else {
                println!(">> 未命中秒传，开始执行物理直传...");
                let is_part = item.file_size > PART_SIZE;

                if is_part {
                    let total_parts = item.file_size.div_ceil(PART_SIZE) as usize;
                    println!(
                        ">> 文件大小超过 2MB ({} 字节)，启用分片并发上传（共 {} 片）...",
                        item.file_size, total_parts
                    );

                    let bar = create_progress_bar(item.file_size);
                    let mut join_set = JoinSet::new();

                    for idx in 0..total_parts {
                        if join_set.len() >= MAX_CONCURRENT_PARTS {
                            match join_set.join_next().await {
                                Some(Ok(Ok(()))) => {}
                                Some(Ok(Err(err))) => {
                                    bar.abandon();
                                    return Err(err);
                                }
                                Some(Err(join_err)) => {
                                    bar.abandon();
                                    return Err(join_err).context("分片上传任务异常终止");
                                }
                                None => {}
                            }
                        }

                        let part_nu = idx + 1;
                        let offset = (idx as u64) * PART_SIZE;
                        let part_size = PART_SIZE.min(item.file_size - offset);

                        let client = self.clone();
                        let file_path = item.file_path.to_path_buf();
                        let upload_name = item.upload_name.to_string();
                        let up_id = upid_resp.data.up_id.clone();
                        let part_bar = bar.clone();

                        join_set.spawn(async move {
                            let psurl_payload = PsurlPayload {
                                ispart: true,
                                fname: &upload_name,
                                partnu: Some(part_nu),
                                fsize: part_size,
                                up_id: &up_id,
                            };
                            let resp = client
                                .post_json("/ap/uploadv2/psurl", Some(&psurl_payload), &[])
                                .await
                                .with_context(|| format!("获取分片 {part_nu} 上传 URL 失败"))?;
                            let psurl_resp: ApiResponse<PsurlData> = serde_json::from_slice(&resp)
                                .with_context(|| format!("解析分片 {part_nu} 上传 URL 响应失败"))?;
                            if psurl_resp.code != 0 || psurl_resp.data.url.is_empty() {
                                bail!(
                                    "获取分片 {part_nu} 上传 URL 失败 ({}): {}",
                                    psurl_resp.code,
                                    String::from_utf8_lossy(&resp)
                                );
                            }

                            client
                                .upload_part_to_cos(
                                    &psurl_resp.data.url,
                                    &file_path,
                                    offset,
                                    part_size,
                                    part_bar,
                                )
                                .await
                                .with_context(|| format!("传输分片 {part_nu} 至 COS 失败"))?;

                            Ok::<(), anyhow::Error>(())
                        });
                    }

                    while let Some(res) = join_set.join_next().await {
                        match res {
                            Ok(Ok(())) => {}
                            Ok(Err(err)) => {
                                bar.abandon();
                                return Err(err);
                            }
                            Err(join_err) => {
                                bar.abandon();
                                return Err(join_err).context("分片上传任务异常终止");
                            }
                        }
                    }

                    bar.finish();
                } else {
                    // 申请预签名链接
                    let psurl_payload = PsurlPayload {
                        ispart: false,
                        fname: item.upload_name,
                        partnu: None,
                        fsize: item.file_size,
                        up_id: &upid_resp.data.up_id,
                    };
                    let resp = self
                        .post_json("/ap/uploadv2/psurl", Some(&psurl_payload), &[])
                        .await
                        .context("获取上传 URL 失败")?;
                    let psurl_resp: ApiResponse<PsurlData> =
                        serde_json::from_slice(&resp).context("解析上传 URL 响应失败")?;
                    if psurl_resp.code != 0 || psurl_resp.data.url.is_empty() {
                        bail!(
                            "获取上传 URL 失败 ({}): {}",
                            psurl_resp.code,
                            String::from_utf8_lossy(&resp)
                        );
                    }

                    // PUT 传输文件实体
                    self.upload_to_cos(&psurl_resp.data.url, item.file_path, item.file_size)
                        .await
                        .context("传输文件实体至 COS 失败")?;
                }

                // 完成提交
                let complete_payload = CompletePayload {
                    ispart: is_part,
                    fname: item.upload_name,
                    location: CompleteLocation {
                        boxid: &task_resp.data.bid,
                        preid: &task_resp.data.ufileid,
                    },
                    up_id: &upid_resp.data.up_id,
                };
                self.post_json("/ap/uploadv2/complete", Some(&complete_payload), &[])
                    .await
                    .context("提交完成状态失败")?;
                println!(">> 文件物理传输完成。");
            }
        }

        // 6. 状态轮询确认
        println!("[步骤 6] 查询任务同步状态...");
        let process_payload = ProcessPayload {
            process_id: &upid_resp.data.up_id,
        };
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let Ok(resp) = self
                .post_json("/ap/ufile/getprocess", Some(&process_payload), &[])
                .await
            else {
                continue;
            };
            if let Ok(proc_resp) = serde_json::from_slice::<ApiResponse<ProcessData>>(&resp)
                && (proc_resp.data.pro >= 99 || proc_resp.data.rst == "success")
            {
                break;
            }
        }

        // 7. 终结任务并获取最终链接
        println!("[步骤 7] 提取分发与管理链接...");
        let confirm_payload = CopySendPayload {
            tid: &task_resp.data.tid,
            bid: &task_resp.data.bid,
            ufileid: &task_resp.data.ufileid,
        };
        let resp = self
            .post_json("/ap/task/copysend", Some(&confirm_payload), &[])
            .await
            .context("收尾失败")?;
        let final_resp: ApiResponse<FinalData> =
            serde_json::from_slice(&resp).context("解析最终分享链接失败")?;

        // 8. 可选：获取取件码
        let pickup_code = if opts.fetch_code {
            println!("[步骤 8] 正在获取取件码...");
            let code_payload = GetCodePayload {
                tid: &task_resp.data.tid,
                is_create: true,
            };
            let resp = self
                .post_json("/ap/task/get_code", Some(&code_payload), &[])
                .await
                .context("请求取件码失败")?;
            Some(parse_get_code_response(&resp)?)
        } else {
            None
        };

        Ok(FinalResult {
            links: final_resp.data,
            pickup_code,
        })
    }

    pub async fn download_from_social(
        &mut self,
        code: &str,
        password: &str,
        output: Option<String>,
    ) -> Result<String> {
        // 1. 匿名登录获取 Token
        println!("[步骤 1] 正在请求匿名登录...");

        let token = self.anonymous_login().await?;
        println!("会话 Token: {}", token);
        self.token = token;

        // 1.5. 用取件码换 taskid
        println!("[步骤 1.5] 获取 taskid...");
        let social_token_payload = SocialTokenPayload { token: code };
        let resp = self
            .post_json("/ap/task/token", Some(&social_token_payload), &[])
            .await
            .context("取件码取件失败")?;

        let code_resp: ApiResponse<RealTidData> = serde_json::from_slice(&resp).unwrap_or_default();

        // println!("响应: {}", String::from_utf8_lossy(&resp));
        if code_resp.code != 0 || code_resp.data.tid.is_empty() {
            bail!(
                "获取真实取件地址失败，响应: {}",
                String::from_utf8_lossy(&resp)
            );
        }

        let tid = code_resp.data.tid;
        println!("找到取件码 {} 的对应taskid: {}", code, tid);

        self.download(&tid, password, output).await
    }

    pub async fn download_from_code(
        &mut self,
        code: &str,
        password: &str,
        output: Option<String>,
    ) -> Result<String> {
        // 1. 匿名登录获取 Token
        println!("[步骤 1] 正在请求匿名登录...");

        let token = self.anonymous_login().await?;
        println!("会话 Token: {}", token);
        self.token = token;

        // 1.5. 用取件码换 taskid
        println!("[步骤 1.5] 获取 taskid...");
        let code_payload = CodePayload { code };
        let resp = self
            .post_json("/ap/task/use_code", Some(&code_payload), &[])
            .await
            .context("取件码取件失败")?;

        let code_resp: ApiResponse<RealTidData> = serde_json::from_slice(&resp).unwrap_or_default();

        // println!("响应: {}", String::from_utf8_lossy(&resp));
        if code_resp.code != 0 || code_resp.data.tid.is_empty() {
            bail!(
                "获取真实取件地址失败，响应: {}",
                String::from_utf8_lossy(&resp)
            );
        }

        let tid = code_resp.data.tid;
        println!("找到取件码 {} 的对应taskid: {}", code, tid);

        self.download(&tid, password, output).await
    }

    pub async fn download(
        &mut self,
        tid: &str,
        password: &str,
        output: Option<String>,
    ) -> Result<String> {
        if self.token.is_empty() {
            // 1. 匿名登录获取 Token
            println!("[步骤 1] 正在请求匿名登录...");

            let token = self.anonymous_login().await?;
            println!("会话 Token: {}", token);
            self.token = token;
        }

        // 2. 获取 task 详细信息
        println!("[步骤 2] 正在获取 {} 具体信息...", tid);
        let mgr_task_payload = MgrTaskPayload {
            tid,
            password,
            ufileid: "",
        };
        let resp = self
            .post_json("/ap/task/mgrtask", Some(&mgr_task_payload), &[])
            .await
            .context("获取 mgr_task 信息失败")?;
        let mgr_task_resp: ApiResponse<TaskDetailsData> =
            serde_json::from_slice(&resp).unwrap_or_default();
        // println!("响应: {}", String::from_utf8_lossy(&resp));
        if mgr_task_resp.code != 0 {
            bail!(
                "获取 taskid 具体信息失败，响应: {}",
                String::from_utf8_lossy(&resp)
            );
        }
        if mgr_task_resp.data.need_pwd {
            bail!("下载文件失败, 密码错误");
        }
        let boxid = mgr_task_resp.data.boxid;
        let mut ufileid = mgr_task_resp.data.ufileid;
        println!(
            "成功获取到 taskid({}) 对应的 boxid: {}, 和 ufileid: {}",
            tid, boxid, ufileid
        );

        // 3. 列出文件列表
        println!("[步骤 3] 获取文件列表");
        let n_list_payload = NListPayload {
            start: 0,
            sort: SortDetail,
            bid: &boxid,
            pid: &ufileid,
            options: OptionsDetail,
            size: 50,
        };
        let resp = self
            .post_json("/ap/ufile/nlist", Some(&n_list_payload), &[])
            .await
            .context("获取文件列表失败")?;
        let n_list_resp: ApiResponse<FileListData> =
            serde_json::from_slice(&resp).unwrap_or_default();
        // println!("响应: {}", String::from_utf8_lossy(&resp));
        if n_list_resp.code != 0 || n_list_resp.data.file_list.is_empty() {
            bail!("获取文件列表失败，响应: {}", String::from_utf8_lossy(&resp));
        }

        let mut download_type = 1;
        let file_list = n_list_resp.data.file_list;
        let mut fname = file_list[0].fname.clone();
        if mgr_task_resp.data.file_count != "1" || file_list[0].file_type == 2 {
            // 不是单个文件, 需要先打包成压缩包
            println!("[步骤 3.3] 打包文件");
            let zip_payload = ZipPayload {
                ids: [&ufileid],
                bid: &boxid,
                pid: "",
                name: "",
                task_type: "compress_download",
                compress_level: -1,
            };
            let resp = self
                .post_json("/ap/ufile/zip", Some(&zip_payload), &[])
                .await
                .context("压缩文件失败")?;
            let zip_response: ApiResponse<ProcessIdData> =
                serde_json::from_slice(&resp).unwrap_or_default();
            // println!("响应: {}", String::from_utf8_lossy(&resp));
            if zip_response.code != 0 || zip_response.data.process_id.is_empty() {
                bail!("打包文件失败，响应: {}", String::from_utf8_lossy(&resp));
            }

            ufileid = zip_response.data.process_id;
            println!("[步骤 3.6] 轮询查询打包进度");
            let zip_process_payload = ZipProcessPayload {
                uid: &self.token[4..],
                process_ids: [&ufileid],
            };

            for _ in 0..10 {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let Ok(resp) = self
                    .post_json(
                        "/ap/ufile/get_zip_unzip_process",
                        Some(&zip_process_payload),
                        &[],
                    )
                    .await
                else {
                    continue;
                };
                if let Ok(proc_resp) = serde_json::from_slice::<ApiResponse<ZipProcessData>>(&resp)
                    && let Some(item) = proc_resp.data.list.into_iter().next()
                    && (item.pro >= 99 || item.rst == "success")
                {
                    fname = item.name; // 直接移动所有权
                    break;
                }
            }

            download_type = 2;
        } else {
            ufileid = file_list[0].fid.clone();
        }

        // 4. 获取下载链接
        println!("[步骤 4] 获取下载链接");
        let sign_payload = SignPayload {
            ufileid: &ufileid,
            download_type,
        };
        // println!("Payload: {}", String::from_utf8_lossy(&serde_json::to_vec(&sign_payload)?));
        let resp = self
            .post_json("/ap/dl/sign", Some(&sign_payload), &[])
            .await
            .context("获取下载链接失败")?;
        let sign_resp: ApiResponse<UrlData> = serde_json::from_slice(&resp).unwrap_or_default();
        // println!("响应: {}", String::from_utf8_lossy(&resp));
        if sign_resp.code != 0 || sign_resp.data.url.is_empty() {
            bail!("获取下载链接失败，响应: {}", String::from_utf8_lossy(&resp));
        }

        // 5. 下载文件
        println!("[步骤 5] 下载文件");
        let safe_name = if let Some(p) = output.as_deref() {
            p
        } else {
            Path::new(&fname)
                .file_name()
                .and_then(|s| s.to_str())
                .context("无效的下载文件名")?
        };

        self.dl(&sign_resp.data.url, safe_name).await?;

        Ok(safe_name.to_string())
    }

    pub async fn dl(&self, url: &str, path: &str) -> Result<()> {
        let mut resp = self
            .cos_http
            .get(url)
            .header(USER_AGENT, USER_AGENT_VALUE)
            .send()
            .await?
            .error_for_status()?;

        // 2. 创建文件并使用 BufWriter 减少磁盘写入系统调用
        let file = File::create(path).await?;
        let mut writer = BufWriter::with_capacity(256 * 1024, file);

        // 3. 分块读取并异步写入
        while let Some(chunk) = resp.chunk().await? {
            writer.write_all(&chunk).await?;
        }

        // 4. 刷入缓冲区确保数据全部落盘
        writer.flush().await?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_task_payload_serialization_matches_go() {
        let payload = TaskPayload {
            sender: "张三<&>".to_string(),
            remark: "测试".to_string(),
            is_extension: false,
            pwd: "123".to_string(),
            expire: "1".to_string(),
            recvs: vec!["social".to_string(), "public".to_string()],
            file_size: 1024,
            file_count: 1,
            not_save_to: false,
            traffic_status: 0,
            task_traffic_limit: String::new(),
            down_pre_count_limit: 0,
            not_download: false,
            not_preview: false,
            file_display: 0,
        };

        let json = serde_json::to_string(&payload).unwrap();
        assert_eq!(
            json,
            r#"{"sender":"张三<&>","remark":"测试","isextension":false,"pwd":"123","expire":"1","recvs":["social","public"],"file_size":1024,"file_count":1,"notSaveTo":false,"trafficStatus":0,"task_traffic_limit":"","downPreCountLimit":0,"notDownload":false,"notPreview":false,"fileDisplay":0}"#
        );
    }

    #[test]
    fn test_n_list_payload_serialization() {
        let payload = NListPayload {
            start: 0,
            sort: SortDetail,
            bid: "bid",
            pid: "pid",
            options: OptionsDetail,
            size: 50,
        };
        let json = serde_json::to_string(&payload).unwrap();
        assert_eq!(
            json,
            r#"{"start":0,"sort":{"name":"asc"},"bid":"bid","pid":"pid","options":{"uploader":"true"},"size":50}"#
        );
    }
    #[test]
    fn test_get_code_payload_and_response_parsing() {
        let payload = serde_json::to_string(&GetCodePayload {
            tid: "acmcs80ssbx",
            is_create: true,
        })
        .unwrap();
        assert_eq!(payload, r#"{"tid":"acmcs80ssbx","is_create":true}"#);

        assert_eq!(
            parse_get_code_response(br#"{"code":0,"data":{"code":"1234"}}"#).unwrap(),
            "1234"
        );
        assert_eq!(
            parse_get_code_response(br#"{"code":0,"data":"5678"}"#).unwrap(),
            "5678"
        );
        assert!(parse_get_code_response(br#"{"code":1001,"message":"failed"}"#).is_err());
    }

    #[test]
    fn test_progress_file_body_tracks_bytes_and_size_hint() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let data = b"hello progress bar async body payload";
            let bar = ProgressBar::hidden();
            bar.set_length(data.len() as u64);

            let mut body =
                ProgressFileBody::new(std::io::Cursor::new(data), data.len() as u64, bar.clone());
            assert_eq!(body.size_hint().exact(), Some(data.len() as u64));
            assert!(!body.is_end_stream());

            let mut out = Vec::new();
            while let Some(frame) =
                std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await
            {
                let frame = frame.unwrap();
                if let Some(chunk) = frame.data_ref() {
                    out.extend_from_slice(chunk);
                }
            }

            assert_eq!(out, data);
            assert_eq!(bar.position(), data.len() as u64);
            assert_eq!(body.size_hint().exact(), Some(0));
            assert!(body.is_end_stream());
        });
    }

    #[test]
    fn test_upload_to_cos_streams_6mb_with_single_content_length() {
        use std::io::Write;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let payload_len = 6 * 1024 * 1024usize;
            let payload = vec![0x5Au8; payload_len];
            let mut tmp = tempfile::NamedTempFile::new().unwrap();
            tmp.write_all(&payload).unwrap();
            tmp.flush().unwrap();

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let server_task = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let header_end = loop {
                    let n = socket.read(&mut chunk).await.unwrap();
                    assert!(n > 0, "unexpected EOF before headers");
                    req_buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };

                let headers_str = String::from_utf8_lossy(&req_buf[..header_end]).to_string();
                let cl_count = headers_str
                    .lines()
                    .filter(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                    .count();
                assert_eq!(cl_count, 1, "headers: {headers_str}");
                assert!(
                    !headers_str
                        .to_ascii_lowercase()
                        .contains("transfer-encoding:"),
                    "unexpected chunked header: {headers_str}"
                );

                let mut body_received = req_buf.len() - header_end;
                while body_received < payload_len {
                    let n = socket.read(&mut chunk).await.unwrap();
                    assert!(n > 0, "unexpected EOF in body at {body_received}");
                    body_received += n;
                }
                assert_eq!(body_received, payload_len);

                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            });

            let client = WssClient::new(true).unwrap();
            let url = format!("http://{addr}/upload");
            client
                .upload_to_cos(&url, tmp.path(), payload_len as u64)
                .await
                .unwrap();

            server_task.await.unwrap();
        });
    }

    #[test]
    fn test_psurl_payload_serialization_with_and_without_partnu() {
        let part_payload = PsurlPayload {
            ispart: true,
            fname: "folio-bilingual.zip",
            partnu: Some(1),
            fsize: 2097152,
            up_id: "lipfw0cnh2d",
        };
        assert_eq!(
            serde_json::to_string(&part_payload).unwrap(),
            r#"{"ispart":true,"fname":"folio-bilingual.zip","partnu":1,"fsize":2097152,"upId":"lipfw0cnh2d"}"#
        );

        let single_payload = PsurlPayload {
            ispart: false,
            fname: "small.bin",
            partnu: None,
            fsize: 1024,
            up_id: "lipfw0cnh2d",
        };
        assert_eq!(
            serde_json::to_string(&single_payload).unwrap(),
            r#"{"ispart":false,"fname":"small.bin","fsize":1024,"upId":"lipfw0cnh2d"}"#
        );
    }

    #[test]
    fn test_upload_part_to_cos_reads_exact_slice() {
        use std::io::Write;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let mut data = vec![0x11u8; PART_SIZE as usize];
            data.extend_from_slice(&vec![0x22u8; PART_SIZE as usize]);
            data.extend_from_slice(&vec![0x33u8; 512]);

            let mut tmp = tempfile::NamedTempFile::new().unwrap();
            tmp.write_all(&data).unwrap();
            tmp.flush().unwrap();

            let offset = PART_SIZE * 2;
            let part_size = 512u64;

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let server_task = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let header_end = loop {
                    let n = socket.read(&mut chunk).await.unwrap();
                    assert!(n > 0);
                    req_buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };

                while req_buf.len() - header_end < part_size as usize {
                    let n = socket.read(&mut chunk).await.unwrap();
                    assert!(n > 0);
                    req_buf.extend_from_slice(&chunk[..n]);
                }

                let body = &req_buf[header_end..];
                assert_eq!(body.len(), part_size as usize);
                assert!(body.iter().all(|&b| b == 0x33));

                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            });

            let client = WssClient::new(true).unwrap();
            let url = format!("http://{addr}/part3");
            client
                .upload_part_to_cos(&url, tmp.path(), offset, part_size, ProgressBar::hidden())
                .await
                .unwrap();

            server_task.await.unwrap();
        });
    }
}
