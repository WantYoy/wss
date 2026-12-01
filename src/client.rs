use std::path::Path;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http_body::{Body as HttpBody, Frame, SizeHint};
use indicatif::{ProgressBar, ProgressStyle};
use reqwest::header::{
    ACCEPT, ACCEPT_LANGUAGE, CONTENT_LENGTH, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue,
    ORIGIN, REFERER, USER_AGENT,
};
use reqwest::{Body, Client, Method};
use serde::{Deserialize, Serialize};
use tokio::fs::File;
use tokio::io::{AsyncRead, ReadBuf};

use crate::crypto::{FileHashes, calc_a_code};

pub const BASE_URL: &str = "https://www.wenshushu.cn";
pub const USER_AGENT_VALUE: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36";
pub const PROD_HEADER: &str = "com.wenshushu.web.pc";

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

#[derive(Deserialize)]
struct LoginResp {
    #[serde(default)]
    code: i32,
    #[serde(default)]
    data: LoginData,
}

#[derive(Default, Deserialize)]
struct LoginData {
    #[serde(default)]
    token: String,
}

#[derive(Deserialize)]
struct TimeResp {
    #[serde(default)]
    data: TimeData,
}

#[derive(Default, Deserialize)]
struct TimeData {
    #[serde(default)]
    time: String,
}

#[derive(Deserialize)]
struct TaskResp {
    #[serde(default)]
    code: i32,
    #[serde(default)]
    message: String,
    #[serde(default)]
    data: TaskData,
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

#[derive(Deserialize)]
struct UpidResp {
    #[serde(default)]
    data: UpidData,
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

#[derive(Deserialize)]
struct FastResp {
    #[serde(default)]
    data: FastData,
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
    fsize: u64,
    #[serde(rename = "upId")]
    up_id: &'a str,
}

#[derive(Deserialize)]
struct PsurlResp {
    #[serde(default)]
    data: PsurlData,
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

#[derive(Deserialize)]
struct ProcessResp {
    #[serde(default)]
    data: ProcessData,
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

#[derive(Deserialize)]
struct FinalResp {
    #[serde(default)]
    data: FinalData,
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

const UPLOAD_CHUNK_SIZE: usize = 32 * 1024;

/// Async streaming `http_body::Body` that tracks uploaded bytes via `indicatif::ProgressBar`.
struct ProgressFileBody<R> {
    reader: R,
    remaining: u64,
    bar: ProgressBar,
    buf: Vec<u8>,
}

impl<R> ProgressFileBody<R> {
    fn new(reader: R, file_size: u64, bar: ProgressBar) -> Self {
        Self {
            reader,
            remaining: file_size,
            bar,
            buf: vec![0u8; UPLOAD_CHUNK_SIZE],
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

        let max_read = std::cmp::min(this.buf.len() as u64, this.remaining) as usize;
        let mut read_buf = ReadBuf::new(&mut this.buf[..max_read]);

        match Pin::new(&mut this.reader).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled();
                if filled.is_empty() {
                    this.remaining = 0;
                    Poll::Ready(None)
                } else {
                    let n = filled.len() as u64;
                    this.remaining = this.remaining.saturating_sub(n);
                    this.bar.inc(n);
                    Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(filled)))))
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

/// HTTP client wrapper for Wenshushu API and COS upload.
pub struct WssClient {
    http: Client,
    cos_http: Client,
    token: String,
}

impl WssClient {
    pub fn new(no_proxy: bool) -> Result<Self> {
        let mut http_builder = Client::builder().timeout(Duration::from_secs(30));
        let mut cos_builder = Client::builder()
            .http1_only()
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

    async fn execute_request(
        &self,
        method: Method,
        path: &str,
        body: Option<&[u8]>,
        custom_headers: &[(&str, &str)],
    ) -> Result<Vec<u8>> {
        let url = format!("{BASE_URL}{path}");
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json;charset=UTF-8"),
        );
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/plain, */*"),
        );
        headers.insert(
            HeaderName::from_static("prod"),
            HeaderValue::from_static(PROD_HEADER),
        );
        headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_VALUE));
        headers.insert(ORIGIN, HeaderValue::from_static(BASE_URL));
        headers.insert(
            REFERER,
            HeaderValue::from_static("https://www.wenshushu.cn/"),
        );
        headers.insert(ACCEPT_LANGUAGE, HeaderValue::from_static("en-US, en;q=0.9"));
        headers.insert(
            HeaderName::from_static("sec-ch-ua"),
            HeaderValue::from_static(
                "\"Not;A=Brand\";v=\"8\", \"Chromium\";v=\"150\", \"Google Chrome\";v=\"150\"",
            ),
        );
        headers.insert(
            HeaderName::from_static("sec-ch-ua-mobile"),
            HeaderValue::from_static("?0"),
        );
        headers.insert(
            HeaderName::from_static("sec-ch-ua-platform"),
            HeaderValue::from_static("\"Linux\""),
        );

        if !self.token.is_empty() {
            let token_val = HeaderValue::from_str(&self.token).context("无效的 X-TOKEN 头部值")?;
            headers.insert(HeaderName::from_static("x-token"), token_val);
        }

        for &(k, v) in custom_headers {
            let name = HeaderName::from_bytes(k.as_bytes())
                .with_context(|| format!("无效的请求头名称: {k}"))?;
            let val = HeaderValue::from_str(v).with_context(|| format!("无效的请求头值: {k}"))?;
            headers.insert(name, val);
        }

        let mut req = self.http.request(method, &url).headers(headers);
        if let Some(bytes) = body {
            req = req.body(bytes.to_vec());
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("请求 {path} 失败"))?;
        let bytes = resp.bytes().await.context("读取响应体失败")?;
        Ok(bytes.to_vec())
    }

    async fn upload_to_cos(
        &self,
        upload_url: &str,
        file_path: &Path,
        file_size: u64,
    ) -> Result<()> {
        let file = File::open(file_path)
            .await
            .with_context(|| format!("打开文件失败: {}", file_path.display()))?;

        let bar = ProgressBar::new(file_size);
        let style = ProgressStyle::with_template(
            "{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})",
        )
        .unwrap_or_else(|_| ProgressStyle::default_bar())
        .progress_chars("#>-");
        bar.set_style(style);
        bar.enable_steady_tick(Duration::from_millis(200));

        let body = Body::wrap(ProgressFileBody::new(file, file_size, bar.clone()));

        let resp = match self
            .cos_http
            .put(upload_url)
            .header(CONTENT_LENGTH, file_size)
            .header(CONTENT_TYPE, "binary/octet-stream")
            .header(USER_AGENT, USER_AGENT_VALUE)
            .body(body)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                bar.abandon();
                return Err(err).context("COS PUT 请求失败");
            }
        };

        let status = resp.status();
        if status.as_u16() != 200 {
            bar.abandon();
            let resp_body = resp.text().await.unwrap_or_default();
            bail!("COS 上传失败，状态码 {}: {}", status.as_u16(), resp_body);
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
        let login_payload = serde_json::to_vec(&AnonymousLoginPayload { dev_info: "{}" })?;
        let resp = self
            .execute_request(
                Method::POST,
                "/ap/login/anonymous",
                Some(&login_payload),
                &[],
            )
            .await
            .context("登录失败")?;
        let login_resp: LoginResp = serde_json::from_slice(&resp).unwrap_or(LoginResp {
            code: -1,
            data: LoginData::default(),
        });
        if login_resp.code != 0 || login_resp.data.token.is_empty() {
            bail!("登录失败，响应: {}", String::from_utf8_lossy(&resp));
        }
        self.token = login_resp.data.token;
        println!("会话 Token: {}", self.token);

        // 2. 同步服务器时间
        println!("[步骤 2] 正在同步服务器时间...");
        let resp = self
            .execute_request(Method::GET, "/ag/time", None, &[])
            .await
            .context("获取时间失败")?;
        let time_resp: TimeResp = serde_json::from_slice(&resp).context("解析服务器时间失败")?;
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
            .execute_request(
                Method::POST,
                "/ap/task/addsend",
                Some(&task_bytes),
                &task_headers,
            )
            .await
            .context("任务注册请求失败")?;

        let task_resp: TaskResp = serde_json::from_slice(&resp).context("解析任务响应失败")?;
        if task_resp.code != 0 {
            bail!("任务创建失败 ({}): {}", task_resp.code, task_resp.message);
        }
        println!(
            "任务创建成功: TID={}, BID={}",
            task_resp.data.tid, task_resp.data.bid
        );

        // 4. 获取 UpId
        println!("[步骤 4] 获取 Session upId...");
        let upid_bytes = serde_json::to_vec(&UpidPayload {
            preid: &task_resp.data.ufileid,
            boxid: &task_resp.data.bid,
            linkid: &task_resp.data.tid,
            utype: "sendcopy",
            origin_upid: "",
            length: total_size,
            count: file_count,
        })?;
        let resp = self
            .execute_request(Method::POST, "/ap/uploadv2/getupid", Some(&upid_bytes), &[])
            .await
            .context("获取 upId 失败")?;
        let upid_resp: UpidResp = serde_json::from_slice(&resp).context("解析 upId 响应失败")?;

        // 5. 逐文件秒传比对与物理直传
        for (idx, item) in items.iter().enumerate() {
            println!(
                "[步骤 5] ({}/{}) 校验快传(秒传): {}",
                idx + 1,
                items.len(),
                item.upload_name
            );
            let fast_bytes = serde_json::to_vec(&FastPayload {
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
            })?;
            println!("{}", String::from_utf8_lossy(&fast_bytes));

            let resp = self
                .execute_request(Method::POST, "/ap/uploadv2/fast", Some(&fast_bytes), &[])
                .await
                .context("快传检测出错")?;
            let fast_resp: FastResp = serde_json::from_slice(&resp).unwrap_or(FastResp {
                data: FastData::default(),
            });
            println!("{}", String::from_utf8_lossy(&resp));

            if fast_resp.data.status == 1 {
                println!(">> 命中秒传，跳过实体物理传输。");
            } else {
                println!(">> 未命中秒传，开始执行物理直传...");

                // 申请预签名链接
                let psurl_bytes = serde_json::to_vec(&PsurlPayload {
                    ispart: false,
                    fname: item.upload_name,
                    fsize: item.file_size,
                    up_id: &upid_resp.data.up_id,
                })?;
                let resp = self
                    .execute_request(Method::POST, "/ap/uploadv2/psurl", Some(&psurl_bytes), &[])
                    .await
                    .context("获取上传 URL 失败")?;
                let psurl_resp: PsurlResp =
                    serde_json::from_slice(&resp).context("解析上传 URL 响应失败")?;

                // PUT 传输文件实体
                self.upload_to_cos(&psurl_resp.data.url, item.file_path, item.file_size)
                    .await
                    .context("传输文件实体至 COS 失败")?;

                // 完成提交
                let complete_bytes = serde_json::to_vec(&CompletePayload {
                    ispart: false,
                    fname: item.upload_name,
                    location: CompleteLocation {
                        boxid: &task_resp.data.bid,
                        preid: &task_resp.data.ufileid,
                    },
                    up_id: &upid_resp.data.up_id,
                })?;
                self.execute_request(
                    Method::POST,
                    "/ap/uploadv2/complete",
                    Some(&complete_bytes),
                    &[],
                )
                .await
                .context("提交完成状态失败")?;
                println!(">> 文件物理传输完成。");
            }
        }

        // 6. 状态轮询确认
        println!("[步骤 6] 查询任务同步状态...");
        let process_bytes = serde_json::to_vec(&ProcessPayload {
            process_id: &upid_resp.data.up_id,
        })?;
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let Ok(resp) = self
                .execute_request(
                    Method::POST,
                    "/ap/ufile/getprocess",
                    Some(&process_bytes),
                    &[],
                )
                .await
            else {
                continue;
            };
            if let Ok(proc_resp) = serde_json::from_slice::<ProcessResp>(&resp)
                && (proc_resp.data.pro >= 99 || proc_resp.data.rst == "success")
            {
                break;
            }
        }

        // 7. 终结任务并获取最终链接
        println!("[步骤 7] 提取分发与管理链接...");
        let confirm_bytes = serde_json::to_vec(&CopySendPayload {
            tid: &task_resp.data.tid,
            bid: &task_resp.data.bid,
            ufileid: &task_resp.data.ufileid,
        })?;
        let resp = self
            .execute_request(Method::POST, "/ap/task/copysend", Some(&confirm_bytes), &[])
            .await
            .context("收尾失败")?;
        let final_resp: FinalResp =
            serde_json::from_slice(&resp).context("解析最终分享链接失败")?;

        // 8. 可选：获取取件码
        let pickup_code = if opts.fetch_code {
            println!("[步骤 8] 正在获取取件码...");
            let code_bytes = serde_json::to_vec(&GetCodePayload {
                tid: &task_resp.data.tid,
                is_create: true,
            })?;
            let resp = self
                .execute_request(Method::POST, "/ap/task/get_code", Some(&code_bytes), &[])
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
        let rt = tokio::runtime::Builder::new_current_thread()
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

        let rt = tokio::runtime::Builder::new_multi_thread()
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
}
