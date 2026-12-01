mod archive;
mod client;
mod crypto;

use std::path::PathBuf;
use std::process;

use anyhow::Result;
use clap::Parser;

use crate::archive::prepare_upload;
use crate::client::{UploadItem, UploadOptions, WssClient};
use crate::crypto::{FileHashes, compute_hashes};

#[derive(Debug, Parser)]
#[command(
    name = "wss",
    about = "文叔叔文件/文件夹上传 CLI 工具",
    after_help = "示例: wss --sender=\"张三\" --remark=\"测试文件\" --pwd=\"123456\" --code ./test.zip"
)]
struct Cli {
    /// 发送者名称 (可空)
    #[arg(long, default_value = "")]
    sender: String,

    /// 备注信息 (可空)
    #[arg(long, default_value = "")]
    remark: String,

    /// 提取密码 (可空)
    #[arg(long, default_value = "")]
    pwd: String,

    /// 获取取件码
    #[arg(long)]
    code: bool,

    /// 忽略系统代理环境变量 (HTTP_PROXY/HTTPS_PROXY)
    #[arg(long)]
    no_proxy: bool,

    /// 要上传的文件或文件夹路径
    path: PathBuf,
}

struct HashedEntry {
    upload_name: String,
    upload_path: PathBuf,
    file_size: u64,
    hashes: FileHashes,
}

async fn run() -> Result<()> {
    let cli = Cli::parse();

    let prepared = prepare_upload(&cli.path)?;
    let mut hashed_entries = Vec::with_capacity(prepared.entries.len());
    let mut total_size: u64 = 0;

    for entry in &prepared.entries {
        if entry.was_compressed {
            println!(
                "检测到 .apk/.exe 后缀，已使用 zip 压缩: {} -> {}",
                entry.original_path.display(),
                entry.upload_name
            );
        }
        let (hashes, file_size) = compute_hashes(&entry.upload_path)?;
        total_size += file_size;
        hashed_entries.push(HashedEntry {
            upload_name: entry.upload_name.clone(),
            upload_path: entry.upload_path.clone(),
            file_size,
            hashes,
        });
    }

    if prepared.is_dir {
        println!(
            "文件夹: {} (文件数: {}, 总大小: {} 字节)",
            cli.path.display(),
            hashed_entries.len(),
            total_size
        );
    } else if let Some(first) = hashed_entries.first() {
        println!(
            "文件: {} (大小: {} 字节)",
            first.upload_name, first.file_size
        );
    }

    let items: Vec<UploadItem<'_>> = hashed_entries
        .iter()
        .map(|entry| UploadItem {
            file_path: &entry.upload_path,
            upload_name: &entry.upload_name,
            file_size: entry.file_size,
            hashes: &entry.hashes,
        })
        .collect();

    let mut client = WssClient::new(cli.no_proxy)?;
    let final_result = client
        .upload_items(
            &items,
            UploadOptions {
                sender: cli.sender,
                remark: cli.remark,
                pwd: cli.pwd,
                fetch_code: cli.code,
            },
        )
        .await?;

    println!("\n✅ 分发任务已就绪：");
    println!("🔗 公共链接: {}", final_result.links.public_url);
    println!("🔗 社交链接: {}", final_result.links.social_url);
    println!("🔗 管理链接: {}", final_result.links.mgr_url);
    if let Some(code) = final_result.pickup_code {
        println!("🔑 取件码: {code}");
    }

    Ok(())
}

fn main() {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("错误: 初始化 Tokio 运行时失败: {err}");
            process::exit(1);
        }
    };

    if let Err(err) = runtime.block_on(run()) {
        eprintln!("错误: {err:#}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_parses_standard_flags_and_code() {
        let cli = Cli::try_parse_from([
            "wss",
            "--sender",
            "张三",
            "--remark=测试",
            "--pwd=123456",
            "--code",
            "--no-proxy",
            "./rust",
        ])
        .unwrap();

        assert_eq!(cli.sender, "张三");
        assert_eq!(cli.remark, "测试");
        assert_eq!(cli.pwd, "123456");
        assert!(cli.code);
        assert!(cli.no_proxy);
        assert_eq!(cli.path, PathBuf::from("./rust"));
    }

    #[test]
    fn test_cli_rejects_go_single_dash_flags() {
        assert!(Cli::try_parse_from(["wss", "-sender=张三", "./app.apk"]).is_err());
    }
}
