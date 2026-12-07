mod archive;
mod client;
mod crypto;

use std::path::PathBuf;
use std::process;

use anyhow::{Context, Result, bail, ensure};
use clap::{ArgGroup, Parser, Subcommand};
use std::fs::File;

use crate::archive::{expand_paths, prepare_uploads};
use crate::client::{UploadItem, UploadOptions, WssClient};

#[derive(Debug, Parser)]
#[command(
    name = "wss",
    version,
    about = "文叔叔 文件/文件夹 上传/下载 CLI 工具",
    after_help = "示例: wss upload --sender=\"张三\" --remark=\"测试文件\" --pwd=\"123456\" --code ./test.zip"
)]
struct Cli {
    /// 忽略系统代理环境变量 (HTTP_PROXY/HTTPS_PROXY)
    #[arg(long, global = true)]
    no_proxy: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// 上传文件或文件夹到文叔叔
    #[command(visible_alias = "up")]
    Upload {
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

        /// 忽略 .gitignore 规则（上传所有文件）
        #[arg(long)]
        no_gitignore: bool,

        /// 要上传的文件或文件夹路径（可多个）
        #[arg(required = true, value_name = "PATH")]
        paths: Vec<PathBuf>,
    },
    /// 下载文叔叔分享的文件
    #[command(
        visible_alias = "dl",
        // 组名 "source"：required(true) 至少一个，multiple(false) 至多一个
        group = ArgGroup::new("source").required(true).multiple(false),
    )]
    Download {
        /// 分享链接
        #[arg(group = "source", value_name = "URL")]
        link: Option<String>,

        /// 取件码
        #[arg(long, group = "source")]
        code: Option<String>,

        /// 提取密码 (可空)
        #[arg(long, default_value = "")]
        pwd: String,

        /// 下载文件到指定文件
        #[arg(long)]
        output: Option<String>,
    },
}

struct HashedEntry {
    upload_name: String,
    upload_path: PathBuf,
    file_size: u64,
}

async fn run() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Upload {
            sender,
            remark,
            pwd,
            code,
            no_gitignore,
            paths,
        } => {
            let use_gitignore = !no_gitignore;
            let paths = expand_paths(&paths, use_gitignore)?;
            let prepared = prepare_uploads(&paths, use_gitignore)?;
            let mut hashed_entries = Vec::with_capacity(prepared.entries.len());
            let mut total_size: u64 = 0;
            for entry in &prepared.entries {
                if entry.was_compressed {
                    tracing::info!(
                        "检测到 .apk/.exe 后缀，已使用 zip 压缩: {} -> {}",
                        entry.original_path.display(),
                        entry.upload_name
                    );
                }
                let file_path = &entry.upload_path;
                let file = File::open(file_path)
                    .with_context(|| format!("打开文件失败: {}", file_path.display()))?;
                let file_size = file
                    .metadata()
                    .with_context(|| format!("读取文件信息失败: {}", file_path.display()))?
                    .len();
                total_size += file_size;
                hashed_entries.push(HashedEntry {
                    upload_name: entry.upload_name.clone(),
                    upload_path: entry.upload_path.clone(),
                    file_size,
                });
            }

            // 摘要打印：单路径保持原样，多路径给汇总
            if paths.len() == 1 && prepared.is_dir {
                tracing::info!(
                    "文件夹: {} (文件数: {}, 总大小: {} 字节)",
                    paths[0].display(),
                    hashed_entries.len(),
                    total_size
                );
            } else if paths.len() == 1 {
                if let Some(first) = hashed_entries.first() {
                    tracing::info!(
                        "文件: {} (大小: {} 字节)",
                        first.upload_name,
                        first.file_size
                    );
                }
            } else {
                tracing::info!(
                    "共 {} 个路径, {} 个文件, 总大小 {} 字节",
                    paths.len(),
                    hashed_entries.len(),
                    total_size
                );
            }

            ensure!(hashed_entries.len() <= 500, "上传文件数超过最大限制 500");

            let items: Vec<UploadItem<'_>> = hashed_entries
                .iter()
                .map(|entry| UploadItem {
                    file_path: &entry.upload_path,
                    upload_name: &entry.upload_name,
                    file_size: entry.file_size,
                })
                .collect();

            let mut client = WssClient::new(cli.no_proxy)?;
            let final_result = client
                .upload_items(
                    &items,
                    UploadOptions {
                        sender,
                        remark,
                        pwd,
                        fetch_code: code,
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
        }
        Commands::Download {
            link,
            code,
            pwd,
            output,
        } => {
            let mut client = WssClient::new(cli.no_proxy)?;
            let name = match (link, code) {
                (Some(link), None) => {
                    if let Some(id) = link.strip_prefix("https://c.wss.ink/f/") {
                        client.download(id, &pwd, output).await?
                    } else if let Some(id) = link.strip_prefix("https://www.wenshushu.cn/t/") {
                        client.download_from_social(id, &pwd, output).await?
                    } else {
                        bail!("链接非法，请重新检查链接: {link}");
                    }
                }
                (None, Some(code)) => client.download_from_code(&code, &pwd, output).await?,
                _ => bail!("必须且只能提供分享链接或取件码之一"),
            };
            println!("\n✅ 文件已下载到 {}", name);
        }
    }

    Ok(())
}

fn main() {
    // 默认输出 info 级别；运行时加环境变量 RUST_LOG=debug 就能看到所有原始响应！
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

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
            "upload",
            "--sender",
            "张三",
            "--remark=测试",
            "--pwd=123456",
            "--code",
            "--no-proxy",
            "--no-gitignore",
            "./rust",
        ])
        .unwrap();

        match cli.command {
            Commands::Upload {
                sender,
                remark,
                pwd,
                code,
                no_gitignore,
                paths,
            } => {
                assert_eq!(sender, "张三");
                assert_eq!(remark, "测试");
                assert_eq!(pwd, "123456");
                assert!(code);
                assert!(no_gitignore);
                assert!(cli.no_proxy);
                assert_eq!(paths, vec![PathBuf::from("./rust")]);
            }
            Commands::Download {
                link,
                code,
                pwd,
                output,
            } => {
                assert_eq!(link.unwrap(), "https://example");
                assert_eq!(code.unwrap(), "123456");
                assert_eq!(pwd, "123456");
                assert_eq!(output.unwrap(), "a.txt");
            }
        }
    }

    #[test]
    fn test_cli_rejects_go_single_dash_flags() {
        assert!(Cli::try_parse_from(["wss", "upload", "-sender=张三", "./app.apk"]).is_err());
    }
}
