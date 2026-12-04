use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use tempfile::TempDir;
use zip::CompressionMethod;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

/// Single prepared file entry ready for hashing and uploading.
pub struct PreparedEntry {
    pub upload_path: PathBuf,
    pub upload_name: String,
    pub original_path: PathBuf,
    pub was_compressed: bool,
}

/// Prepared upload batch, keeping any temporary zip directory alive until dropped.
pub struct PreparedUpload {
    pub entries: Vec<PreparedEntry>,
    pub is_dir: bool,
    _temp_dir: Option<TempDir>,
}

/// Returns true when `path` has a `.apk` or `.exe` extension (case-insensitive).
pub fn is_apk_or_exe(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| matches!(ext.to_ascii_lowercase().as_str(), "apk" | "exe"))
}

/// Resolves the root folder name, falling back to canonical path when given `.` or `..`.
fn resolve_dir_name(dir_path: &Path) -> Result<String> {
    if let Some(name) = dir_path.file_name().and_then(|n| n.to_str()) {
        return Ok(name.to_string());
    }
    let canonical = std::fs::canonicalize(dir_path)
        .with_context(|| format!("无法解析文件夹路径: {}", dir_path.display()))?;
    let name = canonical
        .file_name()
        .and_then(|n| n.to_str())
        .with_context(|| format!("无效的文件夹名称: {}", dir_path.display()))?;
    Ok(name.to_string())
}

/// Formats a relative path with `/` separators regardless of host OS.
fn relative_path_slash(rel_path: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .with_context(|| format!("路径包含非 UTF-8 字符: {}", rel_path.display()))?;
                parts.push(s);
            }
            _ => bail!("不支持的相对路径组件: {}", rel_path.display()),
        }
    }
    Ok(parts.join("/"))
}

/// Recursively collects regular files under `dir_path`, returning `(full_path, relative_slash_path)` sorted deterministically.
fn collect_dir_files(root: &Path, current: &Path, out: &mut Vec<(PathBuf, String)>) -> Result<()> {
    let entries = std::fs::read_dir(current)
        .with_context(|| format!("读取目录失败: {}", current.display()))?;

    for entry in entries {
        let entry = entry.with_context(|| format!("读取目录项失败: {}", current.display()))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .with_context(|| format!("获取文件类型失败: {}", path.display()))?;

        if file_type.is_dir() {
            collect_dir_files(root, &path, out)?;
        } else if file_type.is_file() || (file_type.is_symlink() && path.is_file()) {
            let rel = path
                .strip_prefix(root)
                .with_context(|| format!("计算相对路径失败: {}", path.display()))?;
            let rel_slash = relative_path_slash(rel)?;
            out.push((path, rel_slash));
        }
    }

    Ok(())
}

fn prepare_single_entry(
    input_path: &Path,
    upload_name: String,
    index: usize,
    temp_dir: &mut Option<TempDir>,
) -> Result<PreparedEntry> {
    if !is_apk_or_exe(input_path) {
        // 不是apk/exe, 直接返回上传信息
        return Ok(PreparedEntry {
            upload_path: input_path.to_path_buf(),
            upload_name,
            original_path: input_path.to_path_buf(),
            was_compressed: false,
        });
    }

    let metadata = std::fs::metadata(input_path)
        .with_context(|| format!("读取文件信息失败: {}", input_path.display()))?;
    let orig_name = input_path
        .file_name()
        .and_then(|n| n.to_str())
        .with_context(|| format!("无效的文件名: {}", input_path.display()))?;

    let dir = match temp_dir {
        Some(d) => d,
        None => {
            *temp_dir = Some(TempDir::new().context("创建临时目录失败")?);
            temp_dir.as_ref().expect("just initialized")
        }
    };

    let zip_path = dir.path().join(format!("{index}_{orig_name}.zip"));
    let src_file = File::open(input_path)
        .with_context(|| format!("打开待压缩文件失败: {}", input_path.display()))?;
    let mut reader = BufReader::new(src_file);

    let dst_file = File::create(&zip_path)
        .with_context(|| format!("创建压缩文件失败: {}", zip_path.display()))?;
    let writer = BufWriter::new(dst_file);

    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .large_file(metadata.len() >= u32::MAX as u64);

    let mut zip = ZipWriter::new(writer);
    zip.start_file(orig_name, options)
        .context("写入 zip 条目头失败")?;
    std::io::copy(&mut reader, &mut zip).context("压缩文件内容失败")?;
    let mut finished_writer = zip.finish().context("完成 zip 归档失败")?;
    finished_writer.flush().context("刷新 zip 输出失败")?;

    Ok(PreparedEntry {
        upload_path: zip_path,
        upload_name: format!("{upload_name}.zip"),
        original_path: input_path.to_path_buf(),
        was_compressed: true,
    })
}

/// 准备多个路径的上传批次（文件和文件夹可混合）
pub fn prepare_uploads(input_paths: &[PathBuf]) -> Result<PreparedUpload> {
    if input_paths.is_empty() {
        bail!("没有指定任何上传路径");
    }

    // 所有路径共用一个临时目录，避免多个 TempDir 生命周期混乱
    let mut temp_dir: Option<TempDir> = None;
    let mut all_entries: Vec<PreparedEntry> = Vec::new();
    let mut dir_count = 0usize;

    for input_path in input_paths {
        let metadata = std::fs::metadata(input_path)
            .with_context(|| format!("路径不存在或无法访问: {}", input_path.display()))?;

        if metadata.is_file() {
            let orig_name = input_path
                .file_name()
                .and_then(|n| n.to_str())
                .with_context(|| format!("无效的文件名: {}", input_path.display()))?
                .to_string();
            let idx = all_entries.len();
            all_entries.push(prepare_single_entry(
                input_path,
                orig_name,
                idx,
                &mut temp_dir,
            )?);
        } else if metadata.is_dir() {
            dir_count += 1;
            let root_name = resolve_dir_name(input_path)?;
            let mut collected = Vec::new();
            collect_dir_files(input_path, input_path, &mut collected)?;
            collected.sort_by(|a, b| a.1.cmp(&b.1));

            if collected.is_empty() {
                bail!("文件夹为空，不包含任何文件: {}", input_path.display());
            }

            for (file_path, rel_slash) in collected {
                let upload_name = format!("{root_name}/{rel_slash}");
                let idx = all_entries.len();
                all_entries.push(prepare_single_entry(
                    &file_path,
                    upload_name,
                    idx,
                    &mut temp_dir,
                )?);
            }
        } else {
            bail!("路径既不是普通文件也不是文件夹: {}", input_path.display());
        }
    }

    Ok(PreparedUpload {
        entries: all_entries,
        is_dir: dir_count > 0,
        _temp_dir: temp_dir,
    })
}

/// 单路径兼容入口（保留给旧测试/调用方）
pub fn prepare_upload(input_path: &Path) -> Result<PreparedUpload> {
    prepare_uploads(std::slice::from_ref(&input_path.to_path_buf()))
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use zip::ZipArchive;

    #[test]
    fn test_is_apk_or_exe() {
        assert!(is_apk_or_exe(Path::new("app.apk")));
        assert!(is_apk_or_exe(Path::new("/tmp/APP.APK")));
        assert!(is_apk_or_exe(Path::new("setup.exe")));
        assert!(is_apk_or_exe(Path::new("/opt/bin/TOOL.Exe")));
        assert!(!is_apk_or_exe(Path::new("archive.zip")));
        assert!(!is_apk_or_exe(Path::new("apk")));
        assert!(!is_apk_or_exe(Path::new(".apk")));
        assert!(!is_apk_or_exe(Path::new("readme.txt")));
    }

    #[test]
    fn test_prepare_upload_zips_apk_and_exe() {
        let dir = TempDir::new().unwrap();
        for (name, content) in [
            ("sample.apk", b"fake-apk-binary-content".as_slice()),
            ("Installer.EXE", b"fake-exe-binary-content".as_slice()),
        ] {
            let file_path = dir.path().join(name);
            std::fs::write(&file_path, content).unwrap();

            let prepared = prepare_upload(&file_path).unwrap();
            assert!(!prepared.is_dir);
            assert_eq!(prepared.entries.len(), 1);
            let entry = &prepared.entries[0];
            assert!(entry.was_compressed);
            assert_eq!(entry.upload_name, format!("{name}.zip"));
            assert_ne!(entry.upload_path, file_path);

            let zip_file = File::open(&entry.upload_path).unwrap();
            let mut archive = ZipArchive::new(zip_file).unwrap();
            assert_eq!(archive.len(), 1);
            let mut zip_entry = archive.by_index(0).unwrap();
            assert_eq!(zip_entry.name(), name);
            let mut extracted = Vec::new();
            zip_entry.read_to_end(&mut extracted).unwrap();
            assert_eq!(extracted, content);
        }
    }

    #[test]
    fn test_prepare_upload_keeps_other_extensions_uncompressed() {
        let dir = TempDir::new().unwrap();
        let file_path = dir.path().join("notes.txt");
        std::fs::write(&file_path, b"plain text").unwrap();

        let prepared = prepare_upload(&file_path).unwrap();
        assert!(!prepared.is_dir);
        assert_eq!(prepared.entries.len(), 1);
        assert!(!prepared.entries[0].was_compressed);
        assert_eq!(prepared.entries[0].upload_name, "notes.txt");
        assert_eq!(prepared.entries[0].upload_path, file_path);
    }

    #[test]
    fn test_prepare_upload_folder_recursively_excludes_dirs_and_formats_names() {
        let parent = TempDir::new().unwrap();
        let rust_dir = parent.path().join("rust");
        let pycache_dir = rust_dir.join("__pycache__");
        let empty_subdir = rust_dir.join("empty_sub");
        std::fs::create_dir_all(&pycache_dir).unwrap();
        std::fs::create_dir_all(&empty_subdir).unwrap();

        let files = [
            ("app.js", 10usize),
            ("cheatsheet.js", 20),
            ("index.html", 30),
            ("lessons_advanced.js", 40),
            ("lessons.js", 50),
            ("__pycache__/serve.cpython-312.pyc", 60),
            ("sandbox.js", 70),
            ("serve.py", 80),
            ("styles.css", 90),
        ];
        for (rel, len) in files {
            std::fs::write(rust_dir.join(rel), vec![b'x'; len]).unwrap();
        }

        let prepared = prepare_upload(&rust_dir).unwrap();
        assert!(prepared.is_dir);
        assert_eq!(prepared.entries.len(), 9);

        let names: Vec<&str> = prepared
            .entries
            .iter()
            .map(|e| e.upload_name.as_str())
            .collect();
        assert!(names.contains(&"rust/lessons_advanced.js"));
        assert!(names.contains(&"rust/__pycache__/serve.cpython-312.pyc"));

        let total_size: u64 = prepared
            .entries
            .iter()
            .map(|e| std::fs::metadata(&e.upload_path).unwrap().len())
            .sum();
        assert_eq!(total_size, 450);
    }

    #[test]
    fn test_prepare_upload_rejects_missing_or_empty_dir() {
        let dir = TempDir::new().unwrap();
        assert!(prepare_upload(dir.path()).is_err());
        assert!(prepare_upload(&dir.path().join("missing.apk")).is_err());
    }
}
