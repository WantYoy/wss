use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use globset::GlobBuilder;
use ignore::WalkBuilder;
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
pub fn prepare_uploads(input_paths: &[PathBuf], use_gitignore: bool) -> Result<PreparedUpload> {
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
            let collected = collect_dir_files(input_path, use_gitignore)?;

            if collected.is_empty() {
                bail!(
                    "文件夹为空或所有文件均被 .gitignore 忽略: {}",
                    input_path.display()
                );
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

fn has_glob_meta(s: &str) -> bool {
    s.contains(['*', '?', '[', '{'])
}

/// 构造统一的目录遍历器，按需应用 `.gitignore` 规则
fn build_walker(root: &Path, use_gitignore: bool) -> WalkBuilder {
    let mut builder = WalkBuilder::new(root);
    builder.follow_links(false);

    if use_gitignore {
        builder
            .hidden(false) // 不默认隐藏 dotfiles（如 .env/.github），交由 .gitignore 决定
            .ignore(false) // 只遵循 git 规则，不额外读取 ripgrep 的 .ignore
            .parents(true) // 向上继承父目录的 .gitignore
            .git_ignore(true)
            .git_global(true)
            .git_exclude(true)
            .require_git(false) // 即使目录没有 .git 文件夹，只要存在 .gitignore 也生效
            .filter_entry(|entry| entry.depth() == 0 || entry.file_name() != ".git");
    } else {
        builder.standard_filters(false);
    }

    builder
}

/// 将通配符路径拆分为：(起始目录, 相对 glob 模式, 非递归时的最大深度)
fn split_glob_pattern(pattern: &Path) -> Result<(PathBuf, String, Option<usize>)> {
    let mut base_dir = PathBuf::new();
    let mut rest_parts: Vec<String> = Vec::new();
    let mut in_glob = false;

    for comp in pattern.components() {
        if !in_glob {
            match comp {
                Component::Normal(seg) => {
                    let s = seg
                        .to_str()
                        .with_context(|| format!("路径包含非 UTF-8 字符: {}", pattern.display()))?;
                    if has_glob_meta(s) {
                        in_glob = true;
                        rest_parts.push(s.to_string());
                    } else {
                        base_dir.push(seg);
                    }
                }
                _ => base_dir.push(comp.as_os_str()),
            }
        } else {
            match comp {
                Component::Normal(seg) => {
                    let s = seg
                        .to_str()
                        .with_context(|| format!("路径包含非 UTF-8 字符: {}", pattern.display()))?;
                    rest_parts.push(s.to_string());
                }
                Component::CurDir => {}
                _ => bail!("通配符后不支持该路径组件: {}", pattern.display()),
            }
        }
    }

    if base_dir.as_os_str().is_empty() {
        base_dir.push(".");
    }

    let is_recursive = rest_parts.iter().any(|p| p.contains("**"));
    let max_depth = if is_recursive {
        None
    } else {
        Some(rest_parts.len())
    };
    let rest_pattern = rest_parts.join("/");

    Ok((base_dir, rest_pattern, max_depth))
}

/// 展开输入路径中的通配符，并按需应用 `.gitignore` 规则。
/// 真实存在的字面路径（含显式指定的单个文件）直接保留，不受 `.gitignore` 拦截。
pub fn expand_paths(input_paths: &[PathBuf], use_gitignore: bool) -> Result<Vec<PathBuf>> {
    let mut expanded = Vec::with_capacity(input_paths.len());

    for path in input_paths {
        if std::fs::metadata(path).is_ok() {
            expanded.push(path.clone());
            continue;
        }

        let Some(raw) = path.to_str() else {
            expanded.push(path.clone());
            continue;
        };

        if !has_glob_meta(raw) {
            expanded.push(path.clone());
            continue;
        }

        let (base_dir, rest_pattern, max_depth) = split_glob_pattern(path)?;
        if !base_dir.is_dir() {
            bail!("通配符基础目录不存在或不是文件夹: {}", base_dir.display());
        }

        let matcher = GlobBuilder::new(&rest_pattern)
            .literal_separator(true)
            .case_insensitive(cfg!(windows))
            .build()
            .with_context(|| format!("无效的通配符模式: {raw}"))?
            .compile_matcher();

        let mut builder = build_walker(&base_dir, use_gitignore);
        builder.max_depth(max_depth);

        let mut matched: Vec<(String, PathBuf)> = Vec::new();
        for entry in builder.build() {
            let entry = entry.with_context(|| format!("遍历通配符匹配项失败: {raw}"))?;
            if entry.depth() == 0 {
                continue;
            }
            let entry_path = entry.path();
            let Some(file_type) = entry.file_type() else {
                continue;
            };

            // 递归匹配（含 `**`）只收集文件，避免目录和内部文件被重复加入
            if max_depth.is_none()
                && !(file_type.is_file() || (file_type.is_symlink() && entry_path.is_file()))
            {
                continue;
            }

            let rel = entry_path
                .strip_prefix(&base_dir)
                .with_context(|| format!("计算相对路径失败: {}", entry_path.display()))?;
            let rel_slash = relative_path_slash(rel)?;

            if matcher.is_match(&rel_slash) {
                matched.push((rel_slash, entry_path.to_path_buf()));
            }
        }

        if matched.is_empty() {
            bail!("通配符未匹配到任何文件或文件夹: {raw}");
        }

        matched.sort_by(|a, b| a.0.cmp(&b.0));
        expanded.extend(matched.into_iter().map(|(_, p)| p));
    }

    Ok(expanded)
}

/// 递归收集目录下所有普通文件，返回按相对路径排序的 `(full_path, relative_slash_path)`
fn collect_dir_files(root: &Path, use_gitignore: bool) -> Result<Vec<(PathBuf, String)>> {
    let mut out = Vec::new();

    for entry in build_walker(root, use_gitignore).build() {
        let entry = entry.with_context(|| format!("遍历目录失败: {}", root.display()))?;
        if entry.depth() == 0 {
            continue;
        }
        let path = entry.path();
        let Some(file_type) = entry.file_type() else {
            continue;
        };

        if file_type.is_file() || (file_type.is_symlink() && path.is_file()) {
            let rel = path
                .strip_prefix(root)
                .with_context(|| format!("计算相对路径失败: {}", path.display()))?;
            let rel_slash = relative_path_slash(rel)?;
            out.push((path.to_path_buf(), rel_slash));
        }
    }

    out.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(out)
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
            let prepared = prepare_uploads(std::slice::from_ref(&file_path), false).unwrap();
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

        let prepared = prepare_uploads(std::slice::from_ref(&file_path), false).unwrap();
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

        let prepared = prepare_uploads(&[rust_dir], false).unwrap();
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
        assert!(prepare_uploads(&[dir.path().to_path_buf()], false).is_err());
        assert!(prepare_uploads(&[dir.path().join("missing.apk")], false).is_err());
    }

    #[test]
    fn test_expand_paths_glob_and_literal() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.js"), b"a").unwrap();
        std::fs::write(dir.path().join("b.js"), b"b").unwrap();
        std::fs::write(dir.path().join("readme.md"), b"md").unwrap();

        // 通配符展开
        let pattern = dir.path().join("*.js");
        let expanded = expand_paths(&[pattern], false).unwrap();
        assert_eq!(
            expanded,
            vec![dir.path().join("a.js"), dir.path().join("b.js")]
        );

        // 字面量文件名含 `[` 且真实存在时，不应被误当成通配符
        let bracket_file = dir.path().join("report[1].txt");
        std::fs::write(&bracket_file, b"ok").unwrap();
        let expanded_literal = expand_paths(std::slice::from_ref(&bracket_file), false).unwrap();
        assert_eq!(expanded_literal, vec![bracket_file]);

        // 通配符无匹配时给出明确报错
        let no_match = dir.path().join("*.rs");
        assert!(expand_paths(&[no_match], false).is_err());
    }

    #[test]
    fn test_gitignore_filters_dir_and_glob_but_allows_explicit_file() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join("repo");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("dist")).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();

        std::fs::write(root.join(".gitignore"), "*.log\ndist/\nignored.js\n").unwrap();
        std::fs::write(root.join(".git/HEAD"), b"ref: refs/heads/main").unwrap();
        std::fs::write(root.join("keep.js"), b"keep").unwrap();
        std::fs::write(root.join("ignored.js"), b"ignored").unwrap();
        std::fs::write(root.join("debug.log"), b"log").unwrap();
        std::fs::write(root.join("src/app.js"), b"app").unwrap();
        std::fs::write(root.join("dist/bundle.js"), b"bundle").unwrap();

        // 1. 递归通配符尊重 .gitignore（且支持 *.{js,ts} 等花括号语法）
        let glob_pat = root.join("**/*.js");
        let expanded = expand_paths(&[glob_pat], true).unwrap();
        assert_eq!(
            expanded,
            vec![root.join("keep.js"), root.join("src/app.js")]
        );

        // 2. 上传目录尊重 .gitignore，同时跳过 .git/
        let prepared = prepare_uploads(std::slice::from_ref(&root), true).unwrap();
        let names: Vec<&str> = prepared
            .entries
            .iter()
            .map(|e| e.upload_name.as_str())
            .collect();
        assert!(names.contains(&"repo/keep.js"));
        assert!(names.contains(&"repo/src/app.js"));
        assert!(!names.iter().any(|n| n.contains("ignored.js")));
        assert!(!names.iter().any(|n| n.contains("debug.log")));
        assert!(!names.iter().any(|n| n.contains("dist/")));
        assert!(!names.iter().any(|n| n.contains(".git/")));

        // 3. 显式指定的单文件即使命中 .gitignore 也允许上传
        let explicit = root.join("ignored.js");
        let expanded_explicit = expand_paths(std::slice::from_ref(&explicit), true).unwrap();
        assert_eq!(expanded_explicit, vec![explicit]);
    }
}
