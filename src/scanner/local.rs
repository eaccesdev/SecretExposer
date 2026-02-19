use std::path::Path;

use anyhow::Result;
use console::style;
use indicatif::{ProgressBar, ProgressStyle};
use walkdir::WalkDir;

use super::patterns;
use super::types::FoundSecret;
use crate::cli::ScanArgs;

/// Scan a local directory (and optionally git history) for secrets.
pub async fn scan_directory(path: &Path, _args: &ScanArgs) -> Result<Vec<FoundSecret>> {
    println!(
        "{}",
        style(format!("Scanning local directory: {}", path.display()))
            .cyan()
            .bold()
    );

    let mut all_secrets = Vec::new();

    // Collect files first for progress bar
    let files: Vec<_> = WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter(|e| !is_binary_extension(e.path()))
        .collect();

    let pb = ProgressBar::new(files.len() as u64);
    pb.set_style(
        ProgressStyle::with_template(
            "  {spinner:.green} [{bar:40.cyan/blue}] {pos}/{len} files ({msg})",
        )
        .unwrap()
        .progress_chars("━╸─"),
    );

    for entry in &files {
        let file_path = entry.path();
        pb.set_message(
            file_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("?")
                .to_string(),
        );

        // Skip large files (>1 MB)
        if let Ok(meta) = std::fs::metadata(file_path) {
            if meta.len() > 1_048_576 {
                pb.inc(1);
                continue;
            }
        }

        match std::fs::read_to_string(file_path) {
            Ok(content) => {
                let rel_path = file_path
                    .strip_prefix(path)
                    .unwrap_or(file_path)
                    .to_string_lossy()
                    .to_string();

                let secrets = patterns::scan_text(
                    &content,
                    None,
                    None,
                    Some(&rel_path),
                );

                if !secrets.is_empty() {
                    pb.suspend(|| {
                        for s in &secrets {
                            println!(
                                "  {} {} in {} (line {})",
                                style("FOUND").red().bold(),
                                style(s.secret_type.display_name()).yellow(),
                                style(&rel_path).cyan(),
                                s.source_line.unwrap_or(0),
                            );
                        }
                    });
                }

                all_secrets.extend(secrets);
            }
            Err(_) => {
                // Skip unreadable files (binary, encoding issues, etc.)
            }
        }

        pb.inc(1);
    }

    pb.finish_with_message("done");
    Ok(all_secrets)
}

/// Simple check for known binary file extensions.
fn is_binary_extension(path: &Path) -> bool {
    let binary_exts = [
        "png", "jpg", "jpeg", "gif", "bmp", "ico", "svg", "webp", "mp3", "mp4", "avi", "mov",
        "mkv", "flac", "wav", "ogg", "zip", "tar", "gz", "bz2", "xz", "7z", "rar", "exe",
        "dll", "so", "dylib", "o", "a", "lib", "bin", "dat", "db", "sqlite", "sqlite3", "pdf",
        "doc", "docx", "xls", "xlsx", "ppt", "pptx", "woff", "woff2", "ttf", "otf", "eot",
        "class", "jar", "pyc", "pyo", "wasm", "deb", "rpm", "iso", "img",
    ];

    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| binary_exts.contains(&e.to_lowercase().as_str()))
        .unwrap_or(false)
}
