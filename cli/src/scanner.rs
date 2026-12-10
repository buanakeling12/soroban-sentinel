use crate::rules::FnInfo;
use std::path::Path;
use walkdir::WalkDir;

pub struct ScannedFile {
    /// Path relative to the scanned dir, e.g. "src/lib.rs"
    pub path: String,
    pub source: String,
    pub ast: syn::File,
    pub fns: Vec<FnInfo>,
}

pub fn scan_dir(dir: &Path) -> (Vec<ScannedFile>, Option<String>) {
    let mut files = Vec::new();
    let mut cargo_toml: Option<String> = None;
    for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
        let p = entry.path();
        if !entry.file_type().is_file() {
            continue;
        }
        // Skip build artefacts and VCS metadata.
        if p.components()
            .any(|c| c.as_os_str() == "target" || c.as_os_str() == ".git" || c.as_os_str() == "node_modules")
        {
            continue;
        }
        if p.file_name().map(|n| n == "Cargo.toml").unwrap_or(false) && p.parent() == Some(dir) {
            cargo_toml = std::fs::read_to_string(p).ok();
            continue;
        }
        if p.extension().map(|e| e == "rs").unwrap_or(false) {
            if let Ok(source) = std::fs::read_to_string(p) {
                if let Ok(ast) = syn::parse_file(&source) {
                    let fns = crate::rules::collect_fns(&ast, &source);
                    let rel = p
                        .strip_prefix(dir)
                        .unwrap_or(p)
                        .to_string_lossy()
                        .to_string();
                    files.push(ScannedFile {
                        path: rel,
                        source,
                        ast,
                        fns,
                    });
                }
            }
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    (files, cargo_toml)
}

/// Return the source text of a 1-based line number (empty string if out of range).
pub fn line_text(source: &str, line: usize) -> String {
    source
        .lines()
        .nth(line.saturating_sub(1))
        .unwrap_or("")
        .trim()
        .to_string()
}
