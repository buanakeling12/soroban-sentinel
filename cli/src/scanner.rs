use crate::rules::FnInfo;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct ScannedFile {
    /// Path relative to the scanned dir, e.g. "src/lib.rs"
    pub path: String,
    pub source: String,
    pub fns: Vec<FnInfo>,
    /// The Cargo manifest that owns this file (nearest ancestor Cargo.toml),
    /// together with the effective release profile under cargo semantics.
    pub manifest: Option<Manifest>,
}

/// A Cargo manifest, plus the profile that actually applies to it.
#[derive(Clone)]
pub struct Manifest {
    /// Effective value of `[profile.release].overflow-checks`.
    pub overflow_checks: Option<bool>,
    /// Manifest a release-profile fix must be written to (workspace root when
    /// this package is a workspace member, otherwise this manifest).
    pub profile_target_path: String,
    /// Text of the manifest a release-profile fix must be written to.
    pub profile_target_text: String,
}

impl Manifest {
    /// True when the effective release profile enables overflow checks.
    pub fn overflow_checks_enabled(&self) -> Option<bool> {
        self.overflow_checks
    }
}

/// True when `dir` is a member of the workspace declared in `workspace_text`.
fn is_member(workspace_text: &str, workspace_dir: &Path, dir: &Path) -> bool {
    let members = workspace_members(workspace_text);
    let Ok(rel) = dir.strip_prefix(workspace_dir) else {
        return false;
    };
    let rel = rel.to_string_lossy().replace('\\', "/");
    members.iter().any(|m| {
        let m = m.trim_end_matches('/');
        if m.is_empty() {
            return false;
        }
        if m.contains('*') {
            let prefix = m.split('*').next().unwrap_or("").trim_end_matches('/');
            rel == prefix || rel.starts_with(&format!("{}/", prefix))
        } else {
            rel == m
        }
    })
}

/// True when `dir` is listed in the workspace's `exclude` list.
fn is_excluded(workspace_text: &str, workspace_dir: &Path, dir: &Path) -> bool {
    let v: toml::Value = match toml::from_str(workspace_text) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let excludes: Vec<String> = v
        .get("workspace")
        .and_then(|w| w.get("exclude"))
        .and_then(|e| e.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if excludes.is_empty() {
        return false;
    }
    let Ok(rel) = dir.strip_prefix(workspace_dir) else {
        return false;
    };
    let rel = rel.to_string_lossy().replace('\\', "/");
    excludes.iter().any(|e| {
        let e = e.trim_end_matches('/');
        if e.is_empty() {
            return false;
        }
        if e.contains('*') {
            let prefix = e.split('*').next().unwrap_or("").trim_end_matches('/');
            rel == prefix || rel.starts_with(&format!("{}/", prefix))
        } else {
            rel == e
        }
    })
}

/// Extract the `members` list of a workspace manifest.
fn workspace_members(toml_text: &str) -> Vec<String> {
    let v: toml::Value = match toml::from_str(toml_text) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    v.get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(|m| m.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

/// Read `[profile.release].<flag>` from a Cargo.toml text.
fn profile_flag(toml_text: &str, flag: &str) -> Option<bool> {
    let v: toml::Value = toml::from_str(toml_text).ok()?;
    v.get("profile")?.get("release")?.get(flag)?.as_bool()
}

/// Path used in diffs: relative to the scan root when the file lives inside
/// it, otherwise relative to the current working directory (with `..`
/// components). Never absolute: diffs must stay scoped to the repository.
fn diff_path(path: &Path, scan_root: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(scan_root) {
        return rel.to_string_lossy().to_string();
    }
    relative_to_cwd(path, scan_root)
}

/// Path used in diffs, relative to the current working directory (with `..`
/// components when the file lives outside it). Never returns an absolute
/// path: diffs must stay scoped to the repository.
fn relative_to_cwd(path: &Path, scan_root: &Path) -> String {
    let base = std::env::current_dir().unwrap_or_else(|_| scan_root.to_path_buf());
    if let Ok(rel) = path.strip_prefix(&base) {
        return rel.to_string_lossy().to_string();
    }
    // Walk up from `base` until the path is contained.
    let mut up = 0usize;
    let mut cur = base.as_path();
    loop {
        if let Ok(rel) = path.strip_prefix(cur) {
            let mut out = String::new();
            for _ in 0..up {
                out.push_str("../");
            }
            out.push_str(&rel.to_string_lossy());
            return out;
        }
        match cur.parent() {
            Some(p) => {
                cur = p;
                up += 1;
            }
            None => break,
        }
    }
    path.strip_prefix(scan_root)
        .unwrap_or(path)
        .to_string_lossy()
        .to_string()
}

/// Nearest ancestor Cargo.toml at or above `dir` (bounded by `root`).
fn nearest_manifest(dir: &Path, root: &Path) -> Option<(PathBuf, String)> {
    let mut cur = Some(dir.to_path_buf());
    while let Some(d) = cur {
        let candidate = d.join("Cargo.toml");
        if candidate.is_file() {
            if let Ok(text) = std::fs::read_to_string(&candidate) {
                return Some((candidate, text));
            }
        }
        if d == root {
            break;
        }
        cur = d.parent().map(|p| p.to_path_buf());
    }
    None
}

/// Nearest ancestor manifest that declares a `[workspace]` table.
fn find_workspace_manifest(dir: &Path) -> Option<(PathBuf, String)> {
    let mut cur = dir.parent().map(|p| p.to_path_buf());
    while let Some(d) = cur {
        let candidate = d.join("Cargo.toml");
        if candidate.is_file() {
            if let Ok(text) = std::fs::read_to_string(&candidate) {
                if text.contains("[workspace]") {
                    return Some((candidate, text));
                }
            }
        }
        cur = d.parent().map(|p| p.to_path_buf());
    }
    None
}

/// Build a `Manifest` for a package directory, applying cargo semantics:
/// a workspace member inherits `[profile.*]` from the workspace root and its
/// own profile table is ignored.
fn build_manifest(pkg_path: &Path, pkg_text: &str, scan_root: &Path) -> Manifest {
    let pkg_dir = pkg_path.parent().unwrap_or(pkg_path).to_path_buf();
    let mut overflow = profile_flag(pkg_text, "overflow-checks");
    let mut target_path = diff_path(pkg_path, scan_root);
    let mut target_text = pkg_text.to_string();

    // A manifest that declares its own `[workspace]` IS a workspace root
    // (nested workspace): cargo stops there and its profile applies — the
    // outer workspace is irrelevant.
    if !pkg_text.contains("[workspace]") {
        if let Some((ws_path, ws_text)) = find_workspace_manifest(&pkg_dir) {
            let ws_dir = ws_path.parent().unwrap_or(&ws_path).to_path_buf();
            // A crate listed in `workspace.exclude` is not covered by the
            // outer workspace: its own profile applies.
            if is_member(&ws_text, &ws_dir, &pkg_dir) && !is_excluded(&ws_text, &ws_dir, &pkg_dir) {
                if let Some(v) = profile_flag(&ws_text, "overflow-checks") {
                    overflow = Some(v);
                }
                target_path = diff_path(&ws_path, scan_root);
                target_text = ws_text.clone();
            }
        }
    }

    Manifest {
        overflow_checks: overflow,
        profile_target_path: target_path,
        profile_target_text: target_text,
    }
}

pub fn scan_dir(dir: &Path) -> Vec<ScannedFile> {
    let mut files = Vec::new();
    for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
        let p = entry.path();
        if !entry.file_type().is_file() {
            continue;
        }
        // Skip build artefacts and VCS metadata.
        if p.components().any(|c| {
            c.as_os_str() == "target" || c.as_os_str() == ".git" || c.as_os_str() == "node_modules"
        }) {
            continue;
        }
        if p.extension().map(|e| e == "rs").unwrap_or(false) {
            let manifest = nearest_manifest(p.parent().unwrap_or(dir), dir)
                .map(|(mp, mt)| build_manifest(&mp, &mt, dir));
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
                        fns,
                        manifest,
                    });
                }
            }
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    files
}

/// Best-effort project label: directory name, falling back to the parent dir
/// name so that scanning `.../vulnerable` does not label every project
/// "vulnerable".
pub fn project_label(dir: &Path) -> String {
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    if matches!(
        name.as_str(),
        "vulnerable" | "fixed" | "src" | "contracts" | "corpus"
    ) {
        if let Some(parent) = dir.parent().and_then(|p| p.file_name()) {
            return parent.to_string_lossy().to_string();
        }
    }
    name
}
