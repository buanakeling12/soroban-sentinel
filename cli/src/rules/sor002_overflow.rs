use crate::autofix;
use crate::rules::Finding;
use crate::scanner::ScannedFile;

/// SOR-002 — Silent integer wrap in release profile (Cargo.toml).
/// Severity: HIGH (-20).
///
/// Triggers only when the *effective* release profile lacks
/// `overflow-checks = true` AND the contract uses a raw binary operator
/// (`+`, `-`, `*`, `+=`, `-=`, `*=`) that is not guarded by
/// `checked_*` / `saturating_*` / `overflowing_*` math.
///
/// The effective profile is resolved per file with cargo semantics: a
/// workspace member inherits `[profile.*]` from the workspace root (its own
/// profile table is ignored by cargo); a standalone package keeps its own.
pub fn check(files: &[ScannedFile]) -> Vec<Finding> {
    let mut out = Vec::new();
    // One finding per manifest target, not per source file: several files
    // sharing a Cargo.toml would otherwise produce duplicate findings.
    let mut reported_targets: Vec<String> = Vec::new();

    for f in files {
        let Some(manifest) = &f.manifest else {
            // No Cargo manifest at all: the release profile is unknown, which
            // must not be reported as "safe".
            let Some(func) = f
                .fns
                .iter()
                .find(|fn_| !fn_.is_test && fn_.has_binary_op && !fn_.uses_checked_math)
            else {
                continue;
            };
            let line = func.first_binary_op_line.unwrap_or(func.line);
            out.push(Finding {
                rule_id: "SOR-002",
                title: "No Cargo manifest found — release profile unverifiable",
                severity: "MEDIUM",
                file: f.path.clone(),
                line,
                function: func.name.clone(),
                snippet: func.snippet.clone(),
                explanation: "No Cargo.toml was found for this source file, so the effective release profile (overflow-checks) cannot be verified.".to_string(),
                autofix_diff: String::new(),
            });
            continue;
        };
        if manifest.overflow_checks_enabled() == Some(true) {
            continue;
        }
        for func in &f.fns {
            if func.is_test {
                continue;
            }
            if func.has_binary_op && !func.uses_checked_math {
                let Some(line) = func.first_binary_op_line else {
                    continue;
                };
                let target = manifest.profile_target_path.clone();
                if reported_targets.contains(&target) {
                    break;
                }
                reported_targets.push(target.clone());
                let fix = profile_fix(&target, &manifest.profile_target_text);
                out.push(Finding {
                    rule_id: "SOR-002",
                    title: "Release profile lacks overflow-checks = true",
                    severity: "HIGH",
                    file: target,
                    line,
                    function: func.name.clone(),
                    snippet: func.snippet.clone(),
                    explanation: "Rust release builds wrap integer overflow silently unless overflow-checks = true is enabled, and this function uses raw arithmetic.".to_string(),
                    autofix_diff: fix,
                });
                break; // one finding per manifest
            }
        }
    }
    out
}

/// Build the diff that enables `overflow-checks` in the given manifest.
fn profile_fix(target: &str, target_text: &str) -> String {
    if let Some(line) = profile_release_line(target_text) {
        autofix::diff_insert_after(
            target,
            target_text,
            line,
            &["overflow-checks = true".to_string()],
            0,
        )
    } else {
        autofix::diff_append(
            target,
            target_text,
            &[
                "[profile.release]".to_string(),
                "overflow-checks = true".to_string(),
            ],
        )
    }
}

/// Line number of the `[profile.release]` table header in a manifest.
fn profile_release_line(toml_text: &str) -> Option<usize> {
    toml_text
        .lines()
        .position(|l| l.trim() == "[profile.release]")
        .map(|i| i + 1)
}
