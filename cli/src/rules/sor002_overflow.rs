use crate::autofix;
use crate::rules::Finding;
use crate::scanner::ScannedFile;

/// SOR-002 — Silent integer wrap in release profile (Cargo.toml).
/// Severity: HIGH (-20).
/// Triggers only when [profile.release] lacks overflow-checks = true AND the
/// contract uses a raw binary operator (+, -, *, +=, -=, *=) that is NOT
/// guarded by checked_/saturating_ math (Gemini's v0.1 FP filter).
pub fn check(files: &[ScannedFile], toml_text: &str) -> Vec<Finding> {
    let overflow_ok = toml::from_str::<toml::Value>(toml_text)
        .map(|v| {
            v.get("profile")
                .and_then(|p| p.get("release"))
                .and_then(|r| r.get("overflow-checks"))
                .and_then(|o| o.as_bool())
                .unwrap_or(false)
        })
        .unwrap_or(false);
    if overflow_ok {
        return Vec::new();
    }
    let mut out = Vec::new();
    for f in files {
        for func in &f.fns {
            if func.is_test {
                continue;
            }
            if func.has_binary_op && !func.uses_checked_math {
                if let Some(line) = func.first_binary_op_line {
                    let fix = autofix::diff_insert(
                        "Cargo.toml",
                        "[profile.release]",
                        line,
                        &["overflow-checks = true".to_string()],
                    );
                    out.push(Finding {
                        rule_id: "SOR-002",
                        title: "Release profile lacks overflow-checks = true",
                        severity: "HIGH",
                        file: f.path.clone(),
                        line,
                        function: func.name.clone(),
                        snippet: func.snippet.clone(),
                        explanation: "Rust release builds wrap integer overflow silently unless overflow-checks = true is enabled, and this function uses raw arithmetic.".to_string(),
                        autofix_diff: fix,
                    });
                    break; // one finding per file
                }
            }
        }
    }
    out
}
