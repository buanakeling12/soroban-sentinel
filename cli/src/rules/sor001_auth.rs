use crate::autofix;
use crate::rules::{address_param, has_auth, is_storage_mutation, Finding};
use crate::scanner::ScannedFile;

/// SOR-001 — Missing require_auth() / require_auth_for_args() on state mutation.
/// Severity: CRITICAL (-30).
pub fn check(f: &ScannedFile) -> Vec<Finding> {
    let mut out = Vec::new();
    for func in &f.fns {
        if func.is_test {
            continue;
        }
        // initialize() is SOR-004's job.
        if func.name == "init" || func.name == "initialize" {
            continue;
        }
        let mutation = func.calls.iter().find(|c| is_storage_mutation(&c.chain));
        if let Some(m) = mutation {
            if !has_auth(&func.calls) {
                let fix = match address_param(func) {
                    Some(a) => autofix::diff_insert(
                        &f.path,
                        &func.snippet,
                        m.line,
                        &[format!("    {}.require_auth();", a)],
                    ),
                    None => autofix::diff_insert(
                        &f.path,
                        &func.snippet,
                        m.line,
                        &["    // TODO: add require_auth() for the authorizing address"
                            .to_string()],
                    ),
                };
                out.push(Finding {
                    rule_id: "SOR-001",
                    title: "Missing require_auth() on state-mutating entrypoint",
                    severity: "CRITICAL",
                    file: f.path.clone(),
                    line: m.line,
                    function: func.name.clone(),
                    snippet: func.snippet.clone(),
                    explanation: "Function mutates storage without verifying Address authorization."
                        .to_string(),
                    autofix_diff: fix,
                });
            }
        }
    }
    out
}
