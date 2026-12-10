use crate::autofix;
use crate::rules::{is_storage_mutation, Finding};
use crate::scanner::ScannedFile;

/// SOR-004 — Unprotected initialize() or WASM upgrade.
/// Severity: CRITICAL (-30).
pub fn check(f: &ScannedFile) -> Vec<Finding> {
    let mut out = Vec::new();
    for func in &f.fns {
        if func.is_test {
            continue;
        }
        // (a) init/initialize writes admin/config without a has() guard.
        // A has() check is the admin-set-once pattern: protected, no finding.
        if func.name == "init" || func.name == "initialize" {
            let write = func.calls.iter().find(|c| is_storage_mutation(&c.chain));
            let has_guard = func.calls.iter().any(|c| c.method == "has");
            if let Some(w) = write {
                if !has_guard {
                    let fix = autofix::diff_insert(
                        &f.path,
                        &func.snippet,
                        w.line,
                        &[
                            "    if env.storage().instance().has(&DataKey::Admin) {".to_string(),
                            "        panic!(\"already initialized\");".to_string(),
                            "    }".to_string(),
                        ],
                    );
                    out.push(Finding {
                        rule_id: "SOR-004",
                        title: "Unprotected initialize() allows re-initialization takeover",
                        severity: "CRITICAL",
                        file: f.path.clone(),
                        line: w.line,
                        function: func.name.clone(),
                        snippet: func.snippet.clone(),
                        explanation: "initialize() overwrites admin/config without checking that the contract was already initialized.".to_string(),
                        autofix_diff: fix,
                    });
                }
            }
        }
        // (b) update_current_contract_wasm without require_auth() before it.
        let upgrade = func
            .calls
            .iter()
            .find(|c| c.method == "update_current_contract_wasm");
        if let Some(u) = upgrade {
            let auth_idx = func
                .calls
                .iter()
                .filter(|c| c.method == "require_auth" || c.method == "require_auth_for_args")
                .map(|c| c.stmt_idx)
                .min();
            let protected = matches!(auth_idx, Some(i) if i < u.stmt_idx);
            if !protected {
                let fix = autofix::diff_insert(
                    &f.path,
                    &func.snippet,
                    u.line,
                    &["    admin.require_auth();".to_string()],
                );
                out.push(Finding {
                    rule_id: "SOR-004",
                    title: "WASM upgrade without prior require_auth()",
                    severity: "CRITICAL",
                    file: f.path.clone(),
                    line: u.line,
                    function: func.name.clone(),
                    snippet: func.snippet.clone(),
                    explanation: "Contract WASM can be replaced without verifying admin authorization first.".to_string(),
                    autofix_diff: fix,
                });
            }
        }
    }
    out
}
