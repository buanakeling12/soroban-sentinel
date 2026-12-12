use crate::autofix;
use crate::rules::{bare_ident, norm, Finding};
use crate::scanner::ScannedFile;

/// SOR-005 — Unbounded loop / shared instance storage bloat.
/// Severity: HIGH (-20).
pub fn check(f: &ScannedFile) -> Vec<Finding> {
    let mut out = Vec::new();
    for func in &f.fns {
        if func.is_test {
            continue;
        }
        // (a) for loop over a Vec<T> parameter without a length check.
        for lp in &func.for_loops {
            let vec_param = func
                .params
                .iter()
                .find(|(n, t)| norm(t).contains("Vec<") && lp.iter_text.contains(n.as_str()));
            if let Some((pname, _)) = vec_param {
                // The length check must come BEFORE the loop (spec: "sebelumnya").
                let len_before = func
                    .first_len_check_idx
                    .map(|i| i < lp.stmt_idx)
                    .unwrap_or(false);
                if !len_before {
                    let fix = autofix::diff_insert_before(
                        &f.path,
                        &f.source,
                        lp.line,
                        &[format!(
                            "assert!({}.len() <= 50, \"batch limit exceeded\");",
                            pname
                        )],
                        0,
                    );
                    out.push(Finding {
                        rule_id: "SOR-005",
                        title: "Unbounded loop over caller-controlled Vec",
                        severity: "HIGH",
                        file: f.path.clone(),
                        line: lp.line,
                        function: func.name.clone(),
                        snippet: func.snippet.clone(),
                        explanation: "Loop iterates over a caller-controlled Vec without a length bound; a large input can exhaust the ledger resource limits.".to_string(),
                        autofix_diff: fix,
                    });
                }
            }
        }
        // (b) per-user key written into shared instance storage (bloats every tx).
        for c in &func.calls {
            let is_instance_set = c.chain.iter().any(|m| m == "storage")
                && c.chain.iter().any(|m| m == "instance")
                && c.method == "set";
            if !is_instance_set {
                continue;
            }
            if let Some(key) = c.args.first() {
                let key_id = bare_ident(key);
                let is_user_param = func
                    .params
                    .iter()
                    .any(|(n, t)| *n == key_id && norm(t).contains("Address"));
                if is_user_param {
                    let fix = autofix::diff_insert_before(
                        &f.path,
                        &f.source,
                        c.line,
                        &["// Move per-user state to persistent() storage instead of shared instance() storage.".to_string()],
                        0,
                    );
                    out.push(Finding {
                        rule_id: "SOR-005",
                        title: "Per-user state in shared instance storage (bloat)",
                        severity: "HIGH",
                        file: f.path.clone(),
                        line: c.line,
                        function: func.name.clone(),
                        snippet: func.snippet.clone(),
                        explanation: "Writing per-user state into shared instance storage grows the contract footprint on every transaction.".to_string(),
                        autofix_diff: fix,
                    });
                }
            }
        }
    }
    out
}
