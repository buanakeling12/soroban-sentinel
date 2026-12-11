use crate::autofix;
use crate::rules::{address_param, has_auth, is_storage_mutation, Finding};
use crate::scanner::ScannedFile;

/// SOR-001 — Missing require_auth() / require_auth_for_args() on state mutation.
/// Severity: CRITICAL (-30).
///
/// Authorization performed inside a helper function (e.g. `only_admin(&env)`)
/// counts: the helper body must itself contain a `require_auth()` call.
pub fn check(f: &ScannedFile) -> Vec<Finding> {
    let mut out = Vec::new();
    // Names of functions in this file whose body performs require_auth.
    let auth_helpers: Vec<&str> = f
        .fns
        .iter()
        .filter(|h| has_auth(&h.calls))
        .map(|h| h.name.as_str())
        .collect();

    for func in &f.fns {
        if func.is_test {
            continue;
        }
        // initialize() is SOR-004's job.
        if func.name == "init" || func.name == "initialize" {
            continue;
        }
        let mutation = func.calls.iter().find(|c| is_storage_mutation(&c.chain));
        // A helper that mutates storage is reported on the entrypoint that
        // reaches it, so the finding always points at public API surface.
        let mut reported = false;
        if !func.is_contract_entrypoint {
            if let Some(m) = mutation {
                if let Some(caller) = f.fns.iter().find(|c| {
                    c.is_contract_entrypoint && c.called_fns.iter().any(|n| n == &func.name)
                }) {
                    report_missing_auth(f, caller, m.line, &auth_helpers, &mut out);
                    reported = true;
                }
            }
        }
        if reported {
            continue;
        }
        if let Some(m) = mutation {
            let direct = has_auth(&func.calls);
            let via_helper = func
                .called_fns
                .iter()
                .any(|c| auth_helpers.contains(&c.as_str()));
            if !direct && !via_helper {
                let fix = match address_param(func) {
                    Some(a) => autofix::diff_insert_after(
                        &f.path,
                        &f.source,
                        func.line,
                        &[format!("{}.require_auth();", a)],
                        1,
                    ),
                    None => autofix::diff_insert_after(
                        &f.path,
                        &f.source,
                        func.line,
                        &["// TODO: add require_auth() for the authorizing address".to_string()],
                        1,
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
                    explanation:
                        "Function mutates storage without verifying Address authorization."
                            .to_string(),
                    autofix_diff: fix,
                });
            }
        }
    }
    out
}

/// Report a missing-auth finding for `caller` (an entrypoint that reaches a
/// mutating helper without authorization).
fn report_missing_auth(
    f: &ScannedFile,
    caller: &crate::rules::FnInfo,
    mutation_line: usize,
    auth_helpers: &[&str],
    out: &mut Vec<Finding>,
) {
    let direct = has_auth(&caller.calls);
    let via_helper = caller
        .called_fns
        .iter()
        .any(|c| auth_helpers.contains(&c.as_str()));
    if direct || via_helper {
        return;
    }
    let fix = match address_param(caller) {
        Some(a) => autofix::diff_insert_after(
            &f.path,
            &f.source,
            caller.line,
            &[format!("{}.require_auth();", a)],
            1,
        ),
        None => autofix::diff_insert_after(
            &f.path,
            &f.source,
            caller.line,
            &["// TODO: add require_auth() for the authorizing address".to_string()],
            1,
        ),
    };
    out.push(Finding {
        rule_id: "SOR-001",
        title: "Missing require_auth() on state-mutating entrypoint",
        severity: "CRITICAL",
        file: f.path.clone(),
        line: mutation_line,
        function: caller.name.clone(),
        snippet: caller.snippet.clone(),
        explanation:
            "Entrypoint reaches a storage mutation without verifying Address authorization."
                .to_string(),
        autofix_diff: fix,
    });
}
