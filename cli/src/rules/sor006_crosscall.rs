use crate::autofix;
use crate::rules::{bare_ident, is_storage_mutation, norm, Finding};
use crate::scanner::{line_text, ScannedFile};

const TOKEN_METHODS: &[&str] = &[
    "transfer",
    "mint",
    "burn",
    "approve",
    "transfer_from",
];

/// True if the call is on a token client: either a direct `X::Client::new(..)`
/// receiver, or a variable bound to one (`let client = token::Client::new(..)`).
fn is_client_call(func: &crate::rules::FnInfo, c: &crate::rules::CallSite) -> bool {
    if norm(&c.receiver_text).contains("Client::new") {
        return true;
    }
    let recv = bare_ident(&c.receiver_text);
    func.let_bindings.iter().any(|(name, init)| {
        *name == recv && norm(init).contains("Client::new")
    })
}

/// SOR-006 — State mutation after cross-contract call (CEI violation).
/// Severity: HIGH (-20).
pub fn check(f: &ScannedFile) -> Vec<Finding> {
    let mut out = Vec::new();
    for func in &f.fns {
        if func.is_test {
            continue;
        }
        let ext = func.calls.iter().find(|c| {
            c.method == "invoke_contract"
                || (TOKEN_METHODS.contains(&c.method.as_str()) && is_client_call(func, c))
        });
        if let Some(e) = ext {
            let bad = func
                .calls
                .iter()
                .find(|c| is_storage_mutation(&c.chain) && c.stmt_idx > e.stmt_idx);
            if let Some(m) = bad {
                let fix = autofix::diff_replace(
                    &f.path,
                    &line_text(&f.source, m.line),
                    m.line,
                    &[
                        "    // Checks-Effects-Interactions: move this storage update BEFORE the external call above.".to_string(),
                        line_text(&f.source, m.line),
                    ],
                );
                out.push(Finding {
                    rule_id: "SOR-006",
                    title: "State mutation after cross-contract call (CEI violation)",
                    severity: "HIGH",
                    file: f.path.clone(),
                    line: m.line,
                    function: func.name.clone(),
                    snippet: func.snippet.clone(),
                    explanation: "Storage is updated after a cross-contract call; update state before external calls (Checks-Effects-Interactions).".to_string(),
                    autofix_diff: fix,
                });
            }
        }
    }
    out
}
