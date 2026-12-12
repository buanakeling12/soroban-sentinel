use crate::autofix;
use crate::rules::{norm, touches_tier, Finding};
use crate::scanner::ScannedFile;

/// SOR-003 — Missing extend_ttl() on persistent / instance storage write.
/// Severity: MEDIUM (-10).
///
/// The `extend_ttl()` call must cover the *same key* that was written, not
/// merely the same storage tier: extending the TTL of an unrelated entry
/// leaves the written entry unprotected.
pub fn check(f: &ScannedFile) -> Vec<Finding> {
    let mut out = Vec::new();
    for func in &f.fns {
        if func.is_test {
            continue;
        }
        for tier in ["persistent", "instance"] {
            let write = func
                .calls
                .iter()
                .find(|c| touches_tier(&c.chain, tier) && c.method == "set");
            if let Some(w) = write {
                let write_key = w.args.first().map(|a| norm(a));
                let has_ttl = func.calls.iter().any(|c| {
                    if !(touches_tier(&c.chain, tier) && c.method == "extend_ttl") {
                        return false;
                    }
                    // instance() TTL extension takes no key; persistent() takes
                    // the key as the first argument.
                    match (tier, write_key.as_ref(), c.args.first()) {
                        ("persistent", Some(wk), Some(tk)) => norm(tk) == *wk,
                        ("instance", _, _) => true,
                        _ => true,
                    }
                });
                if !has_ttl {
                    let key = w
                        .args
                        .first()
                        .map(|a| {
                            let a = a.trim();
                            if a.starts_with('&') {
                                a.to_string()
                            } else {
                                format!("&{}", a)
                            }
                        })
                        .unwrap_or_else(|| "&key".to_string());
                    let fix = autofix::diff_insert_after(
                        &f.path,
                        &f.source,
                        w.line,
                        &[format!(
                            "env.storage().{}().extend_ttl({}, 17280, 518400);",
                            tier, key
                        )],
                        0,
                    );
                    out.push(Finding {
                        rule_id: "SOR-003",
                        title: "Missing extend_ttl() on persistent/instance storage write",
                        severity: "MEDIUM",
                        file: f.path.clone(),
                        line: w.line,
                        function: func.name.clone(),
                        snippet: func.snippet.clone(),
                        explanation: format!(
                            "{} storage entry may expire and become archived without extend_ttl() on the same key.",
                            tier
                        ),
                        autofix_diff: fix,
                    });
                }
            }
        }
    }
    out
}
