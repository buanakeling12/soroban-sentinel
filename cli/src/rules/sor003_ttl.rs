use crate::autofix;
use crate::rules::{touches_tier, Finding};
use crate::scanner::{line_text, ScannedFile};

/// SOR-003 — Missing extend_ttl() on persistent / instance storage write.
/// Severity: MEDIUM (-10).
pub fn check(f: &ScannedFile) -> Vec<Finding> {
    let mut out = Vec::new();
    for func in &f.fns {
        if func.is_test {
            continue;
        }
        for tier in ["persistent", "instance"] {
            let write = func.calls.iter().find(|c| {
                touches_tier(&c.chain, tier) && c.method == "set"
            });
            if let Some(w) = write {
                let has_ttl = func.calls.iter().any(|c| {
                    touches_tier(&c.chain, tier) && c.method == "extend_ttl"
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
                    let fix = autofix::diff_insert(
                        &f.path,
                        &line_text(&f.source, w.line),
                        w.line,
                        &[format!(
                            "    env.storage().{}().extend_ttl({}, 17280, 518400);",
                            tier, key
                        )],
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
                            "{} storage entry may expire and become archived without extend_ttl().",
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
