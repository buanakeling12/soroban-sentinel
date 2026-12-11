//! Unit tests: every rule must fire on its vulnerable corpus, stay silent on
//! the fixed corpus, and stay silent on a near-miss (false-positive guard).

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn corpus(name: &str, variant: &str) -> PathBuf {
    repo_root()
        .join("contracts")
        .join("corpus")
        .join(name)
        .join(variant)
}

fn scan(path: &Path) -> Vec<String> {
    let files = crate::scanner::scan_dir(path);
    let mut findings = Vec::new();
    for f in &files {
        findings.extend(crate::rules::sor001_auth::check(f));
        findings.extend(crate::rules::sor003_ttl::check(f));
        findings.extend(crate::rules::sor004_upgrade::check(f));
        findings.extend(crate::rules::sor005_loop::check(f));
        findings.extend(crate::rules::sor006_crosscall::check(f));
    }
    findings.extend(crate::rules::sor002_overflow::check(&files));
    findings
        .into_iter()
        .map(|f| f.rule_id.to_string())
        .collect()
}

fn assert_rule(hits: &[String], rule: &str) {
    assert!(
        hits.iter().any(|r| r == rule),
        "expected {} to fire, got {:?}",
        rule,
        hits
    );
}

fn assert_no_rule(hits: &[String], rule: &str) {
    assert!(
        !hits.iter().any(|r| r == rule),
        "expected {} NOT to fire, got {:?}",
        rule,
        hits
    );
}

// ---------------------------------------------------------------- corpus ---

#[test]
fn sor001_fires_on_vulnerable_and_stays_silent_on_fixed() {
    assert_rule(&scan(&corpus("01-missing-auth", "vulnerable")), "SOR-001");
    assert_no_rule(&scan(&corpus("01-missing-auth", "fixed")), "SOR-001");
}

#[test]
fn sor002_fires_on_vulnerable_and_stays_silent_on_fixed() {
    assert_rule(
        &scan(&corpus("02-release-overflow", "vulnerable")),
        "SOR-002",
    );
    assert_no_rule(&scan(&corpus("02-release-overflow", "fixed")), "SOR-002");
}

#[test]
fn sor003_fires_on_vulnerable_and_stays_silent_on_fixed() {
    assert_rule(&scan(&corpus("03-missing-ttl", "vulnerable")), "SOR-003");
    assert_no_rule(&scan(&corpus("03-missing-ttl", "fixed")), "SOR-003");
}

#[test]
fn sor004_fires_on_vulnerable_and_stays_silent_on_fixed() {
    assert_rule(
        &scan(&corpus("04-unprotected-upgrade", "vulnerable")),
        "SOR-004",
    );
    assert_no_rule(&scan(&corpus("04-unprotected-upgrade", "fixed")), "SOR-004");
}

#[test]
fn sor005_fires_on_vulnerable_and_stays_silent_on_fixed() {
    assert_rule(&scan(&corpus("05-unbounded-loop", "vulnerable")), "SOR-005");
    assert_no_rule(&scan(&corpus("05-unbounded-loop", "fixed")), "SOR-005");
}

#[test]
fn sor006_fires_on_vulnerable_and_stays_silent_on_fixed() {
    assert_rule(
        &scan(&corpus("06-cross-call-state", "vulnerable")),
        "SOR-006",
    );
    assert_no_rule(&scan(&corpus("06-cross-call-state", "fixed")), "SOR-006");
}

/// Every `fixed/` corpus entry must score 100 with zero findings.
#[test]
fn all_fixed_corpora_are_clean() {
    for name in [
        "01-missing-auth",
        "02-release-overflow",
        "03-missing-ttl",
        "04-unprotected-upgrade",
        "05-unbounded-loop",
        "06-cross-call-state",
    ] {
        let hits = scan(&corpus(name, "fixed"));
        assert!(
            hits.is_empty(),
            "{} fixed corpus not clean: {:?}",
            name,
            hits
        );
    }
}

// --------------------------------------------------------- false positives ---

fn write_tmp(name: &str, files: &[(&str, &str)]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "soroban-sentinel-test-{}-{}",
        name,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    for (rel, content) in files {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }
    dir
}

const CARGO_SAFE: &str = "[package]\nname = \"t\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[profile.release]\noverflow-checks = true\n";

/// SOR-001: authorization performed inside a helper must count.
#[test]
fn sor001_accepts_auth_in_helper_function() {
    let dir = write_tmp(
        "s001-helper",
        &[
            ("Cargo.toml", CARGO_SAFE),
            (
                "src/lib.rs",
                r#"
#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey { Admin, Balance(Address) }

#[contract]
pub struct T;

fn only_admin(env: &Env) {
    env.storage().instance().get::<Address>(&DataKey::Admin).unwrap().require_auth();
}

#[contractimpl]
impl T {
    pub fn withdraw(env: Env, to: Address, amount: i128) {
        only_admin(&env);
        env.storage().persistent().set(&DataKey::Balance(to), &amount);
        env.storage().persistent().extend_ttl(&DataKey::Balance(to), 17280, 518400);
    }
}
"#,
            ),
        ],
    );
    assert_no_rule(&scan(&dir), "SOR-001");
}

/// SOR-003: extending the TTL of a different key must not protect the write.
#[test]
fn sor003_requires_ttl_on_the_same_key() {
    let dir = write_tmp(
        "s003-otherkey",
        &[
            ("Cargo.toml", CARGO_SAFE),
            (
                "src/lib.rs",
                r#"
#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey { Config, Balance(Address) }

#[contract]
pub struct T;

#[contractimpl]
impl T {
    pub fn withdraw(env: Env, to: Address, amount: i128) {
        to.require_auth();
        env.storage().persistent().set(&DataKey::Balance(to), &amount);
        env.storage().persistent().extend_ttl(&DataKey::Config, 17280, 518400);
    }
}
"#,
            ),
        ],
    );
    assert_rule(&scan(&dir), "SOR-003");
}

/// SOR-004: the current upgrade API (`update_current_contract`) must be
/// detected, not only the deprecated `update_current_contract_wasm`.
#[test]
fn sor004_detects_modern_upgrade_api() {
    let dir = write_tmp(
        "s004-modern",
        &[
            ("Cargo.toml", CARGO_SAFE),
            (
                "src/lib.rs",
                r#"
#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, Address, BytesN, Env, ContractExecutable};

#[contracttype]
#[derive(Clone)]
pub enum DataKey { Admin }

#[contract]
pub struct T;

#[contractimpl]
impl T {
    pub fn upgrade(env: Env, admin: Address, new_wasm_hash: BytesN<32>) {
        env.deployer().update_current_contract(ContractExecutable::Wasm(new_wasm_hash));
    }
}
"#,
            ),
        ],
    );
    assert_rule(&scan(&dir), "SOR-004");
}

/// SOR-004: the admin-set-once pattern (a `has()` guard) must not be flagged.
#[test]
fn sor004_accepts_admin_set_once_pattern() {
    let dir = write_tmp(
        "s004-once",
        &[
            ("Cargo.toml", CARGO_SAFE),
            (
                "src/lib.rs",
                r#"
#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey { Admin }

#[contract]
pub struct T;

#[contractimpl]
impl T {
    pub fn initialize(env: Env, admin: Address) {
        if env.storage().instance().has(&DataKey::Admin) {
            panic!("already initialized");
        }
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().extend_ttl(17280, 518400);
    }
}
"#,
            ),
        ],
    );
    assert_no_rule(&scan(&dir), "SOR-004");
}

/// The registry contract scans itself clean (self-scan ground truth).
#[test]
fn registry_self_scan_is_clean() {
    let dir = repo_root().join("contracts").join("sentinel-registry");
    let hits = scan(&dir);
    assert!(hits.is_empty(), "registry self-scan not clean: {:?}", hits);
}

// ------------------------------------------------------------------ diffs ---

/// Every generated auto-fix diff must be a syntactically valid unified diff
/// whose context lines match the real file content.
#[test]
fn autofix_diffs_are_well_formed() {
    for name in [
        "01-missing-auth",
        "02-release-overflow",
        "03-missing-ttl",
        "04-unprotected-upgrade",
        "05-unbounded-loop",
        "06-cross-call-state",
    ] {
        let dir = corpus(name, "vulnerable");
        let files = crate::scanner::scan_dir(&dir);
        let mut findings = Vec::new();
        for f in &files {
            findings.extend(crate::rules::sor001_auth::check(f));
            findings.extend(crate::rules::sor003_ttl::check(f));
            findings.extend(crate::rules::sor004_upgrade::check(f));
            findings.extend(crate::rules::sor005_loop::check(f));
            findings.extend(crate::rules::sor006_crosscall::check(f));
        }
        findings.extend(crate::rules::sor002_overflow::check(&files));
        for f in &findings {
            let d = &f.autofix_diff;
            assert!(d.starts_with("--- a/"), "{}: bad diff header", f.rule_id);
            assert!(d.contains("\n+++ b/"), "{}: bad diff header", f.rule_id);
            assert!(d.contains("\n@@ -"), "{}: missing hunk header", f.rule_id);
            assert!(
                d.ends_with('\n'),
                "{}: diff missing trailing newline",
                f.rule_id
            );
            // Header counts must match the number of hunk lines.
            let (old, new) = parse_hunk_counts(d).expect("hunk header");
            let (old_lines, new_lines) = count_hunk_lines(d);
            assert_eq!(old, old_lines, "{}: old count mismatch", f.rule_id);
            assert_eq!(new, new_lines, "{}: new count mismatch", f.rule_id);
        }
    }
}

fn parse_hunk_counts(d: &str) -> Option<(usize, usize)> {
    let line = d.lines().find(|l| l.starts_with("@@ -"))?;
    let mut parts = line.split_whitespace();
    parts.next()?; // @@
                   // "@@ -start,count +start,count @@" — the count is the second number.
    let old = parts
        .next()?
        .trim_start_matches('-')
        .split(',')
        .nth(1)?
        .parse()
        .ok()?;
    let new = parts
        .next()?
        .trim_start_matches('+')
        .split(',')
        .nth(1)?
        .parse()
        .ok()?;
    Some((old, new))
}

fn count_hunk_lines(d: &str) -> (usize, usize) {
    let mut old = 0;
    let mut new = 0;
    for l in d.lines().skip_while(|l| !l.starts_with("@@ -")) {
        if l.starts_with("@@") {
            continue;
        }
        if l.starts_with('-') {
            old += 1;
        } else if l.starts_with('+') {
            new += 1;
        } else if l.starts_with(' ') {
            old += 1;
            new += 1;
        }
    }
    (old, new)
}

// --------------------------------------------------------- round-trip ---

/// Apply a unified diff produced by the scanner to `text`.
/// Returns the patched text, or None when the diff cannot be applied.
fn apply_unified_diff(text: &str, diff: &str) -> Option<String> {
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    let trailing_newline = text.ends_with('\n');
    let diff_lines: Vec<&str> = diff.lines().collect();

    // Split into hunks.
    let mut hunks: Vec<(usize, Vec<&str>)> = Vec::new();
    let mut cur: Option<(usize, Vec<&str>)> = None;
    for l in diff_lines {
        if l.starts_with("@@ -") {
            if let Some(h) = cur.take() {
                hunks.push(h);
            }
            let start: usize = l
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.trim_start_matches('-').split(',').next())
                .and_then(|s| s.parse().ok())
                .unwrap_or(1);
            cur = Some((start, Vec::new()));
        } else if let Some((_, ref mut body)) = cur {
            if l.starts_with("--- ") || l.starts_with("+++ ") {
                continue;
            }
            body.push(l);
        }
    }
    if let Some(h) = cur.take() {
        hunks.push(h);
    }

    // Apply hunks from the bottom up so earlier offsets stay valid.
    for (start, body) in hunks.into_iter().rev() {
        let old_block: Vec<String> = body
            .iter()
            .filter(|l| l.starts_with(' ') || l.starts_with('-'))
            .map(|l| l[1..].to_string())
            .collect();
        let new_block: Vec<String> = body
            .iter()
            .filter(|l| l.starts_with(' ') || l.starts_with('+'))
            .map(|l| l[1..].to_string())
            .collect();
        // Locate the old block (exact match first, then search).
        let mut at = None;
        let n = lines.len();
        for off in 0..=n {
            let base = start.saturating_sub(1) + off;
            if base + old_block.len() > n {
                break;
            }
            if lines[base..base + old_block.len()] == old_block[..] {
                at = Some(base);
                break;
            }
        }
        let at = at?;
        lines.splice(at..at + old_block.len(), new_block);
    }
    let mut out = lines.join("\n");
    if trailing_newline {
        out.push('\n');
    }
    Some(out)
}

/// Round-trip: apply every auto-fix diff of the vulnerable corpus and check
/// that re-scanning the patched tree no longer reports the fixed rule.
#[test]
fn autofix_roundtrip_clears_findings() {
    for name in [
        "01-missing-auth",
        "02-release-overflow",
        "03-missing-ttl",
        "04-unprotected-upgrade",
        "05-unbounded-loop",
        "06-cross-call-state",
    ] {
        let src = corpus(name, "vulnerable");
        let files = crate::scanner::scan_dir(&src);
        let mut findings = Vec::new();
        for f in &files {
            findings.extend(crate::rules::sor001_auth::check(f));
            findings.extend(crate::rules::sor003_ttl::check(f));
            findings.extend(crate::rules::sor004_upgrade::check(f));
            findings.extend(crate::rules::sor005_loop::check(f));
            findings.extend(crate::rules::sor006_crosscall::check(f));
        }
        findings.extend(crate::rules::sor002_overflow::check(&files));
        assert!(
            !findings.is_empty(),
            "{} vulnerable corpus produced no finding",
            name
        );

        // Copy the corpus into a temp dir so patches can be applied.
        let work = std::env::temp_dir().join(format!(
            "soroban-sentinel-rt-{}-{}",
            name,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&work);
        copy_dir(&src, &work);

        for f in &findings {
            let target = work.join(&f.file);
            assert!(
                target.starts_with(&work),
                "{}: diff target escapes the sandbox: {}",
                name,
                f.file
            );
            let text = std::fs::read_to_string(&target).unwrap();
            let patched = apply_unified_diff(&text, &f.autofix_diff)
                .unwrap_or_else(|| panic!("{}: could not apply diff to {}", name, f.file));
            // The patched source must still be valid Rust (only .rs files).
            if f.file.ends_with(".rs") {
                if let Err(e) = syn::parse_file(&patched) {
                    panic!("{}: patched {} is not valid Rust: {}", name, f.file, e);
                }
            }
            std::fs::write(&target, patched).unwrap();
        }

        let hits = scan(&work);
        for f in &findings {
            assert!(
                !hits.iter().any(|r| r == f.rule_id),
                "{}: rule {} still fires after applying its own auto-fix",
                name,
                f.rule_id
            );
        }
        let _ = std::fs::remove_dir_all(&work);
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// SOR-001: a storage-mutating helper reached from an entrypoint is reported
/// on that entrypoint (public API surface), not silently ignored.
#[test]
fn sor001_reports_helper_mutation_on_entrypoint() {
    let dir = write_tmp(
        "s001-helper-mutation",
        &[
            ("Cargo.toml", CARGO_SAFE),
            (
                "src/lib.rs",
                r#"
#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey { Balance(Address) }

#[contract]
pub struct T;

fn internal_set(env: &Env, to: Address, v: i128) {
    env.storage().persistent().set(&DataKey::Balance(to), &v);
}

#[contractimpl]
impl T {
    pub fn deposit(env: Env, to: Address, v: i128) {
        internal_set(&env, to, v);
        env.storage().persistent().extend_ttl(&DataKey::Balance(to), 17280, 518400);
    }
}
"#,
            ),
        ],
    );
    let hits = scan(&dir);
    assert_rule(&hits, "SOR-001");
}

/// Functions inside `#[cfg(test)]` modules must be ignored.
#[test]
fn cfg_test_modules_are_ignored() {
    let dir = write_tmp(
        "cfg-test",
        &[
            ("Cargo.toml", CARGO_SAFE),
            (
                "src/lib.rs",
                r#"
#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey { Balance(Address) }

#[contract]
pub struct T;

#[contractimpl]
impl T {
    pub fn deposit(env: Env, to: Address, v: i128) {
        to.require_auth();
        env.storage().persistent().set(&DataKey::Balance(to), &v);
        env.storage().persistent().extend_ttl(&DataKey::Balance(to), 17280, 518400);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_mutates_storage() {
        let env = Env::default();
        env.storage().persistent().set(&DataKey::Balance(Address::generate(&env)), &1i128);
    }
}
"#,
            ),
        ],
    );
    assert_no_rule(&scan(&dir), "SOR-001");
    assert_no_rule(&scan(&dir), "SOR-003");
}

/// Cargo semantics: a workspace member inherits `[profile.release]` from the
/// workspace root and its own `[profile.*]` table is ignored.
#[test]
fn workspace_member_inherits_root_profile() {
    let dir = std::env::temp_dir().join(format!("soroban-sentinel-ws-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("crates/contract/src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/contract\"]\nresolver = \"2\"\n\n[profile.release]\noverflow-checks = true\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/contract/Cargo.toml"),
        "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("crates/contract/src/lib.rs"),
        "#![no_std]\nuse soroban_sdk::{contract, contractimpl, Env};\n#[contract]\npub struct C;\n#[contractimpl]\nimpl C {\n    pub fn add(env: Env, a: i128, b: i128) -> i128 { a + b }\n}\n",
    )
    .unwrap();
    // Member inherits the root profile: no finding.
    assert_no_rule(&scan(&dir.join("crates/contract")), "SOR-002");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A standalone crate that merely lives inside a workspace directory tree is
/// NOT a member: its own profile applies.
#[test]
fn non_member_package_keeps_own_profile() {
    let dir =
        std::env::temp_dir().join(format!("soroban-sentinel-nonmember-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("standalone/src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"other\"]\nresolver = \"2\"\n\n[profile.release]\noverflow-checks = true\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("standalone/Cargo.toml"),
        "[package]\nname = \"s\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("standalone/src/lib.rs"),
        "#![no_std]\nuse soroban_sdk::{contract, contractimpl, Env};\n#[contract]\npub struct S;\n#[contractimpl]\nimpl S {\n    pub fn add(env: Env, a: i128, b: i128) -> i128 { a + b }\n}\n",
    )
    .unwrap();
    // Not a member -> the workspace root profile does not apply -> finding.
    assert_rule(&scan(&dir.join("standalone")), "SOR-002");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Nested workspace: a crate whose own manifest declares `[workspace]` is its
/// own workspace root — the outer workspace profile does not apply.
#[test]
fn nested_workspace_uses_own_profile() {
    let dir = std::env::temp_dir().join(format!("soroban-sentinel-nested-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("inner/crate/src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"inner\"]\nresolver = \"2\"\n\n[profile.release]\noverflow-checks = true\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("inner/Cargo.toml"),
        "[workspace]\nmembers = [\"crate\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("inner/crate/Cargo.toml"),
        "[package]\nname = \"c\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("inner/crate/src/lib.rs"),
        "#![no_std]\nuse soroban_sdk::{contract, contractimpl, Env};\n#[contract]\npub struct C;\n#[contractimpl]\nimpl C {\n    pub fn add(env: Env, a: i128, b: i128) -> i128 { a + b }\n}\n",
    )
    .unwrap();
    // The inner workspace root has no overflow-checks -> finding.
    assert_rule(&scan(&dir.join("inner/crate")), "SOR-002");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A crate listed in `workspace.exclude` keeps its own profile.
#[test]
fn excluded_crate_keeps_own_profile() {
    let dir =
        std::env::temp_dir().join(format!("soroban-sentinel-excluded-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("standalone/src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace]\nmembers = [\"other\"]\nexclude = [\"standalone\"]\nresolver = \"2\"\n\n[profile.release]\noverflow-checks = true\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("standalone/Cargo.toml"),
        "[package]\nname = \"s\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("standalone/src/lib.rs"),
        "#![no_std]\nuse soroban_sdk::{contract, contractimpl, Env};\n#[contract]\npub struct S;\n#[contractimpl]\nimpl S {\n    pub fn add(env: Env, a: i128, b: i128) -> i128 { a + b }\n}\n",
    )
    .unwrap();
    assert_rule(&scan(&dir.join("standalone")), "SOR-002");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A source file with no Cargo manifest at all must not be reported as safe.
#[test]
fn missing_manifest_is_flagged() {
    let dir = std::env::temp_dir().join(format!(
        "soroban-sentinel-nomanifest-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        "#![no_std]\nuse soroban_sdk::{contract, contractimpl, Env};\n#[contract]\npub struct S;\n#[contractimpl]\nimpl S {\n    pub fn add(env: Env, a: i128, b: i128) -> i128 { a + b }\n}\n",
    )
    .unwrap();
    assert_rule(&scan(&dir), "SOR-002");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The demo fixture shipped with the dashboard must be the real scanner output
/// for the vulnerable corpus (not a hand-written JSON), with the contract ID
/// left as an explicit placeholder until the registry is deployed.
#[test]
fn demo_fixture_matches_real_scanner_output() {
    let fixture_path = repo_root()
        .join("web")
        .join("public")
        .join("fixtures")
        .join("vulnerable-sample.json");
    let Ok(text) = std::fs::read_to_string(&fixture_path) else {
        panic!("demo fixture missing at {}", fixture_path.display());
    };
    let fixture: serde_json::Value = serde_json::from_str(&text).unwrap();

    let files = crate::scanner::scan_dir(&corpus("01-missing-auth", "vulnerable"));
    let mut findings = Vec::new();
    for f in &files {
        findings.extend(crate::rules::sor001_auth::check(f));
        findings.extend(crate::rules::sor003_ttl::check(f));
        findings.extend(crate::rules::sor004_upgrade::check(f));
        findings.extend(crate::rules::sor005_loop::check(f));
        findings.extend(crate::rules::sor006_crosscall::check(f));
    }
    findings.extend(crate::rules::sor002_overflow::check(&files));
    let report =
        crate::report::build_report(&corpus("01-missing-auth", "vulnerable"), &files, findings);
    let real = serde_json::to_value(&report).unwrap();

    assert_eq!(
        fixture["target"]["source_sha256"], real["target"]["source_sha256"],
        "fixture source_sha256 is stale"
    );
    assert_eq!(
        fixture["summary"]["security_score"], real["summary"]["security_score"],
        "fixture score is stale"
    );
    assert_eq!(
        fixture["findings"].as_array().map(|a| a.len()),
        real["findings"].as_array().map(|a| a.len()),
        "fixture findings are stale"
    );
    // The native SAC contract address must not be presented as our registry.
    let id = fixture["attestation"]["registry_contract_id"]
        .as_str()
        .unwrap_or_default();
    assert!(
        !id.starts_with("CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"),
        "fixture still points at the native SAC contract"
    );
}

/// Documented limitation: arithmetic inside a macro invocation is not
/// attributed to the contract source, so `SOR-002` stays silent even when the
/// macro expands to raw arithmetic. v0.1 skips macros on purpose (the expansion
/// is not visible in the source), but the limitation must be stated honestly
/// in the submission rather than hidden.
#[test]
fn arithmetic_inside_macro_is_not_attributed() {
    let dir = write_tmp(
        "s002-macro",
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"t\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            ),
            (
                "src/lib.rs",
                r#"
#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey { Balance(Address) }

macro_rules! bump {
    ($x:expr) => { $x + 1 };
}

#[contract]
pub struct T;

#[contractimpl]
impl T {
    pub fn deposit(env: Env, to: Address, amount: i128) {
        to.require_auth();
        let key = DataKey::Balance(to.clone());
        let bal: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        let new_bal = bump!(bal + amount);
        env.storage().persistent().set(&key, &new_bal);
        env.storage().persistent().extend_ttl(&DataKey::Balance(to), 17280, 518400);
    }
}
"#,
            ),
        ],
    );
    // No SOR-002: the arithmetic lives in the macro invocation, not the source.
    assert_no_rule(&scan(&dir), "SOR-002");
}
