use crate::rules::Finding;
use crate::scanner::ScannedFile;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;

#[derive(Serialize)]
pub struct Report {
    pub schema_version: &'static str,
    pub tool_version: &'static str,
    pub scanned_at: String,
    pub target: Target,
    pub summary: Summary,
    pub findings: Vec<Finding>,
    pub attestation: Attestation,
}

#[derive(Serialize)]
pub struct Target {
    pub project_name: String,
    pub files_scanned: usize,
    pub source_sha256: String,
}

#[derive(Serialize)]
pub struct Summary {
    pub security_score: i32,
    pub grade: &'static str,
    pub passed: bool,
    pub counts: Counts,
}

#[derive(Serialize, Clone, Copy)]
pub struct Counts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
}

#[derive(Serialize)]
pub struct Attestation {
    pub network: &'static str,
    pub rpc_url: &'static str,
    pub registry_contract_id: String,
    pub tx_hash: Option<String>,
}

fn grade_for(score: i32) -> &'static str {
    match score {
        90..=100 => "A",
        75..=89 => "B",
        60..=74 => "C",
        40..=59 => "D",
        _ => "F",
    }
}

pub fn build_report(dir: &Path, files: &[ScannedFile], mut findings: Vec<Finding>) -> Report {
    findings.sort_by_key(|f| (f.file.clone(), f.line));
    let critical = findings.iter().filter(|f| f.severity == "CRITICAL").count();
    let high = findings.iter().filter(|f| f.severity == "HIGH").count();
    let medium = findings.iter().filter(|f| f.severity == "MEDIUM").count();
    let score = (100 - (critical as i32 * 30 + high as i32 * 20 + medium as i32 * 10)).max(0);
    // Bind the hash to the file set: path + content, so renaming or splitting
    // a file changes the digest.
    let mut hasher = Sha256::new();
    for f in files {
        hasher.update(f.path.as_bytes());
        hasher.update(b"\0");
        hasher.update(f.source.as_bytes());
        hasher.update(b"\0");
    }
    let hash = format!("{:x}", hasher.finalize());
    let project_name = crate::scanner::project_label(dir);
    Report {
        schema_version: "1.0.0",
        tool_version: "0.1.0",
        scanned_at: chrono::Utc::now().to_rfc3339(),
        target: Target {
            project_name,
            files_scanned: files.len(),
            source_sha256: hash,
        },
        summary: Summary {
            security_score: score,
            grade: grade_for(score),
            passed: score == 100,
            counts: Counts {
                critical,
                high,
                medium,
            },
        },
        findings,
        attestation: Attestation {
            network: "stellar-testnet",
            rpc_url: "https://soroban-testnet.stellar.org",
            registry_contract_id: String::new(),
            tx_hash: None,
        },
    }
}

pub fn render_text(rep: &Report) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "Soroban Sentinel v{} — {}\n",
        rep.tool_version, rep.target.project_name
    ));
    s.push_str(&format!(
        "Score: {}/100 (Grade {}) — {} file(s) scanned, SHA-256 {}\n",
        rep.summary.security_score,
        rep.summary.grade,
        rep.target.files_scanned,
        &rep.target.source_sha256[..16]
    ));
    s.push_str(&format!(
        "Findings: {} CRITICAL, {} HIGH, {} MEDIUM\n",
        rep.summary.counts.critical, rep.summary.counts.high, rep.summary.counts.medium
    ));
    if rep.findings.is_empty() {
        s.push_str("No findings. Passed.\n");
        return s;
    }
    for f in &rep.findings {
        s.push_str(&format!(
            "\n[{}] {} — {}:{} (fn {})\n  {}\n  Fix:\n{}\n",
            f.severity, f.rule_id, f.file, f.line, f.function, f.explanation, f.autofix_diff
        ));
    }
    s
}
