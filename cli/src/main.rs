use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};

mod autofix;
mod report;
mod rules;
mod scanner;

#[derive(Parser)]
#[command(name = "soroban-sentinel", version, about = "Security scanner for Soroban smart contracts")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a Soroban contract project directory
    Scan {
        /// Path to the contract project directory
        path: PathBuf,
        /// Output format: text or json
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Print the attestation payload for the registry contract
    AttestPayload {
        /// Path to the contract project directory
        path: PathBuf,
    },
}

fn run_scan(path: &Path) -> report::Report {
    let (files, cargo_toml) = scanner::scan_dir(path);
    let mut findings = Vec::new();
    for f in &files {
        findings.extend(rules::sor001_auth::check(f));
        findings.extend(rules::sor003_ttl::check(f));
        findings.extend(rules::sor004_upgrade::check(f));
        findings.extend(rules::sor005_loop::check(f));
        findings.extend(rules::sor006_crosscall::check(f));
    }
    if let Some(toml_text) = &cargo_toml {
        findings.extend(rules::sor002_overflow::check(&files, toml_text));
    }
    report::build_report(path, &files, findings)
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan { path, format } => {
            let rep = run_scan(&path);
            if format == "json" {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            } else {
                print!("{}", report::render_text(&rep));
            }
        }
        Commands::AttestPayload { path } => {
            let rep = run_scan(&path);
            let payload = serde_json::json!({
                "code_hash": rep.target.source_sha256,
                "score": rep.summary.security_score,
                "critical_count": rep.summary.counts.critical,
                "high_count": rep.summary.counts.high,
                "medium_count": rep.summary.counts.medium,
                "report_uri": "",
            });
            println!("{}", serde_json::to_string_pretty(&payload).unwrap());
        }
    }
}
