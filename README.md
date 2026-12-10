# Soroban Sentinel

Security scanner for Soroban smart contracts — CLI + web dashboard + on-chain audit attestation (Stellar Testnet).

> README lengkap (quickstart, arsitektur, Testnet Contract IDs, demo) sedang digarap @wabi.

## Status
- v0.1 CLI (6 rule SOR-001..006) + kontrak `sentinel-registry` — build aktif
- Early submit: 14 Des 2026 23:00 WIB · Deadline aman: 29 Des 2026

## Quickstart
```sh
cargo build --release
./target/release/soroban-sentinel scan ./contracts/corpus/01-missing-auth/vulnerable --format json
```
