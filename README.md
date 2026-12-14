# Soroban Sentinel

Security scanner for Soroban smart contracts — Rust CLI + web dashboard + on-chain audit attestation (Stellar Testnet).

Soroban Sentinel memindai source kontrak Rust (`soroban-sdk`) dan melaporkan temuan keamanan
dengan severity, lokasi baris, dan **Auto-Fix Diff** yang bisa langsung di-apply. Kontrak
`sentinel-registry` dipakai sebagai pencatat audit on-chain (hash + skor + temuan) di
Stellar Testnet.

> **Status repo ini (terverifikasi eksekusi, 12 Des 2026 09:20 WIB):**
> branch `fix/hermes-verification` (PR #1) — 23 unit test PASS, clippy 0 warning,
> `cargo fmt --check` bersih, self-scan `sentinel-registry` = skor 100 / 0 temuan,
> 7/7 Auto-Fix Diff applicable, 6/6 korpus round-trip bersih, fixture dashboard
> cocok byte-for-byte dengan output scanner.
> **Deploy Stellar Testnet (14 Des 2026):** `sentinel-registry` live di testnet.
> Contract ID: `CBFOPDQLDBEOAPSXLYUWGRPKRECQBAAIFT3O7VFU5VZPUEFAO7SPXXXK`
> Deploy tx: `c897c110f29b7decbdc78b3a300a696db2dcc859799ad8839ab2568cfdc83f10`
> register_audit tx (self-scan skor 100): `ecbd9b147375e3aa558de3a46f7d5a2a51d0dda7380d6f04eb2dc45780e6c3ad`
> Explorer: https://stellar.expert/explorer/testnet/contract/CBFOPDQLDBEOAPSXLYUWGRPKRECQBAAIFT3O7VFU5VZPUEFAO7SPXXXK
> Yang belum: `.github/workflows/ci.yml` (token push tanpa scope `workflow`, commit via UI GitHub).

## Rule v0.1 (6 rule Soroban-spesifik)

| Rule | Severity | Arti |
|---|---|---|
| `SOR-001` | CRITICAL (−30) | Mutasi state tanpa `require_auth()` / `require_auth_for_args()` |
| `SOR-002` | HIGH (−20) | `[profile.release]` tanpa `overflow-checks = true`, atau aritmetika mentah tanpa `checked_*`/`saturating_*` |
| `SOR-003` | MEDIUM (−10) | `persistent()`/`instance()` `set` tanpa `extend_ttl()` tier + key-path yang sama |
| `SOR-004` | CRITICAL (−30) | `initialize` tanpa guard `has()`, atau upgrade WASM tanpa `require_auth()` sebelum upgrade call |
| `SOR-005` | HIGH (−20) | Loop tanpa batas / state per-user di `instance()` |
| `SOR-006` | HIGH (−20) | State write SETELAH `invoke_contract` (violasi CEI) |

Skor keamanan: `max(0, 100 − (critical×30 + high×20 + medium×10))`.
Grade: A = 90–100, B = 75–89, C = 60–74, D = 40–59, F < 40.

## Quickstart

```sh
# build
cargo build --release

# scan satu direktori kontrak (output JSON)
./target/release/soroban-sentinel scan ./contracts/corpus/01-missing-auth/vulnerable --format json

# jalankan seluruh korpus (6 pasang vulnerable vs fixed)
for d in contracts/corpus/*/; do
  echo "== $d"
  ./target/release/soroban-sentinel scan "$d/vulnerable" --format json | head -40
  ./target/release/soroban-sentinel scan "$d/fixed" --format json | head -40
done

# payload attestasi on-chain (untuk dikirim ke sentinel-registry)
./target/release/soroban-sentinel attest-payload ./contracts/corpus/01-missing-auth/vulnerable
```

Output JSON: schema `sentinel-report.v1.json` — berisi `target`, `summary`
(`security_score`, `grade`, jumlah temuan per severity), `findings[]`
(`rule_id`, `title`, `severity`, `file`, `line`, `function`, `snippet`,
`explanation`, `autofix_diff`), dan `attestation`.

## Auto-Fix Diff

Setiap temuan bawa `autofix_diff` (format unified diff, siap `git apply -p1`).
Diff yang dihasilkan sudah **diuji apply** di repo ini: 7/7 diff lolos `git apply --check`,
dan round-trip (apply → scan ulang → temuan hilang) bersih di 6/6 korpus.
Auto-fix **tidak** mencakup perubahan semantik — koreksi manual tetap perlu direview.

## Korpus demo

`contracts/corpus/` berisi 6 pasang `vulnerable/` vs `fixed/`:

| Korpus | Rule yang diuji |
|---|---|
| `01-missing-auth` | SOR-001 (mutasi tanpa `require_auth`) |
| `02-release-overflow` | SOR-002 (overflow unchecked / aritmetika mentah) |
| `03-missing-ttl` | SOR-003 (`set` tanpa `extend_ttl` yang cocok) |
| `04-unprotected-upgrade` | SOR-004 (initialize tanpa `has()`, upgrade tanpa `require_auth`) |
| `05-unbounded-loop` | SOR-005 (loop tanpa batas) |
| `06-cross-call-state` | SOR-006 (state write setelah `invoke_contract`) |

Korpus `fixed/` semua bernilai skor **100** (grade A, 0 temuan);
korpus `vulnerable/` semuanya bernilai < 100 sesuai rule yang diuji.

## Struktur repo

```
cli/                      CLI Rust (scanner + 6 rule + auto-fix + payload attestasi)
  src/rules/              sor001..sor006
  src/tests.rs            unit test (vulnerable/fixed/near-miss per rule)
contracts/
  sentinel-registry/      kontrak on-chain: register_audit / get_audit / total_audits
  corpus/                 6 pasang korpus vulnerable vs fixed
web/                      dashboard web (Vite + React + Tailwind) + fixture scanner output
```

## Verifikasi

Semua klaim di README ini berasal dari eksekusi nyata, bukan review dokumen:

```sh
cargo test -p soroban-sentinel     # 23 passed / 0 failed
cargo clippy --workspace --all-targets   # 0 warning
cargo fmt --all -- --check         # bersih
./target/release/soroban-sentinel scan contracts/sentinel-registry --format json
# → security_score 100, 0 findings
```

Fixture dashboard (`web/public/fixtures/vulnerable-sample.json`) diverifikasi **sha256
source + skor + jumlah temuan** identik dengan output scanner asli, dan
`attestation.registry_contract_id` bukan alamat SAC native.

## Roadmap (belum dikerjakan)

- Commit `.github/workflows/ci.yml` (file sudah siap; butuh commit lewat UI GitHub)
- Verifikasi E2E on-chain: scan → register_audit → get_audit → cocokkan hash

## Lisensi

MIT.
