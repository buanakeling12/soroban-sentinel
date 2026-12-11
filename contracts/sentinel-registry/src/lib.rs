#![no_std]
#![allow(clippy::too_many_arguments)]
use soroban_sdk::{
    contract, contractimpl, contracttype, symbol_short, Address, BytesN, Env, String,
};

#[contracttype]
#[derive(Clone)]
pub struct AuditRecord {
    pub auditor: Address,
    pub score: u32,
    pub critical_count: u32,
    pub high_count: u32,
    pub medium_count: u32,
    pub ledger_seq: u32,
    pub report_uri: String,
}

#[contracttype]
pub enum DataKey {
    Audit(BytesN<32>),
    TotalAudits,
}

#[contract]
pub struct SentinelRegistry;

#[contractimpl]
impl SentinelRegistry {
    pub fn register_audit(
        env: Env,
        auditor: Address,
        code_hash: BytesN<32>,
        score: u32,
        critical_count: u32,
        high_count: u32,
        medium_count: u32,
        report_uri: String,
    ) {
        auditor.require_auth();
        let key = DataKey::Audit(code_hash.clone());
        let record = AuditRecord {
            auditor: auditor.clone(),
            score,
            critical_count,
            high_count,
            medium_count,
            ledger_seq: env.ledger().sequence(),
            report_uri,
        };
        env.storage().persistent().set(&key, &record);
        env.storage().persistent().extend_ttl(&key, 17280, 518400);

        let total: u32 = env
            .storage()
            .instance()
            .get(&DataKey::TotalAudits)
            .unwrap_or(0u32)
            .saturating_add(1u32);
        env.storage().instance().set(&DataKey::TotalAudits, &total);
        env.storage().instance().extend_ttl(17280, 518400);

        env.events()
            .publish((symbol_short!("audited"), code_hash), (auditor, score));
    }

    pub fn get_audit(env: Env, code_hash: BytesN<32>) -> Option<AuditRecord> {
        env.storage().persistent().get(&DataKey::Audit(code_hash))
    }

    pub fn total_audits(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::TotalAudits)
            .unwrap_or(0)
    }
}
