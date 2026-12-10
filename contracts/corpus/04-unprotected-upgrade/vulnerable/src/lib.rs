#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, Address, BytesN, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
}

#[contract]
pub struct Upgradeable;

#[contractimpl]
impl Upgradeable {
    // VULNERABLE (SOR-004a): initialize() without a has() guard — re-init takeover.
    pub fn initialize(env: Env, admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().extend_ttl(17280, 518400);
    }

    // VULNERABLE (SOR-004b): WASM upgrade without require_auth().
    pub fn upgrade(env: Env, admin: Address, new_wasm_hash: BytesN<32>) {
        let _ = admin;
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }
}
