#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Balance(Address),
}

#[contract]
pub struct Staking;

#[contractimpl]
impl Staking {
    // VULNERABLE (SOR-002): raw arithmetic, Cargo.toml lacks overflow-checks.
    pub fn claim(env: Env, user: Address, amount: i128) {
        user.require_auth();
        let reward = amount * 2;
        let key = DataKey::Balance(user.clone());
        let bal: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage().persistent().set(&key, &(bal + reward));
        env.storage().persistent().extend_ttl(&key, 17280, 518400);
    }
}
