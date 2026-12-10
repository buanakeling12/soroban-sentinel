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
    // FIXED: checked math + Cargo.toml overflow-checks = true.
    pub fn claim(env: Env, user: Address, amount: i128) {
        user.require_auth();
        let reward = amount.checked_mul(2).unwrap();
        let key = DataKey::Balance(user.clone());
        let bal: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage()
            .persistent()
            .set(&key, &bal.checked_add(reward).unwrap());
        env.storage().persistent().extend_ttl(&key, 17280, 518400);
    }
}
