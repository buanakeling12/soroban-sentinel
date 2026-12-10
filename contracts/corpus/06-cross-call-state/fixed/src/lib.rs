#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env, token};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Balance(Address),
}

#[contract]
pub struct Vault;

#[contractimpl]
impl Vault {
    // FIXED: Checks-Effects-Interactions — state updated BEFORE the transfer.
    pub fn withdraw(env: Env, token: Address, to: Address, amount: i128) {
        to.require_auth();
        let key = DataKey::Balance(to.clone());
        let bal: i128 = env.storage().persistent().get(&key).unwrap_or(0);
        env.storage().persistent().set(&key, &(bal - amount));
        env.storage().persistent().extend_ttl(&key, 17280, 518400);
        let client = token::Client::new(&env, &token);
        client.transfer(&env.current_contract_address(), &to, &amount);
    }
}
