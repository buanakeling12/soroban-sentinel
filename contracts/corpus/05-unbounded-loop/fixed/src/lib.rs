#![no_std]
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env, Vec};

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Balance(Address),
}

#[contract]
pub struct Airdrop;

#[contractimpl]
impl Airdrop {
    // FIXED: batch length is bounded before the loop.
    pub fn airdrop_batch(env: Env, admin: Address, recipients: Vec<Address>) {
        admin.require_auth();
        if recipients.len() > 50 {
            panic!("batch limit exceeded");
        }
        for r in recipients.iter() {
            let key = DataKey::Balance(r.clone());
            env.storage().persistent().set(&key, &100);
            env.storage().persistent().extend_ttl(&key, 17280, 518400);
        }
    }
}
