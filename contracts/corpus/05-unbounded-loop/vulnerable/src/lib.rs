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
    // VULNERABLE (SOR-005): unbounded loop over a caller-controlled Vec.
    pub fn airdrop_batch(env: Env, admin: Address, recipients: Vec<Address>) {
        admin.require_auth();
        for r in recipients.iter() {
            let key = DataKey::Balance(r.clone());
            env.storage().persistent().set(&key, &100);
            env.storage().persistent().extend_ttl(&key, 17280, 518400);
        }
    }
}
