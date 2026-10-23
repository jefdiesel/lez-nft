//! LEZ NFT program — non-fungible tokens on the Logos Execution Zone (v0.3).
//!
//! Each token is a record stored in a PDA account derived from the program and
//! a 32-byte token id the minter chooses (e.g. a hash of a CID + serial). The
//! owner is tracked as an `OwnerTag` — `SHA256(domain ‖ token_id ‖ account)` —
//! so holding many tokens never links them on chain, and a private-account
//! holder never appears in the clear.
//!
//! Metadata is opaque bytes (up to 10 KiB). Callers may store a JSON object, a
//! Borsh-encoded struct, or a CID pointing at content on Logos Storage.
//!
//! Instructions: `Mint`, `Transfer`, `Burn`.

use borsh::{BorshDeserialize, BorshSerialize};
use lee_core::{
    account::{AccountId, ProgramShardSelector},
    program::{AccountMeta, PdaSeed, Plan, PlanInput, ProgramEvent},
};

pub const VERSION: u8 = 1;
pub const MAX_METADATA_LEN: usize = 10 * 1024;

const TOKEN_SEED_DOMAIN: &[u8] = b"lez-nft/v1/token/";
const OWNER_TAG_DOMAIN: &[u8] = b"lez-nft/v1/owner";

pub type TokenId = [u8; 32];
pub type OwnerTag = [u8; 32];

/// A minted token.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct NftRecord {
    pub version: u8,
    pub owner: OwnerTag,
    /// Arbitrary bytes: JSON, Borsh, a CID, whatever the minter chose.
    pub metadata: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Instruction {
    /// Mint a new token to the signing account.
    /// Accounts: `[token, minter]`.
    Mint { token_id: TokenId, metadata: Vec<u8> },
    /// Transfer a token to a new owner.
    /// Accounts: `[token, owner]`.
    Transfer { token_id: TokenId, new_owner: OwnerTag },
    /// Destroy a token permanently.
    /// Accounts: `[token, owner]`.
    Burn { token_id: TokenId },
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Effect {
    /// Write a new record; refused if the account is already occupied.
    Mint { owner: OwnerTag, metadata: Vec<u8> },
    /// Replace the owner; refused unless `signer` matches.
    Transfer { signer: OwnerTag, new_owner: OwnerTag },
    /// Empty the account; refused unless `signer` matches.
    Burn { signer: OwnerTag },
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Minted {
    pub token_id: TokenId,
}
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Transferred {
    pub token_id: TokenId,
}
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Burned {
    pub token_id: TokenId,
}

impl Minted {
    pub const SELECTOR_NAME: &str = "lez_nft::Minted";
}
impl Transferred {
    pub const SELECTOR_NAME: &str = "lez_nft::Transferred";
}
impl Burned {
    pub const SELECTOR_NAME: &str = "lez_nft::Burned";
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use risc0_zkvm::sha::{Impl, Sha256 as _};
    Impl::hash_bytes(bytes)
        .as_bytes()
        .try_into()
        .expect("SHA-256 output is 32 bytes")
}

pub fn event_selector(selector_name: &str) -> [u8; 8] {
    sha256(selector_name.as_bytes())[..8]
        .try_into()
        .expect("slice of 8")
}

fn event<E: BorshSerialize>(selector_name: &str, data: &E) -> ProgramEvent {
    ProgramEvent {
        selector: event_selector(selector_name),
        data: borsh::to_vec(data).expect("borsh infallible"),
    }
}

fn token_seed(token_id: &TokenId) -> PdaSeed {
    let mut bytes = Vec::with_capacity(TOKEN_SEED_DOMAIN.len() + 32);
    bytes.extend_from_slice(TOKEN_SEED_DOMAIN);
    bytes.extend_from_slice(token_id);
    PdaSeed::new(sha256(&bytes))
}

/// The on-chain account that stores the record for `token_id` under `program`.
#[must_use]
pub fn token_address(program: &AccountId, token_id: &TokenId) -> AccountId {
    AccountId::for_public_pda(program, &token_seed(token_id))
}

/// The tag that binds `account` to `token_id` without revealing either from
/// the tag alone.
#[must_use]
pub fn owner_tag(token_id: &TokenId, account: &AccountId) -> OwnerTag {
    let mut bytes = Vec::with_capacity(OWNER_TAG_DOMAIN.len() + 64);
    bytes.extend_from_slice(OWNER_TAG_DOMAIN);
    bytes.extend_from_slice(token_id);
    bytes.extend_from_slice(account.value());
    sha256(&bytes)
}

fn require_signer(account: &AccountMeta) {
    assert!(account.is_authorized, "the account must sign");
}

fn require_token_address(account: &AccountMeta, program: &AccountId, token_id: &TokenId) {
    assert!(
        account.account_id == token_address(program, token_id),
        "the token account does not match the token id"
    );
}

#[must_use]
pub fn plan(input: &PlanInput, instruction: Instruction) -> Plan {
    let mut plan = Plan::new(input);

    match instruction {
        Instruction::Mint { token_id, metadata } => {
            assert!(
                metadata.len() <= MAX_METADATA_LEN,
                "metadata exceeds {MAX_METADATA_LEN} bytes"
            );
            let [token, minter]: &[AccountMeta; 2] =
                input.accounts.as_slice().try_into().expect("expected 2 accounts: [token, minter]");
            require_token_address(token, &input.self_account_id, &token_id);
            require_signer(minter);
            let owner = owner_tag(&token_id, &minter.account_id);
            plan.event(event(Minted::SELECTOR_NAME, &Minted { token_id }));
            plan.effect(token, &Effect::Mint { owner, metadata });
        }
        Instruction::Transfer { token_id, new_owner } => {
            let [token, owner]: &[AccountMeta; 2] =
                input.accounts.as_slice().try_into().expect("expected 2 accounts: [token, owner]");
            require_token_address(token, &input.self_account_id, &token_id);
            require_signer(owner);
            plan.event(event(Transferred::SELECTOR_NAME, &Transferred { token_id }));
            plan.effect(
                token,
                &Effect::Transfer {
                    signer: owner_tag(&token_id, &owner.account_id),
                    new_owner,
                },
            );
        }
        Instruction::Burn { token_id } => {
            let [token, owner]: &[AccountMeta; 2] =
                input.accounts.as_slice().try_into().expect("expected 2 accounts: [token, owner]");
            require_token_address(token, &input.self_account_id, &token_id);
            require_signer(owner);
            plan.event(event(Burned::SELECTOR_NAME, &Burned { token_id }));
            plan.effect(
                token,
                &Effect::Burn {
                    signer: owner_tag(&token_id, &owner.account_id),
                },
            );
        }
    }
    plan
}

fn load_owned(pre_data: &[u8], signer: &OwnerTag) -> NftRecord {
    assert!(!pre_data.is_empty(), "token does not exist");
    let record: NftRecord = borsh::from_slice(pre_data).expect("a token account holds a valid record");
    assert!(record.owner == *signer, "signer does not own this token");
    record
}

#[must_use]
pub fn apply(effect: Effect, pre_data: &[u8]) -> Option<Vec<u8>> {
    match effect {
        Effect::Mint { owner, metadata } => {
            assert!(pre_data.is_empty(), "token id already minted");
            Some(borsh::to_vec(&NftRecord { version: VERSION, owner, metadata }).expect("borsh infallible"))
        }
        Effect::Transfer { signer, new_owner } => {
            let mut record = load_owned(pre_data, &signer);
            record.owner = new_owner;
            Some(borsh::to_vec(&record).expect("borsh infallible"))
        }
        Effect::Burn { signer } => {
            load_owned(pre_data, &signer);
            Some(Vec::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: AccountId = AccountId::new([7; 32]);
    const ALICE: AccountId = AccountId::new([1; 32]);
    const BOB: AccountId = AccountId::new([2; 32]);
    const TOKEN_A: TokenId = [0xAA; 32];
    const TOKEN_B: TokenId = [0xBB; 32];

    fn meta(account_id: AccountId, is_authorized: bool) -> AccountMeta {
        AccountMeta::new(account_id, is_authorized, PROGRAM)
    }

    fn input(accounts: Vec<AccountMeta>, instruction: &Instruction) -> PlanInput {
        PlanInput {
            self_account_id: PROGRAM,
            caller_account_id: None,
            accounts,
            instruction_data: borsh::to_vec(instruction).expect("serializes"),
        }
    }

    fn run_plan(accounts: Vec<AccountMeta>, instruction: Instruction) -> Vec<(AccountId, Effect)> {
        plan(&input(accounts, &instruction), instruction)
            .output()
            .effects
            .iter()
            .map(|e| {
                (
                    e.selector.account_id,
                    borsh::from_slice(&e.data).expect("decodes"),
                )
            })
            .collect()
    }

    #[derive(Default)]
    struct Chain {
        shards: std::collections::BTreeMap<AccountId, Vec<u8>>,
    }

    impl Chain {
        fn run(&mut self, accounts: Vec<AccountMeta>, instruction: Instruction) {
            let mut next = self.shards.clone();
            for (account, effect) in run_plan(accounts, instruction) {
                let before = next.get(&account).cloned().unwrap_or_default();
                if let Some(after) = apply(effect, &before) {
                    next.insert(account, after);
                }
            }
            self.shards = next;
        }

        fn record(&self, token_id: &TokenId) -> Option<NftRecord> {
            let data = self.shards.get(&token_address(&PROGRAM, token_id))?;
            (!data.is_empty()).then(|| borsh::from_slice(data).expect("valid record"))
        }

        fn mint(&mut self, token_id: TokenId, minter: AccountId, metadata: &[u8]) {
            self.run(
                vec![meta(token_address(&PROGRAM, &token_id), false), meta(minter, true)],
                Instruction::Mint { token_id, metadata: metadata.to_vec() },
            );
        }
    }

    #[test]
    fn mint_creates_a_record_owned_by_the_minter() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"ipfs://abc");
        assert_eq!(
            chain.record(&TOKEN_A),
            Some(NftRecord {
                version: VERSION,
                owner: owner_tag(&TOKEN_A, &ALICE),
                metadata: b"ipfs://abc".to_vec(),
            })
        );
    }

    #[test]
    #[should_panic(expected = "token id already minted")]
    fn cannot_mint_the_same_token_twice() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"first");
        chain.mint(TOKEN_A, BOB, b"second");
    }

    #[test]
    fn transfer_changes_the_owner() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"data");
        chain.run(
            vec![meta(token_address(&PROGRAM, &TOKEN_A), false), meta(ALICE, true)],
            Instruction::Transfer {
                token_id: TOKEN_A,
                new_owner: owner_tag(&TOKEN_A, &BOB),
            },
        );
        assert_eq!(chain.record(&TOKEN_A).expect("exists").owner, owner_tag(&TOKEN_A, &BOB));
    }

    #[test]
    #[should_panic(expected = "signer does not own this token")]
    fn non_owner_cannot_transfer() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"data");
        chain.run(
            vec![meta(token_address(&PROGRAM, &TOKEN_A), false), meta(BOB, true)],
            Instruction::Transfer {
                token_id: TOKEN_A,
                new_owner: owner_tag(&TOKEN_A, &BOB),
            },
        );
    }

    #[test]
    fn burn_removes_the_record() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"data");
        chain.run(
            vec![meta(token_address(&PROGRAM, &TOKEN_A), false), meta(ALICE, true)],
            Instruction::Burn { token_id: TOKEN_A },
        );
        assert_eq!(chain.record(&TOKEN_A), None);
    }

    #[test]
    #[should_panic(expected = "signer does not own this token")]
    fn non_owner_cannot_burn() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"data");
        chain.run(
            vec![meta(token_address(&PROGRAM, &TOKEN_A), false), meta(BOB, true)],
            Instruction::Burn { token_id: TOKEN_A },
        );
    }

    #[test]
    #[should_panic(expected = "token does not exist")]
    fn cannot_burn_unminted_token() {
        let mut chain = Chain::default();
        chain.run(
            vec![meta(token_address(&PROGRAM, &TOKEN_A), false), meta(ALICE, true)],
            Instruction::Burn { token_id: TOKEN_A },
        );
    }

    #[test]
    fn two_tokens_are_independent() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"a");
        chain.mint(TOKEN_B, BOB, b"b");
        chain.run(
            vec![meta(token_address(&PROGRAM, &TOKEN_A), false), meta(ALICE, true)],
            Instruction::Burn { token_id: TOKEN_A },
        );
        assert_eq!(chain.record(&TOKEN_B).expect("still exists").metadata, b"b");
    }

    #[test]
    fn owner_tags_differ_across_tokens_for_the_same_account() {
        assert_ne!(owner_tag(&TOKEN_A, &ALICE), owner_tag(&TOKEN_B, &ALICE));
    }

    #[test]
    #[should_panic(expected = "metadata exceeds")]
    fn oversized_metadata_is_refused() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, &vec![0u8; MAX_METADATA_LEN + 1]);
    }

    #[test]
    #[should_panic(expected = "the token account does not match the token id")]
    fn wrong_token_account_is_refused() {
        let mut chain = Chain::default();
        chain.run(
            vec![meta(token_address(&PROGRAM, &TOKEN_B), false), meta(ALICE, true)],
            Instruction::Mint { token_id: TOKEN_A, metadata: vec![] },
        );
    }
}
