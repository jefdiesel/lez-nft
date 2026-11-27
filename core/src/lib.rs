//! LEZ NFT program v2: non-fungible tokens and collections on the Logos
//! Execution Zone (v0.3).
//!
//! A token is a record in a PDA derived from the program and its 32-byte token
//! id. Its owner is an `OwnerTag`, `SHA256(domain ‖ token_id ‖ account)`, so
//! holding many tokens never links them on chain and a private holder never
//! appears in the clear. Anyone who knows an account can still check whether it
//! holds a given token; a wallet finds its own tokens that way.
//!
//! A collection is a record that sells up to `supply` tokens at `price` (native
//! token base units), or for free. The price goes to the payee: a public
//! account, or a private one's receiving keys. A private payee is paid at a new
//! private account under those keys each time, whose identifier the buyer picks
//! and the program checks, so the payee's wallet finds each payment on its next
//! private sync and nobody else learns where the money went. Its tokens are
//! minted in order: serial `n` has the id `SHA256(domain ‖ collection_id ‖ n)`.
//!
//! A one-off token carries its own content. The content is opaque bytes (JSON
//! by convention) or, when `sealed` is set, ciphertext only the holders of the
//! sealed key can read. Sealing happens off chain (see the CLI); the program
//! only stores the bytes, and lets the owner replace `sealed` on transfer so
//! the new owner can read it too.
//!
//! Instructions: `CreateCollection`, `MintFromCollection`, `Mint`, `Transfer`,
//! `Burn`.

use borsh::{BorshDeserialize, BorshSerialize};
use lee_core::{
    Identifier, NullifierPublicKey,
    account::{AccountId, ProgramShardSelector},
    encryption::ViewingPublicKey,
    native_token::{self, NATIVE_TOKEN_PROGRAM_ID},
    program::{AccountMeta, ChainedCall, PdaSeed, Plan, PlanInput, ProgramEvent},
};

pub const VERSION: u8 = 2;
pub const MAX_CONTENT_LEN: usize = 10 * 1024;
pub const MAX_SEALED_LEN: usize = 8 * 1024;
pub const MAX_SUPPLY: u32 = 1_000_000;
/// Bytes in a private account's viewing public key (ML-KEM-768).
pub const VPK_LEN: usize = 1184;

const TOKEN_SEED_DOMAIN: &[u8] = b"lez-nft/v2/token/";
const COLLECTION_SEED_DOMAIN: &[u8] = b"lez-nft/v2/collection/";
const SERIAL_DOMAIN: &[u8] = b"lez-nft/v2/serial/";
const OWNER_TAG_DOMAIN: &[u8] = b"lez-nft/v2/owner";
const CREATOR_TAG_DOMAIN: &[u8] = b"lez-nft/v2/creator";

pub type TokenId = [u8; 32];
pub type CollectionId = [u8; 32];
pub type OwnerTag = [u8; 32];

/// Who a collection's sales pay.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Payee {
    Public(AccountId),
    /// A private account's receiving keys: each payment makes a new private
    /// account under them.
    Private { npk: [u8; 32], vpk: Vec<u8> },
}

impl Payee {
    /// The account a payment with `identifier` goes to: the public account, or
    /// the private account under the keys with that identifier.
    #[must_use]
    pub fn account(&self, identifier: Option<[u8; 32]>) -> AccountId {
        match self {
            Self::Public(account) => *account,
            Self::Private { npk, vpk } => {
                let identifier = identifier.expect("a private payee is paid at an identifier the buyer picks");
                // Built through its borsh form: the key's constructor is host-only.
                let vpk: ViewingPublicKey =
                    borsh::from_slice(&borsh::to_vec(vpk).expect("borsh infallible")).expect("a viewing key decodes");
                AccountId::for_regular_private_account(&NullifierPublicKey(*npk), &vpk, Identifier::new(identifier))
            }
        }
    }

    fn hash(&self) -> [u8; 32] {
        sha256(&borsh::to_vec(self).expect("borsh infallible"))
    }
}

/// A minted token.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct NftRecord {
    pub version: u8,
    pub token_id: TokenId,
    pub owner: OwnerTag,
    /// The collection it was minted from, and its serial (from 1); `None` for
    /// a one-off.
    pub collection: Option<(CollectionId, u32)>,
    /// The token's own content. Empty for a collection token, which shows its
    /// collection's.
    pub content: Vec<u8>,
    /// The content key, sealed to whoever may read `content`. Empty when the
    /// content is in the clear.
    pub sealed: Vec<u8>,
}

/// A collection on sale.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct CollectionRecord {
    pub version: u8,
    pub collection_id: CollectionId,
    /// The creator's tag, `SHA256(domain ‖ collection_id ‖ account)`.
    pub creator: OwnerTag,
    /// Who payments go to; `None` when the collection is free.
    pub payee: Option<Payee>,
    pub price: u128,
    pub supply: u32,
    pub minted: u32,
    /// Shared by every token in the collection: JSON by convention.
    pub content: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Instruction {
    /// Opens a collection, signed by its creator.
    /// Accounts: `[collection, creator]`.
    CreateCollection {
        collection_id: CollectionId,
        payee: Option<Payee>,
        price: u128,
        supply: u32,
        content: Vec<u8>,
    },
    /// Mints the collection's next token, serial `serial`, to the signer, or
    /// to `owner` if given. `price` and `payee` must match the collection.
    /// Accounts: free, `[collection, token, minter]`; paid, `[collection,
    /// token, payer, paid]` with the native token's shard selected on the
    /// last two, and the payer is the minter. `paid` is the public payee, or
    /// for a private payee the new account at `payee_identifier`.
    MintFromCollection {
        collection_id: CollectionId,
        serial: u32,
        price: u128,
        payee: Option<Payee>,
        payee_identifier: Option<[u8; 32]>,
        owner: Option<OwnerTag>,
    },
    /// Mints a one-off token to the signer, or to `owner` if given.
    /// Accounts: `[token, minter]`.
    Mint {
        token_id: TokenId,
        owner: Option<OwnerTag>,
        content: Vec<u8>,
        sealed: Vec<u8>,
    },
    /// Gives a token to a new owner. `sealed`, if given, replaces the sealed
    /// content key, so the new owner can read sealed content.
    /// Accounts: `[token, owner]`.
    Transfer {
        token_id: TokenId,
        new_owner: OwnerTag,
        sealed: Option<Vec<u8>>,
    },
    /// Destroys a token. Accounts: `[token, owner]`.
    Burn { token_id: TokenId },
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Effect {
    /// Writes a new collection; refused if the account is occupied.
    CreateCollection(CollectionRecord),
    /// Counts one more token sold; refused unless it is the next serial, the
    /// collection is not sold out, and the price and payee (by hash) match.
    Sell {
        serial: u32,
        price: u128,
        payee: Option<[u8; 32]>,
    },
    /// Writes a new token; refused if the account is occupied.
    Mint(NftRecord),
    /// Replaces the owner; refused unless `signer` owns it.
    Transfer {
        signer: OwnerTag,
        new_owner: OwnerTag,
        sealed: Option<Vec<u8>>,
    },
    /// Empties the account; refused unless `signer` owns it.
    Burn { signer: OwnerTag },
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct CollectionCreated {
    pub collection_id: CollectionId,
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

impl CollectionCreated {
    pub const SELECTOR_NAME: &str = "lez_nft::CollectionCreated";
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

fn hash_parts(parts: &[&[u8]]) -> [u8; 32] {
    sha256(&parts.concat())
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

/// The on-chain account that stores the record for `token_id` under `program`.
#[must_use]
pub fn token_address(program: &AccountId, token_id: &TokenId) -> AccountId {
    AccountId::for_public_pda(program, &PdaSeed::new(hash_parts(&[TOKEN_SEED_DOMAIN, token_id])))
}

/// The on-chain account that stores `collection_id` under `program`.
#[must_use]
pub fn collection_address(program: &AccountId, collection_id: &CollectionId) -> AccountId {
    AccountId::for_public_pda(
        program,
        &PdaSeed::new(hash_parts(&[COLLECTION_SEED_DOMAIN, collection_id])),
    )
}

/// The token id of serial `serial` (from 1) in `collection_id`.
#[must_use]
pub fn serial_token_id(collection_id: &CollectionId, serial: u32) -> TokenId {
    hash_parts(&[SERIAL_DOMAIN, collection_id, &serial.to_le_bytes()])
}

/// The tag that binds `account` to `token_id` without revealing either from
/// the tag alone.
#[must_use]
pub fn owner_tag(token_id: &TokenId, account: &AccountId) -> OwnerTag {
    hash_parts(&[OWNER_TAG_DOMAIN, token_id, account.value()])
}

/// The tag that binds `account` to the collection it created.
#[must_use]
pub fn creator_tag(collection_id: &CollectionId, account: &AccountId) -> OwnerTag {
    hash_parts(&[CREATOR_TAG_DOMAIN, collection_id, account.value()])
}

fn require_signer(account: &AccountMeta) {
    assert!(account.is_authorized, "the account must sign");
}

fn require_address(account: &AccountMeta, expected: AccountId, what: &str) {
    assert!(account.account_id == expected, "the {what} account does not match its id");
}

fn check_content(content: &[u8], sealed: &[u8]) {
    assert!(content.len() <= MAX_CONTENT_LEN, "content exceeds {MAX_CONTENT_LEN} bytes");
    assert!(sealed.len() <= MAX_SEALED_LEN, "sealed key exceeds {MAX_SEALED_LEN} bytes");
}

#[must_use]
pub fn plan(input: &PlanInput, instruction: Instruction) -> Plan {
    let mut plan = Plan::new(input);
    let program = &input.self_account_id;

    match instruction {
        Instruction::CreateCollection { collection_id, payee, price, supply, content } => {
            check_content(&content, &[]);
            assert!((1..=MAX_SUPPLY).contains(&supply), "supply must be 1 to {MAX_SUPPLY}");
            assert!(
                (price == 0) == payee.is_none(),
                "a priced collection needs a payee, and a free one none"
            );
            if let Some(Payee::Private { vpk, .. }) = &payee {
                assert!(vpk.len() == VPK_LEN, "a viewing key is {VPK_LEN} bytes");
            }
            let [collection, creator]: &[AccountMeta; 2] = input
                .accounts
                .as_slice()
                .try_into()
                .expect("expected 2 accounts: [collection, creator]");
            require_address(collection, collection_address(program, &collection_id), "collection");
            require_signer(creator);
            plan.event(event(CollectionCreated::SELECTOR_NAME, &CollectionCreated { collection_id }));
            plan.effect(
                collection,
                &Effect::CreateCollection(CollectionRecord {
                    version: VERSION,
                    collection_id,
                    creator: creator_tag(&collection_id, &creator.account_id),
                    payee,
                    price,
                    supply,
                    minted: 0,
                    content,
                }),
            );
        }
        Instruction::MintFromCollection { collection_id, serial, price, payee, payee_identifier, owner } => {
            let (collection, token, minter) = match (input.accounts.as_slice(), price) {
                ([collection, token, minter], 0) => (collection, token, minter),
                ([collection, token, payer, to], 1..) => {
                    assert!(
                        payer.program_account_id == NATIVE_TOKEN_PROGRAM_ID
                            && to.program_account_id == NATIVE_TOKEN_PROGRAM_ID,
                        "the payer and payee accounts must select the native token's shard"
                    );
                    let payee = payee.as_ref().expect("a paid mint names the payee");
                    assert!(to.account_id == payee.account(payee_identifier), "the payee account does not match");
                    plan.call(ChainedCall::new(
                        NATIVE_TOKEN_PROGRAM_ID,
                        vec![
                            ProgramShardSelector::native_balance(payer.account_id),
                            ProgramShardSelector::native_balance(to.account_id),
                        ],
                        &native_token::Instruction::Transfer { amount: price },
                    ));
                    (collection, token, payer)
                }
                _ => panic!(
                    "expected [collection, token, minter] for a free mint, [collection, token, payer, payee] for a paid one"
                ),
            };
            require_address(collection, collection_address(program, &collection_id), "collection");
            let token_id = serial_token_id(&collection_id, serial);
            require_address(token, token_address(program, &token_id), "token");
            require_signer(minter);
            plan.event(event(Minted::SELECTOR_NAME, &Minted { token_id }));
            plan.effect(collection, &Effect::Sell { serial, price, payee: payee.as_ref().map(Payee::hash) });
            plan.effect(
                token,
                &Effect::Mint(NftRecord {
                    version: VERSION,
                    token_id,
                    owner: owner.unwrap_or_else(|| owner_tag(&token_id, &minter.account_id)),
                    collection: Some((collection_id, serial)),
                    content: Vec::new(),
                    sealed: Vec::new(),
                }),
            );
        }
        Instruction::Mint { token_id, owner, content, sealed } => {
            check_content(&content, &sealed);
            let [token, minter]: &[AccountMeta; 2] =
                input.accounts.as_slice().try_into().expect("expected 2 accounts: [token, minter]");
            require_address(token, token_address(program, &token_id), "token");
            require_signer(minter);
            plan.event(event(Minted::SELECTOR_NAME, &Minted { token_id }));
            plan.effect(
                token,
                &Effect::Mint(NftRecord {
                    version: VERSION,
                    token_id,
                    owner: owner.unwrap_or_else(|| owner_tag(&token_id, &minter.account_id)),
                    collection: None,
                    content,
                    sealed,
                }),
            );
        }
        Instruction::Transfer { token_id, new_owner, sealed } => {
            if let Some(sealed) = &sealed {
                check_content(&[], sealed);
            }
            let [token, owner]: &[AccountMeta; 2] =
                input.accounts.as_slice().try_into().expect("expected 2 accounts: [token, owner]");
            require_address(token, token_address(program, &token_id), "token");
            require_signer(owner);
            plan.event(event(Transferred::SELECTOR_NAME, &Transferred { token_id }));
            plan.effect(
                token,
                &Effect::Transfer {
                    signer: owner_tag(&token_id, &owner.account_id),
                    new_owner,
                    sealed,
                },
            );
        }
        Instruction::Burn { token_id } => {
            let [token, owner]: &[AccountMeta; 2] =
                input.accounts.as_slice().try_into().expect("expected 2 accounts: [token, owner]");
            require_address(token, token_address(program, &token_id), "token");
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

fn encode<T: BorshSerialize>(value: &T) -> Option<Vec<u8>> {
    Some(borsh::to_vec(value).expect("borsh infallible"))
}

#[must_use]
pub fn apply(effect: Effect, pre_data: &[u8]) -> Option<Vec<u8>> {
    match effect {
        Effect::CreateCollection(record) => {
            assert!(pre_data.is_empty(), "collection id already taken");
            encode(&record)
        }
        Effect::Sell { serial, price, payee } => {
            assert!(!pre_data.is_empty(), "collection does not exist");
            let mut record: CollectionRecord =
                borsh::from_slice(pre_data).expect("a collection account holds a valid record");
            assert!(record.minted < record.supply, "collection is sold out");
            assert!(
                serial == record.minted + 1,
                "serial {serial} is not the next one ({}); someone minted first, try again",
                record.minted + 1
            );
            assert!(
                price == record.price && payee == record.payee.as_ref().map(Payee::hash),
                "price or payee does not match the collection"
            );
            record.minted = serial;
            encode(&record)
        }
        Effect::Mint(record) => {
            assert!(pre_data.is_empty(), "token id already minted");
            encode(&record)
        }
        Effect::Transfer { signer, new_owner, sealed } => {
            let mut record = load_owned(pre_data, &signer);
            record.owner = new_owner;
            if let Some(sealed) = sealed {
                record.sealed = sealed;
            }
            encode(&record)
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
    const PAYEE: AccountId = AccountId::new([3; 32]);
    const TOKEN_A: TokenId = [0xAA; 32];
    const TOKEN_B: TokenId = [0xBB; 32];
    const COLL: CollectionId = [0xCC; 32];

    fn meta(account_id: AccountId, is_authorized: bool) -> AccountMeta {
        AccountMeta::new(account_id, is_authorized, PROGRAM)
    }

    fn native(account_id: AccountId, is_authorized: bool) -> AccountMeta {
        AccountMeta::native_balance(account_id, is_authorized)
    }

    fn input(accounts: Vec<AccountMeta>, instruction: &Instruction) -> PlanInput {
        PlanInput {
            self_account_id: PROGRAM,
            caller_account_id: None,
            accounts,
            instruction_data: borsh::to_vec(instruction).expect("serializes"),
        }
    }

    #[derive(Default)]
    struct Chain {
        shards: std::collections::BTreeMap<AccountId, Vec<u8>>,
        /// Native transfers the plans chained: (from, to, amount).
        paid: Vec<(AccountId, AccountId, u128)>,
    }

    impl Chain {
        fn run(&mut self, accounts: Vec<AccountMeta>, instruction: Instruction) {
            let output = plan(&input(accounts, &instruction), instruction).output().clone();
            let mut next = self.shards.clone();
            for effect in &output.effects {
                let account = effect.selector.account_id;
                let before = next.get(&account).cloned().unwrap_or_default();
                let decoded: Effect = borsh::from_slice(&effect.data).expect("decodes");
                if let Some(after) = apply(decoded, &before) {
                    next.insert(account, after);
                }
            }
            for call in &output.chained_calls {
                assert!(call.program_account_id == NATIVE_TOKEN_PROGRAM_ID);
                let native_token::Instruction::Transfer { amount } =
                    borsh::from_slice(&call.instruction_data).expect("a native transfer");
                self.paid.push((call.shard_selectors[0].account_id, call.shard_selectors[1].account_id, amount));
            }
            self.shards = next;
        }

        fn record(&self, token_id: &TokenId) -> Option<NftRecord> {
            let data = self.shards.get(&token_address(&PROGRAM, token_id))?;
            (!data.is_empty()).then(|| borsh::from_slice(data).expect("valid record"))
        }

        fn collection(&self) -> CollectionRecord {
            borsh::from_slice(&self.shards[&collection_address(&PROGRAM, &COLL)]).expect("valid collection")
        }

        fn mint(&mut self, token_id: TokenId, minter: AccountId, content: &[u8]) {
            self.run(
                vec![meta(token_address(&PROGRAM, &token_id), false), meta(minter, true)],
                Instruction::Mint { token_id, owner: None, content: content.to_vec(), sealed: vec![] },
            );
        }

        fn create(&mut self, price: u128, supply: u32) {
            self.run(
                vec![meta(collection_address(&PROGRAM, &COLL), false), meta(ALICE, true)],
                Instruction::CreateCollection {
                    collection_id: COLL,
                    payee: (price > 0).then_some(Payee::Public(PAYEE)),
                    price,
                    supply,
                    content: b"{\"name\":\"c\"}".to_vec(),
                },
            );
        }

        fn buy(&mut self, buyer: AccountId, serial: u32, price: u128) {
            let collection = meta(collection_address(&PROGRAM, &COLL), false);
            let token = meta(token_address(&PROGRAM, &serial_token_id(&COLL, serial)), false);
            let accounts = if price == 0 {
                vec![collection, token, meta(buyer, true)]
            } else {
                vec![collection, token, native(buyer, true), native(PAYEE, false)]
            };
            self.run(
                accounts,
                Instruction::MintFromCollection {
                    collection_id: COLL,
                    serial,
                    price,
                    payee: (price > 0).then_some(Payee::Public(PAYEE)),
                    payee_identifier: None,
                    owner: None,
                },
            );
        }
    }

    #[test]
    fn mint_creates_a_record_owned_by_the_minter() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"{}");
        assert_eq!(
            chain.record(&TOKEN_A),
            Some(NftRecord {
                version: VERSION,
                token_id: TOKEN_A,
                owner: owner_tag(&TOKEN_A, &ALICE),
                collection: None,
                content: b"{}".to_vec(),
                sealed: vec![],
            })
        );
    }

    #[test]
    fn mint_can_go_to_another_owner() {
        let mut chain = Chain::default();
        chain.run(
            vec![meta(token_address(&PROGRAM, &TOKEN_A), false), meta(ALICE, true)],
            Instruction::Mint {
                token_id: TOKEN_A,
                owner: Some(owner_tag(&TOKEN_A, &BOB)),
                content: vec![],
                sealed: b"key".to_vec(),
            },
        );
        let record = chain.record(&TOKEN_A).expect("exists");
        assert_eq!(record.owner, owner_tag(&TOKEN_A, &BOB));
        assert_eq!(record.sealed, b"key");
    }

    #[test]
    #[should_panic(expected = "token id already minted")]
    fn cannot_mint_the_same_token_twice() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"first");
        chain.mint(TOKEN_A, BOB, b"second");
    }

    #[test]
    #[should_panic(expected = "the account must sign")]
    fn mint_needs_a_signature() {
        let mut chain = Chain::default();
        chain.run(
            vec![meta(token_address(&PROGRAM, &TOKEN_A), false), meta(ALICE, false)],
            Instruction::Mint { token_id: TOKEN_A, owner: None, content: vec![], sealed: vec![] },
        );
    }

    #[test]
    fn transfer_changes_the_owner_and_can_reseal() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"data");
        chain.run(
            vec![meta(token_address(&PROGRAM, &TOKEN_A), false), meta(ALICE, true)],
            Instruction::Transfer {
                token_id: TOKEN_A,
                new_owner: owner_tag(&TOKEN_A, &BOB),
                sealed: Some(b"for bob".to_vec()),
            },
        );
        let record = chain.record(&TOKEN_A).expect("exists");
        assert_eq!(record.owner, owner_tag(&TOKEN_A, &BOB));
        assert_eq!(record.sealed, b"for bob");
        assert_eq!(record.content, b"data");
    }

    #[test]
    #[should_panic(expected = "signer does not own this token")]
    fn non_owner_cannot_transfer() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"data");
        chain.run(
            vec![meta(token_address(&PROGRAM, &TOKEN_A), false), meta(BOB, true)],
            Instruction::Transfer { token_id: TOKEN_A, new_owner: owner_tag(&TOKEN_A, &BOB), sealed: None },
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
        assert_eq!(chain.record(&TOKEN_B).expect("still exists").content, b"b");
    }

    #[test]
    fn owner_tags_differ_across_tokens_for_the_same_account() {
        assert_ne!(owner_tag(&TOKEN_A, &ALICE), owner_tag(&TOKEN_B, &ALICE));
    }

    #[test]
    #[should_panic(expected = "content exceeds")]
    fn oversized_content_is_refused() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, &vec![0u8; MAX_CONTENT_LEN + 1]);
    }

    #[test]
    #[should_panic(expected = "the token account does not match its id")]
    fn wrong_token_account_is_refused() {
        let mut chain = Chain::default();
        chain.run(
            vec![meta(token_address(&PROGRAM, &TOKEN_B), false), meta(ALICE, true)],
            Instruction::Mint { token_id: TOKEN_A, owner: None, content: vec![], sealed: vec![] },
        );
    }

    #[test]
    fn a_paid_collection_sells_in_order_and_pays_the_payee() {
        let mut chain = Chain::default();
        chain.create(500, 2);
        chain.buy(BOB, 1, 500);
        chain.buy(ALICE, 2, 500);
        assert_eq!(chain.collection().minted, 2);
        assert_eq!(chain.paid, vec![(BOB, PAYEE, 500), (ALICE, PAYEE, 500)]);
        let first = chain.record(&serial_token_id(&COLL, 1)).expect("minted");
        assert_eq!(first.owner, owner_tag(&first.token_id, &BOB));
        assert_eq!(first.collection, Some((COLL, 1)));
        assert_eq!(chain.collection().creator, creator_tag(&COLL, &ALICE));
    }

    #[test]
    fn a_free_collection_charges_nothing() {
        let mut chain = Chain::default();
        chain.create(0, 1);
        chain.buy(BOB, 1, 0);
        assert!(chain.paid.is_empty());
        assert_eq!(chain.collection().minted, 1);
    }

    #[test]
    #[should_panic(expected = "collection is sold out")]
    fn a_collection_cannot_oversell() {
        let mut chain = Chain::default();
        chain.create(0, 1);
        chain.buy(BOB, 1, 0);
        chain.buy(BOB, 2, 0);
    }

    #[test]
    #[should_panic(expected = "is not the next one")]
    fn serials_cannot_be_skipped() {
        let mut chain = Chain::default();
        chain.create(0, 5);
        chain.buy(BOB, 2, 0);
    }

    #[test]
    #[should_panic(expected = "price or payee does not match")]
    fn underpaying_is_refused() {
        let mut chain = Chain::default();
        chain.create(500, 5);
        chain.buy(BOB, 1, 1);
    }

    #[test]
    #[should_panic(expected = "price or payee does not match")]
    fn a_free_mint_of_a_paid_collection_is_refused() {
        let mut chain = Chain::default();
        chain.create(500, 5);
        chain.buy(BOB, 1, 0);
    }

    #[test]
    #[should_panic(expected = "the payee account does not match")]
    fn paying_someone_else_is_refused() {
        let mut chain = Chain::default();
        chain.create(500, 5);
        chain.run(
            vec![
                meta(collection_address(&PROGRAM, &COLL), false),
                meta(token_address(&PROGRAM, &serial_token_id(&COLL, 1)), false),
                native(BOB, true),
                native(ALICE, false),
            ],
            Instruction::MintFromCollection {
                collection_id: COLL,
                serial: 1,
                price: 500,
                payee: Some(Payee::Public(PAYEE)),
                payee_identifier: None,
                owner: None,
            },
        );
    }

    fn private_payee() -> Payee {
        Payee::Private { npk: [9; 32], vpk: vec![5; VPK_LEN] }
    }

    fn buy_private(chain: &mut Chain, payee: &Payee, paid: AccountId, identifier: [u8; 32]) {
        chain.run(
            vec![
                meta(collection_address(&PROGRAM, &COLL), false),
                meta(token_address(&PROGRAM, &serial_token_id(&COLL, 1)), false),
                native(BOB, true),
                native(paid, false),
            ],
            Instruction::MintFromCollection {
                collection_id: COLL,
                serial: 1,
                price: 500,
                payee: Some(payee.clone()),
                payee_identifier: Some(identifier),
                owner: None,
            },
        );
    }

    fn create_private(chain: &mut Chain) {
        chain.run(
            vec![meta(collection_address(&PROGRAM, &COLL), false), meta(ALICE, true)],
            Instruction::CreateCollection {
                collection_id: COLL,
                payee: Some(private_payee()),
                price: 500,
                supply: 3,
                content: vec![],
            },
        );
    }

    #[test]
    fn a_private_payee_is_paid_at_the_account_its_keys_and_identifier_give() {
        let mut chain = Chain::default();
        create_private(&mut chain);
        let payee = private_payee();
        let paid = payee.account(Some([4; 32]));
        buy_private(&mut chain, &payee, paid, [4; 32]);
        assert_eq!(chain.paid, vec![(BOB, paid, 500)]);
        assert_ne!(paid, payee.account(Some([5; 32])), "each identifier is its own account");
    }

    #[test]
    #[should_panic(expected = "the payee account does not match")]
    fn a_private_payee_cannot_be_swapped_for_another_account() {
        let mut chain = Chain::default();
        create_private(&mut chain);
        buy_private(&mut chain, &private_payee(), BOB, [4; 32]);
    }

    #[test]
    #[should_panic(expected = "price or payee does not match")]
    fn a_private_payee_cannot_be_swapped_for_other_keys() {
        let mut chain = Chain::default();
        create_private(&mut chain);
        let other = Payee::Private { npk: [8; 32], vpk: vec![5; VPK_LEN] };
        let paid = other.account(Some([4; 32]));
        buy_private(&mut chain, &other, paid, [4; 32]);
    }

    #[test]
    #[should_panic(expected = "collection id already taken")]
    fn a_collection_id_is_taken_once() {
        let mut chain = Chain::default();
        chain.create(0, 1);
        chain.create(0, 1);
    }

    #[test]
    #[should_panic(expected = "a priced collection needs a payee")]
    fn a_priced_collection_needs_a_payee() {
        let mut chain = Chain::default();
        chain.run(
            vec![meta(collection_address(&PROGRAM, &COLL), false), meta(ALICE, true)],
            Instruction::CreateCollection { collection_id: COLL, payee: None, price: 5, supply: 1, content: vec![] },
        );
    }

    #[test]
    #[should_panic(expected = "supply must be")]
    fn zero_supply_is_refused() {
        let mut chain = Chain::default();
        chain.create(0, 0);
    }
}
