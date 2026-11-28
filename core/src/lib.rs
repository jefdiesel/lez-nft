//! LEZ NFT program v3: non-fungible tokens, collections, LP-0001 shielded
//! private deeds, and authority-linked tokens (for LNS names) on the Logos
//! Execution Zone (v0.4.0 actor model).
//!
//! ## Token ownership and privacy
//!
//! Each token lives in a public PDA derived from the program and its 32-byte
//! `token_id` (`lez-nft/v3/token/`). By default its owner is an unlinkable
//! 32-byte `OwnerTag`:
//! - Unlinked tokens: `SHA-256("lez-nft/v3/owner" || token_id || account)`
//! - Linked tokens:   `SHA-256("logos-names/v5/owner" || linked.target || account)`
//!
//! Using the exact same `OwnerTag` formula on linked tokens keeps `NameRecord.owner`
//! and `NftRecord.owner` byte-for-byte identical so split ownership is impossible
//! and private holders never reveal their `AccountId` across the circuit boundary.
//!
//! Any token holder may optionally shield a token into a private PDA
//! (`for_private_pda(NFT_PROGRAM, SHA-256("lez-nft/v3/deed/" || token_id), npk, vpk)`)
//! holding a `PrivateDeed` readable via `Message::ReadState` (for LP-0001
//! zero-knowledge collection-membership proofs). While shielded, transfers and
//! direct burns are refused until unshielded.
//!
//! ## Linked tokens (LNS lockstep)
//!
//! A token with `linked: Some(LinkedAuthority { program, authority_actor, target, record_actor })`
//! moves in single-transaction atomic lockstep with its linked registry:
//! - **Registry → NFT:** `linked.authority_actor` (under `linked.program`) sends
//!   `Message::AuthoritySync(AuthorityOp::*)` (`Mint`, `Transfer`, `Burn`,
//!   `SetExpiry`, `Shield`, `Unshield`, `RefreshShielded`, `SetFrozen`). No callback
//!   is sent back to the registry.
//! - **NFT → Registry:** the holder sends `Message::Instruction(Instruction::Transfer)`
//!   to `(signer, NFT_PROGRAM)` with `now: Some(now)` and `linked_target: Some(linked.target)`.
//!   The token PDA checks ownership, `!shielded`, `!frozen`, and `now < record.expires`,
//!   bounds the transaction timestamp window to `[now, now + TIME_WINDOW_MS)`, updates
//!   `record.owner`, and sends `RegistryTransferHook` (`names_core::Message::NftTransferHook`,
//!   tag `3`) to `(linked.record_actor, linked.program)`. No callback is sent back.
//! - Direct `Burn`, `Shield`, and `Unshield` instructions are refused on linked tokens;
//!   those lifecycle actions are authority-only via `AuthoritySync`.

use borsh::{BorshDeserialize, BorshSerialize};
use lee_core::{
    NullifierPublicKey,
    account::{AccountId, Actor, ActorState},
    encryption::ViewingPublicKey,
    native_token,
    program::{PdaSeed, ProgramEvent, ReceiveInput, Response, StateReply, SyncMessage},
};

pub const VERSION: u8 = 3;
pub const MAX_CONTENT_LEN: usize = 10 * 1024;
pub const MAX_SEALED_LEN: usize = 8 * 1024;
pub const MAX_SUPPLY: u32 = 1_000_000;
/// Maximum number of linked authority programs registered in [`Config`].
pub const MAX_AUTHORITIES: usize = 32;
/// Maximum number of renewable subscription terms on a gated collection.
pub const MAX_TERMS: usize = 16;
/// Bytes in a private account's viewing public key or a ticket holder key (ML-KEM-768).
pub const VPK_LEN: usize = ViewingPublicKey::LEN;
/// Bytes in a gated ticket's per-holding ML-KEM-768 public key.
pub const HOLDER_KEY_LEN: usize = VPK_LEN;
/// Default protocol fee rate on every sale and renewal (2.5% = 250 bps).
pub const DEFAULT_FEE_BPS: u16 = 250;
/// Basis-point denominator (100% = 10,000 bps).
pub const BPS_DENOMINATOR: u128 = 10_000;
/// Timestamp validity window width in milliseconds (10 minutes), matching LNS.
pub const TIME_WINDOW_MS: u64 = 10 * 60 * 1000;

/// Discriminant of `names_core::Message::NftTransferHook` (variant index 3).
pub const REGISTRY_NFT_TRANSFER_HOOK_TAG: u8 = 3;

const TOKEN_SEED_DOMAIN: &[u8] = b"lez-nft/v3/token/";
const COLLECTION_SEED_DOMAIN: &[u8] = b"lez-nft/v3/collection/";
const CONFIG_SEED_DOMAIN: &[u8] = b"lez-nft/v3/config";
const DEED_SEED_DOMAIN: &[u8] = b"lez-nft/v3/deed/";
const OFFER_SEED_DOMAIN: &[u8] = b"lez-nft/v3/offer/";
const OFFER_ID_DOMAIN: &[u8] = b"lez-nft/v3/offer-id/";
const OFFER_TOKEN_DOMAIN: &[u8] = b"lez-nft/v3/offer-token/";
const OFFER_BUYER_DOMAIN: &[u8] = b"lez-nft/v3/offer-buyer";
const HOUSE_TOKEN_DOMAIN: &[u8] = b"lez-nft/v3/house/";
const TICKET_INDEX_DOMAIN: &[u8] = b"lez-nft/v3/ticket-index/";
const SERIAL_DOMAIN: &[u8] = b"lez-nft/v3/serial/";
const OWNER_TAG_DOMAIN: &[u8] = b"lez-nft/v3/owner";
const CREATOR_TAG_DOMAIN: &[u8] = b"lez-nft/v3/creator";
const LNS_OWNER_TAG_DOMAIN: &[u8] = b"logos-names/v5/owner";
const LNS_COLLECTION_DOMAIN: &[u8] = b"logos-names/v8/collection/";
const GATE_HEAD_COMMIT_DOMAIN: &[u8] = b"lns-gate/v1/head";
const GATE_EPOCH_PREV_DOMAIN: &[u8] = b"lns-gate/v1/prev";

pub type TokenId = [u8; 32];
pub type CollectionId = [u8; 32];
pub type OfferId = [u8; 32];
pub type OwnerTag = [u8; 32];
pub type NameId = [u8; 32];

// ---------------------------------------------------------------- data types

/// Who a collection's sales pay.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Payee {
    /// 0: A public account receiving native token credits.
    Public(AccountId),
    /// 1: A private account's receiving keys. Each payment may target either
    /// the canonical regular private account or a blinded address under `opening`.
    Private { npk: [u8; 32], vpk: Vec<u8> },
}

impl Payee {
    /// The account a payment with optional blinding `opening` goes to: the
    /// public account, or the regular private account (blinded when `opening`
    /// is `Some`) under the payee's keys.
    #[must_use]
    pub fn account(&self, opening: Option<[u8; 32]>) -> AccountId {
        match self {
            Self::Public(account) => *account,
            Self::Private { npk, vpk } => {
                // Built through its borsh form: `ViewingPublicKey::from_bytes` is host-only.
                let vpk: ViewingPublicKey =
                    borsh::from_slice(&borsh::to_vec(vpk).expect("borsh infallible"))
                        .expect("a viewing key decodes");
                let account =
                    AccountId::for_regular_private_account(&NullifierPublicKey(*npk), &vpk);
                opening.map_or(account, |factor| account.blinded(&factor))
            }
        }
    }

    fn hash(&self) -> [u8; 32] {
        sha256(&to_bytes(self))
    }
}

/// Binding between an [`NftRecord`] and its authoritative registry record.
///
/// Byte-for-byte the registry's `names_core::nft::LinkedAuthority` (top-level
/// LNS names only; subnames have no NFTs).
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct LinkedAuthority {
    /// Authoritative registry program ID (e.g. LNS `names_core`).
    pub program: AccountId,
    /// The only actor of `program` that may send [`Message::AuthoritySync`]
    /// for this token (the registry's `settings_address(&program)`).
    pub authority_actor: AccountId,
    /// The name's `slot_id`: hashed into `linked_owner_tag`, and echoed back as
    /// `id` in [`RegistryTransferHook`].
    pub target: [u8; 32],
    /// Registry record PDA (`record_address(&program, &target)`) that receives
    /// [`RegistryTransferHook`] on an NFT-side transfer.
    pub record_actor: AccountId,
}

/// One authorized external program permitted to mint linked tokens via
/// [`AuthorityOp::Mint`].
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct AuthorizedProgram {
    /// Program account ID allowed to send `AuthorityOp::Mint`.
    pub program: AccountId,
    /// If `Some(cid)`, tokens minted by this program MUST carry
    /// `collection == Some((cid, _))`, and ordinary `CreateCollection` cannot
    /// claim `cid` (preventing spoofed LP-0001 collection deeds).
    pub collection_id: Option<CollectionId>,
}

/// Program-level configuration stored at [`config_address`].
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Config {
    pub version: u8,
    pub admin: AccountId,
    pub authorities: Vec<AuthorizedProgram>,
    /// LNS treasury account receiving the protocol fee on every sale and renewal.
    pub treasury: AccountId,
    /// Protocol fee rate in basis points (250 = 2.5%).
    pub fee_bps: u16,
}

/// A renewable subscription term on a gated ticket collection (e.g., 30 days or 1 year).
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Term {
    /// Term length in milliseconds (must be > 0).
    pub duration_ms: u64,
    /// Price in native token base units.
    pub price: u128,
}

/// A minted token stored at [`token_address`].
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct NftRecord {
    pub version: u8,
    pub token_id: TokenId,
    /// Unified `OwnerTag`: `linked_owner_tag(&linked.target, account)` when
    /// `linked.is_some()`, else `owner_tag(&token_id, account)`.
    pub owner: OwnerTag,
    /// The collection it was minted from and its serial (0 for authority-minted
    /// deeds and house tickets, 1..=supply for collection mints); `None` for a one-off.
    pub collection: Option<(CollectionId, u32)>,
    /// The token's own content (JSON metadata by convention, or ciphertext when
    /// `sealed` is non-empty). Empty for ordinary collection tokens.
    pub content: Vec<u8>,
    /// The content key sealed to authorized readers; empty when unsealed.
    pub sealed: Vec<u8>,
    /// Present when this token is coupled to an external authority (e.g. LNS).
    pub linked: Option<LinkedAuthority>,
    /// `true` while custody is mirrored in a private LP-0001 [`PrivateDeed`] PDA.
    pub shielded: bool,
    /// Expiry timestamp in ms (`u64::MAX` for non-expiring / permanent tokens).
    /// When `now >= expires`, transfers and resales are refused until renewed.
    pub expires: u64,
    /// Explicit authority freeze flag (independent of `expires`).
    pub frozen: bool,
    /// The private LP-0001 deed PDA while `shielded`, so a later unshield or
    /// refresh needs no account from the caller; `None` otherwise.
    pub deed_account: Option<AccountId>,
    /// Fresh ML-KEM-768 public key (1,184 bytes) for gated tickets; empty on
    /// ordinary tokens. Unlinkable to the holder's account or viewing key.
    pub holder_key: Vec<u8>,
    /// Optional resale ask price in native token base units (set by holder).
    pub ask: Option<u128>,
}

/// Private deed stored inside a private PDA (`deed_address`) for LP-0001
/// zero-knowledge collection membership proofs via [`Message::ReadState`].
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct PrivateDeed {
    pub version: u8,
    pub collection_id: CollectionId,
    pub token_id: TokenId,
    pub expires: u64,
}

/// A collection on sale, stored at [`collection_address`].
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct CollectionRecord {
    pub version: u8,
    pub collection_id: CollectionId,
    /// The creator's tag, `SHA-256(CREATOR_TAG_DOMAIN || collection_id || account)`.
    pub creator: OwnerTag,
    /// Who payments go to; `None` when the collection is free.
    pub payee: Option<Payee>,
    pub price: u128,
    pub supply: u32,
    pub minted: u32,
    /// Shared by every token in the collection: JSON by convention.
    pub content: Vec<u8>,
    /// When `true`, direct `MintFromCollection` is refused and tickets are sold
    /// via `MakeOffer` + box-office `AcceptOffer` with key handover in `sealed`.
    pub gated: bool,
    /// Subscription terms for gated collections (e.g., 30d and 1y); empty otherwise.
    pub terms: Vec<Term>,
    /// `SHA-256("lns-gate/v1/head" || K_head)` committing to the current epoch key.
    pub head_commit: [u8; 32],
    /// Monotonic epoch number corresponding to `head_commit` (0 before first publish).
    pub head_epoch: u32,
}

/// What an [`OfferRecord`] bids on.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum OfferTarget {
    /// 0: First sale of a gated collection ticket for `terms[term_index]`.
    Collection {
        collection_id: CollectionId,
        term_index: u8,
    },
    /// 1: Secondary resale of an existing gated ticket token.
    Token { token_id: TokenId },
    /// 2: Renewal of an existing ticket for `terms[term_index]`, settled by the box
    /// office like a first sale: the accept extends `expires` AND writes the newest
    /// content key, wrapped to the ticket's holder key, into `sealed` in the same
    /// transaction, so content published while it was lapsed opens at once.
    Renewal {
        collection_id: CollectionId,
        token_id: TokenId,
        term_index: u8,
    },
}

/// Serial -> token id for a gated collection's tickets, stored at
/// [`ticket_index_address`]. First-sale ticket ids are `offer_token_id(offer_id)`,
/// so this is how a publisher lists every ticket from chain state alone:
/// serials `1..=minted`, plus the house ticket at `house_ticket_token_id`.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct TicketIndex {
    pub version: u8,
    pub collection_id: CollectionId,
    pub serial: u32,
    pub token_id: TokenId,
}

/// An escrowed offer stored at [`offer_address`]. Escrowed funds sit in the
/// same public PDA's native token balance (`Actor::native_balance(offer_pda)`).
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct OfferRecord {
    pub version: u8,
    pub offer_id: OfferId,
    pub target: OfferTarget,
    pub price: u128,
    /// `OwnerTag` that will own the ticket if accepted.
    pub owner: OwnerTag,
    /// `offer_buyer_tag(&offer_id, &buyer)` used to authorize early `CancelOffer`.
    pub buyer: OwnerTag,
    /// Buyer's fresh ML-KEM-768 public key (1,184 bytes) for wrapping the content key.
    pub holder_key: Vec<u8>,
    /// Fresh public account receiving the escrowed `price` on `CancelOffer`.
    pub refund: AccountId,
    /// Timestamp (ms) after which anyone may trigger `CancelOffer` to refund to `refund`.
    pub expires_at: u64,
    /// Caller-chosen nonce for offer uniqueness.
    pub nonce: u64,
}

// ---------------------------------------------------------------- wire messages

/// Top-level message envelope handled by [`handle`].
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Message {
    /// 0: User-initiated instruction, sent as root to `(signer, NFT_PROGRAM)`.
    Instruction(Instruction),
    /// 1: Internal state-transition message, sent only from another actor of
    /// `NFT_PROGRAM`.
    Effect(Effect),
    /// 2: Authority lifecycle call, sent to `(token_pda, NFT_PROGRAM)` by a
    /// linked authority's `authority_actor` (e.g. LNS `names_core` settings).
    AuthoritySync(AuthorityOp),
    /// 3: Read-only state query (e.g. LP-0001 gate reading `PrivateDeed` at
    /// `deed_pda`); replies to `input.from` with [`StateReply`], returning any
    /// lent grant.
    ReadState,
    /// 4: Read-only holder check against `(token_pda, NFT_PROGRAM)`: succeeds
    /// iff the token exists, `record.owner == tag`, `!record.frozen`, and (when
    /// `now` is `Some(t)`) `t < record.expires` with a bounded timestamp window.
    RequireHolder { tag: OwnerTag, now: Option<u64> },
}

/// User-initiated instructions (sent wrapped in [`Message::Instruction`] to
/// `(signer, NFT_PROGRAM)`).
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Instruction {
    /// 0: Opens a collection, signed by its creator.
    /// Public actors to declare: `(collection_pda, NFT)`, `(config_pda, NFT)`.
    CreateCollection {
        collection_id: CollectionId,
        payee: Option<Payee>,
        price: u128,
        supply: u32,
        content: Vec<u8>,
        gated: bool,
        terms: Vec<Term>,
    },
    /// 1: Mints the collection's next token, serial `serial`, to the signer or
    /// `owner` (refused on gated collections). If `price > 0`, splits `fee_bps`
    /// to `treasury` and the remainder to `payee.account(payee_opening)`.
    MintFromCollection {
        collection_id: CollectionId,
        serial: u32,
        price: u128,
        payee: Option<Payee>,
        payee_opening: Option<[u8; 32]>,
        owner: Option<OwnerTag>,
        treasury: Option<AccountId>,
        fee_bps: u16,
    },
    /// 2: Mints a one-off unlinked token to the signer or `owner`.
    Mint {
        token_id: TokenId,
        owner: Option<OwnerTag>,
        content: Vec<u8>,
        sealed: Vec<u8>,
    },
    /// 3: Transfers a token to `new_owner`. The wire format is unchanged from v3
    /// (the registry's clients encode it by hand for linked transfers).
    /// - For linked tokens: `linked_target` MUST be `Some(linked.target)`,
    ///   `now` MUST be `Some(t)` with `t < record.expires`, and `(token_pda, NFT)`
    ///   synchronously notifies `(linked.record_actor, linked.program)`.
    /// - Gated tickets are refused here (they need a new holder key): use
    ///   [`Instruction::TransferTicket`].
    /// Refused if `shielded`, `frozen`, or a house ticket.
    Transfer {
        token_id: TokenId,
        new_owner: OwnerTag,
        sealed: Option<Vec<u8>>,
        now: Option<u64>,
        linked_target: Option<[u8; 32]>,
    },
    /// 4: Destroys an unlinked, unshielded, unfrozen token.
    /// Refused on linked tokens (must be burned via `AuthorityOp::Burn`).
    Burn { token_id: TokenId },
    /// 5: Shields an unlinked token into the holder's private LP-0001 deed PDA
    /// `deed_account = deed_address(NFT, token_id, npk, vpk)`.
    /// Refused on linked tokens (must go through `AuthorityOp::Shield`).
    Shield {
        token_id: TokenId,
        deed_account: AccountId,
    },
    /// 6: Unshields an unlinked token, clearing `deed_account` and unlocking
    /// transfer/burn.
    /// Refused on linked tokens (must go through `AuthorityOp::Unshield`).
    Unshield {
        token_id: TokenId,
        deed_account: AccountId,
    },
    /// 7: Initializes or updates [`Config`] at `config_address(NFT)`.
    /// On first call, `signer` must equal `admin`. Subsequent calls require
    /// `signer == existing.admin`.
    Configure {
        admin: AccountId,
        authorities: Vec<AuthorizedProgram>,
        treasury: AccountId,
        fee_bps: u16,
    },
    /// 8: Buyer escrows `price` into a new public [`OfferRecord`] PDA for either
    /// a first sale (`OfferTarget::Collection`) or a resale (`OfferTarget::Token`).
    MakeOffer {
        target: OfferTarget,
        price: u128,
        /// Optional explicit recipient owner tag; defaults to the signer's tag
        /// for `offer_token_id(&offer_id)` (first sale) or `token_id` (resale).
        owner: Option<OwnerTag>,
        holder_key: Vec<u8>,
        refund: AccountId,
        expires_at: u64,
        nonce: u64,
    },
    /// 9: Cancels an open offer and refunds the escrowed `price` to `offer.refund`.
    /// The buyer may cancel at any time (`now: None`); anyone may trigger a refund
    /// at or after `offer.expires_at` (`now: Some(t)` with `t >= expires_at`).
    CancelOffer {
        offer_id: OfferId,
        now: Option<u64>,
    },
    /// 10: Creator-only: mints the single non-transferable house ticket for a
    /// gated collection (outside serials `1..=supply`), held by the box office
    /// so it receives ring entries without holding the owner's chain seed.
    MintHouseTicket {
        collection_id: CollectionId,
        holder_key: Vec<u8>,
    },
    /// 11: Settles an escrowed offer in one transaction: box office (as creator)
    /// mints the next serial for `OfferTarget::Collection`, or current holder
    /// transfers for `OfferTarget::Token`. Writes `owner`, `holder_key`, non-empty
    /// `sealed`, and `expires`; pays `(100% - fee_bps)` to `pay_to` and `fee_bps`
    /// to `treasury`; consumes the offer PDA. Bounded timestamp window `[now, now + 10m)`.
    AcceptOffer {
        offer_id: OfferId,
        target: OfferTarget,
        sealed: Vec<u8>,
        pay_to: AccountId,
        treasury: AccountId,
        fee_bps: u16,
        now: u64,
    },
    /// 12: Ticket holder sets or clears a resale ask price on their token.
    SetAsk {
        token_id: TokenId,
        ask: Option<u128>,
    },
    /// 13: Collection creator updates `head_epoch` and `head_commit` after publishing
    /// a new gated content epoch.
    SetHeadCommit {
        collection_id: CollectionId,
        epoch: u32,
        commit: [u8; 32],
    },
    /// 14: Gives a gated ticket to `new_owner` (a gift): the holder writes the receiver's
    /// fresh `holder_key` (1,184 B, from their receive code) and `sealed`, the current
    /// content key wrapped to it, in the same transaction. Requires `now < expires`
    /// (bounded window); clears `ask`. Refused if shielded, frozen, or a house ticket.
    TransferTicket {
        token_id: TokenId,
        new_owner: OwnerTag,
        holder_key: Vec<u8>,
        sealed: Vec<u8>,
        now: u64,
    },
}

/// Authority-only operations sent wrapped in [`Message::AuthoritySync`] to
/// `(token_pda, NFT_PROGRAM)` by `linked.authority_actor` under `linked.program`.
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum AuthorityOp {
    /// 0: Mints a linked token into collection `(lns_collection_id(linked.program), 0)`.
    /// Verified against [`Config`] at `config_address(NFT)` (callers must declare
    /// `(config_address(NFT), NFT)`).
    Mint {
        token_id: TokenId,
        owner: OwnerTag,
        linked: LinkedAuthority,
        content: Vec<u8>,
        expires: u64,
    },
    /// 1: Mirrors a registry-initiated transfer/sale onto `NftRecord`.
    /// Refused if `shielded` or `frozen`. Clears `sealed`. No callback.
    Transfer {
        token_id: TokenId,
        new_owner: OwnerTag,
    },
    /// 2: Burns a linked token (on Release, Claim overwrite, or re-registration
    /// after lapse). Allowed even if `frozen` or `shielded` so lapsed names
    /// always burn cleanly (stale `PrivateDeed` expires naturally at `deed.expires`).
    Burn { token_id: TokenId },
    /// 3: Mirrors a renewal / expiry change from the registry.
    /// Allowed while `shielded` (holder may optionally have the registry send `RefreshShielded` later).
    SetExpiry { token_id: TokenId, expires: u64 },
    /// 4: Mirrors `registry::ShieldDeed`: flips `shielded = true`, syncs `expires`,
    /// and writes [`PrivateDeed`] to private PDA `deed_account` via `private_seed_grant`.
    /// Passing `deed_account` (rather than raw `npk`/`vpk`) avoids publishing the
    /// holder's viewing/nullifier public keys across the public boundary.
    Shield {
        token_id: TokenId,
        deed_account: AccountId,
        expires: u64,
    },
    /// 5: Mirrors `registry::UnshieldDeed`: flips `shielded = false` and clears
    /// `PrivateDeed` in the stored private PDA `record.deed_account`.
    Unshield { token_id: TokenId },
    /// 6: Mirrors `registry::RefreshShieldedDeed`: updates `record.expires` and
    /// `PrivateDeed.expires` in `record.deed_account` while `shielded == true`.
    RefreshShielded { token_id: TokenId, expires: u64 },
    /// 7: Explicitly freezes or unfreezes a linked token without changing `expires`.
    SetFrozen { token_id: TokenId, frozen: bool },
}

/// Internal actor-to-actor effects (sent only by `NFT_PROGRAM` to its own PDAs).
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Effect {
    /// 0: Writes a new collection; refused if the account is occupied.
    CreateCollection(CollectionRecord),
    /// 1: Counts one more token sold; refused unless next serial, not sold out,
    /// and price + payee hash match.
    Sell {
        collection_id: CollectionId,
        serial: u32,
        price: u128,
        payee: Option<[u8; 32]>,
    },
    /// 2: Writes a new unlinked token; refused if occupied.
    Mint(NftRecord),
    /// 3: Transfers a token; verifies owner, `!shielded`, `!frozen`, and if
    /// linked verifies `linked_target`, `now < expires`, bounds timestamp window,
    /// and emits [`RegistryTransferHook`]. For gated tickets, requires `holder_key`,
    /// non-empty `sealed`, and `now < expires`.
    Transfer {
        token_id: TokenId,
        signer: OwnerTag,
        linked_target: Option<[u8; 32]>,
        new_owner: OwnerTag,
        sealed: Option<Vec<u8>>,
        now: Option<u64>,
        holder_key: Option<Vec<u8>>,
    },
    /// 4: Empties an unlinked, unshielded, unfrozen token.
    Burn {
        token_id: TokenId,
        signer: OwnerTag,
    },
    /// 5: Shields an unlinked token and writes its private deed PDA.
    Shield {
        token_id: TokenId,
        signer: OwnerTag,
        deed_account: AccountId,
    },
    /// 6: Unshields an unlinked token and clears its private deed PDA.
    Unshield {
        token_id: TokenId,
        signer: OwnerTag,
        deed_account: AccountId,
    },
    /// 7: Writes a fresh [`PrivateDeed`] into a seeded private PDA (`deed_pda`).
    WriteDeed(PrivateDeed),
    /// 8: Updates an existing [`PrivateDeed`] in `deed_pda`.
    UpdateDeed(PrivateDeed),
    /// 9: Clears an existing [`PrivateDeed`] in `deed_pda`.
    ClearDeed { token_id: TokenId },
    /// 10: Initializes or updates [`Config`] at `config_address(NFT)`.
    Configure {
        caller: AccountId,
        admin: AccountId,
        authorities: Vec<AuthorizedProgram>,
        treasury: AccountId,
        fee_bps: u16,
    },
    /// 11: Asserts `program` is registered in [`Config`] and `collection_id`
    /// matches any pinned collection for that authority.
    RequireAuthority {
        program: AccountId,
        collection_id: Option<CollectionId>,
    },
    /// 12: Asserts `collection_id` is not reserved by any authority in [`Config`].
    RequireCollectionUnreserved { collection_id: CollectionId },
    /// 13: Asserts `Config` is initialized and `(treasury, fee_bps)` match.
    RequireFeeConfig {
        treasury: AccountId,
        fee_bps: u16,
    },
    /// 14: Asserts `collection_id` exists, matches `creator`, and (when `require_gated`)
    /// is gated.
    RequireCreator {
        collection_id: CollectionId,
        creator: OwnerTag,
        require_gated: bool,
    },
    /// 15: Validates a first-sale offer against `CollectionRecord`.
    ValidateCollectionOffer {
        collection_id: CollectionId,
        term_index: u8,
        price: u128,
    },
    /// 16: Validates a resale offer against `NftRecord`.
    ValidateTokenOffer { token_id: TokenId },
    /// 17: Writes a new [`OfferRecord`] at `offer_address(NFT, offer_id)`.
    CreateOffer(OfferRecord),
    /// 18: Cancels an open offer and refunds escrow to `offer.refund`.
    CancelOffer {
        offer_id: OfferId,
        caller_buyer: OwnerTag,
        now: Option<u64>,
    },
    /// 19: Consumes an open offer, splits escrow to `pay_to` + `treasury`, and
    /// dispatches [`Effect::AcceptFirstSale`] or [`Effect::AcceptResale`].
    AcceptOffer {
        offer_id: OfferId,
        expected_target: OfferTarget,
        signer: OwnerTag,
        sealed: Vec<u8>,
        pay_to: AccountId,
        treasury: AccountId,
        fee_bps: u16,
        now: u64,
    },
    /// 20: Box-office first-sale step on `collection_pda`: verifies creator,
    /// term price, supply, increments `minted`, and mints the new ticket.
    AcceptFirstSale {
        collection_id: CollectionId,
        term_index: u8,
        creator: OwnerTag,
        offer_id: OfferId,
        price: u128,
        pay_to: AccountId,
        new_owner: OwnerTag,
        holder_key: Vec<u8>,
        sealed: Vec<u8>,
        now: u64,
    },
    /// 21: Secondary resale step on `token_pda`: verifies holder, active/unshielded/
    /// unfrozen gated ticket, writes new owner, `holder_key`, `sealed`, clears `ask`.
    AcceptResale {
        token_id: TokenId,
        seller: OwnerTag,
        new_owner: OwnerTag,
        holder_key: Vec<u8>,
        sealed: Vec<u8>,
        now: u64,
    },
    /// 22: Holder updates `ask` on `token_pda`.
    SetAsk {
        token_id: TokenId,
        signer: OwnerTag,
        ask: Option<u128>,
    },
    /// 23: Box-office renewal step on `collection_pda`: verifies creator, term price and
    /// `pay_to` (the collection's payee), and forwards [`Effect::RenewTicket`].
    AcceptRenewal {
        collection_id: CollectionId,
        token_id: TokenId,
        term_index: u8,
        creator: OwnerTag,
        price: u128,
        pay_to: AccountId,
        holder_key: Vec<u8>,
        sealed: Vec<u8>,
        now: u64,
    },
    /// 24: On `token_pda`: `expires = max(expires, now) + duration_ms` and writes the new
    /// `sealed`, if the ticket still has `holder_key` (the key the offer was made for).
    RenewTicket {
        token_id: TokenId,
        collection_id: CollectionId,
        holder_key: Vec<u8>,
        sealed: Vec<u8>,
        duration_ms: u64,
        now: u64,
    },
    /// 25: Creator advances `head_epoch` and updates `head_commit` on `collection_pda`.
    SetHeadCommit {
        collection_id: CollectionId,
        creator: OwnerTag,
        epoch: u32,
        commit: [u8; 32],
    },
    /// 26: Writes a [`TicketIndex`] at `ticket_index_address` (from the collection PDA).
    WriteTicketIndex(TicketIndex),
    /// 27: Validates a renewal offer's term and price against `CollectionRecord`.
    ValidateRenewalOffer {
        collection_id: CollectionId,
        term_index: u8,
        price: u128,
    },
    /// 28: Validates a renewal offer against the ticket: gated, in `collection_id`, not the
    /// house ticket, and still holding `holder_key`.
    ValidateRenewalTicket {
        token_id: TokenId,
        collection_id: CollectionId,
        holder_key: Vec<u8>,
    },
}

/// Wire payload matching `names_core::Message::NftTransferHook` (enum variant `3`).
///
/// Serializes as:
/// `0x03 || id ([u8; 32]) || token_id ([u8; 32]) || expected_old_owner ([u8; 32]) || new_owner ([u8; 32]) || now (u64 LE)`
/// (137 bytes), where `id` is `linked.target` (the name's `slot_id`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryTransferHook {
    pub id: NameId,
    pub token_id: TokenId,
    pub expected_old_owner: OwnerTag,
    pub new_owner: OwnerTag,
    pub now: u64,
}

impl BorshSerialize for RegistryTransferHook {
    fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        REGISTRY_NFT_TRANSFER_HOOK_TAG.serialize(writer)?;
        self.id.serialize(writer)?;
        self.token_id.serialize(writer)?;
        self.expected_old_owner.serialize(writer)?;
        self.new_owner.serialize(writer)?;
        self.now.serialize(writer)?;
        Ok(())
    }
}

impl BorshDeserialize for RegistryTransferHook {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let tag = u8::deserialize_reader(reader)?;
        if tag != REGISTRY_NFT_TRANSFER_HOOK_TAG {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("expected NftTransferHook tag {REGISTRY_NFT_TRANSFER_HOOK_TAG}, got {tag}"),
            ));
        }
        Ok(Self {
            id: NameId::deserialize_reader(reader)?,
            token_id: TokenId::deserialize_reader(reader)?,
            expected_old_owner: OwnerTag::deserialize_reader(reader)?,
            new_owner: OwnerTag::deserialize_reader(reader)?,
            now: u64::deserialize_reader(reader)?,
        })
    }
}

// ---------------------------------------------------------------- events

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
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Shielded {
    pub token_id: TokenId,
}
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Unshielded {
    pub token_id: TokenId,
}
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ExpiryUpdated {
    pub token_id: TokenId,
    pub expires: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct FrozenUpdated {
    pub token_id: TokenId,
    pub frozen: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Configured {
    pub admin: AccountId,
}
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct OfferCreated {
    pub offer_id: OfferId,
}
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct OfferCancelled {
    pub offer_id: OfferId,
}
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct OfferAccepted {
    pub offer_id: OfferId,
}
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct AskUpdated {
    pub token_id: TokenId,
    pub ask: Option<u128>,
}
#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct HeadCommitUpdated {
    pub collection_id: CollectionId,
    pub epoch: u32,
    pub commit: [u8; 32],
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
impl Shielded {
    pub const SELECTOR_NAME: &str = "lez_nft::Shielded";
}
impl Unshielded {
    pub const SELECTOR_NAME: &str = "lez_nft::Unshielded";
}
impl ExpiryUpdated {
    pub const SELECTOR_NAME: &str = "lez_nft::ExpiryUpdated";
}
impl FrozenUpdated {
    pub const SELECTOR_NAME: &str = "lez_nft::FrozenUpdated";
}
impl Configured {
    pub const SELECTOR_NAME: &str = "lez_nft::Configured";
}
impl OfferCreated {
    pub const SELECTOR_NAME: &str = "lez_nft::OfferCreated";
}
impl OfferCancelled {
    pub const SELECTOR_NAME: &str = "lez_nft::OfferCancelled";
}
impl OfferAccepted {
    pub const SELECTOR_NAME: &str = "lez_nft::OfferAccepted";
}
impl AskUpdated {
    pub const SELECTOR_NAME: &str = "lez_nft::AskUpdated";
}
impl HeadCommitUpdated {
    pub const SELECTOR_NAME: &str = "lez_nft::HeadCommitUpdated";
}

// ---------------------------------------------------------------- hashing & PDAs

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

fn to_bytes<T: BorshSerialize>(value: &T) -> Vec<u8> {
    borsh::to_vec(value).expect("borsh serialization is infallible")
}

#[must_use]
pub fn event_selector(selector_name: &str) -> [u8; 8] {
    sha256(selector_name.as_bytes())[..8]
        .try_into()
        .expect("slice of 8")
}

fn event<E: BorshSerialize>(selector_name: &str, data: &E) -> ProgramEvent {
    ProgramEvent {
        selector: event_selector(selector_name),
        data: to_bytes(data),
    }
}

/// The PDA seed for a public token record.
#[must_use]
pub fn token_seed(token_id: &TokenId) -> PdaSeed {
    PdaSeed::new(hash_parts(&[TOKEN_SEED_DOMAIN, token_id]))
}

/// The on-chain account that stores the record for `token_id` under `program`.
#[must_use]
pub fn token_address(program: &AccountId, token_id: &TokenId) -> AccountId {
    AccountId::for_public_pda(program, &token_seed(token_id))
}

/// The PDA seed for a collection record.
#[must_use]
pub fn collection_seed(collection_id: &CollectionId) -> PdaSeed {
    PdaSeed::new(hash_parts(&[COLLECTION_SEED_DOMAIN, collection_id]))
}

/// The on-chain account that stores `collection_id` under `program`.
#[must_use]
pub fn collection_address(program: &AccountId, collection_id: &CollectionId) -> AccountId {
    AccountId::for_public_pda(program, &collection_seed(collection_id))
}

/// The PDA seed for [`Config`].
#[must_use]
pub fn config_seed() -> PdaSeed {
    PdaSeed::new(sha256(CONFIG_SEED_DOMAIN))
}

/// The on-chain account that stores [`Config`] under `program`.
#[must_use]
pub fn config_address(program: &AccountId) -> AccountId {
    AccountId::for_public_pda(program, &config_seed())
}

/// The PDA seed for a shielded LP-0001 [`PrivateDeed`].
#[must_use]
pub fn deed_seed(token_id: &TokenId) -> PdaSeed {
    PdaSeed::new(hash_parts(&[DEED_SEED_DOMAIN, token_id]))
}

/// The private PDA storing [`PrivateDeed`] for `token_id` under `program` and
/// the holder's `(npk, vpk)`.
#[must_use]
pub fn deed_address(
    program: &AccountId,
    token_id: &TokenId,
    npk: &NullifierPublicKey,
    vpk: &ViewingPublicKey,
) -> AccountId {
    AccountId::for_private_pda(program, &deed_seed(token_id), npk, vpk)
}

/// The token id of serial `serial` (from 1) in `collection_id`.
#[must_use]
pub fn serial_token_id(collection_id: &CollectionId, serial: u32) -> TokenId {
    hash_parts(&[SERIAL_DOMAIN, collection_id, &serial.to_le_bytes()])
}

/// Conventional LNS collection id derived from a registry program id.
#[must_use]
pub fn lns_collection_id(registry_program: &AccountId) -> CollectionId {
    hash_parts(&[LNS_COLLECTION_DOMAIN, registry_program.value()])
}

/// Owner tag for an ordinary (unlinked) token:
/// `SHA-256("lez-nft/v3/owner" || token_id || account)`.
#[must_use]
pub fn owner_tag(token_id: &TokenId, account: &AccountId) -> OwnerTag {
    hash_parts(&[OWNER_TAG_DOMAIN, token_id, account.value()])
}

/// Unified owner tag for a linked LNS token:
/// `SHA-256("logos-names/v5/owner" || target || account)`.
#[must_use]
pub fn linked_owner_tag(target: &[u8; 32], account: &AccountId) -> OwnerTag {
    hash_parts(&[LNS_OWNER_TAG_DOMAIN, target, account.value()])
}

/// Owner tag for `record` (uses [`linked_owner_tag`] when linked, else [`owner_tag`]).
#[must_use]
pub fn record_owner_tag(record: &NftRecord, account: &AccountId) -> OwnerTag {
    match &record.linked {
        Some(linked) => linked_owner_tag(&linked.target, account),
        None => owner_tag(&record.token_id, account),
    }
}

/// The tag that binds `account` to the collection it created.
#[must_use]
pub fn creator_tag(collection_id: &CollectionId, account: &AccountId) -> OwnerTag {
    hash_parts(&[CREATOR_TAG_DOMAIN, collection_id, account.value()])
}

/// Deterministic offer id from target, buyer holder key, refund account, and nonce.
#[must_use]
pub fn derive_offer_id(
    target: &OfferTarget,
    holder_key: &[u8],
    refund: &AccountId,
    nonce: u64,
) -> OfferId {
    hash_parts(&[
        OFFER_ID_DOMAIN,
        &to_bytes(target),
        holder_key,
        refund.value(),
        &nonce.to_le_bytes(),
    ])
}

/// The PDA seed for a public escrowed offer.
#[must_use]
pub fn offer_seed(offer_id: &OfferId) -> PdaSeed {
    PdaSeed::new(hash_parts(&[OFFER_SEED_DOMAIN, offer_id]))
}

/// The on-chain account holding [`OfferRecord`] and its escrowed native balance.
#[must_use]
pub fn offer_address(program: &AccountId, offer_id: &OfferId) -> AccountId {
    AccountId::for_public_pda(program, &offer_seed(offer_id))
}

/// Token id minted when a first-sale collection offer (`offer_id`) is accepted.
/// Deterministic at `MakeOffer` time so the buyer can compute `owner_tag(&token_id, &buyer)`
/// before the box office assigns the sequential serial.
#[must_use]
pub fn offer_token_id(offer_id: &OfferId) -> TokenId {
    hash_parts(&[OFFER_TOKEN_DOMAIN, offer_id])
}

/// Buyer tag authenticating early `CancelOffer` before `expires_at`.
#[must_use]
pub fn offer_buyer_tag(offer_id: &OfferId, buyer: &AccountId) -> OwnerTag {
    hash_parts(&[OFFER_BUYER_DOMAIN, offer_id, buyer.value()])
}

/// Deterministic token id for a gated collection's single non-transferable house ticket.
#[must_use]
pub fn house_ticket_token_id(collection_id: &CollectionId) -> TokenId {
    hash_parts(&[HOUSE_TOKEN_DOMAIN, collection_id])
}

/// The PDA seed of a gated collection's serial -> token id entry.
#[must_use]
pub fn ticket_index_seed(collection_id: &CollectionId, serial: u32) -> PdaSeed {
    PdaSeed::new(hash_parts(&[TICKET_INDEX_DOMAIN, collection_id, &serial.to_le_bytes()]))
}

/// The account holding [`TicketIndex`] for `(collection_id, serial)`.
#[must_use]
pub fn ticket_index_address(program: &AccountId, collection_id: &CollectionId, serial: u32) -> AccountId {
    AccountId::for_public_pda(program, &ticket_index_seed(collection_id, serial))
}

/// Returns `true` iff `record` is a collection's non-transferable box-office house ticket.
#[must_use]
pub fn is_house_ticket(record: &NftRecord) -> bool {
    record.linked.is_none()
        && record
            .collection
            .is_some_and(|(cid, serial)| serial == 0 && record.token_id == house_ticket_token_id(&cid))
}

/// Computes `(fee, net)` for `amount` at `fee_bps` basis points (out of 10,000).
/// The fee rounds UP, like the LNS registry's `sale_split` (`price.div_ceil(40)` at 2.5%),
/// so the same 2.5% is charged on every sale in both programs. Always satisfies
/// `fee + net == amount` and `fee <= amount`, without `u128` overflow.
#[must_use]
pub fn compute_fee_split(amount: u128, fee_bps: u16) -> (u128, u128) {
    assert!(
        u128::from(fee_bps) <= BPS_DENOMINATOR,
        "fee_bps exceeds {BPS_DENOMINATOR}"
    );
    let bps = u128::from(fee_bps);
    // amount = q * D + r with r < D, so ceil(amount * bps / D) = q * bps + ceil(r * bps / D)
    // and neither term overflows (q * bps <= amount, r * bps < D * D).
    let q = amount / BPS_DENOMINATOR;
    let r = amount % BPS_DENOMINATOR;
    let fee = q * bps + (r * bps).div_ceil(BPS_DENOMINATOR);
    (fee, amount - fee)
}

/// On-chain commitment to a gated content epoch key: `SHA-256("lns-gate/v1/head" || K)`.
#[must_use]
pub fn head_commit(key: &[u8; 32]) -> [u8; 32] {
    hash_parts(&[GATE_HEAD_COMMIT_DOMAIN, key])
}

/// One backward step in the gated epoch hash chain: `K(e-1) = SHA-256("lns-gate/v1/prev" || K(e))`.
#[must_use]
pub fn prev_epoch_key(key: &[u8; 32]) -> [u8; 32] {
    hash_parts(&[GATE_EPOCH_PREV_DOMAIN, key])
}

/// Derives `K(target_epoch)` from `K(head_epoch)` when `target_epoch <= head_epoch`.
/// Returns `None` if `target_epoch > head_epoch` (older keys cannot open newer epochs).
#[must_use]
pub fn epoch_key_at(head_key: &[u8; 32], head_epoch: u32, target_epoch: u32) -> Option<[u8; 32]> {
    if target_epoch > head_epoch {
        return None;
    }
    let mut cur = *head_key;
    for _ in 0..(head_epoch - target_epoch) {
        cur = prev_epoch_key(&cur);
    }
    Some(cur)
}

// ---------------------------------------------------------------- handler

fn check_content(content: &[u8], sealed: &[u8]) {
    assert!(
        content.len() <= MAX_CONTENT_LEN,
        "content exceeds {MAX_CONTENT_LEN} bytes"
    );
    assert!(
        sealed.len() <= MAX_SEALED_LEN,
        "sealed key exceeds {MAX_SEALED_LEN} bytes"
    );
}

fn bounded_window(response: Response, now: u64) -> Response {
    let end = now
        .checked_add(TIME_WINDOW_MS)
        .expect("timestamp window overflows u64");
    response
        .try_timestamp_window(now..end)
        .expect("non-empty timestamp window")
}

fn effect_msg(account: AccountId, program: AccountId, seed: PdaSeed, effect: &Effect) -> SyncMessage {
    SyncMessage::new(Actor::new(account, program), &Message::Effect(effect.clone()))
        .with_pda_seeds([seed])
}

/// Main LEZ v0.4.0 actor handler.
#[must_use]
pub fn handle(input: &ReceiveInput, message: Message) -> Response {
    match message {
        Message::Instruction(instruction) => handle_instruction(input, instruction),
        Message::Effect(effect) => handle_effect(input, effect),
        Message::AuthoritySync(op) => handle_authority_sync(input, op),
        Message::ReadState => handle_read_state(input),
        Message::RequireHolder { tag, now } => handle_require_holder(input, tag, now),
    }
}

fn handle_instruction(input: &ReceiveInput, instruction: Instruction) -> Response {
    assert!(
        input.from.is_none(),
        "instructions must be top-level transactions"
    );
    assert!(input.is_authorized(), "the account must sign");

    let signer = input.receiver.account_id;
    let program = input.receiver.program_account_id;

    match instruction {
        Instruction::CreateCollection {
            collection_id,
            payee,
            price,
            supply,
            content,
            gated,
            terms,
        } => {
            check_content(&content, &[]);
            assert!(
                (1..=MAX_SUPPLY).contains(&supply),
                "supply must be 1 to {MAX_SUPPLY}"
            );
            if gated {
                assert!(price == 0, "gated collection prices are set per term");
                assert!(
                    (1..=MAX_TERMS).contains(&terms.len()),
                    "gated collection must define 1 to {MAX_TERMS} terms"
                );
                for term in &terms {
                    assert!(term.duration_ms > 0, "term duration must be positive");
                }
                let has_paid_term = terms.iter().any(|t| t.price > 0);
                assert!(
                    !has_paid_term || payee.is_some(),
                    "a priced gated collection needs a payee"
                );
                // Sales and renewals are paid to `pay_to`, which the program checks against this
                // account; a public transaction cannot credit an unbound private payee.
                assert!(
                    matches!(payee, None | Some(Payee::Public(_))),
                    "a gated collection is paid to a public account"
                );
            } else {
                assert!(terms.is_empty(), "only gated collections have terms");
                assert!(
                    (price == 0) == payee.is_none(),
                    "a priced collection needs a payee, and a free one none"
                );
            }
            if let Some(Payee::Private { vpk, .. }) = &payee {
                assert!(vpk.len() == VPK_LEN, "a viewing key is {VPK_LEN} bytes");
            }
            let record = CollectionRecord {
                version: VERSION,
                collection_id,
                creator: creator_tag(&collection_id, &signer),
                payee,
                price,
                supply,
                minted: 0,
                content,
                gated,
                terms,
                head_commit: [0u8; 32],
                head_epoch: 0,
            };
            Response::keep_state()
                .send(effect_msg(
                    config_address(&program),
                    program,
                    config_seed(),
                    &Effect::RequireCollectionUnreserved { collection_id },
                ))
                .send(effect_msg(
                    collection_address(&program, &collection_id),
                    program,
                    collection_seed(&collection_id),
                    &Effect::CreateCollection(record),
                ))
        }
        Instruction::MintFromCollection {
            collection_id,
            serial,
            price,
            payee,
            payee_opening,
            owner,
            treasury,
            fee_bps,
        } => {
            let mut resp = Response::keep_state();
            if price > 0 {
                let payee_ref = payee.as_ref().expect("a paid mint names the payee");
                if let Payee::Private { vpk, .. } = payee_ref {
                    assert!(vpk.len() == VPK_LEN, "a viewing key is {VPK_LEN} bytes");
                }
                let treasury_acct = treasury.expect("a paid mint names the treasury");
                let (fee, net) = compute_fee_split(price, fee_bps);
                let to = payee_ref.account(payee_opening);
                let payer_balance = Actor::native_balance(signer);
                assert!(
                    input.grants.contains(&payer_balance),
                    "payer must authorize native balance transfer"
                );
                if net > 0 {
                    resp = resp.send(
                        SyncMessage::new(
                            payer_balance,
                            &native_token::Message::Transfer { to, amount: net },
                        )
                        .with_lent_grant(input),
                    );
                }
                if fee > 0 {
                    resp = resp.send(
                        SyncMessage::new(
                            payer_balance,
                            &native_token::Message::Transfer {
                                to: treasury_acct,
                                amount: fee,
                            },
                        )
                        .with_lent_grant(input),
                    );
                }
                resp = resp.send(effect_msg(
                    config_address(&program),
                    program,
                    config_seed(),
                    &Effect::RequireFeeConfig {
                        treasury: treasury_acct,
                        fee_bps,
                    },
                ));
            }
            let token_id = serial_token_id(&collection_id, serial);
            let record = NftRecord {
                version: VERSION,
                token_id,
                owner: owner.unwrap_or_else(|| owner_tag(&token_id, &signer)),
                collection: Some((collection_id, serial)),
                content: Vec::new(),
                sealed: Vec::new(),
                linked: None,
                shielded: false,
                expires: u64::MAX,
                frozen: false,
                deed_account: None,
                holder_key: Vec::new(),
                ask: None,
            };
            resp.send(effect_msg(
                collection_address(&program, &collection_id),
                program,
                collection_seed(&collection_id),
                &Effect::Sell {
                    collection_id,
                    serial,
                    price,
                    payee: payee.as_ref().map(Payee::hash),
                },
            ))
            .send(effect_msg(
                token_address(&program, &token_id),
                program,
                token_seed(&token_id),
                &Effect::Mint(record),
            ))
        }
        Instruction::Mint {
            token_id,
            owner,
            content,
            sealed,
        } => {
            check_content(&content, &sealed);
            let record = NftRecord {
                version: VERSION,
                token_id,
                owner: owner.unwrap_or_else(|| owner_tag(&token_id, &signer)),
                collection: None,
                content,
                sealed,
                linked: None,
                shielded: false,
                expires: u64::MAX,
                frozen: false,
                deed_account: None,
                holder_key: Vec::new(),
                ask: None,
            };
            Response::keep_state().send(effect_msg(
                token_address(&program, &token_id),
                program,
                token_seed(&token_id),
                &Effect::Mint(record),
            ))
        }
        Instruction::TransferTicket {
            token_id,
            new_owner,
            holder_key,
            sealed,
            now,
        } => {
            check_content(&[], &sealed);
            assert_eq!(
                holder_key.len(),
                HOLDER_KEY_LEN,
                "holder key must be {HOLDER_KEY_LEN} bytes"
            );
            Response::keep_state().send(effect_msg(
                token_address(&program, &token_id),
                program,
                token_seed(&token_id),
                &Effect::Transfer {
                    token_id,
                    signer: owner_tag(&token_id, &signer),
                    linked_target: None,
                    new_owner,
                    sealed: Some(sealed),
                    now: Some(now),
                    holder_key: Some(holder_key),
                },
            ))
        }
        Instruction::Transfer {
            token_id,
            new_owner,
            sealed,
            now,
            linked_target,
        } => {
            if let Some(sealed) = &sealed {
                check_content(&[], sealed);
            }
            let holder_key: Option<Vec<u8>> = None;
            let signer_tag = match &linked_target {
                Some(target) => linked_owner_tag(target, &signer),
                None => owner_tag(&token_id, &signer),
            };
            Response::keep_state().send(effect_msg(
                token_address(&program, &token_id),
                program,
                token_seed(&token_id),
                &Effect::Transfer {
                    token_id,
                    signer: signer_tag,
                    linked_target,
                    new_owner,
                    sealed,
                    now,
                    holder_key,
                },
            ))
        }
        Instruction::Burn { token_id } => Response::keep_state().send(effect_msg(
            token_address(&program, &token_id),
            program,
            token_seed(&token_id),
            &Effect::Burn {
                token_id,
                signer: owner_tag(&token_id, &signer),
            },
        )),
        Instruction::Shield {
            token_id,
            deed_account,
        } => Response::keep_state().send(effect_msg(
            token_address(&program, &token_id),
            program,
            token_seed(&token_id),
            &Effect::Shield {
                token_id,
                signer: owner_tag(&token_id, &signer),
                deed_account,
            },
        )),
        Instruction::Unshield {
            token_id,
            deed_account,
        } => Response::keep_state().send(effect_msg(
            token_address(&program, &token_id),
            program,
            token_seed(&token_id),
            &Effect::Unshield {
                token_id,
                signer: owner_tag(&token_id, &signer),
                deed_account,
            },
        )),
        Instruction::Configure {
            admin,
            authorities,
            treasury,
            fee_bps,
        } => {
            assert!(
                u128::from(fee_bps) <= BPS_DENOMINATOR,
                "fee_bps exceeds {BPS_DENOMINATOR}"
            );
            Response::keep_state().send(effect_msg(
                config_address(&program),
                program,
                config_seed(),
                &Effect::Configure {
                    caller: signer,
                    admin,
                    authorities,
                    treasury,
                    fee_bps,
                },
            ))
        }
        Instruction::MakeOffer {
            target,
            price,
            owner,
            holder_key,
            refund,
            expires_at,
            nonce,
        } => {
            assert_eq!(
                holder_key.len(),
                HOLDER_KEY_LEN,
                "holder key must be {HOLDER_KEY_LEN} bytes"
            );
            let offer_id = derive_offer_id(&target, &holder_key, &refund, nonce);
            let offer_pda = offer_address(&program, &offer_id);
            let recipient_owner = owner.unwrap_or_else(|| match &target {
                OfferTarget::Collection { .. } => owner_tag(&offer_token_id(&offer_id), &signer),
                OfferTarget::Token { token_id } | OfferTarget::Renewal { token_id, .. } => {
                    owner_tag(token_id, &signer)
                }
            });
            let buyer = offer_buyer_tag(&offer_id, &signer);
            let mut resp = Response::keep_state();
            if price > 0 {
                let payer_balance = Actor::native_balance(signer);
                assert!(
                    input.grants.contains(&payer_balance),
                    "payer must authorize native balance transfer"
                );
                resp = resp.send(
                    SyncMessage::new(
                        payer_balance,
                        &native_token::Message::Transfer {
                            to: offer_pda,
                            amount: price,
                        },
                    )
                    .with_lent_grant(input),
                );
            }
            match &target {
                OfferTarget::Collection {
                    collection_id,
                    term_index,
                } => {
                    resp = resp.send(effect_msg(
                        collection_address(&program, collection_id),
                        program,
                        collection_seed(collection_id),
                        &Effect::ValidateCollectionOffer {
                            collection_id: *collection_id,
                            term_index: *term_index,
                            price,
                        },
                    ));
                }
                OfferTarget::Token { token_id } => {
                    resp = resp.send(effect_msg(
                        token_address(&program, token_id),
                        program,
                        token_seed(token_id),
                        &Effect::ValidateTokenOffer {
                            token_id: *token_id,
                        },
                    ));
                }
                OfferTarget::Renewal {
                    collection_id,
                    token_id,
                    term_index,
                } => {
                    // The term exists and the price covers it; the ticket check (still in this
                    // collection, still holding `holder_key`) runs again at the accept.
                    resp = resp.send(effect_msg(
                        collection_address(&program, collection_id),
                        program,
                        collection_seed(collection_id),
                        &Effect::ValidateRenewalOffer {
                            collection_id: *collection_id,
                            term_index: *term_index,
                            price,
                        },
                    ));
                    resp = resp.send(effect_msg(
                        token_address(&program, token_id),
                        program,
                        token_seed(token_id),
                        &Effect::ValidateRenewalTicket {
                            token_id: *token_id,
                            collection_id: *collection_id,
                            holder_key: holder_key.clone(),
                        },
                    ));
                }
            }
            let record = OfferRecord {
                version: VERSION,
                offer_id,
                target,
                price,
                owner: recipient_owner,
                buyer,
                holder_key,
                refund,
                expires_at,
                nonce,
            };
            resp.send(effect_msg(
                offer_pda,
                program,
                offer_seed(&offer_id),
                &Effect::CreateOffer(record),
            ))
        }
        Instruction::CancelOffer { offer_id, now } => Response::keep_state().send(effect_msg(
            offer_address(&program, &offer_id),
            program,
            offer_seed(&offer_id),
            &Effect::CancelOffer {
                offer_id,
                caller_buyer: offer_buyer_tag(&offer_id, &signer),
                now,
            },
        )),
        Instruction::MintHouseTicket {
            collection_id,
            holder_key,
        } => {
            assert_eq!(
                holder_key.len(),
                HOLDER_KEY_LEN,
                "holder key must be {HOLDER_KEY_LEN} bytes"
            );
            let token_id = house_ticket_token_id(&collection_id);
            let record = NftRecord {
                version: VERSION,
                token_id,
                owner: owner_tag(&token_id, &signer),
                collection: Some((collection_id, 0)),
                content: Vec::new(),
                sealed: Vec::new(),
                linked: None,
                shielded: false,
                expires: u64::MAX,
                frozen: false,
                deed_account: None,
                holder_key,
                ask: None,
            };
            Response::keep_state()
                .send(effect_msg(
                    collection_address(&program, &collection_id),
                    program,
                    collection_seed(&collection_id),
                    &Effect::RequireCreator {
                        collection_id,
                        creator: creator_tag(&collection_id, &signer),
                        require_gated: true,
                    },
                ))
                .send(effect_msg(
                    token_address(&program, &token_id),
                    program,
                    token_seed(&token_id),
                    &Effect::Mint(record),
                ))
        }
        Instruction::AcceptOffer {
            offer_id,
            target,
            sealed,
            pay_to,
            treasury,
            fee_bps,
            now,
        } => {
            assert!(
                !sealed.is_empty(),
                "accepting an offer requires a sealed key handover"
            );
            check_content(&[], &sealed);
            assert!(
                u128::from(fee_bps) <= BPS_DENOMINATOR,
                "fee_bps exceeds {BPS_DENOMINATOR}"
            );
            let signer_tag = match &target {
                OfferTarget::Collection { collection_id, .. }
                | OfferTarget::Renewal { collection_id, .. } => creator_tag(collection_id, &signer),
                OfferTarget::Token { token_id } => owner_tag(token_id, &signer),
            };
            Response::keep_state().send(effect_msg(
                offer_address(&program, &offer_id),
                program,
                offer_seed(&offer_id),
                &Effect::AcceptOffer {
                    offer_id,
                    expected_target: target,
                    signer: signer_tag,
                    sealed,
                    pay_to,
                    treasury,
                    fee_bps,
                    now,
                },
            ))
        }
        Instruction::SetAsk { token_id, ask } => Response::keep_state().send(effect_msg(
            token_address(&program, &token_id),
            program,
            token_seed(&token_id),
            &Effect::SetAsk {
                token_id,
                signer: owner_tag(&token_id, &signer),
                ask,
            },
        )),
        Instruction::SetHeadCommit {
            collection_id,
            epoch,
            commit,
        } => Response::keep_state().send(effect_msg(
            collection_address(&program, &collection_id),
            program,
            collection_seed(&collection_id),
            &Effect::SetHeadCommit {
                collection_id,
                creator: creator_tag(&collection_id, &signer),
                epoch,
                commit,
            },
        )),
    }
}

/// A gated sale or renewal pays `pay_to`, which must be the collection's own payee.
fn require_collection_payee(record: &CollectionRecord, price: u128, pay_to: AccountId) {
    if price > 0 {
        assert_eq!(
            record.payee,
            Some(Payee::Public(pay_to)),
            "pay_to is not the collection's payee"
        );
    }
}

/// A ticket the box office may renew: gated, in `collection_id`, not the house ticket, not
/// shielded (its private deed keeps its own `expires`), not frozen, and still holding the
/// `holder_key` the renewal offer (and the box office's key wrap) was made for.
fn require_renewable_ticket(record: &NftRecord, collection_id: &CollectionId, holder_key: &[u8]) {
    assert!(
        record.linked.is_none(),
        "linked token must be renewed through its linked authority"
    );
    assert!(!record.holder_key.is_empty(), "token is not a gated ticket");
    assert!(!is_house_ticket(record), "house ticket does not renew");
    assert!(
        record.collection.is_some_and(|(cid, _)| cid == *collection_id),
        "token does not belong to this collection"
    );
    assert!(!record.shielded, "ticket is shielded; unshield before renewal");
    assert!(!record.frozen, "token is frozen");
    assert_eq!(
        record.holder_key, holder_key,
        "the ticket's holder key changed since the renewal offer"
    );
}

fn load_record(pre_data: &[u8]) -> NftRecord {
    assert!(!pre_data.is_empty(), "token does not exist");
    borsh::from_slice(pre_data).expect("a token account holds a valid record")
}

fn load_linked(input: &ReceiveInput, token_id: &TokenId) -> (NftRecord, LinkedAuthority) {
    let program = input.receiver.program_account_id;
    assert_eq!(
        input.receiver.account_id,
        token_address(&program, token_id),
        "the token account does not match its id"
    );
    let record = load_record(&input.pre_state);
    assert_eq!(record.token_id, *token_id, "token id mismatch");
    let linked = record
        .linked
        .clone()
        .expect("token has no linked authority");
    assert_eq!(
        input.from,
        Some(Actor::new(linked.authority_actor, linked.program)),
        "sender is not the token's linked authority"
    );
    (record, linked)
}

fn require_private_deed_target(program: AccountId, token_id: &TokenId, deed_account: AccountId) -> PdaSeed {
    let seed = deed_seed(token_id);
    assert_ne!(
        deed_account,
        AccountId::for_public_pda(&program, &seed),
        "deed must be a private PDA"
    );
    seed
}

fn handle_effect(input: &ReceiveInput, effect: Effect) -> Response {
    assert!(
        input.from_own_program(),
        "effects may only be sent by this program"
    );
    let program = input.receiver.program_account_id;
    let pre_data: &[u8] = &input.pre_state;

    match effect {
        Effect::CreateCollection(record) => {
            assert_eq!(
                input.receiver.account_id,
                collection_address(&program, &record.collection_id),
                "the collection account does not match its id"
            );
            assert!(pre_data.is_empty(), "collection id already taken");
            let collection_id = record.collection_id;
            Response::set_state(to_bytes(&record))
                .event(event(CollectionCreated::SELECTOR_NAME, &CollectionCreated { collection_id }))
        }
        Effect::Sell {
            collection_id,
            serial,
            price,
            payee,
        } => {
            assert_eq!(
                input.receiver.account_id,
                collection_address(&program, &collection_id),
                "the collection account does not match its id"
            );
            assert!(!pre_data.is_empty(), "collection does not exist");
            let mut record: CollectionRecord =
                borsh::from_slice(pre_data).expect("a collection account holds a valid record");
            assert_eq!(record.collection_id, collection_id, "collection id mismatch");
            assert!(
                !record.gated,
                "gated collection requires MakeOffer and AcceptOffer"
            );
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
            Response::set_state(to_bytes(&record))
        }
        Effect::Mint(record) => {
            assert_eq!(
                input.receiver.account_id,
                token_address(&program, &record.token_id),
                "the token account does not match its id"
            );
            assert!(pre_data.is_empty(), "token id already minted");
            let token_id = record.token_id;
            Response::set_state(to_bytes(&record))
                .event(event(Minted::SELECTOR_NAME, &Minted { token_id }))
        }
        Effect::Transfer {
            token_id,
            signer,
            linked_target,
            new_owner,
            sealed,
            now,
            holder_key,
        } => {
            assert_eq!(
                input.receiver.account_id,
                token_address(&program, &token_id),
                "the token account does not match its id"
            );
            let mut record = load_record(pre_data);
            assert_eq!(record.token_id, token_id, "token id mismatch");
            assert!(!is_house_ticket(&record), "house ticket cannot be transferred");
            assert!(!record.shielded, "token is shielded; unshield before transfer");
            assert!(!record.frozen, "token is frozen");

            if let Some(linked) = record.linked.clone() {
                assert!(
                    holder_key.is_none(),
                    "holder_key is only valid on gated tickets"
                );
                assert_eq!(
                    linked_target,
                    Some(linked.target),
                    "linked token transfer must use linked target"
                );
                assert_eq!(record.owner, signer, "signer does not own this token");
                let now = now.expect("linked token transfer requires `now` timestamp");
                assert!(
                    now < record.expires,
                    "linked token has expired; renew before transfer"
                );
                let old_owner = record.owner;
                record.owner = new_owner;
                record.sealed = sealed.unwrap_or_default();
                record.ask = None;
                let hook = RegistryTransferHook {
                    id: linked.target,
                    token_id,
                    expected_old_owner: old_owner,
                    new_owner,
                    now,
                };
                let resp = Response::set_state(to_bytes(&record))
                    .event(event(Transferred::SELECTOR_NAME, &Transferred { token_id }))
                    .send_sync(Actor::new(linked.record_actor, linked.program), &hook);
                bounded_window(resp, now)
            } else {
                assert!(
                    linked_target.is_none(),
                    "unlinked token must not pass linked_target"
                );
                assert_eq!(record.owner, signer, "signer does not own this token");
                let is_gated = !record.holder_key.is_empty();
                if is_gated {
                    let hk = holder_key.expect("gated token transfer requires holder_key");
                    assert_eq!(
                        hk.len(),
                        HOLDER_KEY_LEN,
                        "holder key must be {HOLDER_KEY_LEN} bytes"
                    );
                    let sealed_key = sealed.expect("gated token transfer requires sealed key");
                    assert!(
                        !sealed_key.is_empty(),
                        "gated token transfer requires non-empty sealed key"
                    );
                    record.holder_key = hk;
                    record.sealed = sealed_key;
                } else {
                    assert!(
                        holder_key.is_none(),
                        "holder_key is only valid on gated tickets"
                    );
                    if let Some(sealed) = sealed {
                        record.sealed = sealed;
                    }
                }
                record.owner = new_owner;
                record.ask = None;
                if record.expires != u64::MAX {
                    let now = now.expect("expiring token transfer requires `now` timestamp");
                    assert!(now < record.expires, "token has expired");
                    let resp = Response::set_state(to_bytes(&record))
                        .event(event(Transferred::SELECTOR_NAME, &Transferred { token_id }));
                    bounded_window(resp, now)
                } else {
                    Response::set_state(to_bytes(&record))
                        .event(event(Transferred::SELECTOR_NAME, &Transferred { token_id }))
                }
            }
        }
        Effect::Burn { token_id, signer } => {
            assert_eq!(
                input.receiver.account_id,
                token_address(&program, &token_id),
                "the token account does not match its id"
            );
            let record = load_record(pre_data);
            assert_eq!(record.token_id, token_id, "token id mismatch");
            assert!(
                record.linked.is_none(),
                "linked token can only be burned by its linked authority"
            );
            assert_eq!(record.owner, signer, "signer does not own this token");
            assert!(!record.shielded, "token is shielded; unshield before burn");
            assert!(!record.frozen, "token is frozen");
            Response::set_state(ActorState::empty())
                .event(event(Burned::SELECTOR_NAME, &Burned { token_id }))
        }
        Effect::Shield {
            token_id,
            signer,
            deed_account,
        } => {
            assert_eq!(
                input.receiver.account_id,
                token_address(&program, &token_id),
                "the token account does not match its id"
            );
            let mut record = load_record(pre_data);
            assert_eq!(record.token_id, token_id, "token id mismatch");
            assert!(
                record.linked.is_none(),
                "linked token must be shielded through its linked authority"
            );
            assert_eq!(record.owner, signer, "signer does not own this token");
            assert!(!record.shielded, "token is already shielded");
            assert!(!record.frozen, "token is frozen");
            let seed = require_private_deed_target(program, &token_id, deed_account);
            record.shielded = true;
            record.deed_account = Some(deed_account);
            let deed = PrivateDeed {
                version: VERSION,
                collection_id: record.collection.map_or([0u8; 32], |(cid, _)| cid),
                token_id,
                expires: record.expires,
            };
            Response::set_state(to_bytes(&record))
                .event(event(Shielded::SELECTOR_NAME, &Shielded { token_id }))
                .send(effect_msg(
                    deed_account,
                    program,
                    seed,
                    &Effect::WriteDeed(deed),
                ))
        }
        Effect::Unshield {
            token_id,
            signer,
            deed_account,
        } => {
            assert_eq!(
                input.receiver.account_id,
                token_address(&program, &token_id),
                "the token account does not match its id"
            );
            let mut record = load_record(pre_data);
            assert_eq!(record.token_id, token_id, "token id mismatch");
            assert!(
                record.linked.is_none(),
                "linked token must be unshielded through its linked authority"
            );
            assert_eq!(record.owner, signer, "signer does not own this token");
            assert!(record.shielded, "token is not shielded");
            assert_eq!(
                record.deed_account.take(),
                Some(deed_account),
                "not the token's deed account"
            );
            let seed = require_private_deed_target(program, &token_id, deed_account);
            record.shielded = false;
            Response::set_state(to_bytes(&record))
                .event(event(Unshielded::SELECTOR_NAME, &Unshielded { token_id }))
                .send(effect_msg(
                    deed_account,
                    program,
                    seed,
                    &Effect::ClearDeed { token_id },
                ))
        }
        Effect::WriteDeed(deed) => {
            assert_eq!(
                input.from,
                Some(Actor::new(token_address(&program, &deed.token_id), program)),
                "deed writes must come from the token PDA"
            );
            require_private_deed_target(program, &deed.token_id, input.receiver.account_id);
            assert!(
                input.is_authorized(),
                "deed account must be authorized by private_seed_grant"
            );
            assert!(pre_data.is_empty(), "private deed already exists");
            Response::set_state(to_bytes(&deed))
        }
        Effect::UpdateDeed(deed) => {
            assert_eq!(
                input.from,
                Some(Actor::new(token_address(&program, &deed.token_id), program)),
                "deed updates must come from the token PDA"
            );
            require_private_deed_target(program, &deed.token_id, input.receiver.account_id);
            assert!(
                input.is_authorized(),
                "deed account must be authorized by private_seed_grant"
            );
            assert!(!pre_data.is_empty(), "private deed does not exist");
            let existing: PrivateDeed =
                borsh::from_slice(pre_data).expect("deed account holds a valid PrivateDeed");
            assert_eq!(existing.token_id, deed.token_id, "private deed token id mismatch");
            Response::set_state(to_bytes(&deed))
        }
        Effect::ClearDeed { token_id } => {
            assert_eq!(
                input.from,
                Some(Actor::new(token_address(&program, &token_id), program)),
                "deed clears must come from the token PDA"
            );
            require_private_deed_target(program, &token_id, input.receiver.account_id);
            assert!(
                input.is_authorized(),
                "deed account must be authorized by private_seed_grant"
            );
            assert!(!pre_data.is_empty(), "private deed does not exist");
            let existing: PrivateDeed =
                borsh::from_slice(pre_data).expect("deed account holds a valid PrivateDeed");
            assert_eq!(existing.token_id, token_id, "private deed token id mismatch");
            Response::set_state(ActorState::empty())
        }
        Effect::Configure {
            caller,
            admin,
            authorities,
            treasury,
            fee_bps,
        } => {
            assert_eq!(
                input.receiver.account_id,
                config_address(&program),
                "the config account does not match"
            );
            assert!(
                u128::from(fee_bps) <= BPS_DENOMINATOR,
                "fee_bps exceeds {BPS_DENOMINATOR}"
            );
            assert!(
                authorities.len() <= MAX_AUTHORITIES,
                "too many authorities (max {MAX_AUTHORITIES})"
            );
            for i in 0..authorities.len() {
                for j in (i + 1)..authorities.len() {
                    assert_ne!(
                        authorities[i].program, authorities[j].program,
                        "duplicate authority program"
                    );
                    if let (Some(a), Some(b)) =
                        (authorities[i].collection_id, authorities[j].collection_id)
                    {
                        assert_ne!(a, b, "duplicate reserved collection_id");
                    }
                }
            }
            if pre_data.is_empty() {
                assert_eq!(
                    caller, admin,
                    "initial configure must be signed by the chosen admin"
                );
            } else {
                let existing: Config =
                    borsh::from_slice(pre_data).expect("config account holds a valid Config");
                assert_eq!(
                    caller, existing.admin,
                    "only config admin can update config"
                );
            }
            let config = Config {
                version: VERSION,
                admin,
                authorities,
                treasury,
                fee_bps,
            };
            Response::set_state(to_bytes(&config))
                .event(event(Configured::SELECTOR_NAME, &Configured { admin }))
        }
        Effect::RequireAuthority {
            program: authority_program,
            collection_id,
        } => {
            assert_eq!(
                input.receiver.account_id,
                config_address(&program),
                "the config account does not match"
            );
            assert!(!pre_data.is_empty(), "nft config is not initialized");
            let config: Config =
                borsh::from_slice(pre_data).expect("config account holds a valid Config");
            let entry = config
                .authorities
                .iter()
                .find(|a| a.program == authority_program)
                .expect("sender program is not an authorized linking authority");
            if let Some(pinned_cid) = entry.collection_id {
                assert_eq!(
                    collection_id,
                    Some(pinned_cid),
                    "authority mint collection_id does not match pinned collection"
                );
            } else if let Some(cid) = collection_id {
                assert!(
                    !config
                        .authorities
                        .iter()
                        .any(|a| a.collection_id == Some(cid)),
                    "collection_id is reserved for another authority"
                );
            }
            Response::keep_state()
        }
        Effect::RequireCollectionUnreserved { collection_id } => {
            assert_eq!(
                input.receiver.account_id,
                config_address(&program),
                "the config account does not match"
            );
            if !pre_data.is_empty() {
                let config: Config =
                    borsh::from_slice(pre_data).expect("config account holds a valid Config");
                assert!(
                    !config
                        .authorities
                        .iter()
                        .any(|a| a.collection_id == Some(collection_id)),
                    "collection id is reserved for a linked authority"
                );
            }
            Response::keep_state()
        }
        Effect::RequireFeeConfig { treasury, fee_bps } => {
            assert_eq!(
                input.receiver.account_id,
                config_address(&program),
                "the config account does not match"
            );
            assert!(!pre_data.is_empty(), "nft config is not initialized");
            let config: Config =
                borsh::from_slice(pre_data).expect("config account holds a valid Config");
            assert_eq!(
                treasury, config.treasury,
                "treasury does not match program config"
            );
            assert_eq!(
                fee_bps, config.fee_bps,
                "fee_bps does not match program config"
            );
            Response::keep_state()
        }
        Effect::RequireCreator {
            collection_id,
            creator,
            require_gated,
        } => {
            assert_eq!(
                input.receiver.account_id,
                collection_address(&program, &collection_id),
                "the collection account does not match its id"
            );
            assert!(!pre_data.is_empty(), "collection does not exist");
            let record: CollectionRecord =
                borsh::from_slice(pre_data).expect("a collection account holds a valid record");
            assert_eq!(record.collection_id, collection_id, "collection id mismatch");
            assert_eq!(
                record.creator, creator,
                "only collection creator can perform this action"
            );
            if require_gated {
                assert!(record.gated, "collection is not gated");
            }
            Response::keep_state()
        }
        Effect::ValidateCollectionOffer {
            collection_id,
            term_index,
            price,
        } => {
            assert_eq!(
                input.receiver.account_id,
                collection_address(&program, &collection_id),
                "the collection account does not match its id"
            );
            assert!(!pre_data.is_empty(), "collection does not exist");
            let record: CollectionRecord =
                borsh::from_slice(pre_data).expect("a collection account holds a valid record");
            assert_eq!(record.collection_id, collection_id, "collection id mismatch");
            assert!(record.gated, "collection is not gated");
            assert!(record.minted < record.supply, "collection is sold out");
            let term = record
                .terms
                .get(usize::from(term_index))
                .expect("invalid term index");
            assert!(price >= term.price, "offer price is below term price");
            Response::keep_state()
        }
        Effect::ValidateTokenOffer { token_id } => {
            assert_eq!(
                input.receiver.account_id,
                token_address(&program, &token_id),
                "the token account does not match its id"
            );
            let record = load_record(pre_data);
            assert_eq!(record.token_id, token_id, "token id mismatch");
            assert!(record.linked.is_none(), "linked tokens do not use ticket offers");
            assert!(!record.holder_key.is_empty(), "token is not a gated ticket");
            assert!(!is_house_ticket(&record), "house ticket cannot be sold");
            assert!(!record.shielded, "token is shielded; unshield before sale");
            assert!(!record.frozen, "token is frozen");
            Response::keep_state()
        }
        Effect::CreateOffer(offer) => {
            assert_eq!(
                input.receiver.account_id,
                offer_address(&program, &offer.offer_id),
                "the offer account does not match its id"
            );
            assert!(pre_data.is_empty(), "offer already exists");
            let offer_id = offer.offer_id;
            Response::set_state(to_bytes(&offer))
                .event(event(OfferCreated::SELECTOR_NAME, &OfferCreated { offer_id }))
        }
        Effect::CancelOffer {
            offer_id,
            caller_buyer,
            now,
        } => {
            let offer_pda = offer_address(&program, &offer_id);
            assert_eq!(
                input.receiver.account_id, offer_pda,
                "the offer account does not match its id"
            );
            assert!(!pre_data.is_empty(), "offer does not exist");
            let offer: OfferRecord =
                borsh::from_slice(pre_data).expect("an offer account holds a valid OfferRecord");
            assert_eq!(offer.offer_id, offer_id, "offer id mismatch");

            let mut resp = Response::set_state(ActorState::empty()).event(event(
                OfferCancelled::SELECTOR_NAME,
                &OfferCancelled { offer_id },
            ));
            if caller_buyer != offer.buyer {
                let now = now.expect("non-buyer cancel requires `now` timestamp");
                assert!(now >= offer.expires_at, "offer has not expired yet");
                resp = bounded_window(resp, now);
            }
            if offer.price > 0 {
                resp = resp.send(native_token::custody_transfer(
                    offer_pda,
                    offer_seed(&offer_id),
                    offer.refund,
                    offer.price,
                ));
            }
            resp
        }
        Effect::AcceptOffer {
            offer_id,
            expected_target,
            signer,
            sealed,
            pay_to,
            treasury,
            fee_bps,
            now,
        } => {
            let offer_pda = offer_address(&program, &offer_id);
            assert_eq!(
                input.receiver.account_id, offer_pda,
                "the offer account does not match its id"
            );
            assert!(!pre_data.is_empty(), "offer does not exist");
            let offer: OfferRecord =
                borsh::from_slice(pre_data).expect("an offer account holds a valid OfferRecord");
            assert_eq!(offer.offer_id, offer_id, "offer id mismatch");
            assert_eq!(offer.target, expected_target, "offer target mismatch");
            assert!(now < offer.expires_at, "offer has expired");
            assert!(
                !sealed.is_empty(),
                "accepting an offer requires a sealed key handover"
            );
            check_content(&[], &sealed);
            assert_eq!(
                offer.holder_key.len(),
                HOLDER_KEY_LEN,
                "holder key must be {HOLDER_KEY_LEN} bytes"
            );

            let mut resp = Response::set_state(ActorState::empty()).event(event(
                OfferAccepted::SELECTOR_NAME,
                &OfferAccepted { offer_id },
            ));
            resp = bounded_window(resp, now);

            if offer.price > 0 {
                let (fee, net) = compute_fee_split(offer.price, fee_bps);
                let seed = offer_seed(&offer_id);
                if net > 0 {
                    resp = resp.send(native_token::custody_transfer(
                        offer_pda, seed, pay_to, net,
                    ));
                }
                if fee > 0 {
                    resp = resp.send(native_token::custody_transfer(
                        offer_pda, seed, treasury, fee,
                    ));
                }
                resp = resp.send(effect_msg(
                    config_address(&program),
                    program,
                    config_seed(),
                    &Effect::RequireFeeConfig { treasury, fee_bps },
                ));
            }

            match offer.target {
                OfferTarget::Collection {
                    collection_id,
                    term_index,
                } => resp.send(effect_msg(
                    collection_address(&program, &collection_id),
                    program,
                    collection_seed(&collection_id),
                    &Effect::AcceptFirstSale {
                        collection_id,
                        term_index,
                        creator: signer,
                        offer_id,
                        price: offer.price,
                        pay_to,
                        new_owner: offer.owner,
                        holder_key: offer.holder_key,
                        sealed,
                        now,
                    },
                )),
                OfferTarget::Renewal {
                    collection_id,
                    token_id,
                    term_index,
                } => resp.send(effect_msg(
                    collection_address(&program, &collection_id),
                    program,
                    collection_seed(&collection_id),
                    &Effect::AcceptRenewal {
                        collection_id,
                        token_id,
                        term_index,
                        creator: signer,
                        price: offer.price,
                        pay_to,
                        holder_key: offer.holder_key,
                        sealed,
                        now,
                    },
                )),
                OfferTarget::Token { token_id } => resp.send(effect_msg(
                    token_address(&program, &token_id),
                    program,
                    token_seed(&token_id),
                    &Effect::AcceptResale {
                        token_id,
                        seller: signer,
                        new_owner: offer.owner,
                        holder_key: offer.holder_key,
                        sealed,
                        now,
                    },
                )),
            }
        }
        Effect::AcceptFirstSale {
            collection_id,
            term_index,
            creator,
            offer_id,
            price,
            pay_to,
            new_owner,
            holder_key,
            sealed,
            now,
        } => {
            assert_eq!(
                input.receiver.account_id,
                collection_address(&program, &collection_id),
                "the collection account does not match its id"
            );
            assert!(!pre_data.is_empty(), "collection does not exist");
            let mut record: CollectionRecord =
                borsh::from_slice(pre_data).expect("a collection account holds a valid record");
            assert_eq!(record.collection_id, collection_id, "collection id mismatch");
            assert!(record.gated, "collection is not gated");
            assert_eq!(
                record.creator, creator,
                "only collection creator can accept first-sale offers"
            );
            assert!(record.minted < record.supply, "collection is sold out");
            let term = record
                .terms
                .get(usize::from(term_index))
                .expect("invalid term index");
            assert!(price >= term.price, "offer price is below term price");
            require_collection_payee(&record, price, pay_to);
            let serial = record.minted + 1;
            record.minted = serial;
            let expires = now
                .checked_add(term.duration_ms)
                .expect("ticket expiry overflows u64");
            let token_id = offer_token_id(&offer_id);
            let ticket = NftRecord {
                version: VERSION,
                token_id,
                owner: new_owner,
                collection: Some((collection_id, serial)),
                content: Vec::new(),
                sealed,
                linked: None,
                shielded: false,
                expires,
                frozen: false,
                deed_account: None,
                holder_key,
                ask: None,
            };
            let index = TicketIndex {
                version: VERSION,
                collection_id,
                serial,
                token_id,
            };
            Response::set_state(to_bytes(&record))
                .send(effect_msg(
                    token_address(&program, &token_id),
                    program,
                    token_seed(&token_id),
                    &Effect::Mint(ticket),
                ))
                .send(effect_msg(
                    ticket_index_address(&program, &collection_id, serial),
                    program,
                    ticket_index_seed(&collection_id, serial),
                    &Effect::WriteTicketIndex(index),
                ))
        }
        Effect::AcceptResale {
            token_id,
            seller,
            new_owner,
            holder_key,
            sealed,
            now,
        } => {
            assert_eq!(
                input.receiver.account_id,
                token_address(&program, &token_id),
                "the token account does not match its id"
            );
            let mut record = load_record(pre_data);
            assert_eq!(record.token_id, token_id, "token id mismatch");
            assert!(record.linked.is_none(), "linked tokens do not use ticket offers");
            assert!(!record.holder_key.is_empty(), "token is not a gated ticket");
            assert!(!is_house_ticket(&record), "house ticket cannot be sold");
            assert_eq!(record.owner, seller, "signer does not own this token");
            assert!(!record.shielded, "token is shielded; unshield before sale");
            assert!(!record.frozen, "token is frozen");
            assert!(now < record.expires, "ticket has expired; renew before sale");
            assert!(
                !sealed.is_empty(),
                "accepting an offer requires a sealed key handover"
            );
            record.owner = new_owner;
            record.holder_key = holder_key;
            record.sealed = sealed;
            record.ask = None;
            Response::set_state(to_bytes(&record))
                .event(event(Transferred::SELECTOR_NAME, &Transferred { token_id }))
        }
        Effect::SetAsk {
            token_id,
            signer,
            ask,
        } => {
            assert_eq!(
                input.receiver.account_id,
                token_address(&program, &token_id),
                "the token account does not match its id"
            );
            let mut record = load_record(pre_data);
            assert_eq!(record.token_id, token_id, "token id mismatch");
            assert!(!is_house_ticket(&record), "house ticket cannot be listed");
            assert_eq!(record.owner, signer, "signer does not own this token");
            assert!(!record.shielded, "token is shielded; unshield before listing");
            assert!(!record.frozen, "token is frozen");
            record.ask = ask;
            Response::set_state(to_bytes(&record))
                .event(event(AskUpdated::SELECTOR_NAME, &AskUpdated { token_id, ask }))
        }
        Effect::AcceptRenewal {
            collection_id,
            token_id,
            term_index,
            creator,
            price,
            pay_to,
            holder_key,
            sealed,
            now,
        } => {
            assert_eq!(
                input.receiver.account_id,
                collection_address(&program, &collection_id),
                "the collection account does not match its id"
            );
            assert!(!pre_data.is_empty(), "collection does not exist");
            let record: CollectionRecord =
                borsh::from_slice(pre_data).expect("a collection account holds a valid record");
            assert_eq!(record.collection_id, collection_id, "collection id mismatch");
            assert!(record.gated, "collection is not gated");
            assert_eq!(
                record.creator, creator,
                "only collection creator can accept renewal offers"
            );
            let term = record
                .terms
                .get(usize::from(term_index))
                .expect("invalid term index");
            assert!(price >= term.price, "offer price is below term price");
            require_collection_payee(&record, price, pay_to);
            Response::keep_state().send(effect_msg(
                token_address(&program, &token_id),
                program,
                token_seed(&token_id),
                &Effect::RenewTicket {
                    token_id,
                    collection_id,
                    holder_key,
                    sealed,
                    duration_ms: term.duration_ms,
                    now,
                },
            ))
        }
        Effect::RenewTicket {
            token_id,
            collection_id,
            holder_key,
            sealed,
            duration_ms,
            now,
        } => {
            assert_eq!(
                input.receiver.account_id,
                token_address(&program, &token_id),
                "the token account does not match its id"
            );
            let mut record = load_record(pre_data);
            assert_eq!(record.token_id, token_id, "token id mismatch");
            require_renewable_ticket(&record, &collection_id, &holder_key);
            let base = record.expires.max(now);
            let new_expires = base
                .checked_add(duration_ms)
                .expect("ticket expiry overflows u64");
            record.expires = new_expires;
            // The key handover: the box office wraps its newest key to the ticket's holder key.
            record.sealed = sealed;
            let resp = Response::set_state(to_bytes(&record)).event(event(
                ExpiryUpdated::SELECTOR_NAME,
                &ExpiryUpdated {
                    token_id,
                    expires: new_expires,
                },
            ));
            bounded_window(resp, now)
        }
        Effect::ValidateRenewalOffer {
            collection_id,
            term_index,
            price,
        } => {
            assert_eq!(
                input.receiver.account_id,
                collection_address(&program, &collection_id),
                "the collection account does not match its id"
            );
            assert!(!pre_data.is_empty(), "collection does not exist");
            let record: CollectionRecord =
                borsh::from_slice(pre_data).expect("a collection account holds a valid record");
            assert!(record.gated, "collection is not gated");
            let term = record
                .terms
                .get(usize::from(term_index))
                .expect("invalid term index");
            assert!(price >= term.price, "offer price is below term price");
            Response::keep_state()
        }
        Effect::ValidateRenewalTicket {
            token_id,
            collection_id,
            holder_key,
        } => {
            assert_eq!(
                input.receiver.account_id,
                token_address(&program, &token_id),
                "the token account does not match its id"
            );
            let record = load_record(pre_data);
            require_renewable_ticket(&record, &collection_id, &holder_key);
            Response::keep_state()
        }
        Effect::WriteTicketIndex(index) => {
            assert_eq!(
                input.from,
                Some(Actor::new(collection_address(&program, &index.collection_id), program)),
                "ticket index writes must come from the collection PDA"
            );
            assert_eq!(
                input.receiver.account_id,
                ticket_index_address(&program, &index.collection_id, index.serial),
                "the ticket index account does not match its serial"
            );
            assert!(pre_data.is_empty(), "ticket index already written");
            Response::set_state(to_bytes(&index))
        }
        Effect::SetHeadCommit {
            collection_id,
            creator,
            epoch,
            commit,
        } => {
            assert_eq!(
                input.receiver.account_id,
                collection_address(&program, &collection_id),
                "the collection account does not match its id"
            );
            assert!(!pre_data.is_empty(), "collection does not exist");
            let mut record: CollectionRecord =
                borsh::from_slice(pre_data).expect("a collection account holds a valid record");
            assert_eq!(record.collection_id, collection_id, "collection id mismatch");
            assert!(record.gated, "collection is not gated");
            assert_eq!(
                record.creator, creator,
                "only collection creator can update head commit"
            );
            assert!(
                epoch > record.head_epoch,
                "head epoch must strictly advance"
            );
            assert_ne!(commit, [0u8; 32], "head commit cannot be zero");
            record.head_epoch = epoch;
            record.head_commit = commit;
            Response::set_state(to_bytes(&record)).event(event(
                HeadCommitUpdated::SELECTOR_NAME,
                &HeadCommitUpdated {
                    collection_id,
                    epoch,
                    commit,
                },
            ))
        }
    }
}

fn handle_authority_sync(input: &ReceiveInput, op: AuthorityOp) -> Response {
    let program = input.receiver.program_account_id;

    match op {
        AuthorityOp::Mint {
            token_id,
            owner,
            linked,
            content,
            expires,
        } => {
            assert_eq!(
                input.receiver.account_id,
                token_address(&program, &token_id),
                "the token account does not match its id"
            );
            assert!(input.pre_state.is_empty(), "token id already minted");
            check_content(&content, &[]);
            let from = input.from.expect("authority mint requires a sender");
            assert_eq!(
                from,
                Actor::new(linked.authority_actor, linked.program),
                "sender must match linked authority"
            );
            let authority_program = linked.program;
            // Derived here, never sent: a linked token's collection is its authority's.
            let collection = Some((lns_collection_id(&authority_program), 0));
            let collection_id = collection.map(|(cid, _)| cid);
            let record = NftRecord {
                version: VERSION,
                token_id,
                owner,
                collection,
                content,
                sealed: Vec::new(),
                linked: Some(linked),
                shielded: false,
                expires,
                frozen: false,
                deed_account: None,
                holder_key: Vec::new(),
                ask: None,
            };
            Response::set_state(to_bytes(&record))
                .event(event(Minted::SELECTOR_NAME, &Minted { token_id }))
                .send(effect_msg(
                    config_address(&program),
                    program,
                    config_seed(),
                    &Effect::RequireAuthority {
                        program: authority_program,
                        collection_id,
                    },
                ))
        }
        AuthorityOp::Transfer {
            token_id,
            new_owner,
        } => {
            let (mut record, _) = load_linked(input, &token_id);
            assert!(
                !record.shielded,
                "token is shielded; unshield before transfer"
            );
            assert!(!record.frozen, "token is frozen");
            record.owner = new_owner;
            record.sealed = Vec::new();
            Response::set_state(to_bytes(&record))
                .event(event(Transferred::SELECTOR_NAME, &Transferred { token_id }))
        }
        AuthorityOp::Burn { token_id } => {
            let _ = load_linked(input, &token_id);
            Response::set_state(ActorState::empty())
                .event(event(Burned::SELECTOR_NAME, &Burned { token_id }))
        }
        AuthorityOp::SetExpiry { token_id, expires } => {
            let (mut record, _) = load_linked(input, &token_id);
            record.expires = expires;
            Response::set_state(to_bytes(&record)).event(event(
                ExpiryUpdated::SELECTOR_NAME,
                &ExpiryUpdated { token_id, expires },
            ))
        }
        AuthorityOp::Shield {
            token_id,
            deed_account,
            expires,
        } => {
            let (mut record, _) = load_linked(input, &token_id);
            assert!(!record.shielded, "token is already shielded");
            assert!(!record.frozen, "token is frozen");
            let seed = require_private_deed_target(program, &token_id, deed_account);
            record.shielded = true;
            record.deed_account = Some(deed_account);
            record.expires = expires;
            let deed = PrivateDeed {
                version: VERSION,
                collection_id: record.collection.map_or([0u8; 32], |(cid, _)| cid),
                token_id,
                expires,
            };
            Response::set_state(to_bytes(&record))
                .event(event(Shielded::SELECTOR_NAME, &Shielded { token_id }))
                .send(effect_msg(
                    deed_account,
                    program,
                    seed,
                    &Effect::WriteDeed(deed),
                ))
        }
        AuthorityOp::Unshield { token_id } => {
            let (mut record, _) = load_linked(input, &token_id);
            assert!(record.shielded, "token is not shielded");
            let deed_account = record.deed_account.take().expect("a shielded token keeps its deed account");
            let seed = require_private_deed_target(program, &token_id, deed_account);
            record.shielded = false;
            Response::set_state(to_bytes(&record))
                .event(event(Unshielded::SELECTOR_NAME, &Unshielded { token_id }))
                .send(effect_msg(
                    deed_account,
                    program,
                    seed,
                    &Effect::ClearDeed { token_id },
                ))
        }
        AuthorityOp::RefreshShielded { token_id, expires } => {
            let (mut record, _) = load_linked(input, &token_id);
            assert!(record.shielded, "token is not shielded");
            let deed_account = record.deed_account.expect("a shielded token keeps its deed account");
            let seed = require_private_deed_target(program, &token_id, deed_account);
            record.expires = expires;
            let deed = PrivateDeed {
                version: VERSION,
                collection_id: record.collection.map_or([0u8; 32], |(cid, _)| cid),
                token_id,
                expires,
            };
            Response::set_state(to_bytes(&record))
                .event(event(
                    ExpiryUpdated::SELECTOR_NAME,
                    &ExpiryUpdated { token_id, expires },
                ))
                .send(effect_msg(
                    deed_account,
                    program,
                    seed,
                    &Effect::UpdateDeed(deed),
                ))
        }
        AuthorityOp::SetFrozen { token_id, frozen } => {
            let (mut record, _) = load_linked(input, &token_id);
            record.frozen = frozen;
            Response::set_state(to_bytes(&record)).event(event(
                FrozenUpdated::SELECTOR_NAME,
                &FrozenUpdated { token_id, frozen },
            ))
        }
    }
}

fn handle_read_state(input: &ReceiveInput) -> Response {
    let reader = input
        .from
        .expect("ReadState requires a sender to reply to");
    Response::keep_state()
        .send(SyncMessage::new(reader, &StateReply::from(input)).with_lent_grant(input))
}

fn handle_require_holder(input: &ReceiveInput, tag: OwnerTag, now: Option<u64>) -> Response {
    let record = load_record(&input.pre_state);
    assert_eq!(record.owner, tag, "holder tag does not match token owner");
    assert!(!record.frozen, "token is frozen");
    if let Some(now) = now {
        assert!(now < record.expires, "token has expired");
        bounded_window(Response::keep_state(), now)
    } else {
        Response::keep_state()
    }
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use lee_core::{native_token::NATIVE_TOKEN_PROGRAM_ID, program::ValidityWindows};

    use super::*;

    const PROGRAM: AccountId = AccountId::new([7; 32]);
    const REGISTRY: AccountId = AccountId::new([9; 32]);
    const EVIL_PROGRAM: AccountId = AccountId::new([0x66; 32]);
    const READER_PROGRAM: AccountId = AccountId::new([0x55; 32]);
    const ADMIN: AccountId = AccountId::new([10; 32]);
    const TREASURY: AccountId = AccountId::new([11; 32]);
    const ALICE: AccountId = AccountId::new([1; 32]);
    const BOB: AccountId = AccountId::new([2; 32]);
    const CHARLIE: AccountId = AccountId::new([12; 32]);
    const PAYEE: AccountId = AccountId::new([3; 32]);
    const PAY_TO: AccountId = AccountId::new([13; 32]);
    const REFUND: AccountId = AccountId::new([14; 32]);
    const RECORD_PDA: AccountId = AccountId::new([0x41; 32]);
    /// The registry's settings PDA: the only actor that sends `AuthoritySync`.
    const AUTHORITY_PDA: AccountId = AccountId::new([0x40; 32]);
    const TOKEN_A: TokenId = [0xAA; 32];
    const TOKEN_B: TokenId = [0xBB; 32];
    const COLL: CollectionId = [0xCC; 32];
    const GATED_COLL: CollectionId = [0xDD; 32];
    const SLOT_A: NameId = [0x11; 32];
    const THIRTY_DAYS_MS: u64 = 30 * 24 * 60 * 60 * 1000;
    const ONE_YEAR_MS: u64 = 365 * 24 * 60 * 60 * 1000;

    fn test_holder_key(byte: u8) -> Vec<u8> {
        vec![byte; HOLDER_KEY_LEN]
    }

    fn lns_coll() -> CollectionId {
        lns_collection_id(&REGISTRY)
    }

    fn top_level_link() -> LinkedAuthority {
        LinkedAuthority {
            program: REGISTRY,
            authority_actor: AUTHORITY_PDA,
            target: SLOT_A,
            record_actor: RECORD_PDA,
        }
    }

    fn test_vpk(byte: u8) -> ViewingPublicKey {
        borsh::from_slice(&borsh::to_vec(&vec![byte; VPK_LEN]).unwrap()).unwrap()
    }

    struct Delivery {
        from: Option<Actor>,
        to: Actor,
        grants: BTreeSet<Actor>,
        pda_seeds: BTreeSet<PdaSeed>,
        message: Vec<u8>,
    }

    #[derive(Default)]
    struct Chain {
        states: BTreeMap<Actor, ActorState>,
        /// Private PDAs: `account_id -> (owning_program, seed)`.
        private_pdas: BTreeMap<AccountId, (AccountId, PdaSeed)>,
        /// Native transfers executed: `(from, to, amount)`.
        paid: Vec<(AccountId, AccountId, u128)>,
        /// Registry transfer hooks observed: `(from, to, hook)`.
        registry_hooks: Vec<(Actor, Actor, RegistryTransferHook)>,
        /// State replies observed by `READER_PROGRAM`: `(from, to, grants, reply)`.
        state_replies: Vec<(Actor, Actor, BTreeSet<Actor>, StateReply)>,
        /// Emitted events.
        events: Vec<(Actor, ProgramEvent)>,
        /// Intersected validity window of the last transaction.
        last_validity: ValidityWindows,
    }

    impl Chain {
        fn fund(&mut self, account: AccountId, amount: u128) {
            self.states.insert(
                Actor::native_balance(account),
                native_token::encode_balance(amount),
            );
        }

        fn balance(&self, account: AccountId) -> u128 {
            self.states
                .get(&Actor::native_balance(account))
                .map_or(0, |s| native_token::decode_balance(s).expect("valid balance"))
        }

        fn register_private_deed(
            &mut self,
            token_id: &TokenId,
            npk_byte: u8,
            vpk_byte: u8,
        ) -> AccountId {
            let npk = NullifierPublicKey([npk_byte; 32]);
            let vpk = test_vpk(vpk_byte);
            let addr = deed_address(&PROGRAM, token_id, &npk, &vpk);
            self.private_pdas.insert(addr, (PROGRAM, deed_seed(token_id)));
            addr
        }

        fn execute(
            &mut self,
            from: Option<Actor>,
            to: Actor,
            grants: BTreeSet<Actor>,
            message: &Message,
        ) {
            let mut next_states = self.states.clone();
            let mut validity = ValidityWindows::new_unbounded();
            let mut stack = vec![Delivery {
                from,
                to,
                grants,
                pda_seeds: BTreeSet::new(),
                message: to_bytes(message),
            }];

            while let Some(delivery) = stack.pop() {
                let mut effective_grants = delivery.grants.clone();
                if let Some(from_actor) = delivery.from {
                    if let Some(&(pda_prog, pda_seed)) =
                        self.private_pdas.get(&delivery.to.account_id)
                    {
                        if from_actor.program_account_id == pda_prog
                            && delivery.pda_seeds.contains(&pda_seed)
                        {
                            effective_grants.insert(delivery.to);
                        }
                    } else if delivery.pda_seeds.iter().any(|seed| {
                        AccountId::for_public_pda(&from_actor.program_account_id, seed)
                            == delivery.to.account_id
                    }) {
                        effective_grants.insert(delivery.to);
                    }
                }
                let pre_state = next_states
                    .get(&delivery.to)
                    .cloned()
                    .unwrap_or_else(ActorState::empty);
                let input = ReceiveInput {
                    receiver: delivery.to,
                    from: delivery.from,
                    grants: effective_grants.clone(),
                    pre_state,
                    message: delivery.message,
                };

                if delivery.to.program_account_id == PROGRAM {
                    let msg: Message = borsh::from_slice(&input.message).expect("decodes Message");
                    let resp = handle(&input, msg);
                    validity = validity
                        .intersect(resp.validity)
                        .expect("non-empty validity window intersection");
                    if let Some(post) = resp.post_state {
                        if post.is_empty() {
                            next_states.remove(&delivery.to);
                        } else {
                            next_states.insert(delivery.to, post);
                        }
                    }
                    for ev in resp.events {
                        self.events.push((delivery.to, ev));
                    }
                    for sync in resp.sync_messages.into_iter().rev() {
                        for g in &sync.grants {
                            assert!(
                                effective_grants.contains(g),
                                "actor attached unheld grant {g:?}"
                            );
                        }
                        stack.push(Delivery {
                            from: Some(delivery.to),
                            to: sync.to,
                            grants: sync.grants,
                            pda_seeds: sync.pda_seeds,
                            message: sync.message,
                        });
                    }
                } else if delivery.to.program_account_id == NATIVE_TOKEN_PROGRAM_ID {
                    let transition =
                        native_token::handle_message(&input).expect("native token succeeds");
                    if let Some(post) = transition.response.post_state {
                        if post.is_empty() {
                            next_states.remove(&delivery.to);
                        } else {
                            next_states.insert(delivery.to, post);
                        }
                    }
                    if let Ok(native_token::Message::Transfer { to, amount }) =
                        borsh::from_slice::<native_token::Message>(&input.message)
                    {
                        self.paid.push((delivery.to.account_id, to, amount));
                    }
                    for async_msg in transition.response.async_messages.into_iter().rev() {
                        stack.push(Delivery {
                            from: Some(delivery.to),
                            to: async_msg.to,
                            grants: BTreeSet::new(),
                            pda_seeds: BTreeSet::new(),
                            message: async_msg.message,
                        });
                    }
                } else if delivery.to.program_account_id == REGISTRY {
                    let hook: RegistryTransferHook =
                        borsh::from_slice(&input.message).expect("decodes RegistryTransferHook");
                    let sender = delivery.from.expect("hook must have sender");
                    self.registry_hooks.push((sender, delivery.to, hook));
                } else if delivery.to.program_account_id == READER_PROGRAM {
                    let reply: StateReply =
                        borsh::from_slice(&input.message).expect("decodes StateReply");
                    let sender = delivery.from.expect("reply must have sender");
                    self.state_replies
                        .push((sender, delivery.to, effective_grants, reply));
                } else {
                    panic!("unexpected target program {:?}", delivery.to.program_account_id);
                }
            }

            self.states = next_states;
            self.last_validity = validity;
        }

        fn run_instruction(
            &mut self,
            signer: AccountId,
            signed: bool,
            extra_grants: impl IntoIterator<Item = Actor>,
            instruction: Instruction,
        ) {
            let root = Actor::new(signer, PROGRAM);
            let mut grants: BTreeSet<Actor> = extra_grants.into_iter().collect();
            if signed {
                grants.insert(root);
            }
            self.execute(None, root, grants, &Message::Instruction(instruction));
        }

        fn run_authority(&mut self, from: Actor, token_id: &TokenId, op: AuthorityOp) {
            let to = Actor::new(token_address(&PROGRAM, token_id), PROGRAM);
            self.execute(Some(from), to, BTreeSet::new(), &Message::AuthoritySync(op));
        }

        fn configure_lns(&mut self) {
            self.run_instruction(
                ADMIN,
                true,
                [],
                Instruction::Configure {
                    admin: ADMIN,
                    authorities: vec![AuthorizedProgram {
                        program: REGISTRY,
                        collection_id: Some(lns_coll()),
                    }],
                    treasury: TREASURY,
                    fee_bps: DEFAULT_FEE_BPS,
                },
            );
        }

        fn mint_linked(&mut self, token_id: TokenId, owner: AccountId, link: LinkedAuthority, expires: u64) {
            let from = Actor::new(link.authority_actor, link.program);
            let tag = linked_owner_tag(&link.target, &owner);
            self.run_authority(
                from,
                &token_id,
                AuthorityOp::Mint {
                    token_id,
                    owner: tag,
                    linked: link,
                    content: br#"{"name":"LNS Deed"}"#.to_vec(),
                    expires,
                },
            );
        }

        fn record(&self, token_id: &TokenId) -> Option<NftRecord> {
            let data = self
                .states
                .get(&Actor::new(token_address(&PROGRAM, token_id), PROGRAM))?;
            (!data.is_empty()).then(|| borsh::from_slice(data).expect("valid NftRecord"))
        }

        fn offer(&self, offer_id: &OfferId) -> Option<OfferRecord> {
            let data = self
                .states
                .get(&Actor::new(offer_address(&PROGRAM, offer_id), PROGRAM))?;
            (!data.is_empty()).then(|| borsh::from_slice(data).expect("valid OfferRecord"))
        }

        fn ticket_index(&self, cid: &CollectionId, serial: u32) -> Option<TicketIndex> {
            let data = self
                .states
                .get(&Actor::new(ticket_index_address(&PROGRAM, cid, serial), PROGRAM))?;
            (!data.is_empty()).then(|| borsh::from_slice(data).expect("valid TicketIndex"))
        }

        fn deed(&self, deed_account: AccountId) -> Option<PrivateDeed> {
            let data = self.states.get(&Actor::new(deed_account, PROGRAM))?;
            (!data.is_empty()).then(|| borsh::from_slice(data).expect("valid PrivateDeed"))
        }

        fn collection_by_id(&self, cid: &CollectionId) -> CollectionRecord {
            let data = &self.states[&Actor::new(collection_address(&PROGRAM, cid), PROGRAM)];
            borsh::from_slice(data).expect("valid CollectionRecord")
        }

        fn collection(&self) -> CollectionRecord {
            self.collection_by_id(&COLL)
        }

        fn mint(&mut self, token_id: TokenId, minter: AccountId, content: &[u8]) {
            self.run_instruction(
                minter,
                true,
                [],
                Instruction::Mint {
                    token_id,
                    owner: None,
                    content: content.to_vec(),
                    sealed: vec![],
                },
            );
        }

        fn create(&mut self, price: u128, supply: u32) {
            self.run_instruction(
                ALICE,
                true,
                [],
                Instruction::CreateCollection {
                    collection_id: COLL,
                    payee: (price > 0).then_some(Payee::Public(PAYEE)),
                    price,
                    supply,
                    content: b"{\"name\":\"c\"}".to_vec(),
                    gated: false,
                    terms: vec![],
                },
            );
        }

        fn create_gated(&mut self, supply: u32, terms: Vec<Term>) {
            let has_paid = terms.iter().any(|t| t.price > 0);
            self.run_instruction(
                ALICE,
                true,
                [],
                Instruction::CreateCollection {
                    collection_id: GATED_COLL,
                    payee: has_paid.then_some(Payee::Public(PAYEE)),
                    price: 0,
                    supply,
                    content: b"{\"name\":\"Members Club\"}".to_vec(),
                    gated: true,
                    terms,
                },
            );
        }

        fn buy(&mut self, buyer: AccountId, serial: u32, price: u128) {
            let extra = if price > 0 {
                vec![Actor::native_balance(buyer)]
            } else {
                vec![]
            };
            self.run_instruction(
                buyer,
                true,
                extra,
                Instruction::MintFromCollection {
                    collection_id: COLL,
                    serial,
                    price,
                    payee: (price > 0).then_some(Payee::Public(PAYEE)),
                    payee_opening: None,
                    owner: None,
                    treasury: (price > 0).then_some(TREASURY),
                    fee_bps: DEFAULT_FEE_BPS,
                },
            );
        }
    }

    // ---- Ordinary (unlinked) NFT tests (v2 parity on v0.4.0) ----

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
                linked: None,
                shielded: false,
                expires: u64::MAX,
                frozen: false,
                deed_account: None,
                holder_key: vec![],
                ask: None,
            })
        );
    }

    #[test]
    fn mint_can_go_to_another_owner() {
        let mut chain = Chain::default();
        chain.run_instruction(
            ALICE,
            true,
            [],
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
        chain.run_instruction(
            ALICE,
            false,
            [],
            Instruction::Mint {
                token_id: TOKEN_A,
                owner: None,
                content: vec![],
                sealed: vec![],
            },
        );
    }

    #[test]
    fn transfer_changes_the_owner_and_can_reseal() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"data");
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::Transfer {
                token_id: TOKEN_A,
                new_owner: owner_tag(&TOKEN_A, &BOB),
                sealed: Some(b"for bob".to_vec()),
                now: None,
                linked_target: None,
            },
        );
        let record = chain.record(&TOKEN_A).expect("exists");
        assert_eq!(record.owner, owner_tag(&TOKEN_A, &BOB));
        assert_eq!(record.sealed, b"for bob");
        assert_eq!(record.content, b"data");
        assert!(chain.registry_hooks.is_empty());
    }

    #[test]
    #[should_panic(expected = "signer does not own this token")]
    fn non_owner_cannot_transfer() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"data");
        chain.run_instruction(
            BOB,
            true,
            [],
            Instruction::Transfer {
                token_id: TOKEN_A,
                new_owner: owner_tag(&TOKEN_A, &BOB),
                sealed: None,
                now: None,
                linked_target: None,
            },
        );
    }

    #[test]
    fn burn_removes_the_record() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"data");
        chain.run_instruction(ALICE, true, [], Instruction::Burn { token_id: TOKEN_A });
        assert_eq!(chain.record(&TOKEN_A), None);
    }

    #[test]
    #[should_panic(expected = "signer does not own this token")]
    fn non_owner_cannot_burn() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"data");
        chain.run_instruction(BOB, true, [], Instruction::Burn { token_id: TOKEN_A });
    }

    #[test]
    #[should_panic(expected = "token does not exist")]
    fn cannot_burn_unminted_token() {
        let mut chain = Chain::default();
        chain.run_instruction(ALICE, true, [], Instruction::Burn { token_id: TOKEN_A });
    }

    #[test]
    fn two_tokens_are_independent() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"a");
        chain.mint(TOKEN_B, BOB, b"b");
        chain.run_instruction(ALICE, true, [], Instruction::Burn { token_id: TOKEN_A });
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
    fn a_paid_collection_sells_in_order_and_splits_the_treasury_fee() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.fund(BOB, 2_000);
        chain.fund(ALICE, 2_000);
        chain.create(1_000, 2);
        chain.buy(BOB, 1, 1_000);
        chain.buy(ALICE, 2, 1_000);
        assert_eq!(chain.collection().minted, 2);
        assert_eq!(
            chain.paid,
            vec![
                (BOB, PAYEE, 975),
                (BOB, TREASURY, 25),
                (ALICE, PAYEE, 975),
                (ALICE, TREASURY, 25),
            ]
        );
        assert_eq!(chain.balance(PAYEE), 1_950);
        assert_eq!(chain.balance(TREASURY), 50);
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
    #[should_panic(expected = "payer must authorize native balance transfer")]
    fn paid_mint_requires_native_balance_grant() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.fund(BOB, 1_000);
        chain.create(500, 1);
        chain.run_instruction(
            BOB,
            true,
            [],
            Instruction::MintFromCollection {
                collection_id: COLL,
                serial: 1,
                price: 500,
                payee: Some(Payee::Public(PAYEE)),
                payee_opening: None,
                owner: None,
                treasury: Some(TREASURY),
                fee_bps: DEFAULT_FEE_BPS,
            },
        );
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
        chain.configure_lns();
        chain.fund(BOB, 1_000);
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

    fn private_payee() -> Payee {
        Payee::Private {
            npk: [9; 32],
            vpk: vec![5; VPK_LEN],
        }
    }

    #[test]
    fn a_private_payee_is_paid_at_the_account_its_keys_and_opening_give() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.fund(BOB, 1_000);
        let payee = private_payee();
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::CreateCollection {
                collection_id: COLL,
                payee: Some(payee.clone()),
                price: 1_000,
                supply: 3,
                content: vec![],
                gated: false,
                terms: vec![],
            },
        );
        let opening = [4; 32];
        let expected = payee.account(Some(opening));
        chain.run_instruction(
            BOB,
            true,
            [Actor::native_balance(BOB)],
            Instruction::MintFromCollection {
                collection_id: COLL,
                serial: 1,
                price: 1_000,
                payee: Some(payee.clone()),
                payee_opening: Some(opening),
                owner: None,
                treasury: Some(TREASURY),
                fee_bps: DEFAULT_FEE_BPS,
            },
        );
        assert_eq!(chain.paid, vec![(BOB, expected, 975), (BOB, TREASURY, 25)]);
        assert_ne!(expected, payee.account(Some([5; 32])));
        assert_ne!(expected, payee.account(None));
    }

    #[test]
    #[should_panic(expected = "price or payee does not match")]
    fn a_private_payee_cannot_be_swapped_for_other_keys() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.fund(BOB, 1_000);
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::CreateCollection {
                collection_id: COLL,
                payee: Some(private_payee()),
                price: 500,
                supply: 3,
                content: vec![],
                gated: false,
                terms: vec![],
            },
        );
        let other = Payee::Private {
            npk: [8; 32],
            vpk: vec![5; VPK_LEN],
        };
        chain.run_instruction(
            BOB,
            true,
            [Actor::native_balance(BOB)],
            Instruction::MintFromCollection {
                collection_id: COLL,
                serial: 1,
                price: 500,
                payee: Some(other),
                payee_opening: Some([4; 32]),
                owner: None,
                treasury: Some(TREASURY),
                fee_bps: DEFAULT_FEE_BPS,
            },
        );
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
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::CreateCollection {
                collection_id: COLL,
                payee: None,
                price: 5,
                supply: 1,
                content: vec![],
                gated: false,
                terms: vec![],
            },
        );
    }

    #[test]
    #[should_panic(expected = "supply must be")]
    fn zero_supply_is_refused() {
        let mut chain = Chain::default();
        chain.create(0, 0);
    }

    // ---- Actor boundary & Config tests ----

    #[test]
    #[should_panic(expected = "effects may only be sent by this program")]
    fn direct_effect_from_root_is_refused() {
        let mut chain = Chain::default();
        let to = Actor::new(token_address(&PROGRAM, &TOKEN_A), PROGRAM);
        chain.execute(
            None,
            to,
            BTreeSet::new(),
            &Message::Effect(Effect::Burn {
                token_id: TOKEN_A,
                signer: owner_tag(&TOKEN_A, &ALICE),
            }),
        );
    }

    #[test]
    #[should_panic(expected = "effects may only be sent by this program")]
    fn direct_effect_from_foreign_program_is_refused() {
        let mut chain = Chain::default();
        let to = Actor::new(token_address(&PROGRAM, &TOKEN_A), PROGRAM);
        chain.execute(
            Some(Actor::new(RECORD_PDA, EVIL_PROGRAM)),
            to,
            BTreeSet::new(),
            &Message::Effect(Effect::Burn {
                token_id: TOKEN_A,
                signer: owner_tag(&TOKEN_A, &ALICE),
            }),
        );
    }

    #[test]
    fn configure_sets_admin_and_authorities_and_allows_admin_update() {
        let mut chain = Chain::default();
        chain.configure_lns();
        let cfg_bytes = &chain.states[&Actor::new(config_address(&PROGRAM), PROGRAM)];
        let cfg: Config = borsh::from_slice(cfg_bytes).unwrap();
        assert_eq!(cfg.version, VERSION);
        assert_eq!(cfg.admin, ADMIN);
        assert_eq!(cfg.treasury, TREASURY);
        assert_eq!(cfg.fee_bps, DEFAULT_FEE_BPS);
        assert_eq!(cfg.authorities.len(), 1);
        assert_eq!(cfg.authorities[0].program, REGISTRY);

        // Admin rotates admin to BOB
        chain.run_instruction(
            ADMIN,
            true,
            [],
            Instruction::Configure {
                admin: BOB,
                authorities: cfg.authorities,
                treasury: TREASURY,
                fee_bps: DEFAULT_FEE_BPS,
            },
        );
        let cfg_bytes = &chain.states[&Actor::new(config_address(&PROGRAM), PROGRAM)];
        let cfg: Config = borsh::from_slice(cfg_bytes).unwrap();
        assert_eq!(cfg.admin, BOB);
    }

    #[test]
    #[should_panic(expected = "only config admin can update config")]
    fn non_admin_cannot_update_config() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::Configure {
                admin: ALICE,
                authorities: vec![],
                treasury: TREASURY,
                fee_bps: DEFAULT_FEE_BPS,
            },
        );
    }

    #[test]
    #[should_panic(expected = "duplicate authority program")]
    fn configure_rejects_duplicate_authority() {
        let mut chain = Chain::default();
        chain.run_instruction(
            ADMIN,
            true,
            [],
            Instruction::Configure {
                admin: ADMIN,
                authorities: vec![
                    AuthorizedProgram {
                        program: REGISTRY,
                        collection_id: Some(lns_coll()),
                    },
                    AuthorizedProgram {
                        program: REGISTRY,
                        collection_id: None,
                    },
                ],
                treasury: TREASURY,
                fee_bps: DEFAULT_FEE_BPS,
            },
        );
    }

    #[test]
    #[should_panic(expected = "collection id is reserved for a linked authority")]
    fn create_collection_refuses_reserved_authority_collection_id() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::CreateCollection {
                collection_id: lns_coll(),
                payee: None,
                price: 0,
                supply: 10,
                content: vec![],
                gated: false,
                terms: vec![],
            },
        );
    }

    // ---- Linked token (LNS) lifecycle tests ----

    #[test]
    fn authority_mint_creates_linked_record_in_the_authoritys_collection() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), 2_000_000);

        let rec_a = chain.record(&TOKEN_A).expect("top-level exists");
        assert_eq!(rec_a.owner, linked_owner_tag(&SLOT_A, &ALICE));
        assert_eq!(record_owner_tag(&rec_a, &ALICE), rec_a.owner);
        assert_eq!(rec_a.linked, Some(top_level_link()));
        assert_eq!(rec_a.collection, Some((lns_coll(), 0)));
        assert_eq!(rec_a.expires, 2_000_000);
        assert!(!rec_a.shielded);
        assert!(!rec_a.frozen);
        assert_eq!(rec_a.deed_account, None);
    }

    #[test]
    #[should_panic(expected = "nft config is not initialized")]
    fn authority_mint_refused_when_config_uninitialized() {
        let mut chain = Chain::default();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), u64::MAX);
    }

    #[test]
    #[should_panic(expected = "sender program is not an authorized linking authority")]
    fn authority_mint_refused_for_unauthorized_program() {
        let mut chain = Chain::default();
        chain.configure_lns();
        let link = LinkedAuthority {
            program: EVIL_PROGRAM,
            authority_actor: AUTHORITY_PDA,
            target: SLOT_A,
            record_actor: RECORD_PDA,
        };
        chain.run_authority(
            Actor::new(AUTHORITY_PDA, EVIL_PROGRAM),
            &TOKEN_A,
            AuthorityOp::Mint {
                token_id: TOKEN_A,
                owner: linked_owner_tag(&SLOT_A, &ALICE),
                linked: link,
                content: vec![],
                expires: u64::MAX,
            },
        );
    }

    #[test]
    #[should_panic(expected = "sender must match linked authority")]
    fn authority_mint_refused_when_sent_by_the_record_instead_of_the_authority_actor() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.run_authority(
            Actor::new(RECORD_PDA, REGISTRY),
            &TOKEN_A,
            AuthorityOp::Mint {
                token_id: TOKEN_A,
                owner: linked_owner_tag(&SLOT_A, &ALICE),
                linked: top_level_link(),
                content: vec![],
                expires: u64::MAX,
            },
        );
    }

    #[test]
    #[should_panic(expected = "authority mint collection_id does not match pinned collection")]
    fn authority_mint_refused_when_collection_mismatches_pin() {
        let mut chain = Chain::default();
        chain.run_instruction(
            ADMIN,
            true,
            [],
            Instruction::Configure {
                admin: ADMIN,
                authorities: vec![AuthorizedProgram {
                    program: REGISTRY,
                    collection_id: Some(COLL),
                }],
                treasury: TREASURY,
                fee_bps: DEFAULT_FEE_BPS,
            },
        );
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), u64::MAX);
    }

    #[test]
    fn authority_transfer_updates_owner_without_callback() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), 5_000_000);
        let bob_tag = linked_owner_tag(&SLOT_A, &BOB);
        chain.run_authority(
            Actor::new(AUTHORITY_PDA, REGISTRY),
            &TOKEN_A,
            AuthorityOp::Transfer {
                token_id: TOKEN_A,
                new_owner: bob_tag,
            },
        );
        assert_eq!(chain.record(&TOKEN_A).unwrap().owner, bob_tag);
        assert!(chain.registry_hooks.is_empty(), "Path A must not call back");
    }

    #[test]
    #[should_panic(expected = "sender is not the token's linked authority")]
    fn authority_transfer_refused_from_wrong_record_actor() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), 5_000_000);
        chain.run_authority(
            Actor::new(RECORD_PDA, REGISTRY),
            &TOKEN_A,
            AuthorityOp::Transfer {
                token_id: TOKEN_A,
                new_owner: linked_owner_tag(&SLOT_A, &BOB),
            },
        );
    }

    #[test]
    #[should_panic(expected = "token has no linked authority")]
    fn authority_transfer_refused_on_unlinked_token() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"{}");
        chain.run_authority(
            Actor::new(AUTHORITY_PDA, REGISTRY),
            &TOKEN_A,
            AuthorityOp::Transfer {
                token_id: TOKEN_A,
                new_owner: owner_tag(&TOKEN_A, &BOB),
            },
        );
    }

    #[test]
    fn linked_nft_transfer_moves_owner_notifies_registry_and_bounds_window() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), 5_000_000);

        let now = 1_000_000;
        let bob_tag = linked_owner_tag(&SLOT_A, &BOB);
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::Transfer {
                token_id: TOKEN_A,
                new_owner: bob_tag,
                sealed: None,
                now: Some(now),
                linked_target: Some(SLOT_A),
            },
        );

        let rec = chain.record(&TOKEN_A).unwrap();
        assert_eq!(rec.owner, bob_tag);
        assert_eq!(chain.last_validity.timestamps.start(), Some(now));
        assert_eq!(
            chain.last_validity.timestamps.end(),
            Some(now + TIME_WINDOW_MS)
        );
        assert_eq!(chain.registry_hooks.len(), 1);
        let (from, to, hook) = &chain.registry_hooks[0];
        assert_eq!(*from, Actor::new(token_address(&PROGRAM, &TOKEN_A), PROGRAM));
        assert_eq!(*to, Actor::new(RECORD_PDA, REGISTRY));
        assert_eq!(
            *hook,
            RegistryTransferHook {
                id: SLOT_A,
                token_id: TOKEN_A,
                expected_old_owner: linked_owner_tag(&SLOT_A, &ALICE),
                new_owner: bob_tag,
                now,
            }
        );
    }

    #[test]
    #[should_panic(expected = "linked token has expired")]
    fn linked_nft_transfer_refused_when_expired_or_in_grace() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), 1_000_000);
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::Transfer {
                token_id: TOKEN_A,
                new_owner: linked_owner_tag(&SLOT_A, &BOB),
                sealed: None,
                now: Some(1_000_000),
                linked_target: Some(SLOT_A),
            },
        );
    }

    #[test]
    #[should_panic(expected = "linked token transfer requires `now` timestamp")]
    fn linked_nft_transfer_refused_without_now() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), 5_000_000);
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::Transfer {
                token_id: TOKEN_A,
                new_owner: linked_owner_tag(&SLOT_A, &BOB),
                sealed: None,
                now: None,
                linked_target: Some(SLOT_A),
            },
        );
    }

    #[test]
    #[should_panic(expected = "linked token transfer must use linked target")]
    fn linked_nft_transfer_refused_with_missing_or_wrong_linked_target() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), 5_000_000);
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::Transfer {
                token_id: TOKEN_A,
                new_owner: linked_owner_tag(&SLOT_A, &BOB),
                sealed: None,
                now: Some(1_000),
                linked_target: None,
            },
        );
    }

    #[test]
    #[should_panic(expected = "signer does not own this token")]
    fn linked_nft_transfer_refused_for_non_owner() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), 5_000_000);
        chain.run_instruction(
            BOB,
            true,
            [],
            Instruction::Transfer {
                token_id: TOKEN_A,
                new_owner: linked_owner_tag(&SLOT_A, &BOB),
                sealed: None,
                now: Some(1_000),
                linked_target: Some(SLOT_A),
            },
        );
    }

    #[test]
    #[should_panic(expected = "linked token can only be burned by its linked authority")]
    fn direct_burn_on_linked_token_is_refused() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), 5_000_000);
        chain.run_instruction(ALICE, true, [], Instruction::Burn { token_id: TOKEN_A });
    }

    #[test]
    fn authority_set_expiry_unfreezes_after_renewal() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), 1_000);
        chain.run_authority(
            Actor::new(AUTHORITY_PDA, REGISTRY),
            &TOKEN_A,
            AuthorityOp::SetExpiry {
                token_id: TOKEN_A,
                expires: 9_000_000,
            },
        );
        assert_eq!(chain.record(&TOKEN_A).unwrap().expires, 9_000_000);
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::Transfer {
                token_id: TOKEN_A,
                new_owner: linked_owner_tag(&SLOT_A, &BOB),
                sealed: None,
                now: Some(2_000),
                linked_target: Some(SLOT_A),
            },
        );
        assert_eq!(chain.record(&TOKEN_A).unwrap().owner, linked_owner_tag(&SLOT_A, &BOB));
    }

    #[test]
    #[should_panic(expected = "token is frozen")]
    fn authority_set_frozen_blocks_direct_transfer() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), 9_000_000);
        chain.run_authority(
            Actor::new(AUTHORITY_PDA, REGISTRY),
            &TOKEN_A,
            AuthorityOp::SetFrozen {
                token_id: TOKEN_A,
                frozen: true,
            },
        );
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::Transfer {
                token_id: TOKEN_A,
                new_owner: linked_owner_tag(&SLOT_A, &BOB),
                sealed: None,
                now: Some(2_000),
                linked_target: Some(SLOT_A),
            },
        );
    }

    #[test]
    fn authority_unfreeze_restores_transfer() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), 9_000_000);
        let auth = Actor::new(AUTHORITY_PDA, REGISTRY);
        chain.run_authority(
            auth,
            &TOKEN_A,
            AuthorityOp::SetFrozen {
                token_id: TOKEN_A,
                frozen: true,
            },
        );
        chain.run_authority(
            auth,
            &TOKEN_A,
            AuthorityOp::SetFrozen {
                token_id: TOKEN_A,
                frozen: false,
            },
        );
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::Transfer {
                token_id: TOKEN_A,
                new_owner: linked_owner_tag(&SLOT_A, &BOB),
                sealed: None,
                now: Some(2_000),
                linked_target: Some(SLOT_A),
            },
        );
        assert_eq!(chain.record(&TOKEN_A).unwrap().owner, linked_owner_tag(&SLOT_A, &BOB));
    }

    #[test]
    fn authority_burn_succeeds_even_when_frozen_and_shielded_and_allows_remint() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), 1_000);
        let deed_pda = chain.register_private_deed(&TOKEN_A, 1, 2);
        let auth = Actor::new(AUTHORITY_PDA, REGISTRY);
        chain.run_authority(
            auth,
            &TOKEN_A,
            AuthorityOp::Shield {
                token_id: TOKEN_A,
                deed_account: deed_pda,
                expires: 1_000,
            },
        );
        chain.run_authority(
            auth,
            &TOKEN_A,
            AuthorityOp::SetFrozen {
                token_id: TOKEN_A,
                frozen: true,
            },
        );
        // Lapsed re-registration burns old T1 and mints fresh T2.
        chain.run_authority(auth, &TOKEN_A, AuthorityOp::Burn { token_id: TOKEN_A });
        assert_eq!(chain.record(&TOKEN_A), None);

        chain.mint_linked(TOKEN_B, BOB, top_level_link(), 9_000_000);
        assert_eq!(chain.record(&TOKEN_B).unwrap().owner, linked_owner_tag(&SLOT_A, &BOB));
    }

    // ---- LP-0001 PrivateDeed Shield / Unshield / Refresh / ReadState / RequireHolder ----

    #[test]
    fn unlinked_token_shield_read_state_and_unshield_round_trip() {
        let mut chain = Chain::default();
        chain.create(0, 10);
        chain.buy(ALICE, 1, 0);
        let tid = serial_token_id(&COLL, 1);
        let deed_pda = chain.register_private_deed(&tid, 3, 4);

        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::Shield {
                token_id: tid,
                deed_account: deed_pda,
            },
        );
        assert!(chain.record(&tid).unwrap().shielded);
        assert_eq!(
            chain.deed(deed_pda),
            Some(PrivateDeed {
                version: VERSION,
                collection_id: COLL,
                token_id: tid,
                expires: u64::MAX,
            })
        );

        // Gate reads PrivateDeed via Message::ReadState, lending its own grant.
        let gate = Actor::new(ALICE, READER_PROGRAM);
        let deed_actor = Actor::new(deed_pda, PROGRAM);
        chain.execute(Some(gate), deed_actor, BTreeSet::from([gate]), &Message::ReadState);
        assert_eq!(chain.state_replies.len(), 1);
        let (reply_from, reply_to, returned_grants, reply) = &chain.state_replies[0];
        assert_eq!(*reply_from, deed_actor);
        assert_eq!(*reply_to, gate);
        assert!(returned_grants.contains(&gate));
        let decoded: PrivateDeed = borsh::from_slice(&reply.state).unwrap();
        assert_eq!(decoded.collection_id, COLL);
        assert_eq!(decoded.token_id, tid);

        // Unshield clears deed_pda and re-enables transfer.
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::Unshield {
                token_id: tid,
                deed_account: deed_pda,
            },
        );
        assert!(!chain.record(&tid).unwrap().shielded);
        assert_eq!(chain.deed(deed_pda), None);
    }

    #[test]
    #[should_panic(expected = "token is shielded; unshield before transfer")]
    fn shielded_unlinked_token_cannot_transfer() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"{}");
        let deed_pda = chain.register_private_deed(&TOKEN_A, 3, 4);
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::Shield {
                token_id: TOKEN_A,
                deed_account: deed_pda,
            },
        );
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::Transfer {
                token_id: TOKEN_A,
                new_owner: owner_tag(&TOKEN_A, &BOB),
                sealed: None,
                now: None,
                linked_target: None,
            },
        );
    }

    #[test]
    #[should_panic(expected = "token is shielded; unshield before burn")]
    fn shielded_unlinked_token_cannot_burn() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"{}");
        let deed_pda = chain.register_private_deed(&TOKEN_A, 3, 4);
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::Shield {
                token_id: TOKEN_A,
                deed_account: deed_pda,
            },
        );
        chain.run_instruction(ALICE, true, [], Instruction::Burn { token_id: TOKEN_A });
    }

    #[test]
    fn authority_shield_set_expiry_refresh_and_unshield_linked_token() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), 1_000_000);
        let deed_pda = chain.register_private_deed(&TOKEN_A, 5, 6);
        let auth = Actor::new(AUTHORITY_PDA, REGISTRY);

        chain.run_authority(
            auth,
            &TOKEN_A,
            AuthorityOp::Shield {
                token_id: TOKEN_A,
                deed_account: deed_pda,
                expires: 1_000_000,
            },
        );
        assert!(chain.record(&TOKEN_A).unwrap().shielded);
        assert_eq!(chain.deed(deed_pda).unwrap().expires, 1_000_000);
        assert_eq!(chain.deed(deed_pda).unwrap().collection_id, lns_coll());

        // Public renewal while shielded updates NftRecord.expires.
        chain.run_authority(
            auth,
            &TOKEN_A,
            AuthorityOp::SetExpiry {
                token_id: TOKEN_A,
                expires: 9_000_000,
            },
        );
        assert_eq!(chain.record(&TOKEN_A).unwrap().expires, 9_000_000);
        assert_eq!(chain.deed(deed_pda).unwrap().expires, 1_000_000);

        assert_eq!(chain.record(&TOKEN_A).unwrap().deed_account, Some(deed_pda));

        // Private RefreshShielded bumps PrivateDeed.expires at the stored deed account.
        chain.run_authority(
            auth,
            &TOKEN_A,
            AuthorityOp::RefreshShielded {
                token_id: TOKEN_A,
                expires: 9_000_000,
            },
        );
        assert_eq!(chain.deed(deed_pda).unwrap().expires, 9_000_000);

        // Unshield clears deed_pda and unlocks transfer.
        chain.run_authority(
            auth,
            &TOKEN_A,
            AuthorityOp::Unshield { token_id: TOKEN_A },
        );
        assert!(!chain.record(&TOKEN_A).unwrap().shielded);
        assert_eq!(chain.record(&TOKEN_A).unwrap().deed_account, None);
        assert_eq!(chain.deed(deed_pda), None);
    }

    #[test]
    #[should_panic(expected = "linked token must be shielded through its linked authority")]
    fn direct_shield_on_linked_token_is_refused() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), 5_000_000);
        let deed_pda = chain.register_private_deed(&TOKEN_A, 1, 2);
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::Shield {
                token_id: TOKEN_A,
                deed_account: deed_pda,
            },
        );
    }

    #[test]
    #[should_panic(expected = "token is shielded; unshield before transfer")]
    fn authority_transfer_refused_while_shielded() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), 5_000_000);
        let deed_pda = chain.register_private_deed(&TOKEN_A, 1, 2);
        let auth = Actor::new(AUTHORITY_PDA, REGISTRY);
        chain.run_authority(
            auth,
            &TOKEN_A,
            AuthorityOp::Shield {
                token_id: TOKEN_A,
                deed_account: deed_pda,
                expires: 5_000_000,
            },
        );
        chain.run_authority(
            auth,
            &TOKEN_A,
            AuthorityOp::Transfer {
                token_id: TOKEN_A,
                new_owner: linked_owner_tag(&SLOT_A, &BOB),
            },
        );
    }

    #[test]
    #[should_panic(expected = "deed must be a private PDA")]
    fn shield_refuses_public_pda_as_deed_account() {
        let mut chain = Chain::default();
        chain.mint(TOKEN_A, ALICE, b"{}");
        let public_deed = AccountId::for_public_pda(&PROGRAM, &deed_seed(&TOKEN_A));
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::Shield {
                token_id: TOKEN_A,
                deed_account: public_deed,
            },
        );
    }

    #[test]
    #[should_panic(expected = "ReadState requires a sender to reply to")]
    fn read_state_from_root_is_refused() {
        let mut chain = Chain::default();
        let to = Actor::new(token_address(&PROGRAM, &TOKEN_A), PROGRAM);
        chain.execute(None, to, BTreeSet::new(), &Message::ReadState);
    }

    #[test]
    fn require_holder_checks_owner_and_expiry_window() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), 5_000_000);
        let to = Actor::new(token_address(&PROGRAM, &TOKEN_A), PROGRAM);
        let now = 1_000_000;
        chain.execute(
            None,
            to,
            BTreeSet::new(),
            &Message::RequireHolder {
                tag: linked_owner_tag(&SLOT_A, &ALICE),
                now: Some(now),
            },
        );
        assert_eq!(chain.last_validity.timestamps.start(), Some(now));
        assert_eq!(
            chain.last_validity.timestamps.end(),
            Some(now + TIME_WINDOW_MS)
        );
    }

    #[test]
    #[should_panic(expected = "token has expired")]
    fn require_holder_rejects_expired_token() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.mint_linked(TOKEN_A, ALICE, top_level_link(), 1_000);
        let to = Actor::new(token_address(&PROGRAM, &TOKEN_A), PROGRAM);
        chain.execute(
            None,
            to,
            BTreeSet::new(),
            &Message::RequireHolder {
                tag: linked_owner_tag(&SLOT_A, &ALICE),
                now: Some(1_000),
            },
        );
    }

    // ---- Exact Borsh encoding vectors ----

    fn test_link_bytes() -> (LinkedAuthority, Vec<u8>) {
        let linked = LinkedAuthority {
            program: AccountId::new([0x09; 32]),
            authority_actor: AccountId::new([0x40; 32]),
            target: [0x11; 32],
            record_actor: AccountId::new([0x41; 32]),
        };
        let bytes: Vec<u8> = [&[0x09; 32][..], &[0x40; 32], &[0x11; 32], &[0x41; 32]].concat();
        (linked, bytes)
    }

    #[test]
    fn borsh_vector_linked_authority() {
        let (linked, expected) = test_link_bytes();
        assert_eq!(expected.len(), 128);
        assert_eq!(to_bytes(&linked), expected);
        assert_eq!(borsh::from_slice::<LinkedAuthority>(&expected).unwrap(), linked);
    }

    #[test]
    fn borsh_vector_nft_record_and_private_deed() {
        let (linked, _) = test_link_bytes();
        let expires: u64 = 0x0102_0304_0506_0708;
        let rec = NftRecord {
            version: 3,
            token_id: [0xAA; 32],
            owner: [0xBB; 32],
            collection: Some(([0xCC; 32], 0)),
            content: b"{}".to_vec(),
            sealed: vec![],
            linked: Some(linked.clone()),
            shielded: false,
            expires,
            frozen: false,
            deed_account: None,
            holder_key: vec![],
            ask: None,
        };
        let expected_rec: Vec<u8> = [
            &[0x03][..],                        // version = 3
            &[0xAA; 32],                        // token_id
            &[0xBB; 32],                        // owner
            &[0x01],                            // collection = Some
            &[0xCC; 32],                        // collection_id
            &[0x00, 0x00, 0x00, 0x00],          // serial = 0
            &[0x02, 0x00, 0x00, 0x00],          // content len = 2
            b"{}",                              // content
            &[0x00, 0x00, 0x00, 0x00],          // sealed len = 0
            &[0x01],                            // linked = Some
            &to_bytes(&linked),                 // LinkedAuthority (128 bytes)
            &[0x00],                            // shielded = false
            &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01], // expires LE
            &[0x00],                            // frozen = false
            &[0x00],                            // deed_account = None
            &[0x00, 0x00, 0x00, 0x00],          // holder_key len = 0
            &[0x00],                            // ask = None
        ]
        .concat();
        assert_eq!(to_bytes(&rec), expected_rec);
        assert_eq!(borsh::from_slice::<NftRecord>(&expected_rec).unwrap(), rec);

        let deed = PrivateDeed {
            version: 3,
            collection_id: [0xCC; 32],
            token_id: [0xAA; 32],
            expires,
        };
        let expected_deed: Vec<u8> = [
            &[0x03][..],
            &[0xCC; 32],
            &[0xAA; 32],
            &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01],
        ]
        .concat();
        assert_eq!(expected_deed.len(), 73);
        assert_eq!(to_bytes(&deed), expected_deed);
        assert_eq!(
            borsh::from_slice::<PrivateDeed>(&expected_deed).unwrap(),
            deed
        );
    }

    #[test]
    fn borsh_vector_registry_transfer_hook() {
        let hook = RegistryTransferHook {
            id: [0x11; 32],
            token_id: [0xAA; 32],
            expected_old_owner: [0x10; 32],
            new_owner: [0x20; 32],
            now: 1_000,
        };
        let expected: Vec<u8> = [
            &[0x03][..],                                       // names_core::Message::NftTransferHook (variant 3)
            &[0x11; 32],                                       // id (slot_id)
            &[0xAA; 32],                                       // token_id
            &[0x10; 32],                                       // expected_old_owner
            &[0x20; 32],                                       // new_owner
            &[0xE8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // now = 1000 LE
        ]
        .concat();
        assert_eq!(expected.len(), 137);
        assert_eq!(to_bytes(&hook), expected);
        assert_eq!(
            borsh::from_slice::<RegistryTransferHook>(&expected).unwrap(),
            hook
        );
    }

    #[test]
    fn borsh_vector_authority_sync_and_read_messages() {
        // Message::AuthoritySync(AuthorityOp::Mint) => 0x02 || 0x00 || ...
        let (link, _) = test_link_bytes();
        let mint = Message::AuthoritySync(AuthorityOp::Mint {
            token_id: [0xAA; 32],
            owner: [0xBB; 32],
            linked: link.clone(),
            content: b"{}".to_vec(),
            expires: 1_000,
        });
        let expected_mint: Vec<u8> = [
            &[0x02, 0x00][..],                                 // Message::AuthoritySync + AuthorityOp::Mint
            &[0xAA; 32],                                       // token_id
            &[0xBB; 32],                                       // owner
            &to_bytes(&link),                                  // LinkedAuthority (128 bytes)
            &[0x02, 0x00, 0x00, 0x00],                         // content len = 2
            b"{}",                                             // content
            &[0xE8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // expires = 1000 LE
        ]
        .concat();
        assert_eq!(to_bytes(&mint), expected_mint);
        assert_eq!(borsh::from_slice::<Message>(&expected_mint).unwrap(), mint);

        // Message::AuthoritySync(AuthorityOp::Transfer) => 0x02 || 0x01 || token_id || new_owner
        let msg = Message::AuthoritySync(AuthorityOp::Transfer {
            token_id: [0xAA; 32],
            new_owner: [0xBB; 32],
        });
        let expected: Vec<u8> = [&[0x02, 0x01][..], &[0xAA; 32], &[0xBB; 32]].concat();
        assert_eq!(to_bytes(&msg), expected);
        assert_eq!(borsh::from_slice::<Message>(&expected).unwrap(), msg);

        // Message::AuthoritySync(AuthorityOp::Burn) => 0x02 || 0x02 || token_id
        let burn = Message::AuthoritySync(AuthorityOp::Burn { token_id: [0xAA; 32] });
        let expected_burn: Vec<u8> = [&[0x02, 0x02][..], &[0xAA; 32]].concat();
        assert_eq!(to_bytes(&burn), expected_burn);

        // Message::AuthoritySync(AuthorityOp::SetExpiry) => 0x02 || 0x03 || token_id || expires LE
        let set_exp = Message::AuthoritySync(AuthorityOp::SetExpiry {
            token_id: [0xAA; 32],
            expires: 1_000,
        });
        let expected_exp: Vec<u8> = [
            &[0x02, 0x03][..],
            &[0xAA; 32],
            &[0xE8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        ]
        .concat();
        assert_eq!(to_bytes(&set_exp), expected_exp);

        // Message::AuthoritySync(AuthorityOp::Shield) => 0x02 || 0x04 || token_id || deed_account || expires LE
        let shield = Message::AuthoritySync(AuthorityOp::Shield {
            token_id: [0xAA; 32],
            deed_account: AccountId::new([0xDD; 32]),
            expires: 1_000,
        });
        let expected_shield: Vec<u8> = [
            &[0x02, 0x04][..],
            &[0xAA; 32],
            &[0xDD; 32],
            &[0xE8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        ]
        .concat();
        assert_eq!(to_bytes(&shield), expected_shield);

        // Message::AuthoritySync(AuthorityOp::Unshield) => 0x02 || 0x05 || token_id
        let unshield = Message::AuthoritySync(AuthorityOp::Unshield {
            token_id: [0xAA; 32],
        });
        let expected_unshield: Vec<u8> = [&[0x02, 0x05][..], &[0xAA; 32]].concat();
        assert_eq!(to_bytes(&unshield), expected_unshield);

        // Message::AuthoritySync(AuthorityOp::RefreshShielded) => 0x02 || 0x06 || token_id || expires LE
        let refresh = Message::AuthoritySync(AuthorityOp::RefreshShielded {
            token_id: [0xAA; 32],
            expires: 1_000,
        });
        let expected_refresh: Vec<u8> = [
            &[0x02, 0x06][..],
            &[0xAA; 32],
            &[0xE8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        ]
        .concat();
        assert_eq!(to_bytes(&refresh), expected_refresh);

        // Message::AuthoritySync(AuthorityOp::SetFrozen) => 0x02 || 0x07 || token_id || frozen
        let freeze = Message::AuthoritySync(AuthorityOp::SetFrozen {
            token_id: [0xAA; 32],
            frozen: true,
        });
        let expected_freeze: Vec<u8> = [&[0x02, 0x07][..], &[0xAA; 32], &[0x01]].concat();
        assert_eq!(to_bytes(&freeze), expected_freeze);

        // Message::ReadState => 0x03
        assert_eq!(to_bytes(&Message::ReadState), vec![0x03]);

        // Message::RequireHolder => 0x04 || tag || Some(1000)
        let req = Message::RequireHolder {
            tag: [0xBB; 32],
            now: Some(1_000),
        };
        let expected_req: Vec<u8> = [
            &[0x04][..],
            &[0xBB; 32],
            &[0x01],
            &[0xE8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        ]
        .concat();
        assert_eq!(to_bytes(&req), expected_req);
    }

    #[test]
    fn borsh_vector_instruction_transfer_linked() {
        let msg = Message::Instruction(Instruction::Transfer {
            token_id: [0xAA; 32],
            new_owner: [0xBB; 32],
            sealed: None,
            now: Some(1_000),
            linked_target: Some([0x11; 32]),
        });
        let expected: Vec<u8> = [
            &[0x00, 0x03][..],                                 // Message::Instruction + Instruction::Transfer
            &[0xAA; 32],                                       // token_id
            &[0xBB; 32],                                       // new_owner
            &[0x00],                                           // sealed = None
            &[0x01],                                           // now = Some
            &[0xE8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // 1000 LE
            &[0x01],                                           // linked_target = Some
            &[0x11; 32],                                       // slot_id (unchanged from v3: the registry's clients pin these bytes)
        ]
        .concat();
        assert_eq!(to_bytes(&msg), expected);
        assert_eq!(borsh::from_slice::<Message>(&expected).unwrap(), msg);
    }

    // ---- LNS Gate v1 (ticket NFTs, box office, escrow offers, resale, renew) ----

    fn standard_terms() -> Vec<Term> {
        vec![
            Term {
                duration_ms: THIRTY_DAYS_MS,
                price: 10_000,
            },
            Term {
                duration_ms: ONE_YEAR_MS,
                price: 100_000,
            },
        ]
    }

    fn setup_gated_chain() -> Chain {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.create_gated(100, standard_terms());
        chain
    }

    #[test]
    fn fee_split_is_exact_across_amounts_and_boundaries() {
        assert_eq!(compute_fee_split(0, 250), (0, 0));
        assert_eq!(compute_fee_split(10_000, 250), (250, 9_750));
        assert_eq!(compute_fee_split(100_000, 250), (2_500, 97_500));
        assert_eq!(compute_fee_split(1_000, 250), (25, 975));
        assert_eq!(compute_fee_split(999, 250), (25, 974));
        assert_eq!(compute_fee_split(39, 250), (1, 38));
        assert_eq!(compute_fee_split(1, 250), (1, 0));
        assert_eq!(compute_fee_split(3_000_017, 250), (75_001, 2_925_016));
        assert_eq!(compute_fee_split(5_000, 0), (0, 5_000));
        assert_eq!(compute_fee_split(5_000, 10_000), (5_000, 0));
        // The same split as the registry's `sale_split` (fee = ceil(price / 40)) at 2.5%.
        for price in [0u128, 1, 39, 40, 41, 79, 80, 99, 1_000, 3_000_017, 12_345_678, u128::MAX - 1, u128::MAX] {
            let (fee, net) = compute_fee_split(price, 250);
            assert_eq!(fee, price.div_ceil(40), "registry rounding for {price}");
            assert_eq!(fee.checked_add(net), Some(price));
        }
    }

    #[test]
    #[should_panic(expected = "gated collection requires MakeOffer and AcceptOffer")]
    fn gated_collection_refuses_direct_mint_from_collection() {
        let mut chain = setup_gated_chain();
        chain.run_instruction(
            BOB,
            true,
            [],
            Instruction::MintFromCollection {
                collection_id: GATED_COLL,
                serial: 1,
                price: 0,
                payee: None,
                payee_opening: None,
                owner: None,
                treasury: None,
                fee_bps: DEFAULT_FEE_BPS,
            },
        );
    }

    #[test]
    fn mint_house_ticket_succeeds_once_for_creator() {
        let mut chain = setup_gated_chain();
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::MintHouseTicket {
                collection_id: GATED_COLL,
                holder_key: test_holder_key(0x55),
            },
        );
        let tid = house_ticket_token_id(&GATED_COLL);
        let rec = chain.record(&tid).expect("house ticket exists");
        assert!(is_house_ticket(&rec));
        assert_eq!(rec.collection, Some((GATED_COLL, 0)));
        assert_eq!(rec.owner, owner_tag(&tid, &ALICE));
        assert_eq!(rec.holder_key, test_holder_key(0x55));
        assert_eq!(rec.expires, u64::MAX);
    }

    #[test]
    #[should_panic(expected = "token id already minted")]
    fn mint_house_ticket_cannot_be_minted_twice() {
        let mut chain = setup_gated_chain();
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::MintHouseTicket {
                collection_id: GATED_COLL,
                holder_key: test_holder_key(0x55),
            },
        );
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::MintHouseTicket {
                collection_id: GATED_COLL,
                holder_key: test_holder_key(0x56),
            },
        );
    }

    #[test]
    #[should_panic(expected = "only collection creator can perform this action")]
    fn mint_house_ticket_refused_for_non_creator() {
        let mut chain = setup_gated_chain();
        chain.run_instruction(
            BOB,
            true,
            [],
            Instruction::MintHouseTicket {
                collection_id: GATED_COLL,
                holder_key: test_holder_key(0x55),
            },
        );
    }

    #[test]
    #[should_panic(expected = "house ticket cannot be transferred")]
    fn house_ticket_cannot_be_transferred() {
        let mut chain = setup_gated_chain();
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::MintHouseTicket {
                collection_id: GATED_COLL,
                holder_key: test_holder_key(0x55),
            },
        );
        let tid = house_ticket_token_id(&GATED_COLL);
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::TransferTicket {
                token_id: tid,
                new_owner: owner_tag(&tid, &BOB),
                holder_key: test_holder_key(0x66),
                sealed: b"wrapped".to_vec(),
                now: 1_000,
            },
        );
    }

    #[test]
    #[should_panic(expected = "house ticket cannot be listed")]
    fn house_ticket_cannot_set_ask() {
        let mut chain = setup_gated_chain();
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::MintHouseTicket {
                collection_id: GATED_COLL,
                holder_key: test_holder_key(0x55),
            },
        );
        let tid = house_ticket_token_id(&GATED_COLL);
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::SetAsk {
                token_id: tid,
                ask: Some(5_000),
            },
        );
    }

    #[test]
    #[should_panic(expected = "house ticket cannot be sold")]
    fn house_ticket_cannot_receive_resale_offer() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 20_000);
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::MintHouseTicket {
                collection_id: GATED_COLL,
                holder_key: test_holder_key(0x55),
            },
        );
        let tid = house_ticket_token_id(&GATED_COLL);
        chain.run_instruction(
            BOB,
            true,
            [Actor::native_balance(BOB)],
            Instruction::MakeOffer {
                target: OfferTarget::Token { token_id: tid },
                price: 10_000,
                owner: None,
                holder_key: test_holder_key(0x77),
                refund: REFUND,
                expires_at: 5_000_000,
                nonce: 1,
            },
        );
    }

    #[test]
    fn first_sale_box_office_flow_escrows_mints_hands_over_key_and_splits_exact_fee() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 50_000);

        let target = OfferTarget::Collection {
            collection_id: GATED_COLL,
            term_index: 0,
        };
        let bob_hk = test_holder_key(0x21);
        let offer_id = derive_offer_id(&target, &bob_hk, &REFUND, 42);
        let offer_pda = offer_address(&PROGRAM, &offer_id);

        // 1. Buyer makes offer and escrows 10,000 into the offer PDA.
        chain.run_instruction(
            BOB,
            true,
            [Actor::native_balance(BOB)],
            Instruction::MakeOffer {
                target: target.clone(),
                price: 10_000,
                owner: None,
                holder_key: bob_hk.clone(),
                refund: REFUND,
                expires_at: 4_600_000,
                nonce: 42,
            },
        );
        assert_eq!(chain.balance(BOB), 40_000);
        assert_eq!(chain.balance(offer_pda), 10_000);
        assert!(chain.offer(&offer_id).is_some());

        // 2. Box office (creator ALICE) accepts with wrapped key in `sealed`.
        let now = 1_000_000;
        let wrapped = b"ml-kem-wrap-epoch-1-for-bob".to_vec();
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::AcceptOffer {
                offer_id,
                target,
                sealed: wrapped.clone(),
                pay_to: PAYEE,
                treasury: TREASURY,
                fee_bps: DEFAULT_FEE_BPS,
                now,
            },
        );

        // Offer consumed, escrow emptied, exact 97.5% / 2.5% split paid.
        assert_eq!(chain.offer(&offer_id), None);
        assert_eq!(chain.balance(offer_pda), 0);
        assert_eq!(chain.balance(PAYEE), 9_750);
        assert_eq!(chain.balance(TREASURY), 250);
        assert_eq!(chain.last_validity.timestamps.start(), Some(now));
        assert_eq!(
            chain.last_validity.timestamps.end(),
            Some(now + TIME_WINDOW_MS)
        );

        // Ticket minted with serial 1, holder_key, sealed, and expires = now + 30d.
        let tid = offer_token_id(&offer_id);
        let rec = chain.record(&tid).expect("ticket minted");
        assert_eq!(rec.collection, Some((GATED_COLL, 1)));
        assert_eq!(rec.owner, owner_tag(&tid, &BOB));
        assert_eq!(rec.holder_key, bob_hk);
        assert_eq!(rec.sealed, wrapped);
        assert_eq!(rec.expires, now + THIRTY_DAYS_MS);
        assert_eq!(rec.ask, None);
        assert_eq!(chain.collection_by_id(&GATED_COLL).minted, 1);
        // Serial 1 -> this token id, so a publisher can list tickets from chain state.
        assert_eq!(
            chain.ticket_index(&GATED_COLL, 1),
            Some(TicketIndex { version: VERSION, collection_id: GATED_COLL, serial: 1, token_id: tid })
        );
    }

    #[test]
    #[should_panic(expected = "accepting an offer requires a sealed key handover")]
    fn no_settlement_without_key_handover_on_first_sale() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 20_000);
        let target = OfferTarget::Collection {
            collection_id: GATED_COLL,
            term_index: 0,
        };
        let bob_hk = test_holder_key(0x21);
        let offer_id = derive_offer_id(&target, &bob_hk, &REFUND, 1);
        chain.run_instruction(
            BOB,
            true,
            [Actor::native_balance(BOB)],
            Instruction::MakeOffer {
                target: target.clone(),
                price: 10_000,
                owner: None,
                holder_key: bob_hk,
                refund: REFUND,
                expires_at: 5_000_000,
                nonce: 1,
            },
        );
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::AcceptOffer {
                offer_id,
                target,
                sealed: vec![], // refused!
                pay_to: PAYEE,
                treasury: TREASURY,
                fee_bps: DEFAULT_FEE_BPS,
                now: 1_000_000,
            },
        );
    }

    #[test]
    #[should_panic(expected = "offer does not exist")]
    fn offer_cannot_be_replayed_after_accept() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 20_000);
        let target = OfferTarget::Collection {
            collection_id: GATED_COLL,
            term_index: 0,
        };
        let bob_hk = test_holder_key(0x21);
        let offer_id = derive_offer_id(&target, &bob_hk, &REFUND, 1);
        chain.run_instruction(
            BOB,
            true,
            [Actor::native_balance(BOB)],
            Instruction::MakeOffer {
                target: target.clone(),
                price: 10_000,
                owner: None,
                holder_key: bob_hk,
                refund: REFUND,
                expires_at: 5_000_000,
                nonce: 1,
            },
        );
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::AcceptOffer {
                offer_id,
                target: target.clone(),
                sealed: b"wrap".to_vec(),
                pay_to: PAYEE,
                treasury: TREASURY,
                fee_bps: DEFAULT_FEE_BPS,
                now: 1_000_000,
            },
        );
        // Second accept must fail.
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::AcceptOffer {
                offer_id,
                target,
                sealed: b"wrap".to_vec(),
                pay_to: PAYEE,
                treasury: TREASURY,
                fee_bps: DEFAULT_FEE_BPS,
                now: 1_000_001,
            },
        );
    }

    #[test]
    #[should_panic(expected = "only collection creator can accept first-sale offers")]
    fn non_creator_cannot_accept_first_sale_offer() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 20_000);
        let target = OfferTarget::Collection {
            collection_id: GATED_COLL,
            term_index: 0,
        };
        let bob_hk = test_holder_key(0x21);
        let offer_id = derive_offer_id(&target, &bob_hk, &REFUND, 1);
        chain.run_instruction(
            BOB,
            true,
            [Actor::native_balance(BOB)],
            Instruction::MakeOffer {
                target: target.clone(),
                price: 10_000,
                owner: None,
                holder_key: bob_hk,
                refund: REFUND,
                expires_at: 5_000_000,
                nonce: 1,
            },
        );
        chain.run_instruction(
            CHARLIE,
            true,
            [],
            Instruction::AcceptOffer {
                offer_id,
                target,
                sealed: b"wrap".to_vec(),
                pay_to: PAYEE,
                treasury: TREASURY,
                fee_bps: DEFAULT_FEE_BPS,
                now: 1_000_000,
            },
        );
    }

    #[test]
    fn cancel_offer_by_buyer_anytime_and_by_anyone_after_expiry() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 30_000);
        let target = OfferTarget::Collection {
            collection_id: GATED_COLL,
            term_index: 0,
        };

        // Offer 1: buyer cancels before expiry -> full refund to REFUND, zero fee.
        let hk1 = test_holder_key(0x31);
        let id1 = derive_offer_id(&target, &hk1, &REFUND, 1);
        chain.run_instruction(
            BOB,
            true,
            [Actor::native_balance(BOB)],
            Instruction::MakeOffer {
                target: target.clone(),
                price: 10_000,
                owner: None,
                holder_key: hk1,
                refund: REFUND,
                expires_at: 5_000_000,
                nonce: 1,
            },
        );
        chain.run_instruction(
            BOB,
            true,
            [],
            Instruction::CancelOffer {
                offer_id: id1,
                now: None,
            },
        );
        assert_eq!(chain.offer(&id1), None);
        assert_eq!(chain.balance(REFUND), 10_000);
        assert_eq!(chain.balance(TREASURY), 0);

        // Offer 2: stranger triggers refund at/after expires_at -> full refund to REFUND.
        let hk2 = test_holder_key(0x32);
        let id2 = derive_offer_id(&target, &hk2, &REFUND, 2);
        chain.run_instruction(
            BOB,
            true,
            [Actor::native_balance(BOB)],
            Instruction::MakeOffer {
                target,
                price: 10_000,
                owner: None,
                holder_key: hk2,
                refund: REFUND,
                expires_at: 5_000_000,
                nonce: 2,
            },
        );
        chain.run_instruction(
            CHARLIE,
            true,
            [],
            Instruction::CancelOffer {
                offer_id: id2,
                now: Some(5_000_000),
            },
        );
        assert_eq!(chain.offer(&id2), None);
        assert_eq!(chain.balance(REFUND), 20_000);
        assert_eq!(chain.balance(offer_address(&PROGRAM, &id2)), 0);
    }

    #[test]
    #[should_panic(expected = "offer has not expired yet")]
    fn stranger_cannot_cancel_unexpired_offer() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 20_000);
        let target = OfferTarget::Collection {
            collection_id: GATED_COLL,
            term_index: 0,
        };
        let hk = test_holder_key(0x31);
        let offer_id = derive_offer_id(&target, &hk, &REFUND, 1);
        chain.run_instruction(
            BOB,
            true,
            [Actor::native_balance(BOB)],
            Instruction::MakeOffer {
                target,
                price: 10_000,
                owner: None,
                holder_key: hk,
                refund: REFUND,
                expires_at: 5_000_000,
                nonce: 1,
            },
        );
        chain.run_instruction(
            CHARLIE,
            true,
            [],
            Instruction::CancelOffer {
                offer_id,
                now: Some(4_999_999),
            },
        );
    }

    #[test]
    #[should_panic(expected = "offer has expired")]
    fn expired_offer_cannot_be_accepted() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 20_000);
        let target = OfferTarget::Collection {
            collection_id: GATED_COLL,
            term_index: 0,
        };
        let hk = test_holder_key(0x31);
        let offer_id = derive_offer_id(&target, &hk, &REFUND, 1);
        chain.run_instruction(
            BOB,
            true,
            [Actor::native_balance(BOB)],
            Instruction::MakeOffer {
                target: target.clone(),
                price: 10_000,
                owner: None,
                holder_key: hk,
                refund: REFUND,
                expires_at: 5_000_000,
                nonce: 1,
            },
        );
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::AcceptOffer {
                offer_id,
                target,
                sealed: b"wrap".to_vec(),
                pay_to: PAYEE,
                treasury: TREASURY,
                fee_bps: DEFAULT_FEE_BPS,
                now: 5_000_000,
            },
        );
    }

    fn buy_first_sale_ticket(
        chain: &mut Chain,
        buyer: AccountId,
        hk_byte: u8,
        term_index: u8,
        price: u128,
        nonce: u64,
        now: u64,
        sealed: &[u8],
    ) -> TokenId {
        let target = OfferTarget::Collection {
            collection_id: GATED_COLL,
            term_index,
        };
        let hk = test_holder_key(hk_byte);
        let offer_id = derive_offer_id(&target, &hk, &REFUND, nonce);
        chain.run_instruction(
            buyer,
            true,
            [Actor::native_balance(buyer)],
            Instruction::MakeOffer {
                target: target.clone(),
                price,
                owner: None,
                holder_key: hk,
                refund: REFUND,
                expires_at: now + 3_600_000,
                nonce,
            },
        );
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::AcceptOffer {
                offer_id,
                target,
                sealed: sealed.to_vec(),
                pay_to: PAYEE,
                treasury: TREASURY,
                fee_bps: DEFAULT_FEE_BPS,
                now,
            },
        );
        offer_token_id(&offer_id)
    }

    #[test]
    fn resale_via_set_ask_and_offer_accept_transfers_ticket_key_and_splits_fee() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 20_000);
        chain.fund(CHARLIE, 30_000);

        let tid = buy_first_sale_ticket(&mut chain, BOB, 0x21, 0, 10_000, 1, 1_000_000, b"wrap-e1");
        let orig_expires = chain.record(&tid).unwrap().expires;

        // Bob lists the ticket at ask = 20,000.
        chain.run_instruction(
            BOB,
            true,
            [],
            Instruction::SetAsk {
                token_id: tid,
                ask: Some(20_000),
            },
        );
        assert_eq!(chain.record(&tid).unwrap().ask, Some(20_000));

        // Charlie makes an offer at 20,000 with a fresh holder_key.
        let target = OfferTarget::Token { token_id: tid };
        let charlie_hk = test_holder_key(0x71);
        let resale_offer_id = derive_offer_id(&target, &charlie_hk, &REFUND, 9);
        chain.run_instruction(
            CHARLIE,
            true,
            [Actor::native_balance(CHARLIE)],
            Instruction::MakeOffer {
                target: target.clone(),
                price: 20_000,
                owner: None,
                holder_key: charlie_hk.clone(),
                refund: REFUND,
                expires_at: 5_000_000,
                nonce: 9,
            },
        );

        // Bob accepts and hands over the wrapped content key in the same transaction.
        let bob_payout = AccountId::new([0x99; 32]);
        let resale_wrap = b"wrap-e1-for-charlie".to_vec();
        chain.run_instruction(
            BOB,
            true,
            [],
            Instruction::AcceptOffer {
                offer_id: resale_offer_id,
                target,
                sealed: resale_wrap.clone(),
                pay_to: bob_payout,
                treasury: TREASURY,
                fee_bps: DEFAULT_FEE_BPS,
                now: 2_000_000,
            },
        );

        let rec = chain.record(&tid).unwrap();
        assert_eq!(rec.owner, owner_tag(&tid, &CHARLIE));
        assert_eq!(rec.holder_key, charlie_hk);
        assert_eq!(rec.sealed, resale_wrap);
        assert_eq!(rec.ask, None, "ask cleared on resale");
        assert_eq!(rec.expires, orig_expires, "expiry preserved across resale");
        assert_eq!(chain.offer(&resale_offer_id), None);
        // 20,000 * 2.5% = 500 fee, 19,500 net to Bob.
        assert_eq!(chain.balance(bob_payout), 19_500);
        assert_eq!(chain.balance(TREASURY), 250 + 500);
    }

    #[test]
    #[should_panic(expected = "accepting an offer requires a sealed key handover")]
    fn no_settlement_without_key_handover_on_resale() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 20_000);
        chain.fund(CHARLIE, 20_000);
        let tid = buy_first_sale_ticket(&mut chain, BOB, 0x21, 0, 10_000, 1, 1_000_000, b"wrap-e1");

        let target = OfferTarget::Token { token_id: tid };
        let charlie_hk = test_holder_key(0x71);
        let offer_id = derive_offer_id(&target, &charlie_hk, &REFUND, 2);
        chain.run_instruction(
            CHARLIE,
            true,
            [Actor::native_balance(CHARLIE)],
            Instruction::MakeOffer {
                target: target.clone(),
                price: 12_000,
                owner: None,
                holder_key: charlie_hk,
                refund: REFUND,
                expires_at: 5_000_000,
                nonce: 2,
            },
        );
        chain.run_instruction(
            BOB,
            true,
            [],
            Instruction::AcceptOffer {
                offer_id,
                target,
                sealed: vec![], // refused!
                pay_to: PAY_TO,
                treasury: TREASURY,
                fee_bps: DEFAULT_FEE_BPS,
                now: 2_000_000,
            },
        );
    }

    #[test]
    #[should_panic(expected = "ticket has expired; renew before sale")]
    fn expired_ticket_cannot_be_resold() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 20_000);
        chain.fund(CHARLIE, 20_000);
        let tid = buy_first_sale_ticket(&mut chain, BOB, 0x21, 0, 10_000, 1, 1_000_000, b"wrap-e1");
        let expired_at = chain.record(&tid).unwrap().expires;

        let target = OfferTarget::Token { token_id: tid };
        let charlie_hk = test_holder_key(0x71);
        let offer_id = derive_offer_id(&target, &charlie_hk, &REFUND, 2);
        chain.run_instruction(
            CHARLIE,
            true,
            [Actor::native_balance(CHARLIE)],
            Instruction::MakeOffer {
                target: target.clone(),
                price: 12_000,
                owner: None,
                holder_key: charlie_hk,
                refund: REFUND,
                expires_at: expired_at + 10_000,
                nonce: 2,
            },
        );
        chain.run_instruction(
            BOB,
            true,
            [],
            Instruction::AcceptOffer {
                offer_id,
                target,
                sealed: b"wrap".to_vec(),
                pay_to: PAY_TO,
                treasury: TREASURY,
                fee_bps: DEFAULT_FEE_BPS,
                now: expired_at, // now >= expires -> refused!
            },
        );
    }

    #[test]
    fn gated_gift_transfer_requires_holder_key_and_sealed_and_clears_ask() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 20_000);
        let tid = buy_first_sale_ticket(&mut chain, BOB, 0x21, 0, 10_000, 1, 1_000_000, b"wrap-e1");
        chain.run_instruction(
            BOB,
            true,
            [],
            Instruction::SetAsk {
                token_id: tid,
                ask: Some(15_000),
            },
        );

        let charlie_hk = test_holder_key(0x72);
        chain.run_instruction(
            BOB,
            true,
            [],
            Instruction::TransferTicket {
                token_id: tid,
                new_owner: owner_tag(&tid, &CHARLIE),
                holder_key: charlie_hk.clone(),
                sealed: b"gift-wrap".to_vec(),
                now: 2_000_000,
            },
        );
        let rec = chain.record(&tid).unwrap();
        assert_eq!(rec.owner, owner_tag(&tid, &CHARLIE));
        assert_eq!(rec.holder_key, charlie_hk);
        assert_eq!(rec.sealed, b"gift-wrap");
        assert_eq!(rec.ask, None);
    }

    #[test]
    #[should_panic(expected = "gated token transfer requires non-empty sealed key")]
    fn gated_gift_transfer_refuses_empty_sealed() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 20_000);
        let tid = buy_first_sale_ticket(&mut chain, BOB, 0x21, 0, 10_000, 1, 1_000_000, b"wrap-e1");
        chain.run_instruction(
            BOB,
            true,
            [],
            Instruction::TransferTicket {
                token_id: tid,
                new_owner: owner_tag(&tid, &CHARLIE),
                holder_key: test_holder_key(0x72),
                sealed: vec![],
                now: 2_000_000,
            },
        );
    }

    #[test]
    #[should_panic(expected = "gated token transfer requires holder_key")]
    fn gated_gift_transfer_refuses_missing_holder_key() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 20_000);
        let tid = buy_first_sale_ticket(&mut chain, BOB, 0x21, 0, 10_000, 1, 1_000_000, b"wrap-e1");
        chain.run_instruction(
            BOB,
            true,
            [],
            Instruction::Transfer {
                token_id: tid,
                new_owner: owner_tag(&tid, &CHARLIE),
                sealed: Some(b"wrap".to_vec()),
                now: Some(2_000_000),
                linked_target: None,
            },
        );
    }

    /// The holder offers the term price for a renewal; the box office (ALICE) accepts with the
    /// newest key wrapped to the ticket's holder key. Returns nothing; panics propagate.
    fn renew_via_box_office(
        chain: &mut Chain,
        holder: AccountId,
        tid: TokenId,
        term_index: u8,
        price: u128,
        nonce: u64,
        now: u64,
        sealed: &[u8],
        pay_to: AccountId,
    ) {
        let hk = chain.record(&tid).unwrap().holder_key;
        let target = OfferTarget::Renewal { collection_id: GATED_COLL, token_id: tid, term_index };
        let offer_id = derive_offer_id(&target, &hk, &REFUND, nonce);
        chain.run_instruction(
            holder,
            true,
            [Actor::native_balance(holder)],
            Instruction::MakeOffer {
                target: target.clone(),
                price,
                owner: None,
                holder_key: hk,
                refund: REFUND,
                expires_at: now + 3_600_000,
                nonce,
            },
        );
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::AcceptOffer {
                offer_id,
                target,
                sealed: sealed.to_vec(),
                pay_to,
                treasury: TREASURY,
                fee_bps: DEFAULT_FEE_BPS,
                now,
            },
        );
    }

    #[test]
    fn renewal_extends_active_and_lapsed_tickets_hands_over_the_key_and_splits_the_fee() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 200_000);
        let t0 = 1_000_000;
        let tid = buy_first_sale_ticket(&mut chain, BOB, 0x21, 0, 10_000, 1, t0, b"wrap-e1");
        let exp1 = t0 + THIRTY_DAYS_MS;
        assert_eq!(chain.record(&tid).unwrap().expires, exp1);

        // 1. While active: extends from the current end date, and writes the newest key.
        renew_via_box_office(&mut chain, BOB, tid, 0, 10_000, 2, t0 + 10_000, b"wrap-e2", PAYEE);
        let exp2 = exp1 + THIRTY_DAYS_MS;
        let rec = chain.record(&tid).unwrap();
        assert_eq!(rec.expires, exp2);
        assert_eq!(rec.sealed, b"wrap-e2".to_vec(), "the renewal hands over the key itself");
        assert_eq!(chain.balance(PAYEE), 9_750 + 9_750);
        assert_eq!(chain.balance(TREASURY), 250 + 250);

        // 2. After lapse, 1-year term: extends from now.
        let t_lapsed = exp2 + 5_000_000;
        renew_via_box_office(&mut chain, BOB, tid, 1, 100_000, 3, t_lapsed, b"wrap-e5", PAYEE);
        let rec = chain.record(&tid).unwrap();
        assert_eq!(rec.expires, t_lapsed + ONE_YEAR_MS);
        assert_eq!(rec.sealed, b"wrap-e5".to_vec());
        assert_eq!(chain.balance(PAYEE), 9_750 + 9_750 + 97_500);
        assert_eq!(chain.balance(TREASURY), 250 + 250 + 2_500);
    }

    #[test]
    fn renewal_reopens_content_published_while_lapsed_in_the_same_transaction() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 200_000);
        let k3: [u8; 32] = sha256(b"owner-secret-seed-epoch-3");
        let k2: [u8; 32] = prev_epoch_key(&k3);
        let k1: [u8; 32] = prev_epoch_key(&k2);
        let t0 = 1_000_000;
        let tid = buy_first_sale_ticket(&mut chain, BOB, 0x21, 0, 10_000, 1, t0, &k1);
        // Epoch 2 is published while Bob's ticket is lapsed: his K(1) cannot open it.
        let t_expired = chain.record(&tid).unwrap().expires + 60_000;
        assert_eq!(epoch_key_at(&k1, 1, 2), None);
        // The box office now holds K(3) (from its house ticket's ring entry) and wraps it into
        // the renewal itself: from K(3) Bob derives K(2), the lapsed epoch, at once.
        renew_via_box_office(&mut chain, BOB, tid, 0, 10_000, 2, t_expired, &k3, PAYEE);
        let rec = chain.record(&tid).unwrap();
        assert!(t_expired < rec.expires);
        let handed: [u8; 32] = rec.sealed.as_slice().try_into().unwrap();
        assert_eq!(epoch_key_at(&handed, 3, 2), Some(k2));
        assert_eq!(epoch_key_at(&handed, 3, 1), Some(k1));
    }

    #[test]
    #[should_panic(expected = "pay_to is not the collection's payee")]
    fn first_sale_refuses_a_pay_to_other_than_the_collection_payee() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 50_000);
        let target = OfferTarget::Collection { collection_id: GATED_COLL, term_index: 0 };
        let hk = test_holder_key(0x21);
        let offer_id = derive_offer_id(&target, &hk, &REFUND, 1);
        chain.run_instruction(
            BOB,
            true,
            [Actor::native_balance(BOB)],
            Instruction::MakeOffer {
                target: target.clone(),
                price: 10_000,
                owner: None,
                holder_key: hk,
                refund: REFUND,
                expires_at: 4_600_000,
                nonce: 1,
            },
        );
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::AcceptOffer {
                offer_id,
                target,
                sealed: b"wrap".to_vec(),
                pay_to: PAY_TO,
                treasury: TREASURY,
                fee_bps: DEFAULT_FEE_BPS,
                now: 1_000_000,
            },
        );
    }

    #[test]
    #[should_panic(expected = "pay_to is not the collection's payee")]
    fn renewal_refuses_a_pay_to_other_than_the_collection_payee() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 50_000);
        let tid = buy_first_sale_ticket(&mut chain, BOB, 0x21, 0, 10_000, 1, 1_000_000, b"wrap");
        renew_via_box_office(&mut chain, BOB, tid, 0, 10_000, 2, 1_010_000, b"wrap2", PAY_TO);
    }

    #[test]
    #[should_panic(expected = "the ticket's holder key changed since the renewal offer")]
    fn renewal_offer_is_bound_to_the_holder_key_it_was_made_for() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 50_000);
        let tid = buy_first_sale_ticket(&mut chain, BOB, 0x21, 0, 10_000, 1, 1_000_000, b"wrap");
        let target = OfferTarget::Renewal { collection_id: GATED_COLL, token_id: tid, term_index: 0 };
        chain.run_instruction(
            BOB,
            true,
            [Actor::native_balance(BOB)],
            Instruction::MakeOffer {
                target,
                price: 10_000,
                owner: None,
                holder_key: test_holder_key(0x99),
                refund: REFUND,
                expires_at: 4_600_000,
                nonce: 2,
            },
        );
    }

    #[test]
    #[should_panic(expected = "ticket is shielded; unshield before renewal")]
    fn renewal_refuses_a_shielded_ticket() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 50_000);
        let tid = buy_first_sale_ticket(&mut chain, BOB, 0x21, 0, 10_000, 1, 1_000_000, b"wrap");
        let mut rec = chain.record(&tid).unwrap();
        rec.shielded = true;
        chain
            .states
            .insert(Actor::new(token_address(&PROGRAM, &tid), PROGRAM), to_bytes(&rec).into());
        renew_via_box_office(&mut chain, BOB, tid, 0, 10_000, 2, 1_010_000, b"wrap2", PAYEE);
    }

    #[test]
    #[should_panic(expected = "a gated collection is paid to a public account")]
    fn gated_collection_refuses_a_private_payee() {
        let mut chain = Chain::default();
        chain.configure_lns();
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::CreateCollection {
                collection_id: GATED_COLL,
                payee: Some(Payee::Private { npk: [1; 32], vpk: vec![0; VPK_LEN] }),
                price: 0,
                supply: 10,
                content: Vec::new(),
                gated: true,
                terms: standard_terms(),
            },
        );
    }

    #[test]
    #[should_panic(expected = "treasury does not match program config")]
    fn accept_offer_refuses_wrong_treasury() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 20_000);
        let target = OfferTarget::Collection {
            collection_id: GATED_COLL,
            term_index: 0,
        };
        let hk = test_holder_key(0x21);
        let offer_id = derive_offer_id(&target, &hk, &REFUND, 1);
        chain.run_instruction(
            BOB,
            true,
            [Actor::native_balance(BOB)],
            Instruction::MakeOffer {
                target: target.clone(),
                price: 10_000,
                owner: None,
                holder_key: hk,
                refund: REFUND,
                expires_at: 5_000_000,
                nonce: 1,
            },
        );
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::AcceptOffer {
                offer_id,
                target,
                sealed: b"wrap".to_vec(),
                pay_to: PAYEE,
                treasury: ALICE, // tampered!
                fee_bps: DEFAULT_FEE_BPS,
                now: 1_000_000,
            },
        );
    }

    #[test]
    #[should_panic(expected = "fee_bps does not match program config")]
    fn accept_offer_refuses_tampered_fee_bps() {
        let mut chain = setup_gated_chain();
        chain.fund(BOB, 20_000);
        let target = OfferTarget::Collection {
            collection_id: GATED_COLL,
            term_index: 0,
        };
        let hk = test_holder_key(0x21);
        let offer_id = derive_offer_id(&target, &hk, &REFUND, 1);
        chain.run_instruction(
            BOB,
            true,
            [Actor::native_balance(BOB)],
            Instruction::MakeOffer {
                target: target.clone(),
                price: 10_000,
                owner: None,
                holder_key: hk,
                refund: REFUND,
                expires_at: 5_000_000,
                nonce: 1,
            },
        );
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::AcceptOffer {
                offer_id,
                target,
                sealed: b"wrap".to_vec(),
                pay_to: PAYEE,
                treasury: TREASURY,
                fee_bps: 0, // tampered!
                now: 1_000_000,
            },
        );
    }

    #[test]
    #[should_panic(expected = "head epoch must strictly advance")]
    fn set_head_commit_rejects_non_advancing_epoch() {
        let mut chain = setup_gated_chain();
        let k1 = sha256(b"k1");
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::SetHeadCommit {
                collection_id: GATED_COLL,
                epoch: 1,
                commit: head_commit(&k1),
            },
        );
        chain.run_instruction(
            ALICE,
            true,
            [],
            Instruction::SetHeadCommit {
                collection_id: GATED_COLL,
                epoch: 1,
                commit: head_commit(&k1),
            },
        );
    }

    #[test]
    #[should_panic(expected = "only collection creator can update head commit")]
    fn set_head_commit_refused_for_non_creator() {
        let mut chain = setup_gated_chain();
        let k1 = sha256(b"k1");
        chain.run_instruction(
            BOB,
            true,
            [],
            Instruction::SetHeadCommit {
                collection_id: GATED_COLL,
                epoch: 1,
                commit: head_commit(&k1),
            },
        );
    }

    #[test]
    fn gate_epoch_chain_vectors_match_the_publisher() {
        // The same vectors are pinned in lns-gateway `test/gate.test.mjs`.
        let k = [0x42u8; 32];
        let hex = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex(head_commit(&k)), "00a2a6447c79de1fa487e0d191b76b89a73646852c6ff648a03ee990a2cdafd4");
        assert_eq!(hex(prev_epoch_key(&k)), "d14e5de090252a2f1417b8e8aba4e3e8e9ca82381672c761f5fb24142abbc14a");
        assert_eq!(epoch_key_at(&k, 7, 6), Some(prev_epoch_key(&k)));
        assert_eq!(epoch_key_at(&k, 6, 7), None);
    }

    #[test]
    fn gate_pda_vectors_match_the_publisher() {
        // The same vectors are pinned in lns-gateway `test/gate-chain.test.mjs`, which reads
        // tickets from chain at publish time.
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let program = AccountId::new([0x4E; 32]);
        let cid = [0xC0; 32];
        assert_eq!(
            hex(token_address(&program, &[0xAA; 32]).value()),
            "892a2091971f83b6d9f32334a15676771e7e4800ed781bdc2a4a5461b3a899e7"
        );
        assert_eq!(
            hex(collection_address(&program, &cid).value()),
            "e231fcc885e1babac5ae40aaf4522e673abf2581c3fd1803d6ed4d06d7b3af5c"
        );
        assert_eq!(
            hex(ticket_index_address(&program, &cid, 1).value()),
            "3a882deb6e3c5ba332e07d0b503b5b8c5b45a07255d83cc37753f5428091d51d"
        );
        assert_eq!(
            hex(&house_ticket_token_id(&cid)),
            "23fdf4609b54d92fcf264cbfe4322b4a0daf94a2b0528ab3810aa783bb82e20c"
        );
        let index = TicketIndex { version: VERSION, collection_id: cid, serial: 7, token_id: [0xAA; 32] };
        assert_eq!(
            to_bytes(&index),
            [&[VERSION][..], &cid, &7u32.to_le_bytes(), &[0xAA; 32]].concat()
        );
    }
}
