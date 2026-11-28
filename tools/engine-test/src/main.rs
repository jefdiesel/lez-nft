//! The LNS gate ticket flows of lez_nft v3 on the LEZ v0.4.0 engine: the real guest ELF,
//! real signatures, real native-token transfers and PDA evidence, with no chain, network
//! or proving.
//!
//! 1. First sale by the box office: the buyer escrows into an offer PDA, the box office
//!    (the collection's creator account) accepts with the content key wrapped to the
//!    buyer's holder key, and the same transaction mints the ticket and pays 97.5% / 2.5%.
//! 2. Resale with key handover: the holder lists, a second buyer offers, the seller's
//!    accept moves the ticket, the holder key and the key wrap, and pays out.
//! 3. Expiry blocks new content: past `expires` the ticket cannot move, and the next
//!    publish leaves it out of the ring, so its key cannot open the new epoch.
//! 4. Renewal reopens it at once: the holder offers the renewal price, the box office
//!    accepts, and that one transaction extends `expires` and writes the newest key (which
//!    opens the epoch published while the ticket was lapsed) into `sealed`.
//!
//! The "publisher" here lists tickets from chain state only, as `lns publish` does: the
//! collection's `minted`, each serial's `TicketIndex`, each ticket's `holder_key` and
//! `expires`, plus the house ticket; it advances the epoch key chain (`epoch_key_at`) and
//! commits it with `SetHeadCommit`.
//!
//! The key wrap here is a stand-in (an XOR pad over the public holder key, so NOT secret):
//! it checks who gets which key when. The real wrap (ML-KEM-768 + AES-256-GCM, `sealed` and
//! `lns-gate.ring`) is tested in lns-gateway `test/gate.test.mjs`.

use std::collections::{BTreeMap, BTreeSet};

use lee::{
    Authority, GenesisBuilder, PublicAccountEvidence, PublicTransaction, V03State,
    program::Program,
    public_transaction::{Message as TxMessage, WitnessSet},
    signature::{INITIAL_KEY_TYPE, PublicAccountSecret, Signer, public_account_id},
};
use lee_core::{
    account::{Account, AccountId, Actor, Nonce},
    program::PdaSeed,
};
use lez_nft_core::{self as nft, Instruction, Message, OfferTarget, Payee, Term};

const T0: u64 = 1_800_000_000_000;
const MINUTE: u64 = 60 * 1000;
const DAY: u64 = 24 * 60 * MINUTE;
const FUNDS: u128 = 1_000_000_000;
const FEE_BPS: u16 = 250;
/// Not multiples of 40, so the 2.5% fee rounds up (as the registry's `sale_split` does).
const PRICE_30D: u128 = 3_000_017;
const PRICE_1Y: u128 = 30_000_041;
const RESALE: u128 = 12_000_013;
const COLLECTION: nft::CollectionId = [0xC0; 32];

struct Who {
    secret: PublicAccountSecret,
    id: AccountId,
    nonce: u128,
}

fn who(byte: u8) -> Who {
    let secret = PublicAccountSecret::new([byte; 32]);
    let id = public_account_id(&secret);
    Who { secret, id, nonce: 0 }
}

struct Run {
    state: V03State,
    nft: AccountId,
    block: u64,
    /// Every program account a transaction here could create, as `(program, seed)`.
    seeds: Vec<(AccountId, PdaSeed)>,
}

impl Run {
    fn actor(&self, account: AccountId) -> Actor {
        Actor::new(account, self.nft)
    }

    fn token_actor(&self, token_id: &nft::TokenId) -> Actor {
        self.actor(nft::token_address(&self.nft, token_id))
    }

    fn collection_actor(&self) -> Actor {
        self.actor(nft::collection_address(&self.nft, &COLLECTION))
    }

    fn config_actor(&self) -> Actor {
        self.actor(nft::config_address(&self.nft))
    }

    fn offer_actors(&self, offer_id: &nft::OfferId) -> [Actor; 2] {
        let pda = nft::offer_address(&self.nft, offer_id);
        [self.actor(pda), Actor::native_balance(pda)]
    }

    /// Sends `instruction` to `(from, NFT)`, signed by `from`, declaring `actors` as the public actors.
    fn try_send(&mut self, from: &mut Who, instruction: Instruction, actors: Vec<Actor>, now: u64) -> Result<(), String> {
        let bytes = borsh::to_vec(&Message::Instruction(instruction)).expect("a message");
        let root = Actor::new(from.id, self.nft);
        let mut public = actors;
        public.push(root);
        let mut seen = BTreeSet::new();
        public.retain(|actor| seen.insert(*actor));
        let nonces = BTreeMap::from([(from.id, Nonce(from.nonce))]);
        let wanted: BTreeSet<AccountId> = public.iter().map(|actor| actor.account_id).collect();
        let evidence = self
            .seeds
            .iter()
            .map(|(program, seed)| PublicAccountEvidence::Pda { program: *program, seed: *seed })
            .filter(|evidence| evidence.account_id().is_some_and(|id| wanted.contains(&id)))
            .collect();
        // The signer authorizes every actor on its own account (its program actor and its
        // native balance); the rest are plain.
        let signer = from.id;
        let public = public.into_iter().map(|actor| {
            let authority = if actor.account_id == signer { Authority::Signer } else { Authority::None };
            (actor, authority)
        });
        let tx = TxMessage::new(root, bytes, public, nonces, None, evidence);
        let key = Signer::new(&from.secret, Nonce(from.nonce), INITIAL_KEY_TYPE, INITIAL_KEY_TYPE);
        let witness = WitnessSet::sign(&tx, &[key]);
        let tx = PublicTransaction::new(tx, witness);
        self.block += 1;
        self.state
            .transition_from_public_transaction(&tx, self.block, now)
            .map(|_| from.nonce += 1)
            .map_err(|error| format!("{error:?}"))
    }

    fn send(&mut self, what: &str, from: &mut Who, instruction: Instruction, actors: Vec<Actor>, now: u64) {
        self.try_send(from, instruction, actors, now)
            .unwrap_or_else(|error| panic!("{what}: {error}"));
        println!("ok   {what}");
    }

    fn refuse(&mut self, what: &str, expected: &str, from: &mut Who, instruction: Instruction, actors: Vec<Actor>, now: u64) {
        let error = self.try_send(from, instruction, actors, now).expect_err(what);
        assert!(error.contains(expected), "{what}: refused for the wrong reason: {error}");
        println!("ok   {what} (refused: {expected})");
    }

    fn decode<T: borsh::BorshDeserialize>(&self, account: AccountId) -> Option<T> {
        let data = self.state.get_account_by_id(account).data.actor_state(self.nft).to_vec();
        (!data.is_empty()).then(|| borsh::from_slice(&data).expect("valid state"))
    }

    fn token(&self, token_id: &nft::TokenId) -> Option<nft::NftRecord> {
        self.decode(nft::token_address(&self.nft, token_id))
    }

    fn collection(&self) -> nft::CollectionRecord {
        self.decode(nft::collection_address(&self.nft, &COLLECTION)).expect("the collection")
    }

    fn offer(&self, offer_id: &nft::OfferId) -> Option<nft::OfferRecord> {
        self.decode(nft::offer_address(&self.nft, offer_id))
    }

    fn balance(&self, account: AccountId) -> u128 {
        self.state.get_account_by_id(account).data.native_balance().unwrap_or(0)
    }
}

// ── Stand-in key wrap (see the module doc: not secret, only who-gets-what).

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    use risc0_zkvm::sha::{Impl, Sha256};
    let mut bytes = Vec::new();
    for part in parts {
        bytes.extend_from_slice(part);
    }
    Impl::hash_bytes(&bytes).as_bytes().try_into().expect("32 bytes")
}

/// A 1,184-byte holder key from a holder's private seed (the wallet derives a fresh one per holding).
fn holder_key(seed: u8) -> Vec<u8> {
    let mut key = vec![0u8; nft::HOLDER_KEY_LEN];
    key[..32].copy_from_slice(&sha256(&[b"toy-holder-key", &[seed]]));
    key
}

fn pad(holder_key: &[u8], token_id: &nft::TokenId, epoch: u32) -> [u8; 32] {
    sha256(&[b"toy-wrap", holder_key, token_id, &epoch.to_le_bytes()])
}

/// `sealed` / ring entry: `epoch (u32 LE) || K xor pad`.
fn wrap(key: &[u8; 32], epoch: u32, holder_key: &[u8], token_id: &nft::TokenId) -> Vec<u8> {
    let pad = pad(holder_key, token_id, epoch);
    let mut out = epoch.to_le_bytes().to_vec();
    out.extend(key.iter().zip(pad).map(|(k, p)| k ^ p));
    out
}

/// What the holder's wallet gets from a wrap made for `holder_key`: `(epoch, K)`.
fn open(sealed: &[u8], holder_key: &[u8], token_id: &nft::TokenId) -> (u32, [u8; 32]) {
    let epoch = u32::from_le_bytes(sealed[..4].try_into().expect("an epoch"));
    let pad = pad(holder_key, token_id, epoch);
    let key: Vec<u8> = sealed[4..].iter().zip(pad).map(|(c, p)| c ^ p).collect();
    (epoch, key.try_into().expect("32 bytes"))
}

/// The buyer's wallet check: the key it was handed is the collection's committed head key.
fn assert_handover(run: &Run, token_id: &nft::TokenId, holder_key: &[u8]) -> (u32, [u8; 32]) {
    let ticket = run.token(token_id).expect("the ticket");
    assert_eq!(ticket.holder_key, holder_key, "the ticket carries the new holder's key");
    let (epoch, key) = open(&ticket.sealed, holder_key, token_id);
    let collection = run.collection();
    assert_eq!(epoch, collection.head_epoch, "the handed-over key is the head epoch's");
    assert_eq!(nft::head_commit(&key), collection.head_commit, "the handed-over key matches head_commit");
    (epoch, key)
}

// ── The publisher (`lns publish`): epoch keys from the owner's seed, ring from chain state.

/// The owner's epoch chain: `K(MAX)` from the seed, `K(e-1) = prev(K(e))`.
const MAX_EPOCHS: u32 = 64;

fn owner_epoch_key(epoch: u32) -> [u8; 32] {
    let anchor = sha256(&[b"toy-owner-seed", &COLLECTION]);
    nft::epoch_key_at(&anchor, MAX_EPOCHS, epoch).expect("an epoch at or below the anchor")
}

/// One publish: wraps `K(epoch)` to every ticket that is live at `now` and commits the head.
/// Returns the ring (token id -> wrap).
fn chain_tickets(run: &Run) -> Vec<nft::TokenId> {
    let mut tickets = vec![nft::house_ticket_token_id(&COLLECTION)];
    for serial in 1..=run.collection().minted {
        let index: nft::TicketIndex = run
            .decode(nft::ticket_index_address(&run.nft, &COLLECTION, serial))
            .expect("every sold serial has a ticket index");
        assert_eq!((index.collection_id, index.serial), (COLLECTION, serial));
        tickets.push(index.token_id);
    }
    tickets
}

fn publish(run: &mut Run, creator: &mut Who, epoch: u32, now: u64) -> BTreeMap<nft::TokenId, Vec<u8>> {
    let key = owner_epoch_key(epoch);
    let mut ring = BTreeMap::new();
    for token_id in &chain_tickets(run) {
        let ticket = run.token(token_id).expect("a ticket");
        if now < ticket.expires {
            ring.insert(*token_id, wrap(&key, epoch, &ticket.holder_key, token_id));
        }
    }
    let actors = vec![run.collection_actor()];
    run.send(
        &format!("the owner publishes epoch {epoch} ({} live tickets in the ring)", ring.len()),
        creator,
        Instruction::SetHeadCommit { collection_id: COLLECTION, epoch, commit: nft::head_commit(&key) },
        actors,
        now,
    );
    ring
}

/// The newest key a holder can get for `token_id` from its own `sealed` and the ring.
fn holder_head_key(run: &Run, ring: &BTreeMap<nft::TokenId, Vec<u8>>, token_id: &nft::TokenId, holder_key: &[u8]) -> (u32, [u8; 32]) {
    // The house ticket is minted with an empty `sealed`: it learns keys from the ring only.
    let own = &run.token(token_id).expect("a ticket").sealed;
    let sealed = (!own.is_empty()).then(|| open(own, holder_key, token_id));
    let ringed = ring.get(token_id).map(|entry| open(entry, holder_key, token_id));
    match (sealed, ringed) {
        (Some(a), Some(b)) => if b.0 >= a.0 { b } else { a },
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => panic!("the holder has no key at all"),
    }
}

fn main() {
    let mut admin = who(1);
    let mut creator = who(2); // the box office holds this account and the house ticket's key, nothing else
    let mut alice = who(3);
    let mut bob = who(4);
    let mut carol = who(5);
    let treasury = who(7).id;
    let payee = who(8).id;
    let alice_refund = who(9).id;
    let bob_refund = who(10).id;
    let carol_refund = who(11).id;
    let alice_payout = who(12).id;
    let (admin_id, alice_id, bob_id, carol_id) = (admin.id, alice.id, bob.id, carol.id);
    let nft_program = AccountId::new([0x4E; 32]);

    let state = GenesisBuilder::new()
        .with_public_accounts(
            [
                (admin_id, FUNDS),
                (creator.id, FUNDS),
                (alice_id, FUNDS),
                (bob_id, FUNDS),
                (carol_id, FUNDS),
                (treasury, 1),
                (payee, 1),
                (alice_refund, 1),
                (bob_refund, 1),
                (carol_refund, 1),
                (alice_payout, 1),
            ]
            .map(|(id, balance)| (id, Account::funded(balance))),
        )
        .with_programs_at([(
            nft_program,
            Program::new(lez_nft_methods::LEZ_NFT_GUEST_ELF.into()).expect("the NFT guest loads"),
            false,
        )])
        .build();
    let house_id = nft::house_ticket_token_id(&COLLECTION);
    let mut run = Run {
        state,
        nft: nft_program,
        block: 0,
        seeds: vec![
            (nft_program, nft::config_seed()),
            (nft_program, nft::collection_seed(&COLLECTION)),
            (nft_program, nft::token_seed(&house_id)),
        ],
    };
    let config = run.config_actor();
    let collection = run.collection_actor();
    let mut t = T0;

    // ── 0. Setup: fee config, a gated collection with two terms, the box office's house ticket.
    run.refuse(
        "a fee above 100% is refused",
        "fee_bps exceeds",
        &mut admin,
        Instruction::Configure { admin: admin_id, authorities: vec![], treasury, fee_bps: 10_001 },
        vec![config],
        t,
    );
    run.send(
        "the admin configures the 2.5% fee to the LNS treasury",
        &mut admin,
        Instruction::Configure { admin: admin_id, authorities: vec![], treasury, fee_bps: FEE_BPS },
        vec![config],
        t,
    );
    let terms = vec![
        Term { duration_ms: 30 * DAY, price: PRICE_30D },
        Term { duration_ms: 365 * DAY, price: PRICE_1Y },
    ];
    run.send(
        "the site owner opens a gated collection (30 days, 1 year)",
        &mut creator,
        Instruction::CreateCollection {
            collection_id: COLLECTION,
            payee: Some(Payee::Public(payee)),
            price: 0,
            supply: 10,
            content: b"{\"name\":\"alice members\"}".to_vec(),
            gated: true,
            terms: terms.clone(),
        },
        vec![collection, config],
        t,
    );
    let house_key = holder_key(0xB0);
    run.send(
        "the box office mints its house ticket",
        &mut creator,
        Instruction::MintHouseTicket { collection_id: COLLECTION, holder_key: house_key.clone() },
        vec![collection, run.token_actor(&house_id)],
        t,
    );
    let house = run.token(&house_id).expect("the house ticket");
    assert!(nft::is_house_ticket(&house));
    assert_eq!(house.expires, u64::MAX);
    let ring = publish(&mut run, &mut creator, 1, t);
    let (box_epoch, box_key) = holder_head_key(&run, &ring, &house_id, &house_key);
    assert_eq!((box_epoch, box_key), (1, owner_epoch_key(1)), "the box office learns K1 from the ring, not the seed");

    // ── 1. First sale by the box office.
    t += MINUTE;
    let alice_key = holder_key(0xA1);
    let target = OfferTarget::Collection { collection_id: COLLECTION, term_index: 0 };
    let make_offer = |target: &OfferTarget, price, holder_key: &[u8], refund, nonce, expires_at| Instruction::MakeOffer {
        target: target.clone(),
        price,
        owner: None,
        holder_key: holder_key.to_vec(),
        refund,
        expires_at,
        nonce,
    };
    let offer_a = nft::derive_offer_id(&target, &alice_key, &alice_refund, 1);
    run.seeds.push((nft_program, nft::offer_seed(&offer_a)));
    let mut offer_actors = run.offer_actors(&offer_a).to_vec();
    offer_actors.extend([Actor::native_balance(alice_id), collection]);
    run.refuse(
        "an offer below the term price is refused",
        "offer price is below term price",
        &mut alice,
        make_offer(&target, PRICE_30D - 1, &alice_key, alice_refund, 1, t + 60 * MINUTE),
        offer_actors.clone(),
        t,
    );
    let alice_before = run.balance(alice_id);
    run.send(
        "alice offers the 30-day price into escrow",
        &mut alice,
        make_offer(&target, PRICE_30D, &alice_key, alice_refund, 1, t + 60 * MINUTE),
        offer_actors,
        t,
    );
    assert_eq!(run.balance(alice_id), alice_before - PRICE_30D);
    assert_eq!(run.balance(nft::offer_address(&nft_program, &offer_a)), PRICE_30D, "the price sits in the offer PDA");
    assert!(run.offer(&offer_a).is_some());
    let alice_ticket = nft::offer_token_id(&offer_a);
    run.seeds.push((nft_program, nft::token_seed(&alice_ticket)));
    run.seeds.push((nft_program, nft::ticket_index_seed(&COLLECTION, 1)));

    t += MINUTE;
    let accept = |offer_id, target: &OfferTarget, sealed: Vec<u8>, pay_to, fee_bps, now| Instruction::AcceptOffer {
        offer_id,
        target: target.clone(),
        sealed,
        pay_to,
        treasury,
        fee_bps,
        now,
    };
    let mut accept_actors = run.offer_actors(&offer_a).to_vec();
    accept_actors.extend([
        Actor::native_balance(payee),
        Actor::native_balance(treasury),
        config,
        collection,
        run.token_actor(&alice_ticket),
        run.actor(nft::ticket_index_address(&nft_program, &COLLECTION, 1)),
    ]);
    let alice_wrap = wrap(&box_key, box_epoch, &alice_key, &alice_ticket);
    run.refuse(
        "no settlement without the key handover",
        "requires a sealed key handover",
        &mut creator,
        accept(offer_a, &target, Vec::new(), payee, FEE_BPS, t),
        accept_actors.clone(),
        t,
    );
    run.refuse(
        "only the box office (the creator) accepts a first sale",
        "only collection creator can accept first-sale offers",
        &mut bob,
        accept(offer_a, &target, alice_wrap.clone(), payee, FEE_BPS, t),
        accept_actors.clone(),
        t,
    );
    let mut stray_actors = accept_actors.clone();
    stray_actors.push(Actor::native_balance(carol_refund));
    run.refuse(
        "first-sale money cannot go anywhere but the collection's payee",
        "pay_to is not the collection's payee",
        &mut creator,
        accept(offer_a, &target, alice_wrap.clone(), carol_refund, FEE_BPS, t),
        stray_actors,
        t,
    );
    run.refuse(
        "a lower fee than the config's is refused",
        "fee_bps does not match program config",
        &mut creator,
        accept(offer_a, &target, alice_wrap.clone(), payee, 0, t),
        accept_actors.clone(),
        t,
    );
    let (payee_before, treasury_before) = (run.balance(payee), run.balance(treasury));
    run.send(
        "the box office accepts: one transaction mints the ticket, hands over the key and pays out",
        &mut creator,
        accept(offer_a, &target, alice_wrap, payee, FEE_BPS, t),
        accept_actors.clone(),
        t,
    );
    let fee = PRICE_30D.div_ceil(40);
    assert_eq!(nft::compute_fee_split(PRICE_30D, FEE_BPS), (fee, PRICE_30D - fee));
    assert_eq!(run.balance(treasury), treasury_before + fee, "2.5% (rounded up) to the treasury");
    assert_eq!(run.balance(payee), payee_before + PRICE_30D - fee, "97.5% to the payee");
    assert_eq!(run.balance(nft::offer_address(&nft_program, &offer_a)), 0, "the escrow is empty");
    assert!(run.offer(&offer_a).is_none(), "the offer is consumed");
    let ticket = run.token(&alice_ticket).expect("alice's ticket");
    assert_eq!(ticket.owner, nft::owner_tag(&alice_ticket, &alice_id));
    assert_eq!(ticket.collection, Some((COLLECTION, 1)));
    assert_eq!(ticket.expires, t + 30 * DAY);
    assert_eq!(run.collection().minted, 1);
    assert_eq!(chain_tickets(&run), vec![house_id, alice_ticket], "the publisher finds the ticket from chain state");
    let (_, alice_k) = assert_handover(&run, &alice_ticket, &alice_key);
    assert_eq!(alice_k, owner_epoch_key(1), "alice reads epoch 1 at once, before any publish");
    run.refuse(
        "the same offer cannot be accepted twice",
        "offer does not exist",
        &mut creator,
        accept(offer_a, &target, wrap(&box_key, box_epoch, &alice_key, &alice_ticket), payee, FEE_BPS, t),
        accept_actors,
        t,
    );
    println!("ok   first sale: escrow -> ticket + key + 97.5/2.5 split in one transaction");

    // ── 2. Resale with key handover.
    t += MINUTE;
    run.send(
        "alice lists her ticket",
        &mut alice,
        Instruction::SetAsk { token_id: alice_ticket, ask: Some(RESALE) },
        vec![run.token_actor(&alice_ticket)],
        t,
    );
    let bob_key = holder_key(0xB1);
    let resale = OfferTarget::Token { token_id: alice_ticket };
    let offer_b = nft::derive_offer_id(&resale, &bob_key, &bob_refund, 7);
    run.seeds.push((nft_program, nft::offer_seed(&offer_b)));
    let mut offer_actors = run.offer_actors(&offer_b).to_vec();
    offer_actors.extend([Actor::native_balance(bob_id), run.token_actor(&alice_ticket)]);
    run.send(
        "bob offers the ask into escrow",
        &mut bob,
        make_offer(&resale, RESALE, &bob_key, bob_refund, 7, t + 60 * MINUTE),
        offer_actors,
        t,
    );
    t += MINUTE;
    // Alice's wallet: the newest key it can open, checked against head_commit, wrapped to bob's key.
    let (seller_epoch, seller_k) = holder_head_key(&run, &BTreeMap::new(), &alice_ticket, &alice_key);
    assert_eq!(nft::head_commit(&seller_k), run.collection().head_commit);
    let bob_wrap = wrap(&seller_k, seller_epoch, &bob_key, &alice_ticket);
    let mut accept_actors = run.offer_actors(&offer_b).to_vec();
    accept_actors.extend([
        Actor::native_balance(alice_payout),
        Actor::native_balance(treasury),
        config,
        run.token_actor(&alice_ticket),
    ]);
    run.refuse(
        "only the holder accepts a resale",
        "signer does not own this token",
        &mut carol,
        accept(offer_b, &resale, bob_wrap.clone(), alice_payout, FEE_BPS, t),
        accept_actors.clone(),
        t,
    );
    let expires_before = run.token(&alice_ticket).expect("a ticket").expires;
    let (payout_before, treasury_before) = (run.balance(alice_payout), run.balance(treasury));
    run.send(
        "alice's wallet accepts: the ticket, bob's holder key and the key wrap move together",
        &mut alice,
        accept(offer_b, &resale, bob_wrap, alice_payout, FEE_BPS, t),
        accept_actors,
        t,
    );
    let fee = RESALE.div_ceil(40);
    assert_eq!(run.balance(treasury), treasury_before + fee);
    assert_eq!(run.balance(alice_payout), payout_before + RESALE - fee);
    assert_eq!(run.balance(nft::offer_address(&nft_program, &offer_b)), 0);
    let ticket = run.token(&alice_ticket).expect("the ticket");
    assert_eq!(ticket.owner, nft::owner_tag(&alice_ticket, &bob_id));
    assert_eq!(ticket.ask, None, "the listing is cleared");
    assert_eq!(ticket.expires, expires_before, "a resale keeps the end date");
    let (_, bob_k) = assert_handover(&run, &alice_ticket, &bob_key);
    assert_eq!(bob_k, owner_epoch_key(1), "bob reads at once");
    run.refuse(
        "alice no longer holds it",
        "signer does not own this token",
        &mut alice,
        Instruction::SetAsk { token_id: alice_ticket, ask: Some(1) },
        vec![run.token_actor(&alice_ticket)],
        t,
    );
    // The next publish cuts alice off: the ring wraps to bob's key, and her K1 cannot open K2.
    t += MINUTE;
    let ring = publish(&mut run, &mut creator, 2, t);
    let entry = ring.get(&alice_ticket).expect("bob's ticket is live");
    assert_eq!(open(entry, &bob_key, &alice_ticket), (2, owner_epoch_key(2)), "bob opens epoch 2");
    assert_ne!(open(entry, &alice_key, &alice_ticket).1, owner_epoch_key(2), "alice's old key does not open the new wrap");
    assert_eq!(nft::epoch_key_at(&alice_k, 1, 2), None, "alice's K1 cannot derive K2");
    println!("ok   resale: key handed over in the sale; the seller is cut off at the next publish");

    // ── 3. Expiry blocks new content.
    let expires = run.token(&alice_ticket).expect("a ticket").expires;
    t = expires + MINUTE;
    let carol_key = holder_key(0xC1);
    run.refuse(
        "an expired ticket cannot be given away",
        "token has expired",
        &mut bob,
        Instruction::TransferTicket {
            token_id: alice_ticket,
            new_owner: nft::owner_tag(&alice_ticket, &carol_id),
            holder_key: carol_key.clone(),
            sealed: wrap(&owner_epoch_key(2), 2, &carol_key, &alice_ticket),
            now: t,
        },
        vec![run.token_actor(&alice_ticket)],
        t,
    );
    let offer_c = nft::derive_offer_id(&resale, &carol_key, &carol_refund, 9);
    run.seeds.push((nft_program, nft::offer_seed(&offer_c)));
    let mut offer_actors = run.offer_actors(&offer_c).to_vec();
    offer_actors.extend([Actor::native_balance(carol_id), run.token_actor(&alice_ticket)]);
    run.send(
        "carol offers on the lapsed ticket (offers are open; the accept is what checks expiry)",
        &mut carol,
        make_offer(&resale, RESALE, &carol_key, carol_refund, 9, t + 60 * MINUTE),
        offer_actors,
        t,
    );
    let mut accept_actors = run.offer_actors(&offer_c).to_vec();
    accept_actors.extend([Actor::native_balance(bob_id), Actor::native_balance(treasury), config, run.token_actor(&alice_ticket)]);
    run.refuse(
        "an expired ticket cannot be sold",
        "ticket has expired; renew before sale",
        &mut bob,
        accept(offer_c, &resale, wrap(&owner_epoch_key(2), 2, &carol_key, &alice_ticket), bob_id, FEE_BPS, t),
        accept_actors,
        t,
    );
    let mut cancel_actors = run.offer_actors(&offer_c).to_vec();
    cancel_actors.push(Actor::native_balance(carol_refund));
    run.refuse(
        "a stranger cannot cancel carol's offer before it expires",
        "offer has not expired yet",
        &mut alice,
        Instruction::CancelOffer { offer_id: offer_c, now: Some(t) },
        cancel_actors.clone(),
        t,
    );
    let refund_before = run.balance(carol_refund);
    let late = t + 61 * MINUTE;
    run.send(
        "after it expires anyone triggers carol's refund",
        &mut alice,
        Instruction::CancelOffer { offer_id: offer_c, now: Some(late) },
        cancel_actors,
        late,
    );
    assert_eq!(run.balance(carol_refund), refund_before + RESALE, "the full price comes back, no fee");
    assert!(run.offer(&offer_c).is_none());
    t = late;
    let ring = publish(&mut run, &mut creator, 3, t);
    assert!(!ring.contains_key(&alice_ticket), "the lapsed ticket gets no ring entry");
    assert!(ring.contains_key(&house_id), "the house ticket never lapses");
    let (bob_epoch, bob_k) = holder_head_key(&run, &ring, &alice_ticket, &bob_key);
    assert_eq!(bob_epoch, 1, "bob still holds only what his ticket carried");
    assert_eq!(nft::epoch_key_at(&bob_k, bob_epoch, 3), None, "content published after expiry stays locked");
    println!("ok   expiry: no moves, no ring entry, the new epoch stays locked");

    // ── 4. Renewal reopens it at once (the box office hands over the newest key in the renewal).
    t += MINUTE;
    let renewal = OfferTarget::Renewal { collection_id: COLLECTION, token_id: alice_ticket, term_index: 1 };
    let offer_r = nft::derive_offer_id(&renewal, &bob_key, &bob_refund, 11);
    run.seeds.push((nft_program, nft::offer_seed(&offer_r)));
    let mut offer_actors = run.offer_actors(&offer_r).to_vec();
    offer_actors.extend([Actor::native_balance(bob_id), collection, run.token_actor(&alice_ticket)]);
    run.refuse(
        "a renewal offer below the term price is refused",
        "offer price is below term price",
        &mut bob,
        make_offer(&renewal, PRICE_30D, &bob_key, bob_refund, 11, t + 60 * MINUTE),
        offer_actors.clone(),
        t,
    );
    let stale = nft::derive_offer_id(&renewal, &alice_key, &bob_refund, 11);
    run.seeds.push((nft_program, nft::offer_seed(&stale)));
    let mut stale_actors = run.offer_actors(&stale).to_vec();
    stale_actors.extend([Actor::native_balance(bob_id), collection, run.token_actor(&alice_ticket)]);
    run.refuse(
        "a renewal offer must name the ticket's current holder key",
        "the ticket's holder key changed since the renewal offer",
        &mut bob,
        make_offer(&renewal, PRICE_1Y, &alice_key, bob_refund, 11, t + 60 * MINUTE),
        stale_actors,
        t,
    );
    run.send(
        "bob offers the 1-year price to renew the lapsed ticket",
        &mut bob,
        make_offer(&renewal, PRICE_1Y, &bob_key, bob_refund, 11, t + 60 * MINUTE),
        offer_actors,
        t,
    );
    t += MINUTE;
    // The box office holds the newest key (epoch 3, from its house ticket's ring entry).
    let (box_epoch, box_key) = holder_head_key(&run, &ring, &house_id, &house_key);
    assert_eq!(box_epoch, 3);
    let renew_wrap = wrap(&box_key, box_epoch, &bob_key, &alice_ticket);
    let mut accept_actors = run.offer_actors(&offer_r).to_vec();
    accept_actors.extend([
        Actor::native_balance(payee),
        Actor::native_balance(treasury),
        config,
        collection,
        run.token_actor(&alice_ticket),
    ]);
    let mut stray_actors = accept_actors.clone();
    stray_actors.push(Actor::native_balance(bob_id));
    run.refuse(
        "renewal money cannot go anywhere but the collection's payee",
        "pay_to is not the collection's payee",
        &mut creator,
        accept(offer_r, &renewal, renew_wrap.clone(), bob_id, FEE_BPS, t),
        stray_actors,
        t,
    );
    run.refuse(
        "only the box office accepts a renewal",
        "only collection creator can accept renewal offers",
        &mut alice,
        accept(offer_r, &renewal, renew_wrap.clone(), payee, FEE_BPS, t),
        accept_actors.clone(),
        t,
    );
    run.refuse(
        "no renewal without the key handover",
        "requires a sealed key handover",
        &mut creator,
        accept(offer_r, &renewal, Vec::new(), payee, FEE_BPS, t),
        accept_actors.clone(),
        t,
    );
    let (payee_before, treasury_before) = (run.balance(payee), run.balance(treasury));
    run.send(
        "the box office accepts: one transaction extends the ticket, hands over the newest key and pays out",
        &mut creator,
        accept(offer_r, &renewal, renew_wrap, payee, FEE_BPS, t),
        accept_actors,
        t,
    );
    let fee = PRICE_1Y.div_ceil(40);
    assert_eq!(run.balance(treasury), treasury_before + fee);
    assert_eq!(run.balance(payee), payee_before + PRICE_1Y - fee);
    assert_eq!(run.balance(nft::offer_address(&nft_program, &offer_r)), 0);
    assert!(run.offer(&offer_r).is_none());
    assert_eq!(run.token(&alice_ticket).expect("a ticket").expires, t + 365 * DAY, "a lapsed renewal counts from now");
    // No publish in between: bob opens the epoch published while he was lapsed right away.
    let (bob_epoch, bob_k) = assert_handover(&run, &alice_ticket, &bob_key);
    assert_eq!((bob_epoch, bob_k), (3, owner_epoch_key(3)), "the renewal itself carries the newest key");
    assert_eq!(nft::epoch_key_at(&bob_k, 3, 1), Some(owner_epoch_key(1)));
    assert_eq!(nft::epoch_key_at(&alice_k, 1, 3), None, "the seller who was cut off still cannot");
    t += MINUTE;
    let ring = publish(&mut run, &mut creator, 4, t);
    let (bob_epoch, bob_k) = holder_head_key(&run, &ring, &alice_ticket, &bob_key);
    assert_eq!((bob_epoch, bob_k), (4, owner_epoch_key(4)), "and the next publish keeps him in the ring");
    println!("ok   renewal: the renewal transaction reopens everything, including what was published while lapsed");

    // ── 5. A gift moves the holder key and the key wrap too (TransferTicket).
    t += MINUTE;
    let carol_key = holder_key(0xC2);
    run.refuse(
        "a plain Transfer cannot move a gated ticket",
        "gated token transfer requires holder_key",
        &mut bob,
        Instruction::Transfer {
            token_id: alice_ticket,
            new_owner: nft::owner_tag(&alice_ticket, &carol_id),
            sealed: Some(wrap(&bob_k, 4, &carol_key, &alice_ticket)),
            now: Some(t),
            linked_target: None,
        },
        vec![run.token_actor(&alice_ticket)],
        t,
    );
    run.send(
        "bob gives the ticket to carol with her key wrapped in",
        &mut bob,
        Instruction::TransferTicket {
            token_id: alice_ticket,
            new_owner: nft::owner_tag(&alice_ticket, &carol_id),
            holder_key: carol_key.clone(),
            sealed: wrap(&bob_k, 4, &carol_key, &alice_ticket),
            now: t,
        },
        vec![run.token_actor(&alice_ticket)],
        t,
    );
    assert_eq!(run.token(&alice_ticket).expect("a ticket").owner, nft::owner_tag(&alice_ticket, &carol_id));
    assert_eq!(assert_handover(&run, &alice_ticket, &carol_key), (4, owner_epoch_key(4)), "carol reads at once");
    println!("ok   gift: the receiver reads at once");

    println!("\nall gate scenarios passed");
}
