//! A private payer on the LEZ v0.4.0 engine: a buyer whose funds sit in a private account
//! escrows a first-sale offer in a privacy-preserving transaction (the real circuit, run
//! with `RISC0_DEV_MODE=1` so the proof is a dev receipt), then the box office accepts in
//! public. The ticket's owner tag is the private account's, so the chain never sees who
//! bought. `RISC0_DEV_MODE=1 cargo run --features private --bin private_offer`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use lee::{
    Authority, GenesisBuilder, ProvingInput, PublicAccountEvidence, PublicExecutionContext, PublicTransaction,
    RootCall, SenderPresentation, Simulation, TransactionEntry, V03State, execute_and_prove,
    privacy_preserving_transaction::{PrivacyPreservingTransaction, circuit::ProgramCatalog, message::Message as PrivMessage},
    program::Program,
    public_transaction::{Message as TxMessage, WitnessSet},
    signature::{INITIAL_KEY_TYPE, PublicAccountSecret, Signer, public_account_id},
    test_utils::{TestPrivateKeys, no_seal, privacy_witness_for},
};
use lee_core::{
    AuthorizationSecretKey, Commitment, Nullifier, NullifierWitness, PrivateWitness, RegularKey, WitnessKind,
    account::{Account, AccountId, Actor, ActorState, Nonce},
    native_token::NATIVE_TOKEN_PROGRAM_ID,
    program::PdaSeed,
};
use lez_nft_core::{self as nft, Instruction, Message, OfferTarget, Payee, Term};

const T0: u64 = 1_800_000_000_000;
const DAY: u64 = 24 * 60 * 60 * 1000;
const FUNDS: u128 = 1_000_000_000;
const PRICE: u128 = 3_000_017;
const COLLECTION: nft::CollectionId = [0xC0; 32];

struct Who {
    secret: PublicAccountSecret,
    id: AccountId,
    nonce: u128,
}

fn who(byte: u8) -> Who {
    let secret = PublicAccountSecret::new([byte; 32]);
    Who { id: public_account_id(&secret), secret, nonce: 0 }
}

fn public_send(state: &mut V03State, block: &mut u64, nft_program: AccountId, from: &mut Who, ix: Instruction, actors: Vec<Actor>, seeds: &[PdaSeed], now: u64, what: &str) {
    let bytes = borsh::to_vec(&Message::Instruction(ix)).expect("a message");
    let root = Actor::new(from.id, nft_program);
    let mut public = actors;
    public.push(root);
    let mut seen = BTreeSet::new();
    public.retain(|a| seen.insert(*a));
    let signer = from.id;
    let evidence = seeds.iter().map(|seed| PublicAccountEvidence::Pda { program: nft_program, seed: *seed }).collect();
    let public = public.into_iter().map(|a| (a, if a.account_id == signer { Authority::Signer } else { Authority::None }));
    let tx = TxMessage::new(root, bytes, public, BTreeMap::from([(from.id, Nonce(from.nonce))]), None, evidence);
    let witness = WitnessSet::sign(&tx, &[Signer::new(&from.secret, Nonce(from.nonce), INITIAL_KEY_TYPE, INITIAL_KEY_TYPE)]);
    *block += 1;
    state
        .transition_from_public_transaction(&PublicTransaction::new(tx, witness), *block, now)
        .unwrap_or_else(|e| panic!("{what}: {e:?}"));
    from.nonce += 1;
    println!("ok   {what}");
}

fn balance(state: &V03State, id: AccountId) -> u128 {
    state.get_account_by_id(id).data.native_balance().unwrap_or(0)
}

fn main() {
    assert_eq!(std::env::var("RISC0_DEV_MODE").as_deref(), Ok("1"), "run with RISC0_DEV_MODE=1 (dev receipts)");
    let mut admin = who(1);
    let mut creator = who(2);
    let treasury = who(7).id;
    let payee = who(8).id;
    let refund = who(9).id;
    let nft_program = AccountId::new([0x4E; 32]);
    let elf = lez_nft_methods::LEZ_NFT_GUEST_ELF;

    // The private buyer: funds in a private account committed at genesis.
    let keys = TestPrivateKeys { ask: AuthorizationSecretKey([13; 32]), d: [31; 32], z: [32; 32] };
    let dave = keys.account_id();
    let dave_pre = Account::funded(FUNDS);
    let dave_commitment = Commitment::new(&dave, &dave_pre);
    let mut state = GenesisBuilder::new()
        .with_public_accounts(
            [(admin.id, FUNDS), (creator.id, FUNDS), (treasury, 1), (payee, 1), (refund, 1)]
                .map(|(id, b)| (id, Account::funded(b))),
        )
        .with_programs_at([(nft_program, Program::new(elf.into()).expect("the NFT guest loads"), false)])
        .build()
        .with_private_accounts([(dave_commitment.clone(), Nullifier::for_account_initialization(&dave, &keys.nsk()))]);
    let mut block = 0;
    let actor = |a: AccountId| Actor::new(a, nft_program);
    let config = actor(nft::config_address(&nft_program));
    let collection = actor(nft::collection_address(&nft_program, &COLLECTION));
    let t = T0;

    let admin_id = admin.id;
    public_send(&mut state, &mut block, nft_program, &mut admin, Instruction::Configure { admin: admin_id, authorities: vec![], treasury, fee_bps: 250 }, vec![config], &[nft::config_seed()], t, "configure the 2.5% fee");
    public_send(
        &mut state,
        &mut block,
        nft_program,
        &mut creator,
        Instruction::CreateCollection {
            collection_id: COLLECTION,
            payee: Some(Payee::Public(payee)),
            price: 0,
            supply: 10,
            content: Vec::new(),
            gated: true,
            terms: vec![Term { duration_ms: 30 * DAY, price: PRICE }],
        },
        vec![collection, config],
        &[nft::collection_seed(&COLLECTION)],
        t,
        "open a gated collection",
    );

    // ── The private offer: dave's private balance pays into the public offer PDA.
    let holder_key = vec![0xD1; nft::HOLDER_KEY_LEN];
    let target = OfferTarget::Collection { collection_id: COLLECTION, term_index: 0 };
    let offer_id = nft::derive_offer_id(&target, &holder_key, &refund, 1);
    let offer_pda = nft::offer_address(&nft_program, &offer_id);
    let public_actors = vec![actor(offer_pda), Actor::native_balance(offer_pda), collection];
    let public_actor_states: HashMap<Actor, ActorState> = public_actors
        .iter()
        .map(|a| (*a, ActorState::from(state.get_account_by_id(a.account_id).data.actor_state(a.program_account_id).to_vec())))
        .collect();
    let witness = PrivateWitness {
        vpk: keys.vpk(),
        random_seed: [7; 32],
        kind: WitnessKind::Regular(RegularKey::Authorized(keys.ask)),
        nullifier: NullifierWitness::Update {
            account: dave_pre.clone(),
            membership_proof: state.get_proof_for_commitment(&dave_commitment).expect("dave's commitment"),
        },
        address_openings: BTreeSet::new(),
        // Dave's witness authorizes his NFT-program actor (the root) and his native balance.
        signer_programs: BTreeSet::from([NATIVE_TOKEN_PROGRAM_ID, nft_program]),
    };
    let instruction = Message::Instruction(Instruction::MakeOffer {
        target,
        price: PRICE,
        owner: None,
        holder_key: holder_key.clone(),
        refund,
        expires_at: t + 60 * 60 * 1000,
        nonce: 1,
    });
    let input = ProvingInput {
        claims: Vec::new(),
        root: TransactionEntry::Sync(RootCall { to: Actor::new(dave, nft_program), message: borsh::to_vec(&instruction).expect("bytes") }),
        public_context: PublicExecutionContext::new(public_actors.iter().map(|a| (*a, Authority::None)), []),
        private_witnesses: vec![witness],
        dummy_inputs: Vec::new(),
        ciphertext_padding: None,
        recoveries: Vec::new(),
        private_promotions: BTreeSet::new(),
        fee: None,
    };
    let catalog = ProgramCatalog::from([(nft_program, Program::new(elf.into()).expect("the NFT guest loads"))]);
    let simulation = Simulation { public_actor_states, admitted_accounts: None };
    let proven = execute_and_prove(input, &simulation, &catalog, |_| SenderPresentation::Canonical, |_, _| false, no_seal)
        .unwrap_or_else(|e| panic!("proving the private offer: {e:?}"));
    let message = PrivMessage {
        admission_evidence: vec![PublicAccountEvidence::Pda { program: nft_program, seed: nft::offer_seed(&offer_id) }],
        ..PrivMessage::from_circuit_output(BTreeMap::new(), proven.0)
    };
    let witness_set = privacy_witness_for(&message, proven.1, &[]);
    block += 1;
    state
        .transition_from_privacy_preserving_transaction(&PrivacyPreservingTransaction::new(message, witness_set), block, t)
        .unwrap_or_else(|e| panic!("the private offer settles: {e:?}"));
    println!("ok   dave offers from a private account (privacy-preserving transaction)");
    assert_eq!(balance(&state, offer_pda), PRICE, "the escrow holds the price");
    let offer: nft::OfferRecord = borsh::from_slice(state.get_account_by_id(offer_pda).data.actor_state(nft_program)).expect("an offer");
    assert_eq!(offer.owner, nft::owner_tag(&nft::offer_token_id(&offer_id), &dave), "the ticket will belong to dave's private account");
    assert_eq!(offer.buyer, nft::offer_buyer_tag(&offer_id, &dave));

    // ── The box office accepts in public: the ticket, the key wrap and the 97.5 / 2.5 split.
    let ticket = nft::offer_token_id(&offer_id);
    let (payee_before, treasury_before) = (balance(&state, payee), balance(&state, treasury));
    public_send(
        &mut state,
        &mut block,
        nft_program,
        &mut creator,
        Instruction::AcceptOffer {
            offer_id,
            target: OfferTarget::Collection { collection_id: COLLECTION, term_index: 0 },
            sealed: vec![0x5E; 36],
            pay_to: payee,
            treasury,
            fee_bps: 250,
            now: t + 60_000,
        },
        vec![
            actor(offer_pda),
            Actor::native_balance(offer_pda),
            Actor::native_balance(payee),
            Actor::native_balance(treasury),
            config,
            collection,
            actor(nft::token_address(&nft_program, &ticket)),
            actor(nft::ticket_index_address(&nft_program, &COLLECTION, 1)),
        ],
        &[nft::token_seed(&ticket), nft::ticket_index_seed(&COLLECTION, 1)],
        t + 60_000,
        "the box office accepts the private buyer's offer",
    );
    let fee = PRICE.div_ceil(40);
    assert_eq!(balance(&state, treasury), treasury_before + fee);
    assert_eq!(balance(&state, payee), payee_before + PRICE - fee);
    let rec: nft::NftRecord = borsh::from_slice(state.get_account_by_id(nft::token_address(&nft_program, &ticket)).data.actor_state(nft_program)).expect("a ticket");
    assert_eq!(rec.owner, nft::owner_tag(&ticket, &dave));
    assert_eq!(rec.holder_key, holder_key);
    println!("\nprivate payer scenario passed");
}
