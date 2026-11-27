//! `lez-nft`: command-line client for the LEZ NFT program (v2).
//!
//! Signing goes through the LEZ wallet at `LEE_WALLET_HOME_DIR` (default
//! `~/.lee/wallet`). A command signed by a private account is proven on this
//! machine (about 4–5 minutes) and the chain never learns the account; a public
//! one is sent as is. `lez-nft wallet` is the wallet's own command line, built in.
//!
//! With `--json`, progress goes to stderr and the result is one JSON object on
//! stdout, for the Basecamp module.
//!
//! Sealed (encrypted) tokens: the content key is wrapped for each reader with
//! ML-KEM-768 to their private account's viewing key, the same KEM the wallet
//! uses for notes. Content and image are AES-256-GCM under that key.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use aes_gcm::{Aes256Gcm, KeyInit as _, Nonce, aead::Aead as _};
use anyhow::{Context as _, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use lee::{privacy_preserving_transaction::circuit::ProgramWithDependencies, program::Program};
use lee_core::{
    EphemeralPublicKey, Identifier, NullifierPublicKey, SharedSecretKey,
    account::{AccountId, ProgramShardSelector},
    encryption::ViewingPublicKey,
    PrivateAccountKind,
    account::ShardData,
    from_frame,
    program::{
        AccountMeta, ApplyInput, GuestOutput, MAX_PROGRAM_SEGMENTS, PROGRAM_LOADER_ACCOUNT_ID, PlanInput, ProgramHeader,
        ProgramSegment,
    },
};
use risc0_zkvm::{ExecutorEnv, ExecutorEnvBuilder, default_executor};
use lez_nft_core::{
    CollectionId, CollectionRecord, Effect, Instruction, NftRecord, Payee, TokenId, collection_address, owner_tag,
    serial_token_id, token_address,
};
use serde_json::{Value, json};
use wallet::{
    AccDecodeData, AccountIdentity, WalletCore,
    config::{SequencerConnectionData, WalletConfigOverrides},
    helperfunctions::{fetch_config_path, fetch_persistent_storage_path},
    program_facades::native_token_transfer::NativeTokenTransfer,
};

/// Program v2 on the public LEZ testnet.
const PROGRAM_ID: &str = "9W9huNeAds11pdGpMijrdhTkSQ8upNudRnrZJbNNWfoW";
/// The block v2 was deployed in: scans start here.
const DEPLOY_BLOCK: u64 = 61_940;
const DEFAULT_RPC: &str = "https://testnet.lez.logos.co";
const RECEIVE_PREFIX: &str = "lez-nft-recv:";
const NONCE_LEN: usize = 12;
/// The least gas limit a public call is sent with. The whole limit is held from the
/// payer while it runs, so it is sized from a run of the program (1.5x its cycles).
const MIN_GAS_LIMIT: u64 = 30_000;
/// A native transfer meters no cycles; only its bytes are billed, outside this.
const NATIVE_TRANSFER_GAS_LIMIT: u64 = 1_000;

static JSON: AtomicBool = AtomicBool::new(false);

/// Progress for people: stdout normally, stderr under `--json`.
macro_rules! say {
    ($($arg:tt)*) => {
        if JSON.load(Ordering::Relaxed) { eprintln!($($arg)*) } else { println!($($arg)*) }
    };
}

#[derive(Parser)]
#[command(name = "lez-nft", about = "Launch, mint, hold and send NFTs on the Logos Execution Zone")]
struct Cli {
    /// Program account ID.
    #[arg(long, env = "LEZ_NFT_PROGRAM", default_value = PROGRAM_ID, global = true)]
    program: AccountId,

    /// Sequencer RPC URL.
    #[arg(long, env = "LEZ_NFT_RPC", default_value = DEFAULT_RPC, global = true)]
    rpc: String,

    /// Print the result as one JSON object on stdout.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

/// Who signs: an account in the wallet (`Public/…` or `Private/…`), `public`
/// for the first public account, or `private` for the first private one (made
/// if the wallet has none).
const FROM_HELP: &str = "Signing account: Public/…, Private/…, `public` or `private`";

#[derive(Subcommand)]
enum Command {
    /// Set up this wallet once: makes it if missing, with one public account
    /// (to top up from) and one private account (to hold funds and mint from).
    /// Prints the private account's receive code. Safe to run again.
    Setup,

    /// The wallet's accounts and balances (private balances after a sync).
    Accounts,

    /// Move funds from the wallet's public account into its private account.
    Shield {
        #[arg(long)]
        amount: u128,
    },

    /// A code others use to send you a token, sealed or not, at a private account.
    ReceiveCode {
        /// A private account in the wallet; default the first one (made if none).
        #[arg(long)]
        account: Option<String>,
    },

    /// Open a collection for sale.
    Create {
        /// The collection's content: JSON text, or @file.
        #[arg(long)]
        content: String,
        #[arg(long)]
        supply: u32,
        /// Price per token in the native token's base units; 0 is free.
        #[arg(long, default_value_t = 0)]
        price: u128,
        /// Who receives payments: a public account, a receive code, or `private`
        /// for this wallet's first private account (default: the first public account).
        #[arg(long)]
        payee: Option<String>,
        #[arg(long, default_value = "public", help = FROM_HELP)]
        from: String,
        /// Send to an address even if nothing shows it is real.
        #[arg(long)]
        force: bool,
    },

    /// Show a collection.
    Collection {
        #[arg(long, value_parser = parse_hex32)]
        id: [u8; 32],
    },

    /// Mint the next token of a collection, paying its price.
    Buy {
        #[arg(long, value_parser = parse_hex32)]
        collection: [u8; 32],
        #[arg(long, default_value = "public", help = FROM_HELP)]
        from: String,
        /// Send it to someone else: an account or a receive code.
        #[arg(long)]
        to: Option<String>,
        /// Send to an address even if nothing shows it is real.
        #[arg(long)]
        force: bool,
    },

    /// Mint a one-off token.
    Mint {
        /// The token's content: JSON text, or @file.
        #[arg(long)]
        content: String,
        #[arg(long, default_value = "public", help = FROM_HELP)]
        from: String,
        /// The owner: an account or a receive code. Default the signer.
        #[arg(long)]
        to: Option<String>,
        /// Seal the content: only the owner (and a private minter) can read it.
        #[arg(long)]
        encrypt: bool,
        /// The content key made by `seal-file`, so content and image share it.
        #[arg(long, requires = "encrypt")]
        key_file: Option<PathBuf>,
        /// Token ID (64 hex); default random.
        #[arg(long, value_parser = parse_hex32)]
        token_id: Option<[u8; 32]>,
        /// Send to an address even if nothing shows it is real.
        #[arg(long)]
        force: bool,
    },

    /// Encrypt a file with a new content key, for a sealed mint.
    SealFile {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Where to write the key (default `<out>.key`).
        #[arg(long)]
        key_out: Option<PathBuf>,
    },

    /// Decrypt a sealed token's file with the key this wallet can open.
    OpenFile {
        #[arg(long, value_parser = parse_hex32)]
        token_id: [u8; 32],
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },

    /// Show a token, opening sealed content if this wallet can.
    Info {
        #[arg(long, value_parser = parse_hex32)]
        token_id: [u8; 32],
    },

    /// Give a token away. A sealed token is resealed to the new owner, who must
    /// be given as a receive code.
    Transfer {
        #[arg(long, value_parser = parse_hex32)]
        token_id: [u8; 32],
        #[arg(long)]
        to: String,
        /// Send to an address even if nothing shows it is real.
        #[arg(long)]
        force: bool,
    },

    /// Destroy a token.
    Burn {
        #[arg(long, value_parser = parse_hex32)]
        token_id: [u8; 32],
    },

    /// Every token this wallet holds, found by scanning the program's history.
    Portfolio,

    /// Every collection on the program.
    Collections,

    /// The LEZ wallet's own command line.
    #[command(disable_help_flag = true)]
    Wallet {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

fn parse_hex32(s: &str) -> Result<[u8; 32], String> {
    hex::decode(s)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "expected exactly 32 bytes (64 hex chars)".to_owned())
}

fn parse_account(s: &str) -> Result<AccountId> {
    let bare = s.strip_prefix("Public/").or_else(|| s.strip_prefix("Private/")).unwrap_or(s);
    bare.parse::<AccountId>().map_err(|e| anyhow!("{s} is not an account: {e}"))
}

fn read_arg(value: &str) -> Result<Vec<u8>> {
    match value.strip_prefix('@') {
        Some(path) => std::fs::read(path).with_context(|| format!("reading {path}")),
        None => Ok(value.as_bytes().to_vec()),
    }
}

fn random32() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("the OS gives random bytes");
    bytes
}

// ---------------------------------------------------------------- recipients

/// Who a token goes to: an account, and for a receive code also its viewing
/// key, so sealed content can be opened.
struct Recipient {
    account: AccountId,
    vpk: Option<ViewingPublicKey>,
    npk: Option<NullifierPublicKey>,
}

/// Receive codes carry a 4-byte checksum, so a code cut short or mistyped on
/// paste is refused instead of naming somebody else. Codes with the older
/// prefix (no checksum) are still read.
const RECEIVE_PREFIX_V2: &str = "lez-nft-recv2:";
const CHECKSUM_LEN: usize = 4;

fn receive_checksum(payload: &[u8]) -> [u8; CHECKSUM_LEN] {
    use sha2::Digest as _;
    let hash = sha2::Sha256::new().chain_update(RECEIVE_PREFIX_V2.as_bytes()).chain_update(payload).finalize();
    hash[..CHECKSUM_LEN].try_into().expect("4 bytes")
}

fn receive_code(npk: &NullifierPublicKey, identifier: &Identifier, vpk: &ViewingPublicKey) -> String {
    let mut bytes = Vec::with_capacity(64 + vpk.to_bytes().len() + CHECKSUM_LEN);
    bytes.extend_from_slice(&npk.0);
    bytes.extend_from_slice(identifier.value());
    bytes.extend_from_slice(vpk.to_bytes());
    let checksum = receive_checksum(&bytes);
    bytes.extend_from_slice(&checksum);
    format!("{RECEIVE_PREFIX_V2}{}", bs58::encode(bytes).into_string())
}

fn parse_recipient(s: &str) -> Result<Recipient> {
    let s = s.trim();
    let bytes = if let Some(code) = s.strip_prefix(RECEIVE_PREFIX_V2) {
        let mut bytes = bs58::decode(code).into_vec().context("the receive code is not base58")?;
        if bytes.len() <= 64 + CHECKSUM_LEN {
            bail!("the receive code is too short; copy all of it");
        }
        let checksum = bytes.split_off(bytes.len() - CHECKSUM_LEN);
        if checksum != receive_checksum(&bytes) {
            bail!("the receive code is damaged (its checksum does not match); copy it again");
        }
        bytes
    } else if let Some(code) = s.strip_prefix(RECEIVE_PREFIX) {
        let bytes = bs58::decode(code).into_vec().context("the receive code is not base58")?;
        if bytes.len() <= 64 {
            bail!("the receive code is too short");
        }
        bytes
    } else {
        return Ok(Recipient { account: parse_account(s)?, vpk: None, npk: None });
    };
    let npk = NullifierPublicKey(bytes[..32].try_into().expect("32 bytes"));
    let identifier = Identifier::new(bytes[32..64].try_into().expect("32 bytes"));
    let vpk = ViewingPublicKey::from_bytes(bytes[64..].to_vec())
        .map_err(|e| anyhow!("the receive code's viewing key does not decode: {e:?}"))?;
    let account = AccountId::for_regular_private_account(&npk, &vpk, identifier);
    Ok(Recipient { account, vpk: Some(vpk), npk: Some(npk) })
}

// ---------------------------------------------------------------- sealing

#[derive(borsh::BorshSerialize, borsh::BorshDeserialize)]
struct Sealed {
    version: u8,
    wraps: Vec<Wrap>,
}

/// The content key for one reader: an ML-KEM ciphertext to their viewing key,
/// and the key under AES-GCM keyed from the shared secret.
#[derive(borsh::BorshSerialize, borsh::BorshDeserialize)]
struct Wrap {
    kem: Vec<u8>,
    key: Vec<u8>,
}

fn wrap_cipher(secret: &SharedSecretKey) -> Aes256Gcm {
    use sha2::Digest as _;
    let key = sha2::Sha256::new().chain_update(b"lez-nft/v2/wrap").chain_update(secret.0).finalize();
    Aes256Gcm::new(&key)
}

fn seal_key(key: &[u8; 32], readers: &[&ViewingPublicKey]) -> Vec<u8> {
    let wraps = readers
        .iter()
        .map(|vpk| {
            let (secret, kem) = SharedSecretKey::encapsulate(vpk);
            // Each shared secret is fresh, so a fixed nonce is never reused.
            let key = wrap_cipher(&secret).encrypt(&Nonce::default(), key.as_slice()).expect("AES-GCM encrypts");
            Wrap { kem: kem.0, key }
        })
        .collect();
    borsh::to_vec(&Sealed { version: 1, wraps }).expect("borsh infallible")
}

fn encrypt(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).expect("the OS gives random bytes");
    let mut out = nonce.to_vec();
    out.extend(Aes256Gcm::new(key.into()).encrypt(&nonce.into(), plaintext).expect("AES-GCM encrypts"));
    out
}

fn decrypt(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < NONCE_LEN {
        bail!("the ciphertext is too short");
    }
    let (nonce, body) = data.split_at(NONCE_LEN);
    Aes256Gcm::new(key.into())
        .decrypt(Nonce::from_slice(nonce), body)
        .map_err(|_| anyhow!("the data does not decrypt with this token's key"))
}

// ---------------------------------------------------------------- the client

/// One account a transaction mentions: whether it signs, and whether it is
/// used for its native balance (a payment) rather than the program's shard.
#[derive(Clone)]
struct Row {
    account: AccountId,
    signs: bool,
    native: bool,
    /// Someone else's private account, known by its keys: a private payee's new
    /// account, which this transaction makes.
    foreign: Option<(NullifierPublicKey, ViewingPublicKey, Identifier)>,
}

const fn row(account: AccountId, signs: bool) -> Row {
    Row { account, signs, native: false, foreign: None }
}

const fn native_row(account: AccountId, signs: bool) -> Row {
    Row { account, signs, native: true, foreign: None }
}

struct Client {
    wallet: WalletCore,
    program: AccountId,
    /// Held while a command that saves the wallet runs (see `lock_wallet`).
    _lock: Option<std::fs::File>,
}

/// Takes the wallet's lock, waiting for any other `lez-nft` that holds it. The wallet
/// saves its whole file at once and doesn't merge, so two commands that both save
/// would each write over the other's changes, and a private account's lost note
/// would make its next transaction fail.
fn lock_wallet() -> Result<std::fs::File> {
    use std::os::fd::AsRawFd as _;
    let path = fetch_persistent_storage_path()?.with_file_name("lez-nft.lock");
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot make {}", dir.display()))?;
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .with_context(|| format!("cannot open {}", path.display()))?;
    // SAFETY: flock on a descriptor this function owns.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        say!("waiting for another lez-nft command using this wallet to finish");
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            bail!("cannot lock {}", path.display());
        }
    }
    Ok(file)
}

impl Client {
    /// Opens the wallet. `writes` takes its lock first, for a command that saves it;
    /// a read takes no lock, and retries if it catches the file mid-save.
    async fn open(rpc: &str, program: AccountId, writes: bool) -> Result<Self> {
        write_default_wallet_files()?;
        let lock = if writes { Some(lock_wallet()?) } else { None };
        let config_path = fetch_config_path()?;
        let storage_path = fetch_persistent_storage_path()?;
        let wallet = if storage_path.exists() {
            let mut tries = 0;
            loop {
                match WalletCore::new_update_chain(config_path.clone(), storage_path.clone(), Some(overrides(rpc)?)) {
                    Ok(wallet) => break wallet,
                    Err(error) if !writes && tries < 20 => {
                        tries += 1;
                        let _ = error;
                        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    }
                    Err(error) => return Err(error).context("failed to open the wallet"),
                }
            }
        } else {
            let (mut wallet, mnemonic) =
                WalletCore::new_init_storage(config_path, storage_path, Some(overrides(rpc)?), "")?;
            say!("Created a new wallet. Its recovery phrase, the only way to get it back:\n\n  {mnemonic}\n");
            // A new wallet has nothing in the chain's past, so it starts at today's
            // height instead of reading every block since the first.
            let latest = wallet.get_last_block_id().await.context("cannot read the chain's height")?;
            wallet.storage_mut().set_last_synced_block(latest);
            quietly(|| wallet.store_persistent_data())?;
            wallet
        };
        Ok(Self { wallet, program, _lock: lock })
    }

    fn public_accounts(&self) -> Vec<AccountId> {
        self.wallet.storage().key_chain().public_account_ids().map(|(id, _)| id).collect()
    }

    fn private_accounts(&self) -> Vec<AccountId> {
        self.wallet.storage().key_chain().private_account_ids().map(|(id, _)| id).collect()
    }

    fn is_private(&self, account: AccountId) -> bool {
        self.wallet.resolve_private_account(account).is_some()
    }

    /// The public account with the most funds, which pays fees; the first one if none
    /// is funded. A wallet can hold unfunded public accounts (a program's deploy
    /// accounts, say), and an unfunded signer can't pay the fee.
    async fn funded_public(&self) -> Result<AccountId> {
        let accounts = self.public_accounts();
        let mut best: Option<(AccountId, u128)> = None;
        for account in &accounts {
            let balance = self.wallet.get_account_balance(*account).await.unwrap_or(0);
            if best.is_none_or(|(_, most)| balance > most) {
                best = Some((*account, balance));
            }
        }
        best.map(|(account, _)| account)
            .ok_or_else(|| anyhow!("this wallet has no public account; make one with `lez-nft setup`"))
    }

    /// `public` (the best-funded public account), `private` (the first private
    /// account, made if there is none) or an account the wallet holds.
    async fn signer(&mut self, from: &str) -> Result<AccountId> {
        match from {
            "public" => self.funded_public().await,
            "private" => match self.private_accounts().into_iter().next() {
                Some(account) => Ok(account),
                None => self.new_private_account(),
            },
            other => {
                let account = parse_account(other)?;
                let held = self.public_accounts().contains(&account) || self.is_private(account);
                if !held {
                    bail!("this wallet does not hold {other}");
                }
                Ok(account)
            }
        }
    }

    fn new_private_account(&mut self) -> Result<AccountId> {
        let (account, _) = self.wallet.create_new_account_private(None);
        quietly(|| self.wallet.store_persistent_data())?;
        say!("made a private account: Private/{account}");
        Ok(account)
    }

    /// The viewing key of one of the wallet's private accounts.
    fn own_vpk(&self, account: AccountId) -> Option<ViewingPublicKey> {
        let found = self.wallet.storage().key_chain().private_account(account)?;
        Some(found.key_chain.viewing_public_key.clone())
    }

    /// The receiving keys of one of the wallet's private accounts, as a payee.
    fn own_payee(&self, account: AccountId) -> Result<Payee> {
        let found = self
            .wallet
            .storage()
            .key_chain()
            .private_account(account)
            .ok_or_else(|| anyhow!("Private/{account} is not a private account of this wallet"))?;
        Ok(Payee::Private {
            npk: found.key_chain.nullifier_public_key.0,
            vpk: found.key_chain.viewing_public_key.to_bytes().to_vec(),
        })
    }

    fn own_receive_code(&self, account: AccountId) -> Result<String> {
        let found = self
            .wallet
            .storage()
            .key_chain()
            .private_account(account)
            .ok_or_else(|| anyhow!("Private/{account} is not a private account of this wallet"))?;
        let keys = found.key_chain;
        Ok(receive_code(&keys.nullifier_public_key, &found.kind.identifier(), &keys.viewing_public_key))
    }

    /// The content key of a sealed token, if one of this wallet's private
    /// accounts can open it.
    fn open_key(&self, sealed: &[u8]) -> Option<[u8; 32]> {
        let sealed: Sealed = borsh::from_slice(sealed).ok()?;
        for found in self.wallet.storage().key_chain().private_accounts() {
            let vsk = &found.key_chain.private_key_holder.viewing_secret_key;
            for wrap in &sealed.wraps {
                let Some(secret) = SharedSecretKey::decapsulate(&EphemeralPublicKey(wrap.kem.clone()), &vsk.d, &vsk.z)
                else {
                    continue;
                };
                if let Ok(key) = wrap_cipher(&secret).decrypt(&Nonce::default(), wrap.key.as_slice()) {
                    if let Ok(key) = key.try_into() {
                        return Some(key);
                    }
                }
            }
        }
        None
    }

    /// Refuses a bare account that nothing shows is real, since a mistyped
    /// address can't be told from a real one and whatever goes there is lost.
    /// A receive code (checked by its checksum) or one of this wallet's own
    /// accounts passes; so does a public account that has a balance or has
    /// sent a transaction. `force` skips the check.
    async fn check_recipient(&self, recipient: &Recipient, force: bool) -> Result<()> {
        if force || recipient.vpk.is_some() {
            return Ok(());
        }
        let account = recipient.account;
        if self.public_accounts().contains(&account) || self.is_private(account) {
            return Ok(());
        }
        let balance = self.wallet.get_account_balance(account).await.context("failed to read the account from the sequencer")?;
        let nonces = self.wallet.get_accounts_nonces(&[account]).await.context("failed to read the account from the sequencer")?;
        let used = balance > 0 || nonces.first().is_some_and(|nonce| *nonce != Default::default());
        if !used {
            bail!(
                "{account} has never held funds or sent a transaction, so it may be mistyped and anything sent there \
                 would be lost. Check it, ask for their receive code instead, or add --force to send anyway"
            );
        }
        Ok(())
    }

    async fn shard(&self, account: AccountId) -> Result<Vec<u8>> {
        let view = self
            .wallet
            .get_account_view(ProgramShardSelector::new(account, self.program))
            .await
            .context("failed to read the account from the sequencer")?;
        Ok(view.data.shard(self.program).to_vec())
    }

    async fn token(&self, token_id: &TokenId) -> Result<Option<NftRecord>> {
        let bytes = self.shard(token_address(&self.program, token_id)).await?;
        if bytes.is_empty() {
            return Ok(None);
        }
        Ok(Some(borsh::from_slice(&bytes).context("the token account does not hold a token")?))
    }

    async fn collection(&self, id: &CollectionId) -> Result<Option<CollectionRecord>> {
        let bytes = self.shard(collection_address(&self.program, id)).await?;
        if bytes.is_empty() {
            return Ok(None);
        }
        Ok(Some(borsh::from_slice(&bytes).context("the collection account does not hold a collection")?))
    }

    /// The wallet's account whose tag owns `record`, if any.
    fn holder(&self, record: &NftRecord) -> Option<AccountId> {
        self.public_accounts()
            .into_iter()
            .chain(self.private_accounts())
            .find(|account| owner_tag(&record.token_id, account) == record.owner)
    }

    // ------------------------------------------------------------ sending

    /// The program's bytecode, read from the chain (cached beside the wallet), which a
    /// private signer's proof runs. `LEZ_NFT_PROGRAM_ELF` overrides it with a file.
    async fn program_binary(&self) -> Result<Program> {
        if let Some(path) = std::env::var_os("LEZ_NFT_PROGRAM_ELF") {
            let bytes = std::fs::read(&path).with_context(|| format!("cannot read {}", PathBuf::from(path).display()))?;
            return Program::new(bytes.into()).map_err(|e| anyhow!("the program's bytecode does not load: {e}"));
        }
        let header = ProgramHeader::from_bytes(&self.loader_shard(self.program).await?)
            .ok_or_else(|| anyhow!("{} is not a deployed program", self.program))?;
        let cache = fetch_persistent_storage_path()?.with_file_name(format!("lez-nft-{}.bin", self.program));
        if let Ok(bytes) = std::fs::read(&cache) {
            if let Ok(program) = Program::new(bytes.into()) {
                if program.id() == header.image_id {
                    return Ok(program);
                }
            }
        }
        say!("reading the program's bytecode from the chain");
        let mut user_elf = Vec::new();
        let mut next = Some(header.program_first_segment);
        for _ in 0..MAX_PROGRAM_SEGMENTS {
            let Some(segment) = next else { break };
            let segment = ProgramSegment::from_bytes(&self.loader_shard(segment).await?)
                .ok_or_else(|| anyhow!("program segment {segment} does not decode"))?;
            user_elf.extend_from_slice(&segment.bytecode);
            next = segment.next_segment;
        }
        // The loader stores only the user ELF; every LEZ program runs on the same kernel.
        let bytes = risc0_binfmt::ProgramBinary::new(&user_elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode();
        let program = Program::new(bytes.clone().into()).map_err(|e| anyhow!("the program's bytecode does not load: {e}"))?;
        if program.id() != header.image_id {
            bail!("the bytecode read from the chain does not match the program's image ID");
        }
        std::fs::write(&cache, &bytes).ok();
        Ok(program)
    }

    async fn loader_shard(&self, account: AccountId) -> Result<Vec<u8>> {
        let view = self
            .wallet
            .get_account_view(ProgramShardSelector::new(account, PROGRAM_LOADER_ACCOUNT_ID))
            .await
            .context("failed to read the program from the sequencer")?;
        Ok(view.data.shard(PROGRAM_LOADER_ACCOUNT_ID).to_vec())
    }

    /// Runs the program's `plan` and `apply` here against the chain's current state,
    /// returning what each touched account should hold after. A transaction the
    /// program would refuse fails here, with its reason, before anything is sent.
    fn plan_input(&self, rows: &[Row], instruction: &Instruction) -> Result<PlanInput> {
        Ok(PlanInput {
            self_account_id: self.program,
            caller_account_id: None,
            accounts: rows
                .iter()
                .map(|row| {
                    if row.native {
                        AccountMeta::native_balance(row.account, row.signs)
                    } else {
                        AccountMeta::new(row.account, row.signs, self.program)
                    }
                })
                .collect(),
            instruction_data: borsh::to_vec(instruction)?,
        })
    }

    /// Executor cycles of the call, counted the way the sequencer counts them: one run
    /// of the program to plan, then one to apply each effect, against current data.
    async fn cycles(&self, input: &PlanInput) -> Result<u64> {
        let guest = self.program_binary().await?;
        let (mut total, journal) = run_guest(&guest, |env| Ok(Program::write_plan_inputs(input, env)?))?;
        let payload = from_frame(&journal).ok_or_else(|| anyhow!("the plan run left no journal"))?;
        let GuestOutput::Plan(plan) = borsh::from_slice(payload)? else {
            bail!("the plan run returned an apply journal");
        };
        let mut changed: std::collections::HashMap<ProgramShardSelector, ShardData> = std::collections::HashMap::new();
        for effect in plan.effects {
            let pre_data = match changed.get(&effect.selector) {
                Some(data) => data.clone(),
                None => ShardData::try_from(self.shard(effect.selector.account_id).await?)?,
            };
            let apply = ApplyInput {
                self_account_id: self.program,
                selector: effect.selector,
                pre_data,
                effect_data: effect.data,
            };
            let (cycles, journal) = run_guest(&guest, |env| Ok(Program::write_apply_inputs(&apply, env)?))?;
            total = total.saturating_add(cycles);
            let payload = from_frame(&journal).ok_or_else(|| anyhow!("an apply run left no journal"))?;
            let GuestOutput::Apply(out) = borsh::from_slice(payload)? else {
                bail!("an apply run returned a plan journal");
            };
            if let Some(post) = out.post_data {
                changed.insert(effect.selector, post);
            }
        }
        Ok(total)
    }

    async fn simulate(&self, rows: &[Row], instruction: &Instruction) -> Result<Vec<(AccountId, Vec<u8>)>> {
        let input = self.plan_input(rows, instruction)?;
        let effects = refusal_as_error(|| lez_nft_core::plan(&input, instruction.clone()).output().effects.clone())?;
        let mut expected = Vec::with_capacity(effects.len());
        for effect in effects {
            let account = effect.selector.account_id;
            let pre = self.shard(account).await?;
            let decoded: Effect = borsh::from_slice(&effect.data)?;
            let post = refusal_as_error(|| lez_nft_core::apply(decoded, &pre))?;
            expected.push((account, post.unwrap_or(pre)));
        }
        Ok(expected)
    }

    /// Sends `instruction` over `rows` and confirms its changes landed: a block includes
    /// failed transactions too, so the touched accounts are read back. A private signer
    /// makes it privacy-preserving: the program runs in a proof made here, and the chain
    /// sees only its effects on public accounts. Returns `(tx, block)`.
    async fn send(&mut self, rows: &[Row], instruction: &Instruction) -> Result<(String, u64)> {
        let expected = self.simulate(rows, instruction).await?;
        let private = rows.iter().any(|row| row.foreign.is_some() || (row.signs && self.is_private(row.account)));
        let mentions = rows
            .iter()
            .map(|row| {
                let identity = if let Some((npk, vpk, identifier)) = &row.foreign {
                    AccountIdentity::PrivateForeign {
                        npk: *npk,
                        vpk: vpk.clone(),
                        kind: PrivateAccountKind::Regular(*identifier),
                    }
                } else if !row.signs {
                    AccountIdentity::PublicNoSign(row.account)
                } else if private && let Some(owned) = self.wallet.resolve_private_account(row.account) {
                    owned
                } else {
                    AccountIdentity::Public(row.account)
                };
                if row.native { identity.balance() } else { identity.select_program_shard(self.program) }
            })
            .collect();
        // The private accounts in the order the transaction carries their notes: this
        // wallet's own signers, whose new notes it records, and foreign ones, skipped.
        let private_rows: Vec<Option<AccountId>> = rows
            .iter()
            .filter_map(|row| {
                if row.foreign.is_some() {
                    Some(None)
                } else if private && row.signs && self.is_private(row.account) {
                    Some(Some(row.account))
                } else {
                    None
                }
            })
            .collect();
        let bytes = borsh::to_vec(instruction)?;
        let mut secrets = Vec::new();
        let hash = if private {
            let program = ProgramWithDependencies::new(self.program_binary().await?, self.program, Default::default());
            say!("signing privately: proving it on this computer (about 5 minutes), so the chain never learns the account");
            let (hash, shared) = self
                .wallet
                .send_privacy_preserving_tx(mentions, bytes, &program)
                .await
                .map_err(|e| anyhow!("the sequencer did not accept the transaction: {e:?}"))?;
            secrets = shared;
            hash
        } else {
            // The wallet's default limit holds about 128M from the payer while the call
            // runs; a run of the program here sizes it to what the call needs.
            let cycles = self.cycles(&self.plan_input(rows, instruction)?).await?;
            let limit = cycles.saturating_add(cycles.div_ceil(2)).max(MIN_GAS_LIMIT);
            let saved = self.wallet.config().clone();
            let mut config = saved.clone();
            config.gas_limit = limit;
            self.wallet.set_config(config);
            let sent = self.wallet.send_pub_tx(mentions, bytes, self.program).await;
            self.wallet.set_config(saved);
            sent.map_err(|e| anyhow!("the sequencer did not accept the transaction (gas limit {limit}): {e:?}"))?
        };
        say!("submitted {hash}");
        let (tx, block) = self
            .wallet
            .poll_transaction(hash)
            .await
            .context("the transaction was not included in a block")?;
        // A private signer spent a note and made a new one: record it, or its next
        // transaction would spend the old note and be refused.
        if let common::transaction::LeeTransaction::PrivacyPreserving(tx) = &tx {
            let decode: Vec<AccDecodeData> = secrets
                .into_iter()
                .zip(private_rows)
                .map(|(secret, account)| match account {
                    Some(account) => AccDecodeData::Decode(secret, account),
                    None => AccDecodeData::Skip,
                })
                .collect();
            quietly(|| self.wallet.decode_insert_privacy_preserving_transaction_results(tx, &decode))?;
            quietly(|| self.wallet.store_persistent_data())?;
        }
        for (account, data) in expected {
            if self.shard(account).await? != data {
                bail!(
                    "transaction {hash} was included in block {block} but did not change {account}; \
                     it failed on chain or raced with another transaction"
                );
            }
        }
        say!("applied in block {block}");
        Ok((hash.to_string(), block))
    }

    // ------------------------------------------------------------ reading

    /// A token as JSON for people and apps: its collection's content for a
    /// collection token, and sealed content opened if this wallet can.
    async fn describe(&self, record: &NftRecord) -> Result<Value> {
        let holder = self.holder(record);
        let (content, collection) = match record.collection {
            Some((id, serial)) => {
                let collection = self.collection(&id).await?;
                let content = collection.map(|c| c.content).unwrap_or_default();
                (content, json!({ "id": hex::encode(id), "serial": serial }))
            }
            None => (record.content.clone(), Value::Null),
        };
        let sealed = !record.sealed.is_empty();
        let opened = if sealed {
            self.open_key(&record.sealed).and_then(|key| decrypt(&key, &content).ok())
        } else {
            Some(content)
        };
        Ok(json!({
            "token_id": hex::encode(record.token_id),
            "address": token_address(&self.program, &record.token_id).to_string(),
            "owner_tag": hex::encode(record.owner),
            "holder": holder.map(|account| account_label(self, account)),
            "collection": collection,
            "sealed": sealed,
            "readable": opened.is_some(),
            "content": opened.as_deref().map(content_value),
        }))
    }

    /// Program accounts touched since the program was deployed, from a scan of
    /// every block, kept beside the wallet so each run reads only new blocks.
    async fn scan(&self) -> Result<ScanCache> {
        use futures::StreamExt as _;
        let path = fetch_persistent_storage_path()?.with_file_name(format!("lez-nft-scan-{}.json", self.program));
        let mut cache: ScanCache = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let first = cache.last.map_or(DEPLOY_BLOCK, |last| last + 1);
        let last = self.wallet.get_last_block_id().await.context("cannot read the chain's height")?;
        if first > last {
            return Ok(cache);
        }
        say!("scanning blocks {first}-{last}");
        let url = self.wallet.config().sequencer.sequencer_addr.to_string();
        let ranges: Vec<(u64, u64)> = (first..=last).step_by(200).map(|start| (start, (start + 199).min(last))).collect();
        let fetched: Vec<Result<Vec<common::block::Block>>> = futures::stream::iter(ranges)
            .map(|(start, end)| {
                let url = url.clone();
                async move {
                    tokio::task::spawn_blocking(move || block_range(&url, start, end)).await.map_err(|e| anyhow!("{e}"))?
                }
            })
            .buffered(8)
            .collect()
            .await;
        for blocks in fetched {
            for block in blocks? {
                for tx in &block.body.transactions {
                    self.touched(tx, &mut cache);
                }
            }
        }
        cache.last = Some(last);
        std::fs::write(&path, serde_json::to_vec(&cache)?).ok();
        Ok(cache)
    }

    /// Records the tokens and collections one transaction touched. A public one
    /// carries its instruction; a private one carries only its effects.
    fn touched(&self, tx: &common::transaction::LeeTransaction, cache: &mut ScanCache) {
        let program = &self.program;
        let mut token = |id: &TokenId| cache.tokens.insert(token_address(program, id).to_string());
        match tx {
            common::transaction::LeeTransaction::Public(tx) if tx.message.program_account_id == *program => {
                match borsh::from_slice::<Instruction>(&tx.message.instruction_data) {
                    Ok(Instruction::CreateCollection { collection_id, .. }) => {
                        cache.collections.insert(collection_address(program, &collection_id).to_string());
                    }
                    Ok(Instruction::MintFromCollection { collection_id, serial, .. }) => {
                        token(&serial_token_id(&collection_id, serial));
                    }
                    Ok(Instruction::Mint { token_id, .. } | Instruction::Transfer { token_id, .. }) => {
                        token(&token_id);
                    }
                    _ => {}
                }
            }
            common::transaction::LeeTransaction::PrivacyPreserving(tx) => {
                for action in &tx.message.public_actions {
                    for effect in &action.effects {
                        if effect.program_account_id != *program {
                            continue;
                        }
                        let address = action.account_id.to_string();
                        match borsh::from_slice::<Effect>(&effect.data) {
                            Ok(Effect::CreateCollection(_)) => {
                                cache.collections.insert(address);
                            }
                            Ok(Effect::Mint(_) | Effect::Transfer { .. }) => {
                                cache.tokens.insert(address);
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }

    async fn raw_shard(&self, address: &str) -> Result<Vec<u8>> {
        self.shard(address.parse().map_err(|e| anyhow!("{address}: {e}"))?).await
    }

    async fn describe_collection(&self, record: &CollectionRecord) -> Value {
        let mine = self
            .public_accounts()
            .into_iter()
            .chain(self.private_accounts())
            .find(|account| lez_nft_core::creator_tag(&record.collection_id, account) == record.creator);
        json!({
            "id": hex::encode(record.collection_id),
            "address": collection_address(&self.program, &record.collection_id).to_string(),
            "price": record.price.to_string(),
            "payee": match &record.payee {
                Some(Payee::Public(account)) => json!(format!("Public/{account}")),
                Some(Payee::Private { .. }) => json!("private"),
                None => Value::Null,
            },
            "supply": record.supply,
            "minted": record.minted,
            "sold_out": record.minted >= record.supply,
            "mine": mine.map(|account| account_label(self, account)),
            "content": content_value(&record.content),
        })
    }
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct ScanCache {
    last: Option<u64>,
    tokens: std::collections::BTreeSet<String>,
    collections: std::collections::BTreeSet<String>,
}

fn account_label(client: &Client, account: AccountId) -> String {
    if client.is_private(account) { format!("Private/{account}") } else { format!("Public/{account}") }
}

/// Content as JSON when it is JSON, else as text.
fn content_value(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(bytes).into_owned()))
}

/// Blocks `start..=end` from the sequencer's `getBlockRange`.
fn block_range(url: &str, start: u64, end: u64) -> Result<Vec<common::block::Block>> {
    use base64::Engine as _;
    let reply = rpc_call(url, "getBlockRange", json!([start, end]))?;
    let list = reply.as_array().ok_or_else(|| anyhow!("blocks {start}-{end} did not come back as a list"))?;
    list.iter()
        .map(|item| {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(item.as_str().unwrap_or_default())
                .map_err(|e| anyhow!("a block is not base64: {e}"))?;
            borsh::from_slice::<common::block::Block>(&bytes).map_err(|e| anyhow!("a block does not decode: {e}"))
        })
        .collect()
}

fn rpc_call(rpc: &str, method: &str, params: Value) -> Result<Value> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let reply: Value = serde_json::from_str(
        &ureq::post(rpc)
            .header("Content-Type", "application/json")
            .send(body.to_string())
            .with_context(|| format!("cannot reach the sequencer at {rpc}"))?
            .body_mut()
            .read_to_string()?,
    )?;
    if let Some(error) = reply.get("error") {
        bail!("{method}: {error}");
    }
    Ok(reply["result"].clone())
}

fn overrides(rpc: &str) -> Result<WalletConfigOverrides> {
    let sequencer_addr = rpc.parse().map_err(|_| anyhow!("{rpc} is not a URL"))?;
    Ok(WalletConfigOverrides {
        sequencer: Some(SequencerConnectionData { sequencer_addr, basic_auth: None }),
        // The testnet is slow to include transactions; the wallet's default of 5 blocks
        // gives up on most of them.
        seq_tx_poll_max_blocks: Some(60),
        ..Default::default()
    })
}

// ---------------------------------------------------------------- commands

async fn run(cli: Cli) -> Result<Value> {
    let program = cli.program;
    match cli.command {
        Command::Wallet { .. } => unreachable!("handled in main"),

        Command::Setup => {
            let mut client = Client::open(&cli.rpc, program, true).await?;
            let public = match client.public_accounts().is_empty() {
                false => client.funded_public().await?,
                true => {
                    let (account, _) = client.wallet.create_new_account_public(None);
                    quietly(|| client.wallet.store_persistent_data())?;
                    account
                }
            };
            let private = client.signer("private").await?;
            client.wallet.sync_to_latest_block().await.ok();
            quietly(|| client.wallet.store_persistent_data())?;
            let public_balance = client.wallet.get_account_balance(public).await.unwrap_or(0);
            let private_balance = client
                .wallet
                .get_account_private(private)
                .and_then(|found| found.data.native_balance().ok())
                .unwrap_or(0);
            let code = client.own_receive_code(private)?;
            say!("public  Public/{public}  {public_balance}  (send funds here, then shield them)");
            say!("private Private/{private}  {private_balance}  (mints and holds from here)");
            Ok(json!({
                "public": { "account": format!("Public/{public}"), "balance": public_balance.to_string() },
                "private": { "account": format!("Private/{private}"), "balance": private_balance.to_string() },
                "receive_code": code,
            }))
        }

        Command::Shield { amount } => {
            let mut client = Client::open(&cli.rpc, program, true).await?;
            let public = client.signer("public").await?;
            let private = client.signer("private").await?;
            say!("moving {amount} from Public/{public} to Private/{private}: proving it here (about 5 minutes)");
            let saved = client.wallet.config().clone();
            let mut config = saved.clone();
            config.gas_limit = NATIVE_TRANSFER_GAS_LIMIT;
            client.wallet.set_config(config);
            let sent = NativeTokenTransfer(&client.wallet)
                .send_shielded_transfer(AccountIdentity::Public(public), private, amount)
                .await;
            client.wallet.set_config(saved);
            let (hash, secret) = sent.map_err(|e| anyhow!("the sequencer did not accept the transfer: {e:?}"))?;
            say!("submitted {hash}");
            let (tx, block) = client.wallet.poll_transaction(hash).await.context("the transfer was not included in a block")?;
            if let common::transaction::LeeTransaction::PrivacyPreserving(tx) = &tx {
                quietly(|| {
                    client
                        .wallet
                        .decode_insert_privacy_preserving_transaction_results(tx, &[AccDecodeData::Decode(secret, private)])
                })?;
                quietly(|| client.wallet.store_persistent_data())?;
            }
            say!("applied in block {block}");
            Ok(json!({ "tx": hash.to_string(), "block": block }))
        }

        Command::Accounts => {
            let mut client = Client::open(&cli.rpc, program, true).await?;
            if !client.private_accounts().is_empty() {
                client.wallet.sync_to_latest_block().await.ok();
                quietly(|| client.wallet.store_persistent_data())?;
            }
            let mut public = Vec::new();
            for account in client.public_accounts() {
                let balance = client.wallet.get_account_balance(account).await.unwrap_or(0);
                say!("Public/{account}  {balance}");
                public.push(json!({ "account": format!("Public/{account}"), "balance": balance.to_string() }));
            }
            let mut private = Vec::new();
            for account in client.private_accounts() {
                let balance = client
                    .wallet
                    .get_account_private(account)
                    .and_then(|found| found.data.native_balance().ok())
                    .unwrap_or(0);
                say!("Private/{account}  {balance}");
                private.push(json!({ "account": format!("Private/{account}"), "balance": balance.to_string() }));
            }
            Ok(json!({ "public": public, "private": private }))
        }

        Command::ReceiveCode { account } => {
            let mut client = Client::open(&cli.rpc, program, true).await?;
            let account = match account {
                Some(account) => parse_account(&account)?,
                None => client.signer("private").await?,
            };
            let code = client.own_receive_code(account)?;
            say!("{code}");
            Ok(json!({ "account": format!("Private/{account}"), "code": code }))
        }

        Command::Create { content, supply, price, payee, from, force } => {
            let mut client = Client::open(&cli.rpc, program, true).await?;
            let creator = client.signer(&from).await?;
            let payee = match (price, payee.as_deref()) {
                (0, _) => None,
                (_, None | Some("public")) => Some(Payee::Public(client.signer("public").await?)),
                (_, Some("private")) => {
                    let account = client.signer("private").await?;
                    Some(client.own_payee(account)?)
                }
                (_, Some(given)) => {
                    let recipient = parse_recipient(given)?;
                    client.check_recipient(&recipient, force).await?;
                    match (recipient.npk, recipient.vpk) {
                        (Some(npk), Some(vpk)) => Some(Payee::Private { npk: npk.0, vpk: vpk.to_bytes().to_vec() }),
                        _ if client.is_private(recipient.account) => Some(client.own_payee(recipient.account)?),
                        _ => Some(Payee::Public(recipient.account)),
                    }
                }
            };
            let collection_id = random32();
            let collection = collection_address(&program, &collection_id);
            say!("collection {}", hex::encode(collection_id));
            let instruction = Instruction::CreateCollection {
                collection_id,
                payee,
                price,
                supply,
                content: read_arg(&content)?,
            };
            let (tx, block) = client.send(&[row(collection, false), row(creator, true)], &instruction).await?;
            Ok(json!({ "collection_id": hex::encode(collection_id), "tx": tx, "block": block }))
        }

        Command::Collection { id } => {
            let client = Client::open(&cli.rpc, program, false).await?;
            let record = client.collection(&id).await?.ok_or_else(|| anyhow!("no collection {}", hex::encode(id)))?;
            let value = client.describe_collection(&record).await;
            say!("{}", serde_json::to_string_pretty(&value)?);
            Ok(value)
        }

        Command::Buy { collection, from, to, force } => {
            let mut client = Client::open(&cli.rpc, program, true).await?;
            let buyer = client.signer(&from).await?;
            let recipient = to.as_deref().map(parse_recipient).transpose()?;
            if let Some(recipient) = &recipient {
                client.check_recipient(recipient, force).await?;
            }
            // A public buyer who loses a race to the next serial tries the one after;
            // a private one has spent minutes proving and is told instead.
            let attempts = if client.is_private(buyer) { 1 } else { 3 };
            let mut last_error = None;
            for _ in 0..attempts {
                let record = client
                    .collection(&collection)
                    .await?
                    .ok_or_else(|| anyhow!("no collection {}", hex::encode(collection)))?;
                if record.minted >= record.supply {
                    bail!("the collection is sold out ({} of {})", record.minted, record.supply);
                }
                let serial = record.minted + 1;
                let token_id = serial_token_id(&collection, serial);
                let collection_account = row(collection_address(&program, &collection), false);
                let token = row(token_address(&program, &token_id), false);
                // A private payee is paid at a new account under its keys, at an
                // identifier picked here.
                let mut payee_identifier = None;
                let rows = match &record.payee {
                    Some(Payee::Public(payee)) if record.price > 0 => {
                        vec![collection_account, token, native_row(buyer, true), native_row(*payee, false)]
                    }
                    Some(payee @ Payee::Private { npk, vpk }) if record.price > 0 => {
                        let identifier = random32();
                        payee_identifier = Some(identifier);
                        let vpk = ViewingPublicKey::from_bytes(vpk.clone())
                            .map_err(|e| anyhow!("the collection's payee key does not decode: {e:?}"))?;
                        let paid = Row {
                            account: payee.account(Some(identifier)),
                            signs: false,
                            native: true,
                            foreign: Some((NullifierPublicKey(*npk), vpk, Identifier::new(identifier))),
                        };
                        vec![collection_account, token, native_row(buyer, true), paid]
                    }
                    _ => vec![collection_account, token, row(buyer, true)],
                };
                // A private buyer's balance is known here; finding it short after a
                // 5-minute proof would waste the proof.
                if record.price > 0 && client.is_private(buyer) {
                    client.wallet.sync_to_latest_block().await.ok();
                    let balance = client
                        .wallet
                        .get_account_private(buyer)
                        .and_then(|found| found.data.native_balance().ok())
                        .unwrap_or(0);
                    if balance < record.price {
                        bail!("Private/{buyer} holds {balance}; this mint costs {}. Move funds into it first", record.price);
                    }
                }
                say!("minting #{serial} of {} for {}", record.supply, record.price);
                let instruction = Instruction::MintFromCollection {
                    collection_id: collection,
                    serial,
                    price: record.price,
                    payee: record.payee.clone(),
                    payee_identifier,
                    owner: recipient.as_ref().map(|r| owner_tag(&token_id, &r.account)),
                };
                match client.send(&rows, &instruction).await {
                    Ok((tx, block)) => {
                        return Ok(json!({ "token_id": hex::encode(token_id), "serial": serial, "tx": tx, "block": block }));
                    }
                    Err(error) => {
                        say!("{error:#}");
                        last_error = Some(error);
                    }
                }
            }
            Err(last_error.expect("at least one attempt"))
        }

        Command::Mint { content, from, to, encrypt: seal, key_file, token_id, force } => {
            let mut client = Client::open(&cli.rpc, program, true).await?;
            let minter = client.signer(&from).await?;
            let recipient = to.as_deref().map(parse_recipient).transpose()?;
            if let Some(recipient) = &recipient {
                client.check_recipient(recipient, force).await?;
            }
            let token_id = token_id.unwrap_or_else(random32);
            let mut content = read_arg(&content)?;
            let mut sealed = Vec::new();
            if seal {
                // The owner reads it, and so does a private minter, who keeps a copy.
                let owner_vpk = match &recipient {
                    Some(recipient) => recipient.vpk.clone().ok_or_else(|| {
                        anyhow!("a sealed token's owner must be given as a receive code (`lez-nft receive-code`)")
                    })?,
                    None => client
                        .own_vpk(minter)
                        .ok_or_else(|| anyhow!("a sealed token needs a private owner: use --from private or --to <receive code>"))?,
                };
                let minter_vpk = client.own_vpk(minter);
                let mut readers = vec![&owner_vpk];
                if let Some(vpk) = minter_vpk.as_ref().filter(|vpk| vpk.to_bytes() != owner_vpk.to_bytes()) {
                    readers.push(vpk);
                }
                let key = match &key_file {
                    Some(path) => read_key(path)?,
                    None => random32(),
                };
                content = encrypt(&key, &content);
                sealed = seal_key(&key, &readers);
            }
            say!("token {}", hex::encode(token_id));
            let instruction = Instruction::Mint {
                token_id,
                owner: recipient.as_ref().map(|r| owner_tag(&token_id, &r.account)),
                content,
                sealed,
            };
            let rows = [row(token_address(&program, &token_id), false), row(minter, true)];
            let (tx, block) = client.send(&rows, &instruction).await?;
            Ok(json!({ "token_id": hex::encode(token_id), "tx": tx, "block": block }))
        }

        Command::SealFile { input, out, key_out } => {
            let key = random32();
            let plain = std::fs::read(&input).with_context(|| format!("reading {}", input.display()))?;
            std::fs::write(&out, encrypt(&key, &plain)).with_context(|| format!("writing {}", out.display()))?;
            let key_out = key_out.unwrap_or_else(|| PathBuf::from(format!("{}.key", out.display())));
            write_private(&key_out, hex::encode(key).as_bytes())?;
            say!("encrypted {} to {}; key in {}", input.display(), out.display(), key_out.display());
            Ok(json!({ "out": out, "key_file": key_out }))
        }

        Command::OpenFile { token_id, input, out } => {
            let client = Client::open(&cli.rpc, program, false).await?;
            let record = client.token(&token_id).await?.ok_or_else(|| anyhow!("no token {}", hex::encode(token_id)))?;
            let key = client.open_key(&record.sealed).ok_or_else(|| anyhow!("this wallet cannot open that token"))?;
            let data = std::fs::read(&input).with_context(|| format!("reading {}", input.display()))?;
            std::fs::write(&out, decrypt(&key, &data)?).with_context(|| format!("writing {}", out.display()))?;
            say!("decrypted to {}", out.display());
            Ok(json!({ "out": out }))
        }

        Command::Info { token_id } => {
            let client = Client::open(&cli.rpc, program, false).await?;
            let record = client.token(&token_id).await?.ok_or_else(|| anyhow!("no token {}", hex::encode(token_id)))?;
            let value = client.describe(&record).await?;
            say!("{}", serde_json::to_string_pretty(&value)?);
            Ok(value)
        }

        Command::Transfer { token_id, to, force } => {
            let mut client = Client::open(&cli.rpc, program, true).await?;
            let record = client.token(&token_id).await?.ok_or_else(|| anyhow!("no token {}", hex::encode(token_id)))?;
            let owner = client.holder(&record).ok_or_else(|| anyhow!("this wallet does not hold that token"))?;
            let recipient = parse_recipient(&to)?;
            client.check_recipient(&recipient, force).await?;
            let sealed = if record.sealed.is_empty() {
                None
            } else {
                let vpk = recipient
                    .vpk
                    .as_ref()
                    .ok_or_else(|| anyhow!("the token is sealed: give the new owner as a receive code"))?;
                let key = client.open_key(&record.sealed).ok_or_else(|| anyhow!("this wallet cannot open that token"))?;
                Some(seal_key(&key, &[vpk]))
            };
            let instruction = Instruction::Transfer {
                token_id,
                new_owner: owner_tag(&token_id, &recipient.account),
                sealed,
            };
            let (tx, block) = client.send(&[row(token_address(&program, &token_id), false), row(owner, true)], &instruction).await?;
            Ok(json!({ "token_id": hex::encode(token_id), "tx": tx, "block": block }))
        }

        Command::Burn { token_id } => {
            let mut client = Client::open(&cli.rpc, program, true).await?;
            let record = client.token(&token_id).await?.ok_or_else(|| anyhow!("no token {}", hex::encode(token_id)))?;
            let owner = client.holder(&record).ok_or_else(|| anyhow!("this wallet does not hold that token"))?;
            let instruction = Instruction::Burn { token_id };
            let (tx, block) = client.send(&[row(token_address(&program, &token_id), false), row(owner, true)], &instruction).await?;
            Ok(json!({ "token_id": hex::encode(token_id), "tx": tx, "block": block }))
        }

        Command::Portfolio => {
            let client = Client::open(&cli.rpc, program, false).await?;
            let cache = client.scan().await?;
            let mut held = Vec::new();
            for address in &cache.tokens {
                let bytes = client.raw_shard(address).await?;
                let Ok(record) = borsh::from_slice::<NftRecord>(&bytes) else { continue };
                if client.holder(&record).is_some() {
                    held.push(client.describe(&record).await?);
                }
            }
            for token in &held {
                say!("{}  {}", token["token_id"].as_str().unwrap_or_default(), token["content"]);
            }
            if held.is_empty() {
                say!("this wallet holds no tokens");
            }
            Ok(json!({ "tokens": held, "scanned_to": cache.last }))
        }

        Command::Collections => {
            let client = Client::open(&cli.rpc, program, false).await?;
            let cache = client.scan().await?;
            let mut list = Vec::new();
            for address in &cache.collections {
                let bytes = client.raw_shard(address).await?;
                let Ok(record) = borsh::from_slice::<CollectionRecord>(&bytes) else { continue };
                let value = client.describe_collection(&record).await;
                say!("{}  {}/{}  {}", value["id"].as_str().unwrap_or_default(), record.minted, record.supply, value["content"]);
                list.push(value);
            }
            Ok(json!({ "collections": list, "scanned_to": cache.last }))
        }
    }
}

fn read_key(path: &Path) -> Result<[u8; 32]> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    parse_hex32(text.trim()).map_err(|e| anyhow!("{}: {e}", path.display()))
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    file.write_all(bytes)?;
    Ok(())
}

#[tokio::main]
async fn main() {
    use_bundled_prover();
    let cli = Cli::parse();
    JSON.store(cli.json, Ordering::Relaxed);
    if let Command::Wallet { args } = cli.command {
        let lock = lock_wallet();
        let result = match (overrides(&cli.rpc), lock) {
            (Err(error), _) | (_, Err(error)) => Err(error),
            (Ok(overrides), Ok(_lock)) => run_wallet(args, Some(overrides)).await,
        };
        if let Err(error) = result {
            eprintln!("error: {error:#}");
            std::process::exit(1);
        }
        return;
    }
    let json = cli.json;
    match run(cli).await {
        Ok(value) => {
            if json {
                println!("{}", json!({ "success": true, "value": value, "error": null }));
            }
        }
        Err(error) => {
            if json {
                println!("{}", json!({ "success": false, "value": null, "error": format!("{error:#}") }));
            } else {
                eprintln!("error: {error:#}");
            }
            std::process::exit(1);
        }
    }
}

// ---------------------------------------------------------------- plumbing (from logos-names)

/// Runs `guest` in the RISC Zero executor with the input `write` gives it, returning
/// the cycles it took and its journal.
fn run_guest(guest: &Program, write: impl FnOnce(&mut ExecutorEnvBuilder) -> Result<()>) -> Result<(u64, Vec<u8>)> {
    let mut builder = ExecutorEnv::builder();
    write(&mut builder)?;
    let info = default_executor().execute(builder.build()?, guest.elf())?;
    Ok((info.cycles(), info.journal.bytes))
}

/// Private transactions are proven by RISC Zero's `r0vm`. Use the copy next to this
/// binary unless `RISC0_SERVER_PATH` names another.
fn use_bundled_prover() {
    if std::env::var_os("RISC0_SERVER_PATH").is_some() {
        return;
    }
    let bundled = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.canonicalize().ok())
        .and_then(|exe| Some(exe.parent()?.join("r0vm")));
    if let Some(r0vm) = bundled.filter(|path| path.is_file()) {
        // SAFETY: called first thing in main, before any other thread starts.
        unsafe { std::env::set_var("RISC0_SERVER_PATH", r0vm) };
    }
}

/// Runs `run` with stdout sent nowhere: the wallet prints its internals when it saves
/// and when it takes in a private account's new state, which would spoil `--json`.
fn quietly<T>(run: impl FnOnce() -> T) -> T {
    use std::io::Write as _;
    use std::os::fd::AsRawFd as _;
    let _ = std::io::stdout().flush();
    let Ok(null) = std::fs::OpenOptions::new().write(true).open("/dev/null") else {
        return run();
    };
    // SAFETY: plain descriptor calls; stdout is put back before this returns.
    let saved = unsafe { libc::dup(libc::STDOUT_FILENO) };
    if saved < 0 || unsafe { libc::dup2(null.as_raw_fd(), libc::STDOUT_FILENO) } < 0 {
        if saved >= 0 {
            unsafe { libc::close(saved) };
        }
        return run();
    }
    let result = run();
    let _ = std::io::stdout().flush();
    unsafe {
        libc::dup2(saved, libc::STDOUT_FILENO);
        libc::close(saved);
    }
    result
}

/// Runs program logic that refuses by panicking, turning the panic into an error.
fn refusal_as_error<T>(run: impl FnOnce() -> T) -> Result<T> {
    let previous_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
    std::panic::set_hook(previous_hook);
    outcome.map_err(|payload| {
        let reason = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .unwrap_or("the program refused the transaction");
        anyhow!("refused: {reason}")
    })
}

/// Runs the LEZ wallet's command line with `args`, as its own `wallet` binary would.
async fn run_wallet(args: Vec<String>, overrides: Option<WalletConfigOverrides>) -> Result<()> {
    use clap::{CommandFactory as _, Parser as _};
    use wallet::cli::{Args, execute_continuous_run, execute_subcommand};

    let Args { continuous_run, command } = Args::parse_from(std::iter::once("lez-nft wallet".to_owned()).chain(args));
    write_default_wallet_files()?;
    let config_path = fetch_config_path()?;
    let storage_path = fetch_persistent_storage_path()?;
    if let Some(command) = command {
        let mut wallet = if storage_path.exists() {
            WalletCore::new_update_chain(config_path, storage_path, overrides)?
        } else {
            let (wallet, mnemonic) = WalletCore::new_init_storage(config_path, storage_path, overrides, "")?;
            println!("Created a new wallet. Its recovery phrase, the only way to get it back:\n\n  {mnemonic}\n");
            quietly(|| wallet.store_persistent_data())?;
            wallet
        };
        execute_subcommand(&mut wallet, command).await?;
    } else if continuous_run {
        let mut wallet = WalletCore::new_update_chain(config_path, storage_path, overrides)?;
        execute_continuous_run(&mut wallet).await?;
    } else {
        println!("{}", Args::command().name("lez-nft wallet").render_long_help());
    }
    Ok(())
}

/// Writes the wallet's default config if it is missing (the wallet would, but says so
/// on stdout).
fn write_default_wallet_files() -> Result<()> {
    let config_path = fetch_config_path()?;
    if let Some(home) = config_path.parent() {
        std::fs::create_dir_all(home).with_context(|| format!("failed to create the wallet home {}", home.display()))?;
    }
    if !config_path.exists() {
        let config = serde_json::to_value(wallet::config::WalletConfig::default())?;
        std::fs::write(&config_path, serde_json::to_vec_pretty(&config)?)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (NullifierPublicKey, Identifier, ViewingPublicKey) {
        let vpk = ViewingPublicKey::from_bytes(vec![0; lez_nft_core::VPK_LEN]).expect("a zero key decodes");
        (NullifierPublicKey([5; 32]), Identifier::new([9; 32]), vpk)
    }

    #[test]
    fn receive_code_round_trips() {
        let (npk, identifier, vpk) = sample();
        let code = receive_code(&npk, &identifier, &vpk);
        assert!(code.starts_with(RECEIVE_PREFIX_V2));
        let recipient = parse_recipient(&code).expect("parses");
        assert_eq!(recipient.account, AccountId::for_regular_private_account(&npk, &vpk, identifier));
    }

    #[test]
    fn damaged_receive_code_is_refused() {
        let (npk, identifier, vpk) = sample();
        let code = receive_code(&npk, &identifier, &vpk);
        // One character changed in the middle.
        let mut chars: Vec<char> = code.chars().collect();
        let i = RECEIVE_PREFIX_V2.len() + 40;
        chars[i] = if chars[i] == '2' { '3' } else { '2' };
        let damaged: String = chars.into_iter().collect();
        assert!(parse_recipient(&damaged).is_err());
        // Cut short on paste.
        assert!(parse_recipient(&code[..code.len() - 3]).is_err());
    }

    #[test]
    fn old_receive_codes_still_parse() {
        let (npk, identifier, vpk) = sample();
        let mut bytes = npk.0.to_vec();
        bytes.extend_from_slice(identifier.value());
        bytes.extend_from_slice(vpk.to_bytes());
        let old = format!("{RECEIVE_PREFIX}{}", bs58::encode(bytes).into_string());
        assert!(parse_recipient(&old).is_ok());
    }
}
