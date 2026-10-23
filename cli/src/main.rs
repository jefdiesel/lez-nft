use anyhow::{Context as _, Result, anyhow};
use clap::{Parser, Subcommand};
use lee_core::account::{AccountId, ProgramShardSelector};
use lez_nft_core::{Instruction, NftRecord, token_address, owner_tag};
use wallet::{
    AccountIdentity, WalletCore,
    config::{SequencerConnectionData, WalletConfigOverrides},
    helperfunctions::{fetch_config_path, fetch_persistent_storage_path},
};

const PROGRAM_ID: &str = "BHJQN5ePVJoLTkfHF6jk2Nwio3gJcqa4joNpdtphxfVB";
const DEFAULT_RPC: &str = "https://testnet.lez.logos.co";

#[derive(Parser)]
#[command(name = "lez-nft", about = "Mint, transfer, and burn NFTs on the Logos Execution Zone")]
struct Cli {
    /// Program account ID. Defaults to the deployed lez-nft program on the testnet.
    #[arg(long, env = "LEZ_NFT_PROGRAM", default_value = PROGRAM_ID)]
    program: AccountId,

    /// Sequencer RPC URL.
    #[arg(long, env = "LOGOS_NAMES_RPC", default_value = DEFAULT_RPC)]
    rpc: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Mint a new NFT to your account.
    Mint {
        /// 64 hex characters (32 bytes): the token's unique ID.
        #[arg(long, value_parser = parse_hex32)]
        token_id: [u8; 32],

        /// Metadata bytes as UTF-8 text. Prefix with @ to read from a file.
        #[arg(long, default_value = "")]
        metadata: String,

        /// The account that will own the token and sign the transaction.
        /// Must be in the wallet. Defaults to the first public account found.
        #[arg(long, value_parser = parse_public_account)]
        owner: Option<AccountId>,
    },

    /// Transfer a token to a new owner (given as an OwnerTag or account address).
    Transfer {
        /// 64 hex characters: the token ID to transfer.
        #[arg(long, value_parser = parse_hex32)]
        token_id: [u8; 32],

        /// The new owner account address (Public/...). The OwnerTag is derived here.
        #[arg(long, value_parser = parse_public_account)]
        to: AccountId,

        /// The account that currently owns the token. Must be in the wallet.
        #[arg(long, value_parser = parse_public_account)]
        owner: Option<AccountId>,
    },

    /// Burn a token permanently.
    Burn {
        /// 64 hex characters: the token ID to burn.
        #[arg(long, value_parser = parse_hex32)]
        token_id: [u8; 32],

        /// The account that owns the token. Must be in the wallet.
        #[arg(long, value_parser = parse_public_account)]
        owner: Option<AccountId>,
    },

    /// Show a token's current record.
    Info {
        /// 64 hex characters: the token ID to look up.
        #[arg(long, value_parser = parse_hex32)]
        token_id: [u8; 32],
    },
}

fn parse_hex32(s: &str) -> Result<[u8; 32], String> {
    hex::decode(s)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "expected exactly 32 bytes (64 hex chars)".to_owned())
}

fn parse_public_account(s: &str) -> Result<AccountId, String> {
    let s = s.strip_prefix("Public/").unwrap_or(s);
    s.parse::<AccountId>().map_err(|e| e.to_string())
}

async fn open_wallet(rpc: &str) -> Result<WalletCore> {
    let config_path = fetch_config_path()?;
    let storage_path = fetch_persistent_storage_path()?;
    let sequencer_addr = rpc.parse().map_err(|_| anyhow!("{rpc} is not a URL"))?;
    let overrides = WalletConfigOverrides {
        sequencer: Some(SequencerConnectionData { sequencer_addr, basic_auth: None }),
        seq_tx_poll_max_blocks: Some(60),
        ..Default::default()
    };
    WalletCore::new_update_chain(config_path, storage_path, Some(overrides))
        .context("failed to open wallet; is LEE_WALLET_HOME_DIR set?")
}

fn first_public_account(wallet: &WalletCore) -> Result<AccountId> {
    wallet
        .storage()
        .key_chain()
        .public_account_ids()
        .map(|(id, _)| id)
        .next()
        .ok_or_else(|| anyhow!("no public accounts in this wallet; fund one first"))
}

async fn send(
    wallet: &mut WalletCore,
    program: AccountId,
    no_sign: AccountId,
    signer: AccountId,
    instruction: &Instruction,
) -> Result<()> {
    let mentions = vec![
        AccountIdentity::PublicNoSign(no_sign).select_program_shard(program),
        AccountIdentity::Public(signer).select_program_shard(program),
    ];
    let bytes = borsh::to_vec(instruction).context("borsh encode")?;
    let hash = wallet
        .send_pub_tx(mentions, bytes, program)
        .await
        .context("sequencer rejected the transaction")?;
    println!("submitted {hash}");
    let (_, block) = wallet
        .poll_transaction(hash)
        .await
        .context("transaction not included in a block")?;
    println!("applied in block {block}");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let program = cli.program;

    match cli.command {
        Command::Mint { token_id, metadata, owner } => {
            let mut wallet = open_wallet(&cli.rpc).await?;
            let signer = match owner {
                Some(a) => a,
                None => first_public_account(&wallet)?,
            };
            let token = token_address(&program, &token_id);
            println!("token address: Public/{token}");
            let metadata_bytes = if let Some(path) = metadata.strip_prefix('@') {
                std::fs::read(path).with_context(|| format!("reading {path}"))?
            } else {
                metadata.into_bytes()
            };
            let instruction = Instruction::Mint { token_id, metadata: metadata_bytes };
            send(&mut wallet, program, token, signer, &instruction).await?;
        }

        Command::Transfer { token_id, to, owner } => {
            let mut wallet = open_wallet(&cli.rpc).await?;
            let signer = match owner {
                Some(a) => a,
                None => first_public_account(&wallet)?,
            };
            let token = token_address(&program, &token_id);
            let new_owner_tag = owner_tag(&token_id, &to);
            println!("token address: Public/{token}");
            println!("new owner tag: {}", hex::encode(new_owner_tag));
            let instruction = Instruction::Transfer { token_id, new_owner: new_owner_tag };
            send(&mut wallet, program, token, signer, &instruction).await?;
        }

        Command::Burn { token_id, owner } => {
            let mut wallet = open_wallet(&cli.rpc).await?;
            let signer = match owner {
                Some(a) => a,
                None => first_public_account(&wallet)?,
            };
            let token = token_address(&program, &token_id);
            println!("token address: Public/{token}");
            let instruction = Instruction::Burn { token_id };
            send(&mut wallet, program, token, signer, &instruction).await?;
        }

        Command::Info { token_id } => {
            let wallet = open_wallet(&cli.rpc).await?;
            let token = token_address(&program, &token_id);
            let view = wallet
                .get_account_view(lee_core::account::ProgramShardSelector::new(token, program))
                .await
                .context("sequencer error")?;
            let shard = view.data.shard(program);
            if shard.is_empty() {
                println!("token {}: not minted", hex::encode(token_id));
            } else {
                let record: NftRecord =
                    borsh::from_slice(shard).context("record does not deserialize")?;
                println!("token {}:", hex::encode(token_id));
                println!("  address:  Public/{token}");
                println!("  version:  {}", record.version);
                println!("  owner tag:{}", hex::encode(record.owner));
                println!("  metadata: {} bytes", record.metadata.len());
                if let Ok(text) = std::str::from_utf8(&record.metadata) {
                    if !text.is_empty() {
                        println!("  metadata text: {text}");
                    }
                }
            }
        }
    }

    Ok(())
}
