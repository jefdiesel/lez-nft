# `lez_nft` v3 — Standalone LEZ v0.4.1 NFT Program

`lez_nft` v3 is a standalone non-fungible token and collection program for the **Logos Execution Zone (LEZ v0.4.1, RISC Zero 3.1.0)**. It combines:

- **PDA-per-token storage** — one account can hold unlimited NFTs without per-account binding limits.
- **Unlinkable `OwnerTag` ownership** — public token records never name a private holder in the clear.
- **Collections with public or private payees** — sequential minting (`serial = 1..=supply`) with native-token payment to a public account or a blinded private payee address.
- **Sealed content** — off-chain ML-KEM-768 + AES-256-GCM content sealing, resealable on transfer.
- **Opt-in LP-0001 privacy per NFT (`PrivateDeed`)** — any holder may shield a token into a private PDA readable via `Message::ReadState` for zero-knowledge collection-membership proofs, then unshield to transfer or burn.
- **Bidirectional authority linking (`LinkedAuthority`)** — couples 1-of-1 NFTs (such as LNS top-level names and permanent subnames) to an external registry (`names_core`) so transfers in either direction move both records atomically in one LEZ v0.4.0 transaction, with mint/burn/freeze/expiry/shield controlled exclusively by the linked authority.

See [SPEC.md](SPEC.md) for the complete protocol, PDA derivations, actor flows, and Borsh wire encodings.

## Workspace layout

| Crate | Path | Purpose |
|---|---|---|
| `lez_nft_core` | `core/` | Pure actor handler (`handle`), state & wire types, PDA helpers, unit tests, and Borsh vectors |
| `lez_nft_methods` | `methods/` | `risc0-build` wrapper embedding the compiled guest ELF & image ID |
| `lez_nft_guest` | `methods/guest/` | Thin RISC Zero guest (`lee_core::actor_entrypoint!(lez_nft_core::handle)`) |
| `lez_nft_cli` | `cli/` | `lez-nft` CLI built on the LEZ v0.4.1 `wallet` crate |

## Quick start (once compiled)

```bash
# Run core unit tests (including linked-authority flows, LP-0001 deeds, and Borsh vectors)
cargo test -p lez_nft_core

# Build guest ELF & CLI
cargo build --release -p lez_nft_methods -p lez_nft_cli
```

### Example CLI commands

```bash
# Initialize wallet (one public account + one private account)
lez-nft setup

# Admin: initialize program config authorizing the LNS registry and pinning its collection ID
lez-nft configure --from public --authority <LNS_REGISTRY_ID>:<LNS_COLLECTION_ID_HEX>

# Create a collection and mint serial #1
lez-nft create --content '{"name":"Genesis"}' --supply 100 --price 1000 --from public
lez-nft buy --collection <COLLECTION_ID_HEX> --from private

# Mint, shield (LP-0001), unshield, transfer, and burn a one-off NFT
lez-nft mint --content '{"name":"One-Off"}' --from private --encrypt
lez-nft shield-deed --token-id <TOKEN_ID_HEX>
lez-nft unshield-deed --token-id <TOKEN_ID_HEX>
lez-nft transfer --token-id <TOKEN_ID_HEX> --to <RECEIVE_CODE_OR_ACCOUNT>
lez-nft burn --token-id <TOKEN_ID_HEX>

# Transfer a linked LNS name NFT via lez-nft (declaring required registry PDAs)
lez-nft transfer --token-id <TOKEN_ID_HEX> --to <RECIPIENT> \
  --registry-actor <SETTINGS_PDA> --registry-actor <PAGE_PDA> --registry-actor <MARKET_BUCKET_PDA>
```

## LEZ version

The LEZ release this repo builds against is `build` in `lez-versions.json` (the same table as
logos-names' `networks/lez-versions.json`). Every LEZ git tag in a `Cargo.toml` follows it:

```
node scripts/lez-version.mjs use 0.4.1
```

then `cargo update -w` and rebuild. `node scripts/lez-version.mjs check` fails on a stray tag.
`cli/build.rs` sets `cfg(lez_signs_zone)` for versions whose signatures cover the zone (v0.4.1
on). The guest image id changes with every LEZ tag (the ELF embeds the LEZ checkout path and
crate hashes), so re-pin it after a switch.

## Official testnet defaults (LEZ v0.4.1)

| Setting | Default | Override |
|---|---|---|
| RPC | `https://testnet.lez.logos.co` | `--rpc` / `LEZ_NFT_RPC` |
| `lez_nft` v3 program | `7vU4ESwYdZC7TjBV6gmyP9TfLZHYm9qRLce5JcfRx3po` | `--program` / `LEZ_NFT_PROGRAM` |
| Zone pin (for default RPC) | `52a0e23142834d7fd34215a14622015982d3c0b2e5c0252a74addf9bb6671bcb` | `--zone` / `LEZ_NFT_ZONE_ID` |

Zone (v0.4.1 on): when targeting the default RPC (`https://testnet.lez.logos.co`), `lez-nft` pins
zone `52a0e23142834d7fd34215a14622015982d3c0b2e5c0252a74addf9bb6671bcb` by default and verifies it
against the sequencer's `getZoneId` (a mismatch is refused before anything is signed). Pass
`--zone` or set `LEZ_NFT_ZONE_ID` to override the pin or pin a zone for another `--rpc`; another
RPC with no explicit pin asks the sequencer's `getZoneId`.
