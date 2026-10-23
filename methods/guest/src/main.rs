//! LEZ NFT guest program — wires lez_nft_core to the LEZ runtime.

use lee_core::program::run_program;
use lez_nft_core::{apply, plan};

fn main() {
    run_program(plan, apply)
}
