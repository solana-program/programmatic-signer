#![no_std]

extern crate alloc;

pub mod error;
pub mod instruction;
pub mod message;
pub mod pda;
pub mod schemes;
pub mod state;

solana_address::declare_id!("PgSigCFDRvhwqYKf7zxFeyKX3uk3u3Q8wPifH3HqQFJ");

#[cfg(feature = "codama")]
codama_macros::codama_program!(name = "programmaticSigner");
