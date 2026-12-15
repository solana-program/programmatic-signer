//! Interface for the SPL ML-DSA-44 Programmatic Signer.
//!
//! An ML-DSA-44 public key (1,312 bytes) does not fit in an address, so the authority in an
//! execution message's signer slot is an identity account: a PDA owned by the program, derived
//! from the key, that stores the key and its prepared form. See [`state`] and [`pda`].
#![no_std]

pub mod instruction;
pub mod pda;
pub mod signing;
pub mod state;

solana_address::declare_id!("6WGm5ZRV9xLUVZ6ebdqj1NnWywPHwWvyH5Ugk3DBDyNf");
