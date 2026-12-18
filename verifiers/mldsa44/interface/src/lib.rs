//! Interface for the ML-DSA-44 verifier of the SPL Programmatic Signer program.
//!
//! An ML-DSA-44 public key (1,312 bytes) does not fit in an address, so an ML-DSA-44 authority
//! is the address of an identity account: a PDA of this program derived from the key (see
//! [`pda::IdentityAccount`]). The authority, and so its programmatic signer, depends only on
//! the key.
//!
//! The verifier implements `Verify` from [`spl_programmatic_signer_verifier_interface`]:
//!
//! - `signature` is the raw 2,420-byte ML-DSA-44 signature, made with standard ("pure") ML-DSA
//!   over the serialized `v1::Message` and the context string [`signing::CONTEXT`].
//! - `accounts[0]` (the authority) is a complete identity account owned by this program, which
//!   holds the public key and its prepared form (see [`state`]).
//!
//! Registering an identity account takes instructions specific to this verifier (see
//! [`instruction`]), which `Execute` never invokes.
#![no_std]

#[cfg(feature = "client")]
extern crate alloc;

pub mod instruction;
pub mod pda;
pub mod signing;
pub mod state;

solana_address::declare_id!("6WGm5ZRV9xLUVZ6ebdqj1NnWywPHwWvyH5Ugk3DBDyNf");

/// Byte length of an encoded ML-DSA-44 public key.
pub const PUBLIC_KEY_LEN: usize = solana_ml_dsa::ml_dsa_44::VerifyingKey::<false>::BYTE_LEN;

/// Byte length of an ML-DSA-44 signature.
pub const SIGNATURE_LEN: usize = solana_ml_dsa::ml_dsa_44::Signature::BYTE_LEN;
