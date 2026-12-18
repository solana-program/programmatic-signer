//! ML-DSA-44 verifier for the SPL Programmatic Signer program.
//!
//! Implements `Verify` from [`spl_programmatic_signer_verifier_interface`]. The authority is an
//! identity account owned by this program, which holds the public key and its prepared form, and
//! the signature is the raw 2,420-byte ML-DSA-44 signature. See
//! [`spl_programmatic_signer_mldsa44_verifier_interface`].
#![no_std]

mod entrypoint;
mod verify;
