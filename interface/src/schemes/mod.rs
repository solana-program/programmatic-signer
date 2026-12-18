//! Client helpers and verifier program IDs for each supported signature scheme.
//!
//! Signatures are checked by each scheme's verifier program, which `Execute` invokes (see
//! `spl-programmatic-signer-verifier-interface`).

pub mod ed25519;
