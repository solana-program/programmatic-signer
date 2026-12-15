//! Identity account layout, selected by a version byte:
//!
//! ```text
//! v1: [version = 1][padding: 3][public key: 1312][prepared key: 20544]
//! ```
//!
//! The prepared key is the public key's expanded form (FIPS 204 `ExpandA`, `NTT(t1 · 2^d)` and the
//! key hash `tr`), so verification does not redo it: about 90 Keccak permutations, about 900,000 CU while
//! Keccak runs in BPF. If Keccak becomes a syscall (SIMD-0579), a possible future version could
//! store only the public key, depending on how verification without the prepared key performs
//! then. The prepared key starts at offset 1316, so it is four-byte aligned (account data is
//! eight-byte aligned) and is read in place.
//!
//! Registration fills the account over three instructions. The account's length records progress,
//! and only a complete account (`IDENTITY_LEN` bytes) is a valid identity.

use {crate::instruction::PUBLIC_KEY_LEN, solana_ml_dsa::ml_dsa_44::PreparedVerifyingKey};

pub const PREPARED_VERSION: u8 = 1;

pub const VERSION_OFFSET: usize = 0;
pub const PUBLIC_KEY_OFFSET: usize = 4;
pub const PREPARED_KEY_OFFSET: usize = PUBLIC_KEY_OFFSET + PUBLIC_KEY_LEN;
pub const IDENTITY_LEN: usize = PREPARED_KEY_OFFSET + PreparedVerifyingKey::<false>::BYTE_LEN;

const _: () = assert!(PREPARED_KEY_OFFSET % 4 == 0);

/// A complete identity account.
pub struct Identity<'a> {
    pub public_key: &'a [u8; PUBLIC_KEY_LEN],
    pub prepared_key: &'a PreparedVerifyingKey,
}

impl<'a> Identity<'a> {
    /// Borrows a complete identity from account data. Returns `None` for any other version or
    /// length, including an account still being registered.
    pub fn view(data: &'a [u8]) -> Option<Self> {
        if data.len() != IDENTITY_LEN || data[VERSION_OFFSET] != PREPARED_VERSION {
            return None;
        }
        Some(Self {
            public_key: data[PUBLIC_KEY_OFFSET..PREPARED_KEY_OFFSET]
                .try_into()
                .ok()?,
            prepared_key: PreparedVerifyingKey::ref_from_bytes(&data[PREPARED_KEY_OFFSET..])
                .ok()?,
        })
    }
}
