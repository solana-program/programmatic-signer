//! Identity account layout: an [`IdentityHeader`] followed by the prepared key.
//!
//! ```text
//! version 1: [version = 1][padding: 3][public key: 1312][prepared key: 20544]
//! ```
//!
//! The prepared key is the public key's expanded form (FIPS 204 `ExpandA`, `NTT(t1 · 2^d)` and
//! the key hash `tr`), so verification does not redo it: about 90 Keccak permutations, about
//! 900,000 CU while Keccak runs in BPF. If Keccak becomes a syscall (SIMD-0579), a future version
//! could store only the public key, depending on how verification without the prepared key
//! performs then. The prepared key starts at offset 1316, so it is four-byte aligned (account
//! data is eight-byte aligned) and is read in place.
//!
//! Registration fills the account over three instructions. The account's length records
//! progress, and only a complete account ([`IDENTITY_LEN`] bytes) is a valid identity.

use {
    crate::PUBLIC_KEY_LEN,
    solana_ml_dsa::ml_dsa_44::PreparedVerifyingKey,
    wincode::{SchemaRead, SchemaWrite, ZeroCopy},
};

/// Byte length of the prepared form of an ML-DSA-44 public key.
pub const PREPARED_KEY_LEN: usize = PreparedVerifyingKey::<false>::BYTE_LEN;

/// Byte length of a complete identity account.
pub const IDENTITY_LEN: usize = IdentityHeader::LEN + PREPARED_KEY_LEN;

/// Start of an identity account, before the prepared key.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
#[wincode(assert_zero_copy)]
#[repr(C)]
pub struct IdentityHeader {
    /// Layout version, [`Self::PREPARED_VERSION`] for every identity today.
    version: u8,
    /// Aligns the prepared key to four bytes.
    padding: [u8; 3],
    /// The encoded public key.
    pub public_key: [u8; PUBLIC_KEY_LEN],
}

const _: () = assert!(IdentityHeader::LEN == size_of::<IdentityHeader>());
const _: () = assert!(IdentityHeader::LEN % 4 == 0);

impl IdentityHeader {
    /// Version of the layout that stores the prepared key after the header.
    pub const PREPARED_VERSION: u8 = 1;

    /// Byte length of the header, which is also the offset of the prepared key.
    pub const LEN: usize = 4 + PUBLIC_KEY_LEN;

    /// Constructs the header of a [`Self::PREPARED_VERSION`] identity for `public_key`.
    #[inline]
    pub fn new(public_key: &[u8; PUBLIC_KEY_LEN]) -> Self {
        Self {
            version: Self::PREPARED_VERSION,
            padding: [0; 3],
            public_key: *public_key,
        }
    }

    /// Layout version of the identity.
    #[inline]
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Borrows the header of an identity account, which may be complete or still being
    /// registered. Returns `None` if the data is too short or has another version.
    #[inline]
    pub fn view(account_data: &[u8]) -> Option<&Self> {
        let header = Self::from_bytes(account_data.get(..Self::LEN)?).ok()?;
        (header.version == Self::PREPARED_VERSION).then_some(header)
    }

    /// Writes the header of a [`Self::PREPARED_VERSION`] identity for `public_key` in place at
    /// the start of account data, without building it on the stack first. Returns `None` if the
    /// data is too short.
    #[inline]
    pub fn init<'a>(
        account_data: &'a mut [u8],
        public_key: &[u8; PUBLIC_KEY_LEN],
    ) -> Option<&'a mut Self> {
        let header = Self::from_bytes_mut(account_data.get_mut(..Self::LEN)?).ok()?;
        header.version = Self::PREPARED_VERSION;
        header.padding = [0; 3];
        header.public_key.copy_from_slice(public_key);
        Some(header)
    }
}

/// A complete identity account.
#[derive(Clone, Copy)]
pub struct Identity<'a> {
    pub header: &'a IdentityHeader,
    pub prepared_key: &'a PreparedVerifyingKey,
}

impl<'a> Identity<'a> {
    /// Borrows a complete identity from account data. Returns `None` for any other version or
    /// length, including an account still being registered.
    pub fn view(account_data: &'a [u8]) -> Option<Self> {
        if account_data.len() != IDENTITY_LEN {
            return None;
        }
        let (header, prepared_key) = account_data.split_at(IdentityHeader::LEN);
        Some(Self {
            header: IdentityHeader::view(header)?,
            prepared_key: PreparedVerifyingKey::ref_from_bytes(prepared_key).ok()?,
        })
    }
}

/// Data of a complete identity account for `public_key`, as registration leaves it. Useful for
/// tests that need an identity without registering one. Not available on-chain, where the prepared
/// key is too large to build on the stack.
#[cfg(all(feature = "client", not(target_os = "solana")))]
pub fn identity_data(public_key: &[u8; PUBLIC_KEY_LEN]) -> alloc::vec::Vec<u8> {
    use solana_ml_dsa::ml_dsa_44::VerifyingKey;

    let mut data =
        wincode::serialize(&IdentityHeader::new(public_key)).expect("header serializes into a vec");
    data.extend_from_slice(
        VerifyingKey::<false>::from_bytes(public_key)
            .prepare()
            .as_bytes(),
    );
    data
}
