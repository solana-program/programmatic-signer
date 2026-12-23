//! Identity account layout: an [`IdentityHeader`] followed by the prepared key.
//!
//! ```text
//! version 1: [extra accounts = 0][version = 1][padding: 2][public key: 1312][prepared key: 20544]
//! ```
//!
//! The first byte is the number of accounts `Verify` needs after the authority. This verifier
//! needs none.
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
    core::fmt,
    solana_ml_dsa::ml_dsa_44::PreparedVerifyingKey,
    wincode::{SchemaRead, SchemaWrite, ZeroCopy},
};

/// Byte length of the prepared form of an ML-DSA-44 public key.
pub const PREPARED_KEY_LEN: usize = PreparedVerifyingKey::<false>::BYTE_LEN;

/// Byte length of a complete identity account.
pub const IDENTITY_LEN: usize = IdentityHeader::LEN + PREPARED_KEY_LEN;

/// Why account data is not a valid identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityError {
    /// The data has the wrong length, for example because registration is not complete.
    InvalidLength,
    /// The layout version is not one this interface knows.
    UnknownVersion,
    /// The prepared key is not four-byte aligned in memory. Account data always is on-chain.
    Misaligned,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLength => "identity account data has the wrong length",
            Self::UnknownVersion => "identity account has an unknown version",
            Self::Misaligned => "identity account data is not four-byte aligned",
        })
    }
}

impl core::error::Error for IdentityError {}

/// Start of an identity account, before the prepared key.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
#[wincode(assert_zero_copy)]
#[repr(C)]
pub struct IdentityHeader {
    /// Number of accounts `Verify` needs after the authority, always [`Self::EXTRA_ACCOUNTS`].
    extra_accounts: u8,
    /// Layout version, [`Self::PREPARED_VERSION`] for every identity today.
    version: u8,
    /// Aligns the prepared key to four bytes.
    padding: [u8; 2],
    /// The encoded public key.
    pub public_key: [u8; PUBLIC_KEY_LEN],
}

const _: () = assert!(IdentityHeader::LEN == size_of::<IdentityHeader>());
const _: () = assert!(IdentityHeader::LEN % 4 == 0);

impl IdentityHeader {
    /// Number of accounts `Verify` needs after the authority.
    pub const EXTRA_ACCOUNTS: u8 = 0;

    /// Version of the layout that stores the prepared key after the header.
    pub const PREPARED_VERSION: u8 = 1;

    /// Byte length of the header, which is also the offset of the prepared key.
    pub const LEN: usize = 4 + PUBLIC_KEY_LEN;

    /// Constructs the header of a [`Self::PREPARED_VERSION`] identity for `public_key`.
    #[inline]
    pub fn new(public_key: &[u8; PUBLIC_KEY_LEN]) -> Self {
        Self {
            extra_accounts: Self::EXTRA_ACCOUNTS,
            version: Self::PREPARED_VERSION,
            padding: [0; 2],
            public_key: *public_key,
        }
    }

    /// Layout version of the identity.
    #[inline]
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Borrows the header of an identity account, which may be complete or still being
    /// registered. Fails if the data is too short or has another version.
    #[inline]
    pub fn view(account_data: &[u8]) -> Result<&Self, IdentityError> {
        let header = account_data
            .get(..Self::LEN)
            .and_then(|data| Self::from_bytes(data).ok())
            .ok_or(IdentityError::InvalidLength)?;
        if header.version != Self::PREPARED_VERSION {
            return Err(IdentityError::UnknownVersion);
        }
        Ok(header)
    }

    /// Writes the header of a [`Self::PREPARED_VERSION`] identity for `public_key` in place at
    /// the start of account data, without building it on the stack first. Fails if the data is
    /// too short.
    #[inline]
    pub fn init<'a>(
        account_data: &'a mut [u8],
        public_key: &[u8; PUBLIC_KEY_LEN],
    ) -> Result<&'a mut Self, IdentityError> {
        let header = account_data
            .get_mut(..Self::LEN)
            .and_then(|data| Self::from_bytes_mut(data).ok())
            .ok_or(IdentityError::InvalidLength)?;
        header.extra_accounts = Self::EXTRA_ACCOUNTS;
        header.version = Self::PREPARED_VERSION;
        header.padding = [0; 2];
        header.public_key.copy_from_slice(public_key);
        Ok(header)
    }
}

/// A complete identity account.
#[derive(Clone, Copy)]
pub struct Identity<'a> {
    pub header: &'a IdentityHeader,
    pub prepared_key: &'a PreparedVerifyingKey,
}

impl<'a> Identity<'a> {
    /// Borrows a complete identity from account data. Fails for any other version or length,
    /// including an account still being registered.
    pub fn view(account_data: &'a [u8]) -> Result<Self, IdentityError> {
        if account_data.len() != IDENTITY_LEN {
            return Err(IdentityError::InvalidLength);
        }
        let (header, prepared_key) = account_data.split_at(IdentityHeader::LEN);
        Ok(Self {
            header: IdentityHeader::view(header)?,
            // The length is checked above, which leaves only the alignment
            prepared_key: PreparedVerifyingKey::ref_from_bytes(prepared_key)
                .map_err(|_| IdentityError::Misaligned)?,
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
