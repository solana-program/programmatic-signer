//! The contract between the SPL Programmatic Signer program and a signature verifier program.
//!
//! A verifier program checks offchain signatures for one signature scheme. `Execute` invokes its
//! `Verify` instruction once per authority signature, and the invocation either succeeds (the
//! signature is valid) or fails the transaction.
//!
//! ```text
//! Verify:  data:     0 (u8) || signature_len (u16 LE) || signature
//!                    || message_len (u16 LE) || message
//!          accounts: [0]   authority (read-only, not a signer)
//!                    [1..] verifier-specific accounts
//! ```
//!
//! - `message` is the serialized `v1::Message` the authority signed.
//! - `accounts[0]` is always the authority. Accounts after it are reserved for the verifier, for
//!   example an account holding the authority's public key. `Execute` passes only the authority
//!   today, and may pass more in a future version.
//! - `signature` is opaque to the programmatic signer program and encoded however the scheme
//!   needs. It may carry more than the signature itself, such as a mode byte or a public key.
//! - The authority's address is part of its programmatic signer's seeds, together with the
//!   program ID of the verifier. A verifier can therefore only authorize programmatic signers
//!   derived under its own program ID, and only for the authority it was given.
//!
//! Instruction tags `0..=127` are reserved for instructions defined by this interface, so it can
//! grow (for example, a `Verify` with wider length prefixes). Tags from [`FIRST_VERIFIER_TAG`]
//! up are free for instructions specific to one verifier (such as registering an identity),
//! which `Execute` never invokes.
//!
//! A verifier must:
//!
//! - Succeed only if `signature` is the authority's signature over `message`. How it finds the
//!   authority's public key is its own business, but the key must be bound to the authority's
//!   address:
//!   - A key that fits in an address (such as Ed25519) can be the address itself.
//!   - A key read from an account (the authority or one after it) requires checking that the
//!     verifier owns that account, that it belongs to the authority (for example, that its address
//!     is derived from the authority's), and that the identity it holds is complete.
//!   - A key carried in `signature` requires checking that the authority's address commits to it
//!     (for example, that the address is derived from the key's hash).
//! - Accept accounts after the authority, ignoring any it does not use. Whoever submits the
//!   transaction chooses them, so any it does use are untrusted until checked as above.
//! - Write nothing. The programmatic signer program ignores return data.
//! - Reject reserved tags it does not implement, rather than treating them as its own.
//!
//! The programmatic signer program never passes itself as a verifier and never grants the
//! authority signer privilege, even if it signed the outer transaction.
#![no_std]

extern crate alloc;

mod u16_prefixed_bytes;

pub use u16_prefixed_bytes::U16PrefixedBytes;
use {
    alloc::vec::Vec,
    core::fmt,
    wincode::{SchemaRead, SchemaWrite},
};

/// Instruction tag of `Verify`.
pub const VERIFY_TAG: u8 = 0;

/// First instruction tag a verifier may use for its own instructions. Tags below it are reserved
/// for this interface.
pub const FIRST_VERIFIER_TAG: u8 = 128;

/// Byte length of `Verify` data apart from the signature and message: the tag and both `u16`
/// length prefixes.
pub const VERIFY_OVERHEAD: usize = size_of::<u8>() + 2 * size_of::<u16>();

/// A parsed verifier instruction defined by this interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
#[wincode(tag_encoding = "u8")]
pub enum VerifierInstruction<'a> {
    /// Checks `signature` by `accounts[0]` over `message`.
    #[wincode(tag = 0)]
    Verify {
        /// Signature in the scheme-specific encoding the verifier expects.
        #[wincode(with = "U16PrefixedBytes<'a>")]
        signature: &'a [u8],
        /// Serialized `v1::Message` the signature is over.
        #[wincode(with = "U16PrefixedBytes<'a>")]
        message: &'a [u8],
    },
}

impl<'a> VerifierInstruction<'a> {
    /// Parses instruction data, returning `None` for malformed data, trailing bytes, or a tag
    /// this interface does not define.
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        wincode::deserialize_exact(data).ok()
    }
}

/// Error returned when a signature or message is longer than `u16::MAX` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyDataTooLong;

impl fmt::Display for VerifyDataTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("signature or message is longer than u16::MAX bytes")
    }
}

impl core::error::Error for VerifyDataTooLong {}

/// Writes `Verify` data for `signature` over `message` into `out`, replacing its contents.
///
/// Reuses `out`'s allocation, so a caller verifying several signatures does not allocate again
/// on a bump heap.
pub fn write_verify(
    signature: &[u8],
    message: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), VerifyDataTooLong> {
    out.clear();
    wincode::serialize_into(
        &mut *out,
        &VerifierInstruction::Verify { signature, message },
    )
    .map_err(|_| VerifyDataTooLong)
}

#[cfg(test)]
mod tests {
    use {
        super::{
            FIRST_VERIFIER_TAG, VERIFY_OVERHEAD, VERIFY_TAG, VerifierInstruction,
            VerifyDataTooLong, write_verify,
        },
        alloc::vec::Vec,
        test_case::test_case,
    };

    #[test]
    fn round_trips_and_reuses_buffer() {
        let mut data = Vec::new();
        write_verify(&[7; 64], b"message", &mut data).unwrap();
        assert_eq!(&data[..3], &[VERIFY_TAG, 64, 0]);
        assert_eq!(&data[67..69], &[7, 0]);
        assert_eq!(data.len(), VERIFY_OVERHEAD + 64 + 7);
        assert_eq!(
            VerifierInstruction::parse(&data),
            Some(VerifierInstruction::Verify {
                signature: &[7; 64],
                message: b"message",
            })
        );

        let capacity = data.capacity();
        write_verify(&[1, 2], b"", &mut data).unwrap();
        assert_eq!(data, [VERIFY_TAG, 2, 0, 1, 2, 0, 0]);
        assert_eq!(data.capacity(), capacity);
        assert_eq!(
            VerifierInstruction::parse(&data),
            Some(VerifierInstruction::Verify {
                signature: &[1, 2],
                message: b"",
            })
        );
    }

    #[test_case(&[]; "empty")]
    #[test_case(&[VERIFY_TAG]; "missing signature length")]
    #[test_case(&[VERIFY_TAG, 1]; "truncated signature length")]
    #[test_case(&[VERIFY_TAG, 3, 0, 1, 2]; "truncated signature")]
    #[test_case(&[VERIFY_TAG, 0, 0]; "missing message length")]
    #[test_case(&[VERIFY_TAG, 0, 0, 2, 0, 1]; "truncated message")]
    #[test_case(&[VERIFY_TAG, 0, 0, 1, 0, 1, 2]; "trailing bytes")]
    #[test_case(&[1, 0, 0, 0, 0]; "reserved tag")]
    #[test_case(&[FIRST_VERIFIER_TAG - 1, 0, 0, 0, 0]; "last reserved tag")]
    #[test_case(&[FIRST_VERIFIER_TAG, 0, 0, 0, 0]; "verifier tag")]
    #[test_case(&[u8::MAX, 0, 0, 0, 0]; "max tag")]
    fn parse_rejects_malformed_or_unknown_data(data: &[u8]) {
        assert_eq!(VerifierInstruction::parse(data), None);
    }

    #[test]
    fn write_rejects_oversized_signature() {
        let signature = [0; u16::MAX as usize + 1];
        assert_eq!(
            write_verify(&signature, &[], &mut Vec::new()),
            Err(VerifyDataTooLong)
        );
    }

    #[test]
    fn write_rejects_oversized_message() {
        let message = [0; u16::MAX as usize + 1];
        assert_eq!(
            write_verify(&[], &message, &mut Vec::new()),
            Err(VerifyDataTooLong)
        );
    }
}
