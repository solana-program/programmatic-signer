//! The contract between the SPL Programmatic Signer program and a signature verifier program.
//!
//! A verifier program checks offchain signatures for one signature scheme. `Execute` invokes its
//! `Verify` instruction once per authority signature, and the invocation either succeeds (the
//! signature is valid) or fails the transaction.
//!
//! ```text
//! Verify:  data:     discriminator ([u8; 8]) || signature_len (u16 LE) || signature
//!                    || message_len (u16 LE) || message
//!          accounts: [0]   authority (read-only, not a signer)
//!                    [1..] verifier-specific accounts
//! ```
//!
//! - `discriminator` is [`VERIFY_DISCRIMINATOR`].
//! - `message` is the serialized `v1::Message` the authority signed.
//! - `accounts[0]` is always the authority. Accounts after it are reserved for the verifier, for
//!   example an account holding the authority's public key. `Execute` passes only the authority
//!   today, and may pass more in a future version.
//! - If the verifier owns the authority account, the first byte of its data is the number of
//!   accounts `Verify` needs after the authority. It is currently 0 for all verifiers.
//! - `signature` is opaque to the programmatic signer program and encoded however the scheme
//!   needs. It may carry more than the signature itself, such as a mode byte or a public key.
//! - The authority's address is part of its programmatic signer's seeds, together with the
//!   program ID of the verifier. A verifier can therefore only authorize programmatic signers
//!   derived under its own program ID, and only for the authority it was given.
//!
//! A verifier may define its own instructions (such as registering an identity). `Execute` invokes
//! only `Verify`. Use [`VerifierInstruction::parse`] to decode instructions defined by this
//! interface.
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
    spl_discriminator::SplDiscriminate,
    wincode::{SchemaRead, SchemaWrite},
};

/// First 8 bytes of `sha256("spl-programmatic-signer-verifier-interface:verify")`.
pub const VERIFY_DISCRIMINATOR: &[u8] = Verify::SPL_DISCRIMINATOR_SLICE;

/// Byte length of the `Verify` discriminator and both `u16` length prefixes.
pub const VERIFY_OVERHEAD: usize = VERIFY_DISCRIMINATOR.len() + 2 * size_of::<u16>();

/// Payload of the `Verify` instruction, excluding the discriminator.
///
/// `SchemaRead` and `SchemaWrite` encode only these fields. Use [`write_verify`] and
/// [`VerifierInstruction::parse`] for complete instruction data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead, SchemaWrite, SplDiscriminate)]
#[discriminator_hash_input("spl-programmatic-signer-verifier-interface:verify")]
pub struct Verify<'a> {
    /// Signature in the scheme-specific encoding the verifier expects.
    #[wincode(with = "U16PrefixedBytes<'a>")]
    pub signature: &'a [u8],
    /// Serialized `v1::Message` the signature is over.
    #[wincode(with = "U16PrefixedBytes<'a>")]
    pub message: &'a [u8],
}

/// A parsed verifier instruction defined by this interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifierInstruction<'a> {
    /// Checks `signature` by `accounts[0]` over `message`.
    Verify(Verify<'a>),
}

impl<'a> VerifierInstruction<'a> {
    /// Parses instruction data, returning `None` for malformed data, trailing bytes, or a
    /// discriminator this interface does not define.
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let payload = data.strip_prefix(VERIFY_DISCRIMINATOR)?;
        wincode::deserialize_exact(payload).ok().map(Self::Verify)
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
    let verify = Verify { signature, message };
    let payload_len = wincode::serialized_size(&verify)
        .ok()
        .and_then(|len| usize::try_from(len).ok())
        .ok_or(VerifyDataTooLong)?;
    out.clear();
    out.reserve(VERIFY_DISCRIMINATOR.len().saturating_add(payload_len));
    out.extend_from_slice(VERIFY_DISCRIMINATOR);
    wincode::serialize_into(out, &verify).map_err(|_| VerifyDataTooLong)
}

#[cfg(test)]
mod tests {
    use {
        super::{
            VERIFY_DISCRIMINATOR, VERIFY_OVERHEAD, VerifierInstruction, Verify, VerifyDataTooLong,
            write_verify,
        },
        alloc::{vec, vec::Vec},
        spl_discriminator::{ArrayDiscriminator, SplDiscriminate},
        test_case::test_case,
    };

    #[test]
    fn verify_discriminator_matches_hash_input() {
        assert_eq!(
            Verify::SPL_DISCRIMINATOR,
            ArrayDiscriminator::new_with_hash_input(
                "spl-programmatic-signer-verifier-interface:verify",
            ),
        );
        assert_eq!(VERIFY_DISCRIMINATOR, [217, 167, 179, 105, 150, 245, 15, 36]);
    }

    #[test]
    fn verify_wire_format() {
        let expected = [
            217, 167, 179, 105, 150, 245, 15, 36, 2, 0, 1, 2, 3, 0, 4, 5, 6,
        ];
        let mut out = Vec::new();
        write_verify(&[1, 2], &[4, 5, 6], &mut out).unwrap();
        assert_eq!(out, expected);
        assert_eq!(
            VerifierInstruction::parse(&expected),
            Some(VerifierInstruction::Verify(Verify {
                signature: &[1, 2],
                message: &[4, 5, 6],
            }))
        );
    }

    #[test]
    fn round_trips_and_reuses_buffer() {
        let mut data = Vec::with_capacity(VERIFY_OVERHEAD + 64 + 7);
        let initial_capacity = data.capacity();

        write_verify(&[7; 64], b"message", &mut data).unwrap();
        assert_eq!(data.len(), VERIFY_OVERHEAD + 64 + 7);
        assert_eq!(data.capacity(), initial_capacity);
        assert_eq!(
            VerifierInstruction::parse(&data),
            Some(VerifierInstruction::Verify(Verify {
                signature: &[7; 64],
                message: b"message",
            }))
        );

        write_verify(&[], &[], &mut data).unwrap();
        assert_eq!(&data[..8], VERIFY_DISCRIMINATOR);
        assert_eq!(&data[8..], &[0, 0, 0, 0]);
        assert_eq!(data.capacity(), initial_capacity);
        assert_eq!(
            VerifierInstruction::parse(&data),
            Some(VerifierInstruction::Verify(Verify {
                signature: &[],
                message: &[],
            }))
        );
    }

    #[test_case(300, 513; "lengths above u8::MAX")]
    #[test_case(u16::MAX as usize, u16::MAX as usize; "max lengths")]
    fn round_trips_field_lengths(signature_len: usize, message_len: usize) {
        let signature = vec![7; signature_len];
        let message = vec![9; message_len];
        let mut data = Vec::new();
        write_verify(&signature, &message, &mut data).unwrap();
        assert_eq!(
            data.len(),
            VERIFY_OVERHEAD
                .saturating_add(signature_len)
                .saturating_add(message_len)
        );
        assert_eq!(
            VerifierInstruction::parse(&data),
            Some(VerifierInstruction::Verify(Verify {
                signature: &signature,
                message: &message,
            }))
        );
    }

    #[test_case(&[]; "empty")]
    #[test_case(&[217, 167, 179, 105, 150, 245, 15]; "truncated")]
    #[test_case(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]; "all zeros")]
    #[test_case(&[216, 167, 179, 105, 150, 245, 15, 36, 0, 0, 0, 0]; "wrong first byte")]
    #[test_case(&[217, 167, 179, 105, 150, 245, 15, 37, 0, 0, 0, 0]; "wrong last byte")]
    fn parse_rejects_invalid_discriminator(data: &[u8]) {
        assert_eq!(VerifierInstruction::parse(data), None);
    }

    #[test_case(&[]; "missing signature length")]
    #[test_case(&[1]; "truncated signature length")]
    #[test_case(&[3, 0, 1, 2]; "truncated signature")]
    #[test_case(&[0, 0]; "missing message length")]
    #[test_case(&[0, 0, 2, 0, 1]; "truncated message")]
    #[test_case(&[0, 0, 1, 0, 1, 2]; "trailing byte")]
    fn parse_rejects_malformed_payload(payload: &[u8]) {
        assert_eq!(
            VerifierInstruction::parse(&[VERIFY_DISCRIMINATOR, payload].concat()),
            None
        );
    }

    #[test_case(u16::MAX as usize + 1, 0; "signature")]
    #[test_case(0, u16::MAX as usize + 1; "message")]
    fn write_verify_rejects_oversized_field(signature_len: usize, message_len: usize) {
        let signature = vec![0; signature_len];
        let message = vec![0; message_len];
        let mut out = vec![1, 2, 3];
        let capacity = out.capacity();
        assert_eq!(
            write_verify(&signature, &message, &mut out),
            Err(VerifyDataTooLong)
        );
        assert_eq!(out, [1, 2, 3]);
        assert_eq!(out.capacity(), capacity);
    }
}
