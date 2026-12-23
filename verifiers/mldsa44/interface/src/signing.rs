//! What an ML-DSA-44 authority signs: the serialized `v1::Message`, the same bytes an Ed25519
//! authority signs, with standard ("pure") ML-DSA signing (`ML-DSA.Sign` in FIPS 204, as opposed
//! to the pre-hash variant HashML-DSA) and the context string [`CONTEXT`].
//!
//! The verifier absorbs the whole message into SHAKE256, about 10,000 CU per 136 bytes while
//! Keccak runs in BPF. SIMD-0579 makes each Keccak permutation a 130 CU syscall.

use solana_ml_dsa::ml_dsa_44::{Error, PreparedVerifyingKey, Signature};

/// ML-DSA context string, separating these signatures from other uses of the same key.
///
/// FIPS 204 binds the context into every signature, so signers must sign with exactly this
/// context: a signature made with another context, or none, does not verify.
pub const CONTEXT: &[u8] = b"spl-programmatic-signer";

/// Verifies `signature` over the serialized execution `message`. Fails for a signature of the
/// wrong length.
pub fn verify(
    prepared_key: &PreparedVerifyingKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    prepared_key.verify_with_context(message, CONTEXT, Signature::ref_from_bytes(signature)?)
}
