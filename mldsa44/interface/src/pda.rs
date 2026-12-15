use {
    solana_address::Address, solana_hash::Hash, solana_ml_dsa::ml_dsa_44::VerifyingKey,
    solana_sha256_hasher::hash,
};

/// Identity account for an ML-DSA-44 public key.
///
/// Seeds: `["mldsa44-identity", sha256(public_key), bump]`
pub struct IdentityAccount;

impl IdentityAccount {
    pub const SEED_PREFIX: &[u8] = b"mldsa44-identity";

    /// SHA-256 of the encoded public key, the seed that binds the address to the key. A PDA seed
    /// is at most 32 bytes (and an address at most 16 seeds), so the 1,312-byte key is hashed.
    #[inline]
    pub fn public_key_seed(public_key: &[u8; VerifyingKey::<false>::BYTE_LEN]) -> Hash {
        hash(public_key)
    }

    #[inline]
    pub fn derive_address_and_bump(
        program_id: &Address,
        public_key: &[u8; VerifyingKey::<false>::BYTE_LEN],
    ) -> (Address, u8) {
        let seed = Self::public_key_seed(public_key);
        Address::derive_program_address(&[Self::SEED_PREFIX, seed.as_ref()], program_id)
            .expect("failed to derive identity account from public key")
    }

    #[inline]
    pub fn derive_address(
        program_id: &Address,
        public_key: &[u8; VerifyingKey::<false>::BYTE_LEN],
    ) -> Address {
        Self::derive_address_and_bump(program_id, public_key).0
    }
}
