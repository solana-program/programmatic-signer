use {crate::PUBLIC_KEY_LEN, solana_address::Address, solana_sha256_hasher::hash};

/// Identity account for an ML-DSA-44 public key, and the address of its authority.
///
/// Seeds: `["mldsa44-identity", sha256(public_key), bump]`
pub struct IdentityAccount;

impl IdentityAccount {
    pub const SEED_PREFIX: &[u8] = b"mldsa44-identity";

    /// SHA-256 of the encoded public key, the seed that binds the address to the key. A PDA seed
    /// is at most 32 bytes, so the 1,312-byte key is hashed.
    #[inline]
    pub fn public_key_seed(public_key: &[u8; PUBLIC_KEY_LEN]) -> [u8; 32] {
        hash(public_key).to_bytes()
    }

    #[inline]
    pub fn derive_address_and_bump(
        program_id: &Address,
        public_key: &[u8; PUBLIC_KEY_LEN],
    ) -> (Address, u8) {
        let seed = Self::public_key_seed(public_key);
        Address::derive_program_address(&[Self::SEED_PREFIX, &seed], program_id)
            .expect("failed to derive identity account from public key")
    }

    #[inline]
    pub fn derive_address(program_id: &Address, public_key: &[u8; PUBLIC_KEY_LEN]) -> Address {
        Self::derive_address_and_bump(program_id, public_key).0
    }

    /// Builds the CPI signer seeds for `invoke_signed`, from [`Self::public_key_seed`].
    #[inline]
    pub fn signer_seeds<'a>(public_key_seed: &'a [u8; 32], bump: &'a u8) -> [&'a [u8]; 3] {
        [
            Self::SEED_PREFIX,
            public_key_seed,
            core::slice::from_ref(bump),
        ]
    }
}

#[cfg(test)]
mod tests {
    use {
        super::IdentityAccount,
        crate::{ID, PUBLIC_KEY_LEN},
        solana_address::Address,
    };

    #[test]
    fn derives_off_curve_pda_from_key() {
        let public_key = [7; PUBLIC_KEY_LEN];
        let (address, bump) = IdentityAccount::derive_address_and_bump(&ID, &public_key);
        assert_eq!(address, IdentityAccount::derive_address(&ID, &public_key));
        let seed = IdentityAccount::public_key_seed(&public_key);
        assert_eq!(
            Address::create_program_address(&IdentityAccount::signer_seeds(&seed, &bump), &ID)
                .unwrap(),
            address,
        );
        assert!(!address.is_on_curve());
    }

    #[test]
    fn key_and_program_namespace_pda() {
        let public_key = [7; PUBLIC_KEY_LEN];
        let mut other_key = public_key;
        other_key[PUBLIC_KEY_LEN - 1] ^= 1;
        let address = IdentityAccount::derive_address(&ID, &public_key);
        assert_ne!(address, IdentityAccount::derive_address(&ID, &other_key));
        assert_ne!(
            address,
            IdentityAccount::derive_address(&Address::from([1; 32]), &public_key)
        );
    }
}
