use {
    fips204::{
        ml_dsa_44,
        traits::{KeyGen, SerDes, Signer},
    },
    solana_account::Account,
    solana_address::Address,
    solana_message::v1,
    solana_rent::Rent,
    spl_programmatic_signer_mldsa44_verifier_interface::{
        ID as VERIFIER_ID, PUBLIC_KEY_LEN,
        pda::IdentityAccount,
        signing::CONTEXT,
        state::{IDENTITY_LEN, identity_data},
    },
};

/// Name of the ML-DSA-44 verifier ELF in `SBF_OUT_DIR`.
pub const VERIFIER_PROGRAM_NAME: &str = "spl_programmatic_signer_mldsa44_verifier";

/// An ML-DSA-44 key pair. Its authority address is its identity account, which the ML-DSA-44
/// verifier owns.
pub struct MlDsa44Authority {
    private_key: ml_dsa_44::PrivateKey,
    pub public_key: [u8; PUBLIC_KEY_LEN],
}

impl MlDsa44Authority {
    /// Derives a key pair from `seed`, so different seeds give different keys.
    pub fn new(seed: u8) -> Self {
        let (public_key, private_key) = ml_dsa_44::KG::keygen_from_seed(&[seed; 32]);
        Self {
            private_key,
            public_key: public_key.into_bytes(),
        }
    }

    pub fn address(&self) -> Address {
        IdentityAccount::derive_address(&VERIFIER_ID, &self.public_key)
    }

    /// Signs the serialized `message` with the programmatic signer context.
    pub fn sign(&self, message: &v1::Message) -> Vec<u8> {
        self.private_key
            .try_sign_with_seed(&[9; 32], &message.serialize(), CONTEXT)
            .unwrap()
            .to_vec()
    }

    /// The complete identity account, as registration leaves it.
    pub fn identity(&self) -> Account {
        Account {
            lamports: Rent::default().minimum_balance(IDENTITY_LEN),
            data: identity_data(&self.public_key),
            owner: VERIFIER_ID,
            ..Account::default()
        }
    }
}
