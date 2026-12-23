use {
    mollusk_svm::Mollusk,
    solana_rent::Rent,
    spl_programmatic_signer_mldsa44_verifier_interface::{ID, state::IDENTITY_LEN},
};

pub const MESSAGE: &[u8] = b"serialized v1 message";

pub fn init_mollusk() -> Mollusk {
    Mollusk::new(&ID, "spl_programmatic_signer_mldsa44_verifier")
}

/// Rent-exempt balance of a complete identity account.
pub fn identity_rent() -> u64 {
    Rent::default().minimum_balance(IDENTITY_LEN)
}
