use {
    crate::helpers::{mldsa44, nonce_account_builder::NonceAccountBuilder},
    mollusk_svm::{Mollusk, program::Builtin},
    solana_account::Account,
    solana_address::Address,
    solana_program_runtime::{
        declare_process_instruction, solana_sbpf::program::BuiltinFunctionDefinition as _,
    },
    spl_programmatic_signer_interface::{
        ID, instruction::initialize_nonce, schemes::ed25519, state::Nonce,
    },
};

/// The Ed25519 verifier ELF loaded under a second program ID, standing in for a verifier other
/// than the one an authority's programmatic signer is derived under.
pub const CLONED_ED25519_VERIFIER_ID: Address = Address::new_from_array([7; 32]);

/// A hostile verifier that accepts every `Verify`, standing in for a malicious or broken verifier
/// the relayer chooses. Registered as a builtin, so it needs no ELF.
pub const ACCEPT_ANY_VERIFIER_ID: Address = Address::new_from_array([8; 32]);

/// Name of [`ACCEPT_ANY_VERIFIER_ID`] in the program cache.
pub const ACCEPT_ANY_VERIFIER_NAME: &str = "accept_any_verifier";

// The runtime requires builtins to consume compute units
declare_process_instruction!(AcceptAnyVerifier, 150, |_invoke_context| { Ok(()) });

pub fn init_mollusk() -> Mollusk {
    let mut mollusk = Mollusk::new(&ID, "spl_programmatic_signer_program");
    mollusk.add_program(&ed25519::VERIFIER_ID, VERIFIER_PROGRAM_NAME);
    mollusk.add_program(&CLONED_ED25519_VERIFIER_ID, VERIFIER_PROGRAM_NAME);
    mollusk.add_program(
        &spl_programmatic_signer_mldsa44_verifier_interface::ID,
        mldsa44::VERIFIER_PROGRAM_NAME,
    );
    mollusk.program_cache.add_builtin(Builtin {
        program_id: ACCEPT_ANY_VERIFIER_ID,
        name: ACCEPT_ANY_VERIFIER_NAME,
        register_fn: AcceptAnyVerifier::register,
    });
    mollusk
}

const VERIFIER_PROGRAM_NAME: &str = "spl_programmatic_signer_ed25519_verifier";

pub fn decode_state(account: &Account) -> Nonce {
    Nonce::view(&account.data).unwrap().clone()
}

pub fn initialize_nonce_account(mollusk: &Mollusk, authority: &Address) -> (Address, Account) {
    initialize_nonce_account_at(mollusk, authority, Address::new_unique())
}

pub fn initialize_nonce_account_at(
    mollusk: &Mollusk,
    authority: &Address,
    nonce_address: Address,
) -> (Address, Account) {
    let (nonce_account_address, nonce_account) =
        NonceAccountBuilder::new().key(nonce_address).build();
    let instruction = initialize_nonce(&ID, &nonce_account_address, authority);
    let result = mollusk.process_and_validate_instruction(
        &instruction,
        &[
            (nonce_account_address, nonce_account),
            (*authority, Account::default()),
            mollusk.sysvars.keyed_account_for_slot_hashes_sysvar(),
        ],
        &[mollusk_svm::result::Check::success()],
    );

    (
        nonce_account_address,
        result.get_account(&nonce_account_address).unwrap().clone(),
    )
}
