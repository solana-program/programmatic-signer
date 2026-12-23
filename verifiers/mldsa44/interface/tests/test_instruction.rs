use {
    solana_address::Address,
    solana_hash::Hash,
    solana_instruction::AccountMeta,
    solana_message::{v1, v1::TransactionConfig},
    spl_programmatic_signer_mldsa44_verifier_interface::{
        ID, PUBLIC_KEY_LEN,
        instruction::{
            IdentityInstruction, grow_identity, register_identity, register_identity_instructions,
        },
        pda::IdentityAccount,
    },
    spl_programmatic_signer_verifier_interface::{VERIFY_DISCRIMINATOR, VerifierInstruction},
    test_case::test_case,
};

const PUBLIC_KEY: [u8; PUBLIC_KEY_LEN] = [7; PUBLIC_KEY_LEN];

#[test]
fn tags_do_not_collide_with_verify() {
    assert_eq!(IdentityInstruction::REGISTER_IDENTITY_TAG, 0);
    assert_eq!(IdentityInstruction::GROW_IDENTITY_TAG, 1);
    // Tag 2 is reserved for closing an identity account
    assert!(VERIFY_DISCRIMINATOR[0] > 2);
}

#[test]
fn identity_instructions_are_not_verify() {
    let register = wincode::serialize(&IdentityInstruction::RegisterIdentity {
        public_key: &PUBLIC_KEY,
    })
    .unwrap();
    let grow = wincode::serialize(&IdentityInstruction::GrowIdentity).unwrap();
    assert_eq!(VerifierInstruction::parse(&register), None);
    assert_eq!(VerifierInstruction::parse(&grow), None);
}

#[test]
fn round_trips_register_identity() {
    let data = wincode::serialize(&IdentityInstruction::RegisterIdentity {
        public_key: &PUBLIC_KEY,
    })
    .unwrap();
    assert_eq!(data.len(), 1 + PUBLIC_KEY_LEN);
    assert_eq!(data[0], IdentityInstruction::REGISTER_IDENTITY_TAG);
    assert_eq!(data[1..], PUBLIC_KEY);
    assert_eq!(
        IdentityInstruction::parse(&data),
        Some(IdentityInstruction::RegisterIdentity {
            public_key: &PUBLIC_KEY
        })
    );
}

#[test]
fn round_trips_grow_identity() {
    let data = wincode::serialize(&IdentityInstruction::GrowIdentity).unwrap();
    assert_eq!(data, [IdentityInstruction::GROW_IDENTITY_TAG]);
    assert_eq!(
        IdentityInstruction::parse(&data),
        Some(IdentityInstruction::GrowIdentity)
    );
}

#[test_case(&[]; "empty")]
#[test_case(&[IdentityInstruction::REGISTER_IDENTITY_TAG]; "missing public key")]
#[test_case(&[IdentityInstruction::REGISTER_IDENTITY_TAG; PUBLIC_KEY_LEN]; "truncated public key")]
#[test_case(&[IdentityInstruction::REGISTER_IDENTITY_TAG; PUBLIC_KEY_LEN + 2]; "trailing bytes after public key")]
#[test_case(&[IdentityInstruction::GROW_IDENTITY_TAG, 0]; "trailing bytes after grow")]
#[test_case(&[2]; "reserved close tag")]
#[test_case(&[u8::MAX]; "max tag")]
#[test_case(&[VERIFY_DISCRIMINATOR, &[0, 0, 0, 0]].concat(); "verify")]
fn parse_rejects_malformed_or_unknown_data(data: &[u8]) {
    assert_eq!(IdentityInstruction::parse(data), None);
}

#[test]
fn builds_registration_instructions() {
    let payer = Address::new_unique();
    let identity = IdentityAccount::derive_address(&ID, &PUBLIC_KEY);

    let register = register_identity(&ID, &payer, &PUBLIC_KEY);
    assert_eq!(register.program_id, ID);
    assert_eq!(
        register.accounts,
        [
            AccountMeta::new(payer, true),
            AccountMeta::new(identity, false),
            AccountMeta::new_readonly(solana_sdk_ids::system_program::ID, false),
        ]
    );
    assert_eq!(
        IdentityInstruction::parse(&register.data),
        Some(IdentityInstruction::RegisterIdentity {
            public_key: &PUBLIC_KEY
        })
    );

    let grow = grow_identity(&ID, &identity);
    assert_eq!(grow.program_id, ID);
    assert_eq!(grow.accounts, [AccountMeta::new(identity, false)]);
    assert_eq!(
        IdentityInstruction::parse(&grow.data),
        Some(IdentityInstruction::GrowIdentity)
    );

    assert_eq!(
        register_identity_instructions(&ID, &payer, &PUBLIC_KEY),
        [register, grow.clone(), grow]
    );
}

#[test]
fn registration_fits_in_one_v1_transaction_but_not_legacy() {
    const LEGACY_TRANSACTION_SIZE: usize = 1_232;

    let payer = Address::new_unique();
    let message = v1::Message::try_compile_with_config(
        &payer,
        &register_identity_instructions(&ID, &payer, &PUBLIC_KEY),
        Hash::default(),
        // Both limits default to zero in a v1 transaction, so a real one must set them
        TransactionConfig::empty()
            .with_compute_unit_limit(1_400_000)
            .with_loaded_accounts_data_size_limit(64 * 1024 * 1024),
    )
    .unwrap();
    // A v1 transaction is the message followed by one 64-byte signature per required signer
    let transaction_len = message
        .serialize()
        .len()
        .checked_add(
            usize::from(message.header.num_required_signatures)
                .checked_mul(64)
                .unwrap(),
        )
        .unwrap();
    assert!(transaction_len > LEGACY_TRANSACTION_SIZE);
    assert!(transaction_len <= v1::MAX_TRANSACTION_SIZE);
    println!("Registration transaction: {transaction_len} bytes");
}
