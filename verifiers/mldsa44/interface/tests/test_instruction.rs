use {
    solana_address::Address,
    solana_instruction::AccountMeta,
    spl_programmatic_signer_mldsa44_verifier_interface::{
        ID, PUBLIC_KEY_LEN,
        instruction::{
            IdentityInstruction, grow_identity, register_identity, register_identity_instructions,
        },
        pda::IdentityAccount,
    },
    spl_programmatic_signer_verifier_interface::{FIRST_VERIFIER_TAG, VERIFY_TAG},
    test_case::test_case,
};

const PUBLIC_KEY: [u8; PUBLIC_KEY_LEN] = [7; PUBLIC_KEY_LEN];

#[test]
fn tags_are_verifier_tags() {
    assert_eq!(
        IdentityInstruction::REGISTER_IDENTITY_TAG,
        FIRST_VERIFIER_TAG
    );
    assert_eq!(
        IdentityInstruction::GROW_IDENTITY_TAG,
        FIRST_VERIFIER_TAG + 1
    );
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
#[test_case(&[FIRST_VERIFIER_TAG + 2]; "reserved close tag")]
#[test_case(&[u8::MAX]; "max tag")]
#[test_case(&[VERIFY_TAG, 0, 0, 0, 0]; "verify")]
#[test_case(&[FIRST_VERIFIER_TAG - 1]; "last interface tag")]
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
