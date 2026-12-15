use {
    solana_program_error::ProgramError,
    spl_mldsa44_programmatic_signer_interface::instruction::{
        IdentityInstruction, PUBLIC_KEY_LEN, SCHEME_INSTRUCTION_TAG_START,
    },
};

#[test]
fn identity_instruction_tags_start_after_core() {
    assert_eq!(IdentityInstruction::REGISTER_IDENTITY_TAG, 128);
    assert_eq!(IdentityInstruction::GROW_IDENTITY_TAG, 129);
    assert_eq!(SCHEME_INSTRUCTION_TAG_START, 128);
}

#[test]
fn round_trips_and_rejects_malformed_data() {
    let public_key = [7u8; PUBLIC_KEY_LEN];
    let register = IdentityInstruction::register_identity_data(&public_key);
    assert_eq!(
        IdentityInstruction::unpack(&register),
        Ok(IdentityInstruction::RegisterIdentity {
            public_key: &public_key
        })
    );
    assert_eq!(
        IdentityInstruction::unpack(&IdentityInstruction::grow_identity_data()),
        Ok(IdentityInstruction::GrowIdentity)
    );

    let invalid: [&[u8]; 6] = [
        &[],
        &register[..PUBLIC_KEY_LEN],
        &[register.as_slice(), &[0]].concat(),
        &[129, 0],
        &[130],
        &[0],
    ];
    for data in invalid {
        assert_eq!(
            IdentityInstruction::unpack(data),
            Err(ProgramError::InvalidInstructionData),
            "{:?}",
            &data[..data.len().min(4)]
        );
    }
}
