use {
    crate::helpers::{authority::Authority, verify_builder::VerifyBuilder},
    mollusk_svm::result::Check,
    solana_account::Account,
    solana_address::Address,
    solana_program_error::ProgramError,
    spl_programmatic_signer_mldsa44_verifier_interface::{
        SIGNATURE_LEN,
        state::{IDENTITY_LEN, IdentityHeader},
    },
    test_case::test_case,
};

pub mod helpers;

// SHAKE256 absorbs 136-byte blocks, so the cost grows with the message
#[test_case(21; "short")]
#[test_case(300)]
#[test_case(1_500)]
#[test_case(5_500)]
fn accepts_valid_signature(len: usize) {
    let result = VerifyBuilder::default().message(vec![7; len]).execute();
    println!(
        "Verify over {len} bytes: {} CU",
        result.compute_units_consumed
    );
}

#[test]
fn ignores_verifier_specific_accounts() {
    // The interface reserves accounts after the authority for verifiers, so they must not break
    // a verifier that does not use them
    VerifyBuilder::default().extra_accounts(2).execute();
}

#[test]
fn rejects_signature_over_other_message() {
    VerifyBuilder::default()
        .signed_message(b"other message")
        .check(Check::err(ProgramError::MissingRequiredSignature))
        .execute();
}

#[test]
fn rejects_signature_by_other_key() {
    VerifyBuilder::default()
        .signer(Authority::new(2))
        .check(Check::err(ProgramError::MissingRequiredSignature))
        .execute();
}

#[test]
fn rejects_tampered_signature() {
    VerifyBuilder::default()
        .tamper_signature(100)
        .check(Check::err(ProgramError::MissingRequiredSignature))
        .execute();
}

#[test_case(b"other"; "other context")]
#[test_case(b""; "no context")]
fn rejects_signature_with_wrong_context(context: &[u8]) {
    VerifyBuilder::default()
        .context(context)
        .check(Check::err(ProgramError::MissingRequiredSignature))
        .execute();
}

#[test]
fn rejects_identity_owned_by_other_program() {
    // Anyone can write an identity's bytes into an account they own, so only ownership by this
    // program binds the key to the address
    VerifyBuilder::default()
        .identity_owner(Address::new_unique())
        .check(Check::err(ProgramError::IllegalOwner))
        .execute();
}

#[test]
fn rejects_unregistered_authority() {
    VerifyBuilder::default()
        .identity(Account::default())
        .check(Check::err(ProgramError::IllegalOwner))
        .execute();
}

#[test_case(10_240; "after registration")]
#[test_case(20_480; "after first growth")]
#[test_case(IDENTITY_LEN - 1; "one byte short")]
#[test_case(IDENTITY_LEN + 1; "one byte long")]
#[test_case(0; "empty")]
fn rejects_identity_of_wrong_length(len: usize) {
    VerifyBuilder::default()
        .identity_len(len)
        .check(Check::err(ProgramError::InvalidAccountData))
        .execute();
}

#[test_case(0; "uninitialized")]
#[test_case(IdentityHeader::PREPARED_VERSION + 1; "next version")]
fn rejects_identity_of_other_version(version: u8) {
    VerifyBuilder::default()
        .identity_version(version)
        .check(Check::err(ProgramError::InvalidAccountData))
        .execute();
}

#[test_case(0; "empty signature")]
#[test_case(SIGNATURE_LEN - 1; "short signature")]
#[test_case(SIGNATURE_LEN + 1; "long signature")]
fn rejects_wrong_signature_length(len: usize) {
    VerifyBuilder::default()
        .signature(vec![0; len])
        .check(Check::err(ProgramError::InvalidInstructionData))
        .execute();
}

#[test_case(|data| data.truncate(2); "truncated")]
#[test_case(|data| data[0] ^= 1; "wrong discriminator first byte")]
#[test_case(|data| data[7] ^= 1; "wrong discriminator last byte")]
#[test_case(|data| data.push(0); "trailing bytes")]
#[test_case(|data| *data = vec![2]; "reserved close tag")]
#[test_case(|data| data.clear(); "empty")]
fn rejects_malformed_data(mutate: fn(&mut Vec<u8>)) {
    VerifyBuilder::default()
        .mutate_data(mutate)
        .check(Check::err(ProgramError::InvalidInstructionData))
        .execute();
}

#[test]
fn rejects_missing_authority_account() {
    VerifyBuilder::default()
        .account_count(0)
        .check(Check::err(ProgramError::NotEnoughAccountKeys))
        .execute();
}
