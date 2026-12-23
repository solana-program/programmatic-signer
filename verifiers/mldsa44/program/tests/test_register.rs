use {
    crate::helpers::{
        authority::Authority,
        common::identity_rent,
        register_builder::{PAYER_LAMPORTS, RegisterBuilder, Step},
        verify_builder::VerifyBuilder,
    },
    mollusk_svm::result::Check,
    solana_address::Address,
    solana_ml_dsa::ml_dsa_44::PreparedVerifyingKey,
    solana_program_error::ProgramError,
    spl_programmatic_signer_mldsa44_verifier_interface::{ID, state::IdentityHeader},
    test_case::test_case,
};

pub mod helpers;

#[test]
fn registers_complete_identity() {
    let result = RegisterBuilder::default().execute();
    println!(
        "Registration: {:?} CU, {} CU in total",
        result.compute_units,
        result.compute_units.iter().sum::<u64>()
    );

    assert_eq!(result.identity.owner, ID);
    assert_eq!(result.identity.lamports, identity_rent());
    assert_eq!(result.identity.data, Authority::new(1).identity().data);
    assert_eq!(
        result.payer.lamports,
        PAYER_LAMPORTS.checked_sub(identity_rent()).unwrap()
    );
    VerifyBuilder::default().identity(result.identity).execute();
}

#[test_case(1; "after registration")]
#[test_case(2; "after first growth")]
fn partial_identity_holds_whole_rows_and_is_rejected(steps: usize) {
    let result = RegisterBuilder::default().steps(steps).execute();
    let identity = result.identity;
    assert_eq!(identity.data.len(), steps.checked_mul(10_240).unwrap());
    assert_eq!(identity.lamports, identity_rent());

    // Rows are written whole, so the account ends in zeroes until the next row fits
    let complete = Authority::new(1).identity().data;
    let row_len = PreparedVerifyingKey::<false>::ROW_BYTE_LEN;
    let rows = identity
        .data
        .len()
        .checked_sub(IdentityHeader::LEN)
        .unwrap()
        / row_len;
    let prepared = rows
        .checked_mul(row_len)
        .and_then(|len| len.checked_add(IdentityHeader::LEN))
        .unwrap();
    assert_eq!(identity.data[..prepared], complete[..prepared]);
    assert!(identity.data[prepared..].iter().all(|&byte| byte == 0));

    VerifyBuilder::default()
        .identity(identity)
        .check(Check::err(ProgramError::InvalidAccountData))
        .execute();
}

#[test]
fn grows_identity_without_charging_payer() {
    let registered = RegisterBuilder::default().steps(1).execute();
    let completed = RegisterBuilder::default().execute();
    assert_eq!(completed.payer.lamports, registered.payer.lamports);
}

#[test_case(|_| 1; "one lamport")]
#[test_case(|rent| rent.checked_sub(1).unwrap(); "almost rent")]
#[test_case(|rent| rent; "rent")]
#[test_case(|rent| rent.checked_add(1_000).unwrap(); "more than rent")]
fn registers_prefunded_identity(prefund: fn(u64) -> u64) {
    let rent = identity_rent();
    let prefund = prefund(rent);
    let result = RegisterBuilder::default().prefund(prefund).execute();

    assert_eq!(result.identity.lamports, rent.max(prefund));
    assert_eq!(
        result.payer.lamports,
        PAYER_LAMPORTS
            .checked_sub(rent.saturating_sub(prefund))
            .unwrap()
    );
    VerifyBuilder::default().identity(result.identity).execute();
}

#[test_case(1; "after registration")]
#[test_case(2; "after first growth")]
#[test_case(3; "complete")]
fn registering_again_changes_nothing(steps: usize) {
    let registered = RegisterBuilder::default().steps(steps).execute();
    let again = RegisterBuilder::default()
        .steps(steps)
        .then(Step::Register)
        .execute();
    assert_eq!(again.identity, registered.identity);
    assert_eq!(again.payer, registered.payer);
}

#[test_case(0; "unregistered")]
#[test_case(1; "after registration")]
#[test_case(2; "after first growth")]
#[test_case(3; "complete")]
fn full_registration_completes_identity_from_any_state(steps: usize) {
    let expected = RegisterBuilder::default().execute();
    let result = RegisterBuilder::default()
        .steps(steps)
        .then_register_again()
        .execute();
    assert_eq!(result.identity, expected.identity);
    assert_eq!(result.payer, expected.payer);
    VerifyBuilder::default().identity(result.identity).execute();
}

#[test]
fn rejects_registering_existing_identity_at_address_of_other_key() {
    // The account passed is this program's, but belongs to another key
    RegisterBuilder::default()
        .then(Step::Register)
        .public_key_of_last(Authority::new(2).public_key)
        .check(Check::err(ProgramError::InvalidSeeds))
        .execute();
}

#[test_case(0; "uninitialized")]
#[test_case(IdentityHeader::PREPARED_VERSION + 1; "next version")]
fn rejects_registering_existing_identity_of_other_version(version: u8) {
    RegisterBuilder::default()
        .then(Step::Register)
        .identity_version(version)
        .check(Check::err(ProgramError::InvalidAccountData))
        .execute();
}

#[test]
fn rejects_identity_at_address_of_other_key() {
    RegisterBuilder::default()
        .steps(1)
        .identity_address(Authority::new(2).address())
        .check(Check::err(ProgramError::InvalidSeeds))
        .execute();
}

#[test]
fn rejects_identity_at_other_address() {
    RegisterBuilder::default()
        .steps(1)
        .identity_address(Address::new_unique())
        .check(Check::err(ProgramError::InvalidSeeds))
        .execute();
}

#[test]
fn rejects_payer_that_did_not_sign() {
    RegisterBuilder::default()
        .steps(1)
        .payer_not_signer()
        .check(Check::err(ProgramError::MissingRequiredSignature))
        .execute();
}

#[test]
fn rejects_payer_without_enough_lamports() {
    RegisterBuilder::default()
        .steps(1)
        .payer_lamports(identity_rent().checked_sub(1).unwrap())
        // `SystemError::ResultWithNegativeLamports`
        .check(Check::err(ProgramError::Custom(1)))
        .execute();
}

#[test]
fn rejects_other_system_program() {
    RegisterBuilder::default()
        .steps(1)
        .system_program(Address::new_unique())
        .check(Check::err(ProgramError::IncorrectProgramId))
        .execute();
}

#[test_case(0; "no accounts")]
#[test_case(1; "payer only")]
#[test_case(2; "missing system program")]
fn rejects_register_with_missing_accounts(count: usize) {
    RegisterBuilder::default()
        .steps(1)
        .account_count(count)
        .check(Check::err(ProgramError::NotEnoughAccountKeys))
        .execute();
}

#[test]
fn growing_complete_identity_changes_nothing() {
    let complete = RegisterBuilder::default().execute();
    let again = RegisterBuilder::default().then(Step::Grow).execute();
    assert_eq!(again.identity, complete.identity);
}

#[test]
fn rejects_growing_unregistered_identity() {
    RegisterBuilder::default()
        .steps(0)
        .then(Step::Grow)
        .check(Check::err(ProgramError::IllegalOwner))
        .execute();
}

#[test]
fn rejects_growing_identity_owned_by_other_program() {
    RegisterBuilder::default()
        .steps(2)
        .identity_owner(Address::new_unique())
        .check(Check::err(ProgramError::IllegalOwner))
        .execute();
}

#[test_case(2, 0; "incomplete uninitialized")]
#[test_case(2, IdentityHeader::PREPARED_VERSION + 1; "incomplete next version")]
#[test_case(3, IdentityHeader::PREPARED_VERSION + 1; "complete next version")]
fn rejects_growing_identity_of_other_version(steps: usize, version: u8) {
    RegisterBuilder::default()
        .steps(steps)
        .then(Step::Grow)
        .identity_version(version)
        .check(Check::err(ProgramError::InvalidAccountData))
        .execute();
}

#[test]
fn rejects_grow_with_missing_accounts() {
    RegisterBuilder::default()
        .steps(2)
        .account_count(0)
        .check(Check::err(ProgramError::NotEnoughAccountKeys))
        .execute();
}
