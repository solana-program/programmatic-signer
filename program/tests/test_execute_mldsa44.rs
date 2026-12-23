pub mod helpers;

use {
    helpers::{
        common::ACCEPT_ANY_VERIFIER_ID,
        execute_builder::{DEFAULT_TRANSFER_LAMPORTS, ExecuteBuilder},
        mldsa44::MlDsa44Authority,
    },
    solana_account::Account,
    solana_address::Address,
    solana_instruction::Instruction,
    solana_keypair::Keypair,
    solana_program_error::ProgramError,
    solana_signer::Signer as _,
    solana_system_interface::instruction::transfer,
    spl_programmatic_signer_interface::{ID, pda::ProgrammaticSigner, schemes::ed25519},
    spl_programmatic_signer_mldsa44_verifier_interface::ID as MLDSA44_VERIFIER_ID,
    test_case::test_case,
};

fn mldsa44_signer(authority: &MlDsa44Authority) -> Address {
    ProgrammaticSigner::derive_address(&ID, &MLDSA44_VERIFIER_ID, &authority.address())
}

/// Builds an `Execute` in which each of `authorities` transfers from its programmatic signer,
/// padded with an instruction carrying `padding` bytes of data to grow the message.
fn transfer_from_each<'a>(
    authorities: &'a [MlDsa44Authority],
    padding: usize,
) -> ExecuteBuilder<'a> {
    let recipient = Address::new_unique();
    let mut payload = authorities
        .iter()
        .map(|authority| transfer(&mldsa44_signer(authority), &recipient, 1_000_000))
        .collect::<Vec<_>>();
    if padding > 0 {
        // The builtin accepts any instruction, so it only adds bytes to the message
        payload.push(Instruction::new_with_bytes(
            ACCEPT_ANY_VERIFIER_ID,
            &vec![0; padding],
            vec![],
        ));
    }

    let mut builder = ExecuteBuilder::default()
        .recipient(recipient)
        .payload_ixs(payload);
    for (index, authority) in authorities.iter().enumerate() {
        builder = builder.mldsa44_authority(authority);
        // The builder funds the first authority's programmatic signer
        if index > 0 {
            builder = builder.funded_account(mldsa44_signer(authority));
        }
    }
    builder
}

#[test]
fn executes_with_mldsa44_authority() {
    let authority = MlDsa44Authority::new(1);
    let result = ExecuteBuilder::default()
        .mldsa44_authority(&authority)
        .execute();
    assert_eq!(result.programmatic_signer, mldsa44_signer(&authority));
    assert_eq!(
        result.account(&result.recipient).lamports,
        DEFAULT_TRANSFER_LAMPORTS
    );
}

#[test_case(2)]
#[test_case(3)]
fn executes_with_multiple_mldsa44_authorities(count: u8) {
    let authorities = (1..=count).map(MlDsa44Authority::new).collect::<Vec<_>>();
    let result = transfer_from_each(&authorities, 0).execute();
    assert_eq!(
        result.account(&result.recipient).lamports,
        u64::from(count).checked_mul(1_000_000).unwrap()
    );
}

#[test]
fn executes_with_ed25519_and_mldsa44_authorities() {
    // Each signature goes to its own verifier, and core needs nothing scheme-specific to mix them
    let alice = Keypair::new();
    let bob = MlDsa44Authority::new(2);
    let alice_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &alice.pubkey());
    let bob_signer = mldsa44_signer(&bob);
    let recipient = Address::new_unique();
    let result = ExecuteBuilder::default()
        .authority(&alice)
        .mldsa44_authority(&bob)
        .funded_account(bob_signer)
        .recipient(recipient)
        .payload_ixs(vec![
            transfer(&alice_signer, &recipient, 1_000_000),
            transfer(&bob_signer, &recipient, 1_000_000),
        ])
        .execute();
    assert_eq!(result.account(&recipient).lamports, 2_000_000);
}

#[test]
fn rejects_signature_by_other_key() {
    let authority = MlDsa44Authority::new(1);
    let other = MlDsa44Authority::new(2);
    ExecuteBuilder::default()
        .mldsa44_authority(&authority)
        .mutate_signatures(move |message, sigs| sigs[0].signature = other.sign(message))
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();
}

#[test]
fn rejects_tampered_signature() {
    let authority = MlDsa44Authority::new(1);
    ExecuteBuilder::default()
        .mldsa44_authority(&authority)
        .mutate_signatures(|_, sigs| sigs[0].signature[100] ^= 1)
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();
}

#[test_case(10_240; "after registration")]
#[test_case(20_480; "after first growth")]
fn rejects_incomplete_identity(len: usize) {
    let authority = MlDsa44Authority::new(1);
    let mut identity = authority.identity();
    identity.data.truncate(len);
    ExecuteBuilder::default()
        .mldsa44_authority(&authority)
        .account(authority.address(), identity)
        .check_err(ProgramError::InvalidAccountData)
        .execute();
}

#[test]
fn rejects_unregistered_identity() {
    let authority = MlDsa44Authority::new(1);
    ExecuteBuilder::default()
        .mldsa44_authority(&authority)
        .account(authority.address(), Account::default())
        .check_err(ProgramError::IllegalOwner)
        .execute();
}

#[test]
fn rejects_identity_owned_by_other_program() {
    let authority = MlDsa44Authority::new(1);
    let mut identity = authority.identity();
    identity.owner = Address::new_unique();
    ExecuteBuilder::default()
        .mldsa44_authority(&authority)
        .account(authority.address(), identity)
        .check_err(ProgramError::IllegalOwner)
        .execute();
}

#[test]
fn rejects_mldsa44_signature_routed_to_ed25519_verifier() {
    // The relayer chooses each signature's verifier. Sending an ML-DSA-44 signature to the
    // Ed25519 verifier fails there, and its programmatic signer wouldn't match anyway.
    let alice = Keypair::new();
    let bob = MlDsa44Authority::new(2);
    ExecuteBuilder::default()
        .authority(&alice)
        .mldsa44_authority(&bob)
        .mutate_signatures(|_, sigs| sigs[1].verifier_index = sigs[0].verifier_index)
        .check_err(ProgramError::InvalidInstructionData)
        .execute();
}

#[test]
fn rejects_ed25519_signature_routed_to_mldsa44_verifier() {
    let alice = Keypair::new();
    let bob = MlDsa44Authority::new(2);
    ExecuteBuilder::default()
        .authority(&alice)
        .mldsa44_authority(&bob)
        .mutate_signatures(|_, sigs| sigs[0].verifier_index = sigs[1].verifier_index)
        .check_err(ProgramError::InvalidInstructionData)
        .execute();
}

#[test]
fn rejects_identity_as_nonce_authority() {
    // The identity is only verified as a message signer, which Execute can't sign CPIs for, so
    // its programmatic signer must be the nonce authority instead
    let authority = MlDsa44Authority::new(1);
    ExecuteBuilder::default()
        .mldsa44_authority(&authority)
        .nonce_authority(authority.address())
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();
}

#[test]
fn reports_compute_units() {
    let authorities = (1..=3).map(MlDsa44Authority::new).collect::<Vec<_>>();
    println!("| Signers | Message (B) | Execute data (B) | CU |");
    println!("|---|---|---|---|");
    for (signers, padding) in [(1, 0), (1, 1_250), (1, 5_250), (2, 0), (2, 1_250), (3, 0)] {
        let result = transfer_from_each(&authorities[..signers], padding).execute();
        println!(
            "| {signers} | {} | {} | {} |",
            result.message.serialize().len(),
            result.instruction_data_len(),
            result.compute_units(),
        );
    }
}
