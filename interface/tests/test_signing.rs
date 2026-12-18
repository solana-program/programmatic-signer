use {
    solana_address::Address,
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction as SolanaInstruction},
    solana_keypair::Keypair,
    solana_message::{MessageHeader, v1},
    solana_signer::{Signer, SignerError},
    spl_programmatic_signer_interface::{
        id,
        instruction::{AccountIndex, AuthoritySignature, Instruction, consume_nonce},
        message::execution_message,
        pda::ProgrammaticSigner,
        schemes::ed25519::{VERIFIER_ID, sign_and_execute, sign_execution_message},
    },
};

fn sample_message(
    program_id: &Address,
    nonce_account: &Address,
    authorities: &[&Keypair],
) -> v1::Message {
    let authority_pubkeys = authorities.iter().map(|kp| kp.pubkey()).collect::<Vec<_>>();
    let programmatic_signers = authority_pubkeys
        .iter()
        .map(|authority| ProgrammaticSigner::derive_address(program_id, &VERIFIER_ID, authority))
        .collect::<Vec<_>>();
    // The first programmatic signer is the nonce authority. Any others sign a payload instruction,
    // since `Execute` only accepts authority signatures that authorize a programmatic signer.
    let payload = (programmatic_signers.len() > 1)
        .then(|| SolanaInstruction {
            program_id: Address::new_unique(),
            accounts: programmatic_signers[1..]
                .iter()
                .map(|signer| AccountMeta::new_readonly(*signer, true))
                .collect(),
            data: vec![],
        })
        .into_iter()
        .collect::<Vec<_>>();
    execution_message(
        program_id,
        nonce_account,
        &programmatic_signers[0],
        Hash::new_from_array([1; 32]),
        &payload,
        &authority_pubkeys,
    )
    .unwrap()
}

#[test]
fn rejects_invalid_execution_message() {
    // Full validation coverage lives in `test_message`. This verifies `sign_execution_message` delegates.
    let program_id = id();
    let authority = Keypair::new();

    // Header claims more signers than account keys
    let bad_header = v1::Message::new(
        MessageHeader {
            num_required_signatures: 5,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 0,
        },
        v1::TransactionConfig::default(),
        Hash::default(),
        vec![authority.pubkey()],
        vec![],
    );
    assert!(matches!(
        sign_execution_message(&program_id, &bad_header, &[&authority]),
        Err(SignerError::InvalidInput(_))
    ));

    // Disallowed self-invocation in payload is rejected before signing
    let nonce_account = Address::new_unique();
    let pda = ProgrammaticSigner::derive_address(&program_id, &VERIFIER_ID, &authority.pubkey());
    let with_nested_consume = execution_message(
        &program_id,
        &nonce_account,
        &pda,
        Hash::new_from_array([1; 32]),
        &[consume_nonce(&program_id, &pda, &nonce_account)],
        &[authority.pubkey()],
    )
    .unwrap();
    assert!(matches!(
        sign_execution_message(&program_id, &with_nested_consume, &[&authority]),
        Err(SignerError::InvalidInput(_))
    ));

    // Message built for a different program ID is rejected
    let other_program_id = Address::new_unique();
    let for_other_program = sample_message(&other_program_id, &nonce_account, &[&authority]);
    assert!(matches!(
        sign_execution_message(&program_id, &for_other_program, &[&authority]),
        Err(SignerError::InvalidInput(_))
    ));
}

#[test]
fn rejects_unknown_or_non_signer_key() {
    let program_id = id();
    let authority = Keypair::new();
    let stranger = Keypair::new();
    let nonce_keypair = Keypair::new();
    let message = sample_message(&program_id, &nonce_keypair.pubkey(), &[&authority]);

    // Signer completely absent from message account keys
    assert_eq!(
        sign_execution_message(&program_id, &message, &[&stranger]),
        Err(SignerError::KeypairPubkeyMismatch)
    );

    // Key present in message account keys, but outside the required signer prefix
    assert_eq!(
        sign_execution_message(&program_id, &message, &[&nonce_keypair]),
        Err(SignerError::KeypairPubkeyMismatch)
    );
}

#[test]
fn rejects_duplicate_signers() {
    let program_id = id();
    let authority = Keypair::new();
    let message = sample_message(&program_id, &Address::new_unique(), &[&authority]);

    assert!(matches!(
        sign_execution_message(&program_id, &message, &[&authority, &authority]),
        Err(SignerError::InvalidInput(_))
    ));
}

#[test]
fn signs_multiple_authorities_in_account_index_order() {
    let program_id = id();
    let alice = Keypair::new();
    let bob = Keypair::new();
    let message = sample_message(&program_id, &Address::new_unique(), &[&alice, &bob]);

    let empty: [&Keypair; 0] = [];
    assert_eq!(
        sign_execution_message(&program_id, &message, &empty).unwrap(),
        vec![]
    );

    let signatures = sign_execution_message(&program_id, &message, &[&bob, &alice]).unwrap();
    let message_bytes = message.serialize();

    let mut expected = [&alice, &bob]
        .into_iter()
        .map(|kp| {
            let index = message
                .account_keys
                .iter()
                .position(|key| *key == kp.pubkey())
                .unwrap();
            (
                AccountIndex::try_from(index).unwrap(),
                *kp.sign_message(&message_bytes).as_array(),
            )
        })
        .collect::<Vec<_>>();
    expected.sort_by_key(|(account_index, _)| *account_index);

    // Signers are Alice's programmatic signer, Bob's programmatic signer, Alice, then Bob
    assert_eq!(
        signatures
            .iter()
            .map(|(account_index, _)| *account_index)
            .collect::<Vec<_>>(),
        vec![2, 3]
    );
    assert_eq!(signatures, expected);
}

#[test]
fn sign_and_execute_builds_valid_execute_instruction() {
    let custom_program_id = Address::new_unique();
    let authority = Keypair::new();
    let stranger = Keypair::new();
    let message = sample_message(&custom_program_id, &Address::new_unique(), &[&authority]);

    assert_eq!(
        sign_and_execute(&custom_program_id, &message, &[&stranger]),
        Err(SignerError::KeypairPubkeyMismatch)
    );

    let ix = sign_and_execute(&custom_program_id, &message, &[&authority]).unwrap();
    assert_eq!(ix.program_id, custom_program_id);
    // Message accounts come first, then the Ed25519 verifier program
    assert_eq!(ix.accounts.len(), message.account_keys.len() + 1);
    assert!(ix.accounts.iter().all(|meta| !meta.is_signer));
    let verifier_meta = ix.accounts.last().unwrap();
    assert_eq!(verifier_meta.pubkey, VERIFIER_ID);
    assert!(!verifier_meta.is_writable);

    let expected_sig = *authority.sign_message(&message.serialize()).as_array();
    let decoded = Instruction::try_from_bytes(&ix.data).unwrap();
    match decoded {
        Instruction::Execute {
            signatures,
            relay_signers,
            num_verifiers,
            header,
            expected_nonce,
            instructions,
        } => {
            assert_eq!(
                signatures,
                vec![AuthoritySignature::new(1, 0, &expected_sig)]
            );
            assert!(relay_signers.is_empty());
            assert_eq!(num_verifiers, 1);
            assert_eq!(header, message.header);
            assert_eq!(expected_nonce, message.lifetime_specifier);
            assert_eq!(instructions, message.instructions);
        }
        other => panic!("expected Execute instruction, got {other:?}"),
    }
}

#[test]
fn rejects_signer_without_programmatic_signer() {
    // `Execute` rejects offchain signatures that authorize no programmatic signer, so the helper
    // refuses to produce one. Such signers must sign the relay transaction instead.
    let program_id = id();
    let authority = Keypair::new();
    let cosigner = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&program_id, &VERIFIER_ID, &authority.pubkey());
    let message = execution_message(
        &program_id,
        &Address::new_unique(),
        &programmatic_signer,
        Hash::new_from_array([1; 32]),
        &[],
        &[authority.pubkey(), cosigner.pubkey()],
    )
    .unwrap();

    assert_eq!(
        sign_execution_message(&program_id, &message, &[&authority, &cosigner]),
        Err(SignerError::InvalidInput(format!(
            "{} has no programmatic signer in the message, so it must sign the relay transaction \
             instead",
            cosigner.pubkey()
        )))
    );
    assert_eq!(
        sign_execution_message(&program_id, &message, &[&authority])
            .unwrap()
            .len(),
        1
    );
}
