use {
    solana_address::Address,
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction},
    solana_message::v1::{self, MessageError},
    solana_system_interface::instruction::transfer,
    spl_programmatic_signer_interface::{
        instruction::{
            AuthoritySignature, Instruction as ProgramInstruction, close_nonce, consume_nonce,
            execute, initialize_nonce, withdraw_nonce,
        },
        message::{
            ExecutionMessageError, ExecutionMessageValidationError, ValidatedExecutionMessage,
            cancellation_message, execution_message, validate_execution_message,
        },
        pda::ProgrammaticSigner,
        schemes::ed25519::VERIFIER_ID,
    },
    std::collections::BTreeSet,
    test_case::test_case,
};

fn unique_addresses(count: usize) -> Vec<Address> {
    (0..count).map(|_| Address::new_unique()).collect()
}

#[test]
fn builds_transfer_message_with_pda_at_index_zero_and_cold_key_readonly() {
    let program_id = Address::new_unique();
    let authority = Address::new_unique();
    let pda = ProgrammaticSigner::derive_address(&program_id, &VERIFIER_ID, &authority);
    let nonce_account = Address::new_unique();
    let recipient = Address::new_unique();
    let expected_nonce = Hash::new_from_array([7; 32]);

    let ix = transfer(&pda, &recipient, 1_000_000);
    let message = execution_message(
        &program_id,
        &nonce_account,
        &pda,
        expected_nonce,
        &[ix],
        &[authority],
    )
    .unwrap();

    assert_eq!(message.lifetime_specifier, expected_nonce);
    assert_eq!(message.header.num_required_signatures, 2);
    assert_eq!(message.header.num_readonly_signed_accounts, 1);
    assert_eq!(message.account_keys[0], pda);
    assert_eq!(message.account_keys[1], authority);
    assert_eq!(message.instructions.len(), 2);

    let compiled_consume = &message.instructions[0];
    assert_eq!(
        message.account_keys[usize::from(compiled_consume.program_id_index)],
        program_id
    );
    assert_eq!(compiled_consume.accounts.len(), 2);
    assert_eq!(
        message.account_keys[usize::from(compiled_consume.accounts[0])],
        pda
    );
    assert_eq!(
        message.account_keys[usize::from(compiled_consume.accounts[1])],
        nonce_account
    );
    assert_eq!(
        compiled_consume.data,
        consume_nonce(&program_id, &pda, &nonce_account).data
    );
}

#[test]
fn supports_empty_payload_for_pda_nonce_cancellation() {
    let program_id = Address::new_unique();
    let authority = Address::new_unique();
    let pda = ProgrammaticSigner::derive_address(&program_id, &VERIFIER_ID, &authority);
    let nonce_account = Address::new_unique();
    let expected_nonce = Hash::new_from_array([9; 32]);

    let message = execution_message(
        &program_id,
        &nonce_account,
        &pda,
        expected_nonce,
        &[],
        &[authority],
    )
    .unwrap();

    assert_eq!(message.instructions.len(), 1);
    assert_eq!(message.header.num_required_signatures, 2);
    assert_eq!(message.header.num_readonly_signed_accounts, 1);
    assert_eq!(message.account_keys[0], pda);
    assert_eq!(message.account_keys[1], authority);
}

#[test]
fn keeps_readonly_nonce_authority_when_another_signer_is_writable() {
    let program_id = Address::new_unique();
    let authority = Address::new_unique();
    let pda = ProgrammaticSigner::derive_address(&program_id, &VERIFIER_ID, &authority);
    let nonce_account = Address::new_unique();
    let eoa_nonce_authority = Address::new_unique();
    let recipient = Address::new_unique();

    let ix = transfer(&pda, &recipient, 1_000_000);
    let message = execution_message(
        &program_id,
        &nonce_account,
        &eoa_nonce_authority,
        Hash::new_from_array([4; 32]),
        &[ix],
        &[authority],
    )
    .unwrap();

    assert_eq!(message.header.num_required_signatures, 3);
    assert_eq!(message.header.num_readonly_signed_accounts, 2);
    assert_eq!(message.account_keys[0], pda);
    let nonce_auth_idx = message
        .account_keys
        .iter()
        .position(|key| *key == eoa_nonce_authority)
        .unwrap();
    assert!(message.is_signer(nonce_auth_idx));
    assert!(
        !message.is_maybe_writable_with_reserved_addresses(nonce_auth_idx, None::<&BTreeSet<_>>)
    );
    let nonce_account_idx = message
        .account_keys
        .iter()
        .position(|key| *key == nonce_account)
        .unwrap();
    assert_ne!(nonce_auth_idx, 0);
    assert_eq!(
        validate_execution_message(&program_id, &message),
        Ok(ValidatedExecutionMessage {
            nonce_authority_index: nonce_auth_idx,
            nonce_account_index: nonce_account_idx,
        })
    );
}

#[test]
fn avoids_invoked_program_at_index_zero() {
    let program_id = Address::new_unique();
    let authority = Address::new_unique();
    let pda = ProgrammaticSigner::derive_address(&program_id, &VERIFIER_ID, &authority);
    let nonce_account = Address::new_unique();
    let target_program = Address::new_unique();

    // Invoked program marked writable signer alongside read-only `nonce_authority` upgrades
    // `nonce_authority` to take index 0
    let ix = Instruction {
        program_id: target_program,
        accounts: vec![AccountMeta::new(target_program, true)],
        data: vec![],
    };
    let upgraded = execution_message(
        &program_id,
        &nonce_account,
        &pda,
        Hash::new_from_array([5; 32]),
        &[ix],
        &[authority],
    )
    .unwrap();
    assert_eq!(upgraded.account_keys[0], pda);
    assert_eq!(upgraded.account_keys[1], target_program);
    assert_eq!(upgraded.header.num_required_signatures, 3);
    assert_eq!(upgraded.header.num_readonly_signed_accounts, 1);

    // Invoked writable signer listed before another non-invoked writable signer still yields
    // index 0 to the non-invoked signer without making `nonce_authority` writable
    let other_signer = Address::new_unique();
    let ix = Instruction {
        program_id: target_program,
        accounts: vec![
            AccountMeta::new(target_program, true),
            AccountMeta::new(other_signer, true),
        ],
        data: vec![],
    };
    let reordered = execution_message(
        &program_id,
        &nonce_account,
        &pda,
        Hash::new_from_array([6; 32]),
        &[ix],
        &[authority],
    )
    .unwrap();
    assert_eq!(reordered.account_keys[0], other_signer);
    assert_eq!(reordered.account_keys[1], target_program);
    assert_eq!(reordered.header.num_required_signatures, 4);
    assert_eq!(reordered.header.num_readonly_signed_accounts, 2);

    // Invoked `nonce_authority` falls back to upgrading the first non-invoked signer
    let fallback = execution_message(
        &program_id,
        &nonce_account,
        &program_id,
        Hash::new_from_array([7; 32]),
        &[],
        &[authority],
    )
    .unwrap();
    assert_eq!(fallback.account_keys[0], authority);
    assert_eq!(fallback.account_keys[1], program_id);
    assert_eq!(fallback.header.num_required_signatures, 2);
    assert_eq!(fallback.header.num_readonly_signed_accounts, 1);
}

#[test]
fn upgrades_unreferenced_authority_to_keep_payload_pda_readonly() {
    let program_id = Address::new_unique();
    let authority = Address::new_unique();
    let pda = ProgrammaticSigner::derive_address(&program_id, &VERIFIER_ID, &authority);
    let nonce_account = Address::new_unique();
    let token_program = Address::new_unique();
    let source_ata = Address::new_unique();
    let dest_ata = Address::new_unique();

    // Mirrors an SPL Token transfer where `pda` is a read-only signer and `authority` is not
    // referenced by the payload instruction
    let token_transfer = Instruction {
        program_id: token_program,
        accounts: vec![
            AccountMeta::new(source_ata, false),
            AccountMeta::new(dest_ata, false),
            AccountMeta::new_readonly(pda, true),
        ],
        data: vec![3],
    };
    let message = execution_message(
        &program_id,
        &nonce_account,
        &pda,
        Hash::new_from_array([10; 32]),
        &[token_transfer],
        &[authority],
    )
    .unwrap();

    assert_eq!(message.header.num_required_signatures, 2);
    assert_eq!(message.header.num_readonly_signed_accounts, 1);
    assert_eq!(message.account_keys[0], authority);
    assert_eq!(message.account_keys[1], pda);
    assert!(!message.is_maybe_writable_with_reserved_addresses(1, None::<&BTreeSet<_>>));

    // Outer `Execute` instruction skips write lock on `authority` at index 0 since no payload
    // instruction uses it
    let outer_ix = execute(
        &program_id,
        vec![AuthoritySignature::new(0, 0, &[1u8; 64])],
        vec![],
        &[VERIFIER_ID],
        &message,
    );
    let meta = |key: Address| outer_ix.accounts.iter().find(|m| m.pubkey == key).unwrap();
    assert!(!meta(authority).is_writable);
    assert!(!meta(pda).is_writable);
    assert!(meta(nonce_account).is_writable);
    assert!(meta(source_ata).is_writable);
    assert!(meta(dest_ata).is_writable);
}

#[test]
fn rejects_all_readonly_signers_when_every_signer_is_in_payload() {
    let program_id = Address::new_unique();
    let authority = Address::new_unique();
    let pda = ProgrammaticSigner::derive_address(&program_id, &VERIFIER_ID, &authority);
    let nonce_account = Address::new_unique();
    let target_program = Address::new_unique();
    let target_account = Address::new_unique();

    // EOA `nonce_authority` referenced read-only with no other unused signer
    let eoa = Address::new_unique();
    let eoa_ix = Instruction {
        program_id: target_program,
        accounts: vec![
            AccountMeta::new(target_account, false),
            AccountMeta::new_readonly(eoa, true),
        ],
        data: vec![],
    };
    assert_eq!(
        execution_message(
            &program_id,
            &nonce_account,
            &eoa,
            Hash::default(),
            &[eoa_ix],
            &[],
        ),
        Err(ExecutionMessageError::NoWritableSigner)
    );

    // Both `pda` and `authority` referenced read-only in the payload
    let dual_ix = Instruction {
        program_id: target_program,
        accounts: vec![
            AccountMeta::new(target_account, false),
            AccountMeta::new_readonly(authority, true),
            AccountMeta::new_readonly(pda, true),
        ],
        data: vec![],
    };
    assert_eq!(
        execution_message(
            &program_id,
            &nonce_account,
            &pda,
            Hash::default(),
            &[dual_ix],
            &[authority],
        ),
        Err(ExecutionMessageError::NoWritableSigner)
    );
}

#[test]
fn deduplicates_accounts_and_merges_privileges_across_instructions() {
    let program_id = Address::new_unique();
    let authority = Address::new_unique();
    let pda = ProgrammaticSigner::derive_address(&program_id, &VERIFIER_ID, &authority);
    let nonce_account = Address::new_unique();
    let target_program = Address::new_unique();
    let ro_then_rw = Address::new_unique();
    let rw_then_ro = Address::new_unique();
    let readonly = Address::new_unique();
    let signer_then_nonsigner = Address::new_unique();
    let nonsigner_then_signer = Address::new_unique();

    let ix_1 = Instruction {
        program_id: target_program,
        accounts: vec![
            AccountMeta::new_readonly(ro_then_rw, false),
            AccountMeta::new(rw_then_ro, false),
            AccountMeta::new_readonly(readonly, false),
            AccountMeta::new_readonly(authority, false),
            AccountMeta::new_readonly(signer_then_nonsigner, true),
            AccountMeta::new_readonly(nonsigner_then_signer, false),
        ],
        data: vec![1],
    };
    let ix_2 = Instruction {
        program_id: target_program,
        accounts: vec![
            AccountMeta::new(ro_then_rw, false),
            AccountMeta::new_readonly(rw_then_ro, false),
            AccountMeta::new(authority, false),
            AccountMeta::new_readonly(signer_then_nonsigner, false),
            AccountMeta::new_readonly(nonsigner_then_signer, true),
        ],
        data: vec![2],
    };

    let message = execution_message(
        &program_id,
        &nonce_account,
        &pda,
        Hash::new_from_array([2; 32]),
        &[ix_1.clone(), ix_2.clone()],
        &[authority, authority],
    )
    .unwrap();

    let unique: BTreeSet<_> = message.account_keys.iter().copied().collect();
    assert_eq!(unique.len(), message.account_keys.len());

    // Both payload instructions recompile every account index and data byte accurately
    for (compiled, original) in message.instructions[1..].iter().zip([&ix_1, &ix_2]) {
        assert_eq!(
            message.account_keys[usize::from(compiled.program_id_index)],
            original.program_id
        );
        assert_eq!(compiled.data, original.data);
        let resolved: Vec<_> = compiled
            .accounts
            .iter()
            .map(|&idx| message.account_keys[usize::from(idx)])
            .collect();
        let expected: Vec<_> = original.accounts.iter().map(|m| m.pubkey).collect();
        assert_eq!(resolved, expected);
    }

    // `authority` is the writable signer at index 0, while the other 3 signers stay read-only
    assert_eq!(message.header.num_required_signatures, 4);
    assert_eq!(message.header.num_readonly_signed_accounts, 3);
    let index_of = |key: Address| message.account_keys.iter().position(|k| *k == key).unwrap();

    for key in [authority, pda, signer_then_nonsigner, nonsigner_then_signer] {
        assert!(message.is_signer(index_of(key)));
    }
    for key in [authority, nonce_account, ro_then_rw, rw_then_ro] {
        assert!(
            message.is_maybe_writable_with_reserved_addresses(index_of(key), None::<&BTreeSet<_>>)
        );
    }
    for key in [
        readonly,
        target_program,
        pda,
        signer_then_nonsigner,
        nonsigner_then_signer,
    ] {
        assert!(
            !message.is_maybe_writable_with_reserved_addresses(index_of(key), None::<&BTreeSet<_>>)
        );
    }
}

#[test]
fn accepts_exact_signature_and_address_limits() {
    let program_id = Address::new_unique();
    let nonce_account = Address::new_unique();
    let nonce_authority = Address::new_unique();
    let target_program = Address::new_unique();
    let authorities = unique_addresses(usize::from(v1::MAX_SIGNATURES).checked_sub(1).unwrap());
    // Subtract the 3 fixed unsigned accounts (`program_id`, `nonce_account`, `target_program`)
    let extra_accounts = usize::from(v1::MAX_ADDRESSES)
        .checked_sub(usize::from(v1::MAX_SIGNATURES))
        .unwrap()
        .checked_sub(3)
        .unwrap();
    let ix = Instruction {
        program_id: target_program,
        accounts: unique_addresses(extra_accounts)
            .into_iter()
            .map(|key| AccountMeta::new(key, false))
            .collect(),
        data: vec![],
    };

    let message = execution_message(
        &program_id,
        &nonce_account,
        &nonce_authority,
        Hash::default(),
        &[ix],
        &authorities,
    )
    .unwrap();

    assert_eq!(message.header.num_required_signatures, v1::MAX_SIGNATURES);
    assert_eq!(message.account_keys.len(), usize::from(v1::MAX_ADDRESSES));
}

#[test]
fn enforces_instruction_limit() {
    let program_id = Address::new_unique();
    let nonce_account = Address::new_unique();
    let nonce_authority = Address::new_unique();
    let target_program = Address::new_unique();
    let ix = Instruction::new_with_bytes(target_program, &[], vec![]);
    let max_payload = usize::from(v1::MAX_INSTRUCTIONS).checked_sub(1).unwrap();

    let message = execution_message(
        &program_id,
        &nonce_account,
        &nonce_authority,
        Hash::default(),
        &vec![ix.clone(); max_payload],
        &[],
    )
    .unwrap();
    assert_eq!(
        message.instructions.len(),
        usize::from(v1::MAX_INSTRUCTIONS)
    );

    assert_eq!(
        execution_message(
            &program_id,
            &nonce_account,
            &nonce_authority,
            Hash::default(),
            &vec![ix; usize::from(v1::MAX_INSTRUCTIONS)],
            &[],
        ),
        Err(ExecutionMessageError::Invalid(
            MessageError::TooManyInstructions
        )),
    );
}

#[test]
fn rejects_too_many_signatures() {
    let program_id = Address::new_unique();
    let nonce_account = Address::new_unique();
    let nonce_authority = Address::new_unique();
    let authorities = unique_addresses(usize::from(v1::MAX_SIGNATURES));

    assert_eq!(
        execution_message(
            &program_id,
            &nonce_account,
            &nonce_authority,
            Hash::default(),
            &[],
            &authorities,
        ),
        Err(ExecutionMessageError::Invalid(
            MessageError::TooManySignatures
        )),
    );
}

#[test_case(1; "one over the v1 limit")]
#[test_case(300; "beyond u8 indexes")]
fn rejects_too_many_account_keys(excess: usize) {
    let program_id = Address::new_unique();
    let nonce_account = Address::new_unique();
    let nonce_authority = Address::new_unique();
    let authority = Address::new_unique();
    let target_program = Address::new_unique();
    // Subtract the 5 fixed accounts (`program_id`, `nonce_account`, `nonce_authority`,
    // `authority`, and `target_program`)
    let count = usize::from(v1::MAX_ADDRESSES)
        .checked_sub(5)
        .unwrap()
        .saturating_add(excess);
    let ix = Instruction {
        program_id: target_program,
        accounts: unique_addresses(count)
            .into_iter()
            .map(|key| AccountMeta::new(key, false))
            .collect(),
        data: vec![],
    };

    assert_eq!(
        execution_message(
            &program_id,
            &nonce_account,
            &nonce_authority,
            Hash::default(),
            &[ix],
            &[authority],
        ),
        Err(ExecutionMessageError::Invalid(
            MessageError::TooManyAddresses
        )),
    );
}

#[test]
fn execute_builds_instruction_from_message_and_sets_relay_signers() {
    let program_id = Address::new_unique();
    let authority = Address::new_unique();
    let pda = ProgrammaticSigner::derive_address(&program_id, &VERIFIER_ID, &authority);
    let nonce_account = Address::new_unique();
    let recipient = Address::new_unique();
    let expected_nonce = Hash::new_from_array([11; 32]);

    let ix = transfer(&pda, &recipient, 1_000_000);
    let message = execution_message(
        &program_id,
        &nonce_account,
        &pda,
        expected_nonce,
        &[ix],
        &[authority],
    )
    .unwrap();

    // `pda` is at index 0, `authority` is at index 1 and also listed as a relay signer
    let raw_sig = [42u8; 64];
    let signatures = vec![AuthoritySignature::new(1, 0, &raw_sig)];
    let relay_signers = vec![1];
    let outer_ix = execute(
        &program_id,
        signatures.clone(),
        relay_signers.clone(),
        &[VERIFIER_ID],
        &message,
    );

    assert_eq!(outer_ix.program_id, program_id);
    // Message accounts come first, then the verifier programs
    let account_pubkeys: Vec<_> = outer_ix.accounts.iter().map(|m| m.pubkey).collect();
    let (message_pubkeys, verifier_pubkeys) = account_pubkeys.split_at(message.account_keys.len());
    assert_eq!(message_pubkeys, message.account_keys);
    assert_eq!(verifier_pubkeys, [VERIFIER_ID]);
    let verifier_meta = outer_ix.accounts.last().unwrap();
    assert!(!verifier_meta.is_signer && !verifier_meta.is_writable);

    // Listed relay signers start with `is_signer = true`, while all other accounts start false
    let meta = |key: Address| outer_ix.accounts.iter().find(|m| m.pubkey == key).unwrap();
    assert!(!meta(pda).is_signer);
    assert!(meta(pda).is_writable);
    assert!(meta(authority).is_signer);
    assert!(!meta(authority).is_writable);
    assert!(!meta(nonce_account).is_signer);
    assert!(meta(nonce_account).is_writable);
    assert!(!meta(recipient).is_signer);
    assert!(meta(recipient).is_writable);
    assert!(!meta(program_id).is_signer);
    assert!(!meta(program_id).is_writable);

    // Wire data round-trips back to the exact signatures, relay signers, header, nonce, and instructions
    let decoded = ProgramInstruction::try_from_bytes(&outer_ix.data).unwrap();
    assert_eq!(
        decoded,
        ProgramInstruction::Execute {
            signatures,
            relay_signers,
            num_verifiers: 1,
            header: message.header,
            expected_nonce,
            instructions: message.instructions,
        }
    );
}

#[test]
fn cancellation_message_includes_readonly_salt_and_changes_serialized_bytes() {
    let program_id = Address::new_unique();
    let authority = Address::new_unique();
    let pda = ProgrammaticSigner::derive_address(&program_id, &VERIFIER_ID, &authority);
    let nonce_account = Address::new_unique();
    let expected_nonce = Hash::new_from_array([9; 32]);
    let salt_a = Hash::new_from_array([1; 32]);
    let salt_b = Hash::new_from_array([2; 32]);
    let salt_a_address = Address::new_from_array(salt_a.to_bytes());

    let msg_a = cancellation_message(
        &program_id,
        &nonce_account,
        &pda,
        expected_nonce,
        salt_a,
        &[authority],
    )
    .unwrap();
    let msg_b = cancellation_message(
        &program_id,
        &nonce_account,
        &pda,
        expected_nonce,
        salt_b,
        &[authority],
    )
    .unwrap();

    // Only ConsumeNonce is present, and `salt` sits in the read-only unsigned region
    assert_eq!(msg_a.instructions.len(), 1);
    assert_eq!(msg_a.lifetime_specifier, expected_nonce);
    assert_eq!(msg_a.header.num_required_signatures, 2);
    assert_eq!(msg_a.header.num_readonly_signed_accounts, 1);
    assert_eq!(msg_a.header.num_readonly_unsigned_accounts, 2);
    assert_eq!(
        msg_a.account_keys,
        vec![pda, authority, nonce_account, program_id, salt_a_address]
    );

    let salt_index = msg_a
        .account_keys
        .iter()
        .position(|k| *k == salt_a_address)
        .unwrap();
    assert!(!msg_a.is_signer(salt_index));
    assert!(!msg_a.is_maybe_writable_with_reserved_addresses(salt_index, None::<&BTreeSet<_>>));

    // Different salts yield different signed bytes (and thus different derived next nonces)
    assert_ne!(msg_a.serialize(), msg_b.serialize());

    // Also works for an EOA nonce authority with no `additional_signers`, and rejects a
    // colliding salt loudly instead of silently dropping it
    let eoa_msg = cancellation_message(
        &program_id,
        &nonce_account,
        &authority,
        expected_nonce,
        salt_a,
        &[],
    )
    .unwrap();
    assert_eq!(
        eoa_msg.account_keys,
        vec![authority, nonce_account, program_id, salt_a_address]
    );

    assert_eq!(
        cancellation_message(
            &program_id,
            &nonce_account,
            &authority,
            expected_nonce,
            Hash::new_from_array(nonce_account.to_bytes()),
            &[],
        ),
        Err(ExecutionMessageError::Invalid(
            MessageError::DuplicateAddresses
        )),
    );
}

fn sample_execution_message(
    program_id: &Address,
    nonce_account: &Address,
    pda: &Address,
    authority: &Address,
    payload: &[Instruction],
) -> v1::Message {
    execution_message(
        program_id,
        nonce_account,
        pda,
        Hash::new_from_array([3; 32]),
        payload,
        &[*authority],
    )
    .unwrap()
}

#[test]
fn validates_valid_execution_message_and_allowed_self_invocations() {
    let program_id = Address::new_unique();
    let authority = Address::new_unique();
    let pda = ProgrammaticSigner::derive_address(&program_id, &VERIFIER_ID, &authority);
    let nonce_account = Address::new_unique();
    let other_nonce = Address::new_unique();
    let destination = Address::new_unique();

    let base = sample_execution_message(&program_id, &nonce_account, &pda, &authority, &[]);
    assert_eq!(
        validate_execution_message(&program_id, &base),
        Ok(ValidatedExecutionMessage {
            nonce_authority_index: 0,
            nonce_account_index: 2,
        })
    );

    for allowed_ix in [
        initialize_nonce(&program_id, &other_nonce, &pda),
        withdraw_nonce(&program_id, &pda, &nonce_account, &destination, 1),
        close_nonce(&program_id, &pda, &nonce_account, &destination),
    ] {
        let message =
            sample_execution_message(&program_id, &nonce_account, &pda, &authority, &[allowed_ix]);
        assert!(validate_execution_message(&program_id, &message).is_ok());
    }
}

#[test_case(
    |m| m.header.num_required_signatures = 99,
    ExecutionMessageValidationError::Invalid(MessageError::TooManySignatures);
    "invalid v1 header"
)]
#[test_case(
    |m| m.config.priority_fee = Some(1_000),
    ExecutionMessageValidationError::NonDefaultConfig;
    "non-default config"
)]
#[test_case(
    |m| m.instructions.clear(),
    ExecutionMessageValidationError::InvalidConsumeNonceInstruction;
    "missing instructions"
)]
#[test_case(
    |m| m.instructions[0].program_id_index = 2,
    ExecutionMessageValidationError::InvalidConsumeNonceInstruction;
    "wrong consume nonce program"
)]
#[test_case(
    |m| m.instructions[0].data = vec![99],
    ExecutionMessageValidationError::InvalidConsumeNonceInstruction;
    "wrong consume nonce data"
)]
#[test_case(
    |m| m.instructions[0].accounts = vec![0],
    ExecutionMessageValidationError::InvalidConsumeNonceAccounts;
    "too few consume nonce accounts"
)]
#[test_case(
    |m| m.instructions[0].accounts = vec![0, 2, 1],
    ExecutionMessageValidationError::InvalidConsumeNonceAccounts;
    "too many consume nonce accounts"
)]
#[test_case(
    |m| m.instructions[0].accounts[0] = 2,
    ExecutionMessageValidationError::ConsumeNonceAuthorityNotSigner;
    "non-signer consume nonce authority"
)]
#[test_case(
    |m| m.instructions[0].accounts[1] = 1,
    ExecutionMessageValidationError::ConsumeNonceAccountNotWritable;
    "readonly consume nonce account"
)]
fn rejects_invalid_execution_message(
    mutate: fn(&mut v1::Message),
    expected: ExecutionMessageValidationError,
) {
    let program_id = Address::new_unique();
    let authority = Address::new_unique();
    let pda = ProgrammaticSigner::derive_address(&program_id, &VERIFIER_ID, &authority);
    let nonce_account = Address::new_unique();

    let mut message = sample_execution_message(&program_id, &nonce_account, &pda, &authority, &[]);
    mutate(&mut message);
    assert_eq!(
        validate_execution_message(&program_id, &message),
        Err(expected)
    );
}

#[test_case(consume_nonce; "nested consume nonce")]
#[test_case(
    |program_id, _pda, other_nonce| {
        let inner_authority = Address::new_unique();
        let inner_pda =
            ProgrammaticSigner::derive_address(program_id, &VERIFIER_ID, &inner_authority);
        let inner_msg =
            sample_execution_message(program_id, other_nonce, &inner_pda, &inner_authority, &[]);
        execute(program_id, vec![], vec![], &[], &inner_msg)
    };
    "nested execute"
)]
fn rejects_disallowed_self_invocation_in_execution_message(
    build_ix: fn(&Address, &Address, &Address) -> Instruction,
) {
    let program_id = Address::new_unique();
    let authority = Address::new_unique();
    let pda = ProgrammaticSigner::derive_address(&program_id, &VERIFIER_ID, &authority);
    let nonce_account = Address::new_unique();
    let other_nonce = Address::new_unique();

    let disallowed_ix = build_ix(&program_id, &pda, &other_nonce);
    let message = sample_execution_message(
        &program_id,
        &nonce_account,
        &pda,
        &authority,
        &[disallowed_ix],
    );
    assert_eq!(
        validate_execution_message(&program_id, &message),
        Err(ExecutionMessageValidationError::DisallowedSelfInvocation)
    );
}
