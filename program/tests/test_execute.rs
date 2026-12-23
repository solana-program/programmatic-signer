pub mod helpers;

use {
    helpers::{
        common::{
            ACCEPT_ANY_VERIFIER_ID, CLONED_ED25519_VERIFIER_ID, decode_state, init_mollusk,
            initialize_nonce_account,
        },
        execute_builder::{
            DEFAULT_TRANSFER_LAMPORTS, ExecuteBuilder, TestSignature, ed25519_signature,
            funded_account,
        },
        nonce_account_builder::NonceAccountBuilder,
    },
    mollusk_svm::result::Check,
    solana_account::Account,
    solana_address::Address,
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction as SolanaInstruction},
    solana_instruction_error::InstructionError,
    solana_keypair::Keypair,
    solana_message::{compiled_instruction::CompiledInstruction, v1},
    solana_program_error::ProgramError,
    solana_rent::Rent,
    solana_sha256_hasher::hash,
    solana_signer::Signer as _,
    solana_system_interface::{
        error::SystemError,
        instruction::{create_account, transfer},
    },
    spl_programmatic_signer_interface::{
        ID,
        error::Error,
        instruction::{Instruction, close_nonce, consume_nonce, initialize_nonce, withdraw_nonce},
        message::{cancellation_message, execution_message},
        pda::ProgrammaticSigner,
        schemes::ed25519,
        state::Nonce,
    },
    test_case::test_case,
};

#[test_case(|ix| { ix.data.pop(); }; "truncated")]
#[test_case(|ix| ix.data.push(0); "trailing byte")]
#[test_case(|ix| ix.data[1] = u8::MAX; "overrunning signatures length")]
#[test_case(|ix| {
    // Execute layout: [discriminator=3, sigs_len=1, account_index, verifier_index, sig_len (u16), ...]
    assert_eq!(ix.data[0], 3);
    assert_eq!(ix.data[1], 1);
    assert_eq!(&ix.data[4..6], &64u16.to_le_bytes());
    ix.data[4..6].copy_from_slice(&u16::MAX.to_le_bytes());
}; "overrunning signature length")]
fn rejects_malformed_execute_instruction_data(mutate: fn(&mut SolanaInstruction)) {
    ExecuteBuilder::default()
        .mutate_execute_ix(mutate)
        .check_err(ProgramError::InvalidInstructionData)
        .execute();
}

#[test_case(|msg| {
    msg.header.num_required_signatures = 0;
    msg.header.num_readonly_signed_accounts = 0;
}; "zero required signers")]
#[test_case(|msg| {
    let oob = u8::try_from(msg.account_keys.len()).unwrap();
    msg.instructions[1].accounts[0] = oob;
}; "out-of-bounds account index")]
#[test_case(|msg| {
    let oob = u8::try_from(msg.account_keys.len()).unwrap();
    msg.instructions[1].program_id_index = oob;
}; "out-of-bounds program index")]
fn rejects_message_that_fails_sanitization(mutate: fn(&mut v1::Message)) {
    ExecuteBuilder::default()
        .mutate_message(mutate)
        .check_err(Error::InvalidMessage)
        .execute();
}

#[test]
fn rejects_dropped_outer_account() {
    ExecuteBuilder::default()
        .mutate_execute_ix(|ix| {
            ix.accounts.pop();
        })
        .check_err(Error::InvalidMessage)
        .execute();
}

#[test]
fn rejects_duplicate_message_addresses() {
    ExecuteBuilder::default()
        .mutate_execute_ix(|ix| {
            // Insert before the trailing verifier account so the duplicate lands in the message
            let duplicate = ix.accounts[0].pubkey;
            let message_end = ix.accounts.len() - 1;
            ix.accounts
                .insert(message_end, AccountMeta::new_readonly(duplicate, false));
        })
        .check_err(Error::InvalidMessage)
        .execute();
}

#[test]
fn rejects_more_than_max_message_addresses() {
    ExecuteBuilder::default()
        .mutate_execute_ix(|ix| {
            // Insert before the trailing verifier account so the extras land in the message
            while ix.accounts.len() - 1 <= usize::from(v1::MAX_ADDRESSES) {
                let message_end = ix.accounts.len() - 1;
                ix.accounts.insert(
                    message_end,
                    AccountMeta::new_readonly(Address::new_unique(), false),
                );
            }
        })
        .check_err(Error::InvalidMessage)
        .execute();
}

#[test]
fn rejects_missing_consume_nonce() {
    ExecuteBuilder::default()
        .mutate_message(|msg| {
            msg.instructions.clear();
        })
        .check_err(Error::InvalidConsumeNonceInstruction)
        .execute();
}

#[test_case(|msg| {
    let sys_idx = msg
        .account_keys
        .iter()
        .position(|k| *k == solana_system_interface::program::id())
        .unwrap();
    msg.instructions[0].program_id_index = sys_idx as u8;
}; "wrong program")]
#[test_case(|msg| msg.instructions[0].data.clear(); "empty data")]
#[test_case(|msg| {
    msg.instructions[0].data = wincode::serialize(&Instruction::InitializeNonce).unwrap();
}; "wrong instruction")]
#[test_case(|msg| msg.instructions[0].data.push(0); "trailing bytes")]
#[test_case(|msg| msg.instructions[0].accounts.clear(); "no accounts")]
#[test_case(|msg| msg.instructions[0].accounts.truncate(1); "one account")]
#[test_case(|msg| msg.instructions[0].accounts.push(0); "three accounts")]
#[test_case(|msg| {
    msg.instructions[0].accounts[0] = msg.instructions[0].accounts[1];
}; "non-signer authority")]
#[test_case(|msg| {
    let readonly_idx = msg.account_keys.len().saturating_sub(1) as u8;
    msg.instructions[0].accounts[1] = readonly_idx;
}; "readonly nonce account")]
#[test_case(|msg| {
    // Invoking the nonce account as a program demotes it to read-only in v1 writability checks
    let nonce_idx = msg.instructions[0].accounts[1];
    msg.instructions.push(CompiledInstruction {
        program_id_index: nonce_idx,
        accounts: vec![],
        data: vec![],
    });
}; "nonce account invoked as program")]
fn rejects_invalid_consume_nonce_instruction(mutate: fn(&mut v1::Message)) {
    ExecuteBuilder::default()
        .mutate_message(mutate)
        .check_err(Error::InvalidConsumeNonceInstruction)
        .execute();
}

#[test_case(|signer, other_nonce| consume_nonce(&ID, signer, other_nonce); "nested consume")]
#[test_case(|_, other_nonce| {
    let inner_authority = Keypair::new();
    let inner_signer = ProgrammaticSigner::derive_address(
        &ID,
        &ed25519::VERIFIER_ID,
        &inner_authority.pubkey(),
    );
    let inner_msg = execution_message(
        &ID,
        other_nonce,
        &inner_signer,
        Hash::new_from_array([1; 32]),
        &[],
        &[inner_authority.pubkey()],
    )
    .unwrap();
    ed25519::sign_and_execute(&ID, &inner_msg, &[&inner_authority]).unwrap()
}; "nested execute")]
#[test_case(|_, _| SolanaInstruction::new_with_bytes(ID, &[], vec![]); "empty data")]
#[test_case(|_, _| SolanaInstruction::new_with_bytes(ID, &[255], vec![]); "unknown tag")]
fn rejects_disallowed_self_invocation_in_payload(
    build_ix: fn(&Address, &Address) -> SolanaInstruction,
) {
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let other_nonce = Address::new_unique();

    ExecuteBuilder::default()
        .authority(&authority)
        .payload_ix(build_ix(&programmatic_signer, &other_nonce))
        .check_err(Error::DisallowedSelfInvocation)
        .execute();
}

#[test]
fn rejects_disallowed_self_invocation_after_valid_instruction() {
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let recipient = Address::new_unique();
    let other_nonce = Address::new_unique();

    ExecuteBuilder::default()
        .authority(&authority)
        .payload_ixs(vec![
            transfer(&programmatic_signer, &recipient, 1_000_000),
            consume_nonce(&ID, &programmatic_signer, &other_nonce),
        ])
        .check_err(Error::DisallowedSelfInvocation)
        .execute();
}

#[test]
fn rejects_nonce_account_owned_by_another_program() {
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let mollusk = init_mollusk();
    let slot_hash = mollusk.sysvars.slot_hashes[0].hash;
    let (nonce_addr, nonce_acct) = NonceAccountBuilder::new()
        .key(Address::new_unique())
        .owner(Address::new_unique())
        .initialized(programmatic_signer, &slot_hash, 1)
        .build();

    ExecuteBuilder::default()
        .authority(&authority)
        .nonce_account(nonce_addr, nonce_acct)
        .check_err(ProgramError::IllegalOwner)
        .execute();
}

#[test_case(vec![1; Nonce::LEN.checked_sub(1).unwrap()]; "malformed")]
#[test_case(vec![0; Nonce::LEN]; "uninitialized")]
#[test_case(vec![2; Nonce::LEN]; "other discriminator")]
#[test_case({ let mut d = vec![1; Nonce::LEN]; d[0] = 0; d }; "zero tag with nonzero payload")]
fn rejects_invalid_nonce_account(data: Vec<u8>) {
    let (nonce_addr, nonce_acct) = NonceAccountBuilder::new()
        .key(Address::new_unique())
        .data(data)
        .build();

    ExecuteBuilder::default()
        .nonce_account(nonce_addr, nonce_acct)
        .expected_nonce(Hash::default())
        .check_err(Error::InvalidNonceAccount)
        .execute();
}

#[test]
fn rejects_wrong_nonce_authority() {
    let authority = Keypair::new();
    let wrong_stored_authority = Address::new_unique();
    let mollusk = init_mollusk();
    let (nonce_addr, nonce_acct) = initialize_nonce_account(&mollusk, &wrong_stored_authority);

    ExecuteBuilder::default()
        .authority(&authority)
        .nonce_account(nonce_addr, nonce_acct)
        .check_err(Error::AuthorityMismatch)
        .execute();
}

#[test]
fn rejects_replay_after_execution() {
    let authority = Keypair::new();
    let first = ExecuteBuilder::default().authority(&authority).execute();

    // Replaying the exact executed message fails immediately
    ExecuteBuilder::default()
        .authority(&authority)
        .nonce_account(first.nonce_address, first.nonce_account().clone())
        .message(first.message)
        .check_err(Error::NonceMismatch)
        .execute();
}

#[test]
fn validates_nonce_before_verifying_signatures() {
    ExecuteBuilder::default()
        .expected_nonce(Hash::new_from_array([99; 32]))
        .mutate_signatures(|_, sigs| {
            sigs[0].signature = [0u8; 64];
        })
        .check_err(Error::NonceMismatch)
        .execute();
}

#[test_case(|sigs| sigs[0].account_index = 2; "out of range")]
#[test_case(|sigs| sigs.push(sigs[0]); "duplicate")]
#[test_case(
    |sigs| sigs.push(TestSignature {
        account_index: 0,
        signature: [0u8; 64],
    });
    "already programmatic"
)]
fn rejects_invalid_signature_index(mutate: fn(&mut Vec<TestSignature>)) {
    ExecuteBuilder::default()
        .mutate_signatures(move |_, sigs| mutate(sigs))
        .check_err(Error::InvalidAccountIndex)
        .execute();
}

#[test]
fn propagates_ed25519_verification_errors() {
    // Corrupted signature bytes
    ExecuteBuilder::default()
        .mutate_signatures(|_, sigs| {
            sigs[0].signature[0] ^= 0xff;
        })
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();

    // Signature from an unrelated keypair
    let stranger = Keypair::new();
    ExecuteBuilder::default()
        .mutate_signatures(move |message, sigs| {
            sigs[0].signature = ed25519_signature(&stranger, message);
        })
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();

    // Mutating the serialized message after signing breaks signature verification
    ExecuteBuilder::default()
        .mutate_execute_ix(|ix| {
            let last = ix.data.last_mut().unwrap();
            *last ^= 1;
        })
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();

    // Swapping an outer account key without changing instruction data breaks signature verification
    let recipient = Address::new_unique();
    ExecuteBuilder::default()
        .recipient(recipient)
        .mutate_execute_ix(move |ix| {
            let meta = ix
                .accounts
                .iter_mut()
                .find(|meta| meta.pubkey == recipient)
                .unwrap();
            meta.pubkey = Address::new_unique();
        })
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();

    let alice = Keypair::new();
    let bob = Keypair::new();
    let alice_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &alice.pubkey());
    let bob_signer = ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &bob.pubkey());
    let recipient = Address::new_unique();
    let two_authority_transfer = || {
        ExecuteBuilder::default()
            .authority(&alice)
            .authority(&bob)
            .funded_account(bob_signer)
            .payload_ixs(vec![
                transfer(&alice_signer, &recipient, 1_000_000),
                transfer(&bob_signer, &recipient, 1_000_000),
            ])
            .check_err(ProgramError::MissingRequiredSignature)
    };

    // Swapping two authorities' valid signatures fails authority binding
    two_authority_transfer()
        .mutate_signatures(|_, sigs| {
            let first = sigs[0].signature;
            sigs[0].signature = sigs[1].signature;
            sigs[1].signature = first;
        })
        .execute();

    // Second authority failing verification fails the whole instruction
    two_authority_transfer()
        .mutate_signatures(|_, sigs| {
            sigs[1].signature = [0u8; 64];
        })
        .execute();
}

#[test]
fn rejects_forged_identity_key_signature() {
    // Non-strict Ed25519 verification accepts a forged signature for any message when the public
    // key is the identity point (`[1, 0, ...]`), the first 32 signature bytes are the base point,
    // and the last 32 bytes are `1`. This confirms we call `verify_strict`.
    let mut identity = [0u8; 32];
    identity[0] = 1;

    let mut forged = [0u8; 64];
    forged[..32].fill(102);
    forged[0] = 88;
    forged[32] = 1;

    ExecuteBuilder::default()
        .unsigned_authority(Address::from(identity))
        .mutate_signatures(move |_, sigs| {
            sigs.push(TestSignature {
                account_index: 1,
                signature: forged,
            });
        })
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();
}

#[test]
fn rejects_invalid_relay_signer_index() {
    // Out-of-range relay signer index
    ExecuteBuilder::default()
        .mutate_relay_signers(|relay| relay.push(2))
        .check_err(Error::InvalidAccountIndex)
        .execute();

    // Duplicate relay signer index
    let authority = Keypair::new();
    ExecuteBuilder::default()
        .authority(&authority)
        .relay_signer(authority.pubkey())
        .mutate_relay_signers(|relay| relay.push(relay[0]))
        .check_err(Error::InvalidAccountIndex)
        .execute();
}

#[test]
fn rejects_relay_signer_without_outer_signature() {
    // Message-verified authority listed in `relay_signers` without signing the outer tx
    ExecuteBuilder::default()
        .mutate_relay_signers(|relay| relay.push(1))
        .mutate_execute_ix(|ix| ix.accounts[1].is_signer = false)
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();

    // Promoted programmatic signer PDA listed in `relay_signers` without outer signer privilege
    ExecuteBuilder::default()
        .mutate_relay_signers(|relay| relay.push(0))
        .mutate_execute_ix(|ix| ix.accounts[0].is_signer = false)
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();

    // Payload relay signer listed in `relay_signers` without signing the outer tx
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let new_account = Address::new_unique();
    ExecuteBuilder::default()
        .authority(&authority)
        .payload_ix(create_account(
            &programmatic_signer,
            &new_account,
            2_000_000,
            64,
            &ID,
        ))
        .relay_signer(new_account)
        .outer_signer(new_account, false)
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();

    // Empty-payload `ConsumeNonce` where the EOA is the sole required signer and no inner CPI runs
    // (proves `verify_signers` checks outer `is_signer()` rather than relying on runtime CPI checks)
    let mollusk = init_mollusk();
    let eoa_nonce_authority = Address::new_unique();
    let (nonce_address, nonce_account) = initialize_nonce_account(&mollusk, &eoa_nonce_authority);
    let expected_nonce = decode_state(&nonce_account).nonce;
    let message = execution_message(
        &ID,
        &nonce_address,
        &eoa_nonce_authority,
        expected_nonce,
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(message.header.num_required_signatures, 1);

    ExecuteBuilder::default()
        .nonce_account(nonce_address, nonce_account.clone())
        .message(message.clone())
        .relay_signer(eoa_nonce_authority)
        .outer_signer(eoa_nonce_authority, false)
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();

    // Same message succeeds when the outer signer flag is set
    ExecuteBuilder::default()
        .nonce_account(nonce_address, nonce_account)
        .message(message)
        .relay_signer(eoa_nonce_authority)
        .execute();
}

#[test]
fn rejects_missing_relay_signer() {
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let new_account = Address::new_unique();

    ExecuteBuilder::default()
        .authority(&authority)
        .payload_ix(create_account(
            &programmatic_signer,
            &new_account,
            2_000_000,
            64,
            &ID,
        ))
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();
}

#[test]
fn rejects_relay_signer_backing_programmatic_signer_without_message_signature() {
    // Authority signs the outer tx as a relay signer, but provides no message signature so its
    // programmatic signer remains unverified
    let authority = Address::new_unique();
    ExecuteBuilder::default()
        .unsigned_authority(authority)
        .relay_signer(authority)
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();
}

#[test]
fn rejects_cross_authority_programmatic_signer_spoofing() {
    let alice = Keypair::new();
    let bob = Keypair::new();
    let bob_signer = ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &bob.pubkey());
    let recipient = Address::new_unique();

    // Alice signs the message, but payload tries to spend Bob's programmatic signer
    ExecuteBuilder::default()
        .authority(&alice)
        .funded_account(bob_signer)
        .payload_ix(transfer(&bob_signer, &recipient, 1_000_000))
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();
}

#[test_case(
    |authority| Address::derive_program_address(
        &[ProgrammaticSigner::SEED_PREFIX, Address::new_unique().as_ref(), authority.as_ref()],
        &ID,
    ).unwrap().0;
    "other verifier"
)]
#[test_case(
    |authority| Address::derive_program_address(
        &[ProgrammaticSigner::SEED_PREFIX, authority.as_ref()],
        &ID,
    ).unwrap().0;
    "missing verifier seed"
)]
fn rejects_pda_derived_without_ed25519_verifier(derive_pda: fn(&Address) -> Address) {
    // An Ed25519 authority signature only promotes the PDA derived under the Ed25519 verifier.
    let authority = Keypair::new();
    let other_pda = derive_pda(&authority.pubkey());

    ExecuteBuilder::default()
        .authority(&authority)
        .nonce_authority(other_pda)
        .funded_account(other_pda)
        .payload_ixs(vec![])
        .check_err(Error::MissingProgrammaticSigner)
        .execute();
}

#[test]
fn rejects_missing_cosigner_message_signature() {
    let authority = Keypair::new();
    let cosigner = Address::new_unique();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let recipient = Address::new_unique();

    ExecuteBuilder::default()
        .unsigned_authority(cosigner)
        .authority(&authority)
        .nonce_authority(programmatic_signer)
        .funded_account(programmatic_signer)
        .payload_ix(transfer(&programmatic_signer, &recipient, 1_000_000))
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();
}

#[test]
fn rejects_message_only_nonce_authority() {
    // Nonce authority signs the message (and even the outer tx) without being in `relay_signers`,
    // so it cannot sign CPIs and cannot consume the nonce
    let authority = Keypair::new();
    ExecuteBuilder::default()
        .authority(&authority)
        .nonce_authority(authority.pubkey())
        .outer_signer(authority.pubkey(), true)
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();
}

#[test]
fn rejects_readonly_nonce_account_on_outer_instruction() {
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let mollusk = init_mollusk();
    let (nonce_addr, nonce_acct) = initialize_nonce_account(&mollusk, &programmatic_signer);

    ExecuteBuilder::default()
        .authority(&authority)
        .nonce_account(nonce_addr, nonce_acct)
        .outer_writable(nonce_addr, false)
        .check(Check::instruction_err(
            InstructionError::ReadonlyDataModified,
        ))
        .execute();
}

#[test]
fn rejects_readonly_message_writable_account() {
    let recipient = Address::new_unique();
    ExecuteBuilder::default()
        .recipient(recipient)
        .outer_writable(recipient, false)
        .check(Check::instruction_err(
            InstructionError::PrivilegeEscalation,
        ))
        .execute();
}

#[test]
fn downgrades_extra_writable_privilege_for_message_cpi() {
    let recipient = Address::new_unique();
    ExecuteBuilder::default()
        .recipient(recipient)
        .mutate_message(move |msg| {
            let recipient_idx = msg
                .account_keys
                .iter()
                .position(|k| *k == recipient)
                .unwrap();
            let first_readonly = msg
                .account_keys
                .len()
                .checked_sub(usize::from(msg.header.num_readonly_unsigned_accounts))
                .unwrap();
            assert_eq!(recipient_idx.checked_add(1).unwrap(), first_readonly);
            msg.header.num_readonly_unsigned_accounts = msg
                .header
                .num_readonly_unsigned_accounts
                .checked_add(1)
                .unwrap();
        })
        .outer_writable(recipient, true)
        .check(Check::instruction_err(
            InstructionError::ReadonlyLamportChange,
        ))
        .execute();
}

#[test]
fn downgrades_extra_signer_privilege_for_message_cpi() {
    let authority = Keypair::new();
    let extra_eoa = Address::new_unique();
    let recipient = Address::new_unique();

    let mut transfer_ix = transfer(&extra_eoa, &recipient, 1_000_000);
    transfer_ix.accounts[0].is_signer = false;

    ExecuteBuilder::default()
        .authority(&authority)
        .funded_account(extra_eoa)
        .payload_ix(transfer_ix)
        .outer_signer(extra_eoa, true)
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();
}

#[test]
fn rejects_message_only_authority_as_payload_cpi_signer() {
    let authority = Keypair::new();
    let recipient = Address::new_unique();

    // Authority is a required message signer and signs the outer tx, but is not in `relay_signers`
    // so it must not become a CPI signer
    ExecuteBuilder::default()
        .authority(&authority)
        .funded_account(authority.pubkey())
        .payload_ix(transfer(&authority.pubkey(), &recipient, 1_000_000))
        .outer_signer(authority.pubkey(), true)
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();
}

#[test]
fn rolls_back_nonce_when_payload_instruction_fails() {
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let recipient = Address::new_unique();
    let full_balance = funded_account().lamports;

    // First transfer debits 1M lamports so the second fails only after transfer 1 runs, proving both
    // transfers and the nonce advance roll back
    let result = ExecuteBuilder::default()
        .authority(&authority)
        .payload_ixs(vec![
            transfer(&programmatic_signer, &recipient, 1_000_000),
            transfer(&programmatic_signer, &recipient, full_balance),
        ])
        .check_err(SystemError::ResultWithNegativeLamports)
        .execute();

    assert_eq!(
        decode_state(result.nonce_account()).nonce,
        result.message.lifetime_specifier
    );
    assert_eq!(result.account(&recipient).lamports, 0);
}

#[test]
fn rejects_self_cpi_reinitializing_active_nonce_account() {
    let mollusk = init_mollusk();
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let (nonce_addr, nonce_acct) = initialize_nonce_account(&mollusk, &programmatic_signer);

    ExecuteBuilder::default()
        .authority(&authority)
        .nonce_account(nonce_addr, nonce_acct)
        .payload_ix(initialize_nonce(&ID, &nonce_addr, &programmatic_signer))
        .check_err(ProgramError::AccountAlreadyInitialized)
        .execute();
}

#[test]
fn executes_single_authority_transfer_and_advances_nonce() {
    let result = ExecuteBuilder::default().execute();

    assert_eq!(
        result.account(&result.recipient).lamports,
        DEFAULT_TRANSFER_LAMPORTS
    );
    assert_eq!(
        result.account(&result.programmatic_signer).lamports,
        funded_account()
            .lamports
            .checked_sub(DEFAULT_TRANSFER_LAMPORTS)
            .unwrap()
    );

    let updated = decode_state(result.nonce_account());
    assert_ne!(updated.nonce, result.message.lifetime_specifier);
}

#[test]
fn cancels_programmatic_signer_nonce_with_salted_cancellation_message() {
    let mollusk = init_mollusk();
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let (nonce_addr, nonce_acct) = initialize_nonce_account(&mollusk, &programmatic_signer);
    let initial_nonce = decode_state(&nonce_acct).nonce;

    let cancel_msg = cancellation_message(
        &ID,
        &nonce_addr,
        &programmatic_signer,
        initial_nonce,
        Hash::new_from_array([7; 32]),
        &[authority.pubkey()],
    )
    .unwrap();

    let result = ExecuteBuilder::default()
        .authority(&authority)
        .nonce_account(nonce_addr, nonce_acct)
        .message(cancel_msg)
        .execute();

    assert_ne!(decode_state(result.nonce_account()).nonce, initial_nonce);
}

#[test]
fn executes_multi_authority_transfers_atomically() {
    let alice = Keypair::new();
    let bob = Keypair::new();
    let alice_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &alice.pubkey());
    let bob_signer = ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &bob.pubkey());
    let recipient = Address::new_unique();

    let result = ExecuteBuilder::default()
        .authority(&alice)
        .authority(&bob)
        .funded_account(bob_signer)
        .payload_ixs(vec![
            transfer(&alice_signer, &recipient, 1_000_000),
            transfer(&bob_signer, &recipient, 2_500_000),
        ])
        .execute();

    assert_eq!(result.account(&recipient).lamports, 3_500_000);
}

#[test]
fn executes_multi_authority_transfers_via_sign_and_execute() {
    // End-to-end check that the public `ed25519::sign_and_execute` helper produces an instruction
    // accepted by the on-chain program.
    let mollusk = init_mollusk();
    let alice = Keypair::new();
    let bob = Keypair::new();
    let alice_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &alice.pubkey());
    let bob_signer = ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &bob.pubkey());
    let recipient = Address::new_unique();
    let (nonce_address, nonce_account) = initialize_nonce_account(&mollusk, &alice_signer);
    let expected_nonce = decode_state(&nonce_account).nonce;

    let message = execution_message(
        &ID,
        &nonce_address,
        &alice_signer,
        expected_nonce,
        &[
            transfer(&alice_signer, &recipient, 1_000_000),
            transfer(&bob_signer, &recipient, 2_500_000),
        ],
        &[alice.pubkey(), bob.pubkey()],
    )
    .unwrap();
    let ix = ed25519::sign_and_execute(&ID, &message, &[&bob, &alice]).unwrap();

    let accounts = vec![
        (alice_signer, funded_account()),
        (bob_signer, funded_account()),
        (alice.pubkey(), Account::default()),
        (bob.pubkey(), Account::default()),
        (nonce_address, nonce_account),
        (recipient, Account::default()),
        (
            ID,
            mollusk_svm::program::create_program_account_loader_v3(&ID),
        ),
        (
            ed25519::VERIFIER_ID,
            mollusk_svm::program::create_program_account_loader_v3(&ed25519::VERIFIER_ID),
        ),
        mollusk_svm::program::keyed_account_for_system_program(),
    ];
    let result = mollusk.process_and_validate_instruction(&ix, &accounts, &[Check::success()]);
    assert_eq!(result.get_account(&recipient).unwrap().lamports, 3_500_000);
    assert_ne!(
        decode_state(result.get_account(&nonce_address).unwrap()).nonce,
        expected_nonce
    );
}

#[test]
fn executes_single_cpi_with_multiple_programmatic_signers() {
    let alice = Keypair::new();
    let bob = Keypair::new();
    let alice_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &alice.pubkey());
    let bob_signer = ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &bob.pubkey());
    let rent = Rent::default().minimum_balance(64);

    // Single CPI requiring both programmatic signers as PDA signers, with reversed signature order
    let result = ExecuteBuilder::default()
        .authority(&alice)
        .authority(&bob)
        .payload_ix(create_account(&alice_signer, &bob_signer, rent, 64, &ID))
        .mutate_signatures(|_, sigs| sigs.reverse())
        .execute();

    let created = result.account(&bob_signer);
    assert_eq!(created.owner, ID);
    assert_eq!(created.data.len(), 64);
    assert_eq!(created.lamports, rent);
}

#[test]
fn executes_with_max_required_signers() {
    // 6 authorities + 6 derived programmatic signers = 12 required signers (`v1::MAX_SIGNATURES`),
    // exercising the maximum signer count through index 11.
    let authorities: Vec<Keypair> = (0..6).map(|_| Keypair::new()).collect();
    let recipient = Address::new_unique();

    let mut builder = ExecuteBuilder::default();
    for authority in &authorities {
        let pda =
            ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
        builder = builder
            .authority(authority)
            .funded_account(pda)
            .payload_ix(transfer(&pda, &recipient, 1_000_000));
    }
    let result = builder.execute();

    assert_eq!(
        result.message.header.num_required_signatures,
        v1::MAX_SIGNATURES
    );
    assert_eq!(result.account(&recipient).lamports, 6_000_000);
}

#[test]
fn verifies_authority_as_both_programmatic_and_relay_signer() {
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let recipient = Address::new_unique();

    let result = ExecuteBuilder::default()
        .authority(&authority)
        .nonce_authority(authority.pubkey())
        .funded_account(authority.pubkey())
        .payload_ixs(vec![
            transfer(&authority.pubkey(), &recipient, 1_000_000),
            transfer(&programmatic_signer, &recipient, 2_000_000),
        ])
        .relay_signer(authority.pubkey())
        .execute();

    assert_eq!(result.account(&recipient).lamports, 3_000_000);
}

#[test]
fn rejects_cosigner_signature_without_programmatic_signer() {
    // The relayer chooses each signature's verifier, so a co-signer whose programmatic signer is
    // not in the message isn't bound to any verifier and could be forged. Its signature is
    // rejected even though it is valid.
    let cosigner = Keypair::new();
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let recipient = Address::new_unique();

    ExecuteBuilder::default()
        .authority(&cosigner)
        .authority(&authority)
        .nonce_authority(programmatic_signer)
        .funded_account(programmatic_signer)
        .payload_ix(transfer(&programmatic_signer, &recipient, 1_000_000))
        .check_err(Error::MissingProgrammaticSigner)
        .execute();
}

#[test]
fn allows_relay_cosigner_before_programmatic_authority() {
    let cosigner = Keypair::new();
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let recipient = Address::new_unique();

    // A co-signer without a programmatic signer approves by signing the outer transaction instead
    let result = ExecuteBuilder::default()
        .unsigned_authority(cosigner.pubkey())
        .relay_signer(cosigner.pubkey())
        .authority(&authority)
        .nonce_authority(programmatic_signer)
        .funded_account(programmatic_signer)
        .payload_ix(transfer(&programmatic_signer, &recipient, 1_000_000))
        .execute();

    assert_eq!(result.account(&recipient).lamports, 1_000_000);
}

#[test]
fn forwards_relay_signer_for_create_account_with_fresh_keypair() {
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let new_account = Address::new_unique();

    let result = ExecuteBuilder::default()
        .authority(&authority)
        .payload_ix(create_account(
            &programmatic_signer,
            &new_account,
            2_000_000,
            64,
            &ID,
        ))
        .relay_signer(new_account)
        .execute();

    let created = result.account(&new_account);
    assert_eq!(created.lamports, 2_000_000);
    assert_eq!(created.data.len(), 64);
    assert_eq!(created.owner, ID);
}

#[test]
fn allows_multiple_writable_authorities_as_payload_recipients() {
    let alice = Keypair::new();
    let bob = Keypair::new();
    let alice_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &alice.pubkey());
    let bob_signer = ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &bob.pubkey());

    let result = ExecuteBuilder::default()
        .authority(&alice)
        .authority(&bob)
        .funded_account(bob_signer)
        .payload_ixs(vec![
            transfer(&alice_signer, &alice.pubkey(), 1_000_000),
            transfer(&bob_signer, &bob.pubkey(), 2_000_000),
        ])
        .execute();

    assert_eq!(result.account(&alice.pubkey()).lamports, 1_000_000);
    assert_eq!(result.account(&bob.pubkey()).lamports, 2_000_000);
}

#[test]
fn accepts_duplicate_instruction_account_indices() {
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());

    let result = ExecuteBuilder::default()
        .authority(&authority)
        .payload_ix(transfer(
            &programmatic_signer,
            &programmatic_signer,
            1_000_000,
        ))
        .execute();

    assert_eq!(
        result.account(&programmatic_signer).lamports,
        funded_account().lamports
    );
}

#[test]
fn accepts_eoa_nonce_authority_absent_from_payload_and_as_payload_nonsigner() {
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let eoa_nonce_authority = Address::new_unique();
    let recipient = Address::new_unique();

    let res_absent = ExecuteBuilder::default()
        .authority(&authority)
        .nonce_authority(eoa_nonce_authority)
        .payload_ix(transfer(&programmatic_signer, &recipient, 1_000_000))
        .relay_signer(eoa_nonce_authority)
        .execute();
    assert_eq!(res_absent.account(&recipient).lamports, 1_000_000);

    let res_recipient = ExecuteBuilder::default()
        .authority(&authority)
        .nonce_authority(eoa_nonce_authority)
        .payload_ix(transfer(
            &programmatic_signer,
            &eoa_nonce_authority,
            1_500_000,
        ))
        .relay_signer(eoa_nonce_authority)
        .execute();
    assert_eq!(
        res_recipient.account(&eoa_nonce_authority).lamports,
        1_500_000
    );
}

#[test]
fn allows_self_cpi_to_initialize_other_nonce_account() {
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let (fresh_addr, fresh_acct) = NonceAccountBuilder::new()
        .key(Address::new_unique())
        .build();

    let init_res = ExecuteBuilder::default()
        .authority(&authority)
        .account(fresh_addr, fresh_acct)
        .payload_ix(initialize_nonce(&ID, &fresh_addr, &programmatic_signer))
        .execute();
    let fresh_state = decode_state(init_res.account(&fresh_addr));
    assert_eq!(fresh_state.authority, programmatic_signer);
}

#[test]
fn allows_self_cpi_withdraw_and_close_on_active_nonce_account() {
    let mollusk = init_mollusk();
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let destination = Address::new_unique();

    let (nonce_addr, mut nonce_acct) = initialize_nonce_account(&mollusk, &programmatic_signer);
    let init_slot = u64::from(decode_state(&nonce_acct).initialize_slot);
    let extra_lamports = 1_000_000;
    nonce_acct.lamports = nonce_acct.lamports.checked_add(extra_lamports).unwrap();

    // 1. Partial WithdrawNonce on the active nonce account succeeds and advances the nonce
    let withdraw_res = ExecuteBuilder::default()
        .authority(&authority)
        .nonce_account(nonce_addr, nonce_acct)
        .payload_ix(withdraw_nonce(
            &ID,
            &programmatic_signer,
            &nonce_addr,
            &destination,
            extra_lamports,
        ))
        .execute();
    assert_eq!(withdraw_res.account(&destination).lamports, extra_lamports);
    assert_ne!(
        decode_state(withdraw_res.nonce_account()).nonce,
        withdraw_res.message.lifetime_specifier,
    );

    // 2. CloseNonce in the same slot as initialization fails and rolls back the nonce advance
    let pre_close_nonce = decode_state(withdraw_res.nonce_account()).nonce;
    let same_slot_res = ExecuteBuilder::default()
        .slot(init_slot)
        .authority(&authority)
        .nonce_account(nonce_addr, withdraw_res.nonce_account().clone())
        .payload_ix(close_nonce(
            &ID,
            &programmatic_signer,
            &nonce_addr,
            &destination,
        ))
        .check_err(Error::CloseSameSlot)
        .execute();
    assert_eq!(
        decode_state(same_slot_res.nonce_account()).nonce,
        pre_close_nonce,
    );

    // 3. CloseNonce in a later slot closes the active nonce account cleanly
    let expected_closed_lamports = withdraw_res.nonce_account().lamports;
    let close_res = ExecuteBuilder::default()
        .slot(init_slot.checked_add(1).unwrap())
        .authority(&authority)
        .nonce_account(nonce_addr, withdraw_res.nonce_account().clone())
        .payload_ix(close_nonce(
            &ID,
            &programmatic_signer,
            &nonce_addr,
            &destination,
        ))
        .execute();
    assert_eq!(
        close_res.account(&destination).lamports,
        expected_closed_lamports,
    );
    assert_eq!(close_res.nonce_account().lamports, 0);
    assert!(close_res.nonce_account().data.is_empty());
    assert_eq!(
        close_res.nonce_account().owner,
        solana_system_interface::program::id(),
    );
}

#[test]
fn executes_create_account_then_initialize_nonce_in_same_batch() {
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let fresh_addr = Address::new_unique();
    let rent = Rent::default().minimum_balance(Nonce::LEN);

    // Verifies per-CPI `CpiAccount` rebuild sees `owner` and `data_len` updated by the first CPI
    let result = ExecuteBuilder::default()
        .authority(&authority)
        .payload_ixs(vec![
            create_account(
                &programmatic_signer,
                &fresh_addr,
                rent,
                Nonce::LEN as u64,
                &ID,
            ),
            initialize_nonce(&ID, &fresh_addr, &programmatic_signer),
        ])
        .relay_signer(fresh_addr)
        .execute();

    let fresh_state = decode_state(result.account(&fresh_addr));
    assert_eq!(fresh_state.authority, programmatic_signer);
}

#[test]
fn executes_wide_multi_instruction_batch_within_default_heap() {
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let recipient = Address::new_unique();
    let filler = Address::new_unique();

    // 24 CPIs x 30 account metas = 720 occurrences (>40 KB if CpiAccount leaked per CPI)
    let mut wide_transfer = transfer(&programmatic_signer, &recipient, 100_000);
    wide_transfer
        .accounts
        .extend((0..28).map(|_| AccountMeta::new_readonly(filler, false)));
    let payload_ixs = vec![wide_transfer; 24];

    let result = ExecuteBuilder::default()
        .authority(&authority)
        .payload_ixs(payload_ixs)
        .execute();

    assert_eq!(result.account(&recipient).lamports, 2_400_000);
}

#[test]
fn executes_presigned_chain_and_cancellation_invalidates_successor() {
    let mollusk = init_mollusk();
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let eoa_nonce_authority = Address::new_unique();
    let recipient_1 = Address::new_unique();
    let recipient_2 = Address::new_unique();

    let (nonce_address, nonce_account_0) = initialize_nonce_account(&mollusk, &eoa_nonce_authority);
    let nonce_0 = decode_state(&nonce_account_0);

    // Pre-build M1 against nonce_0
    let msg_1 = execution_message(
        &ID,
        &nonce_address,
        &eoa_nonce_authority,
        nonce_0.nonce,
        &[transfer(&programmatic_signer, &recipient_1, 1_000_000)],
        &[authority.pubkey()],
    )
    .unwrap();
    let message_hash_1 = hash(&msg_1.serialize());
    let expected_nonce_1 =
        Nonce::derive_execute_nonce(&ID, &nonce_address, &nonce_0.nonce, &message_hash_1);

    // Pre-build M2 offline against expected_nonce_1 (before M1 ever lands)
    let msg_2 = execution_message(
        &ID,
        &nonce_address,
        &eoa_nonce_authority,
        expected_nonce_1,
        &[transfer(&programmatic_signer, &recipient_2, 2_000_000)],
        &[authority.pubkey()],
    )
    .unwrap();

    // 1. M2 cannot execute before M1
    ExecuteBuilder::default()
        .authority(&authority)
        .nonce_account(nonce_address, nonce_account_0.clone())
        .message(msg_2.clone())
        .relay_signer(eoa_nonce_authority)
        .check_err(Error::NonceMismatch)
        .execute();

    // 2. Canceling nonce_0 with a salted cancellation produces a different commitment and
    //    invalidates both M1 and M2
    let cancel_msg = cancellation_message(
        &ID,
        &nonce_address,
        &eoa_nonce_authority,
        nonce_0.nonce,
        Hash::new_from_array([7; 32]),
        &[],
    )
    .unwrap();
    let cancel_res = ExecuteBuilder::default()
        .nonce_account(nonce_address, nonce_account_0.clone())
        .message(cancel_msg)
        .relay_signer(eoa_nonce_authority)
        .execute();
    ExecuteBuilder::default()
        .authority(&authority)
        .nonce_account(nonce_address, cancel_res.nonce_account().clone())
        .message(msg_1.clone())
        .relay_signer(eoa_nonce_authority)
        .check_err(Error::NonceMismatch)
        .execute();
    ExecuteBuilder::default()
        .authority(&authority)
        .nonce_account(nonce_address, cancel_res.nonce_account().clone())
        .message(msg_2.clone())
        .relay_signer(eoa_nonce_authority)
        .check_err(Error::NonceMismatch)
        .execute();

    // 3. Running M1 then M2 in order succeeds
    let res_1 = ExecuteBuilder::default()
        .authority(&authority)
        .nonce_account(nonce_address, nonce_account_0)
        .message(msg_1)
        .relay_signer(eoa_nonce_authority)
        .execute();
    assert_eq!(decode_state(res_1.nonce_account()).nonce, expected_nonce_1);
    assert_eq!(res_1.account(&recipient_1).lamports, 1_000_000);

    let res_2 = ExecuteBuilder::default()
        .authority(&authority)
        .nonce_account(nonce_address, res_1.nonce_account().clone())
        .message(msg_2)
        .relay_signer(eoa_nonce_authority)
        .execute();
    assert_eq!(res_2.account(&recipient_2).lamports, 2_000_000);
}

#[test]
fn rejects_out_of_range_verifier_index() {
    ExecuteBuilder::default()
        .mutate_execute_ix(|ix| {
            // Execute layout: [discriminator=3, sigs_len=1, account_index, verifier_index, ...]
            assert_eq!(ix.data[3], 0);
            ix.data[3] = 1;
        })
        .check_err(Error::InvalidAccountIndex)
        .execute();
}

#[test]
fn rejects_programmatic_signer_program_as_verifier() {
    ExecuteBuilder::default()
        .mutate_execute_ix(|ix| {
            let verifier = ix.accounts.last_mut().unwrap();
            assert_eq!(verifier.pubkey, ed25519::VERIFIER_ID);
            verifier.pubkey = ID;
        })
        .check_err(ProgramError::IncorrectProgramId)
        .execute();
}

#[test]
fn other_verifier_only_promotes_its_own_programmatic_signer() {
    // The same Ed25519 code deployed under another program ID accepts the signature and promotes
    // the PDA derived under that program ID
    let authority = Keypair::new();
    let result = ExecuteBuilder::default()
        .authority(&authority)
        .verifier(CLONED_ED25519_VERIFIER_ID)
        .execute();
    assert_eq!(
        result.programmatic_signer,
        ProgrammaticSigner::derive_address(&ID, &CLONED_ED25519_VERIFIER_ID, &authority.pubkey())
    );

    // It cannot promote the PDA derived under the Ed25519 verifier
    let ed25519_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let recipient = Address::new_unique();
    ExecuteBuilder::default()
        .authority(&authority)
        .verifier(CLONED_ED25519_VERIFIER_ID)
        .nonce_authority(ed25519_signer)
        .funded_account(ed25519_signer)
        .payload_ix(transfer(&ed25519_signer, &recipient, 1_000_000))
        .check_err(Error::MissingProgrammaticSigner)
        .execute();
}

/// Replaces every authority signature with zeros, so only a verifier that accepts anything can
/// pass it.
fn forge_signatures(_: &v1::Message, signatures: &mut Vec<TestSignature>) {
    for signature in signatures {
        signature.signature = [0; 64];
    }
}

#[test]
fn hostile_verifier_only_promotes_its_own_programmatic_signer() {
    // A verifier that accepts anything can forge approval, but only for programmatic signers
    // derived under its own program ID. Nobody holds assets there unless they chose that verifier.
    let authority = Keypair::new();
    let result = ExecuteBuilder::default()
        .authority(&authority)
        .verifier(ACCEPT_ANY_VERIFIER_ID)
        .mutate_signatures(forge_signatures)
        .execute();
    assert_eq!(
        result.programmatic_signer,
        ProgrammaticSigner::derive_address(&ID, &ACCEPT_ANY_VERIFIER_ID, &authority.pubkey())
    );
    assert_eq!(
        result.account(&result.recipient).lamports,
        DEFAULT_TRANSFER_LAMPORTS
    );
}

#[test]
fn hostile_verifier_cannot_promote_ed25519_programmatic_signer() {
    // The forged signature is accepted, but it only binds the PDA derived under the hostile
    // verifier, which is not in the message
    let authority = Keypair::new();
    let ed25519_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let recipient = Address::new_unique();
    ExecuteBuilder::default()
        .authority(&authority)
        .verifier(ACCEPT_ANY_VERIFIER_ID)
        .nonce_authority(ed25519_signer)
        .funded_account(ed25519_signer)
        .payload_ix(transfer(&ed25519_signer, &recipient, 1_000_000))
        .mutate_signatures(forge_signatures)
        .check_err(Error::MissingProgrammaticSigner)
        .execute();
}

#[test]
fn hostile_verifier_cannot_fill_cosigner_slot() {
    // The co-signer has no programmatic signer under the hostile verifier, so its forged
    // signature is rejected even though the authority's is accepted
    let cosigner = Keypair::new();
    let authority = Keypair::new();
    let programmatic_signer =
        ProgrammaticSigner::derive_address(&ID, &ACCEPT_ANY_VERIFIER_ID, &authority.pubkey());
    let recipient = Address::new_unique();
    ExecuteBuilder::default()
        .authority(&authority)
        .authority(&cosigner)
        .verifier(ACCEPT_ANY_VERIFIER_ID)
        .nonce_authority(programmatic_signer)
        .funded_account(programmatic_signer)
        .payload_ix(transfer(&programmatic_signer, &recipient, 1_000_000))
        .mutate_signatures(forge_signatures)
        .check_err(Error::MissingProgrammaticSigner)
        .execute();
}

#[test]
fn hostile_verifier_cannot_make_message_signer_nonce_authority() {
    // The forged signature promotes the authority's programmatic signer, but the nonce authority
    // is the authority's own key. That key is only verified as a message signer, which Execute
    // can't sign CPIs for, so it can't be the nonce authority
    let authority = Keypair::new();
    ExecuteBuilder::default()
        .authority(&authority)
        .verifier(ACCEPT_ANY_VERIFIER_ID)
        .nonce_authority(authority.pubkey())
        .mutate_signatures(forge_signatures)
        .check_err(ProgramError::MissingRequiredSignature)
        .execute();
}

#[test]
fn rejects_unbound_verifier_without_invoking_it() {
    // Swapping the verifier to an unrelated executable program (the System Program) that no
    // programmatic signer in the message commits to must fail with MissingProgrammaticSigner
    // before any CPI is attempted — not with the unrelated program's error.
    let authority = Keypair::new();
    let ed25519_signer =
        ProgrammaticSigner::derive_address(&ID, &ed25519::VERIFIER_ID, &authority.pubkey());
    let recipient = Address::new_unique();
    ExecuteBuilder::default()
        .authority(&authority)
        .nonce_authority(ed25519_signer)
        .funded_account(ed25519_signer)
        .payload_ix(transfer(&ed25519_signer, &recipient, 1_000_000))
        .mutate_execute_ix(|ix| {
            let verifier = ix.accounts.last_mut().unwrap();
            assert_eq!(verifier.pubkey, ed25519::VERIFIER_ID);
            verifier.pubkey = solana_system_interface::program::ID;
        })
        .check_err(Error::MissingProgrammaticSigner)
        .execute();
}

#[test]
fn unbound_verifier_skips_verification_cpi() {
    // A valid signature targeting a verifier with no matching programmatic signer in the message
    // must fail before invoking the verifier CPI, avoiding signature-verification compute costs.
    let authority = Keypair::new();
    let other_pda =
        ProgrammaticSigner::derive_address(&ID, &CLONED_ED25519_VERIFIER_ID, &authority.pubkey());
    let result = ExecuteBuilder::default()
        .authority(&authority)
        .nonce_authority(other_pda)
        .funded_account(other_pda)
        .payload_ixs(vec![])
        .check_err(Error::MissingProgrammaticSigner)
        .execute();
    let cu = result.compute_units_consumed();
    assert!(
        cu < 5_000,
        "expected MissingProgrammaticSigner before verifier CPI (<5,000 CU), got {cu} CU"
    );
}
