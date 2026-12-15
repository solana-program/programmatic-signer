mod helpers;

use {
    helpers::{
        Ledger, MAX_TRANSACTION_CU, assert_fails, expected_identity_data, funded, grow_identity,
        init_mollusk, keypair, register_identity, registration,
    },
    solana_account::Account,
    solana_address::Address,
    solana_hash::Hash,
    solana_instruction::{AccountMeta, Instruction},
    solana_message::v1,
    solana_program_error::ProgramError,
    solana_rent::Rent,
    spl_mldsa44_programmatic_signer_interface::{
        ID,
        instruction::IdentityInstruction,
        pda::IdentityAccount,
        state::{IDENTITY_LEN, Identity},
    },
};

#[test]
fn registers_identity_in_one_transaction() {
    let mollusk = init_mollusk();
    let mut ledger = Ledger::new(&mollusk);
    let (_, public_key) = keypair(1);
    let (identity, compute_units) = ledger.register(&mollusk, &public_key, 3);

    // Byte for byte what an offchain preparation of the key produces
    let account = ledger.account(&identity);
    assert_eq!(account.owner, ID);
    assert_eq!(account.data, expected_identity_data(&public_key));
    assert_eq!(
        account.lamports,
        Rent::default().minimum_balance(IDENTITY_LEN)
    );
    assert_eq!(
        Identity::view(&account.data).unwrap().public_key,
        &public_key
    );

    // The three instructions fit in one transaction
    let total: u64 = compute_units.iter().sum();
    let payer = Address::new_unique();
    let transaction_size = v1::Message::try_compile_with_config(
        &payer,
        &registration(&payer, &public_key),
        Hash::default(),
        v1::TransactionConfig::default(),
    )
    .unwrap()
    .serialize()
    .len()
    .checked_add(64)
    .unwrap();
    println!(
        "\nregistration CU per instruction: {compute_units:?}, total {total}; transaction \
         {transaction_size} bytes"
    );
    assert!(total <= MAX_TRANSACTION_CU, "{total} CU");
    assert!(
        transaction_size <= v1::MAX_TRANSACTION_SIZE,
        "{transaction_size} bytes"
    );
}

#[test]
fn registers_after_lamports_were_sent_to_the_address() {
    // Someone funding the address first cannot block registration
    for prefunded in [1, Rent::default().minimum_balance(IDENTITY_LEN) + 5] {
        let mollusk = init_mollusk();
        let mut ledger = Ledger::new(&mollusk);
        let (_, public_key) = keypair(2);
        let address = IdentityAccount::derive_address(&ID, &public_key);
        ledger.accounts.insert(
            address,
            Account {
                lamports: prefunded,
                ..Account::default()
            },
        );
        let (identity, _) = ledger.register(&mollusk, &public_key, 3);
        let account = ledger.account(&identity);
        assert_eq!(
            account.lamports,
            prefunded.max(Rent::default().minimum_balance(IDENTITY_LEN))
        );
        assert!(Identity::view(&account.data).is_some());
    }
}

#[test]
fn grows_in_steps_and_rejects_growing_a_complete_identity() {
    let mollusk = init_mollusk();
    let mut ledger = Ledger::new(&mollusk);
    let (_, public_key) = keypair(3);
    let identity = IdentityAccount::derive_address(&ID, &public_key);

    for (steps, len) in [(1, 10_240), (2, 20_480), (3, IDENTITY_LEN)] {
        let mut ledger = Ledger::new(&mollusk);
        ledger.register(&mollusk, &public_key, steps);
        let account = ledger.account(&identity);
        assert_eq!(account.data.len(), len);
        assert_eq!(Identity::view(&account.data).is_some(), len == IDENTITY_LEN);
    }

    ledger.register(&mollusk, &public_key, 3);
    assert_fails(
        &mollusk,
        &ledger,
        &grow_identity(&identity),
        ProgramError::AccountAlreadyInitialized,
    );
}

#[test]
fn rejects_registering_twice() {
    let mollusk = init_mollusk();
    let (_, public_key) = keypair(4);
    // Whether or not registration finished
    for steps in [1, 3] {
        let mut ledger = Ledger::new(&mollusk);
        ledger.register(&mollusk, &public_key, steps);
        let payer = Address::new_unique();
        ledger.accounts.insert(payer, funded());
        assert_fails(
            &mollusk,
            &ledger,
            &register_identity(&payer, &public_key),
            ProgramError::AccountAlreadyInitialized,
        );
    }
}

#[test]
fn rejects_an_address_that_is_not_the_keys_pda() {
    let mollusk = init_mollusk();
    let mut ledger = Ledger::new(&mollusk);
    let (_, public_key) = keypair(5);
    let (_, other_key) = keypair(6);
    let payer = Address::new_unique();
    ledger.accounts.insert(payer, funded());

    for address in [
        Address::new_unique(),
        IdentityAccount::derive_address(&ID, &other_key),
    ] {
        let mut ix = register_identity(&payer, &public_key);
        ix.accounts[1].pubkey = address;
        assert_fails(&mollusk, &ledger, &ix, ProgramError::InvalidSeeds);
    }
}

#[test]
fn rejects_unsigned_payer_and_wrong_system_program() {
    let mollusk = init_mollusk();
    let mut ledger = Ledger::new(&mollusk);
    let (_, public_key) = keypair(7);
    let payer = Address::new_unique();
    ledger.accounts.insert(payer, funded());

    let mut unsigned = register_identity(&payer, &public_key);
    unsigned.accounts[0].is_signer = false;
    assert_fails(
        &mollusk,
        &ledger,
        &unsigned,
        ProgramError::MissingRequiredSignature,
    );

    let mut wrong_program = register_identity(&payer, &public_key);
    wrong_program.accounts[2].pubkey = Address::new_unique();
    assert_fails(
        &mollusk,
        &ledger,
        &wrong_program,
        ProgramError::IncorrectProgramId,
    );
}

#[test]
fn rejects_growing_an_account_that_is_not_an_identity() {
    let mollusk = init_mollusk();
    let mut ledger = Ledger::new(&mollusk);
    let (_, public_key) = keypair(8);
    let identity = IdentityAccount::derive_address(&ID, &public_key);

    // Not registered yet
    assert_fails(
        &mollusk,
        &ledger,
        &grow_identity(&identity),
        ProgramError::IllegalOwner,
    );

    // Owned by the program but not an identity being registered
    let other = Address::new_unique();
    ledger.accounts.insert(
        other,
        Account {
            lamports: 1_000_000_000,
            data: vec![0; 10_240],
            owner: ID,
            ..Account::default()
        },
    );
    assert_fails(
        &mollusk,
        &ledger,
        &grow_identity(&other),
        ProgramError::InvalidAccountData,
    );
}

#[test]
fn rejects_malformed_instruction_data() {
    let mollusk = init_mollusk();
    let mut ledger = Ledger::new(&mollusk);
    let (_, public_key) = keypair(9);
    let payer = Address::new_unique();
    ledger.accounts.insert(payer, funded());
    let register = register_identity(&payer, &public_key);
    let grow = grow_identity(&IdentityAccount::derive_address(&ID, &public_key));

    let mut truncated_key = register.clone();
    truncated_key.data.pop();
    let mut trailing_key = register.clone();
    trailing_key.data.push(0);
    let mut trailing_grow = grow.clone();
    trailing_grow.data.push(0);
    let unknown = Instruction::new_with_bytes(
        ID,
        &[IdentityInstruction::GROW_IDENTITY_TAG + 1],
        vec![AccountMeta::new(payer, true)],
    );
    for ix in [truncated_key, trailing_key, trailing_grow, unknown] {
        assert_fails(&mollusk, &ledger, &ix, ProgramError::InvalidInstructionData);
    }
}
