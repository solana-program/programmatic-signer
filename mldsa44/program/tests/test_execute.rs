//! Runs `Execute` with ML-DSA-44 authorities registered through the program. Run with `--nocapture`
//! to see compute units and transaction sizes across message sizes and signer counts.

mod helpers;

use {
    fips204::{ml_dsa_44, traits::Signer},
    helpers::{Ledger, MAX_TRANSACTION_CU, init_mollusk, keypair},
    mollusk_svm::result::Check,
    mollusk_svm_result::types::ProgramResult,
    solana_account::Account,
    solana_address::Address,
    solana_hash::Hash,
    solana_instruction::Instruction,
    solana_message::v1,
    solana_program_error::ProgramError,
    solana_rent::Rent,
    solana_system_interface::instruction::transfer,
    spl_mldsa44_programmatic_signer_interface::{
        ID,
        instruction::{AuthoritySignature, MlDsa44Signature},
        signing::CONTEXT,
    },
    spl_programmatic_signer_core::{
        error::Error,
        instruction::{execute, initialize_nonce},
        message::execution_message,
        pda::ProgrammaticSigner,
        state::Nonce,
    },
};

/// Large enough to measure runs that exceed the 1.4M transaction limit.
const MEASUREMENT_CU_LIMIT: u64 = 100_000_000;

/// A program that returns success, used to carry payload instruction data of a chosen size.
///
/// Source: <https://github.com/anza-xyz/agave/blob/c4b48df969a9e4f121e14a389bd7bec34c752507/programs/bpf_loader/test_elfs/out/sbpfv3_return_ok.so>
/// (sha256 `7b7f204cc5691a93b8bbc2036b7fdb6977d237711e48c19a65688d53ce216736`).
const NOOP_ELF: &[u8] = include_bytes!("fixtures/sbpfv3_return_ok.so");
const NOOP_ID: Address = Address::new_from_array([0x11; 32]);

#[derive(Clone, Copy)]
struct Config {
    signers: u8,
    /// Bytes of payload instruction data, to grow the signed message.
    payload_data: usize,
    /// Registration instructions run for the first authority (3 completes it).
    registration_steps: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            signers: 1,
            payload_data: 0,
            registration_steps: 3,
        }
    }
}

struct Run {
    result: Result<(), String>,
    compute_units: u64,
    message_len: usize,
    transaction_size: usize,
}

fn error_string(error: impl Into<ProgramError>) -> String {
    format!("{:?}", error.into())
}

/// Builds and runs an n-of-n `Execute`: a SOL transfer from the first authority's programmatic
/// signer, then a no-op instruction carrying `payload_data` bytes. `mutate` can corrupt the first
/// authority's signature or identity account before execution.
fn run(config: Config, mutate: impl FnOnce(&mut [u8; 2420], &mut Account)) -> Run {
    let mut mollusk = init_mollusk();
    mollusk.add_program_with_loader_and_elf(
        &NOOP_ID,
        &mollusk_svm::program::loader_keys::LOADER_V3,
        NOOP_ELF,
    );
    mollusk.compute_budget.compute_unit_limit = MEASUREMENT_CU_LIMIT;
    let mut ledger = Ledger::new(&mollusk);

    let authorities: Vec<(ml_dsa_44::PrivateKey, Address)> = (0..config.signers)
        .map(|i| {
            let (secret, public_key) = keypair(i.checked_add(1).unwrap());
            let steps = if i == 0 { config.registration_steps } else { 3 };
            (secret, ledger.register(&mollusk, &public_key, steps).0)
        })
        .collect();
    let identities: Vec<Address> = authorities.iter().map(|(_, address)| *address).collect();

    let programmatic_signer = ProgrammaticSigner::derive_address(&ID, &identities[0]);
    let nonce_address = Address::new_unique();
    let initialized = mollusk.process_and_validate_instruction(
        &initialize_nonce(&ID, &nonce_address, &programmatic_signer),
        &[
            (
                nonce_address,
                Account {
                    lamports: Rent::default().minimum_balance(Nonce::LEN),
                    data: vec![0; Nonce::LEN],
                    owner: ID,
                    ..Account::default()
                },
            ),
            (programmatic_signer, Account::default()),
            mollusk.sysvars.keyed_account_for_slot_hashes_sysvar(),
        ],
        &[Check::success()],
    );
    let nonce_account = initialized.get_account(&nonce_address).unwrap().clone();
    let expected_nonce = Nonce::view(&nonce_account.data).unwrap().nonce;

    let recipient = Address::new_unique();
    let message = execution_message(
        &ID,
        &nonce_address,
        &programmatic_signer,
        expected_nonce,
        &[
            transfer(&programmatic_signer, &recipient, 1_000_000),
            Instruction::new_with_bytes(NOOP_ID, &vec![0xab; config.payload_data], vec![]),
        ],
        &identities,
    )
    .unwrap();
    let message_bytes = message.serialize();

    let mut signatures: Vec<AuthoritySignature> = authorities
        .iter()
        .map(|(secret, address)| AuthoritySignature {
            account_index: message
                .account_keys
                .iter()
                .position(|key| key == address)
                .unwrap() as u8,
            signature: MlDsa44Signature(
                secret
                    .try_sign_with_seed(&[0; 32], &message_bytes, CONTEXT)
                    .unwrap(),
            ),
        })
        .collect();
    signatures.sort_by_key(|s| s.account_index);
    let first = signatures
        .iter_mut()
        .find(|s| message.account_keys[usize::from(s.account_index)] == identities[0])
        .unwrap();
    let mut first_identity = ledger.account(&identities[0]);
    mutate(&mut first.signature.0, &mut first_identity);
    ledger.accounts.insert(identities[0], first_identity);

    let ix = execute(&ID, signatures, vec![], &message);

    // Size of the outer transaction a relayer would submit (fee payer is the only signer)
    let outer = v1::Message::try_compile_with_config(
        &Address::new_unique(),
        std::slice::from_ref(&ix),
        Hash::default(),
        v1::TransactionConfig::default(),
    )
    .unwrap();
    let transaction_size = outer.serialize().len().checked_add(64).unwrap();

    ledger.accounts.extend([
        (programmatic_signer, helpers::funded()),
        (nonce_address, nonce_account),
        (
            ID,
            mollusk_svm::program::create_program_account_loader_v3(&ID),
        ),
        (
            NOOP_ID,
            mollusk_svm::program::create_program_account_loader_v3(&NOOP_ID),
        ),
    ]);
    let accounts: Vec<_> = ix
        .accounts
        .iter()
        .map(|meta| (meta.pubkey, ledger.account(&meta.pubkey)))
        .collect();

    let result = mollusk.process_instruction(&ix, &accounts);

    Run {
        result: match &result.program_result {
            ProgramResult::Success => Ok(()),
            ProgramResult::Failure(e) => Err(format!("{e:?}")),
            ProgramResult::UnknownError(e) => Err(format!("{e:?}")),
        },
        compute_units: result.compute_units_consumed,
        message_len: message_bytes.len(),
        transaction_size,
    }
}

/// Payload sizes that make the signed message about 0.3 KB, 1.5 KB (roughly the most a 4 KB
/// transaction can carry next to one signature) and 5.5 KB (the same at 8 KB).
const PAYLOADS: [usize; 3] = [0, 1_250, 5_250];

#[test]
fn reports_cost_matrix() {
    println!(
        "\n{:>7} {:>8} {:>7} {:>10}",
        "signers", "msg (B)", "tx (B)", "total CU"
    );
    for signers in 1..=3 {
        for payload_data in PAYLOADS {
            let run = run(
                Config {
                    signers,
                    payload_data,
                    ..Config::default()
                },
                |_, _| {},
            );
            assert_eq!(run.result, Ok(()), "{signers} signers {payload_data} B");
            let fits = run.transaction_size <= 8_192;
            println!(
                "{:>7} {:>8} {:>7} {:>10}{}",
                signers,
                run.message_len,
                run.transaction_size,
                run.compute_units,
                if fits {
                    ""
                } else {
                    "  (exceeds an 8 KB transaction)"
                },
            );
            // Every case that fits an 8 KB transaction must fit the compute budget
            if fits {
                assert!(
                    run.compute_units <= MAX_TRANSACTION_CU,
                    "{} CU",
                    run.compute_units
                );
            }
        }
    }
}

#[test]
fn executes_with_registered_identities() {
    for signers in 1..=3 {
        let run = run(
            Config {
                signers,
                ..Config::default()
            },
            |_, _| {},
        );
        assert_eq!(run.result, Ok(()), "{signers} signers");
        assert!(run.compute_units <= MAX_TRANSACTION_CU);
    }
}

#[test]
fn rejects_tampered_signature() {
    let run = run(Config::default(), |signature, _| signature[100] ^= 1);
    assert_eq!(run.result, Err(error_string(Error::InvalidSignature)));
}

#[test]
fn rejects_incomplete_identity() {
    for registration_steps in [1, 2] {
        let run = run(
            Config {
                registration_steps,
                ..Config::default()
            },
            |_, _| {},
        );
        assert_eq!(
            run.result,
            Err(error_string(ProgramError::InvalidAccountData)),
            "{registration_steps} steps"
        );
    }
}

#[test]
fn rejects_identity_with_altered_prepared_key() {
    let run = run(Config::default(), |_, identity| {
        let last = identity.data.len() - 100;
        identity.data[last] ^= 1;
    });
    assert_eq!(run.result, Err(error_string(Error::InvalidSignature)));
}

#[test]
fn rejects_identity_not_owned_by_program() {
    let run = run(Config::default(), |_, identity| {
        identity.owner = Address::new_unique()
    });
    assert_eq!(run.result, Err(error_string(ProgramError::IllegalOwner)));
}
