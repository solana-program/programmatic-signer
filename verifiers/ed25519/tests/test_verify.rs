use {
    mollusk_svm::{Mollusk, result::Check},
    solana_account::Account,
    solana_address::Address,
    solana_instruction::{AccountMeta, Instruction},
    solana_keypair::Keypair,
    solana_program_error::ProgramError,
    solana_signer::Signer as _,
    spl_programmatic_signer_verifier_interface::write_verify,
    test_case::test_case,
};

const PROGRAM_ID: Address =
    solana_address::address!("Ed2551919x5ABczVoRKdw3VBzC1N6mnkgxgQWCcheMS6");
const MESSAGE: &[u8] = b"serialized v1 message";

fn verify_instruction(authority: &Address, signature: &[u8], message: &[u8]) -> Instruction {
    let mut data = Vec::new();
    write_verify(signature, message, &mut data).unwrap();
    Instruction::new_with_bytes(
        PROGRAM_ID,
        &data,
        vec![AccountMeta::new_readonly(*authority, false)],
    )
}

fn signed(authority: &Keypair, message: &[u8]) -> Instruction {
    let signature = authority.sign_message(message);
    verify_instruction(&authority.pubkey(), signature.as_ref(), MESSAGE)
}

fn run(instruction: &Instruction, check: Check) {
    let mollusk = Mollusk::new(&PROGRAM_ID, "spl_programmatic_signer_ed25519_verifier");
    // The authority's address is its key, so its account never needs to exist onchain
    let accounts = instruction
        .accounts
        .iter()
        .map(|meta| (meta.pubkey, Account::default()))
        .collect::<Vec<_>>();
    mollusk.process_and_validate_instruction(instruction, &accounts, &[check]);
}

#[test]
fn accepts_valid_signature() {
    run(&signed(&Keypair::new(), MESSAGE), Check::success());
}

#[test]
fn ignores_verifier_specific_accounts() {
    // The interface reserves accounts after the authority for verifiers, so they must not break
    // a verifier that does not use them
    let mut instruction = signed(&Keypair::new(), MESSAGE);
    instruction.accounts.extend([
        AccountMeta::new_readonly(Address::new_unique(), false),
        AccountMeta::new(Address::new_unique(), false),
    ]);
    run(&instruction, Check::success());
}

#[test]
fn rejects_signature_over_other_message() {
    run(
        &signed(&Keypair::new(), b"other message"),
        Check::err(ProgramError::MissingRequiredSignature),
    );
}

#[test]
fn rejects_signature_by_other_key() {
    let mut instruction = signed(&Keypair::new(), MESSAGE);
    instruction.accounts[0].pubkey = Keypair::new().pubkey();
    run(
        &instruction,
        Check::err(ProgramError::MissingRequiredSignature),
    );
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

    run(
        &verify_instruction(&Address::from(identity), &forged, MESSAGE),
        Check::err(ProgramError::MissingRequiredSignature),
    );
}

#[test_case(0; "empty signature")]
#[test_case(63; "short signature")]
#[test_case(65; "long signature")]
fn rejects_wrong_signature_length(len: usize) {
    run(
        &verify_instruction(&Keypair::new().pubkey(), &vec![0; len], MESSAGE),
        Check::err(ProgramError::InvalidInstructionData),
    );
}

#[test_case(|data| data.truncate(2); "truncated")]
#[test_case(|data| data[0] = 1; "other tag")]
#[test_case(|data| data.clear(); "empty")]
fn rejects_malformed_data(mutate: fn(&mut Vec<u8>)) {
    let mut instruction = signed(&Keypair::new(), MESSAGE);
    mutate(&mut instruction.data);
    run(
        &instruction,
        Check::err(ProgramError::InvalidInstructionData),
    );
}

#[test]
fn rejects_missing_authority_account() {
    let mut instruction = signed(&Keypair::new(), MESSAGE);
    instruction.accounts.clear();
    run(&instruction, Check::err(ProgramError::NotEnoughAccountKeys));
}
