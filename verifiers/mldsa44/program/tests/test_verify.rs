use {
    fips204::{
        ml_dsa_44,
        traits::{KeyGen, SerDes, Signer},
    },
    mollusk_svm::{Mollusk, result::Check},
    solana_account::Account,
    solana_address::Address,
    solana_instruction::{AccountMeta, Instruction},
    solana_program_error::ProgramError,
    solana_rent::Rent,
    spl_programmatic_signer_mldsa44_verifier_interface::{
        ID, PUBLIC_KEY_LEN, SIGNATURE_LEN,
        pda::IdentityAccount,
        signing::CONTEXT,
        state::{IDENTITY_LEN, IdentityHeader, identity_data},
    },
    spl_programmatic_signer_verifier_interface::{FIRST_VERIFIER_TAG, write_verify},
    test_case::test_case,
};

const MESSAGE: &[u8] = b"serialized v1 message";
const PROGRAM_NAME: &str = "spl_programmatic_signer_mldsa44_verifier";

struct Authority {
    private_key: ml_dsa_44::PrivateKey,
    public_key: [u8; PUBLIC_KEY_LEN],
}

impl Authority {
    fn new(seed: u8) -> Self {
        let (public_key, private_key) = ml_dsa_44::KG::keygen_from_seed(&[seed; 32]);
        Self {
            private_key,
            public_key: public_key.into_bytes(),
        }
    }

    fn address(&self) -> Address {
        IdentityAccount::derive_address(&ID, &self.public_key)
    }

    fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.sign_with_context(message, CONTEXT)
    }

    fn sign_with_context(&self, message: &[u8], context: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.private_key
            .try_sign_with_seed(&[9; 32], message, context)
            .unwrap()
    }

    /// The complete identity account, as registration leaves it.
    fn identity(&self) -> Account {
        identity_account(identity_data(&self.public_key))
    }
}

fn identity_account(data: Vec<u8>) -> Account {
    Account {
        lamports: Rent::default().minimum_balance(IDENTITY_LEN),
        data,
        owner: ID,
        ..Account::default()
    }
}

fn verify_instruction(authority: &Address, signature: &[u8], message: &[u8]) -> Instruction {
    let mut data = Vec::new();
    write_verify(signature, message, &mut data).unwrap();
    Instruction::new_with_bytes(
        ID,
        &data,
        vec![AccountMeta::new_readonly(*authority, false)],
    )
}

/// Runs `instruction` with `authority_account` at `accounts[0]` and empty accounts after it,
/// returning the compute units consumed.
fn run(instruction: &Instruction, authority_account: Account, check: Check) -> u64 {
    let mollusk = Mollusk::new(&ID, PROGRAM_NAME);
    let accounts = instruction
        .accounts
        .iter()
        .enumerate()
        .map(|(index, meta)| {
            let account = if index == 0 {
                authority_account.clone()
            } else {
                Account::default()
            };
            (meta.pubkey, account)
        })
        .collect::<Vec<_>>();
    mollusk
        .process_and_validate_instruction(instruction, &accounts, &[check])
        .compute_units_consumed
}

// SHAKE256 absorbs 136-byte blocks, so the cost grows with the message
#[test_case(MESSAGE.len(); "short")]
#[test_case(300)]
#[test_case(1_500)]
#[test_case(5_500)]
fn accepts_valid_signature(len: usize) {
    let authority = Authority::new(1);
    let message = vec![7; len];
    let compute_units = run(
        &verify_instruction(&authority.address(), &authority.sign(&message), &message),
        authority.identity(),
        Check::success(),
    );
    println!("Verify over {len} bytes: {compute_units} CU");
}

#[test]
fn ignores_verifier_specific_accounts() {
    // The interface reserves accounts after the authority for verifiers, so they must not break
    // a verifier that does not use them
    let authority = Authority::new(1);
    let mut instruction =
        verify_instruction(&authority.address(), &authority.sign(MESSAGE), MESSAGE);
    instruction.accounts.extend([
        AccountMeta::new_readonly(Address::new_unique(), false),
        AccountMeta::new(Address::new_unique(), false),
    ]);
    run(&instruction, authority.identity(), Check::success());
}

#[test]
fn rejects_signature_over_other_message() {
    let authority = Authority::new(1);
    run(
        &verify_instruction(
            &authority.address(),
            &authority.sign(b"other message"),
            MESSAGE,
        ),
        authority.identity(),
        Check::err(ProgramError::MissingRequiredSignature),
    );
}

#[test]
fn rejects_signature_by_other_key() {
    let authority = Authority::new(1);
    let other = Authority::new(2);
    run(
        &verify_instruction(&authority.address(), &other.sign(MESSAGE), MESSAGE),
        authority.identity(),
        Check::err(ProgramError::MissingRequiredSignature),
    );
}

#[test]
fn rejects_tampered_signature() {
    let authority = Authority::new(1);
    let mut signature = authority.sign(MESSAGE);
    signature[100] ^= 1;
    run(
        &verify_instruction(&authority.address(), &signature, MESSAGE),
        authority.identity(),
        Check::err(ProgramError::MissingRequiredSignature),
    );
}

#[test_case(b"other"; "other context")]
#[test_case(b""; "no context")]
fn rejects_signature_with_wrong_context(context: &[u8]) {
    let authority = Authority::new(1);
    run(
        &verify_instruction(
            &authority.address(),
            &authority.sign_with_context(MESSAGE, context),
            MESSAGE,
        ),
        authority.identity(),
        Check::err(ProgramError::MissingRequiredSignature),
    );
}

#[test]
fn rejects_identity_owned_by_other_program() {
    // Anyone can write an identity's bytes into an account they own, so only ownership by this
    // program binds the key to the address
    let authority = Authority::new(1);
    let mut identity = authority.identity();
    identity.owner = Address::new_unique();
    run(
        &verify_instruction(&authority.address(), &authority.sign(MESSAGE), MESSAGE),
        identity,
        Check::err(ProgramError::IllegalOwner),
    );
}

#[test]
fn rejects_unregistered_authority() {
    let authority = Authority::new(1);
    run(
        &verify_instruction(&authority.address(), &authority.sign(MESSAGE), MESSAGE),
        Account::default(),
        Check::err(ProgramError::IllegalOwner),
    );
}

#[test_case(10_240; "after registration")]
#[test_case(20_480; "after first growth")]
#[test_case(IDENTITY_LEN - 1; "one byte short")]
#[test_case(0; "empty")]
fn rejects_incomplete_identity(len: usize) {
    let authority = Authority::new(1);
    let mut identity = authority.identity();
    identity.data.truncate(len);
    run(
        &verify_instruction(&authority.address(), &authority.sign(MESSAGE), MESSAGE),
        identity,
        Check::err(ProgramError::InvalidAccountData),
    );
}

#[test_case(0; "uninitialized")]
#[test_case(IdentityHeader::PREPARED_VERSION + 1; "next version")]
fn rejects_identity_of_other_version(version: u8) {
    let authority = Authority::new(1);
    let mut identity = authority.identity();
    identity.data[0] = version;
    run(
        &verify_instruction(&authority.address(), &authority.sign(MESSAGE), MESSAGE),
        identity,
        Check::err(ProgramError::InvalidAccountData),
    );
}

#[test_case(0; "empty signature")]
#[test_case(SIGNATURE_LEN - 1; "short signature")]
#[test_case(SIGNATURE_LEN + 1; "long signature")]
fn rejects_wrong_signature_length(len: usize) {
    let authority = Authority::new(1);
    run(
        &verify_instruction(&authority.address(), &vec![0; len], MESSAGE),
        authority.identity(),
        Check::err(ProgramError::InvalidInstructionData),
    );
}

#[test_case(|data| data.truncate(2); "truncated")]
#[test_case(|data| data[0] = 1; "reserved interface tag")]
#[test_case(|data| data[0] = FIRST_VERIFIER_TAG + 2; "unknown verifier tag")]
#[test_case(|data| data.push(0); "trailing bytes")]
#[test_case(|data| data.clear(); "empty")]
fn rejects_malformed_data(mutate: fn(&mut Vec<u8>)) {
    let authority = Authority::new(1);
    let mut instruction =
        verify_instruction(&authority.address(), &authority.sign(MESSAGE), MESSAGE);
    mutate(&mut instruction.data);
    run(
        &instruction,
        authority.identity(),
        Check::err(ProgramError::InvalidInstructionData),
    );
}

#[test]
fn rejects_missing_authority_account() {
    let authority = Authority::new(1);
    let mut instruction =
        verify_instruction(&authority.address(), &authority.sign(MESSAGE), MESSAGE);
    instruction.accounts.clear();
    let mollusk = Mollusk::new(&ID, PROGRAM_NAME);
    mollusk.process_and_validate_instruction(
        &instruction,
        &[],
        &[Check::err(ProgramError::NotEnoughAccountKeys)],
    );
}
