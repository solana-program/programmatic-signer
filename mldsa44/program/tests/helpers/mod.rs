#![allow(dead_code)]

use {
    fips204::{
        ml_dsa_44,
        traits::{KeyGen, SerDes},
    },
    mollusk_svm::{Mollusk, result::Check},
    mollusk_svm_result::types::ProgramResult,
    solana_account::Account,
    solana_address::Address,
    solana_instruction::{AccountMeta, Instruction},
    solana_program_error::ProgramError,
    spl_mldsa44_programmatic_signer_interface::{
        ID,
        instruction::{IdentityInstruction, PUBLIC_KEY_LEN},
        pda::IdentityAccount,
    },
    std::collections::BTreeMap,
};

pub const MAX_TRANSACTION_CU: u64 = 1_400_000;

pub fn init_mollusk() -> Mollusk {
    Mollusk::new(&ID, "spl_mldsa44_programmatic_signer_program")
}

pub fn keypair(seed: u8) -> (ml_dsa_44::PrivateKey, [u8; PUBLIC_KEY_LEN]) {
    let (public_key, secret) = ml_dsa_44::KG::keygen_from_seed(&[seed; 32]);
    (secret, public_key.into_bytes())
}

pub fn funded() -> Account {
    Account {
        lamports: 1_000_000_000,
        ..Account::default()
    }
}

pub fn register_identity(payer: &Address, public_key: &[u8; PUBLIC_KEY_LEN]) -> Instruction {
    Instruction::new_with_bytes(
        ID,
        &IdentityInstruction::register_identity_data(public_key),
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(IdentityAccount::derive_address(&ID, public_key), false),
            AccountMeta::new_readonly(
                mollusk_svm::program::keyed_account_for_system_program().0,
                false,
            ),
        ],
    )
}

pub fn grow_identity(identity: &Address) -> Instruction {
    Instruction::new_with_bytes(
        ID,
        &IdentityInstruction::grow_identity_data(),
        vec![AccountMeta::new(*identity, false)],
    )
}

/// The three instructions that register an identity, in order.
pub fn registration(payer: &Address, public_key: &[u8; PUBLIC_KEY_LEN]) -> [Instruction; 3] {
    let identity = IdentityAccount::derive_address(&ID, public_key);
    [
        register_identity(payer, public_key),
        grow_identity(&identity),
        grow_identity(&identity),
    ]
}

/// Accounts by address, updated as instructions run.
pub struct Ledger {
    pub accounts: BTreeMap<Address, Account>,
}

pub struct Step {
    pub result: Result<(), ProgramError>,
    pub compute_units: u64,
}

impl Ledger {
    pub fn new(mollusk: &Mollusk) -> Self {
        Self {
            accounts: BTreeMap::from([
                mollusk_svm::program::keyed_account_for_system_program(),
                mollusk.sysvars.keyed_account_for_rent_sysvar(),
            ]),
        }
    }

    pub fn account(&self, address: &Address) -> Account {
        self.accounts.get(address).cloned().unwrap_or_default()
    }

    /// Runs `ix`, keeping its account changes only if it succeeds.
    pub fn process(&mut self, mollusk: &Mollusk, ix: &Instruction) -> Step {
        let accounts: Vec<_> = ix
            .accounts
            .iter()
            .map(|meta| (meta.pubkey, self.account(&meta.pubkey)))
            .collect();
        let result = mollusk.process_instruction(ix, &accounts);
        let outcome = match &result.program_result {
            ProgramResult::Success => {
                self.accounts
                    .extend(result.resulting_accounts.iter().cloned());
                Ok(())
            }
            ProgramResult::Failure(e) => Err(e.clone()),
            ProgramResult::UnknownError(e) => panic!("{e:?}"),
        };
        Step {
            result: outcome,
            compute_units: result.compute_units_consumed,
        }
    }

    /// Registers `public_key` with the first `steps` registration instructions, paid by a new
    /// funded payer. Returns the identity address and each step's compute units.
    pub fn register(
        &mut self,
        mollusk: &Mollusk,
        public_key: &[u8; PUBLIC_KEY_LEN],
        steps: usize,
    ) -> (Address, Vec<u64>) {
        let payer = Address::new_unique();
        self.accounts.insert(payer, funded());
        let compute_units = registration(&payer, public_key)
            .iter()
            .take(steps)
            .map(|ix| {
                let step = self.process(mollusk, ix);
                assert_eq!(step.result, Ok(()), "registration step failed");
                step.compute_units
            })
            .collect();
        (
            IdentityAccount::derive_address(&ID, public_key),
            compute_units,
        )
    }
}

/// Asserts `ix` fails with `error` against `ledger`'s accounts.
pub fn assert_fails(mollusk: &Mollusk, ledger: &Ledger, ix: &Instruction, error: ProgramError) {
    let accounts: Vec<_> = ix
        .accounts
        .iter()
        .map(|meta| (meta.pubkey, ledger.account(&meta.pubkey)))
        .collect();
    mollusk.process_and_validate_instruction(ix, &accounts, &[Check::err(error)]);
}

/// The identity account data registration should produce for `public_key`, prepared offchain.
pub fn expected_identity_data(public_key: &[u8; PUBLIC_KEY_LEN]) -> Vec<u8> {
    use {
        solana_ml_dsa::ml_dsa_44::VerifyingKey,
        spl_mldsa44_programmatic_signer_interface::state::{
            PREPARED_KEY_OFFSET, PREPARED_VERSION, PUBLIC_KEY_OFFSET,
        },
    };
    let mut data = vec![0u8; PREPARED_KEY_OFFSET];
    data[0] = PREPARED_VERSION;
    data[PUBLIC_KEY_OFFSET..].copy_from_slice(public_key);
    data.extend_from_slice(
        VerifyingKey::<false>::from_bytes(public_key)
            .prepare()
            .as_bytes(),
    );
    data
}
