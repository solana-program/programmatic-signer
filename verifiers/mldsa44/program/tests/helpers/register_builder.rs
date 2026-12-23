use {
    crate::helpers::{authority::Authority, common::init_mollusk},
    mollusk_svm::{Mollusk, program::keyed_account_for_system_program, result::Check},
    solana_account::Account,
    solana_address::Address,
    solana_instruction::Instruction,
    spl_programmatic_signer_mldsa44_verifier_interface::{
        ID, PUBLIC_KEY_LEN,
        instruction::{grow_identity, register_identity, register_identity_instructions},
    },
};

pub const PAYER_LAMPORTS: u64 = 1_000_000_000;

/// A registration instruction.
#[derive(Clone, Copy)]
pub enum Step {
    Register,
    Grow,
}

/// Accounts and compute units after a registration.
pub struct RegisterResult {
    pub identity: Account,
    pub payer: Account,
    /// Compute units consumed by each instruction, in order.
    pub compute_units: Vec<u64>,
}

/// Runs the first `steps` registration instructions, optionally followed by more, and checks the
/// last one. Earlier instructions must succeed. By default, all three run and succeed.
pub struct RegisterBuilder<'a> {
    mollusk: Mollusk,
    authority: Authority,
    payer: Address,
    payer_lamports: u64,
    prefund: u64,
    steps: usize,
    then: Vec<Step>,
    identity_owner: Option<Address>,
    identity_version: Option<u8>,
    identity_address: Option<Address>,
    last_public_key: Option<[u8; PUBLIC_KEY_LEN]>,
    payer_is_signer: bool,
    system_program: Option<Address>,
    account_count: Option<usize>,
    checks: Vec<Check<'a>>,
}

impl Default for RegisterBuilder<'_> {
    fn default() -> Self {
        Self {
            mollusk: init_mollusk(),
            authority: Authority::new(1),
            payer: Address::new_unique(),
            payer_lamports: PAYER_LAMPORTS,
            prefund: 0,
            steps: 3,
            then: vec![],
            identity_owner: None,
            identity_version: None,
            identity_address: None,
            last_public_key: None,
            payer_is_signer: true,
            system_program: None,
            account_count: None,
            checks: vec![],
        }
    }
}

impl<'a> RegisterBuilder<'a> {
    /// Runs only the first `steps` registration instructions.
    pub fn steps(mut self, steps: usize) -> Self {
        self.steps = steps;
        self
    }

    /// Runs `step` after the registration instructions and any steps already added.
    pub fn then(mut self, step: Step) -> Self {
        self.then.push(step);
        self
    }

    /// Runs all three registration instructions after the first `steps`.
    pub fn then_register_again(self) -> Self {
        self.then(Step::Register).then(Step::Grow).then(Step::Grow)
    }

    pub fn payer_lamports(mut self, lamports: u64) -> Self {
        self.payer_lamports = lamports;
        self
    }

    /// Sends `lamports` to the identity address before registration.
    pub fn prefund(mut self, lamports: u64) -> Self {
        self.prefund = lamports;
        self
    }

    /// Changes the identity account's owner before the last instruction.
    pub fn identity_owner(mut self, owner: Address) -> Self {
        self.identity_owner = Some(owner);
        self
    }

    /// Changes the identity account's version before the last instruction.
    pub fn identity_version(mut self, version: u8) -> Self {
        self.identity_version = Some(version);
        self
    }

    /// Passes `address` as the identity account to the last instruction.
    pub fn identity_address(mut self, address: Address) -> Self {
        self.identity_address = Some(address);
        self
    }

    /// Passes `public_key` to the last instruction, which must be `RegisterIdentity`, without
    /// changing its accounts.
    pub fn public_key_of_last(mut self, public_key: [u8; PUBLIC_KEY_LEN]) -> Self {
        self.last_public_key = Some(public_key);
        self
    }

    /// Drops the payer's signature from the last instruction, which must be `RegisterIdentity`.
    pub fn payer_not_signer(mut self) -> Self {
        self.payer_is_signer = false;
        self
    }

    /// Passes `address` as the system program to the last instruction, which must be
    /// `RegisterIdentity`.
    pub fn system_program(mut self, address: Address) -> Self {
        self.system_program = Some(address);
        self
    }

    /// Truncates the last instruction's accounts to `count`.
    pub fn account_count(mut self, count: usize) -> Self {
        self.account_count = Some(count);
        self
    }

    pub fn check(mut self, check: Check<'a>) -> Self {
        self.checks.push(check);
        self
    }

    pub fn execute(mut self) -> RegisterResult {
        let identity_address = self.authority.address();
        let mut instructions =
            register_identity_instructions(&ID, &self.payer, &self.authority.public_key)
                [..self.steps]
                .to_vec();
        instructions.extend(self.then.iter().map(|step| match step {
            Step::Register => register_identity(&ID, &self.payer, &self.authority.public_key),
            Step::Grow => grow_identity(&ID, &identity_address),
        }));
        let mut last = instructions
            .pop()
            .expect("at least one instruction to check");

        // The identity account is at index 1 of `RegisterIdentity` and 0 of `GrowIdentity`
        let identity_index = usize::from(last.accounts.len() == 3);
        if let Some(address) = self.identity_address {
            last.accounts[identity_index].pubkey = address;
        }
        if let Some(public_key) = self.last_public_key {
            last.data[1..].copy_from_slice(&public_key);
        }
        if let Some(address) = self.system_program {
            last.accounts[2].pubkey = address;
        }
        last.accounts[0].is_signer &= self.payer_is_signer;
        last.accounts
            .truncate(self.account_count.unwrap_or(last.accounts.len()));

        let mut accounts = vec![
            (
                self.payer,
                Account {
                    lamports: self.payer_lamports,
                    ..Account::default()
                },
            ),
            (
                identity_address,
                Account {
                    lamports: self.prefund,
                    ..Account::default()
                },
            ),
            keyed_account_for_system_program(),
        ];
        let mut compute_units = Vec::new();
        for instruction in &instructions {
            compute_units.push(process(
                &self.mollusk,
                &mut accounts,
                instruction,
                &[Check::success()],
            ));
        }

        let identity = account_mut(&mut accounts, &identity_address);
        if let Some(owner) = self.identity_owner {
            identity.owner = owner;
        }
        if let Some(version) = self.identity_version {
            identity.data[0] = version;
        }
        if self.checks.is_empty() {
            self.checks.push(Check::success());
        }
        compute_units.push(process(&self.mollusk, &mut accounts, &last, &self.checks));

        RegisterResult {
            identity: account_mut(&mut accounts, &identity_address).clone(),
            payer: account_mut(&mut accounts, &self.payer).clone(),
            compute_units,
        }
    }
}

fn account_mut<'a>(accounts: &'a mut [(Address, Account)], address: &Address) -> &'a mut Account {
    &mut accounts
        .iter_mut()
        .find(|(key, _)| key == address)
        .unwrap()
        .1
}

/// Processes `instruction` against `accounts`, which start empty if unknown, and keeps the
/// resulting accounts. Returns the compute units consumed.
fn process(
    mollusk: &Mollusk,
    accounts: &mut Vec<(Address, Account)>,
    instruction: &Instruction,
    checks: &[Check],
) -> u64 {
    let instruction_accounts = instruction
        .accounts
        .iter()
        .map(|meta| {
            let account = accounts
                .iter()
                .find(|(key, _)| key == &meta.pubkey)
                .map(|(_, account)| account.clone())
                .unwrap_or_default();
            (meta.pubkey, account)
        })
        .collect::<Vec<_>>();
    let result =
        mollusk.process_and_validate_instruction(instruction, &instruction_accounts, checks);
    for (address, account) in result.resulting_accounts {
        match accounts.iter_mut().find(|(key, _)| key == &address) {
            Some((_, existing)) => *existing = account,
            None => accounts.push((address, account)),
        }
    }
    result.compute_units_consumed
}
