use {
    crate::helpers::{
        authority::Authority,
        common::{MESSAGE, init_mollusk},
    },
    mollusk_svm::{
        Mollusk,
        result::{Check, InstructionResult},
    },
    solana_account::Account,
    solana_address::Address,
    solana_instruction::{AccountMeta, Instruction},
    spl_programmatic_signer_mldsa44_verifier_interface::{ID, signing::CONTEXT},
    spl_programmatic_signer_verifier_interface::write_verify,
};

/// Runs `Verify` for a signature by an authority with a complete identity, which succeeds unless
/// overridden.
pub struct VerifyBuilder<'a> {
    mollusk: Mollusk,
    authority: Authority,
    signer: Option<Authority>,
    message: Vec<u8>,
    signed_message: Option<Vec<u8>>,
    context: Vec<u8>,
    signature: Option<Vec<u8>>,
    tampered_byte: Option<usize>,
    identity: Option<Account>,
    identity_owner: Option<Address>,
    identity_len: Option<usize>,
    identity_version: Option<u8>,
    extra_accounts: usize,
    account_count: Option<usize>,
    mutate_data: Option<fn(&mut Vec<u8>)>,
    checks: Vec<Check<'a>>,
}

impl Default for VerifyBuilder<'_> {
    fn default() -> Self {
        Self {
            mollusk: init_mollusk(),
            authority: Authority::new(1),
            signer: None,
            message: MESSAGE.to_vec(),
            signed_message: None,
            context: CONTEXT.to_vec(),
            signature: None,
            tampered_byte: None,
            identity: None,
            identity_owner: None,
            identity_len: None,
            identity_version: None,
            extra_accounts: 0,
            account_count: None,
            mutate_data: None,
            checks: vec![],
        }
    }
}

impl<'a> VerifyBuilder<'a> {
    /// Sets the message `Verify` checks the signature over, which is also the one signed unless
    /// [`Self::signed_message`] is set.
    pub fn message(mut self, message: impl Into<Vec<u8>>) -> Self {
        self.message = message.into();
        self
    }

    /// Signs another message than the one `Verify` checks.
    pub fn signed_message(mut self, message: impl Into<Vec<u8>>) -> Self {
        self.signed_message = Some(message.into());
        self
    }

    /// Signs with another key than the authority's.
    pub fn signer(mut self, signer: Authority) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Signs with another ML-DSA context.
    pub fn context(mut self, context: &[u8]) -> Self {
        self.context = context.to_vec();
        self
    }

    /// Passes these bytes as the signature instead of signing.
    pub fn signature(mut self, signature: Vec<u8>) -> Self {
        self.signature = Some(signature);
        self
    }

    /// Flips a bit of the signature at `index`.
    pub fn tamper_signature(mut self, index: usize) -> Self {
        self.tampered_byte = Some(index);
        self
    }

    /// Uses `identity` as the authority's account instead of a complete identity.
    pub fn identity(mut self, identity: Account) -> Self {
        self.identity = Some(identity);
        self
    }

    pub fn identity_owner(mut self, owner: Address) -> Self {
        self.identity_owner = Some(owner);
        self
    }

    /// Truncates or zero-extends the identity account's data to `len` bytes.
    pub fn identity_len(mut self, len: usize) -> Self {
        self.identity_len = Some(len);
        self
    }

    pub fn identity_version(mut self, version: u8) -> Self {
        self.identity_version = Some(version);
        self
    }

    /// Appends `count` accounts after the authority, which the interface reserves for verifiers.
    pub fn extra_accounts(mut self, count: usize) -> Self {
        self.extra_accounts = count;
        self
    }

    /// Truncates the instruction's accounts to `count`.
    pub fn account_count(mut self, count: usize) -> Self {
        self.account_count = Some(count);
        self
    }

    pub fn mutate_data(mut self, mutate: fn(&mut Vec<u8>)) -> Self {
        self.mutate_data = Some(mutate);
        self
    }

    pub fn check(mut self, check: Check<'a>) -> Self {
        self.checks.push(check);
        self
    }

    pub fn execute(mut self) -> InstructionResult {
        let signer = self.signer.as_ref().unwrap_or(&self.authority);
        let signed_message = self.signed_message.as_ref().unwrap_or(&self.message);
        let mut signature = self
            .signature
            .take()
            .unwrap_or_else(|| signer.sign(signed_message, &self.context).to_vec());
        if let Some(index) = self.tampered_byte {
            signature[index] ^= 1;
        }

        let mut data = Vec::new();
        write_verify(&signature, &self.message, &mut data).unwrap();
        if let Some(mutate) = self.mutate_data {
            mutate(&mut data);
        }

        let mut identity = self
            .identity
            .take()
            .unwrap_or_else(|| self.authority.identity());
        if let Some(owner) = self.identity_owner {
            identity.owner = owner;
        }
        if let Some(len) = self.identity_len {
            identity.data.resize(len, 0);
        }
        if let Some(version) = self.identity_version {
            identity.data[1] = version;
        }

        let mut accounts = vec![(self.authority.address(), identity)];
        accounts
            .extend((0..self.extra_accounts).map(|_| (Address::new_unique(), Account::default())));
        accounts.truncate(self.account_count.unwrap_or(accounts.len()));
        let instruction = Instruction::new_with_bytes(
            ID,
            &data,
            accounts
                .iter()
                .map(|(address, _)| AccountMeta::new_readonly(*address, false))
                .collect(),
        );

        if self.checks.is_empty() {
            self.checks.push(Check::success());
        }
        self.mollusk
            .process_and_validate_instruction(&instruction, &accounts, &self.checks)
    }
}
