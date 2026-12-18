//! Instructions specific to the ML-DSA-44 verifier, which register identity accounts.
//!
//! These use tags from [`FIRST_VERIFIER_TAG`], so they never collide with `Verify` or another
//! instruction of the verifier interface. Tag `130` is reserved for closing an identity account.

use {
    crate::PUBLIC_KEY_LEN,
    spl_programmatic_signer_verifier_interface::FIRST_VERIFIER_TAG,
    wincode::{SchemaRead, SchemaWrite},
};
#[cfg(feature = "client")]
use {
    crate::pda::IdentityAccount,
    alloc::vec,
    solana_address::Address,
    solana_instruction::{AccountMeta, Instruction},
};

/// Instructions that register identity accounts.
///
/// A complete identity account (21,860 bytes) is larger than an instruction may create or grow
/// an account by (10,240 bytes), so registration takes three instructions, which fit in one
/// transaction: [`RegisterIdentity`](Self::RegisterIdentity) then
/// [`GrowIdentity`](Self::GrowIdentity) twice. Each prepares the parts of the key that fit in the
/// account so far. `Verify` rejects an identity until it is complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
#[wincode(tag_encoding = "u8")]
pub enum IdentityInstruction<'a> {
    /// Creates the identity account for `public_key` at its PDA, funded for its complete size,
    /// and prepares the first part of the key.
    ///
    /// Anyone can register any public key: the address and contents are fixed by the key.
    ///
    /// Accounts:
    /// - `[writable, signer]` Payer of the identity account's rent
    /// - `[writable]` Identity account: PDA of `["mldsa44-identity", sha256(public_key)]`
    /// - `[]` System program
    #[wincode(tag = 128)]
    RegisterIdentity {
        /// The encoded public key.
        public_key: &'a [u8; PUBLIC_KEY_LEN],
    },

    /// Grows an incomplete identity account by up to 10,240 bytes and prepares the parts of the
    /// key that now fit. The call that completes the account also stores the key's hash.
    /// Permissionless: the account was funded for its complete size at registration.
    ///
    /// Accounts:
    /// - `[writable]` Identity account
    #[wincode(tag = 129)]
    GrowIdentity,
}

impl<'a> IdentityInstruction<'a> {
    pub const REGISTER_IDENTITY_TAG: u8 = FIRST_VERIFIER_TAG;
    pub const GROW_IDENTITY_TAG: u8 = FIRST_VERIFIER_TAG + 1;

    /// Parses instruction data, returning `None` for malformed data, trailing bytes, or a tag
    /// that is not an identity instruction.
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        wincode::deserialize_exact(data).ok()
    }
}

/// Creates a [`IdentityInstruction::RegisterIdentity`] instruction for `program_id`, with
/// `payer` funding the identity account of `public_key`.
#[cfg(feature = "client")]
pub fn register_identity(
    program_id: &Address,
    payer: &Address,
    public_key: &[u8; PUBLIC_KEY_LEN],
) -> Instruction {
    Instruction::new_with_wincode(
        *program_id,
        &IdentityInstruction::RegisterIdentity { public_key },
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(
                IdentityAccount::derive_address(program_id, public_key),
                false,
            ),
            AccountMeta::new_readonly(solana_sdk_ids::system_program::ID, false),
        ],
    )
}

/// Creates a [`IdentityInstruction::GrowIdentity`] instruction for `program_id`.
#[cfg(feature = "client")]
pub fn grow_identity(program_id: &Address, identity: &Address) -> Instruction {
    Instruction::new_with_wincode(
        *program_id,
        &IdentityInstruction::GrowIdentity,
        vec![AccountMeta::new(*identity, false)],
    )
}

/// Most an instruction may grow an account by.
const MAX_PERMITTED_DATA_INCREASE: usize = 10_240;

// One `RegisterIdentity` plus two `GrowIdentity` reach the complete size
const _: () = assert!(crate::state::IDENTITY_LEN.div_ceil(MAX_PERMITTED_DATA_INCREASE) == 3);

/// Creates the instructions that register the identity account of `public_key`, in order. They
/// fit in one transaction.
#[cfg(feature = "client")]
pub fn register_identity_instructions(
    program_id: &Address,
    payer: &Address,
    public_key: &[u8; PUBLIC_KEY_LEN],
) -> [Instruction; 3] {
    let identity = IdentityAccount::derive_address(program_id, public_key);
    [
        register_identity(program_id, payer, public_key),
        grow_identity(program_id, &identity),
        grow_identity(program_id, &identity),
    ]
}
