//! Instructions of the ML-DSA-44 Programmatic Signer.
//!
//! The program accepts every core instruction ([`Instruction`], tags below
//! [`SCHEME_INSTRUCTION_TAG_START`]) plus its own scheme-specific instructions
//! ([`IdentityInstruction`], tags from [`SCHEME_INSTRUCTION_TAG_START`]). Starting scheme-specific
//! tags at 128 leaves core room to add instructions without colliding.

use {
    solana_ml_dsa::ml_dsa_44::{Signature, VerifyingKey},
    solana_program_error::ProgramError,
    wincode::{SchemaRead, SchemaWrite},
};

pub const SIGNATURE_LEN: usize = Signature::BYTE_LEN;
pub const PUBLIC_KEY_LEN: usize = VerifyingKey::<false>::BYTE_LEN;

/// A raw ML-DSA-44 signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct MlDsa44Signature(pub [u8; SIGNATURE_LEN]);

/// Message signature from an authority in [`Instruction::Execute`].
pub type AuthoritySignature =
    spl_programmatic_signer_core::instruction::AuthoritySignature<MlDsa44Signature>;

/// Core instructions supported by the ML-DSA-44 Programmatic Signer program.
pub type Instruction = spl_programmatic_signer_core::instruction::Instruction<MlDsa44Signature>;

/// First tag of the scheme-specific instructions. Lower tags are core [`Instruction`]s.
pub const SCHEME_INSTRUCTION_TAG_START: u8 = 128;

/// Instructions specific to the ML-DSA-44 program, which register identity accounts.
///
/// A complete identity account (21,860 bytes) is larger than an instruction may create or grow an
/// account by (10,240 bytes), so registration takes three instructions, which fit in one
/// transaction: [`RegisterIdentity`](Self::RegisterIdentity) then
/// [`GrowIdentity`](Self::GrowIdentity) twice. Each prepares the parts of the key that fit in the
/// account so far. `Execute` rejects an identity until it is complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityInstruction<'a> {
    /// Creates the identity account for `public_key` at its PDA, funded for its complete size, and
    /// prepares the first part of the key.
    ///
    /// Anyone can register any public key: the address and contents are fixed by the key.
    ///
    /// Accounts:
    /// - `[writable, signer]` Payer of the identity account's rent
    /// - `[writable]` Identity account: PDA of `["mldsa44-identity", sha256(public_key)]`
    /// - `[]` System program
    ///
    /// Data: tag `128`, then the 1,312-byte encoded public key.
    RegisterIdentity {
        public_key: &'a [u8; PUBLIC_KEY_LEN],
    },

    /// Grows an incomplete identity account by up to 10,240 bytes and prepares the parts of the key
    /// that now fit. The call that completes the account also stores the key's hash. Permissionless:
    /// the account was funded for its complete size at registration.
    ///
    /// Accounts:
    /// - `[writable]` Identity account
    ///
    /// Data: tag `129`.
    GrowIdentity,
}

impl<'a> IdentityInstruction<'a> {
    pub const REGISTER_IDENTITY_TAG: u8 = SCHEME_INSTRUCTION_TAG_START;
    pub const GROW_IDENTITY_TAG: u8 = SCHEME_INSTRUCTION_TAG_START + 1;

    /// Decodes instruction data, borrowing the public key in place.
    pub fn unpack(data: &'a [u8]) -> Result<Self, ProgramError> {
        match data.split_first() {
            Some((&Self::REGISTER_IDENTITY_TAG, public_key)) => Ok(Self::RegisterIdentity {
                public_key: public_key
                    .try_into()
                    .map_err(|_| ProgramError::InvalidInstructionData)?,
            }),
            Some((&Self::GROW_IDENTITY_TAG, [])) => Ok(Self::GrowIdentity),
            _ => Err(ProgramError::InvalidInstructionData),
        }
    }

    /// Instruction data for [`RegisterIdentity`](Self::RegisterIdentity).
    pub fn register_identity_data(public_key: &[u8; PUBLIC_KEY_LEN]) -> [u8; 1 + PUBLIC_KEY_LEN] {
        let mut data = [0; 1 + PUBLIC_KEY_LEN];
        data[0] = Self::REGISTER_IDENTITY_TAG;
        data[1..].copy_from_slice(public_key);
        data
    }

    /// Instruction data for [`GrowIdentity`](Self::GrowIdentity).
    pub const fn grow_identity_data() -> [u8; 1] {
        [Self::GROW_IDENTITY_TAG]
    }
}
