#[cfg(feature = "client")]
mod build;

#[cfg(feature = "client")]
pub use build::*;
use {
    crate::{
        error::Error,
        instruction::{Instruction as ProgramInstruction, is_allowed_self_instruction},
    },
    alloc::collections::BTreeSet,
    core::fmt,
    solana_address::Address,
    solana_message::v1::{self, MessageError},
};

/// Validated `ConsumeNonce` account indices extracted from an execution message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedExecutionMessage {
    /// Index of the `ConsumeNonce` authority in `message.account_keys`.
    pub nonce_authority_index: usize,
    /// Index of the `ConsumeNonce` nonce account in `message.account_keys`.
    pub nonce_account_index: usize,
}

/// Reasons [`validate_execution_message`] rejects a `v1::Message`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecutionMessageValidationError {
    /// The message breaks a v1 message rule.
    Invalid(MessageError),
    /// The message sets a non-default transaction config, which `Execute` does not carry.
    NonDefaultConfig,
    /// `instructions[0]` is missing or is not a `ConsumeNonce` instruction targeting the program.
    InvalidConsumeNonceInstruction,
    /// `ConsumeNonce` does not specify the expected `[authority, nonce_account]` accounts.
    InvalidConsumeNonceAccounts,
    /// The `ConsumeNonce` authority is not a required signer in the message header.
    ConsumeNonceAuthorityNotSigner,
    /// The `ConsumeNonce` nonce account is not writable in the message.
    ConsumeNonceAccountNotWritable,
    /// A payload instruction invokes the programmatic signer program with disallowed data.
    DisallowedSelfInvocation,
}

impl fmt::Display for ExecutionMessageValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(err) => err.fmt(f),
            Self::NonDefaultConfig => {
                f.write_str("execution message must not set transaction config fields")
            }
            Self::InvalidConsumeNonceInstruction => f.write_str(
                "expected ConsumeNonce as the first instruction in the execution message",
            ),
            Self::InvalidConsumeNonceAccounts => f.write_str(
                "expected nonce authority and nonce account in ConsumeNonce instruction",
            ),
            Self::ConsumeNonceAuthorityNotSigner => {
                f.write_str("ConsumeNonce nonce authority must be a signer")
            }
            Self::ConsumeNonceAccountNotWritable => {
                f.write_str("ConsumeNonce nonce account must be writable")
            }
            Self::DisallowedSelfInvocation => f.write_str(
                "execution message invokes a disallowed or invalid instruction on the \
                 programmatic signer program (only nonce initialization, withdrawal, and close \
                 are allowed)",
            ),
        }
    }
}

impl core::error::Error for ExecutionMessageValidationError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Invalid(err) => Some(err),
            _ => None,
        }
    }
}

impl From<MessageError> for ExecutionMessageValidationError {
    fn from(err: MessageError) -> Self {
        Self::Invalid(err)
    }
}

impl From<ExecutionMessageValidationError> for Error {
    fn from(err: ExecutionMessageValidationError) -> Self {
        match err {
            ExecutionMessageValidationError::Invalid(_)
            | ExecutionMessageValidationError::NonDefaultConfig => Self::InvalidMessage,
            ExecutionMessageValidationError::InvalidConsumeNonceInstruction
            | ExecutionMessageValidationError::InvalidConsumeNonceAccounts
            | ExecutionMessageValidationError::ConsumeNonceAuthorityNotSigner
            | ExecutionMessageValidationError::ConsumeNonceAccountNotWritable => {
                Self::InvalidConsumeNonceInstruction
            }
            ExecutionMessageValidationError::DisallowedSelfInvocation => {
                Self::DisallowedSelfInvocation
            }
        }
    }
}

/// Validates that `message` is a well-formed execution message targeting `program_id`, matching
/// the structural and self-invocation checks enforced onchain by `Execute`.
pub fn validate_execution_message(
    program_id: &Address,
    message: &v1::Message,
) -> Result<ValidatedExecutionMessage, ExecutionMessageValidationError> {
    message.validate()?;

    // `Execute` strips `config` on the wire and reconstructs `TransactionConfig::default()` onchain
    if message.config != v1::TransactionConfig::default() {
        return Err(ExecutionMessageValidationError::NonDefaultConfig);
    }

    // Require the non-callable `ConsumeNonce` marker so callers cannot sign a regular v1 tx
    let [consume_ix, payload_ixs @ ..] = message.instructions.as_slice() else {
        return Err(ExecutionMessageValidationError::InvalidConsumeNonceInstruction);
    };

    let is_consume_nonce = message
        .account_keys
        .get(usize::from(consume_ix.program_id_index))
        == Some(program_id)
        && matches!(
            ProgramInstruction::try_from_bytes(&consume_ix.data),
            Ok(ProgramInstruction::ConsumeNonce)
        );
    if !is_consume_nonce {
        return Err(ExecutionMessageValidationError::InvalidConsumeNonceInstruction);
    }

    let [nonce_authority_idx, nonce_account_idx] = consume_ix.accounts.as_slice() else {
        return Err(ExecutionMessageValidationError::InvalidConsumeNonceAccounts);
    };
    let nonce_authority_index = usize::from(*nonce_authority_idx);
    let nonce_account_index = usize::from(*nonce_account_idx);

    if !message.is_signer(nonce_authority_index) {
        return Err(ExecutionMessageValidationError::ConsumeNonceAuthorityNotSigner);
    }
    if !message.is_maybe_writable_with_reserved_addresses(nonce_account_index, None::<&BTreeSet<_>>)
    {
        return Err(ExecutionMessageValidationError::ConsumeNonceAccountNotWritable);
    }

    for ix in payload_ixs {
        if ix.program_id_index == consume_ix.program_id_index
            && !is_allowed_self_instruction(&ix.data)
        {
            return Err(ExecutionMessageValidationError::DisallowedSelfInvocation);
        }
    }

    Ok(ValidatedExecutionMessage {
        nonce_authority_index,
        nonce_account_index,
    })
}
