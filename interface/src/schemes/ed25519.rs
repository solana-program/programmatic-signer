use solana_address::address;
#[cfg(feature = "client")]
use {
    crate::{
        instruction::{AccountIndex, AuthoritySignature, execute},
        message::validate_execution_message,
        pda::ProgrammaticSigner,
    },
    alloc::{format, string::ToString, vec::Vec},
    solana_address::Address,
    solana_instruction::Instruction as SolanaInstruction,
    solana_message::v1,
    solana_signer::{SignerError, signers::Signers},
};

/// Program ID of the Ed25519 verifier program, which checks Ed25519 authority signatures. It is
/// also a seed of their programmatic signers.
pub const VERIFIER_ID: solana_address::Address =
    address!("Ed2551919x5ABczVoRKdw3VBzC1N6mnkgxgQWCcheMS6");

/// Byte length of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;

/// 64-byte Ed25519 signature.
pub type Signature = [u8; SIGNATURE_LEN];

/// Signs `message` with `signers`, returning one `(account_index, signature)` pair per signer
/// indexed into `message.account_keys[..num_required_signatures]` and ordered by `account_index`.
#[cfg(feature = "client")]
pub fn sign_execution_message<S: Signers + ?Sized>(
    program_id: &Address,
    message: &v1::Message,
    signers: &S,
) -> Result<Vec<(AccountIndex, Signature)>, SignerError> {
    validate_execution_message(program_id, message)
        .map_err(|err| SignerError::InvalidInput(err.to_string()))?;

    let required = message.header.num_required_signatures;
    let expected_keys = &message.account_keys[..usize::from(required)];

    let signer_pubkeys = signers.try_pubkeys()?;
    let mut positions = Vec::with_capacity(signer_pubkeys.len());
    for pubkey in &signer_pubkeys {
        let Some((position, _)) = (0..required)
            .zip(expected_keys)
            .find(|(_, expected)| *expected == pubkey)
        else {
            return Err(SignerError::KeypairPubkeyMismatch);
        };
        if positions.contains(&position) {
            return Err(SignerError::InvalidInput("duplicate signer".to_string()));
        }
        // `Execute` only accepts offchain signatures that authorize a programmatic signer in the
        // message. Other signers must sign the outer transaction as relay signers.
        let programmatic_signer =
            ProgrammaticSigner::derive_address(program_id, &VERIFIER_ID, pubkey);
        if !expected_keys.contains(&programmatic_signer) {
            return Err(SignerError::InvalidInput(format!(
                "{pubkey} has no programmatic signer in the message, so it must sign the relay \
                 transaction instead"
            )));
        }
        positions.push(position);
    }

    let message_bytes = message.serialize();
    let raw_signatures = signers.try_sign_message(&message_bytes)?;
    if raw_signatures.len() != positions.len() {
        return Err(SignerError::InvalidInput(
            "signer returned mismatched signature count".to_string(),
        ));
    }

    let mut signatures = positions
        .into_iter()
        .zip(raw_signatures)
        .map(|(account_index, signature)| (account_index, *signature.as_array()))
        .collect::<Vec<_>>();
    signatures.sort_unstable_by_key(|(account_index, _)| *account_index);

    Ok(signatures)
}

/// Signs `message` with `signers` and builds the corresponding onchain `Execute` instruction with
/// no relay signers, verified by the Ed25519 verifier program ([`VERIFIER_ID`]).
///
/// For messages that also require relay transaction signers, call [`sign_execution_message`] and
/// pass the result to [`execute`].
#[cfg(feature = "client")]
pub fn sign_and_execute<S: Signers + ?Sized>(
    program_id: &Address,
    message: &v1::Message,
    signers: &S,
) -> Result<SolanaInstruction, SignerError> {
    let signatures = sign_execution_message(program_id, message, signers)?;
    let borrowed = signatures
        .iter()
        .map(|(account_index, signature)| AuthoritySignature::new(*account_index, 0, signature))
        .collect();
    Ok(execute(
        program_id,
        borrowed,
        Vec::new(),
        &[VERIFIER_ID],
        message,
    ))
}
