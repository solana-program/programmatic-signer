use {
    alloc::{collections::BTreeSet, vec::Vec},
    pinocchio::{
        AccountView, Address, ProgramResult,
        cpi::{CpiAccount, Seed, Signer, invoke, invoke_signed_unchecked},
        error::ProgramError,
        instruction::{InstructionAccount, InstructionView},
    },
    solana_hash::Hash,
    solana_message::{MessageHeader, compiled_instruction::CompiledInstruction, v1},
    solana_sha256_hasher::hash,
    spl_programmatic_signer_interface::{
        error::Error,
        instruction::{AccountIndex, AuthoritySignature},
        message::validate_execution_message,
        pda::ProgrammaticSigner,
        state::Nonce,
    },
    spl_programmatic_signer_verifier_interface::{VERIFY_OVERHEAD, write_verify},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum VerifiedSigner {
    /// Signed the execution message, cannot sign inner CPIs.
    Message,
    /// Listed in `relay_signers` and signed the outer instruction.
    Relay,
    /// Programmatic signer backed by its authority's message signature.
    Programmatic {
        authority_index: AccountIndex,
        verifier: Address,
        bump: u8,
    },
}

struct VerifiedSigners(Vec<VerifiedSigner>);

impl VerifiedSigners {
    /// Returns whether `account_index` can sign inner CPIs (relay or programmatic signer).
    #[inline]
    fn can_sign_cpi(&self, account_index: usize) -> bool {
        matches!(
            self.0.get(account_index),
            Some(VerifiedSigner::Relay | VerifiedSigner::Programmatic { .. })
        )
    }

    /// Returns `(account_index, seeds)` for each programmatic signer, ready for CPI signing.
    fn programmatic_seeds<'a>(
        &'a self,
        accounts: &'a [AccountView],
    ) -> Vec<(AccountIndex, [Seed<'a>; 4])> {
        self.0
            .iter()
            .enumerate()
            .filter_map(|(account_index, signer)| match signer {
                VerifiedSigner::Programmatic {
                    authority_index,
                    verifier,
                    bump,
                } => Some((
                    AccountIndex::try_from(account_index).ok()?,
                    ProgrammaticSigner::signer_seeds(
                        verifier,
                        accounts[usize::from(*authority_index)].address(),
                        bump,
                    )
                    .map(Seed::from),
                )),
                VerifiedSigner::Message | VerifiedSigner::Relay => None,
            })
            .collect()
    }
}

/// Processes [`Instruction::Execute`](spl_programmatic_signer_interface::instruction::Instruction::Execute), verifying offchain authority message signatures.
#[inline(never)]
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors the fields of `Instruction::Execute`"
)]
pub fn process_execute(
    program_id: &Address,
    accounts: &mut [AccountView],
    num_verifiers: u8,
    header: MessageHeader,
    expected_nonce: Hash,
    instructions: Vec<CompiledInstruction>,
    signatures: &[AuthoritySignature<'_>],
    relay_signers: &[AccountIndex],
) -> ProgramResult {
    // Verifier programs are appended after the message accounts and are not part of the signed
    // message. Each authority commits to its verifier through its programmatic signer's address.
    let message_len = accounts
        .len()
        .checked_sub(usize::from(num_verifiers))
        .ok_or(ProgramError::NotEnoughAccountKeys)?;
    let (accounts, verifiers) = accounts.split_at_mut(message_len);

    let message = rebuild_message(accounts, header, expected_nonce, instructions);
    let consume = validate_execution_message(program_id, &message).map_err(Error::from)?;
    let [_, rest @ ..] = message.instructions.as_slice() else {
        return Err(Error::InvalidConsumeNonceInstruction.into());
    };

    validate_nonce_account(
        program_id,
        &accounts[consume.nonce_account_index],
        accounts[consume.nonce_authority_index].address(),
        &expected_nonce,
    )?;

    // Required signers are always at the front of the accounts list. Verify all of them before advancing
    // the nonce or running inner instructions.
    let signer_accounts = &accounts[..usize::from(message.header.num_required_signatures)];
    let message_bytes = message.serialize();
    let signers = verify_signers(
        program_id,
        signer_accounts,
        verifiers,
        signatures,
        relay_signers,
        &message_bytes,
    )?;

    // Execute advances the nonce inline without a CPI, whereas WithdrawNonce and CloseNonce
    // require runtime signer privilege. Therefore, we prevent message-only signers from serving
    // as nonce authorities so callers don't use a nonce account they can't later withdraw from
    // or close via Execute.
    if !signers.can_sign_cpi(consume.nonce_authority_index) {
        return Err(ProgramError::MissingRequiredSignature);
    }

    // Advance before CPI to prevent re-entrancy replay and allow inner instructions to close the
    // nonce account
    advance_nonce(
        program_id,
        &mut accounts[consume.nonce_account_index],
        &hash(&message_bytes),
    )?;

    invoke_instructions(accounts, &message, rest, &signers)
}

fn rebuild_message(
    accounts: &[AccountView],
    header: MessageHeader,
    expected_nonce: Hash,
    instructions: Vec<CompiledInstruction>,
) -> v1::Message {
    let account_keys = accounts.iter().map(|account| *account.address()).collect();
    v1::Message::new(
        header,
        v1::TransactionConfig::default(),
        expected_nonce,
        account_keys,
        instructions,
    )
}

fn validate_nonce_account(
    program_id: &Address,
    nonce_account: &AccountView,
    nonce_authority: &Address,
    expected_nonce: &Hash,
) -> ProgramResult {
    if !nonce_account.owned_by(program_id) {
        return Err(ProgramError::IllegalOwner);
    }
    let nonce_data = nonce_account.try_borrow()?;
    let state = Nonce::view(&nonce_data).map_err(|_| Error::InvalidNonceAccount)?;
    if nonce_authority != &state.authority {
        return Err(Error::AuthorityMismatch.into());
    }
    if expected_nonce != &state.nonce {
        return Err(Error::NonceMismatch.into());
    }
    Ok(())
}

/// Verifies that every required signer in `signer_accounts` is covered by a message signature,
/// a relay signer (`relay_signers`), or a derived programmatic signer.
///
/// Each message signature is checked by invoking its verifier program from `verifiers` (see
/// [`spl_programmatic_signer_verifier_interface`]), and must authorize the authority's programmatic
/// signer derived under that verifier.
#[inline(never)]
fn verify_signers(
    program_id: &Address,
    signer_accounts: &[AccountView],
    verifiers: &[AccountView],
    signatures: &[AuthoritySignature<'_>],
    relay_signers: &[AccountIndex],
    message_bytes: &[u8],
) -> Result<VerifiedSigners, ProgramError> {
    let mut verified = vec![None; signer_accounts.len()];

    // Reuse one `Verify` data buffer across signatures to stay within the 32 KB bump heap
    let max_signature_len = signatures
        .iter()
        .map(|sig| sig.signature.len())
        .max()
        .unwrap_or_default();
    let mut verify_data = Vec::with_capacity(
        VERIFY_OVERHEAD
            .saturating_add(max_signature_len)
            .saturating_add(message_bytes.len()),
    );

    // Verify message signatures and mark each authority (plus its programmatic signer, if present)
    for sig in signatures {
        let index = usize::from(sig.account_index);
        let Some(account) = signer_accounts.get(index) else {
            return Err(Error::InvalidAccountIndex.into());
        };
        // Reject duplicate or already-verified signature indices
        if verified[index].is_some() {
            return Err(Error::InvalidAccountIndex.into());
        }
        let Some(verifier) = verifiers.get(usize::from(sig.verifier_index)) else {
            return Err(Error::InvalidAccountIndex.into());
        };
        invoke_verifier(
            program_id,
            verifier,
            account,
            sig.signature,
            message_bytes,
            &mut verify_data,
        )?;
        verified[index] = Some(VerifiedSigner::Message);

        // Only message signatures allow the program to sign for a programmatic signer, and only
        // for the one derived under the verifier that accepted the signature
        let verifier = *verifier.address();
        let (programmatic_address, bump) =
            ProgrammaticSigner::derive_address_and_bump(program_id, &verifier, account.address());
        // The relayer chooses `verifier_index`, so only the programmatic signer's address binds a
        // signature to its verifier. A signature that authorizes no programmatic signer could be
        // forged through a verifier that accepts anything, so it can't approve the message.
        // Co-signers without a programmatic signer must sign the outer transaction as relay
        // signers.
        let Some((_, entry)) =
            signer_accounts
                .iter()
                .zip(&mut verified)
                .find(|(candidate, entry)| {
                    entry.is_none() && candidate.address() == &programmatic_address
                })
        else {
            return Err(Error::MissingProgrammaticSigner.into());
        };
        *entry = Some(VerifiedSigner::Programmatic {
            authority_index: sig.account_index,
            verifier,
            bump,
        });
    }

    // Verify relay signers and allow them to sign CPIs (can upgrade a message signer)
    for &account_index in relay_signers {
        let index = usize::from(account_index);
        let Some(account) = signer_accounts.get(index) else {
            return Err(Error::InvalidAccountIndex.into());
        };
        // Reject duplicate relay signer indices
        if verified[index] == Some(VerifiedSigner::Relay) {
            return Err(Error::InvalidAccountIndex.into());
        }
        // The runtime only checks signers that an inner CPI marks as signing,
        // so ConsumeNonce and unused cosigners need this check
        if !account.is_signer() {
            return Err(ProgramError::MissingRequiredSignature);
        }
        // Can only fill `None` or upgrade a message signer. Programmatic signers are this
        // program's PDAs and cannot pass `is_signer()` above because neither self-CPI nor
        // indirect CPI can call Execute.
        verified[index] = Some(VerifiedSigner::Relay);
    }

    let signers = verified
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or(ProgramError::MissingRequiredSignature)?;

    Ok(VerifiedSigners(signers))
}

/// Invokes `verifier`'s `Verify` for `signature` by `authority` over `message_bytes`, failing
/// unless the verifier accepts it.
///
/// The authority is passed read-only and without signer privilege, even when it also signed the
/// outer transaction as a relay signer, so the verifier can never act on its behalf.
fn invoke_verifier(
    program_id: &Address,
    verifier: &AccountView,
    authority: &AccountView,
    signature: &[u8],
    message_bytes: &[u8],
    verify_data: &mut Vec<u8>,
) -> ProgramResult {
    // Self-CPI is allowed by the runtime, so `Verify` data would otherwise be parsed as one of
    // this program's own instructions
    if verifier.address() == program_id {
        return Err(ProgramError::IncorrectProgramId);
    }

    write_verify(signature, message_bytes, verify_data)
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    let instruction = InstructionView {
        program_id: verifier.address(),
        accounts: &[InstructionAccount::readonly(authority.address())],
        data: verify_data,
    };
    invoke(&instruction, &[authority])
}

fn advance_nonce(
    program_id: &Address,
    nonce_account: &mut AccountView,
    message_hash: &Hash,
) -> ProgramResult {
    let nonce_address = *nonce_account.address();
    let mut nonce_data = nonce_account.try_borrow_mut()?;
    let state = Nonce::view_mut(&mut nonce_data).map_err(|_| Error::InvalidNonceAccount)?;
    state.nonce =
        Nonce::derive_execute_nonce(program_id, &nonce_address, &state.nonce, message_hash);
    Ok(())
}

/// Executes each inner instruction via CPI, restricting writable flags to `message`
/// and signer flags to `signers`.
fn invoke_instructions(
    accounts: &[AccountView],
    message: &v1::Message,
    instructions: &[CompiledInstruction],
    signers: &VerifiedSigners,
) -> ProgramResult {
    if instructions.is_empty() {
        return Ok(());
    }

    // Precompute message writability once so we do not rescan instructions per account
    let writable: Vec<bool> = (0..accounts.len())
        .map(|i| message.is_maybe_writable_with_reserved_addresses(i, None::<&BTreeSet<_>>))
        .collect();

    let programmatic_seeds = signers.programmatic_seeds(accounts);

    // Reuse CPI buffers across instructions to stay within Solana's 32 KB bump heap
    let mut ix_signers: Vec<Signer> = Vec::with_capacity(programmatic_seeds.len());
    let max_instruction_accounts = instructions
        .iter()
        .map(|ix| ix.accounts.len())
        .max()
        .unwrap_or_default();
    let mut instruction_accounts = Vec::with_capacity(max_instruction_accounts);
    let mut cpi_accounts = Vec::with_capacity(max_instruction_accounts);

    for ix in instructions {
        instruction_accounts.clear();
        cpi_accounts.clear();

        for &account_index in &ix.accounts {
            let index = usize::from(account_index);
            let view = &accounts[index];
            let is_writable = writable[index];

            // Required for soundness since `invoke_signed_unchecked` skips borrow checks
            if is_writable {
                view.check_borrow_mut()?;
            } else {
                view.check_borrow()?;
            }

            // Only relay and programmatic signers can sign inner CPIs, not message-only signers
            instruction_accounts.push(InstructionAccount::new(
                view.address(),
                is_writable,
                signers.can_sign_cpi(index),
            ));
            // Build per CPI since CpiAccount copies data_len by value and earlier CPIs
            // may resize accounts
            cpi_accounts.push(CpiAccount::from(view));
        }

        ix_signers.clear();
        ix_signers.extend(
            programmatic_seeds
                .iter()
                // Attaches signer seeds only for the programmatic signers that ix actually uses
                .filter(|(signer_index, _)| ix.accounts.contains(signer_index))
                .map(|(_, seeds)| Signer::from(seeds)),
        );

        let ix_view = InstructionView {
            program_id: accounts[usize::from(ix.program_id_index)].address(),
            accounts: instruction_accounts.as_slice(),
            data: ix.data.as_slice(),
        };

        // `invoke_signed_unchecked` lets us reuse `cpi_accounts` across CPIs (safe helpers either
        // allocate a Box per CPI on the 32 KB bump heap or risk the 4 KB stack limit) and avoids
        // pinocchio's hardcoded `MAX_CPI_ACCOUNTS` cap.
        // SAFETY: Every passed `AccountView` was verified borrowable for its mutability via
        // `check_borrow_mut` / `check_borrow`, and `cpi_accounts` matches `instruction_accounts`
        // 1-to-1.
        unsafe {
            invoke_signed_unchecked(&ix_view, cpi_accounts.as_slice(), ix_signers.as_slice());
        }
    }

    Ok(())
}
