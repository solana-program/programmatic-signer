//! Registration of identity accounts.

use {
    pinocchio::{
        AccountView, Address, ProgramResult, Resize,
        account::MAX_PERMITTED_DATA_INCREASE,
        cpi::{Seed, Signer},
        error::ProgramError,
        sysvars::{Sysvar, rent::Rent},
    },
    pinocchio_system::instructions::{CreateAccountAllowPrefund, Funding},
    solana_ml_dsa::ml_dsa_44::{PreparedVerifyingKey, VerifyingKey},
    spl_programmatic_signer_mldsa44_verifier_interface::{
        PUBLIC_KEY_LEN,
        pda::IdentityAccount,
        state::{IDENTITY_LEN, IdentityHeader},
    },
};

const ROW_LEN: usize = PreparedVerifyingKey::<false>::ROW_BYTE_LEN;

/// Creates the identity account for `public_key`, funded for its complete size, and prepares
/// the rows of the key that fit in its first [`MAX_PERMITTED_DATA_INCREASE`] bytes. Does nothing
/// if the account is already registered, complete or not.
pub fn process_register_identity(
    program_id: &Address,
    accounts: &mut [AccountView],
    public_key: &[u8; PUBLIC_KEY_LEN],
) -> ProgramResult {
    let [payer, identity, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if system_program.address() != &pinocchio_system::ID {
        return Err(ProgramError::IncorrectProgramId);
    }

    let seed = IdentityAccount::public_key_seed(public_key);
    let (expected, bump) =
        Address::derive_program_address(&[IdentityAccount::SEED_PREFIX, &seed], program_id)
            .ok_or(ProgramError::InvalidSeeds)?;
    if identity.address() != &expected {
        return Err(ProgramError::InvalidSeeds);
    }

    // Only registering this key creates an account here, so its contents need no other check
    if identity.owned_by(program_id) {
        IdentityHeader::view(&identity.try_borrow()?)
            .map_err(|_| ProgramError::InvalidAccountData)?;
        return Ok(());
    }

    // Fund the complete account now, so growing it needs no payer. `CreateAccountAllowPrefund`
    // (SIMD-0312) means lamports sent to the address before registration can't block it.
    let required = Rent::get()?.try_minimum_balance(IDENTITY_LEN)?;
    let lamports = required.saturating_sub(identity.lamports());
    let seeds = IdentityAccount::signer_seeds(&seed, &bump).map(Seed::from);
    CreateAccountAllowPrefund {
        to: identity,
        space: IDENTITY_LEN.min(MAX_PERMITTED_DATA_INCREASE) as u64,
        owner: program_id,
        funding: (lamports > 0).then_some(Funding {
            from: payer,
            lamports,
        }),
    }
    .invoke_signed(&[Signer::from(&seeds)])?;

    let mut data = identity.try_borrow_mut()?;
    IdentityHeader::init(&mut data, public_key).map_err(|_| ProgramError::AccountDataTooSmall)?;
    prepare(&mut data, 0)
}

/// Grows an incomplete identity account by up to [`MAX_PERMITTED_DATA_INCREASE`] bytes and
/// prepares the rows of the key that now fit. Does nothing if the account is already complete.
pub fn process_grow_identity(program_id: &Address, accounts: &mut [AccountView]) -> ProgramResult {
    let [identity, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !identity.owned_by(program_id) {
        return Err(ProgramError::IllegalOwner);
    }
    let old_len = identity.data_len();
    if old_len > IDENTITY_LEN || IdentityHeader::view(&identity.try_borrow()?).is_err() {
        return Err(ProgramError::InvalidAccountData);
    }
    if old_len == IDENTITY_LEN {
        return Ok(());
    }

    identity.resize(IDENTITY_LEN.min(old_len.saturating_add(MAX_PERMITTED_DATA_INCREASE)))?;
    let mut data = identity.try_borrow_mut()?;
    prepare(&mut data, old_len)
}

/// Prepares the rows of the key that fit in `data` now but did not at `old_len`, and stores the
/// key hash once the account is complete. Rows are only written whole, so the account is
/// consistent after every instruction.
fn prepare(data: &mut [u8], old_len: usize) -> ProgramResult {
    let complete = data.len() == IDENTITY_LEN;
    let (header, prepared) = data.split_at_mut(IdentityHeader::LEN);
    let header = IdentityHeader::view(header).map_err(|_| ProgramError::InvalidAccountData)?;
    let public_key = VerifyingKey::<false>::ref_from_bytes(&header.public_key)
        .map_err(|_| ProgramError::InvalidAccountData)?;

    let rows_done = old_len.saturating_sub(IdentityHeader::LEN) / ROW_LEN;
    // Chunks are the whole rows that fit. They exclude the key hash, which is shorter than a row.
    for (index, row) in prepared
        .as_chunks_mut::<ROW_LEN>()
        .0
        .iter_mut()
        .enumerate()
        .skip(rows_done)
    {
        let row = PreparedVerifyingKey::<false>::borrow_row_mut(row)
            .map_err(|_| ProgramError::InvalidAccountData)?;
        public_key
            .prepare_row_into(index, row)
            .map_err(|_| ProgramError::InvalidAccountData)?;
    }

    if complete {
        prepared[PreparedVerifyingKey::<false>::PUBLIC_KEY_HASH_OFFSET..]
            .copy_from_slice(&public_key.public_key_hash());
    }
    Ok(())
}
