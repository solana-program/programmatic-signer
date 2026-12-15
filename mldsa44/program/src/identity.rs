//! Registration of identity accounts (scheme-specific instructions).

use {
    pinocchio::{
        AccountView, Address, ProgramResult, Resize,
        account::MAX_PERMITTED_DATA_INCREASE,
        cpi::{Seed, Signer, invoke, invoke_signed},
        error::ProgramError,
        instruction::{InstructionAccount, InstructionView},
        sysvars::{Sysvar, rent::Rent},
    },
    solana_ml_dsa::ml_dsa_44::{PreparedVerifyingKey, VerifyingKey},
    spl_mldsa44_programmatic_signer_interface::{
        instruction::{IdentityInstruction, PUBLIC_KEY_LEN},
        pda::IdentityAccount,
        state::{
            IDENTITY_LEN, PREPARED_KEY_OFFSET, PREPARED_VERSION, PUBLIC_KEY_OFFSET, VERSION_OFFSET,
        },
    },
};

const SYSTEM_PROGRAM_ID: Address = Address::new_from_array([0; 32]);
const ROW_LEN: usize = PreparedVerifyingKey::<false>::ROW_BYTE_LEN;
const ROWS: usize = PreparedVerifyingKey::<false>::PUBLIC_KEY_HASH_OFFSET / ROW_LEN;

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    match IdentityInstruction::unpack(instruction_data)? {
        IdentityInstruction::RegisterIdentity { public_key } => {
            process_register_identity(program_id, accounts, public_key)
        }
        IdentityInstruction::GrowIdentity => process_grow_identity(program_id, accounts),
    }
}

fn process_register_identity(
    program_id: &Address,
    accounts: &mut [AccountView],
    public_key: &[u8; PUBLIC_KEY_LEN],
) -> ProgramResult {
    let [payer, identity, system_program] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if system_program.address() != &SYSTEM_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    if identity.owned_by(program_id) {
        return Err(ProgramError::AccountAlreadyInitialized);
    }

    let seed = IdentityAccount::public_key_seed(public_key);
    let (expected, bump) =
        Address::derive_program_address(&[IdentityAccount::SEED_PREFIX, seed.as_ref()], program_id)
            .ok_or(ProgramError::InvalidSeeds)?;
    if identity.address() != &expected {
        return Err(ProgramError::InvalidSeeds);
    }

    // Fund the complete account now so later growth needs no payer. Transfer, allocate and
    // assign (rather than create) also works if someone already sent lamports to the address.
    let required = Rent::get()?.try_minimum_balance(IDENTITY_LEN)?;
    let shortfall = required.saturating_sub(identity.lamports());
    if shortfall > 0 {
        let mut data = [0u8; 12];
        data[..4].copy_from_slice(&2u32.to_le_bytes());
        data[4..].copy_from_slice(&shortfall.to_le_bytes());
        invoke(
            &InstructionView {
                program_id: &SYSTEM_PROGRAM_ID,
                accounts: &[
                    InstructionAccount::writable_signer(payer.address()),
                    InstructionAccount::writable(identity.address()),
                ],
                data: &data,
            },
            &[&*payer, &*identity],
        )?;
    }

    let bump_seed = [bump];
    let seeds = [
        Seed::from(IdentityAccount::SEED_PREFIX),
        Seed::from(seed.as_ref()),
        Seed::from(&bump_seed),
    ];
    let signer = Signer::from(&seeds);
    let identity_signer = [InstructionAccount::writable_signer(identity.address())];

    let initial_len = IDENTITY_LEN.min(MAX_PERMITTED_DATA_INCREASE);
    let mut allocate = [0u8; 12];
    allocate[..4].copy_from_slice(&8u32.to_le_bytes());
    allocate[4..].copy_from_slice(&(initial_len as u64).to_le_bytes());
    invoke_signed(
        &InstructionView {
            program_id: &SYSTEM_PROGRAM_ID,
            accounts: &identity_signer,
            data: &allocate,
        },
        &[&*identity],
        core::slice::from_ref(&signer),
    )?;

    let mut assign = [0u8; 36];
    assign[..4].copy_from_slice(&1u32.to_le_bytes());
    assign[4..].copy_from_slice(program_id.as_ref());
    invoke_signed(
        &InstructionView {
            program_id: &SYSTEM_PROGRAM_ID,
            accounts: &identity_signer,
            data: &assign,
        },
        &[&*identity],
        &[signer],
    )?;

    let mut data = identity.try_borrow_mut()?;
    data[VERSION_OFFSET] = PREPARED_VERSION;
    data[PUBLIC_KEY_OFFSET..PREPARED_KEY_OFFSET].copy_from_slice(public_key);
    prepare(&mut data, 0)
}

fn process_grow_identity(program_id: &Address, accounts: &mut [AccountView]) -> ProgramResult {
    let [identity] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !identity.owned_by(program_id) {
        return Err(ProgramError::IllegalOwner);
    }
    let old_len = identity.data_len();
    if old_len == IDENTITY_LEN {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    if !(PREPARED_KEY_OFFSET..IDENTITY_LEN).contains(&old_len)
        || identity.try_borrow()?[VERSION_OFFSET] != PREPARED_VERSION
    {
        return Err(ProgramError::InvalidAccountData);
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
    let (header, prepared) = data.split_at_mut(PREPARED_KEY_OFFSET);
    let public_key = VerifyingKey::<false>::ref_from_bytes(&header[PUBLIC_KEY_OFFSET..])
        .map_err(|_| ProgramError::InvalidAccountData)?;

    let rows_done = (old_len.saturating_sub(PREPARED_KEY_OFFSET) / ROW_LEN).min(ROWS);
    let rows_fit = (prepared.len() / ROW_LEN).min(ROWS);
    for (index, row) in prepared
        .as_chunks_mut::<ROW_LEN>()
        .0
        .iter_mut()
        .enumerate()
        .take(rows_fit)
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
