mod execute;
mod nonce;

use {
    execute::process_execute,
    nonce::{WithdrawAmount, process_initialize_nonce, process_withdraw_nonce},
    pinocchio::{AccountView, Address, ProgramResult},
    spl_programmatic_signer_interface::{error::Error, instruction::Instruction},
};

/// Entrypoint processor for the SPL Programmatic Signer program.
#[inline(always)]
pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    match Instruction::try_from_bytes(instruction_data)? {
        Instruction::InitializeNonce => process_initialize_nonce(program_id, accounts),
        Instruction::WithdrawNonce { lamports } => {
            process_withdraw_nonce(program_id, accounts, WithdrawAmount::Lamports(lamports))
        }
        Instruction::CloseNonce => {
            process_withdraw_nonce(program_id, accounts, WithdrawAmount::All)
        }
        Instruction::Execute {
            signatures,
            relay_signers,
            num_verifiers,
            header,
            expected_nonce,
            instructions,
        } => process_execute(
            program_id,
            accounts,
            num_verifiers,
            header,
            expected_nonce,
            instructions,
            &signatures,
            &relay_signers,
        ),
        Instruction::ConsumeNonce => Err(Error::ConsumeNonceNotCallable.into()),
    }
}
