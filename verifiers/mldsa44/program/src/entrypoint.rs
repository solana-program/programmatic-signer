use {
    crate::verify::process_verify,
    pinocchio::{
        AccountView, Address, ProgramResult, error::ProgramError, no_allocator,
        nostd_panic_handler, program_entrypoint,
    },
    spl_programmatic_signer_verifier_interface::VerifierInstruction,
};

program_entrypoint!(process_instruction);
// Nothing allocates: verification reads borrowed instruction and account data
no_allocator!();
nostd_panic_handler!();

fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    match VerifierInstruction::parse(instruction_data) {
        Some(VerifierInstruction::Verify { signature, message }) => {
            process_verify(program_id, accounts, signature, message)
        }
        None => Err(ProgramError::InvalidInstructionData),
    }
}
