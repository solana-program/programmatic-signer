use {
    crate::{identity, scheme::MlDsa44},
    pinocchio::{
        AccountView, Address, ProgramResult, default_allocator, nostd_panic_handler,
        program_entrypoint,
    },
    spl_mldsa44_programmatic_signer_interface::instruction::SCHEME_INSTRUCTION_TAG_START,
};

program_entrypoint!(process_instruction);
default_allocator!();
nostd_panic_handler!();

#[inline(always)]
fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    match instruction_data.first() {
        Some(&tag) if tag >= SCHEME_INSTRUCTION_TAG_START => {
            identity::process_instruction(program_id, accounts, instruction_data)
        }
        _ => spl_programmatic_signer_core::process_instruction::<MlDsa44>(
            program_id,
            accounts,
            instruction_data,
        ),
    }
}
