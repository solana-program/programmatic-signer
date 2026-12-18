use {
    super::ed25519_programmatic_signer,
    crate::output::OutputFormat,
    anyhow::{Result, ensure},
    clap::Args,
    serde::Serialize,
    solana_address::Address,
    spl_programmatic_signer_interface::schemes::ed25519,
    std::fmt,
};

#[derive(Debug, Args)]
pub(crate) struct AddressCommand {
    /// Cold authority address used to derive the programmatic signer.
    pub(crate) authority: Address,
}

pub(crate) fn run(command: AddressCommand, output: OutputFormat) -> Result<String> {
    ensure!(
        command.authority.is_on_curve(),
        "authority {} is not an on-curve address. Pass the authority pubkey, not its programmatic \
         signer",
        command.authority
    );
    let signer_program = spl_programmatic_signer_interface::id();
    let programmatic_signer = ed25519_programmatic_signer(&command.authority);
    output.render(&AddressOutput {
        authority: command.authority.to_string(),
        programmatic_signer: programmatic_signer.to_string(),
        signer_program: signer_program.to_string(),
        verifier_program: ed25519::VERIFIER_ID.to_string(),
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AddressOutput {
    authority: String,
    programmatic_signer: String,
    signer_program: String,
    verifier_program: String,
}

impl fmt::Display for AddressOutput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.programmatic_signer.fmt(formatter)
    }
}

#[cfg(test)]
mod tests {
    use {super::*, serde_json::Value};

    #[test]
    fn derives_programmatic_signer_display_and_json() {
        let authority: Address = "AKnL4NNf3DGWZJS6cPknBuEGnVsV4A4m5tgebLHaRSZ9"
            .parse()
            .unwrap();
        assert!(authority.is_on_curve());
        let expected = "6FTqcgPmFRy4s2ZffMTksZ4FG3beWg9MCG2YTZ84kZk8";

        let display = run(AddressCommand { authority }, OutputFormat::Display).unwrap();
        assert_eq!(display, expected);

        let json = run(AddressCommand { authority }, OutputFormat::JsonCompact).unwrap();
        let parsed: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            parsed,
            serde_json::json!({
                "authority": authority.to_string(),
                "programmaticSigner": expected,
                "signerProgram": spl_programmatic_signer_interface::id().to_string(),
                "verifierProgram": ed25519::VERIFIER_ID.to_string(),
            })
        );
    }

    #[test]
    fn rejects_off_curve_authority() {
        let authority = Address::new_from_array([1; 32]);
        let pda = ed25519_programmatic_signer(&authority);
        assert!(!pda.is_on_curve());
        let error = run(AddressCommand { authority: pda }, OutputFormat::Display).unwrap_err();
        assert!(
            error.to_string().contains("is not an on-curve address"),
            "{error}"
        );
    }
}
