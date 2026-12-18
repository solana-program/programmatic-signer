pub(crate) mod address;
pub(crate) mod migrate;
pub(crate) mod nonce;
pub(crate) mod transaction;

use {
    crate::{
        cli::{Cli, Command},
        client::Client,
    },
    anyhow::Result,
    clap::ArgMatches,
    solana_address::Address,
    spl_programmatic_signer_interface::{pda::ProgrammaticSigner, schemes::ed25519},
};

/// Derives the Ed25519 programmatic signer PDA for `authority` under the default program ID.
pub(crate) fn ed25519_programmatic_signer(authority: &Address) -> Address {
    ProgrammaticSigner::derive_address(
        &spl_programmatic_signer_interface::id(),
        &ed25519::VERIFIER_ID,
        authority,
    )
}

pub(crate) async fn run(cli: Cli, matches: ArgMatches) -> Result<String> {
    match cli.command {
        Command::Address(command) => address::run(command, cli.output),
        Command::Migrate(command) => {
            let client = Client::new(cli.client, matches)?;
            migrate::run(command, &client, cli.output).await
        }
        Command::Nonce(command) => {
            let client = Client::new(cli.client, matches)?;
            nonce::run(command, &client, cli.output).await
        }
        Command::Transaction(command) => {
            let client = Client::new(cli.client, matches)?;
            transaction::run(command, &client, cli.output).await
        }
    }
}
