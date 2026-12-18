# Programmatic Signer

Long-lived authorizations for Solana. Sign now, submit later.

Solana's blockhash expiration window can make offline signing and collecting multiple approvals difficult. Programmatic
Signer lets authorities sign long-lived messages off-chain, which a relayer can submit later. The program checks each
signature by invoking a verifier program for its signature scheme, advances a nonce to prevent replays, and invokes the
approved instructions via CPI with signer privilege granted to PDAs derived from the verifier and the authority's key.
These PDAs hold funds or serve as authorities for token, stake, and other accounts.

> [!WARNING]
> Deployed on Devnet only and not yet fully audited. The crates on crates.io are name placeholders and the npm package
> is not yet published.

- **Programmatic Signer:** `PgSigCFDRvhwqYKf7zxFeyKX3uk3u3Q8wPifH3HqQFJ`
- **Ed25519 Verifier:** `Ed2551919x5ABczVoRKdw3VBzC1N6mnkgxgQWCcheMS6`

## Documentation

See the [Programmatic Signer documentation](https://www.solana-program.com/docs/programmatic-signer) for setup, usage,
migration, and client guides.
