import { address, assertIsSignatureBytes, type ReadonlyUint8Array } from '@solana/kit';

import { type AuthoritySignatureArgs } from './generated';

/** Program address of the Ed25519 verifier program, which checks Ed25519 authority signatures. */
export const ED25519_VERIFIER_PROGRAM_ADDRESS = address('Ed2551919x5ABczVoRKdw3VBzC1N6mnkgxgQWCcheMS6');

/**
 * Builds an Ed25519 `AuthoritySignatureArgs` entry after verifying that `signature` is exactly 64 bytes.
 *
 * `verifierIndex` is the position of {@link ED25519_VERIFIER_PROGRAM_ADDRESS} in the `Execute` instruction's
 * `verifiers` list.
 */
export function ed25519AuthoritySignature(
    accountIndex: number,
    signature: ReadonlyUint8Array,
    verifierIndex = 0,
): AuthoritySignatureArgs {
    assertIsSignatureBytes(signature);
    return { accountIndex, verifierIndex, signature };
}
