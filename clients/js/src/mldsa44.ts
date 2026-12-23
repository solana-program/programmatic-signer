import {
    AccountRole,
    address,
    getProgramDerivedAddress,
    type AccountSignerMeta,
    type Address,
    type HasAddress,
    type Instruction,
    type ProgramDerivedAddress,
    type ReadonlyUint8Array,
    type TransactionSigner,
} from '@solana/kit';

import { type AuthoritySignatureArgs } from './generated';

export const MLDSA44_PUBLIC_KEY_LENGTH = 1312;
export const MLDSA44_SIGNATURE_LENGTH = 2420;

type MlDsa44Identity = Readonly<{
    publicKey: ReadonlyUint8Array;
    verifier: Address | HasAddress;
}>;

async function resolveIdentity({ publicKey, verifier }: MlDsa44Identity) {
    if (publicKey.byteLength !== MLDSA44_PUBLIC_KEY_LENGTH) {
        throw new Error(`Expected a ${MLDSA44_PUBLIC_KEY_LENGTH}-byte ML-DSA-44 public key`);
    }
    const programAddress = typeof verifier === 'string' ? verifier : verifier.address;
    // Use the same key for the PDA and registration even if the caller reuses its buffer during hashing.
    const key = new Uint8Array(publicKey);
    const digest = await crypto.subtle.digest('SHA-256', key);
    const pda = await getProgramDerivedAddress({
        programAddress,
        seeds: ['mldsa44-identity', new Uint8Array(digest)],
    });
    return { key, pda, programAddress };
}

/** Derives the authority's identity account under the ML-DSA-44 verifier program. */
export async function findMlDsa44IdentityPda(input: MlDsa44Identity): Promise<ProgramDerivedAddress> {
    return (await resolveIdentity(input)).pda;
}

/**
 * Registers a new ML-DSA-44 identity and grows it twice to prepare the full key.
 * Submit all three in order in a v1 transaction before using the identity in `Execute`.
 * Set both v1 resource limits explicitly. Registration uses about 1.1 million compute units.
 * The Rust client test allows 1,400,000. Budget loaded account data for the verifier as well.
 */
export async function getRegisterMlDsa44IdentityInstructions(input: MlDsa44Identity & { payer: TransactionSigner }) {
    const { payer } = input;
    const payerMeta = {
        address: payer.address,
        role: AccountRole.WRITABLE_SIGNER,
        signer: payer,
    } as const satisfies AccountSignerMeta;
    const {
        key,
        pda: [identity],
        programAddress,
    } = await resolveIdentity(input);
    const grow = () =>
        ({
            programAddress,
            accounts: [{ address: identity, role: AccountRole.WRITABLE }],
            data: new Uint8Array([1]),
        }) as const;
    return [
        {
            programAddress,
            accounts: [
                payerMeta,
                { address: identity, role: AccountRole.WRITABLE },
                { address: address('11111111111111111111111111111111'), role: AccountRole.READONLY },
            ],
            data: new Uint8Array([0, ...key]),
        },
        grow(),
        grow(),
    ] as const satisfies readonly Instruction[];
}

/**
 * Builds an entry for a raw ML-DSA-44 signature over the serialized v1 execution message
 * with the context `spl-programmatic-signer`. Checks length only.
 *
 * `accountIndex` selects the identity account and `verifierIndex` selects its verifier in `Execute`.
 */
export function mlDsa44AuthoritySignature(
    accountIndex: number,
    signature: ReadonlyUint8Array,
    verifierIndex = 0,
): AuthoritySignatureArgs {
    if (signature.byteLength !== MLDSA44_SIGNATURE_LENGTH) {
        throw new Error(`Expected a ${MLDSA44_SIGNATURE_LENGTH}-byte ML-DSA-44 signature`);
    }
    return { accountIndex, verifierIndex, signature };
}
