import {
    AccountRole,
    address as toAddress,
    createNoopSigner,
    getAddressDecoder,
    getTupleDecoder,
    lamports,
    type AccountMeta,
    type EncodedAccount,
    type ReadonlyUint8Array,
} from '@solana/kit';
import { describe, expect, it } from 'vitest';

import {
    ED25519_VERIFIER_PROGRAM_ADDRESS,
    NONCE_DISCRIMINATOR,
    PROGRAMMATIC_SIGNER_PROGRAM_ADDRESS,
    ProgrammaticSignerAccount,
    ProgrammaticSignerInstruction,
    decodeNonce,
    findProgrammaticSignerPda,
    getCloseNonceInstruction,
    getCloseNonceInstructionDataCodec,
    getConsumeNonceInstruction,
    getConsumeNonceInstructionDataCodec,
    getInitializeNonceInstruction,
    getInitializeNonceInstructionDataCodec,
    getNonceCodec,
    getNonceDecoder,
    getNonceDiscriminatorBytes,
    getNonceSize,
    getWithdrawNonceInstruction,
    getWithdrawNonceInstructionDataCodec,
    identifyProgrammaticSignerAccount,
    identifyProgrammaticSignerInstruction,
    parseCloseNonceInstruction,
    parseConsumeNonceInstruction,
    parseInitializeNonceInstruction,
    parseWithdrawNonceInstruction,
} from '../src';

const accountRoles = (instruction: Readonly<{ accounts: readonly AccountMeta[] }>) =>
    instruction.accounts.map(({ address, role }) => ({ address, role }));

describe('nonce instructions and PDAs', () => {
    const nonceBytes = new Uint8Array(32).fill(1);
    const authorityBytes = new Uint8Array(32).fill(2);
    const sampleNonceAddress = getAddressDecoder().decode(nonceBytes);
    const sampleAuthorityAddress = getAddressDecoder().decode(authorityBytes);
    const expectedNonceBytes = new Uint8Array([1, ...nonceBytes, ...authorityBytes, 42, 0, 0, 0, 0, 0, 0, 0]);
    const expectedNonce = {
        authority: sampleAuthorityAddress,
        discriminator: 1,
        initializeSlot: 42n,
        nonce: sampleNonceAddress,
    };
    const encodedAccount = (data: ReadonlyUint8Array): EncodedAccount => ({
        address: sampleNonceAddress,
        data,
        executable: false,
        lamports: lamports(1_000_000n),
        programAddress: PROGRAMMATIC_SIGNER_PROGRAM_ADDRESS,
        space: BigInt(data.length),
    });

    it('matches the Rust 73-byte Nonce account wire format', () => {
        expect(NONCE_DISCRIMINATOR).toBe(1);
        expect(getNonceDiscriminatorBytes()).toEqual(new Uint8Array([1]));
        expect(getNonceSize()).toBe(73);

        const codec = getNonceCodec();
        const encoded = codec.encode({
            authority: sampleAuthorityAddress,
            initializeSlot: 42n,
            nonce: sampleNonceAddress,
        });
        expect(encoded).toEqual(expectedNonceBytes);
        expect(identifyProgrammaticSignerAccount(encoded)).toBe(ProgrammaticSignerAccount.Nonce);
        expect(codec.decode(encoded)).toEqual(expectedNonce);
        expect(decodeNonce(encodedAccount(encoded)).data).toEqual(expectedNonce);
    });

    it('keeps getNonceDecoder composable inside container decoders', () => {
        const tupleDecoder = getTupleDecoder([getNonceDecoder(), getNonceDecoder()]);
        expect(tupleDecoder.decode(new Uint8Array([...expectedNonceBytes, ...expectedNonceBytes]))).toEqual([
            expectedNonce,
            expectedNonce,
        ]);
    });

    it.each([
        ['all-zero uninitialized', new Uint8Array(73)],
        ['zero tag with nonzero payload', new Uint8Array([0, ...expectedNonceBytes.slice(1)])],
        ['next tag', new Uint8Array([2, ...expectedNonceBytes.slice(1)])],
        ['max tag', new Uint8Array([255, ...expectedNonceBytes.slice(1)])],
        ['truncated 72 bytes', expectedNonceBytes.slice(0, 72)],
        ['trailing 74 bytes', new Uint8Array([...expectedNonceBytes, 0])],
    ])('rejects invalid Nonce account data in identifyProgrammaticSignerAccount (%s)', (_label, invalid) => {
        expect(() => identifyProgrammaticSignerAccount(invalid)).toThrow();
    });

    it('rejects truncated Nonce account data in decodeNonce', () => {
        const truncated = expectedNonceBytes.slice(0, 72);
        expect(() => getNonceCodec().decode(truncated)).toThrow();
        expect(() => decodeNonce(encodedAccount(truncated))).toThrow();
    });

    it('derives the Ed25519 ProgrammaticSigner PDA matching Rust golden vector', async () => {
        const authority = toAddress('AKnL4NNf3DGWZJS6cPknBuEGnVsV4A4m5tgebLHaRSZ9');
        const [edPda] = await findProgrammaticSignerPda({
            authority,
            verifier: ED25519_VERIFIER_PROGRAM_ADDRESS,
        });
        expect(edPda).toBe('6FTqcgPmFRy4s2ZffMTksZ4FG3beWg9MCG2YTZ84kZk8');
    });

    it.each([
        [
            'initializeNonce',
            getInitializeNonceInstructionDataCodec().encode({}),
            getInitializeNonceInstructionDataCodec().decode(new Uint8Array([0])),
            [0],
            { discriminator: 0 },
            ProgrammaticSignerInstruction.InitializeNonce,
        ],
        [
            'withdrawNonce',
            getWithdrawNonceInstructionDataCodec().encode({ lamports: 0x0807060504030201n }),
            getWithdrawNonceInstructionDataCodec().decode(new Uint8Array([1, 1, 2, 3, 4, 5, 6, 7, 8])),
            [1, 1, 2, 3, 4, 5, 6, 7, 8],
            { discriminator: 1, lamports: 0x0807060504030201n },
            ProgrammaticSignerInstruction.WithdrawNonce,
        ],
        [
            'closeNonce',
            getCloseNonceInstructionDataCodec().encode({}),
            getCloseNonceInstructionDataCodec().decode(new Uint8Array([2])),
            [2],
            { discriminator: 2 },
            ProgrammaticSignerInstruction.CloseNonce,
        ],
        [
            'consumeNonce',
            getConsumeNonceInstructionDataCodec().encode({}),
            getConsumeNonceInstructionDataCodec().decode(new Uint8Array([4])),
            [4],
            { discriminator: 4 },
            ProgrammaticSignerInstruction.ConsumeNonce,
        ],
    ])('matches the Rust wire format for %s', (_name, bytes, decoded, expectedBytes, expectedData, expectedKind) => {
        expect(Array.from(bytes)).toEqual(expectedBytes);
        expect(decoded).toEqual(expectedData);
        expect(identifyProgrammaticSignerInstruction(bytes)).toBe(expectedKind);
    });

    it('builds account roles for initializeNonce, consumeNonce, withdrawNonce, and closeNonce', () => {
        const decoder = getAddressDecoder();
        const authority = createNoopSigner(decoder.decode(new Uint8Array(32).fill(1)));
        const nonceAccount = decoder.decode(new Uint8Array(32).fill(2));
        const destination = decoder.decode(new Uint8Array(32).fill(3));

        const initialize = getInitializeNonceInstruction({ authority: authority.address, nonceAccount });
        expect(initialize.programAddress).toBe(PROGRAMMATIC_SIGNER_PROGRAM_ADDRESS);
        expect(accountRoles(initialize)).toEqual([
            { address: nonceAccount, role: AccountRole.WRITABLE },
            { address: authority.address, role: AccountRole.READONLY },
            { address: toAddress('SysvarS1otHashes111111111111111111111111111'), role: AccountRole.READONLY },
        ]);
        expect(parseInitializeNonceInstruction(initialize).data).toEqual({ discriminator: 0 });

        const consume = getConsumeNonceInstruction({ authority, nonceAccount });
        expect(consume.programAddress).toBe(PROGRAMMATIC_SIGNER_PROGRAM_ADDRESS);
        expect(accountRoles(consume)).toEqual([
            { address: authority.address, role: AccountRole.READONLY_SIGNER },
            { address: nonceAccount, role: AccountRole.WRITABLE },
        ]);
        expect(parseConsumeNonceInstruction(consume).data).toEqual({ discriminator: 4 });

        const expectedWithdrawAccounts = [
            { address: authority.address, role: AccountRole.READONLY_SIGNER },
            { address: nonceAccount, role: AccountRole.WRITABLE },
            { address: destination, role: AccountRole.WRITABLE },
        ];

        const withdraw = getWithdrawNonceInstruction({ authority, nonceAccount, destination, lamports: 100 });
        expect(withdraw.programAddress).toBe(PROGRAMMATIC_SIGNER_PROGRAM_ADDRESS);
        expect(accountRoles(withdraw)).toEqual(expectedWithdrawAccounts);
        expect(parseWithdrawNonceInstruction(withdraw).data).toEqual({ discriminator: 1, lamports: 100n });

        const close = getCloseNonceInstruction({ authority, nonceAccount, destination });
        expect(close.programAddress).toBe(PROGRAMMATIC_SIGNER_PROGRAM_ADDRESS);
        expect(accountRoles(close)).toEqual(expectedWithdrawAccounts);
        expect(parseCloseNonceInstruction(close).data).toEqual({ discriminator: 2 });
    });
});
