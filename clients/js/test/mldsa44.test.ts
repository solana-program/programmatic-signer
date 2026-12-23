import {
    AccountRole,
    address,
    appendTransactionMessageInstructions,
    blockhash,
    compileTransaction,
    createNoopSigner,
    createTransactionMessage,
    getAddressDecoder,
    getSignersFromInstruction,
    getTransactionSize,
    pipe,
    setTransactionMessageConfig,
    setTransactionMessageFeePayerSigner,
    setTransactionMessageLifetimeUsingBlockhash,
} from '@solana/kit';
import { describe, expect, it } from 'vitest';

import {
    ED25519_VERIFIER_PROGRAM_ADDRESS,
    PROGRAMMATIC_SIGNER_PROGRAM_ADDRESS,
    ed25519AuthoritySignature,
    findMlDsa44IdentityPda,
    findProgrammaticSignerPda,
    getExecuteInstruction,
    getRegisterMlDsa44IdentityInstructions,
    mlDsa44AuthoritySignature,
    parseExecuteInstruction,
} from '../src';

const getTestAddress = (byte: number) => getAddressDecoder().decode(new Uint8Array(32).fill(byte));
const verifier = getTestAddress(1);
const publicKey = new Uint8Array(1312).fill(7);
const identity = address('5hYj4uuQRANMPbsY1mikSobQYKtcXuwmaCQGyjFyGRwo');

describe('ML-DSA-44 identity', () => {
    it('matches Rust IdentityAccount::derive_address_and_bump and hashes only the supplied view', async () => {
        const input = new Uint8Array(1314);
        input.set(publicKey, 1);
        const pda = await findMlDsa44IdentityPda({ publicKey: input.subarray(1, -1), verifier });
        expect(pda).toEqual([identity, 253]);
        expect(await findProgrammaticSignerPda({ authority: pda[0], verifier })).toEqual([
            address('Cr9DDdFuYBXihXhaVJJc4uiNmi7zburdEH1mV28V3qA3'),
            255,
        ]);
    });

    it('binds the identity to both the public key and the verifier program', async () => {
        const other = publicKey.slice();
        other[other.length - 1] ^= 1;
        expect((await findMlDsa44IdentityPda({ publicKey: other, verifier }))[0]).not.toBe(identity);
        expect((await findMlDsa44IdentityPda({ publicKey, verifier: { address: getTestAddress(2) } }))[0]).not.toBe(
            identity,
        );
    });

    it('matches Rust registration and both growth instructions even if the key buffer is reused', async () => {
        const payer = createNoopSigner(getTestAddress(6));
        const key = publicKey.slice();
        const instructions = getRegisterMlDsa44IdentityInstructions({ payer, publicKey: key, verifier });
        key.fill(0);
        const [register, first, second] = await instructions;
        expect(register.programAddress).toBe(verifier);
        expect(register.data).toEqual(new Uint8Array([0, ...publicKey]));
        expect(register.accounts).toEqual([
            { address: payer.address, role: AccountRole.WRITABLE_SIGNER, signer: payer },
            { address: identity, role: AccountRole.WRITABLE },
            { address: address('11111111111111111111111111111111'), role: AccountRole.READONLY },
        ]);
        expect(getSignersFromInstruction(register)).toEqual([payer]);
        const grow = {
            programAddress: verifier,
            accounts: [{ address: identity, role: AccountRole.WRITABLE }],
            data: new Uint8Array([1]),
        };
        expect([first, second]).toEqual([grow, grow]);
    });

    it('fits a single v1 transaction with explicit registration resource limits', async () => {
        const payer = createNoopSigner(getTestAddress(6));
        const instructions = await getRegisterMlDsa44IdentityInstructions({ payer, publicKey, verifier });
        const message = pipe(
            createTransactionMessage({ version: 1 }),
            tx => setTransactionMessageFeePayerSigner(payer, tx),
            tx =>
                setTransactionMessageLifetimeUsingBlockhash(
                    { blockhash: blockhash(getTestAddress(9)), lastValidBlockHeight: 1n },
                    tx,
                ),
            tx =>
                setTransactionMessageConfig(
                    { computeUnitLimit: 1_400_000, loadedAccountsDataSizeLimit: 64 * 1024 * 1024 },
                    tx,
                ),
            tx => appendTransactionMessageInstructions(instructions, tx),
        );
        expect(getTransactionSize(compileTransaction(message))).toBe(1574);
    });

    it.each([1311, 1313])('rejects a %i-byte public key', async length => {
        const input = { publicKey: new Uint8Array(length), verifier };
        await expect(findMlDsa44IdentityPda(input)).rejects.toThrow('1312');
        await expect(
            getRegisterMlDsa44IdentityInstructions({ ...input, payer: createNoopSigner(getTestAddress(6)) }),
        ).rejects.toThrow('1312');
    });
});

describe('ML-DSA-44 authority signatures', () => {
    const signature = new Uint8Array(2420).fill(7);
    const input = {
        accountKeys: [
            getTestAddress(3),
            getTestAddress(4),
            identity,
            getTestAddress(5),
            PROGRAMMATIC_SIGNER_PROGRAM_ADDRESS,
        ],
        expectedNonce: getTestAddress(9),
        header: { numRequiredSignatures: 3, numReadonlySignedAccounts: 2, numReadonlyUnsignedAccounts: 1 },
        instructions: [{ programIdIndex: 4, accounts: [0, 3], data: new Uint8Array([4]) }],
        relaySigners: [],
        verifiers: [ED25519_VERIFIER_PROGRAM_ADDRESS, verifier],
    };

    it('defaults to the first verifier for a single scheme', () => {
        expect(mlDsa44AuthoritySignature(2, signature)).toEqual({ accountIndex: 2, verifierIndex: 0, signature });
    });

    it.each([64, 2419, 2421])('rejects a %i-byte signature', length => {
        expect(() => mlDsa44AuthoritySignature(2, new Uint8Array(length))).toThrow('2420');
    });

    it('matches Rust Instruction::Execute with Ed25519 and ML-DSA-44 signatures', () => {
        const ed = new Uint8Array(64).fill(3);
        const signatures = [ed25519AuthoritySignature(1, ed), mlDsa44AuthoritySignature(2, signature, 1)];
        const instruction = getExecuteInstruction({ ...input, signatures });
        const expected = new Uint8Array([
            3,
            2, // Execute, two signatures
            1,
            0,
            64,
            0,
            ...ed,
            2,
            1,
            0x74,
            0x09,
            ...signature, // 2420 bytes, little-endian u16
            0,
            2,
            3,
            2,
            1, // no relay signers, two verifiers, header
            ...new Uint8Array(32).fill(9),
            1,
            4,
            2,
            0,
            3,
            1,
            4,
        ]);
        expect(instruction.data).toEqual(expected);
        expect(parseExecuteInstruction(instruction).data.signatures).toEqual(signatures);
        expect(instruction.accounts.slice(-2)).toEqual(
            input.verifiers.map(address => ({ address, role: AccountRole.READONLY })),
        );
    });

    it.each([-1, 0.5, 2])('rejects verifier index %s outside the supplied list', verifierIndex => {
        const signatures = [{ accountIndex: 2, verifierIndex, signature }];
        expect(() => getExecuteInstruction({ ...input, signatures })).toThrow('Invalid verifier index');
    });

    it('rejects an authority outside the required signers', () => {
        const signatures = [{ accountIndex: 3, verifierIndex: 1, signature }];
        expect(() => getExecuteInstruction({ ...input, signatures })).toThrow('Invalid authority index');
    });

    it('derives the verifier count when the generated builder defaults a zero count', () => {
        const signatures = [mlDsa44AuthoritySignature(2, signature, 1)];
        const instruction = getExecuteInstruction({ ...input, signatures, numVerifiers: 0 });
        expect(parseExecuteInstruction(instruction).data.numVerifiers).toBe(input.verifiers.length);
    });

    it('rejects a resolved verifier count that would shift the account boundary', () => {
        const signatures = [{ accountIndex: 2, verifierIndex: 1, signature }];
        expect(() => getExecuteInstruction({ ...input, signatures, numVerifiers: 1 })).toThrow('verifier count');
    });
});
