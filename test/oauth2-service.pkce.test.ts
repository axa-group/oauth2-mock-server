import { describe, it, expect } from 'vitest';

import type { CodeChallenge, PKCEAlgorithm } from '../src';
import {
  assertCodeVerifierMatches,
  createPKCECodeChallenge,
  createPKCEVerifier,
  isSupportedPkceAlgorithm,
  isValidPkceCodeChallenge,
  isValidPkceCodeVerifier,
  pkceVerifierMatchesChallenge,
} from '../src/lib/oauth2-service.pkce';

describe('PKCE utilities', () => {
  it('should accept a valid PKCE code_verifier', () => {
    const verifier128 =
      'PXa7p8YHHUAJGrcG2eW0x7FY_EBtRTlaUHnyz1jKWnNp0G-2HZt9KjA0UOp87DmuIqoV4Y_owVsM-QICvrSa5dWxOndVEhSsFMMgy68AYkw4PGHkGaN_aIRIHJ8mQ4EZ';
    const verifier42 = 'xyo94uhy3zKvgB0NJwLms86SwcjtWviEOpkBnGgaLlo';
    expect(isValidPkceCodeVerifier(verifier128)).toBe(true);
    expect(isValidPkceCodeVerifier(verifier42)).toBe(true);

    const verifierWith129chars = `${verifier128}a`;
    expect(isValidPkceCodeVerifier(verifierWith129chars)).toBe(false);
    expect(
      isValidPkceCodeVerifier(verifier42.slice(0, verifier42.length - 1))
    ).toBe(false);
  });

  it.each([
    ['plain', true],
    ['S256', true],
    ['s256', false],
    ['', false],
  ])('should tell whether a method is supported ("%s")', (method, expected) => {
    expect(isSupportedPkceAlgorithm(method)).toBe(expected);
  });

  it.each([
    ['43 characters', 'a'.repeat(43), true],
    ['128 characters', 'a'.repeat(128), true],
    ['42 characters', 'a'.repeat(42), false],
    ['129 characters', 'a'.repeat(129), false],
    ['base64 padding', `${'a'.repeat(43)}=`, false],
  ])('should validate the format of a code_challenge (%s)', (_case, challenge, expected) => {
    expect(isValidPkceCodeChallenge(challenge)).toBe(expected);
  });

  it('should create a valid code_verifier', () => {
    expect(isValidPkceCodeVerifier(createPKCEVerifier())).toBe(true);
  });

  it('should create a valid code_challenge', async () => {
    const verifier = 'xyo94uhy3zKvgB0NJwLms86SwcjtWviEOpkBnGgaLlo';
    const expectedChallenge = 'b7elB7ZyxIXgFyvBznKvxl7wOB-H17Pz0a3B62NIMFI';
    const generatedCodeChallenge = await createPKCECodeChallenge(verifier, 'S256');
    expect(generatedCodeChallenge).toBe(expectedChallenge);
    const expectedCodeLength = 43;
    expect(
      await createPKCECodeChallenge(createPKCEVerifier(), 'S256')
    ).toHaveLength(expectedCodeLength);
  });

  it('should match code_verifier and code_challenge', async () => {
    const verifier = createPKCEVerifier();
    const codeChallengeMethod = 'S256';
    const challenge: CodeChallenge = {
      challenge: await createPKCECodeChallenge(verifier, codeChallengeMethod),
      method: codeChallengeMethod,
    };
    expect(await pkceVerifierMatchesChallenge(verifier, challenge)).toBe(true);
  });

  it.each([
    ['a matching code_verifier', 'short', { challenge: 'short', method: 'plain' }],
    ['neither a code_verifier nor a code_challenge', undefined, undefined],
  ] as [string, string | undefined, CodeChallenge | undefined][])('should accept %s', async (_case, verifier, challenge) => {
    await expect(assertCodeVerifierMatches(verifier, challenge)).resolves.toBeUndefined();
  });

  it.each([
    ['a mismatching code_verifier', 'other', { challenge: 'short', method: 'plain' }, 'invalid_grant', 'code_verifier provided does not match code_challenge'],
    ['a missing code_verifier', undefined, { challenge: 'short', method: 'plain' }, 'invalid_request', 'code_verifier required'],
    ['a code_verifier without a code_challenge', 'short', undefined, 'invalid_grant', 'code_challenge required'],
  ] as [string, string | undefined, CodeChallenge | undefined, string, string][])('should reject %s', async (_case, verifier, challenge, error, message) => {
    await expect(assertCodeVerifierMatches(verifier, challenge)).rejects.toMatchObject({ error, message });
  });

  it('should throw on an unsupported method', async () => {
    const verifier = createPKCEVerifier();
    await expect(
      createPKCECodeChallenge(verifier, 'BAD-METHOD' as PKCEAlgorithm)
    ).rejects.toThrow('Unsupported PKCE method ("BAD-METHOD")');
  });
});
