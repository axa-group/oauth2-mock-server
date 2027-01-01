import { describe, it, expect, beforeAll } from 'vitest';

import { OAuth2Issuer } from '../src';
import type { JwtTransform, MutableToken } from '../src/lib/types';

import { getParsedKey } from './keys';
import { isMlDsaSupportedByRuntime, mlDsaUnsupportedError, verifyTokenWithKey } from './lib/test_helpers';

const isMlDsaSupported = await isMlDsaSupportedByRuntime();

describe('OAuth 2 issuer', () => {
  describe('URL handling', () => {
    it.each([
      {
        shouldIssuerUrlBeSuffixedWithATrailingSlash: undefined,
        value: 'https://issuer.example.com',
        expected: 'https://issuer.example.com'
      },
      {
        shouldIssuerUrlBeSuffixedWithATrailingSlash: false,
        value: 'https://issuer.example.com',
        expected: 'https://issuer.example.com'
      },
      {
        shouldIssuerUrlBeSuffixedWithATrailingSlash: true,
        value: 'https://issuer.example.com',
        expected: 'https://issuer.example.com/'
      },
      {
        shouldIssuerUrlBeSuffixedWithATrailingSlash: undefined,
        value: 'https://issuer.example.com/',
        expected: 'https://issuer.example.com/'
      },
      {
        shouldIssuerUrlBeSuffixedWithATrailingSlash: false,
        value: 'https://issuer.example.com/',
        expected: 'https://issuer.example.com'
      },
      {
        shouldIssuerUrlBeSuffixedWithATrailingSlash: true,
        value: 'https://issuer.example.com/',
        expected: 'https://issuer.example.com/'
      },
    ])('$value / $shouldIssuerUrlBeSuffixedWithATrailingSlash => $expected', ({
      shouldIssuerUrlBeSuffixedWithATrailingSlash,
      value,
      expected
    }) => {
      const issuer = new OAuth2Issuer(shouldIssuerUrlBeSuffixedWithATrailingSlash);
      issuer.url = value;
      expect(issuer.url).toBe(expected);
    });
  });

  let issuer: OAuth2Issuer;

  beforeAll(async () => {
    issuer = new OAuth2Issuer();
    issuer.url = 'https://issuer.example.com';

    await issuer.keys.add(getParsedKey('test-rs256-key.json'));
    await issuer.keys.add(getParsedKey('test-es256-key.json'));
    await issuer.keys.add(getParsedKey('test-eddsa-key.json'));
  });

  it('should not allow to build tokens for an unknown \'kid\'', async () => {
    await expect(() => issuer.buildToken({ kid: 'unknown-kid' })).rejects.toThrow('Cannot build token: Unknown key.');
  });

  it('should throw when building a token with no issuer url set', async () => {
    const issuerWithoutUrl = new OAuth2Issuer();
    await issuerWithoutUrl.keys.add(getParsedKey('test-rs256-key.json'));

    await expect(issuerWithoutUrl.buildToken()).rejects.toThrow('Unknown issuer url');
  });

  it.each([
    ['RS256', 3072],
    ['PS512', 4096],
  ])('should be able to build tokens signed with a generated RSA key of a given modulus length (alg = %s, modulusLength = %i)', async (alg: string, modulusLength: number) => {
    const sizedIssuer = new OAuth2Issuer();
    sizedIssuer.url = 'https://issuer.example.com';
    await sizedIssuer.keys.generate(alg, { kid: 'sized-key', modulusLength });

    const token = await sizedIssuer.buildToken({ kid: 'sized-key' });
    const decoded = await verifyTokenWithKey(sizedIssuer, token, 'sized-key');

    expect(decoded.protectedHeader).toEqual({ alg, typ: 'JWT', kid: 'sized-key' });
  });

  it.runIf(isMlDsaSupported).each([
    'ML-DSA-44',
    'ML-DSA-65',
    'ML-DSA-87',
  ])('should be able to build tokens signed with a generated post-quantum key (alg = %s)', async (alg: string) => {
    const pqIssuer = new OAuth2Issuer();
    pqIssuer.url = 'https://issuer.example.com';
    await pqIssuer.keys.generate(alg, { kid: 'pq-key' });

    const token = await pqIssuer.buildToken({ kid: 'pq-key', scopesOrTransform: 'urn:scope' });
    const decoded = await verifyTokenWithKey(pqIssuer, token, 'pq-key');

    expect(decoded.protectedHeader).toEqual({ alg, typ: 'JWT', kid: 'pq-key' });
    expect(decoded.payload).toMatchObject({ iss: pqIssuer.url, scope: 'urn:scope' });
  });

  it.runIf(isMlDsaSupported)('should be able to build tokens signed with an imported ML-DSA key', async () => {
    const pqIssuer = new OAuth2Issuer();
    pqIssuer.url = 'https://issuer.example.com';
    await pqIssuer.keys.add(getParsedKey('test-mldsa65-key.json'));

    const token = await pqIssuer.buildToken({ kid: 'test-mldsa65-key' });
    const decoded = await verifyTokenWithKey(pqIssuer, token, 'test-mldsa65-key');

    expect(decoded.protectedHeader).toEqual({ alg: 'ML-DSA-65', typ: 'JWT', kid: 'test-mldsa65-key' });
  });

  describe.skipIf(isMlDsaSupported)('when ML-DSA is not supported by the runtime', () => {
    it.each([
      'ML-DSA-44',
      'ML-DSA-65',
      'ML-DSA-87',
    ])('cannot build tokens signed with a generated post-quantum key (alg = %s)', async (alg: string) => {
      const pqIssuer = new OAuth2Issuer();
      pqIssuer.url = 'https://issuer.example.com';

      await expect(() => pqIssuer.keys.generate(alg, { kid: 'pq-key' })).rejects.toThrow(mlDsaUnsupportedError);
      await expect(() => pqIssuer.buildToken({ kid: 'pq-key' })).rejects.toThrow('Cannot build token: Unknown key.');
    });

    it('cannot build tokens signed with an imported ML-DSA key', async () => {
      const pqIssuer = new OAuth2Issuer();
      pqIssuer.url = 'https://issuer.example.com';

      await expect(() => pqIssuer.keys.add(getParsedKey('test-mldsa65-key.json'))).rejects.toThrow(mlDsaUnsupportedError);
      await expect(() => pqIssuer.buildToken({ kid: 'test-mldsa65-key' })).rejects.toThrow('Cannot build token: Unknown key.');
    });
  });

  it.each([
    ['test-rs256-key', "RS256"],
    ['test-es256-key', "ES256"],
    ['test-eddsa-key', "EdDSA"],
  ])('should be able to build tokens (%s)', async (kid: string, expectedAlg: string) => {
    const now = Math.floor(Date.now() / 1000);
    const expiresIn = 1000;

    const token = await issuer.buildToken({ kid, expiresIn });

    expect(token).toMatch(/^[\w-]+\.[\w-]+\.[\w-]+$/);

    const decoded = await verifyTokenWithKey(issuer, token, kid);

    expect(decoded.protectedHeader).toEqual({
      alg: expectedAlg,
      typ: 'JWT',
      kid
    });

    const p = decoded.payload;

    expect(p).toMatchObject({
      iss: issuer.url,
      iat: expect.any(Number),
      exp: expect.any(Number),
      nbf: expect.any(Number),
    });

    const parsedP = p as { iss: string; iat: number; exp: number; nbf: number };
    expect(parsedP.iat).toBeGreaterThanOrEqual(now);
    expect(parsedP.exp - parsedP.iat).toEqual(expiresIn);
    expect(parsedP.nbf).toBeLessThan(now);
  });

  // eslint-disable-next-line func-style
  const scopeInjector: JwtTransform = (_header, payload) => {
    payload['scope'] = "urn:scope-1 urn:scope-2";
  };

  it.each([
    ['urn:scope-1 urn:scope-2'],
    [['urn:scope-1', 'urn:scope-2']],
    [scopeInjector],
  ])('should be able to build tokens with a scope', async (scopes) => {
    const token = await issuer.buildToken({ kid: 'test-rs256-key', scopesOrTransform: scopes });

    const decoded = await verifyTokenWithKey(issuer, token, 'test-rs256-key');

    expect(decoded.payload).toHaveProperty("scope");

    expect(decoded.payload['scope']).toBe('urn:scope-1 urn:scope-2');
  });

  it('should be able to build tokens and modify the header or the payload before signing', async () => {
    // eslint-disable-next-line func-style
    const transform: JwtTransform = (header, payload) => {
      header['x5t'] = 'a-new-value';
      payload['sub'] = 'the-subject';
    };

    const token = await issuer.buildToken({ kid: 'test-rs256-key', scopesOrTransform: transform });

    const decoded = await verifyTokenWithKey(issuer, token, 'test-rs256-key');

    expect(decoded).toMatchObject({
      protectedHeader: { x5t: 'a-new-value' },
      payload: {
        sub: 'the-subject'
      },
    });
  });

  it('should be able to modify the headers except \'alg\' and the payload through a beforeSigning event', async () => {
    issuer.once('beforeSigning', (token: MutableToken) => {
      token.header['alg'] = 'an-algorithm'; //should be ignored
      token.header['typ'] = 'at+jwt';
      token.header['x5t'] = 'a-new-value';
      token.payload['sub'] = 'the-subject';
    });

    const token = await issuer.buildToken({ kid: 'test-rs256-key' });
    const decoded = await verifyTokenWithKey(issuer, token, 'test-rs256-key');

    expect(decoded).toMatchObject({
      protectedHeader: { x5t: 'a-new-value', typ: 'at+jwt', alg: issuer.keys.get('test-rs256-key')?.alg },
      payload: {
        sub: 'the-subject'
      },
    });
  });

});
