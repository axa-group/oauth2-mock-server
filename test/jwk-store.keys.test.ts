import { describe, it, expect } from 'vitest';

import { type JWK } from '../src';
import { ellipticCurveAlgs, getAlgCurve, privateToPublicKeyTransformer, rsaAlgs, supportedAlgs } from '../src/lib/jwk-store.keys';

import { getParsedKey } from './keys';

describe('privateToPublicKeyTransformer', () => {
  it('throws on unsupported algorithm', () => {
    const invalidKey = { alg: 'INVALID_ALG' } as JWK;
    expect(() => privateToPublicKeyTransformer(invalidKey)).toThrow("Unsupported algo 'INVALID_ALG'");
  });

  it('strips all private fields from an RSA (RS256) key', () => {
    const privateKey = getParsedKey('test-rs256-key.json') as JWK;

    for (const field of ['d', 'p', 'q', 'dp', 'dq', 'qi']) {
      expect(privateKey).toHaveProperty(field);
    }

    const publicKey = privateToPublicKeyTransformer(privateKey);

    for (const field of ['d', 'p', 'q', 'dp', 'dq', 'qi']) {
      expect(publicKey).not.toHaveProperty(field);
    }

    expect(publicKey).toMatchObject({
      kty: 'RSA',
      alg: 'RS256',
      kid: privateKey.kid,
    });
  });

  it('strips private fields from an EC (ES256) key', () => {
    const privateKey = getParsedKey('test-es256-key.json') as JWK;

    expect(privateKey).toHaveProperty('d');

    const publicKey = privateToPublicKeyTransformer(privateKey);

    expect(publicKey).not.toHaveProperty('d');

    expect(publicKey).toMatchObject({
      kty: 'EC',
      alg: 'ES256',
      kid: privateKey.kid,
    });
  });

  it('strips private fields from an EdDSA (OKP) key', () => {
    const privateKey = getParsedKey('test-eddsa-key.json') as JWK;

    expect(privateKey).toHaveProperty('d');

    const publicKey = privateToPublicKeyTransformer(privateKey);

    expect(publicKey).not.toHaveProperty('d');

    expect(publicKey).toMatchObject({
      kty: 'OKP',
      alg: 'EdDSA',
      kid: privateKey.kid,
    });
  });

  it('strips private fields from an Ed25519 (OKP) key', () => {
    const privateKey = getParsedKey('test-ed25519-key.json') as JWK;

    expect(privateKey).toHaveProperty('d');

    const publicKey = privateToPublicKeyTransformer(privateKey);

    expect(publicKey).not.toHaveProperty('d');

    expect(publicKey).toMatchObject({
      kty: 'OKP',
      alg: 'Ed25519',
      kid: privateKey.kid,
    });
  });

  it.each([
    'ML-DSA-44',
    'ML-DSA-65',
    'ML-DSA-87',
  ])('strips private fields from an AKP key (alg = %s)', (alg: string) => {
    const privateKey = { ...getParsedKey('test-mldsa65-key.json'), alg } as JWK;

    expect(privateKey).toHaveProperty('priv');

    const publicKey = privateToPublicKeyTransformer(privateKey);

    expect(publicKey).not.toHaveProperty('priv');

    expect(publicKey).toMatchObject({
      kty: 'AKP',
      alg,
      kid: privateKey.kid,
      pub: privateKey.pub,
    });
  });
});

describe('rsaAlgs', () => {
  it('lists the supported RSA based algorithms', () => {
    expect(rsaAlgs).toEqual(['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512']);
  });

  it('only lists supported algorithms', () => {
    for (const alg of rsaAlgs) {
      expect(supportedAlgs).toContain(alg);
    }
  });

  it.each([
    'ES256',
    'EdDSA',
    'Ed25519',
    'ML-DSA-44',
    'ML-DSA-65',
    'ML-DSA-87',
  ])('does not list non RSA algorithms (alg = %s)', (alg: string) => {
    expect(rsaAlgs).not.toContain(alg);
  });
});

describe('ellipticCurveAlgs', () => {
  it('lists the supported elliptic curve based algorithms', () => {
    expect(ellipticCurveAlgs).toEqual(['ES256', 'ES384', 'ES512', 'EdDSA', 'Ed25519']);
  });

  it('only lists supported algorithms', () => {
    for (const alg of ellipticCurveAlgs) {
      expect(supportedAlgs).toContain(alg);
    }
  });

  it.each(rsaAlgs)('does not list RSA based algorithms (alg = %s)', (alg: string) => {
    expect(ellipticCurveAlgs).not.toContain(alg);
  });
});

describe('getAlgCurve', () => {
  it.each([
    ['ES256', 'P-256'],
    ['ES384', 'P-384'],
    ['ES512', 'P-521'],
    ['EdDSA', 'Ed25519'],
    ['Ed25519', 'Ed25519'],
  ])('returns the curve of an elliptic curve based algorithm (alg = %s)', (alg: string, expectedCrv: string) => {
    expect(getAlgCurve(alg)).toBe(expectedCrv);
  });

  it.each([
    'RS256',
    'PS512',
    'dunno',
  ])('returns undefined for an algorithm not relying on an elliptic curve (alg = %s)', (alg: string) => {
    expect(getAlgCurve(alg)).toBeUndefined();
  });
});

describe('ML-DSA algorithms', () => {
  it.each([
    'ML-DSA-44',
    'ML-DSA-65',
    'ML-DSA-87',
  ])('are not considered as elliptic curve based (alg = %s)', (alg: string) => {
    expect(ellipticCurveAlgs).not.toContain(alg);
    expect(getAlgCurve(alg)).toBeUndefined();
  });
});
