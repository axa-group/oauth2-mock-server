import { generateKeyPairSync } from 'node:crypto';

import { describe, it, expect } from 'vitest';

import { JWKStore, type JWK } from '../src';
import { privateToPublicKeyTransformer, rsaAlgs, supportedAlgs } from '../src/lib/jwk-store.keys';

import { getParsedKey } from './keys';
import { isMlDsaSupportedByRuntime, mlDsaUnsupportedError } from './lib/test_helpers';

const isMlDsaSupported = await isMlDsaSupportedByRuntime();

function rsaModulusBitLength(jwk: JWK): number {
  expect(typeof jwk.n).toBe('string');

  const modulus = Buffer.from(jwk.n!, 'base64url');
  const mostSignificantByte = modulus[0]!;
  const mostSignificantByteBitLength = 32 - Math.clz32(mostSignificantByte);

  return (modulus.byteLength - 1) * 8 + mostSignificantByteBitLength;
}

function createRsaJwk(modulusLength: number, alg: string): Record<string, unknown> {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength });
  const jwk = privateKey.export({ format: 'jwk' });

  return { ...jwk, alg, kid: 'rsa-key' };
}

describe('JWK Store', () => {
  describe('generate()', () => {
    it.each([
      ["RSASSA-PKCS1-v1_5", "RS256", "RSA"],
      ["RSASSA-PKCS1-v1_5", "RS384", "RSA"],
      ["RSASSA-PKCS1-v1_5", "RS512", "RSA"],
      ["RSASSA-PSS", "PS256", "RSA"],
      ["RSASSA-PSS", "PS384", "RSA"],
      ["RSASSA-PSS", "PS512", "RSA"],
      ["ECDSA", "ES256", "EC"],
      ["ECDSA", "ES384", "EC"],
      ["ECDSA", "ES512", "EC"],
      ["EdDSA", "Ed25519", "OKP"],
    ])('should be able to generate a new %s based key (alg = %s)', async (_kind: string, alg: string, expectedKty: string) => {
      const store = new JWKStore();
      const key = await store.generate(alg);
      expect(key).toMatchObject({
        alg: alg,
        kty: expectedKty,
        kid: expect.stringMatching(/^[\w-]+$/),
      });
    });

    it.each([
      "Ed25519",
    ])('should be able to generate a new EdDSA based key (crv = %s)', async (crv: string) => {
      const store = new JWKStore();
      const key = await store.generate('EdDSA', { crv });
      expect(key).toMatchObject({
        alg: 'EdDSA',
        kty: 'OKP',
        crv,
        kid: expect.stringMatching(/^[\w-]+$/),
      });
    });

    it.each([
      "RS123",
      "dunno",
    ])('throws on unsupported algs (alg = %s)', async (alg: string) => {
      const store = new JWKStore();

      await expect(() => store.generate(alg)).rejects.toThrow(`Unsupported JWK "alg" value ("${alg}")`);
    });

    it.each([
      'RSA-OAEP',
      'RSA-OAEP-256',
      'ECDH-ES',
      'ECDH-ES+A128KW',
    ])('throws on encryption algs which cannot be used to sign tokens (alg = %s)', async (alg: string) => {
      const store = new JWKStore();

      await expect(() => store.generate(alg)).rejects.toThrow(`Unsupported JWK "alg" value ("${alg}")`);
      expect(store.toJSON()).toHaveLength(0);
    });

    it('reports an unsupported alg before validating the options', async () => {
      const store = new JWKStore();

      await expect(() => store.generate('dunno', { crv: 'Ed25519' })).rejects.toThrow('Unsupported JWK "alg" value ("dunno")');
    });

    it.each([
      "Ed007",
      "dunno",
    ])('throws on unsupported crv for EdDSA alg (crv = %s)', async (crv: string) => {
      const store = new JWKStore();

      await expect(() => store.generate('EdDSA', { crv })).rejects.toThrow("Invalid or unsupported crv option provided, supported values are: Ed25519");
    });

    it.each([
      ['ES256', 'P-256', 'EC'],
      ['ES384', 'P-384', 'EC'],
      ['ES512', 'P-521', 'EC'],
      ['EdDSA', 'Ed25519', 'OKP'],
      ['Ed25519', 'Ed25519', 'OKP'],
    ])('should be able to generate a key when providing the crv of the alg (alg = %s, crv = %s)', async (alg: string, crv: string, expectedKty: string) => {
      const store = new JWKStore();
      const key = await store.generate(alg, { crv });

      expect(key).toMatchObject({ alg, kty: expectedKty, crv });
    });

    it.each([
      ['ES256', 'P-384', 'P-256'],
      ['ES384', 'Ed25519', 'P-384'],
      ['ES512', 'P-256', 'P-521'],
      ['Ed25519', 'X25519', 'Ed25519'],
      ['EdDSA', 'P-256', 'Ed25519'],
    ])('throws when providing a crv not matching the alg (alg = %s, crv = %s)', async (alg: string, crv: string, expectedCrv: string) => {
      const store = new JWKStore();

      await expect(() => store.generate(alg, { crv })).rejects.toThrow(
        `Invalid or unsupported crv option provided, supported values are: ${expectedCrv}`,
      );
    });

    it.each([
      ['RS256', 'Ed25519'],
      ['PS512', 'P-256'],
    ])('throws when providing a crv for a non elliptic curve based alg (alg = %s, crv = %s)', async (alg: string, crv: string) => {
      const store = new JWKStore();

      await expect(() => store.generate(alg, { crv })).rejects.toThrow(
        'The crv option is only supported for elliptic curve based algorithms (ES256, ES384, ES512, EdDSA, Ed25519)',
      );
    });

    it('does not add the key to the store when the crv is rejected', async () => {
      const store = new JWKStore();

      await expect(() => store.generate('ES256', { crv: 'P-384' })).rejects.toThrow();

      expect(store.toJSON()).toHaveLength(0);
    });

    it.each([
      'RS256',
      'PS512',
    ])('generates 2048-bit RSA keys by default (alg = %s)', async (alg: string) => {
      const store = new JWKStore();
      const key = await store.generate(alg);

      expect(rsaModulusBitLength(key)).toBe(2048);
    });

    it.each([
      ['RS256', 2048],
      ['RS256', 3072],
      ['RS256', 4096],
      ['RS384', 3072],
      ['RS512', 4096],
      ['PS256', 3072],
      ['PS384', 4096],
      ['PS512', 2048],
      ['RS256', 2050],
      ['PS256', 3000],
      ['RS512', 4104],
    ])('should be able to generate an RSA key with a given modulus length (alg = %s, modulusLength = %i)', async (alg: string, modulusLength: number) => {
      const store = new JWKStore();
      const key = await store.generate(alg, { modulusLength, kid: 'sized-key' });

      expect(key).toMatchObject({ alg, kty: 'RSA', kid: 'sized-key' });
      expect(rsaModulusBitLength(key)).toBe(modulusLength);
      expect(store.get('sized-key')).toBe(key);
    });

    it.each([
      0,
      -2048,
      512,
      1024,
      2047,
      2049,
      2048.5,
      3001,
      4097,
      Number.NaN,
      Number.POSITIVE_INFINITY,
    ])('throws on unsupported RSA modulus length (modulusLength = %s)', async (modulusLength: number) => {
      const store = new JWKStore();

      await expect(() => store.generate('RS256', { modulusLength })).rejects.toThrow(
        'Invalid modulusLength option provided, an even integer of at least 2048 is required',
      );
    });

    it.each([
      'ES256',
      'EdDSA',
      'Ed25519',
    ])('throws when providing a modulus length for a non RSA alg (alg = %s)', async (alg: string) => {
      const store = new JWKStore();

      await expect(() => store.generate(alg, { modulusLength: 2048 })).rejects.toThrow(
        'The modulusLength option is only supported for RSA based algorithms (RS256, RS384, RS512, PS256, PS384, PS512)',
      );
    });

    it('reports an unsupported alg before validating the modulusLength option', async () => {
      const store = new JWKStore();

      await expect(() => store.generate('dunno', { modulusLength: 2048 })).rejects.toThrow('Unsupported JWK "alg" value ("dunno")');
    });

    it('does not add the key to the store when the modulus length is rejected', async () => {
      const store = new JWKStore();

      await expect(() => store.generate('RS256', { modulusLength: 1024 })).rejects.toThrow();

      expect(store.toJSON()).toHaveLength(0);
    });

    it.each([
      ['RS256', ['e', 'n', 'd', 'p', 'q', 'dp', 'dq', 'qi']]
    ])('should return the private key of a key (alg = %s)', async (alg: string, expectedProps: string[]) => {
      const store = new JWKStore();
      const jwk = await store.generate(alg);

      for (const prop of expectedProps) {
        expect(jwk).toHaveProperty(prop);
      }
    });
  });

  describe("add()", () => {
    it.each([
      ['RSA', getParsedKey('test-rs256-key.json')],
      ['EC', getParsedKey('test-es256-key.json')],
      ['OKP', getParsedKey('test-eddsa-key.json')],
      ['OKP', getParsedKey('test-ed25519-key.json')],
    ])('should be able to add a JWK key to the store (kty = %s)', async (keyType, testKey) => {
      const store = new JWKStore();
      const key = await store.add(testKey);

      expect(key).toMatchObject({
        kty: keyType,
        kid: testKey.kid,
      });
    });

    it.each([
      ['RSA', getParsedKey('test-rs256-key.json')],
      ['EC', getParsedKey('test-es256-key.json')],
      ['OKP', getParsedKey('test-eddsa-key.json')],
      ['OKP', getParsedKey('test-ed25519-key.json')],
    ])('throws when serialized key lacks the "alg" property (kty = %s)', async (_keyType, testKey) => {
      const store = new JWKStore();

      delete testKey.alg;

      await expect(() => store.add(testKey)).rejects.toThrow('Unspecified JWK "alg" property');
    });

    it.each([
      ['RSA', getParsedKey('test-rs256-key.json')],
      ['EC', getParsedKey('test-es256-key.json')],
      ['OKP', getParsedKey('test-eddsa-key.json')],
      ['OKP', getParsedKey('test-ed25519-key.json')],
    ])('throws when serialized key contains an unsupported "alg" value (kty = %s)', async (_keyType, testKey) => {
      const store = new JWKStore();

      testKey.alg = "DUNNO256";

      await expect(() => store.add(testKey)).rejects.toThrow('Unsupported JWK "alg" value ("DUNNO256")');
    });

    it('throws when serialized RSA key is public"', async () => {
      const store = new JWKStore();

      const testKey = getParsedKey('test-rs256-key.json');

      const publicKey = privateToPublicKeyTransformer(testKey as JWK);

      await expect(() => store.add(publicKey)).rejects.toThrow('Invalid JWK type. No "private" key related data has been found.');
    });

    it.each(rsaAlgs)('throws when adding an RSA key with a modulus shorter than 2048 bits (alg = %s)', async (alg: string) => {
      const store = new JWKStore();
      const testKey = createRsaJwk(1024, alg);

      await expect(() => store.add(testKey)).rejects.toThrow('Invalid RSA key, a modulus length of at least 2048 bits is required (got 1024 bits)');
      expect(store.toJSON()).toHaveLength(0);
    });

    it('accepts an RSA key with a non standard modulus length', async () => {
      const store = new JWKStore();
      const testKey = createRsaJwk(4104, 'RS256');

      const key = await store.add(testKey);

      expect(rsaModulusBitLength(key)).toBe(4104);
      expect(store.get('rsa-key')).toBe(key);
    });

    it('throws when serialized EC key is public"', async () => {
      const store = new JWKStore();

      const testKey = getParsedKey('test-es256-key.json');

      delete testKey.d;

      await expect(() => store.add(testKey)).rejects.toThrow('Invalid JWK type. No "private" key related data has been found.');
    });


    it('throws when serialized OKP key is public"', async () => {
      const store = new JWKStore();

      const testKey = getParsedKey('test-eddsa-key.json');

      delete testKey.d;

      await expect(() => store.add(testKey)).rejects.toThrow('Invalid JWK type. No "private" key related data has been found.');
    });

    it('throws when adding an EdDSA key with an unsupported crv', async () => {
      const store = new JWKStore();

      const testKey = getParsedKey('test-eddsa-key.json');
      testKey.crv = 'Ed448';

      await expect(() => store.add(testKey)).rejects.toThrow(
        'Invalid or unsupported crv option provided, supported values are: Ed25519',
      );
    });

    it('throws when adding an EdDSA key with an explicitly undefined crv', async () => {
      const store = new JWKStore();

      const testKey = getParsedKey('test-eddsa-key.json');
      testKey.crv = undefined;

      await expect(() => store.add(testKey)).rejects.toThrow(
        'Invalid or unsupported crv option provided, supported values are: Ed25519',
      );
    });

    it.each([
      ['ES256', 'P-384', 'test-es256-key.json', 'P-256'],
      ['ES384', 'P-256', 'test-es256-key.json', 'P-384'],
      ['ES512', 'P-256', 'test-es256-key.json', 'P-521'],
      ['Ed25519', 'Ed448', 'test-ed25519-key.json', 'Ed25519'],
    ])('throws when adding a key whose crv does not match the alg (alg = %s, crv = %s)', async (alg, crv, filename, expectedCrv) => {
      const store = new JWKStore();

      const testKey = getParsedKey(filename);
      testKey.alg = alg;
      testKey.crv = crv;

      await expect(() => store.add(testKey)).rejects.toThrow(
        `Invalid or unsupported crv option provided, supported values are: ${expectedCrv}`,
      );
      expect(store.toJSON()).toHaveLength(0);
    });

    it.each([
      ['ES256', 'test-es256-key.json', 'P-256'],
      ['EdDSA', 'test-eddsa-key.json', 'Ed25519'],
      ['Ed25519', 'test-ed25519-key.json', 'Ed25519'],
    ])('throws when adding an elliptic curve key without a crv (alg = %s)', async (_alg, filename, expectedCrv) => {
      const store = new JWKStore();

      const testKey = getParsedKey(filename);
      delete testKey.crv;

      await expect(() => store.add(testKey)).rejects.toThrow(
        `Invalid or unsupported crv option provided, supported values are: ${expectedCrv}`,
      );
      expect(store.toJSON()).toHaveLength(0);
    });

    it('adding a key will overwrite an existing key in the store bearing the same "kid"', async () => {
      const store = new JWKStore();

      const one = getParsedKey('test-rs256-key.json');
      expect(one.kty).toBe("RSA");
      one.kid = "new_id";
      await store.add(one);

      const retrievedOne = store.get("new_id");
      expect(retrievedOne).not.toBeNull();
      expect(retrievedOne!.kty).toEqual(one.kty);

      const two = getParsedKey('test-es256-key.json');
      expect(two.kty).toBe("EC");
      two.kid = "new_id";
      await store.add(two);

      const retrievedTwo = store.get("new_id");
      expect(retrievedTwo).not.toBeNull();
      expect(retrievedTwo!.kty).toEqual(two.kty);
    });
  });

  describe("get()", () => {
    it('should be able to retrieve a key by its \'kid\'', async () => {
      const store = new JWKStore();
      const key1 = await store.generate('RS256', { kid: 'key-one' });
      const key2 = await store.generate('RS256', { kid: 'key-two' });

      expect(key1.kid).not.toEqual(key2.kid);

      const stored1 = store.get('key-one');
      const stored2a = store.get('key-two');
      const stored2b = store.get('key-two');
      const stored3 = store.get('non-existing-kid');

      expect(stored1).toBe(key1);
      expect(stored2a).toBe(key2);
      expect(stored2b).toBe(key2);
      expect(stored3).toBeUndefined();
    });

    it('should be able to retrieve keys in a round-robin manner', async () => {
      const store = new JWKStore();
      await store.generate('RS256', { kid: 'key-one' });
      await store.generate('RS256', { kid: 'key-two' });
      await store.generate('RS256', { kid: 'key-three' });

      const key1 = store.get();
      expect(key1).not.toBeNull();

      const key2 = store.get();
      expect(key2).not.toBeNull();
      expect(key2!.kid).not.toEqual(key1!.kid);

      const key3 = store.get();
      expect(key3).not.toBeNull();
      expect(key3!.kid).not.toEqual(key1!.kid);
      expect(key3!.kid).not.toEqual(key2!.kid);

      const key4 = store.get();
      expect(key4).not.toBeNull();
      expect(key4!.kid).toEqual(key1!.kid);
    });

    it('should return undefined when trying to retrieve a key from an empty store', () => {
      const store = new JWKStore();

      const res1 = store.get();
      const res2 = store.get('non-existing-kid');

      expect(res1).toBeUndefined();
      expect(res2).toBeUndefined();
    });
  });

  describe("toJSON()", () => {
    it.each([
      undefined,
      true,
      false
    ])('should be able to produce a JSON representation of the public keys in the key store (including private fields: %s)', async (shouldIncludePrivates?: boolean) => {
      const store = new JWKStore();
      await store.generate('RS256', { kid: 'key-one' });
      await store.generate('RS256', { kid: 'key-two' });
      await store.generate('RS256', { kid: 'key-three' });

      const jwks = store.toJSON(shouldIncludePrivates);
      expect(jwks).toHaveProperty("keys");
      expect(jwks).toBeInstanceOf(Array);

      expect(jwks).toHaveLength(3);

      for (const key of jwks) {
        expect(key).toBeInstanceOf(Object);
        expect(key).toHaveProperty("kid");
        expect(typeof (key).kid).toBe("string");
      }

      expect(jwks.map((key) => key.kid).sort()).toEqual(['key-one', 'key-three', 'key-two']);

      jwks.forEach((jwk) => {
        expect(store.get(jwk.kid)).not.toBeNull();

        ['e', 'n'].forEach((prop) => {
          expect(jwk).toHaveProperty(prop);
        });

        ['d', 'p', 'q', 'dp', 'dq', 'qi'].forEach((prop) => {
          const isExposed = prop in jwk;
          const shouldBeExposed = shouldIncludePrivates === true;
          expect(isExposed).toEqual(shouldBeExposed);
        });
      });
    });

    it.each([
      ['RSA', getParsedKey('test-rs256-key.json'), ['d', 'p', 'q', 'dp', 'dq', 'qi']],
      ['EC', getParsedKey('test-es256-key.json'), ['d']],
      ['OKP', getParsedKey('test-eddsa-key.json'), ['d']],
      ['OKP (Ed25519 alg)', getParsedKey('test-ed25519-key.json'), ['d']],
    ])('properly removes private fields from key when requesting it (kty = %s)', async (_keyType, testKey, fields) => {
      const store = new JWKStore();

      await store.add(testKey);
      const keys = store.toJSON(false);
      expect(keys).toHaveLength(1);

      const key = keys[0];

      fields.forEach(prop => {
        expect(key).not.toHaveProperty(prop);
      });
    });
  });

  describe('ML-DSA (post-quantum)', () => {
    const mlDsaAlgs = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];

    it('advertises ML-DSA algorithms as supported', () => {
      for (const alg of mlDsaAlgs) {
        expect(supportedAlgs).toContain(alg);
      }
    });

    it('throws when providing a modulus length for an ML-DSA alg', async () => {
      const store = new JWKStore();

      await expect(() => store.generate('ML-DSA-65', { modulusLength: 2048 })).rejects.toThrow(
        'The modulusLength option is only supported for RSA based algorithms',
      );
    });

    it('throws when providing a crv for an ML-DSA alg', async () => {
      const store = new JWKStore();

      await expect(() => store.generate('ML-DSA-65', { crv: 'Ed25519' })).rejects.toThrow(
        'The crv option is only supported for elliptic curve based algorithms (ES256, ES384, ES512, EdDSA, Ed25519)',
      );
    });

    describe.runIf(isMlDsaSupported)('when supported by the runtime', () => {
      it.each(mlDsaAlgs)('should be able to generate a new ML-DSA based key (alg = %s)', async (alg: string) => {
        const store = new JWKStore();
        const key = await store.generate(alg);

        expect(key).toMatchObject({
          alg,
          kty: 'AKP',
          kid: expect.stringMatching(/^[\w-]+$/),
          pub: expect.any(String),
          priv: expect.any(String),
        });
      });

      it('should be able to add an ML-DSA key to the store', async () => {
        const store = new JWKStore();
        const testKey = getParsedKey('test-mldsa65-key.json');

        const key = await store.add(testKey);

        expect(key).toMatchObject({ kty: 'AKP', alg: 'ML-DSA-65', kid: testKey.kid });
        expect(store.get('test-mldsa65-key')).toBe(key);
      });

      it('throws when serialized AKP key is public', async () => {
        const store = new JWKStore();
        const testKey = getParsedKey('test-mldsa65-key.json');

        delete testKey.priv;

        await expect(() => store.add(testKey)).rejects.toThrow('Invalid JWK type. No "private" key related data has been found.');
      });

      it('properly removes private fields from key when requesting it (kty = AKP)', async () => {
        const store = new JWKStore();
        await store.add(getParsedKey('test-mldsa65-key.json'));

        const [key] = store.toJSON(false);

        expect(key).toHaveProperty('pub');
        expect(key).not.toHaveProperty('priv');
      });
    });

    describe.skipIf(isMlDsaSupported)('when not supported by the runtime', () => {
      it.each(mlDsaAlgs)('throws when generating a new ML-DSA based key (alg = %s)', async (alg: string) => {
        const store = new JWKStore();

        await expect(() => store.generate(alg)).rejects.toThrow(mlDsaUnsupportedError);
        expect(store.toJSON()).toHaveLength(0);
      });

      it('throws when adding an ML-DSA key to the store', async () => {
        const store = new JWKStore();

        await expect(() => store.add(getParsedKey('test-mldsa65-key.json'))).rejects.toThrow(mlDsaUnsupportedError);
        expect(store.toJSON()).toHaveLength(0);
      });
    });
  });
});
