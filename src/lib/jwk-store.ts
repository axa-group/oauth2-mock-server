/**
 * Copyright (c) AXA Assistance France
 *
 * Licensed under the AXA Assistance France License (the "License"); you
 * may not use this file except in compliance with the License.
 * A copy of the License can be found in the LICENSE.md file distributed
 * together with this file.
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/**
 * JWK Store library
 * @module lib/jwk-store
 */

import type { webcrypto } from 'node:crypto';

import type { GenerateKeyPairOptions } from 'jose';
import { exportJWK, importJWK, generateKeyPair } from 'jose';

import type { JWK } from './types';
import {
  ellipticCurveAlgs,
  getAlgCurve,
  privateToPublicKeyTransformer,
  rsaAlgs,
  supportedAlgs,
} from './jwk-store.keys';
import { assertIsJwtWithKid } from './assertions';

/**
 * Simple JWK store
 */
export class JWKStore {
  #keyRotator: KeyRotator;

  /**
   * Creates a new instance of the keystore.
   */
  constructor() {
    this.#keyRotator = new KeyRotator();
  }

  /**
   * Generates a new random key and adds it into this keystore.
   * @param alg The selected algorithm.
   * @param opts The options.
   * @param opts.kid The key identifier to use.
   * @param opts.crv The elliptic curve, for elliptic curve based algorithms
   *        only. When provided, it must match the curve of the algorithm:
   *        "P-256" (ES256), "P-384" (ES384), "P-521" (ES512) or
   *        "Ed25519" (EdDSA, Ed25519).
   * @param opts.modulusLength The RSA modulus length in bits, for RSA based
   *        algorithms only. Must be an even integer of at least 2048
   *        (default: 2048).
   * @returns The promise for the generated key.
   */
  async generate(
    alg: string,
    opts?: { kid?: string; crv?: string; modulusLength?: number },
  ): Promise<JWK> {
    assertIsSupportedAlg(alg);
    assertIsValidCrvOption(alg, opts?.crv);
    assertIsValidModulusLengthOption(alg, opts?.modulusLength);

    const generateOpts: GenerateKeyPairOptions = { extractable: true };

    if (opts?.crv !== undefined) {
      generateOpts.crv = opts.crv;
    }

    if (opts?.modulusLength !== undefined) {
      generateOpts.modulusLength = opts.modulusLength;
    }

    const pair = await generateKeyPair(alg, generateOpts);
    const jwk = await exportJWK(pair.privateKey);
    assertIsJwtWithKid(jwk, opts);
    jwk.alg = alg;

    this.#keyRotator.add(jwk);
    return jwk;
  }

  /**
   * Adds a JWK key to this keystore.
   * @param maybeJwk The JWK key to add.
   * @returns The promise for the added key.
   */
  async add(maybeJwk: Record<string, unknown>): Promise<JWK> {
    const jwk = { ...maybeJwk };

    assertIsJwtWithKid(jwk);

    if (!('alg' in jwk)) {
      throw new Error('Unspecified JWK "alg" property');
    }

    assertIsSupportedAlg(jwk.alg);

    if (ellipticCurveAlgs.includes(jwk.alg)) {
      assertIsExpectedCrv(jwk.alg, jwk.crv);
    }

    const privateKey = await importJWK(jwk, jwk.alg, { extractable: false });

    if (privateKey instanceof Uint8Array || privateKey.type !== 'private') {
      throw new Error(
        `Invalid JWK type. No "private" key related data has been found.`,
      );
    }

    assertIsLargeEnoughRsaKey(jwk.alg, privateKey);

    this.#keyRotator.add(jwk);

    return jwk;
  }

  /**
   * Gets a key from the keystore in a round-robin fashion.
   * If a 'kid' is provided, only keys that match will be taken into account.
   * @param kid The optional key identifier to match keys against.
   * @returns The retrieved key.
   */
  get(kid?: string): JWK | undefined {
    return this.#keyRotator.next(kid);
  }

  /**
   * Generates a JSON representation of this keystore, which conforms
   * to a JWK Set from {I-D.ietf-jose-json-web-key}.
   * @param [includePrivateFields] `true` if the private fields
   *        of stored keys are to be included.
   * @returns The JSON representation of this keystore.
   */
  toJSON(includePrivateFields = false): JWK[] {
    return this.#keyRotator.toJSON(includePrivateFields);
  }
}

function assertIsSupportedAlg(alg: string): void {
  if (!supportedAlgs.includes(alg)) {
    throw new Error(`Unsupported JWK "alg" value ("${alg}")`);
  }
}

const minimumRsaModulusLength = 2048;

function assertIsLargeEnoughRsaKey(
  alg: string,
  key: webcrypto.CryptoKey,
): void {
  if (!rsaAlgs.includes(alg)) {
    return;
  }

  const algorithm = key.algorithm as webcrypto.RsaHashedKeyAlgorithm;

  if (algorithm.modulusLength < minimumRsaModulusLength) {
    throw new Error(
      `Invalid RSA key, a modulus length of at least ${String(minimumRsaModulusLength)} bits is required (got ${String(algorithm.modulusLength)} bits)`,
    );
  }
}

function assertIsExpectedCrv(alg: string, crv: unknown): void {
  const expectedCrv = getAlgCurve(alg);

  if (crv !== expectedCrv) {
    throw new Error(
      `Invalid or unsupported crv option provided, supported values are: ${String(expectedCrv)}`,
    );
  }
}

function assertIsValidCrvOption(alg: string, crv: string | undefined): void {
  if (crv === undefined) {
    return;
  }

  if (!ellipticCurveAlgs.includes(alg)) {
    throw new Error(
      `The crv option is only supported for elliptic curve based algorithms (${ellipticCurveAlgs.join(', ')})`,
    );
  }

  assertIsExpectedCrv(alg, crv);
}

function assertIsValidModulusLengthOption(
  alg: string,
  modulusLength: number | undefined,
): void {
  if (modulusLength === undefined) {
    return;
  }

  if (!rsaAlgs.includes(alg)) {
    throw new Error(
      `The modulusLength option is only supported for RSA based algorithms (${rsaAlgs.join(', ')})`,
    );
  }

  if (!isValidRsaModulusLength(modulusLength)) {
    throw new Error(
      `Invalid modulusLength option provided, an even integer of at least ${String(minimumRsaModulusLength)} is required`,
    );
  }
}

function isValidRsaModulusLength(modulusLength: number): boolean {
  if (!Number.isInteger(modulusLength)) {
    return false;
  }

  if (modulusLength < minimumRsaModulusLength) {
    return false;
  }

  // OpenSSL silently generates a one bit shorter modulus for odd lengths
  return modulusLength % 2 === 0;
}

class KeyRotator {
  #keys: JWK[] = [];

  add(key: JWK): void {
    const pos = this.findNext(key.kid);

    if (pos > -1) {
      this.#keys.splice(pos, 1);
    }

    this.#keys.push(key);
  }

  next(kid?: string): JWK | undefined {
    const i = this.findNext(kid);

    if (i === -1) {
      return undefined;
    }

    return this.moveToTheEnd(i);
  }

  toJSON(includePrivateFields: boolean): JWK[] {
    const keys: JWK[] = [];

    for (const key of this.#keys) {
      if (includePrivateFields) {
        keys.push({ ...key });
        continue;
      }

      keys.push(privateToPublicKeyTransformer(key));
    }

    return keys;
  }

  private findNext(kid?: string): number {
    if (this.#keys.length === 0) {
      return -1;
    }

    if (kid === undefined) {
      return 0;
    }

    return this.#keys.findIndex((x) => x.kid === kid);
  }

  private moveToTheEnd(i: number): JWK {
    const [key] = this.#keys.splice(i, 1);

    if (key === undefined) {
      throw new Error('Unexpected error. key is supposed to exist');
    }

    this.#keys.push(key);

    return key;
  }
}
