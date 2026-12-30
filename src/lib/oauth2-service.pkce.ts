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

import { Buffer } from 'node:buffer';
import { webcrypto as crypto } from 'node:crypto';

import { OAuthError } from './assertions';
import type { CodeChallenge, PKCEAlgorithm } from './types';
import { supportedPkceAlgorithms } from './types-internals';

// RFC 7636 defines the same format for both, in sections 4.1 and 4.2.
const PKCE_FORMAT_REGEX = /^[A-Za-z0-9\-._~]{43,128}$/;

/**
 * Validates whether a string conforms to the PKCE code_challenge format defined in RFC 7636.
 * @param challenge The code_challenge string to validate.
 * @returns `true` if the challenge is valid, `false` otherwise.
 */
export function isValidPkceCodeChallenge(challenge: string): boolean {
  return PKCE_FORMAT_REGEX.test(challenge);
}

/**
 * Validates whether a string conforms to the PKCE code_verifier format defined in RFC 7636.
 * @param verifier The code_verifier string to validate.
 * @returns `true` if the verifier is valid, `false` otherwise.
 */
export function isValidPkceCodeVerifier(verifier: string): boolean {
  return PKCE_FORMAT_REGEX.test(verifier);
}

/**
 * Checks whether a code_challenge_method is supported by the server.
 * @param method The code_challenge_method to check.
 * @returns `true` if the method is supported, `false` otherwise.
 */
export function isSupportedPkceAlgorithm(
  method: string,
): method is PKCEAlgorithm {
  return supportedPkceAlgorithms.some((supported) => supported === method);
}

/**
 * Generates a cryptographically random PKCE code_verifier.
 * @returns A base64url-encoded random string suitable for use as a code_verifier.
 */
export function createPKCEVerifier(): string {
  const randomBytes = crypto.getRandomValues(new Uint8Array(32));
  return Buffer.from(randomBytes).toString('base64url');
}

/**
 * Derives a PKCE code_challenge from a code_verifier and algorithm.
 * @param verifier The code_verifier to derive the challenge from. Defaults to a newly generated verifier.
 * @param algorithm The PKCE algorithm to use. Defaults to `'plain'`.
 * @returns The derived code_challenge string.
 */
export async function createPKCECodeChallenge(
  verifier: string = createPKCEVerifier(),
  algorithm: PKCEAlgorithm = 'plain',
): Promise<string> {
  let challenge: string;

  switch (algorithm) {
    case 'plain': {
      challenge = verifier;
      break;
    }
    case 'S256': {
      const buffer = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(verifier),
      );
      challenge = Buffer.from(buffer).toString('base64url');
      break;
    }
    default:
      throw new Error(`Unsupported PKCE method ("${String(algorithm)}")`);
  }
  return challenge;
}

/**
 * Checks whether a code_verifier produces the expected code_challenge.
 * @param verifier The code_verifier provided by the client.
 * @param challenge The stored code_challenge to verify against.
 * @returns `true` if the verifier produces the expected challenge, `false` otherwise.
 */
export async function pkceVerifierMatchesChallenge(
  verifier: string,
  challenge: CodeChallenge,
): Promise<boolean> {
  const generatedChallenge = await createPKCECodeChallenge(
    verifier,
    challenge.method,
  );
  return generatedChallenge === challenge.challenge;
}

/**
 * Asserts that the code_verifier of a token request matches the code_challenge of its authorization request.
 * @param verifier The code_verifier provided by the client, if any.
 * @param challenge The code_challenge the code was issued with, if any.
 */
export async function assertCodeVerifierMatches(
  verifier: string | undefined,
  challenge: CodeChallenge | undefined,
): Promise<void> {
  if (challenge === undefined) {
    // Prevents PKCE downgrades (RFC 9700, section 4.8.2)
    if (verifier !== undefined) {
      throw new OAuthError('invalid_grant', 'code_challenge required');
    }
    return;
  }

  if (verifier === undefined) {
    throw new OAuthError('invalid_request', 'code_verifier required');
  }

  if (!(await pkceVerifierMatchesChallenge(verifier, challenge))) {
    throw new OAuthError(
      'invalid_grant',
      'code_verifier provided does not match code_challenge',
    );
  }
}
