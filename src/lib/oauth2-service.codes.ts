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

/** @module lib/oauth2-service.codes */

import { randomUUID } from 'node:crypto';

import type { CodeChallenge } from './types';

/**
 * What the server remembers about an authorization code it issued.
 */
export interface IssuedCode {
  codeChallenge?: CodeChallenge;
  nonce: string | undefined;
  isRedeemed?: boolean;
}

/**
 * Stores the authorization codes issued by the server.
 *
 * Codes are kept once redeemed, as they may be sent again. Only the latest ones
 * are, so that a long-running server does not use more and more memory. A
 * forgotten code is handled like one which was not issued by the server.
 */
export class IssuedCodes {
  readonly #codes = new Map<string, IssuedCode>();
  readonly #capacity: number;

  /**
   * Creates a new instance of IssuedCodes.
   * @param capacity The number of codes to remember.
   */
  constructor(capacity = 10_000) {
    this.#capacity = capacity;
  }

  /**
   * Issues a new code, and forgets the oldest one when there are too many.
   * @param issuedCode What to remember about the code.
   * @returns The code.
   */
  issue(issuedCode: IssuedCode): string {
    const code = randomUUID();
    this.#codes.set(code, issuedCode);
    this.#forgetOldestCodes();
    return code;
  }

  /**
   * Finds what is known about a code.
   * @param code The code.
   * @returns What was remembered, or `undefined` when the code was not issued by the server, or is forgotten.
   */
  find(code: string): IssuedCode | undefined {
    return this.#codes.get(code);
  }

  #forgetOldestCodes(): void {
    // A Map lists its keys in insertion order: the oldest codes come first.
    for (const code of this.#codes.keys()) {
      if (this.#codes.size <= this.#capacity) {
        return;
      }

      this.#codes.delete(code);
    }
  }
}
