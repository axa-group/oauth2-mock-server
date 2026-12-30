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

/** @module lib/oauth2-service.client-id */

import { AssertionError } from 'node:assert';

import { parse } from 'basic-auth';

import type { TokenRequestIncomingMessage } from './types';

// RFC 6749, section 2.3.1 requires clients to form-encode the client id sent in
// the Basic header.
function decodeClientId(clientId: string): string {
  const withSpaces = clientId.replaceAll('+', ' ');

  try {
    return decodeURIComponent(withSpaces);
  } catch {
    throw new AssertionError({
      message:
        "Invalid client id in the 'Authorization' header: expected to be form-encoded",
    });
  }
}

/**
 * Attempts at getting the client id of a token request, from its Basic `Authorization` header or, failing that, from its body.
 * @param req The token request, as received by the `BeforeTokenSigning` and `BeforeResponse` event handlers.
 * @returns The decoded client id, or `undefined` when the request has none.
 * @throws {AssertionError} When the client id of the Basic header is not properly form-encoded. The token endpoint rejects such a request before raising `BeforeTokenSigning`.
 */
export function tryExtractClientIdFrom(
  req: TokenRequestIncomingMessage,
): string | undefined {
  const credentials = parse(req.headers.authorization ?? '');

  if (credentials === undefined) {
    return req.body.client_id;
  }

  return decodeClientId(credentials.name);
}
