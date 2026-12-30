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

import { parse } from 'basic-auth';

import { OAuthError } from './assertions';
import { tryDecodeJwtPayload } from './oauth2-service.jwt-assertion';
import type { TokenRequestIncomingMessage } from './types';

// RFC 6749, section 2.3.1 requires clients to form-encode the client id sent in
// the Basic header.
function decodeClientId(clientId: string): string {
  const withSpaces = clientId.replaceAll('+', ' ');

  try {
    return decodeURIComponent(withSpaces);
  } catch {
    throw new OAuthError(
      'invalid_request',
      "Invalid client id in the 'Authorization' header: expected to be form-encoded",
    );
  }
}

// RFC 7523, section 3 requires the subject of a client assertion to be the
// client id.
function tryExtractSubjectFrom(clientAssertion: unknown): string | undefined {
  if (typeof clientAssertion !== 'string') {
    return undefined;
  }

  const subject = tryDecodeJwtPayload(clientAssertion)?.['sub'];
  return typeof subject === 'string' ? subject : undefined;
}

/**
 * Attempts at getting the client id of a token request, from its Basic `Authorization` header or, failing that, from the `client_id` or the `client_assertion` of its body.
 * @param req The token request, as received by the `BeforeTokenSigning` and `BeforeResponse` event handlers.
 * @returns The decoded client id, or `undefined` when the request has none.
 * @throws {AssertionError} When the client id of the Basic header is not properly form-encoded. The token endpoint rejects such a request before raising `BeforeTokenSigning`.
 */
export function tryExtractClientIdFrom(
  req: TokenRequestIncomingMessage,
): string | undefined {
  const credentials = parse(req.headers.authorization ?? '');

  if (credentials === undefined) {
    return (
      req.body.client_id ?? tryExtractSubjectFrom(req.body.client_assertion)
    );
  }

  return decodeClientId(credentials.name);
}
