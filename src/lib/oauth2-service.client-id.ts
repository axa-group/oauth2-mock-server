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

import type { TokenRequestIncomingMessage } from './types';

// RFC 6749, section 2.3.1 requires clients to form-encode the client id sent in
// the Basic header. As not all of them do, a client id which cannot be decoded
// is used as it is.
function decodeClientId(clientId: string): string {
  const withSpaces = clientId.replaceAll('+', ' ');

  try {
    return decodeURIComponent(withSpaces);
  } catch {
    return clientId;
  }
}

/**
 * Attempts at getting the client id of a token request, from its Basic `Authorization` header or, failing that, from its body.
 * @param req The token request.
 * @returns The decoded client id, or `undefined` when the request has none.
 */
export function tryExtractClientIdFrom(
  req: TokenRequestIncomingMessage,
): unknown {
  const credentials = parse(req.headers.authorization ?? '');

  if (credentials === undefined) {
    return req.body.client_id;
  }

  return decodeClientId(credentials.name);
}
