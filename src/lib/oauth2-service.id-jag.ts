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

/** @module lib/oauth2-service.id-jag */

import { assertIsRequestString, OAuthError } from './assertions';
import {
  parseJwtBearerAssertionPayload,
  tryDecodeJwtHeader,
} from './oauth2-service.jwt-assertion';
import type { TokenRequest } from './types';

export const idJagGrantProfile = 'urn:ietf:params:oauth:grant-profile:id-jag';

const idJagJwtType = 'oauth-id-jag+jwt';

export interface AccessTokenClaims {
  sub: string;
  client_id: string;
  scope: string | undefined;
  aud?: string | string[] | undefined;
}

// Media types ignore case, and their "application/" prefix may be left out
// (RFC 7515, section 4.1.9).
function normalizeJwtType(type: unknown): string | undefined {
  if (typeof type !== 'string') {
    return undefined;
  }

  return type.toLowerCase().replace(/^application\//, '');
}

/**
 * Tells whether an assertion is an Identity Assertion JWT Authorization Grant (ID-JAG).
 * @param assertion The incoming JWT assertion.
 * @returns `true` when the header of the assertion announces an ID-JAG.
 */
export function isIdJag(assertion: string): boolean {
  const header = tryDecodeJwtHeader(assertion);
  return normalizeJwtType(header?.['typ']) === idJagJwtType;
}

// RFC 8707, section 2: an absolute URI, without a fragment. `URL.canParse()`
// also accepts characters which RFC 3986 forbids, such as spaces or quotes.
const resourceFormat =
  /^[a-z][a-z0-9+.-]*:(?:[a-z0-9\-._~:/?[\]@!$&'()*+,;=]|%[0-9a-f]{2})+$/i;

function isResourceIndicator(value: unknown): value is string {
  return typeof value === 'string' && resourceFormat.test(value);
}

/**
 * Lists the resources of a `resource` parameter or claim.
 * @param resource The value of the parameter or claim.
 * @param error The OAuth 2 error code to report when the value is malformed.
 * @returns The resources exactly as they were sent, without duplicates.
 */
export function parseResources(resource: unknown, error: string): string[] {
  if (resource === undefined) {
    return [];
  }

  const resources: unknown[] = Array.isArray(resource) ? resource : [resource];

  if (resources.length === 0 || !resources.every(isResourceIndicator)) {
    throw new OAuthError(
      error,
      "Invalid 'resource': expected absolute URIs without a fragment",
    );
  }

  return [...new Set(resources)];
}

function toClaim(values: string[]): string | string[] | undefined {
  return values.length > 1 ? values : values[0];
}

// RFC 6749, section 3.3: names separated by single spaces.
const scopeFormat =
  /^[\x21\x23-\x5B\x5D-\x7E]+(?: [\x21\x23-\x5B\x5D-\x7E]+)*$/;

/**
 * Lists the scopes of a `scope` parameter or claim.
 * @param scope The value of the parameter or claim.
 * @param error The OAuth 2 error code to report when the value is malformed.
 * @returns The scopes, in the order they were sent.
 */
export function parseScopes(scope: unknown, error: string): string[] {
  if (scope === undefined) {
    return [];
  }

  if (typeof scope !== 'string' || !scopeFormat.test(scope)) {
    throw new OAuthError(
      error,
      "Invalid 'scope': expected names separated by single spaces",
    );
  }

  return scope.split(' ');
}

function formatScopes(scopes: string[]): string | undefined {
  return scopes.length > 0 ? scopes.join(' ') : undefined;
}

// An ID-JAG which lists nothing does not restrict the request.
function isGranted(requested: string[], granted: string[]): boolean {
  return (
    granted.length === 0 || requested.every((value) => granted.includes(value))
  );
}

// The access token never exceeds what the ID-JAG grants (RFC 7521, section 4.1).
// The response tells the client which scopes it got.
function selectScopes(requested: string[], granted: string[]): string[] {
  if (requested.length === 0) {
    return granted;
  }

  if (granted.length === 0) {
    return requested;
  }

  const selected = requested.filter((scope) => granted.includes(scope));

  if (selected.length === 0) {
    throw new OAuthError(
      'invalid_scope',
      "Invalid 'scope': not granted by the ID-JAG",
    );
  }

  return selected;
}

// Unlike the scopes, the response does not contain the resources: the client
// would not know that its token is meant for another one.
function selectResources(requested: string[], granted: string[]): string[] {
  if (!isGranted(requested, granted)) {
    throw new OAuthError(
      'invalid_target',
      "Invalid 'resource': not granted by the ID-JAG",
    );
  }

  return requested.length > 0 ? requested : granted;
}

function buildClaimsFromIdJag(
  assertion: string,
  reqBody: TokenRequest,
): AccessTokenClaims {
  const idJag = parseJwtBearerAssertionPayload(assertion);
  const { sub, client_id } = idJag;

  assertIsRequestString(
    client_id,
    'invalid_grant',
    "Invalid 'assertion' payload: 'client_id' claim is expected to be a string",
  );

  const grantedResources = parseResources(idJag['resource'], 'invalid_grant');
  const requestedResources = parseResources(reqBody.resource, 'invalid_target');
  const resources = selectResources(requestedResources, grantedResources);

  const grantedScopes = parseScopes(idJag['scope'], 'invalid_grant');
  const requestedScopes = parseScopes(reqBody.scope, 'invalid_scope');
  const scopes = selectScopes(requestedScopes, grantedScopes);

  return {
    sub,
    client_id,
    scope: formatScopes(scopes),
    aud: toClaim(resources),
  };
}

/**
 * Builds the claims of the access token issued in exchange for a JWT Bearer assertion.
 * @param assertion The incoming JWT assertion, either an ID-JAG or any other JWT.
 * @param reqBody The body of the token request.
 * @returns The claims of the access token.
 */
export function buildAccessTokenClaims(
  assertion: string,
  reqBody: TokenRequest,
): AccessTokenClaims {
  if (isIdJag(assertion)) {
    return buildClaimsFromIdJag(assertion, reqBody);
  }

  const { sub } = parseJwtBearerAssertionPayload(assertion);
  return { sub, client_id: sub, scope: reqBody.scope };
}
