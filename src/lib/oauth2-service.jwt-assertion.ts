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

/** @module lib/oauth2-service.jwt-assertion */

import { Buffer } from 'node:buffer';

import { assertIsRequestString, OAuthError } from './assertions';
import { isPlainObject } from './is-plain-object';

export const jwtBearerGrantType = 'urn:ietf:params:oauth:grant-type:jwt-bearer';

export interface JwtBearerAssertionPayload {
  sub: string;
  [key: string]: unknown;
}

function parseJwtSegment(segment: string): unknown {
  const json = Buffer.from(segment, 'base64url').toString('utf8');
  return JSON.parse(json) as unknown;
}

function tryDecodeJwtSegment(
  segment: string | undefined,
): Record<string, unknown> | undefined {
  try {
    const decoded = parseJwtSegment(segment ?? '');
    return isPlainObject(decoded) ? decoded : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Attempts at decoding the header of a JWT.
 * @param token The JWT.
 * @returns The decoded header object, or `undefined` when it cannot be read.
 */
export function tryDecodeJwtHeader(
  token: string,
): Record<string, unknown> | undefined {
  return tryDecodeJwtSegment(token.split('.').at(0));
}

/**
 * Attempts at decoding the payload part of a JWT, without verifying its signature.
 * @param token The JWT.
 * @returns The decoded payload object, or `undefined` when it cannot be read.
 */
export function tryDecodeJwtPayload(
  token: string,
): Record<string, unknown> | undefined {
  return tryDecodeJwtSegment(token.split('.').at(1));
}

/**
 * Parses the payload part of a JWT Bearer assertion.
 * The JWT signature is intentionally ignored because this mock server does not
 * cryptographically validate incoming assertions.
 * @param assertion The incoming JWT assertion.
 * @returns The decoded payload object.
 */
export function parseJwtBearerAssertionPayload(
  assertion: string,
): JwtBearerAssertionPayload {
  const encodedPayload = assertion.split('.').at(1);

  if (encodedPayload === undefined) {
    throw new OAuthError(
      'invalid_grant',
      "Invalid 'assertion' format: expected at least header.payload",
    );
  }

  let payload: unknown;
  try {
    payload = parseJwtSegment(encodedPayload);
  } catch {
    throw new OAuthError(
      'invalid_grant',
      "Invalid 'assertion' payload: malformed JSON",
    );
  }

  if (!isPlainObject(payload)) {
    throw new OAuthError(
      'invalid_grant',
      "Invalid 'assertion' payload: expected an object",
    );
  }

  assertIsRequestString(
    payload['sub'],
    'invalid_grant',
    "Invalid 'assertion' payload: 'sub' claim is expected to be a string",
  );

  return payload as JwtBearerAssertionPayload;
}
