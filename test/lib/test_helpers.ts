import { Readable } from 'node:stream';
import type { IncomingMessage } from 'node:http';

import type { JWTVerifyResult } from "jose";
import { generateKeyPair, importJWK, jwtVerify } from "jose";
import { expect } from 'vitest';
import type request from 'supertest';

import type { OAuth2Issuer } from "../../src/lib/oauth2-issuer";
import { privateToPublicKeyTransformer } from "../../src/lib/jwk-store.keys";

export async function verifyTokenWithKey(
  issuer: OAuth2Issuer,
  token: string,
  kid: string
): Promise<JWTVerifyResult> {
  const key = issuer.keys.get(kid);

  if (key === undefined) {
    throw new Error("Key is undefined");
  }

  const publicKey = await importJWK(privateToPublicKeyTransformer(key));

  const verified = await jwtVerify(token, publicKey);
  return verified;
}

export function createMockRequest({
  body = '', contentType, url = '/',
}: {
  body?: string;
  contentType?: string;
  url?: string;
} = {}): IncomingMessage {
  // eslint-disable-next-line @typescript-eslint/no-empty-function
  const readable = new Readable({ read() { } });
  readable.push(body);
  readable.push(null);
  const req = readable as unknown as IncomingMessage;
  req.headers = contentType ? { 'content-type': contentType } : {};
  req.url = url;
  return req;
}

export function assert400ProblemDetails(res: request.Response, detail: string) {
  expect(res.statusCode).toBe(400);

  expect(res.body).toMatchObject({
    type: 'https://tools.ietf.org/html/rfc9110#section-15.5.1',
    title: 'Bad Request',
    detail: detail,
  });

  expect(res.headers['content-type']).toMatch(/application\/problem\+json/);
}

export function assert400OAuthError(res: request.Response, error: string, description: string) {
  expect(res.statusCode).toBe(400);

  expect(res.body).toStrictEqual({
    error,
    error_description: description,
  });

  expect(res.headers['content-type']).toBe('application/json; charset=utf-8');
  expect(res.headers['cache-control']).toBe('no-store');
  expect(res.headers['pragma']).toBe('no-cache');
}

export function createJwtAssertion(payload: Record<string, unknown>, header: Record<string, unknown> = {}): string {
  const encodedHeader = Buffer.from(JSON.stringify({ alg: 'none', ...header })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');

  // Signature ommitted on purpose since this mock server explicitly ignores it
  return `${encodedHeader}.${body}`;
}

// Node.js 22 WebCrypto lacks ML-DSA support; Node.js 24+ provides it.
export async function isMlDsaSupportedByRuntime(): Promise<boolean> {
  try {
    await generateKeyPair('ML-DSA-44');
    return true;
  } catch {
    return false;
  }
}

export const mlDsaUnsupportedError = 'Unrecognized algorithm name';
