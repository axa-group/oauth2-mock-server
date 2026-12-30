import { describe, it, expect } from 'vitest';

import type { TokenRequest, TokenRequestIncomingMessage } from '../src';
import { tryExtractClientIdFrom } from '../src';

import { createJwtAssertion, createMockRequest } from './lib/test_helpers';

function createTokenRequest(body: Partial<TokenRequest>, authorization?: string): TokenRequestIncomingMessage {
  const req = createMockRequest();

  if (authorization !== undefined) {
    req.headers.authorization = authorization;
  }

  return Object.assign(req, { body: { grant_type: 'password', ...body } });
}

function basicAuth(clientId: string): string {
  return `Basic ${Buffer.from(`${clientId}:secret`).toString('base64')}`;
}

describe('tryExtractClientIdFrom', () => {
  it.each([
    ['my-client', 'my-client'],
    ['my%2Dclient', 'my-client'],
    ['https%3A%2F%2Fclient.example%2Fmeta.json', 'https://client.example/meta.json'],
    ['my+client', 'my client'],
    ['my%20client', 'my client'],
    ['my client', 'my client'],
    ['my%2Bclient', 'my+client'],
  ])('should decode the client id of the Basic header (%s)', (sentClientId, expected) => {
    expect(tryExtractClientIdFrom(createTokenRequest({}, basicAuth(sentClientId)))).toBe(expected);
  });

  it.each(['100%', '100%+sure', '%zz', '%FF'])('should throw when the client id of the Basic header is not form-encoded (%s)', (sentClientId) => {
    const req = createTokenRequest({ client_id: 'from-body' }, basicAuth(sentClientId));

    expect(() => tryExtractClientIdFrom(req)).toThrow(
      expect.objectContaining({
        error: 'invalid_request',
        message: "Invalid client id in the 'Authorization' header: expected to be form-encoded",
      }),
    );
  });

  it('should prefer the Basic header over the body', () => {
    const req = createTokenRequest({ client_id: 'from-body' }, basicAuth('from-header'));

    expect(tryExtractClientIdFrom(req)).toBe('from-header');
  });

  it.each([
    ['no Authorization header', undefined],
    ['another authentication scheme', 'Bearer token'],
  ])('should return the client id of the body, as it is, with %s', (_description, authorization) => {
    const req = createTokenRequest({ client_id: 'my+client%2D' }, authorization);

    expect(tryExtractClientIdFrom(req)).toBe('my+client%2D');
  });

  it('should return the subject of the client assertion when there is no other client id', () => {
    const req = createTokenRequest({ client_assertion: createJwtAssertion({ sub: 'from-assertion' }) });

    expect(tryExtractClientIdFrom(req)).toBe('from-assertion');
  });

  it.each([
    ['the Basic header', {}, basicAuth('expected')],
    ['the client id of the body', { client_id: 'expected' }, undefined],
  ])('should prefer %s over the client assertion', (_description, body, authorization) => {
    const client_assertion = createJwtAssertion({ sub: 'from-assertion' });
    const req = createTokenRequest({ ...body, client_assertion }, authorization);

    expect(tryExtractClientIdFrom(req)).toBe('expected');
  });

  it.each([
    ['not a string', [createJwtAssertion({ sub: 'my-client' })]],
    ['not a JWT', 'garbage'],
    ['not made of JSON', 'abc.def.ghi'],
    ['not an object', `e30.${Buffer.from('[1]').toString('base64url')}`],
    ['without a subject', createJwtAssertion({ iss: 'my-client' })],
    ['with a subject which is not a string', createJwtAssertion({ sub: 1 })],
  ])('should return undefined when the client assertion is %s', (_description, client_assertion) => {
    expect(tryExtractClientIdFrom(createTokenRequest({ client_assertion }))).toBeUndefined();
  });

  it('should return undefined when the request has no client id', () => {
    expect(tryExtractClientIdFrom(createTokenRequest({}))).toBeUndefined();
  });
});
