import { describe, it, expect } from 'vitest';

import type { TokenRequest, TokenRequestIncomingMessage } from '../src';
import { tryExtractClientIdFrom } from '../src/lib/oauth2-service.client-id';

import { createMockRequest } from './lib/test_helpers';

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
    ['100%', '100%'],
    ['100%+sure', '100%+sure'],
  ])('should decode the client id of the Basic header (%s)', (sentClientId, expected) => {
    expect(tryExtractClientIdFrom(createTokenRequest({}, basicAuth(sentClientId)))).toBe(expected);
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

  it('should return undefined when the request has no client id', () => {
    expect(tryExtractClientIdFrom(createTokenRequest({}))).toBeUndefined();
  });
});
