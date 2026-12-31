import * as client from 'openid-client';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import type { MutableRedirectUri, MutableResponse, OAuth2Server } from '../../src';
import { Events } from '../../src';

import { discover, login, redirectUri, startServer } from './helpers';

describe('Simulated errors with openid-client', () => {
  let server: OAuth2Server;
  let config: client.Configuration;

  beforeEach(async () => {
    server = await startServer();
    config = await discover(server);
  });

  afterEach(async () => {
    await server.stop();
  });

  it('should report that the user refused to log in', async () => {
    server.service.once(Events.BeforeAuthorizeRedirect, (authorizeRedirectUri: MutableRedirectUri) => {
      const state = authorizeRedirectUri.url.searchParams.get('state')!;
      const url = new URL(redirectUri);
      url.searchParams.set('error', 'access_denied');
      url.searchParams.set('state', state);
      authorizeRedirectUri.url = url;
    });

    await expect(login(config)).rejects.toMatchObject({
      name: 'AuthorizationResponseError',
      error: 'access_denied',
    });
  });

  it('should report that the refresh token has expired', async () => {
    const { refresh_token } = await login(config);

    server.service.once(Events.BeforeResponse, (tokenEndpointResponse: MutableResponse) => {
      tokenEndpointResponse.statusCode = 400;
      tokenEndpointResponse.body = { error: 'invalid_grant' };
    });

    await expect(client.refreshTokenGrant(config, refresh_token!)).rejects.toMatchObject({
      name: 'ResponseBodyError',
      error: 'invalid_grant',
    });
  });
});
