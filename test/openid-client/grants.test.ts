import * as client from 'openid-client';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import type { OAuth2Server } from '../../src';

import { discover, jwtBearerGrant, startServer, verifyToken } from './helpers';

describe('Other grants with openid-client', () => {
  let server: OAuth2Server;
  let config: client.Configuration;

  beforeAll(async () => {
    server = await startServer();
    config = await discover(server);
  });

  afterAll(async () => {
    await server.stop();
  });

  it('should support client credentials', async () => {
    const tokens = await client.clientCredentialsGrant(config, {
      scope: 'read write',
      aud: 'https://api.example',
    });

    expect(tokens.id_token).toBeUndefined();

    const { payload } = await verifyToken(server, tokens.access_token, { audience: 'https://api.example' });
    expect(payload['scope']).toBe('read write');
  });

  it('should support resource owner password credentials', async () => {
    const tokens = await client.genericGrantRequest(config, 'password', {
      username: 'alice',
      password: 'any password',
      scope: 'read',
    });

    expect(tokens.id_token).toBeDefined();
    expect(tokens.refresh_token).toBeDefined();

    const { payload } = await verifyToken(server, tokens.access_token);
    expect(payload.sub).toBe('alice');
  });

  it('should support JWT bearer assertions', async () => {
    const assertion = await server.issuer.buildToken({
      scopesOrTransform: (_header, payload) => {
        payload['sub'] = 'my-service';
      },
    });

    const tokens = await client.genericGrantRequest(config, jwtBearerGrant, { assertion, scope: 'read' });

    const { payload } = await verifyToken(server, tokens.access_token);
    expect(payload).toMatchObject({
      sub: 'my-service',
      client_id: 'my-service',
      scope: 'read',
    });
  });
});
