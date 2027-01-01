import * as client from 'openid-client';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import type { OAuth2Server } from '../../src';
import { isMlDsaSupportedByRuntime } from '../lib/test_helpers';

import { clientId, discover, getRedirection, login, prepareLogin, startServer, verifyToken } from './helpers';

const isMlDsaSupported = await isMlDsaSupportedByRuntime();

describe('Login with openid-client', () => {
  let server: OAuth2Server;
  let config: client.Configuration;

  beforeAll(async () => {
    server = await startServer();
    config = await discover(server);
  });

  afterAll(async () => {
    await server.stop();
  });

  it('should advertise PKCE', () => {
    expect(config.serverMetadata().supportsPKCE('S256')).toBe(true);
  });

  it('should log a user in, with PKCE, a nonce and a state', async () => {
    const tokens = await login(config, { scope: 'openid email' });

    expect(tokens.claims()).toMatchObject({
      iss: server.issuer.url,
      sub: 'johndoe',
      aud: clientId,
    });

    const { payload } = await verifyToken(server, tokens.access_token);
    expect(payload.sub).toBe('johndoe');
  });

  it('should issue ID tokens to a client whose id needs encoding in the Basic header', async () => {
    const id = 'https://my-app.example/?a client';

    const tokens = await login(await discover(server, id));

    expect(tokens.claims()!.aud).toBe(id);
  });

  it('should return the user info', async () => {
    const tokens = await login(config);
    const { sub } = tokens.claims()!;

    const userInfo = await client.fetchUserInfo(config, tokens.access_token, sub);

    expect(userInfo.sub).toBe(sub);
  });

  it('should refresh the tokens', async () => {
    const { refresh_token } = await login(config);

    const tokens = await client.refreshTokenGrant(config, refresh_token!, { scope: 'read' });

    expect(tokens.scope).toBe('read');
    expect(tokens.claims()!.sub).toBe('johndoe');

    const { payload } = await verifyToken(server, tokens.access_token);
    expect(payload['scope']).toBe('read');
  });

  it('should log the user out', async () => {
    const { id_token } = await login(config);

    const url = client.buildEndSessionUrl(config, {
      id_token_hint: id_token!,
      post_logout_redirect_uri: 'https://my-app.example/bye',
      state: 'some-state',
    });

    const redirection = await getRedirection(url);
    expect(redirection.href).toBe('https://my-app.example/bye?state=some-state');
  });

  it('should reject a wrong code verifier, then accept the right one, once', async () => {
    const { url, checks } = await prepareLogin(config);
    const callbackUrl = await getRedirection(url);

    async function redeem(pkceCodeVerifier: string): ReturnType<typeof login> {
      return client.authorizationCodeGrant(config, callbackUrl, { ...checks, pkceCodeVerifier });
    }

    const invalidGrant = { name: 'ResponseBodyError', error: 'invalid_grant' };

    await expect(redeem(client.randomPKCECodeVerifier())).rejects.toMatchObject(invalidGrant);
    await expect(redeem(checks.pkceCodeVerifier)).resolves.toHaveProperty('access_token');
    await expect(redeem(checks.pkceCodeVerifier)).rejects.toMatchObject(invalidGrant);
  });

  it('should report an unsupported code challenge method to the application', async () => {
    await expect(login(config, { code_challenge_method: 'S512' })).rejects.toMatchObject({
      name: 'AuthorizationResponseError',
      error: 'invalid_request',
    });
  });
});

describe('Login with openid-client, whatever the signing algorithm', () => {
  async function expectLoginSignedWith(alg: string, keyOptions?: { modulusLength: number }): Promise<void> {
    const server = await startServer(alg, keyOptions);

    try {
      const tokens = await login(await discover(server));
      const { protectedHeader } = await verifyToken(server, tokens.id_token!);
      expect(protectedHeader.alg).toBe(alg);
    } finally {
      await server.stop();
    }
  }

  it.each([
    ['PS256', { modulusLength: 3072 }],
    ['ES384', undefined],
    ['EdDSA', undefined],
    ['Ed25519', undefined],
  ])('should log a user in (%s)', async (alg, keyOptions) => {
    await expect(expectLoginSignedWith(alg, keyOptions)).resolves.toBeUndefined();
  });

  it.runIf(isMlDsaSupported)('should log a user in (ML-DSA-65)', async () => {
    await expect(expectLoginSignedWith('ML-DSA-65')).resolves.toBeUndefined();
  });
});
