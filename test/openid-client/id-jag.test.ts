// Cross-application access, with an Identity Assertion JWT Authorization Grant:
// 1. the user logs in to the application, through the identity provider;
// 2. the application exchanges the ID token of the user for an ID-JAG;
// 3. it redeems the ID-JAG at the authorization server of another application.
// https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/
import { generateKeyPair } from 'jose';
import * as client from 'openid-client';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import type { MutableToken, OAuth2Server, TokenRequestIncomingMessage } from '../../src';
import { Events } from '../../src';

import { clientId, discover, jwtBearerGrant, login, startServer, tokenExchangeGrant, verifyToken } from './helpers';

const idJagTokenType = 'urn:ietf:params:oauth:token-type:id-jag';
const idTokenType = 'urn:ietf:params:oauth:token-type:id_token';
const refreshTokenType = 'urn:ietf:params:oauth:token-type:refresh_token';

const chatApi = 'https://chat.example/api';

type TokenResponse = Awaited<ReturnType<typeof client.genericGrantRequest>>;

describe('ID-JAG with openid-client', () => {
  let idp: OAuth2Server;
  let idpConfig: client.Configuration;
  let chatServer: OAuth2Server;
  let chatConfig: client.Configuration;

  beforeAll(async () => {
    idp = await startServer();
    chatServer = await startServer('ES256');

    const { privateKey } = await generateKeyPair('ES256');
    const authentication = client.PrivateKeyJwt(privateKey);
    idpConfig = await discover(idp, clientId, authentication);
    chatConfig = await discover(chatServer, clientId, authentication);
  });

  afterAll(async () => {
    await idp.stop();
    await chatServer.stop();
  });

  async function requestIdJag(subjectToken: string, subjectTokenType: string): Promise<TokenResponse> {
    return client.genericGrantRequest(idpConfig, tokenExchangeGrant, {
      requested_token_type: idJagTokenType,
      subject_token: subjectToken,
      subject_token_type: subjectTokenType,
      audience: chatServer.issuer.url!,
      resource: chatApi,
      scope: 'chat.read chat.history',
    });
  }

  async function redeem(idJag: string, parameters?: Record<string, string>): Promise<TokenResponse> {
    return client.genericGrantRequest(chatConfig, jwtBearerGrant, { assertion: idJag, ...parameters });
  }

  it('should give access to the other application on behalf of the user', async () => {
    function setUser(token: MutableToken, req: TokenRequestIncomingMessage): void {
      if (req.body.grant_type === 'authorization_code') {
        Object.assign(token.payload, { sub: 'alice', email: 'alice@example.com' });
      }
    }

    idp.service.on(Events.BeforeTokenSigning, setUser);
    const { id_token } = await login(idpConfig);
    idp.service.off(Events.BeforeTokenSigning, setUser);

    const exchange = await requestIdJag(id_token!, idTokenType);
    expect(exchange['issued_token_type']).toBe(idJagTokenType);

    // The checks the other authorization server would make.
    const idJag = await verifyToken(idp, exchange.access_token, {
      typ: 'oauth-id-jag+jwt',
      audience: chatServer.issuer.url!,
      requiredClaims: ['jti', 'exp', 'iat'],
    });
    expect(idJag.payload).toMatchObject({
      sub: 'alice',
      email: 'alice@example.com',
      client_id: clientId,
    });

    const tokens = await redeem(exchange.access_token);
    expect(tokens.scope).toBe('chat.read chat.history');
    expect(tokens.refresh_token).toBeUndefined();

    // The checks the API would make.
    const { payload } = await verifyToken(chatServer, tokens.access_token, { audience: chatApi });
    expect(payload).toMatchObject({
      sub: 'alice',
      client_id: clientId,
      scope: 'chat.read chat.history',
    });
  });

  it('should be issued in exchange for a refresh token', async () => {
    const { refresh_token } = await login(idpConfig);

    const exchange = await requestIdJag(refresh_token!, refreshTokenType);

    const { payload } = await verifyToken(idp, exchange.access_token, { typ: 'oauth-id-jag+jwt' });
    expect(payload.sub).toBe('johndoe');
  });

  it('should never give more than what it grants', async () => {
    const { id_token } = await login(idpConfig);
    const { access_token: idJag } = await requestIdJag(id_token!, idTokenType);

    const tokens = await redeem(idJag, { scope: 'chat.read chat.delete' });
    expect(tokens.scope).toBe('chat.read');

    await expect(redeem(idJag, { scope: 'chat.delete' })).rejects.toMatchObject({
      name: 'ResponseBodyError',
      error: 'invalid_scope',
    });
    await expect(redeem(idJag, { resource: 'https://other.example' })).rejects.toMatchObject({
      name: 'ResponseBodyError',
      error: 'invalid_target',
    });
  });
});
