import type { JWTVerifyOptions, JWTVerifyResult } from 'jose';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import * as client from 'openid-client';

import { OAuth2Server } from '../../src';

export const clientId = 'my-app';
export const redirectUri = 'https://my-app.example/callback';

export const tokenExchangeGrant = 'urn:ietf:params:oauth:grant-type:token-exchange';
export const jwtBearerGrant = 'urn:ietf:params:oauth:grant-type:jwt-bearer';

export async function startServer(alg = 'RS256', keyOptions?: { modulusLength: number }): Promise<OAuth2Server> {
  const server = new OAuth2Server();
  await server.issuer.keys.generate(alg, keyOptions);
  await server.start(0, 'localhost');
  return server;
}

export async function discover(
  server: OAuth2Server,
  id = clientId,
  authentication = client.ClientSecretBasic('secret'),
): Promise<client.Configuration> {
  return client.discovery(new URL(server.issuer.url!), id, undefined, authentication, {
    execute: [
      // The server listens on http.
      // eslint-disable-next-line @typescript-eslint/no-deprecated
      client.allowInsecureRequests,
      // Verify the signature of the ID tokens against the JWKS.
      client.enableNonRepudiationChecks,
    ],
  });
}

export interface PreparedLogin {
  url: URL;
  checks: client.AuthorizationCodeGrantChecks & { pkceCodeVerifier: string };
}

// Prepares a login, along with the checks to run once it is over.
export async function prepareLogin(
  config: client.Configuration,
  parameters: Record<string, string> = {},
): Promise<PreparedLogin> {
  const pkceCodeVerifier = client.randomPKCECodeVerifier();
  const expectedNonce = client.randomNonce();
  const expectedState = client.randomState();

  const url = client.buildAuthorizationUrl(config, {
    redirect_uri: redirectUri,
    scope: 'openid',
    nonce: expectedNonce,
    state: expectedState,
    code_challenge: await client.calculatePKCECodeChallenge(pkceCodeVerifier),
    code_challenge_method: 'S256',
    ...parameters,
  });

  return { url, checks: { pkceCodeVerifier, expectedNonce, expectedState } };
}

// Plays the part of the browser: returns the URL it gets redirected to.
export async function getRedirection(url: URL): Promise<URL> {
  const response = await fetch(url, { redirect: 'manual' });
  const location = response.headers.get('location');

  if (location === null) {
    throw new Error(`Expected a redirection, got a ${response.status.toString()}`);
  }

  return new URL(location);
}

export async function login(
  config: client.Configuration,
  parameters?: Record<string, string>,
): ReturnType<typeof client.authorizationCodeGrant> {
  const { url, checks } = await prepareLogin(config, parameters);
  const callbackUrl = await getRedirection(url);
  return client.authorizationCodeGrant(config, callbackUrl, checks);
}

// Verifies a token as an API would, from the JWKS of its issuer.
export async function verifyToken(
  server: OAuth2Server,
  token: string,
  options?: JWTVerifyOptions,
): Promise<JWTVerifyResult> {
  const issuer = server.issuer.url!;
  const jwks = createRemoteJWKSet(new URL('/jwks', issuer));
  return jwtVerify(token, jwks, { issuer, ...options });
}
