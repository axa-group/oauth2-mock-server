import { createServer, IncomingMessage, ServerResponse, type RequestListener } from 'node:http';
import { Socket } from 'node:net';
import { text } from 'node:stream/consumers';
import qs from 'node:querystring';
import assert, { AssertionError } from 'node:assert';

import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest';
import request from 'supertest';
import { generateKeyPair, SignJWT } from 'jose';

import { isPlainObject } from '../src/lib/is-plain-object';
import { Events, tryExtractClientIdFrom, OAuth2Issuer, OAuth2Service } from '../src';
import type { AugmentedRequest, HttpMethod, MutableRedirectUri, MutableResponse, MutableToken, TokenRequestIncomingMessage } from '../src';
import {
  createPKCECodeChallenge,
  createPKCEVerifier,
} from '../src/lib/oauth2-service.pkce';

import * as testKeys from './keys';
import { assert400OAuthError, assert400ProblemDetails, createJwtAssertion, createMockRequest, verifyTokenWithKey } from './lib/test_helpers';

const signedClientAssertion = await signClientAssertion('the-client');

describe('OAuth2Service endpoint validation', () => {
  it('should accept undefined endpoints', () => {
    expect(() => new OAuth2Service(new OAuth2Issuer(), undefined)).not.toThrow();
  });

  it('should list all invalid endpoints in error message', () => {
    const issuer = new OAuth2Issuer();

    expect(() => new OAuth2Service(issuer, {
      token: 'invalid-token',
      authorize: '/valid-auth',
      jwks: 'invalid-jwks'
    })).toThrow(
      'All endpoint paths must start with a forward slash. Invalid endpoints: "token": "invalid-token", "jwks": "invalid-jwks"'
    );
  });

  it.each([
    [{ authorize: '/oauth', token: '/oauth' }, 'POST /oauth'],
    [{ userinfo: '/me', introspect: '/me' }, 'POST /me'],
  ])('should reject endpoints answering POST requests on the same path (%j)', (endpoints, route) => {
    expect(() => new OAuth2Service(new OAuth2Issuer(), endpoints)).toThrow(
      `Route already exists: '${route}'`
    );
  });

  it('should reject an endpoint starting with a double slash', () => {
    expect(() => new OAuth2Service(new OAuth2Issuer(), { token: '//oauth/token' })).toThrow(
      "Invalid path: '//oauth/token'. Path should not start with a double forward slash ('//')."
    );
  });
});

describe('OAuth2Service token building', () => {
  it('should raise beforeTokenSigning once per token after a token could not be built', async () => {
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const issuer = new OAuth2Issuer();
    issuer.url = 'https://issuer.example.com';
    const service = new OAuth2Service(issuer);
    const beforeTokenSigning = vi.fn();
    service.on('beforeTokenSigning', beforeTokenSigning);

    // There is no key to sign the token with yet
    await tokenRequest(service.requestHandler)
      .send({ grant_type: 'client_credentials' })
      .expect(500);

    expect(consoleErrorSpy).toHaveBeenCalledOnce();
    consoleErrorSpy.mockRestore();

    await issuer.keys.add(testKeys.getParsedKey('test-rs256-key.json'));

    await tokenRequest(service.requestHandler)
      .send({ grant_type: 'client_credentials' })
      .expect(200);

    expect(beforeTokenSigning).toHaveBeenCalledOnce();
  });
});

describe.each([
  'https://issuer.example.com',
  'https://issuer.example.com/'
])
  ('OAuth 2 service with issuer %s', (issuerUrl: string) => {

    let service: OAuth2Service;

    beforeAll(async () => {
      service = await BuildSut(issuerUrl);
    });

    it('should use custom endpoint paths', async () => {
      const customService = new OAuth2Service(service.issuer, {
        wellKnownDocument: '/custom-well-known',
        jwks: '/custom-jwks',
        token: '/custom-token',
        authorize: '/custom-authorize',
        userinfo: '/custom-userinfo',
        // 'revoke', 'endSession' purposefully omitted to test defaults,
        introspect: '/custom-introspect',
      });

      // OpenID well known document
      const res = await request(customService.requestHandler)
        .get('/custom-well-known')
        .expect(200);

      const endpointsPrefix = wellKnownEndpointsPrefixFrom(customService.issuer);

      expect(res.body).toMatchObject({
        jwks_uri: `${endpointsPrefix}/custom-jwks`,
        token_endpoint: `${endpointsPrefix}/custom-token`,
        authorization_endpoint: `${endpointsPrefix}/custom-authorize`,
        userinfo_endpoint: `${endpointsPrefix}/custom-userinfo`,
        revocation_endpoint: `${endpointsPrefix}/revoke`,
        end_session_endpoint: `${endpointsPrefix}/endsession`,
        introspection_endpoint: `${endpointsPrefix}/custom-introspect`,
      });

      const getTestCases: [string, number, string?][] = [
        ['/custom-jwks', 200],
        ['/jwks', 404],
        ['/custom-userinfo', 200],
        ['/userinfo', 404],
        ['/authorize', 404],
        ['/custom-authorize', 302, 'redirect_uri=http://example.com&scope=dummy_scope&state=1'],
        ['/endsession', 302, 'post_logout_redirect_uri=http://example.com']
      ];

      // GET
      for (const [path, expectedStatus, query] of getTestCases) {
        await request(customService.requestHandler)
          .get(path)
          .query(query ?? '')
          .expect(expectedStatus);
      }

      const postTestCases: [string, number][] = [
        ['/custom-token', 400], // 400 implies it was routed successfully (invalid body)
        ['/token', 404],
        ['/revoke', 200],
        ['/custom-introspect', 200],
      ];

      // POST
      for (const [path, expectedStatus] of postTestCases) {
        await request(customService.requestHandler)
          .post(path)
          .expect(expectedStatus);
      }
    });

    function wellKnownEndpointsPrefixFrom(issuer: OAuth2Issuer): string {
      const { url } = issuer;
      expect(url).not.toBeUndefined();

      return url!.endsWith('/') ? url!.slice(0, -1) : url!;
    }

    it('should expose an OpenID configuration endpoint', async () => {
      const res = await request(service.requestHandler)
        .get('/.well-known/openid-configuration')
        .expect(200);

      const endpointsPrefix = wellKnownEndpointsPrefixFrom(service.issuer);

      expect(res.body).toEqual({
        issuer: service.issuer.url,
        token_endpoint: `${endpointsPrefix}/token`,
        authorization_endpoint: `${endpointsPrefix}/authorize`,
        userinfo_endpoint: `${endpointsPrefix}/userinfo`,
        token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'private_key_jwt', 'none'],
        jwks_uri: `${endpointsPrefix}/jwks`,
        response_types_supported: ['code'],
        grant_types_supported: [
          'client_credentials',
          'authorization_code',
          'password',
          'refresh_token',
          'urn:ietf:params:oauth:grant-type:jwt-bearer',
          'urn:ietf:params:oauth:grant-type:token-exchange',
        ],
        authorization_grant_profiles_supported: ['urn:ietf:params:oauth:grant-profile:id-jag'],
        identity_chaining_requested_token_types_supported: ['urn:ietf:params:oauth:token-type:id-jag'],
        token_endpoint_auth_signing_alg_values_supported: [
          'RS256',
          'RS384',
          'RS512',
          'PS256',
          'PS384',
          'PS512',
          'ES256',
          'ES384',
          'ES512',
          'EdDSA',
          'Ed25519',
          'ML-DSA-44',
          'ML-DSA-65',
          'ML-DSA-87',
        ],
        response_modes_supported: ['query'],
        id_token_signing_alg_values_supported: ['RS256'],
        revocation_endpoint: `${endpointsPrefix}/revoke`,
        subject_types_supported: ['public'],
        introspection_endpoint: `${endpointsPrefix}/introspect`,
        code_challenge_methods_supported: ['plain', 'S256'],
        end_session_endpoint: `${endpointsPrefix}/endsession`,
      });

      expect(JSON.stringify(res.body)).not.toMatch(/(?<!https:|http:)\/\//);
    });

    it.each([
      ['client_secret_basic', { authorization: `Basic ${Buffer.from('the-client:secret').toString('base64')}` }, {}],
      ['client_secret_post', {}, { client_id: 'the-client', client_secret: 'secret' }],
      [
        'private_key_jwt',
        {},
        {
          client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
          client_assertion: signedClientAssertion,
        },
      ],
      ['none', {}, { client_id: 'the-client' }],
    ])('should accept the advertised client authentication method "%s"', async (_method, headers, credentials) => {
      const res = await tokenRequest(service.requestHandler)
        .set(headers)
        .send({ grant_type: 'authorization_code', code: 'made-up', ...credentials })
        .expect(200);

      const { id_token } = res.body as { id_token: string };
      const { payload } = await verifyTokenWithKey(service.issuer, id_token, 'test-rs256-key');
      expect(payload.aud).toBe('the-client');
    });

    it('should issue an ID token without audience when the client assertion is unreadable', async () => {
      const res = await tokenRequest(service.requestHandler)
        .send({ grant_type: 'authorization_code', code: 'made-up', client_assertion: 'garbage' })
        .expect(200);

      const { id_token } = res.body as { id_token: string };
      const { payload } = await verifyTokenWithKey(service.issuer, id_token, 'test-rs256-key');
      expect(payload.aud).toBeUndefined();
    });

    it('trailing slashes are silently ignored', async () => {
      const res = await request(service.requestHandler)
        .get('/.well-known/openid-configuration/');

      expect(res.statusCode).toBe(200);
    });

    it('should expose an JWKS endpoint', async () => {
      const res = await request(service.requestHandler)
        .get('/jwks')
        .expect(200);

      expect(res.body).toMatchObject({
        keys: [
          {
            kty: 'RSA',
            kid: 'test-rs256-key',
            n: expect.any(String),
            e: expect.any(String),
          },
        ],
      });

      expect(res.body.keys[0]).not.toHaveProperty('d');
    });

    it('should expose a token endpoint that handles Client Credentials grants', async () => {
      const res = await tokenRequest(service.requestHandler)
        .send({
          grant_type: 'client_credentials',
          scope: 'urn:first-scope urn:second-scope',
        })
        .expect(200);

      expect(res.body).toMatchObject({
        access_token: expect.any(String),
        token_type: 'Bearer',
        expires_in: 3600,
        scope: 'urn:first-scope urn:second-scope',
      });

      const key = service.issuer.keys.get('test-rs256-key');
      expect(key).not.toBeNull();

      const resBody = res.body as { access_token: string; scope: string };
      const decoded = await verifyTokenWithKey(service.issuer, resBody.access_token, 'test-rs256-key');

      expect(decoded.payload).toMatchObject({
        iss: service.issuer.url,
        scope: resBody.scope,
      });
    });

    it.each([
      'aud',
      ['aud1', 'aud2']
    ])('should expose a token endpoint that includes an aud claim on Client Credentials grants', async (aud) => {
      const res = await tokenRequest(service.requestHandler)
        .send(qs.stringify({
          grant_type: 'client_credentials',
          aud,
        }))
        .expect(200);

      const resBody = res.body as { access_token: string; };
      const decoded = await verifyTokenWithKey(service.issuer, resBody.access_token, 'test-rs256-key');

      expect(decoded.payload).toMatchObject({ aud });
    });


    it('should expose a token endpoint that handles Resource Owner Password Credentials grants', async () => {
      const res = await request(service.requestHandler)
        .post('/token')
        .type('form')
        .send({
          grant_type: 'password',
          username: 'the-resource-owner@example.com',
          scope: 'urn:first-scope urn:second-scope',
        })
        .expect(200);

      expect(res.body).toMatchObject({
        access_token: expect.any(String),
        token_type: 'Bearer',
        expires_in: 3600,
        scope: 'urn:first-scope urn:second-scope',
        refresh_token: expect.any(String),
      });

      const resBody = res.body as { access_token: string; scope: string };

      const key = service.issuer.keys.get('test-rs256-key');
      expect(key).not.toBeNull();

      const decoded = await verifyTokenWithKey(service.issuer, resBody.access_token, 'test-rs256-key');

      expect(decoded.payload).toMatchObject({
        iss: service.issuer.url,
        scope: resBody.scope,
        sub: 'the-resource-owner@example.com',
        amr: ['pwd'],
      });
    });

    it('should expose a token endpoint that handles authorization_code grants', async () => {
      const res = await request(service.requestHandler)
        .post('/token')
        .type('form')
        .set('authorization', `Basic ${Buffer.from('dummy_client_id:dummy_client_secret').toString('base64')}`)
        .send({
          grant_type: 'authorization_code',
          code: '6b575dd1-2c3b-4284-81b1-e281138cdbbd',
          redirect_uri: 'https://example.com/callback',
        })
        .expect(200);

      expect(res.body).toMatchObject({
        access_token: expect.any(String),
        token_type: 'Bearer',
        expires_in: 3600,
        scope: 'dummy',
        id_token: expect.any(String),
        refresh_token: expect.any(String),
      });

      const key = service.issuer.keys.get('test-rs256-key');
      expect(key).not.toBeNull();

      const resBody = res.body as { access_token: string };
      const decoded = await verifyTokenWithKey(service.issuer, resBody.access_token, 'test-rs256-key');

      expect(decoded.payload).toMatchObject({
        iss: service.issuer.url,
        scope: 'dummy',
        sub: 'johndoe',
        amr: ['pwd'],
      });
    });

    it('should expose a token endpoint that copies scope for authorization_code grants', async () => {
      const res = await request(service.requestHandler)
        .post('/token')
        .type('form')
        .set('authorization', `Basic ${Buffer.from('dummy_client_id:dummy_client_secret').toString('base64')}`)
        .send({
          grant_type: 'authorization_code',
          code: '6b575dd1-2c3b-4284-81b1-e281138cdbbd',
          redirect_uri: 'https://example.com/callback',
          scope: 'test'
        })
        .expect(200);

      expect(res.body).toMatchObject({
        access_token: expect.any(String),
        token_type: 'Bearer',
        expires_in: 3600,
        scope: 'test',
        id_token: expect.any(String),
        refresh_token: expect.any(String),
      });

      const key = service.issuer.keys.get('test-rs256-key');
      expect(key).not.toBeNull();

      const resBody = res.body as { access_token: string };
      const decoded = await verifyTokenWithKey(service.issuer, resBody.access_token, 'test-rs256-key');

      expect(decoded.payload).toMatchObject({
        iss: service.issuer.url,
        scope: 'test',
        sub: 'johndoe',
        amr: ['pwd'],
      });
    });

    it('should expose a token endpoint that handles authorization_code grants without the basic authorization', async () => {
      const res = await request(service.requestHandler)
        .post('/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          code: '6b575dd1-2c3b-4284-81b1-e281138cdbbd',
          redirect_uri: 'https://example.com/callback',
          client_id: 'client_id_sample',
        })
        .expect(200);

      expect(res.body).toMatchObject({
        access_token: expect.any(String),
        token_type: 'Bearer',
        expires_in: 3600,
        scope: 'dummy',
        id_token: expect.any(String),
        refresh_token: expect.any(String),
      });

      const key = service.issuer.keys.get('test-rs256-key');
      expect(key).not.toBeNull();

      const resBody = res.body as {
        access_token: string;
        scope: string;
        id_token: string;
      };
      const decoded = await verifyTokenWithKey(service.issuer, resBody.access_token, 'test-rs256-key');

      expect(decoded.payload).toMatchObject({
        iss: service.issuer.url,
        scope: 'dummy',
        sub: 'johndoe',
        amr: ['pwd'],
      });

      const decodedIdToken = await verifyTokenWithKey(service.issuer, resBody.id_token, 'test-rs256-key');

      expect(decodedIdToken.payload).toMatchObject({
        aud: 'client_id_sample',
      });
    });

    it('should expose a token endpoint that handles refresh_token grants', async () => {
      const res = await request(service.requestHandler)
        .post('/token')
        .type('form')
        .set('authorization', `Basic ${Buffer.from('dummy_client_id:dummy_client_secret').toString('base64')}`)
        .send({
          grant_type: 'refresh_token',
          refresh_token: '6b575dd1-2c3b-4284-81b1-e281138cdbbd',
        })
        .expect(200);

      expect(res.body).toMatchObject({
        access_token: expect.any(String),
        token_type: 'Bearer',
        expires_in: 3600,
        scope: 'dummy',
        id_token: expect.any(String),
        refresh_token: expect.any(String),
      });

      const key = service.issuer.keys.get('test-rs256-key');
      expect(key).not.toBeNull();

      const resBody = res.body as { access_token: string };
      const decoded = await verifyTokenWithKey(service.issuer, resBody.access_token, 'test-rs256-key');

      expect(decoded.payload).toMatchObject({
        iss: service.issuer.url,
        scope: 'dummy',
        sub: 'johndoe',
        amr: ['pwd'],
      });
    });

    it('should expose a token endpoint that copies scope for refresh_token grants', async () => {
      const res = await request(service.requestHandler)
        .post('/token')
        .type('form')
        .set('authorization', `Basic ${Buffer.from('dummy_client_id:dummy_client_secret').toString('base64')}`)
        .send({
          grant_type: 'refresh_token',
          refresh_token: '6b575dd1-2c3b-4284-81b1-e281138cdbbd',
          scope: 'test'
        })
        .expect(200);

      expect(res.body).toMatchObject({
        access_token: expect.any(String),
        token_type: 'Bearer',
        expires_in: 3600,
        scope: 'test',
        id_token: expect.any(String),
        refresh_token: expect.any(String),
      });

      const key = service.issuer.keys.get('test-rs256-key');
      expect(key).not.toBeNull();

      const resBody = res.body as { access_token: string };
      const decoded = await verifyTokenWithKey(service.issuer, resBody.access_token, 'test-rs256-key');

      expect(decoded.payload).toMatchObject({
        iss: service.issuer.url,
        scope: 'test',
        sub: 'johndoe',
        amr: ['pwd'],
      });
    });

    it('should expose a token endpoint that handles jwt-bearer grants', async () => {
      const assertion = createJwtAssertion({
        sub: 'service-account@example.com',
      });

      const res = await tokenRequest(service.requestHandler)
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion,
          scope: 'urn:first-scope urn:second-scope',
        })
        .expect(200);

      expect(res.body).toMatchObject({
        access_token: expect.any(String),
        token_type: 'Bearer',
        expires_in: 3600,
        scope: 'urn:first-scope urn:second-scope',
      });
      expect(res.body).not.toHaveProperty('id_token');
      expect(res.body).not.toHaveProperty('refresh_token');

      const resBody = res.body as { access_token: string; scope: string };
      const decoded = await verifyTokenWithKey(
        service.issuer,
        resBody.access_token,
        'test-rs256-key',
      );

      expect(decoded.payload).toMatchObject({
        iss: service.issuer.url,
        sub: 'service-account@example.com',
        client_id: 'service-account@example.com',
        scope: resBody.scope,
      });
    });

    it('should expose a token endpoint that handles jwt-bearer grants with no scope', async () => {
      const assertion = createJwtAssertion({ sub: 'service-account@example.com' });

      const res = await tokenRequest(service.requestHandler)
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion,
        })
        .expect(200);

      expect(res.body).not.toHaveProperty('scope');
      expect(res.body).not.toHaveProperty('id_token');
      expect(res.body).not.toHaveProperty('refresh_token');

      const resBody = res.body as { access_token: string };
      const decoded = await verifyTokenWithKey(service.issuer, resBody.access_token, 'test-rs256-key');

      expect(decoded.payload).toMatchObject({
        sub: 'service-account@example.com',
        client_id: 'service-account@example.com',
      });
      expect(decoded.payload).not.toHaveProperty('scope');
    });

    it('should reject a jwt-bearer grant without assertion', async () => {
      const res = await tokenRequest(service.requestHandler)
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
        });

      assert400OAuthError(res, 'invalid_request', "Invalid 'assertion' type");
    });

    it('should reject a jwt-bearer grant with an invalid assertion format', async () => {
      const res = await tokenRequest(service.requestHandler)
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion: 'not-a-jwt',
        });

      assert400OAuthError(
        res,
        'invalid_grant',
        "Invalid 'assertion' format: expected at least header.payload",
      );
    });

    it('should reject a jwt-bearer grant with a malformed assertion payload', async () => {
      const assertion = ['eyJhbGciOiJub25lIn0', '!!!!', 'ignored-signature'].join('.');

      const res = await tokenRequest(service.requestHandler)
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion,
        });

      assert400OAuthError(res, 'invalid_grant', "Invalid 'assertion' payload: malformed JSON");
    });

    it('should reject a jwt-bearer grant with no sub claim in assertion payload', async () => {
      const assertion = createJwtAssertion({ aud: 'https://example.com/token' });

      const res = await tokenRequest(service.requestHandler)
        .send({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion,
        });

      assert400OAuthError(
        res,
        'invalid_grant',
        "Invalid 'assertion' payload: 'sub' claim is expected to be a string",
      );
    });

    it('should expose a token endpoint that remembers nonce', async () => {
      const resAuth = await request(service.requestHandler)
        .get('/authorize')
        .query('response_type=code&redirect_uri=http://example.com/callback&scope=dummy_scope&state=state123&client_id=abcecedf&nonce=21ba8e4a-26af-4538-b98a-bccf031f6754');

      const res = await request(service.requestHandler)
        .post('/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          code: getCode(resAuth),
          redirect_uri: 'https://example.com/callback',
          client_id: 'abcecedf',
        })
        .expect(200);

      const key = service.issuer.keys.get('test-rs256-key');
      expect(key).not.toBeNull();

      expect(res.body).toMatchObject({
        id_token: expect.any(String),
      });
      const resBody = res.body as { id_token: string };
      const decoded = await verifyTokenWithKey(service.issuer, resBody.id_token, 'test-rs256-key');

      expect(decoded.payload).toMatchObject({
        sub: 'johndoe',
        aud: 'abcecedf',
        nonce: '21ba8e4a-26af-4538-b98a-bccf031f6754',
      });
    });

    it('should expose a token endpoint that remembers nonces of multiple clients', async () => {
      const resAuth = await request(service.requestHandler)
        .get('/authorize')
        .query('response_type=code&redirect_uri=http://example.com/callback&scope=dummy_scope&state=state123&client_id=abcecedf&nonce=21ba8e4a-26af-4538-b98a-bccf031f6754');

      await request(service.requestHandler)
        .get('/authorize')
        .query('response_type=code&redirect_uri=http://example.com/callback&scope=dummy_scope&state=state456&client_id=abcecedf&nonce=7184422e-f260-11ea-adc1-0242ac120002');

      const res = await request(service.requestHandler)
        .post('/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          code: getCode(resAuth),
          redirect_uri: 'https://example.com/callback',
          client_id: 'abcecedf',
        })
        .expect(200);

      const key = service.issuer.keys.get('test-rs256-key');
      expect(key).not.toBeNull();

      expect(res.body).toMatchObject({
        id_token: expect.any(String),
      });
      const resBody = res.body as { id_token: string };
      const decoded = await verifyTokenWithKey(service.issuer, resBody.id_token, 'test-rs256-key');

      expect(decoded.payload).toMatchObject({
        sub: 'johndoe',
        aud: 'abcecedf',
        nonce: '21ba8e4a-26af-4538-b98a-bccf031f6754',
      });
    });

    it('should expose a token endpoint that accepts the same made-up code twice', async () => {
      await request(service.requestHandler)
        .get('/authorize')
        .query('response_type=code&redirect_uri=http://example.com/callback&scope=dummy_scope&state=state123&client_id=abcecedf&nonce=21ba8e4a-26af-4538-b98a-bccf031f6754');

      await request(service.requestHandler)
        .post('/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          code: '6b575dd1-2c3b-4284-81b1-e281138cdbbd',
          redirect_uri: 'https://example.com/callback',
          client_id: 'abcecedf',
        });

      const res = await request(service.requestHandler)
        .post('/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          code: '6b575dd1-2c3b-4284-81b1-e281138cdbbd',
          redirect_uri: 'https://example.com/callback',
          client_id: 'abcecedf',
        })
        .expect(200);

      const key = service.issuer.keys.get('test-rs256-key');
      expect(key).not.toBeNull();

      expect(res.body).toMatchObject({
        id_token: expect.any(String),
      });
      const resBody = res.body as { id_token: string };
      const decoded = await verifyTokenWithKey(service.issuer, resBody.id_token, 'test-rs256-key');

      expect(decoded.payload).toMatchObject({
        sub: 'johndoe',
        aud: 'abcecedf',
      });
    });

    it('should expose a token endpoint that accepts a JSON request body', async () => {
      const res = await request(service.requestHandler)
        .post('/token')
        .type('json')
        .send({
          grant_type: 'password',
          username: 'the-resource-owner@example.com',
          scope: 'urn:first-scope urn:second-scope',
        })
        .expect(200);

      expect(res.body).toMatchObject({
        access_token: expect.any(String),
        token_type: 'Bearer',
        expires_in: 3600,
        scope: 'urn:first-scope urn:second-scope',
        refresh_token: expect.any(String),
      });
    });

    it('should redirect to callback url when calling authorize endpoint with code response type and no state', async () => {
      const res = await request(service.requestHandler)
        .get('/authorize')
        .query('response_type=code&redirect_uri=http://example.com/callback&scope=dummy_scope&client_id=abcecedf')
        .redirects(0)
        .expect(302);

      expect(res).toMatchObject({
        headers: {
          location: expect.stringMatching(/http:\/\/example\.com\/callback\?code=[^&]*/)
        }
      });
    });

    it('should redirect to callback url keeping state when calling authorize endpoint with code response type', async () => {
      const res = await request(service.requestHandler)
        .get('/authorize')
        .query('response_type=code&redirect_uri=http://example.com/callback&scope=dummy_scope&state=state123&client_id=abcecedf')
        .redirects(0)
        .expect(302);

      expect(res).toMatchObject({
        headers: {
          location: expect.stringMatching(/http:\/\/example\.com\/callback\?code=[^&]*&state=state123/)
        }
      });
    });

    it('should read the parameters of a POST authorize request from its form body', async () => {
      const verifier = createPKCEVerifier();

      const resAuth = await request(service.requestHandler)
        .post('/authorize')
        .type('form')
        .send({
          response_type: 'code',
          redirect_uri: 'http://example.com/callback',
          state: 'state123',
          nonce: 'nonce123',
          code_challenge: await createPKCECodeChallenge(verifier, 'S256'),
          code_challenge_method: 'S256',
        })
        .redirects(0)
        .expect(302);

      expect(resAuth).toMatchObject({
        headers: {
          location: expect.stringMatching(/^http:\/\/example\.com\/callback\?code=[^&]+&state=state123$/)
        }
      });

      const res = await tokenRequest(service.requestHandler)
        .send({
          grant_type: 'authorization_code',
          code: getCode(resAuth),
          code_verifier: verifier,
        })
        .expect(200);

      const { id_token } = res.body as { id_token: string };
      const decoded = await verifyTokenWithKey(service.issuer, id_token, 'test-rs256-key');
      expect(decoded.payload).toMatchObject({ nonce: 'nonce123' });
    });

    it('should return 400 when a POST authorize request has no form body', async () => {
      const res = await request(service.requestHandler)
        .post('/authorize')
        .query('response_type=code&redirect_uri=http://example.com/callback')
        .redirects(0);

      assert400ProblemDetails(res, 'Invalid authorize request body');
    });

    it('should be able to manipulate url and query params when redirecting within authorize endpoint', async () => {
      service.once('beforeAuthorizeRedirect', (authorizeRedirectUri: MutableRedirectUri, req) => {
        expect(req).toBeInstanceOf(IncomingMessage);

        expect(authorizeRedirectUri.url.toString()).toMatch(/http:\/\/example.com\/callback\?code=[^&]+&state=state123/);

        authorizeRedirectUri.url.hostname = 'foo.com';
        authorizeRedirectUri.url.pathname = '/cb';
        authorizeRedirectUri.url.protocol = 'https';
        authorizeRedirectUri.url.searchParams.set('code', 'testcode');
        authorizeRedirectUri.url.searchParams.set('extra_param', 'value');
        authorizeRedirectUri.url.searchParams.delete('state');
      });

      const res = await request(service.requestHandler)
        .get('/authorize')
        .query('response_type=code&redirect_uri=http://example.com/callback&scope=dummy_scope&state=state123&client_id=abcecedf')
        .redirects(0)
        .expect(302);

      expect(res).toMatchObject({
        headers: {
          location: expect.stringMatching(/https:\/\/foo\.com\/cb\?code=testcode&extra_param=value/)
        }
      });
    });

    it.each([
      ['/authorize', 'beforeAuthorizeRedirect', 'response_type=code&redirect_uri=http://example.com/callback'],
      ['/endsession', 'beforePostLogoutRedirect', 'post_logout_redirect_uri=http://example.com/callback'],
    ])('should redirect to the url replaced by a hook (%s)', async (path, event, query) => {
      service.once(event, (redirectUri: MutableRedirectUri) => {
        redirectUri.url = new URL('https://replaced.example/cb?foo=bar');
      });

      const res = await request(service.requestHandler)
        .get(path)
        .query(query)
        .redirects(0)
        .expect(302);

      expect(res.headers['location']).toBe('https://replaced.example/cb?foo=bar');
    });

    it('should redirect to callback url with an error and keeping state when calling authorize endpoint with an invalid response type', async () => {
      const res = await request(service.requestHandler)
        .get('/authorize')
        .query('response_type=invalid_response_type&redirect_uri=http://example.com/callback&scope=dummy_scope&state=state123&client_id=abcecedf')
        .redirects(0)
        .expect(302);

      expect(res).toMatchObject({
        headers: {
          location: 'http://example.com/callback?error=unsupported_response_type&error_description=The+authorization+server+does+not+support+obtaining+an+access+token+using+this+response_type.&state=state123'
        }
      });
    });

    it('should not handle token requests unsupported grant types', async () => {
      const res = await tokenRequest(service.requestHandler)
        .send({
          grant_type: 'INVALID_GRANT_TYPE',
        });

      assert400OAuthError(res, 'unsupported_grant_type', 'Invalid grant type');
    });

    it('should be able to transform the token endpoint response', async () => {
      service.once('beforeResponse', (tokenEndpointResponse, req) => {
        expect(req).toBeInstanceOf(IncomingMessage);
        tokenEndpointResponse.body.expires_in = 9000;
        tokenEndpointResponse.body.some_stuff = 'whatever';
        tokenEndpointResponse.statusCode = 302;
      });

      const res = await request(service.requestHandler)
        .post('/token')
        .type('form')
        .set('authorization', `Basic ${Buffer.from('dummy_client_id:dummy_client_secret').toString('base64')}`)
        .send({
          grant_type: 'authorization_code',
          code: '6b575dd1-2c3b-4284-81b1-e281138cdbbd',
          redirect_uri: 'https://example.com/callback',
        })
        .expect(302);

      expect(res.body).toMatchObject({
        access_token: expect.any(String),
        token_type: 'Bearer',
        expires_in: 9000,
        scope: 'dummy',
        id_token: expect.any(String),
        refresh_token: expect.any(String),
        some_stuff: 'whatever',
      });
    });

    it('should allow customizing the token response through a beforeTokenSigning event', async () => {
      service.once('beforeTokenSigning', (token, req) => {
        expect(req).toBeInstanceOf(IncomingMessage);
        token.payload.custom_header = req.headers['custom-header'];
        token.payload.iss = "https://tada.com";
      });

      const res = await tokenRequest(service.requestHandler)
        .set('Custom-Header', 'custom-token-value')
        .send({
          grant_type: 'client_credentials',
          scope: 'a-test-scope',
        })
        .expect(200);

      const key = service.issuer.keys.get('test-rs256-key');
      expect(key).not.toBeNull();

      expect(res.body).toMatchObject({
        access_token: expect.any(String),
      });
      const resBody = res.body as { access_token: string };

      const decoded = await verifyTokenWithKey(service.issuer, resBody.access_token, 'test-rs256-key');

      expect(decoded.payload).toMatchObject({
        iss: "https://tada.com",
        scope: 'a-test-scope',
        custom_header: 'custom-token-value',
      });
    });

    it('should expose req.body to the beforeTokenSigning handler', async () => {
      service.once('beforeTokenSigning', (token, req) => {
        token.payload.client_id_from_request_body = req.body?.client_id;
      });

      const res = await tokenRequest(service.requestHandler)
        .send({ grant_type: 'client_credentials', client_id: 'a-body-client-id' })
        .expect(200);

      const resBody = res.body as { access_token: string };
      const decoded = await verifyTokenWithKey(service.issuer, resBody.access_token, 'test-rs256-key');

      expect(decoded.payload).toMatchObject({
        client_id_from_request_body: 'a-body-client-id',
      });
    });

    it('should expose the userinfo endpoint', async () => {
      const res = await request(service.requestHandler)
        .get('/userinfo')
        .expect(200);

      expect(res.body).toMatchObject({
        sub: 'johndoe',
      });
    });

    it('should expose the userinfo endpoint to POST requests', async () => {
      const res = await request(service.requestHandler)
        .post('/userinfo')
        .expect(200);

      expect(res.body).toEqual({ sub: 'johndoe' });
    });

    it('should allow customizing the userinfo response through a beforeUserinfo event', async () => {
      service.once('beforeUserinfo', (userInfoResponse, req) => {
        expect(req).toBeInstanceOf(IncomingMessage);
        userInfoResponse.body = {
          error: 'invalid_token',
          error_description: 'token is expired',
        };
        userInfoResponse.statusCode = 401;
      });
      const res = await request(service.requestHandler)
        .get('/userinfo')
        .expect(401);

      expect(res.body).toMatchObject({
        error: 'invalid_token',
        error_description: 'token is expired',
      });
    });

    it('should expose the revoke endpoint', async () => {
      const res = await request(service.requestHandler)
        .post('/revoke')
        .type('form')
        .set('authorization', `Basic ${Buffer.from('dummy_client_id:dummy_client_secret').toString('base64')}`)
        .send({
          token: 'authorization_code',
          token_type_hint: 'refresh_token',
        })
        .expect(200);

      expect(res.text).toBe('');
    });

    it('should allow customizing the revoke response through a beforeRevoke event', async () => {
      service.once('beforeRevoke', (revokeResponse, req) => {
        expect(req).toBeInstanceOf(IncomingMessage);
        revokeResponse.body = '';
        revokeResponse.statusCode = 204;
      });
      const res = await request(service.requestHandler)
        .post('/revoke')
        .type('form')
        .set('authorization', `Basic ${Buffer.from('dummy_client_id:dummy_client_secret').toString('base64')}`)
        .send({
          token: 'authorization_code',
          token_type_hint: 'refresh_token',
        })
        .expect(204);

      expect(res.text).toBeFalsy();
    });

    it('should expose CORS headers in a GET request', async () => {
      const res = await request(service.requestHandler)
        .get('/.well-known/openid-configuration')
        .expect(200);

      expect(res).toMatchObject({
        headers: { 'access-control-allow-origin': '*' },
      });
    });

    it('should expose CORS headers in an OPTIONS request', async () => {
      const res = await request(service.requestHandler)
        .options('/token')
        .expect(204);

      expect(res).toMatchObject({
        headers: { 'access-control-allow-origin': '*' },
      });
    });

    describe('beforeRequestRouting event', () => {
      it.each([
        ['get', '/.well-known/openid-configuration', 200],
        ['get', '/jwks', 200],
        ['options', '/token', 204],
        ['get', '/unknown-route', 404],
        ['post', '/token', 400],
      ] as const)('should allow adding headers to a %s %s response (%i)', async (method, path, status) => {
        let reqSeenByListener: unknown;

        service.once('beforeRequestRouting', (res: ServerResponse, req: IncomingMessage) => {
          reqSeenByListener = req;
          res.setHeader('X-Content-Type-Options', 'nosniff');
        });

        const res = await request(service.requestHandler)[method](path)
          .expect(status);

        expect(reqSeenByListener).toBeInstanceOf(IncomingMessage);
        expect(res.headers['x-content-type-options']).toBe('nosniff');
      });

      it('should be raised after the CORS headers are applied', async () => {
        let corsOriginSeenByListener: unknown;

        service.once('beforeRequestRouting', (res: ServerResponse) => {
          corsOriginSeenByListener = res.getHeader('Access-Control-Allow-Origin');
        });

        await request(service.requestHandler)
          .get('/jwks')
          .expect(200);

        expect(corsOriginSeenByListener).toBe('*');
      });

      it('should let route handlers override headers set by listeners', async () => {
        service.once('beforeRequestRouting', (res: ServerResponse) => {
          res.setHeader('Content-Type', 'text/plain');
        });

        const res = await request(service.requestHandler)
          .get('/jwks')
          .expect(200);

        expect(res.headers['content-type']).toBe('application/json; charset=utf-8');
      });

      it('should skip routing when a listener ends the response', async () => {
        service.once('beforeRequestRouting', (res: ServerResponse) => {
          res.statusCode = 418;
          res.end();
        });

        const res = await request(service.requestHandler)
          .get('/jwks')
          .expect(418);

        expect(res.text).toBeFalsy();
      });

      it('should return 500 when a listener throws', async () => {
        const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
        service.once('beforeRequestRouting', () => {
          throw new Error('listener failure');
        });

        try {
          await request(service.requestHandler)
            .get('/jwks')
            .expect(500);

          expect(consoleErrorSpy).toHaveBeenCalled();
        } finally {
          consoleErrorSpy.mockRestore();
        }
      });

      it('should be raised before the request body and query are parsed', async () => {
        const customService = new OAuth2Service(service.issuer);
        let seenByListener: { body: unknown; query: unknown } | undefined;
        let seenByHandler: { body: unknown; query: unknown } | undefined;

        customService.once('beforeRequestRouting', (_res: ServerResponse, req: IncomingMessage) => {
          seenByListener = {
            body: (req as AugmentedRequest).body,
            query: (req as AugmentedRequest).query,
          };
        });
        customService.addRoute('POST', '/custom', (req, res) => {
          seenByHandler = { body: req.body, query: req.query };
          res.end();
        });

        await request(customService.requestHandler)
          .post('/custom?foo=bar')
          .type('form')
          .send({ name: 'value' })
          .expect(200);

        expect(seenByListener).toStrictEqual({ body: undefined, query: undefined });
        expect(seenByHandler).toStrictEqual({
          body: { name: 'value' },
          query: { foo: 'bar' },
        });
      });
    });

    it('should redirect to post_logout_redirect_uri when calling end_session_endpoint', async () => {
      const postLogoutRedirectUri = 'http://example.com/signin?param=test';

      const res = await request(service.requestHandler)
        .get('/endsession')
        .query(`post_logout_redirect_uri=${encodeURIComponent(postLogoutRedirectUri)}`)
        .redirects(0)
        .expect(302);

      expect(res.headers['location']).toBe(postLogoutRedirectUri);
    });

    it('should keep state when redirecting from end_session_endpoint', async () => {
      const postLogoutRedirectUri = 'http://example.com/signin?param=test';

      const res = await request(service.requestHandler)
        .get('/endsession')
        .query({
          post_logout_redirect_uri: postLogoutRedirectUri,
          state: 'state-123',
        })
        .redirects(0)
        .expect(302);

      expect(res.headers['location']).toBe(
        'http://example.com/signin?param=test&state=state-123',
      );
    });

    it('should return 400 when end_session_endpoint is called with a repeated post_logout_redirect_uri parameter', async () => {
      const res = await request(service.requestHandler)
        .get('/endsession')
        .query('post_logout_redirect_uri=a&post_logout_redirect_uri=b');

      assert400ProblemDetails(res, 'Invalid post_logout_redirect_uri type');
    });

    it('should return 200 with no Location header when end_session_endpoint is called without post_logout_redirect_uri', async () => {
      const res = await request(service.requestHandler)
        .get('/endsession')
        .redirects(0)
        .expect(200);

      expect(res.headers['location']).toBeUndefined();
    });

    it('should return 200 with no Location header when end_session_endpoint is called with an empty post_logout_redirect_uri', async () => {
      const res = await request(service.requestHandler)
        .get('/endsession')
        .query('post_logout_redirect_uri=')
        .redirects(0)
        .expect(200);

      expect(res.headers['location']).toBeUndefined();
    });

    it('should not emit beforePostLogoutRedirect when post_logout_redirect_uri is absent', async () => {
      const spy = vi.fn();
      service.once('beforePostLogoutRedirect', spy);

      await request(service.requestHandler)
        .get('/endsession')
        .redirects(0)
        .expect(200);

      expect(spy).not.toHaveBeenCalled();
    });

    it('should be able to manipulate url and query params when redirecting within post_logout_redirect_uri', async () => {
      const postLogoutRedirectUri = 'http://example.com/signin?param=test';

      service.once('beforePostLogoutRedirect', (postLogoutRedirectURL: MutableRedirectUri, req) => {
        expect(req).toBeInstanceOf(IncomingMessage);

        expect(postLogoutRedirectURL.url.toString()).toBe(postLogoutRedirectUri);

        postLogoutRedirectURL.url.hostname = 'post-logout.com';
      });

      const res = await request(service.requestHandler)
        .get('/endsession')
        .query(`post_logout_redirect_uri=${encodeURIComponent(postLogoutRedirectUri)}`)
        .redirects(0)
        .expect(302);

      expect(res.headers['location']).toBe('http://post-logout.com/signin?param=test');
    });

    it('should expose a token introspection endpoint that returns information about a token', async () => {
      const res = await request(service.requestHandler)
        .post('/introspect')
        .type('form')
        .expect(200);

      expect(res.body).toMatchObject({
        active: true,
      });
    });

    it('should allow customizing the introspect response through a beforeIntrospect event', async () => {
      service.once('beforeIntrospect', (introspectResponse, req) => {
        expect(req).toBeInstanceOf(IncomingMessage);
        introspectResponse.body = {
          active: true,
          scope: 'dummy',
          username: 'johndoe',
        };
        introspectResponse.statusCode = 200;
      });
      const res = await request(service.requestHandler)
        .post('/introspect')
        .expect(200);

      expect(res.body).toMatchObject({
        active: true,
        scope: 'dummy',
        username: 'johndoe',
      });
    });

    describe('PKCE', () => {
      async function authorize(parameters: object): Promise<string | null> {
        const res = await request(service.requestHandler)
          .get('/authorize')
          .query({
            response_type: 'code',
            redirect_uri: 'http://example.com/callback',
            ...parameters,
          })
          .expect(302);

        return getCode(res);
      }

      function redeem(parameters: object) {
        return tokenRequest(service.requestHandler)
          .send({ grant_type: 'authorization_code', ...parameters });
      }

      async function redeemStatus(parameters: object): Promise<number> {
        const res = await redeem(parameters);
        return res.status;
      }

      it('should grant access in normal PKCE flow with SHA-256 code_verifier', async () => {
        const verifier = createPKCEVerifier();

        const searchParams = new URLSearchParams({
          response_type: 'code',
          redirect_uri: 'http://example.com/callback&scope=dummy_scope&state=state123&client_id=abcecedf&nonce=21ba8e4a-26af-4538-b98a-bccf031f6754',
          code_challenge: await createPKCECodeChallenge(verifier, 'S256'),
          code_challenge_method: 'S256',
        });

        const resAuth = await request(service.requestHandler)
          .get('/authorize')
          .query(searchParams.toString());

        const res = await tokenRequest(service.requestHandler).send({
          grant_type: 'authorization_code',
          code: getCode(resAuth),
          redirect_uri: 'https://example.com/callback',
          client_id: 'abcecedf',
          code_verifier: verifier,
        });
        expect(res.statusCode).toBe(200);
      });

      it('should grant access in normal PKCE flow with plain code_verifier', async () => {
        const verifier = createPKCEVerifier();

        const searchParams = new URLSearchParams({
          response_type: 'code',
          redirect_uri: 'http://example.com/callback&scope=dummy_scope&state=state123&client_id=abcecedf&nonce=21ba8e4a-26af-4538-b98a-bccf031f6754',
          code_challenge: await createPKCECodeChallenge(verifier),
          code_challenge_method: 'plain',
        });

        const resAuth = await request(service.requestHandler)
          .get('/authorize')
          .query(searchParams.toString());

        const res = await tokenRequest(service.requestHandler).send({
          grant_type: 'authorization_code',
          code: getCode(resAuth),
          redirect_uri: 'https://example.com/callback',
          client_id: 'abcecedf',
          code_verifier: verifier,
        });
        expect(res.statusCode).toBe(200);
      });

      it('should revoke on mismatching code_challenge_method', async () => {
        const verifier = createPKCEVerifier();

        const searchParams = new URLSearchParams({
          response_type: 'code',
          redirect_uri: 'http://example.com/callback&scope=dummy_scope&state=state123&client_id=abcecedf&nonce=21ba8e4a-26af-4538-b98a-bccf031f6754',
          code_challenge: await createPKCECodeChallenge(verifier, 'plain'),
          code_challenge_method: 'S256',
        });

        const resAuth = await request(service.requestHandler)
          .get('/authorize')
          .query(searchParams.toString());

        const res = await tokenRequest(service.requestHandler).send({
          grant_type: 'authorization_code',
          code: getCode(resAuth),
          redirect_uri: 'https://example.com/callback',
          client_id: 'abcecedf',
          code_verifier: verifier,
        });

        assert400OAuthError(res, 'invalid_grant', 'code_verifier provided does not match code_challenge');
      });

      it('should revoke on invalid code_verifier', async () => {
        const verifier = createPKCEVerifier();

        const searchParams = new URLSearchParams({
          response_type: 'code',
          redirect_uri: 'http://example.com/callback&scope=dummy_scope&state=state123&client_id=abcecedf&nonce=21ba8e4a-26af-4538-b98a-bccf031f6754',
          code_challenge: await createPKCECodeChallenge(verifier),
          code_challenge_method: 'S256',
        });

        const resAuth = await request(service.requestHandler)
          .get('/authorize')
          .query(searchParams.toString());

        const res = await tokenRequest(service.requestHandler).send({
          grant_type: 'authorization_code',
          code: getCode(resAuth),
          redirect_uri: 'https://example.com/callback',
          client_id: 'abcecedf',
          code_verifier: 'invalid',
        });

        assert400OAuthError(
          res,
          'invalid_grant',
          "Invalid 'code_verifier'. The verifier does not conform with the RFC7636 spec. Ref: https://datatracker.ietf.org/doc/html/rfc7636#section-4.1");
      });

      it('should revoke on non-matching challenge', async () => {
        const searchParams = new URLSearchParams({
          response_type: 'code',
          redirect_uri: 'http://example.com/callback&scope=dummy_scope&state=state123&client_id=abcecedf&nonce=21ba8e4a-26af-4538-b98a-bccf031f6754',
        });

        const resAuth = await request(service.requestHandler)
          .get('/authorize')
          .query(searchParams.toString());

        const res = await tokenRequest(service.requestHandler).send({
          grant_type: 'authorization_code',
          code: getCode(resAuth),
          redirect_uri: 'https://example.com/callback',
          client_id: 'abcecedf',
          code_verifier: createPKCEVerifier(),
        });

        assert400OAuthError(res, 'invalid_grant', 'code_challenge required');
      });

      it('should revoke on unsupported code_challende_method', async () => {
        const searchParams = new URLSearchParams({
          response_type: 'code',
          redirect_uri: 'http://example.com/callback&scope=dummy_scope&state=state123&client_id=abcecedf&nonce=21ba8e4a-26af-4538-b98a-bccf031f6754',
          code_challenge: await createPKCECodeChallenge(),
          code_challenge_method: 'invalid'
        });

        const resAuth = await request(service.requestHandler)
          .get('/authorize')
          .query(searchParams.toString());

        expect(resAuth.status).toBe(302);
        const location = new URL(resAuth.headers['location']!);
        expect(location.searchParams.get('error')).toBe('invalid_request');
        expect(location.searchParams.get('error_description')).toBe('Unsupported code_challenge_method. Supported values: plain, S256');
        expect(location.searchParams.has('code')).toBe(false);
      });

      it.each([
        ['with', { state: 'state123' }, 'state123'],
        ['without', {}, null],
      ])('should redirect with an error on an unsupported code_challenge_method, %s a state', async (_case, parameters, expectedState) => {
        const resAuth = await request(service.requestHandler)
          .get('/authorize')
          .query({
            response_type: 'code',
            redirect_uri: 'http://example.com/callback',
            code_challenge: await createPKCECodeChallenge(),
            code_challenge_method: 'invalid',
            ...parameters,
          })
          .expect(302);

        const { searchParams } = new URL(resAuth.headers['location']!);
        expect(searchParams.get('error')).toBe('invalid_request');
        expect(searchParams.get('state')).toBe(expectedState);
        expect(searchParams.has('code')).toBe(false);
      });

      it.each([
        ['S256'],
        ['plain'],
      ])('should redirect with an error on an invalid code_challenge (%s)', async (method) => {
        const resAuth = await request(service.requestHandler)
          .get('/authorize')
          .query({
            response_type: 'code',
            redirect_uri: 'http://example.com/callback',
            state: 'state123',
            code_challenge: 'too-short',
            code_challenge_method: method,
          })
          .expect(302);

        const { searchParams } = new URL(resAuth.headers['location']!);
        expect(Object.fromEntries(searchParams)).toEqual({
          error: 'invalid_request',
          error_description: 'Invalid code_challenge. Expected 43 to 128 characters among A-Z, a-z, 0-9, -, ., _ and ~',
          state: 'state123',
        });
      });

      it('should ignore an unsupported code_challenge_method sent without a code_challenge', async () => {
        const code = await authorize({ code_challenge_method: 'invalid' });

        expect(await redeemStatus({ code })).toBe(200);
      });

      it('should default to plain when the code_challenge_method is empty', async () => {
        const verifier = createPKCEVerifier();
        const code = await authorize({ code_challenge: verifier, code_challenge_method: '' });

        expect(await redeemStatus({ code, code_verifier: verifier })).toBe(200);
      });

      it('should accept a code_verifier sent with a code it did not issue', async () => {
        expect(await redeemStatus({ code: 'made-up', code_verifier: createPKCEVerifier() })).toBe(200);
      });

      it('should accept the right code_verifier after a wrong one', async () => {
        const verifier = createPKCEVerifier();
        const code = await authorize({ code_challenge: verifier });

        expect(await redeemStatus({ code, code_verifier: createPKCEVerifier() })).toBe(400);
        expect(await redeemStatus({ code, code_verifier: verifier })).toBe(200);
      });

      it('should reject a matching code_verifier whose format is invalid', async () => {
        const code = await authorize({
          code_challenge: await createPKCECodeChallenge('short', 'S256'),
          code_challenge_method: 'S256',
        });

        assert400OAuthError(await redeem({ code, code_verifier: 'short' }), 'invalid_grant', "Invalid 'code_verifier'. The verifier does not conform with the RFC7636 spec. Ref: https://datatracker.ietf.org/doc/html/rfc7636#section-4.1");
      });

      it('should reject a code_verifier whose format is invalid, even with a code it did not issue', async () => {
        assert400OAuthError(await redeem({ code: 'made-up', code_verifier: 'short' }), 'invalid_grant', "Invalid 'code_verifier'. The verifier does not conform with the RFC7636 spec. Ref: https://datatracker.ietf.org/doc/html/rfc7636#section-4.1");
      });

      it('should redeem a PKCE code only once when it is sent several times at once', async () => {
        const verifier = createPKCEVerifier();
        const code = await authorize({
          code_challenge: await createPKCECodeChallenge(verifier, 'S256'),
          code_challenge_method: 'S256',
        });

        const attempts = Array.from({ length: 10 }, () => redeemStatus({ code, code_verifier: verifier }));
        const statuses = await Promise.all(attempts);

        expect(statuses.filter((status) => status === 200)).toHaveLength(1);
        expect(statuses.filter((status) => status === 400)).toHaveLength(9);
      });

      it.each([
        ['an array', (verifier: string) => [verifier]],
        ['a number', () => 1],
      ])('should reject a code_verifier which is %s', async (_case, codeVerifierFrom) => {
        const verifier = createPKCEVerifier();
        const code = await authorize({ code_challenge: verifier });

        const res = await tokenRequest(service.requestHandler)
          .type('json')
          .send({ grant_type: 'authorization_code', code, code_verifier: codeVerifierFrom(verifier) });

        assert400OAuthError(res, 'invalid_request', "Invalid 'code_verifier' type");
      });

      it.each([
        ['client_credentials', null],
        ['password', null],
        ['refresh_token', ['repeated', 'value']],
      ])('should ignore a code_verifier which is not a string for another grant type (%s)', async (grantType, codeVerifier) => {
        const res = await tokenRequest(service.requestHandler)
          .type('json')
          .send({ grant_type: grantType, code_verifier: codeVerifier });

        expect(res.status).toBe(200);
      });

      it('should keep the nonce of a code redeemed twice without PKCE', async () => {
        const code = await authorize({ nonce: 'nonce123' });

        for (let use = 0; use < 2; use++) {
          const res = await redeem({ code }).expect(200);
          expect(await nonceOf(service, res)).toBe('nonce123');
        }
      });

      it('should default to plain code_challenge_method if not provided', async () => {
        const verifier = createPKCEVerifier();

        const searchParams = new URLSearchParams({
          response_type: 'code',
          redirect_uri: 'http://example.com/callback&scope=dummy_scope&state=state123&client_id=abcecedf&nonce=21ba8e4a-26af-4538-b98a-bccf031f6754',
          code_challenge: await createPKCECodeChallenge(verifier, 'plain'),
        });

        const resAuth = await request(service.requestHandler)
          .get('/authorize')
          .query(searchParams.toString());

        const res = await tokenRequest(service.requestHandler).send({
          grant_type: 'authorization_code',
          code: getCode(resAuth),
          redirect_uri: 'https://example.com/callback',
          client_id: 'abcecedf',
          code_verifier: verifier,
        });
        expect(res.statusCode).toBe(200);
      });
    });

    it('should return 400 for a token request with an unsupported content-type', async () => {
      const res = await request(service.requestHandler)
        .post('/token')
        .type('text/plain')
        .send('grant_type=client_credentials');

      assert400OAuthError(res, 'invalid_request', 'Invalid token request body');
    });

    it('should accept a token request whose body has already been parsed', async () => {
      const res = await tokenRequest(withBodyParser(service.requestHandler))
        .send({ grant_type: 'client_credentials', scope: 'urn:first-scope' })
        .expect(200);

      expect(res.body).toMatchObject({
        access_token: expect.any(String),
        scope: 'urn:first-scope',
      });
    });

    it('should expose an already parsed body to the custom routes', async () => {
      const customService = new OAuth2Service(service.issuer);
      customService.addRoute('POST', '/custom', (req, res) => {
        res.end(JSON.stringify(req.body));
      });

      const res = await request(withBodyParser(customService.requestHandler))
        .post('/custom')
        .type('form')
        .send({ foo: 'bar' })
        .expect(200);

      expect(JSON.parse(res.text)).toEqual({ foo: 'bar' });
    });

    it.each([
      ['/authorize', 'response_type=code&redirect_uri=http://example.com/callback'],
      ['/endsession', 'post_logout_redirect_uri=http://example.com/callback'],
    ])('should support requests with a read-only query (%s)', async (path, query) => {
      const res = await request(withReadOnlyQuery(service.requestHandler))
        .get(path)
        .query(query)
        .redirects(0)
        .expect(302);

      expect(res.headers['location']).toMatch(/^http:\/\/example\.com\/callback/);
    });

    it('should expose the query to the custom routes when the one of the request is read-only', async () => {
      const customService = new OAuth2Service(service.issuer);
      customService.addRoute('GET', '/custom', (req, res) => {
        res.end(JSON.stringify(req.query));
      });

      const res = await request(withReadOnlyQuery(customService.requestHandler))
        .get('/custom')
        .query('foo=bar')
        .expect(200);

      expect(JSON.parse(res.text)).toEqual({ foo: 'bar' });
    });

    it('should return 400 for a token request with malformed JSON body', async () => {
      const res = await request(service.requestHandler)
        .post('/token')
        .set('Content-Type', 'application/json')
        .send('{bad json}');

      assert400OAuthError(res, 'invalid_request', 'Malformed JSON payload');
    });

    it('should reject a PKCE code redeemed twice', async () => {
      const verifier = createPKCEVerifier();

      const resAuth = await request(service.requestHandler)
        .get('/authorize')
        .query({
          response_type: 'code',
          redirect_uri: 'http://example.com/callback',
          code_challenge: await createPKCECodeChallenge(verifier, 'S256'),
          code_challenge_method: 'S256',
        });

      const body = {
        grant_type: 'authorization_code',
        code: getCode(resAuth),
        code_verifier: verifier,
      };

      await tokenRequest(service.requestHandler).send(body).expect(200);
      const res = await tokenRequest(service.requestHandler).send(body);

      assert400OAuthError(res, 'invalid_grant', 'code already used');
    });

    it.each([
      ['missing', {}],
      ['empty', { code: '' }],
    ])('should reject a code_verifier sent with a %s code', async (_case, parameters) => {
      const res = await tokenRequest(service.requestHandler)
        .send({ grant_type: 'authorization_code', code_verifier: createPKCEVerifier(), ...parameters });

      assert400OAuthError(res, 'invalid_request', 'code required');
    });

    it.each([
      ['missing', {}],
      ['empty', { code: '' }],
    ])('should reject an authorization_code request with a %s code and no code_verifier', async (_case, parameters) => {
      const res = await tokenRequest(service.requestHandler)
        .send({ grant_type: 'authorization_code', ...parameters });

      assert400OAuthError(res, 'invalid_request', 'code required');
    });

    it('should ignore a code_verifier sent with another grant type', async () => {
      const res = await tokenRequest(service.requestHandler)
        .send({ grant_type: 'refresh_token', code_verifier: createPKCEVerifier() });

      expect(res.status).toBe(200);
    });

    it.each([
      ['missing', {}],
      ['empty', { code_verifier: '' }],
    ])('should reject a PKCE code redeemed with a %s code_verifier, without consuming it', async (_case, parameters) => {
      const verifier = createPKCEVerifier();

      const resAuth = await request(service.requestHandler)
        .get('/authorize')
        .query({
          response_type: 'code',
          redirect_uri: 'http://example.com/callback',
          code_challenge: await createPKCECodeChallenge(verifier, 'S256'),
          code_challenge_method: 'S256',
        });

      const body = {
        grant_type: 'authorization_code',
        code: getCode(resAuth),
      };

      const res = await tokenRequest(service.requestHandler).send({ ...body, ...parameters });

      assert400OAuthError(res, 'invalid_request', 'code_verifier required');

      await tokenRequest(service.requestHandler)
        .send({ ...body, code_verifier: verifier })
        .expect(200);
    });

    it.each([
      ['a successful', (verifier: string) => verifier, 200, 'invalid_grant', 'code already used'],
      ['a mismatching', () => createPKCEVerifier(), 400, 'invalid_request', 'code_verifier required'],
      ['an invalid', () => 'invalid', 400, 'invalid_request', 'code_verifier required'],
    ])('should reject a PKCE code redeemed without its code_verifier after %s attempt', async (_case, firstVerifierFrom, firstStatus, error, description) => {
      const verifier = createPKCEVerifier();

      const resAuth = await request(service.requestHandler)
        .get('/authorize')
        .query({
          response_type: 'code',
          redirect_uri: 'http://example.com/callback',
          code_challenge: await createPKCECodeChallenge(verifier, 'S256'),
          code_challenge_method: 'S256',
        });

      const body = {
        grant_type: 'authorization_code',
        code: getCode(resAuth),
      };

      const firstRes = await tokenRequest(service.requestHandler)
        .send({ ...body, code_verifier: firstVerifierFrom(verifier) });
      expect(firstRes.status).toBe(firstStatus);

      const res = await tokenRequest(service.requestHandler).send(body);

      assert400OAuthError(res, error, description);
    });

    it.each([
      'client_credentials',
      'password',
      'refresh_token',
    ])('should ignore a PKCE code sent with another grant type (%s)', async (grantType) => {
      const verifier = createPKCEVerifier();

      const resAuth = await request(service.requestHandler)
        .get('/authorize')
        .query({
          response_type: 'code',
          redirect_uri: 'http://example.com/callback',
          code_challenge: await createPKCECodeChallenge(verifier, 'S256'),
          code_challenge_method: 'S256',
        });

      const code = getCode(resAuth);
      async function statusOf(parameters: object): Promise<number> {
        const res = await tokenRequest(service.requestHandler).send({ code, ...parameters });
        return res.status;
      }

      // Pending code: ignored, and not consumed
      expect(await statusOf({ grant_type: grantType })).toBe(200);
      expect(await statusOf({ grant_type: grantType, code_verifier: verifier })).toBe(200);
      expect(await statusOf({ grant_type: 'authorization_code', code_verifier: verifier })).toBe(200);

      // Redeemed code
      expect(await statusOf({ grant_type: grantType })).toBe(200);
      expect(await statusOf({ grant_type: grantType, code_verifier: verifier })).toBe(200);
    });

    it.each([
      'password',
      'refresh_token',
    ])('should keep the nonce of a code sent with another grant type (%s)', async (grantType) => {
      const resAuth = await request(service.requestHandler)
        .get('/authorize')
        .query({
          response_type: 'code',
          redirect_uri: 'http://example.com/callback',
          nonce: 'nonce123',
        });

      const code = getCode(resAuth);
      async function idTokenPayloadOf(grant_type: string) {
        const res = await tokenRequest(service.requestHandler).send({ grant_type, code }).expect(200);
        const { id_token } = res.body as { id_token: string };
        const { payload } = await verifyTokenWithKey(service.issuer, id_token, 'test-rs256-key');
        return payload;
      }

      expect(await idTokenPayloadOf(grantType)).not.toHaveProperty('nonce');
      expect(await idTokenPayloadOf('authorization_code')).toHaveProperty('nonce', 'nonce123');
    });

    it.each([
      ['grant_type', { grant_type: '' }],
      ['assertion', { grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: '' }],
    ])('should treat an empty %s as omitted', async (name, body) => {
      const res = await tokenRequest(service.requestHandler).send(body);

      assert400OAuthError(res, 'invalid_request', `Invalid '${name}' type`);
    });

    it('should not expose the empty token request parameters to the hooks', async () => {
      let bodySeenByHook: unknown;

      service.once(Events.BeforeResponse, (_tokenEndpointResponse: MutableResponse, req: TokenRequestIncomingMessage) => {
        bodySeenByHook = req.body;
      });

      await tokenRequest(service.requestHandler)
        .send({ grant_type: 'authorization_code', code: 'abc', code_verifier: '' })
        .expect(200);

      expect(bodySeenByHook).toStrictEqual({ grant_type: 'authorization_code', code: 'abc' });
    });

    it.each([
      Events.BeforeTokenSigning,
      Events.BeforeResponse,
    ])('should not present a failed assertion of a %s hook as an OAuth error', async (event) => {
      service.once(event, () => {
        assert.fail('hook failure');
      });

      const res = await tokenRequest(service.requestHandler)
        .send({ grant_type: 'client_credentials' });

      assert400ProblemDetails(res, 'hook failure');
    });

    it('should return 500 when the token request validation fails unexpectedly', async () => {
      const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
      const parsingSpy = vi.spyOn(URLSearchParams.prototype, Symbol.iterator).mockImplementationOnce(() => {
        throw new Error('unexpected failure');
      });

      const res = await request(service.requestHandler)
        .post('/token')
        .type('form')
        .send('grant_type=client_credentials');

      expect(res.status).toBe(500);
      expect(res.headers['content-type']).toMatch(/application\/problem\+json/);
      expect(errorSpy).toHaveBeenCalledOnce();

      parsingSpy.mockRestore();
      errorSpy.mockRestore();
    });

    it('should let the original token error through when the response headers were already sent', async () => {
      const { tokenHandler } = service as unknown as { tokenHandler: (req: IncomingMessage, res: ServerResponse) => Promise<void> };
      const res = new ServerResponse(new IncomingMessage(new Socket()));
      res.flushHeaders();

      const req = createMockRequest({ body: '{}', contentType: 'application/json' });

      await expect(tokenHandler(req, res)).rejects.toThrow("Invalid 'grant_type' type");
    });

    it.each([
      '/jwks',
      '/.well-known/openid-configuration',
    ])('should answer a HEAD request with the headers of the GET response (%s)', async (path) => {
      const getResponse = await request(service.requestHandler).get(path).expect(200);
      const headResponse = await request(service.requestHandler).head(path).expect(200);

      expect(headResponse.headers['content-type']).toBe(getResponse.headers['content-type']);
      expect(headResponse.headers['content-length']).toBe(getResponse.headers['content-length']);
      expect(headResponse.text).toBeUndefined();
    });

    it.each([
      '/jwks',
      '/.well-known/openid-configuration',
      '/userinfo',
      '/endsession',
    ])('should answer a HEAD request on a server rejecting non standard body writes (%s)', async (path) => {
      const server = createServer({ rejectNonStandardBodyWrites: true }, service.requestHandler);

      const res = await request(server).head(path).expect(200);

      expect(Number(res.headers['content-length'])).toBeGreaterThan(0);
      expect(res.text).toBeUndefined();
    });

    it('should return 400 when the authorize endpoint is called without redirect_uri', async () => {
      const res = await request(service.requestHandler)
        .get('/authorize')
        .query('response_type=code&scope=dummy_scope');

      assert400ProblemDetails(res, 'Invalid redirectUri type');
    });

    it.each([
      'not-a-url',
      '/relative/callback',
      '',
    ])('should return 400 when the authorize endpoint is called with a malformed redirect_uri (%s)', async (redirectUri) => {
      const res = await request(service.requestHandler)
        .get('/authorize')
        .query({ response_type: 'code', redirect_uri: redirectUri });

      assert400ProblemDetails(res, 'Invalid redirect_uri: expected an absolute URL');
    });

    it.each([
      'not-a-url',
      '/relative/callback',
    ])('should return 400 when end_session_endpoint is called with a malformed post_logout_redirect_uri (%s)', async (redirectUri) => {
      const res = await request(service.requestHandler)
        .get('/endsession')
        .query({ post_logout_redirect_uri: redirectUri });

      assert400ProblemDetails(res, 'Invalid post_logout_redirect_uri: expected an absolute URL');
    });



    it('should return 400 from the OpenID configuration endpoint when issuer url is not set', async () => {
      const issuerWithoutUrl = new OAuth2Issuer();
      const serviceWithoutUrl = new OAuth2Service(issuerWithoutUrl);

      const res = await request(serviceWithoutUrl.requestHandler)
        .get('/.well-known/openid-configuration');

      assert400ProblemDetails(res, 'Unknown issuer url.');
    });

    it('should produce an id_token without aud when authorization_code grant provides no client identity', async () => {
      const res = await request(service.requestHandler)
        .post('/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          code: '6b575dd1-2c3b-4284-81b1-e281138cdbbd',
          redirect_uri: 'https://example.com/callback',
        })
        .expect(200);

      const resBody = res.body as { id_token: string };
      const decoded = await verifyTokenWithKey(service.issuer, resBody.id_token, 'test-rs256-key');

      expect(decoded.payload).not.toHaveProperty('aud');
    });

    it('should produce an id_token with aud from Basic auth on refresh_token grants', async () => {
      const res = await request(service.requestHandler)
        .post('/token')
        .type('form')
        .set('authorization', `Basic ${Buffer.from('the-client:secret').toString('base64')}`)
        .send({
          grant_type: 'refresh_token',
          refresh_token: '6b575dd1-2c3b-4284-81b1-e281138cdbbd',
        })
        .expect(200);

      const resBody = res.body as { id_token: string };
      const decoded = await verifyTokenWithKey(service.issuer, resBody.id_token, 'test-rs256-key');

      expect(decoded.payload).toMatchObject({ aud: 'the-client' });
    });

    it.each([
      ['a percent-encoded client id', 'https%3A%2F%2Fclient.example%2Fmeta.json', 'https://client.example/meta.json'],
      ['a client id with an encoded space', 'my+client', 'my client'],
    ])('should produce an id_token with aud from Basic auth for %s', async (_description, sentClientId, expectedAud) => {
      const res = await tokenRequest(service.requestHandler)
        .set('authorization', `Basic ${Buffer.from(`${sentClientId}:secret`).toString('base64')}`)
        .send({
          grant_type: 'password',
          username: 'the-resource-owner',
        })
        .expect(200);

      const resBody = res.body as { id_token: string };
      const decoded = await verifyTokenWithKey(service.issuer, resBody.id_token, 'test-rs256-key');

      expect(decoded.payload).toMatchObject({ aud: expectedAud });
    });

    it.each([
      ['client_credentials', {}],
      ['password', { username: 'the-resource-owner' }],
      ['refresh_token', { refresh_token: 'made-up' }],
      ['authorization_code', { code: 'made-up' }],
      ['urn:ietf:params:oauth:grant-type:jwt-bearer', { assertion: createJwtAssertion({ sub: 'the-subject' }) }],
      ['urn:ietf:params:oauth:grant-type:token-exchange', {}],
    ])('should reject a client id which is not form-encoded in the Basic header (%s)', async (grant_type, parameters) => {
      const beforeTokenSigning = vi.fn();
      service.once(Events.BeforeTokenSigning, beforeTokenSigning);

      const res = await tokenRequest(service.requestHandler)
        .set('authorization', `Basic ${Buffer.from('100%:secret').toString('base64')}`)
        .send({ grant_type, ...parameters });

      service.off(Events.BeforeTokenSigning, beforeTokenSigning);

      assert400OAuthError(res, 'invalid_request', "Invalid client id in the 'Authorization' header: expected to be form-encoded");
      expect(beforeTokenSigning).not.toHaveBeenCalled();
    });

    it('should not redeem the code of a request rejected for its client id', async () => {
      const verifier = createPKCEVerifier();

      const resAuth = await request(service.requestHandler)
        .get('/authorize')
        .query({
          response_type: 'code',
          redirect_uri: 'http://example.com/callback',
          code_challenge: await createPKCECodeChallenge(verifier, 'S256'),
          code_challenge_method: 'S256',
        });

      const body = {
        grant_type: 'authorization_code',
        code: getCode(resAuth),
        code_verifier: verifier,
      };

      const rejected = await tokenRequest(service.requestHandler)
        .set('authorization', `Basic ${Buffer.from('100%:secret').toString('base64')}`)
        .send(body);
      const accepted = await tokenRequest(service.requestHandler).send(body);

      expect(rejected.statusCode).toBe(400);
      expect(accepted.statusCode).toBe(200);
    });

    it('should let the BeforeTokenSigning handlers retrieve the client id', async () => {
      service.once(Events.BeforeTokenSigning, (token: MutableToken, req: TokenRequestIncomingMessage) => {
        token.payload['client_id'] = tryExtractClientIdFrom(req);
      });

      const res = await tokenRequest(service.requestHandler)
        .set('authorization', `Basic ${Buffer.from('my%2Dclient:secret').toString('base64')}`)
        .send({ grant_type: 'client_credentials' })
        .expect(200);

      const resBody = res.body as { access_token: string };
      const decoded = await verifyTokenWithKey(service.issuer, resBody.access_token, 'test-rs256-key');

      expect(decoded.payload).toMatchObject({ client_id: 'my-client' });
    });

    it('should reject a token request with a repeated client_id', async () => {
      const res = await tokenRequest(service.requestHandler)
        .send('grant_type=client_credentials&client_id=first&client_id=second');

      assert400OAuthError(res, 'invalid_request', "Invalid 'client_id' type");
    });

    it('should handle client_credentials grant with no scope', async () => {
      const res = await tokenRequest(service.requestHandler)
        .send({ grant_type: 'client_credentials' })
        .expect(200);

      expect(res.body).not.toHaveProperty('scope');

      const resBody = res.body as { access_token: string };
      const decoded = await verifyTokenWithKey(service.issuer, resBody.access_token, 'test-rs256-key');

      expect(decoded.payload).not.toHaveProperty('scope');
    });

    describe('addRoute', () => {
      let serv: OAuth2Service;
      const bodyMethods = ['POST', 'PUT', 'PATCH'];
      const queryMethods = ['GET', 'DELETE'];
      const nonSupportedMethods = ['OPTIONS', 'HEAD', 'TRACE', 'CONNECT'];
      const allSupportedMethods = [...bodyMethods, ...queryMethods];

      beforeEach(async () => {
        serv = await BuildSut('https://example.com');
      });

      describe.each(queryMethods)('with %s method', (method: string) => {

        it('should allow adding a custom route', async () => {
          serv.addRoute(method as HttpMethod, '/custom', (req, res) => {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ message: 'Hello' }));
          });

          const req = endpoint(
            request(serv.requestHandler),
            method,
            '/custom');

          const res = await req.expect(200);

          expect(res.body).toMatchObject({ message: 'Hello' });
        });
      });

      describe.each(bodyMethods)('with %s method', (method: string) => {
        it.each([
          ['application/json', '{ "name": "World!" }', 'Hello World!'],
          ['application/x-www-form-urlencoded', 'name=World!', 'Hello World!'],
          ['text/plain', '{ "name": "World!" }', 'Hello Nope!'],
          ['text/plain', 'name=World!', 'Hello Nope!'],
        ])(
          'should allow adding a custom route and parse the body (%s / %s)',
          async (contentType: string, body: string, expectedMessage: string) => {
            serv.addRoute(method as HttpMethod, '/custom', (req, res) => {
              res.writeHead(200, { 'Content-Type': 'application/json' });
              let name = 'Nope!';
              if (isPlainObject(req.body) && typeof req.body.name === 'string') {
                name = req.body.name;
              }
              res.end(JSON.stringify({ message: `Hello ${name}` }));
            });

            const req = endpoint(request(serv.requestHandler), method, '/custom');

            const res = await req
              .set('content-Type', contentType)
              .send(body)
              .expect(200);

            expect(res.body).toMatchObject({ message: expectedMessage });
          },
        );
      });

      describe.each(allSupportedMethods)('with %s method', (method: string) => {
        it.each([
          [{}, 'Hello {}'],
          [{ a: 'one' }, 'Hello {"a":"one"}'],
          [{ a: ['one', 'two'] }, 'Hello {"a":["one","two"]}'],
        ])(
          'should allow adding a custom route and parse the query string (%o)',
          async (query: Record<string, unknown>, expectedMessage: string) => {
            serv.addRoute(method as HttpMethod, '/custom', (req, res) => {
              res.writeHead(200, { 'Content-Type': 'application/json' });
              res.end(
                JSON.stringify({
                  message: `Hello ${JSON.stringify(req.query)}`,
                }),
              );
            });

            const req = endpoint(
              request(serv.requestHandler),
              method,
              '/custom');

            const res = await req.query(query).send().expect(200);

            expect(res.body).toMatchObject({ message: expectedMessage });
          },
        );
      });

      it('should return 400 on AssertionError thrown in custom handler', async () => {
        serv.addRoute('GET', '/custom', () => {
          throw new AssertionError({ message: 'This is a bad request' });
        });

        const res = await request(serv.requestHandler)
          .get('/custom');

        assert400ProblemDetails(res, "This is a bad request");
      });

      it('should return 500 on Error thrown in custom handler', async () => {
        serv.addRoute('GET', '/custom', () => {
          throw new Error(
            'Error thrown on purpose for testing. Nothing to worry about :)',
          );
        });

        const res = await request(serv.requestHandler)
          .get('/custom')
          .expect(500);

        expect(res.body).toMatchObject({
          type: 'https://tools.ietf.org/html/rfc9110#section-15.6.1',
          title: 'Internal Server Error',
          detail: 'Most certainly a bug in the library code. Check the logs for more details and report this to the maintainers.',
        });

        expect(res.headers['content-type']).toMatch(/application\/problem\+json/);
      });

      it.each([nonSupportedMethods])(
        'should throw an error when trying to add a route with an invalid method (%s)',
        (method: string) => {
          expect(() => {
            serv.addRoute(method as HttpMethod, '/custom', (req, res) => {
              res.end('');
            });
          }).toThrow(
            expect.objectContaining({
              message: `Invalid HTTP method: ${method}`,
            }),
          );
        },
      );

      it('should throw an error when trying to add a route with a path not starting with /', () => {
        expect(() => {
          serv.addRoute('GET', 'custom', (req, res) => {
            res.end('');
          });
        }).toThrow(
          expect.objectContaining({
            message:
              "Invalid path: 'custom'. Path should start with a forward slash ('/').",
          }),
        );
      });

      it.each(['//', '//custom', '//api/custom'])('should throw an error when trying to add a route with a path starting with a double slash (%s)', (path) => {
        expect(() => {
          serv.addRoute('GET', path, (_req, res) => { res.end(''); });
        }).toThrow(`Invalid path: '${path}'. Path should not start with a double forward slash ('//').`);
      });

      it.each(['/\\', '/\\custom', '/\\api/custom'])('should throw an error when trying to add a route with a path starting with a slash and a backslash (%s)', (path) => {
        expect(() => {
          serv.addRoute('GET', path, (_req, res) => { res.end(''); });
        }).toThrow(`Invalid path: '${path}'. Path should not start with a forward slash followed by a backslash.`);
      });

      it('should throw when colliding with a built-in route', () => {
        expect(() => {
          serv.addRoute('POST', '/token', (_req, res) => { res.end(''); });
        }).toThrow(
          expect.objectContaining({
            message: "Route already exists: 'POST /token'",
          }),
        );
      });

      it('should throw when colliding with a previously-added custom route', () => {
        serv.addRoute('GET', '/custom', (_req, res) => { res.end(''); });

        expect(() => {
          serv.addRoute('GET', '/custom', (_req, res) => { res.end(''); });
        }).toThrow(
          expect.objectContaining({
            message: "Route already exists: 'GET /custom'",
          }),
        );
      });

      it('should throw when a trailing-slash variant collides with an existing route', () => {
        serv.addRoute('GET', '/custom', (_req, res) => { res.end(''); });

        expect(() => {
          serv.addRoute('GET', '/custom/', (_req, res) => { res.end(''); });
        }).toThrow(
          expect.objectContaining({
            message: "Route already exists: 'GET /custom'",
          }),
        );
      });
    });
  });

function endpoint(testAgent: request.Agent, method: string, path: string): request.Test {
  switch (method.toUpperCase()) {
    case 'GET':
      return testAgent.get(path);
    case 'POST':
      return testAgent.post(path);
    case 'PUT':
      return testAgent.put(path);
    case 'PATCH':
      return testAgent.patch(path);
    case 'DELETE':
      return testAgent.delete(path);
    default:
      throw new Error(`Unsupported method: ${method}`);
  }
}

async function BuildSut(issuerUrl: string) {
  const issuer = new OAuth2Issuer();
  issuer.url = issuerUrl;
  await issuer.keys.add(testKeys.getParsedKey('test-rs256-key.json'));

  const service = new OAuth2Service(issuer);
  return service;
}

function getCode(response: request.Response): string | null {
  expect(response).toMatchObject({
    header: { location: expect.any(String) },
  });
  const parsed = response as unknown as { header: { location: string } };
  const url = new URL(parsed.header.location);
  return url.searchParams.get('code');
}

// Reads and parses the form body upfront, as `express.urlencoded()` does.
function withBodyParser(app: RequestListener): RequestListener {
  return (req, res) => {
    void text(req).then((rawBody) => {
      const body = Object.fromEntries(new URLSearchParams(rawBody));
      app(Object.assign(req, { body }), res);
    });
  };
}

// Exposes `req.query` through an inherited getter, as Express 5 does.
function withReadOnlyQuery(app: RequestListener): RequestListener {
  const prototype = Object.create(IncomingMessage.prototype, {
    query: { get: () => ({ from: 'express' }) },
  }) as object;

  return (req, res) => {
    Object.setPrototypeOf(req, prototype);
    app(req, res);
  };
}

async function nonceOf(service: OAuth2Service, response: request.Response): Promise<unknown> {
  const { id_token } = response.body as { id_token: string };
  const { payload } = await verifyTokenWithKey(service.issuer, id_token, 'test-rs256-key');
  return payload['nonce'];
}

// The server does not know the key: it accepts the assertion without verifying
// its signature.
async function signClientAssertion(clientId: string): Promise<string> {
  const { privateKey } = await generateKeyPair('RS256');

  return new SignJWT({ jti: 'some-id' })
    .setProtectedHeader({ alg: 'RS256' })
    .setIssuer(clientId)
    .setSubject(clientId)
    .setAudience('https://issuer.example.com')
    .setIssuedAt()
    .setExpirationTime('5m')
    .sign(privateKey);
}

function tokenRequest(app: RequestListener) {
  return request(app)
    .post('/token')
    .type('form')
    .expect('Cache-Control', 'no-store')
    .expect('Pragma', 'no-cache');
}
