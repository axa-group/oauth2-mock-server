import { Buffer } from 'node:buffer';

import { createRemoteJWKSet, decodeJwt, jwtVerify } from 'jose';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';

import { Events, OAuth2Issuer, OAuth2Server, OAuth2Service } from '../src';
import type { MutableToken, Payload, TokenRequest } from '../src';
import { OAuthError } from '../src/lib/assertions';
import { buildAccessTokenClaims, createIdJagTransform, isIdJag, parseResources, parseScopes } from '../src/lib/oauth2-service.id-jag';

import * as testKeys from './keys';
import { assert400OAuthError, createJwtAssertion, verifyTokenWithKey } from './lib/test_helpers';

const jwtBearer = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const tokenExchange = 'urn:ietf:params:oauth:grant-type:token-exchange';
const idJagTokenType = 'urn:ietf:params:oauth:token-type:id-jag';
const idTokenType = 'urn:ietf:params:oauth:token-type:id_token';
const refreshTokenType = 'urn:ietf:params:oauth:token-type:refresh_token';
const saml2TokenType = 'urn:ietf:params:oauth:token-type:saml2';
const idJagHeader = { typ: 'oauth-id-jag+jwt' };
const minimalIdJag = { sub: 'alice', client_id: 'my-client' };

const scopeError = "Invalid 'scope': expected names separated by single spaces";
const resourceError = "Invalid 'resource': expected absolute URIs without a fragment";

function createIdJag(claims: Record<string, unknown> = {}): string {
  return createJwtAssertion({ ...minimalIdJag, ...claims }, idJagHeader);
}

function createRawJwt(header: unknown, payload: unknown): string {
  const segments = [header, payload].map((segment) => Buffer.from(JSON.stringify(segment)).toString('base64url'));
  return segments.join('.');
}

function redeemRequest(parameters: Partial<TokenRequest> = {}): TokenRequest {
  return { grant_type: jwtBearer, ...parameters };
}

function exchangeRequest(parameters: Record<string, unknown> = {}): TokenRequest {
  return {
    grant_type: tokenExchange,
    requested_token_type: idJagTokenType,
    audience: 'https://other.example/',
    subject_token: createJwtAssertion({ sub: 'alice' }),
    subject_token_type: idTokenType,
    ...parameters,
  };
}

function catchOAuthError(action: () => unknown): OAuthError {
  try {
    action();
  } catch (err) {
    if (err instanceof OAuthError) {
      return err;
    }
    throw err;
  }

  throw new Error('Expected an OAuthError');
}

describe('isIdJag', () => {
  it.each(['oauth-id-jag+jwt', 'OAUTH-ID-JAG+JWT', 'application/oauth-id-jag+jwt', 'Application/OAuth-ID-JAG+JWT'])(
    'should recognise the %s type',
    (typ) => {
      expect(isIdJag(createJwtAssertion(minimalIdJag, { typ }))).toBe(true);
    },
  );

  it.each([
    ['without a type', createJwtAssertion(minimalIdJag)],
    ['of another type', createJwtAssertion(minimalIdJag, { typ: 'JWT' })],
    ['whose type is not a string', createJwtAssertion(minimalIdJag, { typ: ['oauth-id-jag+jwt'] })],
    ['whose header is not JSON', 'abc.def'],
    ['whose header is not an object', `${Buffer.from('"oauth-id-jag+jwt"').toString('base64url')}.e30`],
    ['which is empty', ''],
  ])('should not recognise an assertion %s', (_description, assertion) => {
    expect(isIdJag(assertion)).toBe(false);
  });
});

describe('parseScopes', () => {
  it.each([
    ['nothing', undefined, []],
    ['a single name', 'read', ['read']],
    ['several names', 'write read', ['write', 'read']],
    ['every character allowed by the RFC', "!#[]~ https://api.example/a.b:c'", ['!#[]~', "https://api.example/a.b:c'"]],
  ])('should accept %s', (_description, scope, expected) => {
    expect(parseScopes(scope, 'invalid_scope')).toStrictEqual(expected);
  });

  it.each(['', ' ', ' read', 'read ', 'read  write', 'read\twrite', 'read\n', 'say"hi"', 'a\\b', 'lecture-privée', '\x7F', null, 1, ['read']])(
    'should reject %j',
    (scope) => {
      const err = catchOAuthError(() => parseScopes(scope, 'invalid_scope'));

      expect(err.error).toBe('invalid_scope');
      expect(err.message).toBe(scopeError);
    },
  );
});

describe('parseResources', () => {
  it.each([
    ['nothing', undefined, []],
    ['a single value', 'https://api.example', ['https://api.example']],
    ['several values', ['https://a.example', 'urn:example:b'], ['https://a.example', 'urn:example:b']],
    ['a query and an encoded character', 'https://api.example/a%20b?c=d', ['https://api.example/a%20b?c=d']],
    ['an IPv6 host and a port', 'http://[::1]:3000/mcp', ['http://[::1]:3000/mcp']],
    ['a custom scheme', 'api://my-app', ['api://my-app']],
    ['duplicates', ['https://a.example', 'https://a.example'], ['https://a.example']],
    ['values which only differ by their form', ['https://A.example', 'https://a.example/'], ['https://A.example', 'https://a.example/']],
  ])('should accept %s', (_description, resource, expected) => {
    expect(parseResources(resource, 'invalid_target')).toStrictEqual(expected);
  });

  it.each([
    ['an empty array', []],
    ['a relative reference', '/api'],
    ['an empty string', ''],
    ['a fragment', 'https://api.example/#part'],
    ['an empty fragment', 'https://api.example/#'],
    ['a leading space', ' https://api.example'],
    ['a space', 'https://api.example/a b'],
    ['a trailing line break', 'https://api.example\n'],
    ['a Windows path', 'C:\\api'],
    ['quotes', 'https://api.example/"a"'],
    ['angle brackets', 'https://api.example/<id>'],
    ['curly brackets', 'https://api.example/{id}'],
    ['a character which is not ASCII', 'https://exämple.example'],
    ['an incomplete percent-encoding', 'https://api.example/%2'],
    ['nothing but a scheme', 'https:'],
    ['a number', 1],
    ['null', null],
    ['an object', { uri: 'https://api.example' }],
    ['one malformed value among others', ['https://api.example', 'api']],
  ])('should reject %s', (_description, resource) => {
    const err = catchOAuthError(() => parseResources(resource, 'invalid_target'));

    expect(err.error).toBe('invalid_target');
    expect(err.message).toBe(resourceError);
  });
});

describe('buildAccessTokenClaims', () => {
  it.each([
    ['no type', {}],
    ['another type', { typ: 'JWT' }],
  ])('should ignore the client, scope and resource of an assertion with %s', (_description, header) => {
    const assertion = createJwtAssertion({ ...minimalIdJag, scope: 'granted', resource: 'relative' }, header);

    const claims = buildAccessTokenClaims(assertion, redeemRequest({ scope: 'requested', resource: 'relative' }));

    expect(claims).toStrictEqual({ sub: 'alice', client_id: 'alice', scope: 'requested' });
  });

  it('should only require a subject and a client id in an ID-JAG', () => {
    expect(buildAccessTokenClaims(createIdJag(), redeemRequest())).toEqual(minimalIdJag);
  });

  it.each([
    ['neither side has one', undefined, undefined, undefined],
    ['only the ID-JAG has one', 'read write', undefined, 'read write'],
    ['only the request has one', undefined, 'read write', 'read write'],
    ['the request asks for the same', 'read write', 'write read', 'write read'],
    ['the request asks for less', 'read write', 'read', 'read'],
    ['the request asks for more', 'read', 'read write', 'read'],
    ['the request is only partly granted', 'read write admin', 'delete admin read', 'admin read'],
  ])('should choose the scope when %s', (_description, granted, requested, expected) => {
    const idJag = createIdJag({ scope: granted });
    const reqBody = redeemRequest(requested === undefined ? {} : { scope: requested });

    expect(buildAccessTokenClaims(idJag, reqBody).scope).toBe(expected);
  });

  it.each([
    ['asks for something else', 'read', 'write'],
    ['asks for part of a scope name', 'read:all', 'read'],
  ])('should not replace the scope of the request when it %s', (_description, granted, requested) => {
    const idJag = createIdJag({ scope: granted });
    const err = catchOAuthError(() => buildAccessTokenClaims(idJag, redeemRequest({ scope: requested })));

    expect(err.error).toBe('invalid_scope');
    expect(err.message).toBe("Invalid 'scope': not granted by the ID-JAG");
  });

  const a = 'https://a.example';
  const b = 'https://b.example';

  it.each([
    ['neither side has one', undefined, undefined, undefined],
    ['only the ID-JAG has one', a, undefined, a],
    ['only the ID-JAG has several', [a, b], undefined, [a, b]],
    ['only the request has one', undefined, a, a],
    ['only the request has several', undefined, [a, b], [a, b]],
    ['the request asks for the same', [a, b], [b, a], [b, a]],
    ['the request asks for less', [a, b], b, b],
    ['the ID-JAG has it in an array', [a], undefined, a],
    ['the request repeats it', undefined, [a, a], a],
  ])('should choose the audience when %s', (_description, granted, requested, expected) => {
    const claims = buildAccessTokenClaims(createIdJag({ resource: granted }), redeemRequest({ resource: requested }));

    expect(claims.aud).toStrictEqual(expected);
  });

  it.each([
    ['asks for more', [a, b]],
    ['asks for something else', b],
    ['writes it differently', `${a}/`],
  ])('should not replace the resource of the request when it %s', (_description, requested) => {
    const idJag = createIdJag({ resource: a });
    const err = catchOAuthError(() => buildAccessTokenClaims(idJag, redeemRequest({ resource: requested })));

    expect(err.error).toBe('invalid_target');
    expect(err.message).toBe("Invalid 'resource': not granted by the ID-JAG");
  });

  it.each([
    ['no subject', { sub: undefined }, "Invalid 'assertion' payload: 'sub' claim is expected to be a string"],
    ['a subject which is not a string', { sub: 1 }, "Invalid 'assertion' payload: 'sub' claim is expected to be a string"],
    ['no client id', { client_id: undefined }, "Invalid 'assertion' payload: 'client_id' claim is expected to be a string"],
    ['a client id which is not a string', { client_id: 1 }, "Invalid 'assertion' payload: 'client_id' claim is expected to be a string"],
    ['a scope which is not a string', { scope: ['read'] }, scopeError],
    ['an empty scope', { scope: '' }, scopeError],
    ['a malformed scope', { scope: 'read  write' }, scopeError],
    ['a malformed resource', { resource: 'relative' }, resourceError],
  ])('should reject an ID-JAG with %s', (_description, claims, message) => {
    const err = catchOAuthError(() => buildAccessTokenClaims(createIdJag(claims), redeemRequest()));

    expect(err.error).toBe('invalid_grant');
    expect(err.message).toBe(message);
  });

  it.each([
    ['resource', { resource: 'relative' }, 'invalid_target'],
    ['scope', { scope: ' read' }, 'invalid_scope'],
  ])('should not blame the ID-JAG for a malformed %s parameter', (_description, parameters, expected) => {
    const err = catchOAuthError(() => buildAccessTokenClaims(createIdJag(), redeemRequest(parameters)));

    expect(err.error).toBe(expected);
  });
});

describe('createIdJagTransform', () => {
  function buildIdJag(reqBody: TokenRequest): MutableToken {
    const token: MutableToken = { header: { kid: 'kid' }, payload: { iss: 'iss', iat: 1, exp: 2, nbf: 0 } };
    createIdJagTransform(reqBody, 'my-client')(token.header, token.payload);
    return token;
  }

  function buildIdJagPayload(parameters: Record<string, unknown>): Payload {
    return buildIdJag(exchangeRequest(parameters)).payload;
  }

  it('should set the type and the claims of the ID-JAG', () => {
    const { header, payload } = buildIdJag(exchangeRequest({ scope: 'read write' }));

    expect(header['typ']).toBe('oauth-id-jag+jwt');
    expect(payload).toEqual({
      iss: 'iss',
      iat: 1,
      exp: 2,
      nbf: 0,
      sub: 'alice',
      aud: 'https://other.example/',
      client_id: 'my-client',
      scope: 'read write',
      jti: expect.any(String),
    });
  });

  it('should give each ID-JAG its own identifier', () => {
    expect(buildIdJagPayload({})['jti']).not.toBe(buildIdJagPayload({})['jti']);
  });

  it.each([
    ['with', 'alice@example.com'],
    ['without', undefined],
  ])('should copy the email of the ID token (%s one)', (_description, email) => {
    const subject_token = createJwtAssertion({ sub: 'alice', email });

    expect(buildIdJagPayload({ subject_token })['email']).toBe(email);
  });

  it.each([
    ['a refresh token', refreshTokenType],
    ['a SAML assertion', saml2TokenType],
  ])('should describe the default user for %s', (_description, subject_token_type) => {
    const payload = buildIdJagPayload({ subject_token: 'opaque', subject_token_type });

    expect(payload['sub']).toBe('johndoe');
  });

  it.each(['JWT', 'jwt', 'application/jwt'])('should accept an ID token of the %s type', (typ) => {
    const subject_token = createJwtAssertion({ sub: 'alice' }, { typ });

    expect(buildIdJagPayload({ subject_token })['sub']).toBe('alice');
  });

  it.each([
    ['none', undefined, undefined],
    ['one', 'https://a.example', 'https://a.example'],
    ['several', ['https://a.example', 'https://b.example'], ['https://a.example', 'https://b.example']],
    ['duplicates', ['https://a.example', 'https://a.example'], 'https://a.example'],
  ])('should set the resource when the request has %s', (_description, resource, expected) => {
    expect(buildIdJagPayload({ resource })['resource']).toStrictEqual(expected);
  });

  const typeError = "Invalid 'subject_token': its type is not the one of an ID token";
  const requestedTypeError = "Unsupported 'requested_token_type': only ID-JAGs can be issued";
  const subjectTypeError =
    "Unsupported 'subject_token_type': expected an ID token, a refresh token or a SAML 2.0 assertion";
  const accessTokenType = 'urn:ietf:params:oauth:token-type:access_token';

  it.each([
    ['no requested token type', { requested_token_type: undefined }, requestedTypeError],
    ['another requested token type', { requested_token_type: accessTokenType }, requestedTypeError],
    ['no audience', { audience: undefined }, "Invalid 'audience': expected exactly one"],
    ['several audiences', { audience: ['a', 'b'] }, "Invalid 'audience': expected exactly one"],
    ['no subject token type', { subject_token_type: undefined }, subjectTypeError],
    ['another subject token type', { subject_token_type: accessTokenType }, subjectTypeError],
    ['no subject token', { subject_token: undefined }, "Invalid 'subject_token' type"],
    ['no refresh token', { subject_token: undefined, subject_token_type: refreshTokenType }, "Invalid 'subject_token' type"],
    ['several subject tokens', { subject_token: ['a', 'b'] }, "Invalid 'subject_token' type"],
    ['an unreadable ID token', { subject_token: 'garbage' }, "Invalid 'subject_token': expected a JWT"],
    ['an ID token without a payload', { subject_token: 'e30' }, "Invalid 'subject_token': expected a JWT"],
    ['an ID token with an unreadable header', { subject_token: 'garbage.e30' }, "Invalid 'subject_token': expected a JWT"],
    ['an ID token whose header is null', { subject_token: createRawJwt(null, { sub: 'alice' }) }, "Invalid 'subject_token': expected a JWT"],
    ['an ID token whose header is an array', { subject_token: createRawJwt([1], { sub: 'alice' }) }, "Invalid 'subject_token': expected a JWT"],
    ['an ID token whose payload is null', { subject_token: createRawJwt({}, null) }, "Invalid 'subject_token': expected a JWT"],
    ['an ID token whose payload is an array', { subject_token: createRawJwt({}, [1]) }, "Invalid 'subject_token': expected a JWT"],
    ['an ID token without a subject', { subject_token: createJwtAssertion({}) }, "Invalid 'subject_token': 'sub' claim is expected to be a string"],
    ['an ID token whose email is not a string', { subject_token: createJwtAssertion({ sub: 'alice', email: 1 }) }, "Invalid 'subject_token': 'email' claim is expected to be a string"],
    ['an ID token whose email is null', { subject_token: createJwtAssertion({ sub: 'alice', email: null }) }, "Invalid 'subject_token': 'email' claim is expected to be a string"],
    ['an ID-JAG as the ID token', { subject_token: createIdJag() }, typeError],
    ['a typed access token as the ID token', { subject_token: createJwtAssertion({ sub: 'alice' }, { typ: 'at+jwt' }) }, typeError],
    ['an ID token whose type is not a string', { subject_token: createJwtAssertion({ sub: 'alice' }, { typ: 1 }) }, typeError],
  ])('should reject a request with %s', (_description, parameters, message) => {
    const err = catchOAuthError(() => createIdJagTransform(exchangeRequest(parameters), 'my-client'));

    expect(err.error).toBe('invalid_request');
    expect(err.message).toBe(message);
  });

  it.each([
    ['resource', { resource: 'relative' }, 'invalid_target'],
    ['scope', { scope: ' read' }, 'invalid_scope'],
  ])('should reject a malformed %s', (_description, parameters, expected) => {
    const reqBody = exchangeRequest(parameters);

    expect(catchOAuthError(() => createIdJagTransform(reqBody, 'my-client')).error).toBe(expected);
  });

  it.each([undefined, ''])('should reject a request without a client id (%j)', (clientId) => {
    expect(catchOAuthError(() => createIdJagTransform(exchangeRequest(), clientId)).error).toBe('invalid_client');
  });
});

describe('Token endpoint and ID-JAGs', () => {
  let service: OAuth2Service;

  beforeEach(async () => {
    const issuer = new OAuth2Issuer();
    issuer.url = 'https://issuer.example.com';
    await issuer.keys.add(testKeys.getParsedKey('test-rs256-key.json'));
    service = new OAuth2Service(issuer);
  });

  function postToken(body: Record<string, unknown>) {
    return request(service.requestHandler).post('/token').type('form').send(body);
  }

  describe('issuing', () => {
    function basicAuth(name: string): string {
      return `Basic ${Buffer.from(`${name}:secret`).toString('base64')}`;
    }

    it('should issue an ID-JAG', async () => {
      const res = await postToken({ ...exchangeRequest({ scope: 'chat.read' }), client_id: 'my-client' }).expect(200);

      expect(res.body).toStrictEqual({
        access_token: expect.any(String),
        issued_token_type: idJagTokenType,
        token_type: 'N_A',
        expires_in: 300,
        scope: 'chat.read',
      });
      expect(res.headers['cache-control']).toBe('no-store');

      const { access_token } = res.body as { access_token: string };
      const { payload, protectedHeader } = await verifyTokenWithKey(service.issuer, access_token, 'test-rs256-key');

      expect(protectedHeader.typ).toBe('oauth-id-jag+jwt');
      expect(payload).toStrictEqual({
        iss: 'https://issuer.example.com',
        iat: expect.any(Number),
        nbf: expect.any(Number),
        exp: payload.iat! + 300,
        sub: 'alice',
        aud: 'https://other.example/',
        client_id: 'my-client',
        scope: 'chat.read',
        jti: expect.any(String),
      });
    });

    const client_assertion = createJwtAssertion({ sub: 'from-assertion' });

    it.each([
      ['the Basic header', { client_id: 'from-body', client_assertion }, basicAuth('https%3A%2F%2Fclient.example'), 'https://client.example'],
      ['the body', { client_id: 'from-body', client_assertion }, undefined, 'from-body'],
      ['the client assertion', { client_assertion }, undefined, 'from-assertion'],
    ])('should read the client id from %s', async (_description, parameters, authorization, expected) => {
      const res = await postToken({ ...exchangeRequest(), ...parameters })
        .set(authorization === undefined ? {} : { authorization })
        .expect(200);

      const { access_token } = res.body as { access_token: string };
      expect(decodeJwt(access_token)['client_id']).toBe(expected);
    });

    it('should reject a request without a client id', async () => {
      const res = await postToken({ ...exchangeRequest() });

      assert400OAuthError(res, 'invalid_client', 'An ID-JAG can only be issued to an identified client');
      expect(res.headers).not.toHaveProperty('www-authenticate');
    });

    it.each([
      ['an empty Basic name', basicAuth('')],
      ['another scheme', 'Bearer token'],
    ])('should answer with a 401 when the Authorization header has %s', async (_description, authorization) => {
      const res = await postToken({ ...exchangeRequest() }).set({ authorization }).expect(401);

      expect(res.body).toMatchObject({ error: 'invalid_client' });
      expect(res.headers['www-authenticate']).toBe('Basic realm="oauth2-mock-server"');
      expect(res.headers['cache-control']).toBe('no-store');
    });

    it('should keep answering with a 400 to the other errors of an authenticated client', async () => {
      const res = await postToken({ ...exchangeRequest({ audience: '' }) }).set({ authorization: basicAuth('my-client') });

      assert400OAuthError(res, 'invalid_request', "Invalid 'audience': expected exactly one");
      expect(res.headers).not.toHaveProperty('www-authenticate');
    });

    it('should reject a repeated audience', async () => {
      const res = await postToken({ ...exchangeRequest({ audience: ['a', 'b'] }), client_id: 'my-client' });

      assert400OAuthError(res, 'invalid_request', "Invalid 'audience': expected exactly one");
    });

    it('should reject a malformed scope', async () => {
      const res = await postToken({ ...exchangeRequest({ scope: 'read  write' }), client_id: 'my-client' });

      assert400OAuthError(res, 'invalid_scope', scopeError);
    });

    it('should treat an empty scope as omitted', async () => {
      const res = await postToken({ ...exchangeRequest({ scope: '' }), client_id: 'my-client' }).expect(200);

      expect(res.body).not.toHaveProperty('scope');
    });

    it('should accept a repeated resource', async () => {
      const resource = ['https://a.example', 'https://b.example'];
      const res = await postToken({ ...exchangeRequest({ resource }), client_id: 'my-client' }).expect(200);

      const { access_token } = res.body as { access_token: string };
      expect(decodeJwt(access_token)['resource']).toStrictEqual(resource);
    });

    it('should raise BeforeTokenSigning once, with the type already set', async () => {
      const types: unknown[] = [];
      service.on(Events.BeforeTokenSigning, (token: MutableToken) => {
        types.push(token.header['typ']);
      });

      await postToken({ ...exchangeRequest(), client_id: 'my-client' }).expect(200);

      expect(types).toStrictEqual(['oauth-id-jag+jwt']);
    });
  });

  describe('redeeming', () => {
    it('should issue an access token restricted to the ID-JAG', async () => {
      const assertion = createIdJag({ scope: 'chat.read', resource: 'https://api.example/' });

      const res = await postToken({ grant_type: jwtBearer, assertion, scope: 'chat.read chat.write' }).expect(200);

      expect(res.body).toStrictEqual({
        access_token: expect.any(String),
        token_type: 'Bearer',
        expires_in: 3600,
        scope: 'chat.read',
      });

      const { access_token } = res.body as { access_token: string };
      const { payload, protectedHeader } = await verifyTokenWithKey(service.issuer, access_token, 'test-rs256-key');

      expect(protectedHeader.typ).toBe('JWT');
      expect(payload).toMatchObject({
        iss: 'https://issuer.example.com',
        sub: 'alice',
        client_id: 'my-client',
        scope: 'chat.read',
        aud: 'https://api.example/',
      });
    });

    it('should reject a malformed ID-JAG', async () => {
      const res = await postToken({ grant_type: jwtBearer, assertion: createIdJag({ client_id: 1 }) });

      assert400OAuthError(res, 'invalid_grant', "Invalid 'assertion' payload: 'client_id' claim is expected to be a string");
    });

    it('should reject a malformed resource parameter', async () => {
      const res = await postToken({ grant_type: jwtBearer, assertion: createIdJag(), resource: 'https://api.example/#part' });

      assert400OAuthError(res, 'invalid_target', resourceError);
    });
  });
});

describe('Cross-application access between two servers', () => {
  const idp = new OAuth2Server();
  const resourceServer = new OAuth2Server();
  const servers = [idp, resourceServer];

  beforeAll(async () => {
    for (const server of servers) {
      await server.issuer.keys.generate('RS256');
      await server.start(0, 'localhost');
    }
  });

  afterAll(async () => {
    await Promise.all(servers.map((server) => server.stop()));
  });

  async function postForm(server: OAuth2Server, body: Record<string, unknown>): Promise<Record<string, string>> {
    const res = await request(server.issuer.url!).post('/token').auth('my-client', 'secret').type('form').send(body).expect(200);
    return res.body as Record<string, string>;
  }

  async function verify(server: OAuth2Server, token: string, audience: string, typ: string) {
    const jwks = createRemoteJWKSet(new URL(`${server.issuer.url!}/jwks`));
    return await jwtVerify(token, jwks, { issuer: server.issuer.url!, audience, typ });
  }

  it.each(['id_token', 'refresh_token'])('should give access to the other application from the %s of a login', async (tokenName) => {
    const login = await postForm(idp, { grant_type: 'authorization_code', code: 'made-up' });

    const audience = resourceServer.issuer.url!;
    const exchange = await postForm(idp, {
      ...exchangeRequest(),
      audience,
      subject_token: login[tokenName],
      subject_token_type: `urn:ietf:params:oauth:token-type:${tokenName}`,
      scope: 'chat.read',
      resource: 'https://api.example/',
    });

    const idJag = exchange['access_token']!;
    await verify(idp, idJag, audience, 'oauth-id-jag+jwt');

    const redeemed = await postForm(resourceServer, { grant_type: jwtBearer, assertion: idJag });
    const { payload } = await verify(resourceServer, redeemed['access_token']!, 'https://api.example/', 'JWT');

    expect(redeemed['scope']).toBe('chat.read');
    expect(payload).toMatchObject({ sub: 'johndoe', client_id: 'my-client', scope: 'chat.read' });
  });
});
