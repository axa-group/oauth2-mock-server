import { Buffer } from 'node:buffer';

import { beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';

import { OAuth2Issuer, OAuth2Service } from '../src';
import type { TokenRequest } from '../src';
import { OAuthError } from '../src/lib/assertions';
import { buildAccessTokenClaims, isIdJag, parseResources, parseScopes } from '../src/lib/oauth2-service.id-jag';

import * as testKeys from './keys';
import { assert400OAuthError, createJwtAssertion, verifyTokenWithKey } from './lib/test_helpers';

const jwtBearer = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const idJagHeader = { typ: 'oauth-id-jag+jwt' };
const minimalIdJag = { sub: 'alice', client_id: 'my-client' };

const scopeError = "Invalid 'scope': expected names separated by single spaces";
const resourceError = "Invalid 'resource': expected absolute URIs without a fragment";

function createIdJag(claims: Record<string, unknown> = {}): string {
  return createJwtAssertion({ ...minimalIdJag, ...claims }, idJagHeader);
}

function redeemRequest(parameters: Partial<TokenRequest> = {}): TokenRequest {
  return { grant_type: jwtBearer, ...parameters };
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

describe('Token endpoint and ID-JAGs', () => {
  let service: OAuth2Service;

  beforeAll(async () => {
    const issuer = new OAuth2Issuer();
    issuer.url = 'https://issuer.example.com';
    await issuer.keys.add(testKeys.getParsedKey('test-rs256-key.json'));
    service = new OAuth2Service(issuer);
  });

  function postToken(body: Record<string, unknown>) {
    return request(service.requestHandler).post('/token').type('form').send(body);
  }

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
