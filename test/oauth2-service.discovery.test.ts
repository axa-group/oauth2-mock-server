import { IncomingMessage } from 'node:http';

import request from 'supertest';
import { beforeEach, describe, expect, it } from 'vitest';

import { Events, OAuth2Issuer, OAuth2Service } from '../src';
import type { MutableResponse } from '../src';

import {
  isMlDsaSupportedByRuntime,
  mlDsaUnsupportedError,
} from './lib/test_helpers';

const isMlDsaSupported = await isMlDsaSupportedByRuntime();

describe('OpenID configuration event', () => {
  it('exports the discovery event name', () => {
    expect(Events.BeforeWellKnownOpenIdConfiguration).toBe(
      'beforeWellKnownOpenIdConfiguration',
    );
  });
});

describe.each([
  {
    name: 'default endpoints',
    issuerUrl: 'http://internal-provider:8080',
    discoveryPath: '/.well-known/openid-configuration',
    endpoints: undefined,
  },
  {
    name: 'custom endpoints and a trailing issuer slash',
    issuerUrl: 'http://internal-provider:8080/',
    discoveryPath: '/custom-discovery',
    endpoints: {
      wellKnownDocument: '/custom-discovery',
      authorize: '/custom-authorize',
      token: '/custom-token',
      jwks: '/custom-jwks',
    },
  },
])('OpenID configuration event with $name', (configuration) => {
  let service: OAuth2Service;

  beforeEach(() => {
    const issuer = new OAuth2Issuer();
    issuer.url = configuration.issuerUrl;
    service = new OAuth2Service(issuer, configuration.endpoints);
  });

  it('allows a persistent authorization endpoint override without changing other metadata', async () => {
    const original = await request(service.requestHandler)
      .get(configuration.discoveryPath)
      .expect(200);
    let incomingRequest: IncomingMessage | undefined;

    service.on(
      'beforeWellKnownOpenIdConfiguration',
      (response: MutableResponse, req: IncomingMessage) => {
        incomingRequest = req;
        Object.assign(response.body, {
          authorization_endpoint: 'http://localhost:8080/browser-authorize',
        });
      },
    );

    const changed = await request(service.requestHandler)
      .get(configuration.discoveryPath)
      .set('X-Scenario', 'browser-host')
      .expect(200);

    expect(incomingRequest).toBeInstanceOf(IncomingMessage);
    expect(incomingRequest?.url).toBe(configuration.discoveryPath);
    expect(incomingRequest?.headers['x-scenario']).toBe('browser-host');
    expect(changed.body).toEqual({
      ...original.body,
      authorization_endpoint: 'http://localhost:8080/browser-authorize',
    });
    expect(service.issuer.url).toBe(configuration.issuerUrl);

    const next = await request(service.requestHandler)
      .get(configuration.discoveryPath)
      .expect(200);
    expect(next.body).toEqual(changed.body);
  });

  it('allows a one-time body and status override without changing later responses', async () => {
    const original = await request(service.requestHandler)
      .get(configuration.discoveryPath)
      .expect(200);

    service.once(
      'beforeWellKnownOpenIdConfiguration',
      (response: MutableResponse) => {
        response.body = { error: 'temporarily_unavailable' };
        response.statusCode = 503;
      },
    );

    const changed = await request(service.requestHandler)
      .get(configuration.discoveryPath)
      .expect(503);
    expect(changed.body).toEqual({ error: 'temporarily_unavailable' });

    const next = await request(service.requestHandler)
      .get(configuration.discoveryPath)
      .expect(200);
    expect(next.body).toEqual(original.body);
  });

  it('allows an empty response body', async () => {
    service.once(
      'beforeWellKnownOpenIdConfiguration',
      (response: MutableResponse) => {
        response.body = '';
        response.statusCode = 204;
      },
    );

    const changed = await request(service.requestHandler)
      .get(configuration.discoveryPath)
      .expect(204);
    expect(changed.text).toBe('');
  });

  it('keeps nested metadata mutations local to the intercepted response', async () => {
    const original = await request(service.requestHandler)
      .get(configuration.discoveryPath)
      .expect(200);
    const otherService = new OAuth2Service(
      service.issuer,
      configuration.endpoints,
    );

    service.once(
      'beforeWellKnownOpenIdConfiguration',
      (response: MutableResponse) => {
        const body = response.body as Record<string, unknown>;
        const methods = body['code_challenge_methods_supported'] as string[];
        methods.push('custom-test-method');
      },
    );

    const changed = await request(service.requestHandler)
      .get(configuration.discoveryPath)
      .expect(200);
    expect(changed.body.code_challenge_methods_supported).toEqual([
      'plain',
      'S256',
      'custom-test-method',
    ]);

    const next = await request(service.requestHandler)
      .get(configuration.discoveryPath)
      .expect(200);
    const other = await request(otherService.requestHandler)
      .get(configuration.discoveryPath)
      .expect(200);
    expect(next.body).toEqual(original.body);
    expect(other.body).toEqual(original.body);
  });

  it('keeps mutations of the client assertion algorithms local to the intercepted response', async () => {
    const original = await request(service.requestHandler)
      .get(configuration.discoveryPath)
      .expect(200);

    service.once(
      'beforeWellKnownOpenIdConfiguration',
      (response: MutableResponse) => {
        const body = response.body as Record<string, unknown>;
        const algorithms = body[
          'token_endpoint_auth_signing_alg_values_supported'
        ] as string[];
        algorithms.length = 0;
      },
    );

    const changed = await request(service.requestHandler)
      .get(configuration.discoveryPath)
      .expect(200);
    expect(
      changed.body.token_endpoint_auth_signing_alg_values_supported,
    ).toEqual([]);

    const next = await request(service.requestHandler)
      .get(configuration.discoveryPath)
      .expect(200);
    expect(next.body).toEqual(original.body);
  });
});

describe('OpenID configuration id_token_signing_alg_values_supported', () => {
  let issuer: OAuth2Issuer;
  let service: OAuth2Service;

  beforeEach(() => {
    issuer = new OAuth2Issuer();
    issuer.url = 'http://internal-provider:8080';
    service = new OAuth2Service(issuer);
  });

  async function fetchSigningAlgorithms(): Promise<unknown> {
    const res = await request(service.requestHandler)
      .get('/.well-known/openid-configuration')
      .expect(200);

    return res.body.id_token_signing_alg_values_supported;
  }

  it('advertises RS256 when the key store is empty', async () => {
    expect(await fetchSigningAlgorithms()).toEqual(['RS256']);
  });

  it('advertises RS256 once when it is the only signing key', async () => {
    await issuer.keys.generate('RS256');

    expect(await fetchSigningAlgorithms()).toEqual(['RS256']);
  });

  it.each(['PS512', 'ES384', 'EdDSA'])(
    'advertises RS256 alongside %s when it is the only signing key',
    async (alg) => {
      await issuer.keys.generate(alg);

      expect(await fetchSigningAlgorithms()).toEqual(['RS256', alg]);
    },
  );

  it('advertises each distinct algorithm of the key store once', async () => {
    await issuer.keys.generate('ES384');
    await issuer.keys.generate('EdDSA');
    await issuer.keys.generate('ES384');

    expect(await fetchSigningAlgorithms()).toEqual([
      'RS256',
      'ES384',
      'EdDSA',
    ]);
  });

  it('advertises RS256 first even when it is not the first key', async () => {
    await issuer.keys.generate('ES256');
    await issuer.keys.generate('RS256');

    expect(await fetchSigningAlgorithms()).toEqual(['RS256', 'ES256']);
  });

  it('reflects keys added after the service was created', async () => {
    expect(await fetchSigningAlgorithms()).toEqual(['RS256']);

    await issuer.keys.generate('ES256');

    expect(await fetchSigningAlgorithms()).toEqual(['RS256', 'ES256']);
  });

  it('advertises the algorithms in a stable order, regardless of key rotation', async () => {
    await issuer.keys.generate('ES256');
    await issuer.keys.generate('PS256');

    expect(await fetchSigningAlgorithms()).toEqual(['RS256', 'PS256', 'ES256']);

    await issuer.buildToken();

    expect(await fetchSigningAlgorithms()).toEqual(['RS256', 'PS256', 'ES256']);
  });

  it('isolates the advertised algorithms from listener mutations', async () => {
    const otherService = new OAuth2Service(issuer);

    service.once(
      'beforeWellKnownOpenIdConfiguration',
      (response: MutableResponse) => {
        const body = response.body as Record<string, unknown>;
        const algorithms = body[
          'id_token_signing_alg_values_supported'
        ] as string[];
        algorithms.push('custom-test-alg');
      },
    );

    expect(await fetchSigningAlgorithms()).toEqual([
      'RS256',
      'custom-test-alg',
    ]);

    expect(await fetchSigningAlgorithms()).toEqual(['RS256']);

    const other = await request(otherService.requestHandler)
      .get('/.well-known/openid-configuration')
      .expect(200);
    expect(other.body.id_token_signing_alg_values_supported).toEqual([
      'RS256',
    ]);
  });

  it('keeps serving the discovery document and the JWKS when generating a key with an unsupported alg fails', async () => {
    await issuer.keys.generate('ES256');

    await expect(() => issuer.keys.generate('RSA-OAEP')).rejects.toThrow(
      'Unsupported JWK "alg" value ("RSA-OAEP")',
    );

    expect(await fetchSigningAlgorithms()).toEqual(['RS256', 'ES256']);

    const jwks = await request(service.requestHandler)
      .get('/jwks')
      .expect(200);
    expect(jwks.body.keys).toHaveLength(1);
  });

  it.runIf(isMlDsaSupported)(
    'advertises ML-DSA alongside classical algorithms (hybrid key store)',
    async () => {
      await issuer.keys.generate('RS256');
      await issuer.keys.generate('ML-DSA-65');

      expect(await fetchSigningAlgorithms()).toEqual(['RS256', 'ML-DSA-65']);
    },
  );

  it.skipIf(isMlDsaSupported)(
    'does not advertise ML-DSA when the runtime cannot generate it',
    async () => {
      await issuer.keys.generate('RS256');

      await expect(() => issuer.keys.generate('ML-DSA-65')).rejects.toThrow(
        mlDsaUnsupportedError,
      );

      expect(await fetchSigningAlgorithms()).toEqual(['RS256']);
    },
  );
});
