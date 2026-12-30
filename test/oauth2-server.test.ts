import { describe, it, expect } from 'vitest';
import request from 'supertest';

import { OAuth2Server } from '../src';
import type { OAuth2Options } from '../src';

import { assert400OAuthError } from './lib/test_helpers';

describe('OAuth 2 Server', () => {
  it('should be able to start and stop the server', async () => {
    const server = new OAuth2Server();

    await expect(server.start()).resolves.not.toThrow();

    const host = `http://127.0.0.1:${server.address().port.toString()}`;
    await request(host).get('/').expect(404);

    await expect(server.stop()).resolves.not.toThrow();
  });

  it('should have an issuer URL that matches the server\'s endpoint', async () => {
    const server = new OAuth2Server();

    expect(server.issuer.url).toBeUndefined();

    await server.start(undefined, 'localhost');
    expect(server.issuer.url).toBe(`http://localhost:${server.address().port.toString()}`);

    await expect(server.stop()).resolves.toBeUndefined();
  });

  it('should expose the oauth2 service', () => {
    const server = new OAuth2Server();

    expect(server.service).toBeDefined();
  });

  it("should throw if only one of cert/key is supplied", () => {
    expect(() => {
      new OAuth2Server("test/keys/localhost-key.pem");
    }).toThrow();

    expect(() => {
      new OAuth2Server(undefined, "test/keys/localhost-cert.pem");
    }).toThrow();
  });

  type reqConfigurator = (agent: request.Agent) => Promise<request.Response>;

  async function testInvalidTokenRequest(configure: reqConfigurator): Promise<void> {
    const server = new OAuth2Server();

    await expect(server.start()).resolves.not.toThrow();

    const host = `http://127.0.0.1:${server.address().port.toString()}`;
    const res = await configure(request(host));

    assert400OAuthError(res, 'invalid_request', 'Invalid token request body');

    await expect(server.stop()).resolves.not.toThrow();
  }

  it('should not raise an UnhandledPromiseRejectionWarning when wrongly invoking the /token endpoint (multipart body)', async () => {
    // eslint-disable-next-line func-style
    const configure: reqConfigurator = async (agent) => {
      return await agent
        .post('/token')
        .set('Content-Type', 'multipart/form-data;');
    };

    await expect(testInvalidTokenRequest(configure)).resolves.not.toThrow();
  });

  it('should not raise an UnhandledPromiseRejectionWarning when wrongly invoking the /token endpoint (unknown body)', async () => {
    // eslint-disable-next-line func-style
    const configure: reqConfigurator = async (agent) => {
      return await agent
        .post('/token')
        .set('Content-Type', 'application/unknown;');
    };

    await expect(testInvalidTokenRequest(configure)).resolves.not.toThrow();
  });

  it('should not raise an UnhandledPromiseRejectionWarning when wrongly invoking the /token endpoint (unspecified content-type)', async () => {
    // eslint-disable-next-line func-style
    const configure: reqConfigurator = async (agent) => {
      return await agent
        .post('/token');
    };

    await expect(testInvalidTokenRequest(configure)).resolves.not.toThrow();
  });

  it('should override custom endpoint pathnames', async () => {
    const endpoints = { jwks: '/custom-jwks' };
    const server = new OAuth2Server(undefined, undefined, { endpoints });

    await expect(server.start()).resolves.not.toThrow();

    const host = `http://127.0.0.1:${server.address().port.toString()}`;
    await request(host)
      .get('/custom-jwks')
      .expect(200);

    await expect(server.stop()).resolves.not.toThrow();
  });

  describe('Issuer url trailing slash handling', () => {
    it.each([
      [true],
      [false],
    ])('should reject the former misspelled option name (%s)', (value) => {
      const options = { shouldIssuerUrlBeSuffixedWithATralingSlash: value } as OAuth2Options;

      expect(() => new OAuth2Server(undefined, undefined, options)).toThrow(
        "The 'shouldIssuerUrlBeSuffixedWithATralingSlash' option has been renamed to 'shouldIssuerUrlBeSuffixedWithATrailingSlash'."
      );
    });

    it.each([
      [true],
      [false],
    ])('%s', async (
      shouldIssuerUrlBeSuffixedWithATrailingSlash,
    ) => {
      const server = new OAuth2Server(undefined, undefined, { shouldIssuerUrlBeSuffixedWithATrailingSlash });
      await expect(server.start()).resolves.not.toThrow();
      expect(server.issuer.url).toBeDefined();
      expect(server.issuer.url!.endsWith('/')).toBe(shouldIssuerUrlBeSuffixedWithATrailingSlash);
    });
  });

});
