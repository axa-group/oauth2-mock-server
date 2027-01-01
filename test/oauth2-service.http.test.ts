import { AssertionError } from 'node:assert';
import {
  createServer,
  IncomingMessage,
  ServerResponse,
  type RequestListener,
} from 'node:http';
import { Socket } from 'node:net';
import { buffer } from 'node:stream/consumers';

import { describe, it, expect, vi } from 'vitest';
import request from 'supertest';

import {
  dispatch,
  errorHandler,
  normalizePath,
  parseBody,
  parseQuery,
  sendJson,
  sendText,
  urlCombine,
} from '../src/lib/oauth2-service.http';
import type { RouteHandler } from '../src/lib/types';

import { createMockRequest } from './lib/test_helpers';

describe('normalizePath', () => {
  it('trims a trailing slash', () => {
    expect(normalizePath('/foo/')).toBe('/foo');
  });

  it('does not trim when there is no trailing slash', () => {
    expect(normalizePath('/foo')).toBe('/foo');
  });

  it('preserves root path', () => {
    expect(normalizePath('/')).toBe('/');
  });

  it('extracts the path from an absolute url', () => {
    expect(normalizePath('http://example.com/jwks')).toBe('/jwks');
  });
});

describe('urlCombine', () => {
  it('appends path to a base without a trailing slash', () => {
    expect(urlCombine('https://example.com', '/token')).toBe(
      'https://example.com/token',
    );
  });

  it('strips the trailing slash from the base before appending path', () => {
    expect(urlCombine('https://example.com/', '/token')).toBe(
      'https://example.com/token',
    );
  });
});


describe('parseBody', () => {
  describe('JSON body', () => {
    const validBody = '{"foo":"bar"}';
    const validContentType = 'application/json';

    it('throws when JSON body is a primitive', async () => {
      const req = createMockRequest({ body: '42', contentType: validContentType });
      await expect(parseBody(req)).rejects.toThrow();
    });

    it('parses when matching content type', async () => {
      const req = createMockRequest({ body: validBody, contentType: validContentType });
      await expect(parseBody(req)).resolves.toEqual({ foo: 'bar' });
    });

    it('supports array', async () => {
      const req = createMockRequest({ body: '[1,2,3]', contentType: validContentType });
      await expect(parseBody(req)).resolves.toEqual([1, 2, 3]);
    });

    it('returns undefined when non matching content type', async () => {
      const req = createMockRequest({
        body: validBody,
        contentType: 'application/unknown',
      });
      await expect(parseBody(req)).resolves.toBeUndefined();
    });

    it('returns undefined when content-type is absent', async () => {
      const req = createMockRequest({ body: validBody });
      await expect(parseBody(req)).resolves.toBeUndefined();
    });
  });

  describe('URL-encoded body', () => {
    const validBody = 'foo=bar&baz=qux';
    const validContentType = 'application/x-www-form-urlencoded';

    it('parses when matching content type', async () => {
      const req = createMockRequest({
        body: validBody,
        contentType: validContentType,
      });
      await expect(parseBody(req)).resolves.toEqual({ foo: 'bar', baz: 'qux' });
    });

    it('returns undefined when non matching content type', async () => {
      const req = createMockRequest({
        body: validBody,
        contentType: 'application/unknown',
      });
      await expect(parseBody(req)).resolves.toBeUndefined();
    });

    it('returns undefined when content-type is absent', async () => {
      const req = createMockRequest({ body: validBody });
      await expect(parseBody(req)).resolves.toBeUndefined();
    });
  });
});

describe('parseBody, when the body has already been read', () => {
  async function createAlreadyReadRequest() {
    const req = createMockRequest({
      body: 'foo=raw',
      contentType: 'application/x-www-form-urlencoded',
    });
    await buffer(req);
    return req;
  }

  it('returns the body set by a previous parser', async () => {
    const req = await createAlreadyReadRequest();
    const body = { foo: 'parsed' };
    Object.assign(req, { body });

    await expect(parseBody(req)).resolves.toBe(body);
  });

  it('throws when no parsed body is available', async () => {
    const req = await createAlreadyReadRequest();
    req.headers['content-length'] = '7';

    await expect(parseBody(req)).rejects.toThrow(
      "The request body has already been read, but 'req.body' is not set.",
    );
  });

  it('throws when no parsed body is available for a chunked request', async () => {
    const req = await createAlreadyReadRequest();
    req.headers['transfer-encoding'] = 'chunked';

    await expect(parseBody(req)).rejects.toThrow(
      "The request body has already been read, but 'req.body' is not set.",
    );
  });

  it.each([
    {},
    { 'content-length': '0' },
  ])('returns undefined when the request had no body (headers: %j)', async (headers) => {
    const req = createMockRequest();
    Object.assign(req.headers, headers);
    await buffer(req);

    await expect(parseBody(req)).resolves.toBeUndefined();
  });

  it('ignores the body set by a previous parser which did not read the request', async () => {
    const req = createMockRequest({
      body: 'foo=raw',
      contentType: 'application/x-www-form-urlencoded',
    });
    Object.assign(req, { body: {} });

    await expect(parseBody(req)).resolves.toEqual({ foo: 'raw' });
  });
});

describe('parseQuery', () => {
  it('returns a single value for a non-repeated key', () => {
    const req = createMockRequest({ url: '/?key=val' });
    expect(parseQuery(req)).toEqual({ key: 'val' });
  });

  it('returns an array for a key repeated twice', () => {
    const req = createMockRequest({ url: '/?key=v1&key=v2' });
    expect(parseQuery(req)).toEqual({ key: ['v1', 'v2'] });
  });

  it('returns an array for a key repeated three times', () => {
    const req = createMockRequest({ url: '/?key=v1&key=v2&key=v3' });
    expect(parseQuery(req)).toEqual({ key: ['v1', 'v2', 'v3'] });
  });

  it('returns an empty object when there are no query params', () => {
    const req = createMockRequest({ url: '/' });
    expect(parseQuery(req)).toEqual({});
  });
});

describe('errorHandler', () => {
  it.each(['writeHead', 'flushHeaders'] as const)('should preserve the original error after %s without ending the response', (method) => {
    const res = new ServerResponse(new IncomingMessage(new Socket()));
    const originalError = new Error('unexpected failure');

    if (method === 'writeHead') {
      res.writeHead(200);
    } else {
      res.flushHeaders();
    }

    expect(res.headersSent).toBe(true);
    expect(res.writableEnded).toBe(false);
    expect(() => {
      errorHandler(originalError, res);
    }).toThrow(
      expect.objectContaining({
        message: 'Invalid response state: response headers already sent',
        cause: originalError,
      }),
    );
  });

  it.each([
    new AssertionError({ message: 'invalid input' }),
    new Error('unexpected failure'),
  ])('should rethrow with the original error as cause when the response was already sent (%s)', (originalError) => {
    const res = new ServerResponse(new IncomingMessage(new Socket()));
    res.end();

    expect(() => {
      errorHandler(originalError, res);
    }).toThrow(
      expect.objectContaining({
        message: 'Invalid response state: response headers already sent',
        cause: originalError,
      }),
    );
  });
});

describe('sendJson', () => {
  it('should answer a HEAD request on a server rejecting non standard body writes', async () => {
    const server = createServer({ rejectNonStandardBodyWrites: true }, (_req, res) => {
      sendJson(res, { foo: 'bar' });
    });

    const res = await request(server).head('/').expect(200);

    expect(res.headers['content-type']).toBe('application/json; charset=utf-8');
    expect(res.headers['content-length']).toBe('13');
    expect(res.text).toBeUndefined();
  });
});

describe('sendText', () => {
  it('should send the text with its headers', async () => {
    const res = await request(createServer((_req, res) => { sendText(res, 'héllo'); }))
      .get('/')
      .expect(200);

    expect(res.headers['content-type']).toBe('text/plain; charset=utf-8');
    expect(res.headers['content-length']).toBe('6');
    expect(res.text).toBe('héllo');
  });
});

describe('dispatch', () => {
  const corsHeaders = {
    'access-control-allow-origin': '*',
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    'access-control-allow-headers': 'Content-Type, Authorization',
  };

  function buildListener(
    routes: Map<string, RouteHandler>,
    beforeRequestRouting: (req: IncomingMessage, res: ServerResponse) => void,
  ): RequestListener {
    return (req, res) => {
      void dispatch(routes, req, res, beforeRequestRouting);
    };
  }

  function endWithTeapot(_req: IncomingMessage, res: ServerResponse): void {
    res.statusCode = 418;
    res.end();
  }

  it('should have the CORS headers already set when the hook is invoked', async () => {
    let headersSeenByHook: Record<string, unknown> = {};

    const listener = buildListener(new Map(), (_req, res) => {
      headersSeenByHook = {
        'access-control-allow-origin': res.getHeader('access-control-allow-origin'),
        'access-control-allow-methods': res.getHeader('access-control-allow-methods'),
        'access-control-allow-headers': res.getHeader('access-control-allow-headers'),
      };
    });

    await request(listener).get('/unknown').expect(404);

    expect(headersSeenByHook).toStrictEqual(corsHeaders);
  });

  it('should let the hook override the CORS headers', async () => {
    const handler = vi.fn<RouteHandler>((_req, res) => {
      res.end();
    });
    const routes = new Map([['GET:/route', handler]]);

    const listener = buildListener(routes, (_req, res) => {
      res.setHeader('Access-Control-Allow-Origin', 'https://app.example.com');
      res.setHeader('Access-Control-Allow-Methods', 'GET');
      res.removeHeader('Access-Control-Allow-Headers');
    });

    const res = await request(listener).get('/route').expect(200);

    expect(handler).toHaveBeenCalledOnce();
    expect(res.headers['access-control-allow-origin']).toBe('https://app.example.com');
    expect(res.headers['access-control-allow-methods']).toBe('GET');
    expect(res.headers).not.toHaveProperty('access-control-allow-headers');
  });

  it('should allow every supported method and the requested headers on pre-flight requests', async () => {
    const listener = buildListener(new Map(), () => undefined);

    const res = await request(listener)
      .options('/route')
      .set('Access-Control-Request-Method', 'PUT')
      .set('Access-Control-Request-Headers', 'x-custom, dpop')
      .expect(204);

    expect(res.headers['access-control-allow-origin']).toBe('*');
    expect(res.headers['access-control-allow-methods']).toBe('GET, POST, PUT, DELETE, PATCH, OPTIONS');
    expect(res.headers['access-control-allow-headers']).toBe('x-custom, dpop');
    expect(res.headers['vary']).toBe('Access-Control-Request-Headers');
  });

  it('should allow the default headers on pre-flight requests which do not ask for any', async () => {
    const listener = buildListener(new Map(), () => undefined);

    const res = await request(listener).options('/route').expect(204);

    expect(res.headers['access-control-allow-headers']).toBe('Content-Type, Authorization');
    expect(res.headers['vary']).toBe('Access-Control-Request-Headers');
  });

  it('should let the hook override the CORS headers of pre-flight requests', async () => {
    const listener = buildListener(new Map(), (_req, res) => {
      res.setHeader('Access-Control-Allow-Methods', 'GET');
      res.setHeader('Access-Control-Allow-Headers', 'x-allowed');
    });

    const res = await request(listener)
      .options('/route')
      .set('Access-Control-Request-Headers', 'x-custom')
      .expect(204);

    expect(res.headers['access-control-allow-methods']).toBe('GET');
    expect(res.headers['access-control-allow-headers']).toBe('x-allowed');
  });

  it.each(['//', '//?key=val', '//route', '//anything/route'])('should answer 404 to a path starting with a double slash (%s)', async (path) => {
    const handler = vi.fn<RouteHandler>();
    const listener = buildListener(new Map([['GET:/', handler], ['GET:/route', handler]]), () => undefined);

    await request(listener).get(path).expect(404);

    expect(handler).not.toHaveBeenCalled();
  });

  it.each(['/\\', '/\\[', '/\\route', '/\\anything/route'])('should answer 404 to a path starting with a slash and a backslash (%s)', async (path) => {
    const handler = vi.fn<RouteHandler>();
    const routes = new Map([['GET:/', handler], ['GET:/route', handler]]);
    const listener = buildListener(routes, (req) => {
      // Set here, as supertest replaces backslashes with forward slashes.
      req.url = path;
    });

    await request(listener).get('/').expect(404);

    expect(handler).not.toHaveBeenCalled();
  });

  it('should route a HEAD request to the matching GET handler, without sending the body', async () => {
    const handler = vi.fn<RouteHandler>((_req, res) => {
      res.setHeader('x-custom', 'value');
      res.end('body');
    });
    const listener = buildListener(new Map([['GET:/route', handler]]), () => undefined);

    const res = await request(listener).head('/route').expect(200);

    expect(handler).toHaveBeenCalledOnce();
    expect(handler.mock.calls[0]?.[0].method).toBe('HEAD');
    expect(res.headers['x-custom']).toBe('value');
    expect(res.text).toBeUndefined();
  });

  it.each(['/post-only', '/unknown'])('should answer 404 to a HEAD request without a matching GET route (%s)', async (path) => {
    const handler = vi.fn<RouteHandler>();
    const listener = buildListener(new Map([['POST:/post-only', handler]]), () => undefined);

    await request(listener).head(path).expect(404);

    expect(handler).not.toHaveBeenCalled();
  });

  it('should not invoke the route handler when the hook ends the response', async () => {
    const handler = vi.fn<RouteHandler>();
    const routes = new Map([['GET:/route', handler]]);

    const listener = buildListener(routes, endWithTeapot);

    await request(listener).get('/route').expect(418);

    expect(handler).not.toHaveBeenCalled();
  });

  it.each([
    ['OPTIONS pre-flight', 'options', '/route'],
    ['unknown route', 'get', '/unknown'],
  ] as const)('should let the hook end the response before the built-in %s response', async (_case, method, path) => {
    const listener = buildListener(new Map(), endWithTeapot);

    const res = await request(listener)[method](path);

    expect(res.status).toBe(418);
  });
});
