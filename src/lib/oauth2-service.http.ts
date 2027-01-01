/**
 * Copyright (c) AXA Assistance France
 *
 * Licensed under the AXA Assistance France License (the "License"); you
 * may not use this file except in compliance with the License.
 * A copy of the License can be found in the LICENSE.md file distributed
 * together with this file.
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import { Buffer } from 'node:buffer';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { URL } from 'node:url';
import { AssertionError } from 'node:assert';

import { isPlainObject } from './is-plain-object';
import { assertIsString } from './assertions';
import type { AugmentedRequest, OAuth2Endpoints, RouteHandler } from './types';
import { supportedHttpMethods } from './types';
import type { ProblemDetails } from './types-internals';

/**
 * Normalises a URL path by stripping a trailing slash, unless the path is the root `/`.
 * @param path The URL path to normalise.
 * @returns The normalised path.
 */
export function normalizePath(path: string): string {
  const pathname = new URL(path, 'http://localhost').pathname;
  return pathname.length > 1 && pathname.endsWith('/')
    ? pathname.slice(0, -1)
    : pathname;
}

/**
 * Validates that all provided endpoint paths start with a forward slash.
 * Throws an `AssertionError` listing every invalid entry if any are found.
 * @param endpoints The partial endpoint overrides to validate.
 */
export function assertEndpointsStartWithAForwardSlash(
  endpoints: Partial<OAuth2Endpoints> | undefined,
): void {
  if (endpoints === undefined) {
    return;
  }

  const invalidEndpoints = Object.entries(endpoints)
    .filter(([, path]) => !path.startsWith('/'))
    .map(([name, path]) => `"${name}": "${path}"`);

  if (invalidEndpoints.length > 0) {
    throw new AssertionError({
      message: `All endpoint paths must start with a forward slash. Invalid endpoints: ${invalidEndpoints.join(
        ', ',
      )}`,
    });
  }
}

/**
 * Concatenates a base URL and a path, stripping a trailing slash from the base if present.
 * @param base The base URL string.
 * @param path The path segment to append.
 * @returns The combined URL string.
 */
export function urlCombine(base: string, path: string): string {
  if (!base.endsWith('/')) {
    return `${base}${path}`;
  }

  return `${base.slice(0, -1)}${path}`;
}

function readRawBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => {
      chunks.push(chunk);
    });
    req.on('end', () => {
      resolve(Buffer.concat(chunks));
    });
    req.on('error', reject);
  });
}

function urlSearchParamsToRecord(
  params: URLSearchParams,
): Record<string, string | string[] | undefined> {
  if (params.size === 0) {
    return {};
  }

  const result: Record<string, string | string[]> = {};

  for (const [key, value] of params) {
    const existing = result[key];
    if (existing === undefined) {
      result[key] = value;
      continue;
    }

    if (Array.isArray(existing)) {
      existing.push(value);
      continue;
    }

    result[key] = [existing, value];
  }

  return result;
}

function parseUrlEncodedBody(
  raw: string,
): Record<string, string | string[] | undefined> {
  return urlSearchParamsToRecord(new URLSearchParams(raw));
}

function parseJsonBody(raw: string): Record<string, unknown> | unknown[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    throw new AssertionError({
      message: 'Malformed JSON payload',
    });
  }

  if (isPlainObject(parsed)) {
    return parsed;
  }

  if (Array.isArray(parsed)) {
    return parsed as unknown[];
  }

  throw new AssertionError({
    message: 'Invalid JSON body: expected an object or array',
  });
}

function hasBody(req: IncomingMessage): boolean {
  const contentLength = Number(req.headers['content-length'] ?? 0);
  const isChunked = req.headers['transfer-encoding'] !== undefined;

  return isChunked || contentLength > 0;
}

function getAlreadyParsedBody(req: IncomingMessage): AugmentedRequest['body'] {
  const { body } = req as Partial<AugmentedRequest>;

  if (body === undefined && hasBody(req)) {
    throw new Error(
      "The request body has already been read, but 'req.body' is not set. Mount a body parser, or let the server read the body.",
    );
  }

  return body;
}

/**
 * Parses the body of an incoming HTTP request.
 * Supports `application/x-www-form-urlencoded` and `application/json` content types.
 * Returns `undefined` when the content type is absent or not recognised.
 * When the body has already been read, by an Express body parser for instance,
 * returns `req.body` instead, and throws if a body was sent but `req.body` is not set.
 * @param req The incoming HTTP request.
 * @returns The parsed body, or `undefined` if the content type is not supported.
 */
export async function parseBody(
  req: IncomingMessage,
): Promise<AugmentedRequest['body']> {
  // An already read stream never emits 'end' again: waiting for it would hang.
  if (req.readableEnded) {
    return getAlreadyParsedBody(req);
  }

  const contentType = req.headers['content-type'] ?? '';
  const rawBuffer = await readRawBody(req);

  if (contentType.includes('application/x-www-form-urlencoded')) {
    return parseUrlEncodedBody(rawBuffer.toString('utf8'));
  }

  if (contentType.includes('application/json')) {
    return parseJsonBody(rawBuffer.toString('utf8'));
  }

  return undefined;
}

/**
 * Parses query string parameters from an incoming HTTP request URL.
 * Keys that appear multiple times are collected into an array.
 * @param req The incoming HTTP request.
 * @returns A record mapping each query parameter name to its value(s).
 */
export function parseQuery(
  req: IncomingMessage,
): Record<string, string | string[] | undefined> {
  const url = new URL(req.url ?? '/', 'http://localhost');
  return urlSearchParamsToRecord(url.searchParams);
}

/**
 * Sets `req.query` from the query string of the request URL.
 * @param req The incoming HTTP request.
 */
export function assignQuery(req: AugmentedRequest): void {
  // Express 5 exposes `req.query` through a getter, which makes a plain assignment throw.
  Object.defineProperty(req, 'query', {
    value: parseQuery(req),
    configurable: true,
    enumerable: true,
    writable: true,
  });
}

const corsAllowedMethods = [...supportedHttpMethods, 'OPTIONS'].join(', ');

function applyCorsHeaders(req: IncomingMessage, res: ServerResponse): void {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

  if (req.method === 'OPTIONS') {
    applyPreflightCorsHeaders(req, res);
  }
}

// Browsers only read the allowed methods and headers from pre-flight responses.
function applyPreflightCorsHeaders(
  req: IncomingMessage,
  res: ServerResponse,
): void {
  res.setHeader('Access-Control-Allow-Methods', corsAllowedMethods);
  res.setHeader('Vary', 'Access-Control-Request-Headers');

  const requestedHeaders = req.headers['access-control-request-headers'];
  if (requestedHeaders !== undefined) {
    res.setHeader('Access-Control-Allow-Headers', requestedHeaders);
  }
}

function ensureHeadersNotSent(res: ServerResponse, cause?: unknown): void {
  // Response helpers set headers, which cannot be changed once sent, even before the response ends.
  if (!res.headersSent) {
    return;
  }

  throw new Error('Invalid response state: response headers already sent', {
    cause,
  });
}

function sendContent(
  res: ServerResponse,
  content: string,
  status: number,
  contentType: string,
): void {
  ensureHeadersNotSent(res);

  res.statusCode = status;
  res.setHeader('Content-Type', contentType);
  res.setHeader('Content-Length', Buffer.byteLength(content));

  // A response to a HEAD request has the headers of the GET one, but no body.
  if (res.req.method === 'HEAD') {
    res.end();
    return;
  }

  res.end(content);
}

/**
 * Forbids caching of the response, as required for token endpoint responses.
 * @param res The server response object.
 */
export function disableCaching(res: ServerResponse): void {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
}

/**
 * Sends a JSON response.
 * @param res The server response object.
 * @param body The value to serialise as JSON.
 * @param status The HTTP status code. Defaults to `200`.
 * @param contentType The content type of the response. Defaults to `application/json; charset=utf-8`.
 */
export function sendJson(
  res: ServerResponse,
  body: unknown,
  status = 200,
  contentType = 'application/json; charset=utf-8',
): void {
  sendContent(res, JSON.stringify(body), status, contentType);
}

/**
 * Sends a 200 plain text response.
 * @param res The server response object.
 * @param text The text to send.
 */
export function sendText(res: ServerResponse, text: string): void {
  sendContent(res, text, 200, 'text/plain; charset=utf-8');
}

/**
 * Sends a 302 redirect response.
 * @param res The server response object.
 * @param url The URL to redirect to.
 */
export function sendRedirect(res: ServerResponse, url: string): void {
  ensureHeadersNotSent(res);

  res.statusCode = 302;
  res.setHeader('Location', url);
  res.end();
}

/**
 * Sends an empty response with no body.
 * @param res The server response object.
 * @param status The HTTP status code. Defaults to `200`.
 */
export function sendEmpty(res: ServerResponse, status = 200): void {
  ensureHeadersNotSent(res);

  res.statusCode = status;
  res.end();
}

/**
 * Converts an unknown error into a structured JSON error response.
 * `AssertionError` instances produce a 400 `invalid_request`; all other errors produce 500.
 * When response headers have already been sent, it throws instead, attaching the original
 * error as `cause` so the root cause is not lost.
 * @param err The error to handle.
 * @param res The server response object.
 */
export function errorHandler(err: unknown, res: ServerResponse): void {
  ensureHeadersNotSent(res, err);

  let status = 500;

  const errorBody: ProblemDetails = {
    type: 'https://tools.ietf.org/html/rfc9110#section-15.6.1',
    title: 'Internal Server Error',
    detail:
      'Most certainly a bug in the library code. ' +
      'Check the logs for more details and report this to the maintainers.',
  };

  if (err instanceof AssertionError) {
    status = 400;
    errorBody.type = 'https://tools.ietf.org/html/rfc9110#section-15.5.1';
    errorBody.title = 'Bad Request';
    errorBody.detail = err.message;
  } else {
    console.error('Unexpected error:', err);
  }

  sendJson(res, errorBody, status, 'application/problem+json; charset=utf-8');
}

/**
 * Dispatches an incoming request to the matching route handler.
 * Applies CORS headers, invokes the `beforeRequestRouting` hook, handles OPTIONS pre-flight,
 * normalises the path, and returns 404 when no route matches.
 * `HEAD` requests are routed to the matching `GET` handler.
 * Routing is skipped when the hook ends the response.
 * @param routes A map of `"METHOD:path"` keys to route handler functions.
 * @param req The incoming HTTP request.
 * @param res The server response object.
 * @param beforeRequestRouting Hook invoked before routing, allowing the response to be customised.
 */
export async function dispatch(
  routes: Map<string, RouteHandler>,
  req: IncomingMessage,
  res: ServerResponse,
  beforeRequestRouting: (req: IncomingMessage, res: ServerResponse) => void,
): Promise<void> {
  applyCorsHeaders(req, res);

  beforeRequestRouting(req, res);

  if (res.writableEnded) {
    return;
  }

  assertIsString(req.method, 'Invalid HTTP method');

  if (req.method === 'OPTIONS') {
    sendEmpty(res, 204);
    return;
  }

  // Joining a base URL ending with a slash to a path gives a path such as
  // //tenant/token. The URL parser would mistake "tenant" for a host name, and the
  // request would reach /token. The parser also handles backslashes like forward
  // slashes.
  if (req.url?.startsWith('//') || req.url?.startsWith('/\\')) {
    sendEmpty(res, 404);
    return;
  }

  // Mimics Express default lenient routing behavior (trailing slashes are ignored)
  const pathname = normalizePath(req.url ?? '/');

  // HEAD requests are answered by the GET handlers.
  const method = req.method === 'HEAD' ? 'GET' : req.method;
  const handler = routes.get(`${method}:${pathname}`);

  if (handler === undefined) {
    sendEmpty(res, 404);
    return;
  }

  await handler(req as AugmentedRequest, res);
}
