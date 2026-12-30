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

/**
 * OAuth2 Service library
 * @module lib/oauth2-service
 */

import type {
  IncomingMessage,
  RequestListener,
  ServerResponse,
} from 'node:http';
import { URL } from 'node:url';
import { randomUUID } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { AssertionError } from 'node:assert';

import { defaultTokenTtl, type OAuth2Issuer } from './oauth2-issuer';
import { supportedAlgs } from './jwk-store.keys';
import {
  assertIsAbsoluteUrl,
  assertIsPlainObject,
  assertIsString,
  assertIsStringOrUndefined,
  assertIsValidTokenRequest,
  OAuthError,
  toOAuthErrorBody,
} from './assertions';
import type {
  AugmentedRequest,
  CodeChallenge,
  JwtTransform,
  MutableRedirectUri,
  MutableResponse,
  MutableToken,
  OAuth2Endpoints,
  OAuth2EndpointsInput,
  PKCEAlgorithm,
  ScopesOrTransform,
  StatusCodeMutableResponse,
  TokenRequest,
  TokenRequestIncomingMessage,
  HttpMethod,
  RouteHandler,
} from './types';
import { supportedHttpMethods, Events } from './types';
import { InternalEvents, supportedPkceAlgorithms } from './types-internals';
import {
  assertEndpointsStartWithAForwardSlash,
  assignQuery,
  disableCaching,
  dispatch,
  errorHandler,
  normalizePath,
  parseBody,
  sendEmpty,
  sendJson,
  sendRedirect,
  sendText,
  urlCombine,
} from './oauth2-service.http';
import { tryExtractClientIdFrom } from './oauth2-service.client-id';
import {
  isValidPkceCodeVerifier,
  pkceVerifierMatchesChallenge,
} from './oauth2-service.pkce';
import {
  jwtBearerGrantType,
  parseJwtBearerAssertionPayload,
} from './oauth2-service.jwt-assertion';

interface ValidatedTokenRequest {
  reqBody: TokenRequest;
  scope: string | undefined;
  transform: JwtTransform;
}

const grantsIssuingIdToken = new Set([
  'authorization_code',
  'password',
  'refresh_token',
]);

// OpenID Connect Discovery requires RS256 to always be advertised.
const mandatoryIdTokenSigningAlgorithm = 'RS256';

// Parameters sent without a value are treated as omitted (RFC 6749, section 3.2).
function omitEmptyParameters(
  body: Record<string, unknown>,
): Record<string, unknown> {
  const parameters = Object.entries(body).filter(([, value]) => value !== '');
  return Object.fromEntries(parameters);
}

const DEFAULT_ENDPOINTS: OAuth2Endpoints = Object.freeze({
  wellKnownDocument: '/.well-known/openid-configuration',
  token: '/token',
  jwks: '/jwks',
  authorize: '/authorize',
  userinfo: '/userinfo',
  revoke: '/revoke',
  endSession: '/endsession',
  introspect: '/introspect',
});

/**
 * Provides a request handler for an OAuth 2 server.
 */
export class OAuth2Service extends EventEmitter {
  /**
   * Creates a new instance of OAuth2Server.
   * @param {OAuth2Issuer} oauth2Issuer The OAuth2Issuer instance
   *     that will be offered through the service.
   * @param {OAuth2EndpointsInput | undefined} paths Endpoint path name overrides.
   */

  #issuer: OAuth2Issuer;
  #requestHandler: RequestListener;
  #nonce: Record<string, string>;
  #codeChallenges: Map<string, CodeChallenge>;
  #consumedPkceCodes = new Set<string>();
  #endpoints: OAuth2Endpoints;
  #routes = new Map<string, RouteHandler>();

  constructor(oauth2Issuer: OAuth2Issuer, endpoints?: OAuth2EndpointsInput) {
    super();

    assertEndpointsStartWithAForwardSlash(endpoints);

    this.#issuer = oauth2Issuer;

    this.#endpoints = { ...DEFAULT_ENDPOINTS, ...endpoints };
    this.registerBuiltInRoutes();
    this.#requestHandler = this.buildRequestHandler();
    this.#nonce = {};
    this.#codeChallenges = new Map();
  }

  /**
   * Returns the OAuth2Issuer instance bound to this service.
   * @returns The OAuth2Issuer instance.
   */
  get issuer(): OAuth2Issuer {
    return this.#issuer;
  }

  /**
   * Builds a JWT with a key in the keystore. The key will be selected in a round-robin fashion.
   * @param req The incoming HTTP request.
   * @param expiresIn Time in seconds for the JWT to expire. Default: 3600 seconds.
   * @param scopesOrTransform A scope, array of scopes,
   *     or JWT transformation callback.
   * @returns The produced JWT.
   * @fires OAuth2Service#beforeTokenSigning
   */
  async buildToken(
    req: TokenRequestIncomingMessage,
    expiresIn: number,
    scopesOrTransform: ScopesOrTransform | undefined,
  ): Promise<string> {
    const emitBeforeTokenSigning = (token: MutableToken): void => {
      /**
       * Before token signing event.
       * @event OAuth2Service#beforeTokenSigning
       * @param {MutableToken} token The unsigned JWT header and payload.
       * @param {TokenRequestIncomingMessage} req The incoming HTTP request.
       */
      this.emit(Events.BeforeTokenSigning, token, req);
    };

    this.issuer.once(InternalEvents.BeforeSigning, emitBeforeTokenSigning);

    try {
      return await this.issuer.buildToken({ scopesOrTransform, expiresIn });
    } finally {
      // The listener is still there when the token could not be built.
      this.issuer.off(InternalEvents.BeforeSigning, emitBeforeTokenSigning);
    }
  }

  /**
   * Returns a request handler to be used as a callback for http.createServer().
   * @returns The request handler.
   */
  get requestHandler(): RequestListener {
    return this.#requestHandler;
  }

  /**
   * Adds a custom route to the service.
   * @param method The HTTP method for the route.
   * @param path The path for the route.
   * @param handler The handler function for the route.
   */
  addRoute(method: HttpMethod, path: string, handler: RouteHandler): void {
    // eslint-disable-next-line func-style
    const wrappedHandler: RouteHandler = async (req, res) => {
      req.body = await parseBody(req);
      assignQuery(req);

      await handler(req, res);
    };

    this.addRouteInternal(method, path, wrappedHandler);
  }

  private addRouteInternal(
    method: HttpMethod,
    path: string,
    handler: RouteHandler,
  ): void {
    if (!supportedHttpMethods.includes(method)) {
      throw new Error(`Invalid HTTP method: ${method}`);
    }

    if (!path.startsWith('/')) {
      throw new Error(
        `Invalid path: '${path}'. Path should start with a forward slash ('/').`,
      );
    }

    if (path.startsWith('//')) {
      throw new Error(
        `Invalid path: '${path}'. Path should not start with a double forward slash ('//').`,
      );
    }

    if (path.startsWith('/\\')) {
      throw new Error(
        `Invalid path: '${path}'. Path should not start with a forward slash followed by a backslash.`,
      );
    }

    const key = `${method}:${normalizePath(path)}`;

    if (this.#routes.has(key)) {
      throw new Error(
        `Route already exists: '${method} ${normalizePath(path)}'`,
      );
    }

    this.#routes.set(key, handler);
  }

  private registerBuiltInRoutes(): void {
    this.addRouteInternal(
      'GET',
      this.#endpoints.wellKnownDocument,
      this.openidConfigurationHandler,
    );
    this.addRouteInternal('GET', this.#endpoints.jwks, this.jwksHandler);
    this.addRouteInternal('POST', this.#endpoints.token, this.tokenHandler);
    this.addRouteInternal(
      'GET',
      this.#endpoints.authorize,
      this.authorizeHandler,
    );
    this.addRouteInternal(
      'POST',
      this.#endpoints.authorize,
      this.authorizeHandler,
    );
    this.addRouteInternal(
      'GET',
      this.#endpoints.userinfo,
      this.userInfoHandler,
    );
    this.addRouteInternal(
      'POST',
      this.#endpoints.userinfo,
      this.userInfoHandler,
    );
    this.addRouteInternal('POST', this.#endpoints.revoke, this.revokeHandler);
    this.addRouteInternal(
      'GET',
      this.#endpoints.endSession,
      this.endSessionHandler,
    );
    this.addRouteInternal(
      'POST',
      this.#endpoints.introspect,
      this.introspectHandler,
    );
  }

  private buildRequestHandler = (): RequestListener => {
    return (req, res) => {
      dispatch(this.#routes, req, res, this.emitBeforeRequestRouting).catch(
        (err: unknown) => {
          errorHandler(err, res);
        },
      );
    };
  };

  private emitBeforeRequestRouting = (
    req: IncomingMessage,
    res: ServerResponse,
  ): void => {
    /**
     * Before request routing event.
     * @event OAuth2Service#beforeRequestRouting
     * @param {ServerResponse} res The server response object.
     * @param {IncomingMessage} req The incoming HTTP request.
     */
    this.emit(Events.BeforeRequestRouting, res, req);
  };

  private idTokenSigningAlgorithms(): string[] {
    const storedAlgorithms = new Set<string>([
      mandatoryIdTokenSigningAlgorithm,
    ]);

    for (const key of this.issuer.keys.toJSON()) {
      storedAlgorithms.add(key.alg);
    }

    // Follow the registry order: the key store reorders its keys on every
    // signature, which would otherwise make this list unstable.
    return supportedAlgs.filter((alg) => storedAlgorithms.has(alg));
  }

  private openidConfigurationHandler: RouteHandler = (req, res) => {
    assertIsString(this.issuer.url, 'Unknown issuer url.');

    const issuer = this.issuer.url;

    const openidConfig = {
      issuer,
      token_endpoint: urlCombine(issuer, this.#endpoints.token),
      authorization_endpoint: urlCombine(issuer, this.#endpoints.authorize),
      userinfo_endpoint: urlCombine(issuer, this.#endpoints.userinfo),
      token_endpoint_auth_methods_supported: ['none'],
      jwks_uri: urlCombine(issuer, this.#endpoints.jwks),
      response_types_supported: ['code'],
      grant_types_supported: [
        'client_credentials',
        'authorization_code',
        'password',
        'refresh_token',
        jwtBearerGrantType,
      ],
      token_endpoint_auth_signing_alg_values_supported: ['RS256'],
      response_modes_supported: ['query'],
      id_token_signing_alg_values_supported: this.idTokenSigningAlgorithms(),
      revocation_endpoint: urlCombine(issuer, this.#endpoints.revoke),
      subject_types_supported: ['public'],
      end_session_endpoint: urlCombine(issuer, this.#endpoints.endSession),
      introspection_endpoint: urlCombine(issuer, this.#endpoints.introspect),
      // Keep hook mutations local to this response, without changing PKCE
      // validation or the metadata returned by later requests.
      code_challenge_methods_supported: [...supportedPkceAlgorithms],
    };

    const openIdConfigurationResponse: MutableResponse = {
      body: openidConfig,
      statusCode: 200,
    };

    /**
     * Before OpenID configuration response event.
     * @event OAuth2Service#beforeWellKnownOpenIdConfiguration
     * @param {MutableResponse} response The response body and status code.
     * @param {IncomingMessage} req The incoming HTTP request.
     */
    this.emit(
      Events.BeforeWellKnownOpenIdConfiguration,
      openIdConfigurationResponse,
      req,
    );

    sendJson(
      res,
      openIdConfigurationResponse.body,
      openIdConfigurationResponse.statusCode,
    );
  };

  private jwksHandler: RouteHandler = (_req, res) => {
    sendJson(res, { keys: this.issuer.keys.toJSON() });
  };

  private async assertValidPkce(code: string, verifier: string): Promise<void> {
    const savedCodeChallenge = this.#codeChallenges.get(code);
    if (savedCodeChallenge === undefined) {
      throw new OAuthError('invalid_grant', 'code_challenge required');
    }
    this.#codeChallenges.delete(code);
    this.#consumedPkceCodes.add(code);
    if (!isValidPkceCodeVerifier(verifier)) {
      throw new OAuthError(
        'invalid_grant',
        "Invalid 'code_verifier'. The verifier does not conform with the RFC7636 spec. Ref: https://datatracker.ietf.org/doc/html/rfc7636#section-4.1",
      );
    }
    const doesVerifierMatchCodeChallenge = await pkceVerifierMatchesChallenge(
      verifier,
      savedCodeChallenge,
    );
    if (!doesVerifierMatchCodeChallenge) {
      throw new OAuthError(
        'invalid_grant',
        'code_verifier provided does not match code_challenge',
      );
    }
  }

  private async assertValidAuthorizationCode(
    reqBody: TokenRequest,
  ): Promise<void> {
    if (!('code' in reqBody)) {
      throw new OAuthError('invalid_request', 'code required');
    }

    if (this.#consumedPkceCodes.has(reqBody.code)) {
      throw new OAuthError('invalid_grant', 'code already used');
    }

    if ('code_verifier' in reqBody) {
      await this.assertValidPkce(reqBody.code, reqBody.code_verifier);
      return;
    }

    if (this.#codeChallenges.has(reqBody.code)) {
      throw new OAuthError('invalid_request', 'code_verifier required');
    }
  }

  private async buildIdTokens(
    req: AugmentedRequest,
    reqBody: TokenRequest,
    tokenTtl: number,
  ): Promise<{ id_token: string; refresh_token: string }> {
    const tokenRequest = req as unknown as TokenRequestIncomingMessage;
    const clientId = tryExtractClientIdFrom(tokenRequest);

    const xfn: JwtTransform = (_header, payload) => {
      Object.assign(payload, { sub: 'johndoe', aud: clientId });
      if (
        reqBody.grant_type === 'authorization_code' &&
        reqBody.code !== undefined &&
        reqBody.code in this.#nonce
      ) {
        Object.assign(payload, { nonce: this.#nonce[reqBody.code] });
        // eslint-disable-next-line @typescript-eslint/no-dynamic-delete
        delete this.#nonce[reqBody.code];
      }
    };

    return {
      id_token: await this.buildToken(tokenRequest, tokenTtl, xfn),
      refresh_token: randomUUID(),
    };
  }

  private async validateTokenRequest(
    req: AugmentedRequest,
  ): Promise<ValidatedTokenRequest> {
    const parsedBody = await parseBody(req);
    assertIsPlainObject(parsedBody, 'Invalid token request body');

    const reqBody = omitEmptyParameters(parsedBody);
    assertIsValidTokenRequest(reqBody);

    req.body = reqBody;

    // Reject a malformed client id before an authorization code gets redeemed.
    tryExtractClientIdFrom(req as unknown as TokenRequestIncomingMessage);

    let transform: JwtTransform;

    if (reqBody.grant_type === 'authorization_code') {
      await this.assertValidAuthorizationCode(reqBody);
    }

    let { scope } = reqBody;
    const { aud } = reqBody;

    switch (reqBody.grant_type) {
      case 'client_credentials':
        transform = (_header, payload) => {
          Object.assign(payload, { scope, aud });
        };
        break;
      case 'password':
        transform = (_header, payload) => {
          Object.assign(payload, {
            sub: reqBody.username,
            amr: ['pwd'],
            scope,
          });
        };
        break;
      case 'authorization_code':
      case 'refresh_token':
        scope = scope ?? 'dummy';
        transform = (_header, payload) => {
          Object.assign(payload, { sub: 'johndoe', amr: ['pwd'], scope });
        };
        break;
      case jwtBearerGrantType: {
        assertIsString(reqBody.assertion, "Invalid 'assertion' type");

        const assertionPayload = parseJwtBearerAssertionPayload(
          reqBody.assertion,
        );

        transform = (_header, payload) => {
          Object.assign(payload, {
            sub: assertionPayload.sub,
            client_id: assertionPayload.sub,
            scope,
          });
        };
        break;
      }
      default:
        throw new OAuthError('unsupported_grant_type', 'Invalid grant type');
    }

    return { reqBody, scope, transform };
  }

  private tokenHandler: RouteHandler = async (req, res) => {
    let tokenRequest: ValidatedTokenRequest;

    // Only cover the validation: errors raised by the event hooks are not
    // OAuth errors, and must not be presented as such to the client.
    try {
      tokenRequest = await this.validateTokenRequest(req);
    } catch (err) {
      if (res.headersSent || !(err instanceof AssertionError)) {
        throw err;
      }

      disableCaching(res);
      sendJson(res, toOAuthErrorBody(err), 400);
      return;
    }

    const { reqBody, scope, transform } = tokenRequest;
    const tokenTtl = defaultTokenTtl;

    disableCaching(res);

    const token = await this.buildToken(
      req as unknown as TokenRequestIncomingMessage,
      tokenTtl,
      transform,
    );

    const resBody: Record<string, unknown> = {
      access_token: token,
      token_type: 'Bearer',
      expires_in: tokenTtl,
      scope,
    };

    if (grantsIssuingIdToken.has(reqBody.grant_type)) {
      const { id_token, refresh_token } = await this.buildIdTokens(
        req,
        reqBody,
        tokenTtl,
      );

      resBody['refresh_token'] = refresh_token;
      resBody['id_token'] = id_token;
    }

    const tokenEndpointResponse: MutableResponse = {
      body: resBody,
      statusCode: 200,
    };

    /**
     * Before token response event.
     * @event OAuth2Service#beforeResponse
     * @param {MutableResponse} response The response body and status code.
     * @param {TokenRequestIncomingMessage} req The incoming HTTP request.
     */
    this.emit(Events.BeforeResponse, tokenEndpointResponse, req);

    sendJson(res, tokenEndpointResponse.body, tokenEndpointResponse.statusCode);
  };

  // OpenID Connect Core, section 3.1.2.1: parameters are sent in the query
  // string of GET requests, and in the form body of POST ones.
  private async parseAuthorizeParameters(
    req: AugmentedRequest,
  ): Promise<Record<string, unknown>> {
    assignQuery(req);

    if (req.method !== 'POST') {
      return req.query;
    }

    req.body = await parseBody(req);
    assertIsPlainObject(req.body, 'Invalid authorize request body');
    return req.body;
  }

  private authorizeHandler: RouteHandler = async (req, res) => {
    const parameters = await this.parseAuthorizeParameters(req);

    const code = randomUUID();
    const {
      nonce,
      scope,
      redirect_uri: redirectUri,
      response_type: responseType,
      state,
      code_challenge,
      code_challenge_method,
    } = parameters;

    assertIsString(redirectUri, 'Invalid redirectUri type');
    assertIsStringOrUndefined(nonce, 'Invalid nonce type');
    assertIsStringOrUndefined(scope, 'Invalid scope type');
    assertIsStringOrUndefined(state, 'Invalid state type');
    assertIsStringOrUndefined(code_challenge, 'Invalid code_challenge type');
    assertIsStringOrUndefined(
      code_challenge_method,
      'Invalid code_challenge_method type',
    );

    assertIsAbsoluteUrl(
      redirectUri,
      'Invalid redirect_uri: expected an absolute URL',
    );
    const url = new URL(redirectUri);

    if (responseType === 'code') {
      if (code_challenge) {
        const codeChallengeMethod = code_challenge_method ?? 'plain';
        assertIsString(
          codeChallengeMethod,
          "Invalid 'code_challenge_method' type",
        );
        if (
          !supportedPkceAlgorithms.includes(
            codeChallengeMethod as PKCEAlgorithm,
          )
        ) {
          throw new AssertionError({
            message: `Unsupported code_challenge method ${codeChallengeMethod}. The following code_challenge_method are supported: ${supportedPkceAlgorithms.join(
              ', ',
            )}`,
          });
        }
        this.#codeChallenges.set(code, {
          challenge: code_challenge,
          method: codeChallengeMethod as PKCEAlgorithm,
        });
      }
      if (nonce !== undefined) {
        this.#nonce[code] = nonce;
      }
      url.searchParams.set('code', code);
    } else {
      url.searchParams.set('error', 'unsupported_response_type');
      url.searchParams.set(
        'error_description',
        'The authorization server does not support obtaining an access token using this response_type.',
      );
    }

    if (state) {
      url.searchParams.set('state', state);
    }

    const authorizeRedirectUri: MutableRedirectUri = { url };

    /**
     * Before authorize redirect event.
     * @event OAuth2Service#beforeAuthorizeRedirect
     * @param {MutableRedirectUri} authorizeRedirectUri The redirect uri and query params to redirect to.
     * @param {IncomingMessage} req The incoming HTTP request.
     */
    this.emit(Events.BeforeAuthorizeRedirect, authorizeRedirectUri, req);

    // Note: This is a textbook definition of an "open redirect" vuln
    // cf. https://cwe.mitre.org/data/definitions/601.html
    //
    // However, this whole library is expected to be used as a test helper,
    // so there's no real point in making the exposed API more complex (by
    // exposing an endpoint to preregister whitelisted urls, for instance)
    // for the sake of security.
    //
    // This is *not* a real oAuth2 server. This is *not* to be run in production.
    sendRedirect(res, authorizeRedirectUri.url.href);
  };

  private userInfoHandler: RouteHandler = (req, res) => {
    const userInfoResponse: MutableResponse = {
      body: { sub: 'johndoe' },
      statusCode: 200,
    };

    /**
     * Before user info event.
     * @event OAuth2Service#beforeUserinfo
     * @param {MutableResponse} response The response body and status code.
     * @param {IncomingMessage} req The incoming HTTP request.
     */
    this.emit(Events.BeforeUserinfo, userInfoResponse, req);

    sendJson(res, userInfoResponse.body, userInfoResponse.statusCode);
  };

  private revokeHandler: RouteHandler = (req, res) => {
    const revokeResponse: StatusCodeMutableResponse = { statusCode: 200 };

    /**
     * Before revoke event.
     * @event OAuth2Service#beforeRevoke
     * @param {StatusCodeMutableResponse} response The response status code.
     * @param {IncomingMessage} req The incoming HTTP request.
     */
    this.emit(Events.BeforeRevoke, revokeResponse, req);

    sendEmpty(res, revokeResponse.statusCode);
  };

  private endSessionHandler: RouteHandler = (req, res) => {
    assignQuery(req);

    const uri = req.query['post_logout_redirect_uri'];

    assertIsStringOrUndefined(uri, 'Invalid post_logout_redirect_uri type');

    if (!uri) {
      sendText(res, 'Logout successful');
      return;
    }

    assertIsAbsoluteUrl(
      uri,
      'Invalid post_logout_redirect_uri: expected an absolute URL',
    );
    const redirectUrl = new URL(uri);

    const state = req.query['state'];
    assertIsStringOrUndefined(state, 'Invalid state type');

    if (state) {
      redirectUrl.searchParams.set('state', state);
    }

    const postLogoutRedirectUri: MutableRedirectUri = {
      url: redirectUrl,
    };

    /**
     * Before post logout redirect event.
     * @event OAuth2Service#beforePostLogoutRedirect
     * @param {MutableRedirectUri} postLogoutRedirectUri
     * @param {IncomingMessage} req The incoming HTTP request.
     */
    this.emit(Events.BeforePostLogoutRedirect, postLogoutRedirectUri, req);

    sendRedirect(res, postLogoutRedirectUri.url.href);
  };

  private introspectHandler: RouteHandler = (req, res) => {
    const introspectResponse: MutableResponse = {
      body: { active: true },
      statusCode: 200,
    };

    /**
     * Before introspect event.
     * @event OAuth2Service#beforeIntrospect
     * @param {MutableResponse} response The response body and status code.
     * @param {IncomingMessage} req The incoming HTTP request.
     */
    this.emit(Events.BeforeIntrospect, introspectResponse, req);

    sendJson(res, introspectResponse.body, introspectResponse.statusCode);
  };
}
