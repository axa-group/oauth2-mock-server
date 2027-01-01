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
  JwtTransform,
  MutableRedirectUri,
  MutableResponse,
  MutableToken,
  OAuth2Endpoints,
  OAuth2EndpointsInput,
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
import { IssuedCodes, type IssuedCode } from './oauth2-service.codes';
import {
  assertCodeVerifierMatches,
  isSupportedPkceAlgorithm,
  isValidPkceCodeChallenge,
  isValidPkceCodeVerifier,
} from './oauth2-service.pkce';
import {
  buildAccessTokenClaims,
  createIdJagTransform,
  idJagGrantProfile,
  idJagTokenType,
  idJagTtl,
  tokenExchangeGrantType,
} from './oauth2-service.id-jag';
import { jwtBearerGrantType } from './oauth2-service.jwt-assertion';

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

function assertNotRedeemed(issuedCode: IssuedCode): void {
  if (issuedCode.isRedeemed) {
    throw new OAuthError('invalid_grant', 'code already used');
  }
}

// RFC 6749, section 5.2: a client which failed to authenticate through the
// `Authorization` header is told which scheme to use.
function sendTokenError(
  req: IncomingMessage,
  res: ServerResponse,
  err: AssertionError,
): void {
  const body = toOAuthErrorBody(err);
  const isUnauthorized =
    body.error === 'invalid_client' && req.headers.authorization !== undefined;

  if (isUnauthorized) {
    res.setHeader('WWW-Authenticate', 'Basic realm="oauth2-mock-server"');
  }

  disableCaching(res);
  sendJson(res, body, isUnauthorized ? 401 : 400);
}

function setAuthorizeError(
  redirectUri: URL,
  error: string,
  description: string,
): void {
  redirectUri.searchParams.set('error', error);
  redirectUri.searchParams.set('error_description', description);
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
  #issuedCodes = new IssuedCodes();
  #endpoints: OAuth2Endpoints;
  #routes = new Map<string, RouteHandler>();

  constructor(oauth2Issuer: OAuth2Issuer, endpoints?: OAuth2EndpointsInput) {
    super();

    assertEndpointsStartWithAForwardSlash(endpoints);

    this.#issuer = oauth2Issuer;

    this.#endpoints = { ...DEFAULT_ENDPOINTS, ...endpoints };
    this.registerBuiltInRoutes();
    this.#requestHandler = this.buildRequestHandler();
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
      token_endpoint_auth_methods_supported: [
        'client_secret_basic',
        'client_secret_post',
        'private_key_jwt',
        'none',
      ],
      jwks_uri: urlCombine(issuer, this.#endpoints.jwks),
      response_types_supported: ['code'],
      grant_types_supported: [
        'client_credentials',
        'authorization_code',
        'password',
        'refresh_token',
        jwtBearerGrantType,
        tokenExchangeGrantType,
      ],
      authorization_grant_profiles_supported: [idJagGrantProfile],
      identity_chaining_requested_token_types_supported: [idJagTokenType],
      token_endpoint_auth_signing_alg_values_supported: [...supportedAlgs],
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

  private async assertValidAuthorizationCode(
    reqBody: TokenRequest,
  ): Promise<void> {
    if (reqBody.code === undefined) {
      throw new OAuthError('invalid_request', 'code required');
    }

    const { code_verifier: verifier } = reqBody;
    assertIsStringOrUndefined(verifier, "Invalid 'code_verifier' type");

    if (verifier !== undefined && !isValidPkceCodeVerifier(verifier)) {
      throw new OAuthError(
        'invalid_grant',
        "Invalid 'code_verifier'. The verifier does not conform with the RFC7636 spec. Ref: https://datatracker.ietf.org/doc/html/rfc7636#section-4.1",
      );
    }

    const issuedCode = this.#issuedCodes.find(reqBody.code);

    // A code which was not issued by this server is accepted: tests can make
    // one up, and there is no authorization request to compare it with.
    if (issuedCode === undefined) {
      return;
    }

    assertNotRedeemed(issuedCode);
    await assertCodeVerifierMatches(verifier, issuedCode.codeChallenge);
    // The code may have been redeemed by another request in the meantime.
    assertNotRedeemed(issuedCode);

    // Exception to the rule of accepting what can be answered correctly: PKCE
    // codes have always been single-use. The other codes have not, and tests
    // may rely on reusing them.
    issuedCode.isRedeemed = issuedCode.codeChallenge !== undefined;
  }

  private findNonce(reqBody: TokenRequest): string | undefined {
    if (
      reqBody.grant_type !== 'authorization_code' ||
      reqBody.code === undefined
    ) {
      return undefined;
    }

    return this.#issuedCodes.find(reqBody.code)?.nonce;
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

      const nonce = this.findNonce(reqBody);
      if (nonce !== undefined) {
        Object.assign(payload, { nonce });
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
    const clientId = tryExtractClientIdFrom(
      req as unknown as TokenRequestIncomingMessage,
    );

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

        const claims = buildAccessTokenClaims(reqBody.assertion, reqBody);
        scope = claims.scope;
        transform = (_header, payload) => {
          Object.assign(payload, claims);
        };
        break;
      }
      case tokenExchangeGrantType:
        transform = createIdJagTransform(reqBody, clientId);
        break;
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

      sendTokenError(req, res, err);
      return;
    }

    const { reqBody, scope, transform } = tokenRequest;
    const isIdJagRequest = reqBody.grant_type === tokenExchangeGrantType;
    const tokenTtl = isIdJagRequest ? idJagTtl : defaultTokenTtl;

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

    if (isIdJagRequest) {
      // RFC 8693, section 2.2.1: the issued token is not an access token.
      resBody['issued_token_type'] = idJagTokenType;
      resBody['token_type'] = 'N_A';
    }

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

  private issueCode(url: URL, issuedCode: IssuedCode): void {
    const code = this.#issuedCodes.issue(issuedCode);
    url.searchParams.set('code', code);
  }

  private authorizeHandler: RouteHandler = async (req, res) => {
    const parameters = await this.parseAuthorizeParameters(req);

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

    // An empty parameter is treated as omitted (RFC 6749, section 3.1).
    const isMethodOmitted =
      code_challenge_method === undefined || code_challenge_method === '';
    const codeChallengeMethod = isMethodOmitted
      ? 'plain'
      : code_challenge_method;

    if (responseType !== 'code') {
      setAuthorizeError(
        url,
        'unsupported_response_type',
        'The authorization server does not support obtaining an access token using this response_type.',
      );
    } else if (!code_challenge) {
      this.issueCode(url, { nonce });
    } else if (!isValidPkceCodeChallenge(code_challenge)) {
      setAuthorizeError(
        url,
        'invalid_request',
        'Invalid code_challenge. Expected 43 to 128 characters among A-Z, a-z, 0-9, -, ., _ and ~',
      );
    } else if (isSupportedPkceAlgorithm(codeChallengeMethod)) {
      const codeChallenge = {
        challenge: code_challenge,
        method: codeChallengeMethod,
      };
      this.issueCode(url, { nonce, codeChallenge });
    } else {
      setAuthorizeError(
        url,
        'invalid_request',
        `Unsupported code_challenge_method. Supported values: ${supportedPkceAlgorithms.join(', ')}`,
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
