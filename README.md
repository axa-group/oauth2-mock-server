# `oauth2-mock-server`

[![npm package](https://img.shields.io/npm/v/oauth2-mock-server.svg?logo=npm)](https://www.npmjs.com/package/oauth2-mock-server)
[![Node.js version](https://img.shields.io/node/v/oauth2-mock-server.svg)](https://nodejs.org/)

> _OAuth 2 mock server. Intended to be used for development or testing purposes._

When developing an application that exposes or consumes APIs that are secured with an [OAuth 2](https://oauth.net/2/) authorization scheme, a mechanism for issuing access tokens is needed. Frequently, a developer needs to create custom code that fakes the creation of tokens for testing purposes, and these tokens cannot be properly verified, since there is no actual entity issuing those tokens.

The purpose of this package is to provide an easily configurable OAuth 2 server, that can be set up and torn down at will, and can be programmatically run while performing automated tests.

- **Real cryptography.** Tokens are signed with actual JWK key pairs. Consuming applications can verify them using the `/jwks` endpoint, without mocking the verification layer.
- **OIDC-conformant.** Exposes all the endpoints a real provider would: discovery, JWKS, authorization code flow with PKCE, userinfo, token introspection, revocation, and end session.
- **Programmatic and CLI.** Embed it in a JavaScript or TypeScript test suite (`beforeAll`/`afterAll`) or run it as a standalone process for Java, .NET, Python, and other non-JS projects.
- **Per-test customization via event hooks.** Use `server.service.once(Events.xxx, ...)` to alter token claims, simulate errors, or modify responses for a single test — without reconfiguring the server.
- **TypeScript-first.** Full type definitions ship with the package. The entire codebase is written in strict TypeScript.

**The library aims to be compliant in what it sends and permissive in what it accepts.** Clients and users do not need to be registered: any client ID, secret, username, or password is accepted. Malformed or unsupported requests are rejected.

> ⚠️ **Warning:** This tool is _not_ intended to be used as an actual production grade OAuth 2 server. It lacks many features that would be required in a proper implementation.

## Requirements

- [Node.js 22.12+](https://nodejs.org/)

## Installation

Add it to your Node.js project as a development dependency:

```sh
npm install --save-dev oauth2-mock-server
```

## CLI Usage

The server can be run from the command line.

```sh
npx oauth2-mock-server --help
```

## Library Usage

The server and its components can also be leveraged as a library, allowing finer control and configuration.

Here is an example for creating and running a server instance with a single random RSA key:

```js
import { OAuth2Server } from 'oauth2-mock-server';
// ...or in CommonJS style:
// const { OAuth2Server } = require('oauth2-mock-server');

let server = new OAuth2Server();

// Generate a new RSA key and add it to the keystore
await server.issuer.keys.generate('RS256');

// RSA keys are 2048-bit by default. A larger modulus can be requested
// (any even number of bits, from 2048 upwards)
// await server.issuer.keys.generate('PS256', { modulusLength: 3072 });

// Start the server
await server.start(8080, 'localhost');
console.log('Issuer URL:', server.issuer.url); // -> http://localhost:8080

// Do some work with the server
// ...

// Stop the server
await server.stop();
```

Any number of existing JSON-formatted keys can be added to the keystore.

```js
// Add an existing JWK key to the keystore
await server.issuer.keys.add({
  kid: 'some-key',
  alg: 'RS256',
  kty: 'RSA',
  // ...
});
```

RSA keys whose modulus is shorter than 2048 bits are rejected when added.

JSON Web Tokens (JWT) can also be built programmatically:

```js
import axios from 'axios';

// Build a new token
let token = await server.issuer.buildToken();

// Call a remote API with the token
const response = await axios.get('https://server.example.com/api/endpoint', {
  headers: {
    authorization: `Bearer ${token}`,
  },
});
```

## HTTPS

To support HTTPS, an optional cert and key can be supplied to start the server with SSL/TLS using the in-built NodeJS [HTTPS](https://nodejs.org/api/https.html) module.

We recommend using a package to create a locally trusted certificate, like [mkcert](https://github.com/FiloSottile/mkcert).

```js
let server = new OAuth2Server(
  'test-assets/mock-auth/key.pem',  // Path to private key file
  'test-assets/mock-auth/cert.pem', // Path to public SSL/TLS certificate
);
```

> ℹ️ **Note:** Enabling HTTPS will also update the issuer URL to reflect the current protocol.

## Event Hooks

The library provides a convenient way, through event emitters, to programmatically customize the server processing and make the OIDC service behave in a specific way:

- Use `server.service.once(Events.Xxx, handler)` to intercept a single request (ideal for per-test overrides).
- Use `server.service.on(Events.Xxx, handler)` for persistent hooks that apply to every request (such as always-present custom claims, for instance).

> ⚠️ **Warning:**
> Event handlers are invoked synchronously and their return value is ignored. Do not use `async` handlers or defer work (e.g. with `await` or `setTimeout`): the server will not wait for them, so late changes are silently lost or fail once the response has been sent, and a rejected promise becomes an unhandled rejection.

### Supported events

The list of supported events is exported by the library for a guided usage.

```js
import { Events } from 'oauth2-mock-server';
// ...or in CommonJS style:
// const { Events } = require('oauth2-mock-server');
```

- **Events.BeforeRequestRouting**

  Typed signature: `(res: ServerResponse, req: IncomingMessage) => void`

  Raised for every request (including `OPTIONS` pre-flight, unknown routes and
  error responses), after the CORS headers are applied and before routing.
  Headers set here may still be overridden by route handlers. If the listener
  ends the response, routing is skipped. The request body is not parsed yet.

  ```js
  // Add security headers to every response
  server.service.on(Events.BeforeRequestRouting, (res, req) => {
    res.setHeader('x-content-type-options', 'nosniff');

    // Only trust 'x-forwarded-proto' behind a trusted reverse proxy
    if (req.headers['x-forwarded-proto'] === 'https') {
      res.setHeader('strict-transport-security', 'max-age=31536000');
    }
  });
  ```

- **Events.BeforeWellKnownOpenIdConfiguration**

  Typed signature: `(openIdConfigurationResponse: MutableResponse, req: IncomingMessage) => void`

  Customize the discovery response body or status code. For example, advertise an
  authorization endpoint reachable by a host browser while keeping the issuer,
  token endpoint and JWKS URL reachable from other containers:

  ```js
  server.service.on(
    Events.BeforeWellKnownOpenIdConfiguration,
    (openIdConfigurationResponse, req) => {
      Object.assign(openIdConfigurationResponse.body, {
        authorization_endpoint: 'http://localhost:8080/authorize',
      });
    },
  );
  ```

  This changes the advertised metadata only; the browser-facing address must
  already route to the server. The hook also runs when the discovery endpoint
  path is customized through `wellKnownDocument`.

- **Events.BeforeTokenSigning**

  Typed signature: `(token: MutableToken, req: TokenRequestIncomingMessage) => void`

  ```js
  // Modify the expiration time on next produced token
  server.service.once(Events.BeforeTokenSigning, (token, req) => {
    const timestamp = Math.floor(Date.now() / 1000);
    token.payload.exp = timestamp + 400;
  });
  ```

  ```js
  import { tryExtractClientIdFrom } from 'oauth2-mock-server';

  // Add the client ID to a token
  server.service.once(Events.BeforeTokenSigning, (token, req) => {
    token.payload.client_id = tryExtractClientIdFrom(req);
  });
  ```

- **Events.BeforeResponse**

  Typed signature: `(tokenEndpointResponse: MutableResponse, req: TokenRequestIncomingMessage) => void`

  ```js
  // Force the oidc service to provide an invalid_grant response
  // on next call to the token endpoint
  server.service.once(Events.BeforeResponse, (tokenEndpointResponse, req) => {
    tokenEndpointResponse.body = {
      error: 'invalid_grant',
    };
    tokenEndpointResponse.statusCode = 400;
  });
  ```

  This event is not raised when the token endpoint rejects the request (because
  of an unsupported grant type or a mismatching PKCE verifier, for instance).
  Such requests are answered with a `400` status code and a standard OAuth 2
  error body, such as
  `{ "error": "unsupported_grant_type", "error_description": "Invalid grant type" }`.

- **Events.BeforeUserinfo**

  Typed signature: `(userInfoResponse: MutableResponse, req: IncomingMessage) => void`

  ```js
  // Force the oidc service to provide an error
  // on next call to userinfo endpoint
  server.service.once(Events.BeforeUserinfo, (userInfoResponse, req) => {
    userInfoResponse.body = {
      error: 'invalid_token',
      error_description: 'token is expired',
    };
    userInfoResponse.statusCode = 401;
  });
  ```

- **Events.BeforeRevoke**

  Typed signature: `(revokeResponse: StatusCodeMutableResponse, req: IncomingMessage) => void`

  ```js
  // Simulates a custom token revocation result code
  server.service.once(Events.BeforeRevoke, (revokeResponse, req) => {
    revokeResponse.statusCode = 418;
  });
  ```

- **Events.BeforeAuthorizeRedirect**

  Typed signature: `(authorizeRedirectUri: MutableRedirectUri, req: IncomingMessage) => void`

  ```js
  // Modify the uri and query parameters
  // before the authorization redirect
  server.service.once(
    Events.BeforeAuthorizeRedirect,
    (authorizeRedirectUri, req) => {
      authorizeRedirectUri.url.searchParams.set('foo', 'bar');
    },
  );
  ```

  `url` can also be replaced altogether. As it already carries the `code` and
  `state` parameters, copy its query to the new one:

  ```js
  server.service.once(
    Events.BeforeAuthorizeRedirect,
    (authorizeRedirectUri, req) => {
      const { search } = authorizeRedirectUri.url;
      authorizeRedirectUri.url = new URL(`https://example.com/cb${search}`);
    },
  );
  ```

- **Events.BeforePostLogoutRedirect**

  Typed signature: `(postLogoutRedirectUri: MutableRedirectUri, req: IncomingMessage) => void`

  ```js
  // Modify the uri and query parameters
  // before the post_logout_redirect_uri redirect
  server.service.once(
    Events.BeforePostLogoutRedirect,
    (postLogoutRedirectUri, req) => {
      postLogoutRedirectUri.url.searchParams.set('foo', 'bar');
    },
  );
  ```

- **Events.BeforeIntrospect**

  Typed signature: `(introspectResponse: MutableResponse, req: IncomingMessage) => void`

  ```js
  // Simulate a custom token introspection response body
  server.service.once(Events.BeforeIntrospect, (introspectResponse, req) => {
    introspectResponse.body = {
      active: true,
      scope: 'read write email',
      client_id: '<client_id>',
      username: 'dummy',
      exp: 1643712575,
    };
  });
  ```

### Changing the authenticated user

By default, the ID tokens and the `/userinfo` response describe a user whose `sub` is `johndoe`, even when the password grant is used with another `username`.
To make the tokens and the `/userinfo` response all describe the same user, set `sub` in both hooks:

```js
const userGrants = [
  'authorization_code',
  'password',
  'refresh_token',
  'urn:ietf:params:oauth:grant-type:token-exchange',
];

const setTokenSubject = (token, req) => {
  // Leave the tokens which do not represent a user untouched
  if (userGrants.includes(req.body.grant_type)) {
    token.payload.sub = 'alice';
  }
};

const setUserinfoSubject = (userInfoResponse) => {
  userInfoResponse.body.sub = 'alice';
};

server.service.on(Events.BeforeTokenSigning, setTokenSubject);
server.service.on(Events.BeforeUserinfo, setUserinfoSubject);

// ...and once the test is over
server.service.off(Events.BeforeTokenSigning, setTokenSubject);
server.service.off(Events.BeforeUserinfo, setUserinfoSubject);
```

Use `on` rather than `once`: `Events.BeforeTokenSigning` is raised for the access token, then again for the ID token.
Listeners also survive `server.stop()`, hence the calls to `off`.

### Testing cross-application access (ID-JAG)

> **Experimental.** The [specification](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/) is still a draft: this feature may change in a minor version.

With an Identity Assertion JWT Authorization Grant (ID-JAG), an application exchanges the ID token of its user for a grant, then redeems this grant at the authorization server of another application.

The server can play both roles. Start one instance for each:

```js
const idp = new OAuth2Server();
const resourceServer = new OAuth2Server();

for (const server of [idp, resourceServer]) {
  await server.issuer.keys.generate('RS256');
  await server.start(0, 'localhost');
}
```

Then configure the application under test:

| Setting                                  | Value                                         |
| ---------------------------------------- | --------------------------------------------- |
| Identity provider                        | `idp.issuer.url`                              |
| Other authorization server, and audience | `resourceServer.issuer.url`, exactly as it is |
| Client ID                                | Any value, but the same one for both servers  |
| Client secret                            | Any value                                     |

From the command line, start two processes on different ports, with `-p`. The client under test may require HTTPS: use `-c` and `-k` to provide a certificate. Event hooks are not available there, so the examples below require the library.

The server accepts any audience, although a real one would reject a wrong value. Check it in the test:

```js
let idJag;
idp.service.on(Events.BeforeTokenSigning, (token) => {
  if (token.header.typ === 'oauth-id-jag+jwt') {
    idJag = token.payload;
  }
});

// ...run the application under test, then
expect(idJag.aud).toBe(resourceServer.issuer.url);
```

Or make the other server refuse it, as a real one would:

```js
import { decodeJwt } from 'jose';

const jwtBearer = 'urn:ietf:params:oauth:grant-type:jwt-bearer';

resourceServer.service.on(
  Events.BeforeResponse,
  (tokenEndpointResponse, req) => {
    if (req.body.grant_type !== jwtBearer) {
      return;
    }

    const { aud } = decodeJwt(req.body.assertion);
    if (aud !== resourceServer.issuer.url) {
      tokenEndpointResponse.body = { error: 'invalid_grant' };
      tokenEndpointResponse.statusCode = 400;
    }
  },
);
```

To simulate a refusal, filter on the grant type. Otherwise, the refusal may apply to the login, which uses the same endpoint:

```js
const tokenExchange = 'urn:ietf:params:oauth:grant-type:token-exchange';

const refuse = (tokenEndpointResponse, req) => {
  if (req.body.grant_type === tokenExchange) {
    tokenEndpointResponse.body = { error: 'access_denied' };
    tokenEndpointResponse.statusCode = 400;
  }
};

idp.service.on(Events.BeforeResponse, refuse);
// ...and once the test is over
idp.service.off(Events.BeforeResponse, refuse);
```

To test an authorization server of your own, make it trust `idp.issuer.url`, and sign any ID-JAG for it, even an invalid one:

```js
const signedIdJag = await idp.issuer.buildToken({
  expiresIn: -60, // already expired
  scopesOrTransform: (header, payload) => {
    header.typ = 'oauth-id-jag+jwt';
    Object.assign(payload, {
      jti: crypto.randomUUID(),
      sub: 'johndoe',
      aud: 'https://your-server.example',
      client_id: 'my-client',
      scope: 'chat.read',
    });
  },
});
```

Without the `typ` header, an assertion is handled as a regular JWT Bearer one: the access token gets the `sub` as its `client_id`.

Rich authorization requests (`authorization_details`), actor tokens (`actor_token`) and DPoP or mTLS key binding (`cnf`) are not supported: they are ignored, without an error.

## Endpoints

### Standard endpoints

| Endpoint                                 | Description                                                                                                                                                                                                   |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET  /.well-known/openid-configuration` | Returns the [OpenID Provider Configuration Information](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfig) for the server.                                                            |
| `GET  /jwks`                             | Returns the JSON Web Key Set (JWKS) of all the keys configured in the server.                                                                                                                                 |
| `POST /token`                            | Issues access tokens.                                                                                                                                                                                         |
| `GET, POST /authorize`                   | Simulates user authentication. Automatically redirects to the callback endpoint. Supports only the `code` response type.                                                                                      |
| `GET, POST /userinfo`                    | Provides extra userinfo claims.                                                                                                                                                                               |
| `POST /revoke`                           | Simulates token revocation. Always returns 200 per [RFC 7009](https://tools.ietf.org/html/rfc7009#section-2.2).                                                                                               |
| `GET  /endsession`                       | Simulates the end session endpoint. When `post_logout_redirect_uri` is provided, redirects to it (appending `state` if supplied). When absent or empty, returns a `200` success response without redirecting. |
| `POST /introspect`                       | Simulates the [token introspection endpoint](https://www.oauth.com/oauth2-servers/token-introspection-endpoint/).                                                                                             |

### Path overrides

All endpoint paths can be overridden via the `endpoints` option. Handy when willing to mimic some vendors default configuration.
All fields are optional; any omitted path falls back to its default.

```js
const oAuth2Service = new OAuth2Service(oauth2Issuer, {
  // As 'wellKnownDocument' is purposefully omitted, it will be set to its default,
  token: '/oauth/token',
  jwks: '/oauth/jwks',
  authorize: '/oauth/authorize',
  userinfo: '/oauth/userinfo',
  revoke: '/oauth/revoke',
  endSession: '/oauth/logout',
  introspect: '/oauth/introspect',
});
```

### Custom routes

Additional routes can be registered via `addRoute()`. This may be useful when willing to stub vendor specific management routes, for instance

```js
oAuth2Service.addRoute('POST', '/api/v2/clients', (req, res) => {
  // Your custom implementation goes here
});
```

## Reference

### Supported grant types

- No authentication
- Client Credentials grant
- Resource Owner Password Credentials grant
- Authorization Code grant, with Proof Key for Code Exchange (PKCE) support
- Refresh token grant
- JWT Bearer token grant (`urn:ietf:params:oauth:grant-type:jwt-bearer`), including the [ID-JAG](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/) profile (experimental)
- Token exchange grant (`urn:ietf:params:oauth:grant-type:token-exchange`), only to [issue ID-JAGs](#testing-cross-application-access-id-jag) (experimental)

### Supported JWK formats

| Crypto scheme                   | `kty` | `alg`                           |
| ------------------------------- | ----- | ------------------------------- |
| RSASSA-PKCS1-v1_5               | RSA   | RS256, RS384, RS512             |
| RSASSA-PSS                      | RSA   | PS256, PS384, PS512             |
| ECDSA                           | EC    | ES256, ES384, ES512             |
| EdDSA                           | OKP   | EdDSA, Ed25519                  |
| ML-DSA (post-quantum, FIPS 204) | AKP   | ML-DSA-44, ML-DSA-65, ML-DSA-87 |

> **Post-quantum (ML-DSA) keys** rely on the runtime's WebCrypto implementation and require Node.js 24 or later.
> On Node.js 22, generating or adding an ML-DSA key is rejected with a `NotSupportedError`.
> ML-DSA keys can be mixed with classical keys in the same store
> (see [Advertised signing algorithms](#advertised-signing-algorithms)).
> Keys are used in turn when signing: tokens issued by the HTTP endpoints, and by `issuer.buildToken()` called without a `kid`, alternate between them.
>
> **Only mix ML-DSA and classical keys when every party verifying the tokens supports ML-DSA**
> (otherwise, pass `kid` to `issuer.buildToken()` to choose the signing key).

### Advertised signing algorithms

The discovery document's `id_token_signing_alg_values_supported` lists every distinct `alg` of the key store, in a fixed order, and always includes `RS256`.

`RS256` is **always** advertised, even when the key store holds no RS256 key,
because [OpenID Connect Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata) requires it.
The server, however, only signs tokens with the keys present in the store. A client that expects RS256-signed ID tokens
(RS256 is also the default value of the `id_token_signed_response_alg` client metadata) will therefore reject tokens signed by any other key.

When your client relies on RS256, make sure the key store contains an RS256 key:

```js
await server.issuer.keys.generate('RS256');
```

To advertise a different list, override it through the
[`Events.BeforeWellKnownOpenIdConfiguration`](#event-hooks) hook:

```js
server.service.on(
  Events.BeforeWellKnownOpenIdConfiguration,
  (openIdConfigurationResponse) => {
    openIdConfigurationResponse.body.id_token_signing_alg_values_supported = [
      'ES256',
    ];
  },
);
```

## Security

Tokens issued by this server are signed with real cryptographic keys and can be verified by any standard JWT library. However, the server performs **no authentication of clients or users** — any client ID, secret, username, or password is accepted. This is intentional for testing purposes.

**This library is not safe for production use.**

Review the Security Policy in [SECURITY.md](./SECURITY.md) for more details.

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](./CONTRIBUTING.md) for setup instructions, coding conventions, and the pull request process.

AI coding agents working in this repository should read [AGENTS.md](./AGENTS.md) before making any changes.

## Attributions

- [`jose`](https://www.npmjs.com/package/jose)
