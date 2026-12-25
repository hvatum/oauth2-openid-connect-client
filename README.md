# OpenID Connect Client for The PHP League OAuth2 Client

[![CI](https://github.com/hvatum/oauth2-openid-connect-client/actions/workflows/ci.yml/badge.svg)](https://github.com/hvatum/oauth2-openid-connect-client/actions/workflows/ci.yml)

A generic OpenID Connect provider for [The PHP League's OAuth2 Client](https://github.com/thephpleague/oauth2-client), with built-in support for modern OAuth 2.0 security features:

- **OpenID Connect Discovery** — Automatic endpoint configuration via `.well-known/openid-configuration`
- **PAR** (Pushed Authorization Requests) — [RFC 9126](https://datatracker.ietf.org/doc/html/rfc9126)
- **PKCE** (Proof Key for Code Exchange) — [RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636) with S256
- **DPoP** (Demonstrating Proof of Possession) — [RFC 9449](https://datatracker.ietf.org/doc/html/rfc9449)
- **Private Key JWT** client authentication — [RFC 7523](https://datatracker.ietf.org/doc/html/rfc7523)
- **ID Token validation** — Signature verification, claim validation, nonce checking
- **Rich Authorization Requests** — [RFC 9396](https://datatracker.ietf.org/doc/html/rfc9396) parameter transport with extension hooks
- **RFC 9207** — Authorization Server Issuer Identification (mix-up attack protection)

## Disclaimer

OAuth2 and its related standards are complex topics to understand and to get right. This library strives to be correct
but mistakes can be made. There is NO WARRANTY, use at your own risk, and please leave a bug report or a pull request if you find something that seems off.

## Requirements

- PHP 8.2 or later
- `ext-json`
- `ext-openssl`

## Installation

```bash
composer require hvatum/oauth2-openid-connect-client
```

## Basic Usage

The simplest setup — just point to the issuer:

```php
use Hvatum\OpenIDConnect\Client\Provider\OpenIDConnectProvider;

$provider = new OpenIDConnectProvider([
    
    'clientId'     => 'your-client-id',
    'clientSecret' => 'your-client-secret',
    'redirectUri'  => 'https://your-app.example/callback',
    'issuer'       => 'https://your-idp.example',
]);
```

All endpoints (authorization, token, userinfo, JWKS, PAR) are automatically discovered
from `{issuer}/.well-known/openid-configuration`.

### Authorization Code Flow

```php
// Step 1: Redirect user to authorization endpoint
if (!isset($_GET['code'])) {
    $authUrl = $provider->getAuthorizationUrl([
        'scope' => ['openid', 'profile', 'email'],
    ]);

    // Store state and nonce in session for validation
    $_SESSION['oauth2_state'] = $provider->getState();
    $_SESSION['oauth2_nonce'] = $provider->getNonce();
    $_SESSION['oauth2_pkce']  = $provider->getPkceCode();

    header('Location: ' . $authUrl);
    exit;
}

// Step 2: Handle callback
if ($_GET['state'] !== $_SESSION['oauth2_state']) {
    throw new \RuntimeException('Invalid state');
}

// Restore state from session
$provider->setNonce($_SESSION['oauth2_nonce']);

// Exchange code for tokens (iss is used for RFC 9207 mix-up attack protection)
$token = $provider->getAccessToken('authorization_code', [
    'code'          => $_GET['code'],
    'code_verifier' => $_SESSION['oauth2_pkce'],
    'iss'           => $_GET['iss'] ?? null,
]);

// Get user info (ID token claims merged with userinfo endpoint)
$user = $provider->getResourceOwner($token);
echo $user->getName();
echo $user->getEmail();
```

## Advanced Usage

### Scopes

`scope` describes **what** the client asks to do. `resource` identifies
**where** the access token is intended to be used. Request only the
permissions required for the current operation. Scope names are
case-sensitive and defined by the authorization server.

For OpenID Connect sign-in, the default is `openid`. A non-empty scope
list replaces the default, so include `openid` explicitly for sign-in:

```php
$authUrl = $provider->getAuthorizationUrl([
    'scope' => ['openid', 'profile', 'orders.read'],
    'resource' => 'https://orders.example/api',
]);
```

The client sends one space-separated `scope` value, including when PAR
is enabled. Machine-to-machine requests do not need a user identity:

```php
$token = $provider->getAccessToken('client_credentials', [
    'scope' => ['orders.read'],
    'resource' => 'https://orders.example/api',
]);
```

When refreshing a user grant, omit `scope` to request the original scope
or request a subset. A refresh cannot add permissions. For example, given
a refresh token from the sign-in flow:

```php
$token = $provider->getAccessToken('refresh_token', [
    'refresh_token' => $refreshToken,
    'scope' => ['orders.read'],
]);
```

The authorization server decides which scopes to grant. A requested
scope is not evidence of permission. Handle `invalid_scope` by checking
the client registration and grant, not by requesting broader access.

### Private Key JWT Authentication (RFC 7523)

Use `private_key_jwt` instead of `client_secret` for client authentication:

```php
$provider = new OpenIDConnectProvider([
    'clientId'       => 'your-client-id',
    'redirectUri'    => 'https://your-app.example/callback',
    'issuer'         => 'https://your-idp.example',
    'privateKeyPath' => '/path/to/private-key.pem',  // or .jwk
    'keyId'          => 'your-key-id',                // optional if in JWK file
]);
```

Supports EC (ES256/ES384/ES512) and RSA (RS256/RS384/RS512, PS256/PS384/PS512) keys in both PEM and JWK formats.

Use `clientAssertionTtl` to set the lifetime of each assertion in seconds
(positive integer). It overrides `CLIENT_ASSERTION_TTL` (default: 120)
for this provider instance, not the lifetime of the access token. This
applies to PAR and token requests, including refreshes and nonce retries.

For example, sign short-lived client assertions with RSA-PSS and use a
separate EC key for DPoP:

```php
$provider = new OpenIDConnectProvider([
    'clientId'                 => 'your-client-id',
    'issuer'                   => 'https://your-idp.example',
    'redirectUri'              => 'https://your-app.example/callback',
    'privateKeyPath'           => '/path/to/rsa-private.pem',
    'keyId'                    => 'your-key-id',
    'clientAssertionTtl'       => 8,
    'clientAssertionAlgorithm' => 'PS256',
    'dpopPrivateKeyPath'       => '/path/to/p256-private.pem',
    'dpopAlgorithm'            => 'ES256',
]);
```

Without `clientAssertionAlgorithm`, the provider uses the JWK's `alg`
or infers the default from the key (RS256 for RSA, curve-specific for EC).
An explicit algorithm must match the key type, curve and any JWK `alg`.
RSA signing keys must be at least 2048 bits. If a server requires a
larger key, follow its registration policy.

#### Loading keys from environment variables

For 12-factor / Kubernetes-style deployments where the key is injected via an
environment variable rather than mounted on disk, use `privateKey` to pass the
raw PEM or JWK JSON content directly:

```php
$provider = new OpenIDConnectProvider([
    'clientId'   => 'your-client-id',
    'issuer'     => 'https://your-idp.example',
    'privateKey' => getenv('OIDC_CLIENT_PRIVATE_KEY'), // raw PEM or JWK JSON
    'keyId'      => 'your-key-id',
]);
```

`privateKey` (raw content) and `privateKeyPath` (filesystem path) are mutually
exclusive — setting both throws an `InvalidArgumentException` at construction.
An empty string is treated as unset, so an unset env var bound to `''` falls
back to a configured `privateKeyPath` rather than silently disabling client
assertion.

### Resource indicators (RFC 8707)

Pass a single absolute URI or a non-empty list of URIs. The client repeats
the `resource` parameter for each entry in an authorization URL, pushed
authorization request or token request. Use only resources allowed by
the authorization server.

```php
$authUrl = $provider->getAuthorizationUrl([
    'scope' => ['openid', 'read'],
    'resource' => ['https://one.example/api', 'https://two.example/api'],
]);
```

### DPoP Token Binding (RFC 9449)

Bind access tokens to a cryptographic key pair to prevent token theft:

```php
$provider = new OpenIDConnectProvider([
    'clientId'            => 'your-client-id',
    'redirectUri'         => 'https://your-app.example/callback',
    'issuer'              => 'https://your-idp.example',
    'privateKeyPath'      => '/path/to/client-key.pem',
    'dpopPrivateKeyPath'  => '/path/to/dpop-private.pem',
    'dpopPublicKeyPath'   => '/path/to/dpop-public.pem',
]);

// DPoP proofs are automatically included in token requests.
// For API calls with DPoP-bound tokens:
$response = $provider->makeDPopRequest('GET', 'https://api.example/resource', $token->getToken());
```

DPoP keys follow the same contract as `privateKey` / `privateKeyPath`:
`dpopPrivateKey` and `dpopPublicKey` accept raw PEM/JWK content for env-var
deployments, while `dpopPrivateKeyPath` and `dpopPublicKeyPath` accept
filesystem paths. Each `*Key` option is mutually exclusive with its `*KeyPath`
counterpart. The public key may be omitted entirely — it is derived from the
private key. If supplied, it must match the private key. Only the public
key parameters are included in the proof header.

Keep the DPoP key available for the lifetime of tokens bound to it. A
new key has a different thumbprint and cannot be used to present an
existing bound token. Never log private keys, proofs, client assertions,
authorization codes or token request bodies.

`dpopAlgorithm` defaults to ES256 (P-256). For RSA-PSS, select PS256,
PS384 or PS512 and provide an RSA key of at least 2048 bits. The proof
algorithm is independent of client authentication. If discovery lists
supported algorithms, the selected algorithm must be in the corresponding
list. The client does not silently switch algorithms.

### ID Token Validation

ID tokens are automatically validated when fetching resource owner details. You can also validate manually:

```php
$claims = $provider->validateIdToken($idTokenJwt, $expectedNonce);
```

Validates: signature (ES256/384/512, RS256/384/512, PS256/384/512), issuer, audience, expiration, nonce, and more.

### Logout (RP-Initiated Logout)

`getEndSessionUrl()` builds the URL to send the browser to so the OP ends
its session too ([OpenID Connect RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)).
It returns `null` when discovery advertises no `end_session_endpoint`; logging
out locally is then all you can do.

```php
// The raw ID token, saved at login from $provider->getIdToken()
$idToken = $_SESSION['id_token'] ?? null;
session_destroy();

$url = $provider->getEndSessionUrl(
    $idToken,                          // id_token_hint
    'https://your-app.com/loggedout',  // post_logout_redirect_uri, registered at the OP
);
header('Location: ' . ($url ?? '/loggedout'));
exit;
```

`client_id` is always included, since some OPs only honour
`post_logout_redirect_uri` when they can tie it to a client. The optional
third argument is `state`, which the OP passes back to
`post_logout_redirect_uri` when it redirects there. It is only useful if you
keep it somewhere that survives the local logout, such as a short-lived
cookie, and compare it when the browser returns. The fourth argument takes
further parameters such as `logout_hint` or `ui_locales`.

### UserInfo Responses

`getResourceOwner()` accepts both plain JSON userinfo responses and signed
JWT responses (OIDC Core §5.3.2, content-type `application/jwt`). Signed
responses are verified against the provider JWKS with the same algorithm
allow-listing as ID tokens (`iss`, `aud` and `sub` required, time claims
checked when present, an unaccepted `azp` rejected (see [Authorized party
validation](#authorized-party-azp-validation)) — though per OIDC Core
§5.3.2 multiple audiences are accepted without `azp`, unlike ID
tokens), and the JWT envelope and ID-token transport claims are stripped
before the claims are merged with the ID token. Accepted algorithms come
from `userinfo_signing_alg_values_supported` in discovery, falling back to
the id_token algorithms — override `getUserinfoSigningAlgValuesSupported()`
in a subclass for servers that sign userinfo with algorithms they do not
advertise. Encrypted (JWE) userinfo responses are not supported.

### Caching

Well-known configuration and JWKS keys are cached using PSR-16 (SimpleCache). TTL is managed by the cache implementation, so expiry works correctly across PHP-FPM requests.

By default, a built-in filesystem cache is used. You can customize the directory and TTLs:

```php
$provider = new OpenIDConnectProvider([
    // ...
    'cacheDir' => '/path/to/cache',          // default: sys_get_temp_dir()/oauth2-oidc/<user-hash>
    'wellKnownCacheTtl' => 86400,            // default: 86400 (24 hours)
    'jwksCacheTtl' => 3600,                  // default: 3600 (1 hour)
]);
```

Or provide your own PSR-16 cache implementation (e.g. Redis, Memcached):

```php
$provider = new OpenIDConnectProvider([
    // ...
], [
    'cache' => $yourPsr16Cache, // Must implement Psr\SimpleCache\CacheInterface
]);
```

### PSR-3 Logging

Pass a PSR-3 logger for debug output:

```php
$provider = new OpenIDConnectProvider([
    // ...
], [
    'logger' => $yourPsrLogger,
]);
```

## Key Generation

### EC Key Pair (for DPoP or client assertion)

```bash
openssl ecparam -name prime256v1 -genkey -noout -out private.pem
openssl ec -in private.pem -pubout -out public.pem
```

### RSA Key Pair (for client assertion or RSA-PSS DPoP)

```bash
openssl genrsa -out private.pem 2048
openssl rsa -in private.pem -pubout -out public.pem
```

## Extending for Specific Providers

This package is designed to be extended for provider-specific requirements:

```php
use Hvatum\OpenIDConnect\Client\Provider\OpenIDConnectProvider;

class MyProvider extends OpenIDConnectProvider
{
    public const CLIENT_ASSERTION_TTL = 10; // Override default TTL

    protected function getDefaultScopes(): array
    {
        return ['openid', 'profile', 'my-custom-scope'];
    }

    protected function createResourceOwner(array $response, AccessToken $token)
    {
        return new MyResourceOwner($response);
    }
}
```

### Authorized party (azp) validation

An unaccepted `azp` claim fails validation on both ID tokens and signed
userinfo responses; by default only this client's own ID is accepted. For
deployments where a foreign `azp` is legitimate — e.g. Google-style hybrid
app flows, where `azp` names the native app while `aud` names this client —
pass the allow-list as an option:

```php
new MyProvider([
    // ...
    'allowedAuthorizedParties' => ['native-app-client-id'],
]);
```

or override `isAcceptedAuthorizedParty()` for policies a static list cannot
express. An allow-listed foreign `azp` is only accepted on single-audience
JWTs, and multi-audience ID tokens always require `azp` to name this client
itself — the allow-list does not loosen either rule.

### Client assertion audience

The client assertion `aud` claim defaults to the issuer identifier, as required by
[draft-ietf-oauth-rfc7523bis](https://datatracker.ietf.org/doc/draft-ietf-oauth-rfc7523bis/) §4
(updating RFC 7523 §3), which mandates the issuer identifier as the sole audience value and
forbids the token endpoint URL. The draft — not yet an RFC, but in the RFC Editor queue —
tightens the original RFC 7523 §3 rule (which allowed the token endpoint) and OpenID Connect
Core §9 (which recommended it).

Legacy servers that only accept the token endpoint URL are still supported by overriding
`getClientAssertionAudience()`:

```php
class MyProvider extends OpenIDConnectProvider
{
    protected function getClientAssertionAudience(): string
    {
        return $this->tokenUrl;
    }
}
```

### Authorization Details (RFC 9396) and Profile Hooks

By default, `authorization_details` follows RFC 9396 parameter transport:
- Authorization request / PAR request: sent as JSON string parameter
- Token request: sent as JSON string parameter
- No default embedding into `client_assertion` claims

If a provider profile requires embedding `authorization_details` in `client_assertion`, override these hooks:

```php
class MyProvider extends OpenIDConnectProvider
{
    protected function getAuthorizationDetailsForClientAssertion(array $params, ?array $authorizationDetails): ?array
    {
        if (($params['grant_type'] ?? '') !== 'client_credentials') {
            return null;
        }

        return $authorizationDetails;
    }

    protected function shouldSendAuthorizationDetailsInTokenRequestBody(array $params, ?array $authorizationDetails): bool
    {
        return false;
    }
}
```

## Supported RFCs

| RFC | Feature | Status |
|-----|---------|--------|
| [RFC 6749](https://datatracker.ietf.org/doc/html/rfc6749) | OAuth 2.0 Authorization Framework | Supported (via League) |
| [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517) | JSON Web Key (JWK) | Supported |
| [RFC 7523](https://datatracker.ietf.org/doc/html/rfc7523) | JWT Bearer Client Authentication | Supported |
| [RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636) | PKCE (S256) | Supported |
| [RFC 7638](https://datatracker.ietf.org/doc/html/rfc7638) | JWK Thumbprint | Supported |
| [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) | Resource Indicators | Repeated request parameters |
| [RFC 9126](https://datatracker.ietf.org/doc/html/rfc9126) | Pushed Authorization Requests (PAR) | Supported |
| [RFC 9207](https://datatracker.ietf.org/doc/html/rfc9207) | Authorization Server Issuer Identification | Supported |
| [RFC 9396](https://datatracker.ietf.org/doc/html/rfc9396) | Rich Authorization Requests | Supported |
| [RFC 9449](https://datatracker.ietf.org/doc/html/rfc9449) | DPoP (Demonstrating Proof of Possession) | Supported |

## Development

```bash
composer install
composer test       # PHPUnit
composer analyse    # PHPStan
```

CI runs the test suite on PHP 8.2 to 8.5 with the highest resolvable
dependency versions, plus the lowest on PHP 8.2, PHPStan and `composer audit`.

## License

MIT License. See [LICENSE](LICENSE) for details.
