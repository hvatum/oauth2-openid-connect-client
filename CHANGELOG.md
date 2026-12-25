# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
While the major version is 0, breaking changes are released in minor versions.

Releases before 0.4.0 predate this file; see the git history for those.

## Unreleased

### Changed

- Allow `web-token/jwt-library` 5, which requires PHP 8.4.

## [0.8.1] - 2026-12-25

### Security

- Require `web-token/jwt-library` 4.3.1 or newer. Earlier versions have known
  security advisories.

## [0.8.0] - 2026-12-25

### Breaking

- The callback `iss` is now checked before the authorization code is
  exchanged (RFC 9207 §2.4). If the server advertises
  `authorization_response_iss_parameter_supported`, pass `iss` to
  `getAccessToken()`, or call `setCallbackIssuer()` before it. Set
  `enforceIssuerIdentification` to `false` to allow a missing `iss`.
- RSA keys used to sign client assertions and DPoP proofs must be at least
  2048 bits (RFC 7518 §3.3 and §3.5).
- An explicit DPoP public key must match the private key (RFC 9449 §4.3).
  If it is a JWK with an `alg` (RFC 7517 §4.4), that must be the selected
  proof algorithm.
- Each `resource` value, single or in a list, must be an absolute URI
  without a fragment (RFC 8707 §2).

### Added

- Per-provider `clientAssertionTtl` and `clientAssertionAlgorithm` options
  for private_key_jwt (RFC 7523 §3). The existing lifetime and key
  defaults remain in effect when the options are omitted.
- Opt-in RSA-PSS proofs with `dpopAlgorithm`: PS256, PS384 or PS512
  (RFC 7518 §3.5). ES256 remains the default.
- Lists of resource indicators are encoded as repeated `resource`
  parameters in authorization, PAR and token requests (RFC 8707 §2).

### Changed

- The JWK in DPoP headers contains only the public key parameters
  (RFC 9449 §4.2).
- Invalid JSON payloads stop proof and assertion creation instead of
  proceeding to signing.
- Mark key parsing inputs and provider options as sensitive in PHP stack
  traces. Key parse errors no longer chain the underlying exception, whose
  trace can contain the key.
- Exceptions for issuer mismatches and non-JSON responses no longer include
  the issuer values or response text.

## [0.7.2] - 2026-12-17

### Changed

- `loadWellKnownConfiguration()` takes a third parameter, `bool
  $forceRefresh = false`. A subclass that overrides it must add the
  parameter.

### Fixed

- An ID token or signed userinfo response whose `alg` is missing from the
  cached discovery document now triggers a discovery refetch before it is
  rejected, so a provider changing its signing algorithm no longer breaks
  logins until the cache expires. The JWKS is fetched again with it, in
  case the provider kept the key and changed only its `alg`. The refetch
  happens only when the document came from the cache and the library can
  verify the `alg`. It is rate-limited to one per
  `WELL_KNOWN_FORCED_REFRESH_COOLDOWN` (60 s) per cache, so per node with
  the default filesystem cache; requests arriving at the same instant may
  each refetch once. Inside that window a request reloads the copy another
  request has just refetched. No refetch happens when the cache cannot
  store the rate-limit marker, and cache backend errors during the refresh
  reject the token as before. The allowed algorithms still come only from
  discovery.
- A discovery document with malformed metadata, such as an algorithm list
  that is not an array of strings, is no longer cached and no longer
  leaves the provider partly updated. It used to be cached before it was
  checked, so every later request failed until the cache expired.

## [0.7.1] - 2026-12-02

### Fixed

- Client assertions with an EC key now sign with the algorithm its curve
  requires (RFC 7518 §3.4): ES384 for P-384 and ES512 for P-521. Such keys
  without an `alg` used to be signed as ES256, which the OP rejects.
- An EC JWK whose `alg` does not match its curve, or whose curve is missing
  or not P-256, P-384 or P-521, is now refused with a clear error when the
  key is first used.
- A client assertion key whose `alg` does not fit its key type (such as an
  RSA key with `ES256`), whose `alg` is not in upper case (`rs256`), or
  whose `alg` or `kty` is not a string, is now refused with a clear error
  instead of failing inside the signer or with a `TypeError`.

## [0.7.0] - 2026-12-02

### Breaking

- Discovery rejects an `end_session_endpoint` that is not an https URL
  (RP-Initiated Logout 1.0 §2.1, as for the other endpoints) or that
  contains a fragment, which §2.1 does not list and which would swallow the
  logout parameters. A discovery document that loaded before can now fail.

### Added

- `getEndSessionUrl()` builds the RP-initiated logout URL (OpenID Connect
  RP-Initiated Logout 1.0 §2) with `id_token_hint`, `client_id`,
  `post_logout_redirect_uri`, `state` and any extra parameters, or returns
  `null` when the OP has no `end_session_endpoint`.

## [0.6.0] - 2026-11-02

### Breaking

- Guzzle 6 is no longer accepted; the constraint is now
  `guzzlehttp/guzzle ^7.4.5 || ^8.0`.
- `getAccessToken()` throws `UnexpectedValueException` if an overridden
  `createAccessToken()` returns anything but `League\OAuth2\Client\Token\AccessToken`.
  That was already the documented return type, and League's
  `getResourceOwner()` requires it, but the mismatch used to pass silently.
- `PARTrait` declares `hasClientAssertion()`, `createClientAssertion()` and
  `getClientAssertionAudience()` as abstract, so a provider composing it must
  also use `ClientAssertionTrait` and define the audience method. Previously
  the trait probed for them at call time and fell back to the issuer URL.

### Changed

- Guzzle 8 is now allowed. Userinfo error handling no longer relies on
  `RequestException::hasResponse()`, which Guzzle 8 removed.
- Userinfo transport failures (connection, DNS, timeout) are now wrapped in
  `IdentityProviderException` like response errors, instead of escaping as
  raw Guzzle exceptions.
- Development: PHPUnit 10.5 through 13 (PHPUnit 9 dropped), PHPStan at
  level 5, and GitHub Actions CI across PHP 8.2 to 8.5.

## [0.5.0] - 2026-08-08

### Added

- Signed JWT userinfo responses (OIDC Core §5.3.2, content-type
  `application/jwt`) are now verified against the provider JWKS and fully
  validated (`iss`/`aud`/`sub` required, time claims when present, `azp`
  screening) before their claims are merged into the resource owner. JWT
  envelope and ID-token transport claims are stripped from the merge, and
  encrypted (JWE) responses are rejected. Accepted algorithms follow
  `userinfo_signing_alg_values_supported`, falling back to the id_token
  algorithms; override `getUserinfoSigningAlgValuesSupported()` for
  servers that sign with unadvertised algorithms. Plain JSON userinfo
  behavior is unchanged.

### Changed

- **BREAKING:** An `azp` claim not naming this client is now rejected on
  all validated JWTs; previously `azp` was only checked on multi-audience
  ID tokens. Deployments where a foreign `azp` is legitimate (e.g.
  Google-style hybrid app flows) can allow additional presenters via the
  `allowedAuthorizedParties` option or the `isAcceptedAuthorizedParty()`
  hook — single-audience JWTs only; multi-audience ID tokens always
  require `azp` to name this client. Some validation error message texts
  changed.

- **BREAKING:** The `client_assertion` `aud` claim now defaults to the
  issuer identifier instead of the token endpoint URL, for token and PAR
  requests, per
  [draft-ietf-oauth-rfc7523bis](https://datatracker.ietf.org/doc/draft-ietf-oauth-rfc7523bis/)
  (which forbids the token endpoint URL as audience). For servers still
  expecting the legacy value, override `getClientAssertionAudience()` to
  return `$this->tokenUrl`; overrides that already return the issuer can
  be removed.

### Fixed

- Userinfo failures now consistently throw `IdentityProviderException`
  (previously `UnexpectedValueException` or raw transport exceptions could
  leak). Error details are surfaced from JSON and form-encoded bodies and
  from the RFC 6750 `WWW-Authenticate` header.
- A 2xx userinfo body containing an `error` claim is no longer treated as
  an error response.
- **BREAKING** for subclasses: userinfo errors dispatch through the new
  `throwOnResponseError()` hook; `checkResponse()` overrides no longer see
  userinfo responses.
- Non-string `error`/`error_description` values no longer cause a
  `TypeError`.
- Userinfo responses no longer update the stored DPoP nonce (RFC 9449 §9).
- A userinfo body containing an `id_token` member can no longer replace
  the validated ID token from the token response.
- Malformed constructor options (`jwksCacheTtl`, `wellKnownCacheTtl`,
  `enforceIssuerIdentification`, `allowedAuthorizedParties`) now always
  throw `InvalidArgumentException` before any network I/O; non-coercible
  values previously surfaced as a `TypeError` from inside the base class.
- Userinfo claim stripping is now uniform across content types: JWT
  envelope claims and protocol artifacts (`nonce`, `azp`, `at_hash`,
  `c_hash`) never reach the resource owner, while auth-context claims
  (`auth_time`, `acr`, `amr`) provided by the userinfo endpoint are now
  kept — previously signed responses dropped them.
- The forced JWKS refresh after a signature failure with an already-known
  `kid` is rate-limited (at most one per 60s); an unknown `kid` — the key
  rotation signal — always refreshes. Parsed key sets, claim checkers and
  verifiers are reused across validations in the same request.
