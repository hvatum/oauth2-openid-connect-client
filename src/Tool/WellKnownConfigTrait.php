<?php

declare(strict_types=1);

namespace Hvatum\OpenIDConnect\Client\Tool;

use League\OAuth2\Client\Provider\Exception\IdentityProviderException;
use Psr\SimpleCache\CacheInterface;

/**
 * Well-Known Configuration Discovery Trait
 *
 * Implements automatic endpoint discovery from OpenID Connect
 * well-known configuration endpoint with PSR-16 caching
 */
trait WellKnownConfigTrait
{
    /**
     * Cache TTL in seconds (24 hours)
     */
    protected int $wellKnownCacheTtl = 86400;

    /**
     * PSR-16 cache instance
     */
    protected ?CacheInterface $cache = null;

    protected ?string $wellKnownUrl = null;

    /**
     * Whether the loaded configuration came from the cache, and so may be
     * older than the provider's current metadata.
     */
    protected bool $wellKnownFromCache = false;

    /**
     * Load well-known configuration from endpoint
     *
     * @param string $wellKnownUrl
     * @param string $expectedIssuer Expected issuer for validation (OIDC Discovery §4.3)
     * @param bool $forceRefresh Skip the cache and fetch from the provider
     * @throws IdentityProviderException
     * @throws \InvalidArgumentException
     */
    protected function loadWellKnownConfiguration(
        string $wellKnownUrl,
        string $expectedIssuer,
        bool $forceRefresh = false
    ): void {
        // Enforce HTTPS for security - prevents MITM attacks on configuration discovery
        $scheme = parse_url($wellKnownUrl, PHP_URL_SCHEME);
        if ($scheme === false) {
            throw new \InvalidArgumentException('Well-known configuration URL is not a valid URL');
        }
        if ($scheme === null || strtolower($scheme) !== 'https') {
            throw new \InvalidArgumentException(
                'Well-known configuration URL must use HTTPS to prevent man-in-the-middle attacks'
            );
        }

        $this->wellKnownUrl = $wellKnownUrl;
        if (!$forceRefresh && $this->applyCachedWellKnownConfiguration($expectedIssuer)) {
            return;
        }

        // Fetch fresh configuration
        try {
            $request = $this->getRequest('GET', $wellKnownUrl);
            $response = $this->getHttpClient()->send($request);

            if ($response->getStatusCode() !== 200) {
                throw new IdentityProviderException(
                    "Failed to fetch well-known configuration: HTTP {$response->getStatusCode()}",
                    $response->getStatusCode(),
                    $response
                );
            }

            $body = (string)$response->getBody();
            $config = json_decode($body, true);

            if (!is_array($config)) {
                throw new IdentityProviderException(
                    'Invalid well-known configuration: not valid JSON',
                    0,
                    $response
                );
            }

            $this->validateWellKnownConfig($config, $expectedIssuer);
            $this->setEndpointsFromConfig($config);
            $this->wellKnownFromCache = false;

            // Cached only once fully applied, so a document this library
            // refuses never replaces a good cached copy.
            $this->cache?->set($this->wellKnownCacheKey($wellKnownUrl), $config, $this->wellKnownCacheTtl);

        } catch (IdentityProviderException $e) {
            throw $e;
        } catch (\Exception $e) {
            throw new IdentityProviderException(
                "Failed to fetch well-known configuration: " . $e->getMessage(),
                0,
                null
            );
        }
    }

    /**
     * Apply the cached configuration for the current well-known URL.
     *
     * @return bool False when nothing is cached
     * @throws IdentityProviderException When the cached configuration is invalid
     */
    protected function applyCachedWellKnownConfiguration(string $expectedIssuer): bool
    {
        if ($this->cache === null || $this->wellKnownUrl === null) {
            return false;
        }

        $cachedConfig = $this->cache->get($this->wellKnownCacheKey($this->wellKnownUrl));
        if (!is_array($cachedConfig)) {
            return false;
        }

        $this->validateWellKnownConfig($cachedConfig, $expectedIssuer);
        $this->setEndpointsFromConfig($cachedConfig);
        $this->wellKnownFromCache = true;

        return true;
    }

    protected function wellKnownCacheKey(string $wellKnownUrl): string
    {
        return 'wellknown_' . md5($wellKnownUrl);
    }

    /**
     * Validate well-known configuration has required fields and correct issuer
     *
     * @param array $config
     * @param string $expectedIssuer
     * @throws IdentityProviderException
     */
    protected function validateWellKnownConfig(array $config, string $expectedIssuer): void
    {
        $requiredFields = ['issuer', 'authorization_endpoint', 'token_endpoint'];
        foreach ($requiredFields as $field) {
            if (!isset($config[$field])) {
                throw new IdentityProviderException(
                    "Invalid well-known configuration: missing {$field}",
                    0,
                    null
                );
            }
        }

        // OIDC Discovery / RFC 8414: issuer identifier is an https URL.
        $this->assertHttpsUrl('issuer', $config['issuer']);

        // Endpoint URLs in discovery metadata must use HTTPS.
        $endpointFields = [
            'authorization_endpoint',
            'token_endpoint',
            'userinfo_endpoint',
            'jwks_uri',
            'pushed_authorization_request_endpoint',
            'revocation_endpoint',
            'end_session_endpoint',
        ];

        foreach ($endpointFields as $field) {
            if (isset($config[$field])) {
                $this->assertHttpsUrl($field, $config[$field]);
            }
        }

        // RP-Initiated Logout 1.0 §2.1 requires https (checked above) and
        // allows port, path and query. A fragment is not in that list, and
        // logout parameters appended after one would never reach the OP.
        if (isset($config['end_session_endpoint'])
            && parse_url($config['end_session_endpoint'], PHP_URL_FRAGMENT) !== null
        ) {
            throw new IdentityProviderException(
                'Invalid well-known configuration: end_session_endpoint must not contain a fragment',
                0,
                null
            );
        }

        // OIDC Discovery §4.3: issuer in response must match expected issuer
        if ($config['issuer'] !== $expectedIssuer) {
            throw new IdentityProviderException(
                sprintf(
                    'Issuer mismatch in discovery document: expected "%s", got "%s"',
                    $expectedIssuer,
                    $config['issuer']
                ),
                0,
                null
            );
        }
    }

    /**
     * Validate metadata URL is an HTTPS URL.
     *
     * @param string $field
     * @param mixed $value
     * @throws IdentityProviderException
     */
    protected function assertHttpsUrl(string $field, $value): void
    {
        if (!is_string($value)) {
            throw new IdentityProviderException(
                sprintf('Invalid well-known configuration: %s must be a string URL', $field),
                0,
                null
            );
        }

        $scheme = parse_url($value, PHP_URL_SCHEME);
        if ($scheme === false) {
            throw new IdentityProviderException(
                sprintf('Invalid well-known configuration: %s is not a valid URL', $field),
                0,
                null
            );
        }
        if ($scheme === null || strtolower($scheme) !== 'https') {
            throw new IdentityProviderException(
                sprintf('Invalid well-known configuration: %s must use https URL', $field),
                0,
                null
            );
        }
    }

    /**
     * Set endpoint URLs from configuration
     *
     * @param array $config
     */
    protected function setEndpointsFromConfig(array $config): void
    {
        // Resolve everything that can throw before assigning anything, so a
        // refused document leaves the previous configuration intact.
        $idTokenSigningAlgs = $this->getStringArrayMetadataOrDefault(
            $config,
            'id_token_signing_alg_values_supported',
            ['RS256']
        );
        $userinfoSigningAlgs = $this->getNullableStringArrayMetadata($config, 'userinfo_signing_alg_values_supported');
        $tokenEndpointAuthSigningAlgs = $this->getNullableStringArrayMetadata(
            $config,
            'token_endpoint_auth_signing_alg_values_supported'
        );
        $dpopSigningAlgs = $this->getNullableStringArrayMetadata($config, 'dpop_signing_alg_values_supported');
        $tokenEndpointAuthMethods = $this->getNullableStringArrayMetadata(
            $config,
            'token_endpoint_auth_methods_supported'
        );
        $codeChallengeMethods = $this->getNullableStringArrayMetadata($config, 'code_challenge_methods_supported');

        $this->authorizationUrl = $config['authorization_endpoint'];
        $this->tokenUrl = $config['token_endpoint'];
        $this->userInfoUrl = $config['userinfo_endpoint'] ?? null;
        $this->issuerUrl = $config['issuer'];
        $this->jwksUrl = $config['jwks_uri'] ?? null;
        $this->parUrl = $config['pushed_authorization_request_endpoint'] ?? null;
        $this->revocationUrl = $config['revocation_endpoint'] ?? null;
        $this->endSessionUrl = $config['end_session_endpoint'] ?? null;
        $this->issuerResponseParameterSupported = !empty($config['authorization_response_iss_parameter_supported']);
        $this->idTokenSigningAlgValuesSupported = $idTokenSigningAlgs;
        $this->userinfoSigningAlgValuesSupported = $userinfoSigningAlgs;
        $this->tokenEndpointAuthSigningAlgValuesSupported = $tokenEndpointAuthSigningAlgs;
        $this->dpopSigningAlgValuesSupported = $dpopSigningAlgs;
        $this->tokenEndpointAuthMethodsSupported = $tokenEndpointAuthMethods;
        $this->codeChallengeMethodsSupported = $codeChallengeMethods;
        $this->requirePushedAuthorizationRequests = !empty($config['require_pushed_authorization_requests']);
    }

    /**
     * @param array<string,mixed> $config
     * @param string $field
     * @param array<string> $default
     * @return array<string>
     * @throws IdentityProviderException
     */
    protected function getStringArrayMetadataOrDefault(array $config, string $field, array $default): array
    {
        if (!array_key_exists($field, $config) || $config[$field] === null) {
            return $default;
        }

        return $this->assertStringArrayMetadata($field, $config[$field]);
    }

    /**
     * @param array<string,mixed> $config
     * @param string $field
     * @return array<string>|null
     * @throws IdentityProviderException
     */
    protected function getNullableStringArrayMetadata(array $config, string $field): ?array
    {
        if (!array_key_exists($field, $config) || $config[$field] === null) {
            return null;
        }

        return $this->assertStringArrayMetadata($field, $config[$field]);
    }

    /**
     * @param string $field
     * @param mixed $value
     * @return array<string>
     * @throws IdentityProviderException
     */
    protected function assertStringArrayMetadata(string $field, $value): array
    {
        if (!is_array($value)) {
            throw new IdentityProviderException(
                sprintf('Invalid well-known configuration: %s must be an array of strings', $field),
                0,
                null
            );
        }

        foreach ($value as $item) {
            if (!is_string($item)) {
                throw new IdentityProviderException(
                    sprintf('Invalid well-known configuration: %s must be an array of strings', $field),
                    0,
                    null
                );
            }
        }

        return $value;
    }
}
