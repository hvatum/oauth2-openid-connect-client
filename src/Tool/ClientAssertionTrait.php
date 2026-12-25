<?php

declare(strict_types=1);

namespace Hvatum\OpenIDConnect\Client\Tool;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Signature\Algorithm\ES256;
use Jose\Component\Signature\Algorithm\ES384;
use Jose\Component\Signature\Algorithm\ES512;
use Jose\Component\Signature\Algorithm\PS256;
use Jose\Component\Signature\Algorithm\PS384;
use Jose\Component\Signature\Algorithm\PS512;
use Jose\Component\Signature\Algorithm\RS256;
use Jose\Component\Signature\Algorithm\RS384;
use Jose\Component\Signature\Algorithm\RS512;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\Serializer\CompactSerializer;

/**
 * Client Assertion Trait
 *
 * Implements private_key_jwt client authentication (RFC 7523)
 * Supports EC (ES256/384/512) and RSA (RS256/384/512, PS256/384/512) keys
 * Supports both PEM and JWK key formats
 *
 * Uses web-token/jwt-framework for JWT signing
 */
trait ClientAssertionTrait
{
    /**
     * Forbidden algorithms (insecure)
     * @var array<string>
     */
    protected static array $forbiddenAlgorithms = ['NONE', 'HS256', 'HS384', 'HS512'];

    /**
     * Supported algorithms for client assertions
     * @var array<string>
     */
    protected static array $allowedAlgorithms = [
        'ES256', 'ES384', 'ES512',
        'RS256', 'RS384', 'RS512',
        'PS256', 'PS384', 'PS512',
    ];

    /**
     * Default algorithm for non-EC key types when the key has no alg.
     * EC keys get theirs from $ecCurveToAlg instead.
     * @var array<string, string>
     */
    protected static array $ktyToAlg = [
        'RSA' => 'RS256',
    ];

    /**
     * Algorithms each non-EC key type can sign with (RFC 7518 §3.3, §3.5).
     * @var array<string, list<string>>
     */
    protected static array $ktyAlgorithms = [
        'RSA' => ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'],
    ];

    /**
     * The only ECDSA algorithm each curve can sign with (RFC 7518 §3.4).
     * @var array<string, string>
     */
    protected static array $ecCurveToAlg = [
        'P-256' => 'ES256',
        'P-384' => 'ES384',
        'P-521' => 'ES512',
    ];

    /**
     * Resolved raw private key material (PEM or JWK JSON). Populated by
     * initializeClientAssertion() whether the input was a filesystem path or
     * raw content.
     */
    protected ?string $clientAssertionPrivateKeyContent = null;

    /**
     * Key ID for client assertions
     */
    protected ?string $clientAssertionKeyId = null;

    /**
     * Cached JWK object
     */
    protected ?JWK $clientAssertionJwk = null;

    /**
     * Signing algorithm, set from the key when it is first loaded
     */
    protected string $clientAssertionAlgorithm = 'RS256';

    protected ?string $configuredClientAssertionAlgorithm = null;
    protected ?int $clientAssertionTtl = null;

    /**
     * Initialize client assertion with raw private key content.
     *
     * Callers pass already-loaded PEM or JWK content. The provider constructor
     * is responsible for reading filesystem paths via the `privateKeyPath`
     * option before reaching this method.
     *
     * @param string $privateKeyContent Raw PEM or JWK JSON content
     * @param string|null $keyId Key ID (kid) - if null, will be extracted from JWK
     */
    protected function initializeClientAssertion(string $privateKeyContent, ?string $keyId = null): void
    {
        $this->clientAssertionKeyId = $keyId;
        $this->clientAssertionPrivateKeyContent = $privateKeyContent;
    }

    /**
     * Check if client assertion is configured
     *
     * @return bool
     * @codeCoverageIgnore
     */
    protected function hasClientAssertion(): bool
    {
        return $this->clientAssertionPrivateKeyContent !== null;
    }

    /**
     * Authorization details to embed in client assertion JWT (RFC 9396 + profile-specific)
     */
    protected ?array $clientAuthorizationDetails = null;

    /**
     * Set authorization details for embedding in client assertion JWT.
     *
     * @param array|null $details
     * @codeCoverageIgnore
     */
    public function setClientAuthorizationDetails(?array $details): void
    {
        $this->clientAuthorizationDetails = $details;
    }

    /**
     * Create a client assertion JWT
     *
     * @param string $audience Audience claim value; the issuer identifier per
     *                         draft-ietf-oauth-rfc7523bis §4
     * @param int|null $expiresIn Lifetime in seconds (overrides the configured default)
     * @return string Signed JWT
     * @throws \RuntimeException
     */
    protected function createClientAssertion(string $audience, ?int $expiresIn = null): string
    {
        if (!$this->hasClientAssertion()) {
            throw new \RuntimeException('Client assertion not configured');
        }

        $expiresIn = $expiresIn ?? $this->clientAssertionTtl ?? static::CLIENT_ASSERTION_TTL;

        // Load JWK first (this detects the actual algorithm from the key)
        $jwk = $this->getClientAssertionJwk();

        // Validate algorithm against server's advertised list (if available)
        if ($this->tokenEndpointAuthSigningAlgValuesSupported !== null
            && !in_array($this->clientAssertionAlgorithm, $this->tokenEndpointAuthSigningAlgValuesSupported, true)
        ) {
            throw new \RuntimeException(
                sprintf(
                    'Client assertion algorithm "%s" is not supported by the authorization server. Supported: %s',
                    $this->clientAssertionAlgorithm,
                    implode(', ', $this->tokenEndpointAuthSigningAlgValuesSupported)
                )
            );
        }

        // Verify kid is available
        if ($this->clientAssertionKeyId === null) {
            throw new \RuntimeException(
                'Key ID (kid) not configured and not found in JWK file. ' .
                'Either provide keyId in configuration or use a JWK file with a kid property.'
            );
        }

        $now = time();

        // Build payload
        $payloadData = [
            'iss' => $this->clientId,
            'sub' => $this->clientId,
            'aud' => $audience,
            'jti' => bin2hex(random_bytes(16)),
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + $expiresIn,
        ];

        // Embed authorization_details in JWT when set by profile-specific extension hooks
        if ($this->clientAuthorizationDetails !== null) {
            $payloadData['authorization_details'] = $this->clientAuthorizationDetails;
        }

        try {
            $payload = json_encode($payloadData, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new \RuntimeException('Failed to JSON-encode the client assertion payload: ' . $e->getMessage(), 0, $e);
        }

        // Build header
        $header = [
            'alg' => $this->clientAssertionAlgorithm,
            'typ' => 'client-authentication+jwt',
            'kid' => $this->clientAssertionKeyId,
        ];

        // Create algorithm manager based on key type
        $algorithmManager = $this->createAlgorithmManager();

        // Build and sign the JWT
        $jwsBuilder = new JWSBuilder($algorithmManager);
        $jws = $jwsBuilder
            ->create()
            ->withPayload($payload)
            ->addSignature($jwk, $header)
            ->build();

        // Serialize to compact format
        $serializer = new CompactSerializer();
        return $serializer->serialize($jws, 0);
    }

    /**
     * Create algorithm manager based on configured algorithm
     *
     * @return AlgorithmManager
     */
    protected function createAlgorithmManager(): AlgorithmManager
    {
        $algorithms = [
            'ES256' => ES256::class, 'ES384' => ES384::class, 'ES512' => ES512::class,
            'RS256' => RS256::class, 'RS384' => RS384::class, 'RS512' => RS512::class,
            'PS256' => PS256::class, 'PS384' => PS384::class, 'PS512' => PS512::class,
        ];

        $alg = $this->clientAssertionAlgorithm;
        if (!isset($algorithms[$alg])) {
            throw new \RuntimeException("Unsupported algorithm: {$alg}");
        }

        return new AlgorithmManager([new $algorithms[$alg]()]);
    }

    /**
     * Get JWK for client assertion (loads and caches)
     *
     * @return JWK
     * @throws \RuntimeException
     */
    protected function getClientAssertionJwk(): JWK
    {
        if ($this->clientAssertionJwk !== null) {
            return $this->clientAssertionJwk;
        }

        if ($this->clientAssertionPrivateKeyContent === null) {
            throw new \RuntimeException(
                'Client assertion private key is not configured. '
                . 'Supply `privateKey` (raw PEM/JWK) or `privateKeyPath` (filesystem path) at construction.'
            );
        }

        $jwk = KeyMaterialParser::parseToJwk(
            $this->clientAssertionPrivateKeyContent,
            'Client assertion private key'
        );

        $this->clientAssertionJwk = $this->postProcessClientAssertionJwk($jwk);
        return $this->clientAssertionJwk;
    }

    /**
     * Apply client-assertion-specific bookkeeping to a freshly parsed JWK:
     * extract the kid (if not already configured), pick the signing algorithm,
     * and normalize the kty casing so the web-token signer accepts it.
     *
     * Works for any source format — PEM, DER, or JWK JSON — because the
     * parser hands us a JWK and we only inspect its fields here.
     *
     * @throws \RuntimeException for unsupported, forbidden, or missing alg/kty
     */
    private function postProcessClientAssertionJwk(#[\SensitiveParameter] JWK $jwk): JWK
    {
        if ($this->clientAssertionKeyId === null && $jwk->has('kid')) {
            $this->clientAssertionKeyId = $jwk->get('kid');
        }

        $kty = $jwk->get('kty');
        if (!is_string($kty)) {
            throw new \RuntimeException('Client assertion key has a non-string kty');
        }
        $kty = strtoupper($kty);

        if ($kty === 'EC') {
            $crv = $jwk->has('crv') ? $jwk->get('crv') : null;
            if (!is_string($crv)) {
                throw new \RuntimeException('EC key for client assertion has a missing or non-string crv');
            }
            $curveAlg = static::$ecCurveToAlg[$crv] ?? null;
            if ($curveAlg === null) {
                throw new \RuntimeException(sprintf(
                    "Unsupported EC curve '%s' for client assertion. Supported: %s",
                    $crv,
                    implode(', ', array_keys(static::$ecCurveToAlg))
                ));
            }
            $defaultAlg = $curveAlg;
            $keyAlgs = [$curveAlg];
        } elseif (isset(static::$ktyToAlg[$kty])) {
            $defaultAlg = static::$ktyToAlg[$kty];
            $keyAlgs = static::$ktyAlgorithms[$kty] ?? [$defaultAlg];
        } else {
            throw new \RuntimeException(
                "Unsupported key type '{$jwk->get('kty')}' for client assertion. "
                . 'Supported: ' . implode(', ', ['EC', ...array_keys(static::$ktyToAlg)])
            );
        }

        if ($this->configuredClientAssertionAlgorithm !== null) {
            if ($jwk->has('alg') && $jwk->get('alg') !== $this->configuredClientAssertionAlgorithm) {
                throw new \RuntimeException('clientAssertionAlgorithm conflicts with the JWK alg');
            }
            // Run configured algorithms through the same key/curve checks as JWK alg.
            $jwk = new JWK(['alg' => $this->configuredClientAssertionAlgorithm] + $jwk->all());
        }

        if (!$jwk->has('alg')) {
            $this->clientAssertionAlgorithm = $defaultAlg;
        } else {
            $alg = $jwk->get('alg');
            if (!is_string($alg)) {
                throw new \RuntimeException('Client assertion key has a non-string alg');
            }
            if (in_array(strtoupper($alg), static::$forbiddenAlgorithms, true)) {
                throw new \RuntimeException("Algorithm '{$alg}' is not allowed for client assertions");
            }
            // web-token compares the key's alg with the header's exactly, so a
            // differently cased alg would only fail later, when signing.
            if (!in_array($alg, static::$allowedAlgorithms, true)
                && in_array(strtoupper($alg), static::$allowedAlgorithms, true)
            ) {
                throw new \RuntimeException(sprintf(
                    "Algorithm '%s' must be written '%s'; alg values are case-sensitive (RFC 7517 §4.4)",
                    $alg,
                    strtoupper($alg)
                ));
            }
            if (!in_array($alg, static::$allowedAlgorithms, true)) {
                throw new \RuntimeException(
                    "Unsupported algorithm '{$alg}' for client assertion. "
                    . 'Allowed: ' . implode(', ', static::$allowedAlgorithms)
                );
            }
            // web-token signs with any ES algorithm on any curve, so without
            // this check a mismatch only shows up as a signature the OP rejects.
            if ($kty === 'EC' && $alg !== $defaultAlg) {
                throw new \RuntimeException(
                    "Algorithm '{$alg}' does not match the key's curve "
                    . "'{$jwk->get('crv')}', which signs with {$defaultAlg}"
                );
            }
            if (!in_array($alg, $keyAlgs, true)) {
                throw new \RuntimeException(sprintf(
                    "Algorithm '%s' cannot be used with key type '%s'. Use one of: %s",
                    $alg,
                    $kty,
                    implode(', ', $keyAlgs)
                ));
            }
            $this->clientAssertionAlgorithm = $alg;
        }

        if ($kty === 'RSA') {
            SigningKeyPolicy::requireRsaSize($jwk);
        }

        // web-token requires uppercase kty for signing; JWK JSON callers may
        // supply lowercase ('rsa', 'ec'), so normalize once here.
        $data = $jwk->all();
        if (isset($data['kty']) && $data['kty'] !== strtoupper($data['kty'])) {
            $data['kty'] = strtoupper($data['kty']);
            return new JWK($data);
        }

        return $jwk;
    }
}
