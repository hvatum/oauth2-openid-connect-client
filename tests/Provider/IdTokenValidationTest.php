<?php

declare(strict_types=1);

namespace Hvatum\OpenIDConnect\Client\Test\Provider;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Hvatum\OpenIDConnect\Client\Test\NoRefetchCooldownTestProvider;
use Hvatum\OpenIDConnect\Client\Test\ScriptedCache;
use Hvatum\OpenIDConnect\Client\Test\TestHelper;
use Hvatum\OpenIDConnect\Client\Test\TestProvider;

final class IdTokenValidationTest extends TestCase
{
    public function testRejectsMismatchingNonce(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'aud' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
            'nonce' => 'expected',
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $provider->setNonce('different');

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $provider->validateIdToken($idToken);
    }

    public function testAcceptsSubClaimWithZeroValue(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => '0',
            'aud' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
            'nonce' => 'n-1',
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $provider->setNonce('n-1');

        $result = $provider->validateIdToken($idToken);
        self::assertSame('0', $result['sub']);
    }

    public function testRejectsMissingSubClaim(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'aud' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
            'nonce' => 'n-1',
            // deliberately omitting 'sub'
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $provider->setNonce('n-1');

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage('sub');
        $provider->validateIdToken($idToken);
    }

    public function testRejectsMissingIssWhenAsAdvertisesSupport(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
            'nonce' => 'n-1',
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse([
                'authorization_response_iss_parameter_supported' => true,
            ]),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $provider->setNonce('n-1');
        // Do NOT set callbackIssuer — simulating missing iss in callback

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage('missing the iss parameter');
        $provider->validateIdToken($idToken);
    }

    public function testAllowsMissingIssWhenAsDoesNotAdvertiseSupport(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
            'nonce' => 'n-1',
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),  // no iss param support flag
            TestHelper::jwksResponse($jwk),
        ], $history);

        $provider->setNonce('n-1');
        // No callbackIssuer set — should be fine since AS doesn't advertise support

        $result = $provider->validateIdToken($idToken);
        self::assertSame('user-1', $result['sub']);
    }

    public function testAllowsMissingIssWhenEnforcementDisabled(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
            'nonce' => 'n-1',
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse([
                'authorization_response_iss_parameter_supported' => true,
            ]),
            TestHelper::jwksResponse($jwk),
        ], $history, [
            'enforceIssuerIdentification' => false,
        ]);

        $provider->setNonce('n-1');
        // No callbackIssuer set but enforcement is disabled

        $result = $provider->validateIdToken($idToken);
        self::assertSame('user-1', $result['sub']);
    }

    public function testRejectsIdTokenMissingNonceWhenNonceWasSent(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        // Token WITHOUT nonce — but nonce was sent in auth request
        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
            // deliberately omitting 'nonce'
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $provider->setNonce('expected-nonce');

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage('nonce');
        $provider->validateIdToken($idToken);
    }

    public function testAcceptsIdTokenWithoutNonceWhenNoneWasSent(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        // Token without nonce — no nonce was sent in auth request either
        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history);

        // Do NOT set nonce — validates without nonce requirement
        $result = $provider->validateIdToken($idToken);
        self::assertSame('user-1', $result['sub']);
    }

    public function testRejectsMissingMandatoryClaims(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        // Token missing 'exp' — should be rejected by mandatory claims check
        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'iat' => time(),
            'nonce' => 'n-1',
            // deliberately omitting 'exp'
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $provider->setNonce('n-1');

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage('exp');
        $provider->validateIdToken($idToken);
    }

    public function testValidatesSignatureAndClaims(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-456',
            'aud' => ['client-123'],
            'exp' => time() + 3600,
            'iat' => time(),
            'nonce' => 'n-1',
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $provider->setNonce('n-1');

        $result = $provider->validateIdToken($idToken);

        self::assertSame('https://idp.test', $result['iss']);
        self::assertSame('client-123', $result['aud'][0]);
        self::assertSame('n-1', $result['nonce']);
    }

    // --- Security tests ---

    public function testRejectsWrongSignature(): void
    {
        // Sign with key A, provide key B in JWKS
        [$privateA, , ] = TestHelper::generateEcKeyPair();
        [, , $jwkB] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
            'nonce' => 'n-1',
        ], $privateA, $jwkB['kid']);

        $history = [];
        // Two JWKS responses: first attempt fails, retry with fresh JWKS also fails
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwkB),
            TestHelper::jwksResponse($jwkB),
        ], $history);

        $provider->setNonce('n-1');

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage('Signature verification failed');
        $provider->validateIdToken($idToken);
    }

    public function testRejectsExpiredIdToken(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'exp' => time() - 3600, // expired 1 hour ago
            'iat' => time() - 7200,
            'nonce' => 'n-1',
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $provider->setNonce('n-1');

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage('exp');
        $provider->validateIdToken($idToken);
    }

    public function testRejectsWrongIssuer(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://evil.example.com',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
            'nonce' => 'n-1',
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $provider->setNonce('n-1');

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage('iss');
        $provider->validateIdToken($idToken);
    }

    public function testRejectsWrongAudience(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'wrong-client',
            'exp' => time() + 3600,
            'iat' => time(),
            'nonce' => 'n-1',
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $provider->setNonce('n-1');

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage('aud');
        $provider->validateIdToken($idToken);
    }

    public function testRejectsAlgorithmNone(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::buildRawJwt(
            ['alg' => 'none', 'typ' => 'JWT', 'kid' => $jwk['kid']],
            [
                'iss' => 'https://idp.test',
                'sub' => 'user-1',
                'aud' => 'client-123',
                'exp' => time() + 3600,
                'iat' => time(),
            ]
        );

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage('Invalid ID token algorithm');
        $provider->validateIdToken($idToken);
    }

    public function testRejectsHmacAlgorithm(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::buildRawJwt(
            ['alg' => 'HS256', 'typ' => 'JWT', 'kid' => $jwk['kid']],
            [
                'iss' => 'https://idp.test',
                'sub' => 'user-1',
                'aud' => 'client-123',
                'exp' => time() + 3600,
                'iat' => time(),
            ]
        );

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage('Invalid ID token algorithm');
        $provider->validateIdToken($idToken);
    }

    public function testRejectsCallbackIssuerMismatch(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
            'nonce' => 'n-1',
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $provider->setNonce('n-1');
        $provider->setCallbackIssuer('https://evil.example.com');

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage('Issuer mismatch');
        $provider->validateIdToken($idToken);
    }

    public function testMultipleAudiencesWithCorrectAzp(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => ['client-123', 'other-client'],
            'azp' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
            'nonce' => 'n-1',
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $provider->setNonce('n-1');

        $result = $provider->validateIdToken($idToken);
        self::assertSame('user-1', $result['sub']);
        self::assertSame('client-123', $result['azp']);
    }

    public function testMultipleAudiencesWithWrongAzp(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => ['client-123', 'other-client'],
            'azp' => 'other-client',
            'exp' => time() + 3600,
            'iat' => time(),
            'nonce' => 'n-1',
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $provider->setNonce('n-1');

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage('azp');
        $provider->validateIdToken($idToken);
    }

    public function testSingleAudienceWithForeignAzpRejected(): void
    {
        // OIDC Core §3.1.3.7 #5: a present azp naming another client is
        // rejected regardless of audience count
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'azp' => 'other-client',
            'exp' => time() + 3600,
            'iat' => time(),
            'nonce' => 'n-1',
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::basicProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $provider->setNonce('n-1');

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage('ID token azp mismatch');
        $provider->validateIdToken($idToken);
    }

    public function testAllowedAuthorizedPartiesOptionAcceptsForeignAzp(): void
    {
        // Google-style hybrid flow: aud names this client, azp names the
        // native app, allow-listed via the constructor option.
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'azp' => 'trusted-native-app',
            'exp' => time() + 3600,
            'iat' => time(),
            'nonce' => 'n-1',
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::basicProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history, ['allowedAuthorizedParties' => ['trusted-native-app']]);

        $provider->setNonce('n-1');

        $result = $provider->validateIdToken($idToken);
        self::assertSame('user-1', $result['sub']);
        self::assertSame('trusted-native-app', $result['azp']);
    }

    public function testSubclassHookCanAcceptForeignAzp(): void
    {
        // isAcceptedAuthorizedParty() is overridable for policies a static
        // allow-list cannot express
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'azp' => 'hook-accepted-app',
            'exp' => time() + 3600,
            'iat' => time(),
            'nonce' => 'n-1',
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::basicProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history, [], \Hvatum\OpenIDConnect\Client\Test\AzpAllowListTestProvider::class);

        $provider->setNonce('n-1');

        $result = $provider->validateIdToken($idToken);
        self::assertSame('user-1', $result['sub']);
    }

    #[DataProvider('malformedAllowedAuthorizedPartiesProvider')]
    public function testMalformedAllowedAuthorizedPartiesOptionRejected($value): void
    {
        $history = [];

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('allowedAuthorizedParties');
        TestHelper::basicProvider([
            TestHelper::wellKnownResponse(),
        ], $history, ['allowedAuthorizedParties' => $value]);
    }

    public static function malformedAllowedAuthorizedPartiesProvider(): array
    {
        return [
            'not an array' => ['not-an-array'],
            'non-string element' => [['ok', 123]],
            'empty-string element (explode of empty env var)' => [['']],
        ];
    }

    public function testAllowListedAzpDoesNotSatisfyMultiAudienceRule(): void
    {
        // An allow-listed presenter is trusted with tokens minted solely for
        // this client; a multi-audience token minted for the presenter itself
        // must still name this client as the authorized party.
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => ['client-123', 'trusted-native-app'],
            'azp' => 'trusted-native-app',
            'exp' => time() + 3600,
            'iat' => time(),
            'nonce' => 'n-1',
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::basicProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history, ['allowedAuthorizedParties' => ['trusted-native-app']]);

        $provider->setNonce('n-1');

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage('azp must name this client');
        $provider->validateIdToken($idToken);
    }

    public function testMultipleAudiencesWithMissingAzp(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => ['client-123', 'other-client'],
            // deliberately omitting 'azp'
            'exp' => time() + 3600,
            'iat' => time(),
            'nonce' => 'n-1',
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $provider->setNonce('n-1');

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage('azp');
        $provider->validateIdToken($idToken);
    }

    // ── id_token_signing_alg_values_supported tests ──

    public function testIdTokenAcceptedWhenAlgInServerList(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse([
                'id_token_signing_alg_values_supported' => ['ES256', 'RS256'],
            ]),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $result = $provider->validateIdToken($idToken);
        self::assertSame('user-1', $result['sub']);
    }

    public function testIdTokenAcceptedWhenServerAdvertisesAllThree(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-2',
            'aud' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse([
                'id_token_signing_alg_values_supported' => ['ES256', 'RS256', 'PS256'],
            ]),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $result = $provider->validateIdToken($idToken);
        self::assertSame('user-2', $result['sub']);
    }

    public function testIdTokenRejectedWhenAlgNotInServerList(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        // Token is signed with ES256, but server only allows RS256
        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse([
                'id_token_signing_alg_values_supported' => ['RS256'],
            ]),
            TestHelper::jwksResponse($jwk),
        ], $history);

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage("Invalid ID token algorithm: 'ES256'");
        $provider->validateIdToken($idToken);
    }

    public function testIdTokenRejectsWhenNoMutualAlgorithms(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
        ], $private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse([
                'id_token_signing_alg_values_supported' => ['EdDSA'],
            ]),
        ], $history);

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage('No mutually supported ID token signing algorithms');
        $provider->validateIdToken($idToken);
    }

    public function testIdTokenDefaultsToRS256WhenFieldMissing(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        // Token signed with ES256, but discovery omits the field → default is ['RS256']
        $idToken = TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
        ], $private, $jwk['kid']);

        $history = [];
        // Explicitly remove the field to test the default
        $wellKnown = TestHelper::wellKnownResponse([
            'id_token_signing_alg_values_supported' => null,
        ]);
        // array_merge with null won't remove the key, so rebuild without it
        $body = json_decode((string) $wellKnown->getBody(), true);
        unset($body['id_token_signing_alg_values_supported']);
        $wellKnown = new \GuzzleHttp\Psr7\Response(
            200,
            ['Content-Type' => 'application/json'],
            json_encode($body)
        );

        $provider = TestHelper::fullProvider([$wellKnown], $history);

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage("Invalid ID token algorithm: 'ES256'");
        $provider->validateIdToken($idToken);
    }

    // ── stale cached discovery ──
    //
    // Each test that expects no refetch queues a discovery response that
    // would make the token valid, so a refetch that should not happen fails
    // the test instead of failing silently on an empty mock queue.

    private const STALE_CACHE_PREFIX = '/oauth2-oidc-stale-';

    /** @var list<string> */
    private array $cacheDirs = [];

    protected function tearDown(): void
    {
        foreach ($this->cacheDirs as $dir) {
            array_map('unlink', glob($dir . '/*') ?: []);
            @rmdir($dir);
        }
        $this->cacheDirs = [];
    }

    /**
     * A cache directory holding a discovery document that lists only
     * RS256, as a node holds it from before the provider changed algorithm.
     */
    private function staleCacheDir(): string
    {
        $cacheDir = sys_get_temp_dir() . self::STALE_CACHE_PREFIX . uniqid();
        $this->cacheDirs[] = $cacheDir;

        $history = [];
        TestHelper::basicProvider([
            TestHelper::wellKnownResponse(['id_token_signing_alg_values_supported' => ['RS256']]),
        ], $history, ['cacheDir' => $cacheDir]);

        return $cacheDir;
    }

    private static function es256Discovery(array $overrides = []): \GuzzleHttp\Psr7\Response
    {
        return TestHelper::wellKnownResponse(array_merge(
            ['id_token_signing_alg_values_supported' => ['ES256']],
            $overrides
        ));
    }

    private function es256IdToken(string $private, string $kid): string
    {
        return TestHelper::signIdToken([
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
        ], $private, $kid);
    }

    private function providerWithCache(array $responses, array &$history, \Psr\SimpleCache\CacheInterface $cache): TestProvider
    {
        return new TestProvider([
            'clientId' => 'client-123',
            'clientSecret' => 'secret',
            'redirectUri' => 'https://app.example/callback',
            'issuer' => 'https://idp.test',
        ], [
            'httpClient' => TestHelper::httpClient($responses, $history),
            'requestFactory' => new \League\OAuth2\Client\Tool\RequestFactory(),
            'cache' => $cache,
        ]);
    }

    private static function assertRejectsAlg(TestProvider $provider, string $idToken, string $alg): void
    {
        try {
            $provider->validateIdToken($idToken);
            self::fail("Expected the {$alg} token to be rejected");
        } catch (\League\OAuth2\Client\Provider\Exception\IdentityProviderException $e) {
            self::assertStringContainsString("Invalid ID token algorithm: '{$alg}'", $e->getMessage());
        }
    }

    private static function path(array $entry): string
    {
        return $entry['request']->getUri()->getPath();
    }

    public function testRefetchesCachedDiscoveryWhenAlgNotListed(): void
    {
        $cacheDir = $this->staleCacheDir();
        [$private, , $jwk] = TestHelper::generateEcKeyPair();
        $idToken = $this->es256IdToken($private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::basicProvider([
            self::es256Discovery(),
            TestHelper::jwksResponse($jwk),
        ], $history, ['cacheDir' => $cacheDir]);

        self::assertSame('user-1', $provider->validateIdToken($idToken)['sub']);
        self::assertSame(
            ['/.well-known/openid-configuration', '/oauth2/jwks'],
            array_map(self::path(...), $history)
        );

        // The fresh document was written back: the next request needs no fetch.
        $next = [];
        $provider = TestHelper::basicProvider([], $next, ['cacheDir' => $cacheDir]);
        self::assertSame('user-1', $provider->validateIdToken($idToken)['sub']);
        self::assertCount(0, $next);
    }

    public function testRejectsWhenRefetchedDiscoveryStillOmitsAlg(): void
    {
        $cacheDir = $this->staleCacheDir();
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $history = [];
        $provider = TestHelper::basicProvider([
            TestHelper::wellKnownResponse(['id_token_signing_alg_values_supported' => ['RS256']]),
            TestHelper::jwksResponse($jwk),
        ], $history, ['cacheDir' => $cacheDir]);

        self::assertRejectsAlg($provider, $this->es256IdToken($private, $jwk['kid']), 'ES256');
        self::assertCount(1, $history);
    }

    public function testDiscoveryFetchedFreshIsNotRefetched(): void
    {
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $history = [];
        $provider = TestHelper::basicProvider([
            TestHelper::wellKnownResponse(['id_token_signing_alg_values_supported' => ['RS256']]),
            self::es256Discovery(),
            TestHelper::jwksResponse($jwk),
        ], $history, ['cacheDir' => $this->cacheDirs[] = sys_get_temp_dir() . self::STALE_CACHE_PREFIX . uniqid()]);

        self::assertRejectsAlg($provider, $this->es256IdToken($private, $jwk['kid']), 'ES256');
        self::assertCount(1, $history);
    }

    public function testOneProviderRefetchesOnlyOnceEvenWithoutCooldown(): void
    {
        $cacheDir = $this->staleCacheDir();
        [$private, , $jwk] = TestHelper::generateEcKeyPair();
        $idToken = $this->es256IdToken($private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::basicProvider([
            TestHelper::wellKnownResponse(['id_token_signing_alg_values_supported' => ['RS256']]),
            self::es256Discovery(),
            TestHelper::jwksResponse($jwk),
        ], $history, ['cacheDir' => $cacheDir], NoRefetchCooldownTestProvider::class);

        self::assertRejectsAlg($provider, $idToken, 'ES256');
        self::assertRejectsAlg($provider, $idToken, 'ES256');
        self::assertCount(1, $history);
    }

    public function testDiscoveryRefetchIsRateLimitedAcrossRequests(): void
    {
        $cacheDir = $this->staleCacheDir();
        [$private, , $jwk] = TestHelper::generateEcKeyPair();
        $idToken = $this->es256IdToken($private, $jwk['kid']);

        $first = [];
        $provider = TestHelper::basicProvider([
            TestHelper::wellKnownResponse(['id_token_signing_alg_values_supported' => ['RS256']]),
        ], $first, ['cacheDir' => $cacheDir]);
        self::assertRejectsAlg($provider, $idToken, 'ES256');
        self::assertCount(1, $first);

        $second = [];
        $provider = TestHelper::basicProvider([
            self::es256Discovery(),
            TestHelper::jwksResponse($jwk),
        ], $second, ['cacheDir' => $cacheDir]);
        self::assertRejectsAlg($provider, $idToken, 'ES256');
        self::assertCount(0, $second);
    }

    public function testRequestInFlightPicksUpDiscoveryRefetchedByAnother(): void
    {
        $cacheDir = $this->staleCacheDir();
        [$private, , $jwk] = TestHelper::generateEcKeyPair();
        $idToken = $this->es256IdToken($private, $jwk['kid']);

        // Constructed from the stale copy before the other request refetches.
        $inFlight = [];
        $slow = TestHelper::basicProvider([
            self::es256Discovery(),
            TestHelper::jwksResponse($jwk),
        ], $inFlight, ['cacheDir' => $cacheDir]);

        $other = [];
        $fast = TestHelper::basicProvider([
            self::es256Discovery(),
            TestHelper::jwksResponse($jwk),
        ], $other, ['cacheDir' => $cacheDir]);
        self::assertSame('user-1', $fast->validateIdToken($idToken)['sub']);

        self::assertSame('user-1', $slow->validateIdToken($idToken)['sub']);
        self::assertCount(0, $inFlight);
    }

    public function testUnverifiableAlgNeverTriggersRefetch(): void
    {
        $cacheDir = $this->staleCacheDir();

        $history = [];
        $provider = TestHelper::basicProvider([
            TestHelper::wellKnownResponse(['id_token_signing_alg_values_supported' => ['RS256', 'HS256']]),
        ], $history, ['cacheDir' => $cacheDir]);
        $idToken = TestHelper::buildRawJwt(['alg' => 'HS256', 'typ' => 'JWT'], [
            'iss' => 'https://idp.test',
            'sub' => 'user-1',
            'aud' => 'client-123',
            'exp' => time() + 3600,
            'iat' => time(),
        ]);

        self::assertRejectsAlg($provider, $idToken, 'HS256');
        self::assertCount(0, $history);
    }

    public function testFailedRefetchKeepsStateAndStillCountsTowardsCooldown(): void
    {
        $cacheDir = $this->staleCacheDir();
        [$private, , $jwk] = TestHelper::generateEcKeyPair();
        $idToken = $this->es256IdToken($private, $jwk['kid']);

        $history = [];
        $provider = TestHelper::basicProvider([
            new \GuzzleHttp\Psr7\Response(500),
        ], $history, ['cacheDir' => $cacheDir]);
        self::assertRejectsAlg($provider, $idToken, 'ES256');
        self::assertCount(1, $history);

        $next = [];
        $provider = TestHelper::basicProvider([
            self::es256Discovery(),
            TestHelper::jwksResponse($jwk),
        ], $next, ['cacheDir' => $cacheDir]);
        self::assertRejectsAlg($provider, $idToken, 'ES256');
        self::assertCount(0, $next);
    }

    public function testRefusedRefetchedDocumentChangesNothingAndIsNotCached(): void
    {
        $cacheDir = $this->staleCacheDir();
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $history = [];
        $provider = TestHelper::basicProvider([
            self::es256Discovery([
                'token_endpoint' => 'https://idp.test/oauth2/new-token',
                'userinfo_signing_alg_values_supported' => 'ES256',
            ]),
        ], $history, ['cacheDir' => $cacheDir]);

        self::assertRejectsAlg($provider, $this->es256IdToken($private, $jwk['kid']), 'ES256');
        self::assertCount(1, $history);
        self::assertSame('https://idp.test/oauth2/token', $provider->getBaseAccessTokenUrl([]));

        // The stale but valid copy is still what the next request loads.
        $next = [];
        $provider = TestHelper::basicProvider([], $next, ['cacheDir' => $cacheDir]);
        self::assertSame('https://idp.test/oauth2/token', $provider->getBaseAccessTokenUrl([]));
    }

    public function testJwksIsRefetchedAfterDiscoveryRefetch(): void
    {
        $cacheDir = $this->staleCacheDir();
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        // Same kid as the live key, still labelled with the old algorithm,
        // and the JWKS refresh cooldown already used up.
        $jwksUrl = 'https://idp.test/oauth2/jwks';
        $cache = new \Hvatum\OpenIDConnect\Client\Cache\FilesystemCache($cacheDir);
        $cache->set('jwks_' . md5($jwksUrl), ['keys' => [['alg' => 'RS256'] + $jwk]], 3600);
        $cache->set('jwks_forced_refresh_' . md5($jwksUrl), time(), 60);

        $history = [];
        $provider = TestHelper::basicProvider([
            self::es256Discovery(),
            TestHelper::jwksResponse($jwk),
        ], $history, ['cacheDir' => $cacheDir]);

        self::assertSame('user-1', $provider->validateIdToken($this->es256IdToken($private, $jwk['kid']))['sub']);
        self::assertCount(2, $history);
    }

    public function testRefetchedDiscoveryWithoutJwksUriFailsClearly(): void
    {
        $cacheDir = $this->staleCacheDir();
        [$private, , $jwk] = TestHelper::generateEcKeyPair();

        $history = [];
        $provider = TestHelper::basicProvider([
            self::es256Discovery(['jwks_uri' => null]),
        ], $history, ['cacheDir' => $cacheDir]);

        $this->expectException(\League\OAuth2\Client\Provider\Exception\IdentityProviderException::class);
        $this->expectExceptionMessage('JWKS URL not available for ID token validation');
        $provider->validateIdToken($this->es256IdToken($private, $jwk['kid']));
    }

    public function testNoRefetchWhenCooldownMarkerCannotBeStored(): void
    {
        $cacheDir = $this->staleCacheDir();
        [$private, , $jwk] = TestHelper::generateEcKeyPair();
        $cache = new ScriptedCache(
            new \Hvatum\OpenIDConnect\Client\Cache\FilesystemCache($cacheDir),
            failWrites: true
        );

        $history = [];
        $provider = $this->providerWithCache([
            self::es256Discovery(),
            TestHelper::jwksResponse($jwk),
        ], $history, $cache);

        self::assertRejectsAlg($provider, $this->es256IdToken($private, $jwk['kid']), 'ES256');
        self::assertCount(0, $history);
    }

    public function testCacheBackendErrorDuringRefreshRejectsAsUsual(): void
    {
        $cacheDir = $this->staleCacheDir();
        [$private, , $jwk] = TestHelper::generateEcKeyPair();
        $cache = new ScriptedCache(
            new \Hvatum\OpenIDConnect\Client\Cache\FilesystemCache($cacheDir),
            throwForPrefix: 'wellknown_forced_refresh_'
        );

        $history = [];
        $provider = $this->providerWithCache([
            self::es256Discovery(),
            TestHelper::jwksResponse($jwk),
        ], $history, $cache);

        self::assertRejectsAlg($provider, $this->es256IdToken($private, $jwk['kid']), 'ES256');
        self::assertCount(0, $history);
    }
}
