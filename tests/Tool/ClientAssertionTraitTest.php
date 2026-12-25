<?php

declare(strict_types=1);

namespace Hvatum\OpenIDConnect\Client\Test\Tool;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\ES256;
use Jose\Component\Signature\Algorithm\ES384;
use Jose\Component\Signature\Algorithm\ES512;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Hvatum\OpenIDConnect\Client\Test\TestHelper;
use Hvatum\OpenIDConnect\Client\Test\TestProvider;

final class ClientAssertionTraitTest extends TestCase
{
    public function testClientAssertionAudienceUsesTokenEndpointUrl(): void
    {
        [$privateKey, , $jwk] = TestHelper::generateEcKeyPair();

        $resource = openssl_pkey_get_private($privateKey);
        $details = openssl_pkey_get_details($resource);
        $jwk['d'] = rtrim(strtr(base64_encode(str_pad($details['ec']['d'], 32, "\0", STR_PAD_LEFT)), '+/', '-_'), '=');
        $jwk['kid'] = 'kid-1';

        $privPath = TestHelper::createTempKeyFile(json_encode($jwk));

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::tokenResponse(),
        ], $history, [
            'privateKeyPath' => $privPath,
            'keyId' => 'kid-1',
        ]);

        $provider->setPkceCode('verifier');
        $request = $provider->debugAccessTokenRequestFromGrant('authorization_code', ['code' => 'abc']);

        $body = (string)$request->getBody();
        parse_str($body, $params);

        self::assertArrayNotHasKey('client_secret', $params);

        $assertion = $params['client_assertion'] ?? '';
        $payloadB64 = explode('.', $assertion)[1];
        $payload = json_decode(base64_decode(strtr($payloadB64, '-_', '+/')), true);

        // Audience is the issuer identifier (draft-ietf-oauth-rfc7523bis §4)
        self::assertSame('https://idp.test', $payload['aud']);
        self::assertSame('client-123', $payload['iss']);
        self::assertSame('client-123', $payload['sub']);
    }

    public function testRsaKeyDefaultsToRs256(): void
    {
        [, $jwk] = $this->generateRsaPrivateJwk('rsa-test');
        $jwkPath = TestHelper::createTempKeyFile(json_encode($jwk));

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'privateKeyPath' => $jwkPath,
            'keyId' => $jwk['kid'],
        ]);

        $request = $provider->debugAccessTokenRequestFromGrant('client_credentials');
        parse_str((string)$request->getBody(), $params);

        $assertion = $params['client_assertion'] ?? '';
        $headerB64 = explode('.', $assertion)[0];
        $header = json_decode(base64_decode(strtr($headerB64, '-_', '+/')), true);

        // Generic package: RSA without explicit alg defaults to RS256
        self::assertSame('RS256', $header['alg']);
    }

    public function testSubclassRsaDefaultIsHonoured(): void
    {
        [, $jwk] = $this->generateRsaPrivateJwk('rsa-ps256-default');

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'privateKey' => json_encode($jwk),
        ], Ps256DefaultTestProvider::class);

        $request = $provider->debugAccessTokenRequestFromGrant('client_credentials');
        parse_str((string)$request->getBody(), $params);

        $jws = (new CompactSerializer())->unserialize($params['client_assertion'] ?? '');
        self::assertSame('PS256', $jws->getSignature(0)->getProtectedHeaderParameter('alg'));
    }

    public function testMissingKeyTypeGivesHelpfulError(): void
    {
        $jwkPath = TestHelper::createTempKeyFile(json_encode(['kid' => 'no-kty']));

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'privateKeyPath' => $jwkPath,
            'keyId' => 'no-kty',
        ]);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Unsupported or missing key type (kty) in JWK');

        $provider->debugAccessTokenRequestFromGrant('client_credentials');
    }

    public function testExplicitRs384AlgorithmIsUsed(): void
    {
        [, $jwk] = $this->generateRsaPrivateJwk('rs384-test');
        $jwk['alg'] = 'RS384';
        $jwkPath = TestHelper::createTempKeyFile(json_encode($jwk));

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'privateKeyPath' => $jwkPath,
            'keyId' => $jwk['kid'],
        ]);

        $request = $provider->debugAccessTokenRequestFromGrant('client_credentials');
        parse_str((string)$request->getBody(), $params);

        $assertion = $params['client_assertion'] ?? '';
        $headerB64 = explode('.', $assertion)[0];
        $header = json_decode(base64_decode(strtr($headerB64, '-_', '+/')), true);

        self::assertSame('RS384', $header['alg']);
    }

    public function testForbiddenAlgorithmThrowsError(): void
    {
        [, $jwk] = $this->generateRsaPrivateJwk('forbidden-alg-test');
        $jwk['alg'] = 'HS256';
        $jwkPath = TestHelper::createTempKeyFile(json_encode($jwk));

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'privateKeyPath' => $jwkPath,
            'keyId' => $jwk['kid'],
        ]);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('not allowed');

        $provider->debugAccessTokenRequestFromGrant('client_credentials');
    }

    public static function invalidRsaAlgProvider(): array
    {
        return [
            'EC alg' => ['ES256', "Algorithm 'ES256' cannot be used with key type 'RSA'. Use one of: RS256, RS384, RS512, PS256, PS384, PS512"],
            'lowercase' => ['rs256', "Algorithm 'rs256' must be written 'RS256'; alg values are case-sensitive"],
            'registered none' => ['none', "Algorithm 'none' is not allowed for client assertions"],
            'non-string' => [256, 'Client assertion key has a non-string alg'],
        ];
    }

    #[DataProvider('invalidRsaAlgProvider')]
    public function testRsaJwkWithInvalidAlgThrowsError(string|int $alg, string $expectedMessage): void
    {
        [, $jwk] = $this->generateRsaPrivateJwk('rsa-bad-alg');
        $jwk['alg'] = $alg;

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'privateKey' => json_encode($jwk),
        ]);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage($expectedMessage);

        $provider->debugAccessTokenRequestFromGrant('client_credentials');
    }

    public function testJwkWithNonStringKtyThrowsError(): void
    {
        [, $jwk] = $this->generateRsaPrivateJwk('rsa-bad-kty');
        $jwk['kty'] = 5;

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'privateKey' => json_encode($jwk),
        ]);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Client assertion key has a non-string kty');

        $provider->debugAccessTokenRequestFromGrant('client_credentials');
    }

    public function testExplicitPs256AlgorithmIsUsed(): void
    {
        // Real test JWK with explicit PS256 algorithm
        [, $jwk] = $this->generateRsaPrivateJwk('ps256-test');
        $jwk['alg'] = 'PS256';
        $jwkPath = TestHelper::createTempKeyFile(json_encode($jwk));

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'privateKeyPath' => $jwkPath,
            'keyId' => $jwk['kid'],
        ]);

        $request = $provider->debugAccessTokenRequestFromGrant('client_credentials');
        parse_str((string)$request->getBody(), $params);

        $assertion = $params['client_assertion'] ?? '';
        $headerB64 = explode('.', $assertion)[0];
        $header = json_decode(base64_decode(strtr($headerB64, '-_', '+/')), true);

        self::assertSame('PS256', $header['alg']);
    }

    public static function ecCurveProvider(): array
    {
        return [
            'P-256' => ['prime256v1', 'ES256', ES256::class],
            'P-384' => ['secp384r1', 'ES384', ES384::class],
            'P-521' => ['secp521r1', 'ES512', ES512::class],
        ];
    }

    /**
     * @param class-string<\Jose\Component\Signature\Algorithm\SignatureAlgorithm> $algorithmClass
     */
    #[DataProvider('ecCurveProvider')]
    public function testEcPkcs8PemKeyAlgorithmFollowsCurve(
        string $opensslCurve,
        string $expectedAlg,
        string $algorithmClass
    ): void {
        $resource = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => $opensslCurve,
        ]);
        openssl_pkey_export($resource, $privateKeyPem);

        // PKCS#8 carries no alg, so the curve is all there is to go on
        self::assertStringContainsString('-----BEGIN PRIVATE KEY-----', $privateKeyPem);
        self::assertStringNotContainsString('EC PRIVATE KEY', $privateKeyPem);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'privateKeyPath' => TestHelper::createTempKeyFile($privateKeyPem),
            'keyId' => 'ec-pkcs8-test',
        ]);

        $request = $provider->debugAccessTokenRequestFromGrant('client_credentials');
        parse_str((string)$request->getBody(), $params);
        $assertion = $params['client_assertion'] ?? '';

        $jws = (new CompactSerializer())->unserialize($assertion);
        self::assertSame($expectedAlg, $jws->getSignature(0)->getProtectedHeaderParameter('alg'));

        $publicJwk = (new JWKFactory())->fromKey($privateKeyPem)->toPublic();
        $verifier = new JWSVerifier(new AlgorithmManager([new $algorithmClass()]));
        self::assertTrue($verifier->verifyWithKey($jws, $publicJwk, 0));
    }

    public static function ecJwkProvider(): array
    {
        $cases = [];
        foreach (self::ecCurveProvider() as $name => [$opensslCurve, $expectedAlg, $algorithmClass]) {
            $cases["$name without alg"] = [$opensslCurve, null, $expectedAlg, $algorithmClass];
            $cases["$name with alg"] = [$opensslCurve, $expectedAlg, $expectedAlg, $algorithmClass];
        }
        return $cases;
    }

    /**
     * @param class-string<\Jose\Component\Signature\Algorithm\SignatureAlgorithm> $algorithmClass
     */
    #[DataProvider('ecJwkProvider')]
    public function testEcJwkAlgorithmFollowsCurve(
        string $opensslCurve,
        ?string $jwkAlg,
        string $expectedAlg,
        string $algorithmClass
    ): void {
        $resource = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => $opensslCurve,
        ]);
        openssl_pkey_export($resource, $privateKeyPem);
        $jwk = (new JWKFactory())->fromKey($privateKeyPem)->all() + ['kid' => 'ec-jwk-test'];
        if ($jwkAlg !== null) {
            $jwk['alg'] = $jwkAlg;
        }

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'privateKey' => json_encode($jwk),
        ]);

        $request = $provider->debugAccessTokenRequestFromGrant('client_credentials');
        parse_str((string)$request->getBody(), $params);

        $jws = (new CompactSerializer())->unserialize($params['client_assertion'] ?? '');
        self::assertSame($expectedAlg, $jws->getSignature(0)->getProtectedHeaderParameter('alg'));

        $publicJwk = (new JWKFactory())->fromKey($privateKeyPem)->toPublic();
        $verifier = new JWSVerifier(new AlgorithmManager([new $algorithmClass()]));
        self::assertTrue($verifier->verifyWithKey($jws, $publicJwk, 0));
    }

    public static function ecCurveMismatchProvider(): array
    {
        return [
            'ES256 on P-384' => ['secp384r1', 'ES256', "Algorithm 'ES256' does not match the key's curve 'P-384', which signs with ES384"],
            // web-token would sign and verify this pair without complaint
            'ES384 on P-256' => ['prime256v1', 'ES384', "Algorithm 'ES384' does not match the key's curve 'P-256', which signs with ES256"],
        ];
    }

    #[DataProvider('ecCurveMismatchProvider')]
    public function testEcJwkWithAlgForAnotherCurveThrowsError(
        string $opensslCurve,
        string $jwkAlg,
        string $expectedMessage
    ): void {
        $resource = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => $opensslCurve,
        ]);
        openssl_pkey_export($resource, $privateKeyPem);
        $jwk = (new JWKFactory())->fromKey($privateKeyPem)->all() + ['alg' => $jwkAlg, 'kid' => 'ec-mismatch'];

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'privateKey' => json_encode($jwk),
        ]);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage($expectedMessage);

        $provider->debugAccessTokenRequestFromGrant('client_credentials');
    }

    public static function ecMissingCurveProvider(): array
    {
        return [
            'missing' => [null],
            'non-string' => [5],
        ];
    }

    #[DataProvider('ecMissingCurveProvider')]
    public function testEcJwkWithMissingOrNonStringCurveThrowsError(?int $crv): void
    {
        $resource = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => 'prime256v1',
        ]);
        openssl_pkey_export($resource, $privateKeyPem);
        $jwk = (new JWKFactory())->fromKey($privateKeyPem)->all() + ['kid' => 'ec-no-crv'];
        unset($jwk['crv']);
        if ($crv !== null) {
            $jwk['crv'] = $crv;
        }

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'privateKey' => json_encode($jwk),
        ]);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('EC key for client assertion has a missing or non-string crv');

        $provider->debugAccessTokenRequestFromGrant('client_credentials');
    }

    public function testEcJwkWithUnsupportedCurveThrowsError(): void
    {
        $jwk = [
            'kty' => 'EC',
            'crv' => 'secp256k1',
            'kid' => 'ec-k1',
            'x' => TestHelper::base64UrlEncode(random_bytes(32)),
            'y' => TestHelper::base64UrlEncode(random_bytes(32)),
            'd' => TestHelper::base64UrlEncode(random_bytes(32)),
        ];

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'privateKey' => json_encode($jwk),
        ]);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage("Unsupported EC curve 'secp256k1' for client assertion");

        $provider->debugAccessTokenRequestFromGrant('client_credentials');
    }

    public function testMissingPrivateKeyFileThrowsAtConstruction(): void
    {
        // Misconfigured privateKeyPath fails fast at construction, surfacing the
        // problem at deploy time rather than on the first token request.
        $history = [];

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('`privateKeyPath` must be a readable file');

        TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'privateKeyPath' => '/tmp/does-not-exist-' . bin2hex(random_bytes(8)),
            'keyId' => 'missing-file',
        ]);
    }

    public function testJwkSetJsonThrowsError(): void
    {
        $jwkSetPath = TestHelper::createTempKeyFile(json_encode([
            'keys' => [],
        ]));

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'privateKeyPath' => $jwkSetPath,
            'keyId' => 'set-key',
        ]);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('must be a single JWK, not a JWK set');
        $provider->debugAccessTokenRequestFromGrant('client_credentials');
    }

    public function testUnsupportedJwkKeyTypeThrowsError(): void
    {
        $octPath = TestHelper::createTempKeyFile(json_encode([
            'kty' => 'oct',
            'k' => 'AQAB',
            'kid' => 'oct-key',
        ]));

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'privateKeyPath' => $octPath,
            'keyId' => 'oct-key',
        ]);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage("Unsupported key type 'oct' for client assertion");
        $provider->debugAccessTokenRequestFromGrant('client_credentials');
    }

    // ── token_endpoint_auth_signing_alg_values_supported tests ──

    public function testAssertionAlgAcceptedWhenInServerList(): void
    {
        [$privateKey, , $jwk] = TestHelper::generateEcKeyPair();

        $resource = openssl_pkey_get_private($privateKey);
        $details = openssl_pkey_get_details($resource);
        $jwk['d'] = rtrim(strtr(base64_encode(str_pad($details['ec']['d'], 32, "\0", STR_PAD_LEFT)), '+/', '-_'), '=');
        $jwk['kid'] = 'kid-1';

        $privPath = TestHelper::createTempKeyFile(json_encode($jwk));

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse([
                'token_endpoint_auth_signing_alg_values_supported' => ['ES256', 'RS256'],
            ]),
            TestHelper::tokenResponse(),
        ], $history, [
            'privateKeyPath' => $privPath,
            'keyId' => 'kid-1',
        ]);

        $provider->setPkceCode('verifier');
        $request = $provider->debugAccessTokenRequestFromGrant('authorization_code', ['code' => 'abc']);

        $body = (string) $request->getBody();
        parse_str($body, $params);
        self::assertArrayHasKey('client_assertion', $params);
    }

    public function testAssertionAlgAcceptedWhenServerListsAll9(): void
    {
        [$privateKey, , $jwk] = TestHelper::generateEcKeyPair();

        $resource = openssl_pkey_get_private($privateKey);
        $details = openssl_pkey_get_details($resource);
        $jwk['d'] = rtrim(strtr(base64_encode(str_pad($details['ec']['d'], 32, "\0", STR_PAD_LEFT)), '+/', '-_'), '=');
        $jwk['kid'] = 'kid-1';

        $privPath = TestHelper::createTempKeyFile(json_encode($jwk));

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse([
                'token_endpoint_auth_signing_alg_values_supported' => [
                    'ES256', 'ES384', 'ES512', 'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512',
                ],
            ]),
            TestHelper::tokenResponse(),
        ], $history, [
            'privateKeyPath' => $privPath,
            'keyId' => 'kid-1',
        ]);

        $provider->setPkceCode('verifier');
        $request = $provider->debugAccessTokenRequestFromGrant('authorization_code', ['code' => 'abc']);

        $body = (string) $request->getBody();
        parse_str($body, $params);
        self::assertArrayHasKey('client_assertion', $params);
    }

    public function testAssertionAlgRejectedWhenNotInServerList(): void
    {
        [$privateKey, , $jwk] = TestHelper::generateEcKeyPair();

        $resource = openssl_pkey_get_private($privateKey);
        $details = openssl_pkey_get_details($resource);
        $jwk['d'] = rtrim(strtr(base64_encode(str_pad($details['ec']['d'], 32, "\0", STR_PAD_LEFT)), '+/', '-_'), '=');
        $jwk['kid'] = 'kid-1';

        $privPath = TestHelper::createTempKeyFile(json_encode($jwk));

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse([
                'token_endpoint_auth_signing_alg_values_supported' => ['RS256'],
            ]),
        ], $history, [
            'privateKeyPath' => $privPath,
            'keyId' => 'kid-1',
        ]);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Client assertion algorithm "ES256" is not supported by the authorization server');
        $provider->debugAccessTokenRequestFromGrant('client_credentials');
    }

    public function testCurveDerivedAlgRejectedWhenNotInServerList(): void
    {
        $resource = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => 'secp384r1',
        ]);
        openssl_pkey_export($resource, $privateKeyPem);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse([
                'token_endpoint_auth_signing_alg_values_supported' => ['ES256', 'RS256'],
            ]),
        ], $history, [
            'privateKey' => $privateKeyPem,
            'keyId' => 'kid-p384',
        ]);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Client assertion algorithm "ES384" is not supported by the authorization server');
        $provider->debugAccessTokenRequestFromGrant('client_credentials');
    }

    public function testAssertionAlgSkipsValidationWhenNotAdvertised(): void
    {
        [$privateKey, , $jwk] = TestHelper::generateEcKeyPair();

        $resource = openssl_pkey_get_private($privateKey);
        $details = openssl_pkey_get_details($resource);
        $jwk['d'] = rtrim(strtr(base64_encode(str_pad($details['ec']['d'], 32, "\0", STR_PAD_LEFT)), '+/', '-_'), '=');
        $jwk['kid'] = 'kid-1';

        $privPath = TestHelper::createTempKeyFile(json_encode($jwk));

        $history = [];
        // Default wellKnownResponse has no token_endpoint_auth_signing_alg_values_supported
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::tokenResponse(),
        ], $history, [
            'privateKeyPath' => $privPath,
            'keyId' => 'kid-1',
        ]);

        $provider->setPkceCode('verifier');
        $request = $provider->debugAccessTokenRequestFromGrant('authorization_code', ['code' => 'abc']);

        $body = (string) $request->getBody();
        parse_str($body, $params);
        self::assertArrayHasKey('client_assertion', $params);
    }

    public function testRawJwkJsonViaPrivateKeyOption(): void
    {
        [$privateKey, , $jwk] = TestHelper::generateEcKeyPair();
        $resource = openssl_pkey_get_private($privateKey);
        $details = openssl_pkey_get_details($resource);
        $jwk['d'] = rtrim(strtr(base64_encode(str_pad($details['ec']['d'], 32, "\0", STR_PAD_LEFT)), '+/', '-_'), '=');
        $jwk['kid'] = 'raw-jwk-env';

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::tokenResponse(),
        ], $history, [
            'privateKey' => json_encode($jwk),
            'keyId' => 'raw-jwk-env',
        ]);

        $provider->setPkceCode('verifier');
        $request = $provider->debugAccessTokenRequestFromGrant('authorization_code', ['code' => 'abc']);

        parse_str((string) $request->getBody(), $params);
        self::assertArrayHasKey('client_assertion', $params);
    }

    public function testRawPemViaPrivateKeyOption(): void
    {
        $resource = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => 'prime256v1',
        ]);
        openssl_pkey_export($resource, $privateKeyPem);
        self::assertStringContainsString('-----BEGIN', $privateKeyPem);

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::tokenResponse(),
        ], $history, [
            'privateKey' => $privateKeyPem,
            'keyId' => 'raw-pem-env',
        ]);

        $provider->setPkceCode('verifier');
        $request = $provider->debugAccessTokenRequestFromGrant('authorization_code', ['code' => 'abc']);

        $assertion = (function () use ($request) {
            parse_str((string) $request->getBody(), $params);
            return $params['client_assertion'] ?? '';
        })();

        self::assertNotSame('', $assertion);
        $headerB64 = explode('.', $assertion)[0];
        $header = json_decode(base64_decode(strtr($headerB64, '-_', '+/')), true);
        self::assertSame('ES256', $header['alg']);
    }

    public function testPrivateKeyAndPrivateKeyPathAreMutuallyExclusive(): void
    {
        // Setting both options must fail loudly rather than silently picking
        // one — this keeps the contract unambiguous for env-var deployments.
        [, , $jwk] = TestHelper::generateEcKeyPair();
        $jwk['d'] = 'fake';
        $path = TestHelper::createTempKeyFile(json_encode($jwk));

        $history = [];

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Provide either `privateKey` (raw PEM/JWK content) or `privateKeyPath` (filesystem path), not both');

        TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'privateKey' => json_encode($jwk),
            'privateKeyPath' => $path,
        ]);
    }

    public function testEmptyPrivateKeyAliasFallsBackToPrivateKeyPath(): void
    {
        // Env-var deployments commonly bind unset secrets to '': an empty
        // `privateKey` alias must NOT mask a valid `privateKeyPath`.
        [$privateKey, , $jwk] = TestHelper::generateEcKeyPair();
        $resource = openssl_pkey_get_private($privateKey);
        $details = openssl_pkey_get_details($resource);
        $jwk['d'] = rtrim(strtr(base64_encode(str_pad($details['ec']['d'], 32, "\0", STR_PAD_LEFT)), '+/', '-_'), '=');
        $jwk['kid'] = 'fallback-wins';
        $path = TestHelper::createTempKeyFile(json_encode($jwk));

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::tokenResponse(),
        ], $history, [
            'privateKey' => '',
            'privateKeyPath' => $path,
        ]);

        $provider->setPkceCode('verifier');
        $request = $provider->debugAccessTokenRequestFromGrant('authorization_code', ['code' => 'abc']);
        parse_str((string) $request->getBody(), $params);

        self::assertArrayHasKey('client_assertion', $params, 'Empty alias must not silently disable client assertion');
        $header = json_decode(
            base64_decode(strtr(explode('.', $params['client_assertion'])[0], '-_', '+/')),
            true
        );
        self::assertSame('fallback-wins', $header['kid']);
    }

    public function testBomPrefixedRawJwkIsAccepted(): void
    {
        // The downstream JWK parser strips BOMs, so a BOM-prefixed env var
        // value should still load correctly via `privateKey`.
        [$privateKey, , $jwk] = TestHelper::generateEcKeyPair();
        $resource = openssl_pkey_get_private($privateKey);
        $details = openssl_pkey_get_details($resource);
        $jwk['d'] = rtrim(strtr(base64_encode(str_pad($details['ec']['d'], 32, "\0", STR_PAD_LEFT)), '+/', '-_'), '=');
        $jwk['kid'] = 'bom-jwk';

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::tokenResponse(),
        ], $history, [
            'privateKey' => "\xEF\xBB\xBF" . json_encode($jwk),
        ]);

        $provider->setPkceCode('verifier');
        $request = $provider->debugAccessTokenRequestFromGrant('authorization_code', ['code' => 'abc']);
        parse_str((string) $request->getBody(), $params);

        self::assertArrayHasKey('client_assertion', $params);
    }

    /**
     * @return array<string, array{mixed, string}>
     */
    public static function wrongTypedOptionProvider(): array
    {
        return [
            'array privateKey' => [['this', 'is', 'an', 'array'], 'privateKey'],
            'int privateKey' => [123, 'privateKey'],
            'bool privateKey' => [true, 'privateKey'],
            'object privateKey' => [new \stdClass(), 'privateKey'],
            'array privateKeyPath' => [['/path/to/key'], 'privateKeyPath'],
            'int privateKeyPath' => [42, 'privateKeyPath'],
        ];
    }

    #[DataProvider('wrongTypedOptionProvider')]
    public function testWrongTypedKeyOptionThrowsAtConstruction(mixed $value, string $optionName): void
    {
        // Silently coercing wrong-typed options to "absent" is dangerous: a
        // typo in env-var plumbing would silently disable client assertion in
        // production. Fail-fast at construction instead.
        $history = [];

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage("`{$optionName}` must be a string");

        TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            $optionName => $value,
        ]);
    }

    public function testWrongTypedKeyIdThrowsAtConstruction(): void
    {
        // keyId arrives at the trait via strict_types — wrong types would
        // already throw a TypeError, but the message would be opaque. Validate
        // at the option boundary so the error names the option.
        [, , $jwk] = TestHelper::generateEcKeyPair();
        $jwk['d'] = 'fake';
        $path = TestHelper::createTempKeyFile(json_encode($jwk));

        $history = [];

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('`keyId` must be a string');

        TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'privateKeyPath' => $path,
            'keyId' => 12345,
        ]);
    }

    public function testWrongTypedEnforceIssuerIdentificationThrowsAtConstruction(): void
    {
        $history = [];

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('`enforceIssuerIdentification` must be a bool');

        TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
        ], $history, [
            'enforceIssuerIdentification' => 'yes',
        ]);
    }

    public function testNullPrivateKeyOptionFallsBackToPath(): void
    {
        // Explicit null (not just unset / empty) on the alias should also
        // fall back to the path option. This complements the empty-string
        // fallback test and verifies the null branch of extractStringOption.
        [$privateKey, , $jwk] = TestHelper::generateEcKeyPair();
        $resource = openssl_pkey_get_private($privateKey);
        $details = openssl_pkey_get_details($resource);
        $jwk['d'] = rtrim(strtr(base64_encode(str_pad($details['ec']['d'], 32, "\0", STR_PAD_LEFT)), '+/', '-_'), '=');
        $jwk['kid'] = 'null-fallback';
        $path = TestHelper::createTempKeyFile(json_encode($jwk));

        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::tokenResponse(),
        ], $history, [
            'privateKey' => null,
            'privateKeyPath' => $path,
        ]);

        $provider->setPkceCode('verifier');
        $request = $provider->debugAccessTokenRequestFromGrant('authorization_code', ['code' => 'abc']);
        parse_str((string) $request->getBody(), $params);

        self::assertArrayHasKey('client_assertion', $params);
    }

    private function generateRsaPrivateJwk(string $kid): array
    {
        $resource = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => 2048,
        ]);

        if ($resource === false) {
            self::fail('Failed to generate RSA key pair for test');
        }

        openssl_pkey_export($resource, $privateKey);
        $details = openssl_pkey_get_details($resource);

        $rsa = $details['rsa'];

        $jwk = [
            'kty' => 'rsa', // intentionally lowercase to verify normalization
            'kid' => $kid,
            'n' => $this->base64UrlEncode($rsa['n']),
            'e' => $this->base64UrlEncode($rsa['e']),
            'd' => $this->base64UrlEncode($rsa['d']),
            'p' => $this->base64UrlEncode($rsa['p']),
            'q' => $this->base64UrlEncode($rsa['q']),
            'dp' => $this->base64UrlEncode($rsa['dmp1']),
            'dq' => $this->base64UrlEncode($rsa['dmq1']),
            'qi' => $this->base64UrlEncode($rsa['iqmp']),
        ];

        return [$privateKey, $jwk];
    }

    private function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }
}

/**
 * A subclass that changes the RSA default, as a profile with stricter algorithm rules might.
 */
class Ps256DefaultTestProvider extends TestProvider
{
    protected static array $ktyToAlg = [
        'RSA' => 'PS256',
    ];
}
