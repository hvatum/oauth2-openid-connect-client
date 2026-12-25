<?php

declare(strict_types=1);

namespace Hvatum\OpenIDConnect\Client\Test\Tool;

use GuzzleHttp\Psr7\Response;
use Hvatum\OpenIDConnect\Client\Test\TestHelper;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\ES256;
use Jose\Component\Signature\Algorithm\PS256;
use Jose\Component\Signature\Algorithm\PS384;
use Jose\Component\Signature\Algorithm\PS512;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SigningOptionsTest extends TestCase
{
    public function testShortLivedRsaAssertionsAndIndependentEcProofs(): void
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        self::assertNotFalse($key);
        self::assertTrue(openssl_pkey_export($key, $pem));
        $public = (new JWKFactory())->fromKey($pem)->toPublic();
        $history = [];
        $provider = TestHelper::fullProvider([
            TestHelper::wellKnownResponse([
                'token_endpoint_auth_signing_alg_values_supported' => ['PS256'],
                'dpop_signing_alg_values_supported' => ['ES256'],
            ]),
            TestHelper::parResponse(),
            new Response(400, ['Content-Type' => 'application/json', 'DPoP-Nonce' => 'challenge'],
                '{"error":"use_dpop_nonce"}'),
            TestHelper::tokenResponse(),
            TestHelper::tokenResponse(),
            TestHelper::tokenResponse(),
        ], $history, [
            'privateKey' => $pem,
            'keyId' => 'test-key',
            'clientAssertionAlgorithm' => 'PS256',
            'clientAssertionTtl' => 8,
        ]);

        $provider->getAuthorizationUrl();
        $provider->getAccessToken('authorization_code', ['code' => 'abc']);
        $provider->getAccessToken('refresh_token', ['refresh_token' => 'refresh']);
        $provider->getAccessToken('client_credentials');

        self::assertCount(6, $history);
        $ids = [];
        $serializer = new CompactSerializer();
        $verifier = new JWSVerifier(new AlgorithmManager([new PS256(), new ES256()]));
        foreach (array_slice($history, 1) as $index => $entry) {
            $request = $entry['request'];
            parse_str((string) $request->getBody(), $body);
            $assertion = $serializer->unserialize($body['client_assertion']);
            self::assertSame('PS256', $assertion->getSignature(0)->getProtectedHeaderParameter('alg'));
            self::assertTrue($verifier->verifyWithKey($assertion, $public, 0));
            $claims = json_decode($assertion->getPayload(), true);
            self::assertSame(8, $claims['exp'] - $claims['iat']);
            self::assertNotContains($claims['jti'], $ids);
            $ids[] = $claims['jti'];
            if ($index === 0) {
                continue; // PAR carries the thumbprint, not a token endpoint proof.
            }
            $proof = $serializer->unserialize($request->getHeaderLine('DPoP'));
            $header = $proof->getSignature(0)->getProtectedHeader();
            self::assertSame('ES256', $header['alg']);
            self::assertTrue($verifier->verifyWithKey($proof, new JWK($header['jwk']), 0));
            if ($index === 2) {
                self::assertSame('challenge', json_decode($proof->getPayload(), true)['nonce']);
            }
        }
    }

    public static function pssAlgorithms(): array
    {
        return [['PS256', PS256::class], ['PS384', PS384::class], ['PS512', PS512::class]];
    }

    #[DataProvider('pssAlgorithms')]
    public function testRsaProofUsesOnlyPublicParameters(string $alg, string $class): void
    {
        $key = (new JWKFactory())->rsa(2048, ['alg' => $alg]);
        $history = [];
        $provider = TestHelper::basicProvider([
            TestHelper::wellKnownResponse(['dpop_signing_alg_values_supported' => [$alg]]),
        ], $history, ['dpopPrivateKey' => json_encode($key), 'dpopAlgorithm' => $alg]);

        $request = $provider->debugAccessTokenRequestFromGrant('client_credentials');
        $proof = (new CompactSerializer())->unserialize($request->getHeaderLine('DPoP'));
        $header = $proof->getSignature(0)->getProtectedHeader();
        self::assertSame($alg, $header['alg']);
        self::assertEqualsCanonicalizing(['kty', 'n', 'e'], array_keys($header['jwk']));
        self::assertSame($key->thumbprint('sha256'), $provider->getDPopJwkThumbprint());
        $verifier = new JWSVerifier(new AlgorithmManager([new $class()]));
        self::assertTrue($verifier->verifyWithKey($proof, new JWK($header['jwk']), 0));
    }

    public static function invalidOptions(): array
    {
        return [
            ['clientAssertionTtl', 0], ['clientAssertionTtl', -1], ['clientAssertionTtl', '8'],
            ['clientAssertionTtl', null], ['clientAssertionTtl', PHP_INT_MAX],
            ['clientAssertionAlgorithm', 'none'], ['dpopAlgorithm', 'HS256'], ['dpopAlgorithm', 'RS256'],
        ];
    }

    #[DataProvider('invalidOptions')]
    public function testInvalidOptionRejectedBeforeDiscovery(string $option, mixed $value): void
    {
        $history = [];
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage($option);
        TestHelper::basicProvider([], $history, [$option => $value]);
    }

    public function testShortRsaModulusRejectedForClientAuthentication(): void
    {
        $history = [];
        $provider = TestHelper::basicProvider([TestHelper::wellKnownResponse()], $history, [
            'privateKey' => json_encode([
                'kty' => 'RSA', 'kid' => 'short', 'alg' => 'PS256', 'e' => 'AQAB',
                'n' => TestHelper::base64UrlEncode("\x7f" . str_repeat("\xff", 255)),
            ]),
        ]);
        $this->expectExceptionMessage('at least 2048 bits');
        $provider->debugAccessTokenRequestFromGrant('client_credentials');
    }

    public function testInvalidNonceEncodingStopsProofCreation(): void
    {
        $history = [];
        $provider = TestHelper::fullProvider([TestHelper::wellKnownResponse()], $history);
        $provider->setDPopNonce("\xff");
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Failed to JSON-encode the DPoP proof payload');
        $provider->debugAccessTokenRequestFromGrant('client_credentials');
    }

    public function testInvalidAuthorizationDetailsEncodingStopsAssertionCreation(): void
    {
        $history = [];
        $provider = TestHelper::fullProvider([TestHelper::wellKnownResponse()], $history);
        $provider->setClientAuthorizationDetails(["\xff"]);
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Failed to JSON-encode the client assertion payload');
        $provider->debugAccessTokenRequestFromGrant('client_credentials');
    }

    public function testJwkAlgorithmCannotBeOverridden(): void
    {
        $history = [];
        $provider = TestHelper::basicProvider([TestHelper::wellKnownResponse()], $history, [
            'privateKey' => json_encode((new JWKFactory())->rsa(2048, ['alg' => 'RS256', 'kid' => 'key'])),
            'clientAssertionAlgorithm' => 'PS256',
        ]);
        $this->expectExceptionMessage('clientAssertionAlgorithm conflicts with the JWK alg');
        $provider->debugAccessTokenRequestFromGrant('client_credentials');
    }

    public static function mismatchedAssertionAlgorithms(): array
    {
        return [
            'EC alg on RSA' => ['RSA', 'ES256', "cannot be used with key type 'RSA'"],
            'RSA alg on EC' => ['EC', 'PS256', "does not match the key's curve 'P-256'"],
            'P-384 alg on P-256' => ['EC', 'ES384', "does not match the key's curve 'P-256'"],
        ];
    }

    #[DataProvider('mismatchedAssertionAlgorithms')]
    public function testAssertionAlgorithmMustFitTheKey(string $type, string $alg, string $message): void
    {
        $key = $type === 'RSA'
            ? json_encode((new JWKFactory())->rsa(2048))
            : TestHelper::generateEcKeyPair()[0];
        $history = [];
        $provider = TestHelper::basicProvider([TestHelper::wellKnownResponse()], $history, [
            'privateKey' => $key,
            'keyId' => 'test-key',
            'clientAssertionAlgorithm' => $alg,
        ]);
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage($message);
        $provider->debugAccessTokenRequestFromGrant('client_credentials');
    }

    public function testDpopDoesNotFallBackToAdvertisedAlgorithm(): void
    {
        $history = [];
        $provider = TestHelper::basicProvider([
            TestHelper::wellKnownResponse(['dpop_signing_alg_values_supported' => ['ES256']]),
        ], $history, ['dpopPrivateKey' => TestHelper::generateEcKeyPair()[0], 'dpopAlgorithm' => 'PS256']);
        $this->expectExceptionMessage('DPoP algorithm PS256 is not supported');
        $provider->debugAccessTokenRequestFromGrant('client_credentials');
    }

    public static function incompatibleKeys(): array
    {
        return [
            ['EC', 'ES256', 'conflicts with the JWK alg'],
            ['EC', null, 'requires an RSA key'],
            ['RSA', 'PS256', 'at least 2048 bits'],
        ];
    }

    #[DataProvider('incompatibleKeys')]
    public function testIncompatibleProofKey(string $type, ?string $alg, string $message): void
    {
        $key = $type === 'EC'
            ? (new JWKFactory())->fromKey(TestHelper::generateEcKeyPair()[0])->all()
            : ['kty' => 'RSA', 'n' => 'AQAB', 'e' => 'AQAB', 'd' => 'AQAB'];
        if ($alg !== null) {
            $key['alg'] = $alg;
        }
        $history = [];
        $provider = TestHelper::basicProvider([TestHelper::wellKnownResponse()], $history, [
            'dpopPrivateKey' => json_encode($key), 'dpopAlgorithm' => 'PS256',
        ]);
        $this->expectExceptionMessage($message);
        $provider->getDPopJwkThumbprint();
    }

    public function testDpopRejectsUnrelatedPublicKey(): void
    {
        $history = [];
        $provider = TestHelper::basicProvider([TestHelper::wellKnownResponse()], $history, [
            'dpopPrivateKey' => TestHelper::generateEcKeyPair()[0],
            'dpopPublicKey' => TestHelper::generateEcKeyPair()[1],
        ]);
        $this->expectExceptionMessage('DPoP public key does not match');
        $provider->getDPopJwkThumbprint();
    }
}
