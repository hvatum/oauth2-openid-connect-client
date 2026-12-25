<?php

declare(strict_types=1);

namespace Hvatum\OpenIDConnect\Client\Test\Tool;

use Hvatum\OpenIDConnect\Client\Test\TestHelper;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ResourceIndicatorsTest extends TestCase
{
    private const RESOURCES = ['https://one.example/a?x=1&y=2', 'https://two.example/b', 'dav:'];

    public function testParRepeatsResourceOnlyInPostBody(): void
    {
        $history = [];
        $provider = TestHelper::basicProvider([
            TestHelper::wellKnownResponse(),
            TestHelper::parResponse(),
        ], $history);
        $url = $provider->getAuthorizationUrl(['resource' => self::RESOURCES]);
        self::assertStringNotContainsString('resource=', $url);
        $this->assertResources((string) $history[1]['request']->getBody());
    }

    public function testAuthorizationAndTokenRequests(): void
    {
        $history = [];
        $provider = TestHelper::basicProvider([
            TestHelper::wellKnownResponse(['pushed_authorization_request_endpoint' => null]),
        ], $history);
        $url = $provider->getAuthorizationUrl(['resource' => self::RESOURCES]);
        $this->assertResources((string) parse_url($url, PHP_URL_QUERY));
        $request = $provider->debugAccessTokenRequestFromGrant('client_credentials', ['resource' => self::RESOURCES]);
        $this->assertResources((string) $request->getBody());
        $single = $provider->debugAccessTokenRequestFromGrant('client_credentials', ['resource' => self::RESOURCES[0]]);
        parse_str((string) $single->getBody(), $body);
        self::assertSame(self::RESOURCES[0], $body['resource']);
    }

    public function testEmptyResourceListIsOmitted(): void
    {
        $history = [];
        $provider = TestHelper::basicProvider([TestHelper::wellKnownResponse()], $history);
        $request = $provider->debugAccessTokenRequestFromGrant('client_credentials', ['resource' => []]);
        $body = (string) $request->getBody();
        self::assertStringContainsString('grant_type=client_credentials', $body);
        self::assertStringNotContainsString('resource', $body);
    }

    public static function invalidResources(): array
    {
        return [
            [''], [false], ['/relative'], ['https://one.example/#fragment'],
            [['a' => 'https://api.example']], [['']], [[false]], [[['nested']]],
            [['/relative']], [['https://one.example/#fragment']], [["urn:example:\napi"]],
        ];
    }

    #[DataProvider('invalidResources')]
    public function testInvalidResourceDoesNotReachPar(mixed $resource): void
    {
        $history = [];
        $provider = TestHelper::basicProvider([TestHelper::wellKnownResponse()], $history);
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('resource');
        $provider->getAuthorizationUrl(['resource' => $resource]);
    }

    private function assertResources(string $query): void
    {
        // parse_str would discard all but the last occurrence.
        preg_match_all('/(?:^|&)resource=([^&]*)/', $query, $matches);
        self::assertSame(self::RESOURCES, array_map('urldecode', $matches[1]));
        self::assertStringNotContainsString('resource%5B', $query);
    }
}
