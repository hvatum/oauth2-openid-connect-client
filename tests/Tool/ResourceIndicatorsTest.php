<?php

declare(strict_types=1);

namespace Hvatum\OpenIDConnect\Client\Test\Tool;

use Hvatum\OpenIDConnect\Client\Test\TestHelper;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ResourceIndicatorsTest extends TestCase
{
    private const RESOURCES = ['https://one.example/a?x=1&y=2', 'https://two.example/b'];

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

    public static function invalidLists(): array
    {
        return [
            [[]], [['a' => 'https://api.example']], [['']], [[false]], [[['nested']]],
            [['/relative']], [['https://one.example/#fragment']], [["urn:example:\napi"]],
        ];
    }

    #[DataProvider('invalidLists')]
    public function testInvalidResourceListDoesNotReachPar(array $resources): void
    {
        $history = [];
        $provider = TestHelper::basicProvider([TestHelper::wellKnownResponse()], $history);
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('resource');
        $provider->getAuthorizationUrl(['resource' => $resources]);
    }

    private function assertResources(string $query): void
    {
        // parse_str would discard all but the last occurrence.
        preg_match_all('/(?:^|&)resource=([^&]*)/', $query, $matches);
        self::assertSame(self::RESOURCES, array_map('urldecode', $matches[1]));
        self::assertStringNotContainsString('resource%5B', $query);
    }
}
