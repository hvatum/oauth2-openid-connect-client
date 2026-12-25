<?php

declare(strict_types=1);

namespace Hvatum\OpenIDConnect\Client\Test\Tool;

use Hvatum\OpenIDConnect\Client\Tool\KeyMaterialParser;
use PHPUnit\Framework\TestCase;

final class KeyMaterialParserTest extends TestCase
{
    public function testParseErrorDoesNotChainTheVendorException(): void
    {
        try {
            KeyMaterialParser::parseToJwk('not a key', 'Test key');
            self::fail('Expected a RuntimeException');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('Test key: unable to parse as PEM/DER key', $e->getMessage());
            self::assertNull($e->getPrevious());
        }
    }
}
