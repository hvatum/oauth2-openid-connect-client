<?php

declare(strict_types=1);

namespace Hvatum\OpenIDConnect\Client\Test;

/**
 * Test double without the discovery refetch cooldown, so a test can show
 * what keeps a single provider from refetching twice.
 */
final class NoRefetchCooldownTestProvider extends TestProvider
{
    public const WELL_KNOWN_FORCED_REFRESH_COOLDOWN = 0;
}
