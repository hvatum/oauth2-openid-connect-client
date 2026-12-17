<?php

declare(strict_types=1);

namespace Hvatum\OpenIDConnect\Client\Test;

use Psr\SimpleCache\CacheInterface;

/**
 * Wraps a real cache and makes writes fail, or makes any call on keys with
 * a given prefix throw, as a full disk or an unreachable backend would.
 */
final class ScriptedCache implements CacheInterface
{
    public function __construct(
        private CacheInterface $inner,
        private bool $failWrites = false,
        private ?string $throwForPrefix = null
    ) {
    }

    private function guard(string $key): void
    {
        if ($this->throwForPrefix !== null && str_starts_with($key, $this->throwForPrefix)) {
            throw new \RuntimeException("Cache backend unavailable for {$key}");
        }
    }

    public function get(string $key, mixed $default = null): mixed
    {
        $this->guard($key);
        return $this->inner->get($key, $default);
    }

    public function set(string $key, mixed $value, null|int|\DateInterval $ttl = null): bool
    {
        $this->guard($key);
        return $this->failWrites ? false : $this->inner->set($key, $value, $ttl);
    }

    public function delete(string $key): bool
    {
        $this->guard($key);
        return $this->failWrites ? false : $this->inner->delete($key);
    }

    public function clear(): bool
    {
        return $this->failWrites ? false : $this->inner->clear();
    }

    public function getMultiple(iterable $keys, mixed $default = null): iterable
    {
        $result = [];
        foreach ($keys as $key) {
            $result[$key] = $this->get($key, $default);
        }
        return $result;
    }

    public function setMultiple(iterable $values, null|int|\DateInterval $ttl = null): bool
    {
        $ok = true;
        foreach ($values as $key => $value) {
            $ok = $this->set($key, $value, $ttl) && $ok;
        }
        return $ok;
    }

    public function deleteMultiple(iterable $keys): bool
    {
        $ok = true;
        foreach ($keys as $key) {
            $ok = $this->delete($key) && $ok;
        }
        return $ok;
    }

    public function has(string $key): bool
    {
        $this->guard($key);
        return $this->inner->has($key);
    }
}
