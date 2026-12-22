<?php

declare(strict_types=1);

namespace Hvatum\OpenIDConnect\Client\Tool;

/** @internal */
final class ResourceIndicators
{
    /**
     * RFC 8707 §2 repeats the resource field, not PHP's resource[0] syntax.
     * Keep the caller's existing URL or form encoding for each value.
     *
     * @param callable(array): string $encode
     */
    public static function encode(array $params, callable $encode): string
    {
        $resources = $params['resource'] ?? null;
        if (!is_array($resources)) {
            return $encode($params);
        }
        if (!$resources || !array_is_list($resources)) {
            throw new \InvalidArgumentException('resource must be a non-empty list of strings');
        }

        unset($params['resource']);
        $query = $encode($params);
        foreach ($resources as $resource) {
            if (!is_string($resource) || trim($resource) === '') {
                throw new \InvalidArgumentException('Each resource must be a non-empty string');
            }
            $query .= ($query === '' ? '' : '&') . $encode(['resource' => $resource]);
        }
        return $query;
    }
}
