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
    public static function encode(#[\SensitiveParameter] array $params, callable $encode): string
    {
        $resources = $params['resource'] ?? [];
        if (!is_array($resources)) {
            $resources = [$resources];
        }
        if (!array_is_list($resources)) {
            throw new \InvalidArgumentException('resource must be a string or a list of strings');
        }

        unset($params['resource']);
        $query = $encode($params);
        foreach ($resources as $resource) {
            // RFC 3986 §4.3: any scheme is allowed, and the rest may be empty (e.g. dav:).
            if (!is_string($resource)
                || !preg_match('/^[a-zA-Z][a-zA-Z0-9+.-]*:[^\x00-\x20\x7f#]*$/D', $resource)
            ) {
                throw new \InvalidArgumentException('Each resource must be an absolute URI without a fragment');
            }
            $query .= ($query === '' ? '' : '&') . $encode(['resource' => $resource]);
        }
        return $query;
    }
}
