<?php

declare(strict_types=1);

namespace Hvatum\OpenIDConnect\Client\Tool;

use Jose\Component\Core\JWK;
use Jose\Component\Core\Util\Base64UrlSafe;

/** @internal Shared checks for locally configured signing keys, not issuer JWKS. */
final class SigningKeyPolicy
{
    /** RFC 7518 §§3.3 and 3.5 require at least 2048 bits for RSA signatures. */
    public static function requireRsaSize(#[\SensitiveParameter] JWK $key): void
    {
        $n = $key->has('n') ? $key->get('n') : null;
        if (!is_string($n) || !preg_match('/^[A-Za-z0-9_-]+$/D', $n)) {
            throw new \RuntimeException('Expected a base64url-encoded RSA modulus');
        }
        $bytes = ltrim(Base64UrlSafe::decode($n), "\x00");
        if (strlen($bytes) < 256 || (strlen($bytes) === 256 && ord($bytes[0]) < 128)) {
            throw new \RuntimeException('RSA signing requires a modulus of at least 2048 bits');
        }
    }
}
