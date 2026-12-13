Using the bundle
================

The service generates and verifies one-time passwords (TOTP, RFC 6238, and
HOTP, RFC 4226) compatible with Google Authenticator and other authenticator
apps.

Getting the service
-------------------

Type-hint `GoogleAuthenticatorInterface` (it is autowired to the bundle's
service) and mock the interface in your tests:

```php
use jonasarts\Bundle\GoogleAuthenticatorBundle\Authenticator\GoogleAuthenticatorInterface;

final class TwoFactorController
{
    public function __construct(private readonly GoogleAuthenticatorInterface $ga)
    {
    }
}
```

Outside a container, create it with
`new \jonasarts\Bundle\GoogleAuthenticatorBundle\Authenticator\GoogleAuthenticator()`.

The `GoogleAuthenticator` class is marked `@final`: extending it is deprecated
(Symfony's debug class loader reports it), and it becomes `final` in 9.0.

Enrolment: secret and QR code
-----------------------------

```php
    // 20 random bytes (160 bit), Base32-encoded. Store it encrypted, never log it.
    $secret = $ga->generateSecret();

    // The otpauth:// key URI contains the secret.
    $keyuri = $ga->getKeyURI('IssuerName', 'user@example.com', $secret);
```

Render the key URI as a QR code **on the server** and embed the image directly.
Never put the key URI into a URL (query string, image source pointing to a QR
endpoint): the secret would end up in browser history, server and proxy logs and
`Referer` headers. With `jonasarts/phpqrcode-bundle`:

```php
use jonasarts\Bundle\PHPQRCodeBundle\PHPQRCode\PHPQRCodeInterface;

    // $qrcode is the injected PHPQRCodeInterface
    $png = (string) $qrcode->generatePNG($keyuri)->getContent();

    $html = '<img alt="QR code" src="data:image/png;base64,'.base64_encode($png).'">';
    // send the page with "Cache-Control: no-store"
```

A Content Security Policy must allow the inline image (`img-src 'self' data:`).

Before you activate two-factor authentication for the account, ask the user for
a first code and confirm it with `verifyCode()` — not `checkCode()` — and store
the returned slice right away as the replay floor (see below). Otherwise the
confirmation code stays valid for a first login within the drift window.

Login: replay-safe verification
-------------------------------

`verifyCode()` returns the matched absolute time-slice (`floor(unixtime / 30)`)
or `null`. The bundle stays stateless: you store the last accepted slice and pass
it back as `$notBeforeSlice`, so a code can never be redeemed twice.

Store the new slice **atomically** (compare-and-set). Otherwise two concurrent
requests with the same code both read the old floor and both succeed:

```php
    // $user->getLastTotpSlice() is null on first use
    $slice = $ga->verifyCode($secret, $code, 1, $user->getLastTotpSlice());

    $accepted = null !== $slice && 1 === $connection->executeStatement(
        'UPDATE app_user SET last_totp_slice = :slice
          WHERE id = :id AND (last_totp_slice IS NULL OR last_totp_slice < :slice)',
        ['slice' => $slice, 'id' => $user->getId()],
    );

    if (!$accepted) {
        // wrong, expired or already used code
    }
```

Consume the rate limit **before** calling `verifyCode()` (see
[Security considerations](#security-considerations)); counting only failed
attempts afterwards lets concurrent requests slip past the limit.

`checkCode()` returns a bool and is **not** replay-safe: a matching code stays
valid for the whole drift window (90 seconds with the default discrepancy of 1).
Use it for tests and demos only.

The drift window (`$discrepancy`) accepts 0 to
`GoogleAuthenticatorInterface::MAX_DISCREPANCY` (10) steps of 30 seconds before
and after the current one; other values throw an `InvalidArgumentException`.
Keep it at 1 (RFC 6238 §5.2): every additional step raises an attacker's
success rate per guess.

Code length
-----------

Codes have 6 digits by default. `withCodeLength()` returns a configured copy for
6 to 8 digits (other values throw an `InvalidArgumentException`); the shared
service itself is not changed. Use the same copy for `getKeyURI()`, which then
announces the length to the authenticator app (`&digits=8`), and for
verification. Google Authenticator supports 6 and 8 digits; check that your
users' apps support 7 before you use it:

```php
    $ga8 = $ga->withCodeLength(8);
    $keyuri = $ga8->getKeyURI('IssuerName', 'user@example.com', $secret); // ...&digits=8
    $slice = $ga8->verifyCode($secret, $code, 1, $lastSlice);
```

`setCodeLength()` is deprecated: it changes the shared service for every later
caller (e.g. in a long-running worker or for another tenant).

HOTP (counter-based codes)
--------------------------

For HOTP you store the **next expected** counter (TOTP stores the last accepted
slice). `verifyHotp()` tries `$counter` … `$counter + $lookAhead` and returns the
matched counter; store `matched + 1` with a compare-and-set, so two concurrent
requests with the same code cannot both succeed:

```php
    $keyuri = $ga->getKeyURI('IssuerName', 'user@example.com', $secret, '', 'hotp', 0);

    // $user->getHotpCounter() is the next expected counter (0 after enrolment)
    $matched = $ga->verifyHotp($secret, $code, $user->getHotpCounter(), 2); // look-ahead 0 to 10

    $accepted = null !== $matched && 1 === $connection->executeStatement(
        'UPDATE app_user SET hotp_counter = :next
          WHERE id = :id AND hotp_counter <= :matched',
        ['next' => $matched + 1, 'matched' => $matched, 'id' => $user->getId()],
    );
```

The second of two concurrent requests finds `hotp_counter` already at
`matched + 1` and updates no row. A match at `PHP_INT_MAX` exhausts the counter
range; enroll the user again with a new secret.

Input validation
----------------

- `getCode()`, `verifyCode()`, `verifyHotp()`, `checkCode()` and `getKeyURI()`
  throw an `InvalidArgumentException` if the secret is not a non-empty RFC 4648
  base32 string. Whitespace and trailing `=` padding are ignored, and the secret
  is case-insensitive; the key URI carries it in canonical upper case.
- `isValidBase32()` checks a secret strictly (no whitespace, padding or line
  breaks). `isValidBase5()` is a deprecated alias.
- `getKeyURI()` accepts `totp` or `hotp` (case-insensitive) as `$type` and a
  counter that is not negative.
- Secrets shorter than 16 bytes (26 base32 characters; RFC 4226 requires at
  least 128 bit) are deprecated in every method that takes one, and so is
  `generateSecret()` with less than 16 bytes; 9.0 throws an
  `InvalidArgumentException`. Short secrets are typically truncated by a too
  narrow database column: one observed code is enough to brute-force such a key
  offline.

Exceptions
----------

The bundle throws only its own exceptions. All of them implement
`jonasarts\Bundle\GoogleAuthenticatorBundle\Exception\GoogleAuthenticatorException`,
so one `catch` handles any error of the bundle:

| Exception (`jonasarts\Bundle\GoogleAuthenticatorBundle\Exception\…`) | Extends | Thrown when |
|---|---|---|
| `InvalidArgumentException` | `\InvalidArgumentException` | invalid input (see *Input validation*) or incompatible `Base2n` parameters |
| `RuntimeException` | `\RuntimeException` | the HMAC bytes cannot be unpacked (not expected in practice) |

Each class extends the SPL exception the bundle threw before 8.4, so existing
`catch` blocks for those keep working.

Security considerations
-----------------------

The bundle computes and compares codes (timing-safe); protecting the login flow
is the application's job:

- **Rate-limit** code attempts per account (not only per session) and per IP,
  e.g. with the Symfony RateLimiter component, and lock out or back off after
  repeated failures. Consume the limit before verifying a code, not only after a
  failure. A 6-digit code with a drift window of 1 has a 3 in 1,000,000 chance
  per guess; without a limit it falls within hours.
- **Replay**: use `verifyCode()` / `verifyHotp()` and store the floor or counter
  atomically (see above).
- **Secrets**: store them encrypted, never log them, and never send the key URI
  or the secret to a third party or into a URL. The deprecated
  `getQRCodeGoogleUrl()` sends the secret to Google; do not use it.
- **Logging**: log failed attempts without the submitted code.

[Return to the index.](index.md)
