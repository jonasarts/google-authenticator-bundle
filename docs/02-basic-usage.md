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

Ask the user for a first code (see below) before you activate two-factor
authentication for the account.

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
        // wrong, expired or already used code: count the failure (see below)
    }
```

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
verification:

```php
    $ga8 = $ga->withCodeLength(8);
    $keyuri = $ga8->getKeyURI('IssuerName', 'user@example.com', $secret); // ...&digits=8
    $slice = $ga8->verifyCode($secret, $code, 1, $lastSlice);
```

`setCodeLength()` is deprecated: it changes the shared service for every later
caller (e.g. in a long-running worker or for another tenant).

HOTP (counter-based codes)
--------------------------

```php
    $keyuri = $ga->getKeyURI('IssuerName', 'user@example.com', $secret, '', 'hotp', 0);

    // $counter is the next expected counter of this user
    $matched = $ga->verifyHotp($secret, $code, $counter, 2); // look-ahead 0 to 10
    if (null !== $matched) {
        // store $matched + 1 as the next counter, atomically (as above)
    }
```

Input validation
----------------

- `getCode()`, `verifyCode()`, `verifyHotp()`, `checkCode()` and `getKeyURI()`
  throw an `InvalidArgumentException` if the secret is not a non-empty RFC 4648
  base32 string. Whitespace and trailing `=` padding are ignored, and the secret
  is case-insensitive; the key URI carries it in canonical upper case.
- `isValidBase32()` checks a secret strictly (no whitespace, padding or line
  breaks). `isValidBase5()` is a deprecated alias.
- `getKeyURI()` accepts `totp` or `hotp` (case-insensitive) as `$type`.
- `generateSecret()` with less than 16 bytes (128 bit, the RFC 4226 minimum) is
  deprecated and will throw in 9.0.

Security considerations
-----------------------

The bundle computes and compares codes (timing-safe); protecting the login flow
is the application's job:

- **Rate-limit** code attempts per account and per IP, e.g. with the Symfony
  RateLimiter component, and lock out or back off after repeated failures. A
  6-digit code with a drift window of 1 has a 3 in 1,000,000 chance per guess;
  without a limit it falls within hours.
- **Replay**: use `verifyCode()` / `verifyHotp()` and store the floor or counter
  atomically (see above).
- **Secrets**: store them encrypted, never log them, and never send the key URI
  or the secret to a third party or into a URL. The deprecated
  `getQRCodeGoogleUrl()` sends the secret to Google; do not use it.
- **Logging**: log failed attempts without the submitted code.

[Return to the index.](index.md)
