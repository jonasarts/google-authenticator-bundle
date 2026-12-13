# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [8.4.0] - 2026-12-14

### Added

- Own exceptions under one base interface,
  `jonasarts\Bundle\GoogleAuthenticatorBundle\Exception\GoogleAuthenticatorException`:
  `InvalidArgumentException` and `RuntimeException`. Every exception the bundle
  throws implements it, so one `catch` handles them all.
- `SECURITY.md`: the supported versions and how to report a vulnerability
  (privately, by e-mail). It ships in the dist.

### Changed

- `GoogleAuthenticator` and `Base2n` throw `Exception\InvalidArgumentException`
  and `Exception\RuntimeException`. Each extends the SPL exception thrown
  before (same message), so existing `catch` blocks keep working; only code
  that compares the exact class notices the change.

- PHPStan analyses `src` and `tests` on level `max` (was: `src` on level 8).
  `hashToInt()` checks the unpacked value instead of casting it, and the
  vendored `Base2n::encode()` splits its input with `str_split()`/`ord()`
  instead of `unpack('C*')` (same output); the test code is typed accordingly.
- PHPUnit reports every PHP error level (`error_reporting=-1`).
- PHPStan checks the error surface: every method documents, with `@throws`, the
  `GoogleAuthenticatorException`s it throws (`missingCheckedExceptionInThrows`,
  `tooWideThrowType`); `getBase5Encoder()` now documents its
  `InvalidArgumentException` for an unusable alphabet.
- CI: every `actions/checkout` step sets `persist-credentials: false`, so the
  third-party plugin code that `composer update` runs cannot read the
  `GITHUB_TOKEN` from `.git/config`; Composer is pinned to an exact version
  (`composer:2.11.4`, was `composer:v2`). Renovate keeps the exact versions of
  Composer, composer-require-checker and composer-unused in the CI current.
- Symfony `^7.4 || ^8.0` (was `^7.0 || ^8.0`): Symfony 7.0-7.3 are out of
  support; 7.4 is the LTS line.
- The services are configured in `config/services.php` (was
  `config/services.yaml`), so `symfony/yaml` is no longer required.
- Tests: `tests/Unit`, `tests/Integration` and `tests/Support`; the unit suite
  selects `tests/Unit`.
- Every PHP file carries the shared file header (kept by PHP-CS-Fixer); the
  vendored `Base2n` keeps its upstream copyright header.
- Docs: all headings in ATX (`#`).
- CI: a backward-compatibility job (`roave/backward-compatibility-check`)
  compares the public API with the latest release tag.

### Fixed

- `symfony/config` is required: the service loader and `AbstractBundle` need it
  at runtime, and so far it was only installed through the dev dependency
  `symfony/framework-bundle`, so an application without FrameworkBundle could
  not boot the bundle.

## [8.3.0] - 2026-11-29

**Potentially breaking:** calls that returned a result in 8.2.0 now throw an
`InvalidArgumentException` (see *Changed*): `verifyCode()` / `checkCode()` with a
`$discrepancy` outside 0..10, and `getKeyURI()` with a negative `$counter`. Use a
drift window of 1 (RFC 6238) and a counter that is not negative.

### Added

- `GoogleAuthenticatorInterface`, registered as a public service alias of
  `GoogleAuthenticator`. Type-hint and mock the interface instead of the class.
- `withCodeLength()`: returns a copy configured for 6 to 8 digits; the shared
  service is not changed.
- `isValidBase32()` (replaces `isValidBase5()`).
- `verifyHotp()`: timing-safe HOTP verification with a bounded look-ahead,
  returning the matched counter.
- `GoogleAuthenticatorInterface::MAX_DISCREPANCY` (10).
- Local cleanup workflow: `composer fix` (Rector, then PHP-CS-Fixer),
  `composer check` (all gates, report only), and a versioned pre-commit hook
  (`.githooks/pre-commit`: cs-check, rector-check, phpstan; activate with
  `composer hooks`).

### Changed

- `verifyCode()` and `checkCode()` throw an `InvalidArgumentException` for a
  `$discrepancy` below 0 or above 10. A negative value used to reject every code
  silently; a huge one accepted codes hours ahead and could keep a request busy
  indefinitely.
- `getKeyURI()` throws an `InvalidArgumentException` for a negative `$counter`
  (it was written into the URI as is).
- `getKeyURI()` normalizes the secret like `getCode()` (whitespace, trailing `=`
  padding) and writes it in canonical upper case; its invalid-`$type` message no
  longer echoes the given value.
- Test kernel: temp dir unique per checkout, PHP version and dependency set;
  PHPUnit also fails on risky tests. CI runs the integration suite with lowest
  dependencies too (on PHP 8.3), pins GitHub Actions and CI tools to exact versions, and
  Renovate waits 3 days before auto-merging updates.

### Deprecated

- Extending `GoogleAuthenticator` is deprecated (`@final`; reported by Symfony's
  `DebugClassLoader`). The class becomes `final` in 9.0.
- `setCodeLength()`: it changes the shared service for every later caller; use
  `withCodeLength()`. Security-relevant: in a worker or with per-tenant lengths, a
  user enrolled with 8 digits can end up being checked against 6 (100 times
  easier to guess), or the other way round.
- `isValidBase5()`: use `isValidBase32()`.
- `generateSecret()` with less than 16 bytes (RFC 4226 minimum of 128 bit);
  9.0 throws an `InvalidArgumentException`.
- Secrets shorter than 16 bytes (26 base32 characters) in `getCode()`,
  `verifyCode()`, `verifyHotp()`, `checkCode()` and `getKeyURI()`: such a key can
  be brute-forced offline from one observed code (e.g. after a too narrow
  database column truncated it). One deprecation per call; 9.0 throws an
  `InvalidArgumentException`.

### Fixed

- `isValidBase5()` accepted a secret with a trailing line break (`$` instead of
  `\z`), and `getKeyURI()` then wrote the raw line break into the otpauth URI.
  Its replacement `isValidBase32()` rejects it.
- The deprecations of `setCodeLength()` and `isValidBase5()` are reported on
  PHP 8.3 as well (the native `#[Deprecated]` attribute only reports from PHP 8.4
  on).

### Security

- The usage documentation no longer puts the key URI (and with it the secret)
  into a URL, shows replay-safe `verifyCode()` with an atomic floor update as
  the main path, marks `checkCode()` as not replay-safe, and adds security
  considerations (rate limiting, lockout, secret storage).
- The HOTP documentation shows its own compare-and-set update (the next expected
  counter, `hotp_counter <= :matched`); the previous "as above" pointed to the
  TOTP pattern, whose semantics differ, and invited replays. The docs now also
  say to confirm the enrolment code with `verifyCode()` and store its slice, to
  consume the rate limit before verifying, and that the inline QR code needs
  `img-src data:` in a Content Security Policy.

## [8.2.0] - 2026-11-28

**Potentially breaking:** methods that used to return a result for invalid input
now throw an `InvalidArgumentException` (see *Changed*): `getCode()`,
`checkCode()` and `verifyCode()` for an empty or non-base32 secret,
`setCodeLength()` above 8 and `getKeyURI()` for a `$type` other than totp/hotp.
For example, `checkCode($secret ?? '', $code)` returned `false` before and
throws now. Validate the input, or catch the exception.

### Added

- Unit tests for `Base2n` (RFC 4648 vectors, a round-trip sweep over all bit
  widths and options, case-insensitive/strict decoding, parameter validation);
  the unit suite now runs every test under `tests/` except `tests/Integration/`.

### Changed

- Minimum PHP version lowered from 8.4 to 8.3. On PHP 8.3 Composer resolves
  Symfony 7.x (Symfony 8 requires PHP 8.4). The code base is kept at the PHP 8.3
  language level (Rector `php83` set, PHPStan `phpVersion: 80300`) and CI covers
  PHP 8.3 – 8.5. Note: on PHP 8.3 the native `#[\Deprecated]` attribute on
  `getQRCodeGoogleUrl()` is not enforced, so no runtime deprecation is emitted.
- `setCodeLength()` throws an `InvalidArgumentException` for more than 8 digits
  (RFC 4226). Longer codes only added leading zeros, and from 19 digits on
  triggered a float-to-int PHP warning. Values below 6 are still raised to 6.
- `getCode()`, `checkCode()` and `verifyCode()` throw an
  `InvalidArgumentException` for a secret that is not a non-empty base32 string,
  instead of silently computing codes from the valid part (an empty secret
  produced codes anyone could compute). Whitespace and trailing `=` padding are
  still accepted.
- `getKeyURI()` throws an `InvalidArgumentException` unless `$type` is `totp` or
  `hotp` (case-insensitive; normalized to lowercase). Its invalid-secret message
  now reads "secret is not a valid base32 string".
- Internal: applied current Rector rules (null-coalescing assignment, no `else`
  after `throw`) in `GoogleAuthenticator` and `Base2n`; no behaviour change.

### Fixed

- `getKeyURI()` now adds `&digits=N` when the code length is not the default 6.
  Previously an 8-digit setup produced a URI without `digits`, so authenticator
  apps showed 6-digit codes that never matched.
- `Base2n::decode()` no longer reads before the start of the string (PHP warning
  "Uninitialized string offset -1") when the input consists only of padding.
- `Base2n::decode()` returned an empty string for the encoded input `"0"`
  (a falsy-string check inherited from the upstream library) instead of
  decoding it. Only affects custom alphabets containing `0`; the bundle's own
  Base32 alphabet does not, so `GoogleAuthenticator` behaviour is unchanged.
- `config/reference.php` (a Symfony config-reference dump produced by the test
  kernel in debug mode) is no longer part of the repository or the dist package:
  the test kernel now uses a temporary project dir, so the file is never written
  into the bundle's `config/`.

## [8.1.0] - 2026-07-17

### Added

- `GoogleAuthenticator::verifyCode()`: verifies a TOTP code and returns the
  matched absolute time-slice (`floor(time / 30)`) instead of a bool, or `null`
  when no code in the drift window matches. Enables replay defense in the caller
  via the `$notBeforeSlice` floor (only strictly-greater slices match) without
  the bundle holding any state. Timing-safe (`hash_equals`), no new dependency.

### Changed

- `checkCode()` now delegates to `verifyCode()`; its signature and behaviour are
  unchanged.

## [8.0.1] - 2026-06-28

### Fixed

- CI: the `composer normalize` gate now uses a project-local
  `ergebnis/composer-normalize` (require-dev + `config.allow-plugins`) instead of
  a global tool, so the command is reliably available.
- The extension test provides the `kernel.environment` / `kernel.build_dir`
  parameters so it passes on the lowest supported Symfony (7.0).

### Changed

- Dependency hygiene: `symfony/config` is no longer required and
  `symfony/framework-bundle` moved to `require-dev` (only the test kernel needs
  it).

## [8.0.0] - 2026-06-28

### Added

- RFC 6238 (TOTP) and RFC 4226 (HOTP) test vectors, Base32 round-trip,
  discrepancy-window and constant-time guard tests; CI on PHP 8.4.

### Changed

- Requires PHP 8.4 and Symfony `^7.0 || ^8.0` (runtime dependencies:
  `symfony/dependency-injection`, `symfony/http-kernel`, `symfony/yaml`).
- Source now passes PHPStan level 8 with no errors: added property and
  parameter/return type declarations on `Encoder\Base2n`, guarded the
  `unpack()`/`pack()` calls, and typed the bundle's `loadExtension()` config
  array. Base32 encode/decode output is unchanged (RFC vectors and round-trip
  tests prove it).
- PSR-4 throughout: the former global-namespace `lib/GoogleAuthenticator.php` and
  `lib/Base2n.php` were moved under `src/` (`…\Authenticator\GoogleAuthenticator`
  and `…\Encoder\Base2n`); all `require_once` calls removed.
- Bundle migrated to `AbstractBundle` (`loadExtension()`); the service stays
  autowired.
- `isValidBase5()` now returns a strict `bool` (was `bool|int`). Callers only
  ever used the result as a boolean, so the narrowing is behaviour-preserving.
- `getKeyURI()` now throws `\InvalidArgumentException` (was the generic
  `\Exception`) when the secret is not valid base32. `InvalidArgumentException`
  extends `Exception`, so existing `catch (\Exception)` blocks keep working.
- `getCode()` now builds the 8-byte counter with `pack('J')` instead of
  `pack('N')` + left padding. Byte-identical for moving factors below 2^32, but
  now also correct beyond it (removes the year-2106 / large-HOTP-counter overflow).
- **Default secret length changed from 32 to 20 bytes** (160 bit, the value
  recommended by RFC 4226 §4). 20 is a multiple of 5, so the Base32 output is now
  strictly RFC 4648 compliant and fully interoperable with authenticator apps.
  `generateSecret()` without arguments now returns a 32-character string (was 52).
  Previously stored secrets keep working unchanged. Custom lengths that are **not
  a multiple of 5 bytes** still produce a non-RFC-4648 final character and may not
  round-trip with third-party apps; prefer multiples of 5 (e.g. 20).

### Deprecated

- `getQRCodeGoogleUrl()` is deprecated via the native PHP 8.4 `#[\Deprecated]`
  attribute: it relies on the Google Charts API (`chart.googleapis.com`), which
  was shut down in 2024. Use `getKeyURI()` (the canonical otpauth URI) and render
  the QR code locally — e.g. with `jonasarts/phpqrcode-bundle`.

### Removed

- The `symfony/deprecation-contracts` dependency was removed; the deprecation is
  now emitted by the native attribute alone (no more double deprecation notice).

### Security

- `checkCode()` now uses `hash_equals()` for the code comparison (constant-time,
  removes a timing side-channel in the MFA verification path).
- `generateSecret()` now derives the secret directly from `random_bytes()`. The
  previous implementation mapped single random bytes onto printable ASCII via
  `% 127`, which introduced modulo bias and reduced entropy.
- `isValidBase5()` now validates the **whole** string against the base32 alphabet
  (anchored, case-insensitive). Previously it returned true if the input merely
  contained a single base32 character, so malformed secrets could pass the guard.

## [7.0.1]

- Fixed an issue with a PHP 8.4 nullable type declaration.

## [7.0.0]

- Requires PHP 8.2.

## [6.3.0]

- Requires PHP 8.1.
- Updated for the Symfony 6.3 branch.

## [6.0.4]

- Renamed files from `.yml` to `.yaml`.

## [6.0.3]

- Added `services.yaml` to register the authenticator service for dependency
  injection.

## [6.0.0]

- Update for PHP 8.* compatibility.
- Update for Symfony 5.* compatibility.
- Test release for Symfony 6.x (not ready for production).
