# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `GoogleAuthenticatorInterface`, registered as a public service alias of
  `GoogleAuthenticator`. Type-hint and mock the interface instead of the class.
- Local cleanup workflow: `composer fix` (Rector, then PHP-CS-Fixer),
  `composer check` (all gates, report only), and a versioned pre-commit hook
  (`.githooks/pre-commit`: cs-check, rector-check, phpstan; activate with
  `composer hooks`).

### Deprecated

- Extending `GoogleAuthenticator` is deprecated (`@final`; reported by Symfony's
  `DebugClassLoader`). The class becomes `final` in 9.0.

## [8.2.0] - 2026-11-28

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
