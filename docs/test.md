# Testing the bundle

This bundle ships a real test suite plus the usual static-analysis and
code-style tooling. All commands are exposed as Composer scripts, mirroring the
other jonasarts bundles.

## Requirements

- PHP 8.3+
- Composer

No external services are needed. The unit suite is pure PHP; the integration
suite boots a small test kernel (`tests/Support/TestKernel.php`) in a temporary
directory.

## Install the dev dependencies

From the bundle root:

```bash
composer install
```

This pulls in PHPUnit, PHPStan, Rector and PHP-CS-Fixer (see `require-dev`).

## Composer scripts

| Command | What it runs |
|---------|--------------|
| `composer test` | PHPUnit – **unit** suite (default suite) |
| `composer test-integration` | PHPUnit – **integration** suite |
| `composer phpstan` | Static analysis (`phpstan.dist.neon`) |
| `composer cs-check` | PHP-CS-Fixer dry-run (report only) |
| `composer cs` | PHP-CS-Fixer – apply fixes |
| `composer rector-check` | Rector dry-run (report only) |
| `composer rector` | Rector – apply changes |
| `composer fix` | Rector, then PHP-CS-Fixer – apply all cleanups |
| `composer check` | All local gates, report only (validate, normalize, cs, rector, phpstan, both suites, audit) |
| `composer hooks` | Activate the repository's git hooks (`.githooks/`) |

CI only *reports* (dry-runs); it never pushes fixes back. Cleanups are applied
and reviewed locally:

```bash
composer fix      # Rector + PHP-CS-Fixer
git diff          # review the cleanups
composer check    # full local check before committing / tagging
```

`composer-require-checker check` and `composer-unused` are global tools and are
run separately (CI runs them too).

### Pre-commit hook

`.githooks/pre-commit` runs `cs-check`, `rector-check` and `phpstan` when a
commit touches PHP files, `composer.json` or `phpstan.dist.neon`, and aborts the
commit if anything needs cleaning. It never changes files itself: run
`composer fix`, review with `git diff`, stage and commit again. Activate it once
per clone with `composer hooks` (`git config core.hooksPath .githooks`). The
checks run against the working tree, not only the staged content.

## Test suite

Both suites are defined in `phpunit.dist.xml`, which reports every PHP error
level (`error_reporting=-1`) and fails on warnings, deprecations and risky
tests.

### unit — `tests/Unit/`

`GoogleAuthenticatorTest` exercises the TOTP/HOTP core against the official
specification:

- **RFC 6238 (TOTP)** and **RFC 4226 (HOTP)** test vectors, plus 64-bit HOTP
  counters (2^32 and `PHP_INT_MAX`) checked against values computed with an
  independent implementation (Python `hmac`).
- `verifyCode()`: matched slice, drift window and its bounds
  (`MAX_DISCREPANCY`), replay floor; `verifyHotp()`: look-ahead, no look-behind,
  argument validation.
- `withCodeLength()` (a configured copy; the shared instance stays unchanged)
  and the `digits` parameter of the key URI.
- Secret handling: generation (`random_bytes()`, deprecation below 16 bytes),
  a sweep over all 256 bytes for `isValidBase32()`, and normalization of
  whitespace, padding and case in `getCode()` / `getKeyURI()`.
- The constant-time comparison guard (`hash_equals()`, no `==`/`strcmp` on the
  code), label encoding of the key URI, and that the interface covers every
  public method.

`FinalityConventionTest` sweeps `src/`: every concrete class is final, marked
`@final` or a listed exception (`Base2n`, vendored third-party code; the bundle
class).

`ExceptionContractTest` sweeps `src/`: every `throw new` throws one of the
bundle's own exceptions (base interface `GoogleAuthenticatorException`), and
each of them is final and extends the SPL exception of the same name.

`Encoder/Base2nTest` (`tests/Unit/Encoder/`) covers the generic `Base2n` encoder, including options the
bundle itself does not use:

- **RFC 4648** Base32 and Base64 test vectors (padded), cross-checked against
  `base64_encode()`.
- A round-trip sweep over every bit width (1–8), padding option and input
  length up to 24 bytes.
- Case-insensitive and strict decoding, and the constructor's parameter
  validation.

### integration — `tests/Integration/`

`GoogleAuthenticatorBundleTest` boots the test kernel and checks the bundle
wiring: the service and the `GoogleAuthenticatorInterface` alias resolve to the
same instance, and both stay public in the real (non-test) container. The
kernel's temp dir is unique per checkout, PHP version and dependency set.

Run the suites:

```bash
composer test               # unit
composer test-integration   # integration
```

## Running a single test

```bash
vendor/bin/phpunit --testsuite unit --filter testCheckCode
```

## Coverage

Coverage needs Xdebug or PCOV. With one of them enabled:

```bash
XDEBUG_MODE=coverage vendor/bin/phpunit --testsuite unit,integration --coverage-text
```

The covered sources are restricted to `src/` (see the `<source>` block in
`phpunit.dist.xml`).

## Continuous integration

`.github/workflows/ci.yml` runs unit tests on a PHP 8.3 – 8.5 × highest/lowest
dependency matrix, integration tests on 8.3 – 8.5 with highest and on 8.3 with
lowest dependencies (FrameworkBundle's lowest `symfony/cache-contracts` raises
deprecations inside `vendor/` on 8.4+), and the quality gates (PHPStan on level
`max` over `src/` and `tests/`, `composer rector-check`, `composer cs-check`, …)
on PHP 8.4. The PHP 8.3 language level is enforced by Rector's `php83` set and
PHPStan's `phpVersion: 80300`. The `bc` job compares the public API with the
latest release tag (`roave/backward-compatibility-check`) and fails on any break,
unless `CHANGELOG.md` announces the next major (`Next release: X.0.0`). A green
pipeline is the release gate.

[Return to the index.](index.md)
