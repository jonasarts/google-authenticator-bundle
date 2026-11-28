Testing the bundle
==================

This bundle ships a real test suite plus the usual static-analysis and
code-style tooling. All commands are exposed as Composer scripts, mirroring the
other jonasarts bundles.

## Requirements

- PHP 8.3+
- Composer

No external services are needed — the suite is pure unit tests.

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

The suite is defined in `phpunit.dist.xml`.

### unit — `tests/`

`GoogleAuthenticatorTest` exercises the TOTP/HOTP core against the official
specification:

- **RFC 6238 (TOTP)** and **RFC 4226 (HOTP)** test vectors.
- Base32 encode/decode round-trip (the `Encoder\Base2n` implementation).
- The discrepancy window (`checkCode()` accepting adjacent time steps).
- The constant-time comparison guard (`hash_equals()`), secret generation
  (`random_bytes()`-based, RFC-recommended length) and the base32 validation of
  supplied secrets.

`Encoder/Base2nTest` covers the generic `Base2n` encoder, including options the
bundle itself does not use:

- **RFC 4648** Base32 and Base64 test vectors (padded), cross-checked against
  `base64_encode()`.
- A round-trip sweep over every bit width (1–8), padding option and input
  length up to 24 bytes.
- Case-insensitive and strict decoding, and the constructor's parameter
  validation.

Run the suite:

```bash
composer test
# or
vendor/bin/phpunit --testsuite unit
```

## Running a single test

```bash
vendor/bin/phpunit --testsuite unit --filter testCheckCode
```

## Coverage

Coverage needs Xdebug or PCOV. With one of them enabled:

```bash
XDEBUG_MODE=coverage vendor/bin/phpunit --testsuite unit --coverage-text
```

The covered sources are restricted to `src/` (see the `<source>` block in
`phpunit.dist.xml`).

## Continuous integration

`.github/workflows/ci.yml` runs unit and integration tests on a PHP 8.3 – 8.5
matrix, and the quality gates (PHPStan, `composer rector-check`,
`composer cs-check`, …) on PHP 8.4. The PHP 8.3 language level is enforced by
Rector's `php83` set and PHPStan's `phpVersion: 80300`. A green pipeline is the
release gate.

[Return to the index.](index.md)
