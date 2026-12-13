# Contributing

This bundle follows the shared jonasarts Symfony-bundle conventions.
**`registry2-bundle` is the canonical template**; this bundle is kept aligned
with it and checked by `registry2-bundle/tools/drift-lint.sh`.

This file and `CLAUDE.md` are `export-ignore`d — they live in the repository, not
in the Composer dist.

## Requirements

- PHP 8.3+ (the CI matrix runs 8.3, 8.4 and 8.5)
- Composer 2

No external services are needed for the test suites.

## Local workflow

```bash
composer install
composer hooks                  # once per clone: activate .githooks/pre-commit
composer cs-check               # PHP-CS-Fixer (report)
composer rector-check           # Rector (report)
composer phpstan                # PHPStan
composer test                   # unit suite
composer test-integration       # integration suite (boots a test kernel)
```

Apply all autofixes with `composer fix` (Rector, then PHP-CS-Fixer; or
individually with `composer rector` / `composer cs`), review them with
`git diff`, and run `composer check` before committing. CI only reports — it
never pushes fixes back. The pre-commit hook (`.githooks/pre-commit`) blocks
commits that fail `cs-check`, `rector-check` or `phpstan`. Always run
`composer normalize` after editing `composer.json`.

## Gold standard

- **composer.json**: no `version` field; `type: "symfony-bundle"`,
  `minimum-stability: "stable"`, `prefer-stable: true`,
  `config.sort-packages: true`. `require` is minimal — `php` plus the
  `symfony/*` runtime components at `^7.0 || ^8.0`. `symfony/yaml` is a **runtime**
  dependency (the bundle imports `config/services.yaml`). Dev tooling pinned:
  PHPUnit `^12.0 || ^13.0`, php-cs-fixer `^3.95`, phpstan `^2.0`, rector `^2.0`.
  Field order/format is owned by `composer normalize`; the bundle must pass
  `composer validate --strict` and `composer normalize --dry-run`.
- **Layout**: tests in `tests/` (lowercase); PHPUnit config `phpunit.dist.xml`;
  test suites `unit` (`tests/`) and `integration` (`tests/Integration/`).
- **Scripts**: `cs`, `cs-check`, `rector`, `rector-check`, `phpstan`,
  `test` (= `phpunit --testsuite unit`), `test-integration`, plus (local to
  this bundle) `fix`, `check` and `hooks`.
- **Docs**: `docs/index.md`, `01-install.md`, `02-basic-usage.md`, `docs/test.md`;
  changelog is the root `CHANGELOG.md` (Keep a Changelog + SemVer).
- **Class finality**: new classes are `final` (DTOs / value objects `final
  readonly`), except abstract bases, documented extension points and Doctrine
  entities. Existing non-final public classes get `@final` in a minor and become
  `final` in the next major; a service gets an interface + service alias first so
  it stays mockable. Rector's `FinalizeClassesWithoutChildrenRector` stays off.
- **Dist hygiene**: dev/test/doc/CI/tooling files are kept out of the dist via
  `.gitattributes export-ignore`. `composer.lock` is git-ignored.
- **Security policy**: `SECURITY.md` (supported versions, how to report a
  vulnerability) is user documentation and ships in the dist (not
  `export-ignore`d).

## CI gates

`.github/workflows/ci.yml` enforces on every push/PR: `composer validate
--strict`, `composer normalize --dry-run`, `cs-check`, `rector-check`,
`phpstan`, `composer-require-checker`, `composer-unused`, `composer audit`, the
unit suite on a PHP 8.3/8.4/8.5 × highest/lowest matrix, and the integration
suite on 8.3/8.4/8.5 with highest and on 8.3 with lowest dependencies (Symfony
7.0 raises deprecations inside `vendor/` on PHP 8.4+). The quality gates run on
PHP 8.4.

GitHub Actions are pinned to commit SHAs (version in a trailing comment) and
the CI tools to exact versions, Composer included (`tools: composer:X.Y.Z`, not
`composer:v2`: setup-php installs Composer in every job). Renovate keeps the pins
current — `helpers:pinGitHubActionDigests` for the actions, one regex
`customManagers` entry per setup-php tool (`composer`,
`composer-require-checker`, `composer-unused`) — and waits 3 days
(`minimumReleaseAge`) before it auto-merges an update. Every `actions/checkout`
step sets `persist-credentials: false`: `composer update` runs third-party
plugin code after the checkout, which must not find the `GITHUB_TOKEN` in
`.git/config`.

`composer-unused.php` ignores `symfony/yaml` — a real runtime dependency
(loader-imported `services.yaml`) that the tool cannot detect.

## Releasing

1. Move the `CHANGELOG.md` `Unreleased` section to the new version.
2. Ensure CI is green.
3. For a new major, check backward compatibility and bump SemVer accordingly.
4. Create the annotated tag on the release commit and push it; Packagist syncs
   via webhook. No GitHub release is created — the tag and `CHANGELOG.md` are
   the release record:
   `git tag -a vX.Y.Z -m "Release X.Y.Z" <commit> && git push origin vX.Y.Z`
5. Spot-check `composer archive` — no `tests/`, `docs/`, CI/tooling configs,
   `CONTRIBUTING.md` or `CLAUDE.md` in the dist.
