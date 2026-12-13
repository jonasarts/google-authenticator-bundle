# CLAUDE.md — rules for AI changes to this bundle

This is a jonasarts Symfony bundle. **`registry2-bundle` is the canonical
template**; keep this bundle aligned (checked by `registry2-bundle/tools/drift-lint.sh`).
This file and `CONTRIBUTING.md` are `export-ignore`d.

## Always

- After editing `composer.json`, run `composer normalize` and
  `composer validate --strict`. `composer normalize` owns field order/format.
- Keep `require` minimal and correct: `php` + the `symfony/*` components used at
  runtime, at `^7.4 || ^8.0`. Services are configured in `config/services.php`
  (never YAML/XML). `symfony/config` stays in `require`: the PHP loader and
  `AbstractBundle` need it at runtime; composer-unused cannot see that and
  falsely flags it (ignored via `composer-unused.php`).
- Before claiming done, all gates must pass: `composer validate --strict`,
  `composer normalize --dry-run`, `composer cs-check`, `composer rector-check`,
  `composer phpstan`, `composer test`, `composer test-integration`,
  `composer audit`, plus `composer-require-checker check` and `composer-unused`.

## Never

- Never add a `version` field (Packagist uses the VCS tag).
- Never use `symfony/symfony`; depend on individual components.
- Never commit `composer.lock` (git-ignored; libraries don't ship a lock).
- Never rename the test dir away from lowercase `tests/`, or the config away from
  `phpunit.dist.xml`.
- Never delete user docs. Process docs (`MODERNIZATION.md`, `EXECUTION_PLAN.md`,
  `HANDOFF-*.md`, `docs/changes.md`) must not exist here.
- Never weaken a CI gate to make it pass; fix the cause.

## Conventions

- Tests: `tests/Unit`, `tests/Integration` (boots the test kernel) and
  `tests/Support` (the kernel); the suites `unit` and `integration` select their
  directory. `composer test` = unit; `composer test-integration` = integration.
- `phpunit.dist.xml` sets `<ini name="error_reporting" value="-1"/>` and fails
  on warnings, deprecations and risky tests. Never relax that.
- PHPStan runs on `level: max` over `src` and `tests`. Never add a baseline or
  lower the level; fix findings.
- Exceptions: the bundle throws only its own exceptions, all under one base
  interface (`Exception\GoogleAuthenticatorException extends Throwable`). Each
  concrete class is `final` and extends the SPL exception it replaces, so
  existing `catch` blocks keep working. `tests/Unit/ExceptionContractTest.php` sweeps
  every `throw new` in `src/`; never throw `\Exception` or a bare SPL exception.
- Error surface: PHPStan checks `@throws` (`exceptions.check.missingCheckedExceptionInThrows`
  and `tooWideThrowType: true`; `checkedExceptionClasses`:
  `GoogleAuthenticatorException`). Fix a finding by documenting the exception
  with `@throws`. Only a checked exception that cannot occur by construction gets
  a scoped `ignoreErrors` entry (identifier `missingType.checkedException`,
  message, path) with the reason as a comment; tests are exempt as a whole
  (`path: tests/*`). drift-lint checks both flags.
- The `GoogleAuthenticator` service is `public: true` so it stays fetchable /
  injectable and is not compiler-removed.
- `src/Encoder/Base2n.php` is vendored third-party code (ademarre/binary-to-text-php
  v3.0.0, MIT, unmaintained since 2015). Keep changes minimal and documented in
  its docblock; it is exempt from the `@final` convention, keeps its upstream
  copyright header and is therefore left out of PHP-CS-Fixer (`notPath`) and of
  drift-lint's header check.
- Docs: `docs/index.md`, numbered topics (contiguous), `docs/test.md`; every
  heading in ATX (`#`). Upgrade guides would be `UPGRADE-X.0.md` at the root.
  Changelog is the root `CHANGELOG.md` (Keep a Changelog + SemVer); top section
  is `Unreleased` until tagged; a planned major adds `Next release: X.0.0`.
- Every PHP file starts with the shared file header, kept by PHP-CS-Fixer's
  `header_comment` (except the vendored `Base2n`). The tool configs run on PHP
  8.3 too: `(new X())->` keeps its parentheses. Rector skips
  `RenameMethodRector` in `tests/`.
- New dev/test/doc artifacts must be added to `.gitattributes` as `export-ignore`.
- CI: GitHub Actions are pinned to commit SHAs (`uses: owner/action@<sha> # vX.Y.Z`),
  CI tools to exact versions, Composer included (`tools: composer:X.Y.Z`, never
  `composer:v2`; setup-php installs Composer in every job); Renovate keeps them
  current (`helpers:pinGitHubActionDigests` for actions, one regex
  `customManagers` entry per setup-php tool) with a 3-day `minimumReleaseAge`
  before auto-merge. Never switch back to floating tags.
- CI: the `bc` job (verbatim from registry2) checks backward compatibility against
  the latest `vX.Y.Z` tag; never silence a finding - restore compatibility or plan
  the major. `.editorconfig`, `.gitignore`, `renovate.json`, `.claude/settings.json`
  and `.githooks/pre-commit` are byte-identical to registry2's copies.
- CI: every `actions/checkout` step has `with: { persist-credentials: false }`
  (`composer update` runs third-party plugin code after the checkout; it must
  not find the `GITHUB_TOKEN` in `.git/config`).
- `SECURITY.md` (supported versions, reporting route) is user documentation:
  shipped in the dist, never `export-ignore`d.
- Class finality: new classes are `final` unless built for extension (abstract
  bases, documented extension points) or Doctrine entities (proxies subclass
  them). DTOs / value objects are `final readonly`. An existing non-final public
  class is never made `final` in a minor: mark it `@final` (docblock; Symfony's
  DebugClassLoader reports extensions as deprecations) and make it `final` in the
  next major. Give a service an interface (and a service alias) before it becomes
  final, so users can still mock it. Never enable Rector's
  `FinalizeClassesWithoutChildrenRector`: it finalizes public API without a
  deprecation period.
- A test kernel must override `getProjectDir()` (plus `getCacheDir()` /
  `getLogDir()`) to a `sys_get_temp_dir()` path, so nothing (e.g. FrameworkBundle's
  debug dump `config/reference.php`) is written into the bundle root.

## Releasing

- Release tags are always `vX.Y.Z` (annotated). Never create a bare `X.Y.Z` tag.
- Before tagging, run `git fetch --tags origin` and check both the remote tags
  and the Packagist version list: Packagist treats `X.Y.Z` and `vX.Y.Z` as the
  same version, so an existing tag in either form means the version is taken.
- Published stable versions are immutable on Packagist. Never move or re-create
  a published tag on a different commit; new code always gets a new version.
- Before tagging, move the `Unreleased` changelog section to `## [X.Y.Z] - <date>`
  and start a new, empty `## [Unreleased]` above it (checked by drift-lint).
- A release is the pushed annotated tag only, with the message `Release X.Y.Z`
  (`git tag -a vX.Y.Z -m "Release X.Y.Z" <commit>`); Packagist syncs via webhook.
  No GitHub release is created (no `gh` CLI / API token).

## Drift

When changing a shared convention, update the registry2 template first, then this
bundle, and confirm with `registry2-bundle/tools/drift-lint.sh`.
