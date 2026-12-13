# Contributing

This bundle follows the shared jonasarts package conventions. The **gold standard**
lives in one place, the `CONTRIBUTING.md` of
[registry2-bundle](https://github.com/jonasarts/registry2-bundle/blob/main/CONTRIBUTING.md#gold-standard-all-active-bundles),
and `registry2-bundle/tools/drift-lint.sh` checks every package against it. This file
lists only what is specific to this bundle and where it deviates.

This file and `CLAUDE.md` are `export-ignore`d — they live in the repository, not in the
Composer dist.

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

Apply all autofixes with `composer fix` (Rector, then PHP-CS-Fixer; or individually with
`composer rector` / `composer cs`), review them with `git diff`, and run
`composer check` before committing. CI only reports — it never pushes fixes back. The
pre-commit hook (`.githooks/pre-commit`) blocks commits that fail `cs-check`,
`rector-check` or `phpstan`. Always run `composer normalize` after editing
`composer.json`. Details: [docs/test.md](docs/test.md).

## Specific to this bundle

- **composer.json**: `require` is `php`, `symfony/config`, `symfony/dependency-injection`
  and `symfony/http-kernel`. `symfony/config` is needed at runtime by the PHP service
  loader and by `AbstractBundle`, but no class of the bundle names it, so
  `composer-unused.php` filters it (composer-unused would report it as unused).
- **Services**: `config/services.php` registers the `GoogleAuthenticator` service and the
  `GoogleAuthenticatorInterface` alias, both public; the integration test checks them
  against the real container.
- **Vendored code**: `src/Encoder/Base2n.php` comes from ademarre/binary-to-text-php
  v3.0.0 (MIT). It keeps its upstream copyright header (left out of PHP-CS-Fixer and of
  drift-lint's header check), is exempt from the finality convention, and local changes
  stay minimal and are listed in its docblock.
- **Docs**: no configuration, so `docs/02-basic-usage.md` follows `01-install.md`. No
  upgrade guide yet (no major since the house format).
- **CI**: no services. The integration suite runs lowest dependencies only on PHP 8.3:
  FrameworkBundle's lowest `symfony/cache-contracts` raises PHP 8.4 deprecations.

## Releasing

As in the gold standard: move the `CHANGELOG.md` `Unreleased` section to the new
version, make sure CI is green (including the backward-compatibility job), then create
and push the annotated tag (no GitHub release):
`git tag -a vX.Y.Z -m "Release X.Y.Z" <commit> && git push origin vX.Y.Z`. Spot-check
`composer archive` — no `tests/`, `docs/`, CI/tooling configs, `CONTRIBUTING.md` or
`CLAUDE.md`.
