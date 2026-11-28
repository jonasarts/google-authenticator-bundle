<?php

declare(strict_types=1);

use Rector\Config\RectorConfig;

return RectorConfig::configure()
    ->withPaths([
        __DIR__ . '/src',
        __DIR__ . '/tests',
    ])
    ->withRootFiles()
    // PHP 8.3 language level: the bundle supports PHP >= 8.3, so no 8.4-only
    // syntax (e.g. `new Foo()->bar()` without parentheses) may be introduced.
    ->withPhpSets(php83: true)
    // Generic quality / dead-code / coding-style sets.
    ->withPreparedSets(
        deadCode: true,
        codeQuality: true,
        codingStyle: true,
    )
    // Symfony & PHPUnit sets matching the installed composer versions. The
    // rules ship with rector/rector itself (rector-symfony / rector-phpunit are
    // bundled), so they are active. CI runs Rector with the highest deps
    // (PHPUnit 13); the PHP 8.3 test jobs (PHPUnit 12) catch any rewrite that
    // would not work on the lower version.
    ->withComposerBased(
        phpunit: true,
        symfony: true,
    );
