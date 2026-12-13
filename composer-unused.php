<?php

declare(strict_types=1);

use ComposerUnused\ComposerUnused\Configuration\Configuration;
use ComposerUnused\ComposerUnused\Configuration\NamedFilter;

// symfony/config is a real runtime dependency: the bundle imports
// config/services.php via $container->import(), whose PhpFileLoader extends
// Symfony\Component\Config\Loader\FileLoader, and AbstractBundle builds its
// extension on the Config component. composer-unused cannot see loader-based
// usage and falsely reports it as unused.
return static fn (Configuration $config): Configuration => $config
    ->addNamedFilter(NamedFilter::fromString('symfony/config'));
