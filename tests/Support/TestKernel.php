<?php

declare(strict_types=1);

/*
 * This file is part of the jonasarts/google-authenticator-bundle package.
 *
 * (c) Jonas Hauser <symfony@jonasarts.com>
 *
 * This source file is subject to the MIT license that is bundled
 * with this source code in the file LICENSE.
 */

namespace jonasarts\Bundle\GoogleAuthenticatorBundle\Tests\Support;

use jonasarts\Bundle\GoogleAuthenticatorBundle\GoogleAuthenticatorBundle;
use Override;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Kernel;

/**
 * Minimal kernel to exercise the bundle in functional (KernelTestCase) tests.
 */
class TestKernel extends Kernel
{
    use MicroKernelTrait;

    #[Override]
    public function registerBundles(): iterable
    {
        return [
            new FrameworkBundle(),
            new GoogleAuthenticatorBundle(),
        ];
    }

    private function configureContainer(ContainerConfigurator $container): void
    {
        $container->extension('framework', [
            'secret' => 'google-authenticator-test',
            'test' => true,
            'http_method_override' => false,
            'php_errors' => ['log' => true],
        ]);
    }

    /**
     * Keep the kernel's project (and thus config) dir out of the bundle root: in
     * debug mode FrameworkBundle dumps `<project>/config/reference.php`, which
     * would otherwise land in this repo's `config/` and ship with the dist.
     */
    #[Override]
    public function getProjectDir(): string
    {
        return $this->tempDir();
    }

    #[Override]
    public function getCacheDir(): string
    {
        return $this->tempDir().'/cache/'.$this->environment;
    }

    #[Override]
    public function getLogDir(): string
    {
        return $this->tempDir().'/logs';
    }

    /**
     * Temp dir unique per checkout, PHP version and installed dependency set.
     *
     * The compiled container is not invalidated when vendor/ changes, so a
     * shared dir lets one checkout (e.g. PHP 8.3 + Symfony 7.4) load a container
     * compiled by another (PHP 8.5 + Symfony 8) and fail with missing classes.
     */
    private function tempDir(): string
    {
        $root = \dirname(__DIR__, 2);
        $installed = $root.'/vendor/composer/installed.json';
        $key = hash('xxh128', $root.'|'.\PHP_VERSION.'|'.(is_file($installed) ? (string) filemtime($installed) : ''));

        return sys_get_temp_dir().'/google-authenticator-bundle/'.$key;
    }
}
