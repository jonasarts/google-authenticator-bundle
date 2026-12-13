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

use jonasarts\Bundle\GoogleAuthenticatorBundle\Authenticator\GoogleAuthenticator;
use jonasarts\Bundle\GoogleAuthenticatorBundle\Authenticator\GoogleAuthenticatorInterface;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;

return static function (ContainerConfigurator $container): void {
    $services = $container->services()
        ->defaults()
            ->autowire()
            ->autoconfigure()
            ->private();

    // Keep the service public so it stays fetchable by id / injectable.
    $services->set(GoogleAuthenticator::class)
        ->public();

    // Type-hint / mock this interface; it resolves to the service above.
    $services->alias(GoogleAuthenticatorInterface::class, GoogleAuthenticator::class)
        ->public();
};
