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

namespace jonasarts\Bundle\GoogleAuthenticatorBundle\Tests\Integration;

use jonasarts\Bundle\GoogleAuthenticatorBundle\Authenticator\GoogleAuthenticator;
use jonasarts\Bundle\GoogleAuthenticatorBundle\Authenticator\GoogleAuthenticatorInterface;
use jonasarts\Bundle\GoogleAuthenticatorBundle\Tests\Support\TestKernel;
use Override;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;

/**
 * Integration test: boots the TestKernel to prove the SF8 AbstractBundle wiring
 * registers the GoogleAuthenticator service from config/services.php and keeps
 * it fetchable from the (test) container. This also guards the runtime
 * dependency set: the bundle boots with only config, dependency-injection and
 * http-kernel at runtime.
 */
class GoogleAuthenticatorBundleTest extends KernelTestCase
{
    #[Override]
    protected static function getKernelClass(): string
    {
        return TestKernel::class;
    }

    #[Override]
    protected function tearDown(): void
    {
        restore_exception_handler();

        parent::tearDown();
    }

    public function testBundleBoots(): void
    {
        self::bootKernel();

        $this->assertTrue(self::getContainer()->has(GoogleAuthenticator::class));
    }

    public function testServiceIsInjectable(): void
    {
        self::bootKernel();

        $this->assertInstanceOf(
            GoogleAuthenticator::class,
            self::getContainer()->get(GoogleAuthenticator::class),
        );
    }

    public function testInterfaceAliasResolvesToTheSameService(): void
    {
        self::bootKernel();
        $container = self::getContainer();

        $this->assertTrue($container->has(GoogleAuthenticatorInterface::class));
        $this->assertSame(
            $container->get(GoogleAuthenticator::class),
            $container->get(GoogleAuthenticatorInterface::class),
        );
    }

    public function testInterfaceAliasIsPublic(): void
    {
        // Like the service itself, the alias stays fetchable from the real
        // (non-test) container.
        self::bootKernel();

        $this->assertTrue(self::$kernel?->getContainer()->has(GoogleAuthenticatorInterface::class));
    }

    public function testServiceIsPublic(): void
    {
        // CLAUDE.md: the service stays fetchable by id from the real (non-test)
        // container. self::getContainer() would also expose private services.
        self::bootKernel();
        $container = self::$kernel?->getContainer();

        $this->assertNotNull($container);
        $this->assertTrue($container->has(GoogleAuthenticator::class));
        $this->assertInstanceOf(GoogleAuthenticator::class, $container->get(GoogleAuthenticator::class));
    }
}
