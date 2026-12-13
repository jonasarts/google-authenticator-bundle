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

namespace jonasarts\Bundle\GoogleAuthenticatorBundle\Tests\Unit;

use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use ReflectionClass;
use SplFileInfo;

/**
 * Class finality convention (CLAUDE.md): every concrete class in src/ is final,
 * or marked @final (it becomes final in the next major), or a documented
 * exception.
 */
final class FinalityConventionTest extends TestCase
{
    /** Concrete classes that stay extensible, with the reason. */
    private const array EXCEPTIONS = [
        'jonasarts\Bundle\GoogleAuthenticatorBundle\Encoder\Base2n' => 'vendored third-party code; protected members are an upstream extension point',
        'jonasarts\Bundle\GoogleAuthenticatorBundle\GoogleAuthenticatorBundle' => 'bundle class',
    ];

    public function testEveryConcreteClassIsFinalMarkedFinalOrAnException(): void
    {
        $src = __DIR__.'/../../src';
        $checked = [];

        /** @var SplFileInfo $file */
        foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($src, RecursiveDirectoryIterator::SKIP_DOTS)) as $file) {
            if ('php' !== $file->getExtension()) {
                continue;
            }

            $relative = substr($file->getPathname(), \strlen($src) + 1, -4);
            $class = 'jonasarts\Bundle\GoogleAuthenticatorBundle\\'.str_replace('/', '\\', $relative);

            if (!class_exists($class)) {
                continue; // interface, trait or enum
            }

            $reflection = new ReflectionClass($class);
            if ($reflection->isAbstract()) {
                continue;
            }

            $checked[] = $class;

            if (\array_key_exists($class, self::EXCEPTIONS)) {
                $this->assertFalse($reflection->isFinal(), $class.' is listed as an exception but is final');

                continue;
            }

            $this->assertTrue(
                $reflection->isFinal() || 1 === preg_match('/^\s*\*\s*@final\b/m', (string) $reflection->getDocComment()),
                $class.' must be final or marked @final',
            );
        }

        // The sweep must actually have seen the classes, including every exception.
        $this->assertContains('jonasarts\Bundle\GoogleAuthenticatorBundle\Authenticator\GoogleAuthenticator', $checked);
        foreach (array_keys(self::EXCEPTIONS) as $exception) {
            $this->assertContains($exception, $checked, $exception.' is listed as an exception but no longer exists');
        }
    }
}
