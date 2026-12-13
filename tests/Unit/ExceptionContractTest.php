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

use jonasarts\Bundle\GoogleAuthenticatorBundle\Exception\GoogleAuthenticatorException;
use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use ReflectionClass;
use SplFileInfo;

/**
 * Exception convention (CLAUDE.md): the bundle throws only its own exceptions,
 * all under one base interface, each extending the SPL exception it replaces.
 */
final class ExceptionContractTest extends TestCase
{
    private const string SRC = __DIR__.'/../../src';

    /**
     * Swept over src/Exception/: every class is final, implements the base
     * interface and extends the SPL exception of the same short name, so a
     * `catch` for the SPL exception the bundle threw before keeps working.
     */
    public function testEveryOwnExceptionIsFinalAndExtendsItsSplException(): void
    {
        $classes = 0;

        foreach (glob(self::SRC.'/Exception/*.php') ?: [] as $file) {
            $class = 'jonasarts\Bundle\GoogleAuthenticatorBundle\Exception\\'.basename($file, '.php');
            if (!class_exists($class)) {
                continue; // the base interface
            }

            $reflection = new ReflectionClass($class);
            $this->assertTrue($reflection->isFinal(), $class.' is not final');
            $this->assertTrue($reflection->implementsInterface(GoogleAuthenticatorException::class), $class.' does not implement '.GoogleAuthenticatorException::class);
            $this->assertSame($reflection->getShortName(), get_parent_class($class), $class.' does not extend the SPL exception of the same name');
            ++$classes;
        }

        $this->assertSame(2, $classes);
    }

    /**
     * Swept over every PHP file in src/: each class thrown resolves, through the
     * file's imports, to a class that implements the base interface. A thrown
     * SPL exception, or \Exception itself, fails here.
     */
    public function testEveryThrownExceptionImplementsTheBaseInterface(): void
    {
        $throws = 0;

        /** @var SplFileInfo $file */
        foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator(self::SRC, RecursiveDirectoryIterator::SKIP_DOTS)) as $file) {
            if ('php' !== $file->getExtension()) {
                continue;
            }

            $code = (string) file_get_contents($file->getPathname());
            preg_match('/^namespace\s+([^;]+);/m', $code, $namespace);
            preg_match_all('/^use\s+([^;\s]+)(?:\s+as\s+(\w+))?;/m', $code, $uses, \PREG_SET_ORDER);
            preg_match_all('/\bthrow\s+new\s+(\\\\?[\w\\\\]+)/', $code, $thrown);

            $imports = [];
            foreach ($uses as $use) {
                $imports[$use[2] ?? substr(strrchr('\\'.$use[1], '\\') ?: '', 1)] = $use[1];
            }

            foreach ($thrown[1] as $class) {
                $resolved = match (true) {
                    str_starts_with($class, '\\') => substr($class, 1),
                    isset($imports[$class]) => $imports[$class],
                    default => ($namespace[1] ?? '').'\\'.$class,
                };

                $this->assertTrue(
                    is_subclass_of($resolved, GoogleAuthenticatorException::class),
                    sprintf('%s throws %s, which does not implement %s', $file->getFilename(), $resolved, GoogleAuthenticatorException::class),
                );
                ++$throws;
            }
        }

        // the sweep has to see the throw sites, or it proves nothing
        $this->assertGreaterThanOrEqual(14, $throws);
    }
}
