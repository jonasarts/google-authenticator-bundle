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

namespace jonasarts\Bundle\GoogleAuthenticatorBundle\Tests\Unit\Encoder;

use ErrorException;
use jonasarts\Bundle\GoogleAuthenticatorBundle\Encoder\Base2n;
use jonasarts\Bundle\GoogleAuthenticatorBundle\Exception\InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Covers the generic Base2n options the bundle itself does not use
 * (padding, case-insensitive decoding, strict mode, parameter validation).
 */
class Base2nTest extends TestCase
{
    private const string RFC4648_BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    private const string RFC4648_BASE64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

    // ---------------------------------------------------------------------
    // RFC 4648 section 10 test vectors (padded encodings)
    // ---------------------------------------------------------------------

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function rfc4648Base32Provider(): iterable
    {
        yield 'empty' => ['', ''];
        yield 'f' => ['f', 'MY======'];
        yield 'fo' => ['fo', 'MZXQ===='];
        yield 'foo' => ['foo', 'MZXW6==='];
        yield 'foob' => ['foob', 'MZXW6YQ='];
        yield 'fooba' => ['fooba', 'MZXW6YTB'];
        yield 'foobar' => ['foobar', 'MZXW6YTBOI======'];
    }

    #[DataProvider('rfc4648Base32Provider')]
    public function testRfc4648Base32(string $raw, string $encoded): void
    {
        $base32 = new Base2n(5, self::RFC4648_BASE32, false, true, true);

        $this->assertSame($encoded, $base32->encode($raw));
        $this->assertSame($raw, $base32->decode($encoded));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function rfc4648Base64Provider(): iterable
    {
        yield 'empty' => ['', ''];
        yield 'f' => ['f', 'Zg=='];
        yield 'fo' => ['fo', 'Zm8='];
        yield 'foo' => ['foo', 'Zm9v'];
        yield 'foob' => ['foob', 'Zm9vYg=='];
        yield 'fooba' => ['fooba', 'Zm9vYmE='];
        yield 'foobar' => ['foobar', 'Zm9vYmFy'];
    }

    #[DataProvider('rfc4648Base64Provider')]
    public function testRfc4648Base64(string $raw, string $encoded): void
    {
        $base64 = new Base2n(6, self::RFC4648_BASE64, true, true, true);

        $this->assertSame($encoded, $base64->encode($raw));
        $this->assertSame($raw, $base64->decode($encoded));
        // Cross-check against PHP's native implementation.
        $this->assertSame(base64_encode($raw), $base64->encode($raw));
    }

    // ---------------------------------------------------------------------
    // Round-trip sweep over every bit width, option set and input length
    // ---------------------------------------------------------------------

    public function testRoundTripSweep(): void
    {
        for ($bits = 1; $bits <= 8; ++$bits) {
            // Alphabet of raw bytes chr(0) .. chr(2^n - 1); chr(255) is the pad
            // character and therefore only usable below 8 bits.
            $chars = implode('', array_map(chr(...), range(0, (1 << $bits) - 1)));

            foreach ([false, true] as $rightPadFinalBits) {
                foreach ($bits < 8 ? [false, true] : [false] as $padFinalGroup) {
                    $encoder = new Base2n($bits, $chars, true, $rightPadFinalBits, $padFinalGroup, "\xFF");

                    for ($length = 0; $length <= 24; ++$length) {
                        foreach ([0x00, 0x5A, 0xA5, 0xFF] as $seed) {
                            $raw = '';
                            for ($i = 0; $i < $length; ++$i) {
                                $raw .= chr(($seed + $i * 37) & 0xFF);
                            }

                            $this->assertSame(
                                $raw,
                                $encoder->decode($encoder->encode($raw), true),
                                \sprintf('bits=%d rightPad=%s padGroup=%s length=%d seed=0x%02X', $bits, var_export($rightPadFinalBits, true), var_export($padFinalGroup, true), $length, $seed),
                            );
                        }
                    }
                }
            }
        }
    }

    public function testRoundTripOfSingleZeroCharacterEncoding(): void
    {
        // With an 8-bit alphabet the byte "0" encodes to the single character
        // "0", which must decode back instead of being treated as empty input.
        $chars = implode('', array_map(chr(...), range(0, 255)));
        $encoder = new Base2n(8, $chars);

        $this->assertSame('0', $encoder->encode('0'));
        $this->assertSame('0', $encoder->decode('0'));
    }

    public function testDecodeOfPaddingOnlyInputYieldsEmptyStringWithoutWarning(): void
    {
        $base32 = new Base2n(5, self::RFC4648_BASE32, false, true, true);

        // Stripping the padding must stop at the start of the string instead of
        // reading offset -1 ("Uninitialized string offset" warning).
        set_error_handler(static function (int $errno, string $errstr): never {
            throw new ErrorException($errstr, 0, $errno);
        });

        try {
            foreach (['=', '====', '========'] as $encoded) {
                $this->assertSame('', $base32->decode($encoded), $encoded);
                $this->assertSame('', $base32->decode($encoded, true), $encoded);
            }
        } finally {
            restore_error_handler();
        }
    }

    // ---------------------------------------------------------------------
    // Case sensitivity and strict mode
    // ---------------------------------------------------------------------

    public function testCaseInsensitiveDecodeFallsBackToUpperCase(): void
    {
        $hex = new Base2n(4, '0123456789ABCDEF', false);

        $this->assertSame('foobar', $hex->decode('666f6f626172'));
    }

    public function testCaseInsensitiveDecodeFallsBackToLowerCase(): void
    {
        $hex = new Base2n(4, '0123456789abcdef', false);

        $this->assertSame('foobar', $hex->decode('666F6F626172'));
    }

    public function testCaseSensitiveDecodeSkipsOtherCase(): void
    {
        $hex = new Base2n(4, '0123456789ABCDEF', true);

        $this->assertNull($hex->decode('666f6f626172', true));
    }

    public function testStrictDecodeRejectsUnknownCharacter(): void
    {
        $base32 = new Base2n(5, self::RFC4648_BASE32, false, true, true);

        $this->assertNull($base32->decode('MZXW6!YTBOI======', true));
    }

    public function testNonStrictDecodeSkipsUnknownCharacter(): void
    {
        $base32 = new Base2n(5, self::RFC4648_BASE32, false, true, true);

        $this->assertSame('foobar', $base32->decode('MZXW6!YTBOI======'));
    }

    // ---------------------------------------------------------------------
    // Constructor validation
    // ---------------------------------------------------------------------

    public function testRejectsAlphabetShorterThanTwoCharacters(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('$chars must be a string of at least two characters');

        new Base2n(1, 'a');
    }

    public function testRejectsEmptyPadCharacter(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('$padCharacter must be a string of one character');

        new Base2n(5, self::RFC4648_BASE32, false, true, true, '');
    }

    public function testRejectsPadCharacterFromAlphabet(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('$padCharacter can not be a member of $chars');

        new Base2n(5, self::RFC4648_BASE32, true, true, true, 'A');
    }

    public function testRejectsPadCharacterFromAlphabetCaseInsensitively(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('$padCharacter can not be a member of $chars');

        new Base2n(5, self::RFC4648_BASE32, false, true, true, 'a');
    }

    public function testRejectsBitsPerCharacterBelowOne(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('$bitsPerCharacter can not be less than 1');

        new Base2n(0, '01');
    }

    public function testRejectsBitsPerCharacterTooLargeForAlphabet(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('$bitsPerCharacter can not be more than 3 given $chars length of 10 (max radix 8)');

        new Base2n(5, '0123456789');
    }

    public function testRejectsBitsPerCharacterAboveEight(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('$bitsPerCharacter can not be greater than 8');

        new Base2n(9, str_repeat('a', 512));
    }
}
