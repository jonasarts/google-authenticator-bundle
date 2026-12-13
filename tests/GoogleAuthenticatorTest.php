<?php

declare(strict_types=1);

/*
 * This file is part of the GoogleAuthenticator bundle package.
 *
 * (c) Jonas Hauser <symfony@jonasarts.com>
 *
 * This file is based on Michael Kliewes GoogleAuthenticatorTest:
 * https://github.com/PHPGangsta/GoogleAuthenticator/blob/master/tests/GoogleAuthenticatorTest.php
 *
 * This source file is subject to the MIT license that is bundled
 * with this source code in the file LICENSE.
 */

namespace jonasarts\Bundle\GoogleAuthenticatorBundle\Tests;

use jonasarts\Bundle\GoogleAuthenticatorBundle\Authenticator\GoogleAuthenticator;
use jonasarts\Bundle\GoogleAuthenticatorBundle\Authenticator\GoogleAuthenticatorInterface;
use jonasarts\Bundle\GoogleAuthenticatorBundle\Exception\InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\IgnoreDeprecations;
use PHPUnit\Framework\TestCase;
use ReflectionClass;
use ReflectionMethod;

class GoogleAuthenticatorTest extends TestCase
{
    private GoogleAuthenticator $googleAuthenticator;

    protected function setUp(): void
    {
        $this->googleAuthenticator = new GoogleAuthenticator();
    }

    // ---------------------------------------------------------------------
    // RFC test vectors (the authoritative correctness checks)
    //
    // All vectors use the shared RFC secret "12345678901234567890" (20 bytes).
    // 20 is a multiple of 5 bytes, so its Base32 encoding has no partial final
    // group — meaning the encoding is identical to strict RFC 4648 and these
    // vectors validate the HOTP/TOTP core independently of the Base32 padding
    // behaviour.
    // ---------------------------------------------------------------------

    /** Base32 of ASCII "12345678901234567890" (RFC 4648, no padding). */
    private const string RFC_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

    /**
     * RFC 4226 Appendix D — HOTP, SHA1, 6 digits.
     * counter => expected code.
     *
     * @return list<array{int, string}>
     */
    public static function hotpRfc4226Provider(): array
    {
        return [
            [0, '755224'],
            [1, '287082'],
            [2, '359152'],
            [3, '969429'],
            [4, '338314'],
            [5, '254676'],
            [6, '287922'],
            [7, '162583'],
            [8, '399871'],
            [9, '520489'],
        ];
    }

    #[DataProvider('hotpRfc4226Provider')]
    public function testHotpRfc4226(int $counter, string $expected): void
    {
        // getCode() takes the moving factor (counter) directly; default 6 digits.
        $this->assertSame($expected, $this->googleAuthenticator->getCode(self::RFC_SECRET, $counter));
    }

    /**
     * RFC 6238 Appendix B — TOTP, SHA1, 8 digits.
     * The moving factor T = floor(unixTime / 30).
     * unixTime => expected code.
     *
     * @return list<array{int, string}>
     */
    public static function totpRfc6238Provider(): array
    {
        return [
            [59,          '94287082'],
            [1111111109,  '07081804'],
            [1111111111,  '14050471'],
            [1234567890,  '89005924'],
            [2000000000,  '69279037'],
            [20000000000, '65353130'],
        ];
    }

    #[DataProvider('totpRfc6238Provider')]
    public function testTotpRfc6238(int $unixTime, string $expected): void
    {
        $ga = $this->googleAuthenticator->withCodeLength(8);

        $t = (int) floor($unixTime / 30);

        $this->assertSame($expected, $ga->getCode(self::RFC_SECRET, $t));
    }

    // ---------------------------------------------------------------------
    // checkCode behaviour
    // ---------------------------------------------------------------------

    public function testCheckCodeAcceptsAndRejects(): void
    {
        $ga = $this->googleAuthenticator;
        $secret = 'VerifyMe';

        $code = $ga->getCode($secret);
        $this->assertTrue($ga->checkCode($secret, $code));

        $this->assertFalse($ga->checkCode($secret, 'Invalid'));
    }

    /**
     * checkCode() must accept codes within [t-discrepancy, t+discrepancy]
     * and reject codes outside that window.
     */
    public function testCheckCodeDiscrepancyWindow(): void
    {
        $ga = $this->googleAuthenticator;
        $secret = self::RFC_SECRET;

        // The current code is always accepted (robust across a 30s boundary
        // because the default +/-1 window covers the step on either side).
        $this->assertTrue($ga->checkCode($secret, $ga->getCode($secret)));

        $now = (int) floor(time() / 30);

        // A code well outside the default +/-1 window must be rejected ...
        $this->assertFalse($ga->checkCode($secret, $ga->getCode($secret, $now + 5)));

        // ... but accepted once the discrepancy is widened to cover it.
        $this->assertTrue($ga->checkCode($secret, $ga->getCode($secret, $now + 5), 5));
    }

    /**
     * Guard against reintroducing a non-constant-time comparison: checkCode()
     * must verify via hash_equals() and never with a loose/strict equality on
     * the user-supplied code.
     */
    public function testCheckCodeUsesConstantTimeComparison(): void
    {
        $file = (new ReflectionClass(GoogleAuthenticator::class))->getFileName();
        $this->assertIsString($file);
        $source = file_get_contents($file);
        $this->assertIsString($source);

        $this->assertStringContainsString('hash_equals(', $source);
        $this->assertDoesNotMatchRegularExpression('/[!=]==?\s*\$code\b/', $source);
        $this->assertDoesNotMatchRegularExpression('/\$code\s*[!=]==?/', $source);
        $this->assertDoesNotMatchRegularExpression('/\b(strcmp|strcasecmp|strncmp)\s*\(/', $source);
    }

    // ---------------------------------------------------------------------
    // verifyCode — slice-returning verification (replay-defense primitive)
    // ---------------------------------------------------------------------

    /**
     * A valid code returns its matched absolute slice (floor($atTime / 30));
     * an invalid code returns null.
     */
    public function testVerifyCodeReturnsMatchedSliceOrNull(): void
    {
        $ga = $this->googleAuthenticator;
        $secret = self::RFC_SECRET;

        $atTime = 1_700_000_000;
        $slice = (int) floor($atTime / 30);

        $code = $ga->getCode($secret, $slice);

        $this->assertSame($slice, $ga->verifyCode($secret, $code, 1, null, $atTime));
        $this->assertNull($ga->verifyCode($secret, 'Invalid', 1, null, $atTime));
    }

    /**
     * With discrepancy=1 the window [current-1, current+1] is accepted; a code
     * from current+2 falls outside the window and returns null.
     */
    public function testVerifyCodeDriftWindow(): void
    {
        $ga = $this->googleAuthenticator;
        $secret = self::RFC_SECRET;

        $atTime = 1_700_000_000;
        $current = (int) floor($atTime / 30);

        foreach ([-1, 0, 1] as $offset) {
            $code = $ga->getCode($secret, $current + $offset);
            $this->assertSame(
                $current + $offset,
                $ga->verifyCode($secret, $code, 1, null, $atTime),
                sprintf('offset %d must be accepted', $offset)
            );
        }

        // current+2 is outside the +/-1 window
        $this->assertNull($ga->verifyCode($secret, $ga->getCode($secret, $current + 2), 1, null, $atTime));
    }

    /**
     * The replay floor: a slice at or below $notBeforeSlice is never matched, so
     * a code cannot be redeemed twice; lowering the floor by one lets it back in.
     */
    public function testVerifyCodeReplayFloor(): void
    {
        $ga = $this->googleAuthenticator;
        $secret = self::RFC_SECRET;

        $atTime = 1_700_000_000;
        $matched = (int) floor($atTime / 30);
        $code = $ga->getCode($secret, $matched);

        // replaying with the last accepted slice as floor -> rejected
        $this->assertNull($ga->verifyCode($secret, $code, 1, $matched, $atTime));

        // a floor just below the matched slice still accepts it
        $this->assertSame($matched, $ga->verifyCode($secret, $code, 1, $matched - 1, $atTime));
    }

    // ---------------------------------------------------------------------
    // Base32 (Base2n) encoding
    // ---------------------------------------------------------------------

    public function testBaseEncoder(): void
    {
        $ga = $this->googleAuthenticator;

        // RFC 4648 base32 alphabet; case-insensitive
        $base32 = $ga->getBase5Encoder('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567');
        $encoded = $base32->encode('encode this');

        $this->assertSame('MVXGG33EMUQHI2DJOD', $encoded);
    }

    public function testBaseEncoderHex(): void
    {
        $ga = $this->googleAuthenticator;

        // RFC 4648 base32hex alphabet
        $base32hex = $ga->getBase5Encoder('0123456789ABCDEFGHIJKLMNOPQRSTUV');
        $encoded = $base32hex->encode('encode this');

        $this->assertSame('CLN66RR4CKG78Q39E3', $encoded);
    }

    public function testBaseEncoderForSecretWithoutPadding(): void
    {
        $ga = $this->googleAuthenticator;

        $base32 = $ga->getBase5Encoder();
        $secret = $base32->encode('SECRET');

        $this->assertSame('KNCUGUSFKE', $secret);
    }

    /**
     * Encode/decode must round-trip losslessly, including edge cases: the empty
     * string, lengths not divisible by 5 bytes, and the full byte range.
     *
     * @return array<string, array{string}>
     */
    public static function roundtripProvider(): array
    {
        return [
            'empty' => [''],
            '1 byte' => ["\x00"],
            '4 bytes' => ['ABCD'],
            '5 bytes' => ['ABCDE'],
            '6 bytes' => ['ABCDEF'],
            'text' => ['encode this'],
            'full range' => [implode('', array_map(chr(...), range(0, 255)))],
        ];
    }

    #[DataProvider('roundtripProvider')]
    public function testBase32Roundtrip(string $raw): void
    {
        $base32 = $this->googleAuthenticator->getBase5Encoder();

        $encoded = $base32->encode($raw);
        $decoded = $base32->decode($encoded);

        $this->assertSame($raw, $decoded);
    }

    // ---------------------------------------------------------------------
    // Secret generation
    // ---------------------------------------------------------------------

    public function testGenerateSecretLengthDefault(): void
    {
        $ga = $this->googleAuthenticator;

        $secret = $ga->generateSecret(); // default is 20 bytes of entropy (RFC 4226 §4)
        $this->assertSame(32, strlen($secret)); // ceil(20 / 5 * 8) = 32

        $plain = $ga->getBase5Encoder()->decode($secret);
        $this->assertNotNull($plain);
        $this->assertSame(20, strlen($plain));

        // the default length is a multiple of 5 bytes => strictly RFC 4648 base32
        $this->assertSame($secret, $ga->getBase5Encoder()->encode($plain));
    }

    public function testGenerateSecretLength(): void
    {
        $ga = $this->googleAuthenticator;

        for ($i = 0; $i < 100; ++$i) {
            $secret = $ga->generateSecret($i);
            $this->assertSame(
                (int) ceil($i / 5 * 8),
                strlen($secret),
                sprintf('iteration %d', $i)
            );

            $plain = $ga->getBase5Encoder()->decode($secret);
            $this->assertSame($i, strlen((string) $plain));
        }
    }

    public function testGenerateSecretIsUnique(): void
    {
        $ga = $this->googleAuthenticator;

        $a = $ga->generateSecret();
        $b = $ga->generateSecret();

        $this->assertNotSame($a, $b, 'two generated secrets must not be identical');
    }

    // ---------------------------------------------------------------------
    // Key URI
    // ---------------------------------------------------------------------

    public function testGetKeyUri(): void
    {
        $ga = $this->googleAuthenticator;

        $secret = 'Secret';
        $issuer = 'GoogleAuthenticator';
        $accountname = 'test@localhost';
        $prefix = 'Test';

        // totp with prefix; the secret is written in canonical upper case
        $uri = $ga->getKeyURI($issuer, $accountname, $secret, $prefix);
        $this->assertSame(
            'otpauth://totp/'.$prefix.':'.rawurlencode($accountname).'?secret=SECRET&issuer='.$issuer,
            $uri
        );

        // hotp with counter
        $uri = $ga->getKeyURI($issuer, $accountname, $secret, $prefix, 'hotp', 100);
        $this->assertSame(
            'otpauth://hotp/'.$prefix.':'.rawurlencode($accountname).'?secret=SECRET&issuer='.$issuer.'&counter=100',
            $uri
        );
    }

    public function testGetKeyUriRejectsInvalidSecret(): void
    {
        $this->expectException(InvalidArgumentException::class);

        // '0' and '1' are not part of the RFC 4648 base32 alphabet
        $this->googleAuthenticator->getKeyURI('Issuer', 'account', '0110');
    }

    /**
     * isValidBase32() must validate the WHOLE string, not just contain one base32
     * character. counter-example => expected validity.
     *
     * @return array<string, array{string, bool}>
     */
    public static function isValidBase32Provider(): array
    {
        return [
            // valid (case-insensitive, unpadded base32)
            'rfc secret' => ['GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', true],
            'uppercase' => ['ABCDEFGH', true],
            'lowercase' => ['verifyme', true],
            'digits 2-7' => ['ABC234567', true],
            // invalid
            'empty' => ['', false],
            'contains 0/1' => ['0110', false],
            'contains 8/9' => ['ABCD89', false],
            'punctuation' => ['hello!', false],
            'whitespace' => ['ABCD EFGH', false],
            'padding' => ['ABCDEF==', false],
            'mostly junk one valid char' => ['----A----', false],
        ];
    }

    #[DataProvider('isValidBase32Provider')]
    public function testIsValidBase32(string $secret, bool $expected): void
    {
        $this->assertSame($expected, $this->googleAuthenticator->isValidBase32($secret));
    }

    #[DataProvider('isValidBase32Provider')]
    #[IgnoreDeprecations]
    public function testDeprecatedIsValidBase5IsAnAlias(string $secret, bool $expected): void
    {
        $this->assertSame($expected, $this->googleAuthenticator->isValidBase5($secret));
    }

    /**
     * Sweep: every byte inserted at the start, middle and end of a valid secret.
     * Oracle: the string consists only of RFC 4648 base32 letters (any case).
     */
    public function testIsValidBase32SweepOverAllBytes(): void
    {
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz234567';

        for ($byte = 0; $byte <= 255; ++$byte) {
            $char = \chr($byte);

            foreach ([$char.'ABCDEFGH', 'ABCD'.$char.'EFGH', 'ABCDEFGH'.$char] as $candidate) {
                $expected = strspn($candidate, $alphabet) === \strlen($candidate);

                $this->assertSame(
                    $expected,
                    $this->googleAuthenticator->isValidBase32($candidate),
                    \sprintf('byte 0x%02X in %s', $byte, bin2hex($candidate)),
                );
            }
        }
    }

    /**
     * The deprecated Google Charts helper still works but emits a deprecation.
     */
    #[IgnoreDeprecations]
    public function testGetQRCodeGoogleUrlIsStillFunctional(): void
    {
        $ga = $this->googleAuthenticator;

        $url = $ga->getQRCodeGoogleUrl('GoogleAuthenticator', 'test@localhost', 'Secret', 'Test');

        $urlParts = parse_url($url);
        $this->assertSame('https', $urlParts['scheme'] ?? null);
        $this->assertSame('chart.googleapis.com', $urlParts['host'] ?? null);
    }

    // ---------------------------------------------------------------------
    // Code length & misc
    // ---------------------------------------------------------------------

    #[IgnoreDeprecations]
    public function testSetCodeLengthClampsAndIsFluent(): void
    {
        $ga = $this->googleAuthenticator;

        // fluent interface
        $this->assertSame($ga, $ga->setCodeLength(8));
        $this->assertSame(8, \strlen($ga->getCode(self::RFC_SECRET, 0)));

        // values below 6 are clamped to 6
        $ga->setCodeLength(3);
        $this->assertSame(6, \strlen($ga->getCode(self::RFC_SECRET, 0)));
    }

    public function testGeneratedSecretIsValidBase32(): void
    {
        $ga = $this->googleAuthenticator;

        for ($i = 0; $i < 20; ++$i) {
            $this->assertTrue($ga->isValidBase32($ga->generateSecret()));
        }
    }

    public function testGetCodeIsCaseInsensitiveForSecret(): void
    {
        $ga = $this->googleAuthenticator;

        // decode() is case-insensitive, so the same secret in either case must
        // produce the same one-time code.
        $this->assertSame(
            $ga->getCode(self::RFC_SECRET, 0),
            $ga->getCode(strtolower(self::RFC_SECRET), 0)
        );
    }

    public function testGetKeyUriWithoutPrefixIsTotpWithoutCounter(): void
    {
        $ga = $this->googleAuthenticator;

        $uri = $ga->getKeyURI('My Issuer', 'john doe@example.com', 'ABCDEF');

        $this->assertSame(
            'otpauth://totp/john%20doe%40example.com?secret=ABCDEF&issuer=My%20Issuer',
            $uri
        );
        $this->assertStringNotContainsString('counter=', $uri);
    }

    public function testCheckCodeRejectsEmptyAndWrongCode(): void
    {
        $ga = $this->googleAuthenticator;

        $this->assertFalse($ga->checkCode(self::RFC_SECRET, ''));
        $this->assertFalse($ga->checkCode(self::RFC_SECRET, 'not-a-code'));
    }

    // ---------------------------------------------------------------------
    // Code length in the key URI, length bounds, secret and type validation
    // ---------------------------------------------------------------------

    public function testGetKeyUriAnnouncesNonDefaultCodeLength(): void
    {
        $ga = $this->googleAuthenticator;

        // Default 6 digits: URI unchanged, apps assume 6.
        $this->assertStringNotContainsString('digits=', $ga->getKeyURI('Issuer', 'account', self::RFC_SECRET));

        // Any other length must be announced, or the app shows 6-digit codes
        // that never match the server's 7/8-digit codes.
        foreach ([7, 8] as $length) {
            $configured = $ga->withCodeLength($length);
            $this->assertStringEndsWith('&digits='.$length, $configured->getKeyURI('Issuer', 'account', self::RFC_SECRET));
            $this->assertStringContainsString('&digits='.$length, $configured->getKeyURI('Issuer', 'account', self::RFC_SECRET, '', 'hotp', 5));
        }
    }

    #[IgnoreDeprecations]
    public function testSetCodeLengthAcceptsUpToEightDigitsAndRejectsMore(): void
    {
        $ga = $this->googleAuthenticator;

        for ($length = 6; $length <= 8; ++$length) {
            $this->assertSame($length, \strlen($ga->setCodeLength($length)->getCode(self::RFC_SECRET, 0)));
        }

        for ($length = 9; $length <= 64; ++$length) {
            try {
                $ga->setCodeLength($length);
                $this->fail(\sprintf('setCodeLength(%d) must be rejected', $length));
            } catch (InvalidArgumentException $e) {
                $this->assertStringContainsString('must not exceed 8 digits', $e->getMessage());
            }
        }

        // A rejected length leaves the previous setting untouched.
        $this->assertSame(8, \strlen($ga->getCode(self::RFC_SECRET, 0)));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function invalidSecretProvider(): iterable
    {
        yield 'empty' => [''];
        yield 'whitespace only' => ['   '];
        yield 'padding only' => ['===='];
        yield 'invalid characters' => ['not!valid#'];
        yield 'digits outside alphabet' => ['0110'];
        yield 'padding in the middle' => ['GEZD==GNBV'];
    }

    #[DataProvider('invalidSecretProvider')]
    public function testGetCodeRejectsInvalidSecret(string $secret): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('secret is not a valid base32 string');

        $this->googleAuthenticator->getCode($secret, 0);
    }

    #[DataProvider('invalidSecretProvider')]
    public function testVerifyAndCheckCodeRejectInvalidSecret(string $secret): void
    {
        $ga = $this->googleAuthenticator;

        // Even when the replay floor skips every slice (no code is computed),
        // an invalid secret must not silently yield "no match".
        foreach ([
            static fn () => $ga->verifyCode($secret, '123456', 1, \PHP_INT_MAX),
            static fn () => $ga->checkCode($secret, '123456'),
        ] as $call) {
            try {
                $call();
                $this->fail('invalid secret must be rejected');
            } catch (InvalidArgumentException $e) {
                $this->assertSame('secret is not a valid base32 string', $e->getMessage());
            }
        }
    }

    public function testGetCodeToleratesWhitespaceAndTrailingPadding(): void
    {
        $ga = $this->googleAuthenticator;
        $expected = $ga->getCode(self::RFC_SECRET, 0);

        $this->assertSame($expected, $ga->getCode(implode(' ', str_split(self::RFC_SECRET, 4)), 0));
        $this->assertSame($expected, $ga->getCode(self::RFC_SECRET."\n", 0));
        $this->assertSame($expected, $ga->getCode(self::RFC_SECRET.'====', 0));
    }

    public function testGetKeyUriRejectsUnknownType(): void
    {
        foreach (['x/y?z', 'sha1', '', 'totp2'] as $type) {
            try {
                $this->googleAuthenticator->getKeyURI('Issuer', 'account', self::RFC_SECRET, '', $type);
                $this->fail(\sprintf('type "%s" must be rejected', $type));
            } catch (InvalidArgumentException $e) {
                // The caller-supplied value is not echoed back into the message.
                $this->assertSame('type must be "totp" or "hotp"', $e->getMessage());
            }
        }
    }

    public function testGetKeyUriNormalizesTypeCase(): void
    {
        $this->assertStringStartsWith('otpauth://totp/', $this->googleAuthenticator->getKeyURI('Issuer', 'account', self::RFC_SECRET, '', 'TOTP'));
        $this->assertStringStartsWith('otpauth://hotp/', $this->googleAuthenticator->getKeyURI('Issuer', 'account', self::RFC_SECRET, '', 'Hotp'));
    }

    // ---------------------------------------------------------------------
    // Interface and finality
    // ---------------------------------------------------------------------

    public function testImplementsInterface(): void
    {
        $this->assertInstanceOf(GoogleAuthenticatorInterface::class, $this->googleAuthenticator);
    }

    public function testInterfaceCoversEveryPublicMethod(): void
    {
        // Deliberately outside the interface: the encoder is an implementation
        // detail; getQRCodeGoogleUrl(), setCodeLength() and isValidBase5() are
        // deprecated and will be removed.
        $excluded = ['getBase5Encoder', 'getQRCodeGoogleUrl', 'setCodeLength', 'isValidBase5'];

        $public = array_map(
            static fn (ReflectionMethod $m): string => $m->getName(),
            (new ReflectionClass(GoogleAuthenticator::class))->getMethods(ReflectionMethod::IS_PUBLIC),
        );

        $this->assertNotEmpty($public);

        foreach ($public as $method) {
            if (\in_array($method, $excluded, true)) {
                $this->assertFalse(method_exists(GoogleAuthenticatorInterface::class, $method), $method.' must not be part of the interface');

                continue;
            }

            $this->assertTrue(method_exists(GoogleAuthenticatorInterface::class, $method), $method.' is public but missing from GoogleAuthenticatorInterface');
        }
    }

    public function testClassIsMarkedFinalForTheNextMajor(): void
    {
        $doc = (string) (new ReflectionClass(GoogleAuthenticator::class))->getDocComment();

        // Symfony's DebugClassLoader turns this into a deprecation for subclasses.
        $this->assertMatchesRegularExpression('/^\s*\*\s*@final\b/m', $doc);
        $this->assertFalse((new ReflectionClass(GoogleAuthenticator::class))->isFinal(), 'real final only in the next major');
    }

    // ---------------------------------------------------------------------
    // Immutable code length
    // ---------------------------------------------------------------------

    public function testWithCodeLengthReturnsConfiguredCopy(): void
    {
        $ga = $this->googleAuthenticator;
        $eight = $ga->withCodeLength(8);

        $this->assertNotSame($ga, $eight);
        $this->assertInstanceOf(GoogleAuthenticator::class, $eight);
        $this->assertSame('84755224', $eight->getCode(self::RFC_SECRET, 0));

        // The original (shared) instance is untouched.
        $this->assertSame('755224', $ga->getCode(self::RFC_SECRET, 0));
        $this->assertStringNotContainsString('digits=', $ga->getKeyURI('Issuer', 'account', self::RFC_SECRET));
    }

    public function testWithCodeLengthAcceptsSixToEightDigitsOnly(): void
    {
        for ($length = -5; $length <= 64; ++$length) {
            try {
                $configured = $this->googleAuthenticator->withCodeLength($length);
                $this->assertTrue($length >= 6 && $length <= 8, \sprintf('withCodeLength(%d) must be rejected', $length));
                $this->assertSame($length, \strlen($configured->getCode(self::RFC_SECRET, 0)));
            } catch (InvalidArgumentException $e) {
                $this->assertFalse($length >= 6 && $length <= 8, \sprintf('withCodeLength(%d) must be accepted', $length));
                $this->assertSame(\sprintf('code length must be between 6 and 8 digits (RFC 4226), %d given', $length), $e->getMessage());
            }
        }
    }

    // ---------------------------------------------------------------------
    // Drift window bounds
    // ---------------------------------------------------------------------

    public function testDiscrepancyIsBounded(): void
    {
        $ga = $this->googleAuthenticator;
        $max = GoogleAuthenticatorInterface::MAX_DISCREPANCY;

        foreach ([-1, -5, \PHP_INT_MIN, $max + 1, 100, \PHP_INT_MAX] as $discrepancy) {
            foreach ([
                static fn () => $ga->verifyCode(self::RFC_SECRET, '123456', $discrepancy, null, 1_700_000_000),
                static fn () => $ga->checkCode(self::RFC_SECRET, '123456', $discrepancy),
            ] as $call) {
                try {
                    $call();
                    $this->fail(\sprintf('discrepancy %d must be rejected', $discrepancy));
                } catch (InvalidArgumentException $e) {
                    $this->assertSame(\sprintf('discrepancy must be between 0 and %d, %d given', $max, $discrepancy), $e->getMessage());
                }
            }
        }

        // The whole allowed range works; both edges of the window still match.
        $atTime = 1_700_000_000;
        $current = intdiv($atTime, 30);
        for ($discrepancy = 0; $discrepancy <= $max; ++$discrepancy) {
            foreach ([$current + $discrepancy, $current - $discrepancy] as $edge) {
                $this->assertSame($edge, $ga->verifyCode(self::RFC_SECRET, $ga->getCode(self::RFC_SECRET, $edge), $discrepancy, null, $atTime));
            }
        }
    }

    public function testZeroDiscrepancyAcceptsOnlyTheCurrentSlice(): void
    {
        $ga = $this->googleAuthenticator;
        $atTime = 1_700_000_000;
        $current = intdiv($atTime, 30);

        $this->assertSame($current, $ga->verifyCode(self::RFC_SECRET, $ga->getCode(self::RFC_SECRET, $current), 0, null, $atTime));
        $this->assertNull($ga->verifyCode(self::RFC_SECRET, $ga->getCode(self::RFC_SECRET, $current - 1), 0, null, $atTime));
        $this->assertNull($ga->verifyCode(self::RFC_SECRET, $ga->getCode(self::RFC_SECRET, $current + 1), 0, null, $atTime));
    }

    // ---------------------------------------------------------------------
    // HOTP: 64-bit counters and verification
    // ---------------------------------------------------------------------

    /**
     * Expected values computed with Python's hmac/hashlib (an independent
     * implementation), RFC secret "12345678901234567890".
     *
     * @return iterable<string, array{int, string}>
     */
    public static function hotp64BitProvider(): iterable
    {
        yield '2^32 - 1' => [4294967295, '117190'];
        yield '2^32' => [4294967296, '999456'];
        yield '2^32 + 1' => [4294967297, '108930'];
        yield 'PHP_INT_MAX' => [\PHP_INT_MAX, '181742'];
    }

    #[DataProvider('hotp64BitProvider')]
    public function testHotpCoversTheFull64BitCounterRange(int $counter, string $expected): void
    {
        $this->assertSame($expected, $this->googleAuthenticator->getCode(self::RFC_SECRET, $counter));
    }

    #[DataProvider('hotpRfc4226Provider')]
    public function testVerifyHotpMatchesRfc4226Vectors(int $counter, string $code): void
    {
        $this->assertSame($counter, $this->googleAuthenticator->verifyHotp(self::RFC_SECRET, $code, $counter));
    }

    public function testVerifyHotpLookAheadWindow(): void
    {
        $ga = $this->googleAuthenticator;
        $code = $ga->getCode(self::RFC_SECRET, 7);

        $this->assertSame(7, $ga->verifyHotp(self::RFC_SECRET, $code, 5, 2));
        $this->assertNull($ga->verifyHotp(self::RFC_SECRET, $code, 5, 1));
        // No look-behind: an already used counter never matches again.
        $this->assertNull($ga->verifyHotp(self::RFC_SECRET, $code, 8, 5));
        $this->assertNull($ga->verifyHotp(self::RFC_SECRET, 'Invalid', 5, 2));

        // Near the top of the counter range the window stops instead of overflowing.
        $top = $ga->getCode(self::RFC_SECRET, \PHP_INT_MAX);
        $this->assertSame(\PHP_INT_MAX, $ga->verifyHotp(self::RFC_SECRET, $top, \PHP_INT_MAX - 1, GoogleAuthenticatorInterface::MAX_DISCREPANCY));
        // Without a match the window runs into the top of the range and must end there.
        $this->assertNull($ga->verifyHotp(self::RFC_SECRET, 'Invalid', \PHP_INT_MAX - 1, GoogleAuthenticatorInterface::MAX_DISCREPANCY));
    }

    public function testVerifyHotpValidatesItsArguments(): void
    {
        $ga = $this->googleAuthenticator;
        $max = GoogleAuthenticatorInterface::MAX_DISCREPANCY;

        $cases = [
            'negative counter' => [static fn () => $ga->verifyHotp(self::RFC_SECRET, '755224', -1), 'counter must not be negative, -1 given'],
            'negative look-ahead' => [static fn () => $ga->verifyHotp(self::RFC_SECRET, '755224', 0, -1), \sprintf('look-ahead must be between 0 and %d, -1 given', $max)],
            'look-ahead too large' => [static fn () => $ga->verifyHotp(self::RFC_SECRET, '755224', 0, $max + 1), \sprintf('look-ahead must be between 0 and %d, %d given', $max, $max + 1)],
            'invalid secret' => [static fn () => $ga->verifyHotp('', '755224', 0), 'secret is not a valid base32 string'],
        ];

        foreach ($cases as $name => [$call, $message]) {
            try {
                $call();
                $this->fail($name.' must be rejected');
            } catch (InvalidArgumentException $e) {
                $this->assertSame($message, $e->getMessage(), $name);
            }
        }
    }

    // ---------------------------------------------------------------------
    // Key URI: secret normalization and label encoding
    // ---------------------------------------------------------------------

    public function testGetKeyUriNormalizesTheSecret(): void
    {
        $ga = $this->googleAuthenticator;
        $expected = 'otpauth://totp/account?secret='.self::RFC_SECRET.'&issuer=Issuer';

        foreach ([
            strtolower(self::RFC_SECRET),
            implode(' ', str_split(self::RFC_SECRET, 4)),
            self::RFC_SECRET."\n",
            "\t".self::RFC_SECRET."\r\n",
            self::RFC_SECRET.'====',
            self::RFC_SECRET."====\n",
        ] as $secret) {
            $this->assertSame($expected, $ga->getKeyURI('Issuer', 'account', $secret), bin2hex($secret));
        }
    }

    public function testGetKeyUriEncodesThePrefixAndIgnoresABlankOne(): void
    {
        $ga = $this->googleAuthenticator;

        $this->assertSame(
            'otpauth://totp/My%20Co%3Ax:a%40b.c?secret=ABCDEF&issuer=Acme%20%26%20Co',
            $ga->getKeyURI('Acme & Co', 'a@b.c', 'ABCDEF', 'My Co:x'),
        );
        $this->assertSame(
            'otpauth://totp/a%40b.c?secret=ABCDEF&issuer=Acme',
            $ga->getKeyURI('Acme', 'a@b.c', 'ABCDEF', '   '),
        );
    }

    // ---------------------------------------------------------------------
    // Weak secrets
    // ---------------------------------------------------------------------

    public function testGenerateSecretBelowSixteenBytesIsDeprecated(): void
    {
        $deprecations = [];
        set_error_handler(static function (int $errno, string $errstr) use (&$deprecations): bool {
            if (\E_USER_DEPRECATED === $errno) {
                $deprecations[] = $errstr;
            }

            return true;
        });

        try {
            foreach ([0, 1, 10, 15] as $length) {
                $deprecations = [];
                $this->googleAuthenticator->generateSecret($length);
                $this->assertCount(1, $deprecations, \sprintf('%d bytes', $length));
                $this->assertStringContainsString('less than 16 bytes is deprecated since 8.3.0', implode("\n", $deprecations));
            }

            foreach ([16, 20, 32] as $length) {
                $deprecations = [];
                $this->googleAuthenticator->generateSecret($length);
                $this->assertSame([], $deprecations, \sprintf('%d bytes', $length));
            }
        } finally {
            restore_error_handler();
        }
    }

    // ---------------------------------------------------------------------
    // Short secrets (RFC 4226 R6: at least 128 bit) and counter bounds
    // ---------------------------------------------------------------------

    /**
     * Sweep: secrets of 1 to 30 base32 characters. Every entry point warns once
     * per call exactly when the decoded key is shorter than 16 bytes.
     */
    public function testShortSecretsAreDeprecatedOncePerCall(): void
    {
        $ga = $this->googleAuthenticator;
        $calls = [
            'getCode' => static fn (string $s) => $ga->getCode($s, 0),
            'verifyCode' => static fn (string $s) => $ga->verifyCode($s, '000000', GoogleAuthenticatorInterface::MAX_DISCREPANCY, null, 1_700_000_000),
            'verifyHotp' => static fn (string $s) => $ga->verifyHotp($s, '000000', 0, GoogleAuthenticatorInterface::MAX_DISCREPANCY),
            'checkCode' => static fn (string $s) => $ga->checkCode($s, '000000'),
            'getKeyURI' => static fn (string $s) => $ga->getKeyURI('Issuer', 'account', $s),
        ];

        $deprecations = [];
        set_error_handler(static function (int $errno, string $errstr) use (&$deprecations): bool {
            if (\E_USER_DEPRECATED === $errno) {
                $deprecations[] = $errstr;
            }

            return true;
        });

        try {
            for ($length = 1; $length <= 30; ++$length) {
                $canonical = str_repeat('A', $length);
                $keyBytes = intdiv($length * 5, 8);

                // The threshold applies to the normalized secret: the same key
                // written in groups, lower case or with padding counts the same.
                foreach ([
                    $canonical,
                    rtrim(chunk_split($canonical, 4, ' ')),
                    strtolower($canonical),
                    $canonical.'====',
                    $canonical."====\n",
                ] as $secret) {
                    foreach ($calls as $name => $call) {
                        $deprecations = [];
                        $call($secret);
                        $context = \sprintf('%s(%s): %d bytes', $name, json_encode($secret), $keyBytes);

                        if ($keyBytes < 16) {
                            $this->assertCount(1, $deprecations, $context);
                            $this->assertStringContainsString('shorter than 16 bytes is deprecated since 8.3.0', implode("\n", $deprecations));
                        } else {
                            $this->assertSame([], $deprecations, $context);
                        }
                    }
                }
            }
        } finally {
            restore_error_handler();
        }
    }

    /**
     * setCodeLength() and isValidBase5() are deprecated on every supported PHP
     * version: the native #[Deprecated] attribute only reports from PHP 8.4 on,
     * so PHP 8.3 needs a userland notice. Exactly one per call on each version.
     */
    public function testDeprecatedMethodsReportOncePerCallOnEveryPhpVersion(): void
    {
        $deprecations = [];
        set_error_handler(static function (int $errno, string $errstr) use (&$deprecations): bool {
            if (\E_USER_DEPRECATED === $errno || \E_DEPRECATED === $errno) {
                $deprecations[] = $errstr;
            }

            return true;
        });

        try {
            foreach ([
                'setCodeLength' => [static fn (GoogleAuthenticator $ga) => $ga->setCodeLength(8), 'withCodeLength'],
                'isValidBase5' => [static fn (GoogleAuthenticator $ga) => $ga->isValidBase5('ABC'), 'isValidBase32'],
            ] as $method => [$call, $replacement]) {
                $deprecations = [];
                $call(new GoogleAuthenticator());

                $this->assertCount(1, $deprecations, $method.'() on PHP '.\PHP_VERSION);
                $this->assertStringContainsString($method, implode("\n", $deprecations));
                $this->assertStringContainsString($replacement, implode("\n", $deprecations));
            }
        } finally {
            restore_error_handler();
        }
    }

    public function testGetKeyUriRejectsANegativeCounter(): void
    {
        foreach (['hotp', 'totp'] as $type) {
            try {
                $this->googleAuthenticator->getKeyURI('Issuer', 'account', self::RFC_SECRET, '', $type, -1);
                $this->fail($type.': a negative counter must be rejected');
            } catch (InvalidArgumentException $e) {
                $this->assertSame('counter must not be negative, -1 given', $e->getMessage());
            }
        }
    }
}
