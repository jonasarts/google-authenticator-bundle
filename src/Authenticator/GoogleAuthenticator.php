<?php

declare(strict_types=1);

/*
 * This file is part of the GoogleAuthenticator bundle package.
 *
 * (c) Jonas Hauser <symfony@jonasarts.com>
 *
 * This file is based on Christian Stockers GoogleAuthenticator:
 * https://github.com/chregu/GoogleAuthenticator.php/blob/master/lib/GoogleAuthenticator.php
 *
 * This source file is subject to the MIT license that is bundled
 * with this source code in the file LICENSE.
 */

namespace jonasarts\Bundle\GoogleAuthenticatorBundle\Authenticator;

use Deprecated;
use jonasarts\Bundle\GoogleAuthenticatorBundle\Encoder\Base2n;
use jonasarts\Bundle\GoogleAuthenticatorBundle\Exception\InvalidArgumentException;
use jonasarts\Bundle\GoogleAuthenticatorBundle\Exception\RuntimeException;

/**
 * GoogleAuthenticator Service.
 *
 * Provides RFC 4226 (HOTP) / RFC 6238 (TOTP) one-time-password generation and
 * verification compatible with the Google Authenticator project.
 *
 * @final since 8.3.0; extending this class is deprecated, it will be final in 9.0.
 *        Type-hint and mock GoogleAuthenticatorInterface instead.
 */
class GoogleAuthenticator implements GoogleAuthenticatorInterface
{
    /** RFC 4226 §5.3: at least 6 digits; Google Authenticator supports 6 and 8. */
    private const int MIN_CODE_LENGTH = 6;

    private const int MAX_CODE_LENGTH = 8;

    /** RFC 4226 R6: shared secrets of at least 128 bit. */
    private const int MIN_SECRET_BYTES = 16;

    private int $code_length = self::MIN_CODE_LENGTH;

    /**
     * @throws RuntimeException when fewer than 4 bytes follow $start
     */
    private function hashToInt(string $bytes, int $start): int
    {
        $input = substr($bytes, $start, strlen($bytes) - $start);

        $value = unpack('N', substr($input, 0, 4));
        if (false === $value || !isset($value[1]) || !is_int($value[1])) {
            throw new RuntimeException('unable to unpack hash bytes');
        }

        return $value[1];
    }

    /**
     * Generate a cryptographically secure, Base32-encoded secret.
     *
     * @param int $baseLength Number of raw random bytes to generate (entropy in bytes).
     *                        Default 20 bytes = 160 bit, the value recommended by
     *                        RFC 4226 §4. 20 is a multiple of 5, so the Base32
     *                        output has no partial final group and is strictly
     *                        RFC 4648 compliant (fully interoperable with
     *                        authenticator apps). The encoded result is
     *                        ceil($baseLength / 5 * 8) characters long.
     *
     *                            NOTE: lengths that are not a multiple of 5 bytes
     *                            produce a non-RFC-4648 final character and may not
     *                            round-trip correctly with third-party apps.
     *
     *                            Less than 16 bytes (128 bit, the RFC 4226 minimum)
     *                            is deprecated; 9.0 throws an InvalidArgumentException
     *                            (today a value below 1 returns an empty string).
     *
     * @throws \Random\RandomException
     */
    public function generateSecret(int $baseLength = 20): string
    {
        if ($baseLength < self::MIN_SECRET_BYTES) {
            @trigger_error(sprintf('Calling %s() with less than %d bytes is deprecated since 8.3.0 and will throw an InvalidArgumentException in 9.0: RFC 4226 requires secrets of at least 128 bit.', __METHOD__, self::MIN_SECRET_BYTES), \E_USER_DEPRECATED);
        }

        if ($baseLength < 1) {
            return '';
        }

        // Directly use the CSPRNG output as secret material — no printable-char
        // detour and no modulo bias (previous % 127 mapping reduced entropy).
        $secret = random_bytes($baseLength);

        // Base32-encode the raw bytes; same output length as before (ceil(n/5*8)).
        return $this->getBase5Encoder()->encode($secret);
    }

    /**
     * @throws InvalidArgumentException when $length is not between 6 and 8
     */
    public function withCodeLength(int $length): static
    {
        if ($length < self::MIN_CODE_LENGTH || $length > self::MAX_CODE_LENGTH) {
            throw new InvalidArgumentException(sprintf('code length must be between %d and %d digits (RFC 4226), %d given', self::MIN_CODE_LENGTH, self::MAX_CODE_LENGTH, $length));
        }

        $copy = clone $this;
        $copy->code_length = $length;

        return $copy;
    }

    /**
     * Changes the shared service for every later caller (e.g. in a worker or
     * for another tenant); use withCodeLength() instead.
     *
     * @param int $length Number of digits, 6 to 8; values below 6 are raised to 6
     *
     * @throws InvalidArgumentException when $length exceeds 8 digits
     */
    #[Deprecated(message: 'mutates the shared service; use withCodeLength(), which returns a configured copy', since: '8.3')]
    public function setCodeLength(int $length): static
    {
        // The #[Deprecated] attribute reports only from PHP 8.4 on.
        if (\PHP_VERSION_ID < 80400) {
            @trigger_error(sprintf('Method %s() is deprecated since 8.3, mutates the shared service; use withCodeLength(), which returns a configured copy.', __METHOD__), \E_USER_DEPRECATED);
        }

        if ($length > self::MAX_CODE_LENGTH) {
            throw new InvalidArgumentException(sprintf('code length must not exceed %d digits (RFC 4226), %d given', self::MAX_CODE_LENGTH, $length));
        }

        $this->code_length = max($length, self::MIN_CODE_LENGTH);

        return $this;
    }

    /**
     * @throws InvalidArgumentException when $chars is not a usable base32 alphabet
     */
    public function getBase5Encoder(?string $chars = null): Base2n
    {
        // RFC 4648 base32 alphabet; case-insensitive
        $chars ??= 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

        // not case sensitive, no pad last char, no padding at the end
        return new Base2n(5, $chars, false, false, false, '=');
    }

    public function isValidBase32(string $secret): bool
    {
        // The whole string must be RFC 4648 base32 (case-insensitive, unpadded).
        // \z, not $: "$" would also match before a trailing line break.
        return 1 === preg_match('/^[A-Za-z2-7]+\z/', $secret);
    }

    #[Deprecated(message: 'use isValidBase32()', since: '8.3')]
    public function isValidBase5(string $secret): bool
    {
        // The #[Deprecated] attribute reports only from PHP 8.4 on.
        if (\PHP_VERSION_ID < 80400) {
            @trigger_error(sprintf('Method %s() is deprecated since 8.3, use isValidBase32().', __METHOD__), \E_USER_DEPRECATED);
        }

        return $this->isValidBase32($secret);
    }

    /**
     * Strip whitespace and trailing "=" padding, then require a non-empty
     * RFC 4648 base32 string; returned in canonical upper case.
     *
     * @throws InvalidArgumentException when $secret is not a valid base32 string
     */
    private function normalizeSecret(string $secret): string
    {
        $normalized = rtrim((string) preg_replace('/\s+/', '', $secret), '=');

        if (!$this->isValidBase32($normalized)) {
            throw new InvalidArgumentException('secret is not a valid base32 string');
        }

        return strtoupper($normalized);
    }

    /**
     * normalizeSecret() plus the RFC 4226 R6 length check (at least 128 bit).
     * Called once per public entry point, so a short secret warns once per call.
     *
     * @throws InvalidArgumentException when $secret is not a valid base32 string
     */
    private function checkedSecret(string $secret): string
    {
        $normalized = $this->normalizeSecret($secret);

        // 5 bits per base32 character; trailing bits do not form a byte.
        if (intdiv(\strlen($normalized) * 5, 8) < self::MIN_SECRET_BYTES) {
            @trigger_error(sprintf('Using a secret shorter than %d bytes is deprecated since 8.3.0 and will throw an InvalidArgumentException in 9.0: RFC 4226 requires at least 128 bit (%d base32 characters).', self::MIN_SECRET_BYTES, (int) ceil(self::MIN_SECRET_BYTES * 8 / 5)), \E_USER_DEPRECATED);
        }

        return $normalized;
    }

    /**
     * Decode a checked secret into the raw HMAC key.
     *
     * @throws InvalidArgumentException when $secret is not a valid base32 string
     */
    private function secretKey(string $secret): string
    {
        // decode() only returns null in strict mode, which is never used here.
        return $this->getBase5Encoder()->decode($this->checkedSecret($secret)) ?? '';
    }

    /**
     * @throws InvalidArgumentException when $window is negative or larger than MAX_DISCREPANCY
     */
    private function assertWindow(int $window, string $name): void
    {
        if ($window < 0 || $window > self::MAX_DISCREPANCY) {
            throw new InvalidArgumentException(sprintf('%s must be between 0 and %d, %d given', $name, self::MAX_DISCREPANCY, $window));
        }
    }

    /**
     * @param string   $secret A base32 encoded secret string (whitespace and trailing "=" padding are ignored)
     * @param int|null $time   The time slice (floor(unixtime / 30)) for TOTP, or the counter for HOTP; default: current slice
     *
     * @throws InvalidArgumentException when $secret is not a valid base32 string
     */
    public function getCode(string $secret, ?int $time = null): string
    {
        return $this->code($this->secretKey($secret), $time ?? (int) floor(time() / 30));
    }

    /**
     * HOTP value (RFC 4226) of the raw key for one counter / time slice.
     */
    private function code(string $key, int $time): string
    {
        // 8-byte big-endian counter (RFC 4226). pack('J') covers the full 64-bit
        // range; for values below 2^32 it is byte-identical to the previous
        // pack('N') left-padded to 8 bytes, so existing codes are unaffected.
        $binaryTime = pack('J', $time);

        // hash with user secret
        $hash = hash_hmac('SHA1', $binaryTime, $key, true);

        // get offset
        $offset = ord(substr($hash, -1));
        $offset &= 0xF;

        // binary to integer
        $value = $this->hashToInt($hash, $offset);
        $value &= 0x7FFFFFFF;

        // get modulo
        $pin_modulo = 10 ** $this->code_length;

        $result = $value % $pin_modulo;

        return str_pad((string) $result, $this->code_length, '0', \STR_PAD_LEFT);
    }

    /**
     * @param string $issuer      An issuer identifier string
     * @param string $accountname A user identifier, best in e-mail address notation
     * @param string $secret      A base32 encoded secret (whitespace and trailing "=" padding are ignored)
     * @param string $prefix      Optional label prefix
     * @param string $type        totp or hotp (case-insensitive)
     * @param int    $counter     Initial counter value (not negative), used for the hotp type
     *
     * @throws InvalidArgumentException when $secret is not a valid base32 string, $type is not totp/hotp or $counter is negative
     */
    public function getKeyURI(string $issuer, string $accountname, string $secret, string $prefix = '', string $type = 'totp', int $counter = 0): string
    {
        // https://github.com/google/google-authenticator/wiki/Key-Uri-Format

        $secret = $this->checkedSecret($secret);

        $type = strtolower($type);
        if ('totp' !== $type && 'hotp' !== $type) {
            // The given value is not echoed: it may come from user input.
            throw new InvalidArgumentException('type must be "totp" or "hotp"');
        }

        if ($counter < 0) {
            throw new InvalidArgumentException(sprintf('counter must not be negative, %d given', $counter));
        }

        if ('' !== trim($prefix)) {
            $uri = sprintf('otpauth://%s/%s:%s?secret=%s&issuer=%s', $type, rawurlencode($prefix), rawurlencode($accountname), $secret, rawurlencode($issuer));
        } else {
            $uri = sprintf('otpauth://%s/%s?secret=%s&issuer=%s', $type, rawurlencode($accountname), $secret, rawurlencode($issuer));
        }

        if ('hotp' === $type) {
            $uri = sprintf('%s&counter=%d', $uri, $counter);
        }

        // Apps assume 6 digits; any other length must be announced.
        if (self::MIN_CODE_LENGTH !== $this->code_length) {
            $uri = sprintf('%s&digits=%d', $uri, $this->code_length);
        }

        return $uri;
    }

    /**
     * Sends the otpauth URI, and with it the SECRET, to a third party (Google),
     * whose chart service no longer exists. Do not use it.
     *
     * @param string $issuer      An issuer identifier string
     * @param string $accountname A user identifier, best in e-mail address notation
     * @param string $secret      A base32 encoded secret string
     * @param string $prefix      Optional label prefix
     * @param string $type        totp or hotp (case-insensitive)
     * @param int    $counter     Initial counter value, used for the hotp type
     *
     * @throws InvalidArgumentException when $secret is not a valid base32 string
     */
    #[Deprecated(message: 'sends the secret to the discontinued Google Charts API (chart.googleapis.com, shut down in 2024); use getKeyURI() (otpauth URI) and render the QR code locally instead', since: '8.0')]
    public function getQRCodeGoogleUrl(string $issuer, string $accountname, string $secret, string $prefix = '', string $type = 'totp', int $counter = 0): string
    {
        $qr_url = 'https://chart.googleapis.com/chart?chs=200x200&chld=M|0&cht=qr&chl=';
        $otp_auth = $this->getKeyURI($issuer, $accountname, $secret, $prefix, $type, $counter);

        return $qr_url.rawurlencode($otp_auth); // encode again to protect url-in-url
    }

    /**
     * Verify a TOTP code; return the matched absolute time-slice (floor(time/30)),
     * or null if no code in the drift window matches.
     *
     * Enables replay defense in the CALLER: pass the last accepted slice as
     * $notBeforeSlice — only strictly-greater slices match, so a code cannot be
     * redeemed twice. The caller persists the returned slice atomically
     * (compare-and-set). This class stores nothing. Timing-safe (hash_equals).
     *
     * @param int      $discrepancy    accepted steps before/after the current slice, 0 to MAX_DISCREPANCY
     * @param int|null $notBeforeSlice reject matches at or below this slice (replay floor)
     * @param int|null $atTime         unix timestamp to evaluate at (default now) — for tests
     *
     * @throws InvalidArgumentException when $secret is not a valid base32 string or $discrepancy is out of range
     */
    public function verifyCode(string $secret, string $code, int $discrepancy = 1, ?int $notBeforeSlice = null, ?int $atTime = null): ?int
    {
        // Validate up front, even if the replay floor skips every slice.
        $key = $this->secretKey($secret);
        $this->assertWindow($discrepancy, 'discrepancy');

        $current = (int) floor(($atTime ?? time()) / 30);

        for ($i = -$discrepancy; $i <= $discrepancy; ++$i) {
            $slice = $current + $i;

            if (null !== $notBeforeSlice && $slice <= $notBeforeSlice) {
                continue;
            }

            // timing-safe comparison; the computed code is the known value, $code is user input
            if (hash_equals($this->code($key, $slice), $code)) {
                return $slice;
            }
        }

        return null;
    }

    /**
     * Returns the matched counter; the caller stores matched + 1 as the next
     * expected counter. A match at PHP_INT_MAX exhausts the counter range: the
     * user must be enrolled again with a new secret.
     *
     * @param int $counter   the next expected counter (not negative)
     * @param int $lookAhead additional counters to try, 0 to MAX_DISCREPANCY
     *
     * @throws InvalidArgumentException when $secret is not a valid base32 string, $counter is negative or $lookAhead is out of range
     */
    public function verifyHotp(string $secret, string $code, int $counter, int $lookAhead = 0): ?int
    {
        $key = $this->secretKey($secret);

        if ($counter < 0) {
            throw new InvalidArgumentException(sprintf('counter must not be negative, %d given', $counter));
        }

        $this->assertWindow($lookAhead, 'look-ahead');

        for ($i = 0; $i <= $lookAhead; ++$i) {
            // Stop at the top of the counter range instead of overflowing.
            if ($counter > \PHP_INT_MAX - $i) {
                break;
            }

            // timing-safe comparison; the computed code is the known value, $code is user input
            if (hash_equals($this->code($key, $counter + $i), $code)) {
                return $counter + $i;
            }
        }

        return null;
    }

    /**
     * Boolean TOTP check. NOT replay-safe: a matching code stays valid for the
     * whole drift window. Use verifyCode() with a replay floor for logins.
     *
     * @param int $discrepancy accepted steps before/after the current slice, 0 to MAX_DISCREPANCY
     *
     * @throws InvalidArgumentException when $secret is not a valid base32 string or $discrepancy is out of range
     */
    public function checkCode(string $secret, string $code, int $discrepancy = 1): bool
    {
        return null !== $this->verifyCode($secret, $code, $discrepancy);
    }
}
