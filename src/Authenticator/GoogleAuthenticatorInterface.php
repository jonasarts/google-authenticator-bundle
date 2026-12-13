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

namespace jonasarts\Bundle\GoogleAuthenticatorBundle\Authenticator;

use jonasarts\Bundle\GoogleAuthenticatorBundle\Exception\InvalidArgumentException;

/**
 * RFC 4226 (HOTP) / RFC 6238 (TOTP) one-time passwords, compatible with
 * Google Authenticator and other authenticator apps.
 *
 * Secrets shorter than 16 bytes (26 base32 characters; RFC 4226 requires at
 * least 128 bit) are deprecated in every method that takes one and will throw
 * an InvalidArgumentException in 9.0.
 *
 * Type-hint this interface (it is autowired to the bundle's service) and mock
 * it in your tests; the GoogleAuthenticator class becomes final in the next
 * major version.
 *
 * Implementations are stateless towards callers: configuration such as the
 * code length is applied to a copy (withCodeLength()), never to the shared
 * service (the deprecated GoogleAuthenticator::setCodeLength() is the only
 * exception).
 */
interface GoogleAuthenticatorInterface
{
    /**
     * Largest accepted drift window (TOTP $discrepancy) or HOTP look-ahead, in
     * steps. RFC 6238 §5.2 recommends at most one step; a wider window raises
     * the brute-force success rate per guess and the CPU cost per call.
     */
    public const int MAX_DISCREPANCY = 10;

    /**
     * Generate a cryptographically secure, Base32-encoded secret.
     *
     * @param int $baseLength Number of random bytes (default 20 = 160 bit, RFC 4226 §4).
     *                        Less than 16 bytes (128 bit, the RFC 4226 minimum) is
     *                        deprecated and will throw in 9.0.
     *
     * @throws \Random\RandomException
     */
    public function generateSecret(int $baseLength = 20): string;

    /**
     * Return a copy that produces and announces codes of $length digits; the
     * instance it is called on is not changed.
     *
     * @param int $length Number of digits, 6 to 8 (RFC 4226)
     *
     * @throws InvalidArgumentException when $length is not between 6 and 8
     */
    public function withCodeLength(int $length): static;

    /**
     * Whether $secret is a non-empty, unpadded RFC 4648 base32 string
     * (case-insensitive). No whitespace, padding or line breaks are accepted.
     */
    public function isValidBase32(string $secret): bool;

    /**
     * @param string   $secret A base32 encoded secret string (whitespace and trailing "=" padding are ignored)
     * @param int|null $time   The time slice (floor(unixtime / 30)) for TOTP, or the counter for HOTP; default: current slice
     *
     * @throws InvalidArgumentException when $secret is not a valid base32 string
     */
    public function getCode(string $secret, ?int $time = null): string;

    /**
     * Build the otpauth:// key URI. Render it as a QR code on the server; never
     * put the URI (it contains the secret) into a URL or log.
     *
     * @param string $issuer      An issuer identifier string
     * @param string $accountname A user identifier, best in e-mail address notation
     * @param string $secret      A base32 encoded secret (whitespace and trailing "=" padding are ignored;
     *                            the URI carries it in canonical upper case)
     * @param string $prefix      Optional label prefix
     * @param string $type        totp or hotp (case-insensitive)
     * @param int    $counter     Initial counter value (not negative), used for the hotp type
     *
     * @throws InvalidArgumentException when $secret is not a valid base32 string, $type is not totp/hotp or $counter is negative
     */
    public function getKeyURI(string $issuer, string $accountname, string $secret, string $prefix = '', string $type = 'totp', int $counter = 0): string;

    /**
     * Verify a TOTP code; return the matched absolute time-slice (floor(time/30)),
     * or null if no code in the drift window matches.
     *
     * Replay defense: pass the last accepted slice as $notBeforeSlice (only
     * strictly-greater slices match) and store the returned slice atomically
     * (compare-and-set), so two concurrent requests cannot both redeem a code.
     *
     * @param int      $discrepancy    accepted steps before/after the current slice, 0 to MAX_DISCREPANCY
     * @param int|null $notBeforeSlice reject matches at or below this slice (replay floor)
     * @param int|null $atTime         unix timestamp to evaluate at (default now)
     *
     * @throws InvalidArgumentException when $secret is not a valid base32 string or $discrepancy is out of range
     */
    public function verifyCode(string $secret, string $code, int $discrepancy = 1, ?int $notBeforeSlice = null, ?int $atTime = null): ?int;

    /**
     * Verify an HOTP code against the counters $counter … $counter + $lookAhead;
     * return the matched counter, or null. Store matched + 1 as the next counter
     * (atomically) so a code cannot be redeemed twice. Timing-safe. A match at
     * PHP_INT_MAX exhausts the counter range: enroll the user again.
     *
     * @param int $counter   the next expected counter (not negative)
     * @param int $lookAhead additional counters to try, 0 to MAX_DISCREPANCY
     *
     * @throws InvalidArgumentException when $secret is not a valid base32 string, $counter is negative or $lookAhead is out of range
     */
    public function verifyHotp(string $secret, string $code, int $counter, int $lookAhead = 0): ?int;

    /**
     * Boolean TOTP check. NOT replay-safe: a matching code stays valid for the
     * whole drift window. Use verifyCode() with a replay floor for logins.
     *
     * @param int $discrepancy accepted steps before/after the current slice, 0 to MAX_DISCREPANCY
     *
     * @throws InvalidArgumentException when $secret is not a valid base32 string or $discrepancy is out of range
     */
    public function checkCode(string $secret, string $code, int $discrepancy = 1): bool;
}
