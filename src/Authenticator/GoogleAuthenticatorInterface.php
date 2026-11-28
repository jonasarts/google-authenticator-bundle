<?php

declare(strict_types=1);

/*
 * This file is part of the GoogleAuthenticator bundle package.
 *
 * (c) Jonas Hauser <symfony@jonasarts.com>
 *
 * This source file is subject to the MIT license that is bundled
 * with this source code in the file LICENSE.
 */

namespace jonasarts\Bundle\GoogleAuthenticatorBundle\Authenticator;

use InvalidArgumentException;

/**
 * RFC 4226 (HOTP) / RFC 6238 (TOTP) one-time passwords, compatible with
 * Google Authenticator and other authenticator apps.
 *
 * Type-hint this interface (it is autowired to the bundle's service) and mock
 * it in your tests; the GoogleAuthenticator class becomes final in the next
 * major version.
 */
interface GoogleAuthenticatorInterface
{
    /**
     * Generate a cryptographically secure, Base32-encoded secret.
     *
     * @param int $baseLength Number of random bytes (default 20 = 160 bit, RFC 4226 §4)
     *
     * @throws \Random\RandomException
     */
    public function generateSecret(int $baseLength = 20): string;

    /**
     * @param int $length Number of digits, 6 to 8; values below 6 are raised to 6
     *
     * @throws InvalidArgumentException when $length exceeds 8 digits
     */
    public function setCodeLength(int $length): static;

    /**
     * Whether $secret is a non-empty, unpadded RFC 4648 base32 string (case-insensitive).
     */
    public function isValidBase5(string $secret): bool;

    /**
     * @param string   $secret A base32 encoded secret string (whitespace and trailing "=" padding are ignored)
     * @param int|null $time   The time slice (floor(unixtime / 30)) for TOTP, or the counter for HOTP; default: current slice
     *
     * @throws InvalidArgumentException when $secret is not a valid base32 string
     */
    public function getCode(string $secret, ?int $time = null): string;

    /**
     * Build the otpauth:// key URI (render it locally as a QR code).
     *
     * @param string $issuer      An issuer identifier string
     * @param string $accountname A user identifier, best in e-mail address notation
     * @param string $secret      A base32 encoded secret string
     * @param string $prefix      Optional label prefix
     * @param string $type        totp or hotp (case-insensitive)
     * @param int    $counter     Initial counter value, used for the hotp type
     *
     * @throws InvalidArgumentException when $secret is not a valid base32 string or $type is not totp/hotp
     */
    public function getKeyURI(string $issuer, string $accountname, string $secret, string $prefix = '', string $type = 'totp', int $counter = 0): string;

    /**
     * Verify a TOTP code; return the matched absolute time-slice (floor(time/30)),
     * or null if no code in the drift window matches. Pass the last accepted slice
     * as $notBeforeSlice for replay defense (only strictly-greater slices match).
     *
     * @param int|null $notBeforeSlice reject matches at or below this slice (replay floor)
     * @param int|null $atTime         unix timestamp to evaluate at (default now)
     *
     * @throws InvalidArgumentException when $secret is not a valid base32 string
     */
    public function verifyCode(string $secret, string $code, int $discrepancy = 1, ?int $notBeforeSlice = null, ?int $atTime = null): ?int;

    /**
     * @throws InvalidArgumentException when $secret is not a valid base32 string
     */
    public function checkCode(string $secret, string $code, int $discrepancy = 1): bool;
}
