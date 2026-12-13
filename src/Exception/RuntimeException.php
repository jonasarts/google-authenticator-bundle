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

namespace jonasarts\Bundle\GoogleAuthenticatorBundle\Exception;

/**
 * A failure at runtime that is not caused by an argument: the HMAC bytes cannot
 * be unpacked into an integer.
 *
 * Extends the SPL {@see \RuntimeException}, which the bundle threw before 8.4,
 * so callers catching that keep working.
 */
final class RuntimeException extends \RuntimeException implements GoogleAuthenticatorException
{
}
