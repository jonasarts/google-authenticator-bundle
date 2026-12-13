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
 * An argument the bundle does not accept, e.g. a secret that is not base32, a
 * code length outside 6-8 digits, a negative counter or incompatible Base2n
 * parameters.
 *
 * Extends the SPL {@see \InvalidArgumentException}, which the bundle threw
 * before 8.4, so callers catching that keep working.
 */
final class InvalidArgumentException extends \InvalidArgumentException implements GoogleAuthenticatorException
{
}
