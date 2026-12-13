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

use Throwable;

/**
 * Base interface of every exception this bundle throws.
 *
 * Catch it to handle any error of the bundle in one place; the concrete classes
 * also extend the matching SPL exception, so existing `catch` blocks for those
 * keep working.
 */
interface GoogleAuthenticatorException extends Throwable
{
}
