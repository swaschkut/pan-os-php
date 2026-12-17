<?php
/**
 * ISC License
 *
 * Copyright (c) 2026, Sven Waschkut - pan-os-php@waschkut.net
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */


/**
 * Tests only (config viewer): the stand-in of the sign-in and the Threat Vault website (panw_sso_mock.php) together with
 * the stand-in of the support portal and its download host (panw_portal_mock.php) - by host. PANOSPHP_PANW_SSO_TEST=<this file>.
 */
require_once __DIR__ . '/panw_sso_mock.php';
if( !function_exists( 'portalMock' ) )
    require __DIR__ . '/panw_portal_mock.php';
if( !isset( $GLOBALS['ssoMock'] ) )
    $GLOBALS['ssoMock'] = array( 'password' => 'Secret-pw-1', 'code' => '123456', 'okta' => array(), 'tv' => array(), 'log' => array(), 'searches' => array() );
$ssoClient = ssoMock();
$portalClient = portalMock();
return function( string $method, string $url, array $headers, ?string $body ) use ( $ssoClient, $portalClient ): array {
    return in_array( strtolower( (string)parse_url( $url, PHP_URL_HOST ) ), array( 'support.paloaltonetworks.com', 'downloads.paloaltonetworks.com' ), TRUE )
        ? $portalClient( $method, $url, $headers, $body ) : $ssoClient( $method, $url, $headers, $body );
};
