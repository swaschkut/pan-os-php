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
 * SCM multi-tenant (utils/README_scm-tenants.md), against a synthetic authentication / tenancy service
 * (tests/input/scm-tenants/mock-router.php):
 *  - a TSG without a service account of its own in the key store: the one of a parent tenant is used (not the one of
 *    another hierarchy), the key store is not changed
 *  - the key store entry of a TSG is found by the exact TSG (tsg_id30 is not tsg_id300)
 *  - the tenant hierarchy (list_children) as a list: id, name, parent, level
 *   php tests/test_scm_tenants.php
 */
$repo = dirname( __DIR__ );
set_include_path( $repo . PATH_SEPARATOR . get_include_path() );
require_once $repo . '/lib/pan_php_framework.php';
$checks = 0;
$failed = array();
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok  " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
        $failed[] = " - " . $what . "\n      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got );
}

// the synthetic service on a free local port, without proxy
putenv( 'NO_PROXY=127.0.0.1,localhost' );
putenv( 'no_proxy=127.0.0.1,localhost' );
$s = stream_socket_server( 'tcp://127.0.0.1:0' );
$port = (int)substr( strrchr( stream_socket_get_name( $s, FALSE ), ':' ), 1 );
fclose( $s );
$srv = proc_open( array( PHP_BINARY, '-S', '127.0.0.1:' . $port, $repo . '/tests/input/scm-tenants/mock-router.php' ), array( 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) ), $pipes );
register_shutdown_function( function() use ( $srv ) { proc_terminate( $srv ); } );
// wait for the server (the warnings of a refused connection are not errors here)
set_error_handler( function() { return TRUE; } );
for( $i = 0; $i < 50 && fsockopen( '127.0.0.1', $port ) === FALSE; $i++ )
    usleep( 100000 );
restore_error_handler();
$base = 'http://127.0.0.1:' . $port;
$con = function( $tsg ) use ( $base ) {
    $c = new PanSCMAPIConnector( $tsg );
    $c->url_token = $base . '/oauth2/access_token';
    $c->url_tenancy = $base;
    return $c;
};
$tokenTsg = function( $c ) { return json_decode( base64_decode( (string)$c->access_token ), TRUE )['tsg'] ?? null; };

// key store: a service account of another hierarchy first, then the one of the parent; tsg_id30 is no prefix of 300
PanAPIConnector::$savedConnectors = array( new PanAPIConnector( 'tsg_id900', 'other-id%other-secret' ),
    new PanAPIConnector( 'tsg_id30', 'wrong-id%wrong-secret' ), new PanAPIConnector( 'tsg_id100', 'parent-id%parent-secret' ) );
$before = count( PanAPIConnector::$savedConnectors );
ob_start();
$c = $con( '300' );
$c->findOrCreateConnectorFromHost( '300' );
$out = ob_get_clean();
eq( array( $c->accountOfTsg, $c->client_id, $tokenTsg( $c ), count( PanAPIConnector::$savedConnectors ), strpos( $out, 'the one of TSG 100 is used' ) !== FALSE, strpos( $out, 'parent-secret' ) === FALSE ),
    array( '100', 'parent-id', '300', $before, TRUE, TRUE ),
    'a child TSG without own service account: the service account of the parent (TSG 100) - not of another hierarchy, no prefix match, key store unchanged, the secret not printed' );

// the own service account has precedence
PanAPIConnector::$savedConnectors[] = new PanAPIConnector( 'tsg_id301', 'parent-id%parent-secret' );
ob_start();
$c = $con( '301' );
$c->findOrCreateConnectorFromHost( '301' );
ob_end_clean();
eq( array( $c->accountOfTsg, $c->client_id ), array( null, 'parent-id' ), 'a TSG with its own key store entry: that one is used' );

// the hierarchy below the parent, and below a child with the inherited service account
ob_start();
$c = $con( '100' );
$c->findOrCreateConnectorFromHost( '100' );
$all = $c->listTenants( '100' );
$c2 = $con( '200' );
PanAPIConnector::$savedConnectors = array( new PanAPIConnector( 'tsg_id100', 'parent-id%parent-secret' ) );
$c2->findOrCreateConnectorFromHost( '200' );
$sub = $c2->listTenants( '200' );
ob_end_clean();
eq( array( $all, array_column( $sub, 'id' ), $c2->accountOfTsg ),
    array( array( array( 'id' => '100', 'name' => 'Customer', 'parent_id' => '', 'level' => 0 ), array( 'id' => '200', 'name' => 'Internet', 'parent_id' => '100', 'level' => 1 ),
        array( 'id' => '300', 'name' => 'Dev', 'parent_id' => '200', 'level' => 2 ), array( 'id' => '301', 'name' => 'Production', 'parent_id' => '200', 'level' => 2 ) ),
        array( '200', '300', '301' ), '100' ),
    'the tenant hierarchy (list_children): id, name, parent, level - also below a child with the service account of the parent' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $x )
    echo $x . "\n";
exit( count( $failed ) ? 1 : 0 );
