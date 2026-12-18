<?php
/**
 * ISC License
 *
 * Copyright (c) 2024, Sven Waschkut - pan-os-php@waschkut.net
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
 * config viewer: the channels ( channels.json ) and the data schema number - step 1 of the change of the channel
 * ( todo/config-viewer-channel-switch.md ).
 *   - the channels: alpha and beta hold the viewer, dev and main are listed as not available yet
 *   - the channel of an installation from its image ( VIEWER_IMAGE ), an image of its own: no channel
 *   - the data schema number: written into new data and into data from before the number; data of a newer viewer are
 *     not opened ( the change to an older channel is refused instead of breaking the data )
 *   - bin/channel.php ( show, json, schema ), GET update: the channel for an administrator only
 *
 *   php tests/test_config_viewer_channel.php
 */
$viewer = dirname( __FILE__ ) . '/../utils/develop/config-viewer';
if( !extension_loaded( 'pdo_sqlite' ) )
{
    print "SKIPPED: PHP extension pdo_sqlite missing\n";
    exit( 0 );
}
require_once $viewer . '/lib/ViewerApp.php';
$failed = array(); $checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    echo ( $actual === $expected ? "ok   " : "FAIL " ) . $msg . "\n";
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
}
$base = sys_get_temp_dir() . '/viewer-channel-' . getmypid();
mkdir( $base, 0700 );
$srv = null;
register_shutdown_function( function() use ( $base, &$srv ) { if( is_resource( $srv ) ) proc_terminate( $srv ); exec( 'rm -rf ' . escapeshellarg( $base ) ); } );
$dataDir = function( string $name ) use ( $base ) { $d = $base . '/' . $name; mkdir( $d, 0700 ); return $d; };
function cli( array $args, array $env ): array
{
    $p = proc_open( array_merge( array( PHP_BINARY ), $args ), array( 1 => array( 'pipe', 'w' ), 2 => array( 'pipe', 'w' ) ), $pipes, null, $env + array( 'PATH' => getenv( 'PATH' ) ) );
    $out = stream_get_contents( $pipes[1] );
    $err = stream_get_contents( $pipes[2] );
    return array( proc_close( $p ), trim( $out ), trim( $err ) );
}

// ---- the channels
$byName = array();
foreach( ViewerApp::channels() as $c )
    $byName[$c['name']] = $c['tag'] . ( $c['viewer'] ? '' : ' (no viewer)' );
eq( $byName, array( 'alpha' => 'alpha', 'beta' => 'beta', 'dev' => 'develop (no viewer)', 'main' => 'latest (no viewer)' ),
    'channels.json: alpha and beta with the viewer, dev and main listed without it' );

// ---- the channel of an installation
$info = function( string $image ) use ( $dataDir, $viewer ) {
    static $n = 0;
    $r = cli( array( $viewer . '/bin/channel.php', 'json' ), array( 'PANOSPHP_VIEWER_DATA' => $dataDir( 'c' . ( ++$n ) ), 'PANOSPHP_VIEWER_IMAGE' => $image ) );
    return json_decode( $r[1], TRUE );
};
$i = $info( 'swaschkut/pan-os-php:beta' );
$sel = array();
foreach( $i['channels'] as $c )
    $sel[$c['name']] = ( $c['current'] ? 'current' : '' ) . ( $c['selectable'] ? 'selectable' : '' );
eq( array( $i['current'], $sel, $i['schema'] ), array( 'beta', array( 'alpha' => 'selectable', 'beta' => 'current', 'dev' => '', 'main' => '' ), array( 'viewer' => ViewerApp::DATA_SCHEMA, 'data' => ViewerApp::DATA_SCHEMA ) ),
    'image …:beta: channel beta, alpha selectable, dev / main not; new data have the schema number of the viewer' );
eq( array( $info( 'registry.example.com:5000/own/viewer:1.2' )['current'], $info( 'swaschkut/pan-os-php@sha256:' . str_repeat( 'a', 64 ) )['current'], $info( 'swaschkut/pan-os-php:alpha' )['current'] ),
    array( null, null, 'alpha' ), 'an image of its own / by digest: no channel; …:alpha: alpha' );
$r = cli( array( $viewer . '/bin/channel.php', 'schema' ), array() );
$show = cli( array( $viewer . '/bin/channel.php' ), array( 'PANOSPHP_VIEWER_DATA' => $dataDir( 'show' ), 'PANOSPHP_VIEWER_IMAGE' => 'swaschkut/pan-os-php:alpha' ) );
eq( array( $r[0], $r[1], $show[0], strpos( $show[1], '* alpha' ) !== FALSE, (bool)preg_match( '/dev +image tag develop +not available yet/', $show[1] ) ),
    array( 0, (string)ViewerApp::DATA_SCHEMA, 0, TRUE, TRUE ), 'bin/channel.php schema: the number; show: the current channel marked, dev "not available yet"' );

// ---- the data schema number
$old = $dataDir( 'old' );
putenv( 'PANOSPHP_VIEWER_DATA=' . $old );
$app = new ViewerApp( $old );
$app->userCreate( 'alice', 'alice-secret-1', TRUE );
unset( $app );
$db = new PDO( 'sqlite:' . $old . '/viewer.sqlite' );
$db->exec( 'PRAGMA user_version = 0' );     // data written before the number existed
unset( $db );
$app = new ViewerApp( $old );
eq( array( $app->dataSchema(), is_array( $app->userByName( 'alice' ) ) ), array( ViewerApp::DATA_SCHEMA, TRUE ), 'data from before the number: opened, the number is written, the data are there' );
unset( $app );
$db = new PDO( 'sqlite:' . $old . '/viewer.sqlite' );
$db->exec( 'PRAGMA user_version = ' . ( ViewerApp::DATA_SCHEMA + 1 ) );     // a newer viewer wrote them
unset( $db );
$msg = null;
try { new ViewerApp( $old ); } catch( ViewerException $e ) { $msg = $e->getMessage(); }
$db = new PDO( 'sqlite:' . $old . '/viewer.sqlite' );
eq( array( is_string( $msg ) && strpos( $msg, 'written by a newer config viewer (data schema ' . ( ViewerApp::DATA_SCHEMA + 1 ) ) !== FALSE,
    (int)$db->query( 'PRAGMA user_version' )->fetchColumn(), (int)$db->query( 'SELECT COUNT(*) FROM users' )->fetchColumn() ),
    array( TRUE, ViewerApp::DATA_SCHEMA + 1, 1 ), 'data of a newer viewer: not opened ( clear message ), nothing changed in them' );
unset( $db );

// ---- the API: the channel for an administrator only
$api = $dataDir( 'api' );
$env = array( 'PATH' => getenv( 'PATH' ), 'PANOSPHP_VIEWER_DATA' => $api, 'PANOSPHP_VIEWER_IMAGE' => 'swaschkut/pan-os-php:beta' );
$app = new ViewerApp( $api );
$app->userCreate( 'admin1', 'admin-secret-1', TRUE );
$app->userCreate( 'bob', 'bob-secret-12', FALSE );
unset( $app );
$sock = stream_socket_server( 'tcp://127.0.0.1:0' );
$port = (int)substr( strrchr( stream_socket_get_name( $sock, FALSE ), ':' ), 1 );
fclose( $sock );
$srv = proc_open( array( PHP_BINARY, '-S', '127.0.0.1:' . $port, '-t', $viewer ), array( 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) ), $pipes, $viewer, $env );
for( $i = 0; $i < 50 && @file_get_contents( 'http://127.0.0.1:' . $port . '/index.html' ) === FALSE; $i++ )
    usleep( 100000 );
$get = function( string $user, string $password ) use ( $port ) {
    $cookie = '';
    $call = function( $method, $path, $body = null ) use ( $port, &$cookie ) {
        $raw = @file_get_contents( 'http://127.0.0.1:' . $port . '/api.php/' . $path, FALSE, stream_context_create( array( 'http' => array( 'method' => $method,
            'header' => implode( "\r\n", array_merge( array( 'Content-Type: application/json' ), $cookie !== '' ? array( 'Cookie: ' . $cookie ) : array() ) ),
            'content' => $body === null ? null : json_encode( $body ), 'ignore_errors' => TRUE ) ) ) );
        foreach( $http_response_header ?? array() as $l )
            if( preg_match( '#^Set-Cookie: (PANOSPHPVIEWER=[^;]*)#i', $l, $m ) ) $cookie = $m[1];
        return json_decode( (string)$raw, TRUE );
    };
    $call( 'POST', 'login', array( 'user' => $user, 'password' => $password ) );
    return $call( 'GET', 'update' );
};
$a = $get( 'admin1', 'admin-secret-1' );
$b = $get( 'bob', 'bob-secret-12' );
eq( array( $a['channel']['current'] ?? null, count( $a['channel']['channels'] ?? array() ), is_string( $b['version'] ?? null ), array_key_exists( 'channel', (array)$b ) ),
    array( 'beta', 4, TRUE, FALSE ), 'GET update: an administrator gets the channel, another user the version only' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    print "FAIL " . $f . "\n";
exit( count( $failed ) > 0 ? 1 : 0 );
