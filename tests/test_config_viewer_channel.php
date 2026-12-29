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
 *   - ./panosphp-viewer channel <name> ( step 2, with a stand-in docker ): what is refused before any change, the change,
 *     the way back when the viewer does not come up on the new channel
 *   - the change in the browser ( step 4 ): POST update/channel for an administrator only, the job runner starts the
 *     helper with the channel, docker/update.sh runs the same command; done / refused / failed, audit log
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
    $csrf = $call( 'POST', 'login', array( 'user' => $user, 'password' => $password ) )['csrf'] ?? '';
    $r = $call( 'GET', 'update' );
    // POST update/channel: the answer ( an error: its text ) per channel asked for
    foreach( array( 'dev', 'alpha' ) as $name )
    {
        $raw = @file_get_contents( 'http://127.0.0.1:' . $port . '/api.php/update/channel', FALSE, stream_context_create( array( 'http' => array( 'method' => 'POST',
            'header' => "Content-Type: application/json\r\nCookie: " . $cookie . "\r\nX-CSRF-Token: " . $csrf, 'content' => json_encode( array( 'channel' => $name ) ), 'ignore_errors' => TRUE ) ) ) );
        $r['post ' . $name] = substr( $http_response_header[0] ?? '', 9, 3 ) . ' ' . ( json_decode( (string)$raw, TRUE )['error'] ?? '' );
    }
    return $r;
};
$a = $get( 'admin1', 'admin-secret-1' );
$b = $get( 'bob', 'bob-secret-12' );
eq( array( $a['channel']['current'] ?? null, count( $a['channel']['channels'] ?? array() ), is_string( $b['version'] ?? null ), array_key_exists( 'channel', (array)$b ) ),
    array( 'beta', 4, TRUE, FALSE ), 'GET update: an administrator gets the channel, another user the version only' );
eq( array( substr( $a['post dev'], 0, 39 ), substr( $a['post alpha'], 0, 67 ), substr( $b['post alpha'], 0, 3 ), is_file( $api . '/update/request.json' ) ),
    array( '409 the channel dev can not be chosen: ', '409 the change of the channel from the browser is not possible here', '404', FALSE ),
    'POST update/channel: dev refused ( not available yet ); without a job runner that can update: refused; another user: not found; no request written' );


// ---- ./panosphp-viewer channel <name> ( step 2 ): with a stand-in docker
//   exec … web <cmd>                    runs here, on the data of this test; the image of "the container" is the one of
//                                        .env ( FAKE_STUCK: always this one - a viewer that does not come up on the new image )
//   run --entrypoint php <image> … schema   FAKE_SCHEMA ( JSON image => number ), an image not in it: no answer
//   run --entrypoint cat <image> <file>     the file of FAKE_NEWFILES ( the files of the installation in the new image )
if( stripos( PHP_OS, 'WIN' ) === 0 || !is_executable( '/bin/bash' ) )
    print "(./panosphp-viewer channel <name>: not tested here - no bash)\n";
else
{
    $inst = $dataDir( 'inst' ); $bin = $dataDir( 'bin' ); $new = $dataDir( 'newfiles' ); $cliData = $dataDir( 'clidata' );
    foreach( array( 'panosphp-viewer', 'docker-compose.yml', 'docker-compose.https.yml' ) as $f )
        copy( $viewer . '/' . $f, $inst . '/' . $f );
    chmod( $inst . '/panosphp-viewer', 0755 );
    file_put_contents( $new . '/docker-compose.yml', file_get_contents( $viewer . '/docker-compose.yml' ) . "# of the new channel\n" );
    file_put_contents( $bin . '/docker', '#!' . PHP_BINARY . "\n" . <<<'FAKE'
<?php
$a = array_slice( $argv, 1 );
file_put_contents( getenv( 'FAKE_LOG' ), implode( ' ', $a ) . "\n", FILE_APPEND );
if( $a[0] === 'version' ) exit( 0 );
if( $a[0] === 'pull' ) exit( getenv( 'FAKE_NOPULL' ) ? 1 : 0 );
if( $a[0] === 'rm' || ( $a[0] === 'run' && in_array( '--detach', $a, TRUE ) ) ) exit( 0 );     // the helper container of the job runner
if( $a[0] === 'run' )
{
    $i = array_search( '--entrypoint', $a );
    $what = $a[$i + 1]; $image = $a[$i + 2]; $arg = $a[$i + 3];
    if( $what === 'php' )
    {
        $n = json_decode( (string)getenv( 'FAKE_SCHEMA' ), TRUE )[$image] ?? null;
        if( $n === null ) { fwrite( STDERR, "Could not open input file\n" ); exit( 1 ); }
        echo $n, "\n"; exit( 0 );
    }
    $f = getenv( 'FAKE_NEWFILES' ) . '/' . substr( $arg, strlen( '/tools/pan-os-php/utils/develop/config-viewer/' ) );
    if( !is_file( $f ) ) exit( 1 );
    readfile( $f ); exit( 0 );
}
if( $a[0] !== 'compose' ) exit( 1 );
if( ( $a[1] ?? '' ) === 'version' ) exit( 0 );
$i = 1;
while( isset( $a[$i] ) && $a[$i] === '-f' ) $i += 2;
if( ( $a[$i] ?? '' ) !== 'exec' ) exit( 0 );
$j = array_search( 'web', $a );
$cmd = array_slice( $a, $j + 1 );
if( $cmd[0] === 'php' ) $cmd[0] = PHP_BINARY;
$image = getenv( 'FAKE_STUCK' ) ?: ( preg_match( '/^VIEWER_IMAGE=(.*)$/m', (string)file_get_contents( '.env' ), $m ) ? trim( $m[1] ) : '' );
$p = proc_open( $cmd, array( 0 => STDIN, 1 => STDOUT, 2 => STDERR ), $pipes, getenv( 'FAKE_VIEWER' ),
    array( 'PATH' => getenv( 'PATH' ), 'PANOSPHP_VIEWER_DATA' => getenv( 'FAKE_DATA' ), 'PANOSPHP_VIEWER_IMAGE' => $image ) );
exit( proc_close( $p ) );
FAKE
    );
    chmod( $bin . '/docker', 0755 );
    $app = new ViewerApp( $cliData );
    $app->userCreate( 'admin1', 'admin-secret-1', TRUE );
    $beta = 'registry.example.com:5000/mirror/pan-os-php:beta';
    $alpha = 'registry.example.com:5000/mirror/pan-os-php:alpha';
    $envText = "VIEWER_PORT=8080\nVIEWER_IMAGE=" . $beta . "\nVIEWER_DOMAIN=viewer.example.com\n";
    $log = $base . '/docker.log';
    $pv = function( array $args, array $more = array() ) use ( $inst, $bin, $log, $viewer, $new, $cliData, $envText, $alpha ) {
        file_put_contents( $inst . '/.env', $envText );
        copy( $viewer . '/docker-compose.yml', $inst . '/docker-compose.yml' );
        @unlink( $log );
        $r = cli_raw( array_merge( array( '/bin/bash', $inst . '/panosphp-viewer' ), $args ), $more + array( 'PATH' => $bin . ':' . getenv( 'PATH' ), 'FAKE_LOG' => $log, 'FAKE_VIEWER' => $viewer,
            'FAKE_DATA' => $cliData, 'FAKE_NEWFILES' => $new, 'FAKE_SCHEMA' => json_encode( array( $alpha => ViewerApp::DATA_SCHEMA ) ), 'PANOSPHP_TEST_SLEEP' => '0', 'HOME' => $inst ) );
        $calls = is_file( $log ) ? file( $log, FILE_IGNORE_NEW_LINES ) : array();
        return array( $r[0], $r[1] . "\n" . $r[2], $calls, (string)file_get_contents( $inst . '/.env' ) );
    };
    function cli_raw( array $cmd, array $env ): array
    {
        $p = proc_open( $cmd, array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'pipe', 'w' ), 2 => array( 'pipe', 'w' ) ), $pipes, null, $env );
        $out = stream_get_contents( $pipes[1] ); $err = stream_get_contents( $pipes[2] );
        return array( proc_close( $p ), $out, $err );
    }
    $lastAudit = function() use ( $cliData ) {
        $db = new PDO( 'sqlite:' . $cliData . '/viewer.sqlite' );
        $r = $db->query( "SELECT user, route, detail FROM audit WHERE route = 'cli/channel' ORDER BY id DESC LIMIT 1" )->fetch( PDO::FETCH_ASSOC );
        return $r ? array( $r['user'], json_decode( (string)$r['detail'], TRUE ) ) : null;
    };
    $changed = function( array $calls ) { return array_values( preg_grep( '/^(pull|compose .* up -d|run )/', $calls ) ); };

    // not possible: nothing is pulled, nothing is changed
    foreach( array( 'dev' => 'not available yet', 'beta' => 'on the channel beta already', 'gamma' => 'unknown channel: gamma (alpha, beta, dev, main)' ) as $name => $why )
    {
        list( $code, $out, $calls, $envNow ) = $pv( array( 'channel', $name ) );
        eq( array( $code, strpos( $out, $why ) !== FALSE, $changed( $calls ), $envNow === $envText ), array( 3, TRUE, array(), TRUE ), 'channel ' . $name . ': refused ( ' . $why . ' ), nothing pulled, .env as before' );
    }
    $app->offlineSet( $app->userByName( 'admin1' ), TRUE );
    list( $code, $out, $calls, $envNow ) = $pv( array( 'channel', 'alpha' ) );
    eq( array( $code, strpos( $out, 'offline mode' ) !== FALSE, $changed( $calls ), $envNow === $envText ), array( 3, TRUE, array(), TRUE ), 'channel alpha in the offline mode: refused ( exit code 3 ), nothing pulled' );
    $app->offlineSet( $app->userByName( 'admin1' ), FALSE );
    file_put_contents( $inst . '/images.tar.gz', 'x' );
    list( $code, $out, $calls, $envNow ) = $pv( array( 'channel', 'alpha' ) );
    unlink( $inst . '/images.tar.gz' );
    eq( array( $code, strpos( $out, 'air-gap installation' ) !== FALSE, $changed( $calls ), $envNow === $envText ), array( 3, TRUE, array(), TRUE ), 'channel alpha with images.tar.gz ( air gap ): refused' );
    list( $code, $out, $calls, $envNow ) = $pv( array( 'channel', 'alpha' ), array( 'FAKE_NOPULL' => '1' ) );
    eq( array( $code, strpos( $out, 'could not be pulled - nothing was changed' ) !== FALSE, $envNow === $envText, preg_grep( '/up -d/', $calls ) ), array( 3, TRUE, TRUE, array() ), 'channel alpha, the image can not be pulled: nothing changed' );

    // the image of the channel can not read the data ( here: an image from before the number ): refused before any change
    list( $code, $out, $calls, $envNow ) = $pv( array( 'channel', 'alpha' ), array( 'FAKE_SCHEMA' => '{}' ) );
    eq( array( $code, strpos( $out, 'REFUSED - nothing was changed' ) !== FALSE, strpos( $out, 'have the data schema ' . ViewerApp::DATA_SCHEMA ) !== FALSE, $envNow === $envText, preg_grep( '/up -d|maintenance/', $calls ),
            $lastAudit()[1]['result'] ?? null ),
        array( 3, TRUE, TRUE, TRUE, array(), 'refused: data schema ' . ViewerApp::DATA_SCHEMA . ', the image ' . $alpha . ' reads 0' ),
        'channel alpha, its image reads a smaller data schema: refused before maintenance mode / .env / restart; audit log' );

    // the change: the repository of the installation with the tag of the channel; .env, the files, the update; audit log
    list( $code, $out, $calls, $envNow ) = $pv( array( 'channel', 'alpha' ), array( 'VIEWER_IMAGE' => $beta ) );
    $order = array_values( preg_grep( '/^(pull |run .*schema$|compose .* (pull|up -d)$)/', $calls ) );
    eq( array( $code, $envNow, $order[0] ?? null, (bool)preg_match( '/schema$/', $order[1] ?? '' ), array_slice( $order, 2 ), strpos( $out, 'new: docker-compose.yml' ) !== FALSE,
            substr( (string)file_get_contents( $inst . '/docker-compose.yml' ), -21 ), $lastAudit(), $app->maintenanceInfo( TRUE ) === null ),
        array( 0, "VIEWER_PORT=8080\nVIEWER_DOMAIN=viewer.example.com\nVIEWER_IMAGE=" . $alpha . "\n", 'pull ' . $alpha, TRUE, array( 'compose -f docker-compose.yml pull', 'compose -f docker-compose.yml up -d' ), TRUE,
            "# of the new channel\n", array( '(command line)', array( 'source' => 'beta', 'target' => 'alpha', 'result' => 'changed: ' . $alpha ) ), TRUE ),
        'channel alpha: image pulled and asked first, then VIEWER_IMAGE in .env ( the other settings stay ), the files of the new image, the update; audit log; maintenance mode off' );
    list( $code, $out, $calls, $envNow ) = $pv( array( 'channel', 'alpha' ), array( 'VIEWER_UPDATE_FILES' => 'no' ) );
    eq( array( $code, strpos( $out, 'VIEWER_UPDATE_FILES=no' ) !== FALSE, file_get_contents( $inst . '/docker-compose.yml' ) === file_get_contents( $viewer . '/docker-compose.yml' ) ),
        array( 0, TRUE, TRUE ), 'channel alpha with VIEWER_UPDATE_FILES=no: the files of the installation are kept' );

    // the viewer does not come up on the new channel: .env and the files back, the image before is started again
    list( $code, $out, $calls, $envNow ) = $pv( array( 'channel', 'alpha' ), array( 'FAKE_STUCK' => $beta ) );
    eq( array( $code, strpos( $out, 'NOT changed' ) !== FALSE, $envNow === $envText, file_get_contents( $inst . '/docker-compose.yml' ) === file_get_contents( $viewer . '/docker-compose.yml' ),
            count( preg_grep( '/up -d$/', $calls ) ), substr( (string)( $lastAudit()[1]['result'] ?? '' ), 0, 7 ), $app->maintenanceInfo( TRUE ) === null, glob( $inst . '/*.tmp' ) ),
        array( 1, TRUE, TRUE, TRUE, 2, 'failed:', TRUE, array() ),
        'channel alpha, the viewer does not answer on it: .env and the files as before, started again with the image before, maintenance mode off, audit log' );

    // ---- the change in the browser ( step 4 ): the request of an administrator -> the job runner -> its helper container
    // runs docker/update.sh, which runs ./panosphp-viewer channel <name> ( here: started by the test, as the helper would )
    require_once $viewer . '/lib/ViewerContainer.php';
    foreach( array( 'PATH' => $bin . ':' . getenv( 'PATH' ), 'FAKE_LOG' => $log, 'PANOSPHP_VIEWER_DATA' => $cliData, 'PANOSPHP_VIEWER_CONTAINER' => 'docker', 'PANOSPHP_VIEWER_CONTAINER_IMAGE' => $beta,
        'PANOSPHP_VIEWER_CONTAINER_DATA' => $cliData, 'PANOSPHP_VIEWER_IMAGE' => $beta, 'PANOSPHP_VIEWER_HOST_DIR' => $inst ) as $k => $v )
        putenv( $k . '=' . $v );
    $rapp = new ViewerApp( $cliData );
    $container = ViewerContainer::fromEnv( $cliData );
    $rapp->runnerUpdateLocal( $container );
    $boss = $rapp->userByName( 'admin1' );
    $rapp->userCreate( 'carl', 'carl-secret-12', FALSE );
    ( new PDO( 'sqlite:' . $cliData . '/viewer.sqlite' ) )->exec( "UPDATE users SET can_update = 1 WHERE name = 'carl'" );
    $codeOf = function( callable $f ) { try { $f(); } catch( ViewerException $e ) { return $e->getCode(); } return 0; };
    eq( array( $codeOf( function() use ( $rapp ) { $rapp->channelRequest( $rapp->userByName( 'carl' ), 'alpha' ); } ), $codeOf( function() use ( $rapp, $boss ) { $rapp->channelRequest( $boss, 'main' ); } ),
            $codeOf( function() use ( $rapp, $boss ) { $rapp->channelRequest( $boss, 'beta' ); } ), is_file( $cliData . '/update/request.json' ), $rapp->maintenanceOn() ),
        array( 403, 409, 409, FALSE, FALSE ), 'the change in the browser: a user who may update is no administrator - refused; main ( not available yet ) and the channel that runs: refused; no request, no maintenance mode' );
    // the helper as the job runner starts it: docker/update.sh with VIEWER_UPDATE_CHANNEL, in the folder of the installation
    $helper = function( array $more = array() ) use ( $inst, $bin, $log, $viewer, $new, $cliData, $envText, $alpha ) {
        file_put_contents( $inst . '/.env', $envText );
        copy( $viewer . '/docker-compose.yml', $inst . '/docker-compose.yml' );
        $calls = file( $log, FILE_IGNORE_NEW_LINES );
        $run = (string)( array_values( preg_grep( '/^run --detach/', $calls ) )[0] ?? '' );
        cli_raw( array( '/bin/bash', $viewer . '/docker/update.sh' ), $more + array( 'PATH' => $bin . ':' . getenv( 'PATH' ), 'FAKE_LOG' => $log, 'FAKE_VIEWER' => $viewer, 'FAKE_DATA' => $cliData,
            'FAKE_NEWFILES' => $new, 'FAKE_SCHEMA' => json_encode( array( $alpha => ViewerApp::DATA_SCHEMA ) ), 'PANOSPHP_TEST_SLEEP' => '0', 'HOME' => $inst,
            'VIEWER_UPDATE_OUT' => $cliData . '/update', 'VIEWER_UPDATE_SRC' => $viewer, 'VIEWER_HOST_DIR' => $inst, 'VIEWER_UPDATE_OLD' => '',
            'VIEWER_UPDATE_CHANNEL' => preg_match( '/VIEWER_UPDATE_CHANNEL=([a-z0-9-]+)/', $run, $m ) ? $m[1] : '' ) );
        return $run;
    };
    $state = function() use ( $rapp ) { $s = $rapp->updateInfo( TRUE )['update']['state']; return array( $s['state'] ?? null, $s['channel'] ?? null, $s['message'] ?? null ); };
    $audit = function() use ( $cliData ) {
        $db = new PDO( 'sqlite:' . $cliData . '/viewer.sqlite' );
        $r = $db->query( "SELECT user, route, status, detail FROM audit WHERE route LIKE '%channel' ORDER BY id DESC LIMIT 1" )->fetch( PDO::FETCH_ASSOC );
        return array( $r['user'], $r['route'], (int)$r['status'], json_decode( (string)$r['detail'], TRUE )['target'] ?? null );
    };
    $proc = null;
    @unlink( $log );
    $rapp->channelRequest( $boss, 'alpha' );
    eq( array( $state(), $rapp->maintenanceOn(), $codeOf( function() use ( $rapp, $boss ) { $rapp->updateRequest( $boss, FALSE ); } ) ), array( array( 'requested', 'alpha', null ), TRUE, 409 ),
        'the change in the browser: requested ( state names the channel ), maintenance mode on, no update at the same time' );
    eq( array( $rapp->runnerUpdate( $container, 1, $proc ), $state()[0], $rapp->runnerUpdate( $container, 0, $proc ), $state()[0] ), array( 'hold', 'waiting', 'hold', 'updating' ),
        'job runner: waits for the runs that run, then starts the helper container ( no pull of its own: the command pulls and checks )' );
    $run = $helper();
    eq( array( strpos( $run, '--env VIEWER_UPDATE_CHANNEL=alpha' ) !== FALSE, (bool)preg_match( '# ' . preg_quote( $beta, '#' ) . ' \S+/docker/update\.sh$#', $run ), $rapp->runnerUpdate( $container, 0, $proc ), $state(),
            (string)file_get_contents( $inst . '/.env' ), $rapp->maintenanceOn(), $audit(), strpos( (string)file_get_contents( $cliData . '/update/update.log' ), './panosphp-viewer channel alpha' ) !== FALSE ),
        array( TRUE, TRUE, '', array( 'done', 'alpha', 'changed to the channel alpha' ), "VIEWER_PORT=8080\nVIEWER_DOMAIN=viewer.example.com\nVIEWER_IMAGE=" . $alpha . "\n", FALSE,
            array( 'admin1', 'update/channel', 200, 'alpha' ), TRUE ),
        'the helper ( image that runs, VIEWER_UPDATE_CHANNEL ) runs ./panosphp-viewer channel alpha: .env changed, state done, maintenance mode off, audit log with the administrator ( not "command line" )' );
    // refused by the command ( the image of the channel reads a smaller data schema ): nothing changed, maintenance mode off again
    @unlink( $log );
    $rapp->channelRequest( $boss, 'alpha' );
    $rapp->runnerUpdate( $container, 0, $proc );
    $helper( array( 'FAKE_SCHEMA' => '{}' ) );
    eq( array( $rapp->runnerUpdate( $container, 0, $proc ), $state()[0], strpos( (string)$state()[2], 'was refused, nothing was changed' ) !== FALSE, file_get_contents( $inst . '/.env' ) === $envText, $rapp->maintenanceOn(),
            $audit(), strpos( (string)$rapp->updateInfo( TRUE )['update']['log'], 'REFUSED - nothing was changed' ) !== FALSE ),
        array( '', 'failed', TRUE, TRUE, FALSE, array( 'admin1', 'update/channel', 409, 'alpha' ), TRUE ),
        'the change in the browser, refused by the check of the data schema: failed with the reason in the log, .env as before, the maintenance mode of the request ended' );
    // the viewer does not come up on the new channel: put back by the command
    @unlink( $log );
    $rapp->channelRequest( $boss, 'alpha' );
    $rapp->runnerUpdate( $container, 0, $proc );
    $helper( array( 'FAKE_STUCK' => $beta ) );
    $rapp->runnerUpdate( $container, 0, $proc );
    eq( array( $state()[0], strpos( (string)$state()[2], 'exit code 1' ) !== FALSE, file_get_contents( $inst . '/.env' ) === $envText, $audit()[2], $rapp->maintenanceOn() ), array( 'failed', TRUE, TRUE, 500, FALSE ),
        'the change in the browser, the viewer does not answer on the new channel: failed ( exit code 1 ), .env as before and the viewer of the channel before runs ( maintenance mode off ), audit log' );
}

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    print "FAIL " . $f . "\n";
exit( count( $failed ) > 0 ? 1 : 0 );
