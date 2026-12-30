<?php
/**
 * Copyright (c) 2024, Sven Waschkut - pan-os-php@waschkut.net
 *
 * router.php of the config viewer on PHP's built-in server: only the page, the API and the editors are served - no other
 * file of the folder, also not with '..' in the path. No login, no data.
 *
 *   php tests/test_viewer_router.php
 */
$viewer = dirname( __DIR__ ) . '/utils/develop/config-viewer';
$checks = 0; $failed = 0;
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok   " : "FAIL " ) . $what . ( $got === $want ? '' : ' - expected ' . json_encode( $want ) . ', got ' . json_encode( $got ) ) . "\n";
    if( $got !== $want ) $failed++;
}
$data = sys_get_temp_dir() . '/pan-os-php-viewer-router-' . getmypid();
mkdir( $data, 0700 );
$server = null;
register_shutdown_function( function() use ( $data, &$server ) {
    if( is_resource( $server ) )
        proc_terminate( $server );
    exec( 'rm -rf ' . escapeshellarg( $data ) );
} );
// the path as it is: curl and browsers resolve '..' before they send it
$get = function( int $port, string $path ) {
    $s = @stream_socket_client( 'tcp://127.0.0.1:' . $port, $e, $m, 5 );
    if( $s === FALSE )
        return null;
    fwrite( $s, "GET {$path} HTTP/1.0\r\nHost: 127.0.0.1:{$port}\r\nConnection: close\r\n\r\n" );
    $a = (string)stream_get_contents( $s );
    fclose( $s );
    return array( (int)substr( $a, 9, 3 ), (string)substr( $a, strpos( $a, "\r\n\r\n" ) + 4 ) );
};
$port = 30000 + getmypid() % 20000;
for( $try = 0; $try < 10; $try++, $port++ )
{
    $server = proc_open( array( PHP_BINARY, '-S', '127.0.0.1:' . $port, '-t', $viewer, $viewer . '/router.php' ),
        array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) ), $pipes, $viewer,
        array( 'PANOSPHP_VIEWER_DATA' => $data ) + getenv() );
    for( $i = 0; $i < 40 && proc_get_status( $server )['running'] && $get( $port, '/index.html' ) === null; $i++ )
        usleep( 100000 );
    if( proc_get_status( $server )['running'] )
        break;
}
foreach( array( '/', '/index.html', '/app.js', '/style.css', '/js/dialog.js' ) as $p )
    eq( $get( $port, $p )[0], 200, 'served: ' . $p );
$a = $get( $port, '/api.php/session' );
eq( is_array( json_decode( $a[1], TRUE ) ), TRUE, 'the API answers: /api.php/session' );
foreach( array( '/docker-compose.yml', '/lib/ViewerApp.php', '/api.php/../docker-compose.yml', '/api.php/../lib/ViewerApp.php', '/api.php/x/../../README.md', '/api.php/..', '/api.php/%2e%2e/README.md',
             '/api.php/%2E./README.md', '/api.php/..%2fREADME.md', '/api.php/..\\README.md', '/api.php/..%5cREADME.md', '/api.php/../index.html', '/js/../README.md', '/editor.php/../README.md' ) as $p )
    eq( $get( $port, $p ), array( 404, "not found\n" ), 'not served: ' . $p );
// two dots inside a name are no step up
eq( $get( $port, '/api.php/a..b' )[1] !== "not found\n", TRUE, 'a name with two dots goes to the API' );

echo $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
