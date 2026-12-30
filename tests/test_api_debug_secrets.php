<?php
/**
 * Copyright (c) 2024, Sven Waschkut - pan-os-php@waschkut.net
 *
 * debugapi / shadow-displaycurlrequest: no client secret, token, API key or password in the output (it ends up in logs
 * and support files). Requests go to a stand-in server on this computer. Synthetic values.
 *
 *   php tests/test_api_debug_secrets.php
 */
$repo = dirname( __DIR__ );
$dir = sys_get_temp_dir() . '/pan-os-php-debug-secrets-' . getmypid();
// the child: does one request with the debug output on
if( ( $argv[1] ?? '' ) === 'child' )
{
    set_include_path( $repo . PATH_SEPARATOR . get_include_path() );
    require_once $repo . '/lib/pan_php_framework.php';
    require_once $repo . '/utils/lib/UTIL.php';
    PH::$displayCurlRequest = TRUE;
    $url = 'http://127.0.0.1:' . $argv[3];
    if( $argv[2] === 'scm' || $argv[2] === 'sase' )
    {
        $c = $argv[2] === 'scm' ? new PanSCMAPIConnector( '1234567890' ) : new PanSaseAPIConnector( '1234567890' );
        $c->setShowApiCalls( TRUE );
        $c->url_token = $url . '/token';
        $c->url_api = $url;
        $c->client_id = 'svc@1234567890.iam';
        $c->client_secret = 'SECRET-client';
        $c->scope = 'tsg_id:1234567890';
        $c->getAccessToken( TRUE );
        if( $argv[2] === 'scm' )
        {
            $m = new ReflectionMethod( $c, 'curl_request_SCM' );
            $m->setAccessible( TRUE );
            $m->invoke( $c, $url . '/config/objects/v1/addresses?folder=All' );
        }
        else
            $c->getResource( $c->access_token, 'addresses', 'All', 200 );
    }
    exit( 0 );
}
$checks = 0; $failed = 0;
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? 'ok   ' : 'FAIL ' ) . $what . ( $got === $want ? '' : ' - expected ' . json_encode( $want ) . ', got ' . json_encode( $got ) ) . "\n";
    if( $got !== $want ) $failed++;
}
mkdir( $dir, 0700 );
$server = null;
register_shutdown_function( function() use ( $dir, &$server ) {
    if( is_resource( $server ) )
        proc_terminate( $server );
    exec( 'rm -rf ' . escapeshellarg( $dir ) );
} );
file_put_contents( $dir . '/router.php', '<?php file_put_contents( __DIR__ . "/got", $_SERVER["REQUEST_URI"] . " " . ( $_SERVER["HTTP_AUTHORIZATION"] ?? "" ) . " " . file_get_contents( "php://input" ) . "\n", FILE_APPEND );'
    . ' header( "Content-Type: application/json" ); echo strpos( $_SERVER["REQUEST_URI"], "/token" ) === 0 ? \'{"access_token":"SECRET-token","expires_in":899}\' : \'{"data":[],"total":0,"offset":0,"limit":200}\';' );
$port = 32000 + getmypid() % 20000;
for( $try = 0; $try < 10; $try++, $port++ )
{
    $server = proc_open( array( PHP_BINARY, '-S', '127.0.0.1:' . $port, $dir . '/router.php' ), array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) ), $pipes, $dir );
    for( $i = 0; $i < 40 && proc_get_status( $server )['running'] && !( $s = @stream_socket_client( 'tcp://127.0.0.1:' . $port, $e, $m, 1 ) ); $i++ )
        usleep( 100000 );
    if( proc_get_status( $server )['running'] )
        break;
}
foreach( array( 'scm', 'sase' ) as $what )
{
    @unlink( $dir . '/got' );
    exec( 'cd ' . escapeshellarg( $dir ) . ' && HOME=' . escapeshellarg( $dir ) . ' NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( __FILE__ ) . ' child ' . $what . ' ' . $port . ' 2>&1', $o, $rc );
    $out = implode( "\n", $o );
    $o = array();
    $got = (string)@file_get_contents( $dir . '/got' );
    eq( array( $rc, strpos( $got, 'client_secret=SECRET-client' ) !== FALSE, strpos( $got, 'Bearer SECRET-token' ) !== FALSE ), array( 0, TRUE, TRUE ), $what . ': the requests themselves have the secrets' );
    eq( array( strpos( $out, 'SECRET-client' ), strpos( $out, 'SECRET-token' ) ), array( FALSE, FALSE ), $what . ': neither client secret nor token in the output' );
    eq( array( strpos( $out, 'client_secret=***' ) !== FALSE, strpos( $out, '*** (12 characters)' ) !== FALSE, strpos( $out, 'svc@1234567890.iam' ) !== FALSE, strpos( $out, 'addresses' ) !== FALSE ), array( TRUE, TRUE, TRUE, TRUE ),
        $what . ': the rest of the request is still shown' );
}

set_include_path( $repo . PATH_SEPARATOR . get_include_path() );
require_once $repo . '/lib/pan_php_framework.php';
eq( PH::redactSecrets( "https://192.0.2.1/api/?key=ABC%3D&type=op&cmd=<show><key>x</key></show>" ), "https://192.0.2.1/api/?key=***&type=op&cmd=<show><key>x</key></show>", 'API key in a URL' );
eq( PH::redactSecrets( "type=keygen&user=admin&password=geheim%21" ), "type=keygen&user=admin&password=***", 'password of a key request' );
eq( PH::redactSecrets( "> GET / HTTP/1.1\r\nHost: x\r\nX-PAN-KEY: ABC=\r\nAuthorization: Bearer a.b-c\r\nAuthorization: Basic Zm9v\r\nCookie: a=1; b=2\r\nAccept: */*" ),
    "> GET / HTTP/1.1\r\nHost: x\r\nX-PAN-KEY: ***\r\nAuthorization: Bearer ***\r\nAuthorization: Basic ***\r\nCookie: ***\r\nAccept: */*", 'headers' );
eq( PH::redactSecrets( '{"access_token":"a\"b","name":"n","password": "p"}' ), '{"access_token":"***","name":"n","password": "***"}', 'JSON' );
eq( PH::redactSecrets( 'monkey=1&keyword=2 name=key-1' ), 'monkey=1&keyword=2 name=key-1', 'other words stay' );

echo $checks . ' checks, ' . $failed . " failed\n";
exit( $failed ? 1 : 0 );
