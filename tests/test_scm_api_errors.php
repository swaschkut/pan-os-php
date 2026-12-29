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
 * The error handling of PanSCMAPIConnector: every form of error answer of the SCM / SASE APIs ('_errors', 'error' of
 * the API gateway - e.g. NETWORK_IP_RESTRICTED -, OAuth, 'msg', HTTP status, no JSON, curl) in one form, with a hint for
 * known codes; tenant-wide errors stop the script, others are reported and the script continues. A stand-in of the API
 * (php -S on 127.0.0.1) answers like the API - synthetic answers only.
 *   php tests/test_scm_api_errors.php
 */
$repo = dirname( __DIR__ );
require_once $repo . "/lib/pan_php_framework.php";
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
$codes = function( $e ) { return $e === null ? null : array_column( $e, 'code' ); };
$ipr = array( 'error' => array( 'code' => 'NETWORK_IP_RESTRICTED', 'message' => 'API Access is IP restricted.', 'message_id' => 'test-0001' ) );

eq( array(
        $codes( PanSCMAPIConnector::errorsOf( $ipr, 403 ) ),
        $codes( PanSCMAPIConnector::errorsOf( array( '_errors' => array( array( 'code' => 'E003', 'message' => 'Object Not Unique', 'details' => array( 'x' ) ) ), '_request_id' => 'r' ), 400 ) ),
        PanSCMAPIConnector::errorsOf( array( 'error' => 'invalid_client', 'error_description' => 'Client authentication failed' ), 401 ),
        $codes( PanSCMAPIConnector::errorsOf( array( 'msg' => 'Access denied' ), 200 ) ),
        PanSCMAPIConnector::errorsOf( array( 'message' => 'Forbidden' ), 403 ),
        PanSCMAPIConnector::errorsOf( null, 502, '<html><body>Bad Gateway</body></html>' ),
        $codes( PanSCMAPIConnector::errorsOf( null, 200, 'not json' ) ),
        $codes( PanSCMAPIConnector::errorsOf( null, 0, false, 'Could not resolve host' ) ),
        PanSCMAPIConnector::errorsOf( array( 'data' => array(), 'total' => 0 ), 200 ),
        PanSCMAPIConnector::errorsOf( null, 204, '' ),
        PanSCMAPIConnector::errorsOf( array( 'data' => array( 1 ), 'errors' => array( 'x' ) ), 200 ) ),
    array( array( 'NETWORK_IP_RESTRICTED' ), array( 'E003' ), array( array( 'code' => 'invalid_client', 'message' => 'Client authentication failed', 'details' => null ) ),
        array( 'ACCESS_DENIED' ), array( array( 'code' => 'HTTP 403', 'message' => 'Forbidden', 'details' => array( 'message' => 'Forbidden' ) ) ),
        array( array( 'code' => 'HTTP 502', 'message' => 'HTTP 502', 'details' => 'Bad Gateway' ) ), array( 'NO_JSON' ), array( 'CURL' ), null, null, null ),
    'errorsOf: the error forms of the APIs in one form (gateway error, _errors, OAuth, msg, HTTP, no JSON, curl) - answers with data are no error' );

$text = PanSCMAPIConnector::errorText( PanSCMAPIConnector::errorsOf( $ipr, 403 ), 'https://api.example.test/config/setup/v1/folders?limit=200&client_secret=abc' );
eq( array( strpos( $text, 'NETWORK_IP_RESTRICTED: API Access is IP restricted. ({"message_id":"test-0001"})' ) !== FALSE, strpos( $text, 'Trusted IP List' ) !== FALSE,
        strpos( $text, 'abc' ), strpos( $text, 'client_secret=***' ) !== FALSE,
        PanSCMAPIConnector::isFatalError( PanSCMAPIConnector::errorsOf( $ipr, 403 ) ), PanSCMAPIConnector::isFatalError( array( array( 'code' => 'HTTP 404' ) ) ),
        PanSCMAPIConnector::isFatalError( array( array( 'code' => 'HTTP 401' ) ) ), PanSCMAPIConnector::isFatalError( array( array( 'code' => 'invalid_client' ) ) ) ),
    array( TRUE, TRUE, FALSE, TRUE, TRUE, FALSE, FALSE, TRUE ),
    'errorText: code, message, details, a hint for known codes, no secret of the URL; fatal: IP allow list / OAuth, not an endpoint (404; 401 of an optional product)' );

// an external dynamic list without <type> (the SCM API answers some without 'type'): loaded, no type - no TypeError
$edlTypes = array();
foreach( array( '<entry name="e1"/>', '<entry name="e2"><type/></entry>', '<entry name="e3"><type><ip><url>https://edl.example.test/a.txt</url></ip></type></entry>' ) as $x )
{
    $d = new DOMDocument();
    $d->loadXML( $x );
    $edl = new EDL( 'tmp', null );
    $edl->load_from_domxml( $d->documentElement );
    $edlTypes[] = array( $edl->name(), $edl->type, $edl->url );
}
eq( $edlTypes, array( array( 'e1', null, null ), array( 'e2', null, null ), array( 'e3', 'ip', 'https://edl.example.test/a.txt' ) ),
    'EDL: an entry without type / with an empty type loads (no type), a normal one as before' );

// the stand-in API: /token, /config/... with answers by path
$dir = sys_get_temp_dir() . '/scmerr-' . getmypid();
@mkdir( $dir, 0700, TRUE );
file_put_contents( $dir . '/router.php', '<?php
$p = parse_url( $_SERVER["REQUEST_URI"], PHP_URL_PATH );
header( "Content-Type: application/json" );
if( $p === "/token" ) { echo json_encode( array( "access_token" => "T", "expires_in" => 900 ) ); return; }
if( $p === "/token-bad" ) { http_response_code( 401 ); echo json_encode( array( "error" => "invalid_client", "error_description" => "Client authentication failed" ) ); return; }
$auth = $_SERVER["HTTP_AUTHORIZATION"] ?? "";
if( $p === "/token-n" ) { $n = (int)@file_get_contents( __DIR__ . "/n" ) + 1; file_put_contents( __DIR__ . "/n", (string)$n ); echo json_encode( array( "access_token" => "T" . $n, "expires_in" => 900 ) ); return; }
if( strpos( $p, "/refuse" ) === 0 && ( strpos( $p, "/refuse-all" ) === 0 || $auth === "Bearer T1" ) ) { http_response_code( 401 ); echo json_encode( array( "error" => array( "code" => "AUTHN_INVALID_TOKEN", "message" => "Invalid Request Token.", "message_id" => "test-0002" ) ) ); return; }
if( strpos( $p, "/ipr" ) === 0 ) { http_response_code( 403 ); echo json_encode( array( "error" => array( "code" => "NETWORK_IP_RESTRICTED", "message" => "API Access is IP restricted.", "message_id" => "test-0001" ) ) ); return; }
if( strpos( $p, "/gone" ) === 0 ) { http_response_code( 404 ); header( "Content-Type: text/html" ); echo "<html>Not Found</html>"; return; }
if( strpos( $p, "/denied" ) === 0 ) { echo json_encode( array( "msg" => "Access denied" ) ); return; }
if( strpos( $p, "/dup" ) === 0 ) { http_response_code( 400 ); echo json_encode( array( "_errors" => array( array( "code" => "E003", "message" => "Object Not Unique" ) ) ) ); return; }
echo json_encode( array( "data" => array( array( "name" => "a" ) ), "total" => 1, "limit" => 200, "offset" => 0 ) );
' );
$port = 20000 + getmypid() % 20000;
$srv = proc_open( array( PHP_BINARY, '-S', '127.0.0.1:' . $port, $dir . '/router.php' ), array( 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) ), $pp );
set_error_handler( function() { return TRUE; } );
for( $i = 0; $i < 50 && fsockopen( '127.0.0.1', $port ) === FALSE; $i++ )
    usleep( 100000 );
restore_error_handler();
register_shutdown_function( function() use ( $srv, $dir ) { proc_terminate( $srv ); exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );

// in a separate PHP process (derr stops it): what it prints, its exit code
$run = function( string $code ) use ( $repo, $port, $dir ) {
    file_put_contents( $dir . '/t.php', '<?php require_once ' . var_export( $repo . '/lib/pan_php_framework.php', TRUE ) . ';
$c = new PanSCMAPIConnector( "1234567890" );
$c->url_api = "http://127.0.0.1:' . $port . '"; $c->url_token = "http://127.0.0.1:' . $port . '/token"; $c->global_limit = 200;
' . $code );
    exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $dir . '/t.php' ) . ' 2>&1', $o, $rc );
    return array( $rc, implode( "\n", $o ) );
};
list( $rc1, $o1 ) = $run( 'print json_encode( $c->getSCMapi( "/ok" ) ); $c->getResourceURL( "/ipr/folders" ); print "NOT STOPPED";' );
list( $rc2, $o2 ) = $run( '$r = $c->getSCMapi( "/gone/x" ); print "\nGOT " . json_encode( array( $r["data"], $r["total"], $r["_pan_os_php_errors"][0]["code"] ) ); $r = $c->getSCMapi( "/denied" ); print "\nDENIED " . count( $r["data"] );' );
list( $rc3, $o3 ) = $run( '$r = $c->getSCMResourceAll( "/gone/y" ); print "ALL " . json_encode( array( $r["data"], $r["errors"][0]["code"] ) ); $c->getSCMResourceAll( "/ipr/z" ); print "NOT STOPPED";' );
list( $rc4, $o4 ) = $run( '$r = $c->getSCMResourceAllParallel( array( "a" => "/ok", "b" => "/gone/p" ) ); print "PAR " . json_encode( array( $r["a"]["data"], $r["b"]["errors"][0]["code"] ?? null ) ); $c->getSCMResourceAllParallel( array( "c" => "/ipr/p" ) ); print "NOT STOPPED";' );
list( $rc5, $o5 ) = $run( '$c->url_token = "http://127.0.0.1:' . $port . '/token-bad"; $c->getSCMapi( "/ok" ); print "NOT STOPPED";' );
list( $rc6, $o6 ) = $run( '$c->sendSCMAPIRequest( "POST", "http://127.0.0.1:' . $port . '/gone/w", "{}" ); print "NOT STOPPED";' );
list( $rc7, $o7 ) = $run( '$c->getSCMapi( "/dup" ); print "NOT STOPPED";' );
eq( array( strpos( $o1, '"total":1' ) !== FALSE, strpos( $o1, 'NETWORK_IP_RESTRICTED: API Access is IP restricted.' ) !== FALSE, strpos( $o1, 'System Settings > Trusted IP List' ) !== FALSE, strpos( $o1, 'NOT STOPPED' ), $rc1 !== 0 ),
    array( TRUE, TRUE, TRUE, FALSE, TRUE ), 'in=scm-api: the IP allow list of the tenant (error of the API gateway) stops with the reason and the hint' );
eq( array( $rc2, strpos( $o2, 'GOT [[],0,"HTTP 404"]' ) !== FALSE, strpos( $o2, 'x SCM API:' ) !== FALSE, strpos( $o2, 'DENIED 0' ) !== FALSE ),
    array( 0, TRUE, TRUE, TRUE ), 'an endpoint the tenant does not have (404, HTML) / no rights: reported, no entries, the script continues' );
eq( array( strpos( $o3, 'ALL [null,"HTTP 404"]' ) !== FALSE, strpos( $o3, 'NETWORK_IP_RESTRICTED' ) !== FALSE, strpos( $o3, 'NOT STOPPED' ) ),
    array( TRUE, TRUE, FALSE ), 'getSCMResourceAll: endpoint errors returned to the caller, the IP allow list stops' );
eq( array( strpos( $o4, 'PAR [[{"name":"a"}],"HTTP 404"]' ) !== FALSE, strpos( $o4, 'NETWORK_IP_RESTRICTED' ) !== FALSE, strpos( $o4, 'NOT STOPPED' ) ),
    array( TRUE, TRUE, FALSE ), 'getSCMResourceAllParallel: endpoint errors per URL, the IP allow list stops' );
eq( array( strpos( $o5, 'invalid_client: Client authentication failed' ) !== FALSE, strpos( $o5, 'NOT STOPPED' ), strpos( $o6, 'HTTP 404' ) !== FALSE, strpos( $o6, 'NOT STOPPED' ),
        strpos( $o7, 'E003: Object Not Unique' ) !== FALSE, strpos( $o7, 'NOT STOPPED' ) ),
    array( TRUE, FALSE, TRUE, FALSE, TRUE, FALSE ), 'token (OAuth error), a failed write request (POST), _errors: stop with the reason' );

// the API refuses a token it has just issued: a new token, the same request again - not the end of the export
$new = 'file_put_contents( ' . var_export( $dir . '/n', TRUE ) . ', "0" ); $c->url_token = "http://127.0.0.1:' . $port . '/token-n"; PanSCMAPIConnector::$tokenRetryWait = array( 0, 0 ); ';
list( $rc8, $o8 ) = $run( $new . '$r = $c->getSCMResourceAllParallel( array( "a" => "/refuse/1", "b" => "/refuse/2", "c" => "/refuse/3" ), 200, 3 ); print "PAR " . json_encode( array_map( function( $x ) { return array( count( $x["data"] ), $x["errors"] ); }, $r ) ) . " " . $c->access_token;' );
list( $rc9, $o9 ) = $run( $new . '$r = $c->getSCMResourceAll( "/refuse/1" ); print "ALL " . count( $r["data"] ); $c->access_token = "T1"; $r = $c->getSCMapi( "/refuse/x" ); print " ONE " . $r["total"]; $c->access_token = "T1"; $r = $c->sendSCMAPIRequest( "POST", $c->url_api . "/refuse/w", "{}" ); print " POST " . $r["http_code"];' );
list( $rc10, $o10 ) = $run( $new . '$c->getSCMResourceAllParallel( array( "a" => "/refuse-all/1" ) ); print "NOT STOPPED";' );
list( $rc11, $o11 ) = $run( $new . '$c->getSCMResourceAll( "/refuse-all/1" ); print "NOT STOPPED";' );
eq( array( $rc8, strpos( $o8, 'PAR {"a":[1,null],"b":[1,null],"c":[1,null]} T2' ) !== FALSE, substr_count( $o8, 'access token refused by the API' ) >= 1 ),
    array( 0, TRUE, TRUE ), 'token refused, parallel requests: one new token for all of them, every list complete' );
eq( array( $rc9, strpos( $o9, 'ALL 1' ) !== FALSE, strpos( $o9, ' ONE 1' ) !== FALSE, strpos( $o9, ' POST 200' ) !== FALSE ), array( 0, TRUE, TRUE, TRUE ),
    'token refused, single requests (list, getSCMapi, POST): repeated with a new token' );
eq( array( $rc10 !== 0, strpos( $o10, 'AUTHN_INVALID_TOKEN' ) !== FALSE, strpos( $o10, 'NOT STOPPED' ), $rc11 !== 0, substr_count( $o11, 'access token refused by the API' ), strpos( $o11, 'NOT STOPPED' ) ),
    array( TRUE, TRUE, FALSE, TRUE, 2, FALSE ), 'every token refused: stops with the reason after the retries' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
