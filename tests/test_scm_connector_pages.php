<?php
/**
 * PanSCMAPIConnector - list pages (synthetic stand-in API):
 * - pages without an order (as many rows as "total", but entries repeated and others left out): the list is read again
 *   in the order of the ids (sort=id) - sequential (getSCMResourceAll) and parallel (getSCMResourceAllParallel)
 * - a page size refused with HTTP 400: the list is read with pages of 1000
 * - getSCMResourceAllParallel(..., firstPageOnly): one request per URL, "total" of the list (count check of the export)
 * - NGFW device settings, route access lists, route prefix lists: HTTP 500 with limit / offset - asked without them
 *   (export: sequential, parallel, count; import in=scm-api://: getResource, getNetworkResource)
 *
 *   php tests/test_scm_connector_pages.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
PH::$args = array(); PH::$argv = array();

$checks = 0;
$failed = array();
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok   " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
        $failed[] = " - " . $what . "\n      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got );
}

/** the answer of the stand-in API: 2500 entries; without sort=id every request sees another order; some lists refuse limit */
function standInPage( $query, &$requests, $path = '' )
{
    parse_str( $query, $q );
    $requests++;
    if( strpos( $path, '/config/device/v1/' ) === 0 || preg_match( '#/route-(access|prefix)-lists$#', $path ) )
    {
        if( isset( $q['limit'] ) || isset( $q['offset'] ) )
            return array( 500, null );
        // ( the settings are the list itself, the network lists have "data" )
        $rows = ( $q['folder'] ?? '' ) === 'All' ? array() : array( array( 'id' => 's-1', 'folder' => 'F', 'general' => array( 'timezone' => 'UTC' ) ), array( 'id' => 's-2', 'folder' => 'F' ) );
        return array( 200, strpos( $path, '/config/device/v1/' ) === 0 ? $rows : array( 'data' => $rows, 'offset' => 0, 'limit' => 1, 'total' => count( $rows ) ) );
    }
    $limit = (int)( $q['limit'] ?? 200 );
    $offset = (int)( $q['offset'] ?? 0 );
    if( isset( $q['maxlimit'] ) && $limit > (int)$q['maxlimit'] )
        return array( 400, array( '_errors' => array( array( 'code' => 'E400', 'message' => 'limit too large' ) ) ) );
    $rows = array();
    for( $i = 0; $i < 2500; $i++ )
        $rows[] = array( 'id' => sprintf( 'id-%04d', $i ), 'name' => 'obj-' . $i );
    if( !isset( $q['sort'] ) )
    {
        mt_srand( $requests * 7919 );
        shuffle( $rows );
    }
    return array( 200, array( 'data' => array_slice( $rows, $offset, $limit ), 'offset' => $offset, 'limit' => $limit, 'total' => count( $rows ) ) );
}

class StandInPagesConnector extends PanSCMAPIConnector
{
    public $requests = 0;

    public function sendSCMAPIRequest( $requestMethod, $url, $body = false, $exitOnError = TRUE, array $extraHeaders = array() )
    {
        list( $code, $json ) = standInPage( (string)parse_url( $url, PHP_URL_QUERY ), $this->requests, (string)parse_url( $url, PHP_URL_PATH ) );
        return array( 'http_code' => $code, 'response' => json_encode( $json ), 'json' => $json, 'errors' => $code >= 400 ? PanSCMAPIConnector::errorsOf( $json, $code, json_encode( $json ) ) : null );
    }
}

$distinct = function( $r ) {
    $ids = array();
    foreach( $r['data'] ?? array() as $e )
        $ids[$e['id']] = true;
    return count( $ids );
};

ob_start();
// sequential: unordered pages -> read again with sort=id
$con = new StandInPagesConnector( '1234567890' );
$r = $con->getSCMResourceAll( '/config/objects/v1/addresses?folder=F', 200 );
$log = ob_get_clean();
eq( array( count( $r['data'] ), $distinct( $r ), $r['total'] ), array( 2500, 2500, 2500 ), 'sequential: unordered pages - complete after reading again in the order of the ids' );
eq( $con->incompleteListsReread, 1, 'sequential: one list read again' );
eq( strpos( $log, 'different ids of 2500 - read again in the order of the ids (sort=id)' ) !== FALSE, TRUE, 'sequential: console line' );

// a page size refused with HTTP 400: pages of 1000
ob_start();
$con = new StandInPagesConnector( '1234567890' );
$r = $con->getSCMResourceAll( '/config/objects/v1/addresses?folder=F&maxlimit=1000&sort=id', 10000 );
ob_end_clean();
eq( array( count( $r['data'] ), $distinct( $r ), $r['errors'] ), array( 2500, 2500, null ), 'page size 10000 refused (HTTP 400): read with pages of 1000' );

// lists without pages: one request, no limit
$oneAnswer = array( 'set' => '/config/device/v1/general-settings?folder=F', 'none' => '/config/device/v1/tcp-settings?folder=All',
    'acl' => '/config/network/v1/route-access-lists?folder=F', 'pfx' => '/config/network/v1/route-prefix-lists?folder=F' );
$short = function( $r ) { return array( $r['http_code'], $r['errors'], is_array( $r['data'] ) ? count( $r['data'] ) : null, $r['total'] ); };
$want = array( 'set' => array( 200, null, 2, 2 ), 'none' => array( 200, null, 0, 0 ), 'acl' => array( 200, null, 2, 2 ), 'pfx' => array( 200, null, 2, 2 ) );
foreach( array( 10000, 1 ) as $limit )
{
    $con = new StandInPagesConnector( '1234567890' );
    $got = array();
    foreach( $oneAnswer as $k => $u )
        $got[$k] = $short( $con->getSCMResourceAll( $u, $limit ) );
    eq( array( $got, $con->requests ), array( $want, 4 ), 'sequential, page size ' . $limit . ': device settings / route lists without limit, one request each' );
}
eq( array( PanSCMAPIConnector::isListWithoutPages( 'https://x/config/network/v1/route-community-lists?folder=F' ), PanSCMAPIConnector::isListWithoutPages( '/config/objects/v1/addresses?folder=/config/device/v1/' ) ),
    array( FALSE, FALSE ), 'every other list keeps limit and offset' );

// parallel: stand-in server (PHP built-in web server)
$dir = sys_get_temp_dir() . '/scmpages-' . getmypid();
@mkdir( $dir );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$router = $dir . '/router.php';
// the server answers with standInPage() (copied from this file), one shuffle per request
$fn = new ReflectionFunction( 'standInPage' );
$lines = file( __FILE__ );
file_put_contents( $router, "<?php\n" . implode( '', array_slice( $lines, $fn->getStartLine() - 1, $fn->getEndLine() - $fn->getStartLine() + 1 ) )
    . '$n = (int)@file_get_contents(__DIR__ . "/n") + 1; file_put_contents(__DIR__ . "/n", $n);' . "\n"
    . 'list( $code, $json ) = standInPage( (string)parse_url( $_SERVER["REQUEST_URI"], PHP_URL_QUERY ), $n, (string)parse_url( $_SERVER["REQUEST_URI"], PHP_URL_PATH ) );' . "\n"
    . 'http_response_code( $code ); header( "Content-Type: application/json" ); echo json_encode( $json );' . "\n" );
$port = 0;
$server = null;
for( $try = 0; $try < 5 && $server === null; $try++ )
{
    $port = 20000 + mt_rand( 0, 20000 );
    $proc = proc_open( array( PHP_BINARY, '-S', '127.0.0.1:' . $port, $router ), array( 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) ), $pipes,
        $dir );
    for( $i = 0; $i < 50; $i++ )
    {
        usleep( 100000 );
        $s = @fsockopen( '127.0.0.1', $port );
        if( $s )
        {
            fclose( $s );
            $server = $proc;
            break;
        }
    }
    if( $server === null )
        proc_terminate( $proc );
}
if( $server === null )
{
    echo "SKIP parallel checks: no local web server\n";
}
else
{
    register_shutdown_function( function() use ( $server ) { proc_terminate( $server ); } );
    $con = new PanSCMAPIConnector( '1234567890' );
    $con->url_api = 'http://127.0.0.1:' . $port;
    $con->access_token = 'test-token';
    $con->access_token_refreshed_time = time();
    $con->access_token_timeout = 3600;
    ob_start();
    $r = $con->getSCMResourceAllParallel( array( 'a' => '/config/objects/v1/addresses?folder=F' ), 200, 8 );
    $log = ob_get_clean();
    eq( array( count( $r['a']['data'] ), $distinct( $r['a'] ), $r['a']['total'] ), array( 2500, 2500, 2500 ), 'parallel: unordered pages - complete after reading again in the order of the ids' );
    eq( $con->incompleteListsReread, 1, 'parallel: one list read again' );

    $before = $con->parallelRequests;
    $r = $con->getSCMResourceAllParallel( array( 'a' => '/config/objects/v1/addresses?folder=F', 'b' => '/config/objects/v1/addresses?folder=G' ), 1, 8, TRUE );
    eq( array( count( $r['a']['data'] ), $r['a']['total'], $r['b']['total'] ), array( 1, 2500, 2500 ), 'first page only: one entry, "total" of the list' );
    eq( $con->parallelRequests - $before, 2, 'first page only: one request per URL' );

    foreach( array( array( 10000, FALSE ), array( 1, TRUE ) ) as $p )
    {
        $before = $con->parallelRequests;
        $got = array_map( $short, $con->getSCMResourceAllParallel( $oneAnswer, $p[0], 8, $p[1] ) );
        eq( array( $got, $con->parallelRequests - $before ), array( $want, 4 ), 'parallel' . ( $p[1] ? ', first page only' : '' ) . ': device settings / route lists without limit, one request each' );
    }
    // the import ( in=scm-api:// )
    ob_start();
    $got = array();
    foreach( PanSCMAPIConnector::DEVICE_SETTINGS_TYPES as $t )
        $got[$t] = count( $con->getResource( $t, 'folder', 'F' )['data'] ?? array() );
    foreach( PanSCMAPIConnector::LISTS_WITHOUT_PAGES as $t )
        $got[$t] = count( $con->getNetworkResource( $t, 'folder', 'F' )['data'] ?? array() );
    $n = count( $con->getResource( 'addresses', 'folder', 'F' )['data'] ?? array() );
    ob_end_clean();
    eq( array( count( $got ), array_unique( array_values( $got ) ), $n ), array( 14, array( 2 ), 2500 ), 'import: the 14 lists are read, addresses still page by page' );
}

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
