<?php
/**
 * synthetic SCM authentication and tenancy service for tests/test_scm_tenants.php (php -S 127.0.0.1:<port> <this file>)
 *   accounts: parent-id (TSG 100: 100 > 200 > 300, 301) and other-id (TSG 900, no children)
 *   a token is valid for the TSG of its account and every TSG below it
 */
$tree = array( '100' => array( '200' ), '200' => array( '300', '301' ), '300' => array(), '301' => array(), '900' => array() );
$names = array( '100' => 'Customer', '200' => 'Internet', '300' => 'Dev', '301' => 'Production', '900' => 'Other' );
$parent = array( '200' => '100', '300' => '200', '301' => '200' );
$accounts = array( 'parent-id' => array( 'secret' => 'parent-secret', 'tsg' => '100' ), 'other-id' => array( 'secret' => 'other-secret', 'tsg' => '900' ) );
$below = function( $tsg ) use ( &$below, $tree ) { $out = array( $tsg ); foreach( $tree[$tsg] ?? array() as $c ) $out = array_merge( $out, $below( $c ) ); return $out; };
$node = function( $tsg, $hier ) use ( &$node, $tree, $names, $parent ) {
    $n = array( 'id' => $tsg, 'display_name' => $names[$tsg] ) + ( isset( $parent[$tsg] ) ? array( 'parent_id' => $parent[$tsg] ) : array() );
    if( $hier && count( $tree[$tsg] ) )
        $n['children'] = array_map( function( $c ) use ( $node ) { return $node( $c, TRUE ); }, $tree[$tsg] );
    return $n;
};
header( 'Content-Type: application/json' );
$path = parse_url( $_SERVER['REQUEST_URI'], PHP_URL_PATH );
if( $path === '/oauth2/access_token' )
{
    parse_str( file_get_contents( 'php://input' ), $f );
    $a = $accounts[$f['client_id'] ?? ''] ?? null;
    $tsg = substr( (string)( $f['scope'] ?? '' ), strlen( 'tsg_id:' ) );
    if( $a === null || $a['secret'] !== ( $f['client_secret'] ?? '' ) || !in_array( $tsg, $below( $a['tsg'] ), TRUE ) )
    {
        http_response_code( 401 );
        print json_encode( array( 'error' => 'invalid_client', 'error_description' => 'no access' ) );
        return;
    }
    print json_encode( array( 'access_token' => base64_encode( json_encode( array( 'tsg' => $tsg ) ) ), 'expires_in' => 899 ) );
    return;
}
if( preg_match( '#^/tenancy/v1/tenant_service_groups/(\d+)/operations/list_children$#', $path, $m ) && $_SERVER['REQUEST_METHOD'] === 'POST' )
{
    $tok = json_decode( base64_decode( substr( $_SERVER['HTTP_AUTHORIZATION'] ?? '', 7 ) ), TRUE );
    if( !is_array( $tok ) || ( $tok['tsg'] ?? '' ) !== $m[1] || !isset( $tree[$m[1]] ) )
    {
        http_response_code( 403 );
        print json_encode( array( '_errors' => array( array( 'code' => 'E403', 'message' => 'Forbidden' ) ) ) );
        return;
    }
    $hier = ( $_GET['hierarchy'] ?? 'false' ) === 'true';
    $items = ( $_GET['include_self'] ?? 'false' ) === 'true' ? array( $node( $m[1], $hier ) )
        : array_map( function( $c ) use ( $node, $hier ) { return $node( $c, $hier ); }, $tree[$m[1]] );
    print json_encode( array( 'count' => count( $items ), 'items' => $items ) );
    return;
}
http_response_code( 404 );
print json_encode( array( 'error' => 'not found' ) );
