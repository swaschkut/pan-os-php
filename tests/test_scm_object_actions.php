<?php
/**
 * actions on objects / rules of an SCM configuration ( in=scm-export://, synthetic export of tests/scm_test_export.php ),
 * found by tests/test_actions_platforms.php:
 * - tag actions: the tag container of an object made from the XML template had no store ( "find() on null" )
 * - zone actions of rules: the same for the zone container
 * - zone calculation: no routing in an SCM configuration - a clear error instead of "virtualRouterStore on null"
 * - app / negate actions on rule types without them ( NAT, decryption ): skipped instead of a PHP error
 * - address display-xpath-usage, display_upper / lower_level_object: work for SCM folders
 *
 *   php tests/test_scm_object_actions.php
 */
$repo = dirname( __DIR__ );
require_once __DIR__ . '/scm_test_export.php';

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

$tmp = sys_get_temp_dir() . '/pan-os-php-scm-object-actions-' . getmypid();
register_shutdown_function( function() use ( $tmp ) { exec( 'rm -rf ' . escapeshellarg( $tmp ) ); } );
$exp = $tmp . '/1234567890/20261217-000000';
scmTestWriteExport( $exp );

/** runs one action; output, PHP error yes / no, the XML written */
$run = function( $type, $location, $filter, $actions, $extra = '' ) use ( $repo, $exp, $tmp ) {
    $out = $tmp . '/out-' . md5( $type . $location . $filter . $actions . $extra ) . '.xml';
    $cli = escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=' . $type . ' ' . escapeshellarg( 'in=scm-export://' . $exp )
        . ' ' . escapeshellarg( 'out=' . $out ) . ' location=' . escapeshellarg( $location ) . ( $filter !== '' ? ' ' . escapeshellarg( 'filter=(name eq ' . $filter . ')' ) : '' )
        . ' ' . escapeshellarg( 'actions=' . $actions ) . ' ' . $extra . ' 2>&1';
    $output = (string)shell_exec( $cli );
    $xpath = null;
    if( is_file( $out ) )
    {
        $d = new DOMDocument();
        if( @$d->load( $out ) )
            $xpath = new DOMXPath( $d );
    }
    return array( 'php' => (bool)preg_match( '/Fatal error|Uncaught|Died on user notice|^(PHP )?(Warning|Deprecated|Notice):/m', $output ), 'output' => $output, 'xpath' => $xpath );
};
$members = function( $xpath, $query ) {
    $list = array();
    if( $xpath !== null )
        foreach( $xpath->query( $query ) as $n )
            $list[] = $n->textContent;
    sort( $list );
    return $list;
};

// tags
$r = $run( 'address', 'OBJ', 'h-1', 'tag-add:tag-all' );
eq( array( $r['php'], $members( $r['xpath'], '//entry[@name="h-1"]/tag/member' ) ), array( FALSE, array( 'tag-all', 'tag-obj' ) ), 'address tag-add: tag of All added' );
$r = $run( 'address', 'OBJ', 'h-1', 'tag-add-force:tag-new' );
eq( array( $r['php'], $members( $r['xpath'], '//entry[@name="h-1"]/tag/member' ) ), array( FALSE, array( 'tag-new', 'tag-obj' ) ), 'address tag-add-force: new tag created and added' );
$r = $run( 'address', 'OBJ', 'h-1', 'tag-remove:tag-obj' );
eq( array( $r['php'], $members( $r['xpath'], '//entry[@name="h-1"]/tag/member' ) ), array( FALSE, array() ), 'address tag-remove' );
$r = $run( 'service', 'OBJ', 'svc-tcp', 'tag-add:tag-obj' );
eq( array( $r['php'], $members( $r['xpath'], '//entry[@name="svc-tcp"]/tag/member' ) ), array( FALSE, array( 'tag-obj' ) ), 'service tag-add' );
$r = $run( 'address', 'OBJ', 'ag-1', 'replacebymembers' );
eq( $r['php'], FALSE, 'address replacebymembers: no PHP error' );

// zones of rules
$r = $run( 'rule', 'RULES', 'r-pre-1', 'from-add-force:zone-1' );
eq( array( $r['php'], $members( $r['xpath'], '//entry[@name="r-pre-1"]/from/member' ) ), array( FALSE, array( 'zone-1' ) ), 'rule from-add-force: zone added' );
$r = $run( 'rule', 'RULES', 'r-pre-1', 'from-calculate-zones:append' );
eq( array( $r['php'], strpos( $r['output'], 'zone calculation needs the routing' ) !== FALSE ), array( FALSE, TRUE ), 'rule from-calculate-zones: clear error, no PHP error' );

// rule types without applications / negation
$r = $run( 'rule', 'RULES', 'nat-1', 'src-negate-set:false', 'ruletype=nat' );
eq( array( $r['php'], strpos( $r['output'], 'source negation is not supported' ) !== FALSE ), array( FALSE, TRUE ), 'NAT rule src-negate-set: skipped' );
// the decryption rules of the base configuration ( Prisma Access )
$r = $run( 'rule', 'any', '', 'app-add:ssl', 'ruletype=decryption' );
eq( array( $r['php'], strpos( $r['output'], 'applications are not supported' ) !== FALSE ), array( FALSE, TRUE ), 'decryption rule app-add: skipped' );
$r = $run( 'rule', 'RULES', 'nat-1', 'snat-set-interface:ethernet1/1', 'ruletype=nat' );
eq( $r['php'], FALSE, 'NAT rule snat-set-interface: no PHP error' );

// address actions with the location of the object
$r = $run( 'address', 'OBJ', 'h-1', 'display-xpath-usage' );
eq( $r['php'], FALSE, 'address display-xpath-usage: no PHP error' );
$r = $run( 'address', 'OBJ', 'h-1', 'display_lower_level_object' );
eq( array( $r['php'], strpos( $r['output'], 'cannot find PanoramaConf' ) ), array( FALSE, FALSE ), 'address display_lower_level_object: runs for an SCM folder' );
$r = $run( 'address', 'OBJ', 'h-1', 'display_upper_level_object' );
eq( array( $r['php'], strpos( $r['output'], 'cannot find PanoramaConf' ) ), array( FALSE, FALSE ), 'address display_upper_level_object: runs for an SCM folder' );

// addtogroup with a group of a folder above ( before "Undefined array key" - Panorama as well )
$r = $run( 'address', 'any', 'h-all', 'addtogroup:ag-1,OBJ' );
eq( array( $r['php'], $members( $r['xpath'], '//entry[@name="ag-1"]/static/member' ) ), array( FALSE, array( 'h-1', 'h-all', 'n-1' ) ),
    'address addtogroup: object of All added to a group of OBJ ( a folder below )' );
$r = $run( 'address', 'any', 'h-rules', 'addtogroup:ag-1,OBJ' );
eq( array( $r['php'], strpos( $r['output'], "is not a location below 'RULES'" ) !== FALSE, $members( $r['xpath'], '//entry[@name="ag-1"]/static/member' ) ),
    array( FALSE, TRUE, array( 'h-1', 'n-1' ) ), 'address addtogroup: a group of a folder above cannot reference the object - skipped' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
