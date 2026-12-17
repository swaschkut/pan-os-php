<?php
/**
 * childLocations() / parentLocations(): one hierarchy method for every kind of location (synthetic data):
 * - DeviceGroup (Panorama), Container / DeviceOnPrem (SCM), VirtualSystem, Snippet
 * - action move on an SCM configuration: before "Call to undefined method Container::childDeviceGroups()" (address,
 *   service, tag, EDL); an object moves to a folder above it; out of / into a snippet it is skipped with the reason
 *
 *   php tests/test_location_hierarchy.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once __DIR__ . '/scm_test_export.php';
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
$names = function( array $l ) { return array_keys( $l ); };

// Panorama: shared > dg-top > dg-mid > dg-leaf
$panXml = '<config version="11.1.0"><mgt-config><devices/></mgt-config><shared/><devices><entry name="localhost.localdomain"><device-group>'
    . '<entry name="dg-top"/><entry name="dg-mid"/><entry name="dg-leaf"/></device-group></entry></devices>'
    . '<readonly><devices><entry name="localhost.localdomain"><device-group><entry name="dg-top"><id>11</id></entry>'
    . '<entry name="dg-mid"><id>12</id><parent-dg>dg-top</parent-dg></entry><entry name="dg-leaf"><id>13</id><parent-dg>dg-mid</parent-dg></entry>'
    . '</device-group></entry></devices></readonly></config>';
$pano = new PanoramaConf();
$pano->load_from_xmlstring( $panXml );
eq( $names( $pano->findDeviceGroup( 'dg-top' )->childLocations() ), array( 'dg-mid' ), 'DeviceGroup: direct children' );
eq( $names( $pano->findDeviceGroup( 'dg-top' )->childLocations( TRUE ) ), $names( $pano->findDeviceGroup( 'dg-top' )->childDeviceGroups( TRUE ) ),
    'DeviceGroup: nested children = childDeviceGroups(TRUE)' );
eq( $names( $pano->findDeviceGroup( 'dg-leaf' )->parentLocations() ), $names( $pano->findDeviceGroup( 'dg-leaf' )->parentDeviceGroups() ),
    'DeviceGroup: parents = parentDeviceGroups()' );

// SCM: All > ngfw-shared > OBJ > RULES > device 001122334455
$scm = new BuckbeakConf();
$doc = new DOMDocument();
$doc->load( $repo . '/utils/develop/buckbeak_baseconfig.xml' );
$scm->load_from_domxml( $doc );
foreach( array( 'ngfw-shared' => 'All', 'OBJ' => 'ngfw-shared', 'RULES' => 'OBJ' ) as $n => $p )
    if( $scm->findContainer( $n ) === null )
        $scm->createContainer( $n, $p );
$scm->createDeviceOnPrem( '001122334455', 'RULES' );
eq( $names( $scm->findContainer( 'OBJ' )->childLocations() ), array( 'RULES' ), 'Container: direct children' );
eq( $names( $scm->findContainer( 'OBJ' )->childLocations( TRUE ) ), array( 'RULES', '001122334455' ), 'Container: nested children incl. device folder' );
eq( $names( $scm->findContainer( 'RULES' )->parentLocations() ), array( 'RULES', 'OBJ', 'ngfw-shared', 'All' ), 'Container: itself and the folders above' );
eq( $names( $scm->findDeviceOnPrem( '001122334455' )->parentLocations() ), array( '001122334455', 'RULES', 'OBJ', 'ngfw-shared', 'All' ),
    'DeviceOnPrem: itself and the folders above' );
eq( $scm->findDeviceOnPrem( '001122334455' )->childLocations( TRUE ), array(), 'DeviceOnPrem: no children' );

// VirtualSystem / Snippet: no hierarchy
$fw = new PANConf();
$fwXml = '<config version="11.1.0"><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1"/></vsys></entry></devices><shared/></config>';
$fw->load_from_xmlstring( $fwXml );
$vsys = $fw->findVirtualSystem( 'vsys1' );
eq( array( $vsys->childLocations( TRUE ), $names( $vsys->parentLocations() ) ), array( array(), array( 'vsys1' ) ), 'VirtualSystem: no children, itself' );
$sn = $scm->findSnippet( 'snip-test' ) ?? $scm->createSnippet( 'snip-test' );
eq( array( $sn->childLocations( TRUE ), $names( $sn->parentLocations() ) ), array( array(), array( 'snip-test' ) ), 'Snippet: no children, itself' );

// action move on an SCM configuration ( in=scm-export:// )
$tmp = sys_get_temp_dir() . '/pan-os-php-location-hierarchy-' . getmypid();
register_shutdown_function( function() use ( $tmp ) { exec( 'rm -rf ' . escapeshellarg( $tmp ) ); } );
$exp = $tmp . '/1234567890/20261217-000000';
scmTestWriteExport( $exp );
$move = function( $type, $location, $filter, $target ) use ( $repo, $exp, $tmp ) {
    $out = $tmp . '/out-' . md5( $type . $location . $filter . $target ) . '.xml';
    $cli = escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=' . $type . ' ' . escapeshellarg( 'in=scm-export://' . $exp )
        . ' ' . escapeshellarg( 'out=' . $out ) . ' location=' . escapeshellarg( $location ) . ' ' . escapeshellarg( 'filter=(name eq ' . $filter . ')' )
        . ' ' . escapeshellarg( 'actions=move:' . $target ) . ' 2>&1';
    $output = (string)shell_exec( $cli );
    $where = null;
    if( is_file( $out ) )
    {
        $d = new DOMDocument();
        $d->load( $out );
        foreach( ( new DOMXPath( $d ) )->query( '//entry[@name="' . $filter . '"]' ) as $e )
            for( $n = $e->parentNode; $n !== null && $n instanceof DOMElement; $n = $n->parentNode )
                if( $n->nodeName === 'entry' && in_array( $n->parentNode->nodeName, array( 'container', 'snippet' ), TRUE ) )
                {
                    $where = $n->parentNode->nodeName . ':' . $n->getAttribute( 'name' );
                    break;
                }
    }
    return array( 'crash' => (bool)preg_match( '/Fatal error|Uncaught|Died on user notice/', $output ), 'output' => $output, 'where' => $where );
};

$r = $move( 'address', 'RULES', 'h-rules', 'OBJ' );
eq( array( $r['crash'], $r['where'] ), array( FALSE, 'container:OBJ' ), 'address move RULES -> OBJ: no crash, the object is in OBJ' );
$r = $move( 'service', 'OBJ', 'svc-range', 'ngfw-shared' );
eq( array( $r['crash'], $r['where'] ), array( FALSE, 'container:ngfw-shared' ), 'service move OBJ -> ngfw-shared' );
$r = $move( 'tag', 'OBJ', 'tag-obj', 'ngfw-shared' );
eq( $r['crash'], FALSE, 'tag move: no crash' );
$r = $move( 'edl', 'OBJ', 'edl-1', 'ngfw-shared' );
eq( $r['crash'], FALSE, 'edl move: no crash' );
$r = $move( 'address', 'snip-obj', 'h-snip', 'ngfw-shared' );
eq( array( $r['crash'], $r['where'], strpos( $r['output'], 'moving out of a snippet is not supported' ) !== FALSE ), array( FALSE, 'snippet:snip-obj', TRUE ),
    'address move out of a snippet: skipped with the reason, stays in the snippet' );
$r = $move( 'address', 'OBJ', 'n-1', 'snip-obj' );
eq( array( $r['crash'], $r['where'], strpos( $r['output'], 'moving into a snippet is not supported' ) !== FALSE ), array( FALSE, 'container:OBJ', TRUE ),
    'address move into a snippet: skipped with the reason, stays in OBJ' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
