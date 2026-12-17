<?php
/**
 * PanoramaConf::setParentDG() / actions=devicegroup-setparentdg: one <parent-dg> in the readonly part of the device
 * group; a second call replaces it; parentdg=null (the default of the action) removes it; an unknown parent changes
 * nothing. Before: an empty parent ended in a PHP fatal (DOMDocument::loadXML(): Argument #1 must not be empty - found
 * by the type playbooks of the release validation) and a second call appended a second <parent-dg>.
 *
 *   cd tests && php test_devicegroup_setparentdg.php
 *
 * Configuration of tests/input. Exit code 0 = all passed.
 */

$here = dirname(__FILE__);
require_once $here . '/../lib/pan_php_framework.php';
PH::$args = array(); PH::$argv = array();

$failed = array();
$checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode($expected) . "\n      got      " . json_encode($actual);
    else
        print "ok   " . $msg . "\n";
}

$pan = new PanoramaConf();
$pan->load_from_file( $here . '/input/panorama-8.0.xml' );
$dgs = array_map( function( $dg ) { return $dg->name(); }, $pan->getDeviceGroups() );
$child = $dgs[0];
$parent = $dgs[1] ?? null;
$parents = function() use ( $pan, $child ) {
    $out = array();
    foreach( ( new DOMXPath( $pan->xmldoc ) )->query( '/config/readonly/devices/entry[@name="localhost.localdomain"]/device-group/entry[@name="' . $child . '"]/parent-dg' ) as $n )
        $out[] = $n->textContent;
    return $out;
};
eq( $parent !== null, TRUE, 'the test configuration has two device groups' );
$pan->setParentDG( $child, $parent );
$pan->setParentDG( $child, $parent );
eq( $parents(), array( $parent ), 'set twice: one <parent-dg>' );
$pan->setParentDG( $child, 'no-such-dg' );
eq( $parents(), array( $parent ), 'an unknown parent: nothing changed' );
$pan->setParentDG( $child, 'null' );
eq( $parents(), array(), 'parent null (the default of the action): no <parent-dg> - below shared' );
$pan->setParentDG( $child, null );
eq( $parents(), array(), 'null again: no PHP fatal, still none' );

// the action with its defaults (name=false: no such device group - nothing happens, no fatal)
$cli = escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $here . '/../utils/pan-os-php.php' );
exec( $cli . ' type=device in=' . escapeshellarg( $here . '/input/panorama-8.0.xml' ) . ' out=/dev/null location=any actions=devicegroup-setparentdg:' . escapeshellarg( $child ) . ' 2>&1', $o, $rc );
eq( array( $rc, count( preg_grep( '/Fatal|Uncaught/', $o ) ) ), array( 0, 0 ), 'actions=devicegroup-setparentdg:<dg> without parent: runs through' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    print "FAIL " . $f . "\n";
exit( count( $failed ) ? 1 : 0 );
