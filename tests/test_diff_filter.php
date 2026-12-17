<?php
/**
 * The filter JSON of type=diff made from the changes of a diff (DiffLog::changes() / filterRules(), what the config
 * viewer writes when changes of a diff run are accepted) - type=diff with that filter reports nothing any more; and
 * entry[@name='*'] as the last part of an XPath of the filter (an added / removed entry itself) in exclude / added /
 * deleted (before: only between two parts, and "added" needed an entry before it).
 *
 *   cd tests && php test_diff_filter.php
 *
 * Synthetic configurations made at runtime. Exit code 0 = all passed.
 */
$here = dirname( __FILE__ );
require_once $here . '/../lib/misc-classes/DiffLog.php';
$cli = escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $here . '/../utils/pan-os-php.php' );
$work = sys_get_temp_dir() . '/pan-os-php-test-diff-filter-' . getmypid();
@mkdir( $work, 0700, TRUE );
register_shutdown_function( function() use ( $work ) { exec( 'rm -rf ' . escapeshellarg( $work ) ); } );
$failed = array(); $checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
    else
        print "ok   " . $msg . "\n";
}
$diff = function( string $a, string $b, ?array $filter = null ) use ( $cli, $work ) {
    file_put_contents( $work . '/1.xml', $a );
    file_put_contents( $work . '/2.xml', $b );
    $f = '';
    if( $filter !== null )
    {
        file_put_contents( $work . '/filter.json', json_encode( $filter ) );
        $f = ' filter=' . escapeshellarg( $work . '/filter.json' );
    }
    exec( $cli . ' type=diff file1=' . escapeshellarg( $work . '/1.xml' ) . ' file2=' . escapeshellarg( $work . '/2.xml' ) . $f . ' > ' . escapeshellarg( $work . '/log' ) . ' 2>&1' );
    return DiffLog::read( $work . '/log' );
};
$dgs = function( array $dg ) {
    $x = '';
    foreach( $dg as $name => $inner )
        $x .= '<entry name="' . $name . '">' . $inner . '</entry>';
    return '<config version="10.2.0"><shared><profiles><spyware><entry name="SP1"><mica-engine-spyware-enabled><entry name="HTTP Command and Control detector">'
        . '<inline-policy-action>alert</inline-policy-action><local-deep-learning>%LDL%</local-deep-learning></entry></mica-engine-spyware-enabled></entry></spyware></profiles></shared>'
        . '<devices><entry name="localhost.localdomain"><device-group>' . $x . '</device-group></entry></devices></config>';
};
$a = str_replace( '%LDL%', 'disable', $dgs( array( 'DG1' => '<address><entry name="a1"><ip-netmask>1.1.1.1</ip-netmask></entry></address><description>old</description>',
    'DG2' => '<address><entry name="b1"><ip-netmask>2.2.2.2</ip-netmask></entry></address>' ) ) );
$b = str_replace( '%LDL%', 'enable', $dgs( array( 'DG1' => '<address><entry name="a1"><ip-netmask>1.1.1.1</ip-netmask></entry><entry name="a2"><ip-netmask>3.3.3.3</ip-netmask></entry></address>',
    'DG2' => '<address><entry name="b9"><ip-netmask>9.9.9.9</ip-netmask></entry></address>' ) ) );
$d = $diff( $a, $b );
$changes = DiffLog::changes( $d['entries'] );
$byChange = array();
foreach( $changes as $c )
    $byChange[$c['change']][] = $c['pattern'];
eq( array( $d['final'], isset( $byChange['added'], $byChange['removed'], $byChange['changed'] ) ), array( 'FAIL', TRUE ), 'the diff: added, removed and changed elements' );
$ldl = array_values( array_filter( $changes, function( $c ) { return str_ends_with( $c['path'], '/local-deep-learning' ); } ) )[0] ?? array();
eq( array( $ldl['change'] ?? null, $ldl['old'] ?? null, $ldl['new'] ?? null, $ldl['pattern'] ?? null ),
    array( 'changed', 'disable', 'enable', "/config/shared/profiles/spyware/entry[@name='*']/mica-engine-spyware-enabled/entry[@name='*']/local-deep-learning" ),
    'a changed value: old and new value, every name *' );
eq( DiffLog::filterRules( $ldl, 'expected', TRUE ), array( 'added' => array( $ldl['pattern'] . "[text()[contains(.,'enable')]]" ) ),
    'expected changed value: "added" with the new value' );
eq( DiffLog::filterRules( $ldl, 'ignore', FALSE ), array( 'exclude' => array( $ldl['path'] ) ), 'ignore: exclude of the XPath with its names' );

// every change expected - with and without every name *: the diff with the filter reports nothing
foreach( array( TRUE, FALSE ) as $any )
    foreach( array( 'expected', 'ignore' ) as $mode )
    {
        $filter = array();
        foreach( $changes as $c )
            $filter = DiffLog::filterMerge( $filter, DiffLog::filterRules( $c, $mode, $any ) );
        $d2 = $diff( $a, $b, $filter );
        eq( array( $d2['final'], $d2['count'], DiffLog::filterCheck( $filter ) ), array( 'PASS', 0, null ), 'the diff with the filter of every change (' . $mode . ', ' . ( $any ? 'every name *' : 'with the names' ) . '): nothing left' );
    }
// only the changed value expected: the rest is still reported
$d3 = $diff( $a, $b, DiffLog::filterRules( $ldl, 'expected', TRUE ) );
eq( array( $d3['final'], $d3['count'], count( DiffLog::changes( $d3['entries'] ) ) ), array( 'FAIL', count( $d['entries'] ) - 1, count( $changes ) - 1 ), 'one change expected: only that one is gone' );
// another value than the expected one is still a difference
$c2 = str_replace( '<local-deep-learning>enable', '<local-deep-learning>alert', $b );
$d4 = $diff( $a, $c2, DiffLog::filterRules( $ldl, 'expected', TRUE ) );
eq( in_array( $ldl['path'], array_column( $d4['entries'], 'xpath' ), TRUE ), TRUE, 'expected enable - a change to another value is still reported' );
// entry[@name='*'] as the last part: an added entry in shared
$s1 = '<config version="10.2.0"><shared><tag><entry name="t1"/></tag><address><entry name="x1"><ip-netmask>1.1.1.1</ip-netmask></entry></address></shared></config>';
$s2 = str_replace( '</address>', '<entry name="x2"><ip-netmask>2.2.2.2</ip-netmask></entry></address>', $s1 );
eq( array( $diff( $s1, $s2, array( 'added' => array( "/config/shared/address/entry[@name='*']" ) ) )['final'], $diff( $s1, $s2, array( 'exclude' => array( "/config/shared/address/entry[@name='*']" ) ) )['final'],
        $diff( $s2, $s1, array( 'deleted' => array( "/config/shared/address/entry[@name='*']" ) ) )['final'], $diff( $s1, $s2, array( 'deleted' => array( "/config/shared/address/entry[@name='*']" ) ) )['final'] ),
    array( 'PASS', 'PASS', 'PASS', 'FAIL' ), "entry[@name='*'] as the last part: added / exclude / deleted work; deleted does not hide an added entry" );
// the check of a filter file
eq( array( DiffLog::filterCheck( array( 'exclude' => array( '/config' ), 'move' => array( array( 'from' => '/a', 'to' => '/b' ) ), 'combinedruleordercheck' => array( array( 'pre' => '/p', 'post' => '/q' ) ) ) ),
        DiffLog::filterCheck( array( 'other' => array() ) ) !== null, DiffLog::filterCheck( array( 'added' => array( 'config' ) ) ) !== null, DiffLog::filterCheck( array( '/config' ) ) !== null,
        DiffLog::filterCheck( array( 'move' => array( array( 'from' => '/a' ) ) ) ) !== null, DiffLog::filterCheck( array( 'exclude' => array( "/config\n" ) ) ) !== null ),
    array( null, TRUE, TRUE, TRUE, TRUE, TRUE ), 'filterCheck: the keys of type=diff, XPaths starting with /, move from / to, no control characters' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    print "FAIL " . $f . "\n";
exit( count( $failed ) ? 1 : 0 );
