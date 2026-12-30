<?php
/**
 * type=device devicetype=devicegroup 'filter=(name eq IDMZ)' actions=display-devicegroup-firewalls[:file.html]
 * the firewalls of a device group and of all device groups below it (synthetic hierarchy):
 *   shared - IDMZ (fw 10) - EMEA (fw 11, 12), NAM (fw 13) ; OTHER (fw 99)
 *
 *   php tests/test_devicegroup_firewalls.php
 */
$here = __DIR__;
$tmp = sys_get_temp_dir() . '/dg-firewalls-' . getmypid();
@mkdir( $tmp, 0700, TRUE );
$checks = 0;
$failed = array();
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
    else
        print "ok   " . $msg . "\n";
}

$dgs = array( 'IDMZ' => array( null, array( '001100000010' ) ), 'EMEA' => array( 'IDMZ', array( '001100000011', '001100000012' ) ),
    'NAM' => array( 'IDMZ', array( '001100000013' ) ), 'OTHER' => array( null, array( '001100000099' ) ) );
$mgt = $groups = $readonly = '';
$id = 11;
foreach( $dgs as $name => list( $parent, $serials ) )
{
    $devices = '';
    foreach( $serials as $s )
    {
        $mgt .= '<entry name="' . $s . '"/>';
        $devices .= '<entry name="' . $s . '"><vsys><entry name="vsys1"/></vsys></entry>';
    }
    $groups .= '<entry name="' . $name . '"><devices>' . $devices . '</devices></entry>';
    $readonly .= '<entry name="' . $name . '"><id>' . $id++ . '</id>' . ( $parent !== null ? '<parent-dg>' . $parent . '</parent-dg>' : '' ) . '</entry>';
}
file_put_contents( $tmp . '/panorama.xml', '<config version="11.1.0"><mgt-config><devices>' . $mgt . '</devices></mgt-config><shared/>'
    . '<devices><entry name="localhost.localdomain"><device-group>' . $groups . '</device-group></entry></devices>'
    . '<readonly><devices><entry name="localhost.localdomain"><device-group>' . $readonly . '</device-group></entry></devices></readonly></config>' );

$run = function( string $dg, string $action, bool $json = FALSE ) use ( $here, $tmp ) {
    return (string)shell_exec( 'cd ' . escapeshellarg( $tmp ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $here . '/../utils/pan-os-php.php' )
        . ' type=device in=panorama.xml devicetype=devicegroup ' . escapeshellarg( 'filter=(name eq ' . $dg . ')' ) . ' actions=' . escapeshellarg( $action )
        . ( $json ? ' shadow-json 2>/dev/null' : ' 2>&1' ) );
};
$serialsOf = function( string $out ) {
    preg_match_all( '/^\s*- (\d{12})\s/m', $out, $m );
    return $m[1];
};

// IDMZ: its own firewall and those of EMEA and NAM, sorted by hierarchy - not the one of OTHER
$out = $run( 'IDMZ', 'display-devicegroup-firewalls:idmz.html' );
eq( array( strpos( $out, '** ERROR **' ), preg_match( '/Fatal|Uncaught/', $out ) ), array( FALSE, 0 ), 'IDMZ: runs without error' );
eq( $serialsOf( $out ), array( '001100000010', '001100000011', '001100000012', '001100000013' ), 'IDMZ: own firewall + all of the child device groups, sorted by hierarchy' );
eq( strpos( $out, '[shared > IDMZ > EMEA]' ) !== FALSE, TRUE, 'IDMZ: the hierarchy path of each firewall' );

$html = (string)@file_get_contents( $tmp . '/idmz.html' );
preg_match_all( '/<td[^>]*>(\d{12})<\/td>/', $html, $m );
eq( $m[1], array( '001100000010', '001100000011', '001100000012', '001100000013' ), 'HTML table: one row per firewall' );
eq( array( substr_count( $html, '<td>shared &gt; IDMZ &gt; NAM</td>' ), strpos( $html, '001100000099' ) ), array( 1, FALSE ), 'HTML table: hierarchy column, nothing of another branch' );

// a leaf device group; another branch
eq( $serialsOf( $run( 'EMEA', 'display-devicegroup-firewalls' ) ), array( '001100000011', '001100000012' ), 'EMEA: only its firewalls' );
eq( $serialsOf( $run( 'OTHER', 'display-devicegroup-firewalls' ) ), array( '001100000099' ), 'OTHER: only its firewall' );

// JSON (shadow-json): the rows per selected device group
$j = json_decode( $run( 'IDMZ', 'display-devicegroup-firewalls', TRUE ), TRUE );
$rows = $j['PanoramaConf'][0]['sub']['object']['IDMZ']['firewalls'] ?? array();
eq( array( count( $rows ), $rows[1]['devicegroup'] ?? null, $rows[1]['hostname'] ?? null, $rows[1]['vsys'] ?? null ), array( 4, 'EMEA', '-', 'vsys1' ),
    'JSON: rows with device group, hostname "-" without connector, vsys' );

foreach( glob( $tmp . '/*' ) as $f )
    @unlink( $f );
@rmdir( $tmp );
print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    print "FAIL " . $f . "\n";
exit( count( $failed ) ? 1 : 0 );
