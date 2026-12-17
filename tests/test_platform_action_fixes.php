<?php
/**
 * found by tests/test_actions_platforms.php / tests/test_filters_platforms.php on the synthetic Panorama / firewall /
 * SCM configurations ( tests/platform_test_configs.php ):
 * - rule copy into a device group with two levels below it: the search for a free rule name never ended
 * - rule dst-calculate-by-zones with an address group: "Undefined property: AddressGroup::$_ip4Map"
 * - rule service-add on a NAT rule: "parentCentralStore on null" - skipped
 * - device system-mgt-config_users without local users: "childNodes on false"
 * - address addtogroup on a vsys object: the run ended - skipped
 * - filter device name is.child.of on SCM folders
 *
 *   php tests/test_platform_action_fixes.php
 */
$repo = dirname( __DIR__ );
require_once __DIR__ . '/platform_test_configs.php';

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

$tmp = sys_get_temp_dir() . '/pan-os-php-platform-action-fixes-' . getmypid();
mkdir( $tmp, 0700, TRUE );
register_shutdown_function( function() use ( $tmp ) { exec( 'rm -rf ' . escapeshellarg( $tmp ) ); } );
$configs = platformTestConfigs( $tmp );

/** one CLI run ( stopped after 60 seconds ): PHP error yes / no, output, written XML */
$run = function( $platform, $args, $in = null ) use ( $repo, $configs, $tmp ) {
    $out = $tmp . '/out-' . md5( $platform . $args . $in ) . '.xml';
    $cli = 'timeout 60 ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' '
        . escapeshellarg( 'in=' . ( $in ?? $configs[$platform]['in'] ) ) . ' ' . escapeshellarg( 'out=' . $out ) . ' ' . $args . ' 2>&1; echo "EXIT=$?"';
    $output = (string)shell_exec( $cli );
    preg_match( '/EXIT=(\d+)\s*$/', $output, $m );
    return array( 'exit' => (int)( $m[1] ?? -1 ), 'php' => (bool)preg_match( '/Fatal error|Uncaught|Died on user notice|^(PHP )?(Warning|Deprecated|Notice):/m', $output ),
        'output' => $output, 'xml' => is_file( $out ) ? (string)file_get_contents( $out ) : '' );
};

$r = $run( 'panorama', "type=rule location=DG-OBJ 'filter=(name eq r-obj-1)' 'actions=copy:DG-TOP,pre'" );
eq( array( $r['exit'], $r['php'], preg_match( '/<entry name="r-obj-1\d+"/', $r['xml'] ) ), array( 0, FALSE, 1 ),
    'Panorama rule copy into DG-TOP ( two levels below ): ends, the copy has a free name' );

$r = $run( 'firewall', "type=rule location=any 'filter=(name eq r-pre-1)' 'actions=dst-calculate-by-zones:append'" );
eq( $r['php'], FALSE, 'firewall rule dst-calculate-by-zones with an address group: no PHP error' );

$r = $run( 'panorama', "type=rule ruletype=nat location=any 'actions=service-add:svc-tcp'" );
eq( array( $r['php'], strpos( $r['output'], 'services are not supported' ) !== FALSE ), array( FALSE, TRUE ), 'NAT rule service-add: skipped' );

$r = $run( 'panorama', "type=device location=any 'actions=system-mgt-config_users'" );
eq( $r['php'], FALSE, 'device system-mgt-config_users without users: no PHP error' );

$r = $run( 'firewall', "type=address location=any 'filter=(name eq h-1)' 'actions=addtogroup:ag-1,shared'" );
eq( array( $r['exit'], $r['php'], strpos( $r['output'], 'is not a location below' ) !== FALSE ), array( 0, FALSE, TRUE ), 'firewall addtogroup to shared: skipped, the run goes on' );

$r = $run( 'scm', "type=device location=any 'filter=(name is.child.of ngfw-shared)' actions=display" );
preg_match_all( "/object '([^']+)'/", $r['output'], $m );
eq( array( $r['php'], $m[1] ), array( FALSE, array( 'ngfw-shared', 'OBJ', 'RULES' ) ), 'SCM device filter name is.child.of ngfw-shared: the folder and the folders below' );

$r = $run( 'scm', "type=service location=any 'filter=(location regex /predefined/)' actions=display" );
eq( array( $r['exit'], $r['php'] ), array( 0, FALSE ), 'SCM location filter on the predefined services: no error' );

// service-add / tag-add / … with location=any: a rule that can not see the object ( the object is in a device group
// below the rule ) is skipped, the other rules get it; a name that exists nowhere ends the run
$withTopRule = $tmp . '/top-rule.xml';
file_put_contents( $withTopRule, $run( 'panorama', "type=rule location=DG-OBJ 'filter=(name eq r-obj-1)' 'actions=copy:DG-TOP,pre'" )['xml'] );
$r = $run( 'panorama', "type=rule ruletype=security location=any 'actions=service-add:svc-tcp'", $withTopRule );
preg_match_all( '#<entry name="(r-[a-z0-9-]+)">.*?</entry>#s', $r['xml'], $rules );
$withSvc = array();
foreach( $rules[0] as $i => $xml )
    if( strpos( $xml, '<member>svc-tcp</member>' ) !== FALSE )
        $withSvc[] = $rules[1][$i];
eq( array( $r['exit'], $r['php'], strpos( $r['output'], "service 'svc-tcp' is not visible from location 'DG-TOP' ( it is in: DG-OBJ )" ) !== FALSE, in_array( 'r-obj-1', $withSvc, TRUE ),
    in_array( 'r-obj-11', $withSvc, TRUE ) ), array( 0, FALSE, TRUE, TRUE, FALSE ),
    'rule service-add with location=any: the rule in DG-TOP ( service not visible there ) skipped, the rules below get the service' );
$r = $run( 'panorama', "type=rule ruletype=security location=any 'actions=tag-add:no-such-tag'" );
eq( array( $r['exit'] !== 0, strpos( $r['output'], "tag named 'no-such-tag' not found" ) !== FALSE ), array( TRUE, TRUE ), 'rule tag-add of a tag that exists nowhere: the run ends' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
