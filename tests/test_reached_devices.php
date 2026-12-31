<?php
/**
 * ISC License
 *
 * Copyright (c) 2024, Sven Waschkut - pan-os-php@waschkut.net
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
 * What a rule reaches ( ReachedDevices ): the firewalls / Prisma Access deployments a folder, a snippet or a device
 * group pushes its configuration to.
 *  - type=device: filters (folder is.unused), (snippet is.unused)                         [ SCM / Prisma Access ]
 *  - type=rule:   filter (location is.unused)                                             [ SCM and Panorama ]
 *  - type=rule actions=exportToExcel:…,ReachedDevices: columns reached_devices / reached_devices_count
 *  - type=rule on SCM reads the decryption rules ( ruletype=decryption / any ): filter and column cover them
 *
 * Synthetic SCM tenant:
 *   All
 *     Prisma Access ( the cloud devices of every tenant )
 *     ngfw-shared
 *       F1  ( snippet S )          firewall 001122334455 ( snippet D )
 *         F1b                      firewall 001122334466
 *       F2  ( snippet E )          no firewall in it or below it
 *         F2b
 *   snippet U: attached to nothing
 * Synthetic Panorama: DG-A ( firewall 001122334455 ) > DG-A1 ( firewall 001122334466, vsys2 + vsys3 ),
 *   DG-B > DG-B1 without a firewall, rules with a target.
 *
 *   php tests/test_reached_devices.php
 */
$repo = dirname( __DIR__ );
set_include_path( $repo . PATH_SEPARATOR . get_include_path() );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';
require_once $repo . '/tests/platform_test_configs.php';
require_once $repo . '/tests/cli_test_runner.php';
PH::$args = array();
PH::$argv = array();

$checks = 0;
$failed = 0;
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok   " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
    {
        $failed++;
        echo "      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got ) . "\n";
    }
}
$dir = sys_get_temp_dir() . '/pan-os-php-reached-devices-' . getmypid();
mkdir( $dir, 0700, TRUE );

// ---- the SCM tenant
$rule = function( $id, $name, $where ) {
    return array( 'id' => $id, 'name' => $name ) + $where + array( 'from' => array( 'any' ), 'to' => array( 'any' ), 'source' => array( 'any' ), 'destination' => array( 'any' ),
        'service' => array( 'any' ), 'application' => array( 'any' ), 'category' => array( 'any' ), 'source_user' => array( 'any' ), 'action' => 'allow' );
};
$decryption = function( $id, $name, $where ) {
    return array( 'id' => $id, 'name' => $name ) + $where + array( 'from' => array( 'any' ), 'to' => array( 'any' ), 'source' => array( 'any' ), 'destination' => array( 'any' ),
        'service' => array( 'any' ), 'category' => array( 'any' ), 'source_user' => array( 'any' ), 'action' => 'no-decrypt' );
};
$setup = array(
    'folders' => array(
        array( 'id' => 'f-all', 'name' => 'All', 'parent' => '', 'type' => 'container' ),
        array( 'id' => 'f-ng', 'name' => 'ngfw-shared', 'parent' => 'All', 'type' => 'container' ),
        array( 'id' => 'f-1', 'name' => 'F1', 'parent' => 'ngfw-shared', 'type' => 'container', 'snippets' => array( 'S' ) ),
        array( 'id' => 'f-1b', 'name' => 'F1b', 'parent' => 'F1', 'type' => 'container' ),
        array( 'id' => 'f-2', 'name' => 'F2', 'parent' => 'ngfw-shared', 'type' => 'container', 'snippets' => array( 'E' ) ),
        array( 'id' => 'f-2b', 'name' => 'F2b', 'parent' => 'F2', 'type' => 'container' ),
        array( 'id' => 'd-1', 'name' => '001122334455', 'parent' => 'F1', 'type' => 'on-prem', 'serial_number' => '001122334455', 'display_name' => 'fw-east-1', 'snippets' => array( 'D' ) ),
        array( 'id' => 'd-2', 'name' => '001122334466', 'parent' => 'F1b', 'type' => 'on-prem', 'serial_number' => '001122334466' ),
    ),
    'snippets' => array( array( 'id' => 's-1', 'name' => 'S' ), array( 'id' => 's-2', 'name' => 'U' ), array( 'id' => 's-3', 'name' => 'D' ), array( 'id' => 's-4', 'name' => 'E' ) ),
);
$objects = array(
    'security-rules' => array(
        'folder:All' => array( $rule( 'r0', 'r-all', array( 'folder' => 'All' ) ) ),
        'folder:Prisma Access' => array( $rule( 'r1', 'r-pa', array( 'folder' => 'Prisma Access' ) ) ),
        'folder:F1' => array( $rule( 'r2', 'r-f1', array( 'folder' => 'F1' ) ) ),
        'folder:F1b' => array( $rule( 'r3', 'r-f1b', array( 'folder' => 'F1b' ) ) ),
        'folder:F2' => array( $rule( 'r4', 'r-f2', array( 'folder' => 'F2' ) ) ),
        'folder:F2b' => array( $rule( 'r5', 'r-f2b', array( 'folder' => 'F2b' ) ) ),
        'snippet:S' => array( $rule( 'r6', 'r-s', array( 'snippet' => 'S' ) ) ),
        'snippet:U' => array( $rule( 'r7', 'r-u', array( 'snippet' => 'U' ) ) ),
        'snippet:D' => array( $rule( 'r8', 'r-d', array( 'snippet' => 'D' ) ) ),
        'snippet:E' => array( $rule( 'r9', 'r-e', array( 'snippet' => 'E' ) ) ),
        'device:001122334455' => array( $rule( 'r10', 'r-dev', array( 'device' => '001122334455' ) ) ),
    ),
    'decryption-rules' => array(
        'folder:F1' => array( $decryption( 'd1', 'd-f1', array( 'folder' => 'F1' ) ) ),
        'folder:F2' => array( $decryption( 'd2', 'd-f2', array( 'folder' => 'F2' ) ) ),
    ),
);
class MockReachedDevicesConnector extends PanSCMAPIConnector
{
    public $setup;
    public $objects;
    public function getAccessToken() { $this->access_token = "mock"; }
    function curl_request_SCM( $url )
    {
        $p = parse_url( $url );
        parse_str( (string)( $p['query'] ?? '' ), $q );
        $type = basename( $p['path'] );
        if( strpos( $p['path'], '/config/setup/' ) !== FALSE )
            $data = $this->setup[$type] ?? array();
        else
        {
            $key = isset( $q['snippet'] ) ? 'snippet:' . $q['snippet'] : ( isset( $q['device'] ) ? 'device:' . $q['device'] : 'folder:' . ( $q['folder'] ?? '' ) );
            $data = $this->objects[$type][$key] ?? array();
        }
        return array( 'data' => $data, 'total' => count( $data ), 'limit' => 10000, 'offset' => 0 );
    }
}
$doc = new DOMDocument();
$doc->load( $repo . "/utils/develop/buckbeak_baseconfig.xml", XML_PARSE_BIG_LINES );
$pan = new BuckbeakConf();
$pan->load_from_domxml( $doc );
$c = new MockReachedDevicesConnector( "1234567890" );
$c->setup = $setup;
$c->objects = $objects;
$places = array_values( array_unique( array_merge( PanSCMAPIConnector::$folderArray, $c->getSnippetsavailable( $pan ), $c->getFolderavailable( $pan ) ) ) );
ob_start();
foreach( PanSCMAPIConnector::loadOrder( $pan, $places ) as $place )
{
    $sub = $pan->findContainer( $place ) ?? $pan->findSnippet( $place ) ?? $pan->findDeviceCloud( $place ) ?? $pan->findDeviceOnPrem( $place );
    if( $sub !== null )
        $c->loadSCMConfig( $place, $sub, 'rule' );
}
$scm = $dir . '/scm.xml';
$pan->save_to_file( $scm );
ob_end_clean();

// ---- the library
$names = function( $location ) { return ReachedDevices::names( ReachedDevices::ofLocation( $location ) ); };
$cloud = array( 'Mobile Users (not known)', 'Mobile Users Explicit Proxy (not known)', 'Remote Networks (not known)', 'Service Connections (not known)' );
eq( array( $names( $pan->findContainer( 'F1' ) ), $names( $pan->findContainer( 'F1b' ) ), $names( $pan->findContainer( 'F2' ) ), $names( $pan->findContainer( 'Prisma Access' ) ),
        $names( $pan->findContainer( 'All' ) ) ),
    array( array( '001122334455', '001122334466' ), array( '001122334466' ), array(), $cloud, array_merge( array( '001122334455', '001122334466' ), $cloud ) ),
    'a folder reaches the firewalls and Prisma Access deployments in it and below it; a deployment is "(not known)"' );
eq( array( $names( $pan->findSnippet( 'S' ) ), $names( $pan->findSnippet( 'D' ) ), $names( $pan->findSnippet( 'E' ) ), $names( $pan->findSnippet( 'U' ) ),
        array_keys( ReachedDevices::placesOfSnippet( $pan->findSnippet( 'D' ) ) ) ),
    array( array( '001122334455', '001122334466' ), array( '001122334455' ), array(), array(), array( '001122334455' ) ),
    'a snippet reaches what the folders / devices reach it is attached to: a folder with firewalls, one firewall, a folder without, nothing' );
eq( array( ReachedDevices::isUnused( $pan->findContainer( 'F2b' ) ), ReachedDevices::isUnused( $pan->findContainer( 'F1' ) ), ReachedDevices::isUnused( $pan->findDeviceOnPrem( '001122334455' ) ),
        ReachedDevices::isUnused( $pan->findDeviceCloud( 'Remote Networks' ) ), ReachedDevices::isUnused( null ) ),
    array( TRUE, FALSE, FALSE, FALSE, null ), 'isUnused(): a folder without a firewall below it; a Prisma Access deployment counts as used' );

/** one run of pan-os-php in $dir: array( PHP message / error of the run or '', the names of the objects that went through the action ) */
$run = function( string $arguments ) use ( $repo, $dir ) {
    $out = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $arguments . ' 2>&1 < /dev/null', $out );
    $text = implode( "\n", $out );
    $bad = '';
    if( preg_match( '/^(?:PHP )?(?:Fatal error|Warning|Deprecated|Notice): +(.*)$/m', $text, $m ) || preg_match( '/\*\* ?ERROR ?\*\* ?\*? ?(.*)/', $text, $m ) )
        $bad = $m[1];
    preg_match_all( "/^\s+- object '([^']+)'/m", $text, $m );
    sort( $m[1] );
    return array( $bad, $m[1] );
};
/** the exported table: rule name => array( column => cell, lines of a cell joined with " ; " ) */
$table = function( string $file ) {
    $html = is_file( $file ) ? file_get_contents( $file ) : '';
    preg_match_all( '#<tr[^>]*>(.*?)</tr>#s', $html, $tr );
    $head = null;
    $result = array();
    foreach( $tr[1] as $row )
    {
        preg_match_all( '#<t[hd][^>]*>(.*?)</t[hd]>#s', $row, $cells );
        $cells = array_map( function( $cell ) {
            return trim( html_entity_decode( strip_tags( preg_replace( '#<br\s*/?>#', ' ; ', $cell ) ), ENT_QUOTES | ENT_HTML5 ) );
        }, $cells[1] );
        if( $head === null )
        {
            $head = $cells;
            continue;
        }
        if( count( $cells ) == count( $head ) )
        {
            $line = array_combine( $head, $cells );
            $result[$line['name']] = $line;
        }
    }
    return $result;
};
$column = function( array $table, array $rules ) {
    $result = array();
    foreach( $rules as $name )
        $result[$name] = isset( $table[$name] ) ? $table[$name]['reached_devices'] . ' [' . $table[$name]['reached_devices_count'] . ']' : 'no such row';
    return $result;
};

// ---- SCM: type=device
eq( $run( 'type=device in=' . escapeshellarg( $scm ) . ' devicetype=container actions=display ' . escapeshellarg( 'filter=(folder is.unused)' ) ), array( '', array( 'F2', 'F2b' ) ),
    'type=device filter=(folder is.unused): the folders with no firewall and no Prisma Access deployment in them or below them' );
eq( $run( 'type=device in=' . escapeshellarg( $scm ) . ' devicetype=snippet actions=display ' . escapeshellarg( 'filter=(snippet is.unused)' ) ), array( '', array( 'E', 'U' ) ),
    'type=device filter=(snippet is.unused): attached to nothing, or only to a folder that is unused' );
eq( $run( 'type=device in=' . escapeshellarg( $scm ) . ' devicetype=any actions=display ' . escapeshellarg( 'filter=(folder is.unused) or (snippet is.unused)' ) ), array( '', array( 'E', 'F2', 'F2b', 'U' ) ),
    'type=device devicetype=any: both filters together; firewalls and Prisma Access deployments do not match' );

// ---- SCM: type=rule
eq( $run( 'type=rule in=' . escapeshellarg( $scm ) . ' location=any actions=display ' . escapeshellarg( 'filter=(location is.unused)' ) ), array( '', array( 'r-e', 'r-f2', 'r-f2b', 'r-u' ) ),
    'type=rule filter=(location is.unused): the rules of the unused folders and snippets' );
eq( $run( 'type=rule in=' . escapeshellarg( $scm ) . ' location=any ruletype=decryption actions=display ' . escapeshellarg( 'filter=(location is.unused)' ) ), array( '', array( 'd-f2' ) ),
    'type=rule ruletype=decryption: the decryption rules of an SCM configuration are read, the filter covers them' );
list( $bad ) = $run( 'type=rule in=' . escapeshellarg( $scm ) . ' location=any ruletype=any ' . escapeshellarg( 'actions=exportToExcel:scm.html,ReachedDevices' ) );
$t = $table( $dir . '/scm.html' );
eq( array( $bad, $column( $t, array( 'r-all', 'r-pa', 'r-f1', 'r-f1b', 'r-f2', 'r-s', 'r-d', 'r-u', 'r-e', 'r-dev', 'd-f1', 'd-f2' ) ) ),
    array( '', array(
        'r-all' => '001122334455 ; 001122334466 ; ' . implode( ' ; ', $cloud ) . ' [6]',
        'r-pa' => implode( ' ; ', $cloud ) . ' [4]',
        'r-f1' => '001122334455 ; 001122334466 [2]',
        'r-f1b' => '001122334466 [1]',
        'r-f2' => '--- [0]',
        'r-s' => '001122334455 ; 001122334466 [2]',
        'r-d' => '001122334455 [1]',
        'r-u' => '--- [0]',
        'r-e' => '--- [0]',
        'r-dev' => '001122334455 [1]',
        'd-f1' => '001122334455 ; 001122334466 [2]',
        'd-f2' => '--- [0]' ) ),
    'type=rule exportToExcel ReachedDevices on SCM: firewalls, Prisma Access "(not known)", --- for a rule that reaches nothing; decryption rules as well' );
eq( array( $t['r-all']['reached_devices_resolved'] ?? null, $t['r-f1']['reached_devices_resolved'] ?? null, $t['r-f2']['reached_devices_resolved'] ?? null ),
    array( 'fw-east-1 ; 001122334466 ; GlobalProtect (not known) ; ' . implode( ' ; ', array_slice( $cloud, 1 ) ), 'fw-east-1 ; 001122334466', '---' ),
    'reached_devices_resolved: line for line the host name ( without one: the serial number ), a deployment as the screen names it' );
list( $bad ) = $run( 'type=rule in=' . escapeshellarg( $scm ) . ' location=any ' . escapeshellarg( 'actions=exportToExcel:scm-plain.html' ) );
$t = $table( $dir . '/scm-plain.html' );
eq( array( $bad, isset( $t['r-f1'] ), isset( $t['r-f1']['reached_devices'] ), isset( $t['r-f1']['reached_devices_resolved'] ), isset( $t['r-f1']['reached_devices_count'] ) ), array( '', TRUE, FALSE, FALSE, FALSE ),
    'without the option the export has no such column' );

// ---- Panorama
$r = function( $name, $target = '' ) {
    return '<entry name="' . $name . '"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination>'
        . '<service><member>any</member></service><application><member>any</member></application><action>allow</action>' . $target . '</entry>';
};
$rb = function( $rules ) { return '<pre-rulebase><security><rules>' . $rules . '</rules></security></pre-rulebase>'; };
$panorama = $dir . '/panorama.xml';
file_put_contents( $panorama, '<config version="11.1.0"><mgt-config><devices><entry name="001122334455"/><entry name="001122334466"/><entry name="001122334477"/></devices></mgt-config>'
    . '<shared>' . $rb( $r( 'r-shared' ) ) . '</shared>'
    . '<devices><entry name="localhost.localdomain"><device-group>'
    . '<entry name="DG-A"><devices><entry name="001122334455"/></devices>' . $rb( $r( 'r-a' )
        . $r( 'r-a-target', '<target><devices><entry name="001122334466"><vsys><entry name="vsys3"/></vsys></entry></devices></target>' )
        . $r( 'r-a-negate', '<target><negate>yes</negate><devices><entry name="001122334455"/></devices></target>' )
        . $r( 'r-a-other', '<target><devices><entry name="001122334477"/></devices></target>' ) ) . '</entry>'
    . '<entry name="DG-A1"><devices><entry name="001122334466"><vsys><entry name="vsys2"/><entry name="vsys3"/></vsys></entry></devices>' . $rb( $r( 'r-a1' ) ) . '</entry>'
    . '<entry name="DG-B">' . $rb( $r( 'r-b' ) ) . '</entry>'
    . '<entry name="DG-B1">' . $rb( $r( 'r-b1' ) ) . '</entry>'
    . '</device-group></entry></devices>'
    . '<readonly><devices><entry name="localhost.localdomain"><device-group><entry name="DG-A"><id>11</id></entry><entry name="DG-A1"><id>12</id><parent-dg>DG-A</parent-dg></entry>'
    . '<entry name="DG-B"><id>13</id></entry><entry name="DG-B1"><id>14</id><parent-dg>DG-B</parent-dg></entry></device-group></entry></devices></readonly></config>' );
eq( $run( 'type=rule in=' . escapeshellarg( $panorama ) . ' location=any actions=display ' . escapeshellarg( 'filter=(location is.unused)' ) ), array( '', array( 'r-b', 'r-b1' ) ),
    'Panorama: filter=(location is.unused) - the rules of a device group with no firewall in it or below it' );
list( $bad ) = $run( 'type=rule in=' . escapeshellarg( $panorama ) . ' location=any ' . escapeshellarg( 'actions=exportToExcel:panorama.html,ReachedDevices' ) );
$t = $table( $dir . '/panorama.html' );
eq( array( $bad, $column( $t, array( 'r-shared', 'r-a', 'r-a1', 'r-a-target', 'r-a-negate', 'r-a-other', 'r-b', 'r-b1' ) ) ),
    array( '', array(
        'r-shared' => '001122334455 ; 001122334466/vsys2,vsys3 [2]',
        'r-a' => '001122334455 ; 001122334466/vsys2,vsys3 [2]',
        'r-a1' => '001122334466/vsys2,vsys3 [1]',
        'r-a-target' => '001122334466/vsys3 [1]',
        'r-a-negate' => '001122334466/vsys2,vsys3 [1]',
        'r-a-other' => '--- [0]',
        'r-b' => '--- [0]',
        'r-b1' => '--- [0]' ) ),
    'Panorama: ReachedDevices - the firewalls of the device group and below it ( vsys when not only vsys1 ), narrowed by the target of the rule, also negated' );

eq( isset( $t['r-a']['reached_devices_resolved'] ), FALSE, 'Panorama: no column reached_devices_resolved' );

// ---- a firewall: nothing is pushed from there
platformTestConfigs( $dir );
eq( $run( 'type=rule in=' . escapeshellarg( $dir . '/firewall.xml' ) . ' location=any actions=display ' . escapeshellarg( 'filter=(location is.unused)' ) ), array( '', array() ),
    'firewall: filter=(location is.unused) matches no rule' );
list( $bad ) = $run( 'type=rule in=' . escapeshellarg( $dir . '/firewall.xml' ) . ' location=any ' . escapeshellarg( 'actions=exportToExcel:firewall.html,ReachedDevices' ) );
$t = $table( $dir . '/firewall.html' );
$first = reset( $t );
eq( array( $bad, count( $t ) > 0, $first['reached_devices'] ?? null, $first['reached_devices_count'] ?? null ), array( '', TRUE, '', '' ),
    'firewall: the two columns are empty' );

cliTestRemoveFolder( $dir );
echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
