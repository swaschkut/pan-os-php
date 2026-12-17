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
 * type=rule exportToExcel ResolveServiceSummary - column service_resolved_nested_value (RuleCallContext::
 * ServiceResolveValueNestedSummary; also the security policy export of the config viewer), synthetic configuration:
 *  - the summary looked each service up again by name in the store of the rule location; when that finds nothing
 *    (object not reachable from there) it ended in PHP Fatal error "Call to a member function dstPortMapping() on
 *    null" - now the object the rule itself references is used
 *  - unchanged: service of a parent device group, of shared, predefined service-https, group
 *  - ..._resolved_nested_value (service and address) has exactly one entry per ..._resolved_nested_name entry, never an
 *    empty one: a missing object is 'unresolved' - an empty line was dropped by the list cell (config viewer columns,
 *    Excel) and every later value stood next to the wrong name
 *   php tests/test_rule_export_service_summary.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';
PH::$args = array(); PH::$argv = array();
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

$rule = function( $name, $service ) {
    return '<entry name="' . $name . '"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source>'
        . '<destination><member>any</member></destination><service><member>' . $service . '</member></service>'
        . '<application><member>any</member></application><action>allow</action></entry>';
};
$xml = '<config version="11.1.0"><mgt-config><devices/></mgt-config>'
    . '<shared><service><entry name="svc-shared"><protocol><tcp><port>8443</port></tcp></protocol></entry></service></shared>'
    . '<devices><entry name="localhost.localdomain"><device-group>'
    . '<entry name="IDMZ"><service><entry name="svc-idmz"><protocol><tcp><port>1000</port></tcp></protocol></entry>'
    . '<entry name="svc-udp"><protocol><udp><port>53</port></udp></protocol></entry></service>'
    . '<service-group><entry name="grp-idmz"><members><member>svc-udp</member><member>svc-shared</member></members></entry></service-group></entry>'
    . '<entry name="EMEA"><pre-rulebase><security><rules>' . $rule( 'r-parent', 'svc-idmz' ) . $rule( 'r-shared', 'svc-shared' )
    . $rule( 'r-https', 'service-https' ) . $rule( 'r-group', 'grp-idmz' ) . $rule( 'r-missing', 'svc-gone' ) . '</rules></security></pre-rulebase></entry>'
    . '</device-group></entry></devices>'
    . '<readonly><devices><entry name="localhost.localdomain"><device-group><entry name="IDMZ"><id>11</id></entry>'
    . '<entry name="EMEA"><id>12</id><parent-dg>IDMZ</parent-dg></entry></device-group></entry></devices></readonly></config>';

$pan = new PanoramaConf();
$pan->load_from_xmlstring( $xml );
$emea = $pan->findDeviceGroup( 'EMEA' );
$context = ( new ReflectionClass( 'RuleCallContext' ) )->newInstanceWithoutConstructor();
$summary = function( string $name ) use ( $emea, $context ) {
    return $context->ServiceResolveValueNestedSummary( $emea->securityRules->find( $name ) );
};

eq( $summary( 'r-parent' ), array( 'tcp/1000' ), 'service of the parent device group' );
eq( $summary( 'r-shared' ), array( 'tcp/8443' ), 'service of shared' );
eq( $summary( 'r-https' ), array( 'tcp/443' ), 'predefined service-https' );
eq( $summary( 'r-group' ), array( 'udp/53', 'tcp/8443' ), 'group: one entry per member' );
eq( $summary( 'r-missing' ), array( 'unresolved' ), 'missing object: "unresolved" (one entry per name)' );

// the object of the rule cannot be found by name from the rule location any more (here: taken out of its store,
// the rule keeps its reference) - before: PHP fatal dstPortMapping() on null
$idmz = $pan->findDeviceGroup( 'IDMZ' );
$idmz->serviceStore->remove( $idmz->serviceStore->find( 'svc-idmz' ) );
$idmz->serviceStore->remove( $idmz->serviceStore->find( 'svc-udp' ) );
eq( $emea->serviceStore->find( 'svc-idmz' ), null, 'setup: name lookup from the rule location finds nothing' );
eq( $summary( 'r-parent' ), array( 'tcp/1000' ), 'not found by name: the object of the rule is used (no fatal)' );
eq( $summary( 'r-group' ), array( 'udp/53', 'tcp/8443' ), 'group member not found by name: the member object is used' );

// the export table (shadow-json "export-table", as the config viewer reads it): names and values line up
$dir = sys_get_temp_dir() . '/rulesvcsum-' . getmypid();
@mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$xml2 = str_replace( '<member>svc-shared</member></members></entry></service-group>',
    '<member>svc-gone2</member><member>svc-shared</member></members></entry></service-group>'
    . '<address><entry name="h-1"><ip-netmask>192.0.2.1/32</ip-netmask></entry></address>'
    . '<address-group><entry name="ag"><static><member>h-gone</member><member>h-1</member></static></entry></address-group>', $xml );
$xml2 = str_replace( $rule( 'r-group', 'grp-idmz' ), str_replace( '<source><member>any</member></source>', '<source><member>ag</member></source>', $rule( 'r-group', 'grp-idmz' ) ), $xml2 );
file_put_contents( $dir . '/p.xml', $xml2 );
$out = (string)shell_exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' )
    . " type=rule in=p.xml location=EMEA 'filter=(name eq r-group)' 'actions=exportToExcel:x.html,ResolveServiceSummary|ResolveAddressSummary' shadow-json 2>/dev/null" );
$t = json_decode( $out, TRUE )['export-table'] ?? array( 'columns' => array(), 'rows' => array( array() ) );
$col = function( $name ) use ( $t ) {
    $i = array_search( $name, $t['columns'], TRUE );
    return $i === FALSE ? null : (array)( $t['rows'][0][$i] ?? array() );
};
eq( array( $col( 'service_resolved_nested_name' ), $col( 'service_resolved_nested_value' ) ),
    array( array( 'svc-udp', 'svc-gone2', 'svc-shared' ), array( 'udp/53', 'unresolved', 'tcp/8443' ) ), 'export table: service names and values line up' );
eq( array( $col( 'src_resolved_nested_name' ), $col( 'src_resolved_nested_value' ) ),
    array( array( 'h-gone', 'h-1' ), array( 'unresolved', '192.0.2.1/32' ) ), 'export table: address names and values line up' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
