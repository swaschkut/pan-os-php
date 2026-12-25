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
 * Reading a Strata Cloud Manager export (in=scm-export://), synthetic tenant:
 *  - type=zone lists the zone variables of the rules of a snippet, with their value (it loaded neither rules nor variables)
 *  - a service keeps a timeout that is set, also 3600 (the default of TCP only; on a UDP service it was lost), a half-close
 *    timeout of 120 and a time-wait timeout of 15 - in the display, in the rule report and in the XML that is written
 *  - the rule report (exportToExcel with ResolveAddressSummary / ResolveServiceSummary) shows the value of a variable in
 *    ..._resolved_value and ..._resolved_nested_value, in the words of actions=display
 *
 *   php tests/test_scm_rule_report_followup.php
 */
$repo = dirname( __DIR__ );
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
$dir = sys_get_temp_dir() . '/scmfollowup-' . getmypid();
$export = $dir . '/exp';
mkdir( $dir . '/m', 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$run = function( string ...$args ) use ( $repo, $dir ): array {
    $o = array();
    exec( 'cd ' . escapeshellarg( $dir . '/m' ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . implode( ' ', array_map( 'escapeshellarg', $args ) ) . ' 2>&1', $o, $rc );
    return array( $rc, implode( "\n", $o ) );
};
$w = function( string $rel, array $data, bool $container = TRUE ) use ( $export ) {
    $p = $export . '/config/' . $rel . '.json';
    if( !is_dir( dirname( $p ) ) )
        mkdir( dirname( $p ), 0700, TRUE );
    file_put_contents( $p, json_encode( $container ? array( 'container' => basename( dirname( $p ) ), 'data' => $data ) : array( 'data' => $data ) ) );
};
mkdir( $export, 0700, TRUE );
file_put_contents( $export . '/manifest.json', json_encode( array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) ) );
$w( '01_folders', array(
    array( 'id' => 'f-all', 'name' => 'All', 'parent' => '', 'type' => 'container' ),
    array( 'id' => 'f-1', 'name' => 'F1', 'parent' => 'All', 'type' => 'container', 'snippets' => array( 'S' ) ),
    array( 'id' => 'd-a', 'name' => '001122334401', 'parent' => 'F1', 'type' => 'on-prem', 'serial_number' => '001122334401' ),
    array( 'id' => 'd-b', 'name' => '001122334402', 'parent' => 'F1', 'type' => 'on-prem', 'serial_number' => '001122334402' ),
), FALSE );
$w( '02_snippets', array( array( 'id' => 's-1', 'name' => 'S' ) ), FALSE );
$w( '03_devices', array(), FALSE );
$w( 'folders/All/10_variables', array(
    array( 'id' => 'v1', 'name' => '$z', 'type' => 'zone', 'value' => 'trust', 'folder' => 'All' ),
    array( 'id' => 'v2', 'name' => '$h', 'type' => 'ip-netmask', 'value' => '192.0.2.1', 'folder' => 'All' ),
    array( 'id' => 'v3', 'name' => '$one', 'type' => 'ip-netmask', 'value' => '198.51.100.7', 'folder' => 'All' ),
) );
$w( 'devices/001122334402/10_variables', array(
    array( 'id' => 'v4', 'name' => '$z', 'type' => 'zone', 'value' => 'dmz', 'device' => '001122334402' ),
    array( 'id' => 'v5', 'name' => '$h', 'type' => 'ip-netmask', 'value' => '192.0.2.9', 'device' => '001122334402' ),
) );
$zone = function( $name, $key, $place ) { return array( 'id' => 'z-' . $name . $place, 'name' => $name, $key => $place, 'network' => array( 'layer3' => array() ) ); };
$w( 'folders/F1/17_zones', array( $zone( 'trust', 'folder', 'F1' ) ) );
$w( 'devices/001122334402/17_zones', array( $zone( 'dmz', 'device', '001122334402' ) ) );
$svc = function( $name, $prot, $port, $override ) { return array( 'id' => 's-' . $name, 'name' => $name, 'folder' => 'All', 'protocol' => array( $prot => array( 'port' => $port ) + ( $override ? array( 'override' => $override ) : array() ) ) ); };
$w( 'folders/All/23_services', array(
    $svc( 'udp-3600', 'udp', '4455', array( 'timeout' => 3600 ) ),
    $svc( 'udp-900', 'udp', '4456', array( 'timeout' => 900 ) ),
    $svc( 'tcp-3600', 'tcp', '4457', array( 'timeout' => 3600, 'halfclose_timeout' => 120, 'timewait_timeout' => 15 ) ),
    $svc( 'tcp-plain', 'tcp', '4458', null ),
) );
$rule = function( $n, $from, $dst, $svc ) { return array( 'id' => 'r-' . $n, 'name' => $n, 'snippet' => 'S', 'from' => array( $from ), 'to' => array( 'any' ), 'source' => array( 'any' ),
    'destination' => $dst, 'service' => $svc, 'application' => array( 'any' ), 'category' => array( 'any' ), 'source_user' => array( 'any' ), 'action' => 'allow' ); };
$w( 'snippets/S/60_security-rules-pre', array(
    $rule( 'r-var', '$z', array( '$h', '$one', '$nowhere' ), array( 'udp-3600' ) ),
    $rule( 'r-tcp', '$nozone', array( 'any' ), array( 'tcp-3600', 'tcp-plain', 'udp-900' ) ),
) );
$in = 'in=scm-export://' . $export;

// 1. type=zone: the zone variables of the rules of the snippet
list( $rc, $out ) = $run( 'type=zone', $in, 'location=any', 'actions=display', 'filter=(object is.variable)' );
eq( array( $rc, preg_match( "/Zone '\\\$z'   \\( type: variable = differs per firewall: trust \\(from All\\), dmz \\(from 001122334402\\) \\)/", $out ),
    preg_match( "/Zone '\\\$nozone'   \\( type: variable = UNDEFINED \\)/", $out ), preg_match( "/Snippet:S \\/ ZoneStore:zoneStore' that holds 2 objects/", $out ) ), array( 0, 1, 1, 1 ),
    'type=zone in=scm-export://: the zone variables of the rules of a snippet, each with its value' );
list( $rc, $out ) = $run( 'type=zone', $in, 'location=any', 'actions=display', 'filter=!(object is.variable)' );
preg_match_all( "/\\* Zone '([^']+)'/", $out, $zm );
sort( $zm[1] );
eq( array( $rc, $zm[1] ), array( 0, array( 'dmz', 'trust', 'trust', 'untrust' ) ), 'type=zone: the zones themselves are listed as before (the folder, the firewall, trust / untrust of Prisma Access)' );

// 2. a timeout that is set is kept
list( $rc, $out ) = $run( 'type=service', $in, 'location=All', 'actions=display', 'out=' . $dir . '/out.xml' );
$xml = (string)@file_get_contents( $dir . '/out.xml' );
$entry = function( string $name ) use ( $xml ): string {
    return preg_match( '#<entry name="' . preg_quote( $name, '#' ) . '"[^>]*>(.*?)</entry>#s', $xml, $m ) ? preg_replace( '/\s+/', '', $m[1] ) : '';
};
eq( array( preg_match( "/Service 'udp-3600' +value: 'udp\\/4455' +timeout: '3600'/", $out ), preg_match( "/Service 'udp-900' +value: 'udp\\/4456' +timeout: '900'/", $out ),
    preg_match( "/Service 'tcp-3600' +value: 'tcp\\/4457' +timeout: '3600'/", $out ), preg_match( "/Service 'tcp-plain' +value: 'tcp\\/4458'\\s*$/m", $out ) ), array( 1, 1, 1, 1 ),
    'a service keeps the timeout of the tenant, also 3600 (UDP and TCP); a service without one has none' );
eq( array( $entry( 'udp-3600' ), $entry( 'tcp-3600' ), strpos( $entry( 'tcp-plain' ), '<yes>' ) ),
    array( '<protocol><udp><port>4455</port><override><yes><timeout>3600</timeout></yes></override></udp></protocol>',
        '<protocol><tcp><port>4457</port><override><yes><timeout>3600</timeout><halfclose-timeout>120</halfclose-timeout><timewait-timeout>15</timewait-timeout></yes></override></tcp></protocol>', FALSE ),
    'the XML that is written: <override><yes> with every timeout of the tenant (before: <no/> for 3600 / 120 / 15)' );

// timeout-set on a file: the value that is asked for is written, also the default of the protocol
file_put_contents( $dir . '/fw.xml', '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><network/><vsys><entry name="vsys1">'
    . '<service><entry name="u"><protocol><udp><port>53</port></udp></protocol></entry><entry name="t"><protocol><tcp><port>80</port><override><yes><timeout>900</timeout></yes></override></tcp></protocol></entry></service>'
    . '</entry></vsys></entry></devices></config>' );
list( $rc, $out ) = $run( 'type=service', 'in=' . $dir . '/fw.xml', 'out=' . $dir . '/fw-out.xml', 'location=any', 'actions=timeout-set:3600' );
$fw = preg_replace( '/\s+/', '', (string)@file_get_contents( $dir . '/fw-out.xml' ) );
eq( array( $rc, substr_count( $fw, '<override><yes><timeout>3600</timeout></yes></override>' ), strpos( $fw, '<no/>' ) ), array( 0, 2, FALSE ),
    'actions=timeout-set:3600 writes 3600 on a UDP and on a TCP service (before: the override was removed)' );

// 3. the rule report: the value of a variable
list( $rc, $out ) = $run( 'type=rule', $in, 'location=any', 'actions=exportToExcel:r.html,ResolveAddressSummary|ResolveServiceSummary' );
$d = new DOMDocument();
libxml_use_internal_errors( TRUE );
$d->loadHTML( is_file( $dir . '/m/r.html' ) ? preg_replace( '#<br\s*/?>#', '|', (string)file_get_contents( $dir . '/m/r.html' ) ) : '<p></p>' );
$x = new DOMXPath( $d );
$head = array_map( function( $n ) { return trim( $n->textContent ); }, iterator_to_array( $x->query( '(//table)[1]//th' ) ) );
$rows = array();
foreach( $x->query( '(//table)[1]//tr[td]' ) as $tr )
{
    $td = array_map( function( $n ) { return trim( $n->textContent ); }, iterator_to_array( $x->query( 'td', $tr ) ) );
    if( count( $td ) === count( $head ) )
        $rows[array_combine( $head, $td )['name']] = array_combine( $head, $td );
}
$r = $rows['r-var'] ?? array();
$want = 'differs per firewall: 192.0.2.1 (from All), 192.0.2.9 (from 001122334402)|198.51.100.7 (from All)|UNDEFINED';
eq( array( $rc, $r['dst'] ?? null, $r['dst_resolved_value'] ?? null, $r['dst_resolved_nested_value'] ?? null ), array( 0, '$h|$one|$nowhere', $want, $want ),
    'rule report: dst_resolved_value and dst_resolved_nested_value show the value of each variable, line for line beside dst' );
eq( array( $r['dst_resolved_nested_name'] ?? null, substr_count( $r['dst_resolved_nested_value'] ?? '', '|' ) ), array( '$h|$one|$nowhere', 2 ), 'rule report: as many lines as names' );
eq( array( $r['service_resolved_sum'] ?? null, $rows['r-tcp']['service_resolved_sum'] ?? null ), array( 'udp/4455 timeout:3600', 'tcp/4457-4458 timeout:3600 halfclose-timeout:120 timewait-timeout:15(tcp/4457)|udp/4456 timeout:900' ),
    'rule report: the timeouts of a service behind its port in service_resolved_sum, also 3600 on a UDP service (4457 and 4458 are one range: the port of the service is named)' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
