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
 * Every variable of a Strata Cloud Manager tenant is resolved in the reports, synthetic tenant:
 *  - an address object whose value is a variable shows "$name = " and the value the variable gets - in actions=display,
 *    in the address report (value, nested members ip resolution) and in the rule report (..._resolved_value,
 *    ..._resolved_nested_value)
 *  - src_resolved_sum / dst_resolved_sum and "ip resolution" hold the addresses of every value a variable gets (the rule
 *    matches each of them on the firewall that takes it); a variable without a value is listed by name
 *  - the placeholder of a variable has the type "variable" and its value in the address report
 *
 *   php tests/test_variables_resolved_in_reports.php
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
$dir = sys_get_temp_dir() . '/varsresolved-' . getmypid();
$export = $dir . '/exp';
mkdir( $dir . '/m', 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$run = function( string ...$args ) use ( $repo, $dir ): array {
    $o = array();
    exec( 'cd ' . escapeshellarg( $dir . '/m' ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . implode( ' ', array_map( 'escapeshellarg', $args ) ) . ' 2>&1', $o, $rc );
    return array( $rc, implode( "\n", $o ) );
};
/** name => column => lines of the cell joined by "|" */
$table = function( string $file ) use ( $dir ): array {
    $d = new DOMDocument();
    libxml_use_internal_errors( TRUE );
    $d->loadHTML( is_file( $dir . '/m/' . $file ) ? preg_replace( '#<br\s*/?>#', '|', (string)file_get_contents( $dir . '/m/' . $file ) ) : '<p></p>' );
    $x = new DOMXPath( $d );
    $head = array_map( function( $n ) { return trim( $n->textContent ); }, iterator_to_array( $x->query( '(//table)[1]//th' ) ) );
    $out = array( '#columns' => $head );
    foreach( $x->query( '(//table)[1]//tr[td]' ) as $tr )
    {
        $td = array_map( function( $n ) { return trim( $n->textContent ); }, iterator_to_array( $x->query( 'td', $tr ) ) );
        if( count( $td ) !== count( $head ) )
            continue;
        $row = array_combine( $head, $td );
        $out[$row['name'] . ( isset( $out[$row['name']] ) ? ' @' . ( $row['location'] ?? '' ) : '' )] = $row;
    }
    return $out;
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

$w( 'folders/All/20_addresses', array(
    array( 'id' => 'a1', 'name' => 'h-var', 'folder' => 'All', 'ip_netmask' => '$one' ),
    array( 'id' => 'a2', 'name' => 'h-fix', 'folder' => 'All', 'ip_netmask' => '10.5.5.5/32' ),
    array( 'id' => 'a3', 'name' => 'h-undef', 'folder' => 'All', 'ip_netmask' => '$gone' ),
) );
$w( 'folders/All/21_address-groups', array( array( 'id' => 'g1', 'name' => 'g-var', 'folder' => 'All', 'static' => array( 'h-var', 'h-fix' ) ) ) );
$w( 'snippets/S/60_security-rules-pre', array(
    $rule( 'r-var', '$z', array( '$h', '$one', '$nowhere' ), array( 'udp-3600' ) ),
    $rule( 'r-obj', 'any', array( 'g-var', 'h-var', '$h', 'h-undef' ), array( 'any' ) ),
    $rule( 'r-fix', 'any', array( 'h-fix' ), array( 'any' ) ),
    $rule( 'r-svc', 'any', array( 'any' ), array( '$p', 'udp-900', '$noport' ) ),
) );
$w( 'folders/F1/10_variables', array( array( 'id' => 'vp', 'name' => '$p', 'type' => 'port', 'value' => '8443', 'folder' => 'F1' ) ) );
$in = 'in=scm-export://' . $export;
$one = '$one = 198.51.100.7 (from All)';
$h = 'differs per firewall: 192.0.2.1 (from All), 192.0.2.9 (from 001122334402)';

list( $rc, $out ) = $run( 'type=address', $in, 'location=any', 'actions=display' );
eq( array( $rc, preg_match( "/Address 'h-var'  type: 'ip-netmask'  value: '" . preg_quote( $one, '/' ) . "'/", $out ), preg_match( "/Address 'h-undef'  type: 'ip-netmask'  value: '\\\$gone = UNDEFINED'/", $out ),
    preg_match( "/Address 'h-fix'  type: 'ip-netmask'  value: '10\\.5\\.5\\.5\\/32'/", $out ), preg_match( "/PHP (Fatal|Warning|Deprecated|Notice)/", $out ) ), array( 0, 1, 1, 1, 0 ),
    'display: an address object whose value is a variable names the variable and the value it gets; any other object as before' );

list( $rc, $out ) = $run( 'type=rule', $in, 'location=any', 'actions=exportToExcel:r.html,ResolveAddressSummary|ResolveGroupPath' );
$r = $table( 'r.html' );
$o = $r['r-obj'] ?? array();
eq( array( $rc, $o['dst'] ?? null, $o['dst_resolved_type'] ?? null, $o['dst_resolved_value'] ?? null ), array( 0, 'g-var|h-var|$h|h-undef', 'group-static|ip-netmask|variable|ip-netmask', 'group|' . $one . '|' . $h . '|$gone = UNDEFINED' ),
    'rule report: dst_resolved_value - the object with a variable, the variable itself, an undefined one' );
eq( array( $o['dst_resolved_nested_name'] ?? null, $o['dst_resolved_nested_value'] ?? null ), array( 'h-var|h-fix|h-var|$h|h-undef', $one . '|10.5.5.5/32|' . $one . '|' . $h . '|$gone = UNDEFINED' ),
    'rule report: dst_resolved_nested_value - also for the member of a group, line for line beside the names' );
eq( array( $o['dst_resolved_sum'] ?? null, $r['r-var']['dst_resolved_sum'] ?? null, $r['r-fix']['dst_resolved_sum'] ?? null ), array( '10.5.5.5|192.0.2.1|192.0.2.9|198.51.100.7|h-undef', '192.0.2.1|192.0.2.9|198.51.100.7|$nowhere', '10.5.5.5' ),
    'rule report: dst_resolved_sum holds the addresses of every value of a variable; a variable without a value by its name; a rule without variables as before' );

list( $rc, $out ) = $run( 'type=address', $in, 'location=any', 'actions=exportToExcel:a.html,ResolveIP|NestedMembers|ResolveGroupPath' );
$a = $table( 'a.html' );
eq( array( $rc, $a['h-var']['value'] ?? null, $a['h-var']['ip resolution'] ?? null, $a['h-undef']['value'] ?? null, $a['h-fix']['value'] ?? null, $a['h-fix']['ip resolution'] ?? null ),
    array( 0, $one, '198.51.100.7', '$gone = UNDEFINED', '10.5.5.5/32', '10.5.5.5' ), 'address report: value and ip resolution of an object with a variable; any other object as before' );
eq( array( $a['g-var']['member type'] ?? null, $a['g-var']['nested members'] ?? null, $a['g-var']['nested members ip resolution'] ?? null, $a['g-var']['ip resolution'] ?? null ),
    array( 'ip-netmask|ip-netmask', 'h-var|h-fix', $one . '|10.5.5.5/32', '10.5.5.5|198.51.100.7' ), 'address report: a group with such a member - its nested values and its ip resolution' );
eq( array( $a['$h']['type'] ?? null, $a['$h']['value'] ?? null, $a['$h']['ip resolution'] ?? null, $a['$nowhere']['type'] ?? null, $a['$nowhere']['value'] ?? null ),
    array( 'variable', $h, '192.0.2.1|192.0.2.9', 'variable', 'UNDEFINED' ), 'address report: the placeholder of a variable has the type variable and its value (before: tmp, empty)' );

// a service variable
$run( 'type=rule', $in, 'location=any', 'actions=exportToExcel:rs.html,ResolveServiceSummary' );
$run( 'type=service', $in, 'location=any', 'actions=exportToExcel:s.html' );
$rs = $table( 'rs.html' )['r-svc'] ?? array();
$s = $table( 's.html' );
eq( array( $rs['service'] ?? null, $rs['service_resolved_type'] ?? null, $rs['service_resolved_sum'] ?? null, $rs['service_resolved_nested_value'] ?? null ),
    array( '$p|udp-900|$noport', 'variable|service-udp|variable', 'udp/4456 timeout:900|$p = 8443 (from F1)|$noport = UNDEFINED', '8443 (from F1)|udp/4456|UNDEFINED' ),
    'rule report: a service variable in service_resolved_sum (before: left out) and in service_resolved_nested_value' );
eq( array( $s['$p']['type'] ?? null, $s['$p']['dport'] ?? null, $s['udp-900']['type'] ?? null, $s['udp-900']['dport'] ?? null ), array( 'variable', '8443 (from F1)', 'service-udp', '4456' ),
    'service report: the placeholder of a variable has the type variable and its value (before: unknown, empty)' );

// a zone variable in the zone report
$run( 'type=zone', $in, 'location=any', 'actions=exportToExcel:z.html' );
$z = $table( 'z.html' );
eq( array( $z['$z']['type'] ?? null, $z['$nozone']['type'] ?? ( $z['$z']['type'] ?? null ) !== null ), array( 'variable = differs per firewall: trust (from All), dmz (from 001122334402)', TRUE ),
    'zone report: a zone variable with the zone it gets (before: unknown)' );

// a firewall configuration has no variables of this kind: nothing changes there
file_put_contents( $dir . '/fw.xml', '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><network/><vsys><entry name="vsys1">'
    . '<address><entry name="h1"><ip-netmask>10.1.1.1/32</ip-netmask></entry><entry name="f1"><fqdn>www.example.com</fqdn></entry></address>'
    . '<address-group><entry name="g1"><static><member>h1</member><member>f1</member></static></entry></address-group>'
    . '<rulebase><security><rules><entry name="r1"><from><member>any</member></from><to><member>any</member></to><source><member>g1</member><member>no-object</member></source><destination><member>any</member></destination>'
    . '<source-user><member>any</member></source-user><category><member>any</member></category><application><member>any</member></application><service><member>any</member></service><action>allow</action></entry></rules></security></rulebase>'
    . '</entry></vsys></entry></devices></config>' );
$run( 'type=rule', 'in=../fw.xml', 'location=any', 'actions=exportToExcel:fr.html,ResolveAddressSummary' );
$run( 'type=address', 'in=../fw.xml', 'location=any', 'actions=exportToExcel:fa.html,ResolveIP|NestedMembers' );
$fr = $table( 'fr.html' );
$fa = $table( 'fa.html' );
eq( array( $fr['r1']['src_resolved_value'] ?? null, $fr['r1']['src_resolved_sum'] ?? null, $fr['r1']['src_resolved_nested_value'] ?? null, $fa['g1']['ip resolution'] ?? null, $fa['g1']['nested members ip resolution'] ?? null,
    $fa['no-object']['type'] ?? null ), array( 'group|unresolved', '10.1.1.1|f1|no-object', '10.1.1.1/32|www.example.com|unresolved', '10.1.1.1|f1', '10.1.1.1/32|www.example.com', 'tmp' ),
    'a firewall configuration: the cells as before (a name no object has: tmp, unresolved - also in src_resolved_value, where its line was empty)' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
