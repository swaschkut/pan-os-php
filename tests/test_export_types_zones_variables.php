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
 * Rule and group reports (exportToExcel / exportToHtml), synthetic configurations:
 *  - src_resolved_type / dst_resolved_type (ResolveAddressSummary), service_resolved_type (ResolveServiceSummary): line
 *    for line beside source / destination / service what each entry is, in the words of the "type" column of the address
 *    and service reports
 *  - "member type" of the group reports (ResolveGroupPath) in the same words
 *  - ResolveZoneSummary: from_resolved_value / to_resolved_value - the zone of each entry, for a zone variable the zone it
 *    gets and where from
 *  - type=variable actions=exportToExcel / exportToHtml: one row per definition
 * Without the options the report has the columns it had.
 *
 *   php tests/test_export_types_zones_variables.php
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
$dir = sys_get_temp_dir() . '/exporttypes-' . getmypid();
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

// --- a firewall: every kind of entry
$sec = function( string $name, array $src, array $dst, array $svc ): string {
    $m = function( array $l ) { return '<member>' . implode( '</member><member>', $l ) . '</member>'; };
    return '<entry name="' . $name . '"><from><member>trust</member></from><to><member>untrust</member><member>dmz</member></to><source>' . $m( $src ) . '</source><destination>' . $m( $dst ) . '</destination>'
        . '<source-user><member>any</member></source-user><category><member>any</member></category><application><member>any</member></application><service>' . $m( $svc ) . '</service><action>allow</action></entry>';
};
file_put_contents( $dir . '/fw.xml', '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><network/><vsys><entry name="vsys1">'
    . '<zone><entry name="trust"><network><layer3/></network></entry><entry name="untrust"><network><layer3/></network></entry><entry name="dmz"><network><layer3/></network></entry></zone>'
    . '<tag><entry name="t-web"/></tag>'
    . '<address><entry name="h-net"><ip-netmask>10.1.1.10/32</ip-netmask><tag><member>t-web</member></tag></entry><entry name="h-range"><ip-range>10.1.2.1-10.1.2.9</ip-range></entry>'
    . '<entry name="h-fqdn"><fqdn>www.example.com</fqdn></entry><entry name="h-wild"><ip-wildcard>10.20.1.0/0.0.248.255</ip-wildcard></entry></address>'
    . '<address-group><entry name="g-static"><static><member>h-net</member><member>h-range</member><member>g-dyn</member></static></entry><entry name="g-dyn"><dynamic><filter>\'t-web\'</filter></dynamic></entry></address-group>'
    . '<external-list><entry name="edl-ip"><type><ip><url>https://edl.example.com/list.txt</url><recurring><hourly/></recurring></ip></type></entry></external-list>'
    . '<service><entry name="s-tcp"><protocol><tcp><port>8080</port></tcp></protocol></entry><entry name="s-udp"><protocol><udp><port>53</port></udp></protocol></entry></service>'
    . '<service-group><entry name="sg"><members><member>s-tcp</member><member>s-udp</member></members></entry><entry name="sg-outer"><members><member>sg</member><member>s-udp</member></members></entry></service-group>'
    . '<rulebase><security><rules>'
    . $sec( 'r-addr', array( 'h-net', 'h-range', 'h-fqdn', 'h-wild' ), array( 'g-static', 'g-dyn', 'edl-ip', 'DE' ), array( 's-tcp', 's-udp', 'sg', 'service-http' ) )
    . $sec( 'r-inline', array( '10.9.9.9', '10.9.0.0/16', '10.9.1.1-10.9.1.5' ), array( 'no-such-object' ), array( 'no-such-service', 'service-https' ) )
    . $sec( 'r-any', array( 'any' ), array( 'any' ), array( 'application-default' ) )
    . $sec( 'r-anysvc', array( 'h-net' ), array( 'any' ), array( 'any' ) )
    . '</rules></security></rulebase></entry></vsys></entry></devices></config>' );

list( $rc, $out ) = $run( 'type=rule', 'in=../fw.xml', 'location=any', 'actions=exportToExcel:r.html,ResolveAddressSummary|ResolveServiceSummary|ResolveZoneSummary' );
$r = $table( 'r.html' );
eq( array( $rc, $r['r-addr']['src'] ?? null, $r['r-addr']['src_resolved_type'] ?? null ), array( 0, 'h-net|h-range|h-fqdn|h-wild', 'ip-netmask|ip-range|fqdn|ip-wildcard' ), 'src_resolved_type: the four kinds of address objects, line for line beside src' );
eq( array( $r['r-addr']['dst'] ?? null, $r['r-addr']['dst_resolved_type'] ?? null ), array( 'g-static|g-dyn|edl-ip|DE', 'group-static|group-dynamic|EDL|region' ), 'dst_resolved_type: static and dynamic group, external dynamic list, region' );
eq( array( $r['r-addr']['service'] ?? null, $r['r-addr']['service_resolved_type'] ?? null ), array( 's-tcp|s-udp|sg|service-http', 'service-tcp|service-udp|group|service-tcp' ), 'service_resolved_type: service objects, a service group, a predefined service' );
eq( array( $r['r-inline']['src_resolved_type'] ?? null, $r['r-inline']['dst_resolved_type'] ?? null, $r['r-inline']['service_resolved_type'] ?? null ), array( 'ip-netmask|ip-netmask|ip-range', 'tmp', 'unknown|service-tcp' ),
    'an address written into the rule by its form; a name no object has: tmp / unknown' );
eq( array( $r['r-any']['src_resolved_type'] ?? null, $r['r-any']['dst_resolved_type'] ?? null, $r['r-any']['service_resolved_type'] ?? null, $r['r-anysvc']['service_resolved_type'] ?? null ), array( '', '', '', '' ),
    'any and application-default: a keyword, no type' );
$bad = array();
foreach( $r as $name => $row )
    if( $name !== '#columns' )
        foreach( array( 'src', 'dst', 'service' ) as $c )
            if( ( $row[$c . '_resolved_type'] ?? '' ) !== '' && substr_count( $row[$c . '_resolved_type'], '|' ) !== substr_count( $row[$c], '|' ) )
                $bad[] = $name . ' ' . $c;
eq( $bad, array(), 'as many lines as the column beside it' );
eq( array( $r['r-addr']['from'] ?? null, $r['r-addr']['from_resolved_value'] ?? null, $r['r-addr']['to'] ?? null, $r['r-addr']['to_resolved_value'] ?? null ), array( 'trust', 'trust', 'untrust|dmz', 'untrust|dmz' ),
    'ResolveZoneSummary on a firewall: the zones themselves' );
$i = array_flip( $r['#columns'] );
eq( array( $i['from_resolved_value'] - $i['from'], $i['to_resolved_value'] - $i['to'], $i['src_resolved_type'] - $i['src'], $i['dst_resolved_type'] - $i['dst'], $i['service_resolved_type'] - $i['service'] ), array( 1, 1, 1, 1, 1 ),
    'each new column stands directly beside its column' );

// without the options: no new column
$run( 'type=rule', 'in=../fw.xml', 'location=any', 'actions=exportToExcel:r0.html' );
$run( 'type=rule', 'in=../fw.xml', 'location=any', 'actions=exportToExcel:r1.html,ResolveAddressSummary' );
$run( 'type=rule', 'in=../fw.xml', 'location=any', 'actions=exportToHtml:r2.html,ResolveServiceSummary' );
$new = array( 'from_resolved_value', 'to_resolved_value', 'src_resolved_type', 'dst_resolved_type', 'service_resolved_type' );
eq( array( array_values( array_intersect( $new, $table( 'r0.html' )['#columns'] ) ), array_values( array_intersect( $new, $table( 'r1.html' )['#columns'] ) ), array_values( array_intersect( $new, $table( 'r2.html' )['#columns'] ) ) ),
    array( array(), array( 'src_resolved_type', 'dst_resolved_type' ), array( 'service_resolved_type' ) ),
    'no option: the columns as before; the address types with ResolveAddressSummary, the service type with ResolveServiceSummary, the zones only with ResolveZoneSummary' );

// the group reports: member type in the same words
$run( 'type=address', 'in=../fw.xml', 'location=any', 'actions=exportToExcel:a.html,NestedMembers|ResolveGroupPath', 'filter=(object is.group)' );
$run( 'type=service', 'in=../fw.xml', 'location=any', 'actions=exportToExcel:s.html,NestedMembers|ResolveGroupPath', 'filter=(object is.group)' );
$a = $table( 'a.html' );
$s = $table( 's.html' );
eq( array( $a['g-static']['member type'] ?? null, $s['sg']['member type'] ?? null, $s['sg-outer']['member type'] ?? null ), array( 'ip-netmask|ip-range|group-dynamic', 'service-tcp|service-udp', 'group|service-udp' ),
    'member type of the address and service group reports: the same words as the rule report' );

// --- a Strata Cloud Manager tenant: variables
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

$in = 'in=scm-export://' . $export;
list( $rc, $out ) = $run( 'type=rule', $in, 'location=any', 'actions=exportToExcel:v.html,ResolveAddressSummary|ResolveServiceSummary|ResolveZoneSummary' );
$v = $table( 'v.html' );
eq( array( $rc, $v['r-var']['from'] ?? null, $v['r-var']['from_resolved_value'] ?? null, $v['r-tcp']['from_resolved_value'] ?? null, $v['r-var']['to_resolved_value'] ?? null ),
    array( 0, '$z', 'differs per firewall: trust (from All), dmz (from 001122334402)', 'UNDEFINED', 'any' ), 'ResolveZoneSummary: a zone variable with the zone it gets and where from; any stays any' );
eq( array( $v['r-var']['dst'] ?? null, $v['r-var']['dst_resolved_type'] ?? null, $v['r-var']['service_resolved_type'] ?? null ), array( '$h|$one|$nowhere', 'variable|variable|variable', 'service-udp' ), 'a variable has the type variable' );

list( $rc, $out ) = $run( 'type=variable', $in, 'location=any', 'actions=exportToExcel:vars.html' );
$d = new DOMDocument();
$d->loadHTML( is_file( $dir . '/m/vars.html' ) ? preg_replace( '#<br\s*/?>#', '|', (string)file_get_contents( $dir . '/m/vars.html' ) ) : '<p></p>' );
$x = new DOMXPath( $d );
$head = array_map( function( $n ) { return trim( $n->textContent ); }, iterator_to_array( $x->query( '(//table)[1]//th' ) ) );
$rows = array();
foreach( $x->query( '(//table)[1]//tr[td]' ) as $tr )
{
    $td = array_map( function( $n ) { return trim( $n->textContent ); }, iterator_to_array( $x->query( 'td', $tr ) ) );
    if( count( $td ) === count( $head ) )
    {
        $row = array_combine( $head, $td );
        $rows[$row['name'] . ' @' . $row['location']] = $row;
    }
}
eq( array( $rc, $head, count( $rows ) ), array( 0, array( 'ID', 'location', 'name', 'type', 'value', 'description', 'used', 'used by', 'value of the firewalls / deployments' ), 5 ),
    'type=variable actions=exportToExcel: one row per definition' );
$z = $rows['$z @001122334402'] ?? array();
eq( array( $z['type'] ?? null, $z['value'] ?? null, $z['used'] ?? null, $z['used by'] ?? null, $z['value of the firewalls / deployments'] ?? null ), array( 'zone', 'dmz', '1', "SecurityRule 'r-var' (from) [S]", '001122334402' ),
    'the row of a definition: type, value, what uses it, the firewalls that take the value' );
eq( array( $rows['$h @All']['value'] ?? null, strpos( $rows['$h @All']['value of the firewalls / deployments'] ?? '', '001122334401' ) !== FALSE, strpos( $rows['$h @All']['value of the firewalls / deployments'] ?? '', '001122334402' ) ),
    array( '192.0.2.1', TRUE, FALSE ), 'a definition of a folder: the firewall with a value of its own is not among its firewalls' );
list( $rc, $out ) = $run( 'type=variable', $in, 'location=any', 'actions=exportToHtml:vars2.html' );
eq( array( $rc, is_file( $dir . '/m/vars2.html' ) && strpos( (string)file_get_contents( $dir . '/m/vars2.html' ), '$one' ) !== FALSE ), array( 0, TRUE ), 'type=variable actions=exportToHtml writes the same report' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
