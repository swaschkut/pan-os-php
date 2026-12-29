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
 * The numbers and values of the address / rule reports, synthetic data:
 *  - a variable: only values a firewall / deployment takes - not what a folder without a firewall would give; a place no
 *    device gets shows the values of its folders
 *  - IPcount, the filters ip.count / src.ip.count / dst.ip.count: each address once when members overlap, the values of
 *    variables, an address written into a rule by its size; IPv6 exact and apart from IPv4
 *  - "any": IPv4 and IPv6 in src_resolved_sum / dst_resolved_sum
 *  - where used: the translated destination of a NAT rule as ".../dnathost"; the type of an address written into a rule
 *
 *   php tests/test_address_report_values.php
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
// All > PROD (snippet S) > DC1, DC2 (no firewall) and PX1, PX2 (one firewall each); All > EMPTY (snippet E, no firewall)
$w( '01_folders', array(
    array( 'id' => 'f-all', 'name' => 'All', 'parent' => '', 'type' => 'container' ),
    array( 'id' => 'f-p', 'name' => 'PROD', 'parent' => 'All', 'type' => 'container', 'snippets' => array( 'S' ) ),
    array( 'id' => 'f-d1', 'name' => 'DC1', 'parent' => 'PROD', 'type' => 'container' ),
    array( 'id' => 'f-x1', 'name' => 'PX1', 'parent' => 'PROD', 'type' => 'container' ),
    array( 'id' => 'f-x2', 'name' => 'PX2', 'parent' => 'PROD', 'type' => 'container' ),
    array( 'id' => 'f-e', 'name' => 'EMPTY', 'parent' => 'All', 'type' => 'container', 'snippets' => array( 'E' ) ),
    array( 'id' => 'd-a', 'name' => '001122334401', 'parent' => 'PX1', 'type' => 'on-prem', 'serial_number' => '001122334401' ),
    array( 'id' => 'd-b', 'name' => '001122334402', 'parent' => 'PX2', 'type' => 'on-prem', 'serial_number' => '001122334402' ),
), FALSE );
$w( '02_snippets', array( array( 'id' => 's-1', 'name' => 'S' ), array( 'id' => 's-2', 'name' => 'E' ) ), FALSE );
$w( '03_devices', array(), FALSE );
$var = function( $id, $name, $value, $folder ) { return array( 'id' => $id, 'name' => $name, 'type' => 'ip-netmask', 'value' => $value, 'folder' => $folder ); };
$w( 'folders/All/10_variables', array( $var( 'v1', '$lo', '192.0.2.101/32', 'All' ), $var( 'v2', '$dns', '192.0.2.53', 'All' ) ) );
$w( 'folders/DC1/10_variables', array( $var( 'v3', '$lo', '192.0.2.77', 'DC1' ), $var( 'v6', '$part', '192.0.2.78', 'DC1' ) ) );
$w( 'folders/PX1/10_variables', array( $var( 'v4', '$lo', '192.0.2.97/32', 'PX1' ) ) );
$w( 'folders/PX2/10_variables', array( $var( 'v5', '$lo', '192.0.2.225', 'PX2' ) ) );
$a = function( $name, $value ) { return array( 'id' => 'a-' . $name, 'name' => $name, 'folder' => 'All' ) + ( strpos( $value, '-' ) ? array( 'ip_range' => $value ) : ( preg_match( '/[a-z]\./', $value ) ? array( 'fqdn' => $value ) : array( 'ip_netmask' => $value ) ) ); };
$w( 'folders/All/20_addresses', array( $a( 'net', '10.0.0.0/24' ), $a( 'inside', '10.0.0.7' ), $a( 'half', '10.0.0.128-10.0.1.9' ), $a( 'v-dns', '$dns' ), $a( 'name', 'www.example.com' ),
    $a( 'six', '2001:db8::/120' ), $a( 'six-in', '2001:db8::5' ), $a( 'loop6', '::1' ), $a( 'loop4', '0.0.0.1' ) ) );
$g = function( $name, ...$m ) { return array( 'id' => 'g-' . $name, 'name' => $name, 'folder' => 'All', 'static' => $m ); };
$w( 'folders/All/21_address-groups', array( $g( 'g-over', 'net', 'inside', 'half' ), $g( 'g-dns', 'v-dns', 'name' ), $g( 'g-name', 'name' ), $g( 'g-six', 'six', 'six-in', 'loop6', 'loop4' ) ) );
$rule = function( $n, $s, $src, $dst ) { return array( 'id' => 'r-' . $n, 'name' => $n, 'snippet' => $s, 'from' => array( 'any' ), 'to' => array( 'any' ), 'source' => $src,
    'destination' => $dst, 'service' => array( 'any' ), 'application' => array( 'any' ), 'category' => array( 'any' ), 'source_user' => array( 'any' ), 'action' => 'allow' ); };
$w( 'snippets/S/60_security-rules-pre', array( $rule( 'r-lo', 'S', array( '$lo' ), array( 'any' ) ), $rule( 'r-part', 'S', array( '$part' ), array( 'any' ) ),
    $rule( 'r-raw', 'S', array( '10.9.0.0/27' ), array( '0.0.0.0-9.255.255.255' ) ), $rule( 'r-over', 'S', array( 'net', 'inside' ), array( 'g-over' ) ) ) );
$w( 'snippets/E/60_security-rules-pre', array( $rule( 'r-empty', 'E', array( '$lo' ), array( 'any' ) ) ) );
$in = 'in=scm-export://' . $export;

list( $rc, $out ) = $run( 'type=rule', $in, 'location=any', 'actions=exportToExcel:r.html,ResolveAddressSummary|ReachedDevices' );
$r = $table( 'r.html' );
$any6 = '::0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff';
eq( array( $rc, preg_match( "/PHP (Fatal|Warning|Deprecated|Notice)/", $out ), $r['r-lo']['reached_devices'] ?? null, $r['r-lo']['src_resolved_value'] ?? null, $r['r-lo']['src_resolved_sum'] ?? null ),
    array( 0, 0, '001122334401|001122334402', 'differs per firewall: 192.0.2.97/32 (from PX1), 192.0.2.225 (from PX2)', '192.0.2.97|192.0.2.225' ),
    'rule report: a variable shows the values its firewalls take - not the one of All / of a folder without a firewall' );
eq( array( $r['r-part']['src_resolved_value'] ?? null, $r['r-part']['src_resolved_sum'] ?? null ), array( 'UNDEFINED', '$part' ),
    'a variable only a folder without a firewall defines: no firewall gets a value' );
eq( array( $r['r-empty']['reached_devices'] ?? null, $r['r-empty']['src_resolved_value'] ?? null ), array( '---', '192.0.2.101/32 (from All)' ), 'a place no firewall gets: the value of its folder' );
eq( array( $r['r-lo']['dst_resolved_sum'] ?? null, $r['r-lo']['dst_resolved_value'] ?? null ), array( '0.0.0.0-255.255.255.255|' . $any6, '0.0.0.0-255.255.255.255|' . $any6 ), 'any: IPv4 and IPv6 in the summary as in the value' );

list( $rc, $out ) = $run( 'type=address', $in, 'location=any', 'actions=exportToExcel:a.html,ResolveIP|WhereUsed|NestedMembers|ResolveGroupPath' );
$t = $table( 'a.html' );
$c = function( ...$n ) use ( $t ) { return array_map( function( $x ) use ( $t ) { return $t[$x]['IPcount'] ?? null; }, $n ); };
eq( $c( 'g-over', 'g-dns', 'g-name', 'g-six' ), array( '266', '1', '0', '258' ), 'IPcount of a group: overlapping members once, the value of a variable, a name adds nothing, IPv6 apart from IPv4' );
eq( $c( 'net', 'half', 'six', 'v-dns', 'name', '10.9.0.0/27', '0.0.0.0-9.255.255.255' ), array( '256', '138', '256', '1', '---', '32', '167772160' ), 'IPcount of an address: IPv6 network, variable, an address written into a rule' );
eq( array( $t['$lo']['IPcount'] ?? null, $t['$part']['IPcount'] ?? null ), array( '2', '---' ), 'IPcount of a variable: as many as values its firewalls take; no value: not known' );
eq( array( $t['10.9.0.0/27']['type'] ?? null, $t['0.0.0.0-9.255.255.255']['type'] ?? null, $t['$lo']['type'] ?? null ), array( 'ip-netmask', 'ip-range', 'variable' ), 'type of an address written into a rule: its form, as in the rule report' );
$names = function( string $type, string $filter ) use ( $run, $in ) { list( , $o ) = $run( 'type=' . $type, $in, 'location=any', 'filter=' . $filter, 'actions=display' ); preg_match_all( "/(?:Rule named|AddressGroup) '([^']+)'/", $o, $m ); $n = array_values( array_unique( $m[1] ) ); sort( $n ); return $n; };
eq( array( $names( 'rule', '(src.ip.count = 256)' ), $names( 'rule', '(dst.ip.count = 266)' ), $names( 'rule', '(src.ip.count = 32)' ), $names( 'address', '(ip.count = 266)' ) ),
    array( array( 'r-over' ), array( 'r-over' ), array( 'r-raw' ), array( 'g-over' ) ), 'filters src.ip.count / dst.ip.count / ip.count: the same count' );

// ---- NAT: the translated destination
file_put_contents( $dir . '/m/fw.xml', '<config version="10.1.0"><shared/><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1"><address><entry name="pub"><ip-netmask>198.51.100.1</ip-netmask></entry><entry name="in"><ip-netmask>10.1.1.1</ip-netmask></entry></address>'
    . '<rulebase><nat><rules><entry name="n1"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>pub</member></destination><service>any</service><destination-translation><translated-address>in</translated-address></destination-translation></entry></rules></nat></rulebase></entry></vsys></entry></devices></config>' );
list( $rc, $out ) = $run( 'type=address', 'in=fw.xml', 'location=any', 'actions=exportToExcel:f.html,WhereUsed' );
$f = $table( 'f.html' );
eq( array( $rc, preg_match( '#/nat:n1/dnathost$#', $f['in']['where used'] ?? '' ), preg_match( '#/nat:n1/destination$#', $f['pub']['where used'] ?? '' ) ), array( 0, 1, 1 ), 'where used: translated destination of a NAT rule named as its other fields' );

echo "\n$checks checks, $failed failed\n";
exit( $failed ? 1 : 0 );
