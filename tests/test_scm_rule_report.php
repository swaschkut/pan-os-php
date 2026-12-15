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
 * The security rules report of an SCM export (utils/README_scm-rule-report.md), synthetic export:
 *  - a group that contains a group defined later in the answer of the API keeps that member (before: dropped)
 *  - type=rule actions=exporttohtml:…,ResolveAddressSummary|ResolveServiceSummary: the members of the groups resolved;
 *    the former address summary (…_resolved_sumOLD) only with ResolveAddressSummaryOLD
 *   php tests/test_scm_rule_report.php
 */
$repo = dirname( __DIR__ );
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
$dir = sys_get_temp_dir() . '/scmrep-' . getmypid();
$exp = $dir . '/1234567890/20261215-030000';
$f = $exp . '/config/folders/Prisma_Access/';
@mkdir( $f, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$j = function( $p, $d ) { file_put_contents( $p, json_encode( $d ) ); };
$c = array( 'container' => 'Prisma Access' );
$j( $exp . '/manifest.json', array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) );
$j( $exp . '/config/01_folders.json', array( 'data' => array( array( 'id' => 'f1', 'name' => 'All', 'parent' => '', 'type' => 'container' ),
    array( 'id' => 'f2', 'name' => 'Prisma Access', 'parent' => 'All', 'type' => 'container' ) ) ) );
$j( $exp . '/config/02_snippets.json', array( 'data' => array() ) );
$j( $exp . '/config/03_devices.json', array( 'data' => array() ) );
$pa = function( array $o ) { return $o + array( 'folder' => 'Prisma Access' ); };
$j( $f . '20_addresses.json', $c + array( 'data' => array_map( $pa, array( array( 'id' => 'a1', 'name' => 'h-web', 'ip_netmask' => '192.0.2.10/32' ),
    array( 'id' => 'a2', 'name' => 'h-db', 'ip_netmask' => '192.0.2.20/32' ), array( 'id' => 'a3', 'name' => 'n-lan', 'ip_netmask' => '10.1.0.0/16' ),
    array( 'id' => 'a4', 'name' => 'f-app', 'fqdn' => 'app.example.com' ) ) ) ) );
// G-Servers contains G-Inner, which the API returns after it
$j( $f . '21_address-groups.json', $c + array( 'data' => array_map( $pa, array( array( 'id' => 'g1', 'name' => 'G-Servers', 'static' => array( 'h-web', 'G-Inner' ) ),
    array( 'id' => 'g2', 'name' => 'G-Inner', 'static' => array( 'h-db', 'f-app' ) ), array( 'id' => 'g3', 'name' => 'G-Broken', 'static' => array( 'h-web', 'gone' ) ) ) ) ) );
$j( $f . '30_services.json', $c + array( 'data' => array_map( $pa, array( array( 'id' => 's1', 'name' => 'tcp-8443', 'protocol' => array( 'tcp' => array( 'port' => '8443' ) ) ),
    array( 'id' => 's2', 'name' => 'udp-53', 'protocol' => array( 'udp' => array( 'port' => '53' ) ) ) ) ) ) );
$j( $f . '31_service-groups.json', $c + array( 'data' => array_map( $pa, array( array( 'id' => 'sg1', 'name' => 'SG-Outer', 'members' => array( 'SG-App' ) ),
    array( 'id' => 'sg2', 'name' => 'SG-App', 'members' => array( 'tcp-8443', 'udp-53' ) ) ) ) ) );
$j( $f . '84_security-rules-pre.json', $c + array( 'data' => array_map( $pa, array( array( 'id' => 'r1', 'name' => 'allow-app', 'from' => array( 'trust' ), 'to' => array( 'untrust' ),
    'source' => array( 'n-lan' ), 'destination' => array( 'G-Servers' ), 'service' => array( 'SG-Outer' ), 'application' => array( 'any' ), 'action' => 'allow' ) ) ) ) );

$run = function( string $args ) use ( $repo, $dir ) {
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $args . ' 2>&1', $o, $rc );
    return array( $rc, implode( "\n", $o ) );
};
$table = function( string $file ) {
    // the rules table: the first table of the page
    $s = explode( '</table>', (string)@file_get_contents( $file ) )[0];
    preg_match_all( '#<th[^>]*>(.*?)</th>#s', $s, $h );
    $rows = array();
    preg_match_all( '#<tr[^>]*>(.*?)</tr>#s', $s, $tr );
    foreach( $tr[1] as $r )
    {
        if( strpos( $r, '<td' ) === FALSE )
            continue;
        preg_match_all( '#<td[^>]*>(.*?)</td>#s', $r, $td );
        $vals = array_map( function( $v ) { return trim( html_entity_decode( strip_tags( preg_replace( '#<br\s*/?>#', '|', $v ) ) ) ); }, $td[1] );
        if( count( $vals ) !== count( $h[1] ) )
            continue;
        $rows[] = array_combine( array_map( function( $x ) { return trim( strip_tags( $x ) ); }, $h[1] ), $vals );
    }
    return $rows;
};
$in = escapeshellarg( 'in=scm-export://' . $dir . '/1234567890' );
list( $rc1, $o1 ) = $run( 'type=rule ' . $in . ' location=any ' . escapeshellarg( 'actions=exporttohtml:rules.html,ResolveAddressSummary|ResolveServiceSummary' ) );
list( $rc2, $o2 ) = $run( 'type=rule ' . $in . ' location=any ' . escapeshellarg( 'actions=exporttohtml:rules-old.html,ResolveAddressSummaryOLD' ) );
$r = $table( $dir . '/rules.html' )[0] ?? array();
$r2 = $table( $dir . '/rules-old.html' )[0] ?? array();
eq( array( $rc1, $r['dst_resolved_nested_name'] ?? null, $r['dst_resolved_sum'] ?? null, $r['service_resolved_nested_name'] ?? null,
        strpos( $o1, "address-groups 'G-Broken' (Prisma Access): member 'gone' not found" ) !== FALSE ),
    array( 0, 'h-web|h-db|f-app', '192.0.2.10|192.0.2.20|f-app', 'tcp-8443|udp-53', TRUE ),
    'nested groups of the SCM answer resolved (a group defined later in the answer), a missing member reported' );
eq( array( array_key_exists( 'dst_resolved_sumOLD', $r ), array_key_exists( 'src_resolved_sumOLD', $r ), $rc2, $r2['dst_resolved_sumOLD'] ?? null, $r2['dst_resolved_sum'] ?? null ),
    array( FALSE, FALSE, 0, '192.0.2.10|192.0.2.20|f-app', '192.0.2.10|192.0.2.20|f-app' ),
    'ResolveAddressSummary: one summary column per side (FQDN objects listed by name); the former one only with ResolveAddressSummaryOLD - same result' );
echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $x )
    echo $x . "\n";
exit( count( $failed ) ? 1 : 0 );
