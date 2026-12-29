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
 *  - dynamic address groups: members by their tag filter (own and parent folder)
 *  - type=rule actions=exporttohtml:…,ResolveAddressSummary|ResolveServiceSummary: the members of the groups resolved;
 *    the former address summary (…_resolved_sumOLD) only with ResolveAddressSummaryOLD
 *  - load order: a folder listed before its parent folder in the folder list (rules of the child, objects of the
 *    parent, a snippet attached to the child) - the objects resolved, also with location=<child folder>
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
// parent folder: a tagged address a dynamic group of the child folder matches
@mkdir( $exp . '/config/folders/All/', 0700, TRUE );
$j( $exp . '/config/folders/All/20_addresses.json', array( 'container' => 'All', 'data' => array( array( 'id' => 'a9', 'name' => 'h-global', 'ip_netmask' => '198.51.100.5/32', 'tag' => array( 'web' ), 'folder' => 'All' ) ) ) );
$j( $f . '20_addresses.json', $c + array( 'data' => array_map( $pa, array( array( 'id' => 'a1', 'name' => 'h-web', 'ip_netmask' => '192.0.2.10/32' ),
    array( 'id' => 'a2', 'name' => 'h-db', 'ip_netmask' => '192.0.2.20/32' ), array( 'id' => 'a3', 'name' => 'n-lan', 'ip_netmask' => '10.1.0.0/16' ),
    array( 'id' => 'a4', 'name' => 'f-app', 'fqdn' => 'app.example.com' ),
    array( 'id' => 'a5', 'name' => 'h-web2', 'ip_netmask' => '192.0.2.11/32', 'tag' => array( 'web', 'prod' ) ),
    array( 'id' => 'a6', 'name' => 'h-test', 'ip_netmask' => '192.0.2.12/32', 'tag' => array( 'web' ) ) ) ) ) );
// G-Servers contains G-Inner, which the API returns after it
$j( $f . '21_address-groups.json', $c + array( 'data' => array_map( $pa, array( array( 'id' => 'g1', 'name' => 'G-Servers', 'static' => array( 'h-web', 'G-Inner' ) ),
    array( 'id' => 'g2', 'name' => 'G-Inner', 'static' => array( 'h-db', 'f-app' ) ), array( 'id' => 'g3', 'name' => 'G-Broken', 'static' => array( 'h-web', 'gone' ) ),
    array( 'id' => 'g4', 'name' => 'DAG-Web', 'dynamic' => array( 'filter' => "'web'" ) ),
    array( 'id' => 'g5', 'name' => 'DAG-WebProd', 'dynamic' => array( 'filter' => "'web' and 'prod'" ) ),
    array( 'id' => 'g6', 'name' => 'DAG-None', 'dynamic' => array( 'filter' => "'nothing'" ) ) ) ) ) );
$j( $f . '30_services.json', $c + array( 'data' => array_map( $pa, array( array( 'id' => 's1', 'name' => 'tcp-8443', 'protocol' => array( 'tcp' => array( 'port' => '8443' ) ) ),
    array( 'id' => 's2', 'name' => 'udp-53', 'protocol' => array( 'udp' => array( 'port' => '53' ) ) ) ) ) ) );
$j( $f . '31_service-groups.json', $c + array( 'data' => array_map( $pa, array( array( 'id' => 'sg1', 'name' => 'SG-Outer', 'members' => array( 'SG-App' ) ),
    array( 'id' => 'sg2', 'name' => 'SG-App', 'members' => array( 'tcp-8443', 'udp-53' ) ) ) ) ) );
$j( $f . '84_security-rules-pre.json', $c + array( 'data' => array_map( $pa, array( array( 'id' => 'r1', 'name' => 'allow-app', 'from' => array( 'trust' ), 'to' => array( 'untrust' ),
    'source' => array( 'n-lan' ), 'destination' => array( 'G-Servers' ), 'service' => array( 'SG-Outer' ), 'application' => array( 'any' ), 'action' => 'allow' ),
    array( 'id' => 'r2', 'name' => 'allow-web', 'from' => array( 'trust' ), 'to' => array( 'untrust' ),
    'source' => array( 'n-lan' ), 'destination' => array( 'DAG-Web', 'DAG-WebProd' ), 'service' => array( 'tcp-8443' ), 'application' => array( 'any' ), 'action' => 'allow' ) ) ) ) );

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
$rw = array();
foreach( $table( $dir . '/rules.html' ) as $row )
    if( ( $row['name'] ?? '' ) === 'allow-web' )
        $rw = $row;
eq( array( $rc1, $r['dst_resolved_nested_name'] ?? null, $r['dst_resolved_sum'] ?? null, $r['service_resolved_nested_name'] ?? null,
        strpos( $o1, "address-groups 'G-Broken' (Prisma Access): member 'gone' not found" ) !== FALSE ),
    array( 0, 'h-web|h-db|f-app', '192.0.2.10|192.0.2.20|f-app', 'tcp-8443|udp-53', TRUE ),
    'nested groups of the SCM answer resolved (a group defined later in the answer), a missing member reported' );
eq( array( array_key_exists( 'dst_resolved_sumOLD', $r ), array_key_exists( 'src_resolved_sumOLD', $r ), $rc2, $r2['dst_resolved_sumOLD'] ?? null, $r2['dst_resolved_sum'] ?? null ),
    array( FALSE, FALSE, 0, '192.0.2.10|192.0.2.20|f-app', '192.0.2.10|192.0.2.20|f-app' ),
    'ResolveAddressSummary: one summary column per side (FQDN objects listed by name); the former one only with ResolveAddressSummaryOLD - same result' );
$nested = explode( '|', $rw['dst_resolved_nested_name'] ?? '' );
sort( $nested );
eq( array( $rw['dst_resolved_sum'] ?? null, $nested, strpos( $o1, "DAG-None (filter 'nothing': no address of the configuration matches)" ) !== FALSE ),
    array( '192.0.2.11-192.0.2.12|198.51.100.5', array( 'h-global', 'h-test', 'h-web2', 'h-web2' ), TRUE ),
    'dynamic address groups: members by tag filter (and), from the own and the parent folder; a group without member reported' );
// body of an update of the dynamic group (in=scm-api:// write): the filter as configured
file_put_contents( $dir . '/body.php', '<?php
set_include_path(' . var_export( $repo, TRUE ) . '); require_once "lib/pan_php_framework.php";
$c = new PanSCMExportConnector(' . var_export( $dir . '/1234567890', TRUE ) . ');
$pan = new BuckbeakConf(); $doc = new DOMDocument(); $doc->load(' . var_export( $repo . '/utils/develop/buckbeak_baseconfig.xml', TRUE ) . '); $pan->load_from_domxml($doc);
ob_start(); $c->loadAll($pan); ob_end_clean();
echo json_encode( $c->getDataFromObject( $pan->findContainer("Prisma Access")->addressStore->find("DAG-WebProd") ) );' );
exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $dir . '/body.php' ) . ' 2>/dev/null', $bo );
eq( json_decode( (string)end( $bo ), TRUE ), array( 'folder' => 'Prisma Access', 'name' => 'DAG-WebProd', 'description' => '', 'dynamic' => array( 'filter' => "'web' and 'prod'" ) ),
    'dynamic address group written to SCM (update): the filter as configured, not the internal (tag has …) form' );
// load order (PanSCMAPIConnector::loadOrder): the API lists a child folder before its parent - its rules referred to
// objects of the parent not loaded yet (a placeholder of the name in the child folder hid them: empty summaries)
$exp2 = $dir . '/order/2222222222/20261216-120000';
foreach( array( 'Rules-Child', 'Objects-Parent' ) as $x )
    @mkdir( $exp2 . '/config/folders/' . $x, 0700, TRUE );
@mkdir( $exp2 . '/config/snippets/Snip-Child', 0700, TRUE );
$j( $exp2 . '/manifest.json', array( 'tsg_id' => '2222222222', 'areas' => array( 'config' ) ) );
$j( $exp2 . '/config/01_folders.json', array( 'data' => array(
    array( 'id' => 'f3', 'name' => 'Rules-Child', 'parent' => 'Objects-Parent', 'type' => 'container', 'snippets' => array( 'Snip-Child' ) ),
    array( 'id' => 'f2', 'name' => 'Objects-Parent', 'parent' => 'All', 'type' => 'container' ),
    array( 'id' => 'f1', 'name' => 'All', 'parent' => '', 'type' => 'container' ) ) ) );
$j( $exp2 . '/config/02_snippets.json', array( 'data' => array( array( 'id' => 'n1', 'name' => 'Snip-Child', 'type' => 'custom' ) ) ) );
$j( $exp2 . '/config/03_devices.json', array( 'data' => array() ) );
$par = function( array $o ) { return $o + array( 'folder' => 'Objects-Parent' ); };
$j( $exp2 . '/config/folders/Objects-Parent/20_addresses.json', array( 'data' => array( $par( array( 'id' => 'a1', 'name' => 'h-app', 'ip_netmask' => '192.0.2.30/32' ) ) ) ) );
$j( $exp2 . '/config/folders/Objects-Parent/30_services.json', array( 'data' => array( $par( array( 'id' => 's1', 'name' => 'svc-https', 'protocol' => array( 'tcp' => array( 'port' => '443' ) ) ) ),
    $par( array( 'id' => 's2', 'name' => 'svc-dns', 'protocol' => array( 'udp' => array( 'port' => '53' ) ) ) ) ) ) );
$j( $exp2 . '/config/folders/Objects-Parent/31_service-groups.json', array( 'data' => array( $par( array( 'id' => 'g1', 'name' => 'SG-Parent', 'members' => array( 'svc-https', 'svc-dns' ) ) ) ) ) );
$j( $exp2 . '/config/snippets/Snip-Child/30_services.json', array( 'data' => array( array( 'id' => 's3', 'name' => 'svc-snip', 'snippet' => 'Snip-Child', 'protocol' => array( 'tcp' => array( 'port' => '8443' ) ) ) ) ) );
$rule = function( $id, $name, $src, $svc ) { return array( 'id' => $id, 'name' => $name, 'folder' => 'Rules-Child', 'from' => array( 'any' ), 'to' => array( 'any' ),
    'source' => array( $src ), 'destination' => array( 'any' ), 'application' => array( 'any' ), 'service' => array( $svc ), 'action' => 'allow' ); };
$j( $exp2 . '/config/folders/Rules-Child/84_security-rules-pre.json', array( 'data' => array( $rule( 'r1', 'r-object', 'h-app', 'svc-https' ),
    $rule( 'r2', 'r-group', 'any', 'SG-Parent' ), $rule( 'r3', 'r-snippet', 'any', 'svc-snip' ) ) ) );
$in2 = escapeshellarg( 'in=scm-export://' . $dir . '/order/2222222222' );
foreach( array( 'any', 'Rules-Child' ) as $loc )
{
    list( $rc, $o ) = $run( 'type=rule ' . $in2 . ' location=' . $loc . ' ' . escapeshellarg( 'actions=exporttohtml:order-' . $loc . '.html,ResolveAddressSummary|ResolveServiceSummary' ) );
    $got = array();
    foreach( $table( $dir . '/order-' . $loc . '.html' ) as $row )
        if( isset( $row['name'] ) && strpos( $row['name'], 'r-' ) === 0 )
            $got[$row['name']] = array( $row['service_resolved_sum'] ?? null, $row['service_resolved_nested_location'] ?? null, $row['src_resolved_sum'] ?? null );
    ksort( $got );
    eq( array( $rc, $got ), array( 0, array(
        'r-group' => array( 'tcp/443|udp/53', 'Objects-Parent|Objects-Parent', '0.0.0.0-255.255.255.255|::0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff' ),
        'r-object' => array( 'tcp/443', 'Objects-Parent', '192.0.2.30' ),
        'r-snippet' => array( 'tcp/8443', 'Snip-Child', '0.0.0.0-255.255.255.255|::0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff' ) ) ),
        'load order: rules of a child folder listed before its parent resolve the objects of the parent and of a snippet attached to it (location=' . $loc . ')' );
}

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $x )
    echo $x . "\n";
exit( count( $failed ) ? 1 : 0 );
