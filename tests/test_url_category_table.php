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
 * type=securityprofile securityprofiletype=url-filtering actions=url-category-table:FILE (utils/README_url-category-table.md),
 * synthetic configurations:
 *  - firewall: every predefined category and the custom categories (own location, shared), the action per profile,
 *    "used by" (profile group with its rules, rule with the profile, not used), SSL decryption from the enabled
 *    no-decrypt rules (category any and disabled rules as notes)
 *  - SCM export: URL access profiles, custom categories of a parent folder, profile groups / security rules / decryption
 *    rules of SCM (decryption rules are loaded from SCM now; profile groups keep their name)
 *   php tests/test_url_category_table.php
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
$dir = sys_get_temp_dir() . '/urltable-' . getmypid();
@mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$run = function( string $args ) use ( $repo, $dir ) {
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' )
        . ' type=securityprofile securityprofiletype=url-filtering location=any shadow-json ' . $args . ' 2>/dev/null', $o, $rc );
    $j = json_decode( implode( "\n", $o ), TRUE );
    $t = $j['url-category-table'][0] ?? null;
    $rows = array();
    foreach( (array)( $t['rows'] ?? array() ) as $r )
        $rows[explode( "\n", $r[0] )[0]] = $r;
    return array( $rc, $t['headers'] ?? null, $rows );
};

list( $rc, $h, $r ) = $run( 'in=' . escapeshellarg( $repo . '/tests/input/url-category-table/fw.xml' ) . ' actions=url-category-table:fw.html' );
eq( array( $rc, $h, $r['used by'] ?? null, $r['gambling'] ?? null, $r['adult'] ?? null, $r['financial-services'] ?? null, $r['health-and-medicine'] ?? null,
        $r['Block-List'][1] ?? null, $r['Shared-NoDecrypt'] ?? null, isset( $r['social-networking'] ), is_file( $dir . '/fw.html' ) ),
    array( 0, array( 'URL category', "UF-Strict\n(vsys1)", "UF-Lax\n(vsys1)", "UF-Unused\n(vsys1)", 'SSL decryption' ),
        array( 'used by', 'group vsys1/PG-Strict - rules: vsys1/r-group', 'rule vsys1/r-direct', 'not used',
            "no-decrypt with URL category any (not decrypted for every category it matches): vsys1/nd-any\ndisabled no-decrypt rules (not counted): vsys1/nd-health-off" ),
        array( 'gambling', 'block', 'alert', 'allow', 'decrypted' ), array( 'adult', 'allow', 'allow', 'block', 'decrypted' ),
        array( 'financial-services', 'allow', 'allow', 'allow', "not decrypted\nvsys1/nd-fin" ), array( 'health-and-medicine', 'allow', 'allow', 'allow', 'decrypted' ),
        'block', array( "Shared-NoDecrypt\n(custom: URL List, shared)", 'allow', 'none', 'none', "not decrypted\nvsys1/nd-fin" ), TRUE, TRUE ),
    'firewall: all predefined + custom categories, action per profile, used by (group with rules, rule, not used), decryption (no-decrypt rules; any / disabled as notes)' );

// SCM export
$exp = $dir . '/exp/1234567890/20261215-030000';
$j = function( $p, $d ) { @mkdir( dirname( $p ), 0700, TRUE ); file_put_contents( $p, json_encode( $d ) ); };
$j( $exp . '/manifest.json', array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) );
$j( $exp . '/config/01_folders.json', array( 'data' => array( array( 'id' => 'f1', 'name' => 'All', 'parent' => '', 'type' => 'container' ),
    array( 'id' => 'f2', 'name' => 'Prisma Access', 'parent' => 'All', 'type' => 'container' ), array( 'id' => 'f3', 'name' => 'Mobile Users', 'parent' => 'Prisma Access', 'type' => 'container' ) ) ) );
$j( $exp . '/config/02_snippets.json', array( 'data' => array() ) );
$j( $exp . '/config/03_devices.json', array( 'data' => array() ) );
$mu = function( array $o ) { return $o + array( 'folder' => 'Mobile Users' ); };
$j( $exp . '/config/folders/All/40_url-categories.json', array( 'container' => 'All', 'data' => array( array( 'id' => 'u1', 'name' => 'Global-NoDec', 'list' => array( 'bank.example.com/' ), 'type' => 'URL List', 'folder' => 'All' ) ) ) );
$j( $exp . '/config/folders/Mobile_Users/41_url-access-profiles.json', array( 'container' => 'Mobile Users', 'data' => array_map( $mu, array(
    array( 'id' => 'p1', 'name' => 'MU-URL', 'block' => array( 'gambling' ), 'alert' => array( 'news', 'Global-NoDec' ) ),
    array( 'id' => 'p2', 'name' => 'MU-Spare', 'block' => array( 'adult' ) ) ) ) ) );
$j( $exp . '/config/folders/Mobile_Users/50_profile-groups.json', array( 'container' => 'Mobile Users', 'data' => array( $mu( array( 'id' => 'g1', 'name' => 'MU-PG', 'url_filtering' => array( 'MU-URL' ) ) ) ) ) );
$j( $exp . '/config/folders/Mobile_Users/84_security-rules-pre.json', array( 'container' => 'Mobile Users', 'data' => array( $mu( array( 'id' => 'r1', 'name' => 'mu-web',
    'from' => array( 'any' ), 'to' => array( 'any' ), 'source' => array( 'any' ), 'destination' => array( 'any' ), 'service' => array( 'any' ), 'application' => array( 'any' ),
    'action' => 'allow', 'profile_setting' => array( 'group' => array( 'MU-PG' ) ) ) ) ) ) );
$j( $exp . '/config/folders/Mobile_Users/85_decryption-rules-pre.json', array( 'container' => 'Mobile Users', 'data' => array( $mu( array( 'id' => 'd1', 'name' => 'mu-nodecrypt',
    'from' => array( 'any' ), 'to' => array( 'any' ), 'source' => array( 'any' ), 'destination' => array( 'any' ), 'service' => array( 'any' ),
    'category' => array( 'financial-services', 'Global-NoDec' ), 'action' => 'no-decrypt', 'type' => array( 'ssl_forward_proxy' => array() ), 'disabled' => FALSE ) ) ) ) );
list( $rc, $h, $r ) = $run( 'in=' . escapeshellarg( 'scm-export://' . $dir . '/exp/1234567890' ) . ' actions=url-category-table:scm.html' );
eq( array( $rc, $h, $r['used by'] ?? null, $r['gambling'] ?? null, $r['financial-services'] ?? null, $r['Global-NoDec'] ?? null ),
    array( 0, array( 'URL category', "MU-URL\n(Mobile Users)", "MU-Spare\n(Mobile Users)", 'SSL decryption' ),
        array( 'used by', 'group Mobile Users/MU-PG - rules: Mobile Users/mu-web', 'not used', 'disabled no-decrypt rules (not counted): Prisma Access/best-practice-no-decryption' ),
        array( 'gambling', 'block', 'allow', 'decrypted' ), array( 'financial-services', 'allow', 'allow', "not decrypted\nMobile Users/mu-nodecrypt" ),
        array( "Global-NoDec\n(custom: URL List, All)", 'alert', 'none', "not decrypted\nMobile Users/mu-nodecrypt" ) ),
    'SCM export: URL access profiles, custom category of a parent folder, profile group / security rule / decryption rule loaded from SCM' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $x )
    echo $x . "\n";
exit( count( $failed ) ? 1 : 0 );
