<?php
/**
 * ISC License
 *
 * Copyright (c) 2027, Sven Waschkut - pan-os-php@waschkut.net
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
 * SCM export: every type that loads the zones loads the zone protection profiles the zones name as well - without them
 * each zone that names one was warned "zone-protection-profile ... not found" (type=variable, type=log-profile). A
 * profile that is really missing is still warned. Synthetic export.
 *
 *   php tests/test_scm_zone_protection_profile_warning.php
 */
$repo = dirname( __DIR__ );
$dir = sys_get_temp_dir() . '/scmzpp-' . getmypid();
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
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
mkdir( $dir . '/export/config/folders/All', 0700, TRUE );
$w = function( string $file, array $data ) use ( $dir ) { file_put_contents( $dir . '/export/' . $file, json_encode( $data ) ); };
$w( 'manifest.json', array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) );
$w( 'config/01_folders.json', array( 'data' => array( array( 'id' => 'f1', 'name' => 'All', 'parent' => '', 'type' => 'container' ) ) ) );
$w( 'config/02_snippets.json', array( 'data' => array() ) );
$w( 'config/03_devices.json', array( 'data' => array() ) );
$w( 'config/folders/All/41_zone-protection-profiles.json', array( 'container' => 'All', 'data' => array( array( 'id' => 'p1', 'name' => 'zpp-1', 'folder' => 'All' ) ) ) );
$zone = function( $id, $name, $profile ) { return array( 'id' => $id, 'name' => $name, 'folder' => 'All', 'network' => array( 'zone_protection_profile' => $profile, 'layer3' => array() ) ); };
$w( 'config/folders/All/50_zones.json', array( 'container' => 'All', 'data' => array( $zone( 'z1', 'zone-1', 'zpp-1' ), $zone( 'z2', 'zone-2', 'zpp-gone' ) ) ) );

foreach( array( 'variable', 'log-profile', 'zone' ) as $type )
{
    $log = array();
    exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=' . $type . ' in=scm-export://' . escapeshellarg( $dir . '/export' )
        . ' location=any actions=display 2>&1', $log, $rc );
    $text = implode( "\n", $log );
    eq( array( $rc, substr_count( $text, "'zpp-1' not found" ), substr_count( $text, "'zpp-gone' not found" ) ), array( 0, 0, 1 ),
        'type=' . $type . ': no warning for a profile the export has, a warning for the one it does not have' );
}

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
