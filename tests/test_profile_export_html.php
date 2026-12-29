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
 * type=profile actions=exportToHtml with a decryption profile, a HIP object and a HIP profile (synthetic configuration
 * tests/input/profile-export-html.xml): before, "Call to undefined method DecryptionProfile::type()" - the profile
 * classes without SecurityProfile as parent had no type(). Now every profile names its type.
 *   php tests/test_profile_export_html.php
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

$dir = sys_get_temp_dir() . '/profile-export-html-' . getmypid();
@mkdir( $dir, 0700, TRUE );
$out = $dir . '/out.html';
// the file name of exportToHtml without a path ('/' separates the arguments of an action)
exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=profile '
    . escapeshellarg( 'in=' . $repo . '/tests/input/profile-export-html.xml' ) . ' actions=exportToHtml:out.html 2>&1', $lines, $rc );
$log = implode( "\n", $lines );
eq( array( $rc, strpos( $log, 'Fatal error' ) ), array( 0, FALSE ), 'type=profile actions=exportToHtml: no fatal error' );
$html = (string)@file_get_contents( $out );
$found = array();
foreach( array( 'dec-strict' => 'decryption', 'hip-obj-av' => 'hip-objects', 'hip-prof-av' => 'hip-profiles' ) as $name => $type )
    $found[$name] = strpos( $html, $name ) !== FALSE && strpos( $html, '>' . $type . '<' ) !== FALSE;
eq( $found, array( 'dec-strict' => TRUE, 'hip-obj-av' => TRUE, 'hip-prof-av' => TRUE ), 'the HTML names each profile with its type (decryption, hip-objects, hip-profiles)' );

require_once $repo . '/lib/pan_php_framework.php';
$pan = new PANConf();
$pan->load_from_file( $repo . '/tests/input/profile-export-html.xml' );
$v = $pan->findVirtualSystem( 'vsys1' );
eq( array( $v->DecryptionProfileStore->find( 'dec-strict' )->type(), $v->HipObjectsProfileStore->find( 'hip-obj-av' )->type(),
    $v->HipProfilesProfileStore->find( 'hip-prof-av' )->type() ), array( 'decryption', 'hip-objects', 'hip-profiles' ), 'type() of DecryptionProfile and of the Profile classes' );

exec( 'rm -rf ' . escapeshellarg( $dir ) );
echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
