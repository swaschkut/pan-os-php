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
 * SCM: zone protection profiles and the network part of a folder / snippet.
 *  - import (scm-export:// - the same loader as scm-api://): the profiles of a folder without a network part are written
 *    below devices/entry[@name='localhost.localdomain'] (before: an entry without a name - lost on the next load; a
 *    folder with an IKE object as well got two entries)
 *  - an SCM configuration written before: a devices/entry without a name is repaired while loading
 *  - a zone finds its profile as SCM inherits it: own folder, parent folders, the snippets attached to the folder or a
 *    parent folder, 'All'; a zone of a snippet: the snippet, then 'All'; a snippet that is not attached: never. Found:
 *    reference; not found: a warning
 * Synthetic data only (tests/scm_test_export.php: All > ngfw-shared > OBJ > RULES, snippet snip-obj attached to All).
 *
 *   php tests/test_scm_zone_protection.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/tests/scm_test_export.php';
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

$dir = sys_get_temp_dir() . '/scmzpp-' . getmypid();
mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$export = $dir . '/export';
scmTestWriteExport( $export );
$w = function( string $rel, array $data ) use ( $export ) {
    $p = $export . '/config/' . $rel . '.json';
    if( !is_dir( dirname( $p ) ) )
        mkdir( dirname( $p ), 0700, TRUE );
    file_put_contents( $p, json_encode( array( 'container' => basename( dirname( $p ) ), 'data' => $data ) ) );
};
// a second snippet attached to OBJ, a third one attached nowhere
$w( '01_folders', array(
    array( 'id' => 'f-all', 'name' => 'All', 'parent' => '', 'type' => 'container', 'snippets' => array( 'snip-obj' ) ),
    array( 'id' => 'f-ngfw', 'name' => 'ngfw-shared', 'parent' => 'All', 'type' => 'container' ),
    array( 'id' => 'f-obj', 'name' => 'OBJ', 'parent' => 'ngfw-shared', 'type' => 'container', 'snippets' => array( 'snip-net' ) ),
    array( 'id' => 'f-rules', 'name' => 'RULES', 'parent' => 'OBJ', 'type' => 'container' ),
    array( 'id' => 'f-pa', 'name' => 'Prisma Access', 'parent' => 'All', 'type' => 'container' ) ) );
file_put_contents( $export . '/config/01_folders.json', json_encode( array( 'data' => json_decode( file_get_contents( $export . '/config/01_folders.json' ), TRUE )['data'] ) ) );
file_put_contents( $export . '/config/02_snippets.json', json_encode( array( 'data' => array( array( 'id' => 's-obj', 'name' => 'snip-obj' ),
    array( 'id' => 's-net', 'name' => 'snip-net' ), array( 'id' => 's-free', 'name' => 'snip-free' ) ) ) ) );
$zpp = function( $name, $key, $place ) { return array( 'id' => 'zpp-' . $name, 'name' => $name, $key => $place, 'description' => 'synthetic' ); };
$w( 'folders/All/15_zone-protection-profiles', array( $zpp( 'zpp-all', 'folder', 'All' ) ) );
$w( 'folders/ngfw-shared/15_zone-protection-profiles', array( $zpp( 'zpp-shared', 'folder', 'ngfw-shared' ) ) );
$w( 'folders/RULES/15_zone-protection-profiles', array( $zpp( 'zpp-rules', 'folder', 'RULES' ) ) );
$w( 'snippets/snip-net/15_zone-protection-profiles', array( $zpp( 'zpp-snip', 'snippet', 'snip-net' ) ) );
$w( 'snippets/snip-free/15_zone-protection-profiles', array( $zpp( 'zpp-free', 'snippet', 'snip-free' ) ) );
$zone = function( $name, $key, $place, $profile ) {
    return array( 'id' => 'z-' . $name, 'name' => $name, $key => $place, 'network' => array( 'layer3' => array(), 'zone_protection_profile' => $profile ) );
};
$w( 'folders/RULES/17_zones', array( $zone( 'z-parent', 'folder', 'RULES', 'zpp-shared' ), $zone( 'z-snip', 'folder', 'RULES', 'zpp-snip' ),
    $zone( 'z-free', 'folder', 'RULES', 'zpp-free' ), $zone( 'z-own', 'folder', 'RULES', 'zpp-rules' ), $zone( 'z-all', 'folder', 'RULES', 'zpp-all' ),
    $zone( 'z-missing', 'folder', 'RULES', 'zpp-not-there' ) ) );
$w( 'snippets/snip-obj/17_zones', array( $zone( 'z-in-snippet', 'snippet', 'snip-obj', 'zpp-all' ), $zone( 'z-snip-shared', 'snippet', 'snip-obj', 'zpp-shared' ) ) );

$run = function( string $args ) use ( $dir, $repo ) {
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $args . ' 2>&1', $out, $rc );
    return array( $rc, implode( "\n", $out ) );
};
$stores = function( string $out ) {
    preg_match_all( "/processing store '[^']*(Container|Snippet):([^ ]+) \\/ ZoneProtectionProfileStore:' that holds (\\d+) objects/", $out, $m, PREG_SET_ORDER );
    $n = array();
    foreach( $m as $x )
        if( (int)$x[3] > 0 )
            $n[$x[1] . ':' . $x[2]] = (int)$x[3];
    ksort( $n );
    return $n;
};
$want = array( 'Container:All' => 1, 'Container:RULES' => 1, 'Container:ngfw-shared' => 1, 'Snippet:snip-free' => 1, 'Snippet:snip-net' => 1 );

// 1. import (type=zone: with the profiles the zones name): the saved file keeps the profiles in the place of SCM; zones
// whose profile is not found are warned once the import is done
list( $rc, $out ) = $run( 'type=zone ' . escapeshellarg( 'in=scm-export://' . $export ) . ' out=scm.xml location=any actions=display' );
$notFound = function( string $out ) { preg_match_all( "/Zone '([^']+)' \\(([^)]+)\\): zone-protection-profile '([^']+)' not found/", $out, $m, PREG_SET_ORDER );
    $n = array_values( array_unique( array_map( function( $x ) { return $x[1] . '@' . $x[2] . ' -> ' . $x[3]; }, $m ) ) ); sort( $n ); return $n; };
$wantNotFound = array( 'z-free@RULES -> zpp-free', 'z-missing@RULES -> zpp-not-there', 'z-snip-shared@snip-obj -> zpp-shared' );
eq( array( $rc, $notFound( $out ) ), array( 0, $wantNotFound ),
    'import: zones whose profile is not found - a snippet attached nowhere, a profile that does not exist, a profile of another folder for a zone of a snippet (a snippet sees itself and All)' );
$doc = new DOMDocument();
$doc->load( $dir . '/scm.xml' );
$xp = new DOMXPath( $doc );
$entries = function( $xp, $kind, $place ) {
    $n = array();
    foreach( $xp->query( "/config/devices/entry/" . $kind . "/entry[@name='" . $place . "']/devices/entry" ) as $e )
        $n[] = $e->hasAttribute( 'name' ) ? $e->getAttribute( 'name' ) : '(no name)';
    return $n;
};
eq( array( $entries( $xp, 'container', 'ngfw-shared' ), $entries( $xp, 'container', 'RULES' ), $entries( $xp, 'snippet', 'snip-net' ),
        $xp->query( "/config/devices/entry/container/entry[@name='ngfw-shared']/devices/entry[@name='localhost.localdomain']/network/profiles/zone-protection-profile/entry[@name='zpp-shared']" )->length ),
    array( array( 'localhost.localdomain' ), array( 'localhost.localdomain' ), array( 'localhost.localdomain' ), 1 ),
    'saved file: the profiles below devices/entry localhost.localdomain of their folder / snippet (before: an entry without a name - lost on the next load)' );

// 2. the saved file loads them again
list( $rc, $out ) = $run( 'type=zone-protection-profile in=scm.xml location=any actions=display' );
eq( array( $rc, $stores( $out ), strpos( $out, 'without a name' ) === FALSE ), array( 0, $want, TRUE ), 'saved file: loaded again - every profile, nothing to repair' );

// 3. a file of an import before: an entry without a name (RULES), an entry without a name next to the named one (ngfw-shared)
foreach( $xp->query( "/config/devices/entry/container/entry[@name='RULES']/devices/entry" ) as $e )
    $e->removeAttribute( 'name' );
$ng = $xp->query( "/config/devices/entry/container/entry[@name='ngfw-shared']/devices" )->item( 0 );
$named = $xp->query( "entry[@name='localhost.localdomain']", $ng )->item( 0 );
$old = $doc->createElement( 'entry' );
$oldNet = $old->appendChild( $doc->createElement( 'network' ) );
$profiles = $xp->query( "network/profiles", $named )->item( 0 );
$oldNet->appendChild( $profiles );
// the named entry keeps an IKE crypto profile (written by the import of the network objects, which names the entry)
$ike = $doc->createElement( 'ike' );
$ike->appendChild( $doc->createElement( 'crypto-profiles' ) )->appendChild( $doc->createElement( 'ike-crypto-profiles' ) )->appendChild( $doc->createElement( 'entry' ) )->setAttribute( 'name', 'ike-1' );
$xp->query( "network", $named )->item( 0 )->appendChild( $ike );
$ng->insertBefore( $old, $named );
$doc->save( $dir . '/old.xml' );
list( $rc, $out ) = $run( 'type=zone-protection-profile in=old.xml out=repaired.xml location=any actions=display' );
eq( array( $rc, $stores( $out ), substr_count( $out, "devices/entry without a name - read as 'localhost.localdomain'" ) ), array( 0, $want, 2 ),
    'file of an import before: the profiles of an entry without a name are loaded (alone, and next to the named entry) - a warning per place' );
$doc2 = new DOMDocument();
$doc2->load( $dir . '/repaired.xml' );
$xp2 = new DOMXPath( $doc2 );
eq( array( $entries( $xp2, 'container', 'ngfw-shared' ), $entries( $xp2, 'container', 'RULES' ),
        $xp2->query( "/config/devices/entry/container/entry[@name='ngfw-shared']/devices/entry/network/profiles/zone-protection-profile/entry" )->length,
        $xp2->query( "/config/devices/entry/container/entry[@name='ngfw-shared']/devices/entry/network/ike/crypto-profiles/ike-crypto-profiles/entry" )->length ),
    array( array( 'localhost.localdomain' ), array( 'localhost.localdomain' ), 1, 1 ), 'file of an import before: saved again in the place of SCM (one entry, its content merged)' );

// 4. zone -> profile as SCM inherits it, in a saved file; references; a warning for a profile that is not found
list( $rc, $out ) = $run( 'type=zone in=scm.xml location=any actions=display' );
eq( array( $rc, $notFound( $out ), preg_match_all( "/zone-protection-profile '[^']+' not found/", $out ) ), array( 0, $wantNotFound, 3 ),
    'saved file: the same zones are warned - once each' );
require_once $repo . '/lib/pan_php_framework.php';
PH::$enableXmlDuplicatesDeletion = TRUE;
ob_start();
$pan = new BuckbeakConf();
$pan->load_from_file( $dir . '/scm.xml' );
ob_end_clean();
$refs = function( $place, $kind, $name ) use ( $pan ) {
    $l = $kind === 'snippet' ? $pan->findSnippet( $place ) : $pan->findContainer( $place );
    $p = $l->network->zoneProtectionProfileStore->find( $name );
    $n = array();
    foreach( $p->getReferences() as $r )
        $n[] = $r->name();
    sort( $n );
    return $n;
};
eq( array( $refs( 'ngfw-shared', 'container', 'zpp-shared' ), $refs( 'snip-net', 'snippet', 'zpp-snip' ), $refs( 'RULES', 'container', 'zpp-rules' ),
        $refs( 'All', 'container', 'zpp-all' ), $refs( 'snip-free', 'snippet', 'zpp-free' ) ),
    array( array( 'z-parent' ), array( 'z-snip' ), array( 'z-own' ), array( 'z-all', 'z-in-snippet' ), array() ),
    'zones: references - parent folder, snippet attached to a parent folder, own folder, All (also for a zone of a snippet); a snippet attached nowhere: none' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
if( count( $failed ) )
{
    echo implode( "\n", $failed ) . "\n";
    exit( 1 );
}
