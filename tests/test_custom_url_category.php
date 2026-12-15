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
 * Entries of custom URL categories (synthetic configurations only):
 *  - type=securityprofile securityprofiletype=custom-url-category actions=custom-url-category-add-member / -remove-member
 *    on a firewall configuration (entries as argument and from a file, normalized, duplicates, Category Match left alone)
 *  - SCM: the URL categories of an export (url-categories) in the XML (scm-export-xml, in=scm-export://), the action on
 *    in=scm-export://, the change set of type=scm-xml-to-change (url-categories, the whole list)
 *   php tests/test_custom_url_category.php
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
$dir = sys_get_temp_dir() . '/cucat-' . getmypid();
@mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { if( !getenv( 'KEEP' ) ) exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$run = function( string $args ) use ( $repo ) {
    exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $args . ' 2>&1', $o, $rc );
    return array( $rc, implode( "\n", $o ) );
};
$members = function( string $file, string $name ) {
    $d = new DOMDocument();
    if( !@$d->load( $file ) )
        return null;
    $out = array();
    foreach( ( new DOMXPath( $d ) )->query( "//custom-url-category/entry[@name='" . $name . "']/list/member" ) as $m )
        $out[] = $m->textContent;
    return $out;
};

// ---- firewall (offline XML; api:// writes the same entry with API_sync)
file_put_contents( $dir . '/fw.xml', '<config version="10.2.0"><mgt-config/><shared/><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">'
    . '<profiles><custom-url-category><entry name="Allow-List"><list><member>old.example.com</member></list><type>URL List</type></entry>'
    . '<entry name="Cat-Match"><list><member>news</member></list><type>Category Match</type></entry></custom-url-category></profiles>'
    . '</entry></vsys></entry></devices></config>' );
file_put_contents( $dir . '/urls.txt', "# new entries\nb.example.com/path\n\nHTTPS://WWW.Example.NET/Mixed/Case\nold.example.com\nnot an entry\n" );
// an action argument: no ':' and '/' written as '//' (the separator of actions); the file relative to the working folder
chdir( $dir );
list( $rc1, $o1 ) = $run( 'type=securityprofile securityprofiletype=custom-url-category in=fw.xml out=fw1.xml location=any '
    . escapeshellarg( 'actions=custom-url-category-add-member:a.example.com|Old.Example.com|c.example.com//dir,urls.txt' ) );
list( $rc2, $o2 ) = $run( 'type=securityprofile securityprofiletype=custom-url-category in=' . escapeshellarg( $dir . '/fw1.xml' ) . ' out=' . escapeshellarg( $dir . '/fw2.xml' )
    . ' location=any ' . escapeshellarg( 'filter=(name eq Allow-List)' ) . ' ' . escapeshellarg( 'actions=custom-url-category-remove-member:old.example.com|nothere.example.com' ) );
eq( array( $rc1, $members( $dir . '/fw1.xml', 'Allow-List' ), $members( $dir . '/fw1.xml', 'Cat-Match' ), strpos( $o1, "skipped, not a URL entry: 'not an entry'" ) !== FALSE,
        strpos( $o1, "skipped: type 'Category Match'" ) !== FALSE, $rc2, $members( $dir . '/fw2.xml', 'Allow-List' ), strpos( $o2, '1 removed' ) !== FALSE ),
    array( 0, array( 'old.example.com', 'a.example.com', 'c.example.com/dir', 'b.example.com/path', 'www.example.net/Mixed/Case' ), array( 'news' ), TRUE, TRUE,
        0, array( 'a.example.com', 'c.example.com/dir', 'b.example.com/path', 'www.example.net/Mixed/Case' ), TRUE ),
    'firewall: entries as argument and from a file (no scheme, host lower case, no duplicate, comments / invalid skipped), Category Match untouched, remove' );

// ---- SCM: an export (as scm_pa_export.php writes it) with URL categories
$exp = $dir . '/1234567890/20261215-010000';
@mkdir( $exp . '/config', 0700, TRUE );
file_put_contents( $exp . '/manifest.json', json_encode( array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) ) );
file_put_contents( $exp . '/config/01_folders.json', json_encode( array( 'data' => array(
    array( 'id' => 'f1', 'name' => 'All', 'parent' => '', 'type' => 'container' ), array( 'id' => 'f2', 'name' => 'Prisma Access', 'parent' => 'All', 'type' => 'container' ) ) ) ) );
file_put_contents( $exp . '/config/02_snippets.json', json_encode( array( 'data' => array() ) ) );
file_put_contents( $exp . '/config/03_devices.json', json_encode( array( 'data' => array() ) ) );
@mkdir( $exp . '/config/folders/Prisma_Access', 0700, TRUE );
file_put_contents( $exp . '/config/folders/Prisma_Access/65_url-categories.json', json_encode( array( 'container' => 'Prisma Access', 'data' => array(
    array( 'id' => 'u1', 'name' => 'Allow-List', 'folder' => 'Shared', 'type' => 'URL List', 'list' => array( 'old.example.com' ), 'description' => 'synthetic' ),
    array( 'id' => 'u2', 'name' => 'Cat-Match', 'folder' => 'Shared', 'type' => 'Category Match', 'list' => array( 'news' ) ),
    array( 'id' => 'u3', 'name' => 'predef', 'folder' => 'predefined', 'type' => 'URL List', 'list' => array( 'x.example.com' ) ) ) ) ) );
$in = escapeshellarg( 'in=scm-export://' . $dir . '/1234567890' );
list( $rc3, $o3 ) = $run( 'type=scm-export-xml ' . $in . ' out=' . escapeshellarg( $dir . '/scm.xml' ) );
list( $rc4, $o4 ) = $run( 'type=securityprofile securityprofiletype=custom-url-category ' . $in . ' ' . escapeshellarg( 'location=Prisma Access' ) . ' out=' . escapeshellarg( $dir . '/scm-changed.xml' )
    . ' ' . escapeshellarg( 'filter=(name eq Allow-List)' ) . ' ' . escapeshellarg( 'actions=custom-url-category-add-member:new.example.com|*.example.org' ) );
list( $rc5, $o5 ) = $run( 'type=scm-xml-to-change ' . $in . ' file2=' . escapeshellarg( $dir . '/scm-changed.xml' ) . ' out=' . escapeshellarg( $dir . '/change.json' ) );
$x = new DOMDocument();
@$x->load( $dir . '/scm.xml' );
$xp = new DOMXPath( $x );
$cj = json_decode( (string)@file_get_contents( $dir . '/change.json' ), TRUE );
$ch = array_map( function( $c ) { return $c; }, (array)( $cj['url-categories'] ?? array() ) );
eq( array( $rc3, $members( $dir . '/scm.xml', 'Allow-List' ), $xp->evaluate( "string(//custom-url-category/entry[@name='Allow-List']/type)" ),
        $xp->evaluate( "string(//custom-url-category/entry[@name='Allow-List']/description)" ), $members( $dir . '/scm.xml', 'Cat-Match' ), $members( $dir . '/scm.xml', 'predef' ) ),
    array( 0, array( 'old.example.com' ), 'URL List', 'synthetic', array( 'news' ), array() ),
    'SCM: the URL categories of the export in the XML (list, type, description; not the predefined ones)' );
eq( array( $rc4, $members( $dir . '/scm-changed.xml', 'Allow-List' ), $rc5, $ch ),
    array( 0, array( 'old.example.com', 'new.example.com', '*.example.org' ), 0,
        array( array( 'folder' => 'Prisma Access', 'name' => 'Allow-List', 'list' => array( 'old.example.com', 'new.example.com', '*.example.org' ) ) ) ),
    'SCM: the action on in=scm-export://, the change set: url-categories of the folder with the whole list (type=scm-change: dry-run, then execute)' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
if( count( $failed ) )
    echo implode( "\n", array_slice( explode( "\n", $o4 . "\n" . $o5 ), -25 ) ) . "\n";
exit( count( $failed ) ? 1 : 0 );
