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

// ---- the log names the duplicates: already in the category, more than once in the input (argument / file, also in another
// spelling); nothing to add: the category stays as it is
file_put_contents( $dir . '/dup.txt', "new.example.com\nhttps://NEW.example.com\nOld.Example.com\nnew.example.com\n" );
list( $rcd1, $od1 ) = $run( 'type=securityprofile securityprofiletype=custom-url-category in=fw.xml out=dup1.xml location=any ' . escapeshellarg( 'filter=(name eq Allow-List)' )
    . ' ' . escapeshellarg( 'actions=custom-url-category-add-member:*none*,dup.txt' ) );
list( $rcd2, $od2 ) = $run( 'type=securityprofile securityprofiletype=custom-url-category in=dup1.xml out=dup2.xml location=any shadow-json ' . escapeshellarg( 'filter=(name eq Allow-List)' )
    . ' ' . escapeshellarg( 'actions=custom-url-category-add-member:new.example.com|old.example.com|new.example.com' ) );
preg_match_all( '/^ *(?:- (?:added|duplicate)|\* \d+ added).*$/m', $od1, $log );
eq( array( $rcd1, array_map( 'trim', $log[0] ), $members( $dir . '/dup1.xml', 'Allow-List' ) ),
    array( 0, array( '- added: new.example.com', '- duplicate, not added: old.example.com (already in the category)',
        "- duplicate, not added: new.example.com (more than once in the input: 'https://NEW.example.com')",
        '- duplicate, not added: new.example.com (more than once in the input)', '* 1 added, 3 duplicate(s) not added, 2 entries' ),
        array( 'old.example.com', 'new.example.com' ) ),
    'log: added entries, duplicates of the category and of the input file, the numbers' );
$dj = null;
$find = function( $n ) use ( &$find, &$dj ) { foreach( (array)$n as $k => $v ) { if( $k === 'duplicates' ) $dj = $v; elseif( is_array( $v ) ) $find( $v ); } };
$find( json_decode( $od2, TRUE ) );
eq( array( $rcd2, $dj, $members( $dir . '/dup2.xml', 'Allow-List' ) ),
    array( 0, array( 'in_category' => array( 'new.example.com', 'old.example.com' ), 'in_input' => array( 'new.example.com' ) ), array( 'old.example.com', 'new.example.com' ) ),
    'only duplicates: nothing added, listed in the JSON output (shadow-json)' );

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

// ---- SCM directly (in=scm-api://, the action calls API_sync): PUT /config/security/v1/url-categories/<id> with the whole
// list, type and description - against a stand-in of the API (synthetic), the category of a snippet
@mkdir( $exp . '/config/snippets/test-custom-url', 0700, TRUE );
file_put_contents( $exp . '/config/02_snippets.json', json_encode( array( 'data' => array( array( 'id' => 's1', 'name' => 'test-custom-url', 'type' => 'custom' ) ) ) ) );
file_put_contents( $exp . '/config/snippets/test-custom-url/65_url-categories.json', json_encode( array( 'container' => 'test-custom-url', 'data' => array(
    array( 'id' => 'u9', 'name' => 'dummy', 'snippet' => 'test-custom-url', 'type' => 'URL List', 'list' => array( 'old.example.com' ), 'description' => 'keep me' ) ) ) ) );
file_put_contents( $dir . '/router.php', '<?php
$p = parse_url( $_SERVER["REQUEST_URI"], PHP_URL_PATH );
header( "Content-Type: application/json" );
if( $p === "/token" ) { echo json_encode( array( "access_token" => "T", "expires_in" => 900 ) ); return; }
file_put_contents( __DIR__ . "/requests.log", json_encode( array( $_SERVER["REQUEST_METHOD"], $p, json_decode( file_get_contents( "php://input" ), TRUE ) ) ) . "\n", FILE_APPEND );
echo file_get_contents( "php://input" );
' );
$port = 20000 + getmypid() % 20000;
$srv = proc_open( array( PHP_BINARY, '-S', '127.0.0.1:' . $port, $dir . '/router.php' ), array( 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) ), $pp );
usleep( 700000 );
file_put_contents( $dir . '/direct.php', '<?php require_once ' . var_export( $repo . '/lib/pan_php_framework.php', TRUE ) . ';
$pan = new BuckbeakConf();
$doc = new DOMDocument();
$doc->load( ' . var_export( $repo . '/utils/develop/buckbeak_baseconfig.xml', TRUE ) . ' );
$pan->load_from_domxml( $doc );
( new PanSCMExportConnector( ' . var_export( $dir . '/1234567890', TRUE ) . ' ) )->loadAll( $pan, array( "securityprofile" ) );
$api = new PanSCMAPIConnector( "1234567890" );
$api->url_api = "http://127.0.0.1:' . $port . '"; $api->url_token = "http://127.0.0.1:' . $port . '/token";
$pan->connector = $api;
$cat = $pan->findSnippet( "test-custom-url" )->customURLProfileStore->find( "dummy" );
$cat->addMember( "www.google.com" ); $cat->addMember( "*.google.com/" );
$cat->API_sync();
print "SYNCED";' );
exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $dir . '/direct.php' ) . ' 2>&1', $od, $rcd );
proc_terminate( $srv );
$req = array_map( function( $l ) { return json_decode( $l, TRUE ); }, array_filter( explode( "\n", (string)@file_get_contents( $dir . '/requests.log' ) ) ) );
eq( array( $rcd, strpos( implode( "\n", $od ), 'SYNCED' ) !== FALSE, $req ),
    array( 0, TRUE, array( array( 'PUT', '/config/security/v1/url-categories/u9',
        array( 'snippet' => 'test-custom-url', 'name' => 'dummy', 'description' => 'keep me', 'type' => 'URL List', 'list' => array( 'old.example.com', 'www.google.com', '*.google.com/' ) ) ) ) ),
    'SCM direct: the category of a snippet as PUT with its SCM id on the security path - whole list, type, description kept' );
if( $rcd !== 0 )
    echo implode( "\n", array_slice( $od, -20 ) ) . "\n";

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
if( count( $failed ) )
    echo implode( "\n", array_slice( explode( "\n", $o4 . "\n" . $o5 ), -25 ) ) . "\n";
exit( count( $failed ) ? 1 : 0 );
