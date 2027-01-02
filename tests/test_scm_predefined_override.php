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
 * SCM: an object of 'predefined-snippet' overridden by a predefined snippet (API: override_loc 'predefined-snippet',
 * override_type 'snippet' - the lists of 'office365') is available everywhere, as the original was - also where that
 * snippet is not attached. Everything else stays as it is: a snippet uses its own objects, 'All' and the snippets
 * attached to 'All'. From the export, from the XML file, and with the names / values anonymised. Synthetic tenant.
 *
 *   php tests/test_scm_predefined_override.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
PH::$shadow_scm_no_internal_api = TRUE;
$dir = sys_get_temp_dir() . '/scmpo-' . getmypid();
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
$w = function( string $file, array $data ) use ( $dir ) {
    $p = $dir . '/export/' . $file;
    if( !is_dir( dirname( $p ) ) )
        mkdir( dirname( $p ), 0700, TRUE );
    file_put_contents( $p, json_encode( $data ) );
};
$folder = function( $id, $name, $parent, $snippets = array() ) { return array( 'id' => $id, 'name' => $name, 'parent' => $parent, 'type' => 'container', 'snippets' => $snippets ); };
$w( 'manifest.json', array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) );
$w( 'config/01_folders.json', array( 'data' => array( $folder( 'f1', 'All', '' ), $folder( 'f2', 'Prisma Access', 'All', array( 'office-set' ) ), $folder( 'f3', 'ngfw-shared', 'All', array( 'SNIP-A' ) ), $folder( 'f4', 'SITE', 'ngfw-shared' ) ) ) );
$w( 'config/02_snippets.json', array( 'data' => array( array( 'id' => 's1', 'name' => 'SNIP-A', 'type' => 'custom' ), array( 'id' => 's2', 'name' => 'custom-set', 'type' => 'custom' ),
    array( 'id' => 's3', 'name' => 'office-set', 'type' => 'predefined' ), array( 'id' => 's4', 'name' => 'predefined-snippet', 'type' => 'predefined' ) ) ) );
$w( 'config/03_devices.json', array( 'data' => array() ) );
$list = function( $id, $name, $snippet, $kind, $override ) { return array( 'id' => $id, 'name' => $name, 'folder' => 'Shared', 'snippet' => $snippet, 'type' => array( $kind => array( 'url' => 'https://lists.example.com/' . $id, 'recurring' => array( 'daily' => array( 'at' => '00' ) ) ) ) )
    + ( $override === null ? array() : array( 'override_loc' => $override[0], 'override_type' => $override[1], 'override_id' => 'o-' . $id ) ); };
$pre = array( 'predefined-snippet', 'snippet' );
$w( 'config/snippets/office-set/31_external-dynamic-lists.json', array( 'container' => 'office-set', 'data' => array( $list( 'e1', 'Office v4', 'office-set', 'ip', $pre ), $list( 'e2', 'Office URL', 'office-set', 'url', $pre ),
    $list( 'e3', 'Office own', 'office-set', 'ip', null ) ) ) );
// the same answer for a snippet of the customer, and an override of a folder: no predefined object
$w( 'config/snippets/custom-set/31_external-dynamic-lists.json', array( 'container' => 'custom-set', 'data' => array( $list( 'e4', 'Custom list', 'custom-set', 'ip', $pre ) ) ) );
$rule = function( $name, $key, $place, $dst, $category = 'any' ) { return array( 'id' => 'r-' . $name, 'name' => $name, $key => $place, 'from' => array( 'any' ), 'to' => array( 'any' ), 'source' => array( 'any' ),
    'destination' => (array)$dst, 'service' => array( 'any' ), 'application' => array( 'any' ), 'category' => array( $category ), 'action' => 'allow' ); };
$w( 'config/snippets/SNIP-A/84_security-rules-pre.json', array( 'container' => 'SNIP-A', 'data' => array( $rule( 'snip-ip', 'snippet', 'SNIP-A', 'Office v4' ), $rule( 'snip-url', 'snippet', 'SNIP-A', 'any', 'Office URL' ),
    $rule( 'snip-own', 'snippet', 'SNIP-A', 'Office own' ), $rule( 'snip-custom', 'snippet', 'SNIP-A', 'Custom list' ) ) ) );
$w( 'config/folders/SITE/84_security-rules-pre.json', array( 'container' => 'SITE', 'data' => array( $rule( 'site-ip', 'folder', 'SITE', 'Office v4' ), $rule( 'site-url', 'folder', 'SITE', 'any', 'Office URL' ), $rule( 'site-own', 'folder', 'SITE', 'Office own' ) ) ) );

$cli = function( array $args ) use ( $repo ): array {
    $out = array();
    exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . implode( ' ', array_map( 'escapeshellarg', $args ) ) . ' 2>&1', $out, $rc );
    return array( $rc, implode( "\n", $out ) );
};
$xml = $dir . '/tenant.xml';
list( $rc, $log ) = $cli( array( 'type=scm-export-xml', 'in=' . $dir . '/export', 'out=' . $xml ) );
eq( is_file( $xml ), TRUE, 'the XML of the export is written' );
if( !is_file( $xml ) )
    exit( "$log\n1\n" );

/** what the rules name: rule => class and place of the object */
$uses = function( $pan ): array {
    $out = array();
    $say = function( $o ) { return PH::isPlaceholder( $o ) ? 'placeholder' : get_class( $o ) . ' of ' . PH::getLocationString( $o ); };
    foreach( array( $pan->findSnippet( 'SNIP-A' ), $pan->findContainer( 'SITE' ) ) as $place )
        foreach( $place->securityRules->rules() as $r )
        {
            $o = array_merge( $r->destination->getAll(), $r->urlCategories->getAll() );
            $out[$r->name()] = implode( ', ', array_map( $say, $o ) );
        }
    ksort( $out );
    return $out;
};
$want = array( 'site-ip' => 'EDL of office-set', 'site-own' => 'placeholder', 'site-url' => 'EDL of office-set', 'snip-custom' => 'placeholder', 'snip-ip' => 'EDL of office-set', 'snip-own' => 'placeholder', 'snip-url' => 'EDL of office-set' );
$load = function( string $file ) {
    $doc = new DOMDocument();
    $doc->load( $file, XML_PARSE_BIG_LINES );
    $pan = new BuckbeakConf();
    $pan->load_from_domxml( $doc );
    return $pan;
};
ob_start();
$file = $load( $xml );
$direct = new BuckbeakConf();
$base = new DOMDocument();
$base->load( $repo . '/utils/develop/buckbeak_baseconfig.xml', XML_PARSE_BIG_LINES );
$direct->load_from_domxml( $base );
( new PanSCMExportConnector( $dir . '/export' ) )->loadAll( $direct );
ob_end_clean();
foreach( array( 'XML file' => $file, 'export' => $direct ) as $from => $pan )
{
    // (in=scm-export:// keeps the URL categories of a rule by name only, of every category)
    $here = $from === 'export' ? array_merge( $want, array( 'site-url' => '', 'snip-url' => '' ) ) : $want;
    eq( $uses( $pan ), $here, $from . ': the lists are found everywhere; an own list of the predefined snippet and one of a custom snippet are not' );
    $office = $pan->findSnippet( 'office-set' );
    eq( count( $office->EDLStore->find( 'Office v4' )->getReferences() ), 2, $from . ': the list knows both rules (where used, is.unused)' );
    eq( count( $office->EDLStore->find( 'Office own' )->getReferences() ), 0, $from . ': the other list is not used' );
    eq( $pan->findSnippet( 'SNIP-A' )->effectiveObject( 'addressStore', 'Office v4' ), $office->EDLStore->find( 'Office v4' ), $from . ': the value of the snippet rule' );
    eq( array_map( function( $s ) { return $s->name(); }, $pan->getSnippets() ) === array_values( array_unique( array_map( function( $s ) { return $s->name(); }, $pan->getSnippets() ) ) ), TRUE, $from . ': every snippet once' );
}
// the mark is a mark of the file
$marked = array();
$doc = new DOMDocument();
$doc->load( $xml );
foreach( ( new DOMXPath( $doc ) )->query( '//*[@scm-overrides]' ) as $e )
    $marked[] = $e->getAttribute( 'name' );
sort( $marked );
eq( $marked, array( 'Office URL', 'Office v4' ), 'only the two overriding lists are marked in the XML' );
eq( array_map( function( $s ) { return $s->name(); }, $file->getSnippets() ), array_values( array_filter( array_map( function( $n ) { return $n->nodeType === XML_ELEMENT_NODE ? $n->getAttribute( 'name' ) : null; }, iterator_to_array( $file->snippetroot->childNodes ) ) ) ),
    'the snippets keep the order of the file' );
list( , $log ) = $cli( array( 'type=rule', 'in=' . $xml, 'location=any', 'actions=display', 'ruletype=security' ) );
eq( array( strpos( $log, "'Custom list'" ) !== FALSE, preg_match( "/exists only in[^\n]*office-set/", $log ), preg_match( "/Snippet 'SNIP-A': [^\n]*'Office v4'/", $log ) ), array( TRUE, 1, 0 ), 'the warning names the lists that are not available, not the overriding ones' );

// two versions of the XML with a changed list: the request for SCM does not have the mark
$new = $dir . '/new.xml';
file_put_contents( $new, str_replace( 'https://lists.example.com/e1', 'https://lists.example.com/other', file_get_contents( $xml ) ) );
list( $rc, $log ) = $cli( array( 'type=scm-changes', 'file1=' . $xml, 'file2=' . $new, 'out=' . $dir . '/changes.json' ) );
$text = is_file( $dir . '/changes.json' ) ? file_get_contents( $dir . '/changes.json' ) : '';
eq( array( strpos( $text, 'Office v4' ) !== FALSE, strpos( $text, 'scm-overrides' ), strpos( $text, 'scm_overrides' ) ), array( TRUE, FALSE, FALSE ), 'a changed list: the mark is never sent to SCM' );
// a version written before the mark against a new one: no change
file_put_contents( $new, str_replace( ' scm-overrides="predefined-snippet"', '', file_get_contents( $xml ) ) );
@unlink( $dir . '/changes.json' );
$cli( array( 'type=scm-changes', 'file1=' . $new, 'file2=' . $xml, 'out=' . $dir . '/changes.json' ) );
$text = is_file( $dir . '/changes.json' ) ? file_get_contents( $dir . '/changes.json' ) : 'none';
eq( strpos( $text, 'Office v4' ), FALSE, 'an XML of before without the mark against a new one: nothing to send' );


// an unused list of a predefined snippet is not deleted: not by the actions, not in SCM
foreach( array( 'delete', 'delete-force' ) as $action )
{
    list( , $log ) = $cli( array( 'type=edl', 'in=' . $xml, 'out=' . $dir . '/del.xml', 'location=office-set', 'actions=' . $action, 'filter=(object is.unused)' ) );
    $left = (string)@file_get_contents( $dir . '/del.xml' );
    eq( array( substr_count( $log, 'read-only object: predefined snippet' ), substr_count( $left, '<entry name="Office own"' ), substr_count( $left, '<entry name="Office v4"' ) ), array( 1, 1, 1 ),
        $action . ' with is.unused: only the unused list is found, and it is left ( read only )' );
}
file_put_contents( $new, preg_replace( '#<entry name="(Office v4|Office own)".*?</entry>#s', '', file_get_contents( $xml ) ) );
$left = file_get_contents( $new );
@unlink( $dir . '/changes.json' );
list( , $log ) = $cli( array( 'type=scm-changes', 'file1=' . $xml, 'file2=' . $new, 'out=' . $dir . '/changes.json' ) );
$j = json_decode( (string)@file_get_contents( $dir . '/changes.json' ), TRUE );
eq( array( strpos( $left, '"Office v4"' ), is_array( $j ), array_filter( $j['requests'] ?? array(), function( $r ) { return $r['method'] === 'DELETE'; } ), substr_count( json_encode( $j['warnings'] ?? array() ), 'is not deleted' ) ), array( FALSE, TRUE, array(), 2 ),
    'scm-changes: a list removed from the file by hand is not deleted in SCM, a warning names it' );

// anonymised: the mark stays
list( $rc, $log ) = $cli( array( 'type=config-anonymize', 'in=' . $xml, 'out=' . $dir . '/anon.xml' ) );
$anon = is_file( $dir . '/anon.xml' ) ? file_get_contents( $dir . '/anon.xml' ) : '';
eq( substr_count( $anon, 'scm-overrides="predefined-snippet"' ), 2, 'the mark stays in an anonymised file' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed === 0 ? 0 : 1 );
