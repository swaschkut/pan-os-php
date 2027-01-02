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
 * The URL categories of a rule:
 *  - SCM export ( in=scm-export:// ) and XML file: the rule has the objects ( custom category, list, predefined category ),
 *    also a rule of a snippet that names a category of 'All' - where used, is.unused, delete
 *  - type=rule-merger additionalmatch=urlcategory: rules with different categories pan-os-php does not know are not merged
 * and the arguments shadow-bpjsonfile= / shadow-json= with capital letters in the path. Synthetic data.
 *
 *   php tests/test_scm_rule_url_category.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
$dir = sys_get_temp_dir() . '/Url-Cat-' . getmypid();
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
$cli = function( array $args ) use ( $repo, $dir ): array {
    $out = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . implode( ' ', array_map( 'escapeshellarg', $args ) ) . ' 2>&1', $out, $rc );
    return array( $rc, implode( "\n", $out ) );
};
$folder = function( $id, $name, $parent, $snippets = array() ) { return array( 'id' => $id, 'name' => $name, 'parent' => $parent, 'type' => 'container', 'snippets' => $snippets ); };
$w( 'manifest.json', array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) );
$w( 'config/01_folders.json', array( 'data' => array( $folder( 'f1', 'All', '' ), $folder( 'f2', 'ngfw-shared', 'All', array( 'SNIP' ) ), $folder( 'f3', 'SITE', 'ngfw-shared' ) ) ) );
$w( 'config/02_snippets.json', array( 'data' => array( array( 'id' => 's1', 'name' => 'SNIP', 'type' => 'custom' ) ) ) );
$w( 'config/03_devices.json', array( 'data' => array() ) );
$cat = function( $id, $name ) { return array( 'id' => $id, 'name' => $name, 'folder' => 'All', 'type' => 'URL List', 'list' => array( $id . '.example.com/' ) ); };
$w( 'config/folders/All/25_url-categories.json', array( 'container' => 'All', 'data' => array( $cat( 'c1', 'Cat-Used' ), $cat( 'c2', 'Cat-Snip' ), $cat( 'c3', 'Cat-Free' ) ) ) );
$w( 'config/folders/All/31_external-dynamic-lists.json', array( 'container' => 'All', 'data' => array( array( 'id' => 'e1', 'name' => 'List-URL', 'folder' => 'All', 'type' => array( 'url' => array( 'url' => 'https://lists.example.com/u' ) ) ) ) ) );
$rule = function( $name, $key, $place, array $category ) { return array( 'id' => 'r-' . $name, 'name' => $name, $key => $place, 'from' => array( 'any' ), 'to' => array( 'any' ), 'source' => array( 'any' ),
    'destination' => array( 'any' ), 'service' => array( 'any' ), 'application' => array( 'any' ), 'category' => $category, 'action' => 'allow' ); };
$w( 'config/folders/SITE/84_security-rules-pre.json', array( 'container' => 'SITE', 'data' => array( $rule( 'site', 'folder', 'SITE', array( 'List-URL', 'gambling', 'not-known', 'Cat-Used' ) ), $rule( 'site-any', 'folder', 'SITE', array( 'any' ) ) ) ) );
$w( 'config/snippets/SNIP/84_security-rules-pre.json', array( 'container' => 'SNIP', 'data' => array( $rule( 'snip', 'snippet', 'SNIP', array( 'Cat-Snip' ) ) ) ) );
$xml = $dir . '/tenant.xml';
$cli( array( 'type=scm-export-xml', 'in=' . $dir . '/export', 'out=' . $xml ) );
eq( is_file( $xml ), TRUE, 'the XML of the export is written' );

foreach( array( 'XML file' => $xml, 'export' => 'scm-export://' . $dir . '/export' ) as $from => $in )
{
    foreach( array( 'securityprofile', 'rule' ) as $type )
    {
        $code = 'require ' . var_export( $repo . '/lib/pan_php_framework.php', TRUE ) . '; require_once ' . var_export( $repo . '/utils/lib/UTIL.php', TRUE ) . ';'
            . '$argv = array( "x", ' . var_export( 'in=' . $in, TRUE ) . ', "location=any", "actions=display" ); $argc = count( $argv ); PH::$argv = $argv; ob_start(); $u = new UTIL( ' . var_export( $type, TRUE ) . ', $argv, $argc, "x" ); ob_end_clean();'
            . '$o = array(); foreach( array( $u->pan->findContainer( "SITE" ), $u->pan->findSnippet( "SNIP" ) ) as $p ) foreach( $p->securityRules->rules() as $r )'
            . ' $o[$r->name()] = array( array_map( function( $c ) { return get_class( $c ) . " " . $c->name(); }, $r->urlCategories->getAll() ), $r->urlCategories->memberNames() );'
            . 'echo "RESULT " . json_encode( $o ) . "\n";';
        $out = array();
        exec( escapeshellarg( PHP_BINARY ) . ' -r ' . escapeshellarg( $code ) . ' 2>&1', $out );
        $line = array_values( preg_grep( '/^RESULT /', $out ) );
        $got = json_decode( substr( $line[0] ?? 'RESULT null', 7 ), TRUE );
        $list = $from === 'export' && $type === 'securityprofile' ? array() : array( 'EDL List-URL' );   // this type does not load the lists
        eq( $got['site'] ?? null, array( array_merge( $list, array( 'PredefinedSecurityProfileURL gambling', 'customURLProfile Cat-Used' ) ), array( 'List-URL', 'gambling', 'not-known', 'Cat-Used' ) ), $from . ', type=' . $type . ': the rule of a folder has the objects, in the order of the rule' );
        eq( $got['snip'][0] ?? null, array( 'customURLProfile Cat-Snip' ), $from . ', type=' . $type . ": the rule of a snippet has the category of 'All'" );
        eq( $got['site-any'][0] ?? null, array(), $from . ', type=' . $type . ': any stays any' );
    }
    list( , $log ) = $cli( array( 'type=securityprofile', 'in=' . $in, 'location=any', 'securityprofiletype=custom-url-category', 'actions=display', 'filter=(object is.unused) and (name regex /^Cat-/)' ) );
    preg_match_all( "/object '(Cat-[^']+)'/", $log, $m );
    eq( array_values( array_unique( $m[1] ) ), array( 'Cat-Free' ), $from . ': is.unused finds only the category no rule names' );
}

// ---- rule-merger
$r = function( $name, $ip, $category ) { return '<entry name="' . $name . '"><from><member>any</member></from><to><member>any</member></to><source><member>' . $ip . '</member></source><destination><member>any</member></destination>'
    . '<service><member>any</member></service><application><member>any</member></application><source-user><member>any</member></source-user><category><member>' . $category . '</member></category><action>allow</action></entry>'; };
file_put_contents( $dir . '/fw.xml', '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><network/><vsys><entry name="vsys1"><zone/><rulebase><security><rules>'
    . $r( 'r1', '192.0.2.1', 'new-category-a' ) . $r( 'r2', '192.0.2.2', 'new-category-b' ) . $r( 'r3', '192.0.2.3', 'new-category-b' ) . '</rules></security></rulebase></entry></vsys></entry></devices></config>' );
$cli( array( 'type=rule-merger', 'in=' . $dir . '/fw.xml', 'out=' . $dir . '/merged.xml', 'location=vsys1', 'method=matchFromToDstSvcApp', 'additionalmatch=urlcategory' ) );
$doc = new DOMDocument();
@$doc->load( $dir . '/merged.xml' );
$merged = array();
foreach( ( new DOMXPath( $doc ) )->query( '//security/rules/entry' ) as $e )
    $merged[] = array( $e->getElementsByTagName( 'source' )->item( 0 )->getElementsByTagName( 'member' )->length, trim( $e->getElementsByTagName( 'category' )->item( 0 )->textContent ) );
eq( $merged, array( array( 1, 'new-category-a' ), array( 2, 'new-category-b' ) ), 'rule-merger: only the rules with the same unknown category are merged' );

// ---- a path with capital letters
mkdir( $dir . '/My-Files' );
copy( $repo . '/utils/api/v1/bp/scm_bp_sp_panw.json', $dir . '/My-Files/BP=Own.json' );
list( $rc, $log ) = $cli( array( 'type=stats', 'in=' . $dir . '/fw.xml', 'shadow-bpjsonfile=' . $dir . '/My-Files/BP=Own.json' ) );
eq( array( $rc, strpos( $log, 'Failed to open stream' ) ), array( 0, FALSE ), 'shadow-bpjsonfile=: the path keeps capital letters and =' );
list( $rc, $log ) = $cli( array( 'type=address', 'in=' . $dir . '/fw.xml', 'location=any', 'actions=display', 'shadow-json=My-Files/Result.json' ) );
eq( glob( $dir . '/My-Files/[Rr]esult.json' ), array( $dir . '/My-Files/Result.json' ), 'shadow-json=: the file name keeps capital letters' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed === 0 ? 0 : 1 );
