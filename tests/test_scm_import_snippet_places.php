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
 * SCM import ( scm-export:// - the same loader as scm-api:// ): the rule list of a folder holds one element per snippet
 * attached there, in the rule order - id, name ( the snippet ), folder, policy_type, nothing else. It is the place of
 * the rules of the snippet, no rule. Before it was loaded as a rule ( security: "allow any to any" ).
 * Synthetic export ( tests/scm_test_export.php ) with: All - pre list <snip-obj>, a-rule; post list <snip-obj>;
 * snippet snip-obj - pre rule s-pre, post rule s-post.
 *
 *   php tests/test_scm_import_snippet_places.php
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

$dir = sys_get_temp_dir() . '/scmimportplaces-' . getmypid();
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
$rule = function( $name, $key, $container ) {
    return array( 'id' => 'id-' . $name, 'name' => $name, $key => $container, 'from' => array( 'any' ), 'to' => array( 'any' ), 'source' => array( 'any' ),
        'destination' => array( 'any' ), 'service' => array( 'any' ), 'application' => array( 'any' ), 'category' => array( 'any' ), 'source_user' => array( 'any' ), 'action' => 'deny' );
};
$place = array( 'id' => 'id-place', 'name' => 'snip-obj', 'folder' => 'All', 'policy_type' => 'Security' );
$w( 'folders/All/60_security-rules-pre', array( $place, $rule( 'a-rule', 'folder', 'All' ) ) );
$w( 'folders/All/60_security-rules-post', array( $place ) );
$w( 'snippets/snip-obj/60_security-rules-pre', array( $rule( 's-pre', 'snippet', 'snip-obj' ) ) );
$w( 'snippets/snip-obj/60_security-rules-post', array( $rule( 's-post', 'snippet', 'snip-obj' ) ) );

exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' )
    . ' type=rule ruletype=security ' . escapeshellarg( 'in=scm-export://' . $export ) . ' out=scm.xml location=All actions=display 2>&1', $out, $rc );
$out = implode( "\n", $out );
eq( array( $rc, strpos( $out, "Container:All / RuleStore:Security' that holds 1 rules" ) !== FALSE, strpos( $out, "Rule named 'snip-obj'" ) !== FALSE,
    strpos( $out, 'pre: snip-obj post: snip-obj' ) !== FALSE ), array( 0, TRUE, FALSE, TRUE ),
    'import: All holds 1 rule, the element of the snippet is no rule, its places ( pre and post ) are listed' );

$doc = new DOMDocument();
$doc->load( $dir . '/scm.xml' );
$xp = new DOMXPath( $doc );
$entries = function( $base ) use ( $xp, $doc ) {
    $n = array();
    foreach( $xp->query( "/config/devices/entry/container/entry[@name='All']/" . $base . "/security/rules/entry" ) as $e )
        $n[] = $e->getAttribute( 'name' ) . ( $e->childNodes->length === 0 ? ' (place)' : '' );
    return $n;
};
eq( array( $entries( 'pre-rulebase' ), $entries( 'post-rulebase' ) ), array( array( 'snip-obj (place)', 'a-rule' ), array( 'snip-obj (place)' ) ),
    'saved XML: the place of the snippet as an empty entry at its position, no invented rule content' );

require_once $repo . '/lib/pan_php_framework.php';
PH::$args = array();
PH::$argv = array();
$pan = new BuckbeakConf();
$pan->load_from_file( $dir . '/scm.xml' );
$names = function( array $rules ) { return array_map( function( $r ) { return $r->name() . '@' . $r->owner->owner->name(); }, array_values( $rules ) ); };
eq( $names( $pan->findContainer( 'All' )->securityRules->resultingRuleSet() ), array( 's-pre@snip-obj', 'a-rule@All', 's-post@snip-obj' ),
    'the saved XML loaded: rule order of All - the pre rule of the snippet, the rule of All, the post rule of the snippet' );
$inherited = $names( $pan->findContainer( 'RULES' )->securityRules->resultingRuleSet() );
eq( array( array_slice( $inherited, 0, 2 ), array_slice( $inherited, -1 ) ), array( array( 's-pre@snip-obj', 'a-rule@All' ), array( 's-post@snip-obj' ) ),
    'a folder below ( RULES ): the snippet rules of All on top / at the end of its rule order' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
