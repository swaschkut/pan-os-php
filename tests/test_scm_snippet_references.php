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
 * SCM: a snippet uses objects of the places it is attached to - rules in one snippet, their addresses / groups /
 * services in another snippet attached to the same folder, or in a parent folder. SCM resolves the names where the
 * snippet is attached; pan-os-php left them TMP objects (a snippet saw itself and 'All' only).
 * Now (Snippet::resolveAttachedReferences, SCMCommon::resolveSnippetReferences): resolved when every place the
 * snippet is attached to finds the same object; different objects: TMP stays + warning; nowhere: TMP stays.
 * Loading a configuration file, in=scm-export:// (same loader as scm-api://) and type=scm-export-xml alike.
 * Synthetic tenant: All > F1, All > F2; snippets OBJS and RULES attached to F1, AMB attached to F1 and F2, LOOSE
 * attached nowhere.
 *
 *   php tests/test_scm_snippet_references.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';
PH::$args = array(); PH::$argv = array();

$checks = 0;
$failed = array();
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok   " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
        $failed[] = " - " . $what . "\n      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got );
}

$dir = sys_get_temp_dir() . '/scmsnipref-' . getmypid();
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$exp = $dir . '/export';
$w = function( $file, $data ) use ( $exp ) {
    $p = $exp . '/' . $file;
    if( !is_dir( dirname( $p ) ) )
        mkdir( dirname( $p ), 0700, TRUE );
    file_put_contents( $p, json_encode( $data, JSON_PRETTY_PRINT ) );
};
$id = 0;
$o = function( array $a ) use ( &$id ) { $a['id'] = 'id-' . ( ++$id ); return $a; };
$at = function( $kind, $c, $file, $data ) use ( $w ) { $w( 'config/' . $kind . '/' . $c . '/' . $file . '.json', array( 'container' => $c, 'data' => $data ) ); };

$w( 'manifest.json', array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) );
$w( 'config/01_folders.json', array( 'data' => array(
    array( 'id' => 'f-all', 'name' => 'All', 'parent' => '', 'type' => 'container' ),
    array( 'id' => 'f-1', 'name' => 'F1', 'parent' => 'All', 'type' => 'container', 'snippets' => array( 'OBJS', 'RULES', 'AMB' ) ),
    array( 'id' => 'f-2', 'name' => 'F2', 'parent' => 'All', 'type' => 'container', 'snippets' => array( 'AMB' ) ),
) ) );
$w( 'config/02_snippets.json', array( 'data' => array( array( 'id' => 's-1', 'name' => 'OBJS' ), array( 'id' => 's-2', 'name' => 'RULES' ),
    array( 'id' => 's-3', 'name' => 'AMB' ), array( 'id' => 's-4', 'name' => 'LOOSE' ) ) ) );
$w( 'config/03_devices.json', array( 'data' => array() ) );

$at( 'folders', 'All', '20_addresses', array( $o( array( 'name' => 'h-all', 'folder' => 'All', 'ip_netmask' => '192.0.2.1/32' ) ) ) );
$at( 'folders', 'F1', '20_addresses', array( $o( array( 'name' => 'h-f1', 'folder' => 'F1', 'ip_netmask' => '192.0.2.2/32' ) ),
    $o( array( 'name' => 'h-amb', 'folder' => 'F1', 'ip_netmask' => '192.0.2.3/32' ) ) ) );
$at( 'folders', 'F2', '20_addresses', array( $o( array( 'name' => 'h-amb', 'folder' => 'F2', 'ip_netmask' => '192.0.2.4/32' ) ) ) );
$at( 'snippets', 'OBJS', '20_addresses', array( $o( array( 'name' => 'h-obj', 'snippet' => 'OBJS', 'ip_netmask' => '198.51.100.1/32' ) ),
    $o( array( 'name' => 'h-obj2', 'snippet' => 'OBJS', 'ip_netmask' => '198.51.100.2/32' ) ) ) );
$at( 'snippets', 'OBJS', '21_address-groups', array( $o( array( 'name' => 'g-obj', 'snippet' => 'OBJS', 'static' => array( 'h-obj', 'h-obj2' ) ) ) ) );
$at( 'snippets', 'OBJS', '23_services', array( $o( array( 'name' => 'svc-obj', 'snippet' => 'OBJS', 'protocol' => array( 'tcp' => array( 'port' => '8443' ) ) ) ) ) );

$rule = function( $n, $s, $src, $dst, $svc ) use ( $o ) {
    return $o( array( 'name' => $n, 'snippet' => $s, 'from' => array( 'any' ), 'to' => array( 'any' ), 'source' => $src, 'destination' => $dst,
        'service' => $svc, 'application' => array( 'any' ), 'category' => array( 'any' ), 'source_user' => array( 'any' ), 'action' => 'allow' ) );
};
// RULES (attached to F1): objects of the snippet OBJS (also attached to F1), of F1 itself, of All, a value used directly
$at( 'snippets', 'RULES', '60_security-rules-pre', array(
    $rule( 'r-1', 'RULES', array( 'h-obj', 'h-f1' ), array( 'g-obj', 'h-all' ), array( 'svc-obj' ) ),
    $rule( 'r-2', 'RULES', array( '203.0.113.7' ), array( 'any' ), array( 'any' ) ) ) );
// AMB (attached to F1 and F2): h-amb is another object in F1 than in F2
$at( 'snippets', 'AMB', '60_security-rules-pre', array( $rule( 'r-amb', 'AMB', array( 'h-amb' ), array( 'any' ), array( 'any' ) ) ) );
// LOOSE (attached nowhere): no place - h-obj stays a placeholder
$at( 'snippets', 'LOOSE', '60_security-rules-pre', array( $rule( 'r-loose', 'LOOSE', array( 'h-obj' ), array( 'any' ), array( 'any' ) ) ) );

$tmpOf = function( $pan ) {
    $n = array();
    foreach( $pan->getSnippets() as $s )
    {
        foreach( $s->addressStore->all() as $a )
            if( $a->isTmpAddr() )
                $n[] = $s->name() . ':' . $a->name();
        foreach( $s->serviceStore->all() as $a )
            if( method_exists( $a, 'isTmpSrv' ) && $a->isTmpSrv() )
                $n[] = $s->name() . ':svc:' . $a->name();
    }
    sort( $n );
    return $n;
};
$wantTmp = array( 'AMB:h-amb', 'LOOSE:h-obj', 'RULES:203.0.113.7' );
$whereOf = function( $pan, $snippet, $rule, $field ) {
    $r = $pan->findSnippet( $snippet )->securityRules->find( $rule );
    $out = array();
    foreach( $r->$field->all() as $x )
        $out[] = $x->name() . '@' . $x->owner->owner->name();
    sort( $out );
    return $out;
};

// 1. in=scm-export:// (the loader of scm-api:// as well)
$run = function( string $args ) use ( $dir, $repo ) {
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $args . ' 2>&1', $out, $rc );
    return array( $rc, implode( "\n", $out ) );
};
list( $rc, $out ) = $run( 'type=address ' . escapeshellarg( 'in=scm-export://' . $exp ) . ' location=any ' . escapeshellarg( 'filter=(object is.tmp)' ) . ' actions=display' );
preg_match_all( "/object '\\x1b\\[1m([^\\x1b]+)\\x1b\\[0m'|object '([^']+)'/", $out, $m );
$names = array_values( array_filter( array_merge( $m[1], $m[2] ) ) );
sort( $names );
eq( array( $rc, $names ), array( 0, array( '203.0.113.7', 'h-amb', 'h-obj' ) ), 'scm-export://: placeholders left - a value, the name that differs (AMB), the snippet attached nowhere' );
eq( preg_match( "/Snippet 'AMB': 'h-amb' is a different object where the snippet is attached \\(F1 -> [^,]+, F2 -> [^)]+\\)/", $out ), 1,
    'scm-export://: a warning names the places of a name that differs' );

// 2. type=scm-export-xml (the config viewer import) and the configuration file loaded again
list( $rc, $out ) = $run( 'type=scm-export-xml ' . escapeshellarg( 'in=scm-export://' . $exp ) . ' out=scm.xml' );
eq( array( $rc, is_file( $dir . '/scm.xml' ) ), array( 0, TRUE ), 'type=scm-export-xml: written' );
$pan = new BuckbeakConf();
ob_start(); $pan->load_from_file( $dir . '/scm.xml' ); ob_end_clean();
eq( $tmpOf( $pan ), $wantTmp, 'file: the same placeholders left' );
eq( array( $whereOf( $pan, 'RULES', 'r-1', 'source' ), $whereOf( $pan, 'RULES', 'r-1', 'destination' ), $whereOf( $pan, 'RULES', 'r-1', 'services' ) ),
    array( array( 'h-f1@F1', 'h-obj@OBJS' ), array( 'g-obj@OBJS', 'h-all@All' ), array( 'svc-obj@OBJS' ) ),
    'file: a rule of RULES uses the address / group / service of the snippet OBJS, the address of the folder F1 and of All' );
$g = $pan->findSnippet( 'OBJS' )->addressStore->find( 'g-obj' );
$refs = array();
foreach( $g->getReferences() as $r )
    $refs[] = ( isset( $r->owner ) && is_object( $r->owner ) && method_exists( $r->owner, 'name' ) ) ? get_class( $r->owner ) . ':' . $r->owner->name() : get_class( $r );
eq( in_array( 'SecurityRule:r-1', $refs, TRUE ), TRUE, 'file: the group of OBJS has the rule of RULES as reference (where used, unused filter)' );

// 3. the file is not changed by the resolution
$before = file_get_contents( $dir . '/scm.xml' );
ob_start(); $pan->save_to_file( $dir . '/scm2.xml' ); ob_end_clean();
$a = new DOMDocument(); $a->preserveWhiteSpace = FALSE; $a->loadXML( $before );
$b = new DOMDocument(); $b->preserveWhiteSpace = FALSE; $b->load( $dir . '/scm2.xml' );
eq( $a->C14N() === $b->C14N(), TRUE, 'file: saved again unchanged (the rules keep the names)' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
