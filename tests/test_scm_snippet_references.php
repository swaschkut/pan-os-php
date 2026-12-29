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
 * SCM: which objects a snippet can use, and which value a firewall gets
 * - the snippet's own objects, the objects of 'All' and of the snippets attached to 'All' (global snippets); not the
 *   objects that exist only in the folder it is attached to or in another snippet there: placeholder + warning
 * - a folder can override such an object: the reference stays with the object of 'All', the value is the one of the
 *   folder; both count as used. Places with different values: the object of 'All' + warning
 * (Snippet::resolveReferences / effectiveObject, SCMCommon::resolveSnippetReferences, PH::scmObjectLevels)
 * Loading a configuration file, in=scm-export:// (same loader as scm-api://) and type=scm-export-xml alike.
 * Synthetic tenant: All > F1, All > F2; snippets GLOB attached to All, OBJS, RULES and OVR attached to F1, AMB attached
 * to F1 and F2, LOOSE attached nowhere.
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
    array( 'id' => 'f-all', 'name' => 'All', 'parent' => '', 'type' => 'container', 'snippets' => array( 'GLOB' ) ),
    array( 'id' => 'f-1', 'name' => 'F1', 'parent' => 'All', 'type' => 'container', 'snippets' => array( 'OBJS', 'RULES', 'AMB', 'OVR' ) ),
    array( 'id' => 'f-2', 'name' => 'F2', 'parent' => 'All', 'type' => 'container', 'snippets' => array( 'AMB' ) ),
) ) );
$w( 'config/02_snippets.json', array( 'data' => array( array( 'id' => 's-1', 'name' => 'OBJS' ), array( 'id' => 's-2', 'name' => 'RULES' ),
    array( 'id' => 's-3', 'name' => 'AMB' ), array( 'id' => 's-4', 'name' => 'LOOSE' ), array( 'id' => 's-5', 'name' => 'GLOB' ), array( 'id' => 's-6', 'name' => 'OVR' ) ) ) );
$w( 'config/03_devices.json', array( 'data' => array() ) );

$at( 'folders', 'All', '20_addresses', array( $o( array( 'name' => 'h-all', 'folder' => 'All', 'ip_netmask' => '192.0.2.1/32' ) ),
    $o( array( 'name' => 'h-amb', 'folder' => 'All', 'ip_netmask' => '192.0.2.10/32' ) ), $o( array( 'name' => 'h-ovr', 'folder' => 'All', 'ip_netmask' => '192.0.2.11/32' ) ) ) );
$svc = function( $n, $k, $c, $port ) use ( $o ) { return $o( array( 'name' => $n, $k => $c, 'protocol' => array( 'tcp' => array( 'port' => $port ) ) ) ); };
$at( 'folders', 'All', '23_services', array( $svc( 'svc-ovr', 'folder', 'All', '1001' ) ) );
$at( 'folders', 'F1', '23_services', array( $svc( 'svc-ovr', 'folder', 'F1', '1002' ), $svc( 'svc-glob', 'folder', 'F1', '1004' ), $svc( 'svc-own', 'folder', 'F1', '1006' ),
    $svc( 'svc-idle', 'folder', 'F1', '1007' ) ) );
// GLOB is attached to All: every snippet can use its objects
$at( 'snippets', 'GLOB', '20_addresses', array( $o( array( 'name' => 'h-glob', 'snippet' => 'GLOB', 'ip_netmask' => '198.51.100.9/32' ) ) ) );
$at( 'snippets', 'GLOB', '23_services', array( $svc( 'svc-glob', 'snippet', 'GLOB', '1003' ) ) );
$at( 'folders', 'F1', '20_addresses', array( $o( array( 'name' => 'h-f1', 'folder' => 'F1', 'ip_netmask' => '192.0.2.2/32' ) ),
    $o( array( 'name' => 'h-amb', 'folder' => 'F1', 'ip_netmask' => '192.0.2.3/32' ) ), $o( array( 'name' => 'h-ovr', 'folder' => 'F1', 'ip_netmask' => '192.0.2.12/32' ) ) ) );
$at( 'folders', 'F2', '20_addresses', array( $o( array( 'name' => 'h-amb', 'folder' => 'F2', 'ip_netmask' => '192.0.2.4/32' ) ) ) );
$at( 'snippets', 'OBJS', '20_addresses', array( $o( array( 'name' => 'h-obj', 'snippet' => 'OBJS', 'ip_netmask' => '198.51.100.1/32' ) ),
    $o( array( 'name' => 'h-obj2', 'snippet' => 'OBJS', 'ip_netmask' => '198.51.100.2/32' ) ) ) );
$at( 'snippets', 'OBJS', '21_address-groups', array( $o( array( 'name' => 'g-obj', 'snippet' => 'OBJS', 'static' => array( 'h-obj', 'h-obj2' ) ) ) ) );
$at( 'snippets', 'OBJS', '23_services', array( $o( array( 'name' => 'svc-obj', 'snippet' => 'OBJS', 'protocol' => array( 'tcp' => array( 'port' => '8443' ) ) ) ) ) );

$rule = function( $n, $s, $src, $dst, $svc ) use ( $o ) {
    return $o( array( 'name' => $n, 'snippet' => $s, 'from' => array( 'any' ), 'to' => array( 'any' ), 'source' => $src, 'destination' => $dst,
        'service' => $svc, 'application' => array( 'any' ), 'category' => array( 'any' ), 'source_user' => array( 'any' ), 'action' => 'allow' ) );
};
// RULES (attached to F1): objects only in the snippet OBJS (also attached to F1) and only in F1 - not available; of All; a value used directly
$at( 'snippets', 'RULES', '60_security-rules-pre', array(
    $rule( 'r-1', 'RULES', array( 'h-obj', 'h-f1' ), array( 'g-obj', 'h-all' ), array( 'svc-obj' ) ),
    $rule( 'r-2', 'RULES', array( '203.0.113.7' ), array( 'any' ), array( 'any' ) ) ) );
// AMB (attached to F1 and F2): h-amb of All is overridden differently in F1 and F2
$at( 'snippets', 'AMB', '60_security-rules-pre', array( $rule( 'r-amb', 'AMB', array( 'h-amb' ), array( 'any' ), array( 'any' ) ) ) );
// OVR (attached to F1): F1 overrides objects of All, of GLOB and of OVR itself - in a rule and in a group
$at( 'snippets', 'OVR', '23_services', array( $svc( 'svc-own', 'snippet', 'OVR', '1005' ) ) );
$at( 'snippets', 'OVR', '24_service-groups', array( $o( array( 'name' => 'sg-ovr', 'snippet' => 'OVR', 'members' => array( 'svc-ovr', 'svc-glob', 'svc-own' ) ) ) ) );
$at( 'snippets', 'OVR', '60_security-rules-pre', array( $rule( 'r-ovr', 'OVR', array( 'h-ovr' ), array( 'any' ), array( 'sg-ovr' ) ) ) );
// LOOSE (attached nowhere): All and GLOB, h-obj is not available
$at( 'snippets', 'LOOSE', '60_security-rules-pre', array( $rule( 'r-loose', 'LOOSE', array( 'h-obj', 'h-all', 'h-glob' ), array( 'any' ), array( 'any' ) ) ) );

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
$wantTmp = array( 'LOOSE:h-obj', 'RULES:203.0.113.7', 'RULES:g-obj', 'RULES:h-f1', 'RULES:h-obj', 'RULES:svc:svc-obj' );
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
eq( array( $rc, $names ), array( 0, array( '203.0.113.7', 'g-obj', 'h-f1', 'h-obj', 'h-obj' ) ), 'scm-export://: placeholders left - a value, names that exist only in a folder / in a snippet not attached to All' );
eq( array( strpos( $out, "Snippet 'RULES': 'h-f1' exists only in F1 - " ) !== FALSE, strpos( $out, "Snippet 'RULES': 'h-obj', 'g-obj' exists only in snippet OBJS - " ) !== FALSE,
        strpos( $out, "Snippet 'LOOSE': 'h-obj' exists only in snippet OBJS - " ) !== FALSE, substr_count( $out, ' exists only in ' ), strpos( $out, "'203.0.113.7' exists" ) ),
    array( TRUE, TRUE, TRUE, 3, FALSE ), 'scm-export://: a warning names where the object exists, none for a value' );
eq( preg_match( "/Snippet 'AMB': 'h-amb' is overridden differently where the snippet is attached \\(F1 -> [^,]+, F2 -> [^)]+\\) - a report of the snippet shows the object of [^\n]*All/", $out ), 1,
    'scm-export://: a warning names the places with different values' );

// 2. type=scm-export-xml (the config viewer import) and the configuration file loaded again
list( $rc, $out ) = $run( 'type=scm-export-xml ' . escapeshellarg( 'in=scm-export://' . $exp ) . ' out=scm.xml' );
eq( array( $rc, is_file( $dir . '/scm.xml' ) ), array( 0, TRUE ), 'type=scm-export-xml: written' );
$pan = new BuckbeakConf();
ob_start(); $pan->load_from_file( $dir . '/scm.xml' ); ob_end_clean();
eq( $tmpOf( $pan ), $wantTmp, 'file: the same placeholders left' );
eq( array( $whereOf( $pan, 'RULES', 'r-1', 'source' ), $whereOf( $pan, 'RULES', 'r-1', 'destination' ), $whereOf( $pan, 'RULES', 'r-1', 'services' ) ),
    array( array( 'h-f1@RULES', 'h-obj@RULES' ), array( 'g-obj@RULES', 'h-all@All' ), array( 'svc-obj@RULES' ) ),
    'file: a rule of RULES gets the address of All, not the objects of F1 and OBJS' );
eq( array( $whereOf( $pan, 'LOOSE', 'r-loose', 'source' ), $whereOf( $pan, 'AMB', 'r-amb', 'source' ), $whereOf( $pan, 'OVR', 'r-ovr', 'source' ) ),
    array( array( 'h-all@All', 'h-glob@GLOB', 'h-obj@LOOSE' ), array( 'h-amb@All' ), array( 'h-ovr@All' ) ),
    'file: All and the global snippet also for a snippet attached nowhere; an overridden object: the reference stays with All' );

// 2b. the value: the override of the folder, for the file and for the export alike
$ruleOf = function( $s, $r ) use ( $pan ) { return $pan->findSnippet( $s )->securityRules->find( $r ); };
$un = array();
eq( array( RuleCallContext::AddressResolveSummaryNEW( $ruleOf( 'OVR', 'r-ovr' ), 'source', $un ), RuleCallContext::ServiceResolveSummary( $ruleOf( 'OVR', 'r-ovr' ) ) ),
    array( array( '192.0.2.12' ), array( 'tcp/1002', 'tcp/1004', 'tcp/1006' ) ), 'file: summary of a snippet rule - the values F1 overrides (All, global snippet, own object; in a group too)' );
eq( array( RuleCallContext::AddressResolveSummaryNEW( $ruleOf( 'AMB', 'r-amb' ), 'source', $un ), RuleCallContext::AddressResolveSummaryNEW( $ruleOf( 'AMB', 'r-amb' ), 'source', $un, $pan->findContainer( 'F1' ) ),
        RuleCallContext::AddressResolveSummaryNEW( $ruleOf( 'AMB', 'r-amb' ), 'source', $un, $pan->findContainer( 'F2' ) ) ),
    array( array( '192.0.2.10' ), array( '192.0.2.3' ), array( '192.0.2.4' ) ), 'file: different values - All for the snippet, F1 and F2 each their own' );
$connector = new PanSCMExportConnector( $exp );
$panE = new BuckbeakConf();
$doc = new DOMDocument();
$doc->load( $repo . '/utils/develop/buckbeak_baseconfig.xml' );
ob_start(); $panE->load_from_domxml( $doc ); $connector->loadAll( $panE ); ob_end_clean();
$r = $panE->findSnippet( 'OVR' )->securityRules->find( 'r-ovr' );
eq( array( RuleCallContext::AddressResolveSummaryNEW( $r, 'source', $un ), RuleCallContext::ServiceResolveSummary( $r ), $whereOf( $panE, 'AMB', 'r-amb', 'source' ), $whereOf( $panE, 'RULES', 'r-1', 'source' ) ),
    array( array( '192.0.2.12' ), array( 'tcp/1002', 'tcp/1004', 'tcp/1006' ), array( 'h-amb@All' ), array( 'h-f1@RULES', 'h-obj@RULES' ) ), 'scm-export://: the same objects and values as the file' );

// 2c. unused: the object of All (it has to exist) and the overriding ones are used
$unused = function( $type, $place, $name ) use ( $pan ) {
    $l = $pan->findContainer( $place ) ?? $pan->findSnippet( $place );
    $o = $l->$type->find( $name, null, FALSE );
    return array( $o->objectIsUnused(), $o->objectIsUnusedRecursive() );
};
eq( array( $unused( 'addressStore', 'All', 'h-ovr' ), $unused( 'addressStore', 'F1', 'h-ovr' ), $unused( 'addressStore', 'F2', 'h-amb' ), $unused( 'serviceStore', 'GLOB', 'svc-glob' ),
        $unused( 'serviceStore', 'F1', 'svc-glob' ), $unused( 'serviceStore', 'F1', 'svc-own' ) ), array_fill( 0, 6, array( FALSE, FALSE ) ), 'unused: not the object a snippet refers to, not its override in a folder' );
eq( array( $unused( 'serviceStore', 'F1', 'svc-idle' ), $unused( 'addressStore', 'F1', 'h-f1' ) ), array_fill( 0, 2, array( TRUE, TRUE ) ), 'unused: an object nobody uses, an object of F1 a snippet names but cannot use' );
$g = $pan->findContainer( 'All' )->addressStore->find( 'h-all' );
$refs = array();
foreach( $g->getReferences() as $r )
    $refs[] = ( isset( $r->owner ) && is_object( $r->owner ) && method_exists( $r->owner, 'name' ) ) ? get_class( $r->owner ) . ':' . $r->owner->name() : get_class( $r );
eq( in_array( 'SecurityRule:r-1', $refs, TRUE ), TRUE, 'file: the address of All has the rule of RULES as reference (where used)' );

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
