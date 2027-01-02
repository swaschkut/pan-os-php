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
 * SCM, read from an XML file: a folder that overrides a zone of a folder above / of a snippet attached there - its rules
 * use its own zone, as read from the export. The zones of a folder were loaded after its rules: where used, is.unused,
 * delete and name-rename worked on the zone further up. Synthetic tenant.
 *
 *   php tests/test_scm_folder_zone_override.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
PH::$shadow_scm_no_internal_api = TRUE;
$dir = sys_get_temp_dir() . '/scmfzo-' . getmypid();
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
$fw = '001122334455';
$folder = function( $id, $name, $parent, $type = 'container', $snippets = array() ) { return array( 'id' => $id, 'name' => $name, 'parent' => $parent, 'type' => $type, 'snippets' => $snippets ); };
$w( 'manifest.json', array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) );
$w( 'config/01_folders.json', array( 'data' => array( $folder( 'f1', 'All', '' ), $folder( 'f2', 'ngfw-shared', 'All', 'container', array( 'SNIP' ) ), $folder( 'f3', 'PARENT', 'ngfw-shared' ),
    $folder( 'f4', 'CHILD', 'PARENT' ), $folder( 'f5', 'INHERIT', 'PARENT' ), $folder( 'f6', $fw, 'PARENT', 'on-prem' ) ) ) );
$w( 'config/02_snippets.json', array( 'data' => array( array( 'id' => 's1', 'name' => 'SNIP', 'type' => 'custom' ) ) ) );
$w( 'config/03_devices.json', array( 'data' => array( array( 'name' => $fw, 'folder' => 'PARENT' ) ) ) );
$n = 0;
$zones = function( $sub, $place, $key, array $names ) use ( $w, &$n ) {
    $w( 'config/' . $sub . '/' . $place . '/50_zones.json', array( 'container' => $place, 'data' => array_map( function( $z ) use ( $place, $key, &$n ) {
        return array( 'id' => 'z' . ++$n, 'name' => $z, $key => $place, 'network' => array( 'layer3' => array() ) ); }, $names ) ) );
};
$zones( 'folders', 'PARENT', 'folder', array( 'Trust' ) );
$zones( 'folders', 'CHILD', 'folder', array( 'Trust', 'OnlyChild', 'FromSnip' ) );
$zones( 'folders', $fw, 'device', array( 'Trust' ) );
$zones( 'snippets', 'SNIP', 'snippet', array( 'FromSnip', 'SnipOwn' ) );
$rule = function( $name, $key, $place, $zone ) { return array( 'id' => 'r-' . $name, 'name' => $name, $key => $place, 'from' => array( $zone ), 'to' => array( 'any' ), 'source' => array( 'any' ),
    'destination' => array( 'any' ), 'service' => array( 'any' ), 'application' => array( 'any' ), 'action' => 'allow' ); };
$w( 'config/folders/CHILD/84_security-rules-pre.json', array( 'container' => 'CHILD', 'data' => array( $rule( 'sec-child', 'folder', 'CHILD', 'Trust' ), $rule( 'sec-only', 'folder', 'CHILD', 'OnlyChild' ), $rule( 'sec-snip-zone', 'folder', 'CHILD', 'FromSnip' ) ) ) );
$w( 'config/folders/CHILD/85_security-rules-post.json', array( 'container' => 'CHILD', 'data' => array( $rule( 'sec-post', 'folder', 'CHILD', 'Trust' ) ) ) );
$nat = $rule( 'nat-child', 'folder', 'CHILD', 'Trust' );
$nat['service'] = 'any';
$w( 'config/folders/CHILD/88_nat-rules-pre.json', array( 'container' => 'CHILD', 'data' => array( $nat ) ) );
$dec = array( 'action' => 'no-decrypt', 'type' => array( 'ssl_forward_proxy' => array() ), 'category' => array( 'any' ) ) + $rule( 'dec-child', 'folder', 'CHILD', 'Trust' );
$w( 'config/folders/CHILD/86_decryption-rules-pre.json', array( 'container' => 'CHILD', 'data' => array( $dec ) ) );
$w( 'config/folders/INHERIT/84_security-rules-pre.json', array( 'container' => 'INHERIT', 'data' => array( $rule( 'sec-inherit', 'folder', 'INHERIT', 'Trust' ) ) ) );
$w( 'config/folders/' . $fw . '/84_security-rules-pre.json', array( 'container' => $fw, 'data' => array( $rule( 'sec-fw', 'device', $fw, 'Trust' ) ) ) );
$w( 'config/snippets/SNIP/84_security-rules.json', array( 'container' => 'SNIP', 'data' => array( $rule( 'sec-snip', 'snippet', 'SNIP', 'SnipOwn' ) ) ) );

$tool = function( array $args ) use ( $repo, $dir ): string {
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . implode( ' ', array_map( 'escapeshellarg', $args ) ) . ' 2>&1', $log );
    return implode( "\n", $log );
};
$tool( array( 'type=scm-export-xml', 'in=scm-export://' . $dir . '/export', 'out=' . $dir . '/a.xml' ) );

/** place/zone => the rules that use it, of a file */
$uses = function( string $file ): array {
    $pan = new BuckbeakConf();
    ob_start();
    $pan->load_from_file( $file );
    ob_end_clean();
    $out = array();
    foreach( array( $pan->findContainer( 'PARENT' ), $pan->findContainer( 'CHILD' ), $pan->findDeviceOnPrem( '001122334455' ), $pan->findSnippet( 'SNIP' ) ) as $place )
        foreach( $place->zoneStore->zones() as $zone )
        {
            $names = array_unique( array_map( function( $r ) { return $r->owner->name(); }, array_values( $zone->getReferences() ) ) );
            sort( $names );
            $out[$place->name() . '/' . $zone->name()] = $names;
        }
    ksort( $out );
    return $out;
};
$got = $uses( $dir . '/a.xml' );
eq( $got['CHILD/Trust'] ?? null, array( 'dec-child', 'nat-child', 'sec-child', 'sec-post' ), 'a zone of the parent folder overridden: the rules of the folder (security pre / post, NAT, decryption) use its own zone' );
eq( $got['PARENT/Trust'] ?? null, array( 'sec-inherit' ), 'the zone of the parent folder: only the rule of the folder that inherits it' );
eq( array( $got['CHILD/FromSnip'] ?? null, $got['SNIP/FromSnip'] ?? null ), array( array( 'sec-snip-zone' ), array() ), 'a zone of a snippet attached further up overridden: the own zone' );
eq( array( $got['CHILD/OnlyChild'] ?? null, $got['001122334455/Trust'] ?? null, $got['SNIP/SnipOwn'] ?? null, count( $got ) ), array( array( 'sec-only' ), array( 'sec-fw' ), array( 'sec-snip' ), 7 ),
    'as before: a zone only the folder has, the zone of a firewall, of a snippet; every zone once' );

// the same as the config viewer runs it: type=zone in=<version>.xml
$unused = $tool( array( 'type=zone', 'in=a.xml', 'location=any', 'filter=(object is.unused)', 'actions=display' ) );
preg_match_all( "/^\s+- object '([^']+)'/m", $unused, $m );
eq( $m[1], array( 'FromSnip' ), 'is.unused: only the zone of the snippet, not the zones the rules of the folder use' );
$from = function( string $file ) use ( $dir ): array {
    $d = new DOMDocument();
    $d->load( $dir . '/' . $file );
    $x = new DOMXPath( $d );
    $out = array();
    foreach( array( 'sec-child', 'nat-child', 'sec-inherit', 'sec-fw' ) as $r )
        $out[$r] = $x->evaluate( 'string(//rules/entry[@name="' . $r . '"]/from/member)' );
    return $out;
};
$tool( array( 'type=zone', 'in=a.xml', 'out=b.xml', 'location=CHILD', 'filter=(name eq Trust)', 'actions=name-rename:New' ) );
eq( $from( 'b.xml' ), array( 'sec-child' => 'New', 'nat-child' => 'New', 'sec-inherit' => 'Trust', 'sec-fw' => 'Trust' ), 'name-rename of the own zone: the rules of the folder are changed, no other' );
$tool( array( 'type=zone', 'in=a.xml', 'out=c.xml', 'location=PARENT', 'filter=(name eq Trust)', 'actions=name-rename:New' ) );
eq( $from( 'c.xml' ), array( 'sec-child' => 'Trust', 'nat-child' => 'Trust', 'sec-inherit' => 'New', 'sec-fw' => 'Trust' ), 'name-rename of the zone above: the rules of the folder with its own zone stay' );
$del = $tool( array( 'type=zone', 'in=a.xml', 'out=d.xml', 'location=CHILD', 'filter=(name eq Trust)', 'actions=delete' ) );
$d = new DOMDocument();
$d->load( $dir . '/d.xml' );
$x = new DOMXPath( $d );
eq( array( strpos( $del, 'used by other objects' ) !== FALSE, $x->query( '//entry[@name="CHILD"]/zone/entry[@name="Trust"]' )->length ), array( TRUE, 1 ), 'delete: the zone in use is not deleted' );
// loading changes nothing in the file
$tool( array( 'type=zone', 'in=a.xml', 'out=e.xml', 'location=any', 'actions=display' ) );
$tool( array( 'type=zone', 'in=e.xml', 'out=f.xml', 'location=any', 'actions=display' ) );
eq( array( $from( 'e.xml' ), sha1_file( $dir . '/e.xml' ) ), array( $from( 'a.xml' ), sha1_file( $dir . '/f.xml' ) ), 'load and save: the rules and the file stay as they are' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
