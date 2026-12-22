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
 * type=scm-export-xml: what of the export has to be in the XML (synthetic export)
 * - a group of a snippet with a member of 'All' (loaded after the snippet): the member
 *   stays in the group, the reference is resolved; a member that exists nowhere stays by name and is reported
 * - zones, application filters and groups named by a rule of the same place, a group named by a group before it
 * - the predefined profiles 'best-practice' (owner "predefined", config/snippets/predefined/) named by a profile group and a decryption rule
 * - decryption profiles, HIP objects, HIP profiles; the HIP profiles of security rules
 * - profiles of the same name in a parent and a child folder: both
 * - the coverage at the end: per type the objects of the export that are not in the XML, types not converted
 * and type=profile: the settings of the profiles
 *
 *   php tests/test_scm_export_xml_coverage.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/tests/scm_test_export.php';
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

$dir = sys_get_temp_dir() . '/scmxmlcov-' . getmypid();
mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$export = $dir . '/export';
scmTestWriteExport( $export );
$w = function( string $rel, string $kind, string $container, array $data ) use ( $export ) {
    foreach( $data as $i => $o )
        $data[$i] = $o + array( 'id' => 'id-' . str_replace( '/', '-', $rel ) . '-' . $i, $kind => $container );
    $p = $export . '/config/' . $rel . '.json';
    if( !is_dir( dirname( $p ) ) )
        mkdir( dirname( $p ), 0700, TRUE );
    file_put_contents( $p, json_encode( array( 'container' => $container, 'data' => $data ) ) );
};
$run = function( string $args ) use ( $repo, $dir ) {
    $out = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $args . ' 2>&1', $out, $rc );
    return array( $rc, implode( "\n", $out ) );
};

$w( 'folders/All/23_services', 'folder', 'All', array( array( 'name' => 'svc-all', 'protocol' => array( 'tcp' => array( 'port' => '81' ) ) ) ) );
$w( 'snippets/snip-obj/23_services', 'snippet', 'snip-obj', array( array( 'name' => 'svc-snip', 'protocol' => array( 'tcp' => array( 'port' => '82' ) ) ) ) );
$w( 'snippets/snip-obj/24_service-groups', 'snippet', 'snip-obj', array( array( 'name' => 'sg-snip', 'members' => array( 'svc-snip', 'svc-all' ) ),
    array( 'name' => 'sg-gone', 'members' => array( 'svc-snip', 'svc-nowhere' ) ) ) );
$w( 'snippets/snip-obj/21_address-groups', 'snippet', 'snip-obj', array( array( 'name' => 'ag-snip', 'static' => array( 'h-snip', 'h-all' ) ) ) );
foreach( array( 'All' => 'tls1-0', 'OBJ' => 'tls1-2' ) as $c => $min )
{
    $w( 'folders/' . $c . '/80_decryption-profiles', 'folder', $c, array( array( 'name' => 'dec-same', 'ssl_forward_proxy' => array( 'block_expired_certificate' => TRUE ),
        'ssl_protocol_settings' => array( 'min_version' => $min, 'enc_algo_3des' => FALSE ) ) ) );
    $w( 'folders/' . $c . '/78_file-blocking-profiles', 'folder', $c, array( array( 'name' => 'fb-same', 'rules' => array( array( 'name' => 'r1', 'application' => array( 'any' ),
        'file_type' => array( 'any' ), 'direction' => 'both', 'action' => 'alert' ) ) ) ) );
    $w( 'folders/' . $c . '/79_url-access-profiles', 'folder', $c, array( array( 'name' => 'url-same', 'block' => array( 'gambling' ) ) ) );
    $w( 'folders/' . $c . '/83_profile-groups', 'folder', $c, array( array( 'name' => 'pg-same', 'file_blocking' => array( 'fb-same' ) ) ) );
}
$w( 'folders/All/61_decryption-rules-pre', 'folder', 'All', array( array( 'name' => 'd-all', 'from' => array( 'any' ), 'to' => array( 'any' ), 'source' => array( 'any' ),
    'destination' => array( 'any' ), 'service' => array( 'any' ), 'category' => array( 'any' ), 'source_user' => array( 'any' ), 'action' => 'decrypt', 'profile' => 'dec-same',
    'type' => array( 'ssl_forward_proxy' => new stdClass() ) ) ) );
$w( 'folders/All/32_hip-objects', 'folder', 'All', array( array( 'name' => 'hip-o', 'description' => 'synthetic',
    'host_info' => array( 'criteria' => array( 'managed' => TRUE, 'os' => array( 'contains' => array( 'Microsoft' => 'All' ) ) ) ),
    'anti_malware' => array( 'criteria' => array( 'last_scan_time' => array( 'within' => array( 'days' => 1 ) ) ),
        'vendor' => array( array( 'name' => 'Vendor A', 'product' => array( 'P1', 'P2' ) ) ), 'exclude_vendor' => FALSE ) ) ) );
$w( 'folders/All/33_hip-profiles', 'folder', 'All', array( array( 'name' => 'hip-p', 'match' => '"hip-o"' ) ) );
$rule = function( $name ) {
    return array( 'name' => $name, 'from' => array( 'any' ), 'to' => array( 'any' ), 'source' => array( 'any' ), 'destination' => array( 'any' ), 'service' => array( 'any' ),
        'application' => array( 'any' ), 'category' => array( 'any' ), 'source_user' => array( 'any' ), 'action' => 'allow', 'source_hip' => array( 'hip-p' ), 'destination_hip' => array( 'any' ) );
};
$w( 'folders/All/60_security-rules-pre', 'folder', 'All', array( $rule( 'r-hip' ) ) );
$w( 'snippets/snip-obj/60_security-rules-pre', 'snippet', 'snip-obj', array( $rule( 's-hip' ) ) );
// zones used by a rule of the same place, and one no rule uses
foreach( array( 'folder' => 'All', 'snippet' => 'snip-obj' ) as $k => $c )
{
    $w( $k . 's/' . $c . '/40_zones', $k, $c, array( array( 'name' => 'z-used', 'network' => array( 'layer3' => array( 'ethernet1/1' ) ) ),
        array( 'name' => 'z-free', 'network' => array( 'layer3' => array( 'ethernet1/2' ) ) ) ) );
    $w( $k . 's/' . $c . '/60_security-rules-pre', $k, $c, array( array( 'from' => array( 'z-used' ), 'to' => array( 'z-used' ) ) + $rule( $k === 'folder' ? 'r-hip' : 's-hip' ) ) );
}
// application filter / groups used by a rule of the same snippet; the outer group names the inner one before it is loaded
$w( 'snippets/snip-obj/29_application-filters', 'snippet', 'snip-obj', array( array( 'name' => 'af-used', 'category' => array( 'media' ) ) ) );
$w( 'snippets/snip-obj/30_application-groups', 'snippet', 'snip-obj', array( array( 'name' => 'ag-outer', 'members' => array( 'ag-inner', 'af-used' ) ), array( 'name' => 'ag-inner', 'members' => array( 'ssl' ) ) ) );
$w( 'snippets/snip-obj/60_security-rules-pre', 'snippet', 'snip-obj', array( array( 'from' => array( 'z-used' ), 'to' => array( 'z-used' ), 'application' => array( 'af-used', 'ag-outer' ) ) + $rule( 's-hip' ) ) );
// the profiles of the owner "predefined"
$w( 'snippets/predefined/75_vulnerability-protection-profiles', 'snippet', 'predefined', array( array( 'name' => 'best-practice', 'rules' => array() ) ) );
$w( 'snippets/predefined/80_decryption-profiles', 'snippet', 'predefined', array( array( 'name' => 'best-practice' ) ) );
$w( 'folders/OBJ/83_profile-groups', 'folder', 'OBJ', array( array( 'name' => 'pg-same', 'file_blocking' => array( 'fb-same' ), 'vulnerability' => array( 'best-practice' ) ) ) );
$w( 'folders/OBJ/61_decryption-rules-pre', 'folder', 'OBJ', array( array( 'name' => 'd-obj', 'from' => array( 'any' ), 'to' => array( 'any' ), 'source' => array( 'any' ),
    'destination' => array( 'any' ), 'service' => array( 'any' ), 'category' => array( 'any' ), 'source_user' => array( 'any' ), 'action' => 'decrypt', 'profile' => 'best-practice',
    'type' => array( 'ssl_forward_proxy' => new stdClass() ) ) ) );
$w( 'folders/All/89_pbf-rules-pre', 'folder', 'All', array( array( 'name' => 'pbf-1', 'from' => array( 'any' ) ) ) );

list( $rc, $out ) = $run( 'type=scm-export-xml in=scm-export://' . escapeshellarg( $export ) . ' out=scm.xml' );
eq( array( $rc, is_file( $dir . '/scm.xml' ) ), array( 0, TRUE ), 'scm-export-xml: written' );
$doc = new DOMDocument();
$doc->load( $dir . '/scm.xml' );
$xp = new DOMXPath( $doc );
$texts = function( string $q ) use ( $xp ) {
    $r = array();
    foreach( $xp->query( $q ) as $n )
        $r[] = trim( $n->textContent );
    return $r;
};

eq( array( $texts( "//entry[@name='sg-snip']/members/member" ), $texts( "//entry[@name='ag-snip']/static/member" ) ),
    array( array( 'svc-snip', 'svc-all' ), array( 'h-snip', 'h-all' ) ), 'groups of a snippet: the members of All (service and address group)' );
eq( array( $texts( "//entry[@name='sg-gone']/members/member" ), strpos( $out, "service-groups 'sg-gone' (snip-obj): member 'svc-nowhere' not found" ) !== FALSE,
        strpos( $out, "member 'svc-all'" ), strpos( $out, "member 'h-all'" ) ),
    array( array( 'svc-snip', 'svc-nowhere' ), TRUE, FALSE, FALSE ), 'a member that exists nowhere stays in the group by name and is reported - only this one' );
eq( array( $texts( "//container/entry[@name='All']/profiles/decryption/entry[@name='dec-same']/ssl-protocol-settings/*" ),
        $texts( "//container/entry[@name='OBJ']/profiles/decryption/entry[@name='dec-same']/ssl-protocol-settings/min-version" ),
        $texts( "//decryption/entry/ssl-forward-proxy/block-expired-certificate" ), strpos( $out, 'decryption profile' ) ),
    array( array( 'tls1-0', 'no' ), array( 'tls1-2' ), array( 'yes', 'yes' ), FALSE ), 'decryption profiles: parent and child folder, no warning of the decryption rule' );
eq( array( $texts( "//container/entry[@name='All']/zone/entry[@name='z-used']/network/layer3/member" ), $xp->query( "//snippet/entry[@name='snip-obj']/zone/entry | //snippets/entry[@name='snip-obj']/zone/entry" )->length ),
    array( array( 'ethernet1/1' ), 2 ), 'zones named by a rule of the same place: in the XML (folder and snippet)' );
eq( array( $xp->query( "//application-filter/entry[@name='af-used']" )->length, $texts( "//application-group/entry[@name='ag-outer']/members/member" ), $xp->query( "//application-group/entry[@name='ag-inner']" )->length ),
    array( 1, array( 'ag-inner', 'af-used' ), 1 ), 'application filter and groups named by a rule / a group before them: in the XML, once' );
eq( array( $xp->query( "//entry[@name='predefined-snippet']/profiles/*/entry[@name='best-practice']" )->length, strpos( $out, "'best-practice'" ) ), array( 2, FALSE ),
    'predefined profiles: found by the profile group and the decryption rule, no warning' );
$same = array();
foreach( array( 'fb-same' => 'file-blocking', 'url-same' => 'url-filtering' ) as $n => $tag )
    $same[$n] = $xp->query( "//profiles/" . $tag . "/entry[@name='" . $n . "']" )->length;
$same['pg-same'] = $xp->query( "//profile-group/entry[@name='pg-same']" )->length;
eq( $same, array( 'fb-same' => 2, 'url-same' => 2, 'pg-same' => 2 ), 'profiles of the same name in a parent and a child folder: both' );
eq( array( $texts( "//hip-objects/entry[@name='hip-o']/host-info/criteria/managed" ), $texts( "//hip-objects/entry/anti-malware/criteria/last-scan-time/within/days" ),
        $texts( "//hip-objects/entry/anti-malware/vendor/entry[@name='Vendor A']/product/member" ), $texts( "//hip-profiles/entry[@name='hip-p']/match" ) ),
    array( array( 'yes' ), array( '1' ), array( 'P1', 'P2' ), array( '"hip-o"' ) ), 'HIP object and HIP profile (a number stays a number)' );
eq( array( $texts( "//entry[@name='r-hip']/source-hip/member" ), $texts( "//entry[@name='s-hip']/source-hip/member" ), $texts( "//entry[@name='r-hip']/destination-hip/member" ) ),
    array( array( 'hip-p' ), array( 'hip-p' ), array( 'any' ) ), 'security rules: their HIP profiles' );
eq( array( strpos( $out, 'x pbf-rules: 0 / 1 - type not converted' ) !== FALSE, preg_match( '/^\s+x (?!pbf)\S+: \d+ \/ \d+/m', $out ),
        strpos( $out, '1 type(s) not or not completely in the XML' ) !== FALSE ),
    array( TRUE, 0, TRUE ), 'coverage: the type not converted is named, everything else of the export is in the XML' );

list( , $out ) = $run( 'type=profile profiletype=hip-profiles in=scm.xml location=any actions=displayreferences' );
eq( array( strpos( $out, 'SecurityRule:r-hip' ) !== FALSE, strpos( $out, 'SecurityRule:s-hip' ) !== FALSE ), array( TRUE, TRUE ),
    'references of the HIP profile: the rule of the folder and the rule of the snippet attached there' );
list( , $out ) = $run( 'type=profile profiletype=decryption in=scm.xml location=OBJ actions=display' );
eq( array( strpos( $out, 'min-version: tls1-2' ) !== FALSE, strpos( $out, 'block-expired-certificate: yes' ) !== FALSE ), array( TRUE, TRUE ), 'type=profile display: the settings of the decryption profile' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
