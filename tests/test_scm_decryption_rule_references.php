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
 * SCM: the decryption rules count as a use. type=address / service / tag / zone / variable and the address, address
 * group, service, service group and tag merger load the decryption rules ( and their profiles ) next to the
 * security and NAT rules - before, an object that only a decryption rule names was "unused", its where used was
 * empty, and a merger removed it without changing the rule.
 *
 * Synthetic export ( tests/scm_test_export.php ) with, in folder RULES: a decryption rule 'd-use' and the address,
 * address group, service, tag and zone variable that only this rule names; twins ( same value ) for the mergers; one
 * object of each kind that nothing names.
 *
 *   php tests/test_scm_decryption_rule_references.php
 */
$repo = dirname( __DIR__ );
set_include_path( $repo . PATH_SEPARATOR . get_include_path() );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/tests/platform_test_configs.php';
require_once $repo . '/tests/cli_test_runner.php';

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

// ---- which types load the decryption rules
$connector = ( new ReflectionClass( 'PanSCMAPIConnector' ) )->newInstanceWithoutConstructor();
$with = array();
$order = TRUE;
foreach( array( 'address', 'service', 'variable', 'tag', 'zone', 'address-merger', 'addressgroup-merger', 'service-merger', 'servicegroup-merger', 'tag-merger', 'schedule', 'edl' ) as $type )
{
    $list = $connector->getTypeArray( $type );
    $profiles = array_search( 'decryption-profiles', $list, TRUE );
    $rules = array_search( 'decryption-rules', $list, TRUE );
    if( $rules !== FALSE )
    {
        $with[] = $type;
        // the profiles before the rules that name them, both after the security rules, each once
        if( $profiles === FALSE || $profiles > $rules || array_search( 'security-rules', $list, TRUE ) > $profiles || count( array_keys( $list, 'decryption-rules', TRUE ) ) != 1 )
            $order = FALSE;
    }
}
eq( array( $with, $order ), array( array( 'address', 'service', 'variable', 'tag', 'zone', 'address-merger', 'addressgroup-merger', 'service-merger', 'servicegroup-merger', 'tag-merger' ), TRUE ),
    'getTypeArray(): the decryption rules, after their profiles, for the types that show or act on used / unused - not for the others' );

// ---- the export
$dir = sys_get_temp_dir() . '/pan-os-php-scm-decryption-' . getmypid();
$exp = $dir . '/exp/1234567890/20261217-000000';
scmTestWriteExport( $exp );
$put = function( string $file, array $entries ) use ( $exp ) {
    $path = $exp . '/config/' . $file;
    if( !is_dir( dirname( $path ) ) )
        mkdir( dirname( $path ), 0700, TRUE );
    $json = is_file( $path ) ? json_decode( file_get_contents( $path ), TRUE ) : array( 'data' => array() );
    foreach( $entries as $entry )
        $json['data'][] = $entry;
    file_put_contents( $path, json_encode( $json ) );
};
$put( 'folders/RULES/10_tags.json', array( array( 'id' => 'x1', 'name' => 'tag-dec', 'folder' => 'RULES' ), array( 'id' => 'x2', 'name' => 'tag-none', 'folder' => 'RULES' ) ) );
$put( 'folders/RULES/20_addresses.json', array(
    array( 'id' => 'x3', 'name' => 'h-dec', 'folder' => 'RULES', 'ip_netmask' => '192.0.2.50/32' ),
    array( 'id' => 'x4', 'name' => 'h-dec-twin', 'folder' => 'RULES', 'ip_netmask' => '192.0.2.50/32' ),
    array( 'id' => 'x5', 'name' => 'h-none', 'folder' => 'RULES', 'ip_netmask' => '192.0.2.60/32' ) ) );
$put( 'folders/RULES/21_address-groups.json', array(
    array( 'id' => 'x6', 'name' => 'ag-dec', 'folder' => 'RULES', 'static' => array( 'h-rules' ) ),
    array( 'id' => 'x7', 'name' => 'ag-none', 'folder' => 'RULES', 'static' => array( 'h-rules' ) ) ) );
$put( 'folders/RULES/23_services.json', array(
    array( 'id' => 'x8', 'name' => 'svc-dec', 'folder' => 'RULES', 'protocol' => array( 'tcp' => array( 'port' => '8443' ) ) ),
    array( 'id' => 'x9', 'name' => 'svc-dec-twin', 'folder' => 'RULES', 'protocol' => array( 'tcp' => array( 'port' => '8443' ) ) ),
    array( 'id' => 'x10', 'name' => 'svc-none', 'folder' => 'RULES', 'protocol' => array( 'tcp' => array( 'port' => '9443' ) ) ) ) );
$put( 'folders/All/01_variables.json', array( array( 'id' => 'x11', 'name' => '$z-dec', 'type' => 'zone', 'value' => 'zone-dec', 'folder' => 'All' ) ) );
$put( 'folders/RULES/61_decryption-rules-pre.json', array( array( 'id' => 'x12', 'name' => 'd-use', 'folder' => 'RULES', 'from' => array( '$z-dec' ), 'to' => array( 'any' ),
    'source' => array( 'h-dec-twin' ), 'destination' => array( 'ag-dec', 'h-dec' ), 'service' => array( 'svc-dec-twin' ), 'category' => array( 'any' ),
    'source_user' => array( 'any' ), 'tag' => array( 'tag-dec' ), 'action' => 'no-decrypt' ) ) );
$in = 'in=' . escapeshellarg( 'scm-export://' . $dir . '/exp/1234567890' );

/** one run of pan-os-php in $dir: array( PHP message / error of the run or '', output ) */
$run = function( string $arguments ) use ( $repo, $dir ) {
    $out = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $arguments . ' 2>&1 < /dev/null', $out );
    $text = implode( "\n", $out );
    $bad = '';
    if( preg_match( '/^(?:PHP )?(?:Fatal error|Warning|Deprecated|Notice): +(.*)$/m', $text, $m ) || preg_match( '/\*\* ?ERROR ?\*\* ?\*? ?(.*)/', $text, $m ) )
        $bad = $m[1];
    return array( $bad, $text );
};
/** the names of the objects a run with actions=display went through */
$names = function( string $text ) {
    preg_match_all( "/^\s+- object '([^']+)'/m", $text, $m );
    sort( $m[1] );
    return $m[1];
};
/** the cells of the rows of an exported table whose cells contain $needle: array( first matching cell => all cells ) */
$rows = function( string $file, string $column ) {
    $html = is_file( $file ) ? file_get_contents( $file ) : '';
    $result = array();
    preg_match_all( '#<tr[^>]*>(.*?)</tr>#s', $html, $tr );
    $index = null;
    foreach( $tr[1] as $row )
    {
        preg_match_all( '#<t[hd][^>]*>(.*?)</t[hd]>#s', $row, $cells );
        $cells = array_map( function( $c ) { return trim( html_entity_decode( strip_tags( $c ), ENT_QUOTES | ENT_HTML5 ) ); }, $cells[1] );
        if( $index === null )
        {
            $index = array_search( $column, array_map( 'strtolower', $cells ), TRUE );
            $nameIndex = array_search( 'name', array_map( 'strtolower', $cells ), TRUE );
            continue;
        }
        if( $index !== FALSE && $nameIndex !== FALSE && isset( $cells[$nameIndex] ) )
            $result[$cells[$nameIndex]] = $cells[$index] ?? '';
    }
    return $result;
};

// ---- unused
foreach( array( 'address' => array( '(object is.unused.recursive)', array( 'ag-none', 'h-none' ) ),
             // ( the rule names svc-dec-twin; svc-dec is its twin for the merger and unused )
             'service' => array( '(object is.unused.recursive)', array( 'svc-dec', 'svc-none' ) ),
             'tag' => array( '(object is.unused)', array( 'tag-none' ) ) ) as $type => $c )
{
    list( $bad, $text ) = $run( "type=$type $in location=RULES actions=display " . escapeshellarg( 'filter=' . $c[0] ) );
    eq( array( $bad, $names( $text ) ), array( '', $c[1] ), "type=$type filter={$c[0]}: what only the decryption rule names is not unused" );
}

// ---- where used
list( $bad ) = $run( "type=address $in location=RULES " . escapeshellarg( 'actions=exportToExcel:address.html,WhereUsed' ) );
$used = $rows( $dir . '/address.html', 'where used' );
eq( array( $bad, $used['ag-dec'] ?? null, $used['h-dec-twin'] ?? null, $used['h-none'] ?? null ),
    array( '', '/BuckbeakConf:/Container:RULES/decryption:d-use/destination', '/BuckbeakConf:/Container:RULES/decryption:d-use/source', '---' ),
    'type=address exportToExcel WhereUsed: the decryption rule and its field' );
list( $bad ) = $run( "type=service $in location=RULES " . escapeshellarg( 'actions=exportToExcel:service.html,WhereUsed' ) );
$used = $rows( $dir . '/service.html', 'where used' );
eq( array( $bad, $used['svc-dec-twin'] ?? null, $used['svc-none'] ?? null ), array( '', '/BuckbeakConf:/Container:RULES/decryption:d-use/service', '---' ),
    'type=service exportToExcel WhereUsed: the decryption rule' );

// ---- the uses of a variable
list( $bad ) = $run( "type=variable $in location=any actions=exportToExcel:variable.html" );
$usedBy = $rows( $dir . '/variable.html', 'used by' );
$count = $rows( $dir . '/variable.html', 'used' );
eq( array( $bad, $count['$z-dec'] ?? null, $usedBy['$z-dec'] ?? null ), array( '', '1', "DecryptionRule 'd-use' (from) [RULES]" ),
    'type=variable: a zone variable in from of a decryption rule is used by that rule' );
list( $bad, $text ) = $run( "type=zone $in location=any actions=display" );
eq( array( $bad, strpos( $text, "object '\$z-dec'" ) !== FALSE ), array( '', TRUE ), 'type=zone: the zone variable of the decryption rule is listed' );

// ---- the mergers: the twin is replaced in the decryption rule before it is removed
$ruleXml = function( string $file ) {
    $xml = is_file( $file ) ? file_get_contents( $file ) : '';
    $start = strpos( $xml, '<entry name="d-use"' );
    if( $start === FALSE )
        return 'no rule d-use in the output';
    return preg_replace( '/\s+/', '', substr( $xml, $start, strpos( $xml, '</entry>', $start ) - $start ) );
};
list( $bad, $text ) = $run( "type=address-merger $in location=RULES out=address-merger.xml" );
$rule = $ruleXml( $dir . '/address-merger.xml' );
eq( array( $bad, strpos( $rule, '<source><member>h-dec</member></source>' ) !== FALSE, strpos( $rule, 'h-dec-twin' ) !== FALSE, strpos( $text, 'DecryptionRule:d-use / AddressRuleContainer:source' ) !== FALSE ),
    array( '', TRUE, FALSE, TRUE ), 'type=address-merger: the address that is removed is replaced in the decryption rule' );
list( $bad, $text ) = $run( "type=service-merger $in location=RULES out=service-merger.xml" );
$rule = $ruleXml( $dir . '/service-merger.xml' );
eq( array( $bad, strpos( $rule, '<service><member>svc-dec</member></service>' ) !== FALSE, strpos( $rule, 'svc-dec-twin' ) !== FALSE ),
    array( '', TRUE, FALSE ), 'type=service-merger: the service that is removed is replaced in the decryption rule' );
foreach( array( 'addressgroup-merger', 'servicegroup-merger', 'tag-merger' ) as $type )
{
    list( $bad ) = $run( "type=$type $in location=RULES out=$type.xml" );
    $rule = $ruleXml( "$dir/$type.xml" );
    eq( array( $bad, strpos( $rule, '<member>ag-dec</member>' ) !== FALSE && strpos( $rule, '<member>tag-dec</member>' ) !== FALSE ), array( '', TRUE ),
        "type=$type: runs with the decryption rule loaded, the rule keeps its group and tag" );
}

cliTestRemoveFolder( $dir );
echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
