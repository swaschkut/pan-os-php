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
 * Where an object is used, in the reports of an SCM configuration ( and "location used" on Panorama ):
 *  - a group in a group, an application group in one: the member is the object of the nearest place
 *  - security profile group, zone protection profile, log forwarding profile: their uses also from in=scm-export://
 *  - "location used" is where the object is used, not where it is defined
 *  - type=threat with an exception without exempt IPs
 *  - ReachedDevices for addresses and services; type=device exportToExcel for folders and snippets
 *  - is.unused.recursive: an object that overrides one further up, SCM as Panorama
 *  - the base configuration holds no rule; a file saved with the former ones makes no change request
 *
 * Synthetic SCM tenant: All ( snippet S1 ) > F1 ( snippet S2 ) with firewall 001122334455 > F1b, All > F2 with 001122334466
 *
 *   php tests/test_scm_object_uses.php
 */
$repo = dirname( __DIR__ );
$dir = sys_get_temp_dir() . '/pan-os-php-scm-uses-' . getmypid();
$export = $dir . '/scm/1234567890/20260101-000000';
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

$write = function( $file, $data ) use ( $export ) {
    if( !is_dir( dirname( "$export/$file" ) ) )
        mkdir( dirname( "$export/$file" ), 0700, TRUE );
    file_put_contents( "$export/$file", json_encode( $data ) );
};
$id = 0;
$put = function( $place, $file, array $objects ) use ( $write, &$id ) {
    $snippet = $place[0] === 'S';
    foreach( $objects as &$object )
        $object += array( $snippet ? 'snippet' : 'folder' => $place, 'id' => 'id-' . ( ++$id ) );
    $write( 'config/' . ( $snippet ? 'snippets' : 'folders' ) . "/$place/$file.json", array( 'container' => $place, 'data' => $objects ) );
};
$address = function( $name, $value ) { return array( 'name' => $name, 'ip_netmask' => $value ); };
$group = function( $name, $members ) { return array( 'name' => $name, 'static' => $members ); };
$applicationGroup = function( $name, $members ) { return array( 'name' => $name, 'members' => $members ); };
$rule = function( $name, $source, $service = 'any' ) {
    return array( 'name' => $name, 'from' => array( 'any' ), 'to' => array( 'any' ), 'source' => (array)$source, 'destination' => array( 'any' ), 'service' => array( $service ),
        'application' => array( 'any' ), 'category' => array( 'any' ), 'source_user' => array( 'any' ), 'action' => 'allow', 'log_setting' => 'LP', 'profile_setting' => array( 'group' => array( 'PG' ) ) );
};
$write( 'manifest.json', array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) );
$write( 'config/01_folders.json', array( 'data' => array(
    array( 'id' => 'f0', 'name' => 'All', 'parent' => '', 'type' => 'container', 'snippets' => array( 'S1' ) ),
    array( 'id' => 'f1', 'name' => 'F1', 'parent' => 'All', 'type' => 'container', 'snippets' => array( 'S2' ) ),
    array( 'id' => 'f1b', 'name' => 'F1b', 'parent' => 'F1', 'type' => 'container' ),
    array( 'id' => 'f2', 'name' => 'F2', 'parent' => 'All', 'type' => 'container' ),
    array( 'id' => 'd1', 'name' => '001122334455', 'parent' => 'F1', 'type' => 'on-prem', 'serial_number' => '001122334455' ),
    array( 'id' => 'd2', 'name' => '001122334466', 'parent' => 'F2', 'type' => 'on-prem', 'serial_number' => '001122334466' ) ) ) );
$write( 'config/02_snippets.json', array( 'data' => array( array( 'id' => 's1', 'name' => 'S1' ), array( 'id' => 's2', 'name' => 'S2' ),
    // as the API lists it: id and name, no type
    array( 'id' => 's0', 'name' => 'predefined-snippet' ),
    // predefined ones with the type "readonly"; another snippet with that type / that name is not predefined
    array( 'id' => 's3', 'name' => 'hip-default', 'type' => 'readonly' ), array( 'id' => 's4', 'name' => 'Auto-VPN-Default-Snippet', 'type' => 'readonly' ),
    array( 'id' => 's5', 'name' => 'S-SHARED', 'type' => 'readonly' ) ) ) );
$write( 'config/03_devices.json', array( 'data' => array() ) );
$put( 'S1', '20_addresses', array( $address( 'h1', '192.0.2.1/32' ) ) );
$put( 'S-SHARED', '20_addresses', array( $address( 'h-shared', '192.0.2.9/32' ) ) );
$put( 'S1', '21_address-groups', array( $group( 'IN', array( 'h1' ) ) ) );
$put( 'S1', '41_application-groups', array( $applicationGroup( 'AP', array( 'ssl' ) ) ) );
$put( 'All', '20_addresses', array( $address( 'x-idle-group', '198.51.100.1/32' ), $address( 'x-other-branch', '198.51.100.2/32' ), $address( 'x-own-branch', '198.51.100.3/32' ),
    $address( 'x-rule', '198.51.100.4/32' ), $address( 'x-two-levels', '198.51.100.5/32' ) ) );
$put( 'All', '21_address-groups', array( $group( 'g-idle', array( 'x-idle-group' ) ), $group( 'g-other', array( 'x-other-branch' ) ), $group( 'g-own', array( 'x-own-branch' ) ) ) );
$put( 'All', '30_services', array( array( 'name' => 'svc', 'protocol' => array( 'tcp' => array( 'port' => '8443' ) ) ) ) );
$put( 'All', '82_profile-groups', array( array( 'name' => 'PG' ), array( 'name' => 'PG-FREE' ) ) );
$put( 'All', '72_log-forwarding-profiles', array( array( 'name' => 'LP', 'match_list' => array() ), array( 'name' => 'LP-FREE', 'match_list' => array() ) ) );
$put( 'All', '90_zone-protection-profiles', array( array( 'name' => 'ZP' ), array( 'name' => 'ZP-FREE' ) ) );
$put( 'All', '84_security-rules-pre', array( $rule( 'r-all', array( 'x-rule', 'x-two-levels' ) ) ) );
$put( 'F1', '20_addresses', array( $address( 'h2', '192.0.2.2/32' ), $address( 'x-idle-group', '203.0.113.1/32' ), $address( 'x-other-branch', '203.0.113.2/32' ),
    $address( 'x-own-branch', '203.0.113.3/32' ), $address( 'x-rule', '203.0.113.4/32' ), $address( 'x-two-levels', '203.0.113.5/32' ) ) );
$put( 'F1', '21_address-groups', array( $group( 'A-OUT', array( 'IN', 'h2' ) ), $group( 'IN', array( 'h2' ) ) ) );
$put( 'F1', '41_application-groups', array( $applicationGroup( 'AOUT', array( 'AP' ) ), $applicationGroup( 'AP', array( 'dns' ) ) ) );
$put( 'F1', '91_zones', array( array( 'name' => 'z1', 'network' => array( 'layer3' => array(), 'zone_protection_profile' => 'ZP', 'log_setting' => 'LP' ) ) ) );
$put( 'F1', '84_security-rules-pre', array( $rule( 'r-f1', array( 'A-OUT', 'g-own' ) ) ) );
$put( 'F1b', '20_addresses', array( $address( 'x-two-levels', '203.0.113.6/32' ) ) );
$put( 'F2', '84_security-rules-pre', array( $rule( 'r-f2', 'g-other', 'svc' ) ) );
$put( 'S2', '84_security-rules-pre', array( $rule( 'r-s2', 'h1' ) ) );

/** one run of pan-os-php in $dir: array( message of PHP / of an error or '', the output ) */
$run = function( string $arguments ) use ( $repo, $dir ) {
    $out = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $arguments . ' 2>&1 < /dev/null', $out );
    $text = implode( "\n", $out );
    $bad = preg_match( '/^(?:PHP )?(?:Fatal error|Warning|Deprecated|Notice): +(.*)$/m', $text, $m ) || preg_match( '/\*\* ?ERROR ?\*\* ?\*? ?(.*)/', $text, $m ) ? $m[1] : '';
    return array( $bad, $text );
};
/** an export: "location/name" => array( column => list of the lines of the cell ) */
$table = function( string $arguments, string $fields ) use ( $run, $dir ) {
    @unlink( $dir . '/o.html' );
    $bad = $run( $arguments . ' ' . escapeshellarg( 'actions=exportToHtml:o.html' . ( $fields === '' ? '' : ',' . $fields ) ) )[0];
    $result = $bad === '' ? array() : array( 'error' => $bad );
    preg_match_all( '#<tr[^>]*>(.*?)</tr>#s', is_file( $dir . '/o.html' ) ? file_get_contents( $dir . '/o.html' ) : '', $rows );
    $head = null;
    foreach( $rows[1] as $row )
    {
        preg_match_all( '#<t[hd][^>]*>(.*?)</t[hd]>#s', $row, $cells );
        $cells = array_map( function( $cell ) {
            $lines = array_map( function( $line ) { return trim( html_entity_decode( strip_tags( $line ), ENT_QUOTES | ENT_HTML5 ) ); }, preg_split( '#<br\s*/?>#', $cell ) );
            sort( $lines );
            return implode( '|', $lines );
        }, $cells[1] );
        if( $head === null )
            $head = $cells;
        elseif( count( $cells ) == count( $head ) )
        {
            $line = array_combine( $head, $cells );
            $result[( isset( $line['location'] ) ? $line['location'] . '/' : '' ) . $line['name']] = $line;
        }
    }
    return $result;
};
$cells = function( array $table, array $names, string $column ) {
    $result = array();
    foreach( $names as $name )
        $result[] = $table[$name][$column] ?? null;
    return $result;
};

$fromExport = 'in=' . escapeshellarg( "scm-export://$dir/scm/1234567890" );
eq( $run( "type=scm-export-xml $fromExport out=scm.xml" )[0], '', 'the export is written to a file' );

foreach( array( 'export' => $fromExport, 'file' => 'in=scm.xml' ) as $what => $in )
{
    $t = $table( "type=address $in location=any", 'WhereUsed|UsedInLocation|ReachedDevices' );
    eq( array( strpos( (string)( $t['F1/IN']['where used'] ?? '' ), 'AddressGroup:A-OUT' ) !== FALSE, $t['S1/IN']['where used'] ?? null ), array( TRUE, '---' ),
        "$what: the group in a group is the one of the folder, not the one of the same name in the snippet of the parent" );
    eq( $cells( $t, array( 'S1/h1', 'F1/h2', 'S1/IN' ), 'location used' ), array( 'S1|S2', 'F1', '---' ), "$what: location used - where the object is used" );
    eq( array( $cells( $t, array( 'S1/h1', 'F1/h2', 'All/x-rule', 'All/x-other-branch', 'All/x-idle-group' ), 'reached_devices_count' ), $cells( $t, array( 'F1/h2', 'All/x-other-branch', 'S1/IN' ), 'reached_devices' ) ),
        array( array( '1', '1', '6', '1', '0' ), array( '001122334455', '001122334466', '---' ) ), "$what: ReachedDevices of addresses, through groups as well" );
    if( $what == 'file' )
        eq( $cells( $t, array( 'F1/x-rule', 'F1/x-other-branch' ), 'reached_devices' ), array( '001122334455', '---' ),
            "$what: ReachedDevices of an object that overrides one further up: the firewalls of its own folder" );
    $t = $table( "type=service $in location=any", 'ReachedDevices' );
    eq( $cells( $t, array( 'All/svc' ), 'reached_devices' ), array( '001122334466' ), "$what: ReachedDevices of a service" );
    $places = array( 'All', 'F1', 'F2', 'S2' );
    $t = $table( "type=securityprofilegroup $in location=any", 'UsedInLocation' );
    eq( $cells( $t, array( 'All/PG', 'All/PG-FREE' ), 'location used' ), array( implode( '|', $places ), '---' ), "$what: security profile group - every rule that names it" );
    $t = $table( "type=log-profile $in location=any", 'UsedInLocation|WhereUsed' );
    eq( $cells( $t, array( 'All/LP', 'All/LP-FREE' ), 'location used' ), array( implode( '|', $places ), '---' ), "$what: log forwarding profile - every rule that names it, also in a snippet" );
    eq( strpos( (string)( $t['All/LP']['where used'] ?? '' ), 'Zone:z1' ) !== FALSE, TRUE, "$what: log forwarding profile - the zone that names it" );
    $t = $table( "type=zone-protection-profile $in location=any", 'UsedInLocation' );
    eq( $cells( $t, array( 'All/ZP', 'All/ZP-FREE' ), 'location used' ), array( 'F1', '---' ), "$what: zone protection profile" );

    $text = $run( "type=address $in location=F1 " . escapeshellarg( 'filter=(object is.unused.recursive)' ) . ' actions=display' )[1];
    preg_match_all( "/^\s+- object '([^']+)'/m", $text, $m );
    sort( $m[1] );
    eq( $m[1], array( 'x-idle-group', 'x-other-branch' ), "$what: is.unused.recursive - overriding an object only an unused group / a rule of another branch uses is no use" );
    $text = $run( "type=address $in location=F1b " . escapeshellarg( 'filter=(object is.unused.recursive)' ) . ' actions=display' )[1];
    eq( strpos( $text, "object 'x-two-levels'" ), FALSE, "$what: is.unused.recursive - a rule two levels up uses the name, with a copy in between" );
}

// ---- application groups: the member is the object of the nearest place, whatever the order in the file
$code = 'set_include_path(' . var_export( $repo, TRUE ) . '.PATH_SEPARATOR.get_include_path()); require_once "lib/pan_php_framework.php"; require_once "utils/lib/UTIL.php";'
    . 'ob_start(); $d = new DOMDocument(); $d->load("scm.xml"); $p = new BuckbeakConf(); $p->load_from_domxml($d); $r = array();'
    . 'foreach( array($p->findContainer("F1")->appStore->find("AP",null,FALSE), $p->findSnippet("S1")->appStore->find("AP",null,FALSE)) as $o ) $r[] = $o->countReferences(); ob_end_clean(); echo json_encode($r);';
eq( trim( (string)shell_exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' -r ' . escapeshellarg( $code ) . ' 2>/dev/null' ) ), '[1,0]', 'an application group in an application group' );

// ---- type=device: folders and snippets
$t = $table( 'type=device in=scm.xml devicetype=container,snippet', '' );
eq( array( array_keys( $t['F1'] ?? array() ), array_values( array_slice( $t['F1'] ?? array(), 3 ) ), array_values( array_slice( $t['S2'] ?? array(), 3 ) ),
        $t['predefined-snippet']['type'] ?? null, $t['predefined-snippet']['attached to'] ?? null, $t['All']['snippets'] ?? null ),
    array( array( 'ID', 'name', 'display_name', 'type', 'parent', 'snippets', 'attached to', 'reached_devices', 'reached_devices_resolved', 'reached_devices_count', 'folder_level', 'firewalls', 'firewalls_model', 'firewalls_software_version', 'path' ),
        array( 'folder', 'All', 'S2', '---', '001122334455', '001122334455', '1', '---', '001122334455', '---', '---', 'All > F1' ), array( 'snippet', '---', '---', 'F1', '001122334455', '001122334455', '1', '---', '---', '---', '---', '---' ),
        'snippet (predefined)', 'available everywhere', 'S1' ),
    'type=device exportToHtml: columns of a folder / snippet, the predefined objects marked' );
foreach( array( 'scm-export://scm', 'scm.xml' ) as $in )
{
    $t = $table( 'type=device in=' . $in . ' devicetype=snippet', '' );
    $types = array();
    foreach( array( 'hip-default', 'Auto-VPN-Default-Snippet', 'S-SHARED', 'S1' ) as $n )
        $types[] = $t[$n]['type'] ?? null;
    eq( $types, array( 'snippet (predefined)', 'snippet (predefined)', 'snippet (readonly)', 'snippet' ), "in=$in: the two read-only snippets of Palo Alto Networks are predefined, another read-only one is shown as read-only" );
    eq( count( $table( 'type=address in=' . $in . ' location=S-SHARED ' . escapeshellarg( 'filter=!(object is.predefined)' ), '' ) ), 1, "in=$in: the objects of a read-only snippet are not predefined" );
}
$xml = (string)file_get_contents( $dir . '/scm.xml' );
preg_match_all( '/<entry name="([^"]+)"[^>]* scm-type="readonly"/', $xml, $m );
sort( $m[1] );
eq( $m[1], array( 'Auto-VPN-Default-Snippet', 'S-SHARED', 'hip-default' ), 'the type "readonly" of a snippet is in the file' );
file_put_contents( $dir . '/no-type.xml', str_replace( ' scm-type="readonly"', '', $xml ) );
$load = function( $file ) { $d = new DOMDocument(); $d->load( $file ); return $d; };
set_include_path( $repo . PATH_SEPARATOR . get_include_path() );
require_once $repo . '/lib/pan_php_framework.php';
$g = new SCMChangeGenerator();
$g->run( $load( $dir . '/no-type.xml' ), $load( $dir . '/scm.xml' ) );
eq( array( array_sum( $g->result()['summary'] ), $g->result()['warnings'] ), array( 0, array() ), 'no change request for the type of a snippet' );
eq( $table( 'type=device in=scm.xml devicetype=any', 'WhereUsed|UsedInLocation' )['error'] ?? '', '', 'type=device exportToHtml of every kind of place with WhereUsed' );
$panorama = '<config version="10.1.0"><mgt-config><devices><entry name="001122334455"/></devices></mgt-config><readonly><devices><entry name="localhost.localdomain"><device-group><entry name="P"/><entry name="C"><parent-dg>P</parent-dg></entry></device-group></entry></devices></readonly>'
    . '<shared/><devices><entry name="localhost.localdomain"><device-group><entry name="P"><devices/><address><entry name="h"><ip-netmask>192.0.2.1</ip-netmask></entry></address></entry>'
    . '<entry name="C"><devices><entry name="001122334455"/></devices><address-group><entry name="G"><static><member>h</member></static></entry></address-group>'
    . '<pre-rulebase><security><rules><entry name="r"><from><member>any</member></from><to><member>any</member></to><source><member>G</member></source><destination><member>any</member></destination><service><member>any</member></service><application><member>any</member></application><action>allow</action></entry></rules></security></pre-rulebase>'
    . '</entry></device-group></entry></devices></config>';
file_put_contents( $dir . '/panorama.xml', $panorama );
eq( array_keys( $table( 'type=device in=panorama.xml', '' )['C'] ?? array() ),
    array( 'ID', 'name', 'managed-device', 'device-group', 'template-stack', 'template', 'log-collector', 'child-devicegroup', 'parent', 'dg_level', 'path' ), 'type=device exportToHtml on Panorama: its own columns, none of SCM' );
$t = $table( 'type=address in=panorama.xml location=any', 'UsedInLocation|ReachedDevices' );
eq( array( $cells( $t, array( 'P/h', 'C/G' ), 'location used' ), $cells( $t, array( 'P/h', 'C/G' ), 'reached_devices' ) ), array( array( 'C', 'C' ), array( '001122334455', '001122334455' ) ),
    'Panorama: location used is the device group of the group that holds the address; ReachedDevices through the group' );

// ---- a threat exception without exempt IPs
file_put_contents( $dir . '/threat.xml', '<config version="10.1.0"><mgt-config/><shared/><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1"><profiles><vulnerability><entry name="VP"><threat-exception>'
    . '<entry name="30003"><action><alert/></action></entry></threat-exception></entry></vulnerability></profiles></entry></vsys></entry></devices></config>' );
eq( $table( 'type=threat in=threat.xml', 'WhereUsed|UsedInLocation' )['error'] ?? '', '', 'type=threat: an exception without exempt IPs' );

// ---- the base configuration
$rules = function( string $file ) {
    $doc = new DOMDocument();
    $doc->load( $file );
    $xp = new DOMXPath( $doc );
    $names = array();
    foreach( $xp->query( '//rules/entry/@name' ) as $name )
        $names[] = $name->nodeValue;
    return $names;
};
eq( $rules( $repo . '/utils/develop/buckbeak_baseconfig.xml' ), array(), 'the base configuration holds no rule' );
$doc = new DOMDocument();
$doc->load( $dir . '/scm.xml' );
$old = function( $edited ) {
    return '<pre-rulebase><decryption><rules><entry name="best-practice-no-decryption">' . FORMER_RULE . ( $edited ? '<description>mine</description>' : '' ) . '</entry></rules></decryption></pre-rulebase>';
};
define( 'FORMER_RULE', '<category><member>financial-services</member><member>government</member><member>health-and-medicine</member><member>shopping</member></category><service><member>any</member></service><type><ssl-forward-proxy/></type><from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source><destination><member>any</member></destination><source-user><member>any</member></source-user><action>no-decrypt</action><disabled>yes</disabled><profile>best-practice-no-decryption</profile><description>Best practice no decryption policy</description>' );
foreach( array( 'unchanged' => array( FALSE, 0 ), 'edited' => array( TRUE, 1 ) ) as $what => $case )
{
    $copy = clone $doc;
    $place = ( new DOMXPath( $copy ) )->query( "//container/entry[@name='Prisma Access']" )->item( 0 );
    $fragment = $copy->createDocumentFragment();
    $fragment->appendXML( $old( $case[0] ) );
    $place->appendChild( $fragment );
    $copy->save( "$dir/before.xml" );
    $code = 'set_include_path(' . var_export( $repo, TRUE ) . '.PATH_SEPARATOR.get_include_path()); require_once "lib/pan_php_framework.php"; require_once "utils/lib/UTIL.php"; require_once "utils/lib/SCMCHANGES.php";'
        . 'ob_start(); $r = json_decode(SCMCHANGES::generate("scm.xml","before.xml"),TRUE); ob_end_clean(); echo count($r["requests"]);';
    eq( trim( (string)shell_exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' -r ' . escapeshellarg( $code ) . ' 2>/dev/null' ) ), (string)$case[1],
        "a file saved with a rule of the former base configuration ($what): " . ( $case[1] ? 'a change' : 'no change' ) );
}

if( getenv('KEEP') === FALSE ) exec( 'rm -rf ' . escapeshellarg( $dir ) );
echo "\n$checks checks, $failed failed\n";
exit( $failed == 0 ? 0 : 1 );
