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
 * type=rule / address / service actions=exportResolvedToExcel:<file>.xlsx (RuleMemberTree, XlsxWriter): one row per rule, side and object
 * with the groups that lead to it. Synthetic Panorama / firewall configurations.
 *
 *   php tests/test_rule_export_resolved.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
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
$dir = sys_get_temp_dir() . '/ruleres-' . getmypid();
@mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );

/** the rows of a sheet: header => value */
$read = function( string $file, int $sheet = 1 ): array {
    $zip = new ZipArchive();
    if( $zip->open( $file ) !== TRUE )
        return array();
    $d = new DOMDocument();
    $d->loadXML( (string)$zip->getFromName( 'xl/worksheets/sheet' . $sheet . '.xml' ) );
    $x = new DOMXPath( $d );
    $x->registerNamespace( 's', 'http://schemas.openxmlformats.org/spreadsheetml/2006/main' );
    $rows = array();
    foreach( $x->query( '//s:row' ) as $r )
    {
        $cells = array();
        foreach( $x->query( 's:c', $r ) as $c )
            $cells[preg_replace( '/\d+/', '', $c->getAttribute( 'r' ) )] = $c->getAttribute( 't' ) === 'inlineStr' ? $c->textContent : (int)$c->textContent;
        $rows[] = $cells;
    }
    $head = array_shift( $rows );
    return array_map( function( $r ) use ( $head ) { $o = array(); foreach( $head as $k => $h ) $o[$h] = $r[$k] ?? ''; return $o; }, $rows );
};
$run = function( string $in, string $args, string $file ) use ( $repo, $dir ): array {
    $o = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=rule in=' . $in . ' ' . $args
        . ' ' . escapeshellarg( 'actions=exportResolvedToExcel:' . $file ) . ' 2>&1', $o, $rc );
    return array( $rc, implode( "\n", $o ) );
};
$of = function( array $rows, string $rule, string $side, array $cols ): array {
    $out = array();
    foreach( $rows as $r )
        if( $r['rule'] === $rule && $r['side'] === $side )
            $out[] = implode( ' | ', array_map( function( $c ) use ( $r ) { return $r[$c]; }, $cols ) );
    return $out;
};
$m = function( array $l ) { return '<member>' . implode( '</member><member>', $l ) . '</member>'; };
$a = function( string $n, string $v, string $t = 'ip-netmask' ) { return '<entry name="' . $n . '"><' . $t . '>' . $v . '</' . $t . '></entry>'; };
$g = function( string $n, array $l ) use ( $m ) { return '<entry name="' . $n . '"><static>' . $m( $l ) . '</static></entry>'; };
$rule = function( string $n, array $s, array $d, array $srv, string $more = '' ) use ( $m ) {
    return '<entry name="' . $n . '"><from>' . $m( array( 'trust' ) ) . '</from><to>' . $m( array( 'untrust' ) ) . '</to><source>' . $m( $s ) . '</source><destination>' . $m( $d )
        . '</destination><application><member>any</member></application><service>' . $m( $srv ) . '</service><action>allow</action>' . $more . '</entry>';
};
$obj = '<address>' . $a( 'web-1', '10.1.1.10' ) . $a( 'web-2', '10.1.1.11' ) . $a( 'db-1', '10.2.0.5' ) . $a( 'host-f', 'www.example.com', 'fqdn' ) . $a( 'tagged', '10.3.0.1' ) . '</address>';
$obj = str_replace( '<entry name="tagged"><ip-netmask>10.3.0.1</ip-netmask>', '<entry name="tagged"><ip-netmask>10.3.0.1</ip-netmask><tag><member>t1</member></tag>', $obj );
$obj .= '<tag><entry name="t1"/></tag><address-group>' . $g( 'G-WEB', array( 'web-1', 'web-2' ) ) . $g( 'G-DB', array( 'db-1', 'web-2' ) ) . $g( 'G-ALL', array( 'G-WEB', 'G-DB', 'host-f' ) )
    . '<entry name="G-DYN"><dynamic><filter>\'t1\'</filter></dynamic></entry></address-group>'
    . '<external-list><entry name="edl-ip"><type><ip><url>https://lists.example.com/ip.txt</url></ip></type></entry></external-list>'
    . '<service><entry name="tcp-1-5"><protocol><tcp><port>1-5</port><source-port>1024-65535</source-port></tcp></protocol></entry><entry name="udp-53"><protocol><udp><port>53</port></udp></protocol></entry></service>'
    . '<service-group><entry name="SG-IN">' . '<members><member>udp-53</member></members></entry><entry name="SG"><members><member>tcp-1-5</member><member>SG-IN</member></members></entry></service-group>';
$fw = '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><network/><vsys><entry name="vsys1">' . $obj . '<rulebase><security><rules>'
    . $rule( 'r-nested', array( 'G-ALL', '192.0.2.0/24' ), array( 'any' ), array( 'SG' ), '<negate-source>yes</negate-source>' )
    . $rule( 'r-special', array( 'G-DYN', 'edl-ip', 'no-such' ), array( 'web-1' ), array( 'application-default' ), '<disabled>yes</disabled>' )
    . $rule( 'r-pre', array( 'any' ), array( 'DE' ), array( 'service-https' ) ) . '</rules></security><nat><rules>'
    . '<entry name="n1"><from><member>trust</member></from><to><member>untrust</member></to><source><member>G-WEB</member></source><destination><member>web-1</member></destination><service>udp-53</service><destination-translation><translated-address>db-1</translated-address></destination-translation></entry>'
    . '</rules></nat></rulebase></entry></vsys></entry></devices></config>';
file_put_contents( $dir . '/fw.xml', $fw );

list( $rc, $log ) = $run( 'fw.xml', 'location=any ruletype=any', 'fw.xlsx' );
$rows = $read( $dir . '/fw.xlsx' );
eq( array( $rc, preg_match( '/PHP (Fatal|Warning|Deprecated|Notice)/', $log ), count( $rows ) > 0 ), array( 0, 0, TRUE ), 'the workbook is written, no PHP message' );
eq( $of( $rows, 'r-nested', 'source', array( 'rule member', 'group path', 'group', 'level', 'object', 'value' ) ), array(
    'G-ALL | G-ALL > G-WEB | G-WEB | 2 | web-1 | 10.1.1.10', 'G-ALL | G-ALL > G-WEB | G-WEB | 2 | web-2 | 10.1.1.11',
    'G-ALL | G-ALL > G-DB | G-DB | 2 | db-1 | 10.2.0.5', 'G-ALL | G-ALL > G-DB | G-DB | 2 | web-2 | 10.1.1.11',
    'G-ALL | G-ALL | G-ALL | 1 | host-f | www.example.com', '192.0.2.0/24 |  |  | 0 | 192.0.2.0/24 | 192.0.2.0/24' ),
    'an object in two nested groups: a row for each group' );
eq( $of( $rows, 'r-nested', 'service', array( 'group path', 'object', 'value', 'note' ) ), array( 'SG | tcp-1-5 | tcp/1-5 | source port: 1024-65535', 'SG > SG-IN | udp-53 | udp/53 | ' ), 'service groups the same way' );
eq( $of( $rows, 'r-nested', 'destination', array( 'object', 'object type', 'negated' ) ), array( 'any | any | no' ), 'any' );
eq( array( $of( $rows, 'r-nested', 'source', array( 'negated', 'disabled', 'action', 'from', 'to' ) )[0], $of( $rows, 'r-special', 'destination', array( 'disabled' ) )[0] ), array( 'yes | no | allow | trust | untrust', 'yes' ), 'the rule in every row: negated, disabled, action, zones' );
eq( $of( $rows, 'r-special', 'source', array( 'group path', 'object', 'object type', 'value' ) ), array( 'G-DYN | tagged | ip-netmask | 10.3.0.1', ' | edl-ip | edl | https://lists.example.com/ip.txt', ' | no-such | missing | ' ),
    'dynamic group, external dynamic list, an object that does not exist' );
eq( array( $of( $rows, 'r-special', 'service', array( 'value' ) ), $of( $rows, 'r-pre', 'service', array( 'object', 'value' ) ), $of( $rows, 'r-pre', 'destination', array( 'object', 'object type' ) ) ),
    array( array( 'application-default' ), array( 'service-https | tcp/443' ), array( 'DE | region' ) ), 'application-default, predefined service, region' );
eq( array( $of( $rows, 'n1', 'source', array( 'group', 'object' ) ), $of( $rows, 'n1', 'service', array( 'object' ) ), $of( $rows, 'n1', 'destination-translation', array( 'object', 'value' ) ) ),
    array( array( 'G-WEB | web-1', 'G-WEB | web-2' ), array( 'udp-53' ), array( 'db-1 | 10.2.0.5' ) ), 'NAT rule with its translation' );

// applications: group in a group, filter, container, custom, missing; application-default: a row per default port
$sec = function( string $n, array $apps, string $svc ): string {
    return '<entry name="' . $n . '"><from><member>a</member></from><to><member>b</member></to><source><member>any</member></source><destination><member>any</member></destination><application><member>'
        . implode( '</member><member>', $apps ) . '</member></application><service><member>' . $svc . '</member></service><action>allow</action></entry>';
};
$ag = function( string $n, array $m ): string { return '<entry name="' . $n . '"><members><member>' . implode( '</member><member>', $m ) . '</member></members></entry>'; };
file_put_contents( $dir . '/app.xml', '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><network/><vsys><entry name="vsys1">'
    . '<application><entry name="my-app"><category>test-cat</category><subcategory>database</subcategory><technology>client-server</technology><risk>2</risk><default><port><member>tcp/9000-9001</member></port></default></entry></application>'
    . '<application-group>' . $ag( 'AG-IN', array( 'ssl', 'my-app' ) ) . $ag( 'AG', array( 'AG-IN', 'web-browsing', 'AF' ) ) . '</application-group>'
    . '<application-filter><entry name="AF"><category><member>test-cat</member></category></entry></application-filter>'
    . '<rulebase><security><rules>' . $sec( 'a1', array( 'AG', 'dns', 'ping', 'no-such-app' ), 'application-default' ) . $sec( 'a2', array( 'any' ), 'application-default' ) . '</rules></security>'
    . '<application-override><rules><entry name="o1"><from><member>a</member></from><to><member>b</member></to><source><member>any</member></source><destination><member>any</member></destination><protocol>tcp</protocol><port>8443</port><application>my-app</application></entry></rules></application-override>'
    . '</rulebase></entry></vsys></entry></devices></config>' );
list( $rc, $log ) = $run( 'app.xml', 'location=any ruletype=any', 'app.xlsx' );
$rows = $read( $dir . '/app.xlsx' );
$c = array( 'rule member', 'group path', 'object', 'object type', 'value', 'object location' );
$got = $of( $rows, 'a1', 'application', $c );
sort( $got );
$dns = array_values( preg_grep( '/^dns /', $got ) );
eq( array( $rc, array_values( array_diff( $got, $dns ) ) ), array( 0, array( 'AG | AG > AF | my-app | application-custom | tcp/9000-9001 | vsys1', 'AG | AG > AG-IN | my-app | application-custom | tcp/9000-9001 | vsys1',
    'AG | AG > AG-IN | ssl | application | tcp/443 | predefined', 'AG | AG | web-browsing | application | tcp/80 | predefined', 'no-such-app |  | no-such-app | missing |  | ', 'ping |  | ping | application | icmp type 8 | predefined' ) ),
    'applications: nested group, filter, custom application, missing application, default ports' );
eq( count( $dns ) > 1 && count( preg_grep( '/^dns \| dns \| dns-/', $dns ) ) === count( $dns ), TRUE, 'an application container: its applications' );
$got = $of( $rows, 'a1', 'service', array( 'rule member', 'value', 'note' ) );
eq( array( count( array_unique( $got ) ) === count( $got ), array_values( preg_grep( '#tcp/(80|443|9000)|icmp#', $got ) ) ), array( TRUE, array( 'application-default | icmp type 8 | application: ping', 'application-default | tcp/80 | application: web-browsing',
    'application-default | tcp/443 | application: ssl', 'application-default | tcp/9000-9001 | application: my-app' ) ), 'application-default: each default port once, with its applications' );
eq( array( $of( $rows, 'a2', 'application', array( 'object' ) ), $of( $rows, 'a2', 'service', array( 'object', 'value' ) ) ), array( array( 'any' ), array( 'application-default | application-default' ) ), 'application any: no list of ports' );
eq( array( $of( $rows, 'o1', 'application', array( 'object', 'value' ) ), $of( $rows, 'o1', 'service', array( 'object type', 'value' ) ) ), array( array( 'my-app | tcp/9000-9001' ), array( 'port in the rule | tcp/8443' ) ), 'application override rule: application, protocol / port' );
$o = array();
exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' -d memory_limit=512M ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=rule in=app.xml location=any ruletype=appoverride actions=exportToHtml:ov.html,ResolveApplicationSummary 2>&1', $o, $rc );
eq( array( $rc, strpos( (string)@file_get_contents( $dir . '/ov.html' ), 'my-app,test-cat' ) !== FALSE ), array( 0, TRUE ), 'exportToHtml ResolveApplicationSummary of an application override rule (before: endless recursion)' );

// Panorama: the member of a shared group is the copy of the device group of the rule; per location of the rule
$dg = function( string $n, string $o, string $r ) { return '<entry name="' . $n . '"><devices/>' . $o . '<pre-rulebase><security><rules>' . $r . '</rules></security></pre-rulebase></entry>'; };
file_put_contents( $dir . '/p.xml', '<config version="11.1.0"><mgt-config><devices/></mgt-config><readonly><devices><entry name="localhost.localdomain"><device-group><entry name="DG1"/><entry name="DG2"/></device-group></entry></devices></readonly><shared><address>'
    . $a( 'h', '10.0.0.1' ) . '</address><address-group>' . $g( 'G-S', array( 'h' ) ) . '</address-group></shared><devices><entry name="localhost.localdomain"><device-group>'
    . $dg( 'DG1', '<address>' . $a( 'h', '10.0.0.99' ) . '</address>', $rule( 'r1', array( 'G-S' ), array( 'any' ), array( 'any' ) ) ) . $dg( 'DG2', '', $rule( 'r2', array( 'G-S' ), array( 'any' ), array( 'any' ) ) )
    . '</device-group></entry></devices></config>' );
list( $rc, $log ) = $run( 'p.xml', 'location=any', 'p.xlsx' );
$rows = $read( $dir . '/p.xlsx' );
$c = array( 'location', 'rulebase', 'group', 'object', 'value', 'object location' );
eq( array( $of( $rows, 'r1', 'source', $c ), $of( $rows, 'r2', 'source', $c ) ), array( array( 'DG1 | pre | G-S | h | 10.0.0.99 | DG1' ), array( 'DG2 | pre | G-S | h | 10.0.0.1 | shared' ) ),
    'Panorama: resolved as the firewalls of the device group receive it' );

// a group that contains itself
file_put_contents( $dir . '/loop.xml', str_replace( '<address-group>', '<address-group>' . $g( 'L1', array( 'L2', 'web-1' ) ) . $g( 'L2', array( 'L1', 'web-2' ) ), str_replace( '<member>G-DYN</member>', '<member>L1</member><member>L2</member>', $fw ) ) );
list( $rc, $log ) = $run( 'loop.xml', "location=any 'filter=(name eq r-special)'", 'loop.xlsx' );
$rows = $read( $dir . '/loop.xlsx' );
eq( array( $rc, array_slice( $of( $rows, 'r-special', 'source', array( 'group path', 'object', 'note' ) ), 0, 6 ) ), array( 0, array( 'L1 > L2 | L1 | group contains itself', 'L1 > L2 | web-2 | ', 'L1 | web-1 | ',
    'L2 > L1 | L2 | group contains itself', 'L2 > L1 | web-1 | ', 'L2 | web-2 | ' ) ), 'a group that contains itself: said, no endless loop' );

// SCM: a group of a parent folder, an address object with a variable as value, a variable in the rule itself
$folders = '<entry name="Objects-F"><parent>ngfw-shared</parent><address>' . $a( 'h-var', '$net' ) . $a( 'h-ok', '192.0.2.7' ) . '</address><address-group>' . $g( 'G-var', array( 'h-var', 'h-ok' ) ) . '</address-group>'
    . '<variable><entry name="$net"><type><ip-netmask>198.51.100.0/24</ip-netmask></type></entry></variable></entry>'
    . '<entry name="Rules-F"><parent>Objects-F</parent><pre-rulebase><security><rules>' . $rule( 'r-var', array( 'G-var', '$net' ), array( 'any' ), array( 'any' ) ) . '</rules></security></pre-rulebase></entry>';
file_put_contents( $dir . '/scm.xml', str_replace( '<entry name="FR Datacenter">', $folders . '<entry name="FR Datacenter">', (string)file_get_contents( $repo . '/tests/input/SCM-import.xml' ) ) );
list( $rc, $log ) = $run( 'scm.xml', 'location=Rules-F', 'scm.xlsx' );
eq( array( $rc, $of( $read( $dir . '/scm.xlsx' ), 'r-var', 'source', array( 'group path', 'object', 'object type', 'value', 'object location' ) ) ), array( 0, array( 'G-var | h-var | ip-netmask | 198.51.100.0/24 (from Objects-F) | Objects-F',
    'G-var | h-ok | ip-netmask | 192.0.2.7 | Objects-F', ' | $net | variable | 198.51.100.0/24 (from Objects-F) | Rules-F' ) ), 'SCM: folder hierarchy, variables' );

// type=address / type=service: a list per group
$groups = function( string $type, string $in, string $args ) use ( $repo, $dir, $read ): array {
    $o = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=' . $type . ' in=' . $in . ' ' . $args . ' actions=exportResolvedToExcel:g.xlsx 2>&1', $o, $rc );
    $rows = $read( $dir . '/g.xlsx' );
    if( is_file( $dir . '/g.xlsx' ) )
        unlink( $dir . '/g.xlsx' );
    $out = array( 'rc' => $rc );
    foreach( $rows as $r )
        $out[$r['location'] . '/' . $r['name']][] = implode( ' | ', array( $r['type'], $r['member'], $r['member type'], $r['group path'], $r['group'], $r['level'], $r['object'], $r['object type'], $r['value'], $r['object location'], $r['note'] ) );
    return $out;
};
$r = $groups( 'address', 'fw.xml', "location=any 'filter=(object is.group)'" );
eq( array( $r['rc'], $r['vsys1/G-ALL'] ?? null, $r['vsys1/G-DYN'] ?? null, isset( $r['vsys1/web-1'] ) ), array( 0, array(
    'address-group | G-WEB | address-group | G-ALL > G-WEB | G-WEB | 2 | web-1 | ip-netmask | 10.1.1.10 | vsys1 | ', 'address-group | G-WEB | address-group | G-ALL > G-WEB | G-WEB | 2 | web-2 | ip-netmask | 10.1.1.11 | vsys1 | ',
    'address-group | G-DB | address-group | G-ALL > G-DB | G-DB | 2 | db-1 | ip-netmask | 10.2.0.5 | vsys1 | ', 'address-group | G-DB | address-group | G-ALL > G-DB | G-DB | 2 | web-2 | ip-netmask | 10.1.1.11 | vsys1 | ',
    'address-group | host-f | fqdn | G-ALL | G-ALL | 1 | host-f | fqdn | www.example.com | vsys1 | ' ),
    array( 'dynamic address-group | tagged | ip-netmask | G-DYN | G-DYN | 1 | tagged | ip-netmask | 10.3.0.1 | vsys1 | ' ), FALSE ), 'type=address: the members of a group with their type and the group that holds them' );
$r = $groups( 'service', 'fw.xml', 'location=any' );
eq( array( $r['vsys1/SG'] ?? null, $r['vsys1/udp-53'] ?? null, $r['predefined/service-https'] ?? null ), array( array( 'service-group | tcp-1-5 | service | SG | SG | 1 | tcp-1-5 | service | tcp/1-5 | vsys1 | source port: 1024-65535',
    'service-group | SG-IN | service-group | SG > SG-IN | SG-IN | 2 | udp-53 | service | udp/53 | vsys1 | ' ), array( 'service |  |  |  |  | 0 | udp-53 | service | udp/53 | vsys1 | ' ), array( 'service |  |  |  |  | 0 | service-https | service | tcp/443 | predefined | ' ) ),
    'type=service: groups, a service that is no group, predefined service' );
$r = $groups( 'address', 'p.xml', "location=any 'filter=(object is.group)'" );
eq( $r['shared/G-S'] ?? null, array( 'address-group | h | ip-netmask | G-S | G-S | 1 | h | ip-netmask | 10.0.0.1 | shared | ' ), 'type=address on Panorama: resolved at the location of the group' );
$r = $groups( 'address', 'scm.xml', "location=any 'filter=(name eq G-var)'" );
eq( $r['Objects-F/G-var'] ?? null, array( 'address-group | h-var | ip-netmask | G-var | G-var | 1 | h-var | ip-netmask | 198.51.100.0/24 (from Objects-F) | Objects-F | value: $net',
    'address-group | h-ok | ip-netmask | G-var | G-var | 1 | h-ok | ip-netmask | 192.0.2.7 | Objects-F | ' ), 'type=address on SCM: folder, variable as value' );

list( $rc, $log ) = $run( 'fw.xml', 'location=any', 'x.html' );
eq( array( $rc !== 0, strpos( $log, 'must end with .xlsx' ) !== FALSE, is_file( $dir . '/x.html' ) ), array( TRUE, TRUE, FALSE ), 'only .xlsx' );

// the writer: text stays text, a full sheet continues on the next one
$w = new XlsxWriter( $dir . '/w.xlsx', 'a/b', array( 'n' => 5, 't' => 10 ), 3 );
foreach( array( '1-5', "a<b>&\"\x01", '=1+1', "\u{e4}" ) as $i => $t )
    $w->row( array( $i, $t ) );
$w->close();
eq( array( $read( $dir . '/w.xlsx' ), $read( $dir . '/w.xlsx', 2 ) ), array( array( array( 'n' => 0, 't' => '1-5' ), array( 'n' => 1, 't' => 'a<b>&"' ) ), array( array( 'n' => 2, 't' => '=1+1' ), array( 'n' => 3, 't' => "\u{e4}" ) ) ), 'XlsxWriter: text stays text, a full sheet continues on the next one' );
echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
