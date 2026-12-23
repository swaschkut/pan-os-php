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
 * type=rule actions=exportToExcel / display with every Resolve… option, one rule of every rule type: a type without an
 * application (authentication, DoS, PBF, …) or without service objects (application override, tunnel inspection, SD-WAN,
 * network packet broker) stopped the export. Synthetic firewall configuration.
 *
 *   php tests/test_rule_export_rule_types.php
 */
$repo = dirname( __DIR__ );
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
$dir = sys_get_temp_dir() . '/ruletypes-' . getmypid();
mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$rules = '<security><rules><entry name="sec"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination><application><member>ssl</member><member>any-gone</member></application><service><member>application-default</member></service><action>allow</action></entry></rules></security>' .
    '<nat><rules><entry name="nat"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination><service>any</service></entry></rules></nat>' .
    '<decryption><rules><entry name="dec"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination><category><member>any</member></category><action>no-decrypt</action></entry></rules></decryption>' .
    '<application-override><rules><entry name="ov"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination><protocol>tcp</protocol><port>1</port><application>ssl</application></entry></rules></application-override>' .
    '<captive-portal><rules><entry name="cp"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination><service><member>any</member></service><action>no-captive-portal</action></entry></rules></captive-portal>' .
    '<authentication><rules><entry name="au"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination><category><member>any</member></category><service><member>service-http</member></service><authentication-enforcement>x</authentication-enforcement></entry></rules></authentication>' .
    '<pbf><rules><entry name="pbf"><from><zone><member>any</member></zone></from><source><member>any</member></source><destination><member>any</member></destination><application><member>ssl</member><member>any-gone</member></application><service><member>any</member></service><action><discard/></action></entry></rules></pbf>' .
    '<qos><rules><entry name="qos"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination><application><member>ssl</member><member>any-gone</member></application><service><member>application-default</member></service><action><class>1</class></action></entry></rules></qos>' .
    '<dos><rules><entry name="dos"><from><zone><member>any</member></zone></from><to><zone><member>any</member></zone></to><source><member>any</member></source><destination><member>any</member></destination><service><member>any</member></service><action><deny/></action></entry></rules></dos>' .
    '<tunnel-inspect><rules><entry name="ti"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination><application><member>ssl</member><member>any-gone</member></application></entry></rules></tunnel-inspect>' .
    '<sdwan><rules><entry name="sd"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination><application><member>ssl</member><member>any-gone</member></application><service><member>any</member></service></entry></rules></sdwan>' .
    '<network-packet-broker><rules><entry name="npb"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination><application><member>ssl</member><member>any-gone</member></application><service><member>any</member></service></entry></rules></network-packet-broker>' .
    '<default-security-rules><rules><entry name="intrazone-default"><action>allow</action></entry></rules></default-security-rules>';
file_put_contents( $dir . '/fw.xml', '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><network/><vsys><entry name="vsys1"><rulebase>' . $rules . '</rulebase></entry></vsys></entry></devices></config>' );
$run = function( string $ruletype, string $action ) use ( $repo, $dir ): array {
    $o = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=rule in=fw.xml location=any ruletype=' . $ruletype . ' ' . escapeshellarg( 'actions=' . $action ) . ' 2>&1', $o, $rc );
    return array( $rc, implode( "\n", $o ) );
};
$fields = 'ResolveAddressSummary|ResolveServiceSummary|ResolveServiceAppDefaultSummary|ResolveApplicationSummary|ResolveScheduleSummary';
foreach( array( 'security', 'nat', 'decryption', 'appoverride', 'captiveportal', 'authentication', 'pbf', 'qos', 'dos', 'tunnelinspection', 'sdwan', 'networkpacketbroker', 'defaultsecurity' ) as $t )
{
    list( $rc, $log ) = $run( $t, 'exportToExcel:' . $t . '.html,' . $fields );
    eq( array( $rc, strpos( $log, 'ERROR' ), is_file( $dir . '/' . $t . '.html' ) ), array( 0, FALSE, TRUE ), $t . ': exportToExcel with every Resolve option' );
}
list( $rc ) = $run( 'any', 'display:' . $fields );
eq( $rc, 0, 'display of all rule types with every Resolve option' );

$run( 'any', 'exportToExcel:any.html,' . $fields );
$d = new DOMDocument();
libxml_use_internal_errors( TRUE );
$d->loadHTML( is_file( $dir . '/any.html' ) ? (string)file_get_contents( $dir . '/any.html' ) : '<p></p>' );
$x = new DOMXPath( $d );
$head = array_map( function( $n ) { return trim( $n->textContent ); }, iterator_to_array( $x->query( '(//table)[1]//th' ) ) );
$r = array();
foreach( $x->query( '(//table)[1]//tr[td]' ) as $tr )
{
    $td = array_map( function( $n ) { return trim( $n->textContent ); }, iterator_to_array( $x->query( 'td', $tr ) ) );
    if( count( $td ) === count( $head ) )
    {
        $row = array_combine( $head, $td );
        $r[$row['name']] = $row;
    }
}
eq( array( $r['sec']['service_appdefault_resolved_sum'] ?? null, $r['au']['service_appdefault_resolved_sum'] ?? null, $r['dos']['application_resolved_sum'] ?? null, $r['ov']['service_count'] ?? null, $r['au']['service_count'] ?? null ),
    array( 'tcp/443,ssl', '', '', '', '2' ), 'the default ports of the applications of a security rule; an empty cell where a rule type has none' );
echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
