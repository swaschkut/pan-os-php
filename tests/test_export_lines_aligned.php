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
 * The cells of the rule report read line for line (exportToExcel / exportToHtml), synthetic firewall configuration:
 *  - service_resolved_sum: the timeouts of a service stand behind its port on the same line (before: one more line
 *    "timeout" at the end - it read as one more service and named neither the service nor the value); ports of several
 *    services that are merged into one range name the port of the service with the timeout
 *  - ..._resolved_nested_group: "---" for an entry that comes from no group (before: an empty line, which a cell drops -
 *    three names stood beside two lines)
 *  - ..._resolved_value: "unresolved" for a name no object has (before: an empty line)
 *
 *   php tests/test_export_lines_aligned.php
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
$dir = sys_get_temp_dir() . '/exportlines-' . getmypid();
$export = $dir . '/exp';
mkdir( $dir . '/m', 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$run = function( string ...$args ) use ( $repo, $dir ): array {
    $o = array();
    exec( 'cd ' . escapeshellarg( $dir . '/m' ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . implode( ' ', array_map( 'escapeshellarg', $args ) ) . ' 2>&1', $o, $rc );
    return array( $rc, implode( "\n", $o ) );
};
/** name => column => lines of the cell joined by "|" */
$table = function( string $file ) use ( $dir ): array {
    $d = new DOMDocument();
    libxml_use_internal_errors( TRUE );
    $d->loadHTML( is_file( $dir . '/m/' . $file ) ? preg_replace( '#<br\s*/?>#', '|', (string)file_get_contents( $dir . '/m/' . $file ) ) : '<p></p>' );
    $x = new DOMXPath( $d );
    $head = array_map( function( $n ) { return trim( $n->textContent ); }, iterator_to_array( $x->query( '(//table)[1]//th' ) ) );
    $out = array( '#columns' => $head );
    foreach( $x->query( '(//table)[1]//tr[td]' ) as $tr )
    {
        $td = array_map( function( $n ) { return trim( $n->textContent ); }, iterator_to_array( $x->query( 'td', $tr ) ) );
        if( count( $td ) !== count( $head ) )
            continue;
        $row = array_combine( $head, $td );
        $out[$row['name'] . ( isset( $out[$row['name']] ) ? ' @' . ( $row['location'] ?? '' ) : '' )] = $row;
    }
    return $out;
};

$svc = function( string $name, string $proto, string $port, string $override = '' ): string {
    return '<entry name="' . $name . '"><protocol><' . $proto . '><port>' . $port . '</port>' . ( $override !== '' ? '<override><yes>' . $override . '</yes></override>' : '' ) . '</' . $proto . '></protocol></entry>';
};
$sec = function( string $name, array $src, array $svc ): string {
    $m = function( array $l ) { return '<member>' . implode( '</member><member>', $l ) . '</member>'; };
    return '<entry name="' . $name . '"><from><member>any</member></from><to><member>any</member></to><source>' . $m( $src ) . '</source><destination><member>any</member></destination>'
        . '<source-user><member>any</member></source-user><category><member>any</member></category><application><member>any</member></application><service>' . $m( $svc ) . '</service><action>allow</action></entry>';
};
file_put_contents( $dir . '/fw.xml', '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><network/><vsys><entry name="vsys1">'
    . '<address><entry name="web-1"><ip-netmask>10.1.1.10/32</ip-netmask></entry><entry name="web-2"><ip-netmask>10.1.1.11/32</ip-netmask></entry><entry name="mgmt"><ip-netmask>10.9.9.9/32</ip-netmask></entry></address>'
    . '<address-group><entry name="G-WEB"><static><member>web-1</member><member>web-2</member></static></entry></address-group>'
    . '<service>' . $svc( 't-443', 'tcp', '443', '<timeout>3600</timeout><halfclose-timeout>120</halfclose-timeout><timewait-timeout>15</timewait-timeout>' )
    . $svc( 'u-video', 'udp', '4455', '<timeout>3600</timeout>' ) . $svc( 't-plain', 'tcp', '8443' ) . $svc( 't-low', 'tcp', '8000-8005', '<timeout>900</timeout>' ) . $svc( 't-high', 'tcp', '8006-8010' )
    . $svc( 't-two', 'tcp', '80,8080', '<timeout>600</timeout>' ) . '</service>'
    . '<service-group><entry name="SG"><members><member>t-plain</member><member>u-video</member></members></entry></service-group>'
    . '<rulebase><security><rules>'
    . $sec( 'r-three', array( 'mgmt', 'G-WEB', 'no-object' ), array( 'SG', 't-443' ) )
    . $sec( 'r-merged', array( 'web-1' ), array( 't-low', 't-high' ) )
    . $sec( 'r-two', array( 'web-1' ), array( 't-two', 't-plain' ) )
    . $sec( 'r-none', array( 'web-1' ), array( 't-plain' ) )
    . $sec( 'r-any', array( 'any' ), array( 'any' ) )
    . '</rules></security></rulebase></entry></vsys></entry></devices></config>' );
list( $rc, $out ) = $run( 'type=rule', 'in=../fw.xml', 'location=any', 'actions=exportToExcel:r.html,ResolveAddressSummary|ResolveServiceSummary|ResolveGroupPath' );
$r = $table( 'r.html' );
$three = $r['r-three'] ?? array();
eq( array( $rc, $three['service_resolved_sum'] ?? null ), array( 0, 'tcp/443 timeout:3600 halfclose-timeout:120 timewait-timeout:15|tcp/8443|udp/4455 timeout:3600' ),
    'service_resolved_sum: three services, three lines - each timeout behind its port, no line "timeout"' );
eq( array( $r['r-merged']['service_resolved_sum'] ?? null, $r['r-two']['service_resolved_sum'] ?? null, $r['r-none']['service_resolved_sum'] ?? null ),
    array( 'tcp/8000-8010 timeout:900(tcp/8000-8005)', 'tcp/80 timeout:600|tcp/8080 timeout:600|tcp/8443', 'tcp/8443' ),
    'ports merged into one range name the port of the service with the timeout; a service with two ports: behind each; no timeout: the port only' );
$none = 0;
foreach( $r as $name => $row )
    if( $name !== '#columns' )
        $none += (int)preg_match( '/(^|\|)timeout(\||$)/', $row['service_resolved_sum'] ?? '' );
eq( $none, 0, 'no cell has a line of its own "timeout"' );
eq( array( $three['src'] ?? null, $three['src_resolved_nested_name'] ?? null, $three['src_resolved_nested_group'] ?? null, $three['service_resolved_nested_name'] ?? null, $three['service_resolved_nested_group'] ?? null ),
    array( 'mgmt|G-WEB|no-object', 'mgmt|web-1|web-2|no-object', '---|G-WEB|G-WEB|---', 't-plain|u-video|t-443', 'SG|SG|---' ),
    '..._resolved_nested_group: --- for an entry of no group - as many lines as names' );
eq( array( $three['src_resolved_type'] ?? null, $three['src_resolved_value'] ?? null, $three['src_resolved_nested_value'] ?? null ), array( 'ip-netmask|group-static|tmp', '10.9.9.9/32|group|unresolved', '10.9.9.9/32|10.1.1.10/32|10.1.1.11/32|unresolved' ),
    '..._resolved_value: unresolved for a name no object has (before: an empty line) - as many lines as src' );
eq( array( $r['r-any']['src_resolved_nested_name'] ?? null, $r['r-any']['src_resolved_nested_group'] ?? null, $r['r-any']['service_resolved_nested_name'] ?? null, $r['r-any']['service_resolved_nested_group'] ?? null ),
    array( '0.0.0.0/0|::0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', '---|---', 'tcp/0-65535|udp/0-65535', '---|---' ), 'any: the group column has the two lines of the names beside it' );
// every line-for-line column has as many lines as the column it stands beside
$pairs = array( 'src_resolved_type' => 'src', 'src_resolved_value' => 'src', 'src_resolved_nested_group' => 'src_resolved_nested_name', 'src_resolved_nested_value' => 'src_resolved_nested_name',
    'src_resolved_nested_location' => 'src_resolved_nested_name', 'service_resolved_type' => 'service', 'service_resolved_nested_group' => 'service_resolved_nested_name',
    'service_resolved_nested_value' => 'service_resolved_nested_name', 'service_resolved_nested_location' => 'service_resolved_nested_name' );
$bad = array();
foreach( $r as $name => $row )
    if( $name !== '#columns' )
        foreach( $pairs as $col => $beside )
            // any is a keyword: its value are the two ranges (IPv4, IPv6), it has no type
            if( ( $row[$beside] ?? '' ) !== 'any' && ( substr_count( $row[$col] ?? '', '|' ) !== substr_count( $row[$beside] ?? '', '|' ) || preg_match( '/(^\||\|\||\|$)/', $row[$col] ?? '' ) ) )
                $bad[] = $name . ' ' . $col;
eq( $bad, array(), 'every line-for-line column has as many lines as the column beside it, none of them empty' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
