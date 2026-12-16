<?php
/**
 * ISC License
 *
 * Copyright (c) 2026, Sven Waschkut - pan-os-php@waschkut.net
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
 * service_resolved_sum of type=rule exportToHtml / exportToExcel ResolveServiceSummary (RuleCallContext::ServiceResolveSummary),
 * synthetic configuration:
 *  - services without a source port: only the destination ports (before: "sport:tcp/0-65535 udp/0-65535" on every rule)
 *  - services with a source port: each source port entry with its own prefix "sport:" (before: only the first one - the
 *    udp entry looked like a destination port)
 *   php tests/test_service_sport_summary.php
 */
$repo = dirname( __DIR__ );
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
$dir = sys_get_temp_dir() . '/svcsport-' . getmypid();
@mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );

$svc = function( $name, $proto, $port, $sport = null ) {
    return '<entry name="' . $name . '"><protocol><' . $proto . '><port>' . $port . '</port>'
        . ( $sport !== null ? '<source-port>' . $sport . '</source-port>' : '' ) . '</' . $proto . '></protocol></entry>';
};
$rule = function( $name, array $services ) {
    return '<entry name="' . $name . '"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source>'
        . '<destination><member>any</member></destination><application><member>any</member></application><service><member>'
        . implode( '</member><member>', $services ) . '</member></service><action>allow</action></entry>';
};
file_put_contents( $dir . '/fw.xml', '<config version="10.1.0"><mgt-config/><shared/><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">'
    . '<service>' . $svc( 'tcp-443', 'tcp', '443' ) . $svc( 'udp-53', 'udp', '53' ) . $svc( 'tcp-8080-hi', 'tcp', '8080', '1024-65535' )
    . $svc( 'udp-500-500', 'udp', '500', '500' ) . $svc( 'tcp-22-two', 'tcp', '22', '1000,2000-2010' ) . '</service>'
    . '<service-group><entry name="sg-plain"><members><member>tcp-443</member><member>udp-53</member></members></entry>'
    . '<entry name="sg-sport"><members><member>tcp-8080-hi</member><member>udp-500-500</member></members></entry></service-group>'
    . '<rulebase><security><rules>' . $rule( 'r-plain', array( 'sg-plain' ) ) . $rule( 'r-sport', array( 'sg-sport', 'tcp-443' ) )
    . $rule( 'r-two', array( 'tcp-22-two' ) ) . $rule( 'r-any', array( 'any' ) ) . '</rules></security></rulebase>'
    . '</entry></vsys></entry></devices></config>' );

exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' )
    . ' type=rule in=fw.xml ' . escapeshellarg( 'actions=exporttohtml:rules.html,ResolveServiceSummary' ) . ' 2>&1', $o, $rc );

// the rules table: the first table of the page
$s = explode( '</table>', (string)@file_get_contents( $dir . '/rules.html' ) )[0];
preg_match_all( '#<th[^>]*>(.*?)</th>#s', $s, $h );
$head = array_map( function( $x ) { return trim( strip_tags( $x ) ); }, $h[1] );
$sum = array();
preg_match_all( '#<tr[^>]*>(.*?)</tr>#s', $s, $tr );
foreach( $tr[1] as $r )
{
    preg_match_all( '#<td[^>]*>(.*?)</td>#s', $r, $td );
    if( count( $td[1] ) !== count( $head ) )
        continue;
    $row = array_combine( $head, array_map( function( $v ) { return trim( html_entity_decode( strip_tags( preg_replace( '#<br\s*/?>#', '|', $v ) ) ) ); }, $td[1] ) );
    $sum[$row['name']] = $row['service_resolved_sum'] ?? null;
}
ksort( $sum );
eq( $rc, 0, 'exportToHtml ResolveServiceSummary runs' );
eq( $sum['r-plain'] ?? null, 'tcp/443|udp/53', 'no source port configured: only the destination ports (no "sport:tcp/0-65535")' );
eq( $sum['r-sport'] ?? null, 'tcp/443|tcp/8080|udp/500|sport:tcp/1024-65535|sport:udp/500', 'source ports: tcp and udp, each with its own prefix; the service without one adds none' );
eq( $sum['r-two'] ?? null, 'tcp/22|sport:tcp/1000|sport:tcp/2000-2010', 'several source port ranges of one protocol: one entry each' );
eq( $sum['r-any'] ?? null, 'tcp/0-65535|udp/0-65535', 'service any: unchanged' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $x )
    echo $x . "\n";
exit( count( $failed ) ? 1 : 0 );
