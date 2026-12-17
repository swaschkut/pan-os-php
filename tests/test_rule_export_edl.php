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
 * type=rule exportToHtml / exportToExcel ResolveAddressSummary with an external dynamic list (EDL), synthetic configuration:
 *  - an EDL as member of an address group: PHP Fatal error "Call to undefined method EDL::value()" in
 *    RuleCallContext::AddressResolveValueNestedSummary (…_resolved_nested_value) - now 'EDL'
 *  - an EDL directly in the rule: …_resolved_nested_value had no entry for it (the values were shifted against
 *    …_resolved_nested_name) - now one entry per name, same order
 *   php tests/test_rule_export_edl.php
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
$dir = sys_get_temp_dir() . '/ruleedl-' . getmypid();
@mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );

$rule = function( $name, array $src ) {
    return '<entry name="' . $name . '"><from><member>any</member></from><to><member>any</member></to><source><member>'
        . implode( '</member><member>', $src ) . '</member></source><destination><member>any</member></destination>'
        . '<application><member>any</member></application><service><member>any</member></service><action>allow</action></entry>';
};
file_put_contents( $dir . '/fw.xml', '<config version="10.1.0"><mgt-config/><shared/><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">'
    . '<address><entry name="h-web"><ip-netmask>192.0.2.10/32</ip-netmask></entry></address>'
    . '<external-list><entry name="edl-bad"><type><ip><url>https://edl.example.com/bad.txt</url><recurring><hourly/></recurring></ip></type></entry></external-list>'
    . '<address-group><entry name="G-Mixed"><static><member>h-web</member><member>edl-bad</member></static></entry></address-group>'
    . '<rulebase><security><rules>' . $rule( 'r-group', array( 'G-Mixed' ) ) . $rule( 'r-direct', array( 'edl-bad', 'h-web' ) ) . '</rules></security></rulebase>'
    . '</entry></vsys></entry></devices></config>' );

$table = function( string $file ) {
    $s = explode( '</table>', (string)@file_get_contents( $file ) )[0];
    preg_match_all( '#<th[^>]*>(.*?)</th>#s', $s, $h );
    $head = array_map( function( $x ) { return trim( strip_tags( $x ) ); }, $h[1] );
    $rows = array();
    preg_match_all( '#<tr[^>]*>(.*?)</tr>#s', $s, $tr );
    foreach( $tr[1] as $r )
    {
        preg_match_all( '#<td[^>]*>(.*?)</td>#s', $r, $td );
        if( count( $td[1] ) !== count( $head ) )
            continue;
        $row = array_combine( $head, array_map( function( $v ) { return trim( html_entity_decode( strip_tags( preg_replace( '#<br\s*/?>#', '|', $v ) ) ) ); }, $td[1] ) );
        $rows[$row['name']] = array( $row['src_resolved_nested_name'] ?? null, $row['src_resolved_nested_value'] ?? null, $row['src_resolved_sum'] ?? null );
    }
    ksort( $rows );
    return $rows;
};
$want = array( 'r-direct' => array( 'edl-bad|h-web', 'EDL|192.0.2.10/32', '192.0.2.10|edl-bad' ),
    'r-group' => array( 'h-web|edl-bad', '192.0.2.10/32|EDL', '192.0.2.10|edl-bad' ) );
foreach( array( 'exporttohtml', 'exporttoexcel' ) as $action )
{
    $o = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' )
        . ' type=rule in=fw.xml ' . escapeshellarg( 'actions=' . $action . ':' . $action . '.html,ResolveAddressSummary' ) . ' 2>&1', $o, $rc );
    eq( array( $rc, strpos( implode( "\n", $o ), 'Fatal error' ) !== FALSE ), array( 0, FALSE ), $action . ' ResolveAddressSummary with an EDL in a group and in the rule: no fatal error' );
    eq( $table( $dir . '/' . $action . '.html' ), $want, $action . ': nested values aligned with the nested names, an EDL as \'EDL\'' );
}

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $x )
    echo $x . "\n";
exit( count( $failed ) ? 1 : 0 );
