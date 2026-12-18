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
 * exportToExcel of decryption rules: a decryption rule without <type> ( decryptType null ) - before the export stopped
 * with "get_class(): Argument #1 ($object) must be of type object, null given" in RuleCallContext::enclose() and
 * wrote no file. Synthetic firewall configuration, as HTML file and as export table ( shadow-json ).
 *
 *   php tests/test_rule_export_decryption.php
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

$xml = '<config version="11.1.0"><mgt-config/><shared/><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">'
    . '<rulebase><decryption><rules>'
    . '<entry name="d-typed"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source>'
    . '<destination><member>any</member></destination><service><member>any</member></service><category><member>any</member></category>'
    . '<action>decrypt</action><type><ssl-forward-proxy/></type></entry>'
    . '<entry name="d-no-type"><from/><to/><source/><destination/></entry>'
    . '</rules></decryption></rulebase></entry></vsys></entry></devices></config>';

$dir = sys_get_temp_dir() . '/ruleexportdecryption-' . getmypid();
mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
file_put_contents( $dir . '/fw.xml', $xml );
$cli = 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' )
    . ' type=rule ruletype=decryption in=fw.xml location=any';

exec( $cli . " 'actions=exportToExcel:decryption.html' 2>&1", $out, $rc );
$html = is_file( $dir . '/decryption.html' ) ? (string)file_get_contents( $dir . '/decryption.html' ) : '';
eq( array( $rc, strpos( implode( "\n", $out ), 'get_class()' ) !== FALSE, $html !== '' ), array( 0, FALSE, TRUE ),
    'exportToExcel with a decryption rule without <type>: no error, the file is written' );
eq( array( strpos( $html, 'd-no-type' ) !== FALSE, strpos( $html, 'd-typed' ) !== FALSE, strpos( $html, 'ssl-forward-proxy' ) !== FALSE ), array( TRUE, TRUE, TRUE ),
    'both rules in the file, the type of the rule that has one' );

$json = json_decode( (string)shell_exec( $cli . " 'actions=exportToExcel:decryption2.html' shadow-json 2>/dev/null" ), TRUE );
$t = $json['export-table'] ?? array( 'columns' => array(), 'rows' => array() );
$i = array_search( 'decryption_rule_type', $t['columns'], TRUE );
$n = array_search( 'name', $t['columns'], TRUE );
$types = array();
foreach( $t['rows'] as $row )
    if( $i !== FALSE && $n !== FALSE )
        $types[(string)$row[$n]] = $row[$i];
ksort( $types );
eq( $types, array( 'd-no-type' => '', 'd-typed' => 'ssl-forward-proxy' ), 'export table: empty type for the rule without <type>' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
