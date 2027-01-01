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
 * Security review of the command line (2026-11-30), synthetic data only:
 *  1. a prepared configuration: external entity (file) is not read, entity bomb / cut / empty / foreign XML end with
 *     an error message and without a PHP fatal error
 *  2. export files (exportToExcel / exportToHtml): names and descriptions with HTML are written as text; a cell that
 *     starts with = + - @ is marked as text for Excel (formula injection)
 *  3. a file name argument with shell characters (exportcsv=) is not executed
 *  4. type=device exportToExcel: a device of a device-group that is not a managed device does not end in a fatal error
 *  5. type=rule-compare generaterulehtmlfile: a rule name of the configuration with a ' is not executed
 *   php tests/test_cli_security.php
 */
$here = dirname( __FILE__ );
$tool = $here . '/../utils/pan-os-php.php';
$in = $here . '/input/panorama-10.0-merger.xml';
$failed = array(); $checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    print ( $actual === $expected ? "ok   " : "FAIL " ) . $msg . "\n";
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
}
$tmp = sys_get_temp_dir() . '/cli-security-' . getmypid();
mkdir( $tmp );
register_shutdown_function( function() use ( $tmp ) { exec( 'rm -rf ' . escapeshellarg( $tmp ) ); } );
$run = function( array $args ) use ( $tool, $tmp ) {
    $cmd = 'cd ' . escapeshellarg( $tmp ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $tool );
    foreach( $args as $a )
        $cmd .= ' ' . escapeshellarg( $a );
    exec( $cmd . ' 2>&1', $out, $rc );
    return array( $rc, implode( "\n", $out ) );
};
$noFatal = function( string $out ) { return !preg_match( '/PHP Fatal|Uncaught|Stack trace/', $out ); };

$config = file_get_contents( $in );
$body = preg_replace( '/^\s*<\?xml[^>]*\?>/', '', $config );
$mark = '<ip-netmask>1.2.2.3/32</ip-netmask>';
eq( substr_count( $body, $mark ), 1, 'test input: the address the prepared configurations are built on' );

// ---- 1. prepared configurations
file_put_contents( $tmp . '/secret.txt', 'CLI-SECURITY-MARKER' );
file_put_contents( $tmp . '/xxe.xml', '<?xml version="1.0"?>' . "\n" . '<!DOCTYPE config [ <!ENTITY xxe SYSTEM "file://' . $tmp . '/secret.txt"> ]>' . "\n"
    . str_replace( $mark, $mark . '<description>&xxe;</description>', $body ) );
list( $rc, $out ) = $run( array( 'type=address', 'actions=display', 'location=any', 'in=' . $tmp . '/xxe.xml' ) );
eq( strpos( $out, 'CLI-SECURITY-MARKER' ) === FALSE, TRUE, 'external entity: the file is not read into the configuration' );
eq( $noFatal( $out ), TRUE, 'external entity: no fatal error' );
list( $rc, $out ) = $run( array( 'type=address', 'actions=exportToExcel:xxe.html', 'location=any', 'in=' . $tmp . '/xxe.xml', 'projectfolder=' . $tmp . '/xxe' ) );
eq( strpos( (string)@file_get_contents( $tmp . '/xxe/xxe.html' ), 'CLI-SECURITY-MARKER' ) === FALSE, TRUE, 'external entity: not in the export file either' );

$entities = '<!ENTITY a "aaaaaaaaaa">';
for( $i = 0; $i < 9; $i++ )
    $entities .= '<!ENTITY ' . chr( 98 + $i ) . ' "' . str_repeat( '&' . chr( 97 + $i ) . ';', 10 ) . '">';
$bad = array(
    'entity bomb' => '<?xml version="1.0"?>' . "\n" . '<!DOCTYPE config [' . $entities . ']>' . "\n" . str_replace( $mark, $mark . '<description>&j;</description>', $body ),
    'cut file' => substr( $config, 0, (int)( strlen( $config ) / 2 ) ),
    'empty file' => '',
    'other XML' => '<a><b/></a>',
    'binary file' => str_repeat( implode( '', array_map( 'chr', range( 0, 255 ) ) ), 20 ),
);
foreach( $bad as $name => $content )
{
    file_put_contents( $tmp . '/bad.xml', $content );
    foreach( array( array( 'type=address', 'actions=display', 'location=any' ), array( 'type=stats' ) ) as $args )
    {
        $start = microtime( TRUE );
        list( $rc, $out ) = $run( array_merge( $args, array( 'in=' . $tmp . '/bad.xml' ) ) );
        eq( array( $rc !== 0, $noFatal( $out ), strpos( $out, 'ERROR' ) !== FALSE, microtime( TRUE ) - $start < 60 ), array( TRUE, TRUE, TRUE, TRUE ),
            $name . ' (' . $args[0] . '): ends with an error message, no fatal error, in time' );
    }
}

// ---- 2. export files
$html = '"><img src=x data-xss=1 onerror="window.__xss=1"><script data-xss=1>window.__xss=1</script>';
$x = function( string $t ) { return htmlspecialchars( $t, ENT_QUOTES | ENT_XML1 ); };
$poison = str_replace( '<entry name="shared-host1">',
    '<entry name="' . $x( '<img src=x data-xss=1>' ) . '"><ip-netmask>9.9.9.9</ip-netmask><description>' . $x( $html ) . '</description></entry>'
    . '<entry name="=cmd|\' /C calc\'!A0"><ip-netmask>9.9.9.8</ip-netmask><description>=HYPERLINK("http://example.invalid","x")</description></entry>'
    . '<entry name="+plus"><ip-netmask>9.9.9.7</ip-netmask><description>@SUM(1+1)</description></entry>'
    . '<entry name="shared-host1">', $config, $n );
eq( $n, 1, 'test input: address shared-host1' );
file_put_contents( $tmp . '/poison.xml', $poison );
foreach( array( 'exportToExcel', 'exportToHtml' ) as $action )
{
    list( $rc, $out ) = $run( array( 'type=address', 'actions=' . $action . ':a.html', 'location=any', 'in=' . $tmp . '/poison.xml', 'projectfolder=' . $tmp . '/' . $action ) );
    $file = (string)@file_get_contents( $tmp . '/' . $action . '/a.html' );
    eq( $rc, 0, $action . ': done' );
    eq( array( substr_count( $file, '<img src=x data-xss' ), substr_count( $file, '<script data-xss' ) ), array( 0, 0 ), $action . ': HTML of a name / description is not in the file as HTML' );
    eq( strpos( $file, '&lt;img src=x data-xss=1' ) !== FALSE, TRUE, $action . ': it is there as text' );
    preg_match_all( '/<td([^>]*)>\s*[=+@][^<]*/', $file, $m );
    $unmarked = array_filter( $m[1], function( $attr ) { return strpos( $attr, 'mso-number-format' ) === FALSE || strpos( $attr, 'sdnum="1033;0;@"' ) === FALSE; } );
    eq( array( count( $m[1] ) >= 4, count( $unmarked ) ), array( TRUE, 0 ), $action . ': every cell that starts with = + @ is marked as text for Excel and LibreOffice' );
}
require_once $here . '/../utils/lib/ExportToHtmlHelper.php';
eq( ExportToHtmlHelper::textCells( '<tr><td>=1+1</td><td style="white-space: nowrap">-2+3</td><td>---</td><td>a=b</td><td>10.0.0.1</td></tr>' ),
    '<tr><td x:str sdnum="1033;0;@" style="mso-number-format:\'\@\'">=1+1</td><td x:str sdnum="1033;0;@" style="white-space: nowrap; mso-number-format:\'\@\'">-2+3</td><td>---</td><td>a=b</td><td>10.0.0.1</td></tr>',
    'textCells: only cells that start with = + - @ (not the placeholder ---)' );
$text = array();
foreach( array( '001122334455', '7951000123456', '12.1.2', ' 11.2.10 ', '0', '10', '8443', '10.0.0.1', '1.1', '10.0.0.0/8', '12.1.2-h1', '001122334455<br />001122334466', 'Remote Networks<br />001122334466', 'fw-1 (001122334455)', '---<br />12.1.2', '--', '- 5', '-1', '<span style="padding-left: 3em">001122334455</span>' ) as $v )
    $text[$v] = strpos( ExportToHtmlHelper::textCells( '<td>' . $v . '</td>' ), 'mso-number-format' ) !== FALSE;
eq( array_map( 'strval', array_keys( array_filter( $text ) ) ), array( '001122334455', '7951000123456', '12.1.2', ' 11.2.10 ', '001122334455<br />001122334466', 'Remote Networks<br />001122334466', '---<br />12.1.2', '- 5', '-1', '<span style="padding-left: 3em">001122334455</span>' ), 'textCells: a serial number keeps its zeros, a version is no date' );

// ---- 3. file name with shell characters
list( $rc, $out ) = $run( array( 'type=stats', 'in=' . $in, 'exportcsv=x.csv;touch INJECTED;' ) );
eq( file_exists( $tmp . '/INJECTED' ), FALSE, 'exportcsv= with shell characters: nothing is executed' );
eq( $noFatal( $out ), TRUE, 'exportcsv= with shell characters: no fatal error' );

// ---- 4. device of a device-group that is not a managed device
$dg = preg_replace( '#(<device-group>\s*<entry name="[^"]+">)#', '$1<devices><entry name="009999999999"/></devices>', $config, 1, $n );
eq( $n, 1, 'test input: a device-group' );
file_put_contents( $tmp . '/dg.xml', $dg );
list( $rc, $out ) = $run( array( 'type=device', 'actions=exportToExcel:d.html', 'location=any', 'in=' . $tmp . '/dg.xml', 'projectfolder=' . $tmp . '/dg' ) );
eq( array( $rc, $noFatal( $out ), file_exists( $tmp . '/dg/d.html' ) ), array( 0, TRUE, TRUE ), 'type=device exportToExcel: device-group with a device that is not managed' );

// ---- 5. rule-compare: the rule name of a prepared configuration goes into the command line of the HTML export
$ruleFiles = function( string $name, string $prefix ) use ( $config, $tmp ) {
    $rule = function( string $source ) use ( $name ) {
        return '<entry name="' . htmlspecialchars( $name, ENT_QUOTES | ENT_XML1 ) . '"><from><member>any</member></from><to><member>any</member></to>'
            . '<source><member>' . $source . '</member></source><destination><member>any</member></destination><service><member>any</member></service>'
            . '<application><member>any</member></application><action>allow</action></entry>';
    };
    $n = 0;
    foreach( array( 1 => 'any', 2 => 'shared-host1' ) as $no => $source )
        file_put_contents( $tmp . '/' . $prefix . $no . '.xml',
            preg_replace( '#(<device-group>\s*<entry name="[^"]+">.*?<pre-rulebase>\s*<security>\s*<rules>)#s', '$1' . str_replace( '$', '\$', $rule( $source ) ), $config, 1, $n ) );
    return $n;
};
eq( $ruleFiles( 'cli-security-rule', 'p' ), 1, 'test input: security pre-rulebase of a device-group' );
list( $rc, $out ) = $run( array( 'type=rule-compare', 'file1=p1.xml', 'file2=p2.xml', 'resolvemode=rulelocation', 'generaterulehtmlfile' ) );
eq( array( $rc, count( glob( $tmp . '/p?.xml_*_cli-security-rule.html' ) ) ), array( 0, 2 ), 'rule-compare generaterulehtmlfile: the HTML files of a changed rule are written' );
$ruleFiles( "x';touch INJECTED2;'", 'i' );
list( $rc, $out ) = $run( array( 'type=rule-compare', 'file1=i1.xml', 'file2=i2.xml', 'resolvemode=rulelocation', 'generaterulehtmlfile' ) );
eq( array( strpos( $out, 'create HTML file' ) !== FALSE, file_exists( $tmp . '/INJECTED2' ) ), array( TRUE, FALSE ), "rule-compare generaterulehtmlfile: a rule name with a ' is not executed" );
foreach( array( '/tmp/p1.json', '/tmp/p2.json', '/tmp/i1.json', '/tmp/i2.json' ) as $j )
    @unlink( $j );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    print " - " . $f . "\n";
exit( count( $failed ) ? 1 : 0 );
