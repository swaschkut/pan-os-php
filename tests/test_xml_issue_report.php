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
 * type=xml-issue: names of the configuration are text in xml_issue_report.html, never HTML. Synthetic input.
 *
 *   php tests/test_xml_issue_report.php
 */
$repo = dirname( __DIR__ );
$dir = sys_get_temp_dir() . '/xml-issue-' . getmypid();
mkdir( $dir, 0700 );
$name = 'h1"><img src=x onerror=alert(1)>';
$h = htmlspecialchars( $name, ENT_QUOTES | ENT_XML1 );
file_put_contents( $dir . '/in.xml', '<?xml version="1.0"?><config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1"><address>'
    . '<entry name="' . $h . '"><ip-netmask>192.0.2.1</ip-netmask></entry></address><rulebase><security><rules/></security></rulebase></entry></vsys></entry></devices></config>' );
exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=xml-issue in=in.xml out=out.xml 2>&1', $o, $rc );
$page = (string)@file_get_contents( $dir . '/xml_issue_report.html' );
$ok = array(
    'the run ends without error and writes the report' => $rc === 0 && strpos( $page, 'Detailed Misconfigurations' ) !== FALSE,
    'the name is in the report as text' => strpos( $page, 'h1&quot;&gt;&lt;img src=x' ) !== FALSE,
    'and nowhere as HTML' => $page !== '' && strpos( $page, '<img' ) === FALSE );
foreach( scandir( $dir ) as $f )
    if( is_file( $dir . '/' . $f ) )
        unlink( $dir . '/' . $f );
@rmdir( $dir );
foreach( $ok as $what => $v )
    print ( $v ? 'ok   ' : 'FAIL ' ) . $what . "\n";
$bad = count( array_filter( $ok, function( $v ) { return !$v; } ) );
if( $bad )
    print implode( "\n", array_slice( $o, -15 ) ) . "\n";
print "\n" . count( $ok ) . " checks, " . $bad . " failed\n";
exit( $bad ? 1 : 0 );
