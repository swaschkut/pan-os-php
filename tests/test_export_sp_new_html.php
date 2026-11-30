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
 * type=securityprofile actions=exportSPNEWtoHTML: the page of exportSPtoHTML with the overview at the top as the
 * diagram of pan-os-php; a button switches to the table and back (Graph at the start). The page of exportSPtoHTML
 * keeps its table only.
 *
 *   php tests/test_export_sp_new_html.php
 */
$repo = dirname( __DIR__ );
$tmp = sys_get_temp_dir() . '/sp-new-html-' . getmypid();
@mkdir( $tmp, 0700, TRUE );
$checks = 0;
$failed = array();
$eq = function( $got, $want, $msg ) use ( &$checks, &$failed ) {
    $checks++;
    $ok = $got === $want;
    print ( $ok ? "ok   " : "FAIL " ) . $msg . ( $ok ? "" : "\n     got:  " . json_encode( $got ) . "\n     want: " . json_encode( $want ) ) . "\n";
    if( !$ok )
        $failed[] = $msg;
};
$run = function( string $in, string $action, string $file ) use ( $repo, $tmp ): string {
    $log = (string)shell_exec( 'cd ' . escapeshellarg( $tmp ) . ' && php ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=securityprofile in='
        . escapeshellarg( $in ) . ' location=any actions=' . $action . ':' . $file . ' 2>&1' );
    return (string)@file_get_contents( $tmp . '/' . $file ) ?: $log;
};

foreach( array( 'dg-hierarchy-panorama.xml', 'certificate-usage-firewall.xml', 'SCM-import.xml' ) as $input )
{
    $in = $repo . '/tests/input/' . $input;
    $new = $run( $in, 'exportSPNEWtoHTML', 'new.html' );
    $old = $run( $in, 'exportSPtoHTML', 'old.html' );
    $eq( array( strpos( $new, 'id="chart"' ) !== FALSE, strpos( $new, 'function createCoxcombChart' ) !== FALSE, strpos( $new, 'renderMetricsChart();' ) !== FALSE,
        strpos( $new, 'font/ttf;base64' ) !== FALSE ),
        array( TRUE, TRUE, TRUE, TRUE ), $input . ': exportSPNEWtoHTML - the diagram at the top (d3, script, font in the file)' );
    $eq( array( strpos( $new, 'id="overview-metrics-tbody"' ) !== FALSE, preg_match( '/id="overview-table-view" style="[^"]*display: none;/', $new ),
        strpos( $new, "switchOverviewView('table')" ) !== FALSE, strpos( $new, 'data-view="graph" onclick' ) !== FALSE && strpos( $new, '<button type="button" class="active" data-view="graph"' ) !== FALSE ),
        array( TRUE, 1, TRUE, TRUE ), $input . ': exportSPNEWtoHTML - the table is there too, hidden at the start; button Graph (active) / Table' );
    $eq( array( strpos( $old, 'id="overview-metrics-tbody"' ) !== FALSE, strpos( $old, 'createCoxcombChart' ) !== FALSE ), array( TRUE, FALSE ),
        $input . ': exportSPtoHTML - the table at the top, no diagram' );
    // the rest of the page is the same: the sections of the profiles
    preg_match_all( '/<section[^>]* id="(sec-[a-z-]+)"/', $new, $a );
    preg_match_all( '/<section[^>]* id="(sec-[a-z-]+)"/', $old, $b );
    $eq( $a[1], $b[1], $input . ': the same sections below the overview' );
}

foreach( glob( $tmp . '/*' ) ?: array() as $f )
    unlink( $f );
rmdir( $tmp );
print $checks . " checks, " . count( $failed ) . " failed\n";
exit( count( $failed ) > 0 ? 1 : 0 );
