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
 * exportToExcel to a .xls name and type=html-merger pretty: the sheet for Excel - a width per column, the header row fixed
 * with a filter, no box of the page's search index, a cell over Excel's limit cut at a line and named in the output. A
 * .html name and a workbook without the option stay as they are. Synthetic configuration.
 *
 *   php tests/test_export_xls_pretty.php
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
$dir = sys_get_temp_dir() . '/xlspretty-' . getmypid();
mkdir( $dir . '/m', 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$run = function( string ...$args ) use ( $repo, $dir ): array {
    $o = array();
    exec( 'cd ' . escapeshellarg( $dir . '/m' ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . implode( ' ', array_map( 'escapeshellarg', $args ) ) . ' 2>&1', $o, $rc );
    return array( $rc, implode( "\n", $o ) );
};
/** the data cells of the first table, row by row: the lines of each cell joined by "\n" */
$cells = function( string $file ) use ( $dir ): array {
    $s = (string)@file_get_contents( $dir . '/m/' . $file );
    $out = array();
    if( preg_match_all( '#<tr[^>]*>(.*?)</tr>#s', substr( $s, (int)strpos( $s, '<tbody' ) ), $rows ) )
        foreach( $rows[1] as $row )
            if( preg_match_all( '#<td[^>]*>(.*?)</td>#s', $row, $m ) )
                $out[] = array_map( function( $c ) { return implode( "\n", array_map( function( $p ) { return html_entity_decode( strip_tags( $p ), ENT_QUOTES | ENT_HTML5, 'UTF-8' ); }, preg_split( '#<br\s*/?>#i', $c ) ) ); }, $m[1] );
    return $out;
};
$units = function( string $s ): int { return (int)( strlen( mb_convert_encoding( $s, 'UTF-16LE', 'UTF-8' ) ) / 2 ); };

// a firewall with a group of 5,200 addresses (its resolved cells are over 32,767 characters) and a very long FQDN
$a = '';
$g = '';
for( $i = 0; $i < 5200; $i++ )
{
    $a .= sprintf( '<entry name="h-%04d"><ip-netmask>10.%d.%d.%d/32</ip-netmask></entry>', $i, intdiv( $i, 65536 ) % 256, intdiv( $i, 256 ) % 256, $i % 256 );
    $g .= sprintf( '<member>h-%04d</member>', $i );
}
$a .= '<entry name="long-fqdn"><fqdn>' . str_repeat( 'a', 60 ) . '.' . str_repeat( 'b', 60 ) . '.' . str_repeat( 'c', 60 ) . '.example.com</fqdn></entry>';
$rule = function( string $name, string $src ): string {
    return '<entry name="' . $name . '"><from><member>trust</member></from><to><member>untrust</member></to><source><member>' . $src . '</member></source><destination><member>any</member></destination>'
        . '<source-user><member>any</member></source-user><category><member>any</member></category><application><member>any</member></application><service><member>any</member></service><action>allow</action></entry>';
};
file_put_contents( $dir . '/fw.xml', '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><network/><vsys><entry name="vsys1">'
    . '<zone><entry name="trust"><network><layer3/></network></entry><entry name="untrust"><network><layer3/></network></entry></zone>'
    . '<address>' . $a . '</address><address-group><entry name="g-big"><static>' . $g . '</static></entry></address-group>'
    . '<rulebase><security><rules>' . $rule( 'small', 'h-0001' ) . $rule( 'big', 'g-big' ) . $rule( 'long', 'long-fqdn' ) . $rule( 'small &amp; two', 'h-0002' ) . '</rules></security></rulebase>'
    . '</entry></vsys></entry></devices></config>' );

list( $rc, $outHtml ) = $run( 'type=rule', 'in=../fw.xml', 'location=any', 'actions=exportToExcel:r.html,ResolveAddressSummary' );
list( $rc2, $outXls ) = $run( 'type=rule', 'in=../fw.xml', 'location=any', 'actions=exportToExcel:r.xls,ResolveAddressSummary' );
$html = (string)@file_get_contents( $dir . '/m/r.html' );
$xls = (string)@file_get_contents( $dir . '/m/r.xls' );
$h = $cells( 'r.html' );
$x = $cells( 'r.xls' );
eq( array( $rc, $rc2, count( $h ) >= 4, count( $x ) ), array( 0, 0, TRUE, count( $h ) ), 'both exports are written, with the same rows' );
eq( array( strpos( $html, '<col width=' ), strpos( $html, 'x:autofilter' ), strpos( $html, '<div id="panos-index-widget">' ) !== FALSE, substr_count( $outHtml, 'cell cut at the Excel limit' ) ),
    array( FALSE, FALSE, TRUE, 0 ), '.html name: the page as before - no widths, no Excel settings, the search index box, no cell cut' );

// the cells: all the same, but those over the limit
$over = array();
$other = 0;
$cutOk = TRUE;
foreach( $h as $i => $row )
    foreach( $row as $j => $cell )
    {
        if( $units( $cell ) <= 32767 )
        {
            $other += (int)( rtrim( $cell ) !== rtrim( $x[$i][$j] ?? '' ) );
            continue;
        }
        $over[] = $units( $cell );
        $lines = explode( "\n", $x[$i][$j] ?? '' );
        $last = array_pop( $lines );
        $kept = implode( "\n", $lines );
        $cutOk = $cutOk && $units( $x[$i][$j] ?? '' ) <= 32767 && strpos( $cell, $kept . "\n" ) === 0
            && $last === '[cut at the Excel limit of 32767 characters, the whole cell has ' . $units( $cell ) . ': export to a .html name for all of it]';
    }
eq( array( count( $over ) > 0, $other, $cutOk, substr_count( $outXls, 'WARNING: cell cut at the Excel limit: r.xls, Excel row 3, column ' ) ), array( TRUE, 0, TRUE, count( $over ) ),
    '.xls name: a cell over 32,767 characters is cut at a line, ends with the line that says so and is named in the output; every other cell is the same' );

$columns = preg_match_all( '#<th[ >]#', substr( $xls, 0, (int)strpos( $xls, '</thead>' ) ) );
preg_match_all( '#<col width="(\d+)"#', $xls, $w );
$widths = array_map( 'intval', $w[1] );
$col = array_search( 'src', array_map( function( $t ) { return trim( strip_tags( $t ) ); }, preg_match_all( '#<th[^>]*>(.*?)</th>#s', $xls, $t ) ? $t[1] : array() ), TRUE );
eq( array( count( $widths ), min( $widths ?: array( 0 ) ) >= 30, max( $widths ?: array( 0 ) ) <= 707, substr_count( $xls, '<th x:autofilter="all">' ) ),
    array( $columns, TRUE, TRUE, $columns ), '.xls name: a width for every column (at most 700 pixels of text), the header cells with the filter' );
eq( array( strpos( $xls, '<div id="panos-index-widget">' ), strpos( $xls, 'Building search index' ) !== FALSE && strpos( $xls, 'Building search index' ) > strpos( $xls, '<table>' ) ? 'after' : ( strpos( substr( $xls, (int)strpos( $xls, '<body' ), 20000 ), 'Building search index' ) === FALSE ? 'gone' : 'before' ) ),
    array( FALSE, 'gone' ), '.xls name: the box of the search index is not in the sheet' );
eq( array( (bool)preg_match( '#<x:Name>r</x:Name>.*<x:FreezePanes/>.*<x:SplitHorizontal>1</x:SplitHorizontal>#s', $xls ), (bool)preg_match( '#<x:Formula>=\'r\'!\$A\$1:\$[A-Z]+\$5</x:Formula>#', $xls ),
    (bool)preg_match( '#table td \{[^}]*vertical-align: top;[^}]*font-size: 10pt;#', $xls ), strpos( $xls, 'bgcolor="#E8EDF3"' ) !== FALSE && strpos( $xls, 'bgcolor="#DDDDDD"' ) === FALSE ),
    array( TRUE, TRUE, TRUE, TRUE ), '.xls name: the header row fixed, the filter over all rows, cells at the top in 10 points, every second row shaded' );
// the column of the long FQDN is as wide as its line, not cut to the width of the short cells
eq( $col !== FALSE && isset( $widths[$col] ) && $widths[$col] > 40, TRUE, '.xls name: a column is as wide as its lines' );

list( $rc, $json ) = $run( 'type=rule', 'in=../fw.xml', 'location=any', 'actions=exportToExcel:j.xls,ResolveAddressSummary', 'shadow-json' );
$j = json_decode( substr( $json, (int)strpos( $json, '{' ) ), TRUE );
$whole = FALSE;
foreach( (array)( $j['export-table']['rows'] ?? $j['export-table'] ?? array() ) as $row )
    foreach( (array)$row as $cell )
        $whole = $whole || ( is_string( $cell ) && strlen( $cell ) > 40000 ) || ( is_array( $cell ) && count( $cell ) >= 5200 );
eq( array( $rc, $whole, strpos( $json, 'cut at the Excel limit of' ) !== FALSE && strpos( json_encode( $j['export-table'] ?? null ), 'cut at the Excel limit of' ) !== FALSE ), array( 0, TRUE, FALSE ),
    '.xls name with shadow-json: the JSON table keeps the whole cell' );

// type=html-merger: without the option as before, with it the look and the widths; the cells are the same
exec( 'python3 -c "import pandas, bs4, xlsxwriter, lxml" 2>&1', $o, $py );
if( $py !== 0 )
    echo "skip type=html-merger pretty: python3 without pandas / bs4 / xlsxwriter / lxml\n";
else
{
    mkdir( $dir . '/p', 0700 );
    copy( $dir . '/m/r.html', $dir . '/p/r.html' );
    list( $rcA, $outA ) = $run( 'type=html-merger', 'projectfolder=' . $dir . '/p', 'exportCSV=plain.xlsx' );
    list( $rcB, $outB ) = $run( 'type=html-merger', 'projectfolder=' . $dir . '/p', 'exportCSV=pretty.xlsx', 'pretty' );
    $part = function( string $file, string $name ) use ( $dir ): string {
        $zip = new ZipArchive();
        return $zip->open( $dir . '/p/' . $file ) === TRUE ? (string)$zip->getFromName( $name ) : '';
    };
    $sheetOf = function( string $file ) use ( $part ): string {
        foreach( array( 'xl/worksheets/sheet1.xml', 'xl/worksheets/sheet2.xml' ) as $n )
            if( strpos( $part( $file, $n ), '<sheetData>' ) !== FALSE && substr_count( $part( $file, $n ), '<row ' ) >= 5 )
                return $part( $file, $n );
        return '';
    };
    eq( array( $rcA, $rcB, $part( 'plain.xlsx', 'xl/sharedStrings.xml' ) !== '', $part( 'plain.xlsx', 'xl/sharedStrings.xml' ) === $part( 'pretty.xlsx', 'xl/sharedStrings.xml' ) ), array( 0, 0, TRUE, TRUE ),
        'type=html-merger: the texts of the cells are the same with and without pretty' );
    eq( array( strpos( $part( 'plain.xlsx', 'xl/styles.xml' ), 'Tahoma' ) !== FALSE, strpos( $sheetOf( 'plain.xlsx' ), '<cols>' ) !== FALSE ), array( FALSE, FALSE ), 'type=html-merger without pretty: no font, no widths - as before' );
    $styles = $part( 'pretty.xlsx', 'xl/styles.xml' );
    $sheet = $sheetOf( 'pretty.xlsx' );
    eq( array( strpos( $styles, '<name val="Tahoma"/>' ) !== FALSE, stripos( $styles, 'FF3A3A3A' ) !== FALSE, stripos( $styles, 'FFE8EDF3' ) !== FALSE, preg_match_all( '#<col min="\d+" max="\d+" width="[0-9.]+"#', $sheet ) >= 10,
        strpos( $sheet, 'state="frozen"' ) !== FALSE, strpos( $sheet, '<autoFilter ' ) !== FALSE ), array( TRUE, TRUE, TRUE, TRUE, TRUE, TRUE ),
        'type=html-merger pretty: Tahoma, header and row colours, a width per column, the header row fixed with its filter' );
    $max = 0.0;
    if( preg_match_all( '#<col min="\d+" max="\d+" width="([0-9.]+)"#', $sheet, $cw ) )
        $max = max( array_map( 'floatval', $cw[1] ) );
    eq( $max > 20 && $max <= 102, TRUE, 'type=html-merger pretty: no column wider than about 100 characters' );
}
echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
