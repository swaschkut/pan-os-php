<?php
/**
 * actions=exportToExcel with a .xlsx name: a real workbook - a serial number is a text there and keeps its leading zeros, also in
 * Google Sheets (which does not read the text marks of a .xls export). No network, synthetic data.
 *
 *   php tests/test_export_xlsx.php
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
if( !class_exists( 'ZipArchive' ) )
{
    echo "skip: PHP without the extension zip\n";
    exit( 0 );
}
$dir = sys_get_temp_dir() . '/pan-os-php-xlsx-' . getmypid();
mkdir( $dir . '/export/config', 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );

/** the sheet of a workbook: list of rows, a cell array( type: s = text / n = number, value, format ) */
$read = function( string $file ): array {
    $zip = new ZipArchive();
    if( $zip->open( $file ) !== TRUE )
        return array( 'no workbook' );
    foreach( array( '[Content_Types].xml', '_rels/.rels', 'xl/workbook.xml', 'xl/_rels/workbook.xml.rels', 'xl/styles.xml', 'xl/sharedStrings.xml', 'xl/worksheets/sheet1.xml' ) as $part )
        if( @simplexml_load_string( (string)$zip->getFromName( $part ) ) === FALSE )
            return array( 'no XML: ' . $part );
    $strings = array();
    foreach( simplexml_load_string( $zip->getFromName( 'xl/sharedStrings.xml' ) )->si as $si )
        $strings[] = (string)$si->t;
    $styles = simplexml_load_string( $zip->getFromName( 'xl/styles.xml' ) );
    $rows = array();
    foreach( simplexml_load_string( $zip->getFromName( 'xl/worksheets/sheet1.xml' ) )->sheetData->row as $row )
    {
        $cells = array();
        foreach( $row->c as $c )
            $cells[] = array( (string)$c['t'] === 's' ? 's' : 'n', (string)$c['t'] === 's' ? $strings[(int)$c->v] : (string)$c->v, (int)$styles->cellXfs->xf[(int)$c['s']]->alignment['indent'] );
        $rows[] = $cells;
    }
    return $rows;
};

// ---- 1. the table
require_once $repo . '/utils/lib/ExportToHtmlHelper.php';
$values = array( '001122334455', '7951000123456', '12.1.2', '0', '8443', '0123', '123456789', '-5', '=1+1', '---', '1.5', '_x0041_', 'a &lt;b&gt; &amp; "c"', 'x<br />' . "\n" . '001122334455', "bell\x07", '', "\u{1F512} gr\u{FC}n" );
$lines = '';
foreach( $values as $v )
    $lines .= '<tr><td>' . $v . '</td><td style="white-space: nowrap"><span style="padding-left: 3em">n</span></td></tr>' . "\n";
file_put_contents( $dir . '/a.xlsx', ExportToHtmlHelper::fileContent( 'a.xlsx', "<th>va</th>\n<th>name</th>\n", $lines ) );
$rows = $read( $dir . '/a.xlsx' );
eq( $rows[0], array( array( 's', 'va', 0 ), array( 's', 'name', 0 ) ), 'the header' );
eq( array_map( function( $r ) { return $r[0][0] . ':' . $r[0][1]; }, array_slice( $rows, 1 ) ), array( 's:001122334455', 's:7951000123456', 's:12.1.2', 'n:0', 'n:8443', 's:0123', 's:123456789', 's:-5', 's:=1+1', 's:---', 's:1.5',
    's:_x005F_x0041_', 's:a <b> & "c"', "s:x\n001122334455", 's:bell', 'n:', "s:\u{1F512} gr\u{FC}n" ), 'a serial number, a version, 0123, =1+1 are texts; a count is a number' );
eq( $rows[1][1], array( 's', 'n', 2 ), 'the name of a tree: indented two levels' );
eq( strpos( ExportToHtmlHelper::fileContent( 'a.xls', '<th>a</th>', '<tr><td>001</td></tr>' ), '<html' ) !== FALSE, TRUE, 'a .xls name: as before' );
$long = ExportToHtmlHelper::fileContent( 'l.xlsx', '<th>a</th>', '<tr><td>' . str_repeat( 'line of text<br />', 4000 ) . '</td></tr>' );
file_put_contents( $dir . '/l.xlsx', $long );
$cell = $read( $dir . '/l.xlsx' )[1][0][1];
eq( array( strlen( $cell ) <= 32767, strpos( $cell, '[cut at the Excel limit of ' ) !== FALSE ), array( TRUE, TRUE ), 'a cell over the limit of Excel is cut and says so' );

// ---- 2. the report of the firewalls of SCM
$folder = function( $name, $parent, $type = 'container', array $more = array() ) { return array( 'id' => 'id-' . $name, 'name' => $name, 'parent' => $parent, 'type' => $type ) + $more; };
file_put_contents( $dir . '/export/manifest.json', json_encode( array( 'tsg_id' => '1234567890' ) ) );
file_put_contents( $dir . '/export/config/01_folders.json', json_encode( array( 'data' => array( $folder( 'All', '' ), $folder( 'ngfw-shared', 'All' ), $folder( 'East', 'ngfw-shared' ),
    $folder( '001122334401', 'East', 'on-prem', array( 'display_name' => 'fw-1' ) ), $folder( '001122334402', 'East', 'on-prem', array( 'display_name' => 'fw-2' ) ) ) ) ) );
file_put_contents( $dir . '/export/config/02_snippets.json', json_encode( array( 'data' => array() ) ) );
$out = array();
exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' )
    . ' type=device in=scm-export://export devicetype=deviceonprem actions=exportToExcel:firewalls.xlsx 2>&1 < /dev/null', $out );
$rows = $read( $dir . '/firewalls.xlsx' );
eq( array_map( function( $r ) { return array_slice( $r, 0, 3 ); }, $rows ), array( array( array( 's', 'ID', 0 ), array( 's', 'name', 0 ), array( 's', 'display_name', 0 ) ),
    array( array( 'n', '1', 0 ), array( 's', '001122334401', 0 ), array( 's', 'fw-1', 0 ) ), array( array( 'n', '2', 0 ), array( 's', '001122334402', 0 ), array( 's', 'fw-2', 0 ) ) ),
    'type=device devicetype=deviceonprem: the serial numbers with their zeros, not indented (no folder in the list)' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed > 0 ? 1 : 0 );
