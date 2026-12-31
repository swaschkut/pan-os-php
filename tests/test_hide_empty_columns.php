<?php
/**
 * shadow-hideemptycolumns: actions=exportToExcel / exportToHtml leave out the columns that are empty or '---' in every
 * row. Without the argument every export is as before. Synthetic data.
 *
 *   php tests/test_hide_empty_columns.php
 */
$repo = dirname( __DIR__ );
set_include_path( $repo . PATH_SEPARATOR . get_include_path() );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';
require_once $repo . '/utils/lib/ExportToHtmlHelper.php';
require_once $repo . '/tests/platform_test_configs.php';
require_once $repo . '/tests/cli_test_runner.php';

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
$dir = sys_get_temp_dir() . '/pan-os-php-hide-columns-' . getmypid();
mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );

// ---- the table
$build = function( string $headers, string $lines, bool $hide ) {
    PH::$shadow_hideemptycolumns = $hide;
    ob_start();
    $html = ExportToHtmlHelper::buildHtmlExport( $headers, $lines );
    ob_end_clean();
    PH::$shadow_hideemptycolumns = FALSE;
    return $html;
};
$table = function( string $html ) {
    preg_match( '#<thead.*?</thead>#s', $html, $h );
    preg_match( '#<tbody.*?</tbody>#s', $html, $b );
    return ExportToHtmlHelper::tableData( preg_replace( '#</?(thead|tr)[^>]*>#', '', $h[0] ?? '' ), preg_replace( '#</?tbody[^>]*>#', '', $b[0] ?? '' ) );
};
$headers = "<th>ID</th><th>name</th><th>empty</th>\n<th>dashes</th><th>one value</th><th>zero</th><th>blank &nbsp;</th>";
$lines = '<tr><td>1</td><td>a &lt;b&gt;</td><td></td><td style="white-space: nowrap">---</td><td>---</td><td>0</td><td>&nbsp;</td></tr>' . "\n"
    . '<tr bgcolor="#DDDDDD"><td>2</td><td>c<br />d</td><td> </td><td><span style="x">---</span></td><td>v</td><td>0</td><td></td></tr>';
eq( $table( $build( $headers, $lines, TRUE ) ), array( 'columns' => array( 'ID', 'name', 'one value', 'zero' ), 'rows' => array( array( '1', 'a <b>', '---', '0' ), array( '2', array( 'c', 'd' ), 'v', '0' ) ) ),
    'columns that are empty or --- in every row are left out; a column with one value and a column of 0 stay' );
eq( count( $table( $build( $headers, $lines, FALSE ) )['columns'] ), 7, 'without the argument: every column' );
eq( $build( $headers, '', TRUE ) === $build( $headers, '', FALSE ), TRUE, 'no row: every column stays' );
$short = '<tr><td>1</td><td></td></tr><tr><td>2</td><td></td><td></td><td></td></tr>';
eq( $build( '<th>a</th><th>b</th><th>c</th>', $short, TRUE ) === $build( '<th>a</th><th>b</th><th>c</th>', $short, FALSE ), TRUE, 'rows with another number of cells: unchanged' );

// ---- the reports: firewall, Panorama
platformTestConfigs( $dir );
$run = function( string $arguments ) use ( $repo, $dir ) {
    $out = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $arguments . ' 2>&1 < /dev/null', $out );
    return implode( "\n", $out );
};
$read = function( string $file ) use ( $dir, $table ) { return is_file( $dir . '/' . $file ) ? $table( file_get_contents( $dir . '/' . $file ) ) : array( 'columns' => array(), 'rows' => array() ); };
/** the full table without its empty columns, made here in another way */
$reduced = function( array $t ) {
    $keep = array();
    foreach( $t['rows'] as $row )
        foreach( $row as $i => $cell )
            if( !in_array( is_array( $cell ) ? implode( '', $cell ) : $cell, array( '', '---' ), TRUE ) )
                $keep[$i] = TRUE;
    ksort( $keep );
    $pick = function( $row ) use ( $keep ) { return array_values( array_intersect_key( $row, $keep ) ); };
    return array( 'columns' => $pick( $t['columns'] ), 'rows' => array_map( $pick, $t['rows'] ) );
};
foreach( array( 'firewall', 'panorama' ) as $config )
    foreach( array( 'rule', 'address', 'service', 'zone' ) as $type )
    {
        $run( "type=$type in=$config.xml location=any actions=exportToExcel:full.html" );
        $log = $run( "type=$type in=$config.xml location=any actions=exportToExcel:hidden.html shadow-hideemptycolumns" );
        $full = $read( 'full.html' );
        $hidden = $read( 'hidden.html' );
        if( count( $full['rows'] ) > 0 )
            eq( array( $hidden === $reduced( $full ), preg_match( '/^(PHP )?(Warning|Notice|Deprecated|Fatal error)/m', $log ) ), array( TRUE, 0 ),
                "$config type=$type: " . count( $full['columns'] ) . ' columns, ' . count( $hidden['columns'] ) . ' with the argument' );
        foreach( array( 'full.html', 'hidden.html' ) as $f )
            @unlink( $dir . '/' . $f );
    }
$run( 'type=rule in=firewall.xml location=any actions=exportToExcel:full.html' );
$run( 'type=rule in=firewall.xml location=any actions=exportToExcel:hidden.xls shadow-hideemptycolumns' );
eq( $read( 'hidden.xls' )['columns'], $reduced( $read( 'full.html' ) )['columns'], 'a .xls name: the same columns' );

// ---- a playbook: for every step, or for one step only
$step = function( string $file, array $more = array() ) { return array( 'type' => 'rule', 'location' => 'location=any', 'actions' => 'actions=exportToExcel:' . $file ) + $more; };
file_put_contents( $dir . '/one.json', json_encode( array( 'stagename' => 'stage-', 'command' => array( $step( 'p1.html', array( 'x' => 'shadow-hideemptycolumns' ) ), $step( 'p2.html' ) ) ) ) );
file_put_contents( $dir . '/all.json', json_encode( array( 'stagename' => 'stage-', 'command' => array( $step( 'p3.html' ), $step( 'p4.html' ) ) ) ) );
$run( 'type=playbook in=firewall.xml out=/dev/null json=one.json' );
$run( 'type=playbook in=firewall.xml out=/dev/null json=all.json shadow-hideemptycolumns' );
$n = array_map( function( $f ) use ( $read ) { return count( $read( $f )['columns'] ); }, array( 'p1.html', 'p2.html', 'p3.html', 'p4.html' ) );
$all = count( $read( 'full.html' )['columns'] );
$few = count( $reduced( $read( 'full.html' ) )['columns'] );
eq( $n, array( $few, $all, $few, $few ), 'playbook: the argument at one step counts for this step only, at the playbook for every step' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed > 0 ? 1 : 0 );
