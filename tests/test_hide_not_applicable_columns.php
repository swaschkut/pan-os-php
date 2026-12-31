<?php
/**
 * shadow-hidenotapplicablecolumns: actions=exportToExcel / exportToHtml leave out the columns that can never
 * hold a value for the kind of rows of the report; a column that is only empty in this configuration stays.
 * Without the argument every export is as before. Synthetic data.
 *
 *   php tests/test_hide_not_applicable_columns.php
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
$build = function( string $headers, string $lines, array $never, bool $hide = TRUE ) {
    PH::$shadow_hidenotapplicablecolumns = $hide;
    ob_start();
    $html = ExportToHtmlHelper::buildHtmlExport( $headers, $lines, '', $never );
    ob_end_clean();
    PH::$shadow_hidenotapplicablecolumns = FALSE;
    return $html;
};
$table = function( string $html ) {
    preg_match( '#<thead.*?</thead>#s', $html, $h );
    preg_match( '#<tbody.*?</tbody>#s', $html, $b );
    return ExportToHtmlHelper::tableData( preg_replace( '#</?(thead|tr)[^>]*>#', '', $h[0] ?? '' ), preg_replace( '#</?tbody[^>]*>#', '', $b[0] ?? '' ) );
};
$headers = "<th>ID</th><th>name</th><th>never</th>\n<th>only empty here</th><th>never but a value</th>";
$lines = '<tr><td>1</td><td>a &lt;b&gt;</td><td></td><td></td><td>---</td></tr>' . "\n" . '<tr bgcolor="#DDDDDD"><td>2</td><td>c<br />d</td><td style="white-space: nowrap">---</td><td>---</td><td>v</td></tr>';
$never = array( 'never', 'never but a value', 'no such column' );
eq( $table( $build( $headers, $lines, $never ) ), array( 'columns' => array( 'ID', 'name', 'only empty here', 'never but a value' ),
    'rows' => array( array( '1', 'a <b>', '', '---' ), array( '2', array( 'c', 'd' ), '---', 'v' ) ) ), 'only the column that never applies is left out; one that is only empty here stays, a value is never lost' );
eq( array( count( $table( $build( $headers, $lines, $never, FALSE ) )['columns'] ), count( $table( $build( $headers, $lines, array() ) )['columns'] ) ), array( 5, 5 ), 'without the argument, or a report that names no column: every column' );
eq( $build( $headers, '', $never ) === $build( $headers, '', array() ), TRUE, 'no row: every column stays' );
$short = '<tr><td>1</td><td></td></tr><tr><td>2</td><td></td><td></td><td></td></tr>';
eq( $build( '<th>a</th><th>b</th><th>c</th>', $short, array( 'b' ) ) === $build( '<th>a</th><th>b</th><th>c</th>', $short, array() ), TRUE, 'rows with another number of cells: unchanged' );
eq( array( ExportToHtmlHelper::neverApply( array( 'a' => array( 'x', 'y' ), 'b' => array( 'y', 'z' ) ) ), ExportToHtmlHelper::neverApply( array( 'a' => array( 'x' ), 'b' => array() ) ), ExportToHtmlHelper::neverApply( array() ) ),
    array( array( 'y' ), array(), array() ), 'rows of several kinds: only what none of them can fill' );

// ---- the reports
platformTestConfigs( $dir );
$run = function( string $arguments ) use ( $repo, $dir ) {
    $out = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $arguments . ' 2>&1 < /dev/null', $out );
    return implode( "\n", $out );
};
$run( 'type=scm-export-xml in=scm-export://scm out=scm-tenant.xml' );
$read = function( string $file ) use ( $dir, $table ) { return is_file( $dir . '/' . $file ) ? $table( file_get_contents( $dir . '/' . $file ) ) : array( 'columns' => array(), 'rows' => array() ); };
/** the columns the argument leaves out of a report; an error text when the rest of the table is not the same */
$left = function( string $arguments, string $fields = '' ) use ( $run, $read, $dir ) {
    foreach( array( 'full.html', 'hidden.html' ) as $f )
        if( is_file( $dir . '/' . $f ) )
            unlink( $dir . '/' . $f );
    $run( $arguments . ' ' . escapeshellarg( 'actions=exportToExcel:full.html' . $fields ) );
    $log = $run( $arguments . ' ' . escapeshellarg( 'actions=exportToExcel:hidden.html' . $fields ) . ' shadow-hidenotapplicablecolumns' );
    if( preg_match( '/^(PHP )?(Warning|Notice|Deprecated|Fatal error).*/m', $log, $m ) )
        return $m[0];
    $full = $read( 'full.html' );
    $hidden = $read( 'hidden.html' );
    if( count( $full['rows'] ) === 0 )
        return 'no row';
    $gone = array_diff( $full['columns'], $hidden['columns'] );
    $pick = function( $row ) use ( $gone ) { return array_values( array_diff_key( $row, $gone ) ); };
    foreach( $full['rows'] as $row )
        foreach( $gone as $i => $name )
            if( !in_array( $row[$i], array( '', '---' ), TRUE ) )
                return 'a value of ' . $name . ' is lost';
    return $hidden === array( 'columns' => $pick( $full['columns'] ), 'rows' => array_map( $pick, $full['rows'] ) ) ? array_values( $gone ) : 'another table';
};
eq( $left( 'type=rule in=firewall.xml location=any ruletype=security' ), array( 'rulebase', 'target' ), 'security rules of a firewall: no pre / post, no target; schedule, description, grouptag, the profiles stay although they are empty' );
eq( $left( 'type=rule in=panorama.xml location=any ruletype=security' ), array(), 'security rules of a Panorama: every column can apply' );
eq( $left( 'type=rule in=panorama.xml location=any ruletype=security', ',ResolveAddressSummary' ), array( 'snat_address_resolved_sum', 'dnat_host_resolved_sum' ), 'with ResolveAddressSummary: the two NAT columns' );
eq( $left( 'type=rule in=scm-tenant.xml location=any ruletype=security', ',ResolveAddressSummary' ), array( 'grouptag', 'snat_address_resolved_sum', 'dnat_host_resolved_sum', 'target' ), 'security rules of SCM: no group tag and no target either' );
$nat = $left( 'type=rule in=panorama.xml location=any ruletype=nat', ',ResolveAddressSummary' );
eq( array( is_array( $nat ), is_array( $nat ) ? array_intersect( array( 'snat_address_resolved_sum', 'target', 'grouptag', 'description' ), $nat ) : null, is_array( $nat ) && in_array( 'spyware-profile', $nat, TRUE ) ), array( TRUE, array(), TRUE ), 'NAT rules: no security profile' );
eq( $left( 'type=rule in=panorama.xml location=any ruletype=any', ',ResolveAddressSummary' ), array(), 'every type of rule in one report: every column applies to one of them' );
eq( $left( 'type=service in=panorama.xml location=any ' . escapeshellarg( 'filter=(object is.group)' ) ), array( 'dport', 'sport', 'timeout', 'description' ), 'service groups' );
eq( $left( 'type=service in=panorama.xml location=any ' . escapeshellarg( 'filter=!(object is.group)' ), ',NestedMembers' ),
    array( 'members', 'members count', 'nested members', 'nested members srv resolution', 'nested members location resolution', 'nested members count' ), 'services: the columns of a group' );
eq( array( $left( 'type=service in=panorama.xml location=any' ), $left( 'type=address in=panorama.xml location=any' ), $left( 'type=address in=panorama.xml location=any ' . escapeshellarg( 'filter=(object is.group)' ) ) ), array( array(), array(), array() ), 'objects and groups in one report, address groups: every column' );
eq( $left( 'type=device in=scm-tenant.xml devicetype=container' ), array( 'attached to' ), 'folders of SCM' );
eq( $left( 'type=device in=scm-tenant.xml devicetype=snippet' ), array( 'parent', 'snippets', 'folder_level', 'firewalls', 'firewalls_model', 'firewalls_software_version', 'path' ), 'snippets of SCM' );
eq( $left( 'type=device in=scm-tenant.xml devicetype=container,snippet' ), array(), 'folders and snippets in one report' );
eq( $left( 'type=device in=panorama.xml devicetype=devicegroup' ), array(), 'device groups of a Panorama' );
eq( $left( 'type=zone in=panorama.xml location=any' ), array(), 'a report that names no column: unchanged' );
$run( 'type=service in=panorama.xml location=any ' . escapeshellarg( 'filter=(object is.group)' ) . ' actions=exportToExcel:hidden.xls shadow-hidenotapplicablecolumns' );
eq( array_intersect( array( 'dport', 'name' ), $read( 'hidden.xls' )['columns'] ), array( 1 => 'name' ), 'a .xls name: the same columns' );

// ---- a playbook: for every step, or for one step only
$step = function( string $file, array $more = array() ) { return array( 'type' => 'service', 'location' => 'location=any', 'filter' => 'filter=(object is.group)', 'actions' => 'actions=exportToExcel:' . $file ) + $more; };
file_put_contents( $dir . '/one.json', json_encode( array( 'stagename' => 'stage-', 'command' => array( $step( 'p1.html', array( 'x' => 'shadow-hidenotapplicablecolumns' ) ), $step( 'p2.html' ) ) ) ) );
file_put_contents( $dir . '/all.json', json_encode( array( 'stagename' => 'stage-', 'command' => array( $step( 'p3.html' ), $step( 'p4.html' ) ) ) ) );
$run( 'type=playbook in=panorama.xml out=/dev/null json=one.json' );
$run( 'type=playbook in=panorama.xml out=/dev/null json=all.json shadow-hidenotapplicablecolumns' );
eq( array_map( function( $f ) use ( $read ) { return count( $read( $f )['columns'] ); }, array( 'p1.html', 'p2.html', 'p3.html', 'p4.html' ) ), array( 10, 14, 10, 10 ), 'playbook: the argument at one step counts for this step only, at the playbook for every step' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed > 0 ? 1 : 0 );
