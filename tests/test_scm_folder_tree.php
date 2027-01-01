<?php
/**
 * Copyright (c) 2024, Sven Waschkut - pan-os-php@waschkut.net
 *
 * type=device exportToExcel / exportToHtml of SCM folders: the rows in the order of the folder tree, the columns
 * folder_level, firewalls, firewalls_model, firewalls_software_version and path. Synthetic data.
 *
 *   php tests/test_scm_folder_tree.php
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
$dir = sys_get_temp_dir() . '/pan-os-php-scm-tree-' . getmypid();
mkdir( $dir . '/export/config', 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );

$folder = function( $name, $parent, $type = 'container', array $more = array() ) {
    return array( 'id' => 'id-' . $name, 'name' => $name, 'parent' => $parent, 'type' => $type ) + $more;
};
// not in the order of the tree; a name with characters of HTML. pan-os-php adds the folders of Prisma Access every tenant has
$folders = array( $folder( 'All', '', 'container', array( 'snippets' => array( 'S1' ) ) ), $folder( 'Prisma Access', 'All' ), $folder( 'ngfw-shared', 'All' ), $folder( 'West', 'ngfw-shared' ), $folder( 'East', 'ngfw-shared' ),
    $folder( 'East-10', 'East' ), $folder( 'East-2 <a> & b', 'East' ), $folder( 'Lab', 'East-10' ), $folder( 'Service Connections', 'Prisma Access', 'cloud' ), $folder( 'Remote Networks', 'Prisma Access', 'cloud' ),
    $folder( '001122334402', 'East-10', 'on-prem', array( 'display_name' => 'fw-2', 'model' => 'PA-440' ) ), $folder( '001122334401', 'East-10', 'on-prem', array( 'display_name' => 'fw-1' ) ), $folder( '001122334404', 'East-10', 'on-prem' ), $folder( '001122334403', 'East', 'on-prem', array( 'display_name' => 'fw-3' ) ) );
file_put_contents( $dir . '/export/manifest.json', json_encode( array( 'tsg_id' => '1234567890' ) ) );
file_put_contents( $dir . '/export/config/01_folders.json', json_encode( array( 'data' => $folders ) ) );
file_put_contents( $dir . '/export/config/02_snippets.json', json_encode( array( 'data' => array( array( 'id' => 's1', 'name' => 'S1' ) ) ) ) );
file_put_contents( $dir . '/export/config/03_devices.json', json_encode( array( 'data' => array( array( 'serial_number' => '001122334402', 'model' => 'PA-440', 'software_version' => '11.1.4-h7' ) ) ) ) );

$run = function( string $arguments ) use ( $repo, $dir ) {
    $out = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $arguments . ' 2>&1 < /dev/null', $out );
    return implode( "\n", $out );
};
/** the rows of an export, in their order: column => text, the lines of a cell with "|"; "html": the row itself */
$rows = function( string $arguments, string $file = 'o.html', string $fields = '' ) use ( $run, $dir ) {
    $log = $run( 'type=device ' . $arguments . ' ' . escapeshellarg( 'actions=exportToHtml:' . $file . $fields ) );
    if( preg_match( '/^(PHP )?(Warning|Notice|Deprecated|Fatal error).*$/m', $log, $m ) )
        return array( array( 'name' => $m[0] ) );
    preg_match_all( '#<tr[^>]*>(.*?)</tr>#s', (string)@file_get_contents( $dir . '/' . $file ), $all );
    $result = array();
    $head = null;
    foreach( $all[1] as $row )
    {
        preg_match_all( '#<t[hd][^>]*>(.*?)</t[hd]>#s', $row, $cells );
        $cells = array_map( function( $c ) { return trim( html_entity_decode( strip_tags( preg_replace( '#<br\s*/?>#', '|', $c ) ), ENT_QUOTES | ENT_HTML5 ) ); }, $cells[1] );
        if( $head === null )
            $head = $cells;
        elseif( count( $cells ) === count( $head ) )
            $result[] = array_combine( $head, $cells ) + array( 'html' => $row );
    }
    return $result;
};
$column = function( array $rows, string $name ) { return array_column( $rows, $name ); };
$run( 'type=scm-export-xml in=scm-export://export out=scm.xml' );

foreach( array( 'export' => 'in=scm-export://export', 'file' => 'in=scm.xml' ) as $what => $in )
{
    $r = $rows( $in . ' devicetype=container' );
    eq( $column( $r, 'name' ), array( 'All', 'Prisma Access', 'Mobile Users Container', 'ngfw-shared', 'East', 'East-2 <a> & b', 'East-10', 'Lab', 'West' ), "$what: folders only, each one after its parent, Prisma Access first, the others by name" );
    eq( $column( $r, 'ID' ), array( '1', '2', '3', '4', '5', '6', '7', '8', '9' ), "$what: numbered in this order" );
    eq( $column( $r, 'folder_level' ), array( '---', '---', '---', '0', '1', '2', '2', '3', '1' ), "$what: folder_level - ngfw-shared is 0, no level outside of it" );
    eq( array( $r[4]['firewalls'], $r[6]['firewalls'], $r[6]['firewalls_model'], $r[6]['firewalls_software_version'], $r[7]['firewalls'] ),
        array( 'fw-3 (001122334403)', '001122334404|fw-1 (001122334401)|fw-2 (001122334402)', '---|---|PA-440', '---|---|11.1.4-h7', '---' ), "$what: the firewalls directly in a folder, model and version line for line" );
    eq( array( $r[0]['path'], $r[5]['path'], $r[7]['path'] ), array( 'All', 'All > ngfw-shared > East > East-2 <a> & b', 'All > ngfw-shared > East > East-10 > Lab' ), "$what: path" );
}
eq( array_slice( array_keys( $r[0] ), 0, 15 ), array( 'ID', 'name', 'display_name', 'type', 'parent', 'snippets', 'attached to', 'reached_devices', 'reached_devices_resolved', 'reached_devices_count', 'folder_level', 'firewalls', 'firewalls_model', 'firewalls_software_version', 'path' ), 'the new columns are the last ones' );
preg_match_all( '/padding-left: ([0-9.]+)em/', implode( '', $column( $r, 'html' ) ), $m );
eq( $m[1], array( '1.5', '3', '1.5', '3', '4.5', '4.5', '6', '3' ), 'the name is indented by its depth' );
$indent = function( string $arguments ) use ( $rows, $column ) { preg_match_all( '/padding-left: ([0-9.]+)em/', implode( '', $column( $rows( $arguments, 'i.html' ), 'html' ) ), $m ); return $m[1]; };
eq( $indent( 'in=scm.xml devicetype=deviceonprem' ), array(), 'a list of firewalls only: not indented' );
eq( $indent( 'in=scm.xml devicetype=container,deviceonprem ' . escapeshellarg( 'filter=(name regex /^East$|0011/)' ) ), array_fill( 0, 4, '1.5' ), 'a filter: indented below the folders that are in the list only' );
eq( array_slice( $column( $r, 'display_name' ), 0, 5 ), array( 'Global', 'Prisma Access', 'Mobile Users Container', 'All Firewalls', 'East' ), 'display_name: the names of the screen, name stays the name of the API' );
$f = $rows( 'in=scm.xml devicetype=container,devicecloud,deviceonprem', 'o.html', ',WhereUsed|UsedInLocation' );
eq( $column( $f, 'name' ), array( 'All', 'Prisma Access', 'Mobile Users Container', 'Mobile Users', 'Mobile Users Explicit Proxy', 'Remote Networks', 'Service Connections', 'ngfw-shared', 'East', '001122334403', 'East-2 <a> & b', 'East-10', '001122334404', '001122334401', '001122334402', 'Lab', 'West' ), 'deployments and firewalls below their folder' );
eq( array( $f[14]['firewalls'], $f[14]['folder_level'], $f[14]['path'], $f[5]['firewalls'], array_slice( array_keys( $f[0] ), 10, 3 ) ),
    array( 'fw-2 (001122334402)', '---', 'All > ngfw-shared > East > East-10 > 001122334402', '---', array( 'where used', 'location used', 'folder_level' ) ), 'the row of a firewall and of a deployment; the additional fields keep their place' );
eq( $column( $rows( 'in=scm.xml devicetype=container ' . escapeshellarg( 'filter=(name regex /East-|West/)' ) ), 'name' ), array( 'East-2 <a> & b', 'East-10', 'West' ), 'with a filter: the same order' );
$s = $rows( 'in=scm.xml devicetype=any' );
eq( array( $s[0]['name'], array_slice( $column( $s, 'type' ), -2 ), end( $s )['path'] ), array( 'All', array( 'folder', 'snippet' ), '---' ), 'every kind: the tree first, then the snippets' );
// snippets: by type, then by name - whatever the order of the API is
file_put_contents( $dir . '/export/config/02_snippets.json', json_encode( array( 'data' => array( array( 'id' => 's1', 'name' => 'S1' ), array( 'id' => 's2', 'name' => 'Web-Security-Default', 'type' => 'predefined' ),
    array( 'id' => 's3', 'name' => 'Team-10', 'type' => 'custom' ), array( 'id' => 's4', 'name' => 'x-readonly', 'type' => 'readonly' ), array( 'id' => 's5', 'name' => 'team-2', 'type' => 'custom' ),
    array( 'id' => 's6', 'name' => 'hip-default', 'type' => 'readonly' ), array( 'id' => 's7', 'name' => 'A-readonly', 'type' => 'readonly' ), array( 'id' => 's8', 'name' => 'alpha', 'type' => 'custom' ) ) ) ) );
foreach( array( 'snippet', 'any' ) as $kind )
{
    $s = array_values( array_filter( $rows( 'in=scm-export://export devicetype=' . $kind ), function( $r ) { return strpos( $r['type'] ?? '', 'snippet' ) === 0; } ) );
    $types = $column( $s, 'type' );
    $sorted = $types;
    sort( $sorted, SORT_STRING );
    $by = array();
    foreach( $s as $snippet )
        $by[$snippet['type']][] = $snippet['name'];
    eq( array( $types === $sorted, $by['snippet'] ?? null, $by['snippet (readonly)'] ?? null, array_values( array_intersect( $by['snippet (predefined)'] ?? array(), array( 'hip-default', 'Web-Security-Default' ) ) ) ),
        array( TRUE, array( 'alpha', 'S1', 'team-2', 'Team-10' ), array( 'A-readonly', 'x-readonly' ), array( 'hip-default', 'Web-Security-Default' ) ), 'devicetype=' . $kind . ': snippets by type, then by name' );
}
$x = $rows( 'in=scm.xml devicetype=container', 'o.xls' );
eq( array( $column( $x, 'name' ), count( preg_grep( '/nowrap/', $column( $x, 'html' ) ) ) ), array( $column( $r, 'name' ), 0 ), 'a .xls name: the same rows and names' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed > 0 ? 1 : 0 );
