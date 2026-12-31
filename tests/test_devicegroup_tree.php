<?php
/**
 * Copyright (c) 2024, Sven Waschkut - pan-os-php@waschkut.net
 *
 * type=device exportToExcel / exportToHtml of a Panorama: 'shared' and the device groups in the order of their tree, the
 * columns parent, dg_level and path. Synthetic data.
 *
 *   php tests/test_devicegroup_tree.php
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
$dir = sys_get_temp_dir() . '/pan-os-php-dg-tree-' . getmypid();
mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );

$entry = function( $name, $body = '' ) { return '<entry name="' . htmlspecialchars( $name ) . '">' . $body . '</entry>'; };
// name => array( parent, firewall ); not in the order of the tree
$dgs = array( 'Site-10' => array( 'EMEA', '001122334401' ), 'NAM' => array( null, null ), 'EMEA' => array( null, null ), 'Lab <a> & b' => array( 'Site-10', '001122334402' ), 'Site-2' => array( 'EMEA', null ) );
$groups = $readonly = $firewalls = '';
$id = 11;
foreach( $dgs as $name => list( $parent, $serial ) )
{
    $groups .= $entry( $name, '<devices>' . ( $serial !== null ? $entry( $serial ) : '' ) . '</devices>' );
    $readonly .= $entry( $name, '<id>' . $id++ . '</id>' . ( $parent !== null ? '<parent-dg>' . $parent . '</parent-dg>' : '' ) );
    $firewalls .= $serial !== null ? $entry( $serial ) : '';
}
file_put_contents( $dir . '/p.xml', '<config version="11.1.0"><mgt-config><devices>' . $firewalls . '</devices></mgt-config><shared/><devices><entry name="localhost.localdomain"><device-group>' . $groups
    . '</device-group><template>' . $entry( 'T1', '<config><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1"/></vsys></entry></devices></config>' )
    . '</template></entry></devices><readonly><devices><entry name="localhost.localdomain"><device-group>' . $readonly . '</device-group></entry></devices></readonly></config>' );

/** the rows of an export, in their order: column => text, the lines of a cell with "|"; "html": the row itself */
$rows = function( string $arguments, string $file = 'o.html', string $fields = '' ) use ( $repo, $dir ) {
    if( is_file( $dir . '/' . $file ) )
        unlink( $dir . '/' . $file );
    $out = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=device in=p.xml ' . $arguments . ' '
        . escapeshellarg( 'actions=exportToHtml:' . $file . $fields ) . ' 2>&1 < /dev/null', $out );
    if( $bad = preg_grep( '/^(PHP )?(Warning|Notice|Deprecated|Fatal error)|ERROR/', $out ) )
        return array( array( 'name' => reset( $bad ) ) );
    preg_match_all( '#<tr[^>]*>(.*?)</tr>#s', (string)file_get_contents( $dir . '/' . $file ), $all );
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

$tree = array( 'shared', 'EMEA', 'Site-2', 'Site-10', 'Lab <a> & b', 'NAM' );
$r = $rows( '' );
eq( $column( $r, 'name' ), $tree, 'shared, then each device group after its parent, the ones of a parent by name' );
eq( $column( $r, 'ID' ), array( '1', '2', '3', '4', '5', '6' ), 'numbered in this order' );
eq( $column( $r, 'dg_level' ), array( '---', '1', '2', '2', '3', '1' ), 'dg_level: the top device groups are 1, shared is no level' );
eq( $column( $r, 'parent' ), array( '---', 'shared', 'EMEA', 'EMEA', 'Site-10', 'shared' ), 'parent' );
eq( array( $r[0]['path'], $r[4]['path'] ), array( 'shared', 'shared > EMEA > Site-10 > Lab <a> & b' ), 'path' );
eq( array( $r[0]['child-devicegroup'], $r[1]['child-devicegroup'], $r[0]['managed-device'], $r[4]['managed-device'] ), array( 'EMEA|NAM', 'Site-10|Lab <a> & b|Site-2', '---', '001122334402 [vsys1]' ),
    'child-devicegroup: at shared the top level only, at a device group every one below it as before' );
eq( array_slice( array_keys( $r[0] ), 0, 11 ), array( 'ID', 'name', 'managed-device', 'device-group', 'template-stack', 'template', 'log-collector', 'child-devicegroup', 'parent', 'dg_level', 'path' ), 'the new columns are the last ones' );
preg_match_all( '/padding-left: ([0-9.]+)em/', implode( '', $column( $r, 'html' ) ), $m );
eq( $m[1], array( '1.5', '3', '3', '4.5', '1.5' ), 'the name is indented by its depth' );
$levels = array();
foreach( array( 2, 3, 4 ) as $l )
    $levels[$l] = array_unique( $column( $rows( escapeshellarg( 'filter=(level = ' . $l . ')' ) ), 'dg_level' ) );
eq( $levels, array( 2 => array( '1' ), 3 => array( '2' ), 4 => array( '3' ) ), 'the filter level counts shared: one higher than dg_level; with a filter no row for shared' );
eq( $column( $rows( escapeshellarg( 'filter=(name regex /Site|Lab/)' ) ), 'name' ), array( 'Site-2', 'Site-10', 'Lab <a> & b' ), 'with a filter: the same order' );
$a = $rows( 'devicetype=any', 'o.html', ',WhereUsed|UsedInLocation' );
eq( array( array_slice( $column( $a, 'name' ), 0, 7 ), $a[6]['path'], count( $a ) ), array( array_merge( $tree, array( 'T1' ) ), '---', 9 ), 'every kind: the tree first, then templates and firewalls as before' );
$t = $rows( 'devicetype=template' );
eq( array( $column( $t, 'name' ), isset( $t[0]['path'] ) ), array( array( 'T1' ), FALSE ), 'templates only: unchanged, no row for shared' );
$x = $rows( '', 'o.xls' );
eq( $column( $x, 'name' ), $tree, 'a .xls name: the same rows and names' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed > 0 ? 1 : 0 );
