<?php
/**
 * type=scm-export, config area: several types are read at the same time (SCMPrismaAccessExport::configTypesParallel(),
 * a fiber per type). The files, the console lines and the manifest are the same as with one type after the other
 * (config-parallel=1), the limit of requests at the same time holds for all types together. Synthetic stand-in server.
 *
 *   php tests/test_scm_export_parallel_types.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/develop/sase/scm/lib/SCMPrismaAccessExport.php';

$checks = 0;
$failed = array();
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok   " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
        $failed[] = " - " . $what . "\n      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got );
}

$dir = sys_get_temp_dir() . '/scmpartypes-' . getmypid();
mkdir( $dir );
$server = null;
register_shutdown_function( function() use ( $dir, &$server ) {
    if( is_resource( $server ) )
    {
        exec( 'pkill -P ' . (int)proc_get_status( $server )['pid'] );
        proc_terminate( $server );
    }
    exec( 'rm -rf ' . escapeshellarg( $dir ) );
} );

// All (snippet S1) > ngfw-shared > FW (snippet S2), All > NoConf (a folder without configuration); every request takes a while, the server
// notes how many run at the same time
file_put_contents( $dir . '/router.php', <<<'PHP'
<?php
$count = function( $by ) {
    $f = fopen( __DIR__ . '/active', 'c+' );
    flock( $f, LOCK_EX );
    $v = array_map( 'intval', explode( ' ', stream_get_contents( $f ) . ' 0 0' ) );
    $v[0] += $by;
    $v[1] = max( $v[0], $v[1] );
    ftruncate( $f, 0 ); rewind( $f ); fwrite( $f, $v[0] . ' ' . $v[1] ); fclose( $f );
};
$count( 1 );
$type = basename( parse_url( $_SERVER['REQUEST_URI'], PHP_URL_PATH ) );
parse_str( (string)parse_url( $_SERVER['REQUEST_URI'], PHP_URL_QUERY ), $q );
usleep( 10000 + crc32( $_SERVER['REQUEST_URI'] ) % 40000 );
$chain = array( 'All' => array( 'All', 'S1' ), 'ngfw-shared' => array( 'ngfw-shared', 'All', 'S1' ), 'FW' => array( 'FW', 'S2', 'ngfw-shared', 'All', 'S1' ) );
$own = function( $o ) use ( $type ) {
    $list = array();
    for( $i = 0; $i < crc32( $type . $o ) % 5; $i++ )      // name-0, name-1: the same name on several levels
        $list[] = array( 'id' => $type . $o . $i, 'name' => $i < 2 ? 'name-' . $i : $o . '-' . $i, ( $o[0] === 'S' ? 'snippet' : 'folder' ) => $o );
    return $list;
};
$code = 200;
$data = array();
if( $type === 'folders' )
    $data = array( array( 'id' => '1', 'name' => 'All', 'parent' => '', 'type' => 'container', 'snippets' => array( 'S1' ) ), array( 'id' => '2', 'name' => 'ngfw-shared', 'parent' => 'All', 'type' => 'container' ),
        array( 'id' => '3', 'name' => 'FW', 'parent' => 'ngfw-shared', 'type' => 'container', 'snippets' => array( 'S2' ) ), array( 'id' => '4', 'name' => 'NoConf', 'parent' => 'All', 'type' => 'container' ) );
elseif( $type === 'snippets' )
    $data = array( array( 'id' => 's1', 'name' => 'S1' ), array( 'id' => 's2', 'name' => 'S2' ) );
elseif( $type === 'devices' )
    $data = array();
elseif( ( $q['folder'] ?? '' ) === 'NoConf' )
    $code = 400;
elseif( $type === 'schedules' )
    $code = 403;
elseif( isset( $q['snippet'] ) )
    $data = $own( $q['snippet'] );
else
{
    foreach( $chain[$q['folder']] as $o )
        foreach( $own( $o ) as $e )
            $data[$e['name']] ??= $e;
    $data = array_values( $data );
}
http_response_code( $code );
header( 'Content-Type: application/json' );
echo json_encode( $code !== 200 ? array( '_errors' => array( array( 'code' => 'E' . $code, 'message' => $code === 400 ? "Folder NoConf doesn't exist" : 'Access denied' ) ) )
    : array( 'data' => array_slice( $data, (int)( $q['offset'] ?? 0 ), (int)( $q['limit'] ?? 200 ) ), 'total' => count( $data ) ) );
$count( -1 );
PHP
);
// pan-os-php ends the script with every warning, also with @ - "not started yet" is an answer here
set_error_handler( function() { return TRUE; } );
$port = 0;
for( $try = 0; $try < 5 && $server === null; $try++ )
{
    $port = 20000 + mt_rand( 0, 20000 );
    $proc = proc_open( array( PHP_BINARY, '-S', '127.0.0.1:' . $port, $dir . '/router.php' ), array( 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) ),
        $pipes, $dir, array( 'PHP_CLI_SERVER_WORKERS' => '12' ) + getenv() );
    for( $i = 0; $i < 50 && $server === null; $i++ )
    {
        usleep( 100000 );
        $s = @fsockopen( '127.0.0.1', $port );
        if( $s )
        {
            fclose( $s );
            $server = $proc;
        }
    }
}
restore_error_handler();
if( $server === null )
{
    echo "SKIP: the stand-in server could not be started\n";
    exit( 0 );
}

$run = function( int $parallel ) use ( $dir, $port ) {
    if( is_file( $dir . '/active' ) )
        unlink( $dir . '/active' );
    $con = new PanSCMAPIConnector( '1234567890' );
    $con->url_api = 'http://127.0.0.1:' . $port;
    $con->access_token = 'test';
    $con->access_token_refreshed_time = time();
    $con->access_token_timeout = 3600;
    $e = new SCMPrismaAccessExport( $con, '1234567890', $dir . '/p' . $parallel, null, array( SCMPrismaAccessExport::AREA_CONFIG ) );
    $opt = $e->configOptions;
    $opt['internal'] = FALSE;
    $opt['parallel'] = $parallel;
    $opt['scope'] = array( 'objects', 'policies' );
    $e->configOptions = $opt;
    $e->prepareDirectory( '20261222-000000' );
    ob_start();
    $t = microtime( TRUE );
    $e->exportConfig();
    $seconds = microtime( TRUE ) - $t;
    $log = preg_replace( array( '/, [0-9.]+s, peak memory.*/', '/, parallel \d+/', '/, [0-9.]+s$/m' ), '', (string)ob_get_clean() );
    $files = array();
    foreach( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $e->exportDir . '/config', FilesystemIterator::SKIP_DOTS ) ) as $f )
        $files[substr( $f->getPathname(), strlen( $e->exportDir ) )] = preg_replace( '/"fetched_at": "[^"]*"/', '', (string)file_get_contents( $f->getPathname() ) );
    ksort( $files );
    $stats = $e->configStats;
    unset( $stats['seconds'], $stats['http_requests'], $stats['parallel'] );
    foreach( $stats['by_group'] as &$g )
        unset( $g['seconds'] );
    unset( $g );
    return array( 'files' => $files, 'log' => $log, 'stats' => $stats, 'warnings' => $e->warnings, 'max' => (int)( explode( ' ', (string)file_get_contents( $dir . '/active' ) )[1] ?? 0 ),
        'seconds' => $seconds, 'groups' => $e->configStats['by_group'] );
};
$one = $run( 1 );
$many = $run( 6 );
eq( count( $one['files'] ) > 100, TRUE, 'the export has files (' . count( $one['files'] ) . ')' );
eq( array_keys( $many['files'] ), array_keys( $one['files'] ), 'the same files' );
eq( array_keys( array_diff_assoc( $many['files'], $one['files'] ) ), array(), 'the same content' );
eq( $many['log'], $one['log'], 'the console lines in the same order' );
eq( $many['stats'], $one['stats'], 'the same statistics' );
eq( $many['warnings'], $one['warnings'], 'the same warnings' );
eq( array( $one['max'], $many['max'] > 1, $many['max'] <= 6 ), array( 1, TRUE, TRUE ), 'requests at the same time: 1 / at most 6 of all types together (' . $many['max'] . ')' );
eq( abs( array_sum( array_column( $many['groups'], 'seconds' ) ) - $many['seconds'] ) < 1.0, TRUE, 'the seconds of the groups: together the time of the export, not the sum of the types' );
echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n" . implode( "\n", $failed ) . ( count( $failed ) ? "\n" : '' );
exit( count( $failed ) ? 1 : 0 );
