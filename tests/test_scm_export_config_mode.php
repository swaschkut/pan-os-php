<?php
/**
 * scm_pa_export.php area=config - query plan (SCMPrismaAccessExport::exportConfig, synthetic tenant, stand-in API):
 * - default config-mode=all: every container is queried directly - the export is complete, also when the API leaves
 *   out inherited objects of a parent folder in the answer of a child folder (seen on a live tenant: the export in
 *   leaf mode missed services / service groups of the parent folder, the viewer then showed the rules of the child
 *   folder with temporary objects)
 * - config-mode=leaf on request: only the deepest folder is queried (the missing objects stay missing) + a warning
 *
 *   php tests/test_scm_export_config_mode.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';
require_once $repo . '/utils/develop/sase/scm/lib/SCMPrismaAccessExport.php';
PH::$args = array(); PH::$argv = array();

/**
 * stand-in for PanSCMAPIConnector: hierarchy All > ngfw-shared > OBJ > RULES; the answer of a folder contains its own
 * objects and the inherited ones - except the answer of the child folder RULES, which leaves out 'svc-b' / 'grp-b' of
 * its parent OBJ (as the live API did)
 */
class StandInSCMConnector
{
    public $url_api = 'https://api.example.test';
    public $parallelRequests = 0;
    public $queried = array();

    const FOLDERS = array(
        array( 'id' => 'f1', 'name' => 'All', 'parent' => '', 'type' => 'container' ),
        array( 'id' => 'f2', 'name' => 'ngfw-shared', 'parent' => 'All', 'type' => 'container' ),
        array( 'id' => 'f3', 'name' => 'OBJ', 'parent' => 'ngfw-shared', 'type' => 'container' ),
        array( 'id' => 'f4', 'name' => 'RULES', 'parent' => 'OBJ', 'type' => 'container' ),
    );
    const OWN = array(
        'services' => array(
            'All' => array( array( 'id' => 's1', 'name' => 'svc-all', 'protocol' => array( 'tcp' => array( 'port' => '1' ) ) ) ),
            'OBJ' => array( array( 'id' => 's2', 'name' => 'svc-a', 'protocol' => array( 'tcp' => array( 'port' => '21' ) ) ),
                array( 'id' => 's3', 'name' => 'svc-b', 'protocol' => array( 'tcp' => array( 'port' => '20' ) ) ) ),
            'RULES' => array( array( 'id' => 's4', 'name' => 'svc-r', 'protocol' => array( 'udp' => array( 'port' => '53' ) ) ) ),
        ),
        'service-groups' => array(
            'OBJ' => array( array( 'id' => 'g1', 'name' => 'grp-b', 'members' => array( 'svc-a', 'svc-b' ) ) ),
        ),
    );
    const CHAIN = array( 'All' => array( 'All' ), 'ngfw-shared' => array( 'All', 'ngfw-shared' ),
        'OBJ' => array( 'All', 'ngfw-shared', 'OBJ' ), 'RULES' => array( 'All', 'ngfw-shared', 'OBJ', 'RULES' ) );
    const LEFT_OUT_IN_CHILD = array( 'svc-b', 'grp-b' );

    private function answer( $data )
    {
        return array( 'http_code' => 200, 'data' => $data, 'total' => count( $data ), 'is_list' => TRUE, 'raw' => null, 'errors' => null );
    }

    public function getSCMResourceAll( $url, $limit = 200 )
    {
        $this->parallelRequests++;
        $this->queried[] = $url;
        $path = parse_url( $url, PHP_URL_PATH );
        parse_str( (string)parse_url( $url, PHP_URL_QUERY ), $q );
        if( $path === '/config/setup/v1/folders' )
            return $this->answer( self::FOLDERS );
        if( $path === '/config/setup/v1/snippets' || $path === '/config/setup/v1/devices' )
            return $this->answer( array() );
        $type = basename( $path );
        if( !isset( self::OWN[$type] ) || !isset( $q['folder'] ) || !isset( self::CHAIN[$q['folder']] ) )
            return $this->answer( array() );
        $data = array();
        foreach( self::CHAIN[$q['folder']] as $owner )
            foreach( self::OWN[$type][$owner] ?? array() as $o )
            {
                if( $owner !== $q['folder'] && $q['folder'] === 'RULES' && in_array( $o['name'], self::LEFT_OUT_IN_CHILD, TRUE ) )
                    continue;
                $data[] = $o + array( 'folder' => $owner );
            }
        return $this->answer( $data );
    }
}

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

$tmp = sys_get_temp_dir() . '/scmcfgmode-' . getmypid();
register_shutdown_function( function() use ( $tmp ) { exec( 'rm -rf ' . escapeshellarg( $tmp ) ); } );

/** runs exportConfig with the options of scm_pa_export.php (mode: null = argument not given) */
$run = function( $mode, $label ) use ( $tmp ) {
    $con = new StandInSCMConnector();
    $e = new SCMPrismaAccessExport( $con, '1234567890', $tmp . '/' . $label, null, array( SCMPrismaAccessExport::AREA_CONFIG ) );
    $opt = $e->configOptions;
    $opt['types'] = array( 'services', 'service-groups' );
    $opt['internal'] = FALSE;
    $opt['parallel'] = 1;
    if( $mode !== null )
        $opt['mode'] = $mode;
    $e->configOptions = $opt;
    $e->prepareDirectory( '20261217-000000' );
    ob_start();
    $e->exportConfig();
    ob_end_clean();
    $names = function( $folder, $type ) use ( $e ) {
        $f = glob( $e->exportDir . '/config/folders/' . $folder . '/*_' . $type . '.json' );
        $d = $f ? json_decode( (string)file_get_contents( $f[0] ), TRUE ) : null;
        $n = array_map( function( $o ) { return $o['name']; }, $d['data'] ?? array() );
        sort( $n );
        return $n;
    };
    $folderQueries = array();
    foreach( $con->queried as $u )
        if( preg_match( '#/services\?folder=([^&]+)#', $u, $m ) )
            $folderQueries[] = urldecode( $m[1] );
    sort( $folderQueries );
    return array( 'names' => $names, 'warnings' => $e->warnings, 'mode' => $e->configStats['mode'] ?? null, 'queried' => $folderQueries );
};

// default (no config-mode): all - complete
$all = $run( null, 'default' );
eq( $all['mode'], 'all', 'default query plan: all' );
eq( $all['queried'], array( 'All', 'OBJ', 'RULES', 'ngfw-shared' ), 'all: every folder is queried directly' );
eq( $all['names']( 'OBJ', 'services' ), array( 'svc-a', 'svc-b' ), 'all: services of the parent folder complete (svc-b left out in the child answer)' );
eq( $all['names']( 'OBJ', 'service-groups' ), array( 'grp-b' ), 'all: service group of the parent folder' );
eq( $all['names']( 'RULES', 'services' ), array( 'svc-r' ), 'all: own services of the child folder, nothing inherited stored twice' );
eq( $all['names']( 'All', 'services' ), array( 'svc-all' ), 'all: services of All' );
eq( count( array_filter( $all['warnings'], function( $w ) { return strpos( $w, 'config-mode=leaf' ) !== FALSE; } ) ), 0, 'all: no leaf warning' );

// config-mode=leaf on request: only the deepest folder, the left out objects are missing + warning
$leaf = $run( 'leaf', 'leaf' );
eq( $leaf['mode'], 'leaf', 'config-mode=leaf: leaf query plan' );
eq( $leaf['queried'], array( 'RULES' ), 'leaf: only the deepest folder is queried' );
eq( $leaf['names']( 'OBJ', 'services' ), array( 'svc-a' ), 'leaf: what the child answer leaves out is missing (why all is the default)' );
eq( count( array_filter( $leaf['warnings'], function( $w ) { return strpos( $w, 'config-mode=leaf' ) !== FALSE && strpos( $w, 'config-mode=all' ) !== FALSE; } ) ), 1,
    'leaf: warning that the export may not be complete' );

// scm_pa_export.php: the default of the argument is all
$cli = (string)file_get_contents( $repo . '/utils/develop/sase/scm/scm_pa_export.php' );
eq( strpos( $cli, "PH::\$args['config-mode'] : 'all'," ) !== FALSE, TRUE, 'scm_pa_export.php: config-mode default all' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
