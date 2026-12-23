<?php
/**
 * scm_pa_export.php config-sync= / config-base= (SCMPrismaAccessExport): a sync reads a part of the config area again -
 * the SCM types of one list of pan-os-php (config-sync=address) and / or some containers (container=) - and takes the
 * rest from an earlier export of the tenant; the new export folder holds the whole configuration (in=scm-export://).
 * Synthetic tenant, stand-in API.
 *
 *   php tests/test_scm_export_sync.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';
require_once $repo . '/utils/develop/sase/scm/lib/SCMPrismaAccessExport.php';
PH::$args = array(); PH::$argv = array();

/** stand-in for PanSCMAPIConnector: All > A, All > B, snippet SN attached to All; a folder answers with its own and the inherited objects */
class SyncTenant
{
    public $url_api = 'https://api.example.test';
    public $parallelRequests = 0;
    public $queried = array();
    public static $folders = array( 'All' => '', 'A' => 'All', 'B' => 'All' );
    /** owner => type => name => object */
    public static $own = array();
    /** "type|folder" that answers HTTP 500 */
    public static $fail = array();

    private function answer( $data, $limit )
    {
        return array( 'http_code' => 200, 'data' => $limit == 1 ? array_slice( $data, 0, 1 ) : $data, 'total' => count( $data ), 'is_list' => TRUE, 'raw' => null, 'errors' => null );
    }

    public function getSCMResourceAll( $url, $limit = 200 )
    {
        $this->parallelRequests++;
        $path = parse_url( $url, PHP_URL_PATH );
        parse_str( (string)parse_url( $url, PHP_URL_QUERY ), $q );
        if( $path === '/config/setup/v1/folders' )
        {
            $f = array();
            foreach( self::$folders as $name => $parent )
                $f[] = array( 'id' => 'f-' . $name, 'name' => $name, 'parent' => $parent, 'type' => 'container' ) + ( $name === 'All' ? array( 'snippets' => array( 'SN' ) ) : array() );
            return $this->answer( $f, $limit );
        }
        if( $path === '/config/setup/v1/snippets' )
            return $this->answer( array( array( 'id' => 'n1', 'name' => 'SN' ) ), $limit );
        if( $path === '/config/setup/v1/devices' )
            return $this->answer( array(), $limit );
        $type = basename( $path );
        $this->queried[] = $type . '|' . ( $q['folder'] ?? 'snippet:' . ( $q['snippet'] ?? '' ) );
        if( isset( $q['folder'] ) && in_array( $type . '|' . $q['folder'], self::$fail, TRUE ) )
            return array( 'http_code' => 500, 'data' => null, 'total' => null, 'is_list' => FALSE, 'raw' => null, 'errors' => array( array( 'code' => 'E500', 'message' => 'Internal Server Error' ) ) );
        $owners = isset( $q['snippet'] ) ? array( 'snippet:' . $q['snippet'] ) : array();
        for( $f = $q['folder'] ?? ''; $f !== '' && isset( self::$folders[$f] ); $f = self::$folders[$f] )
        {
            $owners[] = 'folder:' . $f;
            if( $f === 'All' )
                $owners[] = 'snippet:SN';
        }
        $data = array();
        foreach( $owners as $o )
            foreach( self::$own[$o][$type] ?? array() as $name => $obj )
                if( !isset( $data[$name] ) )
                    $data[$name] = array( 'id' => $type . '-' . $o . '-' . $name, 'name' => $name ) + $obj + ( strpos( $o, 'snippet:' ) === 0 ? array( 'snippet' => substr( $o, 8 ) ) : array( 'folder' => substr( $o, 7 ) ) );
        return $this->answer( array_values( $data ), $limit );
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
$tmp = sys_get_temp_dir() . '/scmsync-' . getmypid();
register_shutdown_function( function() use ( $tmp ) { exec( 'rm -rf ' . escapeshellarg( $tmp ) ); } );

/** an export as scm_pa_export.php runs it: $types / $containers (null: all), $base: the folder of an earlier export */
$export = function( string $time, ?array $types, ?array $containers = null, ?string $base = null ) use ( $tmp ) {
    // as scm_pa_export.php: the base is found before the folder of this export exists
    if( $base !== null )
        $base = SCMPrismaAccessExport::configBaseDir( $base );
    $con = new SyncTenant();
    $e = new SCMPrismaAccessExport( $con, '1234567890', $tmp, null, array( SCMPrismaAccessExport::AREA_CONFIG ) );
    $opt = $e->configOptions;
    $opt['types'] = $types ?? array( 'tags', 'addresses', 'address-groups', 'services' );
    $opt['containers'] = $containers;
    $opt['internal'] = FALSE;
    $opt['parallel'] = 1;
    if( $base !== null )
        $opt['base'] = $base;
    $e->configOptions = $opt;
    $e->prepareDirectory( $time );
    ob_start();
    $e->exportConfig();
    $e->writeManifest( 'test' );
    $sync = $base !== null ? $e->mergeConfigBase( $base ) : null;
    ob_end_clean();
    return array( 'dir' => $e->exportDir, 'sync' => $sync, 'queried' => $con->queried );
};
/** the names of a type in a container of an export folder ("-": no file) */
$names = function( string $dir, string $container, string $type, string $kind = 'folder' ) {
    $f = glob( $dir . '/config/' . $kind . 's/' . $container . '/*_' . $type . '.json' );
    if( !$f )
        return '-';
    $n = array_column( json_decode( (string)file_get_contents( $f[0] ), TRUE )['data'] ?? array(), 'name' );
    sort( $n );
    return implode( ',', $n );
};

// ---- the lists
$known = array_column( SCMPrismaAccessExport::getConfigTypes(), 'name' );
$unknown = array();
foreach( SCMPrismaAccessExport::CONFIG_SYNC_AREAS as $area => $types )
    $unknown = array_merge( $unknown, array_diff( $types, $known ) );
eq( array( $unknown, array_values( array_diff( SCMPrismaAccessExport::CONFIG_SYNC_RULETYPES, SCMPrismaAccessExport::CONFIG_SYNC_AREAS['rule'] ) ) ), array( array(), array() ),
    'config-sync: every type of a list is a type of the export' );
eq( array( SCMPrismaAccessExport::configSyncTypes( 'address' ), SCMPrismaAccessExport::configSyncTypes( 'rule:nat' ), count( SCMPrismaAccessExport::configSyncTypes( 'rule' ) ),
    SCMPrismaAccessExport::configSyncTypes( 'rule:dos' ), SCMPrismaAccessExport::configSyncTypes( 'address:nat' ), SCMPrismaAccessExport::configSyncTypes( 'gp-portal' ) ),
    array( array( 'addresses', 'address-groups' ), array( 'nat-rules' ), 8, null, null, null ), 'config-sync: address, one rule type, all rule types; unknown: none' );

// ---- the first export: everything
SyncTenant::$own = array(
    'folder:All' => array( 'addresses' => array( 'all-1' => array( 'ip_netmask' => '192.0.2.1/32' ) ), 'services' => array( 'svc-all' => array( 'protocol' => array( 'tcp' => array( 'port' => '443' ) ) ) ), 'tags' => array( 't1' => array() ) ),
    'snippet:SN' => array( 'addresses' => array( 'sn-1' => array( 'ip_netmask' => '192.0.2.2/32' ) ) ),
    'folder:A' => array( 'addresses' => array( 'a-1' => array( 'ip_netmask' => '192.0.2.3/32' ), 'a-2' => array( 'ip_netmask' => '192.0.2.4/32' ) ),
        'address-groups' => array( 'grp-a' => array( 'static' => array( 'a-1' ) ) ), 'services' => array( 'svc-a' => array( 'protocol' => array( 'tcp' => array( 'port' => '443' ) ) ) ) ),
    'folder:B' => array( 'addresses' => array( 'b-1' => array( 'ip_netmask' => '192.0.2.5/32' ) ), 'services' => array( 'svc-b' => array( 'protocol' => array( 'tcp' => array( 'port' => '443' ) ) ) ) ) );
$first = $export( '20261223-080000', null );
eq( array( $names( $first['dir'], 'A', 'addresses' ), $names( $first['dir'], 'B', 'addresses' ), $names( $first['dir'], 'SN', 'addresses', 'snippet' ), $names( $first['dir'], 'A', 'services' ) ),
    array( 'a-1,a-2', 'b-1', 'sn-1', 'svc-a' ), 'the first export: everything' );

// ---- the tenant changes: addresses (new in A, a-2 gone, B empty now, new in the snippet) and services (new in A)
SyncTenant::$own['folder:A']['addresses'] = array( 'a-1' => array( 'ip_netmask' => '192.0.2.3/32' ), 'a-3' => array( 'ip_netmask' => '192.0.2.30/32' ) );
SyncTenant::$own['folder:B']['addresses'] = array();
SyncTenant::$own['snippet:SN']['addresses']['sn-2'] = array( 'ip_netmask' => '192.0.2.20/32' );
SyncTenant::$own['folder:A']['services']['svc-new'] = array( 'protocol' => array( 'tcp' => array( 'port' => '443' ) ) );
$sync = $export( '20261223-090000', SCMPrismaAccessExport::configSyncTypes( 'address' ), null, $tmp . '/1234567890' );
$asked = array_values( array_unique( array_map( function( $q ) { return explode( '|', $q )[0]; }, $sync['queried'] ) ) );
sort( $asked );
eq( array( $asked, $sync['sync']['base'] ), array( array( 'address-groups', 'addresses' ), '20261223-080000' ), 'sync of address: only its types are asked; the base: the newest export below config-base' );
eq( array( $names( $sync['dir'], 'A', 'addresses' ), $names( $sync['dir'], 'B', 'addresses' ), $names( $sync['dir'], 'SN', 'addresses', 'snippet' ), $names( $sync['dir'], 'A', 'address-groups' ) ),
    array( 'a-1,a-3', '', 'sn-1,sn-2', 'grp-a' ), 'sync of address: the addresses as they are now - new ones there, deleted ones gone (also the last of a folder)' );
eq( array( $names( $sync['dir'], 'A', 'services' ), $names( $sync['dir'], 'B', 'services' ), $names( $sync['dir'], 'All', 'tags' ) ), array( 'svc-a', 'svc-b', 't1' ),
    'sync of address: every other type as in the base (the new service is not read)' );
$m = json_decode( (string)file_get_contents( $sync['dir'] . '/manifest.json' ), TRUE );
$files = array_column( $m['endpoints'] ?? array(), 'file' );
$fromBase = array_values( array_unique( array_filter( array_column( $m['endpoints'] ?? array(), 'from_base' ) ) ) );
eq( array( $m['config_sync']['types'] ?? null, array_key_exists( 'containers', $m['config_sync'] ?? array() ) ? $m['config_sync']['containers'] : 'x', $m['config_sync']['base'] ?? null, ( $m['config_sync']['from_base'] ?? 0 ) > 0, $fromBase,
    count( preg_grep( '#config/folders/A/\d+_services\.json$#', $files ) ), count( preg_grep( '#config/folders/A/\d+_addresses\.json$#', $files ) ), count( $files ) === count( array_unique( $files ) ) ),
    array( array( 'addresses', 'address-groups' ), null, '20261223-080000', TRUE, array( '20261223-080000' ), 1, 1, TRUE ),
    'manifest.json: config_sync (what was read, the base), the endpoints of the files of the base as well, none twice' );

// ---- one location only: A again (and B changes too - not read)
SyncTenant::$own['folder:A']['addresses']['a-4'] = array( 'ip_netmask' => '192.0.2.40/32' );
SyncTenant::$own['folder:B']['addresses'] = array( 'b-9' => array( 'ip_netmask' => '192.0.2.90/32' ) );
$one = $export( '20261223-100000', SCMPrismaAccessExport::configSyncTypes( 'address' ), array( 'A' ), $sync['dir'] );
eq( array( array_values( array_unique( $one['queried'] ) ), $names( $one['dir'], 'A', 'addresses' ), $names( $one['dir'], 'B', 'addresses' ), $names( $one['dir'], 'SN', 'addresses', 'snippet' ),
    $names( $one['dir'], 'A', 'services' ) ),
    array( array( 'addresses|A', 'address-groups|A' ), 'a-1,a-3,a-4', '', 'sn-1,sn-2', 'svc-a' ),
    'sync of address of one folder: two queries; the folder new, every other folder / snippet / type as in the base (a sync on a sync)' );

// ---- an error now: the file of the base stays
SyncTenant::$fail = array( 'addresses|B' );
$err = $export( '20261223-110000', array( 'addresses' ), array( 'B' ), $one['dir'] );
SyncTenant::$fail = array();
eq( array( $names( $err['dir'], 'B', 'addresses' ), count( $err['sync']['kept_on_error'] ), (bool)preg_match( '#^config/folders/B/\d+_addresses\.json$#', $err['sync']['kept_on_error'][0] ?? '' ) ),
    array( '', 1, TRUE ), 'a type answers with an error now: what the base has stays (kept_on_error), no error file over a good one' );

// ---- a folder that is not in the tenant any more; a type whose file has another number in the base
unset( SyncTenant::$folders['B'], SyncTenant::$own['folder:B'] );
$svc = glob( $one['dir'] . '/config/folders/A/*_services.json' )[0];
rename( $svc, dirname( $svc ) . '/99_services.json' );
$gone = $export( '20261223-120000', array( 'services' ), null, $one['dir'] );
eq( array( is_dir( $gone['dir'] . '/config/folders/B' ), $gone['sync']['containers_gone'], count( glob( $gone['dir'] . '/config/folders/A/*_services.json' ) ), $names( $gone['dir'], 'A', 'services' ),
    $names( $gone['dir'], 'A', 'addresses' ) ),
    array( FALSE, array( 'B' ), 1, 'svc-a,svc-new', 'a-1,a-3,a-4' ),
    'a folder the tenant does not have any more is not taken from the base; a type read now replaces the file of the base also when its number changed' );

// ---- the export of a sync is a whole export: converted as any other (type=scm-export-xml)
$out = array();
exec( 'cd ' . escapeshellarg( $tmp ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=scm-export-xml in=scm-export://'
    . escapeshellarg( $one['dir'] ) . ' out=' . escapeshellarg( $tmp . '/out.xml' ) . ' 2>&1', $out, $rc );
if( $rc !== 0 || !is_file( $tmp . '/out.xml' ) )
{
    echo implode( "\n", array_slice( $out, -25 ) ) . "\n";
    file_put_contents( $tmp . '/out.xml', '<config/>' );
}
$doc = new DOMDocument();
$doc->load( $tmp . '/out.xml' );
$xp = new DOMXPath( $doc );
$got = function( string $path ) use ( $xp ) {
    $l = array();
    foreach( $xp->query( $path ) as $n )
        $l[] = $n->value;
    sort( $l );
    return implode( ',', $l );
};
eq( array( $rc, $got( "//container/entry[@name='A']/address/entry/@name" ), $got( "//container/entry[@name='A']/service/entry/@name" ), $got( "//snippet/entry[@name='SN']/address/entry/@name" ),
    strpos( implode( "\n", $out ), 'not or not completely' ) !== FALSE && !preg_match( '/ 0 type\(s\) not or not completely/', implode( "\n", $out ) ) ),
    array( 0, 'a-1,a-3,a-4', 'svc-a', 'sn-1,sn-2', FALSE ), 'type=scm-export-xml on the export of a sync: the configuration with the synced list and the rest of the base' );
if( $rc !== 0 )
    echo implode( "\n", array_slice( $out, -15 ) ) . "\n";

// ---- the arguments of scm_pa_export.php
$src = (string)file_get_contents( $repo . '/utils/develop/sase/scm/scm_pa_export.php' );
eq( array( strpos( $src, "\$supportedArguments['config-sync']" ) !== FALSE, strpos( $src, "\$supportedArguments['config-base']" ) !== FALSE, strpos( $src, 'mergeConfigBase( $configBase )' ) !== FALSE,
    SCMPrismaAccessExport::configBaseDir( $tmp . '/1234567890' ) === $gone['dir'], SCMPrismaAccessExport::configBaseDir( $tmp . '/nothing' ) ),
    array( TRUE, TRUE, TRUE, TRUE, null ), 'scm_pa_export.php: config-sync= and config-base= (the folder of an export or the folder of the tenant: its newest export)' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n" . implode( "\n", $failed ) . ( count( $failed ) ? "\n" : '' );
exit( count( $failed ) ? 1 : 0 );
