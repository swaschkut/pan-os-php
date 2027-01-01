<?php
/**
 * IKE / IPsec crypto profiles of SCM: the API names the folder that was asked as owner of an inherited profile, and no owner
 * for a firewall (measured on live tenants) - a profile of 'All' looked like one of every folder and every firewall.
 * SCMInheritedProfiles: the topmost folder that holds the id owns it. Export, import (in=scm-export://, an older export with
 * the copies), compare; type=ike-profile lists what the folders hold. Synthetic data only.
 *
 *   php tests/test_scm_inherited_profiles.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';
require_once $repo . '/utils/develop/sase/scm/lib/SCMPrismaAccessExport.php';
require_once $repo . '/utils/develop/sase/scm/lib/SCMPrismaAccessCompare.php';
PH::$args = array(); PH::$argv = array();
$checks = $failed = 0;
$eq = function( $got, $want, $what ) use ( &$checks, &$failed ) {
    $checks++;
    if( $got === $want ) { print "ok   " . $what . "\n"; return; }
    $failed++;
    print "FAIL " . $what . "\n     expected " . json_encode( $want ) . "\n     got      " . json_encode( $got ) . "\n";
};

/** All > ngfw-shared > MID > LEAF-1 (firewall 001), LEAF-2; ngfw-shared > OTHER; snippet SN at MID */
class StandInProfiles
{
    public $url_api = 'https://api.example.test';
    public $parallelRequests = 0;
    const FOLDERS = array(
        array( 'id' => 'f1', 'name' => 'All', 'parent' => '', 'type' => 'container' ),
        array( 'id' => 'f2', 'name' => 'ngfw-shared', 'parent' => 'All', 'type' => 'container' ),
        array( 'id' => 'f3', 'name' => 'MID', 'parent' => 'ngfw-shared', 'type' => 'container', 'snippets' => array( 'SN' ) ),
        array( 'id' => 'f4', 'name' => 'LEAF-1', 'parent' => 'MID', 'type' => 'container' ),
        array( 'id' => 'f5', 'name' => 'LEAF-2', 'parent' => 'MID', 'type' => 'container' ),
        array( 'id' => 'f6', 'name' => 'OTHER', 'parent' => 'ngfw-shared', 'type' => 'container' ),
        array( 'id' => 'f7', 'name' => '001', 'parent' => 'LEAF-1', 'type' => 'on-prem' ) );
    const CHAIN = array( 'All' => array( 'All' ), 'ngfw-shared' => array( 'ngfw-shared', 'All' ), 'MID' => array( 'MID', 'SN', 'ngfw-shared', 'All' ),
        'LEAF-1' => array( 'LEAF-1', 'MID', 'SN', 'ngfw-shared', 'All' ), 'LEAF-2' => array( 'LEAF-2', 'MID', 'SN', 'ngfw-shared', 'All' ),
        'OTHER' => array( 'OTHER', 'ngfw-shared', 'All' ), '001' => array( 'LEAF-1', 'MID', 'SN', 'ngfw-shared', 'All' ), 'SN' => array( 'SN' ) );
    const OWN = array( 'All' => array( 'p-all' => 1 ), 'MID' => array( 'p-mid' => 2 ), 'LEAF-2' => array( 'p-leaf' => 3, 'p-all' => 4 ), 'SN' => array( 'p-sn' => 5 ) );

    /** the answer for a folder: every profile it sees, a name once (the nearest), "folder" = the folder that was asked */
    public static function seen( string $asked, bool $device ): array
    {
        $out = array();
        foreach( self::CHAIN[$asked] ?? array() as $level )
            foreach( self::OWN[$level] ?? array() as $name => $id )
                if( !isset( $out[$name] ) )
                    $out[$name] = array( 'id' => 'id-' . $id, 'name' => $name ) + ( $device ? array() : ( $asked === 'SN' ? array( 'snippet' => 'SN' ) : array( 'folder' => $asked ) ) )
                        + array( 'hash' => array( 'sha256' ), 'dh_group' => array( 'group19' ), 'encryption' => array( 'aes-256-cbc' ), 'lifetime' => array( 'hours' => $id ) );
        return array_values( $out );
    }
    private function answer( $data, $limit )
    {
        return array( 'http_code' => 200, 'data' => array_slice( $data, 0, $limit ), 'total' => count( $data ), 'is_list' => TRUE, 'raw' => null, 'errors' => null );
    }
    public function getSCMResourceAll( $url, $limit = 200 )
    {
        $path = parse_url( $url, PHP_URL_PATH );
        parse_str( (string)parse_url( $url, PHP_URL_QUERY ), $q );
        if( $path === '/config/setup/v1/folders' )
            return $this->answer( self::FOLDERS, $limit );
        if( $path === '/config/setup/v1/snippets' )
            return $this->answer( array( array( 'id' => 'n1', 'name' => 'SN' ) ), $limit );
        if( !in_array( basename( $path ), SCMInheritedProfiles::TYPES, TRUE ) )
            return $this->answer( array(), $limit );
        return $this->answer( self::seen( $q['folder'] ?? $q['snippet'] ?? $q['device'] ?? '', ( $q['folder'] ?? $q['device'] ?? '' ) === '001' ), $limit );
    }
    public function getSCMResourceAllParallel( $urls, $limit = 200, $parallel = 1, $first = FALSE )
    {
        $out = array();
        foreach( $urls as $k => $u )
            $out[$k] = $this->getSCMResourceAll( $u, $limit );
        return $out;
    }
}

$base = sys_get_temp_dir() . '/scminh-' . getmypid();
$own = function( string $dir, string $type = 'ike-crypto-profiles' ) {
    $out = array();
    foreach( glob( $dir . '/config/{folders,snippets,devices}/*/*_' . $type . '.json', GLOB_BRACE ) as $f )
        foreach( json_decode( (string)file_get_contents( $f ), TRUE )['data'] ?? array() as $o )
            $out[basename( dirname( $f ) )][] = $o['name'];
    ksort( $out );
    return $out;
};
$want = array( 'All' => array( 'p-all' ), 'LEAF-2' => array( 'p-leaf', 'p-all' ), 'MID' => array( 'p-mid' ), 'SN' => array( 'p-sn' ) );

// ---- the export, both query plans, with the firewall
foreach( array( 'leaf', 'all' ) as $mode )
{
    $dir = $base . '/' . $mode;
    @mkdir( $dir, 0700, TRUE );
    $e = new SCMPrismaAccessExport( new StandInProfiles(), '1234567890', $dir, null, array( SCMPrismaAccessExport::AREA_CONFIG ) );
    $e->configOptions = array( 'types' => SCMInheritedProfiles::TYPES, 'devices' => TRUE, 'mode' => $mode, 'internal' => FALSE, 'parallel' => 1 ) + $e->configOptions;
    $e->prepareDirectory( '20261219-000000' );
    ob_start();
    $e->exportConfig();
    $dir = $e->exportDir;
    ob_end_clean();
    $eq( array( $own( $dir ), $own( $dir, 'ipsec-crypto-profiles' ) ), array( $want, $want ), 'export, config-mode=' . $mode . ': every profile once, where it is defined; the same name with another id stays' );
}

// ---- an older export: a copy per folder and firewall, the folders in between empty as its count check left them
$old = $base . '/old';
foreach( array( 'All', 'LEAF-1', 'LEAF-2', 'OTHER', '001' ) as $c )
{
    @mkdir( $old . '/config/folders/' . $c, 0700, TRUE );
    foreach( SCMInheritedProfiles::TYPES as $i => $t )
        file_put_contents( $old . '/config/folders/' . $c . '/6' . ( 5 + $i ) . '_' . $t . '.json', json_encode( array( 'status' => 'ok', 'container' => $c, 'data' => StandInProfiles::seen( $c, $c === '001' ) ) ) );
}
file_put_contents( $old . '/manifest.json', json_encode( array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) ) );
file_put_contents( $old . '/config/01_folders.json', json_encode( array( 'status' => 'ok', 'data' => StandInProfiles::FOLDERS ) ) );
file_put_contents( $old . '/config/02_snippets.json', json_encode( array( 'status' => 'ok', 'data' => array() ) ) );
file_put_contents( $old . '/config/03_devices.json', json_encode( array( 'status' => 'ok', 'data' => array() ) ) );
$rest = function( $c ) use ( $old ) {
    $f = 'config/folders/' . $c . '/65_ike-crypto-profiles.json';
    return array_column( SCMInheritedProfiles::ofExport( $old, $f, json_decode( (string)file_get_contents( $old . '/' . $f ), TRUE )['data'] ), 'name' ); };
$eq( array( $rest( 'All' ), $rest( 'OTHER' ), $rest( '001' ), $rest( 'LEAF-2' ), $rest( 'LEAF-1' ) ),
    array( array( 'p-all' ), array(), array(), array( 'p-leaf', 'p-all', 'p-mid', 'p-sn' ), array( 'p-mid', 'p-sn' ) ),
    'an older export: the copies of a profile of All are left out; a profile no folder above holds stays where it is' );

// ---- the types work on what was loaded (before: none listed), the XML has every profile once
$run = function( $type, $out = '' ) use ( $repo, $old, $base ) {
    exec( 'cd ' . escapeshellarg( $base ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=' . $type . ' ' . escapeshellarg( 'in=scm-export://' . $old ) . $out . ' actions=display 2>&1', $o );
    $at = null; $seen = array();
    foreach( $o as $l )
        if( preg_match( "#/ \\w+:(\\S+) / #", $l, $m ) )
            $at = $m[1];
        elseif( preg_match( "/object '(p-[a-z]+)'/", $l, $m ) )
            $seen[$at][] = $m[1];
    ksort( $seen );
    return $seen;
};
$wantOld = array( 'All' => array( 'p-all' ), 'LEAF-1' => array( 'p-mid', 'p-sn' ), 'LEAF-2' => array( 'p-leaf', 'p-all', 'p-mid', 'p-sn' ) );
$eq( array( $run( 'ike-profile', ' out=o.xml' ), $run( 'ipsec-profile' ) ), array( $wantOld, $wantOld ), 'type=ike-profile / ipsec-profile in=scm-export://: the profiles of the folders are listed, each where it is defined' );
$doc = new DOMDocument();
$eq( @$doc->load( $base . '/o.xml' ) ? ( new DOMXPath( $doc ) )->query( "//ike-crypto-profiles/entry[@name='p-all']" )->length : null, 2, 'the XML: p-all of All and the one of LEAF-2 with its own id, no copies' );

print "\n" . $checks . " checks, " . $failed . " failed\n";
exec( 'rm -rf ' . escapeshellarg( $base ) );
exit( $failed ? 1 : 0 );
