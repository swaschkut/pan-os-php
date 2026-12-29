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
 * scm_pa_export.php area=config: objects of a predefined snippet (not queried without config-predefined-snippets) that
 * the answers of the exported folders hold - e.g. the zone protection profile of the predefined snippet attached to
 * All - are kept in snippets/<snippet>/ (before: only counted, so a zone of a folder did not find its profile after
 * in=scm-export://, the config viewer import). Not in the manifest (compare / sync / change leave them out), not with
 * a container filter.
 * Synthetic tenant, stand-in API: All (predefined snippet DEF) > ngfw-shared.
 *
 *   php tests/test_scm_export_predefined_snippet.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';
require_once $repo . '/utils/develop/sase/scm/lib/SCMPrismaAccessExport.php';
PH::$args = array(); PH::$argv = array();

class StandInPredefinedSnippetConnector
{
    public $url_api = 'https://api.example.test';
    public $parallelRequests = 0;
    public $rateLimitedAnswers = 0;
    public $queried = array();

    const FOLDERS = array(
        array( 'id' => 'f1', 'name' => 'All', 'display_name' => 'Global', 'parent' => '', 'type' => 'container', 'snippets' => array( 'DEF' ) ),
        array( 'id' => 'f2', 'name' => 'ngfw-shared', 'parent' => 'All', 'type' => 'container' ),
    );
    const SNIPPETS = array( array( 'id' => 'n1', 'name' => 'DEF', 'display_name' => 'Def-Shown', 'type' => 'predefined' ) );
    /** objects per owner and type - the predefined snippet answers with folder and snippet field (as the API) */
    const OWN = array(
        'zone-protection-profiles' => array(
            'snippet:DEF' => array( array( 'id' => 'p1', 'name' => 'zpp-predef', 'folder' => 'All', 'snippet' => 'DEF' ) ),
            'folder:ngfw-shared' => array( array( 'id' => 'p2', 'name' => 'zpp-own', 'folder' => 'ngfw-shared' ) ) ),
        // the owner "predefined": only the folder answers hold its objects
        'decryption-profiles' => array( 'snippet:predefined' => array( array( 'id' => 'd1', 'name' => 'dec-bp', 'snippet' => 'predefined' ) ) ),
        'regions' => array( 'snippet:predefined' => array( array( 'id' => 'g1', 'name' => 'region-x', 'snippet' => 'predefined' ) ) ),
        'zones' => array(
            'folder:ngfw-shared' => array(
                array( 'id' => 'z1', 'name' => 'z-predef', 'folder' => 'ngfw-shared', 'network' => array( 'layer3' => array(), 'zone_protection_profile' => 'zpp-predef' ) ),
                array( 'id' => 'z2', 'name' => 'z-own', 'folder' => 'ngfw-shared', 'network' => array( 'layer3' => array(), 'zone_protection_profile' => 'zpp-own' ) ) ) ),
    );
    const CHAIN = array( 'All' => array( 'folder:All', 'snippet:DEF', 'snippet:predefined' ), 'ngfw-shared' => array( 'folder:ngfw-shared', 'folder:All', 'snippet:DEF', 'snippet:predefined' ) );

    private function answer( $data, $limit )
    {
        return array( 'http_code' => 200, 'data' => $limit == 1 ? array_slice( $data, 0, 1 ) : $data, 'total' => count( $data ), 'is_list' => TRUE, 'raw' => null, 'errors' => null );
    }

    public function getSCMResourceAll( $url, $limit = 200 )
    {
        $this->parallelRequests++;
        $this->queried[] = $url;
        $path = parse_url( $url, PHP_URL_PATH );
        parse_str( (string)parse_url( $url, PHP_URL_QUERY ), $q );
        if( $path === '/config/setup/v1/folders' )
            return $this->answer( self::FOLDERS, $limit );
        if( $path === '/config/setup/v1/snippets' )
            return $this->answer( self::SNIPPETS, $limit );
        if( $path === '/config/setup/v1/devices' )
            return $this->answer( array(), $limit );
        $own = self::OWN[basename( $path )] ?? array();
        if( isset( $q['snippet'] ) )
            return $this->answer( $own['snippet:' . $q['snippet']] ?? array(), $limit );
        $data = array();
        foreach( self::CHAIN[$q['folder'] ?? ''] ?? array() as $owner )
            foreach( $own[$owner] ?? array() as $o )
                $data[] = $o;
        return $this->answer( $data, $limit );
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

$tmp = sys_get_temp_dir() . '/scmpredefsnip-' . getmypid();
register_shutdown_function( function() use ( $tmp ) { exec( 'rm -rf ' . escapeshellarg( $tmp ) ); } );

$run = function( $label, $containers = null ) use ( $tmp ) {
    $con = new StandInPredefinedSnippetConnector();
    $e = new SCMPrismaAccessExport( $con, '1234567890', $tmp . '/' . $label, null, array( SCMPrismaAccessExport::AREA_CONFIG ) );
    $opt = $e->configOptions;
    $opt['types'] = array( 'zone-protection-profiles', 'zones', 'decryption-profiles', 'regions' );
    $opt['internal'] = FALSE;
    $opt['parallel'] = 1;
    $opt['containers'] = $containers;
    $e->configOptions = $opt;
    $e->prepareDirectory( '20261221-000000' );
    ob_start();
    $e->exportConfig();
    $e->writeManifest( 'test' );
    ob_end_clean();
    return array( $e, $con );
};
$names = function( $file ) {
    $d = is_file( $file ) ? json_decode( (string)file_get_contents( $file ), TRUE ) : null;
    return $d === null ? null : array_map( function( $o ) { return $o['name']; }, $d['data'] );
};

// 1. default (leaf): the profile of the predefined snippet comes with the folder answers and is kept
list( $e, $con ) = $run( 'default' );
$dir = $e->exportDir;
$file = glob( $dir . '/config/snippets/DEF/*_zone-protection-profiles.json' );
eq( count( $file ), 1, 'snippets/DEF/NN_zone-protection-profiles.json written' );
eq( $file ? $names( $file[0] ) : null, array( 'zpp-predef' ), 'predefined snippet: the inherited profile is kept (once)' );
$j = $file ? json_decode( (string)file_get_contents( $file[0] ), TRUE ) : array();
eq( array( $j['container'] ?? null, $j['container_kind'] ?? null, $j['predefined'] ?? null ), array( 'DEF', 'snippet', TRUE ), 'file: container DEF, kind snippet, predefined' );
eq( count( array_filter( $con->queried, function( $u ) { return strpos( $u, 'snippet=DEF' ) !== FALSE; } ) ), 0, 'the predefined snippet is not queried itself' );
eq( glob( $dir . '/config/snippets/DEF/*_zones.json' ), array(), 'no file for a type without objects of the predefined snippet' );
$m = json_decode( (string)file_get_contents( $dir . '/manifest.json' ), TRUE );
eq( count( array_filter( $m['endpoints'], function( $x ) { return ( $x['container'] ?? null ) === 'DEF'; } ) ), 0,
    'manifest: no endpoint of the predefined snippet (compare / sync / change leave it out)' );
eq( array( $m['config']['owners_not_exported'] ?? null, $m['config']['predefined_snippets_inherited'] ?? null ),
    array( array( 'snippet:predefined' => 1 ), array( 'snippet:DEF' => array( 'zone-protection-profiles' => 1 ), 'snippet:predefined' => array( 'decryption-profiles' => 1 ) ) ),
    'manifest: kept objects are not counted as not exported - config.predefined_snippets_inherited; of the owner "predefined" the profiles are kept, the regions counted' );

// 2. the import of the export (config viewer: scm-export-xml / in=scm-export://): the zone finds the profile of the
// predefined snippet attached to All - no warning
exec( 'cd ' . escapeshellarg( $tmp ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' )
    . ' type=zone ' . escapeshellarg( 'in=scm-export://' . $dir ) . ' location=any actions=display 2>&1', $out, $rc );
$out = implode( "\n", $out );
eq( array( $rc, strpos( $out, "not found" ) ), array( 0, FALSE ), 'import: no zone without its profile (z-predef finds zpp-predef of DEF via All)' );
$out = array();
exec( 'cd ' . escapeshellarg( $tmp ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' )
    . ' type=zone-protection-profile ' . escapeshellarg( 'in=scm-export://' . $dir ) . ' location=any actions=display 2>&1', $out, $rc );
eq( array( $rc, preg_match( "/Snippet:DEF \\/ ZoneProtectionProfileStore:' that holds 1 objects/", implode( "\n", $out ) ) ),
    array( 0, 1 ), 'import: the snippet DEF holds its profile' );

// 3. config viewer: the import (XML as the viewer keeps it) - display names kept, the row of the profile has the location
// of its snippet (before: "predefined" - its window asked there: "not found"), read only names the snippet
$xml = $tmp . '/viewer.xml';
exec( 'cd ' . escapeshellarg( $tmp ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' )
    . ' type=zone ' . escapeshellarg( 'in=scm-export://' . $dir ) . ' ' . escapeshellarg( 'out=' . $xml ) . ' location=any actions=display 2>&1', $out, $rc );
$scm = new BuckbeakConf();
ob_start(); $scm->load_from_file( $xml ); ob_end_clean();
eq( array( SCMCommon::displayName( $scm->findContainer( 'All' ) ), SCMCommon::displayName( $scm->findSnippet( 'DEF' ) ), SCMCommon::displayName( $scm->findContainer( 'ngfw-shared' ) ) ),
    array( 'Global', 'Def-Shown', null ), 'display_name of folder / snippet kept in the saved configuration (attribute display-name)' );
require_once $repo . '/utils/common/CallContext.php';
$p = $scm->findSnippet( 'DEF' )->network->zoneProtectionProfileStore->find( 'zpp-predef' );
eq( CallContext::readOnlyReason( $p ), "predefined snippet 'DEF' (Def-Shown) - attached to All", 'read only: the predefined snippet, its display name and folder' );
$out = array();
exec( 'cd ' . escapeshellarg( $tmp ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' )
    . ' type=zone-protection-profile ' . escapeshellarg( 'in=' . $xml ) . ' location=any actions=display shadow-json 2>/dev/null', $out, $rc );
$json = json_decode( implode( "\n", $out ), TRUE );
require_once $repo . '/utils/develop/config-viewer/lib/ViewerAppWorker.php';
$rowsOf = new class { use ViewerAppWorker; public static function of( array $j ) { return self::rows( $j ); } };
$rows = array();
foreach( $rowsOf::of( is_array( $json ) ? $json : array() ) as $r )
    $rows[$r['name']] = $r['location'];
ksort( $rows );
eq( $rows, array( 'zpp-own' => 'ngfw-shared', 'zpp-predef' => 'DEF' ), 'viewer rows: the profile of the predefined snippet at its snippet (not "predefined")' );
$out = array();
exec( 'cd ' . escapeshellarg( $tmp ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' )
    . ' type=zone-protection-profile ' . escapeshellarg( 'in=' . $xml ) . ' location=DEF ' . escapeshellarg( 'filter=(name eq zpp-predef)' ) . ' actions=display 2>&1', $out, $rc );
eq( array( $rc, preg_match( "/object 'zpp-predef'/", implode( "\n", $out ) ) ), array( 0, 1 ), 'the object window asks at that location: found' );

// 4. a container filter: exactly those containers, nothing kept
list( $e2 ) = $run( 'filtered', array( 'ngfw-shared' ) );
eq( glob( $e2->exportDir . '/config/snippets/DEF/*.json' ), array(), 'container filter: nothing of the predefined snippet written' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
