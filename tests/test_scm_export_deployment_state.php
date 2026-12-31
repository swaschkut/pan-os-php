<?php
/**
 * scm_pa_export.php area=config deployment-state: the five answers that say which Prisma Access deployments are set up,
 * without the rest of their areas (stand-in API, synthetic data): which endpoints are read, what is written of them, and
 * that PanSCMExportConnector::deploymentStates() says the same as with the whole areas.
 *
 *   php tests/test_scm_export_deployment_state.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';
require_once $repo . '/utils/develop/sase/scm/lib/SCMPrismaAccessExport.php';
PH::$args = array(); PH::$argv = array();

class StandInDeploymentConnector
{
    public $url_api = 'https://api.example.test';
    public $lists = array();
    public $internal = array();
    /** paths that answer HTTP 500 */
    public $broken = array();

    public function getSCMResourceAll( $url, $limit = 200 )
    {
        $name = basename( (string)parse_url( $url, PHP_URL_PATH ) );
        if( in_array( $name, $this->broken, TRUE ) )
            return array( 'http_code' => 500, 'data' => null, 'total' => null, 'is_list' => false, 'raw' => null, 'errors' => array( array( 'message' => 'HTTP 500' ) ) );
        $data = $this->lists[$name] ?? array();
        return array( 'http_code' => 200, 'data' => $data, 'total' => count( $data ), 'is_list' => array_is_list( $data ), 'raw' => $data, 'errors' => null );
    }
    public function sendSCMAPIRequest( $method, $url, $body = false, $exitOnError = TRUE, array $extraHeaders = array() )
    {
        $name = basename( (string)parse_url( $url, PHP_URL_PATH ) );
        return array( 'http_code' => 200, 'response' => '', 'json' => array( '@status' => 'success', 'result' => $this->internal[$name] ?? array() ), 'errors' => null );
    }
}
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
$dir = sys_get_temp_dir() . '/pan-os-php-deployment-state-' . getmypid();
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );

/** an export: array( folder, "area/endpoint" read, states ) */
$run = 0;
$export = function( $connector, array $areas, bool $state ) use ( $dir, &$run ) {
    $e = new SCMPrismaAccessExport( $connector, '1234567890', $dir, null, $areas );
    $e->deploymentState = $state;
    ob_start();
    $to = $e->prepareDirectory( sprintf( '20260101-%06d', ++$run ) );
    $e->exportEndpoints();
    $e->writeManifest( 'test' );
    ob_end_clean();
    $read = array_map( function( $m ) { return $m['area'] . '/' . $m['name']; }, $e->manifest['endpoints'] );
    sort( $read );
    return array( $to, $read, array_values( ( new PanSCMExportConnector( $to ) )->deploymentStates() ), $e->manifest );
};
$connector = new StandInDeploymentConnector();
$connector->lists = array(
    'enable' => array( 'enabled' => TRUE ),
    'infrastructure-settings' => array( array( 'name' => 'GlobalProtect', 'portal_hostname' => array( 'custom_domain' => array( 'hostname' => 'vpn.example.com' ) ), 'dns_servers' => array( '192.0.2.53' ) ) ),
    'remote-networks' => array( array( 'id' => 'r1', 'name' => 'RN1', 'folder' => 'Remote Networks', 'protocol' => array( 'bgp' => array( 'secret' => '-AQ==not-for-the-file' ) ) ) ),
    'service-connections' => array(),
);
$connector->internal = array( 'MobileUsersExplicitProxy' => array( 'entry' => array( array( '@name' => 'ep', 'kerberos' => '-AQ==not-for-the-file' ) ) ) );
$five = array_map( function( $e ) { return 'deployment-state/' . basename( $e ); }, SCMPrismaAccessExport::DEPLOYMENT_STATE_ENDPOINTS );
sort( $five );

$areas = array( 'mobile-users', 'explicit-proxy', 'remote-networks', 'service-connections' );
$full = $export( $connector, $areas, FALSE );
$small = $export( $connector, array(), TRUE );
eq( $small[1], $five, 'deployment-state: the five endpoints in a folder of their own, nothing in the folders of their areas' );
eq( array( $small[2], $full[2] ), array_fill( 0, 2, array( TRUE, TRUE, TRUE, FALSE, null ) ), 'the states are the ones of an export with the whole areas' );
exec( 'grep -rl ' . escapeshellarg( 'not-for-the-file' ) . ' ' . escapeshellarg( $small[0] ), $inSmall );
exec( 'grep -rl ' . escapeshellarg( 'not-for-the-file' ) . ' ' . escapeshellarg( $full[0] ), $inFull );
eq( array( count( $inSmall ), count( $inFull ) > 0 ), array( 0, TRUE ), 'encrypted fields are not in the small export' );
$rn = json_decode( (string)file_get_contents( $small[0] . '/deployment-state/07_remote-networks.json' ), TRUE );
eq( $rn['data'], array( array( 'id' => 'r1', 'name' => 'RN1', 'folder' => 'Remote Networks', '_reduced' => TRUE ) ), 'an entry: id, name, folder, marked as reduced' );
eq( array_values( array_filter( $areas, function( $a ) use ( $small ) { return is_dir( $small[0] . '/' . $a ); } ) ), array(), 'no folder of the areas: nothing takes the short answers for the whole area' );
eq( array( $small[3]['areas'], $small[3]['deployment_state'], $small[3]['import_order'], $full[3]['deployment_state'] ), array( array(), TRUE, array(), FALSE ), 'manifest: no area exported, nothing to import' );

$mixed = $export( $connector, array( 'remote-networks' ), TRUE );
$rn = json_decode( (string)file_get_contents( $mixed[0] . '/remote-networks/07_remote-networks.json' ), TRUE );
eq( array( isset( $rn['data'][0]['protocol'] ), isset( $rn['data'][0]['_reduced'] ), $mixed[2] ), array( TRUE, FALSE, $full[2] ), 'an area that is exported stays complete' );

$connector->broken = array( 'remote-networks' );
$connector->lists['enable'] = array( 'enabled' => FALSE );
$connector->internal = array();
eq( $export( $connector, array(), TRUE )[2], array( FALSE, FALSE, null, FALSE, null ), 'off / nothing configured: not set up; an endpoint with an error: not known' );
eq( $export( $connector, array(), FALSE )[1], array(), 'without the argument: nothing of it is read' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed > 0 ? 1 : 0 );
