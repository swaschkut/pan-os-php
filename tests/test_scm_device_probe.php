<?php
/**
 * type=scm-device-probe (SCMDeviceProbe): firewalls the device list of SCM leaves out are asked for one by one; the
 * output names no firewall. Stand-in API, synthetic data.
 *
 *   php tests/test_scm_device_probe.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/develop/sase/scm/lib/SCMDeviceProbe.php';

class StandInDeviceConnector
{
    public $url_api = 'https://api.example.test/';
    public $urls = array();
    public $methods = array();
    public $deviceError = FALSE;
    private function folders() { return array(
        array( 'id' => 'f-0', 'name' => 'All', 'type' => 'container' ),
        array( 'id' => 'i-1', 'name' => '001122334401', 'type' => 'on-prem', 'model' => 'PA-440', 'display_name' => 'fw-secret-name' ),
        array( 'id' => 'i-2', 'name' => '001122334402', 'type' => 'on-prem', 'model' => 'PA-VM' ),
        array( 'id' => 'i-3', 'name' => '001122334403', 'type' => 'on-prem' ) ); }
    public function getSCMResourceAll( $url, $limit = 200 )
    {
        if( $this->deviceError && basename( $url ) === 'devices' )
            return array( 'http_code' => 403, 'data' => null, 'errors' => array( array( 'message' => 'x' ) ) );
        return array( 'http_code' => 200, 'errors' => null, 'data' => basename( $url ) === 'folders' ? $this->folders()
            : array( array( 'id' => 'i-1', 'name' => '001122334401', 'model' => 'PA-440', 'software_version' => '11.1.4' ) ) );
    }
    public function sendSCMAPIRequest( $method, $url, $body = false, $exitOnError = TRUE, array $extraHeaders = array() )
    {
        $this->methods[$method] = TRUE;
        $url = substr( $url, strlen( 'https://api.example.test/config/setup/v1/' ) );
        $this->urls[] = $url;
        $answers = array(
            'devices?pagination=false' => array( 200, array( 'data' => array( array( 'name' => '001122334401' ) ) ) ),
            'devices/i-1' => array( 200, array( 'id' => 'i-1', 'name' => '001122334401', 'model' => 'PA-440', 'software_version' => '11.1.4' ) ),
            'devices/i-2' => array( 200, array( 'data' => array( array( 'id' => 'i-2', 'name' => '001122334402', 'model' => 'PA-VM', 'software_version' => '11.2.3' ) ) ) ),
            // the API answers with another firewall: not the one asked for
            'devices?name=001122334402' => array( 200, array( 'data' => array( array( 'name' => '001122334401', 'software_version' => '11.1.4' ) ) ) ),
            'folders/i-2' => array( 200, array( 'id' => 'i-2', 'name' => '001122334402', 'model' => 'PA-VM' ) ) );
        $a = $answers[$url] ?? array( 404, null );
        return array( 'http_code' => $a[0], 'response' => '', 'json' => $a[1], 'errors' => null );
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
$c = new StandInDeviceConnector();
$r = ( new SCMDeviceProbe( $c ) )->run();
eq( array( $r['folders'], $r['devices'], $r['missing'], $r['unpaged'], array_keys( $c->methods ) ), array( 3, 1, 2, array( 200, 1 ), array( 'GET' ) ), 'the firewalls of the two lists; only GET' );
eq( array( $r['rows'][0]['listed'], $r['rows'][0]['same_id'], $r['rows'][1]['listed'], $r['rows'][1]['same_id'], count( $r['rows'] ) ), array( TRUE, TRUE, FALSE, null, 3 ), 'one firewall of the device list to compare, then the ones left out' );
eq( $r['rows'][1]['answers'], array( 'device by id' => array( 'http' => 200, 'found' => TRUE, 'model' => 'PA-VM', 'software_version' => '11.2.3' ),
    'device by name' => array( 'http' => 200, 'found' => FALSE, 'model' => '', 'software_version' => '' ),
    'folder by id' => array( 'http' => 200, 'found' => TRUE, 'model' => 'PA-VM', 'software_version' => '' ) ), 'the answers per query; the answer of another firewall is not the one asked for' );
$text = implode( "\n", SCMDeviceProbe::text( $r ) );
eq( array( strpos( $text, '00112233' ), strpos( $text, 'fw-secret-name' ), strpos( $text, '…4402 PA-VM - left out of the device list' ) !== FALSE, strpos( $text, 'software version 11.2.3' ) !== FALSE ), array( FALSE, FALSE, TRUE, TRUE ), 'the output: no host name, no whole serial number' );
$r = ( new SCMDeviceProbe( new StandInDeviceConnector() ) )->run( 1 );
eq( array( count( $r['rows'] ), strpos( implode( "\n", SCMDeviceProbe::text( $r ) ), 'max=2' ) !== FALSE ), array( 2, TRUE ), 'max=: the rest is said' );
$c->deviceError = TRUE;
$message = '';
try { ( new SCMDeviceProbe( $c ) )->run(); } catch( Exception $e ) { $message = $e->getMessage(); }
eq( $message, 'GET /config/setup/v1/devices: HTTP 403', 'a list that does not answer' );
exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=scm-device-probe help 2>&1', $out );
eq( strpos( implode( "\n", $out ), 'scm_device_probe.php in=scm-api://' ) !== FALSE, TRUE, 'pan-os-php type=scm-device-probe reaches the script' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed > 0 ? 1 : 0 );
