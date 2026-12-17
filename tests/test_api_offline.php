<?php

/**
 * ISC License
 *
 * Copyright (c) 2026, Sven Waschkut - pan-os-php@waschkut.net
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
 * api-plan= / api-replay= (PanAPIOffline): live filters on an offline configuration.
 *  1. plan: type=rule filter=(rule is.unused.fast) and filter=(timestamp-last-hit.fast > -90 days) on a synthetic
 *     Panorama configuration into one PowerShell script
 *  2. the requests of the script are sent as the script sends them (https://<host>/api/?<query>&target=<serial>,
 *     header X-PAN-KEY) to a stand-in device (php -S, router of this test) that checks every request and answers it
 *  3. the answers as bundle (zip with bundle.json + responses/NNNN.xml, as the script writes it)
 *  4. replay: the same commands with api-replay= - the results as with a live device
 * Plus: a request the bundle does not have, a request that would change the device.
 *
 *   php tests/test_api_offline.php
 */
$repo = dirname( __DIR__ );
$tmp = sys_get_temp_dir() . '/api-offline-' . getmypid();
@mkdir( $tmp, 0700, TRUE );
$checks = 0;
$failed = array();
$eq = function( $got, $want, $msg ) use ( &$checks, &$failed ) {
    $checks++;
    $ok = $got === $want;
    print ( $ok ? "ok   " : "FAIL " ) . $msg . ( $ok ? "" : "\n     got:  " . json_encode( $got ) . "\n     want: " . json_encode( $want ) ) . "\n";
    if( !$ok )
        $failed[] = $msg;
};
$run = function( string $args ) use ( $repo, $tmp ): string {
    return (string)shell_exec( 'cd ' . escapeshellarg( $tmp ) . ' && php ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $args . ' 2>&1' );
};
// rule names of the result: "* objects processed in DG/Vsys 'DG1' : n filtered" + the display lines
$found = function( string $out ): array {
    preg_match_all( "/^\\s*\\*\\s*Rule named '([^']+)'/m", preg_replace( '/\\e\\[[0-9;]*m/', '', $out ), $m );
    $names = $m[1];
    sort( $names );
    return $names;
};

// ---- synthetic Panorama: DG1 with two firewalls (vsys1), rules r1 r2 r3
$rules = '';
foreach( array( 'r1', 'r2', 'r3' ) as $r )
    $rules .= '<entry name="' . $r . '"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination>'
        . '<source-user><member>any</member></source-user><category><member>any</member></category><application><member>any</member></application><service><member>any</member></service><action>allow</action></entry>';
file_put_contents( $tmp . '/panorama.xml', '<config version="11.1.0"><mgt-config><devices><entry name="001100000001"/><entry name="001100000002"/></devices></mgt-config>'
    . '<shared/><devices><entry name="localhost.localdomain"><deviceconfig><system><ip-address>192.0.2.10</ip-address><hostname>pano</hostname></system></deviceconfig>'
    . '<device-group><entry name="DG1"><devices><entry name="001100000001"><vsys><entry name="vsys1"/></vsys></entry><entry name="001100000002"><vsys><entry name="vsys1"/></vsys></entry></devices>'
    . '<pre-rulebase><security><rules>' . $rules . '</rules></security></pre-rulebase></entry></device-group></entry></devices>'
    . '<readonly><devices><entry name="localhost.localdomain"><device-group><entry name="DG1"><id>11</id></entry></device-group></entry></devices></readonly></config>' );

// synthetic firewall: vsys1 with the same rules
file_put_contents( $tmp . '/firewall.xml', '<config version="10.2.0"><shared/><devices><entry name="localhost.localdomain"><deviceconfig><system><ip-address>192.0.2.20</ip-address>'
    . '<hostname>fw</hostname></system></deviceconfig><vsys><entry name="vsys1"><rulebase><security><rules>' . $rules . '</rules></security></rulebase></entry></vsys></entry></devices></config>' );

$unused = 'type=rule in=panorama.xml location=any "filter=(rule is.unused.fast)" actions=display';
$lastHit = 'type=rule in=panorama.xml location=any "filter=(timestamp-last-hit.fast > -90 days)" actions=display';

// ---- 1. plan of both commands into one script
$out1 = $run( $unused . ' api-plan=plan.ps1' );
$out2 = $run( $lastHit . ' api-plan=plan.ps1' );
$script = (string)@file_get_contents( $tmp . '/plan.ps1' );
$eq( array( strpos( $out1, '** ERROR **' ), strpos( $out2, '** ERROR **' ) ), array( FALSE, FALSE ), 'plan: both commands run without error' );
preg_match( "/^\\\$calls = @'\\r?\\n(.*?)\\r?\\n'@/ms", $script, $m );
$calls = json_decode( $m[1] ?? '', TRUE );
$eq( is_array( $calls ) ? count( $calls ) : null, 7, 'plan: 7 requests (connected firewalls; per firewall system info, rule-use, rule-hit-count)' );
$eq( array( substr_count( $script, "\n#   pan-os-php type=rule " ), strpos( $script, "\$ApiHost = '192.0.2.10'" ) !== FALSE ), array( 2, TRUE ), 'plan: one script for both commands, host = management IP of the configuration' );
$eq( preg_match( '/key|password/i', implode( ' ', array_map( function( $c ) { return $c['query']; }, (array)$calls ) ) ), 0, 'plan: no key / password in the requests' );

$out3 = $run( 'type=rule in=firewall.xml location=any "filter=(rule is.unused.fast)" actions=display api-plan=fw.ps1' );
preg_match( "/^\\\$calls = @'\\r?\\n(.*?)\\r?\\n'@/ms", (string)@file_get_contents( $tmp . '/fw.ps1' ), $m );
$fwCalls = json_decode( $m[1] ?? '', TRUE );
$eq( array( strpos( $out3, '** ERROR **' ), is_array( $fwCalls ) ? count( $fwCalls ) : null ), array( FALSE, 3 ), 'plan firewall: 3 requests (system info, rule-use, rule-hit-count of vsys1)' );

// ---- 2. stand-in device: answers the requests as the script sends them
$now = time();
$device = array(
    'FW-DIRECT' => array( 'unused' => array( 'r2' ), 'hits' => array( 'r1' => array( 7, $now - 400 * 86400 ), 'r2' => array( 0, 0 ), 'r3' => array( 1, $now - 3 * 86400 ) ) ),
    '001100000001' => array( 'unused' => array( 'r1', 'r3' ), 'hits' => array( 'r1' => array( 0, 0 ), 'r2' => array( 5, $now - 10 * 86400 ), 'r3' => array( 0, 0 ) ) ),
    '001100000002' => array( 'unused' => array( 'r1' ), 'hits' => array( 'r1' => array( 0, 0 ), 'r2' => array( 2, $now - 30 * 86400 ), 'r3' => array( 3, $now - 200 * 86400 ) ) ),
);
file_put_contents( $tmp . '/device.json', json_encode( $device ) );
file_put_contents( $tmp . '/router.php', <<<'ROUTER'
<?php
// stand-in PAN-OS API for test_api_offline.php: reads the request as a device does (URL decoded) and answers it
$device = json_decode( file_get_contents( __DIR__ . '/device.json' ), TRUE );
$key = $_SERVER['HTTP_X_PAN_KEY'] ?? '';
$cmd = $_GET['cmd'] ?? '';
$target = $_GET['target'] ?? '';
$log = fopen( __DIR__ . '/requests.log', 'a' );
fwrite( $log, json_encode( array( 'key' => $key, 'type' => $_GET['type'] ?? '', 'cmd' => $cmd, 'target' => $target ) ) . "\n" );
header( 'Content-Type: application/xml' );
if( $key !== 'TESTKEY' ) { echo '<response status="error"><msg>key</msg></response>'; return; }
if( $cmd === '<show><devices><connected/></devices></show>' )
{
    echo '<response status="success"><result><devices>';
    foreach( array_diff( array_keys( $device ), array( 'FW-DIRECT' ) ) as $s )
        echo '<entry name="' . $s . '"><serial>' . $s . '</serial><hostname>fw' . $s . '</hostname><ip-address>192.0.2.1</ip-address><model>PA-440</model><sw-version>10.2.4</sw-version></entry>';
    echo '</devices></result></response>';
    return;
}
if( $target === '' )
    $target = 'FW-DIRECT';   // the firewall itself (in=firewall.xml): its answers are the ones of FW-DIRECT
if( $cmd === '<show><system><info></info></system></show>' && isset( $device[$target] ) )
{
    echo '<response status="success"><result><system><hostname>fw' . $target . '</hostname><ip-address>192.0.2.1</ip-address><serial>' . $target . '</serial>'
        . '<sw-version>10.2.4</sw-version><uptime>1 days</uptime><model>PA-440</model><multi-vsys>off</multi-vsys><app-version>1</app-version><av-version>1</av-version>'
        . '<wildfire-version>1</wildfire-version><threat-version>1</threat-version></system></result></response>';
    return;
}
if( $cmd === '<show><running><rule-use><highlight><rule-base>security</rule-base><type>unused</type><vsys>vsys1</vsys></highlight></rule-use></running></show>' && isset( $device[$target] ) )
{
    echo '<response status="success"><result><rules>';
    foreach( $device[$target]['unused'] as $r )
        echo '<entry>' . $r . '</entry>';
    echo '</rules></result></response>';
    return;
}
if( $cmd === '<show><rule-hit-count><vsys><vsys-name><entry name="vsys1"><rule-base><entry name="security"><rules><all></all></rules></entry></rule-base></entry></vsys-name></vsys></rule-hit-count></show>' && isset( $device[$target] ) )
{
    echo '<response status="success"><result><rule-hit-count><vsys><entry name="vsys1"><rule-base><entry name="security"><rules>';
    foreach( $device[$target]['hits'] as $r => $h )
        echo '<entry name="' . $r . '"><hit-count>' . $h[0] . '</hit-count><last-hit-timestamp>' . $h[1] . '</last-hit-timestamp><first-hit-timestamp>' . $h[1] . '</first-hit-timestamp>'
            . '<rule-creation-timestamp>1</rule-creation-timestamp><rule-modification-timestamp>1</rule-modification-timestamp></entry>';
    echo '</rules></entry></rule-base></entry></vsys></rule-hit-count></result></response>';
    return;
}
echo '<response status="error"><msg>unknown request</msg></response>';
ROUTER
);
$port = 18000 + getmypid() % 1000;
$server = proc_open( array( 'php', '-S', '127.0.0.1:' . $port, $tmp . '/router.php' ), array( 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) ), $pipes );
usleep( 400000 );

// as the script: https://<host>/api/?<query>&target=<serial>, key in the header (here http to the stand-in)
@mkdir( $tmp . '/bundle/responses', 0700, TRUE );
$index = array();
foreach( (array)$calls as $call )
{
    $uri = 'http://127.0.0.1:' . $port . '/api/?' . $call['query'] . ( $call['target'] ? '&target=' . rawurlencode( $call['target'] ) : '' );
    $ctx = stream_context_create( array( 'http' => array( 'header' => "X-PAN-KEY: TESTKEY\r\n", 'ignore_errors' => TRUE ) ) );
    $body = (string)@file_get_contents( $uri, FALSE, $ctx );
    $file = sprintf( 'responses/%04d.xml', $call['id'] );
    file_put_contents( $tmp . '/bundle/' . $file, $body );
    $index[] = array( 'id' => $call['id'], 'key' => $call['key'], 'file' => $file, 'description' => $call['description'],
        'status' => strpos( $body, 'status="success"' ) !== FALSE ? 'ok' : 'error', 'message' => '' );
}
@mkdir( $tmp . '/fwbundle/responses', 0700, TRUE );
$fwIndex = array();
foreach( (array)$fwCalls as $call )
{
    $uri = 'http://127.0.0.1:' . $port . '/api/?' . $call['query'] . ( $call['target'] ? '&target=' . rawurlencode( $call['target'] ) : '' );
    $body = (string)@file_get_contents( $uri, FALSE, stream_context_create( array( 'http' => array( 'header' => "X-PAN-KEY: TESTKEY\r\n", 'ignore_errors' => TRUE ) ) ) );
    $file = sprintf( 'responses/%04d.xml', $call['id'] );
    file_put_contents( $tmp . '/fwbundle/' . $file, $body );
    $fwIndex[] = array( 'id' => $call['id'], 'key' => $call['key'], 'file' => $file, 'status' => strpos( $body, 'status="success"' ) !== FALSE ? 'ok' : 'error' );
}
file_put_contents( $tmp . '/fwbundle/bundle.json', json_encode( array( 'host' => '192.0.2.20', 'created' => 'test', 'calls' => $fwIndex ) ) );
proc_terminate( $server );
$eq( count( array_filter( $index, function( $e ) { return $e['status'] === 'ok'; } ) ), 7, 'stand-in device: every planned request read as the planned command and answered' );
file_put_contents( $tmp . '/bundle/bundle.json', json_encode( array( 'format' => 'pan-os-php-api-bundle', 'version' => 1, 'host' => '192.0.2.10',
    'created' => date( 'Y-m-d H:i:s O' ), 'calls' => $index ), JSON_PRETTY_PRINT ) );
$zip = new ZipArchive();
$zip->open( $tmp . '/bundle.zip', ZipArchive::CREATE );
$zip->addFile( $tmp . '/bundle/bundle.json', 'bundle.json' );
foreach( glob( $tmp . '/bundle/responses/*.xml' ) as $f )
    $zip->addFile( $f, 'responses/' . basename( $f ) );
$zip->close();

// the zip of Windows PowerShell 5.1 (Compress-Archive) names its files with "\" - the same bundle that way
$zip = new ZipArchive();
$zip->open( $tmp . '/bundle-win.zip', ZipArchive::CREATE );
$zip->addFile( $tmp . '/bundle/bundle.json', 'bundle.json' );
foreach( glob( $tmp . '/bundle/responses/*.xml' ) as $f )
    $zip->addFile( $f, 'responses\\' . basename( $f ) );
$zip->close();

// ---- 4. replay
$out = $run( $unused . ' api-replay=bundle.zip' );
$eq( array( strpos( $out, '** ERROR **' ), $found( $out ) ), array( FALSE, array( 'r1' ) ), 'replay (zip): rule is.unused.fast - r1 (r3 has hits on the second firewall)' );
$out = $run( $unused . ' api-replay=bundle-win.zip' );
$eq( $found( $out ), array( 'r1' ), 'replay (zip of Windows PowerShell 5.1, names with "\\"): the same result' );
$out = $run( $lastHit . ' api-replay=bundle' );
$eq( array( strpos( $out, '** ERROR **' ), $found( $out ) ), array( FALSE, array( 'r2' ) ), 'replay (folder): timestamp-last-hit.fast > -90 days - r2 (r3: 200 days ago)' );

$out = $run( 'type=rule in=firewall.xml location=any "filter=(rule is.unused.fast)" actions=display api-replay=fwbundle' );
$eq( array( strpos( $out, '** ERROR **' ), $found( $out ) ), array( FALSE, array( 'r2' ) ), 'replay firewall: rule is.unused.fast - r2' );
$out = $run( 'type=rule in=firewall.xml location=any "filter=(timestamp-last-hit.fast > -90 days)" actions=display api-replay=fwbundle' );
$eq( $found( $out ), array( 'r3' ), 'replay firewall: timestamp-last-hit.fast > -90 days - r3' );

// ---- a request the bundle does not have: the rule-hit-count answer of the second firewall missing
$json = json_decode( file_get_contents( $tmp . '/bundle/bundle.json' ), TRUE );
$json['calls'] = array_values( array_filter( $json['calls'], function( $c ) {
    return !( strpos( $c['description'], 'rule-hit-count' ) !== FALSE && strpos( $c['description'], '001100000002' ) !== FALSE );
} ) );
file_put_contents( $tmp . '/bundle/bundle.json', json_encode( $json ) );
$out = $run( $unused . ' api-replay=bundle' );
$eq( strpos( $out, 'the bundle has no answer for' ) !== FALSE && strpos( $out, '001100000002' ) !== FALSE && strpos( $out, 'make a new plan' ) !== FALSE, TRUE,
    'replay: a request without an answer ends with the request, the firewall and "make a new plan"' );

// ---- only reading requests
require_once $repo . '/lib/pan_php_framework.php';
$eq( array( PanAPIOffline::isReadOnly( array( 'type' => 'op', 'cmd' => '<show><system><info/></system></show>' ) ),
    PanAPIOffline::isReadOnly( array( 'type' => 'op', 'cmd' => '<request><restart><system/></restart></request>' ) ),
    PanAPIOffline::isReadOnly( array( 'type' => 'config', 'action' => 'set' ) ), PanAPIOffline::isReadOnly( array( 'type' => 'config', 'action' => 'get' ) ),
    PanAPIOffline::isReadOnly( array( 'type' => 'commit' ) ) ), array( TRUE, FALSE, FALSE, TRUE, FALSE ), 'only show / get requests can be planned' );

exec( 'rm -rf ' . escapeshellarg( $tmp ) );
print $checks . " checks, " . count( $failed ) . " failed\n";
exit( count( $failed ) > 0 ? 1 : 0 );
