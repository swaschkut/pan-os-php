<?php
/**
 * Copyright (c) 2024, Sven Waschkut - pan-os-php@waschkut.net
 *
 * The managed firewalls in the XML file of a Panorama: host name, model and PAN-OS version (attributes display-name,
 * model, software-version of mgt-config/devices/entry), downloaded from a stand-in Panorama (tests/pan_api_mock.php).
 * Synthetic data, no network.
 *
 *   php tests/test_panorama_firewalls.php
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
$dir = sys_get_temp_dir() . '/pan-os-php-panorama-firewalls-' . getmypid();
mkdir( $dir . '/state', 0700, TRUE );
$proc = null;
register_shutdown_function( function() use ( $dir, &$proc ) {
    if( is_resource( $proc ) )
        proc_terminate( $proc );
    exec( 'rm -rf ' . escapeshellarg( $dir ) );
} );

// 401 connected, 402 not connected (Panorama still knows it), 403 never connected (Panorama says no model / version)
$config = '<config version="11.1.0" urldb="paloaltonetworks"><mgt-config><devices><entry name="001122334401"/><entry name="001122334402"><disable-config-backup>yes</disable-config-backup></entry>'
    . '<entry name="001122334403"/></devices></mgt-config><shared/><devices><entry name="localhost.localdomain"><device-group><entry name="DG1"><devices><entry name="001122334401"/>'
    . '<entry name="001122334402"/></devices></entry></device-group></entry></devices></config>';
file_put_contents( $dir . '/state/config.xml', $config );
file_put_contents( $dir . '/plain.xml', $config );
file_put_contents( $dir . '/state/key', 'TESTKEY' );
$fw = function( $serial, $host, $model, $version, $connected ) {
    return '<entry name="' . $serial . '"><serial>' . $serial . '</serial><connected>' . $connected . '</connected><hostname>' . $host . '</hostname><ip-address>192.0.2.1</ip-address>'
        . '<model>' . $model . '</model><sw-version>' . $version . '</sw-version></entry>';
};
// 409: connected, but not in the configuration that is loaded
$devices = '<devices>' . $fw( '001122334401', 'fw-1', 'PA-440', '11.1.4-h7', 'yes' ) . $fw( '001122334402', 'fw &amp; 2', 'PA-3220', '10.2.9', 'no' )
    . '<entry name="001122334403"><serial>001122334403</serial><connected>no</connected><hostname/></entry>' . $fw( '001122334409', 'fw-9', 'PA-440', '11.1.4', 'yes' ) . '</devices>';
file_put_contents( $dir . '/state/devices.xml', $devices );

$port = 41000 + getmypid() % 20000;
for( $try = 0; $try < 20 && !is_file( $dir . '/state/ready' ); $try++ )
{
    $port++;
    $proc = proc_open( array( PHP_BINARY, __DIR__ . '/pan_api_mock.php', (string)$port, $dir . '/state' ),
        array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', $dir . '/mock.log', 'w' ), 2 => array( 'file', $dir . '/mock.log', 'a' ) ), $pipes );
    for( $i = 0; $i < 100 && !is_file( $dir . '/state/ready' ) && proc_get_status( $proc )['running']; $i++ )
        usleep( 50000 );
}
file_put_contents( $dir . '/.panconfkeystore', '127.0.0.1%' . $port . ":TESTKEY\n" );
chmod( $dir . '/.panconfkeystore', 0600 );
$run = function( array $args ) use ( $repo, $dir ) {
    $cmd = 'cd ' . escapeshellarg( $dir ) . ' && HOME=' . escapeshellarg( $dir ) . ' ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' );
    foreach( $args as $a )
        $cmd .= ' ' . escapeshellarg( $a );
    exec( $cmd . ' 2>&1', $out, $rc );
    return array( $rc, implode( "\n", $out ) );
};
$facts = function( string $file ) {
    $d = new DOMDocument();
    if( !is_file( $file ) || !$d->load( $file ) )
        return null;
    $o = array();
    foreach( ( new DOMXPath( $d ) )->query( '/config/mgt-config/devices/entry' ) as $e )
        $o[$e->getAttribute( 'name' )] = $e->getAttribute( 'display-name' ) . '|' . $e->getAttribute( 'model' ) . '|' . $e->getAttribute( 'software-version' );
    return $o;
};
$api = 'in=api://127.0.0.1:' . $port;

list( $rc, $out ) = $run( array( 'type=upload', $api, 'out=upload.xml' ) );
eq( $rc, 0, 'type=upload in=api out=file: the run ends without an error' );
eq( $facts( $dir . '/upload.xml' ), array( '001122334401' => 'fw-1|PA-440|11.1.4-h7', '001122334402' => 'fw & 2|PA-3220|10.2.9', '001122334403' => '||' ),
    'type=upload: host name, model, version - also of a firewall that is not connected; nothing for one Panorama knows nothing of' );
eq( strpos( $out, '3 of 3 managed firewalls' ) !== FALSE, TRUE, 'type=upload says how many firewalls Panorama listed' );

list( $rc, $out ) = $run( array( 'type=address', $api, 'actions=display' ) );
eq( $rc, 0, 'another type with in=api: a connected firewall that is not in the configuration does not stop the run' );

list( $rc, $out ) = $run( array( 'type=device', 'in=upload.xml', 'out=again.xml', 'devicetype=manageddevice', 'actions=display' ) );
eq( strpos( $out, 'Hostname: fw-1' ) !== FALSE && strpos( $out, 'PAN-OS: 11.1.4-h7' ) !== FALSE && strpos( $out, 'Model: PA-3220' ) !== FALSE, TRUE, 'type=device of the file shows them' );
eq( $facts( $dir . '/again.xml' ), $facts( $dir . '/upload.xml' ), 'load and save keeps them' );
foreach( array( array( 'plain.xml', 'upload.xml' ), array( 'upload.xml', 'plain.xml' ) ) as $f )
{
    list( $rc, $out ) = $run( array( 'type=diff', 'file1=' . $f[0], 'file2=' . $f[1] ) );
    eq( strpos( $out, 'FinalResult:   PASS' ) !== FALSE, TRUE, 'type=diff ' . $f[0] . ' ' . $f[1] . ': no difference' );
}
list( $rc, $out ) = $run( array( 'type=config-anonymize', 'in=upload.xml', 'out=anon.xml' ) );
$anon = (string)@file_get_contents( $dir . '/anon.xml' );
eq( $anon !== '' && strpos( $anon, 'fw-1' ) === FALSE && strpos( $anon, '001122334401' ) === FALSE && strpos( $anon, 'model="PA-440"' ) !== FALSE, TRUE,
    'type=config-anonymize: host name and serial number replaced, the model kept' );

// Panorama refuses the list: saved without them
file_put_contents( $dir . '/state/devices.xml', '<nothing/>' );
list( $rc, $out ) = $run( array( 'type=upload', $api, 'out=without.xml' ) );
eq( $facts( $dir . '/without.xml' ), array( '001122334401' => '||', '001122334402' => '||', '001122334403' => '||' ), 'no list of Panorama: the configuration is saved without them' );
eq( strpos( $out, 'did not list its firewalls' ) !== FALSE, TRUE, 'no list of Panorama: a warning' );

echo $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
