<?php
/**
 * Copyright (c) 2024, Sven Waschkut - pan-os-php@waschkut.net
 *
 * The firewalls of an SCM tenant in the XML file of an export: host name, model and PAN-OS version (attributes
 * display-name, model, software-version of device/on-prem/entry). Synthetic data.
 *
 *   php tests/test_scm_firewalls.php
 */
$repo = dirname( __DIR__ );
set_include_path( $repo . PATH_SEPARATOR . get_include_path() );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';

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
$dir = sys_get_temp_dir() . '/pan-os-php-scm-firewalls-' . getmypid();
mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );

$folder = function( $name, $parent, $type = 'container', array $more = array() ) {
    return array( 'id' => 'id-' . $name, 'name' => $name, 'parent' => $parent, 'type' => $type ) + $more;
};
/** an export; $devices: the entries of 03_devices.json, null: the file is not there */
$export = function( string $name, array $folders, ?array $devices ) use ( $dir ) {
    mkdir( "$dir/$name/config", 0700, TRUE );
    file_put_contents( "$dir/$name/manifest.json", json_encode( array( 'tsg_id' => '1234567890' ) ) );
    file_put_contents( "$dir/$name/config/01_folders.json", json_encode( array( 'data' => $folders ) ) );
    file_put_contents( "$dir/$name/config/02_snippets.json", json_encode( array( 'data' => array() ) ) );
    if( $devices !== null )
        file_put_contents( "$dir/$name/config/03_devices.json", json_encode( array( 'data' => $devices ) ) );
};
$run = function( string $arguments ) use ( $repo, $dir ) {
    $out = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $arguments . ' 2>&1 < /dev/null', $out );
    return implode( "\n", $out );
};
/** serial => array( display-name, model, software-version ) of a file */
$firewalls = function( string $file ) use ( $dir ) {
    $d = new DOMDocument();
    $d->load( "$dir/$file" );
    $r = array();
    foreach( ( new DOMXPath( $d ) )->query( '//on-prem/entry[not(ancestor::readonly)]' ) as $e )
        $r[$e->getAttribute( 'name' )] = array( $e->getAttribute( 'display-name' ), $e->getAttribute( 'model' ), $e->getAttribute( 'software-version' ) );
    ksort( $r, SORT_STRING );
    return $r;
};

$folders = array( $folder( 'All', '' ), $folder( 'ngfw-shared', 'All' ),
    $folder( '001122334401', 'ngfw-shared', 'on-prem', array( 'display_name' => 'fw-1', 'model' => 'PA-440', 'serial_number' => '001122334401' ) ),
    $folder( '001122334402', 'ngfw-shared', 'on-prem', array( 'serial_number' => '001122334402' ) ),
    $folder( '001122334403', 'ngfw-shared', 'on-prem', array( 'display_name' => 'fw-3', 'model' => 'PA-440' ) ) );
$export( 'full', $folders, array(
    array( 'serial_number' => '001122334401', 'name' => '001122334401', 'display_name' => 'fw-1-list', 'model' => 'PA-440', 'software_version' => '11.1.4-h7' ),
    // no name, only a serial number; the folder list says neither host name nor model
    array( 'serial_number' => '001122334402', 'display_name' => 'fw-2', 'model' => 'PA-1410', 'software_version' => '12.1.2' ),
    // never connected: no version
    array( 'serial_number' => '001122334403', 'name' => '001122334403', 'software_version' => null ),
    // in no folder / no serial number / no entry
    array( 'serial_number' => '001122334499', 'software_version' => '10.2.0' ), array( 'model' => 'PA-220' ), 'x' ) );
$log = $run( 'type=scm-export-xml in=scm-export://full out=full.xml' );
$want = array( '001122334401' => array( 'fw-1', 'PA-440', '11.1.4-h7' ), '001122334402' => array( 'fw-2', 'PA-1410', '12.1.2' ), '001122334403' => array( 'fw-3', 'PA-440', '' ) );
eq( $firewalls( 'full.xml' ), $want, 'host name, model and version of a firewall; what the export does not say is left out' );
eq( preg_match( '/^(PHP )?(Warning|Notice|Deprecated|Fatal error)|ERROR/m', $log ), 0, 'an entry without a serial number is no problem' );
$run( 'type=scm-export-xml in=full.xml out=again.xml' );
$run( 'type=device in=full.xml devicetype=container actions=display out=saved.xml' );
foreach( array( 'again.xml', 'saved.xml' ) as $f )
    if( is_file( "$dir/$f" ) )
        eq( $firewalls( $f ), $want, 'kept when the file is written again (' . $f . ')' );
$export( 'none', $folders, null );
$run( 'type=scm-export-xml in=scm-export://none out=none.xml' );
eq( $firewalls( 'none.xml' ), array( '001122334401' => array( 'fw-1', 'PA-440', '' ), '001122334402' => array( '', '', '' ), '001122334403' => array( 'fw-3', 'PA-440', '' ) ), 'an export without the device list: the model of the folder list' );

// ---- the attributes are no change of the configuration
$load = function( $file ) use ( $dir ) { $d = new DOMDocument(); $d->load( "$dir/$file" ); return $d; };
file_put_contents( "$dir/plain.xml", preg_replace( '/ (model|software-version)="[^"]*"/', '', (string)file_get_contents( "$dir/full.xml" ) ) );
$g = new SCMChangeGenerator();
$g->run( $load( 'plain.xml' ), $load( 'full.xml' ) );
eq( array( array_sum( $g->result()['summary'] ), $g->result()['warnings'] ), array( 0, array() ), 'no change request for the attributes' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed > 0 ? 1 : 0 );
