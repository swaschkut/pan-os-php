<?php
/**
 * Copyright (c) 2024, Sven Waschkut - pan-os-php@waschkut.net
 *
 * type=appid-toolbox comes from the plug-in appid (PH::appidToolboxLoad): not there, from a folder, from a licensed
 * package - with a stand-in of the plug-in. And the timezone of the system, which the toolbox set before for every run.
 *
 *   php tests/test_appid_plugin.php
 */
$repo = dirname( __DIR__ );
chdir( $repo );
require_once 'lib/misc-classes/PluginLicense.php';
require_once 'lib/misc-classes/PluginPackage.php';
require_once 'tests/plugin_license_helper.php';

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
$dir = sys_get_temp_dir() . '/pan-os-php-appid-plugin-' . getmypid();
mkdir( $dir . '/appid/lib', 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$run = function( array $command, array $env ) use ( $repo ) {
    $p = proc_open( array_merge( array( PHP_BINARY ), $command ), array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'pipe', 'w' ), 2 => array( 'redirect', 1 ) ), $pipes, $repo,
        array( 'PATH' => (string)getenv( 'PATH' ) ) + $env );
    $out = (string)stream_get_contents( $pipes[1] );
    return array( proc_close( $p ), $out );
};
$type = function( array $env ) use ( $run ) { return $run( array( 'utils/pan-os-php.php', 'type=appid-toolbox', 'phase=p1-marker' ), $env ); };

$stub = '<?php class APPIDTOOLBOX extends UTIL { public function utilStart() { print "STUB " . __FILE__ . "\n"; } public function endOfScript() {} }';
file_put_contents( $dir . '/appid/lib/APPIDTOOLBOX.php', $stub );
$needs = 'type=appid-toolbox needs the plug-in appid';

$r = $type( array() );
eq( array( $r[0] !== 0, strpos( $r[1], $needs ) !== FALSE ), array( TRUE, TRUE ), 'without the plug-in: says what is missing' );
$r = $type( array( 'PANOSPHP_APPID' => $dir . '/nothing' ) );
eq( array( $r[0] !== 0, strpos( $r[1], $needs ) !== FALSE ), array( TRUE, TRUE ), 'a folder that does not hold it' );
$r = $type( array( 'PANOSPHP_APPID' => 'ppp://appid' ) );
eq( array( $r[0] !== 0, strpos( $r[1], $needs ) !== FALSE ), array( TRUE, TRUE ), 'ppp://appid without a mounted package' );
$r = $type( array( 'PANOSPHP_APPID' => $dir . '/appid/' ) );
eq( array( $r[0], strpos( $r[1], 'STUB ' . $dir . '/appid/lib/APPIDTOOLBOX.php' ) !== FALSE ), array( 0, TRUE ), 'from the folder of the plug-in' );

$keys = testLicenceKeys();
$pack = testPack( $dir, 'appid', '0.1', 'appid', array( 'lib/APPIDTOOLBOX.php' => $stub ) );
$licence = testLicence( $keys, array( 'features' => array( 'appid' ), 'keys' => array( $pack['kid'] => $pack['key'] ) ) );
$env = array( 'PANOSPHP_LICENSE_TEST_KEYS' => testTrustedJson( $keys ), 'PANOSPHP_PLUGIN_PACKAGES' => $dir . '/appid.ppp' );
$r = $type( $env + array( 'PANOSPHP_LICENSE' => $licence ) );
eq( array( $r[0], strpos( $r[1], 'STUB ppp://appid/lib/APPIDTOOLBOX.php' ) !== FALSE ), array( 0, TRUE ), 'from the licensed package, nothing else to set' );
$r = $type( $env );
eq( array( $r[0] !== 0, strpos( $r[1], 'not licensed' ) !== FALSE, strpos( $r[1], $needs ) !== FALSE ), array( TRUE, TRUE, TRUE ), 'the package without a licence' );

// ---- the timezone: set when UTIL is loaded, not known: GMT
$got = array();
foreach( array( 'Europe/Berlin', 'America/New_York', 'UTC', 'Etc/GMT-14' ) as $tz )
    $got[$tz] = trim( $run( array( '-r', 'require "lib/pan_php_framework.php"; require "utils/lib/UTIL.php"; echo date_default_timezone_get();' ), array( 'TZ' => $tz ) )[1] );
eq( array( $got['Europe/Berlin'], $got['America/New_York'], $got['UTC'], $got['Etc/GMT-14'] ), array( 'Europe/Berlin', 'America/New_York', 'UTC', 'GMT' ), 'the timezone of the system' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed > 0 ? 1 : 0 );
