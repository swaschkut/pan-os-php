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
 * config-viewer: the start script panosphp-viewer and the licence command line bin/license.php.
 * No Docker needed: a stand-in "docker" records the calls; "compose exec … web <command>" runs the command here,
 * with a data directory of the test. Checks the calls and the flow, NOT that a real Docker accepts them.
 *   php tests/test_config_viewer_start.php
 */
$here = dirname( __FILE__ );
$viewer = $here . '/../utils/develop/config-viewer';
foreach( array( 'pdo_sqlite', 'sodium' ) as $ext )
    if( !extension_loaded( $ext ) )
    {
        print "SKIPPED: PHP extension " . $ext . " missing\n";
        exit( 0 );
    }
require_once $here . '/../lib/misc-classes/PluginLicense.php';
require_once $here . '/../lib/misc-classes/PluginPackage.php';
require_once $here . '/plugin_license_helper.php';

$failed = array(); $checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
}

$tmp = sys_get_temp_dir() . '/viewer-start-test-' . getmypid();
$dir = $tmp . '/viewer';      // where the script is installed (like an unpacked bundle)
$bin = $tmp . '/bin';
$data = $tmp . '/data';
foreach( array( $dir, $bin, $data ) as $d )
    mkdir( $d, 0700, TRUE );
foreach( array( 'panosphp-viewer', 'docker-compose.yml', 'docker-compose.https.yml' ) as $f )
    copy( $viewer . '/' . $f, $dir . '/' . $f );
chmod( $dir . '/panosphp-viewer', 0755 );
register_shutdown_function( function() use ( $tmp ) { exec( 'rm -rf ' . escapeshellarg( $tmp ) ); } );

// the stand-in docker
file_put_contents( $bin . '/docker', '#!' . PHP_BINARY . "\n" . <<<'FAKE'
<?php
$a = array_slice( $argv, 1 );
file_put_contents( getenv( 'FAKE_LOG' ), json_encode( $a ) . "\n", FILE_APPEND );
if( $a[0] === 'version' ) exit( 0 );
if( $a[0] === 'compose' ) file_put_contents( getenv( 'FAKE_LOG' ) . '.hostdir', getenv( 'VIEWER_HOST_DIR' ) . "\n" );
if( $a[0] === 'compose' ) file_put_contents( getenv( 'FAKE_LOG' ) . '.https', json_encode( array( getenv( 'VIEWER_LOCAL_SITES' ), getenv( 'VIEWER_DEFAULT_SNI' ) ) ) . "\n" );
if( $a[0] === 'info' ) { if( getenv( 'FAKE_INFO' ) === FALSE ) exit( 1 ); echo getenv( 'FAKE_INFO' ), "\n"; exit( 0 ); }
// images: FAKE_IMAGES (JSON image => id); a pull gives an image a new id; "image rm" of an id in FAKE_INUSE fails
$imgFile = (string)getenv( 'FAKE_IMAGES' );
$imgs = $imgFile !== '' && is_file( $imgFile ) ? json_decode( file_get_contents( $imgFile ), TRUE ) : array();
$newId = function( $i ) { return 'sha256:' . hash( 'sha256', $i . microtime( TRUE ) . mt_rand() ); };
if( $a[0] === 'image' && ( $a[1] ?? '' ) === 'inspect' ) { $i = end( $a ); if( !isset( $imgs[$i] ) ) exit( 1 ); echo $imgs[$i], "\n"; exit( 0 ); }
if( $a[0] === 'image' && ( $a[1] ?? '' ) === 'rm' ) exit( in_array( $a[2], explode( ',', (string)getenv( 'FAKE_INUSE' ) ), TRUE ) ? 1 : 0 );
if( $a[0] === 'pull' ) { if( $imgFile !== '' && isset( $imgs[$a[1]] ) ) { $imgs[$a[1]] = $newId( $a[1] ); file_put_contents( $imgFile, json_encode( $imgs ) ); } exit( 0 ); }
if( $a[0] === 'compose' && in_array( 'pull', $a, TRUE ) && $imgFile !== '' )
{
    foreach( array_keys( $imgs ) as $i )
        if( strpos( $i, 'pan-os-php:' ) !== FALSE && strpos( $i, 'runs' ) === FALSE ) $imgs[$i] = $newId( $i );
    file_put_contents( $imgFile, json_encode( $imgs ) );
}
if( $a[0] === 'load' ) { stream_get_contents( STDIN ); echo "Loaded image\n"; exit( 0 ); }
if( $a[0] !== 'compose' ) exit( 1 );
if( ( $a[1] ?? '' ) === 'version' ) exit( 0 );
$i = 1;
while( isset( $a[$i] ) && $a[$i] === '-f' ) $i += 2;
$sub = $a[$i] ?? '';
if( $sub === 'logs' ) { echo "web-1  | config-viewer: web part on port 8080\n"; exit( 0 ); }
if( $sub === 'exec' )
{
    $env = array( 'PATH' => getenv( 'PATH' ), 'PANOSPHP_VIEWER_DATA' => getenv( 'FAKE_DATA' ), 'PANOSPHP_LICENSE_TEST_KEYS' => (string)getenv( 'PANOSPHP_LICENSE_TEST_KEYS' ),
        'PANOSPHP_VIEWER_PLUGINS' => getenv( 'FAKE_PLUGINS' ) );
    for( $j = $i + 1; $j < count( $a ); $j++ )
    {
        if( $a[$j] === '-T' ) continue;
        if( $a[$j] === '-u' ) { $j++; continue; }
        if( $a[$j] === '-w' ) { file_put_contents( getenv( 'FAKE_LOG' ) . '.workdir', $a[++$j] . "\n", FILE_APPEND ); continue; }
        if( $a[$j] === '-e' ) { $kv = explode( '=', $a[++$j], 2 ); $env[$kv[0]] = $kv[1]; continue; }
        if( $a[$j] === 'web' ) break;
        // the job runner: its environment as docker-compose.yml + .env give it (FAKE_JOBS_ENV)
        if( $a[$j] === 'jobs' ) { $env = json_decode( (string)getenv( 'FAKE_JOBS_ENV' ), TRUE ) + $env; break; }
    }
    $cmd = array_slice( $a, $j + 1 );
    if( $cmd[0] === 'php' ) $cmd[0] = PHP_BINARY;
    $p = proc_open( $cmd, array( 0 => STDIN, 1 => STDOUT, 2 => STDERR ), $pipes, getenv( 'FAKE_VIEWER' ), $env );
    exit( proc_close( $p ) );
}
exit( 0 );
FAKE
);
chmod( $bin . '/docker', 0755 );
// the stand-in "ip" (interface addresses for setup): two interfaces and the bridge of Docker
file_put_contents( $bin . '/ip', "#!/bin/sh\nprintf '%s\\n' '2: eth0    inet 10.1.2.3/24 brd 10.1.2.255 scope global eth0\\       valid_lft forever' "
    . "'3: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\\       valid_lft forever' '4: wlan0    inet 192.168.1.20/24 brd 192.168.1.255 scope global wlan0'\n" );
chmod( $bin . '/ip', 0755 );

$log = $tmp . '/calls.log';
$baseEnv = array( 'PATH' => $bin . ':' . getenv( 'PATH' ), 'HOME' => $tmp, 'FAKE_LOG' => $log, 'FAKE_DATA' => $data, 'FAKE_VIEWER' => realpath( $viewer ),
    'FAKE_PLUGINS' => $dir . '/plugins' );
function pv( array $args, array $env = array(), string $stdin = '' ): array
{
    global $dir, $baseEnv, $log;
    @unlink( $log );
    $p = proc_open( array_merge( array( $dir . '/panosphp-viewer' ), $args ), array( 0 => array( 'pipe', 'r' ), 1 => array( 'pipe', 'w' ), 2 => array( 'pipe', 'w' ) ), $pipes, $dir, $env + $baseEnv );
    fwrite( $pipes[0], $stdin );
    fclose( $pipes[0] );
    $out = stream_get_contents( $pipes[1] ) . stream_get_contents( $pipes[2] );
    $code = proc_close( $p );
    $calls = array_map( function( $l ) { return implode( ' ', json_decode( $l, TRUE ) ); }, file_exists( $log ) ? file( $log, FILE_IGNORE_NEW_LINES ) : array() );
    return array( $code, $out, $calls );
}
function env( string $k ): string
{
    global $dir;
    return preg_match( '/^' . $k . '="?([^"\n]*)"?$/m', (string)@file_get_contents( $dir . '/.env' ), $m ) ? $m[1] : '?';
}


// ---- start: first time, no terminal -> defaults (the .env of a bundle holds only the image)
file_put_contents( $dir . '/.env', "VIEWER_IMAGE=example/pan-os-php:bundle\n" );
list( $code, $out, $calls ) = pv( array( 'start' ) );
eq( array( $code, env( 'VIEWER_HTTPS' ), env( 'VIEWER_PORT' ), env( 'VIEWER_PLUGINS_DIR' ), env( 'VIEWER_IMAGE' ), is_dir( $dir . '/plugins' ) ),
    array( 0, 'no', '8080', $dir . '/plugins', 'example/pan-os-php:bundle', TRUE ), 'start (first time): settings written with defaults, image of the bundle kept, plug-in folder made' );
eq( decoct( fileperms( $dir . '/.env' ) & 0777 ), '600', 'start: .env only for this user' );
eq( in_array( 'compose -f docker-compose.yml up -d', $calls, TRUE ), TRUE, 'start: compose up with the main file only' );
eq( array_search( 'compose -f docker-compose.yml pull', $calls, TRUE ) < array_search( 'compose -f docker-compose.yml up -d', $calls, TRUE )
    && array_search( 'compose -f docker-compose.yml pull', $calls, TRUE ) !== FALSE, TRUE, 'start (first time): the current images are pulled first' );
list( , , $calls ) = pv( array( 'start' ) );
eq( preg_grep( '/ pull$/', $calls ), array(), 'start (later): no pull' );
$code = preg_match( '/\n\s+([A-HJ-NP-Z2-9]{4}(-[A-HJ-NP-Z2-9]{4}){3})\n/', $out, $m ) ? $m[1] : null;
eq( array( strpos( $out, 'config viewer: http://127.0.0.1:8080/' ) !== FALSE, $code !== null, trim( (string)@file_get_contents( $data . '/first-admin.code' ) ) === $code ),
    array( TRUE, TRUE, TRUE ), 'start (new installation): address and the one-time code for the first administrator' );
eq( array_unique( file( $log . '.workdir', FILE_IGNORE_NEW_LINES ) ), array( '/tools/pan-os-php/utils/develop/config-viewer' ), 'commands in the container run in the folder of the viewer' );
// the first setup: users on the command line until there is an administrator
list( $c, $out ) = pv( array( 'user', 'add', 'anna' ) );
eq( array( $c, (bool)preg_match( '/user anna created - password: [A-Za-z0-9]{20}/', $out ) ), array( 0, TRUE ), 'user add (setup): normal user' );
eq( pv( array( 'user', 'add', 'x;y' ) )[0] !== 0, TRUE, 'user add: name checked' );
// the administrator on the command line (without a browser)
list( $code2, $out ) = pv( array( 'user', 'add', 'admin', 'admin' ) );
$firstPw = preg_match( '/user admin created \(administrator\) - password: ([A-Za-z0-9]{20})/', $out, $m ) ? $m[1] : null;
eq( array( $code2, $firstPw !== null, file_exists( $data . '/first-admin.code' ) ), array( 0, TRUE, TRUE ), 'user add admin: administrator with a password shown once' );
list( , $out ) = pv( array( 'status' ) );
eq( strpos( $out, 'one-time code' ), FALSE, 'status: no one-time code once there is a user' );

// ---- setup with HTTPS from the environment, start uses both files
list( $code, $out ) = pv( array( 'setup' ), array( 'VIEWER_HTTPS' => 'yes', 'VIEWER_DOMAIN' => 'viewer.example.com' ) );
unlink( $dir . '/.env' );
list( $code, $out ) = pv( array( 'setup' ), array( 'VIEWER_HTTPS' => 'yes', 'VIEWER_DOMAIN' => 'viewer.example.com' ) );
eq( array( $code, env( 'VIEWER_HTTPS' ), env( 'VIEWER_DOMAIN' ), env( 'VIEWER_TLS' ) ), array( 0, 'yes', 'viewer.example.com', 'internal' ), 'setup: HTTPS, own certificate authority' );
eq( array( env( 'VIEWER_LOCAL_SITES' ), env( 'VIEWER_DEFAULT_SNI' ) ), array( 'localhost, 127.0.0.1, 10.1.2.3, 192.168.1.20', '10.1.2.3' ),
    'setup with HTTPS: also localhost, 127.0.0.1 and the interface addresses (not the bridge of Docker); a client without a server name gets the certificate of the first interface address' );
list( $code, $out ) = pv( array( 'status' ) );
eq( strpos( $out, 'HTTPS as well: localhost, 127.0.0.1, 10.1.2.3, 192.168.1.20' ) !== FALSE, TRUE, 'status: the other HTTPS addresses' );
list( $code ) = pv( array( 'setup' ), array( 'VIEWER_HTTPS' => 'yes', 'VIEWER_DOMAIN' => 'viewer.example.com', 'VIEWER_LOCAL_SITES' => '127.0.0.1,viewer.example.com, 127.0.0.1  localhost' ) );
eq( array( $code, env( 'VIEWER_LOCAL_SITES' ), env( 'VIEWER_DEFAULT_SNI' ) ), array( 0, '127.0.0.1, localhost', 'viewer.example.com' ),
    'setup: own list - the name itself and doubles left out; no interface address in it: a client without a server name gets the certificate of the name' );
list( $code, $out ) = pv( array( 'setup' ), array( 'VIEWER_HTTPS' => 'yes', 'VIEWER_DOMAIN' => 'viewer.example.com', 'VIEWER_LOCAL_SITES' => 'localhost, a;b' ) );
eq( array( $code !== 0, strpos( $out, 'is no host name / IP address' ) !== FALSE, env( 'VIEWER_LOCAL_SITES' ) ), array( TRUE, TRUE, '127.0.0.1, localhost' ), 'setup: a wrong address is refused, the settings stay' );
// written by hand: the name itself in the list (Caddy would stop), doubles, a default SNI that is none of them - compose
// gets a clean list, said once
$keep = (string)file_get_contents( $dir . '/.env' );
file_put_contents( $dir . '/.env', preg_replace( array( '/^VIEWER_LOCAL_SITES=.*$/m', '/^VIEWER_DEFAULT_SNI=.*$/m' ),
    array( 'VIEWER_LOCAL_SITES="viewer.example.com, localhost, 127.0.0.1, 127.0.0.1, 10.9.9.9"', 'VIEWER_DEFAULT_SNI=10.1.1.1' ), $keep ) );
@unlink( $log . '.https' );
list( $code, $out ) = pv( array( 'restart' ) );
$https = array_map( function( $l ) { return json_decode( $l, TRUE ); }, file( $log . '.https', FILE_IGNORE_NEW_LINES ) ?: array() );
eq( array( $code, array_unique( array_map( 'json_encode', $https ) ), substr_count( $out, 'used: "localhost, 127.0.0.1, 10.9.9.9"' ) ),
    array( 0, array( json_encode( array( 'localhost, 127.0.0.1, 10.9.9.9', 'viewer.example.com' ) ) ), 1 ),
    'restart: VIEWER_LOCAL_SITES of .env without the name and doubles, a default SNI that is none of them -> the name; said once' );
file_put_contents( $dir . '/.env', $keep );
$caddy = (string)file_get_contents( $viewer . '/docker/Caddyfile' );
$https = (string)file_get_contents( $viewer . '/docker-compose.https.yml' );
eq( array( (bool)preg_match( '/default_sni \{\$VIEWER_DEFAULT_SNI:127\.0\.0\.1\}/', $caddy ), (bool)preg_match( '/\{\$VIEWER_LOCAL_SITES:127\.0\.0\.1\} \{\s*tls internal\s*import viewer/', $caddy ),
        (bool)preg_match( '/\{\$VIEWER_DOMAIN:localhost\} \{\s*tls \{\$VIEWER_TLS:internal\}\s*import viewer/', $caddy ),
        strpos( $https, 'VIEWER_LOCAL_SITES: "${VIEWER_LOCAL_SITES:-127.0.0.1}"' ) !== FALSE, strpos( $https, 'VIEWER_DEFAULT_SNI: "${VIEWER_DEFAULT_SNI:-127.0.0.1}"' ) !== FALSE ),
    array( TRUE, TRUE, TRUE, TRUE, TRUE ), 'Caddyfile: the name with its certificate, the other addresses with the CA of the viewer, default_sni; compose hands both over (never empty)' );
list( $code, $out, $calls ) = pv( array( 'restart' ) );
eq( array( in_array( 'compose -f docker-compose.yml -f docker-compose.https.yml down', $calls, TRUE ), in_array( 'compose -f docker-compose.yml -f docker-compose.https.yml up -d', $calls, TRUE ),
    strpos( $out, 'https://viewer.example.com/' ) !== FALSE ), array( TRUE, TRUE, TRUE ), 'restart with HTTPS: both compose files, https address' );
list( $code, $out ) = pv( array( 'setup' ), array( 'VIEWER_HTTPS' => 'yes', 'VIEWER_DOMAIN' => 'v.example.com', 'VIEWER_TLS' => '/certs/cert.pem /certs/key.pem', 'VIEWER_CERTS' => $tmp . '/nocerts' ) );
eq( array( $code !== 0, strpos( $out, 'no cert.pem / key.pem' ) !== FALSE, env( 'VIEWER_DOMAIN' ) ), array( TRUE, TRUE, 'viewer.example.com' ), 'setup: own certificate without files is refused, settings stay' );
unlink( $dir . '/.env' );
pv( array( 'setup' ) );
// limits of a run: kept when setup runs again, checked
file_put_contents( $dir . '/.env', "VIEWER_RUN_MEMORY=6g\n", FILE_APPEND );
list( $code ) = pv( array( 'setup' ) );
eq( array( $code, env( 'VIEWER_RUN_MEMORY' ), strpos( (string)file_get_contents( $dir . '/.env' ), '# VIEWER_RUN_CPUS=' ) !== FALSE ), array( 0, '6g', TRUE ),
    'setup: VIEWER_RUN_MEMORY kept, the other limits as comments' );
list( $code, $out ) = pv( array( 'setup' ), array( 'VIEWER_RUN_MEMORY' => 'lots' ) );
eq( array( $code !== 0, strpos( $out, 'VIEWER_RUN_MEMORY: not a valid value' ) !== FALSE, env( 'VIEWER_RUN_MEMORY' ) ), array( TRUE, TRUE, '6g' ), 'setup: a wrong limit is refused, the settings stay' );
// a comment after the value, as people write it: compose drops it, the script too
file_put_contents( $dir . '/.env', preg_replace( '/^VIEWER_RUN_MEMORY=.*$/m', 'VIEWER_RUN_MEMORY=6g      # Speicher pro Lauf', file_get_contents( $dir . '/.env' ) ) );
list( $code ) = pv( array( 'setup' ) );
eq( array( $code, env( 'VIEWER_RUN_MEMORY' ) ), array( 0, '6g' ), 'setup: VIEWER_RUN_MEMORY=6g with a comment after it is read as 6g' );
$limits = function( array $jobsEnv ) { return pv( array( 'status' ), array( 'FAKE_JOBS_ENV' => json_encode( $jobsEnv ) ) )[1]; };
eq( strpos( $limits( array( 'PANOSPHP_VIEWER_CONTAINER_MEMORY' => '6g', 'PANOSPHP_VIEWER_CONTAINER_CPUS' => '2', 'PANOSPHP_VIEWER_JOB_TIMEOUT' => '7200' ) ),
    'limits per run: memory 6g, CPUs 2, time 7200s' ) !== FALSE, TRUE, 'status: the limits per run the job runner has' );
$out = $limits( array() );
eq( array( strpos( $out, 'docker-compose.yml here is older' ) !== FALSE, strpos( $out, 'run the installer again' ) !== FALSE ), array( TRUE, TRUE ),
    'status: an old docker-compose.yml without the limits is named' );
$out = $limits( array( 'PANOSPHP_VIEWER_CONTAINER_MEMORY' => '2g', 'PANOSPHP_VIEWER_CONTAINER_CPUS' => '2', 'PANOSPHP_VIEWER_JOB_TIMEOUT' => '3600' ) );
eq( strpos( $out, '.env says VIEWER_RUN_MEMORY=6g - not in use yet' ) !== FALSE, TRUE, 'status: .env differs from what runs - restart' );
// runs at the same time: VIEWER_RUN_PARALLEL (not VIEWER_RUN_CPUS, which is per run)
eq( array( strpos( $out, 'runs at the same time: 2 (default) - docker-compose.yml here is older than VIEWER_RUN_PARALLEL' ) !== FALSE ), array( TRUE ),
    'status: a docker-compose.yml without VIEWER_RUN_PARALLEL is named' );
file_put_contents( $dir . '/.env', "VIEWER_RUN_PARALLEL=4\n", FILE_APPEND );
list( $code ) = pv( array( 'setup' ) );
eq( array( $code, env( 'VIEWER_RUN_PARALLEL' ) ), array( 0, '4' ), 'setup: VIEWER_RUN_PARALLEL kept' );
$out = $limits( array( 'PANOSPHP_VIEWER_CONTAINER_MEMORY' => '6g', 'PANOSPHP_VIEWER_CONTAINER_CPUS' => '2', 'PANOSPHP_VIEWER_JOB_TIMEOUT' => '3600', 'PANOSPHP_VIEWER_JOBS' => '4' ) );
eq( strpos( $out, 'runs at the same time: 4   (.env: VIEWER_RUN_PARALLEL)' ) !== FALSE, TRUE, 'status: the runs at the same time the job runner has' );
$out = $limits( array( 'PANOSPHP_VIEWER_CONTAINER_MEMORY' => '6g', 'PANOSPHP_VIEWER_CONTAINER_CPUS' => '2', 'PANOSPHP_VIEWER_JOB_TIMEOUT' => '3600', 'PANOSPHP_VIEWER_JOBS' => '2' ) );
eq( strpos( $out, '.env says VIEWER_RUN_PARALLEL=4 - not in use yet' ) !== FALSE, TRUE, 'status: VIEWER_RUN_PARALLEL of .env not in use yet - restart' );
// what the runs at the same time need against what Docker has (CPUs, memory of Docker / its VM)
$cap = function( array $jobsEnv, string $info ) { return pv( array( 'status' ), array( 'FAKE_JOBS_ENV' => json_encode( $jobsEnv ), 'FAKE_INFO' => $info ) )[1]; };
$out = $cap( array( 'PANOSPHP_VIEWER_CONTAINER_MEMORY' => '6g', 'PANOSPHP_VIEWER_CONTAINER_CPUS' => '2', 'PANOSPHP_VIEWER_JOB_TIMEOUT' => '3600', 'PANOSPHP_VIEWER_JOBS' => '4' ), '6 17179869184' );
eq( array( strpos( $out, 'Docker has: 6 CPUs, 16 GB memory; the runs at the same time may use: 8 CPUs, 24 GB' ) !== FALSE, strpos( $out, 'more CPUs than Docker has' ) !== FALSE,
        strpos( $out, 'more memory than Docker has' ) !== FALSE ), array( TRUE, TRUE, TRUE ), 'status: 4 runs x 2 CPUs / 6g on 6 CPUs / 16 GB - both named' );
$out = $cap( array( 'PANOSPHP_VIEWER_CONTAINER_MEMORY' => '2g', 'PANOSPHP_VIEWER_CONTAINER_CPUS' => '1.5', 'PANOSPHP_VIEWER_JOB_TIMEOUT' => '3600', 'PANOSPHP_VIEWER_JOBS' => '4' ), '16 34359738368' );
eq( array( strpos( $out, 'may use: 6 CPUs, 8 GB' ) !== FALSE, strpos( $out, 'more CPUs' ), strpos( $out, 'more memory' ) ), array( TRUE, FALSE, FALSE ), 'status: enough for the runs - no warning (CPUs with a fraction)' );
file_put_contents( $dir . '/.env', "VIEWER_WEB_WORKERS=16\n", FILE_APPEND );
list( $code ) = pv( array( 'setup' ) );
list( $code2, $out2 ) = pv( array( 'setup' ), array( 'VIEWER_WEB_WORKERS' => '100' ) );
eq( array( $code, env( 'VIEWER_WEB_WORKERS' ), $code2 !== 0, strpos( $out2, 'VIEWER_WEB_WORKERS: not a valid value' ) !== FALSE,
        strpos( (string)file_get_contents( dirname( __DIR__ ) . '/utils/develop/config-viewer/docker-compose.yml' ), 'PHP_CLI_SERVER_WORKERS: "${VIEWER_WEB_WORKERS:-8}"' ) !== FALSE ),
    array( 0, '16', TRUE, TRUE, TRUE ), 'VIEWER_WEB_WORKERS: kept by setup, checked (1-64), the web part gets it (default 8)' );
file_put_contents( $dir . '/.env', "VIEWER_UPDATE_CHECK=no\n", FILE_APPEND );
list( $code ) = pv( array( 'setup' ) );
list( $code2, $out2 ) = pv( array( 'setup' ), array( 'VIEWER_UPDATE_CHECK' => 'maybe' ) );
eq( array( $code, env( 'VIEWER_UPDATE_CHECK' ), $code2 !== 0, strpos( $out2, 'VIEWER_UPDATE_CHECK: not a valid value' ) !== FALSE,
        strpos( (string)file_get_contents( dirname( __DIR__ ) . '/utils/develop/config-viewer/docker-compose.yml' ), 'PANOSPHP_VIEWER_UPDATE_CHECK: "${VIEWER_UPDATE_CHECK:-yes}"' ) !== FALSE ),
    array( 0, 'no', TRUE, TRUE, TRUE ), 'VIEWER_UPDATE_CHECK: kept by setup, yes / no, the web part gets it (default yes)' );
foreach( array( '0', '17', 'many' ) as $bad )
{
    list( $code, $out ) = pv( array( 'setup' ), array( 'VIEWER_RUN_PARALLEL' => $bad ) );
    eq( array( $code !== 0, strpos( $out, 'VIEWER_RUN_PARALLEL: not a valid value' ) !== FALSE, env( 'VIEWER_RUN_PARALLEL' ) ), array( TRUE, TRUE, '4' ), 'setup: VIEWER_RUN_PARALLEL=' . $bad . ' refused' );
}
// the compose file hands it to the job runner
eq( strpos( (string)file_get_contents( dirname( __DIR__ ) . '/utils/develop/config-viewer/docker-compose.yml' ), 'PANOSPHP_VIEWER_JOBS: "${VIEWER_RUN_PARALLEL:-2}"' ) !== FALSE, TRUE,
    'docker-compose.yml: VIEWER_RUN_PARALLEL -> PANOSPHP_VIEWER_JOBS of the job runner' );

// ---- after the setup: no changes on the command line (users, passwords, projects, tokens: in the browser)
list( $code, $out, $calls ) = pv( array( 'password', 'admin' ) );
eq( array( $code !== 0, strpos( $out, 'not on the command line' ) !== FALSE, strpos( implode( "\n", $calls ), 'VIEWER_PASSWORD=' ) ), array( TRUE, TRUE, FALSE ),
    'password: not on the command line, nothing sent to the container' );
list( $code, $out ) = pv( array( 'user', 'add', 'eve', 'admin' ) );
eq( array( $code !== 0, strpos( $out, 'refused: this viewer has an administrator' ) !== FALSE, strpos( $out, 'password:' ) ), array( TRUE, TRUE, FALSE ),
    'user add after the setup: refused by the viewer, no password shown' );
foreach( array( array( 'user', 'delete', 'anna' ), array( 'project', 'add', 'anna', 'FW1' ), array( 'token', 'anna', 'FW1', 'read', '5' ), array( 'token', 'delete', 'anna', 'FW1', 'x' ) ) as $a )
    eq( array( pv( $a )[0] !== 0, strpos( pv( $a )[1], 'not on the command line' ) !== FALSE ), array( TRUE, TRUE ), implode( ' ', array_slice( $a, 0, 2 ) ) . ': not on the command line' );
putenv( 'PANOSPHP_VIEWER_DATA=' . $data );
require_once $viewer . '/lib/ViewerApp.php';
$app = new ViewerApp( $data );
$ok = function( $u, $p ) use ( $app ) { try { $app->login( $u, $p, '127.0.0.1' ); return TRUE; } catch( Exception $e ) { return FALSE; } };
eq( array( $ok( 'admin', $firstPw ), $app->userByName( 'eve' ) ), array( TRUE, null ), 'nothing changed: the password of the administrator works, no new administrator' );
// looking works: users, projects, tokens (made in the browser - here directly)
$anna = $app->userByName( 'anna' );
$p = $app->projectCreate( $anna, 'FW1' );
$app->tokenCreate( $anna, $p['pid'], 'browser token', 'read', 5 );
eq( (bool)preg_match( '/admin \(admin\)\s+anna/', pv( array( 'user', 'list' ) )[1] ), TRUE, 'user list' );
eq( trim( pv( array( 'projects', 'anna' ) )[1] ), $p['pid'] . '  owner  FW1', 'projects of a user' );
eq( strpos( pv( array( 'token', 'list', 'anna', 'FW1' ) )[1], 'browser token' ) !== FALSE, TRUE, 'token list' );
eq( count( $app->cliNotices( $app->userByName( 'admin' ) ) ) > 0, TRUE, 'the refused tries are shown to the administrator' );

// ---- plug-in and licence
$k = testLicenceKeys();
$baseEnv['PANOSPHP_LICENSE_TEST_KEYS'] = testTrustedJson( $k );
$pkgDir = $tmp . '/pkg';
mkdir( $pkgDir );
$rel = testPack( $pkgDir, 'demo', '1.0', 'demo-feature', array( 'plugin.php' => "<?php return array( 'api' => 1, 'name' => 'demo', 'title' => 'Demo', 'version' => '1.0', 'feature' => 'demo-feature' );" ) );
file_put_contents( $pkgDir . '/wrong.ppp', "not a package\n" );
eq( pv( array( 'plugin', $pkgDir . '/wrong.ppp' ) )[0] !== 0, TRUE, 'plugin: a file that is no package is refused' );
list( $code, $out ) = pv( array( 'plugin', $pkgDir . '/demo.ppp' ) );
eq( array( $code, is_file( $dir . '/plugins/demo.ppp' ) ), array( 0, TRUE ), 'plugin: package copied into plugins/' );
eq( trim( pv( array( 'plugin' ) )[1] ), 'demo.ppp', 'plugin: list' );
list( $code, $out ) = pv( array( 'license' ) );
eq( array( $code, strpos( $out, 'no licence installed' ) !== FALSE, strpos( $out, 'not licensed: no licence installed' ) !== FALSE ), array( 0, TRUE, TRUE ), 'license: none, the package is locked' );
file_put_contents( $tmp . '/acme.lic', testLicence( $k, array( 'id' => 'L-START', 'customer' => 'ACME AG', 'features' => array( 'demo-feature' ), 'keys' => array( $rel['kid'] => $rel['key'] ) ) ) );
list( $code, $out ) = pv( array( 'license', $tmp . '/acme.lic' ) );
eq( array( $code, strpos( $out, 'licence installed' ) !== FALSE, strpos( $out, 'licence L-START for ACME AG' ) !== FALSE, (bool)preg_match( '/plug-in demo +1\.0 +demo-feature +on/', $out ) ),
    array( 0, TRUE, TRUE, TRUE ), 'license: installed from the file, the package is on' );
file_put_contents( $tmp . '/bad.lic', "no licence\n" );
list( $code, $out ) = pv( array( 'license', $tmp . '/bad.lic' ) );
eq( array( $code !== 0, strpos( $out, 'no licence block found' ) !== FALSE ), array( TRUE, TRUE ), 'license: a wrong file is refused with the reason' );
eq( pv( array( 'license', $tmp . '/missing.lic' ) )[0] !== 0, TRUE, 'license: missing file' );

// ---- status, logs, stop, update
list( $code, $out, $calls ) = pv( array( 'status' ) );
eq( array( $code, in_array( 'compose -f docker-compose.yml ps', $calls, TRUE ), strpos( $out, 'licence L-START for ACME AG' ) !== FALSE ), array( 0, TRUE, TRUE ), 'status: containers, address, licence' );
list( , , $calls ) = pv( array( 'logs', 'jobs' ) );
eq( in_array( 'compose -f docker-compose.yml logs --tail 200 jobs', $calls, TRUE ), TRUE, 'logs of one part' );
list( , $out, $calls ) = pv( array( 'stop' ) );
eq( array( in_array( 'compose -f docker-compose.yml down', $calls, TRUE ), preg_grep( '/down -v/', $calls ) ), array( TRUE, array() ), 'stop: down, never down -v' );
list( , , $calls ) = pv( array( 'update' ) );
eq( array( in_array( 'compose -f docker-compose.yml pull', $calls, TRUE ), in_array( 'compose -f docker-compose.yml up -d', $calls, TRUE ) ), array( TRUE, TRUE ), 'update without images.tar.gz: pull, up' );
file_put_contents( $dir . '/images.tar.gz', gzencode( 'images' ) );
list( , , $calls ) = pv( array( 'update' ) );
eq( array( in_array( 'load', $calls, TRUE ), preg_grep( '/ pull$/', $calls ) ), array( TRUE, array() ), 'update with images.tar.gz (air gap): load, no pull' );
// update: an image the update replaced is removed - by its old id, only images of this installation; one still in use
// stays; VIEWER_KEEP_OLD_IMAGES=yes keeps them all
@unlink( $dir . '/images.tar.gz' );
$imgFile = $tmp . '/images.json';
$viewerImage = env( 'VIEWER_IMAGE' );
$setImages = function() use ( $imgFile, $viewerImage ) {
    $ids = array( $viewerImage => 'sha256:' . str_repeat( 'a', 64 ), 'example/pan-os-php-runs:beta' => 'sha256:' . str_repeat( 'b', 64 ),
        'example/pan-os-php-runs:main' => 'sha256:' . str_repeat( 'c', 64 ), 'other/thing:1' => 'sha256:' . str_repeat( 'd', 64 ) );
    file_put_contents( $imgFile, json_encode( $ids ) );
    return $ids;
};
$ids = $setImages();
list( $code, $out, $calls ) = pv( array( 'update' ), array( 'FAKE_IMAGES' => $imgFile, 'FAKE_INUSE' => $ids['example/pan-os-php-runs:main'],
    'VIEWER_RUN_IMAGES' => 'beta=example/pan-os-php-runs:beta,main=example/pan-os-php-runs:main' ) );
$rm = array_values( preg_grep( '/^image rm /', $calls ) );
eq( array( $code, $rm, strpos( $out, 'removed the old image of ' . $viewerImage ) !== FALSE, strpos( $out, 'removed the old image of example/pan-os-php-runs:beta' ) !== FALSE,
        strpos( $out, 'old image of example/pan-os-php-runs:main is still in use' ) !== FALSE ),
    array( 0, array( 'image rm ' . $ids[$viewerImage], 'image rm ' . $ids['example/pan-os-php-runs:beta'], 'image rm ' . $ids['example/pan-os-php-runs:main'] ), TRUE, TRUE, TRUE ),
    'update: the images it replaced are removed by their old id (viewer, images of runs); one in use stays; no other image, no prune' );
$setImages();
list( $code, $out, $calls ) = pv( array( 'update' ), array( 'FAKE_IMAGES' => $imgFile, 'VIEWER_KEEP_OLD_IMAGES' => 'yes' ) );
eq( array( $code, preg_grep( '/^image rm /', $calls ), preg_grep( '/prune/', $calls ) ), array( 0, array(), array() ), 'update with VIEWER_KEEP_OLD_IMAGES=yes: nothing removed' );
// update from the browser: the job runner pulled the image of the viewer already and names the one before
// (VIEWER_UPDATE_OLD) - that one is removed; compose gets the folder of the installation (VIEWER_HOST_DIR)
$ids = $setImages();
$before = 'sha256:' . str_repeat( 'e', 64 );
list( $code, $out, $calls ) = pv( array( 'update' ), array( 'FAKE_IMAGES' => $imgFile, 'VIEWER_UPDATE_OLD' => $viewerImage . ' ' . $before ) );
eq( array( $code, in_array( 'image rm ' . $before, $calls, TRUE ), trim( (string)file_get_contents( $log . '.hostdir' ) ) ),
    array( 0, TRUE, $dir ), 'update from the browser: the image of the viewer before the pull of the job runner is removed; compose knows the folder of the installation' );
eq( strpos( (string)file_get_contents( $viewer . '/docker-compose.yml' ), 'PANOSPHP_VIEWER_HOST_DIR: "${VIEWER_HOST_DIR:-}"' ) !== FALSE, TRUE, 'docker-compose.yml: the job runner gets the folder of the installation' );

eq( pv( array( 'start' ), array( 'PATH' => '/usr/bin:/bin', 'DOCKER' => '/nonexistent/docker' ) )[0] !== 0, TRUE, 'no Docker: a clear error' );
// bash 3.2 (macOS) stops on an empty array with set -u ("out[@]: unbound variable"); the tests run with a newer bash -
// so: no array in the scripts except the list of compose files (never empty)
$arr = array();
foreach( array( 'panosphp-viewer', 'install-viewer.sh', 'airgap/install.sh' ) as $f )
    foreach( file( $viewer . '/' . $f ) as $i => $l )
        if( preg_match( '/\[[@*]\]|=\(\s*\)|\+=\(/', $l ) && strpos( $l, 'files' ) === FALSE )
            $arr[] = $f . ':' . ( $i + 1 );
eq( $arr, array(), 'scripts for macOS too (bash 3.2): no array that can be empty' );
// the scripts of the computer start the bash of the PATH (macOS: a newer one of Homebrew, when there is one)
$sb = array();
foreach( array( 'panosphp-viewer', 'install-viewer.sh', 'airgap/install.sh', 'airgap/make-bundle.sh', 'examples/viewer-playbook-run.sh' ) as $f )
    $sb[$f] = trim( (string)fgets( fopen( $viewer . '/' . $f, 'r' ) ) );
eq( array_unique( array_values( $sb ) ), array( '#!/usr/bin/env bash' ), 'scripts of the computer: #!/usr/bin/env bash' );

// ---- install-viewer.sh: one file for a computer with internet (downloads from a file:// address here)
function inst( string $cwd, array $args, array $env = array() ): array
{
    global $viewer, $baseEnv, $log;
    @unlink( $log );
    $p = proc_open( array_merge( array( 'bash', realpath( $viewer ) . '/install-viewer.sh' ), $args ), array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'pipe', 'w' ), 2 => array( 'pipe', 'w' ) ),
        $pipes, $cwd, $env + array( 'PANOSPHP_VIEWER_BASE_URL' => 'file://' . realpath( $viewer ) ) + $baseEnv );
    $out = stream_get_contents( $pipes[1] ) . stream_get_contents( $pipes[2] );
    $code = proc_close( $p );
    $calls = array_map( function( $l ) { return implode( ' ', json_decode( $l, TRUE ) ); }, file_exists( $log ) ? file( $log, FILE_IGNORE_NEW_LINES ) : array() );
    return array( $code, $out, $calls );
}
$site = $tmp . '/site';
mkdir( $site );
list( $code, $out, $calls ) = inst( $site, array() );
$inst = $site . '/panosphp-viewer';
eq( array( $code, is_executable( $inst . '/panosphp-viewer' ), is_file( $inst . '/docker-compose.yml' ), is_file( $inst . '/docker-compose.https.yml' ), is_file( $inst . '/docker/Caddyfile' ), is_dir( $inst . '/plugins' ) ),
    array( 0, TRUE, TRUE, TRUE, TRUE, TRUE ), 'install-viewer: folder with script, compose files, Caddyfile, plugins/' );
$envText = (string)file_get_contents( $inst . '/.env' );
eq( array( strpos( $envText, 'VIEWER_IMAGE=swaschkut/pan-os-php:alpha' ) !== FALSE, strpos( $envText, 'VIEWER_PORT=8080' ) !== FALSE, decoct( fileperms( $inst . '/.env' ) & 0777 ) ),
    array( TRUE, TRUE, '600' ), 'install-viewer: settings of the first start, image of the channel' );
eq( array( in_array( 'compose -f docker-compose.yml pull', $calls, TRUE ), in_array( 'compose -f docker-compose.yml up -d', $calls, TRUE ) ), array( TRUE, TRUE ), 'install-viewer: pulls the images and starts' );
file_put_contents( $inst . '/plugins/x.ppp', 'keep' );
list( $code, $out, $calls ) = inst( $site, array() );
eq( array( $code, (string)file_get_contents( $inst . '/.env' ) === $envText, is_file( $inst . '/plugins/x.ppp' ), in_array( 'compose -f docker-compose.yml pull', $calls, TRUE ) ),
    array( 0, TRUE, TRUE, TRUE ), 'install-viewer again (update): settings and plug-ins stay, images pulled' );
list( $code, $out ) = inst( $site, array( 'other' ), array( 'PANOSPHP_CHANNEL' => 'main' ) );
eq( array( $code, strpos( (string)@file_get_contents( $site . '/other/.env' ), 'VIEWER_IMAGE=swaschkut/pan-os-php:latest' ) !== FALSE ), array( 0, TRUE ), 'install-viewer: channel main uses the image latest, own folder' );
$before = md5_file( $inst . '/panosphp-viewer' );
list( $code, $out ) = inst( $site, array(), array( 'PANOSPHP_VIEWER_BASE_URL' => 'file:///nonexistent' ) );
eq( array( $code !== 0, strpos( $out, 'download failed' ) !== FALSE, md5_file( $inst . '/panosphp-viewer' ) === $before ), array( TRUE, TRUE, TRUE ), 'install-viewer: a failed download changes nothing' );
eq( inst( $site, array(), array( 'PANOSPHP_CHANNEL' => 'x' ) )[0] !== 0, TRUE, 'install-viewer: unknown channel refused' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $m )
    print " - " . $m . "\n";
exit( count( $failed ) ? 1 : 0 );
