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
 * config-viewer: version and update from the browser (lib/ViewerAppUpdate.php, docker/update.sh, bin/jobs.php).
 * No Docker and no internet: a stand-in "docker" records the calls and keeps images in a file; a stand-in registry
 * (PHP built-in server on 127.0.0.1) answers like Docker Hub (token, manifest list, manifest, config blob).
 * Checks the flow and the calls - NOT that a real Docker / registry accepts them.
 *   php tests/test_config_viewer_update.php
 */
$repo = dirname( __FILE__, 2 );
$viewer = $repo . '/utils/develop/config-viewer';
foreach( array( 'pdo_sqlite', 'curl' ) as $ext )
    if( !extension_loaded( $ext ) )
    {
        print "SKIPPED: PHP extension " . $ext . " missing\n";
        exit( 0 );
    }
require_once $viewer . '/lib/ViewerApp.php';
require_once $viewer . '/lib/ViewerContainer.php';

$failed = array(); $checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
}
function freePort(): int
{
    $s = stream_socket_server( 'tcp://127.0.0.1:0' );
    $p = (int)substr( strrchr( stream_socket_get_name( $s, FALSE ), ':' ), 1 );
    fclose( $s );
    return $p;
}
$tmp = sys_get_temp_dir() . '/viewer-update-test-' . getmypid();
$data = $tmp . '/data'; $bin = $tmp . '/bin'; $reg = $tmp . '/registry'; $inst = $tmp . '/install';
foreach( array( $data, $bin, $reg, $inst ) as $d )
    mkdir( $d, 0700, TRUE );
$procs = array();
register_shutdown_function( function() use ( $tmp, &$procs ) {
    foreach( $procs as $p )
        if( is_resource( $p ) ) { proc_terminate( $p ); proc_close( $p ); }
    exec( 'rm -rf ' . escapeshellarg( $tmp ) );
} );
$null = array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) );

// ---- 1. image references
$ref = function( $i ) { try { return ViewerApp::registryRef( $i ); } catch( Exception $e ) { return 'error'; } };
eq( array( $ref( 'swaschkut/pan-os-php:alpha' ), $ref( 'ubuntu' ), $ref( 'docker.io/swaschkut/pan-os-php' ), $ref( 'registry.example.com:5000/team/pan-os-php:beta' ),
        $ref( 'localhost/x:1' ), $ref( 'swaschkut/pan-os-php@sha256:' . str_repeat( 'a', 64 ) ), $ref( 'a b' ) ),
    array( array( 'registry-1.docker.io', 'swaschkut/pan-os-php', 'alpha' ), array( 'registry-1.docker.io', 'library/ubuntu', 'latest' ),
        array( 'registry-1.docker.io', 'swaschkut/pan-os-php', 'latest' ), array( 'registry.example.com:5000', 'team/pan-os-php', 'beta' ),
        array( 'localhost', 'x', '1' ), 'error', 'error' ),
    'image references: Docker Hub (library/ for official images), own registry with port, tag default latest; pinned by digest / not a reference: refused' );

// ---- 2. the stand-in registry: anonymous token (Bearer), a list of platforms, the manifest of the platform, the config
$arch = array( 'x86_64' => 'amd64', 'aarch64' => 'arm64', 'arm64' => 'arm64' )[strtolower( php_uname( 'm' ) )] ?? 'amd64';
file_put_contents( $reg . '/router.php', <<<'REG'
<?php
$dir = __DIR__;
$path = parse_url( $_SERVER['REQUEST_URI'], PHP_URL_PATH );
file_put_contents( $dir . '/requests.log', $_SERVER['REQUEST_METHOD'] . ' ' . $_SERVER['REQUEST_URI'] . ' ' . ( $_SERVER['HTTP_AUTHORIZATION'] ?? '-' ) . "\n", FILE_APPEND );
$built = trim( (string)file_get_contents( $dir . '/built' ) );
$arch = trim( (string)file_get_contents( $dir . '/arch' ) );
if( $path === '/token' )
{
    header( 'Content-Type: application/json' );
    echo json_encode( array( 'token' => ( $_GET['scope'] ?? '' ) === 'repository:swaschkut/pan-os-php:pull' && ( $_GET['service'] ?? '' ) === 'test.registry' ? 'tok-1' : 'wrong' ) );
    return TRUE;
}
if( ( $_SERVER['HTTP_AUTHORIZATION'] ?? '' ) !== 'Bearer tok-1' )
{
    http_response_code( 401 );
    header( 'WWW-Authenticate: Bearer realm="http://' . $_SERVER['HTTP_HOST'] . '/token",service="test.registry",scope="repository:swaschkut/pan-os-php:pull"' );
    return TRUE;
}
$config = json_encode( array( 'created' => $built, 'architecture' => $arch ) );
$manifest = json_encode( array( 'schemaVersion' => 2, 'mediaType' => 'application/vnd.oci.image.manifest.v1+json', 'config' => array( 'digest' => 'sha256:' . hash( 'sha256', $config ) ) ) );
$index = json_encode( array( 'schemaVersion' => 2, 'mediaType' => 'application/vnd.oci.image.index.v1+json', 'manifests' => array(
    array( 'digest' => 'sha256:' . str_repeat( '0', 64 ), 'platform' => array( 'os' => 'linux', 'architecture' => 'other' ) ),
    array( 'digest' => 'sha256:' . hash( 'sha256', $manifest ), 'platform' => array( 'os' => 'linux', 'architecture' => $arch ) ) ) ) );
if( $path === '/v2/swaschkut/pan-os-php/manifests/alpha' ) $body = $index;
elseif( $path === '/v2/swaschkut/pan-os-php/manifests/sha256:' . hash( 'sha256', $manifest ) ) $body = $manifest;
elseif( $path === '/v2/swaschkut/pan-os-php/blobs/sha256:' . hash( 'sha256', $config ) ) $body = $config;
else { http_response_code( 404 ); return TRUE; }
header( 'Docker-Content-Digest: sha256:' . hash( 'sha256', $body ) );
echo $body;
return TRUE;
REG
);
file_put_contents( $reg . '/built', '2026-11-28T10:00:00Z' );
file_put_contents( $reg . '/arch', $arch );
$regPort = freePort();
$procs[] = proc_open( array( PHP_BINARY, '-S', '127.0.0.1:' . $regPort, $reg . '/router.php' ), $null, $pipes, $reg );
$regUrl = 'http://127.0.0.1:' . $regPort;
for( $i = 0; $i < 50 && @file_get_contents( $regUrl . '/token' ) === FALSE; $i++ )
    usleep( 100000 );
putenv( 'PANOSPHP_VIEWER_UPDATE_REGISTRY=' . $regUrl );
$remoteDigest = function() use ( $regUrl ) {
    $ctx = stream_context_create( array( 'http' => array( 'header' => 'Authorization: Bearer tok-1' ) ) );
    $body = file_get_contents( $regUrl . '/v2/swaschkut/pan-os-php/manifests/alpha', FALSE, $ctx );
    return 'sha256:' . hash( 'sha256', $body );
};
$r = ViewerApp::registryLatest( 'swaschkut/pan-os-php:alpha' );
eq( $r, array( 'digest' => $remoteDigest(), 'created' => '2026-11-28T10:00:00Z' ), 'registry: the digest of the tag (manifest list) and when the image of this platform was built' );
$log = file( $reg . '/requests.log', FILE_IGNORE_NEW_LINES );
eq( array( count( preg_grep( '/^GET \/token\?service=test\.registry&scope=repository%3Aswaschkut%2Fpan-os-php%3Apull -$/', $log ) ), count( preg_grep( '/^(PUT|POST|DELETE|PATCH)/', $log ) ) ),
    array( 1, 0 ), 'registry: one anonymous token for pulls, only reads' );
$e = null;
try { ViewerApp::registryLatest( 'swaschkut/pan-os-php:nope' ); } catch( Exception $x ) { $e = $x->getMessage(); }
eq( $e, 'the registry does not have swaschkut/pan-os-php:nope', 'registry: an unknown tag' );
putenv( 'PANOSPHP_VIEWER_UPDATE_REGISTRY=http://127.0.0.1:' . freePort() );
$e = null;
try { ViewerApp::registryLatest( 'swaschkut/pan-os-php:alpha' ); } catch( Exception $x ) { $e = $x->getMessage(); }
eq( strpos( (string)$e, 'registry not reachable' ) === 0 && strpos( (string)$e, 'air-gap' ) !== FALSE, TRUE, 'registry not reachable (no internet): a clear error' );
putenv( 'PANOSPHP_VIEWER_UPDATE_REGISTRY=' . $regUrl );

// ---- 3. the stand-in docker: images in a file (id, built, digests); a pull gives the image of the registry
file_put_contents( $bin . '/docker', '#!' . PHP_BINARY . "\n" . <<<'FAKE'
<?php
$a = array_slice( $argv, 1 );
$dir = __DIR__;
file_put_contents( $dir . '/calls.log', json_encode( $a ) . "\n", FILE_APPEND | LOCK_EX );
$imgs = json_decode( (string)@file_get_contents( $dir . '/images.json' ), TRUE ) ?: array();
if( $a[0] === 'version' || $a[0] === 'ps' || $a[0] === 'rm' || $a[0] === 'compose' ) exit( 0 );
if( $a[0] === 'image' && $a[1] === 'inspect' )
{
    $i = end( $a );
    if( !isset( $imgs[$i] ) ) exit( 1 );
    $f = $a[array_search( '--format', $a ) + 1];
    echo strpos( $f, '|' ) !== FALSE ? $imgs[$i]['id'] . '|' . $imgs[$i]['created'] . '|' . json_encode( $imgs[$i]['digests'] ) : $imgs[$i]['id'], "\n";
    exit( 0 );
}
if( $a[0] === 'inspect' ) { echo is_file( $dir . '/helper-running' ) ? "true\n" : "false\n"; exit( 0 ); }
if( $a[0] === 'pull' )
{
    echo "alpha: Pulling from swaschkut/pan-os-php\r12%\r100%\nStatus: Downloaded newer image\n";
    if( is_file( $dir . '/pull-fails' ) ) exit( 1 );
    $next = json_decode( (string)@file_get_contents( $dir . '/next.json' ), TRUE );
    if( $next ) { $imgs[$a[1]] = $next; file_put_contents( $dir . '/images.json', json_encode( $imgs ) ); }
    exit( 0 );
}
if( $a[0] === 'run' )
{
    // the helper: writes its result into the folder mounted at /update (unless the test lets it "run")
    foreach( $a as $i => $o )
        if( $o === '--mount' && preg_match( '#src=([^,]+),dst=/update#', $a[$i + 1], $m ) && !is_file( $dir . '/helper-running' ) )
        {
            file_put_contents( $m[1] . '/update.log', "helper output\n", FILE_APPEND );
            file_put_contents( $m[1] . '/exit', trim( (string)@file_get_contents( $dir . '/helper-exit' ) ?: '0' ) . "\n" );
        }
    exit( is_file( $dir . '/run-fails' ) ? 125 : 0 );
}
exit( 1 );
FAKE
);
chmod( $bin . '/docker', 0755 );
$oldImg = array( 'id' => 'sha256:' . str_repeat( 'a', 64 ), 'created' => '2026-11-01T08:00:00Z', 'digests' => array( 'swaschkut/pan-os-php@sha256:' . str_repeat( '1', 64 ) ) );
file_put_contents( $bin . '/images.json', json_encode( array( 'swaschkut/pan-os-php:alpha' => $oldImg ) ) );
file_put_contents( $bin . '/next.json', json_encode( array( 'id' => 'sha256:' . str_repeat( 'b', 64 ), 'created' => '2026-11-28T10:00:00Z',
    'digests' => array( 'swaschkut/pan-os-php@' . $remoteDigest() ) ) ) );
$env = array( 'PATH' => $bin . ':' . getenv( 'PATH' ), 'PANOSPHP_VIEWER_DATA' => $data, 'PANOSPHP_VIEWER_CONTAINER' => 'docker',
    'PANOSPHP_VIEWER_CONTAINER_IMAGE' => 'swaschkut/pan-os-php:alpha', 'PANOSPHP_VIEWER_CONTAINER_DATA' => $data, 'PANOSPHP_VIEWER_IMAGE' => 'swaschkut/pan-os-php:alpha' );
foreach( $env as $k => $v )
    putenv( $k . '=' . $v );
$app = new ViewerApp( $data );
$container = ViewerContainer::fromEnv( $data );

// the helper container: image of the viewer, root, socket, the folder of the installation at its path, update/ of the data
$cmd = $container->updateCommand( '/home/sven/panosphp-viewer', 'swaschkut/pan-os-php:alpha ' . $oldImg['id'], 'panosphp-viewer-update' );
$opt = function( $name ) use ( $cmd ) { $o = array(); foreach( $cmd as $i => $x ) if( $x === $name ) $o[] = $cmd[$i + 1]; return $o; };
eq( array( array_slice( $cmd, 0, 4 ), $opt( '--user' ), $opt( '--mount' ), $opt( '--workdir' ), $opt( '--label' ), array_slice( $cmd, -2 ), $opt( '--network' ) ),
    array( array( 'docker', 'run', '--detach', '--rm' ), array( '0:0' ),
        array( 'type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock', 'type=bind,src=/home/sven/panosphp-viewer,dst=/home/sven/panosphp-viewer', 'type=bind,src=' . $data . '/update,dst=/update' ),
        array( '/home/sven/panosphp-viewer' ), array( 'panosphp-viewer-update=1' ), array( 'swaschkut/pan-os-php:alpha', '/tools/pan-os-php/utils/develop/config-viewer/docker/update.sh' ), array( 'bridge' ) ),
    'helper container: the new image of the viewer runs docker/update.sh as root with the socket, in the folder of the installation (same path), update/ of the data; not with the label of the runs (cleanup)' );
$e = null;
try { $container->updateCommand( '/home/x/../etc', '', 'h' ); } catch( Exception $x ) { $e = 'refused'; }
eq( $e, 'refused', 'helper container: the folder of the installation is checked' );
eq( in_array( 'VIEWER_UPDATE_OLD=swaschkut/pan-os-php:alpha ' . $oldImg['id'], $opt( '--env' ), TRUE ), TRUE, 'helper container: the image before the pull is named (the update removes it)' );

// ---- 4. what the users see: version, image, newer one in the registry
$app->runnerUpdateLocal( $container );
$u = $app->updateInfo( FALSE );
eq( array( $u['version'] === PH::frameworkVersion(), $u['image'], $u['check']['state'], $u['check']['remote']['created'] ?? null, isset( $u['update'] ) ),
    array( TRUE, array( 'name' => 'swaschkut/pan-os-php:alpha', 'id' => str_repeat( 'a', 12 ), 'created' => '2026-11-01T08:00:00Z' ), 'new', '2026-11-28T10:00:00Z', FALSE ),
    'a user: version, image, "a new version is available" (built), the automatic check ran; nothing of the update' );
$n = count( file( $reg . '/requests.log' ) );
$app->updateInfo( FALSE );
eq( count( file( $reg . '/requests.log' ) ), $n, 'the automatic check: not again within 6 hours' );
$u = $app->updateInfo( TRUE );
eq( array( $u['update']['possible'], strpos( (string)$u['update']['why'], './panosphp-viewer' ) !== FALSE ), array( FALSE, TRUE ),
    'administrator: no update from the browser without the folder of the installation (not started with ./panosphp-viewer)' );
putenv( 'PANOSPHP_VIEWER_HOST_DIR=' . $inst );
$app->runnerUpdateLocal( $container );
eq( $app->updateInfo( TRUE )['update']['possible'], TRUE, 'administrator: update possible (Docker, job runner reported, folder of the installation known)' );
// ---- 4b. offline mode (no internet): no registry, no update; the internet refused for runs, firewalls not
$boss = array( 'id' => 1, 'name' => 'boss', 'is_admin' => 1 );
$app->networkSet( array( 'enabled' => TRUE, 'allow' => array( '*' ), 'deny' => array() ) );
$app->offlineSet( $boss, TRUE );
$n = count( file( $reg . '/requests.log' ) );
$tried = json_decode( (string)file_get_contents( $data . '/update/check.json' ), TRUE )['tried'] ?? null;
$app->updateCheck( TRUE );
$u = $app->updateInfo( TRUE );
eq( array( count( file( $reg . '/requests.log' ) ), $u['check']['state'], $u['offline']['on'], $u['offline']['by'], $u['update']['possible'], strpos( (string)$u['update']['why'], 'offline mode' ) === 0,
        json_decode( (string)file_get_contents( $data . '/update/check.json' ), TRUE )['tried'] ?? null ),
    array( $n, 'offline', TRUE, 'boss', FALSE, TRUE, $tried ), 'offline mode: "Check now" does not ask the registry, no update from the browser, everybody sees it' );
$e = null;
try { $app->updateRequest( $boss, FALSE ); } catch( ViewerException $x ) { $e = $x->getCode(); }
eq( $e, 409, 'offline mode: an update request is refused' );
eq( array( $app->networkRefusal( 'scm', '1234567890' ), $app->networkRefusal( 'egressip', 'x' ), $app->networkRefusal( 'panos', 'threatvault.paloaltonetworks.com' ),
        $app->networkRefusal( 'panos', 'support.paloaltonetworks.com', $boss ), $app->networkRefusal( 'panos', ViewerApp::MAXMIND_HOST ),
        $app->networkRefusal( 'panos', '10.1.1.1' ), $app->networkRefusal( 'panos', 'fw1.example.com', $boss ), $app->networkRefusal( 'panos', '203.0.113.7' ) ),
    array( ViewerApp::OFFLINE_WHY, ViewerApp::OFFLINE_WHY, ViewerApp::OFFLINE_WHY, ViewerApp::OFFLINE_WHY, ViewerApp::OFFLINE_WHY, null, null, null ),
    'offline mode: SCM / TSG, egress IP, PANW (Threat Vault, support portal), MaxMind refused; firewalls / Panoramas (IP or name) as before' );
$app->offlineSet( $boss, FALSE );
eq( array( $app->offlineOn(), $app->networkRefusal( 'scm', '1234567890' ), $app->networkRefusal( 'panos', 'threatvault.paloaltonetworks.com' ) ), array( FALSE, null, null ),
    'offline mode off: the lists decide again' );
putenv( 'PANOSPHP_VIEWER_OFFLINE=yes' );
$e = null;
try { $app->offlineSet( $boss, FALSE ); } catch( ViewerException $x ) { $e = $x->getCode(); }
eq( array( $app->offlineGet()['on'], $app->offlineGet()['fixed'], $e, $app->updateInfo( FALSE )['check']['state'] ), array( TRUE, TRUE, 409, 'offline' ),
    'VIEWER_OFFLINE=yes: always offline, the button can not turn it off' );
putenv( 'PANOSPHP_VIEWER_OFFLINE' );
// own build: no digest - can not be compared
file_put_contents( $bin . '/images.json', json_encode( array( 'swaschkut/pan-os-php:alpha' => array( 'digests' => array() ) + $oldImg ) ) );
$app->runnerUpdateLocal( $container );
$u = $app->updateInfo( FALSE );
eq( array( $u['check']['state'], strpos( (string)$u['check']['error'], 'own build' ) !== FALSE ), array( 'unknown', TRUE ), 'an image built here (no digest): "not known", with the reason' );
file_put_contents( $bin . '/images.json', json_encode( array( 'swaschkut/pan-os-php:alpha' => $oldImg ) ) );
$app->runnerUpdateLocal( $container );

// ---- 5. the update by the job runner: request -> wait for the runs -> pull -> helper -> result
$admin = array( 'name' => 'boss', 'is_admin' => 1 );
$proc = null;
$app->updateRequest( $admin, FALSE );
$e = null;
try { $app->updateRequest( $admin, FALSE ); } catch( ViewerException $x ) { $e = $x->getCode(); }
eq( array( $app->updateInfo( TRUE )['update']['state']['state'], $e ), array( 'requested', 409 ), 'update requested; a second request is refused' );
eq( array( $app->runnerUpdate( $container, 2, $proc ), $app->runnerUpdate( $container, 2, $proc ), $app->updateInfo( TRUE )['update']['state']['state'], $app->updateInfo( TRUE )['update']['state']['runs'] ),
    array( 'hold', 'hold', 'waiting', 2 ), 'job runner: two runs run - no new runs, waiting for them' );
@unlink( $bin . '/calls.log' );
eq( $app->runnerUpdate( $container, 0, $proc ), 'hold', 'job runner: no runs any more - the image of the viewer is pulled' );
for( $i = 0; $i < 50 && ( $st = $app->runnerUpdate( $container, 0, $proc ) ) === 'hold' && ( $app->updateInfo( TRUE )['update']['state']['state'] ?? '' ) === 'pulling'; $i++ )
    usleep( 100000 );
$calls = array_map( function( $l ) { return json_decode( $l, TRUE ); }, file( $bin . '/calls.log', FILE_IGNORE_NEW_LINES ) );
$run = array_values( array_filter( $calls, function( $c ) { return $c[0] === 'run'; } ) );
eq( array( count( array_filter( $calls, function( $c ) { return $c === array( 'pull', 'swaschkut/pan-os-php:alpha' ); } ) ), count( $run ),
        in_array( 'VIEWER_UPDATE_OLD=swaschkut/pan-os-php:alpha ' . $oldImg['id'], $run[0] ?? array(), TRUE ), in_array( 'VIEWER_HOST_DIR=' . $inst, $run[0] ?? array(), TRUE ) ),
    array( 1, 1, TRUE, TRUE ), 'job runner: docker pull of the viewer, then the helper from the new image with the old id and the folder of the installation' );
eq( array( $app->runnerUpdate( $container, 0, $proc ), $app->updateInfo( TRUE )['update']['state']['state'], $app->updateInfo( TRUE )['update']['state']['message'] ),
    array( '', 'done', 'updated' ), 'job runner: the helper wrote exit code 0 - done; runs again' );
$log = $app->updateInfo( TRUE )['update']['log'];
eq( array( strpos( $log, 'update requested by boss' ) !== FALSE, strpos( $log, 'Status: Downloaded newer image' ) !== FALSE, strpos( $log, "\r" ), strpos( $log, '12%' ), strpos( $log, 'helper output' ) !== FALSE ),
    array( TRUE, TRUE, FALSE, FALSE, TRUE ), 'log of the update: request, pull (without progress lines), helper' );
$u = $app->updateInfo( FALSE );
eq( array( $u['image']['id'], $u['check']['state'] ), array( str_repeat( 'b', 12 ), 'current' ), 'after the update: the new image, current' );
$audit = $app->auditList( array( 'name' => 'boss', 'is_admin' => 1 ) + $admin, null, array() );
$a0 = array_values( array_filter( $audit, function( $a ) { return $a['method'] === 'UPDATE' && $a['route'] === 'update'; } ) );
eq( array( count( $a0 ), $a0[0]['user'] ?? null, $a0[0]['status'] ?? null ), array( 1, 'boss', 200 ), 'audit log: the end of the update, with who started it' );

// the viewer restarts while the helper runs: a new job runner (no pull process) waits for the result of the helper
file_put_contents( $bin . '/next.json', json_encode( array( 'id' => 'sha256:' . str_repeat( 'c', 64 ) ) + $oldImg ) );
touch( $bin . '/helper-running' );
$app->updateRequest( $admin, TRUE );
eq( array( $app->runnerUpdate( $container, 1, $proc ), $app->runnerUpdate( $container, 0, $proc ) ), array( 'stop-runs', 'hold' ), 'update "stop the runs": the job runner stops them, then pulls' );
for( $i = 0; $i < 50 && $app->updateInfo( TRUE )['update']['state']['state'] === 'pulling'; $i++ ) { $app->runnerUpdate( $container, 0, $proc ); usleep( 100000 ); }
$proc = null;
$app2 = new ViewerApp( $data );
eq( array( $app2->runnerUpdate( $container, 0, $proc ), $app2->updateInfo( TRUE )['update']['state']['state'] ), array( 'hold', 'updating' ), 'a job runner started again during the update: waits for the helper' );
unlink( $bin . '/helper-running' );
file_put_contents( $data . '/update/exit', "1\n" );
eq( array( $app2->runnerUpdate( $container, 0, $proc ), $app2->updateInfo( TRUE )['update']['state']['state'], strpos( $app2->updateInfo( TRUE )['update']['state']['message'], 'exit code 1' ) !== FALSE ),
    array( '', 'failed', TRUE ), 'the helper ended with an error: failed, with its exit code' );
// the helper is gone without a result
$app->updateRequest( $admin, FALSE );
touch( $bin . '/helper-running' );
$app->runnerUpdate( $container, 0, $proc );
for( $i = 0; $i < 50 && $app->updateInfo( TRUE )['update']['state']['state'] === 'pulling'; $i++ ) { $app->runnerUpdate( $container, 0, $proc ); usleep( 100000 ); }
unlink( $bin . '/helper-running' );
$s = json_decode( file_get_contents( $data . '/update/state.json' ), TRUE );
$s['helper_at'] = time() - 60;
file_put_contents( $data . '/update/state.json', json_encode( $s ) );
eq( array( $app->runnerUpdate( $container, 0, $proc ), strpos( $app->updateInfo( TRUE )['update']['state']['message'], 'without a result' ) !== FALSE ), array( '', TRUE ),
    'the helper container is gone without a result: failed' );
// the download fails
touch( $bin . '/pull-fails' );
$app->updateRequest( $admin, FALSE );
$app->runnerUpdate( $container, 0, $proc );
for( $i = 0; $i < 50 && $app->updateInfo( TRUE )['update']['state']['state'] === 'pulling'; $i++ ) { $app->runnerUpdate( $container, 0, $proc ); usleep( 100000 ); }
eq( strpos( (string)$app->updateInfo( TRUE )['update']['state']['message'], 'could not be downloaded' ) !== FALSE, TRUE, 'docker pull fails (no internet): failed, the viewer keeps running' );
unlink( $bin . '/pull-fails' );
// no Docker job runner
$app->updateRequest( $admin, FALSE );
eq( array( $app->runnerUpdate( null, 0, $proc ), $app->updateInfo( TRUE )['update']['state']['state'] ), array( '', 'failed' ), 'a request without a container runtime: failed, nothing started' );

// ---- 6. the API: version for everybody, check / update only for an administrator
putenv( 'PANOSPHP_VIEWER_HOST_DIR' );
$app->runnerUpdateLocal( $container );
foreach( array( array( 'alice', '' ), array( 'boss', 'admin' ) ) as $u )
{
    $p = proc_open( array_merge( array( PHP_BINARY, $viewer . '/bin/user.php', 'add', $u[0] ), $u[1] !== '' ? array( 'admin' ) : array() ), $null, $pipes, null, $env + array( 'VIEWER_PASSWORD' => $u[0] . '-secret-1' ) );
    proc_close( $p );
}
$port = freePort();
$procs[] = proc_open( array( PHP_BINARY, '-S', '127.0.0.1:' . $port, '-t', $viewer ), $null, $pipes, $viewer, $env + array( 'PANOSPHP_VIEWER_UPDATE_REGISTRY' => $regUrl, 'PANOSPHP_VIEWER_ALLOW_HTTP' => '1' ) );
$base = 'http://127.0.0.1:' . $port . '/api.php/';
for( $i = 0; $i < 50 && @file_get_contents( 'http://127.0.0.1:' . $port . '/index.html' ) === FALSE; $i++ )
    usleep( 100000 );
function call( array &$s, string $method, string $path, $body = null ): array
{
    global $base;
    $h = array( 'Content-Type: application/json' );
    if( isset( $s['cookie'] ) ) $h[] = 'Cookie: ' . $s['cookie'];
    if( isset( $s['csrf'] ) && $method !== 'GET' ) $h[] = 'X-CSRF-Token: ' . $s['csrf'];
    $raw = @file_get_contents( $base . $path, FALSE, stream_context_create( array( 'http' => array( 'method' => $method, 'header' => implode( "\r\n", $h ),
        'content' => $body !== null ? json_encode( $body ) : '', 'ignore_errors' => TRUE ) ) ) );
    $code = (int)substr( $http_response_header[0] ?? 'HTTP/1.1 0', 9, 3 );
    foreach( $http_response_header ?? array() as $l )
        if( preg_match( '/^Set-Cookie:\s*([^;]+)/i', $l, $m ) ) $s['cookie'] = $m[1];
    return array( $code, json_decode( (string)$raw, TRUE ) );
}
$alice = array(); $boss = array();
$alice['csrf'] = call( $alice, 'POST', 'login', array( 'user' => 'alice', 'password' => 'alice-secret-1' ) )[1]['csrf'] ?? null;
$boss['csrf'] = call( $boss, 'POST', 'login', array( 'user' => 'boss', 'password' => 'boss-secret-1' ) )[1]['csrf'] ?? null;
list( $c, $r ) = call( $alice, 'GET', 'update' );
eq( array( $c, $r['version'] ?? null, $r['image']['name'] ?? null, isset( $r['update'] ), isset( $r['check']['state'] ) ), array( 200, PH::frameworkVersion(), 'swaschkut/pan-os-php:alpha', FALSE, TRUE ),
    'GET update (user): version, image, check - nothing of the update' );
// a user: "Check now" too - at most every 5 minutes (an administrator: any time); the update only with the permission
$ck = json_decode( (string)file_get_contents( $data . '/update/check.json' ), TRUE );
$ck['tried'] = time() - 400;
file_put_contents( $data . '/update/check.json', json_encode( $ck ) );
$n0 = count( file( $reg . '/requests.log' ) );
$s1 = call( $alice, 'POST', 'update/check' );
$n1 = count( file( $reg . '/requests.log' ) );
$s2 = call( $alice, 'POST', 'update/check' );
$n2 = count( file( $reg . '/requests.log' ) );
eq( array( $s1[0], $s1[1]['check']['state'] ?? null, isset( $s1[1]['update'] ), $n1 > $n0, $s2[0], $n2 === $n1, call( $alice, 'POST', 'update', array() )[0] ),
    array( 200, 'new', FALSE, TRUE, 200, TRUE, 404 ), 'a user: check now (not again within 5 minutes - no request to the registry), no update without the permission' );
list( $c, $r ) = call( $boss, 'POST', 'update/check' );
eq( array( $c, $r['check']['state'] ?? null, isset( $r['update'] ) ), array( 200, 'new', TRUE ), 'administrator: check now' );
list( $c, $r ) = call( $boss, 'POST', 'update', array( 'force' => FALSE ) );
eq( array( $c, strpos( (string)( $r['error'] ?? '' ), './panosphp-viewer' ) !== FALSE ), array( 409, TRUE ), 'administrator: update not possible here (no folder of the installation) - refused with the reason' );
putenv( 'PANOSPHP_VIEWER_HOST_DIR=' . $inst );
$app->runnerUpdateLocal( $container );
list( $c, $r ) = call( $boss, 'POST', 'update', array( 'force' => TRUE ) );
eq( array( $c, $r['update']['state']['state'] ?? null, $r['update']['state']['force'] ?? null ), array( 202, 'requested', TRUE ), 'administrator: update requested (202)' );
$audit = $app->auditList( array( 'name' => 'boss', 'is_admin' => 1 ), null, array() );
eq( count( array_filter( $audit, function( $a ) { return $a['method'] === 'POST' && $a['route'] === '/update' && $a['user'] === 'boss' && (int)$a['status'] === 202; } ) ), 1, 'audit log: who requested the update' );
@unlink( $data . '/update/request.json' );
// the administrator allows a user the update (Account, Users): the user sees its state and starts it
$pu = call( $boss, 'PUT', 'users/alice', array( 'update' => TRUE ) );
$ua = call( $alice, 'GET', 'update' );
$ur = call( $alice, 'POST', 'update', array() );
$audit = $app->auditList( array( 'name' => 'boss', 'is_admin' => 1 ), null, array() );
eq( array( $pu[0], $pu[1]['update'] ?? null, isset( $ua[1]['update']['state'] ), $ur[0], $ur[1]['update']['state']['by'] ?? null,
        count( array_filter( $audit, function( $a ) { return $a['route'] === '/update' && $a['user'] === 'alice' && (int)$a['status'] === 202; } ) ) ),
    array( 200, TRUE, TRUE, 202, 'alice', 1 ), 'a user with the permission "update": sees the state, starts the update (in the audit log with the name)' );
call( $boss, 'PUT', 'users/alice', array( 'update' => FALSE ) );
eq( array( call( $alice, 'POST', 'update', array() )[0], isset( call( $alice, 'GET', 'update' )[1]['update'] ) ), array( 404, FALSE ), 'the permission taken back: no update' );
@unlink( $data . '/update/request.json' );

// ---- 7. docker/update.sh (the helper): the files of the installation from the image, then ./panosphp-viewer update
foreach( array( 'panosphp-viewer' => "#!/bin/bash\necho old\n", 'docker-compose.yml' => "old\n", 'docker-compose.https.yml' => "old\n", '.env' => "VIEWER_PORT=8080\nVIEWER_IMAGE=swaschkut/pan-os-php:alpha\n" ) as $f => $c )
    file_put_contents( $inst . '/' . $f, $c );
chmod( $inst . '/panosphp-viewer', 0755 );
chmod( $inst . '/.env', 0600 );
mkdir( $inst . '/plugins' );
file_put_contents( $inst . '/plugins/x.ppp', 'plug-in' );
$out = $tmp . '/out';
mkdir( $out );
@unlink( $bin . '/calls.log' );
$helper = function( array $more = array() ) use ( $viewer, $inst, $out, $bin, $null ) {
    $p = proc_open( array( '/bin/bash', $viewer . '/docker/update.sh' ), $null, $pipes, '/', array( 'PATH' => $bin . ':/usr/bin:/bin', 'HOME' => '/tmp', 'VIEWER_HOST_DIR' => $inst,
        'VIEWER_UPDATE_OUT' => $out, 'VIEWER_UPDATE_SRC' => $viewer ) + $more );
    return proc_close( $p );
};
$rc = $helper();
$calls = array_map( function( $l ) { return implode( ' ', json_decode( $l, TRUE ) ); }, file_exists( $bin . '/calls.log' ) ? file( $bin . '/calls.log', FILE_IGNORE_NEW_LINES ) : array() );
eq( array( $rc, trim( (string)@file_get_contents( $out . '/exit' ) ), file_get_contents( $inst . '/panosphp-viewer' ) === file_get_contents( $viewer . '/panosphp-viewer' ),
        file_get_contents( $inst . '/docker-compose.yml' ) === file_get_contents( $viewer . '/docker-compose.yml' ), is_file( $inst . '/docker/Caddyfile' ),
        file_get_contents( $inst . '/.env' ), file_get_contents( $inst . '/plugins/x.ppp' ), decoct( fileperms( $inst . '/.env' ) & 0777 ) ),
    array( 0, '0', TRUE, TRUE, TRUE, "VIEWER_PORT=8080\nVIEWER_IMAGE=swaschkut/pan-os-php:alpha\n", 'plug-in', '600' ),
    'helper: the files of the installation from the image; settings and plug-ins stay; exit code for the job runner' );
eq( array( in_array( 'compose -f docker-compose.yml pull', $calls, TRUE ), in_array( 'compose -f docker-compose.yml up -d', $calls, TRUE ) ), array( TRUE, TRUE ), 'helper: ./panosphp-viewer update (pull, up -d)' );
$web = 'compose -f docker-compose.yml exec -T -u ubuntu -w /tools/pan-os-php/utils/develop/config-viewer web php bin/maintenance.php ';
eq( array( in_array( $web . 'on --update', $calls, TRUE ), in_array( $web . 'off --update', $calls, TRUE ),
        array_search( $web . 'on --update', $calls, TRUE ) < array_search( 'compose -f docker-compose.yml pull', $calls, TRUE ),
        array_search( $web . 'off --update', $calls, TRUE ) > array_search( 'compose -f docker-compose.yml up -d', $calls, TRUE ) ),
    array( TRUE, TRUE, TRUE, TRUE ), 'helper / ./panosphp-viewer update: maintenance mode on before, off after the update that worked' );
$hl = (string)file_get_contents( $out . '/update.log' );
eq( array( strpos( $hl, 'new: panosphp-viewer' ) !== FALSE, strpos( $hl, 'done (exit code 0)' ) !== FALSE ), array( TRUE, TRUE ), 'helper: its log' );
file_put_contents( $inst . '/docker-compose.yml', "own\n" );
file_put_contents( $inst . '/.env', "VIEWER_UPDATE_FILES=no\n", FILE_APPEND );
$helper();
eq( file_get_contents( $inst . '/docker-compose.yml' ), "own\n", 'helper with VIEWER_UPDATE_FILES=no: the files of the installation are kept' );
rename( $inst . '/docker-compose.yml', $inst . '/x.yml' );
eq( array( $helper(), trim( (string)file_get_contents( $out . '/exit' ) ) ), array( 2, '2' ), 'helper in a folder that is no installation: exit code 2, nothing done' );

// ---- 8. the job runner holds new runs during an update; Dockerfile has the Compose plugin
$jobs = (string)file_get_contents( $viewer . '/bin/jobs.php' );
eq( array( strpos( $jobs, "while( \$update === '' && !\$app->maintenanceOn() && count( \$running ) < \$parallel" ) !== FALSE, strpos( $jobs, "'stopped for the update of the viewer" ) !== FALSE ), array( TRUE, TRUE ),
    'job runner: no new runs during an update or in maintenance mode; "stop the runs" stops them' );
eq( (bool)preg_match( '#COPY --from=dockercli /usr/local/libexec/docker/cli-plugins/docker-compose#', (string)file_get_contents( $repo . '/docker/Dockerfile' ) ), TRUE,
    'image: the Compose plugin (the helper runs docker compose)' );

// ---- 9. maintenance mode: no new runs from the queue, the runs that still run, ended by an update that worked
@unlink( $data . '/update/maintenance.json' );
@unlink( $data . '/update/request.json' );
file_put_contents( $data . '/update/state.json', json_encode( array( 'state' => 'idle' ) ) );
$db = new PDO( 'sqlite:' . $data . '/viewer.sqlite' );
$db->exec( "INSERT INTO projects (pid, name, owner_id, created) VALUES ('p-maint', 'Maint project', (SELECT id FROM users WHERE name = 'alice'), 1)" );
$pidRow = (int)$db->query( "SELECT id FROM projects WHERE pid = 'p-maint'" )->fetchColumn();
$addJob = function( string $jid, string $state ) use ( $db, $pidRow ) {
    $db->exec( "INSERT INTO jobs (jid, project_id, config_id, user_id, type, args, state, created, started) VALUES ('" . $jid . "', " . $pidRow . ", 0,
        (SELECT id FROM users WHERE name = 'alice'), 'rule', '[]', '" . $state . "', " . time() . ", " . ( $state === 'running' ? time() : 'NULL' ) . ")" );
};
$addJob( 'j-run-1', 'running' );
$addJob( 'j-q-1', 'queued' );
$addJob( 'j-q-2', 'waiting' );
$r = call( $alice, 'GET', 'update' )[1];
eq( array( $app->maintenanceOn(), array_key_exists( 'maintenance', $r ), $r['maintenance'] ?? 'x' ), array( FALSE, TRUE, 'x' ), 'maintenance mode: off' );
eq( call( $alice, 'POST', 'update/maintenance', array( 'on' => TRUE ) )[0], 404, 'a user without the permission "update": no maintenance mode' );
list( $c, $r ) = call( $boss, 'POST', 'update/maintenance', array( 'on' => TRUE, 'reason' => "update to 2.1.65\nnext line" ) );
$m = $r['maintenance'] ?? array();
eq( array( $c, $app->maintenanceOn(), $m['by'] ?? null, $m['reason'] ?? null, $m['queued'] ?? null, array_column( $m['running'] ?? array(), 'jid' ), $m['running'][0]['project'] ?? null, $m['idle'] ?? null ),
    array( 200, TRUE, 'boss', 'update to 2.1.65 next line', 2, array( 'j-run-1' ), 'Maint project', FALSE ),
    'administrator: maintenance mode on - the runs that still run (run, project), the runs that wait' );
$m = call( $alice, 'GET', 'update' )[1]['maintenance'] ?? array();
eq( array( $m['on'] ?? null, $m['queued'] ?? null, isset( $m['by'] ), isset( $m['running'] ) ), array( TRUE, 2, FALSE, FALSE ), 'a user sees that it is on (runs wait) - not who, not the runs of others' );
$db->exec( "UPDATE jobs SET state = 'done' WHERE jid = 'j-run-1'" );
eq( array( call( $boss, 'GET', 'update' )[1]['maintenance']['idle'] ?? null, count( call( $boss, 'GET', 'update' )[1]['maintenance']['running'] ?? array( 1 ) ) ), array( TRUE, 0 ),
    'administrator: all runs are finished' );
// an update while it is on: it stays (the first reason), can not be turned off while the update runs
file_put_contents( $data . '/update/request.json', json_encode( array( 'id' => 'x', 'by' => 'boss', 'at' => time() ) ) );
list( $c, $r ) = call( $boss, 'POST', 'update/maintenance', array( 'on' => FALSE ) );
eq( array( $c, $app->maintenanceOn() ), array( 409, TRUE ), 'maintenance mode can not be turned off while an update is requested / runs' );
@unlink( $data . '/update/request.json' );
// the job runner: an update that worked ends it; one that failed leaves it on (message)
$st = array( 'state' => 'updating', 'by' => 'boss', 'at' => time(), 'started' => time(), 'helper_at' => time() - 60, 'old' => null );
file_put_contents( $data . '/update/state.json', json_encode( $st ) );
file_put_contents( $data . '/update/exit', "1\n" );
$app->runnerUpdate( $container, 0, $proc );
$s9 = $app->updateInfo( TRUE )['update']['state'];
eq( array( $s9['state'], $app->maintenanceOn(), strpos( (string)$s9['message'], 'the maintenance mode stays on' ) !== FALSE ), array( 'failed', TRUE, TRUE ), 'update failed: the maintenance mode stays on' );
file_put_contents( $data . '/update/state.json', json_encode( $st ) );
file_put_contents( $data . '/update/exit', "0\n" );
$app->runnerUpdate( $container, 0, $proc );
eq( array( $app->updateInfo( TRUE )['update']['state']['state'], $app->maintenanceOn(), strpos( (string)file_get_contents( $data . '/update/update.log' ), 'maintenance mode ended' ) !== FALSE ),
    array( 'done', FALSE, TRUE ), 'update done: the maintenance mode ends, the queue goes on' );
// an update requested from the page turns it on (and the job runner ends it, above)
file_put_contents( $data . '/update/state.json', json_encode( array( 'state' => 'idle' ) ) );
call( $boss, 'POST', 'update', array() );
$m = call( $boss, 'GET', 'update' )[1]['maintenance'] ?? array();
eq( array( $m['on'] ?? null, $m['by'] ?? null, $m['reason'] ?? null ), array( TRUE, 'boss', 'update of the viewer' ), 'an update from the page: maintenance mode on' );
@unlink( $data . '/update/request.json' );
list( $c, $r ) = call( $boss, 'POST', 'update/maintenance', array( 'on' => FALSE ) );
eq( array( $c, array_key_exists( 'maintenance', $r ) && $r['maintenance'] === null, $app->maintenanceOn() ), array( 200, TRUE, FALSE ), 'administrator: maintenance mode off' );
$audit = $app->auditList( array( 'name' => 'boss', 'is_admin' => 1 ), null, array() );
eq( array( count( array_filter( $audit, function( $a ) { return $a['route'] === '/update/maintenance' && $a['user'] === 'boss' && (int)$a['status'] === 200; } ) ),
        count( array_filter( $audit, function( $a ) { return $a['route'] === 'maintenance' && $a['ip'] === 'job runner'; } ) ),
        count( array_filter( $audit, function( $a ) { return $a['route'] === '/update/maintenance' && ( $a['detail']['reason'] ?? '' ) !== ''; } ) ) ),
    array( 2, 2, 1 ), 'audit log: on / off of the page (with the reason), the end by the job runner (two updates that worked)' );
// the command line: status, on, wait, off
$cli = function( array $args ) use ( $viewer, $env ) {
    $p = proc_open( array_merge( array( PHP_BINARY, $viewer . '/bin/maintenance.php' ), $args ), array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'pipe', 'w' ), 2 => array( 'pipe', 'w' ) ), $pipes, null, $env );
    $o = stream_get_contents( $pipes[1] ) . stream_get_contents( $pipes[2] );
    return array( proc_close( $p ), $o );
};
$addJob( 'j-run-2', 'running' );
$r1 = $cli( array( 'status' ) );
$r2 = $cli( array( 'on', 'disk', 'swap' ) );
$r3 = $cli( array( 'wait', '1' ) );
$db->exec( "UPDATE jobs SET state = 'done' WHERE jid = 'j-run-2'" );
$r4 = $cli( array( 'wait', '5' ) );
$r5 = $cli( array( 'on', '--update' ) );
$r6 = $cli( array( 'off', '--update' ) );
$r7 = $cli( array( 'wait' ) );
eq( array( $r1[0], strpos( $r1[1], 'maintenance mode: off' ) !== FALSE, $r2[0], strpos( $r2[1], 'by (command line): disk swap' ) !== FALSE, strpos( $r2[1], 'j-run-2' ) !== FALSE,
        $r3[0], $r4[0], strpos( $r5[1], 'on already' ) !== FALSE, $r6[0], $app->maintenanceOn(), $r7[0] ),
    array( 0, TRUE, 0, TRUE, TRUE, 3, 0, TRUE, 0, FALSE, 1 ), 'command line: status, on (reason), the runs that run, wait (3: still running, 0: none), off; wait while off: 1' );
$audit = $app->auditList( array( 'name' => 'boss', 'is_admin' => 1 ), null, array() );
eq( count( array_filter( $audit, function( $a ) { return $a['method'] === 'CLI' && $a['route'] === 'cli/maintenance'; } ) ), 2, 'command line: on / off shown to the administrators (audit CLI)' );

print $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    print "FAIL: " . $f . "\n";
exit( count( $failed ) ? 1 : 0 );
