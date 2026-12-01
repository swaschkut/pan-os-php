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
 * config-viewer diagnostics (lib/ViewerAppDiagnostics.php, bin/diagnostics.php, bin/jobs.php): the job runner reports its
 * state and log (also a start that failed), the problems found (job runner, queue, maintenance, disk), the part for the
 * support file of a project, the encrypted file for the support (support-file-read opens it), the API for administrators.
 *   php tests/test_config_viewer_diagnostics.php
 */
$repo = dirname( __FILE__, 2 );
$viewer = $repo . '/utils/develop/config-viewer';
foreach( array( 'pdo_sqlite', 'zip', 'sodium' ) as $ext )
    if( !extension_loaded( $ext ) )
    {
        print "SKIPPED: PHP extension " . $ext . " missing\n";
        exit( 0 );
    }
require_once $viewer . '/lib/ViewerApp.php';
require_once $repo . '/lib/misc-classes/SupportFile.php';
$failed = array(); $checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    print ( $actual === $expected ? "ok   " : "FAIL " ) . $msg . "\n";
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
}
$has = function( array $d, string $text ) { foreach( $d['problems'] as $p ) if( strpos( $p['text'], $text ) !== FALSE ) return $p['level']; return null; };
$tmp = sys_get_temp_dir() . '/viewer-diag-' . getmypid();
$data = $tmp . '/data';
mkdir( $data, 0700, TRUE );
$procs = array();
register_shutdown_function( function() use ( $tmp, &$procs ) {
    foreach( $procs as $p ) if( is_resource( $p ) ) { proc_terminate( $p ); proc_close( $p ); }
    exec( 'rm -rf ' . escapeshellarg( $tmp ) );
} );
$key = SupportFile::keygen( 'test-support' );
file_put_contents( $tmp . '/support.key', $key['secret'] );
putenv( 'PANOSPHP_SUPPORT_TEST_KEYS=' . json_encode( array( 'keys' => array( $key['public'] ) ) ) );
$env = array( 'PANOSPHP_VIEWER_DATA' => $data, 'PATH' => (string)getenv( 'PATH' ), 'PANOSPHP_VIEWER_ALLOW_HTTP' => '1',
    'PANOSPHP_SUPPORT_TEST_KEYS' => json_encode( array( 'keys' => array( $key['public'] ) ) ) );
$null = array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) );
foreach( array( array( 'alice' ), array( 'root', 'admin' ) ) as $u )
    proc_close( proc_open( array_merge( array( PHP_BINARY, $viewer . '/bin/user.php', 'add' ), $u ), $null, $pipes, null, $env + array( 'VIEWER_PASSWORD' => $u[0] . '-secret-12' ) ) );
$app = new ViewerApp( $data );
$db = new PDO( 'sqlite:' . $data . '/viewer.sqlite' );

// ---- 1. a new installation: the job runner never reported
$d = $app->diagnostics();
eq( array( $d['scope'], $d['runner']['reported'], $has( $d, 'the job runner has never reported' ), $d['queue']['counts'] ), array( 'installation', FALSE, 'error', array( 'waiting' => 0, 'queued' => 0, 'running' => 0 ) ),
    'never reported: an error, the queue empty' );

// ---- 2. the job runner can not start (container setting wrong): the state says why, its log too
$p = proc_open( array( PHP_BINARY, $viewer . '/bin/jobs.php' ), $null, $pipes, $viewer, $env + array( 'PANOSPHP_VIEWER_CONTAINER' => 'docker' ) );
$rc = proc_close( $p );
$d = $app->diagnostics();
eq( array( $rc, $d['runner']['state'] ?? null, (string)$has( $d, 'the job runner could not start: container: PANOSPHP_VIEWER_CONTAINER_IMAGE must be set' ), strpos( implode( "\n", $d['jobs_log'] ), 'not started - container' ) !== FALSE ),
    array( 1, 'failed', 'error', TRUE ), 'a failed start: state failed with the reason, a line in jobs.log' );

// ---- 3. the job runner runs: its state; maintenance mode - it holds the runs; stopped - said so
$db->exec( "INSERT INTO projects (pid, name, owner_id, created) VALUES ('" . str_repeat( 'a', 32 ) . "', 'P1', (SELECT id FROM users WHERE name = 'alice'), 1)" );
$db->exec( "INSERT INTO projects (pid, name, owner_id, created) VALUES ('" . str_repeat( 'b', 32 ) . "', 'P2', (SELECT id FROM users WHERE name = 'alice'), 1)" );
$p1 = $db->query( "SELECT * FROM projects WHERE pid = '" . str_repeat( 'a', 32 ) . "'" )->fetch( PDO::FETCH_ASSOC );
$addJob = function( string $jid, int $project, string $state, int $created, ?int $started = null ) use ( $db ) {
    $db->exec( "INSERT INTO jobs (jid, project_id, config_id, user_id, type, args, state, created, started) VALUES ('" . $jid . "', " . $project . ", 0, 1, 'rule', '[]', '" . $state . "', " . $created . ", " . ( $started ?? 'NULL' ) . ")" );
};
$app->maintenanceStart( 'root', 'disk swap' );
$addJob( str_repeat( '1', 32 ), (int)$p1['id'], 'queued', time() - 7200 );
$procs[] = $jobs = proc_open( array( PHP_BINARY, $viewer . '/bin/jobs.php' ), $null, $pipes, $viewer, $env + array( 'PANOSPHP_VIEWER_JOBS' => '2' ) );
for( $i = 0; $i < 50 && ( ( $d = $app->diagnostics() )['runner']['hold'] ?? null ) !== 'maintenance'; $i++ )
    usleep( 200000 );
eq( array( $d['runner']['state'] ?? null, $d['runner']['parallel'] ?? null, $d['runner']['hold'] ?? null, $d['runner']['age'] <= 5, (string)$has( $d, 'maintenance mode is on' ),
        (string)$has( $d, '1 run(s) in the queue, the oldest for 2 h' ), $has( $d, 'job runner has not reported' ), strpos( implode( "\n", $d['jobs_log'] ), 'started: 2 parallel' ) !== FALSE ),
    array( 'running', 2, 'maintenance', TRUE, 'warning', 'warning', null, TRUE ), 'running job runner: its state, holds for the maintenance mode - the queued run waits (both named)' );
proc_terminate( $jobs );
for( $i = 0; $i < 50 && ( $app->diagnostics()['runner']['state'] ?? '' ) !== 'stopped'; $i++ )
    usleep( 200000 );
$d = $app->diagnostics();
eq( array( $d['runner']['state'] ?? null, (string)$has( $d, 'the job runner was stopped' ) ), array( 'stopped', 'error' ), 'job runner stopped: said so' );
$app->maintenanceEnd( 'root' );

// ---- 4. a job runner that does not report any more; all places taken; a run longer than the time limit
$st = json_decode( (string)file_get_contents( $data . '/diagnostics/jobs-status.json' ), TRUE );
file_put_contents( $data . '/diagnostics/jobs-status.json', json_encode( array( 'state' => 'running', 'at' => time() - 600 ) + $st ) );
$d = $app->diagnostics();
eq( (string)$has( $d, 'has not reported for 10 min' ), 'error', 'no report for 10 minutes: it does not run' );
file_put_contents( $data . '/diagnostics/jobs-status.json', json_encode( array( 'state' => 'running', 'at' => time(), 'parallel' => 2, 'timeout' => 3600, 'hold' => null ) + $st ) );
$addJob( str_repeat( '2', 32 ), (int)$p1['id'], 'running', time() - 9000, time() - 9000 );
$p2 = (int)$db->query( "SELECT id FROM projects WHERE pid = '" . str_repeat( 'b', 32 ) . "'" )->fetchColumn();
$addJob( str_repeat( '3', 32 ), $p2, 'running', time() - 100, time() - 100 );
$d = $app->diagnostics();
eq( array( (string)$has( $d, 'all 2 places of the job runner are taken' ), (string)$has( $d, 'longer than the time limit' ), $d['queue']['counts'], count( $d['queue']['runs'] ), $d['queue']['runs'][0]['state'] ),
    array( 'warning', 'warning', array( 'queued' => 1, 'running' => 2, 'waiting' => 0 ), 3, 'running' ),
    'all places taken by running runs; a run longer than the time limit; the runs of the queue (running first)' );

// ---- 5. the part for the support file of a project: nothing of other projects, no log / connection tests / users
$dp = $app->diagnostics( $p1 );
eq( array( $dp['scope'], array_map( function( $r ) { return $r['pid']; }, $dp['queue']['runs'] ), $dp['queue']['counts']['running'], isset( $dp['jobs_log'] ), isset( $dp['conntests'] ), isset( $dp['users'] ), isset( $dp['web_errors'] ) ),
    array( 'project', array( str_repeat( 'a', 32 ), str_repeat( 'a', 32 ) ), 2, FALSE, FALSE, FALSE, FALSE ), 'project part: only its runs (the counts of the queue as numbers), no log, connection tests, users' );

// ---- 6. connection tests are kept (without the trace), the last 20
$m = new ReflectionMethod( 'ViewerApp', 'diagConnTest' );
$m->setAccessible( TRUE );
for( $i = 0; $i < 22; $i++ )
    $m->invoke( $app, array( 'id' => 1 ), '192.0.2.' . $i, 443, 'reach', $i % 2 === 0, array( 'no answer: [28] timeout', 'hint: firewall / route' ) );
$d = $app->diagnostics();
eq( array( count( $d['conntests'] ), $d['conntests'][0]['target'], $d['conntests'][0]['ok'], $d['conntests'][0]['summary'][0] ), array( 20, '192.0.2.21', FALSE, 'no answer: [28] timeout' ),
    'connection tests: the last 20, newest first' );

// ---- 7. the file for the support: encrypted, opened by support-file-read; secrets of the host text masked
$f = $app->diagnosticsFile( 'runs wait for a day', "== docker compose logs jobs\njobs-1  | config-viewer jobs: container: x\nweb-1 | GET /api.php/x?password=Geheim-1&token=abc" );
$zip = SupportFile::decrypt( $f['data'], $key['secret'] );
$zf = $tmp . '/d.zip'; file_put_contents( $zf, $zip );
$z = new ZipArchive(); $z->open( $zf );
$man = json_decode( (string)$z->getFromName( 'manifest.json' ), TRUE );
$dj = json_decode( (string)$z->getFromName( 'diagnostics.json' ), TRUE );
$host = (string)$z->getFromName( 'host.txt' );
$z->close();
eq( array( (bool)preg_match( '/^diagnostics-\d{4}-\d{2}-\d{2}-\d{6}Z\.tsf$/', $f['name'] ), $man['kind'], $man['note'], $dj['scope'], strpos( $host, 'Geheim-1' ), strpos( $host, 'password=********&token=********' ) !== FALSE,
        array_keys( $man['files'] ) ),
    array( TRUE, 'diagnostics', 'runs wait for a day', 'installation', FALSE, TRUE, array( 'README.txt', 'diagnostics.json', 'host.txt' ) ), 'file for the support: encrypted, the note, the diagnostics, the host text with secrets masked' );
file_put_contents( $tmp . '/d.tsf', $f['data'] );
exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=support-file-read in=' . escapeshellarg( $tmp . '/d.tsf' ) . ' key=' . escapeshellarg( $tmp . '/support.key' )
    . ' out=' . escapeshellarg( $tmp . '/opened' ) . ' 2>&1', $o, $rc );
$html = (string)@file_get_contents( $tmp . '/opened/report.html' );
eq( array( $rc, strpos( implode( "\n", $o ), 'every file matches the manifest' ) !== FALSE, strpos( $html, 'Diagnostics (installation' ) !== FALSE, strpos( $html, 'all 2 places of the job runner are taken' ) !== FALSE,
        strpos( $html, 'Docker on the computer of the viewer' ) !== FALSE ),
    array( 0, TRUE, TRUE, TRUE, TRUE ), 'support-file-read: opens it, checks the manifest, report.html with the diagnostics and the docker text' );

// ---- 8. command line: summary, --json, --tsf with the host text on stdin
$cli = function( array $args, string $in = '' ) use ( $viewer, $env ) {
    $p = proc_open( array_merge( array( PHP_BINARY, $viewer . '/bin/diagnostics.php' ), $args ), array( 0 => array( 'pipe', 'r' ), 1 => array( 'pipe', 'w' ), 2 => array( 'pipe', 'w' ) ), $pipes, null, $env );
    fwrite( $pipes[0], $in ); fclose( $pipes[0] );
    $o = stream_get_contents( $pipes[1] ); $e = stream_get_contents( $pipes[2] );
    return array( proc_close( $p ), $o, $e );
};
$a = $cli( array() );
$b = $cli( array( '--json' ) );
$c = $cli( array( '--tsf', '--host', '--note=from the shell' ), "== docker compose ps -a\nNAME STATUS\njobs Restarting (1)" );
$cz = SupportFile::decrypt( $c[1], $key['secret'] );
file_put_contents( $zf, $cz ); $z = new ZipArchive(); $z->open( $zf ); $chost = (string)$z->getFromName( 'host.txt' ); $z->close();
eq( array( $a[0], strpos( $a[1], 'WARNING: all 2 places' ) !== FALSE, strpos( $a[1], 'queue: 1 queued, 2 running' ) !== FALSE, json_decode( $b[1], TRUE )['scope'] ?? null, $c[0],
        strpos( $chost, 'Restarting (1)' ) !== FALSE, (bool)preg_match( '/^diagnostics-.*\.tsf$/m', $c[2] ) ),
    array( 0, TRUE, TRUE, 'installation', 0, TRUE, TRUE ), 'command line: the summary, --json, --tsf with the text of the host' );

// ---- 9. the API: administrators only; the file; never with a token
$s = stream_socket_server( 'tcp://127.0.0.1:0' );
$port = (int)substr( strrchr( stream_socket_get_name( $s, FALSE ), ':' ), 1 );
fclose( $s );
$procs[] = proc_open( array( PHP_BINARY, '-S', '127.0.0.1:' . $port, '-t', $viewer, $viewer . '/router.php' ), $null, $pipes, $viewer, $env + array( 'PHP_CLI_SERVER_WORKERS' => '2' ) );
$base = 'http://127.0.0.1:' . $port;
for( $i = 0; $i < 50 && @file_get_contents( $base . '/index.html' ) === FALSE; $i++ )
    usleep( 100000 );
$session = function( string $user ) use ( $base ) {
    $cookie = ''; $csrf = '';
    $api = function( string $method, string $path, $body = null ) use ( $base, &$cookie, &$csrf ) {
        $raw = (string)@file_get_contents( $base . '/api.php/' . $path, FALSE, stream_context_create( array( 'http' => array( 'method' => $method,
            'header' => "Cookie: " . $cookie . "\r\nX-CSRF-Token: " . $csrf . "\r\nContent-Type: application/json", 'content' => $body !== null ? json_encode( $body ) : '', 'ignore_errors' => TRUE ) ) ) );
        foreach( $http_response_header as $l )
            if( preg_match( '/^Set-Cookie:\s*([^;]+)/i', $l, $mm ) ) $cookie = $mm[1];
        return array( (int)substr( $http_response_header[0], 9, 3 ), json_decode( $raw, TRUE ), $raw, $http_response_header );
    };
    $csrf = $api( 'POST', 'login', array( 'user' => $user, 'password' => $user . '-secret-12' ) )[1]['csrf'] ?? '';
    return $api;
};
$alice = $session( 'alice' );
$root = $session( 'root' );
$r = $root( 'GET', 'diagnostics' );
$rf = $root( 'GET', 'diagnostics/file?note=x' );
eq( array( $alice( 'GET', 'diagnostics' )[0], $alice( 'GET', 'diagnostics/file' )[0], $r[0], $r[1]['scope'] ?? null, $rf[0], strpos( $rf[2], SupportFile::MAGIC ) === 0,
        count( preg_grep( '/^Content-Disposition: attachment; filename="diagnostics-/i', $rf[3] ) ) ),
    array( 404, 404, 200, 'installation', 200, TRUE, 1 ), 'API: diagnostics and the file for administrators only' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    print " - " . $f . "\n";
exit( count( $failed ) ? 1 : 0 );
