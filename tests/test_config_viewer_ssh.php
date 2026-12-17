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
 * SSH console of the config-viewer (docs/14-ssh-console.md, lib/ViewerAppSsh.php, bin/ssh-session.php): the service
 * runs with PANOSPHP_VIEWER_SSH_FAKE=1 - a CLI in memory instead of a device (no network, no SSH server needed).
 *  - login typed in -> saved as SSH login (key manager, kind ssh; the password never comes back), host key kept
 *  - keys pass through: Tab completion and configure mode are the device's; resize; long poll of the output
 *  - a wrong password: not connected, nothing saved; a changed host key: stopped before the login
 *  - administrator switches SSH off per user; an API token gets nothing; the network rules of the viewer apply
 *  - limit of consoles per user; transcript per session (only its user); audit: start / end, never the password or keys
 *  - the device ends the session ("exit")
 *  - the real transport without phpseclib / to a port without SSH server: a clear error
 *
 *   php tests/test_config_viewer_ssh.php
 *
 * Needs pdo_sqlite, pcntl, posix, sodium. Exit code 0 = all passed.
 */
$repo = dirname( __FILE__, 2 );
$viewer = $repo . '/utils/develop/config-viewer';
$failed = array(); $checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    print ( $actual === $expected ? "ok   " : "FAIL " ) . $msg . "\n";
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
}
function finish()
{
    global $failed, $checks;
    print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
    foreach( $failed as $f )
        print "FAILED: " . $f . "\n";
    exit( count( $failed ) > 0 ? 1 : 0 );
}
foreach( array( 'pdo_sqlite', 'pcntl', 'posix', 'sodium' ) as $ext )
    if( !extension_loaded( $ext ) )
    {
        print "SKIPPED: PHP extension " . $ext . " missing\n";
        finish();
    }

$tmp = sys_get_temp_dir() . '/viewer-ssh-' . getmypid();
$data = $tmp . '/data';
mkdir( $data, 0700, TRUE );
$env = array( 'PANOSPHP_VIEWER_DATA' => $data, 'PATH' => (string)getenv( 'PATH' ), 'PANOSPHP_VIEWER_ALLOW_HTTP' => '1', 'PANOSPHP_VIEWER_SSH_MAX' => '2' );
$null = array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) );
foreach( array( array( 'bob' ), array( 'alice', 'admin' ) ) as $u )
    proc_close( proc_open( array_merge( array( PHP_BINARY, $viewer . '/bin/user.php', 'add' ), $u ), $null, $pipes, null, $env + array( 'VIEWER_PASSWORD' => $u[0] . '-secret-12' ) ) );
// as in Docker: the service of the workers without network (no SSH there), the SSH service of its own
$service = proc_open( array( PHP_BINARY, $viewer . '/bin/service.php' ), $null, $pipes, $viewer, $env + array( 'PANOSPHP_VIEWER_SERVICE_NO_NETWORK' => '1', 'PANOSPHP_VIEWER_SSH_FAKE' => '1' ) );
$sshService = proc_open( array( PHP_BINARY, $viewer . '/bin/service.php', 'ssh' ), $null, $pipes, $viewer, $env + array( 'PANOSPHP_VIEWER_SSH_FAKE' => '1' ) );
for( $i = 0; $i < 50 && ( !file_exists( $data . '/service.sock' ) || !file_exists( $data . '/ssh-service.sock' ) ); $i++ )
    usleep( 100000 );
$sock = stream_socket_server( 'tcp://127.0.0.1:0' );
$port = (int)substr( strrchr( stream_socket_get_name( $sock, FALSE ), ':' ), 1 );
fclose( $sock );
$server = proc_open( array( PHP_BINARY, '-S', '127.0.0.1:' . $port, '-t', $viewer, $viewer . '/router.php' ), $null, $pipes, $viewer, $env + array( 'PHP_CLI_SERVER_WORKERS' => '4' ) );
register_shutdown_function( function() use ( $server, $service, &$sshService, $tmp, $data ) {
    foreach( glob( $data . '/ssh/*.pid' ) ?: array() as $f )
        @posix_kill( (int)file_get_contents( $f ), SIGKILL );
    foreach( array( $server, $service, $sshService ) as $p ) if( is_resource( $p ) ) { proc_terminate( $p ); proc_close( $p ); }
    exec( 'rm -rf ' . escapeshellarg( $tmp ) );
} );
$base = 'http://127.0.0.1:' . $port . '/api.php/';
for( $i = 0; $i < 50 && @file_get_contents( 'http://127.0.0.1:' . $port . '/index.html' ) === FALSE; $i++ )
    usleep( 100000 );

function http( string $method, string $path, array $headers = array(), $body = null ): array
{
    global $base;
    $content = is_array( $body ) ? json_encode( $body ) : $body;
    if( is_array( $body ) )
        $headers[] = 'Content-Type: application/json';
    $ctx = stream_context_create( array( 'http' => array( 'method' => $method, 'header' => implode( "\r\n", $headers ), 'content' => $content, 'ignore_errors' => TRUE, 'timeout' => 120 ) ) );
    $raw = @file_get_contents( $base . $path, FALSE, $ctx );
    $status = 0;
    $cookie = null;
    foreach( $http_response_header ?? array() as $h )
    {
        if( preg_match( '#^HTTP/\S+ (\d+)#', $h, $m ) ) $status = (int)$m[1];
        if( preg_match( '#^Set-Cookie: (PANOSPHPVIEWER=[^;]*)#i', $h, $m ) ) $cookie = $m[1];
    }
    $json = json_decode( (string)$raw, TRUE );
    return array( $status, is_array( $json ) ? $json : (string)$raw, $cookie );
}
$login = function( string $name ) {
    $r = http( 'POST', 'login', array(), array( 'user' => $name, 'password' => $name . '-secret-12' ) );
    return array( 'Cookie: ' . $r[2], 'X-CSRF-Token: ' . $r[1]['csrf'] );
};
$alice = $login( 'alice' );
$bob = $login( 'bob' );
// network for runs: on, the lab hosts on the allow list
eq( http( 'PUT', 'network', $alice, array( 'enabled' => TRUE, 'allow' => "fw1.lab.example\nfw2.lab.example\nunreachable.example", 'deny' => '', 'users' => 'all' ) )[0], 200, 'setup: network on, lab hosts allowed' );

// the output until it contains $needle (long poll)
$readUntil = function( array $who, string $sid, int &$pos, string $needle, int $tries = 10 ) {
    $all = '';
    for( $i = 0; $i < $tries; $i++ )
    {
        $r = http( 'GET', 'ssh/sessions/' . $sid . '/output?since=' . $pos . '&wait=3', $who );
        if( $r[0] !== 200 )
            return array( $r[0], $all, $r[1] );
        $pos = $r[1]['pos'];
        $all .= base64_decode( $r[1]['data'] );
        if( strpos( $all, $needle ) !== FALSE || $r[1]['ended'] )
            return array( 200, $all, $r[1] );
    }
    return array( 200, $all, null );
};
$type = function( array $who, string $sid, string $keys ) {
    return http( 'POST', 'ssh/sessions/' . $sid . '/input', $who, array( 'data' => $keys ) );
};

// ---- info, a login typed in: saved after the successful login, the password never comes back
$r = http( 'GET', 'ssh', $alice );
eq( array( $r[0], $r[1]['allowed'] ?? null, $r[1]['logins'] ?? null, $r[1]['sessions'] ?? null ), array( 200, TRUE, array(), array() ), 'GET ssh: allowed, no logins, no sessions' );
$r = http( 'POST', 'ssh/sessions', $alice, array( 'host' => 'fw1.lab.example', 'user' => 'admin', 'password' => 'wrong', 'cols' => 100, 'rows' => 30 ) );
eq( array( $r[0], strpos( (string)( $r[1]['error'] ?? '' ), 'login refused' ) !== FALSE, count( http( 'GET', 'ssh', $alice )[1]['logins'] ) ), array( 400, TRUE, 0 ),
    'wrong password: not connected, nothing saved' );
$r = http( 'POST', 'ssh/sessions', $alice, array( 'host' => 'fw1.lab.example', 'user' => 'admin', 'password' => 'right-password', 'cols' => 100, 'rows' => 30, 'transcript' => TRUE ) );
$sid = $r[1]['sid'] ?? '';
eq( array( $r[0], $r[1]['host'] ?? null, $r[1]['user'] ?? null, $r[1]['port'] ?? null, $r[1]['saved'] ?? null, strpos( (string)( $r[1]['fingerprint'] ?? '' ), 'SHA256:' ) ),
    array( 201, 'fw1.lab.example', 'admin', 22, TRUE, 0 ), 'login typed in: connected, saved, host key fingerprint' );
$info = http( 'GET', 'ssh', $alice )[1];
$keys = http( 'GET', 'keys', $alice )[1]['keys'] ?? array();
$sshKey = array_values( array_filter( $keys, function( $k ) { return $k['kind'] === 'ssh'; } ) )[0] ?? array();
eq( array( count( $info['logins'] ), $info['logins'][0]['host'] ?? null, $info['logins'][0]['user'] ?? null, $sshKey['target'] ?? null, $sshKey['hint'] ?? null,
    strpos( json_encode( $info ) . json_encode( $keys ), 'right-password' ), count( $info['hostkeys'] ), count( $info['sessions'] ) ),
    array( 1, 'fw1.lab.example', 'admin', 'admin@fw1.lab.example', '…', FALSE, 1, 1 ), 'key manager: kind ssh user@host, no part of the password shown anywhere; host key kept; session listed' );

// ---- keys pass through: banner + prompt, Tab completion, configure mode, Ctrl-C
$pos = 0;
$o = $readUntil( $alice, $sid, $pos, 'admin@PA-VM> ' );
eq( strpos( $o[1], "Welcome admin.\r\nadmin@PA-VM> " ) !== FALSE, TRUE, 'output: banner and prompt of the device' );
$type( $alice, $sid, "sh\t" );
$o = $readUntil( $alice, $sid, $pos, 'show ' );
eq( $o[1], 'show ', 'Tab: the completion of the device comes back' );
$type( $alice, $sid, "terminal size\r" );
$o = $readUntil( $alice, $sid, $pos, 'rows' );
eq( strpos( $o[1], 'columns 100 rows 30' ) !== FALSE, TRUE, 'the terminal size of the browser is the one of the session' );
eq( http( 'POST', 'ssh/sessions/' . $sid . '/resize', $alice, array( 'cols' => 132, 'rows' => 40 ) )[0], 200, 'resize' );
$type( $alice, $sid, "show terminal size\r" );
eq( strpos( $readUntil( $alice, $sid, $pos, 'rows 40' )[1], 'columns 132 rows 40' ) !== FALSE, TRUE, 'resize: the device gets the new size' );
$type( $alice, $sid, "configure\r" );
$o = $readUntil( $alice, $sid, $pos, 'admin@PA-VM# ' );
eq( strpos( $o[1], "[edit]\r\nadmin@PA-VM# " ) !== FALSE, TRUE, 'configure: configuration mode of the device' );
$type( $alice, $sid, "set deviceconfig system hostname x\x03" );
eq( strpos( $readUntil( $alice, $sid, $pos, '^C' )[1], "^C\r\nadmin@PA-VM# " ) !== FALSE, TRUE, 'Ctrl-C passes through' );
// long poll: waits when there is nothing new
$t0 = microtime( TRUE );
$r = http( 'GET', 'ssh/sessions/' . $sid . '/output?since=' . $pos . '&wait=1', $alice );
eq( array( $r[0], $r[1]['data'], microtime( TRUE ) - $t0 >= 0.9 ), array( 200, '', TRUE ), 'long poll: waits up to wait seconds for new output' );
// the output is kept: a reload of the page reads it again from 0
eq( strpos( base64_decode( http( 'GET', 'ssh/sessions/' . $sid . '/output?since=0', $alice )[1]['data'] ), 'Welcome admin.' ), 0, 'output kept: read again from position 0 (reload of the page)' );

// ---- other users, tokens, the administrator switch
eq( http( 'GET', 'ssh/sessions/' . $sid . '/output?since=0', $bob )[0], 404, 'another user: the session of alice does not exist for him' );
eq( http( 'POST', 'ssh/sessions/' . $sid . '/input', $bob, array( 'data' => "exit\r" ) )[0], 404, 'another user: no input into the session of alice' );
$pid = http( 'POST', 'projects', $alice, array( 'name' => 'p' ) )[1]['pid'];
$token = http( 'POST', 'projects/' . $pid . '/tokens', $alice, array( 'label' => 't', 'role' => 'write', 'days' => 1 ) )[1]['token'];
eq( array( http( 'GET', 'ssh', array( 'Authorization: Bearer ' . $token ) )[0], http( 'POST', 'ssh/sessions', array( 'Authorization: Bearer ' . $token ), array( 'kid' => $sshKey['kid'] ) )[0] ),
    array( 404, 404 ), 'API token: no SSH console' );
eq( http( 'PUT', 'users/bob', $alice, array( 'ssh' => FALSE ) )[1]['ssh'] ?? null, FALSE, 'administrator: SSH off for bob' );
$r = http( 'POST', 'ssh/sessions', $bob, array( 'host' => 'fw1.lab.example', 'user' => 'admin', 'password' => 'right-password' ) );
eq( array( $r[0], strpos( (string)( $r[1]['error'] ?? '' ), 'switched off for your account' ) !== FALSE, http( 'GET', 'ssh', $bob )[1]['allowed'] ?? null ), array( 403, TRUE, FALSE ),
    'SSH off: no console, the tab says why' );
eq( http( 'PUT', 'users/bob', $bob, array( 'ssh' => TRUE ) )[0], 404, 'a user can not switch it on himself' );
eq( http( 'PUT', 'users/bob', $alice, array( 'ssh' => TRUE ) )[1]['ssh'] ?? null, TRUE, 'administrator: SSH on again for bob' );
$r = http( 'POST', 'ssh/sessions', $bob, array( 'host' => 'fw9.other.example', 'user' => 'admin', 'password' => 'right-password' ) );
eq( array( $r[0], strpos( (string)( $r[1]['error'] ?? '' ), 'not on the allow list' ) !== FALSE ), array( 403, TRUE ), 'network rules of the viewer: a host not allowed is refused' );
$r = http( 'POST', 'ssh/sessions', $bob, array( 'host' => 'unreachable.example', 'user' => 'admin', 'password' => 'right-password' ) );
eq( array( $r[0], strpos( (string)( $r[1]['error'] ?? '' ), 'no SSH connection to unreachable.example:22' ) !== FALSE ), array( 400, TRUE ), 'not reachable: a clear error' );

// ---- the saved login, the limit per user (PANOSPHP_VIEWER_SSH_MAX=2), a changed host key
$r = http( 'POST', 'ssh/sessions', $alice, array( 'kid' => $sshKey['kid'] ) );
$sid2 = $r[1]['sid'] ?? '';
eq( array( $r[0], $r[1]['saved'] ?? null ), array( 201, FALSE ), 'the saved login: connected without the password' );
eq( http( 'POST', 'ssh/sessions', $alice, array( 'kid' => $sshKey['kid'] ) )[0], 409, 'limit: at most 2 consoles of a user at a time' );
eq( http( 'DELETE', 'ssh/sessions/' . $sid2, $alice )[0], 200, 'close a console' );
eq( http( 'GET', 'ssh/sessions/' . $sid2 . '/output?since=0', $alice )[0], 410, 'a closed console: 410' );
// the known fingerprint of fw1 is replaced by another one (as if the device were another): stopped before the login
$db = new PDO( 'sqlite:' . $data . '/viewer.sqlite' );
$db->exec( "UPDATE ssh_hostkeys SET fingerprint = 'SHA256:other' WHERE host = 'fw1.lab.example'" );
$r = http( 'POST', 'ssh/sessions', $alice, array( 'kid' => $sshKey['kid'] ) );
eq( array( $r[0], strpos( (string)( $r[1]['error'] ?? '' ), 'host key of fw1.lab.example has changed' ) !== FALSE ), array( 400, TRUE ), 'changed host key: not connected' );
eq( http( 'DELETE', 'ssh/hostkeys?host=fw1.lab.example&port=22', $alice )[0], 200, 'forget the host key' );
$r = http( 'POST', 'ssh/sessions', $alice, array( 'kid' => $sshKey['kid'] ) );
eq( $r[0], 201, 'after forgetting it: connected, the new host key kept' );
http( 'DELETE', 'ssh/sessions/' . ( $r[1]['sid'] ?? '' ), $alice );

// ---- the device ends the session; transcript; audit
$type( $alice, $sid, "exit\r" );
$type( $alice, $sid, "exit\r" );
$o = $readUntil( $alice, $sid, $pos, '[session ended]' );
eq( array( strpos( $o[1], '[session ended]' ) !== FALSE, $o[2]['ended'] ?? null ), array( TRUE, TRUE ), '"exit": the device ends the session' );
$tr = http( 'GET', 'ssh/transcripts/' . $sid, $alice );
eq( array( $tr[0], strpos( (string)$tr[1], 'admin@PA-VM# ' ) !== FALSE, strpos( (string)$tr[1], 'right-password' ) ), array( 200, TRUE, FALSE ), 'transcript: the output of the session, no password' );
eq( http( 'GET', 'ssh/transcripts/' . $sid, $bob )[0], 404, 'transcript: only its user' );
$audit = http( 'GET', 'audit?limit=1000', $alice )[1];
$lines = is_array( $audit ) ? json_encode( $audit ) : '';
eq( array( strpos( $lines, 'right-password' ), strpos( $lines, '/ssh/sessions/' . $sid . '/input' ), strpos( $lines, 'fw1.lab.example' ) !== FALSE ),
    array( FALSE, FALSE, TRUE ), 'audit log: the start (target), never the password, not the keys typed' );
eq( http( 'DELETE', 'ssh/transcripts/' . $sid, $alice )[0], 200, 'transcript deleted by its user' );

// ---- key manager: kind ssh by hand (user@host, port, a password with ':' and spaces), wrong targets refused
$r = http( 'POST', 'keys', $bob, array( 'kind' => 'ssh', 'target' => 'op@FW2.lab.example', 'port' => '2222', 'key' => 'pa ss:word' ) );
eq( array( $r[0], $r[1]['target'] ?? null, $r[1]['port'] ?? null, $r[1]['hint'] ?? null, $r[1]['import'] ?? null ), array( 201, 'op@fw2.lab.example', 2222, '…', FALSE ),
    'key manager: SSH login user@host (host lower case), port, password with ":" / spaces, no hint of it, no import key' );
eq( array( http( 'POST', 'keys', $bob, array( 'kind' => 'ssh', 'target' => 'fw2.lab.example', 'key' => 'x' ) )[0], http( 'POST', 'keys', $bob, array( 'kind' => 'ssh', 'target' => 'op@bad host', 'key' => 'x' ) )[0] ),
    array( 400, 400 ), 'key manager: SSH login without user / with a wrong host refused' );
$r = http( 'POST', 'ssh/sessions', $bob, array( 'kid' => $r[1]['kid'] ?? '' ) );
eq( array( $r[0], strpos( (string)( $r[1]['error'] ?? '' ), 'login refused' ) !== FALSE ), array( 400, TRUE ), 'saved login with the wrong password: refused, the login stays' );
eq( count( http( 'GET', 'ssh', $bob )[1]['logins'] ?? array() ), 1, 'the saved login of bob is listed in his tab only' );

// ---- the key store of the command line (type=key-manager add=ssh_…): SSH logins and host keys are taken over
$ks = 'ssh_op@fw2.lab.example%22:' . base64_encode( 'pa ss:word2' ) . "\n" . 'sshhostkey_fw2.lab.example%22:SHA256:' . str_repeat( 'A', 43 ) . "\n" . 'ssh_bad@fw2.lab.example%22:not*base64' . "\n";
$r = http( 'POST', 'keys/import', $alice, array( 'keystore' => $ks ) );
$info = http( 'GET', 'ssh', $alice )[1];
$op = array_values( array_filter( $info['logins'] ?? array(), function( $l ) { return $l['user'] === 'op'; } ) );
eq( array( $r[0], count( $r[1]['imported'] ?? array() ), count( $r[1]['skipped'] ?? array() ), $op[0]['host'] ?? null, $op[0]['port'] ?? null,
    count( array_filter( $info['hostkeys'], function( $h ) { return $h['host'] === 'fw2.lab.example'; } ) ) ),
    array( 200, 2, 1, 'fw2.lab.example', 22, 1 ), 'key store import: ssh_<user>@<host> -> SSH login, sshhostkey_<host> -> known host key; a password that is not base64 skipped' );

// ---- Docker: without the SSH service (container "ssh") the service of the workers has no network - it says so
proc_terminate( $sshService ); proc_close( $sshService );
for( $i = 0; $i < 50 && file_exists( $data . '/ssh-service.sock' ); $i++ )
    usleep( 100000 );
@unlink( $data . '/ssh-service.sock' );
$r = http( 'POST', 'ssh/sessions', $bob, array( 'host' => 'fw1.lab.example', 'user' => 'admin', 'password' => 'right-password' ) );
eq( array( $r[0], strpos( (string)( $r[1]['error'] ?? '' ), 'needs the container "ssh"' ) !== FALSE ), array( 503, TRUE ),
    'no SSH service, the service of the workers without network: no session, the reason names the container "ssh"' );

// ---- the real transport: without an SSH server on the port a clear error (no fake)
if( is_file( $repo . '/vendor/autoload.php' ) )
    require_once $repo . '/vendor/autoload.php';
require_once $viewer . '/lib/ViewerSshTransport.php';
$t = new ViewerSshPhpseclib();
$listen = stream_socket_server( 'tcp://127.0.0.1:0' );
$lport = (int)substr( strrchr( stream_socket_get_name( $listen, FALSE ), ':' ), 1 );
fclose( $listen );
try { $t->open( '127.0.0.1', $lport, 3 ); $err = 'connected'; } catch( Throwable $e ) { $err = $e->getMessage(); }
eq( $err !== 'connected' && $err !== '', TRUE, 'real transport, no SSH server on the port: an error (' . substr( $err, 0, 100 ) . ')' );

finish();
