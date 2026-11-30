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
 * config-viewer, hardening (security review 2026-11-29):
 *  - the router of the web part serves only the page, the API and the editors - nothing else of the folder
 *  - the files of the page have the headers of a page; a warning of PHP never gets into an answer
 *  - a value of a request that is a list / an object where a text is expected: refused or empty, never "Array"
 *  - failed logins: per name and address, per name, per address
 *  - the queue: many processes taking and writing at once never end with "database is locked"
 *   php tests/test_config_viewer_security.php
 */
$repo = dirname( __FILE__, 2 );
$viewer = $repo . '/utils/develop/config-viewer';
foreach( array( 'pdo_sqlite', 'pcntl' ) as $ext )
    if( !extension_loaded( $ext ) )
    {
        print "SKIPPED: PHP extension " . $ext . " missing\n";
        exit( 0 );
    }
require_once $viewer . '/lib/ViewerApp.php';
$failed = array(); $checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    print ( $actual === $expected ? "ok   " : "FAIL " ) . $msg . "\n";
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
}
$tmp = sys_get_temp_dir() . '/viewer-sec-' . getmypid();
$data = $tmp . '/data';
mkdir( $data, 0700, TRUE );
$env = array( 'PANOSPHP_VIEWER_DATA' => $data, 'PATH' => (string)getenv( 'PATH' ), 'PANOSPHP_VIEWER_ALLOW_HTTP' => '1' );
$null = array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) );
foreach( array( array( 'alice' ), array( 'root', 'admin' ) ) as $u )
{
    $p = proc_open( array_merge( array( PHP_BINARY, $viewer . '/bin/user.php', 'add' ), $u ), $null, $pipes, null, $env + array( 'VIEWER_PASSWORD' => $u[0] . '-secret-12' ) );
    proc_close( $p );
}
$s = stream_socket_server( 'tcp://127.0.0.1:0' );
$port = (int)substr( strrchr( stream_socket_get_name( $s, FALSE ), ':' ), 1 );
fclose( $s );
// display_errors on, as a PHP without php.ini has it: the API must switch it off itself
$log = $tmp . '/server.log';
$server = proc_open( array( PHP_BINARY, '-d', 'display_errors=1', '-d', 'error_reporting=E_ALL', '-S', '127.0.0.1:' . $port, '-t', $viewer, $viewer . '/router.php' ),
    array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', $log, 'a' ), 2 => array( 'file', $log, 'a' ) ), $pipes, $viewer, $env + array( 'PHP_CLI_SERVER_WORKERS' => '4' ) );
register_shutdown_function( function() use ( $server, $tmp ) { proc_terminate( $server ); proc_close( $server ); exec( 'rm -rf ' . escapeshellarg( $tmp ) ); } );
$base = 'http://127.0.0.1:' . $port;
for( $i = 0; $i < 50 && @file_get_contents( $base . '/index.html' ) === FALSE; $i++ )
    usleep( 100000 );
$get = function( string $path ) use ( $base ) {
    $body = @file_get_contents( $base . $path, FALSE, stream_context_create( array( 'http' => array( 'ignore_errors' => TRUE ) ) ) );
    $h = array();
    foreach( array_slice( $http_response_header ?? array(), 1 ) as $l )
        if( strpos( $l, ':' ) !== FALSE ) { list( $k, $v ) = explode( ':', $l, 2 ); $h[strtolower( $k )] = trim( $v ); }
    return array( (int)substr( $http_response_header[0] ?? 'HTTP/1.1 0', 9, 3 ), $h, (string)$body );
};

// ---- 1. the router: only the page, the API, the editors
$codes = array();
foreach( array( '/', '/index.html', '/app.js', '/style.css', '/js/projects.js', '/api.php/setup', '/editor.php?e=playbook' ) as $p )
    $codes[$p] = $get( $p )[0];
eq( array_unique( array_values( $codes ) ), array( 200 ), 'router: the page, its scripts, the API and the editors are served (' . json_encode( $codes ) . ')' );
$codes = array();
foreach( array( '/panosphp-viewer', '/docker-compose.yml', '/README.md', '/install-viewer.sh', '/router.php', '/lib/ViewerApp.php', '/bin/user.php', '/bin/jobs.php', '/docs/9-api.md',
             '/examples/plugins/example/plugin.php', '/docker/Caddyfile', '/docker/start.sh', '/action-classes.json', '/js/../lib/ViewerApp.php', '/js/x.php', '/.env', '/postman/pan-os-php-config-viewer.postman_collection.json',
             '/index.html/x', '/app.js.bak', '/JS/projects.js' ) as $p )
    $codes[$p] = $get( $p )[0];
eq( array_unique( array_values( $codes ) ), array( 404 ), 'router: nothing else of the folder - scripts, library, command line, plug-ins, compose files, documentation (' . json_encode( array_filter( $codes, function( $c ) { return $c !== 404; } ) ) . ')' );
$h = $get( '/index.html' )[1];
eq( array( $h['x-frame-options'] ?? null, $h['x-content-type-options'] ?? null, $h['referrer-policy'] ?? null, strpos( $h['content-type'] ?? '', 'text/html' ) === 0, strpos( $get( '/js/projects.js' )[1]['content-type'] ?? '', 'text/javascript' ) === 0 ),
    array( 'DENY', 'nosniff', 'no-referrer', TRUE, TRUE ), 'the page: not in a frame of another site, no sniffing, no referrer; the right content types' );
eq( strpos( (string)file_get_contents( $viewer . '/docker/start.sh' ), '-t . router.php' ) !== FALSE, TRUE, 'the web part of the container starts with the router' );

// ---- 2. a list / an object where a text is expected - no warning in the answer, nothing stored as "Array"
$cookie = ''; $csrf = '';
$api = function( string $method, string $path, $body = null ) use ( $base, &$cookie, &$csrf ) {
    $h = array( 'Content-Type: application/json', 'Cookie: ' . $cookie, 'X-CSRF-Token: ' . $csrf );
    $raw = (string)file_get_contents( $base . '/api.php/' . $path, FALSE, stream_context_create( array( 'http' => array( 'method' => $method, 'header' => implode( "\r\n", $h ),
        'content' => $body !== null ? json_encode( $body ) : '', 'ignore_errors' => TRUE ) ) ) );
    foreach( $http_response_header as $l )
        if( preg_match( '/^Set-Cookie:\s*([^;]+)/i', $l, $m ) ) $cookie = $m[1];
    return array( (int)substr( $http_response_header[0], 9, 3 ), json_decode( $raw, TRUE ), $raw );
};
$csrf = $api( 'POST', 'login', array( 'user' => 'root', 'password' => 'root-secret-12' ) )[1]['csrf'] ?? '';
$bad = array( array(), array( 'a' => array( 'b' => array( 1, 2 ) ) ), array( 'x', array( 'y' ) ) );
$notJson = array(); $arrayText = array();
$try = function( string $method, string $path, array $body, string $key ) use ( $api, $bad, &$notJson, &$arrayText ) {
    foreach( $bad as $v )
    {
        $r = $api( $method, $path, array( $key => $v ) + $body );
        if( !is_array( $r[1] ) || strpos( $r[2], 'Warning' ) !== FALSE || $r[0] >= 500 )
            $notJson[] = $method . ' ' . $path . ' ' . $key;
        if( strpos( $r[2], '"Array"' ) !== FALSE )
            $arrayText[] = $method . ' ' . $path . ' ' . $key;
    }
};
$k = $api( 'POST', 'keys', array( 'kind' => 'panos', 'target' => 'fw.example.com', 'key' => 'LUFRPT1xxxxxxxxxxxxxxxxx' ) )[1]['kid'] ?? 'x';
$try( 'PUT', 'keys/' . $k, array(), 'label' );
$try( 'POST', 'keys/generate', array( 'kind' => 'panos', 'target' => 'fw.example.com', 'user' => 'u', 'password' => 'p' ), 'port' );
$try( 'POST', 'requests', array( 'kind' => 'network', 'hosts' => array( 'fw.example.com' ), 'reason' => 'x' ), 'reason' );
$try( 'POST', 'requests', array( 'kind' => 'network', 'reason' => 'x' ), 'hosts' );
$try( 'POST', 'ldap', array( 'name' => 'q', 'server' => 'ldaps://dc.example.com', 'base_dn' => 'DC=example,DC=com', 'mode' => 'validation' ), 'domain' );
$try( 'POST', 'central/appid/runs', array(), 'kid' );
$try( 'PUT', 'network', array( 'enabled' => FALSE, 'deny' => array() ), 'allow' );
$try( 'PUT', 'users/alice', array(), 'hosts' );
eq( array( $notJson, $arrayText, substr_count( (string)@file_get_contents( $log ), 'Array to string conversion' ) ), array( array(), array(), 0 ),
    'a list / an object where a text is expected: a JSON answer without a PHP warning (display_errors is on here), nothing becomes the text "Array"' );
eq( ViewerApp::str( array( 1 ) ) . '|' . ViewerApp::str( null ) . '|' . ViewerApp::str( 'a' ) . '|' . ViewerApp::str( 7 ) . '|' . ViewerApp::str( TRUE ), '||a|7|', 'ViewerApp::str(): text and numbers as they are, anything else empty' );

// ---- 2b. an HTML result file of a run: only inside the frame of the viewer (alone in a tab its script could send the tab anywhere)
$appv = new ViewerApp( $data );
$pidv = $api( 'POST', 'projects', array( 'name' => 'view' ) )[1]['pid'] ?? 'x';
$dbv = new PDO( 'sqlite:' . $data . '/viewer.sqlite' );
$jidv = str_repeat( 'b', 32 );
$dbv->exec( "INSERT INTO jobs (jid, project_id, config_id, user_id, type, state, args, created, finished) VALUES ('" . $jidv . "', (SELECT id FROM projects WHERE pid = '" . $pidv . "'), 0, (SELECT id FROM users WHERE name = 'root'), 'stats', 'done', '[]', 1, 2)" );
unset( $dbv );
@mkdir( $data . '/projects/' . $pidv . '/jobs/' . $jidv, 0700, TRUE );
file_put_contents( $data . '/projects/' . $pidv . '/jobs/' . $jidv . '/report.html', '<html><body><script>top.location = "https://example.invalid/"</script>report</body></html>' );
$view = function( ?string $dest ) use ( $base, &$cookie, $pidv, $jidv ) {
    $raw = (string)file_get_contents( $base . '/api.php/projects/' . $pidv . '/runs/' . $jidv . '/view/report.html', FALSE, stream_context_create( array( 'http' => array(
        'header' => 'Cookie: ' . $cookie . ( $dest !== null ? "\r\nSec-Fetch-Dest: " . $dest : '' ), 'ignore_errors' => TRUE ) ) ) );
    $csp = '';
    foreach( $http_response_header as $l )
        if( stripos( $l, 'Content-Security-Policy:' ) === 0 ) $csp = $l;
    return array( (int)substr( $http_response_header[0], 9, 3 ), strpos( $csp, 'sandbox allow-scripts;' ) !== FALSE && strpos( $csp, 'allow-top-navigation' ) === FALSE && strpos( $csp, 'allow-same-origin' ) === FALSE );
};
eq( array( $view( 'iframe' ), $view( 'document' )[0], $view( 'empty' )[0], $view( null )[0] ), array( array( 200, TRUE ), 403, 403, 200 ),
    'an HTML result file: shown in a frame (sandbox without top navigation / same origin); alone in a tab or fetched by a script: refused (a browser without Sec-Fetch-Dest: as before)' );

// ---- 3. failed logins: per name and address, per name, per address
$app = new ViewerApp( $data );
$login = function( string $name, string $pw, string $ip ) use ( $app ) { try { $app->login( $name, $pw, $ip ); return 200; } catch( ViewerException $e ) { return $e->getCode(); } };
$codes = array();
for( $i = 0; $i < 6; $i++ )
    $codes[] = $login( 'alice', 'wrong', '10.0.0.1' );
eq( array( $codes, $login( 'alice', 'alice-secret-12', '10.0.0.1' ), $login( 'alice', 'alice-secret-12', '10.0.0.2' ) ), array( array( 401, 401, 401, 401, 401, 429 ), 429, 200 ),
    'failed logins: 5 of a name from one address lock that address - the user still logs in from another one (nobody else locks a user out with 5 tries)' );
$codes = array();
for( $i = 0; $i < 20; $i++ )
    $codes[] = $login( 'root', 'wrong', '10.1.' . intdiv( $i, 4 ) . '.' . ( $i % 4 ) . '9' );
eq( array( array_unique( $codes ), $login( 'root', 'root-secret-12', '10.9.9.9' ) ), array( array( 401 ), 429 ), 'failed logins: 20 of a name from many addresses lock the name (for 15 minutes)' );
$codes = array();
for( $i = 0; $i < 31; $i++ )
    $codes[] = $login( 'user' . $i, 'Winter2026!', '10.2.0.1' );
eq( array( array_count_values( $codes ), $login( 'alice', 'alice-secret-12', '10.2.0.1' ) ), array( array( 401 => 30, 429 => 1 ), 429 ), 'failed logins: 30 from one address with any names (one password for many users) lock the address' );

// ---- 4. the queue under load: processes that take runs and processes that write at once
$db = new PDO( 'sqlite:' . $data . '/viewer.sqlite' );
$db->exec( "INSERT INTO projects (pid, name, owner_id, created) VALUES ('" . str_repeat( 'a', 32 ) . "', 'p', 1, 1)" );
for( $i = 0; $i < 400; $i++ )
    $db->exec( "INSERT INTO jobs (jid, project_id, config_id, user_id, type, state, args, created) VALUES ('" . md5( 'j' . $i ) . "', (SELECT id FROM projects WHERE pid = '" . str_repeat( 'a', 32 ) . "'), 0, 1, 'nosuchtype', 'queued', '[]', 1)" );
unset( $db );
$pids = array();
for( $w = 0; $w < 8; $w++ )
{
    $pid = pcntl_fork();
    if( $pid === 0 )
    {
        $rc = 0;
        try
        {
            $a = new ViewerApp( $data );
            for( $i = 0; $i < 80; $i++ )
            {
                if( $w < 6 )
                    $a->runnerTake();       // takes a run (an unknown type: failed at once - a write as well)
                else
                    $a->auditWrite( 'x', null, '127.0.0.1', null, 'POST', '/x', 200, array() );
            }
        }
        catch( Throwable $e )
        {
            fwrite( STDERR, $e->getMessage() . "\n" );
            $rc = 1;
        }
        posix_kill( getmypid(), $rc === 0 ? SIGKILL : SIGTERM );    // no shutdown functions of the parent
    }
    $pids[] = $pid;
}
$bad = 0;
foreach( $pids as $pid )
{
    pcntl_waitpid( $pid, $st );
    if( pcntl_wtermsig( $st ) !== SIGKILL )
        $bad++;
}
$db = new PDO( 'sqlite:' . $data . '/viewer.sqlite' );
eq( array( $bad, (int)$db->query( "SELECT COUNT(*) FROM jobs WHERE state = 'queued'" )->fetchColumn(), (int)$db->query( "SELECT COUNT(*) FROM jobs WHERE state = 'failed'" )->fetchColumn() ), array( 0, 0, 400 ),
    'the queue: 6 processes take runs while 2 write - no "database is locked", every run taken once' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $m )
    print " - " . $m . "\n";
exit( count( $failed ) ? 1 : 0 );
