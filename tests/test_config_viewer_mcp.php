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
 * MCP server (todo/mcp-server.md):
 *  1. the protocol part (lib/misc-classes/McpServer.php): initialize, ping, tools/list, tools/call, notifications,
 *     errors, argument check, stdio transport
 *  2. the config-viewer (POST api.php/mcp): API token only, Origin, GET 405, the read only tools against a synthetic
 *     configuration (tests/input/panorama-10.0-merger.xml), project access of the token, audit log
 *  3. runs (step 2): stats, playbook, diff, merger report - start, wait, state, result files in parts, compare, diff view
 *  4. changes (step 3): role write of the token, allow list, change list, undo, discard, playbook export, save as new
 *     version, object merger / rule merger runs and their result as a new version
 *  5. public PANW data (step 4c): every token, only the sources without sign-in, filters, paging
 *  6. project switch "MCP allowed" (step 7): off by default, only the owner turns it on, every tool of the project
 *     refused while off, the public PANW data always
 *
 *   php tests/test_config_viewer_mcp.php
 *
 * Needs the PHP extensions pdo_sqlite, pcntl, posix (part 2; part 1 runs without them). Exit code 0 = all passed.
 */
$repo = dirname( __FILE__, 2 );
$viewer = $repo . '/utils/develop/config-viewer';
require_once $repo . '/lib/misc-classes/McpServer.php';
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

// ---- 1. protocol part
$s = new McpServer( 'test', '1.0', 'how to use it' );
$s->addTool( 'echo', 'echo', array( 'properties' => array( 'text' => array( 'type' => 'string', 'maxLength' => 5 ), 'n' => array( 'type' => 'integer', 'minimum' => 1, 'maximum' => 3 ),
    'kind' => array( 'type' => 'string', 'enum' => array( 'a', 'b' ) ) ), 'required' => array( 'text' ), 'additionalProperties' => FALSE ),
    function( array $a ) { return array( 'text' => $a['text'] ); }, array( 'readOnlyHint' => TRUE ) );
$s->addTool( 'plain', 'plain text', array(), function( array $a ) { return 'hello'; } );
$s->addTool( 'fails', 'fails', array(), function( array $a ) { throw new McpToolException( 'told why' ); } );
$s->addTool( 'breaks', 'breaks', array(), function( array $a ) { throw new RuntimeException( 'secret /path/of/server' ); } );
$s->addTool( 'list', 'a list', array(), function( array $a ) { return array( 1, 2 ); } );
$call = function( string $method, $params = null, $id = 1 ) use ( $s ) {
    $m = array( 'jsonrpc' => '2.0', 'method' => $method );
    if( $id !== null ) $m['id'] = $id;
    if( $params !== null ) $m['params'] = $params;
    return json_decode( (string)$s->handleJson( json_encode( $m ) ), TRUE );
};
$r = $call( 'initialize', array( 'protocolVersion' => '2025-06-18', 'capabilities' => new stdClass(), 'clientInfo' => array( 'name' => 't', 'version' => '1' ) ) );
eq( array( $r['result']['protocolVersion'], isset( $r['result']['capabilities']['tools'] ), $r['result']['serverInfo']['name'], $r['result']['instructions'] ),
    array( '2025-06-18', TRUE, 'test', 'how to use it' ), 'initialize: the version of the client when it is known, tools capability, server info, instructions' );
eq( $call( 'initialize', array( 'protocolVersion' => '1999-01-01' ) )['result']['protocolVersion'], McpServer::PROTOCOL_VERSIONS[0], 'initialize: an unknown version -> the newest of the server' );
eq( $s->handleJson( '{"jsonrpc":"2.0","method":"notifications/initialized"}' ), null, 'notification: no answer' );
eq( $s->handleJson( '{"jsonrpc":"2.0","id":5,"result":{}}' ), null, 'an answer of the client: no answer' );
eq( $call( 'ping', null, 'p1' ), array( 'jsonrpc' => '2.0', 'id' => 'p1', 'result' => array() ), 'ping: empty result, string id kept' );
$r = $call( 'tools/list' );
eq( array_column( $r['result']['tools'], 'name' ), array( 'echo', 'plain', 'fails', 'breaks', 'list' ), 'tools/list: all tools' );
eq( strpos( (string)$s->handleJson( '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' ), '"properties":{}' ) !== FALSE, TRUE, 'tools/list: empty properties as a JSON object' );
eq( $r['result']['tools'][0]['annotations'], array( 'readOnlyHint' => TRUE ), 'tools/list: annotations' );
$r = $call( 'tools/call', array( 'name' => 'echo', 'arguments' => array( 'text' => 'hi' ) ) );
eq( array( $r['result']['isError'], $r['result']['structuredContent'], json_decode( $r['result']['content'][0]['text'], TRUE ) ), array( FALSE, array( 'text' => 'hi' ), array( 'text' => 'hi' ) ),
    'tools/call: structuredContent and the same as JSON text' );
eq( $call( 'tools/call', array( 'name' => 'plain' ) )['result']['content'][0], array( 'type' => 'text', 'text' => 'hello' ), 'tools/call: a string result as text' );
eq( $call( 'tools/call', array( 'name' => 'list' ) )['result']['structuredContent'], array( 'items' => array( 1, 2 ) ), 'tools/call: a list goes under items (structuredContent is an object)' );
$errs = array();
foreach( array( array(), array( 'text' => 5 ), array( 'text' => 'toolong' ), array( 'text' => 'a', 'n' => 9 ), array( 'text' => 'a', 'kind' => 'c' ), array( 'text' => 'a', 'x' => 1 ) ) as $args )
{
    $r = $call( 'tools/call', array( 'name' => 'echo', 'arguments' => $args ) );
    $errs[] = ( $r['result']['isError'] ?? null ) === TRUE ? $r['result']['content'][0]['text'] : 'accepted';
}
eq( $errs, array( 'argument missing: text', 'argument text: string expected', 'argument text: at most 5 characters', 'argument n: 1 - 3', 'argument kind: one of a, b', 'unknown argument: x' ),
    'tools/call: arguments checked against the schema (tool error, the model can correct its call)' );
eq( $call( 'tools/call', array( 'name' => 'fails' ) )['result'], array( 'content' => array( array( 'type' => 'text', 'text' => 'told why' ) ), 'isError' => TRUE ), 'tools/call: McpToolException -> tool error with its text' );
eq( $call( 'tools/call', array( 'name' => 'breaks' ) )['result']['content'][0]['text'], 'internal error', 'tools/call: any other exception -> "internal error" (no internals)' );
eq( $call( 'tools/call', array( 'name' => 'nope' ) )['error']['code'], McpServer::INVALID_PARAMS, 'tools/call: unknown tool -> -32602' );
eq( $call( 'resources/list' )['error']['code'], McpServer::METHOD_NOT_FOUND, 'unknown method -> -32601' );
eq( json_decode( $s->handleJson( 'not json' ), TRUE )['error']['code'], McpServer::PARSE_ERROR, 'not JSON -> -32700' );
eq( json_decode( $s->handleJson( '[{"jsonrpc":"2.0","id":1,"method":"ping"}]' ), TRUE )['error']['code'], McpServer::INVALID_REQUEST, 'batch -> -32600' );
eq( json_decode( $s->handleJson( '{"jsonrpc":"1.0","id":1,"method":"ping"}' ), TRUE )['error']['code'], McpServer::INVALID_REQUEST, 'wrong jsonrpc version -> -32600' );
// modern requests (MCP 2026-07-28): version and client capabilities in params._meta, no handshake
$modern = function( string $method, array $params = array(), $version = '2026-07-28', $caps = TRUE ) use ( $call ) {
    $meta = array( 'io.modelcontextprotocol/protocolVersion' => $version, 'io.modelcontextprotocol/clientInfo' => array( 'name' => 't', 'version' => '1' ) );
    if( $caps )
        $meta['io.modelcontextprotocol/clientCapabilities'] = new stdClass();
    return $call( $method, $params + array( '_meta' => $meta ) );
};
$r = $modern( 'server/discover' );
eq( array( $r['result']['resultType'] ?? null, $r['result']['supportedVersions'] ?? null, isset( $r['result']['capabilities']['tools'] ),
        $r['result']['_meta']['io.modelcontextprotocol/serverInfo'] ?? null, $r['result']['instructions'] ?? null, $r['result']['ttlMs'] ?? null, $r['result']['cacheScope'] ?? null ),
    array( 'complete', array( '2026-07-28' ), TRUE, array( 'name' => 'test', 'version' => '1.0' ), 'how to use it', 300000, 'private' ),
    'modern: server/discover - versions, tools capability, server info in _meta, instructions, ttlMs / cacheScope' );
$r = $modern( 'tools/list' );
eq( array( $r['result']['resultType'] ?? null, count( $r['result']['tools'] ?? array() ), $r['result']['ttlMs'] ?? null, $r['result']['cacheScope'] ?? null,
        isset( $r['result']['_meta']['io.modelcontextprotocol/serverInfo'] ) ),
    array( 'complete', 5, 300000, 'private', TRUE ), 'modern: tools/list with resultType, ttlMs, cacheScope private (tools depend on the token), server info' );
$r = $modern( 'tools/call', array( 'name' => 'echo', 'arguments' => array( 'text' => 'hi' ) ) );
eq( array( $r['result']['resultType'] ?? null, $r['result']['structuredContent'] ?? null, isset( $r['result']['_meta']['io.modelcontextprotocol/serverInfo'] ) ),
    array( 'complete', array( 'text' => 'hi' ), TRUE ), 'modern: tools/call with resultType and server info' );
eq( $modern( 'tools/call', array( 'name' => 'fails' ) )['result']['resultType'] ?? null, 'complete', 'modern: a tool error is a complete result too' );
$r = $modern( 'tools/list', array(), '1900-01-01' );
eq( array( $r['error']['code'] ?? null, $r['error']['data']['requested'] ?? null, $r['error']['data']['supported'] ?? null ),
    array( McpServer::UNSUPPORTED_PROTOCOL_VERSION, '1900-01-01', array( '2026-07-28', '2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05' ) ),
    'modern: unknown version -> -32022 with the supported versions' );
eq( $modern( 'tools/list', array(), '2025-11-25' )['error']['code'] ?? null, McpServer::UNSUPPORTED_PROTOCOL_VERSION, 'modern: a legacy version in _meta -> -32022 (legacy only with initialize)' );
eq( $modern( 'tools/list', array(), '2026-07-28', FALSE )['error']['code'] ?? null, McpServer::INVALID_PARAMS, 'modern: client capabilities missing in _meta -> -32602' );
eq( array( $modern( 'initialize' )['error']['code'] ?? null, $modern( 'ping' )['error']['code'] ?? null ), array( McpServer::METHOD_NOT_FOUND, McpServer::METHOD_NOT_FOUND ),
    'modern: initialize and ping do not exist in 2026-07-28' );
eq( array( isset( $call( 'tools/list' )['result']['resultType'] ), $call( 'server/discover' )['result']['supportedVersions'] ?? null ), array( FALSE, array( '2026-07-28' ) ),
    'legacy request: results as before (no resultType); server/discover answered as well' );
// Streamable HTTP: headers against the body (handleHttp)
$hdr = function( array $h ) { return function( string $n ) use ( $h ) { foreach( $h as $k => $v ) if( strcasecmp( $k, $n ) === 0 ) return $v; return null; }; };
$body = function( string $method, array $params = array(), $version = '2026-07-28' ) {
    return json_encode( array( 'jsonrpc' => '2.0', 'id' => 7, 'method' => $method, 'params' => $params + array( '_meta' => array(
        'io.modelcontextprotocol/protocolVersion' => $version, 'io.modelcontextprotocol/clientCapabilities' => new stdClass() ) ) ) );
};
$st = function( array $r ) { return array( $r[0], json_decode( (string)$r[1], TRUE )['error']['code'] ?? 'ok' ); };
$ok = array( 'MCP-Protocol-Version' => '2026-07-28', 'Mcp-Method' => 'tools/call', 'Mcp-Name' => 'echo' );
$echo = $body( 'tools/call', array( 'name' => 'echo', 'arguments' => array( 'text' => 'hi' ) ) );
eq( array( $st( $s->handleHttp( $echo, $hdr( $ok ) ) ), $st( $s->handleHttp( $echo, $hdr( array( 'mcp-protocol-version' => '2026-07-28', 'MCP-METHOD' => 'tools/call', 'mcp-name' => 'echo' ) ) ) ),
        $st( $s->handleHttp( $echo, $hdr( array( 'Mcp-Name' => '=?base64?' . base64_encode( 'echo' ) . '?=' ) + $ok ) ) ) ),
    array( array( 200, 'ok' ), array( 200, 'ok' ), array( 200, 'ok' ) ), 'HTTP modern: headers match the body (names case-insensitive, Mcp-Name base64 sentinel decoded)' );
$bad = array();
foreach( array( array( 'MCP-Protocol-Version' => null ), array( 'MCP-Protocol-Version' => '2025-11-25' ), array( 'Mcp-Method' => null ), array( 'Mcp-Method' => 'tools/list' ),
        array( 'Mcp-Name' => null ), array( 'Mcp-Name' => 'plain' ), array( 'Mcp-Name' => '=?base64?***?=' ) ) as $change )
    $bad[] = $st( $s->handleHttp( $echo, $hdr( array_filter( $change + $ok, function( $v ) { return $v !== null; } ) ) ) );
eq( $bad, array_fill( 0, 7, array( 400, McpServer::HEADER_MISMATCH ) ),
    'HTTP modern: missing / wrong MCP-Protocol-Version, Mcp-Method, Mcp-Name (also invalid base64) -> 400 HeaderMismatch -32020' );
eq( array( $st( $s->handleHttp( $body( 'tools/list', array(), '1900-01-01' ), $hdr( array( 'MCP-Protocol-Version' => '1900-01-01', 'Mcp-Method' => 'tools/list' ) ) ) ),
        $st( $s->handleHttp( $body( 'resources/list' ), $hdr( array( 'MCP-Protocol-Version' => '2026-07-28', 'Mcp-Method' => 'resources/list' ) ) ) ),
        $st( $s->handleHttp( $body( 'server/discover' ), $hdr( array( 'MCP-Protocol-Version' => '2026-07-28', 'Mcp-Method' => 'server/discover' ) ) ) ) ),
    array( array( 400, McpServer::UNSUPPORTED_PROTOCOL_VERSION ), array( 404, McpServer::METHOD_NOT_FOUND ), array( 200, 'ok' ) ),
    'HTTP modern: unsupported version -> 400 -32022, unknown method -> 404 -32601, server/discover -> 200' );
$legacy = '{"jsonrpc":"2.0","id":3,"method":"tools/list"}';
eq( array( $st( $s->handleHttp( $legacy, $hdr( array() ) ) ), $st( $s->handleHttp( $legacy, $hdr( array( 'MCP-Protocol-Version' => '2025-06-18' ) ) ) ),
        $st( $s->handleHttp( $legacy, $hdr( array( 'MCP-Protocol-Version' => '2026-07-28' ) ) ) ), $st( $s->handleHttp( $legacy, $hdr( array( 'MCP-Protocol-Version' => '1999-01-01' ) ) ) ),
        $s->handleHttp( '{"jsonrpc":"2.0","method":"notifications/initialized"}', $hdr( array() ) ) ),
    array( array( 200, 'ok' ), array( 200, 'ok' ), array( 400, McpServer::HEADER_MISMATCH ), array( 400, McpServer::UNSUPPORTED_PROTOCOL_VERSION ), array( 202, null ) ),
    'HTTP legacy: without header / legacy version as before; 2026-07-28 without _meta -> 400 HeaderMismatch; unknown version -> 400 -32022 (a modern client recognises it); notification 202' );
// stdio: one message per line, answers one per line, nothing for a notification
$in = fopen( 'php://memory', 'w+' );
fwrite( $in, '{"jsonrpc":"2.0","id":1,"method":"ping"}' . "\n\n" . '{"jsonrpc":"2.0","method":"notifications/initialized"}' . "\n" . '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"plain"}}' . "\n" );
rewind( $in );
$out = fopen( 'php://memory', 'w+' );
$s->runStdio( $in, $out );
rewind( $out );
$lines = array_map( function( $l ) { return json_decode( $l, TRUE )['id']; }, array_filter( explode( "\n", stream_get_contents( $out ) ) ) );
eq( array_values( $lines ), array( 1, 2 ), 'stdio: one answer per request line, none for the notification / an empty line' );

// ---- 2. config-viewer
foreach( array( 'pdo_sqlite', 'pcntl', 'posix' ) as $ext )
    if( !extension_loaded( $ext ) )
    {
        print "SKIPPED part 2: PHP extension " . $ext . " missing\n";
        finish();
    }
$tmp = sys_get_temp_dir() . '/viewer-mcp-' . getmypid();
$data = $tmp . '/data';
mkdir( $data, 0700, TRUE );
$env = array( 'PANOSPHP_VIEWER_DATA' => $data, 'PATH' => (string)getenv( 'PATH' ), 'PANOSPHP_VIEWER_ALLOW_HTTP' => '1' );
$null = array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) );
foreach( array( array( 'bob' ), array( 'alice', 'admin' ) ) as $u )
    proc_close( proc_open( array_merge( array( PHP_BINARY, $viewer . '/bin/user.php', 'add' ), $u ), $null, $pipes, null, $env + array( 'VIEWER_PASSWORD' => $u[0] . '-secret-12' ) ) );
// public PANW data of the installation: eol-hardware from a synthetic page (no internet)
require_once $repo . '/lib/misc-classes/PanwData.php';
PanwData::update( $data . '/central/panw-data', 'eol-hardware', function( string $url ) {
    $tr = function( array $c ) { return '<tr><td>' . implode( '</td><td>', $c ) . '</td></tr>'; };
    return '<html><body><table>' . $tr( array( 'End-of-Sale Product', 'End-of-Sale Date', 'End-of-Life Date', 'Resources', 'Last Supported OS', 'Recommended Replacement' ) )
        . $tr( array( 'PAN-PA-3220', 'August 31, 2023', 'August 31, 2028', '', 'PAN-OS 11.1', 'PA-3410' ) )
        . $tr( array( 'PAN-PA-200', 'October 31, 2017', 'October 31, 2021', '', 'PAN-OS 8.1', 'PA-220' ) )
        . $tr( array( 'PAN-PA-5220', 'August 31, 2023', 'August 31, 2028', '', 'PAN-OS 11.1', 'PA-5410' ) ) . '</table></body></html>';
} );
$service = proc_open( array( PHP_BINARY, $viewer . '/bin/service.php' ), $null, $pipes, $viewer, $env );
for( $i = 0; $i < 50 && !file_exists( $data . '/service.sock' ); $i++ )
    usleep( 100000 );
$jobs = proc_open( array( PHP_BINARY, $viewer . '/bin/jobs.php' ), $null, $pipes, $viewer, $env + array( 'PANOSPHP_VIEWER_JOBS' => '1' ) );
$sock = stream_socket_server( 'tcp://127.0.0.1:0' );
$port = (int)substr( strrchr( stream_socket_get_name( $sock, FALSE ), ':' ), 1 );
fclose( $sock );
$server = proc_open( array( PHP_BINARY, '-d', 'upload_max_filesize=200M', '-d', 'post_max_size=210M', '-S', '127.0.0.1:' . $port, '-t', $viewer, $viewer . '/router.php' ),
    $null, $pipes, $viewer, $env + array( 'PHP_CLI_SERVER_WORKERS' => '4' ) );
register_shutdown_function( function() use ( $server, $service, $jobs, $tmp, $data ) {
    foreach( glob( $data . '/projects/*/work/*.pid' ) ?: array() as $f )
        @posix_kill( (int)file_get_contents( $f ), SIGKILL );
    foreach( array( $server, $service, $jobs ) as $p ) { proc_terminate( $p ); proc_close( $p ); }
    exec( 'rm -rf ' . escapeshellarg( $tmp ) );
} );
$base = 'http://127.0.0.1:' . $port . '/api.php/';
for( $i = 0; $i < 50 && @file_get_contents( 'http://127.0.0.1:' . $port . '/index.html' ) === FALSE; $i++ )
    usleep( 100000 );

/** @return array [ status, decoded JSON or raw body, headers ] */
function http( string $method, string $path, array $headers = array(), ?string $content = null ): array
{
    global $base;
    $ctx = stream_context_create( array( 'http' => array( 'method' => $method, 'header' => implode( "\r\n", $headers ), 'content' => $content, 'ignore_errors' => TRUE, 'timeout' => 300 ) ) );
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
// alice: project, version, token (REST, as a person does it in the browser)
$r = http( 'POST', 'login', array( 'Content-Type: application/json' ), json_encode( array( 'user' => 'alice', 'password' => 'alice-secret-12' ) ) );
$sess = array( 'Cookie: ' . $r[2], 'X-CSRF-Token: ' . $r[1]['csrf'] );
$pid = http( 'POST', 'projects', array_merge( $sess, array( 'Content-Type: application/json' ) ), json_encode( array( 'name' => 'mcp' ) ) )[1]['pid'];
$b = '----mcptest';
$r = http( 'POST', 'projects/' . $pid . '/configs', array_merge( $sess, array( 'Content-Type: multipart/form-data; boundary=' . $b ) ),
    "--" . $b . "\r\nContent-Disposition: form-data; name=\"config\"; filename=\"panorama.xml\"\r\nContent-Type: text/xml\r\n\r\n" . file_get_contents( $repo . '/tests/input/panorama-10.0-merger.xml' ) . "\r\n--" . $b . "--\r\n" );
$cid = $r[1]['cid'] ?? null;
eq( array( $r[0], is_string( $cid ) ), array( 201, TRUE ), 'setup: version uploaded' );
$token = http( 'POST', 'projects/' . $pid . '/tokens', array_merge( $sess, array( 'Content-Type: application/json' ) ), json_encode( array( 'label' => 'mcp', 'role' => 'read', 'days' => 1 ) ) )[1]['token'] ?? null;
eq( is_string( $token ) && strpos( $token, 'pvt_' ) === 0, TRUE, 'setup: API token' );
// a second project of alice the token must not see
$pid2 = http( 'POST', 'projects', array_merge( $sess, array( 'Content-Type: application/json' ) ), json_encode( array( 'name' => 'other' ) ) )[1]['pid'];
$mcpSwitch = function( bool $on, array $headers ) use ( $pid ) {
    return http( 'PUT', 'projects/' . $pid . '/mcp', array_merge( $headers, array( 'Content-Type: application/json' ) ), json_encode( array( 'enabled' => $on ) ) );
};

$rpcId = 0;
$mcp = function( string $method, $params = null, array $extra = array() ) use ( &$token, &$rpcId ) {
    $m = array( 'jsonrpc' => '2.0', 'id' => ++$rpcId, 'method' => $method );
    if( $params !== null ) $m['params'] = $params;
    return http( 'POST', 'mcp', array_merge( array( 'Authorization: Bearer ' . $token, 'Content-Type: application/json', 'Accept: application/json, text/event-stream' ), $extra ), json_encode( $m ) );
};
$tool = function( string $name, array $args = array() ) use ( $mcp ) {
    $r = $mcp( 'tools/call', array( 'name' => $name, 'arguments' => (object)$args ) );
    return $r[1]['result'] ?? $r;
};

// transport
eq( http( 'POST', 'mcp', array( 'Content-Type: application/json' ), '{"jsonrpc":"2.0","id":1,"method":"ping"}' )[0], 401, 'mcp: without API token -> 401' );
eq( http( 'POST', 'mcp', array_merge( $sess, array( 'Content-Type: application/json' ) ), '{"jsonrpc":"2.0","id":1,"method":"ping"}' )[0], 401, 'mcp: a browser session is not enough (API token only)' );
eq( http( 'POST', 'mcp', array( 'Authorization: Bearer pvt_' . str_repeat( '0', 16 ) . '_' . str_repeat( '0', 64 ) ), '{"jsonrpc":"2.0","id":1,"method":"ping"}' )[0], 401, 'mcp: unknown token -> 401' );
eq( http( 'GET', 'mcp', array( 'Authorization: Bearer ' . $token ) )[0], 405, 'mcp: GET (server stream) -> 405' );
eq( $mcp( 'ping', null, array( 'Origin: https://evil.example' ) )[0], 403, 'mcp: Origin of another site -> 403' );
$r = $mcp( 'ping', null, array( 'MCP-Protocol-Version: 1999-01-01' ) );
eq( array( $r[0], $r[1]['error']['code'] ?? null ), array( 400, McpServer::UNSUPPORTED_PROTOCOL_VERSION ), 'mcp: unsupported MCP-Protocol-Version -> 400 UnsupportedProtocolVersion (JSON-RPC)' );
eq( http( 'DELETE', 'mcp', array( 'Authorization: Bearer ' . $token ) )[0], 405, 'mcp: DELETE (end of a session, none here) -> 405' );
// modern client (2026-07-28): no initialize, _meta and the headers on every request
$modernHttp = function( string $method, array $params = array(), array $extra = array() ) use ( &$token, &$rpcId ) {
    $m = array( 'jsonrpc' => '2.0', 'id' => ++$rpcId, 'method' => $method, 'params' => $params + array( '_meta' => array(
        'io.modelcontextprotocol/protocolVersion' => '2026-07-28', 'io.modelcontextprotocol/clientCapabilities' => new stdClass(),
        'io.modelcontextprotocol/clientInfo' => array( 'name' => 'test', 'version' => '1' ) ) ) );
    $h = array( 'Authorization: Bearer ' . $token, 'Content-Type: application/json', 'Accept: application/json, text/event-stream',
        'MCP-Protocol-Version: 2026-07-28', 'Mcp-Method: ' . $method );
    if( isset( $params['name'] ) && !preg_grep( '/^Mcp-Name:/i', $extra ) )
        $h[] = 'Mcp-Name: ' . $params['name'];
    return http( 'POST', 'mcp', array_merge( $h, $extra ), json_encode( $m ) );
};
$r = $modernHttp( 'server/discover' );
eq( array( $r[0], $r[1]['result']['supportedVersions'] ?? null, $r[1]['result']['_meta']['io.modelcontextprotocol/serverInfo']['name'] ?? null, $r[1]['result']['cacheScope'] ?? null ),
    array( 200, array( '2026-07-28' ), 'pan-os-php-config-viewer', 'private' ), 'mcp modern: server/discover without initialize' );
$r = $modernHttp( 'tools/list' );
eq( array( $r[0], $r[1]['result']['resultType'] ?? null, count( $r[1]['result']['tools'] ?? array() ) > 20 ), array( 200, 'complete', TRUE ), 'mcp modern: tools/list' );
$r = $modernHttp( 'tools/call', array( 'name' => 'list_panw_sources', 'arguments' => new stdClass() ) );
eq( array( $r[0], $r[1]['result']['resultType'] ?? null, $r[1]['result']['isError'] ?? null ), array( 200, 'complete', FALSE ), 'mcp modern: tools/call' );
$r = $modernHttp( 'tools/call', array( 'name' => 'list_panw_sources', 'arguments' => new stdClass() ), array( 'Mcp-Name: list_projects' ) );
eq( array( $r[0], $r[1]['error']['code'] ?? null ), array( 400, McpServer::HEADER_MISMATCH ), 'mcp modern: Mcp-Name other than the tool of the body -> 400 HeaderMismatch' );
eq( array( $modernHttp( 'ping' )[0], $modernHttp( 'ping' )[1]['error']['code'] ?? null ), array( 404, McpServer::METHOD_NOT_FOUND ), 'mcp modern: ping (removed in 2026-07-28) -> 404 -32601' );
$r = $mcp( 'initialize', array( 'protocolVersion' => '2025-06-18', 'capabilities' => new stdClass(), 'clientInfo' => array( 'name' => 'test', 'version' => '1' ) ) );
eq( array( $r[0], $r[1]['result']['protocolVersion'] ?? null, $r[1]['result']['serverInfo']['name'] ?? null ), array( 200, '2025-06-18', 'pan-os-php-config-viewer' ), 'mcp: initialize' );
$r = http( 'POST', 'mcp', array( 'Authorization: Bearer ' . $token, 'Content-Type: application/json' ), '{"jsonrpc":"2.0","method":"notifications/initialized"}' );
eq( array( $r[0], $r[1] ), array( 202, '' ), 'mcp: notification -> 202 without body' );
eq( $mcp( 'ping', null, array( 'MCP-Protocol-Version: 2025-06-18' ) )[1]['result'] ?? null, array(), 'mcp: ping' );
$names = array_column( $mcp( 'tools/list' )[1]['result']['tools'] ?? array(), 'name' );
eq( $names, array( 'list_projects', 'list_configs', 'list_locations', 'list_types', 'describe_type', 'query_objects', 'get_object', 'where_used',
    'list_project_files', 'run_stats', 'run_playbook', 'run_diff', 'run_merger_report', 'list_runs', 'get_run', 'get_run_file', 'compare_stats', 'diff_view',
    'change', 'pending_changes', 'export_changes_playbook', 'undo_change', 'discard_changes', 'save_version', 'save_run_result', 'run_object_merger', 'run_rule_merger',
    'list_panw_sources', 'query_panw_data', 'list_keys', 'run_import', 'device_dry_run', 'device_apply', 'device_commit', 'device_push' ), 'mcp: tools/list' );
$notRo = array();
foreach( $mcp( 'tools/list' )[1]['result']['tools'] as $t )
    if( ( $t['annotations']['readOnlyHint'] ?? null ) !== TRUE )
        $notRo[] = $t['name'] . ( ( $t['annotations']['destructiveHint'] ?? null ) === FALSE ? '' : ' (destructive?)' );
eq( $notRo, array( 'run_stats', 'run_playbook', 'run_diff', 'run_merger_report', 'change', 'undo_change', 'discard_changes (destructive?)', 'save_version', 'save_run_result',
    'run_object_merger', 'run_rule_merger', 'run_import', 'device_dry_run', 'device_apply (destructive?)', 'device_commit (destructive?)', 'device_push (destructive?)' ),
    'mcp: read only tools marked; destructive: discard_changes and writing to a device' );

// ---- step 7: MCP off by default - every tool of the project refused, the public PANW data not
eq( http( 'GET', 'projects/' . $pid, $sess )[1]['mcp'] ?? null, FALSE, 'MCP switch: off for a new project' );
$r = $tool( 'list_configs', array( 'project' => $pid ) );
eq( array( $r['isError'] ?? null, strpos( (string)( $r['content'][0]['text'] ?? '' ), 'MCP is off for this project' ) ), array( TRUE, 0 ), 'MCP off: a tool of the project -> "MCP is off for this project"' );
eq( $tool( 'query_objects', array( 'project' => $pid, 'config' => $cid, 'type' => 'address' ) )['isError'] ?? null, TRUE, 'MCP off: query_objects refused' );
eq( $tool( 'list_projects' )['structuredContent']['projects'][0]['mcp'] ?? null, FALSE, 'MCP off: list_projects shows it' );
eq( $tool( 'list_panw_sources' )['isError'] ?? null, FALSE, 'MCP off: the public PANW data are always allowed' );
eq( array( $mcpSwitch( TRUE, array( 'Authorization: Bearer ' . $token ) )[0], http( 'GET', 'projects/' . $pid, $sess )[1]['mcp'] ?? null ), array( 403, FALSE ),
    'MCP switch: a token can not turn it on (owner only)' );
eq( array( $mcpSwitch( TRUE, $sess )[0], http( 'GET', 'projects/' . $pid, $sess )[1]['mcp'] ?? null ), array( 200, TRUE ), 'MCP switch: the owner turns it on' );

// tools
$r = $tool( 'list_projects' );
eq( array_column( $r['structuredContent']['projects'] ?? array(), 'pid' ), array( $pid ), 'list_projects: only the project of the token' );
$r = $tool( 'list_configs', array( 'project' => $pid ) );
eq( array_column( $r['structuredContent']['configs'] ?? array(), 'cid' ), array( $cid ), 'list_configs: the uploaded version' );
eq( $tool( 'list_configs', array( 'project' => $pid2 ) )['isError'] ?? null, TRUE, 'list_configs: another project of the same user -> error (the token is bound to its project)' );
eq( $tool( 'list_configs', array( 'project' => $pid2 ) )['content'][0]['text'] ?? null, 'not found', 'list_configs: the error is "not found" (as the REST answer)' );
$r = $tool( 'list_locations', array( 'project' => $pid, 'config' => $cid ) );
$locs = array_column( $r['structuredContent']['locations'] ?? array(), 'name' );
eq( in_array( 'shared', $locs, TRUE ) && count( $locs ) > 1, TRUE, 'list_locations: shared and the device groups (' . implode( ', ', $locs ) . ')' );
$types = array_column( $tool( 'list_types' )['structuredContent']['types'] ?? array(), 'type' );
eq( count( array_intersect( array( 'address', 'service', 'tag', 'rule' ), $types ) ), 4, 'list_types: address, service, tag, rule' );
$r = $tool( 'describe_type', array( 'type' => 'address' ) );
eq( array( isset( $r['structuredContent']['filters']['name'] ), $r['structuredContent']['resource'] ?? null ), array( TRUE, 'addresses' ), 'describe_type: filters of address' );
eq( $tool( 'describe_type', array( 'type' => 'nope' ) )['isError'] ?? null, TRUE, 'describe_type: unknown type -> tool error' );

$r = $tool( 'query_objects', array( 'project' => $pid, 'config' => $cid, 'type' => 'address', 'location' => 'any', 'limit' => 2 ) );
$all = $r['structuredContent']['total'] ?? 0;
eq( array( $r['isError'] ?? null, count( $r['structuredContent']['items'] ?? array() ), $all > 2 ), array( FALSE, 2, TRUE ), 'query_objects: paged (limit 2 of ' . $all . ')' );
$first = $r['structuredContent']['items'][0] ?? array();
$r = $tool( 'query_objects', array( 'project' => $pid, 'config' => $cid, 'type' => 'address', 'filter' => '(name eq ' . ( $first['name'] ?? 'x' ) . ')' ) );
eq( array_unique( array_column( $r['structuredContent']['items'] ?? array(), 'name' ) ), array( $first['name'] ?? 'x' ), 'query_objects: with a filter' );
$r = $tool( 'query_objects', array( 'project' => $pid, 'config' => $cid, 'type' => 'address', 'model' => 'scm-v1', 'limit' => 1 ) );
eq( array( $r['isError'] ?? null, $r['structuredContent']['model'] ?? null ), array( FALSE, 'scm-v1' ), 'query_objects: model scm-v1' );
eq( $tool( 'query_objects', array( 'project' => $pid, 'config' => $cid, 'type' => 'address', 'limit' => 100000 ) )['content'][0]['text'] ?? null, 'argument limit: 1 - 500', 'query_objects: limit at most 500' );
eq( $tool( 'query_objects', array( 'project' => $pid, 'config' => $cid, 'type' => 'address', 'filter' => '(name eq' ) )['isError'] ?? null, TRUE, 'query_objects: a broken filter -> tool error' );

$r = $tool( 'get_object', array( 'project' => $pid, 'config' => $cid, 'type' => 'address', 'location' => $first['location'] ?? 'shared', 'name' => $first['name'] ?? 'x' ) );
eq( array( $r['isError'] ?? null, strpos( json_encode( $r['structuredContent'] ?? null ), $first['name'] ?? 'x' ) !== FALSE ), array( FALSE, TRUE ), 'get_object: the object' );
$r = $tool( 'where_used', array( 'project' => $pid, 'config' => $cid, 'type' => 'address', 'location' => $first['location'] ?? 'shared', 'name' => $first['name'] ?? 'x' ) );
eq( array( $r['isError'] ?? null, isset( $r['structuredContent']['objects'] ) ), array( FALSE, TRUE ), 'where_used: references of the object' );

// ---- 3. runs (step 2)
// a playbook file of the project (uploaded by alice) and a second version
$steps = array( array( 'type' => 'address', 'actions' => 'actions=description-Append:-mcp', 'filter' => 'filter=(name eq ' . ( $first['name'] ?? 'x' ) . ')', 'location' => 'location=any' ),
    array( 'type' => 'stats', 'actions' => 'actions=display-bpa', 'location' => 'location=any', 'json-to-folder' => 'json-to-folder', 'debugapi' => 'debugapi' ) );
$b = '----mcpfile';
$r = http( 'POST', 'projects/' . $pid . '/files?kind=playbook', array_merge( $sess, array( 'Content-Type: multipart/form-data; boundary=' . $b ) ),
    "--" . $b . "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"pb.json\"\r\nContent-Type: application/json\r\n\r\n" . json_encode( array( 'command' => $steps ) ) . "\r\n--" . $b . "--\r\n" );
$fid = $r[1]['fid'] ?? null;
eq( array( $r[0], is_string( $fid ) ), array( 201, TRUE ), 'setup: playbook file of the project' );
$files = $tool( 'list_project_files', array( 'project' => $pid ) )['structuredContent'] ?? array();
eq( array_column( $files['files'] ?? array(), 'fid' ), array( $fid ), 'list_project_files: the playbook file' );
eq( isset( $files['predefined_playbooks'] ), TRUE, 'list_project_files: the predefined playbooks (list)' );

$r = $tool( 'run_stats', array( 'project' => $pid, 'config' => $cid, 'wait' => 60 ) );
$stats1 = $r['structuredContent']['jid'] ?? null;
eq( array( $r['isError'] ?? null, $r['structuredContent']['type'] ?? null, $r['structuredContent']['state'] ?? null ), array( FALSE, 'stats', 'done' ), 'run_stats: started, waited until done' );
eq( in_array( 'json/debugAPI_string.json', array_column( $r['structuredContent']['files'] ?? array(), 'name' ), TRUE ), TRUE, 'run_stats: result file of the figures' );
eq( count( array_filter( $r['structuredContent']['args'] ?? array(), function( $a ) { return strpos( $a, 'x-' ) === 0; } ) ), 0, 'run_stats: no internal arguments of the runner' );

$r = $tool( 'run_playbook', array( 'project' => $pid, 'config' => $cid, 'playbook' => $fid ) );
$pbRun = $r['structuredContent']['jid'] ?? null;
eq( array( $r['isError'] ?? null, in_array( $r['structuredContent']['state'] ?? null, array( 'queued', 'running', 'done' ), TRUE ) ), array( FALSE, TRUE ), 'run_playbook: started, answer at once without wait' );
$r = $tool( 'get_run', array( 'project' => $pid, 'run' => (string)$pbRun, 'wait' => 60 ) );
$pbFiles = array_column( $r['structuredContent']['files'] ?? array(), 'name' );
eq( array( $r['structuredContent']['state'] ?? null, in_array( 'out.xml', $pbFiles, TRUE ), in_array( 'run.log', $pbFiles, TRUE ) ), array( 'done', TRUE, TRUE ), 'get_run: waited, result files (out.xml, run.log)' );
eq( $tool( 'list_configs', array( 'project' => $pid ) )['structuredContent']['configs'][0]['cid'] ?? null, $cid, 'run_playbook: the version is not changed (no new version)' );

// a result file in parts: two parts joined = the whole file
$p1 = $tool( 'get_run_file', array( 'project' => $pid, 'run' => (string)$pbRun, 'name' => 'out.xml', 'length' => 1000 ) )['structuredContent'] ?? array();
$p2 = $tool( 'get_run_file', array( 'project' => $pid, 'run' => (string)$pbRun, 'name' => 'out.xml', 'offset' => $p1['next_offset'] ?? 0, 'length' => 262144 ) )['structuredContent'] ?? array();
eq( array( strlen( $p1['content'] ?? '' ), $p1['offset'] ?? null, $p1['next_offset'] ?? null ), array( 1000, 0, 1000 ), 'get_run_file: first part (offset, next_offset)' );
eq( strpos( ( $p1['content'] ?? '' ) . ( $p2['content'] ?? '' ), '-mcp' ) !== FALSE && ( $p2['size'] ?? 0 ) === strlen( ( $p1['content'] ?? '' ) . ( $p2['content'] ?? '' ) ) && array_key_exists( 'next_offset', $p2 ) && $p2['next_offset'] === null,
    TRUE, 'get_run_file: parts joined = the whole file (with the change of the playbook), next_offset null at the end' );
eq( $tool( 'get_run_file', array( 'project' => $pid, 'run' => (string)$pbRun, 'name' => '../../../etc/passwd' ) )['isError'] ?? null, TRUE, 'get_run_file: only files of the run' );
eq( $tool( 'get_run_file', array( 'project' => $pid, 'run' => (string)$pbRun, 'name' => 'out.xml', 'length' => 10000000 ) )['content'][0]['text'] ?? null, 'argument length: 1 - 262144', 'get_run_file: length limited' );

// compare: the stats run and the stats step of the playbook
$r = $tool( 'compare_stats', array( 'project' => $pid, 'run' => (string)$stats1, 'other' => (string)$pbRun ) );
eq( $r['isError'] ?? null, FALSE, 'compare_stats: stats run vs. playbook run with a stats step' );

// diff: the version against the result of the playbook - a second version is the result saved by alice (REST)
$r = http( 'POST', 'projects/' . $pid . '/runs/' . $pbRun . '/save', array_merge( $sess, array( 'Content-Type: application/json' ) ), '{}' );
$cid2 = $r[1]['cid'] ?? null;
eq( array( $r[0], is_string( $cid2 ) ), array( 201, TRUE ), 'setup: result of the playbook saved as a second version (REST, alice)' );
$r = $tool( 'run_diff', array( 'project' => $pid, 'config' => $cid, 'other' => (string)$cid2, 'setcommands' => TRUE, 'wait' => 60 ) );
$diff = $r['structuredContent']['jid'] ?? null;
eq( array( $r['isError'] ?? null, $r['structuredContent']['state'] ?? null, in_array( 'set-commands.txt', array_column( $r['structuredContent']['files'] ?? array(), 'name' ), TRUE ) ),
    array( FALSE, 'done', TRUE ), 'run_diff: two versions, with set commands' );
$r = $tool( 'diff_view', array( 'project' => $pid, 'run' => (string)$diff ) );
eq( array( $r['isError'] ?? null, strpos( json_encode( $r['structuredContent'] ?? null ), $first['name'] ?? 'x' ) !== FALSE ), array( FALSE, TRUE ), 'diff_view: the changed object' );
eq( $tool( 'run_diff', array( 'project' => $pid, 'config' => $cid, 'other' => $cid ) )['isError'] ?? null, TRUE, 'run_diff: the same version twice -> tool error (check of the viewer)' );

$r = $tool( 'run_merger_report', array( 'project' => $pid, 'config' => $cid, 'objecttype' => 'address', 'wait' => 60 ) );
eq( array( $r['isError'] ?? null, $r['structuredContent']['state'] ?? null, in_array( 'merger.json', array_column( $r['structuredContent']['files'] ?? array(), 'name' ), TRUE ) ),
    array( FALSE, 'done', TRUE ), 'run_merger_report: done, merger.json' );
$runs = $tool( 'list_runs', array( 'project' => $pid ) )['structuredContent']['runs'] ?? array();
eq( array_column( $runs, 'type' ), array( 'merger-possible-report', 'diff', 'playbook', 'stats' ), 'list_runs: newest first' );
eq( $tool( 'run_stats', array( 'project' => $pid2, 'config' => $cid ) )['isError'] ?? null, TRUE, 'run_stats: not in another project of the user' );


// ---- 4. changes (step 3)
$addr = $first['name'] ?? 'x';
$loc = $first['location'] ?? 'shared';
// the read token: every change refused
$r = $tool( 'change', array( 'project' => $pid, 'config' => $cid, 'type' => 'address', 'location' => $loc, 'filter' => '(name eq ' . $addr . ')', 'actions' => 'description-Append:-ro' ) );
eq( $r['isError'] ?? null, TRUE, 'change: a token with role read is refused' );
eq( $tool( 'run_rule_merger', array( 'project' => $pid, 'config' => $cid ) )['isError'] ?? null, TRUE, 'run_rule_merger: a token with role read is refused' );
eq( $tool( 'save_run_result', array( 'project' => $pid, 'run' => (string)$pbRun ) )['isError'] ?? null, TRUE, 'save_run_result: a token with role read is refused' );
$readToken = $token;
$token = http( 'POST', 'projects/' . $pid . '/tokens', array_merge( $sess, array( 'Content-Type: application/json' ) ), json_encode( array( 'label' => 'mcp write', 'role' => 'write', 'days' => 1 ) ) )[1]['token'] ?? null;
eq( is_string( $token ), TRUE, 'setup: token with role write' );

$r = $tool( 'change', array( 'project' => $pid, 'config' => $cid, 'type' => 'address', 'location' => $loc, 'filter' => '(name eq ' . $addr . ')', 'actions' => 'description-Append:-viaMCP' ) );
eq( array( $r['isError'] ?? null, $r['structuredContent']['processed'] ?? null, count( $r['structuredContent']['changes'] ?? array() ) ), array( FALSE, 1, 1 ), 'change: one object changed, one entry in the change list' );
$o = $tool( 'get_object', array( 'project' => $pid, 'config' => $cid, 'type' => 'address', 'location' => $loc, 'name' => $addr ) );
eq( strpos( json_encode( $o['structuredContent'] ?? null ), '-viaMCP' ) !== FALSE, TRUE, 'change: the object in memory has the change' );
eq( $tool( 'change', array( 'project' => $pid, 'config' => $cid, 'type' => 'address', 'location' => $loc, 'actions' => 'exportToExcel:x.html' ) )['isError'] ?? null, TRUE,
    'change: an action that writes a file is not on the allow list' );
$p = $tool( 'pending_changes', array( 'project' => $pid, 'config' => $cid ) )['structuredContent'] ?? array();
eq( array( $p['dirty'] ?? null, $p['changes'][0]['actions'] ?? null ), array( TRUE, 'description-Append:-viaMCP' ), 'pending_changes: the change' );
$pb = $tool( 'export_changes_playbook', array( 'project' => $pid, 'config' => $cid ) )['structuredContent'] ?? array();
eq( $pb['command'][0]['actions'] ?? null, 'actions=description-Append:-viaMCP', 'export_changes_playbook: one step per change' );
$r = $tool( 'undo_change', array( 'project' => $pid, 'config' => $cid, 'index' => 0 ) );
eq( array( $r['isError'] ?? null, $r['structuredContent']['undone'] ?? null ), array( FALSE, TRUE ), 'undo_change: taken back' );
// (get_object has the history of the object - the undone change is in it: the fields of the list)
$o = $tool( 'query_objects', array( 'project' => $pid, 'config' => $cid, 'type' => 'address', 'location' => $loc, 'filter' => '(name eq ' . $addr . ')' ) );
eq( array( count( $o['structuredContent']['items'] ?? array() ), strpos( json_encode( $o['structuredContent']['items'] ?? null ), '-viaMCP' ) ), array( 1, FALSE ), 'undo_change: the object is as before' );
// discard: a change, then all thrown away
$tool( 'change', array( 'project' => $pid, 'config' => $cid, 'type' => 'address', 'location' => $loc, 'filter' => '(name eq ' . $addr . ')', 'actions' => 'description-Append:-gone' ) );
eq( $tool( 'discard_changes', array( 'project' => $pid, 'config' => $cid ) )['structuredContent']['discarded'] ?? null, TRUE, 'discard_changes' );
eq( $tool( 'pending_changes', array( 'project' => $pid, 'config' => $cid ) )['structuredContent']['dirty'] ?? null, FALSE, 'discard_changes: no unsaved change left' );
// save: a new version, the old one unchanged
$tool( 'change', array( 'project' => $pid, 'config' => $cid, 'type' => 'address', 'location' => $loc, 'filter' => '(name eq ' . $addr . ')', 'actions' => 'description-Append:-saved' ) );
$r = $tool( 'save_version', array( 'project' => $pid, 'config' => $cid ) );
$cid3 = $r['structuredContent']['config'] ?? null;
eq( array( $r['structuredContent']['saved'] ?? null, is_string( $cid3 ) && $cid3 !== $cid ), array( TRUE, TRUE ), 'save_version: a new version' );
$v = array_column( $tool( 'list_configs', array( 'project' => $pid ) )['structuredContent']['configs'] ?? array(), 'cid' );
eq( array( $v[0] ?? null, in_array( $cid, $v, TRUE ) ), array( $cid3, TRUE ), 'save_version: the new version is the newest, the old one is still there' );
$o = $tool( 'query_objects', array( 'project' => $pid, 'config' => (string)$cid3, 'type' => 'address', 'filter' => '(name eq ' . $addr . ')' ) );
eq( strpos( json_encode( $o['structuredContent'] ?? null ), '-saved' ) !== FALSE, TRUE, 'save_version: the new version has the change' );
// merger: on a copy, the result as a new version (once)
$r = $tool( 'run_object_merger', array( 'project' => $pid, 'config' => (string)$cid3, 'objecttype' => 'address', 'location' => 'any', 'wait' => 60 ) );
$om = $r['structuredContent']['jid'] ?? null;
eq( array( $r['isError'] ?? null, $r['structuredContent']['state'] ?? null, in_array( 'out.xml', array_column( $r['structuredContent']['files'] ?? array(), 'name' ), TRUE ) ),
    array( FALSE, 'done', TRUE ), 'run_object_merger: done, result out.xml' );
$r = $tool( 'save_run_result', array( 'project' => $pid, 'run' => (string)$om ) );
eq( array( $r['isError'] ?? null, is_string( $r['structuredContent']['config'] ?? null ) ), array( FALSE, TRUE ), 'save_run_result: the result as a new version' );
eq( $tool( 'save_run_result', array( 'project' => $pid, 'run' => (string)$om ) )['isError'] ?? null, TRUE, 'save_run_result: only once per run' );
eq( $tool( 'run_object_merger', array( 'project' => $pid, 'config' => (string)$cid3, 'dupalgorithm' => 'Nope' ) )['isError'] ?? null, TRUE, 'run_object_merger: algorithm checked' );
$r = $tool( 'run_rule_merger', array( 'project' => $pid, 'config' => (string)$cid3, 'additionalmatch' => array( 'tag' ), 'wait' => 60 ) );
eq( array( $r['isError'] ?? null, $r['structuredContent']['state'] ?? null ), array( FALSE, 'done' ), 'run_rule_merger: done' );
$token = $readToken;


// ---- 5. public PANW data (step 4c): the read token
$src = $tool( 'list_panw_sources' )['structuredContent']['sources'] ?? array();
$ids = array_column( $src, 'id' );
eq( array( in_array( 'eol-hardware', $ids, TRUE ), in_array( 'security-advisories', $ids, TRUE ), count( preg_grep( '/^(threat-vault|support-)/', $ids ) ) ), array( TRUE, TRUE, 0 ),
    'list_panw_sources: the public sources, none with a sign-in / key (Threat Vault, support portal)' );
$eh = array_values( array_filter( $src, function( $s ) { return $s['id'] === 'eol-hardware'; } ) )[0] ?? array();
eq( array( $eh['meta']['rows'] ?? null, isset( $eh['filters']['state'] ) ), array( 3, TRUE ), 'list_panw_sources: eol-hardware with its rows and filters' );
$r = $tool( 'query_panw_data', array( 'source' => 'eol-hardware', 'filters' => array( 'q' => 'PA-3220' ) ) );
eq( array( $r['isError'] ?? null, $r['structuredContent']['total'] ?? null, $r['structuredContent']['rows'][0]['replacement'] ?? null ), array( FALSE, 1, 'PA-3410' ), 'query_panw_data: with a filter' );
$r = $tool( 'query_panw_data', array( 'source' => 'eol-hardware', 'limit' => 2 ) );
eq( array( $r['structuredContent']['total'] ?? null, count( $r['structuredContent']['rows'] ?? array() ) ), array( 3, 2 ), 'query_panw_data: paged' );
eq( $tool( 'query_panw_data', array( 'source' => 'eol-hardware', 'filters' => array( 'nope' => 'x' ) ) )['isError'] ?? null, TRUE, 'query_panw_data: unknown filter -> tool error' );
eq( $tool( 'query_panw_data', array( 'source' => 'support-assets' ) )['isError'] ?? null, TRUE, 'query_panw_data: a source with sign-in is refused' );
eq( $tool( 'query_panw_data', array( 'source' => 'threat-vault' ) )['isError'] ?? null, TRUE, 'query_panw_data: a source with an API key is refused' );
eq( strpos( (string)( $tool( 'query_panw_data', array( 'source' => 'vm-series' ) )['content'][0]['text'] ?? '' ), 'no data of vm-series yet' ), 0, 'query_panw_data: a source without data -> says so' );

// ---- 6. the API keys of the user through a token (step 4): the user unlocks, the token gets at most that
$js = array_merge( $sess, array( 'Content-Type: application/json' ) );
$r = http( 'POST', 'keys', $js, json_encode( array( 'kind' => 'panos', 'target' => '192.0.2.10', 'label' => 'fw1', 'key' => 'LUFRPT1mcpTestSecretKey0815=' ) ) );
$kid = $r[1]['kid'] ?? null;
$kid2 = http( 'POST', 'keys', $js, json_encode( array( 'kind' => 'panos', 'target' => '192.0.2.11', 'key' => 'LUFRPT1mcpTestOtherKey4711=' ) ) )[1]['kid'] ?? null;
eq( array( is_string( $kid ), is_string( $kid2 ) ), array( TRUE, TRUE ), 'setup: two API keys of alice' );
eq( http( 'GET', 'keys', $sess )[1]['token_access']['perms'] ?? null, array(), 'keys: API tokens may use nothing by default' );
// the read token (no key permission): list_keys shows the keys, never a secret, and that nothing is allowed
$r = $tool( 'list_keys' );
$k1 = array_values( array_filter( $r['structuredContent']['keys'] ?? array(), function( $k ) use ( $kid ) { return $k['kid'] === $kid; } ) )[0] ?? array();
eq( array( $k1['target'] ?? null, $k1['perms'] ?? null, is_string( $k1['why'] ?? null ) ), array( '192.0.2.10', array(), TRUE ), 'list_keys: the key, no permission, the reason' );
eq( array( strpos( json_encode( $r ), 'mcpTestSecret' ), strpos( json_encode( $r ), '0815' ), isset( $k1['hint'] ) ), array( FALSE, FALSE, FALSE ), 'list_keys: never the secret or its last characters' );
eq( $tool( 'run_import', array( 'project' => $pid, 'kid' => (string)$kid ) )['isError'] ?? null, TRUE, 'run_import: a token with role read is refused' );
// a write token without key permission
$writeToken = http( 'POST', 'projects/' . $pid . '/tokens', $js, json_encode( array( 'label' => 'no keys', 'role' => 'write', 'days' => 1 ) ) )[1]['token'] ?? null;
$token = $writeToken;
$r = $tool( 'run_import', array( 'project' => $pid, 'kid' => (string)$kid ) );
eq( array( $r['isError'] ?? null, strpos( (string)( $r['content'][0]['text'] ?? '' ), 'may not use your API keys' ) !== FALSE ), array( TRUE, TRUE ), 'run_import: a token without key permission is refused' );
$token = $readToken;
// a token with key permission: only what the user unlocks
$r = http( 'POST', 'projects/' . $pid . '/tokens', $js, json_encode( array( 'label' => 'keys', 'role' => 'write', 'days' => 1, 'key_perms' => array( 'read' ) ) ) );
eq( $r[0], 403, 'token with key permission: refused while the user unlocks nothing' );
eq( http( 'PUT', 'keys/token-access', array( 'Authorization: Bearer ' . $readToken, 'Content-Type: application/json' ), json_encode( array( 'perms' => array( 'read' ) ) ) )[0], 404, 'token-access: never with a token' );
eq( http( 'PUT', 'keys/token-access', $js, json_encode( array( 'perms' => array( 'write' ) ) ) )[0], 400, 'token-access: only known permissions' );
eq( http( 'PUT', 'keys/token-access', $js, json_encode( array( 'perms' => array( 'read' ) ) ) )[0], 200, 'token-access: the user unlocks read in general' );
$r = http( 'POST', 'projects/' . $pid . '/tokens', $js, json_encode( array( 'label' => 'keys', 'role' => 'write', 'days' => 1, 'key_perms' => array( 'read' ) ) ) );
eq( array( $r[0], $r[1]['key_perms'] ?? null, array_key_exists( 'key_kids', $r[1] ) ? $r[1]['key_kids'] : 'missing' ), array( 201, array( 'read' ), null ), 'token with key permission read, all unlocked keys' );
$keyToken = $r[1]['token'] ?? null;
$listed = array_values( array_filter( http( 'GET', 'projects/' . $pid . '/tokens', $sess )[1]['tokens'] ?? array(), function( $t ) { return $t['label'] === 'keys'; } ) )[0] ?? array();
eq( $listed['key_perms'] ?? null, array( 'read' ), 'token list: with its key permission' );
$token = $keyToken;
$k1 = array_values( array_filter( $tool( 'list_keys' )['structuredContent']['keys'] ?? array(), function( $k ) use ( $kid ) { return $k['kid'] === $kid; } ) )[0] ?? array();
eq( $k1['perms'] ?? null, array( 'read' ), 'list_keys: read for this token' );
// past the permissions: stops at the network (off in the test) - the whole chain before it passed
$r = $tool( 'run_import', array( 'project' => $pid, 'kid' => (string)$kid ) );
$why = (string)( $r['content'][0]['text'] ?? '' );
eq( array( $r['isError'] ?? null, stripos( $why, 'network' ) !== FALSE, strpos( $why, 'API key' ) ), array( TRUE, TRUE, FALSE ), 'run_import: permissions pass, refused by the network rules' );
eq( $tool( 'run_import', array( 'project' => $pid, 'kid' => 'ffffffffffffffff' ) )['isError'] ?? null, TRUE, 'run_import: an unknown key' );
// per key: off overrides the general setting, the label stays
$r = http( 'PUT', 'keys/' . $kid, $js, json_encode( array( 'token_perms' => array() ) ) );
eq( array( $r[0], $r[1]['token_perms'] ?? null, $r[1]['token_unlocked'] ?? null, $r[1]['label'] ?? null ), array( 200, array(), array(), 'fw1' ), 'key: tokens off for this key, label kept' );
$r = $tool( 'run_import', array( 'project' => $pid, 'kid' => (string)$kid ) );
eq( array( $r['isError'] ?? null, strpos( (string)( $r['content'][0]['text'] ?? '' ), 'you have not unlocked' ) !== FALSE ), array( TRUE, TRUE ), 'run_import: the key is off for tokens -> refused at once' );
$r = http( 'PUT', 'keys/' . $kid, $js, json_encode( array( 'token_perms' => null ) ) );
eq( array( $r[0], array_key_exists( 'token_perms', $r[1] ) ? $r[1]['token_perms'] : 'missing', $r[1]['token_unlocked'] ?? null ), array( 200, null, array( 'read' ) ), 'key: back to the general setting' );
// a token for one key only
$r = http( 'POST', 'projects/' . $pid . '/tokens', $js, json_encode( array( 'label' => 'one key', 'role' => 'write', 'days' => 1, 'key_perms' => array( 'read' ), 'key_kids' => array( $kid2 ) ) ) );
eq( array( $r[0], $r[1]['key_kids'] ?? null ), array( 201, array( $kid2 ) ), 'token for one key' );
$token = $r[1]['token'] ?? null;
$r = $tool( 'run_import', array( 'project' => $pid, 'kid' => (string)$kid ) );
eq( array( $r['isError'] ?? null, strpos( (string)( $r['content'][0]['text'] ?? '' ), 'not one of the keys of the token' ) !== FALSE ), array( TRUE, TRUE ), 'run_import: a key the token was not given' );
eq( http( 'POST', 'projects/' . $pid . '/tokens', $js, json_encode( array( 'label' => 'x', 'role' => 'write', 'days' => 1, 'key_perms' => array( 'read' ), 'key_kids' => array( 'ffffffffffffffff' ) ) ) )[0], 400,
    'token: only keys of the user' );
// the user takes it back in general: refused at once
$token = $keyToken;
eq( http( 'PUT', 'keys/token-access', $js, json_encode( array( 'perms' => array() ) ) )[0], 200, 'token-access: taken back' );
$r = $tool( 'run_import', array( 'project' => $pid, 'kid' => (string)$kid ) );
eq( array( $r['isError'] ?? null, strpos( (string)( $r['content'][0]['text'] ?? '' ), 'you have not unlocked' ) !== FALSE ), array( TRUE, TRUE ), 'run_import: taken back -> refused at once' );
eq( http( 'POST', 'projects/' . $pid . '/import/runs', array( 'Authorization: Bearer ' . $keyToken, 'Content-Type: application/json' ), json_encode( array( 'kid' => $kid ) ) )[0], 403, 'REST import with the token: refused as well' );
$token = $readToken;

// ---- 7. CSP data shared per CSP account id, API token of the user without a project (step 4b)
$db = new PDO( 'sqlite:' . $data . '/viewer.sqlite' );
$aliceId = (int)$db->query( "SELECT id FROM users WHERE name = 'alice'" )->fetchColumn();
$store = $data . '/support-portal/' . $aliceId;
@mkdir( $store . '/111', 0700, TRUE );
@mkdir( $store . '/222', 0700, TRUE );
file_put_contents( $store . '/accounts.json', json_encode( array( 'at' => time(), 'default' => '111', 'accounts' => array(
    array( 'id' => '111', 'name' => 'Alice Corp', 'type' => 'customer' ), array( 'id' => '222', 'name' => 'Secret Corp', 'type' => 'customer' ) ) ) ) );
foreach( array( '111', '222' ) as $c )
{
    file_put_contents( $store . '/' . $c . '/meta.json', json_encode( array( 'csp' => $c, 'state' => 'ok', 'synced_at' => time() - 60, 'assets' => 2 ) ) );
    file_put_contents( $store . '/' . $c . '/assets.json', json_encode( array( 'assets' => array(
        'SN' . $c . 'A' => array( 'serial' => 'SN' . $c . 'A', 'model' => 'PA-3220', 'name' => 'fw-a-' . $c, 'csp' => $c ),
        'SN' . $c . 'B' => array( 'serial' => 'SN' . $c . 'B', 'model' => 'PA-440', 'name' => 'fw-b-' . $c, 'csp' => $c ) ) ) ) );
    file_put_contents( $store . '/' . $c . '/members.json', json_encode( array( 'rows' => array( array( 'name' => 'Person ' . $c, 'email' => 'p' . $c . '@example.com', 'csp' => $c ) ) ) ) );
}
$r = http( 'POST', 'login', array( 'Content-Type: application/json' ), json_encode( array( 'user' => 'bob', 'password' => 'bob-secret-12' ) ) );
$bobSess = array( 'Cookie: ' . $r[2], 'X-CSRF-Token: ' . $r[1]['csrf'] );
$bjs = array_merge( $bobSess, array( 'Content-Type: application/json' ) );
eq( count( http( 'GET', 'csp/accounts', $bobSess )[1]['accounts'] ?? array( 'x' ) ), 0, 'csp: bob reaches nothing yet' );
eq( http( 'GET', 'csp/111/assets', $bobSess )[0], 404, 'csp: an account not shared -> 404' );
// alice shares 111 with bob: read, assets only
eq( http( 'POST', 'csp/shares', $js, json_encode( array( 'csp' => '999', 'user' => 'bob' ) ) )[0], 400, 'csp share: only an account of the copy' );
eq( http( 'POST', 'csp/shares', $js, json_encode( array( 'csp' => '111', 'user' => 'nobody' ) ) )[0], 400, 'csp share: only a user of the viewer' );
eq( http( 'POST', 'csp/shares', $js, json_encode( array( 'csp' => '111', 'user' => 'bob', 'perms' => array( 'sync' ) ) ) )[0], 400, 'csp share: sync needs read' );
$r = http( 'POST', 'csp/shares', $js, json_encode( array( 'csp' => '111', 'user' => 'bob', 'perms' => array( 'read' ), 'parts' => array( 'assets' ) ) ) );
eq( array( $r[0], $r[1]['perms'] ?? null, $r[1]['parts'] ?? null ), array( 201, array( 'read' ), array( 'assets' ) ), 'csp share: 111 with bob, read, assets' );
$shareId = $r[1]['id'] ?? 0;
eq( http( 'POST', 'csp/shares', $bjs, json_encode( array( 'csp' => '111', 'user' => 'alice' ) ) )[0], 400, 'csp share: bob can not share an account of alice' );
$acc = http( 'GET', 'csp/accounts', $bobSess )[1]['accounts'] ?? array();
eq( array( count( $acc ), $acc[0]['csp'] ?? null, $acc[0]['owner'] ?? null, $acc[0]['own'] ?? null, $acc[0]['name'] ?? null ), array( 1, '111', 'alice', FALSE, 'Alice Corp' ), 'csp: bob sees 111 of alice, not 222' );
$r = http( 'GET', 'csp/111/assets?q=PA-440', $bobSess );
eq( array( $r[0], $r[1]['total'] ?? null, $r[1]['rows'][0]['name'] ?? null ), array( 200, 1, 'fw-b-111' ), 'csp: bob reads the assets of 111 (search)' );
eq( http( 'GET', 'csp/111/members', $bobSess )[0], 403, 'csp: a part not shared -> 403' );
eq( http( 'GET', 'csp/222/assets', $bobSess )[0], 404, 'csp: the other account of alice -> 404' );
eq( http( 'POST', 'csp/111/sync', $bjs, '{}' )[0], 403, 'csp: sync without the right sync -> 403' );
// sync shared: runs with the sign-in of alice - she is not signed in: refused for that reason
http( 'POST', 'csp/shares', $js, json_encode( array( 'csp' => '111', 'user' => 'bob', 'perms' => array( 'read', 'sync' ), 'parts' => array( 'accounts', 'assets' ) ) ) );
$r = http( 'POST', 'csp/111/sync', $bjs, '{}' );
eq( array( $r[0], strpos( (string)( $r[1]['error'] ?? '' ), 'sign in first' ) !== FALSE ), array( 400, TRUE ), 'csp: sync with the right -> needs the sign-in of the owner' );
$r = http( 'GET', 'csp/111/accounts', $bobSess );
eq( array( $r[1]['total'] ?? null, $r[1]['rows'][0]['id'] ?? null ), array( 1, '111' ), 'csp: accounts part shows only the shared account' );
// user tokens: session only, rights checked
eq( http( 'POST', 'user-tokens', array( 'Authorization: Bearer ' . $readToken, 'Content-Type: application/json' ), json_encode( array( 'label' => 'x', 'days' => 1 ) ) )[0], 404, 'user token: not with a token' );
eq( http( 'POST', 'user-tokens', $bjs, json_encode( array( 'label' => 'x', 'days' => 1, 'csp_perms' => array( 'sync' ) ) ) )[0], 400, 'user token: sync needs read' );
$r = http( 'POST', 'user-tokens', $bjs, json_encode( array( 'label' => 'csp', 'days' => 1, 'csp_perms' => array( 'read' ) ) ) );
eq( array( $r[0], strpos( (string)( $r[1]['token'] ?? '' ), 'pvt_' ) ), array( 201, 0 ), 'user token: bob, read' );
$bobToken = $r[1]['token'] ?? '';
$bt = array( 'Authorization: Bearer ' . $bobToken );
eq( count( http( 'GET', 'user-tokens', $bobSess )[1]['tokens'] ?? array() ), 1, 'user token: listed' );
eq( array( http( 'GET', 'projects', $bt )[0], http( 'GET', 'keys', $bt )[0], http( 'GET', 'projects/' . $pid . '/configs', $bt )[0] ), array( 404, 404, 404 ), 'user token: no projects, no keys' );
eq( http( 'GET', 'csp/111/assets', $bt )[1]['total'] ?? null, 2, 'user token: reads the shared assets' );
eq( http( 'POST', 'csp/111/sync', array_merge( $bt, array( 'Content-Type: application/json' ) ), '{}' )[0], 403, 'user token: sync not given to the token' );
eq( http( 'GET', 'csp/accounts', array( 'Authorization: Bearer ' . $readToken ) )[0], 403, 'project token: no CSP data' );
// MCP with the user token: only the CSP and PANW tools
$token = $bobToken;
$names = array_column( $mcp( 'tools/list' )[1]['result']['tools'] ?? array(), 'name' );
eq( $names, array( 'list_csp_accounts', 'query_support', 'sync_support', 'list_panw_sources', 'query_panw_data' ), 'mcp user token: CSP and public PANW tools only' );
$r = $tool( 'list_csp_accounts' );
eq( array( $r['structuredContent']['accounts'][0]['csp'] ?? null, $r['structuredContent']['accounts'][0]['perms'] ?? null ), array( '111', array( 'read' ) ), 'list_csp_accounts: the token limits the rights' );
$r = $tool( 'query_support', array( 'csp' => '111', 'part' => 'assets', 'serial' => 'SN111A' ) );
eq( array( $r['isError'] ?? null, $r['structuredContent']['rows'][0]['model'] ?? null, $r['structuredContent']['owner'] ?? null ), array( FALSE, 'PA-3220', 'alice' ), 'query_support: one asset of the shared account' );
eq( $tool( 'query_support', array( 'csp' => '111', 'part' => 'members' ) )['isError'] ?? null, TRUE, 'query_support: a part not shared' );
eq( $tool( 'sync_support', array( 'csp' => '111' ) )['isError'] ?? null, TRUE, 'sync_support: not given to the token' );
eq( $tool( 'query_panw_data', array( 'source' => 'eol-hardware', 'limit' => 1 ) )['structuredContent']['total'] ?? null, 3, 'mcp user token: public PANW data' );
eq( $tool( 'list_configs', array( 'project' => $pid ) )[1]['error']['code'] ?? null, -32602, 'mcp user token: no project tools (unknown tool)' );
// a token for other CSP ids only
$r = http( 'POST', 'user-tokens', $bjs, json_encode( array( 'label' => 'other', 'days' => 1, 'csp_perms' => array( 'read', 'sync' ), 'csp_ids' => array( '333' ) ) ) );
eq( http( 'GET', 'csp/111/assets', array( 'Authorization: Bearer ' . ( $r[1]['token'] ?? '' ) ) )[0], 404, 'user token: only its CSP accounts' );
// take back: at once
eq( http( 'DELETE', 'csp/shares/' . $shareId, $bobSess )[0], 404, 'csp share: only the owner takes it back' );
eq( http( 'DELETE', 'csp/shares/' . $shareId, $sess )[0], 200, 'csp share: alice takes it back' );
eq( $tool( 'query_support', array( 'csp' => '111', 'part' => 'assets' ) )['isError'] ?? null, TRUE, 'query_support: taken back -> refused at once' );
// every user: '*'
http( 'POST', 'csp/shares', $js, json_encode( array( 'csp' => '222', 'user' => '*' ) ) );
eq( array_column( $tool( 'list_csp_accounts' )['structuredContent']['accounts'] ?? array(), 'csp' ), array( '222' ), 'csp share with every user' );
eq( http( 'DELETE', 'user-tokens/' . substr( $bobToken, 4, 16 ), $bobSess )[0], 200, 'user token: deleted' );
eq( $mcp( 'tools/list' )[0], 401, 'user token: deleted -> 401' );
// alice herself with a user token: her own accounts, every part
$r = http( 'POST', 'user-tokens', $js, json_encode( array( 'label' => 'mine', 'days' => 1, 'csp_perms' => array( 'read' ) ) ) );
$token = $r[1]['token'] ?? '';
eq( array_column( $tool( 'list_csp_accounts' )['structuredContent']['accounts'] ?? array(), 'csp' ), array( '111', '222' ), 'user token of alice: her own accounts' );
eq( $tool( 'query_support', array( 'csp' => '222', 'part' => 'members' ) )['structuredContent']['total'] ?? null, 1, 'user token of alice: her members' );
$token = $readToken;

// ---- 8. writing to a firewall / Panorama through a token (step 4a): the chain, dry run, apply, commit / push, approval
// the device: 127.0.0.1 (nothing listens on 443 - a run that reaches the network fails at once)
eq( http( 'PUT', 'network', $js, json_encode( array( 'enabled' => TRUE, 'allow' => '127.0.0.1' ) ) )[0], 200, 'device: network for runs on (127.0.0.1)' );
eq( http( 'PUT', 'projects/' . $pid . '/network', $js, json_encode( array( 'enabled' => TRUE ) ) )[0], 200, 'device: network of the project on' );
$kid3 = http( 'POST', 'keys', $js, json_encode( array( 'kind' => 'panos', 'target' => '127.0.0.1', 'key' => 'LUFRPT1mcpTestDeviceKey42=' ) ) )[1]['kid'] ?? null;
eq( http( 'PUT', 'keys/token-access', $js, json_encode( array( 'perms' => array( 'write' ) ) ) )[0], 400, 'chain: write needs read' );
eq( http( 'PUT', 'keys/token-access', $js, json_encode( array( 'perms' => array( 'read', 'write', 'push' ) ) ) )[0], 400, 'chain: push needs commit' );
eq( http( 'PUT', 'keys/token-access', $js, json_encode( array( 'perms' => array( 'read', 'write', 'commit', 'push' ) ) ) )[0], 200, 'chain: the user unlocks read -> push' );
eq( http( 'POST', 'projects/' . $pid . '/tokens', $js, json_encode( array( 'label' => 'x', 'role' => 'write', 'days' => 1, 'key_perms' => array( 'read', 'write', 'commit', 'push', 'push-unapproved' ) ) ) )[0], 403,
    'token: push-unapproved not unlocked -> refused' );
$r = http( 'POST', 'projects/' . $pid . '/tokens', $js, json_encode( array( 'label' => 'device', 'role' => 'write', 'days' => 1, 'key_perms' => array( 'read', 'write', 'commit', 'push' ), 'key_kids' => array( $kid3 ) ) ) );
eq( $r[1]['key_perms'] ?? null, array( 'read', 'write', 'commit', 'push' ), 'token with read -> push for one key' );
$devToken = $r[1]['token'] ?? '';
$r = http( 'POST', 'projects/' . $pid . '/tokens', $js, json_encode( array( 'label' => 'read only keys', 'role' => 'write', 'days' => 1, 'key_perms' => array( 'read' ), 'key_kids' => array( $kid3 ) ) ) );
$token = $r[1]['token'] ?? '';
$r = $tool( 'device_apply', array( 'project' => $pid, 'config' => (string)$cid3, 'kid' => (string)$kid3, 'dry_run' => str_repeat( 'a', 32 ) ) );
eq( array( $r['isError'] ?? null, strpos( (string)( $r['content'][0]['text'] ?? '' ), 'for "write"' ) !== FALSE ), array( TRUE, TRUE ), 'device_apply: a token with read only is refused' );
eq( $tool( 'device_commit', array( 'project' => $pid, 'kid' => (string)$kid3 ) )['isError'] ?? null, TRUE, 'device_commit: a token with read only is refused' );
$token = $devToken;
eq( strpos( (string)( $tool( 'device_dry_run', array( 'project' => $pid, 'config' => (string)$cid, 'kid' => (string)$kid3 ) )['content'][0]['text'] ?? '' ), 'not saved from changes' ) !== FALSE, TRUE,
    'device_dry_run: a version without changes -> nothing to write' );
$r = $tool( 'device_apply', array( 'project' => $pid, 'config' => (string)$cid3, 'kid' => (string)$kid3, 'dry_run' => str_repeat( 'a', 32 ) ) );
eq( array( $r['isError'] ?? null, strpos( (string)( $r['content'][0]['text'] ?? '' ), 'dry_run: a finished dry run' ) !== FALSE ), array( TRUE, TRUE ), 'device_apply: only after a dry run' );
// the dry run: queued, the runner reaches the device (nothing there: failed) - its playbook is the change list of the version
$r = $tool( 'device_dry_run', array( 'project' => $pid, 'config' => (string)$cid3, 'kid' => (string)$kid3, 'wait' => 60 ) );
$dry = $r['structuredContent']['jid'] ?? '';
eq( array( $r['isError'] ?? null, $r['structuredContent']['type'] ?? null, $r['structuredContent']['state'] ?? null ), array( FALSE, 'device-write', 'failed' ), 'device_dry_run: run on the device (no device here: failed)' );
$pbFile = $data . '/projects/' . $pid . '/jobs/' . $dry . '/playbook.json';
$log = (string)@file_get_contents( $data . '/projects/' . $pid . '/jobs/' . $dry . '/run.log' );
eq( array( strpos( $log, "API access to host '127.0.0.1' failed" ) !== FALSE, strpos( $log, 'type=upload' ) !== FALSE || strpos( $log, 'upload' ) !== FALSE, strpos( $log, 'LUFRPT1mcpTestDeviceKey42' ) ),
    array( TRUE, TRUE, FALSE ), 'device_dry_run: failed at the device (not reachable), no key in run.log' );
eq( strpos( (string)@file_get_contents( $pbFile ), 'description-Append' ) !== FALSE, TRUE, 'device_dry_run: the playbook of the run is the change list of the version' );
eq( $tool( 'device_apply', array( 'project' => $pid, 'config' => (string)$cid3, 'kid' => (string)$kid3, 'dry_run' => $dry ) )['isError'] ?? null, TRUE, 'device_apply: a failed dry run does not count' );
// as if the dry run had worked
$db->exec( "UPDATE jobs SET state = 'done', finished = " . time() . " WHERE jid = '" . $dry . "'" );
eq( $tool( 'device_apply', array( 'project' => $pid, 'config' => (string)$cid, 'kid' => (string)$kid3, 'dry_run' => $dry ) )['isError'] ?? null, TRUE, 'device_apply: the dry run of another version does not count' );
$r = $tool( 'device_apply', array( 'project' => $pid, 'config' => (string)$cid3, 'kid' => (string)$kid3, 'dry_run' => $dry, 'wait' => 60 ) );
eq( array( $r['isError'] ?? null, $r['structuredContent']['state'] ?? null ), array( FALSE, 'failed' ), 'device_apply: after the dry run, on the device (failed: no device)' );
$db->exec( "UPDATE jobs SET finished = " . ( time() - 3600 ) . " WHERE jid = '" . $dry . "'" );
eq( $tool( 'device_apply', array( 'project' => $pid, 'config' => (string)$cid3, 'kid' => (string)$kid3, 'dry_run' => $dry ) )['isError'] ?? null, TRUE, 'device_apply: a dry run older than 30 minutes does not count' );
// push of a token: waits for the approval of the user at once
eq( $tool( 'device_push', array( 'project' => $pid, 'kid' => (string)$kid3, 'devicegroups' => array( 'all', 'DG1' ) ) )['isError'] ?? null, TRUE, 'device_push: "all" alone' );
$r = $tool( 'device_push', array( 'project' => $pid, 'kid' => (string)$kid3, 'devicegroups' => array( 'DG1' ), 'wait' => 5 ) );
$push = $r['structuredContent']['jid'] ?? '';
eq( array( $r['isError'] ?? null, $r['structuredContent']['state'] ?? null ), array( FALSE, 'approval' ), 'device_push: waits for the approval' );
eq( strpos( (string)( $tool( 'device_dry_run', array( 'project' => $pid, 'config' => (string)$cid3, 'kid' => (string)$kid3 ) )['content'][0]['text'] ?? '' ), 'waiting for approval' ) !== FALSE, TRUE,
    'device: one run per device at a time (also while one waits for approval)' );
eq( http( 'POST', 'projects/' . $pid . '/runs/' . $push . '/approval', array( 'Authorization: Bearer ' . $devToken, 'Content-Type: application/json' ), json_encode( array( 'decision' => 'approve' ) ) )[0], 403,
    'approval: never with a token' );
eq( http( 'GET', 'approvals', array( 'Authorization: Bearer ' . $devToken ) )[0], 404, 'approvals: not with a token' );
$ap = http( 'GET', 'approvals', $sess )[1]['approvals'] ?? array();
eq( array( count( $ap ), $ap[0]['type'] ?? null, $ap[0]['target'] ?? null, $ap[0]['devicegroups'] ?? null, $ap[0]['by_token'] ?? null ), array( 1, 'device-push', '127.0.0.1', array( 'DG1' ), TRUE ),
    'approvals: the push, its device and device groups' );
eq( count( http( 'GET', 'approvals', $bobSess )[1]['approvals'] ?? array( 'x' ) ), 0, 'approvals: bob sees none of alice' );
eq( http( 'POST', 'projects/' . $pid . '/runs/' . $push . '/approval', $js, json_encode( array( 'decision' => 'maybe' ) ) )[0], 400, 'approval: approve or refuse' );
$r = http( 'POST', 'projects/' . $pid . '/runs/' . $push . '/approval', $js, json_encode( array( 'decision' => 'approve' ) ) );
eq( $r[1]['state'] ?? null, 'queued', 'approval: approved -> queued again' );
$r = $tool( 'get_run', array( 'project' => $pid, 'run' => $push, 'wait' => 60 ) );
eq( $r['structuredContent']['state'] ?? null, 'failed', 'approval: the approved push ran (no device: failed)' );
eq( strpos( (string)@file_get_contents( $data . '/projects/' . $pid . '/jobs/' . $push . '/run.log' ), "API access to host '127.0.0.1' failed" ) !== FALSE, TRUE, 'approval: the push ran config-commit at the device' );
$r = $tool( 'device_commit', array( 'project' => $pid, 'kid' => (string)$kid3, 'wait' => 60 ) );
eq( array( $r['isError'] ?? null, $r['structuredContent']['state'] ?? null ), array( FALSE, 'failed' ), 'device_commit: first the diff of running and candidate (no device: failed)' );
$r = $tool( 'device_push', array( 'project' => $pid, 'kid' => (string)$kid3, 'devicegroups' => array( 'all' ) ) );
$push2 = $r['structuredContent']['jid'] ?? '';
$r = http( 'POST', 'projects/' . $pid . '/runs/' . $push2 . '/approval', $js, json_encode( array( 'decision' => 'refuse' ) ) );
eq( array( $r[1]['state'] ?? null, $r[1]['error'] ?? null ), array( 'cancelled', 'refused by alice' ), 'approval: refused -> cancelled' );
$push3 = $tool( 'device_push', array( 'project' => $pid, 'kid' => (string)$kid3, 'devicegroups' => array( 'DG1' ) ) )['structuredContent']['jid'] ?? '';
$db->exec( "UPDATE jobs SET created = " . ( time() - 90000 ) . " WHERE jid = '" . $push3 . "'" );
eq( http( 'POST', 'projects/' . $pid . '/runs/' . $push3 . '/approval', $js, json_encode( array( 'decision' => 'approve' ) ) )[0], 409, 'approval: expired after 24 h' );
// push without approval: only with push-unapproved of the user and of the token
eq( http( 'PUT', 'keys/' . $kid3, $js, json_encode( array( 'token_perms' => array( 'read', 'write', 'commit', 'push', 'push-unapproved' ) ) ) )[0], 200, 'key: push-unapproved for this key' );
$r = $tool( 'device_push', array( 'project' => $pid, 'kid' => (string)$kid3, 'devicegroups' => array( 'DG1' ) ) );
eq( $r['structuredContent']['state'] ?? null, 'approval', 'device_push: the token has no push-unapproved -> still the approval' );
http( 'POST', 'projects/' . $pid . '/runs/' . ( $r['structuredContent']['jid'] ?? '' ) . '/approval', $js, json_encode( array( 'decision' => 'refuse' ) ) );
$r = http( 'POST', 'projects/' . $pid . '/tokens', $js, json_encode( array( 'label' => 'unapproved', 'role' => 'write', 'days' => 1, 'key_perms' => array( 'read', 'write', 'commit', 'push', 'push-unapproved' ), 'key_kids' => array( $kid3 ) ) ) );
$token = $r[1]['token'] ?? '';
$r = $tool( 'device_push', array( 'project' => $pid, 'kid' => (string)$kid3, 'devicegroups' => array( 'DG1' ), 'wait' => 60 ) );
eq( $r['structuredContent']['state'] ?? null, 'failed', 'device_push with push-unapproved: no approval, runs at once (no device: failed)' );
// the user takes write back: refused at once
http( 'PUT', 'keys/' . $kid3, $js, json_encode( array( 'token_perms' => array( 'read' ) ) ) );
eq( strpos( (string)( $tool( 'device_commit', array( 'project' => $pid, 'kid' => (string)$kid3 ) )['content'][0]['text'] ?? '' ), 'you have not unlocked' ) !== FALSE, TRUE, 'device_commit: taken back -> refused at once' );
// a person in the viewer: his own key, no approval
$r = http( 'POST', 'projects/' . $pid . '/device-push/runs', $js, json_encode( array( 'kid' => $kid3, 'devicegroups' => array( 'DG1' ) ) ) );
eq( array( $r[0], $r[1]['state'] ?? null ), array( 202, 'queued' ), 'device-push by a person: no approval' );
$token = $readToken;

// ---- step 7: off again - refused at once
eq( $mcpSwitch( FALSE, $sess )[0], 200, 'MCP switch: the owner turns it off' );
eq( $tool( 'list_configs', array( 'project' => $pid ) )['isError'] ?? null, TRUE, 'MCP off again: refused at once (checked on every call)' );
eq( $tool( 'get_run', array( 'project' => $pid, 'run' => (string)$pbRun ) )['isError'] ?? null, TRUE, 'MCP off again: a run of the project refused' );

// audit: MCP calls are logged with the tool, never with the token
$r = http( 'GET', 'projects/' . $pid . '/audit', $sess );
$lines = array_values( array_filter( $r[1]['audit'] ?? array(), function( $l ) { return ( $l['route'] ?? '' ) === '/mcp'; } ) );
eq( count( $lines ) > 0 && strpos( json_encode( $lines ), 'query_objects' ) !== FALSE, TRUE, 'audit: MCP calls with the tool name' );
eq( strpos( json_encode( $r[1] ), substr( $token, 22 ) ), FALSE, 'audit: no token secret' );

finish();
