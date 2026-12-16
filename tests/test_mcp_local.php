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
 * Local MCP server utils/pan-os-php-mcp.php (stdio, todo/mcp-server.md step 5), synthetic configuration
 * (tests/input/panorama-10.0-merger.xml):
 *  - arguments: no in= / unknown argument -> exit 2, nothing on stdout
 *  - read only (default): server/discover (modern) and initialize (legacy), tools/list incl. export_version, the project and
 *    its first version (the file), query_objects; change refused
 *  - write=yes: change, pending_changes, save_version (new version), run_diff original -> saved (set commands), get_run,
 *    export_version (a file in exports/ of the session)
 *  - the file the server was started with is never changed; stdout carries JSON-RPC only; the protocol mcp.log has start,
 *    every message with its complete request and answer, stop; no process of the server is left after the end of input
 *   php tests/test_mcp_local.php
 * Needs the PHP extensions pdo_sqlite, pcntl, posix.
 */
$repo = dirname( __DIR__ );
$checks = 0;
$failed = array();
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok  " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
        $failed[] = " - " . $what . "\n      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got );
}
function finish()
{
    global $checks, $failed;
    echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
    foreach( $failed as $x )
        echo $x . "\n";
    exit( count( $failed ) ? 1 : 0 );
}
foreach( array( 'pdo_sqlite', 'pcntl', 'posix' ) as $ext )
    if( !extension_loaded( $ext ) )
    {
        echo "SKIPPED: PHP extension " . $ext . " missing\n";
        finish();
    }
$dir = sys_get_temp_dir() . '/mcplocal-' . getmypid();
@mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$cfg = $dir . '/fw-test.xml';
copy( $repo . '/tests/input/panorama-10.0-merger.xml', $cfg );
$hash = md5_file( $cfg );
$server = $repo . '/utils/pan-os-php-mcp.php';

// arguments
foreach( array( array(), array( 'in=' . $dir . '/none.xml' ), array( 'in=' . $cfg, 'debug=yes' ) ) as $a )
{
    $p = proc_open( array_merge( array( PHP_BINARY, $server ), $a ), array( 1 => array( 'pipe', 'w' ), 2 => array( 'pipe', 'w' ) ), $pipes );
    $out = stream_get_contents( $pipes[1] );
    $err = stream_get_contents( $pipes[2] );
    $rc = proc_close( $p );
    $bad[] = array( $rc, $out, $err !== '' );
}
eq( $bad, array_fill( 0, 3, array( 2, '', TRUE ) ), 'arguments: no in=, a missing file, an unknown argument -> exit 2, a message on stderr, nothing on stdout' );

/** one session: the server as a child, JSON-RPC lines in / out */
class LocalSession
{
    public $p; public $in; public $out; public $err; public $n = 0; public $raw = array();
    function __construct( array $cmd )
    {
        $this->p = proc_open( $cmd, array( 0 => array( 'pipe', 'r' ), 1 => array( 'pipe', 'w' ), 2 => array( 'pipe', 'w' ) ), $pipes );
        list( $this->in, $this->out, $this->err ) = $pipes;
    }
    function rpc( string $method, array $params = array(), bool $modern = TRUE )
    {
        $m = array( 'jsonrpc' => '2.0', 'id' => ++$this->n, 'method' => $method );
        if( $modern )
            $params['_meta'] = array( 'io.modelcontextprotocol/protocolVersion' => '2026-07-28', 'io.modelcontextprotocol/clientCapabilities' => new stdClass() );
        if( count( $params ) )
            $m['params'] = $params;
        fwrite( $this->in, json_encode( $m ) . "\n" );
        $line = fgets( $this->out );
        $this->raw[] = $line;
        return json_decode( (string)$line, TRUE );
    }
    function tool( string $name, array $args = array() )
    {
        $r = $this->rpc( 'tools/call', array( 'name' => $name, 'arguments' => (object)$args ) );
        $res = $r['result'] ?? array();
        return ( $res['isError'] ?? FALSE ) ? array( 'error' => $res['content'][0]['text'] ?? '' ) : ( $res['structuredContent'] ?? $res );
    }
    function end(): array
    {
        fclose( $this->in );
        $rest = stream_get_contents( $this->out );
        $err = stream_get_contents( $this->err );
        return array( proc_close( $this->p ), $rest, $err );
    }
}
$viewerProcs = function() use ( $dir ) {
    exec( 'ps -eo args', $ps );
    return count( preg_grep( '#config-viewer/bin/(service|jobs|worker)\.php#', $ps ) );
};
$before = $viewerProcs();

// read only
$s = new LocalSession( array( PHP_BINARY, $server, 'in=' . $cfg ) );
$d = $s->rpc( 'server/discover' );
eq( array( $d['result']['supportedVersions'] ?? null, strpos( $d['result']['instructions'] ?? '', 'Read only' ) !== FALSE ), array( array( '2026-07-28' ), TRUE ), 'read only: server/discover, instructions say read only' );
$i = $s->rpc( 'initialize', array( 'protocolVersion' => '2025-06-18', 'capabilities' => new stdClass(), 'clientInfo' => array( 'name' => 't', 'version' => '1' ) ), FALSE );
eq( $i['result']['protocolVersion'] ?? null, '2025-06-18', 'legacy client: initialize answered' );
$names = array_column( $s->rpc( 'tools/list' )['result']['tools'] ?? array(), 'name' );
eq( array( in_array( 'query_objects', $names, TRUE ), in_array( 'run_diff', $names, TRUE ), in_array( 'export_version', $names, TRUE ) ), array( TRUE, TRUE, TRUE ), 'tools/list: the tools of the viewer and export_version' );
$pr = $s->tool( 'list_projects' )['projects'] ?? array();
$pid = $pr[0]['pid'] ?? '';
$cf = $s->tool( 'list_configs', array( 'project' => $pid ) )['configs'] ?? array();
$cid = $cf[0]['cid'] ?? '';
eq( array( count( $pr ), $pr[0]['role'] ?? null, $pr[0]['mcp'] ?? null, count( $cf ), $cf[0]['name'] ?? null ), array( 1, 'read', TRUE, 1, 'fw-test.xml' ), 'one project (role read, MCP on), the file as its one version' );
$q = $s->tool( 'query_objects', array( 'project' => $pid, 'config' => $cid, 'type' => 'address', 'location' => 'any', 'filter' => '(name eq shared-host1)' ) );
eq( array( $q['total'] ?? null, $q['items'][0]['name'] ?? null ), array( 1, 'shared-host1' ), 'query_objects: the configuration in memory' );
eq( strpos( (string)( $s->tool( 'change', array( 'project' => $pid, 'config' => $cid, 'type' => 'address', 'location' => 'any', 'filter' => '(name eq shared-host1)', 'actions' => 'description-Append:-x' ) )['error'] ?? '' ), 'write' ) !== FALSE,
    TRUE, 'read only: change refused' );
list( $rc, $rest, $err ) = $s->end();
$lines = array_merge( $s->raw, array_filter( explode( "\n", $rest ) ) );
eq( array( $rc, count( array_filter( $lines, function( $l ) { return !is_array( json_decode( $l, TRUE ) ); } ) ), strpos( $err, 'protocol:' ) !== FALSE ), array( 0, 0, TRUE ),
    'end of input: exit 0, stdout JSON-RPC only, the protocol file named on stderr' );

// write=yes: change, save, diff to the original, export
$s = new LocalSession( array( PHP_BINARY, $server, 'in=' . $cfg, 'write=yes', 'workdir=' . $dir . '/sessions' ) );
$pid = $s->tool( 'list_projects' )['projects'][0]['pid'] ?? '';
$cid = $s->tool( 'list_configs', array( 'project' => $pid ) )['configs'][0]['cid'] ?? '';
$c = $s->tool( 'change', array( 'project' => $pid, 'config' => $cid, 'type' => 'address', 'location' => 'any', 'filter' => '(name eq shared-host1)', 'actions' => 'description-Append:-mcp-test' ) );
$pc = $s->tool( 'pending_changes', array( 'project' => $pid, 'config' => $cid ) );
eq( array( $c['processed'] ?? null, count( $pc['changes'] ?? array() ) ), array( 1, 1 ), 'write: change on the configuration in memory, one pending change' );
$sv = $s->tool( 'save_version', array( 'project' => $pid, 'config' => $cid ) );
$new = $sv['config'] ?? '';
eq( array( $sv['saved'] ?? null, $new !== $cid && $new !== '', count( $s->tool( 'list_configs', array( 'project' => $pid ) )['configs'] ?? array() ) ), array( TRUE, TRUE, 2 ), 'save_version: a new version' );
$run = $s->tool( 'run_diff', array( 'project' => $pid, 'config' => $cid, 'other' => $new, 'setcommands' => TRUE ) )['jid'] ?? '';
$g = $s->tool( 'get_run', array( 'project' => $pid, 'run' => $run, 'wait' => 60 ) );
$set = $s->tool( 'get_run_file', array( 'project' => $pid, 'run' => $run, 'name' => 'set-commands.txt' ) );
eq( array( $g['state'] ?? null, strpos( json_encode( $set ), 'set shared address \"shared-host1\" description -mcp-test' ) !== FALSE ), array( 'done', TRUE ),
    'run_diff original -> saved version: the set command of the change' );
$e = $s->tool( 'export_version', array( 'project' => $pid, 'config' => $new ) );
$xml = is_string( $e['file'] ?? null ) ? (string)@file_get_contents( $e['file'] ) : '';
eq( array( strpos( (string)( $e['file'] ?? '' ), $dir . '/sessions/' ) === 0, strpos( $xml, '-mcp-test' ) !== FALSE ), array( TRUE, TRUE ), 'export_version: the saved version as a file in the session folder' );
list( $rc ) = $s->end();
eq( array( $rc, md5_file( $cfg ) === $hash ), array( 0, TRUE ), 'the file the server was started with is unchanged' );

// the protocol of the write session
$sess = glob( $dir . '/sessions/*', GLOB_ONLYDIR );
$log = array_map( function( $l ) { return json_decode( $l, TRUE ); }, array_filter( explode( "\n", (string)@file_get_contents( ( $sess[0] ?? '' ) . '/mcp.log' ) ) ) );
$events = array_map( function( $l ) { return $l['event'] . ( isset( $l['tool'] ) ? ':' . $l['tool'] : '' ); }, $log );
$ch = array_values( array_filter( $log, function( $l ) { return ( $l['tool'] ?? '' ) === 'change'; } ) )[0] ?? array();
eq( array( $events[0] ?? null, end( $events ), in_array( 'message:save_version', $events, TRUE ), $ch['request']['params']['arguments']['actions'] ?? null,
        isset( $ch['answer']['result']['structuredContent']['processed'] ), $log[0]['in'] ?? null, $log[0]['write'] ?? null ),
    array( 'start', 'stop', TRUE, 'description-Append:-mcp-test', TRUE, realpath( $cfg ), TRUE ), 'mcp.log: start (file, write), every message with request and complete answer, stop' );
// default session folder next to the file (the read only session)
eq( count( glob( $dir . '/fw-test.mcp/*/mcp.log' ) ?: array() ), 1, 'session folder by default next to the file: <name>.mcp/<time>-<pid>/' );
sleep( 1 );
eq( $viewerProcs(), $before, 'no service / runner / worker left after the end' );
// the client ends the server with SIGTERM while it waits for input
$s = new LocalSession( array( PHP_BINARY, $server, 'in=' . $cfg, 'workdir=' . $dir . '/sig' ) );
$s->rpc( 'tools/list' );
proc_terminate( $s->p, SIGTERM );
for( $i = 0; $i < 50 && proc_get_status( $s->p )['running']; $i++ )
    usleep( 100000 );
$sig = glob( $dir . '/sig/*/mcp.log' );
$sigLines = explode( "\n", trim( (string)@file_get_contents( $sig[0] ?? '' ) ) );
$last = json_decode( (string)end( $sigLines ), TRUE );
sleep( 1 );
eq( array( proc_get_status( $s->p )['running'], $last['event'] ?? null, $last['reason'] ?? null, $viewerProcs() ), array( FALSE, 'stop', 'signal 15', $before ),
    'SIGTERM while waiting for input: stops at once, protocol "stop", no process left' );
finish();
