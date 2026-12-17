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
 * Local MCP server of pan-os-php (stdio): an MCP client (Claude Code, Claude Desktop, a local client) starts it as its
 * child process and talks to it on stdin / stdout - no network port, no login, no web server.
 *
 *   php utils/pan-os-php-mcp.php in=<config.xml> [write=yes] [workdir=<folder>]
 *
 *   claude mcp add pan-os-php -- php /path/pan-os-php/utils/pan-os-php-mcp.php in=/path/config.xml
 *
 * It is the config viewer without its web server (todo/mcp-server.md, step 5, decided 2026-12-16): the same tools
 * (lib/ViewerMcp.php), the same worker that keeps the configuration in memory, the same change list, runs and diff -
 * one implementation. On start it makes a session folder next to the configuration
 * (<folder of in>/<name>.mcp/<YYYYmmdd-HHMMSS>-<pid>/):
 *   viewer/   data of the viewer: one local user, one project, the file as its first version (a copy - the file itself
 *             is never changed), versions saved by the client, runs with their run.log
 *   exports/  versions written as files (tool export_version)
 *   mcp.log   protocol of everything: start, every message of the client with its complete answer (JSON lines), stop
 *   *.log     output of the service / runner of the viewer, PHP errors
 * The folder holds the configuration and everything made from it - it is kept (protocol), delete it when done.
 *
 * Read only unless started with write=yes (then change / undo / save_version: a new version, never the file).
 * Needs the PHP extensions pdo_sqlite, pcntl, posix: macOS, Linux, Docker - not Windows natively.
 */
if( PHP_SAPI !== 'cli' )
{
    http_response_code( 404 );
    exit;
}

// stdout carries the protocol only: PHP messages go to stderr / the log, stray output of a library is dropped
ini_set( 'display_errors', 'stderr' );
ob_start( function( $buffer ) { return ''; }, 4096 );

$fail = function( string $text ) {
    fwrite( STDERR, 'pan-os-php-mcp: ' . $text . "\n" );
    exit( 2 );
};

$args = array();
foreach( array_slice( $argv, 1 ) as $a )
{
    if( $a === 'help' || $a === '--help' || $a === '-h' )
    {
        fwrite( STDERR, "php utils/pan-os-php-mcp.php in=<config.xml> [write=yes] [workdir=<folder>]\n"
            . "  in=       PAN-OS / Panorama / SCM configuration (XML file); it is copied, never changed\n"
            . "  write=yes the client may change the configuration in memory and save new versions (default: read only)\n"
            . "  workdir=  folder for the session folders (default: <folder of in>/<name>.mcp)\n" );
        exit( 0 );
    }
    if( !preg_match( '/^(in|write|workdir)=(.*)$/s', $a, $m ) )
        $fail( 'unknown argument: ' . substr( $a, 0, 60 ) . ' (help: php utils/pan-os-php-mcp.php help)' );
    $args[$m[1]] = $m[2];
}
foreach( array( 'pdo_sqlite', 'pcntl', 'posix' ) as $ext )
    if( !extension_loaded( $ext ) )
        $fail( 'the PHP extension ' . $ext . ' is missing' );
$in = isset( $args['in'] ) ? realpath( $args['in'] ) : FALSE;
if( $in === FALSE || !is_file( $in ) )
    $fail( 'in=<configuration file> missing or not found' );
$write = isset( $args['write'] ) && in_array( strtolower( $args['write'] ), array( 'yes', 'true', '1' ), TRUE );

$workdir = isset( $args['workdir'] ) && $args['workdir'] !== '' ? $args['workdir'] : dirname( $in ) . '/' . preg_replace( '/\.xml$/i', '', basename( $in ) ) . '.mcp';
$session = rtrim( $workdir, '/' ) . '/' . date( 'Ymd-His' ) . '-' . getmypid();
$data = $session . '/viewer';
if( !@mkdir( $data, 0700, TRUE ) || !@mkdir( $session . '/exports', 0700 ) )
    $fail( 'session folder can not be made: ' . $session );
umask( 0077 );
ini_set( 'log_errors', '1' );
ini_set( 'error_log', $session . '/php-errors.log' );

// the protocol: one JSON object per line, with everything (requests and complete answers - up to 1 MB each)
$logFile = $session . '/mcp.log';
$log = function( array $entry ) use ( $logFile ) {
    $line = json_encode( array( 'time' => date( 'c' ) ) + $entry, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR );
    file_put_contents( $logFile, $line . "\n", FILE_APPEND | LOCK_EX );
};
$logPart = function( ?string $json ) {
    if( $json === null )
        return null;
    if( strlen( $json ) > 1048576 )
        return array( 'truncated' => TRUE, 'bytes' => strlen( $json ), 'start' => substr( $json, 0, 1048576 ) );
    $d = json_decode( $json, TRUE );
    return $d === null ? $json : $d;
};

putenv( 'PANOSPHP_VIEWER_DATA=' . $data );
$_ENV['PANOSPHP_VIEWER_DATA'] = $data;
$viewer = dirname( __FILE__ ) . '/develop/config-viewer';
require_once $viewer . '/lib/ViewerApp.php';
require_once $viewer . '/lib/ViewerMcp.php';

$children = array();
$stop = function( string $why ) use ( &$children, $data, $log ) {
    static $done = FALSE;
    if( $done )
        return;
    $done = TRUE;
    // the workers of the service (configuration in memory) and the runs
    foreach( array_merge( glob( $data . '/projects/*/work/*.pid' ) ?: array(), glob( $data . '/projects/*/jobs/*/*.pid' ) ?: array() ) as $f )
    {
        $pid = (int)trim( (string)@file_get_contents( $f ) );
        if( $pid > 1 )
            @posix_kill( $pid, SIGTERM );
    }
    foreach( $children as $p )
    {
        @proc_terminate( $p );
        @proc_close( $p );
    }
    $log( array( 'event' => 'stop', 'reason' => $why ) );
};
register_shutdown_function( function() use ( $stop ) { $stop( 'end of input' ); } );
pcntl_async_signals( TRUE );
foreach( array( SIGTERM, SIGINT, SIGHUP ) as $sig )
    pcntl_signal( $sig, function( $s ) use ( $stop ) { $stop( 'signal ' . $s ); exit( 0 ); } );

$log( array( 'event' => 'start', 'in' => $in, 'write' => $write, 'session' => $session, 'pan-os-php' => PH::frameworkVersion(), 'php' => PHP_VERSION ) );
try
{
    // the viewer of this session: one user, one project, the file as its first version, an API token for the tools
    $app = new ViewerApp( $data );
    $app->userCreate( 'local', bin2hex( random_bytes( 24 ) ) );
    $u = $app->userByName( 'local' );
    $pid = $app->projectCreate( $u, 'local' )['pid'];
    $cid = $app->configAddFile( $u, $pid, $in, basename( $in ), 'file of the local MCP server' )['cid'];
    $app->projectMcpSet( $u, $pid, TRUE );
    $user = $app->userByToken( $app->tokenCreate( $u, $pid, 'local MCP server', $write ? 'write' : 'read', 365 )['token'] );
    if( $user === null )
        throw new RuntimeException( 'no token' );

    // the service (starts the worker that keeps the configuration in memory) and the runner of the runs - as in the viewer
    $env = array( 'PANOSPHP_VIEWER_DATA' => $data, 'PATH' => (string)getenv( 'PATH' ), 'HOME' => (string)getenv( 'HOME' ) );
    foreach( array( 'service' => array(), 'jobs' => array( 'PANOSPHP_VIEWER_JOBS' => '1' ) ) as $name => $extra )
    {
        $children[$name] = proc_open( array( PHP_BINARY, $viewer . '/bin/' . $name . '.php' ),
            array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', $session . '/' . $name . '.log', 'a' ), 2 => array( 'file', $session . '/' . $name . '.log', 'a' ) ),
            $pipes, $viewer, $env + $extra );
        if( !is_resource( $children[$name] ) )
            throw new RuntimeException( 'the ' . $name . ' of the viewer did not start' );
    }
    for( $i = 0; $i < 100 && !file_exists( $data . '/service.sock' ); $i++ )
        usleep( 100000 );
    if( !file_exists( $data . '/service.sock' ) )
        throw new RuntimeException( 'the service of the viewer did not start (see ' . $session . '/service.log)' );
}
catch( Throwable $e )
{
    $log( array( 'event' => 'error', 'error' => $e->getMessage() ) );
    $stop( 'start failed' );
    $fail( 'start failed: ' . $e->getMessage() );
}

$s = ViewerMcp::server( $app, $user );
$s->addInstructions( 'LOCAL SERVER (stdio): one configuration, the file ' . basename( $in ) . ' - project ' . $pid . ', its first version ' . $cid
    . ' (the original). ' . ( $write ? 'change / undo_change / save_version are allowed: save_version makes a new version, the file itself never changes. '
        . 'The differences of a saved version to the original: run_diff (project, config = the original, other = the saved version, setcommands), '
        . 'then get_run / get_run_file or diff_view. ' : 'Read only: the server was started without write=yes. ' )
    . 'export_version writes a version as an XML file into the session folder. Everything is written to the protocol of the session (mcp.log).' );
$s->addTool( 'export_version', 'Write a version of the project as an XML file into the folder exports of the session (next to the configuration '
    . 'file the server was started with) - e.g. a version saved with save_version. Answer: the path of the file.',
    array( 'properties' => array( 'project' => array( 'type' => 'string', 'maxLength' => 64 ), 'config' => array( 'type' => 'string', 'maxLength' => 64 ) ),
        'required' => array( 'project', 'config' ), 'additionalProperties' => FALSE ),
    function( array $a ) use ( $app, $user, $session ) {
        $d = $app->configDownload( $user, $a['project'], $a['config'] );
        $target = $session . '/exports/' . preg_replace( '/\.xml$/i', '', $d['name'] ) . '-' . substr( preg_replace( '/[^0-9a-z]/i', '', $a['config'] ), 0, 12 ) . '.xml';
        if( !copy( $d['path'], $target ) )
            throw new McpToolException( 'the file can not be written' );
        return array( 'file' => $target, 'bytes' => filesize( $target ) );
    }, array( 'readOnlyHint' => FALSE, 'destructiveHint' => FALSE, 'idempotentHint' => TRUE ), 'Write a version as a file' );

fwrite( STDERR, 'pan-os-php-mcp: ' . basename( $in ) . ( $write ? ' (write=yes)' : ' (read only)' ) . ', protocol: ' . $logFile . "\n" );
$s->runStdio( STDIN, STDOUT, function( string $message, ?string $answer, float $seconds ) use ( $log, $logPart ) {
    $m = json_decode( $message, TRUE );
    $log( array( 'event' => 'message', 'method' => is_array( $m ) ? ( $m['method'] ?? null ) : null,
        'tool' => is_array( $m ) && ( $m['method'] ?? '' ) === 'tools/call' ? ( $m['params']['name'] ?? null ) : null,
        'seconds' => round( $seconds, 3 ), 'request' => $logPart( $message ), 'answer' => $logPart( $answer ) ) );
} );
$stop( 'end of input' );
