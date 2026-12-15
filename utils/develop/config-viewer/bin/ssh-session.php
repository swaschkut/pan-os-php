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
 * One SSH console session of the config-viewer (docs/14-ssh-console.md). Started by bin/service.php (a child process,
 * never by the web part); $sshSession: sock (unix socket in <data>/run), pid (pid file in <data>/ssh), fake (tests).
 *
 * The web part talks to it over the socket: one JSON line per connection, one JSON answer, then the connection closes.
 *   connect  {host, port, user, password, cols, rows, hostkey (known fingerprint or null), transcript (file or null),
 *            idle (seconds)} -> {ok, fingerprint} | {ok: false, error, fingerprint?}. Only the first request; the
 *            password stays in this process (memory) - it is never written to a file.
 *   read     {since, wait} -> {data (base64), pos, ended}: the output from position since on; waits up to wait seconds
 *            (at most 20) for new output. The last OUTPUT_KEEP bytes are kept (a reload of the page shows them again).
 *   write    {data} (base64) - the keys of the user, as they are; resize {cols, rows}; close {}
 * The session ends: the device closes it, "close", no key typed (write / resize) for idle seconds, no connect within
 * 30 s. Reading the output does not keep it open (a forgotten page of the browser would hold the device forever).
 * The transcript (optional): the output of the device (what the user sees) appended to a file of the user.
 */
if( !isset( $sshSession ) || !is_array( $sshSession ) )
{
    http_response_code( 404 );
    exit;
}
$repoRoot = dirname(__FILE__) . '/../../../..';
if( is_file( $repoRoot . '/vendor/autoload.php' ) )
    require_once $repoRoot . '/vendor/autoload.php';
require_once dirname(__FILE__) . '/../lib/ViewerSshTransport.php';

const SSH_OUTPUT_KEEP = 524288;
const SSH_WAIT_MAX = 20;

$old = umask( 0177 );
$server = @stream_socket_server( 'unix://' . $sshSession['sock'], $errno, $errstr );
umask( $old );
if( !$server )
    exit( 1 );
file_put_contents( $sshSession['pid'], (string)getmypid() );
$cleanup = function() use ( $sshSession ) {
    @unlink( $sshSession['sock'] );
    @unlink( $sshSession['pid'] );
};
register_shutdown_function( $cleanup );
pcntl_async_signals( TRUE );
foreach( array( SIGTERM, SIGINT ) as $sig )
    pcntl_signal( $sig, function() { exit( 0 ); } );

/** @var ViewerSshTransport|null $ssh */
$ssh = null;
$buf = '';          // the last SSH_OUTPUT_KEEP bytes of the output
$bufStart = 0;      // position of the first byte of $buf in the whole output
$ended = FALSE;
$endedAt = null;
$transcript = null;
$idle = 900;
$lastUse = time();
$started = time();
$waiting = array(); // read requests that wait for output: [conn, since, until]

$answer = function( $conn, array $a ) {
    @fwrite( $conn, json_encode( $a ) . "\n" );
    @fclose( $conn );
};
$output = function( int $since ) use ( &$buf, &$bufStart, &$ended ): array {
    $end = $bufStart + strlen( $buf );
    $from = max( $since, $bufStart );
    $data = $from < $end ? substr( $buf, $from - $bufStart ) : '';
    return array( 'ok' => TRUE, 'data' => base64_encode( $data ), 'pos' => $end, 'ended' => $ended, 'lost' => $since < $bufStart );
};
$pump = function() use ( &$ssh, &$buf, &$bufStart, &$ended, &$endedAt, &$transcript ) {
    if( $ssh === null || $ended )
        return;
    $r = $ssh->read();
    if( $r === null )
    {
        $ended = TRUE;
        $endedAt = time();
        $buf .= "\r\n[session ended]\r\n";
        return;
    }
    if( $r === '' )
        return;
    $buf .= $r;
    if( $transcript !== null )
        @fwrite( $transcript, $r );
    if( strlen( $buf ) > SSH_OUTPUT_KEEP )
    {
        $cut = strlen( $buf ) - SSH_OUTPUT_KEEP;
        $buf = substr( $buf, $cut );
        $bufStart += $cut;
    }
};

while( TRUE )
{
    $now = time();
    // the end: no connect, idle, or a while after the device closed the session (the last output can still be read)
    if( ( $ssh === null && $now - $started > 30 ) || $now - $lastUse > $idle || ( $ended && $endedAt !== null && $now - $endedAt > 60 && count( $waiting ) === 0 ) )
        break;

    $read = array( $server );
    foreach( $waiting as $w )
        $read[] = $w[0];
    $st = $ssh !== null && !$ended ? $ssh->stream() : null;
    if( $st !== null )
        $read[] = $st;
    $write = null;
    $except = null;
    // the fake (tests) has no socket: a short wait
    $timeout = $ssh !== null && !$ended && $st === null ? 50000 : 500000;
    $n = @stream_select( $read, $write, $except, 0, $timeout );
    if( $n === FALSE )
        $read = array();

    $pump();

    // waiting reads: output there, ended, or the wait is over (a waiting connection that is readable was closed)
    foreach( $waiting as $i => $w )
    {
        $closed = in_array( $w[0], $read, TRUE ) && feof( $w[0] );
        if( $closed )
        {
            @fclose( $w[0] );
            unset( $waiting[$i] );
            continue;
        }
        if( $bufStart + strlen( $buf ) > $w[1] || $ended || microtime( TRUE ) >= $w[2] )
        {
            $answer( $w[0], $output( $w[1] ) );
            unset( $waiting[$i] );
        }
    }

    if( !in_array( $server, $read, TRUE ) )
        continue;
    $conn = @stream_socket_accept( $server, 1 );
    if( !$conn )
        continue;
    stream_set_timeout( $conn, 5 );
    $cmd = json_decode( (string)fgets( $conn, 1048576 ), TRUE );
    if( !is_array( $cmd ) || !is_string( $cmd['cmd'] ?? null ) )
    {
        $answer( $conn, array( 'ok' => FALSE, 'error' => 'bad request' ) );
        continue;
    }
    if( in_array( $cmd['cmd'], array( 'connect', 'write', 'resize' ), TRUE ) )
        $lastUse = time();

    if( $cmd['cmd'] === 'connect' )
    {
        if( $ssh !== null )
        {
            $answer( $conn, array( 'ok' => FALSE, 'error' => 'connected already' ) );
            continue;
        }
        $t = !empty( $sshSession['fake'] ) ? new ViewerSshFake() : new ViewerSshPhpseclib();
        $fp = null;
        try
        {
            $fp = $t->open( (string)$cmd['host'], (int)$cmd['port'], 15 );
            // a known device with another host key: stop before the password is sent
            if( is_string( $cmd['hostkey'] ?? null ) && $cmd['hostkey'] !== '' && !hash_equals( $cmd['hostkey'], $fp ) )
                throw new RuntimeException( 'the host key of ' . $cmd['host'] . ' has changed (known ' . $cmd['hostkey'] . ', now ' . $fp
                    . ') - not connected. If the device was replaced on purpose, remove its host key in the SSH tab and connect again.' );
            if( !$t->login( (string)$cmd['user'], (string)$cmd['password'] ) )
                throw new RuntimeException( 'login refused: user name or password wrong (or the user may not use SSH)' );
            $cmd['password'] = null;
            $t->start( max( 20, min( 500, (int)( $cmd['cols'] ?? 80 ) ) ), max( 5, min( 200, (int)( $cmd['rows'] ?? 24 ) ) ) );
        }
        catch( Throwable $e )
        {
            $t->close();
            $answer( $conn, array( 'ok' => FALSE, 'error' => $e->getMessage(), 'fingerprint' => $fp ) );
            break;
        }
        $ssh = $t;
        $idle = max( 60, min( 86400, (int)( $cmd['idle'] ?? 900 ) ) );
        if( is_string( $cmd['transcript'] ?? null ) && $cmd['transcript'] !== '' )
        {
            $old = umask( 0177 );
            $transcript = @fopen( $cmd['transcript'], 'ab' ) ?: null;
            umask( $old );
        }
        $answer( $conn, array( 'ok' => TRUE, 'fingerprint' => $fp ) );
        continue;
    }
    if( $ssh === null )
    {
        $answer( $conn, array( 'ok' => FALSE, 'error' => 'not connected' ) );
        continue;
    }
    if( $cmd['cmd'] === 'read' )
    {
        $since = max( 0, (int)( $cmd['since'] ?? 0 ) );
        $wait = max( 0, min( SSH_WAIT_MAX, (float)( $cmd['wait'] ?? 0 ) ) );
        $pump();
        if( $bufStart + strlen( $buf ) > $since || $ended || $wait <= 0 )
            $answer( $conn, $output( $since ) );
        else
            $waiting[] = array( $conn, $since, microtime( TRUE ) + $wait );
        continue;
    }
    if( $cmd['cmd'] === 'write' )
    {
        $data = base64_decode( (string)( $cmd['data'] ?? '' ), TRUE );
        if( !$ended && is_string( $data ) && $data !== '' )
            $ssh->write( $data );
        $answer( $conn, array( 'ok' => !$ended, 'ended' => $ended ) );
        continue;
    }
    if( $cmd['cmd'] === 'resize' )
    {
        if( !$ended )
            $ssh->resize( max( 20, min( 500, (int)( $cmd['cols'] ?? 80 ) ) ), max( 5, min( 200, (int)( $cmd['rows'] ?? 24 ) ) ) );
        $answer( $conn, array( 'ok' => TRUE ) );
        continue;
    }
    if( $cmd['cmd'] === 'close' )
    {
        $answer( $conn, array( 'ok' => TRUE ) );
        break;
    }
    $answer( $conn, array( 'ok' => FALSE, 'error' => 'unknown command' ) );
}

foreach( $waiting as $w )
    $answer( $w[0], $output( $w[1] ) + array( 'ended' => TRUE ) );
if( $ssh !== null )
    $ssh->close();
if( $transcript !== null )
    @fclose( $transcript );
@fclose( $server );
$cleanup();
exit( 0 );
