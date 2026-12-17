<?php
/**
 * config-viewer: maintenance mode on the command line (same as Account -> Version in the page; ./panosphp-viewer
 * maintenance). In maintenance mode the job runner starts no run from the queue; runs can still be started and wait.
 *
 *   php bin/maintenance.php status            on / off, the runs that still run, the runs that wait
 *   php bin/maintenance.php on [reason …]     maintenance mode on
 *   php bin/maintenance.php off               maintenance mode off - the runs of the queue go on
 *   php bin/maintenance.php wait [seconds]    wait until no run runs any more (exit 0; 3: still runs after <seconds>)
 *   php bin/maintenance.php on --update       ./panosphp-viewer update: on (if not yet)
 *   php bin/maintenance.php off --update      ./panosphp-viewer update, after it worked: off
 *
 * The changes go into the audit log ("(command line)") and are shown to the administrators after their next login.
 */
if( PHP_SAPI !== 'cli' )
{
    http_response_code( 404 );
    exit;
}
require_once dirname(__FILE__) . '/../lib/ViewerApp.php';

/**
 * config-viewer diagnostics on the command line (help page "Support file"): the same as Account, Diagnostics - works
 * while the web part or the job runner does not run (./panosphp-viewer diagnostics starts it in a container of its own).
 *
 *   php bin/diagnostics.php            the problems found and a summary
 *   php bin/diagnostics.php --json     everything as JSON
 *   php bin/diagnostics.php --tsf [--note="…"] [--host]   the file for the support (encrypted) to stdout; --host: the
 *                                      text on stdin is added (docker compose ps / logs of the computer of the viewer)
 */
try
{
    $app = new ViewerApp();
    $args = array_slice( $argv, 1 );
    $note = '';
    foreach( $args as $a )
        if( strpos( $a, '--note=' ) === 0 )
            $note = substr( $a, 7 );
    if( in_array( '--tsf', $args, TRUE ) )
    {
        $host = in_array( '--host', $args, TRUE ) ? (string)stream_get_contents( STDIN, 4000000 ) : '';
        $f = $app->diagnosticsFile( $note, $host );
        fwrite( STDOUT, $f['data'] );
        fwrite( STDERR, $f['name'] . "\n" );
        exit( 0 );
    }
    $d = $app->diagnostics();
    if( in_array( '--json', $args, TRUE ) )
    {
        print json_encode( $d, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE ) . "\n";
        exit( 0 );
    }
    print "config viewer diagnostics (" . $d['created'] . ", pan-os-php " . $d['viewer']['version'] . ")\n";
    if( !count( $d['problems'] ) )
        print "no problem found\n";
    foreach( $d['problems'] as $p )
        print "  " . strtoupper( $p['level'] ) . ": " . $p['text'] . "\n";
    $r = $d['runner'];
    print "job runner: " . ( $r['reported'] ? ( $r['state'] ?? '?' ) . ', last report ' . $r['age'] . ' s ago' . ( isset( $r['parallel'] ) ? ', ' . $r['parallel'] . ' parallel' : '' )
        . ( !empty( $r['running'] ) ? ', running: ' . implode( ' ', $r['running'] ) : '' ) . ( !empty( $r['hold'] ) ? ', holds for: ' . $r['hold'] : '' ) : 'never reported' ) . "\n";
    $c = $d['queue']['counts'];
    print "queue: " . $c['queued'] . " queued, " . $c['running'] . " running, " . $c['waiting'] . " waiting" . ( $d['queue']['oldest_queued'] !== null ? ', oldest queued ' . $d['queue']['oldest_queued'] . ' s' : '' ) . "\n";
    foreach( $d['queue']['runs'] as $q )
        printf( "  %s  %-8s %-18s project %s, waits %d s%s\n", $q['jid'], $q['state'], $q['type'], $q['pid'], $q['waits'], $q['runs_for'] !== null ? ', runs ' . $q['runs_for'] . ' s' : '' );
    $mo = $d['modes'];
    print "maintenance: " . ( $mo['maintenance'] ? 'on' : 'off' ) . ", update: " . $mo['update']['state'] . ", offline: " . ( $mo['offline']['on'] ? 'on' : 'off' )
        . ", network for runs: " . ( $mo['network']['enabled'] ? 'on' : 'off' ) . "\n";
    if( $d['disk']['free'] !== null )
        print "disk of the data folder: " . round( $d['disk']['free'] / 1073741824, 1 ) . " GB free\n";
    foreach( $d['conntests'] as $t )
        print "connection test " . gmdate( 'Y-m-d H:i', $t['at'] ) . "Z " . $t['target'] . ( $t['port'] ? ':' . $t['port'] : '' ) . " (" . $t['mode'] . "): " . ( $t['ok'] ? 'OK' : 'FAILED' )
            . ( $t['summary'] ? ' - ' . implode( '; ', $t['summary'] ) : '' ) . "\n";
    exit( 0 );
}
catch( Throwable $e )
{
    fwrite( STDERR, "diagnostics: " . $e->getMessage() . "\n" );
    exit( 1 );
}
