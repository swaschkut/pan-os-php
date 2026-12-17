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

function showMaintenance( ViewerApp $app ): int
{
    $m = $app->maintenanceInfo( TRUE );
    if( $m === null )
    {
        print "maintenance mode: off - the job runner takes the runs of the queue\n";
        return 0;
    }
    printf( "maintenance mode: on since %s (by %s%s) - no new runs start, %d run(s) wait in the queue\n",
        gmdate( 'Y-m-d H:i:s', $m['at'] ) . ' UTC', $m['by'] !== '' ? $m['by'] : '?', $m['reason'] !== '' ? ': ' . $m['reason'] : '', $m['queued'] );
    if( $m['idle'] )
        print "no run runs any more - the update can start\n";
    else
    {
        printf( "%d run(s) still run:\n", count( $m['running'] ) );
        foreach( $m['running'] as $r )
            printf( "  %s  %-20s %-16s project %s, since %s\n", $r['jid'], $r['type'], (string)$r['user'], $r['project'], $r['started'] ? gmdate( 'H:i:s', $r['started'] ) . ' UTC' : '?' );
    }
    return 0;
}

try
{
    $app = new ViewerApp();
    $cmd = $argv[1] ?? 'status';
    $rest = array_slice( $argv, 2 );
    $byUpdate = in_array( '--update', $rest, TRUE );
    $rest = array_values( array_diff( $rest, array( '--update' ) ) );
    if( $cmd === 'status' )
        exit( showMaintenance( $app ) );
    if( $cmd === 'on' )
    {
        $done = $app->maintenanceStart( '(command line)', $byUpdate ? 'update of the viewer (./panosphp-viewer update)' : implode( ' ', $rest ) );
        if( $done )
            $app->cliDone( 'maintenance', array( 'maintenance' => 'on', 'reason' => $byUpdate ? 'update' : implode( ' ', $rest ) ) );
        print $done ? "maintenance mode on - no new runs start\n" : "maintenance mode is on already\n";
        exit( showMaintenance( $app ) );
    }
    if( $cmd === 'off' )
    {
        $done = $app->maintenanceEnd( '(command line)', $byUpdate ? 'update done' : 'turned off' );
        if( $done )
            $app->cliDone( 'maintenance', array( 'maintenance' => 'off' ) );
        print $done ? "maintenance mode off - the runs of the queue go on\n" : "maintenance mode was off\n";
        exit( 0 );
    }
    if( $cmd === 'wait' )
    {
        $max = isset( $rest[0] ) && ctype_digit( $rest[0] ) ? (int)$rest[0] : 0;
        $start = time();
        $told = -1;
        while( TRUE )
        {
            $m = $app->maintenanceInfo( TRUE );
            $n = $m === null ? -1 : count( $m['running'] );
            if( $m === null )
            {
                print "maintenance mode is off - nothing to wait for\n";
                exit( 1 );
            }
            if( $n === 0 )
            {
                print "no run runs any more\n";
                exit( 0 );
            }
            if( $n !== $told )
            {
                printf( "waiting for %d run(s): %s (Ctrl-C: stop waiting, the maintenance mode stays on)\n", $n,
                    implode( ', ', array_map( function( $r ) { return $r['jid'] . ' ' . $r['type'] . ' (' . $r['project'] . ')'; }, $m['running'] ) ) );
                $told = $n;
            }
            if( $max > 0 && time() - $start >= $max )
            {
                print "still " . $n . " run(s) after " . $max . " seconds\n";
                exit( 3 );
            }
            sleep( 2 );
        }
    }
    fwrite( STDERR, "usage: php maintenance.php status | on [reason] | off | wait [seconds]\n" );
    exit( 2 );
}
catch( ViewerException $e )
{
    fwrite( STDERR, "error: " . $e->getMessage() . "\n" );
    exit( 1 );
}
