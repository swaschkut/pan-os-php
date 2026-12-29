<?php
/**
 * config-viewer: the channel of the installation on the command line ( ./panosphp-viewer channel; in the page:
 * Account -> Version, administrator ).
 *
 *   php bin/channel.php [show]     the channel of this installation, the channels it could change to, the data schema
 *   php bin/channel.php json       the same as JSON
 *   php bin/channel.php schema     the data schema number of this viewer ( one line - read from an image before a change
 *                                  of the channel: an image with a smaller number than the data is refused )
 *
 * Channels: channels.json. The change itself ( image in .env, update ) is the next step - see
 * todo/config-viewer-channel-switch.md of pan-os-php.
 */
if( PHP_SAPI !== 'cli' )
{
    http_response_code( 404 );
    exit;
}
require_once dirname(__FILE__) . '/../lib/ViewerApp.php';

$cmd = $argv[1] ?? 'show';
if( $cmd === 'schema' )
{
    // without the data directory: also in a container that only answers this question
    print ViewerApp::DATA_SCHEMA . "\n";
    exit( 0 );
}
// for ./panosphp-viewer channel <name>:
//   target <name>             "<image> <data schema number> <channel now | ->", or the reason why not ( exit code 1 )
//   done <from> <to> <result> the change into the audit log ( shown to the administrators after their next login )
if( $cmd === 'target' || $cmd === 'done' )
{
    try
    {
        $app = new ViewerApp();
        if( $cmd === 'target' )
        {
            $t = $app->channelTarget( (string)( $argv[2] ?? '' ) );
            print $t['image'] . ' ' . $t['schema'] . ' ' . ( $t['from'] ?? '-' ) . "\n";
        }
        else
            $app->cliDone( 'channel', array( 'source' => (string)( $argv[2] ?? '' ), 'target' => (string)( $argv[3] ?? '' ), 'result' => (string)( $argv[4] ?? '' ) ) );
    }
    catch( Throwable $e )
    {
        fwrite( STDERR, $e->getMessage() . "\n" );
        exit( 1 );
    }
    exit( 0 );
}
if( !in_array( $cmd, array( 'show', 'json' ), TRUE ) )
{
    fwrite( STDERR, "channel [show | json | schema]\n" );
    exit( 2 );
}
try
{
    $info = ( new ViewerApp() )->channelInfo();
}
catch( Throwable $e )
{
    fwrite( STDERR, 'channel: ' . $e->getMessage() . "\n" );
    exit( 1 );
}
if( $cmd === 'json' )
{
    print json_encode( $info, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) . "\n";
    exit( 0 );
}
printf( "channel: %s   (image %s)\n", $info['current'] ?? 'none - an image of its own', $info['image'] ?? 'not set' );
printf( "data schema: this viewer %d, the data %d\n\n", $info['schema']['viewer'], $info['schema']['data'] );
foreach( $info['channels'] as $c )
    printf( "  %s %-6s image tag %-8s %s\n", $c['current'] ? '*' : ' ', $c['name'], $c['tag'],
        $c['current'] ? 'this installation' : ( $c['viewer'] ? 'available' . ( $c['note'] !== '' ? ' - ' . $c['note'] : '' ) : $c['note'] ) );
exit( 0 );
