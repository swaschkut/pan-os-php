<?php
/**
 * config-viewer: the queue of the runs is fair to the users - the job runner takes the oldest queued run of the user
 * with the fewest running runs (then of the project with the fewest), not simply the oldest run. Before, a user who
 * started many runs (a matrix of the release validation: up to 20 per project) made every other user wait behind them.
 * Checks ViewerApp::runnerNext(), the choice of runnerTake().
 *
 *   php tests/test_config_viewer_queue.php
 *
 * Synthetic data in a temporary data directory, no run is executed. Exit code 0 = all passed.
 */
$here = dirname( __FILE__ );
if( !extension_loaded( 'pdo_sqlite' ) )
{
    print "SKIPPED: PHP extension pdo_sqlite missing\n";
    exit( 0 );
}
require_once $here . '/../utils/develop/config-viewer/lib/ViewerApp.php';
$failed = array(); $checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
    else
        print "ok   " . $msg . "\n";
}
$data = sys_get_temp_dir() . '/viewer-queue-test-' . getmypid();
register_shutdown_function( function() use ( $data ) { exec( 'rm -rf ' . escapeshellarg( $data ) ); } );
$app = new ViewerApp( $data );
$app->userCreate( 'alice', 'alice-secret-1' );
$alice = $app->userByName( 'alice' );
$app->userCreate( 'bob', 'bob-secret-12' );
$bob = $app->userByName( 'bob' );
$app->userCreate( 'carol', 'carol-secret-1' );
$carol = $app->userByName( 'carol' );
$pa = $app->projectCreate( $alice, 'matrix' );
$pa2 = $app->projectCreate( $alice, 'second' );
$pb = $app->projectCreate( $bob, 'one run' );
$pc = $app->projectCreate( $carol, 'two runs' );
$db = new PDO( 'sqlite:' . $data . '/viewer.sqlite' );
$pid = function( $p ) use ( $db ) { return (int)$db->query( "SELECT id FROM projects WHERE pid = '" . $p['pid'] . "'" )->fetchColumn(); };
$uid = function( $u ) use ( $db ) { return (int)$db->query( "SELECT id FROM users WHERE name = '" . $u['name'] . "'" )->fetchColumn(); };
$n = 0;
$job = function( $p, $u, string $label, string $state = 'queued' ) use ( $db, $pid, $uid, &$n ) {
    $n++;
    $db->prepare( 'INSERT INTO jobs (jid, project_id, config_id, user_id, type, args, state, created) VALUES (?, ?, 0, ?, ?, ?, ?, ?)' )
        ->execute( array( str_pad( dechex( $n ), 32, '0', STR_PAD_LEFT ), $pid( $p ), $uid( $u ), 'stats', json_encode( array( $label ) ), $state, 1000 + $n ) );
};
// alice: one running and five queued (a matrix), then bob one, then carol two - in this order of time
$job( $pa, $alice, 'a-running', 'running' );
foreach( range( 1, 5 ) as $i )
    $job( $pa, $alice, 'a' . $i );
$job( $pb, $bob, 'b1' );
$job( $pc, $carol, 'c1' );
$job( $pc, $carol, 'c2' );
$job( $pa2, $alice, 'a-second' );
// the next run (ViewerApp::runnerNext(), what runnerTake() takes) - marked running as the job runner would
$next = function() use ( $app, $db ) {
    $j = $app->runnerNext();
    if( $j === null )
        return null;
    $db->prepare( "UPDATE jobs SET state = 'running' WHERE id = ?" )->execute( array( $j['id'] ) );
    return json_decode( $j['args'], TRUE )[0];
};
$order = array();
for( $i = 0; $i < 6; $i++ )
    $order[] = $next();
eq( $order, array( 'b1', 'c1', 'a-second', 'c2', 'a1', 'a2' ),
    'fair queue: bob and carol (no run running) before the older runs of alice; then each user in turn - of a user the project with the fewest running first, else the oldest run' );
// the same user: the project with the fewest running runs first (alice: matrix has 3 running, second none)
$db->exec( "UPDATE jobs SET state = 'done' WHERE args IN ('[\"b1\"]', '[\"c1\"]', '[\"c2\"]', '[\"a-second\"]')" );
$job( $pa2, $alice, 'a-second-2' );
eq( array( $next(), $next(), $next() ), array( 'a-second-2', 'a3', 'a4' ), 'one user: a newer run of the project with no running run before the older ones of the busy project; then the oldest' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    print "FAIL " . $f . "\n";
exit( count( $failed ) ? 1 : 0 );
