<?php
/**
 * SCMPrismaAccessSync::push(): a push is done only when its job and the jobs below it ended without an error
 * (status_str FIN says only that a job ended, result_str how). Synthetic stand-in API.
 *
 *   php tests/test_scm_push_job.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/develop/sase/scm/lib/SCMPrismaAccessSync.php';

class StandInPushConnector
{
    public $url_api = 'https://api.example.com';
    public $jobs;
    public $children;
    public $asked = 0;
    public function __construct( array $jobs, array $children ) { $this->jobs = $jobs; $this->children = $children; }
    public function getSCMResourceAll( $url )
    {
        return array( 'errors' => null, 'is_list' => TRUE, 'data' => strpos( $url, 'folders' ) !== FALSE
            ? array( array( 'id' => '1', 'name' => 'All', 'parent' => '' ), array( 'id' => '2', 'name' => 'Remote Networks', 'parent' => 'All' ) ) : array() );
    }
    public function sendSCMAPIRequest( $method, $url, $body = false, $exit = TRUE )
    {
        if( $method === 'POST' )
            $json = array( 'success' => TRUE, 'job_id' => '77' );
        elseif( strpos( $url, '/jobs/77' ) !== FALSE )
        {
            $job = $this->jobs[min( $this->asked++, count( $this->jobs ) - 1 )];
            if( $job === null )
                return array( 'http_code' => 503, 'json' => null, 'errors' => array( array( 'code' => 'HTTP 503' ) ) );
            $json = array( 'data' => array( $job + array( 'id' => '77' ) ) );
        }
        else
            $json = array( 'data' => $this->children );
        return array( 'http_code' => 200, 'json' => $json, 'errors' => null );
    }
}
SCMPrismaAccessSync::$pushPollSeconds = 0;
$checks = 0; $failed = 0;
$push = function( array $jobs, array $children = array() ) {
    $c = new StandInPushConnector( $jobs, $children );
    $r = SCMPrismaAccessSync::push( $c, array( 'Remote Networks' ), TRUE, 1 );
    return array( $r['status'], $r['error'] ?? '' );
};
$job = function( $status, $result, array $more = array() ) { return $more + array( 'status_str' => $status, 'result_str' => $result ); };
$child = function( $id, $status, $result, $parent = '77' ) { return array( 'id' => $id, 'parent_id' => $parent, 'device_name' => 'dev-' . $id, 'status_str' => $status, 'result_str' => $result ); };
foreach( array(
    array( 'finished, result OK', $push( array( $job( 'ACT', 'PEND' ), null, $job( 'FIN', 'OK' ) ) ), array( 'done', '' ) ),
    array( 'finished, result FAIL: failed (before: done)', $push( array( $job( 'FIN', 'FAIL', array( 'summary' => 'validation error' ) ) ) ), array( 'failed', 'FIN / FAIL - validation error' ) ),
    array( 'PUSHFAIL', $push( array( $job( 'PUSHFAIL', '' ) ) ), array( 'failed', 'PUSHFAIL' ) ),
    array( 'finished without a result: not known', $push( array( $job( 'FIN', '' ) ) ), array( 'check job 77', '' ) ),
    array( 'a job below it failed', $push( array( $job( 'FIN', 'OK' ) ), array( $child( '78', 'FIN', 'OK' ), $child( '79', 'FIN', 'FAIL' ), $child( '50', 'FIN', 'FAIL', '49' ) ) ), array( 'failed', 'job 79 (dev-79): FIN / FAIL' ) ),
    array( 'a job below it is still running', $push( array( $job( 'FIN', 'OK' ) ), array( $child( '78', 'ACT', 'PEND' ) ) ), array( 'check job 77', '' ) ),
    array( 'every job below it is OK', $push( array( $job( 'FIN', 'OK' ) ), array( $child( '78', 'FIN', 'OK' ) ) ), array( 'done', '' ) ),
) as $t )
{
    $checks++;
    print ( $t[1] === $t[2] ? 'ok   ' : 'FAIL ' ) . $t[0] . "\n";
    if( $t[1] !== $t[2] )
    {
        $failed++;
        print '     got ' . json_encode( $t[1] ) . ', want ' . json_encode( $t[2] ) . "\n";
    }
}
print "\n" . $checks . ' checks, ' . $failed . " failed\n";
exit( $failed === 0 ? 0 : 1 );
