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
 * type=playbook continue-on-error: a failing step does not end the playbook - reported, the next step goes on with the
 * configuration of the step before it, the failed steps at the end and in playbook-failed-steps.json, exit code 0.
 * Without it the run stops at the failing step as before.
 *   php tests/test_playbook_continue_on_error.php
 */
$here = dirname( __FILE__ );
$tool = $here . '/../utils/pan-os-php.php';
$in = $here . '/input/panorama-10.0-merger.xml';
$failed = array(); $checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    print ( $actual === $expected ? "ok   " : "FAIL " ) . $msg . "\n";
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
}
$tmp = sys_get_temp_dir() . '/playbook-coe-' . getmypid();
mkdir( $tmp );
register_shutdown_function( function() use ( $tmp ) { exec( 'rm -rf ' . escapeshellarg( $tmp ) ); } );
$step = function( string $action ) { return array( 'type' => 'address', 'location' => 'location=any', 'filter' => 'filter=(name eq shared-host1)', 'actions' => 'actions=' . $action ); };
$steps = array( $step( 'description-append:COE1' ), $step( 'tag-add:tag-that-does-not-exist' ), $step( 'description-append:COE3' ) );
$run = function( array $playbook, array $more = array() ) use ( $tmp, $tool, $in ) {
    foreach( glob( $tmp . '/*' ) as $f ) unlink( $f );
    file_put_contents( $tmp . '/pb.json', json_encode( $playbook ) );
    $p = proc_open( array_merge( array( PHP_BINARY, $tool, 'type=playbook', 'json=' . $tmp . '/pb.json', 'in=' . $in, 'out=' . $tmp . '/out.xml', 'stagename=' . $tmp . '/stage-' ), $more ),
        array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'pipe', 'w' ), 2 => array( 'redirect', 1 ) ), $pipes, $tmp );
    $log = stream_get_contents( $pipes[1] );
    $code = proc_close( $p );
    $out = (string)@file_get_contents( $tmp . '/out.xml' );
    return array( $code, $log, preg_match( '#<entry name="shared-host1">.*?<description>([^<]*)</description>#s', $out, $m ) ? $m[1] : null,
        json_decode( (string)@file_get_contents( $tmp . '/playbook-failed-steps.json' ), TRUE ) );
};
list( $code, $log, $desc, $json ) = $run( array( 'continue-on-error' => TRUE, 'command' => $steps ) );
eq( array( $code, $desc, $json['steps'] ?? null, array_column( $json['failed'] ?? array(), 'step' ), $json['failed'][0]['exit'] ?? null,
        strpos( $json['failed'][0]['command'] ?? '', 'tag-that-does-not-exist' ) !== FALSE, strpos( $log, 'PLAYBOOK STEP FAILED: step 2 ' ) !== FALSE, strpos( $log, 'PLAYBOOK FAILED STEPS: 1 of 3' ) !== FALSE,
        count( glob( $tmp . '/stage-10.xml' ) ) ),
    array( 0, 'COE1 COE3', 3, array( 2 ), 1, TRUE, TRUE, TRUE, 0 ),
    'continue-on-error (key of the playbook): exit code 0, step 3 ran on the configuration of step 1, step 2 listed in run.log and in playbook-failed-steps.json, its stage file removed' );
list( $code, , $desc ) = $run( array( 'command' => $steps ), array( 'continue-on-error' ) );
eq( array( $code, $desc ), array( 0, 'COE1 COE3' ), 'continue-on-error as an argument: the same' );
list( $code, , $desc, $json ) = $run( array( 'continue-on-error' => TRUE, 'command' => array( $steps[0], $steps[2] ) ) );
eq( array( $code, $desc, $json ), array( 0, 'COE1 COE3', array( 'steps' => 2, 'failed' => array() ) ), 'continue-on-error, no step fails: an empty list' );
list( $code, $log, , $json ) = $run( array( 'continue-on-error' => 'yes', 'command' => $steps ) );
eq( array( $code !== 0, $json, file_exists( $tmp . '/out.xml' ) ), array( TRUE, null, FALSE ), 'without it (only true switches it on): the playbook stops at the failing step, as before' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $m )
    print " - " . $m . "\n";
exit( count( $failed ) ? 1 : 0 );
