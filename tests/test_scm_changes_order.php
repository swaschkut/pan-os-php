<?php
/**
 * type=scm-changes: order of the SCM API requests when new snippets are attached to an existing folder - the PUT that
 * attaches them ('All') comes right after the new snippets, before the objects and rules (before: after every POST).
 * Case: objects snippet attached to 'All', policy snippet (not attached) with a rule that uses its objects.
 * Synthetic data only (tests/input/SCM-import.xml + objects written here).
 *
 *   php tests/test_scm_changes_order.php
 */
$repo = dirname( __DIR__ );
$dir = sys_get_temp_dir() . '/scmchorder-' . getmypid();
@mkdir( $dir, 0700, TRUE );
$base = $repo . '/tests/input/SCM-import.xml';

$code = 'require ' . var_export( $repo . '/lib/pan_php_framework.php', TRUE ) . ';'
    . '$d = new DOMDocument(); $d->load( ' . var_export( $base, TRUE ) . ' ); $scm = new BuckbeakConf(); $scm->load_from_domxml( $d );'
    . '$objs = $scm->createSnippet( "objs-a" ); $pol = $scm->createSnippet( "policy-a" ); $scm->findContainer( "All" )->addSnippet( $objs );'
    . '$a = $objs->addressStore->newAddress( "net-clients", "ip-netmask", "203.0.113.0/24" );'
    . '$r = $pol->securityRules->newSecurityRule( "r1" ); $r->source->addObject( $a ); $r->setAction( "allow" );'
    . '$scm->save_to_file( ' . var_export( $dir . '/new.xml', TRUE ) . ' );';
exec( escapeshellarg( PHP_BINARY ) . ' -r ' . escapeshellarg( $code ) . ' 2>&1', $o1, $rc1 );
exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=scm-changes '
    . escapeshellarg( 'file1=' . $base ) . ' ' . escapeshellarg( 'file2=' . $dir . '/new.xml' ) . ' ' . escapeshellarg( 'out=' . $dir . '/changes.json' ) . ' 2>&1', $o2, $rc2 );
$j = json_decode( (string)@file_get_contents( $dir . '/changes.json' ), TRUE );
$seq = array();
foreach( $j['requests'] ?? array() as $req )
{
    $b = (array)$req['body'];
    $seq[] = $req['method'] . ' ' . $req['object']['resource'] . ( $req['object']['resource'] == 'folders' ? ' ' . implode( '+', $b['snippets'] ?? array() ) : ' ' . $req['object']['name'] );
}

$checks = 0; $failed = array();
$ok = function( $cond, $msg ) use ( &$checks, &$failed ) { $checks++; print ( $cond ? "ok   " : "FAIL " ) . $msg . "\n"; if( !$cond ) $failed[] = $msg; };
$ok( $rc1 === 0 && $rc2 === 0 && is_array( $j ), 'changed SCM configuration written, requests generated' );
$ok( $seq === array( 'POST snippets objs-a', 'POST snippets policy-a', 'PUT folders Panorama-Shared+objs-a', 'POST addresses net-clients', 'POST security-rules r1' ),
    "the PUT that attaches the new snippet to 'All' runs before the objects and rules" );
exec( 'rm -rf ' . escapeshellarg( $dir ) );
print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
if( count( $failed ) ) { print json_encode( $seq ) . "\n" . implode( "\n", array_slice( array_merge( $o1, $o2 ), -15 ) ) . "\n"; exit( 1 ); }
exit( 0 );
