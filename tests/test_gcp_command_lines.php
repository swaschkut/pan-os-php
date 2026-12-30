<?php
/**
 * ISC License - see LICENSE
 *
 * type=gcp: what goes into the command lines of gcloud / kubectl - against programs of the same name that only write down
 * their arguments. No cluster is reached.
 *
 *   php tests/test_gcp_command_lines.php
 */
$checks = 0; $failed = 0;
function eq( $got, $want, string $what ): void
{
    global $checks, $failed;
    $checks++;
    if( $got === $want )
        return;
    $failed++;
    echo "FAILED: $what\n  expected " . json_encode( $want ) . "\n  got      " . json_encode( $got ) . "\n";
}
$w = sys_get_temp_dir() . '/gcp-test-' . getmypid();
mkdir( "$w/bin", 0700, TRUE );
// each call: one line of JSON with the arguments; "get pods" answers with the line of PODS
$fake = "#!/usr/bin/env php\n<?php \$a = \$argv; \$a[0] = basename( \$a[0] ); file_put_contents( " . var_export( "$w/calls", TRUE ) . ", json_encode( \$a, JSON_UNESCAPED_SLASHES ) . \"\\n\", FILE_APPEND );\n"
    . "if( in_array( 'pods', \$a, TRUE ) ) echo getenv( 'PODS' ) . \"\\n\"; else echo 'answer';\n";
foreach( array( 'gcloud', 'kubectl', 'open' ) as $p )
{
    file_put_contents( "$w/bin/$p", $fake );
    chmod( "$w/bin/$p", 0755 );
}
$run = function( array $args, string $pods = '100200-0   1/1   Running' ) use ( $w ) {
    @unlink( "$w/calls" );
    $home = getcwd();
    chdir( $w );
    $p = proc_open( array_merge( array( PHP_BINARY, dirname( __DIR__ ) . '/utils/pan-os-php.php', 'type=gcp' ), $args ), array( 1 => array( 'pipe', 'w' ), 2 => array( 'redirect', 1 ) ), $pipes, $w,
        array( 'PATH' => "$w/bin:" . getenv( 'PATH' ), 'HOME' => $w, 'PODS' => $pods ) );
    $out = stream_get_contents( $pipes[1] );
    $code = proc_close( $p );
    chdir( $home );
    $calls = is_file( "$w/calls" ) ? array_map( 'json_decode', file( "$w/calls", FILE_IGNORE_NEW_LINES ) ) : array();
    return array( $code, $out, array_values( array_filter( $calls, function( $c ) { return $c[0] === 'kubectl' && !in_array( 'pods', $c, TRUE ); } ) ) );
};
file_put_contents( "$w/.panconfkeystore", '' );
$pw = "p'w`touch $w/X2`";

$r = $run( array( 'actions=validation', 'tenantid=100200', 'validation-command=ls /opt | wc -l; touch ' . $w . '/X1' ) );
eq( array( count( $r[2] ), array_slice( $r[2][0] ?? array(), -4 ), is_file( "$w/X1" ) ), array( 1, array( '--', 'sh', '-c', 'ls /opt | wc -l; touch ' . $w . '/X1' ), FALSE ),
    'validation-command: runs in the container only, nothing of it on this computer' );
foreach( array( 'tenantid=1;touch ' . $w . '/X3', 'tenantid=-f/etc/passwd', "tenantid=1\n" ) as $bad )
{
    $r = $run( array( 'actions=validation', $bad, 'validation-command=ls' ) );
    eq( array( $r[0] !== 0, $r[2], strpos( $r[1], 'only letters, digits' ) !== FALSE ), array( TRUE, array(), TRUE ), 'refused: ' . json_encode( $bad ) );
}
$r = $run( array( 'actions=validation', 'tenantid=100200', 'validation-command=ls' ), '100200$(touch${IFS}' . $w . '/X4)   1/1' );
eq( array( $r[0] !== 0, $r[2], is_file( "$w/X4" ) ), array( TRUE, array(), FALSE ), 'a name of the cluster that is not a name of a pod: refused' );

// the MySQL password: one argument, never shown
file_put_contents( "$w/store.php", '<?php set_include_path( ' . var_export( dirname( __DIR__ ), TRUE ) . ' ); require_once "lib/pan_php_framework.php"; PanAPIConnector::findOrCreateConnectorFromHost( "gcp-mysql-password", ' . var_export( $pw, TRUE ) . ' );' );
exec( 'HOME=' . escapeshellarg( $w ) . ' ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( "$w/store.php" ) . ' 2>&1' );
$r = $run( array( 'actions=mysql-validation', 'tenantid=100200' ), 'mgmtsvc-1   1/1' );
$stored = '';
foreach( $r[2] as $c )
    foreach( $c as $a )
        if( strpos( $a, '-p' ) === 0 && $a !== '-P' )
            $stored = $a;
eq( array( count( $r[2] ), $stored, is_file( "$w/X2" ), strpos( $r[1], "p'w" ), strpos( $r[1], '-p**********' ) !== FALSE ), array( 6, '-p' . $pw, FALSE, FALSE, TRUE ),
    'mysql-validation: the password is one argument, runs nothing and is not in the output' );
eq( end( $r[2][0] ), "select * from adi_adm_customer_info where tenant_id='100200_onprem'\\G", 'mysql-validation: the query as it was' );

exec( 'rm -r ' . escapeshellarg( $w ) );
echo "$checks checks, $failed failed\n";
exit( $failed ? 1 : 0 );
