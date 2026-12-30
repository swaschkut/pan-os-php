<?php
/**
 * ISC License - see LICENSE
 *
 * Files a run makes are for its user only (PH::privateFiles, PANOSPHP_UMASK), temporary files are in a folder of the user
 * (PH::privateTempDir), an installation that can not be written says so (PH::needWritableInstallation).
 *
 *   php tests/test_private_files.php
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
$root = dirname( __DIR__ );
$work = sys_get_temp_dir() . '/private-files-test-' . getmypid();
mkdir( $work, 0700 );
$mode = function( string $f ) { clearstatcache(); return file_exists( $f ) ? substr( sprintf( '%o', fileperms( $f ) ), -3 ) : null; };
$run = function( string $code, array $env = array() ) use ( $root, $work ) {
    file_put_contents( $work . '/t.php', "<?php\nset_include_path( " . var_export( $root, TRUE ) . " . PATH_SEPARATOR . get_include_path() );\n"
        . 'require_once ' . var_export( $root . '/lib/pan_php_framework.php', TRUE ) . ";\n" . $code );
    $p = proc_open( array( 'sh', '-c', 'umask 022; exec php "$0" 2>&1', $work . '/t.php' ), array( 1 => array( 'pipe', 'w' ) ), $pipes, $work,
        array( 'TMPDIR' => $work ) + $env + array( 'PATH' => getenv( 'PATH' ) ) );
    $out = stream_get_contents( $pipes[1] );
    return array( proc_close( $p ), $out );
};
$inContainer = is_file( '/.dockerenv' ) || is_file( '/run/.containerenv' ) || getenv( 'KUBERNETES_SERVICE_HOST' ) !== FALSE;
$save = '$d = new DOMDocument(); $d->loadXML( "<config/>" ); $d->save( %s ); mkdir( %s, 0777 );';

// ---- the rights of new files
$run( sprintf( $save, "'a.xml'", "'a'" ) );
eq( array( $mode( "$work/a.xml" ), $mode( "$work/a" ) ), $inContainer ? array( '644', '755' ) : array( '600', '700' ), 'a new file and folder: for the user only (a container: as the container has it)' );
$run( sprintf( $save, "'b.xml'", "'b'" ), array( 'PANOSPHP_UMASK' => '022' ) );
eq( array( $mode( "$work/b.xml" ), $mode( "$work/b" ) ), array( '644', '755' ), 'PANOSPHP_UMASK=022: as before' );
$run( sprintf( $save, "'c.xml'", "'c'" ), array( 'PANOSPHP_UMASK' => '0027' ) );
eq( array( $mode( "$work/c.xml" ), $mode( "$work/c" ) ), array( '640', '750' ), 'PANOSPHP_UMASK=0027: the group reads' );
$run( sprintf( $save, "'d.xml'", "'d'" ), array( 'PANOSPHP_UMASK' => 'x;999', 'KUBERNETES_SERVICE_HOST' => '192.0.2.1' ) );
eq( $mode( "$work/d.xml" ), '644', 'a container (here: Kubernetes): the umask stays; a wrong value is ignored' );
$r = $run( '', array() );
chmod( "$work/a.xml", 0644 );
$run( '$d = new DOMDocument(); $d->loadXML( "<config/>" ); $d->save( "a.xml" );' );
eq( $mode( "$work/a.xml" ), '644', 'a file that exists keeps its rights' );

// ---- the folder for temporary files
$uid = posix_geteuid();
$r = $run( 'echo PH::privateTempDir( "pt" );' );
eq( array( $r[0], $r[1], $mode( "$work/pt-$uid" ) ), array( 0, "$work/pt-$uid", '700' ), 'a folder of the user, mode 0700' );
chmod( "$work/pt-$uid", 0777 );
$run( 'echo PH::privateTempDir( "pt" );' );
eq( $mode( "$work/pt-$uid" ), '700', 'a folder open for others is closed' );
symlink( $work . '/a', "$work/ln-$uid" );
$r = $run( 'PH::privateTempDir( "ln" ); echo "GO-ON";' );
eq( array( $r[0] !== 0, strpos( $r[1], 'GO-ON' ), strpos( $r[1], 'can not be used' ) !== FALSE ), array( TRUE, FALSE, TRUE ), 'a link in its place is not used' );
if( $uid === 0 )
{
    mkdir( "$work/ot-0", 0777 );
    chown( "$work/ot-0", 65534 );
    $r = $run( 'PH::privateTempDir( "ot" ); echo "GO-ON";' );
    eq( array( $r[0] !== 0, strpos( $r[1], 'GO-ON' ) ), array( TRUE, FALSE ), 'a folder of another user is not used' );
}

// ---- an installation that can not be written
$r = $run( 'PH::needWritableInstallation( ' . var_export( "$work/new/folder/file", TRUE ) . ' ); echo "ok";' );
eq( $r, array( 0, 'ok' ), 'a folder that does not exist yet: its parent decides' );
mkdir( "$work/ro", 0555 );
chmod( $work, 0755 );
$r = $run( ( $uid === 0 ? 'posix_setuid( 65534 ); ' : '' ) . 'PH::needWritableInstallation( ' . var_export( "$work/ro/file", TRUE ) . ' ); echo "ok";' );
eq( array( $r[0] !== 0, strpos( $r[1], '--user root' ) !== FALSE ), array( TRUE, TRUE ), 'not writable: stops and says what to do' );

// ---- no fixed name in /tmp, no 777 in the image, the containers of the viewer
$bad = array();
foreach( array( 'lib', 'utils/lib', 'utils/develop' ) as $dir )
    foreach( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( "$root/$dir", FilesystemIterator::SKIP_DOTS ) ) as $f )
        if( substr( (string)$f, -4 ) === '.php' && preg_match( '#(file_put_contents|fopen|save|>)\(?\s*[\'"]/tmp/#', (string)file_get_contents( (string)$f ) ) )
            $bad[] = (string)$f;
eq( $bad, array(), 'nothing is written to a fixed name in /tmp' );
$bad = array();
foreach( glob( "$root/docker/*" ) as $f )
    if( is_file( $f ) && preg_match( '/chmod[ =](-R )?0?777/', (string)file_get_contents( $f ) ) )
        $bad[] = basename( $f );
eq( $bad, array(), 'no image with code that everybody can change' );

$compose = (string)file_get_contents( "$root/utils/develop/config-viewer/docker-compose.yml" );
$anchor = substr( $compose, (int)strpos( $compose, 'x-viewer:' ), (int)strpos( $compose, "\nservices:" ) - (int)strpos( $compose, 'x-viewer:' ) );
eq( array( preg_match( '/^  read_only: true$/m', $anchor ), preg_match( '/^  cap_drop: \[ "ALL" \]$/m', $anchor ), preg_match( '/^  cap_add: \[ "CHOWN", "SETUID", "SETGID" \]$/m', $anchor ),
        substr_count( $compose, 'security_opt:' ), preg_match_all( '/security_opt: \[ "no-new-privileges"/', $compose ), preg_match( '#^    - "/tmp:rw,noexec,nosuid#m', $anchor ) ),
    array( 1, 1, 1, 2, 2, 1 ), 'viewer: read-only, no capabilities but those of the start, no-new-privileges (also where a service has a list of its own)' );
$start = (string)file_get_contents( "$root/utils/develop/config-viewer/docker/start.sh" );
eq( array( preg_match( '#sessions="/tmp/#', $start ), strpos( $start, 'session.save_path="$sessions"' ) !== FALSE, strpos( $start, 'upload_tmp_dir="$uploads"' ) !== FALSE ), array( 1, TRUE, TRUE ),
    'viewer: logins and uploads are where the read-only container can write' );
$bad = array();
foreach( array_merge( array( "$root/utils/develop/config-viewer/README.md", "$root/utils/develop/config-viewer/panosphp-viewer" ), glob( "$root/utils/develop/config-viewer/docs/*.md" ) ) as $f )
    foreach( preg_grep( '/exec .*\bweb (php|"\$@")/', file( $f ) ) as $l )
        if( strpos( $l, '-u ubuntu' ) === FALSE )
            $bad[] = trim( $l );
eq( $bad, array(), 'every command in the web container names the user (root can not read the data)' );

exec( 'rm -r ' . escapeshellarg( $work ) );
echo "$checks checks, $failed failed\n";
exit( $failed ? 1 : 0 );
