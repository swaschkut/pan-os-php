<?php
/**
 * The version of pan-os-php per branch (PH::$releaseVersions, PH::frameworkRelease()):
 *   - one table in PH.php, the same in every branch (a merge never changes or conflicts it); the branch of a copy comes
 *     from outside: PANOSPHP_RELEASE, lib/RELEASE (Docker build), .git/HEAD, the folder name of a ZIP download
 *   - a branch like 'beta-fix' counts as 'beta'; not known: the newest version, release label 'unknown'
 *
 *   cd tests && php test_framework_release.php
 *
 * Exit code 0 = all passed.
 */

$here = dirname(__FILE__);
$failed = array();
$checks = 0;

function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode($expected) . "\n      got      " . json_encode($actual);
    else
        print "ok   " . $msg . "\n";
}

// what a process says with PANOSPHP_RELEASE=$release (a process of its own: the release is read once per process)
$probe = function( $release ) use ( $here ) {
    $code = 'require ' . var_export( $here . '/../lib/pan_php_framework.php', TRUE ) . '; echo json_encode( array( PH::frameworkVersion(), PH::frameworkRelease(), PH::frameworkVersion( "numbers" ) ) );';
    $out = array();
    exec( 'env PANOSPHP_RELEASE=' . escapeshellarg( $release ) . ' ' . escapeshellarg( PHP_BINARY ) . ' -r ' . escapeshellarg( $code ) . ' 2>&1', $out );
    return json_decode( implode( "\n", $out ), TRUE );
};

require_once $here . '/../lib/pan_php_framework.php';
$table = PH::$releaseVersions;
eq( array_keys( $table ), array( 'main', 'dev', 'beta', 'alpha' ), 'the table has the four branches' );
$ok = TRUE;
foreach( $table as $branch => $v )
    $ok = $ok && is_array( $v ) && count( $v ) === 2 && preg_match( '/^2\.1\.\d+$/', $v[0] ) === 1 && is_string( $v[1] );
eq( $ok, TRUE, 'every entry: a version 2.1.x and a release label' );
eq( array( version_compare( $table['main'][0], $table['dev'][0], '<=' ), version_compare( $table['dev'][0], $table['beta'][0], '<=' ), version_compare( $table['beta'][0], $table['alpha'][0], '<=' ) ),
    array( TRUE, TRUE, TRUE ), 'the versions grow from main to alpha' );

foreach( $table as $branch => $v )
{
    $r = $probe( $branch );
    eq( array( $r[0] ?? null, $r[1] ?? null, $r[2] ?? null ), array( $v[0] . '.' . $v[1], array( $branch, 'PANOSPHP_RELEASE' ), $v[0] ),
        'PANOSPHP_RELEASE=' . $branch . ': version ' . $v[0] . '.' . $v[1] );
}
$r = $probe( 'beta-fix' );
eq( $r[1] ?? null, array( 'beta', 'PANOSPHP_RELEASE' ), 'a branch beta-fix counts as beta' );
$versions = array_column( $table, 0 );
usort( $versions, 'version_compare' );
// a value that is not known: the next sources (lib/RELEASE, .git/HEAD, folder name) - none: the newest version, "unknown"
$r = $probe( 'no-such-branch' );
$rel = $r[1] ?? array( 'x', 'x' );
$fine = $rel[0] === null ? ( $rel[1] === 'unknown' && ( $r[0] ?? null ) === end( $versions ) . '.unknown' )
    : ( in_array( $rel[1], array( 'lib/RELEASE', '.git/HEAD', 'folder name' ), TRUE ) && isset( $table[$rel[0]] ) && ( $r[0] ?? null ) === $table[$rel[0]][0] . '.' . $table[$rel[0]][1] );
eq( $fine, TRUE, 'PANOSPHP_RELEASE not known: the branch of the checkout / image, else the newest version as "unknown" (here: ' . ( $r[0] ?? '?' ) . ' from ' . ( $rel[1] ?? '?' ) . ')' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
if( count( $failed ) )
{
    foreach( $failed as $m ) print " - " . $m . "\n";
    exit( 1 );
}
exit( 0 );
