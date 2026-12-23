<?php
/**
 * type=playbook inmemory: the configuration is loaded once, every step works on it in memory and it is saved once at
 * the end. The result must be the one of the playbook without it (a stage file per step): the same configuration, the
 * same set commands in the same files. Synthetic configurations (tests/input).
 *
 *   php tests/test_playbook_inmemory.php
 */
$repo = dirname( __DIR__ );
$checks = 0;
$failed = array();
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok   " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
        $failed[] = " - " . $what . "\n      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got );
}
$tmp = sys_get_temp_dir() . '/pbmem-' . getmypid();
mkdir( $tmp, 0700, TRUE );
register_shutdown_function( function() use ( $tmp ) { exec( 'rm -rf ' . escapeshellarg( $tmp ) ); } );

/** a playbook run in its own project folder; returns exit code, log, folder */
$run = function( string $name, string $config, string $playbook, array $more ) use ( $repo, $tmp ) {
    $dir = $tmp . '/' . $name;
    mkdir( $dir, 0700, TRUE );
    $out = array();
    exec( 'cd ' . escapeshellarg( $tmp ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=playbook in=' . escapeshellarg( $config )
        . ' out=' . escapeshellarg( $dir . '/applied.xml' ) . ' json=' . escapeshellarg( $playbook ) . ' outputformatset=' . escapeshellarg( $dir . '/set.txt' )
        . ' projectfolder=' . escapeshellarg( $dir ) . ' ' . implode( ' ', array_map( 'escapeshellarg', $more ) ) . ' 2>&1', $out, $rc );
    return array( 'rc' => $rc, 'log' => implode( "\n", $out ), 'dir' => $dir );
};
/** the lines of a file, sorted (the order inside a file follows the comparison, not the steps) */
$lines = function( string $file ) {
    $l = is_file( $file ) ? array_values( array_filter( array_map( 'rtrim', file( $file ) ), 'strlen' ) ) : array( '(no file)' );
    sort( $l );
    return $l;
};
/** the configuration without the layout of the file */
$xml = function( string $file ) {
    $d = new DOMDocument();
    $d->preserveWhiteSpace = FALSE;
    if( !is_file( $file ) || !@$d->load( $file ) )
        return '(no file)';
    return $d->C14N();
};
$loads = function( string $log ) { return substr_count( $log, 'Reading XML file from disk' ) + substr_count( $log, 'inmemory: reading XML file from disk' ); };

// ---- the visibility playbook of pan-os-php on a Panorama and on a firewall: created objects (type=device) are used by
// the steps after them, one step has its own outputformatset file, the first step (xml-issue) works on the file
$visibility = $repo . '/utils/api/v1/playbook/visibility.json';
$steps = count( json_decode( (string)file_get_contents( $visibility ), TRUE )['command'] );
foreach( array( 'panorama' => $repo . '/tests/input/panorama-8.1.xml', 'firewall' => $repo . '/tests/input/system-firewall.xml' ) as $kind => $config )
{
    $a = $run( $kind . '-files', $config, $visibility, array() );
    $b = $run( $kind . '-memory', $config, $visibility, array( 'inmemory' ) );
    $files = array();
    foreach( glob( $a['dir'] . '/*.txt' ) ?: array() as $f )
        $files[] = basename( $f );
    $same = array();
    foreach( $files as $f )
        $same[$f] = $lines( $a['dir'] . '/' . $f ) === $lines( $b['dir'] . '/' . $f );
    eq( array( $a['rc'], $b['rc'], count( $files ) >= 2, count( $lines( $a['dir'] . '/set.txt' ) ) > 20, array_keys( array_filter( $same, function( $s ) { return !$s; } ) ),
        $xml( $a['dir'] . '/applied.xml' ) === $xml( $b['dir'] . '/applied.xml' ), strlen( $xml( $b['dir'] . '/applied.xml' ) ) > 1000 ),
        array( 0, 0, TRUE, TRUE, array(), TRUE, TRUE ), $kind . ': inmemory gives the configuration and the set commands of the run with a stage file per step (every outputformatset file)' );
    eq( array( $loads( $a['log'] ) >= $steps - 4, $loads( $b['log'] ) <= 3, substr_count( $b['log'], 'Using the configuration already loaded in memory' ) >= $steps - 6,
        count( glob( $b['dir'] . '/working-files/*.xml' ) ?: array() ) <= 2 ),
        array( TRUE, TRUE, TRUE, TRUE ), $kind . ': the configuration is read once after the step that works on the file (xml-issue) - not once per step; no stage file per step' );
}

// ---- a step that names its own in= / out= and a step type without a configuration run as before; the steps around
// them go on in memory
$pb = $tmp . '/own.json';
file_put_contents( $pb, json_encode( array( 'stagename' => 'working-files/own-', 'command' => array(
    array( 'type' => 'address', 'actions' => 'actions=description-append:one', 'filter' => 'filter=(object is.ip-netmask)', 'location' => 'location=any' ),
    array( 'type' => 'stats' ),
    array( 'type' => 'address', 'actions' => 'actions=description-append:two', 'filter' => 'filter=(object is.ip-netmask)', 'location' => 'location=any', 'outputformatset' => 'outputformatset=second.txt' ),
    array( 'type' => 'xml-issue' ),
    array( 'type' => 'address', 'actions' => 'actions=description-append:three', 'filter' => 'filter=(object is.ip-netmask)', 'location' => 'location=any' ),
) ) ) );
$a = $run( 'own-files', $repo . '/tests/input/panorama-8.1.xml', $pb, array() );
$b = $run( 'own-memory', $repo . '/tests/input/panorama-8.1.xml', $pb, array( 'inmemory' ) );
eq( array( $a['rc'], $b['rc'], $lines( $a['dir'] . '/set.txt' ) === $lines( $b['dir'] . '/set.txt' ), $lines( $a['dir'] . '/second.txt' ) === $lines( $b['dir'] . '/second.txt' ),
    count( $lines( $b['dir'] . '/second.txt' ) ) > 1, $xml( $a['dir'] . '/applied.xml' ) === $xml( $b['dir'] . '/applied.xml' ),
    (bool)preg_match( '/onetwothree|one ?two ?three/', (string)@file_get_contents( $b['dir'] . '/applied.xml' ) ), $loads( $b['log'] ) ),
    array( 0, 0, TRUE, TRUE, TRUE, TRUE, TRUE, 3 ),
    'steps in memory, a read-only step (stats) on it, a step with its own set-command file, a step on the file (xml-issue) in between: the same result; the configuration is read for the first step, by xml-issue and once after it' );

// ---- without out= nothing is saved; subprocess wins over inmemory
$out = array();
exec( 'cd ' . escapeshellarg( $tmp ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=playbook in=' . escapeshellarg( $repo . '/tests/input/panorama-8.1.xml' )
    . ' out=' . escapeshellarg( $tmp . '/sub.xml' ) . ' json=' . escapeshellarg( $pb ) . ' projectfolder=' . escapeshellarg( $tmp . '/sub' ) . ' inmemory subprocess 2>&1', $out, $rc );
$log = implode( "\n", $out );
eq( array( $rc, strpos( $log, 'inmemory: not used' ) !== FALSE, strpos( $log, 'Using the configuration already loaded in memory' ) === FALSE, is_file( $tmp . '/sub.xml' ) ), array( 0, TRUE, TRUE, TRUE ),
    'inmemory with subprocess: not used, and the log says so' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n" . implode( "\n", $failed ) . ( count( $failed ) ? "\n" : '' );
exit( count( $failed ) ? 1 : 0 );
