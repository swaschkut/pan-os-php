<?php
/**
 * Copyright (c) 2024, Sven Waschkut - pan-os-php@waschkut.net
 *
 * type=playbook-validation: the names of the configurations in origin/ go into command lines - a name with shell characters
 * is a name and no command. A stand-in "pan-os-php" writes down the arguments it gets. Synthetic data.
 *
 *   php tests/test_playbook_validation_names.php
 */
$repo = dirname( __DIR__ );
$checks = 0; $failed = 0;
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok   " : "FAIL " ) . $what . ( $got === $want ? '' : ' - expected ' . json_encode( $want ) . ', got ' . json_encode( $got ) ) . "\n";
    if( $got !== $want ) $failed++;
}
$dir = sys_get_temp_dir() . '/pan-os-php-validation-names-' . getmypid();
mkdir( $dir . '/bin', 0700, TRUE );
mkdir( $dir . '/origin' );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
file_put_contents( $dir . '/bin/pan-os-php', "#!/bin/sh\nfor a in \"\$@\"; do printf '%s\\n' \"\$a\" >> " . escapeshellarg( $dir . '/args' ) . "; done\n" );
chmod( $dir . '/bin/pan-os-php', 0700 );
$names = array( 'plain.xml', "a';touch COMMAND-WAS-RUN;'.xml", 'b $(touch COMMAND-WAS-RUN) c.xml' );
foreach( $names as $n )
    file_put_contents( $dir . '/origin/' . $n, '<config version="11.1.0"><shared/></config>' );
foreach( array( 'alpha', 'alpha generate-stats-only', 'alpha generate-sp-only', 'compare-beta-alpha' ) as $mode )
{
    @unlink( $dir . '/args' );
    exec( 'cd ' . escapeshellarg( $dir ) . ' && PATH=' . escapeshellarg( $dir . '/bin:' . getenv( 'PATH' ) ) . ' ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' )
        . ' type=playbook-validation tool=local playbook-file=p.json bp-setting-file=bp.json ' . $mode . ' 2>&1', $o, $rc );
    $args = is_file( $dir . '/args' ) ? file( $dir . '/args', FILE_IGNORE_NEW_LINES ) : array();
    $got = array();
    foreach( $names as $n )
        foreach( array( 'in=origin/' . $n, 'in=alpha/' . $n, 'file1=beta/' . $n ) as $a )
            if( in_array( $a, $args, TRUE ) )
                $got[$n] = TRUE;
    eq( count( $got ), count( $names ), $mode . ': every name arrives as it is' );
    eq( count( glob( $dir . '/{,*/}COMMAND-WAS-RUN', GLOB_BRACE ) ), 0, $mode . ': no command in a name is run' );
}
echo $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
