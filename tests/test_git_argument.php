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
 * Argument "git": the configuration file before and after the change is committed in the folder of the file. Synthetic input.
 *
 *   php tests/test_git_argument.php
 */
$repo = dirname( __DIR__ );
$dir = sys_get_temp_dir() . '/git-argument-' . getmypid();
mkdir( $dir, 0700 );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$checks = 0; $failed = 0;
$eq = function( $got, $want, string $msg ) use ( &$checks, &$failed ) {
    $checks++; $ok = $got === $want;
    print ( $ok ? "ok   " : "FAIL " ) . $msg . ( $ok ? "" : "\n     got:  " . json_encode( $got ) . "\n     want: " . json_encode( $want ) ) . "\n";
    if( !$ok ) $failed++;
};
copy( $repo . '/tests/input/misconfigured.xml', $dir . '/in.xml' );
file_put_contents( $dir . '/other.txt', 'not a part of it' );
$env = 'GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com ';
$git = function( string $args ) use ( $dir, $env ) { exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . $env . 'git ' . $args . ' 2>&1', $o ); return $o; };
$run = function( string $arg, string $action ) use ( $dir, $repo, $env ) {
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . $env . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' )
        . ' type=address in=in.xml out=in.xml location=any ' . $arg . ' ' . escapeshellarg( 'filter=(name eq f-192.0.2.5)' ) . ' ' . escapeshellarg( 'actions=' . $action ) . ' 2>&1', $o, $rc );
    if( $rc !== 0 )
        print implode( "\n", array_slice( $o, -15 ) ) . "\n";
    return $rc;
};
$rc = $run( 'git', 'description-append:first' );
$eq( array( $rc, count( $git( 'log --oneline' ) ), $git( 'ls-files' ) ), array( 0, 2, array( 'in.xml' ) ), 'two commits: the file before and after the change; another file in the folder is not taken' );
$eq( array( substr_count( implode( "\n", $git( 'show HEAD:in.xml' ) ), 'first' ), substr_count( implode( "\n", $git( 'show HEAD~1:in.xml' ) ), 'first' ) ), array( 1, 0 ), 'the change is in the second commit only' );
$rc = $run( 'git', 'display' );
$eq( array( $rc, count( $git( 'log --oneline' ) ) ), array( 0, 2 ), 'nothing changed: no commit, no error (with another file in the folder)' );
print "\n$checks checks, $failed failed\n";
exit( $failed ? 1 : 0 );
