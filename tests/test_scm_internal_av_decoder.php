<?php
/**
 * ISC License
 *
 * Copyright (c) 2024, Sven Waschkut - pan-os-php@waschkut.net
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
 * SCM export: the AV decoder actions of a WildFire-and-antivirus profile come from the internal UI API only
 * (config/internal/wildfire-anti-virus-profiles.json, matched by @uuid = id) - with the file the XML of
 * type=scm-export-xml has them, without it (import without the internal UI API / refused host) it has none.
 * Synthetic tenant.
 *
 *   php tests/test_scm_internal_av_decoder.php
 */
$repo = dirname( __DIR__ );
$dir = sys_get_temp_dir() . '/scmavdec-' . getmypid();
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$checks = 0;
$failed = 0;
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok   " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
    {
        $failed++;
        echo "      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got ) . "\n";
    }
}
$w = function( string $file, array $data ) use ( $dir ) {
    $p = $dir . '/export/' . $file;
    if( !is_dir( dirname( $p ) ) )
        mkdir( dirname( $p ), 0700, TRUE );
    file_put_contents( $p, json_encode( $data ) );
};
$w( 'manifest.json', array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) );
$w( 'config/01_folders.json', array( 'data' => array( array( 'id' => 'f-all', 'name' => 'All', 'parent' => '', 'type' => 'container' ) ) ) );
$w( 'config/02_snippets.json', array( 'data' => array() ) );
$w( 'config/03_devices.json', array( 'data' => array() ) );
$w( 'config/folders/All/76_wildfire-anti-virus-profiles.json', array( 'container' => 'All', 'data' => array( array( 'id' => 'uuid-av-1', 'name' => 'av-1', 'folder' => 'All',
    'rules' => array( array( 'name' => 'r1', 'analysis' => 'public-cloud', 'application' => array( 'any' ), 'direction' => 'both', 'file_type' => array( 'any' ) ) ) ) ) ) );

/** protocol => action / wildfire-action of the profile in the XML of scm-export-xml */
$decoder = function() use ( $repo, $dir ): array {
    $out = array();
    exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=scm-export-xml in=scm-export://' . escapeshellarg( $dir . '/export' )
        . ' out=' . escapeshellarg( $dir . '/out.xml' ) . ' shadow-ignoreinvalidaddressobjects 2>&1', $log, $rc );
    if( $rc !== 0 || !is_file( $dir . '/out.xml' ) )
        return array( 'failed' => implode( "\n", array_slice( $log, -8 ) ) );
    $d = new DOMDocument();
    $d->load( $dir . '/out.xml' );
    $x = new DOMXPath( $d );
    $out['profiles'] = $x->query( "//virus-and-wildfire-analysis/entry[@name='av-1']" )->length;
    foreach( $x->query( "//virus-and-wildfire-analysis/entry[@name='av-1']/decoder/entry" ) as $e )
        $out[$e->getAttribute( 'name' )] = $x->evaluate( 'string(action)', $e ) . '/' . $x->evaluate( 'string(wildfire-action)', $e );
    unlink( $dir . '/out.xml' );
    return $out;
};
eq( $decoder(), array( 'profiles' => 1 ), 'without the internal answer: the profile has no decoder actions (the viewer: not set)' );
$w( 'config/internal/wildfire-anti-virus-profiles.json', array( 'data' => array( array( '@name' => 'av-1', '@uuid' => 'uuid-av-1',
    'decoder' => array( 'entry' => array( array( '@name' => 'http', 'action' => 'reset-both', 'wildfire-action' => 'reset-both' ), array( '@name' => 'http2', 'action' => 'drop', 'wildfire-action' => 'drop' ),
        array( '@name' => 'smtp', 'action' => 'alert', 'wildfire-action' => 'default' ) ) ) ) ) ) );
eq( $decoder(), array( 'profiles' => 1, 'http' => 'reset-both/reset-both', 'http2' => 'drop/drop', 'smtp' => 'alert/default' ), 'with config/internal: the decoder actions of the tenant' );
echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
