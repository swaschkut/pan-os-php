<?php

/**
 * ISC License
 *
 * Copyright (c) 2014-2018, Palo Alto Networks Inc.
 * Copyright (c) 2019, Palo Alto Networks Inc.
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
 */

/**
 * predefined.xml (App-ID, threats, regions, predefined lists, ... - 31 MB): how it is read when a configuration is
 * loaded. Every pass over the file costs ~0.25 s, and that is paid by every call of pan-os-php:
 *  - a load reads the file 3 times (app names, app details, all small sections) - it was 6 times
 *  - with PANOSPHP_PREDEFINED_XML every store reads THAT file (before: the apps from it, everything else from the file
 *    of the installation, which was built as a whole DOM for it - 9 passes, 8 s)
 *  - the cache (PANOSPHP_CACHE_DIR, PH::predefinedCacheDir()): its sections in files of their own, made once -
 *    then no pass over predefined.xml at all, the same data
 *  - stage B: the apps as plain data (JSON) - App objects built from it, every property and reference the same;
 *    a broken or changed data file is not used
 *
 *   php tests/test_predefined_load.php
 */
$repo = dirname( __DIR__ );
$checks = 0; $failed = array();
$eq = function( $got, $want, $msg ) use ( &$checks, &$failed ) {
    $checks++; $ok = $got === $want;
    print ( $ok ? "ok   " : "FAIL " ) . $msg . ( $ok ? "" : "\n     got:  " . json_encode( $got ) . "\n     want: " . json_encode( $want ) ) . "\n";
    if( !$ok ) $failed[] = $msg;
};

// what a process reads: asked in a process of its own (the stores are kept per process)
$probe = <<<'PHP'
require $argv[1] . '/lib/pan_php_framework.php';
$pan = new PanoramaConf();
$doc = new DOMDocument();
$doc->loadXML( '<config><shared><address-group><entry name="g1"><static><member>h1</member></static></entry></address-group>'
    . '<address><entry name="h1"><ip-netmask>192.0.2.1</ip-netmask></entry></address></shared><devices><entry name="localhost.localdomain"><device-group/></entry></devices></config>' );
$pan->load_from_domxml( $doc );
$apps = AppStore::getPredefinedStore( $pan );
$ssl = $apps->find( 'ssl' );
$edl = EDLStore::predefinedEDLNames();
$regions = AddressStore::predefinedRegionNames();
print json_encode( array(
    'passes' => PH::$predefinedFilePasses,
    'cacheReads' => PH::$predefinedCacheReads,
    'version' => $apps->predefinedStore_appid_version,
    'apps' => count( $apps->getAll() ),
    'ssl' => $ssl === null ? null : array( $ssl->category, $ssl->subCategory, $ssl->technology, $ssl->risk, isset( $ssl->tcp ) && count( (array)$ssl->tcp ) > 0 ),
    'edl' => $edl['panw-known-ip-list']['display'] ?? null,
    'edlTypes' => array_values( array_unique( array_column( $edl, 'type' ) ) ),
    'region' => $regions['DE'] ?? null,
    'urlCategories' => count( SecurityProfileStore::getURLPredefinedStore( $pan )->getAll() ) > 50,
    // every app with its data (references by name, refrules without the object ids): the same from XML and from the cache
    'appsHash' => md5( json_encode( array_map( function( $a ) {
        $v = get_object_vars( $a ); unset( $v['owner'], $v['xmlroot'] );
        array_walk_recursive( $v, function( &$x ) { if( $x instanceof App ) $x = '@' . $x->name(); elseif( is_object( $x ) ) $x = '#' . get_class( $x ); } );
        if( is_array( $v['refrules'] ?? null ) ) { $v['refrules'] = array_values( $v['refrules'] ); sort( $v['refrules'] ); }
        return array( $a->name(), $v );
    }, $apps->getAll() ) ) ),
) );
PHP;
$probeFile = tempnam( sys_get_temp_dir(), 'predef' ) . '.php';
file_put_contents( $probeFile, "<?php\n" . $probe );
// $cache: a cache folder (PANOSPHP_CACHE_DIR), null: no cache (PANOSPHP_PREDEFINED_CACHE=off)
$run = function( $env, $cache = null ) use ( $probeFile, $repo ) {
    $out = array();
    exec( ( $env === '' ? 'env -u PANOSPHP_PREDEFINED_XML' : 'env PANOSPHP_PREDEFINED_XML=' . escapeshellarg( $env ) )
        . ( $cache === null ? ' PANOSPHP_PREDEFINED_CACHE=off' : ' PANOSPHP_PREDEFINED_CACHE= PANOSPHP_CACHE_DIR=' . escapeshellarg( $cache ) )
        . ' ' . escapeshellarg( PHP_BINARY ) . ' -d memory_limit=2G ' . escapeshellarg( $probeFile ) . ' ' . escapeshellarg( $repo ) . ' 2>&1', $out, $rc );
    $j = json_decode( (string)end( $out ), TRUE );
    return is_array( $j ) ? $j : array( 'error' => implode( "\n", array_slice( $out, -6 ) ) );
};

// ---- the file of the installation
$own = $run( '' );
$eq( $own['passes'] ?? ( $own['error'] ?? null ), 3, 'a load reads predefined.xml 3 times: app names, app details, the small sections together' );
$eq( array( ( $own['apps'] ?? 0 ) > 4000, is_string( $own['version'] ?? null ) && preg_match( '/^\d+-\d+$/', $own['version'] ) === 1 ), array( TRUE, TRUE ), 'apps and the App-ID version are read' );
$eq( $own['ssl'] ?? null, array( 'networking', 'encrypted-tunnel', 'browser-based', '4', TRUE ), 'the details of an app (ssl): category, subcategory, technology, risk, ports' );
$eq( array( $own['edl'] ?? null, $own['edlTypes'] ?? null, $own['region'] ?? null, $own['urlCategories'] ?? null ),
    array( 'Palo Alto Networks - Known malicious IP addresses', array( 'predefined-ip', 'predefined-url' ), 'Germany', TRUE ),
    'predefined lists, regions and URL categories from the small sections' );

// ---- another file (PANOSPHP_PREDEFINED_XML): a copy with its own App-ID version, list name and region text
$other = tempnam( sys_get_temp_dir(), 'predef' ) . '.xml';
$xml = file_get_contents( $repo . '/lib/object-classes/predefined.xml' );
$xml = preg_replace( '#<application-version>[^<]*</application-version>#', '<application-version>1-2</application-version>', $xml, 1 );
$xml = str_replace( '<display-name>Palo Alto Networks - Known malicious IP addresses</display-name>', '<display-name>list of the other file</display-name>', $xml );
$xml = preg_replace( '#(<entry name="DE"[^>]*help-string=")[^"]*#', '$1region of the other file', $xml, 1 );
file_put_contents( $other, $xml );
unset( $xml );
$env = $run( $other );
$eq( array( $env['version'] ?? ( $env['error'] ?? null ), $env['edl'] ?? null, $env['region'] ?? null ), array( '1-2', 'list of the other file', 'region of the other file' ),
    'PANOSPHP_PREDEFINED_XML: App-ID version, predefined lists and regions come from that file' );
$eq( array( $env['passes'] ?? null, $env['apps'] ?? null, $env['ssl'] ?? null ), array( 3, $own['apps'] ?? -1, $own['ssl'] ?? -1 ),
    'PANOSPHP_PREDEFINED_XML: read 3 times as well, the same apps' );

// ---- the cache of predefined.xml: its sections in files of their own (application, the small sections), made once
$cache = sys_get_temp_dir() . '/predef-cache-test-' . getmypid();
$files = function() use ( $cache ) { return array_map( 'basename', glob( $cache . '/predefined-*' ) ?: array() ); };
$first = $run( '', $cache );
$second = $run( '', $cache );
$same = function( $r ) use ( $own ) { return array( $r['version'] ?? null, $r['apps'] ?? null, $r['ssl'] ?? null, $r['edl'] ?? null, $r['region'] ?? null, $r['urlCategories'] ?? null, $r['appsHash'] ?? null ); };
$parts = array_map( function( $f ) { return preg_replace( '/^predefined-[0-9a-f]{20}-/', '', $f ); }, $files() );
sort( $parts );
$eq( array( $first['passes'] ?? ( $first['error'] ?? null ), $second['passes'] ?? null, $second['cacheReads'] ?? null, $parts, decoct( fileperms( $cache ) & 0777 ) ),
    array( 2, 0, 2, array( 'application.xml', 'apps.json', 'small.xml' ), '700' ),
    'cache: the first call makes it (one pass per cache file, the apps as data), the next reads the apps data and the small sections only - folder for this user only' );
$eq( array( $same( $first ), $same( $second ) ), array( $same( $own ), $same( $own ) ), 'cache: the same apps (every property, the references), details, lists, regions, URL categories as from predefined.xml' );
// stage B: a broken apps data file, and one with a property App does not have - not used, the apps from the XML, written again
$json = glob( $cache . '/predefined-*-apps.json' )[0] ?? '';
$good = (string)file_get_contents( $json );
file_put_contents( $json, substr( $good, 0, 5000 ) );
$broken = $run( '', $cache );
$eq( array( $same( $broken ), strlen( (string)file_get_contents( $json ) ) === strlen( $good ) ), array( $same( $own ), TRUE ),
    'cache: a broken apps data file is not used - the apps from the XML, the data file written again' );
file_put_contents( $json, preg_replace( '/"category":/', '"evil":', $good, 1 ) );
$evil = $run( '', $cache );
$eq( array( $same( $evil ), strpos( (string)file_get_contents( $json ), '"evil"' ) ), array( $same( $own ), FALSE ),
    'cache: apps data with a property App does not have is not used (only known properties are set) - written again' );
// a cut off cache file: made again, not read
$small = glob( $cache . '/predefined-*-small.xml' )[0] ?? '';
file_put_contents( $small, substr( (string)file_get_contents( $small ), 0, 1000 ) );
$cut = $run( '', $cache );
$eq( array( $cut['passes'] ?? ( $cut['error'] ?? null ), $same( $cut ), substr( (string)file_get_contents( $small ), -14 ) ), array( 1, $same( $own ), "</predefined>\n" ),
    'cache: a cut off cache file is made again (one pass), the result is the same' );
// another predefined.xml (PANOSPHP_PREDEFINED_XML): cache files of its own, its data
$env2 = $run( $other, $cache );
$eq( array( $env2['version'] ?? ( $env2['error'] ?? null ), $env2['edl'] ?? null, $env2['region'] ?? null, count( $files() ) ),
    array( '1-2', 'list of the other file', 'region of the other file', 6 ), 'cache: another predefined.xml has cache files of its own (also its apps data) - its data, not the cache of the first' );
// a folder others can write to: not used (another user could put data there that pan-os-php would read)
chmod( $cache, 0777 );
$open = $run( '', $cache );
$eq( array( $open['passes'] ?? ( $open['error'] ?? null ), $open['cacheReads'] ?? null, $same( $open ) ), array( 3, 0, $same( $own ) ), 'cache: a folder others can write to is not used - predefined.xml as before' );
chmod( $cache, 0700 );
array_map( 'unlink', glob( $cache . '/*' ) ?: array() ); @rmdir( $cache );
@unlink( $other ); @unlink( $probeFile );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
exit( count( $failed ) ? 1 : 0 );
