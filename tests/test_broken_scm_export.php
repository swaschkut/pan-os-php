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
 * Broken SCM export (survey of 2026-12-27): what pan-os-php does with an export folder ( scm-export:// ) whose JSON
 * files are not what the loader expects. Synthetic data only ( the export of tests/scm_test_export.php ).
 *
 * Every file of the export gets ONE defect per case:
 *  - the file: deleted, a folder, empty, cut off, no JSON, null, a list, "data" of another type, entries that are no
 *    object, a name that is no text, a byte order mark
 *  - every key of every kind of entry: removed, null, an empty list, a text, a number, an object, empty
 *  - an entry twice, an entry of a folder that does not exist, a long name with characters of XML
 * Each case is loaded three times: type=address and type=rule ( display ), type=scm-export-xml.
 *
 * Every run is one of
 *   ok        ends without an error ( the defect is ignored, or said with a warning )
 *   refused   ends with a message of pan-os-php: fine - listed grouped by message
 *   CRASH     a PHP message ( Fatal error, Warning, Deprecated, Notice - also as "Died on user notice or warning" ),
 *             or the run does not end within the time limit. Only this fails the test.
 *
 *   php tests/test_broken_scm_export.php                     a sample: every 6th case ( about 2 minutes )
 *   php tests/test_broken_scm_export.php all                 every case ( about 4,400 runs, about 12 minutes )
 *   php tests/test_broken_scm_export.php case=20_addresses   only the cases whose title contains this text
 *   php tests/test_broken_scm_export.php jobs=8 verbose      runs at the same time ( default 4 ); verbose lists every refused run
 */
$repo = dirname( __DIR__ );
set_include_path( $repo . PATH_SEPARATOR . get_include_path() );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/tests/platform_test_configs.php';
require_once $repo . '/tests/cli_test_runner.php';

$opt = array();
foreach( array_slice( $argv, 1 ) as $arg )
{
    $pair = explode( '=', $arg, 2 );
    $opt[$pair[0]] = $pair[1] ?? TRUE;
}
$jobsAtOnce = isset( $opt['jobs'] ) ? max( 1, (int)$opt['jobs'] ) : 4;
$verbose = isset( $opt['verbose'] );
$dir = sys_get_temp_dir() . '/pan-os-php-broken-scm-export-' . getmypid();
mkdir( $dir, 0700, TRUE );
$cli = escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' );

// ---- the export, and one defect per case
$base = $dir . '/base/1234567890/20261217-000000';
scmTestWriteExport( $base );
$files = array();
foreach( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $base, FilesystemIterator::SKIP_DOTS ) ) as $f )
    $files[] = substr( (string)$f, strlen( $base ) + 1 );
sort( $files );

/** @var array $cases title => array( file, new content - null: deleted, 'DIR': a folder of this name ) */
$cases = array();
foreach( $files as $file )
{
    $short = str_replace( array( 'config/', 'folders/', 'snippets/', '.json' ), array( '', 'f:', 's:', '' ), $file );
    $text = file_get_contents( $base . '/' . $file );
    $json = json_decode( $text, TRUE );
    $whole = array( 'deleted' => null, 'a-folder' => 'DIR', 'empty' => '', 'cut' => substr( $text, 0, (int)( strlen( $text ) / 2 ) ),
        'no-json' => 'hello', 'null' => 'null', 'list' => '[]', 'data-null' => '{"data":null}', 'data-text' => '{"data":"x"}',
        'data-number' => '{"data":7}', 'data-object' => '{"data":{"a":1}}', 'data-null-entry' => '{"data":[null]}',
        'data-text-entry' => '{"data":["x"]}', 'data-list-entry' => '{"data":[[]]}', 'data-name-null' => '{"data":[{"name":null}]}',
        'data-name-list' => '{"data":[{"name":["a"]}]}', 'data-name-number' => '{"data":[{"name":5,"folder":7,"id":9}]}',
        'bom' => "\xEF\xBB\xBF" . $text );
    foreach( $whole as $k => $v )
        $cases["$short | file $k"] = array( $file, $v );

    if( !is_array( $json ) || !isset( $json['data'] ) || !is_array( $json['data'] ) || count( $json['data'] ) == 0 )
    {
        // no list of entries ( the manifest ): every key of the file
        if( is_array( $json ) )
            foreach( array_keys( $json ) as $key )
                foreach( array( 'removed' => '__unset', 'null' => null, 'list' => array(), 'text' => 'x', 'number' => 5 ) as $k => $v )
                {
                    $j = $json;
                    if( $v === '__unset' )
                        unset( $j[$key] );
                    else
                        $j[$key] = $v;
                    $cases["$short | top key '$key' $k"] = array( $file, json_encode( $j ) );
                }
        continue;
    }

    // every key, once: in the first entry that has it
    $seen = array();
    $values = array( 'removed' => '__unset', 'null' => null, 'list' => array(), 'text' => 'nope-x', 'number' => 5,
        'object' => array( 'bogus' => array( 'x' => null ) ), 'empty' => '' );
    foreach( $json['data'] as $index => $entry )
    {
        if( !is_array( $entry ) )
            continue;
        foreach( array_keys( $entry ) as $key )
        {
            if( isset( $seen[$key] ) )
                continue;
            $seen[$key] = TRUE;
            foreach( $values as $k => $v )
            {
                $j = $json;
                if( $v === '__unset' )
                    unset( $j['data'][$index][$key] );
                else
                    $j['data'][$index][$key] = $v;
                $cases["$short | entry key '$key' $k"] = array( $file, json_encode( $j ) );
            }
        }
    }
    $j = $json;
    $j['data'][] = $json['data'][0];
    $cases["$short | entry twice"] = array( $file, json_encode( $j ) );
    $j = $json;
    $j['data'][0]['folder'] = 'nope-folder';
    unset( $j['data'][0]['snippet'] );
    $cases["$short | entry in a folder that does not exist"] = array( $file, json_encode( $j ) );
    $j = $json;
    $j['data'][0]['name'] = str_repeat( 'n', 400 ) . ' <&"\'> ü';
    $cases["$short | entry name long and odd"] = array( $file, json_encode( $j ) );
}
$allCases = count( $cases );
if( isset( $opt['case'] ) )
    $cases = array_filter( $cases, function( $k ) use ( $opt ) { return strpos( $k, (string)$opt['case'] ) !== FALSE; }, ARRAY_FILTER_USE_KEY );
elseif( !isset( $opt['all'] ) )
{
    // the sample: every 6th case
    $n = 0;
    $cases = array_filter( $cases, function() use ( &$n ) { return ( $n++ % 6 ) == 0; } );
}
echo count( $cases ) . " of " . $allCases . " cases, three runs each\n";

$copy = function( string $from, string $to ) use ( &$copy ) {
    @mkdir( $to, 0700, TRUE );
    foreach( scandir( $from ) as $n )
    {
        if( $n[0] == '.' )
            continue;
        if( is_dir( "$from/$n" ) )
            $copy( "$from/$n", "$to/$n" );
        else
            copy( "$from/$n", "$to/$n" );
    }
};

// ---- the runs
$titles = array_keys( $cases );
$queue = array();   // array( title of the run, number of its case )
foreach( $titles as $n => $title )
    foreach( array( 'address', 'rule', 'xml' ) as $t )
        $queue[] = array( "$title | $t", $n, $t );
$running = array();
$res = array();
$left = array();    // case number => runs not finished yet ( its folder is removed with the last one )
$i = 0;
while( $i < count( $queue ) || count( $running ) > 0 )
{
    while( count( $running ) < $jobsAtOnce && $i < count( $queue ) )
    {
        list( $runTitle, $n, $t ) = $queue[$i];
        $root = "$dir/c$n";
        if( !isset( $left[$n] ) )
        {
            $left[$n] = 3;
            $exp = "$root/1234567890/20261217-000000";
            $copy( $base, $exp );
            $c = $cases[$titles[$n]];
            if( $c[1] === null )
                unlink( "$exp/{$c[0]}" );
            elseif( $c[1] === 'DIR' )
            {
                unlink( "$exp/{$c[0]}" );
                mkdir( "$exp/{$c[0]}" );
            }
            else
                file_put_contents( "$exp/{$c[0]}", $c[1] );
        }
        $args = array( 'address' => 'type=address location=any actions=display',
            'rule' => 'type=rule location=any ruletype=any actions=display',
            'xml' => 'type=scm-export-xml out=' . escapeshellarg( "$root/out.xml" ) );
        $command = 'timeout 120 ' . $cli . ' ' . $args[$t] . ' in=' . escapeshellarg( "scm-export://$root/1234567890" )
            . ' shadow-ignoreinvalidaddressobjects < /dev/null > ' . escapeshellarg( "$dir/out-$i.txt" ) . ' 2>&1';
        $running[$i] = proc_open( $command, array(), $pipes, $root );
        $i++;
    }
    foreach( $running as $k => $p )
    {
        $st = proc_get_status( $p );
        if( $st['running'] )
            continue;
        proc_close( $p );
        unset( $running[$k] );
        $out = (string)file_get_contents( "$dir/out-$k.txt" );
        unlink( "$dir/out-$k.txt" );
        $exit = (int)$st['exitcode'];
        if( preg_match( '/^(?:PHP )?(?:Fatal error|Warning|Deprecated|Notice): +(.*)$/m', $out, $m ) )
            $r = array( 'CRASH', $m[1] );
        elseif( preg_match( '/Died on user notice or warning!! Error: (.*)/', $out, $m ) )
            $r = array( 'CRASH', $m[1] );
        elseif( $exit == 124 || $exit == 137 )
            $r = array( 'CRASH', 'not finished within the time limit ( or stopped for its memory )' );
        elseif( preg_match( '/\*\* ?ERROR ?\*\* ?\*? ?(.*)/', $out, $m ) || preg_match( '/^ERROR: (.*)/m', $out, $m ) )
            $r = array( 'refused', $m[1] );
        elseif( $exit != 0 )
            $r = array( 'refused', 'exit code ' . $exit );
        else
            $r = array( 'ok', '' );
        $res[$queue[$k][0]] = $r;
        $n = $queue[$k][1];
        if( --$left[$n] == 0 )
            cliTestRemoveFolder( "$dir/c$n" );
    }
    usleep( 20000 );
}

// ---- the report
$count = array( 'ok' => 0, 'refused' => 0, 'CRASH' => 0 );
$groups = array();
foreach( $res as $title => $r )
{
    $count[$r[0]]++;
    if( $r[0] == 'ok' )
        continue;
    // one line per message: names, paths and the number of the case taken out
    $message = preg_replace( array( '/\'[^\']{0,400}\'/', '/"[^"]{0,400}"/', '#/\S+/#', '/\bc\d+\b/' ), array( "'…'", '"…"', '…/', 'c…' ), $r[1] );
    $groups[$r[0]][$message][] = $title;
}
foreach( array( 'CRASH', 'refused' ) as $class )
{
    if( !isset( $groups[$class] ) )
        continue;
    ksort( $groups[$class] );
    foreach( $groups[$class] as $message => $list )
    {
        echo $class . " [" . count( $list ) . "] " . $message . "\n";
        if( $class == 'CRASH' || $verbose )
            foreach( $list as $title )
                echo "      " . $title . "\n";
    }
}
cliTestRemoveFolder( $dir );
echo "\n" . count( $res ) . " runs: " . $count['ok'] . " ok, " . $count['refused'] . " refused, " . $count['CRASH'] . " CRASH\n";
exit( $count['CRASH'] > 0 ? 1 : 0 );
