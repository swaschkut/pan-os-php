<?php
/**
 * ISC License - see LICENSE
 *
 * type=stats bp-create-diagram: one HTML page with the diagrams of every location, complete in itself.
 *
 *   php tests/test_diagram_page.php
 */
require_once dirname( __DIR__ ) . '/utils/common/DiagramPage.php';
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
$data = function( string $page ) { return preg_match( '/^const diagrams = (.*);$/m', $page, $m ) ? json_decode( $m[1], TRUE ) : null; };
$cat = array( array( 'name' => '</script><b>x', 'value' => 40, 'group' => 'G' ) );
$page = DiagramPage::html( array( 'DG-1-Overall Adoption' => array( 'title' => 'Overall Adoption', 'info' => '', 'categories' => $cat ), 'DG-1-Visibility' => array( 'title' => 'Visibility', 'categories' => array() ),
    'DG2-Visibility' => array( 'title' => 'Visibility', 'categories' => $cat ) ), 'A <b> & "c"' );
$d = $data( $page );
eq( array_map( function( $l ) { return array( $l['location'], array_column( $l['charts'], 'title' ) ); }, $d ?? array() ), array( array( 'DG-1', array( 'Overall Adoption', 'Visibility' ) ), array( 'DG2', array( 'Visibility' ) ) ), 'location and its diagrams' );
eq( array( $d[0]['charts'][0]['categories'], strpos( $page, '</script><b>x' ), strpos( $page, '<title>A &lt;b&gt; &amp; &quot;c&quot;</title>' ) !== FALSE ), array( $cat, FALSE, TRUE ), 'a name can not leave the script' );
eq( preg_match( '#<(script|link|img|iframe)[^>]*\s(src|href)=#', $page ), 0, 'no other file, no network' );
eq( substr_count( $page, '<script>' ), substr_count( $page, '</script>' ), 'every script is closed once' );

// in the config viewer the frame may not download: the viewer stores the picture (js/run-file.js)
$viewer = (string)file_get_contents( dirname( __DIR__ ) . '/utils/develop/config-viewer/js/run-file.js' );
eq( array( strpos( $page, "do: 'hello'" ) !== FALSE, strpos( $page, "do: 'save', name: name, data: r.result" ) !== FALSE, strpos( $viewer, "m.do === 'hello'" ) !== FALSE, strpos( $viewer, "m.do !== 'save'" ) !== FALSE ), array( TRUE, TRUE, TRUE, TRUE ), 'JPG in the config viewer: the messages of run-file.js' );

// ---- the run
$w = sys_get_temp_dir() . '/diagram-page-test-' . getmypid();
mkdir( $w, 0700 );
$root = dirname( __DIR__ );
foreach( array( 'json' => array(), 'out' => array( 'json-to-folder=out' ) ) as $folder => $more )
{
    $p = proc_open( array_merge( array( PHP_BINARY, $root . '/utils/pan-os-php.php', 'type=stats', 'in=' . $root . '/tests/input/effective-panorama.xml', 'location=any', 'actions=display-bpa', 'bp-create-diagram' ), $more ),
        array( 1 => array( 'pipe', 'w' ), 2 => array( 'redirect', 1 ) ), $pipes, $w );
    $out = stream_get_contents( $pipes[1] );
    $code = proc_close( $p );
    $page = (string)@file_get_contents( "$w/$folder/diagram.html" );
    $d = $data( $page ) ?? array();
    $js = json_decode( rtrim( (string)substr( (string)strstr( (string)@file_get_contents( "$w/$folder/diagram_data.js" ), 'samples = ' ), 10 ), ';' ), TRUE );
    eq( array( $code, strpos( $out, "$folder/diagram.html" ) !== FALSE, count( $d ) > 1, array_sum( array_map( function( $l ) { return count( $l['charts'] ); }, $d ) ) ), array( 0, TRUE, TRUE, count( $js ?? array() ) ), "type=stats bp-create-diagram: page in $folder/, all diagrams of diagram_data.js" );
    eq( $d[0]['charts'][0]['categories'] ?? null, array_values( $js ?? array() )[0]['categories'] ?? 'x', "$folder/: the figures of the run" );
}
exec( 'rm -r ' . escapeshellarg( $w ) );
echo "$checks checks, $failed failed\n";
exit( $failed ? 1 : 0 );
