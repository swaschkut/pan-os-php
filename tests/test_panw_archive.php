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
 * The archive of firewall data (lib/misc-classes/PanwDataArchive.php) and its page (utils/develop/panw-archive):
 * clean / save / load, the data ports as text, the overview (with / without values, data ports), the form next to the PDF,
 * saving, the PDF copy (documents of Palo Alto Networks only), only this computer. Synthetic data only.
 *   php tests/test_panw_archive.php
 */
$repo = dirname( __FILE__, 2 );
require_once $repo . '/lib/misc-classes/PanwDataArchive.php';
$failed = array(); $checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    print ( $actual === $expected ? "ok   " : "FAIL " ) . $msg . "\n";
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
}
$tmp = sys_get_temp_dir() . '/panw-archive-' . getmypid();
mkdir( $tmp, 0700, TRUE );
$procs = array();
register_shutdown_function( function() use ( $tmp, &$procs ) {
    foreach( $procs as $p ) if( is_resource( $p ) ) { proc_terminate( $p ); proc_close( $p ); }
    exec( 'rm -rf ' . escapeshellarg( $tmp ) );
} );

// ---- 1. the archive: only what belongs into it
$c = PanwDataArchive::clean( array( 'models' => array(
    'PA-3050' => array( 'family' => 'PA-3000 Series', 'sources' => array( array( 'title' => 'spec', 'url' => 'https://media.paloaltonetworks.com/documents/specsheet-pa-3000.pdf' ),
        array( 'title' => 'plain http', 'url' => 'http://example.com/x.pdf' ) ),
        'values' => array( 'Security rules' => array( 'value' => ' 5,000 ', 'source' => '0', 'page' => '1' ), 'Empty' => array( 'value' => '' ), 'Bad source' => array( 'value' => '1', 'source' => '7' ) ),
        'ports' => "ethernet1/1-1/12: 12x RJ-45 10M/100M/1G\r\n" ),
    'not a model' => array( 'values' => array( 'x' => '1' ) ) ) ) );
eq( array( array_keys( $c['models'] ), count( $c['models']['PA-3050']['sources'] ), $c['models']['PA-3050']['values'], $c['models']['PA-3050']['ports'] ),
    array( array( 'PA-3050' ), 1, array( 'Security rules' => array( 'value' => '5,000', 'source' => 0, 'page' => '1' ), 'Bad source' => array( 'value' => '1' ) ), 'ethernet1/1-1/12: 12x RJ-45 10M/100M/1G' ),
    'clean: model names only, https documents only, empty values left out, a document number that does not exist dropped' );
PanwDataArchive::save( $c, $tmp . '/a.json' );
$l = PanwDataArchive::load( $tmp . '/a.json' );
file_put_contents( $tmp . '/new.json', json_encode( array( 'format' => 99, 'models' => array() ) ) );
$e = null;
try { PanwDataArchive::load( $tmp . '/new.json' ); } catch( RuntimeException $x ) { $e = $x->getMessage(); }
eq( array( $l['models'] === $c['models'], PanwDataArchive::load( $tmp . '/none.json' )['models'], strpos( (string)$e, 'format 99' ) !== FALSE,
        strpos( (string)file_get_contents( $repo . '/' . PanwDataArchive::FILE ), '"format": 1' ) !== FALSE ),
    array( TRUE, array(), TRUE, TRUE ), 'save / load; a missing file: empty; a newer format refused; the archive of the repository is there' );
$p = PanwDataArchive::ports( "ethernet1/1-1/12: 12x RJ-45 10M/100M/1G\nethernet1/13-1/14: 2x SFP+ 10G (can be HA1)\nethernet1/27-1/36: 2x QSFP28 100G\nrubbish" );
eq( array( count( $p ), $p[1]['types'], $p[1]['notes'], $p[2]['physical'], PanwDataPorts::counts( $p ) ),
    array( 3, array( 'SFP+' ), array( 'can be HA1' ), 2, array( 'RJ-45 (copper)' => 12, 'SFP+ (10G)' => 2, 'QSFP28 (100G)' => 2 ) ), 'ports as text: ranges, connector, notes, physical ports; a line that does not fit left out' );

// the archive of the repository: valid, every value with a document of Palo Alto Networks, every model on its own
$repoArchive = PanwDataArchive::load();
$bad = array();
foreach( $repoArchive['models'] as $model => $e )
{
    foreach( $e['sources'] as $src )
        if( !preg_match( '#^https://([a-z0-9-]+\.)*paloaltonetworks\.com/#', $src['url'] ) )
            $bad[] = $model . ': ' . $src['url'];
    foreach( $e['values'] as $label => $v )
        if( !isset( $v['source'] ) )
            $bad[] = $model . ' / ' . $label . ': no document';
    if( PanwDataArchive::clean( array( 'models' => array( $model => $e ) ) )['models'][$model] !== $e )
        $bad[] = $model . ': not clean';
}
eq( array( $bad, isset( $repoArchive['models']['PA-3020'], $repoArchive['models']['PA-3050'] ), $repoArchive['models']['PA-3020']['values']['Max sessions (IPv4 or IPv6)']['value'] ?? null,
        $repoArchive['models']['PA-3050']['values']['Max sessions (IPv4 or IPv6)']['value'] ?? null ),
    array( array(), TRUE, '250,000', '500,000' ), 'the archive of the repository: documents of Palo Alto Networks only, every value with its document, one entry per model (PA-3020 and PA-3050 apart)' );

// ---- 1b. freeze: PANW data (product comparison, hardware ports) and the copy of 2021 into the archive
$dd = $tmp . '/panw';
@mkdir( $dd . '/product-comparison/data', 0755, TRUE );
@mkdir( $dd . '/hardware/data', 0755, TRUE );
file_put_contents( $dd . '/product-comparison/meta.json', json_encode( array( 'format' => PanwData::FORMAT, 'source' => 'product-comparison', 'updated' => time() ) ) );
file_put_contents( $dd . '/product-comparison/data/product-comparison.json', json_encode( array( 'fetched' => time(),
    'features' => array( array( 'key' => 'k1', 'name' => 'Product Series', 'group' => 'Product' ), array( 'key' => 'k2', 'name' => 'App-ID firewall throughput (Appmix)', 'group' => 'Performance' ),
        array( 'key' => 'k3', 'name' => 'Security rulebase', 'group' => 'Policies' ) ),
    'products' => array( array( 'key' => 'pa-9910', 'name' => 'PA-9910', 'series' => 'PA-9900 Series', 'values' => array( 'k1' => 'PA-9900', 'k2' => '99 Gbps', 'k3' => '99,000' ), 'data' => 'current' ),
        array( 'key' => 'pa-9810', 'name' => 'PA-9810', 'series' => 'PA-9800 Series', 'values' => array( 'k2' => '9 Gbps', 'k3' => '-' ), 'data' => 'gone', 'gone_since' => mktime( 0, 0, 0, 6, 1, 2026 ) ),
        array( 'key' => 'pa-3050', 'name' => 'PA-3050', 'series' => 'PA-3000', 'values' => array( 'k3' => '1' ), 'data' => 'current' ),
        array( 'key' => 'vm-50', 'name' => 'VM-50', 'series' => 'VM-Series', 'values' => array( 'k2' => '1 Gbps' ), 'data' => 'current' ) ) ) ) );
file_put_contents( $dd . '/hardware/meta.json', json_encode( array( 'format' => PanwData::FORMAT, 'source' => 'hardware', 'updated' => time() ) ) );
PanwData::source( 'hardware' );
file_put_contents( $dd . '/hardware/data/hardware.json', json_encode( array( 'fetched' => time(), 'eol' => array(), 'families' => array(
    array( 'key' => 'pa-9900-series', 'name' => 'PA-9900 Series', 'kind' => 'Firewall', 'section' => '', 'reference' => 'https://docs.paloaltonetworks.com/content/techdocs/en_US/hardware/pa-9900-hardware-reference.html',
        'pdf' => '', 'docs' => array(), 'models' => array( 'PA-9910' ), 'front' => array(),
        'ports' => array( array( 'models' => array(), 'entries' => PanwDataPorts::row( 'Ethernet ports 1 through 4', 'Four RJ-45 10Mbps/100Mbps/1Gbps ports.' ), 'page' => 'x' ) ) ) ) ) ) );
$base0 = PanwDataArchive::clean( array( 'models' => array( 'PA-3050' => array( 'family' => 'PA-3000 Series',
    'sources' => array( array( 'title' => 'PA-3000 Series spec sheet', 'url' => 'https://media.paloaltonetworks.com/documents/specsheet-pa-3000.pdf' ) ),
    'values' => array( 'Security rulebase' => array( 'value' => '5,000', 'source' => 0, 'page' => '1' ) ) ) ) ) );
list( $fz, $cnt ) = PanwDataArchive::freeze( $base0, $dd, $repo, '2026-12-01' );
$e9910 = $fz['models']['PA-9910'] ?? array();
eq( array( $e9910['values'] ?? null, $e9910['sources'][0]['title'] ?? null, $e9910['ports'] ?? null, $e9910['sources'][(int)( $e9910['ports_source']['source'] ?? -1 )]['title'] ?? null,
        $e9910['checked'] ?? null, isset( $fz['models']['VM-50'] ) ),
    array( array( 'App-ID firewall throughput (Appmix)' => array( 'value' => '99 Gbps', 'source' => 0 ), 'Security rulebase' => array( 'value' => '99,000', 'source' => 0 ) ),
        'PANW product comparison (as of 2026-12-01)', 'ethernet1/1-1/4: 4x RJ-45 10M/100M/1G', 'Hardware reference (as of 2026-12-01)', '2026-12-01', FALSE ),
    'freeze: a firewall of the comparison with its values and the data ports of its hardware reference - copied, so checked; no VM-Series (not PA-)' );
eq( array( $fz['models']['PA-9810']['values']['App-ID firewall throughput (Appmix)']['value'] ?? null, $fz['models']['PA-9810']['sources'][0]['title'] ?? null,
        isset( $fz['models']['PA-9810']['values']['Security rulebase'] ), $fz['models']['PA-3050']['values']['Security rulebase'], empty( $fz['models']['PA-3050']['checked'] ) ),
    array( '9 Gbps', 'PANW product comparison (as of 2026-06-01)', FALSE, array( 'value' => '5,000', 'source' => 0, 'page' => '1' ), TRUE ),
    'freeze: a model no longer listed with the date it dropped out, "-" left out; a value entered from a spec sheet stays (and the model stays to check)' );
$c21 = PanwDataArchive::copy2021( $repo );
$any = array_keys( array_filter( $c21, function( $v, $k ) { return strpos( $k, 'PA-' ) === 0; }, ARRAY_FILTER_USE_BOTH ) )[0];
eq( array( count( $fz['models'][$any]['values'] ?? array() ) === count( $c21[$any] ), $fz['models'][$any]['sources'][0]['title'] ?? null, $cnt['new'] >= 3 ),
    array( TRUE, 'PANW product comparison (copy of 2021)', TRUE ), 'freeze: the models of the copy of 2021 with all their values' );
// again, with a newer comparison: the values of the first freeze are replaced, no second document
$pcj = json_decode( file_get_contents( $dd . '/product-comparison/data/product-comparison.json' ), TRUE );
$pcj['products'][0]['values']['k2'] = '100 Gbps';
file_put_contents( $dd . '/product-comparison/data/product-comparison.json', json_encode( $pcj ) );
list( $fz2 ) = PanwDataArchive::freeze( $fz, $dd, $repo, '2026-12-24' );
eq( array( $fz2['models']['PA-9910']['values']['App-ID firewall throughput (Appmix)']['value'], array_column( $fz2['models']['PA-9910']['sources'], 'title' ), $fz2['models']['PA-3050']['values']['Security rulebase']['value'] ),
    array( '100 Gbps', array( 'PANW product comparison (as of 2026-12-24)', 'Hardware reference (as of 2026-12-24)' ), '5,000' ), 'freeze again: frozen values renewed (one document per kind, its date), entered values stay' );
$cl = proc_open( array( PHP_BINARY, $repo . '/utils/develop/panw-archive/freeze.php', 'data=' . $dd, 'archive=' . $tmp . '/frozen.json' ), array( 1 => array( 'pipe', 'w' ), 2 => array( 'pipe', 'w' ) ), $pp );
$clo = stream_get_contents( $pp[1] ) . stream_get_contents( $pp[2] );
eq( array( proc_close( $cl ), strpos( $clo, 'frozen into ' ) === 0, isset( PanwDataArchive::load( $tmp . '/frozen.json' )['models']['PA-9910'] ) ), array( 0, TRUE, TRUE ), 'freeze on the command line' );

// ---- 2. the page: overview, form, save, PDF
$s = stream_socket_server( 'tcp://127.0.0.1:0' );
$port = (int)substr( strrchr( stream_socket_get_name( $s, FALSE ), ':' ), 1 );
fclose( $s );
@mkdir( $tmp . '/pages/media.paloaltonetworks.com/documents', 0755, TRUE );
file_put_contents( $tmp . '/pages/media.paloaltonetworks.com/documents/specsheet-pa-3000.pdf', "%PDF-1.4\nsynthetic\n" );
file_put_contents( $tmp . '/pages/media.paloaltonetworks.com/documents/page.pdf', '<html>no pdf</html>' );
file_put_contents( $tmp . '/check.json', json_encode( array( '_about' => 'local', 'PA-3050' => array( 'Security rules' => '5000', 'Only in check' => '7' ) ) ) );
$null = array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) );
$procs[] = proc_open( array( PHP_BINARY, '-S', '127.0.0.1:' . $port, $repo . '/utils/develop/panw-archive/index.php' ), $null, $pipes, $tmp,
    array( 'PATH' => (string)getenv( 'PATH' ), 'PANW_ARCHIVE_FILE' => $tmp . '/archive.json', 'PANW_ARCHIVE_CACHE' => $tmp . '/cache', 'PANW_ARCHIVE_PAGES' => $tmp . '/pages',
        'PANW_ARCHIVE_CHECK' => $tmp . '/check.json', 'PANOSPHP_PANW_DATA_DIR' => $tmp . '/nodata' ) );
$base = 'http://127.0.0.1:' . $port;
for( $i = 0; $i < 50 && @file_get_contents( $base . '/' ) === FALSE; $i++ )
    usleep( 100000 );
$cookie = '';
$get = function( string $path, ?array $post = null, string $host = '' ) use ( $base, &$cookie ) {
    $h = 'Cookie: ' . $cookie . ( $host !== '' ? "\r\nHost: " . $host : '' ) . ( $post !== null ? "\r\nContent-Type: application/x-www-form-urlencoded" : '' );
    $raw = (string)@file_get_contents( $base . $path, FALSE, stream_context_create( array( 'http' => array( 'method' => $post !== null ? 'POST' : 'GET', 'header' => $h,
        'content' => $post !== null ? http_build_query( $post ) : '', 'ignore_errors' => TRUE, 'follow_location' => 0 ) ) ) );
    foreach( $http_response_header as $l )
        if( preg_match( '/^Set-Cookie:\s*([^;]+)/i', $l, $m ) ) $cookie = $m[1];
    return array( (int)substr( $http_response_header[0], 9, 3 ), $raw, $http_response_header );
};
$o = $get( '/' );
eq( array( $o[0], strpos( $o[1], '>PA-3050</a>' ) !== FALSE, strpos( $o[1], '>PA-3220</a>' ) !== FALSE, substr_count( $get( '/?f=missing' )[1], 'class="miss">no values' ) >= 13,
        strpos( $get( '/?f=missing' )[1], '>PA-3220</a>' ), strpos( $get( '/?q=PA-50' )[1], '>PA-5060</a>' ) !== FALSE ),
    array( 200, TRUE, TRUE, TRUE, FALSE, TRUE ), 'overview: the old models, the models of the copy of 2021; filter "no values" (PA-3220 has the copy of 2021), search' );
eq( $get( '/', null, 'evil.example.com' )[0], 403, 'only this computer (Host header)' );
$f = $get( '/?a=edit&m=PA-3050' );
preg_match( '/name="csrf" value="([0-9a-f]+)"/', $f[1], $cs );
eq( array( $f[0], strpos( $f[1], 'specsheet-pa-3000.pdf' ) !== FALSE, strpos( $f[1], '<iframe id="pdf" src="/?a=pdf&amp;u=' ) !== FALSE, strpos( $f[1], 'Only in check' ) !== FALSE,
        (bool)preg_match( '/Security rules<input type="hidden" name="label\[(\d+)\]"/', $f[1] ) ),
    array( 200, TRUE, TRUE, TRUE, TRUE ), 'form: the known document of the family proposed and shown, the rows of the copy of 2021, check values without a row listed' );
preg_match( '/Security rules<input type="hidden" name="label\[(\d+)\]"/', $f[1], $ri );
$i = (int)$ri[1];
$r = $get( '/?a=save&m=PA-3050', array( 'csrf' => 'wrong' ) );
eq( $r[0], 403, 'save: without the token of the form refused' );
$r = $get( '/?a=save&m=PA-3050', array( 'csrf' => $cs[1], 'family' => 'PA-3000 Series', 'src_title' => array( 'spec', '' ), 'src_url' => array( 'https://media.paloaltonetworks.com/documents/specsheet-pa-3000.pdf', 'https://evil.example.com/x.pdf' ),
    'label' => array( $i => 'Security rules' ), 'value' => array( $i => '5,000' ), 'vsrc' => array( $i => '0' ), 'page' => array( $i => '2' ),
    'new_label' => 'Own row', 'new_value' => '42', 'ports' => "ethernet1/1-1/12: 12x RJ-45 10M/100M/1G", 'ports_src' => '0', 'ports_page' => '3', 'note' => 'from the spec sheet' ) );
$a = PanwDataArchive::load( $tmp . '/archive.json' );
eq( array( $r[0], $a['models']['PA-3050']['values'], count( $a['models']['PA-3050']['sources'] ), $a['models']['PA-3050']['ports_source'], $a['models']['PA-3050']['note'] ),
    array( 302, array( 'Security rules' => array( 'value' => '5,000', 'source' => 0, 'page' => '2' ), 'Own row' => array( 'value' => '42' ) ), 1,
        array( 'source' => 0, 'page' => '3' ), 'from the spec sheet' ), 'save: values with document and page, a row of its own, ports; a document not of Palo Alto Networks left out' );
$f = $get( '/?a=edit&m=PA-3050&saved=1' );
eq( array( strpos( $f[1], 'saved in panw-archive' ) !== FALSE || strpos( $f[1], 'saved in ' ) !== FALSE, (bool)preg_match( '/<tr class="diff"><td>Security rules/', $f[1] ),
        strpos( $get( '/?f=archive' )[1], '>PA-3050</a>' ) !== FALSE ),
    array( TRUE, TRUE, TRUE ), 'after saving: the values in the form, a value that differs from the check file marked, the model in "in the archive"' );
$pdf = $get( '/?a=pdf&u=' . rawurlencode( 'https://media.paloaltonetworks.com/documents/specsheet-pa-3000.pdf' ) );
eq( array( $pdf[0], strncmp( $pdf[1], '%PDF', 4 ), count( preg_grep( '#^Content-Type: application/pdf#i', $pdf[2] ) ), count( glob( $tmp . '/cache/*.pdf' ) ),
        $get( '/?a=pdf&u=' . rawurlencode( 'https://evil.example.com/x.pdf' ) )[0], $get( '/?a=pdf&u=' . rawurlencode( 'https://media.paloaltonetworks.com/documents/page.pdf' ) )[0],
        $get( '/?a=pdf&u=' . rawurlencode( 'http://media.paloaltonetworks.com/documents/specsheet-pa-3000.pdf' ) )[0] ),
    array( 200, 0, 1, 1, 400, 415, 400 ), 'PDF: a copy here (same origin for the frame); only https documents of Palo Alto Networks; not a PDF: refused' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    print " - " . $f . "\n";
exit( count( $failed ) ? 1 : 0 );
