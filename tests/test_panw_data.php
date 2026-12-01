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
 * type=panw-data / PanwData with synthetic release notes pages (a folder of pages instead of the internet):
 * versions from the version switcher only, maintenance releases and hotfixes from the links, the cache kept on an
 * error, EoL / addressed pages not downloaded again, pack / unpack (and what unpack refuses), the command line.
 *   php tests/test_panw_data.php
 */
require_once dirname( __FILE__ ) . '/../lib/misc-classes/PanwData.php';

$failed = array(); $checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    print ( $actual === $expected ? "ok   " : "FAIL " ) . $msg . "\n";
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
}
$tmp = sys_get_temp_dir() . '/panw-data-' . getmypid();
mkdir( $tmp );
register_shutdown_function( function() use ( $tmp ) { PanwData::rmTree( $tmp ); } );

// ---- the synthetic site: docs.paloaltonetworks.com/content/techdocs/en_US/…
$site = $tmp . '/site/docs.paloaltonetworks.com/content/techdocs/en_US';
$page = function( string $path, string $body ) use ( $site ) {
    @mkdir( dirname( $site . '/' . $path ), 0755, TRUE );
    file_put_contents( $site . '/' . $path, '<html><body>' . $body . '</body></html>' );
};
$switcher = '<ul class="version-switcher-versions">'
    . '<li class="version-switcher-version" data-toc-path-switcher="/content/techdocs/en_US/ngfw/release-notes/12-2" data-toc-version-label="12.2">12.2</li>'
    . '<li class="version-switcher-version" data-toc-path-switcher="/content/techdocs/en_US/ngfw/release-notes/12-1" data-toc-version-label="12.1">12.1</li>'
    . '<li class="version-switcher-version" data-toc-path-switcher="/content/techdocs/en_US/pan-os/11-2/pan-os-release-notes" data-toc-version-label="PAN-OS 11.2">PAN-OS 11.2</li>'
    . '<li class="version-switcher-version" data-toc-path-switcher="/content/techdocs/en_US/pan-os/10-1/pan-os-release-notes" data-toc-version-label="PAN-OS 10.1 (EoL)">PAN-OS 10.1 (EoL)</li>'
    . '<li class="version-switcher-version" data-toc-path-switcher="/content/techdocs/en_US/ngfw/release-notes" data-toc-version-label="Cloud Management">Cloud Management</li>'
    . '</ul>';
$table = function( array $issues ) {
    $rows = '<tr class="row"><td class="entry"><b>Issue ID</b></td><td class="entry"><b>Description</b></td></tr>';
    foreach( $issues as $id => $text )
        $rows .= '<tr class="row"><td class="entry"><div class="p"><b>' . $id . '</b></div></td><td class="entry"><div class="p">' . $text . '</div></td></tr>';
    return '<table><tbody>' . $rows . '</tbody></table>';
};
$rn = 'ngfw/release-notes/';
$page( $rn . '12-1.html', $switcher . '<a href="/content/techdocs/en_US/ngfw/release-notes/12-1/pan-os-12-1-2-known-and-addressed-issues.html">12.1.2</a>' );
$page( $rn . '12-1/pan-os-12-1-2-known-and-addressed-issues.html', '<a href="/content/techdocs/en_US/ngfw/release-notes/12-1/pan-os-12-1-2-known-and-addressed-issues/pan-os-12-1-2-known-issues.html">k</a>'
    . '<a href="/content/techdocs/en_US/ngfw/release-notes/12-1/pan-os-12-1-2-known-and-addressed-issues/pan-os-12-1-2-addressed-issues.html">a</a>' );
$page( $rn . '12-1/pan-os-12-1-2-known-and-addressed-issues/pan-os-12-1-2-known-issues.html', $table( array( 'PAN-300001' => 'Known in 12.1.2 &amp; fixed later.', 'PAN-300002' => 'Still known.' ) ) );
$page( $rn . '12-1/pan-os-12-1-2-known-and-addressed-issues/pan-os-12-1-2-addressed-issues.html', $table( array( 'PAN-290001' => 'Fixed in 12.1.2.' ) ) );
// 12.2: a relative link, a hotfix, a link of another version (ignored), a link to the PDF (ignored)
$page( $rn . '12-2.html', $switcher . '<a href="12-2/pan-os-12-2-4-known-and-addressed-issues.html">12.2.4</a>'
    . '<a href="/content/techdocs/en_US/ngfw/release-notes/12-1/pan-os-12-1-2-known-and-addressed-issues.html">other version</a><a href="/content/dam/x.pdf">pdf</a>' );
$page( $rn . '12-2/pan-os-12-2-4-known-and-addressed-issues.html', '<a href="pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-known-issues.html">k</a>'
    . '<a href="pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-addressed-issues.html">a</a>'
    . '<a href="https://docs.paloaltonetworks.com/content/techdocs/en_US/ngfw/release-notes/12-2/pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-h3-addressed-issues.html">h3</a>' );
$page( $rn . '12-2/pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-known-issues.html', $table( array( 'PAN-310001' => 'Known in 12.2.4.' ) ) );
$page( $rn . '12-2/pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-addressed-issues.html', $table( array( 'PAN-300001' => 'Fixed the 12.1.2 issue.' ) ) );
$page( $rn . '12-2/pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-h3-addressed-issues.html', $table( array( 'PAN-310009' => 'Hotfix <b>three</b>.' ) ) );
$po = 'pan-os/11-2/pan-os-release-notes';
$page( $po . '.html', '<a href="/content/techdocs/en_US/' . $po . '/pan-os-11-2-5-known-and-addressed-issues.html">11.2.5</a>' );
$page( $po . '/pan-os-11-2-5-known-and-addressed-issues.html', '<a href="/content/techdocs/en_US/' . $po . '/pan-os-11-2-5-known-and-addressed-issues/pan-os-11-2-5-h2-addressed-issues.html">h2</a>'
    . '<a href="/content/techdocs/en_US/' . $po . '/pan-os-11-2-5-known-and-addressed-issues/pan-os-11-2-5-known-issues.html">k</a>' );
$page( $po . '/pan-os-11-2-5-known-and-addressed-issues/pan-os-11-2-5-h2-addressed-issues.html', $table( array( 'PAN-282022' => 'Fixed the support limitation.' ) ) );
$page( $po . '/pan-os-11-2-5-known-and-addressed-issues/pan-os-11-2-5-known-issues.html', $table( array( 'PAN-281885' => 'PSK hash.' ) ) );
$pe = 'pan-os/10-1/pan-os-release-notes';
$page( $pe . '.html', '<a href="/content/techdocs/en_US/' . $pe . '/pan-os-10-1-14-known-and-addressed-issues.html">x</a>' );
$page( $pe . '/pan-os-10-1-14-known-and-addressed-issues.html', '<a href="/content/techdocs/en_US/' . $pe . '/pan-os-10-1-14-known-and-addressed-issues/pan-os-10-1-14-addressed-issues.html">a</a>' );
$page( $pe . '/pan-os-10-1-14-known-and-addressed-issues/pan-os-10-1-14-addressed-issues.html', $table( array( 'PAN-200001' => 'Old fix.' ) ) );

// every page that was asked for (nothing is guessed)
$asked = array();
$folder = PanwData::folderFetcher( $tmp . '/site' );
$fetch = function( string $url ) use ( $folder, &$asked ) { $asked[] = $url; return $folder( $url ); };
$root = $tmp . '/cache';
$id = 'panos-release-notes';

// ---- 1. update
$meta = PanwData::update( $root, $id, $fetch );
eq( array_map( function( $v ) { return $v['version'] . ( $v['eol'] ? ' EoL' : '' ); }, $meta['versions'] ), array( '12.2', '12.1', '11.2', '10.1 EoL' ), 'versions from the version switcher (no "Cloud Management", newest first)' );
eq( array( $meta['releases'], $meta['issues'], $meta['warnings'] ), array( 6, 9, array() ), 'releases (with hotfixes) and issues' );
eq( count( array_filter( $asked, function( $u ) { return preg_match( '#/1[3-9]-|/12-[3-9]#', $u ); } ) ), 0, 'no version that is not listed was asked for (no probing)' );
eq( count( array_filter( $asked, function( $u ) { return strpos( $u, '.pdf' ) !== FALSE; } ) ), 0, 'links that are no issues pages are not followed' );
$t = PanwData::table( $root, $id, array(), 0, 100 );
eq( array_map( function( $r ) { return $r['release'] . ' ' . $r['kind'] . ' ' . $r['id']; }, $t['rows'] ), array(
    '12.2.4-h3 addressed PAN-310009', '12.2.4 known PAN-310001', '12.2.4 addressed PAN-300001', '12.1.2 known PAN-300001', '12.1.2 known PAN-300002',
    '12.1.2 addressed PAN-290001', '11.2.5-h2 addressed PAN-282022', '11.2.5 known PAN-281885', '10.1.14 addressed PAN-200001' ), 'rows: newest release first, known before addressed' );
$r = array_values( array_filter( $t['rows'], function( $r ) { return $r['id'] === 'PAN-300001' && $r['kind'] === 'known'; } ) )[0];
eq( array( $r['text'], $r['addressed_in'] ), array( 'Known in 12.1.2 & fixed later.', '12.2.4' ), 'known issue: text (entities decoded) and where it is addressed' );
eq( $t['rows'][0]['text'], 'Hotfix three.', 'tags removed' );
eq( $t['rows'][0]['url'], 'https://docs.paloaltonetworks.com/content/techdocs/en_US/ngfw/release-notes/12-2/pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-h3-addressed-issues.html', 'row: the page (relative links resolved)' );
foreach( array( array( array( 'release' => '12.2' ), 3 ), array( array( 'release' => '12.2.4' ), 3 ), array( array( 'release' => '12.2.4-h3' ), 1 ), array( array( 'release' => '12' ), 6 ),
             array( array( 'kind' => 'known' ), 4 ), array( array( 'id' => 'pan-300001' ), 2 ), array( array( 'q' => 'fixed 12.1.2' ), 3 ), array( array( 'q' => 'nothing-like-this' ), 0 ) ) as $f )
    eq( PanwData::table( $root, $id, $f[0] )['total'], $f[1], 'filter ' . json_encode( $f[0] ) );
eq( count( PanwData::table( $root, $id, array(), 2, 3 )['rows'] ), 3, 'offset / limit' );

// ---- 2. second update: EoL version cached (not asked again), addressed pages kept, known pages again, a new hotfix
$asked = array();
$page( $rn . '12-2/pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-addressed-issues.html', $table( array( 'PAN-399999' => 'changed on the page' ) ) );
$page( $rn . '12-2/pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-known-issues.html', $table( array( 'PAN-310001' => 'Known in 12.2.4.', 'PAN-310002' => 'New known.' ) ) );
$page( $rn . '12-2/pan-os-12-2-4-known-and-addressed-issues.html', '<a href="pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-known-issues.html">k</a>'
    . '<a href="pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-addressed-issues.html">a</a>'
    . '<a href="pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-h3-addressed-issues.html">h3</a><a href="pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-h4-addressed-issues.html">h4</a>' );
$page( $rn . '12-2/pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-h4-addressed-issues.html', $table( array( 'PAN-310010' => 'Hotfix four.' ) ) );
$meta = PanwData::update( $root, $id, $fetch );
eq( count( array_filter( $asked, function( $u ) { return strpos( $u, '/10-1/' ) !== FALSE; } ) ), 0, 'EoL version in the cache: not downloaded again' );
eq( array( $meta['releases'], $meta['issues'] ), array( 7, 11 ), 'new hotfix and new known issue' );
eq( PanwData::table( $root, $id, array( 'id' => 'PAN-399999' ) )['total'], 0, 'addressed issues in the cache are kept (they do not change)' );
$meta = PanwData::update( $root, $id, $fetch, array( 'full' => TRUE ) );
eq( PanwData::table( $root, $id, array( 'id' => 'PAN-399999' ) )['total'], 1, 'full: every page again' );

// ---- 2b. books whose pages do not link the issues pages (the table of contents comes by JavaScript):
// 12.1 - only previous / next of the book; 10.0 - the old layout (…/known-issues/known-issues-related-to-…/pan-os-10-0-1-known-issues);
// 9.1 - no links at all: the parents of the maintenance releases by their name
$site2 = $tmp . '/site2/docs.paloaltonetworks.com/content/techdocs/en_US';
$page2 = function( string $path, string $body ) use ( $site2 ) {
    @mkdir( dirname( $site2 . '/' . $path ), 0755, TRUE );
    file_put_contents( $site2 . '/' . $path, '<html><body>' . $body . '</body></html>' );
};
$pager = function( ?string $prev, ?string $next ) {
    return '<div class="btm-pagination">' . ( $prev !== null ? '<a target="_self" class="prev" href="/content/techdocs/en_US/' . $prev . '.html">prev</a>' : '' )
        . ( $next !== null ? '<a target="_self" class="next" href="/content/techdocs/en_US/' . $next . '.html">next</a>' : '' ) . '</div>';
};
$sw2 = '<li class="version-switcher-version" data-toc-path-switcher="/content/techdocs/en_US/ngfw/release-notes/12-1" data-toc-version-label="12.1"></li>'
    . '<li class="version-switcher-version" data-toc-path-switcher="/content/techdocs/en_US/pan-os/10-0/pan-os-release-notes" data-toc-version-label="PAN-OS 10.0 (EoL)"></li>'
    . '<li class="version-switcher-version" data-toc-path-switcher="/content/techdocs/en_US/pan-os/9-1/pan-os-release-notes" data-toc-version-label="PAN-OS 9.1 (EoL)"></li>';
$b = 'ngfw/release-notes/12-1';
$page2( $b . '.html', $sw2 . '<ul class="nested-list versioned" data-toc-path="/content/techdocs/en_US/ngfw/release-notes/12-1"></ul>' . $pager( null, $b . '/features' ) );
$page2( $b . '/features.html', 'features' . $pager( $b, $b . '/pan-os-12-1-2-known-and-addressed-issues' ) );
$page2( $b . '/pan-os-12-1-2-known-and-addressed-issues.html', 'parent' . $pager( $b . '/features', $b . '/pan-os-12-1-2-known-and-addressed-issues/pan-os-12-1-2-known-issues' ) );
$page2( $b . '/pan-os-12-1-2-known-and-addressed-issues/pan-os-12-1-2-known-issues.html', $table( array( 'PAN-600001' => 'known 12.1.2' ) )
    . $pager( $b . '/pan-os-12-1-2-known-and-addressed-issues', $b . '/pan-os-12-1-2-known-and-addressed-issues/pan-os-12-1-2-h3-addressed-issues' ) );
$page2( $b . '/pan-os-12-1-2-known-and-addressed-issues/pan-os-12-1-2-h3-addressed-issues.html', $table( array( 'PAN-600002' => 'h3' ) )
    . $pager( $b . '/pan-os-12-1-2-known-and-addressed-issues/pan-os-12-1-2-known-issues', $b . '/pan-os-12-1-2-known-and-addressed-issues/pan-os-12-1-2-addressed-issues' ) );
$page2( $b . '/pan-os-12-1-2-known-and-addressed-issues/pan-os-12-1-2-addressed-issues.html', $table( array( 'PAN-600003' => 'addressed 12.1.2' ) )
    . $pager( $b . '/pan-os-12-1-2-known-and-addressed-issues/pan-os-12-1-2-h3-addressed-issues', $b . '/related-documentation' ) );
$page2( $b . '/related-documentation.html', 'end' . $pager( $b . '/pan-os-12-1-2-known-and-addressed-issues/pan-os-12-1-2-addressed-issues', null ) . '<a href="/content/techdocs/en_US/ngfw/admin.html">other book</a>' );
$o = 'pan-os/10-0/pan-os-release-notes';
$k = $o . '/pan-os-10-0-release-information/known-issues/known-issues-related-to-pan-os-10-0-releases';
$page2( $o . '.html', $sw2 . $pager( null, $o . '/pan-os-10-0-release-information' ) );
$page2( $o . '/pan-os-10-0-release-information.html', $pager( $o, $k ) );
$page2( $k . '.html', '<a href="known-issues-related-to-pan-os-10-0-releases/pan-os-10-0-1-known-issues.html#id9da3829e">10.0.1</a>' . $pager( $o . '/pan-os-10-0-release-information', null ) );
$page2( $k . '/pan-os-10-0-1-known-issues.html', $table( array( 'PAN-100001' => 'known 10.0.1' ) ) );
$n9 = 'pan-os/9-1/pan-os-release-notes';
$page2( $n9 . '.html', $sw2 );
$page2( $n9 . '/pan-os-9-1-3-known-and-addressed-issues.html', '<a href="/content/techdocs/en_US/' . $n9 . '/pan-os-9-1-3-known-and-addressed-issues/pan-os-9-1-3-addressed-issues.html">a</a>' );
$page2( $n9 . '/pan-os-9-1-3-known-and-addressed-issues/pan-os-9-1-3-addressed-issues.html', $table( array( 'PAN-910001' => 'addressed 9.1.3' ) ) );
$asked = array();
$folder2 = PanwData::folderFetcher( $tmp . '/site2' );
$fetch2 = function( string $url ) use ( $folder2, &$asked ) { $asked[] = $url; return $folder2( $url ); };
$root2b = $tmp . '/cache2b';
$m = PanwData::update( $root2b, $id, $fetch2, array( 'start' => array( 'https://docs.paloaltonetworks.com/content/techdocs/en_US/ngfw/release-notes/12-1.html' ) ) );
eq( array( $m['warnings'], array_map( function( $r ) { return $r['release'] . ' ' . $r['kind'] . ' ' . $r['id']; }, PanwData::table( $root2b, $id )['rows'] ) ),
    array( array(), array( '12.1.2-h3 addressed PAN-600002', '12.1.2 known PAN-600001', '12.1.2 addressed PAN-600003', '10.0.1 known PAN-100001', '9.1.3 addressed PAN-910001' ) ),
    'books without links to the issues pages: previous / next (12.1), the old layout (10.0), by name (9.1)' );
eq( count( array_filter( $asked, function( $u ) { return strpos( $u, '/ngfw/admin' ) !== FALSE; } ) ), 0, 'a link out of the book is not followed' );
eq( count( array_filter( $asked, function( $u ) { return strpos( $u, '/12-1/pan-os-12-1-' ) !== FALSE && strpos( $u, 'known-and-addressed-issues.html' ) !== FALSE; } ) ), 1, 'the parents are asked by name only where nothing else was found' );

// ---- 3. an error leaves the cache as it was
$before = PanwData::meta( $root, $id );
$err = null;
try { PanwData::update( $root, $id, PanwData::folderFetcher( $tmp . '/empty' ) ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( strpos( (string)$err, 'no PAN-OS version found' ) !== FALSE && strpos( (string)$err, 'the cache stays as it was' ) !== FALSE, TRUE, 'nothing found: error' );
eq( PanwData::meta( $root, $id ), $before, 'nothing found: the cache is unchanged' );
eq( is_dir( $root . '/' . $id . '.new' ), FALSE, 'nothing found: no work folder left' );

// ---- 4. pack / unpack
$zip = $tmp . '/rn.zip';
eq( PanwData::pack( $root, $id, $zip ) > 0, TRUE, 'pack' );
$root2 = $tmp . '/cache2';
$m2 = PanwData::unpack( $zip, $root2, $id, array( 'by' => 'tester' ) );
eq( array( $m2['origin'], $m2['by'], PanwData::table( $root2, $id )['total'] ), array( 'upload', 'tester', PanwData::table( $root, $id )['total'] ), 'unpack: the same rows, origin upload' );
$bad = function( array $files ) use ( $tmp ) {
    $f = $tmp . '/bad.zip';
    @unlink( $f );
    $z = new ZipArchive();
    $z->open( $f, ZipArchive::CREATE );
    foreach( $files as $n => $c )
        $z->addFromString( $n, $c );
    $z->close();
    return $f;
};
$okMeta = json_encode( array( 'format' => 1, 'source' => $id, 'updated' => 1 ) );
foreach( array(
             'a path outside' => array( $id . '/meta.json' => $okMeta, $id . '/data/../../evil.json' => '{}' ),
             'another folder' => array( $id . '/meta.json' => $okMeta, $id . '/bin/x.php' => '<?php' ),
             'a PHP file' => array( $id . '/meta.json' => $okMeta, $id . '/data/x.php' => '{}' ),
             'another source' => array( 'other/meta.json' => $okMeta ),
             'no JSON' => array( $id . '/meta.json' => $okMeta, $id . '/data/x.json' => 'not json' ),
             'meta of another source' => array( $id . '/meta.json' => json_encode( array( 'format' => 1, 'source' => 'other' ) ) ),
             'no meta' => array( $id . '/data/x.json' => '{}' ),
         ) as $what => $files )
{
    $err = null;
    try { PanwData::unpack( $bad( $files ), $root2, $id ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
    eq( array( $err !== null, PanwData::meta( $root2, $id )['origin'] ?? null, is_file( $tmp . '/evil.json' ) ), array( TRUE, 'upload', FALSE ), 'unpack refuses ' . $what . ' - the cache stays' );
}
$err = null;
try { PanwData::source( '../x' ); } catch( InvalidArgumentException $e ) { $err = $e->getMessage(); }
eq( strpos( (string)$err, 'unknown source' ) !== FALSE, TRUE, 'unknown source' );
eq( PanwData::table( $tmp . '/nothing', $id )['meta'], null, 'no data: meta null, no rows' );

// ---- 5. the fetcher: https only
$err = null;
try { ( PanwData::fetcher() )( 'http://docs.paloaltonetworks.com/x' ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( strpos( (string)$err, 'only https://' ) === 0, TRUE, 'fetcher: http:// refused' );

// ---- 6. command line
$cli = function( string $args ) {
    exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( dirname( __FILE__ ) . '/../utils/pan-os-php.php' ) . ' type=panw-data ' . $args . ' 2>&1', $out, $rc );
    return array( $rc, implode( "\n", $out ) );
};
$root3 = $tmp . '/cache3';
list( $rc, $out ) = $cli( 'source=' . $id . ' update dir=' . escapeshellarg( $root3 ) . ' pages-dir=' . escapeshellarg( $tmp . '/site' ) );
eq( array( $rc, strpos( $out, 'versions: 12.2, 12.1, 11.2, 10.1 (EoL)' ) !== FALSE, strpos( $out, 'done: {"releases":7,"issues":11}' ) !== FALSE ), array( 0, TRUE, TRUE ), 'cli: update' );
list( $rc, $out ) = $cli( 'source=' . $id . ' dir=' . escapeshellarg( $root3 ) . ' release=12.2.4 kind=known' );
eq( array( $rc, substr_count( $out, ' - Issue: ' ), strpos( $out, 'New known.' ) !== FALSE ), array( 0, 2, TRUE ), 'cli: show with filters' );
list( $rc, $out ) = $cli( 'source=' . $id . ' dir=' . escapeshellarg( $root3 ) . ' json-out=' . escapeshellarg( $tmp . '/rows.json' ) . ' id=PAN-300001' );
eq( count( json_decode( (string)@file_get_contents( $tmp . '/rows.json' ), TRUE )['rows'] ?? array() ), 1, 'cli: json-out (PAN-300001: known in 12.1.2 - the addressed page of 12.2.4 has changed)' );
list( $rc, $out ) = $cli( 'dir=' . escapeshellarg( $root3 ) );
eq( strpos( $out, 'panos-release-notes' ) !== FALSE && strpos( $out, 'updated ' ) !== FALSE, TRUE, 'cli: list of the sources' );
list( $rc, $out ) = $cli( 'source=' . $id . ' bogus=1' );
eq( array( $rc !== 0, strpos( $out, "unsupported argument 'bogus'" ) !== FALSE ), array( TRUE, TRUE ), 'cli: unknown argument' );
list( $rc, $out ) = $cli( 'source=' . $id . ' dir=' . escapeshellarg( $tmp . '/none' ) );
eq( array( $rc !== 0, strpos( $out, 'no data in' ) !== FALSE ), array( TRUE, TRUE ), 'cli: no data' );
list( $rc, $out ) = $cli( 'source=' . $id . ' pack=' . escapeshellarg( $tmp . '/cli.zip' ) . ' dir=' . escapeshellarg( $root3 ) );
list( $rc2, $out2 ) = $cli( 'source=' . $id . ' unpack=' . escapeshellarg( $tmp . '/cli.zip' ) . ' dir=' . escapeshellarg( $tmp . '/cache4' ) );
eq( array( $rc, $rc2, PanwData::table( $tmp . '/cache4', $id )['total'] ), array( 0, 0, 11 ), 'cli: pack / unpack' );

// ---- 7. security advisories (synthetic list in the format of security.paloaltonetworks.com/json)
$adv = 'security-advisories';
@mkdir( $tmp . '/site/security.paloaltonetworks.com', 0755, TRUE );
file_put_contents( $tmp . '/site/security.paloaltonetworks.com/json', json_encode( array(
    array( 'ID' => 'PAN-SA-2099-0001', 'severity' => 'INFORMATIONAL', 'baseScore' => 0, 'title' => 'Bulletin: OSS fixed', 'product' => array( 'PAN-OS' ),
        'date' => '2099-01-02T00:00:00.000Z', 'updated' => '2099-01-02T00:00:00.000Z' ),
    array( 'ID' => 'CVE-2099-0002', 'severity' => 'CRITICAL', 'baseScore' => 9.2, 'title' => 'Test vulnerability <b>x</b>', 'product' => array( 'PAN-OS' ),
        'version' => array( 'PAN-OS 12.2', 'PAN-OS 11.2' ), 'affected' => array( '< 12.2.4-h3', 'None' ), 'fixed' => array( '>= 12.2.4-h3', 'All' ),
        'affected_list' => array( 'PAN-OS 12.2.4-h2', 'PAN-OS 12.2.4', 'PAN-OS 12.2' ), 'date' => '2099-01-01T00:00:00.000Z', 'updated' => '2099-01-03T00:00:00.000Z' ),
    array( 'ID' => 'CVE-2099-0003', 'severity' => 'HIGH', 'baseScore' => 7.1, 'title' => 'App issue', 'product' => array( 'GlobalProtect App' ),
        'version' => array( 'GlobalProtect App 6.3' ), 'affected' => array( '< 6.3.2' ), 'fixed' => array( '>= 6.3.2' ),
        'affected_list' => array( 'GlobalProtect App 6.3.1', 'GlobalProtect App 12.2.4' ), 'updated' => '2098-12-01T00:00:00.000Z' ),
    array( 'title' => 'no ID - ignored' ),
) ) );
$meta = PanwData::update( $root, $adv, $fetch );
eq( array( $meta['rows'], $meta['products'] ), array( 3, array( 'GlobalProtect App', 'PAN-OS' ) ), 'advisories: update (an entry without ID ignored)' );
$t = PanwData::table( $root, $adv );
eq( array_map( function( $r ) { return $r['id']; }, $t['rows'] ), array( 'CVE-2099-0002', 'PAN-SA-2099-0001', 'CVE-2099-0003' ), 'advisories: newest update first' );
eq( array( $t['rows'][0]['severity'], $t['rows'][0]['score'], $t['rows'][0]['affected'], $t['rows'][0]['fixed'], $t['rows'][0]['url'], isset( $t['rows'][0]['affected_list'] ) ),
    array( 'CRITICAL', '9.2', 'PAN-OS 12.2: < 12.2.4-h3; PAN-OS 11.2: None', 'PAN-OS 12.2: >= 12.2.4-h3; PAN-OS 11.2: All', 'https://security.paloaltonetworks.com/CVE-2099-0002', FALSE ),
    'advisories: a row (affected / fixed per version, the page)' );
foreach( array( array( array( 'affects' => 'PAN-OS 12.2.4-h2' ), array( 'CVE-2099-0002' ) ), array( array( 'affects' => 'pan-os 12.2.4-h3' ), array() ),
             array( array( 'affects' => '12.2.4' ), array( 'CVE-2099-0002', 'CVE-2099-0003' ) ), array( array( 'affects' => 'PAN-OS 12.2.4', 'product' => 'PAN-OS' ), array( 'CVE-2099-0002' ) ),
             array( array( 'product' => 'globalprotect app' ), array( 'CVE-2099-0003' ) ), array( array( 'product' => 'PAN' ), array() ),
             array( array( 'severity' => 'HIGH' ), array( 'CVE-2099-0003' ) ), array( array( 'q' => 'oss bulletin' ), array( 'PAN-SA-2099-0001' ) ) ) as $f )
    eq( array_map( function( $r ) { return $r['id']; }, PanwData::table( $root, $adv, $f[0] )['rows'] ), $f[1], 'advisories: filter ' . json_encode( $f[0] ) );
file_put_contents( $tmp . '/site/security.paloaltonetworks.com/json', '{"not":"a list"}' );
$err = null;
try { PanwData::update( $root, $adv, $fetch ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( array( strpos( (string)$err, 'not the JSON list expected' ) !== FALSE, PanwData::table( $root, $adv )['total'] ), array( TRUE, 3 ), 'advisories: another format - error, the cache stays' );
eq( array_keys( PanwData::sources() ), array( 'panos-release-notes', 'security-advisories', 'threat-vault' ), 'the sources' );

// ---- 8. Threat Vault (live, the user's key): the request, the answer, the errors
$tv = PanwData::source( 'threat-vault' );
eq( array( $tv->mode(), $tv->keyName(), $tv->hosts() ), array( 'live', 'threatvault-apikey', array( 'api.threatvault.paloaltonetworks.com' ) ), 'threat vault: live, key, host' );
list( $u, $h ) = $tv->request( array( 'cve' => 'cve-2099-0001', 'category' => 'vulnerability', 'name' => 'Web <script> Shell!', 'unknown' => 'x' ), 'KEY-123', 0, 50 );
eq( array( $u, $h ), array( 'https://api.threatvault.paloaltonetworks.com/service/v1/threats?name=Web+script+Shell&cve=CVE-2099-0001&type=vulnerability&offset=0&limit=50',
    array( 'X-API-KEY: KEY-123', 'Accept: application/json' ) ), 'threat vault: the request (key in the header, never in the address; only letters / digits of a name)' );
eq( strpos( $tv->request( array( 'hash' => str_repeat( 'A', 64 ) ), 'k', 0, 1 )[0], 'sha256=' . str_repeat( 'a', 64 ) ) !== FALSE
    && strpos( $tv->request( array( 'hash' => str_repeat( 'b', 32 ) ), 'k', 0, 1 )[0], 'md5=' . str_repeat( 'b', 32 ) ) !== FALSE, TRUE, 'threat vault: hash as sha256 / md5' );
foreach( array( 'nothing' => array(), 'id not digits' => array( 'id' => '12a' ), 'name too short' => array( 'name' => 'a-b' ), 'cve' => array( 'cve' => 'CVE-20' ),
             'hash' => array( 'hash' => 'xyz' ), 'category' => array( 'category' => 'all' ) ) as $what => $q )
{
    $err = null;
    try { $tv->request( $q, 'k', 0, 1 ); } catch( InvalidArgumentException $e ) { $err = $e->getMessage(); }
    eq( $err !== null, TRUE, 'threat vault: refused - ' . $what . ' (' . $err . ')' );
}
$err = null;
try { $tv->request( array( 'id' => '1' ), "KEY\nX-Other: 1", 0, 1 ); } catch( InvalidArgumentException $e ) { $err = $e->getMessage(); }
eq( $err, 'the API key has blanks / control characters', 'threat vault: a key with a line break is not sent (no header injection)' );
$answer = array( 'success' => TRUE, 'message' => 'Successful', 'count' => 2, 'link' => array( 'next' => null, 'previous' => null ), 'data' => array(
    'vulnerability' => array( array( 'id' => '90001', 'name' => 'Synthetic Remote Code Execution', 'severity' => 'critical', 'default_action' => 'reset-both',
        'cve' => array( 'CVE-2099-0001' ), 'status' => 'released', 'latest_release_version' => '9001', 'description' => 'A synthetic signature.' ) ),
    'antivirus' => array( array( 'id' => '700001', 'name' => 'Virus/Synthetic.gen', 'severity' => array( 'value' => 'medium' ), 'subtype' => 'virus' ) ) ) );
$seen = array();
$req = function( int $status, $body, array $headers = array() ) use ( &$seen ) {
    return function( string $url, array $h ) use ( $status, $body, $headers, &$seen ) { $seen = array( $url, $h ); return array( 'status' => $status, 'headers' => $headers, 'body' => is_string( $body ) ? $body : json_encode( $body ) ); };
};
$t = PanwData::live( 'threat-vault', array( 'cve' => 'CVE-2099-0001' ), 'KEY-123', $req( 200, $answer, array( 'x-day-ratelimit-remaining' => '1990' ) ), 0, 50 );
eq( array( $t['total'], array_map( function( $r ) { return $r['id'] . ' ' . $r['category'] . ' ' . $r['severity'] . ' ' . $r['cve']; }, $t['rows'] ), $t['info'], $seen[1][0] ),
    array( 2, array( '90001 vulnerability critical CVE-2099-0001', '700001 antivirus / virus medium ' ), array( 'day_remaining' => 1990 ), 'X-API-KEY: KEY-123' ), 'threat vault: rows of every category, the limits of the key' );
foreach( array( array( 401, array( 'message' => 'Invalid key' ), 'refused the API key' ), array( 429, '', 'too many requests' ), array( 500, 'oops', 'HTTP 500' ),
             array( 200, array( 'success' => FALSE, 'message' => 'Something broke' ), 'Something broke' ) ) as $c )
{
    $err = null;
    try { PanwData::live( 'threat-vault', array( 'id' => '1' ), 'SECRET-KEY-9', $req( $c[0], $c[1] ) ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
    eq( array( strpos( (string)$err, $c[2] ) !== FALSE, strpos( (string)$err, 'SECRET-KEY-9' ) ), array( TRUE, FALSE ), 'threat vault: HTTP ' . $c[0] . ' - "' . $err . '" (never the key)' );
}
eq( PanwData::live( 'threat-vault', array( 'id' => '1' ), 'k', $req( 404, '' ) )['total'], 0, 'threat vault: not found - no rows' );
$err = null;
try { PanwData::live( 'threat-vault', array( 'id' => '1' ), '', $req( 200, $answer ) ); } catch( InvalidArgumentException $e ) { $err = $e->getMessage(); }
eq( strpos( (string)$err, 'no API key' ) !== FALSE, TRUE, 'threat vault: no key - not asked' );
$err = null;
try { PanwData::unpack( $zip, $root2, 'threat-vault' ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( strpos( (string)$err, 'asked live' ) !== FALSE, TRUE, 'threat vault: nothing to unpack' );
// the other queries: their requests, their rows (answers in the format of the examples of pan.dev, synthetic values)
foreach( array(
             array( array( 'what' => 'cve-coverage', 'cve' => 'cve-2099-0001' ), '/threats/cve-coverage?cve_id=CVE-2099-0001' ),
             array( array( 'what' => 'history', 'id' => '93680069', 'history_type' => 'wildfire' ), '/threats/history?id=93680069&type=wildfire&offset=0&limit=50' ),
             array( array( 'what' => 'history', 'id' => '93680069' ), '/threats/history?id=93680069&type=antivirus&offset=0&limit=50' ),
             array( array( 'what' => 'release-notes', 'content_version' => '8580-7429' ), '/release-notes?type=content&version=8580-7429' ),
             array( array( 'what' => 'edl', 'edl' => 'panw-torexit-ip-list' ), '/edl?name=panw-torexit-ip-list&version=latest&offset=0&limit=50' ),
         ) as $c )
    eq( $tv->request( $c[0], 'k', 0, 50 )[0], 'https://api.threatvault.paloaltonetworks.com/service/v1' . $c[1], 'threat vault: request ' . json_encode( $c[0] ) );
foreach( array( 'what unknown' => array( 'what' => 'all' ), 'cve coverage without CVE' => array( 'what' => 'cve-coverage', 'cve' => 'CVE-2099' ),
             'history without ID' => array( 'what' => 'history' ), 'history package' => array( 'what' => 'history', 'id' => '1', 'history_type' => 'dns' ),
             'release notes version' => array( 'what' => 'release-notes', 'content_version' => 'x;1' ), 'edl name' => array( 'what' => 'edl', 'edl' => 'my-list' ),
             'edl version' => array( 'what' => 'edl', 'content_version' => '../1' ) ) as $what => $q )
{
    $err = null;
    try { $tv->request( $q, 'k', 0, 1 ); } catch( InvalidArgumentException $e ) { $err = $e->getMessage(); }
    eq( $err !== null, TRUE, 'threat vault: refused - ' . $what . ' (' . $err . ')' );
}
$t = PanwData::live( 'threat-vault', array( 'what' => 'cve-coverage', 'cve' => 'CVE-2099-0001' ), 'k', $req( 200, array( 'success' => TRUE, 'count' => 1, 'message' => 'Successful',
    'data' => array( 'cve_id' => 'CVE-2099-0001', 'cve_status' => 'covered', 'nvd_link' => 'https://nvd.nist.gov/vuln/detail/CVE-2099-0001',
        'antivirus' => array( array( 'id' => '700001', 'name' => 'Virus/Synthetic', 'severity' => 'medium', 'action' => 'reset-both', 'release' => array( 'antivirus' => array( 'last_release_version' => '5001' ) ) ) ),
        'vulnerability' => array( array( 'id' => '90001', 'name' => 'Synthetic RCE', 'severity' => 'critical', 'default_action' => 'reset-both', 'latest_release_version' => '9001' ) ) ) ) ) );
eq( array( array_keys( $t['columns'] ), array_map( function( $r ) { return $r['cve'] . ' ' . $r['status'] . ' ' . $r['category'] . ' ' . $r['id'] . ' ' . $r['release']; }, $t['rows'] ), $t['info']['cve_status'], $t['info']['link'] ),
    array( array( 'cve', 'status', 'category', 'id', 'name', 'severity', 'action', 'release', 'description' ), array( 'CVE-2099-0001 covered antivirus 700001 5001', 'CVE-2099-0001 covered vulnerability 90001 9001' ),
        'covered', 'https://nvd.nist.gov/vuln/detail/CVE-2099-0001' ), 'threat vault: CVE coverage - the signatures, the state, the NVD link' );
$t = PanwData::live( 'threat-vault', array( 'what' => 'cve-coverage', 'cve' => 'CVE-2099-0002' ), 'k', $req( 200, array( 'success' => TRUE, 'count' => 1,
    'data' => array( array( 'cve_id' => 'CVE-2099-0002', 'nvd_link' => 'javascript:alert(1)', 'cve_status' => 'cannot be covered', 'release_week' => null, 'not_cover_reason' => 'local only', 'response_text' => 'no network traffic' ) ) ) ) );
eq( array( count( $t['rows'] ), $t['rows'][0]['status'], $t['rows'][0]['description'], isset( $t['info']['link'] ) ), array( 1, 'cannot be covered', 'local only no network traffic', FALSE ),
    'threat vault: CVE not covered - the state and the reason (no link that is not https)' );
$t = PanwData::live( 'threat-vault', array( 'what' => 'history', 'id' => '93680069' ), 'k', $req( 200, array( 'success' => TRUE, 'count' => 27,
    'data' => array( array( 'version' => '4107', 'build_time' => '2099-06-07T13:35:32Z', 'release_time' => '2099-06-07T13:35:32Z' ), array( 'version' => '4141-4654', 'build_time' => 'b', 'release_time' => 'r' ) ) ) ) );
eq( array( $t['total'], array_keys( $t['columns'] ), $t['rows'][1] ), array( 27, array( 'version', 'build_time', 'release_time' ), array( 'version' => '4141-4654', 'build_time' => 'b', 'release_time' => 'r' ) ),
    'threat vault: signature history' );
$rn = array( 'success' => TRUE, 'count' => 1, 'data' => array( array( 'release_version' => 8580, 'content_version' => '8580-7429', 'type' => 'content', 'release_time' => '2099-06-07T14:44:10Z',
    'release_notes' => array( 'notes' => array( '<p><strong>Reminders:</strong></p><ul><li>Synthetic reminder.</li></ul><script>x()</script>' ),
        'spyware' => array( 'new' => array(), 'disabled' => array(), 'modified' => array( array( 'severity' => 'critical', 'pan_id' => 13952, 'attack_name' => 'Synthetic C2', 'category' => 'spyware',
            'action' => 'reset-both', 'change_data' => 'improved detection logic', 'min_version' => '8.1.0', 'max_version' => '' ) ) ),
        'vulnerability' => array( 'new' => array( array( 'vendor' => '', 'attack_name' => 'Synthetic SQL Injection', 'category' => 'sql-injection', 'severity' => 'medium', 'action' => 'alert',
            'max_version' => '', 'min_version' => '8.1.0', 'cve' => 'CVE-2099-0003', 'pan_id' => 92636, 'change_data' => 'new coverage' ) ), 'modified' => array(), 'disabled' => array() ),
        'applications' => array( 'new' => array(), 'modified' => array(), 'obsoleted' => array() ) ) ) ) );
$t = PanwData::live( 'threat-vault', array( 'what' => 'release-notes', 'content_version' => '8580-7429' ), 'k', $req( 200, $rn ) );
eq( array( $t['total'], array_map( function( $r ) { return $r['release'] . ' ' . $r['section'] . ' ' . $r['change'] . ' ' . $r['id'] . ' ' . $r['name'] . ' ' . $r['cve']; }, $t['rows'] ), $t['info']['notes'], $t['info']['release_time'] ),
    array( 2, array( '8580-7429 spyware modified 13952 Synthetic C2 ', '8580-7429 vulnerability new 92636 Synthetic SQL Injection CVE-2099-0003' ), array( 'Reminders: Synthetic reminder.' ), '2099-06-07T14:44:10Z' ),
    'threat vault: content release notes - one row per change, the notes as text' );
eq( count( PanwData::live( 'threat-vault', array( 'what' => 'release-notes', 'content_version' => '8580' ), 'k', $req( 200, $rn ), 1, 1 )['rows'] ), 1, 'threat vault: release notes - offset / limit' );
$t = PanwData::live( 'threat-vault', array( 'what' => 'edl', 'edl' => 'panw-known-ip-list' ), 'k', $req( 200, array( 'success' => TRUE, 'count' => 2,
    'data' => array( array( 'version' => '4024', 'name' => 'panw-known-ip-list', 'ipaddr' => '192.0.2.1' ), array( 'version' => '4024', 'name' => 'panw-known-ip-list', 'ipaddr' => '198.51.100.0/24' ) ) ) ) );
eq( array_column( $t['rows'], 'ipaddr' ), array( '192.0.2.1', '198.51.100.0/24' ), 'threat vault: EDL entries' );
$t = PanwData::live( 'threat-vault', array( 'what' => 'edl' ), 'k', $req( 200, array( 'success' => TRUE, 'count' => 2,
    'data' => array( 'version' => '4024', 'name' => 'panw-known-ip-list', 'ipaddr' => array( '192.0.2.1', '192.0.2.2' ) ) ) ) );
eq( array_column( $t['rows'], 'ipaddr' ), array( '192.0.2.1', '192.0.2.2' ), 'threat vault: EDL entries (list format)' );
// command line: the key as argument (stored in the key store of the user - here a HOME of the test), the answer from a folder
$tvDir = $tmp . '/tvpages/api.threatvault.paloaltonetworks.com/service/v1';
@mkdir( $tvDir, 0755, TRUE );
file_put_contents( $tvDir . '/threats?cve=CVE-2099-0001&offset=0&limit=50', json_encode( $answer ) );
@mkdir( $tmp . '/home' );
$run = function( string $args ) use ( $tmp ) {
    exec( 'HOME=' . escapeshellarg( $tmp . '/home' ) . ' PANOSPHP_PANW_DATA_TEST_PAGES=' . escapeshellarg( $tmp . '/tvpages' ) . ' ' . escapeshellarg( PHP_BINARY ) . ' '
        . escapeshellarg( dirname( __FILE__ ) . '/../utils/pan-os-php.php' ) . ' type=panw-data source=threat-vault ' . $args . ' 2>&1', $out, $rc );
    return array( $rc, implode( "\n", $out ) );
};
list( $rc, $out ) = $run( 'cve=CVE-2099-0001 threatvault-apikey=KEY-TEST-1' );
eq( array( $rc, strpos( $out, 'Threat Vault (live) - 2 rows' ) !== FALSE, strpos( $out, 'ID: 90001 | Category: vulnerability' ) !== FALSE, strpos( $out, 'KEY-TEST-1' ) ),
    array( 0, TRUE, TRUE, FALSE ), 'cli: threat vault with the key as argument (the key is not printed)' );
eq( strpos( (string)@file_get_contents( $tmp . '/home/.panconfkeystore' ), 'threatvault-apikey' ) !== FALSE, TRUE, 'cli: the key is stored in the key store' );
list( $rc, $out ) = $run( 'cve=CVE-2099-0001' );
eq( array( $rc, strpos( $out, '2 rows' ) !== FALSE ), array( 0, TRUE ), 'cli: threat vault with the key of the key store' );
file_put_contents( $tvDir . '/../../../api.threatvault.paloaltonetworks.com/service/v1/release-notes?type=content&version=8580-7429', json_encode( $rn ) );
list( $rc, $out ) = $run( 'what=release-notes content_version=8580-7429' );
eq( array( $rc, strpos( $out, 'Note: Reminders: Synthetic reminder.' ) !== FALSE, strpos( $out, 'Section: vulnerability | Change: new | ID: 92636' ) !== FALSE ), array( 0, TRUE, TRUE ),
    'cli: threat vault content release notes' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    print " - " . $f . "\n";
exit( count( $failed ) ? 1 : 0 );
