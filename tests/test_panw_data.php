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
eq( array_map( function( $c ) { return $c['group'] . '|' . $c['value'] . '|' . $c['label']; }, $t['choices']['release'] ),
    array( 'PAN-OS 12.2|12.2|12.2 - every release', 'PAN-OS 12.2|12.2.4|12.2.4 (with hotfixes)', 'PAN-OS 12.2|12.2.4-h3|12.2.4-h3', 'PAN-OS 12.1|12.1|12.1 - every release',
        'PAN-OS 12.1|12.1.2|12.1.2 (with hotfixes)', 'PAN-OS 11.2|11.2|11.2 - every release', 'PAN-OS 11.2|11.2.5|11.2.5 (with hotfixes)', 'PAN-OS 11.2|11.2.5-h2|11.2.5-h2',
        'PAN-OS 10.1|10.1|10.1 - every release', 'PAN-OS 10.1|10.1.14|10.1.14 (with hotfixes)' ),
    'the versions of the data for the drop-down: x.y, each release (newest first) with its hotfixes after it' );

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
list( $rc, $out ) = $cli( 'source=' . $id . ' dir=' . escapeshellarg( $root3 ) . ' csv-out=' . escapeshellarg( $tmp . '/rows.csv' ) . ' id=PAN-300001' );
$csvLines = array_map( 'str_getcsv', explode( "\n", trim( substr( (string)@file_get_contents( $tmp . '/rows.csv' ), 3 ) ) ) );
eq( array( $rc, count( $csvLines ), $csvLines[0][0] ?? null, in_array( 'PAN-300001', $csvLines[1] ?? array(), TRUE ) ), array( 0, 2, PanwData::source( $id )->columns()[array_key_first( PanwData::source( $id )->columns() )], TRUE ),
    'cli: csv-out - the labels of the columns, one line per row (PanwData::csv, the same as the export of the config viewer)' );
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
eq( $t['choices']['product'] ?? null, array( array( 'value' => 'GlobalProtect App', 'label' => 'GlobalProtect App (1)', 'group' => 'Products' ),
    array( 'value' => 'PAN-OS', 'label' => 'PAN-OS (2)', 'group' => 'Products' ) ), 'advisories: the products of the data for the drop-down (with the number of advisories)' );
eq( array_map( function( $r ) { return $r['id']; }, $t['rows'] ), array( 'CVE-2099-0002', 'PAN-SA-2099-0001', 'CVE-2099-0003' ), 'advisories: newest update first' );
eq( array( $t['rows'][0]['severity'], $t['rows'][0]['score'], $t['rows'][0]['affected'], $t['rows'][0]['fixed'], $t['rows'][0]['url'], isset( $t['rows'][0]['affected_list'] ) ),
    array( 'CRITICAL', '9.2', "PAN-OS 12.2: < 12.2.4-h3\nPAN-OS 11.2: None", "PAN-OS 12.2: >= 12.2.4-h3\nPAN-OS 11.2: All", 'https://security.paloaltonetworks.com/CVE-2099-0002', FALSE ),
    'advisories: a row (affected / fixed one line per version, the page)' );
foreach( array( array( array( 'affects' => 'PAN-OS 12.2.4-h2' ), array( 'CVE-2099-0002' ) ), array( array( 'affects' => 'pan-os 12.2.4-h3' ), array() ),
             array( array( 'affects' => '12.2.4' ), array( 'CVE-2099-0002', 'CVE-2099-0003' ) ), array( array( 'affects' => 'PAN-OS 12.2.4', 'product' => 'PAN-OS' ), array( 'CVE-2099-0002' ) ),
             array( array( 'product' => 'globalprotect app' ), array( 'CVE-2099-0003' ) ), array( array( 'product' => 'PAN' ), array() ),
             array( array( 'severity' => 'HIGH' ), array( 'CVE-2099-0003' ) ), array( array( 'q' => 'oss bulletin' ), array( 'PAN-SA-2099-0001' ) ) ) as $f )
    eq( array_map( function( $r ) { return $r['id']; }, PanwData::table( $root, $adv, $f[0] )['rows'] ), $f[1], 'advisories: filter ' . json_encode( $f[0] ) );
file_put_contents( $tmp . '/site/security.paloaltonetworks.com/json', '{"not":"a list"}' );
$err = null;
list( $rc, $out ) = $cli( 'source=' . $adv . ' dir=' . escapeshellarg( $root ) . ' id=CVE-2099-0002' );
eq( array( $rc, (bool)preg_match( "/Affected:\\n\\s+PAN-OS 12\\.2: < 12\\.2\\.4-h3\\n\\s+PAN-OS 11\\.2: None/", $out ), (bool)preg_match( "/Fixed:\\n\\s+PAN-OS 12\\.2: >= 12\\.2\\.4-h3\\n\\s+PAN-OS 11\\.2: All/", $out ) ),
    array( 0, TRUE, TRUE ), 'advisories, cli: affected / fixed below the row, one line per version' );
try { PanwData::update( $root, $adv, $fetch ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( array( strpos( (string)$err, 'not the JSON list expected' ) !== FALSE, PanwData::table( $root, $adv )['total'] ), array( TRUE, 3 ), 'advisories: another format - error, the cache stays' );
eq( array_keys( PanwData::sources() ), array( 'panos-release-notes', 'panos-features', 'security-advisories', 'threat-vault', 'threat-vault-web', 'support-accounts', 'support-assets', 'support-members', 'support-devices', 'support-updates', 'hardware', 'vm-series', 'eol-policy', 'eol-announcements', 'eol-hardware', 'eol-software', 'product-comparison', 'ngfw-credits', 'training-credits', 'licences' ), 'the sources' );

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

// ---- 9. hardware, PA-VM, end of life (synthetic pages in the markup of docs.paloaltonetworks.com / www.paloaltonetworks.com)
foreach( array( 'hardware', 'vm-series', 'eol-announcements', 'eol-hardware', 'eol-software' ) as $sid )
    PanwData::source( $sid );
$hw = $tmp . '/hw';
$put = function( string $url, string $body ) use ( $hw ) {
    $u = parse_url( $url );
    $p = $hw . '/' . $u['host'] . $u['path'] . ( isset( $u['query'] ) ? '?' . $u['query'] : '' );
    if( !is_dir( dirname( $p ) ) )
        mkdir( dirname( $p ), 0755, TRUE );
    file_put_contents( $p, $body );
};
$png = "\x89PNG\r\n\x1a\n" . str_repeat( "\0", 24 );
$gif = "GIF89a" . str_repeat( "\0", 20 );
$D = 'https://docs.paloaltonetworks.com';
$W = 'https://www.paloaltonetworks.com';
$tile = function( string $title, string $img, string $ref, string $pdf ) {
    return '<div class="content-tile baseComponent parbase section"><div class="image-theme-manual content-tile__inner--image">'
        . ( $ref !== '' ? '<a href="' . $ref . '" class="content-tile__image-link lazy">' : '<a href="' . $pdf . '">' ) . '<img class="content-tile__image" src="' . $img . '" alt="Book Image"></a>'
        . '<h4 class="content-tile__title">' . $title . '</h4><div class="content-tile__buttons">'
        . ( $ref !== '' ? '<div class="content-tile__button"><a href="' . $ref . '" class="td-button"><span>Reference</span></a></div>' : '' )
        . '<a href="' . $pdf . '" title="Download Book" class="td-button"><i class="icon-cloud-download"></i></a></div></div></div>';
};
$B = '/content/techdocs/en_US/hardware/';
$P = '/content/dam/techdocs/en_US/pdf/hardware/';
$G = '/content/dam/techdocs/en_US/images/hardware/';
$put( PanwDataHardware::START, '<html><body><div class="title"><h3>PA-3400 and PA-1400 Series</h3></div><div class="row">'
    . $tile( 'PA-3400 Series Next-Gen Firewall Hardware Reference', $G . 'pa-3410.png', $B . 'pa-3400-hardware-reference.html', $P . 'pa-3400-series/pa-3400-hardware-reference.pdf' )
    . $tile( 'PA-3400 Series Next-Gen Firewall Quick Start', $G . 'pa-3410.png', '', $P . 'pa-3400-series/PA-3400-Quick-Start.pdf' )
    . '</div><h3>More of Our Firewall Family</h3><div class="row">'
    . $tile( 'PA-3200 Series Next-Gen Firewall Hardware Reference', $G . 'pa-3200.gif', $B . 'pa-3200-hardware-reference.html', $P . 'pa-3200-series/pa-3200-hardware-reference.pdf' )
    . $tile( 'PA-3000 Series Next-Gen Firewall Hardware Reference', $G . 'pa-3050.svg', '', $P . 'pa-3000-series/pa-3000-series-hardware-reference-guide.pdf' )
    . $tile( 'M-200 and M-600 Appliance Hardware Reference', $G . 'm-200.png', $B . 'm-200-m-600-appliances-hardware-reference.html', $P . 'm-200-m-600/m-200-m-600-appliances-hardware-reference.pdf' )
    . $tile( 'Compare Firewalls', $G . 'x.png', '', 'https://www.paloaltonetworks.com/products/product-selection.html' )
    . '</div></body></html>' );
$put( $D . $G . 'pa-3410.png', $png );
$put( $D . $G . 'pa-3200.gif', $gif );
$put( $D . $G . 'pa-3050.svg', '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>' );
$put( $D . $G . 'm-200.png', '<html>not a picture</html>' );
// PA-3400: the table of contents names the front panel page; two pictures, each of two models (the paragraph before it)
$toc = function( string $book, array $pages ) use ( $B ) {
    $o = '<nav class="toc">';
    foreach( $pages as $p )
        $o .= '<a href="' . $B . $book . '/' . $p . '.html">' . $p . '</a>';
    return $o . '</nav>';
};
$portTable = function( string $before, array $rows ) {
    $o = '<div class="p">' . $before . '</div><table class="table"><thead class="thead"><tr class="row"><div style="display: inline;"><th class="entry"><div class="p">Item</div></th>'
        . '<th class="entry"><div class="p">Component</div></th><th class="entry"><div class="p">Description</div></th></div></tr></thead><tbody class="tbody">';
    foreach( $rows as $i => $r )
        $o .= '<tr class="row"><div style="display: inline;"><td class="entry"><div class="p">' . ( $i + 1 ) . '</div></td><td class="entry"><div class="p">' . $r[0] . '</div></td>'
            . '<td class="entry"><div class="p">' . $r[1] . '</div></td></div></tr>';
    return $o . '</tbody></table>';
};
$put( $D . $B . 'pa-3400-hardware-reference.html', '<html><body>' . $toc( 'pa-3400-hardware-reference', array( 'pa-3400-series-overview', 'pa-3400-series-overview/front-panel-3400-series', 'pa-3400-series-overview/back-panel-3400-series' ) )
    . '<div class="book-pdf-content"><h1 class="title">PA-3400 Series Hardware Reference</h1></div></body></html>' );
$put( $D . $B . 'pa-3400-hardware-reference/pa-3400-series-overview/front-panel-3400-series.html', '<html><body><div class="book-pdf-content"><h1 class="title">PA-3400 Series Front Panel</h1>'
    . '<p>The PA-3400 Series firewall front panel.</p><p id="a">PA-3410 and PA-3420</p><figure class="fig"><img data-src="/content/dam/techdocs/en_US/dita/_graphics/uv/hardware/pa-3400/PA-3410-3420-front.png" loading="lazy" class="image lazy" alt=""></figure>'
    . '<p id="b">PA-3430 and PA-3440</p><figure class="fig"><img data-src="/content/dam/techdocs/en_US/dita/_graphics/uv/hardware/pa-3400/PA-3430-3440-front.png" class="image lazy"></figure>'
    . '<img src="/content/dam/techdocs/en_US/dita/_graphics/uv/hardware/pa-3400/missing.png">'
    // the port tables as the docs site writes them: <div class="p"> paragraphs, the cells in a <div> of the row
    . $portTable( 'The following image shows the front panel of the PA-3410 and PA-3420 firewalls and the table describes each front panel component.', array(
        array( 'Ethernet ports 1 through 8', 'Eight RJ-45 10Mbps/100Mbps/1Gbps ports for network traffic. Port 1 is a Zero Touch Provisioning (ZTP) port.' ),
        array( 'SFP+ ports 9 through 12', 'Ports 9 through 12 are SFP (1Gbps) or SFP+ (10Gbps) based on the installed transceiver.' ),
        array( 'HSCI port', 'One SFP+ (10Gbps) port for HA2.' ), array( 'MGT port', 'An Ethernet 10Mbps/100Mbps/1000Mbps port for management.' ) ) )
    . $portTable( 'The following image shows the front panel of the PA-3430 and PA-3440 firewalls.', array(
        array( 'Ethernet ports 1 through 8', 'Eight RJ-45 10Mbps/100Mbps/1Gbps ports for network traffic.' ),
        array( 'SFP+ ports 9 through 12', 'Ports 9 through 12 are SFP (1Gbps) or SFP+ (10Gbps) based on the installed transceiver.' ),
        array( 'QSFP28 ports 13 through 22', 'Two QSFP28 40Gbps/100Gbps ports. Ports 13, 14, 15, and 16 break out from port 21 Ports 17, 18, 19, and 20 break out from port 22' ) ) )
    . $portTable( 'The following image shows the back panel of the PA-3400 Series firewalls.', array( array( 'SFP ports 1 through 2', 'Two SFP ports - not on the front.' ) ) )
    . '</div></body></html>' );
$put( $D . '/content/dam/techdocs/en_US/dita/_graphics/uv/hardware/pa-3400/PA-3410-3420-front.png', $png . 'pa-3410-3420' );
$put( $D . '/content/dam/techdocs/en_US/dita/_graphics/uv/hardware/pa-3400/PA-3430-3440-front.png', $png . 'pa-3430-3440' );
// its electrical specifications (the power cord page is not read: it is not there)
$put( $D . $B . 'pa-3200-hardware-reference/pa-3200-series-specifications/electrical-specs-pa-3200-series.html', '<html><body><h1>PA-3200 Series Electrical Specifications</h1><table>'
    . '<tr><td>Specification</td><td>Value</td></tr><tr><td>Input voltage</td><td><ul><li>AC power supplies&mdash;100 to 240VAC</li><li>DC power supplies&mdash;-48 to -60VDC</li></ul></td></tr>'
    . '<tr><td>Power consumption</td><td><p>PA-3220</p><ul><li>Maximum&mdash;200W</li></ul><p>PA-3260</p><ul><li>Maximum&mdash;240W</li></ul></td></tr></table></body></html>' );
// PA-3200: no link to the front panel on the start page - the next pages of the book; one picture of every model
$put( $D . $B . 'pa-3200-hardware-reference.html', '<html><body><a class="next" href="' . $B . 'pa-3200-hardware-reference/pa-3220-series-overview.html">next</a></body></html>' );
$put( $D . $B . 'pa-3200-hardware-reference/pa-3220-series-overview.html', '<html><body><a class="prev" href="' . $B . 'pa-3200-hardware-reference.html">prev</a>'
    . '<a href="' . $B . 'pa-3200-hardware-reference/pa-3220-series-overview/front-panel-3200-series.html">Front panel</a>'
    . '<a href="' . $B . 'pa-3200-hardware-reference/pa-3220-series-overview/back-panel-3200-series.html">Back panel</a>'
    . '<a href="' . $B . 'pa-3200-hardware-reference/pa-3200-series-specifications/electrical-specs-pa-3200-series.html">Electrical</a>'
    . '<a href="' . $B . 'pa-3200-hardware-reference/pa-3200-series-specifications/pa-3200-series-firewall-power-cord-types.html">Power cords</a>'
    // a chapter of cards (as a chassis has it): the page of a card, its component descriptions, an LED page, an overview
    . '<a href="' . $B . 'pa-3200-hardware-reference/pa-3200-module-and-interface-card-information/pa-3200-processing-card-xpc.html">XPC</a>'
    . '<a href="' . $B . 'pa-3200-hardware-reference/pa-3200-module-and-interface-card-information/pa-3200-processing-card-xpc/pa-3200-xpc-a.html">XPC-A</a>'
    . '<a href="' . $B . 'pa-3200-hardware-reference/pa-3200-module-and-interface-card-information/pa-3200-processing-card-xpc/pa-3200-xpc-a/pa-3200-xpc-a-component-descriptions.html">XPC-A components</a>'
    . '<a href="' . $B . 'pa-3200-hardware-reference/pa-3200-module-and-interface-card-information/pa-3200-processing-card-xpc/pa-3200-xpc-a/interpret-the-pa-3200-xpc-a-leds.html">LEDs</a></body></html>' );
$put( $D . $B . 'pa-3200-hardware-reference/pa-3200-module-and-interface-card-information/pa-3200-processing-card-xpc.html', '<html><body><div class="book-pdf-content"><h1>PA-3200 Series Firewall Processing Card (XPC)</h1><p>An overview without a drawing.</p></div></body></html>' );
$put( $D . $B . 'pa-3200-hardware-reference/pa-3200-module-and-interface-card-information/pa-3200-processing-card-xpc/pa-3200-xpc-a.html', '<html><body><div class="book-pdf-content"><h1>PA-3200 XPC-A</h1>'
    . '<p>The XPC-A of the PA-3260 firewall.</p><figure><img data-src="/content/dam/techdocs/en_US/dita/_graphics/uv/hardware/pa-3200/PA-3200-XPC-A-card.png"></figure></div></body></html>' );
$put( $D . $B . 'pa-3200-hardware-reference/pa-3200-module-and-interface-card-information/pa-3200-processing-card-xpc/pa-3200-xpc-a/pa-3200-xpc-a-component-descriptions.html', '<html><body><div class="book-pdf-content"><h1>PA-3200 XPC-A Component Descriptions</h1>'
    . '<table><tr><th>Item</th><th>Component</th><th>Description</th></tr>'
    . '<tr><td>1</td><td>QSFP28 ports 1 and 2</td><td>Two QSFP28 40Gbps/100Gbps ports.</td></tr>'
    . '<tr><td>2</td><td>Ejector lever</td><td>Releases the card.</td></tr></table></div></body></html>' );
$put( $D . '/content/dam/techdocs/en_US/dita/_graphics/uv/hardware/pa-3200/PA-3200-XPC-A-card.png', $png . 'pa-3200-xpc' );
// the back panel: its drawing and its components (no data ports)
$put( $D . $B . 'pa-3200-hardware-reference/pa-3220-series-overview/back-panel-3200-series.html', '<html><body><div class="book-pdf-content"><h1>PA-3200 Series Back Panel</h1>'
    . '<p>The following image shows the back panel of the PA-3200 Series firewall. The PA-3220, PA-3250, and PA-3260 back-panel components are identical.</p>'
    . '<figure><img data-src="/content/dam/techdocs/en_US/dita/_graphics/uv/hardware/pa-3200/back-panel-3200.png"></figure>'
    . '<table><tr><th>Item</th><th>Component</th><th>Description</th></tr>'
    . '<tr><td>1</td><td>System drive</td><td>One 240GB solid-state drive (SSD) for the system files and logs.</td></tr>'
    . '<tr><td>2</td><td>Exhaust fan tray</td><td>Provides ventilation and cooling.</td></tr>'
    . '<tr><td>3, 4</td><td>Power supply inputs</td><td>Two power supplies (AC or DC). The second one is for redundancy.</td></tr>'
    . '<tr><td></td><td>Note</td><td>No row of the drawing.</td></tr></table>'
    . '</div></body></html>' );
$put( $D . '/content/dam/techdocs/en_US/dita/_graphics/uv/hardware/pa-3200/back-panel-3200.png', $png . 'pa-3200-back' );
$put( $D . $B . 'pa-3200-hardware-reference/pa-3220-series-overview/front-panel-3200-series.html', '<html><body><div class="book-pdf-content"><h1>PA-3200 Series Front Panel</h1>'
    . '<p>The only differences between the PA-3220, PA-3250, and PA-3260 (shown) front panels are the ports. Connect two PA-3200 Series firewalls in HA.</p>'
    . '<figure><img data-src="/content/dam/techdocs/en_US/dita/_graphics/uv/hardware/pa-3200/front-panel-3260.png"></figure>'
    // per model in the description, a row for one model only, rows without port numbers (numbered by order)
    . '<table><tr><th>Item</th><th>Component</th><th>Description</th></tr>'
    . '<tr><td>1</td><td>Ethernet ports 1 through 4</td><td>Four RJ-45 10Mbps/100Mpbs/1Gbps ports for network traffic.</td></tr>'
    . '<tr><td>2</td><td>SFP ports 5 through 8</td><td>These ports vary: PA-3220 firewall' . "\u{2014}" . 'Ports 5 through 6 are SFP (1Gbps) and ports 7 through 8 are SFP or SFP+ (10Gbps) based on the transceiver. '
    . 'PA-3250 and PA-3260 firewalls' . "\u{2014}" . 'Ports 5 through 8 are SFP (1Gbps) or SFP+ (10Gbps) based on the installed transceiver.</td></tr>'
    . '<tr><td>3</td><td>QSFP+ ports</td><td>(PA-3260 only) Two QSFP+ (40Gbps) ports.</td></tr>'
    . '<tr><td>4</td><td>SFP28 Ports</td><td>Four 25Gbps SFP28 ports.</td></tr>'
    . '<tr><td>5</td><td>HA1-A and HA1-B ports</td><td>Two RJ-45 10Mbps/100Mbps/1000Mbps ports for HA control.</td></tr></table>'
    . '</div></body></html>' );
$put( $D . '/content/dam/techdocs/en_US/dita/_graphics/uv/hardware/pa-3200/front-panel-3260.png', $png . 'pa-3260' );
// M-200 / M-600: the start page does not exist (warning, the family stays)
$eolHw = '<html><body><table class="table"><tbody><tr><th><b>End-of-Sale Product</b></th><th><b>End-of-Sale Date</b></th><th><b>End-of-Life Date</b></th><th>Resources</th>'
    . '<th><a href="/x">Last Supported OS ^</a></th><th><b>Recommended Replacement</b></th></tr>'
    . '<tr><td>PA-3200 Series<br> (PA-3220, PA-3250, PA-3260)<br>(PA-3220-ZTP, PA-3250-ZTP, PA-3260-ZTP)</td><td>Aug 31, 2023</td><td>Aug 31, 2098</td>'
    . '<td><a href="/resources/datasheets/pa-3200-series">PA-3200 Series Datasheet</a><a href="javascript:alert(1)">bad</a></td><td>PAN-OS 11.1<br><br>Standard Support:<br> May 3, 2027</td><td>PA-3400 Series</td></tr>'
    . '<tr><td>PA-5450 Series<br>PAN-PA-5450-AC-SYS<br>PAN-PA-5400-DPC-A<br>PAN-PWR-2200W-AC</td><td>Nov 22, 2098</td><td>Nov 21, 2099</td><td>&nbsp;</td><td>PAN-OS 12.2</td><td>PA-5500 Series</td></tr>'
    . '<tr><td>PA-2000 Series<br>(PA-2020, PA-2050)</td><td>Apr 30, 2015</td><td>Apr 30, 2020</td><td></td><td>PAN-OS 7.1 (EOL)</td><td>PA-1400 Series</td></tr>'
    . '<tr><td>M-200 and M-600</td><td>Feb 15, 2024</td><td>Feb 15, 2029</td><td></td><td>PAN-OS 11.2</td><td>M-300 and M-700</td></tr>'
    . '<tr><td>ION 1200-C-ROW<br>ION 1200-S-C-NA</td><td>Sep 1, 2026</td><td>Aug 31, 2031</td><td></td><td>6.8.x</td><td>ION 1200-C5G-WW</td></tr>'
    . '<tr><td>LightCyber Magna Master (M-100)</td><td>Dec 31, 2017</td><td>Dec 31, 2020</td><td></td><td>Magna 3.9</td><td></td></tr>'
    . '</tbody></table></body></html>';
$put( PanwDataEolHardware::URL, $eolHw );
$root9 = $tmp . '/cache9';
$fx = PanwData::folderFetcher( $hw );
$asked = array();
$fetch9 = function( string $url ) use ( $fx, &$asked ) { $asked[] = $url; return $fx( $url ); };
$meta = PanwData::update( $root9, 'hardware', $fetch9 );
eq( array( $meta['families'], $meta['pictures'] ), array( 4, 7 ), 'hardware: 4 families (the quick start a document, the comparison no family), 7 pictures (front and back panel, a card)' );
eq( count( array_filter( $meta['warnings'], function( $w ) { return strpos( $w, 'pa-3050.svg' ) !== FALSE && strpos( $w, 'no png / jpg / gif' ) !== FALSE; } ) ), 1, 'hardware: an SVG is no picture (warning)' );
eq( count( array_filter( $meta['warnings'], function( $w ) { return strpos( $w, 'm-200.png' ) !== FALSE; } ) ), 1, 'hardware: an HTML page named .png is no picture (warning)' );
eq( count( array_filter( $meta['warnings'], function( $w ) { return strpos( $w, 'M-200 and M-600: ' ) === 0 && strpos( $w, 'not found' ) !== FALSE; } ) ), 1, 'hardware: a missing reference is a warning' );
$files = PanwData::files( $root9 . '/hardware/data' );
sort( $files );
eq( $files, array( 'hardware.json', 'pa-3200-series-back-1.png', 'pa-3200-series-card-1.png', 'pa-3200-series-front-1.png', 'pa-3200-series-picture.gif', 'pa-3400-series-front-1.png', 'pa-3400-series-front-2.png', 'pa-3400-series-picture.png' ), 'hardware: the pictures in the cache (by their bytes: .gif)' );
$t = PanwData::table( $root9, 'hardware', array( 'family' => 'PA-3400 Series' ) );
eq( array_map( function( $r ) { return $r['model'] . ':' . implode( ',', $r['front'] ) . ':' . $r['state']; }, $t['rows'] ),
    array( 'PA-3410:pa-3400-series-front-1.png:current', 'PA-3420:pa-3400-series-front-1.png:current', 'PA-3430:pa-3400-series-front-2.png:current', 'PA-3440:pa-3400-series-front-2.png:current' ),
    'hardware: PA-3400 - a picture per model (the paragraph before it, the file name)' );
eq( array_column( $t['rows'][0]['links'], 'text' ), array( 'Hardware reference', 'Hardware reference (PDF)', 'Datasheet', 'PA-3400 Series Next-Gen Firewall Quick Start' ), 'hardware: the documents of a family' );
eq( $t['facets']['family'], array( 'PA-3400 Series', 'PA-3200 Series', 'PA-3000 Series', 'M-200 and M-600', 'PA-5400 Series', 'PA-2000 Series', 'ION 1200', 'ION 1200-S' ),
    'hardware: the families as facets (models of the end-of-life list without a family: one of their own)' );
$t = PanwData::table( $root9, 'hardware', array( 'family' => 'PA-3200 Series' ) );
eq( array_map( function( $r ) { return $r['model'] . ':' . implode( ',', $r['front'] ) . ':' . $r['state'] . ':' . $r['end_of_life'] . ':' . $r['last_os']; }, $t['rows'] ),
    array( 'PA-3220:pa-3200-series-front-1.png:end of sale:2098-08-31:PAN-OS 11.1 Standard Support: May 3, 2027',
        'PA-3250:pa-3200-series-front-1.png:end of sale:2098-08-31:PAN-OS 11.1 Standard Support: May 3, 2027',
        'PA-3260:pa-3200-series-front-1.png:end of sale:2098-08-31:PAN-OS 11.1 Standard Support: May 3, 2027' ),
    'hardware: PA-3200 - the pages after the start page, one picture of every model, dates of the end-of-life list' );
eq( array_column( $t['rows'][0]['links'], 'url' ), array( $D . $B . 'pa-3200-hardware-reference.html', $D . $P . 'pa-3200-series/pa-3200-hardware-reference.pdf', $W . '/resources/datasheets/pa-3200-series' ),
    'hardware: the datasheet of the end-of-life list, no javascript: link' );
eq( array_map( function( $r ) { return $r['family'] . ':' . $r['model'] . ':' . $r['state']; }, PanwData::table( $root9, 'hardware', array( 'state' => 'end of life' ) )['rows'] ),
    array( 'PA-2000 Series:PA-2020:end of life', 'PA-2000 Series:PA-2050:end of life' ), 'hardware: old models of the end-of-life list in a family of their own' );
eq( array_map( function( $r ) { return $r['model'] . ':' . ( $r['front'] === array() ? 1 : 0 ) . ':' . count( $r['links'] ); }, PanwData::table( $root9, 'hardware', array( 'family' => 'PA-3000 Series' ) )['rows'] ),
    array( 'PA-3000 Series:1:2' ), 'hardware: a family with a PDF only (no model known): one row, the PDF, the datasheet' );
eq( array_map( function( $r ) { return $r['model'] . ':' . $r['state']; }, PanwData::table( $root9, 'hardware', array( 'family' => 'M-200 and M-600' ) )['rows'] ), array( 'M-200:end of sale', 'M-600:end of sale' ),
    'hardware: M-200 / M-600 (named in the family)' );
eq( PanwData::table( $root9, 'hardware', array( 'q' => 'M-100' ) )['total'], 0, 'hardware: LightCyber M-100 is no Panorama' );
// the data ports of every model (front panel tables)
$ports = array();
foreach( PanwData::table( $root9, 'hardware', array( 'kind' => 'Firewall' ), 0, 100 )['rows'] as $r )
    if( $r['ports'] !== '' )
        $ports[$r['model']] = $r['ports'];
eq( $ports, array(
    'PA-3410' => "ethernet1/1-1/8: 8x RJ-45 10M/100M/1G (port 1: ZTP)\nethernet1/9-1/12: 4x SFP/SFP+ 1G, 10G",
    'PA-3420' => "ethernet1/1-1/8: 8x RJ-45 10M/100M/1G (port 1: ZTP)\nethernet1/9-1/12: 4x SFP/SFP+ 1G, 10G",
    'PA-3430' => "ethernet1/1-1/8: 8x RJ-45 10M/100M/1G\nethernet1/9-1/12: 4x SFP/SFP+ 1G, 10G\nethernet1/13-1/22: 2x QSFP28 40G/100G (breakout of 21: 13-16; breakout of 22: 17-20; 2 physical port(s) - the range includes breakout interfaces)",
    'PA-3440' => "ethernet1/1-1/8: 8x RJ-45 10M/100M/1G\nethernet1/9-1/12: 4x SFP/SFP+ 1G, 10G\nethernet1/13-1/22: 2x QSFP28 40G/100G (breakout of 21: 13-16; breakout of 22: 17-20; 2 physical port(s) - the range includes breakout interfaces)",
    'PA-3220' => "ethernet1/1-1/4: 4x RJ-45 10M/100M/1G\nethernet1/5-1/6: 2x SFP 1G\nethernet1/7-1/8: 2x SFP/SFP+ 10G\nethernet1/9-1/12: 4x SFP28 25G [numbered by order]",
    'PA-3250' => "ethernet1/1-1/4: 4x RJ-45 10M/100M/1G\nethernet1/5-1/8: 4x SFP/SFP+ 1G, 10G\nethernet1/9-1/12: 4x SFP28 25G [numbered by order]",
    'PA-3260' => "ethernet1/1-1/4: 4x RJ-45 10M/100M/1G\nethernet1/5-1/8: 4x SFP/SFP+ 1G, 10G\nethernet1/9-1/10: 2x QSFP+ 40G [numbered by order]\nethernet1/11-1/14: 4x SFP28 25G [numbered by order]" ),
    'hardware: data ports per model - the table of its models, per model in the text, "only", numbered by order where the page has no numbers; no HSCI / MGT / HA1, no back panel' );
$r3440 = PanwData::table( $root9, 'hardware', array( 'q' => 'PA-3440' ) )['rows'][0];
eq( array( PanwDataPorts::counts( $r3440['port_list'] ), $r3440['port_list'][2]['physical'], $r3440['port_list'][0]['source'] ),
    array( array( 'RJ-45 (copper)' => 8, 'SFP+ (10G)' => 4, 'QSFP28 (100G)' => 2 ), 2, 'page' ), 'hardware: the port list (physical ports by connector, breakout counted once)' );
// the port numbers at the start of the text are no count ("Ports 1 through 8 Eight …"), "Ports 23 and 24 Two …", a text per
// model without "firewall —" ("PA-9550 Two SFP … (Ports 13 and 14) PA-9560 Four SFP … (Ports 17 through 20)")
$rowText = function( string $model, array $rows ): string {
    $entries = array();
    foreach( $rows as $r )
        foreach( PanwDataPorts::row( $r[0], $r[1] ) as $e )
            $entries[] = $e;
    return PanwDataPorts::text( PanwDataPorts::forModel( $model, array( array( 'models' => array(), 'entries' => $entries ) ) ) );
};
$newRows = array( array( 'Copper RJ-45 Ports', 'Ports 1 through 8 Eight 10Mbps/100Mbps/1Gbps/10Gbps RJ-45 ports. Port 1 is used for Zero Touch Provisioning (ZTP).' ),
    array( 'SFP/SFP+ Ports', 'Ports 9 through 20 Twelve 1Gbps/10Gbps SFP/SFP+ ports.' ),
    array( 'QSFP28 Ports', 'Ports 21 and 22 Two 40Gbps/100Gbps QSFP28 ports.' ) );
$perModel = array( array( 'SFP Ports', 'PA-9550 Two SFP 1Gbps ports for network traffic. (Ports 13 and 14) PA-9560 Four SFP 1Gbps ports for network traffic. (Ports 17 through 20)' ) );
eq( array( $rowText( 'PA-9510', $newRows ), $rowText( 'PA-9550', $perModel ), $rowText( 'PA-9560', $perModel ) ),
    array( "ethernet1/1-1/8: 8x RJ-45 10M/100M/1G/10G (port 1: ZTP)\nethernet1/9-1/20: 12x SFP+ 1G/10G\nethernet1/21-1/22: 2x QSFP28 40G/100G",
        'ethernet1/13-1/14: 2x SFP 1G', 'ethernet1/17-1/20: 4x SFP 1G' ),
    'hardware: data ports - port numbers before the count are no count, "Ports 23 and 24", a text per model without "firewall"' );
// Prisma SD-WAN ION: a picture is for the model its name names (a variant is the same model); a model with a family of
// its own is not one of another family
$ion = PanwDataHardware::assign( array( 'name' => 'ION 9300', 'models' => array( 'ION 9300', 'ION 9300H' ), 'parts' => array(),
    'front' => array( array( 'url' => 'https://x/ion-9300-parts.png', 'models' => array() ), array( 'url' => 'https://x/ion-9300h-c5g-ww-front-panel.jpg', 'models' => array() ),
        array( 'url' => 'https://x/cgnx-led.png', 'models' => array() ) ), 'back' => array() ) );
$build = new ReflectionMethod( 'PanwDataHardware', 'build' );
$build->setAccessible( TRUE );
$ionRows = $build->invoke( null, array(
    array( 'key' => 'ion-9100-s', 'name' => 'ION 9100-S', 'kind' => 'Prisma SD-WAN ION', 'reference' => '', 'pdf' => '', 'docs' => array(), 'models' => array( 'ION 9100-S', 'ION 9100' ), 'front' => array(), 'back' => array(), 'parts' => array() ),
    array( 'key' => 'ion-9100', 'name' => 'ION 9100', 'kind' => 'Prisma SD-WAN ION', 'reference' => '', 'pdf' => '', 'docs' => array(), 'models' => array( 'ION 9100' ), 'front' => array(), 'back' => array(), 'parts' => array() ) ), array() );
eq( array( array_column( $ion['front'], 'models' ), array_map( function( $r ) { return $r['family'] . ': ' . $r['model']; }, $ionRows ) ),
    array( array( array( 'ION 9300' ), array( 'ION 9300H' ), array() ), array( 'ION 9100-S: ION 9100-S', 'ION 9100: ION 9100' ) ),
    'hardware: ION - the pictures per model by their names, a model with a family of its own only there' );
// every component of the panel tables per model: the number of the drawing, category, a short form, front and back
$r3260 = PanwData::table( $root9, 'hardware', array( 'q' => 'PA-3260' ) )['rows'][0];
eq( array_map( function( $c ) { return $c['panel'] . ' ' . $c['item'] . ' | ' . $c['name'] . ' | ' . $c['category'] . ' | ' . $c['summary']; }, array_values( array_filter( $r3260['parts'], function( $c ) { return strpos( $c['panel'], 'card:' ) !== 0; } ) ) ), array(
    'front 1 | Ethernet ports 1 through 4 | Data port | 4x RJ-45 10M/100M/1G',
    'front 2 | SFP ports 5 through 8 | Data port | 4x SFP/SFP+ 1G, 10G',
    'front 3 | QSFP+ ports | Data port | 2x QSFP+ 40G',
    'front 4 | SFP28 Ports | Data port | 4x SFP28 25G',
    'front 5 | HA1-A and HA1-B ports | High availability | 2x RJ-45 10M/100M/1G',
    'back 1 | System drive | Storage | ',
    'back 2 | Exhaust fan tray | Cooling | ',
    'back 3, 4 | Power supply inputs | Power | 2x' ),
    'hardware: the components of a model - every row of the panel tables (HA1 as well), back panel, a row without a number is none' );
$r3220 = PanwData::table( $root9, 'hardware', array( 'q' => 'PA-3220' ) )['rows'][0];
eq( array( array_column( array_filter( $r3220['parts'], function( $c ) { return $c['panel'] === 'front'; } ), 'summary' ), $r3220['back'], $r3220['back_exact'], $r3220['shared'], $r3220['shared_back'], $r3220['parts'][5]['text'] ),
    array( array( '4x RJ-45 10M/100M/1G', '5-6: 2x SFP 1G; 7-8: 2x SFP/SFP+ 10G', '4x SFP28 25G', '2x RJ-45 10M/100M/1G' ), array( 'pa-3200-series-back-1.png' ), TRUE,
        array( 'PA-3220', 'PA-3250', 'PA-3260' ), array( 'PA-3220', 'PA-3250', 'PA-3260' ), 'Provides ventilation and cooling.' ),
    'hardware: the components per model (a row for another model only is left out, ranges of one row), the back panel picture, the models that share a drawing' );
eq( array( PanwDataPorts::category( 'MGT port' ), PanwDataPorts::category( 'Console port (RJ-45)' ), PanwDataPorts::category( 'HSCI port' ), PanwDataPorts::category( 'USB port' ), PanwDataPorts::category( 'LED status indicators' ), PanwDataPorts::category( 'Brackets' ),
        PanwDataPorts::summary( 'Console port (micro USB)', 'One micro USB port for the console.' ), PanwDataPorts::summary( 'Fans', 'Provides cooling for 4 zones.' ), PanwDataHardware::panelOf( 'https://x/a/pa-440-rear-panel.html' ), PanwDataHardware::panelOf( 'https://x/a/components-pa-3500.html' ) ),
    array( 'Management', 'Console', 'High availability', 'USB', 'Status', 'Other', '1x Micro USB', '', 'back', 'front' ), 'hardware: category and short form of a component, the panel of a page by its address' );
// pictures and component tables of a family assigned to its models: the file name of a picture, the title of its page, the
// group of the component table; a family name is no model; a table without models belongs to the table before it
$fam = PanwDataHardware::assign( array( 'name' => 'PA-9400 Series', 'models' => array( 'PA-9420', 'PA-9400' ),
    'front' => array( array( 'url' => 'https://x/a/PA-9420-series-front.png', 'label' => 'PA-9400 Series Front Panel', 'models' => array( 'PA-9420' ) ),
        array( 'url' => 'https://x/a/PA-9400-front-view.png', 'label' => 'PA-9450 Front Panel', 'models' => array( 'PA-9400' ) ),
        array( 'url' => 'https://x/a/pa-9460-9480-front-view.png', 'label' => 'Components', 'models' => array( 'PA-9460' ) ),
        array( 'url' => 'https://x/a/pa-94r-poe-d-5g-front.png', 'label' => 'Components', 'models' => array() ),
        array( 'url' => 'https://x/a/overview.png', 'label' => 'PA-9400 Series Front Panel', 'models' => array( 'PA-9400' ) ),
        array( 'url' => 'https://x/a/pa-9420-top.png', 'label' => 'Components', 'models' => array( 'PA-9420' ) ), array( 'url' => 'https://x/a/pa-94r-5g-side-sim.png', 'label' => 'Components', 'models' => array() ),
        array( 'url' => 'https://x/a/pa-9450-bottom-dc.png', 'label' => 'Components', 'models' => array() ) ),
    'back' => array( array( 'url' => 'https://x/a/back-panel-9460-AC.png', 'label' => 'Back Panel', 'models' => array() ),
        array( 'url' => 'https://x/a/pa-9470-rear-view.png', 'label' => 'Components', 'models' => array( 'PA-9470' ), 'seen' => array( array( 'PA-9450' ), array( 'PA-9470' ) ) ) ),
    'parts' => array( array( 'panel' => 'front', 'models' => array( 'PA-9410', 'PA-9420' ), 'page' => 'p1', 'entries' => array() ), array( 'panel' => 'back', 'models' => array(), 'page' => 'p1', 'entries' => array() ),
        array( 'panel' => 'front', 'models' => array( 'PA-9450' ), 'page' => 'p2', 'entries' => array() ), array( 'panel' => 'front', 'models' => array( 'PA-9460', 'PA-9470', 'PA-9480' ), 'page' => 'p3', 'entries' => array() ),
        array( 'panel' => 'back', 'models' => array( 'PA-9460' ), 'page' => 'p3', 'entries' => array() ), array( 'panel' => 'front', 'models' => array( 'PA-94R' ), 'page' => 'p4', 'entries' => array() ) ) ) );
eq( array( array_map( function( $p ) { return implode( ' ', $p['models'] ); }, $fam['front'] ), array_map( function( $p ) { return implode( ' ', $p['models'] ); }, $fam['back'] ), $fam['parts'][1]['models'], $fam['models'] ),
    array( array( 'PA-9410 PA-9420', 'PA-9450', 'PA-9460 PA-9470 PA-9480', 'PA-94R', '' ), array( 'PA-9460', 'PA-9470 PA-9450' ), array( 'PA-9410', 'PA-9420' ), array( 'PA-9420', 'PA-9410', 'PA-9450', 'PA-9460', 'PA-9470', 'PA-9480', 'PA-94R' ) ),
    'hardware: a picture belongs to the group of its component table (by file name, page title, text); the group of its own panel first; the family name is no model; a table without models inherits; a picture shown in the sections of two models is for both; views from the top / bottom / side are left out' );
// PoE models: the full names of the vendor (PA-9510-POE, PA-94R-POE-D-5G) - from the data and from the pages of the tables; a
// short name of a text / of older data is replaced, a table of an overview page that cannot say which model is left out
eq( PanwDataHardware::modelsIn( 'The PA-9510-POE, PA-94R-POE-D-5G and PA-96R-POE-5G; PA-415-5G; the PA-9500 Series' ), array( 'PA-9510-POE', 'PA-94R-POE-D-5G', 'PA-96R-POE-5G', 'PA-415-5G' ), 'hardware: models with -POE / -D / -5G' );
$poe = PanwDataHardware::assign( array( 'name' => 'PA-90R Series', 'models' => array( 'PA-94R', 'PA-92R-5G' ),
    'front' => array( array( 'url' => 'https://x/a/pa-94r-poe-5g-front.png', 'label' => 'Components', 'models' => array() ), array( 'url' => 'https://x/a/pa-94r-poe-d-5g-front.png', 'label' => 'Components', 'models' => array() ) ),
    'back' => array(),
    'parts' => array( array( 'panel' => 'front', 'models' => array( 'PA-94R' ), 'page' => 'https://x/a/pa-90r-series-firewall-components.html', 'entries' => array( 1 ) ),
        array( 'panel' => 'front', 'models' => array( 'PA-94R' ), 'page' => 'https://x/a/pa-94r-poe-components.html', 'entries' => array( 2 ) ),
        array( 'panel' => 'front', 'models' => array( 'PA-94R' ), 'page' => 'https://x/a/pa-94r-poe-d-5g-components.html', 'entries' => array( 3 ) ),
        array( 'panel' => 'front', 'models' => array( 'PA-92R-5G' ), 'page' => 'https://x/a/pa-90r-series-firewall-components.html', 'entries' => array( 4 ) ) ) ) );
eq( array( $poe['models'], array_map( function( $s ) { return implode( ' ', $s['models'] ) . ':' . $s['entries'][0]; }, $poe['parts'] ), array_map( function( $p ) { return implode( ' ', $p['models'] ); }, $poe['front'] ) ),
    array( array( 'PA-94R-POE', 'PA-94R-POE-D-5G', 'PA-92R-5G' ), array( 'PA-94R-POE:2', 'PA-94R-POE-D-5G:3', 'PA-92R-5G:4' ), array( 'PA-94R-POE', 'PA-94R-POE-D-5G' ) ),
    'hardware: PoE models by their full names - models, tables (by their page), drawings (by their file name)' );

// the specifications of a hardware reference: the pages by their address, the table "Specification | Value" with the lines of
// a cell (paragraphs, bullets), per model the lines of this model; a table with more columns as it is; AC / DC
eq( array( PanwDataHardware::specOf( 'https://x/hardware/pa-9500-hardware-reference/pa-9500-series-firewall-specifications/pa-9500-series-firewall-electrical-specifications.html' ),
        PanwDataHardware::specOf( 'https://x/hardware/pa-9400-hardware-reference/pa-9400-series-specifications/physical-specs-pa-9400-series' ),
        PanwDataHardware::specOf( 'https://x/a/misc-specs-pa-9400-series.html' ), PanwDataHardware::specOf( 'https://x/a/pa-9500-series-firewall-component-electrical-specifications.html' ),
        PanwDataHardware::specOf( 'https://x/a/pa-9500-series-firewall-specifications.html' ), PanwDataHardware::specOf( 'https://x/a/pa-9500-series-firewall-power-cord-types.html' ),
        PanwDataHardware::panelOf( 'https://x/a/electrical-specs-pa-9400-series.html' ) ),
    array( 'electrical', 'physical', 'miscellaneous', 'electrical', null, null, 'spec:electrical' ), 'hardware: the pages of the specifications by their address' );
$specHtml = '<html><body><h1>PA-9500 Series Firewall Electrical Specifications</h1><table><tr><th>Specification</th><th>Value</th></tr>'
    . '<tr><td><p>Power Supplies</p></td><td><p>All PA-9500 Series firewalls</p><ul><li>PAN-PWR-1200W-AC-A</li><li>PAN-PWR-1200W-DC-A</li></ul><p>Up to two load sharing AC or DC power supplies.</p></td></tr>'
    . '<tr><td>Power Consumption</td><td><p>PA-9510 and PA-9520</p><ul><li>Maximum&mdash;770W</li><li>Average<ul><li>48 VDC input &mdash; 400 W</li></ul></li></ul><p>PA-9530</p><ul><li>Maximum&mdash;1066 W</li></ul><p>Measured at 25 C.</p></td></tr></table>'
    . '<table><tr><td>Component</td><td>Quantity</td><td>Idle (Watts)</td></tr><tr><td>Fan Assembly</td><td>15</td><td>1,095W</td></tr></table></body></html>';
$specTables = array_map( function( $t ) { return array( 'kind' => 'electrical', 'page' => 'https://x/p' ) + $t; }, PanwDataPorts::specs( $specHtml ) );
$spec = PanwDataPorts::specsForModel( 'PA-9530', $specTables );
$specText = function( array $s ) { return array_map( function( $i ) { return $i['name'] . ': ' . implode( ' | ', array_map( function( $l ) { return $l['d'] . ' ' . $l['t']; }, $i['lines'] ) ); }, $s['items'] ); };
eq( array( count( $specTables ), $spec[0]['title'], $specText( $spec[0] ), $spec[1]['columns'], $spec[1]['rows'], PanwDataPorts::power( $spec ),
        $specText( PanwDataPorts::specsForModel( 'PA-9510', $specTables )[0] )[1], PanwDataPorts::power( array() ) ),
    array( 2, 'PA-9500 Series Firewall Electrical Specifications',
        array( 'Power Supplies: 0 All PA-9500 Series firewalls | 1 PAN-PWR-1200W-AC-A | 1 PAN-PWR-1200W-DC-A | 0 Up to two load sharing AC or DC power supplies.', 'Power Consumption: 0 PA-9530 | 1 Maximum—1066 W | 0 Measured at 25 C.' ),
        array( 'Component', 'Quantity', 'Idle (Watts)' ), array( array( 'Fan Assembly', '15', '1,095W' ) ), 'AC / DC',
        'Power Consumption: 0 PA-9510 and PA-9520 | 1 Maximum—770W | 1 Average | 2 48 VDC input — 400 W | 0 Measured at 25 C.', '' ),
    'hardware: the specifications - lines of a cell with their depth, the lines of the model only, a table with more columns, AC / DC by the electrical specifications' );

// one drawing per model of a shared table (back-panel-9820 / back-panel-9850): not widened to the group of the table
$two = PanwDataHardware::assign( array( 'name' => 'PA-9800 Series', 'models' => array( 'PA-9820', 'PA-9850' ),
    'front' => array( array( 'url' => 'https://x/a/front-panel-9820.png', 'label' => 'Front Panel', 'models' => array() ) ),
    'back' => array( array( 'url' => 'https://x/a/back-panel-9820.png', 'label' => 'Back Panel', 'models' => array() ), array( 'url' => 'https://x/a/back-panel-9850.png', 'label' => 'Back Panel', 'models' => array() ) ),
    'parts' => array( array( 'panel' => 'front', 'models' => array( 'PA-9820', 'PA-9850' ), 'page' => 'p1', 'entries' => array() ), array( 'panel' => 'back', 'models' => array( 'PA-9820', 'PA-9850' ), 'page' => 'p2', 'entries' => array() ) ) ) );
eq( array( array_map( function( $p ) { return implode( ' ', $p['models'] ); }, $two['front'] ), array_map( function( $p ) { return implode( ' ', $p['models'] ); }, $two['back'] ) ),
    array( array( 'PA-9820 PA-9850' ), array( 'PA-9820', 'PA-9850' ) ), 'hardware: a drawing named after one model stays with it when another drawing of the panel is named after the other model of the table' );

// a product picture on black: white, cut to the device (needs the GD extension - without it nothing changes)
if( function_exists( 'imagecreatetruecolor' ) )
{
    $im = imagecreatetruecolor( 200, 100 );
    imagefilledrectangle( $im, 0, 0, 199, 99, imagecolorallocate( $im, 12, 12, 12 ) );
    imagefilledrectangle( $im, 80, 40, 119, 59, imagecolorallocate( $im, 30, 110, 190 ) );
    imagefilledrectangle( $im, 90, 45, 99, 49, imagecolorallocate( $im, 0, 0, 0 ) );
    imagepng( $im, $tmp . '/black.png' );
    $share = PanwDataHardware::whiten( $tmp . '/black.png' );
    $im = imagecreatefrompng( $tmp . '/black.png' );
    eq( array( $share > 0.9, imagesx( $im ), imagesy( $im ), imagecolorat( $im, 0, 0 ) & 0xFFFFFF, imagecolorat( $im, 3, 3 ) & 0xFFFFFF, imagecolorat( $im, 13, 8 ) & 0xFFFFFF, PanwDataHardware::whiten( $tmp . '/black.png' ) ),
        array( TRUE, 44, 24, 0xFFFFFF, 0x1E6EBE, 0x000000, 0.0 ), 'hardware: a picture on black - the background white, cut to the device with a margin, black inside the device stays; a second run changes nothing' );
}
eq( PanwDataHardware::whiten( $tmp . '/no-such-file.png' ), null, 'hardware: whiten - no file' );

// the cards of a chassis: the pages of the chapter of the cards - a card is a view of its own with its drawing and components
$c3260 = PanwData::table( $root9, 'hardware', array( 'q' => 'PA-3260' ) )['rows'][0];
eq( array( $c3260['cards'], array_values( array_map( function( $c ) { return $c['item'] . ' ' . $c['name'] . ' | ' . $c['category'] . ' | ' . $c['summary']; }, array_filter( $c3260['parts'], function( $c ) { return $c['panel'] === 'card:pa-3200-xpc-a'; } ) ) ),
        $c3260['names']['pa-3200-series-card-1.png'] ?? null, PanwData::table( $root9, 'hardware', array( 'q' => 'PA-3220' ) )['rows'][0]['cards'] ),
    array( array( array( 'id' => 'card:pa-3200-xpc-a', 'label' => 'XPC-A', 'title' => 'PA-3200 XPC-A', 'files' => array( 'pa-3200-series-card-1.png' ) ) ),
        array( '1 QSFP28 ports 1 and 2 | Data port | 2x QSFP28 40G/100G', '2 Ejector lever | Other | ' ), 'pa-3200-xpc-a-card', array() ),
    'hardware: the cards of a chassis - drawing and components per card (one key for the page of the card and its component descriptions; no LED page, no overview), only for the models the pages name' );
eq( array( PanwDataHardware::cardOf( 'https://x/hardware/pa-7000-hardware-reference/pa-7000-series-firewall-module-and-interface-card-information/pa-7000-series-firewall-network-processing-cards/pa-7000-100g-npc-a.html' ),
        PanwDataHardware::cardOf( 'https://x/hardware/pa-7000-hardware-reference/pa-7000-series-firewall-module-and-interface-card-information/x/interpret-the-pa-7000-100g-npc-leds.html' ),
        PanwDataHardware::cardOf( 'https://x/hardware/pa-7000-hardware-reference/pa-7000-overview/pa-7050-front-panel-ac.html' ),
        PanwDataHardware::cardLabel( 'PA-5400 MPC-A' ), PanwDataHardware::cardLabel( 'PA-7000 Series Firewall 100G NPC' ), PanwDataHardware::cardLabel( 'PA-7500-NPC-A Component Descriptions' ), PanwDataHardware::cardLabel( 'Switch Management Card' ) ),
    array( 'card:pa-7000-100g-npc-a', null, null, 'MPC-A', '100G NPC', 'NPC-A', 'Switch Management Card' ), 'hardware: the pages of cards by their address, the short name of a card' );
eq( array( PanwDataHardware::cardOf( 'https://x/hardware/pa-7500-hardware-reference/pa-7500-series-firewall-overview/pa-7500-series-module-and-interface-card-descriptions/pa-7500-series-firewall-network-processing-card-npc' ),
        PanwDataHardware::cardOf( 'https://x/hardware/pa-7500-hardware-reference/pa-7500-series-firewall-overview/pa-7500-series-module-and-interface-card-descriptions.html' ),
        PanwDataHardware::cardOf( 'https://x/hardware/pa-7500-hardware-reference/pa-7500-series-firewall-overview/pa-7500-series-firewall-front-and-back-panel-descriptions/pa-7500-series-front-panel' ),
        PanwDataHardware::cardLabel( 'PA-7500 Series Firewall Network Processing Card (NPC)' ), PanwDataHardware::cardLabel( 'PA-7500 Series Firewall Switch Fabric Card (SFC)' ) ),
    array( 'card:pa-7500-series-firewall-network-processing-card-npc', null, null, 'NPC', 'SFC' ), 'hardware: the chapter of the cards named "… Card Descriptions" (PA-7500), the short name in brackets' );
eq( array_map( function( $e ) { return $e['item']; }, PanwDataPorts::renumbered( array( array( 'item' => '1' ), array( 'item' => '2' ), array( 'item' => '2' ), array( 'item' => '4' ) ) ) ), array( '1', '2', '3', '4' ),
    'hardware: a number written twice in a table of components gets the missing one after it' );
eq( array_map( function( $e ) { return $e['item']; }, PanwDataPorts::renumbered( array( array( 'item' => '1' ), array( 'item' => '2' ), array( 'item' => '2' ), array( 'item' => '3' ), array( 'item' => '5, 6' ) ) ) ), array( '1', '2', '2', '3', '5, 6' ),
    'hardware: … only when that number is free' );

// what no page gives: the files of lib/resources/panw-hardware (here: a folder of the test) - markers of a drawing, texts of
// our own, notes, the review date; read with every request; and the check of the data (missing)
$ov = $tmp . '/overrides';
mkdir( $ov . '/drawings', 0700, TRUE );
mkdir( $ov . '/models', 0700, TRUE );
file_put_contents( $ov . '/drawings/front-panel-3260.json', json_encode( array( 'pins' => array( array( 'n' => 1, 'x' => 20.5, 'y' => 70, 'items' => array( '1', '2' ) ),
    array( 'n' => 3, 'x' => 60, 'y' => 70 ), array( 'n' => 5, 'x' => 80.1234567, 'y' => 70 ), array( 'n' => 9, 'x' => 140, 'y' => 5 ) ) ) ) );
file_put_contents( $ov . '/models/pa-3220.json', json_encode( array( 'reviewed' => '2026-12-19', 'notes' => array( 'A note.', 7 ),
    'parts' => array( 'front:5' => array( 'text' => 'Our own sentence.' ), 'back:2' => array( 'hide' => TRUE ) ) ) ) );
file_put_contents( $ov . '/models/pa-3250.json', '{ no json' );
PanwDataHardware::$overridesDir = $ov;
$o3220 = PanwData::table( $root9, 'hardware', array( 'q' => 'PA-3220' ) )['rows'][0];
eq( array( array_map( function( $x ) { return $x['n'] . '@' . $x['x'] . ',' . $x['y'] . '>' . implode( '+', $x['items'] ) . ' ' . $x['file']; }, $o3220['pins']['front'] ?? array() ), $o3220['reviewed'], $o3220['notes'],
        array_column( array_filter( $o3220['parts'], function( $c ) { return $c['panel'] === 'back' || $c['item'] === '5'; } ), 'text', 'name' ), $o3220['missing'] ),
    array( array( '1@20.5,70>1+2 pa-3200-series-front-1.png', '5@80.123,70>5 pa-3200-series-front-1.png' ), '2026-12-19', array( 'A note.' ),
        array( 'HA1-A and HA1-B ports' => 'Our own sentence.', 'System drive' => 'One 240GB solid-state drive (SSD) for the system files and logs.', 'Power supply inputs' => 'Two power supplies (AC or DC). The second one is for redundancy.' ),
        array( 'drawings/front-panel-3260.json: a marker needs n, x and y (0-100)' ) ),
    'hardware: overrides - the markers of a drawing (only of components the model has: no QSFP+ on a PA-3220; a position outside 0-100 is reported), a text of our own, a hidden component, notes, the review date' );
eq( array( PanwData::table( $root9, 'hardware', array( 'q' => 'PA-3250' ) )['rows'][0]['missing'], PanwData::table( $root9, 'hardware', array( 'q' => 'PA-3000' ) )['rows'][0]['missing'], PanwData::table( $root9, 'hardware', array( 'q' => 'M-200' ) )['rows'][0]['missing'],
        PanwDataHardware::override( '../../etc/passwd' ), PanwDataHardware::modelKey( 'PA-1510-POE' ) ),
    array( array( 'models/pa-3250.json is no JSON object', 'drawings/front-panel-3260.json: a marker needs n, x and y (0-100)' ),
        array( 'no front panel drawing', 'no components (no panel table in the hardware reference, or a table of another form)' ), array(), null, 'pa-1510-poe' ),
    'hardware: the check of the data - a broken file, a firewall without drawing / components; an appliance is not checked; only files of the folder' );
// a marker file is named after the picture of the vendor (the same in every installation), not after the file of the cache
eq( $o3220['names'], array( 'pa-3200-series-front-1.png' => 'front-panel-3260', 'pa-3200-series-back-1.png' => 'back-panel-3200' ), 'hardware: the names of the drawings at the vendor' );
// a panel that is the one of another model: its drawings and components
unlink( $ov . '/models/pa-3250.json' );
file_put_contents( $ov . '/models/pa-3410.json', json_encode( array( 'like' => array( 'back' => 'PA-3220' ) ) ) );
// (the rows are kept per folder within one process)
PanwDataHardware::$overridesDir = $ov . '/.';
$l3410 = PanwData::table( $root9, 'hardware', array( 'q' => 'PA-3410' ) )['rows'][0];
eq( array( $l3410['back'], $l3410['shared_back'], array_column( array_filter( $l3410['parts'], function( $c ) { return $c['panel'] === 'back'; } ), 'name' ), $l3410['names']['pa-3200-series-back-1.png'] ?? null ),
    array( array( 'pa-3200-series-back-1.png' ), array( 'PA-3220', 'PA-3250', 'PA-3260', 'PA-3410' ), array( 'System drive', 'Exhaust fan tray', 'Power supply inputs' ), 'back-panel-3200' ),
    'hardware: "like" - the back panel of another model (drawing, shared, the components of the reference, the name of the drawing)' );
// a marker with a name of its own: a component the reference has no row for (its number is ours); the specifications of the model
file_put_contents( $ov . '/drawings/front-panel-3260.json', json_encode( array( 'pins' => array( array( 'n' => 1, 'x' => 20, 'y' => 70 ), array( 'n' => 40, 'x' => 50, 'y' => 50, 'name' => 'Ejector levers', 'summary' => 'two' ),
    array( 'n' => 5, 'x' => 50, 'y' => 50, 'name' => 'not taken: the table has a 5' ) ) ) ) );
PanwDataHardware::$overridesDir = $ov . '/./.';
$n3260 = PanwData::table( $root9, 'hardware', array( 'q' => 'PA-3260' ) )['rows'][0];
eq( array( array_values( array_filter( $n3260['parts'], function( $c ) { return $c['item'] === '40'; } ) ), array_map( function( $x ) { return $x['n'] . '>' . implode( '+', $x['items'] ); }, $n3260['pins']['front'] ),
        count( array_filter( $n3260['parts'], function( $c ) { return $c['panel'] === 'front' && $c['item'] === '5'; } ) ) ),
    array( array( array( 'panel' => 'front', 'item' => '40', 'name' => 'Ejector levers', 'category' => 'Other', 'summary' => 'two', 'text' => '', 'own' => TRUE ) ), array( '1>1', '40>40', '5>5' ), 1 ),
    'hardware: a marker with a name is a component of our own (a drawing without a table); a number of the table stays the row of the table' );
eq( array( $n3260['power'], array_map( function( $i ) { return $i['name'] . ': ' . implode( ' | ', array_column( $i['lines'], 't' ) ); }, $n3260['specs'][0]['items'] ), $n3260['specs'][0]['kind'], basename( $n3260['specs'][0]['page'] ) ),
    array( 'AC / DC', array( 'Input voltage: AC power supplies—100 to 240VAC | DC power supplies—-48 to -60VDC', 'Power consumption: PA-3260 | Maximum—240W' ), 'electrical', 'electrical-specs-pa-3200-series.html' ),
    'hardware: the specifications of the reference per model (read with the update), AC / DC' );
mkdir( $tmp . '/no-overrides' );
PanwDataHardware::$overridesDir = $tmp . '/no-overrides';
eq( PanwData::table( $root9, 'hardware', array( 'q' => 'PA-3220' ) )['rows'][0]['pins'], array(), 'hardware: without a file no markers' );
// the files pan-os-php ships: every one a JSON object with markers n / x / y in 0-100 (a drawing may show a number twice)
PanwDataHardware::$overridesDir = null;
$bad = array();
$shipped = (array)glob( __DIR__ . '/../lib/resources/panw-hardware/drawings/*.json' );
foreach( $shipped as $file )
{
    $j = json_decode( (string)file_get_contents( $file ), TRUE );
    $ns = array();
    foreach( (array)( $j['pins'] ?? array( 'x' ) ) as $pin )
    {
        if( !is_array( $pin ) || !isset( $pin['n'], $pin['x'], $pin['y'] ) || $pin['x'] < 0 || $pin['x'] > 100 || $pin['y'] < 0 || $pin['y'] > 100 )
            $bad[basename( $file )] = TRUE;
        $ns[$pin['n'] ?? ''] = TRUE;
    }
    if( !preg_match( '/^[a-z0-9][a-z0-9._-]*\\.json$/', basename( $file ) ) || count( $ns ) === 0 )
        $bad[basename( $file )] = TRUE;
}
eq( array( count( $shipped ) >= 71, array_keys( $bad ) ), array( TRUE, array() ), 'hardware: the marker files of pan-os-php are well formed' );
list( $rc, $out ) = $cli( 'source=hardware dir=' . escapeshellarg( $root9 ) . ' search=PA-3260' );
eq( array( $rc, (bool)preg_match( "/Data ports:\\n\\s+ethernet1\\/1-1\\/4: 4x RJ-45/", $out ) ), array( 0, TRUE ), 'hardware, cli: the data ports below the row' );
eq( array( PanwData::image( $root9, 'hardware', 'pa-3200-series-picture.gif' )[1] ?? null, PanwData::image( $root9, 'hardware', 'hardware.json' ), PanwData::image( $root9, 'hardware', '../meta.json' ),
    PanwData::image( $root9, 'hardware', 'none.png' ) ), array( 'image/gif', null, null, null ), 'hardware: image() - pictures only, of the cache only' );
// second update: the pictures of the cache are not asked again; full: again
$asked = array();
PanwData::update( $root9, 'hardware', $fetch9 );
eq( count( array_filter( $asked, function( $u ) { return preg_match( '/\.(png|gif)$/', $u ); } ) ), 2, 'hardware: second update - only the pictures that failed (svg, m-200.png) are asked again' );
$asked = array();
PanwData::update( $root9, 'hardware', $fetch9, array( 'full' => TRUE ) );
eq( count( array_filter( $asked, function( $u ) { return preg_match( '/\.(png|gif|svg)$/', $u ); } ) ), 10, 'hardware: full - every picture again' );
// an update that cannot read the pages of one family (time-out): what the last update had of it stays
$metaF = PanwData::update( $root9, 'hardware', function( string $url ) use ( $fetch9 ) {
    if( strpos( $url, 'front-panel-3200-series' ) !== FALSE )
        throw new RuntimeException( $url . ': Operation timed out' );
    return $fetch9( $url );
} );
$kept = PanwData::table( $root9, 'hardware', array( 'family' => 'PA-3200 Series' ) )['rows'];
eq( array( array_column( $kept, 'model' ), $kept[0]['front'], $kept[0]['back'], count( $kept[0]['parts'] ), is_file( $root9 . '/hardware/data/pa-3200-series-front-1.png' ),
        count( array_filter( (array)$metaF['warnings'], function( $w ) { return (bool)preg_match( '/^PA-3200 Series: .*Operation timed out - models, drawings and components of the last update kept$/', $w ); } ) ) ),
    array( array( 'PA-3220', 'PA-3250', 'PA-3260' ), array( 'pa-3200-series-front-1.png' ), array( 'pa-3200-series-back-1.png' ), 7, TRUE, 1 ),
    'hardware: the pages of a family cannot be read - its models, drawings and components of the last update stay, the update says so' );
// a picture that is gone: removed from the cache
$fp = $hw . '/docs.paloaltonetworks.com' . $B . 'pa-3400-hardware-reference/pa-3400-series-overview/front-panel-3400-series.html';
file_put_contents( $fp, str_replace( '<figure class="fig"><img data-src="/content/dam/techdocs/en_US/dita/_graphics/uv/hardware/pa-3400/PA-3430-3440-front.png" class="image lazy"></figure>', '', (string)file_get_contents( $fp ) ) );
PanwData::update( $root9, 'hardware', $fetch9 );
eq( is_file( $root9 . '/hardware/data/pa-3400-series-front-2.png' ), FALSE, 'hardware: a picture not used any more is removed' );
eq( array_map( function( $r ) { return $r['model'] . ':' . implode( ',', $r['front'] ) . ( $r['front_exact'] ? '' : ' (no own picture)' ); }, PanwData::table( $root9, 'hardware', array( 'family' => 'PA-3400 Series' ) )['rows'] ),
    array( 'PA-3410:pa-3400-series-front-1.png', 'PA-3420:pa-3400-series-front-1.png', 'PA-3430: (no own picture)', 'PA-3440: (no own picture)' ),
    'hardware: a model without a picture of its own gets no picture of other models (PA-3430: not the one of PA-3410 / PA-3420)' );
// pack / unpack with pictures; a zip with a picture that is none: refused
PanwData::pack( $root9, 'hardware', $tmp . '/hw.zip' );
$m2 = PanwData::unpack( $tmp . '/hw.zip', $tmp . '/cache10', 'hardware' );
eq( array( $m2['origin'], is_file( $tmp . '/cache10/hardware/data/pa-3200-series-picture.gif' ) ), array( 'upload', TRUE ), 'hardware: pack / unpack with the pictures' );
$z = new ZipArchive();
$z->open( $tmp . '/hw.zip' );
$z->addFromString( 'hardware/data/evil.png', '<script>alert(1)</script>' );
$z->close();
$err = null;
try { PanwData::unpack( $tmp . '/hw.zip', $tmp . '/cache11', 'hardware' ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( array( strpos( (string)$err, 'data/evil.png is no png picture' ) !== FALSE, is_dir( $tmp . '/cache11/hardware' ) ), array( TRUE, FALSE ), 'hardware: unpack refuses a picture that is none' );
$z->open( $tmp . '/hw.zip' );
$z->deleteName( 'hardware/data/evil.png' );
$z->addFromString( 'hardware/data/x.svg', '<svg/>' );
$z->close();
$err = null;
try { PanwData::unpack( $tmp . '/hw.zip', $tmp . '/cache11', 'hardware' ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( strpos( (string)$err, 'is not one of source hardware' ) !== FALSE, TRUE, 'hardware: unpack refuses an SVG' );

// end of life: hardware (the table), software (the summary), announcements
$meta = PanwData::update( $tmp . '/cache12', 'eol-hardware', $fx );
$t = PanwData::table( $tmp . '/cache12', 'eol-hardware', array(), 0, 100 );
eq( array( $meta['rows'], array_map( function( $r ) { return implode( ',', $r['models'] ) . ':' . $r['state']; }, $t['rows'] ) ),
    array( 6, array( 'PA-3220,PA-3250,PA-3260:end of sale', 'PA-5450:announced', 'PA-2020,PA-2050:end of life', 'M-200,M-600:end of sale', 'ION 1200,ION 1200-S:end of sale', ':end of life' ) ),
    'eol-hardware: the models of the products (parts and series names are none), the state' );
eq( array( $t['rows'][1]['products'], $t['rows'][0]['links'] ), array( 'PA-5450 Series, PAN-PA-5450-AC-SYS, PAN-PA-5400-DPC-A, PAN-PWR-2200W-AC', array( array( 'text' => 'PA-3200 Series Datasheet', 'url' => $W . '/resources/datasheets/pa-3200-series' ) ) ),
    'eol-hardware: products, links (https only)' );
eq( PanwData::table( $tmp . '/cache12', 'eol-hardware', array( 'q' => 'PA-2050' ) )['total'], 1, 'eol-hardware: search for a model' );
$put( PanwDataEolSoftware::URL, '<html><body><h1>End-of-Life Summary</h1><table><tbody><tr><td><table><tbody>'
    . '<tr><td>&nbsp;</td></tr><tr><td colspan="3"><b>PAN-OS &amp; Panorama</b></td></tr>'
    . '<tr><th>Version</th><th>Release Date</th><th colspan="2">End-of-Life Date</th></tr><tr><td></td><td></td><td>Standard Support</td><td>Extended Support+</td></tr>'
    . '<tr><td>12.1</td><td>August 28, 2025</td><td>August 28, 2098</td><td>August 28, 2099</td></tr>'
    . '<tr><td>11.2</td><td>May 2, 2024</td><td>May 2, 2025</td><td>August 31, 2099</td></tr>'
    . '<tr><td>10.0</td><td>July 16, 2020</td><td>July 16, 2022</td></tr></tbody></table></td></tr></tbody></table>'
    . '<p><b>Panorama Plugins</b></p><table><tr><th>AWS Version</th><th>Release Date</th><th>End-of-Life Date</th></tr><tr><td>5.4.3</td><td>March 12, 2026</td><td>Latest</td></tr></table>'
    . '<table><tr><th>Azure Version</th><th>Release Date</th><th>End-of-Life Date</th></tr><tr><td>5.2.3</td><td>January 21, 2026</td><td>Latest</td></tr></table>'
    . '<p><b>Prisma Access Panorama Cloud Services Plugins</b></p><table><tr><td>Versions</td><td>End-of-Life Date(18 months from Launch Date)</td><td>Launch Date</td></tr>'
    . '<tr><td>6.2.0 (incl.hotfixes)</td><td>December 31, 2097</td><td>June 2026</td></tr></table>'
    . '<table><tr><td><b>GlobalProtect</b>™</td></tr><tr><td>GlobalProtect App version</td><td>Release Date</td><td>End-of-Engineering Date</td><td>End-of-Life Date</td></tr>'
    . '<tr><td>6.3</td><td>06/13/2024</td><td>06/30/2028</td><td>06/30/2028</td></tr></table>'
    . '<table><tr><td><b>VM-Series Models</b></td></tr><tr><td>End-of-Sale Product</td><td>End-of-Sale Date</td><td>End-of-Life Date</td><td>Resources</td><td>Last Supported OS</td></tr>'
    . '<tr><td>VM-Series Models (VM-50, VM-100, VM-300, VM-1000-HV)</td><td>July 31, 2021</td><td>July 31, 2024</td><td>Use Software NGFW Credits instead.</td><td>TBD</td></tr></table>'
    . '</body></html>' );
$meta = PanwData::update( $tmp . '/cache12', 'eol-software', $fx );
$t = PanwData::table( $tmp . '/cache12', 'eol-software', array(), 0, 100 );
eq( array_map( function( $r ) { return $r['product'] . '|' . $r['version'] . '|' . $r['released'] . '|' . $r['end_of_life'] . '|' . $r['extended'] . '|' . $r['state']; }, $t['rows'] ),
    array( 'PAN-OS & Panorama|12.1|2025-08-28|2098-08-28|2099-08-28|supported', 'PAN-OS & Panorama|11.2|2024-05-02|2025-05-02|2099-08-31|extended support',
        'PAN-OS & Panorama|10.0|2020-07-16|2022-07-16||end of life', 'Panorama Plugins - AWS|5.4.3|2026-03-12|Latest||supported', 'Panorama Plugins - Azure|5.2.3|2026-01-21|Latest||supported',
        'Prisma Access Panorama Cloud Services Plugins|6.2.0 (incl.hotfixes)|June 2026|2097-12-31||supported', 'GlobalProtect|6.3|2024-06-13|2028-06-30||supported',
        'VM-Series Models|VM-Series Models (VM-50, VM-100, VM-300, VM-1000-HV)||2024-07-31||end of life' ),
    'eol-software: products (one-cell row, bold text before, sub tables), standard / extended support, launch date, state' );
eq( $t['rows'][6]['notes'], 'end-of-engineering date: 06/30/2028', 'eol-software: further columns as notes' );
eq( array( PanwData::table( $tmp . '/cache12', 'eol-software', array( 'product' => 'Panorama Plugins' ) )['total'], PanwData::table( $tmp . '/cache12', 'eol-software', array( 'product' => 'PAN-OS & Panorama', 'version' => '11.2' ) )['total'],
    $t['facets']['product'] ), array( 2, 1, array( 'PAN-OS & Panorama', 'Panorama Plugins - AWS', 'Panorama Plugins - Azure', 'Prisma Access Panorama Cloud Services Plugins', 'GlobalProtect', 'VM-Series Models' ) ),
    'eol-software: product filter (also its parts), version, products as facets' );
$put( $W . '/test/eol-announcements', '<html><body><div class="mainParsys parsys"><div class="title"><h1>End-of-Life Announcements</h1></div>'
    . '<div class="text baseComponent parbase section"><p>&nbsp;</p><p><b>End of Life for Example Product</b></p><p>Effective <b>March 2, 2098</b> Palo Alto Networks announces the End-of-Life of the example product. '
    . 'Support continues through <b>March 1, 2099</b>. See <a href="/services/support/end-of-life-announcements/end-of-life-policy">the policy</a>.</p><hr></div>'
    . '<div class="text baseComponent parbase section"><p>Palo Alto Networks is announcing the End-of-Sale of an example program. More text follows here.</p><p><b>Key Dates</b></p><ul><li>End-of-Sale: April 1, 2097</li></ul></div>'
    . '<div class="text baseComponent parbase section"><p>&nbsp;</p></div></div></body></html>' );
// (the address of the page is a folder of the other pages here: start=)
$meta = PanwData::update( $tmp . '/cache12', 'eol-announcements', $fx, array( 'start' => array( $W . '/test/eol-announcements' ) ) );
$t = PanwData::table( $tmp . '/cache12', 'eol-announcements' );
eq( array_map( function( $r ) { return $r['effective'] . '|' . $r['title'] . '|' . implode( ',', $r['dates'] ) . '|' . count( $r['links'] ); }, $t['rows'] ),
    array( '2098-03-02|End of Life for Example Product|2098-03-02,2099-03-01|1', '2097-04-01|Palo Alto Networks is announcing the End-of-Sale of an example program.|2097-04-01|0' ),
    'eol-announcements: title (bold first paragraph, else the first sentence), effective date, dates, newest first' );
// PA-VM: the tables of the two documentation pages, the end of the fixed models from the summary
$put( PanwDataVmSeries::MODELS, '<html><body><table><tr><th>Model</th><th>Max Sessions</th><th>Security Rules</th></tr>'
    . '<tr><td>VM-50</td><td>50,000</td><td>250</td></tr><tr><td>VM-300</td><td>250,000</td><td>1,500</td></tr><tr><td>VM-1000-HV</td><td>250,000</td><td>1,500</td></tr><tr><td>Note</td><td>x</td></tr></table></body></html>' );
$put( PanwDataVmSeries::REQUIREMENTS, '<html><body><table><tr><th>VM-Series Model</th><th>Supported Hypervisors</th><th>Supported vCPUs</th><th>Minimum Memory</th><th>Minimum Memory with GTP Enabled</th><th>Minimum Hard Drive</th></tr>'
    . '<tr><td>VM-50</td><td>ESXi, KVM</td><td>2</td><td>5.5GB</td><td>6GB</td><td>32GB</td></tr><tr><td>VM-300</td><td>AWS, Azure<br>KVM</td><td>2, 4</td><td>9GB</td><td>10GB</td><td>60GB</td></tr>'
    . '<tr><td>VM-700</td><td>ESXi</td><td>8, 16</td><td>56GB</td><td>56GB</td><td>60GB</td></tr></table></body></html>' );
$meta = PanwData::update( $tmp . '/cache12', 'vm-series', $fx );
$t = PanwData::table( $tmp . '/cache12', 'vm-series' );
eq( array_map( function( $r ) { return implode( '|', array( $r['model'], $r['vcpu'], $r['memory'], $r['disk'], $r['sessions'], $r['hypervisors'], $r['state'], $r['end_of_sale'], $r['end_of_life'] ) ); }, $t['rows'] ),
    array( 'VM-50|2|5.5GB|32GB|50,000|ESXi, KVM|end of life|2021-07-31|2024-07-31', 'VM-300|2, 4|9GB|60GB|250,000|AWS, Azure, KVM|end of life|2021-07-31|2024-07-31',
        'VM-700|8, 16|56GB|60GB||ESXi|current||', 'VM-1000-HV||||250,000||end of life|2021-07-31|2024-07-31' ),
    'vm-series: models of both pages, end of the fixed models named in the summary' );
eq( array( $t['rows'][0]['details'], count( $t['rows'][0]['links'] ), count( $t['rows'][2]['links'] ) ), array( 'Security Rules: 250; Minimum Memory with GTP Enabled: 6GB', 2, 1 ), 'vm-series: details, documents' );
// the sources of a group
eq( array_map( function( $s ) { return $s->group() . '/' . $s->label(); }, array_values( array_filter( PanwData::sources(), function( $s ) { return $s->group() !== $s->title(); } ) ) ),
    array( 'PAN-OS release notes/Known & addressed issues', 'PAN-OS release notes/New features & changed defaults', 'Threat Vault/Website (sign-in)', 'Support portal (sign-in)/My accounts', 'Support portal (sign-in)/Assets', 'Support portal (sign-in)/Members', 'Support portal (sign-in)/Devices', 'Support portal (sign-in)/Updates', 'Hardware/Firewalls & appliances', 'Hardware/PA-VM (VM-Series)', 'End of life/Policy', 'End of life/Announcements', 'End of life/Hardware', 'End of life/Software', 'Hardware/Compare', 'Credits estimators/Software NGFW', 'Credits estimators/Training' ),
    'groups of the tab: PAN-OS release notes, Hardware, End of life' );
// command line: links / lists as text
list( $rc, $out ) = $cli( 'source=hardware dir=' . escapeshellarg( $root9 ) . ' family=' . escapeshellarg( 'PA-3200 Series' ) );
eq( array( $rc, strpos( $out, 'Model: PA-3220 | State: end of sale' ) !== FALSE, strpos( $out, 'Documents: Hardware reference <https://docs.paloaltonetworks.com/' ) !== FALSE ), array( 0, TRUE, TRUE ), 'cli: hardware rows (lists as text)' );

// end of life: the policy (sections of the page)
$put( PanwDataEolPolicy::URL, '<html><body><div class="mainParsys parsys"><div class="title baseComponent"><h1>Palo Alto Networks End-of-Life Policy</h1></div>'
    . '<div class="text baseComponent parbase section"><p>For various reasons, products reach their End-of-Life. <br> </p></div>'
    . '<div class="text baseComponent parbase section"><hr> <p><b>Hardware Products</b></p><p>For hardware products, the following End-of-Life policy applies:</p>'
    . '<ul><li>6 months notice prior to a product\'s End-of-Sale.</li><li>Technical assistance for 5 years following the End-of-Sale date.</li></ul></div>'
    . '<div class="text baseComponent parbase section"><p>More about hardware, see <a href="/services/support/end-of-life-announcements/end-of-sale">End-of-Sale announcement</a>.</p></div>'
    . '<div class="text baseComponent parbase section"><p><b>For GlobalProtect App products releases, the following End-of-Life and End of Engineering policy applies:</b></p>'
    . '<ul><li><p>For mobile apps: only the most current version.</p></li></ul></div>'
    . '<div class="text baseComponent parbase section"><hr> <br> <br></div></div></body></html>' );
$meta = PanwData::update( $tmp . '/cache12', 'eol-policy', $fx );
$t = PanwData::table( $tmp . '/cache12', 'eol-policy' );
eq( array_map( function( $r ) { return $r['section'] . ' | ' . $r['policy'] . ' | ' . count( $r['links'] ); }, $t['rows'] ),
    array( 'Introduction | For various reasons, products reach their End-of-Life. | 0',
        "Hardware Products | For hardware products, the following End-of-Life policy applies:\n• 6 months notice prior to a product's End-of-Sale.\n• Technical assistance for 5 years following the End-of-Sale date.\nMore about hardware, see End-of-Sale announcement. | 1",
        'For GlobalProtect App products releases, the following End-of-Life and End of Engineering policy applies | • For mobile apps: only the most current version. | 0' ),
    'eol-policy: sections (bold title, list items, a block without title belongs to the section before)' );
eq( array( PanwData::table( $tmp . '/cache12', 'eol-policy', array( 'q' => '5 years' ) )['total'], $t['rows'][1]['links'][0]['url'] ),
    array( 1, 'https://www.paloaltonetworks.com/services/support/end-of-life-announcements/end-of-sale' ), 'eol-policy: search, links' );

// ---- 10. compare firewalls (synthetic pages in the markup of the product comparison of www.paloaltonetworks.com)
PanwData::source( 'product-comparison' );
$cmpPage = '<html><body><script type="text/javascript"> var currentLanguage = \'en_US\'; var featureMap = {"1-0-2-1_dfi": {"name": "Product Series", "group": "Product"}, '
    . '"1-0-3-1_dfi": {"name": "FACETProduct Series", "group": "Product"}, "5-0-6-1_dfi": {"name": "App-ID firewall throughput (Appmix)", "group": "Performance"}, '
    . '"18-0-20-1_dfi": {"name": "Security rulebase", "group": "Policies", "details": "Refer to the KB {article} \"x\""}, "47-0-48-1_dfi": {"name": "Custom App-ID sig-tures", "group": "App-ID"}, '
    . '"83-0-90-1_dfi": {"name": "Traffic - 10/100/1000", "group": "Interfaces"}}; var groupMap = {"Product": {"name": "Product"}, "Performance": {"name": "Performance", "details": "1. measured with AppMix"}}; </script></body></html>';
$put( PanwDataProductComparison::PAGE, $cmpPage );
$doc = function( string $name, string $series, array $v, string $img = '' ) {
    return array( 'product_name' => $name, 'title' => $name, 'product_id' => strtolower( $name ), 'url' => '/content/pan/en_US/resources/datasheets/' . strtolower( $name ) . '.html',
        'large-image-url' => $img, '1-0-2-1_dfi' => $series, '1-0-3-1_dfi' => $series, '5-0-6-1_dfi' => $v[0], '18-0-20-1_dfi' => $v[1], '47-0-48-1_dfi' => '6,000', '83-0-90-1_dfi' => $v[2],
        '99-0-99-1_dfi' => 'not in the map', 'position' => 1 );
};
$docs = array( $doc( 'PA-3440', 'PA-3500/3400/3200', array( '35.0 Gbps', '30,000', '-' ), '/content/dam/pan/en_US/images/products/pa-3440.png.transform/productThumbLarge/image.png' ),
    $doc( 'PA-3430', 'PA-3500/3400/3200', array( '29.0 Gbps', '30,000', '-' ) ), $doc( 'PA-3220', 'PA-3500/3400/3200', array( '4.2 Gbps', '10,000', '12' ) ),
    $doc( 'PA-7500 MPC', 'PA-7500/7000', array( '-', '-', '-' ) ) );
for( $i = 0; $i < 68; $i++ )
    $docs[] = $doc( 'PA-X' . $i, 'Filler', array( '1', '1', '1' ) );
$solr = function( array $page, int $total ) {
    return "var sliderData = {\n  \"responseHeader\":{\"status\":0},\n  \"response\":{\"numFound\":" . $total . ",\"start\":0,\"docs\":" . json_encode( $page ) . "\n  }}\n";
};
$put( PanwDataProductComparison::SOLR . '&rows=70&start=0', $solr( array_slice( $docs, 0, 70 ), count( $docs ) ) );
$put( PanwDataProductComparison::SOLR . '&rows=70&start=70', $solr( array_slice( $docs, 70 ), count( $docs ) ) );
$put( 'https://www.paloaltonetworks.com/content/dam/pan/en_US/images/products/pa-3440.png.transform/productThumbLarge/image.png', $png );
file_put_contents( $tmp . '/archive.json', json_encode( array(
    'PA-3220' => array( 'product_name' => 'PA-3220', 'App-ID firewall throughput' => '4.4 Gbps' ),
    'VM-Series (4 vCPU, 9 GB)' => array( 'product_name' => 'VM-Series (4 vCPU, 9 GB)', 'App-ID firewall throughput' => '6 Gbps', 'Security rules' => '10,000',
        'Custom App-ID signatures' => '6,000', 'Max route maps per virtual router' => '50', '---' => 'NA', 'A' => '31' ),
    'PA-200' => array( 'product_name' => 'PA-200', 'Security rules' => '250' ) ) ) );
$c13 = $tmp . '/cache13';
$asked = array();
$meta = PanwData::update( $c13, 'product-comparison', $fetch9 = function( string $url ) use ( $fx, &$asked ) { $asked[] = $url; return $fx( $url ); }, array( 'archive' => $tmp . '/archive.json', 'panw-archive' => $tmp . '/no-panw-archive.json' ) );
eq( array( $meta['rows'], $meta['pictures'], count( array_filter( $asked, function( $u ) { return strpos( $u, 'solr/proxy' ) !== FALSE; } ) ) ), array( 74, 1, 2 ),
    'compare: 72 models of the comparison (two pages of the search service), 2 of the copy of 2021 (not PA-3220: in the comparison), 1 picture' );
// the other sources the comparison shows: hardware (section 9) and vm-series (cache12)
$dirOf = function( string $sid ) use ( $root9, $tmp ) { return array( 'hardware' => $root9 . '/hardware', 'vm-series' => $tmp . '/cache12/vm-series' )[$sid] ?? null; };
$t = PanwData::table( $c13, 'product-comparison', array(), 0, 500, $dirOf );
$ch = array();
foreach( $t['choices']['products'] as $c )
    $ch[$c['value']] = $c['group'] . '|' . $c['label'];
eq( array( $t['total'], $ch['pa-3440'] ?? null, $ch['pa-3220'] ?? null, $ch['pa-2020'] ?? null, $ch['vm-series-4-vcpu-9-gb'] ?? null, $ch['vm-300'] ?? null, $ch['m-600'] ?? null ),
    array( 0, 'PA-3400 Series|PA-3440', 'PA-3200 Series|PA-3220', 'PA-2000 Series|PA-2020 (no capacity data)', 'VM-Series|VM-Series (4 vCPU, 9 GB)', 'VM-Series|VM-300',
        'M-200 and M-600|M-600 (no capacity data)' ),
    'compare: the models to choose - comparison, copy of 2021, hardware (old: no capacity data), PA-VM; grouped by family' );
$t = PanwData::table( $c13, 'product-comparison', array( 'products' => 'PA-3440, pa-3220 ,vm-series-4-vcpu-9-gb,pa-2020,vm-300,nothing' ), 0, 500, $dirOf );
$row = function( string $feature ) use ( $t ) { foreach( $t['rows'] as $r ) if( $r['feature'] === $feature ) return $r; return null; };
$vals = function( string $feature ) use ( $row ) { $r = $row( $feature ); return $r === null ? null : array( $r['p0'], $r['p1'], $r['p2'], $r['p3'], $r['p4'] ); };
eq( array_values( $t['columns'] ), array( 'Group', 'Feature', 'PA-3440', 'PA-3220', 'VM-Series (4 vCPU, 9 GB)', 'PA-2020', 'VM-300' ), 'compare: one column per model chosen (unknown ones left out)' );
eq( $vals( 'App-ID firewall throughput (Appmix)' ), array( '35.0 Gbps', '4.2 Gbps', '6 Gbps', '', '' ), 'compare: a row of the comparison (2021: by its old name)' );
eq( array( $vals( 'Security rulebase' ), $row( 'Security rulebase' )['details'] ), array( array( '30,000', '10,000', '10,000', '', '' ), 'Refer to the KB {article} "x"' ), 'compare: renamed row of 2021 (Security rules), details' );
eq( array( $vals( 'Custom App-ID signatures' ) !== null, $row( 'Custom App-ID sig-tures' ), $vals( 'Max route maps per virtual router' ), $row( 'Max route maps per virtual router' )['group'] ),
    array( TRUE, null, array( '', '', '50', '', '' ), 'Other (data of 2021)' ), 'compare: names repaired; a row only 2021 has' );
eq( array( $vals( 'Data' ), $vals( 'Family' ), $vals( 'State' ) ),
    array( array( 'product comparison (current)', 'product comparison (current)', 'product comparison of 2021 (no longer listed by Palo Alto Networks)', 'no capacity data (hardware only)', 'VM-Series documentation' ),
        array( 'PA-3400 Series', 'PA-3200 Series', 'VM-Series', 'PA-2000 Series', 'VM-Series' ), array( 'current', 'end of sale', '', 'end of life', 'end of life' ) ),
    'compare: where the values come from, family, state of the hardware' );
eq( array( $vals( 'Picture' )[0], $vals( 'Front panel' )[1], $vals( 'vCPUs' ), array_column( $vals( 'Documents' )[0], 'text' ) ),
    array( array( array( 'source' => 'product-comparison', 'image' => 'product-pa-3440.png' ) ), array( array( 'source' => 'hardware', 'image' => 'pa-3200-series-front-1.png' ) ),
        array( '', '', '', '', '2, 4' ), array( 'Datasheet', 'Hardware reference', 'Hardware reference (PDF)', 'PA-3400 Series Next-Gen Firewall Quick Start' ) ),
    'compare: pictures (product, front panel of the hardware), PA-VM rows, documents' );
eq( array( $vals( 'Data ports' )[0] === PanwData::table( $root9, 'hardware', array( 'q' => 'PA-3440' ) )['rows'][0]['ports'], $vals( 'RJ-45 (copper)' ), $vals( 'QSFP28 (100G)' ), $row( 'Data ports' )['group'] ),
    array( TRUE, array( '8', '4', '', '', '' ), array( '2', '', '', '', '' ), 'Data ports' ), 'compare: the data ports of the hardware (one line per range) and the physical ports by connector' );
eq( array( $row( 'Product Series' )['p0'] ?? null, $row( 'FACETProduct Series' ), $row( 'Max sessions' ) ), array( 'PA-3500/3400/3200', null, null ), 'compare: FACET rows of the page left out' );
eq( array( $row( 'App-ID firewall throughput (Appmix)' )['differs'], $t['groups']['Performance'] ?? null ), array( TRUE, '1. measured with AppMix' ), 'compare: differences marked, notes of a group' );
// a row of numbers carries them (bars, key figures, the requirement check); a value that is no single number stays a text
$thr = $row( 'App-ID firewall throughput (Appmix)' );
eq( array( $thr['num']['unit'] ?? null, $thr['num']['max'] ?? null, $thr['num']['p0'] ?? null, $thr['short']['p0'] ?? null, $thr['figure'] ?? null, isset( $row( 'Family' )['num'] ) ),
    array( 'bps', 35000.0, 35000.0, '35 Gbps', 'Firewall throughput', FALSE ), 'compare: a row of numbers - the numbers in one unit (Mbps), the largest, the short form, the key figure; no numbers for the rows of the product' );
eq( array_map( function( $v ) { $n = PanwDataProductComparison::number( $v ); return $n === null ? null : $n['n'] . '|' . $n['unit'] . '|' . $n['short']; }, array( '7.5 Gbps', '730 Mbps', '2,200,000', '84,000', '11', '240 GB', '1/11', 'Yes', '25 (50 with a licence)', '' ) ),
    array( '7500|bps|7.5 Gbps', '730|bps|730 Mbps', '2200000||2.2M', '84000||84K', '11||11', '240000|B|240 GB', null, null, null, null ), 'compare: number() - one number with or without a unit, nothing else' );
$t2 = PanwData::table( $c13, 'product-comparison', array( 'products' => 'pa-3440,pa-3430', 'differences' => '1' ), 0, 500, $dirOf );
eq( array_values( array_unique( array_column( array_filter( $t2['rows'], function( $r ) { return $r['group'] !== 'Product'; } ), 'feature' ) ) ), array( 'App-ID firewall throughput (Appmix)' ),
    'compare: only differences (the product rows stay)' );
eq( count( PanwData::table( $c13, 'product-comparison', array( 'products' => implode( ',', array_map( function( $i ) { return 'pa-x' . $i; }, range( 0, 20 ) ) ) ), 0, 500, $dirOf )['columns'] ), 2 + 8,
    'compare: at most 8 models' );
eq( array_column( PanwData::table( $c13, 'product-comparison', array( 'products' => 'pa-3440', 'q' => 'rulebase' ), 0, 500, $dirOf )['rows'], 'feature' ), array( 'Security rulebase' ), 'compare: search a row' );
$asked = array();
PanwData::update( $c13, 'product-comparison', $fetch9, array( 'archive' => $tmp . '/archive.json', 'panw-archive' => $tmp . '/no-panw-archive.json' ) );
eq( count( array_filter( $asked, function( $u ) { return strpos( $u, '/content/dam/' ) !== FALSE; } ) ), 0, 'compare: the picture of the cache is not asked again' );
$put( PanwDataProductComparison::PAGE, '<html>new page</html>' );
$err = null;
try { PanwData::update( $c13, 'product-comparison', $fx ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( array( strpos( (string)$err, 'no featureMap' ) !== FALSE, PanwData::meta( $c13, 'product-comparison' )['rows'] ), array( TRUE, 74 ), 'compare: a changed page - error, the cache stays' );
$put( PanwDataProductComparison::PAGE, $cmpPage );
eq( is_file( dirname( __FILE__ ) . '/../' . PanwDataProductComparison::ARCHIVE ), TRUE, 'compare: the copy of 2021 is shipped' );
list( $rc, $out ) = $cli( 'source=product-comparison dir=' . escapeshellarg( $c13 ) . ' products=pa-3440,pa-3430' );
eq( array( $rc, strpos( $out, 'PA-3440: 35.0 Gbps' ) !== FALSE ), array( 0, TRUE ), 'cli: compare' );
// the archive of pan-os-php (values from the datasheets) and models no longer listed
require_once dirname( __FILE__ ) . '/../lib/misc-classes/PanwDataArchive.php';
PanwDataArchive::save( array( 'models' => array(
    'PA-3050' => array( 'family' => 'PA-3000 Series', 'sources' => array( array( 'title' => 'PA-3000 Series spec sheet', 'url' => 'https://media.paloaltonetworks.com/documents/specsheet-pa-3000.pdf' ) ),
        'values' => array( 'App-ID firewall throughput (Appmix)' => array( 'value' => '4 Gbps', 'source' => 0, 'page' => '1' ), 'Security rules' => array( 'value' => '5,000', 'source' => 0 ),
            'Max sessions' => array( 'value' => '500,000' ) ),
        'ports' => "ethernet1/1-1/12: 12x RJ-45 10M/100M/1G\nethernet1/13-1/20: 8x SFP 1G" ),
    'PA-3220' => array( 'values' => array( 'Security rulebase' => array( 'value' => '9,999' ), 'Old only row' => array( 'value' => 'x' ) ) ) ) ), $tmp . '/panw-archive.json' );
$docs = array_values( array_filter( $docs, function( $d ) { return $d['product_name'] !== 'PA-3430'; } ) );
$put( PanwDataProductComparison::SOLR . '&rows=70&start=0', $solr( array_slice( $docs, 0, 70 ), count( $docs ) ) );
$put( PanwDataProductComparison::SOLR . '&rows=70&start=70', $solr( array_slice( $docs, 70 ), count( $docs ) ) );
$meta = PanwData::update( $c13, 'product-comparison', $fetch9, array( 'archive' => $tmp . '/archive.json', 'panw-archive' => $tmp . '/panw-archive.json' ) );
$t = PanwData::table( $c13, 'product-comparison', array( 'products' => 'pa-3050,pa-3220,pa-3430' ), 0, 500, $dirOf );
$row = function( string $feature ) use ( $t ) { foreach( $t['rows'] as $r ) if( $r['feature'] === $feature ) return array( $r['p0'], $r['p1'], $r['p2'] ); return null; };
eq( array( $meta['rows'], $row( 'Data' )[0], strpos( $row( 'Data' )[2], 'product comparison until ' ) === 0, $row( 'App-ID firewall throughput (Appmix)' ), $row( 'Security rulebase' ),
        $row( 'Max sessions' )[0], $row( 'Old only row' )[1] ),
    array( 75, 'archive of pan-os-php (datasheets / hardware references of Palo Alto Networks)', TRUE, array( '4 Gbps', '4.2 Gbps', '29.0 Gbps' ), array( '5,000', '10,000', '30,000' ), '500,000', 'x' ),
    'compare: a model of the archive (its values by the name of the row, "Security rules" = Security rulebase), the comparison wins over the archive; a model no longer listed keeps its values' );
eq( array( $row( 'Data ports' )[0], $row( 'RJ-45 (copper)' )[0], $row( 'SFP (1G)' )[0], array_column( $row( 'Documents' )[0], 'text' ) ),
    array( "ethernet1/1-1/12: 12x RJ-45 10M/100M/1G\nethernet1/13-1/20: 8x SFP 1G\n[archive]", '12', '8', array( 'PA-3000 Series spec sheet (archive)' ) ),
    'compare: the data ports and documents of the archive' );

// ---- 11. sign-in at the PANW single sign-on (stand-in of Okta Identity Engine + Threat Vault website), the website as a source
require_once dirname( __FILE__ ) . '/panw_sso_mock.php';
PanwSso::$testClient = ssoMock();
PanwData::source( 'threat-vault-web' );
$tv = PanwDataThreatVaultWeb::URL;
$err = null;
try { ( new PanwSso() )->start( $tv, 'sven@example.com', 'wrong' ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( $err, 'sign-in: Password is incorrect', 'sso: wrong password - the message of the sign-in' );
$sso = new PanwSso();
$st = $sso->start( $tv, 'sven@example.com', 'Secret-pw-1' );
eq( array( $st['step'], array_column( $st['options'], 'label' ), $GLOBALS['ssoMock']['user'], strpos( json_encode( $st ), 'Secret-pw-1' ) ),
    array( 'select', array( 'Email', 'Okta Verify (code of the app)' ), 'sven@example.com', FALSE ),
    'sso: user name, password (taken without asking) - the second factors that take a code (push only left out); the state holds no password' );
$st2 = ( new PanwSso() )->select( $st, $st['options'][0]['id'] );
eq( array( $st2['step'], $st2['label'], !empty( $GLOBALS['ssoMock']['mail_sent'] ) ), array( 'code', 'Email (s***@example.com)', TRUE ), 'sso: email chosen - the code is sent' );
$err = null;
try { ( new PanwSso() )->answer( $st2, '999999' ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( $err, 'sign-in: Invalid code. Try again.', 'sso: wrong code - the message of the sign-in' );
$err = null;
try { ( new PanwSso() )->answer( $st2, '12; rm' ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( $err, 'sign-in: the code - 4 to 12 letters / digits', 'sso: the code is checked before it is sent' );
$sso = new PanwSso();
$done = $sso->answer( $st2, ' 123456 ' );
$session = $sso->session();
$names = array_column( json_decode( base64_decode( substr( $session, 5 ) ), TRUE )['cookies'], 2 );
sort( $names );
eq( array( $done['step'], strpos( $session, 'sso1.' ), $names ), array( 'done', 0, array( 'DT', 'csrftoken', 'sessionid', 'sid' ) ), 'sso: signed in - the session holds the cookies of the sign-in and of the website' );
$st3 = ( new PanwSso() )->select( $st, $st['options'][1]['id'] );
eq( array( $st3['step'], $GLOBALS['ssoMock']['factor'] ), array( 'code', array( 'id' => 'aut-ov', 'methodType' => 'totp' ) ), 'sso: the app chosen - its code (totp), not the push' );
// the website with the session
$GLOBALS['ssoMock']['answer'] = array( 'cve_id' => array(), 'vulnerability' => array( array( 'id' => '95187', 'name' => 'GlobalProtect OS Command Injection', 'severity' => 'critical',
    'category' => 'code-execution', 'default_action' => 'reset-server', 'cve' => array( 'CVE-2024-3400' ), 'status' => 'released', 'min_version' => '8.1.0',
    'details' => array( 'change_data' => 'improved detection' ), 'ori_release_version' => '8833', 'latest_release_version' => '8835',
    'ori_release_time' => '2024-04-11T23:15:07Z', 'latest_release_time' => '2024-04-15T19:00:15Z' ) ),
    'ip_feed' => array( array( 'ipaddr' => '8.8.8.8', 'name' => null, 'status' => 'N/A', 'release' => array(), 'geo' => 'US (United States)', 'asn' => '15169 (GOOGLE)' ) ),
    'url_filtering' => array( array( 'url' => 'example.com', 'category' => 'Computer-And-Internet-Info', 'risk_level' => 'Low Risk' ) ),
    'antivirus' => array( array( 'name' => 'Virus/Win32.x', 'id' => '20840161', 'status' => 'active', 'related_sha256_hashes' => array( str_repeat( 'a', 64 ) ),
        'release' => array( 'antivirus' => array( 'first_release_version' => '1240', 'first_release_time' => '2014-03-25T17:13:52Z', 'last_release_version' => '1241', 'last_release_time' => '2014-03-26T17:13:52Z' ) ) ) ) );
$t = PanwData::live( 'threat-vault-web', array( 'source_type' => 'vulnerability-protection-signatures', 'q' => 'CVE-2024-3400' ), $session );
eq( array( $t['total'], array_column( $t['rows'], 'kind' ), $t['rows'][0]['first_release'], $t['rows'][0]['cve'], $t['rows'][1]['details'], $t['rows'][3]['latest_release'],
        end( $GLOBALS['ssoMock']['searches'] ), $t['key'] ),
    array( 4, array( 'vulnerability', 'IP feed', 'PAN-DB URL', 'antivirus' ), '8833 2024-04-11', 'CVE-2024-3400', 'IP: 8.8.8.8; geo: US (United States); ASN: 15169 (GOOGLE)',
        'antivirus 1241 2014-03-26', array( 'source_type' => 'vulnerability-protection-signatures', 'search_query' => 'CVE-2024-3400' ), null ),
    'website: search with the session (CSRF token of the page), rows of every kind' );
eq( PanwDataThreatVaultWeb::answerRows( array( 'cve_id' => array( 'CVE-2099-1' ), 'cve_status' => array( 'under testing' ), 'nvd_link' => array( 'https://nvd.nist.gov/vuln/detail/CVE-2099-1' ) ), 'u' )[0]['status'],
    'under testing', 'website: upcoming CVE coverage (parallel lists)' );
// the session of the website ended: the sign-in still holds - signed in again without asking, the new session is handed back
$GLOBALS['ssoMock']['tv'] = array();
$t = PanwData::live( 'threat-vault-web', array( 'q' => '8.8.8.8' ), $session );
eq( array( $t['total'], $t['key'] !== null, strpos( (string)$t['key'], 'sso1.' ) ), array( 4, TRUE, 0 ), 'website: the session ended, the sign-in still holds - again without asking, the new session back' );
// the sign-in ended as well: sign in again
$GLOBALS['ssoMock']['tv'] = array();
$GLOBALS['ssoMock']['okta'] = array();
$err = null;
try { PanwData::live( 'threat-vault-web', array( 'q' => '8.8.8.8' ), $session ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( strpos( (string)$err, 'sign-in has expired' ) !== FALSE, TRUE, 'website: the sign-in ended - sign in again' );
$err = null;
try { PanwData::live( 'threat-vault-web', array( 'q' => 'ab' ), $session ); } catch( InvalidArgumentException $e ) { $err = $e->getMessage(); }
eq( $err, 'What: 3 to 300 characters', 'website: the query is checked' );
// only paloaltonetworks.com is followed; cookies of other domains are not taken
$evil = new PanwSso( null, function( $m, $u, $h, $b ) { return array( 302, array( 'Location: https://evil.example.com/x', 'Set-Cookie: a=1; Domain=example.com' ), '' ); } );
$err = null;
try { $evil->request( 'GET', $tv ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( array( $err, json_decode( base64_decode( substr( $evil->session(), 5 ) ), TRUE )['cookies'] ),
    array( 'the sign-in led to evil.example.com - only paloaltonetworks.com is followed', array( array( 'threatvault.paloaltonetworks.com', '/', 'a', '1', 0, TRUE ) ) ),
    'sso: other sites are not followed; a cookie for another domain stays with the host that set it' );
PanwSso::$testClient = null;

// ---- 11b. the customer support portal (stand-in with synthetic data): the token of the page, assets, licences, address, members
$portalClient = require dirname( __FILE__ ) . '/panw_portal_mock.php';
PanwSso::$testClient = $portalClient;
PanwData::source( 'support-assets' );
PanwData::source( 'support-members' );
$GLOBALS['portalMock'] = array( 'signed' => TRUE, 'assets' => 3, 'base' => 0, 'calls' => array() );
$pp = PanwSupportPortal::open( new PanwSso(), '' );
eq( array( $pp->userAccountId, $pp->supportAccountId, $pp->accounts, strpos( json_encode( $pp ), 'aaa.bbb.ccc' ) ), array( '111', '222',
        array( array( 'id' => '222', 'name' => 'ACME Lab' ), array( 'id' => '333', 'name' => 'ACME Two' ) ), FALSE ),
    'portal: the page of the default account - user and account ids, the accounts of the user (My Accounts: ChangeAccount, pages from 1); the token stays inside (not public)' );
eq( PanwSupportPortal::page( '<html>no token</html>' ), null, 'portal: a page without the token - not signed in' );
$err = null;
try { PanwSupportPortal::open( new PanwSso(), '999' ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( $err, 'support portal: CSP account 999 is not one of yours (the portal opened 222)', 'portal: a CSP account the portal does not open for the user - refused' );
$ta = PanwData::live( 'support-accounts', array(), 'sso1.' . base64_encode( '{"cookies":[]}' ) );
eq( array( $ta['total'], $ta['rows'][0] ), array( 2, array( 'id' => '222', 'name' => 'ACME Lab', 'type' => 'Customer', 'roles' => "Super User\nStandard User", 'mfa' => 'yes (Enabled)' ) ),
    'portal: my accounts - id, name, type, the roles one per line, MFA' );
$err = null;
try { PanwSupportPortal::cspId( '22; x' ); } catch( InvalidArgumentException $e ) { $err = $e->getMessage(); }
eq( $err, 'CSP account: the number of the account (Account Selector of the portal)', 'portal: the CSP account is a number' );
$GLOBALS['portalMock']['calls'] = array();
$t = PanwData::live( 'support-assets', array( 'csp' => '333', 'details' => 'yes' ), 'sso1.' . base64_encode( '{"cookies":[]}' ) );
$r0 = $t['rows'][0];
$api = array_values( array_filter( $GLOBALS['portalMock']['calls'], function( $c ) { return strpos( $c[1], '/api/' ) === 0 && $c[1] !== '/api/AccountApi/ChangeAccount'; } ) );
eq( array( $t['total'], $r0['serial'], $r0['model'], $r0['type'], $r0['support'], $r0['licences'], $r0['auth_codes'], $r0['expires'], $r0['address'], $r0['csp'], $t['info']['csp'] ),
    array( 3, '012345678901', 'PA-3220', 'PA Series (NGFW)', 'Premium', "Threat Prevention - Active, 2027-06-13\nVirtual Systems - Active, perpetual\nPremium Support (trial) - Expired, 2024-06-01",
        "I1234567\nI7654321", '2024-06-01', 'Example Street 1, 12345 Example City, BY, DE', '333', '333' ),
    'portal assets: serial, model, type, support; licences one per line (status, until), auth codes, the first expiry, the address of the location' );
eq( array( $api[0][1], $api[0][2], $api[0][3], $api[0][4], array_column( $api, 1 ) === array_merge( array( '/api/NetworkSecurity/GetAssetData' ),
        array_merge( ...array_fill( 0, 3, array( '/api/AssetLicenseApi/GetAssetLicense', '/api/NetworkSecurity/GetAssetDetails' ) ) ) ) ),
    array( '/api/NetworkSecurity/GetAssetData', array( 'userAccountId' => '111' ), array( 'support_account_id' => '333', 'user_account_id' => '111', 'family_id' => null,
        'sort_by' => null, 'index' => 0, 'size' => 100, 'search_text' => '' ), TRUE, TRUE ),
    'portal assets: the list as the page asks for it (bearer token of the page, the CSP account chosen), then licences and details per asset' );
// the drop-downs: the accounts of the user, the assets of the account; one asset chosen - with licences and address, the list alone without
$t1 = PanwData::live( 'support-assets', array( 'csp' => '333', 'serial' => '012345678902' ), 'sso1.' . base64_encode( '{"cookies":[]}' ) );
$t2 = PanwData::live( 'support-assets', array(), 'sso1.' . base64_encode( '{"cookies":[]}' ) );
eq( array( $t1['total'], $t1['rows'][0]['name'], $t1['rows'][0]['address'] !== '', $t1['choices']['csp'], $t1['choices']['serial'][1],
        $t2['total'], $t2['rows'][0]['licences'], $t2['info']['csp'], PanwData::source( 'support-assets' )->filters()['csp']['list'] ),
    array( 1, 'fw-2', TRUE, array( array( 'value' => '222', 'label' => '222 - ACME Lab' ), array( 'value' => '333', 'label' => '333 - ACME Two (this one)' ) ),
        array( 'value' => '012345678902', 'group' => 'PA Series', 'label' => '012345678902 - PA-3220 - fw-2' ), 3, '', '222', TRUE ),
    'portal assets: offers of the drop-downs (CSP accounts, serial - model - name); one asset chosen: with licences and address; the list alone: fast, without' );
$err = null;
try { PanwData::live( 'support-assets', array( 'serial' => '1; x' ), 'sso1.' . base64_encode( '{"cookies":[]}' ) ); } catch( InvalidArgumentException $e ) { $err = $e->getMessage(); }
eq( $err, 'Firewall / asset: a serial number', 'portal assets: the serial number is checked' );
// paging: 150 assets, the portal counts its pages from 1 (index 0 and 1: the first page)
$GLOBALS['portalMock'] = array( 'signed' => TRUE, 'assets' => 150, 'base' => 1, 'calls' => array() );
$t = PanwData::live( 'support-assets', array( 'details' => 'no' ), 'sso1.' . base64_encode( '{"cookies":[]}' ), null, 140, 50 );
eq( array( $t['total'], count( $t['rows'] ), $t['rows'][9]['serial'], $t['rows'][0]['licences'], count( array_filter( $GLOBALS['portalMock']['calls'], function( $c ) { return $c[1] === '/api/NetworkSecurity/GetAssetData'; } ) ) ),
    array( 150, 10, '0123456789150', '', 3 ), 'portal assets: every page read (pages counted from 0 or 1), the list only without licences and address' );
$t = PanwData::live( 'support-members', array( 'q' => 'super' ), 'sso1.' . base64_encode( '{"cookies":[]}' ) );
$GLOBALS['portalMock']['calls'] = array();
$all = PanwData::live( 'support-members', array(), 'sso1.' . base64_encode( '{"cookies":[]}' ) );
$mu = array_values( array_filter( $GLOBALS['portalMock']['calls'], function( $c ) { return $c[1] === '/api/UserProfile/ManageUsers'; } ) );
eq( array( $t['total'], $t['rows'][0], $all['total'], $all['rows'][1]['name'], $all['rows'][1]['mfa'], $all['rows'][1]['last_login'], $mu[0][2], count( $all['choices']['csp'] ) ),
    array( 1, array( 'name' => 'Ann Example', 'email' => 'ann@example.com', 'roles' => "Super User\nStandard User", 'state' => 'Active', 'mfa' => 'yes', 'activated' => '2022-02-15',
        'last_login' => '2026-12-02', 'description' => 'admin', 'default' => 'yes', 'csp' => '222' ), 2, 'Bob Example', 'no', '', array( 'supportAccountId' => '222', 'userAccountId' => '111', 'action' => 'Get' ), 2 ),
    'portal members: name, email, roles one per line, state, MFA, dates; the search over name, email and role' );
$GLOBALS['portalMock']['signed'] = FALSE;
$err = null;
try { PanwData::live( 'support-members', array(), 'sso1.' . base64_encode( '{"cookies":[]}' ) ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( $err, 'support portal: not signed in - sign in for the support portal (Account, Palo Alto Networks sign-in: Support portal)', 'portal: not signed in - the message says what to do' );
eq( array( PanwSso::appUrl( 'support-portal' ), array_keys( PanwSso::APPS ) ), array( PanwSupportPortal::URL, array( 'threat-vault', 'support-portal' ) ), 'sso: the sign-in for the Threat Vault website and for the support portal' );
// the copy of the user (PanwSupportStore): sync (list, details many at once, members), read fast, again only what is old
require_once dirname( __FILE__ ) . '/../lib/misc-classes/panw-data/PanwSupportStore.php';
$GLOBALS['portalMock'] = array( 'signed' => TRUE, 'assets' => 45, 'base' => 0, 'calls' => array() );
$storeDir = $tmp . '/support-store';
$seal = function( string $s ) { return 'X' . base64_encode( $s ); };
$unseal = function( string $s ) { return strpos( $s, 'X' ) === 0 ? (string)base64_decode( substr( $s, 1 ) ) : null; };
$st = new PanwSupportStore( $storeDir, $seal, $unseal );
$progress = array();
$m = $st->sync( new PanwSso( 'sso1.' . base64_encode( '{"cookies":[]}' ) ), '', array(), function( $l ) use ( &$progress ) { $progress[] = $l; } );
$countCalls = function( string $path ) { return count( array_filter( $GLOBALS['portalMock']['calls'], function( $c ) use ( $path ) { return $c[1] === $path; } ) ); };
$files = array_map( function( $f ) use ( $storeDir ) { return substr( $f, strlen( $storeDir ) + 1 ); }, array_merge( glob( $storeDir . '/*.json' ), glob( $storeDir . '/*/*.json' ) ) );
sort( $files );
eq( array( $m['csp'], $m['state'], $m['assets'], $m['with_details'], $m['members'], $countCalls( '/api/AssetLicenseApi/GetAssetLicense' ), $files,
        strpos( (string)file_get_contents( $storeDir . '/222/assets.json' ), 'sealed:X' ), strpos( (string)file_get_contents( $storeDir . '/222/assets.json' ), '0123456789' ),
        strpos( (string)file_get_contents( $storeDir . '/222/meta.json' ), 'sealed:' ), end( $progress ) ),
    array( '222', 'ok', 45, 45, 2, 45, array( '222/assets.json', '222/devices.json', '222/members.json', '222/meta.json', 'accounts.json' ), 0, FALSE, FALSE, 'devices: 45' ),
    'store: sync of the default account - accounts, 45 assets with their details (in batches), members, devices; the data sealed (meta plain, no data of the account in it)' );
$t = $st->table( 'assets', '', array( 'q' => 'fw-4' ), 0, 100 );
eq( array( $t['csp'], $t['total'], array_column( $t['rows'], 'name' ), $t['rows'][0]['address'], array_keys( $t['rows'][0] ) === array_keys( $t['columns'] ),
        count( $t['choices']['serial'] ), $t['choices']['csp'][0]['label'], $t['meta']['with_details'] ),
    array( '222', 7, array( 'fw-4', 'fw-40', 'fw-41', 'fw-42', 'fw-43', 'fw-44', 'fw-45' ), 'Example Street 1, 12345 Example City, BY, DE', TRUE, 45, '222 - ACME Lab (default)', 45 ),
    'store: the table from the copy (no portal) - search, the columns of the source and "Details as of", the drop-downs' );
$GLOBALS['portalMock']['calls'] = array();
$GLOBALS['portalMock']['assets'] = 46;
$m2 = $st->sync( new PanwSso( 'sso1.' . base64_encode( '{"cookies":[]}' ) ), '222' );
$lic2 = $countCalls( '/api/AssetLicenseApi/GetAssetLicense' );
$GLOBALS['portalMock']['calls'] = array();
$m3 = $st->sync( new PanwSso( 'sso1.' . base64_encode( '{"cookies":[]}' ) ), '222', array( 'full' => TRUE ) );
$lic3 = $countCalls( '/api/AssetLicenseApi/GetAssetLicense' );
eq( array( $m2['assets'], $m2['with_details'], $lic2, $lic3, $st->accounts()['default'] ), array( 46, 46, 1, 46, '222' ),
    'store: a sync again fetches only the details of the new asset; full: every one; the default account stays' );
$GLOBALS['portalMock']['calls'] = array();
$r = $st->refresh( new PanwSso( 'sso1.' . base64_encode( '{"cookies":[]}' ) ), '222', '012345678903' );
eq( array( $r['name'], $countCalls( '/api/AssetLicenseApi/GetAssetLicense' ), $countCalls( '/api/NetworkSecurity/GetAssetData' ), $st->table( 'members', '222', array(), 0, 10 )['total'],
        $st->table( 'accounts', '', array(), 0, 10 )['total'] ),
    array( 'fw-3', 1, 0, 2, 2 ), 'store: one asset refreshed (its details only); members and accounts from the copy' );
$GLOBALS['portalMock']['signed'] = FALSE;
$err = null;
try { $st->sync( new PanwSso( 'sso1.' . base64_encode( '{"cookies":[]}' ) ), '222' ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( array( strpos( (string)$err, 'not signed in' ) !== FALSE, $st->table( 'assets', '222', array(), 0, 1 )['total'] ), array( TRUE, 46 ), 'store: not signed in - the sync fails, the copy stays' );
$GLOBALS['portalMock']['signed'] = TRUE;
eq( ( new PanwSupportStore( $storeDir ) )->assets( '222' ), array(), 'store: a sealed copy without the key - nothing (never the plain data)' );

// Products → Devices: the licences per device (the grid of the page with its form token), the licence files
$dv = $st->table( 'devices', '222', array( 'serial' => '012345678903' ), 0, 10 );
$row = $dv['rows'][0] ?? array();
eq( array( $dv['total'], $row['licences'] ?? null, $row['files'] ?? null, $row['expires'] ?? null, $row['address'] ?? null, isset( $row['licence_list'] ), count( $dv['choices']['serial'] ), $st->meta( '222' )['devices'] ),
    array( 1, "Threat Prevention - until 2027-06-13\nVirtual Systems - perpetual\nPremium Support - until 2027-06-13", 2, '2027-06-13', 'Example Street 1, 12345 Example City, BY, Germany', FALSE, 46, 46 ),
    'devices: from the copy - the licences of a device with their dates (ASP.NET dates), how many licence files, the address; 46 devices in pages of 50' );
$GLOBALS['portalMock']['calls'] = array();
$lf = $st->fetchLicences( new PanwSso( 'sso1.' . base64_encode( '{"cookies":[]}' ) ), '222', '012345678903' );
$licZip = $st->licenceZip( '222', '012345678903' );
file_put_contents( $tmp . '/lic.zip', $licZip );
$za = new ZipArchive();
$za->open( $tmp . '/lic.zip' );
$names = array();
for( $i = 0; $i < $za->numFiles; $i++ )
    $names[] = $za->getNameIndex( $i );
eq( array( count( $lf['files'] ), array_column( $lf['files'], 'file' ), $countCalls( '/License/DownloadLicenseKey' ), $names, strpos( (string)$za->getFromName( '012345678903/lic-7031.key' ), 'SYNTHETIC-7031' ) !== FALSE,
        strpos( (string)file_get_contents( $storeDir . '/222/licences/012345678903.json' ), 'sealed:X' ), $st->table( 'devices', '222', array( 'serial' => '012345678903' ), 0, 1 )['rows'][0]['files_at'] !== '' ),
    array( 2, array( 'lic-7031.key', 'lic-7032.key' ), 2, array( '012345678903/lic-7031.key', '012345678903/lic-7032.key', '012345678903/licences.txt' ), TRUE, 0, TRUE ),
    'licence files: the licences with a key of a device (not the support licence) - downloaded, kept sealed in the copy, as a zip with licences.txt' );
$err = null;
try { $st->fetchLicences( new PanwSso( 'sso1.' . base64_encode( '{"cookies":[]}' ) ), '222', 'NOPE' ); } catch( InvalidArgumentException $e ) { $err = $e->getMessage(); }
eq( strpos( (string)$err, 'not a device of the copy' ) !== FALSE, TRUE, 'licence files: only of a device of the copy' );

// Updates: software / dynamic updates, the download with the SHA-256 of the portal
$upd = PanwData::source( 'support-updates' );
$sess = 'sso1.' . base64_encode( '{"cookies":[]}' );
$u1 = $upd->query( array( 'kind' => 'software', 'release' => 'preferred' ), $sess, function() {}, 0, 50 );
$u2 = $upd->query( array( 'kind' => 'software', 'content' => 'PAN-OS for the PA-3200 Platform' ), $sess, function() {}, 0, 50 );
$u3 = $upd->query( array( 'kind' => 'dynamic', 'content' => 'apps + threats' ), $sess, function() {}, 0, 50 );
eq( array( array_column( $u1['rows'], 'version' ), array_column( $u2['rows'], 'version' ), array_column( $u3['rows'], 'file' ), $u3['info']['content_label'],
        count( $u2['choices']['content'] ), $u2['rows'][0]['released'], strlen( $u2['rows'][0]['sha256'] ) ),
    array( array( '11.1.6-h1' ), array( '11.1.6-h1', '11.2.4' ), array( 'panupv2-all-contents-9183-10399' ), 'Apps + Threats', 2, '2026-11-09', 64 ),
    'updates: the platforms of the account; preferred / all releases; dynamic updates by the name of the content' );
// hardware pictures: a model gets the most exact pictures only (PA-3510: the 1 RU picture of PA-3510 / PA-3520, not the
// 2 RU PA-3540 the series paragraph also names); the paragraph counts only when name / caption name no model
$G5 = '/content/dam/techdocs/en_US/dita/_graphics/uv/hardware/pa-3500/';
$fp5 = PanwDataHardware::frontPage( '<html><body><div class="book-pdf-content"><h1>Front panel</h1>'
    . '<p>The PA-3510, PA-3520, PA-3530 and PA-3540 firewalls.</p><figure><img data-src="' . $G5 . 'PA-3510-3520-front.png" alt=""></figure>'
    . '<p>The PA-3510, PA-3520, PA-3530 and PA-3540 firewalls.</p><figure><img data-src="' . $G5 . 'PA-3540-front.png" alt=""></figure>'
    . '<p>The PA-3510, PA-3520, PA-3530 and PA-3540 firewalls.</p><figure><img data-src="' . $G5 . 'top-view.png" alt=""></figure>'
    . '<p>The PA-3530 firewall.</p><figure><img data-src="' . $G5 . 'PA-3500-side.png" alt=""></figure></div></body></html>' );
eq( array_map( function( $i ) { return basename( $i['url'] ) . ':' . implode( ',', $i['models'] ); }, $fp5['images'] ),
    array( 'PA-3510-3520-front.png:PA-3510,PA-3520', 'PA-3540-front.png:PA-3540', 'top-view.png:PA-3510,PA-3520,PA-3530,PA-3540', 'PA-3500-side.png:PA-3530' ),
    'hardware: the models of a picture - its name first, the paragraph before it only when the name names none (or the series only)' );
$build = new ReflectionMethod( 'PanwDataHardware', 'build' );
$build->setAccessible( TRUE );
$fam5 = array( 'name' => 'PA-3500 Series', 'key' => 'pa-3500-series', 'kind' => 'Firewall', 'reference' => '', 'pdf' => '', 'docs' => array(),
    'models' => array( 'PA-3510', 'PA-3520', 'PA-3530', 'PA-3540' ), 'ports' => array(), 'front' => array(
        array( 'file' => 'a.png', 'models' => array( 'PA-3510', 'PA-3520' ) ), array( 'file' => 'b.png', 'models' => array( 'PA-3540' ) ),
        array( 'file' => 'c.png', 'models' => array( 'PA-3510', 'PA-3520', 'PA-3530', 'PA-3540' ) ), array( 'file' => 'a.png', 'models' => array( 'PA-3510', 'PA-3520' ) ),
        array( 'file' => 'd.png', 'models' => array( 'PA-3510', 'PA-3520' ) ) ) );
eq( array_map( function( $r ) { return $r['model'] . ':' . implode( ',', $r['front'] ); }, $build->invoke( null, array( $fam5 ), array() ) ),
    array( 'PA-3510:a.png,d.png', 'PA-3520:a.png,d.png', 'PA-3530:c.png', 'PA-3540:b.png' ),
    'hardware: per model the most exact pictures (fewest models named), never one of another model, each picture once' );
// the PAN-OS platform of a firewall model: the same number, else its series
$tps = array( array( 'label' => 'PAN-OS for the PA-3200 Platform', 'Platform' => '3200', 'Product' => 'panos' ), array( 'label' => 'PAN-OS for the PA-3220 Special', 'Platform' => '3220x', 'Product' => 'panos' ),
    array( 'label' => 'PAN-OS for the PA-400 Platform', 'Platform' => '400', 'Product' => 'panos' ), array( 'label' => 'PAN-OS for VM-Series', 'Platform' => 'vm', 'Product' => 'panos' ),
    array( 'label' => 'GlobalProtect Agent', 'Platform' => '3220', 'Product' => 'globalprotect' ) );
eq( array_map( function( $m ) use ( $tps ) { $t = PanwDataSupportUpdates::platformFor( $tps, $m ); return $t === null ? null : $t['label']; }, array( 'PA-3220', 'PA-3250', 'PA-440', 'PA-VM', 'PA-5410' ) ),
    array( 'PAN-OS for the PA-3220 Special', 'PAN-OS for the PA-3200 Platform', 'PAN-OS for the PA-400 Platform', 'PAN-OS for VM-Series', null ), 'updates: the PAN-OS platform of a model (its series; never another product)' );
// base images (x.y.0 - or the first of x.y when x.y.0 is gone) and the latest of each x.y; also a platform without preferred releases (end of life)
$vers = array( '9.0.17', '8.1.0', '9.0.1-h2', '8.1.25-h3', '9.0.1', '8.1.0-h1', '8.1.25', '10.0.3-h1', '10.0.3-h4' );
$m = PanwDataSupportUpdates::mark( array_map( function( $v ) { return array( 'version' => $v ); }, $vers ), 'software' );
$u4 = $upd->query( array( 'kind' => 'software', 'content' => 'PAN-OS for the PA-3200 Platform', 'release' => 'base' ), $sess, function() {}, 0, 50 );
$u5 = $upd->query( array( 'kind' => 'dynamic', 'content' => 'apps + threats', 'release' => 'latest' ), $sess, function() {}, 0, 50 );
$e = '';
try { $upd->query( array( 'kind' => 'dynamic', 'release' => 'base' ), $sess, function() {}, 0, 50 ); } catch( InvalidArgumentException $x ) { $e = $x->getMessage(); }
eq( array( array_combine( $vers, array_column( $m, 'mark' ) ), array_column( $u4['rows'], 'mark' ), array_column( $u5['rows'], 'mark' ), strpos( $e, 'base images are software releases' ) !== FALSE ),
    array( array( '9.0.17' => 'latest', '8.1.0' => 'base', '9.0.1-h2' => '', '8.1.25-h3' => 'latest', '9.0.1' => 'base', '8.1.0-h1' => '', '8.1.25' => '', '10.0.3-h1' => 'base', '10.0.3-h4' => 'latest' ),
        array( 'base, latest', 'base, latest' ), array( 'latest' ), TRUE ),
    'updates: base images (9.0.0 gone: 9.0.1; only hotfixes: the first), latest of each x.y, release=base / latest; dynamic: no base images' );
$GLOBALS['portalMock']['calls'] = array();
$sso = new PanwSso( $sess );
list( $path, $bytes, $sha ) = PanwDataSupportUpdates::download( $sso, '', 'software', '120', 'PanOS_3200-11.2.4', $tmp . '/dl' );
$dlCall = array_values( array_filter( $GLOBALS['portalMock']['calls'], function( $c ) { return strpos( $c[1], '/api/ExternalServices/GetDownloadUrl' ) === 0; } ) );
eq( array( basename( $path ), $bytes, $sha === hash_file( 'sha256', $path ), is_file( $path . '.part' ), $dlCall[0][3]['FolderName'] ?? null, $dlCall[0][3]['ContentType'] ?? null ),
    array( 'PanOS_3200-11.2.4', strlen( str_repeat( 'IMAGE-PanOS_3200-11.2.4-', 50 ) ), TRUE, FALSE, 'software', 'SOFTWARE' ),
    'updates: download of a software image - the signed address of the portal, the file, its SHA-256 as the portal\'s' );
// the address request as the portal wants it (recorded 2026-12-08): the ids in the query; a dynamic update with its label
list( $pathD ) = PanwDataSupportUpdates::download( $sso, '', 'dynamic', '100', 'panupv2-all-contents-9183-10399', $tmp . '/dl' );
$dlCalls = array_values( array_filter( $GLOBALS['portalMock']['calls'], function( $c ) { return strpos( $c[1], '/api/ExternalServices/GetDownloadUrl' ) === 0; } ) );
// Antivirus / WildFire (recorded 2026-12-08): ContentType of the entry (VIRUS), folder virus
list( $pathV ) = PanwDataSupportUpdates::download( $sso, '', 'dynamic', '101', 'panup-all-antivirus-5768-6296', $tmp . '/dl' );
$dlCallsV = array_values( array_filter( $GLOBALS['portalMock']['calls'], function( $c ) { return strpos( $c[1], '/api/ExternalServices/GetDownloadUrl' ) === 0; } ) );
eq( array( basename( $pathV ), array_intersect_key( end( $dlCallsV )[3] ?? array(), array_flip( array( 'FolderName', 'ContentType', 'Label' ) ) ) ),
    array( 'panup-all-antivirus-5768-6296', array( 'FolderName' => 'virus', 'ContentType' => 'VIRUS', 'Label' => 'Antivirus' ) ),
    'updates: download of an antivirus update - ContentType of its entry, folder virus (as the page)' );
$portal = PanwSupportPortal::open( $sso, '' );
$err = '';
try { $portal->downloadUrl( 'software', array( 'Platform' => null, 'Product' => null ), array( 'fileName' => 'PanOS_x' ) ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( array( basename( $pathD ), $dlCalls[1][3] ?? null, $err ),
    array( 'panupv2-all-contents-9183-10399', array( 'FileName' => 'panupv2-all-contents-9183-10399', 'FolderName' => 'content', 'Platform' => null, 'Product' => null, 'ContentType' => 'CONTENT', 'Label' => 'Apps + Threats' ),
        'support portal: no download address for PanOS_x (HTTP 400: bad body)' ),
    'updates: GetDownloadUrl?userAccountId=&supportAccountId= (as the page), the body of a dynamic update; an error names the reason of the portal' );
$err = null;
try { $sso->download( 'https://downloads.paloaltonetworks.com/software/x?__gda__=sig1', $tmp . '/dl/bad', str_repeat( '0', 64 ) ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( array( strpos( (string)$err, 'SHA-256' ) !== FALSE, file_exists( $tmp . '/dl/bad' ), file_exists( $tmp . '/dl/bad.part' ) ), array( TRUE, FALSE, FALSE ),
    'updates: a file with another SHA-256 than the portal\'s - removed, an error' );
$err = null;
try { $sso->download( 'https://evil.example.com/x', $tmp . '/dl/evil' ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( strpos( (string)$err, 'only https of downloads.paloaltonetworks.com' ) !== FALSE, TRUE, 'updates: downloads only from downloads.paloaltonetworks.com' );
$err = null;
try { PanwDataSupportUpdates::download( $sso, '', 'software', '120', 'NotInTheList', $tmp . '/dl' ); } catch( InvalidArgumentException $e ) { $err = $e->getMessage(); }
eq( strpos( (string)$err, 'not in the list' ) !== FALSE, TRUE, 'updates: only a file of the list' );

// CSV of a table (the command line csv-out= and the export of the config viewer)
$csv = PanwData::csv( array( 'columns' => array( 'a' => 'A', 'b' => 'B "x"' ), 'rows' => array( array( 'a' => "one\ntwo", 'b' => '=1+1' ), array( 'a' => array( 'p', 'q' ), 'b' => TRUE ) ) ) );
eq( $csv, "\xEF\xBB\xBF" . "A,\"B \"\"x\"\"\"\n\"one\ntwo\",'=1+1\n\"p, q\",yes\n", 'CSV: header of the labels, a line break stays in its field, no formula, lists joined' );
PanwSso::$testClient = null;

// the command line: sso=login (password, choice and code typed), the website with the session of the key store
$home = $tmp . '/home';
@mkdir( $home, 0700, TRUE );
$mockState = $tmp . '/sso-cli.json';
file_put_contents( $mockState, json_encode( array( 'password' => 'Secret-pw-1', 'code' => '123456', 'okta' => array(), 'tv' => array(), 'log' => array(), 'searches' => array(),
    'answer' => array( 'url_filtering' => array( array( 'url' => 'example.com', 'category' => 'Computer-And-Internet-Info', 'risk_level' => 'Low Risk' ) ) ) ) ) );
$cliIn = function( string $args, string $stdin ) use ( $home, $mockState ) {
    $p = proc_open( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( dirname( __FILE__ ) . '/../utils/pan-os-php.php' ) . ' type=panw-data ' . $args . ' 2>&1',
        array( 0 => array( 'pipe', 'r' ), 1 => array( 'pipe', 'w' ) ), $pipes, null,
        array( 'HOME' => $home, 'PATH' => (string)getenv( 'PATH' ), 'PANOSPHP_PANW_SSO_TEST' => realpath( dirname( __FILE__ ) . '/panw_sso_mock.php' ), 'PANOSPHP_PANW_SSO_MOCK_STATE' => $mockState ) );
    fwrite( $pipes[0], $stdin );
    fclose( $pipes[0] );
    $out = stream_get_contents( $pipes[1] );
    return array( proc_close( $p ), $out );
};
list( $rc0, $out0 ) = $cliIn( 'source=threat-vault-web search=example.com', '' );
list( $rc, $out ) = $cliIn( 'sso=login user=sven@example.com', "Secret-pw-1\n1\n123456\n" );
$ks = (string)@file_get_contents( $home . '/.panconfkeystore' );
list( $rc2, $out2 ) = $cliIn( 'source=threat-vault-web search=example.com source_type=pan-db-url-classifications', '' );
eq( array( strpos( $out0, 'sign in first - pan-os-php type=panw-data sso=login' ) !== FALSE, $rc, strpos( $out, 'signed in at Palo Alto Networks as sven@example.com' ) !== FALSE,
        strpos( $out, 'Secret-pw-1' ), strpos( $ks, 'panw-sso-session:sso1.' ) !== FALSE, strpos( $ks, 'Secret-pw-1' ), $rc2, strpos( $out2, 'Computer-And-Internet-Info' ) !== FALSE ),
    array( TRUE, 0, TRUE, FALSE, TRUE, FALSE, 0, TRUE ), 'cli: sso=login (password, factor, code typed) - session in the key store; the website with it' );
list( $rc3, $out3 ) = $cliIn( 'sso=forget', '' );
$ks = (string)@file_get_contents( $home . '/.panconfkeystore' );
eq( array( $rc3, strpos( $ks, 'panw-sso' ) ), array( 0, FALSE ), 'cli: sso=forget' );

// the command line of the support portal: licence files of a device, the Updates page, a download (stand-in of the portal)
$pState = $tmp . '/portal-cli.json';
file_put_contents( $pState, json_encode( array( 'signed' => TRUE, 'assets' => 3, 'base' => 0, 'calls' => array() ) ) );
file_put_contents( $home . '/.panconfkeystore', 'panw-sso-session:sso1.' . base64_encode( '{"cookies":[]}' ) . "\n" );
$cliP = function( string $args ) use ( $home, $pState ) {
    $p = proc_open( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( dirname( __FILE__ ) . '/../utils/pan-os-php.php' ) . ' type=panw-data ' . $args . ' 2>&1',
        array( 0 => array( 'pipe', 'r' ), 1 => array( 'pipe', 'w' ) ), $pipes, null,
        array( 'HOME' => $home, 'PATH' => (string)getenv( 'PATH' ), 'PANOSPHP_PANW_SSO_TEST' => realpath( dirname( __FILE__ ) . '/panw_sso_portal_mock.php' ),
            'PANOSPHP_PANW_SSO_MOCK_STATE' => $home . '/sso-mock.json', 'PANOSPHP_PANW_PORTAL_MOCK_STATE' => $pState ) );
    fclose( $pipes[0] );
    $out = stream_get_contents( $pipes[1] );
    return array( proc_close( $p ), $out );
};
$cs = escapeshellarg( $tmp . '/cli-store' );
list( $rcS, $outS ) = $cliP( 'source=support-assets sync store=' . $cs );
list( $rcD, $outD ) = $cliP( 'source=support-devices store=' . $cs . ' search=fw-2' );
list( $rcL, $outL ) = $cliP( 'source=support-devices licences serial=012345678902 store=' . $cs . ' outdir=' . escapeshellarg( $tmp . '/cli-lic' ) );
list( $rcU, $outU ) = $cliP( 'source=support-updates kind=dynamic content=Antivirus' );
list( $rcU2, $outU2 ) = $cliP( 'source=support-updates kind=software release=preferred' );
list( $rcW, $outW ) = $cliP( 'source=support-updates download kind=dynamic content=' . escapeshellarg( 'Apps + Threats' ) . ' file=panupv2-all-contents-9183-10399 outdir=' . escapeshellarg( $tmp . '/cli-dl' ) );
eq( array( $rcS, strpos( $outS, '3 assets' ) !== FALSE, $rcD, strpos( $outD, 'Threat Prevention - until 2027-06-13' ) !== FALSE, $rcL,
        is_file( $tmp . '/cli-lic/012345678902/lic-7021.key' ), strpos( $outL, 'Premium Support' ), $rcU, $rcU2, strpos( $outU2, '11.1.6-h1' ) !== FALSE, strpos( $outU2, '11.2.4' ),
        $rcW, is_file( $tmp . '/cli-dl/panupv2-all-contents-9183-10399' ), strpos( $outW, 'as the portal' ) !== FALSE, strpos( $outW, '__gda__' ) ),
    array( 0, TRUE, 0, TRUE, 0, TRUE, FALSE, 0, 0, TRUE, FALSE, 0, TRUE, TRUE, FALSE ),
    'cli: devices with their licences from the copy, the licence files of a device into a folder, the Updates page (dynamic / software, preferred), a download - the signed address never printed' );
// the releases of a firewall model on the command line (its platform)
list( $rcM, $outM ) = $cliP( 'source=support-updates kind=software model=PA-3220 release=base-latest' );
list( $rcM2, $outM2 ) = $cliP( 'source=support-updates kind=software model=PA-7050' );
eq( array( $rcM, strpos( $outM, 'PanOS_3200-11.2.4' ) !== FALSE, strpos( $outM2, 'no PAN-OS platform of PA-7050' ) !== FALSE ), array( 0, TRUE, TRUE ),
    'cli: support-updates model= (the platform of the model)' );
// ---- new features and changes to default behavior per PAN-OS version
$fs = $tmp . '/feat/docs.paloaltonetworks.com';
$fput = function( string $path, string $html ) use ( $fs ) { @mkdir( dirname( $fs . $path ), 0755, TRUE ); file_put_contents( $fs . $path, $html ); };
$T = '/content/techdocs/en_US/';
$fput( $T . 'ngfw/release-notes/12-1.html', '<html><body><ul><li class="version-switcher-version" data-toc-path-switcher="/content/techdocs/en_US/ngfw/release-notes/12-1" data-toc-version-label="12.1"></li>'
    . '<li class="version-switcher-version" data-toc-path-switcher="/content/techdocs/en_US/pan-os/11-2/pan-os-release-notes" data-toc-version-label="11.2"></li>'
    . '<li class="version-switcher-version" data-toc-path-switcher="/content/techdocs/en_US/pan-os/10-2/pan-os-release-notes" data-toc-version-label="10.2 (EoL)"></li></ul></body></html>' );
// 12.1: the page of the changes is linked from its parent (another address); the row with the release in brackets
$fput( $T . 'ngfw/release-notes/12-1/changes-to-default-behavior.html', '<html><body><a href="/content/techdocs/en_US/ngfw/release-notes/12-1/changes-to-default-behavior/changes-to-default-behavior-in-pan-os-12-1-x.html">x</a>'
    . '<a href="/content/techdocs/en_US/ngfw/release-notes/12-1/defaults/changes-to-default-behavior-in-pan-os-12-1.html">Changes to Default Behavior in PAN-OS 12.1</a></body></html>' );
$fput( $T . 'ngfw/release-notes/12-1/defaults/changes-to-default-behavior-in-pan-os-12-1.html', '<html><body><table><tr class="row rowsep"><th class="entry">Feature</th><th class="entry">Change</th></tr>'
    . '<tr class="row"><td class="entry"><div class="p"><b class="ph b">Example protocol default</b></div>(<tt class="ph tt">PAN-OS 12.1.2 and later releases</tt>)</td>'
    . '<td class="entry relcol"><div class="p">The default changes from A to B.</div><ul class="ul"><li class="li">Without a setting B is used.</li><li class="li">Option C is removed.</li></ul></td></tr></table></body></html>' );
// 11.2: at its address; a row without a release in brackets
$fput( $T . 'pan-os/11-2/pan-os-release-notes/changes-to-default-behavior/changes-to-default-behavior-in-pan-os-11-2.html', '<html><body><table><tr><th>Feature</th><th>Change</th></tr>'
    . '<tr class="row"><td class="entry"><div class="p"><b>Example timer</b></div></td><td class="entry"><div class="p">In 11.2.2 and earlier the timer is one second.</div><div class="p">In 11.2.3 and later it is 30 seconds.</div></td></tr></table></body></html>' );
// ---- licences: the part numbers of a price list, the overview of the licences, where the data comes from
// a synthetic price list as text in the layout of its pages (what pdf-text.py gives): header, rows with part number
// and prices, a description over several lines (the lines before its row), a part number without a price
$priceList = function( float $factor, array $more = array(), string $top = '' ) {
    $out = $top . "   Group          Product                       Model     Part Name                       Description                                   USD Global Price    CAD Global Price\n";
    $row = function( string $g, string $p, string $m, string $sku, array $desc, float $usd ) use ( &$out, $factor ) {
        foreach( array_slice( $desc, 0, -1 ) as $d )
            $out .= str_repeat( ' ', 82 ) . $d . "\n";
        $out .= sprintf( "%-13s  %-28s  %-8s  %-30s  %-44s  %s      \$%s\n", $g, $p, $m, $sku, $desc[count( $desc ) - 1], rtrim( rtrim( number_format( $usd * $factor, 2, '.', '' ), '0' ), '.' ), number_format( $usd * $factor * 1.37, 2 ) );
    };
    foreach( array( 'PA-9410' => 100, 'PA-9420' => 200, 'PA-9450' => 900 ) as $m => $base )
    {
        $row( 'Product', 'Platforms', $m, 'PAN-' . $m, array( 'Palo Alto Networks ' . $m ), $base * 10 );
        foreach( array( 'ATP' => 'Advanced Threat Prevention', 'AWF' => 'Advanced Wildfire', 'ADVURL' => 'Advanced URL Filtering', 'ADNS' => 'Advanced DNS Security' ) as $code => $name )
            foreach( array( '' => 1, '-3YR' => 2.7, '-HA2' => 0.9, '-R' => 1 ) as $sfx => $f )
                $row( 'Subscription', $name, $m, 'PAN-' . $m . '-' . $code . $sfx, array( $m . ', ' . $name . ' subscription,', ( $sfx === '-3YR' ? '3 years (36 months)' : '1 year (12 months)' ) . ', term.' ), $base * $f );
        $row( 'Subscription', 'Subscription Bundle', $m, 'PAN-' . $m . '-BND-PRECISIONAI', array( $m . ', Precision AI Network Security', 'Subscription Bundle (Advanced Threat Prevention,', 'Advanced URL Filtering, Advanced Wildfire and', 'Advanced DNS Security), 1 years (12 months) term' ), $base * 3 );
        $row( 'Support', 'Premium Support', $m, 'PAN-SVC-PREM-' . substr( $m, 3 ), array( 'Premium support year 1, ' . $m ), $base * 0.7 );
        $row( 'Subscription', 'Lab', $m, 'PAN-' . $m . '-LAB', array( 'Palo Alto Networks ' . $m . ' Lab Unit' ), $base * 4 );
    }
    $row( 'Subscription', 'Threat Prevention', 'PA-9020', 'PAN-PA-9020-TP', array( 'PA-9020, Threat Prevention subscription, 1 year' ), 50 );
    $out .= sprintf( "%-13s  %-28s  %-8s  %-30s\n", 'Subscription', 'Threat Prevention', 'PA-9020', 'PAN-PA-9020-TP-LONG-PART-NUMBER-' );
    foreach( $more as $x )
        $row( $x[0], $x[1], $x[2], $x[3], array( $x[4] ), $x[5] );
    return $out;
};
PanwData::source( 'licences' );
// a PDF made here (two rows, a description over two lines, columns close to each other)
exec( 'python3 -c "import pypdf" 2>&1', $pyOut, $pyRc );
if( $pyRc !== 0 )
    echo "skip the PDF of a price list: python3 without pypdf\n";
else
{
    $c = '';
    foreach( array( array( 750, array( 'Group', 'Product', 'Model', 'Part Name', 'Description', 'USD Global Price', 'CAD Global Price' ) ),
        array( 738, array( 4 => 'Rack kit (4 post) for' ) ), array( 728, array( 'HW Accessory', 'Accessories', 'PA-9410', 'PAN-PA-9410-RACK4', 'one PA-9410', '180', '$245.96' ) ),
        array( 716, array( 'Subscription', 'DLP', 'PA-9410', 'PAN-PA-9410-DLP', 'PA-9410, DLP, 1 year', '1200', '$1,639.70' ) ) ) as $l )
        foreach( $l[1] as $k => $v )
            $c .= 'BT /F1 8 Tf ' . array( 20, 80, 150, 210, 320, 450, 540 )[$k] . ' ' . $l[0] . ' Td (' . addcslashes( $v, '()\\' ) . ") Tj ET\n";
    $pdf = "%PDF-1.4\n";
    $at = array();
    foreach( array( '<</Type/Catalog/Pages 2 0 R>>', '<</Type/Pages/Kids[3 0 R]/Count 1>>', '<</Type/Page/Parent 2 0 R/MediaBox[0 0 620 800]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>',
        '<</Length ' . strlen( $c ) . ">>stream\n" . $c . 'endstream', '<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding/WinAnsiEncoding>>' ) as $k => $o )
    {
        $at[] = strlen( $pdf );
        $pdf .= ( $k + 1 ) . " 0 obj" . $o . " endobj\n";
    }
    $x = strlen( $pdf );
    $pdf .= "xref\n0 6\n0000000000 65535 f \n" . implode( '', array_map( function( $o ) { return sprintf( "%010d 00000 n \n", $o ); }, $at ) ) . "trailer<</Size 6/Root 1 0 R>>\nstartxref\n" . $x . "\n%%EOF\n";
    $pr = PanwDataLicences::parse( PanwDataLicences::pdfText( $pdf ) );
    eq( array( $pr['columns'], $pr['rows'], $pr['skipped'] ), array( array( 'USD', 'CAD' ), array(
        array( 'group' => 'HW Accessory', 'product' => 'Accessories', 'model' => 'PA-9410', 'sku' => 'PAN-PA-9410-RACK4', 'description' => 'Rack kit (4 post) for one PA-9410', 'prices' => array( 'USD' => 180.0, 'CAD' => 245.96 ) ),
        array( 'group' => 'Subscription', 'product' => 'DLP', 'model' => 'PA-9410', 'sku' => 'PAN-PA-9410-DLP', 'description' => 'PA-9410, DLP, 1 year', 'prices' => array( 'USD' => 1200.0, 'CAD' => 1639.7 ) ) ), 0 ), 'licences: the rows of a PDF' );
    $err = '';
    try { PanwDataLicences::pdfText( '%PDF-1.4 broken' ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
    eq( strpos( $err, 'price list: the PDF can not be read (1)' ), 0, 'licences: a broken PDF is named, nothing is taken from it' );
}
$pl = PanwDataLicences::parse( $priceList( 1 ) );
eq( array( $pl['columns'], count( $pl['rows'] ), $pl['skipped'], $pl['effective'], $pl['rows'][17], $pl['rows'][1]['prices'] ),
    array( array( 'USD', 'CAD' ), 61, 1, '', array( 'group' => 'Subscription', 'product' => 'Subscription Bundle', 'model' => 'PA-9410', 'sku' => 'PAN-PA-9410-BND-PRECISIONAI',
        'description' => 'PA-9410, Precision AI Network Security Subscription Bundle (Advanced Threat Prevention, Advanced URL Filtering, Advanced Wildfire and Advanced DNS Security), 1 years (12 months) term',
        'prices' => array( 'USD' => 300.0, 'CAD' => 411.0 ) ), array( 'USD' => 100.0, 'CAD' => 137.0 ) ),
    'licences: the rows of a price list - the price columns by their currency, a description over several lines, a part number without a price is counted' );
$an = function( string $sku, string $model, string $product = '', string $group = 'Subscription', string $d = '' ) { $a = PanwDataLicences::analyse( $sku, $model, $product, $group, $d );
    return $a['kind'] . '|' . $a['licence'] . '|' . $a['code'] . '|' . $a['term'] . '|' . ( $a['renewal'] ? 'R' : '' ) . ( $a['ha'] ? 'H' : '' ) . '|' . $a['variant'] . '|' . count( $a['includes'] ); };
eq( array( $an( 'PAN-PA-9410-ATP-HA2-3YR-R', 'PA-9410' ), $an( 'PAN-PA-9410-TP', 'PA-9410' ), $an( 'PAN-PA-9410-DLP-LAB', 'PA-9410' ), $an( 'PAN-PA-9410', 'PA-9410', 'Platforms', 'Product' ),
        $an( 'PAN-SVC-PREM-9410-5YR', 'PA-9410', 'Premium Support', 'Support' ), $an( 'PAN-PA-9410-BND-NFR4', 'PA-9410', 'NFR' ), $an( 'PAN-PA-9410-VSYS-5', 'PA-9410', 'Accessories' ),
        $an( 'PAN-PA-9410-SPR', 'PA-9410', 'Spares' ), $an( 'PAN-XYZ-NEW', 'Prisma', 'Something New' ),
        PanwDataLicences::analyse( 'PAN-PA-9410-BND-X', 'PA-9410', 'Subscription Bundle', 'Subscription', 'PA-9410, Some Bundle (Advanced Threat Prevention, Advanced Wildfire and Device Security ), 1 year' )['includes'] ),
    array( 'Subscription|Advanced Threat Prevention|ATP|3|RH||4', 'Subscription|Threat Prevention|TP|1|||3', 'Subscription|Enterprise Data Loss Prevention|DLP|1||Lab|2', 'Hardware|Platform||0|||0',
        'Support|Premium Support|PREM|5|||0', 'Bundle|NFR bundle|BND-NFR4|1||NFR|0', 'Other|Virtual systems|VSYS-5|0|||0', 'Spare|Spares|SPR|0|||0', 'Subscription|Something New||1|||0',
        array( 'Advanced Threat Prevention', 'Advanced WildFire', 'Device Security' ) ),
    'licences: what a part number says - licence, term, renewal, HA pair, lab / NFR; what a subscription covers (our catalogue); a bundle holds what its description lists; an unknown licence keeps the name of the list' );
$plSite = $tmp . '/pl-site';
@mkdir( $plSite . '/lists.example.org/a', 0755, TRUE );
file_put_contents( $plSite . '/lists.example.org/a/list-1.txt', $priceList( 1 ) );
file_put_contents( $plSite . '/lists.example.org/a/list-2.txt', $priceList( 1.1, array( array( 'Subscription', 'Advanced Threat Prevention', 'PA-9460', 'PAN-PA-9460-ATP', 'PA-9460, Advanced Threat Prevention subscription, 1 year', 700 ) ), "   Effective Date: 07/01/2099\n" ) );
file_put_contents( $plSite . '/lists.example.org/a/short.txt', "  Group   Product   Model   Part Name   Description   USD Price\nSubscription   X   PA-1   PAN-PA-1-ATP   one   5\n" );
$plFetch = PanwData::folderFetcher( $plSite );
$errOf = function( callable $f ): string { try { $f(); } catch( Exception $e ) { return $e->getMessage(); } return ''; };
$t0 = time();
$m = PanwData::update( $tmp . '/cache-pl', 'licences', $plFetch, array( 'start' => array( 'https://lists.example.org/a/list-1.txt', 'https://lists.example.org/a/list-2.txt' ) ) );
eq( array( $m['rows'], array_map( function( $s ) { return array( $s['n'], $s['url'], $s['effective'], $s['rows'], strlen( $s['sha256'] ) ); }, $m['sources'] ), $m['sources'][0]['fetched'] >= $t0, count( $m['warnings'] ),
        strpos( $errOf( function() use ( $tmp, $plFetch ) { PanwData::update( $tmp . '/cache-pl2', 'licences', $plFetch, array( 'start' => array( 'https://lists.example.org/a/short.txt' ) ) ); } ), 'no price list found (1 part numbers' ) !== FALSE ),
    array( 62, array( array( 1, 'https://lists.example.org/a/list-1.txt', '', 61, 64 ), array( 2, 'https://lists.example.org/a/list-2.txt', '2099-07-01', 62, 64 ) ), TRUE, 2, TRUE ),
    'licences: update - where the data comes from and when it was downloaded is kept per list (address, time, SHA-256, effective date, part numbers); a file without a price list is refused' );
$t = PanwData::table( $tmp . '/cache-pl', 'licences', array( 'view' => 'part numbers', 'model' => 'PA-9410', 'licence' => 'ATP' ) );
eq( array( $t['total'], array_map( function( $r ) { return $r['sku'] . ' ' . $r['term'] . ' ' . $r['renewal'] . ' ' . $r['ha'] . ' ' . $r['usd'] . ' ' . $r['cad'] . ' ' . $r['change']; }, $t['rows'] ),
        preg_replace( '/\d{4}-\d{2}-\d{2}$/', 'DAY', $t['rows'][0]['source'] ), $t['rows'][0]['includes'][0],
        PanwData::table( $tmp . '/cache-pl', 'licences', array( 'view' => 'part numbers', 'change' => 'only in list 2' ) )['rows'][0]['source'] === 'lists.example.org · list-2.txt · downloaded ' . gmdate( 'Y-m-d' ) . ' · effective 2099-07-01' ),
    array( 4, array( 'PAN-PA-9410-ATP 1 no  100 137 price changed', 'PAN-PA-9410-ATP-3YR 3 no  270 369.9 price changed', 'PAN-PA-9410-ATP-HA2 1 no yes 90 123.3 price changed', 'PAN-PA-9410-ATP-R 1 yes  100 137 price changed' ),
        'lists.example.org · list-1.txt · downloaded DAY', 'Antivirus', TRUE ),
    'licences: the part numbers of a model and licence - price of the first list that has it, what differs between two lists, every row names its list and the day of the download' );
$t = PanwData::table( $tmp . '/cache-pl', 'licences', array( 'model' => 'PA-9420' ) );
$ov = array_column( $t['rows'], null, 'licence' );
eq( array( array_keys( $t['columns'] )[0], array_keys( $ov ), $ov['Advanced Threat Prevention']['replaces'], $ov['Advanced Threat Prevention']['bundles'], $ov['Advanced Threat Prevention']['usd_from'],
        $ov['Precision AI Network Security bundle']['includes'], $ov['Advanced WildFire']['code'], PanwData::table( $tmp . '/cache-pl', 'licences' )['rows'][0]['models'],
        array_column( PanwData::table( $tmp . '/cache-pl', 'licences', array( 'q' => 'antivirus' ) )['rows'], 'licence' ), PanwData::table( $tmp . '/cache-pl', 'licences', array( 'kind' => 'Support' ) )['total'] ),
    array( 'family', array( 'Precision AI Network Security bundle', 'Advanced DNS Security', 'Advanced Threat Prevention', 'Advanced URL Filtering', 'Advanced WildFire', 'Premium Support' ),
        'Threat Prevention', array( 'Precision AI Network Security bundle' ), 200.0, array( 'Advanced Threat Prevention', 'Advanced URL Filtering', 'Advanced WildFire', 'Advanced DNS Security' ), 'AWF',
        array( 'PA-9410', 'PA-9420', 'PA-9450' ), array( 'Advanced Threat Prevention', 'Threat Prevention' ), 1 ),
    'licences: the overview (the default view) - one row per licence of the part numbers the filters leave: what it covers, what it replaced, its bundles, its models, the price of one year' );
// the whole list: a product line (Prisma Access, XSIAM ...) one row per licence - its part number without term / renewal
// / HA / lab, a short name from its description; family filter (series of the firewalls / product line); a product
// written with one blank before the model ("Partner Enabled 4-Hour Premium Support PA-9410") is split
file_put_contents( $plSite . '/lists.example.org/a/list-3.txt', $priceList( 1, array(
    array( 'Subscription', 'Prisma Access', 'Prisma Access', 'PAN-PRISMA-ACCESS-MU-ENTERPRISE', 'Prisma Access User Enterprise Edition includes private app access, per user per year', 175 ),
    array( 'Subscription', 'Prisma Access', 'Prisma Access', 'PAN-PRISMA-ACCESS-MU-ENTERPRISE-3YR', 'Prisma Access User Enterprise Edition includes private app access, 3 years', 470 ),
    array( 'Subscription', 'Prisma Access', 'Prisma Access', 'PAN-PRISMA-ACCESS-MU-ENTERPRISE-LAB', 'Prisma Access User Enterprise Edition for LAB, per user', 35 ),
    array( 'Subscription', 'Prisma Access', 'Prisma Access', 'PAN-PRISMA-ACCESS-CASB', 'Prisma Access NG-CASB add-on (users), per user per year', 140 ),
    array( 'Subscription', 'XSIAM', 'XSIAM', 'PAN-XSIAM-BASE-GB', 'XSIAM Base daily ingestion in GB', 400 ),
    array( 'Support', '', 'Partner Enabled 4-Hour Premium Support PA-9410', 'PAN-SVC-B4HR-9410', '1 year (12 months), term.', 66 ) ) ) );
PanwData::update( $tmp . '/cache-pl3', 'licences', $plFetch, array( 'start' => array( 'https://lists.example.org/a/list-3.txt' ) ) );
$ov3 = PanwData::table( $tmp . '/cache-pl3', 'licences', array( 'family' => 'Prisma Access' ) );
$sup3 = PanwData::table( $tmp . '/cache-pl3', 'licences', array( 'view' => 'part numbers', 'q' => 'PAN-SVC-B4HR-9410' ) )['rows'][0];
eq( array( array_map( function( $r ) { return $r['family'] . ' | ' . $r['product'] . ' | ' . $r['licence'] . ' | ' . $r['code'] . ' | ' . $r['skus'] . ' | ' . $r['usd_from']; }, $ov3['rows'] ),
        PanwData::table( $tmp . '/cache-pl3', 'licences' )['total'], array_column( PanwData::table( $tmp . '/cache-pl3', 'licences' )['choices']['family'], 'label' ),
        array( $sup3['model'], $sup3['product'], $sup3['code'], $sup3['family'] ), PanwData::table( $tmp . '/cache-pl3', 'licences', array( 'family' => 'PA-9400 Series', 'kind' => 'Support' ) )['total'] ),
    array( array( 'Prisma Access | Prisma Access | Prisma Access NG-CASB add-on (users) | PAN-PRISMA-ACCESS-CASB | 1 | 140', 'Prisma Access | Prisma Access | Prisma Access User Enterprise Edition includes private app access | PAN-PRISMA-ACCESS-MU-ENTERPRISE | 2 | 175' ),
        11, array( 'PA-9000 Series (1)', 'PA-9400 Series (61)', 'Prisma Access (4)', 'XSIAM (1)' ), array( 'PA-9410', 'Partner Enabled 4-Hour Premium Support', 'B4HR', 'PA-9400 Series' ), 2 ),
    'licences: the whole list - a licence of a product line per part number (term / lab not apart), family filter and its values, a product and model in one field split' );

// the model: itself (PA-941 is not PA-9410), "PA-94*" every model that starts so; -3Y as -3YR
eq( array( PanwData::table( $tmp . '/cache-pl', 'licences', array( 'view' => 'part numbers', 'model' => 'PA-941' ) )['total'], PanwData::table( $tmp . '/cache-pl', 'licences', array( 'view' => 'part numbers', 'model' => 'pa-9410' ) )['total'],
        PanwData::table( $tmp . '/cache-pl', 'licences', array( 'view' => 'part numbers', 'model' => 'PA-94*' ) )['total'], $an( 'PAN-PA-9410-SAAS-INLINE-3Y-R', 'PA-9410' ), $an( 'PAN-SVC-4HR-PLAT-9410', 'PA-9410', '4-hr Platinum Support', 'Support' ) ),
    array( 0, 20, 61, 'Subscription|SaaS Security Inline|SAAS-INLINE|3|R||2', 'Support|4-hr Platinum Support|4HR-PLAT|1|||0' ),
    'licences: the model filter (exact, PA-94*: the models that start so); a term written -3Y; the level of a support part number' );
// the matrix model x licence: the main product, per licence / support level the price of one year for one device
$mx = PanwData::table( $tmp . '/cache-pl', 'licences', array( 'view' => 'matrix' ) );
eq( array( array_keys( $mx['columns'] ), $mx['total'], $mx['rows'][0], PanwData::table( $tmp . '/cache-pl', 'licences', array( 'view' => 'matrix', 'q' => '9450' ) )['rows'][0]['model'] ),
    array( array( 'model', 'series', 'platform', 'ADNS', 'ADVURL', 'ATP', 'AWF', 'BND-PRECISIONAI', 'support:PREM' ), 3,
        array( 'model' => 'PA-9410', 'series' => 'PA-9400 Series', 'platform' => 1000.0, 'ADNS' => 100.0, 'ADVURL' => 100.0, 'ATP' => 100.0, 'AWF' => 100.0, 'BND-PRECISIONAI' => 300.0, 'support:PREM' => 70.0 ), 'PA-9450' ),
    'licences: the matrix model x licence (models with a main product; the price of one year, one device)' );
// the composition of an offer (calc): main product, HA pair (the second device with the HA part numbers), term, the
// licences of a bundle not twice, support per device, further part numbers; what can still be added
$co = PanwData::calculate( $tmp . '/cache-pl', 'licences', array( 'model' => 'PA-9420', 'ha' => 'yes', 'quantity' => '2', 'subscriptions' => 'ATP,AWF', 'support' => 'PREM', 'extras' => 'PAN-PA-9410-LAB:1,PAN-NOT-THERE:2' ) );
$lineOf = function( array $r ) { return $r['section'] . ' ' . $r['sku'] . ' ' . $r['qty'] . ' ' . $r['usd_unit'] . ' ' . $r['usd'] . ' ' . $r['usd_ha'] . ' ' . $r['note']; };
eq( array( $co['title'], array_map( $lineOf, $co['rows'] ), array_column( $co['summary'], 'value', 'label' )['Devices'], array_column( $co['summary'], 'value', 'label' )['Total USD'], $co['warnings'] ),
    array( 'Composition: PA-9420 HA pair x 2', array(
        'Selection PAN-PA-9420 4 2000 8000  two devices per HA pair', 'Selection PAN-PA-9420-ATP 2 200 400  ', 'Selection PAN-PA-9420-ATP-HA2 2 180 360  second device of the HA pair',
        'Selection PAN-PA-9420-AWF 2 200 400  ', 'Selection PAN-PA-9420-AWF-HA2 2 180 360  second device of the HA pair', 'Selection PAN-SVC-PREM-9420 4 140 560  every device of the HA pair',
        'Selection PAN-PA-9410-LAB 1 400 400  a part number of PA-9410', 'Total    10480  ',
        'Can be added PAN-PA-9420-BND-PRECISIONAI  600   ', 'Can be added PAN-PA-9420-ADNS  200  180 HA device: PAN-PA-9420-ADNS-HA2', 'Can be added PAN-PA-9420-ADVURL  200  180 HA device: PAN-PA-9420-ADVURL-HA2' ),
        '4 (2 HA pairs)', '10,480.00', array( 'PAN-NOT-THERE: not in the price list' ) ),
    'licences: composition - HA pair x 2 (hardware and support per device, a subscription per pair: first device + HA device), further part numbers, what can be added' );
$co = PanwData::calculate( $tmp . '/cache-pl', 'licences', array( 'model' => 'PA-9410', 'term' => '3', 'subscriptions' => 'BND-PRECISIONAI,ATP' ) );
eq( array( array_map( $lineOf, array_values( array_filter( $co['rows'], function( $r ) { return $r['section'] !== 'Can be added'; } ) ) ), $co['warnings'],
        array_column( array_filter( $co['rows'], function( $r ) { return $r['section'] === 'Can be added'; } ), 'note', 'sku' ) ),
    array( array( 'Selection PAN-PA-9410 1 1000 1000  ', 'Selection PAN-PA-9410-ATP-3YR 1 270 270  ', 'Total    1270  ' ),
        array( 'BND-PRECISIONAI: no part number for PA-9410, 3 years in the price list' ),
        array( 'PAN-PA-9410-ADNS-3YR' => '', 'PAN-PA-9410-ADVURL-3YR' => '', 'PAN-PA-9410-AWF-3YR' => '' ) ),
    'licences: composition - a licence the list has not for the term: a warning; what can be added is of that term' );
$co = PanwData::calculate( $tmp . '/cache-pl', 'licences', array( 'model' => 'PA-9410', 'subscriptions' => 'BND-PRECISIONAI,ATP', 'ha' => 'yes', 'renewal' => 'no' ) );
eq( array( array_column( array_filter( $co['rows'], function( $r ) { return $r['section'] === 'Selection'; } ), 'note', 'sku' ), $co['warnings'],
        array_column( array_filter( $co['rows'], function( $r ) { return $r['section'] === 'Can be added'; } ), 'note', 'sku' ) ),
    array( array( 'PAN-PA-9410' => 'two devices per HA pair', 'PAN-PA-9410-BND-PRECISIONAI' => 'second device of the HA pair - the list has no HA part number: full price' ),
        array( 'Precision AI Network Security bundle: no HA part number in the list - the second device at full price', 'Advanced Threat Prevention is part of Precision AI Network Security bundle - not added a second time' ),
        array( 'PAN-PA-9410-ADNS' => 'part of Precision AI Network Security bundle', 'PAN-PA-9410-ADVURL' => 'part of Precision AI Network Security bundle', 'PAN-PA-9410-AWF' => 'part of Precision AI Network Security bundle', 'PAN-SVC-PREM-9410' => '' ) ),
    'licences: composition - a bundle: its licences not a second time (and marked in what can be added); no HA part number of a bundle: full price, a warning' );
$co = PanwData::calculate( $tmp . '/cache-pl', 'licences', array( 'model' => 'PA-9020', 'subscriptions' => 'TP' ) );
$form = PanwData::source( 'licences' )->calcForm( $tmp . '/cache-pl/licences' );
eq( array( array_column( array_filter( $co['rows'], function( $r ) { return $r['section'] === 'Selection'; } ), 'sku' ), $co['warnings'], array_column( $form['model']['choices'], 'value' ),
        array_column( $form['subscriptions']['choices'], 'value' ), $form['product']['choices'][0]['for'],
        $errOf( function() use ( $tmp ) { PanwData::calculate( $tmp . '/cache-pl', 'licences', array( 'model' => 'PA-9410', 'product' => 'PAN-PA-9420' ) ); } ),
        $errOf( function() use ( $tmp ) { PanwData::calculate( $tmp . '/cache-pl', 'licences', array() ); } ) ),
    array( array( 'PAN-PA-9020-TP' ), array( 'PA-9020: no main product in the price list (end of sale?) - licences and support only' ), array( 'PA-9020', 'PA-9410', 'PA-9420', 'PA-9450', 'PA-9460' ),
        array( 'BND-PRECISIONAI', 'ADNS', 'ATP', 'ADVURL', 'AWF', 'TP' ), array( 'PA-9410' ),
        'product: PAN-PA-9420 is no main product of PA-9410 (PAN-PA-9410)', 'model: choose a model (model=PA-440)' ),
    'licences: composition - a model without main product (end of sale: licences and support), the choices of the form, a main product of another model, no model' );
// a lab: the lab unit as main product, the lab part numbers of the licences (the lab bundle with what it holds), the
// support of the device; a licence without a lab part number: a warning
file_put_contents( $plSite . '/lists.example.org/a/list-4.txt', $priceList( 1, array(
    array( 'Subscription', 'Subscription Bundle', 'PA-9410', 'PAN-PA-9410-BND-LAB4', 'PA-9410, Lab bundle subscription (Advanced Threat Prevention, Advanced URL Filtering), 1 year', 95 ),
    array( 'Subscription', 'Device Security', 'PA-9410', 'PAN-PA-9410-DEVICE-SEC-LAB', 'PA-9410, Device Security subscription, Lab subscription 1 year (12 months), term.', 150 ) ) ) );
PanwData::update( $tmp . '/cache-pl4', 'licences', $plFetch, array( 'start' => array( 'https://lists.example.org/a/list-4.txt' ) ) );
$co = PanwData::calculate( $tmp . '/cache-pl4', 'licences', array( 'model' => 'PA-9410', 'lab' => 'yes', 'subscriptions' => 'BND-LAB4,AWF', 'support' => 'PREM' ) );
$labForm = PanwData::source( 'licences' )->calcForm( $tmp . '/cache-pl4/licences' );
eq( array( $co['title'], array_map( function( $r ) { return $r['section'] . ' ' . $r['sku'] . ' ' . $r['usd_unit'] . ' ' . implode( '+', $r['includes'] ); }, $co['rows'] ), $co['warnings'],
        array_map( function( $c ) { return $c['value'] . ( $c['lab'] ? ' lab' : '' ); }, array_values( array_filter( $labForm['product']['choices'], function( $c ) { return $c['group'] === 'PA-9410'; } ) ) ),
        $errOf( function() use ( $tmp ) { PanwData::calculate( $tmp . '/cache-pl4', 'licences', array( 'model' => 'PA-9410', 'lab' => 'yes', 'product' => 'PAN-PA-9410' ) ); } ) ),
    array( 'Composition: PA-9410 lab', array( 'Selection PAN-PA-9410-LAB 400 ', 'Selection PAN-PA-9410-BND-LAB4 95 Advanced Threat Prevention+Advanced URL Filtering', 'Selection PAN-SVC-PREM-9410 70 ', 'Total   ',
        'Can be added PAN-PA-9410-DEVICE-SEC-LAB 150 Discovery and classification of devices (IoT, OT, IT)+Risk assessment per device+Policy recommendations for the firewall' ),
        array( 'AWF: no lab part number for PA-9410, 1 year in the price list' ), array( 'PAN-PA-9410', 'PAN-PA-9410-LAB lab' ), 'product: PAN-PA-9410 is no lab unit of PA-9410 (PAN-PA-9410-LAB)' ),
    'licences: composition of a lab - the lab unit, lab bundle and lab licences, the support of the device; the lab units as main products of the form' );
// the lists of an update: given, else the ones of the last update, else the default; https only, at most 4
eq( array( PanwDataLicences::lists( array(), null ), PanwDataLicences::lists( array(), array( 'sources' => array( array( 'url' => 'https://a.example.org/x.pdf' ) ) ) ),
        PanwDataLicences::lists( array( 'default', 'https://b.example.org/y.pdf' ), null ), PanwData::source( 'licences' )->hostsFor( array( 'sources' => array( array( 'url' => 'https://a.example.org/x.pdf' ) ) ), array() ),
        $errOf( function() { PanwDataLicences::lists( array( 'http://a.example.org/x.pdf' ), null ); } ), $errOf( function() { PanwDataLicences::lists( array( 'https://a.example.org/x,y.pdf' ), null ); } ),
        $errOf( function() { PanwDataLicences::lists( array( 'https://a.b.cd/1', 'https://a.b.cd/2', 'https://a.b.cd/3', 'https://a.b.cd/4', 'https://a.b.cd/5' ), null ); } ),
        PanwData::source( 'hardware' )->hostsFor( null, array( 'https://x.example.org/' ) ), PanwData::source( 'licences' )->startOption(), PanwData::source( 'hardware' )->startOption() ),
    array( array( PanwDataLicences::URL ), array( 'https://a.example.org/x.pdf' ), array( PanwDataLicences::URL, 'https://b.example.org/y.pdf' ), array( 'a.example.org' ),
        'price list: an https:// address of a file, not "http://a.example.org/x.pdf"', 'price list: an https:// address of a file, not "https://a.example.org/x,y.pdf"', 'price list: at most 4 lists',
        array( 'docs.paloaltonetworks.com', 'www.paloaltonetworks.com' ), TRUE, FALSE ),
    'licences: the lists of an update (start=, else the lists of the last update, else the default; "default"), their hosts; another source keeps its hosts' );
$m = PanwData::update( $tmp . '/cache-pl', 'licences', $plFetch );
eq( array_column( $m['sources'], 'url' ), array( 'https://lists.example.org/a/list-1.txt', 'https://lists.example.org/a/list-2.txt' ), 'licences: an update without start= reads the lists of the last update' );

// the New Features site: cards (12.1: two, 11.2: one, 10.2: not there)
$card = function( string $title, string $rel, string $upd, string $body ) {
    return '<div class="coveo-results-card"><div class="coveo-results-title-container"><h2 class="coveo-results-title">' . $title . '</h2></div>'
        . '<div class="coveo-results-dates-container"><span class="coveo-results-release-date">Release Date: ' . $rel . ' </span><span class="coveo-results-dates-separator">|</span>'
        . '<span class="coveo-results-last-update">Last Updated: ' . $upd . '</span></div><div class="coveo-results-content"><div class="coveo-results-content-excerpts"><section class="section"><p> </p>' . $body . '</section></div></div>'
        . '<div class="tags"><a href="https://docs.paloaltonetworks.com/search?x=1">PAN-OS 12.1</a></div></div>';
};
$fput( '/ngfw/new-features/by-version/panos/12-1', '<html><body><h1>New Features - PAN-OS - 12.1</h1>'
    . $card( 'Example Feature One', 'August 2025', 'May 2026', '<p>The NGFW can now do one thing. See <a href="https://docs.paloaltonetworks.com/ngfw/admin/one">the guide</a>.</p><p>A second paragraph.</p>' )
    . $card( 'Example Feature Two', 'March 2026', 'March 2026', '<p>Another thing.</p>' ) . '</body></html>' );
$fput( '/ngfw/new-features/by-version/panos/11-2', '<html><body>' . $card( 'Example Feature Old', 'May 2024', 'May 2026', '<p>Old thing.</p>' ) . '</body></html>' );
$froot = $tmp . '/cache-feat';
$meta = PanwData::update( $froot, 'panos-features', PanwData::folderFetcher( $tmp . '/feat' ), array( 'start' => array( 'https://docs.paloaltonetworks.com' . $T . 'ngfw/release-notes/12-1.html' ) ) );
$t = PanwData::table( $froot, 'panos-features', array(), 0, 100 );
$by = array();
foreach( $t['rows'] as $r )
    $by[] = $r['panos'] . '|' . $r['kind'] . '|' . $r['feature'] . '|' . $r['applies'] . '|' . $r['date'];
eq( $by, array( '12.1|changed default|Example protocol default|PAN-OS 12.1.2 and later releases|', '12.1|new feature|Example Feature One||August 2025 / May 2026', '12.1|new feature|Example Feature Two||March 2026',
        '11.2|changed default|Example timer||', '11.2|new feature|Example Feature Old||May 2024 / May 2026' ),
    'features: per version the changed defaults (the release in brackets as "applies to") and the new features (released / updated); 10.2: nothing found - left out' );
eq( array( $t['rows'][0]['text'], $t['rows'][1]['text'], $t['rows'][1]['url'], $t['rows'][2]['url'], $t['rows'][0]['url'] ),
    array( "The default changes from A to B.\n- Without a setting B is used.\n- Option C is removed.", "The NGFW can now do one thing. See the guide.\nA second paragraph.", 'https://docs.paloaltonetworks.com/ngfw/admin/one',
        'https://docs.paloaltonetworks.com/ngfw/new-features/by-version/panos/12-1', 'https://docs.paloaltonetworks.com' . $T . 'ngfw/release-notes/12-1/defaults/changes-to-default-behavior-in-pan-os-12-1.html' ),
    'features: the text one line per paragraph / list item, the link of a feature (else the page), the page of the changes (found from its parent)' );
eq( array( array_column( PanwData::table( $froot, 'panos-features', array( 'panos' => '11.2' ) )['rows'], 'feature' ), PanwData::table( $froot, 'panos-features', array( 'kind' => 'changed default' ) )['total'],
        array_column( $t['choices']['panos'] ?? array(), 'label' ) ),
    array( array( 'Example timer', 'Example Feature Old' ), 2, array( 'PAN-OS 12.1 (3)', 'PAN-OS 11.2 (2)' ) ), 'features: filter version / kind, the versions for the drop-down' );
list( $rc, $out ) = $cli( 'source=panos-features dir=' . escapeshellarg( $froot ) . ' kind=' . escapeshellarg( 'changed default' ) . ' panos=12.1' );
eq( array( $rc, strpos( $out, 'Example protocol default' ) !== FALSE, strpos( $out, 'Option C is removed.' ) !== FALSE, strpos( $out, 'Example timer' ) ), array( 0, TRUE, TRUE, FALSE ),
    'features, cli: filter kind / version, the text below the row' );

// ---- export / import of all sources (one zip with the date of the export)
$rootOf = function( string $sid ) use ( $root, $id, $root9, $tmp ): string { return $sid === $id ? $root : ( $sid === 'hardware' ? $root9 : $tmp . '/none' ); };
$ex = $tmp . '/export.zip';
$at = gmmktime( 8, 30, 0, 12, 1, 2026 );
$m = PanwData::export( $ex, $rootOf, array( 'by' => 'tester' ), $at );
$z = new ZipArchive(); $z->open( $ex );
$names = array(); for( $i = 0; $i < $z->numFiles; $i++ ) $names[] = $z->getNameIndex( $i );
$z->close();
eq( array( $m['kind'], $m['date'], array_keys( $m['sources'] ), $m['sources'][$id]['updated'] === PanwData::meta( $root, $id )['updated'], in_array( 'export.json', $names, TRUE ),
        count( preg_grep( '#^(threat-vault|threat-vault-web)/#', $names ) ), count( preg_grep( '#^hardware/data/.*\.(png|jpg|gif)$#', $names ) ) > 0, PanwData::exportName( $at ) ),
    array( PanwData::EXPORT_KIND, '2026-12-01T08:30:00Z', array( $id, 'hardware' ), TRUE, TRUE, 0, TRUE, 'panw-data-export-2026-12-01-083000Z.zip' ),
    'export: every source with data (with pictures), the date of the export and of each source; never Threat Vault' );
$err = null;
try { PanwData::export( $tmp . '/empty-export.zip', function( $sid ) use ( $tmp ) { return $tmp . '/none'; } ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( array( strpos( (string)$err, 'nothing to export' ) !== FALSE, is_file( $tmp . '/empty-export.zip' ) ), array( TRUE, FALSE ), 'export: no data - an error, no file' );
$r = PanwData::import( $ex, $tmp . '/imp', array(), array( 'by' => 'tester' ) );
eq( array( $r['date'], $r['sources'][$id]['state'], $r['sources']['hardware']['state'], PanwData::table( $tmp . '/imp', $id )['total'], PanwData::meta( $tmp . '/imp', 'hardware' )['origin'],
        PanwData::meta( $tmp . '/imp', $id )['by'], PanwData::meta( $tmp . '/imp', $id )['updated'], count( glob( $tmp . '/imp/.import-*' ) ) ),
    array( '2026-12-01T08:30:00Z', 'installed', 'installed', PanwData::table( $root, $id )['total'], 'import (export of 2026-12-01T08:30:00Z)', 'tester', PanwData::meta( $root, $id )['updated'], 0 ),
    'import: every source of the export, its date kept, origin names the export; no work folder left' );
$r = PanwData::import( $ex, $tmp . '/imp', array( 'newer' => TRUE ) );
eq( array( $r['sources'][$id]['state'], $r['sources']['hardware']['state'] ), array( 'older', 'older' ), 'import newer: the installed data is as new - kept' );
$r = PanwData::import( $ex, $tmp . '/imp2', array( 'only' => array( 'hardware' ) ) );
eq( array( $r['sources'][$id]['state'], $r['sources']['hardware']['state'], PanwData::meta( $tmp . '/imp2', $id ) ), array( 'not selected', 'installed', null ), 'import only=hardware' );
// a broken export: one source with a file that is no JSON - nothing is replaced
$bad = function( callable $change ) use ( $ex, $tmp ): string {
    $f = $tmp . '/bad-' . bin2hex( random_bytes( 3 ) ) . '.zip';
    copy( $ex, $f );
    $z = new ZipArchive(); $z->open( $f ); $change( $z ); $z->close();
    return $f;
};
$before = PanwData::meta( $tmp . '/imp', $id )['serial'];
$errs = array();
foreach( array(
    'no JSON' => function( $z ) { $z->addFromString( 'hardware/data/zz.json', 'nope' ); },
    'not part of an export' => function( $z ) { $z->addFromString( 'keys/panconfkeystore.json', '{}' ); },
    'asked live' => function( $z ) { $m = json_decode( $z->getFromName( 'export.json' ), TRUE ); $m['sources']['threat-vault-web'] = array(); $z->addFromString( 'export.json', json_encode( $m ) ); $z->addFromString( 'threat-vault-web/meta.json', '{}' ); },
    'not an export' => function( $z ) { $z->deleteName( 'export.json' ); },
    'format' => function( $z ) { $m = json_decode( $z->getFromName( 'export.json' ), TRUE ); $m['format'] = 99; $z->addFromString( 'export.json', json_encode( $m ) ); },
) as $want => $change )
{
    $err = null;
    try { PanwData::import( $bad( $change ), $tmp . '/imp' ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
    $errs[] = strpos( (string)$err, $want ) !== FALSE ? $want : 'got: ' . $err;
}
eq( array( $errs, PanwData::meta( $tmp . '/imp', $id )['serial'], count( glob( $tmp . '/imp/.import-*' ) ) ),
    array( array( 'no JSON', 'not part of an export', 'asked live', 'not an export', 'format' ), $before, 0 ),
    'import refused: a file that is no JSON, a file outside the sources, Threat Vault, no export.json, a newer format - nothing replaced' );
$r = PanwData::import( $bad( function( $z ) { $m = json_decode( $z->getFromName( 'export.json' ), TRUE ); $m['sources']['later-source'] = array( 'updated' => 1 ); $z->addFromString( 'export.json', json_encode( $m ) );
    $z->addFromString( 'later-source/meta.json', '{}' ); } ), $tmp . '/imp3' );
eq( array( $r['sources']['later-source']['state'], $r['sources']['hardware']['state'] ), array( 'unknown', 'installed' ), 'import: a source of a newer release is skipped' );
$err = null;
try { PanwData::import( $zip, $tmp . '/imp' ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
eq( strpos( (string)$err, 'a zip of one source: upload it in its tab' ) !== FALSE, TRUE, 'import: a zip of one source (pack) - the hint' );
// command line
@mkdir( $tmp . '/exp-dir' );
foreach( array( $id => $root, 'hardware' => $root9 ) as $sid => $from )
    exec( 'cp -r ' . escapeshellarg( $from . '/' . $sid ) . ' ' . escapeshellarg( $tmp . '/exp-dir/' ) );
@mkdir( $tmp . '/cli-export' );
list( $rc, $out ) = $cli( 'export=' . escapeshellarg( $tmp . '/cli-export' ) . ' dir=' . escapeshellarg( $tmp . '/exp-dir' ) );
$made = glob( $tmp . '/cli-export/panw-data-export-*Z.zip' );
list( $rc2, $out2 ) = $cli( 'import=' . escapeshellarg( (string)( $made[0] ?? '' ) ) . ' dir=' . escapeshellarg( $tmp . '/cli-imp' ) );
list( $rc3, $out3 ) = $cli( 'import=' . escapeshellarg( (string)( $made[0] ?? '' ) ) . ' newer source=hardware dir=' . escapeshellarg( $tmp . '/cli-imp' ) );
eq( array( $rc, count( $made ), strpos( $out, 'exported 2 sources' ) !== FALSE, $rc2, preg_match( '/hardware\s+installed/', $out2 ), PanwData::meta( $tmp . '/cli-imp', $id ) !== null,
        $rc3, preg_match( '/hardware\s+older/', $out3 ), preg_match( '/' . preg_quote( $id, '/' ) . '\s+not selected/', $out3 ) ),
    array( 0, 1, TRUE, 0, 1, TRUE, 0, 1, 1 ), 'cli: export=<folder> (file name with the date), import=, import= newer source=' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    print " - " . $f . "\n";
exit( count( $failed ) ? 1 : 0 );
