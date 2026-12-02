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
 * The archive of firewall data (lib/resources/panw-archive/firewalls.json) - a small page on this computer for the
 * maintainer: an overview of every firewall (which have values: product comparison now / copy of 2021 / archive, which
 * have data ports, which have nothing) and per model a form next to the PDF of Palo Alto Networks the values are taken
 * from. Save writes the archive file of the repository (commit it as usual).
 *
 *   php -S 127.0.0.1:8095 utils/develop/panw-archive/index.php
 *
 * Environment (all optional):
 *   PANOSPHP_PANW_DATA_DIR  PANW data to compare with (e.g. an export of the viewer: pan-os-php type=panw-data import=<zip> dir=<folder>)
 *   PANW_ARCHIVE_CHECK      a local JSON file with values to check against ({ "PA-3050": { "label": "value", … }, … }) - shown, never saved
 *   PANW_ARCHIVE_FILE       another archive file (tests); PANW_ARCHIVE_CACHE: folder for the PDFs (default .cache/ here, not in git)
 *   PANW_ARCHIVE_PAGES      tests: the PDFs from a folder (<folder>/<host>/<path>) instead of the internet
 */
$repo = dirname( __DIR__, 3 );
require_once $repo . '/lib/misc-classes/PanwDataArchive.php';

// only this computer (also against DNS rebinding: the Host header)
$host = strtolower( (string)preg_replace( '/:\d+$/', '', (string)( $_SERVER['HTTP_HOST'] ?? '' ) ) );
if( PHP_SAPI !== 'cli-server' || !in_array( $host, array( '127.0.0.1', 'localhost', '[::1]' ), TRUE ) )
{
    http_response_code( 403 );
    print 'only on this computer: php -S 127.0.0.1:8095 utils/develop/panw-archive/index.php';
    exit;
}
session_start();
if( empty( $_SESSION['csrf'] ) )
    $_SESSION['csrf'] = bin2hex( random_bytes( 16 ) );

$archiveFile = (string)( getenv( 'PANW_ARCHIVE_FILE' ) ?: PanwDataArchive::path() );
$dataDir = rtrim( (string)( getenv( 'PANOSPHP_PANW_DATA_DIR' ) ?: PanwData::path() ), '/' );
$cache = rtrim( (string)( getenv( 'PANW_ARCHIVE_CACHE' ) ?: __DIR__ . '/.cache' ), '/' );

function h( $s ): string
{
    return htmlspecialchars( (string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' );
}

function self_url( array $q ): string
{
    return '/?' . http_build_query( $q );
}

/** a document of Palo Alto Networks (https, *.paloaltonetworks.com) */
function panw_url( string $u ): bool
{
    return PanwDataArchive::https( $u ) && (bool)preg_match( '/(^|\.)paloaltonetworks\.com$/i', (string)parse_url( $u, PHP_URL_HOST ) );
}

// ------------------------------------------------------------------ the data: comparison, copy of 2021, hardware, check

$features = array();
$products = array();
$pcFile = $dataDir . '/product-comparison/data/product-comparison.json';
if( is_file( $pcFile ) && is_array( $pc = json_decode( (string)file_get_contents( $pcFile ), TRUE ) ) )
{
    foreach( (array)( $pc['features'] ?? array() ) as $f )
        if( is_array( $f ) && isset( $f['key'], $f['name'] ) )
            $features[] = array( 'key' => (string)$f['key'], 'name' => (string)$f['name'], 'group' => (string)( $f['group'] ?? '' ) );
    foreach( (array)( $pc['products'] ?? array() ) as $p )
        if( is_array( $p ) && isset( $p['name'] ) && in_array( $p['data'] ?? '', array( 'current', 'gone' ), TRUE ) )
            $products[(string)$p['name']] = $p;
}
$byKey = array_column( $features, 'name', 'key' );
$copy = PanwDataArchive::copy2021( $repo );
$hardware = array();
if( PanwData::meta( $dataDir, 'hardware' ) !== null )
    foreach( PanwData::table( $dataDir, 'hardware', array( 'kind' => 'Firewall' ), 0, 5000 )['rows'] as $r )
        $hardware[$r['model']] = $r;
$check = array();
if( ( $cf = (string)getenv( 'PANW_ARCHIVE_CHECK' ) ) !== '' && is_file( $cf ) && is_array( $cj = json_decode( (string)file_get_contents( $cf ), TRUE ) ) )
    foreach( $cj as $m => $vals )
        if( is_array( $vals ) && strpos( (string)$m, '_' ) !== 0 )
            $check[(string)$m] = $vals;
try
{
    $archive = PanwDataArchive::load( $archiveFile );
}
catch( RuntimeException $e )
{
    http_response_code( 500 );
    print h( $e->getMessage() );
    exit;
}

/** the values of the comparison of a model by the name of their row */
function compare_values( array $p, array $byKey ): array
{
    $out = array();
    foreach( (array)( $p['values'] ?? array() ) as $k => $v )
        if( isset( $byKey[$k] ) && trim( (string)$v ) !== '' && $v !== '-' )
            $out[mb_strtolower( $byKey[$k] )] = (string)$v;
    return $out;
}

function lower_keys( array $a ): array
{
    $out = array();
    foreach( $a as $k => $v )
        $out[mb_strtolower( (string)$k )] = is_array( $v ) ? (string)( $v['value'] ?? '' ) : (string)$v;
    return $out;
}

// ------------------------------------------------------------------ the PDF (a copy here, the same origin as the page)

$a = (string)( $_GET['a'] ?? '' );
if( $a === 'pdf' )
{
    $u = (string)( $_GET['u'] ?? '' );
    if( !panw_url( $u ) )
    {
        http_response_code( 400 );
        print 'only documents of Palo Alto Networks (https://…paloaltonetworks.com/…)';
        exit;
    }
    if( !is_dir( $cache ) )
        mkdir( $cache, 0700, TRUE );
    $file = $cache . '/' . sha1( $u ) . '.pdf';
    if( !is_file( $file ) )
    {
        try
        {
            $pages = (string)getenv( 'PANW_ARCHIVE_PAGES' );
            $bytes = ( $pages !== '' ? PanwData::folderFetcher( $pages ) : PanwData::fetcher( 120, 62914560 ) )( $u );
        }
        catch( Throwable $e )
        {
            http_response_code( 502 );
            print '<p>' . h( $e->getMessage() ) . '</p><p><a target="_blank" rel="noopener noreferrer" href="' . h( $u ) . '">open it directly</a></p>';
            exit;
        }
        if( strncmp( $bytes, '%PDF', 4 ) !== 0 )
        {
            http_response_code( 415 );
            print '<p>not a PDF (an HTML page?) - <a target="_blank" rel="noopener noreferrer" href="' . h( $u ) . '">open it directly</a></p>';
            exit;
        }
        file_put_contents( $file, $bytes );
    }
    header( 'Content-Type: application/pdf' );
    header( 'Content-Disposition: inline; filename="' . preg_replace( '/[^A-Za-z0-9._-]/', '_', basename( (string)parse_url( $u, PHP_URL_PATH ) ) ) . '"' );
    header( 'X-Content-Type-Options: nosniff' );
    header( 'Content-Length: ' . filesize( $file ) );
    readfile( $file );
    exit;
}

// ------------------------------------------------------------------ save

$saved = '';
if( $_SERVER['REQUEST_METHOD'] === 'POST' && $a === 'save' )
{
    if( !hash_equals( $_SESSION['csrf'], (string)( $_POST['csrf'] ?? '' ) ) )
    {
        http_response_code( 403 );
        print 'the form is too old - reload the page';
        exit;
    }
    $m = (string)( $_GET['m'] ?? '' );
    if( !preg_match( '/^PA-\d{2,4}[A-Z0-9-]*$/', $m ) )
    {
        http_response_code( 400 );
        print 'model?';
        exit;
    }
    $sources = array();
    foreach( (array)( $_POST['src_url'] ?? array() ) as $i => $u )
    {
        $u = trim( (string)$u );
        if( $u !== '' && panw_url( $u ) )
            $sources[] = array( 'title' => trim( (string)( $_POST['src_title'][$i] ?? '' ) ), 'url' => $u );
    }
    $values = array();
    foreach( (array)( $_POST['label'] ?? array() ) as $i => $label )
        $values[(string)$label] = array( 'value' => (string)( $_POST['value'][$i] ?? '' ), 'source' => (string)( $_POST['vsrc'][$i] ?? '' ), 'page' => (string)( $_POST['page'][$i] ?? '' ) );
    // the values frozen from PANW data are not sent by the form (read only): they stay as they are
    $oldEntry = $archive['models'][$m] ?? array();
    foreach( (array)( $oldEntry['values'] ?? array() ) as $label => $v )
        if( !isset( $values[(string)$label] ) && is_array( $v ) && isset( $v['source'] ) && (string)$v['source'] !== ''
            && preg_match( PanwDataArchive::FROZEN_TITLES, (string)( $oldEntry['sources'][(int)$v['source']]['title'] ?? '' ) ) )
            $values[(string)$label] = $v;
    $new = trim( (string)( $_POST['new_label'] ?? '' ) );
    if( $new !== '' )
        $values[$new] = array( 'value' => (string)( $_POST['new_value'] ?? '' ), 'source' => (string)( $_POST['new_vsrc'] ?? '' ), 'page' => (string)( $_POST['new_page'] ?? '' ) );
    $archive['models'][$m] = array( 'family' => (string)( $_POST['family'] ?? '' ), 'sources' => $sources, 'values' => $values,
        'ports' => (string)( $_POST['ports'] ?? '' ), 'ports_source' => array( 'source' => (string)( $_POST['ports_src'] ?? '' ), 'page' => (string)( $_POST['ports_page'] ?? '' ) ),
        'note' => (string)( $_POST['note'] ?? '' ), 'updated' => date( 'Y-m-d' ),
        // checked against the documents: the date (kept while the box stays ticked)
        'checked' => !empty( $_POST['checked'] ) ? ( (string)( $archive['models'][$m]['checked'] ?? '' ) ?: date( 'Y-m-d' ) ) : '' );
    $clean = PanwDataArchive::clean( $archive );
    // a model without anything left: out of the archive
    if( isset( $clean['models'][$m] ) && !count( $clean['models'][$m]['values'] ) && !isset( $clean['models'][$m]['ports'] ) && !count( $clean['models'][$m]['sources'] ) )
        unset( $clean['models'][$m] );
    PanwDataArchive::save( $clean, $archiveFile );
    header( 'Location: ' . self_url( array( 'a' => 'edit', 'm' => $m, 'saved' => '1' ) + ( isset( $_GET['doc'] ) ? array( 'doc' => (string)$_GET['doc'] ) : array() ) ) );
    exit;
}

// ------------------------------------------------------------------ freeze: everything PANW data has into the archive

if( $_SERVER['REQUEST_METHOD'] === 'POST' && $a === 'freeze' )
{
    if( !hash_equals( $_SESSION['csrf'], (string)( $_POST['csrf'] ?? '' ) ) )
    {
        http_response_code( 403 );
        print 'the form is too old - reload the page';
        exit;
    }
    list( $frozen, $c ) = PanwDataArchive::freeze( $archive, $dataDir, $repo );
    PanwDataArchive::save( $frozen, $archiveFile );
    header( 'Location: ' . self_url( array( 'frozen' => $c['models'] . ' models (' . $c['new'] . ' new), ' . $c['values'] . ' values of the comparison, ' . $c['ports'] . ' with data ports, ' . $c['copy'] . ' values of the copy of 2021' ) ) );
    exit;
}

// ------------------------------------------------------------------ the models and their state

$models = array();
$add = function( string $m, string $family = '' ) use ( &$models ) {
    if( !preg_match( '/^PA-\d{2,4}[A-Z0-9-]*$/', $m ) )
        return;
    $models[$m] = $models[$m] ?? array( 'family' => '' );
    if( $models[$m]['family'] === '' && $family !== '' )
        $models[$m]['family'] = $family;
};
foreach( PanwDataArchive::LEGACY as $m => $f )
    $add( $m, $f );
foreach( $archive['models'] as $m => $e )
    $add( (string)$m, (string)( $e['family'] ?? '' ) );
foreach( $products as $m => $p )
    $add( (string)$m, (string)( $p['series'] ?? '' ) );
foreach( $copy as $m => $v )
    $add( (string)$m );
foreach( $hardware as $m => $r )
    $add( (string)$m, (string)$r['family'] );
foreach( $check as $m => $v )
    $add( (string)$m );
uksort( $models, function( $x, $y ) { return PanwData::versionKey( $x ) <=> PanwData::versionKey( $y ) ?: strcmp( $x, $y ); } );
$state = function( string $m ) use ( $products, $copy, $archive, $hardware, $check, $byKey ) {
    $cmp = isset( $products[$m] ) ? count( compare_values( $products[$m], $byKey ) ) : 0;
    $arc = count( (array)( $archive['models'][$m]['values'] ?? array() ) );
    $ports = !empty( $hardware[$m]['ports'] ) ? 'hardware reference' : ( !empty( $archive['models'][$m]['ports'] ) ? 'archive' : '' );
    return array( 'checked' => (string)( $archive['models'][$m]['checked'] ?? '' ), 'compare' => $cmp, 'gone' => ( $products[$m]['data'] ?? '' ) === 'gone', 'copy' => count( $copy[$m] ?? array() ), 'archive' => $arc, 'ports' => $ports,
        'check' => count( $check[$m] ?? array() ), 'state' => (string)( $hardware[$m]['state'] ?? '' ), 'eol' => (string)( $hardware[$m]['end_of_life'] ?? '' ),
        'values' => $cmp + $arc + count( $copy[$m] ?? array() ) > 0 );
};

$css = 'body{font:14px system-ui,sans-serif;margin:0;color:#1d2433}header{padding:10px 16px;background:#f4f6f9;border-bottom:1px solid #d8dde6}'
    . 'main{padding:12px 16px}table{border-collapse:collapse}td,th{border-bottom:1px solid #e3e7ee;padding:4px 8px;text-align:left;vertical-align:top}'
    . 'th{background:#fafbfc;position:sticky;top:0}.miss{color:#b42318;font-weight:600}.ok{color:#1a7f37}.muted{color:#667085}.warn{color:#8a6d00}'
    . 'a.btn,button{display:inline-block;padding:4px 10px;border:1px solid #c5ccd8;border-radius:4px;background:#fff;color:inherit;text-decoration:none;cursor:pointer;font:inherit}'
    . 'a.btn.on{background:#1d4ed8;color:#fff;border-color:#1d4ed8}button.primary{background:#1d4ed8;color:#fff;border-color:#1d4ed8}'
    . '.split{display:grid;grid-template-columns:minmax(560px,1fr) 1fr;height:calc(100vh - 54px)}.left{overflow:auto;padding:12px 16px;border-right:1px solid #d8dde6}'
    . '.right{display:flex;flex-direction:column}.right iframe{flex:1;border:0;width:100%}.docs{padding:6px 10px;border-bottom:1px solid #d8dde6;display:flex;gap:6px;flex-wrap:wrap}'
    . 'input[type=text]{font:inherit;padding:2px 4px;border:1px solid #c5ccd8;border-radius:3px}td input.v{width:130px}td input.p{width:44px}textarea{font:12px ui-monospace,monospace;width:100%}'
    . 'tr.grp th{background:#eef2f7;position:static}.cmp{font-size:12px}.diff{background:#fff4ce}tr.known input.v{background:#f1f3f6;color:#555;border-color:#dde2ea}td.from{font-size:12px;white-space:nowrap}';

$head = function( string $title ) use ( $css ) {
    print '<!DOCTYPE html><html><head><meta charset="utf-8"><title>' . h( $title ) . '</title><style>' . $css . '</style></head><body>'
        . '<header><strong>PANW archive</strong> · <a href="/">all firewalls</a> · <span class="muted">' . h( $title ) . '</span></header>';
};

// ------------------------------------------------------------------ the form of one model, next to the PDF

if( $a === 'edit' )
{
    $m = (string)( $_GET['m'] ?? '' );
    if( !isset( $models[$m] ) && !preg_match( '/^PA-\d{2,4}[A-Z0-9-]*$/', $m ) )
    {
        http_response_code( 404 );
        print 'unknown model';
        exit;
    }
    $e = $archive['models'][$m] ?? array();
    $family = (string)( $e['family'] ?? ( $models[$m]['family'] ?? '' ) );
    $sources = (array)( $e['sources'] ?? array() );
    // suggestions: known documents of the family, the PDF of the hardware reference
    $sugg = array_merge( PanwDataArchive::KNOWN_SOURCES[$family] ?? array(), array_map( function( $l ) { return array( 'title' => $l['text'], 'url' => $l['url'] ); },
        array_values( array_filter( (array)( $hardware[$m]['links'] ?? array() ), function( $l ) { return panw_url( (string)( $l['url'] ?? '' ) ) && preg_match( '/\.pdf(\?|$)/i', (string)$l['url'] ); } ) ) ) );
    foreach( $sugg as $s )
        if( !in_array( $s['url'], array_column( $sources, 'url' ), TRUE ) && !count( $e ) )
            $sources[] = $s;
    $doc = isset( $_GET['doc'] ) ? (int)$_GET['doc'] : 0;
    $cmp = isset( $products[$m] ) ? compare_values( $products[$m], $byKey ) : array();
    $cp = lower_keys( $copy[$m] ?? array() );
    $ck = lower_keys( $check[$m] ?? array() );
    $vals = (array)( $e['values'] ?? array() );
    // the rows: those of the comparison (by group), then the copy of 2021, then the labels of the archive
    $rows = array();
    foreach( $features as $f )
        $rows[mb_strtolower( $f['name'] )] = array( 'label' => $f['name'], 'group' => $f['group'] ?: 'Other' );
    $copyLabels = array();
    foreach( $copy as $cv )
        foreach( array_keys( $cv ) as $l )
            $copyLabels[$l] = TRUE;
    foreach( array_keys( $copyLabels ) as $l )
        if( !isset( $rows[mb_strtolower( $l )] ) )
            $rows[mb_strtolower( $l )] = array( 'label' => $l, 'group' => 'Rows of the copy of 2021' );
    foreach( array_keys( $vals ) as $l )
        if( !isset( $rows[mb_strtolower( $l )] ) )
            $rows[mb_strtolower( $l )] = array( 'label' => $l, 'group' => 'Rows of the archive' );
    $head( $m );
    print '<div class="split"><div class="left">';
    if( isset( $_GET['saved'] ) )
        print '<p class="ok">saved in ' . h( basename( dirname( $archiveFile ) ) . '/' . basename( $archiveFile ) ) . ' - commit it as usual</p>';
    print '<form method="post" action="' . h( self_url( array( 'a' => 'save', 'm' => $m, 'doc' => $doc ) ) ) . '">'
        . '<input type="hidden" name="csrf" value="' . h( $_SESSION['csrf'] ) . '">'
        . '<h2>' . h( $m ) . '</h2><p>Family <input type="text" name="family" value="' . h( $family ) . '" size="24"> '
        . ( isset( $hardware[$m] ) ? '<span class="muted">' . h( $hardware[$m]['state'] . ( $hardware[$m]['end_of_life'] ? ', end of life ' . $hardware[$m]['end_of_life'] : '' ) ) . '</span>' : '' ) . '</p>'
        . '<h3>Documents of Palo Alto Networks</h3><table><tr><th>#</th><th>Title</th><th>Address (https://…paloaltonetworks.com/…)</th></tr>';
    for( $i = 0; $i < count( $sources ) + 2; $i++ )
        print '<tr><td>' . $i . '</td><td><input type="text" name="src_title[]" value="' . h( $sources[$i]['title'] ?? '' ) . '" size="26"></td>'
            . '<td><input type="text" name="src_url[]" value="' . h( $sources[$i]['url'] ?? '' ) . '" size="60"></td></tr>';
    print '</table>';
    $srcSelect = function( string $name, $sel ) use ( $sources ) {
        $o = '<select name="' . $name . '"><option value="">-</option>';
        foreach( $sources as $i => $s )
            $o .= '<option value="' . $i . '"' . ( (string)$sel === (string)$i ? ' selected' : '' ) . '>' . $i . '</option>';
        return $o . '</select>';
    };
    $isFrozen = function( $v ) use ( $sources ) {
        return is_array( $v ) && isset( $v['source'] ) && (string)$v['source'] !== '' && preg_match( PanwDataArchive::FROZEN_TITLES, (string)( $sources[(int)$v['source']]['title'] ?? '' ) );
    };
    print '<h3>Values</h3><p class="muted">Value as the document writes it (e.g. 4 Gbps, 250,000), the document (#) and its page. Compare: the product comparison now / the copy of 2021 / your local check file (not saved). Empty: left out.'
        . ' Grey, read only: PANW data has the value already (in the archive by Freeze, or the product comparison now / the copy of 2021 - they come in with Freeze); only the other rows are to enter.</p>'
        . '<table><tr><th>Feature</th><th>Value</th><th>#</th><th>Page</th><th class="cmp">now</th><th class="cmp">2021</th><th class="cmp">check</th></tr>';
    $group = null;
    $i = 0;
    // a model with values (archive, comparison, copy of 2021): the rows without a value below, folded ("more rows to enter")
    $hasData = count( $vals ) > 0 || count( $cmp ) > 0 || count( $cp ) > 0;
    $more = '';
    $moreGroup = null;
    $moreCount = 0;
    foreach( $rows as $lk => $r )
    {
        $v = $vals[$r['label']] ?? null;
        foreach( $vals as $vl => $vv )
            if( $v === null && mb_strtolower( $vl ) === $lk )
                $v = $vv;
        if( $hasData && (string)( $v['value'] ?? '' ) === '' && ( $cmp[$lk] ?? '' ) === '' && ( $cp[$lk] ?? '' ) === '' )
        {
            if( $r['group'] !== $moreGroup )
            {
                $moreGroup = $r['group'];
                $more .= '<tr class="grp"><th colspan="7">' . h( $moreGroup ) . '</th></tr>';
            }
            $more .= '<tr><td>' . h( $r['label'] ) . '<input type="hidden" name="label[' . $i . ']" value="' . h( $r['label'] ) . '"></td>'
                . '<td><input class="v" type="text" name="value[' . $i . ']" value="" data-row="' . $i . '"></td><td>' . $srcSelect( 'vsrc[' . $i . ']', '' ) . '</td>'
                . '<td><input class="p" type="text" name="page[' . $i . ']" value=""></td><td class="cmp"></td><td class="cmp"></td><td class="cmp">' . h( $ck[$lk] ?? '' ) . '</td></tr>';
            $i++;
            $moreCount++;
            continue;
        }
        if( $r['group'] !== $group )
        {
            $group = $r['group'];
            print '<tr class="grp"><th colspan="7">' . h( $group ) . '</th></tr>';
        }
        $val = (string)( $v['value'] ?? '' );
        $other = array_filter( array( $cmp[$lk] ?? '', $cp[$lk] ?? '', $ck[$lk] ?? '' ), 'strlen' );
        $differs = $val !== '' && count( $other ) && !in_array( $val, $other, TRUE );
        $tail = '<td class="cmp">' . h( $cmp[$lk] ?? '' ) . '</td><td class="cmp">' . h( $cp[$lk] ?? '' ) . '</td><td class="cmp">' . h( $ck[$lk] ?? '' ) . '</td></tr>';
        // a value PANW data has already (frozen into the archive, the product comparison now, the copy of 2021): shown,
        // read only, not sent - it comes into the archive with "Freeze" (a frozen one stays as it is on Save)
        $known = $v !== null && $val !== '' && $isFrozen( $v ) ? array( $val, 'frozen' . ( preg_match( '/\(([^)]*)\)/', (string)( $sources[(int)$v['source']]['title'] ?? '' ), $fm ) ? ' (' . $fm[1] . ')' : '' ) )
            : ( $val === '' && ( $cmp[$lk] ?? '' ) !== '' ? array( $cmp[$lk], 'comparison now (Freeze)' )
            : ( $val === '' && ( $cp[$lk] ?? '' ) !== '' ? array( $cp[$lk], 'copy of 2021 (Freeze)' ) : null ) );
        if( $known !== null )
        {
            print '<tr class="known' . ( $differs ? ' diff' : '' ) . '"><td>' . h( $r['label'] ) . '</td>'
                . '<td><input class="v" type="text" value="' . h( $known[0] ) . '" readonly title="' . h( $known[1] ) . '"></td><td colspan="2" class="muted from">' . h( $known[1] ) . '</td>' . $tail;
            continue;
        }
        print '<tr' . ( $differs ? ' class="diff"' : '' ) . '><td>' . h( $r['label'] ) . '<input type="hidden" name="label[' . $i . ']" value="' . h( $r['label'] ) . '"></td>'
            . '<td><input class="v" type="text" name="value[' . $i . ']" value="' . h( $val ) . '" data-row="' . $i . '"></td><td>' . $srcSelect( 'vsrc[' . $i . ']', $v['source'] ?? '' ) . '</td>'
            . '<td><input class="p" type="text" name="page[' . $i . ']" value="' . h( $v['page'] ?? '' ) . '"></td>' . $tail;
        $i++;
    }
    print '<tr class="grp"><th colspan="7">A row of its own</th></tr><tr><td><input type="text" name="new_label" placeholder="feature" size="28"></td>'
        . '<td><input class="v" type="text" name="new_value"></td><td>' . $srcSelect( 'new_vsrc', '' ) . '</td><td><input class="p" type="text" name="new_page"></td><td colspan="3"></td></tr></table>';
    if( $moreCount )
        print '<details><summary>More rows to enter - no value anywhere yet (' . $moreCount . ')</summary><table>' . $more . '</table></details>';
    // check values without a row of the form
    $rest = array();
    foreach( (array)( $check[$m] ?? array() ) as $l => $v )
        if( !isset( $rows[mb_strtolower( (string)$l )] ) )
            $rest[(string)$l] = is_array( $v ) ? (string)( $v['value'] ?? '' ) : (string)$v;
    if( count( $rest ) )
    {
        print '<details><summary>Values of the check file without a row here (' . count( $rest ) . ')</summary><table>';
        foreach( $rest as $l => $v )
            print '<tr><td>' . h( $l ) . '</td><td>' . h( $v ) . '</td></tr>';
        print '</table></details>';
    }
    $ps = (array)( $e['ports_source'] ?? array() );
    print '<h3>Data ports</h3>' . ( !empty( $hardware[$m]['ports'] ) ? '<p class="muted">The hardware reference has them (PANW data):</p><pre>' . h( $hardware[$m]['ports'] ) . '</pre>' : '' )
        . '<p class="muted">One line per range: <code>ethernet1/1-1/12: 12x RJ-45 10M/100M/1G</code>, <code>ethernet1/13-1/20: 8x SFP 1G</code>, <code>ethernet1/21-1/22: 2x SFP+ 10G (note)</code></p>'
        . '<textarea name="ports" rows="6">' . h( $e['ports'] ?? '' ) . '</textarea><p>Document ' . $srcSelect( 'ports_src', $ps['source'] ?? '' )
        . ' page <input class="p" type="text" name="ports_page" value="' . h( $ps['page'] ?? '' ) . '"></p>'
        . '<h3>Note</h3><textarea name="note" rows="2">' . h( $e['note'] ?? '' ) . '</textarea>'
        . '<p><label><input type="checkbox" name="checked" value="1"' . ( !empty( $e['checked'] ) ? ' checked' : '' ) . '> checked against the documents'
        . ( !empty( $e['checked'] ) ? ' (' . h( $e['checked'] ) . ')' : '' ) . '</label></p>'
        . '<p><button class="primary" type="submit">Save</button> <span class="muted">' . ( isset( $e['updated'] ) ? 'last saved ' . h( $e['updated'] ) : 'not in the archive yet' ) . '</span></p></form></div>';
    // the right side: the documents, the PDF
    print '<div class="right"><div class="docs">';
    foreach( $sources as $i => $s )
        print '<a class="btn' . ( $i === $doc ? ' on' : '' ) . '" href="' . h( self_url( array( 'a' => 'edit', 'm' => $m, 'doc' => $i ) ) ) . '" title="' . h( $s['url'] ) . '">' . $i . ' ' . h( $s['title'] ?: basename( (string)parse_url( $s['url'], PHP_URL_PATH ) ) ) . '</a>';
    if( !count( $sources ) )
        print '<span class="muted">No document yet - add the address of a datasheet / hardware reference (PDF) of Palo Alto Networks on the left and save.</span>';
    print '</div>';
    if( isset( $sources[$doc] ) )
        print '<iframe id="pdf" src="' . h( self_url( array( 'a' => 'pdf', 'u' => $sources[$doc]['url'] ) ) ) . '"></iframe>';
    print '</div></div>'
        // a row with a page: the PDF of its document at that page
        . '<script>document.querySelectorAll("input.v").forEach(function(inp){inp.addEventListener("focus",function(){var r=inp.dataset.row;'
        . 'var s=document.querySelector("select[name=\'vsrc["+r+"]\']"),p=document.querySelector("input[name=\'page["+r+"]\']"),f=document.getElementById("pdf");'
        . 'if(f&&s&&s.value!==""&&String(s.value)==="' . $doc . '"&&p&&p.value){var u=f.src.split("#")[0];f.src=u+"#page="+encodeURIComponent(p.value);}});});</script>';
    print '</body></html>';
    exit;
}

// ------------------------------------------------------------------ the overview

$filter = (string)( $_GET['f'] ?? 'all' );
$q = trim( (string)( $_GET['q'] ?? '' ) );
$head( 'every firewall' );
print '<main>';
if( isset( $_GET['frozen'] ) )
    print '<p class="ok">frozen into the archive: ' . h( $_GET['frozen'] ) . ' - commit lib/resources/panw-archive/firewalls.json as usual</p>';
print '<form method="post" action="' . h( self_url( array( 'a' => 'freeze' ) ) ) . '" style="float:right"><input type="hidden" name="csrf" value="' . h( $_SESSION['csrf'] ) . '">'
    . '<button type="submit"' . ( count( $products ) || count( $hardware ) ? '' : ' disabled' ) . ' title="every firewall of the product comparison (values), the data ports of the hardware references and the copy of 2021 into the archive - values entered from other documents stay">Freeze PANW data into the archive</button></form>';
print '<p>';
foreach( array( 'all' => 'all', 'missing' => 'no values', 'ports' => 'no data ports', 'archive' => 'in the archive', 'check' => 'to check', 'present' => 'with values' ) as $k => $label )
    print '<a class="btn' . ( $filter === $k ? ' on' : '' ) . '" href="' . h( self_url( array( 'f' => $k, 'q' => $q ) ) ) . '">' . h( $label ) . '</a> ';
print '<form style="display:inline" method="get"><input type="hidden" name="f" value="' . h( $filter ) . '"><input type="text" name="q" value="' . h( $q ) . '" placeholder="model / family"> <button>Search</button></form></p>'
    . '<p class="muted">Data: ' . ( count( $products ) ? count( $products ) . ' models of the product comparison' : 'no product comparison (PANOSPHP_PANW_DATA_DIR)' ) . ', '
    . ( count( $hardware ) ? count( $hardware ) . ' firewalls of the hardware' : 'no hardware' ) . ', ' . count( $copy ) . ' of the copy of 2021, ' . count( $archive['models'] ) . ' in the archive'
    . ( count( $check ) ? ', ' . count( $check ) . ' in the check file (local, not saved)' : '' ) . '.</p>'
    . '<table><tr><th>Model</th><th>Family</th><th>State</th><th>Comparison now</th><th>Copy 2021</th><th>Archive</th><th>Data ports</th><th>Check</th><th></th></tr>';
$n = 0;
foreach( $models as $m => $info )
{
    $s = $state( $m );
    if( $q !== '' && stripos( $m . ' ' . $info['family'], $q ) === FALSE )
        continue;
    if( ( $filter === 'missing' && $s['values'] ) || ( $filter === 'present' && !$s['values'] ) || ( $filter === 'ports' && $s['ports'] !== '' ) || ( $filter === 'archive' && !$s['archive'] && empty( $archive['models'][$m]['ports'] ) )
        || ( $filter === 'check' && ( !isset( $archive['models'][$m] ) || $s['checked'] !== '' ) ) )
        continue;
    $n++;
    print '<tr><td><a href="' . h( self_url( array( 'a' => 'edit', 'm' => $m ) ) ) . '">' . h( $m ) . '</a></td><td>' . h( $info['family'] ) . '</td>'
        . '<td>' . h( $s['state'] . ( $s['eol'] !== '' ? ' (' . $s['eol'] . ')' : '' ) ) . '</td>'
        . '<td>' . ( $s['compare'] ? '<span class="ok">' . $s['compare'] . ' values</span>' . ( $s['gone'] ? ' <span class="warn">no longer listed</span>' : '' ) : '<span class="muted">-</span>' ) . '</td>'
        . '<td>' . ( $s['copy'] ? $s['copy'] . ' values' : '<span class="muted">-</span>' ) . '</td>'
        . '<td>' . ( $s['archive'] ? '<span class="ok">' . $s['archive'] . ' values</span>' . ( $s['checked'] !== '' ? ' <span class="ok">checked</span>' : ' <span class="warn">to check</span>' ) : '<span class="muted">-</span>' ) . '</td>'
        . '<td>' . ( $s['ports'] !== '' ? '<span class="ok">' . h( $s['ports'] ) . '</span>' : '<span class="miss">missing</span>' ) . '</td>'
        . '<td>' . ( $s['check'] ? $s['check'] : '' ) . '</td>'
        . '<td>' . ( $s['values'] ? '' : '<span class="miss">no values</span>' ) . '</td></tr>';
}
print '</table><p class="muted">' . $n . ' firewall(s)</p></main></body></html>';
