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

require_once __DIR__ . '/PanwData.php';
require_once __DIR__ . '/panw-data/PanwDataPorts.php';

/**
 * The archive of firewall data shipped with pan-os-php (lib/resources/panw-archive/firewalls.json): the values of models
 * Palo Alto Networks no longer lists in its product comparison (PA-200, PA-500, PA-3000, PA-5000, …), entered by hand from
 * the public datasheets / hardware references (utils/develop/panw-archive: overview, form next to the PDF), and the data
 * ports of models without an HTML hardware reference. The comparison (source "product-comparison") shows them as well.
 *
 * Only values of public documents of Palo Alto Networks, each with its document and page.
 *
 *   { "format": 1, "models": { "PA-3050": { "family": "PA-3000 Series",
 *       "sources": [ { "title": "…", "url": "https://…pdf" } ],
 *       "values": { "App-ID firewall throughput": { "value": "4 Gbps", "source": 0, "page": "1" } },
 *       "ports": "ethernet1/1-1/12: 12x RJ-45 10M/100M/1G\n…", "ports_source": { "source": 1, "page": "6" },
 *       "updated": "2026-12-01", "note": "" } } }
 */
class PanwDataArchive
{
    const FORMAT = 1;
    const FILE = 'lib/resources/panw-archive/firewalls.json';
    /** models Palo Alto Networks no longer lists anywhere with their values - offered in the overview even when empty */
    const LEGACY = array(
        'PA-200' => 'PA-200', 'PA-500' => 'PA-500', 'PA-2020' => 'PA-2000 Series', 'PA-2050' => 'PA-2000 Series',
        'PA-3020' => 'PA-3000 Series', 'PA-3050' => 'PA-3000 Series', 'PA-3060' => 'PA-3000 Series',
        'PA-4020' => 'PA-4000 Series', 'PA-4050' => 'PA-4000 Series', 'PA-4060' => 'PA-4000 Series',
        'PA-5020' => 'PA-5000 Series', 'PA-5050' => 'PA-5000 Series', 'PA-5060' => 'PA-5000 Series',
        'PA-7050' => 'PA-7000 Series', 'PA-7080' => 'PA-7000 Series' );
    /** public documents known for a family (checked addresses) - more are added in the form */
    const KNOWN_SOURCES = array(
        'PA-3000 Series' => array( array( 'title' => 'PA-3000 Series spec sheet', 'url' => 'https://media.paloaltonetworks.com/documents/specsheet-pa-3000.pdf' ) ) );
    /** rows of the copy of 2021 that are no values */
    const NOT_VALUES = array( 'product_name', 'title', 'product_id', 'id', 'teaser', 'language', 'url', 'large-image-url', 'small-image-url', 'category', '---', 'A', 'B' );

    public static function path(): string
    {
        return dirname( __DIR__, 2 ) . '/' . self::FILE;
    }

    public static function empty(): array
    {
        return array( 'format' => self::FORMAT, 'about' => 'Values of firewalls Palo Alto Networks no longer lists, from its public datasheets / hardware references - every value with its document and page. Entered with utils/develop/panw-archive.', 'models' => array() );
    }

    /** the archive (a missing file: empty); an archive of a newer format: RuntimeException */
    public static function load( ?string $file = null ): array
    {
        $file = $file ?? self::path();
        if( !is_file( $file ) )
            return self::empty();
        $j = json_decode( (string)file_get_contents( $file ), TRUE );
        if( !is_array( $j ) || !is_array( $j['models'] ?? null ) )
            throw new RuntimeException( 'PANW archive: ' . $file . ' is no archive' );
        if( (int)( $j['format'] ?? 0 ) > self::FORMAT )
            throw new RuntimeException( 'PANW archive: format ' . (int)$j['format'] . ' - this pan-os-php reads format ' . self::FORMAT );
        return $j + self::empty();
    }

    /** writes the archive (checked, sorted by model, one change: one diff line) */
    public static function save( array $a, ?string $file = null ): void
    {
        $file = $file ?? self::path();
        $a = self::clean( $a );
        uksort( $a['models'], function( $x, $y ) { return PanwData::versionKey( $x ) <=> PanwData::versionKey( $y ) ?: strcmp( $x, $y ); } );
        if( !is_dir( dirname( $file ) ) && !mkdir( dirname( $file ), 0755, TRUE ) )
            throw new RuntimeException( 'PANW archive: can not create ' . dirname( $file ) );
        $tmp = $file . '.' . getmypid();
        // no model yet: an object, not a list
        $out = $a;
        if( !count( $out['models'] ) )
            $out['models'] = new stdClass();
        file_put_contents( $tmp, json_encode( $out, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n" );
        rename( $tmp, $file );
    }

    /** only what belongs into the archive: model names, https documents, text values; empty values left out */
    public static function clean( array $a ): array
    {
        $out = self::empty();
        foreach( (array)( $a['models'] ?? array() ) as $name => $m )
        {
            $name = trim( (string)$name );
            if( !preg_match( '/^PA-\d{2,4}[A-Z0-9-]*$/', $name ) || !is_array( $m ) )
                continue;
            $sources = array();
            foreach( (array)( $m['sources'] ?? array() ) as $s )
                if( is_array( $s ) && self::https( (string)( $s['url'] ?? '' ) ) )
                    $sources[] = array( 'title' => mb_substr( trim( (string)( $s['title'] ?? '' ) ), 0, 200 ), 'url' => (string)$s['url'] );
            $values = array();
            foreach( (array)( $m['values'] ?? array() ) as $label => $v )
            {
                $v = is_array( $v ) ? $v : array( 'value' => $v );
                $val = trim( (string)( $v['value'] ?? '' ) );
                if( $val === '' || trim( (string)$label ) === '' )
                    continue;
                $one = array( 'value' => mb_substr( $val, 0, 300 ) );
                if( isset( $v['source'] ) && $v['source'] !== '' && isset( $sources[(int)$v['source']] ) )
                    $one['source'] = (int)$v['source'];
                if( trim( (string)( $v['page'] ?? '' ) ) !== '' )
                    $one['page'] = mb_substr( trim( (string)$v['page'] ), 0, 20 );
                $values[mb_substr( trim( (string)$label ), 0, 200 )] = $one;
            }
            $entry = array( 'family' => mb_substr( trim( (string)( $m['family'] ?? '' ) ), 0, 100 ), 'sources' => $sources, 'values' => $values );
            $ports = trim( str_replace( "\r", '', (string)( $m['ports'] ?? '' ) ) );
            if( $ports !== '' )
            {
                $entry['ports'] = mb_substr( $ports, 0, 4000 );
                $ps = (array)( $m['ports_source'] ?? array() );
                if( isset( $ps['source'] ) && $ps['source'] !== '' && isset( $sources[(int)$ps['source']] ) )
                    $entry['ports_source'] = array( 'source' => (int)$ps['source'], 'page' => mb_substr( trim( (string)( $ps['page'] ?? '' ) ), 0, 20 ) );
            }
            // checked: the date the maintainer checked the values against the documents (empty: not checked yet)
            foreach( array( 'updated', 'checked', 'note' ) as $k )
                if( trim( (string)( $m[$k] ?? '' ) ) !== '' )
                    $entry[$k] = mb_substr( trim( (string)$m[$k] ), 0, $k === 'note' ? 2000 : 20 );
            $out['models'][$name] = $entry;
        }
        return $out;
    }

    public static function https( string $u ): bool
    {
        return (bool)preg_match( '#^https://[A-Za-z0-9.-]+(/|$)#', $u ) && !preg_match( '/\s/', $u );
    }

    /**
     * data ports written as text ("ethernet1/1-1/12: 12x RJ-45 10M/100M/1G (note)") as the list of PanwDataPorts
     * (lines that do not fit: left out)
     */
    public static function ports( string $text ): array
    {
        $out = array();
        foreach( preg_split( '/\r?\n/', $text ) as $line )
        {
            if( !preg_match( '#^\s*ethernet1/(\d+)(?:\s*-\s*(?:1/)?(\d+))?\s*:\s*(\d+)\s*x\s+([A-Za-z0-9+/-]+)(?:\s+([^()\[]*?))?\s*(?:\((.*)\))?\s*$#i', $line, $m ) )
                continue;
            $from = (int)$m[1];
            $to = isset( $m[2] ) && $m[2] !== '' ? (int)$m[2] : $from;
            if( $to < $from )
                continue;
            $types = array();
            foreach( explode( '/', strtoupper( $m[4] ) ) as $t )
                $types[] = $t === 'RJ45' ? 'RJ-45' : $t;
            $count = $to - $from + 1;
            $physical = (int)$m[3] !== $count ? (int)$m[3] : null;
            $out[] = array( 'interfaces' => 'ethernet1/' . $from . ( $to > $from ? '-1/' . $to : '' ), 'from' => $from, 'to' => $to, 'count' => $count, 'physical' => $physical,
                'types' => $types, 'connector' => in_array( 'RJ-45', $types, TRUE ) && count( $types ) > 1 ? 'combo' : ( $types === array( 'RJ-45' ) ? 'copper' : 'transceiver' ),
                'speed' => trim( (string)( $m[5] ?? '' ) ), 'notes' => isset( $m[6] ) && trim( $m[6] ) !== '' ? array_map( 'trim', explode( ';', $m[6] ) ) : array(), 'source' => 'archive' );
        }
        return $out;
    }

    const COMPARISON = 'https://www.paloaltonetworks.com/products/product-comparison';
    /** the titles of the documents a freeze writes (a value of such a document is replaced by the next freeze) */
    const FROZEN_TITLES = '/^(PANW product comparison|Hardware reference) \((as of|copy of)\b/';

    /**
     * freezes what PANW data has into the archive: every firewall (PA-…) of the product comparison of $dataDir with its
     * values (document "PANW product comparison (as of <date>)"), the data ports of the hardware references ("Hardware
     * reference (as of <date>)") and the values of the copy of 2021 ("PANW product comparison (copy of 2021)") the model
     * has nowhere else. A value entered from another document is never replaced; a value of an earlier freeze is.
     * @return array( archive, counts: models, values, ports, new )
     */
    public static function freeze( array $archive, string $dataDir, string $repo, ?string $date = null ): array
    {
        $date = $date ?? date( 'Y-m-d' );
        $counts = array( 'models' => 0, 'values' => 0, 'ports' => 0, 'new' => 0, 'copy' => 0 );
        $touched = array();
        $entry = function( string $m, string $family ) use ( &$archive, &$counts ) {
            if( !isset( $archive['models'][$m] ) )
            {
                $archive['models'][$m] = array( 'family' => $family, 'sources' => array(), 'values' => array() );
                $counts['new']++;
            }
            elseif( trim( (string)( $archive['models'][$m]['family'] ?? '' ) ) === '' && $family !== '' )
                $archive['models'][$m]['family'] = $family;
        };
        $source = function( string $m, string $title, string $url ) use ( &$archive ): int {
            $list = (array)( $archive['models'][$m]['sources'] ?? array() );
            foreach( $list as $i => $s )
                if( $s['url'] === $url && preg_match( self::FROZEN_TITLES, (string)$s['title'] ) && preg_replace( '/\(.*$/', '', (string)$s['title'] ) === preg_replace( '/\(.*$/', '', $title )
                    && ( strpos( $title, 'copy of' ) !== FALSE ) === ( strpos( (string)$s['title'], 'copy of' ) !== FALSE ) )
                {
                    $archive['models'][$m]['sources'][$i]['title'] = $title;
                    return $i;
                }
            $archive['models'][$m]['sources'][] = array( 'title' => $title, 'url' => $url );
            return count( $archive['models'][$m]['sources'] ) - 1;
        };
        // may a value of this model be (re)written: not there, or from a freeze
        $mayWrite = function( string $m, string $label ) use ( &$archive ): bool {
            $v = $archive['models'][$m]['values'][$label] ?? null;
            if( $v === null )
                return TRUE;
            $s = $archive['models'][$m]['sources'][(int)( $v['source'] ?? -1 )] ?? null;
            return isset( $v['source'] ) && $s !== null && preg_match( self::FROZEN_TITLES, (string)$s['title'] );
        };
        // 1. the product comparison (models of now and the ones it no longer lists)
        $pc = json_decode( (string)@file_get_contents( $dataDir . '/product-comparison/data/product-comparison.json' ), TRUE );
        $names = array();
        foreach( (array)( $pc['features'] ?? array() ) as $f )
            if( is_array( $f ) && isset( $f['key'], $f['name'] ) && !preg_match( '/^FACET/', (string)$f['name'] ) )
                $names[(string)$f['key']] = (string)$f['name'];
        foreach( (array)( $pc['products'] ?? array() ) as $p )
        {
            $m = trim( (string)( $p['name'] ?? '' ) );
            if( !is_array( $p ) || !preg_match( '/^PA-\d{2,4}[A-Z0-9-]*$/', $m ) || !in_array( $p['data'] ?? '', array( 'current', 'gone' ), TRUE ) )
                continue;
            $entry( $m, (string)( $p['series'] ?? '' ) );
            $asOf = ( $p['data'] ?? '' ) === 'gone' ? date( 'Y-m-d', (int)( $p['gone_since'] ?? 0 ) ) : $date;
            $si = null;
            foreach( (array)( $p['values'] ?? array() ) as $k => $v )
            {
                $v = trim( (string)$v );
                if( !isset( $names[$k] ) || $v === '' || $v === '-' || $names[$k] === 'Product Series' || !$mayWrite( $m, $names[$k] ) )
                    continue;
                $si = $si ?? $source( $m, 'PANW product comparison (as of ' . $asOf . ')', self::COMPARISON );
                $archive['models'][$m]['values'][$names[$k]] = array( 'value' => $v, 'source' => $si );
                $counts['values']++;
            }
            $touched[$m] = TRUE;
        }
        // 2. the data ports of the hardware references
        if( PanwData::meta( $dataDir, 'hardware' ) !== null )
            foreach( PanwData::table( $dataDir, 'hardware', array( 'kind' => 'Firewall' ), 0, 5000 )['rows'] as $r )
            {
                $m = (string)$r['model'];
                if( !preg_match( '/^PA-\d{2,4}[A-Z0-9-]*$/', $m ) || trim( (string)$r['ports'] ) === '' )
                    continue;
                $ref = '';
                foreach( (array)$r['links'] as $l )
                    if( $ref === '' && ( $l['text'] ?? '' ) === 'Hardware reference' && self::https( (string)$l['url'] ) )
                        $ref = (string)$l['url'];
                if( $ref === '' )
                    continue;
                $entry( $m, (string)$r['family'] );
                $ps = (array)( $archive['models'][$m]['ports_source'] ?? array() );
                $old = $archive['models'][$m]['sources'][(int)( $ps['source'] ?? -1 )] ?? null;
                if( trim( (string)( $archive['models'][$m]['ports'] ?? '' ) ) !== '' && !( $old !== null && preg_match( self::FROZEN_TITLES, (string)$old['title'] ) ) )
                    continue;
                $archive['models'][$m]['ports'] = (string)$r['ports'];
                $archive['models'][$m]['ports_source'] = array( 'source' => $source( $m, 'Hardware reference (as of ' . $date . ')', $ref ), 'page' => '' );
                $counts['ports']++;
                $touched[$m] = TRUE;
            }
        // 3. the copy of 2021: what the model has nowhere else
        foreach( self::copy2021( $repo ) as $m => $vals )
        {
            if( !preg_match( '/^PA-\d{2,4}[A-Z0-9-]*$/', $m ) )
                continue;
            $have = array_change_key_case( (array)( $archive['models'][$m]['values'] ?? array() ) );
            $si = null;
            foreach( $vals as $label => $v )
            {
                if( isset( $have[mb_strtolower( $label )] ) && !$mayWrite( $m, $label ) )
                    continue;
                if( isset( $have[mb_strtolower( $label )] ) && !isset( $archive['models'][$m]['values'][$label] ) )
                    continue;
                $entry( $m, '' );
                $si = $si ?? $source( $m, 'PANW product comparison (copy of 2021)', self::COMPARISON );
                $cur = $archive['models'][$m]['values'][$label] ?? null;
                $curSrc = $cur !== null ? (string)( $archive['models'][$m]['sources'][(int)( $cur['source'] ?? -1 )]['title'] ?? '' ) : '';
                // a value of a newer freeze stays
                if( $cur !== null && strpos( $curSrc, 'copy of 2021' ) === FALSE )
                    continue;
                $archive['models'][$m]['values'][$label] = array( 'value' => $v, 'source' => $si );
                $counts['copy']++;
            }
            $touched[$m] = TRUE;
        }
        foreach( array_keys( $touched ) as $m )
        {
            $archive['models'][$m]['updated'] = $date;
            // a model of values copied by the machine only (no hand-entered value): nothing to check
            $manual = FALSE;
            foreach( (array)$archive['models'][$m]['values'] as $v )
                $manual = $manual || !preg_match( self::FROZEN_TITLES, (string)( $archive['models'][$m]['sources'][(int)( $v['source'] ?? -1 )]['title'] ?? '' ) );
            if( !$manual && empty( $archive['models'][$m]['checked'] ) )
                $archive['models'][$m]['checked'] = $date;
        }
        $counts['models'] = count( $touched );
        return array( self::clean( $archive ), $counts );
    }

    /** the rows of the copy of 2021 by model (label => value) */
    public static function copy2021( string $repo ): array
    {
        $f = $repo . '/utils/develop/info_json/pan_max_values.json';
        $j = is_file( $f ) ? json_decode( (string)file_get_contents( $f ), TRUE ) : null;
        $out = array();
        foreach( (array)$j as $d )
            if( is_array( $d ) && trim( (string)( $d['product_name'] ?? '' ) ) !== '' )
            {
                $vals = array();
                foreach( $d as $k => $v )
                    if( !in_array( $k, self::NOT_VALUES, TRUE ) && is_scalar( $v ) && trim( (string)$v ) !== '' )
                        $vals[(string)$k] = trim( (string)$v );
                $out[trim( (string)$d['product_name'] )] = $vals;
            }
        return $out;
    }
}
