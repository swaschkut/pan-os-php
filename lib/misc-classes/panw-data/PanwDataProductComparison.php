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


require_once __DIR__ . '/PanwDataHardware.php';
require_once __DIR__ . '/PanwDataVmSeries.php';
require_once __DIR__ . '/../PanwDataArchive.php';

/**
 * PANW data source: the firewall comparison - the data of the public product comparison of Palo Alto Networks
 * (www.paloaltonetworks.com/products/product-comparison: performance, sessions, policies, objects, interfaces, …, one
 * value per model) side by side for the models you choose, together with what the sources "hardware" and "vm-series"
 * know of them (family, state, end of sale / end of life, last supported PAN-OS, front panel, documents; vCPUs, memory).
 *
 *  - the names of the rows: the page itself (var featureMap / groupMap); the values: the search service the page asks
 *    (/apps/pan/public/solr/proxy?corename=productcompare, page by page)
 *  - models that are no longer in it: the copy of 2021 shipped with pan-os-php (utils/develop/info_json/pan_max_values.json:
 *    also the VM-Series by vCPU / memory and older hardware) - marked "2021 data"
 *  - every other model of "hardware" and "vm-series" can be chosen as well (old hardware: no capacity data - its
 *    hardware rows only)
 *
 * Filter products=<key>,<key>,… (the name in lower case, other characters '-': pa-3440, vm-series-4-vcpu-9-gb; at most MAX); differences=1: only the rows whose values differ. The pictures of the
 * models are cached (data/product-<key>.<ext>).
 */
class PanwDataProductComparison extends PanwDataSource
{
    const HOST = 'www.paloaltonetworks.com';
    const PAGE = 'https://www.paloaltonetworks.com/products/product-comparison';
    const SOLR = 'https://www.paloaltonetworks.com/apps/pan/public/solr/proxy?corename=productcompare&q=%2A%3A%2A&fq=language%3A%22en_US%22&json.nl=map&sort=position%20asc&wt=json';
    const ROWS = 70;            // the search service gives at most 70 a page
    const MAX = 8;              // models side by side
    const ARCHIVE = 'utils/develop/info_json/pan_max_values.json';
    /** names of the 2021 copy that are named otherwise now */
    const ALIASES = array( 'security rules' => 'security rulebase', 'nat rules' => 'nat rule capacity', 'decryption rules' => 'ssl decryption rulebase',
        'app override rules' => 'app override rulebase', 'sd-wan rules' => 'sd-wan rules', 'policy based forwarding rules' => 'policy based forwarding',
        'captive portal rules' => 'captive portal', 'dos protection rules' => 'dos protection', 'ssl port mirror' => 'decryption port mirror',
        'ssl decryption broker' => 'network packet broker', 'app-id firewall throughput' => 'app-id firewall throughput (appmix)',
        'threat prevention throughput' => 'threat prevention throughput (appmix)' );
    /** the page writes "na" as "-" in some names (sig-tures, E-bled) and has typos */
    const NAME_FIX = array( 'sig-tures' => 'signatures', 'E-bled' => 'Enabled', 'Bidirectioal' => 'Bidirectional' );

    /** the key figures of a model: label => the name of its row (the first row that matches) */
    const FIGURES = array( 'Firewall throughput' => '/^app-id firewall throughput/i', 'Threat prevention' => '/^threat prevention throughput/i',
        'IPsec VPN' => '/^ipsec vpn throughput/i', 'Max sessions' => '/^max sessions/i', 'New sessions / sec' => '/^(new sessions per second|connections per second)/i' );

    /**
     * a value of the comparison as a number: "7.5 Gbps" -> array( n => 7500 (Mbps), unit => 'bps', short => '7.5 Gbps' ),
     * "2,200,000" -> array( n => 2200000, unit => '', short => '2.2M' ), "240 GB" -> unit 'B' (n in MB). null: no single
     * number ("1/11", "Yes", "25 (50 with …)", a text) - such a value stays a text.
     */
    public static function number( string $text ): ?array
    {
        $t = trim( (string)preg_replace( '/\s+/', ' ', $text ) );
        if( !preg_match( '/^(\d{1,3}(?:,\d{3})+|\d+)(\.\d+)?\s*([KMGT]?bps|[KMGT]B)?$/i', $t, $m ) )
            return null;
        $n = (float)( str_replace( ',', '', $m[1] ) . ( $m[2] ?? '' ) );
        $u = (string)( $m[3] ?? '' );
        if( $u === '' )
        {
            $short = $n >= 1000000 ? rtrim( rtrim( number_format( $n / 1000000, 1, '.', '' ), '0' ), '.' ) . 'M'
                : ( $n >= 10000 ? rtrim( rtrim( number_format( $n / 1000, 1, '.', '' ), '0' ), '.' ) . 'K' : rtrim( rtrim( number_format( $n, 2, '.', ',' ), '0' ), '.' ) );
            return array( 'n' => $n, 'unit' => '', 'short' => $short );
        }
        // megabit per second / megabyte as the base
        $factor = array( '' => 0.000001, 'K' => 0.001, 'M' => 1, 'G' => 1000, 'T' => 1000000 )[strtoupper( strlen( $u ) > 2 && stripos( $u, 'bps' ) !== FALSE ? substr( $u, 0, -3 ) : ( stripos( $u, 'bps' ) !== FALSE ? '' : substr( $u, 0, 1 ) ) )];
        $bps = stripos( $u, 'bps' ) !== FALSE;
        return array( 'n' => $n * $factor, 'unit' => $bps ? 'bps' : 'B',
            'short' => rtrim( rtrim( number_format( $n, 2, '.', ',' ), '0' ), '.' ) . ' ' . ( $bps ? strtoupper( substr( $u, 0, -3 ) ) . 'bps' : strtoupper( $u ) ) );
    }

    public function id(): string
    {
        return 'product-comparison';
    }

    public function title(): string
    {
        return 'Hardware - compare firewalls';
    }

    public function group(): string
    {
        return 'Hardware';
    }

    public function label(): string
    {
        return 'Compare';
    }

    public function layout(): string
    {
        return 'compare';
    }

    public function description(): string
    {
        return 'Firewalls side by side: the data of the product comparison of Palo Alto Networks (performance, sessions, policies, objects, '
            . 'interfaces, …) with family, state, end of life, front panel and documents of the hardware; PA-VM and older models from the copy '
            . 'of 2021 (marked). Choose up to ' . self::MAX . ' models.';
    }

    public function hosts(): array
    {
        return array( self::HOST );
    }

    public function columns(): array
    {
        return array( 'group' => 'Group', 'feature' => 'Feature' );
    }

    public function filters(): array
    {
        return array(
            'products' => array( 'label' => 'Models', 'kind' => 'multi', 'max' => self::MAX ),
            'differences' => array( 'label' => 'Only differences', 'kind' => 'choice', 'choices' => array( '1' ), 'labels' => array( '1' => 'yes' ) ),
            'q' => array( 'label' => 'Search a row', 'kind' => 'text' ),
        );
    }

    // ------------------------------------------------------------------ update

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        $warnings = array();
        list( $features, $groups ) = self::featureMap( $fetch( (string)( $opt['start'][0] ?? self::PAGE ) ) );
        $docs = array();
        $total = null;
        for( $start = 0; $total === null || $start < $total; $start += self::ROWS )
        {
            if( $start > 0 && !empty( $opt['delay_ms'] ) )
                usleep( 1000 * (int)$opt['delay_ms'] );
            list( $total, $page ) = self::solrPage( $fetch( (string)( $opt['start'][1] ?? self::SOLR ) . '&rows=' . self::ROWS . '&start=' . $start ) );
            if( count( $page ) === 0 || $start > 2000 )
                break;
            $docs = array_merge( $docs, $page );
        }
        if( count( $docs ) === 0 )
            throw new RuntimeException( 'the product comparison answered no model (the page may have changed)' );
        $products = array();
        foreach( $docs as $d )
        {
            $p = self::product( $d, $features );
            if( $p !== null && !isset( $products[$p['key']] ) )
                $products[$p['key']] = $p + array( 'data' => 'current' );
        }
        // the copy of 2021: the models that are not in the comparison any more (VM-Series, older hardware)
        $archived = 0;
        $file = (string)( $opt['archive'] ?? dirname( __DIR__, 3 ) . '/' . self::ARCHIVE );
        if( is_file( $file ) && is_array( $a = json_decode( (string)file_get_contents( $file ), TRUE ) ) )
        {
            foreach( $a as $d )
                if( is_array( $d ) && ( $p = self::archivedProduct( $d, $features ) ) !== null && !isset( $products[$p['key']] ) )
                {
                    $products[$p['key']] = $p + array( 'data' => '2021' );
                    $archived++;
                }
        }
        else
            $warnings[] = 'the copy of 2021 (' . self::ARCHIVE . ') is missing - no VM-Series / older models';
        $prev = $this->readData( $dir, 'product-comparison' );
        // models of the last update that the comparison does not list any more: kept with their values ("no longer listed")
        $gone = 0;
        foreach( (array)( $prev['products'] ?? array() ) as $p )
            if( is_array( $p ) && isset( $p['key'], $p['name'] ) && in_array( $p['data'] ?? '', array( 'current', 'gone' ), TRUE ) && !isset( $products[$p['key']] ) )
            {
                $products[$p['key']] = array( 'data' => 'gone', 'gone_since' => (int)( $p['gone_since'] ?? ( $prev['fetched'] ?? time() ) ) ) + $p;
                $gone++;
            }
        // the archive of pan-os-php (PA-200, PA-3000, PA-5000, …: from the datasheets / hardware references)
        $inArchive = 0;
        try
        {
            $arch = PanwDataArchive::load( isset( $opt['panw-archive'] ) ? (string)$opt['panw-archive'] : null );
        }
        catch( RuntimeException $e )
        {
            $arch = PanwDataArchive::empty();
            $warnings[] = $e->getMessage();
        }
        foreach( $arch['models'] as $name => $m )
        {
            $k = self::key( (string)$name );
            $labelled = array();
            foreach( (array)( $m['values'] ?? array() ) as $label => $v )
                $labelled[(string)$label] = (string)( is_array( $v ) ? ( $v['value'] ?? '' ) : $v );
            $vals = self::byName( $labelled, $features );
            $current = isset( $products[$k] ) && $products[$k]['data'] === 'current';
            $p = $products[$k] ?? array( 'key' => $k, 'name' => (string)$name, 'series' => (string)( $m['family'] ?? '' ), 'datasheet' => '', 'image' => '', 'values' => array(), 'data' => '' );
            // the comparison of now wins; the archive fills what it does not have
            $p['values'] = $current ? $p['values'] + $vals : array_merge( (array)$p['values'], $vals );
            if( !$current )
                $p['data'] = $p['data'] === '' ? 'archive' : $p['data'] . '+archive';
            if( trim( (string)( $m['ports'] ?? '' ) ) !== '' )
                $p['ports'] = (string)$m['ports'];
            $p['archive_sources'] = array_values( array_filter( (array)( $m['sources'] ?? array() ), function( $s ) { return is_array( $s ) && PanwDataArchive::https( (string)( $s['url'] ?? '' ) ); } ) );
            $products[$k] = $p;
            $inArchive++;
        }
        // the pictures (the same address: not again)
        $cached = array();
        foreach( (array)( $prev['products'] ?? array() ) as $p )
            if( is_array( $p ) && !empty( $p['picture'] ) && !empty( $p['image'] ) && is_file( $dir . '/data/' . $p['picture'] ) )
                $cached[$p['image']] = $p['picture'];
        $used = array();
        $pictures = 0;
        // several models share a picture: each address once (failed ones too); failures as one warning
        $got = array();
        $failed = array();
        foreach( $products as &$p )
        {
            $p['picture'] = '';
            if( $p['image'] === '' )
                continue;
            if( array_key_exists( $p['image'], $got ) )
                $p['picture'] = (string)$got[$p['image']];
            elseif( empty( $opt['full'] ) && isset( $cached[$p['image']] ) )
                $p['picture'] = $got[$p['image']] = $cached[$p['image']];
            else
                try
                {
                    if( !empty( $opt['delay_ms'] ) )
                        usleep( 1000 * (int)$opt['delay_ms'] );
                    $p['picture'] = $got[$p['image']] = $this->writeImage( $dir, 'product-' . self::fileKey( $p['key'] ), $fetch( 'https://' . self::HOST . $p['image'] ) );
                }
                catch( RuntimeException $e )
                {
                    $got[$p['image']] = '';
                    $failed[] = $p['name'];
                }
            if( $p['picture'] !== '' )
            {
                $used[$p['picture']] = TRUE;
                $pictures++;
            }
        }
        unset( $p );
        if( count( $failed ) )
            $warnings[] = 'no picture (not found / no png, jpg, gif) of ' . count( $failed ) . ' model(s): ' . implode( ', ', array_slice( $failed, 0, 20 ) ) . ( count( $failed ) > 20 ? ', …' : '' );
        foreach( PanwData::files( $dir . '/data' ) as $f )
            if( preg_match( '/\.(png|jpg|gif)$/', $f ) && !isset( $used[$f] ) )
                unlink( $dir . '/data/' . $f );
        $this->writeData( $dir, 'product-comparison', array( 'fetched' => time(), 'features' => $features, 'groups' => $groups, 'products' => array_values( $products ) ) );
        $log( count( $products ) . ' models (' . $archived . ' of the copy of 2021, ' . $inArchive . ' of the archive, ' . $gone . ' no longer listed), ' . count( $features ) . ' rows, ' . $pictures . ' pictures' );
        return array( 'rows' => count( $products ), 'pictures' => $pictures, 'warnings' => $warnings );
    }

    /** the rows of the page: array( features: list of key / name / group / details, groups: name => details ) - FACET… (filters of the page) left out */
    public static function featureMap( string $html ): array
    {
        $fm = self::jsObject( $html, 'featureMap' );
        if( $fm === null )
            throw new RuntimeException( self::PAGE . ': no featureMap (the page may have changed)' );
        $gm = self::jsObject( $html, 'groupMap' ) ?? array();
        $features = array();
        foreach( $fm as $key => $f )
        {
            if( !is_array( $f ) || !preg_match( '/^[0-9-]+_dfi$/', (string)$key ) || !is_string( $f['name'] ?? null ) || strpos( $f['name'], 'FACET' ) === 0 )
                continue;
            $features[] = array( 'key' => (string)$key, 'name' => strtr( $f['name'], self::NAME_FIX ), 'group' => (string)( $f['group'] ?? '' ),
                'details' => is_string( $f['details'] ?? null ) ? PanwData::text( $f['details'] ) : '' );
        }
        $groups = array();
        foreach( $gm as $g => $v )
            if( is_array( $v ) && is_string( $v['details'] ?? null ) )
                $groups[(string)$g] = PanwData::text( $v['details'] );
        return array( $features, $groups );
    }

    /** the JSON object of "var <name> = {…};" in a page (balanced braces, strings respected) */
    private static function jsObject( string $html, string $name ): ?array
    {
        if( !preg_match( '/\bvar\s+' . preg_quote( $name, '/' ) . '\s*=\s*\{/', $html, $m, PREG_OFFSET_CAPTURE ) )
            return null;
        $i = $m[0][1] + strlen( $m[0][0] ) - 1;
        $depth = 0;
        $inStr = FALSE;
        for( $j = $i, $n = strlen( $html ); $j < $n; $j++ )
        {
            $c = $html[$j];
            if( $inStr )
            {
                if( $c === '\\' )
                    $j++;
                elseif( $c === '"' )
                    $inStr = FALSE;
                continue;
            }
            if( $c === '"' )
                $inStr = TRUE;
            elseif( $c === '{' )
                $depth++;
            elseif( $c === '}' && --$depth === 0 )
            {
                $j = json_decode( substr( $html, $i, $j - $i + 1 ), TRUE );
                return is_array( $j ) ? $j : null;
            }
        }
        return null;
    }

    /** a page of the search service ("var sliderData = {…}" or JSON): array( numFound, docs ) */
    public static function solrPage( string $body ): array
    {
        $a = strpos( $body, '{' );
        $b = strrpos( $body, '}' );
        $j = $a === FALSE || $b === FALSE ? null : json_decode( substr( $body, $a, $b - $a + 1 ), TRUE );
        if( !is_array( $j ) || !isset( $j['response']['docs'] ) || !is_array( $j['response']['docs'] ) )
            throw new RuntimeException( 'the product comparison answered no list of models' );
        return array( (int)( $j['response']['numFound'] ?? 0 ), $j['response']['docs'] );
    }

    /** a model of the search service: key, name, series, datasheet, image, values (key of the row => value) */
    private static function product( array $d, array $features ): ?array
    {
        $name = trim( (string)( $d['product_name'] ?? $d['title'] ?? '' ) );
        if( $name === '' )
            return null;
        $values = array();
        foreach( $features as $f )
            if( isset( $d[$f['key']] ) && is_scalar( $d[$f['key']] ) )
                $values[$f['key']] = trim( (string)$d[$f['key']] );
        $url = (string)( $d['url'] ?? '' );
        $img = (string)( $d['large-image-url'] ?? '' );
        return array( 'key' => self::key( $name ), 'name' => $name, 'series' => (string)( $d['1-0-2-1_dfi'] ?? '' ),
            'datasheet' => preg_match( '#^/content/pan/en_US/(.+)\.html$#', $url, $m ) ? 'https://' . self::HOST . '/' . $m[1] : '',
            'image' => preg_match( '#^/content/dam/[A-Za-z0-9/._ -]+$#', $img ) ? str_replace( ' ', '%20', $img ) : '', 'values' => $values );
    }

    /** values named by their row (copy of 2021, archive): by the key of the row of the comparison, else 'old:<name>' */
    private static function byName( array $labelled, array $features ): array
    {
        $byName = array();
        foreach( $features as $f )
            $byName[mb_strtolower( $f['name'] )] = $f['key'];
        $values = array();
        foreach( $labelled as $label => $v )
        {
            if( trim( (string)$v ) === '' )
                continue;
            $l = mb_strtolower( (string)$label );
            $l = self::ALIASES[$l] ?? $l;
            // the first value of a row wins (the archive: a value of the comparison before one of the copy of 2021)
            $key = $byName[$l] ?? 'old:' . $label;
            if( !isset( $values[$key] ) )
                $values[$key] = trim( (string)$v );
        }
        return $values;
    }

    /** a model of the copy of 2021: its values are named (no keys) - by the name of the row now, or a row of its own */
    private static function archivedProduct( array $d, array $features ): ?array
    {
        $name = trim( (string)( $d['product_name'] ?? '' ) );
        if( $name === '' )
            return null;
        $byName = array();
        foreach( $features as $f )
            $byName[mb_strtolower( $f['name'] )] = $f['key'];
        $values = array();
        $skip = array( 'product_name', 'title', 'product_id', 'id', 'teaser', 'language', 'url', 'large-image-url', 'small-image-url', 'category', '---', 'A', 'B' );
        foreach( $d as $label => $v )
        {
            if( in_array( $label, $skip, TRUE ) || !is_scalar( $v ) || trim( (string)$v ) === '' )
                continue;
            $l = mb_strtolower( (string)$label );
            $l = self::ALIASES[$l] ?? $l;
            $values[$byName[$l] ?? 'old:' . $label] = trim( (string)$v );
        }
        $img = (string)( $d['large-image-url'] ?? '' );
        return array( 'key' => self::key( $name ), 'name' => $name, 'series' => preg_match( '/^(VM|CN)-Series/', $name, $m ) ? $m[0] : '', 'datasheet' => '',
            'image' => preg_match( '#^/content/dam/[A-Za-z0-9/._ -]+$#', $img ) ? str_replace( ' ', '%20', $img ) : '', 'values' => $values );
    }

    /** the key of a model: its name in lower case, every other character as '-' (pa-3220, pa-7500-mpc, vm-series-4-vcpu-9-gb) */
    public static function key( string $name ): string
    {
        return substr( trim( (string)preg_replace( '/[^a-z0-9]+/', '-', strtolower( $name ) ), '-' ), 0, 100 );
    }

    private static function fileKey( string $key ): string
    {
        return self::key( $key );
    }

    // ------------------------------------------------------------------ the models to choose, the comparison

    /** the cache of the comparison (features, groups, products by key) */
    private function data( string $dir ): array
    {
        $j = $this->readData( $dir, 'product-comparison' ) ?? array();
        $products = array();
        foreach( (array)( $j['products'] ?? array() ) as $p )
            if( is_array( $p ) && isset( $p['key'], $p['name'] ) )
                $products[(string)$p['key']] = $p + array( 'series' => '', 'datasheet' => '', 'picture' => '', 'values' => array(), 'data' => '' );
        return array( 'features' => array_values( array_filter( (array)( $j['features'] ?? array() ), 'is_array' ) ),
            'groups' => (array)( $j['groups'] ?? array() ), 'products' => $products );
    }

    /**
     * every model that can be chosen: key => array( name, group (family / series), compare (key of the comparison or
     * null), hardware (row of "hardware" or null), vm (row of "vm-series" or null) )
     */
    private function catalog( string $dir ): array
    {
        $d = $this->data( $dir );
        $out = array();
        $hw = $this->otherDir( 'hardware' );
        $hwRows = $hw !== null ? PanwData::source( 'hardware' )->allRows( $hw ) : array();
        $isHw = array();
        foreach( $hwRows as $r )
            $isHw[self::key( $r['model'] )] = TRUE;
        foreach( $d['products'] as $k => $p )
        {
            // a product without a value that came from a name of the hardware source which is no model there any more
            // (PA-1510, PA-54R: the vendor names them PA-1510-POE, PA-54R-POE): not offered
            if( $hw !== null && count( (array)( $p['values'] ?? array() ) ) === 0 && !isset( $isHw[$k] ) && preg_match( '/^pa-/', (string)$k ) )
                continue;
            $out[$k] = array( 'name' => $p['name'], 'group' => $p['series'] !== '' ? $p['series'] : 'Other', 'compare' => $k, 'hardware' => null, 'vm' => null );
        }
        if( $hw !== null )
            foreach( $hwRows as $r )
            {
                $k = self::key( $r['model'] );
                // PA-1510 of the hardware is pa-1510-poe of the comparison
                if( !isset( $out[$k] ) && isset( $out[$k . '-poe'] ) )
                    $k .= '-poe';
                $out[$k] = ( $out[$k] ?? array( 'name' => $r['model'], 'compare' => null, 'vm' => null ) ) + array( 'group' => '' );
                $out[$k]['hardware'] = $r;
                $out[$k]['group'] = $r['family'];
            }
        if( ( $vm = $this->otherDir( 'vm-series' ) ) !== null )
            foreach( PanwData::source( 'vm-series' )->allRows( $vm ) as $r )
            {
                $k = self::key( $r['model'] );
                $out[$k] = ( $out[$k] ?? array( 'name' => $r['model'], 'compare' => null, 'hardware' => null ) ) + array( 'group' => 'VM-Series' );
                $out[$k]['vm'] = $r;
                $out[$k]['group'] = 'VM-Series';
            }
        return $out;
    }

    public function choices( string $dir ): array
    {
        $list = array();
        foreach( $this->catalog( $dir ) as $k => $c )
            $list[] = array( 'value' => $k, 'label' => $c['name'] . ( $c['compare'] === null && $c['vm'] === null ? ' (no capacity data)' : '' ), 'group' => $c['group'] );
        // firewalls first (PA, VM-Series, CN-Series), then the other hardware (M, WF, ION); by name within
        $rank = function( string $g ): int { return preg_match( '/^PA[- ]/', $g ) ? 0 : ( preg_match( '/^VM/', $g ) ? 1 : ( preg_match( '/^CN/', $g ) ? 2 : 3 ) ); };
        usort( $list, function( $a, $b ) use ( $rank ) {
            return $rank( $a['group'] ) <=> $rank( $b['group'] ) ?: strnatcasecmp( $a['group'], $b['group'] ) ?: strnatcasecmp( $a['label'], $b['label'] );
        } );
        return array( 'products' => $list );
    }

    public function allRows( string $dir ): array
    {
        // the comparison has no rows of its own: rows() builds them for the models chosen
        return array();
    }

    /** the keys of the models of the filter (known ones, in their order, at most MAX) */
    private static function chosen( array $filter, array $catalog ): array
    {
        $out = array();
        foreach( explode( ',', (string)( $filter['products'] ?? '' ) ) as $k )
        {
            $k = self::key( $k );
            // PA-1510 of the hardware is pa-1510-poe of the comparison
            if( $k !== '' && !isset( $catalog[$k] ) && isset( $catalog[$k . '-poe'] ) )
                $k .= '-poe';
            if( $k !== '' && isset( $catalog[$k] ) && !in_array( $k, $out, TRUE ) && count( $out ) < self::MAX )
                $out[] = $k;
        }
        return $out;
    }

    /**
     * one row per feature: group, feature, details, differs, p0 … p<n> (one per model chosen). A value is a text, a list
     * of links (text / url) or of pictures (source / image). A row of numbers has them as well: num (unit, max, p<i>),
     * short (p<i>), figure (the label of a key figure: FIGURES)
     */
    public function rows( string $dir, array $filter, int $offset, int $limit ): array
    {
        $catalog = $this->catalog( $dir );
        $d = $this->data( $dir );
        $keys = self::chosen( $filter, $catalog );
        $columns = array( 'group' => 'Group', 'feature' => 'Feature' );
        foreach( $keys as $i => $k )
            $columns['p' . $i] = $catalog[$k]['name'];
        $rows = array();
        $add = function( string $group, string $feature, string $details, callable $value ) use ( &$rows, $keys, $catalog ) {
            $row = array( 'group' => $group, 'feature' => $feature, 'details' => $details );
            $any = FALSE;
            foreach( $keys as $i => $k )
            {
                $v = $value( $catalog[$k] );
                $row['p' . $i] = $v;
                $any = $any || ( is_array( $v ) ? count( $v ) > 0 : $v !== '' );
            }
            if( $any )
                $rows[] = $row;
        };
        $hw = function( string $col ) { return function( $c ) use ( $col ) { return $c['hardware'] !== null ? $c['hardware'][$col] : ( $c['vm'][$col] ?? '' ); }; };
        $prod = function( $c ) use ( $d ) { return $c['compare'] !== null ? ( $d['products'][$c['compare']] ?? null ) : null; };
        // what the model is
        $add( 'Product', 'Picture', '', function( $c ) use ( $prod ) {
            $p = $prod( $c );
            return $p !== null && $p['picture'] !== '' ? array( array( 'source' => 'product-comparison', 'image' => $p['picture'] ) ) : array();
        } );
        $add( 'Product', 'Family', '', function( $c ) { return $c['group']; } );
        $add( 'Product', 'Kind', '', function( $c ) {
            return $c['hardware']['kind'] ?? ( $c['vm'] !== null || $c['group'] === 'VM-Series' ? 'VM-Series' : ( $c['group'] === 'CN-Series' ? 'CN-Series' : '' ) );
        } );
        $add( 'Product', 'Data', 'where the values below come from', function( $c ) use ( $prod ) {
            $p = $prod( $c );
            if( $p !== null )
            {
                $what = array( 'current' => 'product comparison (current)', '2021' => 'product comparison of 2021 (no longer listed by Palo Alto Networks)',
                    'gone' => 'product comparison until ' . date( 'Y-m-d', (int)( $p['gone_since'] ?? 0 ) ) . ' (no longer listed by Palo Alto Networks)',
                    'archive' => 'archive of pan-os-php (datasheets / hardware references of Palo Alto Networks)' );
                return implode( ' + ', array_map( function( $d ) use ( $what ) { return $what[$d] ?? $d; }, explode( '+', (string)$p['data'] ) ) );
            }
            return $c['vm'] !== null ? 'VM-Series documentation' : 'no capacity data (hardware only)';
        } );
        $add( 'Product', 'State', '', $hw( 'state' ) );
        $add( 'Product', 'End of sale', '', $hw( 'end_of_sale' ) );
        $add( 'Product', 'End of life', '', $hw( 'end_of_life' ) );
        $add( 'Product', 'Last supported OS', '', function( $c ) { return $c['hardware']['last_os'] ?? ''; } );
        $add( 'Product', 'Replacement', '', function( $c ) { return $c['hardware']['replacement'] ?? ''; } );
        $add( 'Product', 'Front panel', '', function( $c ) {
            return array_map( function( $f ) { return array( 'source' => 'hardware', 'image' => $f ); }, (array)( $c['hardware']['front'] ?? array() ) );
        } );
        $add( 'Product', 'Documents', '', function( $c ) use ( $prod ) {
            $p = $prod( $c );
            $l = array();
            if( $p !== null && $p['datasheet'] !== '' )
                $l[] = array( 'text' => 'Datasheet', 'url' => $p['datasheet'] );
            foreach( (array)( $p['archive_sources'] ?? array() ) as $s )
                $l[] = array( 'text' => (string)( $s['title'] ?: 'Document' ) . ' (archive)', 'url' => (string)$s['url'] );
            foreach( array_merge( (array)( $c['hardware']['links'] ?? array() ), (array)( $c['vm']['links'] ?? array() ) ) as $x )
                // the datasheet of the comparison replaces the one the hardware names after the family
                if( !in_array( $x['url'], array_column( $l, 'url' ), TRUE ) && !( $x['text'] === 'Datasheet' && count( $l ) && $l[0]['text'] === 'Datasheet' ) )
                    $l[] = $x;
            return $l;
        } );
        // the data ports of the hardware reference (one line per range) and the physical ports by connector
        // (a model without them in the hardware reference: the ports of the archive)
        $portList = function( $c ) use ( $prod ) {
            if( !empty( $c['hardware']['port_list'] ) )
                return (array)$c['hardware']['port_list'];
            $p = $prod( $c );
            return $p !== null && trim( (string)( $p['ports'] ?? '' ) ) !== '' ? PanwDataArchive::ports( (string)$p['ports'] ) : array();
        };
        $add( 'Data ports', 'Data ports', 'ethernet1/x of the front panel table of the hardware reference (else of the archive); "numbered by order": the page gives no numbers', function( $c ) use ( $prod ) {
            if( (string)( $c['hardware']['ports'] ?? '' ) !== '' )
                return (string)$c['hardware']['ports'];
            $p = $prod( $c );
            return $p !== null && trim( (string)( $p['ports'] ?? '' ) ) !== '' ? trim( (string)$p['ports'] ) . "\n[archive]" : '';
        } );
        foreach( PanwDataPorts::KIND_ORDER as $kind )
            $add( 'Data ports', $kind, 'physical ports', function( $c ) use ( $kind, $portList ) {
                $n = PanwDataPorts::counts( $portList( $c ) )[$kind] ?? 0;
                return $n ? (string)$n : '';
            } );
        // PA-VM
        foreach( array( 'vcpu' => 'vCPUs', 'memory' => 'Memory', 'disk' => 'Disk', 'hypervisors' => 'Hypervisors', 'details' => 'Details' ) as $col => $label )
            $add( 'VM-Series', $label, '', function( $c ) use ( $col ) { return (string)( $c['vm'][$col] ?? '' ); } );
        // the rows of the comparison, then the rows only the copy of 2021 has
        $old = array();
        foreach( $keys as $k )
            if( ( $p = $prod( $catalog[$k] ) ) !== null )
                foreach( array_keys( $p['values'] ) as $vk )
                    if( strpos( (string)$vk, 'old:' ) === 0 )
                        $old[$vk] = TRUE;
        $features = $d['features'];
        foreach( array_keys( $old ) as $vk )
            $features[] = array( 'key' => $vk, 'name' => strtr( substr( $vk, 4 ), self::NAME_FIX ), 'group' => 'Other (data of 2021)', 'details' => '' );
        foreach( $features as $f )
            $add( (string)$f['group'], (string)$f['name'], (string)$f['details'],
                function( $c ) use ( $prod, $f ) {
                    $p = $prod( $c );
                    return $p === null ? '' : (string)( $p['values'][$f['key']] ?? '' );
                } );
        // differences: the values of the models are not all the same
        foreach( $rows as &$r )
        {
            $vals = array();
            foreach( array_keys( $keys ) as $i )
                $vals[] = json_encode( $r['p' . $i] );
            $r['differs'] = count( array_unique( $vals ) ) > 1;
            // a row whose values are all numbers of one unit: the numbers as well (bars, key figures, a requirement check) -
            // num: unit, max, p<i> => n | null; short: p<i> => "7.5 Gbps" / "2.2M"
            if( in_array( $r['group'], array( 'Product', 'Data ports', 'VM-Series' ), TRUE ) )
                continue;
            $num = array();
            $short = array();
            $units = array();
            foreach( array_keys( $keys ) as $i )
            {
                $v = $r['p' . $i];
                $x = is_string( $v ) && $v !== '' ? self::number( $v ) : null;
                if( is_string( $v ) && $v !== '' && $x === null )
                    continue 2;
                $num['p' . $i] = $x['n'] ?? null;
                if( $x !== null )
                {
                    $short['p' . $i] = $x['short'];
                    $units[$x['unit']] = TRUE;
                }
            }
            if( count( $units ) !== 1 )
                continue;
            $r['num'] = array( 'unit' => (string)array_key_first( $units ), 'max' => max( array_filter( $num, 'is_float' ) ) ) + $num;
            $r['short'] = $short;
            foreach( self::FIGURES as $label => $re )
                if( !isset( $r['figure'] ) && preg_match( $re, $r['feature'] ) )
                    $r['figure'] = $label;
        }
        unset( $r );
        $out = array();
        foreach( $rows as $r )
        {
            if( !empty( $filter['differences'] ) && !$r['differs'] && $r['group'] !== 'Product' )
                continue;
            if( trim( (string)( $filter['q'] ?? '' ) ) !== '' && !parent::match( array( $r['group'], $r['feature'] ), array( 'q' => $filter['q'] ) ) )
                continue;
            $out[] = $r;
        }
        return array( 'total' => count( $out ), 'rows' => array_slice( $out, $offset, $limit ), 'columns' => $columns,
            'groups' => array_intersect_key( $d['groups'], array_flip( array_column( $out, 'group' ) ) ) );
    }
}
