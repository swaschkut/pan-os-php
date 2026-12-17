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
 * PANW data source: the hardware end-of-life dates of Palo Alto Networks (www.paloaltonetworks.com, the public page
 * "Hardware End-of-Life Dates"): one row per entry of the table - products, end of sale, end of life, last supported
 * PAN-OS (with the end of standard / extended support), resources, recommended replacement. The models of a row (PA-3220,
 * M-200, ION 1000, …) come from its products - the source "hardware" uses them as well (parse()).
 * Cached: data/eol-hardware.json.
 */
class PanwDataEolHardware extends PanwDataSource
{
    const HOST = 'www.paloaltonetworks.com';
    const URL = 'https://www.paloaltonetworks.com/services/support/end-of-life-announcements/hardware-end-of-life-dates';
    const STATES = array( 'announced', 'end of sale', 'end of life' );

    public function id(): string
    {
        return 'eol-hardware';
    }

    public function title(): string
    {
        return 'End of life - hardware';
    }

    public function group(): string
    {
        return 'End of life';
    }

    public function label(): string
    {
        return 'Hardware';
    }

    public function description(): string
    {
        return 'The hardware end-of-sale and end-of-life dates of Palo Alto Networks (Hardware End-of-Life Dates): last supported PAN-OS, '
            . 'end of standard / extended support, recommended replacement. State: announced (before the end of sale), end of sale, end of life.';
    }

    public function hosts(): array
    {
        return array( self::HOST );
    }

    public function columns(): array
    {
        return array( 'products' => 'Products', 'models' => 'Models', 'end_of_sale' => 'End of sale', 'end_of_life' => 'End of life',
            'state' => 'State', 'last_os' => 'Last supported OS', 'replacement' => 'Recommended replacement', 'links' => 'Resources', 'url' => 'Page' );
    }

    public function filters(): array
    {
        return array(
            'q' => array( 'label' => 'Search (e.g. PA-3220)', 'kind' => 'text' ),
            'state' => array( 'label' => 'State', 'kind' => 'choice', 'choices' => self::STATES ),
        );
    }

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        $url = (string)( $opt['start'][0] ?? self::URL );
        $rows = self::parse( $fetch( $url ) );
        if( count( $rows ) === 0 )
            throw new RuntimeException( $url . ': no table of end-of-life dates (the page may have changed)' );
        $this->writeData( $dir, 'eol-hardware', array( 'url' => self::URL, 'fetched' => time(), 'rows' => $rows ) );
        $log( count( $rows ) . ' entries' );
        return array( 'rows' => count( $rows ), 'warnings' => array() );
    }

    /**
     * the entries of the page: list of array( products (lines), models, end_of_sale, end_of_life (Y-m-d or the text),
     * last_os, replacement, links (text / url) )
     */
    public static function parse( string $html ): array
    {
        $x = PanwData::dom( $html );
        $out = array();
        foreach( $x->query( '//table' ) as $table )
        {
            $head = null;
            foreach( PanwData::leafRows( $x, $table ) as $tr )
            {
                $cells = PanwData::cells( $x, $tr );
                $texts = array_map( function( $c ) { return PanwData::nodeText( $c ); }, $cells );
                if( $head === null )
                {
                    // the header: End-of-Sale Product | End-of-Sale Date | End-of-Life Date | Resources | Last Supported OS | Recommended Replacement
                    if( count( $texts ) >= 3 && stripos( $texts[0], 'Product' ) !== FALSE && stripos( implode( ' ', $texts ), 'End-of-Life' ) !== FALSE )
                        $head = array_map( 'mb_strtolower', $texts );
                    continue;
                }
                if( count( $cells ) < 3 || $texts[0] === '' )
                    continue;
                $col = function( string $word ) use ( $head, $cells ) {
                    foreach( $head as $i => $h )
                        if( strpos( $h, $word ) !== FALSE && isset( $cells[$i] ) )
                            return $cells[$i];
                    return null;
                };
                $products = PanwData::nodeText( $cells[0], "\n" );
                $eos = $col( 'end-of-sale date' );
                $eol = $col( 'end-of-life' );
                $res = $col( 'resources' );
                $os = $col( 'last supported' );
                $rep = $col( 'replacement' );
                $eosT = $eos === null ? '' : PanwData::nodeText( $eos );
                $eolT = $eol === null ? '' : PanwData::nodeText( $eol );
                $out[] = array(
                    'products' => $products,
                    'models' => self::models( $products ),
                    'end_of_sale' => PanwData::date( $eosT ) ?: $eosT,
                    'end_of_life' => PanwData::date( $eolT ) ?: $eolT,
                    'last_os' => $os === null ? '' : PanwData::nodeText( $os, "\n" ),
                    'replacement' => $rep === null ? '' : PanwData::nodeText( $rep, "\n" ),
                    'links' => $res === null ? array() : PanwData::nodeLinks( $x, $res, 'https://' . self::HOST ),
                );
            }
        }
        return $out;
    }

    /**
     * the models named in a list of products: PAN-PA-3220 / PA-3220-ZTP / PAN-PA-7050-AC-SYS -> PA-3220 / PA-7050, "M-200 and
     * M-600", "ION 1200-S-C-NA" -> ION 1200-S; parts (PAN-PA-7000-LFC-A, PAN-PWR-…) and series names (PA-3200 Series) are no model
     */
    public static function models( string $products ): array
    {
        $out = array();
        if( preg_match( '/^\s*(LightCyber|GP-)/i', $products ) )
            return $out;
        $m = array();
        preg_match_all( '/(?<![A-Za-z0-9-])(?:PAN-)?((?:PA|M|WF)-\d{2,4}R?(?:-5G)?(?:-B)?)(?=$|[\s,;()]|-(?:AC|DC)-SYS\b|-SYS\b|-ZTP\b|-K2\b)(?!\s+Series)/m', $products, $m );
        foreach( $m[1] as $v )
            $out[$v] = TRUE;
        preg_match_all( '/\bION\s+(\d{4}H?)(-S)?\b/', $products, $m, PREG_SET_ORDER );
        foreach( $m as $v )
            $out['ION ' . $v[1] . ( $v[2] ?? '' )] = TRUE;
        return array_keys( $out );
    }

    /** 'announced' / 'end of sale' / 'end of life' by the dates (Y-m-d) and today; '' when no date */
    public static function state( string $eos, string $eol, ?int $now = null ): string
    {
        $today = date( 'Y-m-d', $now ?? time() );
        if( preg_match( '/^\d{4}-\d\d-\d\d$/', $eol ) && $today >= $eol )
            return 'end of life';
        if( preg_match( '/^\d{4}-\d\d-\d\d$/', $eos ) )
            return $today >= $eos ? 'end of sale' : 'announced';
        return preg_match( '/^\d{4}-\d\d-\d\d$/', $eol ) ? 'announced' : '';
    }

    public function allRows( string $dir ): array
    {
        $j = $this->readData( $dir, 'eol-hardware' );
        $rows = array();
        foreach( (array)( $j['rows'] ?? array() ) as $r )
            if( is_array( $r ) )
                $rows[] = array( 'products' => str_replace( "\n", ', ', (string)( $r['products'] ?? '' ) ), 'models' => array_values( (array)( $r['models'] ?? array() ) ),
                    'end_of_sale' => (string)( $r['end_of_sale'] ?? '' ), 'end_of_life' => (string)( $r['end_of_life'] ?? '' ),
                    'state' => self::state( (string)( $r['end_of_sale'] ?? '' ), (string)( $r['end_of_life'] ?? '' ) ),
                    'last_os' => str_replace( "\n", ' ', (string)( $r['last_os'] ?? '' ) ), 'replacement' => str_replace( "\n", ', ', (string)( $r['replacement'] ?? '' ) ),
                    'links' => array_values( array_filter( (array)( $r['links'] ?? array() ), function( $l ) { return is_array( $l ) && preg_match( '#^https://#', (string)( $l['url'] ?? '' ) ); } ) ),
                    'url' => self::URL );
        return $rows;
    }

    public function match( array $row, array $filter ): bool
    {
        $search = $row;
        $search['links'] = implode( ' ', array_map( function( $l ) { return $l['text']; }, $row['links'] ) );
        return parent::match( $search, $filter );
    }
}
