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
 * PANW data source: the end-of-life summary of Palo Alto Networks (www.paloaltonetworks.com, the public page
 * "End-of-Life Summary"): the software versions of every product (PAN-OS & Panorama, Panorama plugins, GlobalProtect,
 * Cortex XDR agent, Prisma SD-WAN, …) with release date and end of life (PAN-OS: end of standard and extended support).
 * The page is a list of tables; the product of a table is its first row with one cell or the bold text before it, a
 * sub table with "<name> Version" in its header (the Panorama plugins) is "<product> - <name>".
 * Cached: data/eol-software.json.
 */
class PanwDataEolSoftware extends PanwDataSource
{
    const HOST = 'www.paloaltonetworks.com';
    const URL = 'https://www.paloaltonetworks.com/services/support/end-of-life-announcements/end-of-life-summary';
    const STATES = array( 'supported', 'extended support', 'end of life' );

    public function id(): string
    {
        return 'eol-software';
    }

    public function title(): string
    {
        return 'End of life - software';
    }

    public function group(): string
    {
        return 'End of life';
    }

    public function label(): string
    {
        return 'Software';
    }

    public function description(): string
    {
        return 'The end-of-life dates of the software versions of Palo Alto Networks (End-of-Life Summary): PAN-OS & Panorama, plugins, '
            . 'GlobalProtect, Cortex XDR agent, Prisma SD-WAN, … State: supported, extended support (PAN-OS after the end of standard support), end of life.';
    }

    public function hosts(): array
    {
        return array( self::HOST );
    }

    public function columns(): array
    {
        return array( 'product' => 'Product', 'version' => 'Version', 'released' => 'Released', 'end_of_life' => 'End of life',
            'extended' => 'Extended support until', 'state' => 'State', 'notes' => 'Notes', 'url' => 'Page' );
    }

    public function filters(): array
    {
        return array(
            'q' => array( 'label' => 'Search', 'kind' => 'text' ),
            'product' => array( 'label' => 'Product', 'kind' => 'text' ),
            'version' => array( 'label' => 'Version (e.g. 11.2)', 'kind' => 'text' ),
            'state' => array( 'label' => 'State', 'kind' => 'choice', 'choices' => self::STATES ),
        );
    }

    public function facets(): array
    {
        return array( 'product' );
    }

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        $url = (string)( $opt['start'][0] ?? self::URL );
        $rows = self::parse( $fetch( $url ) );
        if( count( $rows ) === 0 )
            throw new RuntimeException( $url . ': no version table (the page may have changed)' );
        $this->writeData( $dir, 'eol-software', array( 'url' => self::URL, 'fetched' => time(), 'rows' => $rows ) );
        $products = array();
        foreach( $rows as $r )
            $products[$r['product']] = TRUE;
        $log( count( $rows ) . ' versions of ' . count( $products ) . ' products' );
        return array( 'rows' => count( $rows ), 'products' => array_keys( $products ), 'warnings' => array() );
    }

    /** the versions of the page: list of array( product, version, released, end_of_life, extended, notes ) - dates as Y-m-d where they are dates */
    public static function parse( string $html ): array
    {
        $x = PanwData::dom( $html );
        $out = array();
        $last = '';
        $leaf = 'table[not(.//table)]';
        foreach( $x->query( '//' . $leaf ) as $table )
        {
            // the product: the bold text / heading between the table before and this one (a row with one cell in the
            // table replaces it); none: the product of the table before (the sub tables of the Panorama plugins)
            $product = $last;
            $before = (int)$x->evaluate( 'count(preceding::' . $leaf . ')', $table );
            foreach( $x->query( 'preceding::*[self::b or self::strong or self::h2 or self::h3 or self::h4][not(ancestor::' . $leaf . ')][1]', $table ) as $b )
                if( (int)$x->evaluate( 'count(preceding::' . $leaf . ')', $b ) === $before && PanwData::nodeText( $b ) !== '' )
                    $product = PanwData::nodeText( $b );
            $head = null;
            $sub = '';
            foreach( PanwData::leafRows( $x, $table ) as $tr )
            {
                $cells = array_values( array_filter( PanwData::cells( $x, $tr ), function( $c ) { return PanwData::nodeText( $c ) !== ''; } ) );
                $texts = array_map( function( $c ) { return PanwData::nodeText( $c ); }, $cells );
                if( count( $texts ) === 0 )
                    continue;
                if( count( $texts ) === 1 )
                {
                    if( $head === null || !preg_match( '/\d/', $texts[0] ) )
                    {
                        // the bold part / the first line of the cell (a note may follow it)
                        $name = '';
                        foreach( $x->query( './/b|.//strong', $cells[0] ) as $b )
                            if( $name === '' )
                                $name = PanwData::nodeText( $b );
                        if( $name === '' )
                            $name = explode( "\n", PanwData::nodeText( $cells[0], "\n" ) )[0];
                        $product = $last = trim( $name, " \u{2122}\u{00AE}" );
                        $head = null;
                        $sub = '';
                    }
                    continue;
                }
                $low = array_map( 'mb_strtolower', $texts );
                // a header: Version | Release Date | End-of-Life Date (also "AWS Version", "On-prem Version", "Versions")
                if( preg_match( '/version|product|platform/', $low[0] ) && !preg_match( '/^\d/', $texts[0] ) && preg_match( '/date|end.of/', implode( ' ', array_slice( $low, 1 ) ) ) )
                {
                    $head = $low;
                    $sub = preg_match( '/^(.+?)\s+version$/i', $texts[0], $m ) && !preg_match( '/^(on-prem|globalprotect app)$/i', $m[1] ) ? $m[1] : '';
                    continue;
                }
                // PAN-OS: "Standard Support | Extended Support" below "End-of-Life Date"
                if( $head !== null && preg_match( '/standard/', $low[0] ) && preg_match( '/extended/', $low[1] ) )
                {
                    $i = self::find( $head, '/end.of.life/' );
                    if( $i !== null )
                        array_splice( $head, $i, 1, array( 'end-of-life (standard)', 'extended support' ) );
                    continue;
                }
                if( $head === null || $product === '' )
                    continue;
                $last = $product;
                $get = function( ?int $i ) use ( $texts ) { return $i === null ? '' : (string)( $texts[$i] ?? '' ); };
                $rel = $get( self::find( $head, '/^(?!.*end.of).*(release|launch)/' ) );
                $eol = $get( self::find( $head, '/end.of.life/' ) );
                $ext = $get( self::find( $head, '/extended/' ) );
                $notes = array();
                foreach( $head as $i => $h )
                    if( $i > 0 && isset( $texts[$i] ) && !preg_match( '/^(?!.*end.of).*(release|launch)|end.of.life|extended/', $h ) )
                        $notes[] = $h . ': ' . $texts[$i];
                $out[] = array( 'product' => $product . ( $sub !== '' ? ' - ' . $sub : '' ), 'version' => $texts[0],
                    'released' => PanwData::date( $rel ) ?: $rel, 'end_of_life' => PanwData::date( $eol ) ?: $eol,
                    'extended' => PanwData::date( $ext ) ?: $ext, 'notes' => implode( '; ', $notes ) );
            }
        }
        return $out;
    }

    private static function find( array $head, string $re ): ?int
    {
        foreach( $head as $i => $h )
            if( preg_match( $re, $h ) )
                return $i;
        return null;
    }

    /** 'supported' / 'extended support' / 'end of life' by the dates and today; '' when the end of life is no date */
    public static function state( string $eol, string $extended, ?int $now = null ): string
    {
        $today = date( 'Y-m-d', $now ?? time() );
        $isDate = function( $d ) { return (bool)preg_match( '/^\d{4}-\d\d-\d\d$/', $d ); };
        if( !$isDate( $eol ) )
            return preg_match( '/latest|active|no eol/i', $eol ) ? 'supported' : '';
        if( $today < $eol )
            return 'supported';
        return $isDate( $extended ) && $today < $extended ? 'extended support' : 'end of life';
    }

    public function allRows( string $dir ): array
    {
        $j = $this->readData( $dir, 'eol-software' );
        $rows = array();
        foreach( (array)( $j['rows'] ?? array() ) as $r )
            if( is_array( $r ) )
                $rows[] = array( 'product' => (string)( $r['product'] ?? '' ), 'version' => (string)( $r['version'] ?? '' ), 'released' => (string)( $r['released'] ?? '' ),
                    'end_of_life' => (string)( $r['end_of_life'] ?? '' ), 'extended' => (string)( $r['extended'] ?? '' ),
                    'state' => self::state( (string)( $r['end_of_life'] ?? '' ), (string)( $r['extended'] ?? '' ) ), 'notes' => (string)( $r['notes'] ?? '' ),
                    'url' => self::URL );
        return $rows;
    }

    public function match( array $row, array $filter ): bool
    {
        // product: the product or one of its parts ("Panorama Plugins" also finds "Panorama Plugins - AWS")
        $product = trim( (string)( $filter['product'] ?? '' ) );
        unset( $filter['product'] );
        if( $product !== '' && strcasecmp( $row['product'], $product ) !== 0 && stripos( $row['product'], $product . ' - ' ) !== 0 )
            return FALSE;
        return parent::match( $row, $filter );
    }
}
