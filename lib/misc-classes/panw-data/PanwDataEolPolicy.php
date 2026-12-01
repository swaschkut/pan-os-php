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
 * PANW data source: the end-of-life policy of Palo Alto Networks (www.paloaltonetworks.com, the public page
 * "End-of-Life Policy"): one row per section - hardware products, software products, Panorama plugins, Prisma Access
 * plugins, Cortex XDR, GlobalProtect, SaaS, ION, key terms, … - with its text (paragraphs, list items as "• ") and links.
 * A section is a text block of the page; its title is its first bold paragraph (the block before: "Introduction").
 * Cached: data/eol-policy.json.
 */
class PanwDataEolPolicy extends PanwDataSource
{
    const HOST = 'www.paloaltonetworks.com';
    const URL = 'https://www.paloaltonetworks.com/services/support/end-of-life-announcements/end-of-life-policy';
    const TEXT_MAX = 8000;

    public function id(): string
    {
        return 'eol-policy';
    }

    public function title(): string
    {
        return 'End of life - policy';
    }

    public function group(): string
    {
        return 'End of life';
    }

    public function label(): string
    {
        return 'Policy';
    }

    public function description(): string
    {
        return 'The end-of-life policy of Palo Alto Networks: notice before the end of sale, how long hardware, software, plugins, '
            . 'GlobalProtect, Cortex XDR, SaaS and ION are supported, and the key terms.';
    }

    public function hosts(): array
    {
        return array( self::HOST );
    }

    public function columns(): array
    {
        return array( 'section' => 'Section', 'policy' => 'Policy', 'links' => 'Links', 'url' => 'Page' );
    }

    public function filters(): array
    {
        return array( 'q' => array( 'label' => 'Search (e.g. hardware, 5 years, plugin)', 'kind' => 'text' ) );
    }

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        $url = (string)( $opt['start'][0] ?? self::URL );
        $rows = self::parse( $fetch( $url ) );
        if( count( $rows ) < 2 )
            throw new RuntimeException( $url . ': no policy sections found (the page may have changed)' );
        $this->writeData( $dir, 'eol-policy', array( 'url' => self::URL, 'fetched' => time(), 'rows' => $rows ) );
        $log( count( $rows ) . ' sections' );
        return array( 'rows' => count( $rows ), 'warnings' => array() );
    }

    /** the sections of the page: list of array( section, policy (lines), links ) */
    public static function parse( string $html ): array
    {
        $x = PanwData::dom( $html );
        $out = array();
        $blocks = $x->query( '//div[contains(concat(" ", normalize-space(@class), " "), " text ")][not(.//div[contains(concat(" ", normalize-space(@class), " "), " text ")])]' );
        foreach( $blocks as $block )
        {
            $lines = array();
            $section = '';
            foreach( $x->query( './/p|.//li|.//h2|.//h3|.//h4', $block ) as $n )
            {
                // a paragraph inside a list item is read with the item
                if( $n->nodeName === 'p' && $x->query( 'ancestor::li', $n )->length > 0 )
                    continue;
                $t = PanwData::nodeText( $n );
                if( $t === '' )
                    continue;
                $bold = '';
                foreach( $x->query( './/b|.//strong', $n ) as $b )
                    $bold .= ' ' . PanwData::nodeText( $b );
                if( $section === '' && count( $lines ) === 0 && $n->nodeName !== 'li' && trim( (string)preg_replace( '/\s+/u', ' ', $bold ) ) === $t )
                {
                    $section = rtrim( $t, ': ' );
                    continue;
                }
                $lines[] = ( $n->nodeName === 'li' ? '• ' : '' ) . $t;
            }
            if( count( $lines ) === 0 )
                continue;
            if( $section === '' )
            {
                // the text before the first section (the introduction); a block without a title after it: part of the section before
                if( count( $out ) === 0 )
                    $section = 'Introduction';
                else
                {
                    $last = count( $out ) - 1;
                    $out[$last]['policy'] = mb_substr( $out[$last]['policy'] . "\n" . implode( "\n", $lines ), 0, self::TEXT_MAX );
                    $out[$last]['links'] = array_merge( $out[$last]['links'], PanwData::nodeLinks( $x, $block, 'https://' . self::HOST ) );
                    continue;
                }
            }
            $out[] = array( 'section' => $section, 'policy' => mb_substr( implode( "\n", $lines ), 0, self::TEXT_MAX ),
                'links' => PanwData::nodeLinks( $x, $block, 'https://' . self::HOST ) );
        }
        return $out;
    }

    public function allRows( string $dir ): array
    {
        $j = $this->readData( $dir, 'eol-policy' );
        $rows = array();
        foreach( (array)( $j['rows'] ?? array() ) as $r )
            if( is_array( $r ) )
                $rows[] = array( 'section' => (string)( $r['section'] ?? '' ), 'policy' => (string)( $r['policy'] ?? '' ),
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
