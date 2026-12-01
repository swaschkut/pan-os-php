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
 * PANW data source: the end-of-life announcements of Palo Alto Networks (www.paloaltonetworks.com, the public page
 * "End-of-Life Announcements"): one row per announcement - title, effective date, the dates named in the text, the text
 * and its links. An announcement is a text block of the page whose first bold line is its title.
 * Cached: data/eol-announcements.json.
 */
class PanwDataEolAnnouncements extends PanwDataSource
{
    const HOST = 'www.paloaltonetworks.com';
    const URL = 'https://www.paloaltonetworks.com/services/support/end-of-life-announcements';
    const TEXT_MAX = 4000;

    public function id(): string
    {
        return 'eol-announcements';
    }

    public function title(): string
    {
        return 'End of life - announcements';
    }

    public function group(): string
    {
        return 'End of life';
    }

    public function label(): string
    {
        return 'Announcements';
    }

    public function description(): string
    {
        return 'The end-of-sale / end-of-life announcements of Palo Alto Networks (End-of-Life Announcements), newest first.';
    }

    public function hosts(): array
    {
        return array( self::HOST );
    }

    public function columns(): array
    {
        return array( 'effective' => 'Effective', 'title' => 'Announcement', 'dates' => 'Dates named', 'text' => 'Text', 'links' => 'Links', 'url' => 'Page' );
    }

    public function filters(): array
    {
        return array( 'q' => array( 'label' => 'Search (e.g. Panorama, plugin)', 'kind' => 'text' ) );
    }

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        $url = (string)( $opt['start'][0] ?? self::URL );
        $rows = self::parse( $fetch( $url ) );
        if( count( $rows ) === 0 )
            throw new RuntimeException( $url . ': no announcement found (the page may have changed)' );
        $this->writeData( $dir, 'eol-announcements', array( 'url' => self::URL, 'fetched' => time(), 'rows' => $rows ) );
        $log( count( $rows ) . ' announcements' );
        return array( 'rows' => count( $rows ), 'warnings' => array() );
    }

    /** the announcements of the page: list of array( title, effective, dates, text, links ) */
    public static function parse( string $html ): array
    {
        $x = PanwData::dom( $html );
        $out = array();
        foreach( $x->query( '//div[contains(concat(" ", normalize-space(@class), " "), " text ")]' ) as $block )
        {
            if( $x->query( './/div[contains(concat(" ", normalize-space(@class), " "), " text ")]', $block )->length > 0 )
                continue;
            // the title: the first paragraph when it is bold (else the first sentence of the text)
            $text = PanwData::nodeText( $block );
            $title = '';
            foreach( $x->query( './/p|.//h2|.//h3|.//h4|.//li', $block ) as $p )
            {
                $t = PanwData::nodeText( $p );
                if( $t === '' )
                    continue;
                $bold = '';
                foreach( $x->query( './/b|.//strong', $p ) as $n )
                    $bold .= ' ' . PanwData::nodeText( $n );
                if( ( $p->nodeName !== 'p' || trim( (string)preg_replace( '/\s+/u', ' ', $bold ) ) === $t ) && mb_strlen( $t ) <= 200 )
                    $title = $t;
                break;
            }
            if( $title !== '' && mb_strpos( $text, $title ) === 0 )
                $body = trim( mb_substr( $text, mb_strlen( $title ) ) );
            else
            {
                $body = $text;
                $title = preg_match( '/^(.{20,200}?[.!?])(\s|$)/u', $text, $m ) ? $m[1] : mb_substr( $text, 0, 120 );
            }
            if( mb_strlen( $body ) < 20 )
                continue;
            $dates = array();
            if( preg_match_all( '/\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?\s+\d{1,2}(?:st|nd|rd|th)?,?\s+\d{4}\b|\b\d{1,2}\/\d{1,2}\/\d{4}\b/', $body, $m ) )
                foreach( $m[0] as $d )
                    if( ( $v = PanwData::date( $d ) ) !== '' )
                        $dates[$v] = TRUE;
            $effective = '';
            if( preg_match( '/effective\s+(?:immediately\s+)?(?:as of\s+)?(\S+\s+\S+\s+\d{4}|\d{1,2}\/\d{1,2}\/\d{4})/i', $body, $m ) )
                $effective = PanwData::date( $m[1] );
            if( $effective === '' && count( $dates ) )
                $effective = array_keys( $dates )[0];
            $out[] = array( 'title' => $title, 'effective' => $effective, 'dates' => array_keys( $dates ),
                'text' => mb_substr( $body, 0, self::TEXT_MAX ), 'links' => PanwData::nodeLinks( $x, $block, 'https://' . self::HOST ) );
        }
        return $out;
    }

    public function allRows( string $dir ): array
    {
        $j = $this->readData( $dir, 'eol-announcements' );
        $rows = array();
        foreach( (array)( $j['rows'] ?? array() ) as $r )
            if( is_array( $r ) )
                $rows[] = array( 'effective' => (string)( $r['effective'] ?? '' ), 'title' => (string)( $r['title'] ?? '' ),
                    'dates' => array_values( array_filter( (array)( $r['dates'] ?? array() ), 'is_string' ) ), 'text' => (string)( $r['text'] ?? '' ),
                    'links' => array_values( array_filter( (array)( $r['links'] ?? array() ), function( $l ) { return is_array( $l ) && preg_match( '#^https://#', (string)( $l['url'] ?? '' ) ); } ) ),
                    'url' => self::URL );
        // newest first (the page order for the same date)
        $i = 0;
        foreach( $rows as &$r )
            $r['_n'] = $i++;
        unset( $r );
        usort( $rows, function( $a, $b ) { return strcmp( $b['effective'], $a['effective'] ) ?: $a['_n'] - $b['_n']; } );
        foreach( $rows as &$r )
            unset( $r['_n'] );
        return $rows;
    }

    public function match( array $row, array $filter ): bool
    {
        $search = $row;
        $search['links'] = implode( ' ', array_map( function( $l ) { return $l['text']; }, $row['links'] ) );
        return parent::match( $search, $filter );
    }
}
