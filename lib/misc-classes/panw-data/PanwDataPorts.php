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
 * The data ports of a firewall from the front panel table of its hardware reference (source "hardware"):
 * "Ethernet ports 1 through 12 | Twelve RJ-45 10Mbps/…/10Gbps ports", "SFP ports 13 through 20 | PA-3220 firewall—Ports
 * 13 through 16 are SFP (1Gbps) and ports 17 through 20 are SFP or SFP+ (10Gbps) …", "QSFP+ ports 21 through 24 | (PA-3260
 * only) …". Per model: ethernet1/x-1/y, connector, transceivers, speeds, count, notes (ZTP, PoE, fail-open, breakout).
 * A table without port numbers (e.g. "Eight SFP28 ports"): numbered in the order of the table - marked "derived".
 * Not data ports: MGT, HA1, HSCI, console, USB, log ports. Chassis (line cards) are not covered.
 *
 * Every component of a panel table (front and back: data ports, HA, management, console, USB, LEDs, drives, fans, power)
 * with its item number - the number the drawing of the page shows: parts() / partsForModel().
 */
class PanwDataPorts
{
    const WORDS = array( 'one' => 1, 'two' => 2, 'three' => 3, 'four' => 4, 'five' => 5, 'six' => 6, 'seven' => 7, 'eight' => 8, 'nine' => 9, 'ten' => 10,
        'eleven' => 11, 'twelve' => 12, 'thirteen' => 13, 'fourteen' => 14, 'fifteen' => 15, 'sixteen' => 16, 'seventeen' => 17, 'eighteen' => 18,
        'nineteen' => 19, 'twenty' => 20, 'twenty-four' => 24, 'twenty-eight' => 28, 'thirty-two' => 32, 'forty-eight' => 48 );
    /** transceiver / connector names, the most specific first */
    const TYPES = array( 'QSFP-DD' => '/\bQSFP-?DD\b/i', 'QSFP28' => '/\bQSFP28\b/i', 'QSFP+' => '/\bQSFP\+/i', 'QSFP' => '/\bQSFP(?![-+0-9A-Za-z])/i',
        'SFP28' => '/\bSFP28\b/i', 'SFP+' => '/\bSFP\+/i', 'SFP' => '/\bSFP(?![-+0-9A-Za-z\/]*\+)(?![0-9])/i', 'RJ-45' => '/\bRJ-?45\b/i' );
    /** not a data port */
    const NOT_DATA = '/\b(HA1|HA2|HA-?1|HSCI|MGT|management|console|USB|LED|log(ging)?|AUX|power|fan|drive|QR|antenna|SIM|reset|ground|PCI)\b/i';

    /** a number written as a word or digits ("Twelve", "4"), null when none */
    public static function number( string $w ): ?int
    {
        if( ctype_digit( $w ) )
            return (int)$w;
        return self::WORDS[strtolower( $w )] ?? null;
    }

    /**
     * the port tables of a front panel page: list of array( models (the models the paragraph before the table names; empty:
     * every model of the page), entries ). Tables after a paragraph about the back / top panel are left out.
     */
    public static function sections( string $html ): array
    {
        $x = PanwData::dom( $html );
        $out = array();
        foreach( $x->query( '//table' ) as $table )
        {
            $models = null;
            for( $k = 1; $k <= 4 && $models === null; $k++ )
            {
                // a paragraph: <p> or <div class="p"> (docs.paloaltonetworks.com) - not one inside a table
                $p = $x->query( '(preceding::*[self::p or contains(concat(" ", normalize-space(@class), " "), " p ")][not(ancestor::table)])[last() - ' . ( $k - 1 ) . ']', $table )->item( 0 );
                if( $p === null )
                    break;
                $t = PanwData::nodeText( $p );
                if( preg_match( '/\b(back|rear|top|bottom|side)\s+panels?\b/i', $t ) && !preg_match( '/\bfront\s+panels?\b/i', $t ) )
                    continue 2;
                if( preg_match( '/\bfront\s+panels?\b/i', $t ) )
                    $models = PanwDataHardware::modelsIn( $t );
            }
            $entries = array();
            foreach( PanwData::leafRows( $x, $table ) as $tr )
            {
                // the cells (docs.paloaltonetworks.com wraps them in a <div> inside the row)
                $c = array();
                foreach( $x->query( './td|./th|./div/td|./div/th', $tr ) as $cell )
                    $c[] = $cell;
                if( count( $c ) < 3 || $c[0]->nodeName === 'th' )
                    continue;
                foreach( self::row( PanwData::nodeText( $c[1] ), PanwData::nodeText( $c[2] ) ) as $e )
                    $entries[] = $e;
            }
            if( count( $entries ) )
                $out[] = array( 'models' => $models ?? array(), 'entries' => $entries );
        }
        return $out;
    }

    /** the categories of a component (parts()), the first that matches the name of the component */
    const CATEGORIES = array(
        'High availability' => '/\b(HA-?[12]?(-[AB])?|HSCI|high availability)\b/i',
        'Console' => '/\bconsole\b/i',
        'Management' => '/\b(MGT|management|AUX|log(ging)?)\b/i',
        'USB' => '/\bUSB\b/i',
        'Status' => '/\b(LEDs?|indicators?|status)\b/i',
        'Power' => '/\b(power|PS-?\d|PSU|ground(ing)?|ESD|earth)\b/i',
        'Cooling' => '/\b(fans?|air|exhaust|intake|filter)\b/i',
        'Storage' => '/\b(drives?|SSD|HDD|disk|RAID|storage|NVMe|SD card)\b/i',
        'Wireless' => '/\b(antennas?|SIM|Wi-?Fi|5G|LTE|cellular)\b/i',
    );

    /**
     * every component of the panel tables of a page (item | component | description): list of array( panel (front / back),
     * models (the models the paragraph before the table names; empty: every model of the page), entries: list of array(
     * item (the number in the drawing), name, text, category, only (models the row is for), ports (row(): a data port),
     * summary ("2x RJ-45 10M/100M/1G" of a component that is no data port) ) ). $panel: the panel of the page; a table
     * after a paragraph about the other panel belongs to that one.
     */
    public static function parts( string $html, string $panel = 'front' ): array
    {
        $x = PanwData::dom( $html );
        $out = array();
        foreach( $x->query( '//table' ) as $table )
        {
            $models = null;
            $of = $panel;
            for( $k = 1; $k <= 4 && $models === null; $k++ )
            {
                $p = $x->query( '(preceding::*[self::p or contains(concat(" ", normalize-space(@class), " "), " p ")][not(ancestor::table)])[last() - ' . ( $k - 1 ) . ']', $table )->item( 0 );
                if( $p === null )
                    break;
                $t = PanwData::nodeText( $p );
                $back = (bool)preg_match( '/\b(back|rear)[\s-]+panels?\b/i', $t );
                $front = (bool)preg_match( '/\bfront[\s-]+panels?\b/i', $t );
                if( !$back && !$front )
                    continue;
                if( $back !== $front )
                    $of = $back ? 'back' : 'front';
                $models = PanwDataHardware::modelsIn( $t );
            }
            $entries = array();
            foreach( PanwData::leafRows( $x, $table ) as $tr )
            {
                $c = array();
                foreach( $x->query( './td|./th|./div/td|./div/th', $tr ) as $cell )
                    $c[] = $cell;
                if( count( $c ) < 3 || $c[0]->nodeName === 'th' )
                    continue;
                $item = trim( (string)preg_replace( '/\s+/', ' ', PanwData::nodeText( $c[0] ) ) );
                $name = trim( (string)preg_replace( '/\s+/', ' ', PanwData::nodeText( $c[1] ) ) );
                $text = trim( (string)preg_replace( '/\s+/', ' ', PanwData::nodeText( $c[2] ) ) );
                // a row of a panel table: a number of the drawing ("1", "5, 6", "3-4") and a component
                if( $name === '' || !preg_match( '/^\d{1,2}(\s*(,|-|–|and)\s*\d{1,2})*$/', $item ) )
                    continue;
                $ports = self::row( $name, $text );
                $only = array();
                if( preg_match( '/\(?\s*((?:PA-[A-Z0-9-]+(?:\s*,\s*|\s+and\s+|\s*,\s*and\s+)?)+)\s+only\b/i', $text, $m ) )
                    $only = PanwDataHardware::modelsIn( $m[1] );
                $entries[] = array( 'item' => $item, 'name' => mb_substr( $name, 0, 120 ), 'text' => mb_substr( $text, 0, 1500 ),
                    'category' => count( $ports ) ? 'Data port' : self::category( $name ), 'only' => $only, 'ports' => $ports,
                    'summary' => count( $ports ) ? '' : self::summary( $name, $text ) );
            }
            if( count( $entries ) )
                $out[] = array( 'panel' => $of, 'models' => $models ?? array(), 'entries' => $entries );
        }
        return $out;
    }

    /** the category of a component that is no data port (CATEGORIES, else "Other") */
    public static function category( string $name ): string
    {
        foreach( self::CATEGORIES as $label => $re )
            if( preg_match( $re, $name ) )
                return $label;
        return 'Other';
    }

    /** "2x RJ-45 10M/100M/1G" of a description ("Two RJ-45 10Mbps/100Mbps/1000Mbps ports for …"); '' when it names no number */
    public static function summary( string $name, string $text ): string
    {
        $words = implode( '|', array_map( function( $w ) { return preg_quote( $w, '/' ); }, array_keys( self::WORDS ) ) );
        // the description starts with the number ("One …", "(PA-3260 only) Two …") - a number further on is not the count
        if( !preg_match( '/^(?:\([^)]*\)\s*)?(?:an?\s+|the\s+)?(' . $words . '|\d{1,2})\s+(?![MG]bps)/i', $text, $m ) )
            return '';
        $count = self::number( $m[1] );
        if( $count === null || $count < 1 )
            return '';
        $types = self::types( $name . ' ' . $text );
        if( preg_match( '/\bmicro[\s-]*USB\b/i', $name . ' ' . $text ) )
            $types = array( 'Micro USB' );
        elseif( !count( $types ) && preg_match( '/\bUSB\b/i', $name ) )
            $types = array( 'USB' );
        // a megabit speed written as 1000Mbps is 1G
        $speed = str_replace( '1000M', '1G', self::speeds( $text ) );
        // "One drive": nothing a short form adds
        if( $count === 1 && !count( $types ) && $speed === '' )
            return '';
        return $count . 'x' . ( count( $types ) ? ' ' . implode( '/', $types ) : '' ) . ( $speed !== '' ? ' ' . $speed : '' );
    }

    /**
     * the components of one model from the sections of its family (parts()): per panel the first section that names the
     * model (else the first for every model), without the rows for other models
     * @return array list of array( panel, item, name, category, summary, text )
     */
    public static function partsForModel( string $model, array $sections ): array
    {
        $out = array();
        foreach( array( 'front', 'back' ) as $panel )
        {
            $pick = null;
            foreach( $sections as $s )
                if( $pick === null && ( $s['panel'] ?? 'front' ) === $panel && in_array( $model, (array)( $s['models'] ?? array() ), TRUE ) )
                    $pick = $s;
            if( $pick === null )
                foreach( $sections as $s )
                    if( $pick === null && ( $s['panel'] ?? 'front' ) === $panel && count( (array)( $s['models'] ?? array() ) ) === 0 )
                        $pick = $s;
            if( $pick === null )
                continue;
            foreach( self::renumbered( (array)( $pick['entries'] ?? array() ) ) as $e )
            {
                if( !is_array( $e ) || ( count( (array)( $e['only'] ?? array() ) ) && !in_array( $model, (array)$e['only'], TRUE ) ) )
                    continue;
                $summary = (string)( $e['summary'] ?? '' );
                $ports = (array)( $e['ports'] ?? array() );
                if( count( $ports ) )
                {
                    $mine = array_values( array_filter( $ports, function( $q ) use ( $model ) { return !count( (array)( $q['only'] ?? array() ) ) || in_array( $model, (array)$q['only'], TRUE ); } ) );
                    // a data port row that is for other models only
                    if( count( $mine ) === 0 )
                        continue;
                    $l = array();
                    foreach( $mine as $q )
                        $l[] = ( $q['from'] !== null && count( $mine ) > 1 ? $q['from'] . ( $q['to'] > $q['from'] ? '-' . $q['to'] : '' ) . ': ' : '' )
                            . ( ( $q['physical'] ?? $q['count'] ) ? ( $q['physical'] ?? $q['count'] ) . 'x ' : '' ) . ( count( (array)$q['types'] ) ? implode( '/', $q['types'] ) : '?' )
                            . ( (string)$q['speed'] !== '' ? ' ' . $q['speed'] : '' );
                    $summary = implode( '; ', $l );
                }
                $out[] = array( 'panel' => $panel, 'item' => (string)( $e['item'] ?? '' ), 'name' => (string)( $e['name'] ?? '' ), 'category' => (string)( $e['category'] ?? 'Other' ),
                    'summary' => $summary, 'text' => (string)( $e['text'] ?? '' ) );
            }
        }
        return $out;
    }

    /**
     * The rows of a panel table with a number that is written twice by mistake ("1, 2, 2, 4": the second "2" is the
     * "3" of the drawing): the second one gets the number that is missing right after it. Anything else stays.
     * @param array $entries rows of parts()
     */
    public static function renumbered( array $entries ): array
    {
        $entries = array_values( array_filter( $entries, 'is_array' ) );
        $used = array();
        foreach( $entries as $e )
            $used[(string)( $e['item'] ?? '' )] = TRUE;
        foreach( $entries as $i => $e )
        {
            $item = (string)( $e['item'] ?? '' );
            if( $i === 0 || !preg_match( '/^\d{1,2}$/', $item ) || (string)( $entries[$i - 1]['item'] ?? '' ) !== $item || isset( $used[(string)( (int)$item + 1 )] ) )
                continue;
            $entries[$i]['item'] = (string)( (int)$item + 1 );
            $used[$entries[$i]['item']] = TRUE;
        }
        return $entries;
    }

    const SPEC_ROWS = 60;       // rows of one table of the specifications
    const SPEC_LINES = 40;      // lines of one cell

    /**
     * The tables of a page of the specifications of a hardware reference ("Specification | Value": power supplies, input
     * voltage, power consumption per model, dimensions, weight ...; or a table with more columns: the power of the cards
     * of a chassis).
     * @return array list of array( title (the heading of the page), columns (texts of the header row), rows (list of
     *   cells; a cell: list of array( d: depth of the line - 0 a paragraph, 1 a bullet, 2 a bullet below it -, t: text )) )
     */
    public static function specs( string $html ): array
    {
        $x = PanwData::dom( $html );
        $h = $x->query( '//h1' )->item( 0 );
        $title = $h !== null ? trim( (string)preg_replace( '/\s+/', ' ', PanwData::nodeText( $h ) ) ) : '';
        $out = array();
        foreach( $x->query( '//table[not(ancestor::table)]' ) as $table )
        {
            $columns = array();
            $rows = array();
            foreach( $x->query( './/tr[count(ancestor::table) = 1]', $table ) as $tr )
            {
                $cells = array();
                $head = TRUE;
                foreach( $x->query( './th|./td', $tr ) as $c )
                {
                    $head = $head && strtolower( $c->nodeName ) === 'th';
                    $lines = array();
                    self::specLines( $c, 0, $lines );
                    $cells[] = array_slice( $lines, 0, self::SPEC_LINES );
                }
                if( count( $cells ) < 2 )
                    continue;
                $flat = array_map( function( $c ) { return implode( ' ', array_column( $c, 't' ) ); }, $cells );
                // the header row: th cells, or the first row "Specification | Value" / "Component | Quantity | ..."
                if( count( $columns ) === 0 && count( $rows ) === 0 && ( $head || preg_match( '/^(specifications?|component|item|sku)\b/i', $flat[0] ) ) )
                {
                    $columns = array_map( function( $t ) { return mb_substr( $t, 0, 80 ); }, $flat );
                    continue;
                }
                if( trim( implode( '', $flat ) ) === '' )
                    continue;
                if( count( $rows ) < self::SPEC_ROWS )
                    $rows[] = $cells;
            }
            if( count( $rows ) )
                $out[] = array( 'title' => mb_substr( $title, 0, 160 ), 'columns' => $columns, 'rows' => $rows );
        }
        return $out;
    }

    /** the lines of a cell: paragraphs (depth 0) and the items of its lists (depth 1, 2 ...) in the order of the page */
    private static function specLines( DOMNode $n, int $depth, array &$lines ): void
    {
        $text = '';
        $flush = function() use ( &$text, &$lines, $depth ) {
            $t = trim( (string)preg_replace( '/\s+/u', ' ', str_replace( "\xc2\xa0", ' ', $text ) ) );
            if( $t !== '' )
                $lines[] = array( 'd' => min( $depth, 4 ), 't' => mb_substr( $t, 0, 400 ) );
            $text = '';
        };
        foreach( $n->childNodes as $c )
        {
            $name = strtolower( $c->nodeName );
            if( $c->nodeType === XML_TEXT_NODE )
                $text .= $c->nodeValue;
            elseif( $c->nodeType !== XML_ELEMENT_NODE || in_array( $name, array( 'script', 'style', 'img', 'figure' ), TRUE ) )
                continue;
            elseif( $name === 'ul' || $name === 'ol' )
            {
                $flush();
                foreach( $c->childNodes as $li )
                    if( strtolower( $li->nodeName ) === 'li' )
                        self::specLines( $li, $depth + 1, $lines );
            }
            elseif( in_array( $name, array( 'p', 'div', 'section', 'dl', 'dt', 'dd', 'table', 'tbody', 'tr', 'td', 'th' ), TRUE ) )
            {
                $flush();
                self::specLines( $c, $depth, $lines );
            }
            elseif( $name === 'br' )
                $flush();
            else
                $text .= $c->textContent;
        }
        $flush();
    }

    /**
     * The specifications of one model: of every table "Specification | Value" the rows with the lines that are for this
     * model (a line that only names models - "PA-3410", "PA-3510 and PA-3520" - starts the lines of those models; lines
     * of other models are left out); a table with more columns as it is.
     * @param array $specs the tables of specs() with their kind and page
     * @return array list of array( kind, title, page, items: list of array( name, lines: list of array( d, t ) ) ) or
     *   array( kind, title, page, columns, rows: list of list of string ) for a table with more than two columns
     */
    public static function specsForModel( string $model, array $specs ): array
    {
        $out = array();
        foreach( $specs as $s )
        {
            if( !is_array( $s ) || !is_array( $s['rows'] ?? null ) )
                continue;
            $base = array( 'kind' => (string)( $s['kind'] ?? '' ), 'title' => (string)( $s['title'] ?? '' ), 'page' => (string)( $s['page'] ?? '' ) );
            $wide = count( array_filter( $s['rows'], function( $r ) { return count( (array)$r ) > 2; } ) ) > 0;
            if( $wide )
            {
                $out[] = $base + array( 'columns' => array_values( array_map( 'strval', (array)( $s['columns'] ?? array() ) ) ),
                    'rows' => array_map( function( $r ) { return array_map( function( $c ) { return implode( '; ', array_column( (array)$c, 't' ) ); }, (array)$r ); }, $s['rows'] ) );
                continue;
            }
            $items = array();
            foreach( $s['rows'] as $r )
            {
                $name = implode( ' ', array_column( (array)( $r[0] ?? array() ), 't' ) );
                $lines = array();
                $skip = null;       // depth of the heading of other models whose lines are left out
                $deeper = FALSE;
                foreach( (array)( $r[1] ?? array() ) as $l )
                {
                    $t = (string)( $l['t'] ?? '' );
                    $d = (int)( $l['d'] ?? 0 );
                    $named = preg_match( '/^(the\s+)?PA-[A-Z0-9-]+(\s*(,|and|&|\/|,\s*and)\s*PA-[A-Z0-9-]+)*(\s+firewalls?)?\s*:?$/i', $t ) ? PanwDataHardware::modelsIn( $t ) : array();
                    if( count( $named ) )
                    {
                        $skip = in_array( $model, $named, TRUE ) ? null : $d;
                        $deeper = FALSE;
                        if( $skip === null )
                            $lines[] = array( 'd' => $d, 't' => $t );
                        continue;
                    }
                    if( $skip !== null )
                    {
                        // the lines of the other models: the deeper ones, or the ones right after the heading; a line
                        // back on the level of the heading after deeper ones is for all again
                        if( $d > $skip )
                            $deeper = TRUE;
                        if( $d > $skip || !$deeper )
                            continue;
                        $skip = null;
                    }
                    $lines[] = array( 'd' => $d, 't' => $t );
                }
                if( $name !== '' && count( $lines ) )
                    $items[] = array( 'name' => mb_substr( $name, 0, 120 ), 'lines' => $lines );
            }
            if( count( $items ) )
                $out[] = $base + array( 'items' => $items );
        }
        return $out;
    }

    /** "AC / DC", "AC", "DC" or "" (no electrical specifications read): the power supplies of a model by its electrical specifications */
    public static function power( array $specs ): string
    {
        $text = '';
        foreach( $specs as $s )
            if( ( $s['kind'] ?? '' ) === 'electrical' )
                foreach( (array)( $s['items'] ?? array() ) as $i )
                    $text .= ' ' . $i['name'] . ' ' . implode( ' ', array_column( (array)$i['lines'], 't' ) );
        $ac = (bool)preg_match( '/\bAC\b|\d\s*VAC\b/', $text );
        $dc = (bool)preg_match( '/\bDC\b|\d\s*VDC\b/', $text );
        return $ac && $dc ? 'AC / DC' : ( $ac ? 'AC' : ( $dc ? 'DC' : '' ) );
    }

    /** the transceivers / connectors named in a text, most specific first */
    public static function types( string $text ): array
    {
        $out = array();
        foreach( self::TYPES as $name => $re )
            if( preg_match( $re, $text ) )
                $out[] = $name;
        // "QSFP28" alone matches "QSFP" as well: keep the specific one
        if( count( array_intersect( $out, array( 'QSFP-DD', 'QSFP28', 'QSFP+' ) ) ) )
            $out = array_values( array_diff( $out, array( 'QSFP' ) ) );
        return $out;
    }

    /** the speeds named in a text: "10Mbps/100Mbps/1Gbps" -> 10M/100M/1G, "40/100 Gbps" -> 40G/100G */
    public static function speeds( string $text ): string
    {
        $out = array();
        if( preg_match_all( '/\b(\d+(?:\.\d+)?(?:\s*[MG](?:bps|pbs))?(?:\s*\/\s*\d+(?:\.\d+)?(?:\s*[MG](?:bps|pbs))?)*)\s*([MG])(?:bps|pbs)\b/i', $text, $m, PREG_SET_ORDER ) )
            foreach( $m as $one )
            {
                $unit = strtoupper( $one[2] );
                $parts = array();
                foreach( explode( '/', $one[1] ) as $p )
                {
                    $p = trim( $p );
                    $parts[] = preg_match( '/^([\d.]+)\s*([MG])/i', $p, $u ) ? $u[1] . strtoupper( $u[2] ) : $p . $unit;
                }
                $out[implode( '/', $parts )] = TRUE;
            }
        // "10/100/1000" without a unit (megabit)
        if( !count( $out ) && preg_match( '#\b10/100/1000\b#', $text ) )
            $out['10M/100M/1G'] = TRUE;
        return implode( ', ', array_keys( $out ) );
    }

    /**
     * the data ports of one row of a front panel table: list of array( only (models the row is for, empty: all), from, to,
     * count, connector, types, speed, notes, numbered (from the page) )
     */
    public static function row( string $component, string $desc ): array
    {
        $component = trim( preg_replace( '/\s+/', ' ', $component ) );
        $desc = trim( preg_replace( '/\s+/', ' ', str_replace( array( "\u{2014}", "\u{2013}" ), array( ' — ', ' – ' ), $desc ) ) );
        if( !preg_match( '/\b(ethernet|RJ-?45|SFP|QSFP|combo|copper|ports?)\b/i', $component ) || preg_match( self::NOT_DATA, $component ) )
            return array();
        // a data port needs a connector of its own (not "ports" of something else)
        $baseTypes = self::types( $component );
        if( !count( $baseTypes ) && !preg_match( '/\b(ethernet|copper)\b/i', $component ) )
            return array();
        if( preg_match( '/\bethernet\b/i', $component ) && !count( $baseTypes ) )
            $baseTypes = array( 'RJ-45' );
        // (PA-3260 only)
        $only = array();
        if( preg_match( '/\(?\s*((?:PA-[A-Z0-9-]+(?:\s*,\s*|\s+and\s+|\s*,\s*and\s+)?)+)\s+only\b/i', $desc, $m ) )
            $only = PanwDataHardware::modelsIn( $m[1] );
        $notes = self::notes( $desc );
        $words = implode( '|', array_map( function( $w ) { return preg_quote( $w, '/' ); }, array_keys( self::WORDS ) ) );
        // "PA-3220 firewall — Ports 13 through 16 are … PA-3250 and PA-3260 firewalls — Ports 13 through 20 are …", and
        // "PA-550 Two SFP 1Gbps ports … (Ports 13 and 14) PA-560 Four SFP 1Gbps ports … (Ports 17 through 20)"
        $parts = preg_split( '/((?:PA-[A-Z0-9-]+)(?:(?:\s*,\s*and\s+|\s*,\s*|\s+and\s+)PA-[A-Z0-9-]+)*)\s+(?:(?:firewalls?|models?)\s*[—–:-]\s*|(?=(?:' . $words . ')\s))/i', $desc, -1, PREG_SPLIT_DELIM_CAPTURE );
        $segments = array();
        if( count( $parts ) > 1 )
        {
            for( $i = 1; $i < count( $parts ); $i += 2 )
                $segments[] = array( PanwDataHardware::modelsIn( $parts[$i] ), (string)( $parts[$i + 1] ?? '' ) );
        }
        else
            $segments[] = array( $only, $desc );
        $range = preg_match( '/\b(\d+)\s*(?:through|to|-|–)\s*(\d+)\b/i', $component, $r ) ? array( (int)$r[1], (int)$r[2] ) : null;
        if( $range === null && preg_match( '/\bport\s+(\d+)\b/i', $component, $r ) )
            $range = array( (int)$r[1], (int)$r[1] );
        $out = array();
        foreach( $segments as list( $models, $text ) )
        {
            // the port numbers of the row: of its component, else the ones its text starts with or names in brackets
            // ("Ports 1 through 8 Eight …", "Ports 23 and 24 Two …", "… (Ports 13 and 14)"), else the first range of
            // the text of the model (of the description)
            $own = $range;
            if( $own === null && preg_match( '/(?:^\s*|\(\s*)ports?\s+(\d+)\s*(?:through|to|-|–|and)\s*(\d+)\b/i', $text, $r ) )
                $own = array( (int)$r[1], (int)$r[2] );
            if( $own === null && preg_match( '/\bports?\s+(\d+)\s*(?:through|to|-|–)\s*(\d+)\b/i', count( $segments ) > 1 ? $text : $desc, $r ) )
                $own = array( (int)$r[1], (int)$r[2] );
            $subs = array();
            if( preg_match_all( '/\bports?\s+(\d+)\s*(?:through|to|-|–)\s*(\d+)\s+(?:are|is)\s+(.+?)(?=,?\s+and\s+ports?\s+\d|\.\s|\.$|;|$)/i', $text, $sm, PREG_SET_ORDER ) )
                foreach( $sm as $s )
                    $subs[] = array( (int)$s[1], (int)$s[2], $s[3] );
            if( count( $subs ) === 0 )
            {
                $count = null;
                // the first number (word or digits) before the connector: "Twelve RJ-45 …", "(PA-3260 only) Two QSFP+ …" -
                // not a port number ("Ports 1 through 8 Eight …": eight, not one)
                $plain = (string)preg_replace( '/\bports?\s+\d+\s*(?:through|to|-|–|and)\s*\d+\b/i', ' ', $text );
                if( preg_match( '/(?<![\w-])(' . $words . '|\d{1,2})\s+(?:[\w\/+().-]+\s+){0,4}?(?:RJ-?45|SFP|QSFP|ports?|combo|copper|ethernet)/i', $plain, $cm ) )
                    $count = self::number( $cm[1] );
                $types = $baseTypes;
                // "SFP ports … SFP (1Gbps) or SFP+ (10Gbps)": both (a copper port stays copper)
                foreach( self::types( $text ) as $t )
                    if( !in_array( $t, $types, TRUE ) && $t !== 'RJ-45' && !in_array( 'RJ-45', $baseTypes, TRUE ) )
                        $types[] = $t;
                $out[] = self::entry( $models, $own, $count, $types, self::speeds( $text ), $notes );
            }
            else
                foreach( $subs as list( $from, $to, $what ) )
                {
                    $types = self::types( $what ) ?: $baseTypes;
                    $out[] = self::entry( $models, array( $from, $to ), null, $types, self::speeds( $what ), $notes );
                }
        }
        return $out;
    }

    private static function entry( array $only, ?array $range, ?int $count, array $types, string $speed, array $notes ): array
    {
        $types = array_values( array_unique( $types ) );
        // SFP+ ports take SFP as well, SFP28 takes SFP+ / SFP: shown as written
        $order = array_flip( array( 'RJ-45', 'SFP', 'SFP+', 'SFP28', 'QSFP', 'QSFP+', 'QSFP28', 'QSFP-DD' ) );
        usort( $types, function( $a, $b ) use ( $order ) { return ( $order[$a] ?? 99 ) <=> ( $order[$b] ?? 99 ); } );
        if( $range !== null && $range[1] < $range[0] )
            $range = null;
        // "QSFP28 ports 27 through 36 | Two … ports … Ports 27, 28, 29, and 30 break out from port 35": two ports, the range
        // has their breakout interfaces
        $physical = null;
        if( $range !== null && $count !== null && $count < $range[1] - $range[0] + 1 )
        {
            $physical = $count;
            $notes[] = $count . ' physical port(s) - the range includes breakout interfaces';
        }
        return array( 'only' => $only, 'from' => $range[0] ?? null, 'to' => $range[1] ?? null,
            'count' => $range !== null ? $range[1] - $range[0] + 1 : $count, 'physical' => $physical, 'types' => $types,
            'connector' => in_array( 'RJ-45', $types, TRUE ) && count( $types ) > 1 ? 'combo' : ( $types === array( 'RJ-45' ) ? 'copper' : ( count( $types ) ? 'transceiver' : '' ) ),
            'speed' => $speed, 'notes' => $notes, 'numbered' => $range !== null );
    }

    /** ZTP, PoE, fail-open, breakout, HA1 remap */
    private static function notes( string $desc ): array
    {
        $n = array();
        if( preg_match( '/\bport\s+(\d+)\s+is\s+(?:a|used for)\s+zero touch|\bport\s+(\d+)\s+is\s+(?:a\s+)?(?:ZTP|used for Zero Touch)/i', $desc, $m ) )
            $n[] = 'port ' . ( $m[1] ?: $m[2] ) . ': ZTP';
        elseif( preg_match( '/zero touch provisioning/i', $desc ) )
            $n[] = 'ZTP';
        if( preg_match( '/\bports?\s+([\d,\s]+(?:and\s+\d+)?)\s+are\s+(?:Power over Ethernet|PoE)/i', $desc, $m ) )
            $n[] = 'PoE: ' . trim( preg_replace( '/\s*(,|and)\s*/', ', ', $m[1] ), ', ' );
        if( preg_match( '/\bports?\s+(\d+)\s+and\s+(\d+)\s+are\s+fail-open/i', $desc, $m ) )
            $n[] = 'fail-open: ' . $m[1] . ', ' . $m[2];
        if( preg_match( '/broken out into (\w+)/i', $desc, $m ) )
            $n[] = 'breakout ' . ( self::number( $m[1] ) ?? $m[1] ) . 'x';
        if( preg_match_all( '/\bports?\s+((?:\d+\s*(?:,|and|,\s*and)?\s*)+?)\s+break\s*out\s+from\s+port\s+(\d+)/i', $desc, $mm, PREG_SET_ORDER ) )
            foreach( $mm as $m )
            {
                preg_match_all( '/\d+/', $m[1], $d );
                $n[] = count( $d[0] ) ? 'breakout of ' . $m[2] . ': ' . min( $d[0] ) . '-' . max( $d[0] ) : '';
            }
        $n = array_values( array_filter( $n ) );
        if( preg_match( '/remapped as HA-?1/i', $desc ) )
            $n[] = 'can be HA1';
        return $n;
    }

    /**
     * the data ports of one model from the sections of its family: the section that names the model (else one for every
     * model), its entries for this model, numbered (a missing number: after the ones before, "derived")
     * @return array list of array( interfaces, from, to, count, types, connector, speed, notes, source )
     */
    public static function forModel( string $model, array $sections ): array
    {
        $pick = null;
        foreach( $sections as $s )
            if( $pick === null && in_array( $model, (array)$s['models'], TRUE ) )
                $pick = $s;
        if( $pick === null )
            foreach( $sections as $s )
                if( $pick === null && count( (array)$s['models'] ) === 0 )
                    $pick = $s;
        if( $pick === null )
            return array();
        $out = array();
        $next = 1;
        foreach( (array)$pick['entries'] as $e )
        {
            if( count( (array)$e['only'] ) && !in_array( $model, (array)$e['only'], TRUE ) )
                continue;
            $from = $e['from'];
            $to = $e['to'];
            $source = 'page';
            if( $from === null )
            {
                if( !$e['count'] )
                    continue;
                $from = $next;
                $to = $next + (int)$e['count'] - 1;
                $source = 'derived';
            }
            $next = max( $next, (int)$to + 1 );
            $out[] = array( 'interfaces' => 'ethernet1/' . $from . ( $to > $from ? '-1/' . $to : '' ), 'from' => (int)$from, 'to' => (int)$to,
                'count' => (int)$to - (int)$from + 1, 'physical' => $e['physical'] ?? null, 'types' => $e['types'], 'connector' => $e['connector'], 'speed' => $e['speed'], 'notes' => $e['notes'], 'source' => $source );
        }
        usort( $out, function( $a, $b ) { return $a['from'] <=> $b['from']; } );
        return $out;
    }

    /** the class of a range for counting: the fastest connector it takes (RJ-45 copper, SFP, SFP+, SFP28, QSFP+, …) */
    public static function kind( array $p ): string
    {
        if( ( $p['connector'] ?? '' ) === 'combo' )
            return 'SFP/RJ-45 combo';
        $names = array( 'QSFP-DD' => 'QSFP-DD (400G)', 'QSFP28' => 'QSFP28 (100G)', 'QSFP+' => 'QSFP+ (40G)', 'QSFP' => 'QSFP', 'SFP28' => 'SFP28 (25G)',
            'SFP+' => 'SFP+ (10G)', 'SFP' => 'SFP (1G)', 'RJ-45' => 'RJ-45 (copper)' );
        foreach( $names as $t => $label )
            if( in_array( $t, (array)( $p['types'] ?? array() ), TRUE ) )
                return $label;
        return 'other';
    }

    /** physical ports by class: label => count (in the order of KIND_ORDER) */
    public static function counts( array $ports ): array
    {
        $out = array();
        foreach( $ports as $p )
        {
            $k = self::kind( $p );
            $out[$k] = ( $out[$k] ?? 0 ) + (int)( $p['physical'] ?? $p['count'] );
        }
        return $out;
    }

    const KIND_ORDER = array( 'RJ-45 (copper)', 'SFP/RJ-45 combo', 'SFP (1G)', 'SFP+ (10G)', 'SFP28 (25G)', 'QSFP', 'QSFP+ (40G)', 'QSFP28 (100G)', 'QSFP-DD (400G)', 'other' );

    /** one line per range: "ethernet1/13-1/16  4x SFP  1G" (+ "(numbered by order)") */
    public static function text( array $ports ): string
    {
        $l = array();
        foreach( $ports as $p )
            $l[] = $p['interfaces'] . ': ' . ( $p['physical'] ?? $p['count'] ) . 'x ' . ( count( $p['types'] ) ? implode( '/', $p['types'] ) : '?' ) . ( $p['speed'] !== '' ? ' ' . $p['speed'] : '' )
                . ( count( $p['notes'] ) ? ' (' . implode( '; ', $p['notes'] ) . ')' : '' ) . ( $p['source'] === 'derived' ? ' [numbered by order]' : '' );
        return implode( "\n", $l );
    }
}
