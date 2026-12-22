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


require_once __DIR__ . '/PanwDataEolHardware.php';

/**
 * PANW data source: the hardware of Palo Alto Networks - every family of firewalls and appliances (current and old) with
 * its models, the front panel pictures of the hardware reference and the end-of-sale / end-of-life dates.
 *
 *  - families: the tiles of docs.paloaltonetworks.com/hardware.html (a hardware reference each: HTML book and / or PDF);
 *    the other tiles of a family (quick start, guides) are its documents, their titles name further models
 *  - front panel: the pages of the HTML book whose address names the front panel (from the table of contents of the
 *    book, else the next pages); their pictures (png / jpg / gif) are cached and shown by the config viewer. A picture
 *    belongs to the models the text before it names, else to every model of the family
 *  - back panel: the pages whose address names the back / rear panel - their pictures the same way
 *  - what no page gives - the position of a marker on a drawing, a text of our own, a note, the review date of a model:
 *    the files of lib/resources/panw-hardware (withOverrides), read with every request
 *  - components: every row of the panel tables (item number of the drawing, component, description) per model, front and
 *    back: data ports, HA, management, console, USB, LEDs, drives, fans, power (PanwDataPorts::parts)
 *  - models and dates: the front panel text, the titles and the hardware end-of-life dates (www.paloaltonetworks.com);
 *    a model of the end-of-life list without a family on the docs page gets its own (e.g. PA-2000 Series)
 *
 * Old families have a PDF only (PA-3000, PA-5000, M-100, …): their row links the PDF, without front panel picture.
 * Cached: data/hardware.json, data/<family>-picture.<ext>, data/<family>-front-<n>.<ext>, data/<family>-back-<n>.<ext>. A picture of the cache is not
 * downloaded again while its address stays the same (full: everything again).
 */
require_once dirname( __FILE__ ) . '/PanwDataPorts.php';

class PanwDataHardware extends PanwDataSource
{
    const DOCS = 'docs.paloaltonetworks.com';
    const WWW = 'www.paloaltonetworks.com';
    const START = 'https://docs.paloaltonetworks.com/content/techdocs/en_US/hardware.html';
    const BOOK = '/content/techdocs/en_US/hardware/';
    const FRONT_MAX = 8;        // front panel pages of one family
    const CARD_MAX = 40;        // pages of the cards of a chassis read per family
    const SPEC_MAX = 8;         // pages of the specifications (physical, electrical, environmental, miscellaneous) read per family
    const PAGER_MAX = 6;        // pages followed (next) when the start page links no front panel page
    const KINDS = array( 'PA' => 'Firewall', 'M' => 'Panorama / Log Collector (M)', 'WF' => 'WildFire appliance', 'ION' => 'Prisma SD-WAN ION' );
    const STATES = array( 'current', 'announced', 'end of sale', 'end of life' );
    const MODEL_RE = '/(?<![A-Za-z0-9-])((?:PA|M|WF)-\d{2,4}R?(?:-POE)?(?:-D)?(?:-5G)?(?:-B)?)(?![A-Za-z0-9])(?!\s+(?:Series|series|Firewall Series))|\bION\s+\d{4}H?(?:-S)?\b/';

    /** @var array dir => rows */
    private static $rowCache = array();

    public function id(): string
    {
        return 'hardware';
    }

    public function title(): string
    {
        return 'Hardware - firewalls and appliances';
    }

    public function group(): string
    {
        return 'Hardware';
    }

    public function label(): string
    {
        return 'Firewalls & appliances';
    }

    public function description(): string
    {
        return 'Every hardware family of Palo Alto Networks (current and old) with its models: front panel of the hardware reference, '
            . 'end of sale / end of life, last supported PAN-OS, hardware reference (HTML / PDF), datasheet. Choose a family, then the model.';
    }

    public function hosts(): array
    {
        return array( self::DOCS, self::WWW );
    }

    public function columns(): array
    {
        return array( 'family' => 'Family', 'model' => 'Model', 'state' => 'State', 'end_of_sale' => 'End of sale', 'end_of_life' => 'End of life',
            'last_os' => 'Last supported OS', 'replacement' => 'Replacement', 'ports' => 'Data ports', 'front' => 'Front panel', 'links' => 'Documents' );
    }

    public function filters(): array
    {
        return array(
            'q' => array( 'label' => 'Search (e.g. PA-3220)', 'kind' => 'text' ),
            'kind' => array( 'label' => 'Kind', 'kind' => 'choice', 'choices' => array_values( self::KINDS ) ),
            'family' => array( 'label' => 'Family', 'kind' => 'text' ),
            'state' => array( 'label' => 'State', 'kind' => 'choice', 'choices' => self::STATES ),
        );
    }

    public function facets(): array
    {
        return array( 'family' );
    }

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        $warnings = array();
        $start = (string)( $opt['start'][0] ?? self::START );
        $families = self::families( $fetch( $start ) );
        if( count( $families ) === 0 )
            throw new RuntimeException( $start . ': no hardware reference found (the page may have changed)' );
        $log( count( $families ) . ' families on ' . $start );
        $prev = $this->readData( $dir, 'hardware' );
        $cached = array();
        foreach( (array)( $prev['families'] ?? array() ) as $f )
            foreach( array_merge( array( $f['picture'] ?? null ), (array)( $f['front'] ?? array() ), (array)( $f['back'] ?? array() ), self::cardPictures( $f ) ) as $p )
                if( is_array( $p ) && isset( $p['url'], $p['file'] ) && is_file( $dir . '/data/' . $p['file'] ) )
                    foreach( array_merge( array( $p['url'] ), (array)( $p['also'] ?? array() ) ) as $u )
                        $cached[$u] = $p['file'];
        $used = array();
        $picture = function( string $url, string $name ) use ( $dir, $fetch, $opt, &$cached, &$used, &$warnings ): ?string {
            if( empty( $opt['full'] ) && isset( $cached[$url] ) )
            {
                $used[$cached[$url]] = TRUE;
                return $cached[$url];
            }
            try
            {
                $this->pause( $opt );
                $file = $this->writeImage( $dir, $name, $fetch( $url ) );
                $used[$file] = TRUE;
                return $file;
            }
            catch( RuntimeException $e )
            {
                $warnings[] = $url . ': ' . $e->getMessage();
                return null;
            }
        };
        $pictures = 0;
        $noGd = FALSE;
        foreach( $families as &$f )
        {
            if( $f['image'] !== '' && ( $file = $picture( $f['image'], $f['key'] . '-picture' ) ) !== null )
            {
                // the product pictures of the vendor stand on black: white, cut to the device (also a picture of the cache)
                $white = self::whiten( $dir . '/data/' . $file );
                if( $white === null && !$noGd )
                {
                    $noGd = TRUE;
                    $warnings[] = 'product pictures keep their black background: PHP has no GD extension (php-gd) or a picture can not be read';
                }
                $f['picture'] = array( 'url' => $f['image'], 'file' => $file );
                $pictures++;
            }
            unset( $f['image'] );
            $f['front'] = array();
            $f['back'] = array();
            $f['ports'] = array();
            $f['parts'] = array();
            $f['cards'] = array();
            $f['specs'] = array();
            if( $f['reference'] === '' )
                continue;
            try
            {
                $pages = $this->frontPages( $f['reference'], $fetch, $opt );
            }
            catch( RuntimeException $e )
            {
                // the pages of this family could not be read (time-out, no name resolution): what the last update had of
                // it stays - its models, drawings and components are not lost by one failed run
                $was = null;
                foreach( (array)( $prev['families'] ?? array() ) as $o )
                    if( is_array( $o ) && ( $o['key'] ?? null ) === $f['key'] )
                        $was = $o;
                $kept = 0;
                if( $was !== null )
                {
                    foreach( array( 'front', 'back' ) as $side )
                        foreach( (array)( $was[$side] ?? array() ) as $p )
                            if( is_array( $p ) && isset( $p['file'], $p['url'] ) && is_file( $dir . '/data/' . $p['file'] ) )
                            {
                                $f[$side][] = $p;
                                $used[$p['file']] = TRUE;
                                $pictures++;
                                $kept++;
                            }
                    foreach( array( 'ports', 'parts', 'cards', 'specs' ) as $k )
                        $f[$k] = array_values( array_filter( (array)( $was[$k] ?? array() ), 'is_array' ) );
                    foreach( self::cardPictures( $f ) as $p )
                        if( isset( $p['file'] ) )
                            $used[$p['file']] = TRUE;
                    foreach( (array)( $was['models'] ?? array() ) as $m )
                        if( is_string( $m ) )
                            $f['models'][$m] = TRUE;
                    $kept += count( $f['parts'] ) + count( (array)( $was['models'] ?? array() ) );
                }
                $warnings[] = $f['name'] . ': ' . $e->getMessage() . ( $kept > 0 ? ' - models, drawings and components of the last update kept' : '' );
                continue;
            }
            if( count( array_filter( array_keys( $pages ), function( $u ) { return self::panelOf( $u ) === 'front'; } ) ) === 0 )
                $warnings[] = $f['name'] . ': no front panel page in ' . $f['reference'];
            $n = array( 'front' => 0, 'back' => 0 );
            $cardNo = 0;
            foreach( $pages as $url => $html )
            {
                $side = self::panelOf( $url );
                // a page of the specifications (power supplies, input voltage, power consumption, dimensions, weight ...)
                if( strpos( $side, 'spec:' ) === 0 )
                {
                    foreach( PanwDataPorts::specs( $html ) as $t )
                        $f['specs'][] = array( 'kind' => substr( $side, 5 ) ) + $t + array( 'page' => $url );
                    continue;
                }
                $page = self::frontPage( $html );
                if( $side === 'front' )
                {
                    foreach( $page['models'] as $m )
                        $f['models'][$m] = TRUE;
                    // the data ports of the front panel table (firewalls)
                    if( self::prefix( $f['name'] ) === 'PA' )
                        foreach( PanwDataPorts::sections( $html ) as $sec )
                            $f['ports'][] = $sec + array( 'page' => $url );
                }
                // every component of the panel tables (the numbers of the drawings)
                // a card of a chassis (network / data processing / management card): its drawing and its components, per card
                if( strpos( $side, 'card:' ) === 0 )
                {
                    if( !isset( $f['cards'][$side] ) )
                        $f['cards'][$side] = array( 'id' => $side, 'title' => '', 'models' => array(), 'pictures' => array(), 'parts' => array() );
                    $card = &$f['cards'][$side];
                    // the title of the page of the card itself (not of "… Component Descriptions")
                    if( $card['title'] === '' || !preg_match( '/component descriptions?/i', $page['title'] ) )
                        $card['title'] = trim( (string)preg_replace( '/\s*component descriptions?\s*$/i', '', $page['title'] ) );
                    $card['models'] = array_values( array_unique( array_merge( $card['models'], $page['models'] ) ) );
                    foreach( PanwDataPorts::parts( $html, 'front' ) as $sec )
                        $card['parts'][] = array( 'panel' => $side, 'models' => array() ) + $sec + array( 'page' => $url );
                    foreach( $page['images'] as $img )
                    {
                        if( in_array( $img['url'], array_column( $card['pictures'], 'url' ), TRUE ) )
                            continue;
                        if( ( $file = $picture( $img['url'], $f['key'] . '-card-' . ( ++$cardNo ) ) ) === null )
                            continue;
                        $card['pictures'][] = array( 'url' => $img['url'], 'file' => $file, 'page' => $url );
                        $pictures++;
                    }
                    unset( $card );
                    continue;
                }
                foreach( PanwDataPorts::parts( $html, $side ) as $sec )
                    $f['parts'][] = $sec + array( 'page' => $url );
                foreach( $page['images'] as $img )
                {
                    // a picture of the other panel on this page (its name says so)
                    $to = $img['panel'] ?? $side;
                    if( ( $file = $picture( $img['url'], $f['key'] . '-' . $to . '-' . ( ++$n[$to] ) ) ) === null )
                        continue;
                    // the same picture twice (the same address, or the same content on two pages): once, with the
                    // models of the more exact one
                    $hash = is_file( $dir . '/data/' . $file ) ? md5_file( $dir . '/data/' . $file ) : $img['url'];
                    $dup = null;
                    foreach( $f[$to] as $i => $o )
                        if( $o['url'] === $img['url'] || ( $o['hash'] ?? '' ) === $hash )
                            $dup = $i;
                    if( $dup !== null )
                    {
                        $o = $f[$to][$dup];
                        // the second file is not kept; its address leads to the first one (no new download next time)
                        if( $file !== $o['file'] )
                            unset( $used[$file] );
                        if( $img['url'] !== $o['url'] && !in_array( $img['url'], (array)( $o['also'] ?? array() ), TRUE ) )
                            $f[$to][$dup]['also'][] = $img['url'];
                        if( $img['models'] !== array() && ( $o['models'] === array() || count( $img['models'] ) < count( $o['models'] ) ) )
                            $f[$to][$dup]['models'] = $img['models'];
                        // the reference shows one picture in the sections of several models (the back panel of PA-1510-POE and
                        // PA-1520-POE): every list of models it was seen with
                        if( $img['models'] !== array() && !in_array( $img['models'], (array)( $f[$to][$dup]['seen'] ?? array() ), TRUE ) )
                            $f[$to][$dup]['seen'][] = $img['models'];
                        continue;
                    }
                    $f[$to][] = array( 'url' => $img['url'], 'file' => $file, 'hash' => $hash, 'label' => $page['title'], 'models' => $img['models'], 'page' => $url,
                        'seen' => $img['models'] !== array() ? array( $img['models'] ) : array() );
                    $pictures++;
                }
            }
            // a page of the chapter of the cards without a drawing and without a table is no card (an overview, an LED table)
            $f['cards'] = array_values( array_filter( $f['cards'], function( $c ) { return count( $c['pictures'] ) > 0 || count( $c['parts'] ) > 0; } ) );
            $log( $f['name'] . ': ' . count( $f['front'] ) . ' front panel pictures, ' . count( $f['back'] ) . ' back panel pictures, ' . count( $f['ports'] ) . ' port tables, '
                . array_sum( array_map( function( $p ) { return count( $p['entries'] ); }, $f['parts'] ) ) . ' components' . ( count( $f['cards'] ) ? ', ' . count( $f['cards'] ) . ' cards' : '' ) );
        }
        unset( $f );
        // the end-of-life dates (models without a family on the docs page: a family of their own)
        $eol = array();
        try
        {
            $this->pause( $opt );
            $eol = PanwDataEolHardware::parse( $fetch( (string)( $opt['start'][1] ?? PanwDataEolHardware::URL ) ) );
            if( count( $eol ) === 0 )
                $warnings[] = PanwDataEolHardware::URL . ': no end-of-life table';
        }
        catch( RuntimeException $e )
        {
            $warnings[] = 'end-of-life dates: ' . $e->getMessage();
        }
        foreach( $families as &$f )
            $f['models'] = array_keys( $f['models'] );
        unset( $f );
        // pictures of the cache that are not used any more
        foreach( PanwData::files( $dir . '/data' ) as $file )
            if( preg_match( '/\.(png|jpg|gif)$/', $file ) && !isset( $used[$file] ) )
                unlink( $dir . '/data/' . $file );
        $this->writeData( $dir, 'hardware', array( 'url' => $start, 'fetched' => time(), 'families' => $families, 'eol' => $eol ) );
        $rows = count( self::build( $families, $eol ) );
        $log( $rows . ' models, ' . $pictures . ' pictures' );
        return array( 'rows' => $rows, 'families' => count( $families ), 'pictures' => $pictures, 'warnings' => $warnings );
    }

    private function pause( array $opt ): void
    {
        if( !empty( $opt['delay_ms'] ) )
            usleep( 1000 * (int)$opt['delay_ms'] );
    }

    /**
     * the families of hardware.html: list of array( key, name, kind, section, reference (HTML book), pdf, image (tile
     * picture), docs (other tiles: text / url), models (model => TRUE) )
     */
    public static function families( string $html ): array
    {
        $x = PanwData::dom( $html );
        $base = 'https://' . self::DOCS;
        $tiles = array();
        $section = '';
        foreach( $x->query( '//h3|//div[contains(concat(" ", normalize-space(@class), " "), " content-tile ")]' ) as $n )
        {
            if( $n->nodeName === 'h3' )
            {
                $section = PanwData::nodeText( $n );
                continue;
            }
            $title = '';
            foreach( $x->query( './/h4', $n ) as $h )
                $title = PanwData::nodeText( $h );
            $img = '';
            foreach( $x->query( './/img', $n ) as $i )
                if( $img === '' )
                    $img = trim( $i->getAttribute( 'data-src' ) ?: $i->getAttribute( 'src' ) );
            $ref = $pdf = '';
            foreach( PanwData::nodeLinks( $x, $n, $base ) as $l )
            {
                $path = (string)parse_url( $l['url'], PHP_URL_PATH );
                if( parse_url( $l['url'], PHP_URL_HOST ) !== self::DOCS )
                    continue;
                if( $ref === '' && preg_match( '#^' . preg_quote( self::BOOK, '#' ) . '[a-z0-9-]+-hardware-(reference|guide)\.html$#', $path ) )
                    $ref = $l['url'];
                elseif( $pdf === '' && preg_match( '#/pdf/hardware/[^/]+/[^/]+\.pdf$#i', $path ) )
                    $pdf = $l['url'];
            }
            if( $title === '' || ( $ref === '' && $pdf === '' ) )
                continue;
            $tiles[] = array( 'title' => $title, 'section' => $section, 'ref' => $ref, 'pdf' => $pdf,
                'img' => preg_match( '#^/[^/]#', $img ) ? $base . $img : ( preg_match( '#^https://#', $img ) ? $img : '' ) );
        }
        $families = array();
        $byFolder = array();
        foreach( $tiles as $t )
        {
            if( !preg_match( '/hardware (reference|guide)/i', $t['title'] ) )
                continue;
            $name = preg_replace( '/\s+(Next[- ]Gen|Firewall|Appliances?|Hardware)\b.*$/i', '', $t['title'] );
            $name = trim( (string)preg_replace( '/\s+Next$/', '', (string)$name ) );
            $key = strtolower( trim( (string)preg_replace( '/[^A-Za-z0-9]+/', '-', $name ), '-' ) );
            if( $key === '' || isset( $families[$key] ) )
                continue;
            $folder = preg_match( '#/pdf/hardware/([^/]+)/#', $t['pdf'], $m ) ? $m[1] : '';
            $families[$key] = array( 'key' => $key, 'name' => $name, 'kind' => self::kind( $name ), 'section' => $t['section'],
                'reference' => $t['ref'], 'pdf' => $t['pdf'], 'image' => $t['img'], 'docs' => array(), 'models' => array() );
            foreach( self::modelsIn( $name ) as $mod )
                $families[$key]['models'][$mod] = TRUE;
            if( $folder !== '' )
                $byFolder[$folder] = $key;
        }
        // the other tiles (quick start, guides): documents of the family of the same PDF folder
        foreach( $tiles as $t )
        {
            if( preg_match( '/hardware (reference|guide)/i', $t['title'] ) || !preg_match( '#/pdf/hardware/([^/]+)/#', $t['pdf'], $m ) || !isset( $byFolder[$m[1]] ) )
                continue;
            $k = $byFolder[$m[1]];
            $families[$k]['docs'][] = array( 'text' => $t['title'], 'url' => $t['pdf'] );
            foreach( self::modelsIn( $t['title'] ) as $mod )
                if( self::sameFamily( $mod, $families[$k]['name'] ) )
                    $families[$k]['models'][$mod] = TRUE;
        }
        return array_values( $families );
    }

    /**
     * "card:<key>" for a page of the chapter of the cards of a chassis ("… Module and Interface Card Information" /
     * "… Module and Interface Card Descriptions": the
     * page of a card and the page of its component descriptions have one key), null for any other page
     */
    public static function cardOf( string $url ): ?string
    {
        $path = (string)parse_url( $url, PHP_URL_PATH );
        if( !preg_match( '#/[^/]*(module|card)[^/]*(information|descriptions?)[^/]*/(?:.*/)?([^/]+?)(?:\.html)?$#', $path, $m ) )
            return null;
        // not: LED tables, install / replace steps
        if( preg_match( '/(^|-)(leds?|install|replace|interpret)(-|$)/', $m[3] ) )
            return null;
        $key = (string)preg_replace( '/-component-descriptions?$/', '', strtolower( $m[3] ) );
        return preg_match( '/^[a-z0-9][a-z0-9-]{1,80}$/', $key ) ? 'card:' . $key : null;
    }

    /** the pictures of the cards of a family (list of array( url, file, page )) */
    private static function cardPictures( array $f ): array
    {
        $out = array();
        foreach( (array)( $f['cards'] ?? array() ) as $c )
            foreach( (array)( $c['pictures'] ?? array() ) as $p )
                if( is_array( $p ) )
                    $out[] = $p;
        return $out;
    }

    /** the short name of a card from the title of its page: "PA-5400 MPC-A" -> "MPC-A", "PA-7000 Series Firewall 100G NPC" -> "100G NPC" */
    public static function cardLabel( string $title ): string
    {
        $t = trim( (string)preg_replace( array( '/^(PAN-)?PA-\d{3,4}R?(-[A-Z0-9]+)?\s+(Series\s+)?(Next-Gen\s+)?(Firewall\s+)?/i', '/\s*component descriptions?\s*$/i' ), '', trim( $title ) ) );
        // "PA-7000-20GXM-NPC": the name of the card after the family
        if( preg_match( '/^(?:PAN-)?PA-\d{3,4}-(.+?)(\s*component descriptions?)?$/i', trim( $title ), $m ) )
            $t = $m[1];
        // "Network Processing Card (NPC)": the short name in the brackets
        if( preg_match( '/\(([A-Z][A-Z0-9-]{1,10})\)\s*$/', $t, $m ) )
            $t = $m[1];
        return mb_substr( $t !== '' ? $t : trim( $title ), 0, 40 );
    }

    /**
     * "physical" / "electrical" / "environmental" / "miscellaneous" for a page of the specifications of a hardware
     * reference ("…-electrical-specifications", "electrical-specs-pa-3400-series", "…-component-electrical-specifications"),
     * else null (power cord types, compliance statements, the chapter page)
     */
    public static function specOf( string $url ): ?string
    {
        $name = strtolower( (string)preg_replace( '/\.html$/', '', basename( (string)parse_url( $url, PHP_URL_PATH ) ) ) );
        if( !preg_match( '/(^|-)(physical|electrical|environmental|misc|miscellaneous)-spec(s|ifications?)?(-|$)/', $name, $m ) )
            return null;
        return $m[2] === 'misc' ? 'miscellaneous' : $m[2];
    }

    /** the panel of a page by its address: a card (cardOf), "spec:<kind>" (specOf), back (back / rear panel), else front */
    public static function panelOf( string $url ): string
    {
        if( ( $card = self::cardOf( $url ) ) !== null )
            return $card;
        if( ( $spec = self::specOf( $url ) ) !== null )
            return 'spec:' . $spec;
        return preg_match( '#/[^/]*(back|rear)-panel[^/]*$#', (string)parse_url( $url, PHP_URL_PATH ) ) ? 'back' : 'front';
    }

    /** the front and back panel pages of a hardware reference: url => html (start page: links of its table of contents, else the next pages) */
    private function frontPages( string $reference, callable $fetch, array $opt ): array
    {
        $book = (string)preg_replace( '#\.html$#', '/', (string)parse_url( $reference, PHP_URL_PATH ) );
        $this->pause( $opt );
        $html = $fetch( $reference );
        $found = array();
        $url = $reference;
        for( $i = 0; $i <= self::PAGER_MAX; $i++ )
        {
            $x = PanwData::dom( $html );
            foreach( PanwData::nodeLinks( $x, $x->document, 'https://' . self::DOCS ) as $l )
            {
                $path = (string)parse_url( $l['url'], PHP_URL_PATH );
                // front panel pages, and the pages of the components (PA-3500 / PA-5500: front panel per model group)
                if( strpos( $path, $book ) === 0 && ( preg_match( '#/[^/]*(front-panel|back-panel|rear-panel|components)[^/]*$#', $path ) || self::cardOf( $l['url'] ) !== null || self::specOf( $l['url'] ) !== null ) )
                    $found[preg_replace( '/#.*$/', '', $l['url'] )] = TRUE;
            }
            // a start page that links the back panel only: the front panel is on one of the next pages
            if( count( array_filter( array_keys( $found ), function( $u ) { return self::panelOf( $u ) === 'front'; } ) ) )
                break;
            $next = '';
            foreach( $x->query( '//a[contains(concat(" ", normalize-space(@class), " "), " next ")][@href]' ) as $a )
                if( $next === '' )
                    $next = $a->getAttribute( 'href' );
            if( $next === '' || strpos( $next, $book ) !== 0 )
                break;
            $this->pause( $opt );
            $html = $fetch( $url = 'https://' . self::DOCS . $next );
        }
        $out = array();
        $take = array();
        foreach( array( 'front', 'back' ) as $side )
            $take = array_merge( $take, array_slice( array_values( array_filter( array_keys( $found ), function( $u ) use ( $side ) { return self::panelOf( $u ) === $side; } ) ), 0, self::FRONT_MAX ) );
        // the pages of the cards of a chassis
        $take = array_merge( $take, array_slice( array_values( array_filter( array_keys( $found ), function( $u ) { return self::cardOf( $u ) !== null; } ) ), 0, self::CARD_MAX ) );
        // the pages of the specifications
        $take = array_merge( $take, array_slice( array_values( array_filter( array_keys( $found ), function( $u ) { return self::cardOf( $u ) === null && self::specOf( $u ) !== null; } ) ), 0, self::SPEC_MAX ) );
        foreach( $take as $u )
        {
            $this->pause( $opt );
            try
            {
                $out[$u] = $fetch( $u );
            }
            catch( PanwDataNotFound $e )
            {
            }
        }
        return $out;
    }

    /** a panel page: array( title, models (named in the text), images: list of array( url, models, panel (only when the name of the picture names one) ) ) */
    public static function frontPage( string $html ): array
    {
        $x = PanwData::dom( $html );
        $content = $x->query( '//div[contains(concat(" ", normalize-space(@class), " "), " book-pdf-content ")]' )->item( 0 ) ?? $x->document;
        $title = '';
        foreach( $x->query( './/h1', $content ) as $h )
            if( $title === '' )
                $title = PanwData::nodeText( $h );
        $text = PanwData::nodeText( $content );
        $images = array();
        foreach( $x->query( './/img', $content ) as $img )
        {
            $src = trim( $img->getAttribute( 'data-src' ) ?: $img->getAttribute( 'src' ) );
            if( !preg_match( '#^/[^/].*\.(png|jpe?g|gif)$#i', $src ) )
                continue;
            // the models of the picture: its file name, alt text and caption name them most exactly; only when these
            // name none, the paragraphs before its figure (they often name the whole series: PA-3510 … PA-3540)
            $own = (string)preg_replace( '/(\d{3,4})-(\d{3,4})/', '$1 PA-$2', (string)preg_replace( '/^(?:PA-)?(\d{3,4})/i', 'PA-$1', basename( $src ) ) ) . ' ' . $img->getAttribute( 'alt' );
            $fig = $img;
            while( $fig->parentNode !== null && !in_array( $fig->nodeName, array( 'figure', 'p', 'div', 'li' ), TRUE ) )
                $fig = $fig->parentNode;
            foreach( $x->query( './/figcaption', $fig ) as $c )
                $own .= ' ' . PanwData::nodeText( $c );
            $models = self::modelsIn( $own );
            // a name of the series only (PA-3500-front.png): the paragraph says which models
            $series = $models !== array() && count( array_filter( $models, function( $m ) { return !preg_match( '/\d00$/', $m ); } ) ) === 0;
            if( $models === array() || $series )
            {
                $around = '';
                for( $p = $fig->previousSibling, $i = 0; $p !== null && $i < 3; $p = $p->previousSibling )
                    if( $p instanceof DOMElement )
                    {
                        $around .= ' ' . PanwData::nodeText( $p );
                        $i++;
                        if( $p->nodeName === 'figure' )
                            break;
                    }
                $models = self::modelsIn( $around ) ?: $models;
            }
            // a picture named after the other panel (a page of the components with both)
            $named = basename( $src ) . ' ' . $img->getAttribute( 'alt' );
            $panel = preg_match( '/(back|rear)/i', $named ) && !preg_match( '/front/i', $named ) ? 'back' : ( preg_match( '/front/i', $named ) && !preg_match( '/(back|rear)/i', $named ) ? 'front' : null );
            $images[] = array( 'url' => 'https://' . self::DOCS . $src, 'models' => $models ) + ( $panel !== null ? array( 'panel' => $panel ) : array() );
        }
        return array( 'title' => $title, 'models' => self::modelsIn( $text ), 'images' => $images );
    }

    /** the models named in a text (PA-3220, M-600, WF-500-B, ION 1200-S - not "PA-3200 Series") */
    public static function modelsIn( string $text ): array
    {
        $out = array();
        if( preg_match_all( self::MODEL_RE, $text, $m ) )
            foreach( $m[0] as $v )
                $out[(string)preg_replace( '/\s+/', ' ', $v )] = TRUE;
        return array_keys( $out );
    }

    /** PA / M / WF / ION */
    private static function prefix( string $model ): string
    {
        return preg_match( '/^(PA|M|WF|ION)\b/', $model, $m ) ? $m[1] : '';
    }

    private static function kind( string $name ): string
    {
        return self::KINDS[self::prefix( $name )] ?? 'Other';
    }

    /** a model of family $name: PA-3220 of "PA-3200 Series" (two digits of four, one of three), M-600 of "M-200 and M-600" (named) */
    public static function sameFamily( string $model, string $name ): bool
    {
        if( in_array( $model, self::modelsIn( $name ), TRUE ) )
            return TRUE;
        if( self::prefix( $model ) !== 'PA' || !preg_match( '/^PA-(\d{2,4})(R?)/', $model, $a ) )
            return FALSE;
        if( !preg_match_all( '/PA-(\d{2,4})(R?)\s+Series/i', $name, $s, PREG_SET_ORDER ) && !preg_match_all( '/PA-(\d{2,4})(R?)\b/', $name, $s, PREG_SET_ORDER ) )
            return FALSE;
        foreach( $s as $f )
        {
            if( strlen( $f[1] ) !== strlen( $a[1] ) || $f[2] !== $a[2] )
                continue;
            // a family named by one model (PA-220, PA-7500): that model only - a series (PA-3400, PA-400, PA-50R): the leading digits
            if( !preg_match( '/Series/i', $name ) && !preg_match( '/0{2}$/', $f[1] ) )
                continue;
            $lead = strlen( $f[1] ) === 4 ? 2 : 1;
            if( substr( $f[1], 0, $lead ) === substr( $a[1], 0, $lead ) )
                return TRUE;
        }
        return FALSE;
    }

    /** the family of a model that no family of the docs page has: PA-2020 -> PA-2000 Series */
    private static function ownFamily( string $model ): string
    {
        if( preg_match( '/^PA-(\d{2,4})(R?)/', $model, $m ) )
        {
            $lead = strlen( $m[1] ) === 4 ? 2 : 1;
            return 'PA-' . str_pad( substr( $m[1], 0, $lead ), strlen( $m[1] ), '0' ) . $m[2] . ' Series';
        }
        return $model;
    }

    /** the state of a model: current (no end of sale), announced, end of sale, end of life */
    private static function state( ?array $e ): string
    {
        if( $e === null )
            return 'current';
        return PanwDataEolHardware::state( (string)$e['end_of_sale'], (string)$e['end_of_life'] ) ?: 'current';
    }

    /**
     * the pictures of a model out of the pictures of one panel of its family: array( files, exact (pictures that name the
     * model), models that share them (more than one: a shared drawing) )
     */
    private static function picturesOf( string $m, array $pictures ): array
    {
        $own = array();
        $all = array();
        $shared = array();
        $fewest = PHP_INT_MAX;
        foreach( $pictures as $p )
            if( in_array( $m, (array)$p['models'], TRUE ) )
                $fewest = min( $fewest, count( (array)$p['models'] ) );
        foreach( $pictures as $p )
        {
            if( (array)$p['models'] === array() && !in_array( $p['file'], $all, TRUE ) )
                $all[] = $p['file'];
            if( in_array( $m, (array)$p['models'], TRUE ) && count( (array)$p['models'] ) === $fewest && !in_array( $p['file'], $own, TRUE ) )
            {
                $own[] = $p['file'];
                foreach( (array)$p['models'] as $o )
                    $shared[$o] = TRUE;
            }
        }
        $shared = array_keys( $shared );
        return array( count( $own ) ? $own : $all, count( $own ) > 0, count( $shared ) > 1 ? $shared : array() );
    }

    /**
     * a picture on a black background (the product pictures of the vendor): the black that touches the border becomes white
     * and the picture is cut to the device plus a margin - in place, the same file type. A picture whose border is not
     * black stays as it is (also one that was whitened before). @return float|null the share of the picture that was
     * background (0: nothing changed), null: no GD extension / not a picture
     */
    public static function whiten( string $file, int $dark = 40 ): ?float
    {
        if( !function_exists( 'imagecreatefromstring' ) || !is_file( $file ) )
            return null;
        // a file that is no picture: GD warns - a warning must not end the update (the framework dies on a warning)
        set_error_handler( function() { return TRUE; } );
        try
        {
            return self::whitenPicture( $file, $dark );
        }
        finally
        {
            restore_error_handler();
        }
    }

    private static function whitenPicture( string $file, int $dark ): ?float
    {
        $im = imagecreatefromstring( (string)file_get_contents( $file ) );
        if( $im === FALSE )
            return null;
        $w = imagesx( $im );
        $h = imagesy( $im );
        if( $w < 8 || $h < 8 || $w * $h > 6000000 )
            return 0.0;
        imagepalettetotruecolor( $im );
        imagealphablending( $im, FALSE );
        $lum = function( int $x, int $y ) use ( $im ): int {
            $c = imagecolorat( $im, $x, $y );
            // transparent counts as background
            return ( ( $c >> 24 ) & 127 ) > 100 ? 0 : max( ( $c >> 16 ) & 255, ( $c >> 8 ) & 255, $c & 255 );
        };
        // the border must be dark almost everywhere - else it is no picture on black
        $n = 0;
        $d = 0;
        for( $x = 0; $x < $w; $x += 3 )
            foreach( array( 0, $h - 1 ) as $y )
            {
                $n++;
                $d += $lum( $x, $y ) < $dark ? 1 : 0;
            }
        for( $y = 0; $y < $h; $y += 3 )
            foreach( array( 0, $w - 1 ) as $x )
            {
                $n++;
                $d += $lum( $x, $y ) < $dark ? 1 : 0;
            }
        if( $d < 0.95 * $n )
            return 0.0;
        $seen = str_repeat( "\0", $w * $h );
        $stack = array();
        for( $x = 0; $x < $w; $x++ )
            array_push( $stack, $x, ( $h - 1 ) * $w + $x );
        for( $y = 0; $y < $h; $y++ )
            array_push( $stack, $y * $w, $y * $w + $w - 1 );
        $white = imagecolorallocate( $im, 255, 255, 255 );
        $filled = 0;
        $box = array( $w, $h, -1, -1 );
        while( count( $stack ) )
        {
            $p = array_pop( $stack );
            if( $seen[$p] !== "\0" )
                continue;
            $x = $p % $w;
            $y = intdiv( $p, $w );
            if( $lum( $x, $y ) >= $dark )
            {
                // the device: its box
                $seen[$p] = "\2";
                $box = array( min( $box[0], $x ), min( $box[1], $y ), max( $box[2], $x ), max( $box[3], $y ) );
                continue;
            }
            $seen[$p] = "\1";
            imagesetpixel( $im, $x, $y, $white );
            $filled++;
            if( $x > 0 )
                $stack[] = $p - 1;
            if( $x < $w - 1 )
                $stack[] = $p + 1;
            if( $y > 0 )
                $stack[] = $p - $w;
            if( $y < $h - 1 )
                $stack[] = $p + $w;
        }
        // cut to the device with a margin of 6 % (the box of the pixels the fill stopped at)
        if( $box[2] > $box[0] && $box[3] > $box[1] )
        {
            $m = (int)round( 0.06 * max( $box[2] - $box[0], $box[3] - $box[1] ) );
            $x0 = max( 0, $box[0] - $m );
            $y0 = max( 0, $box[1] - $m );
            $cut = imagecrop( $im, array( 'x' => $x0, 'y' => $y0, 'width' => min( $w, $box[2] + $m + 1 ) - $x0, 'height' => min( $h, $box[3] + $m + 1 ) - $y0 ) );
            if( $cut !== FALSE )
                $im = $cut;
        }
        $jpg = (bool)preg_match( '/\.jpe?g$/i', $file );
        $tmp = $file . '.tmp';
        if( !( $jpg ? imagejpeg( $im, $tmp, 90 ) : imagepng( $im, $tmp, 6 ) ) || !rename( $tmp, $file ) )
        {
            @unlink( $tmp );
            return null;
        }
        return $filled / ( $w * $h );
    }

    /** the models the name of a picture file names (pa-5540-5550-front-view.png, front-panel-5220.png, 7080-front_panel.png) out of $known */
    public static function modelsOfName( string $url, array $known ): array
    {
        $name = strtolower( pathinfo( (string)parse_url( $url, PHP_URL_PATH ), PATHINFO_FILENAME ) );
        $tokens = array();
        if( preg_match( '/^(?:pa-?)?(\d{2,4}r?(?:-(?:5g|poe|d))*(?:-\d{2,4}r?(?:-(?:5g|poe|d))*)*)(?![a-z0-9])/', $name, $m ) )
            $tokens = preg_split( '/-(?=\d{2,4})/', $m[1] );
        elseif( preg_match( '/(?:front|back|rear)[-_]panel[-_](\d{3,4}r?)(?![a-z0-9])/', $name, $m ) )
            $tokens = array( $m[1] );
        $out = array();
        foreach( (array)$tokens as $t )
        {
            // the model of that name, else the longest model the name starts with (pa-54r-poe-5g: PA-54R-POE)
            $best = null;
            foreach( $known as $k )
                if( ( strcasecmp( $k, 'PA-' . $t ) === 0 || stripos( 'PA-' . $t . '-', $k . '-' ) === 0 ) && ( $best === null || strlen( $k ) > strlen( $best ) ) )
                    $best = $k;
            // else the one PoE model of that number (pa-1510-front-view: PA-1510-POE)
            if( $best === null )
            {
                $poe = array_values( array_filter( $known, function( $k ) use ( $t ) { return stripos( $k, 'PA-' . $t . '-POE' ) === 0; } ) );
                if( count( $poe ) === 1 )
                    $best = $poe[0];
            }
            if( $best !== null && !in_array( $best, $out, TRUE ) )
                $out[] = $best;
        }
        return $out;
    }

    /**
     * a family with its pictures and component tables assigned to the models they are for. The text before a picture
     * often names one model of a group, or the family ("PA-5400 Series"): the models of a picture are, in this order, the
     * ones its file name names, the one the title of its page names, the ones of the text - and then the whole group of
     * the component table they belong to (a picture of the PA-1420 is the drawing of PA-1410 / PA-1420 when the table
     * of the page is for both). A picture the reference shows in the sections of several models is for all of them.
     * A family name as a model ("PA-5400") is no model: such a picture is for every model
     * without one of its own. A table without models after a table with models on the same page belongs to these.
     */
    public static function assign( array $f ): array
    {
        // Prisma SD-WAN ION: a picture is for the model its name names (ion-3200h-front-panel: ION 3200H, ion-3200-parts:
        // ION 3200, ion1200-base-model-parts: ION 1200; a variant - cellular, 5G - is the same model); a name without one:
        // every model of the family
        if( self::prefix( (string)$f['name'] ) === 'ION' )
        {
            foreach( array( 'front', 'back' ) as $side )
                foreach( (array)( $f[$side] ?? array() ) as $i => $p )
                    if( preg_match( '/^ion-?(\d{4})(h|-s)?(?![0-9])/', strtolower( pathinfo( (string)parse_url( (string)( $p['url'] ?? '' ), PHP_URL_PATH ), PATHINFO_FILENAME ) ), $mm )
                        && in_array( $model = 'ION ' . $mm[1] . strtoupper( $mm[2] ?? '' ), (array)$f['models'], TRUE ) )
                        $f[$side][$i]['models'] = array( $model );
            return $f;
        }
        if( self::prefix( (string)$f['name'] ) !== 'PA' )
            return $f;
        $pseudo = function( string $m ) use ( $f ): bool { return $m === $f['name'] || $m . ' Series' === $f['name'] || (bool)preg_match( '/ Series$/', $m ); };
        // PoE models: the vendor names them PA-1510-POE, PA-54R-POE, PA-54R-POE-D-5G - a text (and data of an older update)
        // may say PA-1510 / PA-54R. The full names: the ones the data has, and the ones the pages of the component tables
        // are named after (pa-54r-poe-d-5g-components). A short name is replaced by its full names - in a table by the
        // ones its page names; a table of an overview page that cannot say which one is left out
        $ofPage = function( string $page ): array {
            $out = array();
            if( preg_match_all( '/pa-(\d{2,4}r?-poe(?:-d)?(?:-5g)?)(?![a-z0-9])/', strtolower( pathinfo( (string)parse_url( $page, PHP_URL_PATH ), PATHINFO_FILENAME ) ), $m ) )
                foreach( $m[1] as $v )
                    $out[] = 'PA-' . strtoupper( $v );
            return $out;
        };
        $full = array();
        $names = (array)$f['models'];
        foreach( (array)( $f['parts'] ?? array() ) as $sec )
            $names = array_merge( $names, (array)( $sec['models'] ?? array() ), $ofPage( (string)( $sec['page'] ?? '' ) ) );
        foreach( array_unique( $names ) as $m )
            if( is_string( $m ) && preg_match( '/^(PA-\d{2,4}R?)-POE/', $m, $mm ) )
                $full[$mm[1]][$m] = TRUE;
        if( count( $full ) )
        {
            $long = function( array $models, array $prefer = array() ) use ( $full ): array {
                $out = array();
                foreach( $models as $m )
                {
                    $to = isset( $full[$m] ) ? ( count( array_intersect( array_keys( $full[$m] ), $prefer ) ) ? array_values( array_intersect( array_keys( $full[$m] ), $prefer ) ) : array_keys( $full[$m] ) ) : array( $m );
                    foreach( $to as $t )
                        if( !in_array( $t, $out, TRUE ) )
                            $out[] = $t;
                }
                return $out;
            };
            $named = array();
            foreach( (array)( $f['parts'] ?? array() ) as $sec )
                foreach( $ofPage( (string)( $sec['page'] ?? '' ) ) as $m )
                    $named[$m] = TRUE;
            $parts = array();
            foreach( (array)( $f['parts'] ?? array() ) as $sec )
            {
                $short = array_values( array_filter( (array)( $sec['models'] ?? array() ), function( $m ) use ( $full ) { return isset( $full[$m] ); } ) );
                $here = $ofPage( (string)( $sec['page'] ?? '' ) );
                // an overview page: its tables come again on the page of each model
                if( count( $short ) && count( $here ) === 0 && count( array_filter( $short, function( $m ) use ( $full, $named ) { return count( array_intersect_key( $full[$m], $named ) ) > 0; } ) ) === count( $short ) )
                    continue;
                $sec['models'] = $long( (array)( $sec['models'] ?? array() ), $here );
                $parts[] = $sec;
            }
            $f['parts'] = $parts;
            $f['models'] = $long( (array)$f['models'] );
            foreach( array( 'front', 'back' ) as $side )
                foreach( (array)( $f[$side] ?? array() ) as $i => $p )
                    $f[$side][$i]['models'] = $long( (array)( $p['models'] ?? array() ) );
        }
        $last = array();
        foreach( (array)( $f['parts'] ?? array() ) as $i => $sec )
        {
            $page = (string)( $sec['page'] ?? '' );
            $models = array_values( array_filter( (array)( $sec['models'] ?? array() ), function( $m ) use ( $pseudo ) { return !$pseudo( $m ); } ) );
            if( count( $models ) )
                $last[$page] = $models;
            elseif( isset( $last[$page] ) )
                $models = $last[$page];
            $f['parts'][$i]['models'] = $models;
        }
        $groups = array( 'front' => array(), 'back' => array() );
        $known = array_values( array_filter( (array)$f['models'], function( $m ) use ( $pseudo ) { return !$pseudo( $m ); } ) );
        foreach( (array)( $f['parts'] ?? array() ) as $sec )
            if( count( $sec['models'] ) )
            {
                $groups[( $sec['panel'] ?? 'front' ) === 'back' ? 'back' : 'front'][implode( '|', $sec['models'] )] = $sec['models'];
                $known = array_values( array_unique( array_merge( $known, $sec['models'] ) ) );
            }
        if( count( $known ) > 0 && count( array_filter( (array)$f['models'], $pseudo ) ) )
            $f['models'] = array_values( array_filter( (array)$f['models'], function( $m ) use ( $pseudo ) { return !$pseudo( $m ); } ) );
        foreach( $known as $m )
            if( !in_array( $m, $f['models'], TRUE ) )
                $f['models'][] = $m;
        // views that are no panel (the device from the top, the bottom, the side, the SIM slot): not shown
        foreach( array( 'front', 'back' ) as $side )
            $f[$side] = array_values( array_filter( (array)( $f[$side] ?? array() ), function( $p ) {
                return !preg_match( '/(^|[-_])(top|bottom|side|sim)([-_]|$)/i', pathinfo( (string)parse_url( (string)( $p['url'] ?? '' ), PHP_URL_PATH ), PATHINFO_FILENAME ) );
            } ) );
        foreach( array( 'front', 'back' ) as $side )
        {
            // the models the names of the pictures of this panel name: a picture is not widened to a group that holds a
            // model another picture of the panel is named after (back-panel-820 / back-panel-850: one each)
            $named = array();
            foreach( (array)( $f[$side] ?? array() ) as $i => $p )
                $named[$i] = self::modelsOfName( (string)( $p['url'] ?? '' ), $known );
            foreach( (array)( $f[$side] ?? array() ) as $i => $p )
            {
                $models = $named[$i];
                if( count( $models ) === 0 )
                    $models = array_values( array_intersect( self::modelsIn( (string)( $p['label'] ?? '' ) ), $known ) );
                if( count( $models ) === 0 )
                    $models = array_values( array_intersect( (array)( $p['models'] ?? array() ), $known ) );
                // one picture in the sections of several models: all of them
                if( count( (array)( $p['seen'] ?? array() ) ) > 1 )
                    foreach( (array)$p['seen'] as $list )
                        $models = array_values( array_unique( array_merge( $models, array_intersect( (array)$list, $known ) ) ) );
                // the smallest group of a component table of this panel that holds them (none: of the other panel)
                $best = null;
                foreach( array( $side, $side === 'front' ? 'back' : 'front' ) as $of )
                    foreach( $groups[$of] as $g )
                        if( $best === null || ( $of === $side && count( $g ) < count( $best ) ) )
                            if( count( $models ) && count( array_diff( $models, $g ) ) === 0 )
                                $best = $g;
                if( $best !== null )
                    foreach( $named as $j => $other )
                        if( $j !== $i && count( $other ) && count( array_diff( $other, $best ) ) === 0 && count( array_intersect( $other, $models ) ) === 0 )
                            $best = null;
                $f[$side][$i]['models'] = $best ?? $models;
            }
        }
        return $f;
    }

    /** the rows: one per model (a family without a model: one row) */
    private static function build( array $families, array $eol ): array
    {
        $eolOf = array();
        foreach( $eol as $e )
            foreach( (array)( $e['models'] ?? array() ) as $m )
                if( !isset( $eolOf[$m] ) )
                    $eolOf[$m] = $e;
        // models of the end-of-life list: into the family they belong to, else a family of their own
        $byName = array();
        foreach( $families as $i => $f )
            $byName[$f['name']] = $i;
        foreach( array_keys( $eolOf ) as $m )
        {
            $home = null;
            foreach( $families as $i => $f )
                if( in_array( $m, $f['models'], TRUE ) )
                    $home = $i;
            if( $home === null )
                foreach( $families as $i => $f )
                    if( $home === null && self::sameFamily( $m, $f['name'] ) )
                        $home = $i;
            if( $home === null )
            {
                $name = self::ownFamily( $m );
                if( !isset( $byName[$name] ) )
                {
                    $families[] = array( 'key' => strtolower( (string)preg_replace( '/[^A-Za-z0-9]+/', '-', $name ) ), 'name' => $name, 'kind' => self::kind( $name ),
                        'section' => '', 'reference' => '', 'pdf' => '', 'docs' => array(), 'models' => array(), 'front' => array(), 'back' => array(), 'parts' => array() );
                    $byName[$name] = count( $families ) - 1;
                }
                $home = $byName[$name];
            }
            if( !in_array( $m, $families[$home]['models'], TRUE ) )
                $families[$home]['models'][] = $m;
        }
        // a model that has a family of its own is not one of another family (the hardware reference of the ION 1200-S names
        // the ION 1200 as well)
        $names = array_flip( array_column( $families, 'name' ) );
        foreach( $families as $i => $f )
            $families[$i]['models'] = array_values( array_filter( (array)$f['models'], function( $m ) use ( $f, $names ) { return $m === $f['name'] || !isset( $names[$m] ); } ) );
        $rows = array();
        foreach( $families as $f )
        {
            $f = self::assign( $f );
            $models = array_values( array_filter( (array)$f['models'], function( $m ) use ( $f ) { return self::prefix( $m ) === self::prefix( $f['name'] ); } ) );
            usort( $models, function( $a, $b ) { return PanwData::versionKey( $a ) <=> PanwData::versionKey( $b ) ?: strcmp( $a, $b ); } );
            if( count( $models ) === 0 )
                $models = array( $f['name'] );
            $links = array();
            if( $f['reference'] !== '' )
                $links[] = array( 'text' => 'Hardware reference', 'url' => $f['reference'] );
            if( $f['pdf'] !== '' )
                $links[] = array( 'text' => 'Hardware reference (PDF)', 'url' => $f['pdf'] );
            if( preg_match( '/^PA-\d+R? Series$/', $f['name'] ) )
                $links[] = array( 'text' => 'Datasheet', 'url' => 'https://' . self::WWW . '/resources/datasheets/' . strtolower( str_replace( ' ', '-', $f['name'] ) ) );
            foreach( (array)( $f['docs'] ?? array() ) as $d )
                $links[] = $d;
            foreach( $models as $m )
            {
                $e = $eolOf[$m] ?? null;
                // the pictures of this model - the most exact ones: of those that name it, the ones that name the fewest
                // models (PA-3510: the picture of PA-3510 / PA-3520, not the one of the whole series with the 2 RU
                // PA-3540); none: the pictures of the family that name no model - never the pictures of other models.
                // Each picture once.
                list( $front, $frontExact, $shared ) = self::picturesOf( $m, (array)( $f['front'] ?? array() ) );
                list( $back, $backExact, $sharedBack ) = self::picturesOf( $m, (array)( $f['back'] ?? array() ) );
                $mlinks = $links;
                foreach( (array)( $e['links'] ?? array() ) as $l )
                {
                    // a datasheet of the end-of-life list replaces the one named after the family
                    if( is_array( $l ) && stripos( (string)( $l['text'] ?? '' ), 'datasheet' ) !== FALSE )
                        $mlinks = array_values( array_filter( $mlinks, function( $o ) { return $o['text'] !== 'Datasheet'; } ) );
                    if( !in_array( $l, $mlinks, TRUE ) )
                        $mlinks[] = $l;
                }
                $ports = PanwDataPorts::forModel( $m, (array)( $f['ports'] ?? array() ) );
                $rows[] = array( 'kind' => $f['kind'], 'family' => $f['name'], 'model' => $m, 'state' => self::state( $e ),
                    // data ports: one line per range for the page, the list for the API / the comparison
                    'ports' => PanwDataPorts::text( $ports ), 'port_list' => $ports,
                    'end_of_sale' => (string)( $e['end_of_sale'] ?? '' ), 'end_of_life' => (string)( $e['end_of_life'] ?? '' ),
                    'last_os' => str_replace( "\n", ' ', (string)( $e['last_os'] ?? '' ) ), 'replacement' => str_replace( "\n", ', ', (string)( $e['replacement'] ?? '' ) ),
                    'front' => $front, 'front_exact' => $frontExact, 'picture' => (string)( $f['picture']['file'] ?? '' ), 'links' => $mlinks,
                    // file => the name of the drawing at the vendor (the name of its marker file: the same in every installation)
                    'names' => self::drawingNames( array_merge( (array)( $f['front'] ?? array() ), (array)( $f['back'] ?? array() ) ), array_merge( $front, $back ) ),
                    // the back panel, the models that share the drawings of this one (front / back), every component of the
                    // panel tables with the number of the drawing
                    'back' => $back, 'back_exact' => $backExact, 'shared' => $shared, 'shared_back' => $sharedBack,
                    'parts' => PanwDataPorts::partsForModel( $m, (array)( $f['parts'] ?? array() ) ), 'cards' => array(),
                    // the specifications of the hardware reference for this model, and its power supplies (AC / DC) by them
                    'specs' => PanwDataPorts::specsForModel( $m, (array)( $f['specs'] ?? array() ) ), 'power' => '' );
                $rows[count( $rows ) - 1]['power'] = PanwDataPorts::power( $rows[count( $rows ) - 1]['specs'] );
                // the cards of a chassis: each a view of its own (id "card:<key>", label, pictures) with its components
                // (parts of panel "card:<key>") - for the models the pages of the card name, else every model of the family
                // the chapter of the cards is the one of the chassis of the family: the models its pages name (PA-5450 of the
                // PA-5400 Series - not every page names it), none named: every model
                $chassis = array();
                foreach( (array)( $f['cards'] ?? array() ) as $c )
                    $chassis = array_values( array_unique( array_merge( $chassis, array_intersect( (array)( $c['models'] ?? array() ), $models ) ) ) );
                foreach( (array)( $f['cards'] ?? array() ) as $c )
                {
                    if( !is_array( $c ) || !isset( $c['id'] ) || !preg_match( '/^card:[a-z0-9][a-z0-9-]{1,80}$/', (string)$c['id'] ) )
                        continue;
                    if( count( $chassis ) && !in_array( $m, $chassis, TRUE ) )
                        continue;
                    $files = array();
                    foreach( (array)( $c['pictures'] ?? array() ) as $pic )
                        if( is_array( $pic ) && isset( $pic['file'] ) )
                        {
                            // a drawing of the card in one chassis (smc-b-overview-pa-7080, 7080-SMC_card): for that model
                            $in = array();
                            if( preg_match_all( '/(?:^|[-_])(?:pa-?)?(\d{3,4})(?=[-_]|$)/', strtolower( pathinfo( (string)parse_url( (string)( $pic['url'] ?? '' ), PHP_URL_PATH ), PATHINFO_FILENAME ) ), $mm ) )
                                foreach( $mm[1] as $no )
                                    if( in_array( 'PA-' . $no, $models, TRUE ) )
                                        $in[] = 'PA-' . $no;
                            if( count( $in ) && !in_array( $m, $in, TRUE ) )
                                continue;
                            $files[] = (string)$pic['file'];
                            $rows[count( $rows ) - 1]['names'] += self::drawingNames( array( $pic ), array( $pic['file'] ) );
                        }
                    $sections = array();
                    foreach( (array)( $c['parts'] ?? array() ) as $sec )
                        if( is_array( $sec ) && count( $sections ) === 0 )
                            $sections[] = array( 'panel' => 'front', 'models' => array() ) + $sec;
                    foreach( PanwDataPorts::partsForModel( $m, array_map( function( $s ) { $s['panel'] = 'front'; $s['models'] = array(); return $s; }, $sections ) ) as $part )
                        $rows[count( $rows ) - 1]['parts'][] = array( 'panel' => $c['id'] ) + $part;
                    $rows[count( $rows ) - 1]['cards'][] = array( 'id' => $c['id'], 'label' => self::cardLabel( (string)( $c['title'] ?? '' ) ), 'title' => (string)( $c['title'] ?? '' ), 'files' => $files );
                }
            }
        }
        return $rows;
    }

    public function allRows( string $dir ): array
    {
        $key = $dir . '|' . ( is_file( $dir . '/meta.json' ) ? md5_file( $dir . '/meta.json' ) : '' ) . '|' . (string)self::$overridesDir;
        if( isset( self::$rowCache[$key] ) )
            return self::$rowCache[$key];
        $j = $this->readData( $dir, 'hardware' );
        $families = array();
        foreach( (array)( $j['families'] ?? array() ) as $f )
            if( is_array( $f ) && isset( $f['name'], $f['key'] ) )
                $families[] = $f + array( 'kind' => '', 'reference' => '', 'pdf' => '', 'docs' => array(), 'models' => array(), 'front' => array(), 'back' => array(), 'ports' => array(), 'parts' => array() );
        $rows = self::build( $families, array_values( array_filter( (array)( $j['eol'] ?? array() ), 'is_array' ) ) );
        $hashes = array();
        // only https links, only pictures of the cache
        foreach( $rows as &$r )
        {
            $r['links'] = array_values( array_filter( $r['links'], function( $l ) { return is_array( $l ) && preg_match( '#^https://#', (string)( $l['url'] ?? '' ) ); } ) );
            foreach( array( 'front', 'back' ) as $side )
            {
                $r[$side] = array_values( array_filter( $r[$side], function( $f ) { return is_string( $f ) && preg_match( PanwData::FILE_RE, 'data/' . $f ); } ) );
                // the same picture under two names (a cache of an older version): once
                $seen = array();
                $r[$side] = array_values( array_filter( $r[$side], function( $f ) use ( $dir, &$seen, &$hashes ) {
                    if( !isset( $hashes[$f] ) )
                        $hashes[$f] = is_file( $dir . '/data/' . $f ) ? (string)md5_file( $dir . '/data/' . $f ) : $f;
                    if( isset( $seen[$hashes[$f]] ) )
                        return FALSE;
                    $seen[$hashes[$f]] = TRUE;
                    return TRUE;
                } ) );
            }
            if( $r['picture'] !== '' && !preg_match( PanwData::FILE_RE, 'data/' . $r['picture'] ) )
                $r['picture'] = '';
            foreach( $r['cards'] as $i => $c )
                $r['cards'][$i]['files'] = array_values( array_filter( $c['files'], function( $f ) { return is_string( $f ) && preg_match( PanwData::FILE_RE, 'data/' . $f ); } ) );
        }
        unset( $r );
        // a panel that is the one of another model (models/<key>.json: "like": { "back": "PA-5220" }) - where the reference
        // shows and lists it for that model only: its drawings and components
        $byModel = array();
        foreach( $rows as $i => $r )
            $byModel[$r['model']] = $i;
        foreach( $rows as &$r )
        {
            $own = self::override( 'models/' . self::modelKey( (string)$r['model'] ) . '.json' ) ?? array();
            foreach( array( 'front' => 'shared', 'back' => 'shared_back' ) as $side => $shared )
            {
                $from = is_array( $own['like'] ?? null ) && is_string( $own['like'][$side] ?? null ) ? ( $byModel[$own['like'][$side]] ?? null ) : null;
                if( $from === null || $rows[$from]['model'] === $r['model'] )
                    continue;
                $src = $rows[$from];
                $r[$side] = $src[$side];
                $r['names'] = (array)( $r['names'] ?? array() ) + (array)( $src['names'] ?? array() );
                $r[$side . '_exact'] = $src[$side . '_exact'];
                $r[$shared] = array_values( array_unique( array_merge( count( $src[$shared] ) ? $src[$shared] : array( $src['model'] ), array( $r['model'] ) ) ) );
                $r['parts'] = array_values( array_merge( array_filter( $r['parts'], function( $c ) use ( $side ) { return $c['panel'] !== $side; } ),
                    array_filter( $src['parts'], function( $c ) use ( $side ) { return $c['panel'] === $side; } ) ) );
                usort( $r['parts'], function( $a, $b ) { return strcmp( $b['panel'], $a['panel'] ); } );
            }
        }
        unset( $r );
        foreach( $rows as &$r )
            $r = self::withOverrides( $r );
        unset( $r );
        self::$rowCache = array( $key => $rows );
        return $rows;
    }

    /** the folder of the files of our own (markers of a drawing, texts / notes / review date of a model): lib/resources/panw-hardware */
    public static $overridesDir = null;

    /** a file of the overrides as array - null: no such file; array( '_error' => … ): a file that is no JSON object */
    public static function override( string $path ): ?array
    {
        $f = ( self::$overridesDir ?? dirname( __FILE__ ) . '/../../resources/panw-hardware' ) . '/' . $path;
        if( !preg_match( '#^(drawings|models)/[a-z0-9][a-z0-9._-]{0,120}\.json$#', $path ) || !is_file( $f ) )
            return null;
        $j = json_decode( (string)file_get_contents( $f ), TRUE );
        return is_array( $j ) ? $j : array( '_error' => $path . ' is no JSON object' );
    }

    /** file => the name of the picture at the vendor in lower case without its ending (pa-1420-front), for $files */
    private static function drawingNames( array $pictures, array $files ): array
    {
        $out = array();
        foreach( $pictures as $p )
            if( in_array( $p['file'] ?? null, $files, TRUE ) )
                $out[$p['file']] = (string)preg_replace( '/[^a-z0-9._-]+/', '-', strtolower( pathinfo( (string)parse_url( (string)( $p['url'] ?? '' ), PHP_URL_PATH ), PATHINFO_FILENAME ) ) );
        return $out;
    }

    /** the key of a model for the overrides and links: lower case, other characters "-" (PA-1510-POE -> pa-1510-poe) */
    public static function modelKey( string $model ): string
    {
        return trim( (string)preg_replace( '/[^a-z0-9]+/', '-', strtolower( $model ) ), '-' );
    }

    /**
     * a row with what no page of the vendor gives (the files of lib/resources/panw-hardware, read with every request - no
     * update needed): pins (panel => list of n / x / y / items / file: the markers of a drawing, drawings/<name>.json -
     * <name>: the name of the picture at the vendor, row.names;
     * only markers of components the model has), texts of our own for a component / hidden components, notes, reviewed
     * (models/<key>.json), and missing: what a firewall page lacks (the check of the data)
     */
    public static function withOverrides( array $r ): array
    {
        $missing = array();
        $own = self::override( 'models/' . self::modelKey( (string)$r['model'] ) . '.json' ) ?? array();
        if( isset( $own['_error'] ) )
        {
            $missing[] = $own['_error'];
            $own = array();
        }
        $parts = array();
        foreach( (array)( $r['parts'] ?? array() ) as $c )
        {
            $t = $own['parts'][$c['panel'] . ':' . $c['item']] ?? null;
            if( is_array( $t ) && !empty( $t['hide'] ) )
                continue;
            if( is_array( $t ) )
                foreach( array( 'name', 'category', 'summary', 'text' ) as $k )
                    if( isset( $t[$k] ) && is_string( $t[$k] ) )
                        $c[$k] = mb_substr( $t[$k], 0, 1500 );
            $parts[] = $c;
        }
        $r['parts'] = $parts;
        $r['notes'] = array_values( array_filter( (array)( $own['notes'] ?? array() ), 'is_string' ) );
        $r['reviewed'] = preg_match( '/^\d{4}-\d{2}-\d{2}$/', (string)( $own['reviewed'] ?? '' ) ) ? (string)$own['reviewed'] : '';
        $r['pins'] = array();
        $drawings = array( 'front' => (array)( $r['front'] ?? array() ), 'back' => (array)( $r['back'] ?? array() ) );
        foreach( (array)( $r['cards'] ?? array() ) as $c )
            $drawings[$c['id']] = (array)$c['files'];
        foreach( $drawings as $panel => $files )
        {
            $items = array_column( array_filter( $parts, function( $c ) use ( $panel ) { return $c['panel'] === $panel; } ), 'item' );
            foreach( $files as $file )
            {
                $name = (string)( $r['names'][$file] ?? '' ) !== '' ? $r['names'][$file] : strtolower( pathinfo( $file, PATHINFO_FILENAME ) );
                $d = self::override( 'drawings/' . $name . '.json' ) ?? array();
                if( isset( $d['_error'] ) )
                    $missing[] = $d['_error'];
                foreach( (array)( $d['pins'] ?? array() ) as $pin )
                {
                    if( !is_array( $pin ) || !isset( $pin['n'], $pin['x'], $pin['y'] ) || !is_scalar( $pin['n'] ) || !is_numeric( $pin['x'] ) || !is_numeric( $pin['y'] )
                        || $pin['x'] < 0 || $pin['x'] > 100 || $pin['y'] < 0 || $pin['y'] > 100 )
                    {
                        $missing[] = 'drawings/' . $name . '.json: a marker needs n, x and y (0-100)';
                        continue;
                    }
                    // a marker with a name of its own: a component the reference has no table row for (a drawing without
                    // call-outs and without a table - the NPCs of the PA-7000 Series); numbered by us
                    if( isset( $pin['name'] ) && is_string( $pin['name'] ) && $pin['name'] !== '' && !isset( $pin['items'] ) && !in_array( (string)$pin['n'], array_map( 'strval', $items ), TRUE ) )
                    {
                        $r['parts'][] = array( 'panel' => $panel, 'item' => mb_substr( (string)$pin['n'], 0, 4 ), 'name' => mb_substr( $pin['name'], 0, 120 ),
                            'category' => is_string( $pin['category'] ?? null ) ? mb_substr( $pin['category'], 0, 40 ) : PanwDataPorts::category( $pin['name'] ),
                            'summary' => is_string( $pin['summary'] ?? null ) ? mb_substr( $pin['summary'], 0, 200 ) : '', 'text' => is_string( $pin['text'] ?? null ) ? mb_substr( $pin['text'], 0, 1500 ) : '', 'own' => TRUE );
                        $items[] = (string)$pin['n'];
                    }
                    // a marker for components this model does not have (a shared drawing): not shown
                    $mine = array_values( array_intersect( array_map( 'strval', (array)( $pin['items'] ?? array( $pin['n'] ) ) ), $items ) );
                    if( count( $mine ) )
                        $r['pins'][$panel][] = array( 'n' => mb_substr( (string)$pin['n'], 0, 4 ), 'x' => round( (float)$pin['x'], 3 ), 'y' => round( (float)$pin['y'], 3 ), 'items' => $mine, 'file' => $file );
                }
            }
        }
        if( ( $r['kind'] ?? '' ) === 'Firewall' )
        {
            if( count( (array)( $r['front'] ?? array() ) ) === 0 )
                $missing[] = 'no front panel drawing';
            if( count( $r['parts'] ) === 0 )
                $missing[] = 'no components (no panel table in the hardware reference, or a table of another form)';
        }
        $r['missing'] = array_values( array_unique( $missing ) );
        return $r;
    }

    public function match( array $row, array $filter ): bool
    {
        $family = trim( (string)( $filter['family'] ?? '' ) );
        unset( $filter['family'] );
        if( $family !== '' && strcasecmp( $row['family'], $family ) !== 0 )
            return FALSE;
        $search = $row;
        $search['links'] = implode( ' ', array_map( function( $l ) { return $l['text']; }, $row['links'] ) );
        $search['front'] = $search['picture'] = '';
        unset( $search['cards'], $search['specs'], $search['names'], $search['port_list'], $search['parts'], $search['back'], $search['shared'], $search['shared_back'], $search['pins'], $search['notes'], $search['reviewed'], $search['missing'] );
        return parent::match( $search, $filter );
    }
}
