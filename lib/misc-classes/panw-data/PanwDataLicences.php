<?php
/**
 * ISC License
 *
 * Copyright (c) 2024, Sven Waschkut - pan-os-php@waschkut.net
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
 * PANW data source: licences - the part numbers (SKU) of a public price list of Palo Alto Networks products, prepared:
 * per part number its model, the licence (subscription, bundle, support, hardware, spare ...), the term, renewal,
 * HA pair, lab / NFR, the list prices, and what a licence covers (our own catalogue,
 * lib/resources/panw-licences/licences.json; a bundle: the licences its description names).
 *
 * The price list is a PDF (a table: group, product, model, part name, description, prices); it is downloaded with the
 * update and read with pdftotext (poppler-utils) - nothing of a price list is shipped with pan-os-php. Where the data
 * comes from and when it was downloaded is kept per list (meta: sources) and shown with the data.
 *
 * Two views: the overview (one row per licence: what it covers, replaces, the bundles it is part of, its models and the
 * price of one year) and the part numbers.
 *
 * More than one list (update option start: the addresses, the first one is the main list): a part number is taken from
 * the first list that has it; "lists" says in which lists it is, "change" what differs (only in one list, another price).
 * Cached: data/licences.json.
 */
class PanwDataLicences extends PanwDataSource
{
    const HOST = 'webobjects2.cdw.com';
    const URL = 'https://webobjects2.cdw.com/is/content/CDW/cdw/on-domain-ca/pdfs/palo-alto-cag-quebec-msrp-feb-2026.pdf';
    const ROWS_MIN = 50;        // fewer part numbers: not a price list (the page may have changed)
    const TEXT_MAX = 600;       // characters of a description
    const MODELS_MAX = 200;     // models named in a row of the overview
    const SKU_RE = '/^[A-Z][A-Z0-9]+(?:-[A-Z0-9.+]+)+$/';
    const PRICE_RE = '/^(\$\s?)?[\d,]+(\.\d+)?$|^\$?\s*-$|^(quote|call|tbd|n\/a)$/i';

    /** @var string|null folder of the catalogue (tests); default lib/resources/panw-licences */
    public static $catalogueDir = null;

    public function id(): string
    {
        return 'licences';
    }

    public function title(): string
    {
        return 'Licences';
    }

    public function group(): string
    {
        return 'Licences';
    }

    public function description(): string
    {
        return 'The part numbers of a public price list of Palo Alto Networks products: per model the subscriptions, bundles (with the licences they hold), '
            . 'support and hardware, with term, renewal, HA pair and list price. List prices of the list named as source - no offer.';
    }

    public function hosts(): array
    {
        return array( self::HOST );
    }

    public function facets(): array
    {
        return array( 'kind' );
    }

    public function columns(): array
    {
        return array( 'model' => 'Model', 'licence' => 'Licence', 'kind' => 'Kind', 'sku' => 'Part number', 'term' => 'Term (years)', 'renewal' => 'Renewal', 'ha' => 'HA pair',
            'variant' => 'Variant', 'usd' => 'USD', 'cad' => 'CAD', 'includes' => 'Includes', 'description' => 'Description', 'change' => 'Lists', 'source' => 'Source' );
    }

    public function filters(): array
    {
        return array( 'view' => array( 'label' => 'View', 'kind' => 'select', 'options' => array( 'overview', 'part numbers' ) ),
            'q' => array( 'label' => 'Search (e.g. PA-440, PAN-PA-440-ATP, wildfire)', 'kind' => 'text' ),
            'model' => array( 'label' => 'Model', 'kind' => 'text' ),
            'licence' => array( 'label' => 'Licence', 'kind' => 'text' ),
            'kind' => array( 'label' => 'Kind', 'kind' => 'select', 'options' => array( 'Subscription', 'Bundle', 'Support', 'Hardware', 'Spare', 'Lab', 'Accessory', 'Service', 'Other' ) ),
            'term' => array( 'label' => 'Term (years)', 'kind' => 'select', 'options' => array( '1', '3', '5' ) ),
            'renewal' => array( 'label' => 'Renewal', 'kind' => 'select', 'options' => array( 'no', 'yes' ) ),
            'change' => array( 'label' => 'Lists (more than one list)', 'kind' => 'select', 'options' => array( 'only in list 1', 'only in list 2', 'price changed' ) ) );
    }

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        $urls = array_values( array_filter( array_map( 'strval', (array)( $opt['start'] ?? array() ) ), 'strlen' ) );
        if( count( $urls ) === 0 )
            $urls = array( self::URL );
        $lists = array();
        $rows = array();
        $warnings = array();
        foreach( $urls as $n => $url )
        {
            $bytes = $fetch( $url );
            $text = strncmp( $bytes, '%PDF', 4 ) === 0 ? self::pdfText( $bytes ) : $bytes;
            $p = self::parse( $text );
            if( count( $p['rows'] ) < self::ROWS_MIN )
                throw new RuntimeException( $url . ': no price list found (' . count( $p['rows'] ) . ' part numbers - the file may have changed)' );
            $lists[] = array( 'n' => $n + 1, 'url' => $url, 'host' => (string)parse_url( $url, PHP_URL_HOST ), 'file' => basename( (string)parse_url( $url, PHP_URL_PATH ) ),
                'fetched' => time(), 'bytes' => strlen( $bytes ), 'sha256' => hash( 'sha256', $bytes ), 'effective' => $p['effective'], 'columns' => $p['columns'],
                'rows' => count( $p['rows'] ), 'skipped' => $p['skipped'] );
            if( $p['skipped'] > 0 )
                $warnings[] = $url . ': ' . $p['skipped'] . ' lines with a part number could not be read (a part number over two lines, or no price)';
            foreach( $p['rows'] as $r )
            {
                $sku = $r['sku'];
                if( !isset( $rows[$sku] ) )
                    $rows[$sku] = array( 'sku' => $sku, 'group' => $r['group'], 'product' => $r['product'], 'model' => $r['model'], 'description' => $r['description'], 'list' => $n + 1, 'prices' => array() );
                $rows[$sku]['prices'][(string)( $n + 1 )] = $r['prices'];
            }
            $log( $url . ': ' . count( $p['rows'] ) . ' part numbers' . ( $p['effective'] !== '' ? ', effective ' . $p['effective'] : '' ) );
        }
        $this->writeData( $dir, 'licences', array( 'fetched' => time(), 'lists' => $lists, 'rows' => array_values( $rows ) ) );
        return array( 'rows' => count( $rows ), 'sources' => array_map( function( $l ) {
            return array( 'n' => $l['n'], 'url' => $l['url'], 'fetched' => $l['fetched'], 'effective' => $l['effective'], 'rows' => $l['rows'], 'sha256' => $l['sha256'] ); }, $lists ), 'warnings' => $warnings );
    }

    /** the text of a PDF, in the layout of its pages (pdftotext of poppler-utils) */
    public static function pdfText( string $pdf ): string
    {
        $tmp = tempnam( sys_get_temp_dir(), 'panw-pl-' );
        if( $tmp === FALSE || file_put_contents( $tmp, $pdf ) === FALSE )
            throw new RuntimeException( 'price list: can not write a temporary file' );
        try
        {
            $p = @proc_open( array( 'pdftotext', '-layout', '-enc', 'UTF-8', $tmp, '-' ), array( 1 => array( 'pipe', 'w' ), 2 => array( 'pipe', 'w' ) ), $pipes );
            if( !is_resource( $p ) )
                throw new RuntimeException( 'price list: pdftotext is not installed (package poppler-utils) - the PDF can not be read' );
            $text = (string)stream_get_contents( $pipes[1] );
            $err = trim( (string)stream_get_contents( $pipes[2] ) );
            fclose( $pipes[1] );
            fclose( $pipes[2] );
            $code = proc_close( $p );
            if( $code !== 0 || $text === '' )
                throw new RuntimeException( 'price list: pdftotext ' . ( $code === 127 ? 'is not installed (package poppler-utils)' : 'failed (' . $code . ')' . ( $err !== '' ? ': ' . mb_substr( $err, 0, 200 ) : '' ) ) );
            return $text;
        }
        finally
        {
            @unlink( $tmp );
        }
    }

    /**
     * The rows of a price list (text in the layout of its pages; columns apart by two or more blanks): the header row names
     * the columns ("… Part Name | Description | <prices>"); a row has a part number and ends with its prices, the lines
     * before it without a part number are the start of its description (cells are bottom aligned).
     * @return array( columns: the price columns as currency ("USD", "CAD"), effective: "Effective Date" of the list or '',
     *   rows: list of array( group, product, model, sku, description, prices: currency => number|null ), skipped )
     */
    public static function parse( string $text ): array
    {
        $columns = array();
        $rows = array();
        $desc = array();
        $skipped = 0;
        $header = FALSE;
        $effective = '';
        foreach( preg_split( '/\r?\n/', str_replace( "\f", "\n", $text ) ) as $line )
        {
            if( trim( $line ) === '' )
                continue;
            $f = array_values( array_filter( preg_split( '/\s{2,}/', trim( $line ) ), 'strlen' ) );
            if( $effective === '' && preg_match( '/Effective Date:\s*(\d{1,2})\/(\d{1,2})\/(\d{4})/i', $line, $m ) )
                $effective = sprintf( '%04d-%02d-%02d', $m[3], $m[1], $m[2] );
            if( in_array( 'Part Name', $f, TRUE ) && in_array( 'Description', $f, TRUE ) )
            {
                if( !$header )
                    foreach( array_slice( $f, array_search( 'Description', $f, TRUE ) + 1 ) as $c )
                        if( preg_match( '/\b([A-Z]{3})\b/', str_replace( array( 'PRIX', 'MSRP' ), '', strtoupper( $c ) ), $m ) && preg_match( '/pri|msrp/i', $c ) )
                            $columns[] = $m[1];
                $header = TRUE;
                $desc = array();
                continue;
            }
            if( !$header )
                continue;
            $prices = array();
            // as many prices as the list has price columns (a description may end with a number)
            while( count( $f ) && count( $prices ) < max( 1, count( $columns ) ) && preg_match( self::PRICE_RE, $f[count( $f ) - 1] ) )
                array_unshift( $prices, array_pop( $f ) );
            // the part number: the first field "PAN-…", else the last field of that form (a model "PA-440" stands before it)
            // a long part number with only one blank before its description: two fields
            foreach( array_slice( $f, 0, 6 ) as $k => $v )
                if( $k >= 2 && preg_match( '/^(PAN-[A-Z0-9.+-]{8,}) (\S.*)$/', $v, $m ) && preg_match( self::SKU_RE, $m[1] ) )
                {
                    array_splice( $f, $k, 1, array( $m[1], $m[2] ) );
                    break;
                }
            $at = -1;
            $pan = -1;
            foreach( array_slice( $f, 0, 6 ) as $k => $v )
                if( preg_match( self::SKU_RE, $v ) )
                {
                    $at = $k;
                    if( $pan < 0 && strpos( $v, 'PAN-' ) === 0 )
                        $pan = $k;
                }
            if( $pan >= 0 )
                $at = $pan;
            $open = -1;
            foreach( array_slice( $f, 0, 6 ) as $k => $v )
                if( $k >= 2 && preg_match( '/^PAN-[A-Z0-9][A-Z0-9.+-]{3,}$/', $v ) )
                    $open = $k;
            if( $open >= 0 && count( $prices ) === 0 )
            {
                // a part number without a price on its line (written over two lines): not read
                $skipped++;
                $desc = array();
                continue;
            }
            if( $at < 2 || count( $prices ) === 0 )
            {
                $desc[] = trim( $line );
                continue;
            }
            $price = array();
            foreach( $columns as $i => $cur )
                $price[$cur] = isset( $prices[$i] ) && preg_match( '/\d/', $prices[$i] ) ? (float)preg_replace( '/[^0-9.]/', '', $prices[$i] ) : null;
            $rows[] = array( 'group' => $f[0], 'product' => implode( ' ', array_slice( $f, 1, $at - 2 ) ), 'model' => $f[$at - 1], 'sku' => $f[$at],
                'description' => mb_substr( trim( (string)preg_replace( '/\s+/u', ' ', implode( ' ', array_merge( $desc, array_slice( $f, $at + 1 ) ) ) ) ), 0, self::TEXT_MAX ), 'prices' => $price );
            $desc = array();
        }
        return array( 'columns' => $columns, 'effective' => $effective, 'rows' => $rows, 'skipped' => $skipped );
    }

    /** our catalogue of licences: key (the licence part of a part number) => array( name, kind, includes, replaces, replaced_by ) */
    public static function catalogue(): array
    {
        static $cache = array();
        $f = ( self::$catalogueDir ?? dirname( __FILE__ ) . '/../../resources/panw-licences' ) . '/licences.json';
        if( !isset( $cache[$f] ) )
        {
            $j = is_file( $f ) ? json_decode( (string)file_get_contents( $f ), TRUE ) : null;
            $cache[$f] = is_array( $j['licences'] ?? null ) ? $j['licences'] : array();
        }
        return $cache[$f];
    }

    /**
     * What a part number says: array( code (the licence part: "ATP", "BND-PRECISIONAI", "" a platform), kind, licence (name),
     * term (years, 0: none), renewal, ha, variant ("", "Lab", "NFR"), includes (list) ).
     * PAN-<model>-<code>[-HA2][-LAB|-NFR][-3YR|-5YR][-R]; support: PAN-SVC-<level>-<model>[-3YR|-5YR][-R].
     */
    public static function analyse( string $sku, string $model, string $product, string $group, string $description ): array
    {
        $cat = self::catalogue();
        $rest = $sku;
        $renewal = FALSE;
        $ha = FALSE;
        $term = 0;
        $variant = '';
        for( $i = 0; $i < 6; $i++ )
        {
            if( preg_match( '/-R$/', $rest ) )
            {
                $renewal = TRUE;
                $rest = substr( $rest, 0, -2 );
            }
            elseif( preg_match( '/-(\d)YR$/', $rest, $m ) )
            {
                $term = (int)$m[1];
                $rest = substr( $rest, 0, -4 );
            }
            elseif( preg_match( '/-HA2$/', $rest ) )
            {
                $ha = TRUE;
                $rest = substr( $rest, 0, -4 );
            }
            else
                break;
        }
        $support = strpos( $sku, 'PAN-SVC-' ) === 0 || preg_match( '/^support/i', $group );
        $prefix = 'PAN-' . strtoupper( $model );
        $code = '';
        if( strcasecmp( $rest, $prefix ) !== 0 && stripos( $rest, $prefix . '-' ) === 0 )
            $code = substr( $rest, strlen( $prefix ) + 1 );
        if( preg_match( '/-(LAB|NFR)\d?(-|$)/', $sku, $m ) )
            $variant = $m[1] === 'LAB' ? 'Lab' : 'NFR';
        $base = (string)preg_replace( '/-(LAB|NFR)$/', '', $code );
        $entry = $cat[$base] ?? null;
        $includes = array();
        if( $support )
        {
            $kind = 'Support';
            $licence = $product !== '' ? $product : 'Support';
        }
        elseif( strpos( $code, 'BND-' ) === 0 || strpos( $code, 'USG-BND-' ) === 0 || preg_match( '/bundle/i', $product ) )
        {
            $kind = 'Bundle';
            $licence = is_array( $entry ) ? (string)$entry['name'] : ( $variant !== '' ? $variant . ' bundle' : ( preg_match( '/,\s*(.+?Bundle)\b/i', $description, $m ) ? trim( $m[1] ) : ( $code !== '' ? 'Bundle ' . $code : ( $product !== '' ? $product : 'Bundle' ) ) ) );
            // the licences a bundle holds: the list in the brackets of its description
            if( preg_match( '/Bundle\s*\(([^)]{10,400})\)/i', $description, $m ) )
                $includes = array_values( array_filter( array_map( function( $t ) { return ucfirst( trim( (string)preg_replace( '/\bWildfire\b/', 'WildFire', $t ) ) ); },
                    preg_split( '/\s*,\s*(?:and\s+)?|\s+and\s+/', trim( $m[1] ) ) ), 'strlen' ) );
        }
        elseif( is_array( $entry ) )
        {
            $kind = (string)( $entry['kind'] ?? 'Subscription' );
            $licence = (string)$entry['name'];
            $includes = array_values( array_filter( (array)( $entry['includes'] ?? array() ), 'is_string' ) );
        }
        elseif( preg_match( '/^VSYS-\d+$/', $code ) )
        {
            $kind = 'Other';
            $licence = 'Virtual systems';
        }
        elseif( preg_match( '/(^|-)(OSS|SPR|FRU|OSF)$/', $code ) || preg_match( '/spare/i', $product ) )
        {
            $kind = 'Spare';
            $licence = $product !== '' ? $product : 'Spare';
        }
        elseif( $code === '' && strcasecmp( $rest, $prefix ) === 0 || preg_match( '/^platforms?$/i', $product ) )
        {
            $kind = 'Hardware';
            $licence = 'Platform';
        }
        elseif( $variant === 'Lab' && preg_match( '/^(LAB|[AD]C-LAB|[AD]C-SYS-LAB)$/', $code ) )
        {
            $kind = 'Lab';
            $licence = 'Lab unit';
        }
        elseif( preg_match( '/accessor/i', $group . ' ' . $product ) )
        {
            $kind = 'Accessory';
            $licence = 'Accessory';
        }
        elseif( preg_match( '/professional services|consult|training|miscellaneous/i', $group . ' ' . $product ) || strpos( $sku, 'PAN-CONSULT-' ) === 0 )
        {
            $kind = 'Service';
            $licence = $product !== '' ? $product : 'Service';
        }
        elseif( preg_match( '/^subscription/i', $group ) )
        {
            $kind = 'Subscription';
            $licence = $product !== '' ? $product : $code;
        }
        else
        {
            $kind = 'Other';
            $licence = $product !== '' ? $product : $code;
        }
        // the term of a subscription / support without "-3YR": the description says it, else one year
        if( $term === 0 && in_array( $kind, array( 'Subscription', 'Bundle', 'Support' ), TRUE ) )
            $term = preg_match( '/\b(\d)[\s-]*years?\b/i', $description, $m ) ? (int)$m[1] : 1;
        return array( 'code' => $base, 'kind' => $kind, 'licence' => $licence, 'term' => $term, 'renewal' => $renewal, 'ha' => $ha, 'variant' => $variant, 'includes' => $includes );
    }

    public function allRows( string $dir ): array
    {
        static $cache = array();
        $key = $dir . '|' . ( is_file( $dir . '/meta.json' ) ? md5_file( $dir . '/meta.json' ) : '' ) . '|' . (string)self::$catalogueDir;
        if( isset( $cache[$key] ) )
            return $cache[$key];
        $j = $this->readData( $dir, 'licences' );
        $lists = array();
        foreach( (array)( $j['lists'] ?? array() ) as $l )
            if( is_array( $l ) && isset( $l['n'] ) )
                $lists[(string)$l['n']] = $l;
        $rows = array();
        foreach( (array)( $j['rows'] ?? array() ) as $r )
        {
            if( !is_array( $r ) || !is_string( $r['sku'] ?? null ) )
                continue;
            $a = self::analyse( $r['sku'], (string)( $r['model'] ?? '' ), (string)( $r['product'] ?? '' ), (string)( $r['group'] ?? '' ), (string)( $r['description'] ?? '' ) );
            $in = array_map( 'strval', array_keys( (array)( $r['prices'] ?? array() ) ) );
            $of = $lists[(string)( $r['list'] ?? '' )] ?? null;
            $mine = (array)( $r['prices'][(string)( $r['list'] ?? '' )] ?? array() );
            $change = '';
            if( count( $lists ) > 1 )
            {
                if( count( $in ) === 1 )
                    $change = 'only in list ' . $in[0];
                elseif( isset( $r['prices']['1']['USD'], $r['prices']['2']['USD'] ) && abs( $r['prices']['1']['USD'] - $r['prices']['2']['USD'] ) > 0.005 )
                    $change = 'price changed';
            }
            $rows[] = array( 'model' => (string)( $r['model'] ?? '' ), 'licence' => $a['licence'], 'kind' => $a['kind'], 'sku' => $r['sku'], 'code' => $a['code'],
                'term' => $a['term'] > 0 ? (string)$a['term'] : '', 'renewal' => $a['renewal'] ? 'yes' : 'no', 'ha' => $a['ha'] ? 'yes' : '', 'variant' => $a['variant'],
                'usd' => $mine['USD'] ?? null, 'cad' => $mine['CAD'] ?? null, 'includes' => $a['includes'], 'description' => (string)( $r['description'] ?? '' ),
                'change' => $change, 'prices' => (array)( $r['prices'] ?? array() ),
                // where the row comes from: the list and the day it was downloaded
                'source' => $of !== null ? (string)( $of['host'] ?? '' ) . ' · ' . (string)( $of['file'] ?? '' ) . ' · downloaded ' . gmdate( 'Y-m-d', (int)( $of['fetched'] ?? 0 ) )
                    . ( (string)( $of['effective'] ?? '' ) !== '' ? ' · effective ' . $of['effective'] : '' ) : '' );
        }
        usort( $rows, function( $a, $b ) { return strnatcasecmp( $a['model'] . ' ' . $a['kind'] . ' ' . $a['licence'] . ' ' . $a['sku'], $b['model'] . ' ' . $b['kind'] . ' ' . $b['licence'] . ' ' . $b['sku'] ); } );
        return $cache[$key] = $rows;
    }

    /** the columns of the overview (view "overview") */
    public static function overviewColumns(): array
    {
        return array( 'licence' => 'Licence', 'kind' => 'Kind', 'code' => 'Part number key', 'includes' => 'Includes', 'replaces' => 'Replaces', 'replaced_by' => 'Replaced by',
            'bundles' => 'Part of bundle', 'models' => 'Models', 'usd_from' => 'USD / year from', 'usd_to' => 'USD / year to', 'skus' => 'Part numbers', 'source' => 'Source' );
    }

    /**
     * view "part numbers": the part numbers; else (the default) the overview - one row per licence, built from the part
     * numbers the other filters leave (model PA-440: the licences of a PA-440 with their prices)
     */
    public function rows( string $dir, array $filter, int $offset, int $limit ): array
    {
        $view = strtolower( trim( (string)( $filter['view'] ?? '' ) ) );
        unset( $filter['view'] );
        if( $view === 'part numbers' )
            return parent::rows( $dir, $filter, $offset, $limit );
        $q = trim( (string)( $filter['q'] ?? '' ) );
        $kind = trim( (string)( $filter['kind'] ?? '' ) );
        unset( $filter['q'], $filter['kind'] );
        $skus = array();
        foreach( $this->allRows( $dir ) as $row )
            if( $this->match( $row, $filter ) )
                $skus[] = $row;
        $out = array();
        foreach( self::overview( $skus ) as $row )
            if( ( $kind === '' || strcasecmp( $row['kind'], $kind ) === 0 ) && PanwDataSource::match( $row, array( 'q' => $q ) ) )
                $out[] = $row;
        return array( 'total' => count( $out ), 'rows' => array_slice( $out, $offset, $limit ), 'columns' => self::overviewColumns() );
    }

    /**
     * The overview: one row per licence (subscription, bundle, support level) out of rows of part numbers (allRows) - what
     * it covers, what it replaced / what replaces it, the bundles it is part of, the models it is sold for, the range of
     * the list price of one year (no renewal, no HA pair, no lab / NFR)
     */
    public static function overview( array $skus ): array
    {
        $cat = self::catalogue();
        $by = array();
        foreach( $skus as $r )
        {
            if( !in_array( $r['kind'], array( 'Subscription', 'Bundle', 'Support' ), TRUE ) || $r['licence'] === '' )
                continue;
            $k = $r['kind'] . '|' . $r['licence'];
            if( !isset( $by[$k] ) )
                $by[$k] = array( 'licence' => $r['licence'], 'kind' => $r['kind'], 'code' => isset( $cat[$r['code']] ) || $r['kind'] === 'Bundle' ? $r['code'] : '', 'includes' => array(),
                    'models' => array(), 'usd' => array(), 'skus' => 0, 'source' => $r['source'] );
            $by[$k]['skus']++;
            if( $by[$k]['code'] === '' && isset( $cat[$r['code']] ) && $cat[$r['code']]['name'] === $r['licence'] )
                $by[$k]['code'] = $r['code'];
            if( count( $r['includes'] ) > count( $by[$k]['includes'] ) )
                $by[$k]['includes'] = $r['includes'];
            if( preg_match( '/^[A-Z]{1,4}-[A-Z0-9-]+$/', $r['model'] ) )
                $by[$k]['models'][$r['model']] = TRUE;
            // the price of one year: no renewal, no HA pair, no lab / NFR
            if( $r['term'] === '1' && $r['renewal'] === 'no' && $r['ha'] === '' && $r['variant'] === '' && is_numeric( $r['usd'] ) && $r['usd'] > 0 )
                $by[$k]['usd'][] = (float)$r['usd'];
        }
        // the bundles a licence is part of: by the names a bundle lists
        $bundles = array();
        foreach( $by as $b )
            if( $b['kind'] === 'Bundle' )
                foreach( $b['includes'] as $name )
                    $bundles[strtolower( $name )][$b['licence']] = TRUE;
        $name = function( ?string $code ) use ( $cat ): string { return $code !== null && isset( $cat[$code]['name'] ) ? (string)$cat[$code]['name'] : ''; };
        $rows = array();
        foreach( $by as $b )
        {
            $e = $cat[$b['code']] ?? array();
            $models = array_keys( $b['models'] );
            usort( $models, 'strnatcasecmp' );
            $rows[] = array( 'licence' => $b['licence'], 'kind' => $b['kind'], 'code' => $b['code'], 'includes' => $b['includes'],
                'replaces' => $name( $e['replaces'] ?? null ), 'replaced_by' => $name( $e['replaced_by'] ?? null ),
                'bundles' => array_keys( $bundles[strtolower( $b['licence'] )] ?? array() ), 'models' => array_slice( $models, 0, self::MODELS_MAX ),
                'usd_from' => count( $b['usd'] ) ? min( $b['usd'] ) : null, 'usd_to' => count( $b['usd'] ) ? max( $b['usd'] ) : null, 'skus' => $b['skus'], 'source' => $b['source'] );
        }
        $order = array( 'Bundle' => 0, 'Subscription' => 1, 'Support' => 2 );
        usort( $rows, function( $a, $b ) use ( $order ) { return array( $order[$a['kind']], -count( $a['models'] ), $a['licence'] ) <=> array( $order[$b['kind']], -count( $b['models'] ), $b['licence'] ); } );
        return $rows;
    }


    public function match( array $row, array $filter ): bool
    {
        foreach( array( 'model', 'licence' ) as $k )
        {
            $v = trim( (string)( $filter[$k] ?? '' ) );
            if( $v !== '' && stripos( (string)$row[$k], $v ) === FALSE && !( $k === 'licence' && strcasecmp( (string)$row['code'], $v ) === 0 ) )
                return FALSE;
            unset( $filter[$k] );
        }
        $search = $row;
        unset( $search['prices'], $filter['view'] );
        return parent::match( $search, $filter );
    }
}
