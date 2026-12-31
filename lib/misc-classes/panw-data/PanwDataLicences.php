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
 * update and read with pdf-text.py (Python, pypdf) - nothing of a price list is shipped with pan-os-php. Where the data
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
    const LISTS_MAX = 4;        // price lists of one update
    const EXTRAS_MAX = 50;      // further part numbers of a composition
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
        return array( 'family' => 'Family', 'model' => 'Model', 'licence' => 'Licence', 'kind' => 'Kind', 'sku' => 'Part number', 'term' => 'Term (years)', 'renewal' => 'Renewal', 'ha' => 'HA pair',
            'variant' => 'Variant', 'usd' => 'USD', 'cad' => 'CAD', 'includes' => 'Includes', 'description' => 'Description', 'change' => 'Lists', 'source' => 'Source' );
    }

    public function filters(): array
    {
        return array( 'view' => array( 'label' => 'View', 'kind' => 'choice', 'choices' => array( 'overview', 'part numbers', 'matrix' ) ),
            'q' => array( 'label' => 'Search (e.g. PA-440, PAN-PA-440-ATP, wildfire)', 'kind' => 'text' ),
            'family' => array( 'label' => 'Family (series / product line)', 'kind' => 'choice', 'choices' => array(), 'list' => TRUE ),
            'model' => array( 'label' => 'Model (PA-440; PA-4*: every model that starts so)', 'kind' => 'text' ),
            'licence' => array( 'label' => 'Licence', 'kind' => 'text' ),
            'kind' => array( 'label' => 'Kind', 'kind' => 'choice', 'choices' => array( 'Subscription', 'Bundle', 'Support', 'Hardware', 'Spare', 'Lab', 'Accessory', 'Service', 'Other' ) ),
            'term' => array( 'label' => 'Term (years)', 'kind' => 'choice', 'choices' => array( '1', '3', '5' ) ),
            'renewal' => array( 'label' => 'Renewal', 'kind' => 'choice', 'choices' => array( 'no', 'yes' ) ),
            'change' => array( 'label' => 'Lists (more than one list)', 'kind' => 'choice', 'choices' => array( 'only in list 1', 'only in list 2', 'price changed' ) ) );
    }

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        // the lists: start= (default: the list of pan-os-php), else the lists of the last update, else the default
        $urls = self::lists( (array)( $opt['start'] ?? array() ), $old );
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

    public function startOption(): bool
    {
        return TRUE;
    }

    /**
     * the addresses of the price lists of an update: $start (the word "default": the list of pan-os-php), else the lists
     * of the last update ($meta: sources), else the default; every one an https:// address, at most LISTS_MAX
     */
    public static function lists( array $start, ?array $meta ): array
    {
        $urls = array_values( array_filter( array_map( function( $u ) { return trim( (string)$u ); }, $start ), 'strlen' ) );
        if( count( $urls ) === 0 )
            $urls = array_values( array_filter( array_map( function( $x ) { return is_array( $x ) ? (string)( $x['url'] ?? '' ) : ''; }, (array)( $meta['sources'] ?? array() ) ), 'strlen' ) );
        if( count( $urls ) === 0 )
            $urls = array( self::URL );
        $out = array();
        foreach( $urls as $u )
        {
            $u = strcasecmp( $u, 'default' ) === 0 ? self::URL : $u;
            if( !preg_match( '#^https://[A-Za-z0-9.-]+\.[A-Za-z]{2,}(:\d+)?/[^\s"<>,]{0,400}$#', $u ) )
                throw new InvalidArgumentException( 'price list: an https:// address of a file, not "' . mb_substr( $u, 0, 100 ) . '"' );
            if( !in_array( $u, $out, TRUE ) )
                $out[] = $u;
        }
        if( count( $out ) > self::LISTS_MAX )
            throw new InvalidArgumentException( 'price list: at most ' . self::LISTS_MAX . ' lists' );
        return $out;
    }

    /** the hosts of the lists an update reads (the allow list of the viewer is checked for each of them) */
    public function hostsFor( ?array $meta, array $start ): array
    {
        $hosts = array();
        foreach( self::lists( $start, $meta ) as $u )
            $hosts[] = strtolower( (string)parse_url( $u, PHP_URL_HOST ) );
        return array_values( array_unique( $hosts ) );
    }

    /** the text of a PDF, in the layout of its pages (pdf-text.py: Python with the module pypdf) */
    public static function pdfText( string $pdf ): string
    {
        $tmp = tempnam( sys_get_temp_dir(), 'panw-pl-' );
        if( $tmp === FALSE || file_put_contents( $tmp, $pdf ) === FALSE )
            throw new RuntimeException( 'price list: can not write a temporary file' );
        try
        {
            $p = @proc_open( array( 'python3', __DIR__ . '/pdf-text.py', $tmp ), array( 1 => array( 'pipe', 'w' ), 2 => array( 'pipe', 'w' ) ), $pipes );
            if( !is_resource( $p ) )
                throw new RuntimeException( 'price list: python3 is not installed - the PDF can not be read' );
            $text = (string)stream_get_contents( $pipes[1] );
            $err = trim( (string)stream_get_contents( $pipes[2] ) );
            fclose( $pipes[1] );
            fclose( $pipes[2] );
            $code = proc_close( $p );
            if( $code !== 0 || $text === '' )
                throw new RuntimeException( 'price list: ' . ( $code === 127 ? 'python3 is not installed' : ( $code === 3 ? 'the Python module pypdf is not installed (package python3-pypdf, or: pip3 install pypdf)' : 'the PDF can not be read (' . $code . ')' ) . ( $err !== '' ? ': ' . mb_substr( $err, 0, 200 ) : '' ) ) );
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
            list( $product, $model ) = self::productModel( implode( ' ', array_slice( $f, 1, $at - 2 ) ), $f[$at - 1] );
            $rows[] = array( 'group' => $f[0], 'product' => $product, 'model' => $model, 'sku' => $f[$at],
                'description' => mb_substr( trim( (string)preg_replace( '/\s+/u', ' ', implode( ' ', array_merge( $desc, array_slice( $f, $at + 1 ) ) ) ) ), 0, self::TEXT_MAX ), 'prices' => $price );
            $desc = array();
        }
        return array( 'columns' => $columns, 'effective' => $effective, 'rows' => $rows, 'skipped' => $skipped );
    }

    /**
     * product and model of a row: a product written with only one blank before the model is one field ("Partner Enabled
     * 4-Hour Premium Support PA-440", no product) - the last word is the model, the rest the product
     */
    public static function productModel( string $product, string $model ): array
    {
        if( $product === '' && preg_match( '/^(.+\S)\s+(\S+)$/', $model, $m ) )
            return array( $m[1], $m[2] );
        return array( $product, $model );
    }

    /** a firewall / appliance (a model of the hardware: PA-440, M-700, WF-500, PRA-25), not a product line (Prisma Access, XSIAM) */
    public static function isDevice( string $model ): bool
    {
        return (bool)preg_match( '/^(PA|M|WF|PRA)-\d/i', $model );
    }

    /**
     * the family of a part number: the series of a firewall / appliance (PA-400 Series), else the product line of the list
     * (its column Model: Prisma Access, XSIAM, CloudGenix ...)
     */
    public static function family( string $model ): string
    {
        return self::isDevice( $model ) ? self::series( $model ) : ( $model !== '' ? $model : 'Other' );
    }

    /** a short name of a licence of a product line: its description up to the first sentence / comma (not in brackets) */
    public static function shortName( string $description, string $sku ): string
    {
        $d = trim( $description );
        $depth = 0;
        $len = mb_strlen( $d );
        for( $i = 0; $i < $len; $i++ )
        {
            $c = mb_substr( $d, $i, 1 );
            if( $c === '(' )
                $depth++;
            elseif( $c === ')' )
                $depth = max( 0, $depth - 1 );
            elseif( $depth === 0 && ( $c === ',' || $c === ';' || ( $c === '.' && ( $i + 1 >= $len || mb_substr( $d, $i + 1, 1 ) === ' ' ) ) ) && $i >= 8 )
            {
                $d = mb_substr( $d, 0, $i );
                break;
            }
        }
        $d = trim( $d );
        if( mb_strlen( $d ) > 100 )
            $d = rtrim( mb_substr( $d, 0, 97 ) ) . '...';
        return $d !== '' ? $d : $sku;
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
            elseif( preg_match( '/-(\d)YR?$/', $rest, $m ) )
            {
                $term = (int)$m[1];
                $rest = substr( $rest, 0, -strlen( $m[0] ) );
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
            // the level: PAN-SVC-<level>-<model number> (PAN-SVC-PREM-440, PAN-SVC-4HR-PLAT-3430)
            foreach( array( (string)preg_replace( '/^PA-/', '', strtoupper( $model ) ), strtoupper( $model ) ) as $no )
                if( $no !== '' && $code === '' && preg_match( '/^PAN-SVC-(.+?)-' . preg_quote( $no, '/' ) . '$/', $rest, $m ) )
                    $code = $m[1];
            $base = $code;
        }
        elseif( strpos( $code, 'BND-' ) === 0 || strpos( $code, 'USG-BND-' ) === 0 || preg_match( '/bundle/i', $product ) )
        {
            $kind = 'Bundle';
            $licence = is_array( $entry ) ? (string)$entry['name'] : ( $variant !== '' ? $variant . ' bundle' : ( preg_match( '/,\s*(.+?Bundle)\b/i', $description, $m ) ? trim( $m[1] ) : ( $code !== '' ? 'Bundle ' . $code : ( $product !== '' ? $product : 'Bundle' ) ) ) );
            // the licences a bundle holds: the list in the brackets of its description
            if( preg_match( '/Bundle(?:\s+subscription)?\s*\(([^)]{10,400})\)/i', $description, $m ) )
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
        // the part number without term, renewal, HA pair, lab / NFR: one licence of a product line
        $plain = (string)preg_replace( '/-(LAB|NFR)\d?$/', '', $rest );
        return array( 'code' => $base, 'kind' => $kind, 'licence' => $licence, 'term' => $term, 'renewal' => $renewal, 'ha' => $ha, 'variant' => $variant, 'includes' => $includes, 'base' => $plain );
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
            // (data of an update before the split of product and model: split here)
            list( $r['product'], $r['model'] ) = self::productModel( (string)( $r['product'] ?? '' ), (string)( $r['model'] ?? '' ) );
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
            $rows[] = array( 'family' => self::family( (string)( $r['model'] ?? '' ) ), 'product' => (string)( $r['product'] ?? '' ), 'base' => $a['base'],
                'model' => (string)( $r['model'] ?? '' ), 'licence' => $a['licence'], 'kind' => $a['kind'], 'sku' => $r['sku'], 'code' => $a['code'],
                'term' => $a['term'] > 0 ? (string)$a['term'] : '', 'renewal' => $a['renewal'] ? 'yes' : 'no', 'ha' => $a['ha'] ? 'yes' : '', 'variant' => $a['variant'],
                'usd' => is_numeric( $mine['USD'] ?? null ) ? (float)$mine['USD'] : null, 'cad' => is_numeric( $mine['CAD'] ?? null ) ? (float)$mine['CAD'] : null, 'includes' => $a['includes'], 'description' => (string)( $r['description'] ?? '' ),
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
        return array( 'family' => 'Family', 'product' => 'Product', 'licence' => 'Licence', 'kind' => 'Kind', 'code' => 'Part number key', 'description' => 'Description', 'includes' => 'Includes', 'replaces' => 'Replaces', 'replaced_by' => 'Replaced by',
            'bundles' => 'Part of bundle', 'models' => 'Models', 'usd_from' => 'USD / year from', 'usd_to' => 'USD / year to', 'usd_ha_from' => 'USD / year HA device from',
            'usd_ha_to' => 'USD / year HA device to', 'skus' => 'Part numbers', 'source' => 'Source' );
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
        if( $view === 'matrix' )
        {
            $q = trim( (string)( $filter['q'] ?? '' ) );
            unset( $filter['q'], $filter['kind'] );
            $skus = array();
            foreach( $this->allRows( $dir ) as $row )
                if( $this->match( $row, $filter ) )
                    $skus[] = $row;
            $m = self::matrix( $skus );
            $out = array_values( array_filter( $m['rows'], function( $r ) use ( $q ) { return $q === '' || stripos( $r['model'] . ' ' . $r['series'], $q ) !== FALSE; } ) );
            return array( 'total' => count( $out ), 'rows' => array_slice( $out, $offset, $limit ), 'columns' => $m['columns'] );
        }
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
            // lab / NFR part numbers: in the view "part numbers" only
            if( !in_array( $r['kind'], array( 'Subscription', 'Bundle', 'Support' ), TRUE ) || $r['licence'] === '' || $r['variant'] !== '' )
                continue;
            // a licence of the firewalls / appliances: one row for all models (Advanced Threat Prevention); a licence of a
            // product line (Prisma Access, XSIAM ...): one row per part number without term / renewal / HA / lab
            $device = self::isDevice( $r['model'] );
            $k = $device ? $r['kind'] . '|' . $r['licence'] : $r['kind'] . '|' . $r['model'] . '|' . $r['base'];
            if( !isset( $by[$k] ) )
                $by[$k] = array( 'family' => $device ? 'Firewalls / appliances' : $r['family'], 'product' => $device ? '' : $r['product'],
                    'licence' => $device ? $r['licence'] : self::shortName( $r['description'], $r['base'] ), 'kind' => $r['kind'],
                    'code' => $device ? ( isset( $cat[$r['code']] ) || in_array( $r['kind'], array( 'Bundle', 'Support' ), TRUE ) ? $r['code'] : '' ) : $r['base'],
                    'description' => $device ? '' : $r['description'], 'includes' => array(), 'models' => array(), 'usd' => array(), 'usd_ha' => array(), 'skus' => 0, 'source' => $r['source'] );
            $by[$k]['skus']++;
            if( $by[$k]['code'] === '' && isset( $cat[$r['code']] ) && $cat[$r['code']]['name'] === $r['licence'] )
                $by[$k]['code'] = $r['code'];
            if( count( $r['includes'] ) > count( $by[$k]['includes'] ) )
                $by[$k]['includes'] = $r['includes'];
            if( preg_match( '/^[A-Z]{1,4}-[A-Z0-9-]+$/', $r['model'] ) )
                $by[$k]['models'][$r['model']] = TRUE;
            // the price of one year: no renewal, no HA pair, no lab / NFR
            if( $r['term'] === '1' && $r['renewal'] === 'no' && $r['variant'] === '' && is_numeric( $r['usd'] ) && $r['usd'] > 0 )
                $by[$k][$r['ha'] === '' ? 'usd' : 'usd_ha'][] = (float)$r['usd'];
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
            $rows[] = array( 'family' => $b['family'], 'product' => $b['product'], 'licence' => $b['licence'], 'kind' => $b['kind'], 'code' => $b['code'], 'description' => $b['description'], 'includes' => $b['includes'],
                'replaces' => $name( $e['replaces'] ?? null ), 'replaced_by' => $name( $e['replaced_by'] ?? null ),
                'bundles' => array_keys( $bundles[strtolower( $b['licence'] )] ?? array() ), 'models' => array_slice( $models, 0, self::MODELS_MAX ),
                'usd_from' => count( $b['usd'] ) ? min( $b['usd'] ) : null, 'usd_to' => count( $b['usd'] ) ? max( $b['usd'] ) : null,
                'usd_ha_from' => count( $b['usd_ha'] ) ? min( $b['usd_ha'] ) : null, 'usd_ha_to' => count( $b['usd_ha'] ) ? max( $b['usd_ha'] ) : null, 'skus' => $b['skus'], 'source' => $b['source'] );
        }
        $order = array( 'Bundle' => 0, 'Subscription' => 1, 'Support' => 2 );
        // the licences of the firewalls / appliances first, then the product lines by name
        usort( $rows, function( $a, $b ) use ( $order ) {
            return array( $a['family'] !== 'Firewalls / appliances', strtolower( $a['family'] ), $order[$a['kind']], -count( $a['models'] ), strtolower( $a['product'] . ' ' . $a['licence'] ) )
                <=> array( $b['family'] !== 'Firewalls / appliances', strtolower( $b['family'] ), $order[$b['kind']], -count( $b['models'] ), strtolower( $b['product'] . ' ' . $b['licence'] ) ); } );
        return $rows;
    }


    /** a main product: the firewall / appliance itself (PAN-PA-440, PAN-PA-5450-AC-SYS, PAN-PA-7500-A-SYS), not a lab unit / spare / fan */
    public static function isMain( array $r ): bool
    {
        return $r['kind'] === 'Hardware' && $r['variant'] === '' && preg_match( '/^[A-Z]{1,4}-\d/', $r['model'] ) && ( $r['code'] === '' || preg_match( '/^(AC|DC|[A-Z])(-SYS)?$/', $r['code'] ) );
    }

    /** the main product of a lab (PAN-PA-410-LAB, PAN-PA-415-5G-C-NA-LAB): a lab unit of a firewall / appliance, no licence */
    public static function isLabMain( array $r ): bool
    {
        return $r['variant'] === 'Lab' && in_array( $r['kind'], array( 'Lab', 'Other', 'Hardware' ), TRUE ) && self::isDevice( $r['model'] ) && !preg_match( '/^PAN-SVC-/', $r['sku'] );
    }

    /** the series of a model for grouping: PA-440 / PA-410R -> PA-400 Series, PA-3430 -> PA-3400 Series, M-700 -> M Series */
    public static function series( string $model ): string
    {
        if( preg_match( '/^([A-Z]+)-(\d+)/', $model, $m ) )
            return $m[1] . '-' . ( strlen( $m[2] ) >= 4 ? substr( $m[2], 0, 2 ) . str_repeat( '0', strlen( $m[2] ) - 2 ) : substr( $m[2], 0, 1 ) . str_repeat( '0', strlen( $m[2] ) - 1 ) ) . ' Series';
        return preg_match( '/^([A-Z]+)/', $model, $m ) ? $m[1] . ' Series' : 'Other';
    }

    /**
     * The matrix model x licence: one row per model with a main product - the list price of the main product and per
     * licence (subscription, bundle, support level) the list price of one year for one device (no renewal, no HA pair).
     * @return array( columns, rows )
     */
    public static function matrix( array $skus ): array
    {
        $main = array();
        $price = array();
        $count = array();
        $names = array();
        foreach( $skus as $r )
        {
            if( $r['variant'] !== '' )
                continue;
            if( self::isMain( $r ) )
            {
                if( !isset( $main[$r['model']] ) || ( $r['usd'] !== null && ( $main[$r['model']] === null || $r['usd'] < $main[$r['model']] ) ) )
                    $main[$r['model']] = $r['usd'];
                continue;
            }
            if( !in_array( $r['kind'], array( 'Subscription', 'Bundle', 'Support' ), TRUE ) || $r['code'] === '' || $r['term'] !== '1' || $r['renewal'] !== 'no' || $r['ha'] !== '' )
                continue;
            $col = ( $r['kind'] === 'Support' ? 'support:' : '' ) . $r['code'];
            $price[$r['model']][$col] = $r['usd'];
            $count[$col] = ( $count[$col] ?? 0 ) + 1;
            $names[$col] = $r['kind'] === 'Support' ? $r['licence'] : $r['code'];
        }
        // the columns: subscriptions / bundles by the number of models (with a main product) that have them, then the
        // support levels
        $count = array();
        foreach( $price as $model => $byCol )
            if( array_key_exists( $model, $main ) )
                foreach( array_keys( $byCol ) as $col )
                    $count[$col] = ( $count[$col] ?? 0 ) + 1;
        $cols = array_keys( $count );
        usort( $cols, function( $a, $b ) use ( $count ) { return array( strpos( $a, 'support:' ) === 0, -$count[$a], $a ) <=> array( strpos( $b, 'support:' ) === 0, -$count[$b], $b ); } );
        $columns = array( 'model' => 'Model', 'series' => 'Series', 'platform' => 'Main product USD' );
        foreach( $cols as $c )
            $columns[$c] = $names[$c] . ' USD';
        $rows = array();
        foreach( $main as $model => $usd )
        {
            $row = array( 'model' => $model, 'series' => self::series( $model ), 'platform' => $usd );
            foreach( $cols as $c )
                $row[$c] = $price[$model][$c] ?? null;
            $rows[] = $row;
        }
        usort( $rows, function( $a, $b ) { return strnatcasecmp( $a['model'], $b['model'] ); } );
        return array( 'columns' => $columns, 'rows' => $rows );
    }

    /**
     * The composition of an offer (viewer: Licences | Composition; command line: calc): a main product of a model, one
     * device or an HA pair (the second device with the HA part numbers of the list), how many of them, term, renewal,
     * the licences, a support level and further part numbers.
     */
    public function calcForm( ?string $dir ): array
    {
        $models = array();
        $products = array();
        $subs = array();
        $support = array();
        $rows = $dir !== null ? $this->allRows( $dir ) : array();
        // the models: with a main product, or a device of the list with licences / support (end of sale: renewals);
        // licences and support levels only of these (not of Cortex, Prisma Cloud ...)
        $withMain = array();
        foreach( $rows as $r )
            if( self::isMain( $r ) || self::isLabMain( $r ) || ( $r['variant'] === '' && in_array( $r['kind'], array( 'Subscription', 'Bundle', 'Support' ), TRUE ) && $r['code'] !== '' && preg_match( '/^(PA|M|WF)-\d/', $r['model'] ) ) )
                $withMain[$r['model']] = TRUE;
        foreach( array_keys( $withMain ) as $m )
            $models[$m] = array( 'value' => $m, 'label' => $m, 'group' => self::series( $m ) );
        foreach( $rows as $r )
            {
                // a lab unit and its licences: with "lab" (no NFR)
                if( !in_array( $r['variant'], array( '', 'Lab' ), TRUE ) || !isset( $withMain[$r['model']] ) )
                    continue;
                if( self::isMain( $r ) || self::isLabMain( $r ) )
                {
                    $products[$r['sku']] = array( 'value' => $r['sku'], 'label' => $r['sku'] . ' - ' . mb_substr( $r['description'], 0, 90 ), 'group' => $r['model'], 'for' => array( $r['model'] ), 'lab' => $r['variant'] === 'Lab' );
                }
                elseif( $r['variant'] === 'Lab' && $r['kind'] === 'Support' )
                    continue;
                elseif( in_array( $r['kind'], array( 'Subscription', 'Bundle' ), TRUE ) && $r['code'] !== '' )
                    $subs[$r['code']] = array( 'value' => $r['code'], 'label' => $r['licence'], 'group' => $r['kind'] );
                elseif( $r['kind'] === 'Support' && $r['code'] !== '' )
                    $support[$r['code']] = array( 'value' => $r['code'], 'label' => $r['licence'], 'group' => 'Support' );
            }
        $sort = function( array $l ) { usort( $l, function( $a, $b ) { return strnatcasecmp( $a['group'] . ' ' . $a['label'], $b['group'] . ' ' . $b['label'] ); } ); return $l; };
        return array(
            'model' => array( 'label' => 'Model', 'kind' => 'choice', 'choices' => $sort( array_values( $models ) ), 'default' => '', 'help' => 'model=PA-440' ),
            'product' => array( 'label' => 'Main product', 'kind' => 'choice', 'choices' => array_values( $products ), 'default' => '', 'help' => 'product=PAN-PA-5450-AC-SYS (default: the first main product of the model)' ),
            'lab' => array( 'label' => 'Lab unit (the lab part numbers of the device and its licences - not for production)', 'kind' => 'bool', 'default' => FALSE ),
            'ha' => array( 'label' => 'HA pair (two devices; the second one with the HA part numbers)', 'kind' => 'bool', 'default' => FALSE ),
            'quantity' => array( 'label' => 'How many (firewalls, or HA pairs)', 'kind' => 'number', 'min' => 1, 'max' => 1000, 'default' => 1 ),
            'term' => array( 'label' => 'Term (years)', 'kind' => 'choice', 'choices' => array( array( 'value' => '1', 'label' => '1 year' ), array( 'value' => '3', 'label' => '3 years' ), array( 'value' => '5', 'label' => '5 years' ) ), 'default' => '1' ),
            'renewal' => array( 'label' => 'Renewal (existing devices: no hardware, renewal part numbers)', 'kind' => 'bool', 'default' => FALSE ),
            'subscriptions' => array( 'label' => 'Licences', 'kind' => 'multi', 'choices' => $sort( array_values( $subs ) ), 'default' => array(), 'help' => 'subscriptions=ATP,AWF,ADVURL or BND-PRECISIONAI' ),
            'support' => array( 'label' => 'Support', 'kind' => 'choice', 'choices' => $sort( array_values( $support ) ), 'default' => '', 'help' => 'support=PREM (the part of PAN-SVC-PREM-440)' ),
            'extras' => array( 'label' => 'Further part numbers', 'kind' => 'counts', 'choices' => array(), 'default' => array(), 'max' => 10000, 'help' => 'extras=PAN-PA-440-VSYS-1:2,PAN-1RU-RACK-KIT-4POST:1' ),
        );
    }

    public function calculate( string $dir, array $in ): array
    {
        $all = $this->allRows( $dir );
        $model = (string)$in['model'];
        if( $model === '' )
            throw new InvalidArgumentException( 'model: choose a model (model=PA-440)' );
        // a lab: the lab unit and the lab part numbers of the licences (support: the one of a device)
        $lab = !empty( $in['lab'] );
        $variant = $lab ? 'Lab' : '';
        $mine = array_values( array_filter( $all, function( $r ) use ( $model ) { return strcasecmp( $r['model'], $model ) === 0 && in_array( $r['variant'], array( '', 'Lab' ), TRUE ); } ) );
        if( count( $mine ) === 0 )
            throw new InvalidArgumentException( 'model: ' . $model . ' is not in the price list' );
        $mains = array_values( array_filter( $mine, array( __CLASS__, $lab ? 'isLabMain' : 'isMain' ) ) );
        $product = null;
        foreach( $mains as $r )
            if( $in['product'] === '' ? $product === null : $r['sku'] === $in['product'] )
                $product = $r;
        if( $product === null && $in['product'] !== '' )
            throw new InvalidArgumentException( 'product: ' . $in['product'] . ' is no ' . ( $lab ? 'lab unit' : 'main product' ) . ' of ' . $model . ' (' . ( count( $mains ) ? implode( ', ', array_column( $mains, 'sku' ) ) : 'the list has none' ) . ')' );
        $devices = $in['ha'] ? 2 : 1;
        $qty = max( 1, (int)$in['quantity'] );
        $term = (string)$in['term'];
        $renewal = $in['renewal'] ? 'yes' : 'no';
        $find = function( string $code, array $kinds, bool $ha ) use ( $mine, $term, $renewal, $variant ): ?array {
            foreach( $mine as $r )
                if( $r['code'] === $code && in_array( $r['kind'], $kinds, TRUE ) && $r['term'] === $term && $r['renewal'] === $renewal && ( $r['ha'] === 'yes' ) === $ha
                    && $r['variant'] === ( $r['kind'] === 'Support' ? '' : $variant ) )
                    return $r;
            return null;
        };
        $warnings = array();
        if( $product === null && $in['renewal'] === FALSE )
            $warnings[] = $lab ? $model . ': no lab unit in the price list - lab licences and support only' : $model . ': no main product in the price list (end of sale?) - licences and support only';
        $lines = array();
        $line = function( string $section, array $r, int $n, string $note ) use ( &$lines ) {
            $lines[] = array( 'section' => $section, 'kind' => $r['kind'], 'code' => $r['code'], 'item' => $r['kind'] === 'Hardware' || $r['kind'] === 'Other' || $r['kind'] === 'Accessory' || $r['kind'] === 'Spare' ? $r['description'] : $r['licence'],
                'sku' => $r['sku'], 'qty' => $n, 'usd_unit' => $r['usd'], 'usd' => $r['usd'] === null ? null : round( $r['usd'] * $n, 2 ),
                'cad_unit' => $r['cad'], 'cad' => $r['cad'] === null ? null : round( $r['cad'] * $n, 2 ), 'usd_ha' => null, 'includes' => $r['includes'], 'note' => $note );
        };
        if( $renewal === 'no' && $product !== null )
            $line( 'Selection', $product, $devices * $qty, $devices === 2 ? 'two devices per HA pair' : '' );
        // the licences a chosen bundle holds: not added a second time
        $bundled = array();
        foreach( $in['subscriptions'] as $code )
            if( ( $b = $find( $code, array( 'Bundle' ), FALSE ) ) !== null )
                foreach( $b['includes'] as $name )
                    $bundled[strtolower( $name )] = $b['licence'];
        foreach( $in['subscriptions'] as $code )
        {
            $r = $find( $code, array( 'Subscription', 'Bundle' ), FALSE );
            if( $r === null )
            {
                $warnings[] = $code . ': no ' . ( $lab ? 'lab ' : '' ) . 'part number for ' . $model . ', ' . $term . ( $term === '1' ? ' year' : ' years' ) . ( $renewal === 'yes' ? ', renewal' : '' ) . ' in the price list';
                continue;
            }
            if( $r['kind'] !== 'Bundle' && isset( $bundled[strtolower( $r['licence'] )] ) )
            {
                $warnings[] = $r['licence'] . ' is part of ' . $bundled[strtolower( $r['licence'] )] . ' - not added a second time';
                continue;
            }
            $line( 'Selection', $r, $qty, '' );
            if( $devices === 2 )
            {
                $h = $find( $code, array( 'Subscription', 'Bundle' ), TRUE );
                if( $h !== null )
                    $line( 'Selection', $h, $qty, 'second device of the HA pair' );
                else
                {
                    $line( 'Selection', $r, $qty, 'second device of the HA pair - the list has no HA part number: full price' );
                    $warnings[] = $r['licence'] . ': no HA part number in the list - the second device at full price';
                }
            }
        }
        if( $in['support'] !== '' )
        {
            $r = $find( $in['support'], array( 'Support' ), FALSE );
            if( $r === null )
                $warnings[] = 'support ' . $in['support'] . ': no part number for ' . $model . ', ' . $term . ( $term === '1' ? ' year' : ' years' ) . ' in the price list';
            else
                $line( 'Selection', $r, $devices * $qty, $devices === 2 ? 'every device of the HA pair' : '' );
        }
        $bySku = array();
        foreach( $all as $r )
            $bySku[$r['sku']] = $r;
        if( count( $in['extras'] ) > self::EXTRAS_MAX )
            throw new InvalidArgumentException( 'extras: at most ' . self::EXTRAS_MAX . ' part numbers' );
        foreach( $in['extras'] as $sku => $n )
        {
            if( !isset( $bySku[$sku] ) )
            {
                $warnings[] = $sku . ': not in the price list';
                continue;
            }
            $line( 'Selection', $bySku[$sku], (int)$n, strcasecmp( $bySku[$sku]['model'], $model ) !== 0 && preg_match( '/^[A-Z]{1,4}-\d/', $bySku[$sku]['model'] ) ? 'a part number of ' . $bySku[$sku]['model'] : '' );
        }
        // what can still be added: the licences and support levels of the model for this term that are not chosen
        $chosen = array_flip( array_merge( $in['subscriptions'], $in['support'] !== '' ? array( $in['support'] ) : array() ) );
        $more = array();
        $seen = array();
        foreach( $mine as $r )
        {
            if( !in_array( $r['kind'], array( 'Bundle', 'Subscription', 'Support' ), TRUE ) || $r['code'] === '' || isset( $chosen[$r['code']] ) || isset( $seen[$r['kind'] . $r['code']] ) )
                continue;
            if( ( $one = $find( $r['code'], array( $r['kind'] ), FALSE ) ) === null )
                continue;
            $seen[$r['kind'] . $r['code']] = TRUE;
            $ha = $r['kind'] === 'Support' ? null : $find( $r['code'], array( $r['kind'] ), TRUE );
            $more[] = array( 'section' => 'Can be added', 'kind' => $one['kind'], 'code' => $one['code'], 'item' => $one['licence'], 'sku' => $one['sku'], 'qty' => null,
                'usd_unit' => $one['usd'], 'usd' => null, 'cad_unit' => $one['cad'], 'cad' => null, 'usd_ha' => $ha['usd'] ?? null, 'includes' => $one['includes'],
                'note' => $one['kind'] !== 'Bundle' && isset( $bundled[strtolower( $one['licence'] )] ) ? 'part of ' . $bundled[strtolower( $one['licence'] )] : ( $ha !== null ? 'HA device: ' . $ha['sku'] : '' ) );
        }
        $order = array( 'Bundle' => 0, 'Subscription' => 1, 'Support' => 2 );
        usort( $more, function( $a, $b ) use ( $order ) { return array( $order[$a['kind']], $a['item'] ) <=> array( $order[$b['kind']], $b['item'] ); } );
        $usd = 0.0;
        $cad = 0.0;
        $noPrice = 0;
        foreach( $lines as $l )
        {
            $usd += (float)$l['usd'];
            $cad += (float)$l['cad'];
            if( $l['usd'] === null )
                $noPrice++;
        }
        if( $noPrice )
            $warnings[] = $noPrice . ' part numbers without a price in the list - not in the total';
        $rows = array_merge( $lines, array( array( 'section' => 'Total', 'kind' => '', 'code' => '', 'item' => '', 'sku' => '', 'qty' => null, 'usd_unit' => null, 'usd' => round( $usd, 2 ),
            'cad_unit' => null, 'cad' => round( $cad, 2 ), 'usd_ha' => null, 'includes' => array(), 'note' => '' ) ), $more );
        return array(
            'title' => 'Composition: ' . $model . ( $lab ? ' lab' : '' ) . ( $devices === 2 ? ' HA pair' : '' ) . ( $qty > 1 ? ' x ' . $qty : '' ),
            'columns' => array( 'section' => 'Part', 'item' => 'Item', 'sku' => 'Part number', 'qty' => 'Quantity', 'usd_unit' => 'USD each', 'usd' => 'USD', 'cad_unit' => 'CAD each', 'cad' => 'CAD',
                'usd_ha' => 'USD HA device', 'note' => 'Note' ),
            'rows' => $rows,
            'summary' => array( array( 'label' => 'Model', 'value' => $model ), array( 'label' => 'Main product', 'value' => $product['sku'] ?? '-' ),
                array( 'label' => 'Devices', 'value' => ( $lab ? 'lab: ' : '' ) . ( $devices * $qty ) . ( $devices === 2 ? ' (' . $qty . ' HA ' . ( $qty === 1 ? 'pair' : 'pairs' ) . ')' : '' ) ),
                array( 'label' => 'Term', 'value' => $term . ( $term === '1' ? ' year' : ' years' ) . ( $renewal === 'yes' ? ', renewal (no hardware)' : '' ) ),
                array( 'label' => 'Total USD', 'value' => number_format( $usd, 2, '.', ',' ) ), array( 'label' => 'Total CAD', 'value' => number_format( $cad, 2, '.', ',' ) ),
                array( 'label' => 'Price list', 'value' => $mine[0]['source'] ) ),
            'warnings' => $warnings );
    }

    /** the values of the filter family: the series of the firewalls / appliances, then the product lines (with their number of part numbers) */
    public function choices( string $dir ): array
    {
        $n = array();
        foreach( $this->allRows( $dir ) as $r )
            $n[$r['family']] = ( $n[$r['family']] ?? 0 ) + 1;
        $out = array();
        foreach( $n as $f => $count )
            $out[] = array( 'value' => $f, 'label' => $f . ' (' . $count . ')', 'group' => preg_match( '/^(PA|M|WF|PRA)-\d+ Series$/', $f ) ? 'Firewalls / appliances' : 'Product lines' );
        usort( $out, function( $a, $b ) { return array( $a['group'] !== 'Firewalls / appliances', $a['value'] ) <=> array( $b['group'] !== 'Firewalls / appliances', $b['value'] ); } );
        return array( 'family' => $out );
    }

    public function match( array $row, array $filter ): bool
    {
        // family: the value of the list (a series / a product line)
        $v = trim( (string)( $filter['family'] ?? '' ) );
        if( $v !== '' && strcasecmp( (string)( $row['family'] ?? '' ), $v ) !== 0 )
            return FALSE;
        unset( $filter['family'] );
        // model: the model itself (PA-410 is not PA-410R), with a "*" at its end every model that starts so
        $v = trim( (string)( $filter['model'] ?? '' ) );
        if( $v !== '' && ( substr( $v, -1 ) === '*' ? stripos( (string)$row['model'], rtrim( $v, '*' ) ) !== 0 : strcasecmp( (string)$row['model'], $v ) !== 0 ) )
            return FALSE;
        $v = trim( (string)( $filter['licence'] ?? '' ) );
        if( $v !== '' && stripos( (string)$row['licence'], $v ) === FALSE && strcasecmp( (string)$row['code'], $v ) !== 0 )
            return FALSE;
        unset( $filter['model'], $filter['licence'] );
        $search = $row;
        unset( $search['prices'], $filter['view'] );
        return parent::match( $search, $filter );
    }
}
