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

require_once dirname(__FILE__) . '/../../lib/misc-classes/PanwData.php';

/**
 * type=panw-data - public data of Palo Alto Networks as a local cache (PanwData): show, update (download), pack / unpack
 * (an installation without internet).
 *
 *   pan-os-php type=panw-data                                   the sources and the state of their cache
 *   pan-os-php type=panw-data source=panos-release-notes [release=11.2] [kind=known|addressed] [id=PAN-123] [search=text] [limit=50] [offset=0] [json-out=<file>]
 *   pan-os-php type=panw-data source=security-advisories [affects="PAN-OS 11.2.5-h2"] [product=PAN-OS] [severity=CRITICAL] [id=CVE-…] [search=text]
 *   pan-os-php type=panw-data source=threat-vault [id=<signature>] [name=<words>] [cve=CVE-2024-3400] [hash=<sha256|md5>] [category=vulnerability]
 *   pan-os-php type=panw-data source=threat-vault what=cve-coverage cve=CVE-2024-3400 | what=history id=<signature> history_type=antivirus|wildfire
 *       | what=release-notes content_version=8446 | what=edl edl=panw-known-ip-list [content_version=latest]
 *       live, with the key store entry threatvault-apikey (threatvault-apikey=<key> stores it)
 *   pan-os-php type=panw-data source=hardware [family="PA-3400 Series"] [kind=Firewall] [state=end of sale] [search=PA-3220]
 *   pan-os-php type=panw-data source=vm-series | eol-announcements | eol-hardware [state=…] | eol-software [product="PAN-OS & Panorama"] [version=11.2] [state=…]
 *   pan-os-php type=panw-data source=panos-release-notes update [full] [start=<url>]
 *   pan-os-php type=panw-data source=panos-release-notes pack=<file.zip>
 *   pan-os-php type=panw-data source=panos-release-notes unpack=<file.zip>
 *   dir=<folder>: the cache (default PANOSPHP_PANW_DATA_DIR, else lib/resources/panw-data - the data shipped with pan-os-php)
 *   pages-dir=<folder>: read the pages from a folder (<folder>/<host>/<path>) instead of the internet (tests)
 */
class PANWDATA__
{
    const ARGS = array( 'source', 'update', 'full', 'start', 'dir', 'pack', 'unpack', 'release', 'kind', 'id', 'search', 'affects', 'product', 'severity', 'limit', 'offset',
        'name', 'cve', 'hash', 'category', 'what', 'history_type', 'content_version', 'edl', 'threatvault-apikey',
        'json-out', 'pages-dir', 'shadow-json', 'help' );

    function __construct()
    {
        // the arguments of the tool and the filters of every source (a new source brings its filters)
        $allowed = self::ARGS;
        foreach( PanwData::sources() as $s )
            foreach( array_keys( $s->filters() ) as $k )
                if( $k !== 'q' && !in_array( $k, $allowed, TRUE ) )
                    $allowed[] = $k;
        foreach( array_keys( PH::$args ) as $a )
            if( !in_array( $a, $allowed, TRUE ) )
                derr( "type=panw-data: unsupported argument '" . $a . "' (" . implode( ', ', $allowed ) . ")", null, FALSE );
        if( isset( PH::$args['help'] ) )
        {
            $this->help();
            return;
        }
        $root = isset( PH::$args['dir'] ) && PH::$args['dir'] !== '' ? rtrim( (string)PH::$args['dir'], '/' ) : PanwData::path();
        $id = PH::$args['source'] ?? null;
        try
        {
            if( $id === null || $id === '' )
            {
                $this->listSources( $root );
                return;
            }
            $src = PanwData::source( (string)$id );
            if( $src->mode() === 'live' )
                $this->live( $src );
            elseif( isset( PH::$args['update'] ) )
                $this->update( $root, (string)$id );
            elseif( isset( PH::$args['pack'] ) )
            {
                $n = PanwData::pack( $root, (string)$id, (string)PH::$args['pack'] );
                PH::print_stdout( "packed " . $id . " (" . $n . " data files) into " . PH::$args['pack'] );
            }
            elseif( isset( PH::$args['unpack'] ) )
            {
                $meta = PanwData::unpack( (string)PH::$args['unpack'], $root, (string)$id );
                PH::print_stdout( "installed " . $id . " from " . PH::$args['unpack'] . " (updated " . date( 'Y-m-d H:i', (int)( $meta['updated'] ?? 0 ) ) . ") into " . $root );
            }
            else
                $this->show( $root, (string)$id );
        }
        catch( InvalidArgumentException | RuntimeException $e )
        {
            derr( $e->getMessage(), null, FALSE );
        }
    }

    function endOfScript()
    {
    }

    private function help(): void
    {
        PH::print_stdout( "type=panw-data - public data of Palo Alto Networks as a local cache" );
        foreach( PanwData::sources() as $id => $s )
        {
            PH::print_stdout( " source=" . $id . ": " . $s->description() . " (downloads from " . implode( ', ', $s->hosts() ) . ")" );
            PH::print_stdout( "   filters: " . implode( ' ', array_map( function( $k ) { return ( $k === 'q' ? 'search' : $k ) . '='; }, array_keys( $s->filters() ) ) ) );
        }
        PH::print_stdout( " update [full] [start=<url>] | pack=<zip> | unpack=<zip> | limit= offset= json-out=<file>" );
        PH::print_stdout( " dir=<folder> (default: PANOSPHP_PANW_DATA_DIR, else " . PanwData::path() . ")" );
    }

    private function listSources( string $root ): void
    {
        PH::print_stdout( "PANW data in " . $root . ":" );
        foreach( PanwData::sources() as $id => $s )
        {
            PH::print_stdout( " - " . str_pad( $id, 22 ) . " " . $s->title() );
            if( $s->mode() === 'live' )
            {
                PH::print_stdout( "   live - asked with your key (key store entry " . $s->keyName() . ")" );
                continue;
            }
            $m = PanwData::meta( $root, $id );
            PH::print_stdout( "   " . ( $m === null ? 'no data - update or unpack=' : 'updated ' . date( 'Y-m-d H:i', (int)( $m['updated'] ?? 0 ) ) . ' (' . ( $m['origin'] ?? '?' ) . ')'
                    . ( isset( $m['issues'] ) ? ', ' . $m['issues'] . ' rows' : ( isset( $m['rows'] ) ? ', ' . $m['rows'] . ' rows' : '' ) ) . ( !empty( $m['warnings'] ) ? ', ' . count( $m['warnings'] ) . ' warnings' : '' ) ) );
        }
    }

    private function update( string $root, string $id ): void
    {
        $fetch = isset( PH::$args['pages-dir'] ) ? PanwData::folderFetcher( (string)PH::$args['pages-dir'] ) : null;
        $opt = array( 'full' => isset( PH::$args['full'] ) );
        if( isset( PH::$args['start'] ) )
            $opt['start'] = array_filter( explode( ',', (string)PH::$args['start'] ) );
        PH::print_stdout( "update " . $id . " into " . $root . " ..." );
        $meta = PanwData::update( $root, $id, $fetch, $opt, function( string $line ) { PH::print_stdout( "  " . $line ); } );
        PH::print_stdout( "done: " . json_encode( array_intersect_key( $meta, array_flip( array( 'releases', 'issues', 'rows' ) ) ) ) );
        foreach( (array)( $meta['warnings'] ?? array() ) as $w )
            PH::print_stdout( "  WARNING " . $w );
    }

    /** a live source: one query with the user's key from the key store (an argument <keyName>= stores it there) */
    private function live( PanwDataSource $src ): void
    {
        $name = (string)$src->keyName();
        $given = isset( PH::$args[$name] ) && is_string( PH::$args[$name] ) && PH::$args[$name] !== '' ? PH::$args[$name] : null;
        $key = (string)PanAPIConnector::findOrCreateConnectorFromHost( $name, $given )->apikey;
        $q = array();
        foreach( array_keys( $src->filters() ) as $k )
            if( isset( PH::$args[$k] ) && is_string( PH::$args[$k] ) )
                $q[$k] = PH::$args[$k];
        $limit = isset( PH::$args['limit'] ) ? (int)PH::$args['limit'] : 50;
        $t = PanwData::live( $src->id(), $q, $key, null, (int)( PH::$args['offset'] ?? 0 ), $limit );
        foreach( array( 'cve_status' => 'CVE status', 'link' => 'Link', 'release_time' => 'Released' ) as $k => $label )
            if( isset( $t['info'][$k] ) && $t['info'][$k] !== '' )
                PH::print_stdout( $label . ": " . $t['info'][$k] );
        foreach( (array)( $t['info']['notes'] ?? array() ) as $note )
            PH::print_stdout( "Note: " . ( mb_strlen( $note ) > 1000 ? mb_substr( $note, 0, 1000 ) . ' ...' : $note ) );
        $this->printTable( $t, $src->title() . ' (live)' . ( isset( $t['info']['day_remaining'] ) ? ' - ' . $t['info']['day_remaining'] . ' queries left today' : '' ) );
    }

    private function show( string $root, string $id ): void
    {
        $filter = array();
        foreach( array_keys( PanwData::source( $id )->filters() ) as $k )
        {
            $arg = $k === 'q' ? 'search' : $k;
            if( isset( PH::$args[$arg] ) )
                $filter[$k] = (string)PH::$args[$arg];
        }
        $limit = isset( PH::$args['limit'] ) ? (int)PH::$args['limit'] : 50;
        $t = PanwData::table( $root, $id, $filter, (int)( PH::$args['offset'] ?? 0 ), $limit );
        if( $t['meta'] === null )
            derr( "PANW data " . $id . ": no data in " . $root . " - type=panw-data source=" . $id . " update (or unpack=)", null, FALSE );
        if( isset( PH::$args['json-out'] ) )
        {
            file_put_contents( (string)PH::$args['json-out'], json_encode( $t, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n" );
            PH::print_stdout( "written: " . PH::$args['json-out'] . " (" . count( $t['rows'] ) . " of " . $t['total'] . " rows)" );
            return;
        }
        $this->printTable( $t, $t['title'] . " - updated " . date( 'Y-m-d H:i', (int)( $t['meta']['updated'] ?? 0 ) ) );
    }

    /** a value of a row as text: a list joined by ', ', a link as "text <url>" */
    private static function cell( $v ): string
    {
        if( !is_array( $v ) )
            return (string)$v;
        if( isset( $v['url'] ) && is_string( $v['url'] ) )
            return trim( (string)( $v['text'] ?? '' ) . ' <' . $v['url'] . '>' );
        return implode( ', ', array_filter( array_map( array( 'self', 'cell' ), $v ), 'strlen' ) );
    }

    private function printTable( array $t, string $head ): void
    {
        if( isset( PH::$args['json-out'] ) && ( $t['meta'] ?? null ) === null )
        {
            file_put_contents( (string)PH::$args['json-out'], json_encode( $t, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n" );
            PH::print_stdout( "written: " . PH::$args['json-out'] . " (" . count( $t['rows'] ) . " of " . $t['total'] . " rows)" );
            return;
        }
        PH::print_stdout( $head . " - " . $t['total'] . " rows" . ( $t['total'] > count( $t['rows'] ) ? ", shown " . ( $t['offset'] + 1 ) . "-" . ( $t['offset'] + count( $t['rows'] ) ) . " (limit= offset=)" : "" ) );
        $long = array( 'text', 'description' );
        if( !isset( $t['columns']['text'] ) && !isset( $t['columns']['description'] ) )
            $long = array();
        foreach( $t['rows'] as $row )
        {
            $line = array();
            foreach( $t['columns'] as $k => $label )
                if( $k !== 'url' && !in_array( $k, $long, TRUE ) && ( $v = self::cell( $row[$k] ?? '' ) ) !== '' )
                    $line[] = $label . ': ' . $v;
            PH::print_stdout( " - " . implode( ' | ', $line ) );
            foreach( $long as $k )
                if( isset( $row[$k] ) && $row[$k] !== '' )
                    PH::print_stdout( "     " . ( mb_strlen( $row[$k] ) > 400 ? mb_substr( $row[$k], 0, 400 ) . ' ...' : $row[$k] ) );
        }
    }
}
