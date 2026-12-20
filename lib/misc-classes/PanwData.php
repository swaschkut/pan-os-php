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
 * PANW data: public data of Palo Alto Networks kept as a local cache, one folder per source (e.g. the known / addressed
 * issues of the PAN-OS release notes, the security advisories). Updated on request (type=panw-data update - downloads), moved to an installation
 * without internet as a zip (pack / unpack), shown as a table (type=panw-data, config viewer tab "PANW data").
 *
 * A source is a class of its own (PanwDataSource); PanwData::register() adds one - the command line and the viewer show
 * every registered source the same way (columns, filters, rows), so a new source needs no other change.
 * Two kinds of sources: 'cache' (downloaded on request, the same for every user) and 'live' (every query asks Palo Alto
 * Networks with the user's own API key - e.g. Threat Vault; nothing is kept, PanwData::live()).
 *
 * Standalone: no pan-os-php framework needed (the config viewer reads the cache without loading it).
 *
 * Cache folder of a source: <root>/<source>/meta.json and <root>/<source>/data/<name>.json - nothing else.
 * <root>: argument dir= / PANOSPHP_PANW_DATA_DIR / lib/resources/panw-data (the data shipped with pan-os-php).
 */
class PanwData
{
    const FORMAT = 1;
    /** a file of the cache: meta.json, data/<name>.json or a picture data/<name>.png|jpg|gif (never SVG: it can hold script) */
    const FILE_RE = '#^(meta\.json|data/[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.(json|png|jpg|gif))$#';
    const IMAGE_MAX = 5242880;   // 5 MB a picture
    const UNPACK_MAX = 209715200;   // 200 MB unpacked
    const UNPACK_FILES_MAX = 20000;

    /** @var string[] source id => class name */
    private static $sources = array(
        'panos-release-notes' => 'PanwDataPanosReleaseNotes',
        'panos-features' => 'PanwDataPanosFeatures',
        'security-advisories' => 'PanwDataSecurityAdvisories',
        'threat-vault' => 'PanwDataThreatVault',
        'threat-vault-web' => 'PanwDataThreatVaultWeb',
        'support-accounts' => 'PanwDataSupportAccounts',
        'support-assets' => 'PanwDataSupportAssets',
        'support-members' => 'PanwDataSupportMembers',
        'support-devices' => 'PanwDataSupportDevices',
        'support-updates' => 'PanwDataSupportUpdates',
        'hardware' => 'PanwDataHardware',
        'vm-series' => 'PanwDataVmSeries',
        'eol-policy' => 'PanwDataEolPolicy',
        'eol-announcements' => 'PanwDataEolAnnouncements',
        'eol-hardware' => 'PanwDataEolHardware',
        'eol-software' => 'PanwDataEolSoftware',
        'product-comparison' => 'PanwDataProductComparison',
        'ngfw-credits' => 'PanwDataNgfwCredits',
        'training-credits' => 'PanwDataTrainingCredits',
        'licences' => 'PanwDataLicences',
    );

    /** a further source (e.g. of a plug-in): $class extends PanwDataSource */
    public static function register( string $id, string $class ): void
    {
        if( !preg_match( '/^[a-z0-9][a-z0-9-]{0,40}$/', $id ) || !class_exists( $class ) || !is_subclass_of( $class, 'PanwDataSource' ) )
            throw new InvalidArgumentException( 'PANW data: source ' . $id . ' - ' . $class . ' is no PanwDataSource' );
        self::$sources[$id] = $class;
    }

    /** @return PanwDataSource[] id => source */
    public static function sources(): array
    {
        $out = array();
        foreach( self::$sources as $id => $class )
            $out[$id] = self::source( $id );
        return $out;
    }

    public static function source( string $id ): PanwDataSource
    {
        if( !isset( self::$sources[$id] ) )
            throw new InvalidArgumentException( 'PANW data: unknown source "' . $id . '" (' . implode( ', ', array_keys( self::$sources ) ) . ')' );
        $class = self::$sources[$id];
        if( !class_exists( $class ) )
            require_once dirname( __FILE__ ) . '/panw-data/' . $class . '.php';
        return new $class();
    }

    /** a value of a row as text: a list joined by ', ', a link as "text <url>" (the command line and the CSV export) */
    public static function cellText( $v ): string
    {
        if( !is_array( $v ) )
            return is_bool( $v ) ? ( $v ? 'yes' : 'no' ) : (string)$v;
        if( isset( $v['url'] ) && is_string( $v['url'] ) )
            return trim( (string)( $v['text'] ?? '' ) . ' <' . $v['url'] . '>' );
        return implode( ', ', array_filter( array_map( array( 'PanwData', 'cellText' ), $v ), 'strlen' ) );
    }

    /**
     * a table (PanwData::table / PanwData::live: columns, rows) as CSV - the header line with the labels of the columns,
     * one line per row; a value with line breaks stays one field (quoted). The same for the command line (csv-out=) and
     * the export of the config viewer. A value that starts with = + - @ gets a leading ' (no formula in a spreadsheet).
     */
    public static function csv( array $t ): string
    {
        $f = fopen( 'php://temp', 'w+' );
        $cols = (array)( $t['columns'] ?? array() );
        fputcsv( $f, array_values( $cols ), ',', '"', '' );
        foreach( (array)( $t['rows'] ?? array() ) as $r )
        {
            $line = array();
            foreach( array_keys( $cols ) as $k )
            {
                $v = self::cellText( $r[$k] ?? '' );
                $line[] = preg_match( '/^[=+\-@\t\r]/', $v ) ? "'" . $v : $v;
            }
            fputcsv( $f, $line, ',', '"', '' );
        }
        rewind( $f );
        $out = stream_get_contents( $f );
        fclose( $f );
        return "\xEF\xBB\xBF" . $out;
    }

    /** the cache root: PANOSPHP_PANW_DATA_DIR, else the data shipped with pan-os-php */
    public static function path(): string
    {
        $env = getenv( 'PANOSPHP_PANW_DATA_DIR' );
        if( is_string( $env ) && $env !== '' )
            return rtrim( $env, '/' );
        return dirname( __FILE__ ) . '/../resources/panw-data';
    }

    /** meta.json of a source in $root, null: no data */
    public static function meta( string $root, string $id ): ?array
    {
        $f = $root . '/' . $id . '/meta.json';
        $m = is_file( $f ) ? json_decode( (string)file_get_contents( $f ), TRUE ) : null;
        return is_array( $m ) ? $m : null;
    }

    /**
     * downloads source $id into $root/$id: works in a copy ($root/$id.new - the cached files are reused) and replaces
     * the cache only when the source finished without an error; an error leaves the cache as it was.
     * $fetch: function( string $url ): string (default: fetcher()); $log: function( string $line )
     * @return array the new meta.json
     */
    public static function update( string $root, string $id, ?callable $fetch = null, array $opt = array(), ?callable $log = null ): array
    {
        $src = self::source( $id );
        $log = $log ?? function( string $line ) {};
        // tests only: the pages from a folder (PANOSPHP_PANW_DATA_TEST_PAGES) instead of the internet
        $testPages = getenv( 'PANOSPHP_PANW_DATA_TEST_PAGES' );
        // the internet: a short pause between the pages of a source (many pages of one site)
        if( $fetch === null && !( is_string( $testPages ) && $testPages !== '' ) && !isset( $opt['delay_ms'] ) )
            $opt['delay_ms'] = 100;
        $fetch = $fetch ?? ( is_string( $testPages ) && $testPages !== '' ? self::folderFetcher( $testPages ) : self::fetcher() );
        if( !is_dir( $root ) && !mkdir( $root, 0755, TRUE ) )
            throw new RuntimeException( 'PANW data: can not create ' . $root );
        $dir = $root . '/' . $id;
        $new = $dir . '.new';
        self::rmTree( $new );
        mkdir( $new . '/data', 0755, TRUE );
        if( empty( $opt['full'] ) && is_dir( $dir . '/data' ) )
            foreach( self::files( $dir . '/data' ) as $f )
                if( preg_match( self::FILE_RE, 'data/' . $f ) )
                    copy( $dir . '/data/' . $f, $new . '/data/' . $f );
        $old = self::meta( $root, $id );
        try
        {
            $meta = $src->update( $new, $fetch, $opt, $log, $old );
        }
        catch( Throwable $e )
        {
            self::rmTree( $new );
            throw new RuntimeException( 'PANW data ' . $id . ': ' . $e->getMessage() . ' - the cache stays as it was', 0, $e );
        }
        // serial: changes with every update / upload (a reader that keeps rows in memory sees the change)
        $meta = array( 'format' => self::FORMAT, 'source' => $id, 'title' => $src->title(), 'updated' => time(), 'serial' => bin2hex( random_bytes( 8 ) ),
                'origin' => $opt['origin'] ?? 'download' ) + $meta;
        file_put_contents( $new . '/meta.json', json_encode( $meta, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n" );
        self::swap( $new, $dir );
        return $meta;
    }

    /** $new replaces $dir (a rename each - a reader sees the old or the new folder) */
    private static function swap( string $new, string $dir ): void
    {
        $gone = $dir . '.old';
        self::rmTree( $gone );
        if( is_dir( $dir ) && !rename( $dir, $gone ) )
            throw new RuntimeException( 'PANW data: can not replace ' . $dir );
        if( !rename( $new, $dir ) )
        {
            if( is_dir( $gone ) )
                rename( $gone, $dir );
            throw new RuntimeException( 'PANW data: can not replace ' . $dir );
        }
        self::rmTree( $gone );
    }

    public static function rmTree( string $dir ): void
    {
        if( is_link( $dir ) || is_file( $dir ) )
        {
            unlink( $dir );
            return;
        }
        if( !is_dir( $dir ) )
            return;
        foreach( self::files( $dir ) as $f )
                self::rmTree( $dir . '/' . $f );
        rmdir( $dir );
    }

    /** the cache of source $id as a zip (for an installation without internet) */
    public static function pack( string $root, string $id, string $zip ): int
    {
        self::source( $id );
        $dir = $root . '/' . $id;
        if( self::meta( $root, $id ) === null )
            throw new RuntimeException( 'PANW data ' . $id . ': no data in ' . $root );
        $z = new ZipArchive();
        if( $z->open( $zip, ZipArchive::CREATE | ZipArchive::OVERWRITE ) !== TRUE )
            throw new RuntimeException( 'PANW data: can not write ' . $zip );
        $n = 0;
        $z->addFile( $dir . '/meta.json', $id . '/meta.json' );
        foreach( self::files( $dir . '/data' ) as $f )
            if( preg_match( self::FILE_RE, 'data/' . $f ) && is_file( $dir . '/data/' . $f ) )
            {
                $z->addFile( $dir . '/data/' . $f, $id . '/data/' . $f );
                $n++;
            }
        $z->close();
        return $n;
    }

    /**
     * a zip of pack() into $root/$id: only meta.json and data/*.json of this source, every file valid JSON, sizes
     * limited; replaces the cache only when the whole zip is valid. @return array meta.json
     */
    public static function unpack( string $zip, string $root, string $id, array $by = array() ): array
    {
        if( self::source( $id )->mode() !== 'cache' )
            throw new RuntimeException( 'PANW data: ' . $id . ' is asked live - it has no data to unpack' );
        $z = new ZipArchive();
        if( $z->open( $zip ) !== TRUE )
            throw new RuntimeException( 'PANW data: not a zip file' );
        try
        {
            if( $z->numFiles < 1 || $z->numFiles > self::UNPACK_FILES_MAX )
                throw new RuntimeException( 'PANW data: the zip has ' . $z->numFiles . ' files (1 - ' . self::UNPACK_FILES_MAX . ')' );
            $files = array();
            for( $i = 0; $i < $z->numFiles; $i++ )
            {
                $name = (string)$z->statIndex( $i )['name'];
                if( substr( $name, -1 ) === '/' )
                    continue;
                if( strpos( $name, $id . '/' ) !== 0 || !preg_match( self::FILE_RE, substr( $name, strlen( $id ) + 1 ) ) )
                    throw new RuntimeException( 'PANW data: the zip is not one of source ' . $id . ' (file "' . substr( $name, 0, 100 ) . '")' );
                $files[substr( $name, strlen( $id ) + 1 )] = $i;
            }
            if( !is_dir( $root ) && !mkdir( $root, 0755, TRUE ) )
                throw new RuntimeException( 'PANW data: can not create ' . $root );
            $new = $root . '/' . $id . '.new';
            $meta = self::unpackInto( $z, $files, $new, $id, $by );
            try
            {
                self::swap( $new, $root . '/' . $id );
            }
            catch( Throwable $e )
            {
                self::rmTree( $new );
                throw $e;
            }
            return $meta;
        }
        finally
        {
            $z->close();
        }
    }

    /** the files of one source of an open zip (relative name => index) checked and written to $new; @return array meta.json */
    private static function unpackInto( ZipArchive $z, array $files, string $new, string $id, array $by ): array
    {
        $total = 0;
        foreach( $files as $i )
        {
            $total += (int)$z->statIndex( $i )['size'];
            if( $total > self::UNPACK_MAX )
                throw new RuntimeException( 'PANW data: ' . $id . ' is larger than ' . ( self::UNPACK_MAX >> 20 ) . ' MB unpacked' );
        }
        if( count( $files ) > self::UNPACK_FILES_MAX )
            throw new RuntimeException( 'PANW data: ' . $id . ' has more than ' . self::UNPACK_FILES_MAX . ' files' );
        if( !isset( $files['meta.json'] ) )
            throw new RuntimeException( 'PANW data: the zip has no ' . $id . '/meta.json' );
        self::rmTree( $new );
        mkdir( $new . '/data', 0755, TRUE );
        try
        {
            foreach( $files as $rel => $i )
            {
                $content = $z->getFromIndex( $i );
                if( substr( $rel, -5 ) !== '.json' )
                {
                    // a picture: what its name says, not larger than IMAGE_MAX
                    if( !is_string( $content ) || strlen( $content ) > self::IMAGE_MAX || self::imageType( $content ) !== strtolower( pathinfo( $rel, PATHINFO_EXTENSION ) ) )
                        throw new RuntimeException( 'PANW data: ' . $id . '/' . $rel . ' is no ' . pathinfo( $rel, PATHINFO_EXTENSION ) . ' picture' );
                    file_put_contents( $new . '/' . $rel, $content );
                    continue;
                }
                if( !is_string( $content ) || !is_array( json_decode( $content, TRUE ) ) )
                    throw new RuntimeException( 'PANW data: ' . $id . '/' . $rel . ' is no JSON' );
                file_put_contents( $new . '/' . $rel, $content );
            }
            $meta = json_decode( (string)file_get_contents( $new . '/meta.json' ), TRUE );
            if( ( $meta['source'] ?? null ) !== $id || (int)( $meta['format'] ?? 0 ) > self::FORMAT )
                throw new RuntimeException( 'PANW data: meta.json is not one of source ' . $id . ' (format ' . self::FORMAT . ')' );
            $meta['origin'] = 'upload';
            $meta['serial'] = bin2hex( random_bytes( 8 ) );
            $meta['installed'] = time();
            foreach( $by as $k => $v )
                $meta[$k] = $v;
            file_put_contents( $new . '/meta.json', json_encode( $meta, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n" );
            return $meta;
        }
        catch( Throwable $e )
        {
            self::rmTree( $new );
            throw $e;
        }
    }

    // ------------------------------------------------------------------ export / import of all sources

    /** the file of an export: what it is, its format */
    const EXPORT_FILE = 'export.json';
    const EXPORT_KIND = 'pan-os-php panw-data export';
    const EXPORT_FORMAT = 1;
    const EXPORT_MAX = 1073741824;   // 1 GB unpacked, the whole export
    const EXPORT_FILES_MAX = 200000;

    /**
     * every source with a local copy (mode cache) and data into one zip: export.json (kind, format, date of the export,
     * the sources with the date of their data) and <source>/meta.json, <source>/data/... as pack() writes them.
     * Never in it: the sources asked live (Threat Vault API / website) - they have no data - and no key, no sign-in, no
     * session (those are in the key store, not in PANW data).
     * $rootOf: function( string $id ): string - the cache a source is read from (default: path()); $info: added to
     * export.json (e.g. 'by', 'version'). @return array export.json
     */
    public static function export( string $zip, ?callable $rootOf = null, array $info = array(), ?int $at = null ): array
    {
        $at = $at ?? time();
        $rootOf = $rootOf ?? function( string $id ): string { return self::path(); };
        $manifest = array( 'kind' => self::EXPORT_KIND, 'format' => self::EXPORT_FORMAT, 'exported' => $at,
            'date' => gmdate( 'Y-m-d\TH:i:s\Z', $at ) ) + $info + array( 'sources' => array() );
        $z = new ZipArchive();
        if( $z->open( $zip, ZipArchive::CREATE | ZipArchive::OVERWRITE ) !== TRUE )
            throw new RuntimeException( 'PANW data: can not write ' . $zip );
        foreach( self::sources() as $id => $src )
        {
            if( $src->mode() !== 'cache' )
                continue;
            $root = $rootOf( $id );
            $meta = self::meta( $root, $id );
            if( $meta === null )
                continue;
            $dir = $root . '/' . $id;
            $z->addFile( $dir . '/meta.json', $id . '/meta.json' );
            $n = 0;
            foreach( self::files( $dir . '/data' ) as $f )
                if( preg_match( self::FILE_RE, 'data/' . $f ) && is_file( $dir . '/data/' . $f ) )
                {
                    $z->addFile( $dir . '/data/' . $f, $id . '/data/' . $f );
                    $n++;
                }
            $manifest['sources'][$id] = array( 'title' => $src->title(), 'updated' => isset( $meta['updated'] ) ? (int)$meta['updated'] : null,
                'origin' => is_string( $meta['origin'] ?? null ) ? $meta['origin'] : null, 'files' => $n );
        }
        if( !count( $manifest['sources'] ) )
        {
            $z->close();
            @unlink( $zip );
            throw new RuntimeException( 'PANW data: nothing to export - no source has data' );
        }
        $z->addFromString( self::EXPORT_FILE, json_encode( $manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n" );
        if( !$z->close() )
            throw new RuntimeException( 'PANW data: can not write ' . $zip );
        return $manifest;
    }

    /** the file name of an export: panw-data-export-<date>.zip (UTC) */
    public static function exportName( int $at ): string
    {
        return 'panw-data-export-' . gmdate( 'Y-m-d-His', $at ) . 'Z.zip';
    }

    /** export.json of a zip (checked: kind, format) */
    public static function exportManifest( ZipArchive $z ): array
    {
        $m = json_decode( (string)$z->getFromName( self::EXPORT_FILE ), TRUE );
        if( !is_array( $m ) || ( $m['kind'] ?? null ) !== self::EXPORT_KIND )
            throw new RuntimeException( 'PANW data: not an export of PANW data (no ' . self::EXPORT_FILE . ') - a zip of one source: upload it in its tab' );
        if( (int)( $m['format'] ?? 0 ) < 1 || (int)$m['format'] > self::EXPORT_FORMAT )
            throw new RuntimeException( 'PANW data: an export of format ' . (int)( $m['format'] ?? 0 ) . ' - this pan-os-php reads format ' . self::EXPORT_FORMAT . ' (update pan-os-php)' );
        if( !is_array( $m['sources'] ?? null ) )
            throw new RuntimeException( 'PANW data: ' . self::EXPORT_FILE . ' lists no sources' );
        return $m;
    }

    /**
     * an export() into $root: every source of it is checked first (in a folder of its own); only when all are valid the
     * sources replace the ones in $root - an error changes nothing. A source this pan-os-php does not know is skipped
     * (an export of a newer release); a source asked live, or any other file, refuses the whole zip.
     * $opt: 'only' => array of source ids, 'newer' => TRUE: a source only when its data is newer than the one in $root;
     * $by: into meta.json of every source (e.g. 'by').
     * @return array{exported:int,date:string,sources:array} sources: id => {state: installed|older|unknown|not selected, updated}
     */
    public static function import( string $zip, string $root, array $opt = array(), array $by = array() ): array
    {
        $z = new ZipArchive();
        if( $z->open( $zip ) !== TRUE )
            throw new RuntimeException( 'PANW data: not a zip file' );
        $tmp = null;
        try
        {
            $m = self::exportManifest( $z );
            if( $z->numFiles > self::EXPORT_FILES_MAX )
                throw new RuntimeException( 'PANW data: the export has more than ' . self::EXPORT_FILES_MAX . ' files' );
            $per = array();
            $total = 0;
            for( $i = 0; $i < $z->numFiles; $i++ )
            {
                $st = $z->statIndex( $i );
                $name = (string)$st['name'];
                if( substr( $name, -1 ) === '/' || $name === self::EXPORT_FILE )
                    continue;
                $total += (int)$st['size'];
                if( $total > self::EXPORT_MAX )
                    throw new RuntimeException( 'PANW data: the export is larger than ' . ( self::EXPORT_MAX >> 20 ) . ' MB unpacked' );
                if( !preg_match( '#^([a-z0-9][a-z0-9-]{0,40})/(.+)$#', $name, $mm ) || !preg_match( self::FILE_RE, $mm[2] ) || !isset( $m['sources'][$mm[1]] ) )
                    throw new RuntimeException( 'PANW data: a file that is not part of an export: "' . substr( $name, 0, 100 ) . '"' );
                $per[$mm[1]][$mm[2]] = $i;
            }
            $out = array( 'exported' => (int)( $m['exported'] ?? 0 ), 'date' => (string)( $m['date'] ?? '' ), 'sources' => array() );
            $known = self::sources();
            $do = array();
            foreach( array_keys( $m['sources'] ) as $id )
            {
                $id = (string)$id;
                $updated = isset( $m['sources'][$id]['updated'] ) ? (int)$m['sources'][$id]['updated'] : null;
                if( !isset( $known[$id] ) )
                {
                    $out['sources'][$id] = array( 'state' => 'unknown', 'updated' => $updated );
                    continue;
                }
                if( $known[$id]->mode() !== 'cache' )
                    throw new RuntimeException( 'PANW data: ' . $id . ' is asked live - it is never part of an export' );
                if( !isset( $per[$id] ) )
                    throw new RuntimeException( 'PANW data: the export lists ' . $id . ' but has no files of it' );
                if( isset( $opt['only'] ) && !in_array( $id, (array)$opt['only'], TRUE ) )
                {
                    $out['sources'][$id] = array( 'state' => 'not selected', 'updated' => $updated );
                    continue;
                }
                $have = self::meta( $root, $id );
                if( !empty( $opt['newer'] ) && $have !== null && (int)( $have['updated'] ?? 0 ) >= (int)$updated )
                {
                    $out['sources'][$id] = array( 'state' => 'older', 'updated' => $updated, 'installed' => (int)( $have['updated'] ?? 0 ) );
                    continue;
                }
                $do[] = $id;
                $out['sources'][$id] = array( 'state' => 'installed', 'updated' => $updated );
            }
            if( !count( $do ) )
                return $out;
            if( !is_dir( $root ) && !mkdir( $root, 0755, TRUE ) )
                throw new RuntimeException( 'PANW data: can not create ' . $root );
            // first all into a folder of their own: one invalid source - nothing is replaced
            $tmp = $root . '/.import-' . bin2hex( random_bytes( 6 ) );
            mkdir( $tmp, 0755 );
            $by += array( 'origin' => 'import (export of ' . ( $out['date'] !== '' ? $out['date'] : '?' ) . ')' );
            foreach( $do as $id )
            {
                $meta = self::unpackInto( $z, $per[$id], $tmp . '/' . $id, $id, $by );
                $out['sources'][$id]['updated'] = isset( $meta['updated'] ) ? (int)$meta['updated'] : $out['sources'][$id]['updated'];
            }
            foreach( $do as $id )
                self::swap( $tmp . '/' . $id, $root . '/' . $id );
            return $out;
        }
        finally
        {
            if( $tmp !== null )
                self::rmTree( $tmp );
            $z->close();
        }
    }

    /**
     * downloads with TLS verification (no switch to turn it off), the proxy of the environment (https_proxy), a time limit
     * and a size limit. Error: RuntimeException with the HTTP status (404: 'not found').
     */
    public static function fetcher( int $timeout = 60, int $maxBytes = 20971520 ): callable
    {
        return function( string $url ) use ( $timeout, $maxBytes ): string {
            if( !preg_match( '#^https://[A-Za-z0-9.-]+(/|$)#', $url ) )
                throw new RuntimeException( 'only https:// addresses: ' . $url );
            $ch = curl_init( $url );
            $body = '';
            curl_setopt_array( $ch, array(
                CURLOPT_FOLLOWLOCATION => TRUE, CURLOPT_MAXREDIRS => 5, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
                CURLOPT_SSL_VERIFYPEER => TRUE, CURLOPT_SSL_VERIFYHOST => 2, CURLOPT_CONNECTTIMEOUT => 20, CURLOPT_TIMEOUT => $timeout,
                CURLOPT_USERAGENT => 'pan-os-php panw-data', CURLOPT_ENCODING => '',
                CURLOPT_WRITEFUNCTION => function( $ch, $chunk ) use ( &$body, $maxBytes ) {
                    $body .= $chunk;
                    return strlen( $body ) > $maxBytes ? 0 : strlen( $chunk );
                },
            ) );
            $ok = curl_exec( $ch );
            $status = (int)curl_getinfo( $ch, CURLINFO_RESPONSE_CODE );
            $err = curl_error( $ch );
            if( strlen( $body ) > $maxBytes )
                throw new RuntimeException( $url . ': larger than ' . ( $maxBytes >> 20 ) . ' MB' );
            if( $ok === FALSE )
                throw new RuntimeException( $url . ': ' . $err );
            if( $status === 404 || $status === 410 )
                throw new PanwDataNotFound( $url . ': not found' );
            if( $status < 200 || $status >= 300 )
                throw new RuntimeException( $url . ': HTTP ' . $status );
            return $body;
        };
    }

    /** a fetcher that reads <folder>/<host>/<path> instead (tests / a folder of saved pages); missing file: not found */
    public static function folderFetcher( string $folder ): callable
    {
        return function( string $url ) use ( $folder ): string {
            $u = parse_url( $url );
            $path = $folder . '/' . ( $u['host'] ?? '' ) . ( $u['path'] ?? '/' ) . ( isset( $u['query'] ) ? '?' . $u['query'] : '' );
            if( strpos( $path, '..' ) !== FALSE || !is_file( $path ) )
                throw new PanwDataNotFound( $url . ': not found' );
            return (string)file_get_contents( $path );
        };
    }

    /**
     * rows of source $id in $root: array( 'columns', 'filters', 'total', 'rows', 'meta', 'facets', 'choices' ).
     * $dirOf: function( string $source ): ?string - the folder of the data of another source (a source that shows the data of
     * others, e.g. the product comparison with the hardware); default: <root>/<source> when it has data
     */
    public static function table( string $root, string $id, array $filter = array(), int $offset = 0, int $limit = 100, ?callable $dirOf = null ): array
    {
        $src = self::source( $id );
        $src->dirOf = $dirOf ?? function( string $other ) use ( $root ): ?string {
            return self::meta( $root, $other ) !== null ? $root . '/' . $other : null;
        };
        $meta = self::meta( $root, $id );
        $res = $meta === null ? array( 'total' => 0, 'rows' => array() ) : $src->rows( $root . '/' . $id, $filter, max( 0, $offset ), max( 1, min( 1000, $limit ) ) );
        $facets = array();
        if( $meta !== null )
            foreach( $src->facets() as $col )
            {
                $vals = array();
                foreach( $src->allRows( $root . '/' . $id ) as $r )
                    if( isset( $r[$col] ) && is_string( $r[$col] ) && $r[$col] !== '' )
                        $vals[$r[$col]] = TRUE;
                $facets[$col] = array_keys( $vals );
            }
        // a query may answer with columns of its own (the comparison: one column per product) and with the values a
        // filter offers (choices: list of value / label / group)
        return array( 'source' => $id, 'title' => $src->title(), 'columns' => $res['columns'] ?? $src->columns(), 'filters' => $src->filters(),
            'meta' => $meta, 'total' => $res['total'], 'offset' => max( 0, $offset ), 'rows' => $res['rows'], 'facets' => $facets,
            'choices' => $res['choices'] ?? ( $meta !== null ? $src->choices( $root . '/' . $id ) : array() ),
            // notes of the groups of rows (the comparison: how the performance is measured)
            'groups' => $res['groups'] ?? array() );
    }

    /**
     * the calculator of source $id (PanwDataSource::calcForm, e.g. the credits of a software firewall): input $raw checked
     * against the fields (calcInput), then calculated with the data of $root - array( 'source', 'title', 'columns', 'rows',
     * 'total', 'offset', 'summary' (list of label / value), 'warnings', 'input' (the checked input), 'meta' ). The same for
     * the command line (type=panw-data source=<id> calc …) and the config viewer (POST panw-data/<source>/calc).
     */
    public static function calculate( string $root, string $id, array $raw ): array
    {
        $src = self::source( $id );
        $meta = self::meta( $root, $id );
        if( $src->calcForm( null ) === array() )
            throw new InvalidArgumentException( 'PANW data ' . $id . ': no calculator' );
        if( $meta === null )
            throw new InvalidArgumentException( 'PANW data ' . $id . ': no data in ' . $root . ' - type=panw-data source=' . $id . ' update (or unpack=)' );
        $dir = $root . '/' . $id;
        $in = self::calcInput( $src->calcForm( $dir ), $raw );
        $res = $src->calculate( $dir, $in );
        $rows = array_values( (array)( $res['rows'] ?? array() ) );
        return array( 'source' => $id, 'title' => (string)( $res['title'] ?? $src->title() ), 'columns' => (array)( $res['columns'] ?? array() ),
            'rows' => $rows, 'total' => count( $rows ), 'offset' => 0, 'summary' => array_values( (array)( $res['summary'] ?? array() ) ),
            'warnings' => array_values( (array)( $res['warnings'] ?? array() ) ), 'input' => $in, 'meta' => $meta );
    }

    /**
     * the input of a calculator checked against its fields (PanwDataSource::calcForm): every field gets a value (its
     * default when not given) - number: a number >= 0 (min / max); choice: one of the choices; multi: a list (array or
     * "a,b"); bool: yes / no; counts: value => count (array or "a:2,b:1"). An unknown field or a bad value:
     * InvalidArgumentException naming the field.
     */
    public static function calcInput( array $form, array $raw ): array
    {
        foreach( array_keys( $raw ) as $k )
            if( !isset( $form[$k] ) )
                throw new InvalidArgumentException( 'unknown field "' . $k . '" (' . implode( ', ', array_keys( $form ) ) . ')' );
        $in = array();
        foreach( $form as $k => $f )
        {
            $kind = (string)( $f['kind'] ?? 'number' );
            $has = array_key_exists( $k, $raw ) && $raw[$k] !== null && $raw[$k] !== '' && $raw[$k] !== array();
            $v = $has ? $raw[$k] : ( $f['default'] ?? null );
            $values = array_values( array_unique( array_map( function( $c ) { return (string)$c['value']; }, (array)( $f['choices'] ?? array() ) ) ) );
            $check = function( string $x ) use ( $k, $values ) {
                if( $values !== array() && !in_array( $x, $values, TRUE ) )
                    throw new InvalidArgumentException( $k . ': unknown value "' . $x . '" (' . implode( ', ', $values ) . ')' );
                return $x;
            };
            if( $kind === 'number' )
            {
                if( $v === null )
                    $v = 0;
                if( !( is_int( $v ) || is_float( $v ) || ( is_string( $v ) && preg_match( '/^\s*\d+(\.\d+)?\s*$/', $v ) ) ) )
                    throw new InvalidArgumentException( $k . ': a number >= 0, not "' . ( is_scalar( $v ) ? $v : gettype( $v ) ) . '"' );
                $n = (float)$v;
                if( $n < (float)( $f['min'] ?? 0 ) || ( isset( $f['max'] ) && $n > (float)$f['max'] ) )
                    throw new InvalidArgumentException( $k . ': ' . $n . ' is not between ' . ( $f['min'] ?? 0 ) . ' and ' . ( $f['max'] ?? 'any' ) );
                $in[$k] = $n == floor( $n ) && abs( $n ) < PHP_INT_MAX ? (int)$n : $n;
            }
            elseif( $kind === 'choice' )
                $in[$k] = $v === null || trim( (string)$v ) === '' ? '' : $check( trim( (string)$v ) );
            elseif( $kind === 'multi' )
            {
                $list = is_array( $v ) ? $v : ( $v === null ? array() : explode( ',', (string)$v ) );
                $out = array();
                foreach( $list as $x )
                    if( is_scalar( $x ) && ( $x = trim( (string)$x ) ) !== '' && !in_array( $x, $out, TRUE ) )
                        $out[] = $check( $x );
                $in[$k] = $out;
            }
            elseif( $kind === 'bool' )
            {
                if( is_bool( $v ) || $v === null )
                    $in[$k] = (bool)$v;
                elseif( in_array( strtolower( trim( (string)$v ) ), array( 'yes', 'y', 'true', '1', 'on' ), TRUE ) )
                    $in[$k] = TRUE;
                elseif( in_array( strtolower( trim( (string)$v ) ), array( 'no', 'n', 'false', '0', 'off' ), TRUE ) )
                    $in[$k] = FALSE;
                else
                    throw new InvalidArgumentException( $k . ': yes or no, not "' . ( is_scalar( $v ) ? $v : gettype( $v ) ) . '"' );
            }
            elseif( $kind === 'counts' )
            {
                $pairs = array();
                if( is_array( $v ) )
                    $pairs = $v;
                elseif( $v !== null )
                    foreach( explode( ',', (string)$v ) as $part )
                    {
                        if( trim( $part ) === '' )
                            continue;
                        $p = strrpos( $part, ':' );
                        if( $p === FALSE )
                            throw new InvalidArgumentException( $k . ': "' . trim( $part ) . '" - <value>:<count>, e.g. ' . ( $values[0] ?? 'x' ) . ':2' );
                        $pairs[trim( substr( $part, 0, $p ) )] = trim( substr( $part, $p + 1 ) );
                    }
                $out = array();
                foreach( $pairs as $x => $n )
                {
                    $x = $check( (string)$x );
                    if( !( is_int( $n ) || ( is_string( $n ) && ctype_digit( $n ) ) ) || (int)$n > (int)( $f['max'] ?? 100000 ) )
                        throw new InvalidArgumentException( $k . ': the count of ' . $x . ' is a whole number from 0 to ' . (int)( $f['max'] ?? 100000 ) );
                    if( (int)$n > 0 )
                        $out[$x] = ( $out[$x] ?? 0 ) + (int)$n;
                }
                $in[$k] = $out;
            }
            else
                throw new InvalidArgumentException( $k . ': unknown kind of field ' . $kind );
        }
        return $in;
    }

    /** the file names of a folder (none: empty) - no warning (the error handler of pan-os-php stops on one) */
    public static function files( string $dir ): array
    {
        return is_dir( $dir ) ? array_values( array_diff( (array)scandir( $dir ), array( '.', '..' ) ) ) : array();
    }

    /**
     * a live query of source $id (mode 'live') with API key $key: array( 'source', 'title', 'columns', 'filters', 'total',
     * 'offset', 'rows', 'info' ). $request: function( string $url, array $headers ): array( status, headers, body )
     */
    public static function live( string $id, array $q, string $key, ?callable $request = null, int $offset = 0, int $limit = 100 ): array
    {
        $src = self::source( $id );
        if( $src->mode() !== 'live' )
            throw new InvalidArgumentException( 'PANW data: ' . $id . ' is no live source' );
        if( $key === '' )
            throw new InvalidArgumentException( 'PANW data ' . $id . ': no API key (' . $src->keyName() . ')' );
        $res = $src->query( $q, $key, $request ?? self::requester(), max( 0, $offset ), max( 1, min( 1000, $limit ) ) );
        // a query may answer with columns of its own (e.g. Threat Vault: signatures, history, release notes, …)
        return array( 'source' => $id, 'title' => $src->title(), 'columns' => $res['columns'] ?? $src->columns(), 'filters' => $src->filters(),
            'total' => $res['total'], 'offset' => max( 0, $offset ), 'rows' => $res['rows'], 'info' => $res['info'] ?? array(),
            // the offers of filters with 'list' (e.g. the CSP accounts, the serial numbers of the support portal): filter => list of value / label
            'choices' => $res['choices'] ?? array(),
            // the key afterwards when the query changed it (a session: its cookies) - the caller keeps it, never shows it
            'key' => isset( $res['key'] ) && is_string( $res['key'] ) && $res['key'] !== $key ? $res['key'] : null );
    }

    /**
     * an HTTPS request with headers (TLS verification, proxy of the environment, time and size limit):
     * function( string $url, array $headers ): array( 'status' => int, 'headers' => array( lower name => value ), 'body' => string )
     */
    public static function requester( int $timeout = 30, int $maxBytes = 20971520 ): callable
    {
        // tests only: the answers from a folder (<folder>/<host>/<path>?<query>) instead of the internet
        $testPages = getenv( 'PANOSPHP_PANW_DATA_TEST_PAGES' );
        if( is_string( $testPages ) && $testPages !== '' )
        {
            $folder = self::folderFetcher( $testPages );
            return function( string $url, array $headers ) use ( $folder ): array {
                try
                {
                    return array( 'status' => 200, 'headers' => array(), 'body' => $folder( $url ) );
                }
                catch( PanwDataNotFound $e )
                {
                    return array( 'status' => 404, 'headers' => array(), 'body' => '' );
                }
            };
        }
        return function( string $url, array $headers ) use ( $timeout, $maxBytes ): array {
            if( !preg_match( '#^https://[A-Za-z0-9.-]+(/|$)#', $url ) )
                throw new RuntimeException( 'only https:// addresses' );
            $body = '';
            $head = array();
            $ch = curl_init( $url );
            curl_setopt_array( $ch, array(
                CURLOPT_FOLLOWLOCATION => FALSE, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
                CURLOPT_SSL_VERIFYPEER => TRUE, CURLOPT_SSL_VERIFYHOST => 2, CURLOPT_CONNECTTIMEOUT => 15, CURLOPT_TIMEOUT => $timeout,
                CURLOPT_USERAGENT => 'pan-os-php panw-data', CURLOPT_ENCODING => '', CURLOPT_HTTPHEADER => $headers,
                CURLOPT_HEADERFUNCTION => function( $ch, $line ) use ( &$head ) {
                    if( strpos( $line, ':' ) !== FALSE )
                    {
                        list( $k, $v ) = explode( ':', $line, 2 );
                        $head[strtolower( trim( $k ) )] = trim( $v );
                    }
                    return strlen( $line );
                },
                CURLOPT_WRITEFUNCTION => function( $ch, $chunk ) use ( &$body, $maxBytes ) {
                    $body .= $chunk;
                    return strlen( $body ) > $maxBytes ? 0 : strlen( $chunk );
                },
            ) );
            $ok = curl_exec( $ch );
            $status = (int)curl_getinfo( $ch, CURLINFO_RESPONSE_CODE );
            $err = curl_error( $ch );
            if( strlen( $body ) > $maxBytes )
                throw new RuntimeException( 'answer larger than ' . ( $maxBytes >> 20 ) . ' MB' );
            // never the address (it may hold a key of another API) - the host only
            if( $ok === FALSE )
                throw new RuntimeException( parse_url( $url, PHP_URL_HOST ) . ': ' . $err );
            return array( 'status' => $status, 'headers' => $head, 'body' => $body );
        };
    }

    /** 'png' / 'jpg' / 'gif' by the first bytes, null: none of them */
    public static function imageType( string $bytes ): ?string
    {
        if( strncmp( $bytes, "\x89PNG\r\n\x1a\n", 8 ) === 0 )
            return 'png';
        if( strncmp( $bytes, "\xFF\xD8\xFF", 3 ) === 0 )
            return 'jpg';
        if( strncmp( $bytes, 'GIF87a', 6 ) === 0 || strncmp( $bytes, 'GIF89a', 6 ) === 0 )
            return 'gif';
        return null;
    }

    /** a picture of the cache of source $id: array( path, mime ) - null: no such picture */
    public static function image( string $root, string $id, string $name ): ?array
    {
        self::source( $id );
        if( !preg_match( self::FILE_RE, 'data/' . $name ) || substr( $name, -5 ) === '.json' )
            return null;
        $path = $root . '/' . $id . '/data/' . $name;
        if( !is_file( $path ) )
            return null;
        $mime = array( 'png' => 'image/png', 'jpg' => 'image/jpeg', 'gif' => 'image/gif' );
        $type = self::imageType( (string)file_get_contents( $path, FALSE, null, 0, 16 ) );
        return $type === null || $type !== strtolower( pathinfo( $name, PATHINFO_EXTENSION ) ) ? null : array( $path, $mime[$type] );
    }

    /** an HTML page as DOMXPath (no network, no entities; errors of the page do not count) */
    public static function dom( string $html ): DOMXPath
    {
        $d = new DOMDocument();
        $prev = libxml_use_internal_errors( TRUE );
        $d->loadHTML( '<?xml encoding="UTF-8">' . $html, LIBXML_NONET | LIBXML_COMPACT );
        libxml_clear_errors();
        libxml_use_internal_errors( $prev );
        return new DOMXPath( $d );
    }

    /** text of a node: white space as one blank, each <br> as $br (empty lines dropped) */
    public static function nodeText( DOMNode $n, string $br = ' ' ): string
    {
        $html = (string)preg_replace( '#<br\b[^>]*>#i', "\x01", (string)$n->ownerDocument->saveHTML( $n ) );
        $parts = array();
        foreach( explode( "\x01", $html ) as $p )
        {
            $p = trim( str_replace( "\xc2\xa0", ' ', self::text( $p ) ) );
            if( $p !== '' )
                $parts[] = $p;
        }
        return trim( implode( $br, $parts ) );
    }

    /** the links of a node: list of array( text, url ) - https only, relative to $base (e.g. https://www.paloaltonetworks.com) */
    public static function nodeLinks( DOMXPath $x, DOMNode $n, string $base ): array
    {
        $out = array();
        foreach( $x->query( './/a[@href]', $n ) as $a )
        {
            $href = trim( $a->getAttribute( 'href' ) );
            if( $href === '' || $href[0] === '#' )
                continue;
            if( $href[0] === '/' && ( $href[1] ?? '' ) !== '/' )
                $href = rtrim( $base, '/' ) . $href;
            if( !preg_match( '#^https://[A-Za-z0-9.-]+(/|$)#', $href ) )
                continue;
            $out[] = array( 'text' => self::text( $a->ownerDocument->saveHTML( $a ) ), 'url' => $href );
        }
        return $out;
    }

    /** the rows of the tables of a page that hold no table themselves: list of DOMElement <tr> */
    public static function leafRows( DOMXPath $x, ?DOMNode $in = null ): array
    {
        $out = array();
        foreach( $in === null ? $x->query( '//tr[not(.//tr)]' ) : $x->query( './/tr[not(.//tr)]', $in ) as $tr )
            $out[] = $tr;
        return $out;
    }

    /** the cells of a row: list of DOMElement <td> / <th> */
    public static function cells( DOMXPath $x, DOMNode $tr ): array
    {
        $out = array();
        foreach( $x->query( './td|./th', $tr ) as $c )
            $out[] = $c;
        return $out;
    }

    /** a date in the text ("November 16, 2026", "Nov 1, 2026", "July 30th, 2026", "06/30/2028", "31 Dec 2025") as Y-m-d, '' when none */
    public static function date( string $t ): string
    {
        $m = array();
        if( preg_match( '/\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})\b/i', $t, $m ) )
            $ts = strtotime( substr( $m[1], 0, 3 ) . ' ' . $m[2] . ' ' . $m[3] );
        elseif( preg_match( '/\b(\d{1,2})\s+(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+(\d{4})\b/i', $t, $m ) )
            $ts = strtotime( $m[2] . ' ' . $m[1] . ' ' . $m[3] );
        elseif( preg_match( '#\b(\d{1,2})/(\d{1,2})/(\d{4})\b#', $t, $m ) )
            $ts = mktime( 0, 0, 0, (int)$m[1], (int)$m[2], (int)$m[3] );
        else
            return '';
        return $ts === FALSE ? '' : date( 'Y-m-d', $ts );
    }

    /** text of an HTML fragment: tags removed, entities decoded, white space as one blank */
    public static function text( string $html ): string
    {
        // the content of a script / style block is no text of the page
        $html = (string)preg_replace( '#<(script|style)\b[^>]*>.*?</\1\s*>#is', ' ', $html );
        $html = preg_replace( '#<(br|/p|/div|/li)\b[^>]*>#i', ' ', $html );
        $t = html_entity_decode( strip_tags( (string)$html ), ENT_QUOTES | ENT_HTML5, 'UTF-8' );
        return trim( (string)preg_replace( '/\s+/u', ' ', $t ) );
    }

    /** "11.2.5-h2" / "12.1" -> sortable array( 11, 2, 5, 2 ) */
    public static function versionKey( string $v ): array
    {
        preg_match_all( '/\d+/', $v, $m );
        return array_map( 'intval', array_pad( $m[0], 4, 0 ) );
    }
}

/** a page that does not exist (HTTP 404 / 410) */
class PanwDataNotFound extends RuntimeException
{
}

/**
 * one source of PANW data. The cache folder of a source holds data/*.json (written by update()) - rows() reads them.
 */
abstract class PanwDataSource
{
    abstract public function id(): string;

    abstract public function title(): string;

    /** one or two sentences for the page / the help */
    abstract public function description(): string;

    /** hosts the update / a query connects to (the allow list of the config viewer) */
    abstract public function hosts(): array;

    /** @var callable|null function( string $source ): ?string - the folder of the data of another source (set by PanwData::table) */
    public $dirOf = null;

    /** the folder of the data of source $other (null: none) - for a source that shows the data of others */
    protected function otherDir( string $other ): ?string
    {
        return $this->dirOf === null ? null : ( $this->dirOf )( $other );
    }

    /** 'table' (rows with filters) or 'compare' (choose items, one column each: the viewer shows a comparison) */
    public function layout(): string
    {
        return 'table';
    }

    /** filter => list of array( 'value', 'label', 'group' ) a filter of kind 'multi' offers (from the data) */
    public function choices( string $dir ): array
    {
        return array();
    }

    /** the button of the tab "PANW data" the source is shown under (sources of one group: tabs below it) */
    public function group(): string
    {
        return $this->title();
    }

    /** the title of the source under its group (default: the title) */
    public function label(): string
    {
        return $this->title();
    }

    /** columns whose values are offered as buttons above the table (e.g. the families of the hardware) */
    public function facets(): array
    {
        return array();
    }

    /** 'cache': downloaded by update(), the same for every user; 'live': every query() asks with the user's own key */
    public function mode(): string
    {
        return 'cache';
    }

    /** live: the named entry of the user's key store with the API key (e.g. threatvault-apikey) */
    /** may an update be given its own start addresses in the viewer (update option start; e.g. the price lists of the licences) */
    public function startOption(): bool
    {
        return FALSE;
    }

    /**
     * the hosts an update reads with this data ($meta: of the data there is) and these start addresses - the viewer checks
     * its allow list for each; default: hosts()
     */
    public function hostsFor( ?array $meta, array $start ): array
    {
        return $this->hosts();
    }

    public function keyName(): ?string
    {
        return null;
    }

    /**
     * live: one query with API key $key. $request: PanwData::requester(). @return array( 'total', 'rows', 'info' )
     * Errors: InvalidArgumentException (the query), RuntimeException (the answer) - never with the key in the text.
     */
    public function query( array $q, string $key, callable $request, int $offset, int $limit ): array
    {
        throw new RuntimeException( $this->id() . ': no live source' );
    }

    /** key => label of the columns of a row; a column 'url' is shown as a link */
    abstract public function columns(): array;

    /**
     * key => array( 'label', 'kind' => 'text' | 'choice', 'choices' [, 'labels' of the choices] [, 'required' => TRUE: no
     * empty choice] [, 'for' => the values of the filter 'what' the field belongs to] ) - 'q' searches every column
     */
    public function filters(): array
    {
        return array( 'q' => array( 'label' => 'Search', 'kind' => 'text' ) );
    }

    /**
     * downloads into folder $dir (holds a copy of the cache in data/ - reuse what does not change); throws on an error
     * (the cache stays). @return array what goes into meta.json besides source / updated (e.g. counts, versions)
     */
    abstract public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array;

    /** every row of the cache folder $dir, in the order of the table */
    abstract public function allRows( string $dir ): array;

    /** the rows that match $filter, $offset / $limit */
    public function rows( string $dir, array $filter, int $offset, int $limit ): array
    {
        $out = array();
        foreach( $this->allRows( $dir ) as $row )
            if( $this->match( $row, $filter ) )
                $out[] = $row;
        return array( 'total' => count( $out ), 'rows' => array_slice( $out, $offset, $limit ) );
    }

    /**
     * a calculator of the source (e.g. the credits a deployment needs), described as data: field => array( 'label',
     * 'kind' => 'number' | 'choice' | 'multi' | 'bool' | 'counts', 'choices' => list of array( 'value', 'label'
     * [, 'group'] [, 'for' => the values of field 'product' the choice belongs to] ), 'default', 'min', 'max', 'help',
     * 'for' => array( <field> => list of values ) - the field belongs to these values of another field ).
     * $dir null: the fields without their choices (the arguments of the command line). Empty: no calculator.
     */
    public function calcForm( ?string $dir ): array
    {
        return array();
    }

    /**
     * the calculation (PanwData::calculate) with input $in checked against calcForm: array( 'title', 'columns', 'rows',
     * 'summary' => list of array( 'label', 'value' ), 'warnings' ); a value that does not fit: InvalidArgumentException
     */
    public function calculate( string $dir, array $in ): array
    {
        throw new RuntimeException( $this->id() . ': no calculator' );
    }

    /** 'q': every word in some column (case does not matter); another filter: the column equals it, or starts with it + '.' / '-' */
    public function match( array $row, array $filter ): bool
    {
        foreach( $filter as $k => $v )
        {
            $v = trim( (string)$v );
            if( $v === '' )
                continue;
            if( $k === 'q' )
            {
                $hay = mb_strtolower( implode( ' ', array_map( function( $x ) { return is_array( $x ) ? implode( ' ', $x ) : (string)$x; }, $row ) ) );
                foreach( preg_split( '/\s+/', mb_strtolower( $v ) ) as $w )
                    if( $w !== '' && mb_strpos( $hay, $w ) === FALSE )
                        return FALSE;
                continue;
            }
            if( !array_key_exists( $k, $this->filters() ) )
                continue;
            $c = (string)( $row[$k] ?? '' );
            if( strcasecmp( $c, $v ) !== 0 && stripos( $c, $v . '.' ) !== 0 && stripos( $c, $v . '-' ) !== 0 )
                return FALSE;
        }
        return TRUE;
    }

    /** data/<name>.json of folder $dir */
    protected function writeData( string $dir, string $name, array $data ): void
    {
        if( !preg_match( PanwData::FILE_RE, 'data/' . $name . '.json' ) )
            throw new RuntimeException( 'bad file name ' . $name );
        file_put_contents( $dir . '/data/' . $name . '.json', json_encode( $data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n" );
    }

    /** a picture data/<name>.<png|jpg|gif> of folder $dir (checked: the bytes are what the name says); @return the file name */
    protected function writeImage( string $dir, string $name, string $bytes ): string
    {
        $type = PanwData::imageType( $bytes );
        if( $type === null || strlen( $bytes ) > PanwData::IMAGE_MAX )
            throw new RuntimeException( 'no png / jpg / gif picture (or larger than ' . ( PanwData::IMAGE_MAX >> 20 ) . ' MB)' );
        $file = $name . '.' . $type;
        if( !preg_match( PanwData::FILE_RE, 'data/' . $file ) )
            throw new RuntimeException( 'bad file name ' . $file );
        file_put_contents( $dir . '/data/' . $file, $bytes );
        return $file;
    }

    protected function readData( string $dir, string $name ): ?array
    {
        $f = $dir . '/data/' . $name . '.json';
        $j = is_file( $f ) ? json_decode( (string)file_get_contents( $f ), TRUE ) : null;
        return is_array( $j ) ? $j : null;
    }
}
