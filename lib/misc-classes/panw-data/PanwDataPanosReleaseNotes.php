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
 * PANW data source: the known and addressed issues of the PAN-OS release notes (docs.paloaltonetworks.com).
 *
 * Which versions exist is read from the documentation itself - nothing is guessed (no probing of 13.0, 13.1, …):
 *  - the version switcher of a release notes page lists every PAN-OS version with release notes (also EoL ones) and
 *    the address of its release notes (until 11.2: /pan-os/<x-y>/pan-os-release-notes, from 12.1: /ngfw/release-notes/<x-y>)
 *  - the pages of a version link its maintenance releases ("PAN-OS 12.2.4 Known and Addressed Issues") and these their
 *    known / addressed issues pages, also of the hotfixes (…-12-2-4-h3-addressed-issues)
 * A version that is not in the switcher has no release notes yet. Nothing found at all (the pages changed): the update
 * stops with an error and the cache stays as it was.
 *
 * Cached: data/<release>-known.json / data/<release>-addressed.json (release e.g. 11.2.5-h2). A version that is EoL and
 * already cached is not downloaded again; addressed issues of a release do not change and are kept; known issues of a
 * version that is not EoL are downloaded again (PANW adds to them). full: everything again.
 */
class PanwDataPanosReleaseNotes extends PanwDataSource
{
    const HOST = 'docs.paloaltonetworks.com';
    const PREFIX = '/content/techdocs/en_US/';
    /** pages to start from (their version switcher lists every version); further: start= and the versions of the cache */
    const START = array(
        'https://docs.paloaltonetworks.com/content/techdocs/en_US/ngfw/release-notes/12-1.html',
        'https://docs.paloaltonetworks.com/content/techdocs/en_US/pan-os/11-2/pan-os-release-notes.html',
    );
    const PAGES_MAX = 800;          // pages of one version
    /** the issues pages of a release: pan-os-<x>-<y>-<z>[-h<n>]-(known|addressed)-issues and their parent */
    const PAGE_RE = '#/pan-os-(\d+)-(\d+)-(\d+)(?:-h(\d+))?-(known-and-addressed|known|addressed)-issues(?:\.html)?$#';

    /** @var array dir => rows (one request reads the cache once) */
    private static $rowCache = array();

    public function id(): string
    {
        return 'panos-release-notes';
    }

    public function title(): string
    {
        return 'PAN-OS release notes - known and addressed issues';
    }

    public function description(): string
    {
        return 'Known and addressed issues of every PAN-OS release and hotfix from the release notes on docs.paloaltonetworks.com. '
            . 'The versions come from the version switcher of the release notes - a new PAN-OS version appears with its release notes.';
    }

    public function hosts(): array
    {
        return array( self::HOST );
    }

    public function columns(): array
    {
        return array( 'id' => 'Issue', 'release' => 'Release', 'kind' => 'Kind', 'text' => 'Description', 'addressed_in' => 'Addressed in', 'url' => 'Page' );
    }

    public function filters(): array
    {
        return array(
            'q' => array( 'label' => 'Search', 'kind' => 'text' ),
            'release' => array( 'label' => 'Version (e.g. 11.2, 11.2.5, 11.2.5-h2)', 'kind' => 'text' ),
            'kind' => array( 'label' => 'Kind', 'kind' => 'choice', 'choices' => array( 'known', 'addressed' ) ),
            'id' => array( 'label' => 'Issue (e.g. PAN-123456)', 'kind' => 'text' ),
        );
    }

    // ------------------------------------------------------------------ update

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        $full = !empty( $opt['full'] );
        $warnings = array();
        // 1. the versions: the version switcher (and links) of the start pages
        $start = self::START;
        foreach( (array)( $opt['start'] ?? array() ) as $s )
            array_unshift( $start, (string)$s );
        foreach( (array)( $old['versions'] ?? array() ) as $v )
            if( isset( $v['url'] ) )
                $start[] = (string)$v['url'];
        $versions = array();
        $loaded = 0;
        foreach( array_unique( $start ) as $url )
        {
            if( count( $versions ) > 0 && $loaded >= 2 )
                break;
            try
            {
                $html = $fetch( $url );
            }
            catch( Throwable $e )
            {
                $log( 'start page ' . $url . ': ' . $e->getMessage() );
                continue;
            }
            $loaded++;
            foreach( self::versionsOf( $html ) as $k => $v )
                if( !isset( $versions[$k] ) || ( $versions[$k]['label'] === '' && $v['label'] !== '' ) )
                    $versions[$k] = $v;
        }
        if( count( $versions ) === 0 )
            throw new RuntimeException( 'no PAN-OS version found on the release notes pages (' . implode( ', ', array_unique( $start ) ) . ') - the pages may have changed' );
        uksort( $versions, function( $a, $b ) { return PanwData::versionKey( $b ) <=> PanwData::versionKey( $a ); } );
        $log( 'versions: ' . implode( ', ', array_map( function( $v ) { return $v['version'] . ( $v['eol'] ? ' (EoL)' : '' ); }, $versions ) ) );

        // 2. per version: its pages, the issues pages of every release
        $oldVersions = array();
        foreach( (array)( $old['versions'] ?? array() ) as $v )
            $oldVersions[(string)( $v['version'] ?? '' )] = $v;
        $okVersions = 0;
        foreach( $versions as $k => &$v )
        {
            $cached = $this->cachedReleases( $dir, $k );
            if( !$full && $v['eol'] && count( $cached ) > 0 )
            {
                $log( $k . ': EoL, cached (' . count( $cached ) . ' pages) - not downloaded again' );
                $v['releases'] = count( array_unique( array_map( function( $f ) { return preg_replace( '/-(known|addressed)$/', '', $f ); }, $cached ) ) );
                $okVersions++;
                continue;
            }
            try
            {
                $leaves = $this->crawl( $v, $fetch, $log );
            }
            catch( Throwable $e )
            {
                $warnings[] = $k . ': ' . $e->getMessage();
                $log( 'WARNING ' . $k . ': ' . $e->getMessage() );
                continue;
            }
            $okVersions++;
            $releases = array();
            foreach( $leaves as $name => $leaf )
            {
                $releases[$leaf['release']] = TRUE;
                if( !$full && $leaf['kind'] === 'addressed' && in_array( $name, $cached, TRUE ) )
                    continue;
                try
                {
                    $issues = self::issuesOf( $fetch( $leaf['url'] ) );
                }
                catch( Throwable $e )
                {
                    $warnings[] = $leaf['release'] . ' ' . $leaf['kind'] . ': ' . $e->getMessage();
                    $log( 'WARNING ' . $leaf['release'] . ' ' . $leaf['kind'] . ': ' . $e->getMessage() );
                    continue;
                }
                $this->writeData( $dir, $name, array( 'release' => $leaf['release'], 'version' => $k, 'kind' => $leaf['kind'],
                    'url' => $leaf['url'], 'fetched' => time(), 'issues' => $issues ) );
                $log( $leaf['release'] . ' ' . $leaf['kind'] . ': ' . count( $issues ) . ' issues' );
            }
            $v['releases'] = count( $releases );
        }
        unset( $v );
        if( $okVersions === 0 )
            throw new RuntimeException( 'no version could be read: ' . implode( '; ', array_slice( $warnings, 0, 5 ) ) );

        // versions of the cache that are not listed any more: kept, marked
        foreach( $oldVersions as $k => $v )
            if( !isset( $versions[$k] ) && count( $this->cachedReleases( $dir, $k ) ) > 0 )
                $versions[$k] = array( 'listed' => FALSE ) + $v;
        $counts = $this->counts( $dir );
        return array( 'versions' => array_values( $versions ), 'releases' => $counts['releases'], 'issues' => $counts['issues'],
            'warnings' => $warnings );
    }

    /**
     * the versions a release notes page names: its version switcher (data-toc-path-switcher / -version-label) and links
     * to the release notes of a version. version => array( version, label, eol, url )
     */
    public static function versionsOf( string $html ): array
    {
        $out = array();
        $add = function( string $path, string $label ) use ( &$out ) {
            $root = self::versionRoot( $path );
            if( $root === null )
                return;
            $k = $root['version'];
            $label = trim( html_entity_decode( $label, ENT_QUOTES | ENT_HTML5, 'UTF-8' ) );
            if( isset( $out[$k] ) && ( $label === '' || $out[$k]['label'] !== '' ) )
                return;
            $out[$k] = array( 'version' => $k, 'label' => $label, 'eol' => stripos( $label, 'eol' ) !== FALSE || stripos( $label, 'end-of-life' ) !== FALSE,
                'url' => 'https://' . self::HOST . self::PREFIX . $root['path'] . '.html' );
        };
        if( preg_match_all( '#<li\b[^>]*\bdata-toc-path-switcher\s*=\s*"([^"]*)"[^>]*>#i', $html, $m, PREG_SET_ORDER ) )
            foreach( $m as $li )
            {
                $label = preg_match( '#data-toc-version-label\s*=\s*"([^"]*)"#i', $li[0], $l ) ? $l[1] : '';
                $add( $li[1], $label );
            }
        if( preg_match_all( '#href\s*=\s*"([^"]+)"#i', $html, $m ) )
            foreach( $m[1] as $href )
                $add( $href, '' );
        return $out;
    }

    /** the release notes root of a version from an address: array( version 'x.y', path 'pan-os/x-y/pan-os-release-notes' ) */
    public static function versionRoot( string $href ): ?array
    {
        $p = parse_url( html_entity_decode( $href, ENT_QUOTES | ENT_HTML5 ) );
        if( isset( $p['host'] ) && strcasecmp( $p['host'], self::HOST ) !== 0 && strcasecmp( $p['host'], 'origin-' . self::HOST ) !== 0 )
            return null;
        $path = preg_replace( '#\.html$#', '', $p['path'] ?? '' );
        if( strpos( $path, self::PREFIX ) === 0 )
            $path = substr( $path, strlen( self::PREFIX ) );
        $path = ltrim( $path, '/' );
        if( preg_match( '#^pan-os/(\d{1,2})-(\d{1,2})/pan-os-release-notes$#', $path, $m ) || preg_match( '#^ngfw/release-notes/(\d{1,2})-(\d{1,2})$#', $path, $m ) )
            return array( 'version' => (int)$m[1] . '.' . (int)$m[2], 'path' => $path );
        return null;
    }

    /**
     * the issues pages of a version: from its release notes root, every page of a maintenance release (known and
     * addressed issues) and from these the known / addressed issues pages. name => array( release, kind, url )
     */
    private function crawl( array $v, callable $fetch, callable $log ): array
    {
        $root = self::versionRoot( $v['url'] );
        $base = self::PREFIX . $root['path'];
        list( $x, $y ) = explode( '.', $v['version'] );
        $queue = array( $v['url'] );
        $seen = array( $v['url'] => TRUE );
        $leaves = array();
        $pages = 0;
        while( count( $queue ) > 0 )
        {
            $url = array_shift( $queue );
            if( ++$pages > self::PAGES_MAX )
                throw new RuntimeException( 'more than ' . self::PAGES_MAX . ' pages' );
            try
            {
                $html = $fetch( $url );
            }
            catch( Throwable $e )
            {
                // the root of the version: this version is not read; a page of a maintenance release: the others are
                if( $url === $v['url'] )
                    throw $e;
                $log( 'WARNING ' . $url . ': ' . $e->getMessage() );
                continue;
            }
            if( !preg_match_all( '#href\s*=\s*"([^"]+)"#i', $html, $m ) )
                continue;
            foreach( $m[1] as $href )
            {
                $u = parse_url( html_entity_decode( $href, ENT_QUOTES | ENT_HTML5 ) );
                if( isset( $u['host'] ) && strcasecmp( $u['host'], self::HOST ) !== 0 )
                    continue;
                $path = $u['path'] ?? '';
                if( $path === '' || isset( $u['scheme'] ) && strcasecmp( $u['scheme'], 'https' ) !== 0 )
                    continue;
                // relative to the page
                if( $path[0] !== '/' )
                    $path = dirname( (string)parse_url( $url, PHP_URL_PATH ) ) . '/' . $path;
                if( strpos( $path, self::PREFIX ) !== 0 )
                    $path = rtrim( self::PREFIX, '/' ) . $path;
                if( strpos( $path, $base . '/' ) !== 0 || !preg_match( self::PAGE_RE, $path, $p ) || $p[1] !== $x || $p[2] !== $y )
                    continue;
                $page = 'https://' . self::HOST . preg_replace( '#(\.html)?$#', '.html', $path, 1 );
                $release = $p[1] . '.' . $p[2] . '.' . $p[3] . ( isset( $p[4] ) && $p[4] !== '' ? '-h' . $p[4] : '' );
                if( $p[5] === 'known-and-addressed' )
                {
                    if( !isset( $seen[$page] ) )
                    {
                        $seen[$page] = TRUE;
                        $queue[] = $page;
                    }
                    continue;
                }
                $leaves[$release . '-' . $p[5]] = array( 'release' => $release, 'kind' => $p[5], 'url' => $page );
            }
        }
        if( count( $leaves ) === 0 )
            throw new RuntimeException( 'no known / addressed issues page linked from ' . $v['url'] );
        uksort( $leaves, function( $a, $b ) { return PanwData::versionKey( $b ) <=> PanwData::versionKey( $a ) ?: strcmp( $a, $b ); } );
        return $leaves;
    }

    /** the issues of a known / addressed issues page: every table row whose first cell starts with an issue ID */
    public static function issuesOf( string $html ): array
    {
        $out = array();
        if( !preg_match_all( '#<tr\b[^>]*>(.*?)</tr>#is', $html, $rows ) )
            return $out;
        foreach( $rows[1] as $row )
        {
            if( !preg_match_all( '#<td\b[^>]*>(.*?)</td>#is', $row, $cells ) || count( $cells[1] ) === 0 )
                continue;
            $first = PanwData::text( $cells[1][0] );
            if( !preg_match( '/^([A-Z][A-Z0-9]{0,15}-\d{2,9})\b\s*(.*)$/s', $first, $id ) )
                continue;
            $text = trim( $id[2] );
            foreach( array_slice( $cells[1], 1 ) as $c )
                $text = trim( $text . ' ' . PanwData::text( $c ) );
            $out[] = array( 'id' => $id[1], 'text' => $text );
        }
        return $out;
    }

    /** names of data files (<release>-<kind>) of version x.y in the cache */
    private function cachedReleases( string $dir, string $version ): array
    {
        $out = array();
        foreach( PanwData::files( $dir . '/data' ) as $f )
            if( preg_match( '/^(\d+\.\d+)\.\d+(?:-h\d+)?-(known|addressed)\.json$/', $f, $m ) && $m[1] === $version )
                $out[] = substr( $f, 0, -5 );
        return $out;
    }

    private function counts( string $dir ): array
    {
        $releases = array();
        $issues = 0;
        foreach( PanwData::files( $dir . '/data' ) as $f )
            if( preg_match( '/^(.+)-(known|addressed)\.json$/', $f, $m ) )
            {
                $releases[$m[1]] = TRUE;
                $j = $this->readData( $dir, substr( $f, 0, -5 ) );
                $issues += count( $j['issues'] ?? array() );
            }
        return array( 'releases' => count( $releases ), 'issues' => $issues );
    }

    // ------------------------------------------------------------------ rows

    public function allRows( string $dir ): array
    {
        $key = $dir . '|' . ( is_file( $dir . '/meta.json' ) ? md5_file( $dir . '/meta.json' ) : '' );
        if( isset( self::$rowCache[$key] ) )
            return self::$rowCache[$key];
        $files = array();
        foreach( PanwData::files( $dir . '/data' ) as $f )
            if( preg_match( '/^(.+)-(known|addressed)\.json$/', $f ) )
            {
                $j = $this->readData( $dir, substr( $f, 0, -5 ) );
                if( is_array( $j ) && isset( $j['release'], $j['kind'] ) )
                    $files[] = $j;
            }
        // where an issue is addressed
        $addressed = array();
        foreach( $files as $j )
            if( $j['kind'] === 'addressed' )
                foreach( (array)( $j['issues'] ?? array() ) as $i )
                    $addressed[(string)( $i['id'] ?? '' )][] = (string)$j['release'];
        foreach( $addressed as &$list )
            usort( $list, function( $a, $b ) { return PanwData::versionKey( $a ) <=> PanwData::versionKey( $b ); } );
        unset( $list );
        usort( $files, function( $a, $b ) {
            return PanwData::versionKey( (string)$b['release'] ) <=> PanwData::versionKey( (string)$a['release'] ) ?: strcmp( (string)$b['kind'], (string)$a['kind'] );
        } );
        $rows = array();
        foreach( $files as $j )
            foreach( (array)( $j['issues'] ?? array() ) as $i )
            {
                $id = (string)( $i['id'] ?? '' );
                $rows[] = array( 'id' => $id, 'release' => (string)$j['release'], 'kind' => (string)$j['kind'], 'text' => (string)( $i['text'] ?? '' ),
                    'addressed_in' => $j['kind'] === 'known' ? implode( ', ', $addressed[$id] ?? array() ) : '', 'url' => (string)( $j['url'] ?? '' ) );
            }
        self::$rowCache = array( $key => $rows );
        return $rows;
    }
}
