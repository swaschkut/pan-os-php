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

require_once __DIR__ . '/PanwDataPanosReleaseNotes.php';

/**
 * PANW data source: per PAN-OS version (x.y) its new features and its changes to default behavior.
 *
 *  - versions: the version switcher of the release notes (PanwDataPanosReleaseNotes::versionsOf)
 *  - changed defaults: the release notes page "Changes to Default Behavior in PAN-OS x.y" - a table Feature | Change;
 *    the release a row applies to is in the feature cell ("(PAN-OS 11.2 and later releases)")
 *  - new features: docs.paloaltonetworks.com/ngfw/new-features/by-version/panos/<x-y> - per feature a heading, "Release
 *    Date: … | Last Updated: …" and its text (versions before this site: not covered)
 *
 * Cached: data/<x.y>.json. An EoL version that is cached is not read again (full: again).
 */
class PanwDataPanosFeatures extends PanwDataSource
{
    const HOST = 'docs.paloaltonetworks.com';
    const FEATURES = 'https://docs.paloaltonetworks.com/ngfw/new-features/by-version/panos/';

    /** @var array dir => rows */
    private static $rowCache = array();

    public function id(): string
    {
        return 'panos-features';
    }

    public function title(): string
    {
        return 'PAN-OS new features and changes to default behavior';
    }

    public function group(): string
    {
        return 'PAN-OS release notes';
    }

    public function label(): string
    {
        return 'New features & changed defaults';
    }

    public function description(): string
    {
        return 'Per PAN-OS version its new features (docs.paloaltonetworks.com, New Features by version) and its changes to default behavior '
            . '(release notes) - the release a change applies to as the page names it. Read before an upgrade.';
    }

    public function hosts(): array
    {
        return array( self::HOST );
    }

    public function columns(): array
    {
        // "panos", not "version": version= is an argument of pan-os-php itself
        return array( 'panos' => 'Version', 'kind' => 'Kind', 'feature' => 'Feature', 'applies' => 'Applies to', 'date' => 'Released / updated',
            'text' => 'Description', 'url' => 'Page' );
    }

    public function filters(): array
    {
        return array(
            'q' => array( 'label' => 'Search', 'kind' => 'text' ),
            'panos' => array( 'label' => 'Version', 'kind' => 'choice', 'choices' => array(), 'list' => TRUE ),
            'kind' => array( 'label' => 'Kind', 'kind' => 'choice', 'choices' => array( 'new feature', 'changed default' ) ),
        );
    }

    public function choices( string $dir ): array
    {
        $n = array();
        foreach( $this->allRows( $dir ) as $r )
            $n[$r['panos']] = ( $n[$r['panos']] ?? 0 ) + 1;
        uksort( $n, function( $a, $b ) { return PanwData::versionKey( $b ) <=> PanwData::versionKey( $a ); } );
        $out = array();
        foreach( $n as $v => $c )
            $out[] = array( 'value' => $v, 'label' => 'PAN-OS ' . $v . ' (' . $c . ')', 'group' => 'Versions' );
        return array( 'panos' => $out );
    }

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        $full = !empty( $opt['full'] );
        $warnings = array();
        $versions = array();
        $start = array_merge( (array)( $opt['start'] ?? array() ), PanwDataPanosReleaseNotes::START );
        foreach( array_unique( $start ) as $url )
        {
            try
            {
                foreach( PanwDataPanosReleaseNotes::versionsOf( $fetch( $url ) ) as $k => $v )
                    if( !isset( $versions[$k] ) || ( $versions[$k]['label'] === '' && $v['label'] !== '' ) )
                        $versions[$k] = $v;
            }
            catch( Throwable $e )
            {
                $log( 'start page ' . $url . ': ' . $e->getMessage() );
            }
            if( count( $versions ) )
                break;
        }
        if( count( $versions ) === 0 )
            throw new RuntimeException( 'no PAN-OS version found on the release notes pages - the pages may have changed' );
        uksort( $versions, function( $a, $b ) { return PanwData::versionKey( $b ) <=> PanwData::versionKey( $a ); } );
        $out = array();
        foreach( $versions as $k => $v )
        {
            $file = $dir . '/data/' . $k . '.json';
            if( !$full && $v['eol'] && is_file( $file ) )
            {
                $out[] = array( 'version' => $k, 'eol' => TRUE, 'kept' => TRUE );
                continue;
            }
            $this->pause( $opt );
            $defaults = array();
            $features = array();
            $dUrl = '';
            $fUrl = '';
            try
            {
                list( $dUrl, $defaults ) = $this->defaults( $v, $fetch, $opt );
            }
            catch( RuntimeException $e )
            {
                $warnings[] = 'PAN-OS ' . $k . ' changes to default behavior: ' . $e->getMessage();
            }
            try
            {
                $this->pause( $opt );
                $fUrl = self::FEATURES . str_replace( '.', '-', $k );
                $features = self::featuresOf( $fetch( $fUrl ) );
            }
            catch( PanwDataNotFound $e )
            {
                // older versions are not on the New Features site
                $fUrl = '';
            }
            catch( RuntimeException $e )
            {
                $warnings[] = 'PAN-OS ' . $k . ' new features: ' . $e->getMessage();
                $fUrl = '';
            }
            if( !count( $defaults ) && !count( $features ) )
            {
                // nothing now: what the cache has stays
                if( is_file( $file ) )
                    $out[] = array( 'version' => $k, 'eol' => $v['eol'], 'kept' => TRUE );
                continue;
            }
            $this->writeData( $dir, $k, array( 'version' => $k, 'eol' => $v['eol'], 'defaults' => array( 'url' => $dUrl, 'rows' => $defaults ),
                'features' => array( 'url' => $fUrl, 'rows' => $features ) ) );
            $log( 'PAN-OS ' . $k . ': ' . count( $features ) . ' new features, ' . count( $defaults ) . ' changed defaults' );
            $out[] = array( 'version' => $k, 'eol' => $v['eol'], 'features' => count( $features ), 'defaults' => count( $defaults ) );
        }
        if( !count( $out ) )
            throw new RuntimeException( 'no new features / changes to default behavior found for any version' );
        return array( 'versions' => $out, 'rows' => count( $this->allRowsOf( $dir ) ), 'warnings' => $warnings );
    }

    private function pause( array $opt ): void
    {
        if( !empty( $opt['delay_ms'] ) )
            usleep( 1000 * (int)$opt['delay_ms'] );
    }

    /** the page "Changes to Default Behavior in PAN-OS x.y" of a version (its address, else from the parent page) */
    private function defaults( array $v, callable $fetch, array $opt ): array
    {
        $root = (string)preg_replace( '#\.html$#', '', $v['url'] );
        $slug = 'changes-to-default-behavior-in-pan-os-' . str_replace( '.', '-', $v['version'] );
        $url = $root . '/changes-to-default-behavior/' . $slug . '.html';
        try
        {
            return array( $url, self::defaultsOf( $fetch( $url ) ) );
        }
        catch( PanwDataNotFound $e )
        {
        }
        $this->pause( $opt );
        $parent = $fetch( $root . '/changes-to-default-behavior.html' );
        $x = PanwData::dom( $parent );
        foreach( PanwData::nodeLinks( $x, $x->document, 'https://' . self::HOST ) as $l )
            if( preg_match( '#/' . preg_quote( $slug, '#' ) . '(\.html)?$#', (string)parse_url( $l['url'], PHP_URL_PATH ) ) )
            {
                $this->pause( $opt );
                return array( $l['url'], self::defaultsOf( $fetch( $l['url'] ) ) );
            }
        // the parent page itself may hold the table
        return array( $root . '/changes-to-default-behavior.html', self::defaultsOf( $parent ) );
    }

    /** the text of a node with its blocks (paragraphs, list items, breaks) as lines */
    public static function blockText( DOMNode $n ): string
    {
        $html = (string)$n->ownerDocument->saveHTML( $n );
        $html = (string)preg_replace( '#<li\b[^>]*>#i', "\x01- ", $html );
        $html = (string)preg_replace( '#<(br|/p|/div|/li|/h\d|/tr)\b[^>]*>#i', "\x01", $html );
        $lines = array();
        foreach( explode( "\x01", $html ) as $p )
        {
            $t = trim( str_replace( "\xc2\xa0", ' ', PanwData::text( $p ) ) );
            if( $t !== '' && $t !== '-' )
                $lines[] = $t;
        }
        return implode( "\n", $lines );
    }

    /**
     * the rows of the table Feature | Change: list of array( feature, applies, text ). The release a row applies to: a
     * part of the feature cell in brackets that names PAN-OS ("(PAN-OS 11.2.3 and later releases)").
     */
    public static function defaultsOf( string $html ): array
    {
        $x = PanwData::dom( $html );
        $out = array();
        foreach( $x->query( '//tr' ) as $tr )
        {
            $c = array();
            foreach( $x->query( './td|./div/td', $tr ) as $cell )
                $c[] = $cell;
            if( count( $c ) < 2 )
                continue;
            $feature = self::blockText( $c[0] );
            $text = self::blockText( $c[1] );
            if( $feature === '' || $text === '' )
                continue;
            $applies = array();
            $name = array();
            foreach( explode( "\n", $feature ) as $line )
            {
                if( preg_match_all( '/\(([^()]*\b(?:PAN-OS|Panorama|releases?|later|versions?)\b[^()]*)\)/i', $line, $m ) )
                {
                    $applies = array_merge( $applies, $m[1] );
                    $line = trim( (string)preg_replace( '/\([^()]*\b(?:PAN-OS|Panorama|releases?|later|versions?)\b[^()]*\)/i', '', $line ) );
                }
                elseif( preg_match( '/^(PAN-OS|Panorama)\s+\d+\.\d+.*\b(later|earlier|releases?|versions?|only)\b/i', $line ) )
                {
                    $applies[] = $line;
                    $line = '';
                }
                if( $line !== '' )
                    $name[] = $line;
            }
            $out[] = array( 'feature' => implode( ' ', $name ) ?: $feature, 'applies' => implode( "\n", array_unique( $applies ) ), 'text' => $text );
        }
        return $out;
    }

    /**
     * the features of a New Features page: per heading (h2) "Release Date: … | Last Updated: …", the text, the first link
     * of the text. @return list of array( feature, date, text, url )
     */
    public static function featuresOf( string $html ): array
    {
        $x = PanwData::dom( $html );
        $out = array();
        $cls = function( string $c ) { return 'contains(concat(" ", normalize-space(@class), " "), " ' . $c . ' ")'; };
        // the cards of the page (server side: div.coveo-results-card with the title, the dates and the text)
        foreach( $x->query( '//div[' . $cls( 'coveo-results-card' ) . ']' ) as $card )
        {
            $h = $x->query( './/h2', $card )->item( 0 );
            $name = $h !== null ? PanwData::nodeText( $h ) : '';
            if( $name === '' )
                continue;
            $rel = $x->query( './/*[' . $cls( 'coveo-results-release-date' ) . ']', $card )->item( 0 );
            $upd = $x->query( './/*[' . $cls( 'coveo-results-last-update' ) . ']', $card )->item( 0 );
            $r = $rel !== null ? trim( (string)preg_replace( '/^Release Date:\s*/i', '', PanwData::nodeText( $rel ) ) ) : '';
            $u = $upd !== null ? trim( (string)preg_replace( '/^Last Updated:\s*/i', '', PanwData::nodeText( $upd ) ) ) : '';
            $content = $x->query( './/*[' . $cls( 'coveo-results-content' ) . ']', $card )->item( 0 );
            $url = '';
            if( $content !== null )
                foreach( PanwData::nodeLinks( $x, $content, 'https://' . self::HOST ) as $l )
                    if( $url === '' && strpos( $l['url'], 'https://' . self::HOST . '/' ) === 0 && strpos( $l['url'], '/new-features/' ) === FALSE && strpos( $l['url'], '?' ) === FALSE )
                        $url = $l['url'];
            $out[] = array( 'feature' => $name, 'date' => $r . ( $u !== '' && $u !== $r ? ' / ' . $u : '' ), 'text' => $content !== null ? self::blockText( $content ) : '', 'url' => $url );
        }
        if( count( $out ) )
            return $out;
        // otherwise: a heading (h2) and what follows it
        foreach( $x->query( '//h2' ) as $h )
        {
            $name = PanwData::nodeText( $h );
            if( $name === '' || preg_match( '/^(table of contents|related|filter|on this page)/i', $name ) )
                continue;
            $date = '';
            $lines = array();
            $url = '';
            for( $n = $h->nextSibling; $n !== null; $n = $n->nextSibling )
            {
                if( !( $n instanceof DOMElement ) )
                    continue;
                if( preg_match( '/^h[12]$/', $n->nodeName ) || $x->query( './/h2', $n )->length > 0 )
                    break;
                $t = self::blockText( $n );
                if( $t === '' )
                    continue;
                if( $date === '' && preg_match( '/Release Date:\s*([^|\n]+?)\s*\|\s*Last Updated:\s*([^\n]+)/i', $t, $m ) )
                {
                    $date = trim( $m[1] ) . ( trim( $m[2] ) !== trim( $m[1] ) ? ' / ' . trim( $m[2] ) : '' );
                    $t = trim( str_replace( $m[0], '', $t ) );
                    if( $t === '' )
                        continue;
                }
                if( $url === '' )
                    foreach( PanwData::nodeLinks( $x, $n, 'https://' . self::HOST ) as $l )
                        // a link into the documentation (not the filter tags of the page)
                        if( $url === '' && strpos( $l['url'], 'https://' . self::HOST . '/' ) === 0 && strpos( $l['url'], '/new-features/' ) === FALSE && strpos( $l['url'], '?' ) === FALSE )
                            $url = $l['url'];
                $lines[] = $t;
            }
            if( $date === '' && !count( $lines ) )
                continue;
            $out[] = array( 'feature' => $name, 'date' => $date, 'text' => implode( "\n", $lines ), 'url' => $url );
        }
        return $out;
    }

    private function allRowsOf( string $dir ): array
    {
        $rows = array();
        $files = array();
        foreach( PanwData::files( $dir . '/data' ) as $f )
            if( preg_match( '/^(\d+\.\d+)\.json$/', $f, $m ) )
                $files[$m[1]] = $f;
        uksort( $files, function( $a, $b ) { return PanwData::versionKey( $b ) <=> PanwData::versionKey( $a ); } );
        foreach( $files as $v => $f )
        {
            $j = json_decode( (string)file_get_contents( $dir . '/data/' . $f ), TRUE );
            if( !is_array( $j ) )
                continue;
            foreach( (array)( $j['defaults']['rows'] ?? array() ) as $r )
                if( is_array( $r ) )
                    $rows[] = array( 'panos' => (string)$v, 'kind' => 'changed default', 'feature' => (string)( $r['feature'] ?? '' ), 'applies' => (string)( $r['applies'] ?? '' ),
                        'date' => '', 'text' => (string)( $r['text'] ?? '' ), 'url' => self::https( (string)( $j['defaults']['url'] ?? '' ) ) );
            foreach( (array)( $j['features']['rows'] ?? array() ) as $r )
                if( is_array( $r ) )
                    $rows[] = array( 'panos' => (string)$v, 'kind' => 'new feature', 'feature' => (string)( $r['feature'] ?? '' ), 'applies' => '',
                        'date' => (string)( $r['date'] ?? '' ), 'text' => (string)( $r['text'] ?? '' ),
                        'url' => self::https( (string)( $r['url'] ?? '' ) ) ?: self::https( (string)( $j['features']['url'] ?? '' ) ) );
        }
        return $rows;
    }

    private static function https( string $u ): string
    {
        return preg_match( '#^https://[A-Za-z0-9.-]+(/|$)#', $u ) ? $u : '';
    }

    public function allRows( string $dir ): array
    {
        $key = $dir . '|' . ( is_file( $dir . '/meta.json' ) ? md5_file( $dir . '/meta.json' ) : '' );
        if( !isset( self::$rowCache[$key] ) )
            self::$rowCache = array( $key => $this->allRowsOf( $dir ) );
        return self::$rowCache[$key];
    }
}
