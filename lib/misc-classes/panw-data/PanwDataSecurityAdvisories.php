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
 * PANW data source: the security advisories of Palo Alto Networks (security.paloaltonetworks.com/json - the stable JSON
 * list, no login). One file: data/advisories.json (the list as it was downloaded). The list names per advisory every
 * affected version (affected_list, e.g. "PAN-OS 11.2.5-h2"): the filter "affects" is an exact check of one version.
 */
class PanwDataSecurityAdvisories extends PanwDataSource
{
    const HOST = 'security.paloaltonetworks.com';
    const URL = 'https://security.paloaltonetworks.com/json';
    const SEVERITIES = array( 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL', 'NONE' );

    /** @var array dir => rows */
    private static $rowCache = array();

    public function id(): string
    {
        return 'security-advisories';
    }

    public function title(): string
    {
        return 'Security advisories';
    }

    public function description(): string
    {
        return 'The security advisories of Palo Alto Networks (security.paloaltonetworks.com) of every product: severity, score, '
            . 'affected and fixed versions. "Affects" checks one version exactly, e.g. PAN-OS 11.2.5-h2.';
    }

    public function hosts(): array
    {
        return array( self::HOST );
    }

    public function columns(): array
    {
        return array( 'id' => 'Advisory', 'severity' => 'Severity', 'score' => 'Score', 'title' => 'Title', 'product' => 'Product',
            'affected' => 'Affected', 'fixed' => 'Fixed', 'updated' => 'Updated', 'url' => 'Page' );
    }

    public function filters(): array
    {
        return array(
            'q' => array( 'label' => 'Search', 'kind' => 'text' ),
            'affects' => array( 'label' => 'Affects version (e.g. PAN-OS 11.2.5-h2)', 'kind' => 'text' ),
            // the page offers the products of the data as a list (choices())
            'product' => array( 'label' => 'Product (e.g. PAN-OS, GlobalProtect App)', 'kind' => 'text', 'list' => TRUE ),
            'severity' => array( 'label' => 'Severity', 'kind' => 'choice', 'choices' => self::SEVERITIES ),
            'id' => array( 'label' => 'Advisory (CVE-… / PAN-SA-…)', 'kind' => 'text' ),
        );
    }

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        $raw = $fetch( (string)( $opt['start'][0] ?? self::URL ) );
        $list = json_decode( $raw, TRUE );
        if( !is_array( $list ) || !array_is_list( $list ) )
            throw new RuntimeException( self::URL . ': not the JSON list expected (the page may have changed)' );
        $out = array();
        foreach( $list as $a )
            if( is_array( $a ) && isset( $a['ID'] ) && is_string( $a['ID'] ) && preg_match( '/^[A-Za-z0-9-]{3,40}$/', $a['ID'] ) )
                $out[] = $a;
        if( count( $out ) === 0 )
            throw new RuntimeException( self::URL . ': no advisory in the list' );
        $this->writeData( $dir, 'advisories', array( 'url' => self::URL, 'fetched' => time(), 'advisories' => $out ) );
        $log( count( $out ) . ' advisories' );
        $products = array();
        foreach( $out as $a )
            foreach( (array)( $a['product'] ?? array() ) as $p )
                if( is_string( $p ) )
                    $products[$p] = TRUE;
        ksort( $products );
        return array( 'rows' => count( $out ), 'products' => array_keys( $products ), 'warnings' => array() );
    }

    /** the products of the data for the filter 'product' (with the number of advisories), by name */
    public function choices( string $dir ): array
    {
        $n = array();
        foreach( $this->allRows( $dir ) as $r )
            foreach( array_map( 'trim', explode( ',', $r['product'] ) ) as $p )
                if( $p !== '' )
                    $n[$p] = ( $n[$p] ?? 0 ) + 1;
        uksort( $n, 'strnatcasecmp' );
        $out = array();
        foreach( $n as $p => $c )
            $out[] = array( 'value' => $p, 'label' => $p . ' (' . $c . ')', 'group' => 'Products' );
        return array( 'product' => $out );
    }

    public function allRows( string $dir ): array
    {
        $key = $dir . '|' . ( is_file( $dir . '/meta.json' ) ? md5_file( $dir . '/meta.json' ) : '' );
        if( isset( self::$rowCache[$key] ) )
            return self::$rowCache[$key];
        $j = $this->readData( $dir, 'advisories' );
        $rows = array();
        foreach( (array)( $j['advisories'] ?? array() ) as $a )
        {
            if( !is_array( $a ) || !isset( $a['ID'] ) )
                continue;
            $versions = array_values( (array)( $a['version'] ?? array() ) );
            $pair = function( array $list ) use ( $versions ) {
                $o = array();
                foreach( array_values( $list ) as $i => $v )
                    if( is_string( $v ) && $v !== '' )
                        $o[] = ( isset( $versions[$i] ) && is_string( $versions[$i] ) ? $versions[$i] . ': ' : '' ) . $v;
                // one line per version (PAN-OS 12.2: …, PAN-OS 12.1: …) - the page shows them one below the other
                return implode( "\n", $o );
            };
            $id = (string)$a['ID'];
            $rows[] = array( 'id' => $id,
                'severity' => strtoupper( (string)( $a['severity'] ?? $a['baseSeverity'] ?? '' ) ),
                'score' => isset( $a['baseScore'] ) && is_numeric( $a['baseScore'] ) ? (string)$a['baseScore'] : '',
                'title' => (string)( $a['title'] ?? '' ),
                'product' => implode( ', ', array_filter( (array)( $a['product'] ?? array() ), 'is_string' ) ),
                'affected' => $pair( (array)( $a['affected'] ?? array() ) ),
                'fixed' => $pair( (array)( $a['fixed'] ?? array() ) ),
                'updated' => substr( (string)( $a['updated'] ?? $a['date'] ?? '' ), 0, 10 ),
                'url' => 'https://' . self::HOST . '/' . rawurlencode( $id ),
                // for the filter "affects" (not a column)
                'affected_list' => array_values( array_filter( (array)( $a['affected_list'] ?? array() ), 'is_string' ) ) );
        }
        usort( $rows, function( $a, $b ) { return strcmp( $b['updated'], $a['updated'] ) ?: strcmp( $b['id'], $a['id'] ); } );
        self::$rowCache = array( $key => $rows );
        return $rows;
    }

    public function rows( string $dir, array $filter, int $offset, int $limit ): array
    {
        $res = parent::rows( $dir, $filter, $offset, $limit );
        foreach( $res['rows'] as &$r )
            unset( $r['affected_list'] );
        return $res;
    }

    public function match( array $row, array $filter ): bool
    {
        $affects = trim( (string)( $filter['affects'] ?? '' ) );
        $product = trim( (string)( $filter['product'] ?? '' ) );
        unset( $filter['affects'], $filter['product'] );
        $search = $row;
        unset( $search['affected_list'] );
        if( !parent::match( $search, $filter ) )
            return FALSE;
        if( $product !== '' && !in_array( mb_strtolower( $product ), array_map( 'mb_strtolower', array_map( 'trim', explode( ',', $row['product'] ) ) ), TRUE ) )
            return FALSE;
        if( $affects !== '' )
        {
            // "PAN-OS 11.2.5-h2" exactly; "11.2.5-h2" without a product: that version of any product
            $a = mb_strtolower( $affects );
            foreach( $row['affected_list'] as $v )
            {
                $v = mb_strtolower( $v );
                if( $v === $a || ( strpos( $a, ' ' ) === FALSE && substr( $v, -strlen( $a ) - 1 ) === ' ' . $a ) )
                    return TRUE;
            }
            return FALSE;
        }
        return TRUE;
    }
}
