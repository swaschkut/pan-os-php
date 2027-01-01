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
 * IKE / IPsec crypto profiles of Strata Cloud Manager: who owns them.
 *
 * In the answer for a folder the API names the owner of an inherited object in the field "folder" (addresses, services,
 * rules, …) - for the crypto profiles it names the folder that was asked, and the answer for a firewall has no such field.
 * One profile of 'All' looks like a profile of every folder and every firewall. The id is the same everywhere: a profile a
 * folder above (or a snippet) holds with the same id and the same content is inherited, its owner is the topmost folder.
 * The same id with another content is kept (nothing is lost). One implementation: export (type=scm-export), import
 * (in=scm-api://, in=scm-export://, type=scm-export-xml), compare / sync / change of exports - also of older exports,
 * whose files hold the copies.
 */
class SCMInheritedProfiles
{
    const TYPES = array( 'ike-crypto-profiles', 'ipsec-crypto-profiles' );

    /** id and content of an entry without its place; null: no id, nothing can be said */
    public static function signature( $object ): ?string
    {
        if( !is_array( $object ) || !isset( $object['id'] ) || !is_scalar( $object['id'] ) || (string)$object['id'] === '' )
            return null;
        $id = (string)$object['id'];
        foreach( array( 'id', 'folder', 'snippet', 'device', 'overridden' ) as $k )
            unset( $object[$k] );
        $sort = function( $v ) use ( &$sort ) {
            if( !is_array( $v ) )
                return $v;
            if( !array_is_list( $v ) )
                ksort( $v );
            return array_map( $sort, $v );
        };
        return $id . ' ' . json_encode( $sort( $object ) );
    }

    /**
     * @param array $held    container ("folder:<name>", "snippet:<name>"; a firewall is a folder) => its entries
     * @param callable $above folder name => names of the folders above it
     * @return array container => signature => TRUE: the entries it only inherits
     */
    public static function inherited( array $held, callable $above ): array
    {
        $at = array();
        foreach( $held as $c => $objects )
            foreach( $objects as $o )
                if( ( $s = self::signature( $o ) ) !== null )
                    $at[$s][$c] = TRUE;
        $out = array();
        $chains = array();
        foreach( $at as $s => $containers )
        {
            if( count( $containers ) < 2 )
                continue;
            $snippet = count( preg_grep( '/^snippet:/', array_keys( $containers ) ) ) > 0;
            foreach( $containers as $c => $x )
            {
                if( strpos( $c, 'folder:' ) !== 0 )
                    continue;
                $is = $snippet;
                if( !$is )
                {
                    $chains[$c] = $chains[$c] ?? $above( substr( $c, 7 ) );
                    foreach( $chains[$c] as $name )
                        $is = $is || isset( $containers['folder:' . $name] );
                }
                if( $is )
                    $out[$c][$s] = TRUE;
            }
        }
        return $out;
    }

    /** the entries of a container without the ones it only inherits */
    public static function own( array $objects, array $inherited ): array
    {
        if( !count( $inherited ) )
            return $objects;
        return array_values( array_filter( $objects, function( $o ) use ( $inherited ) {
            $s = self::signature( $o );
            return $s === null || !isset( $inherited[$s] );
        } ) );
    }

    /** @var array export folder => type => container => signature => TRUE */
    private static $exports = array();

    /** the files of an export changed: read again */
    public static function forget(): void
    {
        self::$exports = array();
    }

    /**
     * the entries of a file of an export (config/folders|devices/<container>/NN_<type>.json) without the inherited copies
     * an older export holds; every other file: as it is
     * @param string $file path below the export folder
     */
    public static function ofExport( string $dir, string $file, $data )
    {
        if( !is_array( $data ) || !count( $data ) || !preg_match( '#^config/(?:folders|devices)/([^/]+)/\d+_(.+)\.json$#', $file, $m ) || !in_array( $m[2], self::TYPES, TRUE ) )
            return $data;
        $dir = rtrim( $dir, "/\\" );
        if( !isset( self::$exports[$dir][$m[2]] ) )
            self::$exports[$dir][$m[2]] = self::readExport( $dir, $m[2] );
        return self::own( $data, self::$exports[$dir][$m[2]][$m[1]] ?? array() );
    }

    private static function readExport( string $dir, string $type ): array
    {
        $json = function( $f ) {
            $j = is_file( $f ) ? json_decode( (string)file_get_contents( $f ), TRUE ) : null;
            return is_array( $j ) ? $j : array();
        };
        $parent = array();
        $folders = $json( $dir . '/config/01_folders.json' )['data'] ?? null;
        foreach( is_array( $folders ) ? $folders : array() as $f )
            if( is_array( $f ) && is_string( $f['name'] ?? null ) && is_string( $f['parent'] ?? null ) )
                $parent[$f['name']] = $f['parent'];
        $above = function( $name ) use ( $parent ) {
            $out = array();
            while( ( $name = $parent[$name] ?? '' ) !== '' && !isset( $out[$name] ) )
                $out[$name] = $name;
            return array_values( $out );
        };
        $held = array();
        $dirOf = array();
        foreach( array( 'folders' => 'folder:', 'devices' => 'folder:', 'snippets' => 'snippet:' ) as $sub => $kind )
            foreach( glob( $dir . '/config/' . $sub . '/*/[0-9]*_' . $type . '.json' ) ?: array() as $f )
            {
                $j = $json( $f );
                $slug = basename( dirname( $f ) );
                $name = $kind . ( is_string( $j['container'] ?? null ) ? $j['container'] : $slug );
                $held[$name] = array_merge( $held[$name] ?? array(), is_array( $j['data'] ?? null ) ? $j['data'] : array() );
                $dirOf[$name] = $slug;
            }
        $out = array();
        foreach( self::inherited( $held, $above ) as $c => $s )
            $out[$dirOf[$c]] = $s;
        return $out;
    }
}
