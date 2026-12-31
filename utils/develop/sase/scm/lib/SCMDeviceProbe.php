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
 * The firewalls the folder list of a tenant holds and the device list ( GET /config/setup/v1/devices ) leaves out: which
 * other query gives them, with their software version. Read-only; used by scm_device_probe.php.
 */
class SCMDeviceProbe
{
    /** the queries of one firewall: label => URL; {id} the id of its folder, {name} its serial number */
    const QUERIES = array(
        'device by id' => '/config/setup/v1/devices/{id}',
        'device by name' => '/config/setup/v1/devices?name={name}',
        'folder by id' => '/config/setup/v1/folders/{id}',
    );

    /** @var object PanSCMAPIConnector (or an object with sendSCMAPIRequest(), getSCMResourceAll() and $url_api) */
    private $connector;

    public function __construct( $connector )
    {
        $this->connector = $connector;
    }

    /** the entry of the firewall $name in an answer: the object itself, or in a list; null: not in it */
    public static function entryOf( $json, string $name ): ?array
    {
        if( !is_array( $json ) )
            return null;
        $list = isset( $json['data'] ) && is_array( $json['data'] ) ? $json['data'] : $json;
        foreach( array_is_list( $list ) ? $list : array( $list ) as $e )
            if( is_array( $e ) && in_array( $name, array( $e['name'] ?? null, $e['serial_number'] ?? null ), TRUE ) )
                return $e;
        return null;
    }

    /**
     * @param int $max firewalls left out that are asked for one by one
     * @return array 'folders' / 'devices' => number of firewalls in the two lists, 'unpaged' => array( HTTP code, number of
     *               firewalls ) of the device list with pagination=false, 'missing' => number left out, 'rows' => per firewall
     *               asked for: 'listed' => in the device list ( one of these, to compare ), 'serial', 'model', 'same_id' => the id
     *               of the folder is the one of the device list ( null: not in it ), 'answers' => query => array( 'http' =>,
     *               'found' =>, 'model' =>, 'software_version' => )
     */
    public function run( int $max = 20 ): array
    {
        $lists = array();
        foreach( array( 'folders', 'devices' ) as $what )
        {
            $r = $this->connector->getSCMResourceAll( '/config/setup/v1/' . $what );
            if( $r['errors'] !== null || !is_array( $r['data'] ) )
                throw new Exception( 'GET /config/setup/v1/' . $what . ': HTTP ' . $r['http_code'] );
            $lists[$what] = array();
            foreach( $r['data'] as $e )
                if( is_array( $e ) && ( $what === 'devices' || ( $e['type'] ?? '' ) === 'on-prem' ) )
                    $lists[$what][(string)( $what === 'devices' ? ( $e['serial_number'] ?? $e['name'] ?? '' ) : ( $e['name'] ?? '' ) )] = $e;
        }
        $r = $this->get( '/config/setup/v1/devices?pagination=false' );
        $data = is_array( $r['json'] ) ? ( $r['json']['data'] ?? $r['json'] ) : null;
        $result = array( 'folders' => count( $lists['folders'] ), 'devices' => count( $lists['devices'] ),
            'unpaged' => array( $r['http_code'], is_array( $data ) && array_is_list( $data ) ? count( $data ) : null ), 'rows' => array() );

        $missing = array_diff_key( $lists['folders'], $lists['devices'] );
        $result['missing'] = count( $missing );
        // one firewall both lists hold, to compare: does the query work at all?
        $ask = array_slice( array_intersect_key( $lists['folders'], $lists['devices'] ), 0, 1, TRUE ) + array_slice( $missing, 0, $max, TRUE );
        foreach( $ask as $serial => $folder )
        {
            $serial = (string)$serial;
            $device = $lists['devices'][$serial] ?? null;
            $row = array( 'listed' => $device !== null, 'serial' => $serial, 'model' => (string)( $folder['model'] ?? $device['model'] ?? '' ),
                'same_id' => $device === null ? null : ( $device['id'] ?? null ) === ( $folder['id'] ?? null ), 'answers' => array() );
            foreach( self::QUERIES as $label => $url )
            {
                $r = $this->get( strtr( $url, array( '{id}' => rawurlencode( (string)( $folder['id'] ?? '' ) ), '{name}' => rawurlencode( $serial ) ) ) );
                $e = $r['http_code'] == 200 ? self::entryOf( $r['json'], $serial ) : null;
                $row['answers'][$label] = array( 'http' => $r['http_code'], 'found' => $e !== null, 'model' => (string)( $e['model'] ?? '' ), 'software_version' => (string)( $e['software_version'] ?? '' ) );
            }
            $result['rows'][] = $row;
        }
        return $result;
    }

    private function get( string $url ): array
    {
        return $this->connector->sendSCMAPIRequest( 'GET', rtrim( (string)$this->connector->url_api, '/' ) . $url, false, FALSE );
    }

    /** the result as text: of a serial number the last four digits only, no name, no tenant - it can be passed on */
    public static function text( array $result ): array
    {
        $lines = array(
            'firewalls in the folder list: ' . $result['folders'] . ', in the device list: ' . $result['devices'] . ', left out: ' . $result['missing'],
            'device list with pagination=false: HTTP ' . $result['unpaged'][0] . ', ' . ( $result['unpaged'][1] === null ? 'no list' : $result['unpaged'][1] . ' entries' ),
        );
        foreach( $result['rows'] as $row )
        {
            $lines[] = '* …' . substr( $row['serial'], -4 ) . ' ' . ( $row['model'] !== '' ? $row['model'] : '(no model)' ) . ' - '
                . ( $row['listed'] ? 'in the device list, to compare; id of the folder ' . ( $row['same_id'] ? '=' : 'is not' ) . ' id of the device' : 'left out of the device list' );
            foreach( $row['answers'] as $label => $a )
                $lines[] = '    ' . str_pad( $label, 15 ) . 'HTTP ' . $a['http'] . ', '
                    . ( $a['found'] ? 'found, model ' . ( $a['model'] !== '' ? $a['model'] : '-' ) . ', software version ' . ( $a['software_version'] !== '' ? $a['software_version'] : '-' ) : 'not found' );
        }
        if( $result['missing'] > count( array_filter( $result['rows'], function( $r ) { return !$r['listed']; } ) ) )
            $lines[] = '( more firewalls are left out: max=' . $result['missing'] . ' asks for all of them )';
        return $lines;
    }
}
