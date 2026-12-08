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
 * Everything pan-os-php knows about one device of the support portal (a row of support-devices in the copy of a user):
 * the device itself (licences, address, auth codes - from the copy, plus the asset of the same serial), the hardware of
 * exactly its model (its row of the hardware data: picture, family, end of sale / life, last supported OS, replacement,
 * data ports, front panel - only pictures of this model -, documents) and its PAN-OS version (end of life of the
 * release, the security advisories that affect it, its known issues). Only cached data - no request to the portal; the
 * newer releases of the model (support-updates model=) and the projects of the config viewer are added by the caller.
 * One implementation: type=panw-data source=support-devices device serial= and the device page of the config viewer.
 */
class PanwDeviceOverview
{
    const KNOWN_MAX = 200;

    /**
     * @param array $device row of support-devices (with licence_list)
     * @param callable $dirOf source id => folder of its cached data or null (as PanwData::table)
     * @param array|null $asset row of support-assets of the same serial
     * @param array|null $licences the licence files in the copy (PanwSupportStore::licences)
     * @return array serial, model, name, panos, sections (list of id, title, facts (label, value[, url]), table (columns, rows),
     *               record (source, columns, row: one row of a source), notes)
     */
    public static function build( array $device, callable $dirOf, ?array $asset = null, ?array $licences = null, ?array $live = null ): array
    {
        // what the device itself said (checked with an API key) is newer than the portal: its PAN-OS version counts
        if( $live !== null && trim( (string)( $live['sw-version'] ?? '' ) ) !== '' )
        {
            $device['panos_portal'] = (string)( $device['panos'] ?? '' );
            $device['panos'] = trim( (string)$live['sw-version'] );
            $device['live'] = $live;
        }
        PanwData::source( 'product-comparison' );
        PanwData::source( 'hardware' );
        $model = trim( (string)( $device['model'] ?? '' ) );
        $panos = trim( (string)( $device['panos'] ?? '' ) );
        $sections = array( self::device( $device, $asset, $licences ) );
        $sections[] = self::hardware( $model, $dirOf );
        $from = isset( $device['live'] ) ? 'the device - read ' . date( 'Y-m-d H:i', (int)( $device['live']['at'] ?? 0 ) ) . ' from ' . ( $device['live']['target'] ?? '' )
            . ( ( $device['live']['how'] ?? '' ) === 'managed' ? ' (its Panorama)' : '' )
            . ( ( $device['panos_portal'] ?? '' ) !== '' && $device['panos_portal'] !== $panos ? ' (the portal still says ' . $device['panos_portal'] . ')' : '' )
            : 'the support portal (often behind) - not read from the device yet: Projects, Is it this device?';
        foreach( self::panos( $panos, $model, $dirOf, $from ) as $s )
            $sections[] = $s;
        return array( 'serial' => (string)( $device['serial'] ?? '' ), 'model' => $model, 'hw_model' => self::modelOf( $model ), 'name' => (string)( $device['name'] ?? '' ), 'panos' => $panos,
            // where the version comes from: the device (read with an API key) or the portal (often behind)
            'panos_from' => isset( $device['live'] ) ? 'device' : 'portal', 'panos_portal' => (string)( $device['panos_portal'] ?? $panos ),
            'live' => isset( $device['live'] ) ? array_intersect_key( $device['live'], array_flip( array( 'sw-version', 'at', 'target', 'how' ) ) ) : null,
            'csp' => (string)( $device['csp'] ?? '' ), 'licences_at' => $licences !== null ? date( 'Y-m-d H:i', (int)( $licences['at'] ?? 0 ) ) : '', 'sections' => $sections );
    }

    private static function fact( string $label, $value, string $url = '' ): ?array
    {
        $value = is_array( $value ) ? implode( "\n", $value ) : trim( (string)$value );
        if( $value === '' )
            return null;
        $f = array( 'label' => $label, 'value' => $value );
        if( preg_match( '#^https://#', $url ) )
            $f['url'] = $url;
        return $f;
    }

    private static function facts( array $list ): array
    {
        return array_values( array_filter( $list ) );
    }

    /** the device of the portal (copy) and its asset */
    private static function device( array $d, ?array $asset, ?array $licences ): array
    {
        $files = 0;
        foreach( (array)( $licences['files'] ?? array() ) as $f )
            if( isset( $f['content'] ) )
                $files++;
        $facts = self::facts( array(
            self::fact( 'Serial number', $d['serial'] ?? '' ),
            self::fact( 'Model', $d['model'] ?? '' ),
            self::fact( 'Device name', $d['name'] ?? '' ),
            self::fact( 'Group', $d['group'] ?? '' ),
            self::fact( 'PAN-OS', ( $d['panos'] ?? '' ) . ( isset( $d['live'] ) ? ' (the device, checked ' . date( 'Y-m-d H:i', (int)( $d['live']['at'] ?? 0 ) )
                . ( ( $d['live']['how'] ?? '' ) === 'managed' ? ' by its Panorama' : '' ) . ')' : '' ) ),
            self::fact( 'PAN-OS (portal)', isset( $d['live'] ) && ( $d['panos_portal'] ?? '' ) !== ( $d['panos'] ?? '' ) ? $d['panos_portal'] : '' ),
            self::fact( 'Host name (device)', $d['live']['hostname'] ?? '' ),
            self::fact( 'Management address', $d['live']['ip-address'] ?? ( $d['live']['target'] ?? '' ) ),
            self::fact( 'Device tag', $d['tag'] ?? '' ),
            self::fact( 'ASC', $d['asc'] ?? '' ),
            self::fact( 'Registered address', $d['address'] ?? ( $asset['address'] ?? '' ) ),
            self::fact( 'Asset type', $asset['type'] ?? '' ),
            self::fact( 'SKU', $asset['sku'] ?? '' ),
            self::fact( 'Support', $asset['support'] ?? '' ),
            self::fact( 'Auth codes', $d['auth_codes'] ?? '' ),
            self::fact( 'First expiry', $d['expires'] ?? '' ),
            self::fact( 'Licence files in the copy', $licences !== null ? $files . ' (fetched ' . date( 'Y-m-d H:i', (int)( $licences['at'] ?? 0 ) ) . ')' : '' ),
            self::fact( 'CSP account', $d['csp'] ?? '' ),
        ) );
        $rows = array();
        $today = gmdate( 'Y-m-d' );
        foreach( (array)( $d['licence_list'] ?? array() ) as $l )
            if( is_array( $l ) )
            {
                $until = (string)( $l['until'] ?? '' );
                $rows[] = array( 'name' => (string)( $l['name'] ?? '' ), 'until' => !empty( $l['perpetual'] ) ? 'perpetual' : $until,
                    'state' => !empty( $l['perpetual'] ) ? 'valid' : ( $until === '' ? '' : ( $until < $today ? 'expired' : ( $until <= gmdate( 'Y-m-d', time() + 90 * 86400 ) ? 'expires within 90 days' : 'valid' ) ) ),
                    'trial' => !empty( $l['trial'] ) ? 'yes' : '', 'auth_code' => (string)( $l['auth_code'] ?? '' ), 'file' => !empty( $l['file'] ) ? 'yes' : '' );
            }
        return array( 'id' => 'device', 'title' => 'Device (support portal)', 'facts' => $facts,
            'table' => array( 'columns' => array( 'name' => 'Licence', 'until' => 'Until', 'state' => 'State', 'trial' => 'Trial', 'auth_code' => 'Auth code', 'file' => 'Licence file' ),
                'rows' => $rows ) );
    }

    /**
     * the model as the hardware data names it: the portal names some devices by their part number (PAN-PA-3250,
     * PAN-PA-3250-AC) - PA-3250; also M-600, WF-500(-B), PA-VM-…, ION 3000
     */
    public static function modelOf( string $portal ): string
    {
        $m = strtoupper( trim( $portal ) );
        $m = (string)preg_replace( '/^PAN-(?=[A-Z])/', '', $m );
        if( preg_match( '/^(PA-VM[A-Z0-9-]*|PA-\d{2,4}R?|M-\d{3}|WF-500(?:-B)?|ION[ -]?\d{4}(?:-S)?)/', $m, $x ) )
            return (string)preg_replace( '/^ION[ -]?/', 'ION ', $x[1] );
        return $m;
    }

    /** the hardware of exactly the model: its row of the hardware data (as PANW data, Hardware shows it) */
    private static function hardware( string $model, callable $dirOf ): array
    {
        $hw = self::modelOf( $model );
        $s = array( 'id' => 'hardware', 'title' => 'Hardware' . ( $hw !== '' ? ' - ' . $hw : '' ), 'facts' => array(), 'notes' => array() );
        if( $hw === '' )
        {
            $s['notes'][] = 'the portal names no model';
            return $s;
        }
        if( $hw !== strtoupper( trim( $model ) ) )
            $s['notes'][] = 'the portal names it ' . $model;
        $dir = $dirOf( 'hardware' );
        if( $dir === null )
        {
            $s['notes'][] = 'no hardware data - PANW data: hardware update';
            return $s;
        }
        $src = PanwData::source( 'hardware' );
        $key = PanwDataProductComparison::key( $hw );
        foreach( $src->allRows( $dir ) as $r )
            if( PanwDataProductComparison::key( (string)$r['model'] ) === $key )
            {
                $cols = array( 'picture' => 'Picture' ) + $src->columns();
                $s['record'] = array( 'source' => 'hardware', 'columns' => $cols, 'row' => array_intersect_key( $r, $cols ) + array( 'picture' => '' ) );
                if( empty( $r['front_exact'] ) )
                    $s['notes'][] = $r['front'] !== array()
                        ? 'front panel: the hardware reference has no picture of the ' . $hw . ' itself - the pictures show the whole ' . $r['family']
                        : 'front panel: the hardware reference has no picture of the ' . $hw . ' itself';
                return $s;
            }
        $s['notes'][] = $hw . ' is not in the hardware data (PANW data, Hardware)';
        return $s;
    }

    /** the release x.y of a version (11.1.6-h1: 11.1) */
    public static function release( string $v ): string
    {
        return preg_match( '/^(\d+)\.(\d+)/', $v, $m ) ? $m[1] . '.' . $m[2] : '';
    }

    /** PAN-OS of the device: end of life of the release, advisories that affect the version, known issues */
    private static function panos( string $panos, string $model, callable $dirOf, string $from = '' ): array
    {
        $out = array();
        $rel = self::release( $panos );
        $s = array( 'id' => 'panos', 'title' => 'PAN-OS' . ( $panos !== '' ? ' ' . $panos : '' ), 'facts' => array(), 'notes' => array() );
        if( $panos === '' || $rel === '' )
        {
            $s['notes'][] = 'the portal names no PAN-OS version of the device';
            return array( $s );
        }
        $facts = array( self::fact( 'Installed', $panos ), self::fact( 'Version from', $from ) );
        if( ( $d = $dirOf( 'eol-software' ) ) !== null )
        {
            $t = PanwData::table( dirname( $d ), 'eol-software', array( 'product' => 'PAN-OS', 'version' => $rel ), 0, 20, $dirOf );
            $e = null;
            foreach( $t['rows'] as $r )
                if( preg_match( '/^PAN-OS/i', (string)$r['product'] ) && preg_replace( '/^(\d+\.\d+).*$/', '$1', (string)$r['version'] ) === $rel )
                {
                    $e = $r;
                    break;
                }
            if( $e !== null )
                $facts = array_merge( $facts, array( self::fact( 'Release ' . $rel . ': state', $e['state'] ), self::fact( 'Release ' . $rel . ': end of life', $e['end_of_life'] ),
                    self::fact( 'Release ' . $rel . ': extended support until', $e['extended'] ), self::fact( 'Release ' . $rel . ': notes', $e['notes'] ) ) );
            else
                $s['notes'][] = 'PAN-OS ' . $rel . ' is not in the end-of-life list of software';
        }
        else
            $s['notes'][] = 'no end-of-life data of software - PANW data: eol-software update';
        if( ( $h = $dirOf( 'hardware' ) ) !== null )
            foreach( PanwData::source( 'hardware' )->allRows( $h ) as $r )
                if( PanwDataProductComparison::key( $r['model'] ) === PanwDataProductComparison::key( self::modelOf( $model ) ) && $r['last_os'] !== '' )
                {
                    $facts[] = self::fact( 'Last PAN-OS of the ' . self::modelOf( $model ), $r['last_os'] );
                    break;
                }
        $s['facts'] = self::facts( $facts );
        $out[] = $s;
        // advisories that affect exactly this version
        $a = array( 'id' => 'advisories', 'title' => 'Security advisories that affect PAN-OS ' . $panos, 'notes' => array() );
        if( ( $d = $dirOf( 'security-advisories' ) ) !== null )
        {
            $t = PanwData::table( dirname( $d ), 'security-advisories', array( 'affects' => 'PAN-OS ' . $panos ), 0, 500, $dirOf );
            $cols = array_intersect_key( $t['columns'], array_flip( array( 'id', 'severity', 'score', 'title', 'fixed', 'updated', 'url' ) ) );
            $a['table'] = array( 'columns' => $cols, 'rows' => array_map( function( $r ) use ( $cols ) { return array_intersect_key( $r, $cols ); }, $t['rows'] ) );
            if( $t['total'] === 0 )
                $a['notes'][] = 'none known (security advisories of ' . date( 'Y-m-d', (int)( $t['meta']['updated'] ?? 0 ) ) . ')';
        }
        else
            $a['notes'][] = 'no security advisories - PANW data: security-advisories update';
        $out[] = $a;
        // known issues of the version
        $k = array( 'id' => 'known', 'title' => 'Known issues of PAN-OS ' . $panos, 'notes' => array() );
        if( ( $d = $dirOf( 'panos-release-notes' ) ) !== null )
        {
            $t = PanwData::table( dirname( $d ), 'panos-release-notes', array( 'release' => $panos, 'kind' => 'known' ), 0, self::KNOWN_MAX, $dirOf );
            $cols = array_intersect_key( $t['columns'], array_flip( array( 'id', 'text', 'addressed_in', 'url' ) ) );
            $k['table'] = array( 'columns' => $cols, 'rows' => array_map( function( $r ) use ( $cols ) { return array_intersect_key( $r, $cols ); }, $t['rows'] ) );
            if( $t['total'] > count( $t['rows'] ) )
                $k['notes'][] = 'the first ' . count( $t['rows'] ) . ' of ' . $t['total'] . ' - all: PANW data, PAN-OS release notes, version ' . $panos;
            elseif( $t['total'] === 0 )
                $k['notes'][] = 'none in the release notes of ' . $rel;
        }
        else
            $k['notes'][] = 'no release notes - PANW data: panos-release-notes update';
        $out[] = $k;
        return $out;
    }
}
