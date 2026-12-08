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
 * exactly its model (product comparison: picture, family, end of sale / life, last supported OS, replacement, front
 * panel - only pictures of this model -, documents, data ports, capacities) and its PAN-OS version (end of life of the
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
     *               compare (a table of product-comparison), notes)
     */
    public static function build( array $device, callable $dirOf, ?array $asset = null, ?array $licences = null ): array
    {
        PanwData::source( 'product-comparison' );
        PanwData::source( 'hardware' );
        $model = trim( (string)( $device['model'] ?? '' ) );
        $panos = trim( (string)( $device['panos'] ?? '' ) );
        $sections = array( self::device( $device, $asset, $licences ) );
        $sections[] = self::hardware( $model, $dirOf );
        foreach( self::panos( $panos, $model, $dirOf ) as $s )
            $sections[] = $s;
        return array( 'serial' => (string)( $device['serial'] ?? '' ), 'model' => $model, 'name' => (string)( $device['name'] ?? '' ), 'panos' => $panos,
            'csp' => (string)( $device['csp'] ?? '' ), 'sections' => $sections );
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
            self::fact( 'PAN-OS', $d['panos'] ?? '' ),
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

    /** the hardware of exactly the model: the product comparison of it (one column) */
    private static function hardware( string $model, callable $dirOf ): array
    {
        $s = array( 'id' => 'hardware', 'title' => 'Hardware' . ( $model !== '' ? ' - ' . $model : '' ), 'facts' => array(), 'notes' => array() );
        if( $model === '' )
        {
            $s['notes'][] = 'the portal names no model';
            return $s;
        }
        $key = PanwDataProductComparison::key( $model );
        $pc = $dirOf( 'product-comparison' );
        $hwDir = $dirOf( 'hardware' );
        if( $pc === null && $hwDir === null )
        {
            $s['notes'][] = 'no hardware data - PANW data: hardware / product-comparison update';
            return $s;
        }
        if( $pc !== null )
        {
            $root = dirname( $pc );
            $choices = array_column( PanwData::source( 'product-comparison' )->choices( $pc )['products'] ?? array(), 'value' );
            if( !in_array( $key, $choices, TRUE ) && in_array( $key . '-poe', $choices, TRUE ) )
                $key .= '-poe';
            if( in_array( $key, $choices, TRUE ) )
            {
                $t = PanwData::table( $root, 'product-comparison', array( 'products' => $key ), 0, 1000, $dirOf );
                $s['compare'] = array( 'columns' => $t['columns'], 'rows' => $t['rows'] );
            }
            else
                $s['notes'][] = $model . ' is not in the product comparison / hardware data';
        }
        if( $hwDir !== null )
            foreach( PanwData::source( 'hardware' )->allRows( $hwDir ) as $r )
                if( PanwDataProductComparison::key( $r['model'] ) === PanwDataProductComparison::key( $model ) )
                {
                    if( !$r['front_exact'] )
                        $s['notes'][] = $r['front'] !== array()
                            ? 'front panel: the hardware reference has no picture of the ' . $model . ' itself - the pictures show the whole ' . $r['family']
                            : 'front panel: the hardware reference has no picture of the ' . $model . ' itself';
                    if( !isset( $s['compare'] ) )
                        $s['facts'] = self::facts( array( self::fact( 'Family', $r['family'] ), self::fact( 'State', $r['state'] ), self::fact( 'End of sale', $r['end_of_sale'] ),
                            self::fact( 'End of life', $r['end_of_life'] ), self::fact( 'Last supported OS', $r['last_os'] ), self::fact( 'Replacement', $r['replacement'] ),
                            self::fact( 'Data ports', $r['ports'] ) ) );
                    break;
                }
        return $s;
    }

    /** the release x.y of a version (11.1.6-h1: 11.1) */
    public static function release( string $v ): string
    {
        return preg_match( '/^(\d+)\.(\d+)/', $v, $m ) ? $m[1] . '.' . $m[2] : '';
    }

    /** PAN-OS of the device: end of life of the release, advisories that affect the version, known issues */
    private static function panos( string $panos, string $model, callable $dirOf ): array
    {
        $out = array();
        $rel = self::release( $panos );
        $s = array( 'id' => 'panos', 'title' => 'PAN-OS' . ( $panos !== '' ? ' ' . $panos : '' ), 'facts' => array(), 'notes' => array() );
        if( $panos === '' || $rel === '' )
        {
            $s['notes'][] = 'the portal names no PAN-OS version of the device';
            return array( $s );
        }
        $facts = array( self::fact( 'Installed', $panos ) );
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
                if( PanwDataProductComparison::key( $r['model'] ) === PanwDataProductComparison::key( $model ) && $r['last_os'] !== '' )
                {
                    $facts[] = self::fact( 'Last PAN-OS of the ' . $model, $r['last_os'] );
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
