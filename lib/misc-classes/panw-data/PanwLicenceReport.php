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
 * The registered devices of a CSP account (the copy of the support portal) with their licences and when they end: one
 * row per licence (device, licence, auth code, until, days left, state), per device the first end, the support of the
 * asset, the PAN-OS version (read from the device when kept) - and, with the managed devices of a Panorama (its
 * configuration or show devices all), which registered devices the Panorama does not manage and which managed devices
 * are not registered in the account. As a table, HTML and CSV.
 * One implementation: type=panw-data source=support-devices expiry and the config viewer (PANW data, Support portal,
 * Devices: Licence expiry). Read only - from the copy, no request to the portal.
 */
class PanwLicenceReport
{
    /**
     * the serial numbers of the firewalls a Panorama manages: its configuration (mgt-config/devices) or the answer of
     * show devices all - serial => host name ('' when the file does not name it). Read as a stream (a large
     * configuration is not loaded whole).
     */
    public static function managed( string $file ): array
    {
        $r = new XMLReader();
        if( !@$r->open( $file, null, LIBXML_NONET ) )
            throw new InvalidArgumentException( 'not an XML file: ' . basename( $file ) );
        $out = array();
        $path = array();
        $cur = null;
        $field = null;
        while( @$r->read() )
        {
            if( $r->nodeType === XMLReader::ELEMENT )
            {
                $empty = $r->isEmptyElement;
                $path[] = $r->name;
                $n = count( $path );
                // configuration: config/mgt-config/devices/entry - show devices all: response/result/devices/entry
                if( $r->name === 'entry' && $n >= 3 && $path[$n - 2] === 'devices' && ( $path[$n - 3] === 'mgt-config' || $path[$n - 3] === 'result' ) )
                {
                    $sn = trim( (string)$r->getAttribute( 'name' ) );
                    if( preg_match( '/^[A-Za-z0-9._-]{1,64}$/', $sn ) )
                    {
                        $out[$sn] = $out[$sn] ?? '';
                        $cur = $empty ? null : array( $sn, $n );
                    }
                }
                elseif( $cur !== null && $n === $cur[1] + 1 && $r->name === 'hostname' )
                    $field = $n;
                if( $empty )
                    array_pop( $path );
            }
            elseif( ( $r->nodeType === XMLReader::TEXT || $r->nodeType === XMLReader::CDATA ) && $field !== null && $cur !== null )
                $out[$cur[0]] = trim( $r->value );
            elseif( $r->nodeType === XMLReader::END_ELEMENT )
            {
                $n = count( $path );
                if( $field === $n )
                    $field = null;
                if( $cur !== null && $cur[1] === $n )
                    $cur = null;
                array_pop( $path );
            }
        }
        $r->close();
        return $out;
    }

    /** the state of a licence on $today: expired, ends within $warn days, ok, perpetual, no date */
    public static function state( string $until, bool $perpetual, string $today, int $warn ): array
    {
        if( $perpetual )
            return array( 'perpetual', null );
        if( !preg_match( '/^\d{4}-\d{2}-\d{2}$/', $until ) )
            return array( 'no date', null );
        $days = (int)round( ( strtotime( $until . ' 00:00:00 UTC' ) - strtotime( $today . ' 00:00:00 UTC' ) ) / 86400 );
        return array( $days < 0 ? 'expired' : ( $days <= $warn ? 'ends within ' . $warn . ' days' : 'ok' ), $days );
    }

    /**
     * the report: $devices (serial => row of support-devices with licence_list), $assets (serial => row of
     * support-assets, for the support), $live (serial => what the device said: sw-version), $managed (null or serial =>
     * host name of a Panorama), $today (Y-m-d), $warn (days)
     */
    public static function build( array $devices, array $assets, array $live, ?array $managed, string $today, int $warn = 90, bool $withExpired = TRUE ): array
    {
        $warn = max( 1, min( 3650, $warn ) );
        $rows = array();
        $devRows = array();
        $up = array_change_key_case( $assets, CASE_UPPER );
        $liveU = array_change_key_case( $live, CASE_UPPER );
        $managedU = $managed !== null ? array_change_key_case( $managed, CASE_UPPER ) : null;
        foreach( $devices as $sn => $d )
        {
            $sn = (string)$sn;
            $panos = (string)( $liveU[strtoupper( $sn )]['sw-version'] ?? '' );
            $panosFrom = $panos !== '' ? 'device' : 'portal';
            if( $panos === '' )
                $panos = (string)( $d['panos'] ?? '' );
            $base = array( 'serial' => $sn, 'model' => (string)( $d['model'] ?? '' ), 'name' => (string)( $d['name'] ?? '' ), 'panos' => $panos );
            $first = '';
            $firstDays = null;
            $expired = 0;
            $soon = 0;
            foreach( (array)( $d['licence_list'] ?? array() ) as $l )
            {
                list( $st, $days ) = self::state( (string)( $l['until'] ?? '' ), !empty( $l['perpetual'] ), $today, $warn );
                if( $st === 'expired' )
                    $expired++;
                elseif( strpos( $st, 'ends within' ) === 0 )
                    $soon++;
                if( $days !== null && $days >= 0 && ( $first === '' || $l['until'] < $first ) )
                {
                    $first = (string)$l['until'];
                    $firstDays = $days;
                }
                if( $st === 'expired' && !$withExpired )
                    continue;
                $rows[] = $base + array( 'licence' => (string)( $l['name'] ?? '' ), 'auth_code' => (string)( $l['auth_code'] ?? '' ),
                    'until' => !empty( $l['perpetual'] ) ? 'perpetual' : (string)( $l['until'] ?? '' ), 'days' => $days, 'state' => $st,
                    'trial' => !empty( $l['trial'] ) ? 'yes' : '' );
            }
            $a = $up[strtoupper( $sn )] ?? null;
            $devRows[] = $base + array( 'panos_from' => $panosFrom, 'licences' => count( (array)( $d['licence_list'] ?? array() ) ), 'expired' => $expired,
                'soon' => $soon, 'next_end' => $first, 'next_days' => $firstDays, 'support' => (string)( $a['support'] ?? '' ),
                'in_panorama' => $managedU === null ? '' : ( isset( $managedU[strtoupper( $sn )] ) ? 'yes' : 'no' ) );
        }
        // the licences that end first on top (expired first), then by device
        usort( $rows, function( $a, $b ) {
            $x = $a['days'] ?? PHP_INT_MAX;
            $y = $b['days'] ?? PHP_INT_MAX;
            return $x <=> $y ?: strcmp( $a['serial'], $b['serial'] ) ?: strcmp( $a['licence'], $b['licence'] );
        } );
        usort( $devRows, function( $a, $b ) {
            return ( $a['next_days'] ?? PHP_INT_MAX ) <=> ( $b['next_days'] ?? PHP_INT_MAX ) ?: strcmp( $a['serial'], $b['serial'] );
        } );
        // the managed devices of the Panorama that the account does not have
        $unregistered = array();
        if( $managedU !== null )
        {
            $reg = array_change_key_case( array_flip( array_map( 'strval', array_keys( $devices ) ) ), CASE_UPPER );
            foreach( (array)$managed as $sn => $host )
                if( !isset( $reg[strtoupper( (string)$sn )] ) )
                    $unregistered[] = array( 'serial' => (string)$sn, 'hostname' => (string)$host );
        }
        $summary = array( 'devices' => count( $devRows ), 'licences' => array_sum( array_column( $devRows, 'licences' ) ),
            'expired' => array_sum( array_column( $devRows, 'expired' ) ), 'ending_within_' . $warn . '_days' => array_sum( array_column( $devRows, 'soon' ) ),
            'devices_with_expired' => count( array_filter( $devRows, function( $d ) { return $d['expired'] > 0; } ) ) );
        if( $managedU !== null )
            $summary += array( 'not_in_panorama' => count( array_filter( $devRows, function( $d ) { return $d['in_panorama'] === 'no'; } ) ),
                'in_panorama_not_registered' => count( $unregistered ) );
        return array( 'today' => $today, 'warn' => $warn, 'summary' => $summary, 'devices' => $devRows, 'rows' => $rows, 'unregistered' => $unregistered,
            'panorama' => $managedU !== null, 'device_columns' => self::deviceColumns( $managedU !== null ), 'columns' => self::columns() );
    }

    public static function columns(): array
    {
        return array( 'serial' => 'Serial number', 'model' => 'Model', 'name' => 'Device name', 'panos' => 'PAN-OS', 'licence' => 'Licence',
            'auth_code' => 'Auth code', 'until' => 'Until', 'days' => 'Days left', 'state' => 'State', 'trial' => 'Trial' );
    }

    public static function deviceColumns( bool $panorama ): array
    {
        return array( 'serial' => 'Serial number', 'model' => 'Model', 'name' => 'Device name', 'panos' => 'PAN-OS', 'panos_from' => 'PAN-OS from',
            'support' => 'Support', 'licences' => 'Licences', 'expired' => 'Expired', 'soon' => 'Ending soon', 'next_end' => 'Next end', 'next_days' => 'Days left' )
            + ( $panorama ? array( 'in_panorama' => 'In Panorama' ) : array() );
    }

    /** CSV: one row per licence (with the device's support and Panorama state) */
    public static function csv( array $rep ): string
    {
        $dev = array_column( $rep['devices'], null, 'serial' );
        $cols = $rep['columns'] + array( 'support' => 'Support' ) + ( $rep['panorama'] ? array( 'in_panorama' => 'In Panorama' ) : array() );
        $h = fopen( 'php://temp', 'w+' );
        fputcsv( $h, array_values( $cols ), ',', '"', '\\' );
        foreach( $rep['rows'] as $r )
        {
            $r += array( 'support' => $dev[$r['serial']]['support'] ?? '', 'in_panorama' => $dev[$r['serial']]['in_panorama'] ?? '' );
            $line = array();
            foreach( array_keys( $cols ) as $k )
            {
                $v = (string)( $r[$k] ?? '' );
                $line[] = preg_match( '/^[=+\-@\t\r]/', $v ) && !preg_match( '/^-?\d+$/', $v ) ? "'" . $v : $v;
            }
            fputcsv( $h, $line, ',', '"', '\\' );
        }
        rewind( $h );
        return (string)stream_get_contents( $h );
    }

    /** the report as one HTML page (no script, no external file) */
    public static function html( array $rep, string $title, string $meta ): string
    {
        $e = function( $s ) { return htmlspecialchars( (string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' ); };
        $cls = function( $st ) { return $st === 'expired' ? 'bad' : ( strpos( (string)$st, 'ends within' ) === 0 ? 'warn' : '' ); };
        $o = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>' . $e( $title ) . '</title><style>'
            . 'body{font-family:system-ui,sans-serif;font-size:13px;margin:20px;color:#222}h1{font-size:20px}h2{font-size:16px;margin-top:24px}'
            . 'table{border-collapse:collapse;margin:8px 0}th,td{border:1px solid #ccc;padding:4px 6px;text-align:left;vertical-align:top}th{background:#f3f4f6}'
            . '.bad{background:#fdeeee}.warn{background:#fff7e0}.muted{color:#666}'
            . '</style></head><body><h1>' . $e( $title ) . '</h1><p class="muted">' . $e( $meta ) . '</p><table><tr>';
        foreach( array_keys( $rep['summary'] ) as $k )
            $o .= '<th>' . $e( str_replace( '_', ' ', $k ) ) . '</th>';
        $o .= '</tr><tr>';
        foreach( $rep['summary'] as $v )
            $o .= '<td>' . $e( $v ) . '</td>';
        $o .= '</tr></table><h2>Devices</h2><table><tr>';
        foreach( $rep['device_columns'] as $l )
            $o .= '<th>' . $e( $l ) . '</th>';
        $o .= '</tr>';
        foreach( $rep['devices'] as $d )
        {
            $c = $d['expired'] > 0 ? 'bad' : ( $d['soon'] > 0 || $d['in_panorama'] === 'no' ? 'warn' : '' );
            $o .= '<tr' . ( $c !== '' ? ' class="' . $c . '"' : '' ) . '>';
            foreach( array_keys( $rep['device_columns'] ) as $k )
                $o .= '<td>' . $e( $d[$k] ?? '' ) . '</td>';
            $o .= '</tr>';
        }
        $o .= '</table><h2>Licences (the first to end on top)</h2><table><tr>';
        foreach( $rep['columns'] as $l )
            $o .= '<th>' . $e( $l ) . '</th>';
        $o .= '</tr>';
        foreach( $rep['rows'] as $r )
        {
            $c = $cls( $r['state'] );
            $o .= '<tr' . ( $c !== '' ? ' class="' . $c . '"' : '' ) . '>';
            foreach( array_keys( $rep['columns'] ) as $k )
                $o .= '<td>' . $e( $r[$k] ?? '' ) . '</td>';
            $o .= '</tr>';
        }
        $o .= '</table>';
        if( $rep['panorama'] )
        {
            $o .= '<h2>Managed by the Panorama, not registered in this account</h2>';
            if( $rep['unregistered'] === array() )
                $o .= '<p class="muted">none</p>';
            else
            {
                $o .= '<table><tr><th>Serial number</th><th>Host name</th></tr>';
                foreach( $rep['unregistered'] as $u )
                    $o .= '<tr class="warn"><td>' . $e( $u['serial'] ) . '</td><td>' . $e( $u['hostname'] ) . '</td></tr>';
                $o .= '</table>';
            }
        }
        return $o . '</body></html>';
    }
}
