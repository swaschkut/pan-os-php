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

require_once __DIR__ . '/../PanwSso.php';
require_once __DIR__ . '/PanwSupportPortal.php';

/**
 * PANW data source: the devices of a CSP account of the support portal (Products → Devices) with the user's own sign-in -
 * serial, model, name, group, PAN-OS, the licences (name, until when, perpetual / trial, the licence file to download),
 * auth codes, address. Read only; shown to the user only. The licence files of a device (for a firewall without
 * internet: Device → Licenses → Manually upload license key) come from PanwSupportPortal::licenceFile. See
 * PanwSupportPortal.
 */
class PanwDataSupportDevices extends PanwDataSource
{
    public function id(): string
    {
        return 'support-devices';
    }

    public function title(): string
    {
        return 'Support portal: devices and licences';
    }

    public function group(): string
    {
        return 'Support portal (sign-in)';
    }

    public function label(): string
    {
        return 'Devices';
    }

    public function description(): string
    {
        return 'The devices of a CSP account of the customer support portal (Products, Devices) with your Palo Alto Networks sign-in: serial, model, name, '
            . 'group, PAN-OS, the licences with their dates and the licence files to download (for a firewall without internet: Device, Licenses, '
            . 'Manually upload license key), auth codes, address. Read only; shown to you only.';
    }

    public function hosts(): array
    {
        return array( PanwSupportPortal::HOST, PanwSso::SSO_HOST );
    }

    public function mode(): string
    {
        return 'live';
    }

    public function keyName(): ?string
    {
        return 'panw-sso-session';
    }

    public function columns(): array
    {
        return array( 'serial' => 'Serial number', 'model' => 'Model', 'name' => 'Device name', 'group' => 'Group', 'panos' => 'PAN-OS', 'licences' => 'Licences',
            'files' => 'Licence files', 'auth_codes' => 'Auth codes', 'expires' => 'First expiry', 'tag' => 'Device tag', 'asc' => 'ASC', 'address' => 'Address',
            'csp' => 'CSP account' );
    }

    public function filters(): array
    {
        return array(
            'csp' => array( 'label' => 'CSP account', 'kind' => 'text', 'list' => TRUE, 'empty' => 'your default account' ),
            'serial' => array( 'label' => 'Device', 'kind' => 'text', 'list' => TRUE, 'empty' => 'every device' ),
            'q' => array( 'label' => 'Search (serial, model, name, licence)', 'kind' => 'text' ),
        );
    }

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        throw new RuntimeException( 'the support portal is asked live (with your sign-in) - nothing to update' );
    }

    public function allRows( string $dir ): array
    {
        return array();
    }

    public function query( array $q, string $key, callable $request, int $offset, int $limit ): array
    {
        $csp = trim( is_string( $q['csp'] ?? null ) ? $q['csp'] : '' );
        $serial = trim( is_string( $q['serial'] ?? null ) ? $q['serial'] : '' );
        $search = mb_strtolower( trim( is_string( $q['q'] ?? null ) ? $q['q'] : '' ) );
        $sso = new PanwSso( $key );
        $p = PanwSupportPortal::open( $sso, $csp !== '' ? PanwSupportPortal::cspId( $csp ) : '' );
        $rows = array();
        $choices = array();
        foreach( $p->devices() as $d )
        {
            $r = self::row( $d, $p->supportAccountId );
            $choices[] = array( 'value' => $r['serial'], 'label' => implode( ' - ', array_filter( array( $r['serial'], $r['model'], $r['name'] ), 'strlen' ) ) );
            if( ( $serial === '' || strcasecmp( $r['serial'], $serial ) === 0 ) && ( $search === '' || strpos( mb_strtolower( implode( ' ', array_filter( $r, 'is_scalar' ) ) ), $search ) !== FALSE ) )
                $rows[] = array_intersect_key( $r, $this->columns() );
        }
        return array( 'total' => count( $rows ), 'rows' => array_slice( $rows, $offset, $limit ), 'key' => $p->session(),
            'choices' => array( 'csp' => $p->accountChoices(), 'serial' => $choices ), 'info' => array( 'csp' => $p->supportAccountId ) );
    }

    /**
     * one device of the Devices page as a row; 'licence_list' (not a column): the licences of the device - id, name,
     * auth code, until, perpetual, trial, file (a licence file can be downloaded)
     */
    public static function row( array $d, string $csp ): array
    {
        $t = array( 'PanwSupportPortal', 'text' );
        $list = array();
        $lines = array();
        $auth = array();
        $first = '';
        foreach( (array)( $d['Licenses'] ?? array() ) as $l )
        {
            if( !is_array( $l ) )
                continue;
            $name = $t( $l['LicenseNameDisplay'] ?? '' ) !== '' ? $t( $l['LicenseNameDisplay'] ) : $t( $l['LicenseName'] ?? $l['LicenseFeaturesName'] ?? '' );
            $until = PanwSupportPortal::day( $l['ExpirationDate'] ?? '' );
            $perpetual = !empty( $l['IsPerpetual'] );
            $file = !empty( $l['HasLicenseKey'] ) && ( !array_key_exists( 'AllowDownload', $l ) || !empty( $l['AllowDownload'] ) ) && (int)( $l['Id'] ?? 0 ) > 0;
            $list[] = array( 'id' => (int)( $l['Id'] ?? 0 ), 'name' => $name, 'auth_code' => $t( $l['AuthorizationCode'] ?? '' ), 'until' => $until,
                'perpetual' => $perpetual, 'trial' => !empty( $l['IsTrial'] ), 'file' => $file );
            $lines[] = $name . ( $perpetual ? ' - perpetual' : ( $until !== '' ? ' - until ' . $until : '' ) ) . ( !empty( $l['IsTrial'] ) ? ' (trial)' : '' );
            if( ( $a = $t( $l['AuthorizationCode'] ?? '' ) ) !== '' )
                $auth[$a] = TRUE;
            if( !$perpetual && preg_match( '/^\d{4}-\d\d-\d\d$/', $until ) && ( $first === '' || $until < $first ) )
                $first = $until;
        }
        $city = trim( $t( $d['PostalCode'] ?? '' ) . ' ' . $t( $d['City'] ?? '' ) );
        $address = implode( ', ', array_filter( array( $t( $d['Address1'] ?? '' ), $t( $d['Address2'] ?? '' ), $city, $t( $d['RegionState'] ?? '' ),
            $t( $d['Country'] ?? $d['CountryId'] ?? '' ) ), 'strlen' ) );
        return array( 'serial' => $t( $d['SerialNumber'] ?? '' ), 'model' => $t( $d['ModelName'] ?? '' ), 'name' => $t( $d['DeviceName'] ?? '' ),
            'group' => $t( $d['Group'] ?? '' ), 'panos' => $t( $d['PanOsVersion'] ?? '' ), 'licences' => implode( "\n", $lines ),
            'files' => count( array_filter( $list, function( $l ) { return $l['file']; } ) ), 'auth_codes' => implode( "\n", array_keys( $auth ) ),
            'expires' => $first, 'tag' => $t( $d['DeviceTag'] ?? '' ), 'asc' => $t( $d['ASCName'] ?? '' ), 'address' => $address, 'csp' => $csp,
            'licence_list' => $list );
    }
}
