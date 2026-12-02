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
 * PANW data source: the assets of a CSP account of the support portal (Products → Assets) with the user's own sign-in -
 * serial number, model, name, the licences with their auth codes and dates, the support, the address (location).
 * Read only. Live: every query asks the portal (nothing is kept by the installation - the data belong to the user's
 * account and are shown to that user only). See PanwSupportPortal.
 */
class PanwDataSupportAssets extends PanwDataSource
{
    /** the asset list is read in pages of */
    const PAGE = 100;
    /** at most this many assets per query (the portal is asked once per asset for licences and address) */
    const MAX = 2000;

    public function id(): string
    {
        return 'support-assets';
    }

    public function title(): string
    {
        return 'Support portal: assets';
    }

    public function group(): string
    {
        return 'Support portal (sign-in)';
    }

    public function label(): string
    {
        return 'Assets';
    }

    public function description(): string
    {
        return 'The assets of a CSP account in the customer support portal (Products, Assets) with your Palo Alto Networks sign-in: '
            . 'serial number, model, name, licences with auth code and dates, support, address. Read only; shown to you only.';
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
        return array( 'serial' => 'Serial number', 'model' => 'Model', 'name' => 'Asset name', 'type' => 'Asset type', 'sku' => 'SKU',
            'support' => 'Support', 'licences' => 'Licences (status, until)', 'auth_codes' => 'Auth codes', 'expires' => 'First expiry',
            'address' => 'Address', 'csp' => 'CSP account' );
    }

    public function filters(): array
    {
        return array(
            // 'list': the offers come with the answer (choices) - the accounts of the user, the assets of the account
            'csp' => array( 'label' => 'CSP account', 'kind' => 'text', 'list' => TRUE, 'empty' => 'your default account' ),
            'serial' => array( 'label' => 'Firewall / asset (serial - model - name)', 'kind' => 'text', 'list' => TRUE, 'empty' => 'all assets' ),
            'q' => array( 'label' => 'Search (serial, name, model)', 'kind' => 'text' ),
            'details' => array( 'label' => 'Licences and address', 'kind' => 'choice', 'choices' => array( 'no', 'yes' ), 'required' => TRUE,
                'labels' => array( 'the list (fast; one asset chosen: with licences and address)', 'every asset with licences and address (slow)' ) ),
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

    /** $key: the session of the sign-in (PanwSso::session()) */
    public function query( array $q, string $key, callable $request, int $offset, int $limit ): array
    {
        $csp = trim( is_string( $q['csp'] ?? null ) ? $q['csp'] : '' );
        $serial = trim( is_string( $q['serial'] ?? null ) ? $q['serial'] : '' );
        $search = trim( is_string( $q['q'] ?? null ) ? $q['q'] : '' );
        if( mb_strlen( $search ) > 100 || preg_match( '/[\x00-\x1F]/', $search ) )
            throw new InvalidArgumentException( 'Search: at most 100 characters' );
        if( $serial !== '' && !preg_match( '/^[A-Za-z0-9._-]{1,64}$/', $serial ) )
            throw new InvalidArgumentException( 'Firewall / asset: a serial number' );
        $sso = new PanwSso( $key );
        $p = PanwSupportPortal::open( $sso, $csp !== '' ? PanwSupportPortal::cspId( $csp ) : '' );
        $all = self::assets( $p, '' );
        $assets = $all;
        if( $search !== '' )
        {
            $s = mb_strtolower( $search );
            $assets = array_values( array_filter( $assets, function( $a ) use ( $s ) {
                return strpos( mb_strtolower( PanwSupportPortal::text( $a['serial_number'] ?? '' ) . ' ' . PanwSupportPortal::text( $a['model_name'] ?? '' ) . ' '
                    . PanwSupportPortal::text( $a['name'] ?? '' ) ), $s ) !== FALSE; } ) );
        }
        if( $serial !== '' )
            $assets = array_values( array_filter( $assets, function( $a ) use ( $serial ) { return strcasecmp( PanwSupportPortal::text( $a['serial_number'] ?? '' ), $serial ) === 0; } ) );
        // licences and address: for one asset chosen, or every asset when asked for (two requests per asset - slow)
        $details = $serial !== '' || ( $q['details'] ?? 'no' ) === 'yes';
        $rows = array();
        foreach( array_slice( $assets, $offset, $limit ) as $a )
            $rows[] = self::row( $p, $a, $details );
        $offers = array();
        foreach( $all as $a )
            $offers[] = array( 'value' => PanwSupportPortal::text( $a['serial_number'] ?? '' ), 'group' => PanwSupportPortal::text( $a['type_name'] ?? '' ),
                'label' => implode( ' - ', array_filter( array( PanwSupportPortal::text( $a['serial_number'] ?? '' ), PanwSupportPortal::text( $a['model_name'] ?? '' ),
                    PanwSupportPortal::text( $a['name'] ?? '' ) ), 'strlen' ) ) );
        return array( 'total' => count( $assets ), 'rows' => $rows, 'key' => $p->session(),
            'choices' => array( 'csp' => $p->accountChoices(), 'serial' => $offers ),
            'info' => array( 'csp' => $p->supportAccountId, 'accounts' => $p->accounts ) );
    }

    /**
     * every asset of the account (GetAssetData in pages). Whether the portal counts the pages from 0 or 1 is not known for
     * sure: pages are read until the total is reached, or two pages in a row bring nothing new (by serial number)
     */
    public static function assets( PanwSupportPortal $p, string $search = '' ): array
    {
        $out = array();
        $total = null;
        $idle = 0;
        for( $index = 0; $index < intdiv( self::MAX, self::PAGE ) + 3; $index++ )
        {
            $j = $p->api( 'POST', '/api/NetworkSecurity/GetAssetData', array( 'userAccountId' => $p->userAccountId ), array(
                'support_account_id' => $p->supportAccountId, 'user_account_id' => $p->userAccountId, 'family_id' => null, 'sort_by' => null,
                'index' => $index, 'size' => self::PAGE, 'search_text' => $search ) );
            $list = $j['data']['assets'] ?? null;
            if( !is_array( $list ) )
                throw new RuntimeException( 'support portal: the asset list has no assets (the portal may have changed)' );
            $total = (int)( $j['data']['total_count'] ?? count( $list ) );
            $new = 0;
            foreach( $list as $a )
                if( is_array( $a ) && ( $sn = PanwSupportPortal::text( $a['serial_number'] ?? '' ) ) !== '' && !isset( $out[$sn] ) )
                {
                    $out[$sn] = $a;
                    $new++;
                }
            $idle = $new === 0 ? $idle + 1 : 0;
            if( $idle >= 2 || count( $out ) >= $total || count( $out ) >= self::MAX )
                break;
        }
        return array_values( $out );
    }

    /** one asset as a row: with $details the licences (GetAssetLicense) and the address (GetAssetDetails) */
    public static function row( PanwSupportPortal $p, array $a, bool $details ): array
    {
        $row = self::baseRow( $p->supportAccountId, $a );
        if( !$details || $row['serial'] === '' )
            return $row;
        $calls = self::detailCalls( $p, $a );
        return self::withDetails( $row, $p->api( ...$calls[0] ), $p->api( ...$calls[1] ) );
    }

    /** the row of an asset of the list (GetAssetData) - without licences and address */
    public static function baseRow( string $csp, array $a ): array
    {
        $t = array( 'PanwSupportPortal', 'text' );
        return array( 'serial' => $t( $a['serial_number'] ?? '' ), 'model' => $t( $a['model_name'] ?? '' ), 'name' => $t( $a['name'] ?? '' ),
            'type' => trim( $t( $a['type_name'] ?? '' ) . ( $t( $a['category_name'] ?? '' ) !== '' ? ' (' . $t( $a['category_name'] ) . ')' : '' ) ),
            'sku' => $t( $a['sku'] ?? '' ), 'support' => $t( $a['entitlement_type'] ?? '' ), 'licences' => '', 'auth_codes' => '', 'expires' => '',
            'address' => '', 'csp' => $csp );
    }

    /** the two calls of the details of an asset: licences (GetAssetLicense) and details with the address (GetAssetDetails) */
    public static function detailCalls( PanwSupportPortal $p, array $a ): array
    {
        $sn = PanwSupportPortal::text( $a['serial_number'] ?? '' );
        return array(
            array( 'GET', '/api/AssetLicenseApi/GetAssetLicense', array( 'userAccountId' => $p->userAccountId, 'supportAccountId' => $p->supportAccountId,
                'categoryId' => (string)(int)( $a['category_id'] ?? 1 ), 'serialNumber' => $sn ), null ),
            array( 'POST', '/api/NetworkSecurity/GetAssetDetails', array( 'userAccountId' => $p->userAccountId ), array(
                'support_account_id' => $p->supportAccountId, 'user_account_id' => $p->userAccountId, 'serial_number' => $sn, 'type_id' => (int)( $a['type_id'] ?? 0 ) ) ),
        );
    }

    /** a row with the answers of the two detail calls: licences (one per line), auth codes, first expiry, support, address */
    public static function withDetails( array $row, array $lic, array $d ): array
    {
        $t = array( 'PanwSupportPortal', 'text' );
        $lines = $codes = array();
        $first = '';
        foreach( (array)( $lic['data']['licenses'] ?? array() ) as $l )
        {
            if( !is_array( $l ) )
                continue;
            $until = !empty( $l['is_perpetual'] ) ? 'perpetual' : PanwSupportPortal::day( $l['expiration_date'] ?? '' );
            $lines[] = trim( $t( $l['feature_name'] ?? $l['description'] ?? '' ) . ( !empty( $l['is_trial_license'] ) || !empty( $l['trialLicense'] ) ? ' (trial)' : '' )
                . ' - ' . $t( $l['status'] ?? '' ) . ( $until !== '' ? ', ' . $until : '' ) );
            if( ( $c = $t( $l['authorization_code'] ?? '' ) ) !== '' )
                $codes[$c] = $c;
            if( preg_match( '/^\d{4}-\d\d-\d\d$/', $until ) && ( $first === '' || $until < $first ) )
                $first = $until;
        }
        if( $t( $lic['data']['support_type'] ?? '' ) !== '' )
            $row['support'] = $t( $lic['data']['support_type'] ) . ( !empty( $lic['data']['has_four_hour_support'] ) ? ' (4 h)' : '' );
        $row['licences'] = implode( "\n", $lines );
        $row['auth_codes'] = implode( "\n", $codes );
        $row['expires'] = $first;
        $row['address'] = self::address( (array)( $d['data']['form_fields'] ?? array() ) );
        return $row;
    }

    /** the address of the form fields of GetAssetDetails (location: country, region, city, zipcode, address1, address2) */
    public static function address( array $fields ): string
    {
        foreach( $fields as $f )
        {
            if( !is_array( $f ) || ( $f['field'] ?? '' ) !== 'location' )
                continue;
            if( is_string( $f['value'] ?? null ) )
                return trim( $f['value'] );
            $v = array();
            foreach( (array)( $f['value'] ?? array() ) as $x )
                if( is_array( $x ) && isset( $x['field'] ) )
                    $v[(string)$x['field']] = PanwSupportPortal::text( $x['value'] ?? '' );
            $street = trim( ( $v['address1'] ?? '' ) . ( ( $v['address2'] ?? '' ) !== '' ? ', ' . $v['address2'] : '' ), ', ' );
            $town = trim( ( $v['zipcode'] ?? '' ) . ' ' . ( $v['city'] ?? '' ) );
            return implode( ', ', array_filter( array( $street, $town, $v['region'] ?? '', $v['country'] ?? '' ), 'strlen' ) );
        }
        return '';
    }
}
