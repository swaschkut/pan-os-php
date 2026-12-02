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
 * Tests only: a stand-in of the customer support portal (synthetic data - no customer): the page with the token in
 * its HTML, the JSON endpoints of the assets, licences, asset details and members. State in $GLOBALS['portalMock'] (or
 * the file of PANOSPHP_PANW_PORTAL_MOCK_STATE): signed (bool), assets (count), base (first page index 0 / 1), calls.
 * Returns the client for PanwSso: function( method, url, headers, body ): array( status, header lines, body ).
 */
function portalMock(): callable
{
    return function( string $method, string $url, array $headers, ?string $body ): array {
        $file = getenv( 'PANOSPHP_PANW_PORTAL_MOCK_STATE' );
        $st = is_string( $file ) && $file !== '' ? json_decode( (string)file_get_contents( $file ), TRUE ) : ( $GLOBALS['portalMock'] ?? array() );
        $st += array( 'signed' => TRUE, 'assets' => 3, 'base' => 0, 'calls' => array() );
        $u = parse_url( $url );
        $path = $u['path'] ?? '/';
        parse_str( $u['query'] ?? '', $q );
        $json = function( $data ) { return array( 200, array( 'Content-Type: application/json' ), json_encode( $data ) ); };
        $auth = '';
        foreach( $headers as $h )
            if( stripos( $h, 'authorization:' ) === 0 )
                $auth = trim( substr( $h, 14 ) );
        $st['calls'][] = array( $method, $path, $q, $body !== null ? json_decode( $body, TRUE ) : null, $auth !== '' );
        $out = null;
        if( ( $u['host'] ?? '' ) === 'sso.paloaltonetworks.com' )
            $out = array( 200, array(), '<html>sign in</html>' );
        elseif( preg_match( '#^/SupportAccount/MyAccount(/(\d+))?$#', $path, $m ) )
        {
            $csp = $m[2] ?? '';
            if( !$st['signed'] )
                $out = array( 302, array( 'Location: https://sso.paloaltonetworks.com/app/panw-ciam_csp_1/x/sso/saml' ), '' );
            else
            {
                $shown = in_array( $csp, array( '', '222', '333' ), TRUE ) ? ( $csp === '' ? '222' : $csp ) : '222';
                $tok = htmlspecialchars( json_encode( array( 'AccessToken' => 'aaa.bbb.ccc', 'RefreshToken' => 'rrr' ) ), ENT_QUOTES );
                $out = array( 200, array( 'Set-Cookie: ASP.NET_SessionId=s1; path=/; secure; HttpOnly' ), "<html><select><option value=\"222\">222 - ACME Lab(Default)</option><option value=\"333\">333 - ACME Two</option></select>"
                    . "<script>var result = unescapeHTML('" . $tok . "'); var jwtTokenResponse = JSON.parse(result); var portalData = { email: unescapeHTML('user@example.com'), "
                    . "supportAccountId: '" . $shown . "', userAccountId: '111', };</script></html>" );
            }
        }
        elseif( strpos( $path, '/api/' ) === 0 && $auth !== 'Bearer aaa.bbb.ccc' )
            $out = array( 401, array(), '' );
        elseif( $path === '/api/NetworkSecurity/GetAssetData' )
        {
            $b = json_decode( (string)$body, TRUE );
            $all = array();
            for( $i = 1; $i <= $st['assets']; $i++ )
                $all[] = array( 'category_id' => 1, 'category_name' => 'NGFW', 'type_id' => 7, 'type_name' => 'PA Series', 'model_id' => 9, 'model_name' => 'PA-3220',
                    'name' => 'fw-' . $i, 'serial_number' => sprintf( '0123456789%02d', $i ), 'support_account_id' => (int)$b['support_account_id'], 'sku' => 'PAN-PA-3220',
                    'entitlement_type' => 'Premium', 'device_id' => $i );
            $page = max( 0, (int)$b['index'] - (int)$st['base'] );
            $out = $json( array( 'data' => array( 'assets' => array_slice( $all, $page * (int)$b['size'], (int)$b['size'] ), 'total_count' => count( $all ) ) ) );
        }
        elseif( $path === '/api/AssetLicenseApi/GetAssetLicense' )
            $out = $json( array( 'data' => array( 'serial_number' => $q['serialNumber'], 'support_type' => 'Premium', 'has_four_hour_support' => FALSE, 'licenses' => array(
                array( 'feature_name' => 'Threat Prevention', 'status' => 'Active', 'authorization_code' => 'I1234567', 'expiration_date' => '2027-06-13T00:00:00', 'is_perpetual' => FALSE, 'is_trial_license' => FALSE ),
                array( 'feature_name' => 'Virtual Systems', 'status' => 'Active', 'authorization_code' => 'I7654321', 'expiration_date' => '', 'is_perpetual' => TRUE, 'is_trial_license' => FALSE ),
                array( 'feature_name' => 'Premium Support', 'status' => 'Expired', 'authorization_code' => 'I1234567', 'expiration_date' => '6/1/2024', 'is_perpetual' => FALSE, 'is_trial_license' => TRUE ) ) ) ) );
        elseif( $path === '/api/NetworkSecurity/GetAssetDetails' )
            $out = $json( array( 'data' => array( 'form_fields' => array( array( 'field' => 'name', 'label' => 'Asset Name', 'type' => 'text' ),
                array( 'field' => 'location', 'label' => 'Location', 'type' => 'location', 'value' => array(
                    array( 'field' => 'country', 'label' => 'Country', 'value' => 'DE' ), array( 'field' => 'region', 'label' => 'Region', 'value' => 'BY' ),
                    array( 'field' => 'city', 'label' => 'City', 'value' => 'Example City' ), array( 'field' => 'zipcode', 'label' => 'ZipCode', 'value' => '12345' ),
                    array( 'field' => 'address1', 'label' => 'Address 1', 'value' => 'Example Street 1' ), array( 'field' => 'address2', 'label' => 'Address 2', 'value' => '' ) ) ) ) ) ) );
        elseif( $path === '/api/AccountApi/ChangeAccount' )
            $out = $json( array( 'Total' => 2, 'Data' => (int)( $q['page'] ?? 0 ) !== 1 ? array() : array(
                array( 'SupportAccountId' => 222, 'CompanyName' => 'ACME Lab', 'Type' => 'Customer', 'AccountTypeId' => 1, 'Roles' => 'Super User, Standard User', 'IsMfaEnabled' => TRUE, 'MfaStatus' => 'Enabled' ),
                array( 'SupportAccountId' => 333, 'CompanyName' => 'ACME Two', 'Type' => 'Customer', 'AccountTypeId' => 1, 'Roles' => 'Super User', 'IsMfaEnabled' => FALSE, 'MfaStatus' => '' ) ) ) );
        elseif( $path === '/api/UserProfile/ManageUsers' && ( $q['action'] ?? '' ) === 'Get' && !isset( json_decode( (string)$body, TRUE )['requestParameters']['page'] ) )
            $out = array( 200, array( 'Content-Type: text/html' ), '<html><head><title>Error</title></head></html>' );
        elseif( $path === '/api/UserProfile/ManageUsers' && ( $q['action'] ?? '' ) === 'Get' )
            $out = $json( array( 'data' => array( 'totalElementsCount' => 2, 'totalPages' => 1, 'membership' => array(
                array( 'displayName' => 'Ann Example', 'email' => 'ann@example.com', 'membershipStatus' => 'Active', 'isMfaEnabled' => TRUE, 'activationDate' => '2022-02-15T00:00:00',
                    'lastLoginDate' => '2026-12-02T08:00:00', 'description' => 'admin', 'isDefaultAccount' => TRUE, 'membershipRoles' => array( array( 'roleName' => 'Super User' ), array( 'roleName' => 'Standard User' ) ) ),
                array( 'firstName' => 'Bob', 'lastName' => 'Example', 'email' => 'bob@example.com', 'membershipStatus' => 'Active', 'isMfaEnabled' => FALSE,
                    'activationDate' => '2023-01-01T00:00:00', 'lastLoginDate' => '', 'description' => '', 'isDefaultAccount' => FALSE, 'membershipRoles' => array( 'Standard User' ) ) ) ) ) );
        else
            $out = array( 404, array(), 'not found' );
        if( is_string( $file ) && $file !== '' )
            file_put_contents( $file, json_encode( $st ) );
        else
            $GLOBALS['portalMock'] = $st;
        return $out;
    };
}

return portalMock();
