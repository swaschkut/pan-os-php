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
 * The customer support portal (support.paloaltonetworks.com) with the user's own sign-in (PanwSso) - read only.
 *
 * There is no public API: the pages of the portal call JSON endpoints under /api/ with a bearer token that the server
 * writes into the HTML of every portal page (var result = unescapeHTML('{"AccessToken":…,"RefreshToken":…}')), next to
 * the userAccountId of the user and the supportAccountId (CSP account) of the page. So: a portal page of the CSP
 * account → the token and the ids → the endpoints. Every call names the CSP account - it is always chosen by the user.
 * See todo/config-viewer-panw-data-and-live.md, B0.
 */
class PanwSupportPortal
{
    const HOST = 'support.paloaltonetworks.com';
    /** the page that asks for the sign-in (the SAML application of the portal) */
    const URL = 'https://support.paloaltonetworks.com/SupportAccount/MyAccount';
    const BASE = 'https://support.paloaltonetworks.com';

    /** @var PanwSso */
    private $sso;
    /** @var string */
    private $token;
    /** @var string */
    public $userAccountId;
    /** @var string the CSP account of the page */
    public $supportAccountId;
    /** @var array the CSP accounts of the user the page lists: list of array( id, name ) (may be empty) */
    public $accounts = array();

    private function __construct( PanwSso $sso, string $token, string $user, string $csp, array $accounts )
    {
        $this->sso = $sso;
        $this->token = $token;
        $this->userAccountId = $user;
        $this->supportAccountId = $csp;
        $this->accounts = $accounts;
    }

    /** a CSP account id: digits */
    public static function cspId( string $csp ): string
    {
        $csp = trim( $csp );
        if( !preg_match( '/^[0-9]{1,15}$/', $csp ) )
            throw new InvalidArgumentException( 'CSP account: the number of the account (Account Selector of the portal)' );
        return $csp;
    }

    /**
     * opens the portal for a CSP account with the session of the sign-in ($session: PanwSso::session()); $csp '' :
     * the default account of the user. Throws RuntimeException when not signed in (or the page has changed).
     */
    public static function open( PanwSso $sso, string $csp = '' ): self
    {
        $page = $sso->open( self::URL . ( $csp !== '' ? '/' . self::cspId( $csp ) : '' ) );
        if( $page === null )
            throw new RuntimeException( 'support portal: not signed in - sign in for the support portal (Account, Palo Alto Networks sign-in: Support portal)' );
        $p = self::page( $page[3] );
        PanwSso::traceNote( array( 'note' => 'portal page ' . PanwSso::traceUrl( $page[1] ), 'token' => $p !== null,
            'marks' => self::marks( $page[3] ), 'accounts' => $p !== null ? count( $p['accounts'] ) : null ) );
        if( $p === null )
            throw new RuntimeException( 'support portal: not signed in for the portal (its page has no token) - sign in for the support portal' );
        if( $csp !== '' && $p['csp'] !== '' && $p['csp'] !== $csp )
            throw new RuntimeException( 'support portal: CSP account ' . $csp . ' is not one of yours (the portal opened ' . $p['csp'] . ')' );
        $portal = new self( $sso, $p['token'], $p['user'], $csp !== '' ? $csp : $p['csp'], $p['accounts'] );
        // the accounts of the user (Account, My Accounts - the Account Selector): every CSP account the user can open
        try
        {
            $list = $portal->accountList();
            if( count( $list ) )
                $portal->accounts = array_map( function( $a ) { return array( 'id' => $a['id'], 'name' => $a['name'] ); }, $list );
        }
        catch( RuntimeException $e )
        {
            PanwSso::traceNote( array( 'note' => 'the account list failed: ' . mb_substr( $e->getMessage(), 0, 200 ) ) );
        }
        if( $csp !== '' && count( $portal->accounts ) && !in_array( $csp, array_column( $portal->accounts, 'id' ), TRUE ) )
            throw new RuntimeException( 'support portal: CSP account ' . $csp . ' is not one of yours (Account, My Accounts)' );
        return $portal;
    }

    /** the CSP accounts of the user as My Accounts lists them (GET /api/AccountApi/ChangeAccount, pages from 1): id, name, type, roles, mfa */
    public function accountList(): array
    {
        $out = array();
        for( $page = 1; $page <= 50; $page++ )
        {
            $j = $this->api( 'GET', '/api/AccountApi/ChangeAccount', array( 'page' => (string)$page, 'pageSize' => '100', 'userAccountId' => $this->userAccountId,
                'supportAccountId' => $this->supportAccountId ) );
            $list = $j['Data'] ?? $j['data'] ?? null;
            if( !is_array( $list ) )
                throw new RuntimeException( 'support portal: the account list has no accounts (the portal may have changed)' );
            foreach( $list as $a )
                if( is_array( $a ) && ( $id = self::text( $a['SupportAccountId'] ?? '' ) ) !== '' )
                    $out[$id] = array( 'id' => $id, 'name' => self::text( $a['CompanyName'] ?? '' ), 'type' => self::text( $a['Type'] ?? '' ),
                        'roles' => implode( "\n", array_filter( array_map( 'trim', preg_split( '/\s*[,;]\s*|\n/', self::text( $a['Roles'] ?? '' ) ) ), 'strlen' ) ),
                        'mfa' => array_key_exists( 'IsMfaEnabled', $a ) ? ( !empty( $a['IsMfaEnabled'] ) ? 'yes' : 'no' ) . ( self::text( $a['MfaStatus'] ?? '' ) !== '' ? ' (' . self::text( $a['MfaStatus'] ) . ')' : '' ) : '' );
            $total = (int)( $j['Total'] ?? $j['total'] ?? count( $out ) );
            if( count( $list ) === 0 || count( $out ) >= $total )
                break;
        }
        return array_values( $out );
    }

    /**
     * what a portal page tells: token (AccessToken), user (userAccountId), csp (supportAccountId), accounts; null: no
     * token in the page (not signed in)
     */
    public static function page( string $html ): ?array
    {
        if( !preg_match( "#var\s+result\s*=\s*unescapeHTML\(\s*'([^']*)'\s*\)#", $html, $m ) )
            return null;
        $j = json_decode( html_entity_decode( $m[1], ENT_QUOTES | ENT_HTML5 ), TRUE );
        $token = is_array( $j ) && is_string( $j['AccessToken'] ?? null ) ? $j['AccessToken'] : '';
        if( !preg_match( '/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/', $token ) )
            return null;
        $user = preg_match( "#userAccountId\s*:\s*'([0-9]+)'#", $html, $u ) ? $u[1] : '';
        $csp = preg_match( "#supportAccountId\s*:\s*'([0-9]+)'#", $html, $c ) ? $c[1] : '';
        if( $user === '' || $user === '0' )
            return null;
        // the account selector: options "<id> - <name>" where the page has them as markup
        $accounts = array();
        if( preg_match_all( '#<option[^>]*\bvalue="([0-9]{1,15})"[^>]*>\s*([^<]{1,200})</option>#i', $html, $o, PREG_SET_ORDER ) )
            foreach( $o as $x )
                $accounts[$x[1]] = array( 'id' => $x[1], 'name' => trim( html_entity_decode( $x[2], ENT_QUOTES | ENT_HTML5 ) ) );
        return array( 'token' => $token, 'user' => $user, 'csp' => $csp, 'accounts' => array_values( $accounts ) );
    }

    /** the CSP accounts as offers of a drop-down (value / label); at least the account of the page */
    public function accountChoices(): array
    {
        $out = array();
        foreach( $this->accounts as $a )
            $out[$a['id']] = array( 'value' => $a['id'], 'label' => strpos( $a['name'], $a['id'] ) === 0 ? $a['name'] : $a['id'] . ' - ' . $a['name']
                . ( $a['id'] === $this->supportAccountId ? ' (this one)' : '' ) );
        if( $this->supportAccountId !== '' && !isset( $out[$this->supportAccountId] ) )
            $out[$this->supportAccountId] = array( 'value' => $this->supportAccountId, 'label' => $this->supportAccountId );
        return array_values( $out );
    }

    /** troubleshooting: what a portal page holds (yes / no, counts - no values) */
    public static function marks( string $html ): array
    {
        return array( 'bytes' => strlen( $html ), 'title' => preg_match( '#<title>([^<]{0,80})#i', $html, $m ) ? trim( html_entity_decode( $m[1] ) ) : '',
            'unescapeHTML result' => (bool)preg_match( "#var\s+result\s*=\s*unescapeHTML#", $html ),
            'AccessToken' => strpos( $html, 'AccessToken' ) !== FALSE, 'userAccountId' => (bool)preg_match( "#userAccountId\s*:\s*'[1-9][0-9]*'#", $html ),
            'supportAccountId' => (bool)preg_match( "#supportAccountId\s*:\s*'[0-9]+'#", $html ),
            'option tags' => preg_match_all( '#<option\b#i', $html ), 'sign-in form' => stripos( $html, 'okta' ) !== FALSE || stripos( $html, 'stateToken' ) !== FALSE );
    }

    /** the session of the sign-in afterwards (the cookies change) */
    public function session(): string
    {
        return $this->sso->session();
    }

    /**
     * an endpoint of the portal: GET (query) or POST (JSON body); the answer as array (the JSON, mostly {data: …}).
     * Throws RuntimeException (HTTP error, no JSON).
     */
    public function api( string $method, string $path, array $query = array(), ?array $body = null ): array
    {
        if( !preg_match( '#^/api/[A-Za-z0-9/_-]+$#', $path ) )
            throw new InvalidArgumentException( 'support portal: not an endpoint: ' . $path );
        $url = self::BASE . $path . ( count( $query ) ? '?' . http_build_query( $query ) : '' );
        $h = array( 'Accept: application/json, text/plain, */*', 'Authorization: Bearer ' . $this->token, 'Referer: ' . self::BASE . '/' );
        if( $body !== null )
            $h[] = 'Content-Type: application/json';
        // an empty body is an empty JSON object {} (json_encode of an empty PHP array would give [])
        $r = $this->sso->request( $method, $url, $h, $body !== null ? ( count( $body ) ? json_encode( $body, JSON_UNESCAPED_SLASHES ) : '{}' ) : null, FALSE );
        if( $r[0] === 401 || $r[0] === 403 )
            throw new RuntimeException( 'support portal: ' . $path . ' refused (HTTP ' . $r[0] . ') - sign in again, or the CSP account is not yours' );
        $j = json_decode( $r[3], TRUE );
        if( $r[0] !== 200 || !is_array( $j ) )
        {
            // what came instead (troubleshooting): the type and the title of a page - no content
            $type = '';
            foreach( $r[2] as $l )
                if( stripos( $l, 'content-type:' ) === 0 )
                    $type = trim( substr( $l, 13 ) );
            $title = preg_match( '#<title>([^<]{0,80})#i', (string)$r[3], $m ) ? trim( html_entity_decode( $m[1] ) ) : '';
            PanwSso::traceNote( array( 'note' => 'no JSON from ' . $path, 'status' => $r[0], 'type' => $type, 'bytes' => strlen( (string)$r[3] ), 'title' => $title,
                'final' => PanwSso::traceUrl( $r[1] ) ) );
            throw new RuntimeException( 'support portal: ' . $path . ' answered HTTP ' . $r[0] . ( is_array( $j ) ? '' : ' (no JSON' . ( $title !== '' ? ': page "' . $title . '"' : '' )
                . ( $type !== '' ? ', ' . $type : '' ) . ' - the portal may have changed)' ) );
        }
        return $j;
    }

    /**
     * several endpoints at once (PanwSso::requestMany, up to $parallel at a time): list of array( method, path, query,
     * body ) - the answers in the same order, each the JSON (array) or a RuntimeException
     */
    public function apiMany( array $calls, int $parallel = 8 ): array
    {
        $reqs = array();
        foreach( $calls as $i => $c )
        {
            list( $method, $path, $query, $body ) = $c + array( 'GET', '', array(), null );
            if( !preg_match( '#^/api/[A-Za-z0-9/_-]+$#', $path ) )
                throw new InvalidArgumentException( 'support portal: not an endpoint: ' . $path );
            $h = array( 'Accept: application/json, text/plain, */*', 'Authorization: Bearer ' . $this->token, 'Referer: ' . self::BASE . '/' );
            if( $body !== null )
                $h[] = 'Content-Type: application/json';
            $reqs[$i] = array( $method, self::BASE . $path . ( count( (array)$query ) ? '?' . http_build_query( $query ) : '' ), $h,
                $body !== null ? ( count( $body ) ? json_encode( $body, JSON_UNESCAPED_SLASHES ) : '{}' ) : null );
        }
        $out = array();
        foreach( $this->sso->requestMany( $reqs, $parallel ) as $i => $r )
        {
            if( $r instanceof Throwable )
            {
                $out[$i] = $r instanceof RuntimeException ? $r : new RuntimeException( $r->getMessage() );
                continue;
            }
            $j = json_decode( (string)$r[3], TRUE );
            $out[$i] = $r[0] === 200 && is_array( $j ) ? $j : new RuntimeException( 'support portal: ' . $calls[$i][1] . ' answered HTTP ' . $r[0] . ( is_array( $j ) ? '' : ' (no JSON)' ) );
        }
        return $out;
    }

    // ------------------------------------------------------------------ Products → Devices: the licences per device

    /** @var string|null the anti-forgery token of the Devices page (its form) */
    private $formToken = null;

    /**
     * the Devices page (Products → Devices) of the CSP account: its rows come from a POST of the page's grid
     * (/SupportAccount/ProductionDevices/<csp>, form fields with the anti-forgery token of the page) → {Data, Total};
     * each row has Licenses[] (Id, AuthorizationCode, LicenseName, ExpirationDate, HasLicenseKey, AllowDownload, …).
     * $page from 1. Answers array( rows, total ).
     */
    public function devicesPage( int $page, int $size = 50, string $search = '' ): array
    {
        $csp = self::cspId( $this->supportAccountId );
        if( $this->formToken === null )
        {
            $r = $this->sso->request( 'GET', self::BASE . '/SupportAccount/Devices/' . $csp, array( 'Accept: text/html' ) );
            if( !preg_match( '#name="__RequestVerificationToken"[^>]*value="([^"]+)"#', (string)$r[3], $m )
                && !preg_match( '#value="([^"]+)"[^>]*name="__RequestVerificationToken"#', (string)$r[3], $m ) )
            {
                PanwSso::traceNote( array( 'note' => 'devices page without its form token', 'status' => $r[0], 'final' => PanwSso::traceUrl( $r[1] ), 'marks' => self::marks( (string)$r[3] ) ) );
                throw new RuntimeException( 'support portal: the Devices page has no form token (not signed in, or the portal has changed)' );
            }
            $this->formToken = html_entity_decode( $m[1], ENT_QUOTES | ENT_HTML5 );
        }
        $body = http_build_query( array( '__RequestVerificationToken' => $this->formToken, 'searchField' => $search !== '' ? 'SerialNumber' : '', 'searchValue' => $search,
            'hideExpiredLicenses' => 'False', 'sort' => '', 'page' => max( 1, $page ), 'pageSize' => max( 1, min( 100, $size ) ), 'group' => '', 'filter' => '' ) );
        $r = $this->sso->request( 'POST', self::BASE . '/SupportAccount/ProductionDevices/' . $csp, array( 'Accept: application/json, text/javascript, */*',
            'Content-Type: application/x-www-form-urlencoded; charset=UTF-8', 'X-Requested-With: XMLHttpRequest', 'Referer: ' . self::BASE . '/SupportAccount/Devices/' . $csp ), $body, FALSE );
        $j = json_decode( (string)$r[3], TRUE );
        if( $r[0] !== 200 || !is_array( $j ) || !is_array( $j['Data'] ?? null ) )
        {
            PanwSso::traceNote( array( 'note' => 'no device rows', 'status' => $r[0], 'bytes' => strlen( (string)$r[3] ), 'keys' => is_array( $j ) ? array_keys( $j ) : null ) );
            throw new RuntimeException( 'support portal: the device list answered HTTP ' . $r[0] . ( is_array( $j ) ? ' without rows' : ' (no JSON - the portal may have changed)' ) );
        }
        return array( $j['Data'], (int)( $j['Total'] ?? count( $j['Data'] ) ) );
    }

    /** every device of the CSP account (Products → Devices, 50 a page) */
    public function devices(): array
    {
        $out = array();
        for( $page = 1; $page <= 200; $page++ )
        {
            list( $rows, $total ) = $this->devicesPage( $page, 50 );
            foreach( $rows as $r )
                if( is_array( $r ) )
                    $out[] = $r;
            if( count( $rows ) === 0 || count( $out ) >= $total )
                break;
        }
        return $out;
    }

    /**
     * the licence file of a licence (GET /License/DownloadLicenseKey?licenseId=<Id of Licenses[] of a device>):
     * array( file name, content ). The file is what a firewall without internet gets uploaded (Device → Licenses →
     * Manually upload license key).
     */
    public function licenceFile( int $id ): array
    {
        if( $id <= 0 )
            throw new InvalidArgumentException( 'support portal: licence id' );
        $r = $this->sso->request( 'GET', self::BASE . '/License/DownloadLicenseKey?licenseId=' . $id, array( 'Accept: */*', 'Referer: ' . self::BASE . '/SupportAccount/Devices/'
            . self::cspId( $this->supportAccountId ) ), null, FALSE );
        $name = '';
        $type = '';
        foreach( $r[2] as $l )
        {
            if( stripos( $l, 'content-disposition:' ) === 0 && preg_match( '#filename\*?=(?:UTF-8\'\')?"?([^";]+)"?#i', $l, $m ) )
                $name = basename( rawurldecode( trim( $m[1] ) ) );
            if( stripos( $l, 'content-type:' ) === 0 )
                $type = strtolower( trim( substr( $l, 13 ) ) );
        }
        $body = (string)$r[3];
        if( $r[0] !== 200 || $body === '' || strpos( $type, 'text/html' ) === 0 || stripos( ltrim( $body ), '<!DOCTYPE html' ) === 0 || stripos( ltrim( $body ), '<html' ) === 0 )
        {
            PanwSso::traceNote( array( 'note' => 'no licence file', 'status' => $r[0], 'type' => $type, 'bytes' => strlen( $body ), 'final' => PanwSso::traceUrl( $r[1] ) ) );
            throw new RuntimeException( 'support portal: licence ' . $id . ': no file (HTTP ' . $r[0] . ( $type !== '' ? ', ' . $type : '' ) . ') - not signed in, or no licence key to download' );
        }
        if( !preg_match( '/^[A-Za-z0-9._ ()+-]{1,120}$/', $name ) )
            $name = 'licence-' . $id . '.key';
        return array( $name, $body );
    }

    // ------------------------------------------------------------------ Updates: software and dynamic updates

    /** the kinds of the Updates page: software (PAN-OS, GlobalProtect, plug-ins, … of the account's platforms), dynamic (content) */
    const UPDATE_KINDS = array( 'software' => 'SOFTWARE', 'dynamic' => 'CONTENT' );

    /**
     * the choices of the Updates page for a kind (software: the platforms / products of the account's devices; dynamic:
     * Apps + Threats, Antivirus, WildFire, …): list of array( label, value, ContentType, Platform, Product,
     * MinVersionRequired, MaxVersionRequired, hasMultipleReleaseTypes )
     */
    public function updateTypes( string $kind ): array
    {
        $ct = self::UPDATE_KINDS[strtolower( $kind )] ?? null;
        if( $ct === null )
            throw new InvalidArgumentException( 'support portal: kind software or dynamic' );
        $j = $this->api( 'POST', '/api/contentupdates/GetContentUpdatesFilters', array(), array( 'SupportAccountId' => $this->supportAccountId,
            'UserAccountId' => $this->userAccountId, 'ContentType' => $ct, 'additionalFilter' => null ) );
        $list = isset( $j['data'] ) && is_array( $j['data'] ) ? $j['data'] : $j;
        $out = array();
        foreach( $list as $t )
            if( is_array( $t ) && isset( $t['label'] ) )
                $out[] = $t;
        return $out;
    }

    /**
     * the files of one type of the Updates page ($type: an entry of updateTypes()); $release 'all' or 'preferred'
     * (software with several release types): list of array( versionNumber, releaseDate, releaseType, fileName,
     * FolderName, fileSize, shA256Checksum, mD5Checksum, releaseNotes, contentType, label, … )
     */
    public function updateFiles( string $kind, array $type, string $release = 'all' ): array
    {
        $ct = self::UPDATE_KINDS[strtolower( $kind )] ?? null;
        if( $ct === null )
            throw new InvalidArgumentException( 'support portal: kind software or dynamic' );
        $b = array( 'SupportAccountId' => $this->supportAccountId, 'UserAccountId' => $this->userAccountId );
        if( $ct === 'SOFTWARE' )
            $b += array( 'ContentType' => 'SOFTWARE', 'Platform' => $type['Platform'] ?? null, 'Product' => $type['Product'] ?? null,
                'hasMultipleReleaseTypes' => !empty( $type['hasMultipleReleaseTypes'] ), 'label' => $type['label'] ?? '',
                'releaseType' => strtolower( $release ) === 'preferred' && !empty( $type['hasMultipleReleaseTypes'] ) ? 'Preferred' : 'All' );
        else
            $b += array( 'ContentType' => $type['ContentType'] ?? '', 'MinVersionRequired' => (string)( $type['MinVersionRequired'] ?? '' ),
                'MaxVersionRequired' => (string)( $type['MaxVersionRequired'] ?? '' ), 'label' => $type['label'] ?? '', 'releaseType' => 'All' );
        $j = $this->api( 'POST', '/api/contentupdates/GetContentUpdates', array(), $b );
        $list = isset( $j['data'] ) && is_array( $j['data'] ) ? $j['data'] : $j;
        $out = array();
        foreach( $list as $f )
            if( is_array( $f ) && isset( $f['fileName'] ) )
                $out[] = $f;
        return $out;
    }

    /**
     * the address to download a file of the Updates page (POST /api/ExternalServices/GetDownloadUrl - as the page: the
     * ids after an & of the path): a signed address of downloads.paloaltonetworks.com, valid a short time - never shown,
     * never stored
     */
    public function downloadUrl( string $kind, array $type, array $file ): string
    {
        $software = strtolower( $kind ) === 'software';
        // as the page (recorded 2026-12-08): a dynamic update by the kind of its entry (contentType CONTENT, VIRUS,
        // WILDFIRE, …) and the folder of the same name in lower case (Apps + Threats: content, Antivirus: virus,
        // WildFire: wildfire) - FolderName of the entry is empty
        $ct = 'SOFTWARE';
        if( !$software )
        {
            $ct = strtoupper( trim( (string)( $file['contentType'] ?? '' ) ) );
            if( $ct === '' )
                $ct = strtoupper( trim( (string)( $type['ContentType'] ?? '' ) ) ) === 'CONTENTS' || trim( (string)( $type['ContentType'] ?? '' ) ) === '' ? 'CONTENT' : strtoupper( trim( (string)$type['ContentType'] ) );
            // Apps + Threats: the type is CONTENTS, the request (recorded) CONTENT / folder content
            if( $ct === 'CONTENTS' )
                $ct = 'CONTENT';
            if( !preg_match( '/^[A-Z0-9_-]{1,40}$/', $ct ) )
                throw new RuntimeException( 'support portal: unknown kind of update "' . $ct . '" for ' . $file['fileName'] );
        }
        $folder = trim( (string)( $file['FolderName'] ?? '' ) );
        if( $folder === '' )
            $folder = $software ? 'software' : strtolower( $ct );
        $b = array( 'FileName' => (string)$file['fileName'], 'FolderName' => $folder, 'Platform' => $type['Platform'] ?? null, 'Product' => $type['Product'] ?? null,
            'ContentType' => $ct );
        if( !$software )
            $b['Label'] = (string)( $type['label'] ?? '' );
        // as the page (recorded 2026-12-08): the ids in the query
        $url = self::BASE . '/api/ExternalServices/GetDownloadUrl?' . http_build_query( array( 'userAccountId' => $this->userAccountId, 'supportAccountId' => $this->supportAccountId ) );
        $r = $this->sso->request( 'POST', $url, array( 'Accept: application/json, text/plain, */*', 'Authorization: Bearer ' . $this->token, 'Referer: ' . self::BASE . '/',
            'Content-Type: application/json' ), json_encode( $b, JSON_UNESCAPED_SLASHES ), FALSE );
        $j = json_decode( (string)$r[3], TRUE );
        $u = is_array( $j ) ? (string)( $j['DownloadUrl'] ?? $j['downloadUrl'] ?? '' ) : '';
        if( $r[0] !== 200 || empty( $j['Success'] ?? $j['success'] ?? FALSE ) || !preg_match( '#^https://downloads\.paloaltonetworks\.com/#', $u ) )
        {
            // the reason of the portal (its message, without numbers / addresses) - for the run.log
            $why = '';
            foreach( array( 'Message', 'message', 'Error', 'error', 'ErrorMessage', 'errorMessage', 'title' ) as $k )
                if( is_array( $j ) && is_string( $j[$k] ?? null ) && trim( $j[$k] ) !== '' )
                {
                    $why = trim( preg_replace( array( '#https?://\S+#', '/\d{5,}/' ), array( '<address>', '<number>' ), mb_substr( $j[$k], 0, 200 ) ) );
                    break;
                }
            throw new RuntimeException( 'support portal: no download address for ' . $file['fileName'] . ' (HTTP ' . $r[0] . ( $why !== '' ? ': ' . $why : '' ) . ')'
                . ( $r[0] === 403 || ( $r[0] === 200 && $why === '' ) ? ' - your account may not be entitled to it' : '' ) );
        }
        return $u;
    }

    /** a value of an answer as text (scalars; lists joined) */
    public static function text( $v ): string
    {
        if( is_bool( $v ) )
            return $v ? 'yes' : 'no';
        if( is_scalar( $v ) )
            return trim( (string)$v );
        if( is_array( $v ) )
            return implode( ', ', array_filter( array_map( array( 'PanwSupportPortal', 'text' ), $v ), 'strlen' ) );
        return '';
    }

    /** a date of the portal (2026-06-13T00:00:00, 6/13/2026, …) as YYYY-MM-DD where it can be read, else as given */
    public static function day( $v ): string
    {
        $s = self::text( $v );
        // ASP.NET JSON: /Date(1781308800000)/
        if( preg_match( '#^/Date\((-?\d+)[^)]*\)/$#', $s, $m ) )
            return gmdate( 'Y-m-d', (int)( (int)$m[1] / 1000 ) );
        if( preg_match( '/^(\d{4}-\d\d-\d\d)/', $s, $m ) )
            return $m[1];
        if( preg_match( '#^(\d{1,2})/(\d{1,2})/(\d{4})#', $s, $m ) )
            return sprintf( '%04d-%02d-%02d', $m[3], $m[1], $m[2] );
        return $s;
    }
}
