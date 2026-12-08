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
 * Sign-in at the single sign-on of Palo Alto Networks (sso.paloaltonetworks.com, Okta Identity Engine) for the web pages
 * that need the customer account (Threat Vault website, later support.paloaltonetworks.com) - with the user name and the
 * password of the user and the second factor the user enters himself (a code by email or of an authenticator app).
 *
 *   $sso = new PanwSso();                                  // or new PanwSso( $session ) - cookies of an earlier sign-in
 *   $st = $sso->start( 'https://threatvault.paloaltonetworks.com/', $user, $password );
 *     // $st['step']: 'done' (signed in, also: the session still holds), 'select' ($st['options']: id / label of the
 *     // second factors), 'code' (a code was sent / is asked: $st['label'])
 *   $st = $sso->select( $st, $optionId );                  // -> 'code'
 *   $st = $sso->answer( $st, $code );                      // -> 'done'
 *   $session = $sso->session();                            // the cookies (sso1.<base64>) - kept by the caller (key store), never shown
 *
 * Between the steps the caller keeps $st (it holds the cookies and the state handle of the sign-in - a secret: kept like a
 * key). The steps follow what the answers of the sign-in offer ("remediation"), nothing is guessed. Only https addresses
 * of paloaltonetworks.com are followed. Errors: RuntimeException with the message of the sign-in (wrong password, wrong
 * code), never with the password or a cookie in the text.
 */
class PanwSso
{
    const SSO_HOST = 'sso.paloaltonetworks.com';
    const HOST_RE = '#^https://([a-z0-9-]+\.)*paloaltonetworks\.com(:443)?(/|$)#i';
    const IDX_TYPE = 'application/json; okta-version=1.0.0';
    const REDIRECTS = 15;

    /** the applications the sign-in is for (each has its own SAML application; the session of sso.paloaltonetworks.com is shared) */
    const APPS = array(
        'threat-vault' => array( 'title' => 'Threat Vault website', 'url' => 'https://threatvault.paloaltonetworks.com/' ),
        'support-portal' => array( 'title' => 'Customer support portal', 'url' => 'https://support.paloaltonetworks.com/SupportAccount/MyAccount' ),
    );

    /**
     * troubleshooting: when an array, every request is noted (PanwSso::traceNote): method, host and path (the values of
     * the query masked), status, time, size, type of the answer, the field names of a JSON answer - never a header, a
     * cookie, a token, a password or a value of an answer. Notes of the callers (e.g. what a portal page holds) as well.
     */
    public static $trace = null;

    /** a note of the troubleshooting (when on) */
    public static function traceNote( array $e ): void
    {
        if( is_array( self::$trace ) && count( self::$trace ) < 400 )
            self::$trace[] = $e;
    }

    /** the field names of a JSON value (no values): keys, lists as [first element], depth 4 */
    public static function shape( $v, int $d = 0 )
    {
        if( $d > 4 )
            return '...';
        if( is_array( $v ) )
        {
            if( array_keys( $v ) === range( 0, count( $v ) - 1 ) )
                return count( $v ) ? array( self::shape( $v[0], $d + 1 ), 'n=' . count( $v ) ) : array();
            $out = array();
            foreach( array_slice( $v, 0, 60, TRUE ) as $k => $x )
                $out[(string)$k] = self::shape( $x, $d + 1 );
            return $out;
        }
        return $v === null ? 'null' : gettype( $v );
    }

    /** a request done, for the troubleshooting (when on): no header, no value */
    private function traceResponse( string $method, string $url, ?string $body, int $status, array $lines, string $out, float $t0 ): void
    {
        if( !is_array( self::$trace ) )
            return;
        $type = '';
        foreach( $lines as $l )
            if( stripos( $l, 'content-type:' ) === 0 )
                $type = trim( substr( $l, 13 ) );
        $j = json_decode( $out, TRUE );
        self::traceNote( array( 'request' => $method . ' ' . self::traceUrl( $url ), 'status' => $status, 'ms' => (int)round( ( microtime( TRUE ) - $t0 ) * 1000 ),
            'bytes' => strlen( $out ), 'type' => $type, 'sent' => $body !== null ? ( is_array( $bj = json_decode( $body, TRUE ) ) ? self::shape( $bj ) : 'form (' . strlen( $body ) . ' bytes)' ) : null,
            'answer' => is_array( $j ) ? self::shape( $j ) : null ) );
    }

    /** an address for the troubleshooting: host and path, the values of the query masked */
    public static function traceUrl( string $url ): string
    {
        $u = parse_url( $url );
        $q = array();
        parse_str( (string)( $u['query'] ?? '' ), $qq );
        foreach( array_keys( $qq ) as $k )
            $q[] = $k . '=…';
        return ( $u['host'] ?? '' ) . preg_replace( '#/\d{4,}#', '/<n>', (string)( $u['path'] ?? '' ) ) . ( count( $q ) ? '?' . implode( '&', $q ) : '' );
    }

    /** the page that asks for the sign-in of an application (APPS) */
    public static function appUrl( string $app ): string
    {
        if( !isset( self::APPS[$app] ) )
            throw new InvalidArgumentException( 'sign-in for: ' . implode( ', ', array_keys( self::APPS ) ) );
        return self::APPS[$app]['url'];
    }

    /** @var callable|null tests: function( string $method, string $url, array $headers, ?string $body ): array( status, header lines, body ) */
    public static $testClient = null;

    /** @var array list of array( domain, path, name, value, expires (0: session), hostOnly ) */
    private $cookies = array();

    /** @var callable */
    private $http;

    /** @var bool the HTTP client of pan-os-php (requestMany: several at once) */
    private $multi = FALSE;

    public function __construct( ?string $session = null, ?callable $http = null )
    {
        $test = $http ?? self::$testClient ?? self::envTestClient();
        $this->multi = $test === null;
        $this->http = $test ?? self::client();
        // sso1.<base64 of the JSON> (the key store of pan-os-php keeps one line host:key - no ':' of JSON in it)
        if( $session !== null && strpos( $session, 'sso1.' ) === 0 )
            $session = (string)base64_decode( substr( $session, 5 ), TRUE );
        $j = $session !== null && $session !== '' ? json_decode( $session, TRUE ) : null;
        if( is_array( $j ) && isset( $j['cookies'] ) && is_array( $j['cookies'] ) )
            $this->cookies = self::validCookies( $j['cookies'] );
    }

    /** the cookies of the sign-in and of the pages (sso1.<base64 of JSON>) - keep it like a key */
    public function session(): string
    {
        $now = time();
        $keep = array_values( array_filter( $this->cookies, function( $c ) use ( $now ) { return $c[4] === 0 || $c[4] > $now; } ) );
        return 'sso1.' . base64_encode( json_encode( array( 'cookies' => $keep ), JSON_UNESCAPED_SLASHES ) );
    }

    // ------------------------------------------------------------------ HTTP with cookies

    /** tests only: PANOSPHP_PANW_SSO_TEST=<PHP file that returns the client> (a stand-in of the sign-in and the pages) */
    private static function envTestClient(): ?callable
    {
        static $c = null;
        $f = getenv( 'PANOSPHP_PANW_SSO_TEST' );
        if( !is_string( $f ) || $f === '' || !is_file( $f ) )
            return null;
        if( $c === null )
            $c = require $f;
        return is_callable( $c ) ? $c : null;
    }

    /** curl: one request, no redirect, every header line (Set-Cookie more than once) */
    public static function client( int $timeout = 30, int $maxBytes = 20971520 ): callable
    {
        return function( string $method, string $url, array $headers, ?string $body ) use ( $timeout, $maxBytes ): array {
            $res = array();
            $ch = self::curlHandle( $method, $url, $headers, $body, $timeout, $maxBytes, $res );
            $ok = curl_exec( $ch );
            $status = (int)curl_getinfo( $ch, CURLINFO_RESPONSE_CODE );
            $err = curl_error( $ch );
            if( $ok === FALSE )
                throw new RuntimeException( parse_url( $url, PHP_URL_HOST ) . ': ' . $err );
            return array( $status, $res['lines'], $res['out'] );
        };
    }

    /** a curl handle of a request (https of paloaltonetworks.com only); $res gets 'lines' (header lines) and 'out' (body) */
    private static function curlHandle( string $method, string $url, array $headers, ?string $body, int $timeout, int $maxBytes, array &$res )
    {
        if( !preg_match( self::HOST_RE, $url ) )
            throw new RuntimeException( 'only https addresses of paloaltonetworks.com' );
        $res = array( 'lines' => array(), 'out' => '' );
        $ch = curl_init( $url );
        $opt = array( CURLOPT_FOLLOWLOCATION => FALSE, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_SSL_VERIFYPEER => TRUE, CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_CONNECTTIMEOUT => 15, CURLOPT_TIMEOUT => $timeout, CURLOPT_USERAGENT => 'Mozilla/5.0 (pan-os-php)', CURLOPT_ENCODING => '',
            CURLOPT_HTTPHEADER => $headers, CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HEADERFUNCTION => function( $ch, $line ) use ( &$res ) {
                if( preg_match( '#^HTTP/#', $line ) )
                    $res['lines'] = array();
                elseif( trim( $line ) !== '' )
                    $res['lines'][] = rtrim( $line, "\r\n" );
                return strlen( $line );
            },
            CURLOPT_WRITEFUNCTION => function( $ch, $chunk ) use ( &$res, $maxBytes ) {
                $res['out'] .= $chunk;
                return strlen( $res['out'] ) > $maxBytes ? 0 : strlen( $chunk );
            } );
        if( $body !== null )
            $opt[CURLOPT_POSTFIELDS] = $body;
        curl_setopt_array( $ch, $opt );
        return $ch;
    }

    /**
     * several requests at once (no redirects followed): list of array( method, url, headers, body ) - answers in the same
     * order, each array( status, url, header lines, body ) or a RuntimeException. With the HTTP client of pan-os-php up to
     * $parallel at a time (curl_multi); with another client (tests) one after the other.
     */
    public function requestMany( array $reqs, int $parallel = 8 ): array
    {
        $out = array();
        if( !$this->multi )
        {
            foreach( $reqs as $i => $r )
                try
                {
                    $out[$i] = $this->request( $r[0], $r[1], $r[2] ?? array(), $r[3] ?? null, FALSE );
                }
                catch( RuntimeException $e )
                {
                    $out[$i] = $e;
                }
            return $out;
        }
        $mh = curl_multi_init();
        $queue = array_keys( $reqs );
        $active = array();
        $add = function() use ( &$queue, &$active, $reqs, $mh, &$out ) {
            $i = array_shift( $queue );
            $r = $reqs[$i];
            $h = $r[2] ?? array();
            if( ( $c = $this->cookieHeader( $r[1] ) ) !== null )
                $h[] = $c;
            try
            {
                $res = array();
                $ch = self::curlHandle( $r[0], $r[1], $h, $r[3] ?? null, 60, 20971520, $res );
            }
            catch( RuntimeException $e )
            {
                $out[$i] = $e;
                return;
            }
            curl_multi_add_handle( $mh, $ch );
            $active[(int)$ch] = array( $i, $ch, &$res, microtime( TRUE ) );
        };
        while( count( $queue ) || count( $active ) )
        {
            while( count( $queue ) && count( $active ) < max( 1, $parallel ) )
                $add();
            do
                $st = curl_multi_exec( $mh, $running );
            while( $st === CURLM_CALL_MULTI_PERFORM );
            while( ( $info = curl_multi_info_read( $mh ) ) !== FALSE )
            {
                $ch = $info['handle'];
                $a = $active[(int)$ch];
                unset( $active[(int)$ch] );
                list( $i, , $res, $t0 ) = array( $a[0], $a[1], $a[2], $a[3] );
                $r = $reqs[$i];
                if( $info['result'] !== CURLE_OK )
                    $out[$i] = new RuntimeException( parse_url( $r[1], PHP_URL_HOST ) . ': ' . curl_error( $ch ) );
                else
                {
                    $status = (int)curl_getinfo( $ch, CURLINFO_RESPONSE_CODE );
                    $this->storeCookies( $r[1], $res['lines'] );
                    $out[$i] = array( $status, $r[1], $res['lines'], $res['out'] );
                    $this->traceResponse( $r[0], $r[1], $r[3] ?? null, $status, $res['lines'], $res['out'], $t0 );
                }
                curl_multi_remove_handle( $mh, $ch );
            }
            if( count( $active ) )
                curl_multi_select( $mh, 1.0 );
        }
        curl_multi_close( $mh );
        ksort( $out );
        return $out;
    }

    private static function validCookies( array $list ): array
    {
        $out = array();
        foreach( $list as $c )
            if( is_array( $c ) && count( $c ) === 6 && is_string( $c[0] ) && is_string( $c[2] ) && is_string( $c[3] ) && preg_match( '/(^|\.)paloaltonetworks\.com$/i', $c[0] ) )
                $out[] = array( strtolower( $c[0] ), is_string( $c[1] ) ? $c[1] : '/', $c[2], $c[3], (int)$c[4], (bool)$c[5] );
        return $out;
    }

    private function cookieHeader( string $url ): ?string
    {
        $host = strtolower( (string)parse_url( $url, PHP_URL_HOST ) );
        $path = (string)( parse_url( $url, PHP_URL_PATH ) ?: '/' );
        $now = time();
        $pairs = array();
        foreach( $this->cookies as $c )
        {
            if( $c[4] !== 0 && $c[4] <= $now )
                continue;
            $domainOk = $c[5] ? $host === $c[0] : ( $host === $c[0] || substr( $host, -strlen( '.' . $c[0] ) ) === '.' . $c[0] );
            if( $domainOk && strpos( $path, rtrim( $c[1], '/' ) ) === 0 )
                $pairs[] = $c[2] . '=' . $c[3];
        }
        return count( $pairs ) ? 'Cookie: ' . implode( '; ', $pairs ) : null;
    }

    private function storeCookies( string $url, array $lines ): void
    {
        $host = strtolower( (string)parse_url( $url, PHP_URL_HOST ) );
        foreach( $lines as $l )
        {
            if( stripos( $l, 'set-cookie:' ) !== 0 )
                continue;
            $parts = array_map( 'trim', explode( ';', substr( $l, 11 ) ) );
            $nv = explode( '=', (string)array_shift( $parts ), 2 );
            if( count( $nv ) !== 2 || $nv[0] === '' )
                continue;
            $domain = $host;
            $hostOnly = TRUE;
            $path = '/';
            $expires = 0;
            foreach( $parts as $p )
            {
                $kv = explode( '=', $p, 2 );
                $k = strtolower( trim( $kv[0] ) );
                $v = trim( $kv[1] ?? '' );
                if( $k === 'domain' && $v !== '' )
                {
                    $d = strtolower( ltrim( $v, '.' ) );
                    // only the host itself or a domain it belongs to (never another site)
                    if( $d === $host || substr( $host, -strlen( '.' . $d ) ) === '.' . $d )
                    {
                        $domain = $d;
                        $hostOnly = FALSE;
                    }
                }
                elseif( $k === 'path' && $v !== '' )
                    $path = $v;
                elseif( $k === 'max-age' && is_numeric( $v ) )
                    $expires = (int)$v <= 0 ? 1 : time() + (int)$v;
                elseif( $k === 'expires' && $expires === 0 && ( $t = strtotime( $v ) ) !== FALSE )
                    $expires = max( 1, $t );
            }
            $this->cookies = array_values( array_filter( $this->cookies, function( $c ) use ( $domain, $path, $nv ) {
                return !( $c[0] === $domain && $c[1] === $path && $c[2] === $nv[0] );
            } ) );
            if( $expires !== 1 && ( $expires === 0 || $expires > time() ) )
                $this->cookies[] = array( $domain, $path, $nv[0], $nv[1], $expires, $hostOnly );
        }
    }

    /**
     * a large file into $path (software images: up to some GB) - streamed, not in memory: only https of
     * downloads.paloaltonetworks.com (a signed address of the support portal, no cookies sent), written to <path>.part
     * and renamed when complete; $sha256 (of the Updates page): checked, a wrong file is removed. Answers the bytes.
     * $progress( bytes so far, bytes in all or 0 ) now and then. The test client (tests) gives the whole body at once.
     */
    public function download( string $url, string $path, ?string $sha256 = null, ?callable $progress = null ): int
    {
        if( !preg_match( '#^https://downloads\.paloaltonetworks\.com/#', $url ) )
            throw new RuntimeException( 'download: only https of downloads.paloaltonetworks.com' );
        $part = $path . '.part';
        $dir = dirname( $path );
        if( !is_dir( $dir ) && !@mkdir( $dir, 0750, TRUE ) && !is_dir( $dir ) )
            throw new RuntimeException( 'download: ' . $dir . ' can not be made' );
        $fh = fopen( $part, 'wb' );
        if( $fh === FALSE )
            throw new RuntimeException( 'download: ' . $part . ' can not be written' );
        $status = 0;
        try
        {
            if( !$this->multi )
            {
                list( $status, , $out ) = ( $this->http )( 'GET', $url, array(), null );
                fwrite( $fh, (string)$out );
            }
            else
            {
                $ch = curl_init( $url );
                $last = 0;
                curl_setopt_array( $ch, array( CURLOPT_FOLLOWLOCATION => FALSE, CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_SSL_VERIFYPEER => TRUE, CURLOPT_SSL_VERIFYHOST => 2,
                    CURLOPT_CONNECTTIMEOUT => 15, CURLOPT_TIMEOUT => 6 * 3600, CURLOPT_LOW_SPEED_LIMIT => 1024, CURLOPT_LOW_SPEED_TIME => 120,
                    CURLOPT_USERAGENT => 'Mozilla/5.0 (pan-os-php)', CURLOPT_FILE => $fh, CURLOPT_NOPROGRESS => $progress === null,
                    CURLOPT_XFERINFOFUNCTION => function( $ch, $total, $now ) use ( $progress, &$last ) {
                        if( $progress !== null && ( $now - $last >= 52428800 || ( $total > 0 && $now === $total ) ) )
                        {
                            $last = $now;
                            $progress( (int)$now, (int)$total );
                        }
                        return 0;
                    } ) );
                $ok = curl_exec( $ch );
                $status = (int)curl_getinfo( $ch, CURLINFO_RESPONSE_CODE );
                $err = curl_error( $ch );
                curl_close( $ch );
                if( $ok === FALSE )
                    throw new RuntimeException( 'download: ' . $err );
            }
        }
        catch( Throwable $e )
        {
            fclose( $fh );
            @unlink( $part );
            throw $e instanceof RuntimeException ? $e : new RuntimeException( $e->getMessage() );
        }
        fclose( $fh );
        if( $status !== 200 )
        {
            @unlink( $part );
            throw new RuntimeException( 'download: HTTP ' . $status . ' (the address of the portal is valid a short time only - ask for it again)' );
        }
        if( $sha256 !== null && $sha256 !== '' && strcasecmp( (string)hash_file( 'sha256', $part ), trim( $sha256 ) ) !== 0 )
        {
            @unlink( $part );
            throw new RuntimeException( 'download: the SHA-256 of ' . basename( $path ) . ' is not the one of the portal - removed' );
        }
        $bytes = (int)filesize( $part );
        if( !rename( $part, $path ) )
        {
            @unlink( $part );
            throw new RuntimeException( 'download: ' . $path . ' can not be written' );
        }
        return $bytes;
    }

    /**
     * a request with the cookies; redirects (3xx) are followed (GET), only to https paloaltonetworks.com.
     * @return array( status, final url, header lines, body )
     */
    public function request( string $method, string $url, array $headers = array(), ?string $body = null, bool $follow = TRUE ): array
    {
        for( $i = 0; $i <= self::REDIRECTS; $i++ )
        {
            if( !preg_match( self::HOST_RE, $url ) )
                throw new RuntimeException( 'the sign-in led to ' . (string)parse_url( $url, PHP_URL_HOST ) . ' - only paloaltonetworks.com is followed' );
            $h = $headers;
            if( ( $c = $this->cookieHeader( $url ) ) !== null )
                $h[] = $c;
            $t0 = microtime( TRUE );
            list( $status, $lines, $out ) = ( $this->http )( $method, $url, $h, $body );
            $this->traceResponse( $method, $url, $body, $status, $lines, (string)$out, $t0 );
            $this->storeCookies( $url, $lines );
            $loc = null;
            foreach( $lines as $l )
                if( stripos( $l, 'location:' ) === 0 )
                    $loc = trim( substr( $l, 9 ) );
            if( !$follow || $status < 300 || $status >= 400 || $loc === null )
                return array( $status, $url, $lines, $out );
            $url = self::resolve( $url, $loc );
            $method = 'GET';
            $body = null;
            $headers = array_values( array_filter( $headers, function( $x ) { return stripos( $x, 'content-type:' ) !== 0; } ) );
        }
        throw new RuntimeException( 'too many redirects' );
    }

    private static function resolve( string $base, string $loc ): string
    {
        if( preg_match( '#^https?://#i', $loc ) )
            return $loc;
        $b = parse_url( $base );
        if( strpos( $loc, '//' ) === 0 )
            return 'https:' . $loc;
        if( $loc !== '' && $loc[0] === '/' )
            return 'https://' . $b['host'] . $loc;
        $dir = preg_replace( '#/[^/]*$#', '/', $b['path'] ?? '/' );
        return 'https://' . $b['host'] . $dir . $loc;
    }

    /**
     * an HTML page with a form that posts a SAMLResponse (the answer of the sign-in for the page): posted, redirects
     * followed. @return the answer of the page, or null when the page is no such form
     */
    public function postSamlForm( string $html, string $pageUrl ): ?array
    {
        if( stripos( $html, 'SAMLResponse' ) === FALSE || !preg_match( '#<form\b[^>]*\baction="([^"]+)"#i', $html, $m ) )
            return null;
        $action = self::resolve( $pageUrl, html_entity_decode( $m[1], ENT_QUOTES | ENT_HTML5 ) );
        $fields = array();
        preg_match_all( '#<input\b[^>]*>#i', $html, $inputs );
        foreach( $inputs[0] as $in )
            if( preg_match( '#\bname="([^"]+)"#i', $in, $n ) && preg_match( '#\bvalue="([^"]*)"#i', $in, $v ) )
                $fields[html_entity_decode( $n[1], ENT_QUOTES | ENT_HTML5 )] = html_entity_decode( $v[1], ENT_QUOTES | ENT_HTML5 );
        if( !isset( $fields['SAMLResponse'] ) )
            return null;
        return $this->request( 'POST', $action, array( 'Content-Type: application/x-www-form-urlencoded' ), http_build_query( $fields ) );
    }

    /**
     * opens a page of an application: signed in (session, or the sign-in still holds: the SAML answer is posted) - the
     * answer of the page; not signed in - null (the sign-in page is shown: $login gets its URL and HTML)
     */
    public function open( string $appUrl, ?array &$login = null ): ?array
    {
        $appHost = strtolower( (string)parse_url( $appUrl, PHP_URL_HOST ) );
        $r = $this->request( 'GET', $appUrl );
        for( $i = 0; $i < 3; $i++ )
        {
            if( strtolower( (string)parse_url( $r[1], PHP_URL_HOST ) ) === $appHost && $r[0] < 400 )
                return $r;
            $next = $this->postSamlForm( $r[3], $r[1] );
            if( $next === null )
                break;
            $r = $next;
        }
        $login = array( 'url' => $r[1], 'html' => $r[3], 'status' => $r[0] );
        return null;
    }

    // ------------------------------------------------------------------ sign-in (Okta Identity Engine)

    private function idx( string $href, array $body ): array
    {
        if( !preg_match( '#^https://' . preg_quote( self::SSO_HOST, '#' ) . '/idp/idx/#', $href ) )
            throw new RuntimeException( 'unexpected step of the sign-in: ' . (string)parse_url( $href, PHP_URL_HOST ) . (string)parse_url( $href, PHP_URL_PATH ) );
        $r = $this->request( 'POST', $href, array( 'Accept: ' . self::IDX_TYPE, 'Content-Type: ' . self::IDX_TYPE ), json_encode( $body ), FALSE );
        $j = json_decode( $r[3], TRUE );
        if( !is_array( $j ) )
            throw new RuntimeException( 'the sign-in answered HTTP ' . $r[0] . ' without data' );
        $msgs = array();
        foreach( (array)( $j['messages']['value'] ?? array() ) as $m )
            if( ( $m['class'] ?? '' ) === 'ERROR' && is_string( $m['message'] ?? null ) )
                $msgs[] = $m['message'];
        // a field with an error (e.g. wrong code) sits in the remediation
        foreach( (array)( $j['remediation']['value'] ?? array() ) as $rem )
            foreach( self::flatFields( (array)( $rem['value'] ?? array() ) ) as $f )
                foreach( (array)( $f['messages']['value'] ?? array() ) as $m )
                    if( ( $m['class'] ?? '' ) === 'ERROR' && is_string( $m['message'] ?? null ) )
                        $msgs[] = $m['message'];
        if( count( $msgs ) && !isset( $j['success'] ) )
            throw new RuntimeException( 'sign-in: ' . implode( '; ', array_unique( $msgs ) ) );
        return $j;
    }

    private static function flatFields( array $fields ): array
    {
        $out = array();
        foreach( $fields as $f )
        {
            if( !is_array( $f ) )
                continue;
            $out[] = $f;
            if( isset( $f['form']['value'] ) && is_array( $f['form']['value'] ) )
                $out = array_merge( $out, self::flatFields( $f['form']['value'] ) );
        }
        return $out;
    }

    private static function remediation( array $j, string $name ): ?array
    {
        foreach( (array)( $j['remediation']['value'] ?? array() ) as $r )
            if( ( $r['name'] ?? '' ) === $name && is_string( $r['href'] ?? null ) )
                return $r;
        return null;
    }

    /** the type of the authenticator a challenge asks for (password, email, app, …) */
    private static function challengeType( array $j ): string
    {
        return (string)( $j['currentAuthenticatorEnrollment']['value']['type'] ?? $j['currentAuthenticator']['value']['type'] ?? '' );
    }

    private static function challengeLabel( array $j ): string
    {
        $v = $j['currentAuthenticatorEnrollment']['value'] ?? $j['currentAuthenticator']['value'] ?? array();
        $label = (string)( $v['displayName'] ?? $v['type'] ?? 'code' );
        $to = (string)( $v['profile']['email'] ?? $v['profile']['phoneNumber'] ?? '' );
        return $label . ( $to !== '' ? ' (' . $to . ')' : '' );
    }

    /** the state handle of the sign-in page (the page holds it as stateToken in its script) */
    private static function stateToken( string $html ): ?string
    {
        if( !preg_match( '/stateToken["\']?\s*[:=]\s*["\']([^"\']+)["\']/', $html, $m ) )
            return null;
        // the page writes it as a JavaScript string: \x2D, -
        return (string)preg_replace_callback( '/\\\\x([0-9a-fA-F]{2})|\\\\u([0-9a-fA-F]{4})/', function( $x ) {
            return mb_chr( hexdec( $x[1] !== '' ? $x[1] : $x[2] ), 'UTF-8' );
        }, $m[1] );
    }

    /** the state between the steps (the caller keeps it like a key) */
    private function state( string $step, string $appUrl, array $j, array $extra = array() ): array
    {
        return array( 'step' => $step, 'app' => $appUrl, 'cookies' => $this->cookies, 'idx' => array( 'stateHandle' => $j['stateHandle'] ?? null,
            'remediation' => $j['remediation'] ?? null, 'currentAuthenticatorEnrollment' => $j['currentAuthenticatorEnrollment'] ?? null,
            'currentAuthenticator' => $j['currentAuthenticator'] ?? null ) ) + $extra;
    }

    private function restore( array $st ): array
    {
        $this->cookies = self::validCookies( (array)( $st['cookies'] ?? array() ) );
        return (array)( $st['idx'] ?? array() );
    }

    /** sign in to $appUrl with user name and password; the second factor follows (select / answer) */
    public function start( string $appUrl, string $user, string $password ): array
    {
        if( $user === '' || $password === '' )
            throw new RuntimeException( 'sign-in: user name and password needed' );
        if( $this->open( $appUrl, $login ) !== null )
            return array( 'step' => 'done', 'app' => $appUrl );
        if( strtolower( (string)parse_url( $login['url'], PHP_URL_HOST ) ) !== self::SSO_HOST || ( $token = self::stateToken( $login['html'] ) ) === null )
            throw new RuntimeException( 'sign-in: the page of ' . parse_url( $appUrl, PHP_URL_HOST ) . ' led to no sign-in page of ' . self::SSO_HOST . ' (it may have changed)' );
        $j = $this->idx( 'https://' . self::SSO_HOST . '/idp/idx/introspect', array( 'stateToken' => $token ) );
        return $this->advance( $appUrl, $j, $user, $password );
    }

    /** answers what the sign-in asks for until it needs the user (second factor) or is done */
    private function advance( string $appUrl, array $j, string $user = '', string $password = '' ): array
    {
        for( $i = 0; $i < 8; $i++ )
        {
            if( isset( $j['success']['href'] ) )
                return $this->finish( $appUrl, (string)$j['success']['href'] );
            $sh = $j['stateHandle'] ?? null;
            if( ( $r = self::remediation( $j, 'identify' ) ) !== null && $user !== '' )
            {
                $body = array( 'identifier' => $user, 'stateHandle' => $sh );
                // identify with the password in one step (when the page asks for both)
                foreach( self::flatFields( (array)$r['value'] ) as $f )
                    if( ( $f['name'] ?? '' ) === 'credentials' )
                        $body['credentials'] = array( 'passcode' => $password );
                $j = $this->idx( $r['href'], $body );
                $user = '';
                continue;
            }
            if( ( $r = self::remediation( $j, 'challenge-authenticator' ) ) !== null )
            {
                if( self::challengeType( $j ) === 'password' && $password !== '' )
                {
                    $j = $this->idx( $r['href'], array( 'credentials' => array( 'passcode' => $password ), 'stateHandle' => $sh ) );
                    $password = '';
                    continue;
                }
                if( self::challengeType( $j ) === 'password' )
                    throw new RuntimeException( 'sign-in: the password was not taken' );
                return $this->state( 'code', $appUrl, $j, array( 'label' => self::challengeLabel( $j ) ) );
            }
            if( ( $r = self::remediation( $j, 'select-authenticator-authenticate' ) ) !== null )
            {
                $options = self::options( $r );
                // the password as an authenticator of its own (first step): taken without asking
                foreach( $options as $o )
                    if( $o['type'] === 'password' && $password !== '' )
                    {
                        $j = $this->idx( $r['href'], array( 'authenticator' => $o['form'], 'stateHandle' => $sh ) );
                        continue 2;
                    }
                $options = array_values( array_filter( $options, function( $o ) { return $o['type'] !== 'password'; } ) );
                if( count( $options ) === 0 )
                    throw new RuntimeException( 'sign-in: no second factor that can be entered here (code by email / authenticator app)' );
                return $this->state( 'select', $appUrl, $j, array( 'options' => array_map( function( $o ) {
                    return array( 'id' => $o['id'], 'label' => $o['label'] );
                }, $options ) ) );
            }
            $names = array_map( function( $r ) { return (string)( $r['name'] ?? '?' ); }, (array)( $j['remediation']['value'] ?? array() ) );
            throw new RuntimeException( 'sign-in: a step that can not be done here (' . implode( ', ', $names ) . ') - e.g. a push only, enrolment, or a password change: do it once in the browser' );
        }
        throw new RuntimeException( 'sign-in: too many steps' );
    }

    /** the second factors offered: id (a key of ours), label, type, form (what is sent) - push / Okta Verify without a code are left out */
    private static function options( array $r ): array
    {
        $out = array();
        foreach( (array)$r['value'] as $f )
        {
            if( ( $f['name'] ?? '' ) !== 'authenticator' )
                continue;
            foreach( (array)( $f['options'] ?? array() ) as $o )
            {
                $form = array();
                foreach( (array)( $o['value']['form']['value'] ?? array() ) as $fv )
                {
                    if( isset( $fv['name'] ) && array_key_exists( 'value', $fv ) && is_scalar( $fv['value'] ) )
                        $form[$fv['name']] = $fv['value'];
                    // a choice of methods (e.g. Okta Verify: totp / push): the code
                    elseif( isset( $fv['name'] ) && isset( $fv['options'] ) )
                        foreach( (array)$fv['options'] as $mo )
                            if( in_array( $mo['value'] ?? '', array( 'totp', 'otp', 'email', 'sms' ), TRUE ) )
                            {
                                $form[$fv['name']] = $mo['value'];
                                break;
                            }
                }
                if( !isset( $form['id'] ) || ( isset( $form['methodType'] ) && !in_array( $form['methodType'], array( 'password', 'totp', 'otp', 'email', 'sms' ), TRUE ) ) )
                    continue;
                $type = (string)( $o['relatesTo']['type'] ?? $form['methodType'] ?? '' );
                $label = (string)( $o['label'] ?? $type );
                if( ( $form['methodType'] ?? '' ) === 'totp' )
                    $label .= ' (code of the app)';
                $out[] = array( 'id' => substr( hash( 'sha256', json_encode( $form ) ), 0, 12 ), 'label' => $label, 'type' => $type === '' ? (string)( $form['methodType'] ?? '' ) : $type, 'form' => $form );
            }
        }
        return $out;
    }

    /** the second factor chosen: the code is sent (email) or asked (app) */
    public function select( array $st, string $id ): array
    {
        $j = $this->restore( $st );
        $r = self::remediation( $j, 'select-authenticator-authenticate' );
        if( ( $st['step'] ?? '' ) !== 'select' || $r === null )
            throw new RuntimeException( 'sign-in: nothing to choose now - start again' );
        foreach( self::options( $r ) as $o )
            if( $o['id'] === $id )
            {
                $j = $this->idx( $r['href'], array( 'authenticator' => $o['form'], 'stateHandle' => $j['stateHandle'] ?? null ) );
                return $this->advance( (string)$st['app'], $j );
            }
        throw new RuntimeException( 'sign-in: unknown choice' );
    }

    /** the code the user got (email) or reads in the app */
    public function answer( array $st, string $code ): array
    {
        $j = $this->restore( $st );
        $code = trim( $code );
        if( !preg_match( '/^[A-Za-z0-9-]{4,12}$/', $code ) )
            throw new RuntimeException( 'sign-in: the code - 4 to 12 letters / digits' );
        $r = self::remediation( $j, 'challenge-authenticator' );
        if( ( $st['step'] ?? '' ) !== 'code' || $r === null )
            throw new RuntimeException( 'sign-in: no code asked now - start again' );
        $j = $this->idx( $r['href'], array( 'credentials' => array( 'passcode' => $code ), 'stateHandle' => $j['stateHandle'] ?? null ) );
        return $this->advance( (string)$st['app'], $j );
    }

    /** done: the sign-in hands over to the page (SAML), the cookies of the page are kept */
    private function finish( string $appUrl, string $href ): array
    {
        $r = $this->request( 'GET', $href );
        for( $i = 0; $i < 3 && ( $n = $this->postSamlForm( $r[3], $r[1] ) ) !== null; $i++ )
            $r = $n;
        if( $this->open( $appUrl ) === null )
            throw new RuntimeException( 'sign-in done, but ' . parse_url( $appUrl, PHP_URL_HOST ) . ' still asks for it' );
        return array( 'step' => 'done', 'app' => $appUrl );
    }
}
