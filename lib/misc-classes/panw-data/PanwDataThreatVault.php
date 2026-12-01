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
 * PANW data source (live): Threat Vault - the metadata of threat signatures (IPS: vulnerability, spyware, file format;
 * antivirus, DNS, …) by ID, name, CVE or sample hash. API: https://pan.dev/threat-vault/api/ - GET
 * https://api.threatvault.paloaltonetworks.com/service/v1/threats with header X-API-KEY.
 *
 * Every query asks Palo Alto Networks with the user's own API key (key store entry threatvault-apikey; it needs a
 * Threat Prevention / Advanced Threat Prevention subscription) - nothing is kept. The API allows 200 requests per minute
 * and 2,000 per day per key; the answer says how many are left (info 'day_remaining').
 */
class PanwDataThreatVault extends PanwDataSource
{
    const HOST = 'api.threatvault.paloaltonetworks.com';
    const URL = 'https://api.threatvault.paloaltonetworks.com/service/v1/threats';
    const CATEGORIES = array( 'ips', 'vulnerability', 'spyware', 'fileformat', 'antivirus', 'dns', 'rtdns', 'spywarec2' );

    public function id(): string
    {
        return 'threat-vault';
    }

    public function title(): string
    {
        return 'Threat Vault';
    }

    public function description(): string
    {
        return 'Threat signatures of Palo Alto Networks (vulnerability, spyware, file format, antivirus, DNS, …) by ID, name, CVE or sample hash - '
            . 'asked live with your own Threat Vault API key (Account, My API keys: named entry threatvault-apikey; needs a Threat Prevention subscription). '
            . 'At most 200 queries per minute and 2,000 per day per key.';
    }

    public function hosts(): array
    {
        return array( self::HOST );
    }

    public function mode(): string
    {
        return 'live';
    }

    public function keyName(): ?string
    {
        return 'threatvault-apikey';
    }

    public function columns(): array
    {
        return array( 'id' => 'ID', 'category' => 'Category', 'name' => 'Name', 'severity' => 'Severity', 'action' => 'Default action',
            'cve' => 'CVE', 'status' => 'Status', 'release' => 'Content version', 'description' => 'Description' );
    }

    public function filters(): array
    {
        return array(
            'id' => array( 'label' => 'Signature ID', 'kind' => 'text' ),
            'name' => array( 'label' => 'Name (3+ letters, fuzzy)', 'kind' => 'text' ),
            'cve' => array( 'label' => 'CVE (CVE-2024 or CVE-2024-3400)', 'kind' => 'text' ),
            'hash' => array( 'label' => 'Sample hash (SHA-256 / MD5)', 'kind' => 'text' ),
            'category' => array( 'label' => 'Category', 'kind' => 'choice', 'choices' => self::CATEGORIES ),
        );
    }

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        throw new RuntimeException( 'Threat Vault is asked live (with your API key) - nothing to update' );
    }

    public function allRows( string $dir ): array
    {
        return array();
    }

    /** the request of a query (checked): array( url, headers ) */
    public function request( array $q, string $key, int $offset, int $limit ): array
    {
        $p = array();
        $v = function( string $k ) use ( $q ) { return trim( is_string( $q[$k] ?? null ) ? $q[$k] : '' ); };
        if( ( $id = $v( 'id' ) ) !== '' )
        {
            if( !preg_match( '/^[0-9]{1,12}$/', $id ) )
                throw new InvalidArgumentException( 'Signature ID: digits' );
            $p['id'] = $id;
        }
        if( ( $name = $v( 'name' ) ) !== '' )
        {
            // only letters / digits / blanks count (the API ignores the rest)
            $name = trim( (string)preg_replace( '/[^A-Za-z0-9]+/', ' ', $name ) );
            if( strlen( str_replace( ' ', '', $name ) ) < 3 || strlen( $name ) > 200 )
                throw new InvalidArgumentException( 'Name: at least 3 letters / digits' );
            $p['name'] = $name;
        }
        if( ( $cve = $v( 'cve' ) ) !== '' )
        {
            if( !preg_match( '/^CVE-[0-9]{4}(-[0-9]{4,9})?$/i', $cve ) )
                throw new InvalidArgumentException( 'CVE: CVE-YYYY or CVE-YYYY-NNNN' );
            $p['cve'] = strtoupper( $cve );
        }
        if( ( $hash = $v( 'hash' ) ) !== '' )
        {
            if( preg_match( '/^[0-9a-f]{64}$/i', $hash ) )
                $p['sha256'] = strtolower( $hash );
            elseif( preg_match( '/^[0-9a-f]{32}$/i', $hash ) )
                $p['md5'] = strtolower( $hash );
            else
                throw new InvalidArgumentException( 'Sample hash: SHA-256 (64 hex) or MD5 (32 hex)' );
        }
        if( ( $cat = $v( 'category' ) ) !== '' )
        {
            if( !in_array( $cat, self::CATEGORIES, TRUE ) )
                throw new InvalidArgumentException( 'Category: ' . implode( ', ', self::CATEGORIES ) );
            $p['type'] = $cat;
        }
        if( count( $p ) === 0 )
            throw new InvalidArgumentException( 'give a signature ID, a name, a CVE, a hash or a category' );
        $p['offset'] = $offset;
        $p['limit'] = $limit;
        if( preg_match( '/[\x00-\x20\x7F]/', $key ) )
            throw new InvalidArgumentException( 'the API key has blanks / control characters' );
        return array( self::URL . '?' . http_build_query( $p ), array( 'X-API-KEY: ' . $key, 'Accept: application/json' ) );
    }

    public function query( array $q, string $key, callable $request, int $offset, int $limit ): array
    {
        list( $url, $headers ) = $this->request( $q, $key, $offset, $limit );
        $r = $request( $url, $headers );
        $j = json_decode( (string)$r['body'], TRUE );
        $msg = is_array( $j ) && is_string( $j['message'] ?? null ) ? mb_substr( $j['message'], 0, 200 ) : '';
        $status = (int)$r['status'];
        if( $status === 401 || $status === 403 )
            throw new RuntimeException( 'Threat Vault refused the API key (HTTP ' . $status . ( $msg !== '' ? ': ' . $msg : '' ) . ') - check the entry threatvault-apikey and the subscription' );
        if( $status === 429 )
            throw new RuntimeException( 'Threat Vault: too many requests (200 per minute / 2,000 per day per key) - later again' );
        if( $status === 404 || ( is_array( $j ) && ( $j['success'] ?? null ) === FALSE && preg_match( '/not found|no match|no result/i', $msg ) ) )
            return array( 'total' => 0, 'rows' => array(), 'info' => self::info( $r['headers'] ) );
        if( $status < 200 || $status >= 300 || !is_array( $j ) )
            throw new RuntimeException( 'Threat Vault: HTTP ' . $status . ( $msg !== '' ? ' - ' . $msg : '' ) );
        if( ( $j['success'] ?? TRUE ) === FALSE )
            throw new RuntimeException( 'Threat Vault: ' . ( $msg !== '' ? $msg : 'no success' ) );
        $rows = array();
        foreach( (array)( $j['data'] ?? array() ) as $cat => $items )
            foreach( is_array( $items ) ? $items : array() as $i )
                if( is_array( $i ) )
                    $rows[] = self::row( (string)$cat, $i );
        return array( 'total' => is_numeric( $j['count'] ?? null ) ? (int)$j['count'] : count( $rows ), 'rows' => $rows, 'info' => self::info( $r['headers'] ) );
    }

    /** one item of the answer as a row (fields as the API names them; what is missing stays empty) */
    private static function row( string $cat, array $i ): array
    {
        $s = function( $v ) {
            if( is_array( $v ) )
                return implode( ', ', array_filter( array_map( function( $x ) { return is_scalar( $x ) ? (string)$x : ''; }, $v ), 'strlen' ) );
            return is_scalar( $v ) ? (string)$v : '';
        };
        $desc = $s( $i['description'] ?? '' );
        return array(
            'id' => $s( $i['id'] ?? $i['sha256'] ?? '' ),
            'category' => $cat . ( isset( $i['subtype'] ) && is_string( $i['subtype'] ) ? ' / ' . $i['subtype'] : '' ),
            'name' => $s( $i['name'] ?? $i['filetype'] ?? '' ),
            'severity' => $s( $i['severity']['value'] ?? $i['severity'] ?? '' ),
            'action' => $s( $i['default_action'] ?? $i['action'] ?? '' ),
            'cve' => $s( $i['cve'] ?? '' ),
            'status' => $s( $i['status'] ?? $i['wildfire_verdict'] ?? '' ),
            'release' => $s( $i['latest_release_version'] ?? $i['ori_release_version'] ?? $i['create_time'] ?? '' ),
            'description' => mb_strlen( $desc ) > 1000 ? mb_substr( $desc, 0, 1000 ) . ' ...' : $desc,
        );
    }

    /** what the answer says of the limits of the key */
    private static function info( array $h ): array
    {
        $out = array();
        foreach( array( 'x-day-ratelimit-remaining' => 'day_remaining', 'x-day-ratelimit-limit' => 'day_limit', 'x-minute-ratelimit-remaining' => 'minute_remaining' ) as $k => $n )
            if( isset( $h[$k] ) && ctype_digit( (string)$h[$k] ) )
                $out[$n] = (int)$h[$k];
        return $out;
    }
}
