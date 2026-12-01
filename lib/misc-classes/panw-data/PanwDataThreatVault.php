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
 * PANW data source (live): Threat Vault (https://pan.dev/threat-vault/api/, base
 * https://api.threatvault.paloaltonetworks.com/service/v1, header X-API-KEY). Queries ('what'):
 *  - signatures      GET /threats                   metadata of threat signatures by ID, name, CVE, sample hash, category
 *  - cve-coverage    GET /threats/cve-coverage      which signatures cover a CVE - or its state (under testing, monitored,
 *                                                   can not be covered + reason)
 *  - history         GET /threats/history           the content versions of an antivirus / WildFire signature
 *  - release-notes   GET /release-notes?type=content the content release notes of a version (new / modified / disabled
 *                                                   signatures, applications, decoders, …) - one row per change
 *  - edl             GET /edl                       the entries of a predefined EDL of Palo Alto Networks
 *
 * Every query asks Palo Alto Networks with the user's own API key (key store entry threatvault-apikey; it needs a
 * Threat Prevention / Advanced Threat Prevention subscription) - nothing is kept. The API allows 200 requests per minute
 * and 2,000 per day per key; the answer says how many are left (info 'day_remaining').
 */
class PanwDataThreatVault extends PanwDataSource
{
    const HOST = 'api.threatvault.paloaltonetworks.com';
    const BASE = 'https://api.threatvault.paloaltonetworks.com/service/v1';
    const CATEGORIES = array( 'ips', 'vulnerability', 'spyware', 'fileformat', 'antivirus', 'dns', 'rtdns', 'spywarec2' );
    const WHAT = array( 'signatures' => 'Signatures', 'cve-coverage' => 'CVE coverage', 'history' => 'Signature history (antivirus / WildFire)',
        'release-notes' => 'Content release notes', 'edl' => 'Predefined EDL' );
    const EDLS = array( 'panw-known-ip-list', 'panw-highrisk-ip-list', 'panw-torexit-ip-list', 'panw-bulletproof-ip-list' );
    /** the columns of each query */
    const COLUMNS = array(
        'signatures' => array( 'id' => 'ID', 'category' => 'Category', 'name' => 'Name', 'severity' => 'Severity', 'action' => 'Default action',
            'cve' => 'CVE', 'status' => 'Status', 'release' => 'Content version', 'description' => 'Description' ),
        'cve-coverage' => array( 'cve' => 'CVE', 'status' => 'CVE status', 'category' => 'Category', 'id' => 'Signature', 'name' => 'Name',
            'severity' => 'Severity', 'action' => 'Action', 'release' => 'Content version', 'description' => 'Note' ),
        'history' => array( 'version' => 'Version', 'build_time' => 'Built', 'release_time' => 'Released' ),
        'release-notes' => array( 'release' => 'Content version', 'section' => 'Section', 'change' => 'Change', 'id' => 'ID', 'name' => 'Name',
            'severity' => 'Severity', 'category' => 'Category', 'action' => 'Action', 'cve' => 'CVE', 'description' => 'Change data', 'min_version' => 'PAN-OS from' ),
        'edl' => array( 'ipaddr' => 'IP address', 'name' => 'EDL', 'version' => 'Version' ),
    );

    public function id(): string
    {
        return 'threat-vault';
    }

    public function title(): string
    {
        return 'Threat Vault';
    }

    public function group(): string
    {
        return 'Threat Vault';
    }

    public function label(): string
    {
        return 'API (own key)';
    }

    public function description(): string
    {
        return 'Threat Vault of Palo Alto Networks: signatures (by ID, name, CVE, sample hash, category), CVE coverage, the history of an '
            . 'antivirus / WildFire signature, content release notes, predefined EDLs - asked live with your own Threat Vault API key '
            . '(Account, My API keys: named entry threatvault-apikey; needs a Threat Prevention subscription). At most 200 queries per minute and 2,000 per day per key.';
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

    /** the columns of the first query; a query answers with its own (PanwData::live) */
    public function columns(): array
    {
        return self::COLUMNS['signatures'];
    }

    /** 'for': the queries a field belongs to; 'required': no empty choice */
    public function filters(): array
    {
        return array(
            'what' => array( 'label' => 'Query', 'kind' => 'choice', 'choices' => array_keys( self::WHAT ), 'labels' => array_values( self::WHAT ), 'required' => TRUE ),
            'id' => array( 'label' => 'Signature ID', 'kind' => 'text', 'for' => array( 'signatures', 'history' ) ),
            'name' => array( 'label' => 'Name (3+ letters, fuzzy)', 'kind' => 'text', 'for' => array( 'signatures' ) ),
            'cve' => array( 'label' => 'CVE (CVE-2024 or CVE-2024-3400)', 'kind' => 'text', 'for' => array( 'signatures', 'cve-coverage' ) ),
            'hash' => array( 'label' => 'Sample hash (SHA-256 / MD5)', 'kind' => 'text', 'for' => array( 'signatures' ) ),
            'category' => array( 'label' => 'Category', 'kind' => 'choice', 'choices' => self::CATEGORIES, 'for' => array( 'signatures' ) ),
            'history_type' => array( 'label' => 'Package', 'kind' => 'choice', 'choices' => array( 'antivirus', 'wildfire' ), 'required' => TRUE, 'for' => array( 'history' ) ),
            'content_version' => array( 'label' => 'Content version (e.g. 8446, 8580-7429; EDL: latest)', 'kind' => 'text', 'for' => array( 'release-notes', 'edl' ) ),
            'edl' => array( 'label' => 'EDL', 'kind' => 'choice', 'choices' => self::EDLS, 'required' => TRUE, 'for' => array( 'edl' ) ),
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

    /** the query of the request: 'what' and the checked parameters of the API */
    private function params( array $q, int $offset, int $limit ): array
    {
        $v = function( string $k ) use ( $q ) { return trim( is_string( $q[$k] ?? null ) ? $q[$k] : '' ); };
        $what = $v( 'what' ) === '' ? 'signatures' : $v( 'what' );
        if( !isset( self::WHAT[$what] ) )
            throw new InvalidArgumentException( 'Query: ' . implode( ', ', array_keys( self::WHAT ) ) );
        $p = array();
        $id = $v( 'id' );
        if( $id !== '' && !preg_match( '/^[0-9]{1,12}$/', $id ) )
            throw new InvalidArgumentException( 'Signature ID: digits' );
        $cve = $v( 'cve' );
        if( $cve !== '' && !preg_match( '/^CVE-[0-9]{4}(-[0-9]{4,9})?$/i', $cve ) )
            throw new InvalidArgumentException( 'CVE: CVE-YYYY or CVE-YYYY-NNNN' );
        $cve = strtoupper( $cve );
        if( $what === 'signatures' )
        {
            if( $id !== '' )
                $p['id'] = $id;
            if( ( $name = $v( 'name' ) ) !== '' )
            {
                // only letters / digits count (the API ignores the rest)
                $name = trim( (string)preg_replace( '/[^A-Za-z0-9]+/', ' ', $name ) );
                if( strlen( str_replace( ' ', '', $name ) ) < 3 || strlen( $name ) > 200 )
                    throw new InvalidArgumentException( 'Name: at least 3 letters / digits' );
                $p['name'] = $name;
            }
            if( $cve !== '' )
                $p['cve'] = $cve;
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
                throw new InvalidArgumentException( 'Signatures: give a signature ID, a name, a CVE, a hash or a category' );
            return array( $what, '/threats', $p + array( 'offset' => $offset, 'limit' => $limit ) );
        }
        if( $what === 'cve-coverage' )
        {
            if( !preg_match( '/^CVE-[0-9]{4}-[0-9]{4,9}$/', $cve ) )
                throw new InvalidArgumentException( 'CVE coverage: one CVE (CVE-YYYY-NNNN)' );
            return array( $what, '/threats/cve-coverage', array( 'cve_id' => $cve ) );
        }
        if( $what === 'history' )
        {
            $type = $v( 'history_type' ) === '' ? 'antivirus' : $v( 'history_type' );
            if( $id === '' || !in_array( $type, array( 'antivirus', 'wildfire' ), TRUE ) )
                throw new InvalidArgumentException( 'Signature history: the signature ID and the package (antivirus / wildfire)' );
            return array( $what, '/threats/history', array( 'id' => $id, 'type' => $type, 'offset' => $offset, 'limit' => $limit ) );
        }
        $version = $v( 'content_version' );
        if( $what === 'release-notes' )
        {
            if( !preg_match( '/^[0-9]{1,6}(-[0-9]{1,6})?$/', $version ) )
                throw new InvalidArgumentException( 'Content release notes: the content version (e.g. 8446 or 8580-7429)' );
            return array( $what, '/release-notes', array( 'type' => 'content', 'version' => $version ) );
        }
        // edl
        $edl = $v( 'edl' ) === '' ? self::EDLS[0] : $v( 'edl' );
        if( !in_array( $edl, self::EDLS, TRUE ) )
            throw new InvalidArgumentException( 'EDL: ' . implode( ', ', self::EDLS ) );
        if( $version === '' )
            $version = 'latest';
        if( $version !== 'latest' && !preg_match( '/^[0-9]{1,6}(-[0-9]{1,6})?$/', $version ) )
            throw new InvalidArgumentException( 'EDL: the version (a number or latest)' );
        return array( $what, '/edl', array( 'name' => $edl, 'version' => $version, 'offset' => $offset, 'limit' => $limit ) );
    }

    /** the request of a query (checked): array( url, headers, what ) */
    public function request( array $q, string $key, int $offset, int $limit ): array
    {
        list( $what, $path, $p ) = $this->params( $q, $offset, $limit );
        if( preg_match( '/[\x00-\x20\x7F]/', $key ) )
            throw new InvalidArgumentException( 'the API key has blanks / control characters' );
        return array( self::BASE . $path . '?' . http_build_query( $p ), array( 'X-API-KEY: ' . $key, 'Accept: application/json' ), $what );
    }

    public function query( array $q, string $key, callable $request, int $offset, int $limit ): array
    {
        list( $url, $headers, $what ) = $this->request( $q, $key, $offset, $limit );
        $r = $request( $url, $headers );
        $j = json_decode( (string)$r['body'], TRUE );
        $msg = is_array( $j ) && is_string( $j['message'] ?? null ) ? mb_substr( $j['message'], 0, 200 ) : '';
        $status = (int)$r['status'];
        $info = self::info( $r['headers'] );
        $empty = array( 'total' => 0, 'rows' => array(), 'info' => $info, 'columns' => self::COLUMNS[$what] );
        if( $status === 401 || $status === 403 )
            throw new RuntimeException( 'Threat Vault refused the API key (HTTP ' . $status . ( $msg !== '' ? ': ' . $msg : '' ) . ') - check the entry threatvault-apikey and the subscription' );
        if( $status === 429 )
            throw new RuntimeException( 'Threat Vault: too many requests (200 per minute / 2,000 per day per key) - later again' );
        if( $status === 404 || ( is_array( $j ) && ( $j['success'] ?? null ) === FALSE && preg_match( '/not found|no match|no result/i', $msg ) ) )
            return $empty;
        if( $status < 200 || $status >= 300 || !is_array( $j ) )
            throw new RuntimeException( 'Threat Vault: HTTP ' . $status . ( $msg !== '' ? ' - ' . $msg : '' ) );
        if( ( $j['success'] ?? TRUE ) === FALSE )
            throw new RuntimeException( 'Threat Vault: ' . ( $msg !== '' ? $msg : 'no success' ) );
        $data = $j['data'] ?? array();
        $rows = array();
        if( $what === 'signatures' )
        {
            foreach( is_array( $data ) ? $data : array() as $cat => $items )
                foreach( is_array( $items ) ? $items : array() as $i )
                    if( is_array( $i ) )
                        $rows[] = self::signature( (string)$cat, $i );
        }
        elseif( $what === 'cve-coverage' )
        {
            // covered: an object with the signatures per category; else a list with the state of the CVE
            $items = is_array( $data ) && array_is_list( $data ) ? $data : array( $data );
            foreach( $items as $d )
            {
                if( !is_array( $d ) )
                    continue;
                $cve = self::s( $d['cve_id'] ?? '' );
                $st = self::s( $d['cve_status'] ?? '' );
                $info['cve_status'] = $st;
                if( isset( $d['nvd_link'] ) && is_string( $d['nvd_link'] ) && preg_match( '#^https://#', $d['nvd_link'] ) )
                    $info['link'] = $d['nvd_link'];
                $n = count( $rows );
                foreach( $d as $cat => $list )
                    if( is_array( $list ) && array_is_list( $list ) )
                        foreach( $list as $i )
                            if( is_array( $i ) )
                                $rows[] = array( 'cve' => $cve, 'status' => $st ) + array_intersect_key( self::signature( (string)$cat, $i ), self::COLUMNS['cve-coverage'] );
                if( count( $rows ) === $n )
                    $rows[] = array( 'cve' => $cve, 'status' => $st, 'category' => '', 'id' => '', 'name' => '', 'severity' => '', 'action' => '',
                        'release' => self::s( $d['release_week'] ?? '' ), 'description' => trim( self::s( $d['not_cover_reason'] ?? '' ) . ' ' . self::s( $d['response_text'] ?? '' ) ) );
            }
        }
        elseif( $what === 'history' )
        {
            foreach( is_array( $data ) ? $data : array() as $h )
                if( is_array( $h ) )
                    $rows[] = array( 'version' => self::s( $h['version'] ?? '' ), 'build_time' => self::s( $h['build_time'] ?? '' ), 'release_time' => self::s( $h['release_time'] ?? '' ) );
        }
        elseif( $what === 'release-notes' )
        {
            $notes = array();
            foreach( is_array( $data ) && array_is_list( $data ) ? $data : array( $data ) as $d )
            {
                if( !is_array( $d ) )
                    continue;
                $release = self::s( $d['content_version'] ?? $d['release_version'] ?? '' );
                foreach( (array)( $d['release_notes']['notes'] ?? array() ) as $note )
                    if( is_string( $note ) && ( $t = PanwData::text( $note ) ) !== '' )
                        $notes[] = mb_substr( $t, 0, 4000 );
                foreach( (array)( $d['release_notes'] ?? array() ) as $section => $changes )
                    if( $section !== 'notes' && is_array( $changes ) )
                        foreach( $changes as $change => $list )
                            foreach( is_array( $list ) ? $list : array() as $i )
                                if( is_array( $i ) )
                                    $rows[] = array( 'release' => $release, 'section' => (string)$section, 'change' => (string)$change,
                                        'id' => self::s( $i['pan_id'] ?? $i['id'] ?? '' ), 'name' => self::s( $i['attack_name'] ?? $i['name'] ?? '' ),
                                        'severity' => self::s( $i['severity'] ?? '' ), 'category' => self::s( $i['category'] ?? '' ), 'action' => self::s( $i['action'] ?? '' ),
                                        'cve' => self::s( $i['cve'] ?? '' ), 'description' => self::s( $i['change_data'] ?? $i['description'] ?? '' ),
                                        'min_version' => self::s( $i['min_version'] ?? '' ) );
                $info['release_time'] = self::s( $d['release_time'] ?? '' );
            }
            if( count( $notes ) > 0 )
                $info['notes'] = $notes;
            $total = count( $rows );
            return array( 'total' => $total, 'rows' => array_slice( $rows, $offset, $limit ), 'info' => $info, 'columns' => self::COLUMNS[$what] );
        }
        else
        {
            // one object per entry, or one object with the entries as a list (listformat=array)
            $items = is_array( $data ) && array_is_list( $data ) ? $data : array( $data );
            foreach( $items as $d )
                if( is_array( $d ) )
                    foreach( is_array( $d['ipaddr'] ?? null ) ? $d['ipaddr'] : array( $d['ipaddr'] ?? '' ) as $ip )
                        if( is_scalar( $ip ) && (string)$ip !== '' )
                            $rows[] = array( 'ipaddr' => (string)$ip, 'name' => self::s( $d['name'] ?? '' ), 'version' => self::s( $d['version'] ?? '' ) );
        }
        return array( 'total' => is_numeric( $j['count'] ?? null ) ? (int)$j['count'] : count( $rows ), 'rows' => $rows, 'info' => $info, 'columns' => self::COLUMNS[$what] );
    }

    private static function s( $v ): string
    {
        if( is_array( $v ) )
            return implode( ', ', array_filter( array_map( function( $x ) { return is_scalar( $x ) ? (string)$x : ''; }, $v ), 'strlen' ) );
        return is_scalar( $v ) ? (string)$v : '';
    }

    /** one signature of an answer as a row (fields as the API names them; what is missing stays empty) */
    private static function signature( string $cat, array $i ): array
    {
        $desc = self::s( $i['description'] ?? '' );
        $release = $i['latest_release_version'] ?? $i['ori_release_version'] ?? $i['release']['antivirus']['last_release_version'] ?? $i['release']['wildfire']['last_release_version'] ?? $i['create_time'] ?? '';
        return array(
            'id' => self::s( $i['id'] ?? $i['sha256'] ?? '' ),
            'category' => $cat . ( isset( $i['subtype'] ) && is_string( $i['subtype'] ) && $i['subtype'] !== '' ? ' / ' . $i['subtype'] : '' ),
            'name' => self::s( $i['name'] ?? $i['filetype'] ?? '' ),
            'severity' => self::s( $i['severity']['value'] ?? $i['severity'] ?? '' ),
            'action' => self::s( $i['default_action'] ?? $i['action'] ?? '' ),
            'cve' => self::s( $i['cve'] ?? '' ),
            'status' => self::s( $i['status'] ?? $i['wildfire_verdict'] ?? '' ),
            'release' => self::s( $release ),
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
