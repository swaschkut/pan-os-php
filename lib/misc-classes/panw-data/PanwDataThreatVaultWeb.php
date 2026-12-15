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

/**
 * PANW data source: the Threat Vault website (threatvault.paloaltonetworks.com) - it offers more than the API: anti-spyware
 * C2 and DNS signatures, file-format signatures, IP feed, PAN-DB URL classification, real-time DNS detection, upcoming CVE
 * coverage. The website needs the sign-in with the customer account of the user (PanwSso: user name, password, second
 * factor entered by the user); the key of this source is the session of that sign-in (key store entry panw-sso-session,
 * written by the sign-in - never entered by hand). Each query: the page (its CSRF token), then POST /search as the page
 * does; the answer holds one list per kind of entry.
 */
class PanwDataThreatVaultWeb extends PanwDataSource
{
    const HOST = 'threatvault.paloaltonetworks.com';
    const URL = 'https://threatvault.paloaltonetworks.com/';
    const TYPES = array( '' => 'All source types', 'anti-spyware-signatures' => 'Anti-Spyware Signatures', 'anti-spyware-c2-signatures' => 'Anti-Spyware C2 Signatures',
        'antivirus-signatures' => 'Antivirus Signatures', 'dns-signatures' => 'DNS Signatures', 'file-format-signatures' => 'File-Format Signatures', 'ip-feed' => 'IP Feed',
        'pan-db-url-classifications' => 'PAN-DB URL Classifications', 'real-time-dns-detection' => 'Real-Time DNS Detection',
        'vulnerability-protection-signatures' => 'Vulnerability Protection Signatures', 'wildfire-signatures' => 'WildFire Signatures', 'upcoming-cve-coverage' => 'Upcoming CVE Coverage' );
    /** the lists of the answer and their name */
    const KINDS = array( 'vulnerability' => 'vulnerability', 'spyware' => 'anti-spyware', 'c2' => 'anti-spyware C2', 'antivirus' => 'antivirus', 'wildfire' => 'WildFire',
        'dns' => 'DNS', 'fileformat' => 'file-format', 'ip_feed' => 'IP feed', 'url_filtering' => 'PAN-DB URL', 'rtdns' => 'real-time DNS' );

    public function id(): string
    {
        return 'threat-vault-web';
    }

    public function title(): string
    {
        return 'Threat Vault - website (PANW sign-in)';
    }

    public function group(): string
    {
        return 'Threat Vault';
    }

    public function label(): string
    {
        return 'Website (sign-in)';
    }

    public function description(): string
    {
        return 'The Threat Vault website with your Palo Alto Networks sign-in (customer account; Account, Palo Alto Networks sign-in): '
            . 'signatures, C2 / DNS / file-format signatures, IP feed, PAN-DB URL category, real-time DNS detection, upcoming CVE coverage - '
            . 'an ID, a name, a CVE, an IP address, a domain or a hash.';
    }

    public function hosts(): array
    {
        return array( self::HOST, PanwSso::SSO_HOST );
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
        return array( 'kind' => 'Kind', 'id' => 'ID', 'name' => 'Name', 'severity' => 'Severity', 'category' => 'Category / verdict', 'action' => 'Default action',
            'status' => 'Status', 'cve' => 'CVE', 'first_release' => 'First release', 'latest_release' => 'Latest release', 'details' => 'Details', 'url' => 'Page' );
    }

    public function filters(): array
    {
        return array(
            // not 'type': type= is the tool of pan-os-php on the command line
            'source_type' => array( 'label' => 'Source type', 'kind' => 'choice', 'choices' => array_values( array_filter( array_keys( self::TYPES ) ) ),
                'labels' => array_values( array_filter( self::TYPES, function( $k ) { return $k !== ''; }, ARRAY_FILTER_USE_KEY ) ) ),
            'q' => array( 'label' => 'What (ID, name, CVE, IP, domain, hash)', 'kind' => 'text', 'required' => TRUE ),
        );
    }

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        throw new RuntimeException( 'the Threat Vault website is asked live (with your sign-in) - nothing to update' );
    }

    public function allRows( string $dir ): array
    {
        return array();
    }

    /** $key: the session of the sign-in (PanwSso::session()). Answers with 'key' => the session afterwards (its cookies change) */
    public function query( array $q, string $key, callable $request, int $offset, int $limit ): array
    {
        $type = trim( is_string( $q['source_type'] ?? null ) ? $q['source_type'] : '' );
        $what = trim( is_string( $q['q'] ?? null ) ? $q['q'] : '' );
        if( !array_key_exists( $type, self::TYPES ) )
            throw new InvalidArgumentException( 'Source type: ' . implode( ', ', array_filter( array_keys( self::TYPES ) ) ) );
        if( mb_strlen( $what ) < 3 || mb_strlen( $what ) > 300 || preg_match( '/[\x00-\x1F]/', $what ) )
            throw new InvalidArgumentException( 'What: 3 to 300 characters' );
        $sso = new PanwSso( $key );
        $page = $sso->open( self::URL );
        if( $page === null )
            throw new RuntimeException( 'Threat Vault: your Palo Alto Networks sign-in has expired - sign in again (Account, Palo Alto Networks sign-in)' );
        if( !preg_match( '#name="csrfmiddlewaretoken"\s+value="([^"]+)"#', $page[3], $m ) && !preg_match( '#value="([^"]+)"\s+name="csrfmiddlewaretoken"#', $page[3], $m ) )
            throw new RuntimeException( 'Threat Vault: the page has no search form (it may have changed)' );
        $r = $sso->request( 'POST', self::URL . 'search', array( 'X-CSRFToken: ' . $m[1], 'X-Requested-With: XMLHttpRequest', 'Referer: ' . self::URL,
            'Accept: application/json', 'Content-Type: application/x-www-form-urlencoded; charset=UTF-8' ), http_build_query( array( 'source_type' => $type, 'search_query' => $what ) ), FALSE );
        $j = json_decode( $r[3], TRUE );
        if( $r[0] !== 200 || !is_array( $j ) )
            throw new RuntimeException( 'Threat Vault: the search answered HTTP ' . $r[0] . ( is_array( $j ) && is_string( $j['message'] ?? null ) ? ' (' . mb_substr( $j['message'], 0, 200 ) . ')' : '' ) );
        if( empty( $j['success'] ) )
            throw new RuntimeException( 'Threat Vault: ' . mb_substr( (string)( $j['message'] ?? 'the search failed' ), 0, 200 ) );
        $rows = self::answerRows( (array)( $j['data'] ?? array() ), self::URL . '?' . http_build_query( array( 'query' => $what ) + ( $type !== '' ? array( 'type' => $type ) : array() ) ) );
        return array( 'total' => count( $rows ), 'rows' => array_slice( $rows, $offset, $limit ), 'key' => $sso->session(),
            'info' => array( 'link' => self::URL . '?' . http_build_query( array( 'query' => $what ) ) ) );
    }

    /** the lists of the answer as rows of the columns */
    public static function answerRows( array $data, string $url ): array
    {
        $s = function( $v ): string { return is_scalar( $v ) ? trim( (string)$v ) : ''; };
        $list = function( $v ) use ( $s ): string { return is_array( $v ) ? implode( ', ', array_filter( array_map( $s, $v ), 'strlen' ) ) : $s( $v ); };
        $out = array();
        // upcoming CVE coverage: parallel lists cve_id / cve_status / nvd_link
        if( isset( $data['cve_id'] ) && is_array( $data['cve_id'] ) )
            foreach( array_values( $data['cve_id'] ) as $i => $cve )
                if( $s( $cve ) !== '' )
                    $out[] = array( 'kind' => 'upcoming CVE coverage', 'id' => '', 'name' => '', 'severity' => '', 'category' => '', 'action' => '',
                        'status' => $s( array_values( (array)( $data['cve_status'] ?? array() ) )[$i] ?? '' ), 'cve' => $s( $cve ), 'first_release' => '', 'latest_release' => '',
                        'details' => $s( array_values( (array)( $data['nvd_link'] ?? array() ) )[$i] ?? '' ), 'url' => $url );
        foreach( $data as $kind => $items )
        {
            if( in_array( $kind, array( 'cve_id', 'cve_status', 'nvd_link' ), TRUE ) || !is_array( $items ) )
                continue;
            foreach( $items as $e )
            {
                if( !is_array( $e ) )
                    continue;
                $rel = is_array( $e['release'] ?? null ) ? $e['release'] : array();
                $firstRel = $lastRel = '';
                foreach( $rel as $pkg => $x )
                    if( is_array( $x ) )
                    {
                        $firstRel = trim( $pkg . ' ' . $s( $x['first_release_version'] ?? '' ) . ' ' . substr( $s( $x['first_release_time'] ?? '' ), 0, 10 ) );
                        $lastRel = trim( $pkg . ' ' . $s( $x['last_release_version'] ?? '' ) . ' ' . substr( $s( $x['last_release_time'] ?? '' ), 0, 10 ) );
                        break;
                    }
                if( isset( $e['ori_release_version'] ) )
                {
                    $firstRel = trim( $s( $e['ori_release_version'] ) . ' ' . substr( $s( $e['ori_release_time'] ?? '' ), 0, 10 ) );
                    $lastRel = trim( $s( $e['latest_release_version'] ?? '' ) . ' ' . substr( $s( $e['latest_release_time'] ?? '' ), 0, 10 ) );
                }
                $details = array();
                foreach( array( 'description' => '', 'domain_name' => 'domain', 'ipaddr' => 'IP', 'geo' => 'geo', 'asn' => 'ASN', 'url' => 'URL', 'risk_level' => 'risk',
                             'filetype' => 'file type', 'size' => 'size', 'wildfire_verdict' => 'WildFire verdict', 'min_version' => 'PAN-OS from', 'create_time' => 'created' ) as $k => $label )
                    if( $s( $e[$k] ?? '' ) !== '' )
                        $details[] = ( $label !== '' ? $label . ': ' : '' ) . $s( $e[$k] );
                foreach( array( 'related_sha256_hashes' => 'SHA-256', 'hashes' => 'hashes', 'reference' => 'references' ) as $k => $label )
                    if( $list( $e[$k] ?? '' ) !== '' )
                        $details[] = $label . ': ' . mb_substr( $list( $e[$k] ), 0, 500 );
                if( is_array( $e['details'] ?? null ) && $s( $e['details']['change_data'] ?? '' ) !== '' )
                    $details[] = 'change: ' . $s( $e['details']['change_data'] );
                $out[] = array( 'kind' => self::KINDS[$kind] ?? str_replace( '_', ' ', (string)$kind ), 'id' => $s( $e['id'] ?? '' ),
                    'name' => $s( $e['name'] ?? $e['url'] ?? $e['ipaddr'] ?? $e['domain_name'] ?? '' ), 'severity' => $s( $e['severity'] ?? '' ),
                    'category' => $list( $e['category'] ?? $e['wildfire_verdict'] ?? '' ), 'action' => $s( $e['default_action'] ?? '' ), 'status' => $s( $e['status'] ?? '' ),
                    'cve' => $list( $e['cve'] ?? '' ), 'first_release' => $firstRel, 'latest_release' => $lastRel, 'details' => implode( '; ', $details ), 'url' => $url );
            }
        }
        return $out;
    }
}
