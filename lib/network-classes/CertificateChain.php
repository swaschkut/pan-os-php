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
 * The chain and the use of a certificate of a configuration (type=certificate):
 *
 * - the key of the certificate: algorithm, bits, EC curve (P-256 = prime256v1 / secp256r1, P-384, P-521)
 * - CA or not (basicConstraints CA:TRUE, or <ca>yes</ca> of the configuration)
 * - the chain: the issuer of the certificate among the certificates of the configuration (same subject as the issuer of
 *   the certificate and - where openssl can check it - the signature verified with its key), up to a self-signed one;
 *   an issuer that is not in the configuration: the chain is incomplete
 * - the use: SSL/TLS service profiles (and where they are used: GlobalProtect portal / gateway, management, captive
 *   portal, …), SSL decryption (forward trust / untrust, trusted root CA, inbound inspection), certificate profiles
 *
 * Chrome stops trusting CA keys with ECDSA P-256 on CHROME_P256_DISTRUST
 * (https://blog.google/security/keeping-https-connections-safe-in-chrome/): a certificate is affected when a CA of its
 * chain - the certificate itself when it is a CA - has a P-256 key.
 *
 * A certificate is looked for in its own scope first (the template of Panorama it is in, else the configuration
 * without the templates), then in the whole configuration, then - when given (type=certificate ca-archive=) - in the
 * CA certificates of the browsers: the certificate archive of type=chainguard (ChainGuardCertArchive: roots and
 * intermediates of Mozilla / Chrome / Apple / Microsoft built from CCADB itself, or an archive file). So an issuer
 * that is not in the configuration - a public CA - is found and its key checked too.
 * Read only: nothing of the configuration is changed.
 */
class CertificateChain
{
    /** the day Chrome stops trusting CA keys with ECDSA P-256 */
    const CHROME_P256_DISTRUST = '2027-03-15';

    /** the curves (OpenSSL name => NIST name) */
    const CURVES = array( 'prime256v1' => 'P-256', 'secp384r1' => 'P-384', 'secp521r1' => 'P-521' );

    /** the certificates of a document: spl_object_id(document) => list of entries */
    private static $docs = array();

    /** the result per certificate entry: spl_object_id(element) => analysis */
    private static $done = array();

    /** the certificates of a document by subject: spl_object_id(document) => subject => list of entries */
    private static $subjects = array();

    /** the uses of the certificates in a scope: spl_object_id(scope) => array( scope, name => list of texts ) */
    private static $uses = array();

    /** the browser CAs (ca-archive=): what to read (content | file), what was read (subject => list of entries) */
    private static $archiveSpec = null;
    private static $archive = null;
    private static $archiveCount = 0;

    /**
     * the CA certificates of the browsers for the issuers that are not in the configuration: 'ccadb' (built from CCADB
     * itself like type=chainguard - Mozilla / Chrome / Apple / Microsoft, roots and intermediates - kept one day in
     * <tmp>/pan-os-php-chainguard), a certificate archive (.tgz of type=chainguard actions=build-archive), 'content'
     * (only when named: pan-chainguard-content), or null (none)
     */
    public static function useArchive( ?string $spec ): void
    {
        self::$archiveSpec = $spec === null || trim( $spec ) === '' ? null : trim( $spec );
        self::$archive = null;
        self::$done = array();
    }

    /** the browser CAs from PEM texts (sha256 => array( type, pem )) - an archive already read, tests */
    public static function useArchiveCerts( array $certs ): void
    {
        self::$archiveSpec = null;
        self::$archive = array();
        self::$archiveCount = 0;
        self::$done = array();
        foreach( $certs as $sha => $c )
        {
            $info = self::parse( (string)$c['pem'] );
            if( $info === null )
                continue;
            $cn = '';
            if( preg_match( '/(?:^|, )(?:cn|commonname)=([^,]*)/', $info['subject'], $m ) )
                $cn = $m[1];
            $info['ca'] = TRUE;
            self::$archive[$info['subject']][] = array( 'node' => null, 'name' => "browser CA '" . ( $cn !== '' ? $cn : substr( (string)$sha, 0, 16 ) ) . "'",
                'scope' => null, 'info' => $info, 'source' => 'browser', 'sha256' => strtoupper( (string)$sha ), 'type' => $c['type'] ?? '' );
            self::$archiveCount++;
        }
    }

    /** how many browser CAs are known (0: no archive) */
    public static function archiveCount(): int
    {
        self::archive();
        return self::$archiveCount;
    }

    /** the browser CAs, read when first needed */
    private static function archive(): array
    {
        if( self::$archive !== null )
            return self::$archive;
        if( self::$archiveSpec === null )
            return self::$archive = array();
        if( !class_exists( 'ChainGuardCertArchive' ) )
            derr( 'ca-archive=: the certificate archive needs lib/misc-classes/ChainGuard.php (type=chainguard)', null, FALSE );
        try
        {
            $dir = sys_get_temp_dir() . '/pan-os-php-chainguard';
            $kind = strtolower( self::$archiveSpec );
            if( ( $kind === 'ccadb' || $kind === 'content' ) && !is_dir( $dir ) )
                mkdir( $dir, 0700, TRUE );
            if( $kind === 'ccadb' )
            {
                // built from CCADB once a day (the records and the PEMs of CCADB), kept as an archive
                $file = $dir . '/certificates-ccadb.tgz';
                if( is_file( $file ) && filemtime( $file ) >= time() - 86400 )
                    $a = ChainGuardCertArchive::fromFile( $file );
                else
                {
                    $b = ChainGuard::buildArchive( $dir, ChainGuardCcadb::ALL_VENDORS_POLICY, TRUE, null, FALSE, TRUE );
                    $a = $b['archive'];
                    $a->save( $file );
                }
            }
            elseif( $kind === 'content' )
                $a = ChainGuardCertArchive::fromUrl( ChainGuardCertArchive::CONTENT_URL, $dir . '/certificates-content.tgz', 6 * 3600 );
            else
                $a = ChainGuardCertArchive::fromFile( self::$archiveSpec );
        }
        catch( ChainGuardException $e )
        {
            derr( 'ca-archive=' . self::$archiveSpec . ': ' . $e->getMessage(), null, FALSE );
        }
        $spec = self::$archiveSpec;
        self::useArchiveCerts( $a->all() );
        self::$archiveSpec = $spec;
        return self::$archive;
    }

    /**
     * run an openssl function whose warning only means "not readable" - the error handler of pan-os-php stops the script
     * on every warning, also with @ (a certificate of the configuration that openssl can not read is skipped)
     */
    private static function quiet( callable $fn )
    {
        set_error_handler( function() { return TRUE; } );
        try
        {
            return $fn();
        }
        finally
        {
            restore_error_handler();
            while( openssl_error_string() !== FALSE );
        }
    }

    /** a curve as OpenSSL names it: P-256, p256, secp256r1, prime256v1 → prime256v1 ('' unknown) */
    public static function curveName( string $any ): string
    {
        $k = strtolower( str_replace( array( '-', '_', ' ' ), '', $any ) );
        $map = array( 'p256' => 'prime256v1', 'secp256r1' => 'prime256v1', 'prime256v1' => 'prime256v1', 'nistp256' => 'prime256v1',
            'p384' => 'secp384r1', 'secp384r1' => 'secp384r1', 'nistp384' => 'secp384r1',
            'p521' => 'secp521r1', 'secp521r1' => 'secp521r1', 'nistp521' => 'secp521r1' );
        return $map[$k] ?? $k;
    }

    /** the name of a curve to show: P-256 (prime256v1) */
    public static function curveText( ?string $curve ): string
    {
        if( $curve === null || $curve === '' )
            return '';
        return isset( self::CURVES[$curve] ) ? self::CURVES[$curve] : $curve;
    }

    /**
     * a certificate (PEM) read with openssl: subject, issuer (texts to compare), ca, algorithm, bits, curve, self-signed,
     * the openssl certificate (to check a signature) - null: not a certificate / no openssl
     */
    public static function parse( string $pem ): ?array
    {
        if( !function_exists( 'openssl_x509_read' ) || strpos( $pem, 'BEGIN CERTIFICATE' ) === FALSE )
            return null;
        $x = self::quiet( function() use ( $pem ) { return openssl_x509_read( $pem ); } );
        if( $x === FALSE || $x === null )
            return null;
        $p = self::quiet( function() use ( $x ) { return openssl_x509_parse( $x, FALSE ); } );
        if( !is_array( $p ) )
            return null;
        $alg = ''; $bits = null; $curve = '';
        $k = self::quiet( function() use ( $x ) { return openssl_pkey_get_public( $x ); } );
        if( $k !== FALSE )
        {
            $d = self::quiet( function() use ( $k ) { return openssl_pkey_get_details( $k ); } );
            $d = is_array( $d ) ? $d : array();
            if( isset( $d['rsa'] ) ) $alg = 'rsa';
            elseif( isset( $d['ec'] ) ) $alg = 'ec';
            elseif( isset( $d['dsa'] ) ) $alg = 'dsa';
            $bits = isset( $d['bits'] ) ? (int)$d['bits'] : null;
            if( isset( $d['ec']['curve_name'] ) )
                $curve = self::curveName( (string)$d['ec']['curve_name'] );
        }
        $subject = self::dn( $p['subject'] ?? array() );
        $issuer = self::dn( $p['issuer'] ?? array() );
        $ca = isset( $p['extensions']['basicConstraints'] ) && stripos( (string)$p['extensions']['basicConstraints'], 'CA:TRUE' ) !== FALSE;
        return array( 'subject' => $subject, 'issuer' => $issuer, 'ca' => $ca, 'algorithm' => $alg, 'bits' => $bits, 'curve' => $curve,
            'self_signed' => $subject === $issuer, 'x509' => $x, 'key' => $k !== FALSE ? $k : null );
    }

    /** a distinguished name of openssl_x509_parse as a text to compare (order kept, values trimmed, case of the names ignored) */
    private static function dn( array $dn ): string
    {
        $out = array();
        foreach( $dn as $k => $v )
            foreach( (array)$v as $one )
                $out[] = strtolower( (string)$k ) . '=' . trim( (string)$one );
        return implode( ', ', $out );
    }

    /** the scope of a node: the entry of the template / template stack of Panorama it is in, else the document element */
    public static function scope( DOMNode $node ): DOMElement
    {
        for( $n = $node; $n !== null && $n->parentNode !== null && !( $n->parentNode instanceof DOMDocument ); $n = $n->parentNode )
            if( $n instanceof DOMElement && $n->nodeName === 'entry' && $n->parentNode !== null
                && in_array( $n->parentNode->nodeName, array( 'template', 'template-stack' ), TRUE ) )
                return $n;
        return $node->ownerDocument->documentElement;
    }

    /** the node is inside a template / template stack below $scope (for the scope "configuration without templates") */
    private static function inTemplate( DOMNode $node, DOMElement $scope ): bool
    {
        for( $n = $node->parentNode; $n !== null && $n !== $scope; $n = $n->parentNode )
            if( in_array( $n->nodeName, array( 'template', 'template-stack' ), TRUE ) )
                return TRUE;
        return FALSE;
    }

    /** every certificate of the document with a certificate (public-key): node, name, scope, the parsed certificate */
    private static function index( DOMDocument $doc ): array
    {
        $id = spl_object_id( $doc );
        if( isset( self::$docs[$id] ) )
            return self::$docs[$id];
        $list = array();
        $xp = new DOMXPath( $doc );
        foreach( $xp->query( '//certificate/entry[public-key]' ) as $e )
        {
            /** @var DOMElement $e */
            $pk = $e->getElementsByTagName( 'public-key' )->item( 0 );
            $info = $pk !== null ? self::parse( $pk->textContent ) : null;
            if( $info === null )
                continue;
            $ca = $e->getElementsByTagName( 'ca' )->item( 0 );
            if( $ca !== null && $ca->parentNode === $e && trim( $ca->textContent ) === 'yes' )
                $info['ca'] = TRUE;
            $c = array( 'node' => $e, 'name' => $e->getAttribute( 'name' ), 'scope' => self::scope( $e ), 'info' => $info, 'source' => 'config' );
            $list[] = $c;
            self::$subjects[$id][$info['subject']][] = $c;
        }
        return self::$docs[$id] = $list;
    }

    /** the issuer of a certificate among the certificates of the configuration (own scope first), null: not there */
    private static function issuerOf( array $cert, array $index ): ?array
    {
        $found = array();
        $doc = $cert['node'] !== null ? $cert['node']->ownerDocument : null;
        $same = $doc !== null ? ( self::$subjects[spl_object_id( $doc )][$cert['info']['issuer']] ?? array() ) : array();
        foreach( $same as $c )
        {
            if( $c['node'] === $cert['node'] || $c['info']['subject'] !== $cert['info']['issuer'] )
                continue;
            // the signature, where openssl can check it (PHP 7.4 and later)
            if( !self::signedBy( $cert, $c ) )
                continue;
            $found[] = $c;
        }
        foreach( $found as $c )
            if( $c['scope'] === $cert['scope'] )
                return $c;
        if( count( $found ) )
            return $found[0];
        // not in the configuration: the CA certificates of the browsers (ca-archive=)
        foreach( self::archive()[$cert['info']['issuer']] ?? array() as $c )
            if( self::signedBy( $cert, $c ) )
                return $c;
        return null;
    }

    /** the certificate is signed with the key of the issuer (where openssl can check it - PHP 7.4 and later; else TRUE) */
    private static function signedBy( array $cert, array $issuer ): bool
    {
        if( !function_exists( 'openssl_x509_verify' ) || $issuer['info']['key'] === null )
            return TRUE;
        return self::quiet( function() use ( $cert, $issuer ) { return openssl_x509_verify( $cert['info']['x509'], $issuer['info']['key'] ); } ) === 1;
    }

    /**
     * the analysis of a certificate (its entry in the configuration):
     * - info: the parsed certificate (null: no certificate in it)
     * - chain: list of array( name, ca, curve, algorithm, bits ) - the certificate first, then its issuers
     * - complete: the chain ends at a self-signed certificate of the configuration
     * - p256_ca: names of the CAs of the chain with a P-256 key
     * - chrome: 'affected' (a CA of the chain has a P-256 key), 'unknown' (an issuer is not in the configuration),
     *   'no', '' (no certificate)
     * - used_by: texts (where the certificate is used)
     */
    public static function of( DOMElement $entry ): array
    {
        $id = spl_object_id( $entry );
        if( isset( self::$done[$id] ) )
            return self::$done[$id];
        $index = self::index( $entry->ownerDocument );
        $me = null;
        foreach( $index as $c )
            if( $c['node'] === $entry )
                $me = $c;
        $out = array( 'info' => $me !== null ? $me['info'] : null, 'chain' => array(), 'complete' => FALSE, 'p256_ca' => array(), 'chrome' => '',
            'used_by' => self::usedBy( $entry ) );
        // (kept only for the certificates of the index: they stay in memory, their id is not used again)
        if( $me === null )
            return $out;
        $seen = array();
        for( $c = $me, $depth = 0; $c !== null && $depth < 10; $depth++ )
        {
            $key = $c['node'] !== null ? 'n' . spl_object_id( $c['node'] ) : 'b' . $c['sha256'];
            if( isset( $seen[$key] ) )
                break;
            $seen[$key] = TRUE;
            $i = $c['info'];
            $out['chain'][] = array( 'name' => $c['name'], 'ca' => $i['ca'], 'curve' => $i['curve'], 'algorithm' => $i['algorithm'], 'bits' => $i['bits'],
                'source' => $c['source'] );
            if( $i['ca'] && $i['curve'] === 'prime256v1' )
                $out['p256_ca'][] = $c['name'];
            if( $i['self_signed'] )
            {
                $out['complete'] = TRUE;
                break;
            }
            $c = self::issuerOf( $c, $index );
        }
        $out['chrome'] = count( $out['p256_ca'] ) ? 'affected' : ( $out['complete'] ? 'no' : 'unknown' );
        return self::$done[$id] = $out;
    }

    /** the chain as a text: name (EC P-256, CA) <- issuer (…) <- … [issuer not in the configuration] */
    public static function chainText( array $a ): string
    {
        $parts = array();
        foreach( $a['chain'] as $c )
        {
            $key = $c['algorithm'] === 'ec' ? 'EC ' . self::curveText( $c['curve'] ) : strtoupper( (string)$c['algorithm'] ) . ( $c['bits'] ? ' ' . $c['bits'] : '' );
            $parts[] = $c['name'] . ' (' . trim( $key ) . ( $c['ca'] ? ', CA' : '' ) . ( ( $c['source'] ?? '' ) === 'browser' ? ', browser store' : '' ) . ')';
        }
        return implode( ' <- ', $parts ) . ( count( $parts ) && !$a['complete']
            ? ( self::$archive !== null && self::$archiveCount > 0 ? ' <- [issuer neither in the configuration nor a browser CA]' : ' <- [issuer not in the configuration]' ) : '' );
    }

    /** the result for Chrome as a text */
    public static function chromeText( array $a ): string
    {
        switch( $a['chrome'] )
        {
            case 'affected': return 'AFFECTED - P-256 CA key: ' . implode( ', ', $a['p256_ca'] ) . ' (Chrome distrust from ' . self::CHROME_P256_DISTRUST . ')';
            case 'unknown': return self::$archive !== null && self::$archiveCount > 0
                ? 'unknown - an issuer is neither in the configuration nor a CA of the browsers (check its key)'
                : 'unknown - an issuer is not in the configuration (check its key - or ca-archive=ccadb: the CAs of the browsers)';
            case 'no': return 'not affected';
        }
        return '';
    }

    /** where the certificate is used (in its scope) */
    public static function usedBy( DOMElement $entry ): array
    {
        $map = self::usesOf( self::scope( $entry ) );
        return $map[$entry->getAttribute( 'name' )] ?? array();
    }

    /** the uses of every certificate name in a scope - read once per scope (a template with 1000 certificates: one pass) */
    private static function usesOf( DOMElement $scope ): array
    {
        $sid = spl_object_id( $scope );
        if( isset( self::$uses[$sid] ) && self::$uses[$sid][0] === $scope )
            return self::$uses[$sid][1];
        $whole = $scope === $scope->ownerDocument->documentElement;
        $xp = new DOMXPath( $scope->ownerDocument );
        $take = function( string $path ) use ( $xp, $scope, $whole ) {
            $r = array();
            foreach( $xp->query( $path, $scope ) as $n )
                if( !$whole || !self::inTemplate( $n, $scope ) )
                    $r[] = $n;
            return $r;
        };
        $map = array();
        $add = function( string $name, string $text ) use ( &$map ) {
            $name = trim( $name );
            if( $name !== '' && !in_array( $text, $map[$name] ?? array(), TRUE ) )
                $map[$name][] = $text;
        };
        // SSL/TLS service profiles and where they are used
        $where = array();
        foreach( $take( './/ssl-tls-service-profile[not(entry)]' ) as $u )
            $where[trim( $u->textContent )][] = self::placeText( $u );
        foreach( $take( './/ssl-tls-service-profile/entry[certificate]' ) as $p )
        {
            /** @var DOMElement $p */
            $pn = $p->getAttribute( 'name' );
            $w = array_values( array_unique( $where[$pn] ?? array() ) );
            foreach( $p->childNodes as $c )
                if( $c instanceof DOMElement && $c->nodeName === 'certificate' )
                    $add( $c->textContent, "SSL/TLS service profile '" . $pn . "'" . ( count( $w ) ? ' (used by: ' . implode( ', ', $w ) . ')' : ' (not used)' ) );
        }
        foreach( $take( './/ssl-decrypt/forward-trust-certificate/*' ) as $u )
            $add( $u->textContent, 'SSL decryption: forward trust (' . $u->nodeName . ')' );
        foreach( $take( './/ssl-decrypt/forward-untrust-certificate/*' ) as $u )
            $add( $u->textContent, 'SSL decryption: forward untrust (' . $u->nodeName . ')' );
        foreach( $take( './/ssl-decrypt/trusted-root-CA/member' ) as $u )
            $add( $u->textContent, 'SSL decryption: trusted root CA' );
        foreach( $take( './/certificate-profile/entry/CA/entry' ) as $u )
        {
            /** @var DOMElement $u */
            $prof = $u->parentNode->parentNode;
            $add( $u->getAttribute( 'name' ), "certificate profile '" . ( $prof instanceof DOMElement ? $prof->getAttribute( 'name' ) : '' ) . "' (CA)" );
        }
        foreach( $take( './/ssl-inbound-inspection//member' ) as $u )
            $add( $u->textContent, 'SSL inbound inspection' . self::ruleText( $u ) );
        self::$uses[$sid] = array( $scope, $map );
        return $map;
    }

    /** a place of the configuration as a text: GlobalProtect portal 'x', management, captive portal, … */
    private static function placeText( DOMNode $n ): string
    {
        $labels = array( 'global-protect-portal' => 'GlobalProtect portal', 'global-protect-gateway' => 'GlobalProtect gateway',
            'captive-portal' => 'captive portal', 'clientless-vpn' => 'GlobalProtect clientless VPN', 'scep' => 'SCEP',
            'syslog' => 'syslog', 'user-id-collector' => 'User-ID', 'redistribution-agent' => 'redistribution agent' );
        for( $p = $n->parentNode; $p !== null && $p instanceof DOMElement; $p = $p->parentNode )
        {
            if( $p->nodeName === 'entry' && $p->parentNode !== null && isset( $labels[$p->parentNode->nodeName] ) )
                return $labels[$p->parentNode->nodeName] . " '" . $p->getAttribute( 'name' ) . "'";
            if( isset( $labels[$p->nodeName] ) )
                return $labels[$p->nodeName];
            if( $p->nodeName === 'system' && $p->parentNode !== null && $p->parentNode->nodeName === 'deviceconfig' )
                return 'management (web interface)';
        }
        $path = array();
        for( $p = $n; $p !== null && $p instanceof DOMElement && count( $path ) < 4; $p = $p->parentNode )
            $path[] = $p->nodeName === 'entry' ? "'" . $p->getAttribute( 'name' ) . "'" : $p->nodeName;
        return implode( '/', array_reverse( $path ) );
    }

    /** the rule of a node, as " (rule 'x')" */
    private static function ruleText( DOMNode $n ): string
    {
        for( $p = $n->parentNode; $p !== null && $p instanceof DOMElement; $p = $p->parentNode )
            if( $p->nodeName === 'entry' && $p->parentNode !== null && $p->parentNode->nodeName === 'rules' )
                return " (rule '" . $p->getAttribute( 'name' ) . "')";
        return '';
    }

    /** tests only: forget what was read (the documents of a test are built again) */
    public static function reset(): void
    {
        self::$docs = array();
        self::$done = array();
        self::$subjects = array();
        self::$uses = array();
        self::$archive = null;
        self::$archiveSpec = null;
        self::$archiveCount = 0;
    }
}
