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
 * ChainGuard - PHP implementation of pan-chainguard (https://github.com/PaloAltoNetworks/pan-chainguard,
 * ISC License, Copyright (c) 2024 Palo Alto Networks, Inc.) for pan-os-php.
 *
 * Problem: the PAN-OS root store (Default Trusted CAs) is only updated with major releases (10.x: 2020, 11.x / 12.x:
 * 11/2022). Root CAs that browsers trust today are missing - users get the forward-untrust certificate. Many servers
 * also send no or wrong intermediate certificates.
 * Solution: build an up-to-date root store from CCADB (Mozilla / Chrome / Apple / Microsoft), find the intermediate
 * CAs of these roots (intermediate preloading) and import all of them as trusted CA device certificates -
 * incrementally, only the own entries are touched: CG_<subject CN>_<first 6 characters of the SHA-256> (and the
 * LINK-<sha256> names of pan-chainguard / earlier versions, which an update renames once).
 *
 * pan-chainguard -> pan-os-php
 *   sprocket.py   ChainGuardCcadb::rootStore()           root store by policy
 *   chain.py      ChainGuardCcadb::intermediates()/tree() intermediate chains
 *   ratchet.py    ChainGuardCcadb::diffRootStores()       additions / removals
 *   link.py       ChainGuardCertArchive::build()          PEMs from Mozilla CSV / old archive / crt.sh
 *   fling.py      ChainGuardPanosTarget::defaultTrustedFingerprints()
 *   guard.py      ChainGuard + ChainGuardPanosTarget      firewall (shared / vsys), Panorama, Panorama template (+vsys)
 *   bashguard.py  ChainGuard + ChainGuardScmTarget        Strata Cloud Manager, snippet or folder
 *   chainring.py  ChainGuard::tree(), ChainGuardCertArchive::nameCollisions(), ChainGuardCcadb::lookup()
 *
 * The certificates come from CCADB itself (the Common CA Database of Mozilla, Microsoft, Google, Apple and others): the
 * records (which CA is trusted by which browser) and the PEMs of all its certificates (AllCertificatePEMsCSVFormat, one
 * file per year of "valid from") - no dependency on pan-chainguard or its content repository. crt.sh only for a
 * certificate whose PEM CCADB does not have (nocrtsh: never). The archive of pan-chainguard-content can still be named
 * explicitly (certs=content).
 *
 * Communication only through the pan-os-php connectors: PanAPIConnector (XML API, key store) and PanSCMAPIConnector
 * (OAuth2 key store). Downloads of public data (CCADB, crt.sh) use ChainGuardUtil::http().
 *
 * Errors: ChainGuardException. Output: optional logger callback function( string $level, string $message )
 * ($level = info|debug|warning) - the library itself prints nothing (the commit uses PanAPIConnector::checkCommitResponse).
 *
 * CLI: utils/lib/CHAINGUARD__.php (pan-os-php type=chainguard)
 */

class ChainGuardException extends Exception
{
}

/* ======================================================================= */

/** Helpers: names, fingerprints, CSV, HTTP download, tar.gz (no Phar needed) */
class ChainGuardUtil
{
    /** names of pan-chainguard / earlier versions: LINK-<SHA-256> (still recognised as own, renamed by an update) */
    const NAME_PREFIX = 'LINK-';
    /** names now: CG_<subject CN>_<first HASH_LEN characters of the SHA-256> - readable like the Default Trusted CAs */
    const NAME_PREFIX_CG = 'CG_';
    const HASH_LEN = 6;
    /** PAN-OS / Panorama: 31 characters (Panorama limit); SCM: 63 */
    const NAME_LEN_PANOS = 31;
    const NAME_LEN_SCM = 63;

    /** certificates PAN-OS can not import (signature algorithm rsassaPss) */
    const EXCLUDE_CERTS = array(
        '233525D6E906A9B99176204E3C2B4FBF5CEE03F2D126B2E64428BDF97CBC6138',
    );

    /** import errors which only skip the certificate */
    const SKIP_IMPORT_ERRORS = array(
        'Certificate is expired',
        'Unsupported digest or keys used in FIPS-CC mode',
        'Failed to create xml node.',
    );

    /**
     * run a PHP function whose warning only means "failed" (openssl, fopen, gzdecode, ...) - the error handler of
     * pan-os-php stops the script on every warning, also with @
     */
    public static function quiet( $fn )
    {
        set_error_handler( function() { return TRUE; } );
        try
        {
            return $fn();
        }
        finally
        {
            restore_error_handler();
        }
    }

    public static function userAgent()
    {
        return 'pan-os-php-chainguard/' . ( class_exists('PH', FALSE) ? PH::frameworkVersion() : 'lib' );
    }

    /** the name of pan-chainguard / earlier versions: LINK-<SHA-256> (recognised, no longer made) */
    public static function nameFromSha256( $sha256, $len = self::NAME_LEN_PANOS )
    {
        return substr( self::NAME_PREFIX . strtoupper( $sha256 ), 0, $len );
    }

    /**
     * the name of a certificate: CG_<subject CN>_<first 6 characters of the SHA-256>, e.g. CG_DigiCert_Global_Root_G2_3A1F9C
     * (named after the subject, like the Default Trusted CAs of PAN-OS; the CN shortened to the length of the target -
     * 31 PAN-OS / Panorama, 63 SCM; characters other than letters / digits: _; the hash keeps the names unique)
     */
    public static function nameFor( $sha256, $pem, $len = self::NAME_LEN_PANOS )
    {
        $cn = '';
        $p = self::quiet( function() use ( $pem ) { return openssl_x509_parse( (string)$pem ); } );
        if( is_array( $p ) )
            foreach( array( 'CN', 'OU', 'O' ) as $k )
                if( isset( $p['subject'][$k] ) && $cn === '' )
                    $cn = is_array( $p['subject'][$k] ) ? (string)end( $p['subject'][$k] ) : (string)$p['subject'][$k];
        return self::nameFromCn( $sha256, $cn, $len );
    }

    /** the name from the CN (see nameFor) */
    public static function nameFromCn( $sha256, $cn, $len = self::NAME_LEN_PANOS )
    {
        $hash = substr( strtoupper( (string)$sha256 ), 0, self::HASH_LEN );
        $cn = trim( (string)preg_replace( '/[^A-Za-z0-9]+/', '_', (string)$cn ), '_' );
        $room = $len - strlen( self::NAME_PREFIX_CG ) - 1 - self::HASH_LEN;
        $cn = rtrim( substr( $cn, 0, max( 0, $room ) ), '_' );
        return self::NAME_PREFIX_CG . ( $cn !== '' ? $cn . '_' : '' ) . $hash;
    }

    /** an own name: CG_[<CN>_]<6 hex> or LINK-<hex> of the full length */
    public static function isManagedName( $name, $len = self::NAME_LEN_PANOS )
    {
        $name = (string)$name;
        $n = $len - strlen( self::NAME_PREFIX );
        if( preg_match( '/^' . preg_quote( self::NAME_PREFIX, '/' ) . '[A-F0-9]{' . $n . '}$/', $name ) )
            return TRUE;
        return strlen( $name ) <= $len
            && (bool)preg_match( '/^' . preg_quote( self::NAME_PREFIX_CG, '/' ) . '(?:[A-Za-z0-9]+(?:_[A-Za-z0-9]+)*_)?[A-F0-9]{' . self::HASH_LEN . '}$/', $name );
    }

    /** the start of the SHA-256 in an own name (LINK-: 26 / 58 characters, CG_: 6), null: not an own name */
    public static function shaPrefixOfName( $name, $len = self::NAME_LEN_PANOS )
    {
        if( !self::isManagedName( $name, $len ) )
            return null;
        $name = (string)$name;
        if( strpos( $name, self::NAME_PREFIX ) === 0 )
            return substr( $name, strlen( self::NAME_PREFIX ) );
        return substr( $name, -self::HASH_LEN );
    }

    /**
     * normalise a certificate: PEM, DER or PEM in single quotes (CCADB CSV) -> PEM; null if invalid
     */
    public static function normalizePem( $data )
    {
        $data = (string)$data;
        // DER (binary, a SEQUENCE: 0x30) as it is - trimming would cut a last byte that looks like a blank / quote
        if( strpos( $data, '-----BEGIN CERTIFICATE-----' ) !== FALSE || !isset( $data[0] ) || $data[0] !== "\x30" )
            $data = trim( $data, " \t\r\n'\"" );
        if( strpos( $data, '-----BEGIN CERTIFICATE-----' ) === FALSE )
            $data = "-----BEGIN CERTIFICATE-----\n" . chunk_split( base64_encode( $data ), 64, "\n" ) . "-----END CERTIFICATE-----";
        if( !preg_match( '/-----BEGIN CERTIFICATE-----[A-Za-z0-9+\/=\s]+-----END CERTIFICATE-----/', $data, $m ) )
            return null;
        $b64 = preg_replace( '/\s+|-----(BEGIN|END) CERTIFICATE-----/', '', $m[0] );
        $pem = "-----BEGIN CERTIFICATE-----\n" . chunk_split( (string)$b64, 64, "\n" ) . "-----END CERTIFICATE-----\n";
        return self::quiet( function() use ( $pem ) { return openssl_x509_read( $pem ); } ) !== FALSE ? $pem : null;
    }

    /** SHA-256 fingerprint in upper case (like CCADB) */
    public static function fingerprint( $pem )
    {
        $fp = self::quiet( function() use ( $pem ) { return openssl_x509_fingerprint( $pem, 'sha256' ); } );
        return is_string( $fp ) ? strtoupper( $fp ) : null;
    }

    /**
     * read a CSV file row by row (header -> associative array)
     * @param callable $cb function( array $row )
     * @param string[] $expected required columns
     * @return int number of rows
     */
    public static function readCsv( $path, $cb, $expected = array() )
    {
        $fh = self::quiet( function() use ( $path ) { return fopen( $path, 'rb' ); } );
        if( $fh === FALSE )
            throw new ChainGuardException( "CSV not readable: " . $path );
        try
        {
            $head = fgetcsv( $fh, null, ',', '"', '' );
            if( !is_array( $head ) )
                throw new ChainGuardException( "CSV empty: " . $path );
            $head[0] = preg_replace( '/^\xEF\xBB\xBF/', '', (string)$head[0] );
            $missing = array_diff( $expected, $head );
            if( count( $missing ) > 0 )
                throw new ChainGuardException( "CSV " . $path . ": missing columns: " . implode( ', ', $missing ) );
            $n = count( $head );
            $rows = 0;
            while( ( $r = fgetcsv( $fh, null, ',', '"', '' ) ) !== FALSE )
            {
                if( $r === array( null ) )
                    continue;
                $r = array_pad( array_slice( $r, 0, $n ), $n, '' );
                $cb( array_combine( $head, array_map( 'strval', $r ) ) );
                $rows++;
            }
            return $rows;
        }
        finally
        {
            fclose( $fh );
        }
    }

    /**
     * HTTP GET of public data (CCADB, GitHub, crt.sh) - the TLS certificate is verified
     * @return array [http code, body]
     */
    public static function http( $url, $timeout = 300 )
    {
        $ch = curl_init( $url );
        curl_setopt_array( $ch, array(
            CURLOPT_RETURNTRANSFER => TRUE,
            CURLOPT_FOLLOWLOCATION => TRUE,
            CURLOPT_MAXREDIRS => 5,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_CONNECTTIMEOUT => 20,
            CURLOPT_HTTPHEADER => array( 'User-Agent: ' . self::userAgent() ),
        ) );
        $body = curl_exec( $ch );
        $err = curl_error( $ch );
        $code = (int)curl_getinfo( $ch, CURLINFO_RESPONSE_CODE );
        unset( $ch );
        if( $body === FALSE )
            throw new ChainGuardException( "download " . $url . ": " . $err );
        return array( $code, (string)$body );
    }

    public static function downloadTo( $url, $file, $timeout = 300 )
    {
        list( $code, $body ) = self::http( $url, $timeout );
        if( $code !== 200 || $body === '' )
            throw new ChainGuardException( "download " . $url . ": HTTP " . $code );
        $dir = dirname( $file );
        if( !is_dir( $dir ) && !self::quiet( function() use ( $dir ) { return mkdir( $dir, 0700, TRUE ); } ) && !is_dir( $dir ) )
            throw new ChainGuardException( "folder can not be created: " . $dir );
        $tmp = $file . '.part';
        if( self::quiet( function() use ( $tmp, $body, $file ) { return file_put_contents( $tmp, $body ) !== FALSE && rename( $tmp, $file ); } ) !== TRUE )
            throw new ChainGuardException( "file not writable: " . $file );
    }

    /**
     * extract tar / tar.gz (regular files only; ustar, GNU long name, PAX path)
     * @return string[] path => content
     */
    public static function untar( $data )
    {
        if( strncmp( $data, "\x1f\x8b", 2 ) === 0 )
        {
            $d = self::quiet( function() use ( $data ) { return gzdecode( $data ); } );
            if( $d === FALSE )
                throw new ChainGuardException( 'gzip data broken' );
            $data = $d;
        }
        $out = array();
        $off = 0;
        $len = strlen( $data );
        $longName = null;
        while( $off + 512 <= $len )
        {
            $h = substr( $data, $off, 512 );
            if( trim( $h, "\0" ) === '' )
                break;
            $name = rtrim( substr( $h, 0, 100 ), "\0" );
            $sizeField = trim( substr( $h, 124, 12 ), " \0" );
            $size = $sizeField === '' ? 0 : (int)octdec( $sizeField );
            $type = $h[156];
            if( substr( $h, 257, 5 ) === 'ustar' )
            {
                $prefix = rtrim( substr( $h, 345, 155 ), "\0" );
                if( $prefix !== '' )
                    $name = $prefix . '/' . $name;
            }
            $off += 512;
            $body = (string)substr( $data, $off, $size );
            $off += (int)( ceil( $size / 512 ) * 512 );

            if( $type === 'L' )
                $longName = rtrim( $body, "\0" );
            elseif( $type === 'x' )
            {
                if( preg_match( '/^\d+ path=(.*)$/m', $body, $m ) )
                    $longName = $m[1];
            }
            elseif( $type === '0' || $type === "\0" )
            {
                $out[$longName !== null ? $longName : $name] = $body;
                $longName = null;
            }
            else
                $longName = null;
        }
        return $out;
    }

    /**
     * create tar.gz (ustar)
     * @param string[] $files path (< 100 characters) => content
     */
    public static function tarGz( $files )
    {
        $tar = '';
        $now = time();
        foreach( $files as $name => $content )
        {
            if( strlen( $name ) > 99 )
                throw new ChainGuardException( "path too long for ustar: " . $name );
            $size = strlen( $content );
            $h = str_pad( $name, 100, "\0" )
                . sprintf( "%07o\0", 0644 ) . sprintf( "%07o\0", 0 ) . sprintf( "%07o\0", 0 )
                . sprintf( "%011o\0", $size ) . sprintf( "%011o\0", $now )
                . '        ' . '0' . str_repeat( "\0", 100 )
                . "ustar\0" . '00' . str_repeat( "\0", 32 + 32 + 8 + 8 + 155 + 12 );
            $sum = 0;
            for( $i = 0; $i < 512; $i++ )
                $sum += ord( $h[$i] );
            $h = substr_replace( $h, sprintf( "%06o\0 ", $sum ), 148, 8 );
            $tar .= $h . $content . str_repeat( "\0", ( 512 - $size % 512 ) % 512 );
        }
        $tar .= str_repeat( "\0", 1024 );
        return (string)gzencode( $tar, 9 );
    }

    /** CN of a PAN-OS subject string "/C=US/O=X/CN=Name" */
    public static function cnFromSubject( $subject )
    {
        if( $subject === null )
            return null;
        if( preg_match( '#/CN=((?:\\\\.|[^/\\\\])*)(?=/|$)#', $subject, $m ) )
            return (string)preg_replace( '/\\\\(.)/', '$1', $m[1] );
        return null;
    }

    public static function isList( $a )
    {
        return $a === array() || array_keys( $a ) === range( 0, count( $a ) - 1 );
    }
}

/* ======================================================================= */

/**
 * CCADB data: root store by policy (sprocket.py) and intermediate CAs (chain.py).
 * The big CSV is read once, only the needed columns are kept.
 */
class ChainGuardCcadb
{
    const URL_ALL_CERTS = 'https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatv5';
    const URL_ROOT_TRUST = 'https://ccadb.my.salesforce-sites.com/ccadb/AllIncludedRootCertsCSV';
    const URL_ONECRL = 'https://ccadb.my.salesforce-sites.com/mozilla/IntermediateCertsInOneCRLReportCSV';
    const URL_MOZILLA_INT = 'https://ccadb.my.salesforce-sites.com/mozilla/MozillaIntermediateCertsCSVReport';
    const URL_PUBLIC_INT_PEM = 'https://ccadb.my.salesforce-sites.com/mozilla/PublicAllIntermediateCertsWithPEMCSV';
    /** the PEMs of every certificate of CCADB, one file per year of "valid from" (NotBeforeYear=) */
    const URL_ALL_PEMS = 'https://ccadb.my.salesforce-sites.com/ccadb/AllCertificatePEMsCSVFormat?NotBeforeYear=';

    const FILES = array(
        'all_certs' => array( 'AllCertificateRecordsReport.csv', self::URL_ALL_CERTS ),
        'root_trust' => array( 'AllIncludedRootCertsCSV.csv', self::URL_ROOT_TRUST ),
        'onecrl' => array( 'IntermediateCertsInOneCRL.csv', self::URL_ONECRL ),
        'mozilla' => array( 'MozillaIntermediateCerts.csv', self::URL_MOZILLA_INT ),
        'public_pem' => array( 'PublicAllIntermediateCertsWithPEMReport.csv', self::URL_PUBLIC_INT_PEM ),
    );

    const SOURCES = array( 'mozilla', 'chrome', 'apple', 'microsoft' );
    const TRUST_BITS = array( 'CLIENT_AUTHENTICATION', 'CODE_SIGNING', 'DOCUMENT_SIGNING', 'OCSP_SIGNING',
        'SECURE_EMAIL', 'SERVER_AUTHENTICATION', 'TIME_STAMPING' );
    const DEFAULT_POLICY = array( 'sources' => array( 'mozilla' ), 'operation' => 'union', 'trust_bits' => array() );
    /** policy of pan-chainguard-content: union of all four vendor root stores */
    const ALL_VENDORS_POLICY = array( 'sources' => array( 'mozilla', 'chrome', 'apple', 'microsoft' ), 'operation' => 'union', 'trust_bits' => array() );

    /** roots pan-chainguard excludes on purpose (incidents / distrust) */
    const BLOCKED_ROOTS = array(
        '7DD78D5F4F13459A83DFF9ABBBA62EDBAF6F2D102BF257FD712F4D9F2746ED8D', // emSign Root TLS CA - G3
        '86A1ECBA089C4A8D3BBE2734C612BA341D813E043CF9E8A862CD5C57A36BBE6B', // emSign ECC Root CA - G3
        'D7A7A0FB5D7E2731D771E9484EBCDEF71D5F0C3E0A2948782BC83EE0EA699EF4', // AAA Certificate Services
    );
    /** roots without intermediate preloading */
    const EXCLUDE_INTERMEDIATES_FOR = array(
        'C0A6F4DC63A24BFDCF54EF2A6A082A0A72DE35803E2FF5FF527AE5D87206DFD5',
    );

    const STATUS_COLS = array( 'mozilla' => 'Mozilla Status', 'chrome' => 'Chrome Status',
        'apple' => 'Apple Status', 'microsoft' => 'Microsoft Status' );
    const TRUST_MAP = array(
        'Client Authentication' => 'CLIENT_AUTHENTICATION', 'Code Signing' => 'CODE_SIGNING',
        'Document Signing' => 'DOCUMENT_SIGNING', 'OCSP Signing' => 'OCSP_SIGNING',
        'Secure Email' => 'SECURE_EMAIL', 'Server Authentication' => 'SERVER_AUTHENTICATION',
        'Time Stamping' => 'TIME_STAMPING',
    );

    /** @var array sha256 => data of all valid certificates */
    private $certs = array();
    /** @var string[] sha256 => reason */
    private $invalid = array();
    /** @var array parent sha256 => child sha256[] */
    private $children = array();
    /** @var array|null AllIncludedRootCerts: sha256 => row */
    private $trust = null;
    /** @var callable */
    private $log;

    /**
     * @param string $allCertsCsv AllCertificateRecordsReport.csv (required)
     * @param string|null $rootTrustCsv AllIncludedRootCertsCSV.csv (recommended: trust bits per vendor)
     * @param string|null $oneCrlCsv IntermediateCertsInOneCRL.csv (recommended)
     * @param callable|null $logger
     */
    public function __construct( $allCertsCsv, $rootTrustCsv = null, $oneCrlCsv = null, $logger = null )
    {
        $this->log = $logger !== null ? $logger : function( $l, $m ) {};
        $onecrl = array();
        if( $oneCrlCsv !== null )
            ChainGuardUtil::readCsv( $oneCrlCsv, function( $r ) use ( &$onecrl ) {
                $onecrl[strtoupper( $r['SHA-256 Fingerprint'] )] = $r['Revocation Status'];
            }, array( 'SHA-256 Fingerprint' ) );
        if( $rootTrustCsv !== null )
        {
            $this->trust = array();
            ChainGuardUtil::readCsv( $rootTrustCsv, function( $r ) {
                $this->trust[strtoupper( $r['SHA-256 Fingerprint'] )] = $r;
            }, array( 'SHA-256 Fingerprint', 'Google Chrome Status', 'Microsoft EKUs' ) );
        }
        $this->load( $allCertsCsv, $onecrl );
    }

    /**
     * download the CSV files into a cache folder and create the object
     * @param int $maxAge seconds before a file is downloaded again
     */
    public static function fromCcadb( $cacheDir, $maxAge = 86400, $logger = null )
    {
        $p = self::fetchFiles( $cacheDir, array( 'all_certs', 'root_trust', 'onecrl' ), $maxAge, $logger );
        return new self( $p['all_certs'], $p['root_trust'], $p['onecrl'], $logger );
    }

    /**
     * the PEM files of CCADB for these years of "valid from" (AllCertificatePEMsCSVFormat?NotBeforeYear=), kept $maxAge
     * @param int[] $years
     * @return string[] year => local path
     */
    public static function fetchPemFiles( $cacheDir, $years, $maxAge = 86400, $logger = null )
    {
        $out = array();
        $years = array_unique( array_map( 'intval', $years ) );
        sort( $years );
        foreach( $years as $y )
        {
            if( $y < 1970 || $y > 2100 )
                continue;
            $path = rtrim( $cacheDir, '/' ) . '/AllCertificatePEMs-' . $y . '.csv';
            if( !is_file( $path ) || filemtime( $path ) < time() - $maxAge )
            {
                if( $logger !== null )
                    $logger( 'info', "download " . self::URL_ALL_PEMS . $y );
                ChainGuardUtil::downloadTo( self::URL_ALL_PEMS . $y, $path );
            }
            $out[$y] = $path;
        }
        return $out;
    }

    /** the year of "valid from" of a certificate of CCADB (null: not known) */
    public function validFromYear( $sha256 )
    {
        $c = $this->get( $sha256 );
        if( $c === null || !isset( $c['valid_from'] ) || !preg_match( '/^(\d{4})/', (string)$c['valid_from'], $m ) )
            return null;
        return (int)$m[1];
    }

    /**
     * @param string[] $keys keys of self::FILES
     * @return string[] key => local path
     */
    public static function fetchFiles( $cacheDir, $keys, $maxAge = 86400, $logger = null )
    {
        $out = array();
        foreach( $keys as $k )
        {
            if( !isset( self::FILES[$k] ) )
                throw new ChainGuardException( "unknown CCADB file " . $k );
            list( $file, $url ) = self::FILES[$k];
            $path = rtrim( $cacheDir, '/' ) . '/' . $file;
            if( !is_file( $path ) || filemtime( $path ) < time() - $maxAge )
            {
                if( $logger !== null )
                    $logger( 'info', "download " . $url );
                ChainGuardUtil::downloadTo( $url, $path );
            }
            $out[$k] = $path;
        }
        return $out;
    }

    private function load( $csv, $onecrl )
    {
        $now = time();
        $n = ChainGuardUtil::readCsv( $csv, function( $r ) use ( $onecrl, $now ) {
            $sha = strtoupper( $r['SHA-256 Fingerprint'] );
            $type = $r['Certificate Record Type'];
            $parent = strtoupper( $r['Parent SHA-256 Fingerprint'] );
            $name = $r['Certificate Name'];

            if( !in_array( $r['Revocation Status'], array( '', 'Not Revoked' ), TRUE ) )
            {
                $this->invalid[$sha] = $r['Revocation Status'] . " " . $sha . " " . $name;
                return;
            }
            $from = self::date( $r['Valid From (GMT)'] );
            $to = self::date( $r['Valid To (GMT)'] );
            if( $from !== null && $now < $from )
            {
                $this->invalid[$sha] = "not yet valid (valid from " . $r['Valid From (GMT)'] . ") " . $sha . " " . $name;
                return;
            }
            if( $to !== null && $to < $now )
            {
                $this->invalid[$sha] = "expired (valid to " . $r['Valid To (GMT)'] . ") " . $sha . " " . $name;
                return;
            }
            // duplicate fingerprints: keep a root, else the first intermediate
            if( isset( $this->certs[$sha] ) && ( $this->certs[$sha]['type'] === 'root' || $type !== 'Root Certificate' ) )
                return;

            if( $type === 'Root Certificate' )
            {
                if( $parent !== '' )
                {
                    $this->invalid[$sha] = "root with parent: " . $sha;
                    return;
                }
            }
            elseif( $type === 'Intermediate Certificate' )
            {
                if( isset( $onecrl[$sha] ) )
                {
                    $this->invalid[$sha] = "in OneCRL (" . $onecrl[$sha] . ") " . $sha . " " . $name;
                    return;
                }
                if( $parent === '' )
                {
                    $this->invalid[$sha] = "intermediate without parent: " . $sha;
                    return;
                }
                if( !in_array( 'SERVER_AUTHENTICATION', self::trustBits( $r['Derived Trust Bits'] ), TRUE ) )
                {
                    $this->invalid[$sha] = "missing SERVER_AUTHENTICATION: " . $sha;
                    return;
                }
            }
            else
                return;

            $status = array();
            foreach( self::STATUS_COLS as $src => $col )
                if( isset( $r[$col] ) && $r[$col] === 'Included' )
                    $status[] = $src;

            $this->certs[$sha] = array(
                'sha256' => $sha,
                'type' => $type === 'Root Certificate' ? 'root' : 'intermediate',
                'name' => $name,
                'owner' => $r['CA Owner'],
                'parent' => $parent,
                'parent_name' => $r['Parent Certificate Name'],
                'status' => $status,
                'status_root' => $r['Status of Root Cert'],
                'trust_bits' => $type === 'Root Certificate' ? self::trustBits( $r['Trust Bits for Root Cert'] ) : array(),
                'valid_to' => $r['Valid To (GMT)'],
                'valid_from' => $r['Valid From (GMT)'],
            );
        }, array( 'Certificate Record Type', 'SHA-256 Fingerprint', 'Parent SHA-256 Fingerprint', 'Certificate Name',
            'Revocation Status', 'Valid From (GMT)', 'Valid To (GMT)', 'Derived Trust Bits',
            'Trust Bits for Root Cert', 'Status of Root Cert', 'CA Owner', 'Parent Certificate Name' ) );

        foreach( $this->certs as $sha => $c )
            if( $c['type'] === 'intermediate' )
                $this->children[$c['parent']][] = $sha;

        ( $this->log )( 'debug', sprintf( 'CCADB: %d rows, %d valid, %d invalid', $n, count( $this->certs ), count( $this->invalid ) ) );
    }

    private static function date( $s )
    {
        $d = DateTimeImmutable::createFromFormat( '!Y.m.d', trim( (string)$s ), new DateTimeZone( 'UTC' ) );
        return $d ? $d->getTimestamp() : null;
    }

    private static function trustBits( $s )
    {
        $out = array();
        foreach( array_filter( explode( ';', (string)$s ) ) as $x )
            $out[] = isset( self::TRUST_MAP[trim( $x )] ) ? self::TRUST_MAP[trim( $x )] : 'OTHER';
        return array_values( array_unique( $out ) );
    }

    /**
     * server authentication trust of one vendor (AllIncludedRootCertsCSV); null = no information
     */
    private function vendorServerAuth( $source, $sha )
    {
        if( $this->trust === null || !isset( $this->trust[$sha] ) )
            return null;
        $r = $this->trust[$sha];
        $bits = function( $col ) use ( $r ) {
            return array_map( 'trim', array_filter( explode( ';', isset( $r[$col] ) ? (string)$r[$col] : '' ) ) );
        };
        switch( $source )
        {
            case 'mozilla':
                return in_array( 'Websites', $bits( 'Mozilla Trust Bits' ), TRUE );
            case 'chrome':
                // the Chrome root store only trusts server authentication
                return isset( $r['Google Chrome Status'] ) && $r['Google Chrome Status'] === 'Included';
            case 'apple':
                return in_array( 'serverAuth', $bits( 'Apple Trust Bits' ), TRUE );
            case 'microsoft':
                return in_array( 'Server Authentication', $bits( 'Microsoft EKUs' ), TRUE );
        }
        return null;
    }

    /**
     * check and complete a policy: {"sources": [...], "operation": "union|intersection", "trust_bits": [...]}
     */
    public static function validatePolicy( $policy )
    {
        if( is_string( $policy ) )
        {
            $json = is_file( $policy ) ? file_get_contents( $policy ) : $policy;
            $policy = json_decode( (string)$json, TRUE );
            if( !is_array( $policy ) )
                throw new ChainGuardException( 'policy: invalid JSON' );
        }
        $policy = array_merge( self::DEFAULT_POLICY, $policy );
        $sources = array();
        foreach( (array)$policy['sources'] as $s )
        {
            $s = strtolower( (string)$s );
            $sources[] = $s === 'google' ? 'chrome' : $s;
        }
        if( count( $sources ) === 0 || count( array_diff( $sources, self::SOURCES ) ) > 0 )
            throw new ChainGuardException( 'policy: invalid sources "' . implode( ',', $sources ) . '" - ' . implode( '|', self::SOURCES ) );
        if( !in_array( $policy['operation'], array( 'union', 'intersection' ), TRUE ) )
            throw new ChainGuardException( 'policy: operation must be union|intersection' );
        $tb = array_values( (array)$policy['trust_bits'] );
        if( count( array_diff( $tb, self::TRUST_BITS ) ) > 0 )
            throw new ChainGuardException( 'policy: invalid trust_bits - ' . implode( '|', self::TRUST_BITS ) );
        return array( 'sources' => array_values( array_unique( $sources ) ), 'operation' => $policy['operation'], 'trust_bits' => $tb );
    }

    /**
     * root store by policy (sprocket.py)
     * @param array|string $policy array, JSON string or JSON file
     * @return array sha256 => data incl. 'sources'
     */
    public function rootStore( $policy = self::DEFAULT_POLICY )
    {
        $policy = self::validatePolicy( $policy );
        $sets = array();
        foreach( $policy['sources'] as $src )
        {
            $set = array();
            foreach( $this->certs as $sha => $c )
            {
                if( $c['type'] !== 'root' || in_array( $sha, self::BLOCKED_ROOTS, TRUE ) || !in_array( $src, $c['status'], TRUE ) )
                    continue;
                if( count( $c['trust_bits'] ) > 0 && count( array_diff( $policy['trust_bits'], $c['trust_bits'] ) ) > 0 )
                    continue;
                $sa = $this->vendorServerAuth( $src, $sha );
                if( $sa === FALSE )
                    continue;
                if( $sa === null && $this->trust !== null )
                    ( $this->log )( 'debug', "no trust settings for " . $sha . " (" . $c['name'] . "), kept" );
                $set[$sha] = TRUE;
            }
            ( $this->log )( 'debug', $src . ": " . count( $set ) . ' roots' );
            $sets[] = $set;
        }
        $result = array_shift( $sets );
        foreach( $sets as $s )
            $result = $policy['operation'] === 'union' ? $result + $s : array_intersect_key( $result, $s );

        $out = array();
        foreach( array_keys( $result ) as $sha )
        {
            $c = $this->certs[$sha];
            $c['sources'] = array_values( array_intersect( $policy['sources'], $c['status'] ) );
            $out[$sha] = $c;
        }
        ksort( $out );
        return $out;
    }

    /**
     * intermediate CAs below the roots (chain.py)
     * @param string[] $roots sha256 list
     * @return array sha256 => data
     */
    public function intermediates( $roots )
    {
        $out = array();
        foreach( $roots as $root )
        {
            $root = strtoupper( $root );
            if( isset( $this->invalid[$root] ) )
            {
                ( $this->log )( 'warning', "invalid certificate: " . $this->invalid[$root] );
                continue;
            }
            if( !isset( $this->certs[$root] ) )
            {
                ( $this->log )( 'warning', "not found in CCADB: " . $root );
                continue;
            }
            if( in_array( $root, self::EXCLUDE_INTERMEDIATES_FOR, TRUE ) )
                continue;
            $stack = isset( $this->children[$root] ) ? $this->children[$root] : array();
            while( count( $stack ) > 0 )
            {
                $sha = array_pop( $stack );
                if( isset( $out[$sha] ) )
                    continue;
                $out[$sha] = $this->certs[$sha];
                if( isset( $this->children[$sha] ) )
                    foreach( $this->children[$sha] as $c )
                        $stack[] = $c;
            }
        }
        ksort( $out );
        return $out;
    }

    /**
     * tree root -> intermediates (chain.py --tree)
     * @param string[] $roots
     * @return array [ {sha256, type, name, owner, children: [...]} ]
     */
    public function tree( $roots, $maxDepth = 0 )
    {
        $build = function( $sha, $depth, $seen ) use ( &$build, $maxDepth ) {
            $c = $this->certs[$sha];
            $node = array( 'sha256' => $sha, 'type' => $c['type'], 'name' => $c['name'], 'owner' => $c['owner'], 'children' => array() );
            if( $maxDepth > 0 && $depth >= $maxDepth )
                return $node;
            $seen[$sha] = TRUE;
            if( isset( $this->children[$sha] ) )
                foreach( $this->children[$sha] as $ch )
                    if( !isset( $seen[$ch] ) )
                        $node['children'][] = $build( $ch, $depth + 1, $seen );
            return $node;
        };
        $out = array();
        foreach( $roots as $r )
        {
            $r = strtoupper( $r );
            if( isset( $this->certs[$r] ) )
                $out[] = $build( $r, 1, array() );
        }
        return $out;
    }

    public function get( $sha256 )
    {
        $sha256 = strtoupper( $sha256 );
        return isset( $this->certs[$sha256] ) ? $this->certs[$sha256] : null;
    }

    /** lookup by (partial) fingerprint or a name: CG_<CN>_<hash> or LINK-<hash> (chainring.py -F) */
    public function lookup( $needle )
    {
        $needle = (string)$needle;
        if( preg_match( '/^' . preg_quote( ChainGuardUtil::NAME_PREFIX_CG, '/' ) . '(?:.*_)?([A-Fa-f0-9]{' . ChainGuardUtil::HASH_LEN . '})$/', $needle, $m ) )
            $needle = $m[1];
        $needle = strtoupper( (string)preg_replace( '/^' . preg_quote( ChainGuardUtil::NAME_PREFIX, '/' ) . '/i', '', $needle ) );
        $out = array();
        if( $needle === '' )
            return $out;
        foreach( $this->certs as $sha => $c )
            if( strpos( $sha, $needle ) === 0 )
                $out[$sha] = $c;
        return $out;
    }

    public function invalid()
    {
        return $this->invalid;
    }

    /**
     * additions / removals between two root stores (ratchet.py)
     * @param array $old sha256 list or sha256 => data
     * @param array $new
     * @return array ['added' => sha256[], 'removed' => sha256[]]
     */
    public static function diffRootStores( $old, $new )
    {
        $o = ChainGuardUtil::isList( $old ) ? $old : array_keys( $old );
        $n = ChainGuardUtil::isList( $new ) ? $new : array_keys( $new );
        return array( 'added' => array_values( array_diff( $n, $o ) ), 'removed' => array_values( array_diff( $o, $n ) ) );
    }
}

/* ======================================================================= */

/** certificate archive like link.py: root/<SHA256>.pem, intermediate/<SHA256>.pem */
class ChainGuardCertArchive
{
    /** updated daily: union of Mozilla / Chrome / Apple / Microsoft incl. intermediates */
    const CONTENT_URL = 'https://raw.githubusercontent.com/PaloAltoNetworks/pan-chainguard-content/main/latest-certs/certificates-new.tgz';

    /** @var array sha256 => ['type' => root|intermediate, 'pem' => string] */
    private $certs = array();

    public function add( $sha256, $type, $pem )
    {
        if( $type !== 'root' && $type !== 'intermediate' )
            throw new ChainGuardException( "invalid certificate type " . $type );
        $this->certs[strtoupper( $sha256 )] = array( 'type' => $type, 'pem' => $pem );
    }

    public function has( $sha256 )
    {
        return isset( $this->certs[strtoupper( $sha256 )] );
    }

    public function get( $sha256 )
    {
        $sha256 = strtoupper( $sha256 );
        return isset( $this->certs[$sha256] ) ? $this->certs[$sha256] : null;
    }

    /**
     * @param string[] $types root|intermediate, empty = all
     * @return array sha256 => ['type', 'pem']
     */
    public function all( $types = array() )
    {
        if( count( $types ) === 0 )
            return $this->certs;
        return array_filter( $this->certs, function( $c ) use ( $types ) {
            return in_array( $c['type'], $types, TRUE );
        } );
    }

    public function count()
    {
        return count( $this->certs );
    }

    /**
     * @param bool $verify check that every PEM matches the fingerprint of its file name
     */
    public static function fromTarGzData( $data, $verify = TRUE )
    {
        $a = new self();
        foreach( ChainGuardUtil::untar( $data ) as $path => $content )
        {
            if( !preg_match( '#^(?:\./)?(root|intermediate)/([0-9A-F]{64})\.pem$#', $path, $m ) )
                throw new ChainGuardException( "archive: invalid path " . $path );
            if( $verify )
            {
                $pem = ChainGuardUtil::normalizePem( $content );
                if( $pem === null || ChainGuardUtil::fingerprint( $pem ) !== $m[2] )
                    throw new ChainGuardException( "archive: fingerprint does not match " . $path );
                $content = $pem;
            }
            $a->add( $m[2], $m[1], $content );
        }
        return $a;
    }

    public static function fromFile( $path, $verify = TRUE )
    {
        $d = ChainGuardUtil::quiet( function() use ( $path ) { return file_get_contents( $path ); } );
        if( $d === FALSE )
            throw new ChainGuardException( "archive not readable: " . $path );
        return self::fromTarGzData( $d, $verify );
    }

    /**
     * download an archive (default: pan-chainguard-content), optionally cached
     */
    public static function fromUrl( $url = self::CONTENT_URL, $cacheFile = null, $maxAge = 86400 )
    {
        if( $cacheFile !== null )
        {
            if( !is_file( $cacheFile ) || filemtime( $cacheFile ) < time() - $maxAge )
                ChainGuardUtil::downloadTo( $url, $cacheFile );
            return self::fromFile( $cacheFile );
        }
        list( $code, $body ) = ChainGuardUtil::http( $url );
        if( $code !== 200 )
            throw new ChainGuardException( "download " . $url . ": HTTP " . $code );
        return self::fromTarGzData( $body );
    }

    public function save( $path )
    {
        $files = array();
        ksort( $this->certs );
        foreach( $this->certs as $sha => $c )
            $files[$c['type'] . '/' . $sha . '.pem'] = $c['pem'];
        $data = ChainGuardUtil::tarGz( $files );
        if( ChainGuardUtil::quiet( function() use ( $path, $data ) { return file_put_contents( $path, $data ); } ) === FALSE )
            throw new ChainGuardException( "archive not writable: " . $path );
    }

    /**
     * read a fingerprint CSV ("type","sha256") like root-fingerprints.csv
     * @return string[] sha256 => type
     */
    public static function readFingerprints( $path )
    {
        $out = array();
        ChainGuardUtil::readCsv( $path, function( $r ) use ( &$out ) {
            $out[strtoupper( $r['sha256'] )] = $r['type'];
        }, array( 'type', 'sha256' ) );
        return $out;
    }

    /**
     * build an archive for a fingerprint list (link.py)
     * sources in this order: old archive(s) -> PEM CSV files of CCADB (all PEMs per year, Mozilla reports) -> crt.sh (optional)
     *
     * @param string[] $fingerprints sha256 => root|intermediate
     * @param ChainGuardCertArchive[] $oldArchives
     * @param string[] $mozillaCsvs AllCertificatePEMs-<year>.csv / MozillaIntermediateCerts.csv / PublicAllIntermediateCertsWithPEMReport.csv
     * @return array ['archive' => ChainGuardCertArchive, 'stats' => array, 'missing' => sha256[]]
     */
    public static function build( $fingerprints, $oldArchives = array(), $mozillaCsvs = array(), $useCrtSh = TRUE, $log = null )
    {
        $log = $log !== null ? $log : function( $l, $m ) {};
        $new = new self();
        $stats = array( 'certs-old' => 0, 'ccadb' => 0, 'crt.sh' => 0 );
        $todo = array();
        foreach( $fingerprints as $sha => $type )
        {
            $sha = strtoupper( $sha );
            foreach( $oldArchives as $old )
            {
                $c = $old->get( $sha );
                if( $c !== null )
                {
                    $new->add( $sha, $type, $c['pem'] );
                    $stats['certs-old']++;
                    continue 2;
                }
            }
            $todo[$sha] = $type;
        }
        foreach( $mozillaCsvs as $csv )
        {
            if( count( $todo ) === 0 )
                break;
            ChainGuardUtil::readCsv( $csv, function( $r ) use ( &$todo, &$stats, $new ) {
                $sha = '';
                $pemText = '';
                foreach( $r as $col => $v )
                {
                    if( $sha === '' && preg_match( '/^(SHA256|SHA-256( Fingerprint)?)$/i', trim( (string)$col ) ) )
                        $sha = strtoupper( trim( (string)$v ) );
                    if( $pemText === '' && stripos( (string)$col, 'PEM' ) !== FALSE && strpos( (string)$v, 'BEGIN CERTIFICATE' ) !== FALSE )
                        $pemText = (string)$v;
                }
                if( $sha !== '' && !isset( $todo[$sha] ) )
                    return;
                $pem = ChainGuardUtil::normalizePem( $pemText );
                if( $pem === null )
                    return;
                // a file without a fingerprint column: the fingerprint of the PEM
                $fp = ChainGuardUtil::fingerprint( $pem );
                if( !isset( $todo[$fp] ) || ( $sha !== '' && $fp !== $sha ) )
                    return;
                $new->add( $fp, $todo[$fp], $pem );
                unset( $todo[$fp] );
                $stats['ccadb']++;
            } );
        }
        if( $useCrtSh )
            foreach( $todo as $sha => $type )
            {
                $pem = self::crtSh( $sha, $log );
                if( $pem !== null )
                {
                    $new->add( $sha, $type, $pem );
                    unset( $todo[$sha] );
                    $stats['crt.sh']++;
                }
            }
        foreach( array_keys( $todo ) as $sha )
            $log( 'warning', "certificate not found: " . $sha );
        $stats['total'] = $new->count();
        return array( 'archive' => $new, 'stats' => $stats, 'missing' => array_keys( $todo ) );
    }

    /** download one certificate from crt.sh (?d=<sha256>), retry on 429 / timeout */
    public static function crtSh( $sha256, $log = null, $tries = 5 )
    {
        $delay = 2;
        for( $i = 1; $i <= $tries; $i++ )
        {
            try
            {
                list( $code, $body ) = ChainGuardUtil::http( 'https://crt.sh/?d=' . rawurlencode( $sha256 ), 60 );
            }
            catch( ChainGuardException $e )
            {
                $code = 0;
                $body = '';
            }
            if( $code === 200 )
            {
                $pem = ChainGuardUtil::normalizePem( $body );
                if( $pem !== null && ChainGuardUtil::fingerprint( $pem ) === strtoupper( $sha256 ) )
                {
                    if( $log !== null )
                        $log( 'debug', "crt.sh: " . $sha256 );
                    return $pem;
                }
                return null;
            }
            if( $code === 404 )
                return null;
            if( $log !== null )
                $log( 'debug', "crt.sh " . $sha256 . ": HTTP " . $code . ", try " . $i . "/" . $tries );
            sleep( $delay );
            $delay *= 2;
        }
        return null;
    }

    /**
     * certificate name collisions (same first characters of the fingerprint) - chainring.py --test-collisions
     * @return array name => sha256[]
     */
    public function nameCollisions( $len = ChainGuardUtil::NAME_LEN_PANOS )
    {
        $by = array();
        foreach( $this->certs as $sha => $c )
            $by[ChainGuardUtil::nameFor( $sha, $c['pem'], $len )][] = $sha;
        return array_filter( $by, function( $l ) {
            return count( $l ) > 1;
        } );
    }
}

/* ======================================================================= */

/** target of an import: PAN-OS (firewall / Panorama / template) or SCM (snippet / folder) */
interface ChainGuardTarget
{
    /** max. length of a certificate name (31 PAN-OS / Panorama, 63 SCM) */
    public function nameLength();

    /** description for logs, e.g. "panorama template=TPL" */
    public function describe();

    /**
     * certificates managed by chainguard (name CG_<CN>_<hash>, or LINK-<hex> of earlier versions)
     * @return array name => [subject, subject-cn, subject-hash, issuer, issuer-cn, issuer-hash, expired, common-name, id?]
     */
    public function managedCertificates();

    /** import a CA certificate; FALSE = skipped (expired / FIPS), exception on a real error */
    public function importCertificate( $name, $pem );

    /** @param array $info entry of managedCertificates() */
    public function deleteCertificate( $name, $info );

    /** @return string[] all entries of the trusted root CA list (also not managed ones) */
    public function trustedRootCas();

    /**
     * add / remove managed entries of the trusted root CA list - other entries are not changed
     * @param string[] $add
     * @param string[] $remove
     */
    public function updateTrustedRootCas( $add, $remove );

    /** after the imports (PAN-OS: PAN-321143 common-name workaround) */
    public function afterImport();
}

/* ======================================================================= */

/**
 * PAN-OS XML API through PanAPIConnector: firewall (shared / vsys), Panorama (local), Panorama template (shared / vsys).
 * A connector of type panos-via-panorama (api://serial@panorama) addresses the firewall.
 */
class ChainGuardPanosTarget implements ChainGuardTarget
{
    /** @var PanAPIConnector */
    public $connector;
    /** @var bool */
    private $panorama;
    /** @var string|null */
    private $template;
    /** @var string|null */
    private $vsys;
    /** @var callable */
    private $log;
    /** @var bool */
    private $needCommonNameFix = FALSE;

    /**
     * @param PanAPIConnector $connector
     * @param string|null $template Panorama template
     * @param string|null $vsys vsys of a multi-vsys firewall / template
     * @param bool|null $panorama null = from refreshSystemInfos()
     */
    public function __construct( $connector, $template = null, $vsys = null, $logger = null, $panorama = null )
    {
        $this->connector = $connector;
        $this->log = $logger !== null ? $logger : function( $l, $m ) {};
        if( $panorama === null )
        {
            $connector->refreshSystemInfos();
            $panorama = $connector->info_deviceType === 'panorama';
        }
        if( !$panorama && $template !== null )
            throw new ChainGuardException( 'template= is only supported on Panorama' );
        $this->panorama = (bool)$panorama;
        $this->template = $template;
        $this->vsys = $vsys;
        foreach( array( $template, $vsys ) as $n )
            if( $n !== null )
                $this->q( $n );
    }

    public function nameLength()
    {
        return ChainGuardUtil::NAME_LEN_PANOS;
    }

    public function isPanorama()
    {
        return $this->panorama;
    }

    public function describe()
    {
        return ( $this->panorama ? 'panorama' : 'firewall' ) . ' ' . $this->connector->apihost
            . ( $this->template !== null ? " template=" . $this->template : '' )
            . ( $this->vsys !== null ? " vsys=" . $this->vsys : '' );
    }

    /** XPath of the target; $suffix e.g. 'certificate' or 'ssl-decrypt/trusted-root-CA' */
    public function xpath( $suffix )
    {
        $dev = "/config/devices/entry[@name='localhost.localdomain']";
        $v = $this->vsys !== null ? "/vsys/entry[@name='" . $this->vsys . "']" : '';
        if( !$this->panorama )
            return $this->vsys !== null ? $dev . $v . '/' . $suffix : '/config/shared/' . $suffix;
        if( $this->template === null )
            return '/config/panorama/' . $suffix;
        $t = $dev . "/template/entry[@name='" . $this->template . "']/config";
        return $this->vsys !== null ? $t . "/devices/entry[@name='localhost.localdomain']" . $v . '/' . $suffix : $t . '/shared/' . $suffix;
    }

    private function q( $s )
    {
        if( strpbrk( (string)$s, "'\"[]<>&" ) !== FALSE )
            throw new ChainGuardException( "invalid name: " . $s );
        return $s;
    }

    /**
     * run a connector call with exception support (derr() throws instead of exit)
     */
    private function call( $fn )
    {
        PH::enableExceptionSupport();
        try
        {
            $ret = $fn();
        }
        catch( Exception $e )
        {
            throw new ChainGuardException( $e->getMessage(), 0, $e );
        }
        finally
        {
            PH::disableExceptionSupport();
        }
        if( $ret === null )
            throw new ChainGuardException( 'invalid API answer from ' . $this->connector->apihost );
        return $ret;
    }

    /** @return SimpleXMLElement */
    private function get( $xpath )
    {
        $params = array( 'type' => 'config', 'action' => 'get', 'xpath' => $xpath );
        $doc = $this->call( function() use ( &$params ) {
            return $this->connector->sendRequest( $params );
        } );
        return simplexml_import_dom( $doc );
    }

    private function set( $xpath, $element )
    {
        $this->call( function() use ( $xpath, $element ) {
            return $this->connector->sendSetRequest( $xpath, $element );
        } );
    }

    private function delete( $xpath )
    {
        $this->call( function() use ( $xpath ) {
            return $this->connector->sendDeleteRequest( $xpath );
        } );
    }

    public function managedCertificates()
    {
        $x = $this->get( $this->xpath( 'certificate' ) );
        $out = array();
        $entries = $x->xpath( '/response/result/certificate/entry' );
        foreach( $entries ? $entries : array() as $e )
        {
            $name = (string)$e['name'];
            if( !ChainGuardUtil::isManagedName( $name, $this->nameLength() ) )
                continue;
            $subject = (string)$e->subject;
            $issuer = (string)$e->issuer;
            $exp = (string)$e->{'expiry-epoch'};
            $out[$name] = array(
                'subject' => $subject,
                'subject-cn' => ChainGuardUtil::cnFromSubject( $subject ),
                'subject-hash' => (string)$e->{'subject-hash'},
                'issuer' => $issuer,
                'issuer-cn' => ChainGuardUtil::cnFromSubject( $issuer ),
                'issuer-hash' => (string)$e->{'issuer-hash'},
                'expired' => ctype_digit( $exp ) ? time() > (int)$exp : null,
                'common-name' => isset( $e->{'common-name'} ) ? (string)$e->{'common-name'} : null,
            );
        }
        return $out;
    }

    public function importCertificate( $name, $pem )
    {
        $p = array( 'type' => 'import', 'category' => 'certificate', 'certificate-name' => $name, 'format' => 'pem' );
        if( $this->panorama )
        {
            if( $this->template !== null )
                $p['target-tpl'] = $this->template;
            if( $this->vsys !== null )
                $p['target-tpl-vsys'] = $this->vsys;   // PAN-OS 12.1+ (PAN-257229)
        }
        elseif( $this->vsys !== null )
            $p['vsys'] = $this->vsys;
        $url = http_build_query( $p );
        try
        {
            $this->call( function() use ( &$url, $pem, $name ) {
                return $this->connector->sendRequest( $url, FALSE, $pem, $name . '.pem' );
            } );
        }
        catch( ChainGuardException $e )
        {
            foreach( ChainGuardUtil::SKIP_IMPORT_ERRORS as $err )
                if( strpos( $e->getMessage(), $err ) !== FALSE )
                {
                    ( $this->log )( 'debug', $name . " skipped: " . $err );
                    return FALSE;
                }
            throw $e;
        }
        $this->needCommonNameFix = TRUE;
        return TRUE;
    }

    public function deleteCertificate( $name, $info )
    {
        $this->q( $name );
        $this->delete( $this->xpath( 'ssl-decrypt/trusted-root-CA' ) . "/member[text()='" . $name . "']" );
        $this->delete( $this->xpath( 'certificate' ) . "/entry[@name='" . $name . "']" );
    }

    public function trustedRootCas()
    {
        $x = $this->get( $this->xpath( 'ssl-decrypt/trusted-root-CA' ) );
        $out = array();
        $members = $x->xpath( '/response/result/trusted-root-CA/member' );
        foreach( $members ? $members : array() as $m )
            $out[] = (string)$m;
        return $out;
    }

    public function updateTrustedRootCas( $add, $remove )
    {
        foreach( $remove as $name )
        {
            $this->q( $name );
            $this->delete( $this->xpath( 'ssl-decrypt/trusted-root-CA' ) . "/member[text()='" . $name . "']" );
        }
        foreach( array_chunk( array_values( $add ), 500 ) as $chunk )
        {
            $el = '';
            foreach( $chunk as $n )
                $el .= '<member>' . htmlspecialchars( $n, ENT_XML1 ) . '</member>';
            $this->set( $this->xpath( 'ssl-decrypt/trusted-root-CA' ), $el );
        }
    }

    /** PAN-321143: imported CA certificates without <common-name> get an empty element */
    public function afterImport()
    {
        if( !$this->needCommonNameFix )
            return;
        foreach( $this->managedCertificates() as $name => $c )
            if( $c['common-name'] === null )
                $this->set( $this->xpath( 'certificate' ) . "/entry[@name='" . $this->q( $name ) . "']", '<common-name></common-name>' );
        $this->needCommonNameFix = FALSE;
    }

    /* --- Default Trusted CAs (predefined root store) ------------------------- */

    /** @return string[] name => file name */
    public function predefinedRootCas()
    {
        $x = $this->get( '/config/predefined/trusted-root-ca' );
        $out = array();
        $entries = $x->xpath( '/response/result/trusted-root-ca/entry' );
        foreach( $entries ? $entries : array() as $e )
            $out[(string)$e['name']] = (string)$e->filename;
        return $out;
    }

    /** @return string[] disabled default CAs (root-ca-exclude-list) */
    public function disabledDefaultRootCas()
    {
        $x = $this->get( $this->xpath( 'ssl-decrypt/root-ca-exclude-list' ) );
        $out = array();
        $members = $x->xpath( '/response/result/root-ca-exclude-list/member' );
        foreach( $members ? $members : array() as $m )
            $out[] = (string)$m;
        return $out;
    }

    /** enable all default CAs again; returns the number */
    public function enableDefaultRootCas( $dryRun = FALSE )
    {
        $n = count( $this->disabledDefaultRootCas() );
        if( $n > 0 && !$dryRun )
            $this->delete( $this->xpath( 'ssl-decrypt/root-ca-exclude-list' ) );
        return $n;
    }

    /** disable all default CAs (only useful when an own root store is imported) */
    public function disableDefaultRootCas( $dryRun = FALSE )
    {
        $disabled = array_flip( $this->disabledDefaultRootCas() );
        $el = '';
        $n = 0;
        foreach( array_keys( $this->predefinedRootCas() ) as $name )
            if( !isset( $disabled[$name] ) )
            {
                $el .= '<member>' . htmlspecialchars( $name, ENT_XML1 ) . '</member>';
                $n++;
            }
        if( $el !== '' && !$dryRun )
            $this->set( $this->xpath( 'ssl-decrypt/root-ca-exclude-list' ), $el );
        return $n;
    }

    /**
     * SHA-256 of all Default Trusted CAs (fling.py) - one export per certificate, so an optional cache file
     * (delete it after a PAN-OS major upgrade)
     * @return string[] sha256 => name
     */
    public function defaultTrustedFingerprints( $cacheFile = null )
    {
        if( $cacheFile !== null && is_file( $cacheFile ) )
        {
            $c = json_decode( (string)file_get_contents( $cacheFile ), TRUE );
            if( is_array( $c ) )
                return $c;
        }
        $out = array();
        foreach( array_keys( $this->predefinedRootCas() ) as $name )
        {
            try
            {
                $body = $this->call( function() use ( $name ) {
                    return $this->connector->sendExportRequest( 'certificate', null, null,
                        array( 'certificate-name' => $name, 'format' => 'pem', 'include-key' => 'no' ) );
                } );
            }
            catch( ChainGuardException $e )
            {
                ( $this->log )( 'warning', "export " . $name . " failed: " . $e->getMessage() );
                continue;
            }
            $pem = ChainGuardUtil::normalizePem( $body );
            $fp = $pem !== null ? ChainGuardUtil::fingerprint( $pem ) : null;
            if( $fp === null )
            {
                ( $this->log )( 'warning', "export " . $name . ": no certificate" );
                continue;
            }
            $out[$fp] = $name;
        }
        if( $cacheFile !== null )
            file_put_contents( $cacheFile, json_encode( $out, JSON_PRETTY_PRINT ) );
        return $out;
    }

    /* --- commit ------------------------------------------------------------------ */

    /** partial commit command like guard.py */
    public function commitCmd( $admin = null, $description = '' )
    {
        $p = '<description>' . htmlspecialchars( $description !== '' ? $description : ChainGuardUtil::userAgent(), ENT_XML1 ) . '</description>';
        if( $admin !== null )
            $p .= '<admin><member>' . htmlspecialchars( $admin, ENT_XML1 ) . '</member></admin>';
        if( $this->panorama )
            $p .= $this->template !== null
                ? '<template><member>' . htmlspecialchars( $this->template, ENT_XML1 ) . '</member></template>'
                : '<shared-object>excluded</shared-object>';
        elseif( $this->vsys !== null )
            $p .= '<vsys><member>' . htmlspecialchars( $this->vsys, ENT_XML1 ) . '</member></vsys>'
                . '<device-and-network>excluded</device-and-network><shared-object>excluded</shared-object>';
        else
            $p .= '<device-and-network>excluded</device-and-network><policy-and-objects>excluded</policy-and-objects>';
        return '<commit><partial>' . $p . '</partial></commit>';
    }

    /** partial commit and wait for the job (PanAPIConnector::checkCommitResponse) */
    public function commit( $admin = null, $description = '' )
    {
        $params = array( 'type' => 'commit', 'cmd' => $this->commitCmd( $admin, $description ) );
        $this->call( function() use ( &$params ) {
            $ret = $this->connector->sendRequest( $params );
            $this->connector->checkCommitResponse( $ret );
            return TRUE;
        } );
    }
}

/* ======================================================================= */

/**
 * Strata Cloud Manager through PanSCMAPIConnector: custom certificates in a snippet (recommended) or a folder,
 * trusted root CA in the ssl-decryption-settings of the same scope. No commit / push (done in SCM).
 * Required API role permissions: see the pan-chainguard admin guide ("SCM API Custom Role").
 */
class ChainGuardScmTarget implements ChainGuardTarget
{
    /** @var PanSCMAPIConnector */
    public $connector;
    /** @var string|null */
    private $snippet;
    /** @var string|null */
    private $folder;
    /** @var callable */
    private $log;

    /**
     * @param PanSCMAPIConnector $connector
     */
    public function __construct( $connector, $snippet = null, $folder = null, $logger = null )
    {
        if( ( $snippet === null ) === ( $folder === null ) )
            throw new ChainGuardException( 'SCM: exactly one of snippet= or folder= is needed' );
        $this->connector = $connector;
        $this->snippet = $snippet;
        $this->folder = $folder;
        $this->log = $logger !== null ? $logger : function( $l, $m ) {};
    }

    public function nameLength()
    {
        return ChainGuardUtil::NAME_LEN_SCM;
    }

    public function describe()
    {
        return 'scm ' . $this->connector->apihost . ' ' . ( $this->snippet !== null ? "snippet=" . $this->snippet : "folder=" . $this->folder );
    }

    private function scope()
    {
        return $this->snippet !== null ? array( 'snippet' => $this->snippet ) : array( 'folder' => (string)$this->folder );
    }

    private function query( $params )
    {
        return '?' . http_build_query( $params, '', '&', PHP_QUERY_RFC3986 );
    }

    /**
     * @param int[] $ok accepted HTTP codes
     * @return array ['http_code', 'json', ...] of PanSCMAPIConnector::sendSCMAPIRequest()
     */
    private function api( $method, $path, $body = null, $ok = array( 200 ) )
    {
        $url = $this->connector->url_api . $path;
        $r = $this->connector->sendSCMAPIRequest( $method, $url, $body !== null ? json_encode( $body ) : FALSE, FALSE );
        ( $this->log )( 'debug', "SCM " . $method . " " . $path . ": HTTP " . $r['http_code'] );
        if( !in_array( (int)$r['http_code'], $ok, TRUE ) )
            throw new ChainGuardException( "SCM " . $method . " " . $path . ": HTTP " . $r['http_code'] . " " . substr( (string)$r['response'], 0, 500 ) );
        return $r;
    }

    public function managedCertificates()
    {
        $r = $this->connector->getSCMResourceAll( '/config/identity/v1/certificates' . $this->query( $this->scope() ), 1000 );
        if( $r['errors'] !== null )
            throw new ChainGuardException( "SCM certificates: " . json_encode( $r['errors'] ) );
        $out = array();
        foreach( (array)$r['data'] as $it )
        {
            // folder: only own entries, not those of an associated snippet
            if( $this->folder !== null && ( ( isset( $it['folder'] ) ? $it['folder'] : null ) !== $this->folder || isset( $it['snippet'] ) ) )
                continue;
            $name = (string)$it['name'];
            if( !ChainGuardUtil::isManagedName( $name, $this->nameLength() ) )
                continue;
            $exp = isset( $it['expiry_epoch'] ) ? (string)$it['expiry_epoch'] : '';
            $out[$name] = array(
                'id' => (string)$it['id'],
                'subject' => isset( $it['subject'] ) ? (string)$it['subject'] : '',
                'subject-cn' => ChainGuardUtil::cnFromSubject( isset( $it['subject'] ) ? $it['subject'] : null ),
                'subject-hash' => isset( $it['subject_hash'] ) ? (string)$it['subject_hash'] : '',
                'issuer' => isset( $it['issuer'] ) ? (string)$it['issuer'] : '',
                'issuer-cn' => ChainGuardUtil::cnFromSubject( isset( $it['issuer'] ) ? $it['issuer'] : null ),
                'issuer-hash' => isset( $it['issuer_hash'] ) ? (string)$it['issuer_hash'] : '',
                'expired' => ctype_digit( $exp ) ? time() > (int)$exp : null,
                'common-name' => isset( $it['common_name'] ) && is_string( $it['common_name'] ) ? $it['common_name'] : '',
            );
        }
        return $out;
    }

    public function importCertificate( $name, $pem )
    {
        $r = $this->api( 'POST', '/config/identity/v1/certificates:import',
            $this->scope() + array( 'name' => $name, 'certificate_file' => base64_encode( $pem ) ), array( 200, 201, 400 ) );
        if( (int)$r['http_code'] === 400 )
        {
            foreach( ChainGuardUtil::SKIP_IMPORT_ERRORS as $err )
                if( strpos( (string)$r['response'], $err ) !== FALSE )
                {
                    ( $this->log )( 'debug', $name . " skipped: " . $err );
                    return FALSE;
                }
            throw new ChainGuardException( "SCM import " . $name . ": HTTP 400 " . substr( (string)$r['response'], 0, 500 ) );
        }
        return TRUE;
    }

    public function deleteCertificate( $name, $info )
    {
        $this->api( 'DELETE', '/config/identity/v1/certificates/' . rawurlencode( (string)$info['id'] ) );
    }

    /** @return array|null ssl_decrypt object, null when the scope has none yet */
    private function decryptionSettings()
    {
        $r = $this->api( 'GET', '/config/security/v1/ssl-decryption-settings' . $this->query( $this->scope() ) );
        $d = isset( $r['json']['data'][0] ) ? $r['json']['data'][0] : null;
        // new snippet: no object; new folder: object inherited from the parent
        if( $d === null || ( $this->folder !== null && ( isset( $d['folder'] ) ? $d['folder'] : null ) !== $this->folder ) )
            return null;
        return isset( $d['ssl_decrypt'] ) && is_array( $d['ssl_decrypt'] ) ? $d['ssl_decrypt'] : array();
    }

    public function trustedRootCas()
    {
        $s = $this->decryptionSettings();
        return $s === null || !isset( $s['trusted_root_CA'] ) ? array() : array_values( (array)$s['trusted_root_CA'] );
    }

    public function updateTrustedRootCas( $add, $remove )
    {
        $s = $this->decryptionSettings();
        if( $s === null )
        {
            $this->api( 'POST', '/config/security/v1/ssl-decryption-settings', $this->scope() + array( 'ssl_decrypt' => new stdClass() ), array( 200, 201 ) );
            $s = $this->decryptionSettings();
            if( $s === null )
                $s = array();
        }
        $cur = isset( $s['trusted_root_CA'] ) ? array_values( (array)$s['trusted_root_CA'] ) : array();
        $new = array_values( array_unique( array_merge( array_diff( $cur, $remove ), $add ) ) );
        sort( $new );
        $cmp = $cur;
        sort( $cmp );
        if( $new === $cmp )
            return;
        $s['trusted_root_CA'] = $new;
        $this->api( 'PUT', '/config/security/v1/ssl-decryption-settings' . $this->query( $this->scope() ), $this->scope() + array( 'ssl_decrypt' => $s ) );
    }

    public function afterImport()
    {
    }

    /** snippet description (bashguard.py --description) */
    public function updateSnippetDescription( $description = null )
    {
        if( $this->snippet === null )
            return;
        $r = $this->api( 'GET', '/config/setup/v1/snippets' . $this->query( array( 'name' => $this->snippet ) ) );
        $j = $r['json'];
        $id = isset( $j['id'] ) ? $j['id'] : ( isset( $j['data'][0]['id'] ) ? $j['data'][0]['id'] : null );
        if( $id === null )
            throw new ChainGuardException( "snippet " . $this->snippet . " not found" );
        $desc = $description !== null ? $description : ChainGuardUtil::userAgent() . ' updated ' . gmdate( 'Y-m-d H:i:s' ) . ' UTC';
        $this->api( 'PUT', '/config/setup/v1/snippets/' . rawurlencode( (string)$id ), array( 'name' => $this->snippet, 'description' => $desc ) );
    }
}

/* ======================================================================= */

/** orchestration (guard.py / bashguard.py) */
class ChainGuard
{
    /** @var ChainGuardTarget */
    private $target;
    /** @var callable */
    private $log;

    public function __construct( ChainGuardTarget $target, $logger = null )
    {
        $this->target = $target;
        $this->log = $logger !== null ? $logger : function( $l, $m ) {};
    }

    public function target()
    {
        return $this->target;
    }

    private static function checkTypes( $types )
    {
        if( count( $types ) === 0 || count( array_diff( $types, array( 'root', 'intermediate' ) ) ) > 0 )
            throw new ChainGuardException( 'certificate types: root and / or intermediate' );
    }

    /**
     * compare wanted and current state, no change
     * @param string[] $types root|intermediate
     * @param array $skipFingerprints sha256 => x (e.g. already a Default Trusted CA)
     * @return array ['add' => name => PEM, 'delete' => name => info, 'keep' => name[], 'current' => ..., 'collisions' => ...]
     */
    public function plan( ChainGuardCertArchive $archive, $types = array( 'root', 'intermediate' ), $skipFingerprints = array() )
    {
        self::checkTypes( $types );
        $len = $this->target->nameLength();
        $new = array();
        $byName = array();
        foreach( $archive->all( $types ) as $sha => $c )
        {
            if( in_array( $sha, ChainGuardUtil::EXCLUDE_CERTS, TRUE ) || isset( $skipFingerprints[$sha] ) )
                continue;
            $name = ChainGuardUtil::nameFor( $sha, $c['pem'], $len );
            $byName[$name][] = $sha;
            $new[$name] = $c['pem'];
        }
        $collisions = array_filter( $byName, function( $l ) {
            return count( $l ) > 1;
        } );
        foreach( $collisions as $n => $l )
            ( $this->log )( 'warning', "name collision " . $n . ": " . implode( ', ', $l ) );
        $current = $this->target->managedCertificates();
        $add = array_diff_key( $new, $current );
        ksort( $add );
        return array(
            'add' => $add,
            'delete' => array_diff_key( $current, $new ),
            'keep' => array_keys( array_intersect_key( $current, $new ) ),
            'current' => $current,
            'collisions' => $collisions,
        );
    }

    /**
     * incremental update (guard.py --update): delete old ones, import new ones, all managed ones as trusted root CA
     * @return array result (JSON friendly)
     */
    public function update( ChainGuardCertArchive $archive, $types = array( 'root', 'intermediate' ), $dryRun = FALSE, $skipFingerprints = array() )
    {
        $p = $this->plan( $archive, $types, $skipFingerprints );
        $res = array( 'target' => $this->target->describe(), 'dry-run' => (bool)$dryRun,
            'to-delete' => count( $p['delete'] ), 'to-add' => count( $p['add'] ), 'kept' => count( $p['keep'] ),
            'deleted' => 0, 'added' => 0, 'skipped' => array(), 'trusted-added' => 0, 'trusted' => 0, 'changed' => FALSE );
        ( $this->log )( 'info', sprintf( '%s: %d to delete, %d to add, %d unchanged', $res['target'], $res['to-delete'], $res['to-add'], $res['kept'] ) );
        if( $dryRun )
        {
            $res['add-names'] = array_keys( $p['add'] );
            $res['delete-names'] = array_keys( $p['delete'] );
            return $res;
        }
        if( count( $p['delete'] ) > 0 )
        {
            $this->target->updateTrustedRootCas( array(), array_keys( $p['delete'] ) );
            $i = 0;
            foreach( $p['delete'] as $name => $info )
            {
                $this->target->deleteCertificate( $name, $info );
                ( $this->log )( 'debug', sprintf( 'deleted %s %d/%d', $name, ++$i, count( $p['delete'] ) ) );
            }
            $res['deleted'] = count( $p['delete'] );
        }
        $added = array();
        $i = 0;
        foreach( $p['add'] as $name => $pem )
        {
            $i++;
            if( $this->target->importCertificate( $name, $pem ) )
            {
                $added[] = $name;
                ( $this->log )( 'debug', sprintf( 'added %s %d/%d', $name, $i, count( $p['add'] ) ) );
            }
            else
                $res['skipped'][] = $name;
        }
        $res['added'] = count( $added );
        if( count( $added ) > 0 )
            $this->target->afterImport();
        $t = $this->updateTrusted( FALSE, array_merge( $p['keep'], $added ) );
        $res['trusted-added'] = $t['to-add'];
        $res['trusted'] = $t['trusted'];
        $res['changed'] = $res['deleted'] > 0 || $res['added'] > 0 || $t['to-add'] > 0 || $t['to-remove'] > 0;
        ( $this->log )( 'info', sprintf( '%d deleted, %d added, %d skipped', $res['deleted'], $res['added'], count( $res['skipped'] ) ) );
        return $res;
    }

    /**
     * managed certificates as trusted root CA (guard.py --update-trusted)
     * @param string[]|null $names null = all managed certificates of the target
     * @return array ['to-add' => int, 'to-remove' => int]
     */
    public function updateTrusted( $dryRun = FALSE, $names = null )
    {
        if( $names === null )
            $names = array_keys( $this->target->managedCertificates() );
        $len = $this->target->nameLength();
        $cur = array_filter( $this->target->trustedRootCas(), function( $n ) use ( $len ) {
            return ChainGuardUtil::isManagedName( $n, $len );
        } );
        $add = array_values( array_diff( $names, $cur ) );
        $remove = array_values( array_diff( $cur, $names ) );
        if( !$dryRun && ( count( $add ) > 0 || count( $remove ) > 0 ) )
        {
            $this->target->updateTrustedRootCas( $add, $remove );
            // read back: every certificate must be a trusted root CA now - no silent gap
            $now = $this->target->trustedRootCas();
            $missing = array_values( array_diff( $names, $now ) );
            if( count( $missing ) > 0 )
                throw new ChainGuardException( 'trusted root CA: ' . count( $missing ) . ' of ' . count( $names ) . ' certificates are not set after the update ('
                    . $this->target->describe() . '), e.g. ' . implode( ', ', array_slice( $missing, 0, 5 ) ) );
        }
        ( $this->log )( 'info', sprintf( 'trusted root CA: %d certificates, %d %s, %d %s', count( $names ), count( $add ), $dryRun ? 'to add' : 'added',
            count( $remove ), $dryRun ? 'to remove' : 'removed' ) );
        return array( 'to-add' => count( $add ), 'to-remove' => count( $remove ), 'trusted' => count( $names ) );
    }

    /**
     * remove all managed certificates (guard.py --delete)
     */
    public function delete( $dryRun = FALSE )
    {
        $cur = $this->target->managedCertificates();
        if( $dryRun || count( $cur ) === 0 )
            return array( 'to-delete' => count( $cur ), 'deleted' => 0 );
        $this->target->updateTrustedRootCas( array(), array_keys( $cur ) );
        foreach( $cur as $name => $info )
            $this->target->deleteCertificate( $name, $info );
        ( $this->log )( 'info', count( $cur ) . ' certificates deleted' );
        return array( 'to-delete' => count( $cur ), 'deleted' => count( $cur ) );
    }

    /**
     * overview (guard.py --show)
     */
    public function status( $withList = FALSE )
    {
        $cur = $this->target->managedCertificates();
        $len = $this->target->nameLength();
        $trusted = array_filter( $this->target->trustedRootCas(), function( $n ) use ( $len ) {
            return ChainGuardUtil::isManagedName( $n, $len );
        } );
        $out = array(
            'target' => $this->target->describe(),
            'certificates' => count( $cur ),
            'roots' => count( array_filter( $cur, function( $c ) {
                return $c['subject'] === $c['issuer'];
            } ) ),
            'expired' => count( array_filter( $cur, function( $c ) {
                return $c['expired'] === TRUE;
            } ) ),
            'trusted-root-ca' => count( $trusted ),
            'not-trusted' => array_values( array_diff( array_keys( $cur ), $trusted ) ),
        );
        if( $this->target instanceof ChainGuardPanosTarget )
            $out['disabled-default-cas'] = count( $this->target->disabledDefaultRootCas() );
        if( $withList )
            $out['list'] = $cur;
        return $out;
    }

    /**
     * tree of the managed certificates by subject / issuer hash (guard.py --show-tree)
     * @return array [ {name, subject, issuer, expired, children: [...]} ]
     */
    public function tree( $certs = null )
    {
        if( $certs === null )
            $certs = $this->target->managedCertificates();
        $bySubject = array();
        $byIssuer = array();
        foreach( $certs as $n => $c )
        {
            $bySubject[$c['subject-hash']][] = $n;
            $byIssuer[$c['issuer-hash']][] = $n;
        }
        $done = array();
        $build = function( $name ) use ( &$build, &$done, $certs, $byIssuer ) {
            $done[$name] = TRUE;
            $c = $certs[$name];
            $node = array( 'name' => $name, 'subject' => $c['subject-cn'] !== null ? $c['subject-cn'] : $c['subject'],
                'issuer' => $c['issuer-cn'] !== null ? $c['issuer-cn'] : $c['issuer'], 'expired' => $c['expired'], 'children' => array() );
            if( isset( $byIssuer[$c['subject-hash']] ) )
                foreach( $byIssuer[$c['subject-hash']] as $ch )
                    if( !isset( $done[$ch] ) && $certs[$ch]['subject-hash'] !== $certs[$ch]['issuer-hash'] )
                        $node['children'][] = $build( $ch );
            return $node;
        };
        $out = array();
        foreach( $certs as $n => $c )                       // roots
            if( $c['subject-hash'] === $c['issuer-hash'] && !isset( $done[$n] ) )
                $out[] = $build( $n );
        foreach( $certs as $n => $c )                       // orphans (issuer not imported)
            if( !isset( $done[$n] ) && !isset( $bySubject[$c['issuer-hash']] ) )
                $out[] = $build( $n );
        foreach( $certs as $n => $c )                       // rest (loops)
            if( !isset( $done[$n] ) )
                $out[] = $build( $n );
        return $out;
    }

    /**
     * roots of the wanted root store which are missing on the target: neither a Default Trusted CA nor a managed
     * LINK- certificate - the reason for the forward-untrust certificate with new browser roots
     * @param array $rootStore sha256 => data (ChainGuardCcadb::rootStore()) or sha256 => type
     * @param string[] $defaultFingerprints ChainGuardPanosTarget::defaultTrustedFingerprints()
     * @return array sha256 => data
     */
    public function missingRoots( $rootStore, $defaultFingerprints = array() )
    {
        $len = $this->target->nameLength();
        $prefixes = array();
        foreach( array_keys( $this->target->managedCertificates() ) as $name )
            $prefixes[] = ChainGuardUtil::shaPrefixOfName( $name, $len );
        $out = array();
        foreach( $rootStore as $sha => $d )
        {
            if( isset( $defaultFingerprints[$sha] ) )
                continue;
            $have = FALSE;
            foreach( $prefixes as $p )
                if( $p !== null && strpos( (string)$sha, $p ) === 0 )
                    $have = TRUE;
            if( !$have )
                $out[$sha] = $d;
        }
        return $out;
    }

    /**
     * PAN-OS: partial commit, waits for the job. SCM: update the snippet description (no push).
     */
    public function commit( $admin = null, $description = '' )
    {
        if( $this->target instanceof ChainGuardScmTarget )
            $this->target->updateSnippetDescription( $description !== '' ? $description : null );
        elseif( $this->target instanceof ChainGuardPanosTarget )
            $this->target->commit( $admin, $description );
    }

    /**
     * build an archive without a ready one: CCADB -> policy -> intermediates -> archive
     * (old archive / pan-chainguard-content as source, the rest from the Mozilla CSV files and crt.sh)
     * @param array|string $policy
     * @return array ['archive', 'roots', 'intermediates', 'stats', 'missing']
     */
    public static function buildArchive( $cacheDir, $policy, $withIntermediates = TRUE, $old = null, $useContentArchive = FALSE, $useCrtSh = TRUE, $log = null )
    {
        if( !is_dir( $cacheDir ) )
            ChainGuardUtil::quiet( function() use ( $cacheDir ) { return mkdir( $cacheDir, 0700, TRUE ); } );
        $files = ChainGuardCcadb::fetchFiles( $cacheDir, array( 'all_certs', 'root_trust', 'onecrl', 'mozilla', 'public_pem' ), 86400, $log );
        $db = new ChainGuardCcadb( $files['all_certs'], $files['root_trust'], $files['onecrl'], $log );
        $roots = $db->rootStore( $policy );
        $ints = $withIntermediates ? $db->intermediates( array_keys( $roots ) ) : array();
        $fp = array();
        foreach( $roots as $sha => $d )
            $fp[$sha] = 'root';
        foreach( $ints as $sha => $d )
            $fp[$sha] = 'intermediate';
        $olds = array();
        if( $old !== null )
            $olds[] = $old;
        // only when asked for: the archive of pan-chainguard-content (certs=content) - the source is CCADB
        if( $useContentArchive )
            $olds[] = ChainGuardCertArchive::fromUrl( ChainGuardCertArchive::CONTENT_URL, rtrim( $cacheDir, '/' ) . '/certificates-content.tgz' );
        // the PEMs of CCADB: the files of the years of "valid from" of the certificates still missing
        $years = array();
        foreach( array_keys( $fp ) as $sha )
        {
            $have = FALSE;
            foreach( $olds as $o )
                if( $o->has( $sha ) )
                    $have = TRUE;
            if( !$have && ( $y = $db->validFromYear( $sha ) ) !== null )
                $years[] = $y;
        }
        $pems = count( $years ) ? array_values( ChainGuardCcadb::fetchPemFiles( $cacheDir, $years, 86400, $log ) ) : array();
        $b = ChainGuardCertArchive::build( $fp, $olds, array_merge( $pems, array( $files['mozilla'], $files['public_pem'] ) ), $useCrtSh, $log );
        return array( 'archive' => $b['archive'], 'roots' => $roots, 'intermediates' => $ints, 'stats' => $b['stats'], 'missing' => $b['missing'] );
    }
}
