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
 * ChainGuard (lib/misc-classes/ChainGuard.php, type=chainguard) with synthetic data only, no network:
 * tar.gz, certificate archive, CCADB root store policy / intermediates, the update logic against an in-memory
 * PAN-OS device (fake PanAPIConnector) and an in-memory SCM tenant (fake PanSCMAPIConnector), XPaths, commit command.
 *
 *   php tests/test_chainguard.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';

$checks = 0; $failed = 0;
function eq( $got, $want, $msg )
{
    global $checks, $failed;
    $checks++;
    if( $got === $want ) { print "ok   " . $msg . "\n"; return; }
    $failed++;
    print "FAIL " . $msg . "\n     got:  " . json_encode( $got ) . "\n     want: " . json_encode( $want ) . "\n";
}

$tmp = sys_get_temp_dir() . '/pan-os-php-test-chainguard-' . getmypid();
mkdir( $tmp, 0700, TRUE );

// ---- synthetic CA certificates: 2 roots, 1 intermediate below root 1, 1 expired root
function mkcert( $cn, $days, $issuerCert = null, $issuerKey = null, $notBefore = null )
{
    $key = openssl_pkey_new( array( 'private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1' ) );
    $csr = openssl_csr_new( array( 'commonName' => $cn, 'organizationName' => 'Test' ), $key, array( 'digest_alg' => 'sha256' ) );
    $x = openssl_csr_sign( $csr, $issuerCert, $issuerKey !== null ? $issuerKey : $key, $days, array( 'digest_alg' => 'sha256', 'x509_extensions' => 'v3_ca' ), random_int( 1, PHP_INT_MAX ) );
    openssl_x509_export( $x, $pem );
    return array( $pem, $key );
}
list( $root1, $root1Key ) = mkcert( 'Test Root 1', 3650 );
list( $root2 ) = mkcert( 'Test Root 2', 3650 );
list( $int1 ) = mkcert( 'Test Intermediate 1', 1000, $root1, $root1Key );
$fp = function( $pem ) { return ChainGuardUtil::fingerprint( $pem ); };
$r1 = $fp( $root1 ); $r2 = $fp( $root2 ); $i1 = $fp( $int1 );

// ---- util
eq( ChainGuardUtil::nameFromSha256( $r1 ), 'LINK-' . substr( $r1, 0, 26 ), 'name: LINK- + 26 hex characters (31)' );
eq( strlen( ChainGuardUtil::nameFromSha256( $r1, ChainGuardUtil::NAME_LEN_SCM ) ), 63, 'SCM name: 63 characters' );
eq( ChainGuardUtil::isManagedName( ChainGuardUtil::nameFromSha256( $r1 ) ), TRUE, 'managed name recognised' );
eq( ChainGuardUtil::isManagedName( 'LINK-ABC' ), FALSE, 'short LINK- name is not managed' );
eq( ChainGuardUtil::isManagedName( 'my-own-ca' ), FALSE, 'other name is not managed' );
// names now: after the subject, like the Default Trusted CAs - CG_<CN>_<first 6 characters of the SHA-256>
eq( ChainGuardUtil::nameFor( $r1, $root1 ), 'CG_Test_Root_1_' . substr( $r1, 0, 6 ), 'name: CG_ + subject CN + _ + 6 hex' );
eq( ChainGuardUtil::nameFromCn( $r1, 'DigiCert Global Root G2 (very long name of a CA)' ), 'CG_DigiCert_Global_Root_' . substr( $r1, 0, 6 ), 'name: CN shortened to 31 characters' );
eq( strlen( ChainGuardUtil::nameFromCn( $r1, str_repeat( 'Long CA Name ', 9 ) ) ) <= 31, TRUE, 'name: never longer than 31 (PAN-OS / Panorama)' );
eq( strlen( ChainGuardUtil::nameFromCn( $r1, str_repeat( 'Long CA Name ', 9 ), ChainGuardUtil::NAME_LEN_SCM ) ) <= 63, TRUE, 'SCM name: CN up to 63 characters' );
eq( ChainGuardUtil::nameFromCn( $r1, '' ), 'CG_' . substr( $r1, 0, 6 ), 'name without a CN' );
eq( array( ChainGuardUtil::isManagedName( ChainGuardUtil::nameFor( $r1, $root1 ) ), ChainGuardUtil::isManagedName( 'CG_my_ca' ), ChainGuardUtil::isManagedName( 'CG_' . substr( $r1, 0, 6 ) ),
        ChainGuardUtil::shaPrefixOfName( ChainGuardUtil::nameFor( $r1, $root1 ) ), ChainGuardUtil::shaPrefixOfName( ChainGuardUtil::nameFromSha256( $r1 ) ) ),
    array( TRUE, FALSE, TRUE, substr( $r1, 0, 6 ), substr( $r1, 0, 26 ) ), 'own names: CG_<CN>_<hash> and LINK-<hash>; the hash of a name' );
$der = base64_decode( preg_replace( '/-----[A-Z ]+-----|\s/', '', $root1 ) );
eq( $fp( ChainGuardUtil::normalizePem( $der ) ), $r1, 'DER -> PEM' );
eq( $fp( ChainGuardUtil::normalizePem( "'" . $root1 . "'" ) ), $r1, "PEM in single quotes (CCADB CSV)" );
eq( ChainGuardUtil::normalizePem( 'garbage' ), null, 'invalid certificate -> null' );
eq( ChainGuardUtil::cnFromSubject( '/C=US/O=X/CN=Foo\/Bar' ), 'Foo/Bar', 'CN of a PAN-OS subject (escaped slash)' );

// ---- tar.gz round trip (also with system tar)
$files = array( 'root/' . $r1 . '.pem' => $root1, 'intermediate/' . $i1 . '.pem' => $int1 );
$tgz = ChainGuardUtil::tarGz( $files );
eq( ChainGuardUtil::untar( $tgz ), $files, 'tar.gz round trip' );
file_put_contents( $tmp . '/a.tgz', $tgz );
exec( 'tar tzf ' . escapeshellarg( $tmp . '/a.tgz' ) . ' 2>&1', $tarOut, $rc );
if( $rc === 0 )
    eq( $tarOut, array_keys( $files ), 'archive readable by tar' );

// ---- archive
$a = new ChainGuardCertArchive();
$a->add( $r1, 'root', $root1 );
$a->add( $r2, 'root', $root2 );
$a->add( $i1, 'intermediate', $int1 );
$a->save( $tmp . '/certs.tgz' );
$b = ChainGuardCertArchive::fromFile( $tmp . '/certs.tgz' );
eq( $b->count(), 3, 'archive saved and read' );
eq( count( $b->all( array( 'root' ) ) ), 2, 'archive filter root' );
eq( $b->nameCollisions(), array(), 'no name collisions' );
$bad = ChainGuardUtil::tarGz( array( 'root/' . $r2 . '.pem' => $root1 ) );
try { ChainGuardCertArchive::fromTarGzData( $bad ); eq( 'no exception', 'exception', 'wrong fingerprint refused' ); }
catch( ChainGuardException $e ) { eq( TRUE, TRUE, 'wrong fingerprint refused' ); }
try { ChainGuardCertArchive::fromTarGzData( ChainGuardUtil::tarGz( array( '../x.pem' => $root1 ) ) ); eq( 'no exception', 'exception', 'invalid path refused' ); }
catch( ChainGuardException $e ) { eq( TRUE, TRUE, 'invalid path refused' ); }

// ---- CCADB
$cols = array( 'CA Owner', 'Certificate Name', 'Parent Certificate Name', 'Certificate Record Type', 'Apple Status', 'Chrome Status',
    'Microsoft Status', 'Mozilla Status', 'Status of Root Cert', 'Revocation Status', 'SHA-256 Fingerprint', 'Parent SHA-256 Fingerprint',
    'Valid From (GMT)', 'Valid To (GMT)', 'Trust Bits for Root Cert', 'Derived Trust Bits' );
$rows = array();
$row = function( $v ) use ( $cols ) { $r = array(); foreach( $cols as $c ) $r[$c] = isset( $v[$c] ) ? $v[$c] : ''; return $r; };
$R = function( $name, $sha, $status, $extra = array() ) use ( $row ) {
    return $row( $extra + array( 'CA Owner' => 'Owner ' . $name, 'Certificate Name' => $name, 'Certificate Record Type' => 'Root Certificate',
        'Mozilla Status' => in_array( 'mozilla', $status ) ? 'Included' : 'Not Included', 'Chrome Status' => in_array( 'chrome', $status ) ? 'Included' : 'Not Included',
        'Apple Status' => in_array( 'apple', $status ) ? 'Included' : 'Not Included', 'Microsoft Status' => in_array( 'microsoft', $status ) ? 'Included' : 'Not Included',
        'SHA-256 Fingerprint' => $sha, 'Valid From (GMT)' => '2020.01.01', 'Valid To (GMT)' => '2045.01.01', 'Trust Bits for Root Cert' => 'Server Authentication;Secure Email' ) );
};
$I = function( $name, $sha, $parent, $extra = array() ) use ( $row ) {
    return $row( $extra + array( 'CA Owner' => 'Owner', 'Certificate Name' => $name, 'Certificate Record Type' => 'Intermediate Certificate',
        'SHA-256 Fingerprint' => $sha, 'Parent SHA-256 Fingerprint' => $parent, 'Valid From (GMT)' => '2020.01.01', 'Valid To (GMT)' => '2040.01.01',
        'Derived Trust Bits' => 'Server Authentication;Client Authentication' ) );
};
$h = function( $c ) { return str_repeat( $c, 64 ); };
$rows[] = $R( 'Test Root 1', $r1, array( 'mozilla', 'chrome' ) );
$rows[] = $R( 'Test Root 2', $r2, array( 'microsoft' ) );
$rows[] = $R( 'Revoked Root', $h( 'A' ), array( 'mozilla' ), array( 'Revocation Status' => 'Revoked' ) );
$rows[] = $R( 'Expired Root', $h( 'B' ), array( 'mozilla' ), array( 'Valid To (GMT)' => '2020.06.01' ) );
$rows[] = $R( 'Blocked Root', ChainGuardCcadb::BLOCKED_ROOTS[2], array( 'mozilla' ) );
$rows[] = $R( 'Email only Root', $h( 'C' ), array( 'mozilla' ), array( 'Trust Bits for Root Cert' => 'Secure Email' ) );
$rows[] = $I( 'Test Intermediate 1', $i1, $r1 );
$rows[] = $I( 'Sub of Intermediate 1', $h( 'D' ), $i1 );
$rows[] = $I( 'In OneCRL', $h( 'E' ), $r1 );
$rows[] = $I( 'Email intermediate', $h( 'F' ), $r1, array( 'Derived Trust Bits' => 'Secure Email' ) );
$rows[] = $I( 'Below OneCRL', $h( '9' ), $h( 'E' ) );
$writeCsv = function( $file, $rows ) {
    $fh = fopen( $file, 'w' );
    fputcsv( $fh, array_keys( $rows[0] ), ',', '"', '' );
    foreach( $rows as $r )
        fputcsv( $fh, array_values( $r ), ',', '"', '' );
    fclose( $fh );
};
$writeCsv( $tmp . '/all.csv', $rows );
$writeCsv( $tmp . '/trust.csv', array(
    array( 'SHA-256 Fingerprint' => $r1, 'Mozilla Trust Bits' => 'Websites;Email', 'Google Chrome Status' => 'Included', 'Apple Trust Bits' => '', 'Microsoft EKUs' => '' ),
    array( 'SHA-256 Fingerprint' => $r2, 'Mozilla Trust Bits' => '', 'Google Chrome Status' => 'Not Included', 'Apple Trust Bits' => '', 'Microsoft EKUs' => 'Code Signing' ),
    array( 'SHA-256 Fingerprint' => $h( 'C' ), 'Mozilla Trust Bits' => 'Email', 'Google Chrome Status' => 'Not Included', 'Apple Trust Bits' => '', 'Microsoft EKUs' => '' ),
) );
$writeCsv( $tmp . '/onecrl.csv', array( array( 'SHA-256 Fingerprint' => $h( 'E' ), 'Revocation Status' => 'Revoked' ) ) );

$db = new ChainGuardCcadb( $tmp . '/all.csv', null, $tmp . '/onecrl.csv' );
$want = array( $r1, $h( 'C' ) ); sort( $want );
eq( array_keys( $db->rootStore( array( 'sources' => array( 'mozilla' ) ) ) ), $want, 'mozilla roots without trust settings: revoked / expired / blocked excluded' );
eq( array_keys( $db->rootStore( array( 'sources' => array( 'mozilla' ), 'trust_bits' => array( 'SERVER_AUTHENTICATION' ) ) ) ), array( $r1 ), 'policy trust_bits SERVER_AUTHENTICATION' );
eq( count( $db->rootStore( array( 'sources' => array( 'mozilla', 'microsoft' ), 'operation' => 'union' ) ) ), 3, 'union mozilla + microsoft' );
eq( array_keys( $db->rootStore( array( 'sources' => array( 'mozilla', 'chrome' ), 'operation' => 'intersection' ) ) ), array( $r1 ), 'intersection mozilla + chrome' );
eq( $db->rootStore( array( 'sources' => array( 'google' ) ) )[$r1]['sources'], array( 'chrome' ), 'source google = chrome, sources per root' );
$dbt = new ChainGuardCcadb( $tmp . '/all.csv', $tmp . '/trust.csv', $tmp . '/onecrl.csv' );
eq( array_keys( $dbt->rootStore( array( 'sources' => array( 'mozilla' ) ) ) ), array( $r1 ), 'with trust settings: Mozilla "Websites" needed' );
eq( array_keys( $dbt->rootStore( array( 'sources' => array( 'microsoft' ) ) ) ), array(), 'with trust settings: Microsoft EKU without Server Authentication' );
$ik = array_keys( $db->intermediates( array( $r1 ) ) ); sort( $ik );
$iw = array( $i1, $h( 'D' ) ); sort( $iw );
eq( $ik, $iw, 'intermediates: tree below root, OneCRL / no server auth / below OneCRL excluded' );
eq( $db->tree( array( $r1 ) )[0]['children'][0]['children'][0]['sha256'], $h( 'D' ), 'tree root -> intermediate -> sub' );
eq( array_keys( $db->lookup( 'LINK-' . substr( $i1, 0, 26 ) ) ), array( $i1 ), 'lookup by LINK- name' );
eq( array_keys( $db->lookup( 'CG_Test_Intermediate_1_' . substr( $i1, 0, 6 ) ) ), array( $i1 ), 'lookup by CG_ name' );
eq( ChainGuardCcadb::diffRootStores( array( 'A', 'B' ), array( 'B' => 1, 'C' => 1 ) ), array( 'added' => array( 'C' ), 'removed' => array( 'A' ) ), 'diff of two root stores' );
try { ChainGuardCcadb::validatePolicy( '{"sources":["netscape"]}' ); eq( 1, 0, 'invalid policy refused' ); }
catch( ChainGuardException $e ) { eq( TRUE, TRUE, 'invalid policy refused' ); }

// ---- link: archive from Mozilla PEM CSV + old archive
$writeCsv( $tmp . '/moz.csv', array( array( 'Subject' => '', 'Issuer' => '', 'SHA256' => $i1, 'PEM' => "'" . $int1 . "'" ) ) );
$old = new ChainGuardCertArchive(); $old->add( $r1, 'root', $root1 );
$built = ChainGuardCertArchive::build( array( $r1 => 'root', $i1 => 'intermediate', $h( 'D' ) => 'intermediate' ), array( $old ), array( $tmp . '/moz.csv' ), FALSE );
eq( array( $built['stats']['certs-old'], $built['stats']['ccadb'], $built['missing'] ), array( 1, 1, array( $h( 'D' ) ) ), 'link: old archive, Mozilla CSV, missing one' );

// ---- the archive from CCADB itself (no pan-chainguard-content): the records + the PEMs of CCADB per year of "valid from"
$cache = $tmp . '/cache';
mkdir( $cache, 0700 );
foreach( array( 'AllCertificateRecordsReport.csv' => 'all.csv', 'AllIncludedRootCertsCSV.csv' => 'trust.csv', 'IntermediateCertsInOneCRL.csv' => 'onecrl.csv',
    'MozillaIntermediateCerts.csv' => 'moz.csv', 'PublicAllIntermediateCertsWithPEMReport.csv' => 'moz.csv' ) as $to => $from )
    copy( $tmp . '/' . $from, $cache . '/' . $to );
// the PEM file of CCADB: a PEM column, no fingerprint column needed
$writeCsv( $cache . '/AllCertificatePEMs-2020.csv', array( array( 'Certificate Name' => 'Test Root 1', 'X.509 Certificate (PEM)' => $root1 ),
    array( 'Certificate Name' => 'Test Intermediate 1', 'X.509 Certificate (PEM)' => $int1 ) ) );
$ccadb = ChainGuard::buildArchive( $cache, array( 'sources' => array( 'mozilla' ), 'operation' => 'union', 'trust_bits' => array() ), TRUE, null, FALSE, FALSE );
$ia = array_keys( $ccadb['archive']->all() ); sort( $ia );
$want = array( $r1, $i1 ); sort( $want );
eq( array( $ia, $ccadb['stats']['ccadb'], $ccadb['stats']['certs-old'], $ccadb['missing'], is_file( $cache . '/certificates-content.tgz' ) ),
    array( $want, 2, 0, array( $h( 'D' ) ), FALSE ), 'archive from CCADB: root and intermediate from the PEM file of 2020, no pan-chainguard-content' );

// ---- fake PAN-OS device behind a PanAPIConnector-like object
class FakePanos
{
    public $apihost = 'fw.test';
    public $info_deviceType = 'panos';
    public $config;
    public $calls = array();
    public $expiredNames = array();
    public $predefined = array();
    public function __construct()
    {
        $this->config = new DOMDocument();
        $this->config->loadXML( "<config><shared><certificate><entry name='my-own'><subject>/CN=own</subject><issuer>/CN=own</issuer></entry></certificate><ssl-decrypt><trusted-root-CA><member>my-own</member></trusted-root-CA></ssl-decrypt></shared>"
            . "<devices><entry name='localhost.localdomain'><vsys><entry name='vsys1'/></vsys></entry></devices>"
            . "<predefined><trusted-root-ca></trusted-root-ca></predefined></config>" );
    }
    public function refreshSystemInfos() {}
    private function resp( $inner = '' ) { $d = new DOMDocument(); $d->loadXML( '<response status="success"><result>' . $inner . '</result></response>' ); return $d; }
    public function node( $xpath, $create = FALSE )
    {
        $x = new DOMXPath( $this->config );
        $l = $x->query( $xpath );
        if( $l->length > 0 || !$create ) return $l->length > 0 ? $l->item( 0 ) : null;
        $parent = $this->node( substr( $xpath, 0, strrpos( $xpath, '/' ) ), TRUE );
        $last = substr( $xpath, strrpos( $xpath, '/' ) + 1 );
        if( preg_match( "/^(\w[\w-]*)\[@name='([^']+)'\]$/", $last, $m ) ) { $e = $this->config->createElement( $m[1] ); $e->setAttribute( 'name', $m[2] ); }
        else $e = $this->config->createElement( $last );
        return $parent->appendChild( $e );
    }
    public function sendRequest( &$parameters, $checkResultTag = FALSE, &$filecontent = null, $filename = '', $moreOptions = array() )
    {
        if( is_string( $parameters ) ) parse_str( $parameters, $p ); else $p = $parameters;
        $this->calls[] = $p;
        if( $p['type'] === 'config' && $p['action'] === 'get' )
        {
            $n = $this->node( $p['xpath'] );
            return $this->resp( $n === null ? '' : $this->config->saveXML( $n ) );
        }
        if( $p['type'] === 'import' )
        {
            if( in_array( $p['certificate-name'], $this->expiredNames, TRUE ) )
                derr( 'API reported a failure: "error" with the following addition infos: Certificate is expired' );
            $c = openssl_x509_parse( $filecontent );
            $s = '/CN=' . $c['subject']['CN']; $i = '/CN=' . $c['issuer']['CN'];
            $base = isset( $p['target-tpl'] ) ? "/config/devices/entry[@name='localhost.localdomain']/template/entry[@name='" . $p['target-tpl'] . "']/config/shared/certificate" : '/config/shared/certificate';
            $e = $this->node( $base . "/entry[@name='" . $p['certificate-name'] . "']", TRUE );
            foreach( array( 'subject' => $s, 'issuer' => $i, 'subject-hash' => md5( $s ), 'issuer-hash' => md5( $i ), 'expiry-epoch' => (string)$c['validTo_time_t'] ) as $k => $v )
                $e->appendChild( $this->config->createElement( $k, $v ) );
            return $this->resp();
        }
        if( $p['type'] === 'commit' ) return $this->resp( '<job>42</job>' );
        derr( 'unexpected request ' . json_encode( $p ) );
    }
    /** a device that answers ok but does not keep the trusted root CA list */
    public $dropTrusted = FALSE;
    public function sendSetRequest( $xpath, $element )
    {
        $this->calls[] = array( 'set' => $xpath );
        if( $this->dropTrusted && strpos( $xpath, 'trusted-root-CA' ) !== FALSE )
            return $this->resp();
        $n = $this->node( $xpath, TRUE );
        $f = $this->config->createDocumentFragment(); $f->appendXML( $element ); $n->appendChild( $f );
        return $this->resp();
    }
    public function sendDeleteRequest( $xpath )
    {
        $this->calls[] = array( 'delete' => $xpath );
        $n = $this->node( $xpath );
        if( $n !== null ) $n->parentNode->removeChild( $n );
        return $this->resp();
    }
    public function & sendExportRequest( $category, $action = null, $jobID = null, $moreParams = array() )
    {
        $r = $this->predefined[$moreParams['certificate-name']];
        return $r;
    }
    public $commits = 0;
    public function checkCommitResponse( $ret ) { $this->commits++; }
}

$log = function( $l, $m ) {};
$dev = new FakePanos();
$t = new ChainGuardPanosTarget( $dev, null, null, $log );
$cg = new ChainGuard( $t, $log );
$plan = $cg->plan( $b, array( 'root' ) );
eq( count( $plan['add'] ), 2, 'plan: 2 roots to add, own certificate ignored' );
$dev->calls = array();
$dry = $cg->update( $b, array( 'root' ), TRUE );
eq( array( $dry['to-add'], $dry['added'], count( $dev->calls ) ), array( 2, 0, 1 ), 'dry run changes nothing (only the get)' );
$dev->expiredNames = array( ChainGuardUtil::nameFor( $r2, $root2 ) );
$res = $cg->update( $b, array( 'root', 'intermediate' ) );
eq( array( $res['added'], $res['skipped'] ), array( 2, array( ChainGuardUtil::nameFor( $r2, $root2 ) ) ), 'update: expired certificate skipped, not an error' );
$st = $cg->status();
eq( array( $st['certificates'], $st['trusted-root-ca'], $st['not-trusted'] ), array( 2, 2, array() ), 'status: imported ones are trusted root CA' );
eq( in_array( 'my-own', array_map( function( $n ) { return $n->nodeValue; }, iterator_to_array( ( new DOMXPath( $dev->config ) )->query( '/config/shared/ssl-decrypt/trusted-root-CA/member' ) ) ), TRUE ), TRUE, 'own trusted root CA entry kept' );
eq( ( new DOMXPath( $dev->config ) )->query( '/config/shared/certificate/entry/common-name' )->length, 2, 'PAN-321143: empty common-name set on imported certificates' );
$tree = $cg->tree();
eq( array( count( $tree ), $tree[0]['children'][0]['subject'] ), array( 1, 'Test Intermediate 1' ), 'tree: root with its intermediate' );
$dev->expiredNames = array();
$res2 = $cg->update( $b, array( 'root' ) );
eq( array( $res2['deleted'], $res2['added'] ), array( 1, 1 ), 'update root only: intermediate deleted, Root 2 added' );
eq( ( new DOMXPath( $dev->config ) )->query( "/config/shared/certificate/entry[@name='" . ChainGuardUtil::nameFor( $i1, $int1 ) . "']" )->length, 0, 'deleted from certificates' );
$res3 = $cg->update( $b, array( 'root' ) );
eq( array( $res3['to-add'], $res3['to-delete'], $res3['changed'] ), array( 0, 0, FALSE ), 'second run: nothing to do' );
$miss = $cg->missingRoots( array( $r1 => 1, $h( 'C' ) => 1, $h( '7' ) => 1 ), array( $h( '7' ) => 'predefined' ) );
eq( array_keys( $miss ), array( $h( 'C' ) ), 'missing roots: not imported and not a Default Trusted CA' );
$dev->predefined = array( 'pre_1' => $root2 );
$dev->node( "/config/predefined/trusted-root-ca/entry[@name='pre_1']", TRUE );
eq( $t->defaultTrustedFingerprints(), array( $r2 => 'pre_1' ), 'Default Trusted CA fingerprints via export' );
eq( array_keys( $cg->plan( $b, array( 'root' ), $t->defaultTrustedFingerprints() )['delete'] ), array( ChainGuardUtil::nameFor( $r2, $root2 ) ), 'skipDefault: an imported root that is a Default Trusted CA is removed' );
eq( $t->disableDefaultRootCas( TRUE ), 1, 'disable default CAs (dry run count)' );
$t->disableDefaultRootCas();
eq( $t->disabledDefaultRootCas(), array( 'pre_1' ), 'default CA disabled' );
eq( $t->enableDefaultRootCas(), 1, 'default CAs enabled again' );
$cg->commit( 'chainguard' );
$last = end( $dev->calls );
eq( array( $dev->commits, $last['cmd'] ), array( 1, '<commit><partial><description>' . ChainGuardUtil::userAgent() . '</description><admin><member>chainguard</member></admin><device-and-network>excluded</device-and-network><policy-and-objects>excluded</policy-and-objects></partial></commit>' ), 'firewall partial commit for the admin' );
// the names of earlier versions (LINK-): recognised as own, renamed once by an update; the trusted root CA list read back
$cg->delete();
$dev->expiredNames = array();
$t->importCertificate( ChainGuardUtil::nameFromSha256( $r1 ), $root1 );
$t->updateTrustedRootCas( array( ChainGuardUtil::nameFromSha256( $r1 ) ), array() );
$ren = $cg->update( $b, array( 'root' ) );
$names = array_keys( $t->managedCertificates() ); sort( $names );
$want = array( ChainGuardUtil::nameFor( $r1, $root1 ), ChainGuardUtil::nameFor( $r2, $root2 ) ); sort( $want );
eq( array( $ren['deleted'], $ren['added'], $names, $ren['trusted'], $cg->status()['not-trusted'] ), array( 1, 2, $want, 2, array() ),
    'LINK- of an earlier version: replaced by the CG_ name, every one a trusted root CA' );
$dev->dropTrusted = TRUE;
$cg->delete();
try { $cg->update( $b, array( 'root' ) ); eq( 1, 0, 'trusted root CA not set: an error' ); }
catch( ChainGuardException $e ) { eq( strpos( $e->getMessage(), 'trusted root CA: 2 of 2 certificates are not set' ) !== FALSE, TRUE, 'trusted root CA not set (read back): an error, no silent gap' ); }
$dev->dropTrusted = FALSE;
$del = $cg->delete();
eq( array( $del['deleted'], $cg->status()['certificates'] ), array( 2, 0 ), 'delete all managed certificates' );

// ---- XPaths / template import
$p1 = new ChainGuardPanosTarget( $dev, 'TPL', null, $log, TRUE );
eq( $p1->xpath( 'certificate' ), "/config/devices/entry[@name='localhost.localdomain']/template/entry[@name='TPL']/config/shared/certificate", 'xpath Panorama template' );
eq( ( new ChainGuardPanosTarget( $dev, 'TPL', 'vsys2', $log, TRUE ) )->xpath( 'ssl-decrypt/trusted-root-CA' ), "/config/devices/entry[@name='localhost.localdomain']/template/entry[@name='TPL']/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys2']/ssl-decrypt/trusted-root-CA", 'xpath template vsys' );
eq( ( new ChainGuardPanosTarget( $dev, null, null, $log, TRUE ) )->xpath( 'certificate' ), '/config/panorama/certificate', 'xpath Panorama' );
eq( ( new ChainGuardPanosTarget( $dev, null, 'vsys1', $log, FALSE ) )->xpath( 'certificate' ), "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/certificate", 'xpath firewall vsys' );
eq( strpos( $p1->commitCmd(), '<template><member>TPL</member></template>' ) !== FALSE, TRUE, 'Panorama template commit scope' );
$p1->importCertificate( 'LINK-X', $root1 );
$last = end( $dev->calls );
eq( $last['target-tpl'], 'TPL', 'template import: target-tpl' );
try { new ChainGuardPanosTarget( $dev, 'TPL', null, $log, FALSE ); eq( 1, 0, 'template on a firewall refused' ); }
catch( ChainGuardException $e ) { eq( TRUE, TRUE, 'template on a firewall refused' ); }
try { new ChainGuardPanosTarget( $dev, "x']/../", null, $log, TRUE ); eq( 1, 0, 'XPath injection in a name refused' ); }
catch( ChainGuardException $e ) { eq( TRUE, TRUE, 'XPath injection in a name refused' ); }

// ---- fake SCM tenant behind a PanSCMAPIConnector-like object
class FakeScm
{
    public $apihost = '1234567890';
    public $url_api = 'https://scm.test';
    public $certs = array();
    public $settings = null;
    public $calls = array();
    private $id = 0;
    public function sendSCMAPIRequest( $method, $url, $body = false, $exitOnError = TRUE )
    {
        $u = parse_url( $url ); parse_str( isset( $u['query'] ) ? $u['query'] : '', $q );
        $b = $body !== false ? json_decode( $body, TRUE ) : null;
        $this->calls[] = array( $method, $u['path'], $q, $b );
        $ok = function( $j, $code = 200 ) { return array( 'http_code' => $code, 'response' => json_encode( $j ), 'json' => $j, 'errors' => null ); };
        if( $u['path'] === '/config/identity/v1/certificates:import' )
        {
            if( $b['snippet'] !== 'pcg' ) return array( 'http_code' => 400, 'response' => 'wrong snippet', 'json' => null, 'errors' => array( 1 ) );
            $c = openssl_x509_parse( base64_decode( $b['certificate_file'] ) );
            $this->certs[] = array( 'id' => 'id' . ( ++$this->id ), 'name' => $b['name'], 'snippet' => 'pcg', 'subject' => '/CN=' . $c['subject']['CN'], 'issuer' => '/CN=' . $c['issuer']['CN'],
                'subject_hash' => md5( $c['subject']['CN'] ), 'issuer_hash' => md5( $c['issuer']['CN'] ), 'expiry_epoch' => (string)$c['validTo_time_t'] );
            return $ok( array() );
        }
        if( $method === 'DELETE' )
        {
            $id = basename( $u['path'] );
            $this->certs = array_values( array_filter( $this->certs, function( $c ) use ( $id ) { return $c['id'] !== $id; } ) );
            return $ok( array() );
        }
        if( $u['path'] === '/config/security/v1/ssl-decryption-settings' )
        {
            if( $method === 'GET' ) return $ok( array( 'data' => $this->settings === null ? array() : array( array( 'snippet' => 'pcg', 'ssl_decrypt' => $this->settings ) ), 'total' => 1 ) );
            $this->settings = (array)$b['ssl_decrypt'];
            return $ok( array(), $method === 'POST' ? 201 : 200 );
        }
        if( $u['path'] === '/config/setup/v1/snippets' ) return $ok( array( 'id' => 'snip1', 'name' => 'pcg' ) );
        if( $u['path'] === '/config/setup/v1/snippets/snip1' ) { $this->description = $b['description']; return $ok( array() ); }
        return array( 'http_code' => 404, 'response' => '', 'json' => null, 'errors' => array( 1 ) );
    }
    public $description = null;
    public function getSCMResourceAll( $url, $limit = 200 )
    {
        $this->calls[] = array( 'ALL', $url );
        return array( 'http_code' => 200, 'data' => $this->certs, 'total' => count( $this->certs ), 'is_list' => TRUE, 'raw' => null, 'errors' => null );
    }
}
$scm = new FakeScm();
$st = new ChainGuardScmTarget( $scm, 'pcg', null, $log );
$scg = new ChainGuard( $st, $log );
$res = $scg->update( $b, array( 'root' ) );
eq( array( $res['added'], count( $scm->certs ), $scm->certs[0]['name'] ), array( 2, 2, ChainGuardUtil::nameFor( $r1, $root1, 63 ) ), 'SCM: 2 roots imported into the snippet, CG_ names' );
eq( count( $scm->settings['trusted_root_CA'] ), 2, 'SCM: decryption settings created, trusted root CA set' );
$scm->settings['trusted_root_CA'][] = 'other-ca';
$scg->update( $b, array( 'intermediate' ) );
eq( array( count( $scm->certs ), $scm->settings['trusted_root_CA'] ), array( 1, array( ChainGuardUtil::nameFor( $i1, $int1, 63 ), 'other-ca' ) ), 'SCM: switch to intermediates, other entry kept' );
$scg->commit();
eq( strpos( (string)$scm->description, 'updated' ) !== FALSE, TRUE, 'SCM: snippet description updated' );
try { new ChainGuardScmTarget( $scm, 'a', 'b' ); eq( 1, 0, 'SCM: snippet and folder refused' ); }
catch( ChainGuardException $e ) { eq( TRUE, TRUE, 'SCM: snippet and folder refused' ); }

exec( 'rm -rf ' . escapeshellarg( $tmp ) );
print "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed > 0 ? 1 : 0 );
