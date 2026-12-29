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
 * SCM: certificates and certificate profiles (Identity Services API) in the XML of type=scm-export-xml / the SCM import
 * of the config viewer, in the form PAN-OS keeps them; type=certificate / certificate-profile on it. The certificate as
 * PEM, base64 body or base64 of the PEM; never a private key. Synthetic certificates, made here.
 *
 *   php tests/test_scm_certificates.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';
PH::$args = array(); PH::$argv = array();

$checks = 0;
$failed = array();
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok   " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
        $failed[] = " - " . $what . "\n      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got );
}
if( !function_exists( 'openssl_pkey_new' ) )
{
    echo "SKIP - PHP without openssl\n";
    exit( 0 );
}
$dir = sys_get_temp_dir() . '/scmcert-' . getmypid();
mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );

$cnf = $dir . '/openssl.cnf';
file_put_contents( $cnf, "[req]\ndistinguished_name=dn\n[dn]\n[ca]\nbasicConstraints=critical,CA:TRUE\n" );
$make = function( string $cn, int $days ) use ( $cnf ) {
    $k = openssl_pkey_new( array( 'private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1' ) );
    $csr = openssl_csr_new( array( 'commonName' => $cn ), $k, array( 'config' => $cnf, 'digest_alg' => 'sha256' ) );
    openssl_x509_export( openssl_csr_sign( $csr, null, $k, $days, array( 'config' => $cnf, 'x509_extensions' => 'ca', 'digest_alg' => 'sha256' ) ), $pem );
    return trim( $pem );
};
$cert = function( string $name, string $cn, int $days, callable $form ) use ( $make ) {
    $pem = $make( $cn, $days );
    return array( 'name' => $name, 'algorithm' => 'EC', 'ca' => TRUE, 'common_name' => $cn, 'common_name_int' => $cn, 'expiry_epoch' => (string)( time() + $days * 86400 ),
        'issuer' => '/CN=' . $cn, 'issuer_hash' => 'aabbccdd', 'not_valid_before' => gmdate( 'M j H:i:s Y' ) . ' GMT', 'not_valid_after' => gmdate( 'M j H:i:s Y', time() + $days * 86400 ) . ' GMT',
        'subject' => '/CN=' . $cn, 'subject_hash' => 'aabbccdd', 'subject_int' => '/CN=' . $cn, 'public_key' => $form( $pem ), 'private_key' => 'must-not-be-loaded' );
};
$pem = function( $p ) { return $p; };
$body = function( $p ) { return preg_replace( '/-----[A-Z ]+-----|\s+/', '', $p ); };
$b64 = function( $p ) { return base64_encode( $p ); };

$export = $dir . '/export';
$w = function( string $rel, array $x ) use ( $export ) {
    $p = $export . '/' . $rel;
    if( !is_dir( dirname( $p ) ) )
        mkdir( dirname( $p ), 0700, TRUE );
    file_put_contents( $p, json_encode( $x ) );
};
$at = function( string $kind, string $c, string $type, array $data ) use ( $w ) {
    foreach( $data as $i => $o )
        $data[$i] = $o + array( 'id' => $c . '-' . $type . '-' . $i, $kind => $c );
    $w( 'config/' . $kind . 's/' . $c . '/' . $type . '.json', array( 'container' => $c, 'data' => $data ) );
};
$w( 'manifest.json', array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) );
$w( 'config/01_folders.json', array( 'data' => array( array( 'id' => 'a', 'name' => 'All', 'parent' => '', 'type' => 'container' ),
    array( 'id' => 'f', 'name' => 'F1', 'parent' => 'All', 'type' => 'container', 'snippets' => array( 'SN' ) ) ) ) );
$w( 'config/02_snippets.json', array( 'data' => array( array( 'id' => 's', 'name' => 'SN' ) ) ) );
$w( 'config/03_devices.json', array( 'data' => array() ) );
$at( 'folder', 'All', '02_certificates', array( $cert( 'ca-all', 'ca-all.example.com', 400, $pem ) ) );
$at( 'folder', 'F1', '02_certificates', array( $cert( 'soon', 'soon.example.com', 5, $body ) ) );
$at( 'snippet', 'SN', '02_certificates', array( $cert( 'ca-sn', 'ca-sn.example.com', 400, $b64 ) ) );
$profile = function( string $name, array $cas ) {
    return array( 'name' => $name, 'ca_certificates' => $cas, 'username_field' => array( 'subject' => 'common-name' ), 'domain' => 'example.com', 'use_ocsp' => TRUE, 'use_crl' => FALSE,
        'block_expired_cert' => TRUE, 'ocsp_receive_timeout' => '5' );
};
$at( 'folder', 'F1', '04_certificate-profiles', array( $profile( 'cp-f1', array( array( 'name' => 'ca-all', 'default_ocsp_url' => 'http://ocsp.example.com', 'ocsp_verify_cert' => 'ca-all' ) ) ) ) );
$at( 'snippet', 'SN', '04_certificate-profiles', array( $profile( 'cp-sn', array( array( 'name' => 'ca-sn' ), array( 'name' => 'ca-all' ) ) ) ) );

$run = function( string $args ) use ( $repo, $dir ) {
    $out = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $args . ' 2>&1', $out, $rc );
    return array( $rc, implode( "\n", $out ) );
};
$in = escapeshellarg( 'in=scm-export://' . $export );

// 1. the XML
list( $rc, $out ) = $run( 'type=scm-export-xml ' . $in . ' out=o.xml' );
eq( array( $rc, strpos( $out, 'x certificate' ), strpos( $out, 'WARNING' ) ), array( 0, FALSE, FALSE ), 'scm-export-xml: certificates and certificate profiles complete, no warning' );
$doc = new DOMDocument();
$doc->load( $dir . '/o.xml' );
$xp = new DOMXPath( $doc );
$texts = function( string $q ) use ( $xp ) {
    $r = array();
    foreach( $xp->query( $q ) as $n )
        $r[] = trim( $n->textContent );
    return $r;
};
$parsed = array();
foreach( array( 'ca-all', 'soon', 'ca-sn' ) as $n )
{
    $x = openssl_x509_parse( $texts( "//certificate/entry[@name='" . $n . "']/public-key" )[0] ?? '' );
    $parsed[] = $x['subject']['CN'] ?? null;
}
eq( $parsed, array( 'ca-all.example.com', 'soon.example.com', 'ca-sn.example.com' ), 'public key: PEM, base64 body and base64 of the PEM all give the certificate' );
eq( array( $texts( "//container/entry[@name='All']/certificate/entry/common-name" ), $texts( "//certificate/entry[@name='soon']/ca" ), $xp->query( '//private-key' )->length, strpos( (string)file_get_contents( $dir . '/o.xml' ), 'must-not-be-loaded' ) ),
    array( array( 'ca-all.example.com' ), array( 'yes' ), 0, FALSE ), 'fields as PAN-OS names them, at the folder; never a private key' );
eq( array( $texts( "//certificate-profile/entry[@name='cp-f1']/CA/entry[@name='ca-all']/*" ), $xp->query( "//certificate-profile/entry[@name='cp-f1']/CA/entry/ocsp-verify-certificate" )->length,
        $texts( "//certificate-profile/entry[@name='cp-f1']/username-field/subject" ), $texts( "//certificate-profile/entry[@name='cp-f1']/use-ocsp" ), $texts( "//certificate-profile/entry[@name='cp-f1']/use-crl" ) ),
    array( array( 'http://ocsp.example.com', 'ca-all' ), 1, array( 'common-name' ), array( 'yes' ), array( 'no' ) ), 'certificate profile: CA list, OCSP certificate, user name field, settings' );

// 2. the objects: the import and the saved file alike
$load = function( bool $file ) use ( $dir, $export, $repo ) {
    $pan = new BuckbeakConf();
    ob_start();
    if( $file )
        $pan->load_from_file( $dir . '/o.xml' );
    else
    {
        $d = new DOMDocument();
        $d->load( $repo . '/utils/develop/buckbeak_baseconfig.xml' );
        $pan->load_from_domxml( $d );
        ( new PanSCMExportConnector( $export ) )->loadAll( $pan );
    }
    ob_end_clean();
    $users = function( $c ) { $r = array(); foreach( $c->getReferences() as $x ) $r[] = $x->name(); sort( $r ); return $r; };
    return array( $users( $pan->findContainer( 'All' )->certificateStore->find( 'ca-all' ) ), $users( $pan->findSnippet( 'SN' )->certificateStore->find( 'ca-sn' ) ),
        $pan->findContainer( 'F1' )->certificateStore->find( 'soon' )->publicKeyAlgorithm );
};
$want = array( array( 'cp-f1', 'cp-sn' ), array( 'cp-sn' ), 'ec' );
eq( array( $load( FALSE ), $load( TRUE ) ), array( $want, $want ), 'where used: the profiles of the folder below and of the snippet - import and saved file' );

// 3. type=certificate / certificate-profile, directly on the export
list( $rc, $out ) = $run( 'type=certificate ' . $in . ' location=any actions=display ' . escapeshellarg( 'filter=(expired < ' . gmdate( 'm/d/Y', time() + 30 * 86400 ) . ')' ) );
eq( array( $rc, strpos( $out, "'soon'" ) !== FALSE, strpos( $out, "'ca-all'" ) ), array( 0, TRUE, FALSE ), 'type=certificate: the certificate that expires within 30 days' );
list( $rc, $out ) = $run( 'type=certificate-profile ' . $in . ' location=any actions=display' );
eq( array( $rc, strpos( $out, "'cp-f1'" ) !== FALSE, strpos( $out, "'cp-sn'" ) !== FALSE ), array( 0, TRUE, TRUE ), 'type=certificate-profile: both' );

// 4. in=scm-api://: the Identity Services API
$con = new class( '1234567890' ) extends PanSCMAPIConnector {
    public $asked = array();
    function curl_request_SCM( $url ) { $this->asked[] = parse_url( $url, PHP_URL_PATH ); return array( 'data' => array(), 'total' => 0 ); }
};
ob_start();
foreach( $con->getTypeArray( 'certificate' ) as $t )
    $con->getResource( $t, 'folder', 'All' );
ob_end_clean();
eq( $con->asked, array( '/config/identity/v1/certificates', '/config/identity/v1/certificate-profiles' ), 'scm-api://: asked at /config/identity/v1, certificates first' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
