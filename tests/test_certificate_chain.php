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
 * type=certificate: the EC curve, CA, the chain in the configuration, Chrome's distrust of CA keys with ECDSA P-256
 * (CertificateChain) and the use of a certificate. Synthetic certificates only - made by this test with openssl.
 *
 *     php tests/test_certificate_chain.php
 */

$repo = dirname( __DIR__ );
$checks = 0;
$failed = array();
function eq( $actual, $expected, string $msg ): void
{
    global $checks, $failed;
    $checks++;
    print ( $actual === $expected ? "ok   " : "FAIL " ) . $msg . "\n";
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
}
if( !function_exists( 'openssl_pkey_new' ) )
{
    print "SKIP - PHP without openssl\n";
    exit( 0 );
}
$tmp = sys_get_temp_dir() . '/panosphp-cert-chain-' . getmypid();
@mkdir( $tmp, 0700, TRUE );
register_shutdown_function( function() use ( $tmp ) { foreach( glob( $tmp . '/*' ) ?: array() as $f ) @unlink( $f ); @rmdir( $tmp ); } );

// ---- synthetic certificates: name => array( key, certificate PEM )
$cnf = $tmp . '/openssl.cnf';
file_put_contents( $cnf, "[req]\ndistinguished_name=dn\n[dn]\n[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=keyCertSign,cRLSign\n[leaf]\nbasicConstraints=CA:FALSE\n" );
$certs = array();
$make = function( string $name, string $key, ?string $issuer, bool $ca ) use ( &$certs, $cnf ) {
    $k = $key === 'rsa' ? openssl_pkey_new( array( 'private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048 ) )
        : openssl_pkey_new( array( 'private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $key ) );
    $csr = openssl_csr_new( array( 'commonName' => $name . '.example.com', 'organizationName' => 'Example' ), $k, array( 'config' => $cnf, 'digest_alg' => 'sha256' ) );
    $signer = $issuer === null ? null : openssl_x509_read( $certs[$issuer][1] );
    $signKey = $issuer === null ? $k : $certs[$issuer][0];
    $x = openssl_csr_sign( $csr, $signer, $signKey, 365, array( 'config' => $cnf, 'x509_extensions' => $ca ? 'ca' : 'leaf', 'digest_alg' => 'sha256' ), random_int( 1, 1 << 30 ) );
    openssl_x509_export( $x, $pem );
    $certs[$name] = array( $k, $pem );
};
$make( 'root-p256', 'prime256v1', null, TRUE );
$make( 'int-rsa', 'rsa', 'root-p256', TRUE );
$make( 'gp-portal', 'rsa', 'int-rsa', FALSE );
$make( 'root-rsa', 'rsa', null, TRUE );
$make( 'web-ec', 'prime256v1', 'root-rsa', FALSE );
$make( 'root-p384', 'secp384r1', null, TRUE );
$make( 'mgmt', 'secp384r1', 'root-p384', FALSE );
$make( 'ext-ca', 'rsa', null, TRUE );
$make( 'ext-leaf', 'rsa', 'ext-ca', FALSE );
$make( 'fwd-trust', 'prime256v1', null, TRUE );
// a public CA (a browser CA, not in the configuration) with a P-256 key and a server certificate of it
$make( 'pub-p256', 'prime256v1', null, TRUE );
$make( 'pub-leaf', 'rsa', 'pub-p256', FALSE );
// the same name in a template of Panorama: its own CA with a P-384 key
$make( 'tpl-root', 'secp384r1', null, TRUE );
$make( 'tpl-leaf', 'rsa', 'tpl-root', FALSE );

$entry = function( string $name, bool $caFlag = FALSE ) use ( &$certs ) {
    return '<entry name="' . $name . '"><common-name>' . $name . '.example.com</common-name><algorithm>' . ( strpos( $certs[$name][1], 'BEGIN' ) !== FALSE ? 'RSA' : '' ) . '</algorithm>'
        . ( $caFlag ? '<ca>yes</ca>' : '' ) . '<public-key>' . htmlspecialchars( $certs[$name][1] ) . '</public-key></entry>';
};

// ---- a firewall: certificates in shared (ext-ca is not there), the uses
$fw = '<?xml version="1.0"?><config version="11.1.0" urldb="paloaltonetworks"><mgt-config><users/></mgt-config><shared><certificate>'
    . $entry( 'root-p256', TRUE ) . $entry( 'int-rsa', TRUE ) . $entry( 'gp-portal' ) . $entry( 'root-rsa', TRUE ) . $entry( 'web-ec' )
    . $entry( 'root-p384', TRUE ) . $entry( 'mgmt' ) . $entry( 'ext-leaf' ) . $entry( 'fwd-trust', TRUE ) . $entry( 'pub-leaf' )
    // a certificate openssl can not read (the error handler of pan-os-php stops on every warning): skipped, no stop
    . '<entry name="broken"><common-name>broken</common-name><public-key>-----BEGIN CERTIFICATE-----' . "\nTUlJQnJva2VuCg==\n" . '-----END CERTIFICATE-----</public-key></entry>'
    . '</certificate>'
    . '<ssl-tls-service-profile><entry name="sp-gp"><certificate>gp-portal</certificate></entry><entry name="sp-mgmt"><certificate>mgmt</certificate></entry>'
    . '<entry name="sp-web"><certificate>web-ec</certificate></entry></ssl-tls-service-profile>'
    . '<ssl-decrypt><forward-trust-certificate><ecdsa>fwd-trust</ecdsa></forward-trust-certificate><trusted-root-CA><member>root-rsa</member></trusted-root-CA></ssl-decrypt>'
    . '</shared><devices><entry name="localhost.localdomain"><deviceconfig><system><ssl-tls-service-profile>sp-mgmt</ssl-tls-service-profile></system></deviceconfig>'
    . '<vsys><entry name="vsys1"><global-protect><global-protect-portal><entry name="gp1"><portal-config><ssl-tls-service-profile>sp-gp</ssl-tls-service-profile></portal-config></entry></global-protect-portal></global-protect></entry></vsys>'
    . '</entry></devices></config>';
file_put_contents( $tmp . '/fw.xml', $fw );

// the class itself
require_once $repo . '/lib/network-classes/CertificateChain.php';
$doc = new DOMDocument();
$doc->loadXML( $fw );
$xp = new DOMXPath( $doc );
$an = function( string $name ) use ( $xp ) { return CertificateChain::of( $xp->query( "//certificate/entry[@name='" . $name . "']" )->item( 0 ) ); };
$gp = $an( 'gp-portal' );
eq( array( array_column( $gp['chain'], 'name' ), $gp['complete'], $gp['chrome'], $gp['p256_ca'], $gp['used_by'] ),
    array( array( 'gp-portal', 'int-rsa', 'root-p256' ), TRUE, 'affected', array( 'root-p256' ), array( "SSL/TLS service profile 'sp-gp' (used by: GlobalProtect portal 'gp1')" ) ),
    'RSA certificate below an RSA intermediate of a P-256 root: affected (the root CA key), GlobalProtect portal through its SSL/TLS service profile' );
$web = $an( 'web-ec' );
eq( array( $web['info']['curve'], $web['chrome'], CertificateChain::chainText( $web ), $web['used_by'] ),
    array( 'prime256v1', 'no', 'web-ec (EC P-256) <- root-rsa (RSA 2048, CA)', array( "SSL/TLS service profile 'sp-web' (not used)" ) ),
    'P-256 key of the server certificate itself under an RSA CA: not affected (only CA keys); a profile without use' );
$mg = $an( 'mgmt' );
eq( array( $mg['chrome'], $mg['used_by'] ), array( 'no', array( "SSL/TLS service profile 'sp-mgmt' (used by: management (web interface))" ) ), 'P-384 chain: not affected; the management web interface' );
$ext = $an( 'ext-leaf' );
eq( array( $ext['chrome'], $ext['complete'], CertificateChain::chainText( $ext ) ), array( 'unknown', FALSE, 'ext-leaf (RSA 2048) <- [issuer not in the configuration]' ),
    'the issuer is not in the configuration: unknown, the chain incomplete' );
$ft = $an( 'fwd-trust' );
eq( array( $ft['chrome'], $ft['used_by'], $an( 'root-rsa' )['used_by'] ), array( 'affected', array( 'SSL decryption: forward trust (ecdsa)' ), array( 'SSL decryption: trusted root CA' ) ),
    'a P-256 CA itself (forward trust of the decryption): affected; trusted root CA' );
eq( array( CertificateChain::curveName( 'P-256' ), CertificateChain::curveName( 'secp256r1' ), CertificateChain::curveName( 'p384' ), CertificateChain::curveText( 'secp521r1' ) ),
    array( 'prime256v1', 'prime256v1', 'secp384r1', 'P-521' ), 'curve names: P-256 / secp256r1 / prime256v1' );

// ---- Panorama: a template with its own CA; the shared certificate with the same subject is not taken for it
$pano = '<?xml version="1.0"?><config version="11.1.0" urldb="paloaltonetworks"><mgt-config><users/></mgt-config><shared><certificate>' . $entry( 'root-p256', TRUE ) . '</certificate></shared>'
    . '<devices><entry name="localhost.localdomain"><template><entry name="T1"><config><shared><certificate>' . $entry( 'tpl-root', TRUE ) . $entry( 'tpl-leaf' ) . '</certificate>'
    . '<ssl-tls-service-profile><entry name="sp-t"><certificate>tpl-leaf</certificate></entry></ssl-tls-service-profile></shared>'
    . '<devices><entry name="localhost.localdomain"><vsys><entry name="vsys1"><global-protect><global-protect-gateway><entry name="gw1"><ssl-tls-service-profile>sp-t</ssl-tls-service-profile></entry></global-protect-gateway></global-protect></entry></vsys></entry></devices>'
    . '</config></entry></template></entry></devices></config>';
CertificateChain::reset();
$doc2 = new DOMDocument();
$doc2->loadXML( $pano );
$t = CertificateChain::of( ( new DOMXPath( $doc2 ) )->query( "//template/entry/config/shared/certificate/entry[@name='tpl-leaf']" )->item( 0 ) );
eq( array( array_column( $t['chain'], 'name' ), $t['chrome'], $t['used_by'] ), array( array( 'tpl-leaf', 'tpl-root' ), 'no', array( "SSL/TLS service profile 'sp-t' (used by: GlobalProtect gateway 'gw1')" ) ),
    'Panorama template: the chain and the use inside the template' );

// ---- the command line: the filters and display
$run = function( string $filter ) use ( $repo, $tmp ) {
    $out = array();
    exec( 'php ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=certificate in=' . escapeshellarg( $tmp . '/fw.xml' ) . ' location=any actions=display '
        . escapeshellarg( 'filter=' . $filter ) . ' 2>&1', $out, $code );
    $names = array();
    foreach( $out as $l )
        if( preg_match( "/^\s+\* Certificate '([^']+)'/", $l, $m ) )
            $names[] = $m[1];
    sort( $names );
    return array( $code, $names, implode( "\n", $out ) );
};
list( $code, $names, $text ) = $run( '(chain-ca-curve is.p256)' );
eq( array( $code, $names ), array( 0, array( 'fwd-trust', 'gp-portal', 'int-rsa', 'root-p256' ) ), 'filter (chain-ca-curve is.p256): the certificates Chrome distrusts from ' . CertificateChain::CHROME_P256_DISTRUST );
eq( array( strpos( $text, 'Chrome P-256 CA distrust (2027-03-15): AFFECTED - P-256 CA key: root-p256' ) !== FALSE, strpos( $text, "Used by: SSL/TLS service profile 'sp-gp' (used by: GlobalProtect portal 'gp1')" ) !== FALSE,
        strpos( $text, 'Chain: gp-portal (RSA 2048) <- int-rsa (RSA 2048, CA) <- root-p256 (EC P-256, CA)' ) !== FALSE ),
    array( TRUE, TRUE, TRUE ), 'display: the chain, the result for Chrome, the use' );
eq( $run( '(publickey-curve is.p256)' )[1], array( 'fwd-trust', 'root-p256', 'web-ec' ), 'filter (publickey-curve is.p256): every P-256 key' );
list( $code, $names, $text ) = $run( '(chain-ca-curve is.p256) or (chain is.incomplete)' );
eq( array( $code, in_array( 'broken', $names, TRUE ), strpos( $text, 'Died on user notice or warning' ) ), array( 0, FALSE, FALSE ),
    'a certificate openssl can not read: skipped - no stop on the warning of openssl' );
eq( $run( '(publickey-curve eq secp384r1)' )[1], array( 'mgmt', 'root-p384' ), 'filter (publickey-curve eq secp384r1)' );
eq( $run( '(ca is.set) and (publickey-curve is.p256)' )[1], array( 'fwd-trust', 'root-p256' ), 'filter (ca is.set) and (publickey-curve is.p256): the P-256 CAs' );
eq( $run( '(chain is.incomplete)' )[1], array( 'ext-leaf', 'pub-leaf' ), 'filter (chain is.incomplete)' );
eq( $run( '(used-by has.text GlobalProtect)' )[1], array( 'gp-portal' ), 'filter (used-by has.text GlobalProtect)' );
eq( $run( '(chain-ca-curve is.p256) and (used-by is.set)' )[1], array( 'fwd-trust', 'gp-portal' ), 'filter: affected and used - what to replace first' );

// ---- the CA certificates of the browsers (type=chainguard): issuers that are not in the configuration
require_once $repo . '/lib/misc-classes/ChainGuard.php';
$archive = $tmp . '/browser-cas.tgz';
file_put_contents( $archive, ChainGuardUtil::tarGz( array(
    'root/' . ChainGuardUtil::fingerprint( $certs['ext-ca'][1] ) . '.pem' => $certs['ext-ca'][1],
    'root/' . ChainGuardUtil::fingerprint( $certs['pub-p256'][1] ) . '.pem' => $certs['pub-p256'][1] ) ) );
CertificateChain::reset();
CertificateChain::useArchiveCerts( ChainGuardCertArchive::fromFile( $archive )->all() );
$pl = $an( 'pub-leaf' );
$el = $an( 'ext-leaf' );
eq( array( $pl['chrome'], $pl['complete'], $pl['p256_ca'], CertificateChain::chainText( $pl ), $el['chrome'], CertificateChain::archiveCount() ),
    array( 'affected', TRUE, array( "browser CA 'pub-p256.example.com'" ), "pub-leaf (RSA 2048) <- browser CA 'pub-p256.example.com' (EC P-256, CA, browser store)", 'no', 2 ),
    'browser CAs: the public issuer found - its P-256 key: affected; an RSA browser root: not affected' );
CertificateChain::reset();
$runA = function( string $filter, string $extra ) use ( $repo, $tmp ) {
    $out = array();
    exec( 'php ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=certificate in=' . escapeshellarg( $tmp . '/fw.xml' ) . ' location=any actions=display '
        . escapeshellarg( 'filter=' . $filter ) . ' ' . $extra . ' 2>&1', $out, $code );
    $names = array();
    foreach( $out as $l )
        if( preg_match( "/^\s+\* Certificate '([^']+)'/", $l, $m ) )
            $names[] = $m[1];
    sort( $names );
    return array( $code, $names, implode( "\n", $out ) );
};
list( $code, $names, $text ) = $runA( '(chain-ca-curve is.p256)', 'ca-archive=' . escapeshellarg( $archive ) );
eq( array( $code, $names, strpos( $text, "AFFECTED - P-256 CA key: browser CA 'pub-p256.example.com'" ) !== FALSE ),
    array( 0, array( 'fwd-trust', 'gp-portal', 'int-rsa', 'pub-leaf', 'root-p256' ), TRUE ), 'ca-archive=<file.tgz>: the server certificate of a public P-256 CA found too' );
eq( $runA( '(chain is.incomplete)', 'ca-archive=' . escapeshellarg( $archive ) )[1], array(), 'ca-archive=: every chain complete' );
list( $code, , $text ) = $runA( '(chain is.incomplete)', 'ca-archive=' . escapeshellarg( $tmp . '/none.tgz' ) );
eq( array( $code !== 0, strpos( $text, 'archive not readable' ) !== FALSE ), array( TRUE, TRUE ), 'ca-archive= of a file that is not there: an error' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $m )
    print " - " . $m . "\n";
exit( count( $failed ) ? 1 : 0 );
