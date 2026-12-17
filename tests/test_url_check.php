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
 * type=url-check (utils/README_url-check.md), synthetic data only:
 *  - the entries of URL lists (the examples of the PAN-OS documentation: trailing slash, *, ^)
 *  - the answer of test url (CLI / XML API) and of the Threat Vault website
 *  - firewall, Panorama and SCM export: custom URL categories (URL List, Category Match, parents) and the action of
 *    each URL filtering profile (the most strict one), the HTML table
 *   php tests/test_url_check.php
 */
$repo = dirname( __DIR__ );
set_include_path( $repo . PATH_SEPARATOR . get_include_path() );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/lib/misc-classes/UrlCheck.php';
require_once $repo . '/lib/misc-classes/PanwData.php';
require_once $repo . '/lib/misc-classes/panw-data/PanwDataThreatVaultWeb.php';
$checks = 0;
$failed = array();
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok  " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
        $failed[] = " - " . $what . "\n      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got );
}

// entries of URL lists: entry => array( matching URLs, not matching URLs )
$m = function( $entry, array $urls, bool $implicit = FALSE ) {
    $out = array();
    foreach( $urls as $u )
        $out[$u] = UrlCheck::matchingEntry( UrlCheck::normalizeUrl( $u ), array( $entry ), $implicit ) !== null;
    return $out;
};
eq( array(
        $m( 'paloaltonetworks.com', array( 'paloaltonetworks.com', 'paloaltonetworks.com/network-security/x', 'paloaltonetworks.com.au', 'www.paloaltonetworks.com' ) ),
        $m( '*.example.com', array( 'www.example.com', 'support.tools.example.com', 'example.com' ) ),
        $m( 'mail.example.*', array( 'mail.example.com', 'mail.example.co.uk', 'mail.example.com/#inbox', 'mail.example' ) ),
        $m( 'example.com/*', array( 'example.com/photos', 'example.com/blog/latest', 'example.com' ) ),
        $m( '^.google.com', array( 'www.google.com', 'www.maps.google.com', 'google.com' ) ),
        $m( '^.^.google.com', array( 'www.maps.google.com', 'www.google.com' ) ),
        $m( 'google.^.com', array( 'google.example.com', 'google.a.b.com' ) ),
        $m( 'Example.com/', array( 'https://EXAMPLE.com/', 'example.com:8443/a', 'example.com.au' ) ),
        $m( 'example.com', array( 'example.com.au' ), TRUE ),
        UrlCheck::entryRegex( 'li^.example.com' ),
    ),
    array(
        array( 'paloaltonetworks.com' => TRUE, 'paloaltonetworks.com/network-security/x' => TRUE, 'paloaltonetworks.com.au' => FALSE, 'www.paloaltonetworks.com' => FALSE ),
        array( 'www.example.com' => TRUE, 'support.tools.example.com' => TRUE, 'example.com' => FALSE ),
        array( 'mail.example.com' => TRUE, 'mail.example.co.uk' => TRUE, 'mail.example.com/#inbox' => TRUE, 'mail.example' => FALSE ),
        array( 'example.com/photos' => TRUE, 'example.com/blog/latest' => TRUE, 'example.com' => FALSE ),
        array( 'www.google.com' => TRUE, 'www.maps.google.com' => FALSE, 'google.com' => FALSE ),
        array( 'www.maps.google.com' => TRUE, 'www.google.com' => FALSE ),
        array( 'google.example.com' => TRUE, 'google.a.b.com' => FALSE ),
        array( 'https://EXAMPLE.com/' => TRUE, 'example.com:8443/a' => TRUE, 'example.com.au' => FALSE ),
        array( 'example.com.au' => TRUE ),
        null,
    ), 'URL list entries: trailing slash appended, * one or more tokens, ^ one token, case, scheme / port, implicit asterisk, wildcard inside a token not valid' );

$inv = array();
eq( array(
        UrlCheck::parseTestUrl( "www.example.com search-engines,low-risk (Base db) expires in 2000 seconds\nwww.example.com search-engines,low-risk (Cloud db)\n" ),
        UrlCheck::parseTestUrl( "facebook.com social-networking (Base db) expires in 0 seconds\nfacebook.com cloud-unavailable (Cloud db)" ),
        UrlCheck::parseTestUrl( "nasa.gov not-resolved (Base db) expires in 0 seconds\nnasa.gov government (Cloud db)" ),
        UrlCheck::parseTestUrl( "Server error : invalid url" ),
        UrlCheck::categoriesOfThreatVaultRows( PanwDataThreatVaultWeb::answerRows( array( 'url_filtering' => array( array( 'url' => 'www.example.com', 'category' => array( 'search-engines', 'low-risk' ) ) ) ), 'x' ) ),
        UrlCheck::readList( array( '# c', 'https://www.Example.com/', 'www.example.com', 'a b', 'x.example|y' ), $inv ), $inv,
    ),
    array(
        array( 'categories' => array( 'search-engines', 'low-risk' ), 'source' => 'Cloud db' ),
        array( 'categories' => array( 'social-networking' ), 'source' => 'Base db' ),
        array( 'categories' => array( 'government' ), 'source' => 'Cloud db' ),
        array( 'categories' => array(), 'source' => '' ),
        array( 'search-engines', 'low-risk' ),
        array( 'www.example.com' ), array( 'a b', 'x.example|y' ),
    ), 'test url answer (cloud first, not cloud-unavailable / not-resolved), Threat Vault rows (category as a list), the URL list' );

$dir = sys_get_temp_dir() . '/urlcheck-' . getmypid();
@mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$sh = "<entry name=\"Shared-Allow\"><list><member>*.example.org/</member></list><type>URL List</type></entry>";
file_put_contents( $dir . '/fw.xml', '<config version="10.2.0"><mgt-config/><shared><profiles><custom-url-category>' . $sh . '</custom-url-category></profiles></shared>'
    . '<devices><entry name="localhost.localdomain"><vsys><entry name="vsys1"><profiles><custom-url-category>'
    . '<entry name="Allow-List"><list><member>www.example.com</member><member>^.example.net/</member><member>example.com/docs/*</member></list><type>URL List</type></entry>'
    . '<entry name="Block-List"><list><member>bad.example.com/</member></list><type>URL List</type></entry>'
    . '<entry name="News-HighRisk"><list><member>news</member><member>high-risk</member></list><type>Category Match</type></entry></custom-url-category>'
    . '<url-filtering><entry name="UF-Strict"><block><member>gambling</member><member>Block-List</member><member>News-HighRisk</member></block>'
    . '<alert><member>news</member><member>search-engines</member></alert><allow><member>Allow-List</member></allow></entry>'
    . '<entry name="UF-Lax"><alert><member>gambling</member></alert><allow><member>Shared-Allow</member></allow></entry></url-filtering>'
    . '</profiles></entry></vsys></entry></devices></config>' );
file_put_contents( $dir . '/pano.xml', '<config version="10.2.0"><mgt-config/><shared><profiles><custom-url-category>' . $sh . '</custom-url-category>'
    . '<url-filtering><entry name="UF-Shared"><block><member>gambling</member></block></entry></url-filtering></profiles></shared>'
    . '<devices><entry name="localhost.localdomain"><device-group>'
    . '<entry name="DG-Parent"><profiles><custom-url-category><entry name="P-Block"><list><member>bad.example.com/</member></list><type>URL List</type></entry></custom-url-category></profiles></entry>'
    . '<entry name="DG-Child"><profiles><url-filtering><entry name="UF-DG"><block><member>P-Block</member></block><allow><member>Shared-Allow</member></allow><alert><member>news</member></alert></entry></url-filtering></profiles></entry>'
    . '</device-group></entry></devices><readonly><devices><entry name="localhost.localdomain"><device-group><entry name="DG-Parent"><id>11</id></entry>'
    . '<entry name="DG-Child"><parent-dg>DG-Parent</parent-dg><id>12</id></entry></device-group></entry></devices></readonly></config>' );
file_put_contents( $dir . '/urls.txt', "# synthetic\nhttps://www.example.com/\nbad.example.com\nwww.example.com.au\nnews.example.net\nwww.cnn.com\ncasino.example\ndocs.example.org/x\nnot a url\n" );
file_put_contents( $dir . '/cats.csv', "www.example.com,computer-and-internet-info|low-risk\nbad.example.com,computer-and-internet-info\nwww.example.com.au,shopping\n"
    . "news.example.net,news\nwww.cnn.com,news|high-risk\ncasino.example,gambling|medium-risk\ndocs.example.org/x,news\n" );
// SCM export: a category of the parent folder, categories and profiles of Mobile Users
$exp = $dir . '/exp/1234567890/20261215-030000';
foreach( array( 'All', 'Prisma_Access', 'Mobile_Users' ) as $f )
    @mkdir( $exp . '/config/folders/' . $f, 0700, TRUE );
$j = function( $p, $d ) { file_put_contents( $p, json_encode( $d ) ); };
$j( $exp . '/manifest.json', array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) );
$j( $exp . '/config/01_folders.json', array( 'data' => array( array( 'id' => 'f1', 'name' => 'All', 'parent' => '', 'type' => 'container' ),
    array( 'id' => 'f2', 'name' => 'Prisma Access', 'parent' => 'All', 'type' => 'container' ), array( 'id' => 'f3', 'name' => 'Mobile Users', 'parent' => 'Prisma Access', 'type' => 'container' ) ) ) );
$j( $exp . '/config/02_snippets.json', array( 'data' => array() ) );
$j( $exp . '/config/03_devices.json', array( 'data' => array() ) );
$j( $exp . '/config/folders/All/40_url-categories.json', array( 'container' => 'All', 'data' => array( array( 'id' => 'u1', 'name' => 'Global-Allow', 'list' => array( '*.example.org/' ), 'type' => 'URL List', 'folder' => 'All' ) ) ) );
$j( $exp . '/config/folders/Mobile_Users/40_url-categories.json', array( 'container' => 'Mobile Users', 'data' => array(
    array( 'id' => 'u2', 'name' => 'MU-Block', 'list' => array( 'bad.example.com/' ), 'type' => 'URL List', 'folder' => 'Mobile Users' ),
    array( 'id' => 'u3', 'name' => 'MU-NewsRisk', 'list' => array( 'news', 'high-risk' ), 'type' => 'Category Match', 'folder' => 'Mobile Users' ) ) ) );
$j( $exp . '/config/folders/Mobile_Users/41_url-access-profiles.json', array( 'container' => 'Mobile Users', 'data' => array(
    array( 'id' => 'p1', 'name' => 'MU-Strict', 'block' => array( 'gambling', 'MU-Block', 'MU-NewsRisk' ), 'alert' => array( 'news' ), 'allow' => array( 'Global-Allow' ), 'folder' => 'Mobile Users' ),
    array( 'id' => 'p2', 'name' => 'MU-Lax', 'alert' => array( 'gambling' ), 'folder' => 'Mobile Users' ) ) ) );

$run = function( string $args ) use ( $repo, $dir ) {
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=url-check ' . $args
        . ' file=urls.txt lookup=file lookup-file=cats.csv shadow-json 2>/dev/null', $o, $rc );
    $j = json_decode( implode( "\n", $o ), TRUE );
    $res = array();
    foreach( (array)( $j['url-check'] ?? array() ) as $r )
    {
        $acts = array();
        foreach( $r['profiles'] as $p => $a )
            $acts[$p] = $a['matched'] ? $a['action'] . ':' . implode( ',', $a['by'] ) : '-';
        $res[$r['url']] = implode( ',', array_keys( $r['custom'] ) ) . ' | ' . implode( ' ', array_map( function( $k, $v ) { return $k . '=' . $v; }, array_keys( $acts ), $acts ) );
    }
    return array( $rc, $res );
};
list( $rc, $fw ) = $run( 'in=fw.xml html=fw.html' );
$html = (string)@file_get_contents( $dir . '/fw.html' );
eq( array( $rc, $fw, strpos( $html, '<th>UF-Strict</th><th>UF-Lax</th>' ) !== FALSE, strpos( $html, 'not matched (allow)' ) !== FALSE ),
    array( 0, array(
        'www.example.com' => 'Allow-List | UF-Strict=allow:Allow-List UF-Lax=-',
        'bad.example.com' => 'Block-List | UF-Strict=block:Block-List UF-Lax=-',
        'www.example.com.au' => ' | UF-Strict=- UF-Lax=-',
        'news.example.net' => 'Allow-List | UF-Strict=alert:news UF-Lax=-',
        'www.cnn.com' => 'News-HighRisk | UF-Strict=block:News-HighRisk UF-Lax=-',
        'casino.example' => ' | UF-Strict=block:gambling UF-Lax=alert:gambling',
        'docs.example.org/x' => 'Shared-Allow | UF-Strict=alert:news UF-Lax=allow:Shared-Allow',
    ), TRUE, TRUE ), 'firewall: URL List / Category Match / shared category, the most strict action per profile, not matched, the HTML table' );

list( $rc, $pa ) = $run( 'in=pano.xml location=DG-Child profiles=UF-DG,UF-Shared html=p.html' );
eq( array( $rc, $pa['bad.example.com'] ?? null, $pa['casino.example'] ?? null, $pa['docs.example.org/x'] ?? null ),
    array( 0, 'P-Block | UF-DG=block:P-Block UF-Shared=-', ' | UF-DG=- UF-Shared=block:gambling', 'Shared-Allow | UF-DG=alert:news UF-Shared=-' ),
    'Panorama: categories of the parent device group and shared, profiles of the device group and shared' );

list( $rc, $scm ) = $run( 'in=' . escapeshellarg( 'scm-export://' . $dir . '/exp/1234567890' ) . ' ' . escapeshellarg( 'location=Mobile Users' ) . ' html=s.html' );
eq( array( $rc, $scm['bad.example.com'] ?? null, $scm['www.cnn.com'] ?? null, $scm['docs.example.org/x'] ?? null, $scm['casino.example'] ?? null ),
    array( 0, 'MU-Block | MU-Strict=block:MU-Block MU-Lax=-', 'MU-NewsRisk | MU-Strict=block:MU-NewsRisk MU-Lax=-',
        'Global-Allow | MU-Strict=alert:news MU-Lax=-', ' | MU-Strict=block:gambling MU-Lax=alert:gambling' ),
    'SCM export: URL access profiles and custom URL categories of the folder and of a parent folder' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $x )
    echo $x . "\n";
exit( count( $failed ) ? 1 : 0 );
