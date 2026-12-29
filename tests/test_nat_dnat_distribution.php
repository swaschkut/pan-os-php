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
 * NatRule::setDNAT() with type 'dynamic' (dynamic-destination-translation), synthetic configuration: the distribution
 * was kept in memory but not written into the XML (PAN-OS then uses round-robin) - now <distribution> is written,
 * read back the same, and a static DNAT has none.
 *   php tests/test_nat_dnat_distribution.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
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

$xml = '<config version="10.1.0"><mgt-config/><shared/><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">'
    . '<address><entry name="h-ext"><ip-netmask>192.0.2.10/32</ip-netmask></entry><entry name="h-a"><ip-netmask>10.1.1.1/32</ip-netmask></entry>'
    . '<entry name="h-b"><ip-netmask>10.1.1.2/32</ip-netmask></entry></address>'
    . '<address-group><entry name="g-servers"><static><member>h-a</member><member>h-b</member></static></entry></address-group>'
    . '<rulebase><nat><rules/></nat></rulebase></entry></vsys></entry></devices></config>';
$pan = new PANConf();
$pan->load_from_xmlstring( $xml );
$v = $pan->findVirtualSystem( 'vsys1' );
$grp = $v->addressStore->find( 'g-servers' );

$dyn = $v->natRules->newNatRule( 'dnat-dynamic' );
$dyn->destination->addObject( $v->addressStore->find( 'h-ext' ) );
$dyn->setDNAT( $grp, '8080', 'dynamic', 'least-sessions' );
$stat = $v->natRules->newNatRule( 'dnat-static' );
$stat->setDNAT( $v->addressStore->find( 'h-a' ) );

$text = function( $rule, $path ) {
    $l = ( new DOMXPath( $rule->xmlroot->ownerDocument ) )->query( $path, $rule->xmlroot );
    return $l->length ? $l->item( 0 )->textContent : null;
};
eq( array( $text( $dyn, 'dynamic-destination-translation/translated-address' ), $text( $dyn, 'dynamic-destination-translation/translated-port' ),
    $text( $dyn, 'dynamic-destination-translation/distribution' ) ), array( 'g-servers', '8080', 'least-sessions' ),
    'dynamic DNAT: translated address, port and distribution written' );
eq( $text( $stat, 'destination-translation/distribution' ), null, 'static DNAT: no distribution' );

$dyn->setDNAT( $grp, '8080', 'dynamic', 'source-ip-hash' );
eq( $text( $dyn, 'dynamic-destination-translation/distribution' ), 'source-ip-hash', 'dynamic DNAT changed: the new distribution' );

// read back
$pan2 = new PANConf();
$saved = $pan->xmldoc->saveXML();
$pan2->load_from_xmlstring( $saved );
$r2 = $pan2->findVirtualSystem( 'vsys1' )->natRules->find( 'dnat-dynamic' );
eq( array( $r2->dnattype, $r2->dnatdistribution, $r2->dnathost->name(), $r2->dnatports ), array( 'dynamic', 'source-ip-hash', 'g-servers', '8080' ),
    'read back: dynamic, source-ip-hash, g-servers, port 8080' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
