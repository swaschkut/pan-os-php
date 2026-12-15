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
 * IP → zone mapping of a virtual router (VirtualRouter::getIPtoZoneRouteMapping, used by zone-calculation):
 *   - the address of a sub-interface counts (before: only main interfaces)
 *   - an address added with addIPv4Address() counts at once (before: only after save and load)
 *   - zoneCalculation('to', 'append') of a NAT rule with destination any leaves the rule as it is (before: disabled)
 * Synthetic configuration, documentation IP ranges.
 *
 *   php tests/test_route_zone_mapping_interfaces.php
 */
require_once dirname( __DIR__ ) . '/lib/pan_php_framework.php';

$checks = 0; $failed = array();
$eq = function( $actual, $expected, $msg ) use ( &$checks, &$failed ) {
    $checks++;
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
};

$xml = <<<'XML'
<config version="11.1.0" urldb="paloaltonetworks"><shared/><devices><entry name="localhost.localdomain">
<network><interface><ethernet>
 <entry name="ethernet1/1"><layer3><ip><entry name="198.51.100.2/24"/></ip></layer3></entry>
 <entry name="ethernet1/2"><layer3><ip><entry name="10.1.0.1/24"/></ip><units>
  <entry name="ethernet1/2.20"><tag>20</tag><ip><entry name="172.16.1.1/24"/></ip></entry></units></layer3></entry>
 <entry name="ethernet1/3"><layer3/></entry>
</ethernet></interface>
<virtual-router><entry name="default"><interface><member>ethernet1/1</member><member>ethernet1/2</member><member>ethernet1/2.20</member><member>ethernet1/3</member></interface>
 <routing-table><ip><static-route><entry name="default"><destination>0.0.0.0/0</destination><nexthop><ip-address>198.51.100.1</ip-address></nexthop><interface>ethernet1/1</interface></entry></static-route></ip></routing-table>
</entry></virtual-router></network>
<vsys><entry name="vsys1"><import><network><interface><member>ethernet1/1</member><member>ethernet1/2</member><member>ethernet1/2.20</member><member>ethernet1/3</member></interface></network></import>
<zone>
 <entry name="outside"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
 <entry name="inside"><network><layer3><member>ethernet1/2</member></layer3></network></entry>
 <entry name="dmz"><network><layer3><member>ethernet1/2.20</member></layer3></network></entry>
 <entry name="lab"><network><layer3><member>ethernet1/3</member></layer3></network></entry>
</zone>
<address><entry name="net-inside"><ip-netmask>10.1.0.0/24</ip-netmask></entry></address>
<rulebase><nat><rules><entry name="hide-out"><from><member>inside</member></from><to><member>any</member></to>
 <source><member>net-inside</member></source><destination><member>any</member></destination><service>any</service>
 <source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/1</interface></interface-address></dynamic-ip-and-port></source-translation>
</entry></rules></nat></rulebase>
</entry></vsys></entry></devices></config>
XML;

$doc = new DOMDocument();
$doc->loadXML( $xml );
ob_start();
$pan = new PANConf();
$pan->load_from_domxml( $doc );
$vsys = $pan->findVirtualSystem( 'vsys1' );
$vr = $pan->network->virtualRouterStore->findVirtualRouter( 'default' );
ob_end_clean();

$zoneOf = function() use ( $vr, $vsys ) {
    ob_start();
    $map = $vr->getIPtoZoneRouteMapping( $vsys );
    ob_end_clean();
    $out = array();
    foreach( $map['ipv4'] as $e )
        $out[$e['network']] = $e['zone'];
    ksort( $out );
    return $out;
};

$eq( $zoneOf(), array( '0.0.0.0/0' => 'outside', '10.1.0.1/24' => 'inside', '172.16.1.1/24' => 'dmz', '198.51.100.2/24' => 'outside' ),
    'the network of a sub-interface is in the mapping (zone dmz)' );

$if = $pan->network->findInterface( 'ethernet1/3' );
ob_start();
$if->addIPv4Address( '192.0.2.1/24' );
ob_end_clean();
$m = $zoneOf();
$eq( $m['192.0.2.1/24'] ?? null, 'lab', 'an address added with addIPv4Address() is in the mapping at once' );
ob_start();
$if->removeIPv4Address( '192.0.2.1/24' );
ob_end_clean();
$eq( isset( $zoneOf()['192.0.2.1/24'] ), FALSE, 'a removed address is no longer in the mapping' );

$rule = $vsys->natRules->find( 'hide-out' );
ob_start();
$rule->zoneCalculation( 'to', 'append', 'default' );
$out = ob_get_clean();
$eq( array( $rule->isDisabled(), $rule->to->isAny(), strpos( $out, 'needs its destination zone set by hand' ) !== FALSE ), array( FALSE, TRUE, TRUE ),
    'zone calculation append, NAT rule with destination any: not disabled, a note instead' );

foreach( $failed as $f )
    print "FAILED: " . $f . "\n";
print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
exit( count( $failed ) ? 1 : 0 );
