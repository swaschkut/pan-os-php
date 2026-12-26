<?php
/**
 * ISC License
 *
 * Copyright (c) 2024, Sven Waschkut - pan-os-php@waschkut.net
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
 * Faults found by the static survey of 2026-12-25 (calls to methods / functions / variables that do not exist): each
 * function is called once on a synthetic firewall - before, it ended in a PHP "Error" (Call to undefined method …) or
 * took a branch it never could.
 *
 *   php tests/test_survey_static_faults.php
 */
$repo = dirname( __DIR__ );
set_include_path( $repo . PATH_SEPARATOR . get_include_path() );
require_once $repo . '/lib/pan_php_framework.php';
// an error of pan-os-php (derr) is an exception here, so that a check can read its message
PH::enableExceptionSupport();
$checks = 0;
$failed = 0;
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok   " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
    {
        $failed++;
        echo "      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got ) . "\n";
    }
}
/** the result of $f, or "<class of the error>: <message>" */
$call = function( callable $f ) {
    try { return $f(); }
    catch( Throwable $e ) { return get_class( $e ) . ': ' . $e->getMessage(); }
};
$xml = '<config version="11.1.0"><shared><certificate><entry name="c1"><common-name>x</common-name></entry></certificate></shared><devices><entry name="localhost.localdomain">'
    . '<network><virtual-router><entry name="vr1"/></virtual-router><ike><crypto-profiles><ipsec-crypto-profiles><entry name="ip1"><esp><encryption><member>aes-256-cbc</member></encryption>'
    . '<authentication><member>sha256</member></authentication></esp><dh-group>group14</dh-group></entry></ipsec-crypto-profiles></crypto-profiles></ike></network>'
    . '<vsys><entry name="vsys1"><zone><entry name="trust"><network><layer3/></network></entry></zone><address><entry name="h1"><ip-netmask>10.0.0.1/32</ip-netmask></entry></address>'
    . '<rulebase><security><rules><entry name="r1"><from><member>trust</member></from><to><member>any</member></to><source><member>h1</member></source><destination><member>any</member></destination>'
    . '<source-user><member>any</member></source-user><category><member>any</member></category><application><member>ssl</member></application><service><member>any</member></service><action>allow</action></entry></rules></security></rulebase>'
    . '</entry></vsys></entry></devices></config>';
$doc = new DOMDocument();
$doc->loadXML( $xml );
$pan = new PANConf();
ob_start();
$pan->load_from_domxml( $doc );
ob_end_clean();
$v = $pan->findVirtualSystem( 'vsys1' );
$rule = $v->securityRules->find( 'r1' );

// ObjStore::has() - behind hasZoneNamed(), hasCertificateNamed(), hasCertificateProfileNamed(), hasGPGatewayNamed(), …
eq( array( $call( function() use ( $v ) { return $v->zoneStore->hasZoneNamed( 'trust' ); } ), $call( function() use ( $v ) { return $v->zoneStore->hasZoneNamed( 'TRUST' ); } ),
    $call( function() use ( $v ) { return $v->zoneStore->hasZoneNamed( 'TRUST', FALSE ); } ), $call( function() use ( $v ) { return $v->zoneStore->hasZoneNamed( 'nozone' ); } ),
    $call( function() use ( $v ) { return $v->zoneStore->hasZoneNamed( $v->zoneStore->find( 'trust' ) ); } ) ), array( TRUE, FALSE, TRUE, FALSE, TRUE ),
    'ZoneStore::hasZoneNamed(): a name, case, a name that is not there, a zone object' );
eq( array( $call( function() use ( $pan ) { return $pan->certificateStore->hasCertificateNamed( 'c1' ); } ), $call( function() use ( $pan ) { return $pan->certificateStore->hasCertificateNamed( 'c2' ); } ) ),
    array( TRUE, FALSE ), 'CertificateStore::hasCertificateNamed()' );
$missing = array();
foreach( array( 'ZoneStore', 'CertificateStore', 'CertificateProfileStore', 'GPGatewayStore', 'GPPortalStore', 'SSL_TLSServiceProfileStore' ) as $class )
    if( !method_exists( $class, 'has' ) )
        $missing[] = $class;
eq( $missing, array(), 'every store with a has…Named() method has has()' );

// AppRuleContainer::find()
eq( array( $call( function() use ( $rule ) { $a = $rule->apps->find( 'ssl' ); return is_object( $a ) ? $a->name() : $a; } ), $call( function() use ( $rule ) { return $rule->apps->find( 'no-such-app' ); } ) ),
    array( 'ssl', null ), 'AppRuleContainer::find(): the application of the rule, null for another name' );

// a static route added to a router without XML
eq( $call( function() use ( $pan ) {
    $vr = new VirtualRouter( 'vr-new', $pan->network->virtualRouterStore );
    $route = new StaticRoute( 'r', $vr );
    $entry = $pan->xmldoc->createElement( 'entry' );
    $entry->setAttribute( 'name', 'r' );
    $route->xmlroot = $entry;
    $ok = $vr->addstaticRoute( $route );
    return array( $ok, $vr->xmlroot instanceof DOMElement ? $vr->xmlroot->getAttribute( 'name' ) : null, $vr->xmlroot->getElementsByTagName( 'static-route' )->length );
} ), array( TRUE, 'vr-new', 1 ), 'VirtualRouter::addstaticRoute() on a router without XML: the router gets its XML, the route is in it' );
eq( array( method_exists( 'VirtualRouter', 'createXmlRoot' ), method_exists( 'LogicalRouter', 'createXmlRoot' ) ), array( TRUE, TRUE ), 'VirtualRouter and LogicalRouter have createXmlRoot()' );

// IPSecCryptoProfil::removeProfile(): the store removes the profile
eq( $call( function() use ( $pan ) {
    $store = $pan->network->ipsecCryptoProfileStore;
    $p = current( $store->getAll() );
    $before = count( $store->getAll() );
    return array( is_object( $p ) ? $p->name() : null, $p->removeProfile( $p ), $before - count( $store->getAll() ) );
} ), array( 'ip1', TRUE, 1 ), 'IPSecCryptoProfil::removeProfile(): removed by its store' );

// InterfaceType::addIPv4Address() on an object that has no addresses: an error of pan-os-php, no PHP "Error"
$msg = $call( function() use ( $pan ) { $z = new ZoneProtectionProfile( 'zpp', $pan->network->zoneProtectionProfileStore ); return $z->addIPv4Address( '10.0.0.1/24' ); } );
eq( array( is_string( $msg ) && strpos( $msg, 'has no IP addresses to add or remove' ) !== FALSE, is_string( $msg ) && strpos( $msg, 'Call to undefined method' ) !== FALSE ), array( TRUE, FALSE ),
    'addIPv4Address() on a zone protection profile: "has no IP addresses" (before: Call to undefined method)' );

// a wrong attribute name on a store (it has no name())
$msg = $call( function() use ( $v ) { return $v->serviceStore->set_node_attribute( 'x', 'y' ); } );
eq( array( is_string( $msg ) && strpos( $msg, 'can not be set' ) !== FALSE, is_string( $msg ) && strpos( $msg, 'Call to undefined method' ) !== FALSE ), array( TRUE, FALSE ),
    'set_node_attribute() with a wrong attribute on a store: the message of pan-os-php' );

// a decryption rule from the template
eq( $call( function() { $d = new DOMDocument(); $e = DH::importXmlStringOrDie( $d, DecryptionRule::$templatexml ); return array( $e->nodeName, $e->getElementsByTagName( 'action' )->length ); } ),
    array( 'entry', 1 ), 'DecryptionRule has the template its constructor names' );

// a shared gateway can not be created: said so
$msg = $call( function() use ( $pan ) { $s = new SharedGatewayStore( 'sg', $pan ); return $s->newSharedGateway( 'x' ); } );
eq( array( is_string( $msg ) && strpos( $msg, 'can not be created' ) !== FALSE, is_string( $msg ) && strpos( $msg, 'not found' ) !== FALSE ), array( TRUE, FALSE ),
    'SharedGatewayStore::newSharedGateway(): "can not be created" (before: Class "SharedGateway" not found)' );

// variables that did not exist: the parent store of an address / service store goes the way of every other store
$stores = (string)file_get_contents( $repo . '/lib/object-classes/AddressStore.php' ) . (string)file_get_contents( $repo . '/lib/object-classes/ServiceStore.php' );
eq( array( preg_match( '/isset\(\$owner->parent/', $stores ), preg_match( '/\$current->owner->parentContainer/', (string)file_get_contents( $repo . '/utils/lib/RULEMERGER.php' ) ),
    preg_match( '/\$vsys = \$util->pan->network->findVsysInterfaceOwner/', (string)file_get_contents( $repo . '/utils/lib/GARPSEND.php' ) ) ), array( 0, 0, 1 ),
    'no use of $owner (AddressStore, ServiceStore) and $current (RULEMERGER); GARPSEND looks its vsys up' );
$v2 = $call( function() use ( $v, $pan ) { return array( $v->addressStore->parentCentralStore === $pan->addressStore, $v->serviceStore->parentCentralStore === $pan->serviceStore ); } );
eq( $v2, array( TRUE, TRUE ), 'the parent store of the address / service store of a vsys is the shared one, as before' );
eq( preg_match( '/RAW HTTP POST Content: \{\$properParams\}/', (string)file_get_contents( $repo . '/lib/misc-classes/PanAPIConnector.php' ) ), 0, 'the API debug line does not print a variable that does not exist' );

// ---- second part: the calls of the survey that can be reached (group B)
// storeName() of a store that had none: resultingObjectSet() asks every store for it
eq( array( $call( function() use ( $v ) { return $v->securityProfileGroupStore->storeName(); } ), $call( function() use ( $v ) { return $v->zoneStore->storeName(); } ),
    $call( function() use ( $v ) { return $v->tagStore->storeName(); } ), $call( function() use ( $v ) { return is_array( $v->securityProfileGroupStore->resultingObjectSet() ); } ) ),
    array( 'securityProfileGroupStore', 'zoneStore', 'tagStore', TRUE ), 'ObjStore::storeName(): the property of the owner that holds the store; resultingObjectSet() of a store without a method of its own' );
$noName = array();
foreach( get_declared_classes() as $class )
    if( ( $class === 'ObjStore' || is_subclass_of( $class, 'ObjStore' ) ) && !method_exists( $class, 'storeName' ) )
        $noName[] = $class;
eq( $noName, array(), 'every store class has storeName()' );
eq( array( method_exists( 'SaasSecurityProfile', 'getXPath' ), method_exists( 'PredefinedSecurityProfileURL', 'getXPath' ) ), array( TRUE, TRUE ),
    'SaasSecurityProfile and PredefinedSecurityProfileURL have getXPath() (API_setName() / API_setDescription() call it)' );
// a placeholder security profile: rewriteXML() does nothing
eq( $call( function() use ( $v ) { $p = $v->securityProfileGroupStore->owner->AntiVirusProfileStore->createTmp( 'tmp-profile' ); $p->rewriteXML(); return get_class( $p ) . ':' . ( $p->isTmp() ? 'tmp' : 'real' ); } ),
    'SecurityProfile:tmp', 'SecurityProfile::rewriteXML() on a placeholder (before: Call to undefined method SecurityProfile::isTmpAddr())' );
$msg = $call( function() use ( $v ) { return $v->securityRules->getRulePosition( 'no-such-rule' ); } );
eq( array( is_string( $msg ) && strpos( $msg, "cannot find a rule named 'no-such-rule'" ) !== FALSE, $call( function() use ( $v ) { return $v->securityRules->getRulePosition( 'r1' ); } ) ), array( TRUE, 0 ),
    'RuleStore::getRulePosition() of a name that is no rule: the message names it (before: a call on null)' );
eq( is_file( $repo . '/utils/lib/DIFFnew.php' ), FALSE, 'utils/lib/DIFFnew.php (used by no type) is removed' );

// ---- third part: properties that were made at run time ("Creation of dynamic property": deprecated since PHP 8.2)
$notDeclared = array();
foreach( array( 'DefaultSecurityRule' => array( 'dsri' ), 'SDWanRule' => array( '_app' ), 'NetworkPacketBrokerRule' => array( '_app' ), 'TunnelInspectionRule' => array( '_app' ),
    'DHCPStore' => array( 'fastMemToIndex', 'fastNameToIndex' ), 'SharedGatewayStore' => array( 'fastMemToIndex', 'fastNameToIndex' ), 'DNSSecurityProfile' => array( 'threatException' ) ) as $class => $properties )
    foreach( $properties as $property )
        if( !property_exists( $class, $property ) )
            $notDeclared[] = $class . '::$' . $property;
eq( $notDeclared, array(), 'the properties these classes write are declared' );
// every message of PHP while the default security rules of a firewall are loaded and displayed, a DHCP entry is added
$messages = array();
$before = set_error_handler( function( $no, $text ) use ( &$messages ) { $messages[] = $text; return TRUE; } );
$res = $call( function() use ( $pan, $v ) {
    ob_start();
    foreach( $v->defaultSecurityRules->rules() as $r )
        $r->display();
    ob_end_clean();
    return count( $v->defaultSecurityRules->rules() );
} );
while( ob_get_level() > 0 )
    ob_end_clean();
set_error_handler( $before );
eq( array( is_int( $res ), $messages ), array( TRUE, array() ), 'the default security rules are displayed without a PHP message' );
eq( array( method_exists( 'LogProfile', 'url' ), method_exists( 'LogProfile', 'recurring' ), method_exists( 'NatRule', 'reLinkObjects' ) ), array( FALSE, FALSE, FALSE ),
    'removed: LogProfile::url() / recurring() (copies of the EDL class, the properties do not exist) and NatRule::reLinkObjects() ("to be written", no caller)' );

// ---- fourth part: VirtualWire::findConcernedVsys() and the summary mode of the size block
$xml4 = '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><network><interface><ethernet>'
    . '<entry name="ethernet1/1"><virtual-wire/></entry><entry name="ethernet1/2"><virtual-wire/></entry></ethernet></interface>'
    . '<virtual-wire><entry name="vw1"><interface1>ethernet1/1</interface1><interface2>ethernet1/2</interface2></entry><entry name="vw-empty"/></virtual-wire></network>'
    . '<vsys><entry name="vsys1"><import><network><interface><member>ethernet1/1</member><member>ethernet1/2</member></interface></network></import>'
    . '<address><entry name="h1"><ip-netmask>10.0.0.1/32</ip-netmask></entry></address>'
    . '<rulebase><security><rules><entry name="r1"><from><member>any</member></from><to><member>any</member></to><source><member>h1</member></source><destination><member>any</member></destination>'
    . '<source-user><member>any</member></source-user><category><member>any</member></category><application><member>any</member></application><service><member>any</member></service>'
    . '<action>allow</action><description>' . str_repeat( 'x', 1500 ) . '</description></entry></rules></security></rulebase></entry></vsys></entry></devices></config>';
$doc4 = new DOMDocument();
$doc4->loadXML( $xml4 );
$pan4 = new PANConf();
ob_start();
$pan4->load_from_domxml( $doc4 );
ob_end_clean();
eq( $call( function() use ( $pan4 ) { $list = $pan4->network->virtualWireStore->findVirtualWire( 'vw1' )->findConcernedVsys(); return array_keys( $list ); } ), array( 'vsys1' ),
    'VirtualWire::findConcernedVsys(): the vsys of its two interfaces (before: a read of attachedInterfaces, which does not exist)' );
eq( $call( function() use ( $pan4 ) { $list = $pan4->network->virtualWireStore->findVirtualWire( 'vw-empty' )->findConcernedVsys(); return $list; } ), array(),
    'VirtualWire::findConcernedVsys() of a virtual wire without interfaces: no vsys' );
$file4 = tempnam( sys_get_temp_dir(), 'survey' ) . '.xml';
file_put_contents( $file4, $xml4 );
$out4 = (string)shell_exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=stats in=' . escapeshellarg( $file4 ) . ' actions=display-size 2>&1' );
unlink( $file4 );
// the block of the whole firewall ( PANConf ) comes first, then the one of vsys1
$blocks = preg_split( '/Statistics for /', $out4 );
$firewall = '';
foreach( $blocks as $block )
    if( strpos( $block, "PANConf ''" ) === 0 )
        $firewall = $block;
eq( array( strpos( $firewall, 'kb security rules' ) !== FALSE, (bool)preg_match( '/Fatal|Warning|Deprecated|Notice/', $out4 ) ), array( TRUE, FALSE ),
    'type=stats actions=display-size: the block of the firewall shows the size of the rules of all vsys (the summary mode could never be on)' );

// ---- fifth part: one rule of every rule type ( found by the action / filter tests with ruletype=any )
$types5 = (string)( new ReflectionMethod( 'RuleStore', 'addRule' ) )->getParameters()[0]->getType();
eq( array( strpos( $types5, 'TunnelInspectionRule' ) !== FALSE, strpos( $types5, 'NetworkPacketBrokerRule' ) !== FALSE, strpos( $types5, 'SDWanRule' ) !== FALSE ), array( TRUE, TRUE, TRUE ),
    'RuleStore::addRule() takes a tunnel inspection, network packet broker and SD-WAN rule (invertPreAndPost ended in a TypeError)' );
$store5 = ( new ReflectionClass( 'AuthenticationRule' ) )->newInstanceWithoutConstructor()->storeVariableName();
eq( array( $store5, property_exists( 'VirtualSystem', $store5 ), property_exists( 'DeviceGroup', $store5 ) ), array( 'authenticationRules', TRUE, TRUE ),
    'AuthenticationRule::storeVariableName() names the property of the vsys / device group (copy and move read a property that does not exist)' );
$orphan5 = ( new DOMDocument() )->createElement( 'entry' );
$orphan5->setAttribute( 'name', 'r1' );
eq( $call( function() use ( $orphan5 ) { return DH::elementToPanXPathForMessage( $orphan5 ); } ), "(not part of the configuration yet) /entry[@name='r1']",
    'the path of an element that is not part of a document, for a message (a warning while a rule is cloned ended the run: "unsupported node that has no parent")' );
eq( $call( function() use ( $doc4 ) { return DH::elementToPanXPathForMessage( $doc4->getElementsByTagName( 'virtual-wire' )->item( 2 ) ); } ),
    "/config/devices/entry[@name='localhost.localdomain']/network/virtual-wire", 'the path of an element of a document, for a message: as before' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
