<?php
/**
 * ISC License
 *
 * Copyright (c) 2027, Sven Waschkut - pan-os-php@waschkut.net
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
 * Rule for the whole loading of a configuration: an object is loaded before what names it. Two parts:
 *  - the code: the load steps of every place (firewall, vsys, device group, SCM folder, snippet, deployment, firewall)
 *    come in this order - a step put at a wrong place fails here
 *  - the result: who uses what in an XML file where the order matters. Synthetic configuration.
 *
 *   php tests/test_load_order.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
PH::$shadow_scm_no_internal_api = TRUE;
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

// ---- the code: step => the steps before it ( where a place has both )
$before = array(
    'addressStore->load_addresses' => array( 'tagStore' ),
    'addressStore->load_addressgroups' => array( 'tagStore', 'addressStore->load_regions', 'addressStore->load_addresses', 'EDLStore' ),
    'serviceStore->load_services' => array( 'tagStore' ),
    'serviceStore->load_servicegroups' => array( 'serviceStore->load_services' ),
    'appStore->load_application_group' => array( 'appStore->load_application_custom', 'appStore->load_application_filter' ),
    'URLProfileStore' => array( 'EDLStore', 'customURLProfileStore' ),
    'AntiSpywareProfileStore' => array( 'EDLStore' ),
    'DNSSecurityProfileStore' => array( 'EDLStore' ),
    'HipProfilesProfileStore' => array( 'HipObjectsProfileStore' ),
    'securityProfileGroupStore' => array( 'URLProfileStore', 'AntiVirusProfileStore', 'VirusAndWildfireProfileStore', 'FileBlockingProfileStore', 'DataFilteringProfileStore', 'VulnerabilityProfileStore',
        'AntiSpywareProfileStore', 'WildfireProfileStore', 'DNSSecurityProfileStore' ),
    'certificateProfileStore' => array( 'certificateStore' ),
    'SSL_TLSServiceProfileStore' => array( 'certificateStore' ),
    'network' => array( 'tagStore', 'addressStore->load_addresses', 'addressStore->load_addressgroups', 'LogProfileStore', 'certificateStore', 'certificateProfileStore' ),
    'GPGatewayStore' => array( 'addressStore->load_addresses', 'network', 'certificateProfileStore', 'SSL_TLSServiceProfileStore' ),
    'GPPortalStore' => array( 'addressStore->load_addresses', 'network', 'certificateProfileStore', 'SSL_TLSServiceProfileStore' ),
    'zoneStore' => array( 'network', 'LogProfileStore' ),
);
$objects = array( 'tagStore', 'addressStore->load_regions', 'addressStore->load_addresses', 'addressStore->load_addressgroups', 'EDLStore', 'serviceStore->load_services', 'serviceStore->load_servicegroups',
    'appStore->load_application_custom', 'appStore->load_application_filter', 'appStore->load_application_group', 'customURLProfileStore', 'URLProfileStore', 'DecryptionProfileStore', 'HipProfilesProfileStore',
    'securityProfileGroupStore', 'scheduleStore', 'LogProfileStore', 'certificateStore', 'zoneStore', 'network' );
foreach( array( 'securityRules', 'natRules', 'decryptionRules', 'appOverrideRules', 'captivePortalRules', 'authenticationRules', 'pbfRules', 'qosRules', 'dosRules' ) as $rules )
    $before[$rules] = $objects;
foreach( array( 'PANConf', 'VirtualSystem', 'PanoramaConf', 'DeviceGroup', 'Container', 'Snippet', 'DeviceCloud', 'DeviceOnPrem' ) as $class )
{
    $m = new ReflectionMethod( $class, 'load_from_domxml' );
    $code = implode( '', array_slice( file( $m->getFileName() ), $m->getStartLine() - 1, $m->getEndLine() - $m->getStartLine() + 1 ) );
    // comments out, the lines stay
    $code = implode( '', array_map( function( $t ) { return is_array( $t ) ? ( in_array( $t[0], array( T_COMMENT, T_DOC_COMMENT ), TRUE ) ? '' : $t[1] ) : $t; }, token_get_all( '<?php ' . $code ) ) );
    $first = array();
    $last = array();
    preg_match_all( '/\$this->(\w+)->(load\w*)\s*\(/', $code, $steps, PREG_SET_ORDER | PREG_OFFSET_CAPTURE );
    foreach( $steps as $s )
    {
        $method = preg_replace( '/_from_domxml(_2)?$/', '', $s[2][0] );
        $name = in_array( $s[1][0], array( 'addressStore', 'serviceStore', 'appStore' ), TRUE ) ? $s[1][0] . '->' . $method : $s[1][0];
        $first[$name] = $first[$name] ?? $s[0][1];
        $last[$name] = $s[0][1];
    }
    $wrong = array();
    foreach( $before as $step => $needs )
        foreach( $needs as $need )
            if( isset( $first[$step], $last[$need] ) && $last[$need] > $first[$step] )
                $wrong[] = $need . ' is loaded after ' . $step;
    eq( array( count( $first ) > 10, $wrong ), array( TRUE, array() ), $class . ': every object is loaded before what names it (' . count( $first ) . ' load steps)' );
}

// ---- the result: SCM
$doc = new DOMDocument();
$doc->load( $repo . '/utils/develop/buckbeak_baseconfig.xml', XML_PARSE_BIG_LINES );
$pan = new BuckbeakConf();
ob_start();
$pan->load_from_domxml( $doc );
$pan->createSnippet( 'SNIP' );
ob_end_clean();
$add = function( DOMElement $entry, string $xml ) {
    $f = $entry->ownerDocument->createDocumentFragment();
    $f->appendXML( $xml );
    foreach( iterator_to_array( $f->childNodes ) as $n )
    {
        $old = $n->nodeType === XML_ELEMENT_NODE ? DH::findFirstElement( $n->nodeName, $entry ) : FALSE;
        if( $old !== FALSE )
            $entry->removeChild( $old );
        $entry->appendChild( $n );
    }
};
$content = '<tag><entry name="T"/></tag><address><entry name="A"><ip-netmask>192.0.2.1/24</ip-netmask></entry></address>'
    . '<external-list><entry name="L-IP"><type><ip><url>https://lists.example.com/ip</url></ip></type></entry><entry name="L-URL"><type><url><url>https://lists.example.com/url</url></url></type></entry></external-list>'
    . '<address-group><entry name="G"><static><member>A</member><member>L-IP</member></static></entry></address-group>'
    . '<devices><entry name="localhost.localdomain"><network><interface><ethernet><entry name="ethernet1/1"><layer3><ip><entry name="A"/></ip></layer3></entry></ethernet></interface>'
    . '<profiles><zone-protection-profile><entry name="ZPP"/></zone-protection-profile></profiles></network></entry></devices>'
    . '<global-protect><global-protect-gateway><entry name="GW"><local-address><interface>ethernet1/1</interface></local-address></entry></global-protect-gateway></global-protect>'
    . '<zone><entry name="Z"><network><zone-protection-profile>ZPP</zone-protection-profile><layer3><member>ethernet1/1</member></layer3></network></entry></zone>';
$snippet = $pan->findSnippet( 'SNIP' );
$cloud = $pan->findDeviceCloud( 'Mobile Users' );
$folder = $pan->findContainer( 'All' );
$add( $snippet->xmlroot, $content );
$add( $cloud->xmlroot, $content );
$add( $folder->xmlroot, $content );
$onprem = $doc->createElement( 'entry' );
$onprem->setAttribute( 'name', '001122334455' );
$add( $onprem, '<parent>All</parent>' . $content );
$pan->onpremroot->appendChild( $onprem );
$file = sys_get_temp_dir() . '/loadorder-' . getmypid() . '.xml';
register_shutdown_function( function() use ( $file ) { @unlink( $file ); } );
file_put_contents( $file, $doc->saveXML() );
$doc = new DOMDocument();
$doc->load( $file, XML_PARSE_BIG_LINES );
$pan = new BuckbeakConf();
ob_start();
$pan->load_from_domxml( $doc );
ob_end_clean();
$who = function( $o ): array {
    $out = array();
    foreach( is_object( $o ) ? $o->getReferences() : array() as $r )
        $out[] = get_class( $r ) . ' ' . ( method_exists( $r, 'name' ) ? $r->name() : '' );
    sort( $out );
    return array_values( array_unique( $out ) );
};
foreach( array( 'snippet' => $pan->findSnippet( 'SNIP' ), 'Prisma Access deployment' => $pan->findDeviceCloud( 'Mobile Users' ), 'folder' => $pan->findContainer( 'All' ), 'firewall' => $pan->findDeviceOnPrem( '001122334455' ) ) as $what => $place )
{
    eq( is_object( $place ), TRUE, 'SCM ' . $what . ': loaded' );
    if( !is_object( $place ) )
        continue;
    $if = $place->network->findInterface( 'ethernet1/1' );
    $zpp = $place->network->zoneProtectionProfileStore->find( 'ZPP' );
    eq( $who( $place->EDLStore->find( 'L-IP' ) ), array( 'AddressGroup G' ), 'SCM ' . $what . ': the list knows the address group' );
    eq( count( array_filter( $place->addressStore->all(), function( $o ) { return PH::isPlaceholder( $o ); } ) ), 0, 'SCM ' . $what . ': no placeholder' );
    eq( in_array( 'GPGateway GW', $who( $if ), TRUE ), TRUE, 'SCM ' . $what . ': the interface knows the GlobalProtect gateway' );
    eq( $who( $zpp ), array( 'Zone Z' ), 'SCM ' . $what . ': the zone protection profile knows the zone' );
}

// ---- the result: firewall - a certificate of a vsys and the decryption rule that names it
$doc = new DOMDocument();
$doc->loadXML( '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><network/><vsys><entry name="vsys1"><import><network><interface/></network></import>'
    . '<zone/><rulebase><decryption><rules><entry name="d1"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination>'
    . '<service><member>any</member></service><source-user><member>any</member></source-user><category><member>any</member></category><action>decrypt</action>'
    . '<type><ssl-inbound-inspection><certificates><member>CERT</member></certificates></ssl-inbound-inspection></type></entry></rules></decryption></rulebase>'
    . '<certificate><entry name="CERT"><common-name>www.example.com</common-name></entry></certificate></entry></vsys></entry></devices></config>' );
$fw = new PANConf();
ob_start();
$fw->load_from_domxml( $doc );
ob_end_clean();
eq( in_array( 'DecryptionRule d1', $who( $fw->findVirtualSystem( 'vsys1' )->certificateStore->find( 'CERT' ) ), TRUE ), TRUE, 'firewall: the certificate of the vsys knows the decryption rule' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed === 0 ? 0 : 1 );
