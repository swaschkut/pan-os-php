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
 * PANConf::createVirtualSystem() in the device configuration of a Panorama template: what is written into the new vsys
 * (zones, imported interfaces) is part of the saved configuration (before: the vsys was loaded from a node outside of
 * the configuration - an empty <entry name="vsys2"/> was saved). The same on a firewall.
 * Synthetic configurations.
 *
 *   php tests/test_template_create_vsys.php
 */
require_once dirname( __DIR__ ) . '/lib/pan_php_framework.php';

$checks = 0; $failed = array();
$eq = function( $actual, $expected, $msg ) use ( &$checks, &$failed ) {
    $checks++;
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
};

$tmp = tempnam( sys_get_temp_dir(), 'tplvsys' );

// ---- Panorama template
$xml = '<config version="11.1.0" urldb="paloaltonetworks"><mgt-config><devices/></mgt-config><shared/>'
    . '<devices><entry name="localhost.localdomain"><template/><template-stack/><device-group/></entry></devices>'
    . '<readonly><max-internal-id>10</max-internal-id><devices><entry name="localhost.localdomain"><device-group/><template/><template-stack/></entry></devices></readonly></config>';
ob_start();
$doc = new DOMDocument();
$doc->loadXML( $xml );
$pano = new PanoramaConf();
$pano->load_from_domxml( $doc );
$t = $pano->createTemplate( 'T1' );
$dev = $t->deviceConfiguration;
$if = $dev->network->ethernetIfStore->newEthernetIf( 'ethernet1/5', 'layer3' );
$v2 = $dev->createVirtualSystem( 2 );
$v2->importedInterfaces->addInterface( $if );
$z = $v2->zoneStore->newZone( 'z-two', 'layer3' );
$z->attachedInterfaces->addInterface( $if );
$pano->save_to_file( $tmp );

$back = new PanoramaConf();
$back->load_from_file( $tmp );
ob_end_clean();
$bt = $back->findTemplate( 'T1' );
$bv = $bt === null ? null : $bt->deviceConfiguration->findVirtualSystem( 'vsys2' );
$eq( $bv !== null, TRUE, 'template: the new vsys2 is saved' );
$bz = $bv === null ? null : $bv->zoneStore->find( 'z-two' );
$eq( $bz === null ? null : $bz->interfaceNames(), array( 'ethernet1/5' ), 'template: the zone of the new vsys and its interface are saved (before: lost)' );
$eq( $bv === null ? null : $bv->importedInterfaces->hasInterfaceNamed( 'ethernet1/5' ), TRUE, 'template: the imported interface of the new vsys is saved' );

// ---- firewall (unchanged)
$xml = '<config version="11.1.0" urldb="paloaltonetworks"><shared/><devices><entry name="localhost.localdomain"><network><interface><ethernet/></interface></network><vsys/></entry></devices></config>';
ob_start();
$doc = new DOMDocument();
$doc->loadXML( $xml );
$fw = new PANConf();
$fw->load_from_domxml( $doc );
$v = $fw->createVirtualSystem( 3, 'third' );
$v->zoneStore->newZone( 'z-three', 'layer3' );
$fw->save_to_file( $tmp );
$back = new PANConf();
$back->load_from_file( $tmp );
ob_end_clean();
$bv = $back->findVirtualSystem( 'vsys3' );
$eq( array( $bv === null ? null : $bv->alternativeName(), $bv === null ? null : ( $bv->zoneStore->find( 'z-three' ) !== null ) ), array( 'third', TRUE ),
    'firewall: the new vsys with display-name and zone is saved' );

@unlink( $tmp );
foreach( $failed as $f )
    print "FAILED: " . $f . "\n";
print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
exit( count( $failed ) ? 1 : 0 );
