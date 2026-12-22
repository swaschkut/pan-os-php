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
 * SCM export: the AV decoder actions of a WildFire-and-antivirus profile come from the internal UI API only
 * (config/internal/wildfire-anti-virus-profiles.json, matched by @uuid = id) - with the file the XML of
 * type=scm-export-xml has them, without it (import without the internal UI API / refused host) it has none.
 * Synthetic tenant.
 *
 *   php tests/test_scm_internal_av_decoder.php
 */
$repo = dirname( __DIR__ );
$dir = sys_get_temp_dir() . '/scmavdec-' . getmypid();
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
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
$w = function( string $file, array $data ) use ( $dir ) {
    $p = $dir . '/export/' . $file;
    if( !is_dir( dirname( $p ) ) )
        mkdir( dirname( $p ), 0700, TRUE );
    file_put_contents( $p, json_encode( $data ) );
};
$w( 'manifest.json', array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) );
$w( 'config/01_folders.json', array( 'data' => array( array( 'id' => 'f-all', 'name' => 'All', 'parent' => '', 'type' => 'container' ) ) ) );
$w( 'config/02_snippets.json', array( 'data' => array() ) );
$w( 'config/03_devices.json', array( 'data' => array() ) );
$w( 'config/folders/All/76_wildfire-anti-virus-profiles.json', array( 'container' => 'All', 'data' => array( array( 'id' => 'uuid-av-1', 'name' => 'av-1', 'folder' => 'All',
    'rules' => array( array( 'name' => 'r1', 'analysis' => 'public-cloud', 'application' => array( 'any' ), 'direction' => 'both', 'file_type' => array( 'any' ) ) ) ) ) ) );

/** protocol => action / wildfire-action of the profile in the XML of scm-export-xml */
$decoder = function() use ( $repo, $dir ): array {
    $out = array();
    exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=scm-export-xml in=scm-export://' . escapeshellarg( $dir . '/export' )
        . ' out=' . escapeshellarg( $dir . '/out.xml' ) . ' shadow-ignoreinvalidaddressobjects 2>&1', $log, $rc );
    if( $rc !== 0 || !is_file( $dir . '/out.xml' ) )
        return array( 'failed' => implode( "\n", array_slice( $log, -8 ) ) );
    $d = new DOMDocument();
    $d->load( $dir . '/out.xml' );
    $x = new DOMXPath( $d );
    $out['profiles'] = $x->query( "//virus-and-wildfire-analysis/entry[@name='av-1']" )->length;
    foreach( $x->query( "//virus-and-wildfire-analysis/entry[@name='av-1']/decoder/entry" ) as $e )
        $out[$e->getAttribute( 'name' )] = $x->evaluate( 'string(action)', $e ) . '/' . $x->evaluate( 'string(wildfire-action)', $e );
    unlink( $dir . '/out.xml' );
    return $out;
};
eq( $decoder(), array( 'profiles' => 1 ), 'without the internal answer: the profile has no decoder actions (the viewer: not set)' );
$w( 'config/internal/wildfire-anti-virus-profiles.json', array( 'data' => array( array( '@name' => 'av-1', '@uuid' => 'uuid-av-1',
    'decoder' => array( 'entry' => array( array( '@name' => 'http', 'action' => 'reset-both', 'wildfire-action' => 'reset-both' ), array( '@name' => 'http2', 'action' => 'drop', 'wildfire-action' => 'drop' ),
        array( '@name' => 'smtp', 'action' => 'alert', 'wildfire-action' => 'default' ) ) ) ) ) ) );
eq( $decoder(), array( 'profiles' => 1, 'http' => 'reset-both/reset-both', 'http2' => 'drop/drop', 'smtp' => 'alert/default' ), 'with config/internal: the decoder actions of the tenant' );

// ---- sections that were not read: unknown (attribute scm-not-read), never a PAN-OS default value, N/A in the checks
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';
PH::$args = array(); PH::$argv = array();
unlink( $dir . '/export/config/internal/wildfire-anti-virus-profiles.json' );
$w( 'config/folders/All/75_vulnerability-protection-profiles.json', array( 'container' => 'All', 'data' => array(
    array( 'id' => 'uuid-vp-1', 'name' => 'vp-on', 'folder' => 'All', 'cloud_inline_analysis' => TRUE, 'rules' => array(
        array( 'name' => 'all', 'severity' => array( 'any' ), 'cve' => array( 'any' ), 'vendor_id' => array( 'any' ), 'category' => 'any', 'host' => 'any', 'threat_name' => 'any', 'packet_capture' => 'single-packet', 'action' => array( 'reset_both' => array() ) ) ) ),
    array( 'id' => 'uuid-vp-2', 'name' => 'vp-off', 'folder' => 'All', 'cloud_inline_analysis' => FALSE, 'rules' => array() ) ) ) );
$w( 'config/folders/All/77_dns-security-profiles.json', array( 'container' => 'All', 'data' => array( array( 'id' => 'uuid-dns-1', 'name' => 'dns-1', 'folder' => 'All', 'botnet_domains' => array( 'dns_security_categories' => array() ) ) ) ) );
$load = function() use ( $repo, $dir ) {
    exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=scm-export-xml in=scm-export://' . escapeshellarg( $dir . '/export' ) . ' out=' . escapeshellarg( $dir . '/out.xml' ) . ' 2>&1', $log, $rc );
    $d = new DOMDocument();
    $d->load( $dir . '/out.xml' );
    $pan = new BuckbeakConf();
    ob_start();
    $pan->load_from_domxml( $d );
    ob_end_clean();
    return $pan->findContainer( 'All' );
};
$all = $load();
$av = $all->VirusAndWildfireProfileStore->find( 'av-1' );
$vp = $all->VulnerabilityProfileStore->find( 'vp-on' );
$vpOff = $all->VulnerabilityProfileStore->find( 'vp-off' );
$dns = $all->DNSSecurityProfileStore->find( 'dns-1' );
eq( array( $av->scmNotRead(), $vp->scmNotRead(), $dns->scmNotRead() ), array( array( 'decoder', 'mlav-engine-filebased-enabled', 'mica-engine-wildfire-rules' ), array( 'mica-engine-vulnerability-enabled' ), array( 'advanced-dns-security-categories' ) ),
    'not read: kept in the XML, per profile' );
eq( array( isset( $av->additional['mlav-engine-filebased-enabled'] ), isset( $vp->additional['mica-engine-vulnerability-enabled'] ), isset( $dns->additional['botnet-domain']['advanced-dns-security-categories'] ) ), array( FALSE, FALSE, FALSE ),
    'not read: no default values (disable / alert / default)' );
eq( array( $av->av_actions_visibility(), $av->av_inline_ml_visibility(), $av->av_is_visibility(), $vp->vulnerability_rules_visibility(), $vp->cloud_inline_analysis_visibility(), $vp->is_visibility(), $dns->spyware_advanced_dns_security_best_practice() ),
    array( null, null, null, TRUE, null, null, null ), 'not read: the checks are N/A - also the whole profile when the part that was read passes' );
eq( array( $vpOff->cloud_inline_analysis_visibility(), $vpOff->is_visibility() ), array( FALSE, FALSE ), 'inline cloud analysis off (public API): fails, the unknown actions do not matter' );
$lines = array();
$av->getFullActionTextSPhtml( $lines, TRUE, TRUE );
$av->mica_getFullTextHTML( $lines );
eq( count( preg_grep( '/not read from SCM/', $lines ) ), 3, 'not read: said in the texts of the reports' );
$f = SecurityProfileFields::describe( $av )['lists'];
eq( array( $f['decoder']['notRead'] ?? null, $f['mlav-engine']['notRead'] ?? null, $f['rule']['notRead'] ?? null ), array( TRUE, TRUE, null ), 'not read: said in the window of the viewer' );
ob_start();
$av->BestPracticeSet();
$vp->BestPracticeSet();
ob_end_clean();
eq( array( DH::findFirstElement( 'mlav-engine-filebased-enabled', $av->xmlroot ), DH::findFirstElement( 'mica-engine-vulnerability-enabled', $vp->xmlroot ) ), array( FALSE, FALSE ), 'set-actions: a section that was not read is not written' );
// read: values of the tenant, no mark
$w( 'config/internal/wildfire-anti-virus-profiles.json', array( 'data' => array( array( '@name' => 'av-1', '@uuid' => 'uuid-av-1',
    'mlav-engine-filebased-enabled' => array( 'entry' => array( array( '@name' => 'Windows Executables', 'mlav-policy-action' => 'enable' ) ) ) ) ) ) );
$av = $load()->VirusAndWildfireProfileStore->find( 'av-1' );
eq( array( $av->scmNotRead(), $av->additional['mlav-engine-filebased-enabled']['Windows Executables']['mlav-policy-action'] ?? null, $av->http['action'] ?? null ), array( array(), 'enable', 'default' ), 'read: the values of the tenant, nothing marked' );
echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
