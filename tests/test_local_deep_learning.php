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
 * local deep learning (LDL) per PAN-OS version: SecurityProfile2::$localDeepLearningMinVersion
 * - AS: HTTP / HTTP2 C2 detectors from 11.2 (SSL, Unknown-TCP, Unknown-UDP never)
 * - VP: SQL Injection / Command Injection from 12.2
 * load: read only, never written (no element: not set - PANW documents no default, the 12.1 GUI has no setting);
 * alert-only-set / best-practice-set: written only for the models the BP JSON lists (enable / disable), nothing else;
 * iron-skillet snippets: no local-deep-learning (set from the BP JSON by AlertOnlySet() / BestPracticeSet()).
 *
 *   php tests/test_local_deep_learning.php
 */

$here = dirname(__FILE__);
require_once $here . '/../lib/pan_php_framework.php';
PH::processCliArgs();

$failed = array();
$checks = 0;

function check( $cond, $msg )
{
    global $failed, $checks;
    $checks++;
    if( !$cond )
    {
        $failed[] = $msg;
        print "  FAIL " . $msg . "\n";
    }
}

function eq( $actual, $expected, $msg )
{
    check( $actual === $expected, $msg . ' - expected ' . json_encode($expected) . ', got ' . json_encode($actual) );
}

const AS_DETECTORS = array( 'HTTP', 'HTTP2', 'SSL', 'Unknown-TCP', 'Unknown-UDP' );

/** firewall configuration of PAN-OS $version with one AS and one VP profile (inline ML entries without LDL) */
function config( $version )
{
    $as = '';
    foreach( AS_DETECTORS as $d )
        $as .= '<entry name="' . $d . ' Command and Control detector"><inline-policy-action>alert</inline-policy-action></entry>';
    $xml = '<config version="' . $version . '.0" urldb="paloaltonetworks"><mgt-config><users/></mgt-config><shared/>'
        . '<devices><entry name="localhost.localdomain"><vsys><entry name="vsys1"><profiles>'
        . '<spyware><entry name="AS-1"><rules/><mica-engine-spyware-enabled>' . $as . '</mica-engine-spyware-enabled>'
        . '<cloud-inline-analysis>no</cloud-inline-analysis></entry></spyware>'
        . '<vulnerability><entry name="VP-1"><rules/><mica-engine-vulnerability-enabled>'
        . '<entry name="SQL Injection"><inline-policy-action>alert</inline-policy-action></entry>'
        . '<entry name="Command Injection"><inline-policy-action>alert</inline-policy-action></entry>'
        . '</mica-engine-vulnerability-enabled><cloud-inline-analysis>no</cloud-inline-analysis></entry></vulnerability>'
        . '</profiles></entry></vsys></entry></devices></config>';
    $pan = new PANConf();
    ob_start();
    $pan->load_from_xmlstring( $xml );
    ob_end_clean();
    $vsys = $pan->findVirtualSystem( 'vsys1' );
    return array( $vsys->AntiSpywareProfileStore->find( 'AS-1' ), $vsys->VulnerabilityProfileStore->find( 'VP-1' ) );
}

/** model => local-deep-learning value in the XML ('-' = no element) */
function ldl( $profile, $container )
{
    $out = array();
    $node = DH::findFirstElement( $container, $profile->xmlroot );
    foreach( $node->childNodes as $e )
    {
        if( $e->nodeType != XML_ELEMENT_NODE )
            continue;
        $l = DH::findFirstElement( 'local-deep-learning', $e );
        $out[ str_replace( ' Command and Control detector', '', $e->getAttribute('name') ) ] = $l === FALSE ? '-' : $l->textContent;
    }
    return $out;
}

$asNone = array( 'HTTP' => '-', 'HTTP2' => '-', 'SSL' => '-', 'Unknown-TCP' => '-', 'Unknown-UDP' => '-' );
$vpNone = array( 'SQL Injection' => '-', 'Command Injection' => '-' );

// version table
check( SecurityProfile2::localDeepLearningSupportedInVersion( 'spyware', 'HTTP Command and Control detector', 112 ), 'AS HTTP 11.2' );
check( !SecurityProfile2::localDeepLearningSupportedInVersion( 'spyware', 'HTTP Command and Control detector', 111 ), 'AS HTTP not 11.1' );
check( !SecurityProfile2::localDeepLearningSupportedInVersion( 'spyware', 'SSL Command and Control detector', 122 ), 'AS SSL never' );
check( SecurityProfile2::localDeepLearningSupportedInVersion( 'vulnerability', 'Command Injection', 122 ), 'VP Command Injection 12.2' );
check( SecurityProfile2::localDeepLearningSupportedInVersion( 'vulnerability', 'SQL Injection', 122 ), 'VP SQL Injection 12.2' );
check( !SecurityProfile2::localDeepLearningSupportedInVersion( 'vulnerability', 'SQL Injection', 121 ), 'VP SQL Injection not 12.1' );

// BP JSON: the shipped file with explicit local-deep-learning entries ($ldlValue: 'enable' / 'disable' / null = no entry)
config( '12.2' );   // loading a configuration sets the shipped BP JSON file (SecurityProfileStore)
$shipped = PH::getBPjsonFile();

// the shipped BP JSON is read by older releases too (release validation: one BP JSON for main / dev / beta / alpha):
// they read 'action' of every inline-policy-action entry whose type is 'any' - so every entry has an action and
// local-deep-learning sits in that entry (a release that does not know it ignores the key)
foreach( array( 'virus', 'spyware', 'vulnerability', 'wildfire' ) as $type )
    foreach( array( 'bp', 'visibility' ) as $section )
        foreach( $shipped[$type]['cloud-inline'][$section]['inline-policy-action'] ?? array() as $i => $entry )
            check( !empty( $entry['action'] ), 'shipped BP JSON ' . $type . ' cloud-inline ' . $section . ' entry ' . $i . ': has an action (older releases read it)' );
$ldlShipped = array();
foreach( array( 'spyware', 'vulnerability' ) as $type )
    foreach( SecurityProfile2::inlineML_localDeepLearningEntries( $shipped[$type]['cloud-inline']['bp'] ) as $e )
        $ldlShipped[] = $type . ':' . implode( ',', $e['types'] ) . '=' . $e['validate'];
eq( $ldlShipped, array( 'spyware:any=enable', 'vulnerability:any=enable' ), 'shipped BP JSON: local-deep-learning in the entry with the action is read' );
function bpJson( $shipped, $ldlValue )
{
    $j = $shipped;
    foreach( array( 'spyware' => array( 'HTTP Command and Control detector', 'HTTP2 Command and Control detector' ),
                    'vulnerability' => array( 'SQL Injection', 'Command Injection' ) ) as $type => $models )
        foreach( array( 'bp', 'visibility' ) as $section )
        {
            // the shipped entries without their local-deep-learning (it sits in the entry with the action - see below)
            $entries = array();
            foreach( $j[$type]['cloud-inline'][$section]['inline-policy-action'] ?? array() as $entry )
            {
                unset( $entry['local-deep-learning'] );
                $entries[] = $entry;
            }
            if( $ldlValue !== null )
                $entries[] = array( 'type' => $models, 'local-deep-learning' => array( $ldlValue ) );
            $j[$type]['cloud-inline'][$section]['inline-policy-action'] = $entries;
        }
    return $j;
}

foreach( array( 'enable', 'disable', null ) as $ldlValue )
{
    PH::$shadow_bp_jsonfile = bpJson( $shipped, $ldlValue );
    $tag = 'JSON ' . ( $ldlValue === null ? 'without local-deep-learning' : $ldlValue );
    $as112 = $ldlValue === null ? $asNone : array( 'HTTP' => $ldlValue, 'HTTP2' => $ldlValue ) + $asNone;
    $vp122 = $ldlValue === null ? $vpNone : array( 'SQL Injection' => $ldlValue, 'Command Injection' => $ldlValue );
    foreach( array(
                 // version => array( after load AS, after load VP, after alert-only-set AS, after alert-only-set VP )
                 '11.1' => array( $asNone, $vpNone, $asNone, $vpNone ),
                 '11.2' => array( $asNone, $vpNone, $as112, $vpNone ),
                 '12.1' => array( $asNone, $vpNone, $as112, $vpNone ),
                 '12.2' => array( $asNone, $vpNone, $as112, $vp122 ),
             ) as $version => $expect )
    {
        list( $as, $vp ) = config( $version );
        eq( ldl( $as, 'mica-engine-spyware-enabled' ), $expect[0], $tag . ' ' . $version . ' AS after load' );
        eq( ldl( $vp, 'mica-engine-vulnerability-enabled' ), $expect[1], $tag . ' ' . $version . ' VP after load' );
        eq( $as->additional['mica-engine-spyware-enabled']['HTTP Command and Control detector']['local-deep-learning'] ?? null, null, $tag . ' ' . $version . ' AS additional[] after load: not set' );

        ob_start();
        $as->inlineML_AlertOnlySet();
        $sendAPI = false;
        $vp->inlineML_AlertOnlySet( $sendAPI );
        ob_end_clean();
        eq( ldl( $as, 'mica-engine-spyware-enabled' ), $expect[2], $tag . ' ' . $version . ' AS after alert-only-set' );
        eq( ldl( $vp, 'mica-engine-vulnerability-enabled' ), $expect[3], $tag . ' ' . $version . ' VP after alert-only-set' );
        if( $version == '12.2' )
            eq( $vp->additional['mica-engine-vulnerability-enabled']['Command Injection']['local-deep-learning'] ?? null, $ldlValue, $tag . ' 12.2 VP additional[] updated' );

        // best-practice-set: same local deep learning result
        list( $as, $vp ) = config( $version );
        ob_start();
        $as->inlineML_BestPracticeSet();
        $vp->inlineML_BestPracticeSet();
        ob_end_clean();
        eq( ldl( $as, 'mica-engine-spyware-enabled' ), $expect[2], $tag . ' ' . $version . ' AS after best-practice-set' );
        eq( ldl( $vp, 'mica-engine-vulnerability-enabled' ), $expect[3], $tag . ' ' . $version . ' VP after best-practice-set' );
    }

    // validation: a missing element is not set - it complies with neither 'enable' nor 'disable'
    list( $as, $vp ) = config( '12.2' );
    eq( $as->inlineML_localDeepLearningDetectorComplies( 'visibility', 'HTTP Command and Control detector' ), $ldlValue === null ? null : FALSE, $tag . ' 12.2 AS validation of a missing element' );
    eq( $vp->inlineML_localDeepLearningDetectorComplies( 'visibility', 'Command Injection', 'vulnerability' ), $ldlValue === null ? null : FALSE, $tag . ' 12.2 VP validation of a missing element' );
}
PH::$shadow_bp_jsonfile = $shipped;

// visibility of the shipped BP JSON: [ "enable", "disable" ] - every setting is visible, alert-only-set changes nothing
$ldlVisibility = array();
foreach( array( 'spyware', 'vulnerability' ) as $type )
    foreach( SecurityProfile2::inlineML_localDeepLearningEntries( $shipped[$type]['cloud-inline']['visibility'] ) as $e )
        $ldlVisibility[] = $type . ':' . implode( ',', $e['types'] ) . '=' . implode( ',', $e['validates'] );
eq( $ldlVisibility, array( 'spyware:any=enable,disable', 'vulnerability:any=enable,disable' ), 'shipped BP JSON visibility: local-deep-learning enable and disable' );
eq( SecurityProfile2::localDeepLearningAnyValue( array( 'enable', 'disable' ) ), TRUE, 'enable + disable: every value' );
eq( SecurityProfile2::localDeepLearningAnyValue( array( 'enable', '!enable' ) ), TRUE, 'enable + !enable: every value' );
eq( SecurityProfile2::localDeepLearningAnyValue( array( 'enable' ) ), FALSE, 'enable only' );
eq( SecurityProfile2::localDeepLearningAnyValue( array( '!disable' ) ), FALSE, '!disable only' );
eq( SecurityProfile2::localDeepLearningValueComplies( 'disable', array( 'disable', 'enable' ) ), TRUE, 'disable complies with [ disable, enable ]' );
eq( SecurityProfile2::localDeepLearningValueComplies( '', array( 'enable', 'disable' ) ), TRUE, 'no element complies with [ enable, disable ]' );
eq( SecurityProfile2::localDeepLearningValueComplies( 'disable', array( 'enable' ) ), FALSE, 'disable does not comply with [ enable ]' );
eq( SecurityProfile2::localDeepLearningValueComplies( '', array( 'enable' ) ), FALSE, 'no element does not comply with [ enable ]' );

/** configuration of PAN-OS 12.2: AS HTTP enable / HTTP2 disable / others none, VP SQL Injection disable / Command Injection none */
function configMixed()
{
    $e = function( $name, $ldl ) {
        return '<entry name="' . $name . '"><inline-policy-action>reset-both</inline-policy-action>' . ( $ldl === '-' ? '' : '<local-deep-learning>' . $ldl . '</local-deep-learning>' ) . '</entry>';
    };
    $xml = '<config version="12.2.0" urldb="paloaltonetworks"><mgt-config><users/></mgt-config><shared/>'
        . '<devices><entry name="localhost.localdomain"><vsys><entry name="vsys1"><profiles>'
        . '<spyware><entry name="AS-1"><rules/><mica-engine-spyware-enabled>' . $e( 'HTTP Command and Control detector', 'enable' )
        . $e( 'HTTP2 Command and Control detector', 'disable' ) . $e( 'SSL Command and Control detector', '-' ) . $e( 'Unknown-TCP Command and Control detector', '-' )
        . $e( 'Unknown-UDP Command and Control detector', '-' ) . '</mica-engine-spyware-enabled><cloud-inline-analysis>yes</cloud-inline-analysis></entry></spyware>'
        . '<vulnerability><entry name="VP-1"><rules/><mica-engine-vulnerability-enabled>' . $e( 'SQL Injection', 'disable' ) . $e( 'Command Injection', '-' )
        . '</mica-engine-vulnerability-enabled><cloud-inline-analysis>yes</cloud-inline-analysis></entry></vulnerability>'
        . '</profiles></entry></vsys></entry></devices></config>';
    $pan = new PANConf();
    ob_start();
    $pan->load_from_xmlstring( $xml );
    ob_end_clean();
    $vsys = $pan->findVirtualSystem( 'vsys1' );
    return array( $vsys->AntiSpywareProfileStore->find( 'AS-1' ), $vsys->VulnerabilityProfileStore->find( 'VP-1' ) );
}
$asMixed = array( 'HTTP' => 'enable', 'HTTP2' => 'disable', 'SSL' => '-', 'Unknown-TCP' => '-', 'Unknown-UDP' => '-' );
$vpMixed = array( 'SQL Injection' => 'disable', 'Command Injection' => '-' );
list( $as, $vp ) = configMixed();
foreach( array( 'HTTP', 'HTTP2' ) as $d )
    eq( $as->inlineML_localDeepLearningDetectorComplies( 'visibility', $d . ' Command and Control detector' ), TRUE, 'shipped visibility: AS ' . $d . ' (' . $asMixed[$d] . ') visible' );
eq( $vp->inlineML_localDeepLearningDetectorComplies( 'visibility', 'SQL Injection', 'vulnerability' ), TRUE, 'shipped visibility: VP SQL Injection (disable) visible' );
eq( $vp->inlineML_localDeepLearningDetectorComplies( 'visibility', 'Command Injection', 'vulnerability' ), TRUE, 'shipped visibility: VP Command Injection (no element) visible' );
eq( $as->inlineML_localDeepLearningComplies( 'visibility' ), TRUE, 'shipped visibility: AS profile local deep learning visible' );
eq( $vp->inlineML_localDeepLearningComplies( 'visibility', 'vulnerability' ), TRUE, 'shipped visibility: VP profile local deep learning visible' );
eq( $as->inlineML_localDeepLearningComplies( 'bp' ), FALSE, 'shipped bp ([ enable ]): AS with HTTP2 disable is not best practice' );
ob_start();
$as->inlineML_AlertOnlySet();
$sendAPI = false;
$vp->inlineML_AlertOnlySet( $sendAPI );
ob_end_clean();
eq( ldl( $as, 'mica-engine-spyware-enabled' ), $asMixed, 'shipped visibility: AS alert-only-set keeps every local-deep-learning setting' );
eq( ldl( $vp, 'mica-engine-vulnerability-enabled' ), $vpMixed, 'shipped visibility: VP alert-only-set keeps every local-deep-learning setting (no element stays)' );
list( $as, $vp ) = configMixed();
ob_start();
$as->inlineML_BestPracticeSet();
$vp->inlineML_BestPracticeSet();
ob_end_clean();
eq( ldl( $as, 'mica-engine-spyware-enabled' ), array( 'HTTP' => 'enable', 'HTTP2' => 'enable' ) + $asMixed, 'shipped bp: AS best-practice-set sets enable' );
eq( ldl( $vp, 'mica-engine-vulnerability-enabled' ), array( 'SQL Injection' => 'enable', 'Command Injection' => 'enable' ), 'shipped bp: VP best-practice-set sets enable' );

// iron-skillet snippets: no local-deep-learning in any version (as the firewall writes a new profile)
foreach( array( '11.1', '11.2', '12.1', '12.2' ) as $version )
{
    foreach( array( 'AntiSpywareProfile', 'VulnerabilityProfile' ) as $class )
    {
        $d = new DOMDocument();
        $d->loadXML( $class::ironSkilletXml( $version ) );
        eq( (new DOMXPath( $d ))->query( '//local-deep-learning' )->length, 0, 'iron-skillet ' . $class . ' ' . $version . ': no local-deep-learning' );
    }
}

print "\n" . $checks . " checks, " . count($failed) . " failed\n";
if( count($failed) )
{
    foreach( $failed as $f ) print " - " . $f . "\n";
    exit( 1 );
}
exit( 0 );
