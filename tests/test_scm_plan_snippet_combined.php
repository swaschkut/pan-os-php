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
 * SCM: actions a visibility / best-practice playbook runs
 * - type=rule securityProfile-Group-Set / logSetting-set: a rule of a snippet can be given a profile group / log
 *   forwarding profile of 'All' (PH::findForLocation: the snippet's own objects, 'All', the snippets attached to 'All');
 *   an object that exists only in another folder stays refused
 * - type=securityprofile virus.alert-only-set / wildfire.alert-only-set: also on the combined antivirus and WildFire
 *   profile of SCM (securityprofiletype=virus / wildfire-analysis reach it), each its part
 * - SecurityRule::securityProfileGroup_obj(): a group set on a rule of a snippet in memory is found in 'All' (the
 *   statistics of a playbook that runs in memory counted such a rule as without profiles)
 * Synthetic: tests/input/SCM-import.xml with objects added here.
 *
 *   php tests/test_scm_plan_snippet_combined.php
 */
$repo = dirname( __DIR__ );
$dir = sys_get_temp_dir() . '/scmplan-' . getmypid();
mkdir( $dir, 0700, TRUE );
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

$doc = new DOMDocument();
$doc->load( $repo . '/tests/input/SCM-import.xml' );
$xp = new DOMXPath( $doc );
$add = function( string $path, string $xml ) use ( $doc, $xp ) {
    $f = $doc->createDocumentFragment();
    $f->appendXML( $xml );
    $xp->query( $path )->item( 0 )->appendChild( $f );
};
$all = "/config/devices/entry/container/entry[@name='All']";
$folder = "/config/devices/entry/container/entry[@name='Perimeter-FWs']";
$snippet = "/config/devices/entry/snippet/entry[@name='Panorama-Shared']";
$add( $all, '<profile-group><entry name="Alert-Only"/></profile-group><log-settings><profiles><entry name="default"><match-list><entry name="t"><log-type>traffic</log-type><filter>All Logs</filter><send-to-panorama>yes</send-to-panorama></entry></match-list></entry></profiles></log-settings>' );
$decoder = '';
foreach( array( 'ftp', 'http', 'http2', 'imap', 'pop3', 'smb', 'smtp' ) as $p )
    $decoder .= '<entry name="' . $p . '"><action>allow</action><wildfire-action>allow</wildfire-action></entry>';
$add( $folder, '<profile-group><entry name="Folder-Only"/></profile-group><profiles><virus-and-wildfire-analysis><entry name="combined-1"><decoder>' . $decoder . '</decoder></entry></virus-and-wildfire-analysis></profiles>' );
$doc->save( $dir . '/in.xml' );
$snippetRules = $xp->query( $snippet . "/*[self::pre-rulebase or self::post-rulebase]/security/rules/entry[action='allow']" )->length;

$run = function( string $in, string $out, string $args ) use ( $repo, $dir ): array {
    $log = array();
    exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' in=' . escapeshellarg( $dir . '/' . $in ) . ' out=' . escapeshellarg( $dir . '/' . $out ) . ' ' . $args . ' 2>&1', $log, $rc );
    $d = new DOMDocument();
    @$d->load( $dir . '/' . $out );
    return array( $rc, implode( "\n", $log ), new DOMXPath( $d ) );
};

// ---- the lookup
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';
PH::$args = array(); PH::$argv = array();
$pan = new BuckbeakConf();
ob_start();
$pan->load_from_domxml( $doc );
ob_end_clean();
$s = $pan->findSnippet( 'Panorama-Shared' );
$f = $pan->findContainer( 'Perimeter-FWs' );
eq( array( $s->securityProfileGroupStore->find( 'Alert-Only' ) === null, is_object( PH::findForLocation( $s, 'securityProfileGroupStore', 'Alert-Only' ) ), is_object( PH::findForLocation( $s, 'LogProfileStore', 'default' ) ) ),
    array( TRUE, TRUE, TRUE ), "snippet: a profile group and a log forwarding profile of 'All' are found (the store of the snippet alone does not find them)" );
eq( array( PH::findForLocation( $s, 'securityProfileGroupStore', 'Folder-Only' ), PH::findForLocation( $s, 'securityProfileGroupStore', 'no such group' ), PH::findForLocation( $s, 'securityProfileGroupStore', '' ) ),
    array( null, null, null ), 'snippet: a group that exists only in another folder is not found, nor an unknown or empty name' );
eq( array( is_object( PH::findForLocation( $f, 'securityProfileGroupStore', 'Folder-Only' ) ), is_object( PH::findForLocation( $f, 'securityProfileGroupStore', 'Alert-Only' ) ) ), array( TRUE, TRUE ),
    'folder: as before - its own objects and those of its parents' );

// a group set in memory (a playbook that runs in memory): the rule points to the group of 'All' at once
$memRule = null;
foreach( $s->securityRules->rules() as $r )
    if( $r->action() === 'allow' && $r->securityProfileType() === 'none' )
    {
        $memRule = $r;
        break;
    }
$memRule->setSecurityProfileGroup( 'Alert-Only' );
$inAll = $memRule->securityProfileGroup_obj();
$memRule->setSecurityProfileGroup( 'Folder-Only' );
// the object of the name before is not kept for another name: asked again through a second rule
$other = null;
foreach( $s->securityRules->rules() as $r )
    if( $r !== $memRule && $r->action() === 'allow' && $r->securityProfileType() === 'none' )
    {
        $other = $r;
        break;
    }
$other->setSecurityProfileGroup( 'Folder-Only' );
eq( array( is_object( $inAll ) && $inAll->name() === 'Alert-Only' && $inAll->owner->owner->name() === 'All', $other->securityProfileGroup_obj() ), array( TRUE, null ),
    "snippet rule, group set in memory: its group object is the one of 'All'; a group of another folder gives none" );

// ---- the rule actions
list( $rc, $log, $x ) = $run( 'in.xml', 'group.xml', "type=rule location=any 'actions=securityProfile-Group-Set:Alert-Only' 'filter=!(secprof is.set) and (action is.allow)'" );
eq( array( $rc, $x->query( $snippet . "//security/rules/entry[profile-setting/group/member='Alert-Only']" )->length, substr_count( $log, "'Alert-Only' not available" ) ), array( 0, $snippetRules, 0 ),
    "securityProfile-Group-Set: the " . $snippetRules . " allow rules of the snippet get the group of 'All'" );
list( $rc, $log, $x ) = $run( 'in.xml', 'log.xml', "type=rule location=any 'actions=logSetting-set:default' 'filter=!(logprof is.set)'" );
eq( array( $rc, $x->query( $snippet . "//security/rules/entry[log-setting='default']" )->length >= $snippetRules, substr_count( $log, "'default' not available" ) ), array( 0, TRUE, 0 ),
    "logSetting-set: the rules of the snippet get the log forwarding profile of 'All'" );
list( $rc, $log, $x ) = $run( 'in.xml', 'refused.xml', "type=rule location=any 'actions=securityProfile-Group-Set:Folder-Only' 'filter=!(secprof is.set) and (action is.allow)'" );
eq( array( $x->query( $snippet . "//security/rules/entry[profile-setting]" )->length, substr_count( $log, "'Folder-Only' not available" ) >= $snippetRules ), array( 0, TRUE ),
    'securityProfile-Group-Set: a group of another folder is still refused for a rule of the snippet' );

// ---- the combined profile
$values = function( DOMXPath $x ) use ( $folder ): array {
    $out = array();
    foreach( array( 'action', 'wildfire-action' ) as $field )
    {
        $v = array();
        foreach( $x->query( $folder . "/profiles/virus-and-wildfire-analysis/entry[@name='combined-1']/decoder/entry/" . $field ) as $e )
            $v[$e->textContent] = TRUE;
        $out[$field] = implode( ',', array_keys( $v ) );
    }
    $out['rules'] = $x->query( $folder . "/profiles/virus-and-wildfire-analysis/entry[@name='combined-1']/rules/entry" )->length;
    return $out;
};
list( $rc, $log, $x ) = $run( 'in.xml', 'av.xml', "type=securityprofile location=any securityprofiletype=virus actions=virus.alert-only-set" );
eq( array( $rc ) + $values( $x ), array( 0, 'action' => 'alert', 'wildfire-action' => 'alert', 'rules' => 0 ), 'virus.alert-only-set: the decoders of the combined profile are set to alert; its WildFire rules are left alone' );
list( $rc, $log, $x ) = $run( 'in.xml', 'wf.xml', "type=securityprofile location=any securityprofiletype=wildfire-analysis actions=wildfire.alert-only-set" );
$v = $values( $x );
eq( array( $rc, $v['action'], $v['rules'] >= 1 ), array( 0, 'allow', TRUE ), 'wildfire.alert-only-set: the combined profile gets its WildFire rule; the decoders are left alone' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
