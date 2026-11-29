<?php
/**
 * The static predefined security profile stores belong to the configuration they were made for:
 *   - a playbook runs its steps in one process (no subprocess): each step loads the configuration again and the one of
 *     the step before is cleaned up (its stores null). The predefined stores kept the old configuration as owner -
 *     actions=clone-predefined-and-change-references died at the predefined URL filtering profile
 *     ("Call to a member function cloneSecurityProfile() on null"), in every release up to 2.1.63 and alpha
 *   - now a store of another configuration is made again for the new one (with its PAN-OS version)
 *
 *   cd tests && php test_predefined_store_owner.php
 *
 * Synthetic configuration and playbook made at runtime. Exit code 0 = all passed.
 */

$here = dirname(__FILE__);
$cli = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($here . '/../utils/pan-os-php.php');
$work = sys_get_temp_dir() . '/pan-os-php-test-predefined-owner-' . getmypid();
@mkdir( $work, 0700, TRUE );

$failed = array();
$checks = 0;

function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode($expected) . "\n      got      " . json_encode($actual);
    else
        print "ok   " . $msg . "\n";
}

// a firewall whose rule uses the predefined profiles 'default' of every type
$profiles = '<virus><member>default</member></virus><spyware><member>default</member></spyware><vulnerability><member>default</member></vulnerability>'
    . '<url-filtering><member>default</member></url-filtering><file-blocking><member>basic file blocking</member></file-blocking><wildfire-analysis><member>default</member></wildfire-analysis>';
$xml = '<?xml version="1.0"?><config version="11.2.0" urldb="paloaltonetworks" detail-version="11.2.0"><mgt-config><users/></mgt-config><shared/>'
    . '<devices><entry name="localhost.localdomain"><deviceconfig><system><hostname>fw</hostname></system></deviceconfig><vsys><entry name="vsys1"><profiles/>'
    . '<rulebase><security><rules><entry name="r1"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source>'
    . '<destination><member>any</member></destination><source-user><member>any</member></source-user><category><member>any</member></category>'
    . '<application><member>any</member></application><service><member>application-default</member></service><action>allow</action>'
    . '<profile-setting><profiles>' . $profiles . '</profiles></profile-setting></entry></rules></security></rulebase><zone/></entry></vsys></entry></devices></config>';
file_put_contents( $work . '/in.xml', $xml );

// two steps in one process: the first loads the configuration (and its predefined stores), the second clones
$playbook = array( 'command' => array(
    array( 'type' => 'rule', 'actions' => 'actions=display', 'location' => 'location=any' ),
    array( 'type' => 'securityprofile', 'actions' => 'actions=clone-predefined-and-change-references', 'location' => 'location=any',
        'securityprofiletype' => 'securityprofiletype=predefined-virus,predefined-spyware,predefined-vulnerability,predefined-file-blocking,predefined-url-filtering,predefined-wildfire-analysis' ),
) );
file_put_contents( $work . '/pb.json', json_encode( $playbook ) );

$out = $work . '/out.xml';
exec( 'cd ' . escapeshellarg( $work ) . ' && ' . $cli . ' type=playbook json=pb.json in=in.xml out=' . escapeshellarg( $out ) . ' stagename=stage/step- 2>&1', $o, $rc );
eq( array( $rc, count( preg_grep( '/Fatal|cloneSecurityProfile\(\) on null/', $o ) ) ), array( 0, 0 ),
    'playbook in one process: clone-predefined-and-change-references after another step runs through' );

$names = array();
if( file_exists( $out ) )
{
    $doc = new DOMDocument();
    $doc->load( $out );
    foreach( ( new DOMXPath( $doc ) )->query( '//profiles/*/entry' ) as $e )
        if( substr( $e->getAttribute( 'name' ), -11 ) === '_predefined' )
            $names[] = $e->parentNode->nodeName . '/' . $e->getAttribute( 'name' );
}
sort( $names );
eq( $names, array( 'file-blocking/basic file blocking_predefined', 'spyware/default_predefined', 'url-filtering/default_predefined',
    'virus/default_predefined', 'vulnerability/default_predefined', 'wildfire-analysis/default_predefined' ),
    'every predefined profile the rule uses is cloned (also url-filtering)' );

// in one process: a store of another configuration is made again for the new one
require_once $here . '/../lib/pan_php_framework.php';
$a = new PANConf();
$sa = SecurityProfileStore::getUrlFilteringPredefinedStore( $a );
$b = new PANConf();
$sb = SecurityProfileStore::getUrlFilteringPredefinedStore( $b );
eq( array( $sa->owner === $a, $sb->owner === $b, SecurityProfileStore::getUrlFilteringPredefinedStore( $b ) === $sb ), array( TRUE, TRUE, TRUE ),
    'the predefined store belongs to the configuration that asks for it; the same configuration gets the same store' );

array_map( 'unlink', glob( $work . '/stage/*' ) ?: array() );
@rmdir( $work . '/stage' );
array_map( 'unlink', glob( $work . '/*' ) ?: array() );
@rmdir( $work );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
if( count( $failed ) )
{
    foreach( $failed as $m ) print " - " . $m . "\n";
    exit( 1 );
}
exit( 0 );
