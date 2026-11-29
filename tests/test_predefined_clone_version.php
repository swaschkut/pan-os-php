<?php
/**
 * The predefined security profiles get the elements of the PAN-OS version of the configuration (B1):
 *   - a firewall loads them when its version is known (PANConf::load_from_domxml()), as Panorama - before they were
 *     loaded in the constructor with no version, got the elements of the newest one, and
 *     actions=clone-predefined-and-change-references copied them into a 10.2 / 11.1 configuration (advanced DNS
 *     categories from 11.2, VP inline cloud analysis from 11.0) - a commit would fail there
 *   - a PANConf built without loading still has its predefined stores (first SecurityProfileStore::getPredefinedStore())
 *
 *   cd tests && php test_predefined_clone_version.php
 *
 * Synthetic configurations made at runtime. Exit code 0 = all passed.
 */

$here = dirname(__FILE__);
$cli = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($here . '/../utils/pan-os-php.php');
$work = sys_get_temp_dir() . '/pan-os-php-test-predefined-clone-' . getmypid();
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

$rule = '<entry name="r1"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source>'
    . '<destination><member>any</member></destination><source-user><member>any</member></source-user><category><member>any</member></category>'
    . '<application><member>any</member></application><service><member>application-default</member></service><action>allow</action>'
    . '<profile-setting><profiles><spyware><member>default</member></spyware><vulnerability><member>default</member></vulnerability></profiles></profile-setting></entry>';

function config( $kind, $version )
{
    global $rule;
    $head = '<?xml version="1.0"?><config version="' . $version . '" urldb="paloaltonetworks" detail-version="' . $version . '"><mgt-config><users/></mgt-config>';
    if( $kind == 'fw' )
        return $head . '<shared/><devices><entry name="localhost.localdomain"><deviceconfig><system><hostname>fw</hostname></system></deviceconfig>'
            . '<vsys><entry name="vsys1"><profiles/><rulebase><security><rules>' . $rule . '</rules></security></rulebase><zone/></entry></vsys></entry></devices></config>';
    return $head . '<shared><profiles/></shared><devices><entry name="localhost.localdomain"><device-group><entry name="dg1"><pre-rulebase><security><rules>'
        . $rule . '</rules></security></pre-rulebase><devices/></entry></device-group></entry></devices>'
        . '<readonly><devices><entry name="localhost.localdomain"><device-group><entry name="dg1"><id>11</id></entry></device-group></entry></devices></readonly></config>';
}

/** the clone of the predefined 'default' profiles: which version dependent elements it has */
function cloned( $kind, $version )
{
    global $cli, $work;
    $in = $work . '/' . $kind . '-' . $version . '.xml';
    $out = $work . '/' . $kind . '-' . $version . '-out.xml';
    file_put_contents( $in, config( $kind, $version ) );
    exec( $cli . ' type=securityprofile in=' . escapeshellarg( $in ) . ' out=' . escapeshellarg( $out ) . ' actions=clone-predefined-and-change-references location=any 2>&1', $o, $rc );
    if( $rc !== 0 || !file_exists( $out ) )
        return array( 'error' => $rc, 'log' => implode( "\n", array_slice( $o, -5 ) ) );
    $doc = new DOMDocument();
    $doc->load( $out );
    $x = new DOMXPath( $doc );
    $p = "//profiles/%s/entry[@name='default_predefined']";
    return array(
        'spyware clone' => $x->query( sprintf( $p, 'spyware' ) )->length,
        'advanced DNS' => $x->query( sprintf( $p, 'spyware' ) . '/botnet-domains/advanced-dns-security-categories' )->length,
        'DNS categories' => $x->query( sprintf( $p, 'spyware' ) . '/botnet-domains/dns-security-categories' )->length,
        'VP inline cloud analysis' => $x->query( sprintf( $p, 'vulnerability' ) . '/mica-engine-vulnerability-enabled' )->length
            + $x->query( sprintf( $p, 'vulnerability' ) . '/cloud-inline-analysis' )->length,
    );
}

// version => array( advanced DNS (from 11.2), VP inline cloud analysis (from 11.0) )
foreach( array( '10.2.0' => array( 0, 0 ), '11.1.0' => array( 0, 2 ), '11.2.0' => array( 1, 2 ), '12.1.0' => array( 1, 2 ) ) as $version => $want )
    foreach( array( 'fw', 'panorama' ) as $kind )
    {
        $r = cloned( $kind, $version );
        eq( array( $r['spyware clone'] ?? $r, $r['DNS categories'] ?? null, $r['advanced DNS'] ?? null, $r['VP inline cloud analysis'] ?? null ),
            array( 1, 1, $want[0], $want[1] ),
            $kind . ' ' . $version . ': the clone of the predefined profiles has the elements of this version (advanced DNS from 11.2, VP inline cloud analysis from 11.0)' );
    }

// a PANConf built without loading a configuration: the predefined stores are there when they are asked for
require_once $here . '/../lib/pan_php_framework.php';
$pan = new PANConf();
$store = SecurityProfileStore::getPredefinedStore( $pan, 'AntiSpywareProfileStore' );
eq( array( is_object( $store ), is_object( $store ) ? count( $store->getAll() ) > 0 : null ), array( TRUE, TRUE ),
    'a PANConf without a loaded configuration: the predefined profiles are loaded when they are asked for' );

array_map( 'unlink', glob( $work . '/*' ) ?: array() );
@rmdir( $work );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
if( count( $failed ) )
{
    foreach( $failed as $m ) print " - " . $m . "\n";
    exit( 1 );
}
exit( 0 );
