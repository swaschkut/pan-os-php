<?php
/**
 * The predefined service objects (service-http / service-https, ServiceStore::getPredefinedStore()), EDLs and regions
 * belong to the configuration that asks for them:
 *   - a playbook runs its steps in one process (no subprocess): each step loads the configuration again. The store of
 *     the predefined services kept the configuration of the first step as owner - a step with
 *     filter=(location is.child.of <device group>) after any other step ended with "location ... was not found.
 *     Available locations: shared" (found by the type playbooks of the release validation)
 *   - now every configuration has its own store, owned by the configuration itself (the objects are at its top)
 *
 *   cd tests && php test_predefined_service_store.php
 *
 * Synthetic playbook made at runtime, configuration of tests/input. Exit code 0 = all passed.
 */

$here = dirname(__FILE__);
$cli = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($here . '/../utils/pan-os-php.php');
$work = sys_get_temp_dir() . '/pan-os-php-test-predefined-service-' . getmypid();
@mkdir( $work . '/stage', 0700, TRUE );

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

// two steps in one process: any step, then a location filter on a device group
$playbook = array( 'command' => array(
    array( 'type' => 'service', 'location' => 'location=any', 'filter' => 'filter=(location is shared)', 'actions' => 'actions=display' ),
    array( 'type' => 'service', 'location' => 'location=any', 'filter' => 'filter=(location is.child.of Datacenter-Firewalls)', 'actions' => 'actions=display' ),
) );
file_put_contents( $work . '/pb.json', json_encode( $playbook ) );
exec( 'cd ' . escapeshellarg( $work ) . ' && ' . $cli . ' type=playbook json=pb.json in=' . escapeshellarg( $here . '/input/panorama-8.0.xml' )
    . ' out=' . escapeshellarg( $work . '/out.xml' ) . ' stagename=stage/step- 2>&1', $o, $rc );
eq( array( $rc, count( preg_grep( '/was not found\. Available locations/', $o ) ), count( preg_grep( "/objects processed in DG 'Datacenter-Firewalls'/", $o ) ) > 0 ),
    array( 0, 0, TRUE ), 'playbook in one process: a location filter on a device group after another step runs through (service)' );
$playbook['command'][0]['type'] = $playbook['command'][1]['type'] = 'edl';
file_put_contents( $work . '/pb.json', json_encode( $playbook ) );
$o = array();
exec( 'cd ' . escapeshellarg( $work ) . ' && ' . $cli . ' type=playbook json=pb.json in=' . escapeshellarg( $here . '/input/panorama-8.0.xml' )
    . ' out=' . escapeshellarg( $work . '/out.xml' ) . ' stagename=stage/step- 2>&1', $o, $rc );
eq( array( $rc, count( preg_grep( '/was not found\. Available locations/', $o ) ) ), array( 0, 0 ), 'the same with the predefined EDLs (type=edl)' );

// in one process: two configurations, each with its own store of predefined services
require_once $here . '/../lib/pan_php_framework.php';
PH::$args = array(); PH::$argv = array();
$load = function() use ( $here ) {
    $c = new PanoramaConf();
    $c->load_from_file( $here . '/input/panorama-8.0.xml' );
    return $c;
};
$a = $load();
$b = $load();
$dgA = $a->findDeviceGroup( 'Datacenter-Firewalls' );
$sa = ServiceStore::getPredefinedStore( $dgA );
$sb = ServiceStore::getPredefinedStore( $b );
$http = $b->findDeviceGroup( 'Datacenter-Firewalls' )->serviceStore->find( 'service-http' );
eq( array( $sa->owner === $a, $sb->owner === $b, $sa !== $sb, ServiceStore::getPredefinedStore( $a ) === $sa, ServiceStore::getPredefinedStore() === $sa ),
    array( TRUE, TRUE, TRUE, TRUE, TRUE ),
    'the store belongs to the configuration (a device group asks: its configuration); the same configuration gets the same store again; without a configuration: the one there is' );
eq( array( $http !== null && $http->owner === $sb, $http !== null && $http->isPredefined(), $sa->find( 'service-https' )->isPredefined(), $a->serviceStore->isPredefinedStore() ),
    array( TRUE, TRUE, TRUE, FALSE ), 'find() of a store of the second configuration: the predefined object of its own store; both stores are predefined, a store of the configuration is not' );
eq( PH::locationChain( $http )['root'] ?? null, $b, 'the location of a predefined service is the top of its own configuration' );

// the same for the predefined EDLs and regions
$ea = EDLStore::getPredefinedStore( $dgA ); $eb = EDLStore::getPredefinedStore( $b );
$ra = AddressStore::getPredefinedRegionStore( $a ); $rb = AddressStore::getPredefinedRegionStore( $b->findDeviceGroup( 'Datacenter-Firewalls' ) );
eq( array( $ea->owner === $a, $eb->owner === $b, $ea->isPredefinedStore() && $eb->isPredefinedStore(), EDLStore::getPredefinedStore( $a ) === $ea, $a->EDLStore->isPredefinedStore(),
        $ra->owner === $a, $rb->owner === $b, $ra->isPredefinedRegionStore() && $rb->isPredefinedRegionStore(), $a->addressStore->isPredefinedRegionStore() ),
    array( TRUE, TRUE, TRUE, TRUE, FALSE, TRUE, TRUE, TRUE, FALSE ), 'predefined EDLs and regions: one store per configuration as well' );

array_map( 'unlink', glob( $work . '/stage/*' ) ?: array() );
@unlink( $work . '/out.xml' );
@unlink( $work . '/pb.json' );
@rmdir( $work . '/stage' );
@rmdir( $work );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    print "FAIL " . $f . "\n";
exit( count( $failed ) ? 1 : 0 );
