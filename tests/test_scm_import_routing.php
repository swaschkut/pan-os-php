<?php
/**
 * SCM import (type=scm-export-xml, config viewer): interfaces with their subinterfaces, interface management profiles,
 * logical routers, routing profiles (BGP, route maps, lists) and authentication profiles in the XML, at the places of
 * PAN-OS; the pan-os-php types read them. Synthetic data.
 *
 *   php tests/test_scm_import_routing.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/tests/scm_test_export.php';
$checks = 0;
$failed = array();
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok   " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
        $failed[] = " - " . $what . "\n      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got );
}
$dir = sys_get_temp_dir() . '/scmrouting-' . getmypid();
mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$export = $dir . '/export';
scmTestWriteExport( $export );
$w = function( string $file, array $data ) use ( $export ) {
    foreach( $data as $i => $o )
        $data[$i] = $o + array( 'id' => 'id-' . $file . '-' . $i, 'folder' => 'OBJ' );
    file_put_contents( $export . '/config/folders/OBJ/' . $file . '.json', json_encode( array( 'container' => 'OBJ', 'data' => $data ) ) );
};
$e = new stdClass();
$w( '38_interface-management-profiles', array( array( 'name' => 'mgmt-ping', 'ping' => TRUE, 'https' => TRUE, 'ssh' => FALSE, 'permitted_ip' => array( array( 'name' => '192.0.2.0/24' ) ) ) ) );
$w( '42_ethernet-interfaces', array(
    array( 'name' => 'ethernet1/1', 'comment' => 'outside', 'layer3' => array( 'ip' => array( array( 'name' => '203.0.113.2/30' ) ), 'mtu' => 1400, 'interface_management_profile' => 'mgmt-ping' ) ),
    array( 'name' => 'ethernet1/2', 'layer3' => $e ),
    array( 'name' => '$lan', 'default_value' => 'ethernet1/3', 'layer3' => array( 'dhcp_client' => array( 'enable' => TRUE ) ) ),
    array( 'name' => 'ethernet1/4', 'aggregate_group' => 'ae1' ), array( 'name' => 'ethernet1/5', 'layer2' => array( 'lldp' => array( 'enable' => FALSE ) ) ) ) );
$w( '43_aggregate-interfaces', array( array( 'name' => 'ae1', 'layer3' => array( 'lacp' => array( 'enable' => TRUE, 'mode' => 'active' ) ) ) ) );
$w( '44_layer2-subinterfaces', array( array( 'name' => 'ethernet1/5.20', 'parent_interface' => 'ethernet1/5', 'vlan_tag' => '20' ) ) );
$w( '45_layer3-subinterfaces', array( array( 'name' => 'ethernet1/2.100', 'parent_interface' => 'ethernet1/2', 'tag' => 100, 'ip' => array( array( 'name' => '10.1.0.1/24' ) ) ),
    array( 'name' => 'ae1.200', 'parent_interface' => 'ae1', 'tag' => 200, 'ip' => array( '10.2.0.1/24' ) ),
    // the parent is not in this folder
    array( 'name' => 'ethernet1/9.5', 'parent_interface' => 'ethernet1/9', 'tag' => 5 ) ) );
$w( '46_loopback-interfaces', array( array( 'name' => 'loopback.1', 'ip' => array( array( 'name' => '10.255.0.1/32' ) ) ) ) );
$w( '48_vlan-interfaces', array( array( 'name' => 'vlan.20', 'ip' => array( array( 'name' => '10.20.0.1/24' ) ) ) ) );
$w( '52_route-prefix-lists', array( array( 'name' => 'pl-lan', 'type' => array( 'ipv4' => array( 'ipv4_entry' => array( array( 'name' => 10, 'action' => 'permit',
    'prefix' => array( 'entry' => array( 'network' => '10.0.0.0/8', 'less_than_or_equal' => 24 ) ) ) ) ) ) ) ) );
$w( '55_bgp-route-maps', array( array( 'name' => 'rm-in', 'route_map' => array( array( 'name' => 10, 'action' => 'permit' ) ) ) ) );
$w( '56_bgp-route-map-redistributions', array( array( 'name' => 'rm-redist', 'connected_static' => array( 'bgp' => array( 'route_map' => array( array( 'name' => 10, 'action' => 'permit',
    'set' => array( 'metric' => array( 'value' => 50, 'action' => 'set' ), 'regular_community' => array( '65000:1' ) ) ) ) ) ) ) ) );
$w( '57_bgp-address-family-profiles', array( array( 'name' => 'af-1', 'ipv4' => array( 'unicast' => array( 'enable' => TRUE, 'remove_private_AS' => array( 'replace_AS' => $e ),
    'maximum_prefix' => array( 'num_prefixes' => 500, 'action' => array( 'warning_only' => $e ) ) ) ) ) ) );
$w( '58_bgp-authentication-profiles', array( array( 'name' => 'bgp-auth', 'secret' => '-AQ==synthetic' ) ) );
$w( '60_bgp-redistribution-profiles', array( array( 'name' => 'redist-1', 'ipv4' => array( 'unicast' => array( 'connected' => array( 'enable' => TRUE, 'route_map' => 'rm-redist' ) ) ) ) ) );
$w( '62_logical-routers', array( array( 'name' => 'lr-1', 'routing_stack' => 'advanced', 'vrf' => array( array( 'name' => 'default', 'interface' => array( 'ethernet1/1', 'ethernet1/2.100', '$lan' ),
    'routing_table' => array( 'ip' => array( 'static_route' => array( array( 'name' => 'default-route', 'destination' => '0.0.0.0/0', 'interface' => 'ethernet1/1', 'metric' => 10,
        'nexthop' => array( 'ip_address' => '203.0.113.1' ) ) ) ) ),
    'bgp' => array( 'enable' => TRUE, 'router_id' => '10.255.0.1', 'local_as' => '65000', 'peer_group' => array( array( 'name' => 'pg-1', 'enable' => TRUE, 'type' => array( 'ebgp' => $e ),
        'address_family' => array( 'ipv4' => 'af-1' ), 'peer' => array( array( 'name' => 'peer-1', 'enable' => TRUE, 'peer_as' => '65001', 'peer_address' => array( 'ip' => '203.0.113.1' ),
            'local_address' => array( 'interface' => 'ethernet1/1', 'ip' => '203.0.113.2/30' ), 'inherit' => array( 'yes' => $e ) ) ) ) ) ) ) ) ) ) );
$w( '16_authentication-profiles', array( array( 'name' => 'auth-ldap', 'allow_list' => array( 'all' ), 'user_domain' => 'example', 'lockout' => array( 'failed_attempts' => 5 ),
    'method' => array( 'ldap' => array( 'server_profile' => 'ldap-1', 'login_attribute' => 'sAMAccountName' ) ), 'multi_factor_auth' => array( 'mfa_enable' => FALSE ) ) ) );
// SD-WAN: only the places of attached snippets, no rules
file_put_contents( $export . '/config/folders/OBJ/91_sdwan-rules-pre.json', json_encode( array( 'container' => 'OBJ', 'data' => array(
    array( 'id' => 'sd-1', 'name' => 'snip-obj', 'folder' => 'OBJ', 'snippet_ref' => 'snip-obj' ), array( 'count' => 0 ) ) ) ) );

$run = function( string $args ) use ( $repo, $dir ) {
    $out = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $args . ' 2>&1', $out, $rc );
    return array( $rc, implode( "\n", $out ) );
};
list( $rc, $log ) = $run( 'type=scm-export-xml in=scm-export://' . escapeshellarg( $export ) . ' out=out.xml' );
eq( array( $rc, strpos( $log, 'type not converted' ), strpos( $log, 'sdwan-rules' ), (bool)preg_match( '/ 0 type\(s\) not or not completely/', $log ) || strpos( $log, 'not or not completely' ) === FALSE ),
    array( 0, FALSE, FALSE, TRUE ), 'the conversion works, every type is complete; places of snippets are no SD-WAN rules' );
if( preg_match_all( '/^\s+x .*$/m', $log, $m ) )
    echo implode( "\n", $m[0] ) . "\n";
$doc = new DOMDocument();
$doc->load( $dir . '/out.xml' );
$xp = new DOMXPath( $doc );
$O = "//container/entry[@name='OBJ']/";
$N = $O . "devices/entry[@name='localhost.localdomain']/network/";
$t = function( string $path ) use ( $xp ) {
    $l = array();
    foreach( $xp->query( $path ) as $n )
        $l[] = $n instanceof DOMAttr ? $n->value : $n->textContent;
    return $l;
};
eq( array( $t( $N . "profiles/interface-management-profile/entry/ping" ), $t( $N . "profiles/interface-management-profile/entry/ssh" ), $t( $N . "profiles/interface-management-profile/entry/permitted-ip/entry/@name" ) ),
    array( array( 'yes' ), array( 'no' ), array( '192.0.2.0/24' ) ), 'interface management profile' );
$i = $N . 'interface/ethernet/entry';
eq( array( $t( $i . '/@name' ), $t( $i . "[@name='ethernet1/1']/layer3/ip/entry/@name" ), $t( $i . "[@name='ethernet1/1']/layer3/mtu" ), $t( $i . "[@name='\$lan']/default-value" ), $t( $i . "[@name='ethernet1/4']/aggregate-group" ) ),
    array( array( 'ethernet1/1', 'ethernet1/2', '$lan', 'ethernet1/4', 'ethernet1/5', 'ethernet1/9' ), array( '203.0.113.2/30' ), array( '1400' ), array( 'ethernet1/3' ), array( 'ae1' ) ), 'ethernet interfaces' );
eq( array( $t( $i . "[@name='ethernet1/2']/layer3/units/entry[@name='ethernet1/2.100']/tag" ), $t( $N . "interface/aggregate-ethernet/entry[@name='ae1']/layer3/units/entry[@name='ae1.200']/ip/entry/@name" ),
    $t( $i . "[@name='ethernet1/5']/layer2/units/entry/tag" ), $t( $i . "[@name='ethernet1/9']/layer3/units/entry/@name" ), $t( '//parent-interface' ) ),
    array( array( '100' ), array( '10.2.0.1/24' ), array( '20' ), array( 'ethernet1/9.5' ), array() ), 'subinterfaces below their parent (ethernet, aggregate, layer 2, parent not in the folder)' );
eq( array( $t( $N . 'interface/loopback/units/entry/ip/entry/@name' ), $t( $N . 'interface/vlan/units/entry/@name' ) ), array( array( '10.255.0.1/32' ), array( 'vlan.20' ) ), 'loopback and VLAN interface' );
$p = $N . 'routing-profile/';
eq( array( $t( $p . "filters/prefix-list/entry/type/ipv4/ipv4-entry/entry[@name='10']/prefix/entry/network" ), $t( $p . 'filters/route-maps/bgp/bgp-entry/entry/@name' ),
    $t( $p . 'filters/route-maps/redistribution/redist-entry/entry/connected-static/bgp/route-map/entry/set/regular-community/member' ), $t( $p . 'bgp/redistribution-profile/entry/ipv4/unicast/connected/route-map' ),
    $t( $p . 'bgp/auth-profile/entry/secret' ) ), array( array( '10.0.0.0/8' ), array( 'rm-in' ), array( '65000:1' ), array( 'rm-redist' ), array( '-AQ==synthetic' ) ), 'prefix list, route maps, BGP redistribution and authentication profile' );
eq( array( $t( $p . 'bgp/address-family-profile/entry/ipv4/unicast/maximum-prefix/num_prefixes' ), $xp->query( $p . 'bgp/address-family-profile/entry/ipv4/unicast/remove-private-AS/replace-AS' )->length,
    $t( $p . 'bgp/address-family-profile/entry/ipv4/unicast/enable' ) ), array( array( '500' ), 1, array( 'yes' ) ), 'BGP address family profile, the tag names of PAN-OS' );
$r = $N . "logical-router/entry[@name='lr-1']/vrf/entry[@name='default']/";
eq( array( $t( $r . 'interface/member' ), $t( $r . 'routing-table/ip/static-route/entry/nexthop/ip-address' ), $t( $r . 'bgp/local-as' ), $t( $r . 'bgp/peer-group/entry/peer/entry/peer-as' ),
    $xp->query( $r . 'bgp/peer-group/entry/peer/entry/inherit/yes' )->length ),
    array( array( 'ethernet1/1', 'ethernet1/2.100', '$lan' ), array( '203.0.113.1' ), array( '65000' ), array( '65001' ), 1 ), 'logical router: interfaces, static route, BGP peer' );
eq( array( $t( $O . "authentication-profile/entry[@name='auth-ldap']/method/ldap/server-profile" ), $t( $O . 'authentication-profile/entry/allow-list/member' ), $t( $O . 'authentication-profile/entry/multi-factor-auth/mfa-enable' ) ),
    array( array( 'ldap-1' ), array( 'all' ), array( 'no' ) ), 'authentication profile' );
eq( $xp->query( $N . '/id|' . $N . '/folder|' . $O . 'authentication-profile/entry/id' )->length, 0, 'no SCM id / folder in the entries' );

// the types of pan-os-php (config viewer) read them
foreach( array( 'interface' => array( 'ethernet1/1', 'ethernet1/2.100', 'ae1.200', 'loopback.1', 'vlan.20' ), 'routing' => array( 'lr-1' ), 'static-route' => array( 'default-route' ),
    'interface-management-profile' => array( 'mgmt-ping' ) ) as $type => $names )
{
    list( $rc, $o ) = $run( 'type=' . $type . ' in=out.xml location=OBJ actions=display' );
    eq( array( $rc, array_values( array_filter( $names, function( $n ) use ( $o ) { return strpos( $o, "'" . $n . "'" ) === FALSE && strpos( $o, $n ) === FALSE; } ) ) ), array( 0, array() ), 'type=' . $type . ' shows them' );
    if( $rc !== 0 )
        echo substr( $o, -1500 ) . "\n";
}
echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n" . implode( "\n", $failed ) . ( count( $failed ) ? "\n" : '' );
exit( count( $failed ) ? 1 : 0 );
