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
 * Exceptions of a plan (SCMPrismaAccessSync): what a sync leaves alone - built-in for two different tenants (portal
 * name, mobile user IP pools, Cloud Identity Engine ids, SPN name) and the rules of an exceptions file: a whole entry,
 * or single fields that keep the value of the target. Synthetic exports only.
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/develop/sase/scm/lib/SCMPrismaAccessSync.php';
PH::$useExceptions = TRUE;

$dir = sys_get_temp_dir() . '/scmexc-' . getmypid();
$export = function( $tsg, array $eps ) use ( $dir ) {
    $d = $dir . '/' . $tsg . '/20261228-100000'; $list = array(); $areas = array();
    foreach( $eps as $e )
    {
        list( $area, $order, $name, $data, $url ) = $e;
        if( !is_dir( $d . '/' . $area ) )
            mkdir( $d . '/' . $area, 0700, TRUE );
        $f = sprintf( '%s/%02d_%s.json', $area, $order, $name );
        file_put_contents( $d . '/' . $f, json_encode( array( 'endpoint' => $name, 'area' => $area, 'status' => 'ok', 'data' => $data ) ) );
        $list[] = array( 'area' => $area, 'order' => $order, 'name' => $name, 'file' => $f, 'status' => 'ok', 'count' => isset( $data[0] ) ? count( $data ) : 1, 'url' => $url );
        $areas[$area] = 1;
    }
    file_put_contents( $d . '/manifest.json', json_encode( array( 'format_version' => 8, 'tsg_id' => $tsg, 'areas' => array_keys( $areas ), 'created_at' => '2026-12-28T10:00:00+01:00', 'endpoints' => $list ) ) );
    return $d;
};
$tenant = function( $tsg, $portal, $pool, $cie, $spn, $agent, array $subnets, $bgp, array $extraRn = array() ) use ( $export ) {
    return $export( $tsg, array(
        array( 'mobile-users', 1, 'mobile-agent-infrastructure-settings', array( array( 'name' => $portal . '.gpcloudservice.example', 'portal_hostname' => array( 'default_domain' => array( 'hostname' => $portal ) ),
            'ip_pools' => array( array( 'name' => 'worldwide', 'ip_pool' => array( $pool ) ) ), 'dns_servers' => array( array( 'name' => 'worldwide', 'dns_suffix' => array( 'corp.example' ) ) ) ) ),
            '/sse/config/v1/mobile-agent/infrastructure-settings' ),
        array( 'mobile-users', 2, 'mobile-agent-global-settings', array( array( 'agent_version' => $agent ) ), '/sse/config/v1/mobile-agent/global-settings' ),
        array( 'mobile-users', 3, 'authentication-profiles', array( array( 'id' => 'p-' . $tsg, 'name' => 'CIE', 'folder' => 'Mobile Users', 'user_domain' => 'corp',
            'method' => array( 'cloud' => array( 'region' => array( 'tenant' => array( 'tenant_id' => $cie, 'profile' => array( 'profile_id' => 'prof-' . $cie ) ) ) ) ) ) ),
            '/config/identity/v1/authentication-profiles' ),
        array( 'remote-networks', 7, 'remote-networks', array_merge( array( array( 'id' => 'r-' . $tsg, 'name' => 'RN-1', 'folder' => 'Remote Networks', 'region' => 'eu-central-1', 'spn_name' => $spn,
            'subnets' => $subnets, 'protocol' => array( 'bgp' => array( 'enable' => TRUE, 'peer_as' => $bgp ) ) ) ), $extraRn ), '/sse/config/v1/remote-networks' ),
    ) );
};
$a = $tenant( '1111111111', 'acme', '100.64.0.0/10', 'cie-a', 'europe-central-apple', '6.3.3-2', array( '10.1.0.0/24', '10.2.0.0/24' ), '65001',
    array( array( 'id' => 'r2', 'name' => 'RN-NEW', 'folder' => 'Remote Networks', 'region' => 'eu-central-1', 'spn_name' => 'europe-central-apple', 'subnets' => array( '10.9.0.0/24' ) ),
        array( 'id' => 'r3', 'name' => 'LAB-1', 'folder' => 'Remote Networks', 'region' => 'eu-central-1', 'spn_name' => 'europe-central-apple', 'subnets' => array( '10.8.0.0/24' ) ) ) );
$b = $tenant( '2222222222', 'acme-b', '100.96.0.0/11', 'cie-b', 'europe-central-pear', '6.3.3-1', array( '10.1.0.0/24' ), '65002' );

$c = new SCMPrismaAccessCompare( $a, $b );
$c->run();
$diff = $c->write( $dir . '/cmp' );
$plan = function( array $opt = array() ) use ( $diff ) {
    return ( new SCMPrismaAccessSync( $diff, $opt + array( 'source' => 'left', 'cross_tenant' => TRUE ) ) )->buildPlans()[0];
};
$op = function( array $plan, $endpoint, $name ) {
    foreach( $plan['operations'] as $o )
        if( $o['endpoint'] === $endpoint && $o['name'] === $name )
            return $o;
    return null;
};
$checks = 0; $failed = array();
$eq = function( $got, $want, $msg ) use ( &$checks, &$failed ) {
    $checks++; $ok = $got === $want;
    print ( $ok ? "ok   " : "FAIL " ) . $msg . ( $ok ? "" : "\n     got:  " . json_encode( $got ) . "\n     want: " . json_encode( $want ) ) . "\n";
    if( !$ok ) $failed[] = $msg;
};
$has = function( $text, $part ) { return is_string( $text ) && strpos( $text, $part ) !== FALSE; };

// 1) two tenants, no rules of the caller: the built-in exceptions
$p = $plan();
$infra = $op( $p, 'mobile-agent-infrastructure-settings', '_' );
$auth = $op( $p, 'authentication-profiles', 'CIE' );
$rn = $op( $p, 'remote-networks', 'RN-1' );
$new = $op( $p, 'remote-networks', 'RN-NEW' );
$ver = $op( $p, 'mobile-agent-global-settings', '_' );
$eq( array( $has( $infra['blocked'], 'built-in exception' ), $has( $infra['blocked'], 'only fields that keep the value of the target differ' ) ), array( TRUE, TRUE ),
    'portal name and mobile user IP pools are the only differences: the settings are not sent' );
$eq( array( $has( $auth['blocked'], 'built-in exception' ) ), array( TRUE ), 'an authentication profile that differs only in the Cloud Identity Engine ids is not sent' );
$eq( array( $rn['blocked'], $rn['body']['spn_name'], $rn['body']['subnets'], $rn['body']['protocol']['bgp']['peer_as'], $rn['reason'], $rn['excepted_fields'] ?? null,
        $has( implode( ' ', $rn['notes'] ), 'spn_name keeps the value of the target' ) ),
    array( null, 'europe-central-pear', array( '10.1.0.0/24', '10.2.0.0/24' ), '65001', 'changed: protocol.bgp.peer_as, subnets', array( 'spn_name' ), TRUE ),
    'a remote network with other changes is sent with the SPN name of the target, the other fields of the source' );
$eq( array( $new['blocked'], $new['body']['spn_name'], $has( implode( ' ', $new['notes'] ), "sent with 'spn_name' of the source (europe-central-apple) - check that it fits the target" ) ),
    array( null, 'europe-central-apple', TRUE ), 'a new remote network is sent with the SPN name of the source, and says so' );
$eq( array( $ver['blocked'], $ver['body']['agent_version'] ), array( null, '6.3.3-2' ), 'what no exception names is sent as before' );
$used = array();
foreach( $p['exceptions'] as $r )
    if( $r['used'] > 0 )
        $used[] = $r['endpoint'] . ' ' . $r['field'] . ' ' . ( $r['default'] ? 'built-in' : 'own' ) . ' ' . $r['used'];
$eq( array( count( $p['exceptions'] ), $used, isset( $p['options']['exceptions'] ) ),
    array( 7, array( 'mobile-agent-infrastructure-settings name built-in 1', 'mobile-agent-infrastructure-settings portal_hostname built-in 1', 'mobile-agent-infrastructure-settings ip_pools built-in 1',
        'authentication-profiles method.cloud.region.tenant.tenant_id built-in 1', 'authentication-profiles method.cloud.region.tenant.profile.profile_id built-in 1', 'remote-networks spn_name built-in 3' ), FALSE ),
    'the plan lists its exceptions and how many operations each one changed' );
$eq( array( $has( SCMPrismaAccessSync::planMarkdown( $p ), '## Exceptions that took effect' ), $has( SCMPrismaAccessSync::planMarkdown( $p ), '| built-in | remote-networks |  | remote-networks |  | spn_name | 3 |' ) ),
    array( TRUE, TRUE ), 'PLAN_REPORT.md: the exceptions that took effect' );

// 2) without the built-in ones: everything follows the source
$p = $plan( array( 'default_exceptions' => FALSE ) );
$eq( array( $op( $p, 'mobile-agent-infrastructure-settings', '_' )['blocked'], $op( $p, 'remote-networks', 'RN-1' )['body']['spn_name'], count( $p['exceptions'] ) ),
    array( null, 'europe-central-apple', 0 ), 'default_exceptions off: the values of the source are sent' );

// 2b) single built-in exceptions switched off by id; the plan says which rule touched which operation
$p = $plan( array( 'default_exceptions_off' => array( 'rn-spn-name', 'mu-ip-pools' ) ) );
$rn = $op( $p, 'remote-networks', 'RN-1' );
$infra = $op( $p, 'mobile-agent-infrastructure-settings', '_' );
$hits = array();
foreach( $infra['exception_hits'] ?? array() as $h )
    $hits[] = $p['exceptions'][$h['rule']]['id'] . ': ' . implode( ',', $h['fields'] );
$eq( array( array_column( $p['exceptions'], 'id' ), $rn['body']['spn_name'], isset( $rn['exception_hits'] ), $infra['blocked'], $hits, $p['options']['default_exceptions_off'],
        count( array_unique( array_column( SCMPrismaAccessSync::defaultExceptions(), 'id' ) ) ) ),
    array( array( 'mu-infra-name', 'mu-portal-hostname', 'mu-auth-cie-tenant', 'mu-auth-cie-profile', 'sc-spn-name' ), 'europe-central-apple', FALSE, null,
        array( 'mu-infra-name: name', 'mu-portal-hostname: portal_hostname.default_domain.hostname' ), array( 'rn-spn-name', 'mu-ip-pools' ), 7 ),
    'default_exceptions_off: only the named built-in exceptions are switched off (SPN name and IP pools follow the source, the portal name stays); exception_hits names rule and fields per operation' );

// 3) rules of the caller: a whole entry by name pattern, a field, a field of new entries left out / blocked
$file = $dir . '/exceptions.json';
$write = function( array $rules ) use ( $file ) { file_put_contents( $file, json_encode( array( 'schema' => 'pan-os-php-scm-sync-exceptions', 'version' => 1, 'exceptions' => $rules ) ) ); return $file; };
$rules = SCMPrismaAccessSync::readExceptions( $write( array(
    array( 'area' => 'remote-networks', 'name' => 'LAB-*', 'note' => 'lab sites stay in tenant A' ),
    array( 'endpoint' => 'remote-networks', 'field' => 'protocol.bgp', 'note' => 'BGP is set per tenant' ),
    array( 'endpoint' => 'mobile-agent-global-settings', 'note' => 'agent version is rolled out by hand' ) ) ) );
$p = $plan( array( 'exceptions' => $rules ) );
$rn = $op( $p, 'remote-networks', 'RN-1' );
$eq( array( $has( $op( $p, 'remote-networks', 'LAB-1' )['blocked'], 'exception (lab sites stay in tenant A): the entry is left alone' ), $op( $p, 'remote-networks', 'RN-NEW' )['blocked'],
        $has( $op( $p, 'mobile-agent-global-settings', '_' )['blocked'], 'agent version is rolled out by hand' ),
        $rn['body']['protocol']['bgp']['peer_as'], $rn['body']['spn_name'], $rn['body']['subnets'], $rn['reason'], $rn['excepted_fields'] ),
    array( TRUE, null, TRUE, '65002', 'europe-central-pear', array( '10.1.0.0/24', '10.2.0.0/24' ), 'changed: subnets', array( 'protocol.bgp.peer_as', 'spn_name' ) ),
    'own rules: entries by a name pattern and a whole kind are left alone; a field (and what is below it) keeps the value of the target' );
$p = $plan( array( 'exceptions' => SCMPrismaAccessSync::readExceptions( $write( array( array( 'endpoint' => 'remote-networks', 'name' => 'RN-NEW', 'field' => 'subnets', 'create' => 'remove' ),
    array( 'endpoint' => 'remote-networks', 'name' => 'LAB-1', 'field' => 'region', 'create' => 'block' ) ) ) ) ) );
$eq( array( array_key_exists( 'subnets', $op( $p, 'remote-networks', 'RN-NEW' )['body'] ), $has( implode( ' ', $op( $p, 'remote-networks', 'RN-NEW' )['notes'] ), "'subnets' is left out of the new entry" ),
        $has( $op( $p, 'remote-networks', 'LAB-1' )['blocked'], "a new entry with 'region' is not created" ) ),
    array( FALSE, TRUE, TRUE ), 'a field rule for new entries: "create" remove leaves the field out, block does not create the entry' );

// 4) a change inside a list of named entries next to an excepted one of the same list: not sent in parts
$p = $plan( array( 'default_exceptions' => FALSE, 'exceptions' => array( array( 'endpoint' => 'mobile-agent-infrastructure-settings', 'field' => 'ip_pools' ) ) ) );
$infra = $op( $p, 'mobile-agent-infrastructure-settings', '_' );
$eq( array( $infra['blocked'], $infra['body']['ip_pools'][0]['ip_pool'], $infra['body']['name'] ), array( null, array( '100.96.0.0/11' ), 'acme.gpcloudservice.example' ),
    'a field inside a list of named entries: the whole list keeps the value of the target, the other fields follow the source' );

// 5) a file that is not an exceptions file, a rule that names nothing, an unknown key: refused
$bad = function( $content ) use ( $file ) {
    file_put_contents( $file, is_string( $content ) ? $content : json_encode( $content ) );
    try { SCMPrismaAccessSync::readExceptions( $file ); return 'read'; }
    catch( Exception $e ) { return $e->getMessage(); }
};
$eq( array( $has( $bad( '{"exceptions": []}' ), 'is not an exceptions file' ), $has( $bad( array( 'schema' => 'pan-os-php-scm-sync-exceptions', 'exceptions' => array( array( 'note' => 'x' ) ) ) ), 'names nothing' ),
        $has( $bad( array( 'schema' => 'pan-os-php-scm-sync-exceptions', 'exceptions' => array( array( 'area' => 'infra', 'fields' => 'x' ) ) ) ), "unknown key 'fields'" ),
        $has( $bad( array( 'schema' => 'pan-os-php-scm-sync-exceptions', 'exceptions' => array( array( 'area' => 'infra', 'create' => 'remove' ) ) ) ), "belongs to a rule with 'field'" ) ),
    array( TRUE, TRUE, TRUE, TRUE ), 'readExceptions(): what is not an exceptions file or not a rule is refused with the reason' );

// 6) one tenant (as-is → to-be, scm_pa_change.php): no built-in exceptions
$a2 = $tenant( '1111111111', 'acme-new', '100.64.0.0/10', 'cie-a', 'europe-central-apple', '6.3.3-2', array( '10.1.0.0/24' ), '65001' );
rename( dirname( $a2 ), dirname( $a2 ) . '-x' );   // the second export of tenant A in its own folder
$a2 = dirname( $a2 ) . '-x/' . basename( $a2 );
$a1 = $tenant( '1111111111', 'acme', '100.64.0.0/10', 'cie-a', 'europe-central-apple', '6.3.3-2', array( '10.1.0.0/24' ), '65001' );
$c = new SCMPrismaAccessCompare( $a2, $a1 );
$c->run();
$p = ( new SCMPrismaAccessSync( $c->write( $dir . '/cmp-same' ), array( 'source' => 'left' ) ) )->buildPlans()[0];
$eq( array( count( $p['exceptions'] ), $op( $p, 'mobile-agent-infrastructure-settings', '_' )['blocked'] ), array( 0, null ), 'one tenant (as-is → to-be): no built-in exceptions, the portal name is changed' );

exec( 'rm -rf ' . escapeshellarg( $dir ) );
print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
exit( count( $failed ) > 0 ? 1 : 0 );
