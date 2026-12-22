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
 * Panorama variables as objects: a VariableStore per template, template stack and firewall override
 * (template-stack/entry/devices/entry/variable), the uses in the template configuration (text "$…" and an entry named
 * "$…" - an interface address) bound to the definition each firewall / stack / template takes (override, stack, the
 * templates of the stack in their order), type=variable, the filters and type=device actions=display-variable-check.
 * Synthetic: T1 + T2 in stack TS1 (firewalls 001122334455 with an override, 001122334466), T2 in stack TS2 (firewall
 * 001122334477), T3 in no stack.
 *
 *   php tests/test_variables_panorama.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';
PH::$args = array(); PH::$argv = array();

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

$var = function( $name, $type, $value ) {
    return '<entry name="' . $name . '"><type><' . $type . '>' . $value . '</' . $type . '></type></entry>';
};
$tpl = function( $name, string $vars, string $system, string $network = '' ) {
    return '<entry name="' . $name . '"><variable>' . $vars . '</variable><config><devices><entry name="localhost.localdomain">'
        . '<network>' . $network . '</network><deviceconfig><system>' . $system . '</system></deviceconfig>'
        . '<vsys><entry name="vsys1"/></vsys></entry></devices></config><settings><default-vsys>vsys1</default-vsys></settings></entry>';
};
$xml = '<config version="11.1.0"><mgt-config><devices><entry name="001122334455"/><entry name="001122334466"/><entry name="001122334477"/></devices></mgt-config>'
    . '<shared/><devices><entry name="localhost.localdomain"><device-group/><template>'
    // T1: an interface address and the DNS server by variable; $nodef is defined nowhere
    . $tpl( 'T1', $var( '$ip-e1', 'ip-netmask', '192.0.2.1/24' ) . $var( '$dns', 'ip-netmask', '192.0.2.53' ),
        '<dns-setting><servers><primary>$dns</primary><secondary>$nodef</secondary></servers></dns-setting>',
        '<interface><ethernet><entry name="ethernet1/1"><layer3><ip><entry name="$ip-e1"/></ip></layer3></entry></ethernet></interface>' )
    // T2: DNS and NTP by variable; $ntp only in stack TS1; $unused defined, used nowhere
    . $tpl( 'T2', $var( '$dns', 'ip-netmask', '192.0.2.54' ) . $var( '$unused', 'fqdn', 'unused.example.com' ),
        '<dns-setting><servers><primary>$dns</primary></servers></dns-setting><ntp-servers><primary-ntp-server><ntp-server-address>$ntp</ntp-server-address></primary-ntp-server></ntp-servers>' )
    // T3: in no stack
    . $tpl( 'T3', '', '<dns-setting><servers><primary>$orphan</primary></servers></dns-setting>' )
    . '</template><template-stack>'
    . '<entry name="TS1"><templates><member>T1</member><member>T2</member></templates><variable>' . $var( '$ntp', 'fqdn', 'ntp.example.com' ) . '</variable>'
    . '<devices><entry name="001122334455"><variable>' . $var( '$ip-e1', 'ip-netmask', '192.0.2.9/24' ) . '</variable></entry><entry name="001122334466"/></devices></entry>'
    . '<entry name="TS2"><templates><member>T2</member></templates><devices><entry name="001122334477"/></devices></entry>'
    . '</template-stack></entry></devices></config>';

$dir = sys_get_temp_dir() . '/panvaruse-' . getmypid();
mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$file = $dir . '/panorama.xml';
file_put_contents( $file, $xml );

$pan = new PanoramaConf();
ob_start(); $pan->load_from_file( $file ); ob_end_clean();
// a load does not look for the variables (thousands of firewalls with overrides), the first question does
eq( array( $pan->findTemplate( 'T1' )->variableStore, count( VariableUses::placesOf( $pan ) ) > 0, $pan->findTemplate( 'T1' )->variableStore !== null ), array( null, TRUE, TRUE ),
    'load: the variables of a Panorama are bound when they are asked for' );
$at = function( $place ) use ( $pan ) {
    $p = $pan->findTemplate( $place ) ?? $pan->findTemplateStack( $place );
    if( $p === null && $pan->managedFirewallsStore !== null )
        $p = $pan->managedFirewallsStore->find( $place );
    return $p;
};
$def = function( $place, $name ) use ( $at ) {
    $p = $at( $place );
    return ( $p !== null && $p->variableStore !== null ) ? $p->variableStore->find( $name ) : null;
};
$refs = function( $v ) {
    if( $v === null )
        return null;
    $out = array_map( array( 'VariableUses', 'referenceLabel' ), $v->getReferences() );
    sort( $out );
    return $out;
};
$served = function( $v ) {
    $d = $v === null ? null : VariableUses::devicesServedBy( $v );
    if( is_array( $d ) )
        sort( $d );
    return $d;
};

// 1. the definitions: templates, stack, the override of a firewall
eq( array( $def( 'T1', '$ip-e1' ) !== null, $def( 'TS1', '$ntp' ) !== null, $def( '001122334455', '$ip-e1' ) !== null, $def( '001122334455', '$ip-e1' )->value() ),
    array( TRUE, TRUE, TRUE, '192.0.2.9/24' ), 'a VariableStore per template / template stack / firewall override' );

// 2. what uses them, the firewalls that take the value
$rT1 = $refs( $def( 'T1', '$ip-e1' ) );
eq( $rT1, array( "ethernet 'ethernet1/1' / layer3 / ip / ip '\$ip-e1' [template T1]" ),
    'T1 $ip-e1: the interface address of T1 (entry named "$ip-e1")' );
eq( array( $served( $def( 'T1', '$ip-e1' ) ), $served( $def( '001122334455', '$ip-e1' ) ) ), array( array( '001122334466' ), array( '001122334455' ) ),
    'firewall 55 takes $ip-e1 from its override, 66 from T1' );
eq( array( count( $refs( $def( 'T1', '$dns' ) ) ), count( $refs( $def( 'T2', '$dns' ) ) ), $served( $def( 'T1', '$dns' ) ), $served( $def( 'T2', '$dns' ) ) ),
    array( 2, 1, array( '001122334455', '001122334466' ), array( '001122334477' ) ),
    '$dns: in TS1 T1 comes first (the uses of T1 and T2), TS2 has only T2' );
eq( $refs( $def( 'T2', '$unused' ) ), array(), 'T2 $unused: defined, used nowhere' );

// 3. undefined / missing on a firewall / unattached
$useOf = function( $place, $name ) use ( $at ) {
    $u = VariableUses::usedAt( $at( $place ) )[$name] ?? array();
    return count( $u ) ? VariableUses::of( $u[0] ) : null;
};
$ntp = $useOf( 'T2', '$ntp' );
eq( array( count( $ntp['definitions'] ?? array() ), $ntp['missing'] ?? null ), array( 1, array( '001122334477' ) ),
    'T2 $ntp: served by TS1, missing on the firewall of TS2' );
$nodef = $useOf( 'T1', '$nodef' );
$m = $nodef['missing'] ?? array();
sort( $m );
eq( array( count( $nodef['definitions'] ?? array( 1 ) ), $m, $nodef['unattached'] ?? null ), array( 0, array( '001122334455', '001122334466' ), FALSE ),
    'T1 $nodef: undefined, missing on both firewalls of TS1' );
$orphan = $useOf( 'T3', '$orphan' );
eq( array( $orphan['unattached'] ?? null, VariableUses::isUndefined( VariableUses::usedAt( $at( 'T3' ) )['$orphan'][0] ?? null ) ), array( TRUE, FALSE ),
    'T3 (in no stack): unattached, not undefined' );

// 4. CLI: type=variable, display-variable-check
$run = function( string $args ) use ( $repo, $dir ) {
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $args . ' 2>&1', $out, $rc );
    return array( $rc, preg_replace( '/\x1b\[[0-9;]*m/', '', implode( "\n", $out ) ) );
};
$names = function( string $out ) {
    preg_match_all( "/- object '([^']+)'/", $out, $m );
    sort( $m[1] );
    return $m[1];
};
list( $rc, $out ) = $run( 'type=variable in=' . escapeshellarg( $file ) . ' location=any ' . escapeshellarg( 'filter=(object is.unused)' ) . ' actions=display' );
eq( array( $rc, $names( $out ) ), array( 0, array( '$unused' ) ), 'type=variable location=any (object is.unused)' );
list( $rc, $out ) = $run( 'type=variable in=' . escapeshellarg( $file ) . ' location=TS1 actions=display' );
eq( array( $rc, $names( $out ), (bool)preg_match( '/value of the firewalls \/ deployments: 001122334455, 001122334466/', $out ) ), array( 0, array( '$ntp' ), TRUE ),
    'type=variable location=TS1: the stack, the firewalls that take its value' );
list( $rc, $out ) = $run( 'type=device devicetype=manageddevice in=' . escapeshellarg( $file ) . ' ' . escapeshellarg( 'filter=(name eq 001122334455)' ) . ' actions=display-variable-check' );
eq( array( preg_match( '/\$ip-e1 \[ip-netmask\] = 192\.0\.2\.9\/24/', $out ), preg_match( '/\$dns \[ip-netmask\] = 192\.0\.2\.53/', $out ),
    preg_match( '/\$ntp \[fqdn\] = ntp\.example\.com/', $out ), preg_match( '/\$nodef = UNDEFINED/', $out ), preg_match( '/not used by its chain: \$unused/', $out ) ),
    array( 1, 1, 1, 1, 1 ), 'display-variable-check firewall 55: override, T1 before T2, the stack, UNDEFINED, the unused one' );

// 5. binding does not change the configuration: templates and stacks saved as they were read (Panorama adds its
// empty shared sections on save - not compared)
$a = new DOMDocument(); $a->preserveWhiteSpace = FALSE; $a->load( $file );
ob_start(); $pan->save_to_file( $dir . '/again.xml' ); ob_end_clean();
$b = new DOMDocument(); $b->preserveWhiteSpace = FALSE; $b->load( $dir . '/again.xml' );
$part = function( DOMDocument $d ) {
    $x = new DOMXPath( $d );
    $out = '';
    foreach( $x->query( '/config/devices/entry/template | /config/devices/entry/template-stack' ) as $n )
        $out .= $n->C14N();
    return $out;
};
eq( $part( $a ) === $part( $b ) && $part( $a ) !== '', TRUE, 'templates and template stacks saved again unchanged' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
