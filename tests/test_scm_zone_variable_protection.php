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
 * SCM: zone protection of a rule whose from-zone is a variable ("$name" in a rule of a snippet / folder).
 * The placeholder has no zone protection profile; the zone is the one the variable names on each firewall that takes
 * the rule (the nearest definition in the firewall's places), looked up in the firewall's own places.
 *  - ZoneRuleContainer::targetsForZone() / the filters 'from all.targets.has.from.query' and 'targets.has.from.query',
 *    the '*-all-targets' strings, the statistics 'zone protection' and 'zone protection all-targets'
 *  - a folder loads its rules before its zones: a rule that names a zone of its own folder gets that zone, not a
 *    placeholder next to it (ZoneStore::load_from_domxml)
 *  - Prisma Access has no zone protection profile: its folders / deployments are no target of a variable, and a snippet
 *    that is attached to Prisma Access only is N/A like a Prisma Access folder (PH::scmInPrismaAccess)
 * Synthetic tenant: All > F1 (snippet S) > firewalls 001122334401 / 001122334402; All > F2 (snippet S2, no firewall);
 * All > Prisma Access (snippets S and SP).
 *   $z: 'trust' in All, 'dmz' on 001122334402    $y: 'trust' on 001122334401 only    $w: 'lan' in F2    $nowhere: none
 *   zones: trust (F1, profile), lan (F2, profile), dmz (001122334402, no profile - given one later in the test)
 *
 *   php tests/test_scm_zone_variable_protection.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';
PH::$args = array(); PH::$argv = array();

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

$dir = sys_get_temp_dir() . '/scmzonevar-' . getmypid();
$export = $dir . '/export';
mkdir( $export, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$w = function( string $rel, array $data, bool $container = TRUE ) use ( $export ) {
    $p = $export . '/config/' . $rel . '.json';
    if( !is_dir( dirname( $p ) ) )
        mkdir( dirname( $p ), 0700, TRUE );
    file_put_contents( $p, json_encode( $container ? array( 'container' => basename( dirname( $p ) ), 'data' => $data ) : array( 'data' => $data ) ) );
};
$A = '001122334401';
$B = '001122334402';
file_put_contents( $export . '/manifest.json', json_encode( array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) ) );
$w( '01_folders', array(
    array( 'id' => 'f-all', 'name' => 'All', 'parent' => '', 'type' => 'container' ),
    array( 'id' => 'f-1', 'name' => 'F1', 'parent' => 'All', 'type' => 'container', 'snippets' => array( 'S' ) ),
    array( 'id' => 'f-2', 'name' => 'F2', 'parent' => 'All', 'type' => 'container', 'snippets' => array( 'S2' ) ),
    array( 'id' => 'd-a', 'name' => $A, 'parent' => 'F1', 'type' => 'on-prem', 'serial_number' => $A ),
    array( 'id' => 'd-b', 'name' => $B, 'parent' => 'F1', 'type' => 'on-prem', 'serial_number' => $B ),
    array( 'id' => 'f-pa', 'name' => 'Prisma Access', 'parent' => 'All', 'type' => 'container', 'snippets' => array( 'S', 'SP' ) ),
), FALSE );
$w( '02_snippets', array( array( 'id' => 's-1', 'name' => 'S' ), array( 'id' => 's-2', 'name' => 'S2' ), array( 'id' => 's-3', 'name' => 'SP' ) ), FALSE );
$w( '03_devices', array(), FALSE );
$var = function( $name, $value, $key, $place ) { return array( 'id' => 'v-' . md5( $name . $place ), 'name' => $name, 'type' => 'zone', 'value' => $value, $key => $place ); };
$w( 'folders/All/10_variables', array( $var( '$z', 'trust', 'folder', 'All' ) ) );
$w( 'folders/F2/10_variables', array( $var( '$w', 'lan', 'folder', 'F2' ) ) );
$w( 'devices/' . $A . '/10_variables', array( $var( '$y', 'trust', 'device', $A ) ) );
$w( 'devices/' . $B . '/10_variables', array( $var( '$z', 'dmz', 'device', $B ) ) );
$w( 'folders/All/15_zone-protection-profiles', array( array( 'id' => 'zp', 'name' => 'zp-all', 'folder' => 'All', 'description' => 'synthetic' ) ) );
$zone = function( $name, $key, $place, $profile ) {
    $n = array( 'layer3' => array() );
    if( $profile !== null )
        $n['zone_protection_profile'] = $profile;
    return array( 'id' => 'z-' . $name . $place, 'name' => $name, $key => $place, 'network' => $n );
};
$w( 'folders/F1/17_zones', array( $zone( 'trust', 'folder', 'F1', 'zp-all' ) ) );
$w( 'folders/F2/17_zones', array( $zone( 'lan', 'folder', 'F2', 'zp-all' ) ) );
$w( 'devices/' . $B . '/17_zones', array( $zone( 'dmz', 'device', $B, null ) ) );
$rule = function( $n, $key, $place, $from ) {
    return array( 'id' => 'r-' . $n, 'name' => $n, $key => $place, 'from' => array( $from ), 'to' => array( 'any' ), 'source' => array( 'any' ), 'destination' => array( 'any' ),
        'service' => array( 'any' ), 'application' => array( 'any' ), 'category' => array( 'any' ), 'source_user' => array( 'any' ), 'action' => 'allow' );
};
$w( 'snippets/S/60_security-rules-pre', array( $rule( 'r-z', 'snippet', 'S', '$z' ), $rule( 'r-y', 'snippet', 'S', '$y' ), $rule( 'r-undef', 'snippet', 'S', '$nowhere' ) ) );
$w( 'snippets/S2/60_security-rules-pre', array( $rule( 'r-w', 'snippet', 'S2', '$w' ) ) );
$w( 'snippets/SP/60_security-rules-pre', array( $rule( 'r-pa', 'snippet', 'SP', '$z' ) ) );
$w( 'folders/F1/60_security-rules-pre', array( $rule( 'r-direct', 'folder', 'F1', 'trust' ), $rule( 'r-any', 'folder', 'F1', 'any' ) ) );

exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=scm-export-xml in=scm-export://' . escapeshellarg( $export ) . ' out=' . escapeshellarg( $dir . '/scm.xml' ) . ' 2>&1', $log, $rc );
eq( array( $rc, is_file( $dir . '/scm.xml' ) ), array( 0, TRUE ), 'the synthetic export is written as an SCM configuration' );

$load = function( string $file ) {
    $doc = new DOMDocument();
    $doc->load( $file );
    $pan = new BuckbeakConf();
    ob_start();
    $pan->load_from_domxml( $doc );
    ob_end_clean();
    return $pan;
};
$rulesOf = function( $pan ): array {
    $out = array();
    foreach( array_merge( $pan->getSnippets(), $pan->getContainers() ) as $place )
        foreach( $place->securityRules->rules() as $r )
            if( strpos( $r->name(), 'r-' ) === 0 )
                $out[$r->name()] = $r;
    return $out;
};
$matching = function( $pan, string $op ) use ( $rulesOf ): array {
    $out = array();
    foreach( array_merge( $pan->getSnippets(), $pan->getContainers() ) as $place )
        foreach( $place->securityRules->rules( array( 'query' => '(from ' . $op . ' subquery1)', 'subquery1' => 'zpp is.set' ) ) as $r )
            if( strpos( $r->name(), 'r-' ) === 0 )
                $out[] = $r->name();
    sort( $out );
    return $out;
};
$targets = function( $rule ): array {
    $out = array();
    foreach( $rule->from->getAll() as $zone )
        foreach( (array)$rule->from->targetsForZone( $zone->name() ) as $target => $info )
            $out[$target] = $info['status'] . ':' . ( $info['zone']->isTmp() ? '-' : $info['zone']->name() . '@' . $info['zone']->owner->owner->name() );
    ksort( $out );
    return $out;
};
$stat = function( $place ): array {
    ob_start();
    $s = $place->get_bp_statistics( TRUE );
    ob_end_clean();
    return array( $s['zone protection'], $s['zone protection all-targets'], $s['security rules allow enabled'] );
};

$pan = $load( $dir . '/scm.xml' );
$rules = $rulesOf( $pan );
$f1 = $pan->findContainer( 'F1' );
$named = array_filter( $f1->zoneStore->getAll(), function( $z ) { return $z->name() === 'trust'; } );
eq( array( count( $named ), reset( $named )->isTmp(), $rules['r-direct']->from->getAll()[0] === reset( $named ) ), array( 1, FALSE, TRUE ),
    'a rule that names a zone of its own folder uses that zone - no placeholder of the same name next to it' );
eq( $targets( $rules['r-z'] ), array( $A => 'found:trust@F1', $B => 'found:dmz@' . $B ), '$z: per firewall the zone of the nearest definition (All: trust, the firewall itself: dmz)' );
eq( $targets( $rules['r-y'] ), array( $A => 'found:trust@F1', $B => 'missing:-' ), '$y: a firewall without a value is missing' );
eq( $targets( $rules['r-undef'] ), array( $A => 'missing:-', $B => 'missing:-' ), 'a variable defined nowhere: missing on every firewall' );
eq( $targets( $rules['r-w'] ), array( 'F2' => 'found:lan@F2' ), '$w: a snippet that serves no firewall is read for the lowest folder it serves' );
eq( $rules['r-direct']->from->targetsForZone( 'trust' ), null, 'a zone that is no variable: as before (no per-firewall reading in SCM)' );
eq( $rules['r-z']->from->zoneAllTargetsStrings( $rules['r-z']->from->getAll()[0] ), array( $A . ': trust zp-all', $B . ': dmz ---' ), "the '*-all-targets' strings name the zone and its profile per firewall" );
eq( array( $matching( $pan, 'all.targets.has.from.query' ), $matching( $pan, 'targets.has.from.query' ), $matching( $pan, 'all.has.from.query' ) ),
    array( array( 'r-direct', 'r-w' ), array( 'r-direct', 'r-w', 'r-y', 'r-z' ), array( 'r-direct' ) ),
    'filters: protected on every firewall / on at least one firewall; all.has.from.query still reads the placeholder itself' );
eq( array( $stat( $pan->findSnippet( 'S' ) ), $stat( $pan->findSnippet( 'S2' ) ), $stat( $f1 ) ), array( array( 0, 0, 3 ), array( 1, 1, 1 ), array( 1, 1, 2 ) ),
    "statistics 'zone protection' / 'zone protection all-targets' / allow rules: snippet S 0 of 3, S2 1 of 1, F1 1 of 2 (from any is never protected)" );

eq( array( PH::scmInPrismaAccess( $pan->findSnippet( 'SP' ) ), PH::scmInPrismaAccess( $pan->findSnippet( 'S' ) ), PH::scmInPrismaAccess( $pan->findSnippet( 'S2' ) ),
        $stat( $pan->findSnippet( 'SP' ) ), in_array( 'r-pa', $matching( $pan, 'all.targets.has.from.query' ), TRUE ) ),
    array( TRUE, FALSE, FALSE, array( 'N/A', 'N/A', 1 ), FALSE ),
    'Prisma Access: a snippet attached to it only is N/A; snippet S is attached to F1 as well - its rules are read for the two firewalls only (checks above)' );

// the zone behind $z on the second firewall gets a profile: the rule is protected on every firewall
$doc = new DOMDocument();
$doc->load( $dir . '/scm.xml' );
$xp = new DOMXPath( $doc );
$net = $xp->query( "//entry[@name='" . $B . "']/zone/entry[@name='dmz']/network" )->item( 0 );
$net->appendChild( $doc->createElement( 'zone-protection-profile', 'zp-all' ) );
$doc->save( $dir . '/scm2.xml' );
$pan2 = $load( $dir . '/scm2.xml' );
eq( array( $matching( $pan2, 'all.targets.has.from.query' ), $stat( $pan2->findSnippet( 'S' ) ) ), array( array( 'r-direct', 'r-w', 'r-z' ), array( 1, 1, 3 ) ),
    'with a profile on that zone: the rule with $z is protected, snippet S 1 of 3' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
