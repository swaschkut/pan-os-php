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
 * actions=exportSPtoHTML hands its data to the pages of SecurityProfileCallContext::$exportSPPages: here a page of the
 * test (loadplugin=) that writes the data as JSON. Checked: zone protection per location and zone (SPR-zones),
 * decryption rules per location, rule counts per location of the rows.
 * Input: tests/input/SCM-import.xml + synthetic zones, zone protection profiles and allow rules (built here).
 *
 *   php tests/test_spr_zones.php
 */
$repo = dirname( __DIR__ );
$tmp = sys_get_temp_dir() . '/spr-zones-' . getmypid();
@mkdir( $tmp, 0700, TRUE );
$checks = 0;
$failed = array();
$eq = function( $got, $want, $msg ) use ( &$checks, &$failed ) {
    $checks++;
    $ok = $got === $want;
    print ( $ok ? "ok   " : "FAIL " ) . $msg . ( $ok ? "" : "\n     got:  " . json_encode( $got ) . "\n     want: " . json_encode( $want ) ) . "\n";
    if( !$ok )
        $failed[] = $msg;
};

// ---- SCM configuration: in ngfw-shared zone trust (profile with every scan alerted), dmz (profile without scan
// settings), guest (no profile); rules in Perimeter-FWs from trust, dmz, guest, a zone that does not exist, any
$doc = new DOMDocument();
$doc->load( $repo . '/tests/input/SCM-import.xml' );
$xp = new DOMXPath( $doc );
$folder = function( $name ) use ( $xp ) { return $xp->query( "/config/devices/entry/container/entry[@name='" . $name . "']" )->item( 0 ); };
$child = function( DOMElement $parent, $tag ) {
    foreach( $parent->childNodes as $c )
        if( $c instanceof DOMElement && $c->tagName === $tag )
            return $c;
    return $parent->appendChild( $parent->ownerDocument->createElement( $tag ) );
};
$ngfw = $folder( 'ngfw-shared' );
$zpps = $child( $child( $child( $ngfw, 'network' ), 'profiles' ), 'zone-protection-profile' );
$recon = $zpps->appendChild( $doc->createElement( 'entry' ) );
$recon->setAttribute( 'name', 'zpp-recon' );
$scan = $recon->appendChild( $doc->createElement( 'scan' ) );
foreach( array( '8001', '8002', '8003', '8006' ) as $id )
{
    $e = $scan->appendChild( $doc->createElement( 'entry' ) );
    $e->setAttribute( 'name', $id );
    $e->appendChild( $doc->createElement( 'action' ) )->appendChild( $doc->createElement( 'alert' ) );
}
$zpps->appendChild( $doc->createElement( 'entry' ) )->setAttribute( 'name', 'zpp-none' );
foreach( array( 'trust' => 'zpp-recon', 'dmz' => 'zpp-none', 'guest' => '' ) as $zone => $zpp )
{
    $z = $child( $ngfw, 'zone' )->appendChild( $doc->createElement( 'entry' ) );
    $z->setAttribute( 'name', $zone );
    $net = $z->appendChild( $doc->createElement( 'network' ) );
    if( $zpp !== '' )
        $net->appendChild( $doc->createElement( 'zone-protection-profile', $zpp ) );
    $net->appendChild( $doc->createElement( 'layer3' ) );
}
// profiles in ngfw-shared: an anti-spyware profile and a dns-security profile (SCM: the DNS part of anti-spyware)
$profiles = $child( $ngfw, 'profiles' );
$child( $profiles, 'spyware' )->appendChild( $doc->createElement( 'entry' ) )->setAttribute( 'name', 'as-1' );
$child( $profiles, 'dns-security' )->appendChild( $doc->createElement( 'entry' ) )->setAttribute( 'name', 'dns-1' );
$rules = $child( $child( $child( $folder( 'Perimeter-FWs' ), 'pre-rulebase' ), 'security' ), 'rules' );
foreach( array( 'trust', 'dmz', 'guest', 'nowhere', 'any', 'trust' ) as $i => $from )
{
    $r = $rules->appendChild( $doc->createElement( 'entry' ) );
    $r->setAttribute( 'name', 'zone test ' . ( $i + 1 ) );
    foreach( array( 'from', 'to', 'source', 'destination', 'source-user', 'category', 'application', 'service' ) as $f )
        $r->appendChild( $doc->createElement( $f ) )->appendChild( $doc->createElement( 'member', $f === 'from' ? $from : 'any' ) );
    $r->appendChild( $doc->createElement( 'action', 'allow' ) );
    // rule 1: anti-spyware and dns-security, rule 2: anti-spyware only
    if( $i < 2 )
    {
        $ps = $r->appendChild( $doc->createElement( 'profile-setting' ) )->appendChild( $doc->createElement( 'profiles' ) );
        $ps->appendChild( $doc->createElement( 'spyware' ) )->appendChild( $doc->createElement( 'member', 'as-1' ) );
        if( $i === 0 )
            $ps->appendChild( $doc->createElement( 'dns-security' ) )->appendChild( $doc->createElement( 'member', 'dns-1' ) );
    }
}
$doc->save( $tmp . '/scm.xml' );

// ---- a page of the test: the data as JSON
file_put_contents( $tmp . '/page.php', '<?php
foreach( SecurityProfileCallContext::$supportedActions as $a )
    if( strtolower( $a["name"] ) === "exportsptohtml" )
    {
        $a["name"] = "exportSPdata";
        SecurityProfileCallContext::$supportedActions["exportspdata"] = $a;
    }
SecurityProfileCallContext::$exportSPPages["exportspdata"] = function( $context, array $data ): string {
    $stats = array();
    foreach( $data["stats"] as $i => $block )
    {
        preg_match( "/\x27([^\x27]*)\x27/", preg_replace( "/\e\[[0-9;]*m/", "", (string)$block["header"] ), $m );
        $stats[$i === 0 ? "full" : ( $m[1] ?? $i )] = array( $block["zone protection calc"] ?? null, $block["percentage"]["visibility"]["Zone Protection"]["value"] ?? null,
            $block["dns-security visibility na"] ?? null, $block["dns-security visibility percentage"] ?? null, $block["dnssec visibility calc"] ?? null, $block["dns-security visibility calc"] ?? null );
    }
    return json_encode( array( "zones" => $data["zones"] ?? null, "decryption" => $data["decryption"] ?? null, "stats" => $stats ) );
};
' );
$log = (string)shell_exec( 'cd ' . escapeshellarg( $tmp ) . ' && php ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=securityprofile in=scm.xml location=any '
    . escapeshellarg( 'loadplugin=' . $tmp . '/page.php' ) . ' actions=exportSPdata:data.json 2>&1' );
$data = json_decode( (string)@file_get_contents( $tmp . '/data.json' ), TRUE );
$eq( is_array( $data ), TRUE, 'the page of the test got the data' . ( is_array( $data ) ? '' : ": " . substr( $log, -400 ) ) );
$z = $data['zones'] ?? array();

$eq( array( $z['Prisma Access']['applies'] ?? null, $z['Mobile Users']['applies'] ?? null, $z['Remote Networks']['applies'] ?? null ), array( FALSE, FALSE, FALSE ),
    'Prisma Access, its folders and the Prisma Access folders: no zone protection' );
$eq( array( $z['All']['applies'] ?? null, $z['ngfw-shared']['applies'] ?? null, $z['Perimeter-FWs']['applies'] ?? null ), array( TRUE, TRUE, TRUE ), 'All, ngfw-shared and below: zone protection' );
$p = $z['Perimeter-FWs'] ?? array();
// the rules of SCM-import.xml in Perimeter-FWs: one from zone internal (not defined: tmp), the others from any
$eq( array( $p['protected'] ?? null, $p['tmp'] ?? null ), array( 3, 2 ), 'Perimeter-FWs: 3 rules protected (trust, dmz, trust), 2 with a zone that does not exist (nowhere, internal)' );
$eq( ( $p['any'] ?? 0 ) >= 1, TRUE, 'Perimeter-FWs: rules from any are counted' );
$eq( $p['rules'] - $p['protected'], $p['unprotected'], 'Perimeter-FWs: protected + not protected = rules' );
$eq( array( $p['zones']['trust']['rules'] ?? null, $p['zones']['trust']['profiles'] ?? null ), array( 2, array( 'zpp-recon' => TRUE ) ), 'zone trust: 2 rules, zpp-recon, reconnaissance protection visible' );
$eq( $p['zones']['dmz']['profiles'] ?? null, array( 'zpp-none' => FALSE ), 'zone dmz: zpp-none, reconnaissance protection not visible' );
$eq( array( $p['zones']['guest']['missing'] ?? null, $p['zones']['nowhere']['tmp'] ?? null ), array( 1, 1 ), 'zone guest: no profile; zone nowhere: not found (tmp)' );
$eq( isset( $data['decryption']['rules']['Prisma Access'] ), TRUE, 'decryption rules per location' );

// statistics: zone protection of Prisma Access N/A, the whole configuration without the rules of Prisma Access
$st = $data['stats'] ?? array();
$eq( array( $st['Prisma Access'][0] ?? null, $st['Mobile Users Container'][0] ?? null ), array( 'N/A', 'N/A' ), "statistics: 'zone protection calc' of Prisma Access / Mobile Users Container is N/A" );
$eq( $st['Perimeter-FWs'][0] ?? null, '3/' . $p['rules'], "statistics: 'zone protection calc' of Perimeter-FWs" );
$eq( preg_match( '#^3/\d+$#', (string)( $st['full'][0] ?? '' ) ) === 1, TRUE, "statistics: 'zone protection calc' of the whole configuration: 3 of the rules outside of Prisma Access" );

// SCM DNS security: the anti-spyware profile has no DNS part - a rule with it is not N/A, a rule with anti-spyware and
// dns-security is counted once (before: N/A because of the anti-spyware profile, the figure went over 100 %)
$eq( array( $st['Perimeter-FWs'][2] ?? null, ( $st['Perimeter-FWs'][3] ?? 0 ) <= 100, ( $st['full'][3] ?? 0 ) <= 100 ), array( 0, TRUE, TRUE ),
    "statistics SCM: 'dns-security visibility na' 0 for rules with an anti-spyware profile, never over 100 %" );
$eq( explode( '/', (string)( $st['Perimeter-FWs'][5] ?? '' ) )[1] ?? null, explode( '/', (string)( $st['Perimeter-FWs'][4] ?? '' ) )[1] ?? null,
    "statistics SCM: DNS Security has the same base as DNSSEC Profiles (every allow rule)" );

foreach( glob( $tmp . '/*' ) ?: array() as $f )
    unlink( $f );
rmdir( $tmp );
print $checks . " checks, " . count( $failed ) . " failed\n";
exit( count( $failed ) > 0 ? 1 : 0 );
