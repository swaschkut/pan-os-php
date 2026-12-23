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
 * test (loadplugin=) that writes the data as JSON. Checked: per profile the enabled allow rules (count_at), the disabled
 * allow rules (count_disabled_at) and the default rules (count_default_at) per location, the rules without a profile,
 * the checks a profile passes (passed), log forwarding per location and profile (SPR-logprofiles).
 *
 *   php tests/test_spr_rules.php
 */
$repo = dirname( __DIR__ );
$tmp = sys_get_temp_dir() . '/spr-rules-' . getmypid();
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

/**
 * a Panorama with the device groups P > C1 > G, P > C2 and U (no firewalls): enabled / disabled / default security rules
 * with profiles, a profile group and log forwarding profiles - all names are made up
 */
function rulesPanorama( string $file ): void
{
    $rule = function( string $name, string $action, bool $disabled, string $profile = '', string $log = '' ): string {
        $any = '';
        foreach( array( 'from', 'to', 'source', 'destination', 'source-user', 'category', 'application', 'service' ) as $f )
            $any .= '<' . $f . '><member>any</member></' . $f . '>';
        $setting = array( '' => '', 'av' => '<profiles><virus><member>av-1</member></virus></profiles>', 'group' => '<group><member>group-1</member></group>',
            'strict' => '<profiles><spyware><member>strict</member></spyware></profiles>' );
        return '<entry name="' . $name . '">' . $any . '<action>' . $action . '</action>' . ( $disabled ? '<disabled>yes</disabled>' : '' )
            . ( $profile !== '' ? '<profile-setting>' . $setting[$profile] . '</profile-setting>' : '' ) . ( $log !== '' ? '<log-setting>' . $log . '</log-setting>' : '' ) . '</entry>';
    };
    $pre = function( string $rules ): string { return '<pre-rulebase><security><rules>' . $rules . '</rules></security></pre-rulebase>'; };
    $default = '<post-rulebase><default-security-rules><rules><entry name="intrazone-default"><action>allow</action><log-start>no</log-start><log-end>yes</log-end>'
        . '<log-setting>log-1</log-setting><profile-setting><group><member>group-1</member></group></profile-setting></entry>'
        . '<entry name="interzone-default"><action>deny</action><log-start>no</log-start><log-end>yes</log-end></entry></rules></default-security-rules></post-rulebase>';
    $groups = array(
        'P' => $pre( $rule( 'p1', 'allow', FALSE, 'av', 'log-1' ) . $rule( 'p2', 'allow', TRUE, 'av' ) . $rule( 'p3', 'deny', FALSE, '', 'log-1' ) . $rule( 'p4', 'allow', TRUE ) . $rule( 'p5', 'allow', FALSE ) ),
        'C1' => $default,
        'C2' => '<devices><entry name="000000000002"/></devices>' . $pre( $rule( 'c1', 'allow', TRUE, 'strict', 'log-2' ) ),
        'G' => '<devices><entry name="000000000001"/></devices>' . $pre( $rule( 'g1', 'allow', FALSE, 'group', 'log-1' ) . $rule( 'g2', 'allow', TRUE, 'group' ) . $rule( 'g3', 'allow', TRUE, 'group', 'log-1' ) ),
        'U' => '',
    );
    $dgs = '';
    foreach( $groups as $name => $xml )
        $dgs .= '<entry name="' . $name . '">' . $xml . '</entry>';
    $log = function( string $name ): string { return '<log-settings><profiles><entry name="' . $name . '"/></profiles></log-settings>'; };
    $dgs = str_replace( '<entry name="C2">', '<entry name="C2">' . $log( 'log-2' ), $dgs );
    file_put_contents( $file, '<?xml version="1.0"?><config version="11.1.0"><mgt-config><devices><entry name="000000000001"/><entry name="000000000002"/></devices></mgt-config>'
        . '<shared><profiles><virus><entry name="av-1"/><entry name="av-unused"/></virus></profiles><profile-group><entry name="group-1"><virus><member>av-1</member></virus></entry></profile-group>'
        . $log( 'log-1' ) . '</shared><devices><entry name="localhost.localdomain"><device-group>' . $dgs . '</device-group><template/><template-stack/></entry></devices>'
        . '<readonly><devices><entry name="localhost.localdomain"><device-group><entry name="P"><id>11</id></entry><entry name="C1"><id>12</id><parent-dg>P</parent-dg></entry>'
        . '<entry name="C2"><id>13</id><parent-dg>P</parent-dg></entry><entry name="G"><id>14</id><parent-dg>C1</parent-dg></entry><entry name="U"><id>15</id></entry></device-group></entry></devices></readonly></config>' );
}

rulesPanorama( $tmp . '/panorama.xml' );
file_put_contents( $tmp . '/page.php', '<?php
foreach( SecurityProfileCallContext::$supportedActions as $a )
    if( strtolower( $a["name"] ) === "exportsptohtml" )
    {
        $a["name"] = "exportSPdata";
        SecurityProfileCallContext::$supportedActions["exportspdata"] = $a;
    }
SecurityProfileCallContext::$exportSPPages["exportspdata"] = function( $context, array $data ): string {
    return json_encode( array( "sections" => $data["sections"], "logprofiles" => $data["logprofiles"] ?? null ) );
};
' );
$run = function( string $args ) use ( $tmp, $repo ): string {
    return (string)shell_exec( 'cd ' . escapeshellarg( $tmp ) . ' && php ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=securityprofile in=panorama.xml location=any ' . $args . ' 2>&1' );
};
$log = $run( escapeshellarg( 'loadplugin=' . $tmp . '/page.php' ) . ' actions=exportSPdata:data.json' );
$data = json_decode( (string)@file_get_contents( $tmp . '/data.json' ), TRUE );
$eq( is_array( $data ), TRUE, 'the page of the test got the data' . ( is_array( $data ) ? '' : ": " . substr( $log, -400 ) ) );
$row = function( string $section, string $profile ) use ( $data ): array {
    foreach( $data['sections'][$section]['rows'] ?? array() as $r )
        if( $r['profile'] === $profile )
            return $r;
    return array();
};
// the counts per location without zeros, by name
$at = function( array $r, string $key ): array {
    $a = array_filter( $r[$key] ?? array( 'missing' => 1 ) );
    ksort( $a );
    return $a;
};

$av = $row( 'sec-av', 'av-1' );
$eq( array( $av['count'] ?? null, $at( $av, 'count_at' ) ), array( 2, array( 'G' => 1, 'P' => 1 ) ), 'av-1: 2 enabled allow rules (P directly, G by the group)' );
$eq( $at( $av, 'count_disabled_at' ), array( 'G' => 2, 'P' => 1 ), 'av-1: 3 disabled allow rules' );
$eq( $at( $av, 'count_default_at' ), array( 'C1' => 1 ), 'av-1: the default rule intrazone-default of C1 (by the group)' );
$blank = $row( 'sec-av', 'blank' );
$eq( array( $at( $blank, 'count_at' ), $at( $blank, 'count_disabled_at' ) ), array( array( 'P' => 1 ), array( 'C2' => 1, 'P' => 1 ) ), 'no antivirus profile: 1 enabled allow rule, 2 disabled ones (a deny rule never counts)' );
$eq( isset( $at( $blank, 'count_default_at' )['C1'] ), FALSE, 'no antivirus profile: not the default rule of C1' );
$unused = $row( 'sec-av', 'av-unused' );
$eq( array( $unused['count'] ?? null, $at( $unused, 'count_disabled_at' ), $at( $unused, 'count_default_at' ) ), array( 0, array(), array() ), 'av-unused: no rule' );

// a profile only a disabled rule uses: its number is 0, 'passed' says which checks it passes
$strict = $row( 'sec-as', 'strict [predefined]' );
$eq( array( $strict['count'] ?? null, $strict['rules'] ?? null, $at( $strict, 'count_disabled_at' ) ), array( 0, 0, array( 'C2' => 1 ) ), 'strict: only the disabled rule of C2' );
$default = $row( 'sec-as', 'default [predefined]' );
$eq( array( $strict['passed']['rules'] ?? null, $default['passed']['rules'] ?? null ), array( TRUE, FALSE ), "'passed' is known without a rule: strict passes the rules check, default does not" );
$ok = TRUE;
foreach( $data['sections'] ?? array() as $s )
    foreach( $s['rows'] as $r )
        foreach( $r['passed'] ?? array() as $k => $p )
            $ok = $ok && $r[$k] === ( $p ? $r['count'] : 0 );
$eq( $ok, TRUE, 'every number is the rule count of a passed check, else 0' );

$l = $data['logprofiles'] ?? array();
$sorted = function( $list ): array {
    usort( $list, function( $a, $b ) { return strcmp( $a['name'], $b['name'] ); } );
    return $list;
};
$eq( $sorted( $l['enabled']['P'] ?? array() ), array( array( 'name' => '', 'location' => '', 'rules' => 1 ), array( 'name' => 'log-1', 'location' => 'shared', 'rules' => 2 ) ),
    'log forwarding P: 2 rules (allow and deny) with log-1 of shared, 1 without' );
$eq( $l['disabled']['C2'] ?? null, array( array( 'name' => 'log-2', 'location' => 'C2', 'rules' => 1 ) ), 'log forwarding of disabled rules: C2 with its own log-2' );
$eq( $l['default']['C1'] ?? null, array( array( 'name' => 'log-1', 'location' => 'shared', 'rules' => 1 ) ), 'log forwarding of default rules: allow only, C1 with log-1' );
$eq( array_sum( array_map( function( $x ) { return array_sum( array_column( $x, 'rules' ) ); }, $l['enabled'] ?? array() ) ), 4, 'log forwarding: every enabled rule once' );

// the page of exportSPtoHTML does not get the additional data
$run( 'actions=exportSPtoHTML:page.html' );
$html = (string)@file_get_contents( $tmp . '/page.html' );
$eq( strlen( $html ) > 10000 && strpos( $html, 'count_disabled_at' ) === FALSE && strpos( $html, 'count_default_at' ) === FALSE && strpos( $html, '"passed"' ) === FALSE, TRUE, 'exportSPtoHTML: its page is without the additional data' );

foreach( glob( $tmp . '/*' ) ?: array() as $f )
    unlink( $f );
rmdir( $tmp );
print $checks . " checks, " . count( $failed ) . " failed\n";
exit( count( $failed ) > 0 ? 1 : 0 );
