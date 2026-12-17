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
 * Reasons of the rules checks of anti-spyware and vulnerability profiles (spyware_rules_reasons(),
 * vulnerability_rules_reasons()): why the check fails, one reason per severity / category / host. The result of the
 * check itself is the same with and without collecting the reasons.
 *
 *   php tests/test_securityprofile_rules_reasons.php
 */
require_once dirname(__FILE__) . '/../lib/pan_php_framework.php';

$rule = array(
    'bp' => array( 'severity' => array( 'any', 'critical', 'high', 'medium' ), 'action' => array( 'reset-both', 'drop', 'block-ip' ) ),
    'visibility' => array( 'severity' => array( 'any', 'critical', 'high', 'medium', 'low', 'informational' ), 'action' => array( '!allow' ) ),
);
PH::$shadow_bp_jsonfile = array( 'vulnerability' => array( 'rule' => $rule ), 'spyware' => array( 'rule' => $rule ) );

$checks = 0;
$failed = array();
$eq = function( $got, $want, $msg ) use ( &$checks, &$failed ) {
    $checks++;
    $ok = $got === $want;
    print ( $ok ? "ok   " : "FAIL " ) . $msg . ( $ok ? "" : "\n     got:  " . json_encode( $got ) . "\n     want: " . json_encode( $want ) ) . "\n";
    if( !$ok )
        $failed[] = $msg;
};

/** a profile with one rule per severity of $rules (severity => action), category and host any */
function profileWith( string $class, array $rules )
{
    $profile = $class === 'VulnerabilityProfile' ? new VulnerabilityProfile( 'vp-test', null ) : new AntiSpywareProfile( 'as-test', null );
    foreach( $rules as $severity => $action )
    {
        $r = $class === 'VulnerabilityProfile' ? new ThreatPolicyVulnerability( 'rule-' . $severity, $profile ) : new ThreatPolicySpyware( 'rule-' . $severity, $profile );
        $r->severity = array( $severity => $severity );
        $r->action = $action;
        $r->packetCapture = 'single-packet';
        $r->category = 'any';
        $r->host = 'any';
        $r->threatname = 'any';
        $profile->rules_obj[] = $r;
    }
    return $profile;
}

foreach( array( 'VulnerabilityProfile' => 'vulnerability', 'AntiSpywareProfile' => 'spyware' ) as $class => $prefix )
{
    $visibility = $prefix . '_rules_visibility';
    $bp = $prefix . '_rules_best_practice';
    $reasons = $prefix . '_rules_reasons';
    $host = $class === 'VulnerabilityProfile' ? ', host: client' : '';

    // every threat covered, blocking: passes - no reason
    $p = profileWith( $class, array( 'any' => 'reset-both' ) );
    $eq( array( $p->$visibility(), $p->$reasons( 'visibility' ), $p->$bp(), $p->$reasons( 'bp' ) ), array( TRUE, array(), TRUE, array() ), $class . ': rule any, reset-both: passes, no reason' );

    // critical and high only: medium, low and informational are not covered
    $p = profileWith( $class, array( 'critical' => 'reset-both', 'high' => 'reset-both' ) );
    $r = $p->$reasons( 'visibility' );
    $eq( $p->$visibility(), FALSE, $class . ': critical / high only: visibility fails' );
    foreach( array( 'medium', 'low', 'informational' ) as $severity )
        $eq( in_array( 'no rule covers severity: ' . $severity . $host, $r, TRUE ), TRUE, $class . ': reason "no rule covers severity: ' . $severity . $host . '"' );
    $eq( in_array( 'no rule covers severity: critical' . $host, $r, TRUE ), FALSE, $class . ': critical is covered - no reason for it' );

    // the BP JSON asks for 'any' only: no rule for every threat, and the single severities not covered
    $saved = PH::$shadow_bp_jsonfile;
    PH::$shadow_bp_jsonfile = array( 'vulnerability' => array( 'rule' => array( 'visibility' => array( 'severity' => array( 'any' ), 'action' => array( '!allow' ) ) ) ),
        'spyware' => array( 'rule' => array( 'visibility' => array( 'severity' => array( 'any' ), 'action' => array( '!allow' ) ) ) ) );
    $r = $p->$reasons( 'visibility' );
    $eq( array( $p->$visibility(), $r[0] ?? null, in_array( 'no rule covers severity: low' . $host, $r, TRUE ) ), array( FALSE, 'no rule covers every threat (severity: any)', TRUE ),
        $class . ': severity any only: "no rule covers every threat", then the single severities' );
    PH::$shadow_bp_jsonfile = $saved;

    // alert: visible, but not best practice - the rule that does not pass is named
    $p = profileWith( $class, array( 'any' => 'alert' ) );
    $eq( array( $p->$visibility(), $p->$reasons( 'visibility' ), $p->$bp() ), array( TRUE, array(), FALSE ), $class . ': rule any, alert: visible, not best practice' );
    $r = $p->$reasons( 'bp' );
    $eq( count( $r ) > 0 && strpos( implode( "\n", $r ), "rule 'rule-any' does not pass" ) !== FALSE, TRUE, $class . ': bp reason names the rule that does not pass' );

    // no rule at all
    $p = profileWith( $class, array() );
    $eq( array( $p->$visibility(), $p->$reasons( 'visibility' ) ), array( FALSE, array( 'the profile has no rule' ) ), $class . ': no rule: fails, "the profile has no rule"' );

    // not asked for by the BP JSON: N/A, no reason
    $saved = PH::$shadow_bp_jsonfile;
    PH::$shadow_bp_jsonfile = array( 'vulnerability' => array( 'rule' => array() ), 'spyware' => array( 'rule' => array() ) );
    $p = profileWith( $class, array( 'critical' => 'alert' ) );
    $eq( array( $p->$visibility(), $p->$reasons( 'visibility' ) ), array( NULL, array() ), $class . ': not in the BP JSON: N/A, no reason' );
    PH::$shadow_bp_jsonfile = $saved;
}

print $checks . " checks, " . count( $failed ) . " failed\n";
exit( count( $failed ) > 0 ? 1 : 0 );
