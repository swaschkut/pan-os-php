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
 * The shipped playbooks are run by older releases too (release validation: the same playbook for main / dev / beta /
 * alpha). A key of a step that a release does not know is passed on as an argument there and stops the playbook. So:
 * every key of a step is an argument of pan-os-php or one every release skips (comment, pie_slice, html-merger-*);
 * a key that needs a newer release ("scm", "platform") is only allowed when the playbook notes it in "compatibility".
 *
 *   php tests/test_playbook_compatibility.php
 */
$repo = dirname( __DIR__ );
$checks = 0; $failed = 0;
function check( $cond, $msg )
{
    global $checks, $failed;
    $checks++;
    if( $cond ) { print "ok   " . $msg . "\n"; return; }
    $failed++;
    print "FAIL " . $msg . "\n";
}

// keys every release skips / reads as the step itself
$skipped = array( 'type', 'comment', 'pie_slice' );
// keys of newer releases: allowed with a note in "compatibility"
$newer = array( 'scm', 'platform' );
foreach( glob( $repo . '/utils/api/v1/playbook/*.json' ) as $file )
{
    $name = basename( $file );
    $j = json_decode( (string)file_get_contents( $file ), TRUE );
    check( is_array( $j ) && isset( $j['command'] ), $name . ': a playbook' );
    if( !is_array( $j ) || !isset( $j['command'] ) )
        continue;
    $notes = json_encode( $j['compatibility']['changes'] ?? array() );
    $bad = array();
    foreach( array_values( $j['command'] ) as $n => $step )
        foreach( $step as $key => $value )
        {
            if( in_array( $key, $skipped, TRUE ) || strpos( $key, 'html-merger-' ) === 0 )
                continue;
            if( in_array( $key, $newer, TRUE ) )
            {
                if( strpos( $notes, '\"' . $key . '\"' ) === FALSE && strpos( $notes, '"' . $key . '"' ) === FALSE && strpos( $notes, $key ) === FALSE )
                    $bad[] = 'step ' . ( $n + 1 ) . ' "' . $key . '" (newer releases only) - not noted in "compatibility"';
                continue;
            }
            // an argument: its value is "<key>=…" or, for an argument without a value, "<key>" (as pan-os-php gets it)
            if( !is_string( $value ) || ( stripos( $value, $key . '=' ) !== 0 && strcasecmp( $value, $key ) !== 0 ) )
                $bad[] = 'step ' . ( $n + 1 ) . ' "' . $key . '": not an argument "' . $key . '=…" - an older release would pass it on';
        }
    check( count( $bad ) === 0, $name . ': every key of a step is an argument, a key every release skips, or a noted newer one' . ( count( $bad ) ? ' - ' . implode( '; ', array_slice( $bad, 0, 5 ) ) : '' ) );
}

// visibility.json: the notes are there and name the release since which
$v = json_decode( (string)file_get_contents( $repo . '/utils/api/v1/playbook/visibility.json' ), TRUE );
$changes = $v['compatibility']['changes'] ?? array();
check( count( $changes ) > 0 && count( array_filter( $changes, function( $c ) { return preg_match( '/^\d+\.\d+\.\d+$/', $c['since'] ?? '' ) && !empty( $c['what'] ) && !empty( $c['older'] ); } ) ) === count( $changes ),
    'visibility.json: compatibility notes with since / what / older' );
// the step that 2.1.63 can only run on the predefined profile types
foreach( $v['command'] as $step )
    if( ( $step['actions'] ?? '' ) === 'actions=clone-predefined-and-change-references' )
        check( strpos( $step['securityprofiletype'] ?? '', 'predefined-url,' ) === FALSE && substr( $step['securityprofiletype'] ?? '', -15 ) !== ',predefined-url'
            && strpos( $step['securityprofiletype'] ?? '', 'predefined-url-filtering' ) !== FALSE,
            'visibility.json: clone-predefined-and-change-references only on the predefined profile types (not the URL categories - 2.1.63)' );

// the shipped BP JSON: every inline-policy-action entry has an action (2.1.61 / 2.1.62 read it of every entry)
$bp = json_decode( (string)file_get_contents( $repo . '/utils/api/v1/bp/scm_bp_sp_panw.json' ), TRUE );
$noAction = array();
foreach( $bp as $type => $parts )
    foreach( is_array( $parts ) ? $parts : array() as $part => $sections )
        foreach( is_array( $sections ) ? $sections : array() as $section => $d )
            foreach( ( is_array( $d ) ? ( $d['inline-policy-action'] ?? array() ) : array() ) as $i => $entry )
                if( empty( $entry['action'] ) )
                    $noAction[] = $type . '/' . $part . '/' . $section . '/' . $i;
check( count( $noAction ) === 0, 'scm_bp_sp_panw.json: every inline-policy-action entry has an action' . ( count( $noAction ) ? ' - ' . implode( ', ', $noAction ) : '' ) );

print "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
