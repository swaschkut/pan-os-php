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
 * lib/resources/panos-defaults.json "values": every reference into predefined.xml exists and lists names, and the
 * values the shipped BP JSON files use are found there (severity, file types, DNS security categories, threat
 * categories, models).
 *   php tests/test_panos_defaults_values.php
 */
$here = dirname( __FILE__ );
$failed = array(); $checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    print ( $actual === $expected ? "ok   " : "FAIL " ) . $msg . "\n";
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
}

$defaults = json_decode( file_get_contents( $here . '/../lib/resources/panos-defaults.json' ), TRUE );
eq( is_array( $defaults ), TRUE, 'panos-defaults.json is valid JSON' );
$doc = new DOMDocument();
$doc->load( $here . '/../lib/object-classes/predefined.xml', LIBXML_PARSEHUGE );
$xp = new DOMXPath( $doc );

/** profile type => setting path => possible values (predefined + plus) */
$values = array();
foreach( $defaults as $type => $settings )
{
    if( !is_array( $settings ) || in_array( $type, array( 'comment', 'format', 'features' ), TRUE ) )
        continue;
    foreach( $settings as $path => $setting )
    {
        if( !isset( $setting['values']['predefined'] ) )
            continue;
        $names = array();
        foreach( $xp->query( $setting['values']['predefined'] ) as $node )
            $names[] = $node->nodeValue;
        eq( count( $names ) > 0, TRUE, $type . ' ' . $path . ': ' . $setting['values']['predefined'] . ' lists ' . count( $names ) . ' names' );
        $values[$type][$path] = array_merge( $names, $setting['values']['plus'] ?? array() );
    }
}
eq( count( $values, COUNT_RECURSIVE ) - count( $values ) > 10, TRUE, 'references found' );
// the "required, no default" settings have a reference
foreach( $defaults as $type => $settings )
    if( is_array( $settings ) && !in_array( $type, array( 'comment', 'format', 'features' ), TRUE ) )
        foreach( $settings as $path => $setting )
            if( is_array( $setting ) && array_key_exists( 'default', $setting ) && $setting['default'] === null && strpos( $setting['note'] ?? '', 'required' ) !== FALSE )
                eq( isset( $setting['values'] ), TRUE, $type . ' ' . $path . ' (required, no default): has values' );

$in = function( array $used, string $type, string $path, string $what ) use ( $values ) {
    $missing = array_values( array_diff( array_unique( $used ), $values[$type][$path] ?? array() ) );
    eq( $missing, array(), $what . ': every value is in ' . $type . ' ' . $path );
};
foreach( array( 'bp_sp_panw.json', 'scm_bp_sp_panw.json' ) as $file )
{
    $bp = json_decode( file_get_contents( $here . '/../utils/api/v1/bp/' . $file ), TRUE );
    foreach( array( 'spyware', 'vulnerability' ) as $type )
        foreach( array( 'bp', 'visibility' ) as $section )
            if( isset( $bp[$type]['rule'][$section]['severity'] ) )
                $in( $bp[$type]['rule'][$section]['severity'], $type, 'rules/entry/severity', $file . ' ' . $type . ' ' . $section . ' severity' );
    if( isset( $bp['vulnerability']['rule']['bp']['category-exclude'] ) )
        $in( $bp['vulnerability']['rule']['bp']['category-exclude'], 'vulnerability', 'rules/entry/category', $file . ' vulnerability category-exclude' );
    if( isset( $bp['file-blocking']['rule']['bp']['block']['filetype'] ) )
        $in( $bp['file-blocking']['rule']['bp']['block']['filetype'], 'file-blocking', 'rules/entry/file-type', $file . ' file-blocking block filetype' );
    foreach( array( 'bp', 'visibility' ) as $section )
    {
        $dns = array();
        foreach( $bp['spyware']['dns'][$section]['action'] ?? array() as $entry )
            $dns = array_merge( $dns, $entry['type'] ?? array() );
        if( $dns )
            $in( $dns, 'spyware', 'botnet-domains/dns-security-categories/entry', $file . ' spyware dns ' . $section . ' categories' );
    }
}
$adns = array_keys( $defaults['spyware']['botnet-domains/advanced-dns-security-categories/entry']['categories'] );
eq( array_values( array_intersect( $adns, $values['spyware']['botnet-domains/dns-security-categories/entry'] ) ), array(), 'advanced DNS categories are not in pan-dns-security-categories (reference: note only)' );
foreach( array( 'spyware' => 'mica-engine-spyware-enabled/entry/inline-policy-action', 'vulnerability' => 'mica-engine-vulnerability-enabled/entry/inline-policy-action',
             'virus' => 'mlav-engine-filebased-enabled/entry/mlav-policy-action' ) as $type => $path )
    $in( array_keys( $defaults[$type][$path]['models'] ), $type, $path, $type . ' models of panos-defaults.json' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    print " - " . $f . "\n";
exit( count( $failed ) ? 1 : 0 );
