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
 * Filter (object is.misconfigured): services whose name says the other protocol, addresses whose name names another
 * IPv4 value. The former spelling is.missconfigured is deprecated: same result, one warning. Synthetic input tests/input/misconfigured.xml.
 *
 *   php tests/test_misconfigured.php
 */
$repo = dirname( __DIR__ );
$in = $repo . '/tests/input/misconfigured.xml';
$checks = 0; $failed = array();
$eq = function( $got, $want, $msg ) use ( &$checks, &$failed ) {
    $checks++; $ok = $got === $want;
    print ( $ok ? "ok   " : "FAIL " ) . $msg . ( $ok ? "" : "\n     got:  " . json_encode( $got ) . "\n     want: " . json_encode( $want ) ) . "\n";
    if( !$ok ) $failed[] = $msg;
};
$out = '';
$names = function( string $type, string $filter, string $more = '' ) use ( $repo, $in, &$out ) {
    exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=' . $type . ' in=' . escapeshellarg( $in ) .
        ' location=any ' . escapeshellarg( 'filter=' . $filter ) . ' actions=display ' . $more . ' 2>&1', $o );
    $out = implode( "\n", $o );
    preg_match_all( "/- object '(?:\e\[1m)?([^'\e]+)/", $out, $m );
    return $m[1];
};
$warning = 'this filter "object is.missconfigured" is deprecated, you should use "object is.misconfigured" instead!';
$service = array( 'udp-53-wrong', 'tcp-8080-wrong' );
$address = array( 'h-192.0.2.11-wrong', 'n-198.51.100.0-25-wrong', 'r-192.0.2.100-192.0.2.120-wrong', 'f-192.0.2.5' );
$eq( $names( 'service', '(object is.misconfigured)' ), $service,
    'service: /udp/i with protocol tcp, /tcp/i with protocol udp; a name with both, groups and other names not' );
$eq( substr_count( $out, 'deprecated' ), 0, 'service: no warning' );
$eq( $names( 'address', '(object is.misconfigured)' ), $address,
    'address: another address / prefix / range end in the name, an IPv4 address in the name of an fqdn object; /32, _24, dotted netmask, names without an IPv4 address: fine' );
$eq( substr_count( $out, 'deprecated' ), 0, 'address: no warning' );
$eq( array( $names( 'service', '(object is.missconfigured)' ), substr_count( $out, $warning ) ), array( $service, 1 ), 'service, the former spelling: same result and the warning' );
$eq( array( $names( 'address', '(object is.missconfigured)' ), substr_count( $out, $warning ) ), array( $address, 1 ), 'address, the former spelling: same result and the warning' );
$eq( array( $names( 'service', '(object is.missconfigured) and !(object is.missconfigured)' ), substr_count( $out, $warning ) ), array( array(), 1 ), 'the warning once per run' );
$json = json_decode( (string)file_get_contents( $repo . '/utils/lib/util_action_filter.json' ), TRUE );
foreach( array( 'service', 'address' ) as $type )
{
    $ops = $json[$type]['filter']['object']['operators'] ?? array();
    $eq( array( isset( $ops['is.misconfigured'] ), isset( $ops['is.misconfigured']['deprecated'] ), $ops['is.missconfigured']['deprecated'] ?? null ), array( TRUE, FALSE, $warning ),
        'util_action_filter.json, ' . $type . ': the filter, the former spelling as deprecated' );
}

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
exit( count( $failed ) ? 1 : 0 );
