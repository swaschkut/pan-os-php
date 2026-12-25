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
 * An address object whose value is a variable of SCM ($srv-web, $net), synthetic SCM configuration:
 *  - IP4Map / IP6Map::mapFromText() of a variable: no entry (before: an entry with start / end null - PHP 8.5
 *    "Using null as an array offset" in sortArrayByStartValue(), "bcdiv(): Passing null" in cidr::inet_itop(), and "::"
 *    in src_resolved_sum / dst_resolved_sum of exportToHtml / exportToExcel ResolveAddressSummary)
 *  - a variable with '-' was read as an IP range: "'$srv' is not a valid IP" (the run stopped)
 *  - Address::getIPcount(): false (no IP), not 1
 *   php tests/test_address_variable_summary.php
 */
$repo = dirname( __DIR__ );
$checks = 0;
$failed = array();
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok  " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
        $failed[] = " - " . $what . "\n      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got );
}
$dir = sys_get_temp_dir() . '/addrvar-' . getmypid();
@mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );

// the library directly: the map of a variable
file_put_contents( $dir . '/map.php', '<?php
set_include_path(' . var_export( $repo, TRUE ) . '); require_once "lib/pan_php_framework.php";
error_reporting( E_ALL ); set_error_handler( function( $no, $str ) { echo "PHPERROR " . $str . "\n"; return TRUE; } );
$out = array();
foreach( array( \'$srv-web\', \'$net\', \'192.0.2.0/24\', \'2001:db8::/32\' ) as $v )
    $out[$v] = array( IP4Map::mapFromText( $v )->count(), IP6Map::mapFromText( $v )->count() );
$m = new IP4Map(); $m->addMap( IP4Map::mapFromText( \'$net\' ), TRUE ); $m->addMap( IP4Map::mapFromText( \'192.0.2.0/24\' ), TRUE ); $m->sortAndRecalculate();
$out["dump"] = $m->dumpToString();
echo json_encode( $out );' );
exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $dir . '/map.php' ) . ' 2>&1', $mo );
$last = json_decode( (string)end( $mo ), TRUE );
eq( array( $last, preg_grep( '/^PHPERROR/', $mo ) ), array( array( '$srv-web' => array( 0, 0 ), '$net' => array( 0, 0 ), '192.0.2.0/24' => array( 1, 1 ),
    '2001:db8::/32' => array( 1, 1 ), 'dump' => '192.0.2.0-192.0.2.255' ), array() ),
    'IP4Map / IP6Map of a variable: no entry, no PHP error; other values unchanged' );

// type=rule exportToHtml ResolveAddressSummary on an SCM configuration (the synthetic tests/input/SCM-import.xml with two folders more)
$folders = '<entry name="Objects-F"><parent>ngfw-shared</parent><address>'
    . '<entry name="h-var-dash"><ip-netmask>$srv-web</ip-netmask></entry><entry name="h-var"><ip-netmask>$net</ip-netmask></entry>'
    . '<entry name="h-ok"><ip-netmask>192.0.2.7</ip-netmask></entry></address>'
    . '<address-group><entry name="G-var"><static><member>h-var-dash</member><member>h-ok</member></static></entry></address-group></entry>'
    . '<entry name="Rules-F"><parent>Objects-F</parent><pre-rulebase><security><rules><entry name="r-var"><from><member>any</member></from><to><member>any</member></to>'
    . '<source><member>G-var</member></source><destination><member>h-var</member></destination><source-user><member>any</member></source-user>'
    . '<category><member>any</member></category><application><member>any</member></application><service><member>any</member></service>'
    . '<action>allow</action></entry></rules></security></pre-rulebase></entry>';
$x = str_replace( '<entry name="FR Datacenter">', $folders . '<entry name="FR Datacenter">', (string)file_get_contents( $repo . '/tests/input/SCM-import.xml' ) );
file_put_contents( $dir . '/scm.xml', $x );
$o = array();
exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' -d error_reporting=-1 -d display_errors=stderr ' . escapeshellarg( $repo . '/utils/pan-os-php.php' )
    . ' type=rule in=scm.xml location=Rules-F ' . escapeshellarg( 'actions=exporttohtml:rules.html,ResolveAddressSummary' ) . ' 2>&1', $o, $rc );
$s = explode( '</table>', (string)@file_get_contents( $dir . '/rules.html' ) )[0];
preg_match_all( '#<th[^>]*>(.*?)</th>#s', $s, $h );
$head = array_map( function( $x ) { return trim( strip_tags( $x ) ); }, $h[1] );
$row = array();
preg_match_all( '#<tr[^>]*>(.*?)</tr>#s', $s, $tr );
foreach( $tr[1] as $r )
{
    preg_match_all( '#<td[^>]*>(.*?)</td>#s', $r, $td );
    if( count( $td[1] ) === count( $head ) )
        $row = array_combine( $head, array_map( function( $v ) { return trim( html_entity_decode( strip_tags( preg_replace( '#<br\s*/?>#', '|', $v ) ) ) ); }, $td[1] ) );
}
$text = implode( "\n", $o );
eq( array( $rc, strpos( $text, 'not a valid IP' ) !== FALSE, preg_match( '/Deprecated|Warning|Fatal/', $text ) === 1 ), array( 0, FALSE, FALSE ),
    'exportToHtml ResolveAddressSummary with variables (also with \'-\'): runs, no PHP message' );
eq( array( $row['src_resolved_sum'] ?? null, $row['dst_resolved_sum'] ?? null, $row['src_resolved_nested_value'] ?? null ),
    array( '192.0.2.7|h-var-dash', 'h-var', '$srv-web = UNDEFINED|192.0.2.7' ), 'a variable without a definition is listed by name in the summary (not "::"); the nested values name the variable and say that it is undefined' );

// Address::getIPcount() of a variable
file_put_contents( $dir . '/count.php', '<?php
set_include_path(' . var_export( $repo, TRUE ) . '); require_once "lib/pan_php_framework.php";
$pan = new BuckbeakConf(); $pan->load_from_file(' . var_export( $dir . '/scm.xml', TRUE ) . ');
$f = $pan->findContainer("Objects-F");
echo json_encode( array( $f->addressStore->find("h-var")->getIPcount(), $f->addressStore->find("h-ok")->getIPcount() ) );' );
$co = array();
exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $dir . '/count.php' ) . ' 2>/dev/null', $co );
eq( json_decode( (string)end( $co ), TRUE ), array( FALSE, 1 ), 'Address::getIPcount(): a variable has no IP (false), a host 1' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $x )
    echo $x . "\n";
exit( count( $failed ) ? 1 : 0 );
