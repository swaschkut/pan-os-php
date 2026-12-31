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
 * exportToExcel / exportToHtml with ResolveGroupPath: the groups the members come from, line for line beside the existing
 * columns - type=rule ..._resolved_nested_group, type=address / type=service "member type" and "parent of nested member".
 * Without the option the export has the same columns as before. Also through type=html-merger. Synthetic configurations.
 *
 *   php tests/test_export_group_path.php
 */
$repo = dirname( __DIR__ );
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
$dir = sys_get_temp_dir() . '/grouppath-' . getmypid();
mkdir( $dir . '/m', 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$run = function( string ...$args ) use ( $repo, $dir ): array {
    $o = array();
    exec( 'cd ' . escapeshellarg( $dir . '/m' ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . implode( ' ', array_map( 'escapeshellarg', $args ) ) . ' 2>&1', $o, $rc );
    return array( $rc, implode( "\n", $o ) );
};
/** name => column => lines of the cell */
$table = function( string $file ) use ( $dir ): array {
    $d = new DOMDocument();
    libxml_use_internal_errors( TRUE );
    $d->loadHTML( is_file( $dir . '/m/' . $file ) ? preg_replace( '#<br\s*/?>#', '|', (string)file_get_contents( $dir . '/m/' . $file ) ) : '<p></p>' );
    $x = new DOMXPath( $d );
    $head = array_map( function( $n ) { return trim( $n->textContent ); }, iterator_to_array( $x->query( '(//table)[1]//th' ) ) );
    $out = array();
    foreach( $x->query( '(//table)[1]//tr[td]' ) as $tr )
    {
        $td = array_map( function( $n ) { return $n->textContent; }, iterator_to_array( $x->query( 'td', $tr ) ) );
        if( count( $td ) !== count( $head ) )
            return array( 'columns' => array( count( $td ), count( $head ) ) );
        $row = array_combine( $head, $td );
        $out[$row['name']] = $row;
    }
    return $out;
};
file_put_contents( $dir . '/fw.xml', '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><network/><vsys><entry name="vsys1"><address><entry name="web-1"><ip-netmask>10.1.1.10</ip-netmask></entry><entry name="web-2"><ip-netmask>10.1.1.11</ip-netmask></entry><entry name="db"><ip-netmask>10.2.0.5</ip-netmask></entry><entry name="mgmt"><ip-netmask>10.9.0.0/24</ip-netmask></entry></address><address-group><entry name="G-WEB"><static><member>web-1</member><member>web-2</member></static></entry><entry name="G-DB"><static><member>db</member><member>web-2</member></static></entry><entry name="G-ALL"><static><member>G-WEB</member><member>mgmt</member><member>G-DB</member></static></entry></address-group><service><entry name="t1"><protocol><tcp><port>1</port></tcp></protocol></entry><entry name="t2"><protocol><tcp><port>2</port></tcp></protocol></entry></service><service-group><entry name="S-IN"><members><member>t1</member></members></entry><entry name="S"><members><member>S-IN</member><member>t2</member></members></entry></service-group><rulebase><security><rules><entry name="r1"><from><member>any</member></from><to><member>any</member></to><source><member>mgmt</member><member>G-ALL</member><member>G-DB</member><member>192.0.2.1</member></source><destination><member>any</member></destination><application><member>any</member></application><service><member>t2</member><member>S</member></service><action>allow</action></entry></rules></security></rulebase></entry></vsys></entry></devices></config>' );
$run( 'type=rule', 'in=../fw.xml', 'location=any', 'actions=exportToExcel:r.html,ResolveAddressSummary|ResolveServiceSummary|ResolveGroupPath' );
$r = $table( 'r.html' )['r1'] ?? array();
eq( array( $r['src_resolved_nested_name'] ?? null, $r['src_resolved_nested_group'] ?? null ), array( 'mgmt|web-1|web-2|mgmt|db|db|web-2|192.0.2.1', '---|G-ALL > G-WEB|G-ALL > G-WEB|G-ALL|G-ALL > G-DB|G-DB|G-DB|---' ),
    'type=rule: the groups from the one the rule names down to the one that holds the object; --- for an object of the rule; two ways: the first' );
eq( array( $r['service_resolved_nested_name'] ?? null, $r['service_resolved_nested_group'] ?? null, $r['dst_resolved_nested_group'] ?? null ), array( 't2|t1|t2', '---|S > S-IN|S', '---|---' ), 'type=rule: services; any: its two lines (IPv4 / IPv6), as dst_resolved_nested_name' );
$h = array_keys( $r );
$at = function( $c ) use ( $h ) { return array_search( $c, $h, TRUE ); };
eq( array( $at( 'src_resolved_nested_group' ) - $at( 'src_resolved_nested_name' ), $at( 'dst_resolved_nested_group' ) - $at( 'dst_resolved_nested_name' ), $at( 'service_resolved_nested_group' ) - $at( 'service_resolved_nested_name' ) ), array( 1, 1, 1 ), 'the column is beside the names' );

$run( 'type=address', 'in=../fw.xml', 'location=any', 'actions=exportToExcel:a.html,NestedMembers|ResolveGroupPath' );
$a = $table( 'a.html' );
eq( array( $a['G-ALL']['value'] ?? null, $a['G-ALL']['member type'] ?? null, $a['G-ALL']['nested members'] ?? null, $a['G-ALL']['parent of nested member'] ?? null, $a['web-1']['value'] ?? null ),
    array( 'G-WEB|mgmt|G-DB', 'group-static|ip-netmask|group-static', 'web-1|web-2|mgmt|db', 'G-WEB|G-WEB|G-ALL|G-DB', '10.1.1.10' ), 'type=address: member type, parent of nested member' );
$run( 'type=service', 'in=../fw.xml', 'location=any', 'actions=exportToExcel:s.html,NestedMembers|ResolveGroupPath' );
$s = $table( 's.html' );
eq( array( $s['S']['members'] ?? null, $s['S']['member type'] ?? null, $s['S']['nested members'] ?? null, $s['S']['parent of nested member'] ?? null, $s['t1']['dport'] ?? null ),
    array( 'S-IN|t2', 'group|service-tcp', 't1|t2', 'S-IN|S', '1' ), 'type=service: member type, parent of nested member' );

// not asked for: no new column
$run( 'type=rule', 'in=../fw.xml', 'location=any', 'actions=exportToHtml:r0.html,ResolveAddressSummary|ResolveServiceSummary' );
$run( 'type=address', 'in=../fw.xml', 'location=any', 'actions=exportToHtml:a0.html,NestedMembers' );
$run( 'type=service', 'in=../fw.xml', 'location=any', 'actions=exportToHtml:s0.html,NestedMembers' );
$drop = function( array $row, array $cols ) { return array_diff_key( $row, array_flip( $cols ) ); };
$new = array( 'src_resolved_nested_group', 'dst_resolved_nested_group', 'service_resolved_nested_group', 'member type', 'parent of nested member' );
eq( array( $table( 'r0.html' )['r1'] ?? null, $table( 'a0.html' )['G-ALL'] ?? null, $table( 's0.html' )['S'] ?? null ), array( $drop( $r, $new ), $drop( $a['G-ALL'] ?? array(), $new ), $drop( $s['S'] ?? array(), $new ) ),
    'without ResolveGroupPath: the columns as before; with it only the new ones are added' );
list( , $log ) = $run( 'type=rule', 'in=../fw.xml', 'location=any', 'actions=exportToExcel:x.html,ResolveGroupPath' );
eq( array( strpos( $log, 'no effect without ResolveAddressSummary' ) !== FALSE, isset( $table( 'x.html' )['r1']['src_resolved_nested_group'] ) ), array( TRUE, FALSE ), 'ResolveGroupPath alone: said' );

// the number of lines fits on firewall, Panorama and SCM configurations (dynamic groups, groups of other locations, EDL …)
$bad = array();
$groups = 0;
foreach( array( 'panorama-10.0-merger.xml', 'nat-security-panorama.xml', 'nat-security-fw.xml', 'effective-panorama.xml', 'regions.xml', 'SCM-import.xml' ) as $file )
{
    $in = 'in=' . $repo . '/tests/input/' . $file;
    foreach( array( 'rule' => array( 'ResolveAddressSummary|ResolveServiceSummary', array( 'src_resolved_nested_name' => 'src_resolved_nested_group', 'dst_resolved_nested_name' => 'dst_resolved_nested_group', 'service_resolved_nested_name' => 'service_resolved_nested_group' ) ),
        'address' => array( 'NestedMembers', array( 'value' => 'member type', 'nested members' => 'parent of nested member' ) ), 'service' => array( 'NestedMembers', array( 'members' => 'member type', 'nested members' => 'parent of nested member' ) ) ) as $type => list( $fields, $pairs ) )
    {
        list( $rc ) = $run( 'type=' . $type, $in, 'location=any', 'actions=exportToExcel:l.html,' . $fields . '|ResolveGroupPath' );
        $rows = $table( 'l.html' );
        if( $rc !== 0 || isset( $rows['columns'] ) )
            $bad[] = $file . ' ' . $type;
        else
            foreach( $rows as $name => $row )
                foreach( $pairs as $c => $g )
                {
                    if( trim( $row[$g], "| \n-" ) === '' )
                        continue;
                    $groups++;
                    if( substr_count( $row[$c], '|' ) !== substr_count( $row[$g], '|' ) )
                        $bad[] = $file . ' ' . $type . ' ' . $name . ' ' . $g;
                }
    }
}
eq( array( $bad, $groups > 20 ), array( array(), TRUE ), 'as many lines as the column beside it on firewall, Panorama and SCM' );

exec( 'python3 -c "import xlsxwriter, lxml" 2>&1', $py, $rc );
if( $rc !== 0 )
    echo "skip type=html-merger: python3 without xlsxwriter / lxml\n";
else
{
    array_map( 'unlink', glob( $dir . '/m/[!r]*' ) );
    unlink( $dir . '/m/r0.html' );
    file_put_contents( $dir . '/m/z.html', "<html><body><table><tr><th>a</th></tr><tr><td>one<br />\ntwo</td></tr><tr><td>k<script>var x;</script>&auml;<b>m</b></td></tr></table></body></html>" );
    $run( 'type=html-merger', 'exportCSV=w.xlsx', 'projectfolder=' . $dir . '/m' );
    $zip = new ZipArchive();
    $strings = array();
    if( $zip->open( $dir . '/m/w.xlsx' ) === TRUE )
    {
        $d = new DOMDocument();
        $d->loadXML( (string)$zip->getFromName( 'xl/sharedStrings.xml' ) );
        foreach( $d->getElementsByTagName( 'si' ) as $si )
            $strings[] = $si->textContent;
    }
    eq( array( in_array( str_replace( '|', "\n", $r['src_resolved_nested_group'] ?? '' ), $strings, TRUE ), in_array( "one\ntwo", $strings, TRUE ), in_array( 'käm', $strings, TRUE ) ), array( TRUE, TRUE, TRUE ), 'html-merger: an empty first / last line of a cell stays; <br /> with a line feed is one line break; code of a page is no text' );
}
echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
