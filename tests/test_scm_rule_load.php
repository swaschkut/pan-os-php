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
 * The rules of an SCM tenant read straight from the export give the same report as over the XML file. Synthetic export:
 * All > P > F1; snippet INIT attached to All, LATE and HIDE attached to F1, predefined-snippet attached nowhere.
 *  - predefined-snippet is loaded first; its external dynamic list is found by a snippet attached to All
 *  - a name without object is a placeholder of the place that uses it, variables have the value of this place
 *  - service application-default, application groups, all URL categories, source port, timeout, the counts of groups
 *  - type=html-merger: lines, too long cells, URLs, formulas; exportToExcel to .xls
 *
 *   php tests/test_scm_rule_load.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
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
$dir = sys_get_temp_dir() . '/scmload-' . getmypid();
@mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );

$id = 0;
$o = function( array $a ) use ( &$id ) { return $a + array( 'id' => 'id-' . ( ++$id ) ); };
$write = function( string $exp, bool $variables ) use ( $o ) {
    $w = function( $f, $d ) use ( $exp ) { if( !is_dir( dirname( "$exp/$f" ) ) ) mkdir( dirname( "$exp/$f" ), 0700, TRUE ); file_put_contents( "$exp/$f", json_encode( $d ) ); };
    $at = function( $k, $c, $f, $d ) use ( $w ) { $w( "config/$k/$c/$f.json", array( 'container' => $c, 'data' => $d ) ); };
    $w( 'manifest.json', array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) );
    $w( 'config/01_folders.json', array( 'data' => array( array( 'id' => 'f0', 'name' => 'All', 'parent' => '', 'type' => 'container', 'snippets' => array( 'INIT' ) ),
        array( 'id' => 'f1', 'name' => 'P', 'parent' => 'All', 'type' => 'container' ),
        array( 'id' => 'f2', 'name' => 'F1', 'parent' => 'P', 'type' => 'container', 'snippets' => array( 'HIDE', 'LATE' ) ) ) ) );
    $w( 'config/02_snippets.json', array( 'data' => array( array( 'id' => 's1', 'name' => 'INIT' ), array( 'id' => 's2', 'name' => 'LATE' ), array( 'id' => 's3', 'name' => 'HIDE' ),
        array( 'id' => 's0', 'name' => 'predefined-snippet', 'type' => 'predefined' ) ) ) );
    $w( 'config/03_devices.json', array( 'data' => array() ) );
    $rule = function( $n, $k, $c, $dst, $svc, $more = array() ) use ( $o ) {
        return $o( $more + array( 'name' => $n, $k => $c, 'from' => array( 'any' ), 'to' => array( 'any' ), 'source' => array( 'any' ), 'destination' => $dst, 'service' => $svc,
            'application' => array( 'any' ), 'category' => array( 'any' ), 'source_user' => array( 'any' ), 'action' => 'allow' ) );
    };
    $at( 'snippets', 'predefined-snippet', '60_external-dynamic-lists', array( $o( array( 'name' => 'Any IPv4', 'snippet' => 'predefined-snippet', 'type' => array( 'ip' => array( 'url' => 'https://lists.example.com/4' ) ) ) ) ) );
    $at( 'snippets', 'INIT', '84_security-rules-pre', array( $rule( 'r-init', 'snippet', 'INIT', array( 'Any IPv4', '$lo', '10.9.0.0/16' ), array( 'application-default' ), array( 'category' => array( 'c1', 'c&2', 'c3' ) ) ) ) );
    $at( 'snippets', 'LATE', '84_security-rules-pre', array( $rule( 'r-late', 'snippet', 'LATE', array( 'Any IPv4', '$lo', '10.9.0.0/16' ), array( 'svc-gone' ) ) ) );
    $at( 'snippets', 'HIDE', '84_security-rules-pre', array( $rule( 'r-hide', 'snippet', 'HIDE', array( 'h-p' ), array( 'any' ) ) ) );
    if( $variables )
        foreach( array( 'INIT' => '192.0.2.1/32', 'LATE' => '198.51.100.1/32' ) as $s => $v )
            $at( 'snippets', $s, '10_variables', array( $o( array( 'name' => '$lo', 'snippet' => $s, 'type' => 'ip-netmask', 'value' => $v ) ) ) );
    $at( 'folders', 'P', '20_addresses', array( $o( array( 'name' => 'h-p', 'folder' => 'P', 'ip_netmask' => '192.0.2.77/32' ) ) ) );
    $at( 'folders', 'F1', '84_security-rules-pre', array( $rule( 'r-f1', 'folder', 'F1', array( 'h-p' ), array( 'any' ) ) ) );
    $udp = function( $n, $p, $x = array() ) use ( $o ) { return $o( array( 'name' => $n, 'folder' => 'All', 'protocol' => array( 'udp' => array( 'port' => $p ) + $x ) ) ); };
    $at( 'folders', 'All', '30_services', array( $udp( 's-sport', '67', array( 'source_port' => '68' ) ), $udp( 's-time', '99', array( 'override' => array( 'timeout' => 10 ) ) ) ) );
    $at( 'folders', 'All', '31_service-groups', array( $o( array( 'name' => 'SG-T', 'folder' => 'All', 'members' => array( 's-time' ) ) ), $o( array( 'name' => 'SG-O', 'folder' => 'All', 'members' => array( 'SG-T', 's-sport' ) ) ) ) );
    $at( 'folders', 'All', '20_addresses', array( $o( array( 'name' => 'h1', 'folder' => 'All', 'ip_netmask' => '192.0.2.0/30' ) ), $o( array( 'name' => 'h2', 'folder' => 'All', 'ip_netmask' => '192.0.2.9/32' ) ) ) );
    $at( 'folders', 'All', '21_address-groups', array( $o( array( 'name' => 'A-IN', 'folder' => 'All', 'static' => array( 'h1' ) ) ), $o( array( 'name' => 'B-OUT', 'folder' => 'All', 'static' => array( 'A-IN', 'h2' ) ) ) ) );
    $at( 'folders', 'All', '41_application-groups', array( $o( array( 'name' => 'APPG', 'folder' => 'All', 'members' => array( 'ssl', 'my-app' ) ) ) ) );
    $at( 'folders', 'All', '40_applications', array( $o( array( 'name' => 'my-app', 'folder' => 'All', 'category' => 'business-systems', 'subcategory' => 'database', 'technology' => 'client-server', 'risk' => 1, 'default' => array( 'port' => array( 'tcp/9000' ) ) ) ) ) );
    $at( 'folders', 'All', '84_security-rules-pre', array( $rule( 'r-app', 'folder', 'All', array( 'B-OUT' ), array( 'application-default' ), array( 'application' => array( 'APPG' ) ) ),
        $rule( 'r-grp', 'folder', 'All', array( 'any' ), array( 'SG-T' ) ), $rule( 'r-dir', 'folder', 'All', array( 'any' ), array( 's-time', 's-sport' ) ) ) );
};
$write( $dir . '/a/1234567890/20261223-000000', TRUE );
$write( $dir . '/b/1234567890/20261223-000000', FALSE );

$run = function( string ...$args ) use ( $repo, $dir ): array {
    $out = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . implode( ' ', array_map( 'escapeshellarg', $args ) ) . ' 2>&1', $out, $rc );
    return array( $rc, implode( "\n", $out ) );
};
/** the cells of a sheet, by row */
$sheet = function( string $file ): array {
    $zip = new ZipArchive();
    if( $zip->open( $file ) !== TRUE )
        return array();
    $x = new DOMDocument();
    $strings = array();
    if( ( $s = $zip->getFromName( 'xl/sharedStrings.xml' ) ) !== FALSE )
    {
        $x->loadXML( $s, LIBXML_PARSEHUGE );
        foreach( $x->getElementsByTagName( 'si' ) as $si )
            $strings[] = $si->textContent;
    }
    $x->loadXML( (string)$zip->getFromName( 'xl/worksheets/sheet1.xml' ), LIBXML_PARSEHUGE );
    $rows = array();
    foreach( $x->getElementsByTagName( 'row' ) as $r )
    {
        $cells = array();
        foreach( $r->getElementsByTagName( 'c' ) as $c )
            $cells[preg_replace( '/\d+/', '', $c->getAttribute( 'r' ) )] = $c->getAttribute( 't' ) === 's' ? $strings[(int)$c->textContent] : ( $c->getElementsByTagName( 'f' )->length ? 'FORMULA' : $c->textContent );
        $rows[] = $cells;
    }
    return $rows;
};
$table = function( string $file ): array {
    $d = new DOMDocument();
    libxml_use_internal_errors( TRUE );
    $d->loadHTML( is_file( $file ) ? (string)file_get_contents( $file ) : '<p></p>' );
    libxml_clear_errors();
    $x = new DOMXPath( $d );
    foreach( iterator_to_array( $x->query( '//br' ) ) as $br )
        $br->parentNode->replaceChild( $d->createTextNode( '|' ), $br );
    $head = array_map( function( $n ) { return trim( $n->textContent ); }, iterator_to_array( $x->query( '(//table)[1]//th' ) ) );
    $out = array();
    foreach( $x->query( '(//table)[1]//tr[td]' ) as $tr )
    {
        $td = array_map( function( $n ) { return trim( $n->textContent ); }, iterator_to_array( $x->query( 'td', $tr ) ) );
        if( count( $td ) === count( $head ) )
        {
            $row = array_combine( $head, $td );
            $out[$row['name']] = $row;
        }
    }
    return $out;
};

$fields = 'ResolveAddressSummary|ResolveServiceSummary|ResolveServiceAppDefaultSummary|ResolveApplicationSummary|ResolveGroupPath';
/** rule => column => cell, the lines of a cell sorted: the order of the members differs between the export and a file */
$rules = function( string $in, string ...$more ) use ( $run, $table, $dir, $fields ): array {
    list( $rc, $log ) = $run( 'type=rule', 'in=' . $in, 'location=any', 'actions=exportToExcel:r.html,' . $fields, ...$more );
    $rows = $table( $dir . '/r.html' );
    unlink( $dir . '/r.html' );
    unset( $rows['BlockBadIPs'] );
    foreach( $rows as $name => $row )
        foreach( $row as $c => $cell )
            if( $c !== 'ID' )
            {
                $l = array_values( array_filter( explode( '|', $cell ), 'strlen' ) );
                sort( $l );
                $rows[$name][$c] = implode( '|', $l );
            }
    ksort( $rows );
    return array( $rc, array_map( function( $r ) { unset( $r['ID'] ); return $r; }, $rows ), $log );
};
$in = 'scm-export://' . $dir . '/a/1234567890';
list( $rc, $r, $log ) = $rules( $in, 'out=o.xml' );
eq( array( $rc, preg_match( "/PHP (Fatal|Warning|Deprecated|Notice)|'Any IPv4'/", $log ) ), array( 0, 0 ), 'the export is read, no PHP message, no missing predefined object' );
eq( strpos( $log, 'SNIPPET: predefined-snippet' ) !== FALSE && strpos( $log, 'SNIPPET: predefined-snippet' ) < strpos( $log, 'SNIPPET: INIT' ), TRUE, 'predefined-snippet is loaded before the snippets attached to All' );
eq( array( $r['r-init']['dst_resolved_nested_location'] ?? null, $r['r-init']['dst_resolved_nested_value'] ?? null ), array( 'INIT|INIT|predefined-snippet', '10.9.0.0/16|EDL|differs per firewall: 192.0.2.1/32 (from INIT), 198.51.100.1/32 (from LATE)' ),
    'snippet attached to All: predefined external dynamic list; the variable with its value as type=address location=any displays it (before: unresolved)' );
eq( $r['r-late']['dst_resolved_nested_location'] ?? null, 'LATE|LATE|predefined-snippet', 'a name without object is shown at the snippet of the rule, not at the first one that uses it' );
eq( $r['r-f1']['dst_resolved_sum'] ?? null, '192.0.2.77', 'a placeholder of an attached snippet does not hide the object of a parent folder' );
eq( array( $r['r-app']['service_resolved_nested_name'] ?? null, $r['r-app']['service_appdefault_resolved_sum'] ?? null, preg_match( '/my-app,business-systems/', $r['r-app']['application_resolved_sum'] ?? '' ) ),
    array( '', 'tcp/443,ssl|tcp/9000,my-app', 1 ), 'service application-default is no service object; application group with a custom application' );
eq( array( $r['r-init']['url_category'] ?? null, $r['r-dir']['service_resolved_sum'] ?? null, $r['r-grp']['service_resolved_sum'] ?? null ), array( 'c&2|c1|c3', 'sport:udp/68|udp/67|udp/99 timeout:10', 'udp/99 timeout:10' ),
    'every URL category; source port; timeout for a service of the rule and for a member of a group' );
list( , $x ) = $rules( 'o.xml' );
/** the cells that differ: rule / column => [ one, other ] */
$differ = function( array $a, array $b ): array {
    $out = array();
    foreach( array_unique( array_merge( array_keys( $a ), array_keys( $b ) ) ) as $rule )
        foreach( array_unique( array_merge( array_keys( $a[$rule] ?? array() ), array_keys( $b[$rule] ?? array() ) ) ) as $c )
            if( ( $a[$rule][$c] ?? null ) !== ( $b[$rule][$c] ?? null ) )
                $out[$rule . ' / ' . $c] = array( $a[$rule][$c] ?? null, $b[$rule][$c] ?? null );
    return $out;
};
eq( array( count( $r ), $differ( $r, $x ) ), array( 7, array() ), 'the same cells straight from the export and from the file saved with out=' );
$run( 'type=scm-export-xml', 'in=' . $in, 'out=full.xml' );
list( , $x ) = $rules( 'full.xml' );
eq( $differ( $r, $x ), array(), 'the same cells over type=scm-export-xml' );

// the value of a variable: of the snippet of the rule, not of the other snippet that defines it
$values = function( string $in, string $location ) use ( $run ): string {
    list( , $log ) = $run( 'type=address', 'in=' . $in, 'location=' . $location, 'filter=(name eq $lo)', 'actions=display' );
    return preg_match( "/'\\\$lo' +type: 'variable' +value: '([^']*)'/", $log, $m ) ? $m[1] : 'no value: ' . substr( $log, -300 );
};
eq( $values( $in, 'LATE' ), '198.51.100.1/32 (from LATE)', 'a variable two snippets define: the value of the snippet of the rule' );
eq( $values( 'scm-export://' . $dir . '/b/1234567890', 'LATE' ), 'variables not loaded', 'an export without variables: not reported as UNDEFINED' );

$run( 'type=address', 'in=' . $in, 'location=any', 'filter=(object is.group)', 'actions=exportToExcel:a.html,NestedMembers' );
$run( 'type=service', 'in=' . $in, 'location=any', 'filter=(object is.group)', 'actions=exportToExcel:s.html,NestedMembers' );
$a = $table( $dir . '/a.html' );
$s = $table( $dir . '/s.html' );
eq( array( $a['A-IN']['IPcount'] ?? null, $a['B-OUT']['IPcount'] ?? null, $s['SG-O']['nested members count'] ?? null ), array( '4', '5', '2' ), 'nested groups counted: IPcount, nested members count' );

// written back to SCM: the source port is in the body
$c = new PanSCMExportConnector( $dir . '/a/1234567890' );
$pan = new BuckbeakConf();
$doc = new DOMDocument();
$doc->load( $repo . '/utils/develop/buckbeak_baseconfig.xml', XML_PARSE_BIG_LINES );
$pan->load_from_domxml( $doc );
ob_start();
$c->loadAll( $pan );
ob_end_clean();
$body = $c->getDataFromObject( $pan->findContainer( 'All' )->serviceStore->find( 's-sport' ) );
eq( $body['protocol'] ?? null, array( 'udp' => array( 'port' => '67', 'source_port' => '68' ) ), 'an update of the service in SCM keeps its source port' );

file_put_contents( $dir . '/fw.xml', '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><network/><vsys><entry name="vsys1"><service><entry name="s0"><protocol><tcp><port>1</port></tcp></protocol></entry></service></entry></vsys></entry></devices></config>' );
$run( 'type=service', 'in=fw.xml', 'out=fw2.xml', 'location=vsys1', 'actions=create-service:new-svc,tcp,8443' );
$f = (string)file_get_contents( $dir . '/fw2.xml' );
eq( array( strpos( $f, 'new-svc' ) !== FALSE, strpos( $f, 'nodefault' ) ), array( TRUE, FALSE ), 'create-service without a source port: none written' );

$run( 'type=rule', 'in=full.xml', 'location=any', 'actions=exportToExcel:r.xls,ResolveAddressSummary' );
$xls = (string)file_get_contents( $dir . '/r.xls' );
$run( 'type=rule', 'in=full.xml', 'location=any', 'actions=exportToExcel:r.html,ResolveAddressSummary' );
$html = (string)file_get_contents( $dir . '/r.html' );
eq( array( preg_match( '/^\s*br \{\s*mso-data-placement: same-cell/m', $xls ), strpos( $xls, 'td style="white-space: nowrap"' ), strpos( $xls, '<td>' ) !== FALSE, strpos( $html, 'td style="white-space: nowrap"' ) !== FALSE ),
    array( 1, FALSE, TRUE, TRUE ), '.xls: lines stay in their cell, no nowrap; .html as before' );

exec( 'python3 -c "import pandas, bs4, xlsxwriter, lxml" 2>&1', $py, $rc );
if( $rc !== 0 )
    echo "skip type=html-merger: python3 without pandas / bs4 / xlsxwriter / lxml\n";
else
{
    mkdir( $dir . '/m' );
    $long = implode( '<br />', array_fill( 0, 4000, 'member-0123' ) );
    $url = 'https://www.example.com/' . str_repeat( 'x', 2500 );
    file_put_contents( $dir . '/m/t.html', '<html><body><table><tr><th>a</th><th>b</th><th>c</th></tr>'
        . '<tr><td>l1<br />l2<BR>l3</td><td>' . $long . '</td><td>after</td></tr><tr><td>' . $url . '</td><td>=1+1</td><td>after</td></tr>'
        . '<tr><td>https://a.example/<br />https://b.example/</td><td>' . str_repeat( "\u{1F600}", 20000 ) . '</td><td>after</td></tr></table></body></html>' );
    list( , $log ) = $run( 'type=html-merger', 'exportCSV=w.xlsx', 'projectfolder=' . $dir . '/m' );
    $w = $sheet( is_file( $dir . '/m/w.xlsx' ) ? $dir . '/m/w.xlsx' : $dir . '/w.xlsx' );
    $cut = explode( "\n", $w[1]['B'] ?? '' );
    $mark = array_pop( $cut );
    eq( array( $w[1]['A'] ?? null, array_unique( $cut ), strpos( $mark, '[cut at the Excel limit' ) === 0, strlen( $w[1]['B'] ?? '' ) <= 32767, count( $cut ) > 2700, $w[1]['C'] ?? null ),
        array( "l1\nl2\nl3", array( 'member-0123' ), TRUE, TRUE, TRUE, 'after' ), 'html-merger: lines kept; a cell over the limit is cut at a line, marked, the row goes on' );
    eq( array( ( $w[2]['A'] ?? '' ) === $url, $w[2]['B'] ?? null, $w[2]['C'] ?? null, $w[3]['A'] ?? null, $w[3]['C'] ?? null ), array( TRUE, '=1+1', 'after', "https://a.example/\nhttps://b.example/", 'after' ),
        'html-merger: long URL, text with =, several URLs: text' );
    eq( array( substr_count( $log, 'cell cut at the Excel limit' ), strpos( $log, "t.html, Excel row 2, column 'b'" ) !== FALSE ), array( 2, TRUE ), 'html-merger: cut cells are named in the output' );
}
echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
