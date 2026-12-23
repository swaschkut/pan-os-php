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
 * The application of a PBF rule (AppRuleContainer): shown, filtered, changed; an application group used by a PBF rule only
 * is used, a new name reaches the rule. Region / EDL in groups: IPcount. Synthetic firewall configurations.
 *
 *   php tests/test_pbf_application.php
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
$dir = sys_get_temp_dir() . '/pbfapp-' . getmypid();
mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
// p1 uses the group AG, p2 has no <application> (any); AG2 is not used
file_put_contents( $dir . '/fw.xml', '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><network/><vsys><entry name="vsys1"><application-group><entry name="AG"><members><member>ssl</member><member>dns</member></members></entry><entry name="AG2"><members><member>ssl</member></members></entry></application-group><rulebase><pbf><rules><entry name="p1"><from><zone><member>any</member></zone></from><source><member>any</member></source><destination><member>any</member></destination><application><member>AG</member></application><service><member>any</member></service><action><discard/></action></entry><entry name="p2"><from><zone><member>any</member></zone></from><source><member>any</member></source><destination><member>any</member></destination><service><member>any</member></service><action><discard/></action></entry></rules></pbf></rulebase></entry></vsys></entry></devices></config>' );
$run = function( string ...$args ) use ( $repo, $dir ): array {
    $o = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . implode( ' ', array_map( 'escapeshellarg', $args ) ) . ' 2>&1', $o, $rc );
    return array( $rc, implode( "\n", $o ) );
};
$rules = function( string $filter ) use ( $run ): array {
    list( $rc, $log ) = $run( 'type=rule', 'in=fw.xml', 'location=any', 'ruletype=pbf', 'filter=' . $filter, 'actions=display' );
    preg_match_all( "/Rule named '([^']+)'/", $log, $m );
    return array( $rc, $m[1] );
};
/** rule => applications in a saved configuration */
$apps = function( string $file ) use ( $dir ): array {
    $d = new DOMDocument();
    $d->load( $dir . '/' . $file );
    $out = array();
    foreach( ( new DOMXPath( $d ) )->query( '//pbf/rules/entry' ) as $e )
    {
        $out[$e->getAttribute( 'name' )] = array();
        foreach( ( new DOMXPath( $d ) )->query( 'application/member', $e ) as $m )
            $out[$e->getAttribute( 'name' )][] = $m->textContent;
    }
    return $out;
};
list( , $log ) = $run( 'type=rule', 'in=fw.xml', 'out=same.xml', 'location=any', 'ruletype=pbf', 'actions=display' );
eq( array( preg_match( '/Apps: +AG$/m', $log ), preg_match( '/Apps: +\*\*ANY\*\*$/m', $log ) ), array( 1, 1 ), 'display: the application; none in the rule: any' );
eq( $apps( 'same.xml' ), array( 'p1' => array( 'AG' ), 'p2' => array() ), 'loaded and saved: unchanged' );
eq( array( $rules( '(app has AG)' ), $rules( '(app is.any)' ), $rules( '(app has.nocase ag)' ), $rules( '(app has dns)' ) ), array( array( 0, array( 'p1' ) ), array( 0, array( 'p2' ) ), array( 0, array( 'p1' ) ), array( 0, array() ) ), 'filters app has / is.any / has.nocase' );
$run( 'type=rule', 'in=fw.xml', 'out=add.xml', 'location=any', 'ruletype=pbf', 'actions=app-Add:ssl' );
eq( $apps( 'add.xml' ), array( 'p1' => array( 'AG', 'ssl' ), 'p2' => array( 'ssl' ) ), 'app-Add, also to a rule without <application>' );
$run( 'type=rule', 'in=add.xml', 'out=rem.xml', 'location=any', 'ruletype=pbf', 'actions=app-Remove-Force-Any:ssl' );
eq( $apps( 'rem.xml' ), array( 'p1' => array( 'AG' ), 'p2' => array( 'any' ) ), 'app-Remove-Force-Any' );
$run( 'type=application', 'in=fw.xml', 'out=ren.xml', 'location=vsys1', 'filter=(name eq AG)', 'actions=name-Rename:AG-NEW' );
eq( $apps( 'ren.xml' )['p1'], array( 'AG-NEW' ), 'a new name of an application group reaches the PBF rule' );
list( , $log ) = $run( 'type=application', 'in=fw.xml', 'location=vsys1', 'filter=(object is.unused)', 'actions=display' );
eq( array( strpos( $log, "'AG'" ), strpos( $log, "'AG2'" ) !== FALSE ), array( FALSE, TRUE ), 'an application group used by a PBF rule only is not unused' );
$run( 'type=rule', 'in=fw.xml', 'out=del.xml', 'location=any', 'ruletype=pbf', 'filter=(name eq p1)', 'actions=delete' );
eq( array_keys( $apps( 'del.xml' ) ), array( 'p2' ), 'delete a PBF rule' );
list( $rc ) = $run( 'type=rule', 'in=fw.xml', 'location=any', 'ruletype=any', 'filter=(app has ssl)', 'actions=display' );
eq( $rc, 0, 'app has with every rule type' );

$a = function( string $n, string $v ) { return '<entry name="' . $n . '"><ip-netmask>' . $v . '</ip-netmask></entry>'; };
file_put_contents( $dir . '/reg.xml', '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><network/><vsys><entry name="vsys1">'
    . '<region><entry name="hq"><address><member>192.0.2.0/24</member><member>198.51.100.1-198.51.100.20</member></address></entry></region>'
    . '<external-list><entry name="edl-1"><type><ip><url>https://lists.example.com/1</url></ip></type></entry></external-list>'
    . '<address>' . $a( 'h', '10.0.0.1' ) . '</address><address-group><entry name="G"><static><member>hq</member><member>DE</member><member>h</member></static></entry></address-group>'
    . '<rulebase><security><rules><entry name="s1"><from><member>any</member></from><to><member>any</member></to><source><member>hq</member><member>edl-1</member></source><destination><member>any</member></destination><application><member>any</member></application><service><member>any</member></service><action>allow</action></entry></rules></security></rulebase>'
    . '</entry></vsys></entry></devices></config>' );
list( $rc ) = $run( 'type=address', 'in=reg.xml', 'location=any', 'actions=exportToExcel:g.html,NestedMembers|ResolveIP' );
$d = new DOMDocument();
libxml_use_internal_errors( TRUE );
$d->loadHTML( is_file( $dir . '/g.html' ) ? (string)file_get_contents( $dir . '/g.html' ) : '<p></p>' );
$x = new DOMXPath( $d );
$head = array_map( function( $n ) { return trim( $n->textContent ); }, iterator_to_array( $x->query( '(//table)[1]//th' ) ) );
$r = array();
foreach( $x->query( '(//table)[1]//tr[td]' ) as $tr )
{
    $td = array_map( function( $n ) { return trim( $n->textContent ); }, iterator_to_array( $x->query( 'td', $tr ) ) );
    $r[$td[2]] = count( $td ) === count( $head ) ? array_combine( $head, $td ) : 'columns: ' . count( $td );
}
eq( array( $rc, $r['G']['IPcount'] ?? null, $r['hq']['type'] ?? null, $r['hq']['IPcount'] ?? null ), array( 0, '277', 'region', '276' ), 'type=address exportToExcel: a group with regions; the row of a region has every column' );
list( $rc, $log ) = $run( 'type=rule', 'in=reg.xml', 'location=any', 'filter=(src.ip.count > 100)', 'actions=display' );
eq( array( $rc, strpos( $log, "Rule named 's1'" ) !== FALSE ), array( 0, TRUE ), 'filter src.ip.count: region and external dynamic list in a rule' );
echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
