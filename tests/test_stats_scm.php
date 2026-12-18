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
 * type=stats actions=display-bpa on an SCM configuration ( BuckbeakConf ), synthetic configuration
 * tests/input/SCM-import.xml with two rules added to container All and one to a snippet attached nowhere:
 *   - "Buckbeak full" counts container All once ( before: BuckbeakConf::display_bp_statistics() started from the
 *     figures of All and added All a second time with the other containers )
 *   - the rules of a snippet that is attached at least once are counted once in "Buckbeak full", every snippet and every
 *     cloud / on-prem device has its own entry ( a snippet with "attached to": the folders / devices, empty: attached
 *     nowhere - then not in "Buckbeak full" )
 *
 *   php tests/test_stats_scm.php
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

$dir = sys_get_temp_dir() . '/statsscm-' . getmypid();
mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );

// two security rules in container All: one enabled allow rule, one disabled
$doc = new DOMDocument();
$doc->load( $repo . '/tests/input/SCM-import.xml' );
$xp = new DOMXPath( $doc );
$all = $xp->query( "/config/devices/entry/container/entry[@name='All']" )->item( 0 );
$rules = $doc->createDocumentFragment();
$rules->appendXML( '<pre-rulebase><security><rules>'
    . '<entry name="all-allow"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source>'
    . '<destination><member>any</member></destination><source-user><member>any</member></source-user><category><member>any</member></category>'
    . '<application><member>any</member></application><service><member>application-default</member></service><action>allow</action></entry>'
    . '<entry name="all-disabled"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source>'
    . '<destination><member>any</member></destination><source-user><member>any</member></source-user><category><member>any</member></category>'
    . '<application><member>any</member></application><service><member>application-default</member></service><action>deny</action><disabled>yes</disabled></entry>'
    . '</rules></security></pre-rulebase>' );
$all->appendChild( $rules );
// a snippet attached nowhere with one rule: its own entry, not in "Buckbeak full"
$paris = $xp->query( "/config/devices/entry/snippet/entry[@name='Paris Datacenter']" )->item( 0 );
$rules = $doc->createDocumentFragment();
$rules->appendXML( '<pre-rulebase><security><rules><entry name="paris-allow"><from><member>any</member></from><to><member>any</member></to>'
    . '<source><member>any</member></source><destination><member>any</member></destination><source-user><member>any</member></source-user>'
    . '<category><member>any</member></category><application><member>any</member></application><service><member>application-default</member></service>'
    . '<action>allow</action></entry></rules></security></pre-rulebase>' );
$paris->appendChild( $rules );
$doc->save( $dir . '/scm.xml' );

// "Buckbeak full" and the entries of the containers of one configuration
$stats = function( string $file ) use ( $repo ) {
    $out = (string)shell_exec( 'cd ' . escapeshellarg( dirname( $file ) ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' )
        . ' type=stats ' . escapeshellarg( 'in=' . $file ) . ' location=any actions=display-bpa shadow-json 2>/dev/null' );
    $full = null;
    $containers = array();
    $walk = function( $o ) use ( &$walk, &$full, &$containers ) {
        if( !is_array( $o ) )
            return;
        if( isset( $o['header'], $o['security rules'] ) )
        {
            $h = preg_replace( '/\033\[[0-9;]*m/', '', (string)$o['header'] );
            if( strpos( $h, "'Buckbeak full'" ) !== FALSE )
                $full = $o;
            elseif( preg_match( "/^BP\/Visibility Statistics for (Container|DeviceCloud|DeviceOnPrem|Snippet) '([^']+)'/", $h, $m ) )
                $containers[$m[1] . ':' . $m[2]] = $o;
        }
        foreach( $o as $v )
            $walk( $v );
    };
    $walk( json_decode( $out, TRUE ) );
    return array( $full, $containers );
};
copy( $repo . '/tests/input/SCM-import.xml', $dir . '/scm-before.xml' );
list( $before ) = $stats( $dir . '/scm-before.xml' );
list( $full, $containers ) = $stats( $dir . '/scm.xml' );

eq( array( is_array( $before ), is_array( $full ), (int)( $containers['Container:All']['security rules'] ?? -1 ) ), array( TRUE, TRUE, 2 ),
    'setup: "Buckbeak full" before / after, the entry of container All ( 2 security rules )' );
// the two rules of All change "Buckbeak full" by exactly their own figures ( before: twice )
$delta = array();
foreach( array( 'security rules', 'security rules allow', 'security rules enabled', 'security rules disabled' ) as $key )
    $delta[$key] = (int)( $full[$key] ?? 0 ) - (int)( $before[$key] ?? 0 );
eq( $delta, array( 'security rules' => 2, 'security rules allow' => 1, 'security rules enabled' => 1, 'security rules disabled' => 1 ),
    '"Buckbeak full": the rules of container All counted once ( 2 rules, 1 allow, 1 enabled, 1 disabled )' );
// and they are the figures of the entry of All
eq( array( (int)$containers['Container:All']['security rules allow'], (int)$containers['Container:All']['security rules enabled'], (int)$containers['Container:All']['security rules disabled'] ),
    array( 1, 1, 1 ), 'the entry of container All: 1 allow, 1 enabled, 1 disabled' );

// way A: a snippet that is attached at least once - counted once in "Buckbeak full", and its own entry ( with where it is
// attached ); a snippet attached nowhere - its own entry, not in "Buckbeak full"; a cloud / on-prem device - its own entry
eq( array( (int)( $containers['Snippet:Panorama-Shared']['security rules'] ?? -1 ), $containers['Snippet:Panorama-Shared']['attached to'] ?? null,
    (int)( $containers['Snippet:Paris Datacenter']['security rules'] ?? -1 ), $containers['Snippet:Paris Datacenter']['attached to'] ?? null,
    (int)( $containers['DeviceCloud:Mobile Users Explicit Proxy']['security rules'] ?? -1 ) ),
    array( 3, 'All', 1, '', 1 ), 'own entries: attached snippet ( 2 pre + 1 post rule, attached to All ), snippet attached nowhere ( attached to "" ), cloud device' );
$expected = 0;
foreach( $containers as $key => $c )
    if( strpos( $key, 'Snippet:' ) !== 0 || ( $c['attached to'] ?? '' ) !== '' )
        $expected += (int)$c['security rules'];
eq( (int)( $full['security rules'] ?? -1 ), $expected,
    '"Buckbeak full" = the sum of the entries of folders, devices and attached snippets ( each once; the snippet attached nowhere not )' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
