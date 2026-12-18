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
 * SCM: the place of a snippet in the rule order of a folder / device. An entry of a rule base that carries the name of
 * a snippet attached there is no rule - it marks where the rules of the snippet come ( pre rule base: its pre rules,
 * post rule base: its post rules; a device: all of them ). Synthetic configuration tests/input/SCM-import.xml with:
 *   - container All: pre rules a-top, <Panorama-Shared>, a-bottom; post rules <Panorama-Shared>, a-post
 *     ( snippet Panorama-Shared: pre rules 'shared pre rule 1', 'shared-pre-rule2', post rule 'shared post rule 1' )
 *   - cloud device "Mobile Users Explicit Proxy": snippet Panorama-Shared attached, its place before its own rule
 * Checks: not loaded as rules ( count, stats ), the rule order with the snippet rules ( RuleStore::resultingRuleSet():
 * the folder, a folder below it with the rules of All above / below its own, the device ), the XML unchanged when saved,
 * the places kept by a rule move and by deleting all rules of the folder, the post rules of a snippet loaded, Panorama
 * unchanged, the effective view of the config viewer in the rule order.
 *
 *   php tests/test_scm_snippet_rule_places.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
PH::$args = array();
PH::$argv = array();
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

$dir = sys_get_temp_dir() . '/scmsnippetplaces-' . getmypid();
mkdir( $dir, 0700, TRUE );
// keep: the files stay ( for a look at them )
if( !in_array( 'keep', $argv, TRUE ) )
    register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
else
    echo "files: {$dir}\n";

$rule = function( $name, $action = 'allow' ) {
    return '<entry name="' . $name . '"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source>'
        . '<destination><member>any</member></destination><source-user><member>any</member></source-user><category><member>any</member></category>'
        . '<application><member>any</member></application><service><member>application-default</member></service><action>' . $action . '</action></entry>';
};
// the place of a snippet as SCM writes it: an entry with the name of the snippet ( allow any )
$place = $rule( 'Panorama-Shared' );

$doc = new DOMDocument();
$doc->load( $repo . '/tests/input/SCM-import.xml' );
$xp = new DOMXPath( $doc );
$add = function( DOMElement $parent, string $xml ) use ( $doc ) {
    $f = $doc->createDocumentFragment();
    $f->appendXML( $xml );
    $parent->appendChild( $f );
};
$all = $xp->query( "/config/devices/entry/container/entry[@name='All']" )->item( 0 );
$add( $all, '<pre-rulebase><security><rules>' . $rule( 'a-top' ) . $place . $rule( 'a-bottom', 'deny' ) . '</rules></security></pre-rulebase>'
    . '<post-rulebase><security><rules>' . $place . $rule( 'a-post', 'deny' ) . '</rules></security></post-rulebase>' );
$cloud = $xp->query( "/config/devices/entry/device/cloud/entry[@name='Mobile Users Explicit Proxy']" )->item( 0 );
$add( $cloud, '<snippets><member>Panorama-Shared</member></snippets>' );
$cloudRules = $xp->query( 'rulebase/security/rules', $cloud )->item( 0 );
$f = $doc->createDocumentFragment();
$f->appendXML( $place );
$cloudRules->insertBefore( $f, $cloudRules->firstChild );
$doc->save( $dir . '/scm.xml' );

$pan = new BuckbeakConf();
$pan->load_from_file( $dir . '/scm.xml' );
$allC = $pan->findContainer( 'All' );
$names = function( array $rules ) {
    return array_map( function( $r ) { return $r->name() . '@' . $r->owner->owner->name(); }, array_values( $rules ) );
};

// 1. not loaded as rules
eq( array( $names( $allC->securityRules->rules() ), $allC->securityRules->snippetPlaces( FALSE ), $allC->securityRules->snippetPlaces( TRUE ) ),
    array( array( 'a-top@All', 'a-bottom@All', 'a-post@All' ), array( 'Panorama-Shared' ), array( 'Panorama-Shared' ) ),
    'All: the snippet places are no rules ( 3 rules ), the places in the pre and post rule base' );
$snippet = $pan->findSnippet( 'Panorama-Shared' );
eq( $names( $snippet->securityRules->rules() ), array( 'shared pre rule 1@Panorama-Shared', 'shared-pre-rule2@Panorama-Shared', 'shared post rule 1@Panorama-Shared' ),
    'snippet: its pre and its post rules are loaded ( before only the pre rules )' );

// 2. the rule order
eq( $names( $allC->securityRules->resultingRuleSet() ),
    array( 'a-top@All', 'shared pre rule 1@Panorama-Shared', 'shared-pre-rule2@Panorama-Shared', 'a-bottom@All', 'shared post rule 1@Panorama-Shared', 'a-post@All' ),
    'All: rule order - the pre rules of the snippet at its place in the pre rule base, its post rules at its place in the post rule base' );
eq( $names( $pan->findContainer( 'Perimeter-FWs' )->securityRules->resultingRuleSet() ),
    array( 'a-top@All', 'shared pre rule 1@Panorama-Shared', 'shared-pre-rule2@Panorama-Shared', 'a-bottom@All', 'perimeter - allow users outside@Perimeter-FWs',
        'no traffic out of dc@Perimeter-FWs', 'shared post rule 1@Panorama-Shared', 'a-post@All' ),
    'a folder below ( Perimeter-FWs ): the pre rules of All with the snippet above its own, the post rules of All below' );
$cloudD = $pan->findDeviceCloud( 'Mobile Users Explicit Proxy' );
eq( array( count( $cloudD->securityRules->rules() ), $cloudD->securityRules->snippetPlaces(), $names( $cloudD->securityRules->resultingRuleSet() ) ),
    array( 1, array( 'Panorama-Shared' ), array( 'a-top@All', 'shared pre rule 1@Panorama-Shared', 'shared-pre-rule2@Panorama-Shared', 'a-bottom@All',
        'shared pre rule 1@Panorama-Shared', 'shared-pre-rule2@Panorama-Shared', 'shared post rule 1@Panorama-Shared', 'BlockBadIPs@Mobile Users Explicit Proxy',
        'shared post rule 1@Panorama-Shared', 'a-post@All' ) ),
    'cloud device: the place is no rule; the pre rules of All, all rules of its snippet at its place, its own rule, the post rules of All' );

// 3. Panorama: an entry is a rule, whatever its name
$pano = new PanoramaConf();
$panoXml = '<config version="11.1.0"><mgt-config/><shared/><devices><entry name="localhost.localdomain"><device-group><entry name="DG">'
    . '<pre-rulebase><security><rules>' . $place . '</rules></security></pre-rulebase></entry></device-group></entry></devices>'
    . '<readonly><devices><entry name="localhost.localdomain"><device-group><entry name="DG"><id>11</id></entry></device-group></entry></devices></readonly></config>';
$pano->load_from_xmlstring( $panoXml );
eq( array( $pano->findDeviceGroup( 'DG' )->securityRules->count(), $pano->findDeviceGroup( 'DG' )->securityRules->hasSnippetPlaces() ), array( 1, FALSE ),
    'Panorama: every entry is a rule ( no snippet places )' );

// 4. CLI: count, saved XML, rule move, delete of all rules
$cli = function( string $args ) use ( $repo, $dir ) {
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $args . ' 2>&1', $out, $rc );
    return array( $rc, implode( "\n", $out ) );
};
$entries = function( string $file, string $path ) {
    $d = new DOMDocument();
    $d->load( $file );
    $x = new DOMXPath( $d );
    $n = array();
    foreach( $x->query( $path . '/entry' ) as $e )
        $n[] = $e->getAttribute( 'name' );
    return $n;
};
$allPre = "/config/devices/entry/container/entry[@name='All']/pre-rulebase/security/rules";
$allPost = "/config/devices/entry/container/entry[@name='All']/post-rulebase/security/rules";

list( $rc, $out ) = $cli( "type=rule ruletype=security in=scm.xml out=saved.xml location=All actions=display" );
eq( array( $rc, strpos( $out, "that holds 3 rules" ) !== FALSE, strpos( $out, 'rules of snippets at their place in the rule order (read only here): pre: Panorama-Shared post: Panorama-Shared' ) !== FALSE,
    $entries( $dir . '/saved.xml', $allPre ), $entries( $dir . '/saved.xml', $allPost ) ),
    array( 0, TRUE, TRUE, array( 'a-top', 'Panorama-Shared', 'a-bottom' ), array( 'Panorama-Shared', 'a-post' ) ),
    'CLI: All holds 3 rules, the snippet places listed; saved: the XML with the places unchanged' );

list( $rc ) = $cli( "type=rule ruletype=security in=scm.xml out=moved.xml location=All 'filter=(name eq a-bottom)' actions=position-move-to-top" );
eq( array( $rc, $entries( $dir . '/moved.xml', $allPre ) ), array( 0, array( 'a-bottom', 'a-top', 'Panorama-Shared' ) ),
    'rule moved to the top: the place of the snippet stays where it was ( after a-top )' );
list( $rc ) = $cli( "type=rule ruletype=security in=scm.xml out=moved2.xml location=All 'filter=(name eq a-top)' actions=position-move-to-bottom" );
eq( array( $rc, $entries( $dir . '/moved2.xml', $allPre ) ), array( 0, array( 'Panorama-Shared', 'a-bottom', 'a-top' ) ),
    'rule moved to the bottom: the place of the snippet stays where it was ( before a-bottom )' );

list( $rc ) = $cli( "type=rule ruletype=security in=scm.xml out=deleted.xml location=All actions=delete" );
eq( array( $rc, $entries( $dir . '/deleted.xml', $allPre ), $entries( $dir . '/deleted.xml', $allPost ) ), array( 0, array( 'Panorama-Shared' ), array( 'Panorama-Shared' ) ),
    'all rules of All deleted: the places of the snippet stay' );

list( $rc, $out ) = $cli( "type=stats in=scm.xml location=any actions=display-bpa shadow-json" );
$json = json_decode( $out, TRUE );
$allStats = null;
array_walk_recursive( $json, function() {} );
$walk = function( $o ) use ( &$walk, &$allStats ) {
    if( !is_array( $o ) )
        return;
    if( isset( $o['header'], $o['security rules'] ) && strpos( preg_replace( '/\033\[[0-9;]*m/', '', (string)$o['header'] ), "Container 'All'" ) !== FALSE )
        $allStats = $o;
    foreach( $o as $v )
        $walk( $v );
};
$walk( $json );
eq( (int)( $allStats['security rules'] ?? -1 ), 3, 'stats: container All 3 security rules ( the places of the snippet not counted )' );

// 5. config viewer: the effective view of the rules of a folder in the rule order ( the snippet rules at their places )
if( extension_loaded( 'pdo_sqlite' ) && extension_loaded( 'pcntl' ) && extension_loaded( 'posix' ) )
{
    $viewer = $repo . '/utils/develop/config-viewer';
    require_once $viewer . '/lib/ViewerApp.php';
    // the viewer runs without the error handler of the framework ( it turns every warning into an error )
    set_error_handler( null );
    $data = $dir . '/viewer';
    mkdir( $data, 0700, TRUE );
    $app = new ViewerApp( $data );
    $app->userCreate( 'alice', 'alice-secret-1', TRUE );
    $alice = $app->userByName( 'alice' );
    $null = array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) );
    $service = proc_open( array( PHP_BINARY, $viewer . '/bin/service.php' ), $null, $pipes, $viewer, array( 'PANOSPHP_VIEWER_DATA' => $data, 'PATH' => getenv( 'PATH' ) ) );
    for( $i = 0; $i < 100 && !file_exists( $data . '/service.sock' ); $i++ )
        usleep( 100000 );
    $pid = $app->projectCreate( $alice, 'scm' )['pid'];
    $cid = $app->configAddFile( $alice, $pid, $dir . '/scm.xml', 'scm.xml' )['cid'];
    $rows = $app->objects( $alice, $pid, $cid, array( 'type' => 'rule', 'ruletype' => 'security', 'location' => 'Perimeter-FWs:effective' ) )['rows'];
    eq( array_map( function( $r ) { return $r['name'] . '@' . $r['location']; }, $rows ),
        array( 'a-top@All', 'shared pre rule 1@Panorama-Shared', 'shared-pre-rule2@Panorama-Shared', 'a-bottom@All', 'perimeter - allow users outside@Perimeter-FWs',
            'no traffic out of dc@Perimeter-FWs', 'shared post rule 1@Panorama-Shared', 'a-post@All' ),
        'config viewer: rules of Perimeter-FWs:effective in the rule order, the rules of the snippet at its places' );
    foreach( glob( $data . '/projects/*/work/*.pid' ) ?: array() as $f )
        posix_kill( (int)file_get_contents( $f ), SIGKILL );
    proc_terminate( $service );
    proc_close( $service );
}
else
    echo "SKIPPED config viewer part: PHP extension pdo_sqlite / pcntl / posix missing\n";

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
