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
 * SCM: a tag a rule / object names that its place does not have.
 * Before: every load made a tag object of that name in the place of the rule (TagStore::findOrCreate) - a snippet is
 * loaded before the folders, so a tag of 'All' used by a rule of a snippet was made a second time in the snippet,
 * written with the next save, and a new object (POST tags) in the changes for the SCM API.
 * Now (TagStore::findOrCreateWhileLoading): a placeholder; in a snippet it becomes the tag of 'All' once the
 * configuration is loaded, a tag that exists nowhere stays a placeholder. Nothing is written, the rule keeps its tags.
 * A tag added on purpose (tag-Add-Force) is still created. Panorama / firewall: unchanged.
 * Synthetic: tests/input/SCM-import.xml and tests/input/panorama-8.1.xml with tags added here.
 *
 *   php tests/test_scm_tag_placeholder.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';
PH::$args = array(); PH::$argv = array();
$dir = sys_get_temp_dir() . '/scmtag-' . getmypid();
mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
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

$all = "/config/devices/entry/container/entry[@name='All']";
$folder = "/config/devices/entry/container/entry[@name='Perimeter-FWs']";
$snippet = "/config/devices/entry/snippet/entry[@name='Panorama-Shared']";
$doc = new DOMDocument();
$doc->load( $repo . '/tests/input/SCM-import.xml' );
$xp = new DOMXPath( $doc );
$add = function( DOMNode $to, string $xml ) use ( $doc ) {
    $f = $doc->createDocumentFragment();
    $f->appendXML( $xml );
    $to->appendChild( $f );
};
$allTags = $xp->query( $all . '/tag' )->item( 0 );
if( $allTags === null )
{
    $add( $xp->query( $all )->item( 0 ), '<tag/>' );
    $allTags = $xp->query( $all . '/tag' )->item( 0 );
}
$add( $allTags, '<entry name="T-ALL"><color>color1</color></entry>' );
$snippetRules = $xp->query( $snippet . "/*[self::pre-rulebase or self::post-rulebase]/security/rules/entry" );
foreach( $snippetRules as $i => $rule )
    $add( $rule, '<tag><member>' . ( $i === 1 ? 'T-NOWHERE' : 'T-ALL' ) . '</member></tag>' );
$folderRule = $xp->query( $folder . "/pre-rulebase/security/rules/entry" )->item( 0 );
$add( $folderRule, '<tag><member>T-ALL</member><member>T-NOWHERE-2</member></tag>' );
$doc->save( $dir . '/in.xml' );
$tagsOf = function( DOMXPath $x, string $place ): array {
    $out = array();
    foreach( $x->query( $place . '/tag/entry' ) as $e )
        $out[] = $e->getAttribute( 'name' );
    sort( $out );
    return $out;
};
$members = function( DOMXPath $x, string $place ): array {
    $out = array();
    foreach( $x->query( $place . "/*[self::pre-rulebase or self::post-rulebase]/security/rules/entry/tag/member" ) as $e )
        $out[] = $e->textContent;
    sort( $out );
    return $out;
};
$before = array( $tagsOf( $xp, $snippet ), $tagsOf( $xp, $folder ), $tagsOf( $xp, $all ), $members( $xp, $snippet ), $members( $xp, $folder ) );

$run = function( string $in, string $out, string $args ) use ( $repo, $dir ): array {
    $log = array();
    exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' in=' . escapeshellarg( $dir . '/' . $in ) . ' out=' . escapeshellarg( $dir . '/' . $out ) . ' ' . $args . ' 2>&1', $log, $rc );
    $d = new DOMDocument();
    @$d->load( $dir . '/' . $out );
    return array( $rc, implode( "\n", $log ), new DOMXPath( $d ) );
};

// ---- the objects
$pan = new BuckbeakConf();
ob_start();
$pan->load_from_domxml( $doc );
ob_end_clean();
$s = $pan->findSnippet( 'Panorama-Shared' );
$tagAll = $pan->findContainer( 'All' )->tagStore->find( 'T-ALL', null, FALSE );
$used = array();
foreach( $s->securityRules->rules() as $r )
    foreach( $r->tags->getAll() as $t )
        $used[$t->name()] = $t;
eq( array( is_object( $tagAll ) && !$tagAll->isTmp(), ( $used['T-ALL'] ?? null ) === $tagAll, $s->tagStore->find( 'T-ALL', null, FALSE ) === null ), array( TRUE, TRUE, TRUE ),
    "snippet: the tag of 'All' a rule uses is that tag - none of the same name in the snippet" );
eq( array( isset( $used['T-NOWHERE'] ) && $used['T-NOWHERE']->isTmp(), isset( $used['T-NOWHERE'] ) && $used['T-NOWHERE']->owner === $s->tagStore ), array( TRUE, TRUE ),
    'snippet: a tag that exists nowhere is a placeholder' );
$f = $pan->findContainer( 'Perimeter-FWs' );
$usedF = array();
foreach( $f->securityRules->rules() as $r )
    foreach( $r->tags->getAll() as $t )
        $usedF[$t->name()] = $t;
eq( array( ( $usedF['T-ALL'] ?? null ) === $tagAll, isset( $usedF['T-NOWHERE-2'] ) && $usedF['T-NOWHERE-2']->isTmp() ), array( TRUE, TRUE ),
    'folder: the tag of a parent folder as before; a tag that exists nowhere is a placeholder' );

// ---- load and save, and a change of the rules: no tag is written, the rules keep theirs
list( $rc, $log, $x ) = $run( 'in.xml', 'saved.xml', 'type=rule location=any actions=display' );
eq( array( $rc, array( $tagsOf( $x, $snippet ), $tagsOf( $x, $folder ), $tagsOf( $x, $all ), $members( $x, $snippet ), $members( $x, $folder ) ) ), array( 0, $before ),
    'load and save: the tags of the snippet, the folder and All are as they were, the rules keep their tags' );
list( $rc, $log, $x ) = $run( 'in.xml', 'changed.xml', 'type=rule location=any actions=logend-Enable' );
eq( array( $rc, array( $tagsOf( $x, $snippet ), $tagsOf( $x, $folder ), $tagsOf( $x, $all ), $members( $x, $snippet ), $members( $x, $folder ) ) ), array( 0, $before ),
    'a change of the rules (logend-Enable): the same' );

// ---- a tag added on purpose is created
list( $rc, $log, $x ) = $run( 'in.xml', 'added.xml', "type=rule location=Panorama-Shared actions=tag-Add-Force:T-NEW" );
eq( array( $rc, in_array( 'T-NEW', $tagsOf( $x, $snippet ), TRUE ), in_array( 'T-NOWHERE', $tagsOf( $x, $snippet ), TRUE ), count( array_keys( $members( $x, $snippet ), 'T-NEW' ) ) ),
    array( 0, TRUE, FALSE, $snippetRules->length ), 'tag-Add-Force: the new tag is created in the snippet and set on its rules; the placeholder is still not written' );

// ---- an export (in=scm-export://): a type that does not load the tags makes no tag of the ones the rules / objects name
$exp = $dir . '/exp/1234567890/20270102-010000';
$w = function( string $p, array $data ) use ( $exp ) { $to = dirname( $exp . '/config/' . $p ); if( !is_dir( $to ) ) mkdir( $to, 0700, TRUE ); file_put_contents( $exp . '/config/' . $p, json_encode( array( 'data' => $data ) ) ); };
$w( '01_folders.json', array( array( 'id' => 'f1', 'name' => 'All', 'parent' => '', 'type' => 'container', 'snippets' => array( 'S1' ) ), array( 'id' => 'f2', 'name' => 'Prisma Access', 'parent' => 'All', 'type' => 'container' ) ) );
$w( '02_snippets.json', array( array( 'id' => 's1', 'name' => 'S1', 'type' => 'custom' ) ) );
$w( '03_devices.json', array() );
file_put_contents( $exp . '/manifest.json', json_encode( array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) ) );
$any = array( 'any' );
$r = array( 'from' => $any, 'to' => $any, 'source' => $any, 'destination' => $any, 'service' => $any, 'application' => $any, 'action' => 'allow', 'tag' => array( 'T-ALL' ) );
$w( 'folders/All/05_tags.json', array( array( 'id' => 't1', 'name' => 'T-ALL', 'color' => 'Red', 'folder' => 'All' ) ) );
$w( 'folders/Prisma_Access/40_url-categories.json', array( array( 'id' => 'u1', 'name' => 'Custom', 'type' => 'URL List', 'list' => array( 'old.example.com' ), 'folder' => 'Prisma Access' ) ) );
$w( 'folders/Prisma_Access/84_security-rules-pre.json', array( $r + array( 'id' => 'r1', 'name' => 'pa-rule', 'folder' => 'Prisma Access' ) ) );
$w( 'snippets/S1/84_security-rules.json', array( $r + array( 'id' => 'r2', 'name' => 's-rule', 'snippet' => 'S1' ) ) );
$cmd = function( string ...$args ) use ( $repo, $dir ): int {
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . implode( ' ', array_map( 'escapeshellarg', $args ) ) . ' 2>&1', $o, $rc );
    return $rc;
};
$rcs = array( $cmd( 'type=securityprofile', 'securityprofiletype=custom-url-category', 'in=scm-export://exp/1234567890', 'location=Prisma Access', 'filter=(name eq Custom)',
    'actions=custom-url-category-add-member:new.example.com', 'out=url.xml' ), $cmd( 'type=scm-xml-to-change', 'in=scm-export://exp/1234567890', 'file2=url.xml', 'out=change.json' ) );
$d = new DOMDocument();
@$d->load( $dir . '/url.xml' );
$x = new DOMXPath( $d );
$tagNames = array();
foreach( $x->query( "//tag/entry[@name='T-ALL']" ) as $e )
    $tagNames[] = $e->getAttribute( 'name' );
$cj = (array)json_decode( (string)@file_get_contents( $dir . '/change.json' ), TRUE );
unset( $cj['format'], $cj['description'], $cj['source'] );
eq( array( $rcs, $tagNames, $x->query( "//rules/entry/tag/member[.='T-ALL']" )->length, $cj ),
    array( array( 0, 0 ), array(), 2, array( 'url-categories' => array( array( 'folder' => 'Prisma Access', 'name' => 'Custom', 'list' => array( 'old.example.com', 'new.example.com' ) ) ) ) ),
    'export, type=securityprofile: no tag is made, the rules keep theirs, the change request holds the URL category only' );

// ---- Panorama: unchanged - a tag a rule names and that is no object is made one
$p = new DOMDocument();
$p->load( $repo . '/tests/input/panorama-8.1.xml' );
$px = new DOMXPath( $p );
$rule = $px->query( "/config/devices/entry/device-group/entry/pre-rulebase/security/rules/entry" )->item( 0 );
$dg = $rule->parentNode->parentNode->parentNode->parentNode->getAttribute( 'name' );
$f2 = $p->createDocumentFragment();
$f2->appendXML( '<tag><member>T-PANO</member></tag>' );
$old = $px->query( 'tag', $rule )->item( 0 );
if( $old !== null )
    $rule->removeChild( $old );
$rule->appendChild( $f2 );
$p->save( $dir . '/pano.xml' );
list( $rc, $log, $x ) = $run( 'pano.xml', 'pano-saved.xml', 'type=rule location=any actions=display' );
eq( array( $rc, $x->query( "/config/devices/entry/device-group/entry[@name='" . $dg . "']/tag/entry[@name='T-PANO']" )->length ), array( 0, 1 ),
    'Panorama: as before, the tag is made an object of the device group' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
