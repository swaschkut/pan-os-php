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
 * type=scm-changes / type=scm-apply: the sections of security profiles the public SCM API does not have (antivirus
 * decoder actions, inline ML, inline cloud analysis, …) as the 'internal' part of a request, written through the
 * internal UI API (SCMInternalProfile - shared with scm_pa_change.php).
 *  - the change file: 'internal' on the POST / PUT of the profile, a request INTERNAL when only such sections changed,
 *    no "not sent, unknown to the SCM schema" / review for them; a profile of a snippet and a profile whose sections
 *    were not read from SCM are not written (warning)
 *  - apply: read, conflict check against 'base', edit, read again - with a mocked internal UI API (no tenant)
 * Synthetic: tests/input/SCM-import.xml with profiles added here.
 *
 *   php tests/test_scm_changes_internal.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';
PH::$args = array(); PH::$argv = array();
$dir = sys_get_temp_dir() . '/scmint-' . getmypid();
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

// ---- the two files
$decoder = function( string $action ): string {
    $x = '';
    foreach( array( 'ftp', 'http', 'smtp' ) as $p )
        $x .= '<entry name="' . $p . '"><action>' . $action . '</action><wildfire-action>' . $action . '</wildfire-action></entry>';
    return '<decoder>' . $x . '</decoder>';
};
$avwf = function( string $name, string $action, string $attr = '' ) use ( $decoder ): string {
    return '<entry name="' . $name . '"' . $attr . '><rules><entry name="r1"><application><member>any</member></application><file-type><member>any</member></file-type>'
        . '<direction>both</direction><analysis>public-cloud</analysis></entry></rules>' . $decoder( $action ) . '</entry>';
};
$make = function( string $action, bool $new ) use ( $repo, $avwf, $dir ): string {
    $doc = new DOMDocument();
    $doc->load( $repo . '/tests/input/SCM-import.xml' );
    $xp = new DOMXPath( $doc );
    $add = function( string $path, string $xml ) use ( $doc, $xp ) {
        $f = $doc->createDocumentFragment();
        $f->appendXML( $xml );
        $xp->query( $path )->item( 0 )->appendChild( $f );
    };
    $add( "/config/devices/entry/container/entry[@name='Perimeter-FWs']", '<profiles><virus-and-wildfire-analysis>' . $avwf( 'av-folder', $action )
        . $avwf( 'av-not-read', $action, ' scm-not-read="decoder mlav-engine-filebased-enabled"' ) . '</virus-and-wildfire-analysis>'
        . ( $new ? '<vulnerability><entry name="vp-new"><rules><entry name="a"><action><alert/></action><severity><member>any</member></severity><vendor-id><member>any</member></vendor-id>'
            . '<cve><member>any</member></cve><threat-name>any</threat-name><host>any</host><category>any</category><packet-capture>disable</packet-capture></entry></rules>'
            . '<cloud-inline-analysis>yes</cloud-inline-analysis><mica-engine-vulnerability-enabled><entry name="SQL Injection"><inline-policy-action>alert</inline-policy-action></entry></mica-engine-vulnerability-enabled></entry></vulnerability>' : '' )
        . '</profiles>' );
    $add( "/config/devices/entry/snippet/entry[@name='Panorama-Shared']", '<profiles><virus-and-wildfire-analysis>' . $avwf( 'av-snippet', $action ) . '</virus-and-wildfire-analysis></profiles>' );
    $file = $dir . '/' . ( $new ? 'after' : 'before' ) . '.xml';
    $doc->save( $file );
    return $file;
};
$before = $make( 'allow', FALSE );
$after = $make( 'alert', TRUE );

ob_start();
$json = SCMCHANGES::generate( $before, $after, $dir . '/changes.json' );
ob_end_clean();
$c = json_decode( $json, TRUE );
$by = array();
foreach( $c['requests'] as $r )
    $by[$r['object']['name']] = $r;

eq( array( $c['version'], $c['summary']['internal'], $c['summary']['INTERNAL'], $c['summary']['review'] ), array( 2, 2, 1, 0 ),
    'change file: version 2, two requests with an internal part, one of them without a public request, nothing to review' );
$f = $by['av-folder'] ?? array();
eq( array( $f['method'] ?? null, $f['path'] ?? null, array_key_exists( 'body', $f ) ? $f['body'] : 'x', $f['object']['scope'] ?? null, $f['internal']['prefix'] ?? null, $f['internal']['sections'] ?? null,
        $f['internal']['entry']['decoder']['entry'][0] ?? null, $f['internal']['base']['decoder']['entry'][0]['action'] ?? null, $f['internal']['entry']['@name'] ?? null ),
    array( 'INTERNAL', '/api/config/v9.2/multiConfigure', null, 'Perimeter-FWs', 'profiles/virus-and-wildfire-analysis', array( 'decoder' ),
        array( '@name' => 'ftp', 'action' => 'alert', 'wildfire-action' => 'alert' ), 'allow', 'av-folder' ),
    'a profile of a folder whose decoder actions changed: a request INTERNAL with the complete entry, the changed section and the entry it was made on' );
$n = $by['vp-new'] ?? array();
$nk = array_keys( $n['body'] ?? array() );
sort( $nk );
eq( array( $n['method'] ?? null, $n['review'] ?? null, $nk, $n['internal']['sections'] ?? null, isset( $n['internal']['base'] ),
        count( array_filter( $n['warnings'] ?? array( 'x' ), function( $w ) { return strpos( $w, 'unknown to the SCM schema' ) !== FALSE; } ) ) ),
    array( 'POST', FALSE, array( 'folder', 'name', 'rules' ), array( 'cloud-inline-analysis', 'mica-engine-vulnerability-enabled' ), FALSE, 0 ),
    'a new profile: its POST has the public fields, the internal part the rest - no "not sent, unknown to the SCM schema", not to review' );
$w = implode( "\n", $c['warnings'] );
eq( array( isset( $by['av-snippet'] ), isset( $by['av-not-read'] ), strpos( $w, "wildfire-anti-virus-profiles 'av-snippet' (snippet 'Panorama-Shared')" ) !== FALSE && strpos( $w, 'profiles of folders only' ) !== FALSE,
        strpos( $w, "'av-not-read'" ) !== FALSE && strpos( $w, 'could not read decoder, mlav-engine-filebased-enabled' ) !== FALSE ),
    array( FALSE, FALSE, TRUE, TRUE ), 'not written, with a warning: the profile of a snippet, and a profile whose sections the import could not read from SCM' );
ob_start();
$same = json_decode( SCMCHANGES::generate( $after, $after ), TRUE );
ob_end_clean();
eq( array( count( $same['requests'] ), $same['summary']['internal'] ), array( 0, 0 ), 'no difference: no request' );

// ---- the decision and the edit request
$in = $f['internal'];
$live = array( '@name' => 'av-folder', '@uuid' => 'u-1', '@loc' => 'Perimeter-FWs', 'rules' => $in['base']['rules'], 'decoder' => $in['base']['decoder'] );
$p = SCMInternalProfile::plan( $in, $live );
eq( array( $p['status'], $p['sections'], $p['diff']['decoder']['before']['entry'][0]['action'], $p['diff']['decoder']['after']['entry'][0]['action'] ), array( 'edit', array( 'decoder' ), 'allow', 'alert' ),
    'plan: the live profile is as it was when the change was made - edit, with the section before and after' );
$drift = $live;
$drift['decoder']['entry'][0]['action'] = 'drop';
$p2 = SCMInternalProfile::plan( $in, $drift );
eq( array( $p2['status'], $p2['sections'] ), array( 'conflict', array( 'decoder' ) ), 'plan: the section was changed in SCM since - conflict, not to be written' );
$other = $live;
$other['rules']['entry'][0]['direction'] = 'upload';
eq( array( SCMInternalProfile::plan( $in, array( '@name' => 'av-folder' ) + $in['entry'] )['status'], SCMInternalProfile::plan( $in, null )['status'],
        SCMInternalProfile::plan( array( 'entry' => array( '@name' => 'av-folder', 'decoder' => $in['entry']['decoder'] ), 'base' => array( '@name' => 'av-folder', 'decoder' => $in['base']['decoder'] ), 'prefix' => $in['prefix'] ), $other )['status'] ),
    array( 'unchanged', 'absent', 'edit' ), 'plan: already as wanted - unchanged; not in SCM - absent; another section changed in SCM - no conflict' );
$body = SCMInternalProfile::editBody( $in, $live, "av-folder", 'Perimeter-FWs' );
$op = $body['operations'][0];
eq( array( $op['command'], $op['prefix'], $op['subPath'], $op['folder'], $op['type'], $op['isNewOnly'], $op['payload']['entry']['@uuid'], $op['payload']['entry']['@loc'], $op['payload']['entry']['decoder']['entry'][1]['action'],
        SCMInternalProfile::editBody( $in, $live, "it's", 'Remote Networks' )['operations'][0]['subPath'], SCMInternalProfile::editBody( $in, $live, 'x', 'Remote Networks' )['operations'][0]['type'] ),
    array( 'edit', 'profiles/virus-and-wildfire-analysis', "entry[@name='av-folder']", 'Perimeter-FWs', 'container', 'no', 'u-1', 'Perimeter-FWs', 'alert', 'entry[@name="it\'s"]', 'cloud' ),
    'edit request: the complete entry with the meta data of the live entry, folder type container / cloud' );

// ---- apply, with a mocked internal UI API
class MockInternalApply extends SCMAPPLY
{
    public $answers = array();
    public $calls = array();
    protected function uiApiHost() { return 'ui.example.com'; }
    protected function internalRequest( $method, $url, $body = null )
    {
        $this->calls[] = array( $method, $url, $body );
        return array_shift( $this->answers );
    }
    public function edit( array $req ) { return $this->internalEdit( $req ); }
}
$apply = function( array $answers, bool $dry = FALSE ) use ( $f ) {
    $a = ( new ReflectionClass( 'MockInternalApply' ) )->newInstanceWithoutConstructor();
    $a->dryRun = $dry;
    $a->answers = $answers;
    try { $r = $a->edit( $f ); }
    catch( SCMApplyException $e ) { $r = 'failed: ' . $e->getMessage(); }
    return array( $r, $a->calls );
};
$ans = function( $entry, int $code = 200 ) { return array( 'http_code' => $code, 'errors' => null, 'json' => array( '@status' => 'success', 'result' => array( 'entry' => $entry === null ? array() : array( $entry ) ) ) ); };
$written = array( '@name' => 'av-folder', '@uuid' => 'u-1' ) + $in['entry'];
list( $r, $calls ) = $apply( array( $ans( $live ), array( 'http_code' => 200, 'errors' => null, 'json' => array( '@status' => 'success', '@code' => '20' ) ), $ans( $written ) ) );
eq( array( $r['status'] ?? $r, $r['sections'] ?? null, array_column( $calls, 0 ), $calls[1][1], $calls[1][2]['operations'][0]['payload']['entry']['@uuid'] ?? null,
        strpos( $calls[0][1], 'https://ui.example.com/api/config/v9.2/Objects/WildFireAndAntivirusSecurityProfiles?folder=Perimeter-FWs&type=container&name=av-folder' ) === 0 ),
    array( 'done', array( 'decoder' ), array( 'GET', 'POST', 'GET' ), 'https://ui.example.com/api/config/v9.2/multiConfigure', 'u-1', TRUE ),
    'apply: read, edit, read again - done' );
list( $r, $calls ) = $apply( array( $ans( $drift ) ) );
eq( array( is_string( $r ) && strpos( $r, 'changed in SCM since the change was made: decoder' ) !== FALSE, array_column( $calls, 0 ) ), array( TRUE, array( 'GET' ) ),
    'apply: a section changed in SCM since - the request fails, nothing is written' );
list( $r, $calls ) = $apply( array( $ans( $written ) ) );
eq( array( $r['status'] ?? $r, array_column( $calls, 0 ) ), array( 'unchanged', array( 'GET' ) ), 'apply: already as wanted - nothing is written' );
list( $r, $calls ) = $apply( array( $ans( $live ), array( 'http_code' => 403, 'errors' => 'forbidden', 'json' => null ) ) );
eq( array( is_string( $r ) && strpos( $r, 'edit refused, HTTP 403' ) !== FALSE, count( $calls ) ), array( TRUE, 2 ), 'apply: the edit is refused - the request fails' );
list( $r, $calls ) = $apply( array( $ans( $live ), array( 'http_code' => 200, 'errors' => null, 'json' => array( '@status' => 'success' ) ), $ans( $live ) ) );
eq( is_string( $r ) && strpos( $r, 'accepted but these sections still differ: decoder' ) !== FALSE, TRUE, 'apply: accepted but not there when read again - the request fails' );
list( $r, $calls ) = $apply( array( $ans( null ) ) );
eq( array( is_string( $r ) && strpos( $r, 'profile not found' ) !== FALSE, count( $calls ) ), array( TRUE, 1 ), 'apply: the profile is not in SCM - the request fails' );
list( $r, $calls ) = $apply( array(), TRUE );
eq( array( $r['status'] ?? $r, $r['sections'] ?? null, count( $calls ) ), array( 'would edit', array( 'decoder' ), 0 ), 'dry-run: no connection, the sections that would be written' );

if( $failed ) echo $w . "\n";
echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
