<?php
/**
 * ISC License
 *
 * Copyright (c) 2027, Sven Waschkut - pan-os-php@waschkut.net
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
 * SCM: the sections of a security profile only the internal UI API has, for a profile of a snippet that is attached to
 * no folder - no folder answer holds it, the snippet is asked itself (snippet=<name>; folder=<name> answers HTTP 400).
 * Export (config/internal/<type>.json) and import (in=scm-api://). Synthetic answers.
 *
 *   php tests/test_scm_internal_snippet_profiles.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/develop/sase/scm/lib/SCMPrismaAccessExport.php';
$dir = sys_get_temp_dir() . '/scmsnprof-' . getmypid();
mkdir( $dir, 0700 );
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

class StandInInternalApi extends PanSCMAPIConnector
{
    public $asked = array();
    public $down = FALSE;
    public function getAccessToken() { $this->access_token = 'mock'; }
    public function uiApiHost(): string { return 'ui.example.com'; }
    public function sendSCMAPIRequest( $method, $url, $body = false, $exitOnError = TRUE, array $extraHeaders = array() )
    {
        parse_str( (string)parse_url( $url, PHP_URL_QUERY ), $q );
        $this->asked[] = isset( $q['snippet'] ) ? 'snippet:' . $q['snippet'] : 'folder:' . ( $q['folder'] ?? '' );
        $of = array( 'folder:All' => array( 'av-all' ), 'folder:PA' => array( 'av-all', 'av-attached', 'av-own' ), 'snippet:Not attached' => array( 'av-alone' ), 'snippet:Attached' => array( 'av-attached' ) );
        $ids = $of[end( $this->asked )] ?? null;
        if( $this->down || $ids === null )
            return array( 'http_code' => $this->down ? 403 : 400, 'response' => '', 'json' => null, 'errors' => array( array( 'code' => 'E', 'message' => 'refused' ) ) );
        $entries = array();
        foreach( $ids as $id )
            $entries[] = array( '@name' => $id, '@uuid' => $id, 'decoder' => array( 'entry' => array( array( '@name' => 'http', 'action' => 'reset-both' ) ) ) );
        return array( 'http_code' => 200, 'response' => '', 'errors' => null, 'json' => array( '@status' => 'success', 'result' => array( 'entry' => $entries ) ) );
    }
    public function lookup( $folder, $sub, $uuid )
    {
        $this->loadSCMConfig( $folder, $sub, 'custom' );
        return $this->SCM_API_internal_profile_lookup( 'wildfire-anti-virus-profiles', $uuid )['@name'] ?? null;
    }
}

$type = 'wildfire-anti-virus-profiles';
$run = function( bool $down ) use ( $dir, $type ) {
    $c = new StandInInternalApi( '1234567890' );
    $c->down = $down;
    $e = new SCMPrismaAccessExport( $c, '1234567890', $dir, null, array( 'config' ) );
    $e->exportDir = $dir . '/' . ( $down ? 'down' : 'up' );
    $p = new ReflectionProperty( $e, 'configStats' );
    $p->setAccessible( TRUE );
    $p->setValue( $e, array( 'queries' => 0 ) );
    foreach( array( 'Attached' => 'av-attached', 'Not attached' => 'av-alone', 'Empty' => null ) as $sn => $id )
        $e->results[$sn] = array( 'meta' => array( 'area' => 'config', 'name' => $type, 'container_kind' => 'snippet', 'container' => $sn ), 'data' => $id === null ? array() : array( array( 'id' => $id, 'name' => $id ) ) );
    ob_start();
    $e->exportConfigInternal( array( array( 'kind' => 'folder', 'name' => 'All', 'device' => FALSE ), array( 'kind' => 'folder', 'name' => 'PA', 'device' => FALSE ),
        array( 'kind' => 'snippet', 'name' => 'Attached', 'device' => FALSE ), array( 'kind' => 'snippet', 'name' => 'Not attached', 'device' => FALSE ) ), array( array( 'name' => $type ) ) );
    $out = ob_get_clean();
    return array( $c->asked, json_decode( (string)file_get_contents( $e->exportDir . '/config/internal/' . $type . '.json' ), TRUE ), $out );
};
list( $asked, $file, $out ) = $run( FALSE );
eq( $asked, array( 'folder:All', 'folder:PA', 'snippet:Not attached' ), 'export: the folders, then only the snippet whose profile no folder answer holds' );
eq( array( array_column( $file['data'], '@uuid' ), $file['folders'], $file['snippets'], $file['errors'] ), array( array( 'av-all', 'av-attached', 'av-own', 'av-alone' ), array( 'All', 'PA' ), array( 'Not attached' ), null ), 'export: every profile is in config/internal - also the own one of a folder (av-own)' );
eq( strpos( $out, '4 entries from 2 folder(s) and 1 snippet(s) in no folder answer' ) !== FALSE, TRUE, 'export: console line' );
list( $asked, $file ) = $run( TRUE );
eq( array( $asked, $file['data'] ), array( array( 'folder:All' ), array() ), 'the internal UI API refuses the token: one request, the snippets are not asked' );

$doc = new DOMDocument();
$doc->load( $repo . '/utils/develop/buckbeak_baseconfig.xml', XML_PARSE_BIG_LINES );
$pan = new BuckbeakConf();
$pan->load_from_domxml( $doc );
$c = new StandInInternalApi( '1234567890' );
$snippet = $pan->findSnippet( 'default' ) ?? $pan->createSnippet( 'default' );
eq( array( $c->lookup( 'Not attached', $snippet, 'av-alone' ), $c->lookup( 'All', $pan->findContainer( 'All' ), 'av-all' ), $c->asked ),
    array( 'av-alone', 'av-all', array( 'snippet:Not attached', 'folder:All' ) ), 'import in=scm-api://: a snippet is asked as snippet, a folder as folder' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
