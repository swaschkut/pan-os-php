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
 * config-viewer, tab "PANW data" (synthetic release notes pages from a folder - PANOSPHP_PANW_DATA_TEST_PAGES):
 * every user reads, only an administrator updates (a run of the installation: network for runs, host on the allow list),
 * uploads a zip of type=panw-data pack (checked) or goes back to the data of the image; a failed update leaves the data.
 *   php tests/test_config_viewer_panw_data.php
 */
$repo = dirname( __FILE__, 2 );
$viewer = $repo . '/utils/develop/config-viewer';
foreach( array( 'pdo_sqlite', 'zip' ) as $ext )
    if( !extension_loaded( $ext ) )
    {
        print "SKIPPED: PHP extension " . $ext . " missing\n";
        exit( 0 );
    }
require_once $repo . '/lib/misc-classes/PanwData.php';
PanwData::source( 'eol-hardware' );
$failed = array(); $checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    print ( $actual === $expected ? "ok   " : "FAIL " ) . $msg . "\n";
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
}
$tmp = sys_get_temp_dir() . '/viewer-panw-' . getmypid();
$data = $tmp . '/data';
mkdir( $data, 0700, TRUE );

// the synthetic site: a version switcher with 12.2 / 11.2 (EoL), one release each
$pages = $tmp . '/pages';
$site = $pages . '/docs.paloaltonetworks.com/content/techdocs/en_US/';
$page = function( string $path, string $body ) use ( $site ) {
    @mkdir( dirname( $site . $path ), 0755, TRUE );
    file_put_contents( $site . $path, '<html><body>' . $body . '</body></html>' );
};
$switch = '<li class="version-switcher-version" data-toc-path-switcher="/content/techdocs/en_US/ngfw/release-notes/12-2" data-toc-version-label="12.2"></li>'
    . '<li class="version-switcher-version" data-toc-path-switcher="/content/techdocs/en_US/pan-os/11-2/pan-os-release-notes" data-toc-version-label="PAN-OS 11.2 (EoL)"></li>';
$rows = function( array $i ) { $r = ''; foreach( $i as $id => $t ) $r .= '<tr><td>' . $id . '</td><td>' . $t . '</td></tr>'; return '<table>' . $r . '</table>'; };
$page( 'ngfw/release-notes/12-1.html', $switch );
$page( 'ngfw/release-notes/12-2.html', $switch . '<a href="12-2/pan-os-12-2-4-known-and-addressed-issues.html">x</a>' );
$page( 'ngfw/release-notes/12-2/pan-os-12-2-4-known-and-addressed-issues.html', '<a href="pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-known-issues.html">k</a>'
    . '<a href="pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-addressed-issues.html">a</a>' );
$page( 'ngfw/release-notes/12-2/pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-known-issues.html', $rows( array( 'PAN-500001' => 'Known one <script>alert(1)</script>.', 'PAN-500002' => 'Known two.' ) ) );
$page( 'ngfw/release-notes/12-2/pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-addressed-issues.html', $rows( array( 'PAN-490001' => 'Fixed.' ) ) );
$page( 'pan-os/11-2/pan-os-release-notes.html', $switch . '<a href="/content/techdocs/en_US/pan-os/11-2/pan-os-release-notes/pan-os-11-2-5-known-and-addressed-issues.html">x</a>' );
$page( 'pan-os/11-2/pan-os-release-notes/pan-os-11-2-5-known-and-addressed-issues.html', '<a href="/content/techdocs/en_US/pan-os/11-2/pan-os-release-notes/pan-os-11-2-5-known-and-addressed-issues/pan-os-11-2-5-addressed-issues.html">a</a>' );
$page( 'pan-os/11-2/pan-os-release-notes/pan-os-11-2-5-known-and-addressed-issues/pan-os-11-2-5-addressed-issues.html', $rows( array( 'PAN-500001' => 'Fixed later.' ) ) );

$env = array( 'PANOSPHP_VIEWER_DATA' => $data, 'PATH' => (string)getenv( 'PATH' ), 'PANOSPHP_VIEWER_ALLOW_HTTP' => '1' );
$null = array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) );
foreach( array( array( 'alice' ), array( 'root', 'admin' ) ) as $u )
{
    $p = proc_open( array_merge( array( PHP_BINARY, $viewer . '/bin/user.php', 'add' ), $u ), $null, $pipes, null, $env + array( 'VIEWER_PASSWORD' => $u[0] . '-secret-12' ) );
    proc_close( $p );
}
$s = stream_socket_server( 'tcp://127.0.0.1:0' );
$port = (int)substr( strrchr( stream_socket_get_name( $s, FALSE ), ':' ), 1 );
fclose( $s );
// the live source (Threat Vault) is asked by the API itself: its answers from the folder too
// a plug-in with reports (interface 2, block kind report): a project page (an action with an own API key: a read-only
// command; the state of the plug-in per user; export) and a global page about a device of the support portal (anchor)
@mkdir( $tmp . '/plugins/rp', 0700, TRUE );
file_put_contents( $tmp . '/plugins/rp/plugin.php', '<?php return array( "api" => 2, "name" => "rp", "title" => "Reports", "pages" => array(
    "fleet" => array( "title" => "Fleet", "blocks" => array( array( "name" => "r", "kind" => "report", "title" => "Firewalls", "formats" => array( "html", "csv" ),
        "report" => function( ViewerPluginPage $page, ViewerPluginContext $ctx ) {
            $p = $ctx->project();
            $st = $ctx->state( "fleet-" . $p["pid"] );
            return array( "summary" => array( "keys" => count( $ctx->keys( $p["pid"] ) ), "platform" => $p["platform"] ), "notes" => array( $st === null ? "not read yet" : "read" ),
                "sections" => array( array( "title" => "Devices", "table" => array( "columns" => array( "sn" => "Serial", "host" => "Host" ),
                    "rows" => array_map( function( $d ) { return array( "sn" => array( "text" => $d[0], "href" => "javascript:alert(1)" ), "host" => array( "text" => $d[1], "href" => "#page=plugin&key=rp-dev&csp=333&serial=" . $d[0], "class" => "warn" ), "_class" => "bad" ); }, (array)( $st["devices"] ?? array() ) ) ) ) ) );
        },
        "actions" => array(
            "read" => array( "label" => "Read", "key" => "panos", "call" => function( ViewerPluginPage $page, ViewerPluginContext $ctx, array $v ) {
                $x = new DOMXPath( $ctx->panosOp( "<show><devices><all></all></devices></show>" ) );
                $d = array();
                foreach( $x->query( "//devices/entry" ) as $e )
                    $d[] = array( $x->query( "./serial", $e )->item( 0 )->textContent, $x->query( "./hostname", $e )->item( 0 )->textContent );
                $ctx->setState( "fleet-" . $ctx->project()["pid"], array( "devices" => $d ) );
                return array( "message" => count( $d ) . " from " . $ctx->key()["target"] );
            } ),
            "write" => array( "label" => "Write", "key" => "panos", "call" => function( ViewerPluginPage $page, ViewerPluginContext $ctx, array $v ) {
                $ctx->panosOp( "<request><restart><system/></restart></request>" );
                return array( "message" => "no" );
            } ),
            "pick" => array( "label" => "Pick", "fields" => array( "which" => "Which" ), "call" => function( ViewerPluginPage $page, ViewerPluginContext $ctx, array $v ) {
                return array( "message" => "picked " . $v["which"] );
            } ) ),
        "export" => function( ViewerPluginPage $page, ViewerPluginContext $ctx, string $format ) {
            $st = $ctx->state( "fleet-" . $ctx->project()["pid"] );
            return $st === null ? null : array( "name" => "fleet", "body" => $format === "csv" ? "sn,host\n" . implode( "\n", array_map( function( $d ) { return implode( ",", $d ); }, $st["devices"] ) ) : "<p>" . count( $st["devices"] ) . "</p>" );
        } ) ) ),
    "dev" => array( "title" => "Device", "scope" => "global", "anchor" => "support-device", "params" => array( "csp" => "/^[0-9]{1,15}$/", "serial" => "/^[A-Za-z0-9._-]{1,64}$/" ),
        "blocks" => array( array( "name" => "d", "kind" => "report", "report" => function( ViewerPluginPage $page, ViewerPluginContext $ctx ) {
            $dev = $ctx->supportStore()->devices( $ctx->param( "csp" ) )[$ctx->param( "serial" )] ?? null;
            return array( "sections" => array( array( "title" => "Device", "facts" => array( array( "label" => "Model", "value" => (string)( $dev["model"] ?? "not in the copy" ) ),
                array( "label" => "File", "value" => array( "text" => "PanOS", "download" => array( "kind" => "software", "content" => "x", "file" => "PanOS_3200-11.2.4" ) ) ),
                array( "label" => "Signed in", "value" => $ctx->signedIn( "support-updates" ) ? "yes" : "no" ),
                array( "label" => "Projects", "value" => (string)count( $ctx->projects() ) ) ) ) ) );
        } ) ) ) ) );' );
// a plug-in page that reads PANW data (ViewerPluginPage::panwData)
@mkdir( $tmp . '/plugins/pp', 0700, TRUE );
file_put_contents( $tmp . '/plugins/pp/plugin.php', '<?php return array( "api" => 2, "name" => "pp", "pages" => array( "x" => array( "blocks" => array(
    array( "name" => "m", "kind" => "matrix", "cells" => function( ViewerPluginPage $page ) {
        $t = $page->panwData( "product-comparison", array( "products" => "pa-3410,pa-3420", "nope" => "x" ) );
        $v = array();
        foreach( (array)( $t["rows"] ?? array() ) as $r )
            if( $r["feature"] === "App-ID firewall throughput (Appmix)" )
                $v = array( $r["p0"], $r["p1"] );
        return array( "columns" => array( array( "key" => "x" ) ), "rows" => array( array( "key" => "r", "label" => json_encode( array( $v, array_values( (array)( $t["columns"] ?? array() ) ),
            count( (array)( $t["choices"]["products"] ?? array() ) ) > 0, $page->panwData( "threat-vault" ), $page->panwData( "no-such" ) ) ) ) ), "cells" => array() );
    } ) ) ) ) );' );
$server = proc_open( array( PHP_BINARY, '-S', '127.0.0.1:' . $port, '-t', $viewer, $viewer . '/router.php' ), $null, $pipes, $viewer,
    $env + array( 'PHP_CLI_SERVER_WORKERS' => '4', 'PANOSPHP_PANW_DATA_TEST_PAGES' => $pages, 'PANOSPHP_VIEWER_PLUGINS' => $tmp . '/plugins',
        // the sign-in at Palo Alto Networks and the Threat Vault website: a stand-in (its state in a file)
        // the support portal: a stand-in as well (synthetic data)
        'PANOSPHP_PANW_SSO_TEST' => realpath( dirname( __FILE__ ) . '/panw_sso_portal_mock.php' ), 'PANOSPHP_PANW_SSO_MOCK_STATE' => $tmp . '/sso-mock.json',
        'PANOSPHP_PANW_PORTAL_MOCK_STATE' => $tmp . '/portal-mock.json',
        // the check of a serial on the device page: the XML API of a stand-in firewall / Panorama over plain HTTP
        'PANOSPHP_VIEWER_TEST_KEYGEN_PLAIN_HTTP' => '1' ) );
file_put_contents( $tmp . '/portal-mock.json', json_encode( array( 'signed' => TRUE, 'assets' => 3, 'base' => 0, 'calls' => array() ) ) );
$jobs = proc_open( array( PHP_BINARY, $viewer . '/bin/jobs.php' ), $null, $pipes, $viewer, $env + array( 'PANOSPHP_VIEWER_JOBS' => '1', 'PANOSPHP_PANW_DATA_TEST_PAGES' => $pages, 'PANOSPHP_VIEWER_SUPPORT_CHECK' => '1',
    'PANOSPHP_PANW_SSO_TEST' => realpath( dirname( __FILE__ ) . '/panw_sso_portal_mock.php' ), 'PANOSPHP_PANW_SSO_MOCK_STATE' => $tmp . '/sso-mock.json',
    'PANOSPHP_PANW_PORTAL_MOCK_STATE' => $tmp . '/portal-mock.json' ) );
register_shutdown_function( function() use ( $server, $jobs, $tmp ) {
    foreach( array( $server, $jobs ) as $p ) { proc_terminate( $p ); proc_close( $p ); }
    exec( 'rm -rf ' . escapeshellarg( $tmp ) );
} );
$base = 'http://127.0.0.1:' . $port;
for( $i = 0; $i < 50 && @file_get_contents( $base . '/index.html' ) === FALSE; $i++ )
    usleep( 100000 );

$session = function( string $user ) use ( $base ) {
    $cookie = ''; $csrf = '';
    $api = function( string $method, string $path, $body = null, ?string $file = null ) use ( $base, &$cookie, &$csrf ) {
        $h = array( 'Cookie: ' . $cookie, 'X-CSRF-Token: ' . $csrf );
        if( $file !== null )
        {
            $b = '----panw' . bin2hex( random_bytes( 6 ) );
            $content = '';
            // the field of the file (default file; a config version: config)
            $field = is_array( $body ) && isset( $body['__field'] ) ? (string)$body['__field'] : 'file';
            if( is_array( $body ) )
                unset( $body['__field'] );
            // further fields of the form (e.g. newer)
            foreach( (array)$body as $k => $v )
                $content .= '--' . $b . "\r\nContent-Disposition: form-data; name=\"" . $k . "\"\r\n\r\n" . $v . "\r\n";
            $content .= '--' . $b . "\r\nContent-Disposition: form-data; name=\"" . $field . "\"; filename=\"" . ( $field === 'config' ? 'pano.xml' : 'data.zip' ) . "\"\r\nContent-Type: application/zip\r\n\r\n" . file_get_contents( $file ) . "\r\n--" . $b . "--\r\n";
            $h[] = 'Content-Type: multipart/form-data; boundary=' . $b;
        }
        else
        {
            $h[] = 'Content-Type: application/json';
            $content = $body !== null ? json_encode( $body ) : '';
        }
        $raw = (string)file_get_contents( $base . '/api.php/' . $path, FALSE, stream_context_create( array( 'http' => array( 'method' => $method,
            'header' => implode( "\r\n", $h ), 'content' => $content, 'ignore_errors' => TRUE ) ) ) );
        foreach( $http_response_header as $l )
            if( preg_match( '/^Set-Cookie:\s*([^;]+)/i', $l, $m ) ) $cookie = $m[1];
        return array( (int)substr( $http_response_header[0], 9, 3 ), json_decode( $raw, TRUE ), $raw, $http_response_header );
    };
    $csrf = $api( 'POST', 'login', array( 'user' => $user, 'password' => $user . '-secret-12' ) )[1]['csrf'] ?? '';
    return $api;
};
$alice = $session( 'alice' );
$root = $session( 'root' );
$id = 'panos-release-notes';
$wait = function( $api, string $jid ) {
    for( $i = 0; $i < 300; $i++ )
    {
        $r = $api( 'GET', 'projects/00000000000000000000000000000000/runs/' . $jid );
        if( in_array( $r[1]['state'] ?? '', array( 'done', 'failed', 'cancelled' ), TRUE ) )
            return $r[1];
        usleep( 200000 );
    }
    return null;
};

// ---- 1. the page: its script is served, the tab is in the menu
eq( strpos( (string)file_get_contents( $base . '/index.html' ), 'js/panw-data.js' ) !== FALSE && strpos( (string)file_get_contents( $base . '/js/panw-data.js' ), 'showPanwData' ) !== FALSE, TRUE, 'page: js/panw-data.js' );

// ---- 2. no data yet; a user reads, does not update
$r = $alice( 'GET', 'panw-data' );
$src = $r[1]['sources'][0] ?? array();
eq( array( $r[0], $r[1]['admin'], $src['id'] ?? null, array_key_exists( 'meta', $src ) ? $src['meta'] : 'x', isset( $src['hosts'] ), isset( $src['runs'] ) ), array( 200, FALSE, $id, null, FALSE, FALSE ), 'user: the sources, no data, no admin part' );
eq( array_keys( $src['filters'] ?? array() ), array( 'q', 'release', 'kind', 'id' ), 'user: the filters of the source' );
eq( $alice( 'GET', 'panw-data/' . $id )[1]['total'] ?? null, 0, 'user: no rows' );
eq( array( $alice( 'POST', 'panw-data/' . $id . '/runs', array() )[0], $alice( 'DELETE', 'panw-data/' . $id )[0], $alice( 'POST', 'panw-data/' . $id, null, __FILE__ )[0] ), array( 403, 403, 403 ),
    'user: no update, no reset, no upload' );
eq( array( $alice( 'GET', 'panw-data/no-such-source' )[0], $alice( 'GET', 'panw-data/..%2Fx' )[0] ), array( 404, 404 ), 'unknown source: 404' );

// ---- 3. administrator: network off, then the host on the allow list
$r = $root( 'POST', 'panw-data/' . $id . '/runs', array() );
eq( array( $r[0], strpos( (string)( $r[1]['error'] ?? '' ), 'network for runs is off' ) !== FALSE ), array( 403, TRUE ), 'admin: network for runs off - no update' );
eq( $root( 'PUT', 'network', array( 'enabled' => TRUE, 'allow' => 'example.com', 'deny' => '', 'users' => 'all' ) )[0], 200, 'network on (another host)' );
$r = $root( 'GET', 'panw-data' );
eq( array( $r[1]['admin'], $r[1]['sources'][0]['hosts'][0]['host'] ?? null, is_string( $r[1]['sources'][0]['hosts'][0]['refused'] ?? null ) ), array( TRUE, 'docs.paloaltonetworks.com', TRUE ), 'admin: the host and why it is refused' );
eq( $root( 'POST', 'panw-data/' . $id . '/runs', array() )[0], 403, 'admin: host not on the allow list - no update' );
$root( 'PUT', 'network', array( 'enabled' => TRUE, 'allow' => 'docs.paloaltonetworks.com', 'deny' => '', 'users' => 'all' ) );
$r = $root( 'POST', 'panw-data/' . $id . '/runs', array() );
eq( $r[0], 202, 'admin: update queued' );
$j = $wait( $root, (string)( $r[1]['jid'] ?? '' ) );
eq( $j['state'] ?? null, 'done', 'update run done' . ( isset( $j['error'] ) ? ' (' . $j['error'] . ')' : '' ) );
$r = $alice( 'GET', 'panw-data' );
$m = $r[1]['sources'][0]['meta'] ?? array();
eq( array( $r[1]['sources'][0]['where'] ?? null, $m['releases'] ?? null, $m['issues'] ?? null, strpos( (string)( $m['origin'] ?? '' ), 'download (run ' ) === 0, $m['by'] ?? null ),
    array( 'installation', 2, 4, TRUE, 'root' ), 'user: the data of the installation (releases, issues, origin, by)' );
$t = $alice( 'GET', 'panw-data/' . $id . '?kind=known&limit=1' )[1];
eq( array( $t['total'], count( $t['rows'] ), $t['rows'][0]['id'] ?? null, $t['rows'][0]['addressed_in'] ?? null, $t['rows'][0]['text'] ?? null ),
    array( 2, 1, 'PAN-500001', '11.2.5', 'Known one .' ), 'user: rows with filter and limit (tags and scripts of the page removed, where it is addressed)' );
eq( $alice( 'GET', 'panw-data/' . $id . '?release=11.2&q=later' )[1]['total'] ?? null, 1, 'user: filter version + search' );
eq( is_dir( $data . '/projects/00000000000000000000000000000000/jobs/' . $j['jid'] . '/panw-data' ), FALSE, 'the copy of the run is removed after the install' );
$r = $root( 'GET', 'panw-data' );
eq( $r[1]['sources'][0]['runs'][0]['state'] ?? null, 'done', 'admin: the last run' );

// ---- 4. a failed update leaves the data
rename( $pages, $pages . '.off' );
$r = $root( 'POST', 'panw-data/' . $id . '/runs', array( 'full' => TRUE ) );
$j = $wait( $root, (string)( $r[1]['jid'] ?? '' ) );
eq( $j['state'] ?? null, 'failed', 'update without pages: failed' );
eq( $alice( 'GET', 'panw-data' )[1]['sources'][0]['meta']['issues'] ?? null, 4, 'failed update: the data stays' );
rename( $pages . '.off', $pages );

// ---- 5. upload (zip of type=panw-data pack), refused zips, back to the image
$zip = $tmp . '/rn.zip';
PanwData::pack( $data . '/central/panw-data', $id, $zip );
$r = $root( 'POST', 'panw-data/' . $id, null, $zip );
eq( array( $r[0], $r[1]['meta']['origin'] ?? null, $r[1]['meta']['by'] ?? null ), array( 200, 'upload', 'root' ), 'admin: upload' );
$badZip = $tmp . '/bad.zip';
$z = new ZipArchive(); $z->open( $badZip, ZipArchive::CREATE ); $z->addFromString( 'other/meta.json', '{"format":1,"source":"other"}' ); $z->close();
$r = $root( 'POST', 'panw-data/' . $id, null, $badZip );
eq( array( $r[0], strpos( (string)( $r[1]['error'] ?? '' ), 'not one of source' ) !== FALSE ), array( 400, TRUE ), 'admin: zip of another source refused' );
eq( $root( 'POST', 'panw-data/' . $id, null, __FILE__ )[0], 400, 'admin: no zip refused' );
eq( $alice( 'GET', 'panw-data/' . $id )[1]['total'] ?? null, 4, 'refused uploads: the data stays' );
eq( $root( 'DELETE', 'panw-data/' . $id )[0], 200, 'admin: back to the image' );
$r = $alice( 'GET', 'panw-data' )[1]['sources'][0];
eq( array_key_exists( 'meta', $r ) ? $r['meta'] : 'x', null, 'back to the image: no data (the image has none)' );

// ---- 6. the second source: security advisories (its host on the allow list too)
@mkdir( $pages . '/security.paloaltonetworks.com', 0755, TRUE );
file_put_contents( $pages . '/security.paloaltonetworks.com/json', json_encode( array(
    array( 'ID' => 'CVE-2099-0002', 'severity' => 'CRITICAL', 'baseScore' => 9.2, 'title' => 'Test', 'product' => array( 'PAN-OS' ), 'version' => array( 'PAN-OS 12.2' ),
        'affected' => array( '< 12.2.4-h3' ), 'fixed' => array( '>= 12.2.4-h3' ), 'affected_list' => array( 'PAN-OS 12.2.4' ), 'updated' => '2099-01-03T00:00:00.000Z' ) ) ) );
eq( $root( 'POST', 'panw-data/security-advisories/runs', array() )[0], 403, 'advisories: its host not on the allow list - no update' );
$root( 'PUT', 'network', array( 'enabled' => TRUE, 'allow' => 'docs.paloaltonetworks.com, security.paloaltonetworks.com', 'deny' => '', 'users' => 'all' ) );
$r = $root( 'POST', 'panw-data/security-advisories/runs', array() );
$j = $wait( $root, (string)( $r[1]['jid'] ?? '' ) );
eq( $j['state'] ?? null, 'done', 'advisories: update run done' . ( isset( $j['error'] ) ? ' (' . $j['error'] . ')' : '' ) );
eq( array( $alice( 'GET', 'panw-data/security-advisories?affects=' . rawurlencode( 'PAN-OS 12.2.4' ) )[1]['total'] ?? null,
    $alice( 'GET', 'panw-data/security-advisories?affects=' . rawurlencode( 'PAN-OS 12.2.5' ) )[1]['total'] ?? null ), array( 1, 0 ), 'advisories: filter affects (user)' );
$r = array_column( $alice( 'GET', 'panw-data' )[1]['sources'], null, 'id' );
eq( array( array_key_exists( 'meta', $r['panos-release-notes'] ) ? $r['panos-release-notes']['meta'] : 'x', $r['security-advisories']['meta']['rows'] ?? null ), array( null, 1 ), 'each source has its own data (release notes back to the image, advisories of the installation)' );

// ---- 7. Threat Vault (live): every user with his own key; the key never comes back
$tvDir = $pages . '/api.threatvault.paloaltonetworks.com/service/v1';
@mkdir( $tvDir, 0755, TRUE );
file_put_contents( $tvDir . '/threats?cve=CVE-2099-0001&offset=0&limit=100', json_encode( array( 'success' => TRUE, 'message' => 'Successful', 'count' => 1,
    'data' => array( 'vulnerability' => array( array( 'id' => '90001', 'name' => 'Synthetic <img src=x onerror=alert(1)>', 'severity' => 'critical', 'cve' => array( 'CVE-2099-0001' ) ) ) ) ) ) );
$r = $alice( 'GET', 'panw-data' )[1]['sources'];
$tvs = array_values( array_filter( $r, function( $s ) { return $s['id'] === 'threat-vault'; } ) )[0] ?? array();
eq( array( $tvs['live'] ?? null, $tvs['key'] ?? null, $tvs['key_ok'] ?? null, is_string( $tvs['hosts'][0]['refused'] ?? null ) ), array( TRUE, 'threatvault-apikey', FALSE, TRUE ),
    'threat vault: live, no key yet, host not allowed yet' );
$r = $alice( 'GET', 'panw-data/threat-vault?cve=CVE-2099-0001' );
eq( $r[0], 403, 'threat vault: host not on the allow list - not asked' );
$root( 'PUT', 'network', array( 'enabled' => TRUE, 'allow' => 'docs.paloaltonetworks.com, security.paloaltonetworks.com, api.threatvault.paloaltonetworks.com', 'deny' => '', 'users' => 'all' ) );
$r = $alice( 'GET', 'panw-data/threat-vault?cve=CVE-2099-0001' );
eq( array( $r[0], strpos( (string)( $r[1]['error'] ?? '' ), 'your API key is missing' ) !== FALSE ), array( 400, TRUE ), 'threat vault: no key - not asked' );
$k = $alice( 'POST', 'keys', array( 'kind' => 'named', 'target' => 'threatvault-apikey', 'key' => 'ALICE-TV-KEY-1' ) );
eq( $k[0] < 300, TRUE, 'threat vault: alice stores her key (named entry threatvault-apikey)' );
$r = $alice( 'GET', 'panw-data' );
$tvs = array_values( array_filter( $r[1]['sources'], function( $s ) { return $s['id'] === 'threat-vault'; } ) )[0] ?? array();
eq( array( $tvs['key_ok'] ?? null, array_key_exists( 'refused', $tvs['hosts'][0] ?? array() ) ? $tvs['hosts'][0]['refused'] : 'x' ), array( TRUE, null ), 'threat vault: key there, host allowed' );
$r = $alice( 'GET', 'panw-data/threat-vault?cve=CVE-2099-0001' );
eq( array( $r[0], $r[1]['total'] ?? null, $r[1]['rows'][0]['id'] ?? null, $r[1]['live'] ?? null ), array( 200, 1, '90001', TRUE ), 'threat vault: alice asks with her key' );
eq( strpos( json_encode( array( $r, $alice( 'GET', 'panw-data' ), $alice( 'GET', 'keys' ) ) ), 'ALICE-TV-KEY-1' ), FALSE, 'threat vault: the key never comes back' );
eq( $alice( 'GET', 'panw-data/threat-vault?id=12a' )[0], 400, 'threat vault: a wrong query - 400' );
@mkdir( $tvDir . '/threats', 0755, TRUE );
file_put_contents( $tvDir . '/threats/history?id=93680069&type=wildfire&offset=0&limit=100', json_encode( array( 'success' => TRUE, 'count' => 1,
    'data' => array( array( 'version' => '4107', 'build_time' => '2099-06-07T13:35:32Z', 'release_time' => '2099-06-07T13:35:32Z' ) ) ) ) );
$r = $alice( 'GET', 'panw-data/threat-vault?what=history&id=93680069&history_type=wildfire' );
eq( array( $r[0], array_keys( $r[1]['columns'] ?? array() ), $r[1]['rows'][0]['version'] ?? null ), array( 200, array( 'version', 'build_time', 'release_time' ), '4107' ),
    'threat vault: signature history - with the columns of the query' );
eq( $root( 'GET', 'panw-data/threat-vault?cve=CVE-2099-0001' )[0], 400, 'threat vault: root has no key - the key of alice is not used' );
eq( array( $root( 'POST', 'panw-data/threat-vault/runs', array() )[0], $root( 'DELETE', 'panw-data/threat-vault' )[0] ), array( 400, 404 ), 'threat vault: no update, no reset' );

// ---- 8. hardware (groups of the tab, facets, the front panel pictures served by the viewer)
$put = function( string $url, string $body ) use ( $pages ) {
    $u = parse_url( $url );
    @mkdir( dirname( $pages . '/' . $u['host'] . $u['path'] ), 0755, TRUE );
    file_put_contents( $pages . '/' . $u['host'] . $u['path'], $body );
};
$png = "\x89PNG\r\n\x1a\n" . str_repeat( "\0", 24 );
$D = 'https://docs.paloaltonetworks.com';
$put( $D . '/content/techdocs/en_US/hardware.html', '<html><body><h3>PA-3400 Series</h3><div class="content-tile"><img src="/content/dam/techdocs/en_US/images/hardware/pa-3410.png">'
    . '<h4>PA-3400 Series Next-Gen Firewall Hardware Reference</h4><a href="/content/techdocs/en_US/hardware/pa-3400-hardware-reference.html">Reference</a>'
    . '<a href="/content/dam/techdocs/en_US/pdf/hardware/pa-3400-series/pa-3400-hardware-reference.pdf">pdf</a></div></body></html>' );
$put( $D . '/content/dam/techdocs/en_US/images/hardware/pa-3410.png', $png );
$put( $D . '/content/techdocs/en_US/hardware/pa-3400-hardware-reference.html', '<html><body><a href="/content/techdocs/en_US/hardware/pa-3400-hardware-reference/o/front-panel-3400-series.html">f</a></body></html>' );
$put( $D . '/content/techdocs/en_US/hardware/pa-3400-hardware-reference/o/front-panel-3400-series.html', '<html><body><div class="book-pdf-content"><h1>PA-3400 Series Front Panel</h1>'
    . '<p>PA-3410 and PA-3420</p><figure><img data-src="/content/dam/techdocs/en_US/dita/_graphics/uv/hardware/pa-3400/PA-3410-3420-front.png"></figure></div></body></html>' );
$put( $D . '/content/dam/techdocs/en_US/dita/_graphics/uv/hardware/pa-3400/PA-3410-3420-front.png', $png );
$put( PanwDataEolHardware::URL, '<html><body><table><tr><th>End-of-Sale Product</th><th>End-of-Sale Date</th><th>End-of-Life Date</th><th>Resources</th><th>Last Supported OS</th><th>Recommended Replacement</th></tr>'
    . '<tr><td>PA-3410</td><td>Jan 1, 2098</td><td>Jan 1, 2099</td><td></td><td>PAN-OS 13.1</td><td>PA-3500 Series</td></tr></table></body></html>' );
$r = $alice( 'GET', 'panw-data' )[1]['sources'];
$hws = array_values( array_filter( $r, function( $s ) { return $s['id'] === 'hardware'; } ) )[0] ?? array();
eq( array( $hws['group'] ?? null, $hws['label'] ?? null, $hws['facets'] ?? null ), array( 'Hardware', 'Firewalls & appliances', array( 'family' ) ), 'hardware: group, label, facets of the source' );
eq( array_values( array_unique( array_column( $r, 'group' ) ) ), array( 'PAN-OS release notes', 'Security advisories', 'Threat Vault', 'Support portal (sign-in)', 'Hardware', 'End of life', 'Credits estimators', 'Licences' ),
    'the groups of the tab (a source without a group is one of its own)' );
eq( $root( 'POST', 'panw-data/hardware/runs', array() )[0], 403, 'hardware: www.paloaltonetworks.com not on the allow list - no update' );
$root( 'PUT', 'network', array( 'enabled' => TRUE, 'allow' => 'docs.paloaltonetworks.com, www.paloaltonetworks.com', 'deny' => '', 'users' => 'all' ) );
$r = $root( 'POST', 'panw-data/hardware/runs', array() );
$j = $wait( $root, (string)( $r[1]['jid'] ?? '' ) );
eq( $j['state'] ?? null, 'done', 'hardware: update run done' . ( isset( $j['error'] ) ? ' (' . $j['error'] . ')' : '' ) );
$t = $alice( 'GET', 'panw-data/hardware?family=' . rawurlencode( 'PA-3400 Series' ) )[1];
eq( array( $t['facets']['family'] ?? null, array_column( $t['rows'] ?? array(), 'model' ), $t['rows'][0]['front'] ?? null, $t['rows'][0]['picture'] ?? null, $t['rows'][0]['state'] ?? null ),
    array( array( 'PA-3400 Series' ), array( 'PA-3410', 'PA-3420' ), array( 'pa-3400-series-front-1.png' ), 'pa-3400-series-picture.png', 'announced' ), 'hardware: the rows of a family (user)' );
eq( ( array_values( array_filter( $alice( 'GET', 'panw-data' )[1]['sources'], function( $s ) { return $s['id'] === 'hardware'; } ) )[0]['meta']['pictures'] ?? null ), 2, 'hardware: the number of pictures in the list' );
// the model view of the page: the rows carry the back panel, the shared drawing and the components (lists, also when empty)
eq( array( $t['rows'][0]['back'] ?? null, $t['rows'][0]['shared'] ?? null, $t['rows'][0]['parts'] ?? null ), array( array(), array( 'PA-3410', 'PA-3420' ), array() ),
    'hardware: back panel, shared drawing and components of a model in the rows' );
$js = (string)file_get_contents( __DIR__ . '/../utils/develop/config-viewer/js/panw-data.js' );
// el() takes its children one level deep: the tabs of a group are one flat list of buttons (a list of pairs was shown as text)
eq( array( (bool)preg_match( '/function panwTabs\\([\\s\\S]*?\\n}\\n/', $js, $pt ), strpos( $pt[0] ?? '', 'mine.sources.flatMap(' ) !== FALSE, strpos( $pt[0] ?? '', 'mine.sources.map(s => [' ) ), array( TRUE, TRUE, FALSE ),
    'PANW data: the tabs below a group are a flat list' );
// the explorer: a second view of the source hardware (no source of its own) - the rows carry what it needs
eq( array( array_key_exists( 'pins', $t['rows'][0] ), array_key_exists( 'missing', $t['rows'][0] ), array_key_exists( 'notes', $t['rows'][0] ), strpos( $js, 'async function panwExplorerPage(' ) !== FALSE,
        (bool)preg_match( '/function panwExplorerPage[\\s\\S]*?\\n}\\n/', $js, $ex ), strpos( $ex[0] ?? 'innerHTML', 'innerHTML' ), in_array( 'hardware-explorer', array_column( $alice( 'GET', 'panw-data' )[1]['sources'], 'id' ), TRUE ) ),
    array( TRUE, TRUE, TRUE, TRUE, TRUE, FALSE, FALSE ), 'hardware explorer: markers, data check and notes in the rows; the page is built as text; no further source' );
// the page allows no inline style (Content-Security-Policy style-src 'self'): the bars are <progress>
eq( array( (bool)preg_match( '/function panwRequirementCheck\\([\\s\\S]*?\\n}\\n/', $js, $mm ), strpos( $mm[0] ?? 'style:', 'style:' ) ), array( TRUE, FALSE ), 'compare: the requirement check sets no inline style' );
eq( array( strpos( $js, 'function panwModelCard(' ) !== FALSE, (bool)preg_match( '/panwModelCard[\\s\\S]*innerHTML/', $js ) ), array( TRUE, FALSE ), 'hardware: the model view is built from the data as text (no innerHTML)' );
// the calculator of a source (training credits estimator): the fields with the list, POST panw-data/<source>/calc for every user
PanwData::source( 'training-credits' );
$put( PanwDataTrainingCredits::URL, '<html><body><script>function estimatorApp() { return { learningSubscription: { name: \'Learning\', credits: 40 },'
    . ' courses: [ { id: \'k1\', code: \'TST-100\', name: \'Basics\', category: \'Network Security\', duration: 4, credits: 32 } ],'
    . ' certificationTiers: [ { tier: \'Entry\', cost: 1, certs: [ { id: \'x1\', name: \'Starter\' } ] } ],'
    . ' x() { return { estimatedUsd: this.calculateTotalCredits() * 90 }; } } }</script></body></html>' );
$cs = array_column( $alice( 'GET', 'panw-data' )[1]['sources'], null, 'id' );
$r = $root( 'POST', 'panw-data/training-credits/runs', array() );
$j = $wait( $root, (string)( $r[1]['jid'] ?? '' ) );
$cs2 = array_column( $alice( 'GET', 'panw-data' )[1]['sources'], null, 'id' );
$r = $alice( 'POST', 'panw-data/training-credits/calc', array( 'input' => array( 'seats' => array( 'learning-subscription' => '2', 'k1' => '1' ) ) ) );
eq( array( $cs['training-credits']['calc'], $j['state'] ?? null, array_column( $cs2['training-credits']['calc']['seats']['choices'] ?? array(), 'value' ), array_key_exists( 'calc', $cs2['hardware'] ) ? $cs2['hardware']['calc'] : 'x',
        $r[0], $r[1]['summary'][0]['value'] ?? null, $r[1]['summary'][1]['value'] ?? null, isset( $r[1]['meta'] ) ),
    array( null, 'done', array( 'learning-subscription', 'k1', 'x1' ), null, 200, '112', '$10,080.00', FALSE ), 'calculator: the fields come with the data, the calculation for a user' );
eq( array( array_slice( $alice( 'POST', 'panw-data/training-credits/calc', array( 'input' => array( 'seats' => 'k7:1' ) ) ), 0, 2 ),
        $alice( 'POST', 'panw-data/eol-policy/calc', array( 'input' => array() ) )[0], $alice( 'POST', 'panw-data/training-credits/calc', array( 'input' => 'x' ) )[0] ),
    array( array( 400, array( 'error' => 'seats: unknown value "k7" (learning-subscription, k1, x1)' ) ), 400, 400 ), 'calculator: what is refused (400, the field named)' );
// the picture: raw bytes, its type, nothing of it runs; only pictures of the cache
$img = function( string $path, string $etag = '' ) use ( $base ) {
    $c = '';
    $login = (string)file_get_contents( $base . '/api.php/login', FALSE, stream_context_create( array( 'http' => array( 'method' => 'POST', 'header' => 'Content-Type: application/json',
        'content' => json_encode( array( 'user' => 'alice', 'password' => 'alice-secret-12' ) ), 'ignore_errors' => TRUE ) ) ) );
    foreach( $http_response_header as $l )
        if( preg_match( '/^Set-Cookie:\s*([^;]+)/i', $l, $m ) ) $c = $m[1];
    $body = (string)file_get_contents( $base . '/api.php/' . $path, FALSE, stream_context_create( array( 'http' => array( 'header' => 'Cookie: ' . $c . ( $etag !== '' ? "\r\nIf-None-Match: " . $etag : '' ), 'ignore_errors' => TRUE ) ) ) );
    $h = array();
    foreach( $http_response_header as $l )
        if( preg_match( '/^(Content-Type|X-Content-Type-Options|Content-Security-Policy|Cache-Control|ETag):\s*(.*)$/i', $l, $m ) ) $h[strtolower( $m[1] )] = trim( $m[2] );
    return array( (int)substr( $http_response_header[0], 9, 3 ), $body, $h );
};
$r = $img( 'panw-data/hardware/images/pa-3400-series-front-1.png' );
// a picture is asked again every time (an update may have changed it) and answered with 304 when it is the same
$again = $img( 'panw-data/hardware/images/pa-3400-series-front-1.png', (string)( $r[2]['etag'] ?? '' ) );
eq( array( $r[2]['cache-control'] ?? null, (bool)preg_match( '/^"[0-9a-f]{32}"$/', (string)( $r[2]['etag'] ?? '' ) ), $again[0], $again[1] ), array( 'private, no-cache', TRUE, 304, '' ),
    'hardware: a picture is not kept without asking - ETag, 304 for the same picture' );
eq( array( $r[0], $r[1] === $png, $r[2]['content-type'] ?? null, $r[2]['x-content-type-options'] ?? null, strpos( $r[2]['content-security-policy'] ?? '', "default-src 'none'" ) === 0 ),
    array( 200, TRUE, 'image/png', 'nosniff', TRUE ), 'hardware: a front panel picture (type by its bytes, nosniff, CSP)' );
eq( array( $img( 'panw-data/hardware/images/hardware.json' )[0], $img( 'panw-data/hardware/images/..%2Fmeta.json' )[0], $img( 'panw-data/hardware/images/none.png' )[0],
    $img( 'panw-data/threat-vault/images/x.png' )[0], $img( 'panw-data/no-such/images/x.png' )[0] ), array( 404, 404, 404, 404, 404 ), 'hardware: pictures only, of the cache only' );
$r = (string)file_get_contents( $base . '/api.php/panw-data/hardware/images/pa-3400-series-front-1.png', FALSE, stream_context_create( array( 'http' => array( 'ignore_errors' => TRUE ) ) ) );
eq( (int)substr( $http_response_header[0], 9, 3 ), 401, 'hardware: no picture without login' );

// ---- 8b. compare firewalls: the data of the comparison together with the hardware (another source, read where it is)
PanwData::source( 'product-comparison' );
$put( PanwDataProductComparison::PAGE, '<html><script>var featureMap = {"1-0-2-1_dfi": {"name": "Product Series", "group": "Product"}, "5-0-6-1_dfi": {"name": "App-ID firewall throughput (Appmix)", "group": "Performance"}}; var groupMap = {};</script></html>' );
$putQ = function( string $url, string $body ) use ( $pages ) {
    $u = parse_url( $url );
    $p = $pages . '/' . $u['host'] . $u['path'] . '?' . $u['query'];
    @mkdir( dirname( $p ), 0755, TRUE );
    file_put_contents( $p, $body );
};
$putQ( PanwDataProductComparison::SOLR . '&rows=70&start=0', 'var sliderData = ' . json_encode( array( 'response' => array( 'numFound' => 2, 'docs' => array(
    array( 'product_name' => 'PA-3410', '1-0-2-1_dfi' => 'PA-3500/3400/3200', '5-0-6-1_dfi' => '18.0 Gbps', 'large-image-url' => '/content/dam/pan/en_US/images/products/pa-3410.png' ),
    array( 'product_name' => 'PA-3420', '1-0-2-1_dfi' => 'PA-3500/3400/3200', '5-0-6-1_dfi' => '24.0 Gbps' ) ) ) ) ) . ';' );
$put( 'https://www.paloaltonetworks.com/content/dam/pan/en_US/images/products/pa-3410.png', $png );
$r = $root( 'POST', 'panw-data/product-comparison/runs', array() );
$j = $wait( $root, (string)( $r[1]['jid'] ?? '' ) );
eq( $j['state'] ?? null, 'done', 'compare: update run done' . ( isset( $j['error'] ) ? ' (' . $j['error'] . ')' : '' ) );
$src = array_values( array_filter( $alice( 'GET', 'panw-data' )[1]['sources'], function( $s ) { return $s['id'] === 'product-comparison'; } ) )[0] ?? array();
eq( array( $src['layout'] ?? null, $src['group'] ?? null, $src['filters']['products']['kind'] ?? null ), array( 'compare', 'Hardware', 'multi' ), 'compare: layout, group, the filter of the models' );
$t = $alice( 'GET', 'panw-data/product-comparison?products=pa-3410,pa-3420&limit=500' )[1];
$rows = array();
foreach( $t['rows'] ?? array() as $x )
    $rows[$x['feature']] = array( $x['p0'], $x['p1'] );
eq( array( array_values( $t['columns'] ?? array() ), $rows['App-ID firewall throughput (Appmix)'] ?? null, $rows['Front panel'] ?? null, $rows['State'] ?? null ),
    array( array( 'Group', 'Feature', 'PA-3410', 'PA-3420' ), array( '18.0 Gbps', '24.0 Gbps' ),
        array( array( array( 'source' => 'hardware', 'image' => 'pa-3400-series-front-1.png' ) ), array( array( 'source' => 'hardware', 'image' => 'pa-3400-series-front-1.png' ) ) ),
        array( 'announced', 'current' ) ),
    'compare (user): values of the comparison, front panel and state of the hardware source' );
eq( count( array_filter( $t['choices']['products'] ?? array(), function( $c ) { return strpos( $c['value'], 'vm-series-' ) === 0; } ) ) > 0, TRUE, 'compare: PA-VM of the copy of 2021 to choose' );
$r = $img( 'panw-data/product-comparison/images/' . ( $rows['Picture'][0][0]['image'] ?? 'x' ) );
eq( array( $r[0], $r[2]['content-type'] ?? null ), array( 200, 'image/png' ), 'compare: the picture of the model' );

$pid = (string)( $alice( 'POST', 'projects', array( 'name' => 'plug-in page' ) )[1]['pid'] ?? '' );
$pp = $alice( 'GET', 'projects/' . $pid . '/pages/pp-x' );
eq( array( $pp[0], json_decode( (string)( $pp[1]['blocks'][0]['rows'][0]['label'] ?? 'null' ), TRUE ), $pp[1]['blocks'][0]['error'] ?? null ),
    array( 200, array( array( '18.0 Gbps', '24.0 Gbps' ), array( 'Group', 'Feature', 'PA-3410', 'PA-3420' ), TRUE, null, null ), null ),
    'plug-in page: panwData() - the rows of a source as the tab has them (filters of the source only), its choices; null for a live source / an unknown one' );

// ---- 8c. a user allowed to update (Account, Users: Update) updates PANW data; an existing user becomes administrator
// the update of the viewer is not the update of PANW data
$root( 'PUT', 'users/alice', array( 'update' => TRUE ) );
eq( array( $alice( 'GET', 'panw-data' )[1]['admin'], $alice( 'POST', 'panw-data/eol-hardware/runs', array() )[0] ), array( FALSE, 403 ), 'Update (viewer) alone: no update of PANW data' );
$root( 'PUT', 'users/alice', array( 'update' => FALSE ) );
eq( $root( 'PUT', 'users/alice', array( 'panw' => TRUE ) )[1]['panw'] ?? null, TRUE, 'administrator: alice may update PANW data' );
$l = $alice( 'GET', 'panw-data' )[1];
$r = $alice( 'POST', 'panw-data/eol-hardware/runs', array() );
$j = $wait( $alice, (string)( $r[1]['jid'] ?? '' ) );
$l2 = $alice( 'GET', 'panw-data' )[1];
$eh = array_values( array_filter( $l2['sources'], function( $s ) { return $s['id'] === 'eol-hardware'; } ) )[0] ?? array();
eq( array( $l['admin'], $l['is_admin'], $r[0], $eh['runs'][0]['state'] ?? null, isset( $eh['hosts'] ) ),
    array( TRUE, FALSE, 202, 'done', TRUE ), 'user allowed to update: sees the update part, starts an update (a run of the installation), sees its state' );
eq( array( $alice( 'GET', 'projects/00000000000000000000000000000000/runs/' . ( $r[1]['jid'] ?? '' ) . '/files/run.log' )[0], isset( $alice( 'GET', 'projects' )[1]['projects'] ) ),
    array( 404, TRUE ), 'user allowed to update: no other access to the project of the installation' );
$z = $tmp . '/eolhw.zip';
PanwData::pack( $data . '/central/panw-data', 'eol-hardware', $z );
eq( array( $alice( 'POST', 'panw-data/eol-hardware', null, $z )[0], $alice( 'DELETE', 'panw-data/eol-hardware' )[0], $alice( 'POST', 'panw-data/threat-vault/runs', array() )[0] ),
    array( 200, 200, 400 ), 'user allowed to update: upload, back to the image; a live source has nothing to update' );
$root( 'PUT', 'users/alice', array( 'panw' => FALSE ) );
eq( array( $alice( 'POST', 'panw-data/eol-hardware/runs', array() )[0], $alice( 'GET', 'panw-data' )[1]['admin'] ), array( 403, FALSE ), 'permission taken back: no update' );
// administrator afterwards: on / off, not oneself, never the last one
$r1 = $root( 'PUT', 'users/alice', array( 'admin' => TRUE ) );
$adm = $alice( 'GET', 'panw-data' )[1]['is_admin'] ?? null;
$r2 = $root( 'PUT', 'users/root', array( 'admin' => FALSE ) );
$r3 = $alice( 'PUT', 'users/root', array( 'admin' => FALSE ) );
$r4 = $root( 'PUT', 'users/alice', array( 'admin' => FALSE ) );
$r5 = $alice( 'PUT', 'users/alice', array( 'admin' => FALSE ) );
eq( array( $r1[0], $r1[1]['admin'] ?? null, $adm, $r2[0], strpos( (string)( $r2[1]['error'] ?? '' ), 'own administrator role' ) !== FALSE, $r3[0], $r3[1]['admin'] ?? null ),
    array( 200, 1, TRUE, 400, TRUE, 200, 0 ), 'administrator afterwards: alice becomes one (at once), root can not change himself, alice takes it from root' );
eq( array( $r4[0], strpos( (string)( $r4[1]['error'] ?? '' ), 'own administrator role' ) !== FALSE, $r5[0] ), array( 404, FALSE, 400 ),
    'root (no administrator any more) can not change users; alice can not change herself' );
$db = new PDO( 'sqlite:' . $data . '/viewer.sqlite' );
$db->exec( "UPDATE users SET is_admin = 1 WHERE name = 'root'" );
$db->exec( "UPDATE users SET is_admin = 0 WHERE name = 'alice'" );
$r6 = $root( 'PUT', 'users/alice', array( 'admin' => FALSE ) );
eq( $r6[0], 200, 'taking the role from a user who has none: nothing to do' );
$db->exec( "UPDATE users SET is_admin = 1 WHERE name = 'alice'" );
$db->exec( "UPDATE users SET is_admin = 0 WHERE name = 'root'" );
$r7 = $alice( 'PUT', 'users/alice', array( 'admin' => FALSE ) );
$db->exec( "UPDATE users SET is_admin = 1 WHERE name = 'root'" );
$db->exec( "UPDATE users SET is_admin = 0 WHERE name = 'alice'" );
eq( $r7[0], 400, 'the last administrator stays one' );

// ---- 8d. the sign-in at Palo Alto Networks (stand-in) and the Threat Vault website
$root( 'PUT', 'network', array( 'enabled' => TRUE, 'allow' => 'docs.paloaltonetworks.com, www.paloaltonetworks.com, security.paloaltonetworks.com, sso.paloaltonetworks.com, threatvault.paloaltonetworks.com',
    'deny' => '', 'users' => 'all' ) );
file_put_contents( $tmp . '/sso-mock.json', json_encode( array( 'password' => 'Secret-pw-1', 'code' => '123456', 'okta' => array(), 'tv' => array(), 'log' => array(), 'searches' => array(),
    'answer' => array( 'url_filtering' => array( array( 'url' => 'example.com', 'category' => 'Computer-And-Internet-Info', 'risk_level' => 'Low Risk' ) ) ) ) ) );
$i0 = $alice( 'GET', 'panw-sso' )[1];
$t0 = $alice( 'GET', 'panw-data/threat-vault-web?q=example.com' );
$w = $alice( 'POST', 'panw-sso', array( 'user' => 'alice@example.com', 'password' => 'wrong-pw' ) );
$s1 = $alice( 'POST', 'panw-sso', array( 'user' => 'alice@example.com', 'password' => 'Secret-pw-1' ) );
$i1 = $alice( 'GET', 'panw-sso' )[1];
eq( array( $i0['session'], $i0['user'], $t0[0], strpos( (string)( $t0[1]['error'] ?? '' ), 'sign in first' ) !== FALSE, $w[0], $w[1]['error'] ?? null, $s1[0], $s1[1]['step'] ?? null,
        array_column( $s1[1]['options'] ?? array(), 'label' ), $i1['pending']['step'] ?? null, $i1['user'] ),
    array( FALSE, null, 400, TRUE, 400, 'sign-in: Password is incorrect', 200, 'select', array( 'Email', 'Okta Verify (code of the app)' ), 'select', 'alice@example.com' ),
    'sso (viewer): not signed in, wrong password, user name + password - the second factors to choose' );
$s2 = $alice( 'POST', 'panw-sso/select', array( 'id' => $s1[1]['options'][0]['id'] ) );
$s3 = $alice( 'POST', 'panw-sso/code', array( 'code' => '000000' ) );
$s4 = $alice( 'POST', 'panw-sso/code', array( 'code' => '123456' ) );
$i2 = $alice( 'GET', 'panw-sso' )[1];
eq( array( $s2[1]['step'] ?? null, $s2[1]['label'] ?? null, $s3[0], $s4[1]['step'] ?? null, $i2['session'], $i2['pending'] ),
    array( 'code', 'Email (s***@example.com)', 400, 'done', TRUE, null ), 'sso (viewer): email chosen, wrong code, right code - signed in, session kept' );
$t1 = $alice( 'GET', 'panw-data/threat-vault-web?q=example.com&source_type=pan-db-url-classifications' );
eq( array( $t1[0], $t1[1]['rows'][0]['category'] ?? null, isset( $t1[1]['key'] ), $root( 'GET', 'panw-data/threat-vault-web?q=example.com' )[0] ),
    array( 200, 'Computer-And-Internet-Info', FALSE, 400 ), 'Threat Vault website: searched with the session of alice (never handed out); root has none' );
$keys = $alice( 'GET', 'keys' )[1]['keys'] ?? array();
$k = array();
foreach( $keys as $x )
    $k[$x['target']] = $x['hint'];
$db = new PDO( 'sqlite:' . $data . '/viewer.sqlite' );
$audit = json_encode( $db->query( 'SELECT * FROM audit' )->fetchAll( PDO::FETCH_ASSOC ) );
eq( array( isset( $k['panw-sso-session'], $k['panw-sso-login'] ), strpos( json_encode( $k ), 'Secret' ), strpos( $audit, 'Secret-pw-1' ), strpos( $audit, '123456' ),
        strpos( (string)file_get_contents( $data . '/viewer.sqlite' ), 'Secret-pw-1' ) ),
    array( TRUE, FALSE, FALSE, FALSE, FALSE ), 'sso (viewer): session and login in the key store (encrypted, hint without the password); no password / code in the audit log or the database' );
// with the kept user name and password; the session ended at the sign-in and at the website: the second factor again
$m = json_decode( (string)file_get_contents( $tmp . '/sso-mock.json' ), TRUE );
$m['okta'] = array(); $m['tv'] = array();
file_put_contents( $tmp . '/sso-mock.json', json_encode( $m ) );
$t2 = $alice( 'GET', 'panw-data/threat-vault-web?q=example.com' );
$s5 = $alice( 'POST', 'panw-sso', array() );
eq( array( $t2[0], strpos( (string)( $t2[1]['error'] ?? '' ), 'sign in again' ) !== FALSE, $s5[1]['step'] ?? null ), array( 502, TRUE, 'select' ),
    'sso (viewer): the sign-in ended - the search says so; sign in with the kept user name / password' );
// ---- 8d2. the support portal: the sign-in for it (its host on the allow list too), assets and members, export
$p0 = $alice( 'POST', 'panw-sso', array( 'app' => 'support-portal' ) );
$p1 = $alice( 'POST', 'panw-sso', array( 'app' => 'no-such' ) );
$root( 'PUT', 'network', array( 'enabled' => TRUE, 'allow' => 'docs.paloaltonetworks.com, www.paloaltonetworks.com, security.paloaltonetworks.com, sso.paloaltonetworks.com, threatvault.paloaltonetworks.com, support.paloaltonetworks.com, downloads.paloaltonetworks.com',
    'deny' => '', 'users' => 'all' ) );
$p2 = $alice( 'POST', 'panw-sso', array( 'app' => 'support-portal' ) );
$ia = $alice( 'GET', 'panw-sso' )[1];
// the copy of alice: empty until a sync; a sync is a run (every user, not only administrators) with her sign-in
$e0 = $alice( 'GET', 'panw-data/support-assets?csp=333' );
$st0 = $alice( 'GET', 'panw-data/support' );
$sy = $alice( 'POST', 'panw-data/support/sync', array( 'csp' => '333' ) );
$sy2 = $alice( 'POST', 'panw-data/support/sync', array( 'csp' => '333' ) );
// the run of a user in the project of the installation: its state on the page of the copy (GET panw-data/support)
$waitSupport = function( $api, string $jid ) {
    for( $i = 0; $i < 300; $i++ )
    {
        foreach( (array)( $api( 'GET', 'panw-data/support' )[1]['runs'] ?? array() ) as $r )
            if( $r['jid'] === $jid && in_array( $r['state'], array( 'done', 'failed', 'cancelled' ), TRUE ) )
                return $r;
        usleep( 200000 );
    }
    return null;
};
$jr = $waitSupport( $alice, (string)( $sy[1]['jid'] ?? '' ) );
$a1 = $alice( 'GET', 'panw-data/support-assets?csp=333' );
$m1 = $alice( 'GET', 'panw-data/support-members?csp=333' );
$ac = $alice( 'GET', 'panw-data/support-accounts' );
$st1 = $alice( 'GET', 'panw-data/support' );
$runDir = $data . '/projects/00000000000000000000000000000000/jobs/' . ( $sy[1]['jid'] ?? 'x' );
$copy = '';
foreach( glob( $data . '/support-portal/*/*/*.json' ) ?: array() as $f )
    $copy .= file_get_contents( $f );
foreach( glob( $data . '/support-portal/*/*.json' ) ?: array() as $f )
    $copy .= file_get_contents( $f );
eq( array( $p0[0], $p1[0], $p2[0], $p2[1]['step'] ?? null, array_column( $ia['apps'] ?? array(), 'id' ), $e0[0], $e0[1]['total'] ?? null, $st0[1]['signed_in'] ?? null,
        $sy[0], $sy2[0], $jr['state'] ?? null, $jr['error'] ?? null ),
    array( 403, 400, 200, 'done', array( 'threat-vault', 'support-portal' ), 200, 0, TRUE, 202, 409, 'done', null ),
    'support portal (viewer): the sign-in for the portal (its host allowed); the copy empty; a sync run of alice (a second one refused while it runs)' );
eq( array( $a1[0], $a1[1]['total'] ?? null, $a1[1]['rows'][0]['address'] ?? null, $a1[1]['csp'] ?? null, count( $a1[1]['choices']['csp'] ?? array() ), count( $a1[1]['choices']['serial'] ?? array() ),
        $a1[1]['meta']['state'] ?? null, $m1[1]['rows'][0]['email'] ?? null, $ac[1]['total'] ?? null, isset( $a1[1]['key'] ), $st1[1]['copies']['333']['assets'] ?? null,
        ( $st1[1]['runs'][0]['state'] ?? null ), is_dir( $runDir . '/.sensitive' ), is_file( $runDir . '/.panconfkeystore' ),
        strpos( $copy, '012345678901' ), strpos( $copy, 'Example Street' ), strpos( $copy, 'ann@example.com' ) ),
    array( 200, 3, 'Example Street 1, 12345 Example City, BY, DE', '333', 2, 3, 'ok', 'ann@example.com', 2, FALSE, 3, 'done', FALSE, FALSE, FALSE, FALSE, FALSE ),
    'support portal (viewer): after the sync - assets with licences / address, members, accounts from the copy (drop-downs); the run leaves no copy / key store; the copy is encrypted' );
// from the copy - the portal is not asked again for a view / export
$mk = json_decode( (string)file_get_contents( $tmp . '/portal-mock.json' ), TRUE );
$calls0 = count( $mk['calls'] ?? array() );
$a2 = $alice( 'GET', 'panw-data/support-assets?csp=333&q=PA-' );
$ec = $alice( 'GET', 'panw-data/support-assets/export?format=csv&csp=333' );
$ej = $alice( 'GET', 'panw-data/support-members/export?format=json&csp=333' );
$mk = json_decode( (string)file_get_contents( $tmp . '/portal-mock.json' ), TRUE );
$fh = fopen( 'php://temp', 'w+' );
fwrite( $fh, substr( (string)$ec[2], 3 ) );
rewind( $fh );
$lines = array();
while( ( $l = fgetcsv( $fh, 0, ',', '"', '' ) ) !== FALSE )
    $lines[] = $l;
$ctype = '';
foreach( (array)$ec[3] as $l )
    if( preg_match( '/^(Content-Type|Content-Disposition):\s*(.*)$/i', $l, $mm ) ) $ctype .= strtolower( $mm[1] ) . '=' . trim( $mm[2] ) . ';';
eq( array( $a2[0], count( $mk['calls'] ?? array() ) - $calls0, $ec[0], count( $lines ), $lines[0][0] ?? null, $lines[1][0] ?? null, strpos( $ctype, 'content-type=text/csv' ) !== FALSE,
        (bool)preg_match( '/filename="support-assets-[0-9-]+Z\.csv"/', $ctype ), $ej[0], $ej[1]['total'] ?? null, count( $ej[1]['rows'] ?? array() ), $alice( 'GET', 'panw-data/' . $id . '/export?format=csv' )[0] ),
    array( 200, 0, 200, 4, 'Serial number', '012345678901', TRUE, TRUE, 200, 2, 2, 200 ),
    'support portal (viewer): search and export (CSV / JSON) from the copy - no call to the portal; export of a source of the installation' );
// Products → Devices from the copy; the licence files of a device (fetched now, then as a zip from the copy)
$dv = $alice( 'GET', 'panw-data/support-devices?csp=333&serial=012345678902' );
$lz0 = $alice( 'GET', 'panw-data/support/licences?csp=333&serial=012345678902' );
$lf = $alice( 'POST', 'panw-data/support/licences', array( 'csp' => '333', 'serial' => '012345678902' ) );
$lz = $alice( 'GET', 'panw-data/support/licences?csp=333&serial=012345678902' );
file_put_contents( $tmp . '/lic.zip', (string)$lz[2] );
$za = new ZipArchive();
$zok = $za->open( $tmp . '/lic.zip' ) === TRUE;
$lcopy = (string)@file_get_contents( glob( $data . '/support-portal/*/333/licences/012345678902.json' )[0] ?? '/none' );
eq( array( $dv[0], $dv[1]['total'] ?? null, $dv[1]['rows'][0]['files'] ?? null, isset( $dv[1]['rows'][0]['licence_list'] ), $lz0[0], $lf[0], array_column( $lf[1]['files'] ?? array(), 'file' ),
        strpos( json_encode( $lf[1] ), 'SYNTHETIC' ), $lz[0], $zok && $za->getFromName( '012345678902/lic-7021.key' ) !== FALSE, strpos( $lcopy, 'SYNTHETIC' ), $root( 'GET', 'panw-data/support/licences?csp=333&serial=012345678902' )[0] ),
    array( 200, 1, 2, FALSE, 404, 200, array( 'lic-7021.key', 'lic-7022.key' ), FALSE, 200, TRUE, FALSE, 404 ),
    'support portal (viewer): devices with their licences from the copy; the licence files fetched (the answer names them - never their content), a zip from the copy (sealed there); personal' );
// reports of plug-ins (interface 2): a project page with a report - an action with an own API key (a read-only command
// of the plug-in against a stand-in XML API; a command that is not <show> is refused), the state per user, exports; a
// global page (anchor support-device, params checked) on the user's copy of the support portal; links only https / #
$pidD = (string)( $alice( 'POST', 'projects', array( 'name' => 'report' ) )[1]['pid'] ?? '' );
file_put_contents( $tmp . '/pano.xml', '<?xml version="1.0"?><config version="11.1.0"><mgt-config/><devices><entry name="localhost.localdomain"><device-group><entry name="DG1">'
    . '<devices><entry name="012345678902"/></devices></entry></device-group></entry></devices><panorama/></config>' );
$upD = $alice( 'POST', 'projects/' . $pidD . '/configs', array( '__field' => 'config' ), $tmp . '/pano.xml' );
$pidB = (string)( $root( 'POST', 'projects', array( 'name' => 'not alice' ) )[1]['pid'] ?? '' );
@mkdir( $tmp . '/fw/api', 0700, TRUE );
file_put_contents( $tmp . '/fw/api/index.php', '<?php
header( "Content-Type: application/xml" );
$k = $_SERVER["HTTP_X_PAN_KEY"] ?? "";
$cmd = $_POST["cmd"] ?? "";
if( ( $_POST["type"] ?? "" ) !== "op" || !in_array( $k, array( "KEY-FW-0001", "KEY-OTHER-01", "KEY-PANO-001" ), TRUE ) )
    exit( "<response status=\"error\" code=\"403\"><result><msg>Invalid credentials.</msg></result></response>" );
if( strpos( $cmd, "<devices>" ) !== FALSE )
    exit( "<response status=\"success\"><result><devices><entry name=\"012345678902\"><serial>012345678902</serial><hostname>fw-2</hostname><connected>yes</connected><sw-version>11.1.6</sw-version></entry></devices></result></response>" );
$sn = array( "KEY-FW-0001" => "012345678902", "KEY-OTHER-01" => "999999999999", "KEY-PANO-001" => "000700001111" )[$k];
echo "<response status=\"success\"><result><system><hostname>h</hostname><model>" . ( $k === "KEY-PANO-001" ? "Panorama" : "PA-3220" ) . "</model><serial>" . $sn . "</serial><sw-version>11.2.4-h1</sw-version><ip-address>192.0.2.10</ip-address></system></result></response>";
' );
$fwPort = 18000 + random_int( 1000, 1999 );
$fwSrv = proc_open( array( PHP_BINARY, '-S', '127.0.0.1:' . $fwPort, '-t', $tmp . '/fw' ), $null, $fwPipes );
usleep( 300000 );
$root( 'PUT', 'network', array( 'enabled' => TRUE, 'allow' => "127.0.0.1\nlocalhost", 'deny' => '', 'users' => 'all' ) );
$kPano = (string)( $alice( 'POST', 'keys', array( 'kind' => 'panos', 'target' => 'localhost', 'port' => $fwPort, 'key' => 'KEY-PANO-001', 'label' => 'pano' ) )[1]['kid'] ?? '' );
$rpBase = 'projects/' . $pidD . '/pages/rp-fleet';
$rp0 = $alice( 'GET', $rpBase );
$rpA = $alice( 'POST', $rpBase . '/blocks/r/action', array( 'action' => 'read', 'kid' => $kPano ) );
$rp1 = $alice( 'GET', $rpBase );
$rpW = $alice( 'POST', $rpBase . '/blocks/r/action', array( 'action' => 'write', 'kid' => $kPano ) );
$rpP = $alice( 'POST', $rpBase . '/blocks/r/action', array( 'action' => 'pick', 'values' => array( 'which' => 'b', 'other' => 'x' ) ) );
$rpH = $alice( 'GET', $rpBase . '/blocks/r/export?format=html' );
$rpC = $alice( 'GET', $rpBase . '/blocks/r/export?format=csv' );
$rb = $rp1[1]['blocks'][0] ?? array();
$cell = $rb['report']['sections'][0]['table']['rows'][0] ?? array();
eq( array( $upD[0], $rp0[0], $rp0[1]['blocks'][0]['report']['notes'] ?? null, $rp0[1]['blocks'][0]['report']['summary'] ?? null, array_column( $rb['keys'] ?? array(), 'label' ),
        array_column( $rb['actions'] ?? array(), 'key', 'name' ), $rb['formats'] ?? null, $rpA[0], $rpA[1]['message'] ?? null, $rb['report']['notes'] ?? null,
        $cell, $rpW[0], strpos( (string)( $rpW[1]['error'] ?? '' ), 'read-only' ) !== FALSE, $rpP[1]['message'] ?? null, $rpH[0], (string)$rpH[2], $rpC[0], (string)$rpC[2],
        strpos( json_encode( array( $rp0, $rp1, $rpA ) ), 'KEY-' ) ),
    array( 201, 200, array( 'not read yet' ), array( 'keys' => '1', 'platform' => 'panorama' ), array( 'pano' ), array( 'read' => 'panos', 'write' => 'panos', 'pick' => null ),
        array( 'html', 'csv' ), 200, '1 from localhost', array( 'read' ),
        array( 'sn' => array( 'text' => '012345678902' ), 'host' => array( 'text' => 'fw-2', 'href' => '#page=plugin&key=rp-dev&csp=333&serial=012345678902', 'class' => 'warn' ), '_class' => 'bad' ),
        500, TRUE, 'picked b', 200, '<p>1</p>', 200, "sn,host\n012345678902,fw-2", FALSE ),
    'plug-in report: the report of the plug-in (checked: no javascript link), an action with an own API key (read-only commands only), the state per user, select values, exports; the key never shown' );
$meta = $alice( 'GET', 'meta' );
$gp = $alice( 'GET', 'plugin-pages/rp-dev?csp=333&serial=012345678902' );
$facts = array_column( $gp[1]['blocks'][0]['report']['sections'][0]['facts'] ?? array(), 'value', 'label' );
eq( array( $meta[1]['plugins']['pages']['rp-dev'] ?? null, $gp[0], $facts['Model'] ?? null, $facts['File']['download']['file'] ?? null, $facts['Projects'] ?? null,
        $alice( 'GET', 'plugin-pages/rp-dev?csp=x&serial=012345678902' )[0], $alice( 'GET', 'plugin-pages/rp-fleet' )[0], $alice( 'GET', 'projects/' . $pidD . '/pages/rp-dev' )[0],
        $root( 'GET', $rpBase )[0], $alice( 'POST', 'plugin-pages/rp-dev/blocks/d/action?csp=333', array( 'action' => 'x' ) )[0],
        array_column( $root( 'GET', 'plugin-pages/rp-dev?csp=333&serial=012345678902' )[1]['blocks'][0]['report']['sections'][0]['facts'] ?? array(), 'value', 'label' )['Model'] ?? null ),
    array( array( 'title' => 'Device', 'plugin' => 'rp', 'types' => array(), 'scope' => 'global', 'anchor' => 'support-device', 'params' => array( 'csp', 'serial' ) ),
        200, 'PA-3220', 'PanOS_3200-11.2.4', '2', 400, 404, 404, 404, 404, 'not in the copy' ),
    'plug-in global page: anchor and params in the meta, the copy of the support portal of the user, a download cell; params checked, a global page only as global, personal' );
$alice( 'DELETE', 'keys/' . $kPano );
proc_terminate( $fwSrv );
proc_close( $fwSrv );
$root( 'PUT', 'network', array( 'enabled' => TRUE, 'allow' => 'docs.paloaltonetworks.com, www.paloaltonetworks.com, security.paloaltonetworks.com, sso.paloaltonetworks.com, threatvault.paloaltonetworks.com, support.paloaltonetworks.com, downloads.paloaltonetworks.com',
    'deny' => '', 'users' => 'all' ) );
// the Updates page (live) and a file into the installation (a run, the SHA-256 checked), the list, the file, removed
$up = $alice( 'GET', 'panw-data/support-updates?kind=dynamic&content=100' );
$dl = $alice( 'POST', 'panw-data/support/download', array( 'csp' => '333', 'kind' => 'dynamic', 'content' => '100', 'file' => 'panupv2-all-contents-9183-10399' ) );
$dlr = $waitSupport( $alice, (string)( $dl[1]['jid'] ?? '' ) );
$fl = $alice( 'GET', 'panw-data/support/files' );
$fg = $alice( 'GET', 'panw-data/support/files/content/panupv2-all-contents-9183-10399' );
// root without the role of administrator: not his file
$db->exec( "UPDATE users SET is_admin = 0 WHERE name = 'root'" );
$fd = $root( 'DELETE', 'panw-data/support/files/content/panupv2-all-contents-9183-10399' );
$db->exec( "UPDATE users SET is_admin = 1 WHERE name = 'root'" );
$fd2 = $alice( 'DELETE', 'panw-data/support/files/content/panupv2-all-contents-9183-10399' );
$bad = $alice( 'POST', 'panw-data/support/download', array( 'csp' => '333', 'kind' => 'dynamic', 'content' => '100', 'file' => '../etc/passwd' ) );
eq( array( $up[0], array_column( $up[1]['rows'] ?? array(), 'file' ), $dl[0], $dlr['state'] ?? null, $dlr['what'] ?? null, array_column( $fl[1]['files'] ?? array(), 'file' ),
        $fl[1]['files'][0]['sha256'] ?? null, $fg[0], (string)$fg[2] === str_repeat( 'IMAGE-panupv2-all-contents-9183-10399-', 50 ), $fd[0], $fd2[0],
        is_file( $data . '/panw-downloads/content/panupv2-all-contents-9183-10399' ), $bad[0], $alice( 'GET', 'panw-data/support' )[1]['runs'][0]['what'] ?? null ),
    array( 200, array( 'panupv2-all-contents-9183-10399' ), 202, 'done', 'download', array( 'panupv2-all-contents-9183-10399' ), hash( 'sha256', str_repeat( 'IMAGE-panupv2-all-contents-9183-10399-', 50 ) ),
        200, TRUE, 403, 200, FALSE, 400, 'download' ),
    'support portal (viewer): the Updates page; a file into the installation (a run with the sign-in, the SHA-256 of the portal), the list, the file; removed only by who fetched it / an administrator' );

// the copy is personal: root has none; with an API token: refused
$rt = $root( 'GET', 'panw-data/support-assets?csp=333' );
$rs = $root( 'POST', 'panw-data/support/sync', array( 'csp' => '333' ) );
eq( array( $rt[0], $rt[1]['total'] ?? null, $rs[0], strpos( (string)( $rs[1]['error'] ?? '' ), 'sign in first' ) !== FALSE, $alice( 'POST', 'panw-data/support/sync', array( 'csp' => 'x' ) )[0] ),
    array( 200, 0, 400, TRUE, 400 ), 'support portal (viewer): the copy is personal - root has none and is not signed in; a wrong CSP account refused' );
// automatic sync: on for the account; due (last sync older than a day) - the job runner queues a run
$au = $alice( 'PUT', 'panw-data/support/auto', array( 'csp' => '333', 'on' => TRUE ) );
require_once $viewer . '/lib/ViewerApp.php';
$uid = (int)$db->query( "SELECT id FROM users WHERE name = 'alice'" )->fetchColumn();
$mf = $data . '/support-portal/' . $uid . '/333/meta.json';
$mm = json_decode( (string)file_get_contents( $mf ), TRUE );
$mm['synced_at'] = time() - 90000; $mm['last_run_at'] = time() - 90000;
file_put_contents( $mf, json_encode( $mm ) );
$n = 0;
for( $i = 0; $i < 100 && $n === 0; $i++ )
{
    usleep( 200000 );
    $n = (int)$db->query( "SELECT count(*) FROM jobs WHERE type = 'panw-support' AND args LIKE '%x-panws-csp=333%'" )->fetchColumn();
    $n = $n >= 2 ? $n : 0;
}
$st2 = $alice( 'GET', 'panw-data/support' );
$ar = $st2[1]['runs'][0] ?? array();
if( isset( $ar['jid'] ) ) $waitSupport( $alice, $ar['jid'] );
eq( array( $au[0], $au[1]['auto'] ?? null, $n >= 2 ), array( 200, TRUE, TRUE ), 'support portal (viewer): automatic sync on - when due, the job runner queues a sync run of alice' );
// one asset again (live, with the session) - the trace of the query without values
$rf = $alice( 'POST', 'panw-data/support/refresh', array( 'csp' => '333', 'serial' => '012345678901' ) );
$rf2 = $alice( 'POST', 'panw-data/support/refresh', array( 'csp' => '333', 'serial' => 'NOPE' ) );
$tr = $alice( 'GET', 'panw-data/trace' );
$trd = $alice( 'GET', 'panw-data/trace?download=1' );
$q0 = $tr[1]['queries'][1] ?? array();
$reqs = array_column( $q0['requests'] ?? array(), 'request' );
$disp = '';
foreach( (array)$trd[3] as $l )
    if( stripos( $l, 'Content-Disposition:' ) === 0 ) $disp = $l;
eq( array( $rf[0], $rf[1]['serial'] ?? null, $rf[1]['address'] ?? null, $rf2[0], $tr[0], $q0['source'] ?? null, strpos( (string)( $q0['outcome'] ?? '' ), 'ok: ' ) === 0,
        count( preg_grep( '#^GET support\.paloaltonetworks\.com/api/AssetLicenseApi/GetAssetLicense\?#', $reqs ) ) > 0,
        strpos( $tr[2], 'aaa.bbb.ccc' ), strpos( $tr[2], 'Secret-pw-1' ), strpos( $tr[2], 'ASP.NET_SessionId' ), strpos( $tr[2], '012345678901' ),
        (bool)preg_match( '/filename="panw-live-trace-/', $disp ), strpos( json_encode( $root( 'GET', 'panw-data/trace' )[1] ), 'support-' ) ),
    array( 200, '012345678901', 'Example Street 1, 12345 Example City, BY, DE', 400, 200, 'support-assets', TRUE, TRUE, FALSE, FALSE, FALSE, FALSE, TRUE, FALSE ),
    'support portal (viewer): one asset again (live); troubleshooting of the query - requests (values masked), never a token, password, cookie, serial or value of an answer' );

// a restart of the viewer (the job runner starts again): every user signed out of Palo Alto Networks; user name /
// password kept (alice chose so); the copy stays readable, a sync asks for the sign-in
$before = $alice( 'GET', 'panw-sso' )[1];
$jobsEnv = $env + array( 'PANOSPHP_VIEWER_JOBS' => '1', 'PANOSPHP_PANW_DATA_TEST_PAGES' => $pages, 'PANOSPHP_VIEWER_SUPPORT_CHECK' => '1',
    'PANOSPHP_PANW_SSO_TEST' => realpath( dirname( __FILE__ ) . '/panw_sso_portal_mock.php' ), 'PANOSPHP_PANW_SSO_MOCK_STATE' => $tmp . '/sso-mock.json',
    'PANOSPHP_PANW_PORTAL_MOCK_STATE' => $tmp . '/portal-mock.json' );
proc_terminate( $jobs );
for( $i = 0; $i < 50 && proc_get_status( $jobs )['running']; $i++ )
    usleep( 100000 );
$jobs2 = proc_open( array( PHP_BINARY, $viewer . '/bin/jobs.php' ), $null, $pipes, $viewer, $jobsEnv );
register_shutdown_function( function() use ( $jobs2 ) { proc_terminate( $jobs2 ); proc_close( $jobs2 ); } );
$after = $before;
for( $i = 0; $i < 50 && !empty( $after['session'] ); $i++ )
{
    usleep( 200000 );
    $after = $alice( 'GET', 'panw-sso' )[1];
}
eq( array( $before['session'], $after['session'], $after['user'], $alice( 'GET', 'panw-data/support' )[1]['signed_in'] ?? null, $alice( 'GET', 'panw-data/support-assets?csp=333' )[1]['total'] ?? null,
        $alice( 'POST', 'panw-data/support/sync', array( 'csp' => '333' ) )[0] ),
    array( TRUE, FALSE, 'alice@example.com', FALSE, 3, 400 ),
    'restart of the viewer: every user signed out of Palo Alto Networks (user name / password kept as chosen); the copy stays, a sync asks for the sign-in' );
$alice( 'DELETE', 'panw-sso?all=1' );
$i3 = $alice( 'GET', 'panw-sso' )[1];
eq( array( $i3['user'], $i3['session'], $i3['pending'] ), array( null, FALSE, null ), 'sso (viewer): forget user name, password and session' );

// ---- 8e. "Update all": an update run of every source with a local copy
// (the licences: a synthetic price list as text - 60 part numbers - at the address of the list; its host on the allow list)
$plText = "   Group          Product                       Model     Part Name                       Description                                   USD Global Price    CAD Global Price\n";
foreach( range( 1, 20 ) as $i )
    foreach( array( 'ATP' => 'Advanced Threat Prevention', 'AWF' => 'Advanced Wildfire', 'ADVURL' => 'Advanced URL Filtering' ) as $code => $name )
        $plText .= sprintf( "%-13s  %-28s  %-8s  %-30s  %-44s  %d      \$%s\n", 'Subscription', $name, 'PA-' . ( 9400 + $i ), 'PAN-PA-' . ( 9400 + $i ) . '-' . $code, 'PA-' . ( 9400 + $i ) . ', ' . $name . ' subscription, 1 year', 100 + $i, number_format( ( 100 + $i ) * 1.37, 2 ) );
@mkdir( $pages . '/webobjects2.cdw.com/is/content/CDW/cdw/on-domain-ca/pdfs', 0755, TRUE );
file_put_contents( $pages . '/webobjects2.cdw.com/is/content/CDW/cdw/on-domain-ca/pdfs/palo-alto-cag-quebec-msrp-feb-2026.pdf', $plText );
$root( 'PUT', 'network', array( 'enabled' => TRUE, 'allow' => 'docs.paloaltonetworks.com, www.paloaltonetworks.com, security.paloaltonetworks.com, sso.paloaltonetworks.com, threatvault.paloaltonetworks.com, webobjects2.cdw.com', 'deny' => '', 'users' => 'all' ) );
$r = $alice( 'POST', 'panw-data/runs', array() );
$u = $root( 'POST', 'panw-data/runs', array() );
$q = array_column( $u[1]['queued'] ?? array(), 'source' );
sort( $q );
foreach( $u[1]['queued'] ?? array() as $x )
    $wait( $root, (string)$x['jid'] );
$u2 = $root( 'POST', 'panw-data/runs', array() );
foreach( $u2[1]['queued'] ?? array() as $x )
    $wait( $root, (string)$x['jid'] );
eq( array( $r[0], $u[0], $q, count( $u[1]['skipped'] ?? array( 1 ) ), in_array( 'threat-vault', $q, TRUE ) ),
    array( 403, 202, array( 'eol-announcements', 'eol-hardware', 'eol-policy', 'eol-software', 'hardware', 'licences', 'ngfw-credits', 'panos-features', 'panos-release-notes', 'product-comparison', 'security-advisories', 'training-credits', 'vm-series' ), 0, FALSE ),
    'update all: a run for every source with a local copy (not the live ones); not without the permission' );
// the licences: where the data comes from and when it was downloaded goes to the page (meta: sources); the overview, the part numbers
$lic = array_values( array_filter( $alice( 'GET', 'panw-data' )[1]['sources'], function( $x ) { return $x['id'] === 'licences'; } ) )[0];
$lo = $alice( 'GET', 'panw-data/licences?model=PA-9401' )[1];
$lp = $alice( 'GET', 'panw-data/licences?view=part+numbers&model=PA-9401&licence=ATP' )[1];
eq( array( $lic['group'], $lic['meta']['sources'][0]['url'] ?? null, ( $lic['meta']['sources'][0]['fetched'] ?? 0 ) > time() - 600, $lic['meta']['sources'][0]['rows'] ?? null, $lic['meta']['rows'] ?? null,
        array_column( $lo['rows'], 'licence' ), $lo['rows'][0]['replaces'] ?? null, array( $lp['total'], $lp['rows'][0]['sku'] ?? null, $lp['rows'][0]['usd'] ?? null ),
        strpos( (string)( $lp['rows'][0]['source'] ?? '' ), 'webobjects2.cdw.com · palo-alto-cag-quebec-msrp-feb-2026.pdf · downloaded ' . gmdate( 'Y-m-d' ) ) === 0 ),
    array( 'Licences', 'https://webobjects2.cdw.com/is/content/CDW/cdw/on-domain-ca/pdfs/palo-alto-cag-quebec-msrp-feb-2026.pdf', TRUE, 60, 60,
        array( 'Advanced Threat Prevention', 'Advanced URL Filtering', 'Advanced WildFire' ), 'Threat Prevention', array( 1, 'PAN-PA-9401-ATP', 101 ), TRUE ),
    'licences: the origin of the data (address, time of the download, part numbers) with the source; the overview of a model, a part number with its price and its list' );
// the composition of an offer (every user; the calculation of the command line): an HA pair of PA-9401 with ATP
$co = $alice( 'POST', 'panw-data/licences/calc', array( 'input' => array( 'model' => 'PA-9401', 'ha' => TRUE, 'subscriptions' => array( 'ATP' ) ) ) );
$co2 = $alice( 'POST', 'panw-data/licences/calc', array( 'input' => array( 'model' => 'PA-0000' ) ) );
eq( array( $co[0], array_column( array_filter( $co[1]['rows'] ?? array(), function( $r ) { return $r['section'] === 'Selection'; } ), 'sku' ), array_column( $co[1]['rows'] ?? array(), 'sku', 'section' )['Can be added'] ?? null,
        $co[1]['warnings'] ?? null, $co2[0], $lic['start'] ?? null ),
    array( 200, array( 'PAN-PA-9401-ATP', 'PAN-PA-9401-ATP' ), 'PAN-PA-9401-AWF', array( 'PA-9401: no main product in the price list (end of sale?) - licences and support only', 'Advanced Threat Prevention: no HA part number in the list - the second device at full price' ), 400, TRUE ),
    'licences: the composition (calc) for every user - an HA pair, what can be added; an unknown model refused' );
// the price lists of the installation: given with the update (one address per line), every host on the allow list; the
// next update (also "update all") keeps them; offline mode: no update at all
@mkdir( $pages . '/lists.example.org/b', 0755, TRUE );
file_put_contents( $pages . '/lists.example.org/b/second.pdf', str_replace( '-ATP ', '-ATP ', $plText ) . sprintf( "%-13s  %-28s  %-8s  %-30s  %-44s  %d      \$%s\n", 'Subscription', 'Advanced DNS Security', 'PA-9401', 'PAN-PA-9401-ADNS', 'PA-9401, Advanced DNS Security subscription, 1 year', 77, '105.49' ) );
$two = array( 'https://webobjects2.cdw.com/is/content/CDW/cdw/on-domain-ca/pdfs/palo-alto-cag-quebec-msrp-feb-2026.pdf', 'https://lists.example.org/b/second.pdf' );
$r1 = $root( 'POST', 'panw-data/licences/runs', array( 'start' => $two ) );
$r2 = $root( 'POST', 'panw-data/hardware/runs', array( 'start' => array( 'https://lists.example.org/b/second.pdf' ) ) );
$r3 = $root( 'POST', 'panw-data/licences/runs', array( 'start' => array( 'http://lists.example.org/b/second.pdf' ) ) );
$root( 'PUT', 'network', array( 'enabled' => TRUE, 'allow' => 'docs.paloaltonetworks.com, www.paloaltonetworks.com, security.paloaltonetworks.com, sso.paloaltonetworks.com, threatvault.paloaltonetworks.com, webobjects2.cdw.com, lists.example.org', 'deny' => '', 'users' => 'all' ) );
$r4 = $root( 'POST', 'panw-data/licences/runs', array( 'start' => implode( "\n", $two ) ) );
$wait( $root, (string)( $r4[1]['jid'] ?? '' ) );
$lic2 = array_values( array_filter( $root( 'GET', 'panw-data' )[1]['sources'], function( $x ) { return $x['id'] === 'licences'; } ) )[0];
$diff = $alice( 'GET', 'panw-data/licences?view=part+numbers&change=only+in+list+2' )[1];
$r5 = $root( 'POST', 'panw-data/licences/runs', array() );
$wait( $root, (string)( $r5[1]['jid'] ?? '' ) );
$j5 = $root( 'GET', 'projects/' . ViewerApp::SYSTEM_PID . '/runs/' . ( $r5[1]['jid'] ?? '' ) )[1];
eq( array( $r1[0], strpos( (string)( $r1[1]['error'] ?? '' ), 'lists.example.org' ) !== FALSE, $r2[0], $r3[0], $r4[0], array_column( $lic2['meta']['sources'] ?? array(), 'url' ), array_column( $lic2['hosts'] ?? array(), 'host' ),
        array( $diff['total'], $diff['rows'][0]['sku'] ?? null ), in_array( 'x-panw-start=' . implode( ' ', $two ), (array)( $j5['args'] ?? $j5['run']['args'] ?? array() ), TRUE ) ),
    array( 403, TRUE, 400, 400, 202, $two, array( 'webobjects2.cdw.com', 'lists.example.org' ), array( 1, 'PAN-PA-9401-ADNS' ), TRUE ),
    'licences: price lists of the installation - every host on the allow list, https only, only a source with lists; the origin names both, the second compared with the first; the next update keeps them' );

// ---- 9. maintenance mode: the job runner starts no run from the queue; off: the run starts
$r = $root( 'POST', 'update/maintenance', array( 'on' => TRUE, 'reason' => 'test' ) );
eq( array( $r[0], $r[1]['maintenance']['on'] ?? null ), array( 200, TRUE ), 'maintenance mode on (administrator)' );
$r = $root( 'POST', 'panw-data/eol-hardware/runs', array() );
$jid = (string)( $r[1]['jid'] ?? '' );
sleep( 3 );
$st = $root( 'GET', 'projects/00000000000000000000000000000000/runs/' . $jid )[1]['state'] ?? null;
$m = $root( 'GET', 'update' )[1]['maintenance'] ?? array();
eq( array( $r[0], $st, $m['queued'] ?? null, $m['idle'] ?? null ), array( 202, 'queued', 1, TRUE ), 'maintenance mode: the run is accepted and waits in the queue, nothing runs' );
$root( 'POST', 'update/maintenance', array( 'on' => FALSE ) );
$j = $wait( $root, $jid );
eq( $j['state'] ?? null, 'done', 'maintenance mode off: the run of the queue starts' );

// ---- export of all PANW data (every user, one zip with the date) and import (administrator / user allowed to update)
$r = $alice( 'GET', 'panw-data/export' );
$disp = implode( "\n", preg_grep( '/^Content-Disposition:/i', $r[3] ) );
$ex = $tmp . '/export.zip';
file_put_contents( $ex, $r[2] );
$z = new ZipArchive();
$names = array();
if( $z->open( $ex ) === TRUE ) { for( $i = 0; $i < $z->numFiles; $i++ ) $names[] = $z->getNameIndex( $i ); $man = json_decode( (string)$z->getFromName( 'export.json' ), TRUE ); $z->close(); }
eq( array( $r[0], preg_match( '/filename="panw-data-export-\d{4}-\d{2}-\d{2}-\d{6}Z\.zip"/', $disp ), $man['by'] ?? null, isset( $man['sources'][$id] ),
        count( preg_grep( '#^threat-vault#', $names ) ), count( preg_grep( '#sso|keystore|key#i', $names ) ), count( glob( $data . '/central/panw-data-export/*.zip' ) ) ),
    array( 200, 1, 'alice', TRUE, 0, 0, 0 ), 'export: every user, a zip with the date in its name; no Threat Vault, no sign-in, no key; nothing left on the server' );
eq( $alice( 'POST', 'panw-data/import', array(), $ex )[0], 403, 'import: not for a user without the permission PANW data' );
$before = $root( 'GET', 'panw-data' )[1];
$r = $root( 'POST', 'panw-data/import', array( 'newer' => '1' ), $ex );
$r2 = $root( 'POST', 'panw-data/import', array( 'newer' => '' ), $ex );
$after = array_values( array_filter( $root( 'GET', 'panw-data' )[1]['sources'], function( $s ) use ( $id ) { return $s['id'] === $id; } ) )[0];
eq( array( $r[0], $r[1]['sources'][$id]['state'] ?? null, $r2[0], $r2[1]['sources'][$id]['state'] ?? null, $after['where'], strpos( (string)$after['meta']['origin'], 'import (export of ' ) === 0, $after['meta']['by'] ),
    array( 200, 'older', 200, 'installed', 'installation', TRUE, 'root' ), 'import: newer - the same data kept; without newer - installed (origin: the export, by)' );
eq( $root( 'POST', 'panw-data/import', array(), __FILE__ )[0], 400, 'import: no export - refused' );

// ---- offline mode (no internet): every host of PANW data / Threat Vault / the sign-in is internet; updates, live
// queries and the sign-in refused; the button only for administrators
require_once $viewer . '/lib/ViewerApp.php';
PanwData::source( 'threat-vault-web' );
$all = array( PanwSso::SSO_HOST, 'support.paloaltonetworks.com' );
foreach( PanwData::sources() as $s )
    $all = array_merge( $all, $s->hosts() );
eq( array_values( array_filter( array_unique( $all ), function( $h ) { return !ViewerApp::internetTarget( 'panos', $h ); } ) ), array(),
    'offline mode: every host of PANW data, Threat Vault, the sign-in and the support portal counts as internet' );
eq( array( $alice( 'PUT', 'offline', array( 'on' => TRUE ) )[0], $alice( 'GET', 'update' )[1]['offline_set'] ), array( 404, FALSE ), 'offline mode: not for a user' );
$r = $root( 'PUT', 'offline', array( 'on' => TRUE ) );
eq( array( $r[0], $r[1]['offline']['on'], $r[1]['offline_set'], $alice( 'GET', 'update' )[1]['offline']['on'] ), array( 200, TRUE, TRUE, TRUE ), 'offline mode: the administrator turns it on, everybody sees it' );
$l = $root( 'GET', 'panw-data' )[1];
$refused = array();
foreach( $l['sources'] as $s )
    foreach( (array)( $s['hosts'] ?? array() ) as $h )
        $refused[] = $h['refused'];
$ua = $root( 'POST', 'panw-data/runs', array() );
eq( array( count( array_unique( $refused ) ), $refused[0] ?? null, $root( 'POST', 'panw-data/hardware/runs', array() )[0], count( $ua[1]['queued'] ?? array( 1 ) ),
        $root( 'GET', 'panw-data/threat-vault?q=x' )[0], $root( 'POST', 'panw-sso', array( 'user' => 'a@example.com', 'password' => 'x' ) )[0] ),
    array( 1, ViewerApp::OFFLINE_WHY, 403, 0, 403, 403 ), 'offline mode: PANW data update / update all, Threat Vault and the sign-in refused' );
eq( $root( 'PUT', 'offline', array( 'on' => FALSE ) )[1]['offline']['on'], FALSE, 'offline mode: off again' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    print " - " . $f . "\n";
exit( count( $failed ) ? 1 : 0 );
