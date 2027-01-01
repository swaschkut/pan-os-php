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
 * config-viewer API. JSON only. Routes (api.php/<route>):
 *   POST login, POST logout, GET me, POST password, GET meta, GET playbooks, GET playbooks?all=1 + PUT playbooks (admin)
 *   GET|POST keys, POST keys/generate (API key from user + password), PUT|DELETE keys/<kid> (own API keys), PUT keys/token-access (what API tokens may do with them), GET|POST ldap, PUT|DELETE ldap/<qid> (own LDAP queries), GET|PUT network (admin), PUT offline (admin: offline mode, no internet), GET diagnostics, GET diagnostics/file?note= (admin: encrypted for the support), PUT projects/<pid>/network (owner), PUT projects/<pid>/mcp (owner), POST projects/<pid>/import/runs
 *   GET central, POST central/appid|geoip|dlp[/runs], DELETE central/appid|geoip|dlp (admin); GET|POST|DELETE projects/<pid>/appid, POST projects/<pid>/appid/runs
 *   POST projects/<pid>/configs/<cid>/device-write/runs {kid, mode dry-run|apply, dry_run}, POST projects/<pid>/device-commit/runs {kid}, POST projects/<pid>/device-push/runs {kid, devicegroups}, GET approvals, POST projects/<pid>/runs/<jid>/approval {decision approve|refuse}
 *   GET|POST csp/shares, DELETE csp/shares/<id> (the owner shares a CSP account: user, perms read|sync, parts), GET csp/accounts (own + shared), GET csp/<csp>/<part>?serial=&q=&offset=&limit=&owner=, POST csp/<csp>/sync {full, owner}; GET|POST user-tokens, DELETE user-tokens/<tid> (API tokens without project: csp_perms, csp_ids)
 *   GET panw-data, GET panw-data/<source>?<filter>=…&offset=&limit=, GET panw-data/<source>/export?format=csv|json&<filter>=…, GET panw-data/trace[?download=1] (the user's last live queries), POST panw-data/<source>/calc {input} (the calculator of a source, e.g. the credits estimators), GET panw-data/support (the copy of the support portal of the user), POST panw-data/support/sync {csp, full}, POST panw-data/support/refresh {csp, serial}, PUT panw-data/support/auto {csp, on}, POST / GET panw-data/support/licences (the licence files of a device), POST panw-data/support/download {csp, kind, content, file}, GET panw-data/support/files[/<folder>/<file>], DELETE panw-data/support/files/<folder>/<file>
 *   (every row as a file), GET panw-data/<source>/images/<name>; GET panw-data/export (all sources with data as one zip), POST panw-data/import (file, newer, only), POST panw-data/runs {full} (all sources), POST panw-data/<source>/runs {full}, POST|DELETE panw-data/<source> (admin / user allowed to update)
 *   GET|POST users, PUT|DELETE users/<name> (network, conntest, ssh, hosts), POST users/<name>/password, GET audit   (admin)
 *   GET plugin-pages/<plugin>-<page>?<params> (a global page of a plug-in: its reports), POST plugin-pages/<plugin>-<page>/blocks/<block>/action?<params> {action, kid, values}, GET plugin-pages/<plugin>-<page>/blocks/<block>/export?<params>&format=; a project page: …/projects/<pid>/pages/<plugin>-<page>/blocks/<block>/action | export
 *   GET update (version, newer one?), POST update/check, POST update {"force": bool}     (update: admin or a user allowed to)
 *   POST update/channel {"channel": name}    change to another channel (admin, in the browser only)
 *   PUT projects/<pid> {name} (rename, owner), GET projects/<pid>/members/candidates (the users to add, owner)
 *   POST conntest (connection test), GET|POST requests, DELETE requests/<rid> (own requests: network to hosts, connection test),
 *   GET requests?all=1, PUT requests/<rid> (admin: approve / reject)
 *   GET projects/<pid>/audit                                              (owner)
 *   GET|POST projects, GET|DELETE projects/<pid>
 *   GET|PUT projects/<pid>/members, DELETE projects/<pid>/members/<name>
 *   GET|POST projects/<pid>/tokens, DELETE projects/<pid>/tokens/<tid>                (API tokens for scripts)
 *   GET|POST projects/<pid>/configs, DELETE projects/<pid>/configs/<cid>, GET …/<cid>/download
 *   GET …/<cid>/<resource>[/<name>], POST …/<cid>/<resource>/actions            (REST per type, e.g. addresses, rules)
 *   POST …/<cid>/stats/runs; GET projects/<pid>/runs[/<jid>[/files/<name>|/zip]], DELETE projects/<pid>/runs/<jid>   (jobs)
 *   GET …/<cid>/objects, GET …/<cid>/status, POST …/<cid>/change, POST …/<cid>/undo, POST …/<cid>/save, POST …/<cid>/discard
 *   POST mcp                                       (MCP server, Streamable HTTP, API token only: lib/ViewerMcp.php)
 *   GET ssh, POST ssh/sessions {kid | host, port, user, password; transcript, cols, rows}, GET ssh/sessions/<sid>/output?since=&wait=,
 *   POST ssh/sessions/<sid>/input {data}, POST ssh/sessions/<sid>/resize {cols, rows}, DELETE ssh/sessions/<sid>,
 *   GET|DELETE ssh/transcripts/<sid>, DELETE ssh/hostkeys?host=&port=      (SSH console: a person only, lib/ViewerAppSsh.php)
 * Every route except login needs a session (browser) or "Authorization: Bearer <API token>" (scripts);
 * with a session every route that is not GET needs the header X-CSRF-Token.
 */
// warnings / notices never into the answer (they would break the JSON and name paths of the server) - to the log
ini_set( 'display_errors', '0' );
ini_set( 'log_errors', '1' );
require_once dirname(__FILE__) . '/lib/ViewerApp.php';
require_once dirname(__FILE__) . '/lib/ViewerMcp.php';

header_remove( 'X-Powered-By' );      // the version of PHP
header( 'Content-Type: application/json; charset=utf-8' );
header( 'Cache-Control: no-store' );
header( 'X-Content-Type-Options: nosniff' );
header( 'X-Frame-Options: DENY' );
header( 'Referrer-Policy: no-referrer' );
header( "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'" );

/**
 * Audit log: one line for every login (also a failed one), every request that is not a plain read, and every
 * download (configuration, project file, result file of a run). Filled while the request is handled.
 */
$viewerAudit = array( 'app' => null, 'user' => null, 'token' => null, 'pid' => null, 'method' => $_SERVER['REQUEST_METHOD'] ?? 'GET',
    'route' => (string)( $_SERVER['PATH_INFO'] ?? '' ), 'body' => array(), 'download' => FALSE, 'skip' => FALSE );

/**
 * address of the client for the audit log and the login lock. Behind the reverse proxy (PANOSPHP_VIEWER_TLS_PROXY=1)
 * every request comes from the proxy: then the last entry of X-Forwarded-For, which is the one the proxy itself added
 * (entries before it come from the client and are not trusted).
 */
function viewerClientAddr(): string
{
    $peer = (string)( $_SERVER['REMOTE_ADDR'] ?? '' );
    if( getenv( 'PANOSPHP_VIEWER_TLS_PROXY' ) !== '1' || empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) )
        return $peer;
    $parts = explode( ',', (string)$_SERVER['HTTP_X_FORWARDED_FOR'] );
    $last = trim( (string)end( $parts ) );
    return filter_var( $last, FILTER_VALIDATE_IP ) !== FALSE ? $last : $peer;
}

function viewerAudit( int $code ): void
{
    global $viewerAudit;
    $a = $viewerAudit;
    // skip: the keys of an SSH console (one request per key; start and end of the session are logged)
    if( $a['app'] === null || ( $a['method'] === 'GET' && !$a['download'] ) || !empty( $a['skip'] ) )
        return;
    $a['app']->auditWrite( $a['user'], $a['token'], viewerClientAddr(), $a['pid'], $a['method'], $a['route'], $code, $a['body'] + $_GET );
}

/**
 * a file the viewer made (an export): an attachment, never shown by the browser as a page of the viewer (sandboxed),
 * not cached; the audit log notes the download
 */
function viewerFileOut( array $d ): void
{
    global $viewerAudit;
    $viewerAudit['download'] = TRUE;
    viewerAudit( 200 );
    header( 'Content-Type: ' . $d['type'] );
    header( 'Content-Disposition: attachment; filename="' . $d['name'] . '"' );
    header( 'X-Content-Type-Options: nosniff' );
    header( "Content-Security-Policy: sandbox; default-src 'none'; style-src 'unsafe-inline'" );
    header( 'Cache-Control: no-store' );
    echo $d['body'];
    exit;
}

function viewerOut( $data, int $code = 200 ): void
{
    viewerAudit( $code );
    http_response_code( $code );
    print json_encode( $data, JSON_PARTIAL_OUTPUT_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE );
    exit;
}

function viewerBody(): array
{
    $raw = file_get_contents( 'php://input', FALSE, null, 0, 1048576 );
    if( $raw === '' || $raw === FALSE )
        return array();
    $j = json_decode( $raw, TRUE );
    if( !is_array( $j ) )
        throw new ViewerException( 'JSON body expected', 400 );
    $GLOBALS['viewerAudit']['body'] = $j;
    return $j;
}

/**
 * POST api.php/mcp: the MCP server of the viewer (lib/ViewerMcp.php). Only with an API token (no session: a browser
 * never calls it). One JSON-RPC message per request, the answer as application/json; a notification: 202 without body.
 * GET (a stream of the server, removed in 2026-07-28) and DELETE (end of a session): 405. Modern (2026-07-28) and legacy
 * clients: McpServer::handleHttp (headers against the body, HTTP status of the modern errors).
 */
function viewerMcp( ViewerApp $app, array $user, bool $byToken, string $method ): void
{
    global $viewerAudit;
    if( !$byToken )
        throw new ViewerException( 'MCP needs an API token (Authorization: Bearer)', 401 );
    // DNS rebinding: a request of a web page of another site (it sends its Origin) is refused
    $origin = (string)( $_SERVER['HTTP_ORIGIN'] ?? '' );
    if( $origin !== '' && strcasecmp( (string)parse_url( $origin, PHP_URL_HOST ) . ( parse_url( $origin, PHP_URL_PORT ) ? ':' . parse_url( $origin, PHP_URL_PORT ) : '' ),
            (string)( $_SERVER['HTTP_HOST'] ?? '' ) ) !== 0 )
        throw new ViewerException( 'Origin not allowed', 403 );
    if( $method !== 'POST' )
    {
        header( 'Allow: POST' );
        throw new ViewerException( 'method not allowed', 405 );
    }
    $raw = (string)file_get_contents( 'php://input', FALSE, null, 0, 1048576 );
    $msg = json_decode( $raw, TRUE );
    // audit: "<JSON-RPC method> <tool>" as action, the project and the known fields of the arguments (type, location,
    // filter, name, …: the allow list of the audit log)
    $args = is_array( $msg['params']['arguments'] ?? null ) ? $msg['params']['arguments'] : array();
    $viewerAudit['body'] = is_array( $msg ) ? array( 'action' => trim( ( is_string( $msg['method'] ?? null ) ? $msg['method'] : '' ) . ' '
        . ( is_string( $msg['params']['name'] ?? null ) ? $msg['params']['name'] : '' ) ) ) + array_diff_key( $args, array( 'action' => 1 ) ) : array();
    $viewerAudit['pid'] = is_string( $args['project'] ?? null ) ? $args['project'] : null;
    // MCP-Protocol-Version, Mcp-Method, Mcp-Name against the body; legacy (initialize) and modern (2026-07-28, _meta per
    // request) clients on the same endpoint (McpServer::handleHttp)
    list( $code, $answer ) = ViewerMcp::server( $app, $user )->handleHttp( $raw, function( string $name ) {
        $v = $_SERVER['HTTP_' . strtoupper( str_replace( '-', '_', $name ) )] ?? null;
        return is_string( $v ) ? $v : null;
    } );
    viewerAudit( $code );
    http_response_code( $code );
    if( $answer !== null )
        print $answer;
    exit;
}

try
{
    $app = new ViewerApp();
    $viewerAudit['app'] = $app;
    // HTTPS directly, or TLS ends at a reverse proxy in front (then the proxy must be the only way in)
    $secure = ( !empty( $_SERVER['HTTPS'] ) && $_SERVER['HTTPS'] !== 'off' ) || getenv( 'PANOSPHP_VIEWER_TLS_PROXY' ) === '1';
    // without HTTPS the session cookie would travel in clear text: only from this machine itself, or when
    // explicitly switched on (lab). The decision uses the client address, not the Host header.
    if( !$secure && getenv( 'PANOSPHP_VIEWER_ALLOW_HTTP' ) !== '1'
        && !in_array( (string)( $_SERVER['REMOTE_ADDR'] ?? '' ), array( '127.0.0.1', '::1' ), TRUE ) )
        throw new ViewerException( 'HTTPS required (PANOSPHP_VIEWER_ALLOW_HTTP=1 allows HTTP in a lab)', 403 );

    session_name( 'PANOSPHPVIEWER' );
    session_set_cookie_params( array( 'lifetime' => 0, 'path' => '/', 'secure' => $secure, 'httponly' => TRUE, 'samesite' => 'Strict' ) );
    ini_set( 'session.use_strict_mode', '1' );
    ini_set( 'session.use_only_cookies', '1' );
    session_start();

    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    $route = array_values( array_filter( explode( '/', (string)( $_SERVER['PATH_INFO'] ?? '' ) ), 'strlen' ) );
    $r0 = $route[0] ?? '';

    // ---- without a session: help pages, the first administrator of a new installation, login
    if( $r0 === 'docs' && $method === 'GET' && count( $route ) <= 2 )
        viewerOut( count( $route ) === 1 ? array( 'docs' => ViewerApp::docsList() ) : ViewerApp::docsGet( $route[1] ) );
    // a file of the help pages to download (fixed list, e.g. the Postman collection of this API)
    if( $r0 === 'docs-files' && $method === 'GET' && count( $route ) === 2 )
    {
        $host = (string)( $_SERVER['HTTP_HOST'] ?? '' );
        $script = (string)( $_SERVER['SCRIPT_NAME'] ?? '' );
        $base = preg_match( '/^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?$/', $host ) && preg_match( '#^(/[A-Za-z0-9._-]+)*/api\.php$#', $script )
            ? ( $secure ? 'https://' : 'http://' ) . $host . $script : null;
        $f = ViewerApp::docsFile( $route[1], $base );
        header( 'Content-Type: ' . $f['type'] );
        header( 'Content-Disposition: attachment; filename="' . $f['name'] . '"' );
        header( 'Cache-Control: no-store' );
        header( 'X-Content-Type-Options: nosniff' );
        echo $f['content'];
        exit;
    }
    if( $r0 === 'setup' && count( $route ) === 1 )
    {
        if( $method === 'GET' )
            viewerOut( array( 'first_admin' => $app->firstAdminNeeded() ) );
        if( $method === 'POST' )
        {
            $b = viewerBody();
            $viewerAudit['user'] = is_string( $b['user'] ?? null ) ? $b['user'] : null;
            $viewerAudit['body'] = array();
            $u = $app->firstAdminCreate( $b['code'] ?? null, $b['user'] ?? null, $b['password'] ?? null, viewerClientAddr() );
            session_regenerate_id( TRUE );
            $_SESSION = array( 'uid' => (int)$u['id'], 'csrf' => bin2hex( random_bytes( 32 ) ), 'since' => time(), 'seen' => time() );
            viewerOut( array( 'user' => $u['name'], 'admin' => TRUE, 'csrf' => $_SESSION['csrf'] ), 201 );
        }
    }
    if( $r0 === 'login' && $method === 'POST' )
    {
        $b = viewerBody();
        $viewerAudit['user'] = is_string( $b['user'] ?? null ) ? $b['user'] : null;
        $viewerAudit['body'] = array();
        $u = $app->login( $b['user'] ?? null, $b['password'] ?? null, viewerClientAddr() );
        session_regenerate_id( TRUE );
        $_SESSION = array( 'uid' => (int)$u['id'], 'csrf' => bin2hex( random_bytes( 32 ) ), 'since' => time(), 'seen' => time() );
        // administrators: what was done or tried on the command line since they last logged in
        viewerOut( array( 'user' => $u['name'], 'admin' => (bool)$u['is_admin'], 'csrf' => $_SESSION['csrf'], 'notices' => $app->cliNotices( $u ) ) );
    }

    // ---- everything else: logged in user, taken from the DB on every request
    // scripts: "Authorization: Bearer <API token>" instead of the session cookie. A token is never sent by a browser
    // on its own, so no CSRF token is needed; it is limited to its project and never has admin rights.
    $auth = (string)( $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '' );
    $byToken = stripos( $auth, 'Bearer ' ) === 0;
    if( $byToken )
    {
        $user = $app->userByToken( trim( substr( $auth, 7 ) ) );
        if( $user === null )
            throw new ViewerException( 'API token unknown or expired', 401 );
        $user['is_admin'] = 0;
        $csrf = null;
        $viewerAudit['token'] = $user['token']['tid'];
        if( in_array( $r0, array( 'logout', 'password', 'users', 'license', 'keys', 'network', 'offline', 'diagnostics', 'ldap', 'conntest', 'requests', 'user-tokens', 'approvals', 'ssh' ), TRUE ) )
            throw new ViewerException( 'not found', 404 );
        // a token of the user without a project: the CSP data, the public PANW data, MCP and the help - nothing else
        if( ( $user['token']['kind'] ?? '' ) === 'user' && !in_array( $r0, array( 'mcp', 'csp', 'panw-data', 'docs', 'docs-files' ), TRUE ) )
            throw new ViewerException( 'not found', 404 );
    }
    else
    {
    $idle = max( 5, (int)( getenv( 'PANOSPHP_VIEWER_SESSION_IDLE_MIN' ) ?: 120 ) ) * 60;
    $user = isset( $_SESSION['uid'], $_SESSION['csrf'], $_SESSION['seen'] ) && time() - $_SESSION['seen'] <= $idle ? $app->userById( (int)$_SESSION['uid'] ) : null;
    if( $user === null )
    {
        $_SESSION = array();
        throw new ViewerException( 'login required', 401 );
    }
    $_SESSION['seen'] = time();
    if( $method !== 'GET' && !hash_equals( (string)$_SESSION['csrf'], (string)( $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '' ) ) )
        throw new ViewerException( 'CSRF token missing or wrong', 403 );
    $csrf = $_SESSION['csrf'];
    }
    // the session file is not needed any more: do not block parallel requests of the same user
    if( !( $r0 === 'logout' || $r0 === 'password' ) )
        session_write_close();

    $viewerAudit['user'] = $user['name'];
    $admin = (bool)$user['is_admin'];
    $key = $method . ' ' . $r0;

    // MCP (Model Context Protocol, Streamable HTTP): one JSON-RPC message per POST, API token only (todo/mcp-server.md)
    if( $r0 === 'mcp' && count( $route ) === 1 )
        viewerMcp( $app, $user, $byToken, $method );

    if( $key === 'POST logout' )
    {
        $_SESSION = array();
        session_destroy();
        setcookie( session_name(), '', array( 'expires' => 1, 'path' => '/', 'secure' => $secure, 'httponly' => TRUE, 'samesite' => 'Strict' ) );
        viewerOut( array( 'ok' => TRUE ) );
    }
    if( $key === 'GET me' )
        viewerOut( array( 'user' => $user['name'], 'admin' => $admin, 'csrf' => $csrf ) );
    if( $key === 'POST password' )
    {
        $b = viewerBody();
        if( !is_string( $b['old'] ?? null ) || !password_verify( $b['old'], $user['pass'] ) )
            throw new ViewerException( 'current password wrong', 403 );
        $app->userSetPassword( (int)$user['id'], $b['new'] ?? null );
        session_regenerate_id( TRUE );
        viewerOut( array( 'ok' => TRUE ) );
    }
    // predefined playbooks (shipped with pan-os-php): everybody gets the offered ones; an administrator all of them
    // (?all=1: on / usable / why not) and turns them on
    if( $r0 === 'playbooks' && count( $route ) === 1 )
    {
        if( $method === 'GET' )
        {
            if( !empty( $_GET['all'] ) && !$admin )
                throw new ViewerException( 'not found', 404 );
            viewerOut( array( 'playbooks' => $app->playbooksPredefined( !empty( $_GET['all'] ) ) ) );
        }
        if( $method === 'PUT' )
        {
            if( !$admin )
                throw new ViewerException( 'not found', 404 );
            viewerOut( array( 'playbooks' => $app->playbooksSet( viewerBody()['enabled'] ?? null ) ) );
        }
    }
    // the rule sets of type=config-validation shipped with pan-os-php (the template of a new rule set in the editor)
    if( $key === 'GET validation-default' && count( $route ) === 1 )
    {
        viewerAudit( 200 );
        header( 'Content-Type: application/json' );
        readfile( $app->validationDefaultFile( isset( $_GET['area'] ) && $_GET['area'] === 'network' ? 'network' : 'device' ) );
        exit;
    }
    // the BP JSON shipped with pan-os-php (the template of a new BP JSON in the editor)
    if( $key === 'GET bp-default' && count( $route ) === 1 )
    {
        viewerAudit( 200 );
        header( 'Content-Type: application/json' );
        readfile( $app->repoDir . '/utils/api/v1/bp/scm_bp_sp_panw.json' );
        exit;
    }
    if( $key === 'GET meta' )
        viewerOut( $app->meta() + array( 'plugins' => $app->pluginMeta( $admin ) ) );

    // version and update: everybody sees the version and whether there is a newer one and may check now (a user who is
    // no administrator: at most every 5 minutes); an administrator - or a user an administrator allows it - starts the
    // update (the job runner does it: lib/ViewerAppUpdate.php)
    if( $r0 === 'update' )
    {
        $mayUpdate = $app->updateAllowed( $user );
        if( $method === 'GET' && count( $route ) === 1 )
            viewerOut( $app->updateInfo( $mayUpdate ) + array( 'offline_set' => (bool)$admin && !$byToken ) + ( $admin ? array( 'channel' => $app->channelInfo() ) : array() ) );
        if( $method === 'POST' && count( $route ) === 2 && $route[1] === 'check' )
        {
            $app->updateCheck( TRUE, $admin ? 0 : ViewerApp::$updateCheckUser );
            viewerOut( $app->updateInfo( $mayUpdate ) + array( 'offline_set' => (bool)$admin && !$byToken ) + ( $admin ? array( 'channel' => $app->channelInfo() ) : array() ) );
        }
        if( !$mayUpdate )
            throw new ViewerException( 'not found', 404 );
        if( $method === 'POST' && count( $route ) === 2 && $route[1] === 'maintenance' )
        {
            $b = viewerBody();
            $viewerAudit['body'] = array( 'maintenance' => !empty( $b['on'] ) ? 'on' : 'off', 'reason' => is_string( $b['reason'] ?? null ) ? substr( $b['reason'], 0, 200 ) : '' );
            viewerOut( $app->maintenanceRequest( $user, !empty( $b['on'] ), is_string( $b['reason'] ?? null ) ? $b['reason'] : '' ) );
        }
        // the change of the channel: an administrator in the browser only (not with an API token)
        if( $method === 'POST' && count( $route ) === 2 && $route[1] === 'channel' )
        {
            if( !$admin || $byToken )
                throw new ViewerException( 'only an administrator changes the channel, in the browser (not with an API token)', 403 );
            $b = viewerBody();
            $name = is_string( $b['channel'] ?? null ) ? substr( $b['channel'], 0, 31 ) : '';
            $viewerAudit['body'] = array( 'target' => $name );
            viewerOut( $app->channelRequest( $user, $name ) + array( 'offline_set' => TRUE, 'channel' => $app->channelInfo() ), 202 );
        }
        if( $method === 'POST' && count( $route ) === 1 )
        {
            $b = viewerBody();
            $viewerAudit['body'] = array( 'force' => !empty( $b['force'] ) );
            viewerOut( $app->updateRequest( $user, !empty( $b['force'] ) ), 202 );
        }
    }

    if( $r0 === 'audit' && $method === 'GET' && count( $route ) == 1 )
        viewerOut( array( 'audit' => $app->auditList( $user, null, $_GET ) ) );

    // licence (admins): GET state, PUT install {"license": "<text>"}, DELETE remove
    if( $r0 === 'license' && count( $route ) == 1 )
    {
        if( !$admin )
            throw new ViewerException( 'not found', 404 );
        if( $method === 'GET' )
            viewerOut( $app->licenceInfo() );
        if( $method === 'PUT' )
            viewerOut( $app->licenceSet( viewerBody()['license'] ?? null ) );
        if( $method === 'DELETE' )
        {
            $app->licenceDelete();
            viewerOut( array( 'ok' => TRUE ) );
        }
    }

    if( $r0 === 'users' )
    {
        if( !$admin )
            throw new ViewerException( 'not found', 404 );
        if( $method === 'GET' && count( $route ) == 1 )
            viewerOut( array( 'users' => $app->userList() ) );
        if( $method === 'POST' && count( $route ) == 1 )
        {
            $b = viewerBody();
            viewerOut( $app->userCreate( $b['user'] ?? null, $b['password'] ?? null, !empty( $b['admin'] ) ), 201 );
        }
        // what the user may beyond projects: network, connection test, own hosts
        if( $method === 'PUT' && count( $route ) == 2 )
            viewerOut( $app->userPermissions( $route[1], viewerBody(), $user ) );
        // a new password for a user (made by the viewer, shown once to the administrator)
        if( $method === 'POST' && count( $route ) == 3 && $route[2] === 'password' )
            viewerOut( array( 'user' => $route[1], 'password' => $app->userNewPassword( $route[1] ) ) );
        if( $method === 'DELETE' && count( $route ) == 2 )
        {
            if( strcasecmp( $route[1], $user['name'] ) === 0 )
                throw new ViewerException( 'you can not delete yourself', 400 );
            $app->userDelete( $route[1] );
            viewerOut( array( 'ok' => TRUE ) );
        }
    }

    // the connection test (who may: administrator, Account, Network): one call to a device with its trace
    if( $r0 === 'conntest' && count( $route ) === 1 && $method === 'POST' )
        viewerOut( $app->connTest( $user, viewerBody() ) );
    // requests to the administrators: network to hosts, the connection test
    if( $r0 === 'requests' )
    {
        $n = count( $route );
        if( $method === 'GET' && $n === 1 )
        {
            $all = $admin && ( $_GET['all'] ?? '' ) === '1';
            viewerOut( array( 'requests' => $app->requestList( $user, $all ) ) );
        }
        if( $method === 'POST' && $n === 1 )
            viewerOut( $app->requestCreate( $user, viewerBody() ), 201 );
        if( $method === 'DELETE' && $n === 2 )
        {
            $app->requestWithdraw( $user, $route[1] );
            viewerOut( array( 'ok' => TRUE ) );
        }
        if( $method === 'PUT' && $n === 2 )
        {
            if( !$admin )
                throw new ViewerException( 'not found', 404 );
            viewerOut( $app->requestDecide( $user, $route[1], viewerBody() ) );
        }
    }
    // diagnostics of the installation (administrator): made here, not as a run - it works while the queue is stuck
    if( $r0 === 'diagnostics' && $method === 'GET' )
    {
        if( !$admin )
            throw new ViewerException( 'not found', 404 );
        if( count( $route ) === 1 )
            viewerOut( $app->diagnostics() );
        if( count( $route ) === 2 && $route[1] === 'file' )
        {
            $d = $app->diagnosticsFile( is_string( $_GET['note'] ?? null ) ? $_GET['note'] : '' );
            $viewerAudit['download'] = TRUE;
            viewerAudit( 200 );
            header( 'Content-Type: application/octet-stream' );
            header( 'Content-Disposition: attachment; filename="' . $d['name'] . '"' );
            header( 'X-Content-Type-Options: nosniff' );
            header( 'Content-Length: ' . strlen( $d['data'] ) );
            print $d['data'];
            exit;
        }
    }
    // offline mode (administrator): nothing to the internet - update check, PANW data, Threat Vault, SCM / TSG, MaxMind
    if( $r0 === 'offline' && count( $route ) === 1 && $method === 'PUT' )
    {
        if( !$admin )
            throw new ViewerException( 'not found', 404 );
        $b = viewerBody();
        $viewerAudit['body'] = array( 'offline' => !empty( $b['on'] ) && $b['on'] !== 'false' ? 'on' : 'off' );
        $app->offlineSet( $user, $b['on'] ?? FALSE );
        viewerOut( $app->updateInfo( $app->updateAllowed( $user ) ) + array( 'offline_set' => TRUE, 'channel' => $app->channelInfo() ) );
    }
    // network for runs (administrator): on / off, allow list, deny list
    if( $r0 === 'network' && count( $route ) === 1 )
    {
        if( !$admin )
            throw new ViewerException( 'not found', 404 );
        if( $method === 'GET' )
            viewerOut( $app->networkGet() );
        if( $method === 'PUT' )
            viewerOut( $app->networkSet( viewerBody() ) );
    }
    // App-ID database and MaxMind data of the installation (administrator): state, download runs, upload (air gap), reset
    if( $r0 === 'central' )
    {
        $n = count( $route );
        $what = $route[1] ?? '';
        if( $method === 'GET' && $n === 1 )
            viewerOut( $app->centralInfo( $user ) );
        // the reference of the predefined Enterprise DLP entries of the installation: from a tenant (a run with the own SCM
        // key), an uploaded file, back to the one of the image
        if( $what === 'dlp' )
        {
            if( $n === 3 && $route[2] === 'runs' && $method === 'POST' )
            {
                $app->systemProject( $user );
                viewerOut( $app->jobCreate( $user, ViewerApp::SYSTEM_PID, null, 'dlpref', viewerBody() ), 202 );
            }
            if( $n === 2 && $method === 'POST' )
                viewerOut( $app->dlprefUpload( $user, $_FILES['file'] ?? null ) );
            if( $n === 2 && $method === 'DELETE' )
            {
                $app->dlprefReset( $user );
                viewerOut( array( 'ok' => TRUE ) );
            }
        }
        if( in_array( $what, array( 'appid', 'geoip' ), TRUE ) )
        {
            if( $n === 3 && $route[2] === 'runs' && $method === 'POST' )
            {
                $app->systemProject( $user );
                viewerOut( $app->jobCreate( $user, ViewerApp::SYSTEM_PID, null, $what, viewerBody() ), 202 );
            }
            if( $n === 2 && $method === 'POST' )
                viewerOut( $what === 'appid' ? $app->appidUpload( $user, null, $_FILES['file'] ?? null ) : $app->geoipUpload( $user, $_FILES['file'] ?? null ), $what === 'appid' ? 200 : 202 );
            if( $n === 2 && $method === 'DELETE' )
            {
                if( $what === 'appid' )
                    $app->appidReset( $user, null );
                else
                    $app->geoipReset( $user );
                viewerOut( array( 'ok' => TRUE ) );
            }
        }
        throw new ViewerException( 'not found', 404 );
    }
    // tab "PANW data": public data of Palo Alto Networks (release notes, …) - read: every user; update (a run of the
    // project of the installation), upload (zip of type=panw-data pack), back to the image: administrators
    // the sign-in of the user at Palo Alto Networks (Threat Vault website, later the support portal): user name +
    // password (kept encrypted, never shown), the second factor entered here; GET state, POST start, POST select / code,
    // DELETE (session; ?all=1 also user name and password)
    if( $r0 === 'panw-sso' )
    {
        $n = count( $route );
        if( $method === 'GET' && $n === 1 )
            viewerOut( $app->panwSsoInfo( $user ) );
        if( $method === 'POST' && $n === 1 )
        {
            $b = viewerBody();
            $viewerAudit['body'] = array( 'user' => is_string( $b['user'] ?? null ) ? substr( $b['user'], 0, 254 ) : '' );
            viewerOut( $app->panwSsoStart( $user, $b ) );
        }
        if( $method === 'POST' && $n === 2 && in_array( $route[1], array( 'select', 'code' ), TRUE ) )
        {
            // never the code in the audit log
            $viewerAudit['body'] = array();
            viewerOut( $app->panwSsoNext( $user, $route[1], viewerBody() ) );
        }
        if( $method === 'DELETE' && $n === 1 )
        {
            $app->panwSsoForget( $user, ( $_GET['all'] ?? '' ) === '1' );
            viewerOut( array( 'ok' => TRUE ) );
        }
    }

    // CSP data shared per CSP account id (step 4b of todo/mcp-server.md): the shares of the owner, the accounts I reach
    // (own and shared), the rows of a part, a sync with the sign-in of the owner
    if( $r0 === 'csp' )
    {
        $n = count( $route );
        if( $method === 'GET' && $n === 2 && $route[1] === 'shares' )
            viewerOut( $app->cspShareList( $user ) );
        if( $method === 'POST' && $n === 2 && $route[1] === 'shares' )
            viewerOut( $app->cspShareSet( $user, viewerBody() ), 201 );
        if( $method === 'DELETE' && $n === 3 && $route[1] === 'shares' )
        {
            $app->cspShareDelete( $user, $route[2] );
            viewerOut( array( 'ok' => TRUE ) );
        }
        if( $method === 'GET' && $n === 2 && $route[1] === 'accounts' )
            viewerOut( array( 'accounts' => $app->cspAccounts( $user ) ) );
        if( $method === 'GET' && $n === 3 && ctype_digit( $route[1] ) )
            viewerOut( $app->cspQuery( $user, $route[1], $route[2], $_GET ) );
        if( $method === 'POST' && $n === 3 && ctype_digit( $route[1] ) && $route[2] === 'sync' )
            viewerOut( $app->cspSync( $user, $route[1], viewerBody() ), 202 );
    }
    // the runs waiting for my approval (commit / push of an API token to a device, step 4a) - session only
    if( $r0 === 'approvals' && $method === 'GET' && count( $route ) === 1 )
        viewerOut( $app->deviceApprovals( $user ) );
    // API tokens of the user without a project (CSP data, public PANW data) - session only
    if( $r0 === 'user-tokens' )
    {
        if( $method === 'GET' && count( $route ) === 1 )
            viewerOut( $app->userTokenList( $user ) );
        if( $method === 'POST' && count( $route ) === 1 )
            viewerOut( $app->userTokenCreate( $user, viewerBody() ), 201 );
        if( $method === 'DELETE' && count( $route ) === 2 )
        {
            $app->userTokenDelete( $user, $route[1] );
            viewerOut( array( 'ok' => TRUE ) );
        }
    }

    // global pages of plug-ins (interface 2, scope global - report blocks): plugin-pages/<plugin>-<page>?<params>  GET;
    // …/blocks/<block>/action  POST;  …/blocks/<block>/export?format=  GET
    if( $r0 === 'plugin-pages' )
    {
        $n = count( $route );
        if( $n === 2 && $method === 'GET' )
            viewerOut( $app->pluginGlobalPageGet( $user, $route[1], $_GET ) );
        if( $n === 5 && $route[2] === 'blocks' && $route[4] === 'action' && $method === 'POST' )
            viewerOut( $app->pluginReportAction( $user, null, $route[1], $route[3], viewerBody(), $_GET ) );
        if( $n === 5 && $route[2] === 'blocks' && $route[4] === 'export' && $method === 'GET' )
            viewerFileOut( $app->pluginReportExport( $user, null, $route[1], $route[3], $_GET ) );
        throw new ViewerException( 'not found', 404 );
    }
    if( $r0 === 'panw-data' )
    {
        $n = count( $route );
        if( $method === 'GET' && $n === 1 )
            viewerOut( $app->panwList( $user ) );
        // export of every source with a local copy (every user), import of such an export (administrator / user allowed to update)
        // the support portal - the copy of the user: state, a sync (run), automatic sync on / off, one asset again
        if( $n === 2 && $route[1] === 'support' && $method === 'GET' )
            viewerOut( $app->panwSupportStatus( $user ) );
        if( $n === 3 && $route[1] === 'support' && $method === 'POST' && $route[2] === 'sync' )
            viewerOut( $app->panwSupportSync( $user, viewerBody() ), 202 );
        if( $n === 3 && $route[1] === 'support' && $method === 'POST' && $route[2] === 'refresh' )
            viewerOut( $app->panwSupportRefresh( $user, viewerBody() ) );
        // the licence files of a device: fetched now (POST), as a zip from the copy (GET)
        if( $n === 3 && $route[1] === 'support' && $method === 'POST' && $route[2] === 'licences' )
            viewerOut( $app->panwSupportLicences( $user, viewerBody() ) );
        if( $n === 3 && $route[1] === 'support' && $method === 'GET' && $route[2] === 'licences' )
        {
            $d = $app->panwSupportLicenceZip( $user, $_GET );
            $viewerAudit['download'] = TRUE;
            viewerAudit( 200 );
            header( 'Content-Type: application/zip' );
            header( 'Content-Disposition: attachment; filename="' . $d['name'] . '"' );
            header( 'X-Content-Type-Options: nosniff' );
            header( 'Cache-Control: no-store' );
            echo $d['body'];
            exit;
        }
        // the files of the Updates page: a download into the installation (a run), the list, a file, removing it
        if( $n === 3 && $route[1] === 'support' && $method === 'POST' && $route[2] === 'download' )
            viewerOut( $app->panwSupportDownload( $user, viewerBody() ), 202 );
        if( $n === 3 && $route[1] === 'support' && $method === 'GET' && $route[2] === 'files' )
            viewerOut( $app->panwSupportFiles( $user ) );
        if( $n === 5 && $route[1] === 'support' && $route[2] === 'files' && $method === 'DELETE' )
            viewerOut( $app->panwSupportFile( $user, $route[3], $route[4], TRUE ) );
        if( $n === 5 && $route[1] === 'support' && $route[2] === 'files' && $method === 'GET' )
        {
            $d = $app->panwSupportFile( $user, $route[3], $route[4] );
            $viewerAudit['download'] = TRUE;
            viewerAudit( 200 );
            header( 'Content-Type: application/octet-stream' );
            header( 'Content-Disposition: attachment; filename="' . $d['name'] . '"' );
            header( 'X-Content-Type-Options: nosniff' );
            header( 'Content-Length: ' . filesize( $d['path'] ) );
            if( $d['sha256'] !== '' )
                header( 'X-Checksum-SHA256: ' . $d['sha256'] );
            while( ob_get_level() > 0 )
                ob_end_clean();
            readfile( $d['path'] );
            exit;
        }
        if( $n === 3 && $route[1] === 'support' && $method === 'PUT' && $route[2] === 'auto' )
            viewerOut( $app->panwSupportAuto( $user, viewerBody() ) );
        // troubleshooting of the user's last live queries (the requests, no secrets); download=1: as a file
        if( $method === 'GET' && $n === 2 && $route[1] === 'trace' )
        {
            $t = $app->panwTrace( $user );
            if( ( $_GET['download'] ?? '' ) === '1' )
            {
                header( 'Content-Type: application/json' );
                header( 'Content-Disposition: attachment; filename="panw-live-trace-' . gmdate( 'Y-m-d-His' ) . 'Z.json"' );
                header( 'X-Content-Type-Options: nosniff' );
                echo json_encode( $t, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
                exit;
            }
            viewerOut( $t );
        }
        // the rows of one source as a file (CSV / JSON) - the same filters as the table; a live source with the user's own sign-in
        if( $method === 'GET' && $n === 3 && $route[2] === 'export' )
        {
            $d = $app->panwTableExport( $user, $route[1], $_GET );
            $viewerAudit['download'] = TRUE;
            viewerAudit( 200 );
            header( 'Content-Type: ' . $d['type'] );
            header( 'Content-Disposition: attachment; filename="' . $d['name'] . '"' );
            header( 'X-Content-Type-Options: nosniff' );
            header( 'Cache-Control: no-store' );
            echo $d['body'];
            exit;
        }
        if( $method === 'GET' && $n === 2 && $route[1] === 'export' )
        {
            $d = $app->panwExport( $user );
            $viewerAudit['download'] = TRUE;
            viewerAudit( 200 );
            header( 'Content-Type: application/zip' );
            header( 'Content-Disposition: attachment; filename="' . $d['name'] . '"' );
            header( 'X-Content-Type-Options: nosniff' );
            header( 'Content-Length: ' . filesize( $d['path'] ) );
            readfile( $d['path'] );
            @unlink( $d['path'] );
            exit;
        }
        if( $method === 'GET' && $n === 2 )
            viewerOut( $app->panwTable( $user, $route[1], $_GET ) );
        if( $method === 'GET' && $n === 4 && $route[2] === 'images' )
        {
            // a picture of the data (front panel of a firewall): its type by its bytes, nothing else of the page can run in it
            list( $path, $mime ) = $app->panwImage( $user, $route[1], $route[3] );
            viewerAudit( 200 );
            header( 'Content-Type: ' . $mime );
            header( 'X-Content-Type-Options: nosniff' );
            header( "Content-Security-Policy: default-src 'none'; sandbox" );
            // kept by the browser, but asked again every time: a picture an update changed (e.g. its background) is shown at once
            $etag = '"' . md5_file( $path ) . '"';
            header( 'Cache-Control: private, no-cache' );
            header( 'ETag: ' . $etag );
            if( trim( (string)( $_SERVER['HTTP_IF_NONE_MATCH'] ?? '' ) ) === $etag )
            {
                http_response_code( 304 );
                exit;
            }
            header( 'Content-Length: ' . filesize( $path ) );
            readfile( $path );
            exit;
        }
        if( $method === 'POST' && $n === 2 && $route[1] === 'import' )
        {
            $viewerAudit['body'] = array( 'newer' => !empty( $_POST['newer'] ) && $_POST['newer'] !== 'false', 'only' => is_string( $_POST['only'] ?? null ) ? substr( $_POST['only'], 0, 300 ) : '' );
            viewerOut( $app->panwImport( $user, $_FILES['file'] ?? null, $_POST ) );
        }
        // "Update all": an update of every source with a local copy (administrator / user allowed to update)
        if( $method === 'POST' && $n === 2 && $route[1] === 'runs' )
        {
            $b = viewerBody();
            $viewerAudit['body'] = array( 'full' => !empty( $b['full'] ) );
            viewerOut( $app->panwUpdateAll( $user, $b ), 202 );
        }
        // the calculator of a source (credits estimators): the same calculation as the command line (calc) - every user
        if( $method === 'POST' && $n === 3 && $route[2] === 'calc' )
            viewerOut( $app->panwCalc( $user, $route[1], viewerBody() ) );
        if( $method === 'POST' && $n === 3 && $route[2] === 'runs' )
        {
            // an administrator or a user allowed to update (Account, Users: Update): a run of the installation
            $runUser = $app->panwRunUser( $user );
            $app->systemProject( $runUser );
            viewerOut( $app->jobCreate( $runUser, ViewerApp::SYSTEM_PID, null, 'panw-data', array( 'source' => $route[1] ) + viewerBody() ), 202 );
        }
        if( $method === 'POST' && $n === 2 )
            viewerOut( $app->panwUpload( $user, $route[1], $_FILES['file'] ?? null ) );
        if( $method === 'DELETE' && $n === 2 )
        {
            $app->panwReset( $user, $route[1] );
            viewerOut( array( 'ok' => TRUE ) );
        }
        throw new ViewerException( 'not found', 404 );
    }
    // the API keys of the user (personal; the secret is never sent back)
    if( $r0 === 'keys' )
    {
        if( $method === 'GET' && count( $route ) === 1 )
            viewerOut( array( 'keys' => $app->keyList( $user ), 'kinds' => ViewerApp::KEY_KINDS, 'named' => ViewerApp::KEY_NAMED, 'network' => $app->networkGet()['enabled'],
                'token_access' => $app->keyTokenAccess( $user ) ) + $app->accessInfo( $user ) );
        // what API tokens may do with the keys of the user in general: PUT {perms: ["read"]} (a key can have its own: PUT keys/<kid> {token_perms})
        if( $method === 'PUT' && count( $route ) === 2 && $route[1] === 'token-access' )
            viewerOut( $app->keyTokenAccessSet( $user, viewerBody()['perms'] ?? array() ) );
        // an existing .panconfkeystore: the file (multipart field "keystore") or its text (JSON "keystore")
        if( $method === 'POST' && count( $route ) === 2 && $route[1] === 'import' )
        {
            $f = $_FILES['keystore'] ?? null;
            $text = is_array( $f ) && ( $f['error'] ?? 1 ) === UPLOAD_ERR_OK && is_uploaded_file( $f['tmp_name'] ) ? (string)file_get_contents( $f['tmp_name'] ) : ( viewerBody()['keystore'] ?? null );
            viewerOut( $app->keyImport( $user, $text ) );
        }
        if( $method === 'POST' && count( $route ) === 1 )
            viewerOut( $app->keyAdd( $user, viewerBody() ), 201 );
        // the API key of a firewall / Panorama from user name + password (XML API keygen; the password is not kept)
        if( $method === 'POST' && count( $route ) === 2 && $route[1] === 'generate' )
            viewerOut( $app->keyGenerate( $user, viewerBody() ), 201 );
        // change: the label (port), optionally a new secret
        if( $method === 'PUT' && count( $route ) === 2 )
            viewerOut( $app->keyUpdate( $user, $route[1], viewerBody() ) );
        if( $method === 'DELETE' && count( $route ) === 2 )
        {
            $app->keyDelete( $user, $route[1] );
            viewerOut( array( 'ok' => TRUE ) );
        }
    }

    // the SSH console (tab SSH, lib/ViewerAppSsh.php): a person only - never an API token (refused above)
    if( $r0 === 'ssh' )
    {
        $n = count( $route );
        if( $method === 'GET' && $n === 1 )
            viewerOut( $app->sshInfo( $user ) );
        if( $method === 'POST' && $n === 2 && $route[1] === 'sessions' )
        {
            $b = viewerBody();
            // the audit line: target, port, user name, saved login, transcript - never the password
            $viewerAudit['body'] = array( 'target' => is_string( $b['host'] ?? null ) ? substr( $b['host'], 0, 200 ) : '', 'port' => is_scalar( $b['port'] ?? null ) ? (string)$b['port'] : '',
                'user' => is_string( $b['user'] ?? null ) ? substr( $b['user'], 0, 64 ) : '', 'kid' => is_string( $b['kid'] ?? null ) ? $b['kid'] : '', 'transcript' => !empty( $b['transcript'] ) );
            viewerOut( $app->sshOpen( $user, $b ), 201 );
        }
        if( $n === 4 && $route[1] === 'sessions' )
        {
            if( $method === 'GET' && $route[3] === 'output' )
                viewerOut( $app->sshRead( $user, $route[2], $_GET['since'] ?? 0, $_GET['wait'] ?? 0 ) );
            if( $method === 'POST' && $route[3] === 'input' )
            {
                $viewerAudit['skip'] = TRUE;
                viewerOut( $app->sshWrite( $user, $route[2], viewerBody()['data'] ?? null ) );
            }
            if( $method === 'POST' && $route[3] === 'resize' )
            {
                $viewerAudit['skip'] = TRUE;
                $b = viewerBody();
                viewerOut( $app->sshResize( $user, $route[2], $b['cols'] ?? null, $b['rows'] ?? null ) );
            }
        }
        if( $method === 'DELETE' && $n === 3 && $route[1] === 'sessions' )
        {
            $app->sshClose( $user, $route[2] );
            viewerOut( array( 'ok' => TRUE ) );
        }
        if( $n === 3 && $route[1] === 'transcripts' )
        {
            if( $method === 'GET' )
                viewerFileOut( $app->sshTranscript( $user, $route[2] ) );
            if( $method === 'DELETE' )
            {
                $app->sshTranscriptDelete( $user, $route[2] );
                viewerOut( array( 'ok' => TRUE ) );
            }
        }
        // forget a known host key: DELETE ssh/hostkeys?host=&port=
        if( $method === 'DELETE' && $n === 2 && $route[1] === 'hostkeys' )
        {
            $app->sshHostkeyDelete( $user, $_GET['host'] ?? '', $_GET['port'] ?? 22 );
            viewerOut( array( 'ok' => TRUE ) );
        }
        throw new ViewerException( 'not found', 404 );
    }

    // the saved LDAP queries of the user (personal)
    if( $r0 === 'ldap' )
    {
        if( $method === 'GET' && count( $route ) === 1 )
            viewerOut( $app->ldapQueries( $user ) );
        if( $method === 'POST' && count( $route ) === 1 )
            viewerOut( $app->ldapQuerySave( $user, null, viewerBody() ), 201 );
        if( $method === 'PUT' && count( $route ) === 2 )
            viewerOut( $app->ldapQuerySave( $user, (string)$route[1], viewerBody() ) );
        if( $method === 'DELETE' && count( $route ) === 2 )
        {
            $app->ldapQueryDelete( $user, $route[1] );
            viewerOut( array( 'ok' => TRUE ) );
        }
    }

    if( $r0 === 'projects' )
    {
        $n = count( $route );
        $pid = $route[1] ?? null;
        $sub = $route[2] ?? null;
        $cid = $route[3] ?? null;
        $op = $route[4] ?? null;
        $viewerAudit['pid'] = is_string( $pid ) ? $pid : null;
        // the project of the installation-wide runs: only its runs (administrators; Account, App-ID and MaxMind)
        if( $pid === ViewerApp::SYSTEM_PID && $sub !== 'runs' )
            throw new ViewerException( 'not found', 404 );
        // the App-ID database of the project: which one it uses, upload, back to the one of the installation
        if( $sub === 'appid' && $n === 3 )
        {
            if( $method === 'GET' )
                viewerOut( $app->appidInfo( $user, $pid ) );
            if( $method === 'POST' )
                viewerOut( $app->appidUpload( $user, $pid, $_FILES['file'] ?? null ) );
            if( $method === 'DELETE' )
            {
                $app->appidReset( $user, $pid );
                viewerOut( array( 'ok' => TRUE ) );
            }
        }
        if( $sub === 'audit' && $n == 3 && $method === 'GET' )
            viewerOut( array( 'audit' => $app->auditList( $user, $pid, $_GET ) ) );

        if( $n == 1 && $method === 'GET' )
            viewerOut( array( 'projects' => $app->projectList( $user ) ) );
        if( $n == 1 && $method === 'POST' )
            viewerOut( ViewerApp::projectPublic( $app->projectCreate( $user, viewerBody()['name'] ?? null ) ), 201 );
        if( $n == 2 && $method === 'GET' )
            viewerOut( ViewerApp::projectPublic( $app->projectGet( $user, $pid ) ) + array( 'network_global' => $app->networkGet()['enabled'] ) );
        // a file for a field 'secret' of a plug-in run (multipart, file): token, kept hidden for an hour
        if( $n == 3 && $sub === 'secret-uploads' && $method === 'POST' )
            viewerOut( $app->secretUpload( $user, $pid, $_FILES['file'] ?? null ), 201 );
        // project type of a plug-in (roles, each bound): PUT {type} (owner, before the first import / read)
        if( $n == 3 && $sub === 'type' && $method === 'PUT' )
            viewerOut( $app->projectTypeSet( $user, $pid, viewerBody() ) );
        // approvals of plug-in pages: PUT {four_eyes} (owner)
        if( $n == 3 && $sub === 'approvals' && $method === 'PUT' )
            viewerOut( $app->approvalSettingSet( $user, $pid, viewerBody() ) );
        // pages of plug-ins (interface 2): …/projects/<pid>/pages/<plugin>-<page>  GET;  …/blocks/<block>  PUT {values}
        if( $sub === 'pages' && $n == 4 && $method === 'GET' )
            viewerOut( $app->pluginPageGet( $user, $pid, $route[3] ) );
        if( $sub === 'pages' && $n == 6 && $route[4] === 'blocks' && $method === 'PUT' )
            viewerOut( $app->pluginPageSave( $user, $pid, $route[3], $route[5], viewerBody() ) );
        // a report of a page: …/blocks/<block>/action  POST {action, kid, values};  …/blocks/<block>/export?format=  GET
        if( $sub === 'pages' && $n == 7 && $route[4] === 'blocks' && $route[6] === 'action' && $method === 'POST' )
            viewerOut( $app->pluginReportAction( $user, $pid, $route[3], $route[5], viewerBody(), $_GET ) );
        if( $sub === 'pages' && $n == 7 && $route[4] === 'blocks' && $route[6] === 'export' && $method === 'GET' )
            viewerFileOut( $app->pluginReportExport( $user, $pid, $route[3], $route[5], $_GET ) );
        // templates of the settings of a page, per user: …/blocks/<block>/presets  GET, POST {name, replace};  …/presets/import
        // POST (multipart, file);  …/presets/<sid>  GET (the file to share), POST (used in this project), DELETE
        if( $sub === 'pages' && $n >= 7 && $n <= 8 && $route[4] === 'blocks' && $route[6] === 'presets' )
        {
            if( $n == 7 && $method === 'GET' )
                viewerOut( $app->presetList( $user, $pid, $route[3], $route[5] ) );
            if( $n == 7 && $method === 'POST' )
                viewerOut( $app->presetSave( $user, $pid, $route[3], $route[5], viewerBody() ), 201 );
            if( $n == 8 && $route[7] === 'import' && $method === 'POST' )
                viewerOut( $app->presetImport( $user, $pid, $route[3], $route[5], $_FILES['file'] ?? null ), 201 );
            if( $n == 8 && $method === 'GET' )
                viewerFileOut( $app->presetExport( $user, $pid, $route[3], $route[5], $route[7] ) );
            if( $n == 8 && $method === 'POST' )
                viewerOut( $app->presetApply( $user, $pid, $route[3], $route[5], $route[7] ) );
            if( $n == 8 && $method === 'DELETE' )
            {
                $app->presetDelete( $user, $pid, $route[3], $route[5], $route[7] );
                viewerOut( array( 'ok' => TRUE ) );
            }
        }
        // a matrix of a page: …/blocks/<block>/run  POST {action} | {row, column} - the runs of an action / of a cell
        if( $sub === 'pages' && $n == 7 && $route[4] === 'blocks' && $route[6] === 'run' && $method === 'POST' )
        {
            $r = $app->pluginMatrixRun( $user, $pid, $route[3], $route[5], viewerBody() );
            viewerOut( $r, count( $r['started'] ?? array() ) ? 202 : 200 );
        }
        // what the project uses on the disk: …/projects/<pid>/storage  GET;  …/storage/stage-files  POST: remove the stage
        // files of the finished runs
        if( $sub === 'storage' && $n == 3 && $method === 'GET' )
            viewerOut( $app->projectStorage( $user, $pid ) );
        if( $sub === 'storage' && $n == 4 && $route[3] === 'stage-files' && $method === 'POST' )
            viewerOut( $app->projectStageFilesRemove( $user, $pid ) );
        // scope of the SCM import of the project: PUT {kind, areas, egress, config_scope}
        if( $n == 3 && $sub === 'import-scope' && $method === 'PUT' )
            viewerOut( $app->importScopeSet( $user, $pid, viewerBody() ) );
        // binding of the project (PAN-OS / SCM tenant): DELETE = removed (administrator)
        if( $n == 3 && $sub === 'binding' && $method === 'DELETE' )
            viewerOut( $app->projectBindingReset( $user, $pid ) );
        // network for the runs of this project (owner; works only while the administrator allows network)
        if( $n == 3 && $sub === 'network' && $method === 'PUT' )
            viewerOut( $app->projectNetworkSet( $user, $pid, viewerBody()['enabled'] ?? FALSE ) );
        // MCP (AI assistants) for this project: PUT {enabled} (owner; off by default)
        if( $n == 3 && $sub === 'mcp' && $method === 'PUT' )
            viewerOut( $app->projectMcpSet( $user, $pid, viewerBody()['enabled'] ?? FALSE ) );
        // the owner renames the project
        if( $n == 2 && $method === 'PUT' )
            viewerOut( ViewerApp::projectPublic( $app->projectRename( $user, $pid, viewerBody()['name'] ?? null ) ) );
        if( $n == 2 && $method === 'DELETE' )
        {
            $app->projectDelete( $user, $pid );
            viewerOut( array( 'ok' => TRUE ) );
        }

        if( $sub === 'members' )
        {
            if( $n == 3 && $method === 'GET' )
                viewerOut( array( 'members' => $app->memberList( $user, $pid ) ) );
            // the users the owner can add (names; a member with its permission)
            if( $n == 4 && $route[3] === 'candidates' && $method === 'GET' )
                viewerOut( array( 'users' => $app->memberCandidates( $user, $pid ) ) );
            if( $n == 3 && $method === 'PUT' )
            {
                $b = viewerBody();
                $app->memberSet( $user, $pid, $b['user'] ?? null, $b['role'] ?? null, $b['types'] ?? null, $b['scope'] ?? null );
                viewerOut( array( 'members' => $app->memberList( $user, $pid ) ) );
            }
            if( $n == 4 && $method === 'DELETE' )
            {
                $app->memberRemove( $user, $pid, $route[3] );
                viewerOut( array( 'ok' => TRUE ) );
            }
        }

        if( $sub === 'tokens' )
        {
            if( $n == 3 && $method === 'GET' )
                viewerOut( array( 'tokens' => $app->tokenList( $user, $pid ) ) );
            if( $n == 3 && $method === 'POST' )
            {
                $b = viewerBody();
                viewerOut( $app->tokenCreate( $user, $pid, $b['label'] ?? null, $b['role'] ?? 'read', $b['days'] ?? 30, $b['key_perms'] ?? array(), $b['key_kids'] ?? null ), 201 );
            }
            if( $n == 4 && $method === 'DELETE' )
            {
                $app->tokenDelete( $user, $pid, $route[3] );
                viewerOut( array( 'ok' => TRUE ) );
            }
        }

        // SCM tab: …/projects/<pid>/scm/egress  GET states (+ keys), POST import (multipart field "file");
        //         …/projects/<pid>/scm/egress/<id>[?compare=<id>]  GET rows (+ compare), DELETE
        if( $sub === 'scm' && $n >= 4 && $route[3] === 'egress' )
        {
            if( $n == 4 && $method === 'GET' )
                viewerOut( $app->scmEgressList( $user, $pid ) );
            if( $n == 4 && $method === 'POST' )
                viewerOut( $app->scmEgressImport( $user, $pid, $_FILES['file'] ?? null ), 201 );
            if( $n == 5 && $method === 'GET' )
                viewerOut( $app->scmEgressGet( $user, $pid, $route[4], $_GET['compare'] ?? null ) );
            if( $n == 5 && $method === 'DELETE' )
            {
                $app->scmEgressDelete( $user, $pid, $route[4] );
                viewerOut( array( 'ok' => TRUE ) );
            }
        }
        // SCM tab, Prisma Access pages: …/projects/<pid>/scm/pa/<page>  GET states (+ SCM keys);
        //         …/scm/pa/<page>/<id>  GET endpoints (without data), DELETE;  …/scm/pa/<page>/<id>/data/<endpoint>  GET
        //         one endpoint page by page;  …/scm/pa/<page>/<new>/compare/<old>[?ep=<endpoint>]  GET compare
        //         (read live: POST …/projects/<pid>/scm-pa/runs {kid, page})
        // …/projects/<pid>/scm/pa-from-runs  POST: the Prisma Access pages / egress IPs from the SCM imports of the project
        if( $sub === 'scm' && $n == 4 && $route[3] === 'pa-from-runs' && $method === 'POST' )
            viewerOut( $app->scmPaFromRuns( $user, $pid ) );
        if( $sub === 'scm' && $n >= 5 && $route[3] === 'pa' )
        {
            if( $n == 5 && $method === 'GET' )
                viewerOut( $app->scmPaList( $user, $pid, $route[4] ) );
            if( $n == 6 && $method === 'GET' )
                viewerOut( $app->scmPaGet( $user, $pid, $route[4], $route[5] ) );
            if( $n == 6 && $method === 'DELETE' )
            {
                $app->scmPaDelete( $user, $pid, $route[4], $route[5] );
                viewerOut( array( 'ok' => TRUE ) );
            }
            if( $n == 8 && $method === 'GET' && $route[6] === 'compare' )
                viewerOut( $app->scmPaCompare( $user, $pid, $route[4], $route[7], $route[5], $_GET['ep'] ?? null ) );
            // the data of one endpoint, page by page (offset, limit, q, f = JSON of the column filters, sort, desc)
            if( $n == 8 && $method === 'GET' && $route[6] === 'data' )
                viewerOut( $app->scmPaData( $user, $pid, $route[4], $route[5], rawurldecode( $route[7] ), $_GET ) );
        }
        // project files: …/projects/<pid>/files?kind=playbook|bp   GET list, POST upload (multipart field "file")
        //                …/projects/<pid>/files/<fid>[/download]  DELETE, GET download
        if( $sub === 'files' )
        {
            if( $n == 3 && $method === 'GET' )
                viewerOut( array( 'files' => $app->fileList( $user, $pid ) ) );
            if( $n == 3 && $method === 'POST' )
                viewerOut( $app->fileUpload( $user, $pid, $_GET['kind'] ?? null, $_FILES['file'] ?? null ), 201 );
            if( $n == 4 && $method === 'DELETE' )
            {
                $app->fileDelete( $user, $pid, $route[3] );
                viewerOut( array( 'ok' => TRUE ) );
            }
            if( $n == 5 && $method === 'GET' && $route[4] === 'download' )
            {
                $f = $app->fileDownload( $user, $pid, $route[3] );
                $viewerAudit['download'] = TRUE;
                viewerAudit( 200 );
                header( 'Content-Type: ' . ( $f['raw'] ? 'application/octet-stream' : 'application/json' ) );
                header( 'Content-Disposition: attachment; filename="' . $f['name'] . '"' );
                print $f['content'];
                exit;
            }
        }

        // runs (jobs): …/projects/<pid>/runs                      GET  list
        //              …/projects/<pid>/runs/<jid>                GET  state + result files, DELETE cancel / delete
        //              …/projects/<pid>/runs/<jid>/files/<name…>  GET  one result file
        //              …/projects/<pid>/runs/<jid>/zip            GET  all result files as one zip
        //              …/projects/<pid>/runs/<jid>/stats-compare?other=<jid>  GET  two stats runs compared
        //              …/projects/<pid>/runs/<jid>/diff-view  GET  the differences of a diff run, by object
        //              …/projects/<pid>/exports[?cid=]           GET  the exports (runs of type export) with what was exported
        // a run without a version (run type of a plug-in with 'input' => 'none'): …/projects/<pid>/<type>/runs  POST
        if( $n == 4 && $method === 'POST' && $route[3] === 'runs' && in_array( $sub, $app->jobTypes(), TRUE ) )
            viewerOut( $app->jobCreate( $user, $pid, null, $sub, viewerBody() ), 202 );
        // the exports of the project (area "Exports"): …/projects/<pid>/exports[?cid=<cid>]  GET; an export is a run of type
        // export (…/configs/<cid>/export/runs POST) - its files, view and delete are those of the runs
        if( $sub === 'exports' && $n == 3 && $method === 'GET' )
            viewerOut( array( 'exports' => $app->exportList( $user, $pid, is_string( $_GET['cid'] ?? null ) ? $_GET['cid'] : null ) ) );
        if( $sub === 'runs' )
        {
            if( $n == 3 && $method === 'GET' )
                viewerOut( array( 'runs' => $app->jobList( $user, $pid ) ) );
            if( $n == 4 && $method === 'GET' )
                viewerOut( $app->jobGet( $user, $pid, $route[3] ) );
            if( $n == 4 && $method === 'DELETE' )
            {
                $app->jobDelete( $user, $pid, $route[3] );
                viewerOut( array( 'ok' => TRUE ) );
            }
            // the result configuration of a playbook run as a new version of the project
            if( $n == 5 && $method === 'POST' && $route[4] === 'save' )
                viewerOut( $app->jobSaveConfig( $user, $pid, $route[3], viewerBody()['project'] ?? null ), 201 );
            // the figures of two finished stats runs compared: …/runs/<jid>/stats-compare?other=<jid>
            if( $n == 5 && $method === 'GET' && $route[4] === 'stats-compare' )
                viewerOut( $app->jobStatsCompare( $user, $pid, $route[3], $_GET['other'] ?? null ) );
            // the differences of a finished diff run, by object: …/runs/<jid>/diff-view
            if( $n == 5 && $method === 'GET' && $route[4] === 'diff-view' )
                viewerOut( $app->jobDiffView( $user, $pid, $route[3] ) );
            // changes of a finished diff run accepted: a new diff filter file (filter JSON of type=diff) of the project
            if( $n == 5 && $method === 'POST' && $route[4] === 'diff-filter' )
                viewerOut( $app->jobDiffFilter( $user, $pid, $route[3], viewerBody() ), 201 );
            // the servers an LDAP search found, with what the network rules allow, and a suggestion for a query
            if( $n == 5 && $method === 'GET' && $route[4] === 'ldap-servers' )
                viewerOut( $app->ldapDiscoverResult( $user, $pid, $route[3] ) );
            // a commit / push of an API token waiting for the approval of the user (step 4a): approve or refuse
            if( $n == 5 && $method === 'POST' && $route[4] === 'approval' )
                viewerOut( $app->deviceApprove( $user, $pid, $route[3], viewerBody() ) );
            // a failed SCM import: only the conversion again, from the export the run has downloaded
            if( $n == 5 && $method === 'POST' && $route[4] === 'convert' )
                viewerOut( $app->jobConvert( $user, $pid, $route[3] ), 202 );
            // a sensitive result of a run (…/runs/<jid>/sensitive/<name>): once, then it is removed
            if( $n == 6 && $method === 'GET' && $route[4] === 'sensitive' )
            {
                $f = $app->sensitiveTake( $user, $pid, $route[3], rawurldecode( $route[5] ) );
                $viewerAudit['download'] = TRUE;
                viewerAudit( 200 );
                header( 'Content-Type: application/octet-stream' );
                header( 'Content-Disposition: attachment; filename="' . preg_replace( '/[^A-Za-z0-9._-]/', '_', $f['name'] ) . '"' );
                header( 'Cache-Control: no-store' );
                echo $f['content'];
                exit;
            }
            // an HTML result file of a run (exportToExcel, exportSPtoHTML, …) shown in the page: in a frame with a sandbox -
            // an origin of its own (no cookies, no API, no access to the viewer), no network; its own scripts run
            if( $n >= 6 && $method === 'GET' && $route[4] === 'view' )
            {
                $name = implode( '/', array_map( 'rawurldecode', array_slice( $route, 5 ) ) );
                if( !preg_match( '/\.html?$/i', $name ) )
                    throw new ViewerException( 'only an HTML file of a run is shown - download the others', 404 );
                // only inside the frame of the viewer page (sandbox: its scripts can not leave the frame). Alone in a tab
                // the file is the top document and its script could send the tab anywhere (a page that looks like a login)
                $dest = (string)( $_SERVER['HTTP_SEC_FETCH_DEST'] ?? '' );
                if( $dest !== '' && $dest !== 'iframe' )
                    throw new ViewerException( 'an HTML file of a run is shown inside the viewer only (list of runs: the file name) - or download it', 403 );
                $f = $app->jobFile( $user, $pid, $route[3], $name );
                $viewerAudit['download'] = TRUE;
                viewerAudit( 200 );
                header( 'Content-Type: text/html; charset=utf-8' );
                header( 'Content-Disposition: inline; filename="' . preg_replace( '/[^A-Za-z0-9._-]/', '_', $f['name'] ) . '"' );
                header( 'X-Frame-Options: SAMEORIGIN' );
                header( "Content-Security-Policy: sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                    . "img-src data:; font-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'" );
                header( 'Content-Length: ' . strlen( $f['content'] ) );
                print $f['content'];
                exit;
            }
            // all result files of a run as one zip (an SCM import: its whole export)
            if( $n == 5 && $method === 'GET' && $route[4] === 'zip' )
            {
                $d = $app->jobZip( $user, $pid, $route[3] );
                // removed before it is sent: nothing stays when the download is cut off
                $size = filesize( $d['path'] );
                $h = fopen( $d['path'], 'rb' );
                unlink( $d['path'] );
                $viewerAudit['download'] = TRUE;
                viewerAudit( 200 );
                header( 'Content-Type: application/zip' );
                header( 'Content-Disposition: attachment; filename="' . $d['name'] . '"' );
                header( 'X-Content-Type-Options: nosniff' );
                header( 'Cache-Control: no-store' );
                header( 'Content-Length: ' . $size );
                fpassthru( $h );
                exit;
            }
            if( $n >= 6 && $method === 'GET' && $route[4] === 'files' )
            {
                $name = implode( '/', array_map( 'rawurldecode', array_slice( $route, 5 ) ) );
                // ?zip=1: the file as a zip - a large result in a fraction of its size
                $asZip = isset( $_GET['zip'] ) && $_GET['zip'] === '1';
                $f = $asZip ? $app->jobFileZip( $user, $pid, $route[3], $name ) : $app->jobFileDownload( $user, $pid, $route[3], $name );
                $h = null;
                if( isset( $f['path'] ) )
                {
                    // sent from the disk in pieces: a file of any size, nothing of it in memory
                    $size = filesize( $f['path'] );
                    $h = fopen( $f['path'], 'rb' );
                    // the zip is removed before it is sent: nothing stays when the download is cut off
                    if( $asZip )
                        unlink( $f['path'] );
                    if( $h === FALSE )
                        throw new ViewerException( 'the file can not be read', 500 );
                }
                $viewerAudit['download'] = TRUE;
                viewerAudit( 200 );
                header( 'Content-Type: ' . ( $asZip ? 'application/zip' : 'application/octet-stream' ) );
                header( 'Content-Disposition: attachment; filename="' . preg_replace( '/[^A-Za-z0-9._-]/', '_', $f['name'] ) . '"' );
                header( 'X-Content-Type-Options: nosniff' );
                header( 'Content-Length: ' . ( $h !== null ? $size : strlen( $f['content'] ) ) );
                if( $h === null )
                {
                    print $f['content'];
                    exit;
                }
                // a slow line: the download of some hundred MB is not cut off by the time limit; no output buffer holds the file
                set_time_limit( 0 );
                while( ob_get_level() > 0 )
                    ob_end_clean();
                fpassthru( $h );
                exit;
            }
        }

        if( $sub === 'configs' )
        {
            if( $n == 3 && $method === 'GET' )
                viewerOut( array( 'configs' => $app->configList( $user, $pid ) ) );
            if( $n == 3 && $method === 'POST' )
                viewerOut( $app->configUpload( $user, $pid, $_FILES['config'] ?? null ), 201 );
            if( $n == 4 && $method === 'DELETE' )
            {
                $app->configDelete( $user, $pid, $cid );
                viewerOut( array( 'ok' => TRUE ) );
            }
            if( $n == 5 && $method === 'GET' && $op === 'download' )
            {
                $d = $app->configDownload( $user, $pid, $cid );
                $viewerAudit['download'] = TRUE;
                viewerAudit( 200 );
                header( 'Content-Type: application/xml' );
                header( 'Content-Disposition: attachment; filename="' . $d['name'] . '"' );
                header( 'Content-Length: ' . filesize( $d['path'] ) );
                readfile( $d['path'] );
                exit;
            }
            if( $n == 5 && $method === 'GET' && $op === 'objects' )
                viewerOut( $app->objects( $user, $pid, $cid, $_GET ) );
            if( $n == 5 && $method === 'GET' && $op === 'references' )
                viewerOut( $app->references( $user, $pid, $cid, $_GET ) );
            if( $n == 5 && $method === 'GET' && $op === 'natsecurity' )
                viewerOut( $app->natSecurity( $user, $pid, $cid, $_GET ) );
            if( $n == 5 && $method === 'GET' && $op === 'candidates' )
                viewerOut( $app->candidates( $user, $pid, $cid, $_GET ) );
            // the change list as a pan-os-php playbook (?source=unsaved / version)
            if( $n == 5 && $method === 'GET' && $op === 'playbook' )
                viewerOut( $app->playbook( $user, $pid, $cid, ViewerApp::str( $_GET['source'] ?? 'unsaved' ) ) );
            // one object for the object window (fields + structured model)
            if( $n == 5 && $method === 'GET' && $op === 'object' )
                viewerOut( $app->objectGet( $user, $pid, $cid, $_GET ) );
            // the search over the version (Ctrl+K)
            if( $n == 5 && $method === 'GET' && $op === 'search' )
                viewerOut( $app->search( $user, $pid, $cid, $_GET ) );
            // "Worth a look" of the project page (?check=1: also a large version that is not loaded)
            if( $n == 5 && $method === 'GET' && $op === 'findings' )
                viewerOut( $app->findings( $user, $pid, $cid, $_GET ) );
            // how many objects per type (the menu of the page)
            if( $n == 5 && $method === 'GET' && $op === 'counts' )
                viewerOut( $app->counts( $user, $pid, $cid ) );
            if( $n == 5 && $method === 'GET' && $op === 'locations' )
                viewerOut( $app->locations( $user, $pid, $cid ) );
            // System: settings of the firewall / Panorama / SCM folder (config sections)
            if( $n == 5 && $method === 'GET' && $op === 'system' )
                viewerOut( $app->system( $user, $pid, $cid, $_GET ) );
            if( $n == 6 && $method === 'POST' && $op === 'system' && $route[5] === 'change' )
                viewerOut( $app->systemChange( $user, $pid, $cid, viewerBody() ) );
            if( $n == 5 && $method === 'GET' && $op === 'status' )
                viewerOut( $app->status( $user, $pid, $cid ) );
            if( $n == 5 && $method === 'POST' && $op === 'change' )
                viewerOut( $app->change( $user, $pid, $cid, viewerBody() ) );
            // what each unsaved change did (the review before saving)
            if( $n == 5 && $method === 'GET' && $op === 'review' )
                viewerOut( $app->review( $user, $pid, $cid ) );
            // undo of one unsaved change (body: index in the change list) - git history of the version
            if( $n == 5 && $method === 'POST' && $op === 'undo' )
                viewerOut( $app->undo( $user, $pid, $cid, viewerBody() ) );
            if( $n == 5 && $method === 'POST' && $op === 'save' )
                viewerOut( $app->save( $user, $pid, $cid, viewerBody() ) );
            if( $n == 5 && $method === 'POST' && $op === 'discard' )
            {
                $app->discard( $user, $pid, $cid );
                viewerOut( array( 'ok' => TRUE ) );
            }

            // REST resources per type: …/configs/<cid>/<resource>            GET  list (location, filter, limit, offset, ruletype, securityprofiletype)
            //                          …/configs/<cid>/<resource>/<name>     GET  one object (all locations, or ?location=)
            //                          …/configs/<cid>/<resource>/actions    POST change: body location, filter, actions
            // …/configs/<cid>/<job type>/runs   POST  queue a run (stats, …) -> 202 with the run
            if( $n == 6 && $method === 'POST' && $route[5] === 'runs' && in_array( $op, $app->jobTypes(), TRUE ) )
                viewerOut( $app->jobCreate( $user, $pid, $cid, $op, viewerBody() ), 202 );
            $type = $n >= 5 ? $app->resourceType( $op ) : null;
            if( $type !== null )
            {
                if( $n == 5 && $method === 'GET' )
                    viewerOut( $app->resourceList( $user, $pid, $cid, $type, $_GET, null, $op ) );
                if( $n == 6 && $method === 'GET' )
                    viewerOut( $app->resourceList( $user, $pid, $cid, $type, $_GET, rawurldecode( $route[5] ), $op ) );
                if( $n == 6 && $method === 'POST' && $route[5] === 'actions' )
                    viewerOut( $app->change( $user, $pid, $cid, array( 'type' => $type ) + viewerBody() ) );
            }
        }
    }

    throw new ViewerException( 'not found', 404 );
}
catch( ViewerException $e )
{
    $code = $e->getCode();
    // a refused download is logged as well
    if( $viewerAudit['method'] === 'GET' && preg_match( '#/download$|/runs/[0-9a-f]+/((files|sensitive)/|zip$)#', $viewerAudit['route'] ) )
        $viewerAudit['download'] = TRUE;
    viewerOut( array( 'error' => $e->getMessage() ) + ( $e instanceof ViewerDetailException ? array( 'details' => $e->details ) : array() )
        + ( $e instanceof ViewerFieldException ? array( 'fields' => (object)$e->fields ) : array() ), $code >= 400 && $code < 600 ? $code : 400 );
}
catch( Throwable $e )
{
    // no internals (paths, SQL) to the client
    error_log( 'config-viewer: ' . $e->getMessage() . ' @ ' . $e->getFile() . ':' . $e->getLine() );
    viewerOut( array( 'error' => 'internal error' ), 500 );
}
