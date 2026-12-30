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
 * Router of the web part (PHP built-in server): php -S <address> -t <this folder> router.php
 *
 * Only what the page needs is served - the page (index.html, app.js, style.css, js/<name>.js), the API (api.php) and
 * the editors (editor.php). Everything else of this folder is "not found": the library and the command line scripts
 * (lib/, bin/), plug-ins (plugins/, examples/ - their plugin.php would be executed), the start script, the compose
 * files, the documentation files (the help pages come through the API).
 * The files of the page get the headers a page should have (the API and the editors set their own).
 */
header_remove( 'X-Powered-By' );      // the version of PHP
$path = (string)parse_url( (string)( $_SERVER['REQUEST_URI'] ?? '/' ), PHP_URL_PATH );
// a path with '..' as a part, also encoded (%2e%2e, %2f): the server resolves it after this script, so /api.php/../x would be
// the file x of this folder, without login
if( preg_match( '#(^|[/\\\\])\.\.([/\\\\]|$)#', rawurldecode( $path ) ) )
    $path = '';
if( $path === '/api.php' || strpos( $path, '/api.php/' ) === 0 || $path === '/editor.php' )
    return FALSE;       // the script itself
if( $path === '/' )
    $path = '/index.html';
if( !in_array( $path, array( '/index.html', '/app.js', '/style.css' ), TRUE ) && !preg_match( '#^/js/[a-z0-9-]+\.js$#', $path ) )
{
    http_response_code( 404 );
    header( 'Content-Type: text/plain; charset=utf-8' );
    header( 'X-Content-Type-Options: nosniff' );
    echo "not found\n";
    return TRUE;
}
$file = __DIR__ . $path;
if( !is_file( $file ) )
{
    http_response_code( 404 );
    return TRUE;
}
$types = array( 'html' => 'text/html; charset=utf-8', 'js' => 'text/javascript; charset=utf-8', 'css' => 'text/css; charset=utf-8' );
header( 'Content-Type: ' . $types[pathinfo( $file, PATHINFO_EXTENSION )] );
header( 'X-Content-Type-Options: nosniff' );
// the page is never shown inside a page of another site (clickjacking)
header( 'X-Frame-Options: DENY' );
header( 'Referrer-Policy: no-referrer' );
header( 'Cache-Control: no-cache' );
header( 'Content-Length: ' . filesize( $file ) );
if( ( $_SERVER['REQUEST_METHOD'] ?? 'GET' ) !== 'HEAD' )
    readfile( $file );
return TRUE;
