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
 * scm_cloud_api_probe.php
 *
 * Checks which public APIs next to the SCM configuration API answer the service account token of pan-os-php:
 * Enterprise DLP (api.dlp.paloaltonetworks.com), Cloud Identity Engine (Directory Sync Service), Identity & Access.
 * Step 2 of todo/scm-cie-dlp-iam-coverage.md - before these areas are added to type=scm-export.
 *
 * Read-only: GET requests only. Prints per request: HTTP code, top-level keys, number of entries -
 * never values, never the token.
 *
 * php scm_cloud_api_probe.php in=scm-api://<TSG> [area=dlp,dlp-ui,cie,iam] [dlp-host=api.dlp.paloaltonetworks.com] [debugapi]
 *
 * area=dlp-ui: the API the DLP pages of Strata Cloud Manager use - the same host as the public API, paths /v1/api/…,
 * with the headers client-name / service-name of the page. It holds what the public v2 API lacks (settings of data
 * filtering, ICAP, exclusion lists, ...). Not documented by the vendor: it may change without notice.
 *
 * The CIE calls that need a domain use the first domain of the tenant (its name is not printed; debugapi prints URLs).
 */

set_include_path(dirname(__FILE__) . '/../../../../' . PATH_SEPARATOR . get_include_path());
require_once("lib/pan_php_framework.php");
require_once("utils/lib/UTIL.php");

PH::print_stdout();
PH::print_stdout("*********** " . basename(__FILE__) . " **************");
PH::print_stdout();

$supportedArguments = array();
$supportedArguments['in'] = array('niceName' => 'in', 'shortHelp' => 'in=scm-api://<TSG>', 'argDesc' => 'scm-api://[TSG]');
$supportedArguments['area'] = array('niceName' => 'area', 'shortHelp' => 'only these areas: dlp,dlp-ui,cie,iam (default: all)', 'argDesc' => '[area,area]');
$supportedArguments['dlp-host'] = array('niceName' => 'dlp-host', 'shortHelp' => 'host of the Enterprise DLP API (default api.dlp.paloaltonetworks.com)', 'argDesc' => '[host]');
$supportedArguments['debugapi'] = array('niceName' => 'DebugAPI', 'shortHelp' => 'prints API calls');
$supportedArguments['help'] = array('niceName' => 'help', 'shortHelp' => 'this message');
$usage = "php " . basename(__FILE__) . " in=scm-api://<TSG> [area=dlp,dlp-ui,cie,iam] [dlp-host=<host>]";

$util = new UTIL("custom", $argv, $argc, __FILE__, $supportedArguments, $usage);
$util->utilInit();

/* @var PanSCMAPIConnector $connector */
$connector = $util->pan->connector;
if( !is_object($connector) || get_class($connector) !== "PanSCMAPIConnector" )
    derr("argument in=scm-api://<TSG> is required", null, FALSE);

$areas = isset(PH::$args['area']) ? array_filter(array_map('trim', explode(',', strtolower((string)PH::$args['area'])))) : array('dlp', 'dlp-ui', 'cie', 'iam');
foreach( $areas as $a )
    if( !in_array($a, array('dlp', 'dlp-ui', 'cie', 'iam'), TRUE) )
        derr("area=" . $a . ": dlp, dlp-ui, cie or iam", null, FALSE);
$dlpHost = isset(PH::$args['dlp-host']) ? (string)PH::$args['dlp-host'] : "api.dlp.paloaltonetworks.com";
if( !preg_match('/^[A-Za-z0-9.-]{1,200}$/', $dlpHost) )
    derr("dlp-host: a host name", null, FALSE);

$connector->getAccessToken();
$token = $connector->access_token;
$scm = rtrim($connector->url_api, "/");
$sase = rtrim($connector->url_tenancy, "/");

/**
 * one GET; returns array( HTTP code, decoded JSON | null, text for the line )
 */
$get = function( $url, array $headers = array() ) use ( $token )
{
    $ch = curl_init();
    curl_setopt($ch, CURLOPT_URL, $url);
    curl_setopt($ch, CURLOPT_HTTPHEADER, array_merge(array("Authorization: Bearer " . $token, "Accept: application/json"), $headers));
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, TRUE);
    curl_setopt($ch, CURLOPT_TIMEOUT, 60);
    if( isset(PH::$args['debugapi']) )
        PH::print_stdout("GET " . $url);
    $body = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    if( $body === FALSE )
        return array( 0, null, "curl: " . curl_error($ch) );
    $json = json_decode($body, TRUE);
    if( !is_array($json) )
        return array( $code, null, "non-JSON answer (" . strlen($body) . " bytes)" );
    $isList = count($json) > 0 && array_keys($json) === range(0, count($json) - 1);
    $info = $isList ? "list: " . count($json) : "keys: " . implode(", ", array_slice(array_keys($json), 0, 6));
    // the list keys of these APIs: content (DLP), items (IAM), data / result (others) - and their totals
    foreach( array('content', 'items', 'data', 'result', 'domains', 'resources') as $k )
        if( isset($json[$k]) && is_array($json[$k]) )
            $info .= " | " . $k . ": " . count($json[$k]);
    foreach( array('totalElements', 'total', 'count') as $k )
        if( isset($json[$k]) && is_scalar($json[$k]) )
            $info .= " | " . $k . " " . (int)$json[$k];
    if( isset($json['page']['total_elements']) && is_scalar($json['page']['total_elements']) )
        $info .= " | total_elements " . (int)$json['page']['total_elements'];
    return array( $code, $json, $info );
};

$ok = array();
$line = function( $area, $label, array $r ) use ( &$ok )
{
    if( $r[0] >= 200 && $r[0] < 300 && $r[1] !== null )
        $ok[$area] = ( $ok[$area] ?? 0 ) + 1;
    PH::print_stdout(sprintf(" - %-6s %-44s HTTP %3d  %s", $area, $label, $r[0], $r[2]));
};

if( in_array('dlp', $areas, TRUE) )
{
    PH::print_stdout("Enterprise DLP API v2 (https://" . $dlpHost . ")");
    foreach( array('data-patterns', 'data-profiles', 'data-filtering-profiles', 'dictionaries', 'document-types', 'edm-datasets', 'endpoint-policies', 'peripherals') as $ep )
        $line('dlp', $ep, $get("https://" . $dlpHost . "/v2/api/" . $ep . "?page=0&size=1"));
    $line('dlp', 'ocr', $get("https://" . $dlpHost . "/v2/api/ocr"));
    PH::print_stdout();
}

if( in_array('dlp-ui', $areas, TRUE) )
{
    PH::print_stdout("Enterprise DLP - the API of the DLP pages of Strata Cloud Manager (https://" . $dlpHost . "/v1/api, not documented)");
    $ui = array("client-name: dlp-micro-app", "service-name: prisma-access");
    foreach( array(
        'role' => 'role',                                             // the DLP role / privileges of the caller
        'channels' => 'channels',
        'data-pattern' => 'data-pattern',
        'data-profile' => 'data-profile?profileStatus=all',
        'data-filtering-profile (DLP rules)' => 'data-filtering-profile?page=0&limit=1',
        'data-filtering-profile/setting' => 'data-filtering-profile/setting',
        'data-filtering-profile/exclusion-apps' => 'data-filtering-profile/exclusion-apps',
        'data-filtering-profile/exclusion-urls' => 'data-filtering-profile/exclusion-urls',
        'dictionary' => 'dictionary',
        'document-types' => 'document-types',
        'edm-dataset/status' => 'edm-dataset/status',
        'tenant-common-config/properties' => 'tenant-common-config/properties',
        'icap/configs' => 'icap/configs',
        'euc-templates' => 'euc-templates',
        'ocr (service prisma-access)' => 'ocr?service-name=prisma-access',
        'endpoint-policy/types' => 'endpoint-policy/types',
        'supported-regions' => 'supported-regions',
    ) as $label => $path )
        $line('dlp-ui', $label, $get("https://" . $dlpHost . "/v1/api/" . $path, $ui));
    $line('dlp-ui', 'evidence/regions (v2)', $get("https://" . $dlpHost . "/v2/api/evidence/regions", $ui));
    PH::print_stdout();
}

if( in_array('cie', $areas, TRUE) )
{
    PH::print_stdout("Cloud Identity Engine - Directory Sync Service (the documentation names two paths and no host: all four are tried)");
    $cieBase = null;
    foreach( array($scm . "/cie/directory-sync/v1", $scm . "/directory-sync/v1", $sase . "/cie/directory-sync/v1", $sase . "/directory-sync/v1") as $base )
    {
        $r = $get($base . "/domains");
        $line('cie', "domains  " . preg_replace('#^https://#', '', $base), $r);
        if( $cieBase === null && $r[0] >= 200 && $r[0] < 300 && $r[1] !== null )
        {
            $cieBase = $base;
            // the name of the first domain, for the calls below (not printed)
            $domain = null;
            array_walk_recursive($r[1], function( $v, $k ) use ( &$domain ) { if( $domain === null && $k === 'domain' && is_string($v) && $v !== '' ) $domain = $v; });
        }
    }
    if( $cieBase !== null )
    {
        $line('cie', 'cloud-dug-definition/category', $get($cieBase . "/cloud-dug-definition/category"));
        if( isset($domain) && $domain !== null )
            $line('cie', 'cloud-dug-definition/group (first domain)', $get($cieBase . "/cloud-dug-definition/group?useNormalizedAttrs=true&domain=" . rawurlencode($domain)));
        else
            PH::print_stdout(" - cie  cloud-dug-definition/group: no domain name found in the answer of domains - not asked");
    }
    PH::print_stdout();
}

if( in_array('iam', $areas, TRUE) )
{
    PH::print_stdout("Identity & Access (" . $sase . "/iam/v1) - exported by type=scm-export area=iam already");
    foreach( array('roles', 'custom_roles', 'permission_sets', 'service_accounts', 'access_policies') as $ep )
        $line('iam', $ep, $get($sase . "/iam/v1/" . $ep));
    PH::print_stdout();
}

foreach( $areas as $a )
    PH::print_stdout(sprintf(" %-6s %s", $a, isset($ok[$a]) ? $ok[$a] . " request(s) answered with HTTP 2xx - the service account token is accepted"
        : "no answer with HTTP 2xx (401: the token is not accepted; 403: the service account has no role for it; 404: other host / path)"));
PH::print_stdout();
PH::print_stdout("************* END OF SCRIPT " . basename(__FILE__) . " ************");
PH::print_stdout();
