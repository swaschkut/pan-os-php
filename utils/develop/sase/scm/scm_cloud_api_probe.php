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
 * php scm_cloud_api_probe.php in=scm-api://<TSG> [area=instances,dlp,dlp-ui,cie,cie-ui,iam] [dlp-host=api.dlp.paloaltonetworks.com]
 *     [cie-host=directory-sync.<region>.apps.paloaltonetworks.com] [cie-instance=<id>] [debugapi]
 *
 * area=config-pages (only when named): how a list of the configuration API (/config/…/v1/<type>, default addresses) of
 * one folder behaves page by page (limit / offset), as type=scm-export reads it: the page size the API really uses,
 * sequential and parallel pages, distinct ids against "total", whether an order (sort=) is accepted and makes the
 * pages complete, and per parent folder / snippet: its objects in the answer of the folder against the direct query of
 * the parent. config-folder=<folder> (default: the deepest folder), config-type=<type> (default: addresses).
 * Numbers and folder names only - no objects.
 *
 * area=zpp (only when named): the zone protection profiles the configuration API gives per place
 * (GET /config/network/v1/zone-protection-profiles?folder=… | snippet=…): HTTP code, number, per profile its NAME and
 * the folder / snippet it belongs to, for "best-practice" the names of its fields. zpp-places=<kind>:<name>,… (default
 * snippet:predefined-snippet,folder:All,folder:ngfw-shared). Answers: is "best-practice" a predefined profile of SCM,
 * and where does the API keep it. Profile names and folder names only - no values.
 *
 * area=dlp-pages (only when named): the list of the data patterns of the public DLP API page by page (which page size
 * it uses, what every page brings, rows with the same id / name and the fields they differ in) against the one
 * answer of the API of the DLP pages - numbers and field names only. About 30 requests.
 *
 * area=instances: the Subscription Service (GET /subscription/v1/instances) - the product instances of the TSG of the
 * service account. Answers the question "which Cloud Identity Engine tenant belongs to this TSG": the instance of CIE
 * (or the association of another instance to it) names its tenant id, region and URL. Printed: the products (app_id),
 * the field names, the region and the host of the URL of the CIE instance - no ids. Found: cie-host / cie-instance of
 * area=cie-ui are taken from it when they are not given.
 *
 * area=cie-auth (only when named): the authentication profiles / types of the Cloud Identity Engine through the proxy
 * /cie/cas/v1 of the API host (GET auth-profiles, detailed-auth-profiles) - HTTP code, counts and the names of the fields.
 *
 * area=cie-ui (only with cie-host=, or with a CIE instance found by area=instances): the API the pages of the Cloud Identity Engine use - a host per region (the
 * address of the CIE page in the browser), paths /api/v1/…?tsg_id=<TSG>[&instance=<id>]. It holds what the public
 * Directory Sync API lacks (how the directories are connected, agents, attributes, authentication types / profiles).
 * The page works with the session of the browser: whether this API accepts the service account token at all is what
 * the probe answers (two ways to send the token, with and without cie-instance). cie-instance: the value of
 * "instance=" in the requests of the page (browser developer tools); not printed. Not documented by the vendor.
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
$supportedArguments['area'] = array('niceName' => 'area', 'shortHelp' => 'only these areas: instances,dlp,dlp-ui,cie,cie-ui,iam (default: all; cie-ui only with cie-host= or a CIE instance found by instances; cie-auth only when named: the authentication profiles of the CIE); dlp-pages (only when named): how the pages of the data patterns of the public DLP API behave; config-pages (only when named): how the pages of a list of the configuration API of one folder behave (config-folder=, config-type=)', 'argDesc' => '[area,area]');
$supportedArguments['dlp-host'] = array('niceName' => 'dlp-host', 'shortHelp' => 'host of the Enterprise DLP API (default api.dlp.paloaltonetworks.com)', 'argDesc' => '[host]');
$supportedArguments['config-folder'] = array('niceName' => 'config-folder', 'shortHelp' => 'area config-pages: the folder whose list is measured (default: the deepest folder of the tenant)', 'argDesc' => '[folder]');
$supportedArguments['config-type'] = array('niceName' => 'config-type', 'shortHelp' => 'area config-pages: the list, e.g. addresses, address-groups, services, tags (default: addresses) - or a path /config/<x>/v1/<type>', 'argDesc' => '[type]');
$supportedArguments['zpp-places'] = array('niceName' => 'zpp-places', 'shortHelp' => 'area zpp: the places, <folder|snippet>:<name>,… (default snippet:predefined-snippet,folder:All,folder:ngfw-shared)', 'argDesc' => '[kind:name,...]');
$supportedArguments['cie-host'] = array('niceName' => 'cie-host', 'shortHelp' => 'area cie-ui: host of the Cloud Identity Engine pages of the region, e.g. directory-sync.de.apps.paloaltonetworks.com', 'argDesc' => '[host]');
$supportedArguments['cie-instance'] = array('niceName' => 'cie-instance', 'shortHelp' => 'area cie-ui: the value of instance= in the requests of the CIE page (optional)', 'argDesc' => '[id]');
$supportedArguments['debugapi'] = array('niceName' => 'DebugAPI', 'shortHelp' => 'prints API calls');
$supportedArguments['help'] = array('niceName' => 'help', 'shortHelp' => 'this message');
$usage = "php " . basename(__FILE__) . " in=scm-api://<TSG> [area=instances,dlp,dlp-ui,cie,cie-ui,iam] [dlp-host=<host>] [cie-host=<host>] [cie-instance=<id>] | area=config-pages [config-folder=<folder>] [config-type=addresses] | area=zpp [zpp-places=snippet:predefined-snippet,folder:All]";

$util = new UTIL("custom", $argv, $argc, __FILE__, $supportedArguments, $usage);
$util->utilInit();

/* @var PanSCMAPIConnector $connector */
$connector = $util->pan->connector;
if( !is_object($connector) || get_class($connector) !== "PanSCMAPIConnector" )
    derr("argument in=scm-api://<TSG> is required", null, FALSE);

$areas = isset(PH::$args['area']) ? array_filter(array_map('trim', explode(',', strtolower((string)PH::$args['area'])))) : array('instances', 'dlp', 'dlp-ui', 'cie', 'cie-ui', 'iam');
foreach( $areas as $a )
    if( !in_array($a, array('instances', 'dlp', 'dlp-ui', 'dlp-pages', 'config-pages', 'zpp', 'cie', 'cie-auth', 'cie-ui', 'iam'), TRUE) )
        derr("area=" . $a . ": instances, dlp, dlp-ui, dlp-pages, config-pages, zpp, cie, cie-ui or iam", null, FALSE);
$cieHost = isset(PH::$args['cie-host']) ? preg_replace('#^https?://#', '', rtrim((string)PH::$args['cie-host'], '/')) : '';
if( $cieHost !== '' && !preg_match('/^[A-Za-z0-9.-]{1,200}$/', $cieHost) )
    derr("cie-host: a host name", null, FALSE);
$cieInstance = isset(PH::$args['cie-instance']) ? (string)PH::$args['cie-instance'] : '';
// area=instances: label => id, the ids tried as instance= of the CIE pages
$cieCandidates = array();
if( $cieInstance !== '' && !preg_match('/^[A-Za-z0-9_-]{1,64}$/', $cieInstance) )
    derr("cie-instance: the id as the CIE page sends it (letters, digits)", null, FALSE);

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
$get = function( $url, array $headers = array(), $bearer = TRUE ) use ( $connector )
{
    // the token lives 15 minutes, a long area (config-pages of a big folder) runs longer: renewed before it runs out
    $connector->getAccessToken();
    $token = $connector->access_token;
    $ch = curl_init();
    curl_setopt($ch, CURLOPT_URL, $url);
    curl_setopt($ch, CURLOPT_HTTPHEADER, array_merge($bearer ? array("Authorization: Bearer " . $token) : array(), array("Accept: application/json"), $headers));
    // an answer that sends to a login page is not followed: it is the answer "no session"
    curl_setopt($ch, CURLOPT_FOLLOWLOCATION, FALSE);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, TRUE);
    curl_setopt($ch, CURLOPT_TIMEOUT, 60);
    if( isset(PH::$args['debugapi']) )
        PH::print_stdout("GET " . $url);
    $body = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    if( $body === FALSE )
        return array( 0, null, "curl: " . curl_error($ch) );
    if( $code >= 300 && $code < 400 )
        return array( $code, null, "redirect (to a login: no session)" );
    $json = json_decode($body, TRUE);
    if( !is_array($json) )
        return array( $code, null, "non-JSON answer (" . strlen($body) . " bytes)" );
    // an error answer: its text says why (a missing parameter, a role, ...) - no data of the tenant
    if( $code >= 400 )
    {
        $why = array();
        foreach( array('error', 'message', 'validation', 'detail', 'details', 'error_description') as $k )
            if( isset($json[$k]) )
                $why[] = $k . ": " . ( is_scalar($json[$k]) ? (string)$json[$k] : json_encode($json[$k]) );
        return array( $code, $json, substr( preg_replace('/[0-9]{8,}/', '<id>', implode(" | ", $why)), 0, 260 ) );
    }
    $isList = count($json) > 0 && array_keys($json) === range(0, count($json) - 1);
    $info = $isList || $json === array() ? "list: " . count($json) : "keys: " . implode(", ", array_slice(array_keys($json), 0, 6));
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
    PH::print_stdout(sprintf(" - %-6s %-58s HTTP %3d  %s", $area, $label, $r[0], $r[2]));
};

if( in_array('instances', $areas, TRUE) )
{
    PH::print_stdout("Subscription Service (" . $sase . "/subscription/v1/instances) - the product instances of the TSG");
    $r = $get($sase . "/subscription/v1/instances");
    $line('inst', 'instances', $r);
    $list = is_array($r[1]) ? ( isset($r[1]['items']) && is_array($r[1]['items']) ? $r[1]['items'] : ( isset($r[1]['data']) && is_array($r[1]['data']) ? $r[1]['data'] : $r[1] ) ) : array();
    if( $r[0] >= 200 && $r[0] < 300 && is_array($list) )
    {
        $isCie = function( $v ) { return is_string($v) && preg_match('/cie|directory[_ -]?sync|identity[_ -]?engine|cloud[_ -]?identity/i', $v); };
        $apps = array(); $fields = array(); $assocFields = array(); $assocApps = array(); $cie = null; $byApp = array();
        foreach( $list as $inst )
        {
            if( !is_array($inst) )
                continue;
            $fields += array_flip(array_keys($inst));
            $app = isset($inst['app_id']) && is_scalar($inst['app_id']) ? (string)$inst['app_id'] : '?';
            $apps[$app] = ( $apps[$app] ?? 0 ) + 1;
            $byApp[$app] = $inst;
            $candidates = array( $inst );
            foreach( isset($inst['associations']) && is_array($inst['associations']) ? $inst['associations'] : array() as $as )
                if( is_array($as) )
                {
                    $assocFields += array_flip(array_keys($as));
                    $aa = isset($as['app_id']) && is_scalar($as['app_id']) ? (string)$as['app_id'] : '?';
                    $assocApps[$aa] = ( $assocApps[$aa] ?? 0 ) + 1;
                    $candidates[] = $as;
                }
            foreach( $candidates as $c )
                if( $cie === null && ( $isCie($c['app_id'] ?? null) || $isCie($c['url'] ?? null) || $isCie($c['sku'] ?? null) ) )
                    $cie = $c;
        }
        ksort($apps); ksort($assocApps);
        PH::print_stdout("   products (app_id): " . implode(", ", array_map(function($k, $v){ return $k . " x" . $v; }, array_keys($apps), $apps)));
        PH::print_stdout("   fields of an instance: " . implode(", ", array_keys($fields)));
        // per product: region, platform region, the field names of its runtime attributes and the host its url names (no id)
        foreach( $list as $inst )
            if( is_array($inst) )
            {
                $val = function( $k ) use ( $inst ) { return isset($inst[$k]) && is_scalar($inst[$k]) && preg_match('/^[A-Za-z0-9 _.-]{1,60}$/', (string)$inst[$k]) ? (string)$inst[$k] : ( isset($inst[$k]) && $inst[$k] !== '' && $inst[$k] !== null ? '(set)' : '-' ); };
                $u = isset($inst['url']) && is_string($inst['url']) && $inst['url'] !== '' ? (string)parse_url( strpos($inst['url'], '://') === FALSE ? 'https://' . $inst['url'] : $inst['url'], PHP_URL_HOST ) : '';
                PH::print_stdout("   - " . str_pad($val('app_id'), 24) . " region " . str_pad($val('region'), 10) . " platform_region " . str_pad($val('platform_region'), 10)
                    . " runtime_attributes: " . ( is_array($inst['runtime_attributes'] ?? null) ? ( implode( ",", array_slice( array_filter( array_keys($inst['runtime_attributes']), 'is_string' ), 0, 30 ) ) ?: 'empty' ) : ( isset($inst['runtime_attributes']) ? gettype($inst['runtime_attributes']) : '-' ) )
                    . " | url host " . ( $u !== '' && preg_match('/^[A-Za-z0-9.-]{1,200}$/', $u) ? $u : ( isset($inst['url']) && $inst['url'] !== '' && $inst['url'] !== null ? '(not a host)' : '-' ) ) );
            }
        $uiHost = PanSCMAPIConnector::uiApiHostOfInstances( $r[1] );
        PH::print_stdout("   internal UI API host (runtime_attributes.paas_api_url): " . ( $uiHost !== null ? $uiHost : "not named by any instance" ));
        if( count($assocFields) > 0 )
        {
            PH::print_stdout("   fields of an association: " . implode(", ", array_keys($assocFields)));
            PH::print_stdout("   associated products (app_id): " . implode(", ", array_map(function($k, $v){ return $k . " x" . $v; }, array_keys($assocApps), $assocApps)));
        }
        if( $cie === null )
            PH::print_stdout("   Cloud Identity Engine: no instance / association recognised (see the products above)");
        else
        {
            $host = isset($cie['url']) && is_string($cie['url']) ? (string)parse_url( strpos($cie['url'], '://') === FALSE ? 'https://' . $cie['url'] : $cie['url'], PHP_URL_HOST ) : '';
            $id = null;
            foreach( array('tenant_id', 'instance_id', 'serial_number') as $k )
                if( $id === null && isset($cie[$k]) && is_scalar($cie[$k]) && (string)$cie[$k] !== '' )
                    $id = array( $k, (string)$cie[$k] );
            PH::print_stdout("   Cloud Identity Engine: found (app_id " . ( $cie['app_id'] ?? '?' ) . ") - region " . ( isset($cie['region']) && is_scalar($cie['region']) ? $cie['region'] : '?' )
                . ", host " . ( $host !== '' ? $host : 'not named' ) . ", its id in the field " . ( $id !== null ? $id[0] : 'not found' ) . " (not printed)");
            // for area=cie-ui, when not given. The instances name no URL of CIE: the host of the pages follows the region
            // ( directory-sync.<region>.apps.paloaltonetworks.com - seen for the region de; another region: cie-host= )
            $region = isset($cie['region']) && is_scalar($cie['region']) ? strtolower((string)$cie['region']) : '';
            if( $cieHost === '' && $host !== '' && preg_match('/^[A-Za-z0-9.-]{1,200}$/', $host) )
                $cieHost = $host;
            elseif( $cieHost === '' && preg_match('/^[a-z0-9-]{2,20}$/', $region) )
            {
                $cieHost = 'directory-sync.' . $region . '.apps.paloaltonetworks.com';
                PH::print_stdout("   host of the CIE pages, from the region: " . $cieHost . " (another one: cie-host=)");
            }
            // which id the pages send as instance= is not known: every id the instances name for CIE / for Strata Cloud
            // Manager is tried ( the field is printed, the value is not )
            foreach( array( 'directory_sync' => $cie, 'strata_cloud_manager' => isset($byApp['strata_cloud_manager']) ? $byApp['strata_cloud_manager'] : null ) as $app => $one )
                foreach( array('tenant_id', 'csp_tenant_id', 'serial_number') as $k )
                    if( is_array($one) && isset($one[$k]) && is_scalar($one[$k]) && preg_match('/^[A-Za-z0-9_-]{1,64}$/', (string)$one[$k]) && !in_array((string)$one[$k], $cieCandidates, TRUE) )
                        $cieCandidates[$app . '.' . $k] = (string)$one[$k];
        }
    }
    PH::print_stdout();
}

// cie-ui needs the host of the region (cie-host=, or the CIE instance area=instances found)
if( $cieHost === '' && in_array('cie-ui', $areas, TRUE) )
{
    PH::print_stdout("area cie-ui left out: no cie-host= and no Cloud Identity Engine instance found by area=instances");
    PH::print_stdout();
    $areas = array_values(array_diff($areas, array('cie-ui')));
}

if( in_array('dlp', $areas, TRUE) )
{
    PH::print_stdout("Enterprise DLP API v2 (https://" . $dlpHost . ")");
    foreach( array('data-patterns', 'data-profiles', 'data-filtering-profiles', 'dictionaries', 'document-types', 'edm-datasets', 'endpoint-policies', 'peripherals') as $ep )
        $line('dlp', $ep, $get("https://" . $dlpHost . "/v2/api/" . $ep . "?page=0&size=1"));
    $line('dlp', 'ocr', $get("https://" . $dlpHost . "/v2/api/ocr"));
    PH::print_stdout();
}

// area=config-pages: how a list of the configuration API of one folder behaves page by page (limit / offset) - the
// question: does a folder answer hold every object of its parent folders, or do pages without an order lose some
// (type=scm-export config-mode=leaf). Numbers and folder names only.
if( in_array('config-pages', $areas, TRUE) )
{
    $type = isset(PH::$args['config-type']) ? trim((string)PH::$args['config-type']) : 'addresses';
    $path = strpos($type, '/') === 0 ? $type : "/config/objects/v1/" . $type;
    if( !preg_match('#^/config/[a-z]+/v1/[a-z0-9-]+$#', $path) )
        derr("config-type: a list of the configuration API, e.g. addresses or /config/objects/v1/services", null, FALSE);
    $idOf = function( $e ) { return is_array($e) && isset($e['id']) && is_scalar($e['id']) ? (string)$e['id'] : json_encode($e); };
    $ownerOf = function( $e ) {
        if( isset($e['snippet']) && is_scalar($e['snippet']) && $e['snippet'] !== '' ) return 'snippet:' . $e['snippet'];
        if( isset($e['folder']) && is_scalar($e['folder']) && $e['folder'] !== '' ) return 'folder:' . $e['folder'];
        if( isset($e['device']) && is_scalar($e['device']) && $e['device'] !== '' ) return 'device:' . $e['device'];
        return '(no owner)';
    };
    $page = function( $query, $limit, $offset, $extra = '' ) use ( $get, $scm, $path ) {
        $r = $get($scm . $path . "?" . $query . "&limit=" . $limit . "&offset=" . $offset . $extra);
        $rows = is_array($r[1]) && isset($r[1]['data']) && is_array($r[1]['data']) ? $r[1]['data'] : null;
        $total = is_array($r[1]) && isset($r[1]['total']) && is_numeric($r[1]['total']) ? (int)$r[1]['total'] : null;
        return array( $r[0], $rows, $total, $r[2] );
    };
    // all pages one after the other; returns rows, total, one line per page, HTTP code and text of an error
    $sequential = function( $query, $limit, $extra = '' ) use ( $page, $idOf ) {
        $all = array(); $seen = array(); $total = null; $lines = array();
        for( $offset = 0, $n = 0; $n < 500; $n++ )
        {
            list( $code, $rows, $t, $text ) = $page($query, $limit, $offset, $extra);
            if( $rows === null )
            {
                $lines[] = "offset " . $offset . ": HTTP " . $code . " " . $text;
                return array( null, $total, $lines, $code, $text );
            }
            if( $t !== null )
                $total = $t;
            $new = 0;
            foreach( $rows as $e )
            {
                $all[] = $e;
                if( !isset($seen[$idOf($e)]) )
                    $new++;
                $seen[$idOf($e)] = 1;
            }
            $lines[] = sprintf("offset %6d: %5d rows, %5d with a new id", $offset, count($rows), $new);
            if( count($rows) == 0 || ( $total !== null && $offset + count($rows) >= $total ) || ( $total === null && count($rows) < $limit ) )
                break;
            $offset += count($rows);
        }
        return array( $all, $total, $lines, 200, '' );
    };
    $measure = function( $rows, $total ) use ( $idOf ) {
        if( $rows === null )
            return "no list";
        $ids = array(); $dup = 0;
        foreach( $rows as $e )
        {
            if( isset($ids[$idOf($e)]) )
                $dup++;
            $ids[$idOf($e)] = 1;
        }
        $missing = $total !== null ? max( 0, $total - count($ids) ) : null;
        return "rows " . count($rows) . " | distinct ids " . count($ids) . " | rows with an id seen before " . $dup . " | total " . ( $total === null ? '-' : $total )
            . " | missing (total - distinct) " . ( $missing === null ? '-' : $missing ) . ( $missing ? "   <== INCOMPLETE" : "" );
    };

    // the most complete list of a query: one page as big as the API allows, else pages in an order, else plain pages -
    // the first that holds as many distinct ids as "total" (or the one with the most)
    $complete = function( $query ) use ( $page, $sequential, $idOf ) {
        $tries = array();
        foreach( array(10000, 5000) as $limit )
        {
            list( $code, $rows, $total ) = $page($query, $limit, 0);
            if( $rows !== null )
                $tries[] = array( $rows, $total, 'one page limit=' . $limit );
        }
        foreach( array('&sort=name', '&sort=id', '') as $extra )
        {
            list( $rows, $total ) = $sequential($query, 200, $extra);
            if( $rows !== null )
                $tries[] = array( $rows, $total, 'pages limit=200' . ( $extra !== '' ? ' ' . ltrim($extra, '&') : '' ) );
        }
        $best = array( array(), null, 'no list' );
        $bestIds = -1;
        foreach( $tries as $t )
        {
            $ids = array();
            foreach( $t[0] as $e )
                $ids[$idOf($e)] = 1;
            if( count($ids) > $bestIds )
            {
                $best = $t;
                $bestIds = count($ids);
            }
            if( $t[1] !== null && count($ids) >= $t[1] )
                return $t;
        }
        return $best;
    };

    // the folders: parent chain of the folder measured
    $folders = $connector->getSCMResourceAll("/config/setup/v1/folders", 200);
    $byName = array();
    foreach( is_array($folders['data']) ? $folders['data'] : array() as $fo )
        if( isset($fo['name']) )
            $byName[$fo['name']] = $fo;
    $depth = function( $name ) use ( $byName ) {
        for( $d = 0; isset($byName[$name]['parent']) && $byName[$name]['parent'] !== '' && $d < 50; $d++ )
            $name = $byName[$name]['parent'];
        return $d;
    };
    $folder = isset(PH::$args['config-folder']) ? (string)PH::$args['config-folder'] : null;
    if( $folder === null )
    {
        $best = -1;
        foreach( $byName as $n => $fo )
            if( ( !isset($fo['type']) || $fo['type'] === 'container' ) && $depth($n) > $best )
            {
                $best = $depth($n);
                $folder = $n;
            }
    }
    if( $folder === null || !isset($byName[$folder]) )
        derr("config-folder: '" . $folder . "' is not a folder of the tenant (" . count($byName) . " folders)", null, FALSE);
    $chain = array();
    for( $n = $folder, $d = 0; isset($byName[$n]) && $d < 50; $n = $byName[$n]['parent'] ?? '', $d++ )
    {
        $chain[] = $n;
        if( !isset($byName[$n]['parent']) || $byName[$n]['parent'] === '' )
            break;
    }
    $q = "folder=" . rawurlencode($folder);
    PH::print_stdout("Configuration API - the pages of GET " . $path . "?folder=<folder> (numbers and folder names only)");
    PH::print_stdout("   folder: " . $folder . " | parents: " . implode(" <- ", array_slice($chain, 1)));

    // 1. the page size the API really uses
    foreach( array(1, 200, 1000, 5000, 10000) as $limit )
    {
        list( $code, $rows, $total, $text ) = $page($q, $limit, 0);
        PH::print_stdout(sprintf("   limit=%-6d HTTP %3d  rows %s | total %s%s", $limit, $code, $rows === null ? '-' : count($rows), $total === null ? '-' : $total, $rows === null ? " | " . $text : ""));
    }

    // 2. sequential pages, as the export reads them without parallel requests
    foreach( array(200, 1000) as $limit )
    {
        list( $rows, $total, $lines ) = $sequential($q, $limit);
        PH::print_stdout("   sequential pages, limit=" . $limit . ":");
        foreach( count($lines) > 12 ? array_merge(array_slice($lines, 0, 6), array("…"), array_slice($lines, -5)) : $lines as $l )
            PH::print_stdout("     " . $l);
        PH::print_stdout("     all pages: " . $measure($rows, $total));
    }

    // 3. parallel pages, exactly as type=scm-export reads (PanSCMAPIConnector::getSCMResourceAllParallel)
    foreach( array(200, 1000) as $limit )
    {
        $res = $connector->getSCMResourceAllParallel( array( 'x' => $path . "?" . $q ), $limit, 8 );
        $res = $res['x'];
        PH::print_stdout("   parallel pages (8 at a time), limit=" . $limit . ": " . ( $res['errors'] !== null ? "error HTTP " . $res['http_code'] : $measure($res['data'], $res['total']) ));
    }

    // 4. an order: does the API accept one, and are the pages complete with it
    foreach( array('&sort=name', '&sort=name,asc', '&sort=id', '&order_by=name', '&orderBy=name') as $extra )
    {
        list( $rows, $total, $lines, $code, $text ) = $sequential($q, 200, $extra);
        PH::print_stdout(sprintf("   sequential, limit=200, %-15s %s", ltrim($extra, '&') . ":", $rows === null ? "HTTP " . $code . " " . $text : $measure($rows, $total)));
    }

    // 5. per owner: objects of each parent folder / snippet in the answer of the folder against the direct query of the
    // owner (its own objects only) - both read the most complete way found
    list( $reference, $refTotal, $how ) = $complete($q);
    PH::print_stdout("   the most complete list of '" . $folder . "' (" . $how . "): " . $measure($reference, $refTotal)
        . ( $how === 'no list' ? "   <== ERROR: no answer (HTTP error - debugapi shows the requests) - the per owner check below is not valid" : "" ));
    $inFolder = array();
    $nameOwners = array();   // name => owner => objects with this name in the folder answer
    foreach( $reference !== null ? $reference : array() as $e )
    {
        $inFolder[$ownerOf($e)][$idOf($e)] = 1;
        if( isset($e['name']) && is_scalar($e['name']) )
        {
            $nameOwners[(string)$e['name']][$ownerOf($e)] = ( $nameOwners[(string)$e['name']][$ownerOf($e)] ?? 0 ) + 1;
        }
    }
    PH::print_stdout("   per owner: objects in that list against the direct query of the owner (read the same way):");
    $owners = array_keys($inFolder);
    foreach( $chain as $n )
        if( !in_array('folder:' . $n, $owners, TRUE) )
            $owners[] = 'folder:' . $n;
    sort($owners);
    foreach( $owners as $owner )
    {
        if( strpos($owner, 'folder:') !== 0 && strpos($owner, 'snippet:') !== 0 )
        {
            PH::print_stdout(sprintf("     %-50s in the folder answer %6d | no direct query", $owner, count($inFolder[$owner] ?? array())));
            continue;
        }
        list( $kind, $name ) = explode(':', $owner, 2);
        list( $rows, $total, $ownHow ) = $complete($kind . "=" . rawurlencode($name));
        $own = array();
        foreach( $rows !== null ? $rows : array() as $e )
            if( $ownerOf($e) === $owner )
                $own[$idOf($e)] = isset($e['name']) && is_scalar($e['name']) ? (string)$e['name'] : null;
        $missingObjects = array_diff_key($own, $inFolder[$owner] ?? array());
        $missing = count($missingObjects);
        // why missing: an object of the same name of another owner in the folder answer (the nearer scope shadows it)
        $shadowedBy = array();
        $unexplained = 0;
        foreach( $missingObjects as $mName )
        {
            $others = $mName !== null && isset($nameOwners[$mName]) ? array_diff_key($nameOwners[$mName], array($owner => 1)) : array();
            if( count($others) == 0 )
            {
                $unexplained++;
                continue;
            }
            foreach( $others as $o => $n )
                $shadowedBy[$o] = ( $shadowedBy[$o] ?? 0 ) + 1;
        }
        if( $ownHow === 'no list' )
        {
            PH::print_stdout(sprintf("     %-50s in the folder answer %6d | direct query: no answer (HTTP error - debugapi shows the requests)   <== ERROR", $owner, count($inFolder[$owner] ?? array())));
            continue;
        }
        PH::print_stdout(sprintf("     %-50s in the folder answer %6d | direct query: own %6d (answer total %s, %s) | own objects missing in the folder answer %6d%s",
            $owner, count($inFolder[$owner] ?? array()), count($own), $total === null ? '-' : $total, $ownHow, $missing, $missing ? "   <== MISSING" : ""));
        if( $missing > 0 )
        {
            arsort($shadowedBy);
            $by = array();
            foreach( $shadowedBy as $o => $n )
                $by[] = $o . " " . $n;
            PH::print_stdout(sprintf("       missing %d: same name in the folder answer of another owner %d%s | no object of the same name in the answer %d%s",
                $missing, $missing - $unexplained, count($by) ? " (" . implode(", ", $by) . ")" : "", $unexplained,
                $unexplained ? "   <== NOT EXPLAINED by a name" : ""));
        }
    }
    $ok['config-pages'] = 1;
    PH::print_stdout();
}

// area=zpp: the zone protection profiles of the configuration API per place - their names and the folder / snippet
// they belong to (is "best-practice" a predefined profile, and where is it kept); no values
if( in_array('zpp', $areas, TRUE) )
{
    PH::print_stdout("Zone protection profiles (" . $scm . "/config/network/v1/zone-protection-profiles)");
    $places = isset(PH::$args['zpp-places']) ? array_filter(array_map('trim', explode(',', (string)PH::$args['zpp-places'])))
        : array('snippet:predefined-snippet', 'folder:All', 'folder:ngfw-shared');
    $bestPractice = array();
    foreach( $places as $place )
    {
        if( !preg_match('/^(folder|snippet|device):(.{1,200})$/', $place, $m) )
            derr("zpp-places: <folder|snippet|device>:<name>, not '" . $place . "'", null, FALSE);
        $r = $get($scm . "/config/network/v1/zone-protection-profiles?" . $m[1] . "=" . rawurlencode($m[2]) . "&limit=500&offset=0");
        $line('zpp', $place, $r);
        $rows = is_array($r[1]) && isset($r[1]['data']) && is_array($r[1]['data']) ? $r[1]['data'] : array();
        foreach( $rows as $e )
        {
            if( !is_array($e) )
                continue;
            $owner = '(no owner)';
            foreach( array('snippet', 'folder', 'device') as $k )
                if( isset($e[$k]) && is_scalar($e[$k]) && $e[$k] !== '' )
                {
                    $owner = $k . ':' . $e[$k];
                    break;
                }
            $name = isset($e['name']) && is_scalar($e['name']) ? (string)$e['name'] : '(no name)';
            PH::print_stdout(sprintf("          %-48s %s", $name, $owner));
            if( $name === 'best-practice' )
                $bestPractice[$owner] = array_keys($e);
        }
    }
    // the snippets of the tenant (/config/setup/v1/snippets): is the snippet a profile names ("default") one of them -
    // pan-os-php loads an object of a snippet only when the snippet is in this list; name and type only
    $r = $get($scm . "/config/setup/v1/snippets?limit=500&offset=0");
    $line('zpp', "snippets (/config/setup/v1/snippets)", $r);
    $snips = is_array($r[1]) && isset($r[1]['data']) && is_array($r[1]['data']) ? $r[1]['data'] : array();
    foreach( $snips as $e )
        if( is_array($e) )
            PH::print_stdout(sprintf("          %-48s type: %s", isset($e['name']) && is_scalar($e['name']) ? (string)$e['name'] : '(no name)', isset($e['type']) && is_scalar($e['type']) ? (string)$e['type'] : '-'));
    PH::print_stdout(count($bestPractice) ? "   best-practice: " . implode('; ', array_map(function( $o, $k ) { return $o . " - fields: " . implode(', ', $k); }, array_keys($bestPractice), $bestPractice))
        : "   best-practice: in none of these answers");
    PH::print_stdout();
}

// area=dlp-pages: how the list of the data patterns of the public API behaves page by page - against the list of the
// API of the DLP pages (one answer). Numbers and field names only.
if( in_array('dlp-pages', $areas, TRUE) )
{
    PH::print_stdout("Enterprise DLP - the pages of GET /v2/api/data-patterns (numbers and field names only)");
    $idOf = function( $e ) { return is_array($e) && isset($e['id']) && is_scalar($e['id']) ? (string)$e['id'] : null; };
    $nameOf = function( $e ) { return is_array($e) && isset($e['name']) && is_scalar($e['name']) ? (string)$e['name'] : null; };
    $measure = function( array $rows ) use ( $idOf, $nameOf ) {
        $ids = array(); $byName = array(); $byId = array();
        foreach( $rows as $e )
        {
            $ids[(string)$idOf($e)] = 1;
            $byName[(string)$nameOf($e)][] = $e;
            $byId[(string)$idOf($e)][] = $e;
        }
        $diff = array(); $sameId = 0; $groups = 0;
        foreach( $byName as $g )
        {
            if( count($g) < 2 )
                continue;
            $groups++;
            if( $idOf($g[0]) === $idOf($g[1]) )
                $sameId++;
            foreach( array_unique(array_merge(array_keys($g[0]), array_keys($g[1]))) as $k )
                if( json_encode($g[0][$k] ?? null) !== json_encode($g[1][$k] ?? null) )
                    $diff[$k] = ( $diff[$k] ?? 0 ) + 1;
        }
        // rows with the same id: are they the same entry (identical) or different ones
        $idGroups = 0; $idIdentical = 0; $idDiff = array();
        foreach( $byId as $g )
        {
            if( count($g) < 2 )
                continue;
            $idGroups++;
            if( json_encode($g[0]) === json_encode($g[1]) )
                $idIdentical++;
            else
                foreach( array_unique(array_merge(array_keys($g[0]), array_keys($g[1]))) as $k )
                    if( json_encode($g[0][$k] ?? null) !== json_encode($g[1][$k] ?? null) )
                        $idDiff[$k] = ( $idDiff[$k] ?? 0 ) + 1;
        }
        arsort($diff); arsort($idDiff);
        return "rows " . count($rows) . " | distinct ids " . count($ids) . " | distinct names " . count($byName)
            . "\n      names with 2+ rows: " . $groups . " (of them the first two with the same id: " . $sameId . ") | fields that differ: " . json_encode(array_slice($diff, 0, 12, TRUE))
            . "\n      ids with 2+ rows: " . $idGroups . " (identical rows: " . $idIdentical . ") | fields that differ: " . json_encode(array_slice($idDiff, 0, 12, TRUE));
    };
    $base = "https://" . $dlpHost . "/v2/api/data-patterns";
    // 1. the size the API really uses
    foreach( array(1, 50, 100, 200, 500, 1000, 5000) as $size )
    {
        $r = $get($base . "?page=0&size=" . $size);
        $j = is_array($r[1]) ? $r[1] : array();
        PH::print_stdout(sprintf("   size=%-5d HTTP %3d  content %s | size %s | total_pages %s | total_elements %s | last %s", $size, $r[0], isset($j['content']) ? count($j['content']) : '-',
            isset($j['size']) ? $j['size'] : '-', isset($j['total_pages']) ? $j['total_pages'] : '-', isset($j['total_elements']) ? $j['total_elements'] : ( isset($j['totalElements']) ? $j['totalElements'] : '-' ),
            isset($j['last']) ? json_encode($j['last']) : '-'));
        if( $size == 1 && is_array($j) )
            PH::print_stdout("   fields of the answer: " . implode(", ", array_keys($j)) . ( isset($j['pageable']) && is_array($j['pageable']) ? " | pageable: " . json_encode($j['pageable']) : "" ));
    }
    // 2. page by page with size=200, as the export reads: what every page brings
    foreach( array(200, 100) as $size )
    {
        $all = array(); $seen = array();
        PH::print_stdout("   pages with size=" . $size . ":");
        for( $page = 0; $page < 40; $page++ )
        {
            $r = $get($base . "?page=" . $page . "&size=" . $size);
            $c = is_array($r[1]) && isset($r[1]['content']) && is_array($r[1]['content']) ? $r[1]['content'] : null;
            if( $c === null )
            {
                PH::print_stdout("     page " . $page . ": HTTP " . $r[0] . " " . $r[2]);
                break;
            }
            $new = 0;
            foreach( $c as $e )
            {
                $all[] = $e;
                if( !isset($seen[(string)$idOf($e)]) )
                    $new++;
                $seen[(string)$idOf($e)] = 1;
            }
            PH::print_stdout(sprintf("     page %2d: %3d rows, %3d with a new id | last %s | number %s", $page, count($c), $new, isset($r[1]['last']) ? json_encode($r[1]['last']) : '-', isset($r[1]['number']) ? $r[1]['number'] : '-'));
            if( count($c) == 0 )
                break;
        }
        PH::print_stdout("     all pages: " . $measure($all));
        if( $size == 200 )
            $v2ids = $seen;
        if( $size == 200 )
            $v2names = array_flip(array_filter(array_map($nameOf, $all), 'is_string'));
    }
    // 3. the list of the API of the DLP pages (one answer) against it
    $r = $get("https://" . $dlpHost . "/v1/api/data-pattern", array("client-name: dlp-micro-app", "service-name: prisma-access"));
    $v1 = is_array($r[1]) && isset($r[1]['resources']) && is_array($r[1]['resources']) ? $r[1]['resources'] : null;
    if( $v1 === null )
        PH::print_stdout("   /v1/api/data-pattern: HTTP " . $r[0] . " " . $r[2]);
    else
    {
        $inV2 = 0; $nameInV2 = 0;
        foreach( $v1 as $e )
        {
            $inV2 += isset($v2ids[(string)$idOf($e)]) ? 1 : 0;
            $nameInV2 += isset($v2names[(string)$nameOf($e)]) ? 1 : 0;
        }
        PH::print_stdout("   /v1/api/data-pattern (one answer): " . $measure($v1));
        PH::print_stdout("      of its " . count($v1) . " entries: " . $inV2 . " with an id the public pages (size=200) returned, " . $nameInV2 . " with a name they returned"
            . ( isset($r[1]['page']['total_elements']) ? " | it names a total of " . (int)$r[1]['page']['total_elements'] : "" ));
        $f1 = array(); $f2 = array();
        foreach( array_slice($v1, 0, 50) as $e )
            $f1 += array_flip(array_keys($e));
        foreach( array_slice($all, 0, 50) as $e )
            $f2 += is_array($e) ? array_flip(array_keys($e)) : array();
        PH::print_stdout("      fields of an entry, /v1: " . implode(", ", array_keys($f1)));
        PH::print_stdout("      fields of an entry, /v2: " . implode(", ", array_keys($f2)));
    }
    $ok['dlp-pages'] = 1;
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

// Cloud Identity Engine - authentication ( only when named ): the proxy of the Cloud Authentication Service on the API
// host, named by the Prisma Browser guide of pan.dev ( "Require an IdP authentication factor" ), not listed as an API
// of its own. Prints the HTTP code, counts and the NAMES of the fields - no value of the tenant.
if( in_array('cie-auth', $areas, TRUE) )
{
    PH::print_stdout("Cloud Identity Engine - authentication profiles / types (/cie/cas/v1, both API hosts are tried)");
    // the field names of an answer, as a tree: "a, b{c, d[]{e}}" - lists by their first entry
    $fields = function( $v, $depth = 0 ) use ( &$fields )
    {
        if( !is_array($v) || $depth > 6 )
            return "";
        if( $v === array() )
            return "[]";
        if( array_keys($v) === range(0, count($v) - 1) )
            return "[" . count($v) . "]" . ( is_array($v[0]) ? "{" . trim($fields($v[0], $depth + 1), "{}") . "}" : "" );
        $out = array();
        foreach( $v as $k => $x )
            $out[] = preg_replace('/[0-9]{8,}/', '<id>', (string)$k) . ( is_array($x) ? $fields($x, $depth + 1) : "" );
        return "{" . implode(", ", $out) . "}";
    };
    foreach( array($sase, $scm) as $base )
        foreach( array('auth-profiles', 'detailed-auth-profiles') as $ep )
        {
            $r = $get($base . "/cie/cas/v1/" . $ep);
            $line('cie-auth', $ep . "  " . preg_replace('#^https://#', '', $base), $r);
            if( $r[0] >= 200 && $r[0] < 300 && is_array($r[1]) )
                PH::print_stdout("          fields: " . substr($fields($r[1]), 0, 3000));
        }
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
            $line('cie', 'cloud-dug-definition/category (first domain)', $get($cieBase . "/cloud-dug-definition/category?useNormalizedAttrs=true&domain=" . rawurlencode($domain)));
        if( isset($domain) && $domain !== null )
            $line('cie', 'cloud-dug-definition/group (first domain)', $get($cieBase . "/cloud-dug-definition/group?useNormalizedAttrs=true&domain=" . rawurlencode($domain)));
        else
            PH::print_stdout(" - cie  cloud-dug-definition/group: no domain name found in the answer of domains - not asked");
        // the groups of a domain: POST cache-groups is a query (it reads). Which body the API wants and the form of its
        // answer are not in the documentation: several bodies, 5 entries each - printed: the form of the answer
        // (field names, types, sizes - no values; an object with many keys or keys that are no field names: its size only)
        if( isset($domain) && $domain !== null )
        {
            $shape = function( $v, $depth = 0 ) use ( &$shape ) {
                if( !is_array($v) )
                    return gettype($v);
                if( $v === array() )
                    return '[]';
                if( array_keys($v) === range(0, count($v) - 1) )
                    return '[' . count($v) . ' x ' . ( $depth >= 7 ? '…' : $shape($v[0], $depth + 1) ) . ']';
                $fieldNames = count($v) <= 25 && count(preg_grep('/^[A-Za-z_][A-Za-z0-9_ -]{0,39}$/', array_map('strval', array_keys($v)))) == count($v);
                if( !$fieldNames || $depth >= 7 )
                    return '{' . count($v) . ' keys}';
                $parts = array();
                foreach( $v as $k => $x )
                    $parts[] = $k . ':' . $shape($x, $depth + 1);
                return '{' . implode(', ', $parts) . '}';
            };
            $attrs = array('Common-Name', 'Distinguished Name', 'Unique Identifier');
            $bodies = array(
                'domain, attrs, useNormalizedAttrs, pageNum, pageSz' => array( 'domain' => $domain, 'attrs' => $attrs, 'useNormalizedAttrs' => 'True', 'pageNum' => 1, 'pageSz' => 5 ),
                'domain, useNormalizedAttrs, pageNum, pageSz' => array( 'domain' => $domain, 'useNormalizedAttrs' => 'True', 'pageNum' => 1, 'pageSz' => 5 ),
                'domain, pageNum, pageSz' => array( 'domain' => $domain, 'pageNum' => 1, 'pageSz' => 5 ),
                'domain' => array( 'domain' => $domain ),
                'domain, attrs, useNormalizedAttrs (bool), pageNum, pageSz' => array( 'domain' => $domain, 'attrs' => $attrs, 'useNormalizedAttrs' => TRUE, 'pageNum' => 1, 'pageSz' => 5 ),
            );
            foreach( array( 'cache-groups', 'cache-users' ) as $what )
                foreach( $bodies as $label => $body )
                {
                    if( $what === 'cache-users' && $label !== 'domain, pageNum, pageSz' )
                        continue;       // the users: one body, to know the form - never exported by default
                    $ch = curl_init();
                    curl_setopt($ch, CURLOPT_URL, $cieBase . "/" . $what);
                    curl_setopt($ch, CURLOPT_HTTPHEADER, array("Authorization: Bearer " . $token, "Accept: application/json", "Content-Type: application/json"));
                    curl_setopt($ch, CURLOPT_POST, 1);
                    curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body));
                    curl_setopt($ch, CURLOPT_RETURNTRANSFER, TRUE);
                    curl_setopt($ch, CURLOPT_TIMEOUT, 120);
                    $raw = curl_exec($ch);
                    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
                    $j = is_string($raw) ? json_decode($raw, TRUE) : null;
                    if( $code >= 400 && is_array($j) )
                    {
                        $why = array();
                        foreach( array('error', 'message', 'validation') as $k )
                            if( isset($j[$k]) )
                                $why[] = $k . ": " . ( is_scalar($j[$k]) ? (string)$j[$k] : json_encode($j[$k]) );
                        $info = substr( preg_replace('/[0-9]{8,}/', '<id>', str_replace($domain, '<domain>', implode(" | ", $why))), 0, 260 );
                    }
                    else
                        $info = is_array($j) ? $shape($j) : ( $raw === FALSE ? "curl: " . curl_error($ch) : "non-JSON answer (" . strlen((string)$raw) . " bytes)" );
                    PH::print_stdout(sprintf(" - %-6s POST %s {%s}", 'cie', $what, $label));
                    PH::print_stdout(sprintf("          HTTP %3d  %s", $code, substr($info, 0, 1500)));
                }
        }
    }
    PH::print_stdout();
}

if( in_array('cie-ui', $areas, TRUE) )
{
    PH::print_stdout("Cloud Identity Engine - the API of the CIE pages (https://" . $cieHost . "/api/v1, not documented)");
    $tsgId = preg_replace('/[^0-9]/', '', (string)$connector->apihost);
    $paths = array(
        'tenantId' => 'tenantId',
        'domain/status (directories)' => 'domain/status',
        'agent' => 'agent',
        'config (attributes)' => 'config',
        'authTypes' => 'authTypes',
        'profiles (authentication)' => 'profiles',
        'caChains' => 'caChains',
        'consumers (apps)' => 'consumers',
    );
    // the token as the SCM API takes it, as the internal UI API of SCM takes it, and with the headers the page sends
    $variants = array( 'bearer' => array( array(), TRUE ), 'x-auth-jwt' => array( array("x-auth-jwt: " . $token), FALSE ),
        'page' => array( array("Accept: application/json, text/plain, */*", "Origin: https://" . $cieHost, "Referer: https://" . $cieHost . "/"), TRUE ) );
    // instance=: the one given, each id area=instances found, none
    $instances = array();
    if( $cieInstance !== '' )
        $instances['cie-instance='] = '&instance=' . rawurlencode($cieInstance);
    foreach( $cieCandidates as $label => $id )
        if( $id !== $cieInstance )
            $instances[$label] = '&instance=' . rawurlencode($id);
    $instances['no instance'] = '';
    // 1. which instance and which way to send the token answer at all (one path)
    $works = null;
    foreach( $instances as $how => $inst )
        foreach( $variants as $variant => $v )
        {
            $r = $get("https://" . $cieHost . "/api/v1/tenantId?tsg_id=" . $tsgId . $inst, $v[0], $v[1]);
            $line('cie-ui', "tenantId [" . $variant . ", " . $how . "]", $r);
            if( $works === null && $r[0] >= 200 && $r[0] < 300 && $r[1] !== null )
                $works = array( $how, $inst, $variant, $v );
        }
    // 2. the other paths with it
    if( $works === null )
        PH::print_stdout("   no combination answered - the other paths are not asked");
    else
    {
        PH::print_stdout("   answered with: " . $works[2] . ", " . $works[0] . " - the other paths with it");
        foreach( $paths as $label => $path )
            if( $path !== 'tenantId' )
                $line('cie-ui', $label, $get("https://" . $cieHost . "/api/v1/" . $path . "?tsg_id=" . $tsgId . $works[1], $works[3][0], $works[3][1]));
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
    PH::print_stdout(sprintf(" %-9s %s", $a, isset($ok[$a === 'instances' ? 'inst' : $a]) ? $ok[$a === 'instances' ? 'inst' : $a] . " request(s) answered with HTTP 2xx - the service account token is accepted"
        : "no answer with HTTP 2xx (401 / redirect: the token is not accepted - cie-ui: the pages work with the session of the browser only; 403: the service account has no role for it; 404: other host / path; 406 / 400: see the text of the answer)"));
PH::print_stdout();
PH::print_stdout("************* END OF SCRIPT " . basename(__FILE__) . " ************");
PH::print_stdout();
