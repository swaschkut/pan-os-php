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
 * scm_bp_checks.php
 *
 * Reads, read-only, the best practice checks of Strata Cloud Manager ( the list of the checks with their logic, and the
 * object model the checks see ) and writes them as the reference of pan-os-php:
 *
 *   lib/resources/scm/scm-bp-checks.json            the checks of the vendor ( id, name, texts, severity, object type,
 *                                                   fields, logic_expression = JsonLogic )
 *   lib/resources/scm/scm-bp-object-model.json.gz   objectSchemas / objectTypes / operators / dataTypes
 *
 * From a tenant ( the token of the service account ):
 *   php scm_bp_checks.php in=scm-api://<TSG> [bp-host=<host of the region>] [scm-release=<e.g. 2026.R4.3>] [outdir=<folder>]
 *
 * From answers saved with the browser ( developer tools, Network, "bp/metadata" and "customcheckcontent": save the
 * response; or a HAR file of the page ) - when the API refuses the service account:
 *   php scm_bp_checks.php checks-file=<metadata.json | page.har> [model-file=<customcheckcontent.json>] [scm-release=..] [outdir=..]
 *
 * Only the definition of the vendor is stored: not which checks the tenant excluded or failed, not its own checks,
 * nothing that names the tenant ( SCMBestPracticeChecks ). Without outdir= the files of the repository are written.
 */

set_include_path(dirname(__FILE__) . '/../../../../' . PATH_SEPARATOR . get_include_path());
require_once("lib/pan_php_framework.php");
require_once("utils/lib/UTIL.php");
require_once(dirname(__FILE__) . "/lib/SCMBestPracticeChecks.php");

PH::print_stdout();
PH::print_stdout("*********** " . basename(__FILE__) . " **************");
PH::print_stdout();

$supportedArguments = array();
$supportedArguments['in'] = array('niceName' => 'in', 'shortHelp' => 'in=scm-api://<TSG> - read from this tenant', 'argDesc' => 'scm-api://[TSG]');
$supportedArguments['bp-host'] = array('niceName' => 'bp-host', 'shortHelp' => 'host of the posture service of the region (default ' . SCMBestPracticeChecks::HOST_DEFAULT . ')', 'argDesc' => '[host]');
$supportedArguments['checks-file'] = array('niceName' => 'checks-file', 'shortHelp' => 'instead of in=: the saved answer of bp/metadata, or a HAR file that holds both answers', 'argDesc' => '[file]');
$supportedArguments['model-file'] = array('niceName' => 'model-file', 'shortHelp' => 'with checks-file=: the saved answer of customcheckcontent', 'argDesc' => '[file]');
$supportedArguments['scm-release'] = array('niceName' => 'scm-release', 'shortHelp' => 'the release of Strata Cloud Manager the answers are from (Cloud Management Version), stored with the files', 'argDesc' => '[release]');
$supportedArguments['outdir'] = array('niceName' => 'outdir', 'shortHelp' => 'folder of the two files (default: lib/resources/scm of this pan-os-php)', 'argDesc' => '[folder]');
$supportedArguments['debugapi'] = array('niceName' => 'DebugAPI', 'shortHelp' => 'prints API calls');
$supportedArguments['help'] = array('niceName' => 'help', 'shortHelp' => 'this message');
$usage = "php " . basename(__FILE__) . " in=scm-api://<TSG> [bp-host=<host>] | checks-file=<file> [model-file=<file>]   [scm-release=<release>] [outdir=<folder>]";

$fromFile = FALSE;
foreach( $argv as $a )
    if( strpos($a, 'checks-file=') === 0 )
        $fromFile = TRUE;

$identifiers = array();
$host = null;
if( $fromFile )
{
    PH::processCliArgs();
    foreach( PH::$args as $k => $v )
        if( !isset($supportedArguments[$k]) )
            derr("unsupported argument '" . $k . "' - " . $usage, null, FALSE);
    $read = function( $file ) {
        if( !is_file($file) )
            derr("file not found: " . $file, null, FALSE);
        $j = json_decode( (string)file_get_contents($file), TRUE );
        if( !is_array($j) )
            derr("no JSON: " . $file, null, FALSE);
        return $j;
    };
    $j = $read( PH::$args['checks-file'] );
    $checksAnswer = null; $modelAnswer = null;
    if( isset($j['log']['entries']) && is_array($j['log']['entries']) )
    {
        // a HAR file: the answers of the two requests
        foreach( $j['log']['entries'] as $e )
        {
            $url = isset($e['request']['url']) ? (string)$e['request']['url'] : '';
            $text = isset($e['response']['content']['text']) ? (string)$e['response']['content']['text'] : '';
            if( $text === '' || ( isset($e['request']['method']) && $e['request']['method'] !== 'GET' ) )
                continue;
            if( isset($e['response']['content']['encoding']) && $e['response']['content']['encoding'] === 'base64' )
                $text = (string)base64_decode($text);
            $path = (string)parse_url($url, PHP_URL_PATH);
            if( $checksAnswer === null && $path === '/spiffy/v2/bp/metadata' && strpos($url, 'location=All') !== FALSE )
            {
                $checksAnswer = json_decode($text, TRUE);
                $host = (string)parse_url($url, PHP_URL_HOST);
            }
            if( $modelAnswer === null && $path === '/spiffy/v5/customcheckcontent' )
                $modelAnswer = json_decode($text, TRUE);
        }
        if( !is_array($checksAnswer) )
            derr("the HAR file holds no answer of /spiffy/v2/bp/metadata with location=All", null, FALSE);
    }
    else
        $checksAnswer = $j;
    if( isset(PH::$args['model-file']) )
        $modelAnswer = $read( PH::$args['model-file'] );
}
else
{
    $util = new UTIL("custom", $argv, $argc, __FILE__, $supportedArguments, $usage);
    $util->utilInit();
    /* @var PanSCMAPIConnector $connector */
    $connector = $util->pan->connector;
    if( !is_object($connector) || get_class($connector) !== "PanSCMAPIConnector" )
        derr("argument in=scm-api://<TSG> (or checks-file=<file>) is required", null, FALSE);
    if( isset(PH::$args['debugapi']) )
        $connector->setShowApiCalls(TRUE);
    $host = isset(PH::$args['bp-host']) && PH::$args['bp-host'] !== '' ? preg_replace('#^https?://#', '', rtrim(PH::$args['bp-host'], '/')) : SCMBestPracticeChecks::HOST_DEFAULT;
    $connector->getAccessToken();
    $identifiers[] = preg_replace('/[^0-9]/', '', (string)$connector->apihost);
    $get = function( $path, $label ) use ( $connector, $host ) {
        $r = $connector->sendSCMAPIRequest( "GET", "https://" . $host . $path, false, FALSE, SCMBestPracticeChecks::headers( $connector->access_token ) );
        PH::print_stdout( sprintf( " - %-22s HTTP %3d", $label, $r['http_code'] ) . ( is_array($r['json']) ? "" : "  (no JSON answer)" ) );
        return $r['errors'] === null && $r['http_code'] >= 200 && $r['http_code'] < 300 && is_array($r['json']) ? $r['json'] : null;
    };
    $checksAnswer = $get( SCMBestPracticeChecks::CHECKS_PATH, 'bp/metadata' );
    $modelAnswer = $get( SCMBestPracticeChecks::MODEL_PATH, 'customcheckcontent' );
    if( $checksAnswer === null )
        derr("the checks could not be read from " . $host . " with the service account (another region: bp-host=). The answers saved with the browser work too: checks-file=<file> [model-file=<file>]", null, FALSE);
}

$dir = isset(PH::$args['outdir']) && PH::$args['outdir'] !== '' ? rtrim(PH::$args['outdir'], '/') : dirname(__FILE__) . '/../../../../lib/resources/scm';
if( !is_dir($dir) )
    derr("folder not found: " . $dir, null, FALSE);
$res = SCMBestPracticeChecks::write( $checksAnswer, $modelAnswer, $dir, array( 'host' => $host, 'scm_release' => isset(PH::$args['scm-release']) ? (string)PH::$args['scm-release'] : null ), $identifiers );
if( isset($res['error']) )
    derr( $res['error'], null, FALSE );

PH::print_stdout( " * " . $res['checks'] . " check(s) of the vendor stored" . ( $res['custom'] > 0 ? " | " . $res['custom'] . " check(s) of the tenant not stored" : "" )
    . ( $res['object_types'] !== null ? " | object model: " . $res['object_types'] . " object type(s)" : " | object model: not read - the file was left as it is" ) );
if( count($res['dropped']) > 0 )
    PH::print_stdout( " * fields of the answer that are not known and were not stored: " . implode(", ", $res['dropped']) . " (SCMBestPracticeChecks::CHECK_FIELDS)" );
foreach( $res['files'] as $f )
    PH::print_stdout( " * written: " . $f );
PH::print_stdout( " * not stored: the state of the tenant (excluded / failed checks, actions, object limits) and its own checks" );

PH::print_stdout();
PH::print_stdout("************* END OF SCRIPT " . basename(__FILE__) . " ************");
PH::print_stdout();
