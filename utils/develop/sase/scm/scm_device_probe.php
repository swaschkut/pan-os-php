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
 * scm_device_probe.php
 *
 * Read-only: the device list of Strata Cloud Manager ( GET /config/setup/v1/devices ) can hold fewer firewalls than the
 * folder list. Asks for the ones it leaves out one by one, in other ways, and prints which way gives them with their
 * software version (SCMDeviceProbe::QUERIES). The output holds no name, no tenant and only the last four digits of a serial.
 *
 * pan-os-php type=scm-device-probe in=scm-api://<TSG> [max=20] [debugapi]
 */
set_include_path(dirname(__FILE__) . '/../../../../' . PATH_SEPARATOR . get_include_path());
require_once("lib/pan_php_framework.php");
require_once("utils/lib/UTIL.php");
require_once(dirname(__FILE__) . "/lib/SCMDeviceProbe.php");

PH::print_stdout();
PH::print_stdout("*********** " . basename(__FILE__) . " **************");
PH::print_stdout();

$supportedArguments = array();
$supportedArguments['in'] = array('niceName' => 'in', 'shortHelp' => 'in=scm-api://<TSG>', 'argDesc' => 'scm-api://[TSG]');
$supportedArguments['max'] = array('niceName' => 'max', 'shortHelp' => 'how many of the firewalls the device list leaves out are asked for one by one (default 20)', 'argDesc' => 'N');
$supportedArguments['debugapi'] = array('niceName' => 'DebugAPI', 'shortHelp' => 'prints API calls (with ids and serials)');
$supportedArguments['help'] = array('niceName' => 'help', 'shortHelp' => 'this message');
$usage = "php " . basename(__FILE__) . " in=scm-api://<TSG> [max=20]";

$util = new UTIL("custom", $argv, $argc, __FILE__, $supportedArguments, $usage);
$util->utilInit();

/* @var PanSCMAPIConnector $connector */
$connector = $util->pan->connector;
if( !is_object($connector) || get_class($connector) !== "PanSCMAPIConnector" )
    derr("argument in=scm-api://<TSG> is required", null, FALSE);
if( isset(PH::$args['debugapi']) )
    $connector->setShowApiCalls(TRUE);
$max = 20;
if( isset(PH::$args['max']) )
{
    if( !is_string(PH::$args['max']) || !preg_match('/^[0-9]{1,4}$/', PH::$args['max']) )
        derr("max: a number", null, FALSE);
    $max = (int)PH::$args['max'];
}

try
{
    $result = ( new SCMDeviceProbe( $connector ) )->run( $max );
}
catch( Exception $e )
{
    derr($e->getMessage(), null, FALSE);
}
foreach( SCMDeviceProbe::text( $result ) as $line )
    PH::print_stdout(" " . $line);

PH::print_stdout();
PH::print_stdout("************* END OF SCRIPT " . basename(__FILE__) . " ************");
PH::print_stdout();
