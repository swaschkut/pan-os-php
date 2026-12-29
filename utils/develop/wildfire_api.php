<?php
/**
 * ISC License
 *
 * Copyright (c) 2014-2018, Palo Alto Networks Inc.
 * Copyright (c) 2019, Palo Alto Networks Inc.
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

// the repository root on the include path: the script also starts from another folder and without include_path in php.ini
set_include_path( dirname(__FILE__) . '/../../' . PATH_SEPARATOR . get_include_path() );
require_once("lib/pan_php_framework.php");
require_once ( "utils/lib/UTIL.php");

PH::print_stdout();
PH::print_stdout("***********************************************");
PH::print_stdout("*********** " . basename(__FILE__) . " UTILITY **************");
PH::print_stdout();

PH::print_stdout( "PAN-OS-PHP version: ".PH::frameworkVersion() );

$displayAttributeName = false;

$supportedArguments = Array();
$supportedArguments['in'] = Array('niceName' => 'in', 'shortHelp' => 'input file or api. ie: in=config.xml  or in=api://192.168.1.1 or in=api://0018CAEC3@panorama.company.com', 'argDesc' => '[filename]|[api://IP]|[api://serial@IP]');
$supportedArguments['out'] = Array('niceName' => 'out', 'shortHelp' => 'output file to save config after changes. Only required when input is a file. ie: out=save-config.xml', 'argDesc' => '[filename]');
$supportedArguments['hash'] = Array('niceName' => 'out', 'shortHelp' => 'hash of the sample part, md5 / sha-2546', 'argDesc' => '[hash]');
$supportedArguments['file'] = Array('niceName' => 'out', 'shortHelp' => 'file for upload to wildfire cloud for Sandbox check - actual only local file support', 'argDesc' => '[file]');
$supportedArguments['debugapi'] = Array('niceName' => 'DebugAPI', 'shortHelp' => 'prints API calls when they happen');
$supportedArguments['help'] = Array('niceName' => 'help', 'shortHelp' => 'this message');


$usageMsg = PH::boldText("USAGE: ")."php ".basename(__FILE__)." in=inputfile.xml ".
    "php ".basename(__FILE__)." help          : more help messages\n";
##############

#$util = new UTIL( "custom", $argv, $argc, __FILE__, $supportedArguments, $usageMsg );
#$util->utilInit();

##########################################
##########################################

#$util->load_config();
#$util->location_filter();

#$pan = $util->pan;
#$connector = $pan->connector;


########################################################################################################################

$url_wildfire = "wildfire.paloaltonetworks.com";
$apiKey = "dummy";

########################################################################################################################
#function
function curl_wildfire_api( $hash )
{
    global $url_wildfire;
    global $apiKey;

    $url = "https://".$url_wildfire."/publicapi/get/report";


    $curl = curl_init();
    curl_setopt_array($curl, array(
        CURLOPT_URL => $url,
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST => false
        //CURLOPT_FOLLOWLOCATION => TRUE,
        //CURLOPT_VERBOSE => TRUE
    ));
    $response = curl_exec($curl);

    #curl -F 'hash=fb1496de38972e247c3407541bc4e81c2be912bd9e3f13b11d71736e9d338c8a' -F 'apikey=APIKEY' -F 'format=xml' 'https://wildfire.paloaltonetworks.com/publicapi/get/report'
}


########################################################################################################################
#$util->save_our_work();

PH::print_stdout();
PH::print_stdout("************* END OF SCRIPT " . basename(__FILE__) . " ************" );
PH::print_stdout();
########################################################################################################################
