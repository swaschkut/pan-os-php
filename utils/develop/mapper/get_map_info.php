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
set_include_path( dirname(__FILE__) . '/../../../' . PATH_SEPARATOR . get_include_path() );
require_once("lib/pan_php_framework.php");
require_once("utils/lib/UTIL.php");

PH::print_stdout();
PH::print_stdout("***********************************************");
PH::print_stdout("*********** " . basename(__FILE__) . " UTILITY **************");
PH::print_stdout();

PH::print_stdout( "PAN-OS-PHP version: ".PH::frameworkVersion() );

$displayAttributeName = false;

$supportedArguments = Array();
$supportedArguments['in'] = Array('niceName' => 'in', 'shortHelp' => 'input file or api. ie: in=config.xml  or in=api://192.168.1.1 or in=api://0018CAEC3@panorama.company.com', 'argDesc' => '[filename]|[api://IP]|[api://serial@IP]');
$supportedArguments['out'] = Array('niceName' => 'out', 'shortHelp' => 'output file to save config after changes. Only required when input is a file. ie: out=save-config.xml', 'argDesc' => '[filename]');
$supportedArguments['debugapi'] = Array('niceName' => 'DebugAPI', 'shortHelp' => 'prints API calls when they happen');
$supportedArguments['help'] = Array('niceName' => 'help', 'shortHelp' => 'this message');
$supportedArguments['folder'] = Array('niceName' => 'folder', 'shortHelp' => 'folder information to store the files in');


$usageMsg = PH::boldText("USAGE: ")."php ".basename(__FILE__)." in=inputfile.xml ".
    "php ".basename(__FILE__)." help          : more help messages\n";
##############

$util = new UTIL( "custom", $argv, $argc, __FILE__, $supportedArguments, $usageMsg );
$util->utilInit();

##########################################
##########################################



#$util->load_config();
#$util->location_filter();

$pan = $util->pan;
$connector = $pan->connector;

if( isset(PH::$args['folder']) )
{
    $folder = PH::$args['folder'];
    if (!file_exists( $folder )  )
        mkdir($folder, 0777, TRUE);
}
else
    $folder = "";
########################################################################################################################

function DEBUGsaveDOMDocument( $node, $filename )
{
    if( $node != null )
    {
        $newdoc = new DOMDocument;
        $node = $newdoc->importNode($node, true);
        $newdoc->appendChild($node);

        $lineReturn = TRUE;
        $indentingXmlIncrement = 2;
        $indentingXml = 0;
        $xml = &DH::dom_to_xml($newdoc->documentElement, $indentingXml, $lineReturn, -1, $indentingXmlIncrement);

        file_put_contents($filename, $xml);

        #return $xml;
        #print $newdoc->saveXML($newdoc->documentElement);
    }

}

###########
#DISPLAY
###########


$query = '<show><routing><fib></fib></routing></show>';
PH::print_stdout("QUERY: ".$query);
$output = $connector->sendOpRequest($query);

#print(get_class($output));
#var_dump($output);
$res = DH::findFirstElement( "result", $output);
#DH::DEBUGprintDOMDocument($res);
DEBUGsaveDOMDocument($res, $folder."PANW_routing.xml");

###########

$query = '<show><interface>all</interface></show>';
PH::print_stdout("QUERY: ".$query);
$output = $connector->sendOpRequest($query);

$res = DH::findFirstElement( "result", $output);
#DH::DEBUGprintDOMDocument($res);
DEBUGsaveDOMDocument($res, $folder."PANW_interface.xml");

###########

$query = "<show><arp><entry name = 'all'/></arp></show>";
PH::print_stdout("QUERY: ".$query);
$output = $connector->sendOpRequest($query);

$res = DH::findFirstElement( "result", $output);
#DH::DEBUGprintDOMDocument($res);
DEBUGsaveDOMDocument($res, $folder."PANW_arp.xml");

#########§##

$query = '<show><mac>all</mac></show>';
PH::print_stdout("QUERY: ".$query);
$output = $connector->sendOpRequest($query);

$res = DH::findFirstElement( "result", $output);
#DH::DEBUGprintDOMDocument($res);
DEBUGsaveDOMDocument($res, $folder."PANW_mac.xml");

########################################################################################################################



PH::print_stdout();
PH::print_stdout("************* END OF SCRIPT " . basename(__FILE__) . " ************" );
PH::print_stdout();
########################################################################################################################
