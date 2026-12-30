<?php
/**
 * ISC License
 *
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

class RULE_COMPARE extends UTIL
{
    public $ruleTypes = null;

    public function utilStart()
    {
        $this->supportedArguments = array();
        //PREDEFINED arguments:
        #$supportedArguments['in'] = array('niceName' => 'in', 'shortHelp' => 'in=filename.xml | api. ie: in=api://192.168.1.1 or in=api://0018CAEC3@panorama.company.com', 'argDesc' => '[filename]|[api://IP]|[api://serial@IP]');
        #$supportedArguments['out'] = array('niceName' => 'out', 'shortHelp' => 'output file to save config after changes. Only required when input is a file. ie: out=save-config.xml', 'argDesc' => '[filename]');

        $this->supportedArguments['help'] = array('niceName' => 'help', 'shortHelp' => 'this message');
        $this->supportedArguments['location'] = array('niceName' => 'Location', 'shortHelp' => 'specify if you want to limit your query to a VSYS/DG. By default location=shared for Panorama, =vsys1 for PANOS. ie: location=any or location=vsys2,vsys1', 'argDesc' => '=sub1[,sub2]');


        //YOUR OWN arguments if needed
        $this->supportedArguments['file1'] = array('niceName' => 'File1', 'shortHelp' => 'original PAN-OS XML configuration file');
        $this->supportedArguments['file2'] = array('niceName' => 'File2', 'shortHelp' => 'manipulate/optimised former orginal PAN-OS XML configuration file');

        $this->supportedArguments['resolvemode'] = array('niceName' => 'ResolveMode', 'shortHelp' => 'firewall (default): every rule is resolved for the firewalls of every device group / vsys it reaches, honouring same-name objects and ancestor-objects-take-precedence. rulelocation: previous behaviour, each rule resolved once at its own location', 'argDesc' => 'firewall|rulelocation');
        $this->supportedArguments['keepjsonfile1'] = array('niceName' => 'KeepJsonFile1', 'shortHelp' => 'do not delete JsonFile1 at end of script run');
        $this->supportedArguments['reusejsonfile1'] = array('niceName' => 'ReuseJsonFile1', 'shortHelp' => 'try to reuse an existing JsonFile1 which was not delete by a previous script run');

        $this->usageMsg = PH::boldText('USAGE: ') . "php " . basename(__FILE__) . " file1=original.xml file2=change_config.xml [resolveMode=firewall|rulelocation] [location=dg1,dg2] [keepJSONfile1] [reuseJSONfile1] [generateRuleHTMLFile]";



        $this->main();
    }

    public function main()
    {

        PH::processCliArgs();
        PH::print_stdout();
        PH::print_stdout();

        if( isset(PH::$args['help'] ) )
        {
            PH::print_stdout( $this->usageMsg );
            exit();
        }

        $ruleDiff = FALSE;


        $type = 'resolved';
        #$type = 'unresolved';

        $keepjsonfile1 = false;
        if( isset(PH::$args['keepjsonfile1'] ) )
            $keepjsonfile1 = true;
        $reusejsonfile1 = false;
        if( isset(PH::$args['reusejsonfile1'] ) )
            $reusejsonfile1 = true;
        $generateRuleHTMLfile = false;
        if( isset(PH::$args['generaterulehtmlfile'] ) )
            $generateRuleHTMLfile = true;

        $file1_name = PH::$args['file1'];
        $file2_name = PH::$args['file2'];

        $path1_parts = pathinfo($file1_name);
        $path2_parts = pathinfo($file2_name);


        $json_file1_name = PH::privateTempDir() . "/" . $path1_parts['filename'] . ".json";
        $json_file2_name = PH::privateTempDir() . "/" . $path2_parts['filename'] . ".json";

        ############################################################
        //check if file exists
        if( !file_exists($file1_name) )
            derr("cannot read configuration file '{$file1_name}''", null, FALSE);
        if( !file_exists($file2_name) )
            derr("cannot read configuration file '{$file2_name}''", null, FALSE);

        $resolveMode = 'firewall';
        if( isset(PH::$args['resolvemode']) )
            $resolveMode = strtolower(PH::$args['resolvemode']);
        if( $resolveMode != 'firewall' && $resolveMode != 'rulelocation' )
            derr("resolveMode='".$resolveMode."' not supported, use: firewall|rulelocation", null, FALSE);

        $locationFilter = null;
        if( isset(PH::$args['location']) && strtolower(PH::$args['location']) != 'any' )
            $locationFilter = explode(',', PH::$args['location']);

        if( $resolveMode == 'firewall' )
        {
            PH::print_stdout( " - resolveMode=firewall: rules are resolved for the firewalls of every device group / vsys they reach" );
            $file1 = null;
            $file2 = null;
            $array1 = $this->buildFirewallView( $file1_name, $locationFilter );
            $array2 = $this->buildFirewallView( $file2_name, $locationFilter );
        }
        else
        {
            ############################################################
            if( !$reusejsonfile1 )
            {
                $this->createJson( $file1_name, $json_file1_name);
            }
            else
                PH::print_stdout( "JSON file1 will be reuse" );


            ############################################################
            $this->createJson( $file2_name, $json_file2_name);

            ############################################################
            #$file1 = file_get_contents($file1_name);
            #$file2 = file_get_contents($file2_name);

            if( !file_exists($json_file1_name) || filesize($json_file1_name) === 0 )
                derr("cannot read JSON filename1 '{$json_file1_name}''", null, FALSE);

            PH::print_stdout("compare JSON filename1: " . $json_file1_name);
            PH::print_stdout("with    JSON filename2: " . $json_file2_name);


            $file1 = file_get_contents($json_file1_name);
            $file2 = file_get_contents($json_file2_name);

            $array1 = json_decode($file1, TRUE);
            $array2 = json_decode($file2, TRUE);
        }


        if( isset($array1['PANConf']) )
            $confType = 'PANConf';
        elseif( isset($array1['PanoramaConf']) )
            $confType = 'PanoramaConf';

        if( !isset($array1['PANConf']) && !isset($array2['PANConf']) )
        {
            if( !isset($array1['PanoramaConf']) && !isset($array2['PanoramaConf']) )
                derr("problems");
        }

        $finalArray = array();
        foreach( $array1[$confType] as $key1 => $tmpArray )
        {
            if( !isset($tmpArray['sub']) )
                continue;
            if( !isset($tmpArray['sub']['object']) )
                continue;

            $subName = $tmpArray['sub']['name'];

            $tmp1 = $tmpArray['sub']['object'];
            $tmp2 = $array2[$confType][$key1]['sub']['object'];
            foreach( $tmp1 as $key => $rule )
            {
                if( isset($tmp2[$key]) )
                    $rule2 = $tmp2[$key];
                else
                {
                    mwarning("SUB: '" . $subName . "' | RULE in jsonfile2 not found: " . $key, null, false);
                    continue;
                }



                $diff_src = array();
                $field = 'src_resolved_sum';
                if( isset($rule[$field]) && isset($rule2[$field]) )
                {
                    $src1 = $rule[$field][$type];
                    $src2 = $rule2[$field][$type];
                    $diff_src = $this->array_diff_recursive($src1, $src2);
                }


                $diff_dst = array();
                $field = 'dst_resolved_sum';
                if( isset($rule[$field]) && isset($rule2[$field]) )
                {
                    $dst1 = $rule[$field][$type];
                    $dst2 = $rule2[$field][$type];
                    $diff_dst = $this->array_diff_recursive($dst1, $dst2);
                }


                $diff_srv = array();
                $field = 'srv_resolved_sum';
                if( isset($rule[$field]) && isset($rule2[$field]) )
                {
                    $srv1 = $rule[$field];
                    $srv2 = $rule2[$field];
                    $diff_srv = $this->array_diff_recursive($srv1, $srv2);
                }

                $diff_from = array();
                $field = 'from';
                if( isset($rule[$field]) && isset($rule2[$field]) )
                {
                    $from1 = $rule[$field];
                    $from2 = $rule2[$field];
                    $diff_from = $this->array_diff_recursive($from1, $from2);
                }

                $diff_to = array();
                $field = 'to';
                if( isset($rule[$field]) && isset($rule2[$field]) )
                {
                    $to1 = $rule[$field];
                    $to2 = $rule2[$field];
                    $diff_to = $this->array_diff_recursive($to1, $to2);
                }

                if( !empty($diff_src) || !empty($diff_dst) || !empty($diff_srv) || !empty($diff_from) || !empty($diff_to) )
                {
                    $ruleDiff = TRUE;

                    PH::print_stdout("--------------------------------------------------");
                    PH::print_stdout("SUB: '" . $subName . "' | Rule diff found: '" . PH::boldText($key)."'");

                    $finalArray[$subName][$key] = array();
                    if( !empty($diff_src) )
                    {
                        $keyword = "source";
                        $compareArray = array();
                        PH::print_stdout( PH::boldText("  ".$keyword) );
                        $this->printArray($src1, $src2, $compareArray);
                        $finalArray[$subName][$key][$keyword] = $compareArray;
                    }

                    if( !empty($diff_dst) )
                    {
                        $keyword = "destination";
                        $compareArray = array();
                        PH::print_stdout( PH::boldText("  ".$keyword) );
                        $this->printArray($dst1, $dst2, $compareArray);
                        $finalArray[$subName][$key][$keyword] = $compareArray;
                    }

                    if( !empty($diff_srv) )
                    {
                        $keyword = "service";
                        $compareArray = array();
                        PH::print_stdout( PH::boldText("  ".$keyword) );
                        $this->printArray($srv1, $srv2, $compareArray);
                        $finalArray[$subName][$key][$keyword] = $compareArray;
                    }

                    if( !empty($diff_from) )
                    {
                        $keyword = "zone from";
                        $compareArray = array();
                        PH::print_stdout( PH::boldText("  ".$keyword) );
                        $this->printArray($from1, $from2, $compareArray);
                        $finalArray[$subName][$key][$keyword] = $compareArray;
                    }

                    if( !empty($diff_to) )
                    {
                        $keyword = "zone to";
                        $compareArray = array();
                        PH::print_stdout( PH::boldText("  ".$keyword) );
                        $this->printArray($to1, $to2, $compareArray);
                        $finalArray[$subName][$key][$keyword] = $compareArray;
                    }

                    if( $generateRuleHTMLfile )
                    {
                        PH::print_stdout( "create HTML file");
                        $this->generateRuleHTMLfile( $file1_name, $subName, $key );
                        $this->generateRuleHTMLfile( $file2_name, $subName, $key );
                    }
                }
            }
        }
        if( !$ruleDiff )
        {
            PH::print_stdout();
            PH::print_stdout();
            $text = "NO Rule diff for SOURCE / DESTINATION / SERVICE / zone FROM / zone TO";
            PH::print_stdout( PH::boldText($text) );
            $finalArray['info'] = $text;
            PH::print_stdout();
            PH::print_stdout();
        }
        else
        {
            $text = "Rule diff available | check details";
            $finalArray['info'] = $text;
        }



        PH::$JSON_TMP = array();
        if( PH::$shadow_json )
            PH::$JSON_OUT['rule-compare'] = $finalArray;

        //cleanup
        #if( !$keepjsonfile1 )
        #    unlink($json_file1_name);

        #unlink($json_file2_name);
        unset($file1);
        unset($file2);
        unset($array1);
        unset($array2);
    }

    /**
     * Loads a configuration and resolves every security rule for the firewalls of every device group
     * (Panorama) or vsys (firewall) it reaches: Shared + ancestor device groups + the device group itself.
     * Names are resolved by RuleCallContext::AddressResolveSummaryNEW() / ServiceResolveSummary() in that
     * location, i.e. with same-name objects and 'ancestor-objects-take-precedence' honoured.
     * Result has the structure of the JSON written by the 'rulelocation' mode, so the comparison is shared;
     * 'sub' is the device group / vsys whose firewalls are looked at, the rule key is "<rule location>/<pre|post>/<rule name>".
     */
    function buildFirewallView( $fileName, $locationFilter = null )
    {
        $xmlDoc = new DOMDocument();
        if( !$xmlDoc->load($fileName, XML_PARSE_BIG_LINES) )
            derr("error while reading xml config file '{$fileName}'", null, FALSE);

        $vsysNodes = DH::findXPath('/config/devices/entry/vsys', $xmlDoc);
        $isFirewall = ( $vsysNodes !== FALSE && $vsysNodes->length > 0 );

        $pan = $isFirewall ? new PANConf() : new PanoramaConf();
        PH::print_stdout( " - loading '{$fileName}' (" . get_class($pan) . ")" );
        $pan->load_from_domxml($xmlDoc);

        $confType = get_class($pan);
        $result = array( $confType => array() );

        $locations = $isFirewall ? $pan->getVirtualSystems() : $pan->getDeviceGroups();
        foreach( $locations as $location )
        {
            if( $locationFilter !== null && !in_array($location->name(), $locationFilter, TRUE) )
                continue;

            // rule locations reaching these firewalls, top down
            $ruleLevels = array();
            if( $isFirewall )
                $ruleLevels[] = $location;
            else
            {
                $chain = array();
                for( $dg = $location; $dg !== null; $dg = $dg->parentDeviceGroup )
                    $chain[] = $dg;
                $ruleLevels[] = $pan;
                foreach( array_reverse($chain) as $dg )
                    $ruleLevels[] = $dg;
            }

            $objects = array();
            foreach( $ruleLevels as $level )
            {
                if( !isset($level->securityRules) || $level->securityRules === null )
                    continue;

                $levelName = ( $level instanceof PanoramaConf ) ? 'shared' : $level->name();
                foreach( $level->securityRules->rules() as $rule )
                {
                    if( $isFirewall )
                        $key = $rule->name();
                    else
                        $key = $levelName . '/' . ($rule->isPostRule() ? 'post' : 'pre') . '/' . $rule->name();

                    $unresolved = array();
                    $entry = array();
                    $entry['src_resolved_sum']['resolved'] = RuleCallContext::AddressResolveSummaryNEW($rule, 'source', $unresolved, $location);
                    $entry['dst_resolved_sum']['resolved'] = RuleCallContext::AddressResolveSummaryNEW($rule, 'destination', $unresolved, $location);
                    $entry['srv_resolved_sum'] = RuleCallContext::ServiceResolveSummary($rule, $location);

                    foreach( array('from', 'to') as $zoneField )
                    {
                        $zones = array();
                        if( isset($rule->$zoneField) && $rule->$zoneField !== null )
                        {
                            if( $rule->$zoneField->isAny() )
                                $zones[] = 'any';
                            else
                                foreach( $rule->$zoneField->getAll() as $zone )
                                    $zones[] = $zone->name();
                        }
                        sort($zones);
                        $entry[$zoneField] = $zones;
                    }

                    $objects[$key] = $entry;
                }
            }

            $result[$confType][] = array( 'sub' => array( 'name' => $location->name(), 'object' => $objects ) );
        }

        return $result;
    }

    function array_diff_recursive($arr1, $arr2)
    {
        $outputDiff = [];

        foreach( $arr1 as $key => $value )
        {
            //if the key exists in the second array, recursively call this function
            //if it is an array, otherwise check if the value is in arr2
            if( array_key_exists($key, $arr2) )
            {
                if( is_array($value) )
                {
                    $recursiveDiff = array_diff_recursive($value, $arr2[$key]);

                    if( count($recursiveDiff) )
                    {
                        $outputDiff[$key] = $recursiveDiff;
                    }
                }
                else if( !in_array($value, $arr2) )
                {
                    $outputDiff[$key] = $value;
                }
            }
            //if the key is not in the second array, check if the value is in
            //the second array (this is a quirk of how array_diff works)
            else if( !in_array($value, $arr2) )
            {
                $outputDiff[$key] = $value;
            }
        }

        foreach( $arr2 as $key => $value )
        {
            //if the key exists in the second array, recursively call this function
            //if it is an array, otherwise check if the value is in arr2
            if( array_key_exists($key, $arr1) )
            {
                if( is_array($value) )
                {
                    $recursiveDiff = array_diff_recursive($value, $arr1[$key]);

                    if( count($recursiveDiff) )
                    {
                        $outputDiff[$key] = $recursiveDiff;
                    }
                }
                else if( !in_array($value, $arr1) )
                {
                    $outputDiff[$key] = $value;
                }
            }
            //if the key is not in the second array, check if the value is in
            //the second array (this is a quirk of how array_diff works)
            else if( !in_array($value, $arr1) )
            {
                $outputDiff[$key] = $value;
            }
        }

        return $outputDiff;

    }

    function checkArrayClean( $array1, $array2 )
    {
        foreach( $array1 as $key => $entry )
        {
            if( in_array($entry, $array2) )
                unset($array1[$key]);
        }

        return $array1;
    }

    function printArray($array1, $array2, &$compareArray)
    {
        $tmp1 = $this->checkArrayClean($array1, $array2);
        $tmp2 = $this->checkArrayClean($array2, $array1);

        if( !empty($tmp1) || !empty($tmp2))
        {
            PH::print_stdout("   * file1");
            #print_r($tmp1);
            foreach( $tmp1 as $entry )
            {
                PH::print_stdout("    - ".$entry);
                $compareArray['file1'][] = $entry;
            }
            if( empty($tmp1) )
                $compareArray['file1'] = array();
        }

        if( !empty($tmp2) || !empty($tmp1) )
        {
            PH::print_stdout("   * file2");
            #print_r($tmp2);
            foreach( $tmp2 as $entry )
            {
                PH::print_stdout("    - ".$entry);
                $compareArray['file2'][] = $entry;
            }
            if( empty($tmp2) )
                $compareArray['file2'] = array();
        }

        if( empty($tmp1) && empty($tmp2) )
        {
            PH::print_stdout("   only the order of information was different");
            $compareArray['file1'] = array();
            $compareArray['file2'] = array();
        }
    }

    function createJson( $file_name, $json_file_name)
    {
        $shadow_json = "shadow-json";
        // file names come from arguments: never unquoted into a shell command
        $cli = escapeshellarg( PHP_BINARY ) . " " . escapeshellarg( dirname(__FILE__) . "/../../utils/pan-os-php.php" ) . " type=rule 'actions=display:ResolveAddressSummary|ResolveServiceSummary' location=any " . escapeshellarg( "in=" . $file_name ) . " " . $shadow_json . " shadow-ignoreinvalidaddressobjects | tee " . escapeshellarg( $json_file_name );

        $this->executeCommand( $cli );

        PH::print_stdout();
    }

    function generateRuleHTMLfile( $file_name, $subName, $key )
    {
        $shadow_json = "";
        $spreadsheetFiletype = "html";
        // $subName (device-group / vsys) and $key (rule name) come from the configuration, the file name from an
        // argument: every argument quoted - before, a rule name with a ' ran what followed it as a command
        $cli = escapeshellarg( PHP_BINARY ) . " " . escapeshellarg( dirname(__FILE__) . "/../../utils/pan-os-php.php" ) . " type=rule "
            . escapeshellarg( "actions=exporttoexcel:".$file_name."_".$subName."_".$key.".".$spreadsheetFiletype.",ResolveAddressSummary|ResolveServiceSummary" )
            . " " . escapeshellarg( "location=".$subName ) . " " . escapeshellarg( "in=" . $file_name ) . " " . escapeshellarg( "filter=(name eq ".$key.")" )
            . $shadow_json . " shadow-ignoreinvalidaddressobjects";

        $this->executeCommand( $cli );

        PH::print_stdout();
    }

    function executeCommand( $cli )
    {
        PH::print_stdout(" - run command: '" . $cli . "'");
        PH::print_stdout();
        PH::print_stdout("     running this command will take some time");
        $retValue = null;
        exec($cli, $output, $retValue);
        foreach( $output as $line )
        {
            $string = '   ##  ';
            $string .= $line;
            #PH::print_stdout( $string );
        }

        if( $retValue != 0 )
            derr("CLI exit with error code '{$retValue}'");
    }
}