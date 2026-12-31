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

class RuleCallContext extends CallContext
{
    // set by actions while they run ( declared: PHP 8.2 deprecates properties created on the fly )
    public $cache;
    public $cachedIPmapping;
    public $dn;
    public $end;
    public $justthese;
    public $ldapbind;
    public $ldapconn;
    public $numCount;
    public $postCache;
    public $preCache;


    public static $commonActionFunctions = array();
    public static $supportedActions = array();

    public $fields;
    /** ruleFieldValue(): enclose() gives the value itself (string / list of strings) instead of an HTML cell */
    private $encloseRaw = FALSE;
    public $ruleList;
    public $cachedList;

    public $mergeArray;
    public $newdoc;
    public $rule;

    public $lines;
    public $count;

    static public function prepareSupportedActions()
    {
        $tmpArgs = array();
        foreach( self::$supportedActions as &$arg )
        {
            $tmpArgs[strtolower($arg['name'])] = $arg;
        }
        ksort($tmpArgs);
        self::$supportedActions = $tmpArgs;
    }

    public function addRuleToMergedApiChange($setValue)
    {
        $rule = $this->object;

        if( !isset($this->mergeArray) )
            $this->mergeArray = array();

        $mergeArray = &$this->mergeArray;
        $panoramaMode = $this->baseObject->isPanorama();
        $subSystem = $this->subSystem;


        // the element of the rule base of this rule type ( security, nat, decryption, default-security-rules, … ) - before
        // a fixed list of security / nat / defaultsecurity: "Undefined array key DecryptionRule" for every other type
        $type = $rule->owner->getStoreXpathName();

        if( !$panoramaMode )
        {
            $mergeArray[$subSystem->name()][$type][$rule->name()] = $setValue;
            return;
        }

        $ruleLocation = 'pre-rulebase';
        if( $rule->isPostRule() )
            $ruleLocation = 'post-rulebase';

        if( $rule->owner->owner->isPanorama() )
            $mergeArray['shared'][$ruleLocation][$type][$rule->name()] = $setValue;
        else
            $mergeArray[$subSystem->name()][$ruleLocation][$type][$rule->name()] = $setValue;
    }

    public function addRuleToMergedApiChange2($rule, $setValue)
    {
        #$rule = $this->object;

        if( !isset($this->mergeArray) )
            $this->mergeArray = array();

        $mergeArray = &$this->mergeArray;
        $panoramaMode = $this->baseObject->isPanorama();
        $subSystem = $this->subSystem;


        // the element of the rule base of this rule type ( security, nat, decryption, default-security-rules, … ) - before
        // a fixed list of security / nat / defaultsecurity: "Undefined array key DecryptionRule" for every other type
        $type = $rule->owner->getStoreXpathName();

        if( !$panoramaMode )
        {
            $mergeArray[$subSystem->name()][$type][$rule->name()] = $setValue;
            return;
        }

        $ruleLocation = 'pre-rulebase';
        if( $rule->isPostRule() )
            $ruleLocation = 'post-rulebase';

        if( $rule->owner->owner->isPanorama() )
            $mergeArray['shared'][$ruleLocation][$type][$rule->name()] = $setValue;
        else
            $mergeArray[$subSystem->name()][$ruleLocation][$type][$rule->name()] = $setValue;
    }


    public function generateRuleMergedApiChangeString($forSharedRules = FALSE)
    {

        if( !isset($this->mergeArray) )
            return null;

        $mergeArray = &$this->mergeArray;

        if( count($mergeArray) < 1 )
            return null;

        if( $this->baseObject->isPanorama() )
        {
            $strPointer = '';

            if( $forSharedRules && !isset($mergeArray['shared']) )
                return null;

            foreach( $mergeArray as $subSystemName => &$locations )
            {
                if( $subSystemName == 'shared' )
                {
                    if( !$forSharedRules )
                        continue;
                }
                else
                {
                    if( $forSharedRules )
                        continue;
                }

                if( !$forSharedRules )
                    $strPointer .= "<entry name=\"" . PH::panosphp_htmlspecialchars( $subSystemName ) . "\">";

                foreach( $locations as $locationName => &$types )
                {
                    $strPointer .= "<{$locationName}>";

                    foreach( $types as $typeName => &$rules )
                    {
                        $strPointer .= "<{$typeName}><rules>\n";

                        foreach( $rules as $ruleName => $xmlValue )
                        {
                            $strPointer .= "<entry name=\"" . PH::panosphp_htmlspecialchars( $ruleName ) . "\">{$xmlValue}</entry>\n";
                        }

                        $strPointer .= "</rules></{$typeName}>\n";
                    }

                    $strPointer .= "</{$locationName}>";
                }

                if( !$forSharedRules )
                    $strPointer .= "</entry>";
            }

            if( $forSharedRules )
                return $strPointer;

            if( strlen($strPointer) < 1 )
                return null;

            return '<device-group>' . $strPointer . '</device-group>';
        }
        elseif( !$forSharedRules )
        {
            if( count($mergeArray) < 1 )
                return null;

            $xml = '<vsys>';
            foreach( $mergeArray as $subSystemName => &$types )
            {
                $xml .= "<entry name=\"" . PH::panosphp_htmlspecialchars( $subSystemName ) . "\"><rulebase>";

                foreach( $types as $typeName => &$rules )
                {
                    $xml .= "<{$typeName}><rules>\n";

                    foreach( $rules as $ruleName => $xmlValue )
                    {
                        $xml .= "<entry name=\"" . PH::panosphp_htmlspecialchars( $ruleName ) . "\">{$xmlValue}</entry>\n";
                    }

                    $xml .= "</rules></{$typeName}>\n";
                }

                $xml .= "</rulebase></entry>";
            }
            $xml .= '</vsys>';

            return $xml;
        }
        return null;
    }

    public function doBundled_API_Call()
    {
        $setString = $this->generateRuleMergedApiChangeString(TRUE);
        if( $setString !== null )
        {
            $text = $this->padding . ' - sending API call for SHARED... ';
            if( $this->connector->isAPI() )
                $this->connector->sendSetRequest('/config/shared', $setString);

            PH::print_stdout( $text );
        }
        $setString = $this->generateRuleMergedApiChangeString(FALSE);
        if( $setString !== null )
        {
            $text = $this->padding . ' - sending API call for Device-Groups/VSYS... ';
            if( $this->connector->isAPI() )
                $this->connector->sendSetRequest("/config/devices/entry[@name='localhost.localdomain']", $setString);

            PH::print_stdout( $text );
        }
    }

    public function clearPolicyAppUsageDATA_doBundled_API_Call($uuid_array)
    {
        if( $this->connector->info_PANOS_version_int >= 90 )
        {
            $cmd = '<clear><policy-app-usage-data>';
            foreach( $uuid_array as $uuid )
            {
                $cmd .= '<ruleuuid>' . $uuid . '</ruleuuid>';
            }
            $cmd .= '</policy-app-usage-data></clear>';
            if( $this->connector->isAPI() )
                $res = $this->connector->sendOpRequest($cmd, TRUE);
            ///api/?type=op&cmd=<clear><policy-app-usage-data><ruleuuid></ruleuuid></policy-app-usage-data></clear>
        }
        else
        {
            PH::print_stdout("  PAN-OS version must be 9.0 or higher" );
        }
    }

    private function enclose($value, $nowrap = TRUE)
    {
        $output = '';

        if( $this->encloseRaw )
        {
            if( is_array($value) )
            {
                $list = array();
                foreach( $value as $subValue )
                {
                    if( is_string($subValue) || is_numeric($subValue) )
                        $list[] = (string)$subValue;
                    elseif( is_object($subValue) )
                        $list[] = $subValue->name();
                }
                return $list;
            }
            if( is_string($value) || is_numeric($value) )
                return (string)$value;
            return '';
        }

        if( is_string($value) )
            $output = PH::panosphp_htmlspecialchars($value);
        elseif( is_array($value) )
        {
            $output = '';
            $first = TRUE;
            foreach( $value as $subValue )
            {
                if( !$first )
                {
                    $output .= '<br />';
                }
                else
                    $first = FALSE;

                if( is_string($subValue) || is_numeric($subValue) )
                    $output .= PH::panosphp_htmlspecialchars($subValue);
                elseif( is_object($subValue) )
                    $output .= PH::panosphp_htmlspecialchars($subValue->name());
                else
                    $output .= "";
            }
        }
        elseif( is_numeric($value) )
            $output = PH::panosphp_htmlspecialchars(strval($value));
        // a field that is not set ( e.g. the decryption type of a decryption rule without <type> ): an empty cell -
        // before: "get_class(): Argument #1 ($object) must be of type object, null given", the export stopped
        elseif( $value === null )
            $output = '';
        elseif( is_bool($value) )
            $output = $value ? 'yes' : 'no';
        elseif( is_object($value) && method_exists($value, 'name') )
            $output = PH::panosphp_htmlspecialchars($value->name());
        else
            derr('ExportToExcel enclose() - unsupported value of type: ' . get_debug_type($value), null, FALSE);


        if( $nowrap )
            return '<td style="white-space: nowrap">' . $output . '</td>';

        return "<td>{$output}</td>";
    }

    /**
     * @param Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|PbfRule|QoSRule|DoSRule $rule
     * @param $fieldName
     * @return string
     */
    /**
     * the value of a field of a rule as data (string or list of strings) - the same field logic as
     * ruleFieldHtmlExport(), without the HTML cell (merger report as JSON, exportToExcel and the report as HTML from
     * the same values)
     * @return string|string[]
     */
    public function ruleFieldValue($rule, $fieldName, $rule_hitcount_array = array(), $sp_best_practice = false, $sp_visibility = false, $sp_adoption = false)
    {
        $this->encloseRaw = TRUE;
        try
        {
            $v = $this->ruleFieldHtmlExport($rule, $fieldName, TRUE, $rule_hitcount_array, $sp_best_practice, $sp_visibility, $sp_adoption);
        }
        finally
        {
            $this->encloseRaw = FALSE;
        }
        return $v === null ? '' : $v;
    }

    /**
     * the columns of exportToExcel / exportToHtml a rule of this type can never fill in this kind of configuration - not the
     * ones that are only empty here ( schedule, … ), nor a field of the type the export does not read
     * @return string[]
     */
    public function columnsNeverApplying( $rule ): array
    {
        $columns = array();
        if( !$rule->isNatRule() )
            array_push( $columns, 'nat_rule_type', 'dst_interface', 'snat_type', 'snat_address', 'snat_address_resolved_sum', 'snat_interface', 'bidir_nat',
                'dnat_type', 'dnat_host', 'dnat_host_resolved_sum', 'dnat_port', 'dnat_distribution' );
        if( !$rule->isDecryptionRule() )
            array_push( $columns, 'decryption_rule_type', 'decryption-certificate', 'certificate-not-valid-before', 'certificate-not-valid-after' );
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            array_push( $columns, 'security-profile', 'virus-profile', 'spyware-profile', 'vulnerability-profile', 'url-filtering-profile', 'file-blocking-profile',
                'wildfire-analysis-profile', 'data-filtering-profile', 'dns-security-profile', 'virus-and-wildfire-analysis-profile' );
        // pre / post rules and targets: Panorama; SCM has pre / post rules, but no target ( rule schemas of its API )
        if( $this->deviceType === 'firewall' )
            array_push( $columns, 'rulebase', 'target' );
        elseif( $this->deviceType === 'scm' )
        {
            $columns[] = 'target';
            // the rule schemas of SCM: group_tag of application override and authentication rules only
            if( !$rule->isAppOverrideRule() && !( $rule instanceof AuthenticationRule ) )
                $columns[] = 'grouptag';
        }
        return $columns;
    }

    /** a field value of ruleFieldValue() as the HTML cell ruleFieldHtmlExport() gives */
    public function htmlCell($value, $nowrap = TRUE)
    {
        return $this->enclose($value, $nowrap);
    }

    public function ruleFieldHtmlExport($rule, $fieldName, $wrap = TRUE, $rule_hitcount_array = array(), $sp_best_practice = false, $sp_visibility = false, $sp_adoption = false)
    {
        $bp_text_yes = "yes";
        $bp_text_no = "no";
        $bp_NOT_sign = " | **NOT BP**";
        $visibility_NOT_sign = " | **NOT VISIBILITY**";
        $adoption_NOT_sign = " | **NOT ADOPTION**";

        if( $fieldName == 'ID' )
        {
            //already added outside
            return;
        }
        if( $fieldName == 'location' )
        {
            if( $rule->owner->owner->isPanorama() || $rule->owner->owner->isFirewall() )
                return self::enclose('shared');
            return self::enclose($rule->owner->owner->name(), $wrap);
        }

        if( $fieldName == 'rulebase' )
        {
            $string = "";
            if( $rule->isPreRule() )
                $string = "pre";
            elseif( $rule->isPostRule() )
                $string = "post";

            return self::enclose($string, $wrap);
        }

        if( $fieldName == 'name' )
            return self::enclose($rule->name(), $wrap);

        if( $fieldName == 'description' )
            return self::enclose($rule->description(), $wrap);

        if( $fieldName == 'schedule' )
        {
            if( !$rule->isSecurityRule() )
                return self::enclose('');
            $schedule = $rule->schedule();
            if( $schedule == null )
                return self::enclose('');

            if( strlen($schedule->name()) > 0 )
                return self::enclose($schedule->name(), $wrap);
            else
                return self::enclose('');
        }

        if( $fieldName == 'schedule_resolved_sum' )
        {
            $port_mapping_text = $this->ScheduleResolveSummary( $rule, true );
            return self::enclose($port_mapping_text);
        }


        if( $fieldName == 'tags' )
            return self::enclose($rule->tags->getAll(), $wrap);

        if( $fieldName == 'grouptags' )
            return self::enclose($rule->grouptag->getAll(), $wrap);

        if( $fieldName == 'rule_type' )
            return self::enclose($rule->ruleNature(), $wrap);

        if( $fieldName == 'sec_rule_type' )
            if( !method_exists($rule, 'type'))
                return self::enclose( "", $wrap);
            else
                return self::enclose($rule->type(), $wrap);

        if( $fieldName == 'nat_rule_type' )
        {
            if( get_class($rule) === "NatRule" )
                return self::enclose($rule->getNatRuleType(), $wrap);
            else
                return self::enclose( "", $wrap);
        }

        if( $fieldName == 'decryption_rule_type' )
        {
            if( get_class($rule) === "DecryptionRule" )
                return self::enclose($rule->decryptType, $wrap);
            else
                return self::enclose( "", $wrap);
        }

        if( $fieldName == 'from' )
        {
            if( method_exists($rule->from, 'isAny'))
            {
                if( $rule->from->isAny() )
                    return self::enclose('any');
                return self::enclose($rule->from->getAll(), $wrap);
            }
            else
                return self::enclose("", $wrap);
        }

        // ReachedDevices: the firewalls / Prisma Access deployments the rule reaches, line for line, and how many
        if( $fieldName == 'reached_devices' || $fieldName == 'reached_devices_resolved' || $fieldName == 'reached_devices_count' )
        {
            $location = ReachedDevices::locationOfRule( $rule );
            // ( a firewall configuration, a template: nothing is pushed from there )
            if( ReachedDevices::isUnused( $location ) === null )
                return self::enclose( '' );
            $reached = ReachedDevices::ofRule( $rule );
            if( $fieldName == 'reached_devices_count' )
                return self::enclose( (string)count( $reached ) );
            if( count( $reached ) == 0 )
                return self::enclose( '---' );
            return self::enclose( $fieldName == 'reached_devices' ? ReachedDevices::names( $reached ) : ReachedDevices::screenNames( $reached ) );
        }

        // ResolveZoneSummary: line for line beside from / to the zone each entry is - the zone itself, or for a zone
        // variable ($name) the zone it gets and where from, in the words of actions=display
        if( $fieldName == 'from_resolved_value' || $fieldName == 'to_resolved_value' )
        {
            $zones = $fieldName == 'from_resolved_value' ? $rule->from : ( $rule->isPbfRule() && !$rule->isInterfaceBased() ? null : $rule->to );
            if( !is_object( $zones ) || !method_exists( $zones, 'isAny' ) )
                return self::enclose( '' );
            if( $zones->isAny() )
                return self::enclose( 'any' );
            $lines = array();
            foreach( $zones->getAll() as $zone )
                $lines[] = self::variableValue( $zone ) ?? ( is_object( $zone ) ? $zone->name() : (string)$zone );
            return self::enclose( $lines );
        }

        if( $fieldName == 'from-visible' )
        {
            if( method_exists($rule->from, 'isAny'))
            {
                if( $rule->from->isAny() )
                    return self::enclose('**NOT visible**');
                $zpp_array = array();
                foreach($rule->from->getAll() as $zones_to_check)
                {
                    /* @var Zone $zones_to_check */
                    if( $zones_to_check->isVisible() )
                    {
                        $zpp_array[] = "**visible**";
                    }
                    else
                    {
                        if( $zones_to_check->type() == "tmp" )
                            $zpp_array[] = "**TMP zone - NOT visible**";
                        else
                            $zpp_array[] = "**NOT visible**";
                    }

                }
                return self::enclose($zpp_array, $wrap);
            }
            else
                return self::enclose("", $wrap);
        }

        if( $fieldName == 'from-zone-location' )
        {
            if( method_exists($rule->from, 'isAny'))
            {
                if( $rule->from->isAny() )
                    return self::enclose('---');
                $zpp_array = array();
                foreach($rule->from->getAll() as $zones_to_check)
                {
                    /* @var Zone $zones_to_check */

                    if( isset($rule->owner->owner) && $rule->owner->owner->isPanorama() )
                    {
                        $zpp_array[] = "shared";
                        continue;
                    }

                    if( isset($rule->owner->owner->owner) && $rule->owner->owner->owner->isPanorama()  )
                    {
                        if( isset($zones_to_check->owner->owner->owner->owner) )
                        {
                            if( get_class($zones_to_check->owner->owner->owner->owner) === "Template"
                                || get_class($zones_to_check->owner->owner->owner->owner) === "TemplateStack")
                            {
                                $vsys_name = $zones_to_check->owner->owner->name();
                                if( empty($vsys_name) )
                                    $vsys_name = "vsys1";
                                $zpp_array[] = $zones_to_check->owner->owner->owner->owner->name()."/".$vsys_name;
                            }
                        }
                        elseif( isset($zones_to_check->owner->owner->owner) )
                        {
                            if( get_class($zones_to_check->owner->owner->owner) === "Template" || get_class($zones_to_check->owner->owner->owner) === "TemplateStack")
                            {
                                $vsys_name = $zones_to_check->owner->name();
                                if( empty($vsys_name) )
                                    $vsys_name = "vsys1";
                                $zpp_array[] = $zones_to_check->owner->owner->owner->name()."/".$vsys_name;
                            }
                        }

                    }
                    elseif( isset($rule->owner->owner->owner) && $rule->owner->owner->owner->isFirewall() )
                    {
                        if( get_class( $rule->owner->owner ) == "VirtualSystem" )
                            $zpp_array[] = $zones_to_check->owner->owner->name();
                    }
                }
                return self::enclose($zpp_array, $wrap);
            }
            else
                return self::enclose("", $wrap);
        }

        if( $fieldName == 'from-visible-all-targets' )
        {
            if( method_exists($rule->from, 'isAny'))
            {
                if( $rule->from->isAny() )
                    return self::enclose('**NOT visible**');
                $zpp_array = array();
                foreach($rule->from->getAll() as $zones_to_check)
                {
                    /* @var Zone $zones_to_check */
                    $zpp_array[] = $rule->from->visibleAllTargetsString($zones_to_check);
                }
                return self::enclose($zpp_array, $wrap);
            }
            else
                return self::enclose("", $wrap);
        }

        if( $fieldName == 'from-zone-all-targets' )
        {
            if( method_exists($rule->from, 'isAny'))
            {
                if( $rule->from->isAny() )
                    return self::enclose('---');
                $zones = $rule->from->getAll();
                $zpp_array = array();
                foreach($zones as $zones_to_check)
                {
                    /* @var Zone $zones_to_check */
                    foreach( $rule->from->zoneAllTargetsStrings($zones_to_check) as $line )
                        $zpp_array[] = ( count($zones) > 1 ? $zones_to_check->name().' | ' : '' ).$line;
                }
                return self::enclose($zpp_array, $wrap);
            }
            else
                return self::enclose("", $wrap);
        }

        if( $fieldName == 'from-zpp' )
        {
            if( method_exists($rule->from, 'isAny'))
            {
                if( $rule->from->isAny() )
                    return self::enclose('**NO ZPP**');
                $zpp_array = array();
                foreach($rule->from->getAll() as $zones_to_check)
                {
                    /* @var Zone $zones_to_check */
                    if( $zones_to_check->zoneProtectionProfile != null )
                        $zpp_array[] = "**ZPP set**";
                    else
                    {
                        if( $zones_to_check->type() == "tmp" )
                            $zpp_array[] = "**TMP zone - NO ZPP**";
                        else
                            $zpp_array[] = "**NO ZPP**";
                    }

                }
                return self::enclose($zpp_array, $wrap);
            }
            else
                return self::enclose("", $wrap);
        }

        if( $fieldName == 'from-lfp' )
        {
            if( method_exists($rule->from, 'isAny'))
            {
                if( $rule->from->isAny() )
                    return self::enclose('**NO zone LFP**');
                $zpp_array = array();
                foreach($rule->from->getAll() as $zones_to_check)
                {
                    /* @var Zone $zones_to_check */
                    if( $zones_to_check->logsetting != null )
                        $zpp_array[] = "**zone LFP set**";
                    else
                    {
                        if( $zones_to_check->type() == "tmp" )
                            $zpp_array[] = "**TMP zone - NO zone LFP**";
                        else

                            $zpp_array[] = "**NO zone LFP**";
                    }

                }
                return self::enclose($zpp_array, $wrap);
            }
            else
                return self::enclose("", $wrap);
        }

        if( $fieldName == 'to' )
        {
            if( $rule->isPbfRule() && $rule->isInterfaceBased() && $rule->to != null)
                return self::enclose($rule->to->getAll(), $wrap);

            if( $rule->isPbfRule() )
                return self::enclose('---');

            if( $rule->to->isAny() )
                return self::enclose('any');

            return self::enclose($rule->to->getAll(), $wrap);
        }

        if( $fieldName == 'source_negated' )
        {
            if( !method_exists($rule, 'sourceIsNegated') || !$rule->sourceIsNegated() )
                return self::enclose('no');

            return self::enclose('yes');
        }

        if( $fieldName == 'destination_negated' )
        {
            if( !method_exists($rule, 'destinationIsNegated') || !$rule->destinationIsNegated() )
                return self::enclose('no');

            return self::enclose('yes');
        }

        if( $fieldName == 'source' )
        {
            if( $rule->source->isAny() )
                return self::enclose('any');
            return self::enclose($rule->source->getAll(), $wrap);
            /*
            $members = $rule->source->getAll();
            $string_array = array();
            foreach( $members as $member )
            {
                $string_array[] = $member->name()." [".$member->owner->owner->name()."]";
            }
            return self::enclose($string_array);
            */
        }

        if( $fieldName == 'destination' )
        {
            if( $rule->destination->isAny() )
                return self::enclose('any');
            return self::enclose($rule->destination->getAll(), $wrap);
        }

        if( $fieldName == 'dst_interface' )
        {
            if( !method_exists($rule,'destinationInterface') || $rule->destinationInterface() == null )
                return self::enclose('');
            return self::enclose($rule->destinationInterface());
        }

        if( $fieldName == 'service' )
        {
            if( $rule->isDecryptionRule() )
                return self::enclose('');
            elseif( $rule->isAppOverrideRule() )
                return self::enclose($rule->ports());
            elseif( $rule->isNatRule() )
            {
                if( $rule->service !== null )
                    return self::enclose(array($rule->service));
                return self::enclose('any');
            }
            elseif( $rule->isSecurityRule() || $rule->isDefaultSecurityRule())
            {
                if( count($rule->services->getAll()) > 0 )
                    return self::enclose($rule->services->getAll(), $wrap);
                elseif( $rule->services->isAny() )
                    return self::enclose('any');
                elseif( $rule->services->isApplicationDefault() )
                    return self::enclose('application-default');
                else
                    return self::enclose('any');
            }
            else
                return self::enclose('');
        }

        if( $fieldName == 'service_resolved_sum' )
        {
            $port_mapping_text = $this->ServiceResolveSummary( $rule );
            return self::enclose($port_mapping_text);
        }

        if( $fieldName == 'service_resolved_nested_name' )
        {
            $strMapping = $this->ServiceResolveNameNestedSummary( $rule );
            return self::enclose($strMapping);
        }
        if( $fieldName == 'service_resolved_nested_group' )
        {
            // as service_resolved_nested_name: rule types without services, application-default - no line; any: its two lines (tcp, udp)
            if( !is_object( $rule->services ) )
                return self::enclose( '' );
            if( $rule->services->isAny() )
                return self::enclose( array( GroupPath::NO_GROUP, GroupPath::NO_GROUP ) );
            return self::enclose( GroupPath::groupLines( $rule->services->getAll(), $rule->owner->owner ) );
        }
        if( $fieldName == 'service_resolved_nested_value' )
        {
            $strMapping = $this->ServiceResolveValueNestedSummary( $rule );
            return self::enclose($strMapping);
        }
        if( $fieldName == 'service_resolved_nested_location' )
        {
            $strMapping = $this->ServiceResolveLocationNestedSummary( $rule );
            return self::enclose($strMapping);
        }

        if( $fieldName == 'service_appdefault_resolved_sum' )
        {
            $port_mapping_text = $rule->ServiceAppDefaultResolveSummary( );
            return self::enclose($port_mapping_text);
        }

        if( $fieldName == 'service_count' )
        {
            $calculatedCounter = self::ServiceCount( $rule, "both" );
            return self::enclose((string)$calculatedCounter);
        }

        if( $fieldName == 'service_count_tcp' )
        {
            $calculatedCounter = self::ServiceCount( $rule, "tcp" );
            return self::enclose((string)$calculatedCounter);
        }

        if( $fieldName == 'service_count_udp' )
        {
            $calculatedCounter = self::ServiceCount( $rule, "udp" );
            return self::enclose((string)$calculatedCounter);
        }

        if( $fieldName == 'application' )
        {
            // rule types without an application: authentication, DoS, NAT, …
            if( !$rule->isAppOverrideRule() && ( !isset( $rule->apps ) || !is_object( $rule->apps ) ) )
                return self::enclose('');
            if( $rule->isAppOverrideRule() )
                return self::enclose( is_object( $rule->application() ) ? array( $rule->application() ) : '' );

            if( $rule->apps->isAny() )
                return self::enclose('any');

            return self::enclose($rule->apps->getAll(), $wrap);
        }

        if( $fieldName == 'application_resolved_sum' )
        {
            $port_mapping_text = $this->ApplicationResolveSummary( $rule, true );
            return self::enclose($port_mapping_text);
        }

        if( $fieldName == 'application_seen' )
        {
            $app_seen_text = "";
            $rule_array = $rule->API_apps_seen();
            if( !empty($rule_array ) )
            {
                #PH::print_stdout("apps: ".implode(", ", array_keys( $rule_array['apps-seen'])) );

                #$app_seen_text = implode("\n", array_keys( $rule_array['apps-seen']));

                #PH::print_stdout("apps-seen-count: ".$rule_array['apps-seen-count']);
                #PH::print_stdout( "apps allowed count: ". $rule_array['apps-allowed-count'] );
                #PH::print_stdout( "days_no_new_app_count: ". $rule_array['days-no-new-app-count'] );
                #PH::print_stdout( "last_app_seen_since_count: ". $rule_array['last-app-seen-since-count'] );

                return self::enclose(array_keys( $rule_array['apps-seen']));
            }
            return self::enclose( $app_seen_text );
        }

        if( $fieldName == 'security-profile' )
        {
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            if ($rule->securityProfileType() == 'none')
                return self::enclose('');

            if ($rule->securityProfileType() == 'group')
                return self::enclose('group:' . $rule->securityProfileGroup(), $wrap);


            return self::display_SP_details( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $bp_NOT_sign, $visibility_NOT_sign, $adoption_NOT_sign );
        }
        if( $fieldName == 'sp_spg-location' )
        {
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            if ($rule->securityProfileType() == 'none')
                return self::enclose('');

            if ($rule->securityProfileType() == 'group')
            {
                $spg = $rule->securityProfileGroup_obj();
                if( $spg !== null )
                {
                    if( $spg->owner->owner->name() == "" )
                        return self::enclose( "shared", $wrap );
                    else
                        return self::enclose($spg->owner->owner->name(), $wrap);
                }

                else
                    return self::enclose('');
            }
            else
                return self::enclose('');
        }


        if( $fieldName == 'virus-profile' )
        {
            $profType = 'virus';
            return self::get_SP_name_and_display( $rule, $profType, $wrap);
        }
        if( $fieldName == 'av-location' )
        {
            $profType = 'virus';
            return self::get_SP_location_and_display( $rule, $profType, $wrap);
        }

        if( $fieldName == 'spyware-profile' )
        {
            $profType = 'spyware';
            return self::get_SP_name_and_display( $rule, $profType, $wrap);
        }
        if( $fieldName == 'as-location' )
        {
            $profType = 'spyware';
            return self::get_SP_location_and_display( $rule, $profType, $wrap);
        }

        if( $fieldName == 'vulnerability-profile' )
        {
            $profType = 'vulnerability';
            return self::get_SP_name_and_display( $rule, $profType, $wrap);
        }
        if( $fieldName == 'vp-location' )
        {
            $profType = 'vulnerability';
            return self::get_SP_location_and_display( $rule, $profType, $wrap);
        }

        if( $fieldName == 'url-filtering-profile' )
        {
            $profType = 'url-filtering';
            return self::get_SP_name_and_display( $rule, $profType, $wrap);
        }
        if( $fieldName == 'url-location' )
        {
            $profType = 'url-filtering';
            return self::get_SP_location_and_display( $rule, $profType, $wrap);
        }

        if( $fieldName == 'file-blocking-profile' )
        {
            $profType = 'file-blocking';
            return self::get_SP_name_and_display( $rule, $profType, $wrap);
        }
        if( $fieldName == 'fb-location' )
        {
            $profType = 'file-blocking';
            return self::get_SP_location_and_display( $rule, $profType, $wrap);
        }

        if( $fieldName == 'wildfire-analysis-profile' )
        {
            $profType = 'wildfire-analysis';
            return self::get_SP_name_and_display( $rule, $profType, $wrap);
        }
        if( $fieldName == 'wf-location' )
        {
            $profType = 'wildfire-analysis';
            return self::get_SP_location_and_display( $rule, $profType, $wrap);
        }

        if( $fieldName == 'data-filtering-profile' )
        {
            $profType = 'data-filtering';
            return self::get_SP_name_and_display( $rule, $profType, $wrap);
        }
        if( $fieldName == 'data-location' )
        {
            $profType = 'dns-security';
            return self::get_SP_location_and_display( $rule, $profType, $wrap);
        }

        if( $fieldName == 'dns-security-profile' )
        {
            $profType = 'dns-security';
            return self::get_SP_name_and_display( $rule, $profType, $wrap);
        }
        if( $fieldName == 'dnssec-location' )
        {
            $profType = 'dns-security';
            return self::get_SP_location_and_display( $rule, $profType, $wrap);
        }

        if( $fieldName == 'virus-and-wildfire-analysis-profile' )
        {
            $profType = 'virus-and-wildfire-analysis';
            return self::get_SP_name_and_display( $rule, $profType, $wrap);
        }
        if( $fieldName == 'avwf-location' )
        {
            $profType = 'virus-and-wildfire-analysis';
            return self::get_SP_location_and_display( $rule, $profType, $wrap);
        }

        if($fieldName == 'sp_best_practice' )
        {
            if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
                return self::enclose('');

            if( $rule->securityProfileType() == 'none' )
            {
                if( $rule->action() == "allow" )
                    return self::enclose($bp_text_no);
                else
                    return self::enclose('');
            }

            $tmp_check = $rule->SP_isBestPractice();
            if( $tmp_check === null && !$rule->securityProfileIsBlank() )
                return self::enclose('[N/A]');      // profiles set, none of them checked by the BP JSON
            if( $tmp_check === null )
            {
                if( $rule->action() == "allow" )
                    return self::enclose($bp_text_no);
                else
                    return self::enclose('');
            }
            elseif( $rule->SP_isBestPractice() )
            {
                return self::enclose($bp_text_yes);
            }
            else
                return self::enclose($bp_text_no);
        }

        if($fieldName == 'sp_best_practice_details' )
        {
            if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
                return self::enclose('');

            if( $rule->securityProfileType() == 'none' )
                return self::enclose('');

            if( $rule->securityProfileType() == 'group' )
            {
                $group_name = $rule->securityProfileGroup();
                /** @var SecurityProfileGroup $group */
                $group = $rule->owner->owner->securityProfileGroupStore->find($group_name);
                $sp_working_array = array(
                    'virus-and-wildfire-analysis',
                    'virus',
                    'spyware', 'dns-security',
                    'vulnerability', 'file-blocking',
                    'url-filtering', 'data-filtering', 'wildfire-analysis',
                );

                if( $group === NULL )
                {
                    mwarning( "Secrule: '".$rule->name()."' has SecProfGroup: '".$group_name."' defined, but can not be found", null, false );
                    return FALSE;
                }
                $group_profiles = $group->securityProfiles();

                $profiles = array();
                foreach( $sp_working_array as $profType )
                #foreach( $group->securityProfiles() as $profType => $profile )
                {
                    if( isset( $group_profiles[ $profType ] ) )
                        $profile = $group_profiles[ $profType ];
                    else
                        continue;

                    if( is_string($profile) )
                    {
                        $bp_check = "";
                        if( $profType == "virus" || $profType == "spyware" || $profType == "vulnerability" || $profType == "file-blocking"
                            || $profType == "url-filtering" || $profType == "wildfire-analysis"
                            || $profType == "virus-and-wildfire-analysis" || $profType == "dns-security"
                        )
                            $bp_check = " | **no check possible**";
                        $profiles[] = $profType . ':' . $profile.$bp_check;
                    }
                    elseif( $profile === null )
                    {
                        $bp_check = "";
                        if( $profType == "virus" || $profType == "spyware" || $profType == "vulnerability" || $profType == "file-blocking"
                            || $profType == "url-filtering" || $profType == "wildfire-analysis"
                            || $profType == "virus-and-wildfire-analysis" || $profType == "dns-security"
                        )
                        {
                            if( $sp_best_practice )
                                $bp_check .= $bp_NOT_sign;
                            if( $sp_visibility )
                                $bp_check .= $visibility_NOT_sign;
                            if( $sp_adoption )
                                $bp_check .= $adoption_NOT_sign;
                        }

                        $profiles[] = $profType . ':---'.$bp_check;
                    }

                    else
                    {
                        $bp_check = "";
                        if( $profType == "virus" || $profType == "spyware" || $profType == "vulnerability" || $profType == "file-blocking"
                            || $profType == "url-filtering" || $profType == "wildfire-analysis"
                            || $profType == "virus-and-wildfire-analysis" || $profType == "dns-security"
                        )
                        {
                            /** @var AntiVirusProfile|AntiSpywareProfile|VulnerabilityProfile */
                            if( $profile->is_best_practice() === FALSE )
                            {
                                if( $sp_best_practice )
                                    $bp_check .= $bp_NOT_sign;
                            }
                            if( $profile->is_visibility() === FALSE )
                            {
                                if( $sp_visibility )
                                    $bp_check .= $visibility_NOT_sign;
                            }
                            if( !$profile->is_adoption() )
                            {
                                if( $sp_adoption )
                                    $bp_check .= $adoption_NOT_sign;
                            }
                        }
                        $profiles[] = $profType . ':' . $profile->name().$bp_check;
                    }
                }


                return self::enclose($profiles, $wrap);


            }
            else
            {
                return self::display_SP_details( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $bp_NOT_sign, $visibility_NOT_sign, $adoption_NOT_sign );
            }
        }

        if($fieldName == 'sp_visibility' )
        {
            if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
                return self::enclose('');

            if( $rule->securityProfileType() == 'none' )
            {
                if( $rule->action() == "allow" )
                    return self::enclose($bp_text_no);
                else
                    return self::enclose('');
            }

            $tmp_check = $rule->SP_isVisibility();
            if( $tmp_check === null && !$rule->securityProfileIsBlank() )
                return self::enclose('[N/A]');      // profiles set, none of them checked by the BP JSON
            if( $tmp_check === null )
            {
                if( $rule->action() == "allow" )
                    return self::enclose($bp_text_no);
                else
                    return self::enclose('');
            }
            elseif( $rule->SP_isVisibility() )
            {
                return self::enclose($bp_text_yes);
            }
            else
                return self::enclose($bp_text_no);
        }

        if($fieldName == 'sp_adoption' )
        {
            if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
                return self::enclose('');

            if( $rule->securityProfileType() == 'none' )
            {
                if( $rule->action() == "allow" )
                    return self::enclose($bp_text_no);
                else
                    return self::enclose('');
            }

            if( $rule->SP_isAdoption() === null )
            {
                if( $rule->action() == "allow" )
                    return self::enclose($bp_text_no);
                else
                    return self::enclose('');
            }
            elseif( $rule->SP_isAdoption() )
            {
                return self::enclose($bp_text_yes);
            }
            else
                return self::enclose($bp_text_no);
        }

        if($fieldName == 'sp_av_bp' )
        {
            $sp_type = "virus";
            $check_type = "bp";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_av_visible' )
        {
            $sp_type = "virus";
            $check_type = "visible";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_av_adoption' )
        {
            $sp_type = "virus";
            $check_type = "adoption";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_as_bp' )
        {
            $sp_type = "spyware";
            $check_type = "bp";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_as_visible' )
        {
            $sp_type = "spyware";
            $check_type = "visible";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_as_adoption' )
        {
            $sp_type = "spyware";
            $check_type = "adoption";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_vp_bp' )
        {
            $sp_type = "vulnerability";
            $check_type = "bp";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_vp_visible' )
        {
            $sp_type = "vulnerability";
            $check_type = "visible";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_vp_adoption' )
        {
            $sp_type = "vulnerability";
            $check_type = "adoption";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_url_bp' )
        {
            $sp_type = "url-filtering";
            $check_type = "bp";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_url_visible' )
        {
            $sp_type = "url-filtering";
            $check_type = "visible";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_url_adoption' )
        {
            $sp_type = "url-filtering";
            $check_type = "adoption";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_file_bp' )
        {
            $sp_type = "file-blocking";
            $check_type = "bp";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_file_visible' )
        {
            $sp_type = "file-blocking";
            $check_type = "visible";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_file_adoption' )
        {
            $sp_type = "file-blocking";
            $check_type = "adoption";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_data_bp' )
        {
            $sp_type = "data-filtering";
            $check_type = "bp";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');
            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_data_visible' )
        {
            $sp_type = "data-filtering";
            $check_type = "visible";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');
            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_data_adoption' )
        {
            $sp_type = "data-filtering";
            $check_type = "adoption";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');
            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_wf_bp' )
        {
            $sp_type = "wildfire-analysis";
            $check_type = "bp";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');
            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_wf_visible' )
        {
            $sp_type = "wildfire-analysis";
            $check_type = "visible";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');
            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_wf_adoption' )
        {
            $sp_type = "wildfire-analysis";
            $check_type = "adoption";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');
            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_dns_sec_bp' )
        {
            $sp_type = "dns-security";
            $check_type = "bp";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_dns_sec_visible' )
        {
            $sp_type = "dns-security";
            $check_type = "visible";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_dns_sec_adoption' )
        {
            $sp_type = "dns-security";
            $check_type = "adoption";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_av_and_wf_bp' )
        {
            //'virus-and-wildfire-analysis', 'dns-security'
            $sp_type = "virus-and-wildfire-analysis";
            $check_type = "bp";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_av_and_wf_visible' )
        {
            $sp_type = "virus-and-wildfire-analysis";
            $check_type = "visible";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }
        if($fieldName == 'sp_av_and_wf_adoption' )
        {
            $sp_type = "virus-and-wildfire-analysis";
            $check_type = "adoption";
            if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
                return self::enclose('');

            return self::display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_type, $check_type);
        }

        if( $fieldName == 'action' )
        {
            if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() && !$rule->isCaptivePortalRule() )
                return self::enclose('');

            return self::enclose(array($rule->action()));
        }

        if( $fieldName == 'src-user' )
        {
            if( $rule->isSecurityRule() || $rule->isPbfRule() || $rule->isDecryptionRule() )
            {
                if( $rule->userID_IsCustom() )
                    return self::enclose($rule->userID_getUsers(), $wrap);

                return self::enclose($rule->userID_type(), $wrap);
            }

            return self::enclose('any');
        }

        if( $fieldName == 'url-category' )
        {
            #if( $rule->isSecurityRule() || $rule->isPbfRule() || $rule->isDecryptionRule() )
            if( $rule->isSecurityRule() )
                return self::enclose($rule->urlCategories(), $wrap);

            return self::enclose('any');
        }

        if( $fieldName == 'log_start' )
        {
            if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
                return self::enclose('');
            return self::enclose(boolYesNo($rule->logStart()), $wrap);
        }
        if( $fieldName == 'log_end' )
        {
            if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
                return self::enclose('');
            return self::enclose(boolYesNo($rule->logEnd()), $wrap);
        }

        if( $fieldName == 'log_profile' )
        {
            if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() && !$rule->isDecryptionRule() )
                return self::enclose('');

            return self::enclose(boolYesNo($rule->logSetting()), $wrap);
        }

        if( $fieldName == 'log_profile_name' )
        {
            if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() && !$rule->isDecryptionRule() )
                return self::enclose('');

            if( $rule->logSetting() === FALSE )
                return self::enclose( '');

            return self::enclose($rule->logSetting());
        }

        if( $fieldName == 'log_profile_location' )
        {
            if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() && !$rule->isDecryptionRule() )
                return self::enclose('');

            if( $rule->logSetting() === FALSE )
                return self::enclose( '');

            $logProfObj = $rule->logSettingObj();
            if( $logProfObj !== null )
            {
                if( get_class($logProfObj->owner->owner) == "PanoramaConf" )
                    return self::enclose( "shared" );
                else
                    return self::enclose( $logProfObj->owner->owner->name() );
            }
            else
                return self::enclose( '');
        }

        if( $fieldName == 'snat_type' )
        {
            if( !$rule->isNatRule() )
                return self::enclose('');
            return self::enclose($rule->SourceNat_Type(), $wrap);
        }
        if( $fieldName == 'snat_address' )
        {
            if( !$rule->isNatRule() )
                return self::enclose('');
            return self::enclose($rule->snathosts->getAll(), $wrap);
        }
        if( $fieldName == 'snat_interface' )
        {
            if( !method_exists($rule,'snatinterface') || $rule->snatinterface == null )
                return self::enclose('');
            return self::enclose($rule->snatinterface);
        }
        if( $fieldName == 'bidir_nat' )
        {
            if( !$rule->isNatRule() )
                return self::enclose('');
            if( $rule->isBiDirectional() )
                $tmp_bidir_nat = "yes";
            else
                $tmp_bidir_nat = "no";
            return self::enclose($tmp_bidir_nat, $wrap);
        }

        if( $fieldName == 'dnat_type' )
        {
            if( !$rule->isNatRule() )
                return self::enclose('');
            if( $rule->dnathost === null )
                return self::enclose('');
            return self::enclose($rule->dnattype, $wrap);
        }
        if( $fieldName == 'dnat_host' )
        {
            if( !$rule->isNatRule() )
                return self::enclose('');
            if( $rule->dnathost === null )
                return self::enclose('');
            return self::enclose(array($rule->dnathost), $wrap);
        }
        if( $fieldName == 'dnat_port' )
        {
            if( !$rule->isNatRule() )
                return self::enclose('');
            if( $rule->dnatports === null )
                return self::enclose('');
            return self::enclose(array($rule->dnatports), $wrap);
        }
        if( $fieldName == 'dnat_distribution' )
        {
            if( !$rule->isNatRule() )
                return self::enclose('');
            if( $rule->dnatdistribution === null )
                return self::enclose('');
            return self::enclose($rule->dnatdistribution, $wrap);
        }

        if( $fieldName == 'disabled' )
        {
            return self::enclose(boolYesNo($rule->isDisabled()));
        }

        // line for line beside source / destination / service what each entry is (GroupPath::typeOf())
        if( $fieldName == 'src_resolved_type' )
            return self::enclose( GroupPath::typeLines( $rule->source ?? null ) );
        if( $fieldName == 'dst_resolved_type' )
            return self::enclose( GroupPath::typeLines( $rule->destination ?? null ) );
        if( $fieldName == 'service_resolved_type' )
            return self::enclose( GroupPath::typeLines( $rule->services ?? null ) );

        if( $fieldName == 'src_resolved_value' )
        {
            $unresolvedArray = array();
            $resolve = $this->AddressResolveValueSummary($rule, "source", $unresolvedArray );

            return self::enclose($resolve);
        }
        if( $fieldName == 'src_resolved_sumOLD' )
        {
            $unresolvedArray = array();
            $strMapping = $this->AddressResolveSummary( $rule, "source", $unresolvedArray );
            $strMapping = array_merge( $strMapping, $unresolvedArray );
            return self::enclose($strMapping);
        }
        if( $fieldName == 'src_resolved_sum' )
        {
            $unresolvedArray = array();
            $strMapping = $this->AddressResolveSummaryNEW( $rule, "source", $unresolvedArray );
            // any: IPv4 and IPv6, as the other columns of source
            if( $rule->source->isAny() )
                $strMapping[] = '::0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff';
            $strMapping = array_merge( $strMapping, $unresolvedArray );
            return self::enclose($strMapping);
        }
        if( $fieldName == 'src_resolved_nested_name' )
        {
            $unresolvedArray = array();
            $strMapping = $this->AddressResolveNameNestedSummary( $rule, "source", $unresolvedArray );
            $strMapping = array_merge( $strMapping, $unresolvedArray );
            return self::enclose($strMapping);
        }
        if( $fieldName == 'src_resolved_nested_group' )
        {
            // any: as many lines as src_resolved_nested_name has for it (IPv4, IPv6)
            return self::enclose( $rule->source->isAny() ? array( GroupPath::NO_GROUP, GroupPath::NO_GROUP ) : GroupPath::groupLines( $rule->source->getAll(), $rule->owner->owner ) );
        }
        if( $fieldName == 'src_resolved_nested_value' )
        {
            $unresolvedArray = array();
            $strMapping = $this->AddressResolveValueNestedSummary( $rule, "source", $unresolvedArray );
            $strMapping = array_merge( $strMapping, $unresolvedArray );
            return self::enclose($strMapping);
        }
        if( $fieldName == 'src_resolved_nested_location' )
        {
            $unresolvedArray = array();
            $strMapping = $this->AddressResolveLocationNestedSummary( $rule, "source", $unresolvedArray );
            $strMapping = array_merge( $strMapping, $unresolvedArray );
            return self::enclose($strMapping);
        }
        if( $fieldName == 'src_ip_count' )
        {
            //must NOT be done on addressresolvesummary; must be done on real objects
        }


        if( $fieldName == 'dst_resolved_value' )
        {
            $unresolvedArray = array();
            $resolve = $this->AddressResolveValueSummary($rule, "destination", $unresolvedArray );

            return self::enclose($resolve);
        }
        if( $fieldName == 'dst_resolved_sumOLD' )
        {
            $unresolvedArray = array();
            $strMapping = $this->AddressResolveSummary( $rule, "destination", $unresolvedArray );
            $strMapping = array_merge( $strMapping, $unresolvedArray );
            return self::enclose($strMapping);
        }
        if( $fieldName == 'dst_resolved_sum' )
        {
            $unresolvedArray = array();
            $strMapping = $this->AddressResolveSummaryNEW( $rule, "destination", $unresolvedArray );
            // any: IPv4 and IPv6, as the other columns of destination
            if( $rule->destination->isAny() )
                $strMapping[] = '::0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff';
            $strMapping = array_merge( $strMapping, $unresolvedArray );
            return self::enclose($strMapping);
        }
        if( $fieldName == 'dst_resolved_nested_name' )
        {
            $unresolvedArray = array();
            $strMapping = $this->AddressResolveNameNestedSummary( $rule, "destination", $unresolvedArray );
            $strMapping = array_merge( $strMapping, $unresolvedArray );
            return self::enclose($strMapping);
        }
        if( $fieldName == 'dst_resolved_nested_group' )
        {
            return self::enclose( $rule->destination->isAny() ? array( GroupPath::NO_GROUP, GroupPath::NO_GROUP ) : GroupPath::groupLines( $rule->destination->getAll(), $rule->owner->owner ) );
        }
        if( $fieldName == 'dst_resolved_nested_value' )
        {
            $unresolvedArray = array();
            $strMapping = $this->AddressResolveValueNestedSummary( $rule, "destination", $unresolvedArray );
            $strMapping = array_merge( $strMapping, $unresolvedArray );
            return self::enclose($strMapping);
        }
        if( $fieldName == 'dst_resolved_nested_location' )
        {
            $unresolvedArray = array();
            $strMapping = $this->AddressResolveLocationNestedSummary( $rule, "destination", $unresolvedArray );
            $strMapping = array_merge( $strMapping, $unresolvedArray );
            return self::enclose($strMapping);
        }
        if( $fieldName == 'dst_ip_count' )
        {
            //must NOT be done on addressresolvesummary; must be done on real objects
        }

        if( $fieldName == 'dnat_host_resolved_sum' )
        {
            $unresolvedArray = array();
            $strMapping = $this->NatAddressResolveSummary( $rule, "dnathost", $unresolvedArray );
            $strMapping = array_merge( $strMapping, $unresolvedArray );
            return self::enclose($strMapping);
        }

        if( $fieldName == 'snat_address_resolved_sum' )
        {
            $unresolvedArray = array();
            $strMapping = $this->NatAddressResolveSummary( $rule, "snathosts", $unresolvedArray );
            $strMapping = array_merge( $strMapping, $unresolvedArray );
            return self::enclose($strMapping);
        }

        if( $fieldName == 'decryption-certificate' )
        {
            if( get_class($rule) === "DecryptionRule" )
                return self::enclose($rule->getDecryptionCertificate(), $wrap);
            else
                return self::enclose( "", $wrap);
        }

        if( $fieldName == 'certificate-not-valid-before' )
        {
            if( get_class($rule) === "DecryptionRule" )
            {
                if( $rule->decryptType == "ssl-inbound-inspection" )
                {
                    $certArray = array();
                    foreach( $rule->getDecryptionCertificateObj() as $cert )
                    {
                        /** @VAR Certificate $cert */
                        $certArray[] = $cert->notValidbefore;
                    }
                    return self::enclose($certArray, $wrap);
                }
                else
                    return self::enclose( "", $wrap);
            }
            else
                return self::enclose( "", $wrap);
        }

        if( $fieldName == 'certificate-not-valid-after' )
        {
            if( get_class($rule) === "DecryptionRule" )
            {
                if( $rule->decryptType == "ssl-inbound-inspection" )
                {
                    $certArray = array();
                    foreach( $rule->getDecryptionCertificateObj() as $cert )
                    {
                        /** @VAR Certificate $cert */
                        $certArray[] = $cert->notValidafter;
                    }
                    return self::enclose($certArray, $wrap);
                }
                else
                    return self::enclose( "", $wrap);
            }
            else
                return self::enclose( "", $wrap);
        }

        if( $fieldName == 'target_negated' )
        {
            if( !method_exists($rule, 'target_isNegated') || !$rule->target_isNegated() )
                return self::enclose('no');

            return self::enclose('yes');
        }

        if( $fieldName == 'target' )
        {
            if( $rule->target_isAny() )
                return self::enclose('');

            $strMapping = $rule->targets_toString();

            return self::enclose($strMapping);
        }

        if( $fieldName == 'first-hit' )
        {
            if( isset($rule_hitcount_array[$fieldName]) )
                return self::enclose( $rule_hitcount_array[$fieldName] );
            else
                return self::enclose( "" );
        }

        if( $fieldName == 'last-hit' )
        {
            if( isset($rule_hitcount_array[$fieldName]) )
                return self::enclose( $rule_hitcount_array[$fieldName] );
            else
                return self::enclose( "" );
        }
        if( $fieldName == 'hit-count' )
        {
            if( isset($rule_hitcount_array[$fieldName]) )
                return self::enclose( $rule_hitcount_array[$fieldName] );
            else
                return self::enclose( "" );
        }
        if( $fieldName == 'rule-creation' )
        {
            if( isset($rule_hitcount_array[$fieldName]) )
                return self::enclose( $rule_hitcount_array[$fieldName] );
            else
                return self::enclose( "" );
        }
        if( $fieldName == 'rule-modification' || $fieldName == 'last-reset' )
        {
            if( isset($rule_hitcount_array[$fieldName]) )
                return self::enclose( $rule_hitcount_array[$fieldName] );
            else
                return self::enclose( "" );
        }
        if( $fieldName == 'hit-count-per-firewall' )
            return self::enclose( RuleHitCountCollector::perDeviceLines( $rule_hitcount_array ) );
        return self::enclose("unsupported fieldname: '$fieldName'");

    }

    public function display_SP_details( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $bp_NOT_sign, $visibility_NOT_sign, $adoption_NOT_sign)
    {
        $profiles = array();

        $sp_working_array = array( 'virus', 'spyware', 'vulnerability', 'url-filtering', 'file-blocking',
            'data-filtering', 'wildfire-analysis',
            'virus-and-wildfire-analysis', 'dns-security'
        );
        $rule_profiles = $rule->securityProfiles();

        foreach( $sp_working_array as $profType )
        {
            if( isset( $rule_profiles[ $profType ] ) )
                $profileName = $rule_profiles[ $profType ];
            else
                continue;

            if( empty($profileName) )
            {
                $profiles[] = $profType . ':---';
                continue;
            }

            #if( $profType == "virus" || $profType == "spyware" || $profType == "vulnerability" )
            if( $profType == "virus" || $profType == "spyware" || $profType == "vulnerability" || $profType == "wildfire-analysis"
                || $profType == "file-blocking" || $profType == "url-filtering"
                || $profType == "virus-and-wildfire-analysis" || $profType == "dns-security"
            )
            {
                if( is_string($profileName) )
                {
                    if( $profType == "virus" )
                        $profile = $rule->owner->owner->AntiVirusProfileStore->find($profileName);
                    elseif( $profType == "spyware" )
                        $profile = $rule->owner->owner->AntiSpywareProfileStore->find($profileName);
                    elseif( $profType == "vulnerability" )
                        $profile = $rule->owner->owner->VulnerabilityProfileStore->find($profileName);
                    elseif( $profType == "wildfire-analysis" )
                        $profile = $rule->owner->owner->WildfireProfileStore->find($profileName);
                    elseif( $profType == "file-blocking" )
                        $profile = $rule->owner->owner->FileBlockingProfileStore->find($profileName);
                    elseif( $profType == "url-filtering" )
                        $profile = $rule->owner->owner->URLProfileStore->find($profileName);
                    elseif( $profType == "virus-and-wildfire-analysis" )
                        $profile = $rule->owner->owner->VirusAndWildfireProfileStore->find($profileName);
                    elseif( $profType == "dns-security" )
                        $profile = $rule->owner->owner->DNSSecurityProfileStore->find($profileName);
                }
                else
                    $profile = $profileName;

                if( !is_object($profile) )
                {
                    $profiles[] = $profType . ':' . $profileName." | no check";
                }
                else
                {
                    $bp_check = "";

                    if( get_class($profile) == "SecurityProfile" )
                    {
                        $profiles[] = $profType . ': [object not found][no check]';
                    }
                    else
                    {
                        #if( $profType == "virus" || $profType == "spyware" || $profType == "vulnerability" )
                        if( $profType == "virus" || $profType == "spyware" || $profType == "vulnerability" || $profType == "wildfire-analysis"
                            || $profType == "file-blocking" || $profType == "url-filtering"
                            || $profType == "virus-and-wildfire-analysis" || $profType == "dns-security"
                        )
                        {
                            /** @var AntiVirusProfile|AntiSpywareProfile|VulnerabilityProfile */
                            if( $profile->is_best_practice() === FALSE )
                            {
                                if( $sp_best_practice )
                                    $bp_check .= $bp_NOT_sign;
                            }
                            if( $profile->is_visibility() === FALSE )
                            {
                                if( $sp_visibility )
                                    $bp_check .= $visibility_NOT_sign;
                            }
                            if( !$profile->is_adoption() )
                            {
                                if( $sp_adoption )
                                    $bp_check .= $adoption_NOT_sign;
                            }
                        }
                        if( str_contains( $profile->owner->name(), "predefined" ) )
                            $profiles[] = $profType . ':' . $profile->name()."[predefined]".$bp_check;
                        else
                            $profiles[] = $profType . ':' . $profile->name().$bp_check;
                    }
                }
            }
            else
            {
                if( is_object($profileName) )
                    $profiles[] = $profType . ':' . $profileName->name();
                else
                    $profiles[] = $profType . ':' . $profileName;
            }


        }

        return self::enclose($profiles, $wrap);
    }

    public function display_SP_details_Y_N( $rule, $wrap, $sp_best_practice, $sp_visibility, $sp_adoption, $sp_Type, $checkType)
    {
        $profiles = array();


        if( $rule->securityProfileType() == 'none' )
            #return self::enclose('N/A');
            return self::enclose('not set');

        if( $rule->securityProfileType() == 'group' ) {
            $group_name = $rule->securityProfileGroup();
            /** @var SecurityProfileGroup $group */
            $group = $rule->owner->owner->securityProfileGroupStore->find($group_name);

            if( $group !== null )
                $rule_profiles = $group->securityProfiles();
            else
                $rule_profiles = array();
        }
        else
            $rule_profiles = $rule->securityProfiles();


        $sp_working_array = array( 'virus', 'spyware', 'vulnerability', 'url-filtering', 'file-blocking',
            'data-filtering', 'wildfire-analysis',
            'virus-and-wildfire-analysis', 'dns-security'
        );
        foreach( $sp_working_array as $profType )
        {
            if( $sp_Type !== $profType )
                continue;

            if( isset( $rule_profiles[ $profType ] ) )
                $profileName = $rule_profiles[ $profType ];
            else
                #return self::enclose("N/A", $wrap);
                return self::enclose("not set", $wrap);

            if( empty($profileName) )
            {
                #return self::enclose("N/A", $wrap);
                return self::enclose("not set", $wrap);
            }

            if( $profType == "virus" || $profType == "spyware" || $profType == "vulnerability"
                || $profType == "wildfire-analysis" || $profType == "file-blocking" || $profType == "url-filtering"
                || $profType == "virus-and-wildfire-analysis" || $profType == "dns-security"
                )
            {
                if( is_string($profileName) )
                {
                    if( $profType == "virus" )
                        $profile = $rule->owner->owner->AntiVirusProfileStore->find($profileName);
                    elseif( $profType == "spyware" )
                        $profile = $rule->owner->owner->AntiSpywareProfileStore->find($profileName);
                    elseif( $profType == "vulnerability" )
                        $profile = $rule->owner->owner->VulnerabilityProfileStore->find($profileName);
                    elseif( $profType == "wildfire-analysis" )
                        $profile = $rule->owner->owner->WildfireProfileStore->find($profileName);
                    elseif( $profType == "file-blocking" )
                        $profile = $rule->owner->owner->FileBlockingProfileStore->find($profileName);
                    elseif( $profType == "url-filtering" )
                        $profile = $rule->owner->owner->URLProfileStore->find($profileName);
                    elseif( $profType == "virus-and-wildfire-analysis" )
                        $profile = $rule->owner->owner->VirusAndWildfireProfileStore->find($profileName);
                    elseif( $profType == "dns-security" )
                        $profile = $rule->owner->owner->DNSSecurityProfileStore->find($profileName);
                }
                else
                    $profile = $profileName;

                if( !isset($profile) || !is_object($profile) )
                {
                    #return self::enclose("N/A", $wrap);
                    return self::enclose("not set", $wrap);
                }
                else
                {

                    if( $profType == "virus" || $profType == "spyware" || $profType == "vulnerability" || $profType == "wildfire-analysis" || $profType == "file-blocking" || $profType == "url-filtering"
                        || $profType == "virus-and-wildfire-analysis" || $profType == "dns-security"
                    )
                    {
                        if( get_class($profile) == "SecurityProfile" )
                        {
                            return self::enclose("N/A", $wrap);
                        }
                        else {
                            /** @var AntiVirusProfile|AntiSpywareProfile|VulnerabilityProfile|WildfireProfile|FileBlockingProfile|URLProfile */
                            if ($sp_best_practice && $checkType == "bp") {
                                if (!$profile->is_best_practice())
                                    return self::enclose("N/A", $wrap);
                                else
                                    return self::enclose($profile->name(), $wrap);
                            }

                            if ($sp_visibility && $checkType == "visible") {
                                if (!$profile->is_visibility())
                                    return self::enclose("N/A", $wrap);
                                else
                                    return self::enclose($profile->name(), $wrap);
                            }

                            if ($sp_adoption && $checkType == "adoption") {
                                if (!$profile->is_adoption())
                                    return self::enclose("N/A", $wrap);
                                else
                                    return self::enclose($profile->name(), $wrap);
                            }
                        }
                    }
                }
            }
            else
                return self::enclose("---", $wrap);

        }
    }

    public function get_SP_name_and_display( $rule, $profType, $wrap)
    {
        if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
            return self::enclose('');

        if ($rule->securityProfileType() == 'none')
            return self::enclose('');

        /** @var SecurityRule|DefaultSecurityRule $secProfArray */
        $secProfArray = $rule->securityProfiles_obj();

        if( isset($secProfArray[$profType]) )
        {
            $profileName = $secProfArray[$profType];

            if( !is_object($profileName) )
                return self::enclose( $profileName, $wrap );
            else
            {
                if( str_contains( $profileName->owner->name(), "predefined" ) )
                    return self::enclose( $profileName->name()."[predefined]", $wrap );
                else
                    return self::enclose( $profileName->name(), $wrap );
            }

        }

        return self::enclose( '' );
    }

    public function get_SP_location_and_display( $rule, $profType, $wrap)
    {
        if (!$rule->isSecurityRule() && !$rule->isDefaultSecurityRule())
            return self::enclose('');

        if ($rule->securityProfileType() == 'none')
            return self::enclose('');

        /** @var SecurityRule|DefaultSecurityRule $secProfArray */
        $secProfArray = $rule->securityProfiles_obj();

        if( isset($secProfArray[$profType]) )
        {
            $profileName = $secProfArray[$profType];

            if( !is_object($profileName) )
                return self::enclose( "no object" );
            else
            {
                if( $profileName->owner->owner->name() == "" )
                    return self::enclose( "shared", $wrap );
                else
                    return self::enclose( $profileName->owner->owner->name(), $wrap );
            }

        }

        return self::enclose( '' );
    }

    public function AddressResolveSummary( $rule, $typeSrcDst, &$unresolvedArray = array() )
    {
        if( $rule->$typeSrcDst->isAny() )
            return array( '0.0.0.0-255.255.255.255', '::0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff');

        $mapping = $rule->$typeSrcDst->getIP4Mapping( $rule->owner->owner );
        $strMapping = explode(',', $mapping->dumpToString());

        foreach( array_keys($mapping->unresolved) as $unresolved )
        {
            #$strMapping[] = $unresolved;
            $unresolvedArray[] = $unresolved;
        }

        if( count( $strMapping) === 1 && empty( $strMapping[0] ) )
            $strMapping = array();

        return $strMapping;
    }
    public function AddressResolveValueSummary( $rule, $typeSrcDst, &$unresolvedArray = array() )
    {
        if( $rule->$typeSrcDst->isAny() )
            return array( '0.0.0.0-255.255.255.255', '::0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff');

        /*
        $mapping = $rule->$typeSrcDst->getIP4Mapping();
        $strMapping = explode(',', $mapping->dumpToString());

        foreach( array_keys($mapping->unresolved) as $unresolved )
        {
            #$strMapping[] = $unresolved;
            $unresolvedArray[] = $unresolved;
        }
        */

        $allMembers = $rule->$typeSrcDst->getAll();
        $strMapping = array();
        foreach($allMembers as $member)
        {
            if( $member->isGroup() )
                $strMapping[] = "group";
            elseif( $member->isEDL() )
                $strMapping[] = "EDL";
            else
            {
                // never empty: a cell drops empty lines, every later value then stood beside the wrong entry
                $text = trim( (string)( self::variableValue( $member ) ?? $member->value() ) );
                $strMapping[] = $text !== '' ? $text : self::nestedValueEmpty( $member );
            }
        }


        if( count( $strMapping) === 1 && empty( $strMapping[0] ) )
            $strMapping = array();

        return $strMapping;
    }

    public function AddressResolveValueNestedSummary( $rule, $typeSrcDst, &$unresolvedArray = array() )
    {
        if( $rule->$typeSrcDst->isAny() )
            return array( '0.0.0.0/0', '::0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff');

        // one value per entry of AddressResolveNameNestedSummary() (same order): the object of the rule's location,
        // else the member itself; an external dynamic list has no value here ('EDL'), an object without one
        // 'unresolved' (not in the configuration) / '---'
        $valueOf = function( $member ) use ( $rule ) {
            if( ( $text = self::variableValue( $member ) ) !== null )
                return $text;
            $location = $rule->owner->owner;
            $tmp_member = $location instanceof Snippet ? PH::resolveNameForFirewalls( 'addressStore', $member->name(), $location )
                : $location->addressStore->find( $member->name() );
            if( $tmp_member === null )
                $tmp_member = $member;
            if( method_exists( $tmp_member, 'isEDL' ) && $tmp_member->isEDL() )
                return 'EDL';
            // never empty: a list cell drops empty lines, every later value then stood next to the wrong name
            $text = method_exists( $tmp_member, 'value' ) ? trim( (string)$tmp_member->value() ) : '';
            return $text !== '' ? $text : self::nestedValueEmpty( $tmp_member );
        };

        $allMembers = $rule->$typeSrcDst->getAll();
        $strMapping = array();
        foreach($allMembers as $member)
        {
            if( $member->isGroup() )
            {
                /** @var AddressGroup $member */
                $tmp_array = array();
                $members = $member->expand(FALSE, $tmp_array, $rule->owner->owner);
                foreach( $members as $groupMember )
                    $strMapping[] = $valueOf( $groupMember );
            }
            else
                $strMapping[] = $valueOf( $member );
        }

        if( count( $strMapping) === 1 && empty( $strMapping[0] ) )
            $strMapping = array();

        return $strMapping;
    }

    /**
     * IP summary of a rule's source / destination as the firewalls of $location receive it
     * (default: the rule's own location). Every name is resolved with PH::resolveNameForFirewalls(),
     * so same-name copies and 'ancestor-objects-take-precedence' are honoured.
     */
    public static function AddressResolveSummaryNEW( $rule, $typeSrcDst, &$unresolvedArray = array(), $location = null )
    {
        if( $location === null )
            $location = $rule->owner->owner;

        $mapObject = new IP4Map();
        if( $rule->$typeSrcDst->isAny() )
        {
            $localMap = IP4Map::mapFromText('0.0.0.0-255.255.255.255');
            $mapObject->addMap($localMap, TRUE);
            #$localMap = IP4Map::mapFromText('::0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff');
            #$mapObject->addMap($localMap, TRUE);
        }

        $allMembers = $rule->$typeSrcDst->getAll();
        foreach($allMembers as $member)
        {
            // an external dynamic list has no addresses here: listed by name (as the former summary did)
            if( !$member->isGroup() && $member->isEDL() )
            {
                $unresolvedArray[] = $member->name();
                continue;
            }

            $resolved = PH::resolveNameForFirewalls('addressStore', $member->name(), $location);
            if( $resolved === null )
                $resolved = $member;

            foreach( PH::expandForFirewalls('addressStore', $resolved, $location) as $leaf )
            {
                // a variable ("$name" in the rule / a group, or an address object with a variable as value): the
                // addresses of every value it gets - the rule matches each of them on the firewall that takes it.
                // Without a value (undefined, unattached, variables not loaded): listed by name
                $other = array();
                $valueMap = VariableUses::definedIP4Map( $leaf, $other );
                if( $valueMap !== null )
                {
                    $mapObject->addMap( $valueMap, TRUE );
                    foreach( $other as $text )
                        $unresolvedArray[] = $text;
                    continue;
                }
                if( !method_exists($leaf, 'getIP4Mapping') )
                {
                    $unresolvedArray[] = $leaf->name();
                    continue;
                }
                $leafMap = $leaf->getIP4Mapping();
                $mapObject->addMap($leafMap, TRUE);
                // FQDN, IP wildcard, … (no IPv4 range): listed by name, as the former summary did
                foreach( array_keys( $leafMap->unresolved ) as $unresolved )
                    $unresolvedArray[] = $unresolved;
            }
        }
        $unresolvedArray = array_values( array_unique( $unresolvedArray ) );

        $mapObject->sortAndRecalculate();
        $strMapping = explode(',', $mapObject->dumpToString());

        if( count( $strMapping) === 1 && empty( $strMapping[0] ) )
            $strMapping = array();

        return $strMapping;
    }

    public function AddressResolveNameNestedSummary( $rule, $typeSrcDst, &$unresolvedArray = array() )
    {
        if( $rule->$typeSrcDst->isAny() )
            return array( '0.0.0.0/0', '::0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff');

        $allMembers = $rule->$typeSrcDst->getAll();
        $strMapping = array();
        foreach($allMembers as $member)
        {
            if( $member->isGroup() )
            {
                $tmp_array = array();
                $members = $member->expand(FALSE, $tmp_array, $rule->owner->owner);
                #foreach($tmp_array as $groups)
                #    $strMapping[] = $groups->name();
                foreach( $members as $member )
                {
                    $strMapping[] = $member->name();
                }
            }

            else
                $strMapping[] = $member->name();
        }


        if( count( $strMapping) === 1 && empty( $strMapping[0] ) )
            $strMapping = array();

        return $strMapping;
    }

    public function AddressResolveLocationNestedSummary( $rule, $typeSrcDst, &$unresolvedArray = array() )
    {
        if( $rule->$typeSrcDst->isAny() )
            return array( '0.0.0.0/0', '::0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff');

        $allMembers = $rule->$typeSrcDst->getAll();
        $strMapping = array();
        foreach($allMembers as $member)
        {
            if( $member->isGroup() )
            {
                $tmp_array = array();
                $members = $member->expand(FALSE, $tmp_array, $rule->owner->owner);
                /*
                foreach($tmp_array as $groups)
                {
                    $tmp_name = $groups->owner->owner->name();
                    if( empty($tmp_name) )
                        $tmp_name = "shared";

                    $strMapping[] = $tmp_name;
                }*/
                foreach( $members as $member )
                {
                    $tmp_name = $member->owner->owner->name();
                    if( empty($tmp_name) )
                        $tmp_name = "shared";

                    $strMapping[] = $tmp_name;
                }
            }
            else
            {
                $tmp_name = $member->owner->owner->name();
                if( empty($tmp_name) )
                    $tmp_name = "shared";

                $strMapping[] = $tmp_name;
            }
        }


        if( count( $strMapping) === 1 && empty( $strMapping[0] ) )
            $strMapping = array();

        return $strMapping;
    }

    public function NatAddressResolveSummary( $rule, $typeSrcDst, &$unresolvedArray = array() )
    {
        if( !$rule->isNatRule() )
            return array();

        if( $rule->$typeSrcDst === null )
            return array();

        $mapping = $rule->$typeSrcDst->getIP4Mapping();
        $strMapping = explode(',', $mapping->dumpToString());

        foreach( array_keys($mapping->unresolved) as $unresolved )
        {
            #$strMapping[] = $unresolved;
            $unresolvedArray[] = $unresolved;
        }

        if( count( $strMapping) === 1 && empty( $strMapping[0] ) )
            $strMapping = array();

        return $strMapping;
    }

    public function ServiceCount( $rule, $type = "both" )
    {
        $calculatedCounter = "";
        // rule types without service objects (application override, tunnel inspection, SD-WAN, packet broker)
        if( get_class($rule) !== "NatRule" && !is_object( $rule->services ) )
            return $calculatedCounter;
        if( get_class($rule) === "NatRule" )
        {
            /** @var NatRule $rule */
            if( is_object($rule->service ) )
                $calculatedCounter = 1;
            else
            {
                $maxPortcount = 65536;
                if( $type === "both" )
                    $calculatedCounter = ($maxPortcount * 2);
                elseif( $type === "tcp" || $type === "udp" )
                    $calculatedCounter = $maxPortcount;
            }
        }
        #if( get_class($rule) === "SecurityRule" )
        else
        {
            /** @var SecurityRule|Rule $rule */
            $objects = $rule->services->o;


            if( count($objects  ) > 0 )
            {
                // services as the firewalls of the rule's location receive them
                $location = $rule->owner->owner;
                $leaves = array();
                foreach( $objects as $object )
                {
                    $resolved = PH::resolveNameForFirewalls('serviceStore', $object->name(), $location);
                    if( $resolved === null )
                        $resolved = $object;
                    foreach( PH::expandForFirewalls('serviceStore', $resolved, $location) as $leaf )
                        $leaves[] = $leaf;
                }

                $dst_port_mapping = new ServiceDstPortMapping();
                $dst_port_mapping->mergeWithArrayOfServiceObjects( $leaves );

                $dst_port_mapping->countPortmapping();
                if( $type === "both" )
                    $calculatedCounter = $dst_port_mapping->PortCounter;
                elseif( $type === "tcp" )
                    $calculatedCounter = $dst_port_mapping->tcpPortCounter;
                elseif( $type === "udp" )
                    $calculatedCounter = $dst_port_mapping->udpPortCounter;
            }
            elseif( $rule->services->isApplicationDefault() )
                $calculatedCounter = "";
            else
            {
                $maxPortcount = 65536;
                if( $type === "both" )
                    $calculatedCounter = ($maxPortcount * 2);
                elseif( $type === "tcp" || $type === "udp" )
                    $calculatedCounter = $maxPortcount;
            }
        }


        return $calculatedCounter;
    }

    /**
     * Port summary of a rule's services as the firewalls of $location receive them
     * (default: the rule's own location); names resolved with PH::resolveNameForFirewalls().
     */
    public static function ServiceResolveSummary( $rule, $location = null )
    {
        if( $location === null )
            $location = $rule->owner->owner;

        $mapObject = new ServiceDstPortMapping();
        $mapObjectSrc = new ServiceSrcPortMapping();
        $timeouts = array();
        $variableLines = array();
        if( $rule->services !== null && $rule->services->isAny() )
        {
            $localMap = ServiceDstPortMapping::mappingFromText('0-65535', TRUE);
            $mapObject->mergeWithMapping($localMap);
            $localMap = ServiceDstPortMapping::mappingFromText('0-65535', FALSE);
            $mapObject->mergeWithMapping($localMap);
        }

        if( $rule->services !== null )
            $allMembers = $rule->services->getAll();
        else
            $allMembers = array();

        foreach($allMembers as $member)
        {
            $resolved = PH::resolveNameForFirewalls('serviceStore', $member->name(), $location);
            if( $resolved === null )
                $resolved = $member;

            foreach( PH::expandForFirewalls('serviceStore', $resolved, $location) as $leaf )
            {
                // a variable ($name, a port): it has no protocol to put it among the ports - "$name = " and the value
                // it gets (before: left out of the summary)
                if( VariableUses::isVariablePlaceholder( $leaf ) )
                {
                    $variableLines[$leaf->name()] = $leaf->name() . ' = ' . VariableUses::valueText( $leaf );
                    continue;
                }
                if( !method_exists($leaf, 'dstPortMapping') )
                    continue;

                $localMap = $leaf->dstPortMapping( array(), $location );
                $mapObject->mergeWithMapping($localMap);

                // source ports only of a service that has one (none configured = every source port: not shown)
                if( method_exists($leaf, 'getSourcePort') && (string)$leaf->getSourcePort() !== '' )
                {
                    $localMapSrc = $leaf->srcPortMapping( array(), $location );
                    $mapObjectSrc->mergeWithMapping($localMapSrc);
                }

                /* @var Service $leaf */
                // the timeouts of a service: written behind its ports (below)
                $own = array();
                foreach( array( 'timeout' => 'getTimeout', 'halfclose-timeout' => 'getHalfcloseTimeout', 'timewait-timeout' => 'getTimewaitTimeout' ) as $word => $get )
                    if( method_exists( $leaf, $get ) && (string)$leaf->$get() !== '' )
                        $own[] = $word . ':' . $leaf->$get();
                if( count( $own ) && method_exists( $leaf, 'getDestPort' ) && method_exists( $leaf, 'isTcp' ) )
                    $timeouts[] = array( $leaf->isTcp() ? 'tcp' : 'udp', (string)$leaf->getDestPort(), implode( ' ', $own ) );
            }
        }

        // one entry per port / range (the text separates tcp and udp by a space: "tcp/443,tcp/8080 udp/53")
        $strMapping = preg_split('/[\s,]+/', trim((string)$mapObject->mappingToText()), -1, PREG_SPLIT_NO_EMPTY);
        // every source port entry with its own prefix (before: only the first - "sport:tcp/1024-65535,udp/53" showed
        // udp/53 as a destination port)
        foreach( array( 'tcp' => $mapObjectSrc->hasTcpMappings() ? $mapObjectSrc->tcpMappingToText() : '',
                     'udp' => $mapObjectSrc->hasUdpMappings() ? $mapObjectSrc->udpMappingToText() : '' ) as $proto => $ports )
            foreach( explode(',', (string)$ports) as $e )
                if( trim($e) !== '' )
                    $strMapping[] = "sport:" . $proto . "/" . trim($e);

        foreach( $variableLines as $line )
            $strMapping[] = $line;

        // a timeout of a service stands behind its port, on the same line ("udp/4455 timeout:3600") - before: one more
        // line "timeout" at the end, which read as one more service and named neither the service nor the value.
        // Ports of several services are merged into one range: there the port of the service is named with it
        // ("tcp/8000-8010 timeout:900(tcp/8000-8005)")
        foreach( $timeouts as list( $proto, $ports, $text ) )
            foreach( explode( ',', $ports ) as $port )
            {
                $port = trim( $port );
                if( $port === '' )
                    continue;
                $range = array_map( 'intval', explode( '-', $port ) );
                $range[1] = $range[1] ?? $range[0];
                foreach( $strMapping as $i => $line )
                {
                    if( !preg_match( '#^(tcp|udp)/(\d+)(?:-(\d+))?(?: |$)#', $line, $m ) || $m[1] !== $proto )
                        continue;
                    $from = (int)$m[2];
                    $to = isset( $m[3] ) && $m[3] !== '' ? (int)$m[3] : $from;
                    if( $range[0] < $from || $range[1] > $to )
                        continue;
                    $note = $text . ( $from === $range[0] && $to === $range[1] ? '' : '(' . $proto . '/' . $port . ')' );
                    if( strpos( $line . ' ', ' ' . $note . ' ' ) === FALSE )
                        $strMapping[$i] = $line . ' ' . $note;
                    break;
                }
            }

        if( count( $strMapping) === 1 && empty( $strMapping[0] ) )
            $strMapping = array();

        return $strMapping;
    }

    /**
     * the service object of a rule member for the port summary: looked up by name in the location of the rule (as
     * before), else the object the rule itself references - the lookup by name finds nothing when the object is not
     * reachable from the store of the rule location (before: PHP fatal "dstPortMapping() on null" in exportToExcel /
     * the security policy export of the config viewer); null when it has no ports (nothing to show)
     */
    private function ServiceSummaryObject( $rule, $member )
    {
        $store = $rule->owner->owner->serviceStore ?? null;
        $found = $store !== null ? $store->find( $member->name() ) : null;
        if( $found === null )
            $found = $member;

        return method_exists( $found, 'dstPortMapping' ) ? $found : null;
    }

    public function ServiceResolveValueNestedSummary( $rule )
    {
        if( $rule->services !== null && $rule->services->isAny() )
            return array('tcp/0-65535', 'udp/0-65535');

        if( $rule->services !== null )
            $allMembers = $rule->services->getAll();
        else
            $allMembers = array();

        // exactly one entry per entry of ServiceResolveNameNestedSummary(), same order: an entry is never left out
        // and never empty - a list cell drops empty lines (config viewer columns, Excel), every later value then
        // stood next to the wrong name
        $valueOf = function( $member ) use ( $rule ) {
            if( ( $text = self::variableValue( $member ) ) !== null )
                return $text;
            $tmp_member = $this->ServiceSummaryObject( $rule, $member );
            $text = $tmp_member !== null ? trim( (string)$tmp_member->dstPortMapping( array(), $rule->owner->owner )->mappingToText() ) : '';
            return $text !== '' ? $text : self::nestedValueEmpty( $tmp_member ?? $member );
        };

        $strMapping = array();
        foreach( $allMembers as $member )
        {
            if( $member->isGroup() )
            {
                $tmp_array = array();
                foreach( $member->expand( FALSE, $tmp_array, $rule->owner->owner ) as $groupMember )
                    $strMapping[] = $valueOf( $groupMember );
            }
            else
                $strMapping[] = $valueOf( $member );
        }

        return $strMapping;
    }

    /**
     * the text of a ..._resolved_nested_value entry without a value: 'unresolved' for an object that is not in the
     * configuration (tmp object), else '---'
     */
    /**
     * a variable ("$name") a rule uses: the value it gets and where from, in the words of actions=display -
     * "10.0.0.1 (from folder-a)", "differs per firewall: …", "UNDEFINED", "unattached" (VariableUses::valueText()).
     * null: no variable
     */
    private static function variableValue( $object ): ?string
    {
        // also an address object whose value is a variable: "$name = …" (VariableUses::shownValue())
        return is_object( $object ) ? VariableUses::shownValue( $object ) : null;
    }
    private static function nestedValueEmpty( $object )
    {
        foreach( array( 'isTmpSrv', 'isTmpAddr', 'isTmp' ) as $m )
            if( is_object( $object ) && method_exists( $object, $m ) && $object->$m() )
                return 'unresolved';
        return '---';
    }
    public function ServiceResolveNameNestedSummary( $rule )
    {
        /** @var SecurityRule $rule */
        if( $rule->services !== null && $rule->services->isAny() )
            return array('tcp/0-65535', 'udp/0-65535');

        if( $rule->services !== null )
            $allMembers = $rule->services->getAll();
        else
            $allMembers = array();

        $strMapping = array();
        foreach($allMembers as $member1)
        {
            if( $member1->isGroup() )
            {
                $tmp_array = array();
                $members = $member1->expand(FALSE, $tmp_array, $rule->owner->owner);
                foreach( $members as $member2 )
                {
                    $strMapping[] = $member2->name();
                }
            }

            else
                $strMapping[] = $member1->name();
        }


        if( count( $strMapping) === 1 && empty( $strMapping[0] ) )
            $strMapping = array();

        return $strMapping;
    }

    public function ServiceResolveLocationNestedSummary( $rule )
    {
        if( $rule->services !== null && $rule->services->isAny() )
            return array('tcp/0-65535', 'udp/0-65535');

        if( $rule->services !== null )
            $allMembers = $rule->services->getAll();
        else
            $allMembers = array();

        $strMapping = array();
        foreach($allMembers as $member)
        {
            if( $member->isGroup() )
            {
                $tmp_array = array();
                $members = $member->expand(FALSE, $tmp_array, $rule->owner->owner);
                foreach( $members as $member )
                {
                    $tmp_name = $member->owner->owner->name();
                    if( empty($tmp_name) )
                        $tmp_name = "shared";

                    $strMapping[] = $tmp_name;
                }
            }
            else
            {
                $tmp_name = $member->owner->owner->name();
                if( empty($tmp_name) )
                    $tmp_name = "shared";

                $strMapping[] = $tmp_name;
            }
        }


        if( count( $strMapping) === 1 && empty( $strMapping[0] ) )
            $strMapping = array();

        return $strMapping;
    }

    public function ApplicationResolveSummary( $rule, $returnString = false )
    {
        $app_mapping = array();

        /** @var SecurityRule $rule */
        if( $rule->isDecryptionRule() || $rule->isNatRule() || $rule->isAuthenticationRule() || $rule->isCaptivePortalRule() )
            return array( '' );
        // rule types without an application (DoS, …)
        if( !$rule->isAppOverrideRule() && ( !isset( $rule->apps ) || !is_object( $rule->apps ) ) )
            return array( '' );
        if( !$rule->isAppOverrideRule() && $rule->apps->isAny() )
        {
            return array( 'any' );
        }

        $app_array = array();

        $applications = $rule->isAppOverrideRule() ? array( $rule->application() ) : $rule->apps->getAll();
        foreach( $applications as $app )
        {
            /** @var App $app */
            #$this->appGetRecursive( $app, $returnString, $app_mapping );

            $app_array = array_merge( $app_array, $app->getAppsRecursive() );
        }

        foreach( $app_array as $app )
            $app->getAppDetails( $returnString, $app_mapping );


        return $app_mapping;
    }

    public function appGetRecursive( $app, $returnString = false, &$app_mapping = array() )
    {
        if( $app->isApplicationGroup() )
        {
            foreach( $app->groupApps() as $app1 )
                $this->appReturn( $app1, $returnString, $app_mapping );
        }
        elseif( $app->isApplicationFilter() )
        {
            foreach( $app->filteredApps() as $app1 )
                $this->appReturn( $app1, $returnString, $app_mapping );
        }
        elseif( $app->isApplicationCustom() )
        {
            $this->appReturn( $app, $returnString, $app_mapping );
        }
        elseif( $app->isContainer() )
        {
            foreach( $app->containerApps() as $app1 )
                $this->appReturn( $app1, $returnString, $app_mapping );
        }
        else
        {
            $this->appReturn( $app, $returnString, $app_mapping );
        }
    }

    public function appReturn( $app, $returnString = false, &$app_mapping = array() )
    {
        if( $app->isApplicationGroup() )
        {
            foreach( $app->groupApps() as $app1 )
                $this->appReturn( $app1, $returnString, $app_mapping );
        }
        elseif( $app->isContainer() )
        {
            foreach( $app->containerApps() as $app1 )
                $this->appReturn( $app1, $returnString, $app_mapping );
        }
        else
            $app->getAppDetails( $returnString, $app_mapping );
    }

    public function ScheduleResolveSummary( $rule, $returnString = false )
    {
        if( !$rule->isSecurityRule() )
            return '';
        $schedule = $rule->schedule();
        if( $schedule == null )
            return '';

        /** @var Schedule $schedule */
        if( strlen($schedule->name()) > 0 )
        {
            $expired = false;
            $timestampString = array();
            $recurring = $schedule->getRecurring();
            if( isset($recurring['non-recurring']) )
            {
                foreach( $recurring['non-recurring'] as $member )
                {
                    #$d2 = DateTime::createFromFormat('Y/m/d@H:i', $member['end']);
                    #$timestamp = $d2->getTimestamp();

                    #foreach( $member as $startEnd )
                    #    $timestampString[] = $startEnd['start'].'-'.$startEnd['end'];
                    $timestampString[] = $member['start'].'-'.$member['end'];
                }
                $timestampString = 'non-recurring | '.implode( ",", $timestampString );
            }
            elseif( isset($recurring['weekly']) )
            {
                foreach( $recurring['weekly'] as $key => $member )
                {
                    #$d2 = DateTime::createFromFormat('Y/m/d@H:i', $member['end']);
                    #$timestamp = $d2->getTimestamp();
                    foreach( $member as $startEnd )
                        $timestampString[] = $key."=>".$startEnd['start'].'-'.$startEnd['end'];
                }
                $timestampString = 'weekly | '.implode( ",", $timestampString );
            }
            elseif( isset($recurring['daily']) )
            {
                foreach( $recurring['daily'] as $entry )
                    $timestampString[] = $entry['start']."-".$entry['end'];
            }


            return $timestampString;
        }

        else
            return '';
    }

    public function API_apps_seen($rule)
    {
        $rule_array = array();

        $rule_uuid = $rule->uuid();
        $cmd = "<show><policy-app-details><rules><member>".$rule_uuid."</member></rules>
<resultfields><member>apps-seen</member><member>last-app-seen-since-count</member><member>days-no-new-app-count</member></resultfields><trafficTimeframe>30</trafficTimeframe><appsSeenTimeframe>any</appsSeenTimeframe><vsysName>vsys1</vsysName><type>security</type><position>main</position><summary>no</summary></policy-app-details></show>";

        $connector = findConnectorOrDie($rule);
        $res = $connector->sendOpRequest($cmd);
        $res = DH::findFirstElement( "result", $res);
        $res = DH::findFirstElement( "rules", $res);
        $rule = DH::findFirstElementByNameAttr( "entry", $rule->name(), $res );

        if( $rule !== null && $rule !== false )
        {
            $apps_seen = DH::findFirstElement( "apps-seen", $rule);
            $app_array = array();
            foreach( $apps_seen->childNodes as $app )
            {
                /** @var DOMElement $app */
                if( $app->nodeType != XML_ELEMENT_NODE )
                    continue;

                $application = DH::findFirstElement( "application", $app);
                $bytes = DH::findFirstElement( "bytes", $app);
                $first_seen = DH::findFirstElement( "first-seen", $app);
                $last_seen = DH::findFirstElement( "last-seen", $app);

                $app_array[$application->textContent] = array(
                    "name" => $application->textContent,
                    "bytes" => $bytes->textContent,
                    "first_seen" => $first_seen->textContent,
                    "last_seen" => $last_seen->textContent,
                );
                #print "APP: ".$application->textContent."\n";
                #DH::DEBUGprintDOMDocument( $app );
            }

            #print_r($app_array);
            $apps = array_keys($app_array);

            $apps_allowed_count = DH::findFirstElement( "apps-allowed-count", $rule);
            $days_no_new_app_count = DH::findFirstElement( "days-no-new-app-count", $rule);
            $last_app_seen_since_count = DH::findFirstElement( "last-app-seen-since-count", $rule);

            $rule_array = array( "apps-seen-count" =>  count($app_array),
                "apps-seen" => $app_array,
                "apps-allowed-count" => $apps_allowed_count->textContent,
                "days-no-new-app-count" => $days_no_new_app_count->textContent,
                "last-app-seen-since-count" => $last_app_seen_since_count->textContent,
            );
        }

        return $rule_array;
    }

    /**
     * Kept for existing callers; the implementation lives in Rule::API_showRuleHitCount()
     * (aggregation over all firewalls of a DeviceGroup).
     */
    public function API_showRuleHitCount( $rule, $all = false, $print = TRUE )
    {
        return $rule->API_showRuleHitCount( $all, $print );
    }
}


