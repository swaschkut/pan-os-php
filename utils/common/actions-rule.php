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

RuleCallContext::$commonActionFunctions['calculate-zones'] = array(
    'function' => function (RuleCallContext $context, $fromOrTo) {
        $rule = $context->object;

        $addrContainerIsNegated = FALSE;

        $zoneContainer = null;
        $addressContainer = null;

        if( $fromOrTo == 'from' )
        {
            $zoneContainer = $rule->from;
            $addressContainer = $rule->source;
            if( $rule->isSecurityRule() && $rule->sourceIsNegated() )
                $addrContainerIsNegated = TRUE;
        }
        elseif( $fromOrTo == 'to' )
        {
            $zoneContainer = $rule->to;
            $addressContainer = $rule->destination;
            if( $rule->isSecurityRule() && $rule->destinationIsNegated() )
                $addrContainerIsNegated = TRUE;
        }
        else
            derr('unsupported');

        $mode = $context->arguments['mode'];
        $system = $rule->owner->owner;

        $RouterStore = "virtualRouterStore";
        if( get_class($system) == "VirtualSystem" && isset($system->owner) && get_class($system->owner) == "PANConf" )
        {
            if( $system->owner->_advance_routing_enabled )
                $RouterStore = "logicalRouterStore";
        }

        /** @var VirtualRouter|LogicalRouter $virtualRouterToProcess */
        $virtualRouterToProcess = null;

        if( !isset($context->cachedIPmapping) )
            $context->cachedIPmapping = array();

        $serial = panos_object_hash($rule->owner);
        $configIsOnLocalFirewall = FALSE;

        if( !isset($context->cachedIPmapping[$serial]) )
        {
            if( $system->isDeviceGroup() || $system->isPanorama() )
            {
                $firewall = null;
                $panorama = $system;
                if( $system->isDeviceGroup() )
                    $panorama = $system->owner;

                if( $context->arguments['template'] == $context->actionRef['args']['template']['default'] )
                    derr('with Panorama configs, you need to specify a template name', null, FALSE);

                if( $context->arguments['virtualRouter'] == $context->actionRef['args']['virtualRouter']['default'] )
                    derr('with Panorama configs, you need to specify virtualRouter argument. Available virtual routes are: ', null, FALSE);

                $_tmp_explTemplateName = explode('@', $context->arguments['template']);
                if( count($_tmp_explTemplateName) > 1 )
                {
                    $firewall = new PANConf();
                    $configIsOnLocalFirewall = TRUE;
                    $doc = null;

                    if( strtolower($_tmp_explTemplateName[0]) == 'api' )
                    {
                        $panoramaConnector = findConnector($system);
                        $connector = new PanAPIConnector($panoramaConnector->apihost, $panoramaConnector->apikey, 'panos-via-panorama', $_tmp_explTemplateName[1]);
                        $firewall->connector = $connector;
                        $doc = $connector->getMergedConfig();
                        $firewall->load_from_domxml($doc);
                        unset($connector);
                    }
                    elseif( strtolower($_tmp_explTemplateName[0]) == 'file' )
                    {
                        $filename = $_tmp_explTemplateName[1];
                        if( !file_exists($filename) )
                            derr("cannot read firewall configuration file '{$filename}''");
                        $doc = new DOMDocument();
                        if( !$doc->load($filename, XML_PARSE_BIG_LINES) )
                            derr("invalive xml file" . libxml_get_last_error()->message);
                        unset($filename);
                    }
                    else
                        derr("unsupported method: {$_tmp_explTemplateName[0]}@");


                    // delete rules to avoid loading all the config
                    $deletedNodesCount = DH::removeChildrenElementsMatchingXPath("/config/devices/entry/vsys/entry/rulebase/*", $doc);
                    if( $deletedNodesCount === FALSE )
                        derr("xpath issue");
                    $deletedNodesCount = DH::removeChildrenElementsMatchingXPath("/config/shared/rulebase/*", $doc);
                    if( $deletedNodesCount === FALSE )
                        derr("xpath issue");

                    //PH::print_stdout( "\n\n deleted $deletedNodesCount nodes" );

                    $firewall->load_from_domxml($doc);

                    unset($deletedNodesCount);
                    unset($doc);
                }


                /** @var Template $template */
                if( !$configIsOnLocalFirewall )
                {
                    $template = $panorama->findTemplate($context->arguments['template']);
                    if( $template === null )
                        derr("cannot find Template named '{$context->arguments['template']}'. Available template list:" . PH::list_to_string($panorama->templates), null, FALSE);
                }

                if( $configIsOnLocalFirewall )
                    $virtualRouterToProcess = $firewall->network->$RouterStore->findVirtualRouter($context->arguments['virtualRouter']);
                else
                    $virtualRouterToProcess = $template->deviceConfiguration->network->$RouterStore->findVirtualRouter($context->arguments['virtualRouter']);

                if( $virtualRouterToProcess === null )
                {
                    if( $configIsOnLocalFirewall )
                        $tmpVar = $firewall->network->$RouterStore->virtualRouters();
                    else
                        $tmpVar = $template->deviceConfiguration->network->$RouterStore->virtualRouters();

                    derr("cannot find VirtualRouter named '{$context->arguments['virtualRouter']}' in Template '{$context->arguments['template']}'. Available VR list: " . PH::list_to_string($tmpVar), null, FALSE);
                }

                if( (!$configIsOnLocalFirewall && count($template->deviceConfiguration->virtualSystems) == 1) || ($configIsOnLocalFirewall && count($firewall->virtualSystems) == 1) )
                {
                    if( $configIsOnLocalFirewall )
                        $system = $firewall->virtualSystems[0];
                    else
                        $system = $template->deviceConfiguration->virtualSystems[0];
                }
                else
                {
                    $vsysConcernedByVR = $virtualRouterToProcess->findConcernedVsys();
                    if( count($vsysConcernedByVR) == 1 )
                    {
                        $system = array_pop($vsysConcernedByVR);
                    }
                    elseif( $context->arguments['vsys'] == '*autodetermine*' )
                    {
                        derr("cannot autodetermine resolution context from Template '{$context->arguments['template']}' VR '{$context->arguments['virtualRouter']}'' , multiple VSYS are available: " . PH::list_to_string($vsysConcernedByVR) . ". Please provide choose a VSYS.", null, FALSE);
                    }
                    else
                    {
                        if( $configIsOnLocalFirewall )
                            $vsys = $firewall->findVirtualSystem($context->arguments['vsys']);
                        else
                            $vsys = $template->deviceConfiguration->findVirtualSystem($context->arguments['vsys']);
                        if( $vsys === null )
                            derr("cannot find VSYS '{$context->arguments['vsys']}' in Template '{$context->arguments['template']}'", null, FALSE);
                        $system = $vsys;
                    }
                }

                //derr(DH::dom_to_xml($template->deviceConfiguration->xmlroot));
                //$tmpVar = $system->importedInterfaces->interfaces();
                //derr(count($tmpVar)." ".PH::list_to_string($tmpVar));
            }
            else if( $context->arguments['virtualRouter'] != '*autodetermine*' )
            {
                $virtualRouterToProcess = $system->owner->network->$RouterStore->findVirtualRouter($context->arguments['virtualRouter']);
                if( $virtualRouterToProcess === null )
                    derr("VirtualRouter named '{$context->arguments['virtualRouter']}' not found", null, FALSE);
            }
            else
            {
                $vRouters = $system->owner->network->$RouterStore->virtualRouters();
                $foundRouters = array();

                foreach( $vRouters as $router )
                {
                    foreach( $router->attachedInterfaces->interfaces() as $if )
                    {
                        if( $system->importedInterfaces->hasInterfaceNamed($if->name()) )
                        {
                            $foundRouters[] = $router;
                            break;
                        }
                    }
                }

                $string = "VSYS/DG '{$system->name()}' has interfaces attached to " . count($foundRouters) . " virtual routers";
                PH::ACTIONlog($context, $string);
                if( count($foundRouters) > 1 )
                    derr("more than 1 suitable virtual routers found, please specify one fo the following: " . PH::list_to_string($foundRouters), null, FALSE);
                if( count($foundRouters) == 0 )
                    derr("no suitable VirtualRouter found, please force one or check your configuration", null, FALSE);

                $virtualRouterToProcess = $foundRouters[0];
            }
            $context->cachedIPmapping[$serial] = $virtualRouterToProcess->getIPtoZoneRouteMapping($system);
        }


        $ipMapping = &$context->cachedIPmapping[$serial];

        if( $addressContainer->isAny() )
        {
            $string = "address container is ANY()";
            PH::ACTIONstatus($context, "SKIPPED", $string);
            return;
        }

        if( $rule->isSecurityRule() )
            $resolvedZones = &$addressContainer->calculateZonesFromIP4Mapping($ipMapping['ipv4'], $addrContainerIsNegated);
        else
            $resolvedZones = &$addressContainer->calculateZonesFromIP4Mapping($ipMapping['ipv4']);
        //Todo: IPv6 not implemented yet

        if( count($resolvedZones) == 0 )
        {
            $string = "no zone resolved (FQDN? IPv6?)";
            PH::ACTIONstatus($context, "WARNING", $string);
            return;
        }


        $plus = array();
        foreach( $zoneContainer->zones() as $zone )
            $plus[$zone->name()] = $zone->name();

        $minus = array();
        $common = array();

        foreach( $resolvedZones as $zoneName => $zone )
        {
            if( isset($plus[$zoneName]) )
            {
                unset($plus[$zoneName]);
                $common[] = $zoneName;
                continue;
            }
            $minus[] = $zoneName;
        }

        if( count($common) > 0 )
        {
            $string = "untouched zones: " . PH::list_to_string($common);
            PH::ACTIONlog( $context, $string );
        }
        if( count($minus) > 0 )
        {
            $string = "missing zones: " . PH::list_to_string($minus);
            PH::ACTIONlog( $context, $string );
        }
        if( count($plus) > 0 )
        {
            $string = "unneeded zones: " . PH::list_to_string($plus);
            PH::ACTIONlog( $context, $string );
        }

        if( $mode == 'replace' )
        {
            $text = $context->padding . " - REPLACE MODE, syncing with (" . count($resolvedZones) . ") resolved zones.";
            if( $addressContainer->isAny() )
            {
                $text .= $context->padding . " *** IGNORED because value is 'ANY' ***";
                PH::ACTIONlog( $context, $text );
            }
            elseif( count($resolvedZones) == 0 )
            {
                $text .= $context->padding . " *** IGNORED because no zone was resolved ***" ;
                PH::ACTIONlog( $context, $text );
            }
            elseif( count($minus) == 0 && count($plus) == 0 )
            {
                $text .= $context->padding . " *** IGNORED because there is no diff ***" ;
                PH::ACTIONlog( $context, $text );
            }
            else
            {
                PH::print_stdout();

                if( $rule->isNatRule() && $fromOrTo == 'to' )
                {
                    if( count($common) > 0 )
                    {
                        foreach( $minus as $zoneToAdd )
                        {
                            $newRuleName = $rule->owner->findAvailableName($rule->name());
                            $newRule = $rule->owner->cloneRule($rule, $newRuleName);
                            $newRule->to->setAny();
                            $newRule->to->addZone($zoneContainer->centralStore()->findOrCreate($zoneToAdd));
                            $string = "cloned NAT rule with name '{$newRuleName}' and TO zone='{$zoneToAdd}'";
                            PH::ACTIONlog( $context, $string );

                            if( $context->isAPI )
                            {
                                $newRule->API_sync();
                                $newRule->owner->API_moveRuleAfter($newRule, $rule);
                            }
                            else
                                $newRule->owner->moveRuleAfter($newRule, $rule);
                        }
                        return;
                    }

                    $first = TRUE;
                    foreach( $minus as $zoneToAdd )
                    {
                        if( $first )
                        {
                            $rule->to->setAny();
                            $rule->to->addZone($zoneContainer->centralStore()->findOrCreate($zoneToAdd));
                            $string = "changed original NAT 'TO' zone='{$zoneToAdd}'";
                            PH::ACTIONlog( $context, $string );

                            if( $context->isAPI )
                                $rule->to->API_sync();
                            $first = FALSE;
                            continue;
                        }
                        $newRuleName = $rule->owner->findAvailableName($rule->name());
                        $newRule = $rule->owner->cloneRule($rule, $newRuleName);
                        $newRule->to->setAny();
                        $newRule->to->addZone($zoneContainer->centralStore()->findOrCreate($zoneToAdd));
                        $string = "cloned NAT rule with name '{$newRuleName}' and TO zone='{$zoneToAdd}'";
                        PH::ACTIONlog( $context, $string );

                        if( $context->isAPI )
                        {
                            $newRule->API_sync();
                            $newRule->owner->API_moveRuleAfter($newRule, $rule);
                        }
                        else
                            $newRule->owner->moveRuleAfter($newRule, $rule);
                    }

                    return;
                }

                $zoneContainer->setAny();
                foreach( $resolvedZones as $zone )
                    $zoneContainer->addZone($zoneContainer->centralStore()->findOrCreate($zone));
                if( $context->isAPI )
                    $zoneContainer->API_sync();
            }
        }
        elseif( $mode == 'append' )
        {
            $text = $context->padding . " - APPEND MODE: adding missing (" . count($minus) . ") zones only.";

            if( $addressContainer->isAny() )
            {
                $text .= " *** IGNORED because value is 'ANY' ***";
                PH::ACTIONlog( $context, $text );
            }
            elseif( count($minus) == 0 )
            {
                $text .= " *** IGNORED because no missing zones were found ***";
                PH::ACTIONlog( $context, $text );
            }
            else
            {
                PH::ACTIONlog( $context, $text );

                if( $rule->isNatRule() && $fromOrTo == 'to' )
                {
                    foreach( $minus as $zoneToAdd )
                    {
                        $newRuleName = $rule->owner->findAvailableName($rule->name());
                        $newRule = $rule->owner->cloneRule($rule, $newRuleName);
                        $newRule->to->setAny();
                        $newRule->to->addZone($zoneContainer->centralStore()->findOrCreate($zoneToAdd));
                        $string = "cloned NAT rule with name '{$newRuleName}' and TO zone='{$zoneToAdd}'";
                        PH::ACTIONlog( $context, $string );

                        if( $context->isAPI )
                        {
                            $newRule->API_sync();
                            $newRule->owner->API_moveRuleAfter($newRule, $rule);
                        }
                        else
                            $newRule->owner->moveRuleAfter($newRule, $rule);
                    }
                    return;
                }

                foreach( $minus as $zone )
                    $zoneContainer->addZone($zoneContainer->centralStore()->findOrCreate($zone));

                if( $context->isAPI )
                    $zoneContainer->API_sync();
            }
        }
        elseif( $mode == 'unneeded-tag-add' )
        {
            $text = $context->padding . " - UNNEEDED-TAG-ADD MODE: adding rule tag for unneeded zones.";

            if( $addressContainer->isAny() )
            {
                $text .= " *** IGNORED because value is 'ANY' ***";
                PH::ACTIONlog( $context, $text );
            }
            elseif( count($plus) == 0 )
            {
                $text .= " *** IGNORED because no unneeded zones were found ***";
                PH::ACTIONlog( $context, $text );
            }
            else
            {
                PH::print_stdout( "");

                if( $rule->isNatRule() && $fromOrTo == 'to' )
                {
                    derr($context->padding . ' NAT rules are not supported yet', null, FALSE);
                }

                if( $fromOrTo == 'from' )
                    $tag_add = 'unneeded-from-zone';
                elseif( $fromOrTo == 'to' )
                    $tag_add = 'unneeded-to-zone';

                $objectFind = $rule->tags->centralStore()->findOrCreate($tag_add);
                $rule->tags->addTag($objectFind);

                if( $context->isAPI )
                {
                    $rule->tags->centralStore()->API_sync();
                    $rule->API_sync();
                }

            }
        }
    },
    'args' => array('mode' => array('type' => 'string',
        'default' => 'append',
        'choices' => array('replace', 'append', 'show', 'unneeded-tag-add'),
        'help' => "Will determine what to do with resolved zones : show them, replace them in the rule" .
            " , only append them (removes none but adds missing ones) or tag-add for unneeded zones"
    ),
        'virtualRouter' => array('type' => 'string',
            'default' => '*autodetermine*',
            'help' => "Can optionally be provided if script cannot find which virtualRouter it should be using" .
                " (ie: there are several VR in same VSYS)"
        ),
        'template' => array('type' => 'string',
            'default' => '*notPanorama*',
            'help' => "When you are using Panorama then 1 or more templates could apply to a DeviceGroup, in" .
                " such a case you may want to specify which Template name to use.\nBeware that if the Template is overriden" .
                " or if you are not using Templates then you will want load firewall config in lieu of specifying a template." .
                " \nFor this, give value 'api@XXXXX' where XXXXX is serial number of the Firewall device number you want to use to" .
                " calculate zones.\nIf you don't want to use API but have firewall config file on your computer you can then" .
                " specify file@/folderXYZ/config.xml."
        ),
        'vsys' => array('type' => 'string',
            'default' => '*autodetermine*',
            'help' => "specify vsys when script cannot autodetermine it or when you when to manually override"
        ),
    ),
    'help' => "This Action will use routing tables to resolve zones. When the program cannot find all parameters by" .
        " itself (like vsys or template name you will have ti manually provide them.\n\n" .
        "Usage examples:\n\n" .
        "    - xxx-calculate-zones\n" .
        "    - xxx-calculate-zones:replace\n" .
        "    - xxx-calculate-zones:append,vr1\n" .
        "    - xxx-calculate-zones:replace,vr3,api@0011C890C,vsys1\n" .
        "    - xxx-calculate-zones:show,vr5,Datacenter_template\n" .
        "    - xxx-calculate-zones:replace,vr3,file@firewall.xml,vsys1\n"
);

RuleCallContext::$commonActionFunctions['zone-add'] = array(
    'function' => function (RuleCallContext $context, $fromOrTo, $force) {
        $rule = $context->object;

        $zoneContainer = null;

        if( $fromOrTo == 'from' )
        {
            $zoneContainer = $rule->from;
        }
        elseif( $fromOrTo == 'to' )
        {
            $zoneContainer = $rule->to;
        }
        else
            derr('unsupported');

        // FROM of an interface based PBF rule is a list of interfaces
        if( !( $zoneContainer instanceof ZoneRuleContainer ) )
        {
            $string = strtoupper($fromOrTo) . " of this rule is no list of zones (interface based).";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $objectFind = $zoneContainer->centralStore()->find($context->arguments['zoneName']);
        if( $objectFind === null && $force == FALSE )
            derr("zone named '{$context->arguments['zoneName']}' not found, you can try to use xxx-add-force action instead", null, False);

        $objectFind = $zoneContainer->centralStore()->findOrCreate($context->arguments['zoneName']);
        if( $objectFind === null )
        {
            $context->skipNotVisibleOrDie( 'zone', 'zoneStore', $context->arguments['zoneName'] );
            return;
        }

        if( $context->isAPI )
            $zoneContainer->API_addZone($objectFind);
        else
            $zoneContainer->addZone($objectFind);

    },
    'args' => array('zoneName' => array('type' => 'string', 'default' => '*nodefault*')),
);

RuleCallContext::$commonActionFunctions['zone-replace'] = array(
    'function' => function (RuleCallContext $context, $fromOrTo) {
        $rule = $context->object;

        $zoneNameToReplace = $context->arguments['zoneToReplaceName'];
        $zoneNameForReplacement = $context->arguments['zoneForReplacementName'];
        $force = $context->arguments['force'];

        /** @var ZoneRuleContainer $zoneContainer */
        $zoneContainer = null;

        if( $fromOrTo == 'from' )
        {
            if( $rule->isPbfRule() && $rule->isInterfaceBased()
                || $rule->isDoSRule() && !$rule->isZoneBasedFrom() )
            {
                $string = "TO is Interface based.";
                PH::ACTIONstatus( $context, "SKIPPED", $string );
                return;
            }
            $zoneContainer = $rule->from;
        }
        elseif( $fromOrTo == 'to' )
        {
            if( $rule->isPbfRule() )
            {
                $string = "there is no TO in PBF rules.";
                PH::ACTIONstatus( $context, "SKIPPED", $string );
                return;
            }
            if( $rule->isDoSRule() && !$rule->isZoneBasedTo() )
            {
                $string = "TO is Interface based.";
                PH::ACTIONstatus( $context, "SKIPPED", $string );
                return;
            }
            $zoneContainer = $rule->to;
        }
        else
            derr('unsupported');


        $zoneToReplace = $zoneContainer->centralStore()->find($zoneNameToReplace);
        if( $zoneToReplace === null )
        {
            if( !$force )
                derr("zone '{$zoneNameToReplace}' does not exist. If it's intended then please use a REGEXP instead\n", null, False);
            $zoneToReplace = $zoneContainer->centralStore()->createTmp($zoneNameToReplace);
        }


        if( !$zoneContainer->hasZone($zoneToReplace) )
        {
            $string = "no zone with that name in the container";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $zoneForReplacement = $zoneContainer->centralStore()->find($zoneNameForReplacement);
        if( $zoneForReplacement === null )
        {
            if( !$force )
                derr("zone '{$zoneNameForReplacement}' does not exist. If it's intended then please use option force=TRUE to bypass this safeguard", null, false);
            $zoneForReplacement = $zoneContainer->centralStore()->createTmp($zoneNameForReplacement);
        }

        if( $context->isAPI )
        {
            if( $fromOrTo == 'to' && $rule->isNatRule() )
            {
                $zoneContainer->addZone($zoneForReplacement);
                $zoneContainer->removeZone($zoneToReplace);
                $connector = findConnectorOrDie($rule);
                $connector->sendEditRequest(DH::elementToPanXPath($zoneContainer->xmlroot), $zoneContainer->xmlroot);
            }
            elseif( $fromOrTo == 'from' && $rule->isPbfRule() )
            {
                $zoneContainer->addZone($zoneForReplacement);
                $zoneContainer->removeZone($zoneToReplace);
                $connector = findConnectorOrDie($rule);
                $connector->sendEditRequest(DH::elementToPanXPath($zoneContainer->xmlroot), $zoneContainer->xmlroot);
            }
            else
            {
                $zoneContainer->API_addZone($zoneForReplacement);
                $zoneContainer->API_removeZone($zoneToReplace);
            }

        }
        else
        {
            $zoneContainer->addZone($zoneForReplacement);
            $zoneContainer->removeZone($zoneToReplace);
        }

    },
    'args' => array('zoneToReplaceName' => array('type' => 'string', 'default' => '*nodefault*'),
        'zoneForReplacementName' => array('type' => 'string', 'default' => '*nodefault*'),
        'force' => array('type' => 'bool', 'default' => 'no')
    )
);

/***************************************
 *
 *         Supported Actions
 *
 **************************************/
$supportedActions = array();


// <editor-fold desc="Supported Actions Array" defaultstate="collapsed" >

//                                              //
//                Zone Based Actions            //
//                                              //
RuleCallContext::$supportedActions[] = array(
    'name' => 'from-Add',
    'section' => 'zone',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( ($rule->isPbfRule() && $rule->isZoneBased()) || ($rule->isDoSRule() && $rule->isZoneBasedFrom()) )
        {
            $string = "FROM is Zone based, not supported yet.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }


        $f = RuleCallContext::$commonActionFunctions['zone-add']['function'];
        $f($context, 'from', FALSE);
    },
    'args' => & RuleCallContext::$commonActionFunctions['zone-add']['args'],
    'help' => "Adds a zone in the 'FROM' field of a rule. If FROM was set to ANY then it will be replaced by zone in argument." .
        "Zone must be existing already or script will out an error. Use action from-add-force if you want to add a zone that does not not exist."
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'from-Add-Force',
    'section' => 'zone',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( ($rule->isPbfRule() && $rule->isZoneBased()) || ($rule->isDoSRule() && $rule->isZoneBasedFrom()) )
        {
            $string = "FROM is Zone based, not supported yet.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $f = RuleCallContext::$commonActionFunctions['zone-add']['function'];
        $f($context, 'from', TRUE);
    },
    'args' => &RuleCallContext::$commonActionFunctions['zone-add']['args'],
    'help' => "Adds a zone in the 'FROM' field of a rule. If FROM was set to ANY then it will be replaced by zone in argument."
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'from-Remove',
    'section' => 'zone',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( ($rule->isPbfRule() && $rule->isZoneBased()) || ($rule->isDoSRule() && $rule->isZoneBasedFrom()) )
        {
            $string = "FROM is Zone based, not supported yet.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        // FROM of an interface based PBF rule is a list of interfaces
        if( !( $rule->from instanceof ZoneRuleContainer ) )
        {
            $string = "FROM of this rule is no list of zones (interface based).";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->from->hasZone($context->arguments['zoneName']) )
        {
            $string = "no zone with requested name was found";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $objectFind = $rule->from->centralStore()->find($context->arguments['zoneName']);
        if( $objectFind === null )
        {
            $context->skipNotVisibleOrDie( 'zone', 'zoneStore', $context->arguments['zoneName'] );
            return;
        }

        if( $context->isAPI )
            $rule->from->API_removeZone($objectFind);
        else
            $rule->from->removeZone($objectFind);
    },
    'args' => array('zoneName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'from-Remove-from-file',
    'section' => 'zone',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->isDoSRule() && $rule->isZoneBasedTo() )
        {
            $string = "TO is Zone based, not supported yet.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->isPbfRule() )
        {
            $string = "there is no TO in PBF Rules.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }


        //open file
        //per line do:
        if( !isset($context->cachedList) )
        {
            $text = file_get_contents($context->arguments['fileName']);

            if( $text === FALSE )
                derr("cannot open file '{$context->arguments['fileName']}");

            // ( a file without a line: an empty list - before: foreach() over null )
            $list = array();
            $lines = explode("\n", $text);
            foreach( $lines as $line )
            {
                $line = trim($line);
                if( strlen($line) == 0 )
                    continue;
                $list[$line] = TRUE;
            }

            $context->cachedList = &$list;
        }
        else
            $list = &$context->cachedList;
        foreach( $list as $zone => $truefalse )
        {
            /*
            if( !$rule->from->hasZone($zone) )
            {
                $string = "no zone with requested name '".$zone."' was found";
                PH::ACTIONstatus( $context, "SKIPPED", $string );
                continue;
            }
            */

            $objectFind = $rule->from->centralStore()->find($zone);
            if( $objectFind === null )
            {
                mwarning("zone named '{$zone}' not found");
                continue;
            }


            if( $context->isAPI )
                $rule->from->API_removeZone($objectFind);
            else
                $rule->from->removeZone($objectFind);
        }

    },
    'args' => array('fileName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'from-Remove-Force-Any',
    'section' => 'zone',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( ($rule->isPbfRule() && $rule->isZoneBased()) || ($rule->isDoSRule() && $rule->isZoneBasedFrom()) )
        {
            $string = "FROM is Zone based, not supported yet.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        // FROM of an interface based PBF rule is a list of interfaces
        if( !( $rule->from instanceof ZoneRuleContainer ) )
        {
            $string = "FROM of this rule is no list of zones (interface based).";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->from->hasZone($context->arguments['zoneName']) )
        {
            $string = "no zone with requested name was found";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $objectFind = $rule->from->centralStore()->find($context->arguments['zoneName']);
        if( $objectFind === null )
        {
            $context->skipNotVisibleOrDie( 'zone', 'zoneStore', $context->arguments['zoneName'] );
            return;
        }

        if( $context->isAPI )
            $rule->from->API_removeZone($objectFind, TRUE, TRUE);
        else
            $rule->from->removeZone($objectFind, TRUE, TRUE);
    },
    'args' => array('zoneName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'from-Replace',
    'section' => 'zone',
    'MainFunction' => function (RuleCallContext $context) {
        if( $context->object->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $f = RuleCallContext::$commonActionFunctions['zone-replace']['function'];
        $f($context, 'from');
    },
    'args' => & RuleCallContext::$commonActionFunctions['zone-replace']['args']
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'from-Set-Any',
    'section' => 'zone',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        /** @var PbfRule $rule */
        if( ($rule->isPbfRule() && ($rule->isZoneBased() or $rule->isInterfaceBased()) )  || ($rule->isDoSRule() && $rule->isZoneBasedFrom()) )
        {
            $string = "FROM is Zone based, not supported yet.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
            $rule->from->API_setAny();
        else
            $rule->from->setAny();
    },
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'to-Add',
    'section' => 'zone',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $rule->isDoSRule() && $rule->isZoneBasedTo() )
        {
            $string = "TO is Zone based, not supported yet.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->isPbfRule() )
        {
            $string = "there is no TO in PBF Rules.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $f = RuleCallContext::$commonActionFunctions['zone-add']['function'];
        $f($context, 'to', FALSE);
    },
    'args' => &RuleCallContext::$commonActionFunctions['zone-add']['args'],
    'help' => "Adds a zone in the 'TO' field of a rule. If TO was set to ANY then it will be replaced by zone in argument." .
        "Zone must be existing already or script will out an error. Use action to-add-force if you want to add a zone that does not not exist."
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'to-Add-Force',
    'section' => 'zone',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->isDoSRule() && $rule->isZoneBasedTo() )
        {
            $string = "TO is Zone based, not supported yet.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->isPbfRule() )
        {
            $string = "there is no TO in PBF Rules.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $f = RuleCallContext::$commonActionFunctions['zone-add']['function'];
        $f($context, 'to', TRUE);
    },
    'args' => &RuleCallContext::$commonActionFunctions['zone-add']['args'],
    'help' => "Adds a zone in the 'FROM' field of a rule. If FROM was set to ANY then it will be replaced by zone in argument."
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'to-Remove',
    'section' => 'zone',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->isDoSRule() && $rule->isZoneBasedTo() )
        {
            $string = "TO is Zone based, not supported yet.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->isPbfRule() )
        {
            $string = "there is no TO in PBF Rules.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->to->hasZone($context->arguments['zoneName']) )
        {
            $string = "no zone with requested name was found";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $objectFind = $rule->from->centralStore()->find($context->arguments['zoneName']);
        if( $objectFind === null )
        {
            $context->skipNotVisibleOrDie( 'zone', 'zoneStore', $context->arguments['zoneName'] );
            return;
        }

        if( $context->isAPI )
            $rule->to->API_removeZone($objectFind);
        else
            $rule->to->removeZone($objectFind);
    },
    'args' => array('zoneName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'to-Remove-from-file',
    'section' => 'zone',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->isDoSRule() && $rule->isZoneBasedTo() )
        {
            $string = "TO is Zone based, not supported yet.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->isPbfRule() )
        {
            $string = "there is no TO in PBF Rules.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }


        //open file
        //per line do:
        if( !isset($context->cachedList) )
        {
            $text = file_get_contents($context->arguments['fileName']);

            if( $text === FALSE )
                derr("cannot open file '{$context->arguments['fileName']}");

            // ( a file without a line: an empty list - before: foreach() over null )
            $list = array();
            $lines = explode("\n", $text);
            foreach( $lines as $line )
            {
                $line = trim($line);
                if( strlen($line) == 0 )
                    continue;
                $list[$line] = TRUE;
            }

            $context->cachedList = &$list;
        }
        else
            $list = &$context->cachedList;
        foreach( $list as $zone => $truefalse )
        {
            /*
            if( !$rule->to->hasZone($zone) )
            {
                $string = "no zone with requested name '".$zone."' was found";
                PH::ACTIONstatus( $context, "SKIPPED", $string );
                continue;
            }
            */

            $objectFind = $rule->to->centralStore()->find($zone);
            if( $objectFind === null )
            {
                mwarning("zone named '{$zone}' not found");
                continue;
            }


            if( $context->isAPI )
                $rule->to->API_removeZone($objectFind);
            else
                $rule->to->removeZone($objectFind);
        }

    },
    'args' => array('fileName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'to-Remove-Force-Any',
    'section' => 'zone',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->isDoSRule() && $rule->isZoneBasedTo() )
        {
            $string = "TO is Zone based, not supported yet.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->isPbfRule() )
        {
            $string = "there is no TO in PBF Rules.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->to->hasZone($context->arguments['zoneName']) )
        {
            $string = "no zone with requested name was found";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $objectFind = $rule->from->centralStore()->find($context->arguments['zoneName']);
        if( $objectFind === null )
        {
            $context->skipNotVisibleOrDie( 'zone', 'zoneStore', $context->arguments['zoneName'] );
            return;
        }

        if( $context->isAPI )
            $rule->to->API_removeZone($objectFind, TRUE, TRUE);
        else
            $rule->to->removeZone($objectFind, TRUE, TRUE);
    },
    'args' => array('zoneName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'to-Replace',
    'section' => 'zone',
    'MainFunction' => function (RuleCallContext $context) {
        if( $context->object->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $f = RuleCallContext::$commonActionFunctions['zone-replace']['function'];
        $f($context, 'to');
    },
    'args' => & RuleCallContext::$commonActionFunctions['zone-replace']['args']
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'to-Set-Any',
    'section' => 'zone',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->isDoSRule() && $rule->isZoneBasedTo() )
        {
            $string = "TO is Zone based, not supported yet.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->isPbfRule() )
        {
            $string = "there is no TO in PBF Rules.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
            $rule->to->API_setAny();
        else
            $rule->to->setAny();
    },
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'from-calculate-zones',
    'section' => 'zone',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( ($rule->isPbfRule() && $rule->isZoneBased()) || ($rule->isDoSRule() && $rule->isZoneBasedFrom()) )
        {
            $string = "FROM is Zone based, not supported yet.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        #$f = RuleCallContext::$commonActionFunctions['calculate-zones']['function'];
        #$f($context, 'from');
        $rule->zoneCalculation('from', $context->arguments['mode'], $context->arguments['virtualRouter'], $context->arguments['template'], $context->arguments['vsys'], $context->isAPI);

    },
    'args' => & RuleCallContext::$commonActionFunctions['calculate-zones']['args'],
    'help' => & RuleCallContext::$commonActionFunctions['calculate-zones']['help']
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'from-Remove-Objects-Matching-Filter',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->from->count() < 1 )
            return;

        $queryName = $context->arguments['SubqueryFilterName'];

        if( !isset($context->nestedQueries[$queryName]) )
        {
            derr("cannot find query filter called '{$queryName}'", null, FALSE);
        }

        $rQuery = new RQuery('zone');
        $errorMessage = '';
        if( !$rQuery->parseFromString($context->nestedQueries[$queryName], $errorMessage) )
            derr("error while parsing query: {$context->nestedQueries[$queryName]}", null, FALSE);


        foreach( $rule->from->getAll() as $member )
        {
            if( $rQuery->matchSingleObject($member) )
            {
                $string = "removing object '{$member->name()}'... ";
                PH::ACTIONlog( $context, $string );

                if( $context->isAPI )
                    $rule->to->API_removeZone($member, TRUE);
                else
                    $rule->to->removeZone($member, TRUE, TRUE);
            }
        }

        if( $rule->from->count() < 1 )
        {
            $string = "no objects remaining so the Rule will be disabled...";
            PH::ACTIONlog( $context, $string );
            if( $context->isAPI )
                $rule->API_setDisabled(TRUE);
            else
                $rule->setDisabled(TRUE);
        }
    },
    'args' => array('SubqueryFilterName' => array('type' => 'string', 'default' => '*nodefault*',
        'help' => 'specify the subquery that will be used to filter the objects to be removed: "actions=from-Remove-Objects-Matching-Filter:subquery1" "subquery1=!(interface is.set)"'),
    ),
    'help' => "this action will go through all objects and see if they match the query you input and then remove them if it's the case."
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'to-calculate-zones',
    'section' => 'zone',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->isDoSRule() && $rule->isZoneBasedTo() )
        {
            $string = "TO is Zone based, not supported yet.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->isPbfRule() )
        {
            $string = "there is no TO in PBF Rules.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        #$f = RuleCallContext::$commonActionFunctions['calculate-zones']['function'];
        #$f($context, 'to');
        $rule->zoneCalculation('to', $context->arguments['mode'], $context->arguments['virtualRouter'], $context->arguments['template'], $context->arguments['vsys'], $context->isAPI);
    },
    'args' => & RuleCallContext::$commonActionFunctions['calculate-zones']['args'],
    'help' => & RuleCallContext::$commonActionFunctions['calculate-zones']['help']
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'to-Remove-Objects-Matching-Filter',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->isPbfRule() || $rule->to === null )
        {
            $string = "this rule type has no 'to' zone";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->to->count() < 1 )
            return;

        $queryName = $context->arguments['SubqueryFilterName'];

        if( !isset($context->nestedQueries[$queryName]) )
        {
            derr("cannot find query filter called '{$queryName}'", null, FALSE);
        }

        $rQuery = new RQuery('zone');
        $errorMessage = '';
        if( !$rQuery->parseFromString($context->nestedQueries[$queryName], $errorMessage) )
            derr("error while parsing query: {$context->nestedQueries[$queryName]}", null, FALSE);


        foreach( $rule->to->getAll() as $member )
        {
            if( $rQuery->matchSingleObject($member) )
            {
                $string = "removing object '{$member->name()}'... ";
                PH::ACTIONlog( $context, $string );

                if( $context->isAPI )
                    $rule->to->API_removeZone($member, TRUE);
                else
                    $rule->to->removeZone($member, TRUE, TRUE);
            }
        }

        if( $rule->to->count() < 1 )
        {
            $string = "no objects remaining so the Rule will be disabled...";
            PH::ACTIONlog( $context, $string );
            if( $context->isAPI )
                $rule->API_setDisabled(TRUE);
            else
                $rule->setDisabled(TRUE);
        }
    },
    'args' => array('SubqueryFilterName' => array('type' => 'string', 'default' => '*nodefault*',
        'help' => 'specify the subquery that will be used to filter the objects to be removed: "actions=to-Remove-Objects-Matching-Filter:subquery1" "subquery1=!(interface is.set)"'),
    ),
    'help' => "this action will go through all objects and see if they match the query you input and then remove them if it's the case."
);

//                                                    //
//                Source/Dest Based Actions           //
//
//                                                    //
RuleCallContext::$supportedActions[] = array(
    'name' => 'src-calculate-by-zones',
    'section' => 'address',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( ($rule->isPbfRule() && $rule->isZoneBased()) || ($rule->isDoSRule() && $rule->isZoneBasedFrom()) )
        {
            $string = "FROM is Zone based, not supported yet.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $rule->addressCalculationByZones('src', $context->arguments['mode'], $context->arguments['virtualRouter'], $context->arguments['template'], $context->arguments['vsys'], $context->isAPI);

    },
    'args' => & RuleCallContext::$commonActionFunctions['calculate-zones']['args'],
    'help' => & RuleCallContext::$commonActionFunctions['calculate-zones']['help']
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'dst-calculate-by-zones',
    'section' => 'address',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( ($rule->isPbfRule() && $rule->isZoneBased()) || ($rule->isDoSRule() && $rule->isZoneBasedFrom()) )
        {
            $string = "FROM is Zone based, not supported yet.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $rule->addressCalculationByZones('dst', $context->arguments['mode'], $context->arguments['virtualRouter'], $context->arguments['template'], $context->arguments['vsys'], $context->isAPI);

    },
    'args' => & RuleCallContext::$commonActionFunctions['calculate-zones']['args'],
    'help' => & RuleCallContext::$commonActionFunctions['calculate-zones']['help']
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'src-Add',
    'section' => 'address',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $objectFind = $rule->source->parentCentralStore->find($context->arguments['objName']);
        if( $objectFind === null )
        {
            mwarning("address-type object named '{$context->arguments['objName']}' not found", null, false);
            return false;
        }

        if( $context->isAPI )
            $rule->source->API_add($objectFind);
        else
            $rule->source->addObject($objectFind);
    },
    'args' => array('objName' => array('type' => 'string', 'default' => '*nodefault*')),
    'help' => "adds an object in the 'SOURCE' field of a rule, if that field was set to 'ANY' it will then be replaced by this object."
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'src-Add-from-file',
    'section' => 'address',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !isset($context->cachedList) )
        {
            // ( checked first: a file that is missing gave the PHP warning of file_get_contents() instead of the message
            //   below; a file without a line left $list undefined - a TypeError in count() )
            $list = array();
            if( !is_file( $context->arguments['file'] ) )
                derr("cannot open file '{$context->arguments['file']}'", null, FALSE);
            $text = file_get_contents( $context->arguments['file'] );

            if( $text === false )
                derr("cannot open file '{$context->arguments['file']}");

            $lines = explode("\n", $text);
            foreach( $lines as  $line)
            {
                $line = trim($line);
                if(strlen($line) == 0)
                    continue;
                $list[$line] = true;
            }

            $context->cachedList = &$list;
        }
        else
            $list = &$context->cachedList;

        if( count( $list ) == 0 )
            derr( 'called file: '.$context->arguments['file'].' is empty' );

        foreach( $list as $key => $item )
        {
            $objectFind = $rule->source->parentCentralStore->find( $key );
            if( $objectFind === null )
            {
                mwarning("address-type object named '{$key}' not found", null, false);
                continue;
            }


            if( $context->isAPI )
                $rule->source->API_add($objectFind);
            else
                $rule->source->addObject($objectFind);
        }
    },
    'args' => array('file' => Array( 'type' => 'string', 'default' => '*nodefault*') ),
    'help' => "adds all objects to the 'SOURCE' field of a rule, if that field was set to 'ANY' it will then be replaced by these objects defined in file."
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'src-Remove',
    'section' => 'address',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $objectFind = $rule->source->parentCentralStore->find($context->arguments['objName']);
        if( $objectFind === null )
        {
            mwarning("address-type object named '{$context->arguments['objName']}' not found", null, false);
            return false;
        }

        if( $context->isAPI )
            $rule->source->API_remove($objectFind);
        else
            $rule->source->remove($objectFind);
    },
    'args' => array('objName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'src-Remove-Objects-Matching-Filter',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->source->count() < 1 )
            return;

        $queryName = $context->arguments['SubqueryFilterName'];

        if( !isset($context->nestedQueries[$queryName]) )
        {
            derr("cannot find query filter called '{$queryName}'", null, FALSE);
        }

        $rQuery = new RQuery('address');
        $errorMessage = '';
        if( !$rQuery->parseFromString($context->nestedQueries[$queryName], $errorMessage) )
            derr("error while parsing query: {$context->nestedQueries[$queryName]}", null, FALSE);


        foreach( $rule->source->members() as $member )
        {
            if( $rQuery->matchSingleObject($member) )
            {
                $string = "removing object '{$member->name()}'... ";
                PH::ACTIONlog( $context, $string );
                
                if( $context->isAPI )
                    $rule->source->API_remove($member, TRUE);
                else
                    $rule->source->remove($member, TRUE, TRUE);

            }
        }

        if( $rule->source->count() < 1 )
        {
            $string = "no objects remaining so the Rule will be disabled...";
            PH::ACTIONlog( $context, $string );
            if( $context->isAPI )
                $rule->API_setDisabled(TRUE);
            else
                $rule->setDisabled(TRUE);

        }


    },
    'args' => array('SubqueryFilterName' => array('type' => 'string', 'default' => '*nodefault*',
        'help' => 'specify the subquery that will be used to filter the objects to be removed: "actions=src-Remove-Objects-Matching-Filter:subquery1" "subquery1=!(value ip4.included-in 192.168.10.0/24)"'),
    ),
    'help' => "this action will go through all objects and see if they match the query you input and then remove them if it's the case."
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'src-dst-swap',
    'section' => 'address',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isSecurityRule()  )
        {
            $string = "Rule is of type ".get_class($rule)." - not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $old_srcs = $rule->source->getAll();
        $old_dsts = $rule->destination->getAll();
        $old_tos = $rule->to->getAll();
        $old_froms = $rule->from->getAll();


        foreach( $old_srcs as $old_src )
        {
            $rule->source->remove($old_src, TRUE, TRUE);
            $rule->destination->addObject($old_src);
        }
        foreach( $old_dsts as $old_dst )
        {
            $rule->destination->remove($old_dst, TRUE, TRUE);
            $rule->source->addObject($old_dst);
        }
        foreach( $old_froms as $old_from )
        {
            $rule->from->removeZone($old_from, TRUE, TRUE);
            $rule->to->addZone($old_from);
        }
        foreach( $old_tos as $old_to )
        {
            $rule->to->removeZone($old_to, TRUE, TRUE);
            $rule->from->addZone($old_to);
        }

        if( $context->isAPI )
        {
            $rule->API_sync();
        }
    },
    'help' => "moves all source objects to destination and reverse."
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'dst-Remove-Objects-Matching-Filter',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->destination->count() < 1 )
            return;

        $queryName = $context->arguments['SubqueryFilterName'];

        if( !isset($context->nestedQueries[$queryName]) )
        {
            derr("cannot find query filter called '{$queryName}'", null, FALSE);
        }

        $rQuery = new RQuery('address');
        $errorMessage = '';
        if( !$rQuery->parseFromString($context->nestedQueries[$queryName], $errorMessage) )
            derr("error while parsing query: {$context->nestedQueries[$queryName]}\nError Message is: {$errorMessage}\n", null, FALSE);


        foreach( $rule->destination->members() as $member )
        {
            if( $rQuery->matchSingleObject($member) )
            {
                $string = "removing object '{$member->name()}'... ";
                PH::ACTIONlog( $context, $string );
                if( $context->isAPI )
                    $rule->destination->API_remove($member, TRUE);
                else
                    $rule->destination->remove($member, TRUE);

            }
        }

        if( $rule->destination->count() < 1 )
        {
            $string = "no objects remaining so the Rule will be disabled...";
            PH::ACTIONlog( $context, $string );
            if( $context->isAPI )
                $rule->API_setDisabled(TRUE);
            else
                $rule->setDisabled(TRUE);

        }


    },
    'args' => array('SubqueryFilterName' => array('type' => 'string', 'default' => '*nodefault*',
        'help' => 'specify the subquery that will be used to filter the objects to be removed: "actions=dst-Remove-Objects-Matching-Filter:subquery1" "subquery1=!(value ip4.included-in 192.168.10.0/24)"'),
    ),
    'help' => "this action will go through all objects and see if they match the query you input and then remove them if it's the case."
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'service-Remove-Objects-Matching-Filter',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !isset($rule->services) || $rule->services === null )
        {
            // a rule with one service ( NAT ) or without services
            $string = "this rule type has no list of services";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->services->count() < 1 )
            return;

        $queryName = $context->arguments['filterName'];
        $forceAny = $context->arguments['forceAny'];

        if( !isset($context->nestedQueries[$queryName]) )
        {
            derr("cannot find query filter called '{$queryName}'", null, FALSE);
        }

        $rQuery = new RQuery('service');
        $errorMessage = '';
        if( !$rQuery->parseFromString($context->nestedQueries[$queryName], $errorMessage) )
            derr("error while parsing query: {$context->nestedQueries[$queryName]}\nError Message is: {$errorMessage}\n", null, FALSE);


        foreach( $rule->services->members() as $member )
        {
            if( $rQuery->matchSingleObject($member) )
            {
                $string =  "  - removing object '{$member->name()}'... ";
                PH::ACTIONlog( $context, $string );
                if( $context->isAPI )
                    $rule->services->API_remove($member, TRUE, $forceAny);
                else
                    $rule->services->remove($member, TRUE, $forceAny);
            }
        }

        if( $rule->services->count() < 1 )
        {
            $string = "no objects remaining so the Rule will be disabled...";
            PH::ACTIONlog( $context, $string );
            if( $context->isAPI )
                $rule->API_setDisabled(TRUE);
            else
                $rule->setDisabled(TRUE);
        }


    },
    'args' => array(
        'filterName' => array('type' => 'string', 'default' => '*nodefault*',
            'help' => 'specify the query that will be used to filter the objects to be removed - 
example: \'actions=service-remove-objects-matching-filter:subquery1,true\' \'subquery1=(value > 600) && (object is.udp) && (value is.single.port)\''),
        'forceAny' => array('type' => 'bool', 'default' => 'false'),
    ),
    'help' => "this action will go through all objects and see if they match the query you input and then remove them if it's the case."
);


RuleCallContext::$supportedActions[] = array(
    'name' => 'src-Remove-Force-Any',
    'section' => 'address',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $objectFind = $rule->source->parentCentralStore->find($context->arguments['objName']);
        if( $objectFind === null )
        {
            mwarning("address-type object named '{$context->arguments['objName']}' not found", null, false);
            return false;
        }

        if( $context->isAPI )
            $rule->source->API_remove($objectFind, TRUE);
        else
            $rule->source->remove($objectFind, TRUE, TRUE);
    },
    'args' => array('objName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'dst-Add',
    'section' => 'address',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $objectFind = $rule->source->parentCentralStore->find($context->arguments['objName']);
        if( $objectFind === null )
        {
            mwarning("address-type object named '{$context->arguments['objName']}' not found", null, false);
            return false;
        }

        if( $context->isAPI )
            $rule->destination->API_add($objectFind);
        else
            $rule->destination->addObject($objectFind);
    },
    'args' => array('objName' => array('type' => 'string', 'default' => '*nodefault*')),
    'help' => "adds an object in the 'DESTINATION' field of a rule, if that field was set to 'ANY' it will then be replaced by this object."
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'dst-Add-from-file',
    'section' => 'address',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !isset($context->cachedList) )
        {
            // ( checked first: a file that is missing gave the PHP warning of file_get_contents() instead of the message
            //   below; a file without a line left $list undefined - a TypeError in count() )
            $list = array();
            if( !is_file( $context->arguments['file'] ) )
                derr("cannot open file '{$context->arguments['file']}'", null, FALSE);
            $text = file_get_contents( $context->arguments['file'] );

            if( $text === false )
                derr("cannot open file '{$context->arguments['file']}");

            $lines = explode("\n", $text);
            foreach( $lines as  $line)
            {
                $line = trim($line);
                if(strlen($line) == 0)
                    continue;
                $list[$line] = true;
            }

            $context->cachedList = &$list;
        }
        else
            $list = &$context->cachedList;

        if( count( $list ) == 0 )
            derr( 'called file: '.$context->arguments['file'].' is empty' );

        foreach( $list as $key => $item )
        {
            $objectFind = $rule->source->parentCentralStore->find( $key );
            if( $objectFind === null )
            {
                mwarning("address-type object named '{$key}' not found", null, false);
                continue;
            }

            if( $context->isAPI )
                $rule->destination->API_add($objectFind);
            else
                $rule->destination->addObject($objectFind);
        }
    },
    'args' => array('file' => Array( 'type' => 'string', 'default' => '*nodefault*') ),
    'help' => "adds all objects to the 'DESTINATION' field of a rule, if that field was set to 'ANY' it will then be replaced by these objects defined in file."
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'dst-Remove',
    'section' => 'address',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $objectFind = $rule->source->parentCentralStore->find($context->arguments['objName']);
        if( $objectFind === null )
        {
            mwarning("address-type object named '{$context->arguments['objName']}' not found", null, false);
            return false;
        }

        if( $context->isAPI )
            $rule->destination->API_remove($objectFind);
        else
            $rule->destination->remove($objectFind);
    },
    'args' => array('objName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'dst-Remove-Force-Any',
    'section' => 'address',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $objectFind = $rule->source->parentCentralStore->find($context->arguments['objName']);
        if( $objectFind === null )
        {
            $context->skipNotVisibleOrDie( 'address-type object', 'addressStore', $context->arguments['objName'] );
            return;
        }

        if( $context->isAPI )
            $rule->destination->API_remove($objectFind, TRUE);
        else
            $rule->destination->remove($objectFind, TRUE, TRUE);
    },
    'args' => array('objName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'src-set-Any',
    'section' => 'address',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $context->isAPI )
            $rule->source->API_setAny();
        else
            $rule->source->setAny();
    },
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'dst-set-Any',
    'section' => 'address',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $context->isAPI )
            $rule->destination->API_setAny();
        else
            $rule->destination->setAny();
    },
);


RuleCallContext::$supportedActions[] = array(
    'name' => 'src-Negate-Set',
    'section' => 'address',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !method_exists( $rule, 'setSourceIsNegated' ) )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "source negation is not supported for a rule of type '" . get_class( $rule ) . "'" );
            return;
        }
        if( $context->isAPI )
            $rule->API_setSourceIsNegated($context->arguments['YESorNO']);
        else
            $rule->setSourceIsNegated($context->arguments['YESorNO']);
    },
    'args' => array('YESorNO' => array('type' => 'bool', 'default' => '*nodefault*')),
    'help' => "manages Source Negation enablement"
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'dst-Negate-Set',
    'section' => 'address',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !method_exists( $rule, 'setDestinationIsNegated' ) )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "destination negation is not supported for a rule of type '" . get_class( $rule ) . "'" );
            return;
        }
        if( $context->isAPI )
            $rule->API_setDestinationIsNegated($context->arguments['YESorNO']);
        else
            $rule->setDestinationIsNegated($context->arguments['YESorNO']);
    },
    'args' => array('YESorNO' => array('type' => 'bool', 'default' => '*nodefault*')),
    'help' => "manages Destination Negation enablement"
);


//                                                 //
//              Tag property Based Actions         //
//                                                 //
RuleCallContext::$supportedActions[] = array(
    'name' => 'tag-Add',
    'section' => 'tag',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        $objectFind = $rule->tags->centralStore()->find($context->arguments['tagName']);
        if( $objectFind === null )
        {
            $context->skipNotVisibleOrDie( 'tag', 'tagStore', $context->arguments['tagName'] );
            return;
        }

        if( $context->isAPI )
            $rule->tags->API_addTag($objectFind);
        else
            $rule->tags->addTag($objectFind);
    },
    'args' => array('tagName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'tag-Add-Force',
    'section' => 'tag',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $context->isAPI )
        {
            $objectFind = $rule->tags->centralStore()->find($context->arguments['tagName']);
            if( $objectFind === null )
                $objectFind = $rule->tags->centralStore()->API_createTag($context->arguments['tagName']);
        }
        else
            $objectFind = $rule->tags->centralStore()->findOrCreate($context->arguments['tagName']);

        if( $context->arguments['tagColor'] != 'none' )
        {
            if( $context->isAPI )
                $objectFind->API_setColor($context->arguments['tagColor']);
            else
                $objectFind->setColor($context->arguments['tagColor']);
        }

        if( $context->isAPI )
            $rule->tags->API_addTag($objectFind);
        else
            $rule->tags->addTag($objectFind);
    },
    'args' => array('tagName' => array('type' => 'string', 'default' => '*nodefault*'), 'tagColor' => array('type' => 'string', 'default' => 'none')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'tag-Remove',
    'section' => 'tag',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        $objectFind = $rule->tags->centralStore()->find($context->arguments['tagName']);
        if( $objectFind === null )
        {
            $context->skipNotVisibleOrDie( 'tag', 'tagStore', $context->arguments['tagName'] );
            return;
        }

        if( $context->isAPI )
            $rule->tags->API_removeTag($objectFind);
        else
            $rule->tags->removeTag($objectFind);
    },
    'args' => array('tagName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'tag-Remove-All',
    'section' => 'tag',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        foreach( $rule->tags->tags() as $tag )
        {
            $string = "removing tag {$tag->name()}... ";
            PH::ACTIONlog( $context, $string );
            if( $context->isAPI )
                $rule->tags->API_removeTag($tag);
            else
                $rule->tags->removeTag($tag);

        }
    },
    //'args' => Array( 'tagName' => Array( 'type' => 'string', 'default' => '*nodefault*' ) ),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'tag-Remove-Regex',
    'section' => 'tag',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        $pattern = '/' . $context->arguments['regex'] . '/';
        foreach( $rule->tags->tags() as $tag )
        {
            $result = preg_match($pattern, $tag->name());
            if( $result === FALSE )
                derr("'$pattern' is not a valid regex", null, FALSE);
            if( $result == 1 )
            {
                $string = "removing tag {$tag->name()}... ";
                PH::ACTIONlog( $context, $string );
                if( $context->isAPI )
                    $rule->tags->API_removeTag($tag);
                else
                    $rule->tags->removeTag($tag);

            }
        }
    },
    'args' => array('regex' => array('type' => 'string', 'default' => '*nodefault*')),
);


//                                                   //
//                Services Based Actions             //
//                                                   //
RuleCallContext::$supportedActions[] = array(
    'name' => 'service-Set-AppDefault',
    'section' => 'service',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !isset( $rule->services ) || $rule->services === null )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "services are not supported for a rule of type '" . get_class( $rule ) . "'" );
            return;
        }
        if( !$rule->isSecurityRule()  )
        {
            $string = "Rule is of type ".get_class($rule)." - not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
            $rule->services->API_setApplicationDefault();
        else
            $rule->services->setApplicationDefault();
    },
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'service-Set-Any',
    'section' => 'service',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !isset( $rule->services ) || $rule->services === null )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "services are not supported for a rule of type '" . get_class( $rule ) . "'" );
            return;
        }
        if( $rule->isNatRule()  )
        {
            /** @var NatRule $rule */
            $string = "Rule is of type ".get_class($rule)." - implementation missing";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        elseif( $rule->isAppOverrideRule()  )
        {
            $string = "Rule is of type ".get_class($rule)." - not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        /** @var SecurityRule $rule */
        if( $context->isAPI )
            $rule->services->API_setAny();
        else
            $rule->services->setAny();
    },
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'service-Add',
    'section' => 'service',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !isset( $rule->services ) || $rule->services === null )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "services are not supported for a rule of type '" . get_class( $rule ) . "'" );
            return;
        }
        $objectFind = $rule->services->parentCentralStore->find($context->arguments['svcName']);
        if( $objectFind === null )
        {
            $context->skipNotVisibleOrDie( 'service', 'serviceStore', $context->arguments['svcName'] );
            return;
        }

        if( $context->isAPI )
            $rule->services->API_add($objectFind);
        else
            $rule->services->add($objectFind);
    },
    'args' => array('svcName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'service-Remove',
    'section' => 'service',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !isset( $rule->services ) || $rule->services === null )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "services are not supported for a rule of type '" . get_class( $rule ) . "'" );
            return;
        }
        $objectFind = $rule->services->parentCentralStore->find($context->arguments['svcName']);
        if( $objectFind === null )
        {
            $context->skipNotVisibleOrDie( 'service', 'serviceStore', $context->arguments['svcName'] );
            return;
        }

        if( $context->isAPI )
            $rule->services->API_remove($objectFind);
        else
            $rule->services->remove($objectFind);
    },
    'args' => array('svcName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'service-Remove-Force-Any',
    'section' => 'service',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !isset( $rule->services ) || $rule->services === null )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "services are not supported for a rule of type '" . get_class( $rule ) . "'" );
            return;
        }
        $objectFind = $rule->services->parentCentralStore->find($context->arguments['svcName']);
        if( $objectFind === null )
        {
            $context->skipNotVisibleOrDie( 'service', 'serviceStore', $context->arguments['svcName'] );
            return;
        }

        if( $context->isAPI )
            $rule->services->API_remove($objectFind, TRUE, TRUE);
        else
            $rule->services->remove($objectFind, TRUE, TRUE);
    },
    'args' => array('svcName' => array('type' => 'string', 'default' => '*nodefault*')),
);


//                                                   //
//                App Based Actions                  //
//                                                   //
RuleCallContext::$supportedActions[] = array(
    'name' => 'app-Set-Any',
    'section' => 'app',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isSecurityRule()  )
        {
            $string = "Rule is NOT of type Security";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }


        if( $context->isAPI )
            $rule->apps->API_setAny();
        else
            $rule->apps->setAny();
    },
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'app-Add',
    'section' => 'app',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !isset( $rule->apps ) || $rule->apps === null )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "applications are not supported for a rule of type '" . get_class( $rule ) . "'" );
            return;
        }
        $appName = $context->arguments['appName'];

        $objectFind = $rule->apps->parentCentralStore->find($appName);
        if( $objectFind === null )
        {
            $context->skipNotVisibleOrDie( 'application', 'appStore', $appName );
            return;
        }

        $string = "adding application '{$appName}'... ";
        PH::ACTIONlog( $context, $string );

        if( $context->isAPI )
            $rule->apps->API_addApp($objectFind);
        else
            $rule->apps->addApp($objectFind);
    },
    'args' => array('appName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'app-Add-Force',
    'section' => 'app',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !isset( $rule->apps ) || $rule->apps === null )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "applications are not supported for a rule of type '" . get_class( $rule ) . "'" );
            return;
        }
        $objectFind = $rule->apps->parentCentralStore->findorCreate($context->arguments['appName']);
        if( $objectFind === null )
        {
            $context->skipNotVisibleOrDie( 'application', 'appStore', $context->arguments['appName'] );
            return;
        }

        if( $context->isAPI )
            $rule->apps->API_addApp($objectFind);
        else
            $rule->apps->addApp($objectFind);
    },
    'args' => array('appName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'app-Remove',
    'section' => 'app',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !isset( $rule->apps ) || $rule->apps === null )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "applications are not supported for a rule of type '" . get_class( $rule ) . "'" );
            return;
        }
        $objectFind = $rule->apps->parentCentralStore->find($context->arguments['appName']);
        if( $objectFind === null )
        {
            $context->skipNotVisibleOrDie( 'application', 'appStore', $context->arguments['appName'] );
            return;
        }

        if( $context->isAPI )
            $rule->apps->API_removeApp($objectFind);
        else
            $rule->apps->removeApp($objectFind);
    },
    'args' => array('appName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'app-Remove-Force-Any',
    'section' => 'app',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !isset( $rule->apps ) || $rule->apps === null )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "applications are not supported for a rule of type '" . get_class( $rule ) . "'" );
            return;
        }
        $objectFind = $rule->apps->parentCentralStore->find($context->arguments['appName']);
        if( $objectFind === null )
        {
            $context->skipNotVisibleOrDie( 'application', 'appStore', $context->arguments['appName'] );
            return;
        }

        if( $context->isAPI )
            $rule->apps->API_removeApp($objectFind, TRUE, TRUE);
        else
            $rule->apps->removeApp($objectFind, TRUE, TRUE);
    },
    'args' => array('appName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'app-Fix-Dependencies',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isSecurityRule() )
            return null;

        if( $rule->apps->count() < 1 )
            return null;

        if( !$rule->actionIsAllow() )
            return null;

        $app_depends_on = array();
        $app_array = array();
        foreach( $rule->apps->membersExpanded() as $app )
        {
            /** @var App $app */

            $app_array[$app->name()] = $app->name();
            $app->getAll_Dependencies($app_depends_on);
        }

        foreach( $app_depends_on as $app => $dependencies )
        {
            if( !isset($app_array[$app]) )
            {
                $add_app = $rule->owner->owner->appStore->find($app);
                if( $context->arguments['fix'] )
                {
                    if( $context->isAPI )
                        $rule->apps->API_addApp($add_app);
                    else
                        $rule->apps->addApp($add_app);
                }

                $string = "app-id: " . $app . " is missing in rule";
                PH::ACTIONlog( $context, $string );
            }
        }
    },
    'args' => array('fix' => array('type' => 'bool', 'default' => 'no'),)

);

RuleCallContext::$supportedActions[] = array(
    'name' => 'app-Usage-clear',
    'section' => 'app',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $context->isAPI )
            $rule->API_clearPolicyAppUsageDATA();
        else
        {
            $string = "only supported via API";
            PH::ACTIONlog( $context, $string );
        }
    },
);

/*
RuleCallContext::$supportedActions[] = Array(
    'name' => 'app-Usage-clear-FastAPI',
    'section' => 'app',
    'GlobalInitFunction' => function(RuleCallContext $context)
    {
        $context->uuid = array();
    },
    'MainFunction' => function(RuleCallContext $context)
    {
        $rule = $context->object;

        if( $context->isAPI )
            $context->uuid[] = $rule->uuid();
        else
            PH::print_stdout( "only supported via API");
    },
    'GlobalFinishFunction' => function(RuleCallContext $context)
    {
        $context->clearPolicyAppUsageDATA_doBundled_API_Call( $context->uuid );
    },
);
*/
//                                                 //
//               Target based Actions                 //
//                                                 //
RuleCallContext::$supportedActions[] = array(
    'name' => 'target-Set-Any',
    'section' => 'target',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->target_isAny() )
        {
            $string = "target is already ANY";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
            $rule->API_target_setAny();
        else
            $rule->target_setAny();
    },
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'target-Negate-Set',
    'section' => 'target',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $rule->target_isNegated() == $context->arguments['trueOrFalse'] )
        {
            $string = "target negation is already '" . boolYesNo($rule->target_isNegated()) . "''";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
            $rule->API_target_negateSet($context->arguments['trueOrFalse']);
        else
            $rule->target_negateSet($context->arguments['trueOrFalse']);
    },
    'args' => array('trueOrFalse' => array('type' => 'bool', 'default' => '*nodefault*'))
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'target-Add-Device',
    'section' => 'target',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $vsys = null;
        if( $context->arguments['vsys'] != '*NULL*' )
            $vsys = $context->arguments['vsys'];
        $serial = $context->arguments['serial'];
        if( !preg_match('/^[a-zA-Z0-9]+$/', $serial) )
            derr("Invalid serial number format.");

        if( $rule->target_hasDeviceAndVsys($serial, $vsys) )
        {
            $string = "firewall/vsys is already in the target";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
            $rule->API_target_addDevice($serial, $vsys);
        else
            $rule->target_addDevice($serial, $vsys);

    },
    'args' => array('serial' => array('type' => 'string', 'default' => '*nodefault*'),
        'vsys' => array('type' => 'string', 'default' => '*NULL*', 'help' => 'if target firewall is single VSYS you should ignore this argument, otherwise just input it')
    ),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'target-Remove-Device',
    'section' => 'target',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $vsys = null;
        if( $context->arguments['vsys'] != '*NULL*' )
            $vsys = $context->arguments['vsys'];
        $serial = $context->arguments['serial'];
        if( !preg_match('/^[a-zA-Z0-9]+$/', $serial) )
            derr("Invalid serial number format.");

        if( !$rule->target_hasDeviceAndVsys($serial, $vsys) )
        {
            $string = "firewall/vsys does not have this Device/VSYS";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
            $rule->API_target_removeDevice($serial, $vsys);
        else
            $rule->target_removeDevice($serial, $vsys);

    },
    'args' => array('serial' => array('type' => 'string', 'default' => '*nodefault*'),
        'vsys' => array('type' => 'string', 'default' => '*NULL*')
    ),
);


//                                                 //
//               Log based Actions                 //
//                                                 //
RuleCallContext::$supportedActions[] = array(
    'name' => 'logStart-Enable',
    'name' => 'logStart-Enable',
    'section' => 'log',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
        {
            $string = "this is not a security rule";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
        {
            if( $rule->isDefaultSecurityRule() )
            {
                $rule->API_setAction( $rule->action() );
                $rule->API_setLogEnd($rule->logEnd());
                $rule->API_setLogStart(TRUE);
            }
            else
                $rule->API_setLogStart(TRUE);
        }
        else
            $rule->setLogStart(TRUE);
    },
    'help' => 'disables "log at start" in a security rule'
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'logStart-Disable',
    'section' => 'log',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
        {
            $string = "this is not a security rule";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
        {
            if( $rule->isDefaultSecurityRule() )
            {
                $rule->API_setAction( $rule->action() );
                $rule->API_setLogEnd($rule->logEnd());
                $rule->API_setLogStart(FALSE);
            }
            else
                $rule->API_setLogStart(FALSE);
        }
        else
            $rule->setLogStart(FALSE);
    },
    'help' => 'enables "log at start" in a security rule'
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'logStart-Enable-FastAPI',
    'section' => 'log',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        #supporting issue
        #if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
        if( !$rule->isSecurityRule() )
        {
            $string = "this is not a security rule";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( !$context->isAPI )
        {
            $string = "only supported in API mode!";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }


        if( $rule->setLogStart(TRUE) )
        {
            $string = "QUEUED for bundled API call";
            PH::ACTIONlog( $context, $string );
            $context->addRuleToMergedApiChange('<log-start>yes</log-start>');
        }
    },
    'GlobalFinishFunction' => function (RuleCallContext $context) {
        $context->doBundled_API_Call();
    },
    'help' => "enables 'log at start' in a security rule.\n'FastAPI' allows API commands to be sent all at once instead of a single call per rule, allowing much faster execution time."
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'logStart-Disable-FastAPI',
    'section' => 'log',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        #supporting issue
        #if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
        if( !$rule->isSecurityRule() )
        {
            $string = "this is not a security rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( !$context->isAPI )
        {
            $string = "only supported in API mode!";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }


        if( $rule->setLogStart(FALSE) )
        {
            $string = "QUEUED for bundled API call";
            PH::ACTIONlog( $context, $string );
            $context->addRuleToMergedApiChange('<log-start>no</log-start>');
        }
    },
    'GlobalFinishFunction' => function (RuleCallContext $context) {
        $context->doBundled_API_Call();
    },
    'help' => "disables 'log at start' in a security rule.\n'FastAPI' allows API commands to be sent all at once instead of a single call per rule, allowing much faster execution time."
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'logEnd-Enable',
    'section' => 'log',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
        {
            $string = "this is not a security rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
        {
            if( $rule->isDefaultSecurityRule() )
            {
                $rule->API_setAction( $rule->action() );
                $rule->API_setLogStart($rule->logStart());
                $rule->API_setLogEnd(TRUE);
            }
            else
                $rule->API_setLogEnd(TRUE);
        }
        else
            $rule->setLogEnd(TRUE);
    },
    'help' => "enables 'log at end' in a security rule."
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'logEnd-Disable',
    'section' => 'log',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
        {
            $string = "this is not a security rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
        {
            if( $rule->isDefaultSecurityRule() )
            {
                $rule->API_setAction( $rule->action() );
                $rule->API_setLogStart($rule->logStart());
                $rule->API_setLogEnd(FALSE);
            }
            else
                $rule->API_setLogEnd(FALSE);
        }
        else
            $rule->setLogEnd(FALSE);
    },
    'help' => "disables 'log at end' in a security rule."
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'logend-Disable-FastAPI',
    'section' => 'log',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        #supporting issue
        #if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
        if( !$rule->isSecurityRule() )
        {
            $string = "this is not a security rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( !$context->isAPI )
        {
            $string = "only supported in API mode!";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $rule->setLogEnd(FALSE) )
        {
            $string = "QUEUED for bundled API call";
            PH::ACTIONlog( $context, $string );
            $context->addRuleToMergedApiChange('<log-end>no</log-end>');
        }
    },
    'GlobalFinishFunction' => function (RuleCallContext $context) {
        $context->doBundled_API_Call();
    },
    'help' => "disables 'log at end' in a security rule.\n'FastAPI' allows API commands to be sent all at once instead of a single call per rule, allowing much faster execution time."
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'logend-Enable-FastAPI',
    'section' => 'log',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        #supporting issue
        #if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
        if( !$rule->isSecurityRule() )
        {
            $string = "this is not a security rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( !$context->isAPI )
        {
            $string = "only supported in API mode!";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $rule->setLogEnd(TRUE) )
        {
            $string = "QUEUED for bundled API call";
            PH::ACTIONlog( $context, $string );
            $context->addRuleToMergedApiChange('<log-end>yes</log-end>');
        }
    },
    'GlobalFinishFunction' => function (RuleCallContext $context) {
        $context->doBundled_API_Call();
    },
    'help' => "enables 'log at end' in a security rule.\n'FastAPI' allows API commands to be sent all at once instead of a single call per rule, allowing much faster execution time."
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'logSetting-set',
    'section' => 'log',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() && !$rule->isDecryptionRule() )
        {
            $string = "this is not a security rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $LogprofName = $context->arguments['profName'];
        // SCM: a rule of a snippet can use the profiles of 'All' and of the snippets attached to 'All'
        $LogProfObject = PH::findForLocation( $rule->owner->owner, 'LogProfileStore', $LogprofName );
        if( $LogProfObject === null )
        {
            mwarning( "LogProfile: '".$LogprofName."' not available in this configuration", null, False );
            return;
        }
        if( $context->isAPI )
        {
            if( $rule->isDefaultSecurityRule() )
            {
                $rule->API_setAction( $rule->action() );
                $rule->API_setLogStart($rule->logStart());
                $rule->API_setLogEnd($rule->logEnd());
                $rule->API_setLogSetting($LogprofName);
            }
            else
                $rule->API_setLogSetting($LogprofName);
        }
        else
            $rule->setLogSetting($LogprofName);
    },
    'args' => array('profName' => array('type' => 'string', 'default' => '*nodefault*')),
    'help' => "Sets log setting/forwarding profile of a Security rule to the value specified."
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'logSetting-set-force',
    'section' => 'log',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() && !$rule->isDecryptionRule() )
        {
            $string = "this is not a security rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
        {
            if( $rule->isDefaultSecurityRule() )
            {
                $rule->API_setAction( $rule->action() );
                $rule->API_setLogStart($rule->logStart());
                $rule->API_setLogEnd($rule->logEnd());
                $rule->API_setLogSetting($context->arguments['profName']);
            }
            else
                $rule->API_setLogSetting($context->arguments['profName']);
        }
        else
            $rule->setLogSetting($context->arguments['profName']);
    },
    'args' => array('profName' => array('type' => 'string', 'default' => '*nodefault*')),
    'help' => "Sets log setting/forwarding profile of a Security rule to the value specified."
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'logSetting-set-FastAPI',
    'section' => 'log',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() && !$rule->isDecryptionRule() )
        {
            $string = "this is not a security rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( !$context->isAPI )
        {
            $string = "only supported in API mode!";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        // the same check as logSetting-set ( before: any name was written, also one that is no log forwarding profile )
        if( PH::findForLocation( $rule->owner->owner, 'LogProfileStore', $context->arguments['profName'] ) === null )
        {
            mwarning( "LogProfile: '" . $context->arguments['profName'] . "' not available in this configuration", null, False );
            return;
        }

        if( $rule->setLogSetting($context->arguments['profName']) )
        {
            $string = "QUEUED for bundled API call";
            PH::ACTIONlog( $context, $string );
            $context->addRuleToMergedApiChange('<log-setting>' . PH::panosphp_htmlspecialchars( $context->arguments['profName'] ) . '</log-setting>');
        }
    },
    'GlobalFinishFunction' => function (RuleCallContext $context) {
        $context->doBundled_API_Call();
    },
    'args' => array('profName' => array('type' => 'string', 'default' => '*nodefault*')),
    'help' => "Sets log setting/forwarding profile of a Security rule to the value specified."
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'logSetting-disable',
    'section' => 'log',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() && !$rule->isDecryptionRule() )
        {
            $string = "this is not a security rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
        {
            if( $rule->isDefaultSecurityRule() )
            {
                $rule->API_setAction( $rule->action() );
                $rule->API_setLogStart($rule->logStart());
                $rule->API_setLogEnd($rule->logEnd());
                $rule->API_setLogSetting(null);
            }
            else
                $rule->API_setLogSetting(null);
        }
        else
            $rule->setLogSetting(null);
    },
    'help' => "Remove log setting/forwarding profile of a Security rule if any."
);


//                                                   //
//                Security profile Based Actions     //
//                                                   //
RuleCallContext::$supportedActions[] = array(
    'name' => 'securityProfile-Group-Set',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
        {
            $string = "this is not a Security rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $secprofgroupName = $context->arguments['profName'];
        // SCM: a rule of a snippet can use the groups of 'All' and of the snippets attached to 'All'
        $secprofgroupObject = PH::findForLocation( $rule->owner->owner, 'securityProfileGroupStore', $secprofgroupName );
        if( $secprofgroupObject === null )
        {
            mwarning( "SecurityProfileGroup: '".$secprofgroupName."' not available in this configuration", null, False );
            return;
        }

        if( $context->isAPI )
            // a default security rule as well ( before: API_sync() of the rule without the group - the group was not
            // set, the device lost it )
            $rule->API_setSecurityProfileGroup($secprofgroupName);
        else
            $rule->setSecurityProfileGroup($secprofgroupName);
    },
    'args' => array('profName' => array('type' => 'string', 'default' => '*nodefault*'))
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'securityProfile-Group-Set-Force',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
        {
            $string = "this is not a Security rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
        {
            mwarning( "not supported yet" );
        }
        else
        {
            $objectFind = $rule->owner->owner->securityProfileGroupStore->findOrCreate( $context->arguments['profName'] );
        }


        if( $context->isAPI )
            // a default security rule as well ( before: API_sync() of the rule without the group - the group was not
            // set, the device lost it )
            $rule->API_setSecurityProfileGroup($context->arguments['profName']);
        else
            $rule->setSecurityProfileGroup($context->arguments['profName']);
    },
    'args' => array('profName' => array('type' => 'string', 'default' => '*nodefault*'))
);
RuleCallContext::$supportedActions[] = Array(
    'name' => 'securityProfile-replace-by-Group',
    'MainFunction' => function(RuleCallContext $context)
    {
        /*
         * @var securityRule $rule
         */
        $rule = $context->object;

        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return false;

        if( $rule->securityProfileIsBlank() || $rule->securityProfileType() == "group" )
            return false;


        $profiles = $rule->securityProfiles();
        $profiles_obj = $rule->securityProfiles_obj();


        $rule_secprof = $rule->owner->owner->securityProfileGroupStore->calculateHash( $profiles );

        // also the profile groups of the parent device-groups / shared (same profile objects only)
        $secprofgroup = $rule->owner->owner->securityProfileGroupStore->findByHash( $rule_secprof, TRUE, $profiles_obj );
        if( $secprofgroup == null )
        {
            #PH::print_stdout( PH::boldText(  "SecurityProfileGroup not found\n" );
            $secprofgroup = $rule->owner->owner->securityProfileGroupStore->createSecurityProfileGroup_based_Profile( $profiles, $profiles_obj );
        }

        if( $secprofgroup != null )
        {
            $string ="        * set SecurityProfileGroup: ".PH::boldText( $secprofgroup->name() );
            PH::ACTIONlog( $context, $string );

            $rule->setSecurityProfileGroup( $secprofgroup->name() );
            if( $context->isAPI )
                $rule->API_sync();
        }
    }
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'securityProfile-Profile-Set',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        $type = $context->arguments['type'];
        $profName = $context->arguments['profName'];

        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
        {
            $string = "this is not a Security rule";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        // SecurityRule::SECPROF_TYPES: the store of the type (this location or above) and the setter of the rule
        if( !isset( SecurityRule::SECPROF_TYPES[$type] ) )
            derr( "unsupported profile type '{$type}'" );
        $def = SecurityRule::SECPROF_TYPES[$type];
        $store = $def['store'];
        $profName_obj = isset( $rule->owner->owner->$store ) ? $rule->owner->owner->$store->find( $profName ) : null;
        if( $profName_obj === null && !in_array( $profName, $def['predefined'], TRUE ) )
            PH::ACTIONlog( $context, "profile '" . $profName . "' (" . $type . ") not found in the location or above - written as name" );
        $setter = $def['set'];
        $ret = $rule->$setter( $profName_obj !== null ? $profName_obj : $profName );
        if( !$ret )
        {
            $string = "no change detected" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }


        if( $context->isAPI )
        {
            $xpath = $rule->getXPath() . '/profile-setting';
            $con = findConnectorOrDie($rule);
            $con->sendEditRequest($xpath, DH::dom_to_xml($rule->secprofroot, -1, FALSE));
        }
        else
            $rule->rewriteSecProfXML();

    },
    'args' => array('type' => array('type' => 'string', 'default' => '*nodefault*',
        'choices' => array('virus', 'vulnerability', 'url-filtering', 'data-filtering', 'file-blocking', 'spyware', 'wildfire', "virus-and-wildfire", "dns-security")),
        'profName' => array('type' => 'string', 'default' => '*nodefault*'))
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'securityProfile-Remove',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        $type = $context->arguments['type'];

        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
        {
            $string = "this is not a Security rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $ret = TRUE;
        $profName = null;

        if( $type == "any" )
        {
            if( $context->isAPI )
                $rule->API_removeSecurityProfile();
            else
                $rule->removeSecurityProfile();
        }
        // SecurityRule::SECPROF_TYPES: the setter of the type (null: none of this type)
        elseif( isset( SecurityRule::SECPROF_TYPES[$type] ) )
        {
            $setter = SecurityRule::SECPROF_TYPES[$type]['set'];
            $ret = $rule->$setter( $profName );
        }
        else
            derr("unsupported profile type '{$type}'");

        if( $type != "any" )
        {
            if( !$ret )
            {
                $string = "no change detected" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
            }


            if( $context->isAPI )
            {
                $xpath = $rule->getXPath() . '/profile-setting';
                $con = findConnectorOrDie($rule);
                $con->sendEditRequest($xpath, DH::dom_to_xml($rule->secprofroot, -1, FALSE));
            }
            else
                $rule->rewriteSecProfXML();
        }

    },
    'args' => array('type' => array('type' => 'string', 'default' => 'any',
        'choices' => array('any', 'virus', 'vulnerability', 'url-filtering', 'data-filtering', 'file-blocking', 'spyware', 'wildfire', "virus-and-wildfire", "dns-security"))
    )
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'securityProfile-Remove-FastAPI',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
        {
            $string = "this is not a Security rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( !$context->isAPI )
        {
            $string = "only supported in API mode!";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $rule->removeSecurityProfile() )
        {
            $string = "QUEUED for bundled API call";
            PH::ACTIONlog( $context, $string );
            $context->addRuleToMergedApiChange('<profile-setting><profiles/></profile-setting>');
        }
    },
    'GlobalFinishFunction' => function (RuleCallContext $context) {
        $context->doBundled_API_Call();
    },
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'securityProfile-Group-Set-FastAPI',
    'section' => 'log',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
        {
            $string = "this is not a Security rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( !$context->isAPI )
        {
            $string = "only supported in API mode!";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        // the same check as securityProfile-Group-Set ( before: also a group that the location of the rule can not see )
        if( PH::findForLocation( $rule->owner->owner, 'securityProfileGroupStore', $context->arguments['profName'] ) === null )
        {
            mwarning( "SecurityProfileGroup: '" . $context->arguments['profName'] . "' not available in this configuration", null, False );
            return;
        }

        if( $rule->setSecurityProfileGroup($context->arguments['profName']) )
        {
            $string = "QUEUED for bundled API call";
            PH::ACTIONlog( $context, $string );
            $context->addRuleToMergedApiChange('<profile-setting><group><member>' . PH::panosphp_htmlspecialchars( $context->arguments['profName'] ) . '</member></group></profile-setting>');
        }
    },
    'GlobalFinishFunction' => function (RuleCallContext $context) {
        $context->doBundled_API_Call();
    },
    'args' => array('profName' => array('type' => 'string', 'default' => '*nodefault*'))
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'description-Append',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        $description = $rule->description();


        $textToAppend = "";
        if( $description != "" )
            $textToAppend = " ";
        if( $context->arguments['newline'] == 'yes' )
            $textToAppend = "\n";

        $newName = $context->arguments['stringFormula'];

        if( strpos($newName, '$$comma$$') !== FALSE )
            $newName = str_replace('$$comma$$', ",", $newName);
        if( strpos($newName, '$$forwardslash$$') !== FALSE )
            $newName = str_replace('$$forwardslash$$', "/", $newName);
        if( strpos($newName, '$$colon$$') !== FALSE )
            $newName = str_replace('$$colon$$', ":", $newName);
        if( strpos($newName, '$$pipe$$') !== FALSE )
            $newName = str_replace('$$pipe$$', "|", $newName);
        if( strpos($newName, '$$newline$$') !== FALSE )
            $newName = str_replace('$$newline$$', "\n", $newName);
        if( strpos($newName, '$$space$$') !== FALSE )
            $newName = str_replace('$$space$$', " ", $newName);

        if( strpos($newName, '$$current.name$$') !== FALSE )
        {
            $textToAppend .= str_replace('$$current.name$$', $rule->name(), $newName);
        }
        else
        {
            $textToAppend .= $newName;
        }

        if( $context->object->owner->owner->version < 71 )
            $max_length = 253;
        else
            $max_length = 1020;

        if( strlen($description) + strlen($textToAppend) > $max_length )
        {
            $string = "resulting description is too long" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "new description will be: '{$description}{$textToAppend}' ... ";
        PH::ACTIONlog( $context, $string );

        if( $context->isAPI )
            $rule->API_setDescription($description . $textToAppend);
        else
            $rule->setDescription($description . $textToAppend);
    },
    'args' => array(
        'stringFormula' => array(
            'type' => 'string',
            'default' => '*nodefault*',
            'help' =>
                "This string is used to compose a name. You can use the following aliases :\n" .
                "  - \$\$current.name\$\$ : current name of the object\n" .
                "  - \$\$comma\$\$ or \$\$forwardslash\$\$ or \$\$colon\$\$ or \$\$pipe\$\$ or \$\$newline\$\$ or \$\$space\$\$ ; example 'actions=description-append:\$\$comma\$\$word1'"
        ),
        'newline' => array('type' => 'bool', 'default' => 'no'))
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'description-Prepend',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        $description = $rule->description();


        $textToPrepend = $context->rawArguments['text'];
        if( $context->arguments['newline'] == 'yes' )
            $textToPrepend .= "\n";

        if( strpos($textToPrepend, '$$comma$$') !== FALSE )
            $textToPrepend = str_replace('$$comma$$', ",", $textToPrepend);
        if( strpos($textToPrepend, '$$forwardslash$$') !== FALSE )
            $textToPrepend = str_replace('$$forwardslash$$', "/", $textToPrepend);
        if( strpos($textToPrepend, '$$colon$$') !== FALSE )
            $textToPrepend = str_replace('$$colon$$', ":", $textToPrepend);
        if( strpos($textToPrepend, '$$pipe$$') !== FALSE )
            $textToPrepend = str_replace('$$pipe$$', "|", $textToPrepend);
        if( strpos($textToPrepend, '$$newline$$') !== FALSE )
            $textToPrepend = str_replace('$$newline$$', "\n", $textToPrepend);
        if( strpos($textToPrepend, '$$space$$') !== FALSE )
            $textToPrepend = str_replace('$$space$$', " ", $textToPrepend);

        if( $context->object->owner->owner->version < 71 )
            $max_length = 253;
        else
            $max_length = 1020;

        if( strlen($description) + strlen($textToPrepend) > $max_length )
        {
            $string = "resulting description is too long" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "new description will be: '{$textToPrepend}{$description}' ... ";
        PH::ACTIONlog( $context, $string );

        if( $context->isAPI )
            $rule->API_setDescription($textToPrepend . $description);
        else
            $rule->setDescription($textToPrepend . $description);
    },
    'args' => array(
        'text' => array(
            'type' => 'string',
            'default' => '*nodefault*',
            'help' =>
                "This string is used to compose a name. You can use the following aliases :\n" .
                "  - \$\$comma\$\$ or \$\$forwardslash\$\$ or \$\$colon\$\$ or \$\$pipe\$\$ or \$\$newline\$\$ or \$\$space\$\$ ; example 'actions=description-prepend:\$\$comma\$\$word1'"
        ),
        'newline' => array('type' => 'bool', 'default' => 'no')

    )
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'description-Replace-Character',
    'MainFunction' => function (RuleCallContext $context) {

        $object = $context->object;

        $pregReplace = FALSE;

        $characterToreplace = $context->arguments['search'];
        if( strpos($characterToreplace, '$$comma$$') !== FALSE )
            $characterToreplace = str_replace('$$comma$$', ",", $characterToreplace);
        if( strpos($characterToreplace, '$$forwardslash$$') !== FALSE )
            $characterToreplace = str_replace('$$forwardslash$$', "/", $characterToreplace);
        if( strpos($characterToreplace, '$$colon$$') !== FALSE )
            $characterToreplace = str_replace('$$colon$$', ":", $characterToreplace);
        if( strpos($characterToreplace, '$$pipe$$') !== FALSE )
            $characterToreplace = str_replace('$$pipe$$', "|", $characterToreplace);
        if( strpos($characterToreplace, '$$newline$$') !== FALSE )
            $characterToreplace = str_replace('$$newline$$', "\n", $characterToreplace);
        if( strpos($characterToreplace, '$$space$$') !== FALSE )
            $characterToreplace = str_replace('$$space$$', " ", $characterToreplace);
        if( strpos($characterToreplace, '$$appRID#$$') !== FALSE )
        {
            $characterToreplace = str_replace('$$appRID#$$', "appRID#[0-9]+", $characterToreplace);
            $pregReplace = TRUE;
        }


        $characterForreplace = $context->arguments['replace'];
        if( strpos($characterForreplace, '$$comma$$') !== FALSE )
            $characterForreplace = str_replace('$$comma$$', ",", $characterForreplace);
        if( strpos($characterForreplace, '$$forwardslash$$') !== FALSE )
            $characterForreplace = str_replace('$$forwardslash$$', "/", $characterForreplace);
        if( strpos($characterForreplace, '$$colon$$') !== FALSE )
            $characterForreplace = str_replace('$$colon$$', ":", $characterForreplace);
        if( strpos($characterForreplace, '$$pipe$$') !== FALSE )
            $characterForreplace = str_replace('$$pipe$$', "|", $characterForreplace);
        if( strpos($characterForreplace, '$$newline$$') !== FALSE )
            $characterForreplace = str_replace('$$newline$$', "\n", $characterForreplace);
        if( strpos($characterForreplace, '$$space$$') !== FALSE )
            $characterForreplace = str_replace('$$space$$', " ", $characterForreplace);

        $description = $object->description();

        if( $pregReplace )
        {
            //todo add regex replacement 20210305
            $newDescription = preg_replace('/ appRID#[0-9]+/', $characterForreplace, $description);
        }
        else
            $newDescription = str_replace($characterToreplace, $characterForreplace, $description);


        if( $description == $newDescription )
        {
            $string = "new and old description are the same" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "new description will be '{$newDescription}'";
        PH::ACTIONlog( $context, $string );

        if( $context->isAPI )
            $object->API_setDescription($newDescription);
        else
            $object->setDescription($newDescription);


    },
    'args' => array(
        'search' => array('type' => 'string', 'default' => '*nodefault*'),
        'replace' => array('type' => 'string', 'default' => '')
    ),
    'help' => 'possible variable $$comma$$ or $$forwardslash$$ or $$colon$$ or $$pipe$$ or $$newline$$ or $$space$$ or $$appRID#$$; example "actions=description-Replace-Character:$$comma$$word1"'
);

//                                                   //
//                Other property Based Actions       //
//                                                   //
RuleCallContext::$supportedActions[] = array(
    'name' => 'enabled-Set',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $context->isAPI )
            $rule->API_setEnabled($context->arguments['trueOrFalse']);
        else
            $rule->setEnabled($context->arguments['trueOrFalse']);
    },
    'args' => array('trueOrFalse' => array('type' => 'bool', 'default' => 'yes'))
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'enabled-Set-FastAPI',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$context->isAPI )
            derr('you cannot call this action without API mode', null, FALSE);

        if( $rule->setEnabled($context->arguments['trueOrFalse']) )
        {
            $string = "QUEUED for bundled API call";
            PH::ACTIONlog( $context, $string );
            $context->addRuleToMergedApiChange('<disabled>' . boolYesNo(!$context->arguments['trueOrFalse']) . '</disabled>');
        }
    },
    'GlobalFinishFunction' => function (RuleCallContext $context) {
        $context->doBundled_API_Call();
    },
    'args' => array('trueOrFalse' => array('type' => 'bool', 'default' => 'yes'))
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'disabled-Set',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $context->isAPI )
            $rule->API_setDisabled($context->arguments['trueOrFalse']);
        else
            $rule->setDisabled($context->arguments['trueOrFalse']);
    },
    'args' => array('trueOrFalse' => array('type' => 'bool', 'default' => 'yes'))
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'disabled-Set-FastAPI',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$context->isAPI )
            derr('you cannot call this action without API mode', null, FALSE);

        if( $rule->setDisabled($context->arguments['trueOrFalse']) )
        {
            $string = "QUEUED for bundled API call";
            PH::ACTIONlog( $context, $string );
            $context->addRuleToMergedApiChange('<disabled>' . boolYesNo($context->arguments['trueOrFalse']) . '</disabled>');
        }
    },
    'GlobalFinishFunction' => function (RuleCallContext $context) {
        $context->doBundled_API_Call();
    },
    'args' => array('trueOrFalse' => array('type' => 'bool', 'default' => 'yes'))
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'delete',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $context->isAPI )
            $rule->owner->API_remove($rule);
        else
            $rule->owner->remove($rule);
    }
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'dsri-Set',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isSecurityRule() )
        {
            $string = "it's not a security rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
            $rule->API_setDsri($context->arguments['trueOrFalse']);
        else
            $rule->setDsri($context->arguments['trueOrFalse']);
    },
    'args' => array('trueOrFalse' => array('type' => 'bool', 'default' => 'no'))
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'dsri-Set-FastAPI',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isSecurityRule() )
        {
            $string = "it's not a security rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( !$context->isAPI )
            derr('you cannot call this action without API mode', null, FALSE);

        if( $rule->setDsri($context->arguments['trueOrFalse']) )
        {
            $string = "QUEUED for bundled API call";
            PH::ACTIONlog( $context, $string );
            $context->addRuleToMergedApiChange('<option><disable-server-response-inspection>' . boolYesNo($context->arguments['trueOrFalse']) . '</disable-server-response-inspection></option>');
        }
    },
    'GlobalFinishFunction' => function (RuleCallContext $context) {
        $context->doBundled_API_Call();
    },
    'args' => array('trueOrFalse' => array('type' => 'bool', 'default' => 'no'))
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'biDirNat-Split',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isNatRule() )
        {
            $string = "it's not a NAT rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        /** @var NatRule $rule */

        if( !$rule->isBiDirectional() )
        {
            $string = "because NAT rule is not bi-directional" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }


        $newName = $rule->owner->findAvailableName($rule->name(), $context->arguments['suffix']);

        $rule->setBiDirectional(FALSE);

        // Now creating the reverse NAT rule
        $newRule = $rule->owner->newNatRule($newName);
        $rule->owner->moveRuleAfter($newRule, $rule);
        $newRule->to->copy($rule->to);
        $newRule->destination->copy($rule->snathosts);
        $newRule->setService($rule->service);
        $test = $rule->source->members();
        $newRule->setDNAT(reset($test));
        $newRule->tags->copy($rule->tags);
        $newRule->setDestinationInterface($rule->destinationInterface());

        if( $context->isAPI )
        {
            $newRule->API_sync();
            $rule->API_sync();
            $newRule->owner->API_moveRuleAfter($newRule, $rule);
        }

    },
    'args' => array('suffix' => array('type' => 'string', 'default' => '-DST'),)
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'DNat-set',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isNatRule() )
        {
            $string = "it's not a NAT rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        /** @var NatRule $rule */

        if( $rule->isBiDirectional() )
        {
            //Todo: validation if something is needed
            //$string = "because NAT rule is bi-directional" );
        }

        $dnattype = $context->arguments['DNATtype'];
        // the translated port (servicePort, 1-65535; *nodefault* / empty: none)
        $port = $context->arguments['servicePort'];
        if( $port === '*nodefault*' || $port === '' )
            $port = null;
        elseif( !ctype_digit( (string)$port ) || (int)$port < 1 || (int)$port > 65535 )
            derr( "servicePort: a port 1-65535", null, FALSE );

        $objectFind = $rule->source->parentCentralStore->find($context->arguments['objName']);
        if( $objectFind === null )
        {
            $context->skipNotVisibleOrDie( 'address-type object', 'addressStore', $context->arguments['objName'] );
            return;
        }

        if( $context->isAPI )
            $rule->API_setDNAT( $objectFind, $port, $dnattype  );
        else
            $rule->setDNAT( $objectFind, $port, $dnattype );

    },
    'args' => array(
        'DNATtype' => array(
            'type' => 'string',
            'default' => 'static',
            'help' =>
                "The following DNAT-type are possible:\n" .
                "  - static\n" .
                "  - dynamic\n" .
                "  - none\n"
        ),
        'objName' => array('type' => 'string', 'default' => '*nodefault*'),
        'servicePort' => array('type' => 'string', 'default' => '*nodefault*')
    )
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'DNat-remove',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( !$rule->isNatRule() )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "it's not a NAT rule" );
            return;
        }
        /** @var NatRule $rule */
        if( $rule->dnathost === null )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "no destination translation" );
            return;
        }
        if( $context->isAPI )
            $rule->API_setNoDNAT();
        else
            $rule->setNoDNAT();
        $rule->dnattype = 'none';
    }
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'SNat-set',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( !$rule->isNatRule() )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "it's not a NAT rule" );
            return;
        }
        /** @var NatRule $rule */
        $type = $context->arguments['SNATtype'];
        $hosts = array();
        $names = $context->arguments['addresses'];
        if( $names !== '-' && $names !== '' )
            foreach( explode( '|', $names ) as $name )
            {
                $name = trim( $name );
                if( $name === '' )
                    continue;
                $o = $rule->source->parentCentralStore->find( $name );
                if( $o === null )
                    derr( "address-type object named '" . $name . "' not found", null, FALSE );
                $hosts[] = $o;
            }
        $interface = $context->arguments['interface'];
        $interface = ( $interface === '-' || $interface === '' ) ? null : str_replace( '$$', '/', $interface );
        $rule->setSourceNat( $type, $hosts, $interface, $context->arguments['bidirectional'] );
        if( $context->isAPI )
            $rule->API_sync();
    },
    'args' => array(
        'SNATtype' => array( 'type' => 'string', 'default' => '*nodefault*',
            'help' => "dynamic-ip-and-port, dynamic-ip, static-ip or none" ),
        'addresses' => array( 'type' => 'string', 'default' => '-',
            'help' => "the translated address objects, separated by '|' (static-ip: one; dynamic-ip-and-port with an interface: optional, the IP of the interface); - = none" ),
        'interface' => array( 'type' => 'string', 'default' => '-',
            'help' => "dynamic-ip-and-port: the interface whose address is used (ethernet1//1 or ethernet1\$\$1 for ethernet1/1)" ),
        'bidirectional' => array( 'type' => 'bool', 'default' => 'no',
            'help' => "static-ip: bi-directional" ),
    )
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'SNat-remove',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( !$rule->isNatRule() )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "it's not a NAT rule" );
            return;
        }
        /** @var NatRule $rule */
        if( $rule->sourceNatTypeIs_None() )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "no source translation" );
            return;
        }
        if( $context->isAPI )
            $rule->API_setNoSNAT();
        else
            $rule->setNoSNAT();
    }
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'SNat-set-interface',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isNatRule() )
        {
            $string = "it's not a NAT rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        /** @var NatRule $rule */

        if( $rule->isBiDirectional() )
        {
            //Todo: validation if something is needed
            //$string = "because NAT rule is bi-directional" );
        }

        $newSNATInterface = $context->arguments['SNATInterface'];

        $newSNATInterface = str_replace( "$$", "/", $newSNATInterface);

        //check if FW -> is interface available?
        if( $context->isAPI )
        {
            #mwarning( "SNATInterface set for API call is not yet implemented" );
            $rule->API_setSNATInterface( $newSNATInterface );
        }
        else
            $rule->setSNATInterface( $newSNATInterface );

    },
    'args' => array(
        'SNATInterface' => array('type' => 'string', 'default' => '*nodefault*')
    )
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'name-Prepend',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $newName = $context->rawArguments['text'] . $rule->name();

        if( strlen($newName) > 31 )
        {
            if( isset($context->object->owner->owner) && $context->object->owner->owner->version > 80 && strlen($newName) <= 63 )
            {
                //do nothing
            }
            elseif( $context->arguments['accept63characters'] )
            {
                //do nothing
            }
            else
            {
                $string = "because new name '{$newName}' is too long" ;
                PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
            }
        }

        if( !$rule->owner->isRuleNameAvailable($newName) )
        {
            $string = "because name '{$newName}' is not available" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "new name will be '{$newName}'" ;
        PH::ACTIONlog( $context, $string );

        if( $context->isAPI )
        {
            $rule->API_setName($newName);
        }
        else
        {
            $rule->setName($newName);
        }
    },
    'GlobalFinishFunction' => function (RuleCallContext $context) {
        if( isset($context->object->owner->owner) && $context->object->owner->owner->version > 80 && !$context->object->owner->owner->isFirewall() && $context->arguments['accept63characters'] )
        {
            $string = PH::boldText("Panorama PAN-OS version 8.1 allow rule name >31 and <63 characters.\n" .
                "Please be aware that there is no validation available if DeviceGroup is connected to a firewall running PAN-OS <8.1.\n" .
                "If DG connected Firewall is PAN-OS version <8.1, Panorama push to device will fail with an error message.");
            PH::ACTIONlog( $context, $string );
        }
    },
    'args' => array('text' => array('type' => 'string', 'default' => '*nodefault*'),
        'accept63characters' => array(
            'type' => 'bool',
            'default' => 'false',
            'help' =>
                "This bool is used to allow longer rule name for PAN-OS starting with version 8.1."
        )
    ),
    'deprecated' => 'this action "name-Prepend" is deprecated, you should use "name-addPrefix" instead!'
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'name-Append',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $newName = $rule->name() . $context->rawArguments['text'];

        if( strlen($newName) > 31 )
        {
            if( isset($context->object->owner->owner) && $context->object->owner->owner->version > 80 && strlen($newName) <= 63 )
            {
                //do nothing
            }
            elseif( $context->arguments['accept63characters'] )
            {
                //do nothing
            }
            else
            {
                $string = "because new name '{$newName}' is too long" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
            }
        }

        if( !$rule->owner->isRuleNameAvailable($newName) )
        {
            $string = "because name '{$newName}' is not available" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "new name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        if( $context->isAPI )
        {
            $rule->API_setName($newName);
        }
        else
        {
            $rule->setName($newName);
        }
    },
    'GlobalFinishFunction' => function (RuleCallContext $context) {
        if( isset($context->object->owner->owner) && $context->object->owner->owner->version > 80 && !$context->object->owner->owner->isFirewall() && $context->arguments['accept63characters'] )
        {
            $string = PH::boldText("\nPanorama PAN-OS version 8.1 allow rule name >31 and <63 characters.\n" .
                "Please be aware that there is no validation available if DeviceGroup is connected to a firewall running PAN-OS <8.1.\n" .
                "If DG connected Firewall is PAN-OS version <8.1, Panorama push to device will fail with an error message.");
            PH::ACTIONlog( $context, $string );
        }
    },
    'args' => array('text' => array('type' => 'string', 'default' => '*nodefault*'),
        'accept63characters' => array(
            'type' => 'bool',
            'default' => 'false',
            'help' =>
                "This bool is used to allow longer rule name for PAN-OS starting with version 8.1."
        )
    ),
    'deprecated' => 'this action "name-Append" is deprecated, you should use "name-addSuffix" instead!'
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'name-addPrefix',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $newName = $context->rawArguments['text'] . $rule->name();

        if( strlen($newName) > 31 )
        {
            if( isset($context->object->owner->owner) && $context->object->owner->owner->version > 80 && strlen($newName) <= 63 )
            {
                //do nothing
            }
            elseif( $context->arguments['accept63characters'] )
            {
                //do nothing
            }
            else
            {
                $string = "because new name '{$newName}' is too long" ;
                PH::ACTIONstatus( $context, "SKIPPED", $string );
                return;
            }
        }

        if( !$rule->owner->isRuleNameAvailable($newName) )
        {
            $string = "because name '{$newName}' is not available" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "new name will be '{$newName}'" ;
        PH::ACTIONlog( $context, $string );

        if( $context->isAPI )
        {
            $rule->API_setName($newName);
        }
        else
        {
            $rule->setName($newName);
        }
    },
    'GlobalFinishFunction' => function (RuleCallContext $context) {
        if( isset($context->object->owner->owner) && $context->object->owner->owner->version > 80 && !$context->object->owner->owner->isFirewall() && $context->arguments['accept63characters'] )
        {
            $string = PH::boldText("Panorama PAN-OS version 8.1 allow rule name >31 and <63 characters.\n" .
                "Please be aware that there is no validation available if DeviceGroup is connected to a firewall running PAN-OS <8.1.\n" .
                "If DG connected Firewall is PAN-OS version <8.1, Panorama push to device will fail with an error message.");
            PH::ACTIONlog( $context, $string );
        }
    },
    'args' => array('text' => array('type' => 'string', 'default' => '*nodefault*'),
        'accept63characters' => array(
            'type' => 'bool',
            'default' => 'false',
            'help' =>
                "This bool is used to allow longer rule name for PAN-OS starting with version 8.1."
        )
    )
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'name-addSuffix',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $newName = $rule->name() . $context->rawArguments['text'];

        if( strlen($newName) > 31 )
        {
            if( $context->object->owner->owner->version > 80 && strlen($newName) <= 63 )
            {
                //do nothing
            }
            elseif( $context->arguments['accept63characters'] )
            {
                //do nothing
            }
            else
            {
                $string = "3646 because new name '{$newName}' is too long" ;
                PH::ACTIONstatus( $context, "SKIPPED", $string );
                return;
            }
        }

        if( !$rule->owner->isRuleNameAvailable($newName) )
        {
            $string = "because name '{$newName}' is not available" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "new name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        if( $context->isAPI )
        {
            $rule->API_setName($newName);
        }
        else
        {
            $rule->setName($newName);
        }
    },
    'GlobalFinishFunction' => function (RuleCallContext $context) {
        if( isset($context->object->owner->owner) && $context->object->owner->owner->version > 80 && !$context->object->owner->owner->isFirewall() && $context->arguments['accept63characters'] )
        {
            $string = PH::boldText("\nPanorama PAN-OS version 8.1 allow rule name >31 and <63 characters.\n" .
                "Please be aware that there is no validation available if DeviceGroup is connected to a firewall running PAN-OS <8.1.\n" .
                "If DG connected Firewall is PAN-OS version <8.1, Panorama push to device will fail with an error message.");
            PH::ACTIONlog( $context, $string );
        }
    },
    'args' => array('text' => array('type' => 'string', 'default' => '*nodefault*'),
        'accept63characters' => array(
            'type' => 'bool',
            'default' => 'false',
            'help' =>
                "This bool is used to allow longer rule name for PAN-OS starting with version 8.1."
        )
    )
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'name-removePrefix',
    'MainFunction' => function (RuleCallContext $context) {
        $object = $context->object;
        if( $object->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $prefix = $context->rawArguments['prefix'];

        if( strpos($object->name(), $prefix) !== 0 )
        {
            $string = "prefix not found" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $newName = substr($object->name(), strlen($prefix));

        if( !preg_match("/^[a-zA-Z0-9]/", $newName[0]) )
        {
            $string = "object name contains not allowed character at the beginning" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "new name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        $rootObject = PH::findRootObjectOrDie($object->owner->owner);

        if( $object->owner->find($newName) !== null )
        {
            $string = "an object with same name already exists" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $context->isAPI )
            $object->API_setName($newName);
        else
            $object->setName($newName);
    },
    'args' => array('prefix' => array('type' => 'string', 'default' => '*nodefault*')
    ),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'name-removeSuffix',
    'MainFunction' => function (RuleCallContext $context) {
        $object = $context->object;
        if( $object->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $suffix = $context->rawArguments['suffix'];
        $suffixStartIndex = strlen($object->name()) - strlen($suffix);

        if( substr($object->name(), $suffixStartIndex, strlen($object->name())) != $suffix )
        {
            $string = "suffix not found" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $newName = substr($object->name(), 0, $suffixStartIndex);

        $string = "new name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        $rootObject = PH::findRootObjectOrDie($object->owner->owner);

        if( $object->owner->find($newName) !== null )
        {
            $string = "an object with same name already exists" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $context->isAPI )
            $object->API_setName($newName);
        else
            $object->setName($newName);
    },
    'args' => array('suffix' => array('type' => 'string', 'default' => '*nodefault*')
    ),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'name-Rename',
    'GlobalInitFunction' => function (RuleCallContext $context) {
        $context->numCount = 0;
    },
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $newName = $context->arguments['stringFormula'];
        $context->numCount++;

        if( strpos($newName, '$$sequential.number$$') !== FALSE )
            $newName = str_replace('$$sequential.number$$', $context->numCount, $newName);

        if( strpos($newName, '$$current.name$$') !== FALSE )
            $newName = str_replace('$$current.name$$', $rule->name(), $newName);

        if( strpos($newName, '$$uuid$$') !== FALSE )
            $newName = str_replace('$$uuid$$', $rule->uuid(), $newName);

        if( strpos($newName, '$$location$$') !== FALSE )
        {
            $location = $rule->owner->owner->name();
            $newName = str_replace('$$location$$', $location, $newName);
        }


        if( strlen($newName) > 31 )
        {
            if( isset($context->object->owner->owner) && $context->object->owner->owner->version > 80 && strlen($newName) <= 63 )
            {
                //do nothing
            }
            elseif( $context->arguments['accept63characters'] )
            {
                //do nothing
            }
            else
            {
                $string = "because new name '{$newName}' is too long" ;
                PH::ACTIONstatus( $context, "SKIPPED", $string );
                return;
            }
        }

        if( !$rule->owner->isRuleNameAvailable($newName) )
        {
            $string = "because name '{$newName}' is not available" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "new name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        if( $context->isAPI )
        {
            $rule->API_setName($newName);
        }
        else
        {
            $rule->setName($newName);
        }
    },
    'GlobalFinishFunction' => function (RuleCallContext $context) {
        if( isset($context->object->owner->owner) && $context->object->owner->owner->version > 80 && !$context->object->owner->owner->isFirewall() && $context->arguments['accept63characters'] )
        {
            $string = PH::boldText("Panorama PAN-OS version 8.1 allow rule name >31 and <63 characters.\n" .
                "Please be aware that there is no validation available if DeviceGroup is connected to a firewall running PAN-OS <8.1.\n" .
                "If DG connected Firewall is PAN-OS version <8.1, Panorama push to device will fail with an error message.");
            PH::ACTIONlog( $context, $string );
        }
    },

    'args' => array('stringFormula' => array(
        'type' => 'string',
        'default' => '*nodefault*',
        'help' =>
            "This string is used to compose a name. You can use the following aliases :\n" .
            "  - \$\$current.name\$\$ : current name of the object\n" .
            "  - \$\$sequential.number\$\$ : sequential number - starting with 1\n" .
            "  - \$\$uuid\$\$ : rule uuid\n" .
            "  - \$\$location\$\$ : DeviceGroup / vsys name\n"
    ),
        'accept63characters' => array(
            'type' => 'bool',
            'default' => 'false',
            'help' =>
                "This bool is used to allow longer rule name for PAN-OS starting with version 8.1."
        )
    ),
    'help' => ''
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'name-Replace-Character',
    'GlobalInitFunction' => function (RuleCallContext $context) {
        $context->numCount = 0;
    },
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $characterToreplace = $context->arguments['search'];
        $characterForreplace = $context->arguments['replace'];


        $newName = str_replace($characterToreplace, $characterForreplace, $rule->name());


        if( strlen($newName) > 31 && $context->object->owner->owner->version < 81 )
        {
            $string = "because new name '{$newName}' is too long";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( !$rule->owner->isRuleNameAvailable($newName) )
        {
            $string = "because name '{$newName}' is not available";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "new name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        if( $context->isAPI )
        {
            $rule->API_setName($newName);
        }
        else
        {
            $rule->setName($newName);
        }
    },

    'args' => array('search' => array(
        'type' => 'string',
        'default' => '*nodefault*'),
        'replace' => array(
            'type' => 'string',
            'default' => '')
    ),
    'help' => ''
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'name-Rename-wrong-characters',
    'MainFunction' => function (RuleCallContext $context) {
        $object = $context->object;

        $newName = htmlspecialchars_decode( $object->name() );
        preg_match_all('/[^\w $\-.]/', $newName, $matches , PREG_SET_ORDER, 0);

        if( count($matches) == 0 )
            return;

        $findings = array();
        foreach( $matches as $match )
            $findings[$match[0]] = $match[0];

        $newName = str_replace("&amp;", "_", $newName);
        $newName = str_replace("–", "-", $newName);
        foreach( $findings as $replace )
            $newName = str_replace($replace, "_", $newName);


        if( $object->name() == $newName )
        {
            $string = "new name and old name are the same";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $max_length = 63;
        if( strlen($newName) > $max_length )
        {
            $string = "resulting name is too long";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $newName = str_replace(",", "_", $newName);

        $string = "new name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        $findObject = $object->owner->find($newName, null, false);
        if( $findObject !== null )
        {
            $string = "an object with same name already exists";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        else
        {
            $string = $context->padding . " - renaming object... ";
            if( $context->isAPI )
                $object->API_setName($newName);
            else
                $object->setName($newName);

            PH::ACTIONlog( $context, $string );
        }

    },
    'help' => ''
);

RuleCallContext::$supportedActions['name-touppercase'] = array(
    'name' => 'name-toUpperCase',
    'MainFunction' => function (RuleCallContext $context) {
        $object = $context->object;
        #$newName = $context->arguments['prefix'].$object->name();
        $newName = mb_strtoupper($object->name(), 'UTF8');


        $string = "new name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        $rootObject = PH::findRootObjectOrDie($object->owner->owner);

        if( $newName === $object->name() )
        {
            $string = "Rule is already uppercase";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $rootObject->isPanorama() && $object->owner->find($newName, null, FALSE) !== null ||
            $rootObject->isFirewall() && $object->owner->find($newName, null, TRUE) !== null )
        {
            $string = "a Rule with same name already exists";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            #use existing uppercase TAG and replace old lowercase where used with this existing uppercase TAG
            return;
        }
        if( $context->isAPI )
            $object->API_setName($newName);
        else

            $object->setName($newName);
    }
);
RuleCallContext::$supportedActions['name-tolowercase'] = array(
    'name' => 'name-toLowerCase',
    'MainFunction' => function (RuleCallContext $context) {
        $object = $context->object;
        #$newName = $context->arguments['prefix'].$object->name();
        $newName = mb_strtolower($object->name(), 'UTF8');


        $string = "new name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        $rootObject = PH::findRootObjectOrDie($object->owner->owner);

        if( $newName === $object->name() )
        {
            $string = "Rule is already lowercase";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $rootObject->isPanorama() && $object->owner->find($newName, null, FALSE) !== null ||
            $rootObject->isFirewall() && $object->owner->find($newName, null, TRUE) !== null )
        {
            $string = "a Rule with same name already exists";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            #use existing lowercase TAG and replace old uppercase where used with this
            return;
        }
        if( $context->isAPI )
            $object->API_setName($newName);
        else

            $object->setName($newName);
    }
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'ruleType-Change',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $newType = $context->arguments['text'];

        if( !$rule->isSecurityRule() )
        {
            $string = "it's not a security rule" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
        {
            $rule->API_setType($newType);
        }
        else
        {
            $rule->setType($newType);
        }

    },
    'args' => array('text' => array('type' => 'string', 'default' => '*nodefault*'),)
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'display',
    'MainFunction' => function (RuleCallContext $context) {

        $rule = $context->object;
        $context->object->display(7);

        if( PH::$shadow_displayxmlnode )
        {
            PH::print_stdout(  "" );
            DH::DEBUGprintDOMDocument($context->object->xmlroot);
        }


        $addResolvedAddressSummary = FALSE;
        $addResolvedServiceSummary = FALSE;
        $addResolvedApplicationSummary = FALSE;
        $addResolvedScheduleSummary = FALSE;
        $addResolvedServiceAppDefaultSummary = FALSE;
        $addAppSeenSummary = FALSE;
        $addHitCountSummary = FALSE;

        $optionalFields = &$context->arguments['additionalFields'];

        if( isset($optionalFields['ResolveAddressSummary']) )
            $addResolvedAddressSummary = TRUE;
        if( isset($optionalFields['ResolveServiceSummary']) )
            $addResolvedServiceSummary = TRUE;
        if( isset($optionalFields['ResolveServiceAppDefaultSummary']) )
            $addResolvedServiceAppDefaultSummary = TRUE;
        if( isset($optionalFields['ResolveApplicationSummary']) )
            $addResolvedApplicationSummary = TRUE;
        if( isset($optionalFields['ResolveScheduleSummary']) )
            $addResolvedScheduleSummary = TRUE;
        if( isset($optionalFields['ApplicationSeen']) )
            $addAppSeenSummary = TRUE;
        if( isset($optionalFields['HitCount']) )
            $addHitCountSummary = TRUE;

        if( get_class( $context->object ) === "SecurityRule" )
        {
            if( $addResolvedAddressSummary )
            {
                $unresolvedArray = array();
                PH::$JSON_TMP['sub']['object'][$rule->name()]['src_resolved_sum']['resolved'] = $context->AddressResolveSummaryNEW( $rule, "source", $unresolvedArray );
                PH::$JSON_TMP['sub']['object'][$rule->name()]['src_resolved_sum']['unresolved'] = $unresolvedArray;
                $unresolvedArray = array();
                PH::$JSON_TMP['sub']['object'][$rule->name()]['src_resolved_value'] = $context->AddressResolveValueSummary( $rule, "source", $unresolvedArray );
                $unresolvedArray = array();
                PH::$JSON_TMP['sub']['object'][$rule->name()]['src_resolved_nested_name'] = $context->AddressResolveNameNestedSummary( $rule, "source", $unresolvedArray );
                $unresolvedArray = array();
                PH::$JSON_TMP['sub']['object'][$rule->name()]['src_resolved_nested_value'] = $context->AddressResolveValueNestedSummary( $rule, "source", $unresolvedArray );

                $unresolvedArray = array();
                PH::$JSON_TMP['sub']['object'][$rule->name()]['dst_resolved_sum']['resolved'] = $context->AddressResolveSummaryNEW( $rule, "destination", $unresolvedArray );
                PH::$JSON_TMP['sub']['object'][$rule->name()]['dst_resolved_sum']['unresolved'] = $unresolvedArray;
                $unresolvedArray = array();
                PH::$JSON_TMP['sub']['object'][$rule->name()]['dst_resolved_value'] = $context->AddressResolveValueSummary( $rule, "destination", $unresolvedArray );
                $unresolvedArray = array();
                PH::$JSON_TMP['sub']['object'][$rule->name()]['dst_resolved_nested_name'] = $context->AddressResolveNameNestedSummary( $rule, "destination", $unresolvedArray );
                $unresolvedArray = array();
                PH::$JSON_TMP['sub']['object'][$rule->name()]['dst_resolved_nested_value'] = $context->AddressResolveValueNestedSummary( $rule, "destination", $unresolvedArray );
            }

            if( $addResolvedServiceSummary )
            {
                PH::$JSON_TMP['sub']['object'][$rule->name()]['srv_resolved_sum'] = $context->ServiceResolveSummary($rule);
                PH::$JSON_TMP['sub']['object'][$rule->name()]['srv_resolved_nested_name'] = $context->ServiceResolveNameNestedSummary( $rule );
                PH::$JSON_TMP['sub']['object'][$rule->name()]['srv_resolved_nested_value'] = $context->ServiceResolveValueNestedSummary( $rule );
            }


            if( $addResolvedServiceAppDefaultSummary )
                PH::$JSON_TMP['sub']['object'][$rule->name()]['srv_appdefault_resolved_sum'] = $rule->ServiceAppDefaultResolveSummary();

            PH::$JSON_TMP['sub']['object'][$rule->name()]['srv_count'] = $context->ServiceCount( $rule, "both" );
            PH::$JSON_TMP['sub']['object'][$rule->name()]['srv_count_tcp'] = $context->ServiceCount( $rule, "tcp" );
            PH::$JSON_TMP['sub']['object'][$rule->name()]['srv_count_udp'] = $context->ServiceCount( $rule, "udp" );

            if( $addResolvedApplicationSummary )
                PH::$JSON_TMP['sub']['object'][$rule->name()]['app_resolved_sum'] = $context->ApplicationResolveSummary( $rule );

            if( $addResolvedScheduleSummary )
                PH::$JSON_TMP['sub']['object'][$rule->name()]['schedule_resolved_sum'] = $context->ScheduleResolveSummary( $rule );

            if( $addAppSeenSummary )
                PH::$JSON_TMP['sub']['object'][$rule->name()]['application_seen'] = $context->API_apps_seen( $rule );

            if( $addHitCountSummary && $context->isAPI)
            {
                if( RuleHitCountCollector::supports($rule) )
                    $rule_hitcount_array = RuleHitCountCollector::forRule( $rule );
                else
                    $rule_hitcount_array = $context->API_showRuleHitCount( $rule,false, false );
                if( !is_array($rule_hitcount_array) )
                    $rule_hitcount_array = array();

                foreach( array('first-hit', 'last-hit', 'hit-count', 'rule-creation', 'rule-modification', 'last-reset') as $hitCountField )
                    PH::$JSON_TMP['sub']['object'][$rule->name()][$hitCountField] = isset($rule_hitcount_array[$hitCountField]) ? $rule_hitcount_array[$hitCountField] : '';

                $perFirewall = RuleHitCountCollector::perDeviceLines( $rule_hitcount_array );
                PH::$JSON_TMP['sub']['object'][$rule->name()]['hit-count-per-firewall'] = $perFirewall;

                $text = "    hit-count: ".(isset($rule_hitcount_array['hit-count']) ? $rule_hitcount_array['hit-count'] : '')
                    ." | last-hit: ".(isset($rule_hitcount_array['last-hit']) ? $rule_hitcount_array['last-hit'] : '')
                    ." | first-hit: ".(isset($rule_hitcount_array['first-hit']) ? $rule_hitcount_array['first-hit'] : '');
                PH::print_stdout( $text );
                foreach( $perFirewall as $line )
                    PH::print_stdout( "      - ".$line );
            }
        }
    },
    'args' => array(
        'additionalFields' =>
        array('type' => 'pipeSeparatedList',
            'subtype' => 'string',
            'default' => '*NONE*',
            'choices' => array('ResolveAddressSummary', 'ResolveServiceSummary', 'ResolveServiceAppDefaultSummary','ResolveApplicationSummary', 'ResolveScheduleSummary', 'ApplicationSeen', 'HitCount'),
            'help' => "example: 'actions=display:HitCount|ApplicationSeen'\n" .
                "pipe(|) separated list of additional field to include in the report. The following is available:\n" .
                "  - ResolveAddressSummary : fields with address objects will be resolved to IP addressed and summarized in a new column)\n" .
                "  - ResolveServiceSummary : fields with service objects will be resolved to their value and summarized in a new column)\n"  .
                "  - ResolveServiceAppDefaultSummary : fields with application objects will be resolved to their service default value and summarized in a new column)\n"  .
                "  - ResolveApplicationSummary : fields with application objects will be resolved to their category and risk)\n"  .
                "  - ResolveScheduleSummary : fields with schedule objects will be resolved to their expire time)\n" .
                "  - ApplicationSeen : all App-ID seen on the Device SecurityRule will be listed\n" .
                "  - HitCount : Rule - 'first-hit' - 'last-hit' - 'hit-count' - 'rule-creation' - 'rule-modification' - 'last-reset' (aggregated over all firewalls) and 'hit-count-per-firewall' will be listed"
        )
    )
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'display-app-seen',
    'MainFunction' => function (RuleCallContext $context) {

        /** @var SecurityRule $rule */
        $rule = $context->object;

        if( $context->isAPI )
        {
            $rule_array = $rule->API_apps_seen();

            if( !empty($rule_array ) )
            {
                PH::print_stdout("apps: ".implode(", ", array_keys( $rule_array['apps-seen'])) );

                PH::print_stdout("apps-seen-count: ".$rule_array['apps-seen-count']);
                PH::print_stdout( "apps allowed count: ". $rule_array['apps-allowed-count'] );
                PH::print_stdout( "days_no_new_app_count: ". $rule_array['days-no-new-app-count'] );
                PH::print_stdout( "last_app_seen_since_count: ". $rule_array['last-app-seen-since-count'] );
            }
        }
        else
        {
            mwarning("actions is only working in API mode", null, false);
            exit();
        }




    }
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'display-app-id-change',
    'GlobalInitFunction' => function (RuleCallContext $context)
    {
        $period = "last-7-days";

        if( $context->deviceType != null )
        {
            if( $context->deviceType == "firewall" )
            {
                $type = "threat";
                $counterTXT = "repeatcnt";
            }
            elseif( $context->deviceType == "panorama" )
            {
                $type = "panorama-thsum";
                $counterTXT = "count";
            }
            elseif( $context->deviceType == "scm" )
            {
                derr("SCM not supported yet");
            }
        }
        else
        {
            $type = "threat";
            $counterTXT = "repeatcnt";
        }




        $req = '<type>'.
            '<'.$type.'>'.
            '<sortby>'.$counterTXT.'</sortby>'.
            '<group-by>rule_uuid</group-by>'.
            '<aggregate-by><member>rule</member><member>threatid</member></aggregate-by>'.
            '<values><member>'.$counterTXT.'</member></values>'.
            '</'.$type.'>'.
            '</type>'.
            '<period>'.$period.'</period><topn>100</topn><topm>25</topm><caption>app-id-change</caption>'.
            '<query>(category-of-threatid eq app-id-change)</query>';


        $apiArgs = Array();
        $apiArgs['type'] = 'report';
        $apiArgs['reporttype'] = 'dynamic';
        $apiArgs['reportname'] = 'custom-dynamic-report';
        $apiArgs['async'] = 'yes';
        $apiArgs['cmd'] = $req;

        $context->lines = "";
        $context->count = 0;

        if( $context->isAPI )
            $context->cachedList = $context->connector->getReport($apiArgs);

    },
    'MainFunction' => function (RuleCallContext $context)
    {
        /** @var SecurityRule $rule */
        $rule = $context->object;

        if( $context->isAPI )
        {
            if( !empty($context->cachedList ) )
            {
                foreach( $context->cachedList as $appidInfo )
                {
                    if( $rule->uuid() == $appidInfo['rule_uuid'] )
                    {
                        $padding = "       ";
                        $ruleAppAny = $rule->apps->isAny();

                        $explode = explode(" To ", $appidInfo['threatid']);

                        $context->count++;

                        /** @var Tag $object */
                        if ($context->count % 2 == 1)
                            $context->lines .= "<tr>\n";
                        else
                            $context->lines .= "<tr bgcolor=\"#DDDDDD\">";

                        $context->lines .= $context->encloseFunction((string)$context->count);

                        $context->lines .= $context->encloseFunction($appidInfo['rule']);

                        $context->lines .= $context->encloseFunction($appidInfo['threatid']);
                        PH::print_stdout($padding."ThreatInfo: ".$appidInfo['threatid'] );

                        if (!$ruleAppAny)
                        {
                            $app_string = "";
                            $array_count = 1;
                            foreach ($rule->apps->apps() as $key => $app)
                            {
                                $array_count++;
                                $app_string .= $app->name();
                                if ($array_count < count($rule->apps->apps()))
                                    $app_string .= ",";
                            }
                            $context->lines .= $context->encloseFunction($app_string);
                            PH::print_stdout($padding."actual set APP-IDs: '".$app_string."'" );

                            $context->lines .= $context->encloseFunction($explode[1]);
                            PH::print_stdout($padding."APP-ID to add: '".$explode[1]."'" );
                        }
                        else
                        {
                            $context->lines .= $context->encloseFunction("any");
                            PH::print_stdout($padding."actual set APP-IDs: 'any'" );
                            $context->lines .= $context->encloseFunction("");
                            PH::print_stdout($padding."APP-ID to add: ''" );
                        }

                        $context->lines .= "</tr>\n";
                    }
                }
            }
        }
        else
        {
            mwarning("actions is only working in API mode", null, false);
            exit();
        }
    },
    'GlobalFinishFunction' => function (RuleCallContext $context)
    {
        $filename = "app-id-change.html";

        if( isset( $_SERVER['REQUEST_METHOD'] ) )
            $filename = "project/html/".$filename;


        $headers = '<th>ID</th><th>Rule</th><th>threatid</th><th>actual Rule set to APP-ID</th><th>APP-ID to add</th>';



        require_once dirname(__FILE__) . '/../lib/ExportToHtmlHelper.php';
        ExportToHtmlHelper::writeHtmlExport($filename, $headers, $context->lines);
    }
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'invertPreAndPost',
    'MainFunction' => function (RuleCallContext $context) {
        if( $context->object->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$context->isAPI )
        {
            if( $context->object->isPreRule() )
                $context->object->owner->moveRuleToPostRulebase($context->object);
            else if( $context->object->isPostRule() )
                $context->object->owner->moveRuleToPreRulebase($context->object);
            else
                derr('unsupported');
        }
        else
        {
            if( $context->object->isPreRule() )
                $context->object->owner->API_moveRuleToPostRulebase($context->object);
            else if( $context->object->isPostRule() )
                $context->object->owner->API_moveRuleToPreRulebase($context->object);
            else
                derr('unsupported');
        }
    }
);


RuleCallContext::$supportedActions[] = array(
    'name' => 'copy',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $args = &$context->arguments;
        $location = $args['location'];
        $pan = PH::findRootObjectOrDie($rule);

        if( $args['preORpost'] == "post" )
            $preORpost = TRUE;
        else
            $preORpost = FALSE;


        /** @var RuleStore $ruleStore */
        $ruleStore = null;
        $variableName = $rule->storeVariableName();

        if( strtolower($location) == 'shared' )
        {
            if( $pan->isFirewall() )
                derr("Rules cannot be copied to SHARED location on a firewall, only in Panorama", null, FALSE);

            $ruleStore = $pan->$variableName;
        }
        else
        {
            $sub = $pan->findSubSystemByName($location);
            if( $sub === null )
                derr("cannot find vsys or device group named '{$location}'", null, FALSE);
            $ruleStore = $sub->$variableName;
        }
        if( $context->isAPI )
            $ruleStore->API_cloneRule($rule, null, $preORpost);
        else
            $ruleStore->cloneRule($rule, null, $preORpost);
    },
    'args' => array('location' => array('type' => 'string', 'default' => '*nodefault*'),
        'preORpost' => array('type' => 'string', 'default' => 'pre', 'choices' => array('pre', 'post')))
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'move',
    'MainFunction' => function (RuleCallContext $context) {
        if( ( $snippetReason = PH::moveSnippetSkipReason( $context->object, $context->arguments['location'] ) ) !== null )
        {
            PH::ACTIONstatus( $context, "SKIPPED", $snippetReason );
            return;
        }
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $args = &$context->arguments;
        $location = $args['location'];
        $pan = PH::findRootObjectOrDie($rule);;

        if( $args['preORpost'] == "post" )
            $moveToPost = TRUE;
        else
            $moveToPost = FALSE;


        /** @var RuleStore $ruleStore */
        $ruleStore = null;
        $variableName = $rule->storeVariableName();

        if( strtolower($location) == 'shared' )
        {
            if( $pan->isFirewall() )
                derr("Rules cannot be moved to SHARED location on a firewall, only in Panorama", null, FALSE);

            $ruleStore = $pan->$variableName;
        }
        else
        {
            $sub = $pan->findSubSystemByName($location);
            if( $sub === null )
                derr("cannot find vsys or device group named '{$location}'", null, FALSE);
            $ruleStore = $sub->$variableName;
        }

        $owner = $rule->owner->owner;
        $found = false;
        if( $pan->isPanorama() )
        {
            /** @var DeviceGroup $owner */
            $childDGs = $owner->childLocations(TRUE);
            foreach( $childDGs as $DG )
            {
                if( $DG->name() == $location )
                    $found = true;
            }
        }

        if( !$found )
        {
            //Todo: validation needed if specific objects used in rule are available:
            #print "check needed\n";
            //$addressStore = $owner->addressStore
            //$serviceStore = $owner->serviceStore
            //$tagStore = $owner->tagStore
            //securityprofile/securityProfilegroup
            //urlcategory
        }

        if( $context->isAPI )
        {
            if( $ruleStore === $rule->owner )
            {
                if( $moveToPost )
                    $ruleStore->API_moveRuleToPostRulebase($rule);
                else
                    $ruleStore->API_moveRuleToPreRulebase($rule);

            }
            else
                $rule->owner->API_moveRule($rule, $ruleStore, null, $moveToPost, FALSE);
        }
        else
        {
            if( $ruleStore === $rule->owner )
            {
                if( $moveToPost )
                    $ruleStore->moveRuleToPostRulebase($rule);
                else
                    $ruleStore->moveRuleToPreRulebase($rule);

            }
            else
            {
                $ruleStore->cloneRule($rule, null, $moveToPost, FALSE);
                $rule->owner->remove($rule);
            }
        }

    },
    'args' => array(
        'location' => array('type' => 'string', 'default' => '*nodefault*'),
        'preORpost' => array('type' => 'string', 'default' => 'pre', 'choices' => array('pre', 'post'))
    )
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'position-Move-to-Top',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $ruleStore = $rule->owner;

        $serial = panos_object_hash($ruleStore);
        $firstTimeHere = FALSE;

        if( $context->baseObject->isPanorama() )
        {
            if( $rule->isPreRule() )
            {
                if( isset($context->preCache[$serial]) )
                    $referenceRule = $context->preCache[$serial];
                else
                {
                    $referenceRule = $ruleStore->getRuleOnTop($rule->isPreRule());
                    $firstTimeHere = TRUE;
                }

                $context->preCache[$serial] = $rule;
            }
            else
            {
                if( isset($context->postCache[$serial]) )
                    $referenceRule = $context->postCache[$serial];
                else
                {
                    $referenceRule = $ruleStore->getRuleOnTop($rule->isPreRule());
                    $firstTimeHere = TRUE;
                }

                $context->postCache[$serial] = $rule;
            }
        }
        else
        {
            if( isset($context->cache[$serial]) )
                $referenceRule = $context->cache[$serial];
            else
            {
                $referenceRule = $ruleStore->getRuleOnTop($rule->isPreRule());
                $firstTimeHere = TRUE;
            }

            $context->cache[$serial] = $rule;
        }


        if( $referenceRule === $rule )
        {
            $string = "because it is already the first rule";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "MOVING to top ... ";
        PH::ACTIONlog( $context, $string );

        if( $firstTimeHere )
        {
            if( $context->isAPI )
                $ruleStore->API_moveRuleBefore($rule, $referenceRule);
            else
                $ruleStore->moveRuleBefore($rule, $referenceRule);
        }
        else
        {
            if( $context->isAPI )
                $ruleStore->API_moveRuleAfter($rule, $referenceRule);
            else
                $ruleStore->moveRuleAfter($rule, $referenceRule);
        }


    },
    'GlobalInitFunction' => function (RuleCallContext $context) {
        $context->preCache = array();
        $context->postCache = array();
        $context->cache = array();
    },
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'position-Move-to-Bottom',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $ruleStore = $rule->owner;

        $referenceRule = $ruleStore->getRuleAtBottom($rule->isPreRule());

        if( $referenceRule === $rule )
        {
            $string = "because it is already the last rule";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "MOVING to bottom ... ";
        PH::ACTIONlog( $context, $string );
        if( $context->isAPI )
            $ruleStore->API_moveRuleAfter($rule, $referenceRule);
        else
            $ruleStore->moveRuleAfter($rule, $referenceRule);

    },
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'position-Move-Before',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $ruleStore = $rule->owner;

        $referenceRule = $ruleStore->find($context->arguments['rulename']);

        if( $referenceRule === null )
        {
            $string = "reference rule '{$context->arguments['rulename']}' was not found";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $referenceRule->isPreRule() !== $rule->isPreRule() )
        {
            $string = "reference rule '{$context->arguments['rulename']}' and this rule should both be PRE or POST, not a mix";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $referenceRule === $rule )
        {
            $string = "because it is already the last rule";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "MOVING to before '{$context->arguments['rulename']}' ... ";
        PH::ACTIONlog( $context, $string );
        if( $context->isAPI )
            $ruleStore->API_moveRuleBefore($rule, $referenceRule);
        else
            $ruleStore->moveRuleBefore($rule, $referenceRule);

    },
    'args' => array(
        'rulename' => array('type' => 'string', 'default' => '*nodefault*'),
    )
);


RuleCallContext::$supportedActions[] = array(
    'name' => 'position-Move-After',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $ruleStore = $rule->owner;
        $storeSerial = panos_object_hash($ruleStore);


        if( isset($context->cache[$storeSerial]) )
            $referenceRule = $context->cache[$storeSerial];
        else
        {
            $referenceRule = $ruleStore->find($context->arguments['rulename']);
            if( $referenceRule === null )
            {
                $string = "reference rule '{$context->arguments['rulename']}' was not found";
                PH::ACTIONstatus( $context, "SKIPPED", $string );
                return;
            }
            $context->cache[$storeSerial] = $referenceRule;
        }

        if( $referenceRule->isPreRule() !== $rule->isPreRule() )
        {
            $string = "reference rule '{$context->arguments['rulename']}' and this rule should both be PRE or POST, not a mix";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->arguments['rulename'] === $rule->name() )
        {
            $string = "this was the referenced rulename in argument";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $context->cache[$storeSerial] = $rule;

        $string = "MOVING to after '{$referenceRule->name()}' ... ";
        PH::ACTIONlog( $context, $string );
        if( $context->isAPI )
            $ruleStore->API_moveRuleAfter($rule, $referenceRule);
        else
            $ruleStore->moveRuleAfter($rule, $referenceRule);

    },
    'GlobalInitFunction' => function (RuleCallContext $context) {
        $context->cache = array();
    },
    'args' => array(
        'rulename' => array('type' => 'string', 'default' => '*nodefault*'),
    )
);


RuleCallContext::$supportedActions[] = array(
    'name' => 'exportToExcel',
    'GlobalInitFunction' => function (RuleCallContext $context) {
        $context->ruleList = array();
        $context->arguments['tmp_secrule'] = false;
        $context->arguments['tmp_natrule'] = false;
        $context->arguments['tmp_decryptionrule'] = false;
    },
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( is_object( $rule ) )
        {
            if( $rule->isSecurityRule() || $rule->isDefaultSecurityRule())
                $context->arguments['tmp_secrule'] = true;
            elseif( $rule->isNatRule() )
                $context->arguments['tmp_natrule'] = true;
            elseif( $rule->isDecryptionRule() )
                $context->arguments['tmp_decryptionrule'] = true;
            $context->ruleList[] = $rule;


        }

    },
    'GlobalFinishFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        $args = &$context->arguments;
        $filename = $args['filename'];

        if( isset( $_SERVER['REQUEST_METHOD'] ) )
            $filename = "project/html/".$filename;


        $addResolvedAddressSummary = FALSE;
        $addResolvedServiceSummary = FALSE;
        $addResolvedApplicationSummary = FALSE;
        $addResolvedScheduleSummary = FALSE;
        $addResolvedServiceAppDefaultSummary = FALSE;
        $addAppSeenSummary = FALSE;
        $addHitCountSummary = FALSE;
        $bestPractice = FALSE;
        $visibility = FALSE;
        $adoption = FALSE;
        $visibility_from_zpp = FALSE;
        $visibility_from_lfp = FALSE;

        $optionalFields = &$context->arguments['additionalFields'];

        if( isset($optionalFields['ResolveAddressSummary']) )
            $addResolvedAddressSummary = TRUE;
        // the former address summary (src/dst_resolved_sumOLD: the objects as the rule references them) next to the new
        // one (resolved as the firewalls of the location receive them) - only on request, for comparing the two
        $addResolvedAddressSummaryOld = isset($optionalFields['ResolveAddressSummaryOLD']);
        if( $addResolvedAddressSummaryOld )
            $addResolvedAddressSummary = TRUE;
        if( isset($optionalFields['ResolveServiceSummary']) )
            $addResolvedServiceSummary = TRUE;
        if( isset($optionalFields['ResolveServiceAppDefaultSummary']) )
            $addResolvedServiceAppDefaultSummary = TRUE;
        if( isset($optionalFields['ResolveApplicationSummary']) )
            $addResolvedApplicationSummary = TRUE;
        if( isset($optionalFields['ResolveScheduleSummary']) )
            $addResolvedScheduleSummary = TRUE;
        if( isset($optionalFields['ApplicationSeen']) )
            $addAppSeenSummary = TRUE;
        if( isset($optionalFields['HitCount']) )
            $addHitCountSummary = TRUE;
        if( isset($optionalFields['BestPractice']) )
            $bestPractice = TRUE;
        if( isset($optionalFields['Visibility']) )
            $visibility = TRUE;
        if( isset($optionalFields['Adoption']) )
            $adoption = TRUE;
        if( isset($optionalFields['Visibility-from-ZPP']) )
            $visibility_from_zpp = TRUE;
        if( isset($optionalFields['Visibility-from-LFP']) )
            $visibility_from_lfp = TRUE;

        $fields = array(
            'ID' => 'ID',
            'location' => 'location',
            'rulebase' => 'rulebase',
            'rule_type' => 'rule_type',
            'sec_rule_type' => 'sec_rule_type',
            'nat_rule_type' => 'nat_rule_type',
            'decryption_rule_type' => 'decryption_rule_type',
            'name' => 'name',
            'tag' => 'tags',
            'grouptag' => 'grouptags',
            'from' => 'from',
            'from_resolved_value' => 'from_resolved_value',
            'from-visible' => 'from-visible',
            'from-zone-location' => 'from-zone-location',
            'from-visible-all-targets' => 'from-visible-all-targets',
            'from-zone-all-targets' => 'from-zone-all-targets',
            'from-zpp' => 'from-zpp',
            'from-lfp' => 'from-lfp',
            'to' => 'to',
            'to_resolved_value' => 'to_resolved_value',
            'src_negated' => 'source_negated',
            'src' => 'source',
            'src_resolved_type' => 'src_resolved_type',
            'src_resolved_value' => 'src_resolved_value',
            'src_resolved_sum' => 'src_resolved_sum',
            'src_resolved_sumOLD' => 'src_resolved_sumOLD',
            'src_resolved_nested_name' => 'src_resolved_nested_name',
            'src_resolved_nested_group' => 'src_resolved_nested_group',
            'src_resolved_nested_value' => 'src_resolved_nested_value',
            'src_resolved_nested_location' => 'src_resolved_nested_location',
            'dst_negated' => 'destination_negated',
            'dst' => 'destination',
            'dst_resolved_type' => 'dst_resolved_type',
            'dst_interface' => 'dst_interface',
            'dst_resolved_value' => 'dst_resolved_value',
            'dst_resolved_sum' => 'dst_resolved_sum',
            'dst_resolved_sumOLD' => 'dst_resolved_sumOLD',
            'dst_resolved_nested_name' => 'dst_resolved_nested_name',
            'dst_resolved_nested_group' => 'dst_resolved_nested_group',
            'dst_resolved_nested_value' => 'dst_resolved_nested_value',
            'dst_resolved_nested_location' => 'dst_resolved_nested_location',
            'service' => 'service',
            'service_resolved_type' => 'service_resolved_type',
            'service_resolved_sum' => 'service_resolved_sum',
            'service_resolved_nested_name' => 'service_resolved_nested_name',
            'service_resolved_nested_group' => 'service_resolved_nested_group',
            'service_resolved_nested_value' => 'service_resolved_nested_value',
            'service_resolved_nested_location' => 'service_resolved_nested_location',
            'service_appdefault_resolved_sum' => 'service_appdefault_resolved_sum',
            'service_count' => 'service_count',
            'service_count_tcp' => 'service_count_tcp',
            'service_count_udp' => 'service_count_udp',
            'application' => 'application',
            'application_resolved_sum' => 'application_resolved_sum',
            'application_seen' => 'application_seen',
            'action' => 'action',
            'security-profile' => 'security-profile',
            'sp_spg-location' => 'sp_spg-location',
            'virus-profile' => 'virus-profile',
            'av-location' => 'av-location',
            'spyware-profile' => 'spyware-profile',
            'as-location' => 'as-location',
            'vulnerability-profile' => 'vulnerability-profile',
            'vp-location' => 'vp-location',
            'url-filtering-profile' => 'url-filtering-profile',
            'url-location' => 'url-location',
            'file-blocking-profile' => 'file-blocking-profile',
            'fb-location' => 'fb-location',
            'wildfire-analysis-profile' => 'wildfire-analysis-profile',
            'wf-location' => 'wf-location',
            'data-filtering-profile' => 'data-filtering-profile',
            'data-location' => 'data-location',
            'dns-security-profile' => 'dns-security-profile',
            'dnssec-location' => 'dnssec-location',
            'virus-and-wildfire-analysis-profile' => 'virus-and-wildfire-analysis-profile',
            'avwf-location' => 'avwf-location',
            'sp_best_practice' => 'sp_best_practice',
            'sp_best_practice_details' => 'sp_best_practice_details',
            'sp_visibility' => 'sp_visibility',
            'sp_adoption' => 'sp_adoption',
            'sp_av_bp' => 'sp_av_bp',
            'sp_as_bp' => 'sp_as_bp',
            'sp_vp_bp' => 'sp_vp_bp',
            'sp_url_bp' => 'sp_url_bp',
            'sp_file_bp' => 'sp_file_bp',
            'sp_data_bp' => 'sp_data_bp',
            'sp_wf_bp' => 'sp_wf_bp',
            'sp_dns_sec_bp' => 'sp_dns_sec_bp',
            'sp_av_and_wf_bp' => 'sp_av_and_wf_bp',
            'sp_av_visible' => 'sp_av_visible',
            'sp_as_visible' => 'sp_as_visible',
            'sp_vp_visible' => 'sp_vp_visible',
            'sp_url_visible' => 'sp_url_visible',
            'sp_file_visible' => 'sp_file_visible',
            'sp_data_visible' => 'sp_data_visible',
            'sp_wf_visible' => 'sp_wf_visible',
            'sp_dns_sec_visible' => 'sp_dns_sec_visible',
            'sp_av_and_wf_visible' => 'sp_av_and_wf_visible',
            'sp_av_adoption' => 'sp_av_adoption',
            'sp_as_adoption' => 'sp_as_adoption',
            'sp_vp_adoption' => 'sp_vp_adoption',
            'sp_url_adoption' => 'sp_url_adoption',
            'sp_file_adoption' => 'sp_file_adoption',
            'sp_data_adoption' => 'sp_data_adoption',
            'sp_wf_adoption' => 'sp_wf_adoption',
            'sp_dns_sec_adoption' => 'sp_dns_sec_adoption',
            'sp_av_and_wf_adoption' => 'sp_av_and_wf_adoption',
            'disabled' => 'disabled',
            'src_user' => 'src-user',
            'url_category' => 'url-category',
            'log_start' => 'log_start',
            'log_end' => 'log_end',
            'log_prof' => 'log_profile',
            'log_prof_name' => 'log_profile_name',
            'log_prof_location' => 'log_profile_location',
            'snat_type' => 'snat_type',
            'snat_address' => 'snat_address',
            'snat_address_resolved_sum' => 'snat_address_resolved_sum',
            'snat_interface' => 'snat_interface',
            'bidir_nat' => 'bidir_nat',
            'dnat_type' => 'dnat_type',
            'dnat_host' => 'dnat_host',
            'dnat_host_resolved_sum' => 'dnat_host_resolved_sum',
            'dnat_port' => 'dnat_port',
            'dnat_distribution' => 'dnat_distribution',
            'description' => 'description',
            'schedule' => 'schedule',
            'schedule_resolved_sum' => 'schedule_resolved_sum',
            'decryption-certificate' => 'decryption-certificate',
            'certificate-not-valid-before' => 'certificate-not-valid-before',
            'certificate-not-valid-after' => 'certificate-not-valid-after',
            'target_negated' => 'target_negated',
            'target' => 'target',
            'reached_devices' => 'reached_devices',
            'reached_devices_resolved' => 'reached_devices_resolved',
            'reached_devices_count' => 'reached_devices_count',
            'first-hit' => 'first-hit',
            'last-hit' => 'last-hit',
            'hit-count' => 'hit-count',
            'rule-creation' => 'rule-creation',
            'rule-modification' => 'rule-modification',
            'last-reset' => 'last-reset',
            'hit-count-per-firewall' => 'hit-count-per-firewall'
        );
        // ResolveGroupPath: beside each ..._resolved_nested_name the groups the object comes from
        $addGroupPath = isset($optionalFields['ResolveGroupPath']);
        if( !$addGroupPath || !$addResolvedAddressSummary )
            unset( $fields['src_resolved_nested_group'], $fields['dst_resolved_nested_group'] );
        if( !$addGroupPath || !$addResolvedServiceSummary )
            unset( $fields['service_resolved_nested_group'] );
        if( $addGroupPath && !$addResolvedAddressSummary && !$addResolvedServiceSummary )
            PH::print_stdout( " - ResolveGroupPath: no effect without ResolveAddressSummary / ResolveServiceSummary" );

        // the type of each entry, line for line beside source / destination (ResolveAddressSummary) and service (ResolveServiceSummary)
        if( !$addResolvedAddressSummary )
            unset( $fields['src_resolved_type'], $fields['dst_resolved_type'] );
        if( !$addResolvedServiceSummary )
            unset( $fields['service_resolved_type'] );
        // ResolveZoneSummary: beside from / to the zone each entry is - for a zone variable ($name) the zone it gets
        if( !isset($optionalFields['ResolveZoneSummary']) )
            unset( $fields['from_resolved_value'], $fields['to_resolved_value'] );
        // ReachedDevices: the firewalls / Prisma Access deployments the rule reaches, and how many
        if( !isset($optionalFields['ReachedDevices']) )
            unset( $fields['reached_devices'], $fields['reached_devices_resolved'], $fields['reached_devices_count'] );
        elseif( !SCMCommon::isSCM( $context->baseObject ) )
            unset( $fields['reached_devices_resolved'] );

        $hitCountFields = array( 'first-hit', 'last-hit', 'hit-count', 'rule-creation', 'rule-modification', 'last-reset', 'hit-count-per-firewall' );

        $lines = '';

        $count = 0;
        if( isset($context->ruleList) )
        {
            foreach( $context->ruleList as $rule )
            {
                $count++;

                /** @var SecurityRule|NatRule $rule */
                if( $count % 2 == 1 )
                    $lines .= "<tr>\n";
                else
                    $lines .= "<tr bgcolor=\"#DDDDDD\">";

                $lines .= $context->encloseFunction( (string)$count );

                // hit count: once per rule (not once per column)
                // security rules: RuleHitCountCollector asks every firewall/vsys once for all of its rules (cached for the whole run)
                $rule_hitcount_array = array();
                if( $addHitCountSummary && $context->isAPI )
                {
                    if( RuleHitCountCollector::supports($rule) )
                        $rule_hitcount_array = RuleHitCountCollector::forRule($rule);
                    else
                        $rule_hitcount_array = $rule->API_showRuleHitCount( false, false );
                    if( !is_array($rule_hitcount_array) )
                        $rule_hitcount_array = array();
                }

                foreach( $fields as $fieldName => $fieldID )
                {
                    $continue = false;

                    if( ( $fieldName == 'src_resolved_sumOLD' || $fieldName == 'dst_resolved_sumOLD' ) && !$addResolvedAddressSummaryOld )
                    {
                        $continue_text = "continue1";
                        $continue = true;
                    }
                    elseif(
                        ($fieldName == 'src_resolved_sum' || $fieldName == 'src_resolved_sumOLD' || $fieldName == 'src_resolved_value'
                            || $fieldName == 'src_resolved_nested_name' || $fieldName == 'src_resolved_nested_value' || $fieldName == 'src_resolved_nested_location'
                            || $fieldName == 'dst_resolved_sum' || $fieldName == 'dst_resolved_sumOLD' || $fieldName == 'dst_resolved_value'
                            || $fieldName == 'dst_resolved_nested_name' || $fieldName == 'dst_resolved_nested_value' || $fieldName == 'dst_resolved_nested_location'
                            || $fieldName == 'dnat_host_resolved_sum'
                            || $fieldName == 'snat_address_resolved_sum'
                        )
                        && !$addResolvedAddressSummary
                    )
                    {
                        $continue_text = "continue1";
                        $continue = true;
                    }
                    elseif(
                        ($fieldName == 'service_resolved_sum'
                            || $fieldName == 'service_resolved_nested_name' || $fieldName == 'service_resolved_nested_value'
                            || $fieldName == 'service_resolved_nested_location'
                            || $fieldName == 'service_count' || $fieldName == 'service_count_tcp'
                            || $fieldName == 'service_count_udp')
                        && !$addResolvedServiceSummary
                    )
                    {
                        $continue_text = "continue2";
                        $continue = true;
                    }
                    elseif(
                        ($fieldName == 'service_appdefault_resolved_sum') && !$addResolvedServiceAppDefaultSummary
                    )
                    {
                        $continue_text = "continue3";
                        $continue = true;
                    }
                    elseif(
                        ($fieldName == 'application_resolved_sum') && !$addResolvedApplicationSummary
                    )
                    {
                        $continue_text = "continue4";
                        $continue = true;
                    }
                    elseif(
                        ($fieldName == 'schedule_resolved_sum') && !$addResolvedScheduleSummary
                    )
                    {
                        $continue_text = "continue5";
                        $continue = true;
                    }
                    elseif(
                        ($fieldName == 'application_seen') && (!$addAppSeenSummary || !$context->isAPI)
                    )
                    {
                        $continue_text = "continue6";
                        $continue = true;
                    }
                    elseif(
                        in_array($fieldName, $hitCountFields, TRUE)
                        && (!$addHitCountSummary || !$context->isAPI)
                    )
                    {
                        $continue_text = "continue7";
                        $continue = true;
                    }
                    elseif(
                        ($fieldName == 'sec_rule_type' )
                        && !$context->arguments['tmp_secrule']
                    )
                    {
                        $continue_text = "continue8";
                        $continue = true;
                    }
                    elseif(
                        ($fieldName == 'nat_rule_type' || $fieldName == 'snat_type' || $fieldName == 'snat_address' ||
                            $fieldName == 'snat_address_resovled_sum' || $fieldName == "dnat_type" || $fieldName == 'dnat_host' ||
                            $fieldName == 'dnat_host_resovled_sum' || $fieldName == 'dnat_port' || $fieldName == 'dnat_distribution'  ||
                            $fieldName == "dst_interface" || $fieldName == "snat_interface" || $fieldName == "bidir_nat" )
                        && !$context->arguments['tmp_natrule']
                    )
                    {
                        $continue_text = "continue9";
                        $continue = true;
                    }
                    elseif(
                        ($fieldName == 'sp_best_practice' )
                        &&
                        ( !$bestPractice || !$context->arguments['tmp_secrule'] )
                    )
                    {
                        $continue_text = "continue10";
                        $continue = true;
                    }
                    elseif(
                        ($fieldName == 'sp_best_practice_details'
                            || $fieldName == 'sp_spg-location'
                            || $fieldName == 'av-location'
                            || $fieldName == 'as-location'
                            || $fieldName == 'vp-location'
                            || $fieldName == 'url-location'
                            || $fieldName == 'wf-location'
                            || $fieldName == 'fb-location'
                            || $fieldName == 'data-location'
                            || $fieldName == 'dnssec-location'
                            || $fieldName == 'avwf-location'
                        )
                        &&
                        ( (!$bestPractice && !$visibility && !$adoption) || !$context->arguments['tmp_secrule'] )
                    )
                    {
                        $continue_text = "continue11";
                        $continue = true;
                    }
                    elseif(
                        ($fieldName == 'sp_av_bp' || $fieldName == 'sp_as_bp' || $fieldName == 'sp_vp_bp' || $fieldName == 'sp_url_bp'
                            || $fieldName == 'sp_file_bp' || $fieldName == 'sp_data_bp' || $fieldName == 'sp_wf_bp'
                            || $fieldName == 'sp_dns_sec_bp' || $fieldName == 'sp_av_and_wf_bp'
                        )
                        &&
                        (!$bestPractice || !$context->arguments['tmp_secrule'] )
                    )
                    {
                        $continue_text = "continue12";
                        $continue = true;
                    }
                    elseif(
                        ($fieldName == 'from-visible' || $fieldName == 'from-zone-location' || $fieldName == 'from-visible-all-targets' || $fieldName == 'from-zone-all-targets' || $fieldName == 'sp_av_visible' || $fieldName == 'sp_as_visible' || $fieldName == 'sp_vp_visible'
                            || $fieldName == 'sp_url_visible' || $fieldName == 'sp_file_visible' || $fieldName == 'sp_data_visible'
                            || $fieldName == 'sp_wf_visible'
                            || $fieldName == 'sp_dns_sec_visible' || $fieldName == 'sp_av_and_wf_visible'
                        )
                        &&
                        (!$visibility || !$context->arguments['tmp_secrule'] )
                    )
                    {
                        $continue_text = "continue13";
                        $continue = true;
                    }
                    elseif(
                        ($fieldName == 'from-zpp'
                        )
                        &&
                        (!$visibility || !$visibility_from_zpp || !$context->arguments['tmp_secrule'] )
                    )
                    {
                        $continue_text = "continue13b";
                        $continue = true;
                    }
                    elseif(
                        ($fieldName == 'from-lfp'
                        )
                        &&
                        (!$visibility || !$visibility_from_lfp || !$context->arguments['tmp_secrule'] )
                    )
                    {
                        $continue_text = "continue13c";
                        $continue = true;
                    }
                    elseif(
                        ($fieldName == 'sp_av_adoption' || $fieldName == 'sp_as_adoption' || $fieldName == 'sp_vp_adoption'
                            || $fieldName == 'sp_url_adoption' || $fieldName == 'sp_file_adoption' || $fieldName == 'sp_data_adoption'
                            || $fieldName == 'sp_wf_adoption'
                            || $fieldName == 'sp_dns_sec_adoption' || $fieldName == 'sp_av_and_wf_adoption'
                        )
                        &&
                        ( !$adoption || !$context->arguments['tmp_secrule'] )
                    )
                    {
                        $continue_text = "continue14";
                        $continue = true;
                    }
                    elseif(
                        ($fieldName == 'sp_visibility' ) &&
                        (!$visibility || !$context->arguments['tmp_secrule'])
                    )
                    {
                        $continue_text = "continue15";
                        $continue = true;
                    }
                    elseif(
                        ($fieldName == 'sp_adoption' )
                        &&
                        (!$adoption || !$context->arguments['tmp_secrule'])
                    )
                    {
                        $continue_text = "continue16";
                        $continue = true;
                    }
                    elseif(
                        (
                            $fieldName == 'application' || $fieldName == 'action'
                            || $fieldName == 'security-profile' || $fieldName == 'url_category' || $fieldName == 'log_start'
                            || $fieldName == 'log_end'
                            || $fieldName == 'schedule' || $fieldName == 'src_user'
                        )

                        && !$context->arguments['tmp_secrule']
                    )
                    {
                        $continue_text = "continue17";
                        $continue = true;
                    }
                    elseif(
                        (
                            $fieldName == 'log_prof' || $fieldName == 'log_prof_name'
                        )
                        && !$context->arguments['tmp_secrule'] && !$context->arguments['tmp_decryptionrule']
                    )
                    {
                        $continue_text = "continue17a";
                        $continue = true;
                    }
                    elseif(
                        ($fieldName == 'decryption_rule_type'
                            || $fieldName == 'decryption-certificate'
                            || $fieldName == 'certificate-not-valid-before'
                            || $fieldName == 'certificate-not-valid-after'
                        )
                        && !$context->arguments['tmp_decryptionrule']
                    )
                    {
                        $continue_text = "continue18";
                        $continue = true;
                    }

                    if(
                        ($context->deviceType === "scm")
                        &&
                        ($fieldName == 'virus-profile' || $fieldName == 'wildfire-analysis-profile'
                            || $fieldName == 'sp_av_bp' || $fieldName == 'sp_av_visible' || $fieldName == 'sp_av_adoption'
                            ||$fieldName == 'sp_wf_bp' || $fieldName == 'sp_wf_visible' || $fieldName == 'sp_wf_adoption'
                        )
                    )
                    {
                        $continue_text = "continueLast1";
                        $continue = true;
                    }
                    elseif(

                        ($context->deviceType !== "scm")
                        &&
                        ($fieldName == 'dns-security-profile' || $fieldName == 'virus-and-wildfire-analysis-profile'
                            || $fieldName == 'sp_av_and_wf_bp' || $fieldName == 'sp_av_and_wf_visible' || $fieldName == 'sp_av_and_wf_adoption'
                            || $fieldName == 'sp_dns_sec_bp' || $fieldName == 'sp_dns_sec_visible' || $fieldName == 'sp_dns_sec_adoption'
                        )
                    )
                    {
                        $continue_text = "continueLast2";
                        $continue = true;
                    }

                    if( $continue )
                    {
                        #PH::print_stdout( $fieldName ." - ". $continue_text );
                        continue;
                    }

                    $lines .= $context->ruleFieldHtmlExport($rule, $fieldID, TRUE, $rule_hitcount_array, $bestPractice, $visibility, $adoption);
                }


                $lines .= "</tr>\n";

            }
        }


        $tableHeaders = '';
        foreach( $fields as $fieldName => $value )
        {
            $continue = false;

            if( ( $fieldName == 'src_resolved_sumOLD' || $fieldName == 'dst_resolved_sumOLD' ) && !$addResolvedAddressSummaryOld )
            {
                $continue_text = "continue1";
                $continue = true;
            }
            elseif(
                    ($fieldName == 'src_resolved_sum' || $fieldName == 'src_resolved_sumOLD' || $fieldName == 'src_resolved_value'
                        || $fieldName == 'src_resolved_nested_name' || $fieldName == 'src_resolved_nested_value' || $fieldName == 'src_resolved_nested_location'
                        || $fieldName == 'dst_resolved_sum' || $fieldName == 'dst_resolved_sumOLD' || $fieldName == 'dst_resolved_value'
                        || $fieldName == 'dst_resolved_nested_name' || $fieldName == 'dst_resolved_nested_value' || $fieldName == 'dst_resolved_nested_location'
                        || $fieldName == 'dnat_host_resolved_sum'
                        || $fieldName == 'snat_address_resolved_sum'
                    )
                    && !$addResolvedAddressSummary
                 )
            {
                $continue_text = "continue1";
                $continue = true;
            }
            elseif(
                ($fieldName == 'service_resolved_sum'
                    || $fieldName == 'service_resolved_nested_name' || $fieldName == 'service_resolved_nested_value'
                    || $fieldName == 'service_resolved_nested_location'
                    || $fieldName == 'service_count' || $fieldName == 'service_count_tcp'
                    || $fieldName == 'service_count_udp')
                && !$addResolvedServiceSummary
            )
            {
                $continue_text = "continue2";
                $continue = true;
            }
            elseif(
                ($fieldName == 'service_appdefault_resolved_sum') && !$addResolvedServiceAppDefaultSummary
            )
            {
                $continue_text = "continue3";
                $continue = true;
            }
            elseif(
                ($fieldName == 'application_resolved_sum') && !$addResolvedApplicationSummary
            )
            {
                $continue_text = "continue4";
                $continue = true;
            }
            elseif(
                ($fieldName == 'schedule_resolved_sum') && !$addResolvedScheduleSummary
            )
            {
                $continue_text = "continue5";
                $continue = true;
            }
            elseif(
                ($fieldName == 'application_seen') && (!$addAppSeenSummary || !$context->isAPI)
            )
            {
                $continue_text = "continue6";
                $continue = true;
            }
            elseif(
                in_array($fieldName, $hitCountFields, TRUE)
                && (!$addHitCountSummary || !$context->isAPI)
            )
            {
                $continue_text = "continue7";
                $continue = true;
            }
            elseif(
                ($fieldName == 'sec_rule_type' )
                && !$context->arguments['tmp_secrule']
            )
            {
                $continue_text = "continue8";
                $continue = true;
            }
            elseif(
                ($fieldName == 'nat_rule_type' || $fieldName == 'snat_type' || $fieldName == 'snat_address' ||
                    $fieldName == 'snat_address_resovled_sum' || $fieldName == "dnat_type" || $fieldName == 'dnat_host' ||
                    $fieldName == 'dnat_host_resovled_sum' || $fieldName == 'dnat_port' || $fieldName == 'dnat_distribution'  ||
                    $fieldName == "dst_interface" || $fieldName == "snat_interface" || $fieldName == "bidir_nat" )
                && !$context->arguments['tmp_natrule']
            )
            {
                $continue_text = "continue9";
                $continue = true;
            }
            elseif(
                ($fieldName == 'sp_best_practice' )
                &&
                ( !$bestPractice || !$context->arguments['tmp_secrule'] )
            )
            {
                $continue_text = "continue10";
                $continue = true;
            }
            elseif(
                ($fieldName == 'sp_best_practice_details'
                    || $fieldName == 'sp_spg-location'
                    || $fieldName == 'av-location'
                    || $fieldName == 'as-location'
                    || $fieldName == 'vp-location'
                    || $fieldName == 'url-location'
                    || $fieldName == 'wf-location'
                    || $fieldName == 'fb-location'
                    || $fieldName == 'data-location'
                    || $fieldName == 'dnssec-location'
                    || $fieldName == 'avwf-location'
                )
                &&
                ( (!$bestPractice && !$visibility && !$adoption) || !$context->arguments['tmp_secrule'] )
            )
            {
                $continue_text = "continue11";
                $continue = true;
            }
            elseif(
                ($fieldName == 'sp_av_bp' || $fieldName == 'sp_as_bp' || $fieldName == 'sp_vp_bp' || $fieldName == 'sp_url_bp'
                        || $fieldName == 'sp_file_bp' || $fieldName == 'sp_data_bp' || $fieldName == 'sp_wf_bp'
                        || $fieldName == 'sp_av_and_wf_bp' || $fieldName == 'sp_dns_sec_bp'
                )
                &&
                (!$bestPractice || !$context->arguments['tmp_secrule'] )
            )
            {
                $continue_text = "continue12";
                $continue = true;
            }
            elseif(
                ($fieldName == 'from-visible' || $fieldName == 'from-zone-location' || $fieldName == 'from-visible-all-targets' || $fieldName == 'from-zone-all-targets' || $fieldName == 'sp_av_visible' || $fieldName == 'sp_as_visible' || $fieldName == 'sp_vp_visible'
                        || $fieldName == 'sp_url_visible' || $fieldName == 'sp_file_visible' || $fieldName == 'sp_data_visible'
                        || $fieldName == 'sp_wf_visible'
                        || $fieldName == 'sp_av_and_wf_visible' || $fieldName == 'sp_dns_sec_visible'
                )
                &&
                (!$visibility || !$context->arguments['tmp_secrule'] )
            )
            {
                $continue_text = "continue13";
                $continue = true;
            }
            elseif(
                ($fieldName == 'from-zpp'
                )
                &&
                (!$visibility || !$visibility_from_zpp || !$context->arguments['tmp_secrule'] )
            )
            {
                $continue_text = "continue13b";
                $continue = true;
            }
            elseif(
                ($fieldName == 'from-lfp'
                )
                &&
                (!$visibility || !$visibility_from_lfp || !$context->arguments['tmp_secrule'] )
            )
            {
                $continue_text = "continue13c";
                $continue = true;
            }
            elseif(
                ($fieldName == 'sp_av_adoption' || $fieldName == 'sp_as_adoption' || $fieldName == 'sp_vp_adoption'
                        || $fieldName == 'sp_url_adoption' || $fieldName == 'sp_file_adoption' || $fieldName == 'sp_data_adoption'
                        || $fieldName == 'sp_wf_adoption'
                        || $fieldName == 'sp_av_and_wf_adoption' || $fieldName == 'sp_dns_sec_adoption'
                )
                &&
                ( !$adoption || !$context->arguments['tmp_secrule'] )
            )
            {
                $continue_text = "continue14";
                $continue = true;
            }
            elseif(
                ($fieldName == 'sp_visibility' ) &&
                (!$visibility || !$context->arguments['tmp_secrule'])
            )
            {
                $continue_text = "continue15";
                $continue = true;
            }
            elseif(
                (
                    ($fieldName == 'sp_adoption' )
                    &&
                    (!$adoption || !$context->arguments['tmp_secrule'])
                )
            )
            {
                $continue_text = "continue16";
                $continue = true;
            }
            elseif(
                (
                    ($fieldName == 'application') || ($fieldName == 'action')
                    || ($fieldName == 'security-profile') || ($fieldName == 'url_category') || ($fieldName == 'log_start')
                    || ($fieldName == 'log_end')
                    || ($fieldName == 'schedule') || ($fieldName == 'src_user')
                )

                && !$context->arguments['tmp_secrule']
            )
            {
                $continue_text = "continue17";
                $continue = true;
            }
            elseif(
                (
                    $fieldName == 'log_prof' || $fieldName == 'log_prof_name'
                )
                && !$context->arguments['tmp_secrule'] && !$context->arguments['tmp_decryptionrule']
            )
            {
                $continue_text = "continue17a";
                $continue = true;
            }
            elseif(
                ($fieldName == 'decryption_rule_type'
                    || $fieldName == 'decryption-certificate'
                    || $fieldName == 'certificate-not-valid-before'
                    || $fieldName == 'certificate-not-valid-after'
                )
                && !$context->arguments['tmp_decryptionrule']
            )
            {
                $continue_text = "continue18";
                $continue = true;
            }

            if(
                ($context->deviceType === "scm")
                &&
                ($fieldName == 'virus-profile' || $fieldName == 'wildfire-analysis-profile'
                    || $fieldName == 'sp_av_bp' || $fieldName == 'sp_av_visible' || $fieldName == 'sp_av_adoption'
                    ||$fieldName == 'sp_wf_bp' || $fieldName == 'sp_wf_visible' || $fieldName == 'sp_wf_adoption'
                )
            )
            {
                $continue_text = "continueLast1";
                $continue = true;
            }
            elseif(

                ($context->deviceType !== "scm")
                &&
                ($fieldName == 'dns-security-profile' || $fieldName == 'virus-and-wildfire-analysis-profile'
                    || $fieldName == 'sp_av_and_wf_bp' || $fieldName == 'sp_av_and_wf_visible' || $fieldName == 'sp_av_and_wf_adoption'
                    || $fieldName == 'sp_dns_sec_bp' || $fieldName == 'sp_dns_sec_visible' || $fieldName == 'sp_dns_sec_adoption'
                )
            )
            {
                $continue_text = "continueLast2";
                $continue = true;
            }

            if( $continue )
            {
                #PH::print_stdout( $fieldName ." - ". $continue_text );
                continue;
            }

            $tableHeaders .= "<th>{$fieldName}</th>\n";
        }

        require_once dirname(__FILE__) . '/../lib/ExportToHtmlHelper.php';
        $perKind = array();
        foreach( (array)$context->ruleList as $rule )
            $perKind[get_class($rule)] = $context->columnsNeverApplying( $rule );
        ExportToHtmlHelper::writeHtmlExport($filename, $tableHeaders, $lines, '', ExportToHtmlHelper::neverApply( $perKind ));
    },
    'args' => array(
        'filename' => array('type' => 'string', 'default' => '*nodefault*'),
        'additionalFields' =>
            array('type' => 'pipeSeparatedList',
                'subtype' => 'string',
                'default' => '*NONE*',
                'choices' => array('ResolveAddressSummary', 'ResolveAddressSummaryOLD', 'ResolveServiceSummary', 'ResolveServiceAppDefaultSummary', 'ResolveApplicationSummary', 'ResolveScheduleSummary', 'ResolveGroupPath', 'ResolveZoneSummary', 'ReachedDevices', 'ApplicationSeen', 'HitCount', 'BestPractice', 'Visibility', 'Adoption', "Visibility-from-ZPP", "Visibility-from-LFP"),
                'help' => "example: 'actions=exporttoexcel:file.html,HitCount|ApplicationSeen'\n" .
                    "pipe(|) separated list of additional field to include in the report. The following is available:\n" .
                    "  - ResolveAddressSummary : fields with address objects will be resolved to IP addressed and summarized in a new column\n" .
                    "  - ResolveAddressSummaryOLD : as ResolveAddressSummary, plus the former summary (src/dst_resolved_sumOLD: the objects as the rule references them) - for comparing\n" .
                    "  - ResolveServiceSummary : fields with service objects will be resolved to their value and summarized in a new column\n"  .
                    "  - ResolveServiceAppDefaultSummary : fields with application objects will be resolved to their service default value and summarized in a new column\n"  .
                    "  - ResolveApplicationSummary : fields with application objects will be resolved to their category and risk\n" .
                    "  - ResolveScheduleSummary : fields with schedule objects will be resolved to their expire time\n" .
                    "  - ResolveGroupPath : with ResolveAddressSummary / ResolveServiceSummary: beside each ..._resolved_nested_name a column ..._resolved_nested_group, line for line the groups the object comes from (G-ALL > G-WEB); empty: named by the rule itself\n" .
                    "  - ResolveZoneSummary : beside from / to a column from_resolved_value / to_resolved_value, line for line the zone of each entry - for a zone variable (\$name) the zone it gets and where from\n" .
                    "  - ReachedDevices : a column reached_devices, line for line the firewalls / Prisma Access deployments the rule reaches, and reached_devices_count. SCM: also reached_devices_resolved, the same lines with the host name of a firewall and the name SCM shows for a deployment; the firewalls and deployments in the folder of the rule and below it, for a rule of a snippet those of the places the snippet is attached to; a Prisma Access deployment that is not set up is left out (an export with the Prisma Access areas says it), it is marked '(not known)' when the configuration does not say it. Panorama: the firewalls (serial, with the vsys when not only vsys1) in the device group of the rule and below it, narrowed by the target of the rule. '---' / 0: the rule reaches nothing. Empty on a firewall\n" .
                    "  - ApplicationSeen : all App-ID seen on the Device SecurityRule will be listed\n" .
                    "  - HitCount : Rule - 'first-hit' - 'last-hit' - 'hit-count' - 'rule-creation' - 'rule-modification' - 'last-reset' (aggregated over all firewalls)\n" .
                    "               and 'hit-count-per-firewall' (one line per firewall/vsys) will be listed\n" .
                    "  - BestPractice : show if BestPractice is configured\n" .
                    "  - Visibility : show if Visibility is configured\n" .
                    "  - Adoption : show if Adoption is configured\n"
            )
    )
);
RuleCallContext::$supportedActions[] = array_merge(RuleCallContext::$supportedActions[array_key_last(RuleCallContext::$supportedActions)], array('name' => 'exportToHtml'));

RuleCallContext::$supportedActions[] = array(
    'name' => 'clone',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $newName = $rule->owner->findAvailableName($rule->name(), $context->arguments['suffix']);

        $string = "cloned rule name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        if( $context->isAPI )
        {
            $newRule = $rule->owner->API_cloneRule($rule, $newName);
            if( $context->arguments['before'] )
                $rule->owner->API_moveRuleBefore($newRule, $rule);
            else
                $rule->owner->API_moveRuleAfter($newRule, $rule);
        }
        else
        {
            $newRule = $rule->owner->cloneRule($rule, $newName);
            if( $context->arguments['before'] )
                $rule->owner->moveRuleBefore($newRule, $rule);
            else
                $rule->owner->moveRuleAfter($newRule, $rule);
        }

    },
    'args' => array('before' => array('type' => 'bool', 'default' => 'yes'),
        'suffix' => array('type' => 'string', 'default' => '-cloned')
    )
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'cloneForAppOverride',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isSecurityRule() )
        {
            $string = "because rule is not type 'Security'" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $rule->actionIsNegative() )
        {
            $string = "because Action is DENY" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( !$rule->apps->isAny() )
        {
            $string = "because Application is NOT EQUAL ANY" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $ports = '';

        if( ($rule->services->isAny() || $rule->services->isApplicationDefault()) && $context->arguments['restrictToListOfServices'] != '*sameAsInRule*' )
        {
            $ports = '0-65535';
            $portMapping = ServiceDstPortMapping::mappingFromText($ports, TRUE);
            $udpPortMapping = ServiceDstPortMapping::mappingFromText($ports, FALSE);

            $portMapping->mergeWithMapping($udpPortMapping);
        }
        else
        {
            $portMapping = new ServiceDstPortMapping();

            if( $context->arguments['restrictToListOfServices'] == '*sameAsInRule*' )
            {
                $services = $rule->services->members();
            }
            elseif( $context->arguments['restrictToListOfServices'][0] == '@' )
            {
                $listOfServicesQueryName = substr($context->arguments['restrictToListOfServices'], 1);
                if( !isset($context->nestedQueries[$listOfServicesQueryName]) )
                {
                    derr("cannot find query filter called '$listOfServicesQueryName'", null, FALSE);
                }

                $rQuery = new RQuery('service');
                $errorMessage = '';
                if( !$rQuery->parseFromString($context->nestedQueries[$listOfServicesQueryName], $errorMessage) )
                    derr("error while parsing query: {$context->nestedQueries[$listOfServicesQueryName]}", null, FALSE);

                $services = array();

                foreach( $rule->services->membersExpanded() as $member )
                {
                    if( $rQuery->matchSingleObject($member) )
                    {
                        $services[] = $member;
                    }
                }
            }
            else
            {
                $listOfServices = explode('#', $context->arguments['restrictToListOfServices']);
                $listOfServices = array_flip($listOfServices);


                $services = array();

                foreach( $rule->services->membersExpanded() as $member )
                {
                    if( isset($listOfServices[$member->name()]) )
                    {
                        $services[] = $member;
                    }
                }
            }

            if( count($services) == 0 )
            {
                $string = "because NO MATCHING SERVICE FOUND" ;
                PH::ACTIONstatus( $context, "SKIPPED", $string );
                return;
            }
            $portMapping->mergeWithArrayOfServiceObjects($services);
        }

        $application = $rule->apps->parentCentralStore->findOrCreate($context->arguments['applicationName']);

        $string = "Port mapping to import in AppOverride: " . $portMapping->mappingToText() ;
        PH::ACTIONlog( $context, $string );

        if( count($portMapping->tcpPortMap) > 0 )
        {
            $newName = $rule->owner->owner->appOverrideRules->findAvailableName($rule->name(), '');
            $newRule = $rule->owner->owner->appOverrideRules->newAppOverrideRule($newName, $rule->isPostRule());
            if( $rule->sourceIsNegated() )
                $newRule->setSourceIsNegated(TRUE);
            if( $rule->destinationIsNegated() )
                $newRule->setDestinationIsNegated(TRUE);

            $newRule->from->copy($rule->from);
            $newRule->to->copy($rule->to);
            $newRule->source->copy($rule->source);
            $newRule->destination->copy($rule->destination);
            $newRule->setTcp();
            $newRule->setPorts($portMapping->tcpMappingToText());
            $newRule->setApplication($application);

            if( $context->isAPI )
                $newRule->API_sync();
            $string = "created TCP appOverride rule '{$newRule->name()}'";
            PH::ACTIONlog( $context, $string );
        }
        if( count($portMapping->udpPortMap) > 0 )
        {
            $newName = $rule->owner->owner->appOverrideRules->findAvailableName($rule->name(), '');
            $newRule = $rule->owner->owner->appOverrideRules->newAppOverrideRule($newName, $rule->isPreRule());
            if( $rule->sourceIsNegated() )
                $newRule->setSourceIsNegated(TRUE);
            if( $rule->destinationIsNegated() )
                $newRule->setDestinationIsNegated(TRUE);

            $newRule->from->copy($rule->from);
            $newRule->to->copy($rule->to);
            $newRule->source->copy($rule->source);
            $newRule->destination->copy($rule->destination);
            $newRule->setUdp();
            $newRule->setPorts($portMapping->udpMappingToText());
            $newRule->setApplication($application);

            if( $context->isAPI )
                $newRule->API_sync();
            $string = "created TCP appOverride rule '{$newRule->name()}'";
            PH::ACTIONlog( $context, $string );
        }


    },
    'args' => array('applicationName' => array('type' => 'string', 'default' => '*nodefault*',
        'help' => 'specify the application to put in the resulting App-Override rule'),
        'restrictToListOfServices' => array('type' => 'string', 'default' => '*sameAsInRule*',
            'help' => "you can limit which services will be included in the AppOverride rule by providing a #-separated list or a subquery prefixed with a @:\n" .
                "  - svc1#svc2#svc3... : #-separated list\n" .
                "  - @subquery1 : script will look for subquery1 filter which you have to provide as an additional argument to the script (ie: 'subquery1=(name eq tcp-50-web)')"),
    ),
    'help' => "This action will take a Security rule and clone it as an App-Override rule. By default all services specified in the rule will also be in the AppOverride rule."
);

//                                                   //
//                User Based Actions     //
//
//Todo: implementation needed, someting got lost!!!
                                                   //
RuleCallContext::$supportedActions[] = Array(
    'name' => 'user-Add',
    'MainFunction' =>  function(RuleCallContext $context)
    {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isSecurityRule() )
        {
            $string = "this is not a Security rule";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
            $rule->API_userID_addUser($context->arguments['userName']);
        else
            $rule->userID_addUser($context->arguments['userName']);
    },
    'args' => Array( 'userName' => Array( 'type' => 'string', 'default' => '*nodefault*' ) )
);
RuleCallContext::$supportedActions[] = Array(
    'name' => 'user-remove',
    'MainFunction' =>  function(RuleCallContext $context)
    {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isSecurityRule() )
        {
            $string = "this is not a Security rule";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
            $rule->API_userID_removeUser($context->arguments['userName']);
        else
            $rule->userID_removeUser($context->arguments['userName']);

        if( $rule->userID_count() < 1 )
        {
            $string = "no USER objects remaining so the Rule will be disabled...";
            PH::ACTIONlog( $context, $string );

            if( $context->isAPI )
                $rule->API_setDisabled(TRUE);
            else
                $rule->setDisabled(TRUE);
        }
    },
    'args' => Array( 'userName' => Array( 'type' => 'string', 'default' => '*nodefault*' ) )
);
RuleCallContext::$supportedActions[] = Array(
    'name' => 'user-replace',
    'MainFunction' =>  function(RuleCallContext $context)
    {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isSecurityRule() )
        {
            $string = "this is not a Security rule";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $ruleUsers = $rule->userID_getUsers();

        $oldUserName = $context->arguments['old-userName'];
        $newUserName = $context->arguments['new-userName'];

        if( in_array( $oldUserName, $ruleUsers ) )
        {
            if( $context->isAPI )
            {
                $rule->API_userID_addUser($newUserName);
                $rule->API_userID_removeUser($oldUserName);
            }
            else
            {
                $rule->userID_addUser($newUserName);
                $rule->userID_removeUser($oldUserName);
            }
        }
    },
    'args' => Array(
        'old-userName' => Array( 'type' => 'string', 'default' => '*nodefault*' ),
        'new-userName' => Array( 'type' => 'string', 'default' => '*nodefault*' )
    )
);
RuleCallContext::$supportedActions[] = Array(
    'name' => 'user-replace-from-file',
    'MainFunction' =>  function(RuleCallContext $context)
    {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isSecurityRule() )
        {
            $string = "this is not a Security rule";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( !isset($context->cachedList) )
        {
            // ( checked first: a file that is missing gave the PHP warning of file_get_contents() instead of the message
            //   below; a file without a line left $list undefined - a TypeError in count() )
            $list = array();
            if( !is_file( $context->arguments['file'] ) )
                derr("cannot open file '{$context->arguments['file']}'", null, FALSE);
            $text = file_get_contents( $context->arguments['file'] );

            if( $text === false )
                derr("cannot open file '{$context->arguments['file']}", null, FALSE);

            $lines = explode("\n", $text);
            foreach( $lines as  $line)
            {
                $line = trim($line);
                if(strlen($line) == 0)
                    continue;
                $list[$line] = true;
            }

            $context->cachedList = &$list;
        }
        else
            $list = &$context->cachedList;

        foreach( $list as $entry => $set )
        {
            $ruleUsers = $rule->userID_getUsers();

            $tmpUser = explode(",", $entry);
            if( count( $tmpUser ) !== 2 )
            {
                derr( "file syntax: 'old-user-name,newusername'", null, FALSE);
            }

            $oldUserName = trim($tmpUser[0]);
            $newUserName = trim($tmpUser[1]);

            if( in_array( $oldUserName, $ruleUsers ) )
            {
                if( $context->isAPI )
                {
                    $rule->API_userID_addUser($newUserName);
                    $rule->API_userID_removeUser($oldUserName);
                }
                else
                {
                    $rule->userID_addUser($newUserName);
                    $rule->userID_removeUser($oldUserName);
                }
            }
        }
    },
    'args' => Array(
        'file' => Array( 'type' => 'string', 'default' => '*nodefault*' )
    ),
    'help' => "file syntax: 'old-user-name,newusername' ; each pair on a newline!"
);
RuleCallContext::$supportedActions[] = Array(
    'name' => 'user-set-any',
    'MainFunction' =>  function(RuleCallContext $context)
    {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isSecurityRule() )
        {
            $string = "this is not a Security rule";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
            $rule->API_userID_setany();
        else
            $rule->userID_setany();

    }
);
RuleCallContext::$supportedActions[] = Array(
    'name' => 'user-check-ldap',
    'GlobalInitFunction' => function(RuleCallContext $context)
    {
        $context->first = true;
        $context->end = true;
    },
    'MainFunction' => function(RuleCallContext $context)
    {
        if( $context->object->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $filtercriteria = $context->arguments['filtercriteria'];
        $existentUser = $context->arguments['existentUser'];

        if( $context->first )
        {
            $context->justthese = array("ou", "sn", "cn", "givenname", "mail", $filtercriteria);
            #$context->dn = "OU=PAN,DC=paloaltonetworks,DC=local";
            $context->dn = str_replace( ";", ",", $context->arguments['dn'] );


            $ldapUser = $context->arguments['ldapUser'];

            //check if available via .panconfigkeystore
            $ldapPassword = PanAPIConnector::ldapPassword( $ldapUser );

            $ldapServer = $context->arguments['ldapServer'];
            // auto / auto-ldap: the domain controllers of the domain of dn (DC=…) from DNS, LDAPS / LDAP - the first that works
            // auto%<domain>: that domain instead of the one of dn
            if( preg_match( '/^(auto|auto-ldap)(?:%([A-Za-z0-9.-]+))?$/i', $ldapServer, $am ) )
            {
                $domain = isset( $am[2] ) && $am[2] !== '' ? $am[2] : LDAPQUERY__::domainOfDn( $context->arguments['dn'] );
                if( $domain === null )
                    derr( "ldapServer=auto: the domain is taken from the DC= parts of dn - there are none (or auto%<domain>)", null, FALSE );
                $uris = array();
                foreach( LDAPQUERY__::domainServers( $domain, strtolower( $am[1] ) === 'auto' ) as $sv )
                    if( $sv['inDomain'] )
                        $uris[] = $sv['uri'];
            }
            else
            {
                // ldaps%host[%port] / ldap%host[%port]: an LDAP URI in the arguments of an action (':' and '/' can not be used there)
                if( preg_match( '/^(ldaps?)%([A-Za-z0-9.-]+)(?:%([0-9]{1,5}))?$/i', $ldapServer, $m ) )
                    $ldapServer = strtolower( $m[1] ) . '://' . $m[2] . ( isset( $m[3] ) && $m[3] !== '' ? ':' . $m[3] : '' );
                elseif( strpos( $ldapServer, '://' ) === FALSE )
                    $ldapServer = 'ldap://' . $ldapServer;
                $uris = array( $ldapServer );
            }
            list( $context->ldapconn, $used ) = LDAPQUERY__::bindFirst( $uris, $ldapUser, $ldapPassword );
            $context->ldapbind = TRUE;
            $context->first = false;
        }

        /*
         * @var securityRule $rule
         */
        $rule = $context->object;

        if( !$rule->isSecurityRule() )
            return false;

        $users = $rule->userID_getUsers();

        foreach( $users as $user )
        {
            $needle = "//PERSON//";

            $filter = "(|(".$filtercriteria."=".$needle."))";
            if( strpos( $user, "\\" ) !== FALSE )
            {
                $dn = $context->dn;
                $users = array( $user);
            }
            else
            {
                $dn = $user;
                $users = array( );
            }

            if( count($users) > 0 )
            {
                foreach($users as $person)
                {
                    $domain_counter = explode( "\\", $person );
                    if( count( $domain_counter ) > 1 )
                        $person = $domain_counter[1];

                    if( strpos( $filter, $needle ) )
                        $filter = str_replace( $needle, $person, $filter );

                    $sr=ldap_search( $context->ldapconn, $dn, $filter, $context->justthese);
                    $info = ldap_get_entries($context->ldapconn, $sr);
                }
            }
            else
            {
                if( strpos( $filter, $needle ) )
                    $filter = str_replace( $needle, "*", $filter );

                try
                {
                    PH::enableExceptionSupport();
                    $sr=ldap_search( $context->ldapconn, $dn, $filter, $context->justthese);
                    $info = ldap_get_entries($context->ldapconn, $sr);
                }
                catch (Exception $e)
                {
                    $info['count'] = 0;
                    PH::disableExceptionSupport();
                }
            }

            if( $info['count'] === 0 )
                $response = false;
            else
                $response = true;

            if( $response === null )
                PH::print_stdout( "something went wrong with LDAP connection" );

            $display = false;
            if( !$response && !$existentUser)
            {
                $display = true;
                $display_string = "     - user not available: ";
            }
            elseif( $response && $existentUser )
            {
                $display = true;
                $display_string = "     - user available: ";
            }
            if( $display )
            {
                $string = $display_string;
                if( count($users) > 0 )
                    $remove_user = $users[0];
                else
                    $remove_user = $dn;

                $string .= "'".$remove_user."'";
                PH::print_stdout( $string );


                if( $context->arguments['actionType'] === "remove" )
                {
                    PH::print_stdout( "        - removed" );

                    if( !$rule->isSecurityRule() )
                    {
                        $string = "this is not a Security rule";
                        PH::ACTIONstatus( $context, "SKIPPED", $string );
                        return;
                    }

                    if( $context->isAPI )
                    {
                        $rule->API_userID_removeUser($remove_user);
                    }
                    else
                        $rule->userID_removeUser( $remove_user );

                    if( $rule->userID_count() < 1 )
                    {
                        $string = "no USER objects remaining so the Rule will be disabled...";
                        PH::ACTIONlog( $context, $string );

                        if( $context->isAPI )
                            $rule->API_setDisabled(TRUE);
                        else
                            $rule->setDisabled(TRUE);
                    }
                }
            }
        }
    },
    'GlobalFinishFunction' => function(RuleCallContext $context)
    {
        if( $context->end )
        {
            ldap_close($context->ldapconn);
            $context->end = false;
        }

    },

    'args' => Array(
        'actionType' => Array( 'type' => 'string', 'default' => 'show',
            'help' => "'show' and 'remove' are supported."
            ),
        'ldapUser' => Array( 'type' => 'string', 'default' => '*nodefault*',
            'help' => "define LDAP user for authentication to server" ),
        'ldapServer' => Array( 'type' => 'string', 'default' => '*nodefault*',
            'help' => "LDAP server fqdn / IP, or ldaps%fqdn[%port] / ldap%fqdn[%port], or auto / auto-ldap[%domain]: the domain controllers of the domain (default: the DC= parts of dn) from DNS (LDAPS / LDAP), the first that works" ),
        'dn' => Array( 'type' => 'string', 'default' => 'OU=TEST;DC=domain;DC=local',
            'help' => "full OU to an LDAP part, sparated with ';' - this is a specific setting" ),
        'filtercriteria' => Array( 'type' => 'string', 'default' => 'mailNickname',
            'help' => "Domain\username - specify the search filter criteria where your Security Rule defined user name can be found in LDAP" ),
        'existentUser' => Array( 'type' => 'bool', 'default' => 'false',
            'help' => "users no longer available in LDAP => false | users available in LDAP => true, e.g. if users are disabled and available in a specific LDAP group" ),
    ),
);


RuleCallContext::$supportedActions[] = Array(
    'name' => 'user-check-ldap_new',
    'GlobalInitFunction' => function(RuleCallContext $context)
    {
        $context->first = true;
        $context->end = true;
    },
    'MainFunction' => function(RuleCallContext $context)
    {
        if( $context->object->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $filtercriteria = $context->arguments['filtercriteria'];
        $existentUser = $context->arguments['existentUser'];

        if( $context->first )
        {
            $context->justthese = array("ou", "sn", "cn", "givenname", "mail", $filtercriteria);
            $context->dn = str_replace( ";", ",", $context->arguments['dn'] );

            $ldapUser = $context->arguments['ldapUser'];

            // Check if available via .panconfigkeystore
            $ldapPassword = PanAPIConnector::ldapPassword( $ldapUser );

            // --- LDAP SERVER DISCOVERY & CONNECTION LOGIC ---
            $ldapServers = array();
            $useLdaps = isset($context->arguments['useLdaps']) ? (bool)$context->arguments['useLdaps'] : false;

            if( !empty($context->arguments['ldapServer']) && $context->arguments['ldapServer'] !== '*nodefault*' && $context->arguments['ldapServer'] !== 'auto' )
            {
                $ldapServers[] = $context->arguments['ldapServer'];
            }
            else
            {
                // Extract domain name automatically from the DN (e.g., DC=domain,DC=local -> domain.local)
                preg_match_all('/DC=([^,;]+)/i', $context->arguments['dn'], $matches);
                if( !empty($matches[1]) )
                {
                    $domain = implode('.', $matches[1]);
                    PH::print_stdout( "     - Discovering LDAP servers via DNS SRV records for domain: {$domain}..." );

                    $srvRecords = @dns_get_record("_ldap._tcp.{$domain}", DNS_SRV);
                    if( !empty($srvRecords) )
                    {
                        foreach( $srvRecords as $rec )
                        {
                            $host = $rec['target'];
                            $uri = $useLdaps ? "ldaps://{$host}:636" : "ldap://{$host}:389";
                            if( !in_array($uri, $ldapServers) )
                            {
                                $ldapServers[] = $uri;
                            }
                        }
                    }
                }

                if( empty($ldapServers) )
                {
                    derr( "Could not discover any LDAP servers automatically via DNS SRV. Please specify 'ldapServer' manually.", null, FALSE );
                }
            }

            // Attempt connection across discovered or provided servers
            $context->ldapconn = false;
            foreach( $ldapServers as $serverUri )
            {
                PH::print_stdout( "     - Attempting connection to: {$serverUri}" );
                $conn = @ldap_connect( $serverUri );
                if( $conn )
                {
                    ldap_set_option($conn, LDAP_OPT_PROTOCOL_VERSION, 3);
                    ldap_set_option($conn, LDAP_OPT_REFERRALS, 0);

                    LDAPQUERY__::warnPlainLdap( $serverUri );
                    $bind = @ldap_bind($conn, $ldapUser, $ldapPassword);
                    if( $bind )
                    {
                        $context->ldapconn = $conn;
                        $context->ldapbind = $bind;
                        PH::print_stdout( "     - Successfully connected and bound to: {$serverUri}" );
                        break;
                    }
                }
            }

            if( !$context->ldapconn || !$context->ldapbind )
            {
                derr( "LDAP connection or bind failed for all target servers.", null, FALSE );
            }

            $context->first = false;
        }

        /*
         * @var securityRule $rule
         */
        $rule = $context->object;

        if( !$rule->isSecurityRule() )
            return false;

        $users = $rule->userID_getUsers();

        foreach( $users as $user )
        {
            $needle = "//PERSON//";

            $filter = "(|(".$filtercriteria."=".$needle."))";
            if( strpos( $user, "\\" ) !== FALSE )
            {
                $dn = $context->dn;
                $users = array( $user);
            }
            else
            {
                $dn = $user;
                $users = array( );
            }

            if( count($users) > 0 )
            {
                foreach($users as $person)
                {
                    $domain_counter = explode( "\\", $person );
                    if( count( $domain_counter ) > 1 )
                        $person = $domain_counter[1];

                    if( strpos( $filter, $needle ) )
                        $filter = str_replace( $needle, $person, $filter );

                    $sr=ldap_search( $context->ldapconn, $dn, $filter, $context->justthese);
                    $info = ldap_get_entries($context->ldapconn, $sr);
                }
            }
            else
            {
                if( strpos( $filter, $needle ) )
                    $filter = str_replace( $needle, "*", $filter );

                try
                {
                    PH::enableExceptionSupport();
                    $sr=ldap_search( $context->ldapconn, $dn, $filter, $context->justthese);
                    $info = ldap_get_entries($context->ldapconn, $sr);
                }
                catch (Exception $e)
                {
                    $info['count'] = 0;
                    PH::disableExceptionSupport();
                }
            }

            if( $info['count'] === 0 )
                $response = false;
            else
                $response = true;

            if( $response === null )
                PH::print_stdout( "something went wrong with LDAP connection" );

            $display = false;
            if( !$response && !$existentUser)
            {
                $display = true;
                $display_string = "     - user not available: ";
            }
            elseif( $response && $existentUser )
            {
                $display = true;
                $display_string = "     - user available: ";
            }
            if( $display )
            {
                $string = $display_string;
                if( count($users) > 0 )
                    $remove_user = $users[0];
                else
                    $remove_user = $dn;

                $string .= "'".$remove_user."'";
                PH::print_stdout( $string );

                if( $context->arguments['actionType'] === "remove" )
                {
                    PH::print_stdout( "        - removed" );

                    if( !$rule->isSecurityRule() )
                    {
                        $string = "this is not a Security rule";
                        PH::ACTIONstatus( $context, "SKIPPED", $string );
                        return;
                    }

                    if( $context->isAPI )
                    {
                        $rule->API_userID_removeUser($remove_user);
                    }
                    else
                        $rule->userID_removeUser( $remove_user );

                    if( $rule->userID_count() < 1 )
                    {
                        $string = "no USER objects remaining so the Rule will be disabled...";
                        PH::ACTIONlog( $context, $string );

                        if( $context->isAPI )
                            $rule->API_setDisabled(TRUE);
                        else
                            $rule->setDisabled(TRUE);
                    }
                }
            }
        }
    },
    'GlobalFinishFunction' => function(RuleCallContext $context)
    {
        if( $context->end )
        {
            if( !empty($context->ldapconn) )
            {
                ldap_close($context->ldapconn);
            }
            $context->end = false;
        }
    },

    'args' => Array(
        'actionType' => Array( 'type' => 'string', 'default' => 'show',
            'help' => "'show' and 'remove' are supported."
        ),
        'ldapUser' => Array( 'type' => 'string', 'default' => '*nodefault*',
            'help' => "define LDAP user for authentication to server" ),
        'dn' => Array( 'type' => 'string', 'default' => 'OU=TEST;DC=domain;DC=local',
            'help' => "full OU to an LDAP part, separated with ';' - used to extract domain for auto-discovery" ),
        'ldapServer' => Array( 'type' => 'string', 'default' => 'auto',
            'help' => "LDAP server fqdn / IP. Set to 'auto' or leave blank to discover automatically via DNS SRV records." ),
        'useLdaps' => Array( 'type' => 'bool', 'default' => 'true',
            'help' => "Use LDAPS (Port 636) instead of LDAP (Port 389) when auto-discovering servers." ),
        'filtercriteria' => Array( 'type' => 'string', 'default' => 'mailNickname',
            'help' => "Domain\\username - specify the search filter criteria where your Security Rule defined user name can be found in LDAP" ),
        'existentUser' => Array( 'type' => 'bool', 'default' => 'false',
            'help' => "users no longer available in LDAP => false | users available in LDAP => true, e.g. if users are disabled and available in a specific LDAP group" ),
    ),
);

//                                                   //
//                HIP Based Actions     //
//                                                   //
/** the URL categories of a security / decryption rule - null (SKIPPED) when the rule has none or pan-os-php does not
 *  know all of them (a change would drop the unknown ones) */
function ruleUrlCategories( RuleCallContext $context ): ?UrlCategoryRuleContainer
{
    $rule = $context->object;
    if( !( $rule->isSecurityRule() || $rule->isDecryptionRule() ) || !isset( $rule->urlCategories ) || !( $rule->urlCategories instanceof UrlCategoryRuleContainer ) )
    {
        PH::ACTIONstatus( $context, "SKIPPED", "because only a security / decryption rule has URL categories" );
        return null;
    }
    $c = $rule->urlCategories;
    $known = array_map( function( $o ) { return $o->name(); }, $c->members() );
    $unknown = array_values( array_diff( $c->memberNames(), $known ) );
    if( $unknown !== array() )
    {
        PH::ACTIONstatus( $context, "SKIPPED", "because the rule has URL categories pan-os-php does not know (" . implode( ', ', $unknown ) . ") - a change would drop them" );
        return null;
    }
    if( $c->xmlroot === null )
        $c->xmlroot = DH::findFirstElementOrCreate( 'category', $rule->xmlroot );
    return $c;
}

RuleCallContext::$supportedActions[] = array(
    'name' => 'category-add',
    'MainFunction' => function (RuleCallContext $context) {
        $c = ruleUrlCategories( $context );
        if( $c === null )
            return;
        $name = trim( $context->arguments['category'] );
        $cat = $c->findCategory( $name );
        if( $cat === null )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "because URL category '" . $name . "' not found (custom URL category of the location or above, EDL, predefined)" );
            return;
        }
        if( $c->has( $cat ) )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "because '" . $name . "' is a URL category of the rule already" );
            return;
        }
        if( $context->isAPI )
            $c->API_add( $cat );
        else
            $c->add( $cat );
        PH::ACTIONlog( $context, "URL category '" . $name . "' added" );
    },
    'args' => array( 'category' => array( 'type' => 'string', 'default' => '*nodefault*' ) ),
    'help' => "adds a URL category (custom URL category, EDL of type URL, predefined category) to a security / decryption rule. Example: 'actions=category-add:social-networking'"
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'category-remove',
    'MainFunction' => function (RuleCallContext $context) {
        $c = ruleUrlCategories( $context );
        if( $c === null )
            return;
        $name = trim( $context->arguments['category'] );
        $cat = null;
        foreach( $c->members() as $m )
            if( $m->name() === $name )
                $cat = $m;
        if( $cat === null )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "because '" . $name . "' is not a URL category of the rule" );
            return;
        }
        if( count( $c->members() ) === 1 )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "because '" . $name . "' is the last URL category - the rule would match any category (use category-set-any)" );
            return;
        }
        if( $context->isAPI )
            $c->API_remove( $cat, TRUE, TRUE );
        else
            $c->remove( $cat, TRUE, TRUE );
        PH::ACTIONlog( $context, "URL category '" . $name . "' removed" );
    },
    'args' => array( 'category' => array( 'type' => 'string', 'default' => '*nodefault*' ) ),
    'help' => "removes a URL category of a security / decryption rule (not the last one - see category-set-any). Example: 'actions=category-remove:social-networking'"
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'category-set-any',
    'MainFunction' => function (RuleCallContext $context) {
        $c = ruleUrlCategories( $context );
        if( $c === null )
            return;
        if( $c->isAny() )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "because the URL category is any already" );
            return;
        }
        if( $context->isAPI )
            $c->API_setAny();
        else
            $c->setAny();
        PH::ACTIONlog( $context, "URL category any" );
    },
    'help' => "sets the URL category of a security / decryption rule to any"
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'hip-Set',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isSecurityRule() )
        {
            $string = "this is not a Security rule";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
            $rule->API_setHipProfil($context->arguments['HipProfile']);
        else
            $rule->setHipProfile($context->arguments['HipProfile']);
    },
    'args' => array('HipProfile' => array('type' => 'string', 'default' => '*nodefault*'))
);


//                                                   //
//                SCHEDULER Based Actions     //
//                                                   //
RuleCallContext::$supportedActions[] = array(
    'name' => 'schedule-Set',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isSecurityRule() && !$rule->isDoSRule() &&  !$rule->isPbfRule() && !$rule->isQoSRule() )
        {
            $string = "this rule type is not supported! ";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
            $rule->API_setSchedule($context->arguments['Schedule']);
        else
            $rule->setSchedule($context->arguments['Schedule']);
    },
    'args' => array('Schedule' => array('type' => 'string', 'default' => '*nodefault*'))
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'schedule-Remove',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isSecurityRule() && !$rule->isDoSRule() &&  !$rule->isPbfRule() && !$rule->isQoSRule() )
        {
            $string = "this rule type is not supported! ";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
            $rule->API_removeSchedule();
        else
            $rule->removeSchedule();
    },
);

// </editor-fold>


//                                                   //
//                GROUP-TAG Based Actions     //
//                                                   //
RuleCallContext::$supportedActions[] = array(
    'name' => 'group-tag-Set',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        #if( !$rule->isSecurityRule() && !$rule->isDoSRule() &&  !$rule->isPbfRule() && !$rule->isQoSRule() )
        #{
        #    $string = "this rule type is not supported! ";
        #    PH::ACTIONstatus( $context, "SKIPPED", $string );
        #    return;
        #}

        if( $context->isAPI )
            $rule->API_setGroupTag($context->arguments['Group-Tag']);
        else
            $rule->setGroupTag($context->arguments['Group-Tag']);
    },
    'args' => array('Group-Tag' => array('type' => 'string', 'default' => '*nodefault*'))
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'group-tag-Remove',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        #if( !$rule->isSecurityRule() && !$rule->isDoSRule() &&  !$rule->isPbfRule() && !$rule->isQoSRule() )
        #{
        #    $string = "this rule type is not supported! ";
        #    PH::ACTIONstatus( $context, "SKIPPED", $string );
        #    return;
        #}

        if( $context->isAPI )
            $rule->API_removeGroupTag();
        else
            $rule->removeGroupTag();
    },
);

// </editor-fold>

//                                                   //
//                QoSmarking Based Actions     //
//
//                                                   //

RuleCallContext::$supportedActions[] = array(
    'name' => 'qosMarking-Set',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isSecurityRule() )
        {
            $string = "this is not a Security rule";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
        {
            $rule->API_setQoSMarking($context->arguments['arg1'], $context->arguments['arg2']);
        }
        else
            $rule->setQoSMarking($context->arguments['arg1'], $context->arguments['arg2']);
    },
    'args' => array(
        'arg1' => array('type' => 'string', 'default' => '*nodefault*', 'help' => 'ip-dscp, ip-precedence or follow-c2s-flow'),
        'arg2' => array('type' => 'string', 'default' => '', 'help' => 'ip-dscp: af11 … ef, cs0 … cs7; ip-precedence: cs0 … cs7; follow-c2s-flow: none')
    )
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'qosMarking-Remove',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !$rule->isSecurityRule() )
        {
            $string = "this is not a Security rule";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
            $rule->API_removeQoSmarking();
        else
            $rule->removeQoSmarking();
    },
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'xml-extract',
    'GlobalInitFunction' => function( RuleCallContext $context)
    {
        $context->newdoc = new DOMDocument;
        $context->rule = $context->newdoc->createElement('rules');
        $context->newdoc->appendChild($context->rule);

        $context->store = null;
    },
    'MainFunction' => function( RuleCallContext $context)
    {
        $rule = $context->object;

        if( $context->store === null )
            $context->store = $rule->owner;


        $node = $context->newdoc->importNode($rule->xmlroot, true);
        $context->rule->appendChild($node);



    },
    'GlobalFinishFunction' => function(RuleCallContext $context)
    {
        PH::$JSON_TMP['xmlroot-actions'] = $context->newdoc->saveXML();

        $store = $context->store;

        if( isset($store->owner->owner) && is_object($store->owner->owner) )
            $tmp_platform = get_class( $store->owner->owner );
        elseif( isset($store->owner) && is_object($store->owner) )
            $tmp_platform = get_class( $store->owner );
        else
            $tmp_platform = get_class( $store );

        PH::print_stdout( PH::$JSON_TMP, true, "xmlroot-actions" );
        PH::$JSON_TMP = array();

    },
);

//                                                 //
//              Rule actions property Based Actions         //
//                                                 //
RuleCallContext::$supportedActions[] = array(
    'name' => 'action-Set',
    'section' => 'action',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        //validate supported action
        $tmp_action = $context->arguments['action'];

        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
        {
            $string = "Rule is not of type Security";
            PH::ACTIONstatus($context, "SKIPPED", $string);
            return;
        }

        if( $context->isAPI )
            $rule->API_setAction( $tmp_action );
        else
            $rule->setAction( $tmp_action );
    },
    'args' => array(
        'action' => array('type' => 'string', 'default' => '*nodefault*',
            'help' => "supported Security Rule actions: 'allow','deny','drop','reset-client','reset-server','reset-both'"        ),
    ),

);
/************************************ */

//                                                 //
//              Rule actions property pan-os behaviour change         //
//                                                 //
RuleCallContext::$supportedActions[] = array(
    'name' => 'app-postgres-fix',
    'section' => 'action',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( $rule->isDefaultSecurityRule() )
        {
            $string = "DefaultSecurityRule - action not supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( !isset( $rule->app ) )
            return null;

        $postgresBool = $rule->apps->hasApp( "postgres" );
        if( !$postgresBool )
            return null;

        if( !$rule->actionIsAllow() )
            return null;

        if( !$rule->services->isApplicationDefault() )
            return null;

        if( $rule->apps->count() > 1 )
        {
            $newRuleName = $rule->owner->findAvailableName($rule->name());
            $newRule = $rule->owner->cloneRule($rule, $newRuleName);

            $newRule->services->setAny();
            $newRule->apps->setAny();
            $string = "cloned rule with name '{$newRuleName}'";
            PH::ACTIONlog( $context, $string );

            if( $context->isAPI )
            {
                $newRule->API_sync();
                $newRule->owner->API_moveRuleAfter($newRule, $rule);
            }
            else
                $newRule->owner->moveRuleAfter($newRule, $rule);

            $rule = $newRule;
        }


        $objectFind = $rule->apps->parentCentralStore->find("ssl");
        $rule->apps->addApp( $objectFind );
        if( $context->isAPI )
            $rule->apps->API_sync();

        $rule->services->setAny();

        $tmp_service = $rule->services->parentCentralStore->findByProtocolDstSrcPort( "tcp", "5432" );
        if( $tmp_service === null )
        {
            if( $context->isAPI )
                $tmp_service = $rule->services->parentCentralStore->API_newService( "tcp_5432", "tcp", "5432" );
            else
                $tmp_service = $rule->services->parentCentralStore->newService( "tcp_5432", "tcp", "5432" );
        }

        $rule->services->add( $tmp_service );

        //-----

        $tmp_service = $rule->services->parentCentralStore->findByProtocolDstSrcPort( "tcp", "5434-5439" );
        if( $tmp_service === null )
        {
            if( $context->isAPI )
                $tmp_service = $rule->services->parentCentralStore->API_newService( "tcp_5434-5439", "tcp", "5434-5439" );
            else
                $tmp_service = $rule->services->parentCentralStore->newService( "tcp_5434-5439", "tcp", "5434-5439" );
        }

        $rule->services->add( $tmp_service );

        if( $context->isAPI )
            $rule->services->API_sync();
    }

);
/************************************ */

//                                                 //
//              Rule hit-count property Based Actions         //
//                                                 //
RuleCallContext::$supportedActions[] = array(
    'name' => 'rule-hit-count-show',
    'section' => 'action',
    'GlobalInitFunction' => function( RuleCallContext $context)
    {
        //Todo: swaschkut 20221009
        //GlobalInitFunction read first via API rule-hit-count for ONE location -> VSYS / DG
    },
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( !$context->isAPI )
        {
            $string = "only API mode is supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $con = findConnectorOrDie($rule);
        if( $con->info_PANOS_version_int < 90 )
        {
            PH::print_stdout( "  PAN-OS version must be 9.0 or higher" );
            return null;
        }

        if( !$rule->isDisabled() )
            $rule_hitcount_array = $rule->API_showRuleHitCount( false );
        else
            PH::print_stdout( "    * rule is disabled" );
    }
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'rule-hit-count-clear',
    'section' => 'action',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( !$context->isAPI )
        {
            $string = "only API mode is supported";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( !$rule->isDisabled() )
        {
            PH::$useExceptions = TRUE;

            try
            {
                $rule->API_clearRuleHitCount( false );
            }
            catch(Exception $e)
            {
                PH::disableExceptionSupport();
                PH::print_stdout( " ***** an error occured : " . $e->getMessage() );
                PH::print_stdout();
                return;
            }
        }
    }
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'appid-toolbox-cleanup',
    'MainFunction' => function (RuleCallContext $context) {
        $object = $context->object;

        ########################################################################
        //delete cloned rules
        if( strpos( $object->name(), "-app" ) && $object->isDisabled() )
        {
            $string = "delete disabled Rule: '{$object->name()}'";
            PH::ACTIONlog( $context, $string );
            if( $context->isAPI )
                $object->owner->API_remove($object);
            else
                $object->owner->remove($object);

            return;
        }

        ########################################################################
        //remove tag from rule
        foreach( $object->tags->tags() as $tag )
        {
            $matching = preg_match("/appid#/", $tag->name());
            if( $matching === FALSE )
                derr("regular expression error on '{$context->value}'");
            if( $matching === 1 )
            {
                $string = "remove TAG: '{$tag->name()}' from Rule";
                PH::ACTIONlog( $context, $string );
                if( $context->isAPI )
                    $object->tags->API_removeTag($tag);
                else
                    $object->tags->removeTag($tag);
            }
        }

        ########################################################################
        //remove description
        $description = $object->description();
        $newDescription = preg_replace('/ appRID#[0-9]+/', "", $description);

        if( $description != $newDescription )
        {
            $string = "new description will be '{$newDescription}'";
            PH::ACTIONlog($context, $string);

            if ($context->isAPI)
                $object->API_setDescription($newDescription);
            else
                $object->setDescription($newDescription);
        }
    }
);

RuleCallContext::$supportedActions[] = Array(
    'name' => 'stats-appid-FastAPI',
    'section' => 'application',
    'MainFunction' => function(RuleCallContext $context)
    {
        $rule = $context->object;
        // the traffic logs of a rule: only a security rule ( not a default security / NAT / decryption rule ) - before:
        // "Call to undefined method DefaultSecurityRule::API_getAddressStats()"
        if( !( $rule instanceof SecurityRule ) || $rule->isDefaultSecurityRule() )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "only a security rule has traffic statistics" );
            return;
        }
        $customLogHistory = $context->arguments['logHistory'];
        if( $customLogHistory == "last-15-minutes" )
        {
            #print "last15\n";
            $logHistory = 15 * 60;
        }
        elseif( is_int(intval($customLogHistory)) )
        {
            #print "INT\n";
            $logHistory = $customLogHistory * 24 * 3600;
        }
        else
        {
            #print "ELSE\n";
            $logHistory = strtotime($customLogHistory);
        }
        #print time()."\n";
        #print date('Y/m/d H:i:00', time());
        #print $logHistory."\n";
        #print time() - ($logHistory)."\n";
        #print date('Y/m/d H:i:00', time()- ($logHistory));


        if( $context->isAPI )
        {
            $report = $rule->API_getAppContainerStats2( time() - ($logHistory), time() + 0, false );
            if( count( $report ) > 0 )
            {
                PH::print_stdout( "     - found APPID traffic: ".count($report));
                foreach($report as $entry)
                {
                    $string = "      - ".$entry['app'];
                    if( isset($entry['repeatcnt']) )
                        $string .= " - count: ".$entry['repeatcnt'];
                    elseif( isset($entry['session']) )
                        $string .= " - session: ".$entry['sessions'];

                    PH::print_stdout( $string );
                }

            }
        }
        else
            mwarning( 'only supported in API mode', null, FALSE);
    },
    'args' => Array( 'logHistory' => Array( 'type' => 'string', 'default' => 'last-15-minutes' ) ),
    'help' => 'returns TRUE if rule name matches the specified timestamp MM/DD/YYYY [american] / DD-MM-YYYY [european] / 21 September 2021 / -90 days',
);

RuleCallContext::$supportedActions[] = Array(
    'name' => 'stats-service-FastAPI',
    'section' => 'service',
    'MainFunction' => function(RuleCallContext $context)
    {
        $rule = $context->object;
        // the traffic logs of a rule: only a security rule ( not a default security / NAT / decryption rule ) - before:
        // "Call to undefined method DefaultSecurityRule::API_getAddressStats()"
        if( !( $rule instanceof SecurityRule ) || $rule->isDefaultSecurityRule() )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "only a security rule has traffic statistics" );
            return;
        }
        $customLogHistory = $context->arguments['logHistory'];
        if( $customLogHistory == "last-15-minutes" )
            $logHistory = 15 * 60;
        elseif( is_int(intval($customLogHistory)) )
            $logHistory = $customLogHistory * 24 * 3600;
        else
            $logHistory = strtotime($customLogHistory);


        if( $context->isAPI )
        {
            $report = $rule->API_getServiceStats( time() - ($logHistory), time() + 0, false );
            if( count( $report ) > 0 )
            {
                PH::print_stdout( "     - found SRV traffic: ".count($report));
                foreach($report as $entry)
                {
                    $string = "      - ".$entry['dport']." - ".$entry['app'];
                    if( isset($entry['repeatcnt']) )
                        $string .= " - count: ".$entry['repeatcnt'];
                    elseif( isset($entry['session']) )
                        $string .= " - session: ".$entry['sessions'];
                    if( isset($entry['proto']) )
                        $string .= " - protocol: ".$entry['proto'];

                    PH::print_stdout( $string );
                }

            }
        }
        else
            mwarning( 'only supported in API mode', null, FALSE);
    },
    'args' => Array( 'logHistory' => Array( 'type' => 'string', 'default' => 'last-15-minutes' ) ),
    'help' => 'returns TRUE if rule name matches the specified timestamp MM/DD/YYYY [american] / DD-MM-YYYY [european] / 21 September 2021 / -90 days',
);
RuleCallContext::$supportedActions[] = Array(
    'name' => 'stats-address-source-FastAPI',
    'section' => 'address',
    'MainFunction' => function(RuleCallContext $context)
    {
        $rule = $context->object;
        // the traffic logs of a rule: only a security rule ( not a default security / NAT / decryption rule ) - before:
        // "Call to undefined method DefaultSecurityRule::API_getAddressStats()"
        if( !( $rule instanceof SecurityRule ) || $rule->isDefaultSecurityRule() )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "only a security rule has traffic statistics" );
            return;
        }
        $customLogHistory = $context->arguments['logHistory'];
        if( $customLogHistory == "last-15-minutes" )
            $logHistory = 15 * 60;
        elseif( is_int(intval($customLogHistory)) )
            $logHistory = $customLogHistory * 24 * 3600;
        else
            $logHistory = strtotime($customLogHistory);

        if( $context->isAPI )
        {
            $report_src = $rule->API_getAddressStats( time() - ($logHistory ), time() + 0, 'src', false );
            if( count( $report_src ) > 0 )
            {
                PH::print_stdout( "     - found SRC traffic: ".count($report_src));
                foreach($report_src as $entry)
                {
                    $string = "      - ".$entry['src'];
                    if( isset($entry['repeatcnt']) )
                        $string .= " - count: ".$entry['repeatcnt'];
                    elseif( isset($entry['session']) )
                        $string .= " - session: ".$entry['sessions'];

                    PH::print_stdout( $string );
                }
            }
        }
        else
            mwarning( 'only supported in API mode', null, FALSE);
    },
    'args' => Array( 'logHistory' => Array( 'type' => 'string', 'default' => 'last-15-minutes' ) ),
    'help' => 'returns TRUE if rule name matches the specified timestamp MM/DD/YYYY [american] / DD-MM-YYYY [european] / 21 September 2021 / -90 days',
);
RuleCallContext::$supportedActions[] = Array(
    'name' => 'stats-address-destination-FastAPI',
    'section' => 'address',
    'MainFunction' => function(RuleCallContext $context)
    {
        $rule = $context->object;
        // the traffic logs of a rule: only a security rule ( not a default security / NAT / decryption rule ) - before:
        // "Call to undefined method DefaultSecurityRule::API_getAddressStats()"
        if( !( $rule instanceof SecurityRule ) || $rule->isDefaultSecurityRule() )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "only a security rule has traffic statistics" );
            return;
        }
        $customLogHistory = $context->arguments['logHistory'];
        if( $customLogHistory == "last-15-minutes" )
            $logHistory = 15 * 60;
        elseif( is_int(intval($customLogHistory)) )
            $logHistory = $customLogHistory * 24 * 3600;
        else
            $logHistory = strtotime($customLogHistory);

        if( $context->isAPI )
        {
            $report_dst = $rule->API_getAddressStats( time() - ($logHistory), time() + 0 , 'dst', false );
            if( count( $report_dst ) > 0 )
            {
                PH::print_stdout( "     - found DST traffic: ".count($report_dst));
                foreach($report_dst as $entry)
                {
                    $string = "      - ".$entry['dst'];
                    if( isset($entry['repeatcnt']) )
                        $string .= " - count: ".$entry['repeatcnt'];
                    elseif( isset($entry['session']) )
                        $string .= " - session: ".$entry['sessions'];

                    PH::print_stdout( $string );
                }
            }
        }
        else
            mwarning( 'only supported in API mode', null, FALSE);
    },
    'args' => Array( 'logHistory' => Array( 'type' => 'string', 'default' => 'last-15-minutes' ) ),
    'help' => 'returns TRUE if rule name matches the specified timestamp MM/DD/YYYY [american] / DD-MM-YYYY [european] / 21 September 2021 / -90 days',
);
RuleCallContext::$supportedActions[] = Array(
    'name' => 'stats-address-FastAPI',
    'section' => 'address',
    'MainFunction' => function(RuleCallContext $context)
    {
        $rule = $context->object;
        // the traffic logs of a rule: only a security rule ( not a default security / NAT / decryption rule ) - before:
        // "Call to undefined method DefaultSecurityRule::API_getAddressStats()"
        if( !( $rule instanceof SecurityRule ) || $rule->isDefaultSecurityRule() )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "only a security rule has traffic statistics" );
            return;
        }
        $customLogHistory = $context->arguments['logHistory'];
        if( $customLogHistory == "last-15-minutes" )
            $logHistory = 15 * 60;
        elseif( is_int(intval($customLogHistory)) )
            $logHistory = $customLogHistory * 24 * 3600;
        else
            $logHistory = strtotime($customLogHistory);

        if( $context->isAPI )
        {
            $report_src = $rule->API_getAddressStats( time() - ($logHistory), time() + 0 , 'src', false );
            $report_dst = $rule->API_getAddressStats( time() - ($logHistory), time() + 0 , 'dst', false );

            if( count( $report_src ) > 0 )
            {
                PH::print_stdout( "     - found SRC traffic: ".count($report_src));
                foreach($report_src as $entry)
                {
                    $string = "      - ".$entry['src'];
                    if( isset($entry['repeatcnt']) )
                        $string .= " - count: ".$entry['repeatcnt'];
                    elseif( isset($entry['session']) )
                        $string .= " - session: ".$entry['sessions'];

                    PH::print_stdout( $string );
                }
            }

            PH::print_stdout();

            if( count( $report_dst ) > 0 )
            {
                PH::print_stdout( "     - found DST traffic: ".count($report_dst));
                foreach($report_dst as $entry)
                {
                    $string = "      - ".$entry['dst'];
                    if( isset($entry['repeatcnt']) )
                        $string .= " - count: ".$entry['repeatcnt'];
                    elseif( isset($entry['session']) )
                        $string .= " - session: ".$entry['sessions'];

                    PH::print_stdout( $string );
                }
            }

            $report = $rule->API_getAddressStats( time() - ($logHistory), time() + 0 , 'both', false );

            PH::print_stdout();

            if( count( $report ) > 0 )
            {
                PH::print_stdout( "     - found SRC -> DST traffic: ".count($report));
                foreach($report as $flow)
                {
                    // ( before: $entry - the last line of the destination list above, printed once per flow )
                    $string = "      - ".$flow['src']." -> ".$flow['dst'];
                    if( isset($flow['repeatcnt']) )
                        $string .= " - count: ".$flow['repeatcnt'];
                    elseif( isset($flow['sessions']) )
                        $string .= " - session: ".$flow['sessions'];

                    PH::print_stdout( $string );
                }
            }
        }
        else
            mwarning( 'only supported in API mode', null, FALSE);
    },
    'args' => Array( 'logHistory' => Array( 'type' => 'string', 'default' => 'last-15-minutes' ) ),
    'help' => 'returns TRUE if rule name matches the specified timestamp MM/DD/YYYY [american] / DD-MM-YYYY [european] / 21 September 2021 / -90 days',
);

RuleCallContext::$supportedActions[] = Array(
    'name' => 'stats-traffic-FastAPI',
    'section' => 'address',
    'MainFunction' => function(RuleCallContext $context)
    {
        $rule = $context->object;
        // the traffic logs of a rule: only a security rule ( not a default security / NAT / decryption rule ) - before:
        // "Call to undefined method DefaultSecurityRule::API_getAddressStats()"
        if( !( $rule instanceof SecurityRule ) || $rule->isDefaultSecurityRule() )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "only a security rule has traffic statistics" );
            return;
        }
        $customLogHistory = $context->arguments['logHistory'];
        if( $customLogHistory == "last-15-minutes" )
            $logHistory = 15 * 60;
        elseif( is_int($customLogHistory) )
            $logHistory = $customLogHistory * 24 * 3600;
        else
            $logHistory = strtotime($customLogHistory);

        if( $context->isAPI )
        {
            $report = $rule->API_getAddressStats( time() - ($logHistory), time() + 0 , 'srcdstsrv', false );

            if( count( $report ) > 0 )
            {
                PH::print_stdout( "     - found SRC -> DST -> SRV traffic: ".count($report));
                foreach($report as $entry)
                {
                    $string = "      - ".$entry['src']." -> ".$entry['dst'];
                    $string .= " - port: ".$entry['dport'];//." - app: ".$entry['app'];
                    if( isset($entry['proto']) )
                        $string .= " - protocol: ".$entry['proto'];
                    if( isset($entry['repeatcnt']) )
                        $string .= " - count: ".$entry['repeatcnt'];
                    elseif( isset($entry['session']) )
                        $string .= " - session: ".$entry['sessions'];

                    PH::print_stdout( $string );
                }
            }
        }
        else
            mwarning( 'only supported in API mode', null, FALSE);
    },
    'args' => Array( 'logHistory' => Array( 'type' => 'string', 'default' => 'last-15-minutes' ) ),
    'help' => 'returns TRUE if rule name matches the specified timestamp MM/DD/YYYY [american] / DD-MM-YYYY [european] / 21 September 2021 / -90 days',
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'create-new-Rule-from-file-FastAPI',
    'GlobalInitFunction' => function(RuleCallContext $context)
    {
        $context->uuid = array();
        $context->first = true;
    },
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;

        if( $context->isAPI )
        {
            if ($context->first)
            {
                if (!isset($context->cachedList)) {
                    $text = file_get_contents($context->arguments['fileName']);

                    if ($text === FALSE)
                        derr("cannot open file '{$context->arguments['fileName']}", null, FALSE);

                    // ( a file without a line: an empty list - before: foreach() over null )
                    $list = array();
                    $lines = explode("\n", $text);
                    foreach ($lines as $line) {
                        $line = trim($line);
                        if (strlen($line) == 0)
                            continue;
                        $list[$line] = TRUE;
                    }

                    $context->cachedList = &$list;
                } else
                    $list = &$context->cachedList;
                foreach ($list as $rulename => $truefalse) {
                    $tmpRule = $rule->owner->find($rulename);
                    if ($tmpRule == null) {
                        $tmpRule = $rule->owner->newSecurityRule($rulename);

                        $string = "QUEUED for bundled API call";
                        PH::ACTIONlog($context, $string);

                        $newdoc = new DOMDocument;
                        $node = $newdoc->importNode($tmpRule->xmlroot, true);
                        $newdoc->appendChild($node);

                        $string = "";
                        foreach ($newdoc->documentElement->childNodes as $childnode) {
                            $lineReturn = false;
                            $indentingXmlIncrement = 2;
                            $indentingXml = 0;
                            $xml = &DH::dom_to_xml($childnode, $indentingXml, $lineReturn, -1, $indentingXmlIncrement);
                            #print $xml;
                            $string .= $xml;
                        }


                        $context->addRuleToMergedApiChange2($tmpRule, $string);
                    }
                }
            }
        }
        else
            mwarning( 'only supported in API mode', null, FALSE);
    },
    'GlobalFinishFunction' => function (RuleCallContext $context) {
        $context->doBundled_API_Call();
    },
    'args' => array('fileName' => array('type' => 'string', 'default' => '*nodefault*')),
);
RuleCallContext::$supportedActions[] = array(
    'name' => 'display-nat-security',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( !$rule->isNatRule() )
        {
            $string = "this is not a NAT rule";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $a = NatSecurityMatch::analyse( $rule );
        foreach( NatSecurityMatch::toText( $a, $context->padding ) as $line )
            PH::print_stdout( $line );
        PH::$JSON_TMP['sub']['object'][PH::jsonObjectKey( $rule )]['nat-security'] = $a;
    },
    'help' => "NAT rule: the allow security rules its traffic really reaches, in their order (a deny rule that blocks it before is named) - pre-NAT addresses and service, post-NAT zones " .
        "(destination NAT: the zone of the translated address by the route lookup in the virtual / logical router of the ingress " .
        "interface). Per rule zones / source / destination / service full or partial, until the first rule that covers the traffic " .
        "fully. Destination NAT: also the allow rules to adapt (written the way of other vendors - see nat-security-fix). Panorama: per firewall of the device group (template stack merged, variables of the " .
        "firewall); bi-directional static NAT also the reverse direction. Limits: dynamic routes are not in the configuration " .
        "(default route: uncertain), IPv4 NAT rules only."
);

RuleCallContext::$supportedActions[] = array(
    'name' => 'nat-security-fix',
    'MainFunction' => function (RuleCallContext $context) {
        $rule = $context->object;
        if( !$rule->isNatRule() || !$rule->destinationNatIsEnabled() )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "this is not a destination NAT rule" );
            return;
        }
        if( $context->isAPI )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "not supported in API mode" );
            return;
        }

        $mode = $context->arguments['mode'];
        if( $mode === 'report' )
        {
            $a = NatSecurityMatch::analyse( $rule );
            foreach( NatSecurityMatch::toText( $a, $context->padding ) as $line )
                PH::print_stdout( $line );
            PH::$JSON_TMP['sub']['object'][PH::jsonObjectKey( $rule )]['nat-security'] = $a;
            return;
        }

        $lines = NatSecurityMatch::applyFix( $rule, $mode, $context->arguments['approvePartial'], $context->arguments['suffix'] );
        foreach( $lines as $line )
            PH::print_stdout( $context->padding . $line );
        PH::$JSON_TMP['sub']['object'][PH::jsonObjectKey( $rule )]['nat-security-fix'] = $lines;
        if( count( preg_grep( '/^SKIPPED /', $lines ) ) > 0 && count( preg_grep( '/^(CHANGED|CLONED) /', $lines ) ) == 0 )
            PH::ACTIONstatus( $context, "SKIPPED", implode( '; ', $lines ) );
    },
    'args' => array(
        'mode' => array('type' => 'string', 'default' => 'report', 'choices' => array('report', 'fix', 'clone'),
            'help' => "report: only show; fix: adapt the security rule in place where it carries only this NAT traffic, else a clone before it; clone: always a clone before it (the rule stays)"),
        'approvePartial' => array('type' => 'bool', 'default' => 'false',
            'help' => "also adapt rules that cover only a part (the corrected rule would allow more than the rule names) - only after a review"),
        'suffix' => array('type' => 'string', 'default' => '-nat', 'help' => 'name of a clone: the name of the rule + suffix'),
    ),
    'help' => "destination NAT rule: allow security rules written the way of other vendors - the translated (post-NAT) address instead " .
        "of the original one, the pre-NAT zone instead of the post-NAT zone, the translated port instead of the original one - " .
        "adapted to PAN-OS (pre-NAT addresses / service, post-NAT zones). A full match is adapted (in place or as a clone) so that it allows exactly " .
        "the NAT traffic the rule names; a partial one only with approvePartial. Panorama: other post-NAT zones on other firewalls = partial."
);
