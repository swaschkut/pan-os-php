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

//Todo:
// - create template-stack ( add to FW device (serial#))
// - create template (incl adding to template-stack)
// - add devicegroup to FW device serial#
// - container-create / devicecloud-create
// - devicegroupe-setparent / container-setparent / deviceloud-setparent
// - template-movesharedtovsys
// - templatestack-movetofirsttemplate
// - delete manageddevice with decommission reference on DG, template-stack

/**
 * the Panorama of an action that assigns firewalls (device group, template stack): subSystem is the store of the
 * managed devices when it runs on devicetype=manageddevice (the window of a firewall in the config viewer)
 */
/**
 * the variables of a folder / snippet / device of SCM (<variable><entry name="$x"><type><ip-netmask>…), printed and as
 * name => array( type, value, description ) for shadow-json
 */
function deviceDisplayVariables( DeviceCallContext $context, $object )
{
    $holder = DeviceVariables::holder( $object );
    $list = DeviceVariables::listOf( $holder );
    if( count( $list ) )
    {
        PH::print_stdout( $context->padding."- variables:" );
        foreach( $list as $name => $v )
            PH::print_stdout( $context->padding."  ".$name." [".$v['type']."] = ".$v['value'] );
    }
    return $list;
}

/**
 * variables of a device for shadow-json: 'variables' (own) and 'effective' (the value of each variable for it and
 * where it comes from - Panorama: firewall, template stack, templates; SCM: device / folder, snippets, parents)
 */
function deviceDisplayVariablesJson( DeviceCallContext $context, $object ): void
{
    $j = &PH::$JSON_TMP['sub']['object'][$object->name()];
    $j['variables'] = deviceDisplayVariables( $context, $object );
    $eff = DeviceVariables::effective( $object );
    $j['effective'] = $eff;
    if( count( $j['variables'] ) === 0 && count( $eff ) > 0 )
        PH::print_stdout( $context->padding."- variables:" );
    foreach( $eff as $name => $v )
        if( !$v['own'] )
            PH::print_stdout( $context->padding."  ".$name." [".$v['type']."] = ".$v['value']."   (from ".$v['from'].")" );
    // a template stack: the overrides of its firewalls
    if( $object instanceof TemplateStack )
    {
        $j['devicevariables'] = array();
        foreach( array_keys( $object->FirewallsSerials ) as $serial )
        {
            $list = DeviceVariables::listOf( DeviceVariables::holder( $object, (string)$serial ) );
            if( count( $list ) )
                $j['devicevariables'][(string)$serial] = $list;
        }
    }
    unset( $j );
}

function deviceActionPanorama( DeviceCallContext $context )
{
    $pan = $context->subSystem;
    if( !method_exists( $pan, 'isPanorama' ) && isset( $pan->owner ) && is_object( $pan->owner ) )
        $pan = $pan->owner;
    return $pan;
}

DeviceCallContext::$supportedActions['display'] = array(
    'name' => 'display',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->objectList = array();
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;
        PH::print_stdout( "     * " . get_class($object) . " '{$object->name()}'" );
        PH::$JSON_TMP['sub']['object'][$object->name()]['name'] = $object->name();
        PH::$JSON_TMP['sub']['object'][$object->name()]['type'] = get_class($object);

        if( get_class($object) == "TemplateStack" )
        {
            /** @var TemplateStack $object */

            $padding = "       ";
            //Todo: PH::print_stdout( where this template is used // full templateStack hierarchy

            $vsyses = $object->deviceConfiguration->getVirtualSystems();
            foreach( $vsyses as $vsys )
                PH::print_stdout( $padding."  - ".get_class($vsys).": name: ".$vsys->name());

            PH::print_stdout( $padding."----------");

            //priority in the stack: 1 = first template of the configuration = highest priority
            $used_templates = array_values($object->templates);
            foreach( $used_templates as $prio => $template )
            {
                PH::print_stdout( $context->padding." - " . ($prio + 1) . ": " . get_class($template) . " '{$template->name()}'" );
                PH::$JSON_TMP['sub']['object'][$object->name()]['template'][] = $template->name();
            }
            //Todo: PH::print_stdout( where this TemplateStack is used SERIAL

            foreach( $object->FirewallsSerials as $serial => $managedFirewall )
            {
                // the firewalls of the stack (shadow-json: 'devices', with their device group in 'devicegroups')
                PH::$JSON_TMP['sub']['object'][$object->name()]['devices'][] = (string)$serial;
                if( $managedFirewall !== null )
                {
                    $deviceGroups = $managedFirewall->getDeviceGroup();
                    foreach( $deviceGroups as $deviceGroup )
                    {
                        PH::print_stdout( $context->padding." - serial: ".$serial." - DG: ".$deviceGroup);
                        PH::$JSON_TMP['sub']['object'][$object->name()]['devicegroups'][(string)$serial] = $deviceGroup;
                    }
                }

            }
        }
        elseif( get_class($object) == "VirtualSystem" )
        {
            /** @var VirtualSystem $object */
            PH::print_stdout( $context->padding." - Name: '{$object->alternativeName()}'" );
            PH::$JSON_TMP['sub']['object'][$object->name()]['alternativename'] = $object->alternativeName();
        }
        elseif( get_class($object) == "DeviceGroup" )
        {
            $parentDGS = $object->parentDeviceGroups();
            $parentDGS['shared'] = $object->owner;


            $tmp_padding = "";
            foreach( array_reverse( $parentDGS ) as $key => $DG)
            {
                PH::print_stdout( $context->padding.$tmp_padding."- ".$key );
                $tmp_padding .= "  ";
                PH::$JSON_TMP['sub']['object'][$object->name()]['hierarchy'][] = $key;
            }
            // the device groups below (direct children) and the number of firewalls (also of the ones below) - for
            // shadow-json / the config viewer, which shows the hierarchy in the window of a device group
            $children = array();
            foreach( $object->childDeviceGroups() as $child )
                $children[] = $child->name();
            if( count( $children ) )
                PH::print_stdout( $context->padding."- child device groups: ".implode( ', ', $children ) );
            PH::$JSON_TMP['sub']['object'][$object->name()]['children'] = $children;
            PH::$JSON_TMP['sub']['object'][$object->name()]['firewalls'] = count( $object->getDevicesInGroup() );
            PH::$JSON_TMP['sub']['object'][$object->name()]['firewalls-below'] = count( $object->getDevicesInGroup( TRUE ) );
            foreach( $object->getDevicesInGroup() as $key => $device )
            {
                #PH::print_stdout( $context->padding."- ".$key );
                $managedFirewall = $object->owner->managedFirewallsStore->find($key);
                if( $managedFirewall !== null )
                {
                    PH::print_stdout( $context->padding." - serial: ".$key." - Template-Stack: ".$managedFirewall->template_stack);
                    $template_stack_obj = $object->owner->findTemplateStack($managedFirewall->template_stack);
                    if( $template_stack_obj !== null )
                    {
                        $templates_array = $template_stack_obj->templates;
                        $template_name_array = array();
                        foreach( $templates_array as $template )
                        {
                            $template_name_array[] = $template->name();
                        }
                        PH::print_stdout( $context->padding."  - Templates: ".implode( ", ", $template_name_array ) );
                        // shadow-json: the template stack of each firewall and the templates of the stack (priority order)
                        PH::$JSON_TMP['sub']['object'][$object->name()]['templatestacks'][(string)$key] = $template_stack_obj->name();
                        PH::$JSON_TMP['sub']['object'][$object->name()]['stacktemplates'][$template_stack_obj->name()] = $template_name_array;
                    }
                }


                if( isset($device['vsyslist']) && !empty($device['vsyslist']) )
                {
                    foreach( $device['vsyslist'] as $vsys )
                    {
                        PH::print_stdout($context->padding."  - virtualsystem: '".$vsys."'");
                        $context->objectList['serial'][$key] = array( 'serial' => $key, 'dg' => $managedFirewall->devicegroup, 'template-stack' => $managedFirewall->template_stack, 'vsys' => $vsys );
                    }
                }
                else
                {
                    PH::print_stdout($context->padding."   - virtualsystem: 'vsys1'");
                    $context->objectList['serial'][$key] = array( 'serial' => $key, 'dg' => $managedFirewall->devicegroup, 'template-stack' => $managedFirewall->template_stack, 'vsys' => 'vsys1' );
                }


                PH::$JSON_TMP['sub']['object'][$object->name()]['devices'][] = $key;
            }


        }
        elseif( get_class($object) == "ManagedDevice" )
        {
            $managedDevice = $context->object;
            $device = $managedDevice->owner->owner;

            $padding = "       ";
            /** @var ManagedDevice $managedDevice */

            if( $device->isPanorama() )
            {
                $deviceGroups = $managedDevice->getDeviceGroup();
                if( !empty( $deviceGroups))
                {
                    foreach($deviceGroups as $deviceGroup)
                    {
                        PH::print_stdout( $padding."DG: ".$deviceGroup );
                        PH::$JSON_TMP['sub']['object'][$object->name()]['dg'] = $deviceGroup;
                    }

                }


                if( $managedDevice->getTemplate() != null )
                {
                    PH::print_stdout( $padding."Template: ".$managedDevice->getTemplate() );
                    PH::$JSON_TMP['sub']['object'][$object->name()]['template'] = $managedDevice->getTemplate();
                }


                if( $managedDevice->getTemplateStack() != null )
                {
                    PH::print_stdout( $padding."TemplateStack: ".$managedDevice->getTemplateStack() );
                    PH::$JSON_TMP['sub']['object'][$object->name()]['templatestack'][$managedDevice->getTemplateStack()]['name'] = $managedDevice->getTemplateStack();

                    $templatestack = $device->findTemplateStack( $managedDevice->getTemplateStack() );
                    foreach( array_values($templatestack->templates) as $prio => $template )
                    {
                        $template_obj = is_object($template) ? $template : $device->findTemplate( $template );
                        if( $template_obj !== null )
                        {
                            PH::print_stdout( " - ".($prio + 1).": ".$template_obj->name() );
                            PH::$JSON_TMP['sub']['object'][$object->name()]['templatestack'][$managedDevice->getTemplateStack()]['templates'][] = $template_obj->name();
                        }

                    }
                }

                if( $managedDevice->isConnected )
                {
                    PH::print_stdout( $padding."connected" );
                    PH::print_stdout( $padding."IP-Address: ".$managedDevice->mgmtIP );
                    PH::print_stdout( $padding."Hostname: ".$managedDevice->hostname );
                    PH::print_stdout( $padding."PAN-OS: ".$managedDevice->version );
                    PH::print_stdout( $padding."Model: ".$managedDevice->model );

                    PH::$JSON_TMP['sub']['object'][$object->name()]['connected'] = "true";
                    PH::$JSON_TMP['sub']['object'][$object->name()]['hostname'] = $managedDevice->hostname;
                    PH::$JSON_TMP['sub']['object'][$object->name()]['ip-address'] = $managedDevice->mgmtIP;
                    PH::$JSON_TMP['sub']['object'][$object->name()]['sw-version'] = $managedDevice->version;
                    PH::$JSON_TMP['sub']['object'][$object->name()]['model'] = $managedDevice->model;
                }
                else
                {
                    // not connected / a file: what the configuration holds (attributes of the entry)
                    foreach( array( 'hostname' => array( 'Hostname', $managedDevice->hostname ), 'sw-version' => array( 'PAN-OS', $managedDevice->version ),
                                 'model' => array( 'Model', $managedDevice->model ) ) as $key => $fact )
                        if( $fact[1] !== null && $fact[1] !== '' )
                        {
                            PH::print_stdout( $padding . $fact[0] . ": " . $fact[1] );
                            PH::$JSON_TMP['sub']['object'][$object->name()][$key] = $fact[1];
                        }
                }
            }
            elseif( $device->isFawkes() || $device->isBuckbeak() )
            {
                if( $managedDevice->getDeviceContainer() != null )
                {
                    PH::print_stdout( $padding."DeviceContainer: ".$managedDevice->getDeviceContainer() );
                    PH::$JSON_TMP['sub']['object'][$object->name()]['on-prem'] = $managedDevice->getDeviceContainer();
                }

                if( $managedDevice->getDeviceVsysContainer() != null )
                {
                    PH::print_stdout( $padding."VsysContainer: ".$managedDevice->getDeviceVsysContainer() );
                    PH::$JSON_TMP['sub']['object'][$object->name()]['vsyscontainer'] = $managedDevice->getDeviceVsysContainer();
                }
            }
        }
        elseif( get_class($object) == "Template" )
        {
            /** @var Template $object */

            $padding = "       ";
            //Todo: PH::print_stdout( where this template is used // full templateStack hierarchy

            $vsyses = $object->deviceConfiguration->getVirtualSystems();
            foreach( $vsyses as $vsys )
                PH::print_stdout( $padding."  - ".get_class($vsys).": name: ".$vsys->name());

            PH::print_stdout( $padding."----------");
            $references = $object->getReferences();
            foreach( $references as $ref )
                PH::print_stdout( $padding."  - ".get_class($ref).": name: ".$ref->name());
        }
        elseif( get_class($object) == "Container" )
        {
            /** @var Container $object */
            $parentDGS = $object->parentContainers();
            $parentDGS['All'] = $object->owner;


            $tmp_padding = "";
            foreach( array_reverse( $parentDGS ) as $key => $DG)
            {
                PH::print_stdout( $context->padding.$tmp_padding."- ".$key );
                $tmp_padding .= "  ";
                PH::$JSON_TMP['sub']['object'][$object->name()]['hierarchy'][] = $key;
            }

            if( !empty( $object->attachedSnippets ) )
            {
                PH::print_stdout( $context->padding."AttachedSnippets: ".implode(", ", $object->getAttachedSnippetNames()) );
            }
        }
        elseif( get_class($object) == "DeviceCloud" )
        {
            /** @var DeviceCloud $object */
            $parentDGS = $object->parentContainer->parentContainers();
            $parentDGS['All'] = $object->owner;
            $parentDGS = array($object->name() => $object->name()) + $parentDGS;


            $tmp_padding = "";
            foreach( array_reverse( $parentDGS ) as $key => $DG)
            {
                PH::print_stdout( $context->padding.$tmp_padding."- ".$key );
                $tmp_padding .= "  ";
                PH::$JSON_TMP['sub']['object'][$object->name()]['hierarchy'][] = $key;
            }
        }
        elseif( get_class($object) == "DeviceOnPrem" )
        {
            /** @var DeviceOnPrem $object */
            $parentDGS = $object->parentContainer->parentContainers();
            $parentDGS['All'] = $object->owner;
            $parentDGS = array($object->name() => $object->name()) + $parentDGS;


            $tmp_padding = "";
            foreach( array_reverse( $parentDGS ) as $key => $DG)
            {
                PH::print_stdout( $context->padding.$tmp_padding."- ".$key );
                $tmp_padding .= "  ";
                PH::$JSON_TMP['sub']['object'][$object->name()]['hierarchy'][] = $key;
            }

            $padding = "       ";
            foreach( $object->devices as $serial => $device )
            {
                PH::print_stdout( $padding."- serial: ".$serial );
                PH::$JSON_TMP['sub']['object'][$object->name()]['serial'][$serial] = $serial;
            }
        }
        elseif( get_class($object) == "LogCollector" )
        {
            /** @var LogCollector $object */
            // where the log collector is used: the collector groups it is a member of, and the firewalls that have it
            // in their preference list (Device Log Forwarding of a collector group)
            $padding = "       ";
            $hostname = $object->xmlroot instanceof DOMElement ? DH::findFirstElement( 'deviceconfig', $object->xmlroot ) : FALSE;
            $hostname = $hostname !== FALSE ? DH::findFirstElement( 'system', $hostname ) : FALSE;
            $hostname = $hostname !== FALSE ? DH::findFirstElement( 'hostname', $hostname ) : FALSE;
            if( $hostname !== FALSE )
            {
                PH::print_stdout( $padding."hostname: ".$hostname->textContent );
                PH::$JSON_TMP['sub']['object'][$object->name()]['hostname'] = $hostname->textContent;
            }
            $groups = array();
            $firewalls = array();
            if( method_exists( $object->owner, 'getLogCollectorGroup' ) )
                foreach( $object->owner->getLogCollectorGroup() as $group )
                {
                    if( in_array( $object->name(), $group->getCollectors(), TRUE ) )
                        $groups[] = $group->name();
                    foreach( $group->getDevices() as $serial => $device )
                        if( isset( $device['collectorlist'][$object->name()] ) )
                            $firewalls[] = (string)$serial;
                }
            PH::print_stdout( $padding."collector groups: ".( count( $groups ) ? implode( ", ", $groups ) : "---" ) );
            PH::print_stdout( $padding."firewalls that send logs to it: ".( count( $firewalls ) ? implode( ", ", $firewalls ) : "---" ) );
            PH::$JSON_TMP['sub']['object'][$object->name()]['collectorgroups'] = $groups;
            PH::$JSON_TMP['sub']['object'][$object->name()]['devices'] = array_values( array_unique( $firewalls ) );
        }
        elseif( get_class($object) == "LogCollectorGroup" )
        {
            /** @var LogCollectorGroup $object */
            // the log collectors of the group and the firewalls that send their logs to it (Device Log Forwarding),
            // each with its preference list of collectors
            $padding = "       ";
            $collectors = $object->getCollectors();
            PH::print_stdout( $padding."collectors: ".( count( $collectors ) ? implode( ", ", $collectors ) : "---" ) );
            PH::$JSON_TMP['sub']['object'][$object->name()]['collectors'] = $collectors;
            PH::$JSON_TMP['sub']['object'][$object->name()]['devices'] = array();
            foreach( $object->getDevices() as $serial => $device )
            {
                $list = array_values( $device['collectorlist'] );
                PH::print_stdout( $padding."- serial: ".$serial." - log collectors: ".( count( $list ) ? implode( ", ", $list ) : "---" ) );
                PH::$JSON_TMP['sub']['object'][$object->name()]['devices'][] = (string)$serial;
                PH::$JSON_TMP['sub']['object'][$object->name()]['logforwarding'][(string)$serial] = $list;
            }
        }
        elseif( get_class($object) == "Snippet" )
        {
            /** @var Snippet $object */

            $padding = "       ";

            if( $object->isPredefined() )
                PH::print_stdout($padding."predefined");

            $references = $object->getReferences();
            PH::print_stdout($padding."used in:");
            foreach( $references as $ref )
                PH::print_stdout( $padding."  - ".get_class($ref).": name: ".$ref->name());
        }

        // SCM: the connections of a container / cloud device / on-prem device (parent, children, attached snippets)
        // and of a snippet (the containers / devices it is attached to) - shadow-json for the config viewer
        $scmClasses = array( 'Container' => 'container', 'DeviceCloud' => 'devicecloud', 'DeviceOnPrem' => 'deviceonprem' );
        if( isset( $scmClasses[get_class($object)] ) )
        {
            $j = &PH::$JSON_TMP['sub']['object'][$object->name()];
            $parent = $object->parentContainer ?? null;
            if( is_object( $parent ) )
                $j['parent'] = $parent->name();
            elseif( is_string( $parent ) && $parent !== '' )
                $j['parent'] = $parent;
            if( get_class($object) === 'Container' )
            {
                $j['children'] = array();
                $j['clouds'] = array();
                $j['onprem'] = array();
                foreach( $object->childContainers() as $child )
                {
                    $key = get_class( $child ) === 'DeviceCloud' ? 'clouds' : ( get_class( $child ) === 'DeviceOnPrem' ? 'onprem' : 'children' );
                    $j[$key][] = $child->name();
                }
                foreach( array( 'children' => 'child containers', 'clouds' => 'cloud devices', 'onprem' => 'on-prem devices' ) as $key => $text )
                    if( count( $j[$key] ) )
                        PH::print_stdout( $context->padding."- ".$text.": ".implode( ", ", $j[$key] ) );
            }
            $j['snippets'] = array_values( array_map( function( $x ) { return is_object( $x ) ? $x->name() : (string)$x; }, $object->attachedSnippets ?? array() ) );
            // an on-prem device is a firewall: its name is the serial of the managed device
            if( get_class($object) === 'DeviceOnPrem' && isset( $object->owner->managedFirewallsStore ) && $object->owner->managedFirewallsStore->find( $object->name() ) !== null )
                $j['manageddevice'] = $object->name();
            unset( $j );
            deviceDisplayVariablesJson( $context, $object );
        }
        elseif( get_class($object) == "Snippet" )
        {
            $attached = array( 'containers' => array(), 'clouds' => array(), 'onprem' => array() );
            $conf = $object->owner;
            $lists = array( 'containers' => method_exists( $conf, 'getContainers' ) ? $conf->getContainers() : array(),
                'clouds' => method_exists( $conf, 'getDeviceClouds' ) ? $conf->getDeviceClouds() : array(),
                'onprem' => method_exists( $conf, 'getDeviceOnPrems' ) ? $conf->getDeviceOnPrems() : array() );
            foreach( $lists as $key => $list )
                foreach( $list as $sub )
                    foreach( $sub->attachedSnippets ?? array() as $sn )
                        if( ( is_object( $sn ) ? $sn->name() : (string)$sn ) === $object->name() )
                            $attached[$key][] = $sub->name();
            foreach( $attached as $key => $names )
                PH::$JSON_TMP['sub']['object'][$object->name()][$key] = array_values( array_unique( $names ) );
            deviceDisplayVariablesJson( $context, $object );
        }

        // the level in the hierarchy (as the level of objects: shared = 1, top device group = 2, …) - a firewall / template
        // stack / template: the levels of its device groups (PH::deviceLevels)
        $levels = PH::deviceLevels( $object );
        if( count( $levels ) )
        {
            $own = get_class( $object ) === 'DeviceGroup' || get_class( $object ) === 'Container' || get_class( $object ) === 'DeviceCloud' || get_class( $object ) === 'DeviceOnPrem';
            $vals = array_values( array_unique( array_values( $levels ) ) );
            sort( $vals );
            $dgl = array();
            foreach( $levels as $n => $l )
                $dgl[] = $n . ' (' . $l . ')';
            PH::print_stdout( $context->padding . "- level: " . ( $own ? $vals[0] : implode( ', ', $dgl ) ) );
            PH::$JSON_TMP['sub']['object'][$object->name()]['level'] = $own ? $vals[0] : $vals;
            if( !$own )
                PH::$JSON_TMP['sub']['object'][$object->name()]['dglevels'] = $dgl;
        }

        // Panorama: variables of a template, a template stack (and its firewalls), a firewall (override in its stack)
        if( $object instanceof Template || $object instanceof TemplateStack || ( $object instanceof ManagedDevice && DeviceVariables::stackOf( $object ) !== null ) )
            deviceDisplayVariablesJson( $context, $object );

        $length = &DH::dom_get_config_size($object->xmlroot);
        PH::print_stdout($context->padding."---");
        PH::print_stdout( $context->padding."- config-size: ".$length."kB");

        PH::print_stdout();
    },
    'GlobalFinishFunction' => function (DeviceCallContext $context)
    {
        if( $context->arguments['listserial'] !== 'false' )
        {
            if( isset($context->objectList['serial']) )
            {
                foreach( $context->objectList['serial'] as $device)
                {
                    $device_dg = $device['dg'];
                    if( empty($device_dg) )
                        $device_dg = "---";
                    $device_TStack = $device['template-stack'];
                    if( empty($device_TStack) )
                        $device_TStack = "---";
                    PH::print_stdout("Serial: ". str_pad( $device['serial'], 16) . " | DG: ". str_pad($device_dg,30)." | Template-Stack: ". str_pad( $device_TStack,30)." | vsys: ".$device['vsys'] );
                }

                PH::print_stdout();
                PH::print_stdout( "Device count: ".count( $context->objectList['serial'] ) );
            }
        }
    },
    'args' => array(
        'listserial' => array('type' => 'string', 'default' => 'false')
    )
);

DeviceCallContext::$supportedActions['display-ancestor-precedence-impact'] = array(
    'name' => 'display-ancestor-precedence-impact',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->objectList['precedenceRows'] = array();
        $context->objectList['precedenceDGs'] = 0;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;

        if( get_class($object) !== 'DeviceGroup' )
            return;

        /** @var DeviceGroup $object */
        $pan = $object->owner;
        if( !($pan instanceof PanoramaConf) )
            return;

        $current = $pan->ancestorObjectsTakePrecedence() ? 'yes' : 'no';
        $after = $pan->ancestorObjectsTakePrecedence() ? 'no' : 'yes';

        $rows = $pan->ancestorPrecedenceImpact( $object );
        $context->objectList['precedenceDGs']++;

        PH::print_stdout( $context->padding . "* DG '" . $object->name() . "' - ancestor-objects-take-precedence now: " . $current . " -> after switch: " . $after );
        if( count($rows) == 0 )
        {
            PH::print_stdout( $context->padding . "   no object name defined at more than one level - no impact" );
            return;
        }

        foreach( $rows as $row )
        {
            $copyNow = ($current == 'yes') ? $row['copy_yes'] : $row['copy_no'];
            $copyAfter = ($current == 'yes') ? $row['copy_no'] : $row['copy_yes'];

            if( count($row['referencers']) == 0 )
                $severity = 'INFO - no rule or group in the chain names it';
            elseif( $row['identical'] )
                $severity = 'INFO - identical content at both levels';
            else
                $severity = 'CHANGE';

            PH::print_stdout( $context->padding . "   - [" . $severity . "] " . $row['store'] . " '" . $row['name'] . "' : firewalls use copy of '" . $copyNow . "' -> after switch '" . $copyAfter . "'   (defined in: " . implode(', ', $row['levels']) . ")" );
            foreach( $row['referencers'] as $ref )
                PH::print_stdout( $context->padding . "        used by: " . $ref );

            $row['dg'] = $object->name();
            $row['now'] = $current;
            $row['after'] = $after;
            $row['copy_now'] = $copyNow;
            $row['copy_after'] = $copyAfter;
            $row['severity'] = $severity;
            $context->objectList['precedenceRows'][] = $row;
        }
        PH::print_stdout();
    },
    'GlobalFinishFunction' => function (DeviceCallContext $context) {
        $change = 0;
        $info = 0;
        foreach( $context->objectList['precedenceRows'] as $row )
        {
            if( $row['severity'] == 'CHANGE' )
                $change++;
            else
                $info++;
        }

        PH::print_stdout();
        PH::print_stdout( "* ancestor-objects-take-precedence impact summary: " . $context->objectList['precedenceDGs'] . " device group(s), "
            . $change . " CHANGE, " . $info . " INFO" );
        PH::print_stdout( "  CHANGE = after the switch the firewalls of that device group get a different object content for a name that rules / groups use" );

        $filename = $context->arguments['filename'];
        if( $filename !== '*none*' )
        {
            $fh = fopen($filename, 'w');
            if( $fh === FALSE )
                derr("cannot open file '{$filename}'");
            fputcsv($fh, array('device-group', 'precedence-now', 'precedence-after', 'store', 'name', 'copy-now', 'copy-after', 'defined-in', 'identical-content', 'severity', 'used-by'));
            foreach( $context->objectList['precedenceRows'] as $row )
                fputcsv($fh, array($row['dg'], $row['now'], $row['after'], $row['store'], $row['name'], $row['copy_now'], $row['copy_after'],
                    implode(' | ', $row['levels']), $row['identical'] ? 'yes' : 'no', $row['severity'], implode(' | ', $row['referencers'])));
            fclose($fh);
            PH::print_stdout( "  report written to '" . $filename . "'" );
        }
    },
    'args' => array(
        'filename' => array('type' => 'string', 'default' => '*none*')
    ),
    'help' => "offline report: what changes on the firewalls of each device group when Panorama setting\n"
        . "'ancestor-objects-take-precedence' is switched (no -> yes or yes -> no, depending on the current value)\n"
        . "optional: filename=report.csv"
);

DeviceCallContext::$supportedActions['displayreferences'] = array(
    'name' => 'displayReferences',
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;

        if( get_class($object) == "TemplateStack" )
        {
            $object->display_references(7);
        }
        elseif( get_class($object) == "Template" )
        {
            //Todo: Templates are not displaying templatestack until now
            $object->display_references(7);
        }
        elseif( get_class($object) == "VirtualSystem" )
        {
            /** @var VirtualSystem $object */
        }
        elseif( get_class($object) == "DeviceGroup" )
        {

        }
        elseif( get_class($object) == "ManagedDevice" )
        {
            //serial is references in DG / template-stack, but also in Securityrules as target
            //Todo: secrule target is missing until now
            $object->display_references(7);
        }

        return null;

    },
);

DeviceCallContext::$supportedActions['DeviceGroup-create'] = array(
    'name' => 'devicegroup-create',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
    },
    'GlobalFinishFunction' => function (DeviceCallContext $context) {
        if( $context->first )
        {


            $dgName = $context->arguments['name'];
            $parentDG = $context->arguments['parentdg'];

            $pan = $context->subSystem;

            if( !$pan->isPanorama() )
                derr("only supported on Panorama config");

            if( $parentDG != 'null' )
            {
                $tmp_parentdg = $pan->findDeviceGroup($parentDG);
                if( $tmp_parentdg === null )
                {
                    $string = "parentDG set with '" . $parentDG . "' but not found on this config";
                    PH::ACTIONstatus($context, "SKIPPED", $string);
                    $parentDG = null;
                }
            }

            $tmp_dg = $pan->findDeviceGroup($dgName);
            if( $tmp_dg === null )
            {
                $string = "create DeviceGroup: " . $dgName;
                #PH::ACTIONlog($context, $string);
                if( $parentDG == 'null' )
                    $parentDG = null;

                $dg = $pan->createDeviceGroup($dgName, $parentDG);

                if( $context->isAPI )
                {
                    $dg->API_sync();
                    if( $parentDG !== null )
                        $dg->owner->API_syncDGparentEntry($dg->name(), $parentDG);
                }

            }
            else
            {
                $string = "DeviceGroup with name: " . $dgName . " already available!";
                PH::ACTIONlog($context, $string);
            }

            $context->first = false;
        }
    },
    'args' => array(
        'name' => array('type' => 'string', 'default' => 'false'),
        'parentdg' => array('type' => 'string', 'default' => 'null'),
    ),
);

DeviceCallContext::$supportedActions['DeviceGroup-setParentDG'] = array(
    'name' => 'devicegroup-setparentdg',
    'MainFunction' => function (DeviceCallContext $context) {
    },
    'GlobalFinishFunction' => function (DeviceCallContext $context) {
        $dgName = $context->arguments['name'];
        $parentDG = $context->arguments['parentdg'];

        $pan = $context->subSystem;

        if( $parentDG != 'null' )
        {
            $tmp_parentdg = $pan->findDeviceGroup($parentDG);
            if( $tmp_parentdg === null )
            {
                $string = "parentDG set with '" . $parentDG . "' but not found on this config";
                PH::ACTIONstatus($context, "SKIPPED", $string);
                $parentDG = null;

                return;
            }
        }

        if( !$pan->isPanorama() )
            derr("only supported on Panorama config");

        $tmp_dg = $pan->findDeviceGroup($dgName);
        if( $tmp_dg === null )
        {
            $string = "DeviceGroup with name: " . $dgName . " not available!";
            PH::ACTIONlog( $context, $string );
        }
        else
        {
            $string = "DeviceGroup with name: " . $dgName . " got parentDG: ".$parentDG." set!";

            //Todo: no validatio if all references are fine, PAN-OS XML will error out if other references are not working

            // parentdg=null (the default): no parent, the device group goes below shared
            $pan->setParentDG($dgName, $parentDG === 'null' ? null : $parentDG);

            PH::ACTIONlog( $context, $string );
            if( $context->isAPI )
            {
                $tmp_dg->API_sync();
                if( $parentDG !== null )
                {
                    $tmp_dg->owner->API_syncDGparentEntry($tmp_dg->name(), $parentDG);
                }
            }
        }
    },
    'args' => array(
        'name' => array('type' => 'string', 'default' => 'false'),
        'parentdg' => array('type' => 'string', 'default' => 'null'),
    ),
);

DeviceCallContext::$supportedActions['DeviceGroup-addSerial'] = array(
    'name' => 'devicegroup-addserial',
    'MainFunction' => function (DeviceCallContext $context) {
    },
    'GlobalFinishFunction' => function (DeviceCallContext $context) {
        $dgName = $context->arguments['name'];
        $serial = $context->arguments['serial'];

        if( !preg_match('/^[a-zA-Z0-9]+$/', $serial) )
            derr("Invalid serial number format.");

        $pan = deviceActionPanorama( $context );

        if( !$pan->isPanorama() )
            derr("only supported on Panorama config");

        $tmp_dg = $pan->findDeviceGroup($dgName);
        if( $tmp_dg === null )
        {
            $string = "DeviceGroup with name: " . $dgName . " not available!";
            PH::ACTIONlog( $context, $string );
        }
        else
        {
            // a firewall (vsys1) is in one device group only (PAN-OS) - before, it was added to the second one
            foreach( $pan->getDeviceGroups() as $otherDG )
            {
                $devs = $otherDG->getDevicesInGroup();
                if( $otherDG !== $tmp_dg && isset( $devs[$serial] ) && isset( $devs[$serial]['vsyslist']['vsys1'] ) )
                {
                    $string = "serial: " . $serial . " is in DeviceGroup: " . $otherDG->name() . " - remove it there first (devicegroup-removeserial)";
                    PH::ACTIONstatus( $context, "SKIPPED", $string );
                    return;
                }
            }
            $string = "DeviceGroup with name: " . $dgName . " got serial: ".$serial." added!";
            PH::ACTIONlog( $context, $string );
            if( $context->isAPI )
            {
                $con = findConnectorOrDie($tmp_dg);

                #$xpath = DH::elementToPanXPath($object->xmlroot);

                #$pan->removeDeviceGroup($object);
                #$con->sendDeleteRequest($xpath);
                $xpath = DH::elementToPanXPath($tmp_dg->xmlroot);
                $xpath .= '/devices';
                $con->sendSetRequest($xpath, "<entry name='".PH::panosphp_htmlspecialchars( $serial)."'/>");
            }
            else
                $tmp_dg->addDevice( $serial );

        }
    },
    'args' => array(
        'name' => array('type' => 'string', 'default' => 'false'),
        'serial' => array('type' => 'string', 'default' => 'null'),
    ),
);

DeviceCallContext::$supportedActions['DeviceGroup-removeSerial'] = array(
    'name' => 'devicegroup-removeserial',
    'MainFunction' => function (DeviceCallContext $context) {
    },
    'GlobalFinishFunction' => function (DeviceCallContext $context) {
        $dgName = $context->arguments['name'];
        $serial = $context->arguments['serial'];

        if( !preg_match('/^[a-zA-Z0-9]+$/', $serial) )
            derr("Invalid serial number format.");

        $pan = deviceActionPanorama( $context );

        if( !$pan->isPanorama() )
            derr("only supported on Panorama config");

        $tmp_dg = $pan->findDeviceGroup($dgName);
        if( $tmp_dg === null )
        {
            $string = "DeviceGroup with name: " . $dgName . " not available!";
            PH::ACTIONlog( $context, $string );
        }
        else
        {
            $string = "DeviceGroup with name: " . $dgName . " got serial: ".$serial." removed!";
            PH::ACTIONlog( $context, $string );
            if( $context->isAPI )
            {
                $con = findConnectorOrDie($tmp_dg);

                $xpath = DH::elementToPanXPath($tmp_dg->xmlroot);
                $xpath .= '/devices';
                $xpath .= "/entry[@name='{$serial}']";

                $con->sendDeleteRequest($xpath);
            }

            $tmp_dg->removeDevice( $serial );
        }
    },
    'args' => array(
        'name' => array('type' => 'string', 'default' => 'false'),
        'serial' => array('type' => 'string', 'default' => 'null'),
    ),
);
DeviceCallContext::$supportedActions['DeviceGroup-removeSerial-Any'] = array(
    'name' => 'devicegroup-removeserial-any',
    'MainFunction' => function (DeviceCallContext $context)
    {

        $pan = $context->subSystem;

        if( !$pan->isPanorama() )
            derr("only supported on Panorama config");

        if( $context->isAPI )
        {
            $con = $context->connector;

            $xpath = DH::elementToPanXPath($context->object->xmlroot);
            $xpath .= '/devices';

            $con->sendDeleteRequest($xpath);
        }

        $context->object->removeDeviceAny( );
    }
);
DeviceCallContext::$supportedActions['DeviceGroup-delete'] = array(
    'name' => 'devicegroup-delete',
    'MainFunction' => function (DeviceCallContext $context) {

        $object = $context->object;
        $name = $object->name();

        $pan = $context->subSystem;
        if( !$pan->isPanorama() )
            derr( "only supported on Panorama config" );

        if( get_class($object) == "DeviceGroup" )
        {
            $childDG = $object->_childDeviceGroups;
            if( count($childDG) != 0 )
            {
                $string = "DG with name: '" . $name . "' has ChildDGs. DG can not removed";
                PH::ACTIONstatus($context, "SKIPPED", $string);
            }
            else
            {
                $string ="     * delete DeviceGroup: " . $name;
                PH::ACTIONlog( $context, $string );

                if( $context->isAPI )
                {
                    $con = findConnectorOrDie($object);
                    $xpath = DH::elementToPanXPath($object->xmlroot);

                    $con->sendDeleteRequest($xpath);
                }

                $pan->removeDeviceGroup($object);
            }
        }
    }
);

DeviceCallContext::$supportedActions['Template-create'] = array(
    'name' => 'template-create',
    'MainFunction' => function (DeviceCallContext $context) {
    },
    'GlobalFinishFunction' => function (DeviceCallContext $context) {
        $templateName = $context->arguments['name'];

        $pan = $context->subSystem;

        if( !$pan->isPanorama() )
            derr("only supported on Panorama config");


        $tmp_template = $pan->findTemplate($templateName);
        if( $tmp_template === null )
        {
            $string = "create Template: " . $templateName;
            #PH::ACTIONlog($context, $string);

            $dg = $pan->createTemplate($templateName);

            if( $context->isAPI )
                $dg->API_sync();
        }
        else
        {
            $string = "Template with name: " . $templateName . " already available!";
            PH::ACTIONlog( $context, $string );
        }
    },
    'args' => array(
        'name' => array('type' => 'string', 'default' => 'false'),
    ),
);

DeviceCallContext::$supportedActions['Template-delete'] = array(
    'name' => 'template-delete',
    'MainFunction' => function (DeviceCallContext $context) {

        $object = $context->object;
        $name = $object->name();

        $pan = $context->subSystem;
        if( !$pan->isPanorama() )
            derr( "only supported on Panorama config" );

        if( get_class($object) == "Template" )
        {
            if( $object->countReferences() > 0 )
            {
                $string ="Template is used and can NOT be removed!";
                PH::ACTIONlog( $context, $string );
                return null;
            }
            /** @var Template $object */
            // a template used by a template stack is refused by removeTemplate() as well
            $string ="     * delete Template: " . $name;
            PH::ACTIONlog( $context, $string );

            $xpath = DH::elementToPanXPath($object->xmlroot);
            if( !$pan->removeTemplate($object) )
            {
                PH::ACTIONstatus( $context, "SKIPPED", "Template '" . $name . "' is used in a TemplateStack and can NOT be removed" );
                return null;
            }
            if( $context->isAPI )
                findConnectorOrDie($pan)->sendDeleteRequest($xpath);
        }
    }
);

DeviceCallContext::$supportedActions['Template-clone '] = array(
    'name' => 'template-clone',
    'MainFunction' => function (DeviceCallContext $context) {

        $object = $context->object;
        $name = $object->name();

        $newName = $context->arguments['newname'];

        $pan = $context->subSystem;
        if( !$pan->isPanorama() )
            derr( "only supported on Panorama config" );

        if( get_class($object) == "Template" )
        {
            $string ="     * clone Template: " . $name." to: ".$newName;
            PH::ACTIONlog( $context, $string );

            $tmp = $pan->createTemplate($newName);
            $test = $object->xmlroot->cloneNode();
            //Todo: 20250115 swaschkut - not working in API mode - same for device-group
            //missing stuff import to document
            $node = $object->xmlroot->ownerDocument->importNode($test, true);
            //$object->owner->xmlroot->appendChild($node);
            //$node = DH::findFirstElementByNameAttr( "entry", $newName, $object->owner->xmlroot );

            $tmp->xmlroot = $node;
            //$tmp->owner missing
            $tmp->setName( $newName );

            if( $context->isAPI )
            {
                if( $context->isAPI )
                    $tmp->API_sync();
            }
        }
    },
    'args' => array(
        'newname' => array('type' => 'string', 'default' => 'false'),
    ),
);

DeviceCallContext::$supportedActions['Template-create-vsys'] = array(
    'name' => 'template-create-vsys',
    'MainFunction' => function (DeviceCallContext $context)
    {
    },
    'GlobalFinishFunction' => function (DeviceCallContext $context)
    {
        $templateName = $context->arguments['name'];
        $vsysName = $context->arguments['vsys-name'];

        $pan = $context->subSystem;
        if( !$pan->isPanorama() )
            derr("only supported on Panorama config");


        $tmp_template = $pan->findTemplate($templateName);
        if( $tmp_template === null )
        {
            $string = "create Template: " . $templateName;
            PH::ACTIONlog($context, $string);

            $tmp_template = $pan->createTemplate($templateName);

            if( $context->isAPI )
                $tmp_template->API_sync();
        }

        $tmp_template->createVsys($vsysName);

        if( $context->isAPI )
            $tmp_template->API_sync();

    },
    'args' => array(
        'name' => array('type' => 'string', 'default' => 'false'),
        'vsys-name' => array('type' => 'string', 'default' => 'false'),
    ),
);

DeviceCallContext::$supportedActions['TemplateStack-create'] = array(
    'name' => 'templatestack-create',
    'MainFunction' => function (DeviceCallContext $context) {
    },
    'GlobalFinishFunction' => function (DeviceCallContext $context) {
        if( $context->object !== null && get_class($context->object) !== "TemplateStack" )
        {
            $string = "devicetype=templatestack missing";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $templateName = $context->arguments['name'];

        $pan = $context->subSystem;

        if( !$pan->isPanorama() )
            derr("only supported on Panorama config");


        $tmp_template = $pan->findTemplateStack($templateName);
        if( $tmp_template === null )
        {
            $string = "create TemplateStack: " . $templateName;
            #PH::ACTIONlog($context, $string);

            $dg = $pan->createTemplateStack($templateName);

            if( $context->isAPI )
                $dg->API_sync();
        }
        else
        {
            $string = "Template with name: " . $templateName . " already available!";
            PH::ACTIONlog( $context, $string );
        }
    },
    'args' => array(
        'name' => array('type' => 'string', 'default' => 'false'),
    ),
);

DeviceCallContext::$supportedActions['TemplateStack-delete'] = array(
    'name' => 'templatestack-delete',
    'MainFunction' => function (DeviceCallContext $context) {
        if( $context->object !== null && get_class($context->object) !== "TemplateStack" )
        {
            $string = "devicetype=templatestack missing";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $object = $context->object;
        $name = $object->name();

        $pan = $context->subSystem;
        if( !$pan->isPanorama() )
            derr( "only supported on Panorama config" );

        if( get_class($object) == "TemplateStack" )
        {
            if( $object->countReferences() > 0 )
            {
                $string ="TemplateStack is used and can NOT be removed!";
                PH::ACTIONlog( $context, $string );
                return null;
            }
            /** @var TemplateStack $object */
            $string ="     * delete TemplateStack: " . $name;
            PH::ACTIONlog( $context, $string );

            $xpath = DH::elementToPanXPath($object->xmlroot);
            if( $pan->removeTemplateStack($object) && $context->isAPI )
                findConnectorOrDie($pan)->sendDeleteRequest($xpath);
        }
    }
);

DeviceCallContext::$supportedActions['TemplateStack-clone '] = array(
    'name' => 'templatestack-clone',
    'MainFunction' => function (DeviceCallContext $context) {
        if( $context->object !== null && get_class($context->object) !== "TemplateStack" )
        {
            $string = "devicetype=templatestack missing";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $object = $context->object;
        $name = $object->name();

        $newName = $context->arguments['newname'];

        $pan = $context->subSystem;
        if( !$pan->isPanorama() )
            derr( "only supported on Panorama config" );

        if( get_class($object) == "TemplateStack" )
        {
            $string ="     * clone TemplateStack: " . $name." to: ".$newName;
            PH::ACTIONlog( $context, $string );

            $tmp = $pan->createTemplateStack($newName);
            $test = $object->xmlroot->cloneNode();
            $tmp->xmlroot = $test;
            $tmp->setName( $newName );

            if( $context->isAPI )
            {
                if( $context->isAPI )
                    $tmp->API_sync();
            }
        }
    },
    'args' => array(
        'newname' => array('type' => 'string', 'default' => 'false'),
    ),
);

DeviceCallContext::$supportedActions['TemplateStack-addSerial'] = array(
    'name' => 'templatestack-addserial',
    'MainFunction' => function (DeviceCallContext $context) {
    },
    'GlobalFinishFunction' => function (DeviceCallContext $context) {
        // also from a firewall (devicetype=manageddevice: the stack of this firewall)
        if( $context->object !== null && get_class($context->object) !== "TemplateStack" && get_class($context->object) !== "ManagedDevice" )
        {
            $string = "devicetype=templatestack missing";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $dgName = $context->arguments['name'];
        $serial = $context->arguments['serial'];

        if( !preg_match('/^[a-zA-Z0-9]+$/', $serial) )
            derr("Invalid serial number format.");

        $pan = deviceActionPanorama( $context );

        if( !$pan->isPanorama() )
            derr("only supported on Panorama config");

        $tmp_dg = $pan->findTemplateStack($dgName);
        if( $tmp_dg === null )
        {
            $string = "TemplateStack with name: " . $dgName . " not available!";
            PH::ACTIONlog( $context, $string );
        }
        else
        {
            // a firewall is in one template stack only (PAN-OS) - before, it was added to the second one
            foreach( $pan->getTemplatesStacks() as $otherTS )
                if( $otherTS !== $tmp_dg && array_key_exists( $serial, $otherTS->FirewallsSerials ) )
                {
                    $string = "serial: " . $serial . " is in TemplateStack: " . $otherTS->name() . " - remove it there first (templatestack-removeserial)";
                    PH::ACTIONstatus( $context, "SKIPPED", $string );
                    return;
                }
            $string = "TemplateStack with name: " . $dgName . " got serial: ".$serial." added!";
            PH::ACTIONlog( $context, $string );
            if( $context->isAPI )
            {
                $con = findConnectorOrDie($tmp_dg);

                #$xpath = DH::elementToPanXPath($object->xmlroot);

                #$pan->removeDeviceGroup($object);
                #$con->sendDeleteRequest($xpath);
                $xpath = DH::elementToPanXPath($tmp_dg->xmlroot);
                $xpath .= '/devices';
                $con->sendSetRequest($xpath, "<entry name='".PH::panosphp_htmlspecialchars( $serial)."'/>");
            }
            else
                $tmp_dg->addDevice( $serial );

        }
    },
    'args' => array(
        'name' => array('type' => 'string', 'default' => 'false'),
        'serial' => array('type' => 'string', 'default' => 'null'),
    ),
);

DeviceCallContext::$supportedActions['TemplateStack-removeSerial'] = array(
    'name' => 'templatestack-removeserial',
    'MainFunction' => function (DeviceCallContext $context) {
    },
    'GlobalFinishFunction' => function (DeviceCallContext $context) {
        // also from a firewall (devicetype=manageddevice: the stack of this firewall)
        if( $context->object !== null && get_class($context->object) !== "TemplateStack" && get_class($context->object) !== "ManagedDevice" )
        {
            $string = "devicetype=templatestack missing";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $dgName = $context->arguments['name'];
        $serial = $context->arguments['serial'];

        if( !preg_match('/^[a-zA-Z0-9]+$/', $serial) )
            derr("Invalid serial number format.");

        $pan = deviceActionPanorama( $context );

        if( !$pan->isPanorama() )
            derr("only supported on Panorama config");

        $tmp_dg = $pan->findTemplateStack($dgName);
        if( $tmp_dg === null )
        {
            $string = "TemplateStack with name: " . $dgName . " not available!";
            PH::ACTIONlog( $context, $string );
        }
        else
        {
            $string = "TemplateStack with name: " . $dgName . " got serial: ".$serial." removed!";
            PH::ACTIONlog( $context, $string );
            if( $context->isAPI )
            {
                $con = findConnectorOrDie($tmp_dg);

                $xpath = DH::elementToPanXPath($tmp_dg->xmlroot);
                $xpath .= '/devices';
                $xpath .= "/entry[@name='{$serial}']";

                $con->sendDeleteRequest($xpath);
            }

            $tmp_dg->removeDevice( $serial );
        }
    },
    'args' => array(
        'name' => array('type' => 'string', 'default' => 'false'),
        'serial' => array('type' => 'string', 'default' => 'null'),
    ),
);
DeviceCallContext::$supportedActions['TemplateStack-removeSerial-any'] = array(
    'name' => 'templatestack-removeserial-any',
    'MainFunction' => function (DeviceCallContext $context) {
        if( $context->object !== null && get_class($context->object) !== "TemplateStack" )
        {
            $string = "devicetype=templatestack missing";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $pan = $context->subSystem;

        if( !$pan->isPanorama() )
            derr("only supported on Panorama config");


        if( $context->isAPI )
        {
            $con = $context->connector;

            $xpath = DH::elementToPanXPath($context->object->xmlroot);
            $xpath .= '/devices';

            $con->sendDeleteRequest($xpath);
        }

        $context->object->removeDeviceAny();
    }
);
DeviceCallContext::$supportedActions['VirtualSystem-delete'] = array(
    'name' => 'virtualsystem-delete',
    'MainFunction' => function (DeviceCallContext $context) {
        if( $context->object !== null && get_class($context->object) !== "VirtualSystem" )
        {
            $string = "devicetype=virtualsystem missing";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $object = $context->object;
        $name = $object->name();

        $pan = $context->subSystem;
        if( !$pan->isFirewall() )
            derr( "only supported on Firewall config" );

        if( get_class($object) == "VirtualSystem" )
        {
            $string ="     * delete VirtualSystem: " . $name;
            PH::ACTIONlog( $context, $string );

            if( $context->isAPI )
            {
                $con = findConnectorOrDie($object);
                $xpath = DH::elementToPanXPath($object->xmlroot);

                $con->sendDeleteRequest($xpath);
            }

            $pan->removeVirtualSystem($object);
        }
    }
);

DeviceCallContext::$supportedActions['SharedGateway-delete'] = array(
    'name' => 'sharedgateway-delete',
    'MainFunction' => function (DeviceCallContext $context) {
        if( $context->object !== null && get_class($context->object) !== "SharedGateway" )
        {
            $string = "devicetype=sharedgateway missing";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $object = $context->object;
        $name = $object->name();

        $pan = $context->subSystem;
        if( !$pan->isFirewall() )
            derr( "only supported on Firewall config" );

        if( get_class($object) == "VirtualSystem" )
        {
            $string ="     * delete SharedGateway: " . $name;
            PH::ACTIONlog( $context, $string );

            if( $context->isAPI )
            {
                $con = findConnectorOrDie($object);
                $xpath = DH::elementToPanXPath($object->xmlroot);

                $con->sendDeleteRequest($xpath);
            }

            $pan->removeSharedGateway($object);
        }
    }
);

DeviceCallContext::$supportedActions['SharedGateway-migrate-to-vsys'] = array(
    'name' => 'sharedgateway-migrate-to-vsys',
    'MainFunction' => function (DeviceCallContext $context) {
        if( $context->object !== null && get_class($context->object) !== "SharedGateway" )
        {
            $string = "devicetype=sharedgateway missing";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $object = $context->object;
        $name = $object->name();

        $pan = $context->subSystem;
        if( !$pan->isFirewall() )
            derr( "only supported on Firewall config", null, false );
        if( get_class($object->owner) !== "SharedGatewayStore" )
            derr( "this is not a SharedGateway", null, false );

        if( get_class($object) == "VirtualSystem" )
        {
            $newVSYSname = $context->arguments['name'];
            $vsys_number = str_replace( "vsys", "", $newVSYSname);

            $string ="     * migrate SharedGateway: " . $name." to vsys: ".$newVSYSname;
            PH::ACTIONlog( $context, $string );

            $vsys = $pan->createVirtualSystem($vsys_number);

            $clone = $object->xmlroot->cloneNode(true);

            $clone->setAttribute("name", "vsys".$vsys_number);

            $vsys->xmlroot->parentNode->appendChild($clone);
            $vsys->xmlroot->parentNode->removeChild($vsys->xmlroot);

            $object->owner->xmlroot->removeChild($object->xmlroot);
        }
    },
    'args' => array(
        'name' => array('type' => 'string', 'default' => 'false'),
    ),
);


DeviceCallContext::$supportedActions['ManagedDevice-create'] = array(
    'name' => 'manageddevice-create',
    'MainFunction' => function (DeviceCallContext $context) {
    },
    'GlobalFinishFunction' => function (DeviceCallContext $context) {

        if( $context->object !== null && get_class($context->object) !== "ManagedDevice" )
        {
            $string = "devicetype=managedevice missing";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $serialName = $context->arguments['serial'];

        if( !preg_match('/^[a-zA-Z0-9]+$/', $serialName) )
            derr("Invalid serial number format.");

        $pan = $context->subSystem->owner;

        if( !$pan->isPanorama() )
            derr("only supported on Panorama config");


        $tmp_manageddevice = $pan->managedFirewallsStore->find($serialName);
        if( $tmp_manageddevice === null )
        {
            $string = "create ManagedDevice: " . $serialName;
            PH::ACTIONlog($context, $string);

            $dg = $pan->managedFirewallsStore->findOrCreate($serialName);

            if( $context->isAPI )
            {
                $con = findConnectorOrDie($dg);

                $xpath = '/config/mgt-config/devices';
                $con->sendSetRequest($xpath, "<entry name='".PH::panosphp_htmlspecialchars( $serialName)."'/>");
            }
        }
        else
        {
            $string = "ManagedDevice with name: " . $serialName . " already available!";
            PH::ACTIONlog( $context, $string );
        }
    },
    'args' => array(
        'serial' => array('type' => 'string', 'default' => 'false'),
    ),
);

DeviceCallContext::$supportedActions['ManagedDevice-delete'] = array(
    'name' => 'manageddevice-delete',
    'MainFunction' => function (DeviceCallContext $context) {
    },
    'GlobalFinishFunction' => function (DeviceCallContext $context) {
        if( $context->object !== null && get_class($context->object) !== "ManagedDevice" )
        {
            $string = "devicetype=managedevice missing";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $serial_tosearch = $context->arguments['serial'];

        if( !preg_match('/^[a-zA-Z0-9]+$/', $serial_tosearch) )
            derr("Invalid serial number format.");

        $force = $context->arguments['force'];

        /** @var ManagedDevice $object */
        $object = $context->object;

        #$pan = $context->subSystem
        $pan = $context->subSystem->owner;

        if( !$pan->isPanorama() )
            derr("only supported on Panorama config");

        $tmp_dg = $pan->findManagedDevice($serial_tosearch);
        if( $tmp_dg === null )
        {
            $string = "ManagedDevice with name: " . $serial_tosearch . " not available!";
            PH::ACTIONlog( $context, $string );
        }
        else
        {
            $tmp_manageddevice = $object;
            $serial = $object->name();

            /** @var ManagedDevice $tmp_manageddevice */
            if ($force)
            {

                $references = $tmp_manageddevice->getReferences();
                foreach ($references as $ref) {
                    $class = get_class($ref);
                    #print $class."\n";
                    if ($class === "DeviceGroup") {
                        /** @var DeviceGroup $ref */
                        //remove serial from DG
                        if ($context->isAPI) {
                            $con = findConnectorOrDie($ref);

                            $xpath = DH::elementToPanXPath($ref->xmlroot);
                            $xpath .= '/devices';
                            $xpath .= "/entry[@name='{$serial}']";

                            $con->sendDeleteRequest($xpath);
                        }

                        $ref->removeDevice($serial);
                        $tmp_manageddevice->removeReference($ref);
                    } elseif ($class === "TemplateStack") {
                        /** @var TemplateStack $ref */
                        if ($context->isAPI) {
                            $con = findConnectorOrDie($ref);

                            $xpath = DH::elementToPanXPath($ref->xmlroot);
                            $xpath .= '/devices';
                            $xpath .= "/entry[@name='{$serial}']";

                            $con->sendDeleteRequest($xpath);
                        }

                        $ref->removeDevice($serial);
                        $tmp_manageddevice->removeReference($ref);
                    } elseif ($class === "LogCollectorGroup") {
                        $string = "force delete ManagedDevice is not yet implemented for LogCollectorGroup!";
                        PH::ACTIONlog($context, $string);
                        return null;
                    }
                }
            }


            if ($tmp_manageddevice->countReferences() > 0) {
                $string = "ManagedDevice is used and can NOT be removed!";
                PH::ACTIONlog($context, $string);
                return null;
            }

            $string = "delete ManagedDevice: " . $tmp_manageddevice->name();
            PH::ACTIONlog($context, $string);


            if ($context->isAPI) {
                $con = findConnectorOrDie($tmp_manageddevice);
                $xpath = "/config/mgt-config/devices/entry[@name='{$tmp_manageddevice->name()}']";
                $con->sendDeleteRequest($xpath);
            } else
                $pan->managedFirewallsStore->removeManagedDevice($tmp_manageddevice->name());
        }
    },
    'args' => array(
        'serial' => array('type' => 'string', 'default' => 'false'),
        'force' => array('type' => 'bool', 'default' => 'false',
            'help' => "decommission Manageddevice, also if used on Device-Group or Template-stack"
        )
    ),
);

DeviceCallContext::$supportedActions['ManagedDevice-delete-any'] = array(
    'name' => 'manageddevice-delete-any',
    'MainFunction' => function (DeviceCallContext $context) {
        if( $context->object !== null && get_class($context->object) !== "ManagedDevice" )
        {
            $string = "devicetype=managedevice missing";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $debug = $context->arguments['debug'];
        $force = $context->arguments['force'];

        /** @var ManagedDevice $object */
        $object = $context->object;
        $pan = $context->subSystem->owner;

        if( !$pan->isPanorama() )
            derr("only supported on Panorama config");

        $tmp_manageddevice = $object;
        $serial = $object->name();

        /** @var ManagedDevice $tmp_manageddevice */
        if( $force )
        {
            $references = $tmp_manageddevice->getReferences();
            //Todo: for API this references are 0 why???

            foreach( $references as $ref )
            {
                $class = get_class( $ref );
                if( $class === "DeviceGroup"  )
                {
                    /** @var DeviceGroup $ref */
                    //remove serial from DG
                    if( $context->isAPI )
                    {
                        $con = findConnectorOrDie($ref);

                        $xpath = DH::elementToPanXPath($ref->xmlroot);
                        $xpath .= '/devices';
                        $xpath .= "/entry[@name='{$serial}']";
                        $con->sendDeleteRequest($xpath);

                        $user_group_source_node = DH::findFirstElement("user-group-source", $ref->xmlroot);
                        if( $user_group_source_node !== false )
                        {
                            $master_device_node = DH::findFirstElement("master-device", $user_group_source_node);
                            if($master_device_node !== false)
                            {
                                $device_node = DH::findFirstElement("device", $master_device_node);
                                if($device_node->textContent == $serial)
                                {
                                    $xpath = DH::elementToPanXPath($ref->xmlroot);
                                    $xpath .= '/user-group-source';
                                    $xpath .= "/master-device";
                                    $con->sendDeleteRequest($xpath);
                                }
                            }
                        }
                    }

                    $ref->removeDevice( $serial, $debug );
                    $tmp_manageddevice->removeReference( $ref );
                }
                elseif( $class === "TemplateStack" )
                {
                    /** @var TemplateStack $ref */
                    if( $context->isAPI )
                    {
                        $con = findConnectorOrDie($ref);

                        $xpath = DH::elementToPanXPath($ref->xmlroot);
                        $xpath .= '/devices';
                        $xpath .= "/entry[@name='{$serial}']";
                        $con->sendDeleteRequest($xpath);

                        // ( the template stack - $this does not exist in an action )
                        $user_group_source_node = DH::findFirstElement("user-group-source", $ref->xmlroot);
                        if( $user_group_source_node !== false )
                        {
                            $master_device_node = DH::findFirstElement("master-device", $user_group_source_node);
                            if($master_device_node !== false)
                            {
                                $device_node = DH::findFirstElement("device", $master_device_node);
                                if($device_node->textContent == $serial)
                                {
                                    $xpath = DH::elementToPanXPath($ref->xmlroot);
                                    $xpath .= '/user-group-source';
                                    $xpath .= "/master-device";
                                    $con->sendDeleteRequest($xpath);
                                }
                            }
                        }
                    }

                    $ref->removeDevice( $serial, $debug );
                    $tmp_manageddevice->removeReference( $ref );
                }
                elseif( $class === "LogCollectorGroup" )
                {
                    /** @var LogCollectorGroup $ref */
                    if( $context->isAPI )
                    {
                        $con = findConnectorOrDie($ref);

                        $xpath = DH::elementToPanXPath($ref->xmlroot);
                        $xpath .= '/devices';
                        $xpath .= "/entry[@name='{$serial}']";
                        $con->sendDeleteRequest($xpath);
                    }

                    $ref->removeDevice( $serial, $debug );
                    $tmp_manageddevice->removeReference( $ref );
                }
                elseif( strpos( $class, "Rule" ) !== FALSE )
                {
                    /** @var SecurityRule $ref */
                    if( $context->isAPI )
                    {
                        $ref->API_setDescription($ref->description()."|target-serial:'".$serial."' removed|");
                        $ref->API_target_removeDevice($serial, "ANY");
                    }
                    else
                    {
                        $ref->setDescription($ref->description()."|target-serial:'".$serial."' removed|");
                        $ref->target_removeDevice($serial, "ANY", $debug);
                    }
                    $tmp_manageddevice->removeReference( $ref );
                }
            }
        }


        if( $tmp_manageddevice->countReferences() > 0 )
        {
            $references = $tmp_manageddevice->getReferences();
            foreach( $references as $ref )
            {
                $class = get_class($ref);
                PH::print_stdout("used in: ".$class." | name: ".$ref->name());
            }
            $string ="ManagedDevice is used and can NOT be removed!";
            PH::ACTIONlog( $context, $string );
            return null;
        }

        $string = "delete ManagedDevice: " . $tmp_manageddevice->name();
        PH::ACTIONlog($context, $string);


        if( $context->isAPI )
        {
            $con = findConnectorOrDie($tmp_manageddevice);
            $xpath = "/config/mgt-config/devices/entry[@name='{$tmp_manageddevice->name()}']";
            $con->sendDeleteRequest($xpath);
        }
        else
            $pan->managedFirewallsStore->removeManagedDevice( $tmp_manageddevice->name() );

    },
    'args' => array(
        'force' => array('type' => 'bool', 'default' => 'false',
            'help' => "decommission Manageddevice, also if used on Device-Group or Template-stack"
        ),
        'debug' => array('type' => 'string', 'default' => 'false'),
    ),
);

DeviceCallContext::$supportedActions['exportToExcel'] = array(
    'name' => 'exportToExcel',
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;
        $context->objectList[] = $object;
    },
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->objectList = array();
    },
    'GlobalFinishFunction' => function (DeviceCallContext $context) {
        $args = &$context->arguments;
        $filename = $args['filename'];

        if( isset( $_SERVER['REQUEST_METHOD'] ) )
            $filename = "project/html/".$filename;

        $lines = '';


        $addWhereUsed = FALSE;
        $addUsedInLocation = FALSE;

        $optionalFields = &$context->arguments['additionalFields'];

        if( isset($optionalFields['WhereUsed']) )
            $addWhereUsed = TRUE;

        if( isset($optionalFields['UsedInLocation']) )
            $addUsedInLocation = TRUE;


        #$headers = '<th>location</th><th>name</th><th>template</th>';
        // SCM / Prisma Access: a folder, a snippet, a deployment, a firewall in a folder has none of the Panorama columns
        $scmClasses = array( 'Container', 'Snippet', 'DeviceCloud', 'DeviceOnPrem' );
        $scmObjects = 0;
        foreach( $context->objectList as $object )
            if( in_array( get_class($object), $scmClasses, TRUE ) )
                $scmObjects++;
        $addScm = $scmObjects > 0;
        $addPanorama = $scmObjects == 0 || $scmObjects < count($context->objectList);

        // folders, deployments and firewalls of SCM in the order of the folder tree, then the rest: snippets by type and name,
        // others as before
        $snippetType = function( Snippet $snippet ) {
            return 'snippet' . ( $snippet->isPredefined() ? ' (predefined)' : ( SCMCommon::isReadonlySnippet( $snippet ) ? ' (readonly)' : '' ) );
        };
        $tree = array();
        $objectList = $context->objectList;
        if( $addScm )
        {
            foreach( $objectList as $object )
                if( in_array( get_class($object), $scmClasses, TRUE ) && is_object( $object->owner ?? null ) && !isset( $tree[spl_object_id($object->owner)] ) )
                    $tree[spl_object_id($object->owner)] = SCMCommon::folderTree( $object->owner );
            // the id of an object is unique, of a configuration as well
            $tree = array_replace( array(), ...array_values( $tree ) );
            $position = array_flip( array_keys( $tree ) );
            $order = array();
            foreach( $objectList as $i => $object )
                $order[$i] = $position[spl_object_id($object)] ?? count($position);
            // ( the ones that are not in the tree have the same number: they keep their order )
            uksort( $order, function( $a, $b ) use ( $order, $objectList, $snippetType ) {
                $x = $objectList[$a];
                $y = $objectList[$b];
                if( $order[$a] !== $order[$b] || !( $x instanceof Snippet ) || !( $y instanceof Snippet ) )
                    return $order[$a] <=> $order[$b];
                return strcmp( $snippetType( $x ), $snippetType( $y ) ) ?: strnatcasecmp( $x->name(), $y->name() ) ?: strcmp( $x->name(), $y->name() );
            } );
            $objectList = array_map( function( $i ) use ( $objectList ) { return $objectList[$i]; }, array_keys( $order ) );
        }

        // Panorama: the device groups in the order of their tree, then the rest ( templates, … ) as before
        $dgTree = array();
        $panorama = null;
        foreach( $objectList as $object )
            if( get_class($object) == "DeviceGroup" )
            {
                $panorama = $object->owner;
                break;
            }
        if( $panorama !== null )
        {
            $dgTree = PH::deviceGroupTree( $panorama );
            $position = array_flip( array_keys( $dgTree ) );
            $order = array();
            foreach( $objectList as $i => $object )
                $order[$i] = $position[spl_object_id($object)] ?? count($position);
            asort( $order );
            $objectList = array_map( function( $i ) use ( $objectList ) { return $objectList[$i]; }, array_keys( $order ) );
            // 'shared' is the top of the tree and holds rules as a device group does, but it is no object of type=device: its
            // row is added here, not when a filter asks for something else
            if( $context->util->objectsFilter === null )
                array_unshift( $objectList, $panorama );
        }
        // the places of the two trees that are a row of this report
        $listedPaths = array();
        foreach( $objectList as $object )
        {
            $place = $tree[spl_object_id($object)] ?? $dgTree[spl_object_id($object)] ?? null;
            if( $place !== null )
                $listedPaths[implode( "\0", $place['path'] )] = TRUE;
        }
        $headers = '<th>ID</th><th>name</th>';
        if( $addScm )
            $headers .= '<th>display_name</th>';
        if( $addPanorama )
            $headers .= '<th>managed-device</th><th>device-group</th><th>template-stack</th><th>template</th><th>log-collector</th><th>child-devicegroup</th>';
        if( $addScm )
            $headers .= '<th>type</th><th>parent</th><th>snippets</th><th>attached to</th><th>reached_devices</th><th>reached_devices_resolved</th><th>reached_devices_count</th>';

        if( $addWhereUsed )
            $headers .= '<th>where used</th>';
        if( $addUsedInLocation )
            $headers .= '<th>location used</th>';
        // at the end: the columns before keep their place
        if( $addScm )
            $headers .= '<th>folder_level</th><th>firewalls</th><th>firewalls_model</th><th>firewalls_software_version</th><th>path</th>';
        if( $panorama !== null )
            $headers .= '<th>parent</th><th>dg_level</th><th>path</th>';

        $count = 0;
        if( isset($context->objectList) )
        {
            foreach( $objectList as $object )
            {
                $count++;

                /** @var Tag $object */
                if( $count % 2 == 1 )
                    $lines .= "<tr>\n";
                else
                    $lines .= "<tr bgcolor=\"#DDDDDD\">";

                $lines .= $context->encloseFunction( (string)$count );

                #$lines .= $context->encloseFunction(PH::getLocationString($object));

                // a place in the folder tree: indented for the eye only, the text of the cell is the name. One step for
                // each place above it that is a row of this report: a list of firewalls only is not indented
                $place = $tree[spl_object_id($object)] ?? $dgTree[spl_object_id($object)] ?? null;
                $indent = 0;
                if( $place !== null )
                    for( $n = count( $place['path'] ) - 1; $n > 0; $n-- )
                        if( isset( $listedPaths[implode( "\0", array_slice( $place['path'], 0, $n ) )] ) )
                            $indent++;
                if( $indent > 0 )
                    $lines .= '<td style="white-space: nowrap"><span style="padding-left: ' . ( 1.5 * $indent ) . 'em">' . PH::panosphp_htmlspecialchars( $object->name() ) . '</span></td>';
                else
                    $lines .= $context->encloseFunction( $object === $panorama ? 'shared' : $object->name() );
                if( $addScm )
                    $lines .= $context->encloseFunction( in_array( get_class($object), $scmClasses, TRUE ) ? SCMCommon::screenName( $object ) : '---' );


                if( $object === $panorama && $panorama !== null )
                {
                    // the device groups of the top level only: the ones below them stand in the tree
                    $names = array();
                    foreach( $dgTree as $dg )
                        if( count($dg['path']) == 2 )
                            $names[] = $dg['path'][1];
                    foreach( array( '---', '-SELF-', '---', '---', '[log-collector]', $names ) as $cell )
                        $lines .= $context->encloseFunction( $cell );
                }
                elseif( get_class($object) == "ManagedDevice" )
                {
                    //serial
                    $lines .= $context->encloseFunction( "-SELF-" );

                    //dg
                    $refTextArray = array();
                    foreach( $object->getReferences() as $ref )
                    {
                        if( get_class($ref) == "DeviceGroup" )
                        {
                            $devicesInGroup = $ref->getDevicesInGroup();
                            $vsysName = array();
                            if( !isset( array_keys($devicesInGroup[$object->name()]['vsyslist'])[0] ) )
                                $refTextArray[] = $ref->_PANC_shortName()." [vsys1]";
                            foreach( $devicesInGroup[$object->name()]['vsyslist'] as $vsysName )
                            {
                                $refTextArray[] = $ref->_PANC_shortName()." [".$vsysName."]";
                            }
                        }

                    }
                    $lines .= $context->encloseFunction($refTextArray);


                    //t-stack
                    $tmp_stack = array();
                    $tmp_template = array();

                    $templateStack_string = $object->getTemplateStack();
                    if( $templateStack_string !== null )
                        $tmp_stack[$templateStack_string] = $templateStack_string;

                    /* @var PanoramaConf $panoramaConf */
                    $panoramaConf = $object->owner->owner;
                    $tstack_obj = $panoramaConf->findTemplateStack( $templateStack_string );
                    if( $tstack_obj !== null )
                    {
                        foreach( array_values($tstack_obj->templates) as $prio => $template_obj )
                        {
                            /* @var Template $template_obj */
                            $all_vsys = $template_obj->deviceConfiguration->getVirtualSystems();
                            $vsys_name = array();
                            if( empty($all_vsys) )
                                $vsys_name[] = "----";
                            foreach( $all_vsys as $vsys_obj )
                            {
                                $vsys_name[ $vsys_obj->name() ] = $vsys_obj->name();
                            }
                            //priority in the stack: 1 = first template of the configuration = highest priority
                            $tmp_template[$template_obj->name()] = ($prio + 1).": ".$template_obj->name()." [".implode(",", $vsys_name)."]";
                        }
                    }
                    $lines .= $context->encloseFunction( $tmp_stack );
                    //template
                    $lines .= $context->encloseFunction($tmp_template );
                    //log-collect
                    $lines .= $context->encloseFunction("[log-collector]");
                    //child-devicegroups
                    $lines .= $context->encloseFunction("---");
                }
                elseif( get_class($object) == "DeviceGroup" )
                {
                    $devicesInGroup = $object->getDevicesInGroup();
                    //serial
                    $tmp_string = array();
                    foreach( $object->getDevicesInGroup() as $key => $device )
                    {
                        if( isset($device['vsyslist']) )
                        {
                            if( !empty($device['vsyslist']) )
                            {
                                foreach( $device['vsyslist'] as $vsys => $vsys_name )
                                    $tmp_string[] = $key." [".$vsys_name."]";
                            }
                            else
                                $tmp_string[] = $key." [vsys1]";
                        }
                        else
                            $tmp_string[] = $key." [vsys1]";
                    }

                    $lines .= $context->encloseFunction($tmp_string);

                    //dg
                    $lines .= $context->encloseFunction( "-SELF-" );

                    //t-stack
                    $tmp_stack = array();
                    $tmp_template = array();
                    foreach( $object->getDevicesInGroup() as $key => $device )
                    {
                        $managedFirewall = $object->owner->managedFirewallsStore->find($key);
                        // a device of the device-group that is not a managed device of this configuration (prepared
                        // or cut configuration): no template stack - before: PHP fatal error
                        if( $managedFirewall === null )
                            continue;
                        $templateStack_string = $managedFirewall->getTemplateStack();
                        if( $templateStack_string !== null )
                            $tmp_stack[$templateStack_string] = $templateStack_string;

                        /* @var PanoramaConf $panoramaConf */
                        $panoramaConf = $object->owner;
                        $tstack_obj = $panoramaConf->findTemplateStack( $templateStack_string );
                        if( $tstack_obj !== null )
                        {
                            foreach( array_values($tstack_obj->templates) as $prio => $template_obj )
                            {
                                /* @var Template $template_obj */
                                $all_vsys = $template_obj->deviceConfiguration->getVirtualSystems();
                                $vsys_name = array();
                                if( empty($all_vsys) )
                                    $vsys_name[] = "----";
                                foreach( $all_vsys as $vsys_obj )
                                {
                                    $vsys_name[ $vsys_obj->name() ] = $vsys_obj->name();
                                }
                                //priority in the stack: 1 = first template of the configuration = highest priority
                                $tmp_template[$template_obj->name()] = ($prio + 1).": ".$template_obj->name()." [".implode(",", $vsys_name)."]";
                            }
                        }
                    }
                    $lines .= $context->encloseFunction($tmp_stack);
                    //template
                    $lines .= $context->encloseFunction($tmp_template );
                    //log-collect
                    $lines .= $context->encloseFunction("[log-collector]");
                    //child-devicegroups
                    $tmp_childDG_array = array();
                    foreach( $object->childDeviceGroups(true) as $childDeviceGroup )
                    {
                        $tmp_childDG_array[$childDeviceGroup->name()] = $childDeviceGroup->name();
                    }
                    $lines .= $context->encloseFunction($tmp_childDG_array);

                }
                elseif( get_class($object) == "TemplateStack" )
                {
                    //serial
                    $tmp_serial = array();
                    $tmp_devicegroups = array();
                    foreach( $object->FirewallsSerials as $serial => $managedFirewall )
                    {
                        /* @var ManagedDevice $managedFirewall */
                        if( $managedFirewall !== null )
                        {
                            $tmp_serial[] = $serial;
                            foreach( $managedFirewall->getDeviceGroup() as $deviceGroup )
                            {
                                $tmp_devicegroups[$deviceGroup] = $deviceGroup;
                            }
                        }

                    }
                    $lines .= $context->encloseFunction($tmp_serial );

                    //dg

                    $lines .= $context->encloseFunction($tmp_devicegroups);

                    //t-stack
                    $lines .= $context->encloseFunction( "-SELF-" );

                    $tmp_template = array();
                    foreach( array_values($object->templates) as $prio => $template_obj )
                    {
                        /* @var Template $template_obj */
                        $all_vsys = $template_obj->deviceConfiguration->getVirtualSystems();
                        $vsys_name = array();
                        if( empty($all_vsys) )
                            $vsys_name[] = "----";
                        foreach( $all_vsys as $vsys_obj )
                        {
                            $vsys_name[ $vsys_obj->name() ] = $vsys_obj->name();
                        }
                        //priority in the stack: 1 = first template of the configuration = highest priority
                        $tmp_template[$template_obj->name()] = ($prio + 1).": ".$template_obj->name()." [".implode(",", $vsys_name)."]";
                    }

                    //template
                    $lines .= $context->encloseFunction($tmp_template );
                    
                    //log-collect
                    $lines .= $context->encloseFunction("[log-collector]");
                    //child-devicegroups
                    $lines .= $context->encloseFunction("---");
                }
                elseif( get_class($object) == "Template" )
                {
                    $refTextArray = array();
                    $tmp_serial = array();
                    $tmp_devicegroups = array();
                    foreach( $object->getReferences() as $ref )
                    {
                        if( get_class($ref) == "TemplateStack" )
                        {
                            $refTextArray[$ref->name()] = $ref->name();

                            foreach( $ref->FirewallsSerials as $serial => $managedFirewall )
                            {
                                /* @var ManagedDevice $managedFirewall */
                                if( $managedFirewall !== null )
                                {
                                    $tmp_serial[] = $serial;
                                    $deviceGroups = $managedFirewall->getDeviceGroup();
                                    if( !empty( $deviceGroups ) )
                                    {
                                        foreach( $deviceGroups as $deviceGroup )
                                            $tmp_devicegroups[$deviceGroup] = $deviceGroup;
                                    }

                                }
                            }
                        }
                    }

                    //serial
                    $lines .= $context->encloseFunction( $tmp_serial );
                    //dg
                    $lines .= $context->encloseFunction( $tmp_devicegroups );

                    //t-stack
                    $lines .= $context->encloseFunction( $refTextArray );
                    //template
                    $lines .= $context->encloseFunction("-SELF-" );
                    //log-collect
                    $lines .= $context->encloseFunction("[log-collector]");
                    //child-devicegroups
                    $lines .= $context->encloseFunction("---");
                }
                elseif( get_class($object) == "LogCollectorGroup" )
                {
                    //serial
                    $lines .= $context->encloseFunction("[serial]");
                    //dg
                    $lines .= $context->encloseFunction("[DG]");
                    //t-stack
                    $lines .= $context->encloseFunction("[t-stack]");
                    //template
                    $lines .= $context->encloseFunction("[template]");
                    //log-collect
                    $lines .= $context->encloseFunction("-SELF-" );
                    //child-devicegroups
                    $lines .= $context->encloseFunction("---");
                }
                elseif( $addPanorama && in_array( get_class($object), $scmClasses, TRUE ) )
                {
                    for( $i = 0; $i < 6; $i++ )
                        $lines .= $context->encloseFunction("---");
                }

                if( $addScm )
                {
                    $isScm = in_array( get_class($object), $scmClasses, TRUE );
                    $isSnippet = get_class($object) == "Snippet";
                    $types = array( 'Container' => 'folder', 'DeviceCloud' => 'prisma access', 'DeviceOnPrem' => 'firewall', 'ManagedDevice' => 'managed-device' );
                    $type = $isSnippet ? $snippetType( $object ) : ( $types[get_class($object)] ?? get_class($object) );
                    $lines .= $context->encloseFunction( $type );

                    $parent = $isScm && !$isSnippet ? ( $object->parentContainer ?? null ) : null;
                    $lines .= $context->encloseFunction( is_object($parent) ? $parent->name() : '---' );

                    $names = $isScm && !$isSnippet && method_exists( $object, 'getAttachedSnippetNames' ) ? array_values( $object->getAttachedSnippetNames() ) : array();
                    // the predefined objects: attached to 'All' in memory only, not by the tenant
                    $names = array_values( array_diff( $names, array( 'predefined-snippet' ) ) );
                    $lines .= $context->encloseFunction( count($names) == 0 ? '---' : $names );

                    if( $isSnippet && $object->name() == 'predefined-snippet' )
                        $names = array( 'available everywhere' );
                    else
                        $names = $isSnippet ? array_map( 'strval', array_keys( ReachedDevices::placesOfSnippet($object) ) ) : array();
                    $lines .= $context->encloseFunction( count($names) == 0 ? '---' : $names );

                    $reached = $isScm ? ReachedDevices::ofLocation($object) : array();
                    $lines .= $context->encloseFunction( count($reached) == 0 ? '---' : ReachedDevices::names($reached) );
                    $lines .= $context->encloseFunction( count($reached) == 0 ? '---' : ReachedDevices::screenNames($reached) );
                    $lines .= $context->encloseFunction( $isScm ? (string)count($reached) : '---' );
                }

                if( $addWhereUsed )
                {
                    if( get_class($object) !== "DeviceGroup" && method_exists( $object, 'getReferences' ) )
                    {
                        $refTextArray = array();
                        foreach( $object->getReferences() as $ref )
                            $refTextArray[] = $ref->_PANC_shortName()." [".get_class($ref)."]";

                        $lines .= $context->encloseFunction($refTextArray);
                    }
                    else
                        $lines .= $context->encloseFunction("");
                }
                if( $addUsedInLocation )
                {
                    if( get_class($object) !== "DeviceGroup" && method_exists( $object, 'getReferences' ) )
                    {
                        $refTextArray = PH::locationsOfUse( $object );

                        $lines .= $context->encloseFunction($refTextArray);
                    }
                    else
                        $lines .= $context->encloseFunction("");
                }
                if( $addScm )
                {
                    $lines .= $context->encloseFunction( isset( $place['folder_level'] ) ? (string)$place['folder_level'] : '---' );
                    // line for line the same firewall
                    $firewalls = array( array(), array(), array() );
                    foreach( $place['firewalls'] ?? array() as $firewall )
                    {
                        $host = SCMCommon::displayName( $firewall );
                        $firewalls[0][] = $host === null ? $firewall->name() : $host . ' (' . $firewall->name() . ')';
                        $firewalls[1][] = SCMCommon::firewallModel( $firewall ) ?? '---';
                        $firewalls[2][] = SCMCommon::firewallSoftwareVersion( $firewall ) ?? '---';
                    }
                    foreach( $firewalls as $cell )
                        $lines .= $context->encloseFunction( count($cell) == 0 ? '---' : $cell );
                    $lines .= $context->encloseFunction( $place === null ? '---' : implode( ' > ', $place['path'] ) );
                }
                if( $panorama !== null )
                {
                    $path = $place['path'] ?? array();
                    $lines .= $context->encloseFunction( count($path) > 1 ? $path[count($path) - 2] : '---' );
                    // shared is no level: 1 to 4 as Panorama counts its device groups ( the filter level counts shared as 1 )
                    $lines .= $context->encloseFunction( count($path) > 1 ? (string)( count($path) - 1 ) : '---' );
                    $lines .= $context->encloseFunction( count($path) > 0 ? implode( ' > ', $path ) : '---' );
                }

                $lines .= "</tr>\n";
            }
        }

        require_once dirname(__FILE__) . '/../lib/ExportToHtmlHelper.php';
        // the columns a kind of device can never fill
        $firewalls = array( 'firewalls', 'firewalls_model', 'firewalls_software_version' );
        $columnsOfKind = array(
            'Container' => array( 'attached to' ),
            'DeviceCloud' => array_merge( array( 'attached to', 'folder_level' ), $firewalls ),
            'DeviceOnPrem' => array( 'attached to', 'folder_level' ),
            'Snippet' => array_merge( array( 'parent', 'snippets', 'folder_level', 'path' ), $firewalls ),
            'ManagedDevice' => array( 'child-devicegroup' ), 'TemplateStack' => array( 'child-devicegroup' ),
            'Template' => array( 'child-devicegroup' ), 'LogCollectorGroup' => array( 'child-devicegroup' ) );
        $perKind = array();
        foreach( $objectList as $object )
            $perKind[get_class($object)] = $columnsOfKind[get_class($object)] ?? array();
        ExportToHtmlHelper::writeHtmlExport($filename, $headers, $lines, '', ExportToHtmlHelper::neverApply( $perKind ));
    },
    'args' => array('filename' => array('type' => 'string', 'default' => '*nodefault*'),
        'additionalFields' =>
            array('type' => 'pipeSeparatedList',
                'subtype' => 'string',
                'default' => '*NONE*',
                'choices' => array('WhereUsed', 'UsedInLocation'),
                'help' =>
                    "Panorama, device groups: the rows are in the order of the device group tree, by name, the names indented; the first row is 'shared' (not with a filter). At the end parent, dg_level (top device group = 1, the one below it 2, …; shared: ---; the filter level counts shared as 1, so it is one higher) and path.\n" .
                    "SCM / Prisma Access (devicetype=container / snippet / devicecloud / deviceonprem): columns of their own instead of the Panorama ones: display_name (the name Strata Cloud Manager shows: Global for All, All Firewalls for ngfw-shared, GlobalProtect for Mobile Users, the host name of a firewall; name stays the name of the API, for filters and commands), type, parent, snippets, attached to, reached_devices (the firewalls / Prisma Access deployments that get the configuration; a deployment that is not set up is left out; it is marked '(not known)' when the configuration does not say it), reached_devices_resolved (the same lines with the host name of a firewall and the name SCM shows for a deployment: GlobalProtect for Mobile Users) and reached_devices_count; at the end folder_level (ngfw-shared = 0, a folder in it 1, …), firewalls (host name and serial number of the firewalls directly in the folder), firewalls_model and firewalls_software_version (line for line; '---': not known) and path. The rows are in the order of the folder tree as Strata Cloud Manager shows it (Prisma Access first, the firewalls of a folder by host name, folders by name), the names indented; devicetype=container,devicecloud,deviceonprem shows the deployments and firewalls below their folder, 'filter=!(folder is.not.deployed)' leaves out the deployments that are not set up. Snippets are sorted by type ( snippet, snippet (predefined), snippet (readonly) ), then by name.\n" .
                    "pipe(|) separated list of additional field to include in the report. The following is available:\n" .
                    "  - WhereUsed : list places where object is used (rules, groups ...)\n" .
                    "  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n")
    )
);
DeviceCallContext::$supportedActions['exportToHtml'] = array_merge(DeviceCallContext::$supportedActions['exportToExcel'], array('name' => 'exportToHtml'));

DeviceCallContext::$supportedActions['template-add'] = array(
    'name' => 'template-add',
    'MainFunction' => function (DeviceCallContext $context) {

        /** @var TemplateStack $object */
        $object = $context->object;

        $pan = $context->subSystem;
        if( !$pan->isPanorama() )
            derr( "only supported on Panorama config" );

        if( get_class($object) == "TemplateStack" )
        {
            $templateName = $context->arguments['templateName'];
            $position = $context->arguments['position'];


            $template = $object->owner->findTemplate( $templateName );

            if( $template == null )
            {
                $string = "adding template '".$templateName."' because it is not found in this config";
                PH::ACTIONstatus( $context, "SKIPPED", $string );

                return null;
            }

            if( $context->isAPI )
                $object->API_addTemplate( $template, $position );
            else
                $object->addTemplate( $template, $position );
        }
        PH::print_stdout();
    },
    'args' => array(
        'templateName' => array('type' => 'string', 'default' => 'false'),
        'position' => array('type' => 'string', 'default' => 'bottom'),
    ),
);
/**
 * a variable set / removed: on a template, a template stack, a firewall of Panorama (its override in the template stack:
 * template-stack/devices/entry[serial]/variable) or a folder / snippet / device of SCM. On a template stack, serial=<serial>
 * is the override of that firewall. The value: $$comma$$ $$forwardslash$$ $$colon$$ … (PH::textAliases) for , / :
 */
DeviceCallContext::$supportedActions['variable-set'] = array(
    'name' => 'variable-set',
    'MainFunction' => function (DeviceCallContext $context) {
        if( $context->isAPI )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "not supported in API mode yet - offline configuration only" );
            return;
        }
        $object = $context->object;
        $name = $context->arguments['name'];
        $serial = $context->arguments['serial'] === '*nodefault*' ? null : $context->arguments['serial'];
        $holder = DeviceVariables::holder( $object, $serial, TRUE );
        if( $holder === null )
        {
            $string = "no variables here (" . get_class( $object ) . ( $object instanceof ManagedDevice ? " without template stack" : "" ) . ")";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $value = PH::textAliases( (string)$context->arguments['value'] );
        $desc = $context->arguments['description'] === '*nodefault*' ? null : PH::textAliases( (string)$context->arguments['description'] );
        try
        {
            DeviceVariables::set( $holder, $name, strtolower( $context->arguments['type'] ), $value, $desc );
        }
        catch( Exception $e )
        {
            PH::ACTIONstatus( $context, "SKIPPED", $e->getMessage() );
            return;
        }
        VariableUses::rebindFor( $object );
        $string = "variable '" . $name . "' [" . $context->arguments['type'] . "] = " . $value . " on " . get_class( $object ) . " '" . $object->name() . "'" . ( $serial !== null ? " for firewall " . $serial : "" );
        PH::ACTIONlog( $context, $string );
    },
    'args' => array(
        'name' => array('type' => 'string', 'default' => '*nodefault*'),
        'type' => array('type' => 'string', 'default' => 'ip-netmask'),
        'value' => array('type' => 'string', 'default' => '*nodefault*'),
        'serial' => array('type' => 'string', 'default' => '*nodefault*', 'help' => 'template stack: the variable of this firewall (override)'),
        'description' => array('type' => 'string', 'default' => '*nodefault*'),
    ),
);

/**
 * The variables a folder / device uses - SCM: its rules, groups, address objects, NAT, … and those of every place of its
 * chain (snippets, parent folders, 'All'); Panorama (firewall / template stack / template): the template configuration
 * of its chain (its stack, the templates of the stack) - with the value it gets (DeviceVariables::effective),
 * "UNDEFINED" when no place of its chain defines it; and the variables it gets but nothing of its chain uses.
 */
DeviceCallContext::$supportedActions['display-variable-check'] = array(
    'name' => 'display-variable-check',
    'MainFunction' => function( DeviceCallContext $context ) {
        $object = $context->object;
        if( !( $object instanceof Container || $object instanceof DeviceOnPrem || $object instanceof DeviceCloud || $object instanceof Snippet
            || $object instanceof ManagedDevice || $object instanceof TemplateStack || $object instanceof Template ) )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "variables of SCM folders / devices and Panorama templates / template stacks / firewalls only (" . get_class( $object ) . ")" );
            return;
        }
        $levels = VariableUses::chainOf( $object );
        $used = array();
        foreach( $levels as $level )
            foreach( VariableUses::usedAt( $level ) as $name => $objects )
                $used[$name][$level->name()] = ( $used[$name][$level->name()] ?? 0 ) + count( $objects );
        ksort( $used, SORT_NATURAL );
        $eff = DeviceVariables::effective( $object );

        $j = &PH::$JSON_TMP['sub']['object'][$object->name()]['variablecheck'];
        $j = array( 'used' => array(), 'unused' => array() );
        $undefined = 0;
        PH::print_stdout( $context->padding . "- variables used by " . get_class( $object ) . " '" . $object->name() . "': " . count( $used ) );
        foreach( $used as $name => $where )
        {
            $wh = array();
            foreach( $where as $l => $n )
                $wh[] = $l . " (" . $n . ")";
            if( isset( $eff[$name] ) )
                PH::print_stdout( $context->padding . "  " . $name . " [" . $eff[$name]['type'] . "] = " . $eff[$name]['value'] . "   (from " . $eff[$name]['from'] . ")   used in: " . implode( ', ', $wh ) );
            else
            {
                $undefined++;
                PH::print_stdout( $context->padding . "  " . $name . " = UNDEFINED   used in: " . implode( ', ', $wh ) );
            }
            $j['used'][$name] = array( 'value' => $eff[$name]['value'] ?? null, 'type' => $eff[$name]['type'] ?? null,
                'from' => $eff[$name]['from'] ?? null, 'undefined' => !isset( $eff[$name] ), 'usedin' => $where );
        }
        foreach( $eff as $name => $v )
            if( !isset( $used[$name] ) )
                $j['unused'][$name] = array( 'value' => $v['value'], 'type' => $v['type'], 'from' => $v['from'] );
        if( count( $j['unused'] ) )
            PH::print_stdout( $context->padding . "- variables it gets, not used by its chain: " . implode( ', ', array_keys( $j['unused'] ) ) );
        if( $undefined > 0 )
            PH::ACTIONstatus( $context, "WARNING", $undefined . " variable(s) used without a value for '" . $object->name() . "'" );
        unset( $j );
    },
);

DeviceCallContext::$supportedActions['variable-remove'] = array(
    'name' => 'variable-remove',
    'MainFunction' => function (DeviceCallContext $context) {
        if( $context->isAPI )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "not supported in API mode yet - offline configuration only" );
            return;
        }
        $object = $context->object;
        $name = $context->arguments['name'];
        $serial = $context->arguments['serial'] === '*nodefault*' ? null : $context->arguments['serial'];
        $holder = DeviceVariables::holder( $object, $serial );
        if( $holder === null || !DeviceVariables::remove( $holder, $name ) )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "variable '" . $name . "' is not set here" );
            return;
        }
        VariableUses::rebindFor( $object );
        PH::ACTIONlog( $context, "variable '" . $name . "' removed from " . get_class( $object ) . " '" . $object->name() . "'" . ( $serial !== null ? " for firewall " . $serial : "" ) );
    },
    'args' => array(
        'name' => array('type' => 'string', 'default' => '*nodefault*'),
        'serial' => array('type' => 'string', 'default' => '*nodefault*'),
    ),
);

DeviceCallContext::$supportedActions['template-remove'] = array(
    'name' => 'template-remove',
    'MainFunction' => function (DeviceCallContext $context) {

        /** @var TemplateStack $object */
        $object = $context->object;

        $pan = $context->subSystem;
        if( !$pan->isPanorama() )
            derr( "only supported on Panorama config" );

        if( get_class($object) == "TemplateStack" )
        {
            $templateName = $context->arguments['templateName'];
            $template = $object->owner->findTemplate( $templateName );
            if( $template === null || !in_array( $template, $object->templates, TRUE ) )
            {
                $string = "template '".$templateName."' is not in this template stack";
                PH::ACTIONstatus( $context, "SKIPPED", $string );
                return null;
            }

            $string = "template '".$templateName."' removed from TemplateStack '".$object->name()."'";
            PH::ACTIONlog( $context, $string );
            if( $context->isAPI )
                $object->API_removeTemplate( $template );
            else
                $object->removeTemplate( $template );
        }
        else
        {
            $string = "devicetype=templatestack missing";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
        }
    },
    'args' => array(
        'templateName' => array('type' => 'string', 'default' => 'false'),
    ),
);

DeviceCallContext::$supportedActions['AddressStore-rewrite'] = array(
    'name' => 'addressstore-rewrite',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {

        /** @var DeviceGroup $object */
        $object = $context->object;

        $pan = $context->subSystem;
        if( !$pan->isPanorama() )
            derr( "only supported on Panorama config" );

        if( get_class($object) == "DeviceGroup" )
        {
            if( $context->first )
            {
                $object->owner->addressStore->rewriteAddressStoreXML();
                $object->owner->addressStore->rewriteAddressGroupStoreXML();
                $context->first = false;
            }

            $object->addressStore->rewriteAddressStoreXML();
            $object->addressStore->rewriteAddressGroupStoreXML();
        }

    }
  //rewriteAddressStoreXML()
);

DeviceCallContext::$supportedActions['exportInventoryToExcel'] = array(
    'name' => 'exportInventoryToExcel',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
        $context->fields = array();
        $context->device_array = array();
    },
    'MainFunction' => function (DeviceCallContext $context)
    {

        if( $context->first && get_class($context->object) == "ManagedDevice" )
        {
            $connector = findConnectorOrDie($context->object);
            $context->device_array = $connector->panorama_getAllFirewallsSerials();


            foreach( $context->device_array as $index => &$array )
            {
                foreach( $array as $key => $value )
                    $context->fields[$key] = $key;
            }


            foreach( $context->device_array as $index => &$array )
            {
                foreach( $context->fields as $key => $value )
                {
                    if( !isset( $array[$key] ) )
                        $array[$key] = "not set";
                }
            }
        }

    },
    'GlobalFinishFunction' => function (DeviceCallContext $context)
    {
        $content = "";
        if( get_class($context->object) == "ManagedDevice" )
        {
            $lines = '';

            $count = 0;
            if( !empty($context->device_array) )
            {
                foreach ($context->device_array as $device)
                {
                    $count++;

                    /** @var SecurityRule|NatRule $rule */
                    if ($count % 2 == 1)
                        $lines .= "<tr>\n";
                    else
                        $lines .= "<tr bgcolor=\"#DDDDDD\">";

                    foreach($context->fields as $fieldName => $fieldID )
                    {
                        // values of a device (API answer): as text, never as HTML
                        $lines .= "<td>".PH::panosphp_htmlspecialchars( (string)( $device[$fieldID] ?? '' ) )."</td>";
                    }
                    $lines .= "</tr>\n";
                }
            }

            $tableHeaders = '';
            foreach($context->fields as $fName => $value )
                $tableHeaders .= "<th>{$fName}</th>\n";

            require_once dirname(__FILE__) . '/../lib/ExportToHtmlHelper.php';
            $content = ExportToHtmlHelper::fileContent($context->arguments['filename'], $tableHeaders, $lines);
        }
        require_once dirname(__FILE__) . '/../lib/FilePutContents.php';
        FilePutContents::putContents($context->arguments['filename'], $content);
    },
    'args' => array(
        'filename' => array('type' => 'string', 'default' => '*nodefault*',
            'help' => "only usable with 'devicetype=manageddevice'"
        )
    )
);

/**
 * the firewalls (serials) of a device group and of every device group below it - on screen, as HTML table
 * (filename) and in the JSON output; hostname / model / IP / PAN-OS / connected only with a connector
 * (in=api://, or api-replay=), from the configuration alone they are '-'
 */
DeviceCallContext::$supportedActions['display-devicegroup-firewalls'] = array(
    'name' => 'display-devicegroup-firewalls',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->dgFirewallRows = array();
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $dg = $context->object;
        if( !( $dg instanceof DeviceGroup ) )
            return;

        $pathOf = function( DeviceGroup $g ) {
            $names = array_keys( $g->parentDeviceGroups() );
            if( ( $names[count( $names ) - 1] ?? '' ) !== 'shared' )
                $names[] = 'shared';
            return implode( ' > ', array_reverse( $names ) );
        };

        // the device group itself and every child device group (nested), each firewall with the group it is in
        $groups = array( $dg->name() => $dg ) + $dg->childDeviceGroups( TRUE );
        $store = $dg->owner->managedFirewallsStore ?? null;
        $rows = array();
        foreach( $groups as $g )
            foreach( $g->getDevicesInGroup() as $serial => $device )
            {
                $fw = $store !== null ? $store->find( (string)$serial ) : null;
                $text = function( $v ) { return ( $v === null || $v === '' ) ? '-' : (string)$v; };
                $rows[] = array(
                    'selected' => $dg->name(),
                    'devicegroup' => $g->name(),
                    'path' => $pathOf( $g ),
                    'serial' => (string)$serial,
                    'hostname' => $text( $fw->hostname ?? null ),
                    'model' => $text( $fw->model ?? null ),
                    'ip-address' => $text( $fw->mgmtIP ?? null ),
                    'sw-version' => $text( $fw->version ?? null ),
                    'connected' => ( $fw !== null && $fw->isConnected ) ? 'yes' : '-',
                    'vsys' => implode( ',', (array)( $device['vsyslist'] ?? array() ) ),
                );
            }
        usort( $rows, function( $a, $b ) { return strcmp( $a['path'], $b['path'] ) ?: strcmp( $a['serial'], $b['serial'] ); } );

        PH::print_stdout( $context->padding . "* DeviceGroup '" . $dg->name() . "' - " . count( $rows ) . " firewall(s) incl. child device groups:" );
        foreach( $rows as $r )
            PH::print_stdout( $context->padding . "  - " . $r['serial'] . "  " . $r['hostname'] . "  [" . $r['path'] . "]" . ( $r['vsys'] !== '' ? "  vsys: " . $r['vsys'] : '' ) );

        PH::$JSON_TMP['sub']['object'][$dg->name()]['name'] = $dg->name();
        PH::$JSON_TMP['sub']['object'][$dg->name()]['firewalls'] = $rows;
        foreach( $rows as $r )
            $context->dgFirewallRows[] = $r;
    },
    'GlobalFinishFunction' => function (DeviceCallContext $context) {
        $filename = $context->arguments['filename'];
        if( $filename === 'false' || $filename === '' )
            return;
        if( isset( $_SERVER['REQUEST_METHOD'] ) )
            $filename = "project/html/" . $filename;

        $fields = array( 'selected' => 'selected DG', 'devicegroup' => 'device group', 'path' => 'DG hierarchy', 'serial' => 'serial',
            'hostname' => 'hostname', 'model' => 'model', 'ip-address' => 'ip-address', 'sw-version' => 'sw-version', 'connected' => 'connected', 'vsys' => 'vsys' );
        $headers = '';
        foreach( $fields as $title )
            $headers .= "<th>" . $title . "</th>\n";
        $lines = '';
        foreach( $context->dgFirewallRows as $i => $r )
        {
            $lines .= ( $i % 2 == 0 ) ? "<tr>\n" : "<tr bgcolor=\"#DDDDDD\">";
            foreach( $fields as $key => $title )
                $lines .= "<td>" . PH::panosphp_htmlspecialchars( $r[$key] ) . "</td>";
            $lines .= "</tr>\n";
        }

        require_once dirname(__FILE__) . '/../lib/ExportToHtmlHelper.php';
        require_once dirname(__FILE__) . '/../lib/FilePutContents.php';
        FilePutContents::putContents( $filename, ExportToHtmlHelper::fileContent( $filename, $headers, $lines ) );
    },
    'args' => array(
        'filename' => array('type' => 'string', 'default' => 'false',
            'help' => "HTML table of the firewalls (optional, without: only on screen / JSON). Select the device group with devicetype=devicegroup 'filter=(name eq IDMZ)'"
        )
    )
);

DeviceCallContext::$supportedActions['exportLicenseToExcel'] = array(
    'name' => 'exportLicenseToExcel',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
        $context->fields = array();
        $context->device_array = array();
    },
    'MainFunction' => function (DeviceCallContext $context)
    {

        if( $context->first && get_class($context->object) == "ManagedDevice" )
        {
            $connector = findConnectorOrDie($context->object);
            $configRoot = $connector->sendOpRequest( '<request><batch><license><info></info></license></batch></request>' );



            $configRoot = DH::findFirstElement('result', $configRoot);
            if( $configRoot === FALSE )
                derr("<result> was not found", $configRoot);

            $configRoot = DH::findFirstElement('devices', $configRoot);
            if( $configRoot === FALSE )
                derr("<config> was not found", $configRoot);


#var_dump( $configRoot );

            foreach( $configRoot->childNodes as $entry )
            {
                if( $entry->nodeType != XML_ELEMENT_NODE )
                    continue;

                foreach( $entry->childNodes as $node )
                {
                    if( $node->nodeType != XML_ELEMENT_NODE )
                        continue;


                    if( $node->nodeName == "serial" ||  $node->nodeName == "serial-no" )
                    {
                        #print $node->nodeName." : ".$node->textContent."\n";
                        $serial_no = $node->textContent;
                        $context->device_array[ $serial_no ][ $node->nodeName ] = $serial_no;
                    }
                    else
                    {
                        #print $node->nodeName." : ".$node->textContent."\n";
                        $tmp_node = $node->textContent;
                        #$tmp_key = $tmp_node;
                        $tmp_key = $serial_no;
                        $context->device_array[ $tmp_key ][ $node->nodeName ] = $tmp_node;

                        if( $node->childNodes->length > 1 )
                        {
                            foreach( $node->childNodes as $child )
                            {
                                if( $node->nodeType != XML_ELEMENT_NODE )
                                    continue;


                                if( $child->nodeName == "entry" )
                                {
                                    $tmp_node = $child->textContent;
                                    $context->device_array[ $tmp_key ][ $child->getAttribute('name') ] = $tmp_node;
                                }
                            }
                        }
                    }
                }
            }

            foreach( $context->device_array as $index => &$array )
            {
                foreach( $array as $key => $value )
                    $context->fields[$key] = $key;
            }


            foreach( $context->device_array as $index => &$array )
            {
                foreach( $context->fields as $key => $value )
                {
                    if( !isset( $array[$key] ) )
                        $array[$key] = "- - - - -";
                }
            }
        }
    },
    'GlobalFinishFunction' => function (DeviceCallContext $context)
    {
        $content = "";
        if( get_class($context->object) == "ManagedDevice" )
        {
            $lines = '';

            $count = 0;
            if( !empty($context->device_array) )
            {
                foreach ($context->device_array as $device)
                {
                    $count++;

                    /** @var SecurityRule|NatRule $rule */
                    if ($count % 2 == 1)
                        $lines .= "<tr>\n";
                    else
                        $lines .= "<tr bgcolor=\"#DDDDDD\">";

                    foreach($context->fields as $fieldName => $fieldID )
                    {
                        // values of a device (API answer): as text, never as HTML
                        $lines .= "<td>".PH::panosphp_htmlspecialchars( (string)( $device[$fieldID] ?? '' ) )."</td>";
                    }

                    $lines .= "</tr>\n";
                }
            }


            $tableHeaders = '';
            foreach($context->fields as $fName => $value )
                $tableHeaders .= "<th>{$fName}</th>\n";

            require_once dirname(__FILE__) . '/../lib/ExportToHtmlHelper.php';
            $content = ExportToHtmlHelper::fileContent($context->arguments['filename'], $tableHeaders, $lines);
        }

        require_once dirname(__FILE__) . '/../lib/FilePutContents.php';
        FilePutContents::putContents($context->arguments['filename'], $content);
    },
    'args' => array(
        'filename' => array('type' => 'string', 'default' => '*nodefault*',
        'help' => "only usable with 'devicetype=manageddevice'"
        )
    )
);

DeviceCallContext::$supportedActions['display-shadowrule'] = array(
    'name' => 'display-shadowrule',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;

        if( !$context->isAPI )
            derr( "API mode needed for actions=display-shadowrule" );

        $context->jsonArray = array();

        $context->fields = array(
            'location' => 'location',
            'rulebase' => 'rulebase',
            'type' => 'type',
            'name' => 'name',
            'tag' => 'tags',
            'from' => 'from',
            'to' => 'to',
            'src_negated' => 'source_negated',
            'src' => 'source',
            'dst_negated' => 'destination_negated',
            'dst' => 'destination',
            'service' => 'service',
            'application' => 'application',
            'action' => 'action',
            'security' => 'security-profile',
            'disabled' => 'disabled',
            'src user' => 'src-user',
            'log start' => 'log_start',
            'log end' => 'log_end',
            'log prof' => 'log_profile',
            'log prof name' => 'log_profile_name',
            'snat type' => 'snat_type',
            'snat_address' => 'snat_address',
            'dnat_host' => 'dnat_host',
            'description' => 'description',
            'schedule' => 'schedule',
            'target' => 'target'
        );

        $actionProperties = "exportToExcel";
        $arguments = "";
        $context->ruleContext = new RuleCallContext( $actionProperties, $arguments);
    },
    'MainFunction' => function (DeviceCallContext $context)
    {
        $object = $context->object;
        $classtype = get_class($object);

        $sub_name = $object->name();
        $shadowArray = array();
        if( $classtype == "VirtualSystem" )
        {
            if( $context->object->version < 91 )
                derr( "PAN-OS >= 9.1 is needed for display-shadowrule", null, false );

            $type = "vsys";
            $type_name = $object->name();
            $countInfo = "<" . $type . ">" . $type_name . "</" . $type . ">";

            $shadowArray = $context->connector->getShadowInfo($countInfo, false);
        }
        elseif( $classtype == "ManagedDevice" )
        {
            if( $object->isConnected )
            {
                #if( $context->object->version < 91 )
                #    derr( "PAN-OS >= 9.1 is needed for display-shadowrule", null, false );

                $type = "device-serial";
                $type_name = $object->name();
                $countInfo = "<" . $type . ">" . $type_name . "</" . $type . ">";

                $shadowArray = $context->connector->getShadowInfo($countInfo, true, "", true);
            }
        }
        elseif( $classtype == "DeviceGroup" )
        {
            if( $context->object->version < 91 )
                derr( "PAN-OS >= 9.1 is needed for display-shadowrule", null, false );

            /** @var DeviceGroup $object */
            $devices = $object->getDevicesInGroup();

            $shadowArray = array();
            foreach( $devices as $serial => $device )
            {
                $managedDevice = $object->owner->managedFirewallsStore->find( $serial );
                if( $managedDevice->isConnected )
                {
                    $type = "device-serial";
                    $type_name = $managedDevice->name();
                    $sub_name .= "-".$type_name;
                    $countInfo = "<" . $type . ">" . $type_name . "</" . $type . ">";

                    $shadowArray2 = $context->connector->getShadowInfo($countInfo, true, $object->name() );
                    $shadowArray = array_merge( $shadowArray, $shadowArray2 );
                }
            }
            //try to only use active device / skip passive FW
        }


        $jsonArray = array();
        $orig_sub_name = $sub_name;
        foreach( $shadowArray as $name => $array )
        {
            foreach( $array as $ruletype => $entries )
            {
                $sub_name = $orig_sub_name;

                if( $ruletype == 'security'  || $ruletype == "security-rule" )
                    $ruletype = "securityRules";
                elseif( $ruletype == 'nat'  || $ruletype == "nat-rule" )
                    $ruletype = "natRules";
                elseif( $ruletype == 'decryption' || $ruletype == "ssl-rule" )
                    $ruletype = "decryptionRules";
                else
                {
                    mwarning( "bugfix needed for type: ".$ruletype, null, false );
                    $ruletype = "securityRules";
                }


                if( $classtype == "ManagedDevice" )
                {
                    $subName = "DG";
                    PH::print_stdout( "     ** ".$subName.": " . $name );
                    $sub_name .= "-".$name;
                }

                foreach( $entries as $key => $item  )
                {
                    $rule = null;

                    $origName = $name;
                    //uid: $key -> search rule name for uid
                    if( $classtype == "ManagedDevice" )
                    {
                        /** @var PanoramaConf $pan */
                        $pan = $object->owner->owner;

                        /** @var DeviceGroup $sub */
                        $sub = $pan->findDeviceGroup($name);
                        $rule = $sub->$ruletype->findByUUID( $key );
                        $ownerDG = $name;

                        while( $rule === null )
                        {
                            $sub = $sub->parentDeviceGroup;
                            if( $sub !== null )
                            {
                                $rule = $sub->$ruletype->findByUUID( $key );
                                $ownerDG = $sub->name();
                            }
                            else
                            {
                                $rule = $pan->$ruletype->findByUUID( $key );
                                $ownerDG = "shared";
                                if( $rule === null )
                                    break;
                            }
                        }
                    }
                    elseif( $classtype == "VirtualSystem" )
                    {
                        /** @var PANConf $pan */
                        $pan = $object->owner;

                        /** @var VirtualSystem $sub */
                        $sub = $pan->findVirtualSystem( $name );
                        $rule = $sub->$ruletype->findByUUID( $key );
                        $ownerDG = $name;

                        if( $rule === null )
                        {
                            $ruleArray = $sub->$ruletype->resultingRuleSet();
                            foreach( $ruleArray as $ruleSingle )
                            {
                                /** @var SecurityRule $ruleSingle */
                                if( $ruleSingle->uuid() === $key )
                                {
                                    $rule = $ruleSingle;
                                    $ownerDG = "panoramaPushedConfig";
                                }
                            }
                        }
                    }
                    elseif( $classtype == "DeviceGroup" )
                    {
                        /** @var PanoramaConf $pan */
                        $pan = $object->owner;

                        $rule = $object->$ruletype->findByUUID( $key );
                        $sub = $object;
                        $ownerDG = $sub->name();

                        while( $rule === null )
                        {
                            $sub = $sub->parentDeviceGroup;
                            if( $sub !== null )
                            {
                                $rule = $sub->$ruletype->findByUUID( $key );
                                $ownerDG = $sub->name();
                            }
                            else
                            {
                                $rule = $pan->$ruletype->findByUUID( $key );
                                $ownerDG = "shared";
                                if( $rule === null )
                                    break;
                            }
                        }
                    }

                    PH::print_stdout();
                    if( $rule !== null )
                    {
                        PH::print_stdout( "        * RULE of type ".$ruletype.": '" . $rule->name(). "' owner: '".$ownerDG."' shadows rule: " );
                        $tmpName = $rule->name();
                        $jsonArray[$ruletype][$tmpName]['rule'] = $rule;
                    }

                    else
                    {
                        PH::print_stdout( "        * RULE of type ".$ruletype.": '" . $key."'" );
                        $tmpName = $key;
                        $jsonArray[$ruletype][$tmpName]['rule'] = $key;
                    }


                    foreach( $item as $shadow )
                    {
                        if( $classtype == "VirtualSystem" )
                            $shadow2 = PH::find_string_between( $shadow, " shadows rule '", "'.");
                        else
                            $shadow2 = PH::find_string_between( $shadow, " shadows '", "'.");


                        if( $classtype == "ManagedDevice" )
                        {
                            $sub = $pan->findDeviceGroup($ownerDG);
                            $shadowedRuleObj = $sub->$ruletype->find( $shadow2 );
                            while( $shadowedRuleObj === null )
                            {
                                $sub = $sub->parentDeviceGroup;
                                if( $sub !== null )
                                {
                                    $shadowedRuleObj = $sub->$ruletype->find( $shadow2 );
                                }
                                else
                                {
                                    $shadowedRuleObj = $pan->$ruletype->find( $shadow2 );
                                    if( $shadowedRuleObj === null )
                                        break;
                                }
                            }
                        }
                        elseif( $classtype == "VirtualSystem" )
                        {
                            if( $ownerDG === "panoramaPushedConfig" )
                            {
                                derr( "shadow Rule check on FW with panoramaPushedConfig is not implemented", null, FALSE );
                            }
                            else
                                $sub = $pan->findVirtualSystem( $ownerDG );

                            $shadowedRuleObj = $sub->$ruletype->find( $shadow2 );
                            if( $shadowedRuleObj === null )
                            {
                                $ruleArray = $sub->$ruletype->resultingRuleSet();
                                foreach( $ruleArray as $ruleSingle )
                                {
                                    /** @var SecurityRule $ruleSingle */
                                    if( $ruleSingle->name() === $shadow2 )
                                        $shadowedRuleObj = $ruleSingle;
                                }
                            }
                        }
                        elseif( $classtype == "DeviceGroup" )
                        {
                            /** @var PanoramaConf $pan */
                            $pan = $object->owner;
                            $sub = $object;

                            $shadowedRuleObj = $sub->$ruletype->find( $shadow2 );
                            while( $shadowedRuleObj === null )
                            {
                                $sub = $sub->parentDeviceGroup;
                                if( $sub !== null )
                                    $shadowedRuleObj = $sub->$ruletype->find( $shadow2 );
                                else
                                {
                                    $shadowedRuleObj = $pan->$ruletype->find( $shadow2 );
                                    if( $shadowedRuleObj === null )
                                        break;
                                }
                            }
                        }


                        if( $shadowedRuleObj !== null )
                        {
                            $jsonArray[$ruletype][$tmpName]['shadow'][] = $shadowedRuleObj;
                            PH::print_stdout( "          - '" . $shadowedRuleObj->name()."'" );
                        }
                        else
                        {
                            $jsonArray[$ruletype][$tmpName]['shadow'][] = $shadow2;
                            PH::print_stdout( "          - '" . $shadow2."'" );
                        }
                    }
                }

                if( $classtype == "ManagedDevice" )
                {
                    PH::$JSON_TMP['sub'] = $jsonArray;
                    $context->jsonArray[$sub_name] = $jsonArray;
                }
            }
        }

        if( $classtype !== "ManagedDevice" )
        {
            PH::$JSON_TMP['sub'] = $jsonArray;
            $context->jsonArray[$sub_name] = $jsonArray;
        }

    },
    'GlobalFinishFunction' => function (DeviceCallContext $context) {
            $filename = $context->arguments['exportToExcel'];
            if( $filename !== "*nodefault*" )
            {
                if( isset( $_SERVER['REQUEST_METHOD'] ) )
                    $filename = "project/html/".$filename;

                $lines = '';

                $headers = '<th>sub</th><th>ruletype</th>';
                foreach( $context->fields as $fieldName => $fieldID )
                    $headers .= '<th>'.$fieldID.'</th>';

                $count = 0;

                    foreach( $context->jsonArray as $subtype => $sub )
                    {
                        foreach( $sub as $keyruletype => $ruletype )
                        {
                            foreach( $ruletype as $keyrule => $rule )
                            {
                                $count++;

                                /** @var Tag $object */
                                if( $count % 2 == 1 )
                                    $lines .= "<tr>\n";
                                else
                                    $lines .= "<tr bgcolor=\"#DDDDDD\">";

                                #$lines .= $context->encloseFunction(PH::getLocationString($object));

                                $lines .= $context->encloseFunction( strval($subtype) );
                                $lines .= $context->encloseFunction( strval($keyruletype) ) ;


                                if( is_object( $rule['rule'] ) )
                                {
                                    $line = "";
                                    foreach( $context->fields as $fieldName => $fieldID )
                                        $line .= $context->ruleContext->ruleFieldHtmlExport($rule['rule'], $fieldID);
                                    #$lines .= $context->encloseFunction( $line );
                                    $lines .= $line;

                                    #$lines .= $context->encloseFunction( $rule['rule']->name() );
                                }
                                else
                                    $lines .= $context->encloseFunction( $rule['rule'] );

                                $lines .= "</tr>\n";

                                $shadowRuleString = array();
                                foreach( $rule['shadow'] as $keyl => $ruleItem )
                                {
                                    if( $count % 2 == 1 )
                                        $lines .= "<tr>\n";
                                    else
                                        $lines .= "<tr bgcolor=\"#DDDDDD\">";

                                    $lines .= $context->encloseFunction( "---" );
                                    $lines .= $context->encloseFunction( "shadowed" ) ;



                                    if( is_object( $ruleItem ) )
                                    {
                                        $line = "";
                                        foreach( $context->fields as $fieldName => $fieldID )
                                            $line .= $context->ruleContext->ruleFieldHtmlExport($ruleItem, $fieldID);
                                        #$lines .= $context->encloseFunction( $line );
                                        $lines .= $line;

                                        #$lines .= $context->encloseFunction( $ruleItem->name() );
                                    }

                                    else
                                        $lines .= $context->encloseFunction( strval($ruleItem) );

                                    $lines .= "</tr>\n";
                                }



                            }
                        }
                    }


                require_once dirname(__FILE__) . '/../lib/ExportToHtmlHelper.php';
                ExportToHtmlHelper::writeHtmlExport($filename, $headers, $lines);
            }
    },
    'args' => array(
        'exportToExcel' => array('type' => 'string', 'default' => '*nodefault*', 'help' => "define an argument with filename to also store shadow rule to an excel/html speardsheet file",
    )
)
);

DeviceCallContext::$supportedActions['geoIP-check'] = array(
    'name' => 'geoIP-check',
    'GlobalInitFunction' => function (DeviceCallContext $context) {


        if( $context->subSystem->isPanorama() )
        {
            derr( "this action can be only run against PAN-OS FW", null, false );
        }

        $geoip = str_pad("geoIP JSON: ", 15) ."----------";
        $panos_geoip = str_pad("PAN-OS: ", 15) ."----------";

        $prefix = $context->arguments['checkIP'];

        if( filter_var($prefix, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) )
        {
            $filename = "ipv6";
            $prefixArray = explode(':', $prefix);
            $pattern = '/^' . $prefixArray[0] . ':' . $prefixArray[1] . ':/';
        }
        elseif( filter_var($prefix, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) )
        {
            $filename = "ipv4";
            $prefixArray = explode('.', $prefix);
            $pattern = '/^' . $prefixArray[0] . './';
        }
        else
            derr("not a valid IP: " . $prefix);


        $filepath = PH::geoipPath()."/data/";
        $file = $filepath."RegionCC" . $filename . ".json";
        if ( !file_exists($file) )
        {
            derr( "Maxmind geo2ip lite database not downloaded correctly for PAN-OS-PHP", null, false );
        }
        $fileLine = file_get_contents( $file );
        $array = json_decode($fileLine, TRUE);
        if( $array === null )
            derr( "invalid JSON file provided", null, FALSE );
        unset( $fileLine);

        foreach( $array as $countryKey => $country )
        {
            foreach( $country as $value )
            {
                if( preg_match($pattern, $value) )
                    $responseArray[$value] = $countryKey;
            }
        }
        unset( $array );


        foreach( $responseArray as $ipKey => $countryKey )
        {
            if( cidr::netMatch($ipKey, $prefix) > 0 )
                $geoip = str_pad("geoIP JSON: ", 15) . $countryKey . " - " . $ipKey;
        }


        //###################################################

        if( $context->isAPI && $filename !== "ipv6" )
        {
            $request = "<show><location><ip>" . $prefix . "</ip></location></show>";

            try
            {
                $candidateDoc = $context->connector->sendOpRequest($request);
            }
            catch(Exception $e)
            {
                PH::disableExceptionSupport();
                print " ***** an error occured : " . $e->getMessage() . "\n\n";
            }


            #print $geoip . "\n";
            #$candidateDoc->preserveWhiteSpace = FALSE;
            #$candidateDoc->formatOutput = TRUE;
            #print $candidateDoc->saveXML();


            $result = DH::findFirstElement('result', $candidateDoc);
            $entry = DH::findFirstElement('entry', $result);

            $country = $entry->getAttribute("cc");
            $ip = DH::findFirstElement('ip', $entry)->textContent;
            $countryName = DH::findFirstElement('country', $entry)->textContent;

            $panos_geoip = str_pad("PAN-OS: ", 15) . $country . " - " . $ip . " - " . $countryName;
        }
        elseif($filename === "ipv6")
        {
            PH::print_stdout("not working for PAN-OS - ipv6 syntax for 'show location ip' not yet clear");
        }

        PH::print_stdout();
        PH::print_stdout();
        PH::print_stdout($geoip);
        PH::print_stdout($panos_geoip);
        PH::print_stdout();

    },
    'MainFunction' => function (DeviceCallContext $context)
    {
    },
    'args' => array(
        'checkIP' => array('type' => 'string', 'default' => '8.8.8.8',
            'help' => "checkIP is IPv4 or IPv6 host address",
        )
    )
);

DeviceCallContext::$commonActionFunctions['sp_spg-create'] = array(
    'function_xmlfiles' => function (DeviceCallContext $context) {
        $f = DeviceCallContext::$commonActionFunctions['sp_spg-create']['function_panVersion'];
        $panVersion = $f($context);

        $context->vp_xmlString = VulnerabilityProfile::ironSkilletXml( "10.0" );
        $context->fb_xmlString = FileBlockingProfile::ironSkilletXml( "10.0" );
        $context->wf_xmlString = WildfireProfile::ironSkilletXml( "10.0" );

        if( $context->object->owner->version < 90 )
        {
            $context->av_xmlString = AntiVirusProfile::ironSkilletXml( "8.1" );
            $context->as_xmlString = AntiSpywareProfile::ironSkilletXml( "8.1" );
            $context->url_xmlString = URLProfile::ironSkilletXml( "8.1" );
        }
        elseif( $context->object->owner->version < 100 )
        {
            $context->av_xmlString = AntiVirusProfile::ironSkilletXml( "9.1" );
            $context->as_xmlString = AntiSpywareProfile::ironSkilletXml( "9.1" );
            $context->url_xmlString = URLProfile::ironSkilletXml( "9.1" );
        }
        elseif( $context->object->owner->version >= 100 and $context->object->owner->version < 112 )
        {
            $context->av_xmlString = AntiVirusProfile::ironSkilletXml( $panVersion );

            if( $context->subSystem->isBuckbeak() )
                $context->as_xmlString = AntiSpywareProfile::ironSkilletXmlScm( "11.1" );
            else
                $context->as_xmlString = AntiSpywareProfile::ironSkilletXml( $panVersion );

            $context->vp_xmlString = VulnerabilityProfile::ironSkilletXml( $panVersion );
            $context->url_xmlString = URLProfile::ironSkilletXml( $panVersion );
            $context->fb_xmlString = FileBlockingProfile::ironSkilletXml( $panVersion );
            $context->wf_xmlString = WildfireProfile::ironSkilletXml( $panVersion );

            $context->avwf_xmlString = VirusAndWildfireProfile::ironSkilletXml( "11.1" );
            $context->dnssec_xmlString = DNSSecurityProfile::ironSkilletXml( "11.1" );
        }
        elseif( $context->object->owner->version >= 112 and $context->object->owner->version < 121 )
        {
            $context->av_xmlString = AntiVirusProfile::ironSkilletXml( "11.1" );
            $context->as_xmlString = AntiSpywareProfile::ironSkilletXml( "11.1" );
            $context->vp_xmlString = VulnerabilityProfile::ironSkilletXml( "11.1" );
            $context->url_xmlString = URLProfile::ironSkilletXml( "11.1" );
            $context->fb_xmlString = FileBlockingProfile::ironSkilletXml( "11.1" );
            $context->wf_xmlString = WildfireProfile::ironSkilletXml( "11.2" );
        }
        elseif( $context->object->owner->version >= 121 )
        {
            // 12.1 and later: the snippet of the PAN-OS version (12.2 has its own; newer: newest below, PH::ironSkilletVersion)
            $context->av_xmlString = AntiVirusProfile::ironSkilletXml( $panVersion );
            $context->as_xmlString = AntiSpywareProfile::ironSkilletXml( $panVersion );
            $context->vp_xmlString = VulnerabilityProfile::ironSkilletXml( $panVersion );
            $context->url_xmlString = URLProfile::ironSkilletXml( $panVersion );
            $context->fb_xmlString = FileBlockingProfile::ironSkilletXml( $panVersion );
            $context->wf_xmlString = WildfireProfile::ironSkilletXml( $panVersion );
        }
    },
    'function_panVersion' => function (DeviceCallContext $context) {
        $panVersion = substr_replace($context->object->owner->version, ".", -1, 0);
        return $panVersion;
    },
    'function_createProfile-alert' => function (DeviceCallContext $context, $type, $type_name, $sharedStore, $name, $xmlString, $ownerDocument)
    {
        $profile = $sharedStore->$type->find($name . "-" . $type_name);
        if( $profile === null )
        {
            $typeclass = str_replace( "Store", "", $type );
            $store = $sharedStore->$type;
            $profile = new $typeclass($name . "-" . $type_name, $store);
            $newdoc = new DOMDocument;
            $newdoc->loadXML($context->$xmlString, XML_PARSE_BIG_LINES);
            $node = $newdoc->importNode($newdoc->firstChild, TRUE);
            $node = DH::findFirstElementByNameAttr("entry", $name . "-" . $type_name, $node);

            if( $node !== FALSE && $node !== null )
            {
                $node = $ownerDocument->importNode($node, TRUE);
                $profile->load_from_domxml($node);

                //This is setting the PAN-OS XML snippet to full alert
                $profile->AlertOnlySet();

                $profile->owner = null;
                $store->addSecurityProfile($profile);
                PH::print_stdout(" * " . $typeclass . " create: '" . $name . "-" . $type_name . "'");

                if( $context->isAPI )
                    $profile->API_sync();
            }
            else
                PH::print_stdout(" * " . $typeclass . " not found in iron-skillet XML snippet: '" . $name . "-" . $type_name . "'");
        }
        return $profile;
    },
    'function_createProfile-bp' => function (DeviceCallContext $context, $type, $type_name, $sharedStore, $name, $xmlString, $ownerDocument) {
        $profile = $sharedStore->$type->find($name . "-" . $type_name);
        if( $profile === null )
        {
            $typeclass = str_replace("Store", "", $type);
            $store = $sharedStore->$type;
            $profile = new $typeclass($name . "-" . $type_name, $store);
            $newdoc = new DOMDocument;
            $newdoc->loadXML($context->$xmlString, XML_PARSE_BIG_LINES);
            $node = $newdoc->importNode($newdoc->firstChild, TRUE);
            $node = DH::findFirstElementByNameAttr("entry", $name . "-" . $type_name, $node);

            if( $node !== FALSE && $node !== null && $node->hasChildNodes() )
            {
                $node = $ownerDocument->importNode($node, TRUE);
                $profile->load_from_domxml($node);

                //This is setting the PAN-OS XML snippet to full alert
                if( !str_contains( $profile->name(), "Alert" ) )
                    $profile->BestPracticeSet();

                $profile->owner = null;
                if( isset($context->arguments['sp-name']) )
                    $profile->setName($name . "-" . $type_name);
                $store->addSecurityProfile($profile);
                PH::print_stdout(" * " . $typeclass . " create: '" . $name . "-" . $type_name . "'");

                if( $context->isAPI )
                    $profile->API_sync();
            }
            else
            {
                PH::print_stdout(" * " . $typeclass . " not found in iron-skillet XML snippet: '" . $name . "-" . $type_name . "'");
                $store->removeSecurityProfile($profile);
                $profile = null;
            }

        }
        return $profile;
    }
);

DeviceCallContext::$supportedActions['sp_spg-create-alert-only-BP'] = array(
    'name' => 'sp_spg-create-alert-only-bp',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        // a configuration in the Fawkes format has the profile stores of SCM ( no AntiVirus / Wildfire store ) - not written for it
        if( $context->subSystem->isFawkes() )
            derr("action 'sp_spg-create-alert-only-BP' does not support a configuration in the Fawkes format", null, FALSE);
        $context->first = true;

        $context->av_xmlString = "";
        $context->as_xmlString = "";
        $context->vp_xmlString = "";
        $context->url_xmlString = "";
        $context->fb_xmlString = "";
        $context->wf_xmlString = "";

        $context->avwf_xmlString = "";
        $context->dnssec_xmlString = "";

        if( $context->subSystem->isPanorama() )
        {
            $countDG = count( $context->subSystem->getDeviceGroups() );
            if( $countDG == 0  )
            {
                #$dg = $context->subSystem->createDeviceGroup( "alert-only" );
                derr( "NO DG available; please run 'pan-os-php type=device in=InputConfig.xml out=OutputConfig.xml actions=devicegroup-create:DG-NAME' first", null, false );
            }
        }
    },
    'MainFunction' => function (DeviceCallContext $context)
    {
        $object = $context->object;
        $classtype = get_class($object);

        if( $context->first )
        {
            $f = DeviceCallContext::$commonActionFunctions['sp_spg-create']['function_xmlfiles'];
            $f($context);

            if( $classtype == "VirtualSystem" || $classtype == "DeviceGroup" || $classtype == "Container" )
            {
                $sub = $object;

                if( $context->arguments['shared'] )
                {
                    //if( $context->arguments['shared'] && !$context->subSystem->isFirewall() )
                    if( $context->subSystem->isFirewall() )
                    {
                        if( PH::$shadow_multivsys || count($context->subSystem->getVirtualSystems()) > 1 )
                        {
                            //Todo: check if multi-vsys, if not create it at vsys1
                            $sharedStore = $sub->owner;
                        }
                        else
                            $sharedStore = $sub;
                    }
                    elseif( $context->subSystem->isPanorama() )
                    {
                        //Panorama
                        $sharedStore = $sub->owner;
                    }
                    elseif( $context->subSystem->isBuckbeak() )
                    {
                        if( $sub->name() == "All" )
                            $sharedStore = $sub;
                        else
                            derr( "SCM has Container All - but trying to create SP/SPG at: ".$sub->name(),null, false );
                    }
                    else
                    {
                        derr( get_class($context->subSystem)." not yet supported", null, false );
                    }
                }
                else
                    $sharedStore = $sub;


                $ownerDocument = $sub->xmlroot->ownerDocument;

                $nameArray = array("Alert-Only");
                #$name = "Alert-Only";

                foreach( $nameArray as $name)
                {
                    $customURLarray = array("Block", "Allow", "Custom-No-Decrypt");
                    foreach( $customURLarray as $entry )
                    {
                        $block = $sharedStore->customURLProfileStore->find($entry);
                        if( $block === null )
                        {
                            $block = $sharedStore->customURLProfileStore->newCustomSecurityProfileURL($entry);
                            PH::print_stdout(" * CustomURLProfile create: '" . $entry . "'");
                            if( $context->isAPI )
                                $block->API_sync();
                        }
                    }

                    $f = DeviceCallContext::$commonActionFunctions['sp_spg-create']['function_createProfile-alert'];

                    if( !$context->subSystem->isBuckbeak() )
                        $av = $f($context, 'AntiVirusProfileStore', 'AV', $sharedStore, $name, 'av_xmlString', $ownerDocument);
                    else
                        $av = null;

                    $as = $f($context, 'AntiSpywareProfileStore', 'AS', $sharedStore, $name, 'as_xmlString', $ownerDocument);

                    $vp = $f($context, 'VulnerabilityProfileStore', 'VP', $sharedStore, $name, 'vp_xmlString', $ownerDocument);

                    $url = $f($context, 'URLProfileStore', 'URL', $sharedStore, $name, 'url_xmlString', $ownerDocument);

                    $fb = $f($context, 'FileBlockingProfileStore', 'FB', $sharedStore, $name, 'fb_xmlString', $ownerDocument);

                    if( !$context->subSystem->isBuckbeak() )
                        $wf = $f($context, 'WildfireProfileStore', 'WF', $sharedStore, $name, 'wf_xmlString', $ownerDocument);
                    else
                        $wf = null;

                    $avwf = null;
                    $dnsSec = null;
                    if( $context->subSystem->isBuckbeak() )
                    {
                        //avwf
                        $avwf = $f($context, 'VirusAndWildfireProfileStore', 'AVWF', $sharedStore, $name, 'avwf_xmlString', $ownerDocument);
                        //dnssecurity
                        $dnsSec = $f($context, 'DNSSecurityProfileStore', 'DNSSEC', $sharedStore, $name, 'dnssec_xmlString', $ownerDocument);
                    }

                    $secprofgrp = $sharedStore->securityProfileGroupStore->find($name);
                    if( $secprofgrp === null )
                    {
                        PH::print_stdout(" * SecurityProfileGroup create: '" . $name . "'");
                        $secprofgrp = new SecurityProfileGroup($name, $sharedStore->securityProfileGroupStore, TRUE);

                        if( $av !== null )
                        {
                            PH::print_stdout("   - add AV: '".$av->name()."'");
                            $secprofgrp->setSecProf_AV($av->name());
                        }
                        if( $as !== null )
                        {
                            PH::print_stdout("   - add AS: '".$as->name()."'");
                            $secprofgrp->setSecProf_Spyware($as->name());
                        }
                        if( $vp !== null )
                        {
                            PH::print_stdout("   - add VP: '".$vp->name()."'");
                            $secprofgrp->setSecProf_Vuln($vp->name());
                        }
                        if( $url !== null )
                        {
                            PH::print_stdout("   - add URL: '".$url->name()."'");
                            $secprofgrp->setSecProf_URL($url->name());
                        }
                        if( $fb !== null )
                        {
                            PH::print_stdout("   - add FB: '".$fb->name()."'");
                            $secprofgrp->setSecProf_FileBlock($fb->name());
                        }
                        if( $wf !== null )
                        {
                            PH::print_stdout("   - add WF: '".$wf->name()."'");
                            $secprofgrp->setSecProf_Wildfire($wf->name());
                        }

                        if( $avwf !== null )
                        {
                            PH::print_stdout("   - add AVWF: '".$avwf->name()."'");
                            $secprofgrp->setSecProf_AVWF($avwf->name());
                        }
                        if( $dnsSec !== null )
                        {
                            PH::print_stdout("   - add DNSsec: '".$dnsSec->name()."'");
                            $secprofgrp->setSecProf_DNSSEC($dnsSec->name());
                        }

                        $sharedStore->securityProfileGroupStore->addSecurityProfileGroup($secprofgrp);

                        if( $context->isAPI )
                            $secprofgrp->API_sync();
                    }

                }
            }

            $context->first = FALSE;
        }
    },
    'args' => array(
        'shared' => array('type' => 'bool', 'default' => 'false',
            'help' => "if set to true; securityProfiles are create at SHARED level; at least one DG must be available"
        )
    )
);


DeviceCallContext::$supportedActions['sp_spg-create-BP'] = array(
    'name' => 'sp_spg-create-bp',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        // a configuration in the Fawkes format has the profile stores of SCM ( no AntiVirus / Wildfire store ) - not written for it
        if( $context->subSystem->isFawkes() )
            derr("action 'sp_spg-create-BP' does not support a configuration in the Fawkes format", null, FALSE);
        $context->first = true;

        $context->av_xmlString = "";
        $context->as_xmlString = "";
        $context->vp_xmlString = "";
        $context->url_xmlString = "";
        $context->fb_xmlString = "";
        $context->wf_xmlString = "";

        if( $context->subSystem->isPanorama() )
        {
            $countDG = count( $context->subSystem->getDeviceGroups() );
            if( $countDG == 0  )
            {
                #$dg = $context->subSystem->createDeviceGroup( "alert-only" );
                derr( "NO DG available; please run 'pan-os-php type=device in=InputConfig.xml out=OutputConfig.xml actions=devicegroup-create:DG-NAME' first", null, false );
            }
        }
    },
    'MainFunction' => function (DeviceCallContext $context)
    {
        $object = $context->object;
        $classtype = get_class($object);

        if( $context->first )
        {
            $f = DeviceCallContext::$commonActionFunctions['sp_spg-create']['function_xmlfiles'];
            $f($context);

            if( $classtype == "VirtualSystem" || $classtype == "DeviceGroup" )
            {
                $sub = $object;

                if( $context->arguments['shared'] && !$context->subSystem->isFirewall() )
                    $sharedStore = $sub->owner;
                else
                    $sharedStore = $sub;


                $ownerDocument = $sub->xmlroot->ownerDocument;

                $force = false; // check about actions argument introduction
                if( isset($context->arguments['sp-name']) && $context->arguments['sp-name'] !== "*nodefault*" )
                    $nameArray = array("Outbound");
                else
                    #$nameArray = array("Alert-Only", "Outbound", "Inbound", "Internal", "Exception");
                    $nameArray = array("Alert-Only", "Outbound", "Inbound", "Internal");


                foreach( $nameArray as $name)
                {
                    $ironskilletName = $name;
                    if( isset($context->arguments['sp-name']) )
                    {
                        if( $context->arguments['sp-name'] !== "*nodefault*" )
                            $name = $context->arguments['sp-name'];
                    }


                    $customURLarray = array("Block", "Allow", "Custom-No-Decrypt");
                    foreach( $customURLarray as $entry )
                    {
                        $block = $sharedStore->customURLProfileStore->find($entry);
                        if( $block === null )
                        {
                            $block = $sharedStore->customURLProfileStore->newCustomSecurityProfileURL($entry);
                            PH::print_stdout(" * CustomURLProfile create: '".$entry."'");
                            if( $context->isAPI )
                                $block->API_sync();
                        }
                    }

                    $f = DeviceCallContext::$commonActionFunctions['sp_spg-create']['function_createProfile-bp'];

                    $av = $f($context, 'AntiVirusProfileStore', 'AV', $sharedStore, $name, 'av_xmlString', $ownerDocument);

                    $as = $f($context, 'AntiSpywareProfileStore', 'AS', $sharedStore, $name, 'as_xmlString', $ownerDocument);

                    $vp = $f($context, 'VulnerabilityProfileStore', 'VP', $sharedStore, $name, 'vp_xmlString', $ownerDocument);

                    $url = $f($context, 'URLProfileStore', 'URL', $sharedStore, $name, 'url_xmlString', $ownerDocument);

                    $fb = $f($context, 'FileBlockingProfileStore', 'FB', $sharedStore, $name, 'fb_xmlString', $ownerDocument);

                    $wf = $f($context, 'WildfireProfileStore', 'WF', $sharedStore, $name, 'wf_xmlString', $ownerDocument);


                    $secprofgrp = $sharedStore->securityProfileGroupStore->find($name);
                    if( $secprofgrp === null )
                    {
                        PH::print_stdout(" * SecurityProfileGroup create: '".$name."'");
                        $secprofgrp = new SecurityProfileGroup($name, $sharedStore->securityProfileGroupStore, TRUE);

                        if( $av !== null )
                        {
                            PH::print_stdout("   - add AV: '".$av->name()."'");
                            $secprofgrp->setSecProf_AV($av->name());
                        }
                        if( $as !== null )
                        {
                            PH::print_stdout("   - add AS: '".$as->name()."'");
                            $secprofgrp->setSecProf_Spyware($as->name());
                        }
                        if( $vp !== null )
                        {
                            PH::print_stdout("   - add VP: '".$vp->name()."'");
                            $secprofgrp->setSecProf_Vuln($vp->name());
                        }
                        if( $url !== null )
                        {
                            PH::print_stdout("   - add URL: '".$url->name()."'");
                            $secprofgrp->setSecProf_URL($url->name());
                        }
                        if( $fb !== null )
                        {
                            PH::print_stdout("   - add FB: '".$fb->name()."'");
                            $secprofgrp->setSecProf_FileBlock($fb->name());
                        }
                        if( $wf !== null )
                        {
                            PH::print_stdout("   - add WF: '".$wf->name()."'");
                            $secprofgrp->setSecProf_Wildfire($wf->name());
                        }



                        $sharedStore->securityProfileGroupStore->addSecurityProfileGroup($secprofgrp);

                        if( $context->isAPI )
                            $secprofgrp->API_sync();
                    }
                }

                #$location = PH::getLocationString($object);
                #PH::print_stdout( "NAME: ".$location );
                //$context->first = false;
            }
        }
    },
    'args' => array(
        'shared' => array('type' => 'bool', 'default' => 'false',
            'help' => "if set to true; securityProfiles are create at SHARED level; at least one DG must be available"
        ),
        'sp-name' => array('type' => 'string', 'default' => '*nodefault*',
            'help' => "if set, only ironskillet SP called 'Outbound' are created with the name defined"
        )
    )
);

DeviceCallContext::$supportedActions['LogForwardingProfile-create-BP'] = array(
    'name' => 'logforwardingprofile-create-bp',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;

        if( $context->subSystem->isPanorama() )
        {
            $countDG = count( $context->subSystem->getDeviceGroups() );
            if( $countDG == 0 )
            {
                #$dg = $context->subSystem->createDeviceGroup( "alert-only" );
                derr( "NO DG available; please run 'pan-os-php type=device in=InputConfig.xml out=OutputConfig.xml actions=devicegroup-create:DG-NAME' first", null, false );
            }
        }
    },
    'MainFunction' => function (DeviceCallContext $context)
    {
        $object = $context->object;
        $classtype = get_class($object);

        if( $context->first )
        {
            $lfp_bp_xmlstring = LogProfile::ironSkilletXml( "10.0" );
            if( $context->util->pan->version >= 100 )
            {
                $f = DeviceCallContext::$commonActionFunctions['sp_spg-create']['function_panVersion'];
                $panVersion = $f($context);

                $lfp_bp_xmlstring = LogProfile::ironSkilletXml( $panVersion );
            }

            if( $classtype == "VirtualSystem" || $classtype == "DeviceGroup" )
            {
                $sub = $object;

                if( $context->arguments['shared'] || $context->subSystem->isFirewall() )
                {
                    $sharedStore = $sub->owner;
                    $xmlRoot = DH::findFirstElementOrCreate('shared', $sharedStore->xmlroot);
                }
                else
                {
                    $sharedStore = $sub;
                    $xmlRoot = $sharedStore->xmlroot;
                }

                $ownerDocument = $sub->xmlroot->ownerDocument;

                $newdoc = new DOMDocument;
                $newdoc->loadXML( $lfp_bp_xmlstring, XML_PARSE_BIG_LINES);
                $node = $newdoc->importNode($newdoc->firstChild, TRUE);
                $node = DH::findFirstElementByNameAttr( "entry", "default", $node );
                $node = $ownerDocument->importNode($node, TRUE);


                $logSettings = DH::findFirstElementOrCreate('log-settings', $xmlRoot);
                $logSettingProfiles = DH::findFirstElementOrCreate('profiles', $logSettings);

                $entryDefault = DH::findFirstElementByNameAttr( 'entry', 'default', $logSettingProfiles );


                if( $entryDefault === null )
                {
                    $logSettingProfiles->appendChild( $node );

                    if( $context->isAPI )
                    {
                        $entryDefault_xmlroot = DH::findFirstElementByNameAttr( 'entry', 'default', $logSettingProfiles );

                        $xpath = DH::elementToPanXPath($logSettingProfiles);
                        $con = findConnectorOrDie($object);

                        $getXmlText_inline = DH::dom_to_xml($entryDefault_xmlroot, -1, FALSE);
                        $con->sendSetRequest($xpath, $getXmlText_inline);
                    }
                }
                else
                {
                    $string = "LogForwardingProfile 'default' already available. BestPractise LogForwardingProfile 'default' not created";
                    PH::ACTIONstatus( $context, "SKIPPED", $string );
                }



                $context->first = false;
            }
            elseif( $classtype == "Container" && $context->subSystem->isBuckbeak() )
            {
                // SCM: profile 'default' in folder 'All' (every folder sees it); SCM always logs to Strata Logging
                // Service - one match list per log type, 'All Logs', as the predefined profile 'Cortex Data Lake'
                if( $object->name() != "All" )
                    return;
                $context->first = false;

                $lfp = $object->LogProfileStore->find( "default", null, FALSE );
                if( $lfp !== null )
                {
                    PH::ACTIONstatus( $context, "SKIPPED", "LogForwardingProfile 'default' already available. BestPractise LogForwardingProfile 'default' not created" );
                    return;
                }
                $lfp = $object->LogProfileStore->createLogProfile( "default" );
                // createLogProfile() adds a traffic match list 'all traffic' - replaced by the SLS match lists
                foreach( $lfp->type_available as $logType )
                    $lfp->type[$logType] = array( 'notSet' => '--' );
                $matchList = DH::findFirstElement( 'match-list', $lfp->xmlroot );
                if( $matchList !== FALSE )
                    DH::clearDomNodeChilds( $matchList );
                foreach( SCMCommon::SLS_LOG_TYPES as $logType )
                    $lfp->add_log_filter( $logType, $logType . "-sls", "All Logs", TRUE );
                // no SCM field (SCM sends every match list to Strata Logging Service)
                foreach( iterator_to_array( $lfp->xmlroot->getElementsByTagName('send-to-panorama') ) as $node )
                    $node->parentNode->removeChild( $node );
                PH::print_stdout( " * LogForwardingProfile create: 'default' (folder All, Strata Logging Service: " . implode(", ", SCMCommon::SLS_LOG_TYPES) . ")" );
                if( $context->isAPI )
                    derr( "LogForwardingProfile create via API not supported for SCM - use the offline XML and scm_pa_xml_to_change.php", null, false );
            }
        }
    },
    'args' => array(
        'shared' => array('type' => 'bool', 'default' => 'false',
            'help' => "if set to true; LogForwardingProfile is create at SHARED level; at least one DG must be available"
        )
    )
);

DeviceCallContext::$commonActionFunctions['zpp-create'] = array(
    'function' => function (DeviceCallContext $context, $entryProfileName, $validateZPPavailable = false) {
        $object = $context->object;
        $classtype = get_class($object);

        if( $context->first )
        {
            $f = DeviceCallContext::$commonActionFunctions['sp_spg-create']['function_panVersion'];
            $panVersion = $f($context);

            if( $context->object->owner->version < 100 )
                $zpp_bp_xmlstring = ZoneProtectionProfile::ironSkilletXml( "10.0" );
            elseif( $context->util->pan->version >= 100 )
                $zpp_bp_xmlstring = ZoneProtectionProfile::ironSkilletXml( $panVersion );

            if( $classtype == "VirtualSystem" || $classtype == "Template" || $classtype == "TemplateStack" )
            {
                $sub = $object;

                $sharedStore = $sub;

                $allZones = array();
                if( $classtype == "VirtualSystem" )
                    $allZones = $sharedStore->zoneStore->zones();
                else
                {
                    /** @var Template|TemplateStack $sharedStore */

                    $allVsys = $sharedStore->deviceConfiguration->getVirtualSystems();
                    foreach($allVsys as $vsys)
                    {
                        $vsys_Zones = $vsys->zoneStore->zones();
                        $allZones = array_merge($vsys_Zones, $allZones);
                    }
                }
                if( $validateZPPavailable )
                {
                    $create = FALSE;
                    foreach( $allZones as $zoneOBJ)
                    {
                        if( $zoneOBJ->zoneProtectionProfile == null)
                            $create = TRUE;
                    }
                }
                else
                {
                    $create = TRUE;
                }

                if( $create) {
                    if ($classtype == "Template" || $classtype == "TemplateStack") {
                        $xmlRoot = $sharedStore->deviceConfiguration->network->xmlroot;
                        if ($xmlRoot === null) {
                            $configRoot = $sharedStore->deviceConfiguration->xmlroot;
                            if( $configRoot === null )
                                // a TemplateStack (or Template) without its own <config> node
                                $configRoot = DH::findFirstElementOrCreate('config', $sharedStore->xmlroot);
                            $xmlRoot = DH::findFirstElementOrCreate('devices', $configRoot);

                            #$xmlRoot = DH::findFirstElementByNameAttrOrCreate( 'entry', 'localhost.localdomain', $xmlRoot, $sharedStore->deviceConfiguration->xmlroot->ownerDocument);
                            $xmlRoot = DH::findFirstElementOrCreate('entry', $xmlRoot);
                            $xmlRoot->setAttribute("name", 'localhost.localdomain');
                            $xmlRoot = DH::findFirstElementOrCreate('network', $xmlRoot);
                        }
                    } elseif ($classtype == "VirtualSystem") {
                        $xmlRoot = $sharedStore->owner->network->xmlroot;
                        if ($xmlRoot === null) {
                            $xmlRoot = DH::findFirstElementOrCreate('devices', $sharedStore->owner->xmlroot);

                            #$xmlRoot = DH::findFirstElementByNameAttrOrCreate( 'entry', 'localhost.localdomain', $xmlRoot, $sharedStore->owner->xmlroot->ownerDocument);
                            $xmlRoot = DH::findFirstElementOrCreate('entry', $xmlRoot);
                            $xmlRoot->setAttribute("name", 'localhost.localdomain');
                            $xmlRoot = DH::findFirstElementOrCreate('network', $xmlRoot);
                        }
                    }


                    $ownerDocument = $sub->xmlroot->ownerDocument;

                    $newdoc = new DOMDocument;
                    $newdoc->loadXML($zpp_bp_xmlstring, XML_PARSE_BIG_LINES);
                    $node = $newdoc->importNode($newdoc->firstChild, TRUE);
                    $node = DH::findFirstElementByNameAttr("entry", $entryProfileName, $node);
                    if ($node === false || $node === null)
                        derr("there is an error with the Iron-Skillet update - Profile: " . $entryProfileName . " does not exist", null, false);
                    $node = $ownerDocument->importNode($node, TRUE);


                    $networkProfiles = DH::findFirstElementOrCreate('profiles', $xmlRoot);
                    $zppXMLroot = DH::findFirstElementOrCreate('zone-protection-profile', $networkProfiles);

                    $entryDefault = DH::findFirstElementByNameAttr('entry', $entryProfileName, $zppXMLroot);


                    if ($entryDefault === null) {
                        $zppXMLroot->appendChild($node);

                        if ($context->isAPI) {
                            $entryDefault_xmlroot = DH::findFirstElementByNameAttr('entry', $entryProfileName, $zppXMLroot);

                            $xpath = DH::elementToPanXPath($zppXMLroot);
                            $con = findConnectorOrDie($object);

                            $getXmlText_inline = DH::dom_to_xml($entryDefault_xmlroot, -1, FALSE);
                            $con->sendSetRequest($xpath, $getXmlText_inline);
                        }
                    } else {
                        $string = "ZoneProtectionProfile '" . $entryProfileName . "' already available. BestPractise ZoneProtectionProfile '" . $entryProfileName . "' not created";
                        PH::ACTIONstatus($context, "SKIPPED", $string);
                    }
                }

                //create for all VSYS and all templates
                #$context->first = false;
            }
            elseif( $classtype == "Container" && $context->subSystem->isBuckbeak() )
            {
                // SCM: profile in folder 'All' (every folder sees it)
                if( $object->name() != "All" )
                    return;
                $context->first = false;

                $store = $object->network->zoneProtectionProfileStore;
                if( $validateZPPavailable )
                {
                    $create = FALSE;
                    foreach( array_merge( $context->subSystem->getContainers(), $context->subSystem->getSnippets(),
                                 $context->subSystem->getDeviceClouds(), $context->subSystem->getDeviceOnPrems() ) as $scmSub )
                        if( isset($scmSub->zoneStore) )
                            foreach( $scmSub->zoneStore->zones() as $zoneOBJ )
                                if( !$zoneOBJ->isTmp() && $zoneOBJ->zoneProtectionProfile == null )
                                    $create = TRUE;
                    if( !$create )
                    {
                        PH::ACTIONstatus( $context, "SKIPPED", "every zone has a ZoneProtectionProfile - '" . $entryProfileName . "' not created" );
                        return;
                    }
                }
                if( $store->find( $entryProfileName ) !== null )
                {
                    PH::ACTIONstatus( $context, "SKIPPED", "ZoneProtectionProfile '" . $entryProfileName . "' already available. BestPractise ZoneProtectionProfile '" . $entryProfileName . "' not created" );
                    return;
                }

                $newdoc = new DOMDocument;
                $newdoc->loadXML($zpp_bp_xmlstring, XML_PARSE_BIG_LINES);
                $node = DH::findFirstElementByNameAttr("entry", $entryProfileName, $newdoc->firstChild);
                if( $node === false || $node === null )
                    derr("there is an error with the Iron-Skillet update - Profile: " . $entryProfileName . " does not exist", null, false);
                $node = $object->xmlroot->ownerDocument->importNode($node, TRUE);

                $zpp = new ZoneProtectionProfile( $entryProfileName, $store );
                $zpp->load_from_domxml( $node );
                $zpp->owner = null;
                $store->addProfil( $zpp );
                PH::print_stdout( " * ZoneProtectionProfile create: '" . $entryProfileName . "' (folder All)" );

                if( $context->isAPI )
                    derr( "ZoneProtectionProfile create via API not supported for SCM - use the offline XML and scm_pa_xml_to_change.php", null, false );
            }
        }
    }
);

DeviceCallContext::$supportedActions['ZoneProtectionProfile-create-BP'] = array(
    'name' => 'zoneprotectionprofile-create-bp',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context)
    {
        $f = DeviceCallContext::$commonActionFunctions['zpp-create']['function'];
        $f($context, 'Recommended_Zone_Protection');
    }
);

DeviceCallContext::$supportedActions['ZPP-create-BP'] = array(
    'name' => 'zpp-create-bp',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context)
    {
        $f = DeviceCallContext::$commonActionFunctions['zpp-create']['function'];
        $f($context, 'Recommended_Zone_Protection');
    }
);

DeviceCallContext::$supportedActions['ZPP-create-alert-only-BP'] = array(
    'name' => 'zpp-create-alert-only-bp',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context)
    {
        $f = DeviceCallContext::$commonActionFunctions['zpp-create']['function'];
        $f($context, 'Alert_Only_Zone_Protection', $context->arguments['zpp-availability-validation']);
    },
    'args' => array(
        'zpp-availability-validation' => array('type' => 'bool', 'default' => 'false',
            'help' => "if set to true; the script validate if already another ZPP is available, if available no creation of ZPP"
        )
    )

);


DeviceCallContext::$supportedActions['CleanUpRule-create-BP'] = array(
    'name' => 'cleanuprule-create-bp',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;
        $classtype = get_class($object);

        if( $context->first )
        {
            if( $context->arguments['logprof'] )
                $logprof = $context->arguments['logprof'];
            else
                $logprof = "default";

            if( $classtype == "VirtualSystem" || $classtype == "DeviceGroup" )
            {
                $sub = $object;

                $skip = false;
                if( $classtype == "VirtualSystem" )
                {
                    //create security Rule at end
                    $name = "CleanupRule-BP";
                    $cleanupRule = $sub->securityRules->find( $name );
                    if( $cleanupRule === null )
                        $cleanupRule = $sub->securityRules->newSecurityRule( $name );
                    else
                        $skip = true;
                }
                elseif( $classtype == "DeviceGroup" )
                {
                    $sharedStore = $sub->owner;

                    //create security Rule at end
                    $name = "CleanupRule-BP";
                    $cleanupRule = $sharedStore->securityRules->find( $name );
                    if( $cleanupRule === null )
                        $cleanupRule = $sharedStore->securityRules->newSecurityRule("CleanupRule-BP", true);
                    else
                        $skip = true;
                }

                if( !$skip )
                {
                    $cleanupRule->source->setAny();
                    $cleanupRule->destination->setAny();
                    $cleanupRule->services->setAny();
                    $cleanupRule->setAction( 'deny');
                    $cleanupRule->setLogStart( false );
                    $cleanupRule->setLogEnd( true );
                    $cleanupRule->setLogSetting( $logprof );
                    if( $context->isAPI )
                        $cleanupRule->API_sync();
                }

                if( $classtype == "DeviceGroup" )
                    $context->first = false;
            }
        }
    },
    'args' => array(
    'logprof' => array('type' => 'string', 'default' => 'default',
        'help' => "LogForwardingProfile name"
    )
)
);

DeviceCallContext::$supportedActions['DefaultSecurityRule-create-BP'] = array(
    'name' => 'defaultsecurityRule-create-bp',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;
        $classtype = get_class($object);

        if( $context->first )
        {
            if( $context->arguments['logprof'] )
                $logprof = $context->arguments['logprof'];
            else
                $logprof = "default";

            if( $classtype == "VirtualSystem" || $classtype == "DeviceGroup" )
            {
                $sub = $object;

                if( $classtype == "VirtualSystem" )
                {
                    $sharedStore = $sub;
                    $xmlRoot = $sharedStore->xmlroot;

                    $rulebase = DH::findFirstElementOrCreate( "rulebase", $xmlRoot );
                }
                elseif( $classtype == "DeviceGroup" )
                {
                    $sharedStore = $sub->owner;
                    $xmlRoot = DH::findFirstElementOrCreate('shared', $sharedStore->xmlroot);

                    $rulebase = DH::findFirstElementOrCreate( "post-rulebase", $xmlRoot );
                }

                $defaultSecurityRules = DH::findFirstElementOrCreate( "default-security-rules", $rulebase );
                $rulebase->removeChild( $defaultSecurityRules );

                $defaultSecurityRules_xml = "<default-security-rules>
                    <rules>
                      <entry name=\"intrazone-default\">
                        <action>deny</action>
                        <log-start>no</log-start>
                        <log-end>yes</log-end>
                        <log-setting>".$logprof."</log-setting>
                      </entry>
                      <entry name=\"interzone-default\">
                        <action>deny</action>
                        <log-start>no</log-start>
                        <log-end>yes</log-end>
                        <log-setting>".$logprof."</log-setting>
                      </entry>
                    </rules>
                  </default-security-rules>";

                $ownerDocument = $sub->xmlroot->ownerDocument;

                $newdoc = new DOMDocument;
                $newdoc->loadXML( $defaultSecurityRules_xml, XML_PARSE_BIG_LINES);
                $node = $newdoc->importNode($newdoc->firstChild, TRUE);
                $node = $ownerDocument->importNode($node, TRUE);
                $rulebase->appendChild( $node );

                if( $context->isAPI )
                {
                    $defaultSecurityRules_xmlroot = DH::findFirstElementOrCreate( "default-security-rules", $rulebase );

                    $xpath = DH::elementToPanXPath($defaultSecurityRules_xmlroot);
                    $con = findConnectorOrDie($object);

                    $getXmlText_inline = DH::dom_to_xml($defaultSecurityRules_xmlroot, -1, FALSE);
                    $con->sendEditRequest($xpath, $getXmlText_inline);
                }

                if( $classtype == "DeviceGroup" )
                    $context->first = false;
            }
        }
    },
    'args' => array(
        'logprof' => array('type' => 'string', 'default' => 'default',
            'help' => "LogForwardingProfile name"
        )
    )
);

/*
//already availabel with type=rule ruletype=defaultsecurity
DeviceCallContext::$supportedActions['DefaultSecurityRule-logend-enable'] = array(
    'name' => 'defaultsecurityrule-logend-enable',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;
        $classtype = get_class($object);

        if( $context->first )
        {
            if( $classtype == "VirtualSystem" || $classtype == "DeviceGroup" )
            {
                $sub = $object;

                if( $classtype == "VirtualSystem" )
                {
                    $sharedStore = $sub;
                    $xmlRoot = $sharedStore->xmlroot;

                    $rulebase = DH::findFirstElementOrCreate( "rulebase", $xmlRoot );
                }
                elseif( $classtype == "DeviceGroup" )
                {
                    $sharedStore = $sub->owner;
                    $xmlRoot = DH::findFirstElementOrCreate('shared', $sharedStore->xmlroot);

                    $rulebase = DH::findFirstElementOrCreate( "post-rulebase", $xmlRoot );
                }

                $defaultSecurityRules = DH::findFirstElementOrCreate( "default-security-rules", $rulebase );
                $rules = DH::findFirstElementOrCreate( "rules", $defaultSecurityRules );

                $array = array( "intrazone-default", "interzone-default" );
                foreach( $array as $entry)
                {
                    $tmp_XYZzone_xml = DH::findFirstElementByNameAttrOrCreate( "entry", $entry, $rules, $sharedStore->xmlroot->ownerDocument );
                    $logend = DH::findFirstElementOrCreate( "log-end", $tmp_XYZzone_xml );

                    $logend->textContent = "yes";

                    $action = DH::findFirstElement( "action", $tmp_XYZzone_xml );
                    if( $action === FALSE )
                    {
                        if( $entry === "intrazone-default" )
                            $action_txt = "allow";
                        elseif( $entry === "interzone-default" )
                            $action_txt = "deny";

                        $action = DH::findFirstElementOrCreate( "action", $tmp_XYZzone_xml );
                        $action->textContent = $action_txt;
                    }
                }

                if( $context->isAPI )
                {
                    $defaultSecurityRules_xmlroot = DH::findFirstElementOrCreate( "default-security-rules", $rulebase );

                    $xpath = DH::elementToPanXPath($defaultSecurityRules_xmlroot);
                    $con = findConnectorOrDie($object);

                    $getXmlText_inline = DH::dom_to_xml($defaultSecurityRules_xmlroot, -1, FALSE);
                    $con->sendEditRequest($xpath, $getXmlText_inline);
                }

                if( $classtype == "DeviceGroup" )
                    $context->first = false;
            }
        }
    }
);
*/
/*
//already availabel with type=rule ruletype=defaultsecurity
DeviceCallContext::$supportedActions['DefaultSecurityRule-logstart-disable'] = array(
    'name' => 'defaultsecurityrule-logstart-disable',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;
        $classtype = get_class($object);

        if( $context->first )
        {
            if( $classtype == "VirtualSystem" || $classtype == "DeviceGroup" )
            {
                $sub = $object;

                if( $classtype == "VirtualSystem" )
                {
                    $sharedStore = $sub;
                    $xmlRoot = $sharedStore->xmlroot;

                    $rulebase = DH::findFirstElementOrCreate( "rulebase", $xmlRoot );
                }
                elseif( $classtype == "DeviceGroup" )
                {
                    $sharedStore = $sub->owner;
                    $xmlRoot = DH::findFirstElementOrCreate('shared', $sharedStore->xmlroot);

                    $rulebase = DH::findFirstElementOrCreate( "post-rulebase", $xmlRoot );
                }

                $defaultSecurityRules = DH::findFirstElementOrCreate( "default-security-rules", $rulebase );
                $rules = DH::findFirstElementOrCreate( "rules", $defaultSecurityRules );

                $array = array( "intrazone-default", "interzone-default" );
                foreach( $array as $entry)
                {
                    $tmp_XYZzone_xml = DH::findFirstElementByNameAttrOrCreate( "entry", $entry, $rules, $sharedStore->xmlroot->ownerDocument );

                    $logstart = DH::findFirstElementOrCreate( "log-start", $tmp_XYZzone_xml );
                    $logstart->textContent = "no";

                    $action = DH::findFirstElement( "action", $tmp_XYZzone_xml );
                    if( $action === FALSE )
                    {
                        if( $entry === "intrazone-default" )
                            $action_txt = "allow";
                        elseif( $entry === "interzone-default" )
                            $action_txt = "deny";

                        $action = DH::findFirstElementOrCreate( "action", $tmp_XYZzone_xml );
                        $action->textContent = $action_txt;
                    }
                }

                if( $context->isAPI )
                {
                    $defaultSecurityRules_xmlroot = DH::findFirstElementOrCreate( "default-security-rules", $rulebase );

                    $xpath = DH::elementToPanXPath($defaultSecurityRules_xmlroot);
                    $con = findConnectorOrDie($object);

                    $getXmlText_inline = DH::dom_to_xml($defaultSecurityRules_xmlroot, -1, FALSE);
                    $con->sendEditRequest($xpath, $getXmlText_inline);
                }

                if( $classtype == "DeviceGroup" )
                    $context->first = false;
            }
        }
    }
);
*/

/*
//already availabel with type=rule ruletype=defaultsecurity
DeviceCallContext::$supportedActions['DefaultSecurityRule-logsetting-set'] = array(
    'name' => 'defaultsecurityrule-logsetting-set',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;
        $classtype = get_class($object);

        if( $context->first )
        {
            if( $context->arguments['logprof'] )
                $logprof = $context->arguments['logprof'];
            else
                $logprof = "default";

            $force = $context->arguments['force'];

            if( $classtype == "VirtualSystem" || $classtype == "DeviceGroup" )
            {
                $sub = $object;

                if( $classtype == "VirtualSystem" )
                {
                    $sharedStore = $sub;
                    $xmlRoot = $sharedStore->xmlroot;

                    $rulebase = DH::findFirstElementOrCreate( "rulebase", $xmlRoot );
                }
                elseif( $classtype == "DeviceGroup" )
                {
                    $sharedStore = $sub->owner;
                    $xmlRoot = DH::findFirstElementOrCreate('shared', $sharedStore->xmlroot);

                    $rulebase = DH::findFirstElementOrCreate( "post-rulebase", $xmlRoot );
                }

                $defaultSecurityRules = DH::findFirstElementOrCreate( "default-security-rules", $rulebase );
                $rules = DH::findFirstElementOrCreate( "rules", $defaultSecurityRules );

                $array = array( "intrazone-default", "interzone-default" );
                foreach( $array as $entry)
                {
                    $tmp_XYZzone_xml = DH::findFirstElementByNameAttrOrCreate( "entry", $entry, $rules, $sharedStore->xmlroot->ownerDocument );

                    $logsetting = DH::findFirstElement( "log-setting", $tmp_XYZzone_xml );
                    if( $logsetting !== FALSE || $force )
                    {
                        if( $force )
                            $logsetting->textContent = $logprof;
                    }
                    else
                    {
                        $logsetting = DH::findFirstElementOrCreate( "log-setting", $tmp_XYZzone_xml );
                        $logsetting->textContent = $logprof;
                    }

                    $action = DH::findFirstElement( "action", $tmp_XYZzone_xml );
                    if( $action === FALSE )
                    {
                        if( $entry === "intrazone-default" )
                            $action_txt = "allow";
                        elseif( $entry === "interzone-default" )
                            $action_txt = "deny";

                        $action = DH::findFirstElementOrCreate( "action", $tmp_XYZzone_xml );
                        $action->textContent = $action_txt;
                    }
                }

                if( $context->isAPI )
                {
                    $defaultSecurityRules_xmlroot = DH::findFirstElementOrCreate( "default-security-rules", $rulebase );

                    $xpath = DH::elementToPanXPath($defaultSecurityRules_xmlroot);
                    $con = findConnectorOrDie($object);

                    $getXmlText_inline = DH::dom_to_xml($defaultSecurityRules_xmlroot, -1, FALSE);
                    $con->sendEditRequest($xpath, $getXmlText_inline);
                }

                if( $classtype == "DeviceGroup" )
                    $context->first = false;
            }
        }
    },
    'args' => array(
        'logprof' => array('type' => 'string', 'default' => 'default',
            'help' => "LogForwardingProfile name"
        ),
        'force' => array('type' => 'bool', 'default' => 'false',
            'help' => "LogForwardingProfile overwrite"
        )
    )
);
*/

DeviceCallContext::$supportedActions['DefaultSecurityRule-remove-override'] = array(
    'name' => 'defaultsecurityrule-remove-override',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;
        $classtype = get_class($object);

        if( $context->first )
        {
            if( $classtype == "VirtualSystem" || $classtype == "DeviceGroup" )
            {
                $sub = $object;

                if( $classtype == "VirtualSystem" )
                {
                    $sharedStore = $sub;
                    $xmlRoot = $sharedStore->xmlroot;

                    $rulebase = DH::findFirstElementOrCreate( "rulebase", $xmlRoot );
                }
                elseif( $classtype == "DeviceGroup" )
                {
                    $sharedStore = $sub->owner;
                    $xmlRoot = DH::findFirstElementOrCreate('shared', $sharedStore->xmlroot);

                    $rulebase = DH::findFirstElementOrCreate( "post-rulebase", $xmlRoot );
                }

                $defaultSecurityRules = DH::findFirstElement( "default-security-rules", $rulebase );
                if( $defaultSecurityRules !== FALSE )
                    $rulebase->removeChild( $defaultSecurityRules );
                else
                    return;

                if( $context->isAPI )
                {
                    $defaultSecurityRules_xmlroot = DH::findFirstElementOrCreate( "default-security-rules", $rulebase );
                    if( $defaultSecurityRules_xmlroot !== FALSE )
                    {
                        $xpath = DH::elementToPanXPath($defaultSecurityRules_xmlroot);
                        $con = findConnectorOrDie($object);

                        $con->sendDeleteRequest( $xpath );
                    }
                }

                if( $classtype == "DeviceGroup" )
                    $context->first = false;
            }
        }
    }
);

/*
// this is available with type=rule ruletype=defaultsecurity actions=securityprofile-remove
DeviceCallContext::$supportedActions['DefaultSecurityRule-securityProfile-Remove'] = array(
    'name' => 'defaultsecurityrule-securityprofile-remove',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;
        $classtype = get_class($object);

        if( $context->first )
        {
            $force = $context->arguments['force'];

            if( $classtype == "VirtualSystem" || $classtype == "DeviceGroup" )
            {
                $sub = $object;

                if( $classtype == "VirtualSystem" )
                {
                    $sharedStore = $sub;
                    $xmlRoot = $sharedStore->xmlroot;

                    $rulebase = DH::findFirstElementOrCreate( "rulebase", $xmlRoot );
                }
                elseif( $classtype == "DeviceGroup" )
                {
                    $sharedStore = $sub->owner;
                    $xmlRoot = DH::findFirstElementOrCreate('shared', $sharedStore->xmlroot);

                    $rulebase = DH::findFirstElementOrCreate( "post-rulebase", $xmlRoot );
                }

                $defaultSecurityRules = DH::findFirstElement( "default-security-rules", $rulebase );
                if( $defaultSecurityRules === FALSE )
                    return;

                $rules = DH::findFirstElement( "rules", $defaultSecurityRules );
                if( $rules === FALSE )
                    return;

                $array = array( "intrazone-default", "interzone-default" );
                foreach( $array as $entry)
                {
                    $tmp_XYZzone_xml = DH::findFirstElementByNameAttr( "entry", $entry, $rules );
                    if( $tmp_XYZzone_xml !== null )
                    {
                        $action = DH::findFirstElement( "action", $tmp_XYZzone_xml );
                        if( $action === FALSE )
                        {
                            if( $entry === "intrazone-default" )
                                $action_txt = "allow";
                            elseif( $entry === "interzone-default" )
                                $action_txt = "deny";
                        }
                        else
                            $action_txt = $action->textContent;

                        if( $action_txt !== "allow" || $force )
                        {
                            $profilesetting = DH::findFirstElement( "profile-setting", $tmp_XYZzone_xml );
                            if( $profilesetting !== FALSE )
                                $tmp_XYZzone_xml->removeChild( $profilesetting );
                        }
                    }
                }

                if( $context->isAPI )
                {
                    $defaultSecurityRules_xmlroot = DH::findFirstElement( "default-security-rules", $rulebase );
                    if( $defaultSecurityRules === FALSE )
                        return;

                    $xpath = DH::elementToPanXPath($defaultSecurityRules_xmlroot);
                    $con = findConnectorOrDie($object);

                    $getXmlText_inline = DH::dom_to_xml($defaultSecurityRules_xmlroot, -1, FALSE);
                    $con->sendEditRequest($xpath, $getXmlText_inline);
                }

                if( $classtype == "DeviceGroup" )
                    $context->first = false;
            }
        }
    },
    'args' => array(
        'force' => array('type' => 'bool', 'default' => 'false',
            'help' => "per default, remove SecurityProfiles only if Rule action is NOT allow. force=true => remove always"
        )
    )
);
*/

/*
 //this is already available with  type=rule ruletype=defaultsecurity actions=securityprofile-group-set:XYZ
DeviceCallContext::$supportedActions['DefaultSecurityRule-SecurityProfileGroup-Set'] = array(
    'name' => 'defaultsecurityrule-securityprofilegroup-set',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;
        $classtype = get_class($object);

        //Todo: deprecated
        if( $context->first )
        {
            $secProfGroup = $context->arguments['securityProfileGroup'];
            $force = $context->arguments['force'];


            if( $classtype == "VirtualSystem" || $classtype == "DeviceGroup" )
            {
                $sub = $object;

                //validation, if this group name is available in the relevant store or above
                $tmp_secgroup = $sub->securityProfileGroupStore->find( $secProfGroup );
                if( $tmp_secgroup === null )
                {
                    PH::ACTIONstatus($context, "skipped", "SecurityProfileGroup name: ".$secProfGroup." not found!" );
                    return;
                }

                if( $classtype == "VirtualSystem" )
                {
                    $sharedStore = $sub;
                    $xmlRoot = $sharedStore->xmlroot;

                    $rulebase = DH::findFirstElementOrCreate( "rulebase", $xmlRoot );
                }
                elseif( $classtype == "DeviceGroup" )
                {
                    $sharedStore = $sub->owner;
                    $xmlRoot = DH::findFirstElementOrCreate('shared', $sharedStore->xmlroot);

                    $rulebase = DH::findFirstElementOrCreate( "post-rulebase", $xmlRoot );
                }

                $defaultSecurityRules = DH::findFirstElement( "default-security-rules", $rulebase );
                if( $defaultSecurityRules === FALSE )
                    return;

                $rules = DH::findFirstElement( "rules", $defaultSecurityRules );
                if( $rules === FALSE )
                    return;

                $array = array( "intrazone-default", "interzone-default" );
                foreach( $array as $entry)
                {
                    $tmp_XYZzone_xml = DH::findFirstElementByNameAttr( "entry", $entry, $rules );
                    if( $tmp_XYZzone_xml !== null )
                    {
                        $action = DH::findFirstElement( "action", $tmp_XYZzone_xml );
                        if( $action === FALSE )
                        {
                            if( $entry === "intrazone-default" )
                                $action_txt = "allow";
                            elseif( $entry === "interzone-default" )
                                $action_txt = "deny";
                        }
                        else
                            $action_txt = $action->textContent;

                        if( $action_txt == "allow")
                        {
                            $profilesetting = DH::findFirstElement( "profile-setting", $tmp_XYZzone_xml );

                            if( $profilesetting === false )
                                $profilesetting = DH::findFirstElementOrCreate( "profile-setting", $tmp_XYZzone_xml );
                            else
                            {
                                $tmp_XYZzone_xml->removeChild( $profilesetting );
                                $profilesetting = DH::findFirstElementOrCreate( "profile-setting", $tmp_XYZzone_xml );
                            }

                            $group = DH::findFirstElementOrCreate( "group", $profilesetting );
                            $tmp = DH::findFirstElement( "member", $group );
                            if( $tmp === FALSE || ( $tmp === TRUE && $force ) )
                            {
                                $tmp = DH::findFirstElementOrCreate( "member", $group );
                                $tmp->textContent = $secProfGroup;
                            }
                        }
                    }
                }

                if( $context->isAPI )
                {
                    $defaultSecurityRules_xmlroot = DH::findFirstElement( "default-security-rules", $rulebase );
                    if( $defaultSecurityRules === FALSE )
                        return;

                    $xpath = DH::elementToPanXPath($defaultSecurityRules_xmlroot);
                    $con = findConnectorOrDie($object);

                    $getXmlText_inline = DH::dom_to_xml($defaultSecurityRules_xmlroot, -1, FALSE);
                    $con->sendEditRequest($xpath, $getXmlText_inline);
                }

                if( $classtype == "DeviceGroup" )
                    $context->first = false;
            }
        }

    },
    'args' => array(
        'securityProfileGroup' => array('type' => 'string', 'default' => '*nodefault*',
            'help' => "set SecurityProfileGroup to default SecurityRules, if the Rule is an allow rule"
        ),
        'force' => array('type' => 'bool', 'default' => 'false',
            'help' => "per default, SecurityProfileGroupSet only if Rule has no SPG. force=true => add always SPG"
        )
    ),
    'deprecated' => 'this action "defaultsecurityrule-securityprofilegroup-set" is deprecated, you should use "type=rule ruletype=defaultsecurity actions=securityprofile-group-set:XYZ" instead!'
);
*/

DeviceCallContext::$supportedActions['DefaultSecurityRule-SecurityProfile-SetAlert'] = array(
    'name' => 'defaultsecurityrule-securityprofile-setAlert',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;
        $classtype = get_class($object);

        // the action has no argument 'force'
        $force = isset($context->arguments['force']) ? $context->arguments['force'] : FALSE;

        if( $context->first )
        {
            $secProfGroup = "Alert-Only";

            $secProf = array();
            $secProf['VP'] = "Alert-Only-VP";
            $secProf['AS'] = "Alert-Only-AS";
            $secProf['AV'] = "Alert-Only-AV";
            $secProf['URL'] = "Alert-Only-URL";
            $secProf['FB'] = "Alert-Only-FB";
            $secProf['WF'] = "Alert-Only-WF";

            if( $classtype == "VirtualSystem" || $classtype == "DeviceGroup" )
            {
                /** @var VirtualSystem|DeviceGroup $sub */
                $sub = $object;

                //validation, if this group name is available in the relevant store or above
                $tmp_secgroup = $sub->securityProfileGroupStore->find( $secProfGroup );
                if( $tmp_secgroup === null )
                {
                    PH::ACTIONstatus($context, "skipped", "SecurityProfileGroup name: ".$secProfGroup." not found!" );
                    return;
                }
                $tmp_secprof = $sub->VulnerabilityProfileStore->find( $secProf['VP'] );
                if( $tmp_secprof === null )
                {
                    PH::ACTIONstatus($context, "skipped", "SecurityProfile VP name: ".$secProf['VP']." not found!" );
                    return;
                }
                $tmp_secprof = $sub->AntiSpywareProfileStore->find( $secProf['AS'] );
                if( $tmp_secprof === null )
                {
                    PH::ACTIONstatus($context, "skipped", "SecurityProfile AS name: ".$secProf['AS']." not found!" );
                    return;
                }
                $tmp_secprof = $sub->AntiVirusProfileStore->find( $secProf['AV'] );
                if( $tmp_secprof === null )
                {
                    PH::ACTIONstatus($context, "skipped", "SecurityProfile AV name: ".$secProf['AV']." not found!" );
                    return;
                }
                $tmp_secprof = $sub->URLProfileStore->find( $secProf['URL'] );
                if( $tmp_secprof === null )
                {
                    PH::ACTIONstatus($context, "skipped", "SecurityProfile URL name: ".$secProf['URL']." not found!" );
                    return;
                }
                $tmp_secprof = $sub->FileBlockingProfileStore->find( $secProf['FB'] );
                if( $tmp_secprof === null )
                {
                    PH::ACTIONstatus($context, "skipped", "SecurityProfile FB name: ".$secProf['FB']." not found!" );
                    return;
                }
                $tmp_secprof = $sub->WildfireProfileStore->find( $secProf['WF'] );
                if( $tmp_secprof === null )
                {
                    PH::ACTIONstatus($context, "skipped", "SecurityProfile WF name: ".$secProf['WF']." not found!" );
                    return;
                }


                if( $classtype == "VirtualSystem" )
                {
                    $sharedStore = $sub;
                    $xmlRoot = $sharedStore->xmlroot;

                    $rulebase = DH::findFirstElementOrCreate( "rulebase", $xmlRoot );
                }
                elseif( $classtype == "DeviceGroup" )
                {
                    $sharedStore = $sub->owner;
                    $xmlRoot = DH::findFirstElementOrCreate('shared', $sharedStore->xmlroot);

                    $rulebase = DH::findFirstElementOrCreate( "post-rulebase", $xmlRoot );
                }

                $defaultSecurityRules = DH::findFirstElement( "default-security-rules", $rulebase );
                if( $defaultSecurityRules === FALSE )
                    return;

                $rules = DH::findFirstElement( "rules", $defaultSecurityRules );
                if( $rules === FALSE )
                    return;

                $array = array( "intrazone-default", "interzone-default" );
                foreach( $array as $entry)
                {
                    $tmp_XYZzone_xml = DH::findFirstElementByNameAttr( "entry", $entry, $rules );
                    if( $tmp_XYZzone_xml !== null )
                    {
                        $action = DH::findFirstElement( "action", $tmp_XYZzone_xml );
                        if( $action === FALSE )
                        {
                            if( $entry === "intrazone-default" )
                                $action_txt = "allow";
                            elseif( $entry === "interzone-default" )
                                $action_txt = "deny";
                        }
                        else
                            $action_txt = $action->textContent;

                        if( $action_txt == "allow")
                        {
                            $profilesetting = DH::findFirstElement( "profile-setting", $tmp_XYZzone_xml );

                            if( $profilesetting === false )
                            {
                                $profilesetting = DH::findFirstElementOrCreate( "profile-setting", $tmp_XYZzone_xml );
                                $group = DH::findFirstElementOrCreate( "group", $profilesetting );
                                $tmp = DH::findFirstElementOrCreate( "member", $group );

                                $tmp->textContent = $secProfGroup;
                            }

                            else
                            {
                                $profiles = DH::findFirstElement( "profiles", $profilesetting );
                                if( $profiles !== false )
                                {
                                    $seprof = DH::findFirstElement( "url-filtering", $profiles );
                                    if( $seprof === false )
                                    {
                                        $seprof = DH::findFirstElementOrCreate( "url-filtering", $profiles );
                                        $tmp = DH::findFirstElementOrCreate( "member", $seprof );
                                        if( $tmp->textContent === "" || $tmp->textContent === "None" || $tmp->textContent === "none" )
                                            $tmp->textContent = $secProf['URL'];
                                    }
                                    $seprof = DH::findFirstElement( "file-blocking", $profiles );
                                    if( $seprof === false )
                                    {
                                        $seprof = DH::findFirstElementOrCreate( "file-blocking", $profiles );
                                        $tmp = DH::findFirstElementOrCreate( "member", $seprof );
                                        if( $tmp->textContent === "" || $tmp->textContent === "None" || $tmp->textContent === "none" )
                                            $tmp->textContent = $secProf['FB'];
                                    }
                                    $seprof = DH::findFirstElement( "virus", $profiles );
                                    if( $seprof === false )
                                    {
                                        $seprof = DH::findFirstElementOrCreate( "virus", $profiles );
                                        $tmp = DH::findFirstElementOrCreate( "member", $seprof );
                                        if( $tmp->textContent === "" || $tmp->textContent === "None" || $tmp->textContent === "none" )
                                            $tmp->textContent = $secProf['AV'];
                                    }
                                    $seprof = DH::findFirstElement( "spyware", $profiles );
                                    if( $seprof === false )
                                    {
                                        $seprof = DH::findFirstElementOrCreate( "spyware", $profiles );
                                        $tmp = DH::findFirstElementOrCreate( "member", $seprof );
                                        if( $tmp->textContent === "" || $tmp->textContent === "None" || $tmp->textContent === "none" )
                                            $tmp->textContent = $secProf['AS'];
                                    }
                                    $seprof = DH::findFirstElement( "vulnerability", $profiles );
                                    if( $seprof === false )
                                    {
                                        $seprof = DH::findFirstElementOrCreate( "vulnerability", $profiles );
                                        $tmp = DH::findFirstElementOrCreate( "member", $seprof );
                                        if( $tmp->textContent === "" || $tmp->textContent === "None" || $tmp->textContent === "none" )
                                            $tmp->textContent = $secProf['VP'];
                                    }
                                    $seprof = DH::findFirstElement( "wildfire-analysis", $profiles );
                                    if( $seprof === false )
                                    {
                                        $seprof = DH::findFirstElementOrCreate( "wildfire-analysis", $profiles );
                                        $tmp = DH::findFirstElementOrCreate( "member", $seprof );
                                        if( $tmp->textContent === "" || $tmp->textContent === "None" || $tmp->textContent === "none" )
                                            $tmp->textContent = $secProf['WF'];
                                    }
                                }
                            }
                        }
                    }
                }

                if( $context->isAPI )
                {
                    $defaultSecurityRules_xmlroot = DH::findFirstElement( "default-security-rules", $rulebase );
                    if( $defaultSecurityRules === FALSE )
                        return;

                    $xpath = DH::elementToPanXPath($defaultSecurityRules_xmlroot);
                    $con = findConnectorOrDie($object);

                    $getXmlText_inline = DH::dom_to_xml($defaultSecurityRules_xmlroot, -1, FALSE);
                    $con->sendEditRequest($xpath, $getXmlText_inline);
                }

                if( $classtype == "DeviceGroup" )
                    $context->first = false;
            }
        }
    }
);

/*
//this is available with type=rule ruletype=defaultsecurity actions=action-set:XYZ
DeviceCallContext::$supportedActions['DefaultSecurityRule-action-set'] = array(
    'name' => 'defaultsecurityrule-action-set',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;
        $classtype = get_class($object);

        if( $context->arguments['ruletype'] )
            $ruletype = $context->arguments['ruletype'];

        if( $context->arguments['action'] )
            $action = $context->arguments['action'];

        if( $ruletype !== 'intrazone' && $ruletype !== 'interzone' && $ruletype !== 'all' )
        {
            $string ="only ruletype 'intrazone'|'interzone'|'all' is allowed";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        else
            $ruletype .= "-default";

        if( $action !== 'allow' && $action !== 'deny' )
        {
            $string = "only action 'allow' or 'deny' is allowed";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->first )
        {
            if( $classtype == "VirtualSystem" || $classtype == "DeviceGroup" )
            {
                $sub = $object;

                if( $classtype == "VirtualSystem" )
                {
                    $sharedStore = $sub;
                    $xmlRoot = $sharedStore->xmlroot;

                    $rulebase = DH::findFirstElementOrCreate( "rulebase", $xmlRoot );
                }
                elseif( $classtype == "DeviceGroup" )
                {
                    $sharedStore = $sub->owner;
                    $xmlRoot = DH::findFirstElementOrCreate('shared', $sharedStore->xmlroot);

                    $rulebase = DH::findFirstElementOrCreate( "post-rulebase", $xmlRoot );
                }

                $defaultSecurityRules = DH::findFirstElementOrCreate( "default-security-rules", $rulebase );
                $rules = DH::findFirstElementOrCreate( "rules", $defaultSecurityRules );

                if( $ruletype === 'all-default' )
                    $array = array( "intrazone-default", "interzone-default" );
                else
                    $array = array( $ruletype );

                foreach( $array as $entry)
                {
                    $tmp_XYZzone_xml = DH::findFirstElementByNameAttrOrCreate( "entry", $entry, $rules, $sharedStore->xmlroot->ownerDocument );

                    if( $entry === "intrazone-default" )
                        $action_txt = $action;
                    elseif( $entry === "interzone-default" )
                        $action_txt = $action;




                    $xmlAction = DH::findFirstElement( "action", $tmp_XYZzone_xml );
                    if( $xmlAction !== FALSE )
                    {
                        if( $xmlAction->textContent !== $action_txt )
                        {
                            $action = DH::findFirstElementOrCreate( "action", $tmp_XYZzone_xml );
                            $xmlAction->nodeValue = $action_txt;
                        }
                    }
                    else
                    {
                        $xmlAction = DH::findFirstElementOrCreate( "action", $tmp_XYZzone_xml );
                        $xmlAction->nodeValue = $action_txt;
                    }



                    if( $context->isAPI )
                    {
                        $defaultSecurityRules_xmlroot = DH::findFirstElementOrCreate( "default-security-rules", $rulebase );
                        $rules_zml = DH::findFirstElementOrCreate( "rules", $defaultSecurityRules_xmlroot );
                        $tmp_XYZzone_xml = DH::findFirstElementByNameAttr( "entry", $entry, $rules_zml, $sharedStore->xmlroot->ownerDocument );

                        $xpath = DH::elementToPanXPath($defaultSecurityRules_xmlroot);
                        $con = findConnectorOrDie($object);

                        $getXmlText_inline = DH::dom_to_xml($defaultSecurityRules_xmlroot, -1, FALSE);
                        $con->sendEditRequest($xpath, $getXmlText_inline);
                    }

                }



                if( $classtype == "DeviceGroup" )
                    $context->first = false;
            }
        }
    },
    'args' => array(
        'ruletype' => array('type' => 'string', 'default' => '*nodefault*',
            'help' => "define which ruletype; 'intrazone'|'interzone'|'all' "
        ),
        'action' => array('type' => 'string', 'default' => '*nodefault*',
            'help' => "define the action you like to set 'allow'|'deny'"
        )
    )
);
*/

DeviceCallContext::$supportedActions['find-zone-from-ip'] = array(
    'name' => 'find-zone-from-ip',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        //
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $device = $context->object;

        if( get_class( $device ) !== "VirtualSystem" && get_class( $device ) !== "ManagedDevice" )
        {
            print get_class( $device )."\n";
            derr( "not of type 'VirtualSystem' / 'ManagedDevice', not supporedted" );
        }

        $zoneContainer = new ZoneRuleContainer( null );
        $system = $device;
        $configIsOnLocalFirewall = FALSE;
        if( get_class( $device ) == "VirtualSystem" )
        {
            $zones = $device->zoneStore->getAll();
            foreach( $zones as $zone )
            {
                #print "add Zone: ".$zone->name()."\n";
                $zoneContainer->addZone( $zone, false );
            }
        }

        elseif( get_class( $device ) == "ManagedDevice" )
        {
            $configIsOnLocalFirewall = TRUE;
            $context->arguments['template'] = "api@".$device->name();
        }

        $ip_address = $context->arguments['ip'];
        if( strpos( $ip_address, ":" ) !== FALSE )
            derr( "IPv6 is NOT yet supported", null, FALSE );


        $ip = new Address( $ip_address, null );
        $ip->setType( "ip-netmask", false);
        $ip->setValue( $ip_address, false );

        $addressContainer = new AddressRuleContainer( null );
        $addressContainer->addObject( $ip );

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

        $serial = panos_object_hash($device->owner);


        if( !isset($context->cachedIPmapping[$serial]) )
        {
            if( $system->isDeviceGroup() || $system->isPanorama() || $system->isManagedDevice() )
            {
                $firewall = null;
                $panorama = $system;
                if( $system->isDeviceGroup() )
                    $panorama = $system->owner;

                if( $context->arguments['template'] == $context->actionRef['args']['template']['default'] )
                    derr('with Panorama configs, you need to specify a template name');

                if( !$system->isManagedDevice() )
                    if( $context->arguments['virtualRouter'] == $context->actionRef['args']['virtualRouter']['default'] )
                        derr('with Panorama configs, you need to specify virtualRouter argument. Available virtual routes are: ');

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
                        derr("cannot find Template named '{$context->arguments['template']}'. Available template list:" . PH::list_to_string($panorama->templates));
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

                    derr("cannot find VirtualRouter named '{$context->arguments['virtualRouter']}' in Template '{$context->arguments['template']}'. Available VR list: " . PH::list_to_string($tmpVar), null, false);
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
                        derr("cannot autodetermine resolution context from Template '{$context->arguments['template']}' VR '{$context->arguments['virtualRouter']}'' , multiple VSYS are available: " . PH::list_to_string($vsysConcernedByVR) . ". Please provide choose a VSYS.");
                    }
                    else
                    {
                        if( $configIsOnLocalFirewall )
                            $vsys = $firewall->findVirtualSystem($context->arguments['vsys']);
                        else
                            $vsys = $template->deviceConfiguration->findVirtualSystem($context->arguments['vsys']);
                        if( $vsys === null )
                            derr("cannot find VSYS '{$context->arguments['vsys']}' in Template '{$context->arguments['template']}'");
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
                    derr("VirtualRouter named '{$context->arguments['virtualRouter']}' not found");

                #print "router: ".$virtualRouterToProcess->name()."\n";
            }
            else
            {
                $vRouters = $system->owner->network->$RouterStore->virtualRouters();
                $foundRouters = array();

                foreach( $vRouters as $router )
                {
                    #print "router: ".$router->name()."\n";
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
                    derr("more than 1 suitable virtual routers found, please specify one of the following: " . PH::list_to_string($foundRouters), null, false);
                if( count($foundRouters) == 0 )
                    derr("no suitable VirtualRouter found, please force one or check your configuration", null, false);

                $virtualRouterToProcess = $foundRouters[0];
            }
            $context->cachedIPmapping[$serial] = $virtualRouterToProcess->getIPtoZoneRouteMapping($system);
        }


        $ipMapping = &$context->cachedIPmapping[$serial];
        #print_r( $ipMapping );

        if( $addressContainer->isAny() )
        {
            $string = "address container is ANY()";
            PH::ACTIONstatus($context, "SKIPPED", $string);
            return;
        }


        $resolvedZonesv4 = &$addressContainer->calculateZonesFromIP4Mapping($ipMapping['ipv4']);
        $resolvedZonesv6 = &$addressContainer->calculateZonesFromIP6Mapping($ipMapping['ipv6']);
        $resolvedZones = $resolvedZonesv4 + $resolvedZonesv6;

        if( count($resolvedZones) == 0 )
        {
            $string = "no zone resolved (FQDN?)";
            PH::ACTIONstatus($context, "WARNING", $string);
            return;
        }

        $padding = "     ";
        foreach( $resolvedZones as $zoneName => $zone )
        {
            if( $device->isManagedDevice() )
                PH::print_stdout( $padding."* Hostname: ".$device->hostname );

            PH::print_stdout( $padding."* Zone: ".$zoneName );


            if( $device->isVirtualSystem() )
            {
                $zone_obj = $device->zoneStore->find( $zoneName );
                $interfaces = $zone_obj->attachedInterfaces->getAll();
                foreach( $interfaces as $interface )
                    $interface->display();
            }
        }


    },
    'args' => array(
        'ip' => array('type' => 'string',
            'default' => '*noDefault*',
            'help' => "Please bring in an IP-Address, to find the corresponding Zone."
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
        " itself (like vsys or template name you will have to manually provide them.\n\n" .
        "Usage examples:\n\n" .
        "    - find-zone-from-ip:8.8.8.8\n" .
        "    - find-zone-from-ip:8.8.8.8,vr1\n" .
        "    - find-zone-from-ip:8.8.8.8,vr3,api@0011C890C,vsys1\n" .
        "    - find-zone-from-ip:8.8.8.8,vr5,Datacenter_template\n" .
        "    - find-zone-from-ip:8.8.8.8,vr3,file@firewall.xml,vsys1\n"
);


DeviceCallContext::$supportedActions['system-mgt-config_users'] = array(
    'name' => 'system-mgt-config_users',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;
        $classtype = get_class($object);
        

        if( $context->first )
        {
            $cursor = DH::findXPathSingleEntryOrDie( "/config/mgt-config", $context->object->owner->xmldoc);

            $cursor = DH::findFirstElement('users', $cursor);
            // a configuration without local users ( before: "Attempt to read property childNodes on false" )
            if( $cursor === FALSE )
            {
                PH::print_stdout( $context->padding . "* no users in /config/mgt-config" );
                $context->first = false;
                return;
            }

            foreach( $cursor->childNodes as $user )
            {
                if( $user->nodeType != XML_ELEMENT_NODE ) continue;

                PH::print_stdout();
                PH::print_stdout("NAME: '" . PH::boldText($user->getAttribute('name')) . "'");

                foreach( $user->childNodes as $node )
                {
                    if( $node->nodeType != XML_ELEMENT_NODE )
                        continue;

                    if( $node->nodeName === "authentication-profile" )
                    {
                        PH::print_stdout("  - AUTHENTICATION-PROFILE: '" . PH::boldText($node->textContent) . "'");
                    }
                    elseif( $node->nodeName === "permissions" )
                    {
                        //role-based
                        $cursor = DH::findFirstElement('role-based', $node);

                        foreach( $cursor->childNodes as $node2 )
                        {
                            if( $node2->nodeType != XML_ELEMENT_NODE )
                                continue;

                            PH::print_stdout("  - ROLE: '" . PH::boldText($node2->nodeName) . "'");

                            if( $node2->nodeName == "custom" )
                            {
                                $customProfile = DH::findFirstElement('profile', $node2);
                                $customDGProfile = DH::findFirstElement( 'dg-template-profiles', $node2);
                                if( $customProfile !== FALSE )
                                {
                                    $profileName = $customProfile->textContent;
                                    PH::print_stdout("  - Profile:: '" . PH::boldText( $profileName ) . "'");
                                }
                                elseif( $customDGProfile !== FALSE )
                                {
                                    $customEntry = DH::findFirstElement('entry', $customDGProfile);
                                    $entryName = DH::findAttribute( 'name', $customEntry );

                                    $customEntry = DH::findFirstElement('profile', $customEntry);

                                    $profileName = $customEntry->textContent;
                                    PH::print_stdout("  - AccessDomain: '".PH::boldText($entryName)."'" );
                                    PH::print_stdout("  - DG-Template Profile: '" . PH::boldText( $profileName ) . "'");
                                }
                            }
                        }
                    }
                }
                PH::print_stdout();
                PH::print_stdout("-----------------");
            }

            $context->first = FALSE;
        }
    },
    'help' => "This Action will display the configured Admin users on the Device"
);



DeviceCallContext::$supportedActions['system-restart'] = array(
    'name' => 'system-restart',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;
        $classtype = get_class($object);


        if( $context->first )
        {

            $apiArgs = array();
            $apiArgs['type'] = 'op';
            $apiArgs['cmd'] = '<request><restart><system></system></restart></request>';

            if( $context->isAPI )
            {
                $response = $context->connector->sendRequest($apiArgs);
                $cursor = DH::findXPathSingleEntryOrDie('/response', $response);
                $cursor = DH::findFirstElement('result', $cursor);
            }
            else
                derr( "only working in API mode" );


            PH::print_stdout( $cursor->textContent );
            PH::print_stdout( "Device reboot in progress" );

            if( $classtype == "DeviceGroup" )
                $context->first = FALSE;
        }
    },
    'help' => "This Action is rebooting the Device"
);

DeviceCallContext::$supportedActions['system-admin-session'] = array(
    'name' => 'system-admin-session',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;
        $classtype = get_class($object);

        $action = $context->arguments['action'];

        if( $context->first )
        {
            $apiArgs = array();
            $apiArgs['type'] = 'op';
            $apiArgs['cmd'] = '<show><admins></admins></show>';

            if( $context->isAPI )
            {
                $response = $context->connector->sendRequest($apiArgs);
                $cursor = DH::findXPathSingleEntryOrDie('/response', $response);
                $cursor = DH::findFirstElement('result', $cursor);
                $cursor = DH::findFirstElement('admins', $cursor);
            }
            else
                derr( "only working in API mode" );


            foreach( $cursor->childNodes as $admin)
            {
                if( $admin->nodeType != XML_ELEMENT_NODE )
                    continue;

                PH::print_stdout();

                $tmpString = DH::findFirstElement('admin', $admin);
                if( $tmpString !== FALSE )
                {
                    $adminUser = $tmpString->textContent;
                    $string = "   - USER: ";
                    PH::print_stdout(str_pad($string, 22) . $tmpString->textContent);
                }

                $tmpString = DH::findFirstElement('from', $admin);
                if( $tmpString !== FALSE )
                {
                    $string = "   - IP: ";
                    PH::print_stdout(str_pad($string, 22) . $tmpString->textContent);
                }

                $tmpString = DH::findFirstElement('type', $admin);
                if( $tmpString !== FALSE )
                {
                    $string = "   - TYPE: ";
                    PH::print_stdout(str_pad($string, 22) . $tmpString->textContent);
                }

                $tmpString = DH::findFirstElement('session-start', $admin);
                if( $tmpString !== FALSE )
                {
                    $sessionStart = $tmpString->textContent;
                    $string = "   - SESSION START: ";
                    PH::print_stdout(str_pad($string, 22) . $tmpString->textContent);
                }

                $tmpString = DH::findFirstElement('idle-for', $admin);
                if( $tmpString !== FALSE )
                {
                    $idleTime = $tmpString->textContent;
                    $idleTime = str_replace( "s", "", $idleTime);
                    $string = "   - SESSION IDLE for: ";
                    PH::print_stdout( str_pad( $string, 22 ).$tmpString->textContent);
                }

                $tmpString = DH::findFirstElement('session-expiry', $admin);
                if( $tmpString !== FALSE )
                {
                    $string = "   - SESSION EXPIRY: ";
                    PH::print_stdout( str_pad( $string, 22 ).$tmpString->textContent);
                }
//


                if( $action == "delete" )
                {
                    $hours = $context->arguments['idle-since-hours'];
                    if( is_integer($hours) )
                        derr( "argument need to be an integer" );


                    $time = time() - ($hours * 3600);
                    $calculatedtime = date('Y/m/d H:i:s', $time);

                    $dateTime = new DateTime($sessionStart);
                    $sessiontime = $dateTime->format('Y/m/d H:i:s'); // 15th Apr 2010



                    $seconds = strtotime("1970-01-01 $idleTime UTC");
                    #PH::print_stdout( "      * idle seconds: ".$seconds );
                    $actual = date('Y/m/d H:i:s');
                    $idlesince = strtotime( $actual ) - $seconds;
                    $idleTime = date("Y-m-d H:i:s", $idlesince);



                    if( strpos( $adminUser,"panorama" ) !== false )
                    {
                        PH::ACTIONstatus( $context, "SKIPPED", "needed for Panorama connection");
                        continue;
                    }


                    PH::print_stdout();
                    PH::print_stdout(  "      * Idle since : ".$idleTime);//." - ".strtotime( $idleTime ) );
                    PH::print_stdout( "      * deletion, if Idle before: ".$calculatedtime );//. " - ".strtotime( $calculatedtime ) );
                    #if( $time < $dateTime )
                    if( strtotime($calculatedtime) < strtotime($idleTime) )
                    {
                        PH::print_stdout();
                        PH::print_stdout( "      * this session is not old enough - skipped for deletion");
                        PH::print_stdout();
                        PH::print_stdout( "-------------------");
                        continue;
                    }


                    PH::print_stdout();
                    PH::print_stdout( "      * action delete is defined - deleting this admin session:");

                    $apiArgs = array();
                    $apiArgs['type'] = 'op';
                    $apiArgs['cmd'] = '<delete><admin-sessions><username>'.$adminUser.'</username></admin-sessions></delete>';

                    $response = $context->connector->sendRequest($apiArgs);
                    $cursor = DH::findXPathSingleEntryOrDie('/response', $response);
                    $cursor = DH::findFirstElement('result', $cursor);

                    PH::print_stdout( "   * ".$cursor->textContent );
                }

                PH::print_stdout();
                PH::print_stdout( "-------------------");
            }

            if( $classtype == "DeviceGroup" )
                $context->first = FALSE;
        }
    },
    'args' => array(
        'action' => array('type' => 'string', 'default' => 'display'),
        'idle-since-hours' => array('type' => 'string', 'default' => '8')
    ),
    'help' => "This Action is displaying the actual logged in admin sessions | possible action 'display' 'delete'"
);

DeviceCallContext::$supportedActions[] = array(
    'name' => 'xml-extract',
    'GlobalInitFunction' => function( DeviceCallContext $context)
    {
        $context->newdoc = new DOMDocument;
        $context->newdoc->preserveWhiteSpace = false;
        $context->newdoc->formatOutput = true;
        $context->rule = $context->newdoc->createElement('devices');
        $context->newdoc->appendChild($context->rule);

        $context->store = null;
    },
    'MainFunction' => function( DeviceCallContext $context)
    {
        $rule = $context->object;

        if( $context->store === null )
            $context->store = $rule->owner;


        $node = $context->newdoc->importNode($rule->xmlroot, true);
        $context->rule->appendChild($node);



    },
    'GlobalFinishFunction' => function(DeviceCallContext $context)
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

DeviceCallContext::$supportedActions['authkey-set'] = array(
    'name' => 'authkey-set',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;
        $classtype = get_class($object);

        if( !$object->owner->isFirewall() )
            derr("this device action is only working against Firewall device", null, false);

        $authkey = $context->arguments['authkey'];
        if( $authkey == '*nodefault*')
            derr("authkey not set", null, false);

        if( strpos($authkey, '$$colon$$') !== FALSE )
            $authkey = str_replace('$$colon$$', ":", $authkey);

        if( $context->first )
        {
            $apiArgs = array();
            $apiArgs['type'] = 'op';
            $apiArgs['cmd'] = '<request><authkey><set>'.$authkey.'</set></authkey></request>';

            if( $context->isAPI )
            {
                $response = $context->connector->sendRequest($apiArgs);
                $cursor = DH::findXPathSingleEntryOrDie('/response/msg', $response);

                PH::print_stdout( $cursor->textContent);
            }
            else
                derr( "only working in API mode" );


            $context->first = FALSE;
        }
    },
    'args' => array(
        'authkey' => array('type' => 'string', 'default' => '*nodefault*')
    ),
    'help' => "This Action is displaying the actual logged in admin sessions"
);

DeviceCallContext::$supportedActions['authkey-display-default'] = array(
    'name' => 'authkey-display-default',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;

        $classtype = get_class($object);

        if( !$object->owner->isPanorama() )
            derr("this device action is only working against Panorama device", null, false);

        if( $context->first )
        {
            $apiArgs = array();
            $apiArgs['type'] = 'op';
            $apiArgs['cmd'] = '<request><authkey><list>default</list></authkey></request>';

            if( $context->isAPI )
            {
                $response = $context->connector->sendRequest($apiArgs);
                $cursor = DH::findXPathSingleEntryOrDie('/response/result/authkey', $response);

                #DH::DEBUGprintDOMDocument($cursor);
                #PH::print_stdout( $cursor->textContent);

                $key = DH::findXPathSingleEntryOrDie('/entry[@name="default"]/key', $cursor);
                $count = DH::findXPathSingleEntryOrDie('/entry[@name="default"]/count', $cursor);
                #DH::DEBUGprintDOMDocument($key);
                PH::print_stdout();
                PH::print_stdout( "#########################################################");
                PH::print_stdout( "AUTHKEY: '". $key->textContent."'");
                PH::print_stdout("count: '".$count->textContent."'");
            }
            else
                derr( "only working in API mode" );


            $context->first = FALSE;
        }
    },
    'help' => "This Action is displaying the default authkey available in the Panorama"
);

DeviceCallContext::$supportedActions['authkey-display-all'] = array(
    'name' => 'authkey-display-all',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;

        $classtype = get_class($object);

        if( !$object->owner->isPanorama() )
            derr("this device action is only working against Panorama device", null, false);

        if( $context->first )
        {
            $apiArgs = array();
            $apiArgs['type'] = 'op';
            $apiArgs['cmd'] = '<request><authkey><list>*</list></authkey></request>';

            if( $context->isAPI )
            {
                $response = $context->connector->sendRequest($apiArgs);
                $cursor = DH::findXPathSingleEntryOrDie('/response/result/authkey', $response);

                foreach( $cursor->childNodes as $node )
                {

                    $name = DH::findAttribute("name", $node);
                    $name2 = DH::findFirstElement("name", $node);
                    $key = DH::findFirstElement("key", $node);
                    $count = DH::findFirstElement("count", $node);
                    $lifetime = DH::findFirstElement("lifetime", $node);

                    PH::print_stdout( "#########################################################");
                    #PH::print_stdout( "AUTHKEY: '". $key->textContent."'");
                    PH::print_stdout( "NAME: '". $name2->textContent."'");
                    PH::print_stdout( "LIFETIME: '". $lifetime->textContent."' [".strval(round(intval($lifetime->textContent)/60/60, 0))."h]");
                    PH::print_stdout("COUNT: '".$count->textContent."'");

                    $apiArgs = array();
                    $apiArgs['type'] = 'op';
                    $apiArgs['cmd'] = '<request><authkey><list>'.$name2->textContent.'</list></authkey></request>';

                    $response = $context->connector->sendRequest($apiArgs);
                    $cursor = DH::findXPathSingleEntryOrDie('/response/result/authkey', $response);

                    $key = DH::findXPathSingleEntryOrDie('/entry[@name="'.$name2->textContent.'"]/key', $cursor);

                    PH::print_stdout( "AUTHKEY: '". $key->textContent."'");
                }

            }
            else
                derr( "only working in API mode" );


            $context->first = FALSE;
        }
    },
    'help' => "This Action is displaying the default authkey available in the Panorama"
);

DeviceCallContext::$supportedActions['authkey-add'] = array(
    'name' => 'authkey-add',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;

        $classtype = get_class($object);
        $authkeyName = $context->arguments['authkey-name'];
        $authkeyLifetime = $context->arguments['lifetime'];

        if( !$object->owner->isPanorama() )
            derr("this device action is only working against Panorama device", null, false);

        if( $context->first )
        {
            $apiArgs = array();
            $apiArgs['type'] = 'op';
            #lifetime in minutes 1440 -> 1day
            $apiArgs['cmd'] = '<request><authkey><add><name>'.$authkeyName.'</name><lifetime>'.$authkeyLifetime.'</lifetime><count>100</count></add></authkey></request>';

            if( $context->isAPI )
            {
                $response = $context->connector->sendRequest($apiArgs);
                $cursor = DH::findXPathSingleEntryOrDie('/response', $response);

                PH::print_stdout();
                PH::print_stdout( "#########################################################");
                DH::DEBUGprintDOMDocument($cursor);

            }
            else
                derr( "only working in API mode" );


            $context->first = FALSE;
        }
    },
    'args' => array(
        'authkey-name' => array('type' => 'string', 'default' => 'pan-os-php-authkey'),
        'lifetime' => array('type' => 'string', 'default' => '86400')
    ),
    'help' => "This Action is displaying the default authkey available in the Panorama"
);

DeviceCallContext::$supportedActions['telemetry-enable'] = array(
    'name' => 'telemetry-enable',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context) {
        $object = $context->object;

        $telemetryEnable = $context->arguments['enable'];

        if( $telemetryEnable != "yes" && $telemetryEnable != "no" )
            derr( "enable value can only be 'yes' or 'no'", null, FALSE );

        if ($object->owner->isPanorama())
            derr("this device action is only working against Firewall device", null, false);

        if ($context->first)
        {
            $xpath = "/config/devices/entry[@name='localhost.localdomain']/deviceconfig/system/device-telemetry";


            $elementArray = array();
            $elementArray[] = "<device-health-performance>".$telemetryEnable."</device-health-performance>";
            $elementArray[] = "<product-usage>".$telemetryEnable."</product-usage>";
            $elementArray[] = "<threat-prevention>".$telemetryEnable."</threat-prevention>";


            if( $context->isAPI )
            {
                foreach( $elementArray as $element )
                {
                    $response = $context->connector->sendSetRequest($xpath, $element);
                    $cursor = DH::findXPathSingleEntryOrDie('/response', $response);

                    PH::print_stdout();
                    PH::print_stdout( "#########################################################");
                    DH::DEBUGprintDOMDocument($cursor);
                }


            }
            else
                derr( "only working in API mode" );


            $context->first = FALSE;
        }
    },
    'args' => array(
        'enable' => array('type' => 'string', 'default' => 'no')
    ),
    'help' => "enable function: possible values: 'yes' or 'no'"
);

DeviceCallContext::$commonActionFunctions['rename_characters'] = array(
    'function' => function (string $str)
    {
        //not possible to replace it in general
        $chars = array("\u0026amp;", "'", "ä", "ö", "ü", "Ä" , "Ö", "Ü", "ß", "+", "#", "*", "?", ",", ";", ":", "(", ")", "[", "]", "\\", "\r\n", "\n", "\r", "\t", "\0", "\x0B", "/");

        foreach( $chars as $char )
        {

            if( $char === "ä" )
                $str = str_replace($char, "ae", $str);
            elseif( $char === "ö" )
                $str = str_replace($char, "oe", $str);
            elseif( $char === "ü" )
                $str = str_replace($char, "ue", $str);
            elseif( $char === "Ä" )
                $str = str_replace($char, "Ae", $str);
            elseif( $char === "Ö" )
                $str = str_replace($char, "Oe", $str);
            elseif( $char === "Ü" )
                $str = str_replace($char, "Ue", $str);
            elseif( $char === "ß" )
                $str = str_replace($char, "ss", $str);
            else
                $str = str_replace($char, "", $str);
        }


        return $str;
    }
);

DeviceCallContext::$supportedActions['rename-wrong-characters'] = array(
    'name' => 'rename-wrong-characters',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context)
    {
        $f = DeviceCallContext::$commonActionFunctions['rename_characters']['function'];

        $vsys = $context->object;

        if( get_class($vsys) !== "DeviceGroup" and get_class($vsys) !== "VirtualSystem" )
        {
            derr( "only working for DeviceGroups or VirtualSystems", null, false );
        }

        $tmp_services = $vsys->serviceStore->all();
        foreach( $tmp_services as $object)
        {
            $oldName = $object->name();
            $newName = $f($oldName);
            #$newName = strip_wrong_chars($oldName);

            if( $oldName !==  $newName )
                $object->setName($newName);
        }

        //get all address / address-groups rename it
        $tmp_addresses = $vsys->addressStore->all();
        foreach( $tmp_addresses as $object)
        {
            $oldName = $object->name();
            $newName = $f($oldName);
            #$newName = strip_wrong_chars($oldName);

            if( $oldName !==  $newName  && $object !== null )
                $object->setName($newName);
        }

        //get all sec rules rename it
        $tmp_rules = $vsys->securityRules->rules();
        foreach ( $tmp_rules as $object)
        {
            $oldName = $object->name();
            $newName = $f($oldName);
            #$newName = strip_wrong_chars($oldName);

            $newName = trim($newName);

            if( $oldName !==  $newName )
            {
                $final_newName = $object->owner->findAvailableName($newName);
                $object->setName($final_newName);
            }

        }

        //get all nat rules rename it
        $tmp_rules = $vsys->natRules->rules();
        foreach ( $tmp_rules as $object)
        {
            $oldName = $object->name();
            $newName = $f($oldName);
            #$newName = strip_wrong_chars($oldName);

            $newName = trim($newName);

            if( $oldName !==  $newName )
            {
                $final_newName = $object->owner->findAvailableName($newName);
                $object->setName($final_newName);
            }

        }
    },
    'args' => array(
        'enable' => array('type' => 'string', 'default' => 'no')
    ),
    'help' => "enable function: possible values: 'yes' or 'no'"
);

DeviceCallContext::$supportedActions['threat-report-bp-change-plan'] = array(
    'name' => 'threat-report-bp-change-plan',
    'GlobalInitFunction' => function (DeviceCallContext $context) {
        $context->first = true;
    },
    'MainFunction' => function (DeviceCallContext $context)
    {
        $vsys = $context->object;

        $csvFileName = $context->arguments['csvfilename'];
        $timeRange = $context->arguments['days'];

        if( $context->first )
        {
            if( get_class($vsys) !== "DeviceGroup" and get_class($vsys) !== "VirtualSystem" )
                derr( "only working for DeviceGroups or VirtualSystems", null, false );

            $time_validation = array( "30", "60", "90" );
            if( !in_array( $timeRange, $time_validation ) )
                derr( "possible values for days argument: ".implode(", ", $time_validation), null, false );

            $timePeriod = 'last-'.$timeRange.'-days';

            $report = $vsys->owner->API_getThreats_BP_changeplan( $timePeriod );

            if( !empty($report) )
            {
                $out = fopen($csvFileName, 'w');
                fputcsv($out, array_keys($report[0]), ",", '"', "");
                foreach ($report as $fields)
                    fputcsv($out, $fields, ",", '"',"");

                fclose($out);
            }
            else
            {
                //empty file with:
                $string = "rule,action,count\n";
                file_put_contents($csvFileName, $string);
            }


            $context->first = false;
        }

    },
    'args' => array(
        'csvfilename' => array('type' => 'string', 'default' => 'bp_threat_report.csv'),
        'days' => array('type' => 'string', 'default' => '30')
    ),
    'help' => "enable function: possible values: 'yes' or 'no'"
);


