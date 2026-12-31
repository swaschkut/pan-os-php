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


/** a service of tcp / udp (no group, no tmp object) - else SKIPPED, FALSE */
function serviceEditable( ServiceCallContext $context ): bool
{
    $o = $context->object;
    if( $o->isGroup() || $o->isTmpSrv() || !( $o->isTcp() || $o->isUdp() ) )
    {
        PH::ACTIONstatus( $context, "SKIPPED", "because object is no service of tcp / udp" );
        return FALSE;
    }
    return TRUE;
}

/** a port list: the aliases, '|' or ';' for ',' - null: not a list of ports / ranges 0-65535 */
function servicePortList( string $ports ): ?string
{
    $ports = str_replace( array( '|', ';', ' ' ), array( ',', ',', '' ), PH::textAliases( trim( $ports ) ) );
    if( $ports === '' || strlen( $ports ) > 1023 || !preg_match( '/^[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?)*$/', $ports ) )
        return null;
    foreach( explode( ',', $ports ) as $p )
    {
        $r = explode( '-', $p );
        if( (int)$r[0] > 65535 || ( isset( $r[1] ) && ( (int)$r[1] > 65535 || (int)$r[1] < (int)$r[0] ) ) )
            return null;
    }
    return $ports;
}

ServiceCallContext::$supportedActions[] = array(
    'name' => 'protocol-set',
    'MainFunction' => function (ServiceCallContext $context) {
        $o = $context->object;
        if( !serviceEditable( $context ) )
            return;
        $protocol = $context->arguments['protocol'];
        if( ( $protocol === 'tcp' && $o->isTcp() ) || ( $protocol === 'udp' && $o->isUdp() ) )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "because the protocol is " . $protocol . " already" );
            return;
        }
        $o->setProtocol( $protocol );
        if( $context->isAPI )
            $o->API_sync();
        PH::ACTIONlog( $context, "protocol " . $protocol . ( $protocol === 'udp' ? " (half-close / time-wait timeout: inherit)" : "" ) );
    },
    'args' => array(
        'protocol' => array( 'type' => 'string', 'default' => '*nodefault*', 'choices' => array( 'tcp', 'udp' ) )
    ),
    'help' => "sets the protocol of a service (tcp / udp); ports and timeout stay. Example: 'actions=protocol-set:udp'"
);

ServiceCallContext::$supportedActions[] = array(
    'name' => 'dstport-set',
    'MainFunction' => function (ServiceCallContext $context) {
        $o = $context->object;
        if( !serviceEditable( $context ) )
            return;
        $ports = servicePortList( $context->arguments['ports'] );
        if( $ports === null )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "because '" . $context->arguments['ports'] . "' is no list of ports / ranges 0-65535 (e.g. 80|443|8000-8080)" );
            return;
        }
        if( $ports === $o->getDestPort() )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "because the destination port is the same" );
            return;
        }
        if( $context->isAPI )
            $o->API_setDestPort( $ports );
        else
            $o->setDestPort( $ports );
        PH::ACTIONlog( $context, "destination port " . $ports );
    },
    'args' => array(
        'ports' => array( 'type' => 'string', 'default' => '*nodefault*',
            'help' => "ports / ranges, separated by | (or ; or \$\$comma\$\$), e.g. 80|443|8000-8080" )
    ),
    'help' => "sets the destination port(s) of a service. Example: 'actions=dstport-set:80|443|8000-8080'"
);

ServiceCallContext::$supportedActions[] = array(
    'name' => 'delete',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;

        if( $object->countReferences() != 0 )
        {
            $string = "this object is used by other objects and cannot be deleted (use delete-Force to try anyway)";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $object->isUsedViaSameNameOverride() )
        {
            $string = "this object has no direct reference, but through a same-name object in another device-group level (Shared / ancestor / descendant) Panorama pushes this object and firewalls use it (use delete-Force to try anyway)";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
            $object->owner->API_remove($object);
        else
            $object->owner->remove($object);
    },
);

ServiceCallContext::$supportedActions[] = Array(
    'name' => 'delete-Force',
    'MainFunction' => function ( ServiceCallContext $context ) {
        $object = $context->object;

        if( $object->countReferences() != 0 )
        {
            $string = "this object seems to be used so deletion may fail.";
            PH::ACTIONstatus($context, "WARNING", $string);
        }
        if( $object->isUsedViaSameNameOverride() )
        {
            $string = "firewalls use this object through a same-name object in another device-group level: deleting it changes what Panorama pushes";
            PH::ACTIONstatus( $context, "WARNING", $string );
        }

        if( $context->isAPI )
            $object->owner->API_remove($object);
        else
            $object->owner->remove($object);
    },
);

ServiceCallContext::$supportedActions[] = array(
    'name' => 'decommission',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;

        if( $context->arguments['file'] !== "false" )
        {
            if( !isset($context->cachedList) )
            {
                $text = file_get_contents($context->arguments['file']);

                if( $text === FALSE )
                    derr("cannot open file '{$context->arguments['file']}");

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
        }
        else
            $list[] = $object->name();

        foreach( $list as $key => $item )
        {
            if( $object->countReferences() != 0 )
            {
                $string = "delete all references: " ;
                PH::ACTIONlog( $context, $string );
                $object->display_references();

                if( $context->isAPI )
                    $object->API_removeWhereIamUsed(TRUE);
                else
                    $object->removeWhereIamUsed(TRUE);
            }

            //error handling enabled because of address object reference settings in :
            //- interfaces: ethernet/vlan/loopback/tunnel
            //- IKE gateway
            // is not implemented yet
            PH::enableExceptionSupport();
            try
            {
                if( $object->owner != null )
                {
                    if( $context->isAPI )
                        $object->owner->API_remove($object);
                    else
                        $object->owner->remove($object);
                    $string = "finally delete address object: " . $object->name();
                    PH::ACTIONlog( $context, $string );
                }


            } catch(Exception $e)
            {
                PH::disableExceptionSupport();
                PH::print_stdout();
                PH::print_stdout();
                $string = PH::boldText("  ***** an error occured : ") . $e->getMessage();
                PH::ACTIONlog( $context, $string );

                $string = PH::boldText("address object: " . $object->name() . " can not be removed. Check error message above.");
                PH::ACTIONlog( $context, $string );

                return;
            }
        }
    },
    'args' => array(
        'file' => array('type' => 'string', 'default' => 'false'),
    ),
);

ServiceCallContext::$supportedActions[] = array(
    'name' => 'addObjectWhereUsed',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;
        $objectRefs = $object->getReferences();

        $foundObject = $object->owner->find($context->arguments['objectName']);

        if( $foundObject === null )
            derr("cannot find an object named '{$context->arguments['objectName']}'");

        $clearForAction = TRUE;
        foreach( $objectRefs as $objectRef )
        {
            $class = get_class($objectRef);
            if( $class != 'ServiceRuleContainer' && $class != 'ServiceGroup' )
            {
                $clearForAction = FALSE;
                $string = "because its used in unsupported class $class";
                PH::ACTIONstatus( $context, "SKIPPED", $string );
                break;
            }
        }
        if( $clearForAction )
        {
            foreach( $objectRefs as $objectRef )
            {
                $class = get_class($objectRef);
                if( $class == 'ServiceRuleContainer' || $class == 'ServiceGroup' )
                {
                    $string = "adding in {$objectRef->toString()}";
                    PH::ACTIONlog( $context, $string );

                    // a service group has addMember(), a rule add()
                    if( $class == 'ServiceGroup' )
                    {
                        if( $context->isAPI )
                            $objectRef->API_addMember($foundObject);
                        else
                            $objectRef->addMember($foundObject);
                    }
                    elseif( $context->isAPI )
                        $objectRef->API_add($foundObject);
                    else
                        $objectRef->add($foundObject);
                }
                else
                {
                    derr('unsupported class');
                }

            }
        }
    },
    'args' => array('objectName' => array('type' => 'string', 'default' => '*nodefault*')),
);

ServiceCallContext::$supportedActions[] = array(
    'name' => 'replaceWithObject',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;
        $objectRefs = $object->getReferences();

        $foundObject = $object->owner->find($context->arguments['objectName']);

        if( $foundObject === null )
            derr("cannot find an object named '{$context->arguments['objectName']}'");

        /** @var ServiceGroup|ServiceRuleContainer $objectRef */

        foreach( $objectRefs as $objectRef )
        {
            $string = "replacing in {$objectRef->toString()}";
            PH::ACTIONlog( $context, $string );

            if( $objectRef === $foundObject || $objectRef->name() == $foundObject->name() )
            {
                $string = "cannot replace an object by itself";
                PH::ACTIONstatus( $context, "SKIPPED", $string );
                continue;
            }
            if( $context->isAPI )
                $objectRef->API_replaceReferencedObject($object, $foundObject);
            else
                $objectRef->replaceReferencedObject($object, $foundObject);
        }

    },
    'args' => array('objectName' => array('type' => 'string', 'default' => '*nodefault*')),
);

ServiceCallContext::$supportedActions[] = array(
    'name' => 'exportToExcel',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;
        $context->objectList[] = $object;
    },
    'GlobalInitFunction' => function (ServiceCallContext $context) {
        $context->objectList = array();
    },
    'GlobalFinishFunction' => function (ServiceCallContext $context) {
        $args = &$context->arguments;
        $filename = $args['filename'];

        if( isset( $_SERVER['REQUEST_METHOD'] ) )
            $filename = "project/html/".$filename;

        $addWhereUsed = FALSE;
        // the firewalls / Prisma Access deployments the rules reach that use the object
        $addReachedDevices = isset($context->arguments['additionalFields']['ReachedDevices']);
        $isSCM = SCMCommon::isSCM( $context->baseObject );
        $addUsedInLocation = FALSE;
        $addResolveGroupSRVCoverage = FALSE;
        $addNestedMembers = FALSE;
        $addResolveSRVNestedMembers = FALSE;
        $addResolveLocationNestedMembers = FALSE;
        $addNestedMembersCount = FALSE;

        $optionalFields = &$context->arguments['additionalFields'];

        if( isset($optionalFields['WhereUsed']) )
            $addWhereUsed = TRUE;

        if( isset($optionalFields['UsedInLocation']) )
            $addUsedInLocation = TRUE;

        if( isset($optionalFields['ResolveSRV']) )
            $addResolveGroupSRVCoverage = TRUE;

        if( isset($optionalFields['NestedMembers']) )
        {
            $addNestedMembers = TRUE;
            $addResolveSRVNestedMembers = TRUE;
            $addResolveLocationNestedMembers = TRUE;
            $addNestedMembersCount = TRUE;
        }

        // the groups the members come from
        $addGroupPath = isset($optionalFields['ResolveGroupPath']);

        $headers = '<th>ID</th><th>location</th><th>name</th><th>type</th><th>dport</th><th>sport</th><th>timeout</th><th>members</th>' . ( $addGroupPath ? '<th>member type</th>' : '' ) . '<th>members count</th><th>description</th><th>tags</th>';

        $headers .= '<th>port.count</th><th>port.tcp.count</th><th>port.udp.count</th>';
        if( $addWhereUsed )
            $headers .= '<th>where used</th>';
        if( $addReachedDevices )
            $headers .= '<th>reached_devices</th>' . ( $isSCM ? '<th>reached_devices_resolved</th>' : '' ) . '<th>reached_devices_count</th>';
        if( $addUsedInLocation )
            $headers .= '<th>location used</th>';
        if( $addResolveGroupSRVCoverage )
            $headers .= '<th>srv resolution</th>';
        if( $addNestedMembers )
            $headers .= '<th>nested members</th>' . ( $addGroupPath ? '<th>parent of nested member</th>' : '' );
        if( $addResolveSRVNestedMembers )
            $headers .= '<th>nested members srv resolution</th>';
        if( $addResolveLocationNestedMembers )
            $headers .= '<th>nested members location resolution</th>';

        if( $addNestedMembersCount )
            $headers .= '<th>nested members count</th>';

        $lines = '';

        $count = 0;
        if( isset($context->objectList) )
        {
            foreach( $context->objectList as $object )
            {
                $count++;

                /** @var Service|ServiceGroup $object */
                if( $count % 2 == 1 )
                    $lines .= "<tr>\n";
                else
                    $lines .= "<tr bgcolor=\"#DDDDDD\">";

                $lines .= $context->encloseFunction( (string)$count );

                $lines .= $context->encloseFunction(PH::getLocationString($object));

                $lines .= $context->encloseFunction($object->name());

                if( $object->isGroup() )
                {
                    $lines .= $context->encloseFunction('group');
                    $lines .= $context->encloseFunction('');
                    $lines .= $context->encloseFunction('');
                    $lines .= $context->encloseFunction('');
                    $lines .= $context->encloseFunction($object->members());
                    if( $addGroupPath )
                        $lines .= $context->encloseFunction( GroupPath::memberTypes( $object ) );
                    $lines .= $context->encloseFunction( (string)count( $object->members() ));
                    $lines .= $context->encloseFunction('');
                    $lines .= $context->encloseFunction($object->tags->tags());
                }
                elseif( $object->isService() )
                {
                    if( $object->isTmpSrv() )
                    {
                        if( $object->name() == "service-http" )
                        {
                            $lines .= $context->encloseFunction('service-tcp');
                            $lines .= $context->encloseFunction('80,8080');
                        }
                        elseif( $object->name() == "service-https" )
                        {
                            $lines .= $context->encloseFunction('service-tcp');
                            $lines .= $context->encloseFunction('443');
                        }
                        elseif( VariableUses::isVariablePlaceholder( $object ) )
                        {
                            // a variable ($name): type "variable" with the value it gets (as actions=display)
                            $lines .= $context->encloseFunction('variable');
                            $lines .= $context->encloseFunction( (string)VariableUses::shownValue( $object ) );
                        }
                        else
                        {
                            $lines .= $context->encloseFunction('unknown');
                            $lines .= $context->encloseFunction('');
                        }


                        $lines .= $context->encloseFunction('');
                        $lines .= $context->encloseFunction('');
                        $lines .= $context->encloseFunction('');
                        if( $addGroupPath )
                            $lines .= $context->encloseFunction('');
                        $lines .= $context->encloseFunction( '---' );
                        $lines .= $context->encloseFunction('');
                        $lines .= $context->encloseFunction('');
                    }
                    else
                    {
                        if( $object->isTcp() )
                            $lines .= $context->encloseFunction('service-tcp');
                        else
                            $lines .= $context->encloseFunction('service-udp');

                        $lines .= $context->encloseFunction($object->getDestPort());
                        $lines .= $context->encloseFunction($object->getSourcePort());
                        $lines .= $context->encloseFunction($object->getTimeout());
                        $lines .= $context->encloseFunction('');
                        if( $addGroupPath )
                            $lines .= $context->encloseFunction('');
                        $lines .= $context->encloseFunction( '---' );
                        $lines .= $context->encloseFunction($object->description(), FALSE);
                        $lines .= $context->encloseFunction($object->tags->tags());
                    }
                }

                $calculatedCounter = $context->ServiceCount( $object, "both" );
                $lines .= $context->encloseFunction((string)$calculatedCounter);

                $calculatedCounter = $context->ServiceCount( $object, "tcp" );
                $lines .= $context->encloseFunction((string)$calculatedCounter);

                $calculatedCounter = $context->ServiceCount( $object, "udp" );
                $lines .= $context->encloseFunction((string)$calculatedCounter);


                if( $addWhereUsed )
                {
                    $refTextArray = array();
                    foreach( $object->getReferences() as $ref )
                        $refTextArray[] = $ref->_PANC_shortName();

                    $lines .= $context->encloseFunction($refTextArray);
                }
                if( $addReachedDevices )
                {
                    $reached = ReachedDevices::ofObject( $object );
                    $lines .= $context->encloseFunction( $reached === null ? ' ' : ( count( $reached ) == 0 ? '---' : ReachedDevices::names( $reached ) ) );
                    if( $isSCM )
                        $lines .= $context->encloseFunction( $reached === null ? ' ' : ( count( $reached ) == 0 ? '---' : ReachedDevices::screenNames( $reached ) ) );
                    $lines .= $context->encloseFunction( $reached === null ? ' ' : (string)count( $reached ) );
                }
                if( $addUsedInLocation )
                {
                    $refTextArray = PH::locationsOfUse( $object );

                    $lines .= $context->encloseFunction($refTextArray);
                }
                if( $addResolveGroupSRVCoverage )
                {
                    $port_mapping_text = array();
                    $mapping_text_array = array();

                    $port_mapping = $object->dstPortMapping();
                    $mapping_texts = $port_mapping->mappingToText();



                    if( strpos($mapping_texts, " ") !== FALSE )
                        $mapping_text_array = explode(" ", $mapping_texts);
                    else
                        $mapping_text_array[] = $mapping_texts;


                    $protocol = "tmp";
                    foreach( $mapping_text_array as $mapping_text )
                    {
                        if( strpos($mapping_text, "tcp/") !== FALSE )
                            $protocol = "tcp/";
                        elseif( strpos($mapping_text, "udp/") !== FALSE )
                            $protocol = "udp/";

                        $mapping_text = str_replace($protocol, "", $mapping_text);
                        $mapping_text = explode(",", $mapping_text);

                        foreach( $mapping_text as $mapping )
                        {
                            if( !in_array( $protocol . $mapping, $port_mapping_text ) )
                            {
                                $port_mapping_text[$protocol . $mapping] = $protocol . $mapping;

                                if( strpos($mapping, "-") !== FALSE )
                                {
                                    $array[$protocol . $mapping] = $protocol . $mapping;
                                    $range = explode("-", $mapping);
                                    for( $i = $range[0]; $i <= $range[1]; $i++ )
                                        $array[$protocol . $i] = $protocol . $i;
                                }
                                else
                                    $array[$protocol . $mapping] = $protocol . $mapping;
                            }
                        }
                    }

                    $lines .= $context->encloseFunction($port_mapping_text);
                }

                if( $addNestedMembers )
                {
                    if( $object->isGroup() )
                    {
                        $tmp_array = array();
                        $members = $object->expand(FALSE, $tmp_array, $object->owner->owner);
                        $lines .= $context->encloseFunction($members);
                        if( $addGroupPath )
                            $lines .= $context->encloseFunction( GroupPath::parentLines( $object, $object->owner->owner ) );
                    }
                    else
                    {
                        $lines .= $context->encloseFunction('');
                        if( $addGroupPath )
                            $lines .= $context->encloseFunction('');
                    }
                }
                if( $addResolveSRVNestedMembers )
                {
                    if( $object->isGroup() )
                    {
                        $resolve = array();
                        $tmp_array = array();
                        $members = $object->expand(FALSE, $tmp_array, $object->owner->owner);
                        foreach( $members as $member )
                        {
                            $srcport = "";
                            if( $member->getSourcePort() !== "" )
                                $srcport = "srcp:".$member->getSourcePort();
                            $resolve[] = $member->protocol()."/".$member->getDestPort().$srcport;
                        }

                        $lines .= $context->encloseFunction($resolve);
                    }
                    else
                        $lines .= $context->encloseFunction('');
                }
                if( $addResolveLocationNestedMembers )
                {
                    if( $object->isGroup() )
                    {   $resolve = array();
                        $tmp_array = array();
                        $members = $object->expand(FALSE, $tmp_array, $object->owner->owner);
                        foreach( $members as $member )
                        {
                            $tmp_name = $member->owner->owner->name();
                            if( empty($tmp_name) )
                                $tmp_name = "shared";
                            $resolve[] = $tmp_name;
                        }

                        $lines .= $context->encloseFunction($resolve);
                    }
                    else
                        $lines .= $context->encloseFunction('');
                }
                if( $addNestedMembersCount )
                {
                    if( $object->isGroup() )
                    {
                        $tmp_array = array();
                        $members = $object->expand(FALSE, $tmp_array, $object->owner->owner);
                        $lines .= $context->encloseFunction( (string)count($members) );
                    }
                    else
                        $lines .= $context->encloseFunction('');
                }

                $lines .= "</tr>\n";
            }
        }

        require_once dirname(__FILE__) . '/../lib/ExportToHtmlHelper.php';
        // the columns a kind of object can never fill
        $perKind = array();
        foreach( (array)$context->objectList as $object )
            $perKind[$object->isGroup() ? 'group' : 'service'] = $object->isGroup() ? array( 'dport', 'sport', 'timeout', 'description' )
                : array( 'members', 'member type', 'members count', 'nested members srv resolution', 'nested members', 'parent of nested member', 'nested members location resolution', 'nested members count' );
        ExportToHtmlHelper::writeHtmlExport($filename, $headers, $lines, '', ExportToHtmlHelper::neverApply( $perKind ));
    },
    'args' => array('filename' => array('type' => 'string', 'default' => '*nodefault*'),
        'additionalFields' =>
            array('type' => 'pipeSeparatedList',
                'subtype' => 'string',
                'default' => '*NONE*',
                'choices' => array('WhereUsed', 'UsedInLocation', 'ResolveSRV', 'NestedMembers', 'ResolveGroupPath', 'ReachedDevices'),
                'help' =>
                    "pipe(|) separated list of additional field to include in the report. The following is available:\n" .
                    "  - WhereUsed : list places where object is used (rules, groups ...)\n" .
                    "  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n".
                    "  - NestedMembers: lists all members, even the ones that may be included in nested groups\n" .
                    "  - ReachedDevices : columns reached_devices (line for line), SCM: reached_devices_resolved (the same lines with the host name of a firewall and the name SCM shows for a deployment), and reached_devices_count: the firewalls / Prisma Access deployments reached by the rules that use the object, directly or through a group that holds it - every rule, also a disabled one. As ReachedDevices of type=rule: SCM a Prisma Access deployment is marked '(not known)' when the configuration does not say whether it is set up, Panorama with the target of the rule. '---' / 0: the object reaches nothing. Empty on a firewall\n" .
                    "  - ResolveGroupPath : beside the members a column 'member type' (service / service-group); with NestedMembers beside the nested members a column 'parent of nested member' (the group that holds the object)\n" .
                    "  - ResolveSRV\n"

            )
    )
);
ServiceCallContext::$supportedActions[] = array_merge(ServiceCallContext::$supportedActions[array_key_last(ServiceCallContext::$supportedActions)], array('name' => 'exportToHtml'));

// TODO replaceByApp with file list

ServiceCallContext::$supportedActions[] = array(
    'name' => 'move',
    'MainFunction' => function (ServiceCallContext $context) {
        if( ( $snippetReason = PH::moveSnippetSkipReason( $context->object, $context->arguments['location'] ) ) !== null )
        {
            PH::ACTIONstatus( $context, "SKIPPED", $snippetReason );
            return;
        }
        $object = $context->object;

        if( $object->isGroup() && $context->arguments['recursive'] )
        {
            foreach( $object->members() as $member )
            {
                PH::print_stdout( "      - member name: ".$member->name());
                $object->owner->move( $context, $member );
            }

        }

        $object->owner->move( $context, $object );


    },
    'args' => array('location' => array('type' => 'string', 'default' => '*nodefault*'),
        'mode' => array('type' => 'string', 'default' => 'skipIfConflict', 'choices' => array('skipIfConflict', 'removeIfMatch', 'removeIfNumericalMatch')),
        'recursive' => array('type' => 'bool', 'default' => FALSE)
    ),
);

ServiceCallContext::$supportedActions[] = array(
    'name' => 'removeWhereUsed',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;

        if( $context->isAPI )
            $object->API_removeWhereIamUsed(TRUE, $context->padding, $context->arguments['actionIfLastMemberInRule'], $context->arguments['actionIfLastMemberInGroup']);
        else
            $object->removeWhereIamUsed(TRUE, $context->padding, $context->arguments['actionIfLastMemberInRule'], $context->arguments['actionIfLastMemberInGroup']);
    },
    'args' => array('actionIfLastMemberInRule' => array('type' => 'string',
        'default' => 'delete',
        'choices' => array('delete', 'disable', 'setAny')
    ),
        'actionIfLastMemberInGroup' => array('type' => 'string',
            'default' => 'delete',
            'choices' => array('delete', 'skip')
        ),
    ),
    'help' => "removes the object from every rule and group it is used in.\n" .
        "  - actionIfLastMemberInRule: what to do with a rule if the object is the last member of its source/destination/service: delete | disable | setAny\n" .
        "  - actionIfLastMemberInGroup: what to do with a group if the object is its last member:\n" .
        "     - delete: remove the group where it is used (using actionIfLastMemberInRule, also for nested groups) and delete it\n" .
        "     - skip: keep the object in this group\n" .
        "  example: 'actions=removeWhereUsed:disable,skip'",
);

ServiceCallContext::$supportedActions[] = array(
    'name' => 'replaceGroupByService',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;

        if( $context->isAPI )
            derr("action 'replaceGroupByService' is not support in API/online mode yet");

        if( $object->isService() )
        {
            $string = "this is not a group";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $object->replaceGroupbyService( $context );
    },
);

ServiceCallContext::$supportedActions[] = array(
    'name' => 'replaceByMembersAndDelete',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;

        if( !$object->isGroup() )
        {
            $string = "this is not a group";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $object->replaceByMembersAndDelete($context, $context->isAPI);
    },
);

ServiceCallContext::$supportedActions[] = array(
    'name' => 'replaceByMembers',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;

        if( !$object->isGroup() )
        {
            $string = "this is not a group";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $object->replaceByMembers($context, FALSE, $context->isAPI);
    },
);

ServiceCallContext::$supportedActions[] = array(
    'name' => 'name-addPrefix',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;

        if( $object->isTmpSrv() )
        {
            $string = "not applicable to TMP objects";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $newName = $context->arguments['prefix'] . $object->name();
        $string = "new name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        if( strlen($newName) > 63 )
        {
            $string = "resulting name is too long";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $rootObject = PH::findRootObjectOrDie($object->owner->owner);

        if( $rootObject->isPanorama() && $object->owner->find($newName, null, FALSE) !== null ||
            $rootObject->isFirewall() && $object->owner->find($newName, null, TRUE) !== null )
        {
            $string = "an object with same name already exists";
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
ServiceCallContext::$supportedActions[] = array(
    'name' => 'name-addSuffix',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;

        if( $object->isTmpSrv() )
        {
            $string = "not applicable to TMP objects";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $newName = $object->name() . $context->arguments['suffix'];
        $string = "new name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        if( strlen($newName) > 63 )
        {
            $string = "resulting name is too long";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $rootObject = PH::findRootObjectOrDie($object->owner->owner);

        if( $rootObject->isPanorama() && $object->owner->find($newName, null, FALSE) !== null ||
            $rootObject->isFirewall() && $object->owner->find($newName, null, TRUE) !== null )
        {
            $string = "an object with same name already exists";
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
ServiceCallContext::$supportedActions[] = array(
    'name' => 'name-removePrefix',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;
        $prefix = $context->arguments['prefix'];

        if( $object->isTmpSrv() )
        {
            $string = "not applicable to TMP objects";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( strpos($object->name(), $prefix) !== 0 )
        {
            $string = "prefix not found";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $newName = substr($object->name(), strlen($prefix));

        if( !preg_match("/^[a-zA-Z0-9]/", $newName[0]) )
        {
            $string = "object name contains not allowed character at the beginning";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "new name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        $rootObject = PH::findRootObjectOrDie($object->owner->owner);

        if( $rootObject->isPanorama() && $object->owner->find($newName, null, FALSE) !== null ||
            $rootObject->isFirewall() && $object->owner->find($newName, null, TRUE) !== null )
        {
            $string = "an object with same name already exists";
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
ServiceCallContext::$supportedActions[] = array(
    'name' => 'name-removeSuffix',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;
        $suffix = $context->arguments['suffix'];

        if( $object->isTmpSrv() )
        {
            $string = "not applicable to TMP objects";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $suffixStartIndex = strlen($object->name()) - strlen($suffix);

        if( substr($object->name(), $suffixStartIndex, strlen($object->name())) != $suffix )
        {
            $string = "suffix not found";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $newName = substr($object->name(), 0, $suffixStartIndex);

        $string = "new name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        $rootObject = PH::findRootObjectOrDie($object->owner->owner);

        if( $rootObject->isPanorama() && $object->owner->find($newName, null, FALSE) !== null ||
            $rootObject->isFirewall() && $object->owner->find($newName, null, TRUE) !== null )
        {
            $string = "an object with same name already exists";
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

ServiceCallContext::$supportedActions[] = array(
    'name' => 'name-Rename',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;

        if( $object->isTmpSrv() )
        {
            $string = "not applicable to TMP objects";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $object->isGroup() )
        {
            $string = "not applicable to Group objects";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $newName = $context->arguments['stringFormula'];

        if( strpos($newName, '$$current.name$$') !== FALSE )
        {
            $newName = str_replace('$$current.name$$', $object->name(), $newName);
        }

        if( strpos($newName, '$$protocol$$') !== FALSE )
        {
            $newName = str_replace('$$protocol$$', $object->protocol(), $newName);
        }
        if( strpos($newName, '$$destinationport$$') !== FALSE )
        {
            $newName = str_replace('$$destinationport$$', $object->getDestPort(), $newName);
        }
        if( strpos($newName, '$$sourceport$$') !== FALSE )
        {
            $newName = str_replace('$$sourceport$$', $object->getSourcePort(), $newName);
        }
        if( strpos($newName, '$$timeout$$') !== FALSE )
        {
            $newName = str_replace('$$timeout$$', $object->getTimeout(), $newName);
        }
        if( strpos($newName, '$$location$$') !== FALSE )
        {
            $location_class = $object->owner->owner;
            if( get_class($location_class) == 'PanoramaConf' || get_class($location_class) == 'PANConf' )
                $location = "shared";
            else
                $location = $object->owner->owner->name();
            $newName = str_replace('$$location$$', $location, $newName);
        }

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
    'args' => array('stringFormula' => array(
        'type' => 'string',
        'default' => '*nodefault*',
        'help' =>
            "This string is used to compose a name. You can use the following aliases :\n" .
            "  - \$\$current.name\$\$ : current name of the object\n" .
            "  - \$\$destinationport\$\$ : destination Port\n" .
            "  - \$\$protocol\$\$ : service protocol\n" .
            "  - \$\$sourceport\$\$ : source Port\n" .
            "  - \$\$timeout\$\$ : timeout value of the object\n" .
            "  - \$\$location\$\$ : name of the location where this object is based\n"
        )
    ),
    'help' => ''
);
ServiceCallContext::$supportedActions[] = array(
    'name' => 'name-Rename-location',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;

        if( $object->isTmpSrv() )
        {
            $string = "not applicable to TMP objects";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $newName = $context->arguments['stringFormula'];

        if( strpos($newName, '$$current.name$$') !== FALSE )
        {
            $newName = str_replace('$$current.name$$', $object->name(), $newName);
        }

        if( strpos($newName, '$$location$$') !== FALSE )
        {
            $location_class = $object->owner->owner;
            if( get_class($location_class) == 'PanoramaConf' || get_class($location_class) == 'PANConf' )
                $location = "shared";
            else
                $location = $object->owner->owner->name();
            $newName = str_replace('$$location$$', $location, $newName);
        }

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
    'args' => array('stringFormula' => array(
        'type' => 'string',
        'default' => '*nodefault*',
        'help' =>
            "This string is used to compose a name. You can use the following aliases :\n" .
            "  - \$\$current.name\$\$ : current name of the object\n" .
            "  - \$\$location\$\$ : name of the location where this object is based\n"
    )
    ),
    'help' => ''
);

ServiceCallContext::$supportedActions[] = array(
    'name' => 'name-Rename-wrong-characters',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;

        if( $object->isTmpSrv() )
        {
            $string = "not applicable to TMP objects";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }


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

ServiceCallContext::$supportedActions[] = array(
    'name' => 'name-Replace-Character',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;

        if( $object->isTmpSrv() )
        {
            $string = "not applicable to TMP objects";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $characterToreplace = $context->arguments['search'];
        $characterForreplace = $context->arguments['replace'];


        $newName = str_replace($characterToreplace, $characterForreplace, $object->name());


        if( $object->name() == $newName )
        {
            $string = "new name and old name are the same";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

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
    'args' => array('search' => array(
        'type' => 'string',
        'default' => '*nodefault*'),
        'replace' => array(
            'type' => 'string',
            'default' => '')
    ),
    'help' => ''
);
ServiceCallContext::$supportedActions['name-touppercase'] = array(
    'name' => 'name-toUpperCase',
    'MainFunction' => function (ServiceCallContext $context) {
        /** @var Service $object */
        $object = $context->object;
        #$newName = $context->arguments['prefix'].$object->name();
        $newName = mb_strtoupper($object->name(), 'UTF8');

        if( $object->isTmpSrv() )
        {
            $string = "not applicable to TMP objects";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "new name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        $rootObject = PH::findRootObjectOrDie($object->owner->owner);

        if( $newName === $object->name() )
        {
            $string = "object is already uppercase";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $rootObject->isPanorama() && $object->owner->find($newName, null, FALSE) !== null ||
            $rootObject->isFirewall() && $object->owner->find($newName, null, TRUE) !== null )
        {
            $string = "an object with same name already exists";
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
ServiceCallContext::$supportedActions['name-tolowercase'] = array(
    'name' => 'name-toLowerCase',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;
        #$newName = $context->arguments['prefix'].$object->name();
        $newName = mb_strtolower($object->name(), 'UTF8');

        if( $object->isTmpSrv() )
        {
            $string = "not applicable to TMP objects";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "new name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        $rootObject = PH::findRootObjectOrDie($object->owner->owner);

        if( $newName === $object->name() )
        {
            $string = "object is already lowercase";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $rootObject->isPanorama() && $object->owner->find($newName, null, FALSE) !== null ||
            $rootObject->isFirewall() && $object->owner->find($newName, null, TRUE) !== null )
        {
            $string = "an object with same name already exists";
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
ServiceCallContext::$supportedActions['name-toucwords'] = array(
    'name' => 'name-toUCWords',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;
        #$newName = $context->arguments['prefix'].$object->name();
        $newName = mb_strtolower($object->name(), 'UTF8');
        $newName = ucwords($newName);

        if( $object->isTmpSrv() )
        {
            $string = "not applicable to TMP objects";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "new name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        $rootObject = PH::findRootObjectOrDie($object->owner->owner);

        if( $newName === $object->name() )
        {
            $string = "object is already UCword";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $rootObject->isPanorama() && $object->owner->find($newName, null, FALSE) !== null ||
            $rootObject->isFirewall() && $object->owner->find($newName, null, TRUE) !== null )
        {
            $string = "an object with same name already exists";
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

ServiceCallContext::$supportedActions[] = array(
    'name' => 'displayReferences',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;

        $object->display_references(7);
    },
);

ServiceCallContext::$supportedActions[] = array(
    'name' => 'display',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;

        PH::$JSON_TMP['sub']['object'][$object->name()]['name'] = $object->name();
        PH::$JSON_TMP['sub']['object'][$object->name()]['type'] = get_class($object);
        PH::$JSON_TMP['sub']['object'][$object->name()]['tag'] = $object->tags->namesText();


        if( $object->isGroup() )
        {
            PH::print_stdout( "     * " . get_class($object) . " '{$object->name()}'" );
            foreach( $object->members() as $member )
            {
                PH::$JSON_TMP['sub']['object'][$object->name()]['members'][$member->name()]['name'] = $member->name();

                if( $member->isGroup() )
                    $tmp_txt = "          - {$member->name()}";
                else
                {
                    $tmp_txt = "          - {$member->name()}";
                    $tmp_txt .= "    value: '{$member->protocol()}/{$member->getDestPort()}'";
                    PH::$JSON_TMP['sub']['object'][$object->name()]['members'][$member->name()]['value'] = "{$member->protocol()}/{$member->getDestPort()}";

                    if( $member->description() != "" )
                        $tmp_txt .= "    desc: '{$member->description()}'";
                    PH::$JSON_TMP['sub']['object'][$object->name()]['members'][$member->name()]['description'] = $member->description();

                    if( $member->getSourcePort() != "" )
                        $tmp_txt .= "    sourceport: '" . $member->getSourcePort() . "'";
                    PH::$JSON_TMP['sub']['object'][$object->name()]['members'][$member->name()]['sourceport'] = $member->getSourcePort();


                    if( $member->getTimeout() != "" )
                        $tmp_txt .= "    timeout: '" . $member->getTimeout() . "'";
                    PH::$JSON_TMP['sub']['object'][$object->name()]['members'][$member->name()]['timeout'] = $member->getTimeout();

                    if( $member->getHalfcloseTimeout() != "" )
                        $tmp_txt .= "    HalfcloseTimeout: '" . $member->getHalfcloseTimeout() . "'";
                    PH::$JSON_TMP['sub']['object'][$object->name()]['members'][$member->name()]['halfclosetimeout'] = $member->getHalfcloseTimeout();

                    if( $member->getTimewaitTimeout() != "" )
                        $tmp_txt .= "    TimewaitTimeout: '" . $member->getTimewaitTimeout() . "'";
                    PH::$JSON_TMP['sub']['object'][$object->name()]['members'][$member->name()]['timewaittimeout'] = $member->getTimewaitTimeout();

                    if( strpos($member->getDestPort(), ",") !== FALSE )
                        $tmp_txt .= "    count values: '" . (substr_count($member->getDestPort(), ",") + 1) . "' length: " . strlen($member->getDestPort());
                    PH::$JSON_TMP['sub']['object'][$object->name()]['members'][$member->name()]['count values'] = (substr_count($member->getDestPort(), ",") + 1);
                    PH::$JSON_TMP['sub']['object'][$object->name()]['members'][$member->name()]['string legth'] = strlen($member->getDestPort());
                }
                PH::print_stdout( $tmp_txt );
            }
        }
        elseif( VariableUses::isVariablePlaceholder( $object ) )
        {
            // a variable ($name, type port): the value it gets and where from
            $value = VariableUses::valueText( $object );
            PH::print_stdout( "     * " . get_class($object) . " '{$object->name()}'     type: 'variable'  value: '" . $value . "'" );
            PH::$JSON_TMP['sub']['object'][$object->name()]['type'] = 'variable';
            PH::$JSON_TMP['sub']['object'][$object->name()]['value'] = $value;
        }
        else
        {
            $tmp_txt = "";
            $object->display($tmp_txt);

            PH::print_stdout( $tmp_txt );
        }

        if( PH::$shadow_displayxmlnode )
        {
            PH::print_stdout(  "" );
            DH::DEBUGprintDOMDocument($context->object->xmlroot);
        }
    },
);

ServiceCallContext::$supportedActions[] = array(
    'name' => 'tag-Add',
    'section' => 'tag',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;
        $objectFind = $object->tags->centralStore()->find($context->arguments['tagName']);
        if( $objectFind === null )
            derr("tag named '{$context->arguments['tagName']}' not found");

        if( $context->isAPI )
            $object->tags->API_addTag($objectFind);
        else
            $object->tags->addTag($objectFind);
    },
    'args' => array('tagName' => array('type' => 'string', 'default' => '*nodefault*')),
);
ServiceCallContext::$supportedActions[] = array(
    'name' => 'tag-Add-Force',
    'section' => 'tag',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;
        if( $context->isAPI )
        {
            $objectFind = $object->tags->centralStore()->find($context->arguments['tagName']);
            if( $objectFind === null )
                $objectFind = $object->tags->centralStore()->API_createTag($context->arguments['tagName']);
        }
        else
            $objectFind = $object->tags->centralStore()->findOrCreate($context->arguments['tagName']);

        if( $context->isAPI )
            $object->tags->API_addTag($objectFind);
        else
            $object->tags->addTag($objectFind);
    },
    'args' => array('tagName' => array('type' => 'string', 'default' => '*nodefault*')),
);
ServiceCallContext::$supportedActions[] = array(
    'name' => 'tag-Remove',
    'section' => 'tag',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;
        $objectFind = $object->tags->centralStore()->find($context->arguments['tagName']);
        if( $objectFind === null )
            derr("tag named '{$context->arguments['tagName']}' not found");

        if( $context->isAPI )
            $object->tags->API_removeTag($objectFind);
        else
            $object->tags->removeTag($objectFind);
    },
    'args' => array('tagName' => array('type' => 'string', 'default' => '*nodefault*')),
);
ServiceCallContext::$supportedActions[] = array(
    'name' => 'tag-Remove-All',
    'section' => 'tag',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;
        foreach( $object->tags->tags() as $tag )
        {
            $string = $context->padding . "  - removing tag {$tag->name()}... ";
            if( $context->isAPI )
                $object->tags->API_removeTag($tag);
            else
                $object->tags->removeTag($tag);

            PH::ACTIONlog( $context, $string );
        }
    },
    //'args' => Array( 'tagName' => Array( 'type' => 'string', 'default' => '*nodefault*' ) ),
);
ServiceCallContext::$supportedActions[] = array(
    'name' => 'tag-Remove-Regex',
    'section' => 'tag',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;
        $pattern = '/' . $context->arguments['regex'] . '/';
        foreach( $object->tags->tags() as $tag )
        {
            $result = preg_match($pattern, $tag->name());
            if( $result === FALSE )
                derr("'$pattern' is not a valid regex");
            if( $result == 1 )
            {
                $string = $context->padding . "  - removing tag {$tag->name()}... ";
                if( $context->isAPI )
                    $object->tags->API_removeTag($tag);
                else
                    $object->tags->removeTag($tag);

                PH::ACTIONlog( $context, $string );
            }
        }
    },
    'args' => array('regex' => array('type' => 'string', 'default' => '*nodefault*')),
);

ServiceCallContext::$supportedActions[] = array(
    'name' => 'description-Append',
    'MainFunction' => function (ServiceCallContext $context) {
        $service = $context->object;
        if( $service->isGroup() )
        {
            $string = "a service group has no description";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $service->isTmpSrv() )
        {
            $string = "object is tmp" ;
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $description = $service->description();

        $textToAppend = "";
        if( $description != "" )
            $textToAppend = " ";

        $newName = PH::textAliases( $context->arguments['stringFormula'] );

        if( strpos($newName, '$$current.name$$') !== FALSE )
        {
            $textToAppend .= str_replace('$$current.name$$', $service->name(), $newName);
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
            $string = "resulting description is too long";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $text = $context->padding . " - new description will be: '{$description}{$textToAppend}' ... ";
        if( $context->isAPI )
            $service->API_setDescription($description . $textToAppend);
        else
            $service->setDescription($description . $textToAppend);
        $text .= "OK";
        PH::ACTIONlog( $context, $text );
    },
    'args' => array(
        'stringFormula' => array(
            'type' => 'string',
            'default' => '*nodefault*',
            'help' =>
                "This string is used to compose a name. You can use the following aliases :\n" .
                "  - \$\$current.name\$\$ : current name of the object\n" .
                "  - \$\$comma\$\$ or \$\$forwardslash\$\$ or \$\$colon\$\$ or \$\$pipe\$\$ or \$\$newline\$\$ or \$\$space\$\$ ; example 'actions=description-append:\$\$comma\$\$word1'\n")
    ),
    'help' => ''
);
ServiceCallContext::$supportedActions[] = array(
    'name' => 'description-Delete',
    'MainFunction' => function (ServiceCallContext $context) {
        $service = $context->object;

        if( $service->isGroup() )
        {
            $string = "a service group has no description";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $service->isTmpSrv() )
        {
            $string = "object is tmp";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        $description = $service->description();
        if( $description == "" )
        {
            $string = "no description available";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $text = $context->padding . " - new description will be: '' ... ";

        if( $context->isAPI )
            $service->API_setDescription("");
        else
            $service->setDescription("");
        $text .= "OK";
        PH::ACTIONlog( $context, $text );
    },
);
ServiceCallContext::$supportedActions[] = array(
    'name' => 'timeout-set',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;
        $newTimeout = $context->arguments['timeoutValue'];
        $newTimeout = intval($newTimeout);

        $class = get_class($object);
        if( $class === 'ServiceGroup' )
        {
            $string = "because object is ServiceGroup";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return null;
        }

        $tmp_timeout = $object->getTimeout();

        if( $tmp_timeout != $newTimeout )
        {
            if( $context->isAPI )
                $object->API_setTimeout($newTimeout);
            else
                $object->setTimeout($newTimeout);
        }
    },
    'args' => array('timeoutValue' => array('type' => 'string', 'default' => '*nodefault*')),
);
ServiceCallContext::$supportedActions[] = array(
    'name' => 'timeout-halfclose-set',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;
        $newTimeout = $context->arguments['timeoutValue'];
        $newTimeout = intval($newTimeout);

        $class = get_class($object);
        if( $class === 'ServiceGroup' )
        {
            $string = "because object is ServiceGroup";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return null;
        }

        $tmp_timeout = $object->getTimeout();

        if( $tmp_timeout != $newTimeout )
        {
            if( $context->isAPI )
                $object->API_setHalfCloseTimeout($newTimeout);
            else
                $object->setHalfCloseTimeout($newTimeout);
        }
    },
    'args' => array('timeoutValue' => array('type' => 'string', 'default' => '*nodefault*')),
);
ServiceCallContext::$supportedActions[] = array(
    'name' => 'timeout-timewait-set',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;
        $newTimeout = $context->arguments['timeoutValue'];
        $newTimeout = intval($newTimeout);

        $class = get_class($object);
        if( $class === 'ServiceGroup' )
        {
            $string = "because object is ServiceGroup";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return null;
        }

        $tmp_timeout = $object->getTimeout();

        if( $tmp_timeout != $newTimeout )
        {
            if( $context->isAPI )
                $object->API_setTimeWaitTimeout($newTimeout);
            else
                $object->setTimeWaitTimeout($newTimeout);
        }
    },
    'args' => array('timeoutValue' => array('type' => 'string', 'default' => '*nodefault*')),
);
ServiceCallContext::$supportedActions[] = array(
    'name' => 'timeout-inherit',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;

        $class = get_class($object);
        if( $class === 'ServiceGroup' )
        {
            $string = "because object is ServiceGroup";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return null;
        }
        if( $object->isTmpSrv() )
        {
            $string = "because object is TMP";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return null;
        }

        $overrideroot = $object->overrideroot ? DH::findFirstElement('override', $object->tcpOrUdpRoot) : FALSE;
        if( $overrideroot !== FALSE )
        {
            $override_noyes = DH::findFirstElement('yes', $overrideroot);
            if( $override_noyes !== FALSE )
            {
                if( $context->isAPI )
                    $ret = $object->API_removeTimeout();
                else
                    $ret = $object->removeTimeout();

                if( !$ret )
                {
                    $string = "because timeout is not set";
                    PH::ACTIONstatus( $context, "SKIPPED", $string );
                    return null;
                }
                else
                {
                    $string = "timeout removed - now inherit from application";
                    PH::ACTIONlog( $context, $string );
                }
            }
        }
    }
);
ServiceCallContext::$supportedActions[] = array(
    'name' => 'sourceport-set',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;
        $newSourcePort = $context->arguments['sourceportValue'];

        $class = get_class($object);
        if( $class === 'ServiceGroup' )
        {
            $string = "because object is ServiceGroup";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return null;
        }

        $tmp_sourceport = $object->getSourcePort();

        if( $tmp_sourceport != $newSourcePort )
        {
            if( $context->isAPI )
                $object->API_setSourcePort($newSourcePort);
            else
                $object->setSourcePort($newSourcePort);
        }
    },
    'args' => array('sourceportValue' => array('type' => 'string', 'default' => '*nodefault*')),
);
ServiceCallContext::$supportedActions[] = array(
    'name' => 'sourceport-delete',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;

        $class = get_class($object);
        if( $class === 'ServiceGroup' )
        {
            $string = "because object is ServiceGroup";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return null;
        }

        if( $context->isAPI )
            $object->API_setSourcePort("");
        else
            $object->setSourcePort("");
    }
);

ServiceCallContext::$supportedActions[] = array(
    'name' => 'show-dstportmapping',
    'MainFunction' => function (ServiceCallContext $context) {
        $object = $context->object;

        $tmp_array = array();
        $tmp_array[] = $object;
        $dst_port_mapping = new ServiceDstPortMapping();
        $dst_port_mapping->mergeWithArrayOfServiceObjects( $tmp_array);

        $dst_port_mapping->countPortmapping();

        if( count( $dst_port_mapping->tcpPortMap ) > 0 )
        {
            $string = str_replace( "tcp/", "", $dst_port_mapping->tcpMappingToText());
            PH::print_stdout( $context->padding."  TCP: ".$string );
            PH::print_stdout( $context->padding."  TCP-counter: ".$dst_port_mapping->tcpPortCounter );
        }

        if( count( $dst_port_mapping->udpPortMap ) > 0 )
        {
            $string = str_replace( "udp/", "", $dst_port_mapping->udpMappingToText());
            PH::print_stdout( $context->padding."  UDP: ".$string );
            PH::print_stdout( $context->padding."  UDP-counter: ".$dst_port_mapping->udpPortCounter );
        }

    }
);

ServiceCallContext::$supportedActions[] = array(
    'name' => 'create-service',
    'MainFunction' => function (ServiceCallContext $context) {
    },
    'GlobalFinishFunction' => function (ServiceCallContext $context) {
        $serviceStore = $context->subSystem->serviceStore;

        $newName = $context->arguments['name'];

        $protocol = $context->arguments['protocol'];
        $port = $context->arguments['port'];
        $sport = $context->arguments['sport'];
        $description = $context->arguments['description'];

        if( $protocol !== "tcp" && $protocol !== "udp" )
        {
            $string = "Service named '" . $newName . "' cannot create as protool: ".$protocol." is not allowed";
            derr($string, null, false);
            PH::ACTIONlog( $context, $string );
            return;
        }

        if( $serviceStore->find( $newName, null, false ) === null )
        {
            $string = "create Service object : '" . $newName . "'";
            PH::ACTIONlog( $context, $string );

            if( $context->isAPI )
            {
                if( $sport !== "*nodefault*" )
                    $serviceStore->API_newService( $newName, $protocol, $port, $sport );
                else
                    $serviceStore->API_newService( $newName, $protocol, $port );
            }
            else
            {
                if( $sport !== "*nodefault*" )
                    $serviceStore->newService( $newName, $protocol, $port, $description, $sport );
                else
                    $serviceStore->newService( $newName, $protocol, $port, $description );
            }
        }
        else
        {
            $string = "Service named '" . $newName . "' already exists, cannot create";
            PH::ACTIONlog( $context, $string );
        }
    },
    'args' => array(
        'name' => array('type' => 'string', 'default' => '*nodefault*'),
        'protocol' => array('type' => 'string', 'default' => '*nodefault*'),
        'port' => array('type' => 'string', 'default' => '*nodefault*'),
        'sport' => array('type' => 'string', 'default' => '*nodefault*'),
        'description' => array('type' => 'string', 'default' => '---')
    )
);

ServiceCallContext::$supportedActions['create-ServiceGroup'] = array(
    'name' => 'create-servicegroup',
    'MainFunction' => function (ServiceCallContext $context) {
    },
    'GlobalFinishFunction' => function (ServiceCallContext $context) {

        $serviceStore = $context->subSystem->serviceStore;

        $newName = $context->arguments['name'];


        if( $serviceStore->find( $newName ) === null )
        {
            $string = "create ServiceGroup object : '" . $newName . "'";
            PH::ACTIONlog( $context, $string );

            if( $context->isAPI )
                $serviceStore->API_newServiceGroup($newName);
            else
                $serviceStore->newServiceGroup( $newName);
        }
        else
        {
            $string = "ServiceGroup named '" . $newName . "' already exists, cannot create";
            PH::ACTIONlog( $context, $string );
        }

    },
    'args' => array(
        'name' => array('type' => 'string', 'default' => '*nodefault*')
    )
);

//starting with 7.0 PAN-OS support max. 2500 members per group, but if any service with timeout is available only 128 members
ServiceCallContext::$supportedActions[] = array(
    'name' => 'split-large-service-groups',
    'MainFunction' => function (ServiceCallContext $context) {
        $largeGroupsCount = $context->arguments['largeGroupsCount'];
        $splitCount = $largeGroupsCount - 1;

        $group = $context->object;


        if( $group->isGroup() )
        {
            $membersCount = $group->count();

            // if this group has more members than $largeGroupsCount then we must split it
            if( $membersCount > $largeGroupsCount )
            {
                $string = "ServiceGroup named '" . $group->name() . "' with $membersCount members";
                PH::ACTIONlog( $context, $string );

                // get member list in $members
                $members = $group->members();

                $i = 0;

                if( isset($newGroup) ) unset($newGroup);

                // loop move every member to a new subgroup
                foreach( $members as $member )
                {
                    // Condition to detect if previous sub-group is full
                    // so we have to create a new one
                    if( $i % $splitCount == 0 )
                    {
                        if( isset($newGroup) )
                        { // now we can rewrite XML
                            $newGroup->rewriteXML();
                        }

                        // create a new sub-group with name 'original--1'
                        if( $context->isAPI )
                            $newGroup = $group->owner->API_newServiceGroup($group->name() . '--' . ($i / $splitCount));
                        else
                            $newGroup = $group->owner->newServiceGroup($group->name() . '--' . ($i / $splitCount));
                        $string = "New ServiceGroup object created with name: " . $newGroup->name();
                        PH::ACTIONlog( $context, $string );

                        // add this new sub-group to the original one. Don't rewrite XML for performance reasons.
                        if( $context->isAPI )
                            $group->API_addMember($newGroup, FALSE);
                        else
                            $group->addMember($newGroup, FALSE);
                    }

                    // remove current group member from old group, don't rewrite XML yet for performance savings
                    if( $context->isAPI )
                        $group->API_removeMember($member, FALSE);
                    else
                        $group->removeMember($member, FALSE);

                    // we add current group member to new subgroup
                    if( $context->isAPI )
                        $newGroup->API_addMember($member, FALSE);
                    else
                        $newGroup->addMember($member, FALSE);

                    $i++;
                }
                if( isset($newGroup) )
                { // now we can rewrite XML
                    $newGroup->rewriteXML();
                }

                // Now we can rewrite XML
                $group->rewriteXML();

                $string = "ServiceGroup count after split: " . $group->count();
                PH::ACTIONlog( $context, $string );
                PH::print_stdout();
            }
            else
            {

                $string = "SERVICE GROUP members count is smaller as largeGroupsCount argument is set: " . $largeGroupsCount;
                PH::ACTIONstatus( $context, "SKIPPED", $string );
            }
        }
        else
        {
            $string = "service object is not a SERVICE GROUP.";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
        }


    },
    'args' => array('largeGroupsCount' => array('type' => 'string', 'default' => '2490')
    )
);