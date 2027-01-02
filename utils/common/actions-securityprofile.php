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

SecurityProfileCallContext::$supportedActions['delete'] = array(
    'name' => 'delete',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if( $object->countReferences() != 0 )
        {
            $string = "this object is used by other objects and cannot be deleted (use deleteForce to try anyway)";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        if( $object->isUsedViaSameNameOverride() )
        {
            $string = "this object has no direct reference, but through a same-name object in another device-group level (Shared / ancestor / descendant) Panorama pushes this object and firewalls use it (use delete-Force to try anyway)";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        //Todo: continue improvement for SecProf

        if( get_class($object) == "customURLProfile" )
        {
            #$string = "object of class customURLProfile can not yet be checked if unused";
            #PH::ACTIONstatus( $context, "SKIPPED", $string );
            #return;
        }
        elseif( str_contains( $object->owner->name(), "redefined" ) )
        {
            $string = "predefined object of class ".get_class($object)." can not be deleted";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        elseif( get_class( $object ) === "PredefinedSecurityProfileURL" )
        {
            //already covered one above
            $string = "object of class PredefinedSecurityProfileURL can not be deleted";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
            $object->owner->API_removeSecurityProfile( $object );
        else
            $object->owner->removeSecurityProfile($object);
    },
);

SecurityProfileCallContext::$supportedActions['delete-force'] = array(
    'name' => 'delete-Force',
    'MainFunction' => function (SecurityProfileCallContext $context) {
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
        //Todo: continue improvement for SecProf

        if( get_class($object) == "customURLProfile" )
        {
            #$string = "object of class customURLProfile can not yet be checked if unused";
            #PH::ACTIONstatus( $context, "SKIPPED", $string );
            #return;
        }
        elseif( str_contains( $object->owner->name(), "redefined" ) )
        {
            $string = "predefined object of class ".get_class($object)." can not be deleted";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }
        elseif( get_class( $object ) === "PredefinedSecurityProfileURL" )
        {
            //already covered one above
            $string = "object of class PredefinedSecurityProfileURL can not be deleted";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        if( $context->isAPI )
            $object->owner->API_removeSecurityProfile( $object );
        else
            $object->owner->removeSecurityProfile($object);

    },
);
SecurityProfileCallContext::$supportedActions['deleteforce'] = array_merge(
    SecurityProfileCallContext::$supportedActions['delete-force'],
    array(
        'name' => 'deleteForce',
        'deprecated' => 'this action "deleteForce" is deprecated, you should use "delete-Fore" instead!',
        'help' => 'this action "deleteForce" is deprecated, you should use "delete-Fore" instead!'
    )
);

SecurityProfileCallContext::$supportedActions['name-addprefix'] = array(
    'name' => 'name-addPrefix',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;
        $newName = $context->arguments['prefix'] . $object->name();

        /** @var AntiVirusProfile|AntiSpywareProfile|URLProfile|customURLProfile $object */
        if( $object->isTmp() )
        {
            $string = "not applicable to TMP objects";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "new name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        if( strlen($newName) > 127 )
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
SecurityProfileCallContext::$supportedActions['name-addsuffix'] = array(
    'name' => 'name-addSuffix',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;
        $newName = $object->name() . $context->arguments['suffix'];

        if( $object->isTmp() )
        {
            $string = "not applicable to TMP objects";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "new name will be '{$newName}'";
        PH::ACTIONlog( $context, $string );

        if( strlen($newName) > 127 )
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
SecurityProfileCallContext::$supportedActions['name-removeprefix'] = array(
    'name' => 'name-removePrefix',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;
        $prefix = $context->arguments['prefix'];

        if( $object->isTmp() )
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
SecurityProfileCallContext::$supportedActions['name-removesuffix'] = array(
    'name' => 'name-removeSuffix',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;
        $suffix = $context->arguments['suffix'];
        $suffixStartIndex = strlen($object->name()) - strlen($suffix);

        if( $object->isTmp() )
        {
            $string = "not applicable to TMP objects";
            PH::ACTIONstatus( $context, "SKIPPED", $string );

            return;
        }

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

SecurityProfileCallContext::$supportedActions['name-touppercase'] = array(
    'name' => 'name-toUpperCase',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;
        #$newName = $context->arguments['prefix'].$object->name();
        $newName = mb_strtoupper($object->name(), 'UTF8');

        if( $object->isTmp() )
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

            return;
        }
        if( $context->isAPI )
            $object->API_setName($newName);
        else
            $object->setName($newName);
    }
);
SecurityProfileCallContext::$supportedActions['name-tolowercase'] = array(
    'name' => 'name-toLowerCase',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;
        #$newName = $context->arguments['prefix'].$object->name();
        $newName = mb_strtolower($object->name(), 'UTF8');

        if( $object->isTmp() )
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
            return;
        }
        if( $context->isAPI )
            $object->API_setName($newName);
        else

            $object->setName($newName);
    }
);
SecurityProfileCallContext::$supportedActions['name-toucwords'] = array(
    'name' => 'name-toUCWords',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;
        #$newName = $context->arguments['prefix'].$object->name();
        $newName = mb_strtolower($object->name(), 'UTF8');
        $newName = ucwords($newName);

        if( $object->isTmp() )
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
            return;
        }
        if( $context->isAPI )
            $object->API_setName($newName);
        else

            $object->setName($newName);
    }
);

SecurityProfileCallContext::$supportedActions['displayreferences'] = array(
    'name' => 'displayReferences',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        $object->display_references(7);
    },
);

SecurityProfileCallContext::$supportedActions['display'] = array(
    'name' => 'display',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $context->object->display(7);

        if( PH::$shadow_displayxmlnode )
        {
            PH::print_stdout(  "" );
            DH::DEBUGprintDOMDocument($context->object->xmlroot);
        }
    },
);

SecurityProfileCallContext::$supportedActions['display-xml'] = array(
    'name' => 'display-xml',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        DH::DEBUGprintDOMDocument($object->xmlroot);
    },
);
SecurityProfileCallContext::$supportedActions['url-filtering-action-set'] = array(
    'name' => 'url-filtering-action-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if( get_class( $object) !== "URLProfile")
            return null;

        $category = $context->arguments['url-category'];
        $custom = $object->owner->owner->customURLProfileStore->find( $category );
        if( !in_array( $category, $object->predefined ) and $custom == null )
        {
            mwarning( "url-filtering category: ".$category. " not supported", null, false );
            return false;
        }


        $action = $context->arguments['action'];

        if( !in_array( $action, $object->tmp_url_prof_array ) )
        {
            mwarning( "url-filtering action support only: ".implode($object->tmp_url_prof_array). " action: ".$action. " not supported", null, false );
            return false;
        }


        $object->setAction( $action, $category );

        if( $context->isAPI )
            $object->API_sync();
    },
    'args' => array(
        'action' => array('type' => 'string', 'default' => 'false'),
        'url-category' => array('type' => 'string', 'default' => 'false'),
    ),
);
SecurityProfileCallContext::$supportedActions['url.action-set'] = array(
    'name' => 'url.action-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;
        $action = $context->arguments['action'];
        $filter = $context->arguments['filter'];

        if (get_class($object) !== "URLProfile")
            return null;

        //Todo:
        //how to set new action

        $object->setAction($action, $filter);

        if( $context->isAPI )
            $object->API_sync();

        PH::print_stdout( "\n" );
    },
    'args' => array(
        'action' => array('type' => 'string', 'default' => '*nodefault*',
            'help' => 'allow, alert, block, continue, override'),
        'filter' => array('type' => 'string', 'default' => 'all',
            'help' => "all / all-[action] / category"),
    ),
);
SecurityProfileCallContext::$supportedActions['url.user-credential-detection.action-set'] = array(
    'name' => 'url.user-credential-detection.action-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;
        $action = $context->arguments['action'];
        $filter = $context->arguments['filter'];

        if (get_class($object) !== "URLProfile")
            return null;

        //Todo:
        //how to set new action

        $object->setAction($action, $filter, "user-credential-detection");

        if( $context->isAPI )
            $object->API_sync();

        PH::print_stdout( "\n" );
    },
    'args' => array(
        'action' => array('type' => 'string', 'default' => '*nodefault*',
            'help' => 'allow, alert, block, continue, override'),
        'filter' => array('type' => 'string', 'default' => 'all',
            'help' => "all / all-[action] / category"),
    ),
);

SecurityProfileCallContext::$supportedActions[] = array(
    'name' => 'exportToExcel',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;
        $context->objectList[] = $object;
    },
    'GlobalInitFunction' => function (SecurityProfileCallContext $context) {
        $context->objectList = array();
    },
    'GlobalFinishFunction' => function (SecurityProfileCallContext $context) {
        $args = &$context->arguments;
        $filename = $args['filename'];

        if( isset( $_SERVER['REQUEST_METHOD'] ) )
            $filename = "project/html/".$filename;

        $addWhereUsed = FALSE;
        $addUsedInLocation = FALSE;
        $addTotalUse = FALSE;
        $addCountDisabledRules = FALSE;
        $bestPractice = FALSE;
        $visibility = FALSE;
        $adoption = FALSE;
        $addURLmembers = FALSE;

        $optionalFields = &$context->arguments['additionalFields'];

        if( isset($optionalFields['WhereUsed']) )
            $addWhereUsed = TRUE;

        if( isset($optionalFields['UsedInLocation']) )
            $addUsedInLocation = TRUE;

        if( isset($optionalFields['TotalUse']) )
        {
            $addTotalUse = TRUE;
            $addCountDisabledRules = TRUE;
        }

        if( isset($optionalFields['BestPractice']) )
            $bestPractice = TRUE;

        if( isset($optionalFields['Visibility']) )
            $visibility = TRUE;

        if( isset($optionalFields['Adoption']) )
            $adoption = TRUE;

        $headers = '<th>ID</th><th>location</th><th>name</th>';
        if( $bestPractice )
            $headers .= '<th>BP SP</th>';
        if( $visibility )
            $headers .= '<th>visibility SP</th>';
        if( $adoption )
            $headers .= '<th>adoption SP</th>';

        // column groups: a group is in the table when the export holds at least one profile of its types
        // (secprof_type). Every row of one export has the same columns; a row of another type gets '---'.
        $columnGroupTypes = array(
            'rules' => array( 'virus', 'spyware', 'vulnerability', 'file-blocking', 'wildfire', 'virus-and-wildfire-analysis', 'data-filtering' ),
            'exception' => array( 'spyware', 'vulnerability' ),
            'dns' => array( 'spyware', 'dns-security' ),
            'mica-engine' => array( 'virus', 'spyware', 'vulnerability', 'wildfire', 'url-filtering', 'virus-and-wildfire-analysis' ),
            'url' => array( 'url-filtering', 'predefinedSecProfURL' ),
            'url-members' => array( 'url-filtering', 'customURL', 'predefinedSecProfURL' ),
        );
        // profile type of a row: by class first, so predefined profiles (predefined-vulnerability,
        // predefined-spyware, ...) count as their type even when secprof_type is not set; then secprof_type
        $classTypes = array(
            'AntiVirusProfile' => 'virus',
            'AntiSpywareProfile' => 'spyware',
            'VulnerabilityProfile' => 'vulnerability',
            'FileBlockingProfile' => 'file-blocking',
            'WildfireProfile' => 'wildfire',
            'VirusAndWildfireProfile' => 'virus-and-wildfire-analysis',
            'DataFilteringProfile' => 'data-filtering',
            'DNSSecurityProfile' => 'dns-security',
            'URLProfile' => 'url-filtering',
            'customURLProfile' => 'customURL',
            'PredefinedSecurityProfileURL' => 'predefinedSecProfURL',
        );
        $typeOf = function( $object ) use ( $classTypes )
        {
            if( !is_object( $object ) )
                return null;
            if( isset( $classTypes[get_class( $object )] ) )
                return $classTypes[get_class( $object )];
            if( !empty( $object->secprof_type ) )
                return preg_replace( '/^predefined-/', '', $object->secprof_type );
            return null;
        };
        $addColumns = array_fill_keys( array_keys( $columnGroupTypes ), FALSE );
        foreach( $context->objectList as $tmp_object )
        {
            $tmp_type = $typeOf( $tmp_object );
            foreach( $columnGroupTypes as $group => $types )
                if( $tmp_type !== null && in_array( $tmp_type, $types, TRUE ) )
                    $addColumns[$group] = TRUE;
        }
        // the types the command names (securityprofiletype=...) keep their own column groups also when no
        // profile of them is found: an export with no rows has the same header as one with rows.
        // 'any' / no securityprofiletype=: the found profiles alone decide, as before.
        $argTypes = array(
            'virus' => 'virus', 'predefined-virus' => 'virus',
            'spyware' => 'spyware', 'predefined-spyware' => 'spyware',
            'vulnerability' => 'vulnerability', 'predefined-vulnerability' => 'vulnerability',
            'file-blocking' => 'file-blocking', 'predefined-file-blocking' => 'file-blocking',
            'wildfire-analysis' => 'wildfire', 'predefined-wildfire-analysis' => 'wildfire',
            'virus-and-wildfire-analysis' => 'virus-and-wildfire-analysis',
            'data-filtering' => 'data-filtering', 'predefined-data-filtering' => 'data-filtering',
            'dns-security' => 'dns-security',
            'url-filtering' => 'url-filtering', 'predefined-url-filtering' => 'url-filtering',
            'custom-url-category' => 'customURL',
            'predefined-url' => 'predefinedSecProfURL',
        );
        if( isset( PH::$args['securityprofiletype'] ) )
        {
            foreach( explode( ',', strtolower( PH::$args['securityprofiletype'] ) ) as $argType )
            {
                $argType = trim( $argType );
                if( !isset( $argTypes[$argType] ) )
                    continue;
                foreach( $columnGroupTypes as $group => $types )
                    if( in_array( $argTypes[$argType], $types, TRUE ) )
                        $addColumns[$group] = TRUE;
            }
        }
        // URL members: only without BP / visibility (or asked for)
        $showURLmembers = $addColumns['url-members'] && ( $addURLmembers || ( !$bestPractice && !$visibility ) || $context->debug );
        $isColumnType = function( $object, $group ) use ( $columnGroupTypes, $typeOf )
        {
            return in_array( $typeOf( $object ), $columnGroupTypes[$group], TRUE );
        };
        // '---' cells for a row of another profile type
        $fill = function( $count ) use ( $context )
        {
            $ret = '';
            for( $i = 0; $i < $count; $i++ )
                $ret .= $context->encloseFunction( '---' );
            return $ret;
        };
        $countBpVis = ( $bestPractice ? 1 : 0 ) + ( $visibility ? 1 : 0 );
        $countBpVisAdoption = $countBpVis + ( $adoption ? 1 : 0 );

        $headers .= '<th>store</th><th>type</th>';
        if( $addColumns['rules'] )
        {
            $headers .= '<th>rules</th>';
            if( $bestPractice )
                $headers .= '<th>BP rules</th>';
            if( $visibility )
                $headers .= '<th>visibility rules</th>';
            if( $adoption )
                $headers .= '<th>adoption rules</th>';
        }

        if( $addColumns['exception'] )
        {
            $headers .= '<th>exception</th>';
            if( $bestPractice )
                $headers .= '<th>BP exception</th>';
            if( $visibility )
                $headers .= '<th>visibility exception</th>';
        }

        if( $addColumns['dns'] )
        {
            $headers .= '<th>DNS lists</th>';
            if( $bestPractice )
                $headers .= '<th>BP DNS lists</th>';
            if( $visibility )
                $headers .= '<th>visibility DNS lists</th>';

            $headers .= '<th>DNS sinkhole</th><th>DNS security</th>';
            if( $bestPractice )
                $headers .= '<th>BP DNS security</th>';
            if( $visibility )
                $headers .= '<th>visibility DNS security</th>';

            $headers .= '<th>DNS whitelist</th>';
        }

        if( $addColumns['mica-engine'] )
        {
            $headers .= '<th>mica-engine</th>';
            if( $bestPractice )
                $headers .= '<th>BP mica-engine</th>';
            if( $visibility )
                $headers .= '<th>visibility mica-engine</th>';
        }

        if( $addColumns['url'] && $bestPractice )
        {
            $headers .= '<th>URL BP</th>';
            $headers .= '<th>URL BP details</th>';

            $headers .= '<th>URL credentials BP</th>';

            $headers .= '<th>URL credentials BP details</th>';

            $headers .= '<th>URL credentials BP TAB details</th>';
        }

        if( $addColumns['url'] && $visibility )
        {
            $headers .= '<th>URL visibility</th>';
            $headers .= '<th>URL visibility details</th>';

            $headers .= '<th>URL credentials visibility</th>';
            $headers .= '<th>URL credentials visibility details</th>';

            $headers .= '<th>URL credentials visibility TAB details</th>';
        }
        if( $addColumns['url'] && $adoption )
        {
            $headers .= '<th>URL adoption</th>';
        }

        if( $showURLmembers )
            $headers .= '<th>URL members</th>';


        if( $addWhereUsed )
            $headers .= '<th>where used</th>';
        if( $addUsedInLocation )
            $headers .= '<th>location used</th>';
        if( $addTotalUse )
            $headers .= '<th>total use</th>';
        if( $addCountDisabledRules )
            $headers .= '<th>count disabled Rules</th>';


        $lines = '';
        $bp_text_yes = "yes";
        $bp_text_no = "no";
        $bp_NOT_sign = " | **NOT BP**";
        $visible_NOT_sign = " | **NOT VISIBLE**";
        $NA_sign = " [N/A]";
        // bool|null of a BP / visibility check -> cell text; null: not listed in the BP JSON, not checked
        $bpCell = function( $result, $text_yes, $text_no ) use ( $NA_sign )
        {
            if( $result === null )
                return $NA_sign;
            return $result ? $text_yes : $text_no;
        };

        $count = 0;
        if( isset($context->objectList) )
        {
            foreach( $context->objectList as $object )
            {
                $count++;

                /** @var AntiVirusProfile|AntiSpywareProfile|customURLProfile|DataFilteringProfile|FileBlockingProfile|PredefinedSecurityProfileURL|URLProfile|VulnerabilityProfile|WildfireProfile|DNSSecurityProfile|VirusAndWildfireProfile $object */
                if( $count % 2 == 1 )
                    $lines .= "<tr>\n";
                else
                    $lines .= "<tr bgcolor=\"#DDDDDD\">";

                $lines .= $context->encloseFunction( (string)$count );

                $lines .= $context->encloseFunction(PH::getLocationString($object));


                if( str_contains($object->owner->name(), "predefined") )
                    $tmp_name = $object->name()." [predefined]";
                else
                    $tmp_name = $object->name();
                #$lines .= $context->encloseFunction($object->name());
                $lines .= $context->encloseFunction($tmp_name);

                // column BP | Visiblity | Adoption
                if( $bestPractice || $visibility || $adoption )
                {
                    if( get_class($object) == "AntiVirusProfile" )
                    {
                        if( $bestPractice )
                        {
                            $lines .= $context->encloseFunction( $bpCell( $object->is_best_practice(), $bp_text_yes, $bp_text_no ) );
                        }

                        if( $visibility )
                        {
                            $lines .= $context->encloseFunction( $bpCell( $object->is_visibility(), $bp_text_yes, $bp_text_no ) );
                        }

                        if( $adoption )
                        {
                            if( $object->is_adoption() )
                                $lines .= $context->encloseFunction($bp_text_yes);
                            else
                                $lines .= $context->encloseFunction($bp_text_no);
                        }

                    }
                    elseif( get_class($object) == "AntiSpywareProfile")
                    {
                        if( $bestPractice )
                        {
                            $lines .= $context->encloseFunction( $bpCell( $object->is_best_practice(), $bp_text_yes, $bp_text_no ) );
                        }

                        if( $visibility )
                        {
                            $lines .= $context->encloseFunction( $bpCell( $object->is_visibility(), $bp_text_yes, $bp_text_no ) );
                        }

                        if( $adoption )
                        {
                            if( $object->is_adoption() )
                                $lines .= $context->encloseFunction($bp_text_yes);
                            else
                                $lines .= $context->encloseFunction($bp_text_no);
                        }
                    }
                    elseif( get_class($object) == "DNSSecurityProfile")
                    {
                        if( $bestPractice )
                        {
                            $lines .= $context->encloseFunction( $bpCell( $object->is_best_practice(), $bp_text_yes, $bp_text_no ) );
                        }

                        if( $visibility )
                        {
                            $lines .= $context->encloseFunction( $bpCell( $object->is_visibility(), $bp_text_yes, $bp_text_no ) );
                        }

                        if( $adoption )
                        {
                            if( $object->is_adoption() )
                                $lines .= $context->encloseFunction($bp_text_yes);
                            else
                                $lines .= $context->encloseFunction($bp_text_no);
                        }
                    }
                    elseif( get_class($object) == "VulnerabilityProfile")
                    {
                        if( $bestPractice )
                        {
                            $lines .= $context->encloseFunction( $bpCell( $object->is_best_practice(), $bp_text_yes, $bp_text_no ) );
                        }

                        if( $visibility )
                        {
                            $lines .= $context->encloseFunction( $bpCell( $object->is_visibility(), $bp_text_yes, $bp_text_no ) );
                        }

                        if( $adoption )
                        {
                            if( $object->is_adoption() )
                                $lines .= $context->encloseFunction($bp_text_yes);
                            else
                                $lines .= $context->encloseFunction($bp_text_no);
                        }
                    }
                    elseif( get_class($object) == "WildfireProfile")
                    {
                        if( $bestPractice )
                        {
                            $lines .= $context->encloseFunction( $bpCell( $object->is_best_practice(), $bp_text_yes, $bp_text_no ) );
                        }

                        if( $visibility )
                        {
                            $lines .= $context->encloseFunction( $bpCell( $object->is_visibility(), $bp_text_yes, $bp_text_no ) );
                        }

                        if( $adoption )
                        {
                            if( $object->is_adoption() )
                                $lines .= $context->encloseFunction($bp_text_yes);
                            else
                                $lines .= $context->encloseFunction($bp_text_no);
                        }
                    }
                    elseif( get_class($object) == "VirusAndWildfireProfile")
                    {
                        if( $bestPractice )
                        {
                            $lines .= $context->encloseFunction( $bpCell( $object->is_best_practice(), $bp_text_yes, $bp_text_no ) );
                        }

                        if( $visibility )
                        {
                            $lines .= $context->encloseFunction( $bpCell( $object->is_visibility(), $bp_text_yes, $bp_text_no ) );
                        }

                        if( $adoption )
                        {
                            if( $object->is_adoption() )
                                $lines .= $context->encloseFunction($bp_text_yes);
                            else
                                $lines .= $context->encloseFunction($bp_text_no);
                        }
                    }
                    elseif( get_class($object) == "FileBlockingProfile")
                    {
                        if( $bestPractice )
                        {
                            $lines .= $context->encloseFunction( $bpCell( $object->is_best_practice(), $bp_text_yes, $bp_text_no ) );
                        }

                        if( $visibility )
                        {
                            $lines .= $context->encloseFunction( $bpCell( $object->is_visibility(), $bp_text_yes, $bp_text_no ) );
                        }

                        if( $adoption )
                        {
                            if( $object->is_adoption() )
                                $lines .= $context->encloseFunction($bp_text_yes);
                            else
                                $lines .= $context->encloseFunction($bp_text_no);
                        }
                    }
                    elseif( get_class($object) == "URLProfile")
                    {
                        if( $bestPractice )
                        {
                            $lines .= $context->encloseFunction( $bpCell( $object->is_best_practice(), $bp_text_yes, $bp_text_no ) );
                        }

                        if( $visibility )
                        {
                            $lines .= $context->encloseFunction( $bpCell( $object->is_visibility(), $bp_text_yes, $bp_text_no ) );
                        }

                        if( $adoption )
                        {
                            if( $object->is_adoption() )
                                $lines .= $context->encloseFunction($bp_text_yes);
                            else
                                $lines .= $context->encloseFunction($bp_text_no);
                        }
                    }
                    else
                    {
                        if( $bestPractice )
                            $lines .= $context->encloseFunction('---');
                        if( $visibility )
                            $lines .= $context->encloseFunction('---');
                        if( $adoption )
                            $lines .= $context->encloseFunction('---');
                    }

                }
                $lines .= $context->encloseFunction( $object->owner->name() );


                if( isset($object->secprof_type) )
                    $lines .= $context->encloseFunction($object->secprof_type);
                else
                    $lines .= $context->encloseFunction(get_class($object) );

                // column group 'rules': rules, BP / visibility / adoption rules
                if( $addColumns['rules'] )
                {
                    //column rules
                    $tmp_array = array();
                    if( !empty( $object->rules_obj ) )
                    {
                        foreach( $object->rules_obj as $rulename => $rule )
                        {
                            $tmp_string = $rule->getFullThreatPolicyText();

                            if( get_class($rule ) == "ThreatPolicySpyware" )
                            {
                                if( $rule->spyware_rule_best_practice() === FALSE && $bestPractice )   // null: N/A, no sign
                                    $tmp_string .= $bp_NOT_sign;
                                if( $rule->spyware_rule_visibility() === FALSE && $visibility )
                                    $tmp_string .= $visible_NOT_sign;
                            }

                            elseif( get_class($rule ) == "ThreatPolicyVulnerability" )
                            {
                                if( $rule->vulnerability_rule_best_practice() === FALSE && $bestPractice )   // null: N/A, no sign
                                    $tmp_string .= $bp_NOT_sign;
                                if( $rule->vulnerability_rule_visibility() === FALSE && $visibility )
                                    $tmp_string .= $visible_NOT_sign;
                            }
                            elseif( get_class($rule ) == "ThreatPolicyWildfire" )
                            {
                                if( $rule->wildfire_rule_best_practice() === FALSE && $bestPractice )   // null: N/A, no sign
                                    $tmp_string .= $bp_NOT_sign;
                                if( $rule->wildfire_rule_visibility() === FALSE && $visibility )
                                    $tmp_string .= $visible_NOT_sign;
                            }
                            elseif( get_class($rule ) == "ThreatPolicyFileBlocking" )
                            {
                                if( $rule->fileblocking_rule_best_practice() === FALSE && $bestPractice )   // null: N/A, no sign
                                {
                                    $check_array = $rule->fileblocking_rule_bp_visibility_JSON( "bp", "file-blocking" );
                                    $not_block = $rule->show_missing_bp_json( $check_array );
                                    if( !empty( $not_block ) )
                                        $tmp_string .= $bp_NOT_sign."[".implode(", ", $not_block)."]";
                                    else
                                        $tmp_string .= $bp_NOT_sign;
                                }

                                if( $rule->fileblocking_rule_visibility() === FALSE && $visibility )
                                    $tmp_string .= $visible_NOT_sign;
                            }
                            $tmp_array[] = $tmp_string;
                        }
                    }

                    $array = array();
                    if( !empty( $object->tmp_virus_prof_array ) )
                        $object->getFullActionTextSPhtml($array, $bestPractice, $visibility, $bp_NOT_sign, $visible_NOT_sign);

                    if( !empty( $object->rules_obj ) || !empty( $object->tmp_virus_prof_array ) )
                    {
                        $tmp_array2 = array_merge( $tmp_array, $array );
                        $lines .= $context->encloseFunction($tmp_array2);
                    }
                    else
                        $lines .= $context->encloseFunction('');

                    //column rules best-practice
                    if( $bestPractice || $visibility || $adoption )
                    {

                        if( get_class($object) == "AntiVirusProfile" )
                        {
                            if( $bestPractice )
                            {
                                $lines .= $context->encloseFunction( $bpCell( $object->av_actions_best_practice(), $bp_text_yes.' BP AV actions set', $bp_text_no.' BP AV actions' ) );
                            }
                            if( $visibility )
                            {
                                $lines .= $context->encloseFunction( $bpCell( $object->av_actions_visibility(), $bp_text_yes.' Visibility AV actions set', $bp_text_no.' Visibility AV actions' ) );
                            }
                            if( $adoption )
                            {
                                $lines .= $context->encloseFunction($bp_text_yes.' Adoption AV set');
                            }
                        }
                        elseif( get_class($object) == "AntiSpywareProfile" )
                        {
                            if( $bestPractice )
                            {
                                $tmp_check = $object->spyware_rules_best_practice();
                                if( $tmp_check === null )
                                    $lines .= $context->encloseFunction($NA_sign);
                                elseif( $tmp_check )
                                    $lines .= $context->encloseFunction($bp_text_yes.' BP AS rules set');
                                else
                                    $lines .= $context->encloseFunction($bp_text_no.' BP AS rules');
                            }
                            if( $visibility )
                            {
                                $tmp_check = $object->spyware_rules_visibility();
                                if( $tmp_check === null )
                                    $lines .= $context->encloseFunction($NA_sign);
                                elseif( $tmp_check )
                                    $lines .= $context->encloseFunction($bp_text_yes.' Visibility AS rules set');
                                else
                                    $lines .= $context->encloseFunction($bp_text_no.' Visibility AS rules');
                            }
                            if( $adoption )
                            {
                                if( $object->is_adoption() )
                                    $lines .= $context->encloseFunction($bp_text_yes.' Adoption AS set');
                                else
                                    $lines .= $context->encloseFunction($bp_text_no.' Adoption AS set');
                            }
                        }
                        elseif( get_class($object) == "VulnerabilityProfile" )
                        {
                            if( $bestPractice )
                            {
                                $tmp_check = $object->vulnerability_rules_best_practice();
                                if( $tmp_check === null )
                                    $lines .= $context->encloseFunction($NA_sign);
                                elseif( $tmp_check )
                                    $lines .= $context->encloseFunction($bp_text_yes.' BP VP rules set');
                                else
                                    $lines .= $context->encloseFunction($bp_text_no.' BP VP rules');
                            }
                            if( $visibility )
                            {
                                $tmp_check = $object->vulnerability_rules_visibility();
                                if( $tmp_check === null )
                                    $lines .= $context->encloseFunction($NA_sign);
                                elseif( $tmp_check )
                                    $lines .= $context->encloseFunction($bp_text_yes.' Visibility VP rules set');
                                else
                                    $lines .= $context->encloseFunction($bp_text_no.' Visibility VP rules');
                            }
                            if( $adoption )
                            {
                                if( $object->is_adoption() )
                                    $lines .= $context->encloseFunction($bp_text_yes.' Adoption VP set');
                                else
                                    $lines .= $context->encloseFunction($bp_text_no.' Adoption VP set');
                            }
                        }
                        elseif( get_class($object) == "FileBlockingProfile" )
                        {
                            if( $bestPractice )
                            {
                                $lines .= $context->encloseFunction( $bpCell( $object->fileblocking_rules_best_practice(), $bp_text_yes.' BP FB rules set', $bp_text_no.' BP FB rules' ) );

                            }
                            if( $visibility )
                            {
                                $lines .= $context->encloseFunction( $bpCell( $object->fileblocking_rules_visibility(), $bp_text_yes.' Visibility FB rules set', $bp_text_no.' Visibility FB rules' ) );
                            }
                            if( $adoption )
                            {
                                if( $object->is_adoption() )
                                    $lines .= $context->encloseFunction($bp_text_yes.' Adoption FB set');
                                else
                                    $lines .= $context->encloseFunction($bp_text_no.' Adoption FB set');
                            }
                        }
                        elseif( get_class($object) == "WildfireProfile" )
                        {
                            if( $bestPractice )
                            {
                                $lines .= $context->encloseFunction( $bpCell( $object->wildfire_rules_best_practice(), $bp_text_yes.' BP WF rules set', $bp_text_no.' BP WF rules' ) );
                            }
                            if( $visibility )
                            {
                                $lines .= $context->encloseFunction( $bpCell( $object->wildfire_rules_visibility(), $bp_text_yes.' Visibility WF rules set', $bp_text_no.' Visibility WF rules' ) );
                            }
                            if( $adoption )
                            {
                                if( $object->is_adoption() )
                                    $lines .= $context->encloseFunction($bp_text_yes.' Adoption WF set');
                                else
                                    $lines .= $context->encloseFunction($bp_text_no.' Adoption WF set');
                            }
                        }
                        elseif( get_class($object) == "VirusAndWildfireProfile" )
                        {
                            if( $bestPractice )
                            {
                                $lines .= $context->encloseFunction( $bpCell( $object->bpCombineRead( function() use ( $object ) { return array( $object->av_actions_best_practice(), $object->wildfire_rules_best_practice() ); } ),
                                    $bp_text_yes.' BP AV/WF rules set', $bp_text_no.' BP AV/WF rules' ) );
                            }
                            if( $visibility )
                            {
                                $lines .= $context->encloseFunction( $bpCell( $object->bpCombineRead( function() use ( $object ) { return array( $object->av_actions_visibility(), $object->wildfire_rules_visibility() ); } ),
                                    $bp_text_yes.' Visibility AV/WF rules set', $bp_text_no.' Visibility AV/WF rules' ) );
                            }
                            if( $adoption )
                            {
                                if( $object->is_adoption() )
                                    $lines .= $context->encloseFunction($bp_text_yes.' Adoption AV/WF set');
                                else
                                    $lines .= $context->encloseFunction($bp_text_no.' Adoption AV/WF set');
                            }
                        }
                        else
                        {
                            if( $bestPractice )
                                $lines .= $context->encloseFunction('---');
                            if( $visibility )
                                $lines .= $context->encloseFunction('---');
                            if( $adoption )
                                $lines .= $context->encloseFunction('---');
                        }
                    }
                }

                // column group 'exception'
                if( $addColumns['exception'] )
                {
                    if( !empty( $object->threatException ) )
                    {
                        $tmp_array = array();
                        foreach( $object->threatException as $threatname => $threat )
                        {
                            $string = $threat['name'];
                            if( isset( $threat['action'] ) )
                                $string .= " | ".$threat['action'];
                            if( isset( $threat['default-action'] ) )
                                $string .= " [default:".$threat['default-action']."]";
                            if( isset( $threat['exempt-ip'] ) and count($threat['exempt-ip']) > 0 )
                                $string .= " | exempt-ip: ".implode( ",", $threat['exempt-ip'] );
                            if( isset( $threat['time-attribute'] ) )
                                $string .= " | time-attribute: ".$object->recursive_implode($threat['time-attribute']);
                            $tmp_array[] = $string;
                        }
                        $lines .= $context->encloseFunction( $tmp_array );
                    }
                    else
                        $lines .= $context->encloseFunction('');

                    // BP / visibility exception: not checked yet -> N/A
                    if( $isColumnType( $object, 'exception' ) )
                    {
                        if( $bestPractice )
                            $lines .= $context->encloseFunction( $NA_sign );
                        if( $visibility )
                            $lines .= $context->encloseFunction( $NA_sign );
                    }
                    else
                        $lines .= $fill( $countBpVis );
                }

                $string_dns_list = array();
                $string_dns_sinkhole = array();
                $string_dns_security = array();
                $string_adns_security = array();
                $string_dns_whitelist = array();
                $string_mica_engine = array();
                if( !empty( $object->additional ) || ( $object instanceof SecurityProfile2 && count( $object->scmNotRead() ) > 0 ) )
                {
                    if( !empty( $object->additional['botnet-domain'] ) )
                    {
                        /*
                        foreach( $object->additional['botnet-domain'] as $type => $threat )
                        {
                            if( $type == "lists" )
                            {
                                foreach( $object->additional['botnet-domain']['lists'] as $name => $rule )
                                {
                                    //$string = $name." -  action: ".$value['action'];
                                    $string = "";
                                    $string .= $rule->name();

                                    $string .= " - action: '".$rule->action."'";
                                    $string .= " - packet-capture: '".$rule->packetCapture()."'";

                                    /** @var DNSPolicy $rule */
                        /*
                                    if( $bestPractice && $rule->spyware_lists_bestpractice() === FALSE )
                                        $string .= $bp_NOT_sign;
                                    if( $visibility && $rule->spyware_lists_visibility() === FALSE )
                                        $string .= $visible_NOT_sign;



                                    $string_dns_list[] =  $string;
                                }

                            }
                            elseif( $type == "sinkhole" )
                            {
                                foreach( $object->additional['botnet-domain'][$type] as $name => $value )
                                    $string_dns_sinkhole[] = $name.": ".$value;
                            }
                            elseif( $type == "dns-security-categories" )
                            {
                                foreach( $object->additional['botnet-domain'][$type] as $name => $rule )
                                {
                                    $string = "";
                                    $string .= $rule->name();

                                    $string .= " - log-level: '".$rule->logLevel()."'";
                                    $string .= " - action: '".$rule->action."'";
                                    $string .= " - packet-capture: '".$rule->packetCapture()."'";
                                    /** @var DNSPolicy $rule */
                            /*        if( $bestPractice && !$rule->spyware_dns_security_rule_bestpractice() )
                                        $string .= $bp_NOT_sign;
                                    if( $visibility && $rule->spyware_dns_security_rule_visibility() === FALSE )
                                        $string .= $visible_NOT_sign;
                                    $string_dns_security[] = $string;
                                }
                            }
                            elseif( $type == "advanced-dns-security-categories" )
                            {
                                $string_dns_security[] = "";
                                $string_dns_security[] = "---Advanced DNS Security Categories";
                                foreach( $object->additional['botnet-domain'][$type] as $name => $rule )
                                {
                                    $string = "";
                                    $string .= $rule->name();

                                    $string .= " - log-level: '".$rule->logLevel()."'";
                                    $string .= " - action: '".$rule->action."'";
                                    #adns does not have packet-capture
                                    //$string .= " - packet-capture: '".$rule->packetCapture()."'";
                                    /** @var DNSPolicy $rule */
                           /*         //Todo: TBD
                                    if( $bestPractice && $rule->spyware_advanced_dns_security_rule_bestpractice() === FALSE )
                                        $string .= $bp_NOT_sign;
                                    if( $visibility && $rule->spyware_advanced_dns_security_rule_visibility() === FALSE )
                                        $string .= $visible_NOT_sign;
                                    $string_dns_security[] = $string;
                                }
                            }
                            elseif( $type == "whitelist" )
                            {
                                foreach( $object->additional['botnet-domain'][$type] as $name => $value )
                                {
                                    $string = $value['name'];
                                    if( isset($value['description']) )
                                        $string .= "' | description:'".$value['description'];
                                    $string_dns_whitelist[] = $string;
                                }
                            }

                        }
                        */
                        $object->botnet_getFullTextHTML($string_dns_list, $string_dns_sinkhole, $string_dns_security, $string_adns_security, $string_dns_whitelist, $bestPractice, $visibility, $bp_NOT_sign, $visible_NOT_sign);
                    }


                    if( !empty( $object->additional['mica-engine-spyware-enabled'] )
                        || !empty( $object->additional['mica-engine-vulnerability-enabled'] )
                        || !empty( $object->additional['mlav-engine-filebased-enabled'] )
                        || !empty( $object->additional['mica-engine-wildfire-rules'] )
                        || ( $object instanceof SecurityProfile2 && count( $object->scmNotRead() ) > 0 )
                    )
                    {
                        $object->mica_getFullTextHTML( $string_mica_engine, $bestPractice, $visibility, $bp_NOT_sign, $visible_NOT_sign);
                    }
                }
                elseif( get_class($object) == "URLProfile" )
                {
                    //todo output for both exportToExcel and exportSPtoHTML - how?
                    if( $object->local_inline_cat !== null )
                        $string_mica_engine[] = "local-inline-cat=".$object->local_inline_cat;
                    else
                    {
                        if( $object->bpFeatureSupported( 'url-mica' ) )
                            $string_mica_engine[] = "local-inline-cat=".URLProfile::LOCAL_INLINE_CAT_DEFAULT;
                    }
                    if( $object->cloud_inline_cat !== null )
                        $string_mica_engine[] = "cloud-inline-cat=".$object->cloud_inline_cat;
                    else
                    {
                        if( $object->bpFeatureSupported( 'url-mica' ) )
                            $string_mica_engine[] = "cloud-inline-cat=".URLProfile::CLOUD_INLINE_CAT_DEFAULT;
                    }
                }

                // column group 'dns'
                if( $addColumns['dns'] )
                {
                    //<th>DNS lists</th>
                    $lines .= $context->encloseFunction($string_dns_list);
                    if( $bestPractice || $visibility)
                    {
                        if( ( get_class($object) == "AntiSpywareProfile" &&
                                (get_class($object->owner->owner ) == "PanoramaConf"
                                    || get_class($object->owner->owner ) == "DeviceGroup"
                                    || get_class($object->owner->owner ) == "PANConf"
                                    || get_class($object->owner->owner ) == "VirtualSystem")
                            )
                            ||  get_class($object) == "DNSSecurityProfile" )
                        {
                            if( $bestPractice )
                            {
                                $lines .= $context->encloseFunction( $bpCell( $object->spyware_dnslist_best_practice(), $bp_text_yes.' BP AS dns_list set', $bp_text_no.' BP AS dns_list' ) );
                            }
                            if( $visibility )
                            {
                                $lines .= $context->encloseFunction( $bpCell( $object->spyware_dnslist_visibility(), $bp_text_yes.' Visibility AS dns_list set', $bp_text_no.' Visibility AS dns_list' ) );
                            }
                        }
                        else
                            $lines .= $fill( $countBpVis );
                    }
                    //<th>DNS sinkhole</th>
                    $lines .= $context->encloseFunction($string_dns_sinkhole);
                    //<th>DNS security</th>
                    $tmp_dns_security = array_merge($string_dns_security, $string_adns_security);
                    $lines .= $context->encloseFunction($tmp_dns_security);
                    if( $bestPractice || $visibility)
                    {
                        if( (
                            ( get_class($object) == "AntiSpywareProfile" &&
                                (get_class($object->owner->owner ) == "PanoramaConf"
                                    || get_class($object->owner->owner ) == "DeviceGroup"
                                    || get_class($object->owner->owner ) == "PANConf"
                                    || get_class($object->owner->owner ) == "VirtualSystem")
                            )
                            //Todo: something wrong with the SCM version validation
                                || get_class($object) == "DNSSecurityProfile")
                           // && $object->owner->owner->version >= 102
                        )
                        {
                            if( $bestPractice )
                            {
                                $lines .= $context->encloseFunction( $bpCell( $object->bpCombineRead( function() use ( $object ) { return array( $object->spyware_dns_security_best_practice(), $object->spyware_advanced_dns_security_best_practice() ); } ),
                                    $bp_text_yes.' BP AS dns_security set', $bp_text_no.' BP AS dns_security' ) );
                            }
                            if( $visibility )
                            {
                                $lines .= $context->encloseFunction( $bpCell( $object->bpCombineRead( function() use ( $object ) { return array( $object->spyware_dns_security_visibility(), $object->spyware_advanced_dns_security_visibility() ); } ),
                                    $bp_text_yes.' Visibility AS dns_security set', $bp_text_no.' Visibility AS dns_security' ) );
                            }
                        }
                        else
                            $lines .= $fill( $countBpVis );
                    }
                    //<th>DNS whitelist</th>
                    $lines .= $context->encloseFunction($string_dns_whitelist);
                }

                // column group 'mica-engine'
                if( $addColumns['mica-engine'] )
                {
                    //mica-engine
                    $lines .= $context->encloseFunction($string_mica_engine);
                    if( $bestPractice || $visibility)
                    {
                        // the profile types with an inline-ML setting; where the PAN-OS version has none the
                        // check returns null and the cell reads N/A (SecurityProfile2::$bpFeatureMinVersion)
                        if( get_class($object) == "AntiSpywareProfile"
                            || get_class($object) == "VulnerabilityProfile"
                            || get_class($object) == "WildfireProfile"
                            || get_class($object) == "AntiVirusProfile"
                            || get_class($object) == "URLProfile"
                            || get_class($object) == "VirusAndWildfireProfile"
                        )
                        {
                            if( $bestPractice )
                            {
                                // URL: url -> mica-engine of the BP JSON (as the filter and is_best_practice())
                                if( get_class($object) == "URLProfile" )
                                    $tmp_check = $object->url_mica_engine_best_practice();
                                else
                                    $tmp_check = $object->cloud_inline_analysis_best_practice($object->owner->bp_json_file);
                                $lines .= $context->encloseFunction( $bpCell( $tmp_check, $bp_text_yes.' BP mica_engine set', $bp_text_no.' BP mica_engine' ) );

                            }
                            if( $visibility )
                            {
                                if( get_class($object) == "URLProfile" )
                                    $tmp_check = $object->url_mica_engine_visibility();
                                else
                                    $tmp_check = $object->cloud_inline_analysis_visibility($object->owner->bp_json_file);
                                $lines .= $context->encloseFunction( $bpCell( $tmp_check, $bp_text_yes . ' Visibility mica_engine set', $bp_text_no . ' Visibility mica_engine' ) );
                            }
                        }
                        else
                            $lines .= $fill( $countBpVis );     // was always 2 cells
                    }
                }

                // column group 'url': URL BP / visibility (+ details, credentials), URL adoption
                if( $addColumns['url'] )
                {
                    if( get_class($object) == "URLProfile" )
                    {
                        if( $bestPractice )
                        {
                            $tmp_check = $object->site_access_is_best_practice();
                            $lines .= $context->encloseFunction( $bpCell( $tmp_check, $bp_text_yes, $bp_text_no ) );


                            /////////////////////////////////////////////
                            //URL detail BP
                            $tmp_array = array();
                            if( $tmp_check === null )
                                $tmp_array[] = $NA_sign;
                            else
                                $object->url_siteaccess_getFullTextHTML($tmp_array, true, false, $bp_text_yes, $bp_text_no);

                            $lines .= $context->encloseFunction($tmp_array);


                            ///////////////////////////////////////
                            $lines .= $context->encloseFunction( $bpCell( $object->credential_is_best_practice(), $bp_text_yes, $bp_text_no ) );

                            ////////////////////////////////
                            //<th>URL credentials</th>
                            $tmp_array = array();
                            if( $object->url_usercredentialsubmission_best_practice() === null )
                                $tmp_array[] = $NA_sign;
                            else
                                $object->url_credentials_getFullTextHTML($tmp_array, true, false, $bp_text_yes, $bp_text_no);

                            $lines .= $context->encloseFunction($tmp_array);

                            ////////////////////////
                            //<th>URL credentials TAB</th>
                            $tmp_array = array();
                            $object->url_credentials_tab_getFullTextHTML($tmp_array, true, false, $bp_text_yes, $bp_text_no);

                            $lines .= $context->encloseFunction($tmp_array);
                        }

                        if( $visibility )
                        {
                            $tmp_check = $object->site_access_is_visibility();
                            $lines .= $context->encloseFunction( $bpCell( $tmp_check, $bp_text_yes, $bp_text_no ) );

                            //////////////////////
                            //URL detail visibility
                            $tmp_array = array();
                            if( $tmp_check === null )
                                $tmp_array[] = $NA_sign;
                            else
                                $object->url_siteaccess_getFullTextHTML($tmp_array, false, true, $bp_text_yes, $bp_text_no);

                            $lines .= $context->encloseFunction($tmp_array);


                            /////////////////////////////////////////
                            $lines .= $context->encloseFunction( $bpCell( $object->credential_is_visibility(), $bp_text_yes, $bp_text_no ) );

                            //////////////////
                            //<th>URL credentials</th>
                            $tmp_array = array();
                            if( $object->url_usercredentialsubmission_visibility() === null )
                                $tmp_array[] = $NA_sign;
                            else
                                $object->url_credentials_getFullTextHTML($tmp_array, false, true, $bp_text_yes, $bp_text_no);

                            $lines .= $context->encloseFunction($tmp_array);

                            ///////////////////////////////
                            //<th>URL credentials TAB</th>
                            $tmp_array = array();
                            $object->url_credentials_tab_getFullTextHTML($tmp_array, false, true, $bp_text_yes, $bp_text_no);

                            $lines .= $context->encloseFunction($tmp_array);
                        }

                        if( $adoption )
                        {
                            if( $object->is_adoption() )
                                $lines .= $context->encloseFunction($bp_text_yes.' Adoption URL set');
                            else
                                $lines .= $context->encloseFunction($bp_text_no.' Adoption URL set');
                        }
                    }
                    else
                        $lines .= $fill( ( $bestPractice ? 5 : 0 ) + ( $visibility ? 5 : 0 ) + ( $adoption ? 1 : 0 ) );     // other type, predefined URL category
                }

                // column group 'url-members'
                if( $showURLmembers )
                {
                    if( get_class($object) == "customURLProfile" )
                    {
                        /**
                         * @var $object customURLProfile
                         */
                        $tmp_array = array();
                        foreach ($object->getmembers() as $member)
                            $tmp_array[] = $member;

                        $lines .= $context->encloseFunction($tmp_array);
                    }
                    elseif( get_class($object) == "URLProfile" )
                    {
                        /**
                         * @var $object URLProfile
                         */
                        $tmp_profile_array = array();
                        $tmp_array = array();
                        foreach( $object->allow as  $member )
                            $tmp_array[] = $member;
                        $tmp_profile_array[] = "allow: ".implode( ",", $tmp_array)."\n";

                        $tmp_array = array();
                        foreach( $object->alert as  $member )
                            $tmp_array[] = $member;
                        $tmp_profile_array[] = "alert: ".implode( ",", $tmp_array)."\n";

                        $tmp_array = array();
                        foreach( $object->block as  $member )
                            $tmp_array[] = $member;

                        $tmp_profile_array[] = "block: ".implode( ",", $tmp_array)."\n";

                        $lines .= $context->encloseFunction( $tmp_profile_array );
                    }
                    else
                        $lines .= $context->encloseFunction('');
                }

                if( $addWhereUsed )
                {
                    $refTextArray = array();
                    foreach( $object->getReferences() as $ref )
                        $refTextArray[] = $ref->_PANC_shortName();

                    $lines .= $context->encloseFunction($refTextArray);
                }
                if( $addUsedInLocation )
                {
                    $refTextArray = PH::locationsOfUse( $object );

                    $lines .= $context->encloseFunction($refTextArray);
                }
                if( $addTotalUse)
                {
                    $refCount = $object->countReferences();
                    if( $refCount == 0 )
                        $refCount = "---";
                    else
                        $refCount = (string)$refCount ;
                    $lines .= $context->encloseFunction( $refCount );
                }
                if( $addCountDisabledRules)
                {
                    if( get_class($object) == "PredefinedSecurityProfileURL" )
                    {
                        $lines .= $context->encloseFunction( "" );
                    }
                    elseif( get_class($object) == "SecurityProfile" )
                    {
                        //Todo: e.g. Decryption rule with URL category exclusion of predefined, are not found as Predefined created as new tmp
                        $lines .= $context->encloseFunction( "" );
                    }
                    else
                    {
                        $refCount = $object->countDisabledRefRule();
                        if( $refCount == 0 )
                            $refCount = "---";
                        else
                            $refCount = (string)$refCount ;
                        $lines .= $context->encloseFunction( $refCount );
                    }
                }

                $lines .= "</tr>\n";

            }
        }

        require_once dirname(__FILE__) . '/../lib/ExportToHtmlHelper.php';
        ExportToHtmlHelper::writeHtmlExport($filename, $headers, $lines);
    },
    'args' => array('filename' => array('type' => 'string', 'default' => '*nodefault*'),
        'additionalFields' =>
            array('type' => 'pipeSeparatedList',
                'subtype' => 'string',
                'default' => '*NONE*',
                'choices' => array('WhereUsed', 'UsedInLocation', 'TotalUse', 'BestPractice', 'Visibility', 'Adoption', 'URLmembers'),
                'help' =>
                    "pipe(|) separated list of additional fields (ie: Arg1|Arg2|Arg3...) to include in the report. The following is available:\n" .
                    "  - UsedInLocation : list locations (vsys,dg,shared) where object is used\n" .
                    "  - WhereUsed : list places where object is used (rules, groups ...)\n" .
                    "  - TotalUse : list a counter how often this object is used\n" .
                    "  - BestPractice : show if BestPractice is configured\n" .
                    "  - Visibility : show if SP log is configured\n" .
                    "  - Adoption : show if SP log is used\n" .
                    "  - URLmembers : add URL members also if bestpractice or visibility is added\n"
            )
    )

);
SecurityProfileCallContext::$supportedActions[] = array_merge(SecurityProfileCallContext::$supportedActions[array_key_last(SecurityProfileCallContext::$supportedActions)], array('name' => 'exportToHtml'));

/**
 * the locations that hold the rules of the configuration (SPR-filter, SPR-zones): Panorama itself and its device
 * groups, the vsys of a firewall, the folders / Prisma Access folders / firewalls / snippets of SCM
 */
SecurityProfileCallContext::$commonActionFunctions['SPR-locations']= array(
    'name' => 'SPR-locations',
    'MainFunction' => function (SecurityProfileCallContext $context)
    {
        $sub = $context->subSystem;
        if( $sub->isDeviceGroup() )
            $sub = $sub->owner;
        elseif( $sub->isVirtualSystem() )
            $sub = $sub->owner;
        elseif( $sub->isContainer() || $sub->isDeviceCloud() || $sub->isDeviceOnPrem() || $sub->isSnippet() )
            $sub = $sub->owner;

        if( $sub->isPanorama() )
            return array_merge( array( $sub ), $sub->getDeviceGroups() );
        if( $sub->isFirewall() )
            return $sub->getVirtualSystems();
        if( $sub->isBuckbeak() || $sub->isFawkes() )
            //Todo - snippets: only if the snippet is used - swaschkut 20260614
            return array_merge( $sub->getContainers(), $sub->getDeviceClouds(), $sub->getDeviceOnPrems(), $sub->getSnippets() );
        return array();
    }
);

/** the name of a location of SPR-locations as the rows name it: Panorama / firewall itself is 'shared' */
SecurityProfileCallContext::$commonActionFunctions['SPR-location-name']= array(
    'name' => 'SPR-location-name',
    'MainFunction' => function ( $owner )
    {
        $name = method_exists( $owner, 'isPanorama' ) && ( $owner->isPanorama() || $owner->isFirewall() ) ? '' : (string)$owner->name();
        return $name === '' ? 'shared' : $name;
    }
);

/**
 * zone protection per location: the enabled allow security rules and their from-zones. A rule is protected when every
 * from-zone on every firewall / vsys the rule goes to has a zone protection profile (as 'zone protection all-targets'
 * of the statistics: Panorama resolves the zone in the template stack of each target). Per zone: rules, targets
 * without the zone (tmp zone: not in a template / no firewall), targets without a profile, the profiles and whether
 * their reconnaissance protection is visible (ZoneProtectionProfile::is_visibility()).
 * SCM: Prisma Access ("Prisma Access", "Mobile Users Container" and the folders below them, the Prisma Access
 * folders) has no zone protection profile - 'applies' FALSE there.
 *
 * @return array location => array( applies, rules, any, protected, unprotected, tmp, zones => name => array( rules,
 *               tmp, missing, protected, profiles => profile => reconnaissance visible true|false|null ) )
 */
SecurityProfileCallContext::$commonActionFunctions['SPR-zones']= array(
    'name' => 'SPR-zones',
    'MainFunction' => function (SecurityProfileCallContext $context)
    {
        $nameOf = SecurityProfileCallContext::$commonActionFunctions['SPR-location-name']['MainFunction'];
        // the zone protection profile object of a zone: vsys (template / stack aware), SCM folder (and the folders above)
        $profileOf = function( Zone $zone ) {
            $name = $zone->zoneProtectionProfile;
            if( get_class( $zone->owner->owner ) == 'VirtualSystem' )
                return $zone->findZoneProtectionProfileObject( $name );
            for( $c = $zone->owner->owner, $i = 0; is_object( $c ) && $i < 50; $c = $c->parentContainer ?? null, $i++ )
                if( isset( $c->network ) && is_object( $c->network ) && isset( $c->network->zoneProtectionProfileStore ) )
                {
                    $zpp = $c->network->zoneProtectionProfileStore->find( $name );
                    if( $zpp !== null )
                        return $zpp;
                }
            return null;
        };

        $out = array();
        foreach( SecurityProfileCallContext::$commonActionFunctions['SPR-locations']['MainFunction']( $context ) as $owner )
        {
            if( !isset( $owner->securityRules ) || !is_object( $owner->securityRules ) )
                continue;
            $name = $nameOf( $owner );
            if( PH::scmInPrismaAccess( $owner ) )
            {
                $out[$name] = array( 'applies' => FALSE );
                continue;
            }
            $loc = array( 'applies' => TRUE, 'rules' => 0, 'any' => 0, 'protected' => 0, 'unprotected' => 0, 'tmp' => 0, 'zones' => array() );
            foreach( $owner->securityRules->rules( "(rule is.enabled) and (action is.allow)" ) as $rule )
            {
                /** @var SecurityRule $rule */
                $loc['rules']++;
                if( $rule->from->isAny() )
                {
                    $loc['any']++;
                    $loc['unprotected']++;
                    continue;
                }
                $ok = TRUE;
                $tmp = FALSE;
                foreach( $rule->from->getAll() as $zone )
                {
                    if( $zone === null )
                        continue;
                    $zname = $zone->name();
                    if( !isset( $loc['zones'][$zname] ) )
                        $loc['zones'][$zname] = array( 'rules' => 0, 'tmp' => 0, 'missing' => 0, 'protected' => 0, 'profiles' => array() );
                    $loc['zones'][$zname]['rules']++;
                    foreach( $rule->from->zonesForAllTargets( $zone ) as $target => $z )
                    {
                        if( $z === null || $z->isTmp() )
                        {
                            $loc['zones'][$zname]['tmp']++;
                            $tmp = TRUE;
                            $ok = FALSE;
                        }
                        elseif( $z->zoneProtectionProfile === null || $z->zoneProtectionProfile === '' )
                        {
                            $loc['zones'][$zname]['missing']++;
                            $ok = FALSE;
                        }
                        else
                        {
                            $loc['zones'][$zname]['protected']++;
                            $zpp = $profileOf( $z );
                            $loc['zones'][$zname]['profiles'][$z->zoneProtectionProfile] = $zpp === null ? null : $zpp->is_visibility();
                        }
                    }
                }
                if( $tmp )
                    $loc['tmp']++;
                if( $ok )
                    $loc['protected']++;
                else
                    $loc['unprotected']++;
            }
            $out[$name] = $loc;
        }
        return $out;
    }
);

/**
 * log forwarding per location and log forwarding profile: the rules of a rule store that match the filter, by the
 * profile they use. 'name' '' = rules without a profile; 'location' = where the profile is defined, '' = the profile is
 * not in the configuration (or there is none).
 *
 * @return array location => list of array( name, location, rules )
 */
SecurityProfileCallContext::$commonActionFunctions['SPR-logprofiles']= array(
    'name' => 'SPR-logprofiles',
    'MainFunction' => function (SecurityProfileCallContext $context, $ruleFilter, $ruleStore = 'securityRules')
    {
        $nameOf = SecurityProfileCallContext::$commonActionFunctions['SPR-location-name']['MainFunction'];
        $out = array();
        foreach( SecurityProfileCallContext::$commonActionFunctions['SPR-locations']['MainFunction']( $context ) as $owner )
        {
            if( !isset( $owner->$ruleStore ) || !is_object( $owner->$ruleStore ) )
                continue;
            $list = array();
            foreach( $owner->$ruleStore->rules( $ruleFilter ) as $rule )
            {
                $name = (string)$rule->logSetting();
                if( !isset( $list[$name] ) )
                {
                    $profile = $name === '' ? null : $rule->logSettingObj();
                    $list[$name] = array( 'name' => $name, 'location' => $profile === null ? '' : $nameOf( $profile->owner->owner ), 'rules' => 0 );
                }
                $list[$name]['rules']++;
            }
            if( count( $list ) > 0 )
                $out[$nameOf( $owner )] = array_values( $list );
        }
        return $out;
    }
);

SecurityProfileCallContext::$commonActionFunctions['SPR-filter']= array(
    'name' => 'SPR-filter',
    'MainFunction' => function (SecurityProfileCallContext $context, $ruleFilter, $perLocation = FALSE, $ruleStore = 'securityRules')
    {
        // $perLocation: the count per location of the rules (location name => count; Panorama / firewall itself: 'shared')
        // $ruleStore: the rules of which type - securityRules (default), decryptionRules, …
        $ruleCount = 0;
        $byLocation = array();
        $nameOf = SecurityProfileCallContext::$commonActionFunctions['SPR-location-name']['MainFunction'];
        foreach( SecurityProfileCallContext::$commonActionFunctions['SPR-locations']['MainFunction']( $context ) as $owner )
        {
            if( !isset( $owner->$ruleStore ) || !is_object( $owner->$ruleStore ) )
                continue;
            $n = count( $owner->$ruleStore->rules( $ruleFilter ) );
            $ruleCount += $n;
            $byLocation[$nameOf( $owner )] = ( $byLocation[$nameOf( $owner )] ?? 0 ) + $n;
        }

        return $perLocation ? $byLocation : $ruleCount;
    }
);

SecurityProfileCallContext::$commonActionFunctions['bp-stats']= array(
    'name' => 'bp-stats',
    'MainFunction' => function (SecurityProfileCallContext $context, $debug = true, $actions = "display")
    {
        $shadow_json_backup = PH::$shadow_json;
        PH::$shadow_json = true;
        $ruleCount = 0;
        if( $context->subSystem->isPanorama() )
        {
            $context->subSystem->display_bp_statistics( $debug, $actions );

            $context->subSystem->display_bp_shared_statistics( $debug, $actions );

            $dgs = $context->subSystem->getDeviceGroups();
            foreach($dgs as $dg)
                $dg->display_bp_statistics( $debug, $actions );
        }
        elseif( $context->subSystem->isDeviceGroup() )
        {
            $panorama = $context->subSystem->owner;
            $panorama->display_bp_statistics( $debug, $actions );

            $panorama->display_bp_shared_statistics( $debug, $actions );

            $dgs = $panorama->getDeviceGroups();
            foreach($dgs as $dg)
                $dg->display_bp_statistics( $debug, $actions );
        }
        elseif( $context->subSystem->isFirewall() )
        {
            $context->subSystem->display_bp_statistics( $debug, $actions );

            $dgs = $context->subSystem->getVirtualSystems();
            foreach($dgs as $dg)
                $dg->display_bp_statistics( $debug, $actions );
        }
        elseif( $context->subSystem->isVirtualSystem() )
        {
            $firewall = $context->subSystem->owner;

            $firewall->display_bp_statistics( $debug, $actions );
            $dgs = $firewall->getVirtualSystems();
            foreach($dgs as $dg)
                $dg->display_bp_statistics( $debug, $actions );
        }
        elseif( $context->subSystem->isBuckbeak()
            || $context->subSystem->isFawkes()
            || $context->subSystem->isContainer()
            || $context->subSystem->isDeviceCloud()
            || $context->subSystem->isDeviceOnPrem()
            || $context->subSystem->isSnippet()
        )
        {
            /** @var BuckbeakConf $panorama */
            $panorama = $context->subSystem->owner;
            $panorama->display_bp_statistics( $debug, $actions, false, true );

            $dgs = $panorama->getContainers();
            foreach($dgs as $dg)
                $dg->display_bp_statistics( $debug, $actions, false, true );


            $dgs = $panorama->getSnippets();
            foreach($dgs as $dg)
                $dg->display_bp_statistics( $debug, $actions, false, true );
        }

        PH::$shadow_json = $shadow_json_backup;

        return PH::$JSON_TMP;
    }
);

SecurityProfileCallContext::$commonActionFunctions['bp-stats_print_table']= array(
    'name' => 'bp-stats_print_table',
    'MainFunction' => function (SecurityProfileCallContext $context, $debug = true, $actions = "display")
    {
        $shadow_json_backup = PH::$shadow_json;
        PH::$shadow_json = true;
        $ruleCount = 0;


        $f = SecurityProfileCallContext::$commonActionFunctions['bp-stats']['MainFunction'];
        $bp_stats_array = $f($context, true );

        $bp_stats_array_visible = $bp_stats_array[0]['percentage']['visibility'];
        $string_check = "visibility";
        $percentageArray_visibility = $bp_stats_array_visible;

        #print_r($percentageArray_visibility);

        $device = $context->subSystem;
        if( $context->subSystem->isPanorama() )
        {
            $device = $context->subSystem;
        }
        elseif( $context->subSystem->isDeviceGroup() )
        {
            $device = $context->subSystem->owner;
        }
        elseif( $context->subSystem->isFirewall() )
        {
            $device = $context->subSystem;
        }
        elseif( $context->subSystem->isVirtualSystem() )
        {
            $device = $context->subSystem->owner;
        }
        elseif( $context->subSystem->isBuckbeak()
            || $context->subSystem->isFawkes()
            || $context->subSystem->isContainer()
            || $context->subSystem->isDeviceCloud()
            || $context->subSystem->isDeviceOnPrem()
            || $context->subSystem->isSnippet()
        )
        {
            /** @var BuckbeakConf $panorama */
            $device = $context->subSystem->owner;
        }

        $device->print_table( $string_check, $percentageArray_visibility);

        PH::$shadow_json = $shadow_json_backup;

        return PH::$JSON_TMP;
    }
);

SecurityProfileCallContext::$supportedActions[] = array(
    'name' => 'exportSPtoHTML',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;
        $context->objectList[] = $object;
    },
    'GlobalInitFunction' => function (SecurityProfileCallContext $context) {
        $context->objectList = array();
        $context->first = true;
    },
    'GlobalFinishFunction' => function (SecurityProfileCallContext $context) {
        $args = &$context->arguments;
        $filename = $args['filename'];

        $isSCM = false;
        static $bp_stats_raw = null;

        if( isset( $_SERVER['REQUEST_METHOD'] ) ) {
            $filename = "project/html/".$filename;
        }

        // 1. Report Configuration & Meta Information
        $reportTitle = "Security Profile — Visibility & Feature Coverage";
        $sourceMeta  = "configs/sp_html/reports";

        $matchedRulesCount = 0;
        // Security Rules Scope Data Configuration
        $securityRulesScope = [
            'total'          => 0,
            'allow'          => 0,
            'allow_enabled'  => 0,
            'allow_disabled' => 0,
            'enabled'        => 0,
            'disabled'        => 0,
            'deny'          => 0,
            'deny_enabled'  => 0,
            'deny_disabled' => 0
        ];

        if( $context->first )
        {
            $bp_stats_raw = array();

            $ruleFilter = "(action is.allow) and (rule is.enabled)";
            $f = SecurityProfileCallContext::$commonActionFunctions['SPR-filter']['MainFunction'];
            $matchedRulesCount = $f($context, $ruleFilter);

            $av_blank_at = $f($context, $ruleFilter." and !(secprof av-profile.is.set)", TRUE);
            $av_blank = array_sum( $av_blank_at );
            $as_blank_at = $f($context, $ruleFilter." and !(secprof as-profile.is.set)", TRUE);
            $as_blank = array_sum( $as_blank_at );
            $vp_blank_at = $f($context, $ruleFilter." and !(secprof vuln-profile.is.set)", TRUE);
            $vp_blank = array_sum( $vp_blank_at );
            $url_blank_at = $f($context, $ruleFilter." and !(secprof url-profile.is.set)", TRUE);
            $url_blank = array_sum( $url_blank_at );
            $fb_blank_at = $f($context, $ruleFilter." and !(secprof file-profile.is.set)", TRUE);
            $fb_blank = array_sum( $fb_blank_at );
            $wf_blank_at = $f($context, $ruleFilter." and !(secprof wf-profile.is.set)", TRUE);
            $wf_blank = array_sum( $wf_blank_at );

            // SCM related
            $avwf_blank_at = $f($context, $ruleFilter." and !(secprof avwf-profile.is.set)", TRUE);
            $avwf_blank = array_sum( $avwf_blank_at );
            $dnssec_blank_at = $f($context, $ruleFilter." and !(secprof dnssec-profile.is.set)", TRUE);
            $dnssec_blank = array_sum( $dnssec_blank_at );

            // the same for the disabled allow rules and for the default rules (allow, enabled), and log forwarding by
            // profile - for the pages of $exportSPPages
            $blank_filters = array( 'sec-av' => 'av', 'sec-as' => 'as', 'sec-vp' => 'vuln', 'sec-url' => 'url', 'sec-fb' => 'file', 'sec-wf' => 'wf',
                'sec-avwf' => 'avwf', 'sec-dnssec' => 'dnssec' );
            $blank_disabled_at = array();
            $blank_default_at = array();
            foreach( $blank_filters as $sectionId => $type )
            {
                $blank_disabled_at[$sectionId] = $f($context, "(action is.allow) and (rule is.disabled) and !(secprof ".$type."-profile.is.set)", TRUE);
                $blank_default_at[$sectionId] = $f($context, $ruleFilter." and !(secprof ".$type."-profile.is.set)", TRUE, 'defaultSecurityRules');
            }
            $l = SecurityProfileCallContext::$commonActionFunctions['SPR-logprofiles']['MainFunction'];
            $logprofiles_at = array(
                'enabled' => $l($context, "(rule is.enabled)"),
                'disabled' => $l($context, "(rule is.disabled)"),
                'default' => $l($context, $ruleFilter, 'defaultSecurityRules'),
            );

            // decryption rules (enabled) and those with a log forwarding profile, per location - for the pages of
            // $exportSPPages (log forwarding of decryption rules)
            $decryption_at = $f($context, "(rule is.enabled)", TRUE, 'decryptionRules');
            $decryption_lfp_at = $f($context, "(rule is.enabled) and (logprof is.set)", TRUE, 'decryptionRules');
            // zone protection per location and zone - for the pages of $exportSPPages
            $zones_at = SecurityProfileCallContext::$commonActionFunctions['SPR-zones']['MainFunction']( $context );

            $f = SecurityProfileCallContext::$commonActionFunctions['bp-stats']['MainFunction'];
            $bp_stats_array = $f($context, true );


            foreach( $bp_stats_array as $key => $array )
                $bp_stats_raw[] = $array;

            #print_r( $bp_stats_raw );
            #exit();

            $firstKey = array_key_first($bp_stats_raw);

            $securityRulesScope['total'] = $bp_stats_raw[$firstKey]['security rules'];
            $securityRulesScope['allow'] = $bp_stats_raw[$firstKey]['security rules allow'];
            $securityRulesScope['allow_enabled'] = $bp_stats_raw[$firstKey]['security rules allow enabled'];
            $securityRulesScope['allow_disabled'] = $bp_stats_raw[$firstKey]['security rules allow disabled'];
            $securityRulesScope['enabled'] = $bp_stats_raw[$firstKey]['security rules enabled'];
            $securityRulesScope['disabled'] = $bp_stats_raw[$firstKey]['security rules disabled'];
            $securityRulesScope['deny'] = $bp_stats_raw[$firstKey]['security rules deny'];
            $securityRulesScope['deny_enabled'] = $bp_stats_raw[$firstKey]['security rules deny enabled'];
            $securityRulesScope['deny_disabled'] = $bp_stats_raw[$firstKey]['security rules deny disabled'];

            $context->first = false;
        }

        // 2. Section Map Definitions matching custom requested column fields
        $sections = [
            'sec-av' => [
                'title'    => 'AV — Antivirus Profiles',
                'headers'  => ['Location', 'Antivirus Profile Name', '# of Rules', 'Visible', 'Actions', 'Inline ML', 'Actions Check Info', 'Inline ML Check Info'],
                'keys'     => ['location', 'profile', 'count', 'visible', 'actions', 'av_inline_ml', 'actions_detail', 'av_inline_ml_detail'],
                'numeric'  => ['count', 'visible', 'actions', 'av_inline_ml'],
                'rows'     => []
            ],
            'sec-as' => [
                'title'    => 'AS — Anti-Spyware Profiles',
                'headers'  => ['Location', 'Anti-Spyware Profile Name', '# of Rules', 'Visible', 'Rules', 'DNS Lists', 'DNS Security', 'Inline ML', 'Rules Check Info', 'DNS Lists Check Info', 'DNS Security Check Info', 'Inline ML Check Info'],
                'keys'     => ['location', 'profile', 'count', 'visible', 'rules', 'dns_lists', 'dns_security', 'inline_ml', 'rules_detail', 'dns_lists_detail', 'dns_security_detail', 'inline_ml_detail'],
                'numeric'  => ['count', 'visible', 'rules', 'dns_lists', 'dns_security', 'adns_security', 'inline_ml'],
                'rows'     => []
            ],
            'sec-vp' => [
                'title'    => 'VP — Vulnerability Profiles',
                'headers'  => ['Location', 'Vulnerability Profile Name', '# of Rules', 'Visible', 'Rules', 'Inline ML', 'Rules Check Info', 'Inline ML Check Info'],
                'keys'     => ['location', 'profile', 'count', 'visible', 'rules', 'inline_ml', 'rules_detail', 'inline_ml_detail'],
                'numeric'  => ['count', 'visible', 'rules', 'inline_ml'],
                'rows'     => []
            ],
            'sec-url' => [
                'title'    => 'URL — URL Filtering Profiles',
                'headers'  => ['Location', 'URL Filtering Profile Name', '# of Rules', 'Visible', 'Site Access', 'User Credential Submission', 'InlineML', 'Site Access Check Info', 'User Credential Check Info', 'Inline ML Check Info'],
                'keys'     => ['location', 'profile', 'count', 'visible', 'site_access', 'user_credential', 'inline_ml', 'site_access_detail', 'user_credential_detail', 'inline_ml_detail'],
                'numeric'  => ['count', 'visible', 'site_access', 'user_credential', 'inline_ml'],
                'rows'     => []
            ],
            'sec-fb' => [
                'title'    => 'FB — File Blocking Profiles',
                'headers'  => ['Location', 'File Blocking Profile Name', '# of Rules', 'Visible', 'Rules', 'Rules Check Info'],
                'keys'     => ['location', 'profile', 'count', 'visible', 'rules', 'rules_detail'],
                'numeric'  => ['count', 'visible', 'rules'],
                'rows'     => []
            ],
            'sec-wf' => [
                'title'    => 'WF — WildFire Analysis Profiles',
                'headers'  => ['Location', 'WildFire Analysis Profile Name', '# of Rules', 'Visible', 'Rules', 'Inline ML', 'Rules Check Info', 'Inline ML Check Info'],
                'keys'     => ['location', 'profile', 'count', 'visible', 'rules', 'inline_ml', 'rules_detail', 'inline_ml_detail'],
                'numeric'  => ['count', 'visible', 'rules', 'inline_ml'],
                'rows'     => []
            ],
        ];

        if( $context->subSystem->isBuckbeak()
            || $context->subSystem->isFawkes()
            || $context->subSystem->isContainer()
            || $context->subSystem->isDeviceCloud()
            || $context->subSystem->isDeviceOnPrem()
            || $context->subSystem->isSnippet()
        )
        {
            $isSCM = true;
            //Todo: changes for $sections['as'] needed, without DNS part

            $sections['sec-as'] = array(
                'title'    => 'AS — Anti-Spyware Profiles',
                'headers'  => ['Location', 'Anti-Spyware Profile Name', '# of Rules', 'Visible', 'Rules', 'Inline ML', 'Rules Check Info', 'Inline ML Check Info'],
                'keys'     => ['location', 'profile', 'count', 'visible', 'rules',  'inline_ml', 'rules_detail', 'inline_ml_detail'],
                'numeric'  => ['count', 'visible', 'rules',  'inline_ml'],
                'rows'     => array()
            );

            //Todo: AV wf think about settings; both av and wf have rules settings
            $sections['sec-avwf'] = array(
                'title'    => 'AVWF — VirusAndWildFire Profiles',
                'headers'  => ['Location', 'VirusAndWildFire Profile Name', '# of Rules', 'Visible', 'AV Actions', 'AV Inline ML', 'WF Rules', 'WF Inline ML', 'AV Actions Check Info', 'AV Inline ML Check Info', 'WF Rules Check Info', 'WF Inline ML Check Info'],
                'keys'     => ['location', 'profile', 'count', 'visible', 'actions', 'av_inline_ml', 'rules', 'inline_ml', 'actions_detail', 'av_inline_ml_detail', 'rules_detail', 'inline_ml_detail'],
                'numeric'  => ['count', 'visible', 'actions', 'av_inline_ml', 'rules', 'inline_ml'],
                'rows'     => array()
            );
            $sections['sec-dnssec'] = array(
                'title'    => 'DNSSec — DNSSecurity Profiles',
                'headers'  => ['Location', 'DNSSecurity Profile Name', '# of Rules', 'Visible', 'DNS Lists', 'DNS Security', 'DNS Lists Check Info', 'DNS Security Check Info'],
                'keys'     => ['location', 'profile', 'count', 'visible', 'dns_lists', 'dns_security', 'dns_lists_detail', 'dns_security_detail'],
                'numeric'  => ['count', 'visible', 'dns_lists', 'dns_security', 'adns_security'],
                'rows'     => array()
            );
            unset( $sections['sec-av'] );
            unset( $sections['sec-wf'] );
        }

        // --- MAP PILL LABELS TO FLAT ARRAY SUB-STRINGS ---
        $pillMetaMapping = [
            'sec-av' => [
                'visibility'             => 'av visibility',
                'visibility actions'     => 'av visibility actions',
                'visibility mica-engine' => 'av visibility mica-engine'
            ],
            'sec-as' => [
                'visibility'              => 'as visibility',
                'visibility rules'        => 'as visibility rules',
                'dns-list visibility'     => 'dns-list visibility',
                'dns-security visibility' => 'dns-security visibility',
                'adns-security visibility'=> 'adns-security visibility',
                'visibility mica-engine'  => 'as visibility mica-engine'
            ],
            'sec-vp' => [
                'visibility'             => 'vp visibility',
                'visibility rules'       => 'vp visibility rules',
                'visibility mica-engine' => 'vp visibility mica-engine'
            ],
            'sec-url' => [
                'site access visibility' => 'url-site-access visibility',
                'credential visibility'  => 'url-credential visibility',
                'visibility mica-engine' => 'url-mica-engine visibility'
            ],
            'sec-fb' => [
                'visibility'       => 'fb visibility'
            ],
            'sec-wf' => [
                'visibility'             => 'wf visibility',
                'visibility rules'       => 'wf visibility rules',
                'visibility mica-engine' => 'wf visibility mica-engine'
            ],
            'sec-avwf' => [
                'visibility'             => 'avwf visibility',
                'visibility av actions'     => 'av visibility actions',
                'visibility av mica-engine' => 'av visibility mica-engine',
                'visibility wf rules'       => 'wf visibility rules',
                'visibility wf mica-engine' => 'wf visibility mica-engine'
            ],
            'sec-dnssec' => [
                'visibility'       => 'dnssec visibility',
                'dns-list visibility'     => 'dns-list visibility',
                'dns-security visibility' => 'dns-security visibility',
                'adns-security visibility'=> 'adns-security visibility',
            ]
        ];

        if( $context->subSystem->isBuckbeak()
            || $context->subSystem->isFawkes()
            || $context->subSystem->isContainer()
            || $context->subSystem->isDeviceCloud()
            || $context->subSystem->isDeviceOnPrem()
            || $context->subSystem->isSnippet()
        )
        {
            $pillMetaMapping['sec-as'] = array(
                    'visibility'              => 'as visibility',
                    'visibility rules'        => 'as visibility rules',
                    'visibility mica-engine'  => 'as visibility mica-engine'
            );
            //4pillMetaMapping change for sec-as
            unset( $pillMetaMapping['sec-av'] );
            unset( $pillMetaMapping['sec-wf'] );
        }


        // 3. Populate Data & Placeholders
        foreach( $context->objectList as $object )
        {
            /** @var AntiVirusProfile|AntiSpywareProfile|VulnerabilityProfile|WildfireProfile|VirusAndWildfireProfile|DNSSecurityProfile|DataFilteringProfile|URLProfile $object */

            if( get_class($object) == "customURLProfile"
                || get_class( $object ) == "PredefinedSecurityProfileURL"
                #|| get_class( $object ) == "predefined-url"
                #|| get_class( $object ) == "predefined-url-filtering"
                #|| get_class( $object ) == "predefined-virus"
                #|| get_class( $object ) == "predefined-spyware"
                #|| get_class( $object ) == "predefined-file-blocking"
                #|| get_class( $object ) == "predefined-vulnerability"
                #|| get_class( $object ) == "predefined-wildfire-analysis"
            )
                continue;

            $info = array();
            if($object->owner->owner->name() == "")
                $info['location'] = "shared";
            else
                $info['location'] = $object->owner->owner->name();

            if( str_contains($object->owner->name(), "predefined") )
                $info['profile'] = $object->name()." [predefined]";
            else
                $info['profile'] = $object->name();

            $info['count'] = 0;
            // for the pages of $exportSPPages, not part of the page of exportSPtoHTML - rules per location of the rules:
            // count_at (the rules of 'count'), count_disabled_at (disabled allow rules), count_default_at (default rules:
            // allow, enabled)
            $info['count_at'] = array();
            $info['count_disabled_at'] = array();
            $info['count_default_at'] = array();
            $countRule = function( $rule ) use ( &$info ) {
                $class = get_class( $rule );
                if( ( $class !== "SecurityRule" && $class !== "DefaultSecurityRule" ) || !$rule->actionIsAllow() )
                    return;
                if( $class === "DefaultSecurityRule" )
                {
                    if( !$rule->isEnabled() )
                        return;
                    $at = 'count_default_at';
                }
                elseif( $rule->isEnabled() )
                {
                    $info['count']++;
                    $at = 'count_at';
                }
                else
                    $at = 'count_disabled_at';
                $owner = $rule->owner->owner;
                $name = method_exists( $owner, 'isPanorama' ) && ( $owner->isPanorama() || $owner->isFirewall() ) ? '' : (string)$owner->name();
                $name = $name === '' ? 'shared' : $name;
                $info[$at][$name] = ( $info[$at][$name] ?? 0 ) + 1;
            };
            foreach( $object->refrules as $rule )
            {
                /** @var SecurityRule|SecurityProfileGroup $rule */
                if( get_class($rule) == "SecurityProfileGroup" )
                    foreach( $rule->refrules as $rule2 )
                        $countRule( $rule2 );
                else
                    $countRule( $rule );
            }

            // the checks below write 'count' (passed), 0 (not passed) or 'N/A' into the numbers: they run with the count 1,
            // so that 'passed' is known for a profile without rules as well - the numbers are set after the checks
            $ruleCount = $info['count'];
            $info['count'] = 1;

            $tmp_check = $object->is_visibility();
            if( $tmp_check === null )     // not listed in the BP JSON: not checked
            {
                $info['visible'] = 'N/A';
            }
            elseif( $tmp_check )
                $info['visible'] = $info['count'];
            else
                $info['visible'] = 0;

            $tmp_check = $object->is_best_practice();
            if( $tmp_check === null )     // not listed in the BP JSON: not checked
            {
                $info['bp_pass'] = 'N/A';
            }
            elseif( $tmp_check )
                $info['bp_pass'] = $info['count'];
            else
                $info['bp_pass'] = 0;

            $tmp_check = $object->is_adoption();
            if( $tmp_check === null )     // not listed in the BP JSON: not checked
            {
                $info['adopted'] = 'N/A';
            }
            elseif( $tmp_check )
                $info['adopted'] = $info['count'];
            else
                $info['adopted'] = 0;

            // --- EXTENDED PARAMETERS ---
            $info['actions']                  = 0;
            $info['inline_ml']                = 0;
            $info['av_inline_ml']                = 0;
            $info['actions_detail']             = 'Compliant';
            $info['inline_ml_detail']             = 'Compliant';
            $info['av_inline_ml_detail']             = 'Compliant';
            $info['bp_actions']                  = 0;
            $info['bp_inline_ml']                = 0;
            $info['bp_av_inline_ml']                = 0;
            $info['bp_actions_detail']             = 'BP Compliant';
            $info['bp_inline_ml_detail']             = 'BP Compliant';
            $info['bp_av_inline_ml_detail']             = 'BP Compliant';
            if( get_class($object) == "AntiVirusProfile" || get_class($object) == "VirusAndWildfireProfile")
            {
                $tmp_check = $object->av_actions_visibility();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['actions'] = 'N/A';
                    $info['actions_detail'] = $object->isScmNotRead( 'decoder' ) ? SecurityProfile2::SCM_NOT_READ_TEXT : 'N/A';
                }
                elseif( $tmp_check )
                    $info['actions'] = $info['count'];
                else
                {
                    $array = array();
                    $object->getFullActionTextSPhtml( $array, false, true );
                    $info['actions_detail'] = implode("\n", $array);

                    if( empty( $info['actions_detail'] ) )
                    {
                        if( $isSCM )
                            $info['actions_detail'] = "[SCM: decoder actions not in the export - internal UI API not read or refused (UI API host of the tenant region: SCM key of the config viewer / ui-api-host=)]";
                        else
                            $info['actions_detail'] = "[missing settings]";
                    }

                }


                $tmp_check = $object->av_actions_best_practice();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['bp_actions'] = 'N/A';
                    $info['bp_actions_detail'] = $object->isScmNotRead( 'decoder' ) ? SecurityProfile2::SCM_NOT_READ_TEXT : 'N/A';
                }
                elseif( $tmp_check )
                    $info['bp_actions'] = $info['count'];
                else
                {
                    $array = array();
                    $object->getFullActionTextSPhtml( $array, true, false );
                    $info['bp_actions_detail'] = implode("\n", $array);

                    if( empty( $info['bp_actions_detail'] ) )
                    {
                        if( $isSCM )
                            $info['bp_actions_detail'] = "[SCM: decoder actions not in the export - internal UI API not read or refused (UI API host of the tenant region: SCM key of the config viewer / ui-api-host=)]";
                        else
                            $info['bp_actions_detail'] = "[missing settings]";
                    }
                }
            }
            if( get_class($object) == "AntiVirusProfile"
                || get_class($object) == "AntiSpywareProfile"
                || get_class($object) == "VulnerabilityProfile"
                || get_class($object) == "WildfireProfile"
                || get_class($object) == "VirusAndWildfireProfile"
            )
            {
                $tmp_check = $object->cloud_inline_analysis_visibility($object->owner->bp_json_file);
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    if (get_class($object) == "AntiVirusProfile")
                    {
                        $info['av_inline_ml'] = 'N/A';
                        $info['av_inline_ml_detail'] = 'N/A';
                    }
                    else
                    {
                        $info['inline_ml'] = 'N/A';
                        $info['inline_ml_detail'] = $object->isScmNotRead( 'mica-engine-vulnerability-enabled' ) || $object->isScmNotRead( 'local-deep-learning' ) ? SecurityProfile2::SCM_NOT_READ_TEXT : 'N/A';
                        if (get_class($object) == "VirusAndWildfireProfile")
                        {
                            $info['av_inline_ml'] = 'N/A';
                            $info['av_inline_ml_detail'] = 'N/A';
                        }
                    }
                }
                elseif( $tmp_check )
                {
                    if (get_class($object) == "AntiVirusProfile")
                        $info['av_inline_ml'] = $info['count'];
                    else
                    {
                        $info['inline_ml'] = $info['count'];
                        if (get_class($object) == "VirusAndWildfireProfile")
                            $info['av_inline_ml'] = $info['count'];
                    }
                }
                else
                {
                    $string_mica_engine = array();
                    $object->mica_getFullTextHTML( $string_mica_engine, false, true);
                    //$info['inline_ml_detail'] = implode("\n", $string_mica_engine);

                    if (get_class($object) == "AntiVirusProfile") {
                        $info['av_inline_ml_detail'] = implode("\n", $string_mica_engine);
                    }
                    else
                    {
                        $info['inline_ml_detail'] = implode("\n", $string_mica_engine);
                        if (get_class($object) == "VirusAndWildfireProfile")
                            $info['av_inline_ml_detail'] = implode("\n", $string_mica_engine);
                    }

                    if( empty( $info['inline_ml_detail'] ) || empty( $info['av_inline_ml_detail'] ) )
                    {
                        if( get_class($object) == "VulnerabilityProfile"
                            && !$object->bpFeatureSupported( 'vulnerability-mica' )
                        )
                        {
                            $info['inline_ml_detail']             = '[Feature not available]';
                        }
                        elseif( (get_class($object) == "WildfireProfile"
                            || get_class($object) == "VirusAndWildfireProfile" )
                            && !$object->bpFeatureSupported( 'wildfire-mica' )
                        )
                        {
                            $info['inline_ml_detail']             = '[Feature not available]';
                        }
                        elseif( (get_class($object) == "AntiVirusProfile"
                            || get_class($object) == "VirusAndWildfireProfile" )
                            && !$object->bpFeatureSupported( 'virus-mica' )
                        )
                        {
                            $info['av_inline_ml_detail']             = '[Feature not available]';
                        }
                        elseif( get_class($object) == "AntiSpywareProfile"
                            && !$object->bpFeatureSupported( 'spyware-mica' )
                        )
                        {
                            $info['inline_ml_detail']             = '[Feature not available]';
                        }
                        else
                            $info['inline_ml_detail'] = "[missing settings]";
                    }

                }

                $tmp_check = $object->cloud_inline_analysis_best_practice($object->owner->bp_json_file);
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    if (get_class($object) == "AntiVirusProfile")
                    {
                        $info['bp_av_inline_ml'] = 'N/A';
                        $info['bp_av_inline_ml_detail'] = 'N/A';
                    }
                    else
                    {
                        $info['bp_inline_ml'] = 'N/A';
                        $info['bp_inline_ml_detail'] = $object->isScmNotRead( 'mica-engine-vulnerability-enabled' ) || $object->isScmNotRead( 'local-deep-learning' ) ? SecurityProfile2::SCM_NOT_READ_TEXT : 'N/A';
                        if (get_class($object) == "VirusAndWildfireProfile")
                        {
                            $info['bp_av_inline_ml'] = 'N/A';
                            $info['bp_av_inline_ml_detail'] = 'N/A';
                        }
                    }
                }
                elseif( $tmp_check )
                {
                    if (get_class($object) == "AntiVirusProfile")
                        $info['bp_av_inline_ml'] = $info['count'];
                    else
                    {
                        $info['bp_inline_ml'] = $info['count'];
                        if (get_class($object) == "VirusAndWildfireProfile")
                            $info['bp_av_inline_ml'] = $info['count'];
                    }
                }
                else
                {
                    $string_mica_engine = array();
                    $object->mica_getFullTextHTML( $string_mica_engine, true, false);
                    $info['bp_inline_ml_detail'] = implode("\n", $string_mica_engine);

                    if (get_class($object) == "AntiVirusProfile")
                        $info['bp_av_inline_ml_detail'] = implode("\n", $string_mica_engine);
                    else
                    {
                        $info['bp_inline_ml_detail'] = implode("\n", $string_mica_engine);
                        if (get_class($object) == "VirusAndWildfireProfile")
                            $info['bp_av_inline_ml_detail'] = implode("\n", $string_mica_engine);
                    }

                    if( empty( $info['bp_inline_ml_detail'] ) || empty( $info['bp_av_inline_ml_detail'] ) )
                    {
                        if( get_class($object) == "VulnerabilityProfile"
                            && !$object->bpFeatureSupported( 'vulnerability-mica' )
                        )
                        {
                            $info['bp_inline_ml_detail']             = '[Feature not available]';
                        }
                        elseif( (get_class($object) == "WildfireProfile"
                            || get_class($object) == "VirusAndWildfireProfile" )
                            && !$object->bpFeatureSupported( 'wildfire-mica' )
                        )
                        {
                            $info['bp_inline_ml_detail']             = '[Feature not available]';
                        }
                        elseif( (get_class($object) == "AntiVirusProfile"
                            || get_class($object) == "VirusAndWildfireProfile" )
                            && !$object->bpFeatureSupported( 'virus-mica' )
                        )
                        {
                            $info['bp_av_inline_ml_detail']             = '[Feature not available]';
                        }
                        elseif( get_class($object) == "AntiSpywareProfile"
                            && !$object->bpFeatureSupported( 'spyware-mica' )
                        )
                        {
                            $info['bp_inline_ml_detail']             = '[Feature not available]';
                        }
                        else
                            $info['bp_inline_ml_detail'] = "[missing settings]";
                    }
                }
            }


            // virus-and-wildfire-analysis: AV inline ML (models) and WF inline ML (inline cloud analysis) checked
            // separately against the BP JSON sections 'virus' / 'wildfire' (the generic check above has no section)
            if( get_class($object) == "VirusAndWildfireProfile" )
            {
                foreach( array( 'av_inline_ml' => 'av', 'inline_ml' => 'wf' ) as $col => $part )
                    foreach( array( '' => 'visibility', 'bp_' => 'best_practice' ) as $pre => $kind )
                    {
                        $check = $object->{$part . "_inline_ml_" . $kind}();
                        if( $check === null )
                        {
                            $info[$pre . $col] = 'N/A';
                            $info[$pre . $col . '_detail'] = $object->isScmNotRead( $part == 'av' ? 'mlav-engine-filebased-enabled' : 'mica-engine-wildfire-rules' ) ? SecurityProfile2::SCM_NOT_READ_TEXT : 'N/A';
                        }
                        elseif( $check )
                        {
                            $info[$pre . $col] = $info['count'];
                            $info[$pre . $col . '_detail'] = $pre == '' ? 'Compliant' : 'BP Compliant';
                        }
                        else
                        {
                            $info[$pre . $col] = 0;
                            $lines = array();
                            if( $part == 'av' )
                            {
                                foreach( isset($object->additional['mlav-engine-filebased-enabled']) ? $object->additional['mlav-engine-filebased-enabled'] : array() as $model => $m )
                                    $lines[] = $model . " - mlav-policy-action: '" . ( is_array($m) && isset($m['mlav-policy-action']) ? $m['mlav-policy-action'] : ( is_string($m) ? $m : '' ) ) . "'";
                                if( count($lines) == 0 )
                                    $lines[] = "[no WildFire inline ML models]";
                            }
                            else
                            {
                                $lines[] = "cloud-inline-analysis: " . ( $object->cloud_inline_analysis_enabled ? "[yes]" : "[no]" );
                                foreach( isset($object->additional['mica-engine-wildfire-rules']) ? $object->additional['mica-engine-wildfire-rules'] : array() as $rname => $r )
                                    $lines[] = $rname . ( is_array($r) && isset($r['action']) ? " - action: '" . $r['action'] . "'" : "" ) . ( is_array($r) && isset($r['direction']) ? " - direction: '" . $r['direction'] . "'" : "" );
                            }
                            $info[$pre . $col . '_detail'] = implode("\n", $lines);
                        }
                    }
            }

            $info['rules']                    = 0;
            $info['rules_detail']             = 'Compliant';
            $info['bp_rules']                    = 0;
            $info['bp_rules_detail']             = 'BP Compliant';
            if( get_class($object) == "AntiSpywareProfile" )
            {
                $tmp_check = $object->spyware_rules_visibility();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['rules'] = 'N/A';
                    $info['rules_detail'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['rules'] = $info['count'];
                else
                {
                    $info['rules_detail'] = "";
                    if( !empty( $object->rules_obj ) )
                    {
                        foreach ($object->rules_obj as $rulename => $rule)
                        {
                            /* @var ThreatPolicySpyware $rule */
                            if( $rule->spyware_rule_visibility() === FALSE )
                            {
                                //Todo: how to bring in newline??
                                $info['rules_detail'] .= $rule->getFullThreatPolicyText()."\n";
                            }
                        }
                    }
                    if( empty( $info['rules_detail'] ) )
                        $info['rules_detail'] = "[missing rules]";
                }

                $tmp_check = $object->spyware_rules_best_practice();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['bp_rules'] = 'N/A';
                    $info['bp_rules_detail'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['bp_rules'] = $info['count'];
                else
                {
                    $info['bp_rules_detail'] = "";
                    if( !empty( $object->rules_obj ) )
                    {
                        foreach ($object->rules_obj as $rulename => $rule)
                        {
                            /* @var ThreatPolicySpyware $rule */
                            if( $rule->spyware_rule_best_practice() === FALSE )     // null: N/A, not NOT BP
                            {
                                //Todo: how to bring in newline??
                                $info['bp_rules_detail'] .= $rule->getFullThreatPolicyText()."\n";
                            }
                        }
                    }
                    if( empty( $info['bp_rules_detail'] ) )
                        $info['bp_rules_detail'] = "[missing rules]";
                }
            }

            if( get_class($object) == "VulnerabilityProfile" )
            {
                $tmp_check = $object->vulnerability_rules_visibility();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['rules'] = 'N/A';
                    $info['rules_detail'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['rules'] = $info['count'];
                else
                {
                    $info['rules_detail'] = "";
                    if( !empty( $object->rules_obj ) )
                    {
                        foreach ($object->rules_obj as $rulename => $rule)
                        {
                            /* @var ThreatPolicyVulnerability $rule */
                            if( $rule->vulnerability_rule_visibility() === FALSE )
                            {
                                //Todo: how to bring in newline??
                                $info['rules_detail'] .= $rule->getFullThreatPolicyText()."\n";
                            }
                        }
                    }
                    if( empty( $info['rules_detail'] ) )
                        $info['rules_detail'] = "[missing rules]";
                }

                $tmp_check = $object->vulnerability_rules_best_practice();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['bp_rules'] = 'N/A';
                    $info['bp_rules_detail'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['bp_rules'] = $info['count'];
                else
                {
                    $info['bp_rules_detail'] = "";
                    if( !empty( $object->rules_obj ) )
                    {
                        foreach ($object->rules_obj as $rulename => $rule)
                        {
                            /* @var ThreatPolicyVulnerability $rule */
                            if( $rule->vulnerability_rule_best_practice() === FALSE )     // null: N/A, not NOT BP
                            {
                                //Todo: how to bring in newline??
                                $info['bp_rules_detail'] .= $rule->getFullThreatPolicyText()."\n";
                            }
                        }
                    }
                    if( empty( $info['bp_rules_detail'] ) )
                        $info['bp_rules_detail'] = "[missing rules]";
                }
            }

            if( get_class($object) == "FileBlockingProfile" )
            {
                $tmp_check = $object->fileblocking_rules_visibility();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['rules'] = 'N/A';
                    $info['rules_detail'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['rules'] = $info['count'];
                else
                {
                    $info['rules_detail'] = "";
                    if( !empty( $object->rules_obj ) )
                    {
                        foreach ($object->rules_obj as $rulename => $rule)
                        {
                            /* @var ThreatPolicyFileBlocking $rule */
                            if( $rule->fileblocking_rule_visibility() === FALSE )
                            {
                                //Todo: how to bring in newline??
                                $info['rules_detail'] .= $rule->getFullThreatPolicyText()."\n";
                            }
                        }
                    }
                    if( empty( $info['rules_detail'] ) )
                        $info['rules_detail'] = "[missing rules]";
                }

                $tmp_check = $object->fileblocking_rules_best_practice();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['bp_rules'] = 'N/A';
                    $info['bp_rules_detail'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['bp_rules'] = $info['count'];
                else
                {
                    $info['bp_rules_detail'] = "";
                    if( !empty( $object->rules_obj ) )
                    {
                        foreach ($object->rules_obj as $rulename => $rule)
                        {
                            /* @var ThreatPolicyFileBlocking $rule */
                            if( $rule->fileblocking_rule_best_practice() === FALSE )
                            {
                                //Todo: how to bring in newline??
                                $info['bp_rules_detail'] .= $rule->getFullThreatPolicyText()."\n";
                            }
                        }
                    }
                    if( empty( $info['bp_rules_detail'] ) )
                        $info['bp_rules_detail'] = "[missing rules]";
                }
            }

            if( get_class($object) == "WildfireProfile" || get_class($object) == "VirusAndWildfireProfile")
            {
                $tmp_check = $object->wildfire_rules_visibility();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['rules'] = 'N/A';
                    $info['rules_detail'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['rules'] = $info['count'];
                else
                {
                    $info['rules_detail'] = "";
                    if( !empty( $object->rules_obj ) )
                    {
                        foreach ($object->rules_obj as $rulename => $rule)
                        {
                            /* @var ThreatPolicyWildfire $rule */
                            if( $rule->wildfire_rule_visibility() === FALSE )
                            {
                                //Todo: how to bring in newline??
                                $info['rules_detail'] .= $rule->getFullThreatPolicyText()."\n";
                            }
                        }
                    }
                    if( empty( $info['rules_detail'] ) )
                        $info['rules_detail'] = "[missing rules]";
                }

                $tmp_check = $object->wildfire_rules_best_practice();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['bp_rules'] = 'N/A';
                    $info['bp_rules_detail'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['bp_rules'] = $info['count'];
                else
                {
                    $info['bp_rules_detail'] = "";
                    if( !empty( $object->rules_obj ) )
                    {
                        foreach ($object->rules_obj as $rulename => $rule)
                        {
                            /* @var ThreatPolicyWildfire $rule */
                            if( $rule->wildfire_rule_best_practice() === FALSE )
                            {
                                //Todo: how to bring in newline??
                                $info['rules_detail'] .= $rule->getFullThreatPolicyText()."\n";
                            }
                        }
                    }
                    if( empty( $info['bp_rules_detail'] ) )
                        $info['bp_rules_detail'] = "[missing rules]";
                }
            }

            $info['dns_lists']                = 0;
            $info['dns_security']             = 0;
            $info['dns_lists_detail']             = 'Compliant';
            $info['dns_security_detail']             = 'Compliant';
            $info['bp_dns_lists']                = 0;
            $info['bp_dns_security']             = 0;
            $info['bp_dns_lists_detail']             = 'BP Compliant';
            $info['bp_dns_security_detail']             = 'BP Compliant';
            $info['adns_security']             = 0;
            $info['adns_security_detail']             = 'Compliant';
            $info['bp_adns_security']             = 0;
            $info['bp_adns_security_detail']             = 'BP Compliant';
            if( get_class($object) == "AntiSpywareProfile" || get_class($object) == "DNSSecurityProfile" )
            {
                $tmp_check = $object->spyware_dnslist_visibility();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['dns_lists'] = 'N/A';
                    $info['dns_lists_detail'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['dns_lists'] = $info['count'];
                else
                {
                    $tmp_string_dns_list = array();
                    $tmp_string_dns_sinkhole = null;
                    $tmp_string_dns_security = null;
                    $tmp_string_adns_security = null;
                    $tmp_string_dns_whitelist = null;
                    $object->botnet_getFullTextHTML($tmp_string_dns_list, $tmp_string_dns_sinkhole, $tmp_string_dns_security, $tmp_string_adns_security, $tmp_string_dns_whitelist, false, true);
                    $info['dns_lists_detail']         = implode("\n", $tmp_string_dns_list);
                }


                $tmp_check = $object->spyware_dnslist_best_practice();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['bp_dns_lists'] = 'N/A';
                    $info['bp_dns_lists_detail'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['bp_dns_lists'] = $info['count'];
                else
                {
                    $tmp_string_dns_list = array();
                    $tmp_string_dns_sinkhole = null;
                    $tmp_string_dns_security = null;
                    $tmp_string_adns_security = null;
                    $tmp_string_dns_whitelist = null;
                    $object->botnet_getFullTextHTML($tmp_string_dns_list, $tmp_string_dns_sinkhole, $tmp_string_dns_security, $tmp_string_adns_security,$tmp_string_dns_whitelist, true, false);
                    $info['bp_dns_lists_detail']         = implode("\n", $tmp_string_dns_list);
                }
            }

            if( get_class($object) == "AntiSpywareProfile" || get_class($object) == "DNSSecurityProfile" )
            {
                $tmp_check = $object->spyware_dns_security_visibility();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['dns_security'] = 'N/A';
                    $info['dns_security_detail'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['dns_security'] = $info['count'];
                else
                {
                    $tmp_string_dns_list = null;
                    $tmp_string_dns_sinkhole = null;
                    $tmp_string_dns_security = array();
                    $tmp_string_adns_security = null;
                    $tmp_string_dns_whitelist = null;
                    $object->botnet_getFullTextHTML($tmp_string_dns_list, $tmp_string_dns_sinkhole, $tmp_string_dns_security, $tmp_string_adns_security,$tmp_string_dns_whitelist, false, true);
                    $info['dns_security_detail']         = implode("\n", $tmp_string_dns_security);
                }


                $tmp_check = $object->spyware_dns_security_best_practice();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['bp_dns_security'] = 'N/A';
                    $info['bp_dns_security_detail'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['bp_dns_security'] = $info['count'];
                else
                {
                    $tmp_string_dns_list = null;
                    $tmp_string_dns_sinkhole = null;
                    $tmp_string_dns_security = array();
                    $tmp_string_adns_security = null;
                    $tmp_string_dns_whitelist = null;
                    $object->botnet_getFullTextHTML($tmp_string_dns_list, $tmp_string_dns_sinkhole, $tmp_string_dns_security, $tmp_string_adns_security,$tmp_string_dns_whitelist, true, false);
                    $info['bp_dns_security_detail']         = implode("\n", $tmp_string_dns_security);
                }


                $tmp_check = $object->spyware_advanced_dns_security_visibility();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['adns_security'] = 'N/A';
                    $info['adns_security_detail'] = $object->isScmNotRead( 'advanced-dns-security-categories' ) ? SecurityProfile2::SCM_NOT_READ_TEXT : 'N/A';
                }
                elseif( $tmp_check )
                    $info['adns_security'] = $info['count'];
                else
                {
                    $tmp_string_dns_list = null;
                    $tmp_string_dns_sinkhole = null;
                    $tmp_string_dns_security = null;
                    $tmp_string_adns_security = array();
                    $tmp_string_dns_whitelist = null;
                    $object->botnet_getFullTextHTML($tmp_string_dns_list, $tmp_string_dns_sinkhole, $tmp_string_dns_security, $tmp_string_adns_security,$tmp_string_dns_whitelist, false, true);
                    $info['adns_security_detail']         = implode("\n", $tmp_string_adns_security);
                }


                $tmp_check = $object->spyware_advanced_dns_security_best_practice();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['bp_adns_security'] = 'N/A';
                    $info['bp_adns_security_detail'] = $object->isScmNotRead( 'advanced-dns-security-categories' ) ? SecurityProfile2::SCM_NOT_READ_TEXT : 'N/A';
                }
                elseif( $tmp_check )
                    $info['bp_adns_security'] = $info['count'];
                else
                {
                    $tmp_string_dns_list = null;
                    $tmp_string_dns_sinkhole = null;
                    $tmp_string_dns_security = null;
                    $tmp_string_adns_security = array();
                    $tmp_string_dns_whitelist = null;
                    $object->botnet_getFullTextHTML($tmp_string_dns_list, $tmp_string_dns_sinkhole, $tmp_string_dns_security, $tmp_string_adns_security,$tmp_string_dns_whitelist, true, false);
                    $info['bp_adns_security_detail']         = implode("\n", $tmp_string_adns_security);
                }

            }

            $info['site_access'] = 0;
            $info['user_credential'] = 0;
            $info['user_credential_tab'] = 0;
            $info['bp_site_access'] = 0;
            $info['bp_user_credential'] = 0;
            $info['bp_user_credential_tab'] = 0;

            $info['site_access_detail']       = "Compliant";
            $info['user_credential_detail']   = "Compliant";

            $info['bp_site_access_detail']       = "Compliant";
            $info['bp_user_credential_detail']   = "Compliant";
            if( get_class($object) == "URLProfile" )
            {
                $tmp_check = $object->url_siteaccess_visibility();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['site_access'] = 'N/A';
                    $info['site_access_detail'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['site_access'] = $info['count'];
                else
                {
                    $tmp_array = array();
                    $object->url_siteaccess_getFullTextHTML($tmp_array, false, true);
                    $info['site_access_detail'] = implode("\n", $tmp_array);
                }

                $tmp_check = $object->url_usercredentialsubmission_visibility();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['user_credential'] = 'N/A';
                    $info['user_credential_detail'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['user_credential'] = $info['count'];
                else
                {
                    $tmp_array = array();
                    $object->url_credentials_getFullTextHTML($tmp_array, false, true);
                    $info['user_credential_detail'] = implode("\n", $tmp_array);
                }

                $tmp_check = $object->url_usercredentialsubmission_visibility_tab();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['user_credential_tab'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['user_credential_tab'] = $info['count'];
                else
                {
                    $tmp_array = array();
                    $object->url_credentials_tab_getFullTextHTML($tmp_array, false, true);
                    $info['user_credential_detail'] .= "\n";
                    $info['user_credential_detail'] .= implode("\n", $tmp_array);
                }

                $tmp_check = $object->url_siteaccess_best_practice();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['bp_site_access'] = 'N/A';
                    $info['bp_site_access_detail'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['bp_site_access'] = $info['count'];
                else
                {
                    $tmp_array = array();
                    $object->url_siteaccess_getFullTextHTML($tmp_array, true, false);
                    $info['bp_site_access_detail'] = implode("\n", $tmp_array);
                }

                $tmp_check = $object->url_usercredentialsubmission_best_practice();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['bp_user_credential'] = 'N/A';
                    $info['bp_user_credential_detail'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['bp_user_credential'] = $info['count'];
                else
                {
                    $tmp_array = array();
                    $object->url_credentials_getFullTextHTML($tmp_array, true, false);
                    $info['bp_user_credential_detail'] = implode("\n", $tmp_array);
                }

                $tmp_check = $object->url_usercredentialsubmission_best_practice_tab();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['bp_user_credential_tab'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['bp_user_credential_tab'] = $info['count'];
                else
                {
                    $tmp_array = array();
                    $object->url_credentials_tab_getFullTextHTML($tmp_array, true, false);

                    $info['bp_user_credential_detail'] .= "\n";
                    $info['bp_user_credential_detail'] .= implode("\n", $tmp_array);
                }

                $tmp_check = $object->url_mica_engine_visibility();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['inline_ml'] = 'N/A';
                    $info['inline_ml_detail'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['inline_ml'] = $info['count'];
                else
                {
                    $string_mica_engine = array();
                    if( $object->local_inline_cat !== null )
                        $string_mica_engine[] = "local-inline-cat=".$object->local_inline_cat;
                    if( $object->cloud_inline_cat !== null )
                        $string_mica_engine[] = "cloud-inline-cat=".$object->cloud_inline_cat;

                    $info['inline_ml_detail'] = implode("\n", $string_mica_engine);
                    if( !$object->bpFeatureSupported( 'url-mica' ) )
                        $info['inline_ml_detail']             = '[Feature not available]';
                }


                $tmp_check = $object->url_mica_engine_best_practice();
                if( $tmp_check === null )     // not listed in the BP JSON: not checked
                {
                    $info['bp_inline_ml'] = 'N/A';
                    $info['bp_inline_ml_detail'] = 'N/A';
                }
                elseif( $tmp_check )
                    $info['bp_inline_ml'] = $info['count'];
                else
                {
                    $string_mica_engine = array();
                    if( $object->local_inline_cat !== null )
                        $string_mica_engine[] = "local-inline-cat=".$object->local_inline_cat;
                    if( $object->cloud_inline_cat !== null )
                        $string_mica_engine[] = "cloud-inline-cat=".$object->cloud_inline_cat;

                    $info['bp_inline_ml_detail'] = implode("\n", $string_mica_engine);
                    if( !$object->bpFeatureSupported( 'url-mica' ) )
                        $info['bp_inline_ml_detail']             = '[Feature not available]';
                }
            }



            // passed: number => TRUE / FALSE (without 'N/A'), for the pages of $exportSPPages; the numbers with the real count
            $info['passed'] = array();
            foreach( $info as $key => $value )
                if( $key !== 'count' && is_int( $value ) )
                {
                    $info['passed'][$key] = $value === 1;
                    $info[$key] = $value * $ruleCount;
                }
            $info['count'] = $ruleCount;

            // rules_reasons / bp_rules_reasons: why the rules of the profile fail, one reason per line (e.g. "no rule covers
            // severity: medium") - for the pages of $exportSPPages; not part of the page of exportSPtoHTML
            if( get_class($object) == "AntiSpywareProfile" )
            {
                $info['rules_reasons'] = $object->spyware_rules_reasons( "visibility" );
                $info['bp_rules_reasons'] = $object->spyware_rules_reasons( "bp" );
            }
            elseif( get_class($object) == "VulnerabilityProfile" )
            {
                $info['rules_reasons'] = $object->vulnerability_rules_reasons( "visibility" );
                $info['bp_rules_reasons'] = $object->vulnerability_rules_reasons( "bp" );
            }

            if( get_class($object) == "AntiVirusProfile" ) { $sections['sec-av']['rows'][] = $info; }
            elseif( get_class($object) == "AntiSpywareProfile" ) { $sections['sec-as']['rows'][] = $info; }
            elseif( get_class($object) == "VulnerabilityProfile" ) { $sections['sec-vp']['rows'][] = $info; }
            elseif( get_class($object) == "FileBlockingProfile" ) { $sections['sec-fb']['rows'][] = $info; }
            elseif( get_class($object) == "URLProfile" ) { $sections['sec-url']['rows'][] = $info; }
            elseif( get_class($object) == "WildfireProfile" ) { $sections['sec-wf']['rows'][] = $info; }
            elseif( get_class($object) == "VirusAndWildfireProfile" ) { $sections['sec-avwf']['rows'][] = $info; }
            elseif( get_class($object) == "DNSSecurityProfile" ) { $sections['sec-dnssec']['rows'][] = $info; }
        }


        $blankDefaults = [
            'actions' => 0, 'inline_ml' => 0, 'av_inline_ml' => 0, 'rules_not_visible' => 0, 'inline_ml_not_visible' => 0,
            'rules' => 0, 'dns_lists' => 0, 'dns_security' => 0, 'adns_security' => 0, 'site_access' => 0, 'user_credential' => 0,
            'actions_detail' => 'N/A', 'inline_ml_detail' => 'N/A', 'av_inline_ml_detail' => 'N/A', 'rules_detail' => 'N/A',
            'dns_lists_detail' => 'N/A', 'dns_security_detail' => 'N/A', 'adns_security_detail' => 'N/A', 'site_access_detail' => 'N/A',
            'user_credential_detail' => 'N/A',

            'bp_pass' => 0, 'bp_actions' => 0, 'bp_inline_ml' => 0, 'bp_rules' => 0,
            'bp_dns_lists' => 0, 'bp_dns_security' => 0, 'bp_adns_security' => 0, 'bp_site_access' => 0, 'bp_user_credential' => 0,
            'bp_actions_detail' => 'N/A', 'bp_inline_ml_detail' => 'N/A', 'bp_rules_detail' => 'N/A',
            'bp_dns_lists_detail' => 'N/A', 'bp_dns_security_detail' => 'N/A', 'bp_adns_security_detail' => 'N/A', 'bp_site_access_detail' => 'N/A',
            'bp_user_credential_detail' => 'N/A'
        ];

        if( !$isSCM ) {
            $sections['sec-av']['rows'][]  = array_merge(["location" => "N/A", "profile" => "blank", "count" => $av_blank, "count_at" => $av_blank_at, "visible" => 0], $blankDefaults);
            $sections['sec-wf']['rows'][]  = array_merge(["location" => "N/A", "profile" => "blank", "count" => $wf_blank, "count_at" => $wf_blank_at, "visible" => 0], $blankDefaults);
        } else {
            $sections['sec-avwf']['rows'][]   = array_merge(["location" => "N/A", "profile" => "blank", "count" => $avwf_blank, "count_at" => $avwf_blank_at, "visible" => 0], $blankDefaults);
            $sections['sec-dnssec']['rows'][] = array_merge(["location" => "N/A", "profile" => "blank", "count" => $dnssec_blank, "count_at" => $dnssec_blank_at, "visible" => 0], $blankDefaults);
        }
        $sections['sec-as']['rows'][]  = array_merge(["location" => "N/A", "profile" => "blank", "count" => $as_blank, "count_at" => $as_blank_at, "visible" => 0], $blankDefaults);
        $sections['sec-vp']['rows'][]  = array_merge(["location" => "N/A", "profile" => "blank", "count" => $vp_blank, "count_at" => $vp_blank_at, "visible" => 0], $blankDefaults);
        $sections['sec-fb']['rows'][]  = array_merge(["location" => "N/A", "profile" => "blank", "count" => $fb_blank, "count_at" => $fb_blank_at, "visible" => 0], $blankDefaults);
        $sections['sec-url']['rows'][] = array_merge(["location" => "N/A", "profile" => "blank", "count" => $url_blank, "count_at" => $url_blank_at, "visible" => 0], $blankDefaults);

        // the rows of the rules without a profile: disabled allow rules and default rules per location
        foreach( $sections as $sectionId => $section )
        {
            $last = array_key_last( $section['rows'] );
            $sections[$sectionId]['rows'][$last]['count_disabled_at'] = $blank_disabled_at[$sectionId] ?? array();
            $sections[$sectionId]['rows'][$last]['count_default_at'] = $blank_default_at[$sectionId] ?? array();
        }

        // --- MOCK INFRAS DATA SET ---
        $network_zone_protection = [
            ['zone' => 'Trust-Internal', 'profile' => 'Strict-Zone-Protection', 'status' => 'Protected', 'drop_count' => 14],
            ['zone' => 'DMZ-External', 'profile' => 'Edge-Protection-Profile', 'status' => 'Protected', 'drop_count' => 142],
            ['zone' => 'Guest-Wifi', 'profile' => 'None', 'status' => 'Unprotected', 'drop_count' => 0]
        ];

        $network_log_forwarding = [
            ['profile_name' => 'Splunk-Forwarding-Default', 'syslog_targets' => '10.0.1.50, 10.0.1.51', 'rules_bound' => 42, 'status' => 'Active'],
            ['profile_name' => 'Critical-Alerts-Email', 'syslog_targets' => 'pagerduty-webhook', 'rules_bound' => 5, 'status' => 'Active']
        ];

        $network_log_settings = [
            ['log_type' => 'System Logs', 'severity_traps' => 'critical, high', 'destination' => 'Syslog-Server', 'status' => 'Configured'],
            ['log_type' => 'Configuration Logs', 'severity_traps' => 'all', 'destination' => 'Syslog-Server', 'status' => 'Configured'],
            ['log_type' => 'Threat Logs', 'severity_traps' => 'all', 'destination' => 'Splunk-Forwarding-Default', 'status' => 'Configured']
        ];

        // --- EXTRACT METRIC PASS TOTAL COVERAGE PLACEHOLDERS FROM THE CURRENT DOM NODE DATA ---
        // Capture specific targeted statistics elements out of the dataset array block index 0[cite: 1]
        $device_stats_source = $bp_stats_raw[$firstKey] ?? [];

        // 1. Zone Protection placeholders
        $zone_protection_calc       = $device_stats_source['zone protection calc'] ?? '0/0';
        $zone_protection_parts      = explode('/', $zone_protection_calc);
        $zone_protection_pass       = $zone_protection_parts[0] ?? 0;
        $zone_protection_total      = $zone_protection_parts[1] ?? 0;
        $zone_protection_coverage   = $device_stats_source['zone protection percentage'] ?? 0;

        // 2. Log Forwarding placeholders
        $log_forwarding_calc        = $device_stats_source['log prof set calc'] ?? '0/0';
        $log_forwarding_parts       = explode('/', $log_forwarding_calc);
        $log_forwarding_pass        = $log_forwarding_parts[0] ?? 0;
        $log_forwarding_total       = $log_forwarding_parts[1] ?? 0;
        $log_forwarding_coverage    = $device_stats_source['log prof set percentage'] ?? 0;

        // 3. Logging placeholders
        $logging_calc               = $device_stats_source['log at end calc'] ?? '0/0';
        $logging_parts              = explode('/', $logging_calc);
        $logging_pass               = $logging_parts[0] ?? 0;
        $logging_total              = $logging_parts[1] ?? 0;
        $logging_coverage           = $device_stats_source['log at end percentage'] ?? 0;

        // another page for the same data: a plug-in (loadplugin= / PANOSPHP_LOADPLUGIN) registers an action with the
        // GlobalFinishFunction of this one and its page in SecurityProfileCallContext::$exportSPPages[<action, lower case>]
        $exportSPPage = SecurityProfileCallContext::$exportSPPages[strtolower( $context->actionRef['name'] )] ?? null;
        if( $exportSPPage !== null )
        {
            $page = $exportSPPage( $context, array(
                'sections' => $sections,
                'stats' => $bp_stats_raw,
                'pills' => $pillMetaMapping,
                'scope' => $securityRulesScope,
                // decryption rules (enabled) per location, and those of them with a log forwarding profile
                'decryption' => array( 'rules' => $decryption_at ?? array(), 'lfp' => $decryption_lfp_at ?? array() ),
                // zone protection per location and zone (SPR-zones)
                'zones' => $zones_at ?? array(),
                // log forwarding per location and profile (SPR-logprofiles): security rules enabled / disabled, default rules
                'logprofiles' => $logprofiles_at ?? array(),
                'isSCM' => $isSCM,
                // the diagram of pan-os-php (d3, createCoxcombChart, font Lato) - the BP JSON editor uses it as well
                'diagram' => dirname( __FILE__ ) . '/html/diagram',
            ) );
            file_put_contents( $filename, $page );

            return TRUE;
        }

        // the page of exportSPtoHTML stays as it is: without the data only the other pages use
        foreach( $sections as $sectionId => $section )
            foreach( $section['rows'] as $rowId => $row )
                unset( $sections[$sectionId]['rows'][$rowId]['count_at'], $sections[$sectionId]['rows'][$rowId]['count_disabled_at'],
                    $sections[$sectionId]['rows'][$rowId]['count_default_at'], $sections[$sectionId]['rows'][$rowId]['passed'], $sections[$sectionId]['rows'][$rowId]['rules_reasons'], $sections[$sectionId]['rows'][$rowId]['bp_rules_reasons'] );

        // the overview at the top (visibility / best-practice / adoption): the diagram of pan-os-php
        // (utils/common/html/diagram, as in the BP JSON editor) with every value at the start, the table by a button
        $diagramDir = dirname( __FILE__ ) . '/html/diagram';

        ob_start();
        ?>
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="utf-8">
            <title><?php echo PH::panosphp_htmlspecialchars($reportTitle); ?></title>
            <style>
                :root {
                    --border: #d0d5dd;
                    --header-bg: #1d4ed8;
                    --header-fg: #ffffff;
                    --row-alt: #f8fafc;
                    --muted: #6b7280;
                    --subtotal-bg: #f1f5f9;
                    --net-header: #0f172a;
                    --pill-bg: #f4f4f5;
                    --pill-border: #e4e4e7;
                    --pill-txt: #71717a;
                    --tab-active-bg: #1d4ed8;
                    --tab-active-fg: #ffffff;
                }
                * { box-sizing: border-box; }
                body {
                    margin: 24px;
                    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
                    color: #111827;
                    background-color: #fff;
                }
                header.spr-header {
                    border-bottom: 2px solid var(--border);
                    padding-bottom: 12px;
                    margin-bottom: 24px;
                }
                header.spr-header h1 { margin: 0 0 4px 0; font-size: 22px; }
                header.spr-header .meta { color: var(--muted); font-size: 13px; }

                .device-selector-box {
                    background: #f8fafc;
                    border: 1px solid var(--border);
                    padding: 16px;
                    border-radius: 8px;
                    margin-bottom: 24px;
                    display: flex;
                    align-items: center;
                    gap: 12px;
                }
                .device-selector-box select {
                    padding: 8px 12px;
                    font-size: 14px;
                    font-weight: 600;
                    border-radius: 6px;
                    border: 1px solid var(--border);
                    background: #fff;
                    color: #0f172a;
                    cursor: pointer;
                    min-width: 250px;
                }

                .spr-header-row {
                    display: flex;
                    gap: 24px;
                    margin-bottom: 24px;
                    align-items: stretch;
                }
                .spr-header-panel {
                    flex: 1;
                    min-height: 380px;
                    border: 1px solid var(--border);
                    padding: 16px;
                    border-radius: 6px;
                    background: #fff;
                    display: flex;
                    flex-direction: column;
                }
                .spr-section { margin-bottom: 36px; }
                .spr-section h2 {
                    font-size: 15px;
                    margin: 0 0 12px 0;
                    padding: 6px 10px;
                    background: #f3f4f6;
                    border-left: 4px solid var(--header-bg);
                }

                .spr-tabs-navigation {
                    display: flex;
                    gap: 4px;
                    border-bottom: 2px solid var(--border);
                    margin-bottom: 16px;
                    padding-top: 4px;
                }
                .spr-tab-btn {
                    padding: 8px 20px;
                    font-size: 13px;
                    font-weight: 600;
                    cursor: pointer;
                    background: #f1f5f9;
                    border: 1px solid var(--border);
                    border-bottom: none;
                    border-top-left-radius: 6px;
                    border-top-right-radius: 6px;
                    color: #475569;
                    transition: all 0.15s ease-in-out;
                    margin-bottom: -2px;
                }
                .spr-tab-btn:hover {
                    background: #e2e8f0;
                    color: #0f172a;
                }
                .spr-tab-btn.active {
                    background: var(--tab-active-bg);
                    color: var(--tab-active-fg);
                    border-color: var(--tab-active-bg);
                }

                .spr-pill-matrix {
                    display: flex;
                    flex-direction: column;
                    gap: 6px;
                    margin: 4px 0 16px 4px;
                }
                .spr-pill-row {
                    display: flex;
                    gap: 12px;
                    flex-wrap: wrap;
                }
                .spr-pill {
                    background-color: var(--pill-bg);
                    border: 1px solid var(--pill-border);
                    border-radius: 12px;
                    padding: 4px 14px;
                    font-size: 12px;
                    color: var(--pill-txt);
                    display: inline-flex;
                    align-items: center;
                    gap: 6px;
                }
                .spr-pill strong {
                    color: #000000;
                    font-weight: 700;
                }

                .spr-table {
                    border-collapse: collapse;
                    width: 100%;
                    font-size: 13px;
                    margin-bottom: 8px;
                }
                .spr-table td {
                    white-space: pre-line;
                }
                .spr-table th, .spr-table td {
                    border: 1px solid var(--border);
                    padding: 8px 10px;
                    text-align: left;
                }
                .spr-table thead th {
                    background: var(--header-bg);
                    color: var(--header-fg);
                    font-weight: 600;
                }
                .spr-table tbody tr:nth-child(even) { background: var(--row-alt); }
                .spr-table td.num, .spr-table th.num { text-align: right; font-variant-numeric: tabular-nums; }
                .spr-table tr.subtotal td {
                    background: var(--subtotal-bg);
                    font-weight: 600;
                }

                .progress-container {
                    background-color: #e2e8f0;
                    border-radius: 4px;
                    width: 100%;
                    min-width: 120px;
                    height: 14px;
                    display: inline-block;
                    overflow: hidden;
                    vertical-align: middle;
                }
                .progress-bar {
                    height: 100%;
                    border-radius: 4px;
                    background-color: #10b981;
                }
                .progress-bar.low { background-color: #f59e0b; }
                .progress-bar.critical { background-color: #ef4444; }

                .net-container {
                    margin-top: 20px;
                    border: 1px solid var(--border);
                    border-radius: 6px;
                    overflow: hidden;
                }
                .net-section-title {
                    background: var(--net-header);
                    color: #fff;
                    padding: 10px 14px;
                    font-size: 14px;
                    font-weight: 600;
                    margin: 0;
                }
                .net-grid {
                    display: flex;
                    flex-direction: column;
                    gap: 1px;
                    background: var(--border);
                }
                .net-block {
                    background: #fff;
                    padding: 16px;
                }
                .net-block h3 {
                    margin: 0 0 10px 0;
                    font-size: 13px;
                    color: #1e293b;
                    text-transform: uppercase;
                    letter-spacing: 0.05em;
                    border-bottom: 1px solid #e2e8f0;
                    padding-bottom: 4px;
                }
                .badge {
                    padding: 2px 6px;
                    border-radius: 4px;
                    font-size: 11px;
                    font-weight: 600;
                }
                .badge-green { background: #dcfce7; color: #15803d; }
                .badge-red { background: #fee2e2; color: #b91c1c; }
<?php
    // the font Lato of the diagram as data: URLs - the page is one file
    $latoDir = $diagramDir . '/fonts/Lato';
    echo preg_replace_callback( '/url\(([A-Za-z0-9_.-]+\.ttf)\)/', function( $m ) use ( $latoDir ) {
        $font = @file_get_contents( $latoDir . '/' . $m[1] );
        return $font === FALSE ? $m[0] : 'url(data:font/ttf;base64,' . base64_encode( $font ) . ')';
    }, (string)@file_get_contents( $latoDir . '/lato-local.css' ) );
?>
                #chart { flex: 1; display: flex; justify-content: center; align-items: center; min-height: 520px; }
                .spr-view-toggle { margin-left: auto; display: inline-flex; border: 1px solid var(--border); border-radius: 6px; overflow: hidden; align-self: center; }
                .spr-view-toggle button { border: 0; background: #fff; color: #334155; font-weight: 600; font-size: 12px; padding: 6px 14px; cursor: pointer; }
                .spr-view-toggle button + button { border-left: 1px solid var(--border); }
                .spr-view-toggle button.active { background: #1d4ed8; color: #fff; }
                #chart svg { max-width: 100%; height: auto; max-height: 760px; }
                .tooltip { position: absolute; background: rgba(255, 255, 255, 0.97); color: #333; padding: 12px; border-radius: 6px; font-family: 'Lato', sans-serif;
                    font-size: 13px; pointer-events: none; opacity: 0; border: 1px solid #ddd; box-shadow: 0 4px 8px rgba(0, 0, 0, 0.15); z-index: 1000; }
            </style>
        </head>
        <body>

        <header class="spr-header">
            <h1><?php echo PH::panosphp_htmlspecialchars($reportTitle); ?></h1>
            <div class="meta">
                Source Block Matcher: <?php echo PH::panosphp_htmlspecialchars($sourceMeta); ?> &middot;
                Total Match Assessment Context: <?php echo number_format($matchedRulesCount); ?> rules matched.
            </div>
        </header>

        <div class="device-selector-box">
            <label for="deviceSelector"><strong>Active Context Dataset / Location:</strong></label>
            <select id="deviceSelector" onchange="changeActiveDeviceContext(this.value)">
                <?php $counter = 0; foreach ($bp_stats_raw as $index => $deviceDataInstance): ?>
                    <?php
                    $dropdownLabel = "Dataset Target Location #" . ($counter + 1);

                    if (isset($deviceDataInstance['type'])) {
                        $type = $deviceDataInstance['type'];
                        $header = $deviceDataInstance['header'] ?? '';

                        $cleanHeader = preg_replace('/\x1b\[[0-9;]*m/', '', $header);
                        $cleanHeader = preg_replace('/\[[0-9;]*m/', '', $cleanHeader);

                        if ($type === 'PANConf' || $type === 'PanoramaConf' || $type === 'BuckbeakConf') {
                            $dropdownLabel = "FullDevice";
                        }
                        elseif ($type === 'VirtualSystem') {
                            if (preg_match("/VirtualSystem\s+'([^']+)'/", $cleanHeader, $matches)) {
                                $dropdownLabel = "[VSYS]".$matches[1];
                            } else {
                                $dropdownLabel = "vsys1";
                            }
                        }
                        elseif ($type === 'DeviceGroup') {
                            if (preg_match("/DeviceGroup\s+'([^']+)'/", $cleanHeader, $matches)) {
                                $dropdownLabel = "[DG]".$matches[1];
                            } else {
                                #$dropdownLabel = "DeviceGroup Context";
                                $dropdownLabel = "[DG]shared";
                            }
                        }
                        elseif ($type === 'Container') {
                            if (preg_match("/Container\s+'([^']+)'/", $cleanHeader, $matches)) {
                                $dropdownLabel = "[C]".$matches[1];
                            } else {
                                $dropdownLabel = "Container Context";
                            }
                        }
                        elseif ($type === 'Snippet') {
                            if (preg_match("/Snippet\s+'([^']+)'/", $cleanHeader, $matches)) {
                                $dropdownLabel = "[S]".$matches[1];
                            } else {
                                $dropdownLabel = "Snippet Context";
                            }
                        }
                        elseif ($type === 'DeviceCloud') {
                            if (preg_match("/DeviceCloud\s+'([^']+)'/", $cleanHeader, $matches)) {
                                $dropdownLabel = "[DC]".$matches[1];
                            } else {
                                $dropdownLabel = "DeviceCloud Context";
                            }
                        }
                        elseif ($type === 'DeviceOnPrem') {
                            if (preg_match("/DeviceOnPrem\s+'([^']+)'/", $cleanHeader, $matches)) {
                                $dropdownLabel = "[DO]".$matches[1];
                            } else {
                                $dropdownLabel = "DeviceOnPrem Context";
                            }
                        }
                    }
                    ?>
                    <option value="<?php echo $counter; ?>">
                        <?php echo PH::panosphp_htmlspecialchars($dropdownLabel); $counter++;?>
                    </option>
                <?php endforeach; ?>
            </select>
        </div>

        <div class="spr-header-row">
            <div class="spr-header-panel" style="max-height: 250px; flex: 0 0 350px;">
                <h3 style="font-size: 14px; margin: 0 0 10px 0; text-transform: uppercase; letter-spacing: 0.05em; color: var(--net-header);">
                    Security Rules (Scope) Summary
                </h3>
                <table class="spr-table" style="margin: 0;">
                    <thead>
                    <tr>
                        <th>Rule Context Metric</th>
                        <th class="num" style="width: 100px;">Count</th>
                    </tr>
                    </thead>
                    <tbody>
                    <tr>
                        <td>Total Security Rules</td>
                        <td class="num" id="scope-total" style="font-weight: 600;"><?php echo number_format($securityRulesScope['total']); ?></td>
                    </tr>
                    <tr>
                        <td>Total Enabled Rules</td>
                        <td class="num" id="scope-enabled"><?php echo number_format($securityRulesScope['enabled']); ?></td>
                    </tr>
                    <tr>
                        <td>Total Disabled Rules</td>
                        <td class="num" id="scope-disabled"><?php echo number_format($securityRulesScope['disabled']); ?></td>
                    </tr>
                    <tr>
                        <td>Rules (Action: Allow)</td>
                        <td class="num" id="scope-allow"><?php echo number_format($securityRulesScope['allow']); ?></td>
                    </tr>
                    <tr>
                        <td>&nbsp;&nbsp;&bull; Allow &amp; Enabled</td>
                        <td class="num" id="scope-allow-enabled" style="color: #15803d; font-weight: 600;"><?php echo number_format($securityRulesScope['allow_enabled']); ?></td>
                    </tr>
                    <tr>
                        <td>&nbsp;&nbsp;&bull; Allow &amp; Disabled</td>
                        <td class="num" id="scope-allow-disabled" style="color: var(--muted);"><?php echo number_format($securityRulesScope['allow_disabled']); ?></td>
                    </tr>
                    <tr>
                        <td>Rules (Action: Deny)</td>
                        <td class="num" id="scope-deny"><?php echo number_format($securityRulesScope['deny']); ?></td>
                    </tr>
                    <tr>
                        <td>&nbsp;&nbsp;&bull; Deny &amp; Enabled</td>
                        <td class="num" id="scope-deny-enabled" style="color: #15803d; font-weight: 600;"><?php echo number_format($securityRulesScope['deny_enabled']); ?></td>
                    </tr>
                    <tr>
                        <td>&nbsp;&nbsp;&bull; Deny &amp; Disabled</td>
                        <td class="num" id="scope-deny-disabled" style="color: var(--muted);"><?php echo number_format($securityRulesScope['deny_disabled']); ?></td>
                    </tr>
                    </tbody>
                </table>
            </div>

            <div class="spr-header-panel">
                <div class="spr-tabs-navigation">
                    <div class="spr-tab-btn active" onclick="switchMetricsTab('visibility', this)">Visibility</div>
                    <div class="spr-tab-btn" onclick="switchMetricsTab('best-practice', this)">Best-Practice</div>
                    <div class="spr-tab-btn" onclick="switchMetricsTab('adoption', this)">Adoption</div>
                    <div class="spr-view-toggle" role="group" aria-label="view of the overview">
                        <button type="button" class="active" data-view="graph" onclick="switchOverviewView('graph')">Graph</button>
                        <button type="button" data-view="table" onclick="switchOverviewView('table')">Table</button>
                    </div>
                </div>

                <div id="chart"></div>
                <div id="tooltip" class="tooltip"></div>
                <div id="overview-table-view" style="flex: 1; overflow-y: auto; display: none;">
                    <table class="spr-table" style="margin: 0;">
                        <thead>
                        <tr>
                            <th>Group</th>
                            <th>Type</th>
                            <th class="num" style="width: 90px;">Percentage</th>
                            <th style="width: 220px;">% Visual Distribution</th>
                        </tr>
                        </thead>
                        <tbody id="overview-metrics-tbody">
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <hr style="border: 0; border-top: 1px solid var(--border); margin-bottom: 24px;">

        <?php foreach ($sections as $id => $section): ?>
            <section id="<?php echo PH::panosphp_htmlspecialchars($id); ?>" class="spr-section">
                <h2><?php echo PH::panosphp_htmlspecialchars($section['title']); ?></h2>

                <?php if (isset($pillMetaMapping[$id]) && !empty($bp_stats_raw[$firstKey])): ?>
                    <div class="spr-pill-matrix">
                        <div class="spr-pill-row">
                            <?php foreach ($pillMetaMapping[$id] as $label => $baseKey): ?>
                                <?php
                                $sluggedLabel = strtolower(preg_replace('/[^a-z0-9-]+/', '-', $label));
                                ?>
                                <div class="spr-pill">
                                    <span id="pill-label-<?php echo $id . '-' . $sluggedLabel; ?>">Visibility</span>:
                                    <strong id="pill-pct-<?php echo $id . '-' . $sluggedLabel; ?>">0%</strong>
                                    <span style="color: var(--muted); margin: 0 2px;">|</span>
                                    <span id="pill-count-<?php echo $id . '-' . $sluggedLabel; ?>" style="font-variant-numeric: tabular-nums;">0/23</span>
                                </div>
                            <?php endforeach; ?>
                        </div>
                    </div>
                <?php endif; ?>

                <table class="spr-table">
                    <thead>
                    <tr>
                        <?php foreach ($section['headers'] as $header): ?>
                            <th class="<?php echo (strpos($header, 'Info') === false && (strpos($header, '#') !== false || strpos($header, 'Visible') !== false || strpos($header, 'ML') !== false || strpos($header, 'Rules') !== false || strpos($header, 'Access') !== false || strpos($header, 'Submission') !== false || strpos($header, 'Lists') !== false || strpos($header, 'Security') !== false || strpos($header, 'Actions') !== false)) ? 'num' : ''; ?>">
                                <?php echo PH::panosphp_htmlspecialchars($header); ?>
                            </th>
                        <?php endforeach; ?>
                    </tr>
                    </thead>
                    <tbody>
                    <?php
                    $subtotals = array_fill_keys($section['keys'], 0);

                    foreach ($section['rows'] as $row):
                        ?>
                        <tr data-row-json="<?php echo PH::panosphp_htmlspecialchars(json_encode($row), ENT_QUOTES, 'UTF-8'); ?>">
                            <?php foreach ($section['keys'] as $key): ?>
                                <?php
                                $isNumeric = in_array($key, $section['numeric']);
                                if ($isNumeric) {
                                    $subtotals[$key] += isset($row[$key]) ? (is_numeric($row[$key]) ? $row[$key] : 0) : 0;
                                }
                                ?>
                                <td class="<?php echo $isNumeric ? 'num' : ''; ?>">
                                    <?php
                                    $cellValue = isset($row[$key]) ? $row[$key] : '';
                                    if (is_array($cellValue)) {
                                        $cellValue = implode(', ', $cellValue);
                                    }
                                    echo PH::panosphp_htmlspecialchars((string)$cellValue);
                                    ?>
                                </td>
                            <?php endforeach; ?>
                        </tr>
                    <?php endforeach; ?>

                    <tr class="subtotal">
                        <td>Subtotal</td>
                        <?php
                        for ($i = 1; $i < count($section['keys']); $i++):
                            $key = $section['keys'][$i];
                            $isNumeric = in_array($key, $section['numeric']);
                            ?>
                            <td class="<?php echo $isNumeric ? 'num' : ''; ?>">
                                <?php echo $isNumeric ? PH::panosphp_htmlspecialchars((string)$subtotals[$key]) : ''; ?>
                            </td>
                        <?php endfor; ?>
                    </tr>
                    </tbody>
                </table>
            </section>
        <?php endforeach; ?>

        <section class="spr-section">
            <h2>Zone Protection</h2>
            <table class="spr-table" style="width: 100%; max-width: 800px;">
                <thead>
                <tr>
                    <th>Metric</th>
                    <th class="num" style="width: 80px;">Pass</th>
                    <th class="num" style="width: 80px;">Total</th>
                    <th class="num" style="width: 100px;">Coverage</th>
                </tr>
                </thead>
                <tbody>
                <tr>
                    <td>Rules with from-zone != 'any' AND from-visible == '**visible**'</td>
                    <td class="num" id="net-zone-pass"><?php echo PH::panosphp_htmlspecialchars((string)$zone_protection_pass); ?></td>
                    <td class="num" id="net-zone-total"><?php echo PH::panosphp_htmlspecialchars((string)$zone_protection_total); ?></td>
                    <td class="num" id="net-zone-coverage" style="font-weight: 600;"><?php echo PH::panosphp_htmlspecialchars((string)$zone_protection_coverage); ?>%</td>
                </tr>
                </tbody>
            </table>
        </section>

        <section class="spr-section">
            <h2>Log Forwarding</h2>
            <table class="spr-table" style="width: 100%; max-width: 800px;">
                <thead>
                <tr>
                    <th>Metric</th>
                    <th class="num" style="width: 80px;">Pass</th>
                    <th class="num" style="width: 80px;">Total</th>
                    <th class="num" style="width: 100px;">Coverage</th>
                </tr>
                </thead>
                <tbody>
                <tr>
                    <td>Enabled rules with log_prof == 'yes'</td>
                    <td class="num" id="net-logfwd-pass"><?php echo PH::panosphp_htmlspecialchars((string)$log_forwarding_pass); ?></td>
                    <td class="num" id="net-logfwd-total"><?php echo PH::panosphp_htmlspecialchars((string)$log_forwarding_total); ?></td>
                    <td class="num" id="net-logfwd-coverage" style="font-weight: 600;"><?php echo PH::panosphp_htmlspecialchars((string)$log_forwarding_coverage); ?>%</td>
                </tr>
                </tbody>
            </table>
        </section>

        <section class="spr-section">
            <h2>Logging</h2>
            <table class="spr-table" style="width: 100%; max-width: 800px;">
                <thead>
                <tr>
                    <th>Metric</th>
                    <th class="num" style="width: 80px;">Pass</th>
                    <th class="num" style="width: 80px;">Total</th>
                    <th class="num" style="width: 100px;">Coverage</th>
                </tr>
                </thead>
                <tbody>
                <tr>
                    <td>Enabled rules with log_end == 'yes'</td>
                    <td class="num" id="net-logging-pass"><?php echo PH::panosphp_htmlspecialchars((string)$logging_pass); ?></td>
                    <td class="num" id="net-logging-total"><?php echo PH::panosphp_htmlspecialchars((string)$logging_total); ?></td>
                    <td class="num" id="net-logging-coverage" style="font-weight: 600;"><?php echo PH::panosphp_htmlspecialchars((string)$logging_coverage); ?>%</td>
                </tr>
                </tbody>
            </table>
        </section>

        <script><?php echo str_ireplace( '</script', '<\/script', (string)file_get_contents( $diagramDir . '/d3.v7.min.js' ) ); ?></script>
        <script><?php echo str_ireplace( '</script', '<\/script', (string)file_get_contents( $diagramDir . '/diagram_script.js' ) ); ?></script>
        <script>
            // diagram_script.js starts a page of its own on load (sample buttons, first sample): not here
            window.onload = null;
        </script>
        <script>
            const fullDeviceDatasetArray = <?php echo json_encode($bp_stats_raw); ?>;
            const activePillSectionMapping = <?php echo json_encode($pillMetaMapping); ?>;

            const detailedSectionsConfiguration = {
                'sec-av': {
                    keys: {
                        'visibility':    ['location', 'profile', 'count', 'visible', 'actions', 'inline_ml', 'actions_detail', 'inline_ml_detail'],
                        'best-practice': ['location', 'profile', 'count', 'bp_pass', 'bp_actions', 'bp_inline_ml', 'bp_actions_detail', 'bp_inline_ml_detail'],
                        'adoption':      ['location', 'profile', 'count', 'adopted']
                    },
                    headers: {
                        'visibility':    ['Location', 'Antivirus Profile Name', '# of Rules', 'Visible', 'Actions', 'Inline ML', 'Actions Check Info', 'Inline ML Check Info'],
                        'best-practice': ['Location', 'Antivirus Profile Name', '# of Rules', 'BP Pass', 'BP Actions', 'BP Inline ML', 'Actions Check Info', 'Inline ML Check Info'],
                        'adoption':      ['Location', 'Antivirus Profile Name', '# of Rules', 'Adopted']
                    },
                    numericIndices: [2, 3, 4, 5]
                },
                'sec-as': {
                    keys: {
                        'visibility':    ['location', 'profile', 'count', 'visible', 'rules', 'dns_lists', 'dns_security', 'adns_security', 'inline_ml', 'rules_detail', 'dns_lists_detail', 'dns_security_detail', 'adns_security_detail', 'inline_ml_detail'],
                        'best-practice': ['location', 'profile', 'count', 'bp_pass', 'bp_rules', 'bp_dns_lists',  'bp_dns_security', 'bp_adns_security', 'bp_inline_ml', 'bp_rules_detail', 'bp_dns_lists_detail', 'bp_dns_security_detail', 'bp_adns_security_detail', 'bp_inline_ml_detail'],
                        'adoption':      ['location', 'profile', 'count', 'adopted']
                    },
                    headers: {
                        'visibility':    ['Location', 'Anti-Spyware Profile Name', '# of Rules', 'Visible', 'Rules', 'DNS Lists', 'DNS Security', 'ADNS Security', 'Inline ML', 'Rules Check Info', 'DNS Lists Check Info', 'DNS Security Check Info', 'ADNS Security Check Info', 'Inline ML Check Info'],
                        'best-practice': ['Location', 'Anti-Spyware Profile Name', '# of Rules', 'BP Pass', 'BP Rules', 'BP DNS Lists', 'BP DNS Security', 'BP ADNS Security', 'BP Inline ML', 'Rules Check Info', 'DNS Lists Check Info', 'DNS Security Check Info', 'ADNS Security Check Info', 'Inline ML Check Info'],
                        'adoption':      ['Location', 'Anti-Spyware Profile Name', '# of Rules', 'Adopted']
                    },
                    numericIndices: [2, 3, 4, 5, 6, 7, 8]
                },
                'sec-vp': {
                    keys: {
                        'visibility':    ['location', 'profile', 'count', 'visible', 'rules', 'inline_ml', 'rules_detail', 'inline_ml_detail'],
                        'best-practice': ['location', 'profile', 'count', 'bp_pass', 'bp_rules', 'bp_inline_ml', 'bp_rules_detail', 'bp_inline_ml_detail'],
                        'adoption':      ['location', 'profile', 'count', 'adopted']
                    },
                    headers: {
                        'visibility':    ['Location', 'Vulnerability Profile Name', '# of Rules', 'Visible', 'Rules', 'Inline ML', 'Rules Check Info', 'Inline ML Check Info'],
                        'best-practice': ['Location', 'Vulnerability Profile Name', '# of Rules', 'BP Pass', 'BP Rules', 'BP Inline ML', 'Rules Check Info', 'Inline ML Check Info'],
                        'adoption':      ['Location', 'Vulnerability Profile Name', '# of Rules', 'Adopted']
                    },
                    numericIndices: [2, 3, 4, 5]
                },
                'sec-url': {
                    keys: {
                        'visibility':    ['location', 'profile', 'count', 'visible', 'site_access', 'user_credential', 'inline_ml', 'site_access_detail', 'user_credential_detail', 'inline_ml_detail'],
                        'best-practice': ['location', 'profile', 'count', 'bp_pass', 'bp_site_access', 'bp_user_credential', 'bp_inline_ml', 'bp_site_access_detail', 'bp_user_credential_detail', 'bp_inline_ml_detail'],
                        'adoption':      ['location', 'profile', 'count', 'adopted']
                    },
                    headers: {
                        'visibility':    ['Location', 'URL Filtering Profile Name', '# of Rules', 'Visible', 'Site Access', 'User Credential Submission', 'InlineML', 'Site Access Check Info', 'User Credential Check Info', 'Inline ML Check Info'],
                        'best-practice': ['Location', 'URL Filtering Profile Name', '# of Rules', 'BP Pass', 'BP Site Access', 'BP User Credential', 'BP InlineML', 'Site Access Check Info', 'User Credential Check Info', 'Inline ML Check Info'],
                        'adoption':      ['Location', 'URL Filtering Profile Name', '# of Rules', 'Adopted']
                    },
                    numericIndices: [2, 3, 4, 5, 6]
                },
                'sec-fb': {
                    keys: {
                        'visibility':    ['location', 'profile', 'count', 'visible', 'rules', 'rules_detail'],
                        'best-practice': ['location', 'profile', 'count', 'bp_pass', 'bp_rules', 'bp_rules_detail'],
                        'adoption':      ['location', 'profile', 'count', 'adopted']
                    },
                    headers: {
                        'visibility':    ['Location', 'File Blocking Profile Name', '# of Rules', 'Visible', 'Rules', 'Rules Check Info'],
                        'best-practice': ['Location', 'File Blocking Profile Name', '# of Rules', 'BP Pass', 'BP Rules', 'Rules Check Info'],
                        'adoption':      ['Location', 'File Blocking Profile Name', '# of Rules', 'Adopted']
                    },
                    numericIndices: [2, 3, 4]
                },
                'sec-wf': {
                    keys: {
                        'visibility':    ['location', 'profile', 'count', 'visible', 'rules', 'inline_ml', 'rules_detail', 'inline_ml_detail'],
                        'best-practice': ['location', 'profile', 'count', 'bp_pass', 'bp_rules', 'bp_inline_ml', 'bp_rules_detail', 'bp_inline_ml_detail'],
                        'adoption':      ['location', 'profile', 'count', 'adopted']
                    },
                    headers: {
                        'visibility':    ['Location', 'WildFire Analysis Profile Name', '# of Rules', 'Visible', 'Rules', 'Inline ML', 'Rules Check Info', 'Inline ML Check Info'],
                        'best-practice': ['Location', 'WildFire Analysis Profile Name', '# of Rules', 'BP Pass', 'BP Rules', 'BP Inline ML', 'Rules Check Info', 'Inline ML Check Info'],
                        'adoption':      ['Location', 'WildFire Analysis Profile Name', '# of Rules', 'Adopted']
                    },
                    numericIndices: [2, 3, 4, 5]
                },
                'sec-avwf': {
                    keys: {
                        'visibility':    ['location', 'profile', 'count', 'visible', 'actions', 'av_inline_ml', 'rules', 'inline_ml', 'actions_detail', 'av_inline_ml_detail', 'rules_detail', 'inline_ml_detail'],
                        'best-practice': ['location', 'profile', 'count', 'bp_pass', 'bp_actions', 'bp_av_inline_ml', 'bp_rules', 'bp_inline_ml', 'bp_actions_detail', 'bp_av_inline_ml_detail', 'bp_rules_detail', 'bp_inline_ml_detail'],
                        'adoption':      ['location', 'profile', 'count', 'adopted']
                    },
                    headers: {
                        'visibility':    ['Location', 'VirusAndWildFire Profile Name', '# of Rules', 'Visible', 'AV Actions', 'AV Inline ML', 'WF Rules', 'WF Inline ML', 'AV Actions Check Info', 'AV Inline ML Check Info', 'WF Rules Check Info', 'WF Inline ML Check Info'],
                        'best-practice': ['Location', 'VirusAndWildFire Profile Name', '# of Rules', 'BP Pass', 'AV BP Actions', 'AV BP Inline ML', 'WF BP Rules', 'WF BP Inline ML', 'AV Actions Check Info', 'AV Inline ML Check Info', 'WF Rules Check Info', 'WF Inline ML Check Info'],
                        'adoption':      ['Location', 'VirusAndWildFire Profile Name', '# of Rules', 'Adopted']
                    },
                    numericIndices: [2, 3, 4, 5, 6, 7]
                },
                'sec-dnssec': {
                    keys: {
                        'visibility':    ['location', 'profile', 'count', 'visible', 'dns_lists', 'dns_security', 'adns_security','dns_lists_detail', 'dns_security_detail', 'adns_security_detail'],
                        'best-practice': ['location', 'profile', 'count', 'bp_pass', 'bp_dns_lists', 'bp_dns_security', 'bp_adns_security', 'bp_rules_detail', 'bp_dns_lists_detail', 'bp_dns_security_detail'],
                        'adoption':      ['location', 'profile', 'count', 'adopted']
                    },
                    headers: {
                        'visibility':    ['Location', 'DNSSecurity Profile Name', '# of Rules', 'Visible',  'DNS Lists', 'DNS Security', 'ADNS Security', 'DNS Lists Check Info', 'DNS Security Check Info', 'ADNS Security Check Info'],
                        'best-practice': ['Location', 'DNSSecurity Profile Name', '# of Rules', 'BP Pass',  'BP DNS Lists', 'BP DNS Security', 'BP ADNS Security', 'DNS Lists Check Info', 'DNS Security Check Info', 'ADNS Security Check Info'],
                        'adoption':      ['Location', 'DNSSecurity Profile Name', '# of Rules', 'Adopted']
                    },
                    numericIndices: [2, 3, 4, 5, 6]
                }
            };

            // 2. Overwrite only 'sec-as' if $isSCM evaluates to true in PHP
            <?php if ($isSCM): ?>
                detailedSectionsConfiguration['sec-as'] = {
                    keys: {
                        'visibility':    ['location', 'profile', 'count', 'visible', 'rules', 'inline_ml', 'rules_detail', 'inline_ml_detail'],
                        'best-practice': ['location', 'profile', 'count', 'bp_pass', 'bp_rules', 'bp_inline_ml', 'bp_rules_detail', 'bp_inline_ml_detail'],
                        'adoption':      ['location', 'profile', 'count', 'adopted']
                    },
                    headers: {
                        'visibility':    ['Location', 'Anti-Spyware Profile Name', '# of Rules', 'Visible', 'Rules', 'Inline ML', 'Rules Check Info', 'Inline ML Check Info'],
                        'best-practice': ['Location', 'Anti-Spyware Profile Name', '# of Rules', 'BP Pass', 'BP Rules', 'BP Inline ML', 'Rules Check Info', 'Inline ML Check Info'],
                        'adoption':      ['Location', 'Anti-Spyware Profile Name', '# of Rules', 'Adopted']
                    },
                    numericIndices: [2, 3, 4, 5]
                };

            <?php endif; ?>



            let currentSelectedIndex = 0;
            let currentActiveTab = 'visibility';

            function switchMetricsTab(tabId, element) {
                const buttons = document.querySelectorAll('.spr-tab-btn');
                buttons.forEach(btn => btn.classList.remove('active'));
                element.classList.add('active');

                currentActiveTab = tabId;

                renderMetricsTable();
                renderDetailedSectionsLayouts();
                updatePillMatrices();
            }

            function renderDetailedSectionsLayouts() {
                const activeTab = currentActiveTab;

                for (const sectionId in detailedSectionsConfiguration) {
                    if (!detailedSectionsConfiguration.hasOwnProperty(sectionId)) continue;

                    const config = detailedSectionsConfiguration[sectionId];
                    const sectionEl = document.getElementById(sectionId);
                    if (!sectionEl) continue;

                    const targetKeys = config.keys[activeTab];
                    const targetHeaders = config.headers[activeTab];

                    if (!targetKeys || !targetHeaders) continue;

                    const theadRow = sectionEl.querySelector('table thead tr');
                    if (theadRow) {
                        theadRow.innerHTML = '';
                        targetHeaders.forEach((headerText, index) => {
                            const isNumeric = config.numericIndices.includes(index);
                            const th = document.createElement('th');
                            if (isNumeric) th.classList.add('num');
                            th.textContent = headerText;
                            theadRow.appendChild(th);
                        });
                    }

                    const selectorEl = document.getElementById('deviceSelector');
                    const selectedLabel = selectorEl ? selectorEl.options[selectorEl.selectedIndex].text.trim() : '';
                    const isFullDevice = (selectedLabel === 'FullDevice');

                    const tableRows = sectionEl.querySelectorAll('table tbody tr:not(.subtotal)');
                    let subtotalAggregates = {};

                    tableRows.forEach(row => {
                        const rawDataAttr = row.getAttribute('data-row-json');
                        if (!rawDataAttr) return;

                        const rowData = JSON.parse(rawDataAttr);
                        const rowLocation = rowData['location'] || 'N/A';

                        const shouldShow = isFullDevice || (rowLocation === selectedLabel);

                        if (shouldShow) {
                            row.style.display = '';
                            row.innerHTML = '';

                            targetKeys.forEach((key, index) => {
                                const td = document.createElement('td');
                                const isNumeric = config.numericIndices.includes(index);
                                if (isNumeric) td.classList.add('num');

                                let cellValue = rowData[key] !== undefined ? rowData[key] : '';
                                if (Array.isArray(cellValue)) {
                                    cellValue = cellValue.implode ? cellValue.implode(', ') : cellValue.join(', ');
                                }

                                if (index === 0 || index === 1) {
                                    td.innerHTML = `<strong>${escapeHtml(cellValue)}</strong>`;
                                } else {
                                    td.textContent = cellValue;
                                }

                                if (isNumeric) {
                                    const parsedVal = parseFloat(cellValue) || 0;
                                    subtotalAggregates[index] = (subtotalAggregates[index] || 0) + parsedVal;
                                }

                                row.appendChild(td);
                            });
                        } else {
                            row.style.display = 'none';
                        }
                    });

                    const subtotalRow = sectionEl.querySelector('tr.subtotal');
                    if (subtotalRow) {
                        subtotalRow.innerHTML = '';
                        const firstTd = document.createElement('td');
                        firstTd.textContent = 'Subtotal';
                        subtotalRow.appendChild(firstTd);

                        for (let i = 1; i < targetKeys.length; i++) {
                            const td = document.createElement('td');
                            const isNumeric = config.numericIndices.includes(i);
                            if (isNumeric) {
                                td.classList.add('num');
                                td.textContent = subtotalAggregates[i] || 0;
                            } else {
                                td.textContent = '';
                            }
                            subtotalRow.appendChild(td);
                        }
                    }
                }
            }

            function updatePillMatrices() {

                const dataset = fullDeviceDatasetArray[currentSelectedIndex];
                if (!dataset)
                    return;

                let activeTabString = 'visibility';
                let displayLabelPrefix = 'Visibility';

                if (currentActiveTab === 'best-practice') {
                    activeTabString = 'best-practice';
                    displayLabelPrefix = 'Best-Practice';
                } else if (currentActiveTab === 'adoption') {
                    activeTabString = 'adoption';
                    displayLabelPrefix = 'Adoption';
                }

                for (const sectionId in activePillSectionMapping) {
                    if (!activePillSectionMapping.hasOwnProperty(sectionId)) continue;

                    const labelsConfig = activePillSectionMapping[sectionId];
                    for (const rawLabelName in labelsConfig) {
                        if (!labelsConfig.hasOwnProperty(rawLabelName)) continue;

                        const elementSlug = rawLabelName.toLowerCase().replace(/[^a-z0-9-]+/g, '-');
                        const pillDOMElement = document.getElementById(`pill-label-${sectionId}-${elementSlug}`)?.closest('.spr-pill');

                        if (currentActiveTab === 'adoption' && rawLabelName !== 'visibility' && rawLabelName !== 'site access visibility') {
                            if (pillDOMElement) {
                                pillDOMElement.style.display = 'none';
                            }
                            continue;
                        } else if (pillDOMElement) {
                            pillDOMElement.style.display = '';
                        }

                        const baseKey = labelsConfig[rawLabelName];
                        const targetBaseKey = baseKey.replace('visibility', activeTabString);

                        const percentageKey = `${targetBaseKey} percentage`;
                        const countKey = `${targetBaseKey} calc`;

                        let cleanLabelBody = rawLabelName
                            .replace('visibility', '')
                            .replace('site access', 'Site Access')
                            .replace('credential', 'Credential')
                            .replace('mica-engine', 'Inline ML')
                            .replace('dns-list', 'DNS List')
                            .replace('adns-security', 'Advanced DNS Security')
                            .replace('dns-security', 'DNS Security')
                            .trim();

                        if (cleanLabelBody) {
                            cleanLabelBody = cleanLabelBody.split(' ').map(word => word.charAt(0).toUpperCase() + word.slice(1)).join(' ');
                        }
                        const finalLabelText = cleanLabelBody ? ` — ${cleanLabelBody}` : '';

                        const labelElement = document.getElementById(`pill-label-${sectionId}-${elementSlug}`);
                        if (labelElement) {
                            labelElement.textContent = `${displayLabelPrefix}${finalLabelText}`;
                        }

                        const pctElement = document.getElementById(`pill-pct-${sectionId}-${elementSlug}`);
                        if (pctElement) {
                            const pctValue = dataset[percentageKey];
                            pctElement.textContent = pctValue !== undefined ? (isNaN(pctValue) ? pctValue : pctValue + '%') : '0%';
                        }

                        const countElement = document.getElementById(`pill-count-${sectionId}-${elementSlug}`);
                        if (countElement) {
                            countElement.textContent = dataset[countKey] !== undefined ? dataset[countKey] : '0/23';
                        }
                    }
                }
            }

            function changeActiveDeviceContext(targetIndex) {
                currentSelectedIndex = parseInt(targetIndex);
                const dataset = fullDeviceDatasetArray[currentSelectedIndex];
                if (!dataset) return;

                updateDOMTextContent('scope-total', formatNumberWithCommas(dataset['security rules'] ?? 0));
                updateDOMTextContent('scope-allow', formatNumberWithCommas(dataset['security rules allow'] ?? 0));
                updateDOMTextContent('scope-allow-enabled', formatNumberWithCommas(dataset['security rules allow enabled'] ?? 0));
                updateDOMTextContent('scope-allow-disabled', formatNumberWithCommas(dataset['security rules allow disabled'] ?? 0));
                updateDOMTextContent('scope-enabled', formatNumberWithCommas(dataset['security rules enabled'] ?? 0));
                updateDOMTextContent('scope-disabled', formatNumberWithCommas(dataset['security rules disabled'] ?? 0));
                updateDOMTextContent('scope-deny-enabled', formatNumberWithCommas(dataset['security rules deny enabled'] ?? 0));
                updateDOMTextContent('scope-deny-disabled', formatNumberWithCommas(dataset['security rules deny disabled'] ?? 0));

                // DYNAMIC UPDATES FOR THE INFRASTRUCTURE SUMMARY PLACEHOLDERS WHEN THE DROPDOWN CHANGES Context
                const zoneCalc = dataset['zone protection calc'] ?? '0/0';
                const zoneParts = zoneCalc.split('/');
                updateDOMTextContent('net-zone-pass', zoneParts[0] ?? 0);
                updateDOMTextContent('net-zone-total', zoneParts[1] ?? 0);
                updateDOMTextContent('net-zone-coverage', (dataset['zone protection percentage'] ?? 0) + '%');

                const logfwdCalc = dataset['log prof set calc'] ?? '0/0';
                const logfwdParts = logfwdCalc.split('/');
                updateDOMTextContent('net-logfwd-pass', logfwdParts[0] ?? 0);
                updateDOMTextContent('net-logfwd-total', logfwdParts[1] ?? 0);
                updateDOMTextContent('net-logfwd-coverage', (dataset['log prof set percentage'] ?? 0) + '%');

                const loggingCalc = dataset['log at end calc'] ?? '0/0';
                const loggingParts = loggingCalc.split('/');
                updateDOMTextContent('net-logging-pass', loggingParts[0] ?? 0);
                updateDOMTextContent('net-logging-total', loggingParts[1] ?? 0);
                updateDOMTextContent('net-logging-coverage', (dataset['log at end percentage'] ?? 0) + '%');

                renderMetricsTable();
                updatePillMatrices();
                renderDetailedSectionsLayouts();
            }

            // the overview: every value of the tab in the diagram of pan-os-php (createCoxcombChart), grouped as the
            // statistics group them; a value without a number (N/A) is not drawn
            function renderMetricsChart() {
                const dataset = fullDeviceDatasetArray[currentSelectedIndex];
                if (!dataset || typeof createCoxcombChart !== 'function') return;
                const words = {
                    'visibility': ['Visible', 'Not Visible'],
                    'best-practice': ['in BP Mode', 'Not in BP Mode'],
                    'adoption': ['Adopted', 'Not Adopted']
                }[currentActiveTab] || ['Adopted', 'Not Adopted'];
                isLightMode = true;
                adoptedText = words[0];
                notAdoptedText = words[1];

                const targetedSubSet = (dataset['percentage'] && dataset['percentage'][currentActiveTab]) || {};
                const groups = [];
                const categories = [];
                for (const name in targetedSubSet) {
                    if (!targetedSubSet.hasOwnProperty(name)) continue;
                    const data = targetedSubSet[name];
                    const raw = (data !== null && typeof data === 'object') ? data['value'] : data;
                    const value = parseInt(raw, 10);
                    if (isNaN(value)) continue;
                    const group = (data !== null && typeof data === 'object' && data['group']) ? data['group'] : 'Security Profiles';
                    if (!groups.includes(group)) groups.push(group);
                    categories.push({ name: name, shortName: name, value: value, group: group });
                }
                categories.sort((a, b) => groups.indexOf(a.group) - groups.indexOf(b.group));
                if (!categories.length) {
                    d3.select('#chart').selectAll('*').remove();
                    return;
                }
                currentData = { title: currentActiveTab, categories: categories };
                createCoxcombChart(categories);
                // the chart fades its parts in: the report shows them at once (also for printing)
                d3.select('#chart').selectAll('*').interrupt().each(function () {
                    if (this.style.opacity !== '' && this.style.opacity !== '1') {
                        this.style.opacity = this.tagName === 'path' && this.parentNode.classList.contains('segment') ? '0.9' : '1';
                    }
                });
                // the chart has a fixed size: it follows the width of its panel
                const svg = d3.select('#chart svg');
                if (!svg.empty()) svg.attr('viewBox', '0 0 ' + svg.attr('width') + ' ' + svg.attr('height')).attr('preserveAspectRatio', 'xMidYMid meet');
            }

            // the overview as Graph (start) or as Table: both are kept up to date, the button shows one of them
            function switchOverviewView(view) {
                document.getElementById('chart').style.display = view === 'graph' ? '' : 'none';
                document.getElementById('overview-table-view').style.display = view === 'table' ? '' : 'none';
                document.querySelectorAll('.spr-view-toggle button').forEach(b => b.classList.toggle('active', b.getAttribute('data-view') === view));
            }

            function renderMetricsTable() {
                renderMetricsChart();
                const dataset = fullDeviceDatasetArray[currentSelectedIndex];
                const tbody = document.getElementById('overview-metrics-tbody');
                if (!dataset || !tbody) return;

                tbody.innerHTML = '';

                // the head of this table (the first table of a .spr-header-panel is the scope summary)
                const theadRow = tbody.closest('table').querySelector('thead tr');
                if (theadRow && theadRow.cells.length === 4) {
                    const th = document.createElement('th');
                    th.classList.add('num');
                    th.style.width = '120px';
                    th.textContent = 'Rule Calculation';
                    theadRow.appendChild(th);
                }

                let targetedSubSet = {};
                if (dataset['percentage'] && dataset['percentage'][currentActiveTab]) {
                    targetedSubSet = dataset['percentage'][currentActiveTab];
                }

                for (const displayName in targetedSubSet) {
                    if (!targetedSubSet.hasOwnProperty(displayName)) continue;

                    const matchedData = targetedSubSet[displayName];
                    let pctValue = 0;
                    let groupName = 'Security Profiles';

                    if (matchedData !== null && typeof matchedData === 'object') {
                        pctValue = matchedData['value'] ?? 0;
                        groupName = matchedData['group'] ?? groupName;
                    } else {
                        pctValue = matchedData || 0;
                    }

                    let explicitCalculationValue = 'N/A';

                    // 1. Wenn das Backend im Objekt bereits den 'calc'-String liefert, direkt verwenden:
                    if (matchedData !== null && typeof matchedData === 'object' && matchedData['calc']) {
                        explicitCalculationValue = matchedData['calc'];
                    }
                    // 2. Fallback für App-ID, User-ID, Service/Port falls kein 'calc' direkt greifbar ist:
                    else if (displayName === 'App-ID' || displayName === 'User-ID' || displayName === 'Service/Port') {
                        let staticKey = 'service port';
                        if (displayName === 'App-ID') staticKey = 'app id';
                        if (displayName === 'User-ID') staticKey = 'user id';

                        const passedRules = dataset[staticKey] || 0;
                        const totalRules = dataset['security rules allow enabled'] || 0;
                        explicitCalculationValue = `${passedRules}/${totalRules}`;
                    }
                    /*
                    if (displayName === 'App-ID' || displayName === 'User-ID' || displayName === 'Service/Port') {
                        let staticKey = 'service port';
                        if (displayName === 'App-ID') staticKey = 'app id';
                        if (displayName === 'User-ID') staticKey = 'user id';

                        const totalRules = dataset[staticKey] || dataset[staticKey.toUpperCase()] || 0;
                        const matchingRules = Math.round((pctValue / 100) * totalRules);

                        explicitCalculationValue = `${matchingRules}/${totalRules}`;
                    }*/
                    else {
                        let baseKey = displayName.toLowerCase()
                            .replace('virusandwildfire analysis ', 'avwf ')
                            .replace('wildfire analysis ', 'wf ')
                            .replace('antivirus ', 'av ')
                            .replace('anti-spyware ', 'as ')
                            .replace('vulnerability ', 'vp ')
                            .replace('file blocking ', 'fb ')
                            .replace('data filtering', 'data')
                            .replace('url filtering profiles', 'url-site-access')
                            .replace('credential theft prevention', 'url-credential')
                            .replace('url inline ml', 'url-mica-engine')
                            .replace('inline ml', 'mica-engine')
                            .replace('dns list', 'dns-list')
                            .replace('dns security', 'dns-security')
                            .replace('advanced dns security', 'adns-security')
                            .replace('profiles', '')
                            .replace('/', ' ')
                            .trim();

                        if (baseKey === 'logging') baseKey = 'log at end';
                        if (baseKey === 'log forwarding') baseKey = 'log prof set';

                        if (`${baseKey} calc` in dataset) {
                            explicitCalculationValue = dataset[`${baseKey} calc`];
                        } else if (baseKey.startsWith('avwf ') || baseKey.startsWith('wf ') || baseKey.startsWith('av ') || baseKey.startsWith('as ') || baseKey.startsWith('vp ')) {
                            const keyParts = baseKey.split(' ');
                            const calcLookupKey = `${keyParts[0]} ${currentActiveTab} ${keyParts.slice(1).join(' ')} calc`;
                            explicitCalculationValue = dataset[calcLookupKey] || 'N/A';
                        } else {
                            const calcLookupKey = `${baseKey} ${currentActiveTab} calc`;
                            explicitCalculationValue = dataset[calcLookupKey] || 'N/A';
                        }
                    }

                    let barStatusClass = '';
                    if (parseInt(pctValue) === 0) barStatusClass = 'critical';
                    else if (parseInt(pctValue) < 70) barStatusClass = 'low';

                    const row = document.createElement('tr');

                    row.innerHTML = `
                        <td style="color: var(--muted); font-size: 12px; font-weight: 500;">${escapeHtml(groupName)}</td>
                        <td><strong>${escapeHtml(displayName)}</strong></td>
                        <td class="num"><strong>${pctValue}%</strong></td>
                        <td style="white-space: normal; width: 180px;">
                            <div class="progress-container">
                                <div class="progress-bar"></div>
                            </div>
                        </td>
                        <td class="num" style="font-weight: 600; font-variant-numeric: tabular-nums; color: #0f172a; font-size: 13px;">
                            ${escapeHtml(explicitCalculationValue)}
                        </td>
                    `;

                    const progressBar = row.querySelector('.progress-bar');
                    if (progressBar) {
                        progressBar.style.width = pctValue + '%';
                        if (barStatusClass) progressBar.classList.add(barStatusClass);
                    }

                    tbody.appendChild(row);
                }
            }

            function updateDOMTextContent(elementId, clearTextString) {
                const elementRef = document.getElementById(elementId);
                if (elementRef) elementRef.textContent = clearTextString;
            }

            function formatNumberWithCommas(rawNum) {
                return Number(rawNum).toLocaleString('en-US');
            }

            function escapeHtml(str) {
                return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
            }

            window.addEventListener('DOMContentLoaded', () => {
                const selectorEl = document.getElementById('deviceSelector');
                if (selectorEl) {
                    currentSelectedIndex = parseInt(selectorEl.value) || 0;
                }
                renderMetricsTable();
                updatePillMatrices();
                renderDetailedSectionsLayouts();
            });
        </script>

        </body>
        </html>
        <?php

        file_put_contents($filename, ob_get_clean());

        return TRUE;
    },
    'args' => array(
        'filename' => array('type' => 'string', 'default' => '*nodefault*')
    )
);


SecurityProfileCallContext::$supportedActions['custom-url-category-add-ending-token'] = array(
    'name' => 'custom-url-category-add-ending-token',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if( get_class( $object) !== "customURLProfile")
            return null;

        $newToken = $context->arguments['endingtoken'];

        if( strpos( $newToken, "$$" ) !== FALSE )
            $newToken = str_replace( "$$", "/", $newToken );

        $tokenArray = array( '.', '/', '?', '&', '=', ';', '+', '*', '/*' );

        if( !in_array( $newToken, $tokenArray ) )
        {
            PH::print_stdout(  "skipped! Token: ".$newToken." is not supported. supported endingTokens: ".implode( ",",$tokenArray) );
            return null;
        }

        foreach( $object->getmembers() as $member )
        {
            PH::print_stdout(  "        - " . $member );
            PH::$JSON_TMP['sub']['object'][$object->name()]['members'][] = $member;

            $skiptokenArray = array( '*' );

            $lastChar = substr($member, -1);
            $lasttwoChar = substr($member, -2);
            if( in_array( $lastChar, $tokenArray ) && $newToken != "*" )
                PH::print_stdout(  $context->padding."skipped! endingToken already available: '".$lastChar."'" );
            elseif( $lastChar == $newToken || $lasttwoChar == $newToken )
                PH::print_stdout(  $context->padding."skipped! endingToken already available: '".$member."'" );
            elseif( in_array( $lastChar, $skiptokenArray ) )
            {
                if( $lasttwoChar == "/*" )
                    PH::print_stdout(  $context->padding."skipped! following token available at lastChar: '".$lasttwoChar."'" );
                else
                {
                    PH::print_stdout(  $context->padding."something needs to be done before: '".$lastChar."'" );
                    $member2 = str_replace( "*", "/*", $member );
                    $object->addMember( $member2 );
                    $object->deleteMember( $member );

                    if( $context->isAPI )
                        $object->API_sync();
                }
            }
            else
            {
                if( $newToken == "*" and $lastChar !== "/" )
                {
                    PH::print_stdout(  $context->padding."skipped! as token: '".$newToken."' - lastchar must be '/' - but this is available: '".$lastChar."'" );
                    continue;
                }

                $object->addMember( $member.$newToken );
                $object->deleteMember( $member );

                if( $context->isAPI )
                    $object->API_sync();
            }
        }
    },
    'args' => array('endingtoken' =>
        array('type' => 'string', 'default' => '/',
            'help' =>
                "supported ending token: '.', '/', '?', '&', '=', ';', '+', '*', '/*' - please be aware for '/*' please use '$$*'\n\n".
                "'actions=custom-url-category-add-ending-token:/' is the default value, it can NOT be run directly\n".
                "please use: 'actions=custom-url-category-add-ending-token' to avoid problems like: '**ERROR** unsupported Action:\"\"'"

        )
    )
);

SecurityProfileCallContext::$supportedActions['custom-url-category-remove-ending-token'] = array(
    'name' => 'custom-url-category-remove-ending-token',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if( get_class( $object) !== "customURLProfile")
            return null;

        $newToken = $context->arguments['endingtoken'];

        if( strpos( $newToken, "$$" ) !== FALSE )
            $newToken = str_replace( "$$", "/", $newToken );

        $tokenArray = array( '.', '/', '?', '&', '=', ';', '+', '*', '/*' );

        if( !in_array( $newToken, $tokenArray ) )
        {
            PH::print_stdout(  "skipped! Token: ".$newToken." is not supported. supported endingTokens: ".implode( ",",$tokenArray) );
            return null;
        }

        foreach( $object->getmembers() as $member )
        {
            PH::print_stdout(  "        - " . $member );
            PH::$JSON_TMP['sub']['object'][$object->name()]['members'][] = $member;

            $lastChar = substr($member, -1);
            if( in_array( $lastChar, $tokenArray ) )
            {
                $tmp = rtrim($member, $lastChar);
                $object->addMember( $tmp );
                $object->deleteMember( $member );

                if( $context->isAPI )
                    $object->API_sync();
            }
        }
    },
    'args' => array('endingtoken' =>
        array('type' => 'string', 'default' => '/',
            'help' =>
                "supported ending token: '.', '/', '?', '&', '=', ';', '+', '*', '/*' - please be aware for '/*' please use '$$*'\n\n".
                "'actions=custom-url-category-add-ending-token:/' is the default value, it can NOT be run directly\n".
                "please use: 'actions=custom-url-category-add-ending-token' to avoid problems like: '**ERROR** unsupported Action:\"\"'"

        )
    )
);

SecurityProfileCallContext::$supportedActions['custom-url-category-fix-leading-dot'] = array(
    'name' => 'custom-url-category-fix-leading-dot',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if( get_class( $object) !== "customURLProfile")
            return null;

        foreach( $object->getmembers() as $member )
        {
            PH::print_stdout(  "        - " . $member );
            PH::$JSON_TMP['sub']['object'][$object->name()]['members'][] = $member;


            $fristChar = substr($member, 0, 1);
            if( $fristChar === "." )
            {
                PH::print_stdout(  "following token available at firstChar: '".$fristChar."' adding '*' at beginning" );
                $object->addMember( "*".$member );
                $object->deleteMember( $member );

                if( $context->isAPI )
                    $object->API_sync();
            }
        }
    }
);

/**
 * the entries of the actions custom-url-category-add-member / -remove-member: argument 'members' (separated by '|') and /
 * or 'file' (one entry per line, '#' comments) - normalized as PAN-OS keeps them (customURLProfile::normalizeEntry)
 * $repeated: the entries that are more than once in members / file, as written there (one per repetition)
 */
function customUrlCategoryEntries( SecurityProfileCallContext $context, ?array &$repeated = null ): array
{
    static $cache = array();
    $members = (string)$context->arguments['members'];
    $file = (string)$context->arguments['file'];
    $key = $members . "\n" . $file;
    if( isset( $cache[$key] ) )
    {
        $repeated = $cache[$key]['repeated'];
        return $cache[$key]['entries'];
    }
    $repeated = array();
    $raw = array();
    if( $members !== '' && $members !== '*none*' )
        $raw = array_merge( $raw, explode( '|', $members ) );
    if( $file !== '' && $file !== '*none*' )
    {
        if( !is_file( $file ) || !is_readable( $file ) )
            derr( "custom-url-category: file '" . $file . "' not readable", null, FALSE );
        $raw = array_merge( $raw, preg_split( '/\r\n|\r|\n/', (string)file_get_contents( $file ) ) );
    }
    $out = array();
    foreach( $raw as $line )
    {
        $line = trim( $line );
        if( $line === '' || $line[0] === '#' )
            continue;
        $e = customURLProfile::normalizeEntry( $line );
        if( $e === null )
        {
            PH::print_stdout( $context->padding . " * skipped, not a URL entry: '" . $line . "'" );
            continue;
        }
        if( isset( $out[$e] ) )
            $repeated[] = array( 'entry' => $e, 'input' => $line );
        $out[$e] = $e;
    }
    if( $out === array() )
        derr( "custom-url-category: no entries - members=<a.example.com|b.example.com/path> and / or file=<one entry per line>", null, FALSE );
    $cache[$key] = array( 'entries' => array_values( $out ), 'repeated' => $repeated );
    return $cache[$key]['entries'];
}

SecurityProfileCallContext::$supportedActions['custom-url-category-add-member'] = array(
    'name' => 'custom-url-category-add-member',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;
        if( get_class( $object ) !== "customURLProfile" )
            return null;
        if( $object->categoryType() !== 'URL List' )
        {
            PH::print_stdout( $context->padding . " * skipped: type '" . $object->categoryType() . "' (entries can be added to a URL List only)" );
            return null;
        }
        $added = array();
        $existing = array();
        $repeated = array();
        foreach( customUrlCategoryEntries( $context, $repeated ) as $e )
            if( $object->addMember( $e ) )
                $added[] = $e;
            else
                $existing[] = $e;
        foreach( $added as $e )
            PH::print_stdout( $context->padding . " - added: " . $e );
        foreach( $existing as $e )
            PH::print_stdout( $context->padding . " - duplicate, not added: " . $e . " (already in the category)" );
        foreach( $repeated as $d )
            PH::print_stdout( $context->padding . " - duplicate, not added: " . $d['entry'] . " (more than once in the input" . ( $d['input'] !== $d['entry'] ? ": '" . $d['input'] . "'" : "" ) . ")" );
        PH::print_stdout( $context->padding . " * " . count( $added ) . " added, " . ( count( $existing ) + count( $repeated ) ) . " duplicate(s) not added, " . count( $object->getmembers() ) . " entries" );
        PH::$JSON_TMP['sub']['object'][$object->name()]['added'] = $added;
        PH::$JSON_TMP['sub']['object'][$object->name()]['duplicates'] = array( 'in_category' => $existing, 'in_input' => array_column( $repeated, 'entry' ) );
        if( count( $added ) > 0 && $context->isAPI )
            $object->API_sync();
    },
    'args' => array(
        'members' => array( 'type' => 'string', 'default' => '*none*',
            'help' => "entries separated by '|', e.g. 'www.example.com|*.example.org//path' - in an action argument '/' is written '//' and ':' is not possible (no http://; in the file both are fine)" ),
        'file' => array( 'type' => 'string', 'default' => '*none*',
            'help' => "file with one entry per line ('#' comments; http:// / https:// are removed, the host in lower case) - relative to the working folder, or '/' written as '//'" ),
    ),
    'help' => "adds entries to custom URL categories of type URL List (offline XML, api:// firewall / Panorama, scm-api:// SCM directly: PUT of the category; or in=scm-export:// then type=scm-xml-to-change / scm-change with dry-run)\n" .
        "e.g. 'actions=custom-url-category-add-member:www.example.com|*.example.org' or 'actions=custom-url-category-add-member:*none*,urls.txt' with 'filter=(name eq My-Category)';\n" .
        "only categories of type URL List (Category Match: skipped); api:// sends the changed category (commit separately)",
);

SecurityProfileCallContext::$supportedActions['custom-url-category-remove-member'] = array(
    'name' => 'custom-url-category-remove-member',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;
        if( get_class( $object ) !== "customURLProfile" )
            return null;
        $removed = array();
        foreach( customUrlCategoryEntries( $context ) as $e )
            if( $object->deleteMember( $e ) )
                $removed[] = $e;
        foreach( $removed as $e )
            PH::print_stdout( $context->padding . " - removed: " . $e );
        PH::print_stdout( $context->padding . " * " . count( $removed ) . " removed, " . count( $object->getmembers() ) . " entries" );
        PH::$JSON_TMP['sub']['object'][$object->name()]['removed'] = $removed;
        if( count( $removed ) > 0 && $context->isAPI )
            $object->API_sync();
    },
    'args' => array(
        'members' => array( 'type' => 'string', 'default' => '*none*', 'help' => "entries separated by '|' (normalized like custom-url-category-add-member)" ),
        'file' => array( 'type' => 'string', 'default' => '*none*', 'help' => "file with one entry per line ('#' comments)" ),
    ),
    'help' => "removes entries from custom URL categories (offline XML, api:// firewall / Panorama, scm-api:// SCM directly; or in=scm-export:// then type=scm-xml-to-change / scm-change)",
);

SecurityProfileCallContext::$supportedActions['virus.decoder.best-practice-set'] = array(
    'name' => 'virus.decoder.best-practice-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "AntiVirusProfile")
            return null;

        $object->av_decoder_BestPracticeSet();
    }
);

SecurityProfileCallContext::$supportedActions['virus.inline-ml.best-practice-set'] = array(
    'name' => 'virus.inline-ml.best-practice-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "AntiVirusProfile")
            return null;

        $object->av_inlineML_BestPracticeSet();
    }
);

SecurityProfileCallContext::$supportedActions['virus.best-practice-set'] = array(
    'name' => 'virus.best-practice-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if( get_class( $object) !== "AntiVirusProfile")
            return null;

        $object->av_decoder_BestPracticeSet();
        ////////////////////////////////////////////
        #$f = SecurityProfileCallContext::$supportedActions['virus.decoder.best-practice-set']['MainFunction'];
        #$f($context);

        $object->av_inlineML_BestPracticeSet();
        ////////////////////////////////////////////
        #$f = SecurityProfileCallContext::$supportedActions['virus.inline-ml.best-practice-set']['MainFunction'];
        #$f($context);


        if( $context->isAPI )
        {
            $object->API_sync();
        }

    },
);

SecurityProfileCallContext::$supportedActions['virus.decoder.alert-only-set'] = array(
    'name' => 'virus.decoder.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "AntiVirusProfile" && get_class( $object) !== "VirusAndWildfireProfile" )
            return null;

        $object->av_decoder_AlertOnlySet();
    }
);

SecurityProfileCallContext::$supportedActions['virus.inline-ml.alert-only-set'] = array(
    'name' => 'virus.inline-ml.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context)
    {
        $object = $context->object;

        if (get_class($object) !== "AntiVirusProfile" && get_class( $object) !== "VirusAndWildfireProfile" )
            return null;

        // AntiVirusProfile uses only sp_action_virus: wf_inlineML_AlertOnlySet() is not available there
        if( get_class($object) === "AntiVirusProfile" )
            $object->av_inlineML_AlertOnlySet();
        else
            $object->wf_inlineML_AlertOnlySet();

        if( $context->isAPI )
            $object->API_sync();
    }
);

SecurityProfileCallContext::$supportedActions['virus.alert-only-set'] = array(
    'name' => 'virus.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        // SCM: the antivirus part of a combined antivirus and WildFire profile as well (securityprofiletype=virus reaches
        // these profiles; the WildFire part is done by wildfire.alert-only-set)
        if( get_class( $object) !== "AntiVirusProfile" && get_class( $object) !== "VirusAndWildfireProfile" )
            return null;

        $object->av_decoder_AlertOnlySet();
        ///////////////////////////////////////////////////////////////
        #$f = SecurityProfileCallContext::$supportedActions['virus.decoder.alert-only-set']['MainFunction'];
        #$f($context);


        $object->av_inlineML_AlertOnlySet();
        ///////////////////////////////////////////////////////////////
        #$f = SecurityProfileCallContext::$supportedActions['virus.inline-ml.alert-only-set']['MainFunction'];
        #$f($context);


        if( $context->isAPI )
            $object->API_sync();

    },
);

SecurityProfileCallContext::$supportedActions['spyware.inline-ml.best-practice-set'] = array(
    'name' => 'spyware.inline-ml.best-practice-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "AntiSpywareProfile")
            return null;

        $object->inlineML_BestPracticeSet();

        if( $context->isAPI )
            $object->API_sync();
    }
);

SecurityProfileCallContext::$supportedActions['spyware.rules.best-practice-set'] = array(
    'name' => 'spyware.rules.best-practice-set',
    'MainFunction' => function (SecurityProfileCallContext $context)
    {
        $object = $context->object;

        if (get_class($object) !== "AntiSpywareProfile")
            return null;

        $object->rules_BestPracticeSet();

        if( $context->isAPI )
            $object->API_sync();
    }
);

SecurityProfileCallContext::$supportedActions['spyware.dns.best-practice-set'] = array(
    'name' => 'spyware.dns.best-practice-set',
    'MainFunction' => function (SecurityProfileCallContext $context)
    {
        $object = $context->object;

        if (get_class($object) !== "AntiSpywareProfile" && get_class($object) !== "DNSSecurityProfile")
            return null;

        $rootObject = PH::findRootObjectOrDie($context->object->owner->owner);
        if ( get_class($object) == "AntiSpywareProfile" && $rootObject->isBuckbeak() )
            return null;

        $hasDNSlicense = $context->arguments['has-DNS-license'];

        $object->dns_BestPracticeSet( $hasDNSlicense );

        if( $context->isAPI )
            $object->API_sync();
    },
    'args' => array('has-DNS-license' =>
        array('type' => 'bool', 'default' => 'true',
            'help' => "[has-DNS-license] 'spyware.best-practice-set:FALSE' - define correct AS Profile setting if License is NOT available"
        )
    )
);

SecurityProfileCallContext::$supportedActions['spyware.botnet.best-practice-set'] = array(
    'name' => 'spyware.botnet.best-practice-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "AntiSpywareProfile" && get_class($object) !== "DNSSecurityProfile")
            return null;

        $rootObject = PH::findRootObjectOrDie($context->object->owner->owner);
        if ( get_class($object) == "AntiSpywareProfile" && $rootObject->isBuckbeak() )
            return null;

        $hasDNSlicense = $context->arguments['has-DNS-license'];

        $object->botnet_BestPracticeSet( $hasDNSlicense );

        if( $context->isAPI )
            $object->API_sync();
    },
    'args' => array('has-DNS-license' =>
        array('type' => 'bool', 'default' => 'true',
            'help' => "[has-DNS-license] 'spyware.best-practice-set:FALSE' - define correct AS Profile setting if License is NOT available"
        )
    )
);

SecurityProfileCallContext::$supportedActions['spyware.best-practice-set'] = array(
    'name' => 'spyware.best-practice-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "AntiSpywareProfile")
            return null;

        $object->inlineML_BestPracticeSet();
        ////////////////////////////////////////
        //inline
        #$f = SecurityProfileCallContext::$supportedActions['spyware.inline-ml.best-practice-set']['MainFunction'];
        #$f($context);

        $object->rules_BestPracticeSet();
        ////////////////////////////////////////
        //rules
        #$f = SecurityProfileCallContext::$supportedActions['spyware.rules.best-practice-set']['MainFunction'];
        #$f($context);

        $object->dns_BestPracticeSet();
        ////////////////////////////////////////
        //dns
        #$f = SecurityProfileCallContext::$supportedActions['spyware.dns.best-practice-set']['MainFunction'];
        #$f($context);

        $object->botnet_BestPracticeSet();
        ////////////////////////////////////////
        //botnet
        #$f = SecurityProfileCallContext::$supportedActions['spyware.botnet.best-practice-set']['MainFunction'];
        #$f($context);

        if( $context->isAPI )
            $object->API_sync();
    },
    'args' => array('has-DNS-license' =>
        array('type' => 'bool', 'default' => 'true',
            'help' => "[has-DNS-license] 'spyware.best-practice-set:FALSE' - define correct AS Profile setting if License is NOT available"
        )
    )
);
SecurityProfileCallContext::$supportedActions['dns-security.best-practice-set'] = array(
    'name' => 'dns-security.best-practice-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "DNSSecurityProfile")
            return null;


        $object->dns_BestPracticeSet();
        ////////////////////////////////////////
        //dns
        #$f = SecurityProfileCallContext::$supportedActions['spyware.dns.best-practice-set']['MainFunction'];
        #$f($context);

        $object->botnet_BestPracticeSet();
        ////////////////////////////////////////
        //botnet
        #$f = SecurityProfileCallContext::$supportedActions['spyware.botnet.best-practice-set']['MainFunction'];
        #$f($context);


        if( $context->isAPI )
            $object->API_sync();
    },
    'args' => array('has-DNS-license' =>
        array('type' => 'bool', 'default' => 'true',
            'help' => "[has-DNS-license] 'dns-security.best-practice-set:FALSE' - define correct AS Profile setting if License is NOT available"
        )
    )
);
SecurityProfileCallContext::$supportedActions['spyware.inline-ml.alert-only-set'] = array(
    'name' => 'spyware.inline-ml.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context )
    {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;

        if (get_class($object) !== "AntiSpywareProfile")
        {
            PH::print_stdout("skipped");
            return null;
        }

        $object->inlineML_AlertOnlySet();

        if( $context->isAPI )
            $object->API_sync();
    }
);

SecurityProfileCallContext::$supportedActions['spyware.rules.alert-only-set'] = array(
    'name' => 'spyware.rules.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context )
    {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;

        if (get_class($object) !== "AntiSpywareProfile")
        {
            PH::print_stdout("skipped");
            return null;
        }

        $object->rules_AlertOnlySet();

        if( $context->isAPI )
            $object->API_sync();
    }
);

SecurityProfileCallContext::$supportedActions['spyware.dns.alert-only-set'] = array(
    'name' => 'spyware.dns.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context )
    {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;

        if (get_class($object) !== "AntiSpywareProfile" && get_class($object) !== "DNSSecurityProfile")
        {
            PH::print_stdout("skipped");
            return null;
        }

        $rootObject = PH::findRootObjectOrDie($context->object->owner->owner);
        if ( get_class($object) == "AntiSpywareProfile" && $rootObject->isBuckbeak() )
            return null;

        $hasDNSlicense = $context->arguments['has-DNS-license'];
        $object->dns_AlertOnlySet( $hasDNSlicense );

        if( $context->isAPI )
            $object->API_sync();
    },
    'args' => array('has-DNS-license' =>
        array('type' => 'bool', 'default' => 'true',
            'help' => "[has-DNS-license] 'spyware.best-practice-set:FALSE' - define correct AS Profile setting if License is NOT available"
        )
    )
);

SecurityProfileCallContext::$supportedActions['spyware.botnet.alert-only-set'] = array(
    'name' => 'spyware.botnet.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context )
    {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;

        if (get_class($object) !== "AntiSpywareProfile" && get_class($object) !== "DNSSecurityProfile")
        {
            PH::print_stdout("skipped");
            return null;
        }

        $rootObject = PH::findRootObjectOrDie($context->object->owner->owner);
        if ( get_class($object) == "AntiSpywareProfile" && $rootObject->isBuckbeak() )
            return null;

        $hasDNSlicense = $context->arguments['has-DNS-license'];

        $object->botnet_AlertOnlySet( $hasDNSlicense);

        if( $context->isAPI )
            $object->API_sync();
    },
    'args' => array('has-DNS-license' =>
        array('type' => 'bool', 'default' => 'true',
            'help' => "[has-DNS-license] 'spyware.best-practice-set:FALSE' - define correct AS Profile setting if License is NOT available"
        )
    )
);

SecurityProfileCallContext::$supportedActions['spyware.alert-only-set'] = array(
    'name' => 'spyware.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;

        if (get_class($object) !== "AntiSpywareProfile")
        {
            PH::print_stdout("skipped");
            return null;
        }

        $object->inlineML_AlertOnlySet();
        /////////////////////////////////////////////////////////
        /// InlineML
        #$f = SecurityProfileCallContext::$supportedActions['spyware.inline-ml.alert-only-set']['MainFunction'];
        #$f($context);


        $object->rules_AlertOnlySet();
        /////////////////////////////////////////////////////////
        /// Rules
        #$f = SecurityProfileCallContext::$supportedActions['spyware.rules.alert-only-set']['MainFunction'];
        #$f($context);


        $object->dns_AlertOnlySet();
        /////////////////////////////////////////////////////////
        #$f = SecurityProfileCallContext::$supportedActions['spyware.dns.alert-only-set']['MainFunction'];
        #$f($context);


        $object->botnet_AlertOnlySet();
        /////////////////////////////////////////////////////////
        #$f = SecurityProfileCallContext::$supportedActions['spyware.botnet.alert-only-set']['MainFunction'];
        #$f($context );


        if( $context->isAPI )
            $object->API_sync();
    },
    'args' => array('has-DNS-license' =>
        array('type' => 'bool', 'default' => 'true',
            'help' => "[has-DNS-license] 'spyware.alert-only-set:FALSE' - define correct AS Profile setting if License is NOT available"
        )
    )
);
SecurityProfileCallContext::$supportedActions['dns-security.alert-only-set'] = array(
    'name' => 'dns-security.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        /** @var DNSSecurityProfile $object */
        $object = $context->object;

        if (get_class($object) !== "DNSSecurityProfile")
        {
            PH::print_stdout("skipped");
            return null;
        }


        $object->dns_AlertOnlySet();
        /////////////////////////////////////////////////////////
        #$f = SecurityProfileCallContext::$supportedActions['spyware.dns.alert-only-set']['MainFunction'];
        #$f($context);

        $object->botnet_AlertOnlySet();
        /////////////////////////////////////////////////////////
        #$f = SecurityProfileCallContext::$supportedActions['spyware.botnet.alert-only-set']['MainFunction'];
        #$f($context );


        if( $context->isAPI )
            $object->API_sync();
    },
    'args' => array('has-DNS-license' =>
        array('type' => 'bool', 'default' => 'true',
            'help' => "[has-DNS-license] 'dns-security.alert-only-set:FALSE' - define correct DNSSecurity Profile setting if License is NOT available"
        )
    )
);
SecurityProfileCallContext::$supportedActions['vulnerability.inline-ml.best-practice-set'] = array(
    'name' => 'vulnerability.inline-ml.best-practice-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "VulnerabilityProfile")
            return null;

        $object->inlineML_BestPracticeSet();

        if( $context->isAPI )
            $object->API_sync();
    }
);
SecurityProfileCallContext::$supportedActions['vulnerability.rules.best-practice-set'] = array(
    'name' => 'vulnerability.rules.best-practice-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "VulnerabilityProfile")
            return null;

        $object->rules_BestPracticeSet();

        if( $context->isAPI )
            $object->API_sync();
    }
);
SecurityProfileCallContext::$supportedActions['vulnerability.best-practice-set'] = array(
    'name' => 'vulnerability.best-practice-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "VulnerabilityProfile")
            return null;

        $sendAPI = false;
        $object->inlineML_BestPracticeSet();
        //////////////////////////////////////////////////////////////////
        /// inline
        #$f = SecurityProfileCallContext::$supportedActions['vulnerability.inline-ml.best-practice-set']['MainFunction'];
        #$f($context);

        $object->rules_BestPracticeSet();
        //////////////////////////////////////////////////////////////////
        /// rules
        #$f = SecurityProfileCallContext::$supportedActions['vulnerability.rules.best-practice-set']['MainFunction'];
        #$f($context);

        if( $context->isAPI )
            $object->API_sync();
    },
);


SecurityProfileCallContext::$supportedActions['vulnerability.inline-ml.alert-only-set'] = array(
    'name' => 'vulnerability.inline-ml.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context )
    {
        $object = $context->object;

        if (get_class($object) !== "VulnerabilityProfile")
            return null;

        $sendAPI = false;
        $object->inlineML_AlertOnlySet( $sendAPI);

        if( $sendAPI && $context->isAPI )
            $object->API_sync();
    }
);


SecurityProfileCallContext::$supportedActions['vulnerability.rules.alert-only-set'] = array(
    'name' => 'vulnerability.rules.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context)
    {
        /** @var VulnerabilityProfile $object */
        $object = $context->object;

        if (get_class($object) !== "VulnerabilityProfile")
            return null;

        $sendAPI = false;
        $object->rules_AlertOnlySet( $sendAPI);

        if( $sendAPI && $context->isAPI )
            $object->API_sync();
    }
);

SecurityProfileCallContext::$supportedActions['vulnerability.alert-only-set'] = array(
    'name' => 'vulnerability.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "VulnerabilityProfile")
            return null;

        $sendAPI1 = false;
        $object->inlineML_AlertOnlySet( $sendAPI1);
        ///////////////////////////////////////////////////////////////////////////////////////
        /// InlineML
        #$f = SecurityProfileCallContext::$supportedActions['vulnerability.inline-ml.alert-only-set']['MainFunction'];
        #$f($context );


        $sendAPI2 = false;
        $object->rules_AlertOnlySet( $sendAPI2);
        ///////////////////////////////////////////////////////////////////////////////////////
        /// rules
        #$f = SecurityProfileCallContext::$supportedActions['vulnerability.rules.alert-only-set']['MainFunction'];
        #$f($context );


        //if( $sendAPI && $context->isAPI )
        if( $context->isAPI )
            $object->API_sync();
    },
);

SecurityProfileCallContext::$supportedActions['wildfire.inline-ml.alert-only-set'] = array(
    'name' => 'wildfire.inline-ml.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context )
    {
        $object = $context->object;

        if (get_class($object) !== "WildfireProfile" && get_class( $object) !== "VirusAndWildfireProfile" )
            return null;

        $object->wf_inlineML_AlertOnlySet();

        if( $context->isAPI )
            $object->API_sync();
    }
);

SecurityProfileCallContext::$supportedActions['wildfire.rules.alert-only-set'] = array(
    'name' => 'wildfire.rules.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context )
    {
        /** @var WildfireProfile $object */
        $object = $context->object;

        if (get_class($object) !== "WildfireProfile" && get_class( $object) !== "VirusAndWildfireProfile" )
        {
            PH::print_stdout("skipped");
            return null;
        }

        $add_WF_alert = true;
        $object->wf_rules_AlertOnlySet( $add_WF_alert);

        if( $add_WF_alert && $context->isAPI )
            $object->API_sync();
    }
);

SecurityProfileCallContext::$supportedActions['wildfire.alert-only-set'] = array(
    'name' => 'wildfire.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context)
    {
        $object = $context->object;

        // SCM: the WildFire part of a combined antivirus and WildFire profile as well
        if (get_class($object) !== "WildfireProfile" && get_class( $object) !== "VirusAndWildfireProfile" )
            return null;

        $object->wf_inlineML_AlertOnlySet();
        ///////////////////////////////////////////////////////////////////////////////////////
        /// InlineML
        #$f = SecurityProfileCallContext::$supportedActions['wildfire.inline-ml.alert-only-set']['MainFunction'];
        #$f($context );

        $add_WF_alert = true;
        $object->wf_rules_AlertOnlySet( $add_WF_alert);
        //if $add_WF_alert is false -> NO API needed
        ///////////////////////////////////////////////////////////////////////////////////////
        /// Rules
        #$f = SecurityProfileCallContext::$supportedActions['wildfire.rules.alert-only-set']['MainFunction'];
        #$f($context );


        if( $context->isAPI )
            $object->API_sync();
    }
);

SecurityProfileCallContext::$supportedActions['wildfire.inline-ml.best-practice-set'] = array(
    'name' => 'wildfire.inline-ml.best-practice-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "WildfireProfile" && get_class( $object) !== "VirusAndWildfireProfile" )
            return null;

        $object->wf_inlineML_BestPracticeSet();

        if( $context->isAPI )
            $object->API_sync();
    }
);
SecurityProfileCallContext::$supportedActions['wildfire.best-practice-set'] = array(
    'name' => 'wildfire.best-practice-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "WildfireProfile")
            return null;

        $object->wf_inlineML_BestPracticeSet();
        //////////////////////////////////////////////////////////////////////
        /// inline
        #$f = SecurityProfileCallContext::$supportedActions['wildfire.inline-ml.best-practice-set']['MainFunction'];
        #$f($context );

        if( $context->isAPI )
            $object->API_sync();
    },
);

SecurityProfileCallContext::$supportedActions['virus-and-wildfire.alert-only-set'] = array(
    'name' => 'virus-and-wildfire.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if( get_class( $object) !== "VirusAndWildfireProfile")
            return null;

        $object->av_decoder_AlertOnlySet();
        ///////////////////////////////////////////////////////////////
        #$f = SecurityProfileCallContext::$supportedActions['virus.decoder.alert-only-set']['MainFunction'];
        #$f($context);

        $object->av_inlineML_AlertOnlySet();
        ///////////////////////////////////////////////////////////////
        #$f = SecurityProfileCallContext::$supportedActions['virus.inline-ml.alert-only-set']['MainFunction'];
        #$f($context);

        $object->wf_inlineML_AlertOnlySet();
        ///////////////////////////////////////////////////////////////////////////////////////
        /// InlineML
        #$f = SecurityProfileCallContext::$supportedActions['wildfire.inline-ml.alert-only-set']['MainFunction'];
        #$f($context );

        // add a WildFire rule (public cloud, both directions, any) if no rule covers it - as wildfire.alert-only-set
        $add_WF_alert = true;
        $object->wf_rules_AlertOnlySet($add_WF_alert);
        ///////////////////////////////////////////////////////////////////////////////////////
        /// Rules
        #$f = SecurityProfileCallContext::$supportedActions['wildfire.rules.alert-only-set']['MainFunction'];
        #$f($context );

        #if( $context->isAPI )
        #    $object->API_sync();

    },
);
SecurityProfileCallContext::$supportedActions['virus-and-wildfire.best-practice-set'] = array(
    'name' => 'virus-and-wildfire.best-practice-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "VirusAndWildfireProfile")
            return null;

        //AV
        $object->av_decoder_BestPracticeSet();
        ////////////////////////////////////////////
        #$f = SecurityProfileCallContext::$supportedActions['virus.decoder.best-practice-set']['MainFunction'];
        #$f($context);

        $object->av_inlineML_BestPracticeSet();
        ////////////////////////////////////////////
        #$f = SecurityProfileCallContext::$supportedActions['virus.inline-ml.best-practice-set']['MainFunction'];
        #$f($context);

        $object->wf_inlineML_BestPracticeSet();
        //WF
        //////////////////////////////////////////////////////////////////////
        /// inline
        #$f = SecurityProfileCallContext::$supportedActions['wildfire.inline-ml.best-practice-set']['MainFunction'];
        #$f($context );

        if( $context->isAPI )
            $object->API_sync();
    },
);
SecurityProfileCallContext::$supportedActions['url.alert-only-set'] = array(
    'name' => 'url.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "URLProfile")
            return null;

        /////////////////
        $object->AlertOnlySet();


        if( $context->isAPI )
            $object->API_sync();
    },
);

SecurityProfileCallContext::$supportedActions['url.siteaccess.alert-only-set'] = array(
    'name' => 'url.siteaccess.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "URLProfile")
            return null;

        $object->url_siteaccess_set_alertonly();

        if( $context->isAPI )
            $object->API_sync();
    },
);

SecurityProfileCallContext::$supportedActions['url.credential-enforcement.alert-only-set'] = array(
    'name' => 'url.credential-enforcement.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "URLProfile")
            return null;

        $object->url_credential_set_alertonly();

        if( $context->isAPI )
        {
            $object->API_sync();
        }
    },
);

SecurityProfileCallContext::$supportedActions['url.credential-enforcement.mode.alert-only-set'] = array(
    'name' => 'url.credential-enforcement.mode.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "URLProfile")
            return null;

        $object->url_credential_mode_alertonly();

        if( $context->isAPI )
        {
            $object->API_sync();
        }
    },
);

SecurityProfileCallContext::$supportedActions['url.inline-ml.alert-only-set'] = array(
    'name' => 'url.inline-ml.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if (get_class($object) !== "URLProfile")
            return null;

        // what the BP JSON url -> mica-engine -> visibility asks for
        $object->url_inline_cat_setFromJSON( 'visibility' );

        if( $context->isAPI )
        {
            $object->API_sync();
        }
    },
);

SecurityProfileCallContext::$supportedActions['url.best-practice-set'] = array(
    'name' => 'url.best-practice-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        /** @var URLProfile $object */
        $object = $context->object;

        if (get_class($object) !== "URLProfile")
            return null;

        $object->BestPracticeSet();
        //call alert-only-set from above
        #$f = SecurityProfileCallContext::$supportedActions['url.alert-only-set']['MainFunction'];
        #$f($context);


        #$object->site_access_BestPracticeSet();


        if( $context->isAPI )
        {
            $object->API_sync();
        }
    },
);
SecurityProfileCallContext::$supportedActions['url.credential-enforcement.mode'] = array(
    'name' => 'url.credential-enforcement.mode',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;
        $modeToSet = $context->arguments['mode'];

        $modeArray = array("disabled", "ip-user","domain-credentials","group-mapping");
        if( !in_array($modeToSet, $modeArray) )
            derr( "mode $modeToSet is not a supported mode. supported: '".implode(",", $modeArray)."'", null, FALSE );

        if (get_class($object) !== "URLProfile")
            return null;

        #$modeToSet = "ip-user";

        $credentialEnforcement_Node = DH::findFirstElementOrCreate("credential-enforcement", $object->xmlroot);
        $mode_Node = DH::findFirstElementOrCreate("mode", $credentialEnforcement_Node);
        DH::clearDomNodeChilds($mode_Node);
        $modeToSet_Node = DH::findFirstElementOrCreate($modeToSet, $mode_Node);

        if( $modeToSet == "group-mapping" )
        {
            //<group-mapping>any</group-mapping>
            $modeToSet_Node->textContent = "any";
        }


        if( $context->isAPI )
            $object->api_sync();
    },
    'args' => array(
        'mode' => array('type' => 'string', 'default' => '*nodefault*',
            'help' => '"disabled", "ip-user","domain-credentials","group-mapping"'),
    ),
);
SecurityProfileCallContext::$supportedActions['url.credential-enforcement.log-severity'] = array(
    'name' => 'url.credential-enforcement.log-severity',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;
        $severityToSet = $context->arguments['severity'];;

        $severityArray = array("critical", "high","medium","low","informational");
        if( !in_array($severityToSet, $severityArray) )
            derr( "severity $severityToSet is not a supported mode. supported: '".implode(",", $severityArray)."'", null, FALSE );

        if (get_class($object) !== "URLProfile")
            return null;

        $credentialEnforcement_Node = DH::findFirstElementOrCreate("credential-enforcement", $object->xmlroot);
        $severity_Node = DH::findFirstElementOrCreate("log-severity", $credentialEnforcement_Node);
        $severity_Node->textContent = $severityToSet;

        if( $context->isAPI )
            $object->api_sync();
    },
    'args' => array(
        'severity' => array('type' => 'string', 'default' => '*nodefault*',
            'help' => '"critical", "high","medium","low","informational"'),
    ),
);

SecurityProfileCallContext::$supportedActions[] = array(
    'name' => 'move',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        if( ( $snippetReason = PH::moveSnippetSkipReason( $context->object, $context->arguments['location'] ) ) !== null )
        {
            PH::ACTIONstatus( $context, "SKIPPED", $snippetReason );
            return;
        }
        $object = $context->object;

        $localLocation = 'shared';

        if( !$object->owner->owner->isPanorama() && !$object->owner->owner->isFirewall() )
            $localLocation = $object->owner->owner->name();

        $targetLocation = $context->arguments['location'];
        $targetStore = null;

        if( $localLocation == $targetLocation )
        {
            $string = "because original and target destinations are the same: $targetLocation";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $rootObject = PH::findRootObjectOrDie($object->owner->owner);

        $spStore = get_class($object)."Store";
        if( $targetLocation == 'shared' )
        {
            $findSubSystem = $rootObject;

            $targetStore = $rootObject->$spStore;
        }
        else
        {
            $findSubSystem = $rootObject->findSubSystemByName($targetLocation);
            if( $findSubSystem === null )
                derr("cannot find VSYS/DG named '$targetLocation'");

            $targetStore = $findSubSystem->$spStore;
        }

        if( $localLocation == 'shared' )
        {
            $reflocations = $object->getReferencesLocation();

            foreach( $object->getReferences() as $ref )
            {
                if( PH::getLocationString($ref) != $targetLocation )
                {
                    $skipped = TRUE;
                    $locations = array();
                    //check if targetLocation is parent of reflocation
                    if( $findSubSystem->owner->isPanorama() )
                        $locations = $findSubSystem->childLocations(TRUE);
                    elseif( $findSubSystem->owner->isFirewall() )
                    {
                        $locations = array();
                        $skipped = TRUE;
                    }

                    foreach( $locations as $childloc )
                    {
                        if( PH::getLocationString($ref) == $childloc->name() )
                            $skipped = FALSE;
                    }

                    if( $skipped )
                    {
                        $string = "moving from SHARED to sub-level is NOT possible because of references";
                        PH::ACTIONstatus( $context, "SKIPPED", $string );
                        return;
                    }
                }
            }
        }

        if( $localLocation != 'shared' && $targetLocation != 'shared' )
        {
            if( $context->baseObject->isFirewall() )
            {
                $string = "moving between VSYS is not supported";
                PH::ACTIONstatus( $context, "SKIPPED", $string );
                return;
            }

            foreach( $object->getReferences() as $ref )
            {
                if( PH::getLocationString($ref) != $targetLocation )
                {
                    $skipped = TRUE;
                    //check if targetLocation is parent of reflocation
                    $locations = $findSubSystem->childLocations(TRUE);
                    foreach( $locations as $childloc )
                    {
                        if( PH::getLocationString($ref) == $childloc->name() )
                            $skipped = FALSE;
                    }

                    if( $skipped )
                    {
                        $string = "moving between 2 VSYS/DG is not possible because of references on higher DG level";
                        PH::ACTIONstatus( $context, "SKIPPED", $string );
                        return;
                    }
                }
            }
        }

        $conflictObject = $targetStore->find($object->name(), null, FALSE);
        if( $conflictObject === null )
        {
            $string = "moved, no conflict";
            PH::ACTIONlog( $context, $string );

            //Todo: update remove and add SP object
            if( $context->isAPI )
            {
                $oldXpath = $object->getXPath();
                $object->owner->API_removeSecurityProfile($object);
                $targetStore->API_addSecurityProfile($object);

                $object->API_sync();
                $context->connector->sendDeleteRequest($oldXpath);
            }
            else
            {
                $object->owner->removeSecurityProfile($object);
                $targetStore->addSecurityProfile($object);
            }
            return;
        }

        if( $context->arguments['mode'] == 'skipifconflict' )
        {
            $string = "there is an object with same name. Choose another mode to to resolve this conflict";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "there is a conflict with an object of same name";
        PH::ACTIONlog( $context, $string );

        if( $object->equals($conflictObject) )
        {
            $string = "Removed because target has same content";
            PH::ACTIONlog( $context, $string );
            $object->replaceMeGlobally($conflictObject);

            if( $context->isAPI )
                $object->owner->API_removeSecurityProfile($object);
            else
                $object->owner->removeSecurityProfile($object);
        }

    },
    'args' => array('location' => array('type' => 'string', 'default' => '*nodefault*'),
        'mode' => array('type' => 'string', 'default' => 'skipIfConflict', 'choices' => array('skipIfConflict', 'removeIfMatch'))
    ),
);

SecurityProfileCallContext::$supportedActions['file-blocking.rules.alert-only-set'] = array(
    'name' => 'file-blocking.rules.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context )
    {
        /** @var FileBlockingProfile $object */
        $object = $context->object;

        if (get_class($object) !== "FileBlockingProfile")
        {
            PH::print_stdout("skipped");
            return null;
        }

        $add_FB_alert = true;
        $object->rules_AlertOnlySet($add_FB_alert  );

        if( $add_FB_alert && $context->isAPI )
            $object->API_sync();
    }
);

SecurityProfileCallContext::$supportedActions['file-blocking.alert-only-set'] = array(
    'name' => 'file-blocking.alert-only-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        if( get_class( $object) !== "FileBlockingProfile")
            return null;

        $add_FB_alert = true;
        $object->rules_AlertOnlySet($add_FB_alert);
        ///////////////////////////////////////////////////////////////
        #$f = SecurityProfileCallContext::$supportedActions['file-blocking.rules.alert-only-set']['MainFunction'];
        #$f($context);


        if( $context->isAPI )
        {
            $object->API_sync();
        }

    },
);


SecurityProfileCallContext::$supportedActions[] = array(
    'name' => 'move_from-shared_to_lowest_possible_DG',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $object = $context->object;

        $localLocation = 'shared';

        if( !$object->owner->owner->isPanorama() && !$object->owner->owner->isFirewall() )
            $localLocation = $object->owner->owner->name();

        if( $localLocation !== 'shared' )
        {
            $string = "because original location is NOT shared";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
        }


        $reflocations = $object->getReferencesLocation();
        $rootObject = PH::findRootObjectOrDie($object->owner->owner);
        $spStore = get_class($object)."Store";

        if( count($reflocations) > 1 )
        {
            //calculate foreach reflocation the DG hierarchy array;
            $data = array();
            foreach( $reflocations as $reflocation )
            {
                /** @var DeviceGroup $findSubSystem */
                $findSubSystem = $rootObject->findSubSystemByName($reflocation);
                if( $findSubSystem === null )
                    derr("cannot find VSYS/DG named '$reflocation'");

                if( get_class($findSubSystem) == "DeviceGroup" )
                {
                    $parentDGS = $findSubSystem->parentLocations();
                    $parentDGS['shared'] = $findSubSystem->owner;


                    $tmp_padding = "";

                    $data[] = array_reverse(array_keys($parentDGS));
                }
            }

            $common = array_values(array_intersect(...$data));
            $lastKey = array_key_last($common);
            $lastValue = $common[$lastKey];

            PH::print_stdout("       * targetLocation: ".$lastValue);

            $targetLocation = $lastValue;
            $targetStore = null;

            if( $localLocation == $targetLocation )
            {
                $string = "because original and target destinations are the same: $targetLocation";
                PH::ACTIONstatus( $context, "SKIPPED", $string );
                return;
            }

            if( $targetLocation == 'shared' )
            {
                $findSubSystem = $rootObject;

                $targetStore = $rootObject->$spStore;
            }
            else
            {
                $findSubSystem = $rootObject->findSubSystemByName($targetLocation);
                if( $findSubSystem === null )
                    derr("cannot find VSYS/DG named '$targetLocation'");

                $targetStore = $findSubSystem->$spStore;
            }
        }
        elseif( count($reflocations) == 1 )
        {
            $targetLocation = array_key_last($reflocations);

            PH::print_stdout("       * targetLocation: ".$targetLocation);

            if( $localLocation == $targetLocation )
            {
                $string = "because original and target destinations are the same: $targetLocation";
                PH::ACTIONstatus( $context, "SKIPPED", $string );
                return;
            }

            $findSubSystem = $rootObject->findSubSystemByName($targetLocation);
            if( $findSubSystem === null )
                derr("cannot find VSYS/DG named '$targetLocation'");

            $targetStore = $findSubSystem->$spStore;
        }
        elseif( count($reflocations) == 0 )
        {
            $string = "because object is NOT used - can be deleted";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }




        /////////////////////////////////////////////////
        if( $localLocation == 'shared' )
        {
            foreach( $object->getReferences() as $ref )
            {
                if( PH::getLocationString($ref) != $targetLocation )
                {
                    $skipped = TRUE;
                    $locations = array();
                    //check if targetLocation is parent of reflocation
                    if( $findSubSystem->owner->isPanorama() )
                        $locations = $findSubSystem->childLocations(TRUE);
                    elseif( $findSubSystem->owner->isFirewall() )
                    {
                        $locations = array();
                        $skipped = TRUE;
                    }

                    foreach( $locations as $childloc )
                    {
                        if( PH::getLocationString($ref) == $childloc->name() )
                            $skipped = FALSE;
                    }

                    if( $skipped )
                    {
                        $string = "moving from SHARED to sub-level is NOT possible because of references";
                        PH::ACTIONstatus( $context, "SKIPPED", $string );
                        return;
                    }
                }
            }
        }

        /////////////////////////////////////////////////////////
        //Todo - move action from there

        $conflictObject = $targetStore->find($object->name(), null, FALSE);
        if( $conflictObject === null )
        {
            $string = "moved, no conflict";
            PH::ACTIONlog( $context, $string );

            //Todo: update remove and add SP object
            if( $context->isAPI )
            {
                $oldXpath = $object->getXPath();
                $object->owner->API_removeSecurityProfile($object);
                $targetStore->API_addSecurityProfile($object);

                $object->API_sync();
                $context->connector->sendDeleteRequest($oldXpath);
            }
            else
            {
                $object->owner->removeSecurityProfile($object);
                $targetStore->addSecurityProfile($object);
            }
            return;
        }

        if( $context->arguments['mode'] == 'skipifconflict' )
        {
            $string = "there is an object with same name. Choose another mode to to resolve this conflict";
            PH::ACTIONstatus( $context, "SKIPPED", $string );
            return;
        }

        $string = "there is a conflict with an object of same name";
        PH::ACTIONlog( $context, $string );

        if( $object->equals($conflictObject) )
        {
            $string = "Removed because target has same content";
            PH::ACTIONlog( $context, $string );
            $object->replaceMeGlobally($conflictObject);

            if( $context->isAPI )
                $object->owner->API_removeSecurityProfile($object);
            else
                $object->owner->removeSecurityProfile($object);
        }

    }
);

SecurityProfileCallContext::$supportedActions[] = array(
    'name' => 'clone-predefined-and-change-references',
    'MainFunction' => function (SecurityProfileCallContext $context)
    {
        $object = $context->object;

        if( str_contains($object->owner->name(), "predefined") )
        {
            if( str_contains($object->owner->name(), "DataFiltering") )
            {
                PH::print_stdout("skip object as it predefined DataFiltering");
                return false;
            }
            if( get_class($object) == 'PredefinedSecurityProfileURL' )
            {
                // a predefined URL category: it has no XML of a profile that could be cloned
                PH::print_stdout("skip object as it is a predefined URL category");
                return false;
            }


            if( count( $object->getReferences() ) > 0 )
            {
                $rootObject = PH::findRootObjectOrDie($object->owner->owner);
                $spStore = get_class($object)."Store";

                /** @var SecurityProfileStore $targetStore */
                $targetStore = $rootObject->$spStore;

                $newObject = $targetStore->cloneSecurityProfile($object, $object->name()."_predefined");


                $type = $object->secprof_type;   // 'virus', 'spyware', 'vulnerability', 'file-blocking',
                // 'wildfire-analysis', 'url-filtering', 'data-filtering', ...
                if( $type == 'wildfire' )
                    $type = 'wildfire-analysis';

                $setterByType = array(
                        'virus'                       => 'setSecProf_AV',
                        'spyware'                     => 'setSecProf_Spyware',
                        'vulnerability'               => 'setSecProf_Vuln',
                        'file-blocking'               => 'setSecProf_FileBlock',
                        'wildfire-analysis'           => 'setSecProf_Wildfire',
                        'url-filtering'               => 'setSecProf_URL',
                        'data-filtering'              => 'setSecProf_DataFilt',
                        'virus-and-wildfire-analysis' => 'setSecProf_AVWF',
                        'dns-security'                => 'setSecProf_DNSSEC',
                );

                if( !isset($setterByType[$type]) )
                {
                    PH::ACTIONstatus($context, "SKIPPED", "no setter for type '{$type}'");
                    return false;
                }
                $setter = $setterByType[$type];


                foreach( $object->getReferences() as $ref )
                {
                    if( get_class($ref) == "SecurityRule" )
                    {
                        if( $ref->securityProfileType() !== 'profile' )
                            continue;

                        $profiles = $ref->securityProfiles();
                        if( !isset($profiles[$type]) || $profiles[$type] !== $object )
                            continue;

                        $ref->$setter($newObject);              // object
                    }
                    elseif( get_class($ref) == "SecurityProfileGroup" )
                    {

                        $profiles = $ref->securityProfiles();

                        // match on the same object OR the same name, so a different instance doesn't hide it
                        if( !isset($profiles[$type])
                                || !is_object($profiles[$type])
                                || ( $profiles[$type] !== $object && $profiles[$type]->name() !== $object->name() ) )
                        {
                            PH::print_stdout("   - group '".$ref->name()."': no matching '".$type."' profile, skipped");
                            continue;
                        }

                        $ref->secprofProfiles_obj[$type] = $newObject;   // public property on the group
                        $ref->secprofiles[$type] = $newObject->name();   // keep both arrays consistent
                        $ref->rewriteXML();

                    }
                    else
                        continue;

                    $object->removeReference($ref);
                    $newObject->addReference($ref);

                    if( $context->isAPI )
                        $ref->API_sync();
                }

                return true;
            }
        }

        return false;
    }
);

/**
 * Generic set-actions: alert-only-set / best-practice-set for every selected security profile.
 * Which profiles are selected comes from securityprofiletype= (any, virus, spyware, vulnerability, url-filtering,
 * file-blocking, wildfire-analysis, dns-security, virus-and-wildfire-analysis, ...); for each profile the action
 * of its type is run (e.g. AntiSpywareProfile -> spyware.alert-only-set). Not supported: predefined profiles,
 * profile types without such an action (data-filtering, custom-url-category, saas-security, ...) -> SKIPPED.
 *   pan-os-php type=securityprofile securityprofiletype=any actions=alert-only-set
 *   pan-os-php type=securityprofile securityprofiletype=spyware,vulnerability actions=best-practice-set
 */
SecurityProfileCallContext::$commonActionFunctions['sp-set-dispatch'] = array(
    'function' => function ( SecurityProfileCallContext $context, string $mode )
    {
        $object = $context->object;

        // class of the profile -> action prefix
        $map = array(
            'AntiVirusProfile' => 'virus',
            'AntiSpywareProfile' => 'spyware',
            'VulnerabilityProfile' => 'vulnerability',
            'URLProfile' => 'url',
            'FileBlockingProfile' => 'file-blocking',
            'WildfireProfile' => 'wildfire',
            'VirusAndWildfireProfile' => 'virus-and-wildfire',
            'DNSSecurityProfile' => 'dns-security',
        );

        $class = get_class( $object );

        // predefined URL categories (securityprofiletype=any includes them): not a profile, nothing to do
        if( $class === "PredefinedSecurityProfileURL" )
            return null;

        if( is_object( $object->owner ) && method_exists( $object->owner, 'name' ) && str_contains( (string)$object->owner->name(), "redefined" ) )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "predefined profile of class " . $class . " can not be changed" );
            return null;
        }

        if( !isset( $map[$class] ) )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "no " . $mode . " for profile class " . $class );
            return null;
        }

        $actionName = $map[$class] . '.' . $mode;
        if( !isset( SecurityProfileCallContext::$supportedActions[$actionName] ) )
        {
            PH::ACTIONstatus( $context, "SKIPPED", "no action '" . $actionName . "' for profile class " . $class );
            return null;
        }

        $f = SecurityProfileCallContext::$supportedActions[$actionName]['MainFunction'];
        return $f( $context );
    }
);

SecurityProfileCallContext::$supportedActions['alert-only-set'] = array(
    'name' => 'alert-only-set',
    'MainFunction' => function ( SecurityProfileCallContext $context ) {
        $f = SecurityProfileCallContext::$commonActionFunctions['sp-set-dispatch']['function'];
        return $f( $context, 'alert-only-set' );
    },
    'help' => "runs the alert-only-set action of the profile's type for every profile selected with securityprofiletype= "
        . "(any: all types): virus, spyware, vulnerability, url, file-blocking, wildfire, virus-and-wildfire, dns-security. "
        . "Predefined profiles and types without alert-only-set are skipped."
);

SecurityProfileCallContext::$supportedActions['best-practice-set'] = array(
    'name' => 'best-practice-set',
    'MainFunction' => function ( SecurityProfileCallContext $context ) {
        $f = SecurityProfileCallContext::$commonActionFunctions['sp-set-dispatch']['function'];
        return $f( $context, 'best-practice-set' );
    },
    'help' => "runs the best-practice-set action of the profile's type for every profile selected with securityprofiletype= "
        . "(any: all types): virus, spyware, vulnerability, url, wildfire, virus-and-wildfire, dns-security. "
        . "Predefined profiles and types without best-practice-set (e.g. file-blocking) are skipped."
);

// <editor-fold desc=" ***** security profile details: lists and options (offline, SecurityProfileFields) *****" defaultstate="collapsed" >
// lists: virus decoder / application-exception / threat-exception; spyware rule / threat-exception / dns-category;
// vulnerability rule / threat-exception; file-blocking rule; wildfire rule. Several values of a list field joined with '+'.

SecurityProfileCallContext::$supportedActions[] = array(
    'name' => 'detail-entry-add',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $context->runEdit( function( $o, $a ) {
            $name = PH::textAliases( (string)$a['name'] );
            SecurityProfileFields::entryAdd( $o, (string)$a['list'], $name );
            return $a['list'] . " '" . $name . "' added (PAN-OS defaults)";
        } );
    },
    'args' => array(
        'list' => array( 'type' => 'string', 'default' => '*nodefault*', 'help' => 'rule, threat-exception, application-exception, dns-category (per profile type)' ),
        'name' => array( 'type' => 'string', 'default' => '*nodefault*', 'help' => 'rule name, threat ID, application' ),
    ),
    'help' => "an entry of a list of the profile with the PAN-OS defaults (rules: at the end) - detail-entry-set for its fields. " .
        "Example: 'actions=detail-entry-add:rule,block-critical/detail-entry-set:rule,block-critical,severity,critical+high/detail-entry-set:rule,block-critical,action,reset-both'"
);

SecurityProfileCallContext::$supportedActions[] = array(
    'name' => 'detail-entry-remove',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $context->runEdit( function( $o, $a ) {
            $name = PH::textAliases( (string)$a['name'] );
            SecurityProfileFields::entryRemove( $o, (string)$a['list'], $name );
            return $a['list'] . " '" . $name . "' removed";
        } );
    },
    'args' => array(
        'list' => array( 'type' => 'string', 'default' => '*nodefault*' ),
        'name' => array( 'type' => 'string', 'default' => '*nodefault*' ),
    ),
    'help' => "removes an entry of a list of the profile (not the fixed ones: decoders)"
);

SecurityProfileCallContext::$supportedActions[] = array(
    'name' => 'detail-entry-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $context->runEdit( function( $o, $a ) {
            $name = PH::textAliases( (string)$a['name'] );
            $v = SecurityProfileFields::entrySet( $o, (string)$a['list'], $name, (string)$a['field'], (string)$a['value'] );
            return $a['list'] . " '" . $name . "': " . $a['field'] . " '" . $v . "'";
        } );
    },
    'args' => array(
        'list' => array( 'type' => 'string', 'default' => '*nodefault*' ),
        'name' => array( 'type' => 'string', 'default' => '*nodefault*' ),
        'field' => array( 'type' => 'string', 'default' => '*nodefault*', 'help' => 'e.g. action, severity, packet-capture, host, file-type, direction, analysis, wildfire-action, mlav-action, log-level, exempt-ip' ),
        'value' => array( 'type' => 'string', 'default' => '*nodefault*', 'help' => 'several values joined with +' ),
    ),
    'help' => "one field of an entry of a list of the profile. Examples: 'actions=detail-entry-set:decoder,smtp,action,reset-both', " .
        "'actions=detail-entry-set:dns-category,pan-dns-sec-malware,action,sinkhole', 'actions=detail-entry-set:threat-exception,30003,exempt-ip,192.0.2.10+192.0.2.11'"
);

SecurityProfileCallContext::$supportedActions[] = array(
    'name' => 'detail-option-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $context->runEdit( function( $o, $a ) {
            $v = SecurityProfileFields::optionSet( $o, (string)$a['option'], (string)$a['value'] );
            return "option " . $a['option'] . " '" . $v . "'";
        } );
    },
    'args' => array(
        'option' => array( 'type' => 'string', 'default' => '*nodefault*', 'help' => 'virus: packet-capture; spyware: sinkhole-ipv4, sinkhole-ipv6; url-filtering: log-container-page-only, safe-search-enforcement, log-http-hdr-xff, log-http-hdr-user-agent, log-http-hdr-referer, local-inline-cat, cloud-inline-cat' ),
        'value' => array( 'type' => 'string', 'default' => '*nodefault*' ),
    ),
    'help' => "an option of the profile. Example: 'actions=detail-option-set:log-http-hdr-xff,yes'"
);

SecurityProfileCallContext::$supportedActions[] = array(
    'name' => 'url.category-action-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $context->runEdit( function( $o, $a ) {
            SecurityProfileFields::urlCategoryActionSet( $o, (string)$a['category'], (string)$a['action'] );
            return "site access: category '" . $a['category'] . "' " . $a['action'];
        } );
    },
    'args' => array(
        'category' => array( 'type' => 'string', 'default' => '*nodefault*' ),
        'action' => array( 'type' => 'string', 'default' => '*nodefault*', 'choices' => array( 'alert', 'allow', 'block', 'continue', 'override' ) ),
    ),
    'help' => "url-filtering: the site access action of one URL category (the credential detection: url.credential-action-set). Example: 'actions=url.category-action-set:gambling,block'"
);

SecurityProfileCallContext::$supportedActions[] = array(
    'name' => 'url.credential-action-set',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        $context->runEdit( function( $o, $a ) {
            SecurityProfileFields::urlCredentialActionSet( $o, (string)$a['category'], (string)$a['action'] );
            return "credential detection: category '" . $a['category'] . "' " . $a['action'];
        } );
    },
    'args' => array(
        'category' => array( 'type' => 'string', 'default' => '*nodefault*' ),
        'action' => array( 'type' => 'string', 'default' => '*nodefault*', 'choices' => array( 'alert', 'allow', 'block', 'continue' ) ),
    ),
    'help' => "url-filtering: the action of a URL category for the user credential detection. Example: 'actions=url.credential-action-set:financial-services,block'"
);
// </editor-fold>

// <editor-fold desc=" ***** url-category-table *****" defaultstate="collapsed" >
require_once dirname(__FILE__) . '/../../lib/misc-classes/UrlCheck.php';
require_once dirname(__FILE__) . '/../lib/ExportToHtmlHelper.php';

/**
 * actions=url-category-table:FILE (utils/README_url-category-table.md): one row per URL category (every predefined
 * category of PAN-DB, then the custom URL categories), one column per URL filtering profile (URL access management
 * profile in SCM) with its action for the category; the first row: where the profile is used (profile groups and the
 * rules using them, rules with the profile); the last column: SSL decryption - "not decrypted" where a no-decrypt
 * decryption rule lists the category, else "decrypted". Nothing is changed.
 */
class UrlCategoryTable
{
    /** the configuration (PANConf, PanoramaConf, BuckbeakConf, …) of a location */
    public static function rootOf( $loc )
    {
        for( $i = 0; $i < 5 && is_object( $loc ); $i++ )
        {
            if( isset( $loc->urlStore ) && is_object( $loc->urlStore ) )
                return $loc;
            $loc = $loc->owner ?? null;
        }
        return null;
    }

    public static function locationName( $loc ): string
    {
        if( $loc instanceof PANConf || $loc instanceof PanoramaConf )
            return 'shared';
        return ( $loc instanceof Snippet ? 'snippet:' : '' ) . ( method_exists( $loc, 'name' ) ? (string)$loc->name() : '?' );
    }

    /** every location that holds rules: shared, device groups / vsys, SCM folders, devices and snippets */
    public static function ruleLocations( $root ): array
    {
        $out = array();
        if( $root instanceof PanoramaConf )
        {
            $out[] = $root;
            foreach( $root->getDeviceGroups() as $dg )
                $out[] = $dg;
        }
        elseif( $root instanceof PANConf )
            foreach( $root->getVirtualSystems() as $v )
                $out[] = $v;
        else
            foreach( array( 'getContainers', 'getDeviceClouds', 'getDeviceOnPrems', 'getSnippets' ) as $m )
                if( method_exists( $root, $m ) )
                    foreach( $root->$m() as $l )
                        $out[] = $l;
        return $out;
    }

    /** where a profile is used: profile groups (with the rules that use them) and rules that use the profile itself */
    public static function usage( $profile ): array
    {
        $out = array();
        foreach( $profile->getReferences() as $ref )
        {
            if( $ref instanceof SecurityProfileGroup )
            {
                $rules = array();
                foreach( $ref->getReferences() as $r )
                    if( $r instanceof Rule )
                        $rules[] = self::locationName( $r->owner->owner ) . '/' . $r->name();
                sort( $rules, SORT_STRING );
                $out[] = 'group ' . self::locationName( $ref->owner->owner ) . '/' . $ref->name() . ( count( $rules ) ? ' - rules: ' . implode( ', ', $rules ) : ' - not used by a rule' );
            }
            elseif( $ref instanceof Rule )
                $out[] = 'rule ' . self::locationName( $ref->owner->owner ) . '/' . $ref->name();
        }
        sort( $out, SORT_STRING );
        return array_values( array_unique( $out ) );
    }

    /**
     * the no-decrypt decryption rules: category => rules (enabled), the rules with category any, the disabled ones
     * @return array array( 'byCategory' => array( cat => string[] ), 'any' => string[], 'disabled' => string[] )
     */
    public static function noDecrypt( $root ): array
    {
        $by = array();
        $any = array();
        $disabled = array();
        foreach( self::ruleLocations( $root ) as $loc )
        {
            if( !isset( $loc->decryptionRules ) || !is_object( $loc->decryptionRules ) )
                continue;
            foreach( $loc->decryptionRules->rules() as $r )
            {
                $a = DH::findFirstElement( 'action', $r->xmlroot );
                if( $a === FALSE || trim( $a->textContent ) !== 'no-decrypt' )
                    continue;
                $label = self::locationName( $loc ) . '/' . $r->name() . ( method_exists( $r, 'isPostRule' ) && $r->isPostRule() ? ' (post)' : '' );
                if( $r->isDisabled() )
                {
                    $disabled[] = $label;
                    continue;
                }
                if( $r->urlCategoryIsAny() )
                {
                    $any[] = $label;
                    continue;
                }
                foreach( $r->urlCategories() as $c )
                    $by[(string)$c][] = $label;
            }
        }
        return array( 'byCategory' => $by, 'any' => $any, 'disabled' => $disabled );
    }

    /**
     * the table
     * @param URLProfile[] $profiles
     * @return array array( 'headers' => string[], 'rows' => array( string[] ) ) - cells as text, lines separated by "\n"
     */
    public static function build( array $profiles ): array
    {
        $root = count( $profiles ) ? self::rootOf( $profiles[0]->owner->owner ) : null;
        $predefined = array();
        if( $root !== null )
            foreach( $root->urlStore->securityProfiles() as $c )
                $predefined[] = $c->name();
        sort( $predefined, SORT_STRING );

        // the custom categories each profile sees (its location, snippets, parents)
        $customs = array();
        $visible = array();
        foreach( $profiles as $i => $p )
        {
            $visible[$i] = UrlCheck::visibleCustomCategories( $p->owner->owner );
            foreach( $visible[$i] as $n => $c )
                if( !isset( $customs[$n] ) )
                    $customs[$n] = $c;
        }
        ksort( $customs, SORT_STRING );

        $nd = $root !== null ? self::noDecrypt( $root ) : array( 'byCategory' => array(), 'any' => array(), 'disabled' => array() );

        $headers = array( 'URL category' );
        foreach( $profiles as $p )
            $headers[] = $p->name() . "\n(" . self::locationName( $p->owner->owner ) . ")";
        $headers[] = 'SSL decryption';

        $rows = array();
        $usageRow = array( 'used by' );
        foreach( $profiles as $p )
        {
            $u = self::usage( $p );
            $usageRow[] = count( $u ) ? implode( "\n", $u ) : 'not used';
        }
        $notes = array();
        if( count( $nd['any'] ) )
            $notes[] = 'no-decrypt with URL category any (not decrypted for every category it matches): ' . implode( ', ', $nd['any'] );
        if( count( $nd['disabled'] ) )
            $notes[] = 'disabled no-decrypt rules (not counted): ' . implode( ', ', $nd['disabled'] );
        $usageRow[] = implode( "\n", $notes );
        $rows[] = $usageRow;

        $decrypt = function( $cat ) use ( $nd ) {
            return isset( $nd['byCategory'][$cat] ) ? "not decrypted\n" . implode( "\n", $nd['byCategory'][$cat] ) : 'decrypted';
        };
        foreach( $predefined as $cat )
        {
            $row = array( $cat );
            foreach( $profiles as $p )
                $row[] = ( is_array( $p->_all_all ) && isset( $p->_all_all[$cat] ) ) ? $p->_all_all[$cat] : 'allow';
            $row[] = $decrypt( $cat );
            $rows[] = $row;
        }
        foreach( $customs as $cat => $c )
        {
            $row = array( $cat . "\n(custom: " . $c->categoryType() . ", " . self::locationName( $c->owner->owner ) . ")" );
            foreach( $profiles as $i => $p )
            {
                if( !isset( $visible[$i][$cat] ) )
                    $row[] = 'n/a';
                else
                    $row[] = ( is_array( $p->_all_all ) && isset( $p->_all_all[$cat] ) ) ? $p->_all_all[$cat] : 'none';
            }
            $row[] = $decrypt( $cat );
            $rows[] = $row;
        }
        return array( 'headers' => $headers, 'rows' => $rows );
    }

    /** the table as a self-contained HTML page (the export page of pan-os-php: a filter per column) */
    public static function html( array $table ): string
    {
        $h = function( $s ) { return nl2br( htmlspecialchars( (string)$s, ENT_QUOTES, 'UTF-8' ), FALSE ); };
        $headers = '';
        foreach( $table['headers'] as $c )
            $headers .= '<th>' . $h( $c ) . '</th>';
        $lines = '';
        foreach( $table['rows'] as $row )
            $lines .= '<tr><td>' . implode( '</td><td>', array_map( $h, $row ) ) . "</td></tr>\n";
        return ExportToHtmlHelper::buildHtmlExport( $headers, $lines );
    }
}

SecurityProfileCallContext::$supportedActions['url-category-table'] = array(
    'name' => 'url-category-table',
    'MainFunction' => function (SecurityProfileCallContext $context) {
        if( get_class( $context->object ) === 'URLProfile' )
            $context->objectList[spl_object_id( $context->object )] = $context->object;
    },
    'GlobalInitFunction' => function (SecurityProfileCallContext $context) {
        $context->objectList = array();
    },
    'GlobalFinishFunction' => function (SecurityProfileCallContext $context) {
        $file = (string)$context->arguments['filename'];
        $profiles = array_values( $context->objectList );
        if( count( $profiles ) == 0 )
        {
            PH::print_stdout( " * url-category-table: no URL filtering profile selected (securityprofiletype=url-filtering, location=, filter=)" );
            return;
        }
        $table = UrlCategoryTable::build( $profiles );
        if( file_put_contents( $file, UrlCategoryTable::html( $table ) ) === FALSE )
            derr( "url-category-table: '" . $file . "' can not be written", null, FALSE );
        PH::print_stdout( " * url-category-table: " . ( count( $table['rows'] ) - 1 ) . " URL categories x " . count( $profiles ) . " profiles, written to " . $file );
        PH::print_stdout( $table, false, 'url-category-table' );
    },
    'args' => array(
        'filename' => array( 'type' => 'string', 'default' => '*nodefault*',
            'help' => "the HTML file of the table ('/' in a path written as '//')" ),
    ),
    'help' => "url-filtering: a table of all URL categories (every predefined category, then the custom categories) and the selected URL filtering profiles - " .
        "the action of each profile per category, the first row: where the profile is used (profile groups / rules), the last column: SSL decryption " .
        "('not decrypted' where an enabled no-decrypt decryption rule lists the category). Example: " .
        "'type=securityprofile securityprofiletype=url-filtering location=any actions=url-category-table:urls.html'",
);
// </editor-fold>
