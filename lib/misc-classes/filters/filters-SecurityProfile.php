<?php

//Todo: swaschkut 20240725
/*
/*
ii) For AV Actions tab 3 BP settings
a) Signature Action = reset-both for all decoders
b) Wildfire Signature Action = reset-both for all decoders
c) Wildfire Inline ML Signature Action = reset-both for all decoders
** want to break into 3 components because some customers may want to ignore one or more of these
 */


// <editor-fold desc=" ***** SecProf filters *****" defaultstate="collapsed" >
RQuery::$defaultFilters['securityprofile']['object']['operators']['is.unused'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        if( get_class($context->object ) == "PredefinedSecurityProfileURL" )
            return null;
        return $context->object->objectIsUnused();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['securityprofile']['object']['operators']['has.same-name.other.level'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        if( get_class($context->object) == "PredefinedSecurityProfileURL" )
            return null;
        $status = $context->object->getSameNameLevelStatus();
        return $status['sameNameOtherLevel'];
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['securityprofile']['object']['operators']['is.overriding'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        if( get_class($context->object) == "PredefinedSecurityProfileURL" )
            return null;
        $status = $context->object->getSameNameLevelStatus();
        return $status['isOverriding'];
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['securityprofile']['object']['operators']['is.overriden'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        if( get_class($context->object) == "PredefinedSecurityProfileURL" )
            return null;
        $status = $context->object->getSameNameLevelStatus();
        return $status['isOverridden'];
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['securityprofile']['object']['operators']['overriden.at.lower.level'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        if( get_class($context->object) == "PredefinedSecurityProfileURL" )
            return null;
        $status = $context->object->getSameNameLevelStatus();
        return $status['overriddenAtLowerLevel'];
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['securityprofile']['object']['operators']['overrides.upper.level'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        if( get_class($context->object) == "PredefinedSecurityProfileURL" )
            return null;
        $status = $context->object->getSameNameLevelStatus();
        return $status['overridesUpperLevel'];
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['securityprofile']['object']['operators']['is.unused.recursive'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        if( get_class($context->object ) == "PredefinedSecurityProfileURL" )
            return null;
        $object = $context->object;

        return $object->objectIsUnusedRecursive();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['securityprofile']['refstore']['operators']['is.only'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        $value = $context->value;
        $value = strtolower($value);

        $context->object->ReferencesStoreValidation($value);

        $refstore = $context->object->getReferencesStore();

        $return = FALSE;
        if( array_key_exists($value, $refstore) )
            $return = TRUE;

        if( count($refstore) == 1 && $return )
            return TRUE;
        else
            return FALSE;

    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% rulestore )',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['securityprofile']['url']['operators']['alert.has'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        $object = $context->object;
        $value = $context->value;
        $value = strtolower($value);

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        if( array_key_exists($value, $object->alert) )
            return TRUE;

        return FALSE;

    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% securityrule )',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=url'"
);
RQuery::$defaultFilters['securityprofile']['url']['operators']['alert-credential.has'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        $object = $context->object;
        $value = $context->value;
        $value = strtolower($value);

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        if( array_key_exists($value, $object->alert_credential) )
            return TRUE;

        return FALSE;

    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% securityrule )',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=url'"
);

RQuery::$defaultFilters['securityprofile']['url']['operators']['block.has'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        $object = $context->object;
        $value = $context->value;
        $value = strtolower($value);

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        if( array_key_exists($value, $object->block) )
            return TRUE;

        return FALSE;

    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% securityrule )',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=url'"
);
RQuery::$defaultFilters['securityprofile']['url']['operators']['block-credential.has'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        $object = $context->object;
        $value = $context->value;
        $value = strtolower($value);

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        if( array_key_exists($value, $object->block_credential) )
            return TRUE;

        return FALSE;

    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% securityrule )',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=url'"
);

RQuery::$defaultFilters['securityprofile']['url']['operators']['allow.has'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        $object = $context->object;
        $value = $context->value;
        $value = strtolower($value);

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        if( array_key_exists($value, $object->allow) )
            return TRUE;

        return FALSE;

    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% securityrule )',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=url'"
);
RQuery::$defaultFilters['securityprofile']['url']['operators']['allow-credential.has'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        $object = $context->object;
        $value = $context->value;
        $value = strtolower($value);

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        if( array_key_exists($value, $object->allow_credential) )
            return TRUE;

        return FALSE;

    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% securityrule )',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=url'"
);


RQuery::$defaultFilters['securityprofile']['url']['operators']['continue.has'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        $object = $context->object;
        $value = $context->value;
        $value = strtolower($value);

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        if( array_key_exists($value, $object->continue) )
            return TRUE;

        return FALSE;

    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% securityrule )',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=url'"
);

RQuery::$defaultFilters['securityprofile']['url']['operators']['override.has'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        $object = $context->object;
        $value = $context->value;
        $value = strtolower($value);

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        if( array_key_exists($value, $object->override) )
            return TRUE;

        return FALSE;

    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% securityrule )',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=url'"
);
RQuery::$defaultFilters['securityprofile']['url.user-credential-detection']['operators']['is.disabled'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        if( $object->credential_mode == "disabled")
            return TRUE;

        return FALSE;

    },
    'ci' => array(
        'fString' => '(%PROP% )',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=url'"
);

RQuery::$defaultFilters['securityprofile']['url.user-credential-detection']['operators']['is.ip-user-mapping'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        if( $object->credential_mode == "ip-user")
            return TRUE;

        return FALSE;

    },
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=url'"
);

RQuery::$defaultFilters['securityprofile']['exception']['operators']['has'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        $object = $context->object;
        $value = $context->value;

        if( is_string($object) || ($object->secprof_type != 'virus' and $object->secprof_type != 'spyware' and $object->secprof_type != 'vulnerability' ) )
            return null;

        if( !empty( $object->threatException ) )
        {
            foreach( $object->threatException as $threatname => $threat )
            {
                if( $threatname == $value )
                    return TRUE;
            }
        }

        return FALSE;

    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% securityrule )',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=spyware,vulnerability'"
);


RQuery::$defaultFilters['securityprofile']['exception']['operators']['is.set'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'virus' and $object->secprof_type != 'spyware' and $object->secprof_type != 'vulnerability' ) )
            return null;

        if( !empty( $object->threatException ) )
            return TRUE;

        return FALSE;

    },
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=spyware,vulnerability'"
);





RQuery::$defaultFilters['securityprofile']['exempt-ip.count']['operators']['>,<,=,!'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var VulnerabilityProfile $object */
        $object = $context->object;
        $value = $context->value;
        $operator = $context->operator;

        if( $operator == '=' )
            $operator = '==';

        if( is_string($object) || ($object->secprof_type != 'spyware' and $object->secprof_type != 'vulnerability' ) )
            return null;

        foreach ($object->threatException as $exception) {
            if (isset($exception['exempt-ip'])) {
                if (RQuery::mathCompare( count($exception['exempt-ip']), $operator, $value ))
                    return true;
                else
                    return false;
            }
        }

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% rulestore )',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=spyware,vulnerability'"
);

RQuery::$defaultFilters['securityprofile']['cloud-inline-analysis']['operators']['is.enabled'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var VulnerabilityProfile|AntiSpywareProfile|WildfireProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'spyware' and $object->secprof_type != 'vulnerability' and $object->secprof_type != 'wildfire' ) )
            return null;

        if( $object->cloud_inline_analysis_enabled )
            return TRUE;

        return FALSE;
    },
    'arg' => false,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=spyware,vulnerability,wildfire'"
);

RQuery::$defaultFilters['securityprofile']['cloud-inline-analysis.action']['operators']['has'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var VulnerabilityProfile|AntiSpywareProfile|WildfireProfile $object */
        $object = $context->object;
        $value = $context->value;

        if( is_string($object) || ($object->secprof_type != 'spyware' and $object->secprof_type != 'vulnerability' and $object->secprof_type != 'wildfire' ) )
            return null;

        if( isset($object->additional['mica-engine-vulnerability-enabled']) )
        {
            foreach( $object->additional['mica-engine-vulnerability-enabled'] as $name)
            {
                if( $name['inline-policy-action'] == $value )
                    return TRUE;
            }
        }

        if( isset($object->additional['mica-engine-spyware-enabled']) )
        {
            foreach( $object->additional['mica-engine-spyware-enabled'] as $name)
            {
                if( $name['inline-policy-action'] == $value )
                    return TRUE;
            }
        }

        if( isset($object->additional['mica-engine-wildfire-rules']) )
        {
            foreach( $object->additional['mica-engine-wildfire-rules'] as $name)
            {
                if( $name['action'] == $value )
                    return TRUE;
            }
        }

        return FALSE;
    },
    'arg' => true,
    'ci' => array(
        'fString' => '(%PROP% client )',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=spyware,vulnerability,wildfire'"
);
RQuery::$defaultFilters['securityprofile']['cloud-inline-analysis']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var VulnerabilityProfile|AntiSpywareProfile|AntiVirusProfile|WildfireProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'spyware' and $object->secprof_type != 'vulnerability' and $object->secprof_type != 'virus' and $object->secprof_type != 'wildfire' ))
            return null;

        return $object->cloud_inline_analysis_best_practice($object->owner->bp_json_file);
    },
    'arg' => false,
    'help' => "'securityprofiletype=spyware,vulnerability,wildfire'"
);
RQuery::$defaultFilters['securityprofile']['cloud-inline-analysis']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var VulnerabilityProfile|AntiSpywareProfile|AntiVirusProfile|WildfireProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'spyware' and $object->secprof_type != 'vulnerability' and $object->secprof_type != 'virus' and $object->secprof_type != 'wildfire' ))
            return null;

        return $object->cloud_inline_analysis_visibility($object->owner->bp_json_file);
    },
    'arg' => false,
    'help' => "'securityprofiletype=spyware,vulnerability,wildfire'"
);
RQuery::$defaultFilters['securityprofile']['av.action']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiVirusProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'virus' && $object->secprof_type != 'virus-and-wildfire-analysis' ))
            return null;

        return $object->av_action_best_practice();

    },
    'arg' => false,
    'help' => "'securityprofiletype=virus'"
);
RQuery::$defaultFilters['securityprofile']['av.action']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiVirusProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'virus' && $object->secprof_type != 'virus-and-wildfire-analysis' ))
            return null;

        return $object->av_action_visibility();

    },
    'arg' => false,
    'help' => "'securityprofiletype=virus'"
);
RQuery::$defaultFilters['securityprofile']['av.wildfire-action']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiVirusProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'virus' && $object->secprof_type != 'virus-and-wildfire-analysis' ))
            return null;

        return $object->av_wildfireaction_best_practice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=virus'"
);
RQuery::$defaultFilters['securityprofile']['av.wildfire-action']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiVirusProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'virus' && $object->secprof_type != 'virus-and-wildfire-analysis' ))
            return null;

        return $object->av_wildfireaction_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=virus'"
);
RQuery::$defaultFilters['securityprofile']['av.mlav-action']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiVirusProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'virus' && $object->secprof_type != 'virus-and-wildfire-analysis' ))
            return null;

        return $object->av_mlavaction_best_practice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=virus'"
);
RQuery::$defaultFilters['securityprofile']['av.mlav-action']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiVirusProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'virus' && $object->secprof_type != 'virus-and-wildfire-analysis' ))
            return null;

        return $object->av_mlavaction_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=virus'"
);
RQuery::$defaultFilters['securityprofile']['av.actions']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiVirusProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'virus' && $object->secprof_type != 'virus-and-wildfire-analysis' ))
            return null;

        return $object->av_actions_best_practice();     // null: not listed in the BP JSON (N/A), matches neither
    },
    'arg' => false,
    'help' => "'securityprofiletype=virus'"
);
RQuery::$defaultFilters['securityprofile']['av.actions']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiVirusProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'virus' && $object->secprof_type != 'virus-and-wildfire-analysis' ))
            return null;

        return $object->av_actions_visibility();     // null: not listed in the JSON (N/A), matches neither
    },
    'arg' => false,
    'help' => "'securityprofiletype=virus'"
);
RQuery::$defaultFilters['securityprofile']['av.mica-engine']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiVirusProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'virus' && $object->secprof_type != 'virus-and-wildfire-analysis' ))
            return null;

        if( $object instanceof VirusAndWildfireProfile )
            return $object->av_inline_ml_best_practice();

        return $object->cloud_inline_analysis_best_practice($object->owner->bp_json_file);
    },
    'arg' => false,
    'help' => "'securityprofiletype=virus' e.g. 'filter=(av.mica-engine is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['av.mica-engine']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiVirusProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'virus' && $object->secprof_type != 'virus-and-wildfire-analysis' ))
            return null;

        if( $object instanceof VirusAndWildfireProfile )
            return $object->av_inline_ml_visibility();

        return $object->cloud_inline_analysis_visibility($object->owner->bp_json_file);
    },
    'arg' => false,
    'help' => "'securityprofiletype=virus' e.g. 'filter=(av.mica-engine is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['av']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiVirusProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'virus' && $object->secprof_type != 'virus-and-wildfire-analysis' ))
            return null;

        // SCM virus-and-wildfire-analysis profile: only its antivirus part
        if( $object instanceof VirusAndWildfireProfile )
            return $object->av_is_best_practice();

        return $object->is_best_practice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=virus' e.g. 'filter=(av is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['av']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiVirusProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'virus' && $object->secprof_type != 'virus-and-wildfire-analysis' ))
            return null;

        // SCM virus-and-wildfire-analysis profile: only its antivirus part
        if( $object instanceof VirusAndWildfireProfile )
            return $object->av_is_visibility();

        return $object->is_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=virus' e.g. 'filter=(av is.vis)'"
);
RQuery::$defaultFilters['securityprofile']['av']['operators']['is.adoption'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiVirusProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'virus' && $object->secprof_type != 'virus-and-wildfire-analysis' ))
            return null;

        // SCM virus-and-wildfire-analysis profile: only its antivirus part
        if( $object instanceof VirusAndWildfireProfile )
            return $object->av_is_adoption();

        return $object->is_adoption();
    },
    'arg' => false,
    'help' => "'securityprofiletype=virus' e.g. 'filter=(av is.adoption)'"
);
RQuery::$defaultFilters['securityprofile']['as.mica-engine']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'spyware' )
            return null;

        return $object->cloud_inline_analysis_best_practice($object->owner->bp_json_file);
    },
    'arg' => false,
    'help' => "'securityprofiletype=spyware' e.g. 'filter=(as.mica-engine is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['as.mica-engine']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'spyware' )
            return null;

        return $object->cloud_inline_analysis_visibility($object->owner->bp_json_file);
    },
    'arg' => false,
    'help' => "'securityprofiletype=spyware' e.g. 'filter=(as.mica-engine is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['as.rules']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'spyware' )
            return null;

        return $object->spyware_rules_best_practice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=spyware' e.g. 'filter=(as.rules is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['as.rules']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'spyware' )
            return null;

        return $object->spyware_rules_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=spyware' e.g. 'filter=(as.rules is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['as']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'spyware' )
            return null;

        return $object->is_best_practice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=spyware' e.g. 'filter=(as is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['as']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'spyware' )
            return null;

        return $object->is_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=spyware' e.g. 'filter=(as is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['as']['operators']['is.adoption'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'spyware' )
            return null;

        return $object->is_adoption();
    },
    'arg' => false,
    'help' => "'securityprofiletype=spyware' e.g. 'filter=(as is.adoption)'"
);
RQuery::$defaultFilters['securityprofile']['vp.mica-engine']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var VulnerabilityProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'vulnerability' )
            return null;

        return $object->cloud_inline_analysis_best_practice($object->owner->bp_json_file);
    },
    'arg' => false,
    'help' => "'securityprofiletype=vulnerability' e.g. 'filter=(vp.mica-engine is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['vp.mica-engine']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var VulnerabilityProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'vulnerability' )
            return null;

        return $object->cloud_inline_analysis_visibility($object->owner->bp_json_file);
    },
    'arg' => false,
    'help' => "'securityprofiletype=vulnerability' e.g. 'filter=(vp.mica-engine is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['vp.rules']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var VulnerabilityProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'vulnerability' )
            return null;

        return $object->vulnerability_rules_best_practice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=vulnerability' e.g. 'filter=(vp.rules is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['vp.rules']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var VulnerabilityProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'vulnerability' )
            return null;

        return $object->vulnerability_rules_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=vulnerability' e.g. 'filter=(vp.rules is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['vp']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var VulnerabilityProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'vulnerability' )
            return null;

        return $object->is_best_practice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=vulnerability' e.g. 'filter=(vb is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['vp']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var VulnerabilityProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'vulnerability' )
            return null;

        return $object->is_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=vulnerability' e.g. 'filter=(vb is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['vp']['operators']['is.adoption'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var VulnerabilityProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'vulnerability' )
            return null;

        return $object->is_adoption();
    },
    'arg' => false,
    'help' => "'securityprofiletype=vulnerability' e.g. 'filter=(vb is.adoption)'"
);
RQuery::$defaultFilters['securityprofile']['dns-list.action']['operators']['has'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;
        $value = $context->value;

        if( is_string($object) || ($object->secprof_type != 'spyware' && $object->secprof_type != 'dns-security' ))
            return null;

        $tmp_value_array = array( 'alert','allow','block','sinkhole');

        if( !in_array($value, $tmp_value_array) )
            derr("filter-value: '".$value."' is not a valid value for dns-list.action filter");

        if( isset($object->additional['botnet-domain']) && isset($object->additional['botnet-domain']['lists']) )
        {
            foreach( $object->additional['botnet-domain']['lists'] as $rule)
            {
                /** @var DNSPolicy $rule */

                if( $rule->action() == $value )
                    return TRUE;
            }
        }

        return FALSE;
    },
    'arg' => true,
    'ci' => array(
        'fString' => '(%PROP% sinkhole)',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=spyware' e.g. 'filter=(dns-list.action has sinkhole)' possible values: alert/allow/block/sinkhole"
);
RQuery::$defaultFilters['securityprofile']['dns-list']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'spyware' && $object->secprof_type != 'dns-security' ) )
            return null;

        return $object->spyware_dnslist_best_practice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=spyware' e.g. 'filter=(dns-list is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['dns-list']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'spyware' && $object->secprof_type != 'dns-security' ))
            return null;

        return $object->spyware_dnslist_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=spyware' e.g. 'filter=(dns-list is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['dns-list']['operators']['is.adoption'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'spyware' && $object->secprof_type != 'dns-security' ))
            return null;

        return $object->spyware_dnslist_adoption();
    },
    'arg' => false,
    'help' => "'securityprofiletype=spyware' e.g. 'filter=(dns-list is.adoption)'"
);
RQuery::$defaultFilters['securityprofile']['dns-list.packet-capture']['operators']['has'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;
        $value = $context->value;

        if( is_string($object) || ($object->secprof_type != 'spyware' && $object->secprof_type != 'dns-security' ))
            return null;

        $tmp_value_array = array( 'disable','single-packet','extended-capture');

        if( !in_array($value, $tmp_value_array) )
            derr("filter-value: '".$value."' is not a valid value for dns-list.packet-capture filter");

        if( isset($object->additional['botnet-domain']) && isset($object->additional['botnet-domain']['lists']) )
        {
            foreach( $object->additional['botnet-domain']['lists'] as $name)
            {
                /** @var DNSPolicy $name the entries are DNSPolicy objects, not arrays */
                if( is_object($name) && $name->packetCapture() == $value )
                    return TRUE;
            }
        }

        return FALSE;
    },
    'arg' => true,
    'ci' => array(
        'fString' => '(%PROP% disable)',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=spyware' e.g. 'filter=(dns-list.packet-capture has disable)' possible values: disable/single-packet/extended-capture"
);

RQuery::$defaultFilters['securityprofile']['dns-security.action']['operators']['has'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;
        $value = $context->value;

        if( is_string($object) || ($object->secprof_type != 'spyware' && $object->secprof_type != 'dns-security' ))
            return null;

        $tmp_value_array = array( 'default','allow','block','sinkhole');

        if( !in_array($value, $tmp_value_array) )
            derr("filter-value: '".$value."' is not a valid value for dns-list.action filter");

        if( isset($object->additional['botnet-domain']) && isset($object->additional['botnet-domain']['dns-security-categories']) )
        {
            foreach( $object->additional['botnet-domain']['dns-security-categories'] as $name)
            {
                /** @var DNSPolicy $name the entries are DNSPolicy objects, not arrays */
                if( is_object($name) && $name->action() == $value )
                    return TRUE;
            }
        }

        return FALSE;
    },
    'arg' => true,
    'ci' => array(
        'fString' => '(%PROP% sinkhole)',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=spyware' e.g. 'filter=(dns-security.action has sinkhole)' possible values: default/allow/block/sinkhole"
);
RQuery::$defaultFilters['securityprofile']['dns-security.packet-capture']['operators']['has'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;
        $value = $context->value;

        if( is_string($object) || ($object->secprof_type != 'spyware' && $object->secprof_type != 'dns-security' ))
            return null;

        $tmp_value_array = array( 'disable','single-packet','extended-capture');

        if( !in_array($value, $tmp_value_array) )
            derr("filter-value: '".$value."' is not a valid value for dns-list.packet-capture filter");

        if( isset($object->additional['botnet-domain']) && isset($object->additional['botnet-domain']['dns-security-categories']) )
        {
            foreach( $object->additional['botnet-domain']['dns-security-categories'] as $name)
            {
                /** @var DNSPolicy $name the entries are DNSPolicy objects, not arrays */
                if( is_object($name) && $name->packetCapture() == $value )
                    return TRUE;
            }
        }

        return FALSE;
    },
    'arg' => true,
    'ci' => array(
        'fString' => '(%PROP% disable)',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => "'securityprofiletype=spyware' e.g. 'filter=(dns-security.packet-capture has disable)' possible values: disable/single-packet/extended-capture"
);
RQuery::$defaultFilters['securityprofile']['dns-security']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'spyware' && $object->secprof_type != 'dns-security' ))
            return null;

        return $object->bpCombineRead( function() use ( $object ) { return array( $object->spyware_dns_security_best_practice(), $object->spyware_advanced_dns_security_best_practice() ); } );
    },
    'arg' => false,
    'help' => "'securityprofiletype=spyware' e.g. 'filter=(dns-security is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['dns-security']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'spyware' && $object->secprof_type != 'dns-security' ))
            return null;

        return $object->bpCombineRead( function() use ( $object ) { return array( $object->spyware_dns_security_visibility(), $object->spyware_advanced_dns_security_visibility() ); } );
    },
    'arg' => false,
    'help' => "'securityprofiletype=spyware' e.g. 'filter=(dns-security is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['dns-security']['operators']['is.adoption'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var AntiSpywareProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'spyware' && $object->secprof_type != 'dns-security' ))
            return null;

        return $object->spyware_dns_security_adoption();
    },
    'arg' => false,
    'help' => "'securityprofiletype=spyware' e.g. 'filter=(dns-security is.adoption)'"
);

RQuery::$defaultFilters['securityprofile']['threat-rule']['operators']['has.from.query'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'spyware' and $object->secprof_type != 'vulnerability' ))
            return null;

        if( count($object->rules_obj) == 0 )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");

        $errorMessage = '';

        if( !isset($context->cachedSubRQuery) )
        {
            $rQuery = new RQuery('threat-rule');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        else
            $rQuery = $context->cachedSubRQuery;

        foreach( $context->object->rules_obj as $member )
        {
            if( $rQuery->matchSingleObject(array('object' => $member, 'nestedQueries' => &$context->nestedQueries)) )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE,
    'help' => "'securityprofiletype=spyware,vulnerability,file-blocking,wildfire-analysis' example: 'filter=(threat-rule has.from.query subquery1)' 'subquery1=(action eq alert)'",
);

RQuery::$defaultFilters['securityprofile']['dns-rule']['operators']['has.from.query'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'spyware' && $object->secprof_type != 'dns-security' ))
            return null;

        if( count($object->dns_rules_obj) == 0 )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");

        $errorMessage = '';

        if( !isset($context->cachedSubRQuery) )
        {
            $rQuery = new RQuery('dns-rule');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        else
            $rQuery = $context->cachedSubRQuery;

        foreach( $context->object->dns_rules_obj as $member )
        {
            if( $rQuery->matchSingleObject(array('object' => $member, 'nestedQueries' => &$context->nestedQueries)) )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE,
    'help' => "'securityprofiletype=spyware' example: 'filter=(dns-rule has.from.query subquery1)' 'subquery1=(action eq alert)'",
);

RQuery::$defaultFilters['securityprofile']['wf.rules']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var WildfireProfile $object */
        $object = $context->object;

        //Todo: 202502 - swaschkut: 20251028
        //class SecurityRule around line 537 - reading of Rule objects, which are not yet created e.g. DLP plugin
        //why could $object be a string?????

        if( is_string($object) || ($object->secprof_type != 'wildfire' && $object->secprof_type != 'virus-and-wildfire-analysis' ))
            return null;

        return $object->wildfire_rules_best_practice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=wildfire-analysis' e.g. 'filter=(wf.rules is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['wf.rules']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var WildfireProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'wildfire' && $object->secprof_type != 'virus-and-wildfire-analysis' ))
            return null;

        return $object->wildfire_rules_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=wildfire-analysis' e.g. 'filter=(wf.rules is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['wf']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var WildfireProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'wildfire' && $object->secprof_type != 'virus-and-wildfire-analysis' ))
            return null;

        // SCM virus-and-wildfire-analysis profile: only its WildFire part
        if( $object instanceof VirusAndWildfireProfile )
            return $object->wf_is_best_practice();

        return $object->is_best_practice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=wildfire-analysis' e.g. 'filter=(wf is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['wf']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var WildfireProfile $object */
        $object = $context->object;

        if( is_string($object) || ( $object->secprof_type != 'wildfire' && $object->secprof_type != 'virus-and-wildfire-analysis' ) )
            return null;

        // SCM virus-and-wildfire-analysis profile: only its WildFire part
        if( $object instanceof VirusAndWildfireProfile )
            return $object->wf_is_visibility();

        return $object->is_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=wildfire-analysis' e.g. 'filter=(wf is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['wf']['operators']['is.adoption'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var WildfireProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'wildfire' && $object->secprof_type != 'virus-and-wildfire-analysis' ) )
            return null;

        // SCM virus-and-wildfire-analysis profile: only its WildFire part
        if( $object instanceof VirusAndWildfireProfile )
            return $object->wf_is_adoption();

        return $object->is_adoption();
    },
    'arg' => false,
    'help' => "'securityprofiletype=wildfire-analysis' e.g. 'filter=(wf is.adoption)'"
);
RQuery::$defaultFilters['securityprofile']['wf.rules']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var WildfireProfile $object */
        $object = $context->object;

        if( is_string($object) || ( $object->secprof_type != 'wildfire' && $object->secprof_type != 'virus-and-wildfire-analysis' ) )
            return null;

        return $object->wildfire_rules_best_practice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=wildfire-analysis' e.g. 'filter=(wf.rules is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['wf.rules']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var WildfireProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'wildfire' && $object->secprof_type != 'virus-and-wildfire-analysis' ) )
            return null;

        return $object->wildfire_rules_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=wildfire-analysis' e.g. 'filter=(wf.rules is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['wf.mica-engine']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var WildfireProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'wildfire' && $object->secprof_type != 'virus-and-wildfire-analysis' ) )
            return null;

        if( $object instanceof VirusAndWildfireProfile )
            return $object->wf_inline_ml_best_practice();

        return $object->cloud_inline_analysis_best_practice($object->owner->bp_json_file);
    },
    'arg' => false,
    'help' => "'securityprofiletype=wildfire-analysis' e.g. 'filter=(wf.mica-engine is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['wf.mica-engine']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var WildfireProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'wildfire' && $object->secprof_type != 'virus-and-wildfire-analysis' ) )
            return null;

        if( $object instanceof VirusAndWildfireProfile )
            return $object->wf_inline_ml_visibility();

        return $object->cloud_inline_analysis_visibility($object->owner->bp_json_file);
    },
    'arg' => false,
    'help' => "'securityprofiletype=wildfire-analysis' e.g. 'filter=(wf.mica-engine is.visibility)'"
);

RQuery::$defaultFilters['securityprofile']['avwf']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var VirusAndWildfireProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'virus-and-wildfire-analysis' ) )
            return null;

        return $object->is_best_practice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=virus-and-wildfire-analysis' e.g. 'filter=(avwf is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['avwf']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var VirusAndWildfireProfile $object */
        $object = $context->object;

        if( is_string($object) || ($object->secprof_type != 'virus-and-wildfire-analysis' ) )
            return null;

        return $object->is_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=virus-and-wildfire-analysis' e.g. 'filter=(avwf is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['avwf']['operators']['is.adoption'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var VirusAndWildfireProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'virus-and-wildfire-analysis' )
            return null;

        return $object->is_adoption();
    },
    'arg' => false,
    'help' => "'securityprofiletype=virus-and-wildfire-analysis' e.g. 'filter=(avwf is.adoption)'"
);

RQuery::$defaultFilters['securityprofile']['dnssec']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var DNSSecurityProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'dns-security' )
            return null;

        return $object->is_best_practice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=dns-security' e.g. 'filter=(dnssec is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['dnssec']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var DNSSecurityProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'dns-security' )
            return null;

        return $object->is_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=dns-security' e.g. 'filter=(dnssec is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['dnssec']['operators']['is.adoption'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var DNSSecurityProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'dns-security' )
            return null;

        return $object->is_adoption();
    },
    'arg' => false,
    'help' => "'securityprofiletype=virus' e.g. 'filter=(av is.adoption)'"
);

RQuery::$defaultFilters['securityprofile']['fb.rules']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var FileBlockingProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'file-blocking' )
            return null;

        return $object->fileblocking_rules_best_practice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=file-blocking' e.g. 'filter=(fb.rules is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['fb.rules']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var FileBlockingProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'file-blocking' )
            return null;

        return $object->fileblocking_rules_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=file-blocking' e.g. 'filter=(fb.rules is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['fb']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var FileBlockingProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'file-blocking' )
            return null;

        return $object->is_best_practice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=file-blocking' e.g. 'filter=(fb is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['fb']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var FileBlockingProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'file-blocking' )
            return null;

        return $object->is_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=file-blocking' e.g. 'filter=(fb is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['fb']['operators']['is.adoption'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var FileBlockingProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'file-blocking' )
            return null;

        return $object->is_adoption();
    },
    'arg' => false,
    'help' => "'securityprofiletype=file-blocking' e.g. 'filter=(fb is.adoption)'"
);
RQuery::$defaultFilters['securityprofile']['df']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var DataFilteringProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'data-filtering' )
            return null;

        $result = $object->is_visibility();
        if( $result !== null )
            return $result;

        // no Data Filtering check in the BP JSON: Data Filtering has no stricter test than adoption, so the
        // visibility figure is the adoption figure (as develop). Only "data-filtering": { "visibility": false }
        // in the BP JSON keeps it N/A (null). 'df is.visibility.na' wraps this function, so it follows.
        $json = PH::getBPjsonFile();
        if( is_array( $json ) && isset( $json['data-filtering']['visibility'] ) && $json['data-filtering']['visibility'] === FALSE )
            return null;

        return $object->is_adoption();
    },
    'arg' => false,
    'help' => "'securityprofiletype=data-filtering' e.g. 'filter=(df is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['df']['operators']['is.adoption'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var DataFilteringProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'data-filtering' )
            return null;

        return $object->is_adoption();
    },
    'arg' => false,
    'help' => "'securityprofiletype=data-filtering' e.g. 'filter=(df is.adoption)'"
);
RQuery::$defaultFilters['securityprofile']['url']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var URLProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        return $object->is_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=url-filtering' e.g. 'filter=(url is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['url']['operators']['is.adoption'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var URLProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        return $object->is_adoption();
    },
    'arg' => false,
    'help' => "'securityprofiletype=url-filtering' e.g. 'filter=(url is.adoption)'"
);
RQuery::$defaultFilters['securityprofile']['url']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var URLProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        return $object->is_best_practice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=url-filtering' e.g. 'filter=(url is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['url.user-credential-detection']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var URLProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        return $object->credential_is_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=url-filtering' e.g. 'filter=(url.user-credential-detection is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['url.user-credential-detection']['operators']['is.adoption'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var URLProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        return $object->credential_is_adoption();
    },
    'arg' => false,
    'help' => "'securityprofiletype=url-filtering' e.g. 'filter=(url.user-credential-detection is.adoption)'"
);
RQuery::$defaultFilters['securityprofile']['url.user-credential-detection']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var URLProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        return $object->credential_is_best_practice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=url-filtering' e.g. 'filter=(url.user-credential-detection is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['url.user-credential-detection']['operators']['allow.is.set'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var URLProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        return count($object->allow_credential) > 0;
    },
    'arg' => false,
    'help' => "'securityprofiletype=url-filtering' e.g. 'filter=(user-credential-detection allow.is.set)'"
);
RQuery::$defaultFilters['securityprofile']['url.site-access']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var URLProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        return $object->site_access_is_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=url-filtering' e.g. 'filter=(url.site-access is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['url.site-access']['operators']['is.adoption'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var URLProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        return $object->site_access_is_adoption();
    },
    'arg' => false,
    'help' => "'securityprofiletype=url-filtering' e.g. 'filter=(url.site-access is.adoption)'"
);
RQuery::$defaultFilters['securityprofile']['url.site-access']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var URLProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        return $object->site_access_is_best_practice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=url-filtering' e.g. 'filter=(url.site-access is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['url.site-access']['operators']['allow.is.set'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var URLProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        return count($object->allow) > 0;
    },
    'arg' => false,
    'help' => "'securityprofiletype=url-filtering' e.g. 'filter=(url.site-access allow.is.set)'"
);
RQuery::$defaultFilters['securityprofile']['url.mica-engine']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var URLProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        return $object->mica_engine_is_visibility();
    },
    'arg' => false,
    'help' => "'securityprofiletype=url-filtering' e.g. 'filter=(url.mica-engine is.visibility)'"
);
RQuery::$defaultFilters['securityprofile']['url.mica-engine']['operators']['is.best-practice'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var URLProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        return $object->mica_engine_is_bestpractice();
    },
    'arg' => false,
    'help' => "'securityprofiletype=url-filtering' e.g. 'filter=(url.mica-engine is.best-practice)'"
);
RQuery::$defaultFilters['securityprofile']['url.mica-engine']['operators']['is.adoption'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        /** @var URLProfile $object */
        $object = $context->object;

        if( is_string($object) || $object->secprof_type != 'url-filtering' )
            return null;

        return $object->mica_engine_is_adoption();
    },
    'arg' => false,
    'help' => "'securityprofiletype=url-filtering' e.g. 'filter=(url.mica-engine is.best-practice)'"
);

RQuery::$defaultFilters['securityprofile']['object']['operators']['is.visibility'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        $object = $context->object;

        if( is_string($object) )
            return null;

        if( get_class( $object ) == "PredefinedSecurityProfileURL"
            || get_class( $object ) == "customURLProfile"
        )
            return null;

        return $object->is_visibility();
    },
    'arg' => FALSE
);
RQuery::$defaultFilters['securityprofile']['device']['operators']['is.buckbeak'] = array(
    'Function' => function (SecurityProfileRQueryContext $context) {
        $object = $context->object;

        if( is_string($object) )
            return null;

        $rootObject = PH::findRootObjectOrDie($context->object->owner->owner);

        if ( $rootObject->isBuckbeak() )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE
);
// </editor-fold>
/*
 * '<field> is.visibility.na' / '<field> is.best-practice.na': the check returns null for a profile of the field's
 * type - the BP JSON lists nothing to check (N/A). Used by the BP statistics to leave such rules out of the count.
 * The operators wrap 'is.visibility' / 'is.best-practice' of the same field, so the result is the same code.
 */
$bp_na_types = array(
    'cloud-inline-analysis' => array( 'spyware', 'vulnerability', 'virus', 'wildfire' ),
    'av.action' => array( 'virus', 'virus-and-wildfire-analysis' ),
    'av.wildfire-action' => array( 'virus', 'virus-and-wildfire-analysis' ),
    'av.mlav-action' => array( 'virus', 'virus-and-wildfire-analysis' ),
    'av.actions' => array( 'virus', 'virus-and-wildfire-analysis' ),
    'av.mica-engine' => array( 'virus', 'virus-and-wildfire-analysis' ),
    'av' => array( 'virus', 'virus-and-wildfire-analysis' ),
    'as.mica-engine' => array( 'spyware' ),
    'as.rules' => array( 'spyware' ),
    'as' => array( 'spyware' ),
    'vp.mica-engine' => array( 'vulnerability' ),
    'vp.rules' => array( 'vulnerability' ),
    'vp' => array( 'vulnerability' ),
    'dns-list' => array( 'spyware', 'dns-security' ),
    'dns-security' => array( 'spyware', 'dns-security' ),
    'wf.rules' => array( 'wildfire', 'virus-and-wildfire-analysis' ),
    'wf.mica-engine' => array( 'wildfire', 'virus-and-wildfire-analysis' ),
    'wf' => array( 'wildfire', 'virus-and-wildfire-analysis' ),
    'avwf' => array( 'virus-and-wildfire-analysis' ),
    'dnssec' => array( 'dns-security' ),
    'fb.rules' => array( 'file-blocking' ),
    'fb' => array( 'file-blocking' ),
    'df' => array( 'data-filtering' ),
    'url' => array( 'url-filtering' ),
    'url.user-credential-detection' => array( 'url-filtering' ),
    'url.site-access' => array( 'url-filtering' ),
    'url.mica-engine' => array( 'url-filtering' ),
);
// a profile the check of the field is made for: one of the field's types - and for the DNS checks of an anti-spyware
// profile of SCM: no (its DNS part is the dns-security profile, spyware_dnsPartApplies()), so a rule with only an
// anti-spyware profile counts as "DNS security not set", not as N/A
$bp_na_applies = function( $object, string $field, array $types ): bool {
    if( is_string($object) || !isset($object->secprof_type) || !in_array( $object->secprof_type, $types, TRUE ) )
        return FALSE;
    if( in_array( $field, array( 'dns-list', 'dns-security' ), TRUE ) && $object->secprof_type == 'spyware'
        && method_exists( $object, 'spyware_dnsPartApplies' ) && !$object->spyware_dnsPartApplies() )
        return FALSE;
    return TRUE;
};
foreach( $bp_na_types as $bp_na_field => $bp_na_secprof_types )
{
    foreach( array( 'is.visibility', 'is.best-practice' ) as $bp_na_operator )
    {
        if( !isset( RQuery::$defaultFilters['securityprofile'][$bp_na_field]['operators'][$bp_na_operator]['Function'] ) )
            continue;
        $bp_na_function = RQuery::$defaultFilters['securityprofile'][$bp_na_field]['operators'][$bp_na_operator]['Function'];

        RQuery::$defaultFilters['securityprofile'][$bp_na_field]['operators'][$bp_na_operator.'.na'] = array(
            'Function' => function (SecurityProfileRQueryContext $context) use ( $bp_na_function, $bp_na_secprof_types, $bp_na_applies, $bp_na_field ) {
                // a profile of another type: the check does not apply to it (that is not N/A)
                if( !$bp_na_applies( $context->object, $bp_na_field, $bp_na_secprof_types ) )
                    return FALSE;

                return $bp_na_function( $context ) === null;
            },
            'arg' => false,
            'help' => "N/A: the BP JSON lists nothing to check for this profile ('".$bp_na_operator."' returns null); securityprofiletype=".implode( ",", $bp_na_secprof_types )
        );

        // the opposite for a profile of the field's types: the check says something (TRUE or FALSE). A rule with two
        // profiles of the field (SCM: anti-spyware with its DNS part N/A + a dns-security profile) is N/A only when no
        // profile is '.checked' (PH: StatCollectorTrait::bp_na_count())
        RQuery::$defaultFilters['securityprofile'][$bp_na_field]['operators'][$bp_na_operator.'.checked'] = array(
            'Function' => function (SecurityProfileRQueryContext $context) use ( $bp_na_function, $bp_na_secprof_types, $bp_na_applies, $bp_na_field ) {
                if( !$bp_na_applies( $context->object, $bp_na_field, $bp_na_secprof_types ) )
                    return FALSE;

                return $bp_na_function( $context ) !== null;
            },
            'arg' => false,
            'help' => "checked: the BP JSON lists something to check for this profile ('".$bp_na_operator."' returns TRUE or FALSE); securityprofiletype=".implode( ",", $bp_na_secprof_types )
        );
    }
}
unset( $bp_na_types, $bp_na_field, $bp_na_secprof_types, $bp_na_operator, $bp_na_function, $bp_na_applies );
