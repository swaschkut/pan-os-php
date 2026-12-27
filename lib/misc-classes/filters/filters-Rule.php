<?php


// <editor-fold desc=" ***** Rule filters *****" defaultstate="collapsed" >

//                                              //
//                Zone Based Actions            //
//                                              //
RQuery::$defaultFilters['rule']['from']['operators']['has'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( $object->isPbfRule() && !$object->isZoneBased() )
            return $object->from->hasInterface($value) === TRUE;

        if( $object->isDoSRule() && !$object->isZoneBasedFrom() )
            return $object->from->hasInterface($value) === TRUE;

        return $object->from->hasZone($value) === TRUE;
    },
    'arg' => TRUE,
    'argObjectFinder' => function( $object, $value ) {
        return $object->from->centralStore()->find( $value );
    }


);
RQuery::$defaultFilters['rule']['from']['operators']['has.only'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( $object->isPbfRule() && !$object->isZoneBased() )
            return $object->from->hasInterface($value) === TRUE && $object->from->count() == 1;
        if( $object->isDoSRule() && !$object->isZoneBasedFrom() )
            return $object->from->hasInterface($value) === TRUE && $object->from->count() == 1;

        return $object->from->count() == 1 && $object->from->hasZone($value) === TRUE;
    },
    'arg' => TRUE,
    'argObjectFinder' => function( $object, $value ) {
        return $object->from->centralStore()->find( $value );
    }
);
RQuery::$defaultFilters['rule']['from']['operators']['has.from.query'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        if( $rule->from->isAny() )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");


        $errorMessage = '';

        if( !isset($context->cachedSubRQuery) )
        {
            $rQuery = new RQuery('zone');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        else
            $rQuery = $context->cachedSubRQuery;

        foreach( $rule->from->getAll() as $key => $zone )
        {
            if( $zone !== null )
            {
                if( $rQuery->matchSingleObject(array('object' => $zone, 'nestedQueries' => &$context->nestedQueries)) )
                    return TRUE;
            }
        }

        return FALSE;
    },
    'arg' => TRUE,
    'help' => 'example: \'filter=(from has.from.query subquery1)\' \'subquery1=(zpp is.set)\'',
);
RQuery::$defaultFilters['rule']['from']['operators']['all.has.from.query'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        if( $rule->from->isAny() )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");

        $errorMessage = '';

        if( !isset($context->cachedSubRQuery) )
        {
            $rQuery = new RQuery('zone');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        else
            $rQuery = $context->cachedSubRQuery;

        $found = FALSE;
        foreach( $rule->from->getAll() as $key => $zone )
        {
            /** @var Zone $zone */
            if( $zone !== null )
            {
                if( $rQuery->matchSingleObject(array('object' => $zone, 'nestedQueries' => &$context->nestedQueries)) )
                    $found = TRUE;
                else
                    return FALSE;
            }
        }

        return $found;
    },
    'arg' => TRUE,
    'help' => 'example: \'filter=(from all.has.from.query subquery1)\' \'subquery1=(zpp is.set)\'',
);

/*
RQuery::$defaultFilters['rule']['from']['operators']['all.targets.has.from.query'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        if( $rule->from->isAny() )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");

        $errorMessage = '';
        if( !isset($context->cachedSubRQuery) )
        {
            $rQuery = new RQuery('zone');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        else
            $rQuery = $context->cachedSubRQuery;

        $found = FALSE;
        foreach( $rule->from->getAll() as $zone )
        {
            /** @var Zone $zone */
   /*         if( $zone === null )
                continue;

            $name = $zone->name();

            // Panorama/DG: check each Zone, per one Serial/vsys
            if( isset($rule->from->zonesPerTarget[$name]) )
                $candidates = $rule->from->zonesPerTarget[$name];
            else
                $candidates = array($zone);   // Firewall-Config / NO DG-Kontext: bisheriges Verhalten

            foreach( $candidates as $target => $z )
            {
                // Zone existiert im Stack dieser Firewall nicht -> nicht verifizierbar = ungeschützt
                // (offene Frage aus dem Report; hier ggf. 'continue' statt 'return FALSE')
                if( $z === null )
                    return FALSE;

                if( !$rQuery->matchSingleObject(array('object' => $z, 'nestedQueries' => &$context->nestedQueries)) )
                    return FALSE;

                $found = TRUE;
            }
        }

        return $found;
    },
    'arg' => TRUE,
    'help' => 'like all.has.from.query, but on Panorama checks the zone of every Serial/vsys the rule is deployed to. example: \'filter=(from all.targets.has.from.query subquery1)\' \'subquery1=(zpp is.set)\'',
);
*/

// ALLE Serial/vsys müssen passen
RQuery::$defaultFilters['rule']['from']['operators']['all.targets.has.from.query'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( $rule->from->isAny() )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");
        if( !isset($context->cachedSubRQuery) )
        {
            $errorMessage = '';
            $rQuery = new RQuery('zone');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        $rQuery = $context->cachedSubRQuery;

        $found = FALSE;
        foreach( $rule->from->getAll() as $zone )
        {
            if( $zone === null ) continue;
            foreach( $rule->from->zonesForAllTargets($zone) as $target => $z )
            {
                if( !$rQuery->matchSingleObject(array('object' => $z, 'nestedQueries' => &$context->nestedQueries)) )
                    return FALSE;
                $found = TRUE;
            }
        }
        return $found;
    },
    'arg' => TRUE,
    'help' => 'TRUE if subquery matches on ALL Serial/vsys the rule is deployed to. example: \'filter=(from all.targets.has.from.query subquery1)\' \'subquery1=(zpp is.set)\'',
);

// MINDESTENS EINE Serial/vsys muss passen
RQuery::$defaultFilters['rule']['from']['operators']['targets.has.from.query'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( $rule->from->isAny() )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");
        if( !isset($context->cachedSubRQuery) )
        {
            $errorMessage = '';
            $rQuery = new RQuery('zone');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        $rQuery = $context->cachedSubRQuery;

        foreach( $rule->from->getAll() as $zone )
        {
            if( $zone === null ) continue;
            foreach( $rule->from->zonesForAllTargets($zone) as $target => $z )
            {
                if( $rQuery->matchSingleObject(array('object' => $z, 'nestedQueries' => &$context->nestedQueries)) )
                    return TRUE;
            }
        }
        return FALSE;
    },
    'arg' => TRUE,
    'help' => 'TRUE if subquery matches on AT LEAST ONE Serial/vsys the rule is deployed to. example: \'filter=(from targets.has.from.query subquery1)\' \'subquery1=!(zpp is.set)\'',
);


RQuery::$defaultFilters['rule']['to']['operators']['has'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( $object->isPbfRule() )
            return FALSE;

        if( $object->isDoSRule() && !$object->isZoneBasedTo() )
            return $object->to->hasInterface($value) === TRUE;

        return $object->to->hasZone($value) === TRUE;
    },
    'arg' => TRUE,
    'argObjectFinder' => function ($object, $argument) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( $object->isPbfRule() )
            return FALSE;

        return $object->to->centralStore()->find($argument);
    },
    'help' => 'returns TRUE if field TO is using zone mentionned in argument. Ie: "(to has Untrust)"'
);
RQuery::$defaultFilters['rule']['to']['operators']['has.only'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( $object->isPbfRule() )
            return FALSE;

        if( $object->isDoSRule() && !$object->isZoneBasedFrom() )
            return $object->to->hasInterface($value) === TRUE && $object->to->count() == 1;

        return $object->to->count() == 1 && $object->to->hasZone($value) === TRUE;
    },
    'arg' => TRUE,
    'argObjectFinder' => function( $object, $value ) {
        // a PBF rule has no 'to' zone: FALSE - the filter is not for it
        if( $object->isPbfRule() || $object->to === null )
            return FALSE;
        return $object->to->centralStore()->find( $value );
    }
);
RQuery::$defaultFilters['rule']['to']['operators']['has.from.query'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        // a PBF rule has no 'to' zone
        if( $rule->isPbfRule() || $rule->to === null )
            return FALSE;

        if( $rule->to->isAny() )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");


        $errorMessage = '';

        if( !isset($context->cachedSubRQuery) )
        {
            $rQuery = new RQuery('zone');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        else
            $rQuery = $context->cachedSubRQuery;

        foreach( $rule->to->getAll() as $key => $zone )
        {
            if( $zone !== null )
            {
                if( $rQuery->matchSingleObject(array('object' => $zone, 'nestedQueries' => &$context->nestedQueries)) )
                    return TRUE;
            }
        }

        return FALSE;
    },
    'arg' => TRUE,
    'help' => 'example: \'filter=(to has.from.query subquery1)\' \'subquery1=(zpp is.set)\'',
);
RQuery::$defaultFilters['rule']['to']['operators']['all.has.from.query'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        // a PBF rule has no 'to' zone
        if( $rule->isPbfRule() || $rule->to === null )
            return FALSE;

        if( $rule->to->isAny() )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");


        $errorMessage = '';

        if( !isset($context->cachedSubRQuery) )
        {
            $rQuery = new RQuery('zone');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        else
            $rQuery = $context->cachedSubRQuery;

        $found = FALSE;
        foreach( $rule->to->getAll() as $key => $zone )
        {
            if( $zone !== null )
            {
                if( $rQuery->matchSingleObject(array('object' => $zone, 'nestedQueries' => &$context->nestedQueries)) )
                    return FALSE;
                else
                    $found = TRUE;
            }
        }

        return $found;
    },
    'arg' => TRUE,
    'help' => 'example: \'filter=(to all.has.from.query subquery1)\' \'subquery1=(zpp is.set)\'',
);

RQuery::$defaultFilters['rule']['from']['operators']['has.regex'] = array(
    'Function' => function (RuleRQueryContext $context) {
        foreach( $context->object->from->zones() as $zone )
        {
            $matching = preg_match($context->value, $zone->name());
            if( $matching === FALSE )
                derr("regular expression error on '{$context->value}'");
            if( $matching === 1 )
                return TRUE;
        }
        return FALSE;
    },
    'arg' => TRUE,
);
RQuery::$defaultFilters['rule']['to']['operators']['has.regex'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( $context->object->isPbfRule() )
            return FALSE;

        foreach( $context->object->to->zones() as $zone )
        {
            $matching = preg_match($context->value, $zone->name());
            if( $matching === FALSE )
                derr("regular expression error on '{$context->value}'");
            if( $matching === 1 )
                return TRUE;
        }
        return FALSE;
    },
    'arg' => TRUE,
);

RQuery::$defaultFilters['rule']['from.count']['operators']['>,<,=,!'] = array(
    'eval' => function( $object, &$nestedQueries, $value, $operator ) {
        return !$object->isPbfRule() && RQuery::compare( $object->from->count(), $operator, $value );
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['to.count']['operators']['>,<,=,!'] = array(
    'eval' => function( $object, &$nestedQueries, $value, $operator ) {
        return !$object->isPbfRule() && RQuery::compare( $object->to->count(), $operator, $value );
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['from']['operators']['is.any'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( $context->object->isPbfRule() )
            return FALSE;

        return $context->object->from->isAny();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['to']['operators']['is.any'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( $context->object->isPbfRule() )
            return FALSE;

        return $context->object->to->isAny();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['from']['operators']['is.in.file'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $object = $context->object;

        if( !isset($context->cachedList) )
        {
            if( !file_exists($context->value) )
                derr("cannot find file '{$context->value}'", null, FALSE);

            $text = file_get_contents($context->value);

            if( $text === FALSE )
                derr("cannot open file '{$context->value}");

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

        $return = FALSE;
        foreach( $list as $zone => $truefalse )
        {
            if( $object->from->hasZone($zone) )
                $return = TRUE;
        }

        return $return;
    },
    'arg' => TRUE,
    'help' => 'returns TRUE if rule name matches one of the names found in text file provided in argument'
);

RQuery::$defaultFilters['rule']['to']['operators']['is.in.file'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $object = $context->object;

        if( !isset($context->cachedList) )
        {
            if( !file_exists($context->value) )
                derr("cannot find file '{$context->value}'", null, FALSE);

            $text = file_get_contents($context->value);

            if( $text === FALSE )
                derr("cannot open file '{$context->value}");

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

        // a PBF rule has no 'to' zone
        if( $object->isPbfRule() || $object->to === null )
            return FALSE;

        $return = FALSE;
        foreach( $list as $zone => $truefalse )
        {
            if( $object->to->hasZone($zone) )
                $return = TRUE;
        }

        return $return;
    },
    'arg' => TRUE,
    'help' => 'returns TRUE if rule name matches one of the names found in text file provided in argument'
);
RQuery::$defaultFilters['rule']['from']['operators']['has.same.to.zone'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( $context->object->isPbfRule() )
            return null;

        $fromZones = $context->object->from;
        $toZones = $context->object->to;

        if( count($fromZones->zones()) === count($toZones->zones()))
        {
            if( $fromZones->includesContainer( $toZones ) && $toZones->includesContainer( $fromZones ) )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['to']['operators']['has.same.from.zone'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( $context->object->isPbfRule() )
            return null;

        $fromZones = $context->object->from;
        $toZones = $context->object->to;

        if( count($fromZones->zones()) === count($toZones->zones()))
        {
            if( $fromZones->includesContainer( $toZones ) && $toZones->includesContainer( $fromZones ) )
            return TRUE;
        }

        return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
//                                              //
//                NAT Based Filters     //
//
RQuery::$defaultFilters['rule']['natruletype']['operators']['is'] = array(
    'Function' => function (RuleRQueryContext $context) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( !$context->object->isNatRule() )
            return FALSE;

        if( !in_array( $context->value, $context->object->getNatRuleTypeArray() ) )
        {
            mwarning( "Nat Rule Type: ". $context->value ." is not suppoerted. Please pick a supported one: ".implode(",", $context->object->getNatRuleTypeArray()) );
            return False;
        }

        if( $context->object->getNatRuleType() == $context->value )
            return True;

        return FALSE;
    },
    'arg' => TRUE,
    'help' => 'supported filter: \'ipv4\', \'nat64\', \'ptv6\'',
);
//                                              //
//                NAT Dst/Src Based Filters     //
//                                              //
RQuery::$defaultFilters['rule']['snatinterface']['operators']['has.regex'] = array(
    'Function' => function (RuleRQueryContext $context) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( !$context->object->isNatRule() )
            return FALSE;

        if( $context->object->snatinterface === null )
            return FALSE;

        $matching = preg_match($context->value, $context->object->snatinterface );
        if( $matching === FALSE )
            derr("regular expression error on '{$context->value}'");
        if( $matching === 1 )
            return TRUE;
        else
            return FALSE;
    },
    'arg' => TRUE
);
RQuery::$defaultFilters['rule']['snatinterface']['operators']['is.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( !$context->object->isNatRule() )
            return FALSE;

        if( $context->object->snatinterface === null )
            return FALSE;

        return TRUE;
    },
    'arg' => FALSe
);
RQuery::$defaultFilters['rule']['snathost']['operators']['has'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( !$object->isNatRule() ) return FALSE;

        return $object->snathosts->has($value) === TRUE;
    },
    'arg' => TRUE,
    'argObjectFinder' => function( $object, $value ) {
        return $object->owner->owner->addressStore->find( $value );
    }

);
RQuery::$defaultFilters['rule']['snathost']['operators']['has.from.query'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $object = $context->object;

        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( !$object->isNatRule() ) return FALSE;

        if( $object->snathosts->count() == 0 )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");

        $errorMessage = '';

        if( !isset($context->cachedSubRQuery) )
        {
            $rQuery = new RQuery('address');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        else
            $rQuery = $context->cachedSubRQuery;

        foreach( $context->object->snathosts->all() as $member )
        {
            if( $rQuery->matchSingleObject(array('object' => $member, 'nestedQueries' => &$context->nestedQueries)) )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE,
    'help' => 'example: \'filter=(snathost has.from.query subquery1)\' \'subquery1=(netmask < 32)\'',
);
RQuery::$defaultFilters['rule']['snathost.count']['operators']['>,<,=,!'] = array(
    'eval' => function( $object, &$nestedQueries, $value, $operator ) {
        return $object->isNatRule() && RQuery::compare( $object->snathosts->count(), $operator, $value );
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['dnathost']['operators']['has'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( !$object->isNatRule() ) return FALSE;
        if( $object->dnathost === null ) return FALSE;

        return $object->dnathost === $value;
    },
    'arg' => TRUE,
    'argObjectFinder' => function( $object, $value ) {
        return $object->owner->owner->addressStore->find( $value );
    }
);

RQuery::$defaultFilters['rule']['dnathost']['operators']['included-in.full'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isNatRule() ) return null;
        if( $context->object->dnathost === null ) return null;
        return $context->object->dnathost->includedInIP4Network($context->value) == 1;
    },
    'arg' => TRUE,
    'argDesc' => 'ie: 192.168.0.0/24 | 192.168.50.10/32 | 192.168.50.10 | 10.0.0.0-10.33.0.0',
    'ci' => array(
        'fString' => '(%PROP% 1.1.1.1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['dnathost']['operators']['included-in.partial'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isNatRule() ) return null;
        if( $context->object->dnathost === null ) return null;
        return $context->object->dnathost->includedInIP4Network($context->value) == 2;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1.1.1.1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['dnathost']['operators']['included-in.full.or.partial'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isNatRule() ) return null;
        if( $context->object->dnathost === null ) return null;
        return $context->object->dnathost->includedInIP4Network($context->value) > 0;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1.1.1.1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['dnathost']['operators']['includes.full'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isNatRule() ) return null;
        if( $context->object->dnathost === null ) return null;
        return $context->object->dnathost->includesIP4Network($context->value) == 1;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1.1.1.1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['dnathost']['operators']['includes.partial'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isNatRule() ) return null;
        if( $context->object->dnathost === null ) return null;
        return $context->object->dnathost->includesIP4Network($context->value) == 2;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1.1.1.1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['dnathost']['operators']['includes.full.or.partial'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isNatRule() ) return null;
        if( $context->object->dnathost === null ) return null;
        return $context->object->dnathost->includesIP4Network($context->value) > 0;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1.1.1.1)',
        'input' => 'input/panorama-8.0.xml'
    )
);


RQuery::$defaultFilters['rule']['dnatport']['operators']['eq'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( !$object->isNatRule() ) return FALSE;
        if( $object->dnatports === null ) return FALSE;

        return $object->dnatports === $value;
    },
    'arg' => TRUE,
    'argDesc' => 'service port e.g. 80'
);
RQuery::$defaultFilters['rule']['dnatport']['operators']['is.set'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( !$object->isNatRule() ) return FALSE;
        if( $object->dnatports === null ) return FALSE;

        return TRUE;
    },
    'arg' => FALSE,
);


RQuery::$defaultFilters['rule']['dnattype']['operators']['is.static'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isNatRule() ) return null;
        if( $context->object->dnathost === null ) return null;
        if( $context->object->dnattype == 'static' )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE
);
RQuery::$defaultFilters['rule']['dnattype']['operators']['is.dynamic'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isNatRule() ) return null;
        if( $context->object->dnathost === null ) return null;
        if( $context->object->dnattype == 'dynamic' )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE
);


RQuery::$defaultFilters['rule']['dnatdistribution']['operators']['is.round-robin'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( !$object->isNatRule() ) return FALSE;
        if( $object->dnattype !== "dynamic" ) return FALSE;

        return $object->dnatdistribution === "round-robin";
    },
    'arg' => FALSE
);
RQuery::$defaultFilters['rule']['dnatdistribution']['operators']['is.source-ip-hash'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( !$object->isNatRule() ) return FALSE;
        if( $object->dnattype !== "dynamic" ) return FALSE;

        return $object->dnatdistribution === "source-ip-hash";
    },
    'arg' => FALSE
);
RQuery::$defaultFilters['rule']['dnatdistribution']['operators']['is.ip-modulo'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( !$object->isNatRule() ) return FALSE;
        if( $object->dnattype !== "dynamic" ) return FALSE;

        return $object->dnatdistribution === "ip-modulo";
    },
    'arg' => FALSE
);
RQuery::$defaultFilters['rule']['dnatdistribution']['operators']['is.ip-hash'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( !$object->isNatRule() ) return FALSE;
        if( $object->dnattype !== "dynamic" ) return FALSE;

        return $object->dnatdistribution === "ip-hash";
    },
    'arg' => FALSE
);
RQuery::$defaultFilters['rule']['dnatdistribution']['operators']['is.least-sessions'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( !$object->isNatRule() ) return FALSE;
        if( $object->dnattype !== "dynamic" ) return FALSE;

        return $object->dnatdistribution === "least-sessions";
    },
    'arg' => FALSE
);
//                                              //
//                SNAT Based Actions            //
//                                              //
RQuery::$defaultFilters['rule']['snat']['operators']['is.static'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isNatRule() ) return FALSE;
        if( !$context->object->sourceNatTypeIs_Static() ) return FALSE;

        return TRUE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['snat']['operators']['is.dynamic-ip'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isNatRule() ) return FALSE;
        if( !$context->object->sourceNatTypeIs_Dynamic() ) return FALSE;

        return TRUE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['snat']['operators']['is.dynamic-ip-and-port'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isNatRule() )
            return FALSE;

        if( !$context->object->sourceNatTypeIs_DIPP() )
            return FALSE;

        return TRUE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['snat']['operators']['is.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isNatRule() ) return FALSE;
        if( $context->object->sourceNatTypeIs_None() ) return FALSE;

        return TRUE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

//                                              //
//                SNAT interface Based Actions            //
//                                              //
RQuery::$defaultFilters['rule']['dst-interface']['operators']['is.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isNatRule() )
            return FALSE;

        return $context->object->hasDestinationInterface();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

//                                              //
//                DNAT Based Actions            //
//                                              //
RQuery::$defaultFilters['rule']['dnat']['operators']['is.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isNatRule() ) return FALSE;
        if( !$context->object->destinationNatIsEnabled() ) return FALSE;

        return TRUE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

//                                              //
//                Dst/Src Based Actions            //
//                                              //



RQuery::$commonFilters['src-dst']['xxx-get.list'] = function (RuleRQueryContext $context) {
    $list = &$context->value;

    if( !isset($context->cachedIP4Mapping) )
    {
        $listMapping = new IP4Map();

        foreach( $list as $item )
            $listMapping->addMap(IP4Map::mapFromText($item), FALSE);

        $listMapping->sortAndRecalculate();

        $context->cachedIP4Mapping = $listMapping;
    }
    else
        $listMapping = $context->cachedIP4Mapping;

    return $listMapping;
};

RQuery::$commonFilters['src-dst']['xxx-is.fully.included.in.list'] = function (RuleRQueryContext $context, AddressRuleContainer $srcOrDst) {
    $f = RQuery::$commonFilters['src-dst']['xxx-get.list'];
    $listMapping = $f($context);

    return $srcOrDst->getIP4Mapping()->includedInOtherMap($listMapping) == 1;
};

RQuery::$commonFilters['src-dst']['xxx-is.partially.included.in.list'] = function (RuleRQueryContext $context, AddressRuleContainer $srcOrDst) {
    $f = RQuery::$commonFilters['src-dst']['xxx-get.list'];
    $listMapping = $f($context);

    return $srcOrDst->getIP4Mapping()->includedInOtherMap($listMapping) == 2;
};

RQuery::$commonFilters['src-dst']['xxx-is.partially.or.fully.included.in.list'] = function (RuleRQueryContext $context, AddressRuleContainer $srcOrDst) {
    $f = RQuery::$commonFilters['src-dst']['xxx-get.list'];
    $listMapping = $f($context);

    return $srcOrDst->getIP4Mapping()->includedInOtherMap($listMapping) > 0;
};

RQuery::$commonFilters['src-dst']['xxx-get.file'] = function (RuleRQueryContext $context) {
    if( !isset($context->cachedList) )
    {
        if( !file_exists($context->value) )
            derr("cannot find file '{$context->value}'", null, FALSE);

        $text = file_get_contents($context->value);

        if( $text === FALSE )
            derr("cannot open file '{$context->value}");

        // ( a file without a line: an empty list - before: foreach() over null )
        $list = array();
        $lines = explode("\n", $text);
        foreach( $lines as $line )
        {
            $line = trim($line);
            if( strlen($line) == 0 )
                continue;
            $list[$line] = $line;
        }
        $context->cachedList = &$list;
    }
    else
        $list = &$context->cachedList;


    /** @var IP4Map $lisMapping */
    if( !isset($context->cachedIP4Mapping) )
    {
        $listMapping = new IP4Map();

        foreach( $list as $item )
            $listMapping->addMap(IP4Map::mapFromText($item), FALSE);

        $listMapping->sortAndRecalculate();

        $context->cachedIP4Mapping = $listMapping;
    }
    else
        $listMapping = $context->cachedIP4Mapping;

    return $listMapping;
};

RQuery::$commonFilters['src-dst']['xxx-is.fully.included.in.file'] = function (RuleRQueryContext $context, AddressRuleContainer $srcOrDst) {
    $f = RQuery::$commonFilters['src-dst']['xxx-get.file'];
    $listMapping = $f($context);

    return $srcOrDst->getIP4Mapping()->includedInOtherMap($listMapping) == 1;
};

RQuery::$commonFilters['src-dst']['xxx-is.partially.included.in.file'] = function (RuleRQueryContext $context, AddressRuleContainer $srcOrDst) {
    $f = RQuery::$commonFilters['src-dst']['xxx-get.file'];
    $listMapping = $f($context);

    return $srcOrDst->getIP4Mapping()->includedInOtherMap($listMapping) == 2;
};

RQuery::$commonFilters['src-dst']['xxx-is.partially.or.fully.included.in.file'] = function (RuleRQueryContext $context, AddressRuleContainer $srcOrDst) {
    $f = RQuery::$commonFilters['src-dst']['xxx-get.file'];
    $listMapping = $f($context);

    return $srcOrDst->getIP4Mapping()->includedInOtherMap($listMapping) > 0;
};


RQuery::$defaultFilters['rule']['src']['operators']['has'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        return $object->source->has($value) === TRUE;
    },
    'arg' => TRUE,
    'argObjectFinder' => function( $object, $value ) {
        return $object->source->parentCentralStore->find( $value );
    }

);
RQuery::$defaultFilters['rule']['src']['operators']['has.edl'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        return $object->source->hasEDL() === TRUE;
    },
    'arg' => FALSE
);
RQuery::$defaultFilters['rule']['src']['operators']['has.only'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        return $object->source->count() == 1 && $object->source->has($value) === TRUE;
    },
    'arg' => TRUE,
    'argObjectFinder' => function( $object, $value ) {
        return $object->source->parentCentralStore->find( $value );
    }
);
RQuery::$defaultFilters['rule']['src']['operators']['has.recursive'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        return $object->source->hasObjectRecursive($value, FALSE) === TRUE;
    },
    'arg' => TRUE,
    'argObjectFinder' => function( $object, $value ) {
        return $object->source->parentCentralStore->find( $value );
    }
);
RQuery::$defaultFilters['rule']['src']['operators']['has.recursive.regex'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $members = $context->object->source->membersExpanded(TRUE);

        foreach( $members as $member )
        {
            $matching = preg_match($context->value, $member->name());
            if( $matching === FALSE )
                derr("regular expression error on '{$context->value}'");
            if( $matching === 1 )
                return TRUE;
        }
        return FALSE;
    },
    'arg' => TRUE
);
RQuery::$defaultFilters['rule']['src.ip.count']['operators']['>,<,=,!'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $members = $context->object->source->membersExpanded(FALSE);

        $arg = $context->value;

        $operator = $context->operator;
        if( $operator == '=' )
            $operator = '==';

        $overallCounter = 0;
        foreach( $members as $member )
        {
            $overallCounter += $member->getIPcount();
        }

        if( $overallCounter == FALSE )
            return FALSE;


        if( RQuery::mathCompare( $overallCounter, $operator, $arg ) )
            return true;

        return FALSE;
    },
    'arg' => TRUE
);
RQuery::$defaultFilters['rule']['dst.ip.count']['operators']['>,<,=,!'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $members = $context->object->destination->membersExpanded(FALSE);

        $arg = $context->value;

        $operator = $context->operator;
        if( $operator == '=' )
            $operator = '==';

        $overallCounter = 0;
        foreach( $members as $member )
        {
            $overallCounter += $member->getIPcount();
        }

        if( $overallCounter == FALSE )
            return FALSE;


        if( RQuery::mathCompare( $overallCounter, $operator, $arg ) )
            return true;

        return FALSE;
    },
    'arg' => TRUE
);
RQuery::$defaultFilters['rule']['dst']['operators']['has'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        return $object->destination->has($value) === TRUE;
    },
    'arg' => TRUE,
    'argObjectFinder' => function( $object, $value ) {
        return $object->destination->parentCentralStore->find( $value );
    }

);
RQuery::$defaultFilters['rule']['dst']['operators']['has.edl'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        return $object->destination->hasEDL() === TRUE;
    },
    'arg' => FALSE
);
RQuery::$defaultFilters['rule']['dst']['operators']['has.only'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        return $object->destination->count() == 1 && $object->destination->has($value) === TRUE;
    },
    'arg' => TRUE,
    'argObjectFinder' => function( $object, $value ) {
        return $object->destination->parentCentralStore->find( $value );
    }
);
RQuery::$defaultFilters['rule']['dst']['operators']['has.recursive'] = array(
    'eval' => function( $object, &$nestedQueries, $value ) {
        return $object->destination->hasObjectRecursive($value, false) === true;
    },
    'arg' => TRUE,
    'argObjectFinder' => function( $object, $value ) {
        return $object->destination->parentCentralStore->find( $value );
    }
);
RQuery::$defaultFilters['rule']['dst']['operators']['has.recursive.regex'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $members = $context->object->destination->membersExpanded(TRUE);

        foreach( $members as $member )
        {
            $matching = preg_match($context->value, $member->name());
            if( $matching === FALSE )
                derr("regular expression error on '{$context->value}'");
            if( $matching === 1 )
                return TRUE;
        }
        return FALSE;
    },
    'arg' => TRUE
);
RQuery::$defaultFilters['rule']['src']['operators']['is.any'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->source->count() == 0;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['dst']['operators']['is.any'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->destination->count() == 0;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['src']['operators']['is.negated'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( $context->object->isNatRule() || $context->object->isDefaultSecurityRule() )
            return FALSE;

        return $context->object->sourceIsNegated();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['dst']['operators']['is.negated'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( $context->object->isNatRule() || $context->object->isDefaultSecurityRule() )
            return FALSE;

        return $context->object->destinationIsNegated();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['src']['operators']['included-in.full'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->source->includedInIP4Network($context->value) == 1;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1.1.1.1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['src']['operators']['included-in.partial'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->source->includedInIP4Network($context->value) == 2;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1.1.1.1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['src']['operators']['included-in.full.or.partial'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->source->includedInIP4Network($context->value) > 0;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1.1.1.1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['src']['operators']['includes.full'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->source->includesIP4Network($context->value) == 1;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1.1.1.1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['src']['operators']['includes.partial'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->source->includesIP4Network($context->value) == 2;
    },
    'arg' => TRUE
,
    'ci' => array(
        'fString' => '(%PROP% 1.1.1.1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['src']['operators']['includes.full.or.partial'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->source->includesIP4Network($context->value) > 0;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1.1.1.1)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['src']['operators']['is.fully.included.in.list'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $f = RQuery::$commonFilters['src-dst']['xxx-is.fully.included.in.list'];
        return $f($context, $context->object->source);
    },
    'arg' => TRUE,
    'argType' => 'commaSeparatedList'
);
RQuery::$defaultFilters['rule']['src']['operators']['is.partially.or.fully.included.in.list'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $f = RQuery::$commonFilters['src-dst']['xxx-is.partially.or.fully.included.in.list'];
        return $f($context, $context->object->source);
    },
    'arg' => TRUE,
    'argType' => 'commaSeparatedList'
);
RQuery::$defaultFilters['rule']['src']['operators']['is.partially.included.in.list'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $f = RQuery::$commonFilters['src-dst']['xxx-is.partially.included.in.list'];
        return $f($context, $context->object->source);
    },
    'arg' => TRUE,
    'argType' => 'commaSeparatedList'
);

RQuery::$defaultFilters['rule']['src']['operators']['is.fully.included.in.file'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $f = RQuery::$commonFilters['src-dst']['xxx-is.fully.included.in.file'];
        return $f($context, $context->object->source);
    },
    'arg' => TRUE
);
RQuery::$defaultFilters['rule']['src']['operators']['is.partially.or.fully.included.in.file'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $f = RQuery::$commonFilters['src-dst']['xxx-is.partially.or.fully.included.in.file'];
        return $f($context, $context->object->source);
    },
    'arg' => TRUE
);
RQuery::$defaultFilters['rule']['src']['operators']['is.partially.included.in.file'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $f = RQuery::$commonFilters['src-dst']['xxx-is.partially.included.in.file'];
        return $f($context, $context->object->source);
    },
    'arg' => TRUE
);

RQuery::$defaultFilters['rule']['dst']['operators']['included-in.full'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->destination->includedInIP4Network($context->value) == 1;
    },
    'arg' => TRUE,
    'argDesc' => 'ie: 192.168.0.0/24 | 192.168.50.10/32 | 192.168.50.10 | 10.0.0.0-10.33.0.0',
    'ci' => array(
        'fString' => '(%PROP% 1.1.1.1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['dst']['operators']['included-in.partial'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->destination->includedInIP4Network($context->value) == 2;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1.1.1.1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['dst']['operators']['included-in.full.or.partial'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->destination->includedInIP4Network($context->value) > 0;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1.1.1.1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['dst']['operators']['includes.full'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->destination->includesIP4Network($context->value) == 1;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1.1.1.1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['dst']['operators']['includes.partial'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->destination->includesIP4Network($context->value) == 2;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1.1.1.1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['dst']['operators']['includes.full.or.partial'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->destination->includesIP4Network($context->value) > 0;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1.1.1.1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['src']['operators']['has.from.query'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( $context->object->source->count() == 0 )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");

        $errorMessage = '';

        if( !isset($context->cachedSubRQuery) )
        {
            $rQuery = new RQuery('address');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        else
            $rQuery = $context->cachedSubRQuery;

        foreach( $context->object->source->all() as $member )
        {
            if( $rQuery->matchSingleObject(array('object' => $member, 'nestedQueries' => &$context->nestedQueries)) )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE,
    'help' => 'example: \'filter=(src has.from.query subquery1)\' \'subquery1=(value ip4.includes-full 10.10.0.1)\'',
);
RQuery::$defaultFilters['rule']['dst']['operators']['has.from.query'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( $context->object->destination->count() == 0 )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");

        $errorMessage = '';

        if( !isset($context->cachedSubRQuery) )
        {
            $rQuery = new RQuery('address');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        else
            $rQuery = $context->cachedSubRQuery;

        foreach( $context->object->destination->all() as $member )
        {
            if( $rQuery->matchSingleObject(array('object' => $member, 'nestedQueries' => &$context->nestedQueries)) )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE,
    'help' => 'example: \'filter=(dst has.from.query subquery1)\' \'subquery1=(value ip4.includes-full 10.10.0.1)\'',
);
RQuery::$defaultFilters['rule']['src']['operators']['has.recursive.from.query'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( $context->object->source->count() == 0 )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");

        $errorMessage = '';

        if( !isset($context->cachedSubRQuery) )
        {
            $rQuery = new RQuery('address');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        else
            $rQuery = $context->cachedSubRQuery;

        foreach( $context->object->source->membersExpanded() as $member )
        {
            if( $rQuery->matchSingleObject(array('object' => $member, 'nestedQueries' => &$context->nestedQueries)) )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE
);
RQuery::$defaultFilters['rule']['dst']['operators']['has.recursive.from.query'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( $context->object->destination->count() == 0 )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");

        $errorMessage = '';

        if( !isset($context->cachedSubRQuery) )
        {
            $rQuery = new RQuery('address');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        else
            $rQuery = $context->cachedSubRQuery;

        #foreach( $context->object->destination->all() as $member )
        foreach( $context->object->destination->membersExpanded() as $member )
        {
            if( $rQuery->matchSingleObject(array('object' => $member, 'nestedQueries' => &$context->nestedQueries)) )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE
);
RQuery::$defaultFilters['rule']['service']['operators']['has.from.query'] = array(
    'Function' => function (RuleRQueryContext $context) {
        // a rule type without a list of services ( NAT: one service, … ) does not match
        if( !isset($context->object->services) || $context->object->services === null )
            return FALSE;
        if( $context->object->services->count() == 0 )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");

        $errorMessage = '';

        if( !isset($context->cachedSubRQuery) )
        {
            $rQuery = new RQuery('service');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        else
            $rQuery = $context->cachedSubRQuery;

        foreach( $context->object->services->all() as $member )
        {
            if( $rQuery->matchSingleObject(array('object' => $member, 'nestedQueries' => &$context->nestedQueries)) )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE,
    'help' => 'example: \'filter=(service has.from.query subquery1)\' \'subquery1=(value regex 8443)\'',
);
RQuery::$defaultFilters['rule']['service']['operators']['has.recursive.from.query'] = array(
    'Function' => function (RuleRQueryContext $context) {
        // a rule type without a list of services ( NAT: one service, … ) does not match
        if( !isset($context->object->services) || $context->object->services === null )
            return FALSE;
        if( $context->object->services->count() == 0 )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");

        $errorMessage = '';

        if( !isset($context->cachedSubRQuery) )
        {
            $rQuery = new RQuery('service');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        else
            $rQuery = $context->cachedSubRQuery;

        foreach( $context->object->services->all() as $member )
        {
            if( $rQuery->matchSingleObject(array('object' => $member, 'nestedQueries' => &$context->nestedQueries)) )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE
);

RQuery::$defaultFilters['rule']['dst']['operators']['is.fully.included.in.list'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $f = RQuery::$commonFilters['src-dst']['xxx-is.fully.included.in.list'];
        return $f($context, $context->object->destination);
    },
    'arg' => TRUE,
    'argType' => 'commaSeparatedList'
);
RQuery::$defaultFilters['rule']['dst']['operators']['is.partially.or.fully.included.in.list'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $f = RQuery::$commonFilters['src-dst']['xxx-is.partially.or.fully.included.in.list'];
        return $f($context, $context->object->destination);
    },
    'arg' => TRUE,
    'argType' => 'commaSeparatedList'
);
RQuery::$defaultFilters['rule']['dst']['operators']['is.partially.included.in.list'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $f = RQuery::$commonFilters['src-dst']['xxx-is.partially.included.in.list'];
        return $f($context, $context->object->destination);
    },
    'arg' => TRUE,
    'argType' => 'commaSeparatedList'
);

RQuery::$defaultFilters['rule']['dst']['operators']['is.fully.included.in.file'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $f = RQuery::$commonFilters['src-dst']['xxx-is.fully.included.in.file'];
        return $f($context, $context->object->destination);
    },
    'arg' => TRUE
);
RQuery::$defaultFilters['rule']['dst']['operators']['is.partially.or.fully.included.in.file'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $f = RQuery::$commonFilters['src-dst']['xxx-is.partially.or.fully.included.in.file'];
        return $f($context, $context->object->destination);
    },
    'arg' => TRUE
);
RQuery::$defaultFilters['rule']['dst']['operators']['is.partially.included.in.file'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $f = RQuery::$commonFilters['src-dst']['xxx-is.partially.included.in.file'];
        return $f($context, $context->object->destination);
    },
    'arg' => TRUE
);

//                                                //
//                Tag Based filters              //
//                                              //
RQuery::$defaultFilters['rule']['tag']['operators']['has'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        return $object->tags->hasTag($value) === TRUE;
    },
    'arg' => TRUE,
    'argObjectFinder' => function( $object, $value ) {
        return $object->tags->centralStore()->find( $value );
    },
    'ci' => array(
        'fString' => '(%PROP% test.tag)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['tag']['operators']['has.nocase'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->tags->hasTag($context->value, FALSE) === TRUE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% test.tag)',
        'input' => 'input/panorama-8.0.xml'
    )

);
RQuery::$defaultFilters['rule']['tag']['operators']['has.regex'] = array(
    'Function' => function (RuleRQueryContext $context) {

        if( !isset( $context->object->tags ) )
            return FALSE;

        foreach( $context->object->tags->tags() as $tag )
        {
            $matching = preg_match($context->value, $tag->name());
            if( $matching === FALSE )
                derr("regular expression error on '{$context->value}'");
            if( $matching === 1 )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% /test-/)',
        'input' => 'input/panorama-8.0.xml'
    )
);
//                                                //
//                Group-Tag Based filters              //
//                                              //
RQuery::$defaultFilters['rule']['group-tag']['operators']['is'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        return $object->grouptag->hasTag( $value ) === TRUE;
    },
    'arg' => TRUE,
    'argObjectFinder' => function( $object, $value ) {
        return $object->tags->centralStore()->find( $value );
    },
    'ci' => array(
        'fString' => '(%PROP% test.tag)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['group-tag']['operators']['is.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDoSRule() &&  !$rule->isPbfRule() && !$rule->isQoSRule() )
            return FALSE;

        if( count($rule->grouptag->getAll() ) > 0 )
            return TRUE;

        return FALSE;
    },
    'arg' => false,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['group-tag']['operators']['is.regex'] = array(
    'Function' => function (RuleRQueryContext $context) {

        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDoSRule() &&  !$rule->isPbfRule() && !$rule->isQoSRule() )
            return FALSE;

        $grouptags = $rule->grouptag->getAll();
        foreach($grouptags as $grouptag)
        {
            if( is_object( $grouptag ) )
            {
                $matching = preg_match($context->value, $grouptag->name());
                if( $matching === FALSE )
                    derr("regular expression error on '{$context->value}'");
                if( $matching === 1 )
                    return TRUE;
            }
        }


        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% /test-/)',
        'input' => 'input/panorama-8.0.xml'
    )
);
//                                              //
//          Application properties              //
//                                              //
RQuery::$defaultFilters['rule']['app']['operators']['is.any'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        return ($rule->isSecurityRule() || $rule->isQoSRule() || $rule->isPbfRule()) && $rule->apps->isAny();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['app']['operators']['has'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        return $object->apps->hasApp($value) === TRUE;
    },
    'arg' => TRUE,
    'argObjectFinder' => function( $object, $value ) {
        // a rule type without applications: not for this rule
        return isset( $object->apps ) ? $object->apps->parentCentralStore->find( $value ) : FALSE;
    },
);
RQuery::$defaultFilters['rule']['app']['operators']['has.nocase'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        return isset( $rule->apps ) && $rule->apps->hasApp($context->value, FALSE) === TRUE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% icmp)',
        'input' => 'input/panorama-8.0.xml'
    )
    //'argObjectFinder' => "\$objectFind=null;\n\$objectFind=\$object->tags->centralStore()->find('!value!');"
);
RQuery::$defaultFilters['rule']['app']['operators']['has.regex'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        if( !isset( $context->object->apps ) )
            return FALSE;

        foreach( $context->object->apps->apps() as $app )
        {
            $matching = preg_match($context->value, $app->name());
            if( $matching === FALSE )
                derr("regular expression error on '{$context->value}'");
            if( $matching === 1 )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% /test-/)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['app']['operators']['has.recursive'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !isset( $rule->apps ) )
            return FALSE;

        foreach( $rule->apps->getAll() as $app)
        {

            if( !$app->isApplicationGroup() &&  !$app->isContainer())
                continue;

            $member = $app->owner->find( $context->value );
            if( $member !== null)
            {
                $references = $member->getReferences();
                foreach( $references as $ref )
                {
                    /** @var ReferenceableObject $ref */
                    if( get_class( $ref->owner ) == "AppStore" )
                    {
                        if( $ref === $app )
                            return TRUE;
                    }
                }
            }
        }

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% ssl)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['app']['operators']['includes.full.or.partial'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !isset( $rule->apps ) )
            return FALSE;

        /** @var Rule|SecurityRule|AppOverrideRule|PbfRule|QoSRule $object */
        return $rule->apps->includesApp($context->value) === TRUE;
    },
    'arg' => TRUE,
    #'argObjectFinder' => "\$objectFind=null;\n\$objectFind=\$object->apps->parentCentralStore->find('!value!');",
    'ci' => array(
        'fString' => '(%PROP% ssl)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['app']['operators']['includes.full.or.partial.nocase'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !isset( $rule->apps ) )
            return FALSE;

        return $rule->apps->includesApp($context->value, FALSE) === TRUE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% ssl)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['app']['operators']['included-in.full.or.partial'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !isset( $rule->apps ) )
            return FALSE;

        /** @var Rule|SecurityRule|AppOverrideRule|PbfRule|QoSRule $object */
        return $rule->apps->includedInApp($context->value) === TRUE;
    },
    'arg' => TRUE,
    #'argObjectFinder' => "\$objectFind=null;\n\$objectFind=\$object->apps->parentCentralStore->find('!value!');",
    'ci' => array(
        'fString' => '(%PROP% ssl)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['app']['operators']['included-in.full.or.partial.nocase'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !isset( $rule->apps ) )
            return FALSE;

        return $rule->apps->includedInApp($context->value, FALSE) === TRUE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% ssl)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['app']['operators']['custom.has.signature'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !isset( $rule->apps ) )
            return FALSE;

        /** @var Rule|SecurityRule|AppOverrideRule|PbfRule|QoSRule $object */
        return $rule->apps->customApphasSignature();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['app']['operators']['has.from.query'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !isset( $context->object->apps ) || $context->object->apps->count() == 0 )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");

        $errorMessage = '';

        if( !isset($context->cachedSubRQuery) )
        {
            $rQuery = new RQuery('application');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        else
            $rQuery = $context->cachedSubRQuery;

        foreach( $context->object->apps->getAll() as $member )
        {
            if( $rQuery->matchSingleObject(array('object' => $member, 'nestedQueries' => &$context->nestedQueries)) )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE,
    'help' => 'example: \'filter=(app has.from.query subquery1)\' \'subquery1=(object is.application-group)\'',
);

RQuery::$defaultFilters['rule']['app']['operators']['has.seen.fast'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        #if( !$context->isAPI )
        #    derr( "this filter is only supported in API mode", null, false );

        $rule_array = $rule->API_apps_seen();

        if( isset($rule_array['apps-seen']) && in_array( $context->value, array_keys($rule_array['apps-seen'])) )
            return TRUE;

        return null;
    },
    'arg' => TRUE,
    'help' => 'example: \'filter=(app has.seen.fast unknown-tcp)\'',
);

//                                              //
//          Services properties                 //
//                                              //
RQuery::$defaultFilters['rule']['service']['operators']['is.any'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( $rule->isNatRule() )
            return $rule->service === null;

        if( $rule->services ===  null )
            return false;

        return $rule->services->isAny();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['service']['operators']['is.application-default'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->isSecurityRule() && $context->object->services->isApplicationDefault();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['service']['operators']['no.app-default.ports'] = Array(
    'Function' => function(RuleRQueryContext $context )
    {
        $rule = $context->object;

        if( !$rule->isSecurityRule() )
            return FALSE;

        if( $rule->services->isApplicationDefault())
            return false;

        if( $rule->services->isAny() && $rule->apps->isAny())
            return false;

        $service_ports = $rule->ServiceResolveSummary(  );
        $service_ports_appdefault = $rule->ServiceAppDefaultResolveSummary(  );

        foreach( $service_ports as $key => $service_port )
        {
            if( !array_key_exists( $key, $service_ports_appdefault ) )
                return true;
        }

        return false;
    },
    'arg' => false,
    'ci' => Array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['service']['operators']['has'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        return $object->isSecurityRule() && $object->services->has($value) === TRUE;
    },
    'arg' => TRUE,
    'argObjectFinder' => function( $object, $value ) {
        // FALSE: a rule type without a list of services ( NAT, … ) - the filter is not for it
        if( !isset($object->services) || $object->services === null )
            return FALSE;
        return $object->services->parentCentralStore->find( $value );
    }
);
RQuery::$defaultFilters['rule']['service']['operators']['has.only'] = array(
    'eval' => function ($object, &$nestedQueries, $value) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( $object->isNatRule() )
        {
            if( $object->service === null )
                return FALSE;
            return $object->service === $value;
        }
        if( $object->services === null )
            return FALSE;

        if( $object->services->count() != 1 || !$object->services->has($value) )
            return FALSE;

        return TRUE;
    },
    'arg' => TRUE,
    'argObjectFinder' => function( $object, $value ) {
        // a NAT rule has one service, looked up from the location of the rule; FALSE: a rule type without services
        if( $object->isNatRule() )
            return isset($object->owner->owner->serviceStore) ? $object->owner->owner->serviceStore->find( $value ) : FALSE;
        if( !isset($object->services) || $object->services === null )
            return FALSE;
        return $object->services->parentCentralStore->find( $value );
    }
);
RQuery::$defaultFilters['rule']['service']['operators']['has.regex'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        if( $rule->isNatRule() )
        {
            if( $rule->service === null )
                return FALSE;
            $matching = preg_match($context->value, $rule->service->name());
            if( $matching === FALSE )
                derr("regular expression error on '{$context->value}'");
            if( $matching === 1 )
                return TRUE;
            return FALSE;
        }

        if( $rule->services === null )
            return FALSE;

        foreach( $rule->services->all() as $service )
        {
            $matching = preg_match($context->value, $service->name());
            if( $matching === FALSE )
                derr("regular expression error on '{$context->value}'");
            if( $matching === 1 )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% /tcp-/)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['service']['operators']['has.recursive'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        /** @var Service|ServiceGroup $value */
        $value = $context->value;

        if( $rule->isNatRule() )
        {
            if( $rule->service === null )
                return FALSE;

            if( $rule->service->name() == $value )
                return TRUE;

            if( !$rule->service->isGroup() )
                return FALSE;

            return $rule->service->hasNamedObjectRecursive($value);
        }

        if( $rule->services === null )
            return FALSE;

        return $rule->services->hasNamedObjectRecursive($value);
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% tcp-80)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['service']['operators']['is.tcp.only'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        if( $rule->isNatRule() )
        {
            mwarning("this filter does not yet support NAT Rules");
            return FALSE;
        }

        if( $rule->services === null )
            return FALSE;

        /** @var Service|ServiceGroup $value */
        $objects = $rule->services->all();

        foreach( $objects as $object )
        {
            if( $object->isTmpSrv() )
                return FALSE;

            if( $object->isGroup() )
            {
                $port_mapping = $object->dstPortMapping();
                $port_mapping_text = $port_mapping->mappingToText();

                if( strpos($port_mapping_text, "udp") !== FALSE )
                    return FALSE;
            }
            elseif( $object->isUdp() )
                return FALSE;
        }

        return TRUE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['service']['operators']['is.udp.only'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        if( $rule->isNatRule() )
        {
            mwarning("this filter does not yet support NAT Rules");
            return FALSE;
        }

        if( $rule->services === null )
            return FALSE;

        /** @var Service|ServiceGroup $value */
        $objects = $rule->services->all();
        foreach( $objects as $object )
        {
            if( $object->isTmpSrv() )
                return FALSE;

            if( $object->isGroup() )
            {
                $port_mapping = $object->dstPortMapping();
                $port_mapping_text = $port_mapping->mappingToText();

                if( strpos($port_mapping_text, "tcp") !== FALSE )
                    return FALSE;
            }
            elseif( $object->isTcp() )
                return FALSE;
        }

        return TRUE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['service']['operators']['is.tcp'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $isTCP = FALSE;
        $rule = $context->object;

        if( $rule->isNatRule() )
        {
            mwarning("this filter does not yet support NAT Rules");
            return FALSE;
        }

        if( $rule->services === null )
            return FALSE;

        /** @var Service|ServiceGroup $value */
        $objects = $rule->services->all();

        foreach( $objects as $object )
        {
            if( $object->isTmpSrv() )
                return FALSE;

            if( $object->isGroup() )
            {
                $port_mapping = $object->dstPortMapping();
                $port_mapping_text = $port_mapping->mappingToText();

                if( strpos($port_mapping_text, "tcp") !== FALSE )
                    $isTCP = TRUE;
            }
            elseif( $object->isTcp() )
                $isTCP = TRUE;
        }

        return $isTCP;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['service']['operators']['is.udp'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $isUDP = FALSE;
        $rule = $context->object;

        if( $rule->isNatRule() )
        {
            mwarning("this filter does not yet support NAT Rules");
            return FALSE;
        }

        if( $rule->services === null )
            return FALSE;

        /** @var Service|ServiceGroup $value */
        $objects = $rule->services->all();
        foreach( $objects as $object )
        {
            if( $object->isTmpSrv() )
                return FALSE;

            if( $object->isGroup() )
            {
                $port_mapping = $object->dstPortMapping();
                $port_mapping_text = $port_mapping->mappingToText();

                if( strpos($port_mapping_text, "udp") !== FALSE )
                    $isUDP = TRUE;
            }
            elseif( $object->isUdp() )
                $isUDP = TRUE;
        }

        return $isUDP;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['service']['operators']['has.value.recursive'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $value = $context->value;
        $rule = $context->object;

        if( $rule->isNatRule() )
        {
            mwarning("this filter does not yet support NAT Rules");
            return FALSE;
        }

        if( $rule->services === null )
            return FALSE;

        return $rule->services->hasValue($value, TRUE);
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 443)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['service']['operators']['has.value'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $value = $context->value;
        $rule = $context->object;

        if( $rule->isNatRule() )
        {
            mwarning("this filter does not yet support NAT Rules");
            return FALSE;
        }

        if( $rule->services === null )
            return FALSE;

        return $rule->services->hasValue($value);
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 443)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['service']['operators']['has.value.only'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $value = $context->value;
        $rule = $context->object;

        if( $rule->isNatRule() )
        {
            mwarning("this filter does not yet support NAT Rules");
            return FALSE;
        }

        if( $rule->services === null )
            return FALSE;

        if( $rule->services->count() != 1 )
            return FALSE;

        return $rule->services->hasValue($value);
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 443)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['service']['operators']['timeout.is.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $value = $context->value;
        $rule = $context->object;

        if( $rule->isNatRule() )
        {
            mwarning("this filter does not yet support NAT Rules");
            return FALSE;
        }

        if( $rule->services === null )
            return FALSE;

        foreach( $rule->services->getAll() as $object )
        {
            /** @var Service|ServiceGroup $object */
            if( $object->isService() && !empty( $object->getTimeout()) )
                return true;
            elseif( $object->isGroup() && $object->hasTimeoutRecursive() )
                return true;
        }

        return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['service.port.count']['operators']['>,<,=,!'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $counter = $context->value;
        $rule = $context->object;

        if( !$rule->isSecurityRule() )
        {
            mwarning("this filter does only yet support Security Rules", null, FALSE);
            return FALSE;
        }

        $calculatedCounter = $context->ServiceCount( $rule, "both");

        $operator = $context->operator;
        if( $operator == '=' )
            $operator = '==';

        if( RQuery::mathCompare( $calculatedCounter, $operator, $counter ) )
            return TRUE;

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 443)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['service.port.tcp.count']['operators']['>,<,=,!'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $counter = $context->value;
        $rule = $context->object;

        if( !$rule->isSecurityRule() )
        {
            mwarning("this filter does only yet support Security Rules", null, FALSE);
            return FALSE;
        }

        $calculatedCounter = $context->ServiceCount( $rule, "tcp");

        $operator = $context->operator;
        if( $operator == '=' )
            $operator = '==';

        if( RQuery::mathCompare( $calculatedCounter, $operator, $counter ) )
            return TRUE;

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 443)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['service.port.udp.count']['operators']['>,<,=,!'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $counter = $context->value;
        $rule = $context->object;

        if( !$rule->isSecurityRule() )
        {
            mwarning("this filter does only yet support Security Rules", null, FALSE);
            return FALSE;
        }

        $calculatedCounter = $context->ServiceCount( $rule, "udp");

        $operator = $context->operator;
        if( $operator == '=' )
            $operator = '==';

        if( RQuery::mathCompare( $calculatedCounter, $operator, $counter ) )
            return TRUE;

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 443)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['service.object.count']['operators']['>,<,=,!'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $counter = $context->value;
        $rule = $context->object;

        if( !$rule->isSecurityRule() )
        {
            mwarning("this filter does only yet support Security Rules", null, FALSE);
            return FALSE;
        }

        $calculatedCounter = 0;
        foreach( $rule->services->getAll() as $object )
        {
            /** @var Service|ServiceGroup $object */
            if( $object->isService() )
                $calculatedCounter++;
            elseif( $object->isGroup() )
                $calculatedCounter = $calculatedCounter + $object->countObjectsRecursive();
        }

        $operator = $context->operator;
        if( $operator == '=' )
            $operator = '==';

        if( RQuery::mathCompare( $calculatedCounter, $operator, $counter ) )
            return TRUE;

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 443)',
        'input' => 'input/panorama-8.0.xml'
    )
);
//
//                                              //
//                SecurityProfile properties    //
//                                              //
RQuery::$defaultFilters['rule']['secprof']['operators']['not.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isSecurityRule() && !$context->object->isDefaultSecurityRule() )
            return FALSE;

        return $context->object->securityProfileIsBlank();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['is.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isSecurityRule() && !$context->object->isDefaultSecurityRule() )
            return FALSE;

        return !$context->object->securityProfileIsBlank();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['type.is.profile'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;
        return  !$context->object->securityProfileIsBlank()
            && $context->object->securityProfileType() == "profile";
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['type.is.group'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;
        return  !$context->object->securityProfileIsBlank()
            && $context->object->securityProfileType() == "group";
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['group.is'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        return $rule->securityProfileType() == "group"
            && $rule->securityProfileGroup() == $context->value;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% secgroup-production)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['group.is.undefined'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->secprofgroupUndefined === null )
            return FALSE;

        return !$rule->secprofgroupUndefined;
    },
    'arg' => false,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['is.best-practice'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        return $rule->SP_isBestPractice();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['is.visibility'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        return $rule->SP_isVisibility();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['av-profile.is'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->securityProfileIsBlank() )
            return FALSE;

        if( $rule->securityProfileType() == "group" )
            return FALSE;

        $profiles = $rule->securityProfiles();
        if( !isset($profiles['virus']) )
            return FALSE;

        if( is_object($profiles['virus']) )
            return $profiles['virus']->name() == $context->value;
        else
            return $profiles['virus'] == $context->value;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% av-production)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['as-profile.is'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->securityProfileIsBlank() )
            return FALSE;

        if( $rule->securityProfileType() == "group" )
            return FALSE;

        $profiles = $rule->securityProfiles();
        if( !isset($profiles['spyware']) )
            return FALSE;

        if( is_object($profiles['spyware']) )
            return $profiles['spyware']->name() == $context->value;
        else
            return $profiles['spyware'] == $context->value;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% as-production)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['url-profile.is'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->securityProfileIsBlank() )
            return FALSE;

        if( $rule->securityProfileType() == "group" )
            return FALSE;

        $profiles = $rule->securityProfiles();
        if( !isset($profiles['url-filtering']) )
            return FALSE;

        if( is_object($profiles['url-filtering']) )
            return $profiles['url-filtering']->name() == $context->value;
        else
            return $profiles['url-filtering'] == $context->value;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% url-production)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['wf-profile.is'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->securityProfileIsBlank() )
            return FALSE;

        if( $rule->securityProfileType() == "group" )
            return FALSE;

        $profiles = $rule->securityProfiles();
        if( !isset($profiles['wildfire-analysis']) )
            return FALSE;

        if( is_object($profiles['wildfire-analysis']) )
            return $profiles['wildfire-analysis']->name() == $context->value;
        else
            return $profiles['wildfire-analysis'] == $context->value;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% wf-production)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['vuln-profile.is'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->securityProfileIsBlank() )
            return FALSE;

        if( $rule->securityProfileType() == "group" )
            return FALSE;

        $profiles = $rule->securityProfiles();
        if( !isset($profiles['vulnerability']) )
            return FALSE;

        if( is_object($profiles['vulnerability']) )
            return $profiles['vulnerability']->name() == $context->value;
        else
            return $profiles['vulnerability'] == $context->value;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% vuln-production)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['file-profile.is'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->securityProfileIsBlank() )
            return FALSE;

        if( $rule->securityProfileType() == "group" )
            return FALSE;

        $profiles = $rule->securityProfiles();
        if( !isset($profiles['file-blocking']) )
            return FALSE;

        if( is_object($profiles['file-blocking']) )
            return $profiles['file-blocking']->name() == $context->value;
        else
            return $profiles['file-blocking'] == $context->value;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% vuln-production)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['data-profile.is'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->securityProfileIsBlank() )
            return FALSE;

        if( $rule->securityProfileType() == "group" )
            return FALSE;

        $profiles = $rule->securityProfiles();
        if( !isset($profiles['data-filtering']) )
            return FALSE;

        if( is_object($profiles['data-filtering']) )
            return $profiles['data-filtering']->name() == $context->value;
        else
            return $profiles['data-filtering'] == $context->value;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% vuln-production)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['av-profile.is.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->securityProfileIsBlank() )
            return FALSE;

        if( $rule->securityProfileType() == "group" )
        {
            /** @var SecurityProfileGroup $tmp_group */
            // the group the rule uses (with ancestor-objects-take-precedence yes: the highest same-name copy)
            $tmp_group =  $rule->securityProfileGroup_obj();
            if( $tmp_group !== null )
                $secprof_objects = $tmp_group->securityProfiles();
            
        }
        else
            $secprof_objects = $rule->securityProfiles();

        return isset($secprof_objects['virus']);
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['as-profile.is.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->securityProfileIsBlank() )
            return FALSE;

        if( $rule->securityProfileType() == "group" )
        {
            /** @var SecurityProfileGroup $tmp_group */
            // the group the rule uses (with ancestor-objects-take-precedence yes: the highest same-name copy)
            $tmp_group =  $rule->securityProfileGroup_obj();
            if( $tmp_group !== null )
                $secprof_objects = $tmp_group->securityProfiles();
        }
        else
            $secprof_objects = $rule->securityProfiles();

        return isset($secprof_objects['spyware']);
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['url-profile.is.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->securityProfileIsBlank() )
            return FALSE;

        if( $rule->securityProfileType() == "group" )
        {
            /** @var SecurityProfileGroup $tmp_group */
            // the group the rule uses (with ancestor-objects-take-precedence yes: the highest same-name copy)
            $tmp_group =  $rule->securityProfileGroup_obj();
            if( $tmp_group !== null )
                $secprof_objects = $tmp_group->securityProfiles();
        }
        else
            $secprof_objects = $rule->securityProfiles();

        return isset($secprof_objects['url-filtering']);
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['wf-profile.is.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->securityProfileIsBlank() )
            return FALSE;

        if( $rule->securityProfileType() == "group" )
        {
            /** @var SecurityProfileGroup $tmp_group */
            // the group the rule uses (with ancestor-objects-take-precedence yes: the highest same-name copy)
            $tmp_group =  $rule->securityProfileGroup_obj();
            if( $tmp_group !== null )
                $secprof_objects = $tmp_group->securityProfiles();
        }
        else
            $secprof_objects = $rule->securityProfiles();

        return isset($secprof_objects['wildfire-analysis']);
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['avwf-profile.is.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->securityProfileIsBlank() )
            return FALSE;

        if( $rule->securityProfileType() == "group" )
        {
            /** @var SecurityProfileGroup $tmp_group */
            // the group the rule uses (with ancestor-objects-take-precedence yes: the highest same-name copy)
            $tmp_group =  $rule->securityProfileGroup_obj();
            if( $tmp_group !== null )
                $secprof_objects = $tmp_group->securityProfiles();
        }
        else
            $secprof_objects = $rule->securityProfiles();

        return isset($secprof_objects['virus-and-wildfire-analysis']);
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['vuln-profile.is.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->securityProfileIsBlank() )
            return FALSE;

        if( $rule->securityProfileType() == "group" )
        {
            /** @var SecurityProfileGroup $tmp_group */
            // the group the rule uses (with ancestor-objects-take-precedence yes: the highest same-name copy)
            $tmp_group =  $rule->securityProfileGroup_obj();
            if( $tmp_group !== null )
                $secprof_objects = $tmp_group->securityProfiles();
        }
        else
            $secprof_objects = $rule->securityProfiles();

        return isset($secprof_objects['vulnerability']);
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['file-profile.is.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->securityProfileIsBlank() )
            return FALSE;

        if( $rule->securityProfileType() == "group" )
        {
            /** @var SecurityProfileGroup $tmp_group */
            // the group the rule uses (with ancestor-objects-take-precedence yes: the highest same-name copy)
            $tmp_group =  $rule->securityProfileGroup_obj();
            if( $tmp_group !== null )
                $secprof_objects = $tmp_group->securityProfiles();
        }
        else
            $secprof_objects = $rule->securityProfiles();

        return isset($secprof_objects['file-blocking']);
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['data-profile.is.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->securityProfileIsBlank() )
            return FALSE;

        if( $rule->securityProfileType() == "group" )
        {
            /** @var SecurityProfileGroup $tmp_group */
            // the group the rule uses (with ancestor-objects-take-precedence yes: the highest same-name copy)
            $tmp_group =  $rule->securityProfileGroup_obj();
            if( $tmp_group !== null )
                $secprof_objects = $tmp_group->securityProfiles();
        }
        else
            $secprof_objects = $rule->securityProfiles();

        return isset($secprof_objects['data-filtering']);
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['dnssec-profile.is.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->securityProfileIsBlank() )
            return FALSE;

        if( $rule->securityProfileType() == "group" )
        {
            /** @var SecurityProfileGroup $tmp_group */
            // the group the rule uses (with ancestor-objects-take-precedence yes: the highest same-name copy)
            $tmp_group =  $rule->securityProfileGroup_obj();
            if( $tmp_group !== null )
                $secprof_objects = $tmp_group->securityProfiles();
        }
        else
            $secprof_objects = $rule->securityProfiles();

        return isset($secprof_objects['dns-security']);
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['secprof']['operators']['has.from.query'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        // only these rule types have security profiles
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $context->object->securityProfileIsBlank() )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");


        $errorMessage = '';

        if( !isset($context->cachedSubRQuery) )
        {
            $rQuery = new RQuery('securityprofile');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        else
            $rQuery = $context->cachedSubRQuery;

        $secprof_objects = array();
        if( $rule->securityProfileType() == "group" )
        {
            /** @var SecurityProfileGroup $tmp_group */
            // the group the rule uses (with ancestor-objects-take-precedence yes: the highest same-name copy)
            $tmp_group =  $rule->securityProfileGroup_obj();
            if( $tmp_group !== null )
                $secprof_objects = $tmp_group->securityProfiles();
        }
        else
            $secprof_objects = $rule->securityProfiles();

        foreach( $secprof_objects as $key => $member )
        {
            if( $member !== null )
            {
                if( $rQuery->matchSingleObject(array('object' => $member, 'nestedQueries' => &$context->nestedQueries)) )
                    return TRUE;
            }
        }

        return FALSE;
    },
    'arg' => TRUE,
    'help' => 'example: \'filter=(secprof has.from.query subquery1)\' \'subquery1=(av is.best-practice)\'',
);
RQuery::$defaultFilters['rule']['secprofgroup']['operators']['has.from.query'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        // only these rule types have security profiles
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $context->object->securityProfileIsBlank() )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");


        $errorMessage = '';

        if( !isset($context->cachedSubRQuery) )
        {
            $rQuery = new RQuery('securityprofilegroup');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        else
            $rQuery = $context->cachedSubRQuery;

        $secprof_objects = array();
        if( $rule->securityProfileType() == "group" )
        {
            /** @var SecurityProfileGroup $tmp_group */
            // the group the rule uses (with ancestor-objects-take-precedence yes: the highest same-name copy)
            $tmp_group =  $rule->securityProfileGroup_obj();
            if( $tmp_group !== null )
                $secprof_objects = $tmp_group->securityProfiles();
        }
        else
            $secprof_objects = $rule->securityProfiles();

        // ( a rule with single profiles, or with a group that is not found, has no group to ask )
        if( !isset($tmp_group) || $tmp_group === null )
            return FALSE;

        if( $rQuery->matchSingleObject(array('object' => $tmp_group, 'nestedQueries' => &$context->nestedQueries)) )
            return TRUE;



        return FALSE;
    },
    'arg' => TRUE,
    'help' => 'example: \'filter=(secprofgroup has.from.query subquery1)\' \'subquery1=(nothing is.set)\'',
);
RQuery::$defaultFilters['rule']['secprof']['operators']['has.predefined'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $secprofgroup = $context->object;
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->securityProfileType() == "group" )
            return null;

        $profiles = $rule->securityProfiles();
        foreach( $profiles as $key => $profile )
        {
            if( is_object($profile) )
            {
                if( str_contains($profile->owner->name(), "predefined") )
                    return TRUE;
            }
        }

        return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
//                                              //
//                Other properties              //
//                                              //
RQuery::$defaultFilters['rule']['action']['operators']['is.deny'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isSecurityRule() && !$context->object->isDefaultSecurityRule() )
            return FALSE;
        return $context->object->actionIsDeny();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['action']['operators']['is.negative'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isSecurityRule() && !$context->object->isDefaultSecurityRule() )
            return FALSE;
        return $context->object->actionIsNegative();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['action']['operators']['is.allow'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isSecurityRule() && !$context->object->isDefaultSecurityRule() )
            return FALSE;
        return $context->object->actionIsAllow();
    },
    'arg' => FALSE
);
RQuery::$defaultFilters['rule']['action']['operators']['is.drop'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isSecurityRule() && !$context->object->isDefaultSecurityRule() )
            return FALSE;
        return $context->object->actionIsDrop();
    },
    'arg' => FALSE
);
RQuery::$defaultFilters['rule']['log']['operators']['at.start'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isSecurityRule() && !$context->object->isDefaultSecurityRule() )
            return FALSE;
        return $context->object->logStart();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['log']['operators']['at.end'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isSecurityRule() && !$context->object->isDefaultSecurityRule() )
            return FALSE;
        return $context->object->logEnd();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['logprof']['operators']['is.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() && !$rule->isDecryptionRule() )
            return FALSE;

        if( $rule->logSetting() === null || $rule->logSetting() == '' )
            return FALSE;

        return TRUE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['logprof']['operators']['is'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDefaultSecurityRule() )
            return FALSE;

        if( $rule->logSetting() === null )
            return FALSE;

        if( $rule->logSetting() == $context->value )
            return TRUE;

        return FALSE;
    },
    'arg' => TRUE,
    'help' => 'return true if Log Forwarding Profile is the one specified in argument',
    'ci' => array(
        'fString' => '(%PROP%  log_to_panorama)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['rule']['operators']['is.prerule'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->isPreRule();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['rule']['operators']['is.postrule'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->isPostRule();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['rule']['operators']['is.disabled'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->isDisabled();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['rule']['operators']['is.enabled'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->isEnabled();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['rule']['operators']['is.dsri'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isSecurityRule() )
            return FALSE;
        return $context->object->isDSRIEnabled();
    },
    'arg' => FALSE,
    'help' => 'return TRUE if Disable Server Response Inspection has been enabled'
);
RQuery::$defaultFilters['rule']['rule']['operators']['is.bidir.nat'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isNatRule() )
            return FALSE;

        return $context->object->isBiDirectional();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['rule']['operators']['has.source.nat'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isNatRule() )
            return FALSE;

        if( !$context->object->sourceNatTypeIs_None() )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['rule']['operators']['has.destination.nat'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isNatRule() )
            return FALSE;

        if( $context->object->destinationNatIsEnabled() )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['rule']['operators']['is.universal'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isSecurityRule() )
            return TRUE;

        if( $context->object->type() != 'universal' )
            return FALSE;

        return TRUE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['rule']['operators']['is.intrazone'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( $context->object->owner->owner->version < 61 )
            return FALSE;

        if( !$context->object->isSecurityRule() )
            return FALSE;

        if( $context->object->type() != 'intrazone' )
            return FALSE;

        return TRUE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['rule']['operators']['is.interzone'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( $context->object->owner->owner->version < 61 )
            return FALSE;

        if( !$context->object->isSecurityRule() )
            return FALSE;

        if( $context->object->type() != 'interzone' )
            return FALSE;

        return TRUE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);


RQuery::$defaultFilters['rule']['location']['operators']['is.type.snippet'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $owner = $context->object->owner->owner;

        if( get_class($owner) === "Snippet" )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE,
    'help' => 'returns TRUE if object location is Snippet'
);
RQuery::$defaultFilters['rule']['location']['operators']['is.type.folder'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $owner = $context->object->owner->owner;

        if( get_class($owner) === "Container" || get_class($owner) === "DeviceCloud" || get_class($owner) === "DeviceOnPrem" )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE,
    'help' => 'returns TRUE if object location is Folder'
);
RQuery::$defaultFilters['rule']['location']['operators']['is.type.container'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $owner = $context->object->owner->owner;

        if( get_class($owner) === "Container" )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE,
    'help' => 'returns TRUE if object location is Container'
);
RQuery::$defaultFilters['rule']['location']['operators']['is.type.devicecloud'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $owner = $context->object->owner->owner;

        if( get_class($owner) === "DeviceCloud" )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE,
    'help' => 'returns TRUE if object location is DeviceCloud'
);
RQuery::$defaultFilters['rule']['location']['operators']['is.type.deviceonprem'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $owner = $context->object->owner->owner;

        if( get_class($owner) === "DeviceOnPrem" )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE,
    'help' => 'returns TRUE if object location is DeviceOnPrem'
);
// a rule in a place whose configuration is pushed nowhere ( ReachedDevices ): SCM folder / snippet, Panorama device group
RQuery::$defaultFilters['rule']['location']['operators']['is.unused'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return ReachedDevices::isUnused( ReachedDevices::locationOfRule( $context->object ) ) === TRUE;
    },
    'arg' => FALSE,
    'help' => "TRUE for a rule whose location reaches no firewall: SCM / Prisma Access - a folder with no firewall and no Prisma Access deployment in it or below it, or a snippet attached to no such place (as type=device 'folder is.unused' / 'snippet is.unused'); Panorama - a device group with no firewall in it or in the device groups below it ('shared': no firewall in any device group). The target of a rule is not looked at (see exportToExcel … ReachedDevices). FALSE on a firewall. e.g. 'filter=(location is.unused)'"
);
RQuery::$defaultFilters['rule']['rule']['operators']['is.unused.fast'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $object = $context->object;

        if( !$object->isSecurityRule() && !$object->isNatRule() )
            derr("unsupported filter : rule type " . $object->ruleNature() . " is not supported yet. " . $object->toString());



        return $object->ruleUsageFast( $context, 'hit-count' );

    },
    'arg' => false
);

RQuery::$defaultFilters['rule']['timestamp-last-hit.fast']['operators']['>,<,=,!'] = array(
#RQuery::$defaultFilters['rule']['rule']['operators']['last-hit-timestamp'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $object = $context->object;

        if( !$object->isSecurityRule() && !$object->isNatRule() )
            derr("unsupported filter : rule type " . $object->ruleNature() . " is not supported yet. " . $object->toString());

        $str = $context->value;
        if (($timestamp = strtotime($str)) === false)
        {
            #echo "The string ($str) is bogus"."\n";
        }
        else
        {
            #echo "$str == " . date('l dS \o\f F Y h:i:s A', $timestamp)."\n";
        }

        return $object->ruleUsageFast( $context, 'last-hit-timestamp' );
    },
    'arg' => TRUE,
    'help' => 'returns TRUE if rule name matches the specified timestamp MM/DD/YYYY [american] / DD-MM-YYYY [european] / 21 September 2021 / -90 days',
);

RQuery::$defaultFilters['rule']['timestamp-first-hit.fast']['operators']['>,<,=,!'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $object = $context->object;

        if( !$object->isSecurityRule() && !$object->isNatRule() )
            derr("unsupported filter : rule type " . $object->ruleNature() . " is not supported yet. " . $object->toString());

        $str = $context->value;
        if (($timestamp = strtotime($str)) === false)
        {
            #echo "The string ($str) is bogus"."\n";
        }
        else
        {
            #echo "$str == " . date('l dS \o\f F Y h:i:s A', $timestamp)."\n";
        }

        return $object->ruleUsageFast( $context, 'first-hit-timestamp' );
    },
    'arg' => TRUE,
    'help' => 'returns TRUE if rule name matches the specified timestamp MM/DD/YYYY [american] / DD-MM-YYYY [european] / 21 September 2021 / -90 days',
);
RQuery::$defaultFilters['rule']['timestamp-rule-creation.fast']['operators']['>,<,=,!'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $object = $context->object;

        if( !$object->isSecurityRule() && !$object->isNatRule() )
            derr("unsupported filter : rule type " . $object->ruleNature() . " is not supported yet. " . $object->toString());

        $str = $context->value;
        if (($timestamp = strtotime($str)) === false)
        {
            #echo "The string ($str) is bogus"."\n";
        }
        else
        {
            #echo "$str == " . date('l dS \o\f F Y h:i:s A', $timestamp)."\n";
        }

        return $object->ruleUsageFast( $context, 'rule-creation-timestamp' );
    },
    'arg' => TRUE,
    'help' => 'returns TRUE if rule name matches the specified timestamp MM/DD/YYYY [american] / DD-MM-YYYY [european] / 21 September 2021 / -90 days',
);
RQuery::$defaultFilters['rule']['timestamp-rule-modification.fast']['operators']['>,<,=,!'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $object = $context->object;

        if( !$object->isSecurityRule() && !$object->isNatRule() )
            derr("unsupported filter : rule type " . $object->ruleNature() . " is not supported yet. " . $object->toString());

        $str = $context->value;
        if (($timestamp = strtotime($str)) === false)
        {
            #echo "The string ($str) is bogus"."\n";
        }
        else
        {
            #echo "$str == " . date('l dS \o\f F Y h:i:s A', $timestamp)."\n";
        }

        return $object->ruleUsageFast( $context, 'rule-modification-timestamp' );
    },
    'arg' => TRUE,
    'help' => 'returns TRUE if rule name matches the specified timestamp MM/DD/YYYY [american] / DD-MM-YYYY [european] / 21 September 2021 / -90 days',
);
RQuery::$defaultFilters['rule']['hit-count.fast']['operators']['>,<,=,!'] = array(
#RQuery::$defaultFilters['rule']['rule']['operators']['last-hit-timestamp'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $object = $context->object;

        if( !$object->isSecurityRule() && !$object->isNatRule() )
            derr("unsupported filter : rule type " . $object->ruleNature() . " is not supported yet. " . $object->toString());

        return $object->ruleUsageFast( $context, 'hit-count' );
    },
    'arg' => TRUE,
    'help' => 'returns TRUE if rule name matches the specified hit count value',
);


RQuery::$defaultFilters['rule']['name']['operators']['regex'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $value = $context->value;
        if( strlen($value) > 0 && $value[0] == '%' )
        {
            $value = substr($value, 1);
            if( !isset($context->nestedQueries[$value]) )
                derr("regular expression filter makes reference to unknown string alias '{$value}'");
            $value = $context->nestedQueries[$value];
        }

        $matching = preg_match($value, $context->object->name());
        if( $matching === FALSE )
            derr("regular expression error on '{$value}'");
        if( $matching === 1 )
            return TRUE;
        return FALSE;
    },
    'arg' => TRUE,
    'help' => 'returns TRUE if rule name matches the regular expression provided in argument',
    'ci' => array(
        'fString' => '(%PROP%  /^example/)',
        'input' => 'input/panorama-8.0.xml'
    )
);


RQuery::$defaultFilters['rule']['name']['operators']['is.in.csv-report-file'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $object = $context->object;

        if( !isset($context->cachedList) )
        {
            if( !file_exists($context->value) )
                derr("cannot find file '{$context->value}'", null, FALSE);

            $text = file_get_contents($context->value);

            if( $text === FALSE )
                derr("cannot open file '{$context->value}");

            $lines = explode("\n", $text);
            foreach( $lines as $key => $line )
            {
                if($key == 0)
                    continue;

                $line = trim($line);
                if( strlen($line) == 0 )
                    continue;
                $line_exploded = explode(",", $line);
                $text = str_replace('"', '', $line_exploded[0]);
                $list[$text] = TRUE;
            }

            $context->cachedList = &$list;
        }
        else
            $list = &$context->cachedList;

        return isset($list[$object->name()]);
    },
    'arg' => TRUE,
    'help' => 'returns TRUE if rule name matches one of the names found in text file provided in argument'
);

//                                              //
//                UserID properties             //
//                                              //
RQuery::$defaultFilters['rule']['user']['operators']['is.any'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( $rule->isDecryptionRule() )
            return FALSE;
        if( $rule->isNatRule() )
            return FALSE;
        if( $rule->isAppOverrideRule() )
            return FALSE;
        if( $rule->isDefaultSecurityRule() )
            return FALSE;

        // a rule type without users ( captive portal, … ) does not match
        if( !method_exists($rule, 'userID_IsAny') )
            return FALSE;
        return $rule->userID_IsAny();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['user']['operators']['is.known'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( $rule->isDecryptionRule() )
            return FALSE;
        if( $rule->isNatRule() )
            return FALSE;
        if( $rule->isAppOverrideRule() )
            return FALSE;
        if( $rule->isDefaultSecurityRule() )
            return FALSE;

        // a rule type without users ( captive portal, … ) does not match
        if( !method_exists($rule, 'userID_IsKnown') )
            return FALSE;
        return $rule->userID_IsKnown();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['user']['operators']['is.unknown'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( $rule->isDecryptionRule() )
            return FALSE;
        if( $rule->isNatRule() )
            return FALSE;
        if( $rule->isAppOverrideRule() )
            return FALSE;
        if( $rule->isDefaultSecurityRule() )
            return FALSE;

        // a rule type without users ( captive portal, … ) does not match
        if( !method_exists($rule, 'userID_IsUnknown') )
            return FALSE;
        return $rule->userID_IsUnknown();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['user']['operators']['is.prelogon'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( $rule->isDecryptionRule() )
            return FALSE;
        if( $rule->isNatRule() )
            return FALSE;
        if( $rule->isAppOverrideRule() )
            return FALSE;
        if( $rule->isDefaultSecurityRule() )
            return FALSE;

        // a rule type without users ( captive portal, … ) does not match
        if( !method_exists($rule, 'userID_IsPreLogon') )
            return FALSE;
        return $rule->userID_IsPreLogon();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['user']['operators']['has'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( $rule->isDecryptionRule() )
            return FALSE;
        if( $rule->isNatRule() )
            return FALSE;
        if( $rule->isAppOverrideRule() )
            return FALSE;
        if( $rule->isDefaultSecurityRule() )
            return FALSE;

        // a rule type without users ( captive portal, … ) does not match
        if( !method_exists($rule, 'userID_getUsers') )
            return FALSE;
        $users = $rule->userID_getUsers();

        if (in_array($context->value, $users)) {
            return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% CN=xyz,OU=Network)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['user']['operators']['has.regex'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( $rule->isDecryptionRule() )
            return FALSE;
        if( $rule->isNatRule() )
            return FALSE;
        if( $rule->isAppOverrideRule() )
            return FALSE;
        if( $rule->isDefaultSecurityRule() )
            return FALSE;

        // a rule type without users ( captive portal, … ) does not match
        if( !method_exists($rule, 'userID_getUsers') )
            return FALSE;
        $users = $rule->userID_getUsers();

        foreach( $users as $user )
        {
            $searchString = str_replace( "\\", "\\\\", $context->value);

            $matching = preg_match($searchString, $user);
            if( $matching === FALSE )
                derr("regular expression error on '{$searchString}'");
            if( $matching === 1 )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% /^test/)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['user']['operators']['is.in.file'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $object = $context->object;
        if( $object->isDecryptionRule() )
            return FALSE;
        if( $object->isNatRule() )
            return FALSE;
        if( $object->isAppOverrideRule() )
            return FALSE;
        if( $object->isDefaultSecurityRule() )
            return FALSE;

        if( !isset($context->cachedList) )
        {
            if( !file_exists($context->value) )
                derr("cannot find file '{$context->value}'", null, FALSE);

            $text = file_get_contents($context->value);

            if( $text === FALSE )
                derr("cannot open file '{$context->value}");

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

        $return = FALSE;
        foreach( $list as $listuser => $truefalse )
        {
            $searchString = str_replace( "\\", "\\\\", $listuser);
            $searchString = "/".$searchString."/";

            // a rule type without users ( captive portal, … ) does not match
            if( !method_exists($object, 'userID_getUsers') )
                return FALSE;
            $users = $object->userID_getUsers();

            foreach( $users as $user )
            {
                $matching = preg_match($searchString, $user);
                if( $matching === 1 )
                    return TRUE;
            }
        }

        return $return;
    },
    'arg' => TRUE,
    'help' => 'returns TRUE if rule name matches one of the names found in text file provided in argument'
);
RQuery::$defaultFilters['rule']['user.count']['operators']['>,<,=,!'] = array(
    'eval' => function( $object, &$nestedQueries, $value, $operator ) {
        return $object->isSecurityRule() && RQuery::compare( $object->userID_count(), $operator, $value );
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1)',
        'input' => 'input/panorama-8.0.xml'
    )
);

//                                              //
//                Url.category properties             //
//                                              //
RQuery::$defaultFilters['rule']['url.category']['operators']['is.any'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() )
            return null;

        return $rule->urlCategoryIsAny();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['url.category']['operators']['has'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() )
            return null;

        return $rule->urlCategoriesHas($context->value);
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% adult)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['url.category.count']['operators']['>,<,=,!'] = array(
    'eval' => function( $object, &$nestedQueries, $value, $operator ) {
        return $object->isSecurityRule() && RQuery::compare( $object->urlCategoriescount(), $operator, $value );
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['target']['operators']['is.any'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->target_isAny();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['target']['operators']['has'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $vsys = null;

        $ex = explode('/', $context->value);

        if( count($ex) > 2 )
            derr("unsupported syntax for target: '{$context->value}'. Expected something like : 00F120CCC/vsysX");

        if( count($ex) == 1 )
            $serial = $context->value;
        else
        {
            $serial = $ex[0];
            $vsys = $ex[1];
        }

        return $context->object->target_hasDeviceAndVsys($serial, $vsys);
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP%  00YC25C)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['target']['operators']['has.regex'] = array(
    'Function' => function (RuleRQueryContext $context)
    {
        return $context->object->target_hasDeviceRegex($context->value);
    },
    'arg' => TRUE,
    'help' => 'returns TRUE if one of the target serial numbers matches the regular expression. Negated targets are taken into account. Ie: "(target has.regex /00YC25C/)"',
    'ci' => array(
        'fString' => '(%PROP%  /00YC25C/)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['target']['operators']['is.negated'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->target_isNegated();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['description']['operators']['is.empty'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $desc = $context->object->description();

        if( $desc === null || strlen($desc) == 0 )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);


RQuery::$defaultFilters['rule']['description']['operators']['regex'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $value = $context->value;
        if( strlen($value) > 0 && $value[0] == '%' )
        {
            $value = substr($value, 1);
            if( !isset($context->nestedQueries[$value]) )
                derr("regular expression filter makes reference to unknown string alias '{$value}'");
            $value = $context->nestedQueries[$value];
        }

        $matching = preg_match($value, $context->object->description());
        if( $matching === FALSE )
            derr("regular expression error on '{$value}'");
        if( $matching === 1 )
            return TRUE;
        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% /input a string here/)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['description.length']['operators']['>,<,=,!'] = array(
    'eval' => function( $object, &$nestedQueries, $value, $operator ) {
        return RQuery::compare( strlen($object->description() ), $operator, $value );
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1)',
        'input' => 'input/panorama-8.0.xml'
    )
);


RQuery::$defaultFilters['rule']['app']['operators']['category.is'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() )
            return null;

        if( $rule->apps->count() < 1 )
            return null;

        foreach( $rule->apps->membersExpanded() as $app )
        {
            if( $app->type == "application-filter" )
            {
                if( isset($app->app_filter_details['category'][$context->value]) )
                    return TRUE;
            }
            elseif( $app->category == $context->value )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% media)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['app']['operators']['subcategory.is'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() )
            return null;

        foreach( $rule->apps->membersExpanded() as $app )
        {
            if( $app->type == "application-filter" )
            {
                if( isset($app->app_filter_details['subcategory'][$context->value]) )
                    return TRUE;
            }
            elseif( $app->subCategory == $context->value )
                return TRUE;
        }

        if( $rule->apps->count() < 1 )
            return null;

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% gaming)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['app']['operators']['technology.is'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() )
            return null;

        if( $rule->apps->count() < 1 )
            return null;

        foreach( $rule->apps->membersExpanded() as $app )
        {
            if( $app->type == "application-filter" )
            {
                if( isset($app->app_filter_details['technology'][$context->value]) )
                    return TRUE;
            }
            elseif( $app->technology == $context->value )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% client-server)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['app']['operators']['risk.is'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() )
            return null;

        if( $rule->apps->count() < 1 )
            return null;

        foreach( $rule->apps->getAll() as $app )
        {
            if( $app->type == "application-filter" )
            {
                if( isset($app->app_filter_details['risk'][$context->value]) )
                    return TRUE;
            }
            elseif( $app->risk == $context->value )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% client-server)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['app']['operators']['risk.recursive.is'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() )
            return null;

        if( $rule->apps->count() < 1 )
            return null;

        foreach( $rule->apps->membersExpanded() as $app )
        {
            if( $app->risk == $context->value )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% client-server)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['app']['operators']['characteristic.has'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() )
            return null;

        if( $rule->apps->count() < 1 )
            return null;

        $sanitizedValue = strtolower($context->value);


        if( !isset(App::$_supportedCharacteristics[$sanitizedValue]) )
            derr("Characteristic named '{$sanitizedValue}' does not exist. Supported values are: " . PH::list_to_string(App::$_supportedCharacteristics));

        foreach( $rule->apps->membersExpanded() as $app )
        {
            if( isset($app->_characteristics[$sanitizedValue]) && $app->_characteristics[$sanitizedValue] === TRUE )
                return TRUE;

        }

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% evasive)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['app']['operators']['has.missing.dependencies'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() )
            return null;

        if( $rule->apps->count() < 1 )
            return null;

        $app_depends_on = array();
        $app_array = array();
        $missing_dependencies = FALSE;
        foreach( $rule->apps->membersExpanded() as $app )
        {
            $app_array[$app->name()] = $app->name();
            foreach( $app->calculateDependencies() as $dependency )
            {
                $app_depends_on[$dependency->name()] = $dependency->name();
            }
        }

        $first = TRUE;
        $string = "";
        foreach( $app_depends_on as $app => $dependencies )
        {
            if( !isset($app_array[$app]) )
            {
                if( $first )
                {
                    $first = FALSE;
                    $string = "   - app-id: ";
                }
                $string .= $app . ", ";
                $missing_dependencies = TRUE;
            }
        }

        PH::print_stdout( $string );

        if( $missing_dependencies )
        {
            PH::print_stdout( " |  is missing in rule:" );
            return TRUE;
        }

        return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['schedule']['operators']['is'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDoSRule() &&  !$rule->isPbfRule() && !$rule->isQoSRule() )
            return FALSE;

        $schedule = $rule->schedule();

        if( is_object( $schedule ) )
        {
            if( $schedule->name() == $context->value )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% demo)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['schedule']['operators']['is.set'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDoSRule() &&  !$rule->isPbfRule() && !$rule->isQoSRule() )
            return FALSE;

        $schedule = $rule->schedule();

        if( is_object( $schedule ) )
        {
            return TRUE;
        }

        return FALSE;
    },
    'arg' => false,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['schedule']['operators']['has.regex'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDoSRule() &&  !$rule->isPbfRule() && !$rule->isQoSRule() )
            return FALSE;

        $schedule = $rule->schedule();

        if( is_object( $schedule ) )
        {
            $matching = preg_match($context->value, $schedule->name() );
            if( $matching === FALSE )
                derr("regular expression error on '{$context->value}'");
            if( $matching === 1 )
                return TRUE;
            else
                return FALSE;
        }
        else
            return null;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% /day/)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['rule']['schedule']['operators']['is.expired'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDoSRule() &&  !$rule->isPbfRule() && !$rule->isQoSRule() )
            return FALSE;

        $schedule = $rule->schedule();

        if( is_object( $schedule ) )
        {
            return $schedule->isExpired( );
        }
        else
            return null;
    },
    'arg' => false,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['schedule.expire.in.days']['operators']['>,<,=,!'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDoSRule() &&  !$rule->isPbfRule() && !$rule->isQoSRule() )
            return FALSE;

        /** @var Schedule $schedule */
        $schedule = $rule->schedule();

        if( is_object( $schedule ) )
        {
            $operator = $context->operator;
            if( $operator == '=' )
                $operator = '==';

            return $schedule->isExpired( $context->value, $operator );
        }
        else
            return null;
    },
    'arg' => true,
    'ci' => array(
        'fString' => '(%PROP% 5 )',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['schedule.expired.at.date']['operators']['>,<,=,!'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;
        if( !$rule->isSecurityRule() && !$rule->isDoSRule() &&  !$rule->isPbfRule() && !$rule->isQoSRule() )
            return FALSE;

        /** @var Schedule $schedule */
        $schedule = $rule->schedule();

        if( is_object( $schedule ) )
        {
            $operator = $context->operator;
            if( $operator == '=' )
                $operator = '==';

            return $schedule->isExpired( $context->value, $operator );
        }
        else
            return null;
    },
    'arg' => true,
    'ci' => array(
        'fString' => '(%PROP% 5 )',
        'input' => 'input/panorama-8.0.xml'
    ),
    'help' => 'returns TRUE if rule name matches the specified timestamp MM/DD/YYYY [american] / DD-MM-YYYY [european]'
);
RQuery::$defaultFilters['rule']['uuid']['operators']['eq'] = array(
    'Function' => function (RuleRQueryContext $context) {
        return $context->object->uuid() == $context->value;
    },
    'arg' => TRUE,
    'help' => 'returns TRUE if rule uuid matches the one specified in argument',
    'ci' => array(
        'fString' => '(%PROP%  1234567890)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['rule']['threat-log.occurrence.date.fast']['operators']['>,<,=,!'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() )
            return null;

        $operator = $context->operator;
        if( $operator == '=' )
            $operator = '==';

        /////////////////
        $futuredate = $context->value;

        $string = "";
        $return = false;
        $threatArray = $rule->getRuleThreatLog( $futuredate,$context,$operator, false);

        if(isset($threatArray[$rule->name()]))
        {
            $threatLogs = $threatArray[$rule->name()];
            foreach( $threatLogs as $threat_log )
            {
                $tmp_subtype = $threat_log['subtype'];
                $tmp_log = $threat_log['threat_name'];
                $tmp_time_generated = $threat_log['time_generated'];
                $tmp_severity = $threat_log['severity'];
                $tmp_action = $threat_log['action'];

                $string .=  "          "." - time_generated: '".$tmp_time_generated."' | type: '".$tmp_subtype."' | threat_name: '".$tmp_log."' | severity: '".$tmp_severity."' | action: '".$tmp_action."'"."\n";

                $return = true;
            }

            PH::print_stdout( "------------------------------------------------------------------------");
            PH::print_stdout( $string );
        }

        return $return;
    },
    'arg' => true,
    'help' => 'returns TRUE if threat logs (severity >= medium) exist for this rule before (<) / since (>) the date: MM/DD/YYYY [american] / DD-MM-YYYY [european] / YYYY/MM/DD / -7 [days]; on Panorama only logs of the firewalls of the rule\'s DeviceGroup are used'
);
RQuery::$defaultFilters['rule']['threat-log.occurrence.per-rule.date.fast']['operators']['>,<,=,!'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        if( !$rule->isSecurityRule() )
            return null;

        $operator = $context->operator;
        if( $operator == '=' )
            $operator = '==';

        /////////////////
        $futuredate = $context->value;

        $string = "";
        $return = false;
        $threatArray = $rule->getRuleThreatLog( $futuredate,$context,$operator, true);

        if(isset($threatArray[$rule->name()]))
        {
            $threatLogs = $threatArray[$rule->name()];
            foreach( $threatLogs as $threat_log )
            {
                $tmp_subtype = $threat_log['subtype'];
                $tmp_log = $threat_log['threat_name'];
                $tmp_time_generated = $threat_log['time_generated'];
                $tmp_severity = $threat_log['severity'];
                $tmp_action = $threat_log['action'];

                $string .=  "          "." - time_generated: '".$tmp_time_generated."' | type: '".$tmp_subtype."' | threat_name: '".$tmp_log."' | severity: '".$tmp_severity."' | action: '".$tmp_action."'"."\n";

                $return = true;
            }

            PH::print_stdout( "------------------------------------------------------------------------");
            PH::print_stdout( $string );
        }

        return $return;
    },
    'arg' => true,
    'help' => 'same as threat-log.occurrence.date.fast, but with one log query per rule (slower, for rules with many logs)'
);

RQuery::$defaultFilters['rule']['nat']['operators']['find.dnat.sec.pair.beta'] = Array(
    'Function' => function(RuleRQueryContext $context )
    {
        $rule = $context->object;

        $natfile = fopen("dnatfile.txt", "a") or die("Unable to open file!");

        if( !$rule->isNatRule() )
            return null;

        if( !$rule->destinationNatIsEnabled() )
        {
            #PH::print_stdout( "     *** skipped *** NAT rule: ".$rule->name()." is not of type destinationNAT");
            return null;
        }

        if( $rule->isBiDirectional() )
        {
            #PH::print_stdout("     *** skipped *** NAT rule: ".$rule->name()." is of type biDirectionalNAT" );
            return null;
        }

        //nat src/dst is public
        $tmp_mapping = new IP4Map();
        $tmp_mapping->addMap(IP4Map::mapFromText("192.168.0.0/24"));
        $tmp_mapping->addMap(IP4Map::mapFromText("172.16.0.0/12"));
        $tmp_mapping->addMap(IP4Map::mapFromText("10.0.0.0/8"));

        $sourceMapping = $rule->source->getIP4Mapping();
        if( $tmp_mapping->includedInOtherMap($sourceMapping) )
        {
            PH::print_stdout("     *** skipped *** DNAT rule src has private IP-Range" );
            return null;
        }
        $destinationMapping = $rule->destination->getIP4Mapping();
        if( $tmp_mapping->includedInOtherMap($destinationMapping) )
        {
            PH::print_stdout("     *** skipped *** DNAT rule dst has private IP-Range" );
            return null;
        }


        PH::print_stdout(" - relevant: ".$rule->name());
        /*
        $snathosts = $rule->snathosts;
        $snathost_array = $snathosts->getAll();
        if( count( $snathost_array ) > 1 )
        {
            print "     *** skipped *** sourceNAT Rule: ".$rule->name()." has ".count($snathost_array )." snathost configured.\n";
            return null;
        }

        $snathost = $snathost_array[0]->value();

        $natrules = $rule->owner->rules();

        foreach( $natrules as $natrule )
        {
            if( !$natrule->destinationNatIsEnabled() )
                continue;

            $destinations = $natrule->destination;
            $destination_array = $destinations->getAll();
            $destination = $destination_array[0]->value();


            if( $snathost == $destination )
            {
                print "\n#################################################\n";
                print "   SRC / DST partner rules found: ";
                print "   - sourceNAT rule: ".$rule->name()." - has destinationNAT rulename: ".$natrule->name()." as a pair\n";
                print "\n   - DESTINATION NAT RULE:\n";
                $natrule->display( 7 );

                fwrite($natfile, $natrule->name()."\n" );

                fclose($natfile);
                return true;
            }
        }
        */

        return true;
    },
    'arg' => false
);
RQuery::$defaultFilters['rule']['decryption-type']['operators']['is.ssl-inbound'] = array(
    'Function' => function (RuleRQueryContext $context) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( !$context->object->isDecryptionRule() )
            return FALSE;

        if( $context->object->decryptType == "ssl-inbound-inspection" )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE
);
RQuery::$defaultFilters['rule']['decryption-certificate']['operators']['has.from.query'] = array(
    'Function' => function (RuleRQueryContext $context) {
        $rule = $context->object;

        if( !$context->object->isDecryptionRule() )
            return FALSE;

        if( $context->object->decryptType !== "ssl-inbound-inspection" )
            return FALSE;

        if( $context->value === null || !isset($context->nestedQueries[$context->value]) )
            derr("cannot find nested query called '{$context->value}'");


        $errorMessage = '';

        if( !isset($context->cachedSubRQuery) )
        {
            $rQuery = new RQuery('certificate');
            if( $rQuery->parseFromString($context->nestedQueries[$context->value], $errorMessage) === FALSE )
                derr('nested query execution error : ' . $errorMessage);
            $context->cachedSubRQuery = $rQuery;
        }
        else
            $rQuery = $context->cachedSubRQuery;

        foreach( $rule->getDecryptionCertificateObj() as $key => $certificate )
        {
            if( $certificate !== null )
            {
                if( $rQuery->matchSingleObject(array('object' => $certificate, 'nestedQueries' => &$context->nestedQueries)) )
                    return TRUE;
            }
        }

        return FALSE;
    },
    'arg' => TRUE,
    'help' => 'example: \'filter=(decryption-certificate has.from.query subquery1)\' \'subquery1=(expired >= 30days)\'',
);
RQuery::$defaultFilters['rule']['decryption-certificate']['operators']['eq'] = array(
    'Function' => function (RuleRQueryContext $context) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( !$context->object->isDecryptionRule() )
            return FALSE;

        if( empty($context->object->_SSLinboundInspectionCertificates) )
            return FALSE;

        $matching = FALSE;
        foreach($context->object->_SSLinboundInspectionCertificates as $certificate )
        {
            if( $context->value == $certificate )
                return TRUE;
            else
                $matching = FALSE;
        }

        return $matching;
    },
    'arg' => TRUE
);
RQuery::$defaultFilters['rule']['decryption-certificate']['operators']['has.regex'] = array(
    'Function' => function (RuleRQueryContext $context) {
        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $object */
        if( !$context->object->isDecryptionRule() )
            return FALSE;

        if( empty($context->object->_SSLinboundInspectionCertificates) )
            return FALSE;

        $matching = FALSE;
        foreach($context->object->_SSLinboundInspectionCertificates as $certificate )
        {
            $matching = preg_match($context->value, $certificate );
            if( $matching === FALSE )
                derr("regular expression error on '{$context->value}'");
            if( $matching === 1 )
                return TRUE;
            else
                $matching =  FALSE;
        }

        return $matching;
    },
    'arg' => TRUE
);

// </editor-fold>


// NAT rule -> security rules (NatSecurityMatch): the summary over all directions and contexts
foreach( array( 'full' => 'every direction / firewall has a security rule that covers the traffic fully',
                'partial' => 'only security rules that cover a part of the traffic (somewhere)',
                'missing' => 'no security rule for the traffic (somewhere)',
                'blocked' => 'the traffic is blocked by a deny / drop / reset rule before any allow rule (somewhere)',
                'unknown' => 'not determined (zones unknown, IPv6 NAT rule types, …)' ) as $natSecState => $natSecHelp )
    RQuery::$defaultFilters['rule']['nat.security']['operators']['is.' . $natSecState] = array(
        'Function' => function (RuleRQueryContext $context) use ( $natSecState ) {
            if( !$context->object->isNatRule() )
                return FALSE;
            $a = NatSecurityMatch::cachedAnalyse( $context->object );
            $list = array_column( $a['directions'], 'summary' );
            $worst = 'unknown';
            if( count( $list ) )
            {
                $worst = 'full';
                foreach( array( 'missing', 'blocked', 'unknown', 'partial' ) as $s )
                    if( in_array( $s, $list, TRUE ) )
                    {
                        $worst = $s;
                        break;
                    }
            }
            return $worst === $natSecState;
        },
        'arg' => FALSE,
        'help' => 'NAT rule: ' . $natSecHelp . ' (the worst of all directions and firewalls; display-nat-security shows the details)',
        'ci' => array(
            'fString' => '(%PROP%)',
            'input' => 'input/panorama-8.0.xml'
        )
    );

RQuery::$defaultFilters['rule']['nat.security']['operators']['has'] = array(
    'Function' => function (RuleRQueryContext $context) {
        if( !$context->object->isNatRule() )
            return FALSE;
        $a = NatSecurityMatch::cachedAnalyse( $context->object );
        foreach( $a['directions'] as $d )
            foreach( $d['contexts'] as $c )
                foreach( $c['matches'] as $m )
                    if( $m['rule'] === $context->value && $m['state'] === 'match' )
                        return TRUE;
        return FALSE;
    },
    'arg' => TRUE,
    'help' => 'NAT rule: its traffic meets the security rule (name) - not shadowed by an earlier one',
    'ci' => array(
        'fString' => '(%PROP% allow-web)',
        'input' => 'input/panorama-8.0.xml'
    )
);

// destination NAT: allow rules written the way of other vendors (post-NAT address, pre-NAT zone, translated port)
$natSecMismatches = function( NatRule $nat ): array {
    $out = array();
    $a = NatSecurityMatch::cachedAnalyse( $nat );
    foreach( $a['directions'] as $d )
        foreach( $d['contexts'] as $c )
            foreach( $c['mismatches'] as $m )
                $out[] = $m;
    return $out;
};
foreach( array( 'is.set' => 'has allow security rules to adapt (post-NAT address, pre-NAT zone or translated port)',
                'is.full' => 'has allow security rules to adapt that can be corrected exactly (nat-security-fix)',
                'is.partial' => 'has allow security rules to adapt that cover only a part - a correction would allow more, needs approval' ) as $natMmOp => $natMmHelp )
    RQuery::$defaultFilters['rule']['nat.security.mismatch']['operators'][$natMmOp] = array(
        'Function' => function (RuleRQueryContext $context) use ( $natMmOp, $natSecMismatches ) {
            if( !$context->object->isNatRule() )
                return FALSE;
            $list = $natSecMismatches( $context->object );
            if( $natMmOp === 'is.set' )
                return count( $list ) > 0;
            return in_array( substr( $natMmOp, 3 ), array_column( $list, 'scope' ), TRUE );
        },
        'arg' => FALSE,
        'help' => 'destination NAT rule: ' . $natMmHelp,
        'ci' => array(
            'fString' => '(%PROP%)',
            'input' => 'input/panorama-8.0.xml'
        )
    );
RQuery::$defaultFilters['rule']['nat.security.mismatch']['operators']['has'] = array(
    'Function' => function (RuleRQueryContext $context) use ( $natSecMismatches ) {
        if( !$context->object->isNatRule() )
            return FALSE;
        return in_array( $context->value, array_column( $natSecMismatches( $context->object ), 'rule' ), TRUE );
    },
    'arg' => TRUE,
    'help' => 'destination NAT rule: the allow security rule (name) is written for it the way of another vendor and needs to be adapted',
    'ci' => array(
        'fString' => '(%PROP% allow-web)',
        'input' => 'input/panorama-8.0.xml'
    )
);

// FROM / TO of a rule is not always a list of zones: an interface based PBF rule has a list of interfaces as FROM, a
// PBF rule has no TO. The filters above are written for zones - for such a rule they do not match ( before: "Call to
// undefined method InterfaceContainer::…()" / a call on null with ruletype=any or ruletype=pbf ).
foreach( array('from', 'to') as $zoneField )
{
    foreach( RQuery::$defaultFilters['rule'][$zoneField]['operators'] as $zoneOperator => $zoneDefinition )
    {
        foreach( array('Function', 'argObjectFinder') as $zoneCallable )
        {
            if( !isset($zoneDefinition[$zoneCallable]) || !is_callable($zoneDefinition[$zoneCallable]) )
                continue;
            $zoneInner = $zoneDefinition[$zoneCallable];
            if( $zoneCallable == 'Function' )
                RQuery::$defaultFilters['rule'][$zoneField]['operators'][$zoneOperator][$zoneCallable] = function (RuleRQueryContext $context) use ($zoneInner, $zoneField) {
                    if( !( $context->object->$zoneField instanceof ZoneRuleContainer ) )
                        return FALSE;
                    return $zoneInner($context);
                };
            else
                RQuery::$defaultFilters['rule'][$zoneField]['operators'][$zoneOperator][$zoneCallable] = function ($object, $value) use ($zoneInner, $zoneField) {
                    if( !( $object->$zoneField instanceof ZoneRuleContainer ) )
                        return FALSE;
                    return $zoneInner($object, $value);
                };
        }
    }
}
unset($zoneField, $zoneOperator, $zoneDefinition, $zoneCallable, $zoneInner);
