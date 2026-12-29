<?php

// <editor-fold desc=" ***** Service filters *****" defaultstate="collapsed" >

RQuery::$defaultFilters['service']['object']['operators']['is.recursive.member.of'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $serviceGroup = $context->object->owner->find($context->value);

        if( $serviceGroup === null )
            return FALSE;
        if( !$serviceGroup->isGroup() )
            derr( "'" . $context->value . "' is not a group", null, FALSE );

        if( !$context->object->isGroup() )
        {
            if( $serviceGroup->hasObjectRecursive($context->object) )
                return TRUE;
        }

        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% grp-in-grp-srv)',
        'input' => 'input/panorama-8.0-merger.xml'
    )
);
RQuery::$defaultFilters['service']['object']['operators']['is.tcp'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;
        if( $object->isTmpSrv() )
            return FALSE;

        if( $object->isGroup() )
            return FALSE;

        return $context->object->isTcp();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['object']['operators']['is.udp'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;
        if( $object->isTmpSrv() )
            return FALSE;

        if( $object->isGroup() )
            return FALSE;

        return $context->object->isUdp();
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
// a service whose name says the other protocol: /udp/i in the name but protocol tcp, /tcp/i but protocol udp (a name
// that names both is not checked)
$serviceMisconfigured = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;
        if( $object->isTmpSrv() || $object->isGroup() )
            return FALSE;
        $name = $object->name();
        $tcp = preg_match( '/tcp/i', $name ) === 1;
        $udp = preg_match( '/udp/i', $name ) === 1;
        if( $tcp === $udp )
            return FALSE;
        return ( $udp && $object->isTcp() ) || ( $tcp && $object->isUdp() );
    },
    'arg' => FALSE,
    'help' => 'the name says another protocol: /udp/i in the name but protocol tcp, /tcp/i but protocol udp',
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['object']['operators']['is.misconfigured'] = $serviceMisconfigured;
// the former spelling: same result, with a warning
RQuery::$defaultFilters['service']['object']['operators']['is.missconfigured'] = array(
        'deprecated' => 'this filter "object is.missconfigured" is deprecated, you should use "object is.misconfigured" instead!',
        'help' => 'deprecated, use is.misconfigured'
    ) + $serviceMisconfigured;

RQuery::$defaultFilters['service']['object']['operators']['is.tmp'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        // a variable ($name) is no missing object: (object is.variable)
        return $context->object->isTmpSrv() && !VariableUses::isVariablePlaceholder( $context->object );
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['object']['operators']['has.srcport'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        if( !$context->object->isService() )
            return FALSE;

        if( $context->object->getSourcePort() !== "" )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['object']['operators']['srcport.is.set'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        if( !$context->object->isService() )
            return FALSE;

        if( $context->object->getSourcePort() !== "" )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['name']['operators']['regex'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;
        $value = $context->value;

        if( strlen($value) > 0 && $value[0] == '%' )
        {
            $value = substr($value, 1);
            if( !isset($context->nestedQueries[$value]) )
                derr("regular expression filter makes reference to unknown string alias '{$value}'");

            $value = $context->nestedQueries[$value];
        }

        if( strpos($value, '$$current.name$$') !== FALSE )
        {
            $replace = $object->name();
            $value = str_replace('$$current.name$$', $replace, $value);
        }
        if( strpos($value, '$$protocol$$') !== FALSE )
        {
            $replace = $object->protocol();
            $value = str_replace('$$protocol$$', $replace, $value);
        }
        if( strpos($value, '$$destinationport$$') !== FALSE )
        {
            $replace = $object->getDestPort();
            $value = str_replace('$$destinationport$$', $replace, $value);
        }
        if( strpos($value, '$$sourceport$$') !== FALSE )
        {
            $replace = $object->getSourcePort();
            $value = str_replace('$$sourceport$$', $replace, $value);
        }
        if( strpos($value, '$$timeout$$') !== FALSE )
        {
            $replace = $object->getTimeout();
            $value = str_replace('$$timeout$$', $replace, $value);
        }

        $matching = preg_match($value, $object->name());
        if( $matching === FALSE )
            derr("regular expression error on '{$value}'");
        if( $matching === 1 )
            return TRUE;
        return FALSE;
    },
    'arg' => TRUE,
    'help' => 'possible variables to bring in as argument: $$current.name$$ / $$protocol$$ / $$destinationport$$ / $$soruceport$$ / $$timeout$$',
    'ci' => array(
        'fString' => '(%PROP% /tcp/)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['members.count']['operators']['>,<,=,!'] = array(
    'eval' => function( $object, &$nestedQueries, $value, $operator ) {
        return $object->isGroup() && RQuery::compare( $object->count(), $operator, $value );
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['description']['operators']['regex'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;
        $value = $context->value;

        if( !$object->isService() )
            return null;

        if( strlen($value) > 0 && $value[0] == '%' )
        {
            $value = substr($value, 1);
            if( !isset($context->nestedQueries[$value]) )
                derr("regular expression filter makes reference to unknown string alias '{$value}'");

            $value = $context->nestedQueries[$value];
        }

        $matching = preg_match($value, $object->description());
        if( $matching === FALSE )
            derr("regular expression error on '{$value}'");
        if( $matching === 1 )
            return TRUE;
        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% /test/)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['description']['operators']['is.empty'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;
        $value = $context->value;

        if( !$object->isService() )
            return null;


        if( strlen($object->description()) == 0 )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['value']['operators']['string.eq'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;

        if( $object->isGroup() )
            return null;

        if( $object->isService() )
        {
            if( $object->getDestPort() == $context->value )
                return TRUE;
        }
        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 80)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['value']['operators']['>,<,=,!'] = array(
    'eval' => function( $object, &$nestedQueries, $value, $operator ) {
        return !$object->isGroup() && RQuery::compare( $object->getDestPort(), $operator, $value );
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['value']['operators']['is.single.port'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;
        if( $object->isTmpSrv() )
            return FALSE;

        if( $object->isGroup() )
            return FALSE;

        if( strpos($object->getDestPort(), ",") !== FALSE )
            return FALSE;

        if( strpos($object->getDestPort(), "-") !== FALSE )
            return FALSE;

        return TRUE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['value']['operators']['is.port.range'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;
        if( $object->isTmpSrv() )
            return FALSE;

        if( $object->isGroup() )
            return FALSE;

        if( strpos($object->getDestPort(), "-") !== FALSE )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['value']['operators']['is.comma.separated'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;
        if( $object->isTmpSrv() )
            return FALSE;

        if( $object->isGroup() )
            return FALSE;

        if( strpos($object->getDestPort(), ",") !== FALSE )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['value']['operators']['regex'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;
        $value = $context->value;

        if( $object->isTmpSrv() )
            return FALSE;

        if( $object->isGroup() )
            return FALSE;


        $matching = preg_match($value, $object->getDestPort());
        if( $matching === FALSE )
            derr("regular expression error on '{$value}'");
        if( $matching === 1 )
            return TRUE;
        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% /tcp/)',
        'input' => 'input/panorama-8.0.xml'
    )
);

###########
RQuery::$defaultFilters['service']['sourceport.value']['operators']['string.eq'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;

        if( $object->isGroup() )
            return null;

        if( $object->isService() )
        {
            if( $object->getSourcePort() == $context->value )
                return TRUE;
        }
        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 80)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['sourceport.value']['operators']['>,<,=,!'] = array(
    'eval' => function( $object, &$nestedQueries, $value, $operator ) {
        return !$object->isGroup() && RQuery::compare( $object->getSourcePort(), $operator, $value );
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['sourceport.value']['operators']['is.single.port'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;
        if( $object->isTmpSrv() )
            return FALSE;

        if( $object->isGroup() )
            return FALSE;

        if( strpos($object->getSourcePort(), ",") !== FALSE )
            return FALSE;

        if( strpos($object->getSourcePort(), "-") !== FALSE )
            return FALSE;

        return TRUE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['sourceport.value']['operators']['is.port.range'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;
        if( $object->isTmpSrv() )
            return FALSE;

        if( $object->isGroup() )
            return FALSE;

        if( strpos($object->getSourcePort(), "-") !== FALSE )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['sourceport.value']['operators']['is.comma.separated'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;
        if( $object->isTmpSrv() )
            return FALSE;

        if( $object->isGroup() )
            return FALSE;

        if( strpos($object->getSourcePort(), ",") !== FALSE )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['sourceport.value']['operators']['regex'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;
        $value = $context->value;

        if( $object->isTmpSrv() )
            return FALSE;

        if( $object->isGroup() )
            return FALSE;


        $matching = preg_match($value, $object->getSourcePort());
        if( $matching === FALSE )
            derr("regular expression error on '{$value}'");
        if( $matching === 1 )
            return TRUE;
        return FALSE;
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% /tcp/)',
        'input' => 'input/panorama-8.0.xml'
    )
);
#################
RQuery::$defaultFilters['service']['value.length']['operators']['>,<,=,!'] = array(
    'eval' => function( $object, &$nestedQueries, $value, $operator ) {
        return !$object->isGroup() && RQuery::compare( strlen($object->getDestPort()), $operator, $value );
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['service']['timeout']['operators']['is.set'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;
        $value = $context->value;

        if( !$object->isService() )
            return null;


        if( $object->getTimeout() != '' )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE
);
RQuery::$defaultFilters['service']['timeout.value']['operators']['>,<,=,!'] = array(
    'eval' => function( $object, &$nestedQueries, $value, $operator ) {
        return !$object->isGroup() && RQuery::compare( $object->getTimeout(), $operator, $value );
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['timeout-halfclose']['operators']['is.set'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;
        $value = $context->value;

        if( !$object->isService() )
            return null;


        if( $object->getHalfcloseTimeout() != '' )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE
);
RQuery::$defaultFilters['service']['timeout-halfclose.value']['operators']['>,<,=,!'] = array(
    'eval' => function( $object, &$nestedQueries, $value, $operator ) {
        return !$object->isGroup() && RQuery::compare( $object->getHalfcloseTimeout(), $operator, $value );
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['service']['timeout-timewait']['operators']['is.set'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $object = $context->object;
        $value = $context->value;

        if( !$object->isService() )
            return null;


        if( $object->getTimewaitTimeout() != '' )
            return TRUE;

        return FALSE;
    },
    'arg' => FALSE
);
RQuery::$defaultFilters['service']['timeout-timewait.value']['operators']['>,<,=,!'] = array(
    'eval' => function( $object, &$nestedQueries, $value, $operator ) {
        return !$object->isGroup() && RQuery::compare( $object->getTimewaitTimeout(), $operator, $value );
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1)',
        'input' => 'input/panorama-8.0.xml'
    )
);


RQuery::$defaultFilters['service']['port.count']['operators']['>,<,=,!'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $counter = $context->value;
        $service = $context->object;

        $calculatedCounter = $context->ServiceCount( $service, "both");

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
RQuery::$defaultFilters['service']['port.tcp.count']['operators']['>,<,=,!'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $counter = $context->value;
        $service = $context->object;

        $calculatedCounter = $context->ServiceCount( $service, "tcp");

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
RQuery::$defaultFilters['service']['port.udp.count']['operators']['>,<,=,!'] = array(
    'Function' => function (ServiceRQueryContext $context) {
        $counter = $context->value;
        $service = $context->object;

        $calculatedCounter = $context->ServiceCount( $service, "udp");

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
// </editor-fold>