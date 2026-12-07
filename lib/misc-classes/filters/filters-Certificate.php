<?php


RQuery::$defaultFilters['certificate']['publickey-algorithm']['operators']['is.rsa'] = array(
    'Function' => function (CertificateRQueryContext $context) {
        if( !$context->object->hasPublicKey() )
            return FALSE;

        if( $context->object->getPkeyAlgorithm() == "rsa" )
            return TRUE;
        else
            return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['certificate']['publickey-algorithm']['operators']['is.ec'] = array(
    'Function' => function (CertificateRQueryContext $context) {
        if( !$context->object->hasPublicKey() )
            return FALSE;

        if( $context->object->getPkeyAlgorithm() == "ec" )
            return TRUE;
        else
            return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['certificate']['publickey-hash']['operators']['is.sha1'] = array(
    'Function' => function (CertificateRQueryContext $context) {
        if( !$context->object->hasPublicKey() )
            return FALSE;

        if( $context->object->getPkeyHash() == "sha1" )
            return TRUE;
        else
            return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['certificate']['publickey-hash']['operators']['is.sha256'] = array(
    'Function' => function (CertificateRQueryContext $context) {
        if( !$context->object->hasPublicKey() )
            return FALSE;

        if( $context->object->getPkeyHash() == "sha256" )
            return TRUE;
        else
            return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['certificate']['publickey-hash']['operators']['is.sha384'] = array(
    'Function' => function (CertificateRQueryContext $context) {
        if( !$context->object->hasPublicKey() )
            return FALSE;

        if( $context->object->getPkeyHash() == "sha384" )
            return TRUE;
        else
            return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['certificate']['publickey-hash']['operators']['is.sha512'] = array(
    'Function' => function (CertificateRQueryContext $context) {
        if( !$context->object->hasPublicKey() )
            return FALSE;

        if( $context->object->getPkeyHash() == "sha512" )
            return TRUE;
        else
            return FALSE;
    },
    'arg' => FALSE,
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['certificate']['publickey-hash']['operators']['>,<,=,!'] = array(
    'Function' => function (CertificateRQueryContext $context) {
        $object = $context->object;
        $arg = $context->value;

        $operator = $context->operator;
        if( $operator == '=' )
            $operator = '==';

        if( !$context->object->hasPublicKey() )
            return FALSE;

        $hashvalue = $context->object->getPkeyHash();
        $hashvalue = str_replace( "sha", "", $hashvalue );

        $hashvaluesearch = $arg;
        if( strpos( $hashvaluesearch, "sha" ) !== FALSE )
        {
            $hashvaluesearch = str_replace( "sha", "", $hashvaluesearch );
        }

        if( RQuery::mathCompare( $hashvalue, $operator, $hashvaluesearch ) )
            return TRUE;

        return FALSE;
    },
    'arg' => true,
    'help' => 'returns TRUE if object hash value matches "publickey-hash >= 256" || "publickey-hash < sha256"',
    'ci' => array(
    'fString' => '(%PROP% 5)',
    'input' => 'input/panorama-8.0.xml'
)
);
RQuery::$defaultFilters['certificate']['publickey-length']['operators']['>,<,=,!'] = array(
    'eval' => function( $object, &$nestedQueries, $value, $operator ) {
        return $object->hasPublicKey() && RQuery::compare( $object->getPkeyBits(), $operator, $value );
    },
    'arg' => TRUE,
    'ci' => array(
        'fString' => '(%PROP% 1)',
        'input' => 'input/panorama-8.0.xml'
    )
);

RQuery::$defaultFilters['certificate']['expired']['operators']['>,<,=,!'] = array(
    'Function' => function (CertificateRQueryContext $context) {
        $object = $context->object;


        $timestamp_value = strtotime($object->notValidafter);
        if( $context->value == 0 )
            $filter_timestamp = $context->value;
        else
            $filter_timestamp = strtotime($context->value);

        if( empty($filter_timestamp) )
        {
            PH::print_stdout( );
            PH::print_stdout( "Filter Input: ".$context->value);
            PH::print_stdout("supported input: timestamp MM/DD/YYYY [american] / DD-MM-YYYY [european] / 21 September 2021 / -90 days");
            derr( "your input is not valid", null, false );
        }


        $operator = $context->operator;
        if( $operator == '=' )
            $operator = '==';

        if( $operator == '==' && $timestamp_value == 0 )
            return true;
        elseif( $timestamp_value != 0 && RQuery::mathCompare( $timestamp_value, $operator, $filter_timestamp ) )
            return true;

        return false;
    },
    'arg' => TRUE,
    'help' => 'returns TRUE if rule name matches the specified timestamp MM/DD/YYYY [american] / DD-MM-YYYY [european] / 21 September 2021 / -90 days',
);
// ---- the EC curve, CA, the chain in the configuration and Chrome's distrust of CA keys with ECDSA P-256 (CertificateChain)
RQuery::$defaultFilters['certificate']['publickey-curve']['operators']['is.p256'] = array(
    'Function' => function (CertificateRQueryContext $context) {
        return $context->object->getPkeyCurve() === 'prime256v1';
    },
    'arg' => FALSE,
    'help' => 'returns TRUE if the public key is EC with the curve P-256 (prime256v1 / secp256r1)',
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['certificate']['publickey-curve']['operators']['is.p384'] = array(
    'Function' => function (CertificateRQueryContext $context) {
        return $context->object->getPkeyCurve() === 'secp384r1';
    },
    'arg' => FALSE,
    'help' => 'returns TRUE if the public key is EC with the curve P-384 (secp384r1)',
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['certificate']['publickey-curve']['operators']['is.p521'] = array(
    'Function' => function (CertificateRQueryContext $context) {
        return $context->object->getPkeyCurve() === 'secp521r1';
    },
    'arg' => FALSE,
    'help' => 'returns TRUE if the public key is EC with the curve P-521 (secp521r1)',
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['certificate']['publickey-curve']['operators']['eq'] = array(
    'Function' => function (CertificateRQueryContext $context) {
        $curve = $context->object->getPkeyCurve();
        return $curve !== null && $curve === CertificateChain::curveName( (string)$context->value );
    },
    'arg' => TRUE,
    'help' => 'returns TRUE if the public key is EC with this curve: P-256 / secp256r1 / prime256v1, P-384, P-521 or an OpenSSL name',
    'ci' => array(
        'fString' => '(%PROP% P-256)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['certificate']['ca']['operators']['is.set'] = array(
    'Function' => function (CertificateRQueryContext $context) {
        return $context->object->isCA();
    },
    'arg' => FALSE,
    'help' => 'returns TRUE if the certificate is a CA (<ca>yes</ca> of the configuration or basicConstraints CA:TRUE)',
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['certificate']['chain-ca-curve']['operators']['is.p256'] = array(
    'Function' => function (CertificateRQueryContext $context) {
        $a = $context->object->chainAnalysis();
        return $a['chrome'] === 'affected';
    },
    'arg' => FALSE,
    'help' => 'returns TRUE if a CA of the chain (the certificate itself when it is a CA, its issuers in the configuration) has an ECDSA P-256 key - Chrome distrusts such CA keys from 2027-03-15 (CertificateChain::CHROME_P256_DISTRUST)',
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['certificate']['chain']['operators']['is.incomplete'] = array(
    'Function' => function (CertificateRQueryContext $context) {
        $a = $context->object->chainAnalysis();
        return $a['info'] !== null && !$a['complete'];
    },
    'arg' => FALSE,
    'help' => 'returns TRUE if an issuer of the chain is not in the configuration (its key can not be checked here)',
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['certificate']['used-by']['operators']['is.set'] = array(
    'Function' => function (CertificateRQueryContext $context) {
        $a = $context->object->chainAnalysis();
        return count( $a['used_by'] ) > 0;
    },
    'arg' => FALSE,
    'help' => 'returns TRUE if the certificate is used: SSL/TLS service profile, SSL decryption (forward trust / untrust, trusted root CA, inbound inspection), certificate profile',
    'ci' => array(
        'fString' => '(%PROP%)',
        'input' => 'input/panorama-8.0.xml'
    )
);
RQuery::$defaultFilters['certificate']['used-by']['operators']['has.text'] = array(
    'Function' => function (CertificateRQueryContext $context) {
        $a = $context->object->chainAnalysis();
        foreach( $a['used_by'] as $u )
            if( stripos( $u, (string)$context->value ) !== FALSE )
                return TRUE;
        return FALSE;
    },
    'arg' => TRUE,
    'help' => 'returns TRUE if a use of the certificate contains this text, e.g. "GlobalProtect", "forward trust", "management"',
    'ci' => array(
        'fString' => '(%PROP% GlobalProtect)',
        'input' => 'input/panorama-8.0.xml'
    )
);
