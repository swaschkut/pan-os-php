<?php
/**
 * ISC License
 *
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

/**
 * The best practice checks of Strata Cloud Manager ( its posture service "spiffy" ), as a reference of pan-os-php:
 *
 *   GET https://<host>/spiffy/v2/bp/metadata?platform=cloud_mgmt&mode=all&location=All
 *       {"data": [ {id, name, description, rationale, impact, doc_type ( severity ), object_type, fields_affected,
 *                   logic_expression ( the check itself, JsonLogic ), ... } ]}
 *   GET https://<host>/spiffy/v5/customcheckcontent?manager=cloud
 *       {"objectSchemas": the fields of each object type the checks see ( type, optional, enum values ),
 *        "objectTypes", "operators" ( name => JsonLogic code ), "dataTypes"}
 *
 * The pages send "x-auth-iamtoken: <token>" and "x-source-app: buckbeak" ( seen 2026-12-19 ); the host is per region.
 *
 * What is stored is the definition of the vendor only. NOT stored - it is the state of the tenant the answer was read
 * from: whether a check is excluded / failed there, its action, the objects it is limited to, the incident settings,
 * and every check the tenant defined itself. A file that still holds an identifier of the tenant is not written.
 */
class SCMBestPracticeChecks
{
    const HOST_DEFAULT = 'api-prod.eu.secure-policy.cloudmgmt.paloaltonetworks.com';
    const CHECKS_PATH = '/spiffy/v2/bp/metadata?platform=cloud_mgmt&mode=all&location=All';
    const MODEL_PATH = '/spiffy/v5/customcheckcontent?manager=cloud';
    const SOURCE_APP = 'buckbeak';

    /** the fields of a check that are its definition; every other field ( state of the tenant, unknown ) is not stored */
    const CHECK_FIELDS = array( 'id', 'doc_id', 'name', 'title', 'description', 'rationale', 'impact', 'impact_tag', 'defined_by', 'doc_type', 'object_type', 'schema_type', 'top_nav',
        'sub_feature', 'fields_affected', 'logic_expression', 'execution_mode', 'complexity', 'effort', 'capability_label', 'class_label', 'control_category', 'cscv6_control', 'cscv7_control',
        'compliance_frameworks', 'incident_code', 'platforms', 'cloud_mgmt', 'unsupported_panos_versions' );
    /** known fields that are the state of the tenant */
    const TENANT_FIELDS = array( 'verdict', 'action', 'user_excluded', 'object_config_inclusions', 'object_config_exclusions', 'object_config_alert', 'object_config_block' );
    /** 'defined_by' of a check of the vendor ( two checks of the vendor come with an empty value ) */
    const VENDOR = array( 'pre-defined', '' );
    const MODEL_PARTS = array( 'objectSchemas', 'objectTypes', 'operators', 'dataTypes' );

    /** the headers of a request, with the access token of the connector */
    public static function headers( $token )
    {
        return array( 'x-auth-iamtoken: ' . $token, 'x-source-app: ' . self::SOURCE_APP );
    }

    /**
     * the answer of bp/metadata as it is stored
     * @return array( 'checks' => [...] sorted by id, 'custom' => number of checks of the tenant ( not stored ),
     *                'dropped' => names of fields that were not stored and are not known as tenant state )
     */
    public static function checks( $answer )
    {
        $out = array( 'checks' => array(), 'custom' => 0, 'dropped' => array() );
        $list = is_array($answer) && isset($answer['data']) && is_array($answer['data']) ? $answer['data'] : null;
        if( $list === null )
            return null;
        $keep = array_flip(self::CHECK_FIELDS);
        foreach( $list as $c )
        {
            if( !is_array($c) || !isset($c['id']) || !is_scalar($c['id']) )
                continue;
            if( !in_array( (string)( isset($c['defined_by']) && is_scalar($c['defined_by']) ? $c['defined_by'] : '' ), self::VENDOR, TRUE ) )
            {
                $out['custom']++;
                continue;
            }
            foreach( array_diff( array_keys($c), self::CHECK_FIELDS, self::TENANT_FIELDS ) as $k )
                $out['dropped'][$k] = $k;
            $out['checks'][] = self::sorted( array_intersect_key( $c, $keep ) );
        }
        usort( $out['checks'], function( $a, $b ) { return (int)$a['id'] <=> (int)$b['id']; } );
        $out['dropped'] = array_values($out['dropped']);
        sort($out['dropped']);
        return $out;
    }

    /** the answer of customcheckcontent as it is stored: its four parts */
    public static function model( $answer )
    {
        if( !is_array($answer) || !isset($answer['objectSchemas']) || !is_array($answer['objectSchemas']) )
            return null;
        return self::sorted( array_intersect_key( $answer, array_flip(self::MODEL_PARTS) ) );
    }

    /** keys of objects sorted ( lists keep their order ): the same content gives the same file */
    public static function sorted( $v )
    {
        if( !is_array($v) )
            return $v;
        $list = $v === array() || array_keys($v) === range(0, count($v) - 1);
        foreach( $v as $k => $x )
            $v[$k] = self::sorted($x);
        if( !$list )
            ksort($v, SORT_STRING);
        return $v;
    }

    /**
     * an identifier of a tenant in what is to be stored: the given ones ( TSG id ... ), a number of 10 digits as a value
     * of a field named like an id of a tenant, an e-mail address that is not an example
     * @return string|null what was found
     */
    public static function tenantTrace( $data, array $identifiers = array() )
    {
        $text = (string)json_encode( $data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
        foreach( $identifiers as $i )
            if( (string)$i !== '' && strpos( $text, (string)$i ) !== FALSE )
                return 'an identifier of the tenant';
        if( preg_match( '/"(tsg_?id|tenant_?id|cas_tenant_id|account_?id|csp_?id)"\s*:\s*"?[0-9a-f-]{6,}/i', $text ) )
            return 'a field with an id of a tenant';
        if( preg_match_all( '/[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+/', $text, $m ) )
            foreach( $m[0] as $mail )
                if( !preg_match( '/@(example|mycompany|company|domain|yourdomain|acme)\./i', $mail ) && !preg_match( '/\.(example|test|invalid|local)$/i', $mail ) )
                    return 'an e-mail address (' . preg_replace( '/^[^@]+/', '…', $mail ) . ')';
        return null;
    }

    /**
     * the two reference files
     * @param array $checksAnswer answer of bp/metadata
     * @param array|null $modelAnswer answer of customcheckcontent ( null: the model file is left as it is )
     * @param string $dir lib/resources/scm
     * @param array $source 'host', 'scm_release' ( may be null )
     * @param array $identifiers of the tenant the answers were read from
     * @return array( 'error' => string ) | array( 'checks' => n, 'custom' => n, 'dropped' => [...], 'object_types' => n|null, 'files' => [...] )
     */
    public static function write( $checksAnswer, $modelAnswer, $dir, array $source = array(), array $identifiers = array() )
    {
        $c = self::checks($checksAnswer);
        if( $c === null )
            return array( 'error' => 'the answer of bp/metadata holds no list "data"' );
        if( count($c['checks']) == 0 )
            return array( 'error' => 'the answer of bp/metadata holds no check of the vendor' );
        $model = $modelAnswer === null ? null : self::model($modelAnswer);
        if( $modelAnswer !== null && $model === null )
            return array( 'error' => 'the answer of customcheckcontent holds no "objectSchemas"' );
        foreach( array( 'the checks' => $c['checks'], 'the object model' => $model ) as $what => $data )
        {
            $trace = $data === null ? null : self::tenantTrace( $data, $identifiers );
            if( $trace !== null )
                return array( 'error' => $what . ': ' . $trace . ' is in what would be stored - nothing was written' );
        }
        $head = array( 'format' => 1, 'source' => array( 'host' => isset($source['host']) ? $source['host'] : null, 'scm_release' => isset($source['scm_release']) ? $source['scm_release'] : null,
            'updated' => gmdate('Y-m-d') ) );
        $files = array();
        $f = rtrim($dir, '/') . '/scm-bp-checks.json';
        file_put_contents( $f, json_encode( $head + array( 'path' => self::CHECKS_PATH, 'count' => count($c['checks']), 'checks' => $c['checks'] ), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n" );
        $files[] = $f;
        if( $model !== null )
        {
            $f = rtrim($dir, '/') . '/scm-bp-object-model.json.gz';
            // the same content gives the same file: no time stamp in the gzip header
            $json = json_encode( $head + array( 'path' => self::MODEL_PATH ) + $model, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
            file_put_contents( $f, "\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\x03" . gzdeflate( $json, 9 ) . pack( 'V', crc32($json) ) . pack( 'V', strlen($json) & 0xffffffff ) );
            $files[] = $f;
        }
        return array( 'checks' => count($c['checks']), 'custom' => $c['custom'], 'dropped' => $c['dropped'], 'object_types' => $model === null ? null : count($model['objectSchemas']), 'files' => $files );
    }
}
