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

require_once dirname(__FILE__) . '/JsonLogic.php';

/**
 * Validation of the settings of a configuration against a rule set ( pan-os-php type=config-validation ).
 *
 * A rule names one setting ( an XPath relative to the device entry, or to /config for mgt-config ) and a check in
 * JsonLogic. The check sees:
 *     value     the text of the node ( white space normalised ), null when the node is not there
 *     exists    true / false
 *     members   the texts of its <member> children ( a list setting ), else []
 *     entries   the names of its <entry> children, else []
 *     expected  "expected" of the rule, or the value of its variable from the variables of the customer
 *     version   the PAN-OS version of the configuration ( "11.1.0" ), null when it names none
 *
 * Rule set: utils/api/v1/bp/bp_device_settings_panw.json ( default ) -
 *   {"schema": "pan-os-php-config-validation", "version": 1, "rules": [ {
 *       "id", "title", "area" ( device | network ), "scope": ["firewall", "panorama"], "xpath",
 *       "logic": {"==": [{"var": "value"}, {"var": "expected"}]}, "expected", "variable", "severity", "source",
 *       "enabled", "comment" } ]}
 *
 * Step 1 ( this class today ): a firewall and Panorama itself - the settings of the device. Templates / template
 * stacks, network settings and the folders of Strata Cloud Manager: todo/bp-config-validation.md.
 * One implementation: the CLI ( utils/lib/CONFIG_VALIDATION__.php ) and the config viewer use this class.
 */
class ConfigValidation
{
    const SCHEMA = 'pan-os-php-config-validation';
    const SCOPES = array( 'firewall', 'panorama' );
    const SEVERITIES = array( 'critical', 'high', 'medium', 'low', 'info' );
    /** result of a rule */
    const OK = 'ok';
    const DIFFERS = 'differs';
    const MISSING = 'missing';
    const ERROR = 'error';

    /** the device entry of a firewall configuration, and of the own settings of Panorama */
    const DEVICE_ROOT = "/config/devices/entry[@name='localhost.localdomain']";

    public static function defaultRulesFile()
    {
        return dirname(__FILE__) . '/../api/v1/bp/bp_device_settings_panw.json';
    }

    /**
     * the rules of a file, checked: every problem of the file is an exception with the id of the rule
     * @return array rules ( id => rule )
     */
    public static function loadRules( $file )
    {
        if( !is_file($file) )
            throw new Exception( "rule set not found: " . $file );
        $j = json_decode( (string)file_get_contents($file), TRUE );
        if( !is_array($j) || !isset($j['rules']) || !is_array($j['rules']) )
            throw new Exception( "rule set " . $file . ": no JSON with \"rules\"" );
        if( ( $j['schema'] ?? null ) !== self::SCHEMA )
            throw new Exception( "rule set " . $file . ": \"schema\" is not " . self::SCHEMA );
        return self::checkRules( $j['rules'] );
    }

    /** @return array id => rule, with the defaults filled in */
    public static function checkRules( array $rules )
    {
        $out = array();
        foreach( $rules as $i => $r )
        {
            $id = is_array($r) && isset($r['id']) && is_string($r['id']) && $r['id'] !== '' ? $r['id'] : null;
            $where = "rule " . ( $id !== null ? "'" . $id . "'" : "#" . $i );
            if( $id === null )
                throw new Exception( $where . ": no \"id\"" );
            if( isset($out[$id]) )
                throw new Exception( $where . ": the id is used twice" );
            if( !isset($r['xpath']) || !is_string($r['xpath']) || $r['xpath'] === '' || $r['xpath'][0] === '/' || strpos($r['xpath'], '..') !== FALSE )
                throw new Exception( $where . ": \"xpath\" is missing or not relative (deviceconfig/..., mgt-config/...)" );
            $r += array( 'title' => $id, 'area' => 'device', 'scope' => self::SCOPES, 'expected' => null, 'variable' => null, 'severity' => 'medium', 'source' => null, 'enabled' => TRUE, 'comment' => '' );
            if( !isset($r['logic']) )
                $r['logic'] = array( '==' => array( array( 'var' => 'value' ), array( 'var' => 'expected' ) ) );
            if( !JsonLogic::isLogic($r['logic']) )
                throw new Exception( $where . ": \"logic\" is not a JsonLogic rule ({\"operator\": [...]})" );
            $unknown = array_diff( JsonLogic::operatorsOf($r['logic']), JsonLogic::OPERATORS );
            if( count($unknown) > 0 )
                throw new Exception( $where . ": operator(s) not known: " . implode(', ', $unknown) );
            if( !is_array($r['scope']) || count($r['scope']) == 0 || count( array_diff($r['scope'], self::SCOPES) ) > 0 )
                throw new Exception( $where . ": \"scope\" is a list of " . implode(' / ', self::SCOPES) );
            if( !in_array($r['severity'], self::SEVERITIES, TRUE) )
                throw new Exception( $where . ": \"severity\" is one of " . implode(' / ', self::SEVERITIES) );
            $r['enabled'] = $r['enabled'] === TRUE || $r['enabled'] === 'true' || $r['enabled'] === 'yes';
            $out[$id] = $r;
        }
        return $out;
    }

    /** the variables of a customer: {"TIMEZONE": "Europe/Berlin", ...} - names as in the rules, with or without {{ }} */
    public static function loadVariables( $file )
    {
        if( !is_file($file) )
            throw new Exception( "variables file not found: " . $file );
        $j = json_decode( (string)file_get_contents($file), TRUE );
        if( !is_array($j) )
            throw new Exception( "variables file " . $file . ": no JSON object" );
        $out = array();
        foreach( $j as $k => $v )
            if( is_scalar($v) )
                $out[self::variableName($k)] = (string)$v;
        return $out;
    }

    /** "{{ TIMEZONE }}" => "TIMEZONE" */
    public static function variableName( $n )
    {
        return trim( (string)$n, " \t{}" );
    }

    /** firewall | panorama - as pan-os-php tells them apart everywhere: a firewall configuration has virtual systems */
    public static function kindOf( DOMDocument $doc )
    {
        $x = new DOMXPath($doc);
        return $x->query('/config/devices/entry/vsys')->length > 0 ? 'firewall' : 'panorama';
    }

    /** absolute XPath of a rule in a firewall configuration / the own settings of Panorama */
    public static function absolutePath( array $rule )
    {
        return ( strpos($rule['xpath'], 'mgt-config') === 0 ? '/config/' : self::DEVICE_ROOT . '/' ) . $rule['xpath'];
    }

    private static function text( $s )
    {
        return trim( (string)preg_replace( '/\s+/', ' ', (string)$s ) );
    }

    /** what a check sees of one node ( null: the node is not there ) */
    public static function dataOf( $node, $expected, $version )
    {
        $data = array( 'value' => null, 'exists' => $node !== null, 'members' => array(), 'entries' => array(), 'expected' => $expected, 'version' => $version );
        if( $node === null )
            return $data;
        $hasElements = FALSE;
        foreach( $node->childNodes as $c )
        {
            if( $c->nodeType != XML_ELEMENT_NODE )
                continue;
            $hasElements = TRUE;
            if( $c->nodeName === 'member' )
                $data['members'][] = self::text( $c->textContent );
            elseif( $c->nodeName === 'entry' && $c->hasAttribute('name') )
                $data['entries'][] = $c->getAttribute('name');
        }
        // a node with elements below it has no value of its own ( it exists )
        $data['value'] = $hasElements ? '' : self::text( $node->textContent );
        return $data;
    }

    /**
     * @param DOMDocument $doc a firewall or Panorama configuration
     * @param array $rules of loadRules()
     * @param array $opt 'kind' ( firewall | panorama; default: detected ), 'variables' ( name => value ),
     *                   'all' ( also the rules that are off / not for this kind: status "off" / "not-applicable" )
     * @return array( 'kind', 'version', 'summary' => status => count, 'results' => [ {id, title, area, severity, source,
     *                xpath ( absolute ), status, value, expected, variable, variable_default, message, comment} ] )
     */
    public static function validate( DOMDocument $doc, array $rules, array $opt = array() )
    {
        $kind = isset($opt['kind']) && in_array($opt['kind'], self::SCOPES, TRUE) ? $opt['kind'] : self::kindOf($doc);
        $vars = isset($opt['variables']) && is_array($opt['variables']) ? $opt['variables'] : array();
        $all = !empty($opt['all']);
        $version = $doc->documentElement !== null && $doc->documentElement->hasAttribute('version') ? $doc->documentElement->getAttribute('version') : null;
        $x = new DOMXPath($doc);

        $out = array( 'kind' => $kind, 'version' => $version, 'summary' => array( self::OK => 0, self::DIFFERS => 0, self::MISSING => 0, self::ERROR => 0 ), 'results' => array() );
        foreach( $rules as $r )
        {
            $path = self::absolutePath($r);
            $row = array( 'id' => $r['id'], 'title' => $r['title'], 'area' => $r['area'], 'severity' => $r['severity'], 'source' => $r['source'], 'xpath' => $path,
                'status' => null, 'value' => null, 'expected' => $r['expected'], 'variable' => $r['variable'] !== null && $r['variable'] !== '' ? self::variableName($r['variable']) : null,
                'message' => '', 'comment' => $r['comment'] );
            if( !$r['enabled'] || !in_array($kind, $r['scope'], TRUE) )
            {
                if( $all )
                {
                    $row['variable_default'] = FALSE;
                    $row['status'] = !$r['enabled'] ? 'off' : 'not-applicable';
                    $row['message'] = !$r['enabled'] ? 'the rule is off' : 'not a setting of ' . ( $kind == 'panorama' ? 'Panorama itself' : 'a firewall' );
                    $out['results'][] = $row;
                }
                continue;
            }
            // the value of the customer for the variable of the rule
            // variable_default: the rule has a variable and the customer gave no value for it - "expected" is the default
            // of the rule set ( for a value like a DNS server: a placeholder )
            $row['variable_default'] = $row['variable'] !== null && !array_key_exists($row['variable'], $vars);
            if( $row['variable'] !== null && array_key_exists($row['variable'], $vars) )
            {
                $row['expected'] = $vars[$row['variable']];
                $row['message'] = 'expected: the value of the variable ' . $row['variable'];
            }
            $nodes = @$x->query($path);
            if( $nodes === FALSE )
            {
                $row['status'] = self::ERROR;
                $row['message'] = 'the XPath of the rule is not valid';
            }
            else
            {
                $node = $nodes->length > 0 ? $nodes->item(0) : null;
                // text is compared with its white space normalised - on both sides
                $data = self::dataOf( $node, is_string($row['expected']) ? self::text($row['expected']) : $row['expected'], $version );
                $row['value'] = $data['value'] !== '' || count($data['members']) + count($data['entries']) == 0 ? $data['value']
                    : implode( ', ', count($data['members']) > 0 ? $data['members'] : $data['entries'] );
                try
                {
                    $ok = JsonLogic::truthy( JsonLogic::apply( $r['logic'], $data ) );
                    $row['status'] = $ok ? self::OK : ( $node === null ? self::MISSING : self::DIFFERS );
                }
                catch( JsonLogicException $e )
                {
                    // a comparison of numbers with a setting that is not there: missing - else the rule itself is wrong
                    $row['status'] = $node === null ? self::MISSING : self::ERROR;
                    if( $node !== null )
                        $row['message'] = $e->getMessage();
                }
                if( $nodes->length > 1 )
                    $row['message'] = trim( $row['message'] . ' the XPath matches ' . $nodes->length . ' nodes - the first one was checked' );
            }
            $out['summary'][$row['status']]++;
            $out['results'][] = $row;
        }
        return $out;
    }
}
