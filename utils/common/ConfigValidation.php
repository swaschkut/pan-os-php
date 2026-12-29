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
 *     object    the node as data ( nodeToArray() ): its children by name, <member> / <entry> lists, "name" of an entry
 *
 * "each": true - the XPath names many objects ( .../interface-management-profile/entry ): the check runs for each one.
 *
 * Target: the device ( a firewall, Panorama itself ), a template, or a template stack - for a stack the effective
 * value: the stack first, then its templates in order; the result names where the value is set ( origin ) and the
 * templates after it that set it too ( shadowed, without effect ). An object ( "each" ) that several templates of the
 * stack define is merged: per setting the first one that has it.
 *
 * Rule set: utils/api/v1/bp/bp_device_settings_panw.json ( default ) -
 *   {"schema": "pan-os-php-config-validation", "version": 1, "rules": [ {
 *       "id", "title", "area" ( device | network ), "scope": ["firewall", "panorama"], "xpath", "each",
 *       "logic": {"==": [{"var": "value"}, {"var": "expected"}]}, "expected", "variable", "severity", "source",
 *       "enabled", "comment" } ]}
 *
 * Not yet: the folders of Strata Cloud Manager, create / fix - todo/bp-config-validation.md.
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

    const AREAS = array( 'device', 'network' );

    public static function defaultRulesFile()
    {
        return dirname(__FILE__) . '/../api/v1/bp/bp_device_settings_panw.json';
    }

    /** the rule sets of pan-os-php: device settings, network settings */
    public static function defaultRulesFiles()
    {
        return array( self::defaultRulesFile(), dirname(__FILE__) . '/../api/v1/bp/bp_network_settings_panw.json' );
    }

    /**
     * the rules of a file, checked: every problem of the file is an exception with the id of the rule
     * @return array rules ( id => rule )
     */
    public static function loadRules( $file )
    {
        // several files: one rule set ( an id only once )
        if( is_array($file) )
        {
            $all = array();
            foreach( $file as $f )
            {
                $j = is_file($f) ? json_decode( (string)file_get_contents($f), TRUE ) : null;
                if( !is_array($j) || !isset($j['rules']) || !is_array($j['rules']) || ( $j['schema'] ?? null ) !== self::SCHEMA )
                    throw new Exception( "rule set " . $f . ": not found, or no JSON with \"rules\" and \"schema\": \"" . self::SCHEMA . "\"" );
                $all = array_merge( $all, $j['rules'] );
            }
            return self::checkRules( $all );
        }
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
            $r += array( 'title' => $id, 'area' => 'device', 'each' => FALSE, 'scope' => self::SCOPES, 'expected' => null, 'variable' => null, 'severity' => 'medium', 'source' => null, 'enabled' => TRUE, 'comment' => '' );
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
            if( !in_array($r['area'], self::AREAS, TRUE) )
                throw new Exception( $where . ": \"area\" is one of " . implode(' / ', self::AREAS) );
            $r['enabled'] = $r['enabled'] === TRUE || $r['enabled'] === 'true' || $r['enabled'] === 'yes';
            $r['each'] = $r['each'] === TRUE || $r['each'] === 'true' || $r['each'] === 'yes';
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

    /** a node as data: text, a list ( <member> / <entry> children ), or its children by name; an entry has "name" */
    public static function nodeToArray( DOMNode $node )
    {
        $children = array();
        foreach( $node->childNodes as $c )
            if( $c->nodeType == XML_ELEMENT_NODE )
                $children[] = $c;
        $name = $node instanceof DOMElement && $node->nodeName === 'entry' && $node->hasAttribute('name') ? $node->getAttribute('name') : null;
        if( count($children) == 0 )
            return $name !== null ? array( 'name' => $name ) : self::text( $node->textContent );
        $kinds = array_unique( array_map( function( $c ) { return $c->nodeName; }, $children ) );
        if( $name === null && count($kinds) == 1 && ( $kinds[0] === 'member' || $kinds[0] === 'entry' ) )
            return array_map( function( $c ) { return self::nodeToArray($c); }, $children );
        $out = $name !== null ? array( 'name' => $name ) : array();
        $seen = array();
        foreach( $children as $c )
        {
            $v = self::nodeToArray($c);
            if( !isset($seen[$c->nodeName]) )
                $out[$c->nodeName] = $v;
            else
            {
                // the same element more than once: a list
                if( $seen[$c->nodeName] == 1 )
                    $out[$c->nodeName] = array( $out[$c->nodeName] );
                $out[$c->nodeName][] = $v;
            }
            $seen[$c->nodeName] = ( $seen[$c->nodeName] ?? 0 ) + 1;
        }
        return $out;
    }

    /**
     * an object that several sources of a template stack define, as the firewall gets it: per setting the first source
     * that has it ( $high before $low ); a list of members is one setting; entries are matched by their name
     */
    public static function mergeObjects( $high, $low )
    {
        if( !is_array($high) || !is_array($low) )
            return $high;
        $isList = function( $v ) { return $v === array() || array_keys($v) === range(0, count($v) - 1); };
        if( $isList($high) || $isList($low) )
        {
            $entries = function( $v ) use ( $isList ) { return $isList($v) && count($v) > 0 && count( array_filter( $v, function( $e ) { return is_array($e) && isset($e['name']); } ) ) == count($v); };
            if( !$entries($high) || !$entries($low) )
                return $high;
            $out = array();
            foreach( $high as $e )
                $out[$e['name']] = $e;
            foreach( $low as $e )
                $out[$e['name']] = isset($out[$e['name']]) ? self::mergeObjects( $out[$e['name']], $e ) : $e;
            return array_values($out);
        }
        foreach( $low as $k => $v )
            $high[$k] = array_key_exists($k, $high) ? self::mergeObjects( $high[$k], $v ) : $v;
        return $high;
    }

    /** 'name' in an XPath: a name with ' can not be written as a literal */
    private static function q( $name )
    {
        if( strpos( (string)$name, "'" ) !== FALSE )
            throw new Exception( "a name with ' is not supported: " . $name );
        return "'" . $name . "'";
    }

    /** the templates of a Panorama configuration: names */
    public static function templates( DOMDocument $doc )
    {
        $out = array();
        foreach( ( new DOMXPath($doc) )->query( self::DEVICE_ROOT . '/template/entry' ) as $e )
            $out[] = $e->getAttribute('name');
        return $out;
    }

    /** the template stacks: name => array( 'templates' => names in the order of the stack, 'devices' => serials ) */
    public static function stacks( DOMDocument $doc )
    {
        $x = new DOMXPath($doc);
        $out = array();
        foreach( $x->query( self::DEVICE_ROOT . '/template-stack/entry' ) as $e )
        {
            $s = array( 'templates' => array(), 'devices' => array() );
            foreach( $x->query( 'templates/member', $e ) as $m )
                $s['templates'][] = self::text( $m->textContent );
            foreach( $x->query( 'devices/entry', $e ) as $d )
                $s['devices'][] = $d->getAttribute('name');
            $out[$e->getAttribute('name')] = $s;
        }
        return $out;
    }

    /**
     * "device" | "template:<name>" | "template-stack:<name>" | "firewall:<serial>" ( the stack the firewall is in )
     * @return array( 'type' => device | template | template-stack, 'name' => string|null, 'label' => string )
     */
    public static function parseTarget( DOMDocument $doc, $target )
    {
        $target = (string)$target;
        if( $target === '' || $target === 'device' )
            return array( 'type' => 'device', 'name' => null, 'label' => 'device' );
        $p = strpos( $target, ':' );
        $type = $p === FALSE ? $target : substr( $target, 0, $p );
        $name = $p === FALSE ? '' : substr( $target, $p + 1 );
        if( $name === '' || !in_array( $type, array( 'template', 'template-stack', 'firewall' ), TRUE ) )
            throw new Exception( "target= is device | template:<name> | template-stack:<name> | template-stack:any | firewall:<serial>" );
        if( $type === 'template' )
        {
            if( !in_array( $name, self::templates($doc), TRUE ) )
                throw new Exception( "template '" . $name . "' not found" );
            return array( 'type' => 'template', 'name' => $name, 'label' => 'template ' . $name );
        }
        $stacks = self::stacks($doc);
        if( $type === 'firewall' )
        {
            foreach( $stacks as $sn => $st )
                if( in_array( $name, $st['devices'], TRUE ) )
                    return array( 'type' => 'template-stack', 'name' => $sn, 'label' => 'firewall ' . $name . ' (template stack ' . $sn . ')' );
            throw new Exception( "firewall '" . $name . "' is in no template stack" );
        }
        if( !isset($stacks[$name]) )
            throw new Exception( "template stack '" . $name . "' not found" );
        return array( 'type' => 'template-stack', 'name' => $name, 'label' => 'template stack ' . $name );
    }

    /**
     * where the settings of a target are, in the order they win: array( array( 'label', 'device' => XPath of the device
     * entry, 'config' => XPath of its config root ), ... ). A template stack: its own values first, then its templates
     * in the order of the stack - the first one that has a setting wins.
     */
    public static function sources( DOMDocument $doc, array $target )
    {
        if( $target['type'] === 'device' )
            return array( array( 'label' => 'device', 'device' => self::DEVICE_ROOT, 'config' => '/config' ) );
        $tpl = function( $kind, $name, $label ) {
            $c = self::DEVICE_ROOT . '/' . $kind . '/entry[@name=' . self::q($name) . ']/config';
            return array( 'label' => $label, 'device' => $c . "/devices/entry[@name='localhost.localdomain']", 'config' => $c );
        };
        if( $target['type'] === 'template' )
            return array( $tpl( 'template', $target['name'], 'template ' . $target['name'] ) );
        $out = array( $tpl( 'template-stack', $target['name'], 'template stack ' . $target['name'] ) );
        $stacks = self::stacks($doc);
        foreach( $stacks[$target['name']]['templates'] as $t )
            $out[] = $tpl( 'template', $t, 'template ' . $t );
        return $out;
    }

    /** the names of the entries from the source root down to the node: "vsys1 / trust" */
    private static function objectName( DOMNode $node, $root )
    {
        $names = array();
        for( $n = $node; $n !== null && $n instanceof DOMElement && ( $root === null || !$n->isSameNode($root) ); $n = $n->parentNode )
            if( $n->nodeName === 'entry' && $n->hasAttribute('name') )
                array_unshift( $names, $n->getAttribute('name') );
        return implode( ' / ', $names );
    }

    /** what the report shows as the value: the text, the list, or - a node with settings below it - these, shortened */
    private static function shown( array $data, $node = null )
    {
        if( $data['value'] !== '' )
            return $data['value'];
        if( count($data['members']) + count($data['entries']) > 0 )
            return implode( ', ', count($data['members']) > 0 ? $data['members'] : $data['entries'] );
        if( $node === null )
            return $data['value'];
        $o = self::nodeToArray( $node );
        return is_array($o) ? self::shownObject( $o ) : $data['value'];
    }

    private static function shownObject( $o )
    {
        if( !is_array($o) )
            return (string)$o;
        unset( $o['name'] );
        $t = (string)json_encode( $o, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
        return strlen($t) > 160 ? substr( $t, 0, 157 ) . '...' : $t;
    }

    /**
     * @param DOMDocument $doc a firewall or Panorama configuration
     * @param array $rules of loadRules()
     * @param array $opt 'kind' ( firewall | panorama; default: detected ), 'variables' ( name => value ),
     *                   'all' ( also the rules that are off / not for this kind: status "off" / "not-applicable" ),
     *                   'target' ( of parseTarget(); default: the device ), 'area' ( device | network: only these rules )
     * @return array( 'kind', 'version', 'target' => label, 'sources' => labels, 'summary' => status => count,
     *                'results' => [ {id, title, area, severity, source, xpath, object, status, value, expected, variable,
     *                variable_default, origin, shadowed => [ {origin, value} ], message, comment} ] )
     *   origin: where the checked value is set ( a template stack: the stack or one of its templates ); shadowed: the
     *   sources after it that set the same setting - their value has no effect
     */
    public static function validate( DOMDocument $doc, array $rules, array $opt = array() )
    {
        $target = isset($opt['target']) && is_array($opt['target']) ? $opt['target'] : array( 'type' => 'device', 'name' => null, 'label' => 'device' );
        // a template configures firewalls
        $kind = $target['type'] !== 'device' ? 'firewall' : ( isset($opt['kind']) && in_array($opt['kind'], self::SCOPES, TRUE) ? $opt['kind'] : self::kindOf($doc) );
        $vars = isset($opt['variables']) && is_array($opt['variables']) ? $opt['variables'] : array();
        $all = !empty($opt['all']);
        $area = isset($opt['area']) && $opt['area'] !== '' && $opt['area'] !== null ? (string)$opt['area'] : null;
        $version = $doc->documentElement !== null && $doc->documentElement->hasAttribute('version') ? $doc->documentElement->getAttribute('version') : null;
        $x = new DOMXPath($doc);
        $sources = self::sources( $doc, $target );
        $roots = array();
        foreach( $sources as $i => $s )
            foreach( array( 'config', 'device' ) as $rel )
            {
                $n = $x->query( $s[$rel] );
                $roots[$i][$rel] = $n !== FALSE && $n->length > 0 ? $n->item(0) : null;
            }

        $out = array( 'kind' => $kind, 'version' => $version, 'target' => $target['label'], 'sources' => array_column( $sources, 'label' ),
            'summary' => array( self::OK => 0, self::DIFFERS => 0, self::MISSING => 0, self::ERROR => 0 ), 'results' => array() );
        foreach( $rules as $r )
        {
            if( $area !== null && $r['area'] !== $area )
                continue;
            $rel = strpos($r['xpath'], 'mgt-config') === 0 ? 'config' : 'device';
            $base = array( 'id' => $r['id'], 'title' => $r['title'], 'area' => $r['area'], 'severity' => $r['severity'], 'source' => $r['source'], 'xpath' => $sources[0][$rel] . '/' . $r['xpath'], 'object' => null,
                'status' => null, 'value' => null, 'expected' => $r['expected'], 'variable' => $r['variable'] !== null && $r['variable'] !== '' ? self::variableName($r['variable']) : null,
                'variable_default' => FALSE, 'origin' => null, 'shadowed' => array(), 'message' => '', 'comment' => $r['comment'] );
            if( !$r['enabled'] || !in_array($kind, $r['scope'], TRUE) )
            {
                if( $all )
                {
                    $base['status'] = !$r['enabled'] ? 'off' : 'not-applicable';
                    $base['message'] = !$r['enabled'] ? 'the rule is off' : 'not a setting of ' . ( $kind == 'panorama' ? 'Panorama itself' : 'a firewall' );
                    $out['results'][] = $base;
                }
                continue;
            }
            // variable_default: the rule has a variable and the customer gave no value for it - "expected" is the default
            // of the rule set ( for a value like a DNS server: a placeholder )
            $base['variable_default'] = $base['variable'] !== null && !array_key_exists($base['variable'], $vars);
            if( $base['variable'] !== null && array_key_exists($base['variable'], $vars) )
            {
                $base['expected'] = $vars[$base['variable']];
                $base['message'] = 'expected: the value of the variable ' . $base['variable'];
            }
            // text is compared with its white space normalised - on both sides
            $expected = is_string($base['expected']) ? self::text($base['expected']) : $base['expected'];

            // the nodes of the rule in every source, in the order the sources win: object => array( source index => node )
            $found = array();
            $bad = FALSE;
            foreach( $sources as $i => $s )
            {
                $nodes = @$x->query( $s[$rel] . '/' . $r['xpath'] );
                if( $nodes === FALSE )
                {
                    $bad = TRUE;
                    break;
                }
                foreach( $nodes as $k => $node )
                {
                    // a rule for every object: by the names of its entries; else the one setting ( the first node )
                    $key = !empty($r['each']) ? self::objectName( $node, $roots[$i][$rel] ) : '';
                    if( empty($r['each']) && $k > 0 )
                        continue;
                    if( !isset($found[$key][$i]) )
                        $found[$key][$i] = $node;
                }
            }
            if( $bad )
            {
                $row = $base;
                $row['status'] = self::ERROR;
                $row['message'] = 'the XPath of the rule is not valid';
                $out['summary'][self::ERROR]++;
                $out['results'][] = $row;
                continue;
            }
            // a rule for every object and there is none: nothing to check
            if( !empty($r['each']) && count($found) == 0 )
            {
                if( $all )
                {
                    $row = $base;
                    $row['status'] = 'not-applicable';
                    $row['message'] = 'no object of this kind';
                    $out['results'][] = $row;
                }
                continue;
            }
            if( count($found) == 0 )
                $found[''] = array();
            ksort( $found, SORT_STRING );
            foreach( $found as $key => $bySource )
            {
                $row = $base;
                $row['object'] = $key === '' ? null : $key;
                ksort( $bySource );
                $first = count($bySource) > 0 ? array_key_first($bySource) : null;
                $node = $first === null ? null : $bySource[$first];
                $data = self::dataOf( $node, $expected, $version );
                $data['object'] = $node === null ? null : self::nodeToArray( $node );
                // an object of several sources: per setting the first source that has it
                $merged = FALSE;
                if( !empty($r['each']) && count($bySource) > 1 )
                {
                    foreach( $bySource as $i => $other )
                        if( $i !== $first )
                            $data['object'] = self::mergeObjects( $data['object'], self::nodeToArray( $other ) );
                    $merged = TRUE;
                }
                $row['value'] = $merged ? self::shownObject( $data['object'] ) : self::shown( $data, $node );
                if( $node !== null )
                {
                    $row['xpath'] = $sources[$first][$rel] . '/' . $r['xpath'];
                    if( count($sources) > 1 )
                        $row['origin'] = $sources[$first]['label'];
                    foreach( $bySource as $i => $other )
                        if( $i !== $first )
                            $row['shadowed'][] = array( 'origin' => $sources[$i]['label'], 'value' => self::shown( self::dataOf( $other, $expected, $version ), $other ) );
                }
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
                if( $merged )
                    $row['message'] = trim( $row['message'] . ' also defined in ' . implode( ', ', array_column( $row['shadowed'], 'origin' ) ) . ' - merged: per setting the first one that has it' );
                elseif( count($row['shadowed']) > 0 )
                    $row['message'] = trim( $row['message'] . ' also set in ' . implode( ', ', array_map( function( $h ) { return $h['origin'] . " ('" . $h['value'] . "')"; }, $row['shadowed'] ) ) . ' - without effect' );
                $out['summary'][$row['status']]++;
                $out['results'][] = $row;
            }
        }
        return $out;
    }
}
