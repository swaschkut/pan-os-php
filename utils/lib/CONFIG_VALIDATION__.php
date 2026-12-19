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

require_once dirname(__FILE__) . '/../common/ConfigValidation.php';

/**
 * pan-os-php type=config-validation - the settings of a firewall / of Panorama itself against a rule set
 * ( utils/common/ConfigValidation.php, rules: utils/api/v1/bp/bp_device_settings_panw.json, checks in JsonLogic ).
 * Read only. See utils/README_config-validation.md.
 */
class CONFIG_VALIDATION__ extends UTIL
{
    const ACTIONS = array( 'validate', 'exporttohtml', 'exporttojson' );

    public function utilStart()
    {
        $this->supportedArguments = array();
        $this->supportedArguments['in'] = array('niceName' => 'in', 'shortHelp' => 'firewall or Panorama configuration: in=config.xml or in=api://192.168.1.1', 'argDesc' => '[filename]|[api://IP]');
        $this->supportedArguments['rules'] = array('niceName' => 'rules', 'shortHelp' => 'rule set (default: utils/api/v1/bp/bp_device_settings_panw.json); rules=list shows the rules', 'argDesc' => '[file.json]|list');
        $this->supportedArguments['vars'] = array('niceName' => 'vars', 'shortHelp' => 'the values of the customer for the variables of the rules: {"TIMEZONE": "Europe/Berlin", ...}', 'argDesc' => '[file.json]');
        $this->supportedArguments['actions'] = array('niceName' => 'actions', 'shortHelp' => 'validate (default) | exportToHtml:FILE | exportToJson:FILE - separated by /', 'argDesc' => 'validate');
        $this->supportedArguments['all'] = array('niceName' => 'all', 'shortHelp' => 'also list the rules that are fulfilled, off, or not a setting of this kind of device (default: only what differs or is missing)');
        $this->supportedArguments['debugapi'] = array('niceName' => 'DebugAPI', 'shortHelp' => 'prints API calls when they happen');
        $this->supportedArguments['help'] = array('niceName' => 'help', 'shortHelp' => 'this message');
        $this->supportedArguments['shadow-json'] = array('niceName' => 'shadow-json', 'shortHelp' => 'output as JSON');
        $this->supportedArguments['shadow-nojson'] = array('niceName' => 'shadow-nojson', 'shortHelp' => 'output as text');

        $this->usageMsg = PH::boldText("USAGE: ") . "php " . basename(__FILE__) . " type=config-validation in=config.xml [rules=FILE] [vars=FILE] [all] [actions=validate/exportToHtml:report.html]\n"
            . "       pan-os-php type=config-validation rules=list\n"
            . "php " . basename(__FILE__) . " help          : more help messages\n";

        $this->prepareSupportedArgumentsArray();
        PH::processCliArgs();
        $this->help( PH::$args );

        try
        {
            $file = isset(PH::$args['rules']) && PH::$args['rules'] !== 'list' && PH::$args['rules'] !== '' ? PH::$args['rules'] : ConfigValidation::defaultRulesFile();
            $rules = ConfigValidation::loadRules( $file );
            $vars = isset(PH::$args['vars']) ? ConfigValidation::loadVariables( PH::$args['vars'] ) : array();
        }
        catch( Exception $e )
        {
            derr( $e->getMessage(), null, FALSE );
        }
        if( isset(PH::$args['rules']) && PH::$args['rules'] === 'list' )
        {
            $this->listRules( $rules );
            return;
        }

        // only the XML of the configuration is read: the object model is not needed ( and a part of a configuration,
        // e.g. a day-1 file with device settings only, can be checked )
        $this->init_arguments();
        $this->main( $rules, $vars );
    }

    private function listRules( array $rules )
    {
        foreach( $rules as $r )
            PH::print_stdout( " - " . str_pad( $r['id'], 66 ) . " " . str_pad( implode(',', $r['scope']), 18 ) . " " . ( $r['enabled'] ? 'on ' : 'off' ) . "  " . $r['xpath']
                . ( $r['variable'] !== null && $r['variable'] !== '' ? "  {{ " . ConfigValidation::variableName($r['variable']) . " }}" : '' ) );
        PH::print_stdout( " " . count($rules) . " rule(s), " . count( array_filter( $rules, function( $r ) { return $r['enabled']; } ) ) . " on" );
        PH::print_stdout( array_values($rules), false, 'rules' );
    }

    /** "name:arg" => array( name, arg ) */
    public static function parseAction( $a )
    {
        $p = strpos( $a, ':' );
        $name = strtolower( $p === FALSE ? $a : substr($a, 0, $p) );
        $arg = $p === FALSE ? '' : substr( $a, $p + 1 );
        // 'display' is the default action of every type
        if( $name === 'display' )
            $name = 'validate';
        if( !in_array($name, self::ACTIONS, TRUE) )
            derr( "action '" . $name . "' not supported - supported: validate | exportToHtml:FILE | exportToJson:FILE", null, FALSE );
        if( $name != 'validate' && $arg === '' )
            derr( "actions=" . $name . " needs a file", null, FALSE );
        return array( $name, $arg );
    }

    public function main( array $rules, array $vars )
    {
        if( $this->xmlDoc === null || $this->xmlDoc->documentElement === null || $this->xmlDoc->documentElement->nodeName !== 'config' )
            derr( "type=config-validation: no PAN-OS configuration (<config>)", null, FALSE );
        $isScm = in_array( (string)$this->configType, array( 'buckbeak', 'fawkes' ), TRUE ) || $this->xmlDoc->documentElement->hasAttribute('buckbeak') || $this->xmlDoc->documentElement->hasAttribute('fawkes');
        if( $isScm )
            derr( "type=config-validation: a firewall or Panorama configuration - Strata Cloud Manager folders are not supported yet", null, FALSE );

        $actions = array();
        $raw = str_replace( '//', "\0", isset(PH::$args['actions']) ? PH::$args['actions'] : 'validate' );
        foreach( explode( '/', $raw ) as $a )
            if( $a !== '' )
                $actions[] = self::parseAction( str_replace( "\0", '/', $a ) );

        $all = isset(PH::$args['all']);
        $res = ConfigValidation::validate( $this->xmlDoc, $rules, array( 'kind' => (string)$this->configType === 'panorama' ? 'panorama' : ( (string)$this->configType === 'panos' ? 'firewall' : null ), 'variables' => $vars, 'all' => TRUE ) );

        $s = $res['summary'];
        $checked = $s['ok'] + $s['differs'] + $s['missing'] + $s['error'];
        PH::print_stdout( "config validation - " . ( $res['kind'] == 'panorama' ? "Panorama itself" : "firewall" ) . ( $res['version'] !== null ? ", PAN-OS " . $res['version'] : '' )
            . ": " . $checked . " rule(s) checked - ok " . $s['ok'] . " | differs " . $s['differs'] . " | missing " . $s['missing'] . ( $s['error'] ? " | error " . $s['error'] : '' )
            . " (" . ( count($res['results']) - $checked ) . " off / not for this kind of device)" );
        $defaults = count( array_filter( $res['results'], function( $r ) { return $r['variable_default'] && in_array($r['status'], array( 'differs', 'missing' ), TRUE); } ) );
        if( $defaults > 0 )
            PH::print_stdout( " " . $defaults . " of the rules that differ / are missing have a variable ({{ NAME }}) without a value of the customer: they were checked against the default of the rule set - vars=<file.json> gives the values" );
        PH::print_stdout();

        $shown = array_values( array_filter( $res['results'], function( $r ) use ( $all ) { return $all || in_array($r['status'], array( 'differs', 'missing', 'error' ), TRUE); } ) );
        foreach( $actions as $act )
        {
            list( $name, $arg ) = $act;
            if( $name == 'validate' )
            {
                foreach( $shown as $r )
                {
                    PH::print_stdout( " " . str_pad( strtoupper($r['status']), 15 ) . $r['id'] . ( $r['variable'] !== null ? "  {{ " . $r['variable'] . " }}" . ( $r['variable_default'] ? " (default)" : '' ) : '' ) );
                    if( in_array($r['status'], array( 'ok', 'differs', 'missing', 'error' ), TRUE) )
                        PH::print_stdout( "                is: " . ( $r['value'] === null ? '(not set)' : "'" . $r['value'] . "'" ) . "   expected: " . ( $r['expected'] === null ? '-' : "'" . $r['expected'] . "'" ) );
                    if( $r['message'] !== '' )
                        PH::print_stdout( "                " . $r['message'] );
                }
                if( count($shown) == 0 )
                    PH::print_stdout( " every checked rule is fulfilled" );
            }
            elseif( $name == 'exporttojson' )
            {
                require_once dirname(__FILE__) . '/FilePutContents.php';
                FilePutContents::putContents( $arg, json_encode( array( 'kind' => $res['kind'], 'version' => $res['version'], 'summary' => $res['summary'], 'results' => $all ? $res['results'] : $shown ),
                    JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n" );
                PH::print_stdout( "  exported to " . $arg );
            }
            elseif( $name == 'exporttohtml' )
            {
                $this->exportToHtml( $arg, $all ? $res['results'] : $shown );
                PH::print_stdout( "  exported to " . $arg );
            }
        }
        PH::print_stdout( array( 'kind' => $res['kind'], 'version' => $res['version'], 'summary' => $res['summary'], 'results' => $all ? $res['results'] : $shown ), false, 'config-validation' );
    }

    private function exportToHtml( $filename, array $rows )
    {
        $esc = function( $v ) { return htmlspecialchars( (string)$v, ENT_QUOTES ); };
        $cols = array( 'status', 'id', 'title', 'value', 'expected', 'variable', 'severity', 'area', 'source', 'xpath', 'message', 'comment' );
        $headers = '';
        foreach( $cols as $c )
            $headers .= '<th>' . $esc($c) . '</th>';
        $lines = '';
        foreach( $rows as $r )
        {
            $lines .= '<tr>';
            foreach( $cols as $c )
                $lines .= '<td>' . $esc( $c == 'value' && $r[$c] === null ? '(not set)' : $r[$c] ) . '</td>';
            $lines .= "</tr>\n";
        }
        require_once dirname(__FILE__) . '/ExportToHtmlHelper.php';
        ExportToHtmlHelper::writeHtmlExport( $filename, $headers, $lines );
    }
}
