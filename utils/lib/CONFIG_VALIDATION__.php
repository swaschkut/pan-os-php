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
 * pan-os-php type=config-validation - the device and network settings of a firewall, of Panorama itself, of a
 * template / template stack against a rule set
 * ( utils/common/ConfigValidation.php, rules: utils/api/v1/bp/bp_device_settings_panw.json and
 * bp_network_settings_panw.json, checks in JsonLogic ).
 * Read only. See utils/README_config-validation.md.
 */
class CONFIG_VALIDATION__ extends UTIL
{
    const ACTIONS = array( 'validate', 'exporttohtml', 'exporttojson' );

    public function utilStart()
    {
        $this->supportedArguments = array();
        $this->supportedArguments['in'] = array('niceName' => 'in', 'shortHelp' => 'firewall or Panorama configuration: in=config.xml or in=api://192.168.1.1', 'argDesc' => '[filename]|[api://IP]');
        $this->supportedArguments['rules'] = array('niceName' => 'rules', 'shortHelp' => 'rule set (default: utils/api/v1/bp/bp_device_settings_panw.json + bp_network_settings_panw.json); several files separated by ","; rules=list shows the rules', 'argDesc' => '[file.json[,file2.json]]|list');
        $this->supportedArguments['target'] = array('niceName' => 'target', 'shortHelp' => 'Panorama: device (Panorama itself, default) | template:<name> | template-stack:<name> | template-stack:any | firewall:<serial> (its template stack). A stack: the effective value - the stack first, then its templates in order', 'argDesc' => 'device');
        $this->supportedArguments['area'] = array('niceName' => 'area', 'shortHelp' => 'only the rules of this area: device | network', 'argDesc' => 'device|network');
        $this->supportedArguments['vars'] = array('niceName' => 'vars', 'shortHelp' => 'the values of the customer for the variables of the rules: {"TIMEZONE": "Europe/Berlin", ...}', 'argDesc' => '[file.json]');
        $this->supportedArguments['actions'] = array('niceName' => 'actions', 'shortHelp' => 'validate (default) | exportToHtml:FILE | exportToJson:FILE - separated by /', 'argDesc' => 'validate');
        $this->supportedArguments['all'] = array('niceName' => 'all', 'shortHelp' => 'also list the rules that are fulfilled, off, or not a setting of this kind of device (default: only what differs or is missing)');
        $this->supportedArguments['debugapi'] = array('niceName' => 'DebugAPI', 'shortHelp' => 'prints API calls when they happen');
        $this->supportedArguments['help'] = array('niceName' => 'help', 'shortHelp' => 'this message');
        $this->supportedArguments['shadow-json'] = array('niceName' => 'shadow-json', 'shortHelp' => 'output as JSON');
        $this->supportedArguments['shadow-nojson'] = array('niceName' => 'shadow-nojson', 'shortHelp' => 'output as text');

        $this->usageMsg = PH::boldText("USAGE: ") . "php " . basename(__FILE__) . " type=config-validation in=config.xml [target=template-stack:any] [area=device|network] [rules=FILE] [vars=FILE] [all] [actions=validate/exportToHtml:report.html]\n"
            . "       pan-os-php type=config-validation rules=list\n"
            . "php " . basename(__FILE__) . " help          : more help messages\n";

        $this->prepareSupportedArgumentsArray();
        PH::processCliArgs();
        $this->help( PH::$args );

        try
        {
            $file = isset(PH::$args['rules']) && PH::$args['rules'] !== 'list' && PH::$args['rules'] !== '' ? explode( ',', PH::$args['rules'] ) : ConfigValidation::defaultRulesFiles();
            $rules = ConfigValidation::loadRules( $file );
            if( isset(PH::$args['area']) && !in_array( PH::$args['area'], ConfigValidation::AREAS, TRUE ) )
                throw new Exception( "area= is one of " . implode( ' | ', ConfigValidation::AREAS ) );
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
            PH::print_stdout( " - " . str_pad( $r['id'], 66 ) . " " . str_pad( $r['area'], 8 ) . str_pad( implode(',', $r['scope']), 18 ) . " " . ( $r['enabled'] ? 'on ' : 'off' ) . "  " . $r['xpath'] . ( $r['each'] ? '  (each)' : '' )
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
        $kind = (string)$this->configType === 'panorama' ? 'panorama' : ( (string)$this->configType === 'panos' ? 'firewall' : null );
        $area = isset(PH::$args['area']) ? PH::$args['area'] : null;

        // the targets: one, or every template stack
        $targets = array();
        try
        {
            $t = isset(PH::$args['target']) ? (string)PH::$args['target'] : 'device';
            if( $t !== 'device' && $t !== '' && $kind !== 'panorama' )
                throw new Exception( "target=" . $t . ": templates and template stacks are part of a Panorama configuration" );
            if( $t === 'template-stack:any' )
            {
                foreach( array_keys( ConfigValidation::stacks( $this->xmlDoc ) ) as $sn )
                    $targets[] = ConfigValidation::parseTarget( $this->xmlDoc, 'template-stack:' . $sn );
                if( count($targets) == 0 )
                    throw new Exception( "the configuration has no template stack" );
            }
            else
                $targets[] = ConfigValidation::parseTarget( $this->xmlDoc, $t );
        }
        catch( Exception $e )
        {
            derr( $e->getMessage(), null, FALSE );
        }

        $reports = array();
        $rowsOut = array();
        foreach( $targets as $target )
        {
            try
            {
                $res = ConfigValidation::validate( $this->xmlDoc, $rules, array( 'kind' => $kind, 'variables' => $vars, 'all' => TRUE, 'target' => $target, 'area' => $area ) );
            }
            catch( Exception $e )
            {
                derr( $e->getMessage(), null, FALSE );
            }
            $s = $res['summary'];
            $checked = $s['ok'] + $s['differs'] + $s['missing'] + $s['error'];
            $what = $target['type'] === 'device' ? ( $res['kind'] == 'panorama' ? "Panorama itself" : "firewall" ) : $target['label'];
            PH::print_stdout( "config validation - " . $what . ( $res['version'] !== null ? ", PAN-OS " . $res['version'] : '' )
                . ": " . $checked . " check(s) - ok " . $s['ok'] . " | differs " . $s['differs'] . " | missing " . $s['missing'] . ( $s['error'] ? " | error " . $s['error'] : '' )
                . " (" . ( count($res['results']) - $checked ) . " rule(s) off / not for this target)" );
            if( count($res['sources']) > 1 )
                PH::print_stdout( " the first one that sets a value wins: " . implode( " > ", $res['sources'] ) );
            $defaults = count( array_filter( $res['results'], function( $r ) { return $r['variable_default'] && in_array($r['status'], array( 'differs', 'missing' ), TRUE); } ) );
            if( $defaults > 0 )
                PH::print_stdout( " " . $defaults . " of the rules that differ / are missing have a variable ({{ NAME }}) without a value of the customer: they were checked against the default of the rule set - vars=<file.json> gives the values" );
            PH::print_stdout();

            $shown = array_values( array_filter( $res['results'], function( $r ) use ( $all ) { return $all || in_array($r['status'], array( 'differs', 'missing', 'error' ), TRUE) || count($r['shadowed']) > 0; } ) );
            foreach( $shown as $r )
            {
                PH::print_stdout( " " . str_pad( strtoupper($r['status']), 15 ) . $r['id'] . ( $r['object'] !== null ? "  [" . $r['object'] . "]" : '' )
                    . ( $r['variable'] !== null ? "  {{ " . $r['variable'] . " }}" . ( $r['variable_default'] ? " (default)" : '' ) : '' ) );
                if( in_array($r['status'], array( 'ok', 'differs', 'missing', 'error' ), TRUE) )
                    PH::print_stdout( "                is: " . ( $r['value'] === null ? '(not set)' : "'" . $r['value'] . "'" ) . "   expected: " . ( $r['expected'] === null ? '-' : "'" . $r['expected'] . "'" )
                        . ( $r['origin'] !== null ? "   set in: " . $r['origin'] : '' ) );
                if( $r['message'] !== '' )
                    PH::print_stdout( "                " . $r['message'] );
            }
            if( count($shown) == 0 )
                PH::print_stdout( " every check is fulfilled" );
            PH::print_stdout();

            foreach( $shown as $r )
                $rowsOut[] = array( 'target' => $res['target'] ) + $r;
            $reports[] = array( 'target' => $res['target'], 'kind' => $res['kind'], 'version' => $res['version'], 'sources' => $res['sources'], 'summary' => $res['summary'], 'results' => $shown );
        }

        // Panorama itself was checked: its templates are another target
        if( $kind === 'panorama' && !isset(PH::$args['target']) )
        {
            $stacks = array_keys( ConfigValidation::stacks( $this->xmlDoc ) );
            if( count($stacks) > 0 )
                PH::print_stdout( " the settings of the firewalls are in the templates: target=template-stack:any (" . count($stacks) . " template stack(s)) | template-stack:<name> | template:<name> | firewall:<serial>" );
        }

        foreach( $actions as $act )
        {
            list( $name, $arg ) = $act;
            if( $name == 'exporttojson' )
            {
                require_once dirname(__FILE__) . '/FilePutContents.php';
                FilePutContents::putContents( $arg, json_encode( count($reports) == 1 ? $reports[0] : array( 'targets' => $reports ), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n" );
                PH::print_stdout( "  exported to " . $arg );
            }
            elseif( $name == 'exporttohtml' )
            {
                $this->exportToHtml( $arg, $rowsOut );
                PH::print_stdout( "  exported to " . $arg );
            }
        }
        PH::print_stdout( count($reports) == 1 ? $reports[0] : array( 'targets' => $reports ), false, 'config-validation' );
    }

    private function exportToHtml( $filename, array $rows )
    {
        $esc = function( $v ) { return htmlspecialchars( (string)$v, ENT_QUOTES ); };
        $cols = array( 'target', 'status', 'id', 'object', 'title', 'value', 'expected', 'origin', 'variable', 'severity', 'area', 'source', 'xpath', 'message', 'comment' );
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
