<?php
/**
 * ISC License
 *
 * Copyright (c) 2026, Sven Waschkut - pan-os-php@waschkut.net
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

/*
 * iDMZ firewall onboarding helper
 *
 * reads an iDMZ firewall Excel template and generates:
 *  - site.json            normalized site data (NO credentials)
 *  - <FW1>_local.set       local CLI for firewall 1 (default-config cleanup, Panorama, HA)
 *  - <FW2>_local.set       local CLI for firewall 2
 *  - panorama.set          Panorama configure-mode commands (devices, template, stack, DG, objects, policies)
 *  - panorama_op.txt       Panorama operational commands (authkey, move-dg); commit / push is done manually
 *  - csp.json              hand-over for the CSP registration script (serials, location, authcodes)
 *  - report.md             summary incl. all warnings / TODOs
 *
 * usage: pan-os-php type=idmz-onboarding excel=template.xlsx settings=settings.json [out=FOLDER] [ha-group-id=8] ...
 *
 * all environment specific values (Panorama, global DNS, device-group / template names, zones, ...)
 * are read from the settings JSON - see printsettingsexample
 */
class IDMZ_ONBOARDING__
{
    public $utilType = null;

    public $supportedArguments = array();
    public $usageMsg = "";

    public $warnings = array();

    /** @var array normalized site data */
    public $site = array();

    /** @var array credentials read from Excel - never written to any output */
    private $credentials = array();

    /** @var array settings (environment specific values), see defaultSettings() */
    public $cfg = array();

    public static function defaultSettings()
    {
        return array(
            // Panorama IP / FQDN set on the firewall
            'panorama' => null,
            // DNS servers distributed globally - only different servers are set in the site template
            'global_dns' => array(),
            // Excel region -> parent device-group
            'region_parent_dg' => array(),
            // templates added to the stack after the site template
            'stack_templates' => array(),
            // shared address-group holding the firewall management IPs
            'mgmt_address_group' => null,
            // address-group overridden in the site device-group with the SCCM server(s)
            'sccm_address_group' => null,
            // address object name: <prefix><host>_<ip>
            'address_prefix' => 'HST_',
            // HA link monitoring group name
            'link_monitoring_group' => 'any-interfaces',
            // name of the existing (shared) service object for a port of the Excel, {proto} / {port} are replaced
            'service_name_format' => '{proto}-{port}',
            // explicit service object names: "tcp/443" => "service-https" (wins over service_name_format)
            'shared_service_objects' => array(),
            // address-groups that exist in shared: never created / overridden in the site device-group
            'shared_address_groups' => array(),
            // Excel zone rows: zone name => default interface (VLAN only entries / default route zone)
            'zone_interface' => array(),
            // zone that holds the default route (gateway from the Excel "GW:")
            'default_route_zone' => null,
            // Excel row labels starting with this prefix are zones
            'zone_label_prefix' => '',
            // additional country -> time zone entries
            'country_timezone' => array(),
        );
    }

    public static function settingsExample()
    {
        return array(
            'panorama' => '192.0.2.10',
            'global_dns' => array('192.0.2.53', '198.51.100.53'),
            'region_parent_dg' => array('EMEA' => 'DG-EMEA', 'NORAM' => 'DG-AMER', 'APAC' => 'DG-APAC'),
            'stack_templates' => array('TPL-common', 'TPL-global'),
            'mgmt_address_group' => 'grp-firewall-mgmt',
            'sccm_address_group' => 'grp-sccm',
            'address_prefix' => 'HST_',
            'link_monitoring_group' => 'any-interfaces',
            'service_name_format' => '{proto}-{port}',
            'shared_service_objects' => array('tcp/443' => 'service-https'),
            'shared_address_groups' => array('grp-app-servers'),
            'zone_interface' => array('zone-it' => 'ethernet1/1', 'zone-dmz' => 'ethernet1/2', 'zone-ot' => 'ethernet1/3'),
            'default_route_zone' => 'zone-it',
            'zone_label_prefix' => 'zone-',
            'country_timezone' => array('USA' => 'America/New_York'),
        );
    }

    public static $regionParentDG = array();

    // only countries with a single time zone - everything else needs argument timezone=
    public static $countryTimezone = array(
        "GERMANY" => "Europe/Berlin", "DEUTSCHLAND" => "Europe/Berlin", "DE" => "Europe/Berlin",
        "BELGIUM" => "Europe/Brussels", "BE" => "Europe/Brussels",
        "NETHERLANDS" => "Europe/Amsterdam", "NL" => "Europe/Amsterdam",
        "FRANCE" => "Europe/Paris", "FR" => "Europe/Paris",
        "ITALY" => "Europe/Rome", "IT" => "Europe/Rome",
        "SPAIN" => "Europe/Madrid", "ES" => "Europe/Madrid",
        "UNITED KINGDOM" => "Europe/London", "UK" => "Europe/London", "GB" => "Europe/London",
        "INDIA" => "Asia/Kolkata", "IN" => "Asia/Kolkata",
        "CHINA" => "Asia/Shanghai", "CN" => "Asia/Shanghai",
        "JAPAN" => "Asia/Tokyo", "JP" => "Asia/Tokyo",
        "SINGAPORE" => "Asia/Singapore", "SG" => "Asia/Singapore",
        "SOUTH AFRICA" => "Africa/Johannesburg", "ZA" => "Africa/Johannesburg",
    );

    function __construct($argv, $argc)
    {
        $this->main($argv, $argc);
    }

    public function main($argv, $argc)
    {
        $tmp_ph = new PH($argv, $argc);

        PH::print_stdout();
        PH::print_stdout("***********************************************");
        PH::print_stdout("*********** " . basename(__FILE__) . " UTILITY **************");
        PH::print_stdout();
        PH::print_stdout("PAN-OS-PHP version: " . PH::frameworkVersion());

        $this->supportedArguments = array();
        $this->supportedArguments['excel'] = array('niceName' => 'excel', 'shortHelp' => 'iDMZ firewall Excel template (.xlsx)', 'argDesc' => '[template.xlsx]');
        $this->supportedArguments['settings'] = array('niceName' => 'settings', 'shortHelp' => 'JSON file with the environment specific values (see printsettingsexample)', 'argDesc' => '[settings.json]');
        $this->supportedArguments['printsettingsexample'] = array('niceName' => 'printsettingsexample', 'shortHelp' => 'print an example settings JSON and exit');
        $this->supportedArguments['out'] = array('niceName' => 'out', 'shortHelp' => 'output folder, default: ./<TEMPLATE-NAME>', 'argDesc' => '[FOLDER]');
        $this->supportedArguments['ha-group-id'] = array('niceName' => 'ha-group-id', 'shortHelp' => 'HA group-id, HA1=192.168.<id>.0/30 HA2=192.168.<id>.4/30', 'argDesc' => '[1-255]');
        $this->supportedArguments['nat1'] = array('niceName' => 'nat1', 'shortHelp' => 'NAT-IP used to reach the management of firewall 1', 'argDesc' => '[IP]');
        $this->supportedArguments['nat2'] = array('niceName' => 'nat2', 'shortHelp' => 'NAT-IP used to reach the management of firewall 2', 'argDesc' => '[IP]');
        $this->supportedArguments['panorama'] = array('niceName' => 'panorama', 'shortHelp' => 'override Panorama IP / FQDN of the settings file', 'argDesc' => '[IP]');
        $this->supportedArguments['timezone'] = array('niceName' => 'timezone', 'shortHelp' => 'override time zone, e.g. America/Detroit', 'argDesc' => '[TZ]');
        $this->supportedArguments['parent-dg'] = array('niceName' => 'parent-dg', 'shortHelp' => 'override parent device-group', 'argDesc' => '[DG]');
        $this->supportedArguments['it-fw-ip'] = array('niceName' => 'it-fw-ip', 'shortHelp' => 'override firewall IP in the default route zone, default: IP from the Excel', 'argDesc' => '[IP/MASK]');
        $this->supportedArguments['panorama-config'] = array('niceName' => 'panorama-config', 'shortHelp' => 'offline Panorama XML, used to reuse existing shared address objects', 'argDesc' => '[panorama.xml]');
        $this->supportedArguments['keymanager'] = array('niceName' => 'keymanager', 'shortHelp' => 'store API keys for nat1/nat2 in .panconfkeystore using the login from the Excel');
        $this->supportedArguments['help'] = array('niceName' => 'help', 'shortHelp' => 'this message');

        $this->usageMsg = PH::boldText('USAGE: ') . "php " . basename(__FILE__) . " type=idmz-onboarding excel=[template.xlsx] settings=[settings.json] [out=FOLDER] [ha-group-id=ID] [nat1=IP nat2=IP] [timezone=TZ] [panorama-config=panorama.xml] [keymanager]";

        PH::processCliArgs();

        if( isset(PH::$args['help']) )
            $this->display_usage_and_exit();

        if( isset(PH::$args['printsettingsexample']) )
        {
            print json_encode(self::settingsExample(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
            exit(0);
        }

        foreach( PH::$args as $index => &$arg )
        {
            if( !isset($this->supportedArguments[$index]) && $index != "type" && strpos($index, "shadow-") !== 0 )
                $this->display_error_usage_exit("unsupported argument provided: '$index'");
        }

        if( !isset(PH::$args['excel']) )
            $this->display_error_usage_exit('"excel" is missing from arguments');

        $this->cfg = self::defaultSettings();
        if( isset(PH::$args['settings']) )
        {
            if( !file_exists(PH::$args['settings']) )
                derr("settings file not found: " . PH::$args['settings'], null, FALSE);
            $json = json_decode(file_get_contents(PH::$args['settings']), TRUE);
            if( !is_array($json) )
                derr("settings file is no valid JSON: " . PH::$args['settings'], null, FALSE);
            foreach( $json as $key => $value )
            {
                if( !array_key_exists($key, $this->cfg) )
                    mwarning("settings: unknown key '$key' ignored", null, FALSE);
                else
                    $this->cfg[$key] = $value;
            }
        }
        else
            $this->warnings[] = "no settings= file - environment specific values are missing (see printsettingsexample)";
        self::$regionParentDG = $this->cfg['region_parent_dg'];
        foreach( $this->cfg['country_timezone'] as $country => $tz )
            self::$countryTimezone[strtoupper($country)] = $tz;

        $excelFile = PH::$args['excel'];
        if( !file_exists($excelFile) )
            derr("Excel file not found: " . $excelFile, null, FALSE);

        $reader = new IDMZ_XlsxReader($excelFile);
        $cells = $reader->firstSheet();

        $this->parseTemplate($cells, $reader->hyperlinks);
        $this->derive();

        if( isset(PH::$args['panorama-config']) )
            $this->reuseExistingObjects(PH::$args['panorama-config']);

        $outFolder = isset(PH::$args['out']) ? PH::$args['out'] : "./" . $this->site['template'];
        if( !is_dir($outFolder) && !mkdir($outFolder, 0777, TRUE) )
            derr("can not create output folder: " . $outFolder, null, FALSE);

        $fw = $this->site['firewalls'];
        $this->writeFile($outFolder . "/site.json", json_encode($this->site, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n");
        $this->writeFile($outFolder . "/" . $fw[0]['hostname'] . "_local.set", $this->generateFirewallLocal(0));
        $this->writeFile($outFolder . "/" . $fw[1]['hostname'] . "_local.set", $this->generateFirewallLocal(1));
        $this->writeFile($outFolder . "/panorama.set", $this->generatePanorama());
        $this->writeFile($outFolder . "/panorama_op.txt", $this->generatePanoramaOp());
        $this->writeFile($outFolder . "/csp.json", json_encode($this->generateCSP(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n");
        $this->writeFile($outFolder . "/report.md", $this->generateReport());

        if( isset(PH::$args['keymanager']) )
            $this->storeApiKeys();

        PH::print_stdout();
        if( count($this->warnings) > 0 )
        {
            PH::print_stdout(PH::boldText("WARNINGS / TODO:"));
            foreach( $this->warnings as $warning )
                PH::print_stdout(" - " . $warning);
        }
        PH::print_stdout();
    }

    //------------------------------------------------------------------
    // parsing
    //------------------------------------------------------------------

    /**
     * @param array $cells [row][col] => string, col as letter
     */
    public function parseTemplate($cells, $hyperlinks)
    {
        $site = array();

        // site information: label column A, value column B
        $labelMap = array(
            'business units' => 'business_unit',
            'bl' => 'bl',
            'region' => 'region',
            'country' => 'country',
            'site' => 'site',
            'plant / lab identifier' => 'plant',
            'building' => 'building',
            'shipping address' => 'shipping_address',
            'city, state / province' => 'city',
            'postal / zip code' => 'zip',
            'street address' => 'street',
        );

        $fwHeaderRow = null;
        $assetsRow = null;
        $fcpcRow = null;
        $policyRow = null;

        foreach( $cells as $row => $cols )
        {
            $a = isset($cols['A']) ? $cols['A'] : "";
            $la = strtolower(trim(preg_replace('/\s+/', ' ', $a)));

            if( $fwHeaderRow === null && $la === 'firewall 1' )
                $fwHeaderRow = $row;
            if( $la === 'assets' )
                $assetsRow = $row;
            if( strpos($la, 'functional pcs') === 0 )
                $fcpcRow = $row;
            if( $la === 'modul' )
                $policyRow = $row;

            if( $fwHeaderRow === null )
            {
                foreach( $labelMap as $label => $key )
                {
                    if( $la === $label || ($label === 'street address' && strpos($la, $label) === 0) )
                        $site[$key] = self::clean(isset($cols['B']) ? $cols['B'] : "");
                }
            }
        }

        foreach( $hyperlinks as $ref => $target )
        {
            if( stripos($target, '.vsd') !== FALSE )
                $site['network_plan'] = array('name' => isset($cells[self::refRow($ref)][self::refCol($ref)]) ? $cells[self::refRow($ref)][self::refCol($ref)] : "", 'url' => $target);
        }

        if( $fwHeaderRow === null )
            derr("Excel layout not recognized: 'Firewall 1' block not found", null, FALSE);

        // firewall block: FW1 label A / value B, FW2 label D / value E, until 'Assets'
        $fw = array(array(), array());
        $zones = array();
        $sccm = array();
        $endRow = $assetsRow !== null ? $assetsRow : $fwHeaderRow + 30;

        for( $row = $fwHeaderRow + 1; $row < $endRow; $row++ )
        {
            if( !isset($cells[$row]) )
                continue;
            $cols = $cells[$row];

            foreach( array(0 => array('A', 'B'), 1 => array('D', 'E')) as $i => $lv )
            {
                $label = isset($cols[$lv[0]]) ? trim($cols[$lv[0]]) : "";
                $value = self::clean(isset($cols[$lv[1]]) ? $cols[$lv[1]] : "");
                if( $label === "" )
                    continue;
                $l = strtolower($label);

                if( $l === 'device name' ) $fw[$i]['hostname'] = $value;
                elseif( $l === 'serial number' ) $fw[$i]['serial'] = $value;
                elseif( $l === 'location' ) $fw[$i]['location'] = $value;
                elseif( $l === 'authorization code' ) $fw[$i]['authcodes'] = $value === "" ? array() : preg_split('/[\s,;]+/', $value);
                elseif( $l === 'management ip' ) $fw[$i]['mgmt_ip'] = $value;
                elseif( $l === 'login' )
                {
                    // credentials are kept in memory only
                    $parts = explode('/', $value, 2);
                    $this->credentials[$i] = array('user' => $parts[0], 'password' => isset($parts[1]) ? $parts[1] : "");
                }
                elseif( $l === 'dns-server' ) { if( $value !== "" ) $fw[$i]['dns'][] = $value; }
                elseif( $l === 'ntp-server' ) { if( $value !== "" ) $fw[$i]['ntp'][] = $value; }
                elseif( $l === 'is dcs-site?' ) $fw[$i]['is_dcs'] = self::bool($value);
                elseif( $l === 'is lab-site?' ) $fw[$i]['is_lab'] = self::bool($value);
                elseif( $i == 0 && ( isset($this->cfg['zone_interface'][$label]) || ($this->cfg['zone_label_prefix'] !== '' && stripos($label, $this->cfg['zone_label_prefix']) === 0) ) )
                    $zones[$label] = $value;
            }

            // SCCM distribution server: name F / IP G (below header 'Name')
            if( isset($cols['F']) && isset($cols['G']) && self::isIP($cols['G']) )
                $sccm[] = array('name' => self::clean($cols['F']), 'ip' => self::clean($cols['G']));
        }

        // assets / applications
        $assets = array();
        if( $assetsRow !== null )
        {
            for( $row = $assetsRow + 1; isset($cells[$row]) || $row <= $assetsRow + 2; $row++ )
            {
                if( !isset($cells[$row]['A']) || trim($cells[$row]['A']) === "" )
                    break;
                $c = $cells[$row];
                $assets[] = array(
                    'name' => self::clean($c['A']),
                    'required' => self::bool(isset($c['B']) ? $c['B'] : ""),
                    'tag' => self::clean(isset($c['C']) ? $c['C'] : ""),
                    'groups' => self::groupNames(self::splitList(isset($c['D']) ? $c['D'] : "")),
                );
            }
        }

        // functional PCs / servers (A-E) and static routes (G-H)
        $fcpc = array();
        $staticRoutes = array();
        if( $fcpcRow !== null )
        {
            $stop = $policyRow !== null ? $policyRow : $fcpcRow + 200;
            for( $row = $fcpcRow + 2; $row < $stop; $row++ )
            {
                if( !isset($cells[$row]) )
                    continue;
                $c = $cells[$row];
                if( isset($c['A']) && isset($c['B']) && self::isIP($c['B']) )
                    $fcpc[] = array('name' => self::clean($c['A']), 'ip' => self::clean($c['B']), 'group' => self::groupName(self::clean(isset($c['D']) ? $c['D'] : "")), 'comment' => self::clean(isset($c['E']) ? $c['E'] : ""));
                if( isset($c['G']) && self::clean($c['G']) !== "" )
                    $staticRoutes[] = array('destination' => self::clean($c['G']), 'nexthop' => self::clean(isset($c['H']) ? $c['H'] : ""));
            }
        }

        // policies: header 'Modul' row, section rows have only column A
        $policies = array();
        if( $policyRow !== null )
        {
            $section = "";
            $maxRow = max(array_keys($cells));
            for( $row = $policyRow + 1; $row <= $maxRow; $row++ )
            {
                if( !isset($cells[$row]) )
                    continue;
                $c = $cells[$row];
                if( isset($c['A']) && trim($c['A']) !== "" )
                    $section = self::clean($c['A']);
                if( !isset($c['B']) || self::clean($c['B']) === "" )
                    continue;
                $policies[] = array(
                    'section' => $section,
                    'name' => self::clean($c['B']),
                    'from' => self::splitList(isset($c['C']) ? $c['C'] : ""),
                    'source' => self::groupNames(self::splitList(isset($c['D']) ? $c['D'] : "")),
                    'to' => self::splitList(isset($c['E']) ? $c['E'] : ""),
                    'destination' => self::groupNames(self::splitList(isset($c['F']) ? $c['F'] : "")),
                    'application' => self::splitList(isset($c['G']) ? $c['G'] : ""),
                    'service_raw' => trim(isset($c['H']) ? $c['H'] : ""),
                    'action' => strtolower(self::clean(isset($c['I']) ? $c['I'] : "allow")),
                    'description' => self::clean(isset($c['J']) ? $c['J'] : ""),
                );
            }
        }

        $site['firewalls'] = $fw;
        $site['zones_raw'] = $zones;
        $site['sccm'] = $sccm;
        $site['assets'] = $assets;
        $site['functional_pcs'] = $fcpc;
        $site['static_routes'] = $staticRoutes;
        $site['policies'] = $policies;

        $this->site = $site;
    }

    //------------------------------------------------------------------
    // derive names / values
    //------------------------------------------------------------------

    public function derive()
    {
        $s = &$this->site;
        $fw = &$s['firewalls'];

        foreach( array(0, 1) as $i )
        {
            if( empty($fw[$i]['hostname']) )
                derr("hostname of firewall " . ($i + 1) . " missing in Excel", null, FALSE);
            if( empty($fw[$i]['serial']) )
                $this->warnings[] = "serial number of " . $fw[$i]['hostname'] . " missing";
            if( empty($fw[$i]['mgmt_ip']) )
                derr("management IP of " . $fw[$i]['hostname'] . " missing in Excel", null, FALSE);

            $tmp = explode('/', $fw[$i]['mgmt_ip']);
            $fw[$i]['mgmt_address'] = $tmp[0];
            $fw[$i]['mgmt_prefix'] = isset($tmp[1]) ? $tmp[1] : "32";

            $fw[$i]['nat_ip'] = isset(PH::$args['nat' . ($i + 1)]) ? PH::$args['nat' . ($i + 1)] : null;
            $fw[$i]['address_object'] = $this->cfg['address_prefix'] . $fw[$i]['hostname'] . "_" . $fw[$i]['mgmt_address'];
            if( empty($fw[$i]['authcodes']) )
                $fw[$i]['authcodes'] = array();
        }

        // template / device-group name: common prefix + X  (xyzFWP001/xyzFWP002 -> xyzFWP00X)
        $h1 = $fw[0]['hostname'];
        $h2 = $fw[1]['hostname'];
        $len = 0;
        while( $len < strlen($h1) && $len < strlen($h2) && $h1[$len] === $h2[$len] )
            $len++;
        if( $len == strlen($h1) )
            derr("both firewalls have the same hostname", null, FALSE);
        $s['template'] = substr($h1, 0, $len) . str_repeat("X", strlen($h1) - $len);
        $s['template_stack'] = $s['template'] . "_stack";
        $s['device_group'] = $s['template'];
        $s['dg_description'] = trim(implode(" ", array_filter(array(
            isset($s['country']) ? $s['country'] : "",
            isset($s['site']) ? $s['site'] : "",
            isset($s['plant']) ? $s['plant'] : "",
            isset($s['building']) ? $s['building'] : ""))));

        // parent DG
        $region = strtoupper(isset($s['region']) ? $s['region'] : "");
        if( isset(PH::$args['parent-dg']) )
            $s['parent_dg'] = PH::$args['parent-dg'];
        elseif( isset(self::$regionParentDG[$region]) )
            $s['parent_dg'] = self::$regionParentDG[$region];
        else
        {
            $s['parent_dg'] = null;
            $this->warnings[] = "parent device-group unknown for region '$region' - use argument parent-dg=";
        }

        // site type
        $s['site_type'] = !empty($fw[0]['is_dcs']) ? "DCS" : (!empty($fw[0]['is_lab']) ? "Lab" : null);
        if( $s['site_type'] === null )
            $this->warnings[] = "site type (DCS/Lab) not set in Excel";

        // time zone
        $country = strtoupper(isset($s['country']) ? $s['country'] : "");
        if( isset(PH::$args['timezone']) )
            $s['timezone'] = PH::$args['timezone'];
        elseif( isset(self::$countryTimezone[$country]) )
            $s['timezone'] = self::$countryTimezone[$country];
        else
        {
            $s['timezone'] = null;
            $this->warnings[] = "time zone for country '$country' not unique - use argument timezone= (e.g. America/Detroit)";
        }

        // DNS only if different from global
        $dns = isset($fw[0]['dns']) ? $fw[0]['dns'] : array();
        $s['dns'] = array_values(array_diff($dns, $this->cfg['global_dns']));
        if( count($s['dns']) == 0 )
            $s['dns'] = null;

        // HA
        $s['ha_group_id'] = isset(PH::$args['ha-group-id']) ? (int)PH::$args['ha-group-id'] : null;
        if( $s['ha_group_id'] === null )
            $this->warnings[] = "HA group-id not set - use argument ha-group-id= (placeholder <GID> used)";

        $s['panorama'] = isset(PH::$args['panorama']) ? PH::$args['panorama'] : $this->cfg['panorama'];
        if( $s['panorama'] === null )
            $this->warnings[] = "Panorama IP not set (settings: panorama)";

        // interfaces / zones
        $s['interfaces'] = $this->deriveInterfaces($s['zones_raw']);

        // applications -> tags
        $s['device_tags'] = array();
        foreach( $s['assets'] as $asset )
            if( $asset['required'] && $asset['tag'] !== "" )
                $s['device_tags'][] = $asset['tag'];

        // shipping address for CSP
        $addr = array();
        foreach( array('street', 'zip', 'city') as $k )
            if( !empty($s[$k]) )
                $addr[$k] = $s[$k];
        $s['csp_location'] = $addr;
        if( count($addr) < 3 )
            $this->warnings[] = "shipping address (street / ZIP / city) incomplete in Excel - needed for CSP registration";
    }

    public function deriveInterfaces($zonesRaw)
    {
        $interfaces = array();
        $defaultParent = $this->cfg['zone_interface'];
        $routeZone = $this->cfg['default_route_zone'];

        foreach( $zonesRaw as $zone => $raw )
        {
            if( $raw === "" )
                continue;

            foreach( preg_split('/\s*[\n,;]\s*/', $raw) as $entry )
            {
                $entry = trim($entry);
                if( $entry === "" )
                    continue;

                // default route zone: "192.0.2.4/29 GW:.1" -> firewall IP 192.0.2.4/29, gateway 192.0.2.1 (last octet replaced)
                if( $zone === $routeZone && preg_match('#^(\d+\.\d+\.\d+\.\d+)/(\d+)\s*(GW:\s*\.?(\d+))?#i', $entry, $m) )
                {
                    $ip = isset(PH::$args['it-fw-ip']) ? PH::$args['it-fw-ip'] : $m[1] . "/" . $m[2];
                    $octets = explode('.', $m[1]);
                    if( isset($m[4]) && $m[4] !== "" )
                    {
                        $octets[3] = (int)$m[4];
                        $gw = implode('.', $octets);
                    }
                    else
                    {
                        // no GW given: first host of the network
                        $mask = (int)$m[2];
                        $net = ip2long($m[1]) & ($mask == 0 ? 0 : (~0 << (32 - $mask)));
                        $gw = long2ip($net + 1);
                        $this->warnings[] = "$zone: no GW in Excel - assumed first host $gw";
                    }
                    $interfaces[] = array('zone' => $zone, 'interface' => isset($defaultParent[$zone]) ? $defaultParent[$zone] : 'ethernet1/1', 'tag' => null, 'ip' => $ip, 'gateway' => $gw);
                    continue;
                }

                // "Eth1/3: 10.1.1.1/24"
                if( preg_match('#^eth(?:ernet)?\s*(\d+/\d+)(?:\.(\d+))?\s*:\s*(\d+\.\d+\.\d+\.\d+/\d+)#i', $entry, $m) )
                {
                    $interfaces[] = array('zone' => $zone, 'interface' => 'ethernet' . $m[1], 'tag' => $m[2] !== "" ? (int)$m[2] : null, 'ip' => $m[3]);
                    continue;
                }

                // "V920: 10.69.132.1/29" -> VLAN on default parent interface
                if( preg_match('#^v(?:lan)?\s*(\d+)\s*:\s*(\d+\.\d+\.\d+\.\d+/\d+)#i', $entry, $m) )
                {
                    $parent = isset($defaultParent[$zone]) ? $defaultParent[$zone] : null;
                    if( $parent === null )
                    {
                        $parent = 'ethernet1/3';
                        $this->warnings[] = "zone $zone: VLAN " . $m[1] . " without interface - assumed $parent, verify in Visio";
                    }
                    $interfaces[] = array('zone' => $zone, 'interface' => $parent, 'tag' => (int)$m[1], 'ip' => $m[2]);
                    continue;
                }

                $this->warnings[] = "zone $zone: entry '$entry' not understood - please configure manually";
            }
        }

        return $interfaces;
    }

    public function reuseExistingObjects($file)
    {
        if( !file_exists($file) )
        {
            $this->warnings[] = "panorama-config file not found: $file";
            return;
        }

        $pan = new PanoramaConf();
        $pan->load_from_file($file);

        $byIP = array();
        foreach( $pan->addressStore->all() as $obj )
        {
            if( $obj->isAddress() && $obj->isType_ipNetmask() )
            {
                $v = $obj->value();
                $v = preg_replace('#/32$#', '', $v);
                $byIP[$v][] = $obj->name();
            }
        }

        $lists = array('sccm', 'functional_pcs');
        foreach( $lists as $list )
            foreach( $this->site[$list] as &$entry )
                if( isset($byIP[$entry['ip']]) )
                    $entry['existing_object'] = $byIP[$entry['ip']][0];

        foreach( $this->site['firewalls'] as &$fw )
            if( isset($byIP[$fw['mgmt_address']]) )
                $fw['existing_object'] = $byIP[$fw['mgmt_address']][0];
    }

    //------------------------------------------------------------------
    // generators
    //------------------------------------------------------------------

    public function generateFirewallLocal($i)
    {
        $s = $this->site;
        $me = $s['firewalls'][$i];
        $peer = $s['firewalls'][1 - $i];
        $gid = $s['ha_group_id'] !== null ? $s['ha_group_id'] : "<GID>";

        $ha1Me = "192.168.$gid." . ($i == 0 ? 1 : 2);
        $ha1Peer = "192.168.$gid." . ($i == 0 ? 2 : 1);
        $ha2Me = "192.168.$gid." . ($i == 0 ? 5 : 6);

        $o = array();
        $o[] = "# " . $me['hostname'] . " (" . (isset($me['serial']) ? $me['serial'] : "") . ") - local CLI";
        $o[] = "# generated by pan-os-php type=idmz-onboarding";
        $o[] = "";
        $o[] = "# check: show system info | match \"serial|model|sw-version|hostname\"";
        $o[] = "";
        $o[] = "#--- 1) Panorama auth key (operational mode, before configure)";
        $o[] = "request authkey set <AUTHKEY from panorama_op.txt>";
        $o[] = "";
        $o[] = "configure";
        $o[] = "";
        $o[] = "#--- 2) delete default config (order matters: rule -> zones -> vwire -> router -> interfaces)";
        $o[] = "delete rulebase security rules rule1";
        $o[] = "delete zone trust";
        $o[] = "delete zone untrust";
        $o[] = "delete network virtual-wire default-vwire";
        $o[] = "delete network virtual-router default";
        $o[] = "# advanced routing active (PA-510 / 12.1): delete network logical-router default";
        $o[] = "delete network interface ethernet ethernet1/1";
        $o[] = "delete network interface ethernet ethernet1/2";
        $o[] = "";
        $o[] = "#--- 3) Panorama";
        $o[] = "set deviceconfig system panorama local-panorama panorama-server " . $s['panorama'];
        $o[] = "";
        $o[] = "#--- 4) HA (group-id $gid)";
        $o[] = "set network interface ethernet ethernet1/7 ha";
        $o[] = "set network interface ethernet ethernet1/8 ha";
        $o[] = "set deviceconfig high-availability interface ha1 port ethernet1/7";
        $o[] = "set deviceconfig high-availability interface ha1 ip-address $ha1Me";
        $o[] = "set deviceconfig high-availability interface ha1 netmask 255.255.255.252";
        $o[] = "set deviceconfig high-availability interface ha1-backup port management";
        $o[] = "set deviceconfig high-availability interface ha2 port ethernet1/8";
        $o[] = "set deviceconfig high-availability interface ha2 ip-address $ha2Me";
        $o[] = "set deviceconfig high-availability interface ha2 netmask 255.255.255.252";
        $o[] = "set deviceconfig high-availability group group-id $gid";
        $o[] = "set deviceconfig high-availability group peer-ip $ha1Peer";
        $o[] = "set deviceconfig high-availability group peer-ip-backup " . $peer['mgmt_address'];
        $o[] = "set deviceconfig high-availability group mode active-passive passive-link-state auto";
        $o[] = "set deviceconfig high-availability enabled yes";
        $o[] = "";
        $o[] = "#--- 5) one commit at the end";
        $o[] = "validate full";
        $o[] = "commit";
        $o[] = "exit";
        $o[] = "";
        $o[] = "show panorama-status";
        $o[] = "show high-availability state";
        if( $i == 0 )
        {
            $o[] = "";
            $o[] = "# on the ACTIVE firewall only:";
            $o[] = "# request high-availability sync-to-remote running-config";
        }

        return implode("\n", $o) . "\n";
    }

    public function generatePanorama()
    {
        $s = $this->site;
        $fw = $s['firewalls'];
        $T = $s['template'];
        $TS = $s['template_stack'];
        $DG = $s['device_group'];
        $tcfg = "set template $T config";

        $o = array();
        $o[] = "# Panorama configure-mode commands for $DG";
        $o[] = "# generated by pan-os-php type=idmz-onboarding";
        $o[] = "configure";
        $o[] = "";

        $o[] = "#--- managed devices";
        foreach( $fw as $f )
            $o[] = "set mgt-config devices " . self::v($f, 'serial', '<SERIAL>');
        $o[] = "";

        $o[] = "#--- management IP address objects (Panorama -> FW connection)";
        $mgmtObjects = array();
        foreach( $fw as $f )
        {
            if( isset($f['existing_object']) )
            {
                $o[] = "# exists already: " . $f['existing_object'];
                $mgmtObjects[] = $f['existing_object'];
                continue;
            }
            $o[] = "set shared address " . $f['address_object'] . " ip-netmask " . $f['mgmt_address'] . "/32";
            $mgmtObjects[] = $f['address_object'];
        }
        if( $this->cfg['mgmt_address_group'] !== null )
            $o[] = "set shared address-group " . $this->cfg['mgmt_address_group'] . " static [ " . implode(" ", $mgmtObjects) . " ]";
        $o[] = "";

        $o[] = "#--- template";
        $o[] = "set template $T settings default-vsys vsys1";
        // vsys1 has to exist in the template before zones / imports can be set
        $o[] = "set template $T config vsys vsys1";
        if( $s['timezone'] !== null )
            $o[] = "$tcfg deviceconfig system timezone " . $s['timezone'];
        else
            $o[] = "# TODO: $tcfg deviceconfig system timezone <TZ>";
        if( $s['dns'] !== null )
        {
            $o[] = "$tcfg deviceconfig system dns-setting servers primary " . $s['dns'][0];
            if( isset($s['dns'][1]) )
                $o[] = "$tcfg deviceconfig system dns-setting servers secondary " . $s['dns'][1];
        }
        $o[] = "$tcfg network interface ethernet ethernet1/7 ha";
        $o[] = "$tcfg network interface ethernet ethernet1/7 comment HA1";
        $o[] = "$tcfg network interface ethernet ethernet1/8 ha";
        $o[] = "$tcfg network interface ethernet ethernet1/8 comment HA2";
        $o[] = "";

        $o[] = "#--- interfaces / zones";
        $zoneMembers = array();
        $routerInterfaces = array();
        $parents = array();
        $defaultGW = null;
        foreach( $s['interfaces'] as $if )
        {
            if( $if['tag'] === null )
            {
                $o[] = "$tcfg network interface ethernet " . $if['interface'] . " layer3 ip " . $if['ip'];
                $name = $if['interface'];
            }
            else
            {
                if( !isset($parents[$if['interface']]) )
                {
                    $o[] = "$tcfg network interface ethernet " . $if['interface'] . " layer3";
                    $parents[$if['interface']] = TRUE;
                }
                $name = $if['interface'] . "." . $if['tag'];
                $o[] = "$tcfg network interface ethernet " . $if['interface'] . " layer3 units $name tag " . $if['tag'] . " ip " . $if['ip'];
            }
            $zoneMembers[$if['zone']][] = $name;
            $routerInterfaces[] = $name;
            if( isset($if['gateway']) )
                $defaultGW = array('gw' => $if['gateway'], 'interface' => $name);
        }
        // order matters: vsys1 (created above) needs the interfaces imported
        // before a zone can reference them ("is not a valid reference")
        if( count($routerInterfaces) > 0 )
            $o[] = "$tcfg vsys vsys1 import network interface [ " . implode(" ", $routerInterfaces) . " ]";
        foreach( $zoneMembers as $zone => $members )
            $o[] = "$tcfg vsys vsys1 zone $zone network layer3 [ " . implode(" ", $members) . " ]";
        $o[] = "";

        $o[] = "#--- routing (advanced routing / logical router)";
        $o[] = "$tcfg deviceconfig setting advance-routing yes";
        if( count($routerInterfaces) > 0 )
            $o[] = "$tcfg network logical-router default vrf default interface [ " . implode(" ", $routerInterfaces) . " ]";
        if( $defaultGW !== null )
            $o[] = "$tcfg network logical-router default vrf default routing-table ip static-route default destination 0.0.0.0/0 interface " . $defaultGW['interface'] . " nexthop ip-address " . $defaultGW['gw'];
        $r = 1;
        foreach( $s['static_routes'] as $route )
        {
            $o[] = "$tcfg network logical-router default vrf default routing-table ip static-route static-$r destination " . $route['destination'] . " nexthop ip-address " . $route['nexthop'];
            $r++;
        }
        $o[] = "";

        $o[] = "#--- HA link monitoring";
        $monitored = array_values(array_unique(array_map(function ($if) {
            return $if['interface'];
        }, $s['interfaces'])));
        if( count($monitored) > 0 )
            $o[] = "$tcfg deviceconfig high-availability group monitoring link-monitoring link-group " . $this->cfg['link_monitoring_group'] . " interface [ " . implode(" ", $monitored) . " ]";
        $o[] = "";

        $o[] = "#--- template stack";
        $o[] = "set template-stack $TS settings";
        $o[] = "set template-stack $TS templates [ " . implode(" ", array_merge(array($T), $this->cfg['stack_templates'])) . " ]";
        foreach( $fw as $f )
            $o[] = "set template-stack $TS devices " . self::v($f, 'serial', '<SERIAL>');
        $o[] = "set template-stack $TS variable \$Peer1-Mgmt-IP type ip-netmask " . $fw[0]['mgmt_address'];
        $o[] = "set template-stack $TS variable \$Peer2-Mgmt-IP type ip-netmask " . $fw[1]['mgmt_address'];
        $o[] = "";

        $o[] = "#--- device group";
        $o[] = "set device-group $DG description \"" . $s['dg_description'] . "\"";
        foreach( $fw as $f )
            $o[] = "set device-group $DG devices " . self::v($f, 'serial', '<SERIAL>');
        $o[] = "set device-group $DG reference-templates $TS";
        $o[] = "";

        // SCCM / functional PCs: shared objects + override groups in site DG
        $groups = array();
        $o[] = "#--- SCCM / functional PCs (shared address objects)";
        foreach( $s['sccm'] as $e )
        {
            $name = $this->addressLine($o, $e);
            if( $this->cfg['sccm_address_group'] !== null )
                $groups[$this->cfg['sccm_address_group']][] = $name;
        }
        foreach( $s['functional_pcs'] as $e )
        {
            $name = $this->addressLine($o, $e);
            if( $e['group'] !== "" )
                $groups[$e['group']][] = $name;
        }
        $o[] = "";

        // groups listed in settings shared_address_groups exist in shared and are not created / overridden
        $sharedList = self::groupNames($this->cfg['shared_address_groups']);

        $o[] = "#--- address groups overridden in site device-group (replaces dummy 127.0.0.1)";
        $sharedGroups = array();
        foreach( $groups as $g => $members )
        {
            if( in_array($g, $sharedList, TRUE) )
            {
                $sharedGroups[$g] = $members;
                continue;
            }
            $o[] = "set device-group $DG address-group $g static [ " . implode(" ", array_unique($members)) . " ]";
        }
        foreach( $sharedGroups as $g => $members )
        {
            $o[] = "# $g exists in shared - not created; members from the Excel: " . implode(" ", array_unique($members));
            $this->warnings[] = "address-group $g is in settings shared_address_groups - not created, check its members in shared: " . implode(" ", array_unique($members));
        }
        $o[] = "";

        // policies
        if( count($s['policies']) > 0 )
        {
            $o[] = "#--- site specific security rules";
            $services = array();
            foreach( $s['policies'] as $p )
            {
                $svc = $this->parseServices($p['service_raw'], $services);
                $line = "set device-group $DG pre-rulebase security rules \"" . $p['name'] . "\"";
                $line .= " from " . self::member($p['from']) . " to " . self::member($p['to']);
                $line .= " source " . self::member($p['source']) . " destination " . self::member($p['destination']);
                $line .= " application " . self::member($p['application']) . " service " . self::member($svc);
                $line .= " action " . ($p['action'] === "" ? "allow" : $p['action']);
                $desc = trim($p['section'] . ($p['description'] !== "" ? " - " . $p['description'] : ""));
                if( $desc !== "" )
                    $line .= " description \"" . $desc . "\"";
                $rules[] = $line;
            }
            // service objects exist in shared - only referenced, not created
            if( count($services) > 0 )
                $o[] = "# service objects used (exist in shared, not created): " . implode(" ", array_keys($services));
            foreach( $rules as $line )
                $o[] = $line;
            $o[] = "";
        }

        $o[] = "commit";
        $o[] = "exit";

        return implode("\n", $o) . "\n";
    }

    private function addressLine(&$o, $e)
    {
        if( isset($e['existing_object']) )
        {
            $o[] = "# exists already: " . $e['existing_object'] . " (" . $e['ip'] . ")";
            return $e['existing_object'];
        }
        $host = explode('.', $e['name'])[0];
        if( self::isIP($e['name']) )
            $host = "SRV";
        $name = $this->cfg['address_prefix'] . $host . "_" . $e['ip'];
        $o[] = "set shared address $name ip-netmask " . $e['ip'] . "/32";
        return $name;
    }

    /**
     * "TCP 80, 443, 27000-27009" -> service objects tcp-80 ...
     * "application-default" / "application default" / existing service group names are kept
     */
    private function parseServices($raw, &$services)
    {
        $raw = trim(preg_replace('/\s+/', ' ', $raw));
        if( $raw === "" )
            return array("application-default");
        if( preg_match('/^application[ -]default$/i', $raw) )
            return array("application-default");

        if( preg_match('/^(tcp|udp)\s+(.*)$/i', $raw, $m) )
        {
            $proto = strtolower($m[1]);
            $result = array();
            foreach( preg_split('/[\s,;]+/', $m[2]) as $port )
            {
                if( $port === "" )
                    continue;
                if( isset($this->cfg['shared_service_objects'][$proto . "/" . $port]) )
                    $name = $this->cfg['shared_service_objects'][$proto . "/" . $port];
                else
                    $name = str_replace(array('{proto}', '{port}'), array($proto, $port), $this->cfg['service_name_format']);
                $services[$name] = array('proto' => $proto, 'port' => $port);
                $result[] = $name;
            }
            return $result;
        }

        return self::groupNames(self::splitList($raw));
    }

    public function generatePanoramaOp()
    {
        $s = $this->site;

        $o = array();
        $o[] = "# Panorama operational commands for " . $s['device_group'];
        $o[] = "";
        $o[] = "#--- auth key for firewall registration";
        $o[] = "request authkey add name " . $s['template'] . " count 2 lifetime 1440";
        $o[] = "request authkey list " . $s['template'];
        $o[] = "";
        $o[] = "#--- device-group hierarchy (after commit of panorama.set)";
        if( $s['parent_dg'] !== null )
            $o[] = "request move-dg " . $s['device_group'] . " new-parent-dg \"" . $s['parent_dg'] . "\"";
        else
            $o[] = "# TODO: request move-dg " . $s['device_group'] . " new-parent-dg <PARENT-DG>";
        $o[] = "";
        $o[] = "#--- Panorama GUI (not covered by CLI here)";
        $o[] = "# - commit / push: manual";
        $o[] = "# - assign firewalls to local log collector";
        $o[] = "# - device tags: MSS-Pending (automatic), ThreatPrevention (after ATP license + AV)";
        if( count($s['device_tags']) > 0 )
            $o[] = "# - application tags from Excel: " . implode(", ", $s['device_tags']);

        return implode("\n", $o) . "\n";
    }

    public function generateCSP()
    {
        $s = $this->site;
        $devices = array();
        foreach( $s['firewalls'] as $f )
        {
            $devices[] = array(
                'hostname' => $f['hostname'],
                'serial' => self::v($f, 'serial', null),
                'location' => self::v($f, 'location', null),
                'authcodes' => $f['authcodes'],
                'registered' => null,
            );
        }

        return array(
            'site' => $s['template'],
            'location_address' => $s['csp_location'],
            'country' => self::v($s, 'country', null),
            'devices' => $devices,
        );
    }

    public function generateReport()
    {
        $s = $this->site;
        $o = array();
        $o[] = "# iDMZ Onboarding: " . $s['template'];
        $o[] = "";
        $o[] = "| Feld | Wert |";
        $o[] = "|---|---|";
        $rows = array(
            'Region / Land' => self::v($s, 'region', '') . " / " . self::v($s, 'country', ''),
            'Standort' => $s['dg_description'],
            'Typ' => $s['site_type'],
            'Template' => $s['template'],
            'Template-Stack' => $s['template_stack'],
            'Device-Group' => $s['device_group'] . " (Parent: " . $s['parent_dg'] . ")",
            'Time Zone' => $s['timezone'],
            'DNS (abweichend von global)' => $s['dns'] === null ? "-" : implode(", ", $s['dns']),
            'HA Group-ID' => $s['ha_group_id'],
            'Panorama' => $s['panorama'],
            'Application-Tags' => implode(", ", $s['device_tags']),
            'Netzplan' => isset($s['network_plan']) ? $s['network_plan']['name'] : "-",
        );
        foreach( $rows as $k => $v )
            $o[] = "| $k | " . ($v === null ? "**TODO**" : $v) . " |";
        $o[] = "";
        $o[] = "## Firewalls";
        $o[] = "";
        $o[] = "| Hostname | Seriennummer | Mgmt-IP | NAT-IP | Auth-Codes |";
        $o[] = "|---|---|---|---|---|";
        foreach( $s['firewalls'] as $f )
            $o[] = "| " . $f['hostname'] . " | " . self::v($f, 'serial', '-') . " | " . $f['mgmt_ip'] . " | " . ($f['nat_ip'] ?? '-') . " | " . (count($f['authcodes']) ? implode(", ", $f['authcodes']) : "-") . " |";
        $o[] = "";
        $o[] = "## Interfaces";
        $o[] = "";
        $o[] = "| Zone | Interface | VLAN | IP |";
        $o[] = "|---|---|---|---|";
        foreach( $s['interfaces'] as $if )
            $o[] = "| " . $if['zone'] . " | " . $if['interface'] . " | " . ($if['tag'] ?? '-') . " | " . $if['ip'] . (isset($if['gateway']) ? " (GW " . $if['gateway'] . ")" : "") . " |";
        $o[] = "";
        $o[] = "## Objekte";
        $o[] = "";
        $o[] = "- SCCM: " . count($s['sccm']) . ", Functional PCs / Server: " . count($s['functional_pcs']) . ", Static Routes: " . count($s['static_routes']) . ", Policies: " . count($s['policies']);
        $o[] = "";
        $o[] = "## Warnungen / TODO";
        $o[] = "";
        if( count($this->warnings) == 0 )
            $o[] = "- keine";
        foreach( $this->warnings as $w )
            $o[] = "- " . $w;
        $o[] = "";
        $o[] = "> Zugangsdaten aus dem Excel werden in keine Ausgabedatei geschrieben.";

        return implode("\n", $o) . "\n";
    }

    public function storeApiKeys()
    {
        foreach( array(0, 1) as $i )
        {
            $host = $this->site['firewalls'][$i]['nat_ip'];
            if( $host === null || !isset($this->credentials[$i]) )
            {
                $this->warnings[] = "keymanager: nat" . ($i + 1) . "= or login missing - skipped";
                continue;
            }

            $argv2 = array("key-manager", "add=" . $host, "user=" . $this->credentials[$i]['user'], "pw=" . $this->credentials[$i]['password']);
            PH::$args = array();
            PH::$argv = array();
            $util = new KEYMANGER("key-manager", $argv2, count($argv2), __FILE__);
        }
    }

    //------------------------------------------------------------------
    // helpers
    //------------------------------------------------------------------

    private function writeFile($file, $content)
    {
        file_put_contents($file, $content);
        PH::print_stdout(" - written: " . $file);
    }

    public static function clean($value)
    {
        $value = trim(str_replace(array("\xc2\xa0"), " ", (string)$value));
        // "–" / "-" / "0" are used as empty markers in the template
        if( $value === "–" || $value === "-" || $value === "0" )
            return "";
        return $value;
    }

    public static function bool($value)
    {
        return in_array(strtolower(trim((string)$value)), array("true", "1", "yes", "ja", "x"), TRUE);
    }

    public static function isIP($value)
    {
        return filter_var(trim((string)$value), FILTER_VALIDATE_IP) !== FALSE;
    }

    public static function splitList($value)
    {
        $value = self::clean($value);
        if( $value === "" )
            return array();
        $parts = preg_split('/\s*[\n,]\s*/', $value);
        return array_values(array_filter(array_map('trim', $parts), function ($v) {
            return $v !== "";
        }));
    }

    /**
     * naming rule: address-groups start with AG_, service-groups with SG_ (AG-xyz -> AG_xyz, SG-xyz -> SG_xyz)
     */
    public static function groupName($name)
    {
        return preg_replace('/^(AG|SG)-/i', '$1_', $name);
    }

    public static function groupNames($list)
    {
        return array_map(array('IDMZ_ONBOARDING__', 'groupName'), $list);
    }

    public static function member($list)
    {
        if( count($list) == 0 )
            return "any";
        if( count($list) == 1 )
            return $list[0];
        return "[ " . implode(" ", $list) . " ]";
    }

    public static function v($arr, $key, $default)
    {
        return (isset($arr[$key]) && $arr[$key] !== "") ? $arr[$key] : $default;
    }

    public static function refRow($ref)
    {
        return (int)preg_replace('/[A-Z]+/', '', $ref);
    }

    public static function refCol($ref)
    {
        return preg_replace('/[0-9]+/', '', $ref);
    }

    function endOfScript()
    {
        if( PH::$shadow_json )
            print json_encode(PH::$JSON_OUT, JSON_PRETTY_PRINT);
    }

    public function display_error_usage_exit($msg)
    {
        if( PH::$shadow_json )
            PH::$JSON_OUT['error'] = $msg;
        else
            fwrite(STDERR, PH::boldText("\n**ERROR** ") . $msg . "\n\n");
        $this->display_usage_and_exit(TRUE);
    }

    public function display_usage_and_exit($shortMessage = FALSE)
    {
        PH::print_stdout($this->usageMsg);
        PH::print_stdout();
        foreach( $this->supportedArguments as $arg )
        {
            $text = " - " . PH::boldText($arg['niceName']);
            if( isset($arg['argDesc']) )
                $text .= '=' . $arg['argDesc'];
            if( isset($arg['shortHelp']) )
                $text .= "\n     " . $arg['shortHelp'];
            PH::print_stdout($text);
        }
        PH::print_stdout();
        exit(1);
    }
}

/**
 * minimal .xlsx reader (no external dependency) - values of the first sheet + hyperlinks
 */
class IDMZ_XlsxReader
{
    public $file;
    public $sharedStrings = array();
    public $hyperlinks = array();

    /** @var ZipArchive */
    private $zip;

    function __construct($file)
    {
        if( !class_exists('ZipArchive') )
            derr("PHP extension 'zip' is needed to read .xlsx files", null, FALSE);

        $this->file = $file;
        $this->zip = new ZipArchive();
        if( $this->zip->open($file) !== TRUE )
            derr("can not open Excel file: " . $file, null, FALSE);

        $this->loadSharedStrings();
    }

    private function xml($path)
    {
        $content = $this->zip->getFromName($path);
        if( $content === FALSE )
            return null;
        $doc = new DOMDocument();
        $doc->loadXML($content, LIBXML_NONET);
        return $doc;
    }

    private function loadSharedStrings()
    {
        $doc = $this->xml('xl/sharedStrings.xml');
        if( $doc === null )
            return;
        foreach( $doc->getElementsByTagName('si') as $si )
        {
            $text = "";
            foreach( $si->getElementsByTagName('t') as $t )
                $text .= $t->textContent;
            $this->sharedStrings[] = $text;
        }
    }

    /**
     * @return array [row][colLetter] => string
     */
    public function firstSheet()
    {
        $wb = $this->xml('xl/workbook.xml');
        $rels = $this->xml('xl/_rels/workbook.xml.rels');
        $sheetPath = 'xl/worksheets/sheet1.xml';

        if( $wb !== null && $rels !== null )
        {
            $sheet = $wb->getElementsByTagName('sheet')->item(0);
            $rid = $sheet->getAttributeNS('http://schemas.openxmlformats.org/officeDocument/2006/relationships', 'id');
            foreach( $rels->getElementsByTagName('Relationship') as $rel )
            {
                if( $rel->getAttribute('Id') === $rid )
                {
                    $target = $rel->getAttribute('Target');
                    $sheetPath = strpos($target, '/') === 0 ? ltrim($target, '/') : 'xl/' . $target;
                }
            }
        }

        $doc = $this->xml($sheetPath);
        if( $doc === null )
            derr("worksheet not found in Excel file", null, FALSE);

        $cells = array();
        foreach( $doc->getElementsByTagName('c') as $c )
        {
            $ref = $c->getAttribute('r');
            $type = $c->getAttribute('t');
            $value = "";

            if( $type === 'inlineStr' )
            {
                foreach( $c->getElementsByTagName('t') as $t )
                    $value .= $t->textContent;
            }
            else
            {
                $v = $c->getElementsByTagName('v')->item(0);
                if( $v === null )
                    continue;
                $value = $v->textContent;
                if( $type === 's' )
                    $value = isset($this->sharedStrings[(int)$value]) ? $this->sharedStrings[(int)$value] : "";
                elseif( $type === 'b' )
                    $value = $value === "1" ? "TRUE" : "FALSE";
            }

            if( $value === "" )
                continue;
            $cells[IDMZ_ONBOARDING__::refRow($ref)][IDMZ_ONBOARDING__::refCol($ref)] = $value;
        }
        ksort($cells);

        // hyperlinks
        $sheetRels = $this->xml(preg_replace('#worksheets/(sheet\d+\.xml)$#', 'worksheets/_rels/$1.rels', $sheetPath));
        $targets = array();
        if( $sheetRels !== null )
            foreach( $sheetRels->getElementsByTagName('Relationship') as $rel )
                $targets[$rel->getAttribute('Id')] = $rel->getAttribute('Target');
        foreach( $doc->getElementsByTagName('hyperlink') as $hl )
        {
            $rid = $hl->getAttributeNS('http://schemas.openxmlformats.org/officeDocument/2006/relationships', 'id');
            if( isset($targets[$rid]) )
                $this->hyperlinks[$hl->getAttribute('ref')] = $targets[$rid];
        }

        return $cells;
    }
}
