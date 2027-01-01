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
 * in=scm-export://<export folder>
 *
 * Offline variant of in=scm-api://: the SCM configuration is read from a folder written by scm_pa_export.php
 * (config/01_folders.json, config/02_snippets.json, config/folders|snippets|devices/<container>/NN_<type>.json)
 * instead of the SCM API. The JSON -> XML translation is the one of PanSCMAPIConnector (importConfig), so every
 * pan-os-php utility that works with scm-api:// works with the export. Nothing is ever sent: the result is written
 * with out=<file.xml>; scm_pa_xml_to_change.php turns the difference into a change file for scm_pa_change.php.
 *
 * Security profiles (vulnerability, virus-and-wildfire, anti-spyware, DNS security): complete from the internal UI
 * API answers of the export (config/internal/<type>.json) when present, else the public fields only.
 */
class PanSCMExportConnector extends PanSCMAPIConnector
{
    /** @var string export folder (the one holding manifest.json) */
    public $exportDir;

    /** @var array manifest.json of the export */
    public $manifest = array();

    /** @var array [kind][container][type] => file */
    private $files = array();

    public function __construct( $dir )
    {
        $dir = self::resolveDir( $dir );
        if( !is_dir($dir) || !is_file($dir . "/manifest.json") )
            derr( "scm-export://: '" . $dir . "' is no scm_pa_export.php folder (manifest.json missing)", null, FALSE );
        $this->exportDir = $dir;
        $this->manifest = json_decode(file_get_contents($dir . "/manifest.json"), TRUE);
        if( !is_array($this->manifest) )
            derr( "scm-export://: manifest.json of '" . $dir . "' is not readable", null, FALSE );
        $tsg = isset($this->manifest['tsg_id']) && is_scalar($this->manifest['tsg_id']) ? (string)$this->manifest['tsg_id'] : "export";

        parent::__construct( $tsg );

        // offline: no internal UI API lookups
        PH::$shadow_scm_no_internal_api = TRUE;

        foreach( array('folders' => 'folder', 'snippets' => 'snippet', 'devices' => 'device') as $sub => $kind )
            foreach( glob($dir . "/config/" . $sub . "/*", GLOB_ONLYDIR) as $cDir )
                foreach( glob($cDir . "/*.json") as $f )
                {
                    // NN_<type>.json / NN_<type>-pre.json / NN_<type>-post.json
                    $t = preg_replace('/^\d+_/', '', basename($f, ".json"));
                    $this->files[$kind][basename($cDir)][$t] = $f;
                }
    }

    /**
     * scm_pa_export.php writes <outdir>/<TSG>/<timestamp>/: the folder itself, <outdir>/<TSG> (newest export with a
     * config area) or <outdir> with one TSG are accepted
     */
    public static function resolveDir( $dir )
    {
        $dir = rtrim($dir, "/");
        for( $i = 0; $i < 2 && is_dir($dir) && !is_file($dir . "/manifest.json"); $i++ )
        {
            $subs = array();
            foreach( glob($dir . "/*", GLOB_ONLYDIR) as $d )
                if( is_file($d . "/manifest.json") ? is_dir($d . "/config") : count(glob($d . "/*/manifest.json")) > 0 )
                    $subs[] = $d;
            if( count($subs) == 0 )
                break;
            sort($subs);    // timestamps sort chronologically
            $dir = end($subs);
        }
        return $dir;
    }

    /** UTIL types whose SCM types together cover everything the loader knows */
    // order: referenced types first (log forwarding / zone protection profiles, tags) - the objects that refer to
    // them get their references while loading
    // zone and application (filters, groups) before every step that loads rules (tag, rule, ..): a rule naming an object
    // not loaded yet makes a placeholder of that name, and the object itself was then left out as already there
    const ALL_UTIL_TYPES = array( 'log-profile', 'zone-protection-profile', 'zone', 'application', 'tag', 'upload', 'rule', 'profile',
        'schedule', 'securityprofile', 'securityprofilegroup', 'address', 'service', 'device', 'network', 'certificate', 'authentication' );

    /**
     * the whole export into a BuckbeakConf (all containers, all types the loader knows) - e.g. as the original for
     * scm_pa_xml_to_change.php. $utilTypes: restrict to these UTIL types.
     * @return string[] loaded containers
     */
    public function loadAll( BuckbeakConf $pan, $utilTypes = null )
    {
        $folders = PanSCMAPIConnector::$folderArray;
        $folders = array_merge( $folders, $this->getSnippetsavailable($pan) );
        $folders = array_merge( $folders, $this->getFolderavailable($pan) );
        // objects of the owner "predefined", the snippet list of the tenant does not name their snippet
        if( isset( $this->files['snippet']['predefined'] ) && $pan->findSnippet( 'predefined-snippet' ) === null )
        {
            $pan->createSnippet( 'predefined-snippet' )->setPredefined( true );
            $folders[] = 'predefined-snippet';
        }
        $folders = array_values(array_unique($folders));
        // parents and attached snippets before a folder (PanSCMAPIConnector::loadOrder)
        // without it a profile group / decryption rule did not find 'best-practice'
        SCMCommon::attachPredefinedSnippet( $pan );
        $pan->variablesNotLoaded = !$this->hasType( 'variables' );
        $folders = PanSCMAPIConnector::loadOrder( $pan, $folders );
        $loaded = array();
        foreach( $folders as $folder )
        {
            if( $folder === "Shared" )
                $sub = $pan->findContainer("Prisma Access");
            else
            {
                $sub = $pan->findContainer($folder);
                if( $sub === null )
                    $sub = $pan->findSnippet($folder);
                if( $sub === null )
                    $sub = $pan->findDeviceCloud($folder);
                if( $sub === null )
                    $sub = $pan->findDeviceOnPrem($folder);
            }
            if( $sub === null )
                continue;
            // the zones are loaded before the objects (see ALL_UTIL_TYPES): without the rules type=zone loads on its own
            $this->zoneTypeWithRules = FALSE;
            try
            {
                foreach( $utilTypes === null ? self::ALL_UTIL_TYPES : $utilTypes as $ut )
                    $this->loadSCMConfig( $folder, $sub, $ut );
            }
            finally
            {
                $this->zoneTypeWithRules = TRUE;
            }
            // one entry per container (the static folder list and the folder answer overlap)
            $loaded[get_class($sub) . "|" . $sub->name()] = $sub->name();
        }
        // the names the snippets use of 'All' and of the snippets attached to 'All' (as a configuration file is loaded)
        SCMCommon::resolveSnippetReferences( $pan );
        $this->reportUnresolvedMembers();
        VariableUses::bind( $pan );
        return array_values($loaded);
    }

    /**
     * what of the export arrived in the loaded configuration: per type the objects of the export (config/folders,
     * config/snippets, config/devices) and how many of them the XML holds - found by their SCM id (@uuid), else by name
     * at the place of the type (variables, network objects). Not counted: predefined objects, the places of snippets in
     * a rule list. Types without objects in the export are left out.
     * @return array type => ['exported' => n, 'loaded' => n, 'read' => bool (the loader reads this type), 'missing' => [location/name, …]]
     */
    public function coverage( BuckbeakConf $pan ): array
    {
        $ids = array();
        $xp = new DOMXPath( $pan->xmldoc );
        foreach( $xp->query( '//entry/@uuid' ) as $a )
            $ids[$a->nodeValue] = TRUE;
        $nameHere = function( $location, array $path, $name ) {
            if( !is_object( $location ) || !isset( $location->xmlroot ) || !$location->xmlroot instanceof DOMElement )
                return FALSE;
            $node = $location->xmlroot;
            foreach( $path as $tag )
                if( ( $node = DH::findFirstElement( $tag, $node ) ) === FALSE )
                    return FALSE;
            return DH::findFirstElementByNameAttr( 'entry', $name, $node ) !== null;
        };

        $types = array();
        foreach( $this->files as $kind => $containers )
            foreach( $containers as $dirName => $files )
            {
                $location = null;
                foreach( $files as $key => $file )
                {
                    $type = preg_replace( '/-rules-(pre|post)$/', '-rules', $key );
                    $r = $this->readFile( $file );
                    if( $r === null )
                        continue;
                    // ( the copies of an inherited object are no objects of this folder / firewall )
                    $r['data'] = SCMInheritedObjects::ofExport( $this->exportDir, substr( $file, strlen( $this->exportDir ) + 1 ), $r['data'] );
                    foreach( $r['data'] as $o )
                    {
                        if( !is_array( $o ) )
                            continue;
                        if( ( $o['folder'] ?? null ) === 'predefined' || in_array( $o['snippet'] ?? null, array( 'predefined', 'predefined-snippet' ), TRUE ) )
                            continue;
                        $isRule = strpos( $type, '-rules' ) !== FALSE;
                        if( $isRule && self::isSnippetPlace( $o ) )
                            continue;
                        $name = isset( $o['name'] ) && is_scalar( $o['name'] ) ? (string)$o['name'] : '';
                        $owner = $dirName;
                        foreach( array( 'device', 'folder', 'snippet' ) as $ownerKey )
                            if( isset( $o[$ownerKey] ) && is_string( $o[$ownerKey] ) )
                                $owner = $o[$ownerKey];
                        if( $location === null )
                        {
                            $n = self::OWNER_ALIASES[$owner] ?? $owner;
                            foreach( $kind === 'snippet' ? array( 'findSnippet' ) : array( 'findContainer', 'findDeviceCloud', 'findDeviceOnPrem' ) as $m )
                                if( $location === null )
                                    $location = $pan->$m( $n );
                        }
                        if( !isset( $types[$type] ) )
                            $types[$type] = array( 'exported' => 0, 'loaded' => 0, 'read' => isset( $this->typesRead[$type] ), 'missing' => array() );
                        $types[$type]['exported']++;

                        $there = isset( $o['id'] ) && is_scalar( $o['id'] ) && isset( $ids[(string)$o['id']] );
                        if( !$there && $type === 'variables' )
                            $there = $nameHere( $location, array( 'variable' ), $name );
                        elseif( !$there && isset( self::NETWORK_XML_TYPES[$type] ) && $location !== null && isset( $location->xmlroot ) )
                        {
                            $network = SCMCommon::networkNode( $location->xmlroot );
                            if( is_object( $network ) && preg_match( '/^(layer[23])-subinterfaces$/', $type, $m ) )
                            {
                                foreach( $xp->query( 'interface/*/entry/' . $m[1] . '/units/entry', $network ) as $e )
                                    $there = $there || $e->getAttribute( 'name' ) === $name;
                            }
                            else
                                $there = is_object( $network ) && $nameHere( (object)array( 'xmlroot' => $network ), self::NETWORK_XML_TYPES[$type], $name );
                        }
                        elseif( !$there && isset( self::LOCATION_XML_TYPES[$type] ) )
                            $there = $nameHere( $location, array( self::LOCATION_XML_TYPES[$type] ), $name );
                        elseif( !$there && in_array( $type, self::DEVICE_SETTINGS_TYPES, TRUE ) && $location !== null && isset( $location->xmlroot ) )
                        {
                            $settings = DH::findFirstElement( 'device-settings', $location->xmlroot );
                            $there = $settings !== FALSE && DH::findFirstElement( $type, $settings ) !== FALSE;
                        }
                        if( $there )
                            $types[$type]['loaded']++;
                        else
                            $types[$type]['missing'][] = $owner . ( $name !== '' ? "/" . $name : "" );
                    }
                }
            }
        ksort( $types );
        return $types;
    }

    /** prints coverage(): the types that are not (or not completely) in the XML, then the number of complete ones */
    public static function printCoverage( array $types, int $maxNames = 5 ): void
    {
        $complete = 0;
        PH::print_stdout( " - objects of the export in the XML (type: in the XML / in the export):" );
        foreach( $types as $type => $t )
        {
            if( $t['loaded'] === $t['exported'] )
            {
                $complete++;
                continue;
            }
            $line = "     x " . $type . ": " . $t['loaded'] . " / " . $t['exported'];
            if( !$t['read'] )
                $line .= " - type not converted";
            else
                $line .= " - missing: " . implode( ", ", array_slice( $t['missing'], 0, $maxNames ) )
                    . ( count( $t['missing'] ) > $maxNames ? ", … (+" . ( count( $t['missing'] ) - $maxNames ) . ")" : "" );
            PH::print_stdout( $line );
        }
        PH::print_stdout( "     " . $complete . " type(s) complete, " . ( count( $types ) - $complete ) . " type(s) not or not completely in the XML" );
    }

    /** @var array type => TRUE: the types the loader asked for */
    private $typesRead = array();

    /** @var array type => uuid => internal UI API entry (config/internal/<type>.json), FALSE = not in the export */
    private $internalEntries = array();

    /**
     * security profiles: complete entry of the internal UI API from the export (config/internal/<type>.json, written
     * by scm_pa_export.php) - decoder, inline ML, inline cloud analysis, rule action default, advanced DNS; matched
     * by @uuid = id, independent of the folder being loaded (snippet profiles as well). Without the file: public
     * fields only.
     */
    protected function SCM_API_internal_profile_lookup( $type, $uuid )
    {
        $index = $this->internalIndex( $type );
        return ( $index !== FALSE && isset($index[$uuid]) ) ? $index[$uuid] : null;
    }

    /** @return array|false uuid => entry, FALSE: the export has no internal answer of this type */
    public function internalIndex( $type )
    {
        if( !array_key_exists($type, $this->internalEntries) )
        {
            $this->internalEntries[$type] = FALSE;
            $f = $this->exportDir . "/config/internal/" . $type . ".json";
            if( isset(self::INTERNAL_PROFILE_TYPES[$type]) && is_file($f) )
            {
                $j = json_decode(file_get_contents($f), TRUE);
                if( is_array($j) && isset($j['data']) && is_array($j['data']) )
                {
                    $this->internalEntries[$type] = array();
                    foreach( $j['data'] as $e )
                        if( is_array($e) && isset($e['@uuid']) )
                            $this->internalEntries[$type][$e['@uuid']] = $e;
                }
            }
        }
        return $this->internalEntries[$type];
    }

    /** export folders do not need credentials */
    public function findOrCreateConnectorFromHost( $TSGid )
    {
        return $this;
    }

    public function getAccessToken()
    {
        derr( "scm-export:// works offline - no SCM API access", null, FALSE );
    }

    /** does the export hold a file of this type (config-types= of the export can leave it out) */
    public function hasType( string $type ): bool
    {
        foreach( $this->files as $containers )
            foreach( $containers as $files )
                if( isset( $files[$type] ) )
                    return TRUE;
        foreach( (array)( $this->manifest['endpoints'] ?? array() ) as $e )
            if( is_array( $e ) && ( $e['area'] ?? '' ) === 'config' && ( $e['name'] ?? '' ) === $type )
                return TRUE;
        return FALSE;
    }

    /** custom applications (config-heavy-types=applications of the export): read from the files, no request with the whole catalog */
    function getTypeArray( $utilType, $ruleType = "security" )
    {
        $types = parent::getTypeArray( $utilType, $ruleType );
        $i = array_search( 'application-filters', $types, TRUE );
        if( $utilType == 'rule' && $i !== FALSE && !in_array( 'applications', $types, TRUE ) && $this->hasType( 'applications' ) )
            array_splice( $types, $i, 0, array( 'applications' ) );
        return $types;
    }

    private function readFile( $file, $needsName = FALSE )
    {
        // a file of the export that is no file, is empty or is no JSON list of entries is said once and read as "no
        // entries" ( before: PHP warnings and errors at the first use of an entry )
        $short = substr( $file, strlen( $this->exportDir ) + 1 );
        if( !is_file($file) )
        {
            if( file_exists($file) )
                mwarning( "scm-export://: '" . $short . "' is no file - ignored", null, FALSE );
            return null;
        }
        $text = (string)file_get_contents($file);
        if( strncmp($text, "\xEF\xBB\xBF", 3) === 0 )
            $text = substr($text, 3);
        $json = json_decode($text, TRUE);
        if( !is_array($json) || !isset($json['data']) || !is_array($json['data']) || ( count($json['data']) > 0 && !array_is_list($json['data']) ) )
        {
            // ( the record of an endpoint that did not answer - status error / unavailable, data null: the export says so
            //   itself in its manifest and checklist, no warning per file )
            $notAnswered = is_array($json) && !isset($json['data']) && isset($json['status']) && is_string($json['status']) && $json['status'] !== 'ok';
            if( !$notAnswered && ( !is_array($json) || array_key_exists('data', $json) ) )
                mwarning( "scm-export://: '" . $short . "' is no JSON with a list 'data' - ignored", null, FALSE );
            return null;
        }
        // ( the entries themselves are checked where they are used: PanSCMAPIConnector::cleanEntries() )
        $data = $needsName ? self::cleanEntries( $json['data'], $short, TRUE ) : $json['data'];
        return array( 'data' => $data, 'total' => count($data), 'limit' => count($data) + 1, 'offset' => 0 );    }

    /** folders / snippets of the export */
    function getResourceSetup( $type = null, $foldertype = "folder", $folderName = null, $limit = 200, $prePost = "pre", $offset = 0, $runtime = 1 )
    {
        $map = array( 'folders' => '01_folders.json', 'snippets' => '02_snippets.json', 'devices' => '03_devices.json' );
        if( !isset($map[$type]) || !is_file($this->exportDir . "/config/" . $map[$type]) )
            return array( 'data' => array() );
        $r = $this->readFile( $this->exportDir . "/config/" . $map[$type], TRUE );
        return $r === null ? array( 'data' => array() ) : $r;
    }

    /** the folders of the tenant, which Prisma Access deployments are set up, model and version of the firewalls, as far as the export says it */
    public function getFolderavailable( BuckbeakConf $pan )
    {
        $folders = parent::getFolderavailable( $pan );
        foreach( $this->deploymentStates() as $name => $deployed )
            if( ( $cloud = $pan->findDeviceCloud( $name ) ) !== null )
                SCMCommon::setDeployed( $cloud, $deployed );
        // config/03_devices.json: optional in an export, and an entry of it may have no name (the serial number counts)
        $file = $this->exportDir . '/config/03_devices.json';
        $firewalls = array();
        foreach( $pan->getDeviceOnPrems() as $firewall )
            $firewalls[$firewall->name()] = $firewall;
        foreach( is_file( $file ) ? ( $this->readFile( $file )['data'] ?? array() ) : array() as $device )
        {
            // the folder of a firewall is named after its serial number
            $serial = is_array( $device ) ? ( $device['serial_number'] ?? $device['name'] ?? null ) : null;
            $firewall = is_string( $serial ) ? ( $firewalls[$serial] ?? null ) : null;
            if( $firewall === null )
                continue;
            SCMCommon::setFirewallFacts( $firewall, $device );
            if( SCMCommon::displayName( $firewall ) === null )
                SCMCommon::setDisplayName( $firewall, $device['display_name'] ?? null );
        }
        return $folders;
    }

    /**
     * which Prisma Access deployments of the tenant are set up - from the Prisma Access areas of the export or its deployment-state. An area that
     * was not exported or an endpoint that did not answer (or not completely) says nothing: null, never "not set up"
     *  - Remote Networks, Service Connections, Mobile Users Explicit Proxy: there is an entry (the crypto profiles, … of
     *    the area are there without one)
     *  - Mobile Users: enabled and with a portal
     *  - Colo Connect: no API says that it is set up; not set up when the configuration API does not know its folder
     * @return array name of the deployment => bool|null
     */
    public function deploymentStates(): array
    {
        $has = function( $area, $endpoint ) {
            $data = $this->areaData( $area, $endpoint );
            return $data === null ? null : count( $data ) > 0;
        };

        $enable = $this->areaData( 'mobile-users', 'mobile-agent-enable' );
        $enabled = is_bool( $enable[0]['enabled'] ?? null ) ? $enable[0]['enabled'] : null;
        $portal = $this->areaData( 'mobile-users', 'mobile-agent-infrastructure-settings' );
        if( $portal !== null )
            $portal = count( array_filter( $portal, function( $e ) { return !empty( $e['name'] ) || !empty( $e['portal_hostname'] ); } ) ) > 0;

        $without = $this->manifest['config']['folders_without_configuration'] ?? null;
        return array(
            'Mobile Users' => $enabled === FALSE || $portal === FALSE ? FALSE : ( $enabled === TRUE && $portal === TRUE ? TRUE : null ),
            'Mobile Users Explicit Proxy' => $has( 'explicit-proxy', 'ep-settings' ),
            'Remote Networks' => $has( 'remote-networks', 'remote-networks' ),
            'Service Connections' => $has( 'service-connections', 'service-connections' ),
            'Colo Connect' => is_array( $without ) && in_array( 'Colo Connect', $without, TRUE ) ? FALSE : null,
        );
    }

    /**
     * the entries of an endpoint of a Prisma Access area ( a single object: a list of one ); null: not exported, no (complete)
     * answer. An area that was not exported: what type=scm-export deployment-state read of it ( folder deployment-state/ )
     */
    private function areaData( string $area, string $endpoint ): ?array
    {
        if( $area !== 'deployment-state' && count( glob( $this->exportDir . '/' . $area . '/[0-9][0-9]_' . $endpoint . '.json' ) ?: array() ) === 0 )
            return $this->areaData( 'deployment-state', $endpoint );
        // NN_<endpoint>.json
        $file = glob( $this->exportDir . '/' . $area . '/[0-9][0-9]_' . $endpoint . '.json' )[0] ?? null;
        $json = $file !== null && is_file( $file ) ? json_decode( (string)file_get_contents( $file ), TRUE ) : null;
        if( !is_array( $json ) || ( $json['status'] ?? null ) !== 'ok' || !is_array( $json['data'] ?? null ) )
            return null;
        foreach( is_array( $this->manifest['endpoints'] ?? null ) ? $this->manifest['endpoints'] : array() as $e )
            if( is_array( $e ) && ( $e['area'] ?? null ) === $area && ( $e['name'] ?? null ) === $endpoint && isset( $e['incomplete'] ) )
                return null;
        $data = $json['data'];
        if( count( $data ) > 0 && !array_is_list( $data ) )
            $data = array( $data );
        return array_values( array_filter( $data, function( $e ) { return is_array( $e ) && count( $e ) > 0; } ) );
    }

    /** the folder name of a container as scm_pa_export.php writes it (SCMPrismaAccessExport::slug: "Prisma Access" -> "Prisma_Access") */
    public static function slug( $name )
    {
        $slug = preg_replace( '/[^A-Za-z0-9._-]+/', '_', (string)$name );
        return trim( $slug, "_" ) === "" ? "_" : $slug;
    }

    /** legacy owner names the API returns in the objects of a folder (SCMPrismaAccessExport::OWNER_ALIASES) */
    const OWNER_ALIASES = array( 'Shared' => 'Prisma Access' );

    /** objects of one type and container from the export */
    function getResource( $type = null, $foldertype = "folder", $folderName = null, $limit = 200, $prePost = "pre", $offset = 0, $runtime = 1 )
    {
        if( $type === null || $folderName === null )
            return null;
        $this->typesRead[$type] = TRUE;
        $kind = $foldertype == "snippet" ? "snippet" : ( $foldertype == "device" ? "device" : "folder" );
        $key = strpos($type, "-rules") !== FALSE ? $type . "-" . $prePost : $type;
        // the export writes every folder (also the cloud folders Mobile Users, Remote Networks, Service Connections -
        // loaded as DeviceCloud) below config/folders/, with the name as slug ("Prisma Access" -> "Prisma_Access")
        $file = null;
        foreach( array_unique( $kind == "device" ? array( "device", "folder" ) : array( $kind ) ) as $k )
            foreach( array_unique( array( $folderName, self::slug($folderName) ) ) as $n )
                if( $file === null && isset($this->files[$k][$n]) )
                {
                    if( isset($this->files[$k][$n][$key]) )
                        $file = $this->files[$k][$n][$key];
                    // rule files without pre / post split (snippet rules)
                    elseif( strpos($type, "-rules") !== FALSE && $prePost == "pre" && isset($this->files[$k][$n][$type]) )
                        $file = $this->files[$k][$n][$type];
                }
        // the owner "predefined" of the API is the snippet predefined-snippet; its own query answers without these objects
        $more = $kind == 'snippet' && $folderName === 'predefined-snippet' ? ( $this->files['snippet']['predefined'][$key] ?? null ) : null;
        if( $file === null && $more === null )
            return null;
        PH::print_stdout( "       - " . $type . ( strpos($type, "-rules") !== FALSE ? " (" . $prePost . ")" : "" ) . " - " . $foldertype . " - " . $folderName . " [export]" );
        $r = $file !== null ? $this->readFile( $file ) : null;
        // an older export: without the copies of what is inherited
        if( $r !== null )
            $r['data'] = SCMInheritedObjects::ofExport( $this->exportDir, substr( $file, strlen( $this->exportDir ) + 1 ), $r['data'] );
        if( $more !== null && ( $m = $this->readFile( $more ) ) !== null )
        {
            $data = $r !== null ? $r['data'] : array();
            $ids = array_flip( array_filter( array_column( $data, 'id' ), 'is_scalar' ) );
            foreach( $m['data'] as $o )
                if( is_array( $o ) && !( isset( $o['id'] ) && is_scalar( $o['id'] ) && isset( $ids[$o['id']] ) ) )
                    $data[] = $o;
            $r = array( 'data' => $data, 'total' => count( $data ), 'limit' => count( $data ) + 1, 'offset' => 0 );
        }
        // objects of the folder "Prisma Access" carry the former owner name "Shared": they belong to this folder
        if( $r !== null )
            foreach( $r['data'] as $i => $e )
                if( is_array($e) && isset($e['folder']) && is_string($e['folder']) && isset(self::OWNER_ALIASES[$e['folder']]) && self::OWNER_ALIASES[$e['folder']] === $folderName )
                    $r['data'][$i]['folder'] = $folderName;
        return $r;
    }

    function getNetworkResource( $type = "zones", $foldertype = "folder", $folderName = "Prisma Access", $limit = 200, $prePost = "pre", $offset = 0, $runtime = 1 )
    {
        return $this->getResource( $type, $foldertype, $folderName, $limit, $prePost, $offset, $runtime );
    }

    function getResourceURL( $url_config, $type = null, $foldertype = "folder", $folder = null, $limit = 200, $prePost = "pre", $offset = 0, $runtime = 1 )
    {
        return $this->getResource( $type, $foldertype, $folder, $limit, $prePost, $offset, $runtime );
    }

    function curl_request_SCM( $url )
    {
        derr( "scm-export:// works offline - no SCM API request (" . $url . ")", null, FALSE );
    }

    public function sendSCMAPIRequest( $requestMethod, $url, $body = false, $exitOnError = TRUE, array $extraHeaders = array() )
    {
        derr( "scm-export:// works offline - nothing is sent (" . $requestMethod . " " . $url . "); write the result with out= and use scm_pa_xml_to_change.php", null, FALSE );
    }

    public function sendCreateRequest( $element )
    {
        $this->sendSCMAPIRequest( "POST", "(create)" );
    }

    public function sendPUTRequest( $element )
    {
        $this->sendSCMAPIRequest( "PUT", "(update)" );
    }

    public function sendDELETERequest( $object )
    {
        $this->sendSCMAPIRequest( "DELETE", "(delete)" );
    }
}
