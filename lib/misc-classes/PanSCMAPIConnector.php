<?php

//Todo: swaschkut 20250117:
//check new Strata Cloud Manager adjusted part:
//https://pan.dev/scm/docs/release-notes/november2024/

//access policy:
//https://pan.dev/scm/api/iam/post-iam-v-1-access-policies/

class PanSCMAPIConnector
{
    /**
     * a text field of an SCM object (description, …) as a string: a string as it is; a list of strings / numbers (SCM
     * sends some descriptions as an array) - its lines joined with a line break; anything else - null (not taken)
     */
    public static function scmText( $value )
    {
        if( is_string( $value ) )
            return $value;
        if( is_int( $value ) || is_float( $value ) )
            return (string)$value;
        if( is_array( $value ) )
        {
            $lines = array();
            foreach( $value as $v )
            {
                if( is_string( $v ) || is_int( $v ) || is_float( $v ) )
                    $lines[] = (string)$v;
                elseif( $v !== null )
                    return null;
            }
            return implode( "\n", $lines );
        }
        return null;
    }

    public $name = 'connector';

    /** @var string */
    public $apikey;
    /** @var string */
    public $apihost;

    /** @var string */
    public $client_id;
    /** @var string */
    public $client_secret;
    /** @var string */
    public $scope;

    public $access_token = null;
    public $access_token_timeout = 600; //seconds
    public $access_token_refreshed_time = null;

    /** @var bool */
    public $showApiCalls = FALSE;

    public $global_limit = 10000; // default 200


    private $_curl_handle = null;
    private $_curl_count = 0;

    private $loadedSnippets = array();

    /**
     * internal UI API (used by the SCM web UI, accepts the service account token): the public API does not return
     * all sections of some security profiles (vulnerability: mica-engine-vulnerability-enabled; WildFire / AV:
     * decoder, mlav-engine-filebased-enabled, mica-engine-wildfire-rules; rule action "default" as []) - these
     * types are taken from the internal API, which returns the PAN-OS XML structure as JSON
     */
    const UI_API_HOST_DEFAULT = 'paas-3.prod.eu.panorama.paloaltonetworks.com';
    const INTERNAL_PROFILE_TYPES = array(
        'vulnerability-protection-profiles' => 'VulnerabilityProtectionSecurityProfiles',
        'wildfire-anti-virus-profiles' => 'WildFireAndAntivirusSecurityProfiles',
        'anti-spyware-profiles' => 'AntiSpywareSecurityProfiles',
        'dns-security-profiles' => 'DnsSecurityProfiles',
    );
    /** protocols of the antivirus decoder (enforcement actions) of a virus-and-wildfire-analysis profile */
    const SCM_AV_DECODERS = array( 'ftp', 'http', 'http2', 'imap', 'pop3', 'smb', 'smtp' );
    /** @var array type => folder|type => uuid => internal entry | FALSE (not available) */
    private $internalProfileCache = array();
    /** @var array|null folder / snippet used for internal lookups: array( name, type container|cloud|snippet ) */
    private $internalLookupFolder = null;
    private $internalApiWarned = false;


    /**
     * @var PanAPIConnector[]
     */
    static public $savedConnectors = array();
    static public $projectfolder = "";
    static private $keyStoreFileName = '.panconfkeystore';
    static private $keyStoreInitialized = FALSE;

    private $utilType = null;
    private $utilAction = "";

    public $url_token = "https://auth.apps.paloaltonetworks.com/oauth2/access_token";

    //FAWKES - Prisma Access Configuration
    #public $url_api = "https://api.sase.paloaltonetworks.com";
    //Strata Cloud Manager
    public $url_api = "https://api.strata.paloaltonetworks.com";
    /** the tenancy service (tenant service groups: list_children) */
    public $url_tenancy = "https://api.sase.paloaltonetworks.com";
    /** the TSG whose service account is used, when it is not the TSG of the connector (a parent tenant) */
    public $accountOfTsg = null;


    /**
     * The order in which the folders / snippets of a tenant are loaded: a folder after the snippets attached to it
     * and after its parent folder (and that one's snippets, up to 'All'). Each folder is loaded with its objects and
     * rules in one go; a rule or group that refers to an object of a parent folder not loaded yet got a placeholder
     * of that name in its own folder, which then hid the real object (empty service_resolved_sum / src_resolved_sum of
     * exportToHtml / exportToExcel, rules of a child folder listed before its parent in /config/setup/v1/folders).
     * With $withAncestors the parents / snippets of the given containers are added (location=<folder>: its objects
     * come from there as well).
     *
     * @param string[] $names container names as the loaders use them ('Shared' = 'Prisma Access')
     * @return string[]
     */
    public static function loadOrder( BuckbeakConf $pan, array $names, $withAncestors = FALSE )
    {
        $find = function( $name ) use ( $pan ) {
            if( $name === "Shared" )
                return $pan->findContainer( "Prisma Access" );
            foreach( array( 'findContainer', 'findSnippet', 'findDeviceCloud', 'findDeviceOnPrem' ) as $m )
            {
                $o = $pan->$m( $name );
                if( $o !== null )
                    return $o;
            }
            return null;
        };
        $nameOf = array();      // object id => the name the list uses for it
        $subs = array();
        foreach( $names as $name )
        {
            $o = $find( $name );
            if( $o !== null && !isset( $nameOf[spl_object_id( $o )] ) )
                $nameOf[spl_object_id( $o )] = $name;
            $subs[] = array( $name, $o );
        }
        $out = array();
        $done = array();
        $predefined = function( $o, $name ) { return $name === 'predefined-snippet' || ( $o instanceof Snippet && $o->isPredefined() ); };
        $visit = function( $o, $name, $depth ) use ( &$visit, &$out, &$done, &$nameOf, $withAncestors, $predefined ) {
            $id = spl_object_id( $o );
            if( isset( $done[$id] ) || $depth > 50 )
                return;
            $done[$id] = TRUE;
            $before = array();
            if( method_exists( $o, 'getAttachedSnippets' ) )
                foreach( (array)$o->getAttachedSnippets() as $s )
                    if( is_object( $s ) )
                        $before[] = $s;
            // 'All' is the parent of every snippet; the predefined objects name nothing of it, and with it the snippets
            // attached to 'All' would come first
            if( !$predefined( $o, $name ) && isset( $o->parentContainer ) && is_object( $o->parentContainer ) )
                $before[] = $o->parentContainer;
            foreach( $before as $b )
                if( $withAncestors || isset( $nameOf[spl_object_id( $b )] ) )
                    $visit( $b, $nameOf[spl_object_id( $b )] ?? $b->name(), $depth + 1 );
            $out[] = $name;
        };
        // the predefined objects first: profile groups and rules everywhere name them (e.g. the profiles 'best-practice')
        foreach( $subs as list( $name, $o ) )
            if( $o !== null && $name === 'predefined-snippet' )
                $visit( $o, $name, 0 );
        // then the other predefined snippets: a list of them can stand for one of 'predefined-snippet' (scm-overrides)
        foreach( $subs as list( $name, $o ) )
            if( $o !== null && $predefined( $o, $name ) )
                $visit( $o, $name, 0 );
        foreach( $subs as list( $name, $o ) )
        {
            if( $o === null )
            {
                // not a container of the configuration (reported by the caller)
                if( !in_array( $name, $out, TRUE ) )
                    $out[] = $name;
                continue;
            }
            $visit( $o, $nameOf[spl_object_id( $o )], 0 );
        }
        return $out;
    }

    static public $folderArray = array(
        "All",
        "Prisma Access",
        "Mobile Users",
        "Remote Networks",
        "Service Connections",
        "Mobile Users Container",
        "Mobile Users Explicit Proxy"
    );

    private $typeArray = array();

    /**
     * @param string $host
     * @param string $key
     * @param string $type can be 'panos' 'panorama' or 'panos-via-panorama'
     * @param integer $port
     * @param string|null $serial
     */
    public function __construct($host, $key = null, $type = 'panos', $serial = null, $port = 443)
    {
        #$this->setType($type, $serial);

        $this->apikey = $key;
        $this->apihost = $host;

        $this->scope = "tsg_id:" . $host;
        if( $key != null )
        {
            $test = explode("%", $key);
            $this->client_id = $test[0];
            $this->client_secret = $test[1];
        }
        if( PH::$saseQAapi )
        {
            $this->url_token = "https://auth.qa.appsvc.paloaltonetworks.com/am/oauth2/access_token";
            $this->url_api = "https://qa.api.sase.paloaltonetworks.com";
            $this->url_tenancy = "https://qa.api.sase.paloaltonetworks.com";
        }
    }

    public function getFolderavailable( BuckbeakConf $pan)
    {
        $url_config = "/config/setup/v1/folders";

        //$limit and $offset are running into 'Access denied
        #$responseArray = $this->getResourceURL( $url_config);
        $responseArray = $this->getResourceSetup( "folders" );


        $folderNameArray = array();
        $pendingContainers = array();
        $deviceArray = array();

        if( !isset($responseArray['data']) || !is_array($responseArray['data']) )
            return $folderNameArray;

        foreach( self::cleanEntries( $responseArray['data'], 'folders / snippets / devices' ) as $folder )
        {
            $folderNameArray[] = $folder['name'];

            // entries without 'type' (seen in exports): a device has a serial number, everything else is a folder
            if( !isset($folder['type']) || $folder['type'] === null || $folder['type'] === '' )
                $folder['type'] = isset($folder['serial_number']) ? 'on-prem' : 'container';

            $display_more = false;
            if( $this->showApiCalls && $display_more )
            {
                print "name: " . $folder['name'] . "\n";
                print "parent: " . $folder['parent'] . "\n";
                print "id: " . $folder['id'] . "\n";
                if( isset( $folder['display_name'] ) )
                    print "display_name: " . $folder['display_name'] . "\n";
                print "type: " . $folder['type'] . "\n";
                print_r($folder);
                PH::print_stdout("-----------");
            }

            $parent = !empty($folder['parent']) ? $folder['parent'] : null;

            if( $parent == "ngfw-shared" && $pan->findContainer( "ngfw-shared" ) === null )
                $pan->createContainer( "ngfw-shared", "All" );

            $tmpArray = array();
            $tmpArray['folder'] = $folder;
            $tmpArray['parent'] = $parent;

            if( $folder['type'] == "container" )
                $pendingContainers[] = $tmpArray;
            elseif( $folder['type'] == "cloud" || $folder['type'] == "on-prem" )
            {
                /*
                on-prem example:
                    [display_name] => RSNISFIRE01
                    [id] => b6a795ac-9ad2-4b9a-96b8-449b58b85afa
                    [model] => PA-440
                    [name] => 021209061525
                    [parent] => ZTP_LandingFolder
                    [serial_number] => 021209061525
                    [type] => on-prem
                 */
                $deviceArray[] = $tmpArray;
            }
            //todo: swaschkut 20260125 - any other type????
        }

        //containers: a parent must exist before its child is created;
        //repeat until nothing changes, which covers any folder depth and any response order
        do
        {
            $progress = FALSE;
            $stillPending = array();
            foreach( $pendingContainers as $pending )
            {
                $parent = $pending['parent'];
                if( $parent === null || $pan->findContainer( $parent ) !== null )
                {
                    $this->Connector_setupContainer( $pan, $pending['folder'], $parent );
                    $progress = TRUE;
                }
                else
                    $stillPending[] = $pending;
            }
            $pendingContainers = $stillPending;
        }
        while( $progress && count($pendingContainers) > 0 );

        //parent not part of the response - create anyway, createContainer() reports the missing parent
        foreach( $pendingContainers as $pending )
            $this->Connector_setupContainer( $pan, $pending['folder'], $pending['parent'] );

        //devices last, so that their parent containers exist
        foreach( $deviceArray as $device )
        {
            $folder = $device['folder'];
            $parent = $device['parent'];

            if( $folder['type'] == "on-prem" )
            {
                $sub = $pan->findDeviceOnPrem( $folder['name'] );
                if( $sub === null )
                    $sub = $pan->createDeviceOnPrem( $folder['name'], $parent );
            }
            else
            {
                $sub = $pan->findDeviceCloud( $folder['name'] );
                if( $sub === null )
                    $sub = $pan->createDeviceCloud( $folder['name'], $parent );
            }
            $sub->setSaseID(isset($folder['id']) ? $folder['id'] : null);
            SCMCommon::setDisplayName( $sub, $folder['display_name'] ?? null );
            // the folder list says the model, the version is in the device list only (an export has it)
            if( $folder['type'] == "on-prem" )
                SCMCommon::setFirewallFacts( $sub, $folder );

            $this->Connector_addSnippet($pan, $sub, $folder);
        }

        return $folderNameArray;
    }

    private function Connector_setupContainer( BuckbeakConf $pan, $folder, $parent )
    {
        $sub = $pan->findContainer( $folder['name'] );
        if( $sub === null )
        {
            if( $parent === null )
                $sub = $pan->createContainer( $folder['name'] );
            else
                $sub = $pan->createContainer( $folder['name'], $parent );
        }
        $sub->setSaseID(isset($folder['id']) ? $folder['id'] : null);
            SCMCommon::setDisplayName( $sub, $folder['display_name'] ?? null );

        $this->Connector_addSnippet($pan, $sub, $folder);

        return $sub;
    }

    public function Connector_addSnippet($pan, $sub, $folder)
    {
        if( !isset($folder['snippets']) || !is_array($folder['snippets']) )
            return;

        foreach( self::entryList( $folder, 'snippets' ) as $snippetName )
        {
            $snippet = $pan->findSnippet( $snippetName );
            if( $snippet === null )
            {
                mwarning( "SCM: snippet '".$snippetName."' attached to '".$folder['name']."' not found in /config/setup/v1/snippets", null, FALSE );
                continue;
            }

            /** @var Container|DeviceCloud|DeviceOnPrem $sub */
            if( !isset($sub->attachedSnippets[$snippet->name()]) )
                $sub->addSnippet( $snippet );
        }
    }

    /**
     * snippets of Palo Alto Networks with the type "readonly" instead of "predefined" in the snippet list. By name, not
     * every "readonly" one: a snippet the tenant got from somewhere else (own rules, not predefined) has that type as well
     */
    const READONLY_PREDEFINED_SNIPPETS = array( 'Auto-VPN-Default-Snippet', 'hip-default' );

    public function getSnippetsavailable( BuckbeakConf $pan)
    {
        $url_config = "/config/setup/v1/snippets";

        //$limit and $offset are running into 'Access denied
        #$responseArray = $this->getResourceURL( $url_config);
        $responseArray = $this->getResourceSetup( "snippets" );

        $folderNameArray = array();

        if( !isset($responseArray['data']) || !is_array($responseArray['data']) )
            return $folderNameArray;

        foreach( self::cleanEntries( $responseArray['data'], 'folders / snippets / devices' ) as $folder )
        {
            $folderNameArray[] = $folder['name'];

            #print "name: " . $folder['name'] . "\n";
            #print "parent: " . $folder['parent'] . "\n";
            #print "id: " . $folder['id'] . "\n";
            #if( isset( $folder['display_name'] ) )
            #    print "display_name: " . $folder['display_name'] . "\n";
            #print "type: " . $folder['type'] . "\n";
            #print_r($folder);
            #PH::print_stdout("-----------");

            $sub = $pan->findSnippet( $folder['name'] );
            if( $sub == null )
                $sub = $pan->createSnippet( $folder['name'] );
            $sub->setSaseID(isset($folder['id']) ? $folder['id'] : null);
            SCMCommon::setDisplayName( $sub, $folder['display_name'] ?? null );
            // the snippet "predefined-snippet" (the owner "predefined" of the API) is always predefined: the snippet list
            // of a tenant names it with id and name only, without type "predefined"
            // READONLY_PREDEFINED_SNIPPETS: the API gives them the type "readonly"
            if( ( isset($folder['type']) && $folder['type'] == "predefined" ) || $folder['name'] === 'predefined-snippet'
                || ( ( $folder['type'] ?? null ) === 'readonly' && in_array( $folder['name'], self::READONLY_PREDEFINED_SNIPPETS, TRUE ) ) )
                $sub->setPredefined( true );
            SCMCommon::setSnippetType( $sub, $folder['type'] ?? null );

        }

        return $folderNameArray;
    }

    public function setUTILtype( $utilType)
    {
        $this->utilType = $utilType;
    }

    public function setUTILaction( $utilAction)
    {
        $this->utilAction = $utilAction;
    }

    public function setShowApiCalls($yes)
    {
        $this->showApiCalls = $yes;
    }

    public function isSCMAPI()
    {
        return TRUE;
    }
    public function isSaseAPI()
    {
        return FALSE;
    }

    public function isAPI()
    {
        return FALSE;
    }

    public function findOrCreateConnectorFromHost($TSGid)
    {
        //$host must be "tsg_id".TSG_ID
        $host = "tsg_id" . $TSGid;
        $connector = null;

        foreach(PanAPIConnector::$savedConnectors as $connector )
        {
            // the same TSG only (tsg_id123 is not tsg_id1234)
            if( $connector->apihost === $host )
            {
                $key = $connector->apikey;
                $test = explode("%", $key);
                $this->client_id = $test[0];
                $this->client_secret = $test[1];
                break;
            }
            else
                $connector = null;
        }
        // no service account of this TSG: the one of a parent tenant (service accounts are inherited by the children)
        if( $connector === null && $this->useAccountOfParent( (string)$TSGid ) !== null )
            return;

        if( $connector === null )
        {
            PH::print_stdout(" ** Please enter client_id");
            $handle = fopen("php://stdin", "r");
            $line = fgets($handle);
            $this->client_id = trim($line);

            PH::print_stdout(" ** Please enter client_secret");
            $handle = fopen("php://stdin", "r");
            $line = fgets($handle);
            $this->client_secret = trim($line);

            $addHost = "tsg_id" . $TSGid;
            $key = $this->client_id . "%" . $this->client_secret;

            foreach(PanAPIConnector::$savedConnectors as $cIndex => $connector )
            {
                if( $connector->apihost == $addHost )
                    unset(PanAPIConnector::$savedConnectors[$cIndex]);
            }

            PanAPIConnector::$savedConnectors[] = new PanAPIConnector($addHost, $key);
            PanAPIConnector::saveConnectorsToUserHome();
        }
    }

    /**
     * the service accounts of the key store (tsg_id<TSG>) of the tenants above $tsg: each one signs in for its own TSG
     * and lists its children (tenancy list_children) - the first whose hierarchy holds $tsg is used for $tsg (a
     * service account of a parent tenant is inherited by all its children). The key store is not changed.
     * @return string|null the TSG whose service account is used
     */
    public function useAccountOfParent( string $tsg ): ?string
    {
        foreach( PanAPIConnector::$savedConnectors as $c )
        {
            if( !preg_match( '/^tsg_id(\d+)$/', (string)$c->apihost, $m ) || $m[1] === $tsg )
                continue;
            $parts = explode( '%', (string)$c->apikey, 2 );
            if( count( $parts ) != 2 || $parts[0] === '' || $parts[1] === '' )
                continue;
            $own = $this->requestToken( $parts[0], $parts[1], $m[1] );
            if( $own === null )
                continue;
            $tree = $this->requestChildren( $own, $m[1], TRUE, FALSE );
            if( $tree === null || !in_array( $tsg, array_column( self::flattenTenants( $tree ), 'id' ), TRUE ) )
                continue;
            $token = $this->requestToken( $parts[0], $parts[1], $tsg );
            if( $token === null )
                continue;
            $this->client_id = $parts[0];
            $this->client_secret = $parts[1];
            $this->access_token = $token;
            $this->access_token_refreshed_time = time();
            $this->accountOfTsg = $m[1];
            PH::print_stdout( " - TSG " . $tsg . ": no service account of its own in the key store - the one of TSG " . $m[1] . " is used (a parent tenant: its service accounts are inherited)" );
            return $m[1];
        }
        return null;
    }

    /** an access token for $tsg with a service account (null: not possible) - nothing is printed, nothing kept */
    private function requestToken( string $clientId, string $clientSecret, string $tsg ): ?string
    {
        $ch = curl_init();
        curl_setopt( $ch, CURLOPT_URL, $this->url_token );
        curl_setopt( $ch, CURLOPT_HTTPHEADER, array( "Content-Type: application/x-www-form-urlencoded" ) );
        curl_setopt( $ch, CURLOPT_SSL_VERIFYPEER, FALSE );
        curl_setopt( $ch, CURLOPT_RETURNTRANSFER, TRUE );
        curl_setopt( $ch, CURLOPT_POST, TRUE );
        curl_setopt( $ch, CURLOPT_TIMEOUT, 60 );
        curl_setopt( $ch, CURLOPT_POSTFIELDS, http_build_query( array( 'grant_type' => 'client_credentials', 'scope' => 'tsg_id:' . $tsg,
            'client_id' => $clientId, 'client_secret' => $clientSecret ) ) );
        $response = curl_exec( $ch );

        $j = is_string( $response ) ? json_decode( $response, TRUE ) : null;
        return ( is_array( $j ) && isset( $j['access_token'] ) && is_string( $j['access_token'] ) && $j['access_token'] !== '' ) ? $j['access_token'] : null;
    }

    /** tenancy list_children of $tsg with a token (null: the API answered an error) */
    private function requestChildren( string $token, string $tsg, bool $hierarchy, bool $includeSelf, ?array &$errors = null ): ?array
    {
        $url = $this->url_tenancy . "/tenancy/v1/tenant_service_groups/" . rawurlencode( $tsg ) . "/operations/list_children?"
            . http_build_query( array( 'hierarchy' => $hierarchy ? 'true' : 'false', 'include_self' => $includeSelf ? 'true' : 'false' ) );
        $ch = curl_init();
        curl_setopt( $ch, CURLOPT_URL, $url );
        curl_setopt( $ch, CURLOPT_HTTPHEADER, array( "Authorization: Bearer " . $token, "Content-Type: application/json" ) );
        curl_setopt( $ch, CURLOPT_SSL_VERIFYPEER, FALSE );
        curl_setopt( $ch, CURLOPT_RETURNTRANSFER, TRUE );
        curl_setopt( $ch, CURLOPT_POST, TRUE );
        curl_setopt( $ch, CURLOPT_POSTFIELDS, '' );
        curl_setopt( $ch, CURLOPT_TIMEOUT, 60 );
        $response = curl_exec( $ch );
        $httpCode = (int)curl_getinfo( $ch, CURLINFO_HTTP_CODE );
        $curlError = $response === false ? curl_error( $ch ) : null;

        $j = ( is_string( $response ) && $response !== '' ) ? json_decode( $response, TRUE ) : null;
        $errors = self::errorsOf( $j, $httpCode, $response, $curlError );
        if( $errors !== null || !is_array( $j ) )
            return null;
        return isset( $j['items'] ) && is_array( $j['items'] ) ? $j['items'] : ( array_is_list( $j ) ? $j : array() );
    }

    /**
     * the tenant hierarchy below $tsg (tenancy list_children, with $tsg itself), with the service account of this
     * connector - each tenant: id, name, parent_id, level (0 = $tsg)
     */
    public function listTenants( string $tsg ): array
    {
        $this->getAccessToken();
        $errors = null;
        $tree = $this->requestChildren( (string)$this->access_token, $tsg, TRUE, TRUE, $errors );
        if( $tree === null )
            derr( "tenant hierarchy of TSG " . $tsg . ": " . self::errorText( $errors !== null ? $errors : array( array( 'code' => 'NO_DATA', 'message' => 'no answer', 'details' => null ) ),
                $this->url_tenancy . "/tenancy/v1/tenant_service_groups/" . $tsg . "/operations/list_children" ), null, FALSE );
        return self::flattenTenants( $tree );
    }

    /** the tenants of a list_children answer (nested 'children') as a list, parents before their children */
    public static function flattenTenants( array $items, int $level = 0, ?string $parent = null ): array
    {
        $out = array();
        foreach( $items as $t )
        {
            if( !is_array( $t ) || !isset( $t['id'] ) )
                continue;
            $name = isset( $t['display_name'] ) && $t['display_name'] !== '' ? $t['display_name'] : ( $t['name'] ?? '' );
            $out[] = array( 'id' => (string)$t['id'], 'name' => (string)$name,
                'parent_id' => isset( $t['parent_id'] ) ? (string)$t['parent_id'] : ( $parent ?? '' ), 'level' => $level );
            if( isset( $t['children'] ) && is_array( $t['children'] ) )
                $out = array_merge( $out, self::flattenTenants( $t['children'], $level + 1, (string)$t['id'] ) );
        }
        return $out;
    }

    ///////CURL
    private function _createOrRenewCurl()
    {
        if( (PHP_MAJOR_VERSION <= 5 && PHP_MINOR_VERSION < 5) || $this->_curl_handle === null || $this->_curl_count > 100 )
        {

            $this->_curl_handle = curl_init();
            $this->_curl_count = 0;
        }
        else
        {
            curl_reset($this->_curl_handle);
            $this->_curl_count++;
        }
    }


    public function getAccessToken()
    {
        if( $this->access_token === null
            || $this->access_token_refreshed_time === null
            || time() >= ($this->access_token_refreshed_time + $this->access_token_timeout - 60) )
        {
            /*
            curl -d "grant_type=client_credentials&scope=tsg_id:<tsg_id>" \
            -u <client_id>:<client_secret> \
            -H "Content-Type: application/x-www-form-urlencoded" \
            -X POST https://auth.apps.paloaltonetworks.com/oauth2/access_token
            */
            $content = "grant_type=client_credentials&scope=" . $this->scope . "&client_id=" . $this->client_id . "&client_secret=" . $this->client_secret;
            $header = array("Content-Type: application/x-www-form-urlencoded");


            $this->_createOrRenewCurl();

            curl_setopt($this->_curl_handle, CURLOPT_URL, $this->url_token);
            curl_setopt($this->_curl_handle, CURLOPT_HTTPHEADER, $header);
            curl_setopt($this->_curl_handle, CURLOPT_SSL_VERIFYPEER, FALSE);
            curl_setopt($this->_curl_handle, CURLOPT_RETURNTRANSFER, TRUE);
            curl_setopt($this->_curl_handle, CURLOPT_POST, TRUE);
            curl_setopt($this->_curl_handle, CURLOPT_POSTFIELDS, $content);

            if( $this->showApiCalls )
            {
                if( PH::$displayCurlRequest )
                {
                    print "POST ".$this->url_token." content: '".PH::redactSecrets( $content )."'\n";
                    PH::curlTrace($this->_curl_handle);
                }
            }



            $response = PH::curlExec($this->_curl_handle);
            $httpCode = (int)curl_getinfo($this->_curl_handle, CURLINFO_HTTP_CODE);

            if( $response === false || $response === '' )
                derr( "SCM API token: no answer of " . $this->url_token . ( $response === false ? " - curl error: " . curl_error($this->_curl_handle) : "" )
                    . " - " . self::ERROR_HINTS['CURL'], null, FALSE );

            $jsonArray = json_decode($response, TRUE);
            if( !isset($jsonArray['access_token']) )
            {
                $errors = self::errorsOf( $jsonArray, $httpCode, $response );
                if( $errors === null )
                    $errors = array( array( 'code' => 'NO_TOKEN', 'message' => "no 'access_token' in the answer", 'details' => null ) );
                PH::print_stdout( );
                PH::print_stdout( PH::boldText( "ERROR: " . self::errorText( $errors ) ) );
                PH::print_stdout( "if your tenant: ".$this->scope." is NOT running in production environment this is expected | for QA environment use additional argument 'shadow-saseapiqa'" );

                derr( "problem with SCM API connection - not possible to get 'access_token': " . self::errorText( $errors ), null, FALSE );
            }
            elseif( $this->showApiCalls )
            {
                PH::print_stdout("---------");
                PH::print_stdout( "TOKEN: ");
                PH::print_stdout( PH::hiddenSecret( $jsonArray['access_token'] ) );
                PH::print_stdout();
            }


            $this->access_token = $jsonArray['access_token'];
            $this->access_token_refreshed_time = time();
        }
    }

    /** type=zone on its own also loads the security rules and the variables (zone variables); see getTypeArray(). The
     *  same for the types that load rules / zones only to show where their objects are used (log-profile,
     *  securityprofilegroup, zone-protection-profile): FALSE while several types are loaded one after the other
     *  (PanSCMExportConnector::loadAll) - rules before the addresses leave placeholders in the place of the objects */
    public $zoneTypeWithRules = TRUE;

    /** @var AppGroup[] application groups of the answer being loaded whose members are not read yet */
    private $pendingAppGroups = array();

    /** the types that load the decryption rules ( and their profiles ) next to the security rules - see getTypeArray();
     *  'rule': for ruletype=decryption / any */
    const DECRYPTION_RULE_REFERENCE_TYPES = array( 'address', 'service', 'variable', 'tag', 'zone', 'rule', 'log-profile',
        'address-merger', 'addressgroup-merger', 'service-merger', 'servicegroup-merger', 'tag-merger' );

    function getTypeArray($utilType, $ruleType = "security")
    {
        $this->typeArray = array();
        if( $utilType == "address" )
        {
            $this->typeArray[] = "tags";

            $this->typeArray[] = "addresses";
            $this->typeArray[] = "address-groups";
            $this->typeArray[] = "regions";

            $this->typeArray[] = "security-rules";
        }
        elseif( $utilType == "address-merger" )
        {
            $this->typeArray[] = "tags";

            $this->typeArray[] = "addresses";
            $this->typeArray[] = "address-groups";
            $this->typeArray[] = "regions";

            $this->typeArray[] = "security-rules";
        }
        elseif( $utilType == "addressgroup-merger" )
        {
            $this->typeArray[] = "tags";

            $this->typeArray[] = "addresses";
            $this->typeArray[] = "address-groups";
            $this->typeArray[] = "regions";

            $this->typeArray[] = "security-rules";
        }
        elseif( $utilType == "service" )
        {
            $this->typeArray[] = "tags";

            $this->typeArray[] = "services";
            $this->typeArray[] = "service-groups";

            $this->typeArray[] = "security-rules";
        }
        elseif( $utilType == "service-merger" )
        {
            $this->typeArray[] = "tags";

            $this->typeArray[] = "services";
            $this->typeArray[] = "service-groups";

            $this->typeArray[] = "security-rules";
        }
        elseif( $utilType == "servicegroup-merger" )
        {
            $this->typeArray[] = "tags";

            $this->typeArray[] = "services";
            $this->typeArray[] = "service-groups";

            $this->typeArray[] = "security-rules";
        }
        elseif( $utilType == "rule" )
        {
            $this->typeArray[] = "tags";

            $this->typeArray[] = "addresses";
            $this->typeArray[] = "address-groups";
            $this->typeArray[] = "regions";

            $this->typeArray[] = "services";
            $this->typeArray[] = "service-groups";

            $this->typeArray[] = "log-forwarding-profiles";

            // the custom URL categories of the rules and of the URL access profiles
            $this->typeArray[] = "url-categories";
            $this->typeArray[] = "anti-spyware-profiles";
            $this->typeArray[] = "dns-security-profiles";
            $this->typeArray[] = "file-blocking-profiles";
            $this->typeArray[] = "saas-security-profiles";
            $this->typeArray[] = "url-access-profiles";
            $this->typeArray[] = "wildfire-anti-virus-profiles";
            $this->typeArray[] = "vulnerability-protection-profiles";

            $this->typeArray[] = "profile-groups";

            $this->typeArray[] = "schedules";

            // before the rules that name them. Not "applications": the API answers the whole catalog for every folder
            $this->typeArray[] = "application-filters";
            $this->typeArray[] = "application-groups";

            $this->typeArray[] = "security-rules";
            #$this->typeArray[] = "authentication-rules"; //problems reading config also in Shared
            #$this->typeArray[] = "qos-policy-rules"; // Access denied
            #$this->typeArray[] = "app-override-rules"; //problems reading config also in Shared
            // ( the decryption rules and their profiles: DECRYPTION_RULE_REFERENCE_TYPES, below )
        }
        elseif( $utilType == "tag" )
        {
            $this->typeArray[] = "tags";

            $this->typeArray[] = "addresses";
            $this->typeArray[] = "address-groups";
            $this->typeArray[] = "regions";

            $this->typeArray[] = "services";
            $this->typeArray[] = "service-groups";

            $this->typeArray[] = "security-rules";
        }
        elseif( $utilType == "tag-merger" )
        {
            $this->typeArray[] = "tags";

            $this->typeArray[] = "addresses";
            $this->typeArray[] = "address-groups";
            $this->typeArray[] = "regions";

            $this->typeArray[] = "services";
            $this->typeArray[] = "service-groups";
            $this->typeArray[] = "security-rules";
        }
        elseif( $utilType == "schedule" )
        {
            $this->typeArray[] = "schedules";
        }
        elseif( $utilType == "application" )
        {
            $this->typeArray[] = "applications";
            $this->typeArray[] = "application-filters";
            $this->typeArray[] = "application-groups";
        }
        elseif( $utilType == "upload" )
        {
            $this->typeArray[] = "url-categories";
            $this->typeArray[] = "addresses";
            $this->typeArray[] = "address-groups";
            $this->typeArray[] = "regions";

            $this->typeArray[] = "services";
            $this->typeArray[] = "service-groups";

            $this->typeArray[] = "anti-spyware-profiles";
            $this->typeArray[] = "dns-security-profiles";
            $this->typeArray[] = "file-blocking-profiles";
            $this->typeArray[] = "saas-security-profiles";
            $this->typeArray[] = "url-access-profiles";
            $this->typeArray[] = "wildfire-anti-virus-profiles";
            $this->typeArray[] = "vulnerability-protection-profiles";

            $this->typeArray[] = "profile-groups";

            // before the rules that name them
            foreach( array_keys( self::PROFILE_XML_TYPES ) as $t )
                $this->typeArray[] = $t;

            $this->typeArray[] = "security-rules";
            #$this->typeArray[] = "authentication-rules"; //problems reading config also in Shared
            #$this->typeArray[] = "qos-policy-rules"; // Access denied
            #$this->typeArray[] = "app-override-rules"; //problems reading config also in Shared
            #"$this->typeArray[] = decryption-rules";

            $this->typeArray[] = "tags";

            $this->typeArray[] = "schedules";

            #$this->typeArray[] = "applications";
            $this->typeArray[] = "application-filters";
            $this->typeArray[] = "application-groups";
        }
        elseif( $utilType == "variable" )
        {
            // the definitions and what uses them: rules (+ NAT), groups, address objects, zones, services
            $this->typeArray[] = "variables";
            $this->typeArray[] = "tags";
            $this->typeArray[] = "addresses";
            $this->typeArray[] = "address-groups";
            $this->typeArray[] = "regions";
            $this->typeArray[] = "services";
            $this->typeArray[] = "service-groups";
            // the profiles the zones name: without them every zone that names one is warned "not found"
            $this->typeArray[] = "zone-protection-profiles";
            $this->typeArray[] = "zones";
            $this->typeArray[] = "security-rules";
        }
        elseif( $utilType == "device" )
        {
            #mwarning("only local offline config validation", null, FALSE);
            // variables of the folders / snippets / devices (interface variables of a firewall: on its device)
            $this->typeArray[] = "variables";
            // NGFW device settings (/config/device/v1) - shown by type=config-section (section scm-<type>)
            foreach( self::DEVICE_SETTINGS_TYPES as $t )
                $this->typeArray[] = $t;
        }
        elseif( in_array( $utilType, array( "network", "ike-gateway", "ike-profile", "ipsec-profile", "ipsec-tunnel" ), TRUE ) )
        {
            // IKE / IPsec of the NGFW folders, snippets and devices (/config/network/v1) - into <network> of the XML,
            // read by the loader as on a firewall (scm-export-xml: "network"; the UTIL types need the referenced ones too)
            foreach( $utilType === "network" ? array_keys( self::NETWORK_XML_TYPES ) : self::NETWORK_VPN_TYPES as $t )
                $this->typeArray[] = $t;
        }
        elseif( $utilType == "custom" )
        {
        }
        elseif( $utilType == "securityprofile" )
        {
            // custom URL categories (profiles/custom-url-category) - URL filtering profiles refer to them
            $this->typeArray[] = "url-categories";
            $this->typeArray[] = "anti-spyware-profiles";
            $this->typeArray[] = "dns-security-profiles";
            $this->typeArray[] = "file-blocking-profiles";
            $this->typeArray[] = "saas-security-profiles";
            $this->typeArray[] = "url-access-profiles";
            $this->typeArray[] = "wildfire-anti-virus-profiles";
            $this->typeArray[] = "vulnerability-protection-profiles";
            // where the profiles are used (references: profile groups, security rules) and the decryption rules
            // (actions=url-category-table: used by, not decrypted), with the decryption profiles they name
            $this->typeArray[] = "decryption-profiles";
            $this->typeArray[] = "profile-groups";
            $this->typeArray[] = "security-rules";
            $this->typeArray[] = "decryption-rules";

            //Todo: missing:
            //ai-security-profiles
            //header-insertion-profiles
        }
        elseif( $utilType == "profile" )
        {
            // type=profile: decryption profiles, HIP objects, HIP profiles and the rules that name them
            foreach( array_keys( self::PROFILE_XML_TYPES ) as $t )
                $this->typeArray[] = $t;
            $this->typeArray[] = "security-rules";
            $this->typeArray[] = "decryption-rules";
        }
        elseif( $utilType == "securityprofilegroup" )
        {
            // the profiles the groups name ( a group finds its members: no warning "not found" ), with the custom
            // URL categories the URL filtering profiles refer to - as type=securityprofile loads them
            $this->typeArray[] = "url-categories";
            $this->typeArray[] = "anti-spyware-profiles";
            $this->typeArray[] = "dns-security-profiles";
            $this->typeArray[] = "file-blocking-profiles";
            $this->typeArray[] = "saas-security-profiles";
            $this->typeArray[] = "url-access-profiles";
            $this->typeArray[] = "wildfire-anti-virus-profiles";
            $this->typeArray[] = "vulnerability-protection-profiles";
            $this->typeArray[] = "profile-groups";
            // where the groups are used ( where used, is.unused ): the security rules
            if( $this->zoneTypeWithRules )
                $this->typeArray[] = "security-rules";
        }
        elseif( $utilType == "log-profile" )
        {
            $this->typeArray[] = "log-forwarding-profiles";
            // where the profiles are used ( where used, is.unused ): the zones and the rules
            if( $this->zoneTypeWithRules )
            {
                // with the profiles the zones name: without them every zone that names one is warned "not found"
                $this->typeArray[] = "zone-protection-profiles";
                $this->typeArray[] = "zones";
                $this->typeArray[] = "security-rules";
            }
        }
        elseif( $utilType == "stats" )
        {
            //Todo: out for faster validation of BPA
            $this->typeArray[] = "tags";
            $this->typeArray[] = "url-categories";

            $this->typeArray[] = "addresses";
            $this->typeArray[] = "address-groups";
            $this->typeArray[] = "regions";

            $this->typeArray[] = "services";
            $this->typeArray[] = "service-groups";

            $this->typeArray[] = "anti-spyware-profiles";
            $this->typeArray[] = "dns-security-profiles";
            $this->typeArray[] = "file-blocking-profiles";
            $this->typeArray[] = "saas-security-profiles";
            $this->typeArray[] = "url-access-profiles";
            $this->typeArray[] = "wildfire-anti-virus-profiles";
            $this->typeArray[] = "vulnerability-protection-profiles";

            $this->typeArray[] = "profile-groups";

            $this->typeArray[] = "zones";
            $this->typeArray[] = "zone-protection-profiles";

            $this->typeArray[] = "security-rules";

            $this->typeArray[] = "log-forwarding-profiles";

            $this->typeArray[] = "variables";
        }
        elseif( $utilType == "zone" )
        {
            // the profiles the zones name: a zone gets its reference / the warning "not found" (as on a firewall)
            $this->typeArray[] = "zone-protection-profiles";
            $this->typeArray[] = "zones";
            // a zone variable ("$name" in from / to of a rule of a snippet) exists only as the placeholder its rules make,
            // and its value comes from the variables: without both (object is.variable) listed no zone.
            // Not when a whole configuration is loaded type by type (PanSCMExportConnector::loadAll()): there the zones
            // come before the objects, and rules loaded with them would make placeholders of every object they name
            if( $this->zoneTypeWithRules )
            {
                $this->typeArray[] = "security-rules";
                $this->typeArray[] = "variables";
            }
        }
        elseif( $utilType == "zone-protection-profile" )
        {
            $this->typeArray[] = "zone-protection-profiles";
            // where the profiles are used ( where used, is.unused ): the zones
            if( $this->zoneTypeWithRules )
                $this->typeArray[] = "zones";
        }
        elseif( $utilType == "edl" )
        {
            $this->typeArray[] = "external-dynamic-lists";
        }
        elseif( $utilType == "authentication" )
        {
            foreach( array_keys( self::LOCATION_XML_TYPES ) as $t )
                $this->typeArray[] = $t;
        }
        elseif( $utilType == "certificate" || $utilType == "certificate-profile" )
        {
            // the certificates before the profiles that name them as CA
            foreach( array_keys( self::CERTIFICATE_XML_TYPES ) as $t )
                $this->typeArray[] = $t;
        }
        else
        {
            derr("PAN-OS-PHP connection method 'scm-api://' - do not yet support this UTIL type: '" . $utilType . "'", null, FALSE);
        }

        ######
        #"profile-groups",

        #"anti-spyware-profiles",
        #"wildfire-anti-virus-profiles",
        #"vulnerability-protection-profile",
        #"dns-security-profiles",
        #"file-blocking-profiles",

        // external dynamic lists next to the addresses (rules refer to them), NAT rules next to the security rules
        // (they refer to addresses / services - the mergers must see these references)
        $extended = array();
        // the value of a "$name" in a rule / group / object
        if( array_intersect( array( 'addresses', 'services', 'security-rules' ), $this->typeArray ) !== array() && !in_array( 'variables', $this->typeArray, TRUE ) )
            $extended[] = 'variables';
        foreach( $this->typeArray as $t )
        {
            $extended[] = $t;
            if( $t === "address-groups" && !in_array("external-dynamic-lists", $this->typeArray, TRUE) )
                $extended[] = "external-dynamic-lists";
            if( $t === "security-rules" && !in_array("nat-rules", $this->typeArray, TRUE) )
                $extended[] = "nat-rules";
            // the decryption rules next to the security rules as well, for the types that show or act on "used" /
            // "unused": a decryption rule names address objects, services, tags and zones / zone variables (where used,
            // the uses of a variable, is.unused - and a merger must see these references before it removes an object).
            // Their profiles first: a rule whose profile is not loaded gives "decryption profile '…' not found".
            if( $t === "security-rules" && in_array( $utilType, self::DECRYPTION_RULE_REFERENCE_TYPES, TRUE ) )
            {
                if( !in_array("decryption-profiles", $this->typeArray, TRUE) )
                    $extended[] = "decryption-profiles";
                if( !in_array("decryption-rules", $this->typeArray, TRUE) )
                    $extended[] = "decryption-rules";
            }
        }
        $this->typeArray = $extended;

        return $this->typeArray;
    }

    function getTypeURL($object)
    {
        if( get_class($object) == "Address" )
            return "addresses";
        elseif( get_class($object) == "AddressGroup" )
            return "address-groups";
        elseif( get_class($object) == "Service" )
            return "services";
        elseif( get_class($object) == "ServiceGroup" )
            return "service-groups";
        elseif( get_class($object) == "SecurityRule" )
            return "security-rules";
        elseif( get_class($object) == "AuthenticationRule" )
            return "authentication-rules";
        elseif( get_class($object) == "QoSRule" )
            return "qos-policy-rules";
        elseif( get_class($object) == "AppOverrideRule" )
            return "app-override-rules";
        elseif( get_class($object) == "DecryptionRule" )
            return "decryption-rules";
        elseif( get_class($object) == "Tag" )
            return "tags";
        elseif( get_class($object) == "Schedule" )
            return "schedules";
        elseif( get_class($object) == "App" || get_class($object) == "AppCustom" )
            return "applications";
        elseif( get_class($object) == "AppFilter" )
            return "application-filters";
        elseif( get_class($object) == "AppGroup" )
            return "application-groups";


        elseif( get_class($object) == "AntiSpywareProfile" )
            return "anti-spyware-profiles";
        elseif( get_class($object) == "DNSSecurityProfile" )
            return "dns-security-profiles";
        elseif( get_class($object) == "FileBlockingProfile" )
            return "file-blocking-profiles";
        elseif( get_class($object) == "SaasSecurityProfile" )
            return "saas-security-profiles";
        elseif( get_class($object) == "URLProfile" )
            return "url-access-profiles";
        elseif( get_class($object) == "customURLProfile" )
            return "url-categories";
        elseif( get_class($object) == "DecryptionProfile" )
            return "decryption-profiles";
        elseif( get_class($object) == "HipObjectsProfile" )
            return "hip-objects";
        elseif( get_class($object) == "HipProfilesProfile" )
            return "hip-profiles";
        elseif( get_class($object) == "VirusAndWildfireProfile" )
            return "wildfire-anti-virus-profiles";
        elseif( get_class($object) == "VulnerabilityProfile" )
            return "vulnerability-protection-profiles";
        //Todo: implementation needed
        elseif( get_class($object) == "AISecurityProfile" )
            return "ai-security-profiles";
        //Todo: Header insertion profile - implementation needed

        elseif( get_class($object) == "SecurityProfileGroup" )
            return "profile-groups";


        elseif( get_class($object) == "Zone" )
            return "zones";
        elseif( get_class($object) == "ZoneProtectionProfile" )
            return "zone-protection-profiles";
        elseif( get_class($object) == "Certificate" )
            return "certificates";
        elseif( get_class($object) == "CertificateProfile" )
            return "certificate-profiles";


        elseif( get_class($object) == "LogProfile" )
            return "log-forwarding-profiles";

        ######
        #"profile-groups",

        #"anti-spyware-profiles",
        #"wildfire-anti-virus-profiles",
        #"vulnerability-protection-profile",
        #"dns-security-profiles",
        #"file-blocking-profiles",

        return $this->typeArray;
    }

    function curl_request_SCM( $url )
    {
        $this->getAccessToken();

        $url = str_replace(' ', '%20', $url);

        if( $this->showApiCalls )
        {
            PH::print_stdout( "URL:");
            PH::print_stdout($url);
            PH::print_stdout();
        }

        for( $attempt = 0; ; $attempt++ )
        {
            $token = $this->access_token;
            $header = array("Authorization: Bearer {$token}");

            $this->curlRequest( $url, $header );


            $response = PH::curlExec($this->_curl_handle);
            $httpCode = (int)curl_getinfo($this->_curl_handle, CURLINFO_HTTP_CODE);
            $curlError = $response === false ? curl_error($this->_curl_handle) : null;

            $jsonArray = ( $response !== false && $response !== '' ) ? json_decode($response, TRUE) : null;
            if( !isset( self::$tokenRetryWait[$attempt] ) || !self::isTokenError( self::errorsOf( $jsonArray, $httpCode, $response, $curlError ) ) )
                break;
            $this->tokenRetryText( self::$tokenRetryWait[$attempt], $url );
            sleep( self::$tokenRetryWait[$attempt] );
            $this->dropAccessToken( $token );
            $this->getAccessToken();
        }
        // stops on tenant-wide errors (connection, token, IP allow list) and on '_errors'; others are reported
        $this->displayCurlResponse($response, $url, $jsonArray, $httpCode, $curlError);

        // an error that does not stop: no entries of this endpoint - the callers read 'data' and page with 'total'
        $errors = self::errorsOf( $jsonArray, $httpCode, $response, $curlError );
        if( $errors !== null )
        {
            $jsonArray = ( is_array( $jsonArray ) ? $jsonArray : array() );
            $jsonArray['data'] = array();
            $jsonArray['total'] = 0;
            $jsonArray['_pan_os_php_errors'] = $errors;
        }

        /*
        if( $this->showApiCalls )
        {
            PH::print_stdout("RESPONSE:");

            if (json_validate($response))
            {
                $data = json_decode($response);
                echo json_encode($data, JSON_PRETTY_PRINT);
            }
            else
                PH::print_stdout($response);
        }

        $jsonArray = json_decode($response, TRUE);

        if( isset($jsonArray['_errors']) )
        {
            print_r($jsonArray['_errors']);
            derr($jsonArray['_errors'][0]['message'], null, FALSE);
        }*/

        return $jsonArray;
    }

    #function getResource($access_token, $type = "address", $foldertype = "folder", $folderName = "Shared", $limit = 200, $prePost = "pre", $offset = 0, $runtime = 1)
    function getResource( $type = null, $foldertype = "folder", $folderName = null, $limit = 200, $prePost = "pre", $offset = 0, $runtime = 1)
    {
        $url = $this->url_api;
        //Fawkes
        #$url .= "/sse/config/v1/" . $type . "?folder=" . $folder;
        //Buckbeak
        if( $type === "nat-rules" )
            $url .= "/config/network/v1/" . $type . "?".$foldertype."=" . $folderName;
        // variables of a folder / snippet / device (Configuration Setup API)
        elseif( $type === "variables" )
            $url .= "/config/setup/v1/" . $type . "?".$foldertype."=" . urlencode( $folderName );
        // NGFW device settings
        elseif( in_array( $type, self::DEVICE_SETTINGS_TYPES, TRUE ) )
            $url .= "/config/device/v1/" . ( self::TYPE_API_NAMES[$type] ?? $type ) . "?".$foldertype."=" . urlencode( $folderName );
        elseif( isset( self::CERTIFICATE_XML_TYPES[$type] ) || isset( self::LOCATION_XML_TYPES[$type] ) )
            $url .= "/config/identity/v1/" . $type . "?".$foldertype."=" . urlencode( $folderName );
        elseif( $type !== null
            && ( strpos( $type, "-rules") !== FALSE || strpos( $type, "-profiles") !== FALSE || strpos( $type, "profile-groups") !== FALSE || $type === "url-categories" )
            && $type !== "log-forwarding-profiles" && $type !== "hip-profiles"
        )
            $url .= "/config/security/v1/" . $type . "?".$foldertype."=" . $folderName;
        else
            $url .= "/config/objects/v1/" . $type . "?".$foldertype."=" . $folderName;

        $url = self::pageUrl( $url, $this->global_limit, $offset );

        if( $type !== null && strpos($type, "-rule") !== FALSE )
        {
            $url .= "&position=" . $prePost;
        }

        $date = date('Y-m-d H:i:s');
        #PH::print_stdout( "     time: ".$date);
        #PH::print_stdout("     -1 '". $folderName. "' object: " . $type. " URL: '".$url."'");

        if( $type !== null )
        {
            if( $foldertype == "snippet" )
            {
                if( !isset( $this->loadedSnippets[$foldertype][$folderName][$type] ) )
                    PH::print_stdout( "       - ".$type." - ".$foldertype." - ".$folderName);
            }
            else
                PH::print_stdout( "       - ".$type." - ".$foldertype." - ".$folderName);
        }


        $jsonArray = $this->curl_request_SCM( $url );

        // NGFW device settings: the answer is the list itself, without "data"
        if( is_array( $jsonArray ) && !isset( $jsonArray['data'] ) && in_array( $type, self::DEVICE_SETTINGS_TYPES, TRUE ) && array_is_list( $jsonArray ) )
            $jsonArray = array( 'data' => $jsonArray, 'total' => count( $jsonArray ), 'limit' => $this->global_limit );

        //first time working
        //https://api.strata.paloaltonetworks.com/config/setup/v1/folders?limit=200&offset=0
        //issue here:
        //https://api.strata.paloaltonetworks.com/config/objects/v1/?folder=&limit=200&offset=200
        if( $jsonArray !== null
            && isset($jsonArray['total']) && isset($jsonArray['limit'])
            && $jsonArray['total'] > ($jsonArray['limit'] - 1)
            && $jsonArray['total'] > ($runtime * $jsonArray['limit'])
        )
        {
            $offset = $jsonArray['limit'] * $runtime;
            $runtime++;
            $resource = $this->getResource( $type, $foldertype, $folderName, $jsonArray['limit'], $prePost, $offset, $runtime);

            foreach( ( isset($resource['data']) && is_array($resource['data']) ) ? $resource['data'] : array() as $data )
                $jsonArray['data'][] = $data;
        }


        return $jsonArray;
    }


    function getResourceSetup( $type = null, $foldertype = "folder", $folderName = null, $limit = 200, $prePost = "pre", $offset = 0, $runtime = 1)
    {
        $url = $this->url_api;

        //Buckbeak
        $url .= "/config/setup/v1/" . $type . "?";


        $url .= "limit=" . $this->global_limit;

        if( $offset !== "" )
            $url .= "&offset=" . $offset;



        $jsonArray = $this->curl_request_SCM( $url );


        //first time working
        //https://api.strata.paloaltonetworks.com/config/setup/v1/folders?limit=200&offset=0
        //issue here:
        //https://api.strata.paloaltonetworks.com/config/objects/v1/?folder=&limit=200&offset=200
        if( $jsonArray !== null
            && isset($jsonArray['total'])
            && $jsonArray['total'] > ($this->global_limit - 1)
            && $jsonArray['total'] > ($runtime * $this->global_limit)
        )
        {
            $offset = $this->global_limit * $runtime;
            $runtime++;
            $resource = $this->getResourceSetup( $type, $foldertype, $folderName, $this->global_limit, $prePost, $offset, $runtime);

            foreach( ( isset($resource['data']) && is_array($resource['data']) ) ? $resource['data'] : array() as $data )
                $jsonArray['data'][] = $data;
        }


        return $jsonArray;
    }

    function getResourceURL( $url_config, $type = null, $foldertype = "folder", $folder = null, $limit = 200, $prePost = "pre", $offset = 0, $runtime = 1)
    {
        if( $this->showApiCalls )
        {
            PH::print_stdout("urlconfig: ".$url_config);
        }

        $url = $this->url_api;
        $url .= "" . $url_config;

        if( $type !== null && $folder !== null )
        {
            //Fawkes
            #$url .= "/sse/config/v1/" . $type . "?folder=" . $folder;
            //Buckbeak
            $url .= "/config/objects/v1/" . $type . "?".$foldertype."=" . $folder;
            if( $this->showApiCalls )
                PH::print_stdout("URL: ".$url);
        }
        elseif( $type == null && $folder !== null )
        {
            if(strpos( $url, "?" ) !== FALSE)
                $url .= "&".$foldertype."=" . $folder;
            else
                $url .= "?".$foldertype."=" . $folder;

            if( $this->showApiCalls )
                PH::print_stdout("URL: ".$url);
        }
        #elseif( $type == null && $folder == null )
        #    $url .= "&".$foldertype."=" . $folder;

        if( $limit !== null )
        {
            #$url .= "&limit=" . $this->global_limit;
            if(strpos( $url, "?" ) !== FALSE)
                $url .= "&limit=" . $limit;
            else
                $url .= "?limit=" . $limit;

            if( $this->showApiCalls )
                PH::print_stdout("URL: ".$url);
        }


        if( $offset !== null )
        {
            if(strpos( $url, "?" ) !== FALSE)
                $url .= "&offset=" . $offset;
            else
                $url .= "?offset=" . $offset;

            if( $this->showApiCalls )
                PH::print_stdout("URL: ".$url);
        }


        if( $type !== null )
        {
            if (strpos($type, "-rule") !== FALSE) {
                $url .= "&position=" . $prePost;

                if ($this->showApiCalls)
                    PH::print_stdout("URL: " . $url);
            }
        }


        $date = date('Y-m-d H:i:s');
        PH::print_stdout( "     time: ".$date);
        PH::print_stdout("   -2 '". $folder. "' object: " . $type. " URL: '".$url."'");


        if( strpos($url, "parent1=200") !== FALSE )
            derr( "check" );


        $jsonArray = $this->curl_request_SCM( $url);


        $pageSize = ( $limit !== null ) ? (int)$limit : $this->global_limit;
        if( $jsonArray !== null
            && isset($jsonArray['total'])
            && $jsonArray['total'] > ($pageSize - 1)
            && $jsonArray['total'] > ($runtime * $pageSize)
        )
        {
            $offset = $pageSize * $runtime;
            $runtime++;

            if( $this->showApiCalls )
            {
                PH::print_stdout("Type: '".$type."'");
                PH::print_stdout("Foldertype: '".$foldertype."'");
                PH::print_stdout("Folder: '".$folder."'");
            }

            //next page of the same URL (getResource() builds a different URL and ignores \$url_config)
            $resource = $this->getResourceURL( $url_config, $type, $foldertype, $folder, $pageSize, $prePost, $offset, $runtime);


            if( isset( $resource['msg'] ) && $resource['msg'] == "Access denied" )
            {
                PH::print_stdout("Type: '".$type."'");
                PH::print_stdout("Foldertype: '".$foldertype."'");
                PH::print_stdout("Folder: '".$folder."'");
                derr( $resource['msg'], null, TRUE );
            }

            foreach( ( isset($resource['data']) && is_array($resource['data']) ) ? $resource['data'] : array() as $data )
                $jsonArray['data'][] = $data;
        }


        return $jsonArray;
    }

    function getNetworkResource( $type = "zones", $foldertype = "folder", $folderName = "Prisma Access", $limit = 200, $prePost = "pre", $offset = 0, $runtime = 1)
    {
        $url = $this->url_api;
        //Fawkes
        #$url .= "/sse/config/v1/" . $type . "?folder=" . $folder;
        //Buckbeak
        $url .= "/config/network/v1/" . ( self::TYPE_API_NAMES[$type] ?? $type ) . "?".$foldertype."=" . $folderName;


        $url = self::pageUrl( $url, $this->global_limit, $offset );

        if( strpos($type, "-rule") !== FALSE )
        {
            $url .= "&position=" . $prePost;
        }


        PH::print_stdout("   -3 '". $folderName. "' object: " . $type);


        $jsonArray = $this->curl_request_SCM( $url);

        if( is_array( $jsonArray ) && self::isListWithoutPages( $url ) )
            return array_is_list( $jsonArray ) ? array( 'data' => $jsonArray, 'total' => count( $jsonArray ) ) : $jsonArray;

        if( $jsonArray !== null
            && isset($jsonArray['total'])
            && $jsonArray['total'] > ($this->global_limit - 1)
            && $jsonArray['total'] > ($runtime * $this->global_limit)
        )
        {
            $offset = $this->global_limit * $runtime;
            $runtime++;
            $resource = $this->getNetworkResource( $type, $foldertype, $folderName, $this->global_limit, $prePost, $offset, $runtime);

            foreach( ( isset($resource['data']) && is_array($resource['data']) ) ? $resource['data'] : array() as $data )
                $jsonArray['data'][] = $data;
        }


        return $jsonArray;
    }

    function getSCMapi( $url_config, $runtime = 1)
    {
        $url = $this->url_api;
        $url .= "" . $url_config;



        return $this->curl_request_SCM( $url);
    }

    function loadResources( $folder, $sub, $utilType, $type, $foldertype)
    {
        if( $type == "zones" || $type == "zone-protection-profiles" || isset( self::NETWORK_XML_TYPES[$type] ) )
            $resource = $this->getNetworkResource( $type, $foldertype, $folder, $this->global_limit);
        else
            $resource = $this->getResource( $type, $foldertype, $folder, $this->global_limit);

        return $resource;
    }

    function loadSCMConfig($folder, $sub, $utilType, $ruleType = "security")
    {
        //internal UI API lookups (security profiles) are done with the folder being loaded - its answer contains
        //the entries of the attached snippets and the parent folders as well
        $cls = get_class($sub);
        if( $cls == "Container" )
            $this->internalLookupFolder = array( $folder, 'container' );
        elseif( $cls == "DeviceCloud" )
            $this->internalLookupFolder = array( $folder, 'cloud' );
        elseif( $cls == "Snippet" )
            $this->internalLookupFolder = array( $folder, 'snippet' );
        else
            $this->internalLookupFolder = null;

        $typeArray = $this->getTypeArray($utilType);
        // referenced types first, so the objects that refer to them get their references while loading
        // (zone -> zone protection profile / log forwarding profile, rule -> log forwarding profile, tags)
        $first = array( 'tags' => 0, 'zone-protection-profiles' => 1, 'log-forwarding-profiles' => 1 );
        $pos = array_flip( array_values($typeArray) );
        usort( $typeArray, function( $a, $b ) use( $first, $pos ){
            $ra = isset($first[$a]) ? $first[$a] : 2;
            $rb = isset($first[$b]) ? $first[$b] : 2;
            return $ra != $rb ? $ra - $rb : $pos[$a] - $pos[$b];
        } );
        foreach( $typeArray as $type )
        {
            if( $folder == "Service Connections" && strpos($type, "-rule") !== FALSE )
                continue;

            if( ($folder == "Prisma Access" || $folder == "Shared") && strpos($type, "zones") !== FALSE )
                continue;

            $foldertype = "folder";
            if( get_class($sub) == "Container" )
                $foldertype = "folder";
            elseif( get_class($sub) == "DeviceCloud" )
                $foldertype = "device";
            elseif( get_class($sub) == "DeviceOnPrem" )
                $foldertype = "device";
            elseif( get_class($sub) == "Snippet" )
                $foldertype = "snippet";

            if( get_class($sub) !== "Snippet" )
            {
                $snippets = $sub->getAttachedSnippets();
                if( count($snippets) > 0 )
                {

                    foreach( $snippets as $snippet )
                    {
                        if( !isset( $this->loadedSnippets["snippet"][$snippet->name()][$type] ) )
                        {
                            $snippetResource = $this->loadResources($snippet->name(), $snippet, $utilType, $type, "snippet");
                            $this->loadedSnippets["snippet"][$snippet->name()][$type] = $snippet->name();
                            if( $snippetResource !== null )
                                $this->importConfig($snippet, $snippet->name(), $type, $snippetResource);
                        }
                    }
                }
            }

            $resource = null;
            if( !isset( $this->loadedSnippets[$foldertype][$sub->name()][$type] ) )
            {
                $resource = $this->loadResources($folder, $sub, $utilType, $type, $foldertype);
                $this->loadedSnippets[$foldertype][$sub->name()][$type] = $sub->name();
            }

            if( $resource !== null )
            {
                if( $this->showApiCalls )
                {
                    #PH::print_stdout("|" . $folder . " - " . $type);
                    #print_r($resource);
                }

                $this->importConfig($sub, $folder, $type, $resource);

                if( $this->showApiCalls )
                {
                    #PH::print_stdout("------------------------------");
                }

            }
            else
            {
                if( $this->showApiCalls )
                {
                    #PH::print_stdout("|" . $folder . " - " . $type . "| empty");
                    #PH::print_stdout("------------------------------");
                }
            }

            #if( $this->showApiCalls )
                #print $json_string . "\n";

            if( strpos($type, '-rules') !== FALSE && !isset( $this->loadedSnippets[$foldertype][$sub->name()][$type."#post"] ) )
            {
                $this->loadedSnippets[$foldertype][$sub->name()][$type."#post"] = $sub->name();
                $resource = $this->getResource( $type, $foldertype, $folder, $this->global_limit, 'post');

                // the answer of "position=post" does not say that its rules are post rules ( no 'position' in an
                // element ) - before every post rule of a folder / snippet was loaded as a pre rule. A cloud / on-prem
                // device has one rule base: its post rules follow its pre rules there, as before
                if( in_array( get_class( $sub ), array( 'Container', 'Snippet' ), TRUE )
                    && $resource !== null && isset( $resource['data'] ) && is_array( $resource['data'] ) )
                    foreach( $resource['data'] as $i => $element )
                        if( is_array( $element ) )
                            $resource['data'][$i]['position'] = 'post';

                if( $resource !== null )
                {
                    if( $this->showApiCalls )
                    {
                        #PH::print_stdout("|" . $folder . " - " . $type);
                        #print_r($resource);
                    }

                    $this->importConfig($sub, $folder, $type, $resource);

                    #if( $this->showApiCalls )
                        #PH::print_stdout("------------------------------");
                }

            }
        }

        if( in_array( $utilType, array( 'ike-gateway', 'ike-profile', 'ipsec-profile', 'ipsec-tunnel' ), TRUE ) )
            $this->loadNetworkObjects();
    }

    /**
     * a variable of SCM (/config/setup/v1/variables: name, type, value, description, exactly one of folder / snippet /
     * device) into the XML of its folder / snippet / device, as PAN-OS keeps variables of a template:
     * <variable><entry name="$name"><type><ip-netmask>value</ip-netmask></type><description>…</description></entry></variable>
     * - a variable of a device overrides the one of the same name in its folders (SCM: "overridden"); the value of
     * a folder is not copied to the folders / devices below
     */
    /**
     * network objects of SCM (/config/network/v1/<type>) => their place below <network> of a folder / snippet / device,
     * as on a firewall; in this order (an entry refers to the ones before it: gateway -> IKE crypto profile, tunnel
     * interface; tunnel -> gateway, IPsec crypto profile, tunnel interface; interface -> management profile; router ->
     * interfaces, routing profiles)
     */
    const NETWORK_XML_TYPES = array(
        'interface-management-profiles' => array( 'profiles', 'interface-management-profile' ),
        'qos-profiles' => array( 'qos', 'profile' ),
        'ethernet-interfaces' => array( 'interface', 'ethernet' ),
        'aggregate-interfaces' => array( 'interface', 'aggregate-ethernet' ),
        // subinterfaces: below their parent interface, see subinterfaceNode()
        'layer2-subinterfaces' => array( 'interface' ),
        'layer3-subinterfaces' => array( 'interface' ),
        'loopback-interfaces' => array( 'interface', 'loopback', 'units' ),
        'vlan-interfaces' => array( 'interface', 'vlan', 'units' ),
        'ike-crypto-profiles' => array( 'ike', 'crypto-profiles', 'ike-crypto-profiles' ),
        'ipsec-crypto-profiles' => array( 'ike', 'crypto-profiles', 'ipsec-crypto-profiles' ),
        'tunnel-interfaces' => array( 'interface', 'tunnel', 'units' ),
        'ike-gateways' => array( 'ike', 'gateway' ),
        'ipsec-tunnels' => array( 'tunnel', 'ipsec' ),
        'route-access-lists' => array( 'routing-profile', 'filters', 'access-list' ),
        'route-prefix-lists' => array( 'routing-profile', 'filters', 'prefix-list' ),
        'route-path-access-lists' => array( 'routing-profile', 'filters', 'as-path-access-list' ),
        'route-community-lists' => array( 'routing-profile', 'filters', 'community-list' ),
        'bgp-route-maps' => array( 'routing-profile', 'filters', 'route-maps', 'bgp', 'bgp-entry' ),
        'bgp-route-map-redistributions' => array( 'routing-profile', 'filters', 'route-maps', 'redistribution', 'redist-entry' ),
        'bgp-address-family-profiles' => array( 'routing-profile', 'bgp', 'address-family-profile' ),
        'bgp-authentication-profiles' => array( 'routing-profile', 'bgp', 'auth-profile' ),
        'bgp-filtering-profiles' => array( 'routing-profile', 'bgp', 'filtering-profile' ),
        'bgp-redistribution-profiles' => array( 'routing-profile', 'bgp', 'redistribution-profile' ),
        'ospf-auth-profiles' => array( 'routing-profile', 'ospf', 'auth-profile' ),
        'logical-routers' => array( 'logical-router' ),
        'virtual-routers' => array( 'virtual-router' ) );

    /** the types type=ike-gateway / ike-profile / ipsec-profile / ipsec-tunnel need (in=scm-api://) */
    const NETWORK_VPN_TYPES = array( 'ike-crypto-profiles', 'ipsec-crypto-profiles', 'tunnel-interfaces', 'ike-gateways', 'ipsec-tunnels' );

    /** SCM type => last part of its API path, when it is not the name of the type */
    const TYPE_API_NAMES = array( 'bgp-authentication-profiles' => 'bgp-auth-profiles',
        'management-interface-settings' => 'management-interface', 'service-route-settings' => 'service-route',
        'login-banner-settings' => 'motd-banner-settings', 'session-timeouts-settings' => 'session-timeouts',
        'update-schedule-settings' => 'update-schedule' );

    /** SCM types written as an entry below the folder / snippet / device itself (no store of pan-os-php): type => tag */
    const LOCATION_XML_TYPES = array( 'authentication-profiles' => 'authentication-profile' );

    /** fields of an SCM answer that are not part of the PAN-OS entry */
    const NETWORK_XML_SKIP = array( 'id', 'name', 'folder', 'snippet', 'device', 'overridden' );

    /**
     * a network object of SCM into the XML of its folder / snippet / device: devices/entry[@name='localhost.localdomain']/
     * network/<path>/<entry name=…> (where SCM keeps it, SCMCommon::networkNode) with the
     * fields of the answer (key_name -> key-name, a list of texts -> <member>, a list of objects with a name ->
     * <entry name=…>, TRUE / FALSE -> yes / no - the SCM fields follow the PAN-OS XML). The loader reads it as on a
     * firewall (NetworkPropertiesContainer). An entry of the same name in the same place is kept (the first one).
     * The pre-shared key of an IKE gateway stays as SCM gives it (encrypted).
     */
    function SCM_API_network_import( $type, $object, $sub )
    {
        if( !isset( $sub->xmlroot ) || !$sub->xmlroot instanceof DOMElement || !is_array( $object ) || !isset( $object['name'] ) || !is_scalar( $object['name'] ) )
            return null;
        $node = SCMCommon::networkNodeOrCreate( $sub->xmlroot );
        foreach( self::NETWORK_XML_TYPES[$type] as $tag )
            $node = DH::findFirstElementOrCreate( $tag, $node );
        $name = (string)$object['name'];
        if( $type === 'layer2-subinterfaces' || $type === 'layer3-subinterfaces' )
        {
            $node = self::subinterfaceNode( $node, $type === 'layer2-subinterfaces' ? 'layer2' : 'layer3', $name, $object['parent_interface'] ?? null );
            unset( $object['parent_interface'] );
            // the VLAN of a subinterface is its <tag> on PAN-OS
            if( isset( $object['vlan_tag'] ) && !isset( $object['tag'] ) )
                $object['tag'] = $object['vlan_tag'];
            unset( $object['vlan_tag'] );
        }
        foreach( $node->childNodes as $c )
            if( $c instanceof DOMElement && $c->nodeName === 'entry' && $c->getAttribute( 'name' ) === $name )
                return null;

        $fields = array_diff_key( $object, array_flip( self::NETWORK_XML_SKIP ) );
        // interfaces: the IPs as <ip><entry name="…"/></ip> - SCM answers a list of texts or of objects with a name;
        // the same for the permitted IPs of a management profile
        self::textsAsEntries( $fields, 'ip' );
        self::textsAsEntries( $fields, 'permitted_ip' );
        if( isset( $fields['layer3'] ) && is_array( $fields['layer3'] ) )
            self::textsAsEntries( $fields['layer3'], 'ip' );

        $entry = $node->ownerDocument->createElement( 'entry' );
        $entry->setAttribute( 'name', $name );
        $node->appendChild( $entry );
        self::jsonToXml( $entry, $fields );
        $this->networkChanged[spl_object_id( $sub )] = $sub;
        // the one tag of these types PAN-OS writes with "_"
        foreach( iterator_to_array( $entry->getElementsByTagName( 'num-prefixes' ) ) as $n )
        {
            $u = $node->ownerDocument->createElement( 'num_prefixes' );
            $u->appendChild( $node->ownerDocument->createTextNode( $n->textContent ) );
            $n->parentNode->replaceChild( $u, $n );
        }
        return $entry;
    }

    /** $fields[$key] a list of texts: a list of objects with a name (jsonToXml: <entry name="…"/>) */
    private static function textsAsEntries( array &$fields, string $key ): void
    {
        if( isset( $fields[$key] ) && is_array( $fields[$key] ) )
            foreach( $fields[$key] as $i => $v )
                if( is_int( $i ) && is_scalar( $v ) )
                    $fields[$key][$i] = array( 'name' => (string)$v );
    }

    /**
     * the place of a subinterface: ethernet | aggregate-ethernet/entry[@name=<parent>]/<layer2|layer3>/units. The
     * parent is found by its name; it is not in this folder (e.g. defined in a snippet): an entry with only its name is
     * made, so that the subinterface is not lost.
     */
    private static function subinterfaceNode( DOMElement $interface, string $layer, string $name, $parent ): DOMElement
    {
        $parent = is_scalar( $parent ) && (string)$parent !== '' ? (string)$parent : (string)preg_replace( '/\.[^.]*$/', '', $name );
        $entry = null;
        foreach( array( 'ethernet', 'aggregate-ethernet' ) as $kind )
            if( $entry === null && ( $root = DH::findFirstElement( $kind, $interface ) ) !== FALSE )
                $entry = DH::findFirstElementByNameAttr( 'entry', $parent, $root );
        if( !$entry instanceof DOMElement )
        {
            $root = DH::findFirstElementOrCreate( preg_match( '/^ae[0-9]+$/', $parent ) ? 'aggregate-ethernet' : 'ethernet', $interface );
            $entry = $root->ownerDocument->createElement( 'entry' );
            $entry->setAttribute( 'name', $parent );
            $root->appendChild( $entry );
        }
        return DH::findFirstElementOrCreate( 'units', DH::findFirstElementOrCreate( $layer, $entry ) );
    }

    /** an object of LOCATION_XML_TYPES into the XML of its folder / snippet / device, with the fields as jsonToXml() writes them */
    private function SCM_API_location_import( $type, $object, $sub )
    {
        if( !isset( $sub->xmlroot ) || !$sub->xmlroot instanceof DOMElement || !isset( $object['name'] ) || !is_scalar( $object['name'] ) )
            return null;
        $root = DH::findFirstElementOrCreate( self::LOCATION_XML_TYPES[$type], $sub->xmlroot );
        if( DH::findFirstElementByNameAttr( 'entry', (string)$object['name'], $root ) !== null )
            return null;
        $entry = $root->ownerDocument->createElement( 'entry' );
        $entry->setAttribute( 'name', (string)$object['name'] );
        $root->appendChild( $entry );
        self::jsonToXml( $entry, array_diff_key( $object, array_flip( self::NETWORK_XML_SKIP ) ) );
        return $entry;
    }

    /**
     * an element of a rule list that is no rule: the place of a snippet attached to the folder (id, name, folder, …
     * only; SD-WAN rules: "snippet_ref", with a further element that holds only the "count" of its rules)
     */
    public static function isSnippetPlace( array $object ): bool
    {
        return array_diff( array_keys( $object ), array( 'id', 'name', 'folder', 'snippet', 'device', 'position', 'policy_type', 'snippet_ref', 'count' ) ) === array();
    }

    /** NGFW device settings of SCM (/config/device/v1/<type>), loaded with utilType device */
    const DEVICE_SETTINGS_TYPES = array( 'general-settings', 'management-interface-settings', 'service-settings', 'service-route-settings',
        'authentication-settings', 'login-banner-settings', 'session-settings', 'session-timeouts-settings', 'tcp-settings',
        'content-id-settings', 'vpn-settings', 'update-schedule-settings' );

    /** lists of /config/network/v1 that are answered without limit / offset only (the published description names them) */
    const LISTS_WITHOUT_PAGES = array( 'route-access-lists', 'route-prefix-lists' );

    /**
     * a list SCM gives in one answer: with the parameter limit or offset it answers HTTP 500 (seen on a tenant with any
     * limit, 2027-01-01) - the NGFW device settings (/config/device/v1, no limit / offset in the published description
     * either) and LISTS_WITHOUT_PAGES
     */
    public static function isListWithoutPages( string $url ): bool
    {
        $path = (string)parse_url( $url, PHP_URL_PATH );
        return strpos( $path, '/config/device/v1/' ) !== FALSE
            || ( strpos( $path, '/config/network/v1/' ) !== FALSE && in_array( basename( $path ), self::LISTS_WITHOUT_PAGES, TRUE ) );
    }

    /** $url with limit and offset - as it is for a list without pages */
    private static function pageUrl( string $url, $limit, $offset ): string
    {
        if( self::isListWithoutPages( $url ) )
            return $url;
        return $url . ( strpos( $url, "?" ) !== FALSE ? "&" : "?" ) . "limit=" . $limit . ( $offset !== "" ? "&offset=" . $offset : "" );
    }

    /**
     * an NGFW device setting of SCM into the XML of its folder / snippet / device: device-settings/<type> with the
     * fields of the answer as elements (key_name -> key-name; a list of texts -> <member>, a list of objects with a
     * name -> <entry name=…>; TRUE / FALSE -> yes / no) - read generically by type=config-section (section scm-<type>).
     * Several answers for one folder are merged (a later one adds its fields).
     */
    function SCM_API_settings_import( $type, $object, $sub )
    {
        if( !isset( $sub->xmlroot ) || !$sub->xmlroot instanceof DOMElement || !is_array( $object ) )
            return null;
        $root = DH::findFirstElementOrCreate( 'device-settings', $sub->xmlroot );
        $node = DH::findFirstElementOrCreate( $type, $root );
        foreach( array( 'id', 'folder', 'snippet', 'device', 'overridden' ) as $k )
            unset( $object[$k] );
        self::jsonToXml( $node, $object );
        return $node;
    }

    /** JSON (array) into the children of $node - see SCM_API_settings_import */
    public static function jsonToXml( DOMElement $node, $value )
    {
        $doc = $node->ownerDocument;
        if( !is_array( $value ) )
        {
            $node->appendChild( $doc->createTextNode( is_bool( $value ) ? ( $value ? 'yes' : 'no' ) : (string)$value ) );
            return;
        }
        $isList = array_keys( $value ) === range( 0, count( $value ) - 1 );
        if( $isList )
        {
            foreach( $value as $item )
            {
                if( is_array( $item ) && isset( $item['name'] ) && is_scalar( $item['name'] ) )
                {
                    $e = $doc->createElement( 'entry' );
                    $e->setAttribute( 'name', (string)$item['name'] );
                    unset( $item['name'] );
                    $node->appendChild( $e );
                    self::jsonToXml( $e, $item );
                }
                else
                {
                    $m = $doc->createElement( 'member' );
                    $node->appendChild( $m );
                    self::jsonToXml( $m, is_array( $item ) ? $item : $item );
                }
            }
            return;
        }
        foreach( $value as $k => $v )
        {
            $name = str_replace( '_', '-', (string)$k );
            if( !preg_match( '/^[A-Za-z][A-Za-z0-9.\-]*$/', $name ) )
                $name = 'x-' . preg_replace( '/[^A-Za-z0-9.\-]/', '-', $name );
            $existing = DH::findFirstElement( $name, $node );
            $e = $existing !== FALSE && is_array( $v ) ? $existing : $doc->createElement( $name );
            if( $e !== $existing )
                $node->appendChild( $e );
            self::jsonToXml( $e, $v );
        }
    }

    function SCM_API_variable_import( $object, $sub )
    {
        if( !isset( $object['name'] ) || !is_string( $object['name'] ) || $object['name'] === '' || !isset( $sub->xmlroot ) || !$sub->xmlroot instanceof DOMElement )
            return null;
        $type = isset( $object['type'] ) && is_string( $object['type'] ) && preg_match( '/^[a-z][a-z0-9-]*$/', $object['type'] ) ? $object['type'] : 'ip-netmask';
        $value = isset( $object['value'] ) && is_scalar( $object['value'] ) ? (string)$object['value'] : '';

        $doc = $sub->xmlroot->ownerDocument;
        $root = DH::findFirstElementOrCreate( 'variable', $sub->xmlroot );
        if( DH::findFirstElementByNameAttr( 'entry', $object['name'], $root ) !== null )
            return null;
        $entry = $doc->createElement( 'entry' );
        $entry->setAttribute( 'name', $object['name'] );
        $typeNode = $doc->createElement( 'type' );
        $valueNode = $doc->createElement( $type );
        $valueNode->appendChild( $doc->createTextNode( $value ) );
        $typeNode->appendChild( $valueNode );
        $entry->appendChild( $typeNode );
        if( isset( $object['description'] ) && is_string( $object['description'] ) && $object['description'] !== '' )
        {
            $d = $doc->createElement( 'description' );
            $d->appendChild( $doc->createTextNode( $object['description'] ) );
            $entry->appendChild( $d );
        }
        $root->appendChild( $entry );
        return $entry;
    }

    function importConfig($baseSub, $folder, $type, $jsonArray)
    {
        if( !isset($jsonArray['data']) )
            return null;

        // the members of address / service groups: added after the loop, when every group of the answer is created
        // (a nested group can come later in the answer than the group that names it); members still unknown then
        // are reported
        $pendingMembers = array();
        $skippedDynamic = array();
        try
        {
            $this->importConfigObjects( $baseSub, $folder, $type, $jsonArray, $pendingMembers, $skippedDynamic );
        }
        finally
        {
            // still unknown: the member stays in the group by its name (a placeholder, as a configuration file is
            // loaded) - a snippet is loaded before the folder 'All', whose objects its groups may use.
            // SCMCommon::resolveSnippetReferences() replaces the placeholders once everything is loaded,
            // reportUnresolvedMembers() names what is left
            foreach( $pendingMembers as list( $store, $sub, $group, $member ) )
            {
                $o = SCMCommon::memberObject( $sub, $store, $member, $created );
                if( $created )
                    $this->placeholderMembers[] = array( $type, $sub, $group, $member );
                $group->addMember( $o );
            }
            $appGroups = $this->pendingAppGroups;
            $this->pendingAppGroups = array();
            foreach( $appGroups as $app )
                $app->load_from_domxml( $app->xmlroot );
            if( $skippedDynamic !== array() )
                PH::print_stdout( "         x " . $type . " (" . $folder . "): dynamic address groups without members: " . implode( ', ', $skippedDynamic ) );
        }
        return null;
    }

    /** @var array[] group members not found while their group was loaded: [type, location, group, member name] */
    private $placeholderMembers = array();

    /**
     * the members of address / service groups that are still placeholders after everything is loaded and
     * SCMCommon::resolveSnippetReferences() - they stay in the group by name
     * @return int
     */
    public function reportUnresolvedMembers(): int
    {
        $n = 0;
        foreach( $this->placeholderMembers as list( $type, $sub, $group, $member ) )
            foreach( $group->members() as $o )
            {
                if( $o->name() !== $member )
                    continue;
                if( ( method_exists( $o, 'isTmpAddr' ) && $o->isTmpAddr() ) || ( method_exists( $o, 'isTmpSrv' ) && $o->isTmpSrv() ) )
                {
                    $n++;
                    PH::print_stdout( "         x " . $type . " '" . $group->name() . "' (" . $sub->name() . "): member '" . $member . "' not found - in the group by its name only" );
                }
                break;
            }
        $this->placeholderMembers = array();
        return $n;
    }

    /** profile types whose SCM fields follow the PAN-OS XML => store of the location (SCM_API_profile_import) */
    const PROFILE_XML_TYPES = array( 'decryption-profiles' => 'DecryptionProfileStore',
        'hip-objects' => 'HipObjectsProfileStore', 'hip-profiles' => 'HipProfilesProfileStore' );

    /**
     * decryption profile / HIP object / HIP profile of SCM into the XML of its location (profiles/decryption,
     * profiles/hip-objects, profiles/hip-profiles) and its store: the fields as jsonToXml() writes them (key_name ->
     * key-name, TRUE / FALSE -> yes / no, numbers stay numbers)
     */
    private function SCM_API_profile_import( $type, $object, $sub )
    {
        $storeName = self::PROFILE_XML_TYPES[$type];
        if( !isset( $object['name'] ) || !is_scalar( $object['name'] ) || !isset( $sub->$storeName ) )
            return null;
        $store = $sub->$storeName;
        // a placeholder of this name (a rule loaded before) is no profile
        $known = $store->find( (string)$object['name'], null, FALSE );
        if( $known !== null && !$known->isTmp() )
            return null;
        if( $store->xmlroot === null )
            $store->createXmlRoot();

        $entry = $store->xmlroot->ownerDocument->createElement( 'entry' );
        $entry->setAttribute( 'name', (string)$object['name'] );
        self::jsonToXml( $entry, array_diff_key( $object, array_flip( self::NETWORK_XML_SKIP ) ) );

        $class = $store->type;
        $profile = new $class( (string)$object['name'], $store );
        $profile->load_from_domxml( $entry );
        $profile->owner = null;
        if( $known !== null )
        {
            $store->removeSecurityProfile( $known );
            $store->addSecurityProfile( $profile );
            $known->replaceMeGlobally( $profile );
        }
        else
            $store->addSecurityProfile( $profile );
        if( isset( $object['id'] ) )
            $profile->setSaseID( $object['id'] ?? null );
        return $profile;
    }

    /** certificates and certificate profiles (Identity Services API): SCM type => [tag below the location, store, class] */
    const CERTIFICATE_XML_TYPES = array(
        'certificates' => array( 'certificate', 'certificateStore', 'Certificate' ),
        'certificate-profiles' => array( 'certificate-profile', 'certificateProfileStore', 'CertificateProfile' ) );

    /** the names of PAN-OS that are not the SCM name with "-" instead of "_" */
    const CERTIFICATE_XML_NAMES = array( 'ca_certificates' => 'CA', 'ocsp_verify_cert' => 'ocsp-verify-certificate' );

    /**
     * a certificate / certificate profile of SCM as the PAN-OS entry of its folder / snippet / device. The API gives the
     * certificate only (public_key), never its private key: the entry has no <private-key>.
     */
    private function SCM_API_certificate_import( $type, $object, $sub )
    {
        list( $tag, $storeName, $class ) = self::CERTIFICATE_XML_TYPES[$type];
        if( !isset( $object['name'] ) || !is_scalar( $object['name'] ) || (string)$object['name'] === '' || !isset( $sub->$storeName ) )
            return null;
        $store = $sub->$storeName;
        if( $store->find( (string)$object['name'], null, FALSE ) !== null )
            return null;
        if( $store->xmlroot === null )
            $store->xmlroot = DH::findFirstElementOrCreate( $tag, $sub->xmlroot );

        $fields = array_diff_key( $object, array_flip( self::NETWORK_XML_SKIP ), array( 'private_key' => TRUE ) );
        $fields = array_filter( $fields, function( $v ) { return $v !== null && $v !== '' && $v !== array(); } );
        if( isset( $fields['public_key'] ) && is_string( $fields['public_key'] ) )
            $fields['public_key'] = self::certificatePem( $fields['public_key'] );

        $entry = $store->xmlroot->ownerDocument->createElement( 'entry' );
        $entry->setAttribute( 'name', (string)$object['name'] );
        self::jsonToXml( $entry, self::renameKeys( $fields, self::CERTIFICATE_XML_NAMES ) );

        $new = new $class( (string)$object['name'], $store );
        $new->load_from_domxml( $entry );
        $new->owner = null;
        if( $class === 'Certificate' )
            $store->addCertificate( $new );
        else
        {
            $store->addCertificateProfile( $new );
            // the CA certificates: this location and the ones above it (a snippet: again when all is loaded)
            $new->resolveCACertificates();
        }
        if( isset( $object['id'] ) )
            $new->setSaseID( $object['id'] ?? null );
        return $new;
    }

    /** the certificate as PEM text: the answer can be PEM, or its base64 body only */
    public static function certificatePem( string $text ): string
    {
        $text = trim( str_replace( "\r", '', $text ) );
        if( strpos( $text, '-----BEGIN' ) !== FALSE )
            return $text;
        $raw = base64_decode( preg_replace( '/\s+/', '', $text ), TRUE );
        if( $raw === FALSE || $raw === '' )
            return $text;
        if( strpos( $raw, '-----BEGIN CERTIFICATE' ) !== FALSE )
            return trim( str_replace( "\r", '', $raw ) );
        // DER: an ASN.1 sequence
        return $raw[0] === "\x30" ? "-----BEGIN CERTIFICATE-----\n" . chunk_split( base64_encode( $raw ), 64, "\n" ) . "-----END CERTIFICATE-----" : $text;
    }

    /** keys renamed at every depth */
    private static function renameKeys( array $value, array $names ): array
    {
        $out = array();
        foreach( $value as $k => $v )
            $out[is_string( $k ) && isset( $names[$k] ) ? $names[$k] : $k] = is_array( $v ) ? self::renameKeys( $v, $names ) : $v;
        return $out;
    }

    /** stores of security profiles whose entry has a description (SCM_API_SP_object_import()) */
    const PROFILE_STORES_DESCRIPTION = array( 'AntiSpywareProfileStore', 'DNSSecurityProfileStore', 'FileBlockingProfileStore', 'VulnerabilityProfileStore',
        'VirusAndWildfireProfileStore', 'URLProfileStore', 'SaasSecurityProfileStore' );

    /** tags and description of an address group / a service of SCM */
    private static function importTagsDescription( array $object, $sub, $target ): void
    {
        if( isset( $object['description'] ) && ( $d = self::scmText( $object['description'] ) ) !== null && $d !== '' )
            $target->setDescription( $d );
        foreach( is_array( $object['tag'] ?? null ) ? $object['tag'] : array() as $tag )
            $target->tags->addTag( $sub->tagStore->findOrCreateWhileLoading( $tag ) );
    }

    /** fields of a web security rule (policy_type Internet) that a PAN-OS security rule does not have */
    const WEB_RULE_FIELDS = array( 'allow_url_category', 'allow_web_application', 'block_url_category', 'block_web_application' );

    /** @return string[] the fields of WEB_RULE_FIELDS the rule uses */
    private static function webRuleFields( array $object ): array
    {
        return array_values( array_filter( self::WEB_RULE_FIELDS, function( $k ) use ( $object ) { return !empty( $object[$k] ); } ) );
    }

    /** a web security rule that names only what it blocks */
    private static function webRuleBlocksOnly( array $object ): bool
    {
        $f = self::webRuleFields( $object );
        return $f !== array() && count( preg_grep( '/^allow_/', $f ) ) === 0;
    }

    /**
     * The entries of a list of SCM ( an answer of the API, a file of an export ) as the loader can use them. What does
     * not fit is said with a warning and left out - before each case was a PHP warning or error at the first use:
     *  - an entry that is no object, or ( $needsName ) has no name / a name that is no text
     *  - an entry whose 'folder' / 'snippet' / 'device' is no text
     * A field with the value null is taken as not given; an 'id' that is no text as well. The other fields differ by
     * type ( 'type' of an EDL is an object, of a variable a text ): they are read with entryList() / entryText().
     * @param mixed $data
     * @param string $source what is read, for the warning
     * @param bool $needsName
     * @return array
     */
    public static function cleanEntries( $data, string $source, bool $needsName = TRUE ): array
    {
        if( !is_array($data) )
            return array();

        $clean = array();
        $index = 0;
        foreach( $data as $entry )
        {
            $index++;
            $why = null;
            if( !is_array($entry) )
                $why = "is no object";
            else
            {
                foreach( $entry as $key => $value )
                    if( $value === null )
                        unset($entry[$key]);
                if( isset($entry['id']) && !is_scalar($entry['id']) )
                    unset($entry['id']);
                if( isset($entry['name']) && ( !is_scalar($entry['name']) || is_bool($entry['name']) || (string)$entry['name'] === '' ) )
                    unset($entry['name']);
                if( $needsName && !isset($entry['name']) )
                    $why = "has no name";
                elseif( isset($entry['name']) )
                    $entry['name'] = (string)$entry['name'];
                foreach( array('folder', 'snippet', 'device') as $key )
                    if( $why === null && isset($entry[$key]) && !is_string($entry[$key]) )
                        $why = "has a '" . $key . "' that is no text";
            }
            if( $why !== null )
            {
                mwarning( "SCM: " . $source . ": entry " . $index . " " . $why . " - ignored", null, FALSE );
                continue;
            }
            $clean[] = $entry;
        }
        return $clean;
    }

    /**
     * a field of an entry that is a list of names ( tag, members, source … ): the names. One name instead of a list is
     * a list with this name; what is no name ( a number, a list, an object ) is left out
     * @return string[]
     */
    public static function entryList( array $entry, string $key ): array
    {
        if( !isset($entry[$key]) )
            return array();
        if( is_string($entry[$key]) )
            return $entry[$key] === '' ? array() : array( $entry[$key] );
        if( !is_array($entry[$key]) )
            return array();
        return array_values( array_filter( $entry[$key], function( $v ) { return is_string($v) && $v !== ''; } ) );
    }

    /** a field of an entry that is one text ( color, action, log_setting … ): the text, or null when it is not one */
    public static function entryText( array $entry, string $key )
    {
        if( !isset($entry[$key]) || !is_scalar($entry[$key]) || is_bool($entry[$key]) )
            return null;
        return (string)$entry[$key];
    }

    /** @var array type => signature => location: where the objects were loaded (SCMInheritedObjects) */
    private $objectsLoaded = array();

    /** is the object already there in a folder above $sub or in a snippet? (loadOrder(): they are loaded before) */
    private function inheritedObject( string $type, $object, $sub ): bool
    {
        $s = SCMInheritedObjects::signature( $object, $type );
        if( $s === null )
            return FALSE;
        // ( an interface with its subinterfaces: whether they are all known above shows an export only - kept )
        if( !$sub instanceof Snippet && !count( SCMInheritedObjects::units( $object ) ) )
        {
            $above = $sub->parentLocations();
            foreach( $this->objectsLoaded[$type][$s] ?? array() as $there )
                if( $there instanceof Snippet || ( $there !== $sub && in_array( $there, $above, TRUE ) ) )
                    return TRUE;
        }
        $this->objectsLoaded[$type][$s][spl_object_id( $sub )] = $sub;
        return FALSE;
    }

    /** @var array locations whose <network> got entries */
    private $networkChanged = array();

    /**
     * type=ike-gateway / ike-profile / ipsec-profile / ipsec-tunnel work on the objects of the location: read from the
     * <network> just written, as from a file (before: the entries were in the XML only, the types listed none)
     */
    private function loadNetworkObjects(): void
    {
        foreach( $this->networkChanged as $sub )
        {
            $node = SCMCommon::networkNode( $sub->xmlroot );
            if( !is_object( $node ) )
                continue;
            $sub->network = new NetworkPropertiesContainer( $sub );
            $sub->network->load_from_domxml( $node );
            $sub->network->load_from_domxml_2( $node );
        }
        $this->networkChanged = array();
    }

    private function importConfigObjects( $baseSub, $folder, $type, $jsonArray, array &$pendingMembers, array &$skippedDynamic )
    {
        // ( the NGFW device settings are entries without a name )
        foreach( self::cleanEntries( $jsonArray['data'] ?? null, $type . " of '" . ( is_object($folder) && method_exists($folder, 'name') ? $folder->name() : ( is_scalar($folder) ? $folder : '' ) ) . "'", !in_array( $type, self::DEVICE_SETTINGS_TYPES, TRUE ) ) as $object )
        {
            /** @var Container|DeviceCloud|Snippet $sub */
            $sub = $baseSub;
            if( isset( $object['folder'] ) )
            {
                if( !isset( $object['snippet'] ) )
                {
                    if( $object['folder'] === "predefined" )
                        continue;

                    // "Shared" is the former name of the folder "Prisma Access" - the API still returns it as owner
                    // of the objects of that folder
                    $alias = array( 'Shared' => 'Prisma Access' );
                    $owner = isset($alias[$object['folder']]) ? $alias[$object['folder']] : $object['folder'];
                    $loading = isset($alias[$folder]) ? $alias[$folder] : $folder;
                    if( $owner !== $loading )
                        continue;
                }
                else
                {
                    //todo: find correct snippet
                    $tmp_snippetName = $object['snippet'];
                    if( $object['snippet'] == "predefined" )
                        $tmp_snippetName .= "-snippet";

                    $sub = $baseSub->owner->findSnippet($tmp_snippetName);
                    if( $sub === null )
                        continue;
                }

            }
            elseif( isset( $object['snippet'] ) )
            {
                $tmp_snippetName = $object['snippet'];
                if( $object['snippet'] == "predefined" )
                {
                    $tmp_snippetName .= "-snippet";
                    $sub = $baseSub->owner->findSnippet($tmp_snippetName);
                    if( $sub === null )
                        continue;
                }
                elseif( $object['snippet'] !== $folder )
                    continue;
            }
            elseif( isset( $object['device'] ) )
            {
                if( $object['device'] !== $folder )
                    continue;
            }

            // an object a folder above or a snippet holds as well: inherited, not one of this folder / firewall
            if( $this->inheritedObject( (string)$type, $object, $sub ) )
                continue;

            if( $this->showApiCalls )
            {
                #print_r($object);
            }

            // a rule list of a folder / device: SCM lists the snippets attached there in it, in the rule order - an
            // element with id, name ( the snippet ), folder and policy_type only. It is the place of the rules of that
            // snippet, no rule ( before: loaded as a rule - a security rule "allow any to any" that does not exist )
            if( strpos( (string)$type, '-rules' ) !== FALSE && isset( $object['name'] ) && self::isSnippetPlace( $object ) )
            {
                $storeVar = array( 'security-rules' => 'securityRules', 'nat-rules' => 'natRules', 'decryption-rules' => 'decryptionRules' )[$type] ?? null;
                $post = isset( $object['position'] ) && $object['position'] === 'post';
                if( $storeVar === null || !isset( $sub->$storeVar ) || !method_exists( $sub->$storeVar, 'addSnippetPlace' )
                    || !$sub->$storeVar->hasSnippetPlaces() || !isset( $sub->attachedSnippets[$object['name']] ) )
                    mwarning( "SCM: " . $type . " of '" . $folder . "': entry '" . $object['name'] . "' has no rule content and is no snippet attached there - not loaded", null, FALSE );
                else
                    $sub->$storeVar->addSnippetPlace( $object['name'], $post, isset( $object['id'] ) ? (string)$object['id'] : null );
                continue;
            }

            if( $type === "addresses" )
            {
                //Todo: import via:
                /*
                $profileStoreName = "AddressStore";
                $return = $this->SCM_API_object_import_preperation($object, $sub, $profileStoreName);

                if( $return === "continue" )
                    continue;
                 */
                if( isset( $object['id'] ) )
                {
                    $tmp_address = $sub->addressStore->find($object['name'], null, FALSE);
                    if( $tmp_address !== null )
                        continue;

                    if( isset($object['ip_netmask']) )
                        $tmp_address = $sub->addressStore->newAddress($object['name'], 'ip-netmask', $object['ip_netmask']);
                    elseif( isset($object['fqdn']) )
                        $tmp_address = $sub->addressStore->newAddress($object['name'], 'fqdn', $object['fqdn']);
                    elseif( isset($object['ip_range']) )
                        $tmp_address = $sub->addressStore->newAddress($object['name'], 'ip-range', $object['ip_range']);
                    elseif( isset($object['ip_wildcard']) )
                        $tmp_address = $sub->addressStore->newAddress($object['name'], 'ip-wildcard', $object['ip_wildcard']);
                    else
                    {
                        print_r( $object );
                        mwarning( "type: not supported", null, FALSE );
                        continue;
                    }

                    if( isset($object['description']) and $tmp_address !== null)
                    {
                        if( is_string($object['description']) )
                            $tmp_address->setDescription($object['description']);
                    }


                    if( isset($object['tag']) )
                    {
                        foreach( self::entryList( $object, 'tag' ) as $tag )
                        {
                            $tmp_tag = $sub->tagStore->findOrCreateWhileLoading($tag);
                            $tmp_address->tags->addTag($tmp_tag);
                        }
                    }

                    $tmp_address->setSASEID( $object['id'] );
                }
            }
            elseif( $type === "tags" )
            {
                //Todo: import via:
                /*
                $profileStoreName = "TagStore";
                $return = $this->SCM_API_object_import_preperation($object, $sub, $profileStoreName);

                if( $return === "continue" )
                    continue;
                 */
                if( isset( $object['id'] ) )
                {
                    #$tmp_tag = $sub->tagStore->createTag($object['name']);
                    $tmp_tag = $sub->tagStore->findOrCreate($object['name'], null, FALSE);

                    if( isset($object['color']) )
                    {
                        if( self::entryText( $object, 'color' ) !== null )
                            $tmp_tag->setColor( self::entryText( $object, 'color' ) );
                    }
                    if( isset($object['comments']) )
                        if( is_string($object['comments']) )
                            $tmp_tag->addComments($object['comments']);
                    $tmp_tag->setSaseID( $object['id'] ?? null );
                }
            }
            elseif( $type === "address-groups" )
            {
                //Todo: import via:
                /*
                $profileStoreName = "AddressStore";
                $return = $this->SCM_API_object_import_preperation($object, $sub, $profileStoreName);

                if( $return === "continue" )
                    continue;
                 */
                if( isset( $object['id'] ) )
                {
                    if( isset($object['static']) )
                    {
                        $tmp_addressgroup = $sub->addressStore->find($object['name'], null, FALSE);
                        if( $tmp_addressgroup !== null )
                            continue;

                        $tmp_addressgroup = $sub->addressStore->newAddressGroup($object['name']);
                        // every member is added after all groups of the answer are created ( importConfig() ): a member
                        // that is a group defined later in the answer is then the group of this folder / snippet. Looked
                        // up here, it was found as a group of the same name in a parent folder or a snippet attached there
                        foreach( self::entryList( $object, 'static' ) as $member )
                            $pendingMembers[] = array( 'addressStore', $sub, $tmp_addressgroup, $member );

                        self::importTagsDescription( $object, $sub, $tmp_addressgroup );
                        $tmp_addressgroup->setSaseID( $object['id'] ?? null );
                    }
                    elseif( isset($object['dynamic']) )
                    {
                        // dynamic address group: the filter as on PAN-OS (<dynamic><filter>); the members are the
                        // tagged addresses of this folder and its parent folders, found while loading the group
                        // (the addresses of the folder are loaded before the groups)
                        $filter = ( is_array($object['dynamic']) && isset($object['dynamic']['filter']) && is_string($object['dynamic']['filter']) ) ? trim( $object['dynamic']['filter'] ) : '';
                        if( $filter === '' )
                        {
                            $skippedDynamic[] = $object['name'] . " (no filter)";
                            continue;
                        }
                        if( $sub->addressStore->find($object['name'], null, FALSE) !== null )
                            continue;

                        $tmp_addressgroup = $sub->addressStore->newAddressGroupDynamic($object['name']);
                        DH::createElement( DH::findFirstElementOrCreate('dynamic', $tmp_addressgroup->xmlroot), 'filter', $filter );
                        $tmp_addressgroup->load_from_domxml( $tmp_addressgroup->xmlroot );
                        self::importTagsDescription( $object, $sub, $tmp_addressgroup );
                        $tmp_addressgroup->setSaseID( $object['id'] ?? null );
                        if( count( $tmp_addressgroup->members() ) == 0 )
                            $skippedDynamic[] = $object['name'] . " (filter " . $filter . ": no address of the configuration matches)";
                    }
                }
            }
            elseif( $type === "services" )
            {
                //Todo: import via:
                /*
                $profileStoreName = "SecurityRuleStore";
                $return = $this->SCM_API_object_import_preperation($object, $sub, $profileStoreName);

                if( $return === "continue" )
                    continue;
                 */
                $tmp_service = $sub->serviceStore->find($object['name'], null, FALSE);
                if( $tmp_service !== null )
                    continue;

                if( isset( $object['id'] ) )
                {
                    foreach( ( isset( $object['protocol'] ) && is_array( $object['protocol'] ) ? $object['protocol'] : array() ) as $prot => $entry )
                    {
                        // ( a protocol without a port as text: no service can be made of it )
                        if( !is_array($entry) || !isset($entry['port']) || !is_scalar($entry['port']) )
                        {
                            mwarning( "SCM: service '" . $object['name'] . "': its protocol '" . $prot . "' has no port - ignored", null, FALSE );
                            continue;
                        }
                        $tmp_service = $sub->serviceStore->newService($object['name'], $prot, $entry['port']);
                        if( isset($entry['source_port']) && is_scalar($entry['source_port']) && (string)$entry['source_port'] !== '' )
                            $tmp_service->setSourcePort( (string)$entry['source_port'] );
                        foreach( array( 'timeout' => 'timeout', 'halfclose_timeout' => 'halfclose', 'timewait_timeout' => 'timewait' ) as $k => $which )
                            if( isset($entry['override'][$k]) && is_numeric($entry['override'][$k]) )
                                $tmp_service->setTimeoutGeneral( $which, (string)$entry['override'][$k] );
                    }

                    // ( an entry without a protocol that can be used: no service )
                    if( $tmp_service === null )
                    {
                        mwarning( "SCM: service '" . $object['name'] . "' has no protocol with a port - ignored", null, FALSE );
                        continue;
                    }
                    self::importTagsDescription( $object, $sub, $tmp_service );
                    $tmp_service->setSaseID( $object['id'] ?? null );
                }
            }
            elseif( $type === "service-groups" )
            {
                //Todo: import via:
                /*
                $profileStoreName = "SecurityRuleStore";
                $return = $this->SCM_API_object_import_preperation($object, $sub, $profileStoreName);

                if( $return === "continue" )
                    continue;
                 */
                if( isset( $object['id'] ) )
                {
                    $tmp_servicegroup = $sub->serviceStore->find($object['name'], null, FALSE);
                    if( $tmp_servicegroup !== null )
                        continue;

                    $tmp_servicegroup = $sub->serviceStore->newServiceGroup($object['name']);
                    // every member is added after all groups of the answer are created, as for an address group
                    foreach( self::entryList( $object, 'members' ) as $member )
                        $pendingMembers[] = array( 'serviceStore', $sub, $tmp_servicegroup, $member );

                    if( isset($object['tag']) )
                    {
                        foreach( self::entryList( $object, 'tag' ) as $tag )
                        {
                            $tmp_tag = $sub->tagStore->findOrCreateWhileLoading($tag);
                            $tmp_servicegroup->tags->addTag($tmp_tag);
                        }
                    }

                    $tmp_servicegroup->setSaseID( $object['id'] ?? null );
                }
            }
            elseif( $type === "schedules" )
            {
                //Todo: import via:
                /*
                $profileStoreName = "SecurityRuleStore";
                $return = $this->SCM_API_object_import_preperation($object, $sub, $profileStoreName);

                if( $return === "continue" )
                    continue;
                 */
                $tmp_schedule = $sub->scheduleStore->find($object['name'], null, FALSE);
                if( $tmp_schedule !== null )
                    continue;

                $tmp_schedule = $sub->scheduleStore->createSchedule($object['name']);

                if( isset($object['schedule_type']['non_recurring']) )
                {
                    foreach( $object['schedule_type']['non_recurring'] as $entry )
                        $tmp_schedule->setNonRecurring($entry);
                }
                elseif( isset($object['schedule_type']['recurring']) )
                {
                    if( isset($object['schedule_type']['recurring']['daily']) )
                    {
                        foreach( $object['schedule_type']['recurring']['daily'] as $entry )
                            $tmp_schedule->setRecurringDaily($entry);
                    }

                    if( isset($object['schedule_type']['recurring']['weekly']) )
                    {
                        foreach( $object['schedule_type']['recurring']['weekly'] as $day => $entry )
                        {
                            foreach( $entry as $entry2 )
                                $tmp_schedule->setRecurringWeekly($day, $entry2);
                        }
                    }
                }
                $tmp_schedule->setSaseID( $object['id'] ?? null );
            }
            elseif( $type === "nat-rules" || $type === "external-dynamic-lists" || $type === "decryption-rules" )
            {
                $this->SCM_API_xml_import( $type, $object, $sub );
            }
            elseif( $type === "application-groups" || $type === "application-filters" )
            {
                $this->SCM_API_app_import( $type, $object, $sub );
            }
            elseif( $type === "variables" )
            {
                $this->SCM_API_variable_import( $object, $sub );
            }
            elseif( isset( self::NETWORK_XML_TYPES[$type] ) )
            {
                $this->SCM_API_network_import( $type, $object, $sub );
            }
            elseif( in_array( $type, self::DEVICE_SETTINGS_TYPES, TRUE ) )
            {
                $this->SCM_API_settings_import( $type, $object, $sub );
            }
            elseif( $type === "regions" )
            {
                //pan-os-php has no newRegion method
                #PH::print_stdout($type . " - not implemented yet");
            }
            elseif( $type === "applications" )
            {
                // custom applications only (the answer also contains the predefined catalog: folder 'predefined')
                $this->SCM_API_app_import( $type, $object, $sub );
            }
            elseif( isset( self::PROFILE_XML_TYPES[$type] ) )
            {
                $this->SCM_API_profile_import( $type, $object, $sub );
            }
            elseif( isset( self::LOCATION_XML_TYPES[$type] ) )
            {
                $this->SCM_API_location_import( $type, $object, $sub );
            }
            elseif( isset( self::CERTIFICATE_XML_TYPES[$type] ) )
            {
                $this->SCM_API_certificate_import( $type, $object, $sub );
            }
            elseif( $type === "log-forwarding-profiles" )
            {
                $profileStoreName = "LogProfileStore";
                $return = $this->SCM_API_object_import_preperation($object, $sub, $profileStoreName);

                if( $return === "continue" )
                    continue;
            }
            elseif( $type === "security-rules" )
            {
                //Todo: import via:
                /*
                $profileStoreName = "SecurityRuleStore";
                $return = $this->SCM_API_object_import_preperation($object, $sub, $profileStoreName);

                if( $return === "continue" )
                    continue;
                 */
                $tmp_rule = null;

                $tmp_rule = $sub->securityRules->find($object['name']);
                if( $tmp_rule !== null )
                    continue;

                if( isset($object['position']) && $object['position'] === "post" )
                    $tmp_rule = $sub->securityRules->newSecurityRule($object['name'], TRUE);
                else
                    $tmp_rule = $sub->securityRules->newSecurityRule($object['name']);

                if( isset($object['id']) )
                    $tmp_rule->setUUID($object['id']);

                if( self::entryText( $object, 'action' ) !== null )
                    $tmp_rule->setAction( self::entryText( $object, 'action' ) );
                elseif( self::webRuleBlocksOnly( $object ) )
                    // web security rule that only blocks, without a field "action": a new rule is "allow"
                    $tmp_rule->setAction('deny');
                if( ( $tmp_web = self::webRuleFields( $object ) ) !== array() )
                    mwarning( "SCM: web security rule '" . $object['name'] . "' of '" . $folder . "': " . implode( ', ', $tmp_web )
                        . " - no field of a PAN-OS rule, not in the configuration: the rule looks wider than it is", null, FALSE );
                if( isset($object['from']) )
                    foreach( self::entryList( $object, 'from' ) as $obj )
                    {
                        if( $obj === "any" )
                            continue;
                        $tmp_zone = $sub->zoneStore->findOrCreate($obj);
                        $tmp_rule->from->addZone($tmp_zone);
                    }
                if( isset($object['to']) )
                    foreach( self::entryList( $object, 'to' ) as $obj )
                    {
                        if( $obj === "any" )
                            continue;
                        $tmp_zone = $sub->zoneStore->findOrCreate($obj);
                        $tmp_rule->to->addZone($tmp_zone);
                    }

                if( isset($object['source']) )
                    foreach( self::entryList( $object, 'source' ) as $obj )
                    {
                        if( $obj === "any" )
                            continue;
                        $tmp_addr = SCMCommon::memberObject( $sub, 'addressStore', $obj );
                        $tmp_rule->source->addObject($tmp_addr);
                    }

                if( isset($object['destination']) )
                    foreach( self::entryList( $object, 'destination' ) as $obj )
                    {
                        if( $obj === "any" )
                            continue;
                        $tmp_addr = SCMCommon::memberObject( $sub, 'addressStore', $obj );
                        $tmp_rule->destination->addObject($tmp_addr);
                    }
                if( isset($object['service']) )
                {
                    // a keyword of the rule, no service object (as ServiceRuleContainer::load_from_domxml)
                    if( in_array( 'application-default', (array)$object['service'], TRUE ) )
                        $tmp_rule->services->setApplicationDefault();
                    else
                        foreach( self::entryList( $object, 'service' ) as $obj )
                        {
                            if( $obj === "any" )
                                continue;
                            $tmp_rule->services->add( SCMCommon::memberObject( $sub, 'serviceStore', $obj ) );
                        }
                }
                // users / groups of the rule: the API names the field source_user (before: read as "source-user" - every
                // rule looked open for every user)
                $tmp_users = $object['source_user'] ?? $object['source-user'] ?? null;
                if( is_array($tmp_users) && $tmp_users !== array() && $tmp_users !== array( 'any' ) )
                    $tmp_rule->userID_setUsersXml( $tmp_users );
                if( isset($object['application']) )
                    foreach( self::entryList( $object, 'application' ) as $obj )
                    {
                        if( $obj === "any" )
                            continue;
                        $tmp_obj = SCMCommon::memberObject( $sub, 'appStore', $obj );
                        $tmp_rule->apps->addApp($tmp_obj);
                    }
                if( self::entryText( $object, 'log_setting' ) !== null )
                    $tmp_rule->setLogSetting( self::entryText( $object, 'log_setting' ) );
                if( isset($object['tag']) )
                    foreach( self::entryList( $object, 'tag' ) as $obj )
                    {
                        // not every type= loads the tags: then a placeholder, no new tag in the folder of the rule
                        $tmp_obj = $sub->tagStore->findOrCreateWhileLoading($obj);
                        $tmp_rule->tags->addTag($tmp_obj);
                    }
                // SCM: the description of a rule can come as a list (e.g. [] or several lines) - only text is taken
                if( isset($object['description']) && ( $tmp_desc = self::scmText( $object['description'] ) ) !== null )
                    $tmp_rule->setDescription($tmp_desc);
                if( isset($object['category']) )
                    foreach( self::entryList( $object, 'category' ) as $obj )
                    {
                        if( $obj === "any" )
                            continue;
                        $tmp_rule->setUrlCategories($obj);
                    }
                if( isset($object['disabled']) )
                    if( $object['disabled'] == "true" )
                        $tmp_rule->setDisabled(TRUE);
                // HIP profiles of the rule (source-hip / destination-hip): without them the rule looked open for every
                // endpoint
                $hipFields = array();
                foreach( array( 'source_hip' => 'source-hip', 'destination_hip' => 'destination-hip' ) as $k => $tag )
                    if( isset( $object[$k] ) && is_array( $object[$k] ) && $object[$k] !== array() && $object[$k] !== array( 'any' ) )
                        $hipFields[$tag] = $object[$k];
                if( $hipFields !== array() )
                    $tmp_rule->setHipFieldsXml( $hipFields );
                if( isset($object['profile_setting']['group']) )
                {
                    foreach( $object['profile_setting']['group'] as $entry )
                    {
                        $tmp_rule->setSecurityProfileGroup($entry);
                        // the group object (own location or a parent): the rule is a reference of the group
                        if( !$tmp_rule->resolveNameOnlySecurityProfileGroup() && isset($sub->securityProfileGroupStore) )
                        {
                            $tmp_group = $sub->securityProfileGroupStore->find($entry);
                            if( is_object($tmp_group) )
                                $tmp_rule->resolveNameOnlySecurityProfileGroup( $tmp_group->owner->owner );
                        }
                    }
                }
                /*
                "profile_setting": {
                    "group": [
                        "best-practice"
                    ]
                },
                 */

                if( self::entryText( $object, 'schedule' ) !== null )
                    $tmp_rule->setSchedule( self::entryText( $object, 'schedule' ) );

                if( isset($object['id']) )
                    $tmp_rule->setSaseID( $object['id'] ?? null );


                if( isset($object['log_start']) )
                    if( $object['log_start'] == FALSE )
                        $tmp_rule->setLogStart(FALSE);
                    else
                        $tmp_rule->setLogStart(TRUE);
                if( isset($object['log_end']) )
                    if( $object['log_end'] == FALSE )
                        $tmp_rule->setLogEnd(FALSE);
                    else
                        $tmp_rule->setLogEnd(TRUE);

                if( isset($object['negate_source']) )
                    if( $object['negate_source'] === TRUE )
                        $tmp_rule->setSourceIsNegated(TRUE);
                if( isset($object['negate_destination']) )
                    if( $object['negate_destination'] === TRUE )
                        $tmp_rule->setDestinationIsNegated(TRUE);
            }

            //Todo: specify profiles import
            elseif( $type === "anti-spyware-profiles" )
            {
                $profileStoreName = "AntiSpywareProfileStore";
                $return = $this->SCM_API_internal_profile_import($type, $object, $sub, $profileStoreName);
                if( $return === null )
                    $return = $this->SCM_API_object_import_preperation($object, $sub, $profileStoreName, $type);

                if( $return === "continue" )
                    continue;
            }
            elseif( $type === "dns-security-profiles" )
            {
                $profileStoreName = "DNSSecurityProfileStore";
                $return = $this->SCM_API_internal_profile_import($type, $object, $sub, $profileStoreName);
                if( $return === null )
                    $return = $this->SCM_API_object_import_preperation($object, $sub, $profileStoreName, $type);

                if( $return === "continue" )
                    continue;
            }
            elseif( $type === "file-blocking-profiles" )
            {
                $profileStoreName = "FileBlockingProfileStore";
                $return = $this->SCM_API_object_import_preperation($object, $sub, $profileStoreName);

                if( $return === "continue" )
                    continue;
            }
            elseif( $type === "saas-security-profiles" )
            {
                $profileStoreName = "SaasSecurityProfileStore";
                $return = $this->SCM_API_object_import_preperation($object, $sub, $profileStoreName);

                if( $return === "continue" )
                    continue;
            }
            elseif( $type === "vulnerability-protection-profiles" )
            {
                $profileStoreName = "VulnerabilityProfileStore";
                $return = $this->SCM_API_internal_profile_import($type, $object, $sub, $profileStoreName);
                if( $return === null )
                    $return = $this->SCM_API_object_import_preperation($object, $sub, $profileStoreName, $type);

                if( $return === "continue" )
                    continue;
            }
            elseif( $type === "wildfire-anti-virus-profiles" )
            {
                $profileStoreName = "VirusAndWildfireProfileStore";
                $return = $this->SCM_API_internal_profile_import($type, $object, $sub, $profileStoreName);
                if( $return === null )
                    $return = $this->SCM_API_object_import_preperation($object, $sub, $profileStoreName, $type);

                if( $return === "continue" )
                    continue;
            }
            elseif( $type === "url-categories" )
            {
                // custom URL category: {name, type (URL List | Category Match), list, description}
                // -> <entry><list><member/></list><type/><description/></entry> below profiles/custom-url-category
                $profileStoreName = "customURLProfileStore";
                $return = $this->SCM_API_object_import_preperation($object, $sub, $profileStoreName);

                if( $return === "continue" )
                    continue;
            }
            elseif( $type === "url-access-profiles" )
            {
                $profileStoreName = "URLProfileStore";
                $return = $this->SCM_API_object_import_preperation($object, $sub, $profileStoreName);

                if( $return === "continue" )
                    continue;
            }
            elseif( $type === "ai-security-profiles" )
            {
                if( isset( $object['id'] ) )
                {
                    #$tmp_ai_security = $sub->VirusAndWildfireProfileStore->find($object['name']);
                    #if ($tmp_ai_security !== null)
                    #    continue;

                    #$tmp_ai_security = $sub->VirusAndWildfireProfileStore->findOrCreate($object['name']);
                }
                PH::print_stdout($type . " - not finalised");
                print_r( $object );
            }
            //Todo: missing http-header-profiles

            //Todo: specify profile-groups import
            elseif( $type === "profile-groups" )
            {
                $profileStoreName = "securityProfileGroupStore";
                $return = $this->SCM_API_object_import_preperation($object, $sub, $profileStoreName);

                if( $return === "continue" )
                    continue;
            }

            elseif( $type == "zones" )
            {
                $profileStoreName = "zoneStore";


                if( isset( $object['id'] ) )
                {
                    //does CONTAINER/DEVICECLOUD/SNIPPET have zone/ interface directly attached?????
                    $tmp_url = $sub->$profileStoreName->find($object['name']);
                    if ($tmp_url !== null)
                        continue;


                    $dom = null;
                    $rootEntry = null;
                    $this->SCM_API_prepareMethodForImport( $object, $dom, $rootEntry );

                    // Start the conversion
                    $this->SCM_API_arrayToXml($dom, $rootEntry, $object);

                    $this->SCM_API_SP_object_import($dom, $sub, $profileStoreName, $object);
                }

            }
            elseif( $type == "zone-protection-profiles" )
            {
                ///config/network/v1/zone-protection-profiles
                $profileStoreName = "zoneProtectionProfileStore";


                if( isset( $object['id'] ) )
                {
                    //does CONTAINER/DEVICECLOUD/SNIPPET have zone/ interface directly attached?????
                    $tmp_url = $sub->network->$profileStoreName->find($object['name']);
                    if ($tmp_url !== null)
                        continue;


                    $dom = null;
                    $rootEntry = null;
                    $this->SCM_API_prepareMethodForImport( $object, $dom, $rootEntry );

                    // Start the conversion
                    $this->SCM_API_arrayToXml($dom, $rootEntry, $object);

                    #DH::DEBUGprintDOMDocument($dom->firstChild);
                    $this->SCM_API_SP_object_import($dom, $sub, $profileStoreName, $object);
                }
            }

            else
            {
                PH::print_stdout($type . " - 2 not implemented yet");
            }
        }
    }

    public function testConnectivity($checkHost = "")
    {
        PH::print_stdout(" - Testing API connectivity... ");

        $this->getAccessToken();

        /*
        PH::print_stdout(" - PAN-OS version: " . $this->info_PANOS_version);
        PH::$JSON_TMP[$checkHost]['panos']['version'] = $this->info_PANOS_version;
        PH::$JSON_TMP[$checkHost]['panos']['type'] = $this->info_deviceType;
        PH::$JSON_TMP[$checkHost]['status'] = "success";
        */
    }

    public function getDataFromObject( $object )
    {
        #print get_class($object);
        $bodyArray = array();

        #if( get_class($object->owner->owner) == "Container" || get_class($object->owner->owner) == "DeviceCloud"
        #    || get_class($object->owner->owner) == "DeviceOnPrem" )
        if( get_class($object->owner->owner) == "Container" )
            $bodyArray['folder'] = $object->owner->owner->name();
        elseif( get_class($object->owner->owner) == "Snippet" )
            $bodyArray['snippet'] = $object->owner->owner->name();
        elseif( get_class($object->owner->owner) == "DeviceCloud"
            || get_class($object->owner->owner) == "DeviceOnPrem" )
            $bodyArray['device'] = $object->owner->owner->name();
        $bodyArray['name'] = $object->name();


        if( get_class( $object ) == "Address" )
        {
            //SCM-API

            $bodyArray['description'] = $object->description();
            $tagArray = $object->tags->getAll();
            foreach($tagArray as $tag)
                $bodyArray['tag'][] = $tag->name();
            if( $object->isType_ipNetmask() )
                $bodyArray['ip_netmask'] = $object->value();
            elseif( $object->isType_FQDN() )
                $bodyArray['fqdn'] = $object->value();

            return $bodyArray;
        }
        if( get_class( $object ) == "AddressGroup" )
        {
            //SCM-API

            $bodyArray['description'] = $object->description();
            foreach( $object->tags->getAll() as $tag )
                $bodyArray['tag'][] = $tag->name();

            $memberArray = $object->members();
            if( !$object->isDynamic() )
            {
                $bodyArray['static'] = array();
                foreach($memberArray as $member)
                    $bodyArray['static'][] = $member->name();
            }
            else
            {
                // the filter as configured ('web' and 'prod') - $object->filter holds the form pan-os-php matches with
                $filterNode = ( $object->xmlroot !== null ) ? DH::findFirstElement( 'filter', DH::findFirstElementOrCreate( 'dynamic', $object->xmlroot ) ) : FALSE;
                $bodyArray['dynamic']['filter'] = ( $filterNode !== FALSE ) ? $filterNode->textContent : $object->filter;
            }


            return $bodyArray;
        }
        elseif( get_class( $object ) == "Service" )
        {
            //SCM-API

            $bodyArray['description'] = $object->description();
            $tagArray = $object->tags->getAll();
            foreach($tagArray as $tag)
                $bodyArray['tag'][] = $tag->name();
            if( $object->isTcp() )
                $bodyArray['protocol']['tcp']['port'] = $object->getDestPort();
            elseif( $object->isUdp() )
                $bodyArray['protocol']['udp']['port'] = $object->getDestPort();
            // a PUT replaces the whole object: without them the source port and the timeouts would be gone in SCM
            if( isset( $bodyArray['protocol'] ) )
            {
                $prot = $object->isTcp() ? 'tcp' : 'udp';
                if( (string)$object->getSourcePort() !== '' )
                    $bodyArray['protocol'][$prot]['source_port'] = $object->getSourcePort();
                foreach( array( 'timeout' => $object->getTimeout(), 'halfclose_timeout' => $object->getHalfcloseTimeout(), 'timewait_timeout' => $object->getTimewaitTimeout() ) as $k => $v )
                    if( (string)$v !== '' && ( $prot === 'tcp' || $k === 'timeout' ) )
                        $bodyArray['protocol'][$prot]['override'][$k] = (int)$v;
            }

            return $bodyArray;
        }
        elseif( get_class( $object ) == "Tag" )
        {
            //SCM-API

            $bodyArray['comments'] = $object->getComments();

            $color = $object->getColor();
            $color = ucwords($color);
            if( $color === "dark green" )
               $color = "Olive";
            $bodyArray['color'] = $color;

            return $bodyArray;
        }
        elseif( get_class( $object ) == "customURLProfile" )
        {
            //SCM-API: /config/security/v1/url-categories - the whole list (PUT replaces it)
            $desc = $object->description();
            if( $desc !== null && $desc !== '' )
                $bodyArray['description'] = $desc;
            $bodyArray['type'] = $object->categoryType();
            $bodyArray['list'] = array_values( $object->getmembers() );

            return $bodyArray;
        }
        elseif( get_class( $object ) == "LogProfile" )
        {
            $tmp_match_list_array = array();
            foreach( $object->type() as $key => $name )
            {
                if( isset($name['notSet']))
                    continue;
                else
                {
                    foreach ($name as $name_key => $type)
                    {
                        $tmp_array = array( "name" => $name_key, "log_type" => $key );

                        foreach ($type as $type_key => $type_value)
                        {
                            $tmp_array[$type_key] =  $type_value ;
                        }
                        $tmp_match_list_array[] = $tmp_array;
                    }
                }
            }
            $bodyArray['match_list'] = $tmp_match_list_array;

            return $bodyArray;
        }
        else
        {
            mwarning( "object: ".get_class($object)." not implemented yet", null, false);
            DH::DEBUGprintDOMDocument($object->xmlroot);
            return $bodyArray;
        }

    }

    private function curlRequest($url, $header = null)
    {
        //GET
        //List
        //get an address

        $this->_createOrRenewCurl();

        curl_setopt($this->_curl_handle, CURLOPT_URL, $url);

        if( $header !== null)
            curl_setopt($this->_curl_handle, CURLOPT_HTTPHEADER, $header);

        curl_setopt($this->_curl_handle, CURLOPT_SSL_VERIFYPEER, FALSE);
        curl_setopt($this->_curl_handle, CURLOPT_RETURNTRANSFER, TRUE);


        if( $this->showApiCalls )
        {
            if( PH::$displayCurlRequest )
            {
                curl_setopt($this->_curl_handle, CURLOPT_FOLLOWLOCATION, TRUE);
                PH::curlTrace($this->_curl_handle);

                curl_setopt($this->_curl_handle, CURLOPT_HEADER, 1);
                curl_setopt($this->_curl_handle, CURLINFO_HEADER_OUT, true);
            }
        }
    }
    /** the API path of a resource type for create / update / delete: security (rules, profiles, URL categories), network (NAT), objects */
    public static function configPathOf( $type )
    {
        if( $type === "nat-rules" )
            return "/config/network/v1/";
        if( $type === "url-categories" || ( ( strpos( (string)$type, "-rules" ) !== FALSE || strpos( (string)$type, "-profiles" ) !== FALSE
                || strpos( (string)$type, "profile-groups" ) !== FALSE ) && $type !== "log-forwarding-profiles" && $type !== "hip-profiles" ) )
            return "/config/security/v1/";
        return "/config/objects/v1/";
    }

    public function sendCreateRequest( $element )
    {
        //sendPOSTRequest()
        //CREATE

        $bodyArray = $this->getDataFromObject( $element );
        if( empty($bodyArray) )
        {
            derr( "empty object - check", $element, false );
        }


        $sub_type = null;
        $folder = null;
        if( isset($bodyArray['folder']) )
        {
            $sub_type = "folder";

            $folder = $bodyArray['folder'];
            if($folder == "Prisma Access")
                //Todo: validate, but it looks like to no longer needed
                //$folder = "Shared";
            unset( $bodyArray['folder'] );
        }
        elseif( isset($bodyArray['snippet']) )
        {
            $sub_type = "snippet";
            $folder = $bodyArray['snippet'];

            unset( $bodyArray['snippet'] );
        }
        elseif( isset($bodyArray['device']) )
        {
            $sub_type = "device";
            $folder = $bodyArray['device'];

            unset( $bodyArray['device'] );
        }


        $url = $this->url_api;

        $type = $this->getTypeURL($element);

        //Fawkes
        #$url .= "/sse/config/v1/" . $type . "?folder=" . $folder;
        //Buckbeak
        if( $this->showApiCalls )
        {
            #PH::print_stdout( $type );
            #PH::print_stdout( $sub_type );
            #PH::print_stdout( $folder );
            #PH::print_stdout();
        }
        $url .= self::configPathOf( $type ) . $type . "?".$sub_type."=" . $folder;

        $body = json_encode($bodyArray);

        $this->sendSCMAPIRequest( "POST", $url, $body);

        /*
        if( $this->showApiCalls )
        {
            PH::print_stdout( "URL: ".$url);
            PH::print_stdout( "BODY: ".$body );
            PH::print_stdout( "METHOD: POST" );
        }

        $this->getAccessToken();
        $header = array( "Content-Type: application/json", "Authorization: Bearer {$this->access_token}");

        $this->curlRequest( $url, $header );

        curl_setopt($this->_curl_handle, CURLOPT_CUSTOMREQUEST, "POST");
        curl_setopt($this->_curl_handle, CURLOPT_POST,           1 );
        curl_setopt($this->_curl_handle, CURLOPT_POSTFIELDS,     $body );


        $response = PH::curlExec($this->_curl_handle);

        $this->displayCurlResponse( $response, $url );
        */
    }

    public function sendPUTRequest( $element )
    {
        //UPDATE
        //PUT

        $bodyArray = $this->getDataFromObject( $element );
        if( empty($bodyArray) )
            derr( "empty object - check", $element, false );

        $url = $this->url_api;

        $type = $this->getTypeURL($element);

        //Fawkes
        #$url .= "/sse/config/v1/" . $type . "/" . $element->getSaseID();
        //Buckbeak
        if( $element->getSaseID() === null || $element->getSaseID() === '' )
            derr( "SCM API update of " . $type . " '" . $element->name() . "': no SCM id (the object was not loaded from SCM)", null, FALSE );
        $url .= self::configPathOf( $type ) . $type . "/" . $element->getSaseID();

        $body = json_encode($bodyArray);

        $this->sendSCMAPIRequest( "PUT", $url, $body);
        /*

        if( $this->showApiCalls )
        {
            PH::print_stdout( "URL: ".$url);
            PH::print_stdout( "BODY: ".$body );
            PH::print_stdout( "METHOD: PUT" );
        }

        $this->getAccessToken();

        $header = array( "Content-Type: application/json", "Authorization: Bearer {$this->access_token}");

        $this->curlRequest( $url, $header );

        curl_setopt($this->_curl_handle, CURLOPT_CUSTOMREQUEST, 'PUT');

        curl_setopt($this->_curl_handle, CURLOPT_POST,           1 );
        curl_setopt($this->_curl_handle, CURLOPT_POSTFIELDS,     $body );


        $response = PH::curlExec($this->_curl_handle);

        $this->displayCurlResponse( $response, $url );
        */
    }

    public function sendDELETERequest($object )
    {
        //DELETE


        $url = $this->url_api;

        $type = $this->getTypeURL($object);

        $saseID = $object->getSaseID();
        if( empty($saseID) )
            derr( "for DELETE request SaseID must be present", null, FALSE );

        #$url .= "/sse/config/v1/" . $type . "/" . $saseID;

        //Buckbeak
        $url .= self::configPathOf( $type ) . $type . "/" . $saseID;

        $this->sendSCMAPIRequest( "DELETE", $url);

        /*

        if( $this->showApiCalls )
        {
            PH::print_stdout( "URL: ".$url);
            #PH::print_stdout( "ID: ".$saseID );
            PH::print_stdout( "METHOD: DELETE" );
        }

        $this->getAccessToken();

        $header = array( "Authorization: Bearer {$this->access_token}");

        $this->curlRequest( $url, $header );

        curl_setopt($this->_curl_handle, CURLOPT_CUSTOMREQUEST, 'DELETE');

        $response = PH::curlExec($this->_curl_handle);

        $this->displayCurlResponse( $response, $url );
        */
    }


    /**
     * sends a request to the SCM API
     *
     * @param string $requestMethod GET|POST|PUT|DELETE
     * @param string $url full URL
     * @param string|false $body JSON body
     * @param bool $exitOnError TRUE: derr() on SCM '_errors' (old behaviour) | FALSE: return error to caller
     * @return array ['http_code' => int, 'response' => string|false, 'json' => array|null, 'errors' => array|null]
     */
    public function sendSCMAPIRequest($requestMethod, $url, $body = false, $exitOnError = TRUE, array $extraHeaders = array() )
    {
        $url = str_replace(' ', '%20', $url);

        if( $this->showApiCalls )
        {
            PH::print_stdout( "URL: ".$url);
            if( $body !== false )
                PH::print_stdout( "BODY: ".$body );
            PH::print_stdout( "METHOD: ".$requestMethod );
        }

        $this->getAccessToken();

        $header = array( "Authorization: Bearer {$this->access_token}");
        if( $body !== false )
            $header[] = "Content-Type: application/json";
        // further headers an API wants (e.g. Enterprise DLP: client-name / service-name)
        foreach( $extraHeaders as $h )
            $header[] = $h;

        $this->curlRequest( $url, $header );

        curl_setopt($this->_curl_handle, CURLOPT_CUSTOMREQUEST, $requestMethod);

        if( $requestMethod == "PUT" || $requestMethod == "POST"  )
        {
            curl_setopt($this->_curl_handle, CURLOPT_POST,           1 );
            curl_setopt($this->_curl_handle, CURLOPT_POSTFIELDS,     $body );
        }

        $response = PH::curlExec($this->_curl_handle);
        $httpCode = (int)curl_getinfo($this->_curl_handle, CURLINFO_HTTP_CODE);
        $curlError = $response === false ? curl_error($this->_curl_handle) : null;
        $jsonArray = ( $response !== false && $response !== '' ) ? json_decode($response, TRUE) : null;

        // every form of error of the APIs (errorsOf): '_errors', 'error' (e.g. NETWORK_IP_RESTRICTED), OAuth, HTTP, curl
        $errors = self::errorsOf( $jsonArray, $httpCode, $response, $curlError );

        // the token is refused: nothing was read or written - the same request with a new token
        if( isset( self::$tokenRetryWait[$this->tokenAttempt] ) && $errors !== null && self::isTokenError( $errors ) )
        {
            $refused = $this->access_token;
            $this->tokenRetryText( self::$tokenRetryWait[$this->tokenAttempt], $url );
            sleep( self::$tokenRetryWait[$this->tokenAttempt] );
            $this->dropAccessToken( $refused );
            $this->tokenAttempt++;
            return $this->sendSCMAPIRequest( $requestMethod, $url, $body, $exitOnError, $extraHeaders );
        }
        $this->tokenAttempt = 0;

        // tenant-wide errors (IP allow list, token): every further request fails the same way - stop with the reason
        // (connection errors are returned: the callers retry them)
        if( $errors !== null && $curlError === null && self::isFatalError( $errors ) )
            derr( self::errorText( $errors, $url ), null, FALSE );

        if( $exitOnError )
        {
            // a write request (POST / PUT / DELETE) that failed: stop - its result is needed
            if( $errors !== null && $requestMethod !== 'GET' )
                derr( self::errorText( $errors, $url ), null, FALSE );
            $this->displayCurlResponse( $response, $url, $jsonArray, $httpCode, $curlError );
        }
        elseif( $this->showApiCalls )
            PH::print_stdout( "HTTP: ".$httpCode." RESPONSE: '".$response."'" );

        return array( 'http_code' => $httpCode, 'response' => $response, 'json' => $jsonArray, 'errors' => $errors );
    }

    /**
     * list part of a SCM API answer:
     *   {"data": [...], "total": n}   config APIs
     *   {"items": [...], "count": n}  IAM
     *   [...]                         some deployment endpoints (e.g. locations)
     * @return array|null ['list' => array, 'total' => int|null] or null for a single object answer
     */
    public static function listOfAnswer( $json, $pageSize = null )
    {
        if( !is_array($json) )
            return null;
        if( $json === array() || array_keys($json) === range(0, count($json) - 1) )
            return array( 'list' => $json, 'total' => null );
        foreach( array('data', 'items') as $k )
        {
            if( array_key_exists($k, $json) && is_array($json[$k]) && ( $json[$k] === array() || array_keys($json[$k]) === range(0, count($json[$k]) - 1) ) )
            {
                $total = null;
                if( isset($json['total']) && is_numeric($json['total']) )
                    $total = (int)$json['total'];
                //"count" is a total only if it is bigger than the page (otherwise it may be the page size)
                elseif( isset($json['count']) && is_numeric($json['count']) && (int)$json['count'] > count($json[$k]) )
                    $total = (int)$json['count'];
                return array( 'list' => $json[$k], 'total' => $total );
            }
        }
        return null;
    }

    /**
     * GET all entries of a SCM API list endpoint (limit/offset pagination), without stopping the script on errors
     *
     * @param string $url_config path incl. optional query, e.g. "/config/network/v1/ike-gateways?folder=Remote Networks",
     *                           or an absolute URL (other host, e.g. IAM / Prisma Browser on api.sase.paloaltonetworks.com)
     * @param int $limit page size
     * @return array ['http_code' => int, 'data' => array|null, 'total' => int|null, 'is_list' => bool, 'raw' => mixed, 'errors' => array|null]
     *               'is_list' FALSE: endpoint returns a single object (e.g. bgp-routing) -> it is stored in 'raw' and 'data'
     */
    public function getSCMResourceAll( $url_config, $limit = 200 )
    {
        $base = ( strpos($url_config, "https://") === 0 ) ? "" : $this->url_api;
        $offset = 0;
        $allData = array();
        $total = null;
        $previousFirst = null;
        $httpCode = null;

        for( $page = 0; $page < 10000; $page++ )
        {
            $url = self::pageUrl( $base . $url_config, $limit, $offset );

            $result = $this->sendSCMAPIRequest( "GET", $url, false, FALSE );
            //rate limit / server error: retry with backoff
            // HTTP 500 is usually not transient (endpoint not available for the tenant): one retry only;
            // 429 / 502 / 503 / 504 / connection problems: up to 4 retries with backoff
            for( $attempt = 0; $attempt < ( $result['http_code'] == 500 ? 1 : 4 ) && ( $result['http_code'] == 429 || $result['http_code'] >= 500 || $result['response'] === false ); $attempt++ )
            {
                if( $result['http_code'] == 429 )
                    $this->rateLimitedAnswers++;
                sleep( (int)pow(2, $attempt + 1) );
                $result = $this->sendSCMAPIRequest( "GET", $url, false, FALSE );
            }
            $httpCode = $result['http_code'];

            //a large page refused (400): the same list with pages of 1000 before anything else
            if( $result['errors'] !== null && $offset == 0 && $result['http_code'] == 400 && $limit > 1000 )
                return $this->getSCMResourceAll( $url_config, 1000 );

            //some deployment endpoints answer 'Access denied' / 400 on limit/offset - retry the first page without them
            if( $result['errors'] !== null && $offset == 0 && in_array($result['http_code'], array(400, 403), TRUE) )
            {
                if( $this->showApiCalls )
                    PH::print_stdout( "   retry without limit/offset: " . $url_config );
                $retry = $this->sendSCMAPIRequest( "GET", $base . $url_config, false, FALSE );
                if( $retry['errors'] === null )
                {
                    $list = self::listOfAnswer( $retry['json'] );
                    if( $list !== null )
                        return array( 'http_code' => $retry['http_code'], 'data' => $list['list'], 'total' => $list['total'] !== null ? $list['total'] : count($list['list']), 'is_list' => true, 'raw' => null, 'errors' => null, 'paginated' => false );
                    return array( 'http_code' => $retry['http_code'], 'data' => $retry['json'], 'total' => null, 'is_list' => false, 'raw' => $retry['json'], 'errors' => null, 'paginated' => false );
                }
            }

            if( $result['errors'] !== null )
                return array( 'http_code' => $result['http_code'], 'data' => null, 'total' => null, 'is_list' => false, 'raw' => $result['json'], 'errors' => $result['errors'] );

            $list = self::listOfAnswer( $result['json'] );
            if( $list === null )
            {
                //single object endpoint (no list wrapper)
                return array( 'http_code' => $result['http_code'], 'data' => $result['json'], 'total' => null, 'is_list' => false, 'raw' => $result['json'], 'errors' => null );
            }

            $entries = $list['list'];
            if( self::isListWithoutPages( $url_config ) )
                return array( 'http_code' => $httpCode, 'data' => $entries, 'total' => count($entries), 'is_list' => true, 'raw' => null, 'errors' => null );
            //endpoint ignores offset: the same page again -> stop
            $first = count($entries) > 0 ? json_encode($entries[0]) : null;
            if( $page > 0 && $first !== null && $first === $previousFirst )
                break;
            $previousFirst = $first;

            foreach( $entries as $entry )
                $allData[] = $entry;
            if( $list['total'] !== null )
                $total = $list['total'];

            if( count($entries) == 0 )
                break;
            if( $total !== null && count($allData) >= $total )
                break;
            if( $total === null && count($entries) < $limit )
                break;
            //the server may cap the page size below $limit: continue after the entries really received
            $offset += count($entries);
        }

        $answer = array( 'http_code' => $httpCode, 'data' => $allData, 'total' => $total !== null ? $total : count($allData), 'is_list' => true, 'raw' => null, 'errors' => null );
        return $this->completeByIds( $url_config, $limit, $answer );
    }

    /**
     * number of different ids of a list answer; null if an entry has no id (then rows are the only measure)
     */
    public static function distinctIds( $data )
    {
        if( !is_array($data) )
            return null;
        $ids = array();
        foreach( $data as $e )
        {
            if( !is_array($e) || !isset($e['id']) || !is_scalar($e['id']) )
                return null;
            $ids[(string)$e['id']] = true;
        }
        return count($ids);
    }

    /** @var int answers HTTP 429 (rate limit) of getSCMResourceAll() / getSCMResourceAllParallel(), retried (statistics) */
    public $rateLimitedAnswers = 0;

    /** @var int lists read again because the pages held fewer different ids than "total" (statistics) */
    public $incompleteListsReread = 0;

    /**
     * pages without an order can repeat entries of one page on another and leave out others: as many rows as "total",
     * fewer different ids. Such a list is read again in the order of the ids (sort=id), without the repeated entries;
     * the answer with more different ids is returned (a list without ids or an endpoint without "sort": unchanged)
     */
    private function completeByIds( $url, $limit, $answer )
    {
        if( $answer['errors'] !== null || !$answer['is_list'] || !is_array($answer['data']) || $answer['total'] === null )
            return $answer;
        $distinct = self::distinctIds( $answer['data'] );
        if( $distinct === null || $distinct >= $answer['total'] || preg_match('/[?&]sort=/', $url) )
            return $answer;
        $this->incompleteListsReread++;
        PH::print_stdout( "   ! " . $url . ": " . count($answer['data']) . " rows, but " . $distinct . " different ids of " . $answer['total'] . " - read again in the order of the ids (sort=id)" );
        $again = $this->getSCMResourceAll( $url . ( strpos($url, "?") !== FALSE ? "&" : "?" ) . "sort=id", $limit );
        $againDistinct = $again['errors'] === null ? self::distinctIds( $again['data'] ) : null;
        if( $againDistinct === null || $againDistinct <= $distinct )
            return self::uniqueById( $answer );
        return self::uniqueById( $again );
    }

    /** list answer without repeated ids */
    private static function uniqueById( $answer )
    {
        $seen = array();
        $data = array();
        foreach( $answer['data'] as $e )
        {
            $id = (string)$e['id'];
            if( isset($seen[$id]) )
                continue;
            $seen[$id] = true;
            $data[] = $e;
        }
        $answer['data'] = $data;
        return $answer;
    }

    /** @var int number of HTTP requests sent by getSCMResourceAllParallel() (statistics) */
    public $parallelRequests = 0;

    /** @var CurlMultiHandle|null the requests on the way of every getSCMResourceAllParallel() that runs */
    private $multi = null;
    /** @var int number of these requests - $parallel of getSCMResourceAllParallel() is the limit of all together */
    private $multiRunning = 0;
    /** @var array (int)handle id => curl_multi_info_read() of the requests answered, not taken yet by their caller */
    private $multiAnswered = array();

    /** the requests on the way go on; the answered ones are kept for the call they belong to */
    private function multiRead(): void
    {
        do {
            $status = curl_multi_exec( $this->multi, $active );
        } while( $status === CURLM_CALL_MULTI_PERFORM );
        while( ( $info = curl_multi_info_read( $this->multi ) ) !== FALSE )
            $this->multiAnswered[(int)$info['handle']] = $info;
    }

    /** waits (at most a second) until something arrives for one of the requests on the way */
    public function waitForAnswers(): void
    {
        if( $this->multi === null || $this->multiRunning === 0 )
        {
            usleep( 100000 );
            return;
        }
        $this->multiRead();
        if( count( $this->multiAnswered ) === 0 && curl_multi_select( $this->multi, 1.0 ) === -1 )
            usleep( 20000 );
    }

    /**
     * GET all entries of several SCM API list endpoints in parallel (curl_multi, limit/offset pagination)
     *
     * - the first page of every URL is requested in parallel (max. $parallel requests at the same time)
     * - when the first page returns 'total', the remaining pages are requested in parallel as well
     *   (offsets based on the number of entries really received - works if the server caps the page size)
     * - HTTP 429 / 5xx / curl errors: retried up to 4 times with backoff (Retry-After honoured)
     * - first page answers 400 / 403 or no list: the URL is fetched again sequentially with getSCMResourceAll()
     *   (retry without limit / offset, single object answers)
     *
     * Called in a fiber: suspended while its requests are on the way, so several calls run at the same time (they share
     * the limit $parallel); the caller of the fibers waits with waitForAnswers().
     *
     * @param string[] $urls key => path incl. query (or absolute URL)
     * @param int $limit page size
     * @param int $parallel max. concurrent requests
     * @param bool $firstPageOnly only the first page of every URL (e.g. limit 1 for "total"): no further pages, no
     *             completion
     * @return array key => same structure as getSCMResourceAll()
     */
    public function getSCMResourceAllParallel( $urls, $limit = 200, $parallel = 8, $firstPageOnly = FALSE )
    {
        $parallel = max( 1, (int)$parallel );
        $results = array();
        $state = array();      // key => ['pages' => offset => entries, 'total' => int|null, 'http_code' => int, 'page_size' => int]
        $queue = array();      // [key, offset, attempt, not_before]
        $sequential = array();

        foreach( $urls as $key => $u )
        {
            $state[$key] = array( 'pages' => array(), 'total' => null, 'http_code' => null, 'page_size' => null, 'error' => null );
            $queue[] = array( $key, 0, 0, 0 );
        }

        if( $this->multi === null )
            $this->multi = curl_multi_init();
        $mh = $this->multi;
        $inFiber = Fiber::getCurrent() !== null;
        $running = array();    // (int)handle id => [handle, key, offset, attempt, token]
        $tokenAttempts = array();   // key|offset => requests repeated with a new token
        $tokenTextUntil = 0;

        while( count($queue) > 0 || count($running) > 0 )
        {
            //start requests
            $now = microtime(TRUE);
            foreach( $queue as $i => $job )
            {
                if( $this->multiRunning >= $parallel )
                    break;
                if( $job[3] > $now )
                    continue;
                list( $key, $offset, $attempt ) = $job;
                unset( $queue[$i] );
                if( $state[$key]['error'] !== null )
                    continue;

                $this->getAccessToken();
                $base = ( strpos($urls[$key], "https://") === 0 ) ? "" : $this->url_api;
                $url = self::pageUrl( str_replace( ' ', '%20', $base . $urls[$key] ), $limit, $offset );
                if( $this->showApiCalls )
                    PH::print_stdout( "URL: " . $url . "\nMETHOD: GET (parallel)" );

                $ch = curl_init();
                curl_setopt( $ch, CURLOPT_URL, $url );
                curl_setopt( $ch, CURLOPT_HTTPHEADER, array( "Authorization: Bearer {$this->access_token}" ) );
                curl_setopt( $ch, CURLOPT_SSL_VERIFYPEER, FALSE );
                curl_setopt( $ch, CURLOPT_RETURNTRANSFER, TRUE );
                curl_setopt( $ch, CURLOPT_HEADER, TRUE );
                curl_setopt( $ch, CURLOPT_TIMEOUT, 300 );
                curl_multi_add_handle( $mh, $ch );
                $running[(int)$ch] = array( $ch, $key, $offset, $attempt, $this->access_token );
                $this->parallelRequests++;
                $this->multiRunning++;
            }
            $queue = array_values( $queue );

            $this->multiRead();
            $answered = array_intersect_key( $this->multiAnswered, $running );
            if( count($answered) == 0 )
            {
                if( $inFiber )
                    Fiber::suspend();
                elseif( count($running) == 0 )
                    usleep( 200000 );
                else
                    $this->waitForAnswers();
                continue;
            }

            foreach( $answered as $id => $info )
            {
                unset( $this->multiAnswered[$id] );
                $this->multiRunning--;
                $ch = $info['handle'];
                list( , $key, $offset, $attempt, $token ) = $running[(int)$ch];
                unset( $running[(int)$ch] );

                $raw = curl_multi_getcontent( $ch );
                $httpCode = (int)curl_getinfo( $ch, CURLINFO_HTTP_CODE );
                $headerSize = (int)curl_getinfo( $ch, CURLINFO_HEADER_SIZE );
                $curlError = $info['result'] !== CURLE_OK ? curl_error($ch) : null;
                curl_multi_remove_handle( $mh, $ch );

                $headers = $raw !== null && $raw !== false ? substr( $raw, 0, $headerSize ) : '';
                $body = $raw !== null && $raw !== false ? substr( $raw, $headerSize ) : '';
                $json = $body !== '' && $body !== false ? json_decode( $body, TRUE ) : null;
                if( $this->showApiCalls )
                    PH::print_stdout( "HTTP: " . $httpCode . " (parallel) " . $urls[$key] . " offset " . $offset );

                //retry: rate limit, server errors, connection problems
                if( $httpCode == 429 )
                    $this->rateLimitedAnswers++;
                if( ( $curlError !== null || $httpCode == 429 || $httpCode >= 500 ) && $attempt < ( $httpCode == 500 ? 1 : 4 ) )
                {
                    $wait = pow( 2, $attempt + 1 );
                    if( preg_match( '/^Retry-After:\s*(\d+)/mi', $headers, $m ) )
                        $wait = max( $wait, (int)$m[1] );
                    $queue[] = array( $key, $offset, $attempt + 1, microtime(TRUE) + $wait );
                    continue;
                }

                $answerErrors = self::errorsOf( $json, $httpCode, $body, $curlError );
                // the token is refused: the same request again with a new one (one message for the requests running together)
                $n = $tokenAttempts[$key . '|' . $offset] ?? 0;
                if( isset( self::$tokenRetryWait[$n] ) && $answerErrors !== null && self::isTokenError( $answerErrors ) )
                {
                    $tokenAttempts[$key . '|' . $offset] = $n + 1;
                    $wait = self::$tokenRetryWait[$n];
                    if( microtime(TRUE) >= $tokenTextUntil )
                        $this->tokenRetryText( $wait, $urls[$key] );
                    $tokenTextUntil = microtime(TRUE) + $wait;
                    $this->dropAccessToken( $token );
                    $queue[] = array( $key, $offset, $attempt, microtime(TRUE) + $wait );
                    continue;
                }
                // tenant-wide errors (IP allow list, token): stop with the reason (connection errors are retried)
                if( $answerErrors !== null && $curlError === null && self::isFatalError( $answerErrors ) )
                    derr( self::errorText( $answerErrors, $urls[$key] ), null, FALSE );
                $list = $answerErrors === null ? self::listOfAnswer( $json ) : null;
                if( $list === null )
                {
                    if( $offset == 0 && $curlError === null && !self::isFatalError( $answerErrors ) && ( $httpCode < 400 || in_array($httpCode, array(400, 403), TRUE) ) )
                    {
                        //single object or limit/offset not accepted: sequential path
                        $sequential[$key] = true;
                        $state[$key]['error'] = 'sequential';
                        continue;
                    }
                    $errors = $answerErrors !== null ? $answerErrors : array( array( 'code' => 'HTTP ' . $httpCode, 'message' => 'no list in the answer', 'details' => $json !== null ? $json : $body ) );
                    $state[$key]['error'] = $errors;
                    $state[$key]['http_code'] = $httpCode;
                    continue;
                }

                $entries = $list['list'];
                $state[$key]['pages'][$offset] = $entries;
                $state[$key]['http_code'] = $httpCode;
                if( $list['total'] !== null )
                    $state[$key]['total'] = $list['total'];
                //one answer with everything
                if( self::isListWithoutPages( $urls[$key] ) )
                {
                    $state[$key]['total'] = count($entries);
                    continue;
                }

                if( $firstPageOnly )
                    continue;
                if( $offset == 0 )
                {
                    $n = count($entries);
                    $total = $state[$key]['total'];
                    if( $n > 0 && $total !== null && $total > $n )
                    {
                        //all remaining pages at once
                        $state[$key]['page_size'] = $n;
                        for( $o = $n; $o < $total; $o += $n )
                            $queue[] = array( $key, $o, 0, 0 );
                    }
                    elseif( $n > 0 && $total === null && $n >= $limit )
                        $queue[] = array( $key, $n, 0, 0 );
                }
                elseif( $state[$key]['total'] === null && count($entries) >= $limit )
                    $queue[] = array( $key, $offset + count($entries), 0, 0 );
            }
        }
        foreach( $urls as $key => $u )
        {
            if( isset($sequential[$key]) )
            {
                $results[$key] = $this->getSCMResourceAll( $u, $limit );
                continue;
            }
            $st = $state[$key];
            if( $st['error'] !== null )
            {
                $results[$key] = array( 'http_code' => $st['http_code'], 'data' => null, 'total' => null, 'is_list' => false, 'raw' => null, 'errors' => $st['error'] );
                continue;
            }
            ksort( $st['pages'] );
            $data = array();
            foreach( $st['pages'] as $entries )
                foreach( $entries as $e )
                    $data[] = $e;
            if( $firstPageOnly )
            {
                $results[$key] = array( 'http_code' => $st['http_code'], 'data' => $data, 'total' => $st['total'], 'is_list' => true, 'raw' => null, 'errors' => null );
                continue;
            }
            //incomplete (page missing / total changed while reading): sequential
            if( $st['total'] !== null && count($data) < $st['total'] )
            {
                $results[$key] = $this->getSCMResourceAll( $u, $limit );
                continue;
            }
            $results[$key] = $this->completeByIds( $u, $limit,
                array( 'http_code' => $st['http_code'], 'data' => $data, 'total' => $st['total'] !== null ? $st['total'] : count($data), 'is_list' => true, 'raw' => null, 'errors' => null ) );
        }
        return $results;
    }

    /**
     * GET all entries of a cursor paginated list endpoint (e.g. Prisma Browser /seb-api/v1/*), without stopping on errors
     * list key: data | items | results; next cursor: pageInfo.nextCursor | pageInfo.endCursor | pageInfo.cursor | next_cursor
     *
     * @param string $url absolute URL or path below url_api
     * @return array same structure as getSCMResourceAll()
     */
    public function getCursorResourceAll( $url, $limit = 1000, $maxPages = 1000 )
    {
        if( strpos($url, "https://") !== 0 )
            $url = $this->url_api . $url;

        $all = array();
        $cursor = null;
        $httpCode = null;
        for( $page = 0; $page < $maxPages; $page++ )
        {
            $pageUrl = $url . ( strpos($url, "?") !== FALSE ? "&" : "?" ) . "limit=" . $limit;
            if( $cursor !== null )
                $pageUrl .= "&cursor=" . rawurlencode($cursor);

            $result = $this->sendSCMAPIRequest( "GET", $pageUrl, false, FALSE );
            $httpCode = $result['http_code'];

            //limit not accepted: first page without it
            if( $result['errors'] !== null && $page == 0 && $httpCode == 400 )
                $result = $this->sendSCMAPIRequest( "GET", $url, false, FALSE );

            if( $result['errors'] !== null )
                return array( 'http_code' => $result['http_code'], 'data' => null, 'total' => null, 'is_list' => false, 'raw' => $result['json'], 'errors' => $result['errors'] );

            $json = $result['json'];
            $listKey = null;
            foreach( array('data', 'items', 'results') as $k )
            {
                if( is_array($json) && isset($json[$k]) && is_array($json[$k]) && ( $json[$k] === array() || array_keys($json[$k]) === range(0, count($json[$k]) - 1) ) )
                {
                    $listKey = $k;
                    break;
                }
            }
            if( $listKey === null )
                return array( 'http_code' => $httpCode, 'data' => $json, 'total' => null, 'is_list' => false, 'raw' => $json, 'errors' => null );

            foreach( $json[$listKey] as $entry )
                $all[] = $entry;

            $next = null;
            $pageInfo = isset($json['pageInfo']) && is_array($json['pageInfo']) ? $json['pageInfo'] : array();
            foreach( array('nextCursor', 'endCursor', 'cursor', 'next') as $k )
            {
                if( isset($pageInfo[$k]) && is_string($pageInfo[$k]) && $pageInfo[$k] !== "" )
                {
                    $next = $pageInfo[$k];
                    break;
                }
            }
            if( $next === null && isset($json['next_cursor']) && is_string($json['next_cursor']) && $json['next_cursor'] !== "" )
                $next = $json['next_cursor'];
            if( isset($pageInfo['hasNextPage']) && !$pageInfo['hasNextPage'] )
                $next = null;

            if( $next === null || $next === $cursor || count($json[$listKey]) == 0 )
                break;
            $cursor = $next;
        }

        return array( 'http_code' => $httpCode, 'data' => $all, 'total' => count($all), 'is_list' => true, 'raw' => null, 'errors' => null );
    }

    ///////Prisma Access egress IP API (separate API key, not OAuth)
    //https://docs.paloaltonetworks.com/prisma-access/administration/prisma-access-setup/retrieve-ip-addresses-for-prisma-access/retrieve-ip-addresses-for-prisma-access-cloud-management

    static public $egressIPKeystorePrefix = "egressip_tsg_id";

    /**
     * reads the tenant egress-IP API key from .panconfkeystore (entry 'egressip_tsg_id<TSG>'), asks for it if not available and stores it
     */
    public function getEgressIPApiKey( $TSGid = null, $promptForKey = TRUE )
    {
        if( $TSGid === null )
            $TSGid = $this->apihost;
        $host = self::$egressIPKeystorePrefix . $TSGid;

        PanAPIConnector::loadConnectorsFromUserHome();

        foreach( PanAPIConnector::$savedConnectors as $connector )
        {
            if( $connector->apihost == $host )
                return $connector->apikey;
        }

        if( !$promptForKey )
            return null;

        PH::print_stdout(" ** Please enter Prisma Access egress-IP API key (header-api-key) for TSG: ".$TSGid);
        PH::print_stdout("    [Prisma Access > Infrastructure Settings > Egress IP API]");
        $handle = fopen("php://stdin", "r");
        $key = trim( (string)fgets($handle) );

        if( $key === "" )
            return null;

        PanAPIConnector::$savedConnectors[] = new PanAPIConnector($host, $key);
        PanAPIConnector::saveConnectorsToUserHome();

        return $key;
    }

    /**
     * @param string $apiKey
     * @param string $serviceType all|remote_network|gp_gateway|gp_portal|swg_proxy|rbi
     * @param string $addrType all|active|service_ip|auth_cache_service|network_load_balancer
     * @param string $location all|deployed
     * @param string $environment prod8 (default) | prod6 | prod (older tenants) | prod<N>
     * @return array ['http_code' => int, 'json' => array|null, 'errors' => array|null, 'url' => string]
     */
    public function getPrismaAccessEgressIP( $apiKey, $serviceType = "remote_network", $addrType = "all", $location = "all", $environment = "prod8" )
    {
        if( PH::$saseQAapi )
            $url = "https://api.lab.datapath.prismaaccess.com/getPrismaAccessIP/v2";
        elseif( preg_match( '/^prod[0-9]{0,2}$/', (string)$environment ) )
            $url = "https://api." . $environment . ".datapath.prismaaccess.com/getPrismaAccessIP/v2";
        else
            derr( "egress-IP API environment: prod8 | prod6 | prod | prod<N> - not '" . $environment . "'", null, FALSE );

        $body = json_encode( array( 'serviceType' => $serviceType, 'addrType' => $addrType, 'location' => $location ) );
        $header = array( "header-api-key: ".$apiKey, "Content-Type: application/json" );

        if( $this->showApiCalls )
        {
            PH::print_stdout( "URL: ".$url );
            PH::print_stdout( "BODY: ".$body );
        }

        $this->curlRequest( $url, $header );
        curl_setopt($this->_curl_handle, CURLOPT_POST, 1 );
        curl_setopt($this->_curl_handle, CURLOPT_POSTFIELDS, $body );

        $response = PH::curlExec($this->_curl_handle);
        $httpCode = (int)curl_getinfo($this->_curl_handle, CURLINFO_HTTP_CODE);
        $json = ( $response !== false && $response !== '' ) ? json_decode($response, TRUE) : null;

        if( $this->showApiCalls )
            PH::print_stdout( "HTTP: ".$httpCode." RESPONSE: '".$response."'" );

        $errors = self::errorsOf( $json, $httpCode, $response, $response === false ? curl_error($this->_curl_handle) : null );
        if( $errors === null && ( !is_array($json) || ( isset($json['status']) && $json['status'] !== 'success' ) ) )
            $errors = array( array( 'code' => 'HTTP ' . $httpCode, 'message' => 'egress IP API: ' . ( is_array($json) && isset($json['status']) ? 'status ' . $json['status'] : 'no answer' ),
                'details' => $json !== null ? $json : $response ) );

        return array( 'http_code' => $httpCode, 'json' => $json, 'errors' => $errors, 'url' => $url );
    }


    /**
     * the errors of an answer of the SCM / SASE APIs, in one form - the APIs answer errors in different ways:
     *   {"_errors": [{"code", "message", "details"}], "_request_id"}           config APIs
     *   {"error": {"code", "message", "message_id"}}                            API gateway (e.g. NETWORK_IP_RESTRICTED)
     *   {"error": "invalid_client", "error_description": "..."}                 OAuth (token)
     *   {"errors": [...]} / {"msg": "Access denied"} / {"message": "Forbidden"}  other endpoints / gateways
     *   HTTP >= 400 with another body (HTML, empty), no JSON at all, curl errors (connection, TLS, proxy)
     *
     * @return array|null list of array( 'code' => string, 'message' => string, 'details' => mixed ) - null: no error
     */
    public static function errorsOf( $json, $httpCode = 0, $response = null, $curlError = null )
    {
        $httpCode = (int)$httpCode;
        if( $curlError !== null && $curlError !== '' )
            return array( array( 'code' => 'CURL', 'message' => 'curl error: ' . $curlError, 'details' => null ) );
        if( $response === false )
            return array( array( 'code' => 'CURL', 'message' => 'no answer (connection)', 'details' => null ) );

        $one = function( $e, $fallbackCode ) {
            if( !is_array( $e ) )
                return array( 'code' => (string)$fallbackCode, 'message' => (string)$e, 'details' => null );
            $code = $e['code'] ?? ( $e['error_code'] ?? ( $e['errorCode'] ?? $fallbackCode ) );
            $msg = $e['message'] ?? ( $e['msg'] ?? ( $e['error_description'] ?? ( $e['detail'] ?? '' ) ) );
            $details = $e['details'] ?? ( isset( $e['message_id'] ) ? array( 'message_id' => $e['message_id'] ) : null );
            return array( 'code' => is_scalar( $code ) ? (string)$code : json_encode( $code ), 'message' => is_scalar( $msg ) ? (string)$msg : json_encode( $msg ),
                'details' => $details );
        };
        $isList = function( $v ) { return is_array( $v ) && $v !== array() && array_keys( $v ) === range( 0, count( $v ) - 1 ); };

        if( is_array( $json ) )
        {
            if( isset( $json['_errors'] ) && is_array( $json['_errors'] ) && $json['_errors'] !== array() )
                return array_map( function( $e ) use ( $one, $httpCode ) { return $one( $e, $httpCode ? 'HTTP ' . $httpCode : 'ERROR' ); },
                    $isList( $json['_errors'] ) ? $json['_errors'] : array( $json['_errors'] ) );
            if( isset( $json['error'] ) && $json['error'] !== null && $json['error'] !== '' && $json['error'] !== FALSE )
            {
                if( is_string( $json['error'] ) )
                    return array( array( 'code' => $json['error'], 'message' => (string)( $json['error_description'] ?? ( $json['message'] ?? $json['error'] ) ), 'details' => null ) );
                return array_map( function( $e ) use ( $one, $httpCode ) { return $one( $e, $httpCode ? 'HTTP ' . $httpCode : 'ERROR' ); },
                    $isList( $json['error'] ) ? $json['error'] : array( $json['error'] ) );
            }
            if( isset( $json['errors'] ) && is_array( $json['errors'] ) && $json['errors'] !== array() && !isset( $json['data'] ) )
                return array_map( function( $e ) use ( $one, $httpCode ) { return $one( $e, $httpCode ? 'HTTP ' . $httpCode : 'ERROR' ); },
                    $isList( $json['errors'] ) ? $json['errors'] : array( $json['errors'] ) );
            if( isset( $json['msg'] ) && is_string( $json['msg'] ) && !isset( $json['data'] ) && ( $httpCode >= 400 || stripos( $json['msg'], 'denied' ) !== FALSE ) )
                return array( array( 'code' => stripos( $json['msg'], 'denied' ) !== FALSE ? 'ACCESS_DENIED' : 'HTTP ' . $httpCode, 'message' => $json['msg'], 'details' => null ) );
        }
        if( $httpCode >= 400 )
        {
            $msg = is_array( $json ) && isset( $json['message'] ) && is_scalar( $json['message'] ) ? (string)$json['message'] : 'HTTP ' . $httpCode;
            $body = is_array( $json ) ? $json : ( is_string( $response ) ? substr( trim( strip_tags( $response ) ), 0, 300 ) : null );
            return array( array( 'code' => 'HTTP ' . $httpCode, 'message' => $msg, 'details' => $body !== '' ? $body : null ) );
        }
        if( $json === null && is_string( $response ) && trim( $response ) !== '' )
            return array( array( 'code' => 'NO_JSON', 'message' => 'the answer is no JSON', 'details' => substr( trim( strip_tags( $response ) ), 0, 300 ) ) );
        return null;
    }

    /** what to do about a known error code */
    const ERROR_HINTS = array(
        // Trusted IP List: the web interface and the API of a tenant; set on a parent tenant it is inherited by its children
        'NETWORK_IP_RESTRICTED' => 'the public IP address this host reaches the API from (after NAT / proxy) is not in the Trusted IP List of the tenant: Strata Cloud Manager, System Settings > Trusted IP List (hub: Common Services > Trusted IP List) - in a multitenant hierarchy also the list of every parent tenant applies (inherited top-down); IPv4 addresses or ranges only',
        'invalid_client' => 'client_id / client_secret of the service account are not valid (pan-os-php type=key-manager add=scm-service-account file=…)',
        'invalid_scope' => 'the service account has no access to this TSG (tsg_id) - or the tenant is not in the production environment (QA: shadow-saseapiqa)',
        'HTTP 401' => 'the access token is not accepted - service account / TSG',
        'AUTHN_INVALID_TOKEN' => 'the API refused the access token, also new ones - problem of the API (try again later) or of the service account',
        'HTTP 403' => 'the role of the service account does not allow this (Strata Cloud Manager: Identity & Access, roles of the service account)',
        'ACCESS_DENIED' => 'the role of the service account does not allow this (Strata Cloud Manager: Identity & Access, roles of the service account)',
        'HTTP 429' => 'too many requests - rate limit of the API, try again later',
        'CURL' => 'no connection to the API - internet access, proxy, DNS, TLS',
    );

    /** the errors of errorsOf() as one line each: code: message (details), with a hint for known codes */
    public static function errorText( $errors, $url = null )
    {
        $lines = array();
        foreach( (array)$errors as $e )
        {
            if( !is_array( $e ) )
            {
                $lines[] = (string)$e;
                continue;
            }
            $code = (string)( $e['code'] ?? '' );
            $msg = (string)( $e['message'] ?? '' );
            $line = ( $code !== '' && $code !== $msg ? $code . ': ' : '' ) . $msg;
            if( isset( $e['details'] ) && $e['details'] !== null && $e['details'] !== array() )
                $line .= ' (' . ( is_scalar( $e['details'] ) ? (string)$e['details'] : json_encode( $e['details'], JSON_UNESCAPED_SLASHES ) ) . ')';
            if( isset( self::ERROR_HINTS[$code] ) )
                $line .= ' - ' . self::ERROR_HINTS[$code];
            $lines[] = $line;
        }
        $text = implode( "\n", $lines );
        if( $url !== null )
            $text = "SCM API: " . self::urlWithoutQuerySecrets( $url ) . "\n" . $text;
        return $text;
    }

    /** a URL for a message: without secrets of the query (client_secret, token, key) */
    private static function urlWithoutQuerySecrets( $url )
    {
        return preg_replace( '/([?&](?:client_secret|access_token|token|key|api_key)=)[^&]*/i', '$1***', (string)$url );
    }

    /**
     * errors that make every further request fail as well (connection, authentication, IP allow list): the script stops;
     * other errors (an endpoint the tenant does not have, no rights for one area) are reported and the script continues
     */
    public static function isFatalError( $errors )
    {
        foreach( (array)$errors as $e )
        {
            $code = is_array( $e ) ? (string)( $e['code'] ?? '' ) : '';
            // not HTTP 401 / 403 alone: optional endpoints answer them when a product is not licensed
            if( in_array( $code, array( 'CURL', 'NETWORK_IP_RESTRICTED', 'HTTP 407', 'invalid_client', 'invalid_scope', 'invalid_grant',
                'unauthorized_client', 'INVALID_TOKEN', 'TOKEN_EXPIRED' ), TRUE ) )
                return TRUE;
            if( stripos( $code, 'IP_RESTRICT' ) !== FALSE || stripos( $code, 'TOKEN' ) !== FALSE )
                return TRUE;
        }
        return FALSE;
    }

    /** @var int sendSCMAPIRequest(): the current request was repeated so often with a new token */
    private $tokenAttempt = 0;

    /** seconds to wait before a request is repeated with a new access token */
    public static $tokenRetryWait = array( 2, 10, 30 );

    /** the API refuses the access token (AUTHN_INVALID_TOKEN, expired): it also happens with a token just issued */
    public static function isTokenError( $errors ): bool
    {
        foreach( (array)$errors as $e )
            if( is_array( $e ) && ( stripos( (string)( $e['code'] ?? '' ), 'INVALID_TOKEN' ) !== FALSE || stripos( (string)( $e['code'] ?? '' ), 'TOKEN_EXPIRED' ) !== FALSE ) )
                return TRUE;
        return FALSE;
    }

    /** the token of a refused request is not used again: getAccessToken() asks for a new one (not when another request did so already) */
    private function dropAccessToken( $refused ): void
    {
        if( $this->access_token === $refused )
            $this->access_token = null;
    }

    private function tokenRetryText( $wait, $url ): void
    {
        PH::print_stdout( "     ! access token refused by the API - new token, again in " . $wait . "s: " . self::urlWithoutQuerySecrets( $url ) );
    }

    private function displayCurlResponse( $response, $url, $jsonArray = null, $httpCode = 0, $curlError = null )
    {
        if( $jsonArray === null && is_string( $response ) )
            $jsonArray = json_decode($response, TRUE);

        $errors = self::errorsOf( $jsonArray, $httpCode, $response, $curlError );
        if( $errors !== null )
        {
            // config API errors ('_errors') always stopped the script; tenant-wide errors stop it as well
            if( isset( $jsonArray['_errors'] ) || self::isFatalError( $errors ) )
                derr( self::errorText( $errors, $url ), null, FALSE );
            PH::print_stdout( "         x SCM API: " . str_replace( "\n", "\n           ", self::errorText( $errors, $url ) ) );
        }

        if( $this->showApiCalls )
        {
            print "RESPONSE: '".$response . "'\n";
            //check ID from response and add it to config file
            //{"id":"8b9fd854-ad26-4d38-909a-ca24bf9ff7f0","name":"sven3","folder":"All","description":{},"ip_netmask":"4.5.6.7"}

            print_r( $jsonArray );
            if( $jsonArray !== null && isset($jsonArray['id']) )
            {
                $saseID = $jsonArray['id'];
                PH::print_stdout( "ID: ".$saseID);
            }

        }

    }


    private function SCM_API_arrayToXml(&$dom, &$parentNode, $data): void
    {
        foreach ($data as $key => $value)
        {
            // Skip metadata keys not needed in the final XML tags
            if (in_array($key, ['id', 'name', 'folder', 'snippet', 'device', 'description']))
                continue;

            // Handle naming convention: convert underscores to dashes
            $tagName = str_replace('_', '-', $key);

            if( is_array($value) )
            {
                // Check if this is a list of entries (numeric keys)
                if( isset($value[0]) && is_array($value[0]) )
                {
                    $container = $dom->createElement($tagName);
                    $parentNode->appendChild($container);

                    foreach ($value as $item)
                    {
                        $entry = $dom->createElement('entry');
                        // If the item has a 'name', use it as an attribute
                        if (isset($item['name']))
                        {
                            $entry->setAttribute('name', $item['name']);
                            unset($item['name']); // Remove so it doesn't become a child tag
                        }
                        $container->appendChild($entry);
                        $this->SCM_API_arrayToXml($dom, $entry, $item);
                    }
                }
                else
                {
                    // Regular associative nested array
                    $element = $dom->createElement($tagName);
                    $parentNode->appendChild($element);
                    $this->SCM_API_arrayToXml($dom, $element, $value);
                }
            }
            else
            {
                // It's a flat value
                // Custom logic for specific values like cloud-inline-analysis
                if( $value == '1' || $value == '0' )
                    $value = ($value == '1') ? 'yes' : 'no';

                if( is_numeric($tagName) )
                    $tagName = "member";

                $element = $dom->createElement($tagName, PH::panosphp_htmlspecialchars($value));
                $parentNode->appendChild($element);
            }
        }
    }

    private function SCM_API_prepareMethodForImport( $data, &$dom, &$rootEntry)
    {
        $dom = new DOMDocument('1.0', 'utf-8');
        $dom->formatOutput = true;

        // Create the root entry element
        $rootEntry = $dom->createElement('entry');
        $dom->appendChild($rootEntry);

        $entry = $dom->firstChild;
        if( isset($data['name'] ) )
            $entry->setAttribute( 'name', $data['name'] );
        if( isset($data['id'] ) )
            $entry->setAttribute( 'uuid', $data['id'] );
    }

    /** SCM field -> PAN-OS tag of custom applications / application filters (booleans yes / no) */
    const SCM_APP_FLAGS = array(
        'applications' => array( 'evasive' => 'evasive-behavior', 'excessive_bandwidth_use' => 'consume-big-bandwidth',
            'used_by_malware' => 'used-by-malware', 'transfers_files' => 'able-to-transfer-file',
            'has_known_vulnerabilities' => 'has-known-vulnerability', 'tunnels_other_apps' => 'tunnel-other-application',
            'prone_to_misuse' => 'prone-to-misuse', 'pervasive' => 'pervasive-use', 'no_appid_caching' => 'no-appid-caching',
            'file_type_ident' => 'file-type-ident', 'virus_ident' => 'virus-ident', 'data_ident' => 'data-ident' ),
        'application-filters' => array( 'evasive' => 'evasive', 'excessive_bandwidth_use' => 'excessive-bandwidth-use',
            'used_by_malware' => 'used-by-malware', 'transfers_files' => 'transfers-files',
            'has_known_vulnerabilities' => 'has-known-vulnerabilities', 'tunnels_other_apps' => 'tunnels-other-apps',
            'prone_to_misuse' => 'prone-to-misuse', 'pervasive' => 'pervasive', 'is_saas' => 'is-saas',
            'new_appid' => 'new-appid' ),
    );

    /**
     * application group / application filter / custom application: SCM JSON -> PAN-OS XML entry below the container
     * (application-group / application-filter / application) and into its appStore
     */
    private function SCM_API_app_import( $type, $object, $sub )
    {
        if( !isset($object['name']) || !isset($sub->appStore) )
            return;
        if( isset($object['folder']) && $object['folder'] === 'predefined' )
            return;
        // a placeholder ( a group or a rule loaded before names it ) is replaced by the object, it does not hide it
        $placeholder = $sub->appStore->find($object['name'], null, false);
        if( $placeholder !== null && !$placeholder->isTmp() )
            return;

        $tags = array( 'application-groups' => 'application-group', 'application-filters' => 'application-filter', 'applications' => 'application' );
        $root = DH::findFirstElementOrCreate( $tags[$type], $sub->xmlroot );
        $entry = DH::createElement( $root, 'entry' );
        $entry->setAttribute( 'name', $object['name'] );

        $flags = isset(self::SCM_APP_FLAGS[$type]) ? self::SCM_APP_FLAGS[$type] : array();
        $members = function( DOMElement $parent, $tag, $list ){
            $n = DH::createElement( $parent, $tag );
            foreach( (array)$list as $v )
                if( is_scalar($v) )
                    DH::createElement( $n, 'member', is_bool($v) ? ( $v ? 'yes' : 'no' ) : (string)$v );
        };
        foreach( $object as $k => $v )
        {
            if( in_array($k, array('id', 'name', 'folder', 'snippet', 'device'), TRUE) )
                continue;
            if( $type == 'application-groups' && $k == 'members' )
                $members( $entry, 'members', $v );
            elseif( isset($flags[$k]) )
                DH::createElement( $entry, $flags[$k], $v ? 'yes' : 'no' );
            elseif( $type == 'application-filters' && in_array($k, array('category', 'sub_category', 'subcategory', 'technology', 'risk', 'saas_certifications', 'saas_risk', 'exclude'), TRUE) )
                $members( $entry, $k == 'sub_category' ? 'subcategory' : str_replace('_', '-', $k), $v );
            elseif( $type == 'application-filters' && $k == 'tagging' && is_array($v) )
            {
                $t = DH::createElement( $entry, 'tagging' );
                if( isset($v['no_tag']) )
                    DH::createElement( $t, 'no-tag', $v['no_tag'] ? 'yes' : 'no' );
                if( isset($v['tag']) )
                    $members( $t, 'tag', $v['tag'] );
            }
            elseif( $type == 'applications' && in_array($k, array('category', 'subcategory', 'technology', 'description', 'parent_app', 'alg_disable_capability'), TRUE) )
                DH::createElement( $entry, str_replace('_', '-', $k), (string)$v );
            elseif( $type == 'applications' && in_array($k, array('risk', 'timeout', 'tcp_timeout', 'udp_timeout', 'tcp_half_closed_timeout', 'tcp_time_wait_timeout'), TRUE) )
                DH::createElement( $entry, str_replace('_', '-', $k), (string)$v );
            elseif( $type == 'applications' && $k == 'default' && is_array($v) )
            {
                $d = DH::createElement( $entry, 'default' );
                if( isset($v['port']) )
                    $members( $d, 'port', $v['port'] );
                if( isset($v['ident_by_ip_protocol']) )
                    DH::createElement( $d, 'ident-by-ip-protocol', (string)$v['ident_by_ip_protocol'] );
                foreach( array('ident_by_icmp_type' => 'ident-by-icmp-type', 'ident_by_icmp6_type' => 'ident-by-icmp6-type') as $sk => $tag )
                    if( isset($v[$sk]) && is_array($v[$sk]) )
                    {
                        $ic = DH::createElement( $d, $tag );
                        foreach( array('type', 'code') as $f )
                            if( isset($v[$sk][$f]) )
                                DH::createElement( $ic, $f, (string)$v[$sk][$f] );
                    }
            }
            // other fields (signatures …): not translated - the object exists for the references
        }

        $store = $sub->appStore;
        if( $type == 'application-groups' )
        {
            $store->appGroupRoot = $root;
            $app = new AppGroup( $object['name'], $store );
            $app->type = 'application-group';
            $store->app_groups[$app->name()] = $app;
        }
        elseif( $type == 'application-filters' )
        {
            $store->appFilterRoot = $root;
            $app = new AppFilter( $object['name'], $store );
            $app->type = 'application-filter';
            $store->app_filters[$app->name()] = $app;
        }
        else
        {
            $store->appCustomRoot = $root;
            $app = new AppCustom( $object['name'], $store );
            $app->type = 'application-custom';
            $store->apps_custom[$app->name()] = $app;
        }
        $app->xmlroot = $entry;
        if( $placeholder !== null )
            $store->remove( $placeholder );
        $store->addApp( $app );
        // the members of a group: once all groups of the answer are created ( importConfig() ), as for an address group
        if( $type == 'application-groups' )
            $this->pendingAppGroups[] = $app;
        else
            $app->load_from_domxml( $entry );
        if( isset($object['id']) && method_exists($app, 'setSaseID') )
            $app->setSaseID( $object['id'] ?? null );
        if( $placeholder !== null )
            $placeholder->replaceMeGlobally( $app );
    }

    /**
     * NAT rule / decryption rule / external dynamic list: SCM JSON -> PAN-OS XML entry, loaded with the pan-os-php classes (references to
     * zones, addresses, services, tags are resolved like for an XML configuration)
     */
    private function SCM_API_xml_import( $type, $object, $sub )
    {
        if( !isset($object['name']) )
            return;
        $data = $object;
        foreach( array('position', 'id', 'folder', 'snippet', 'device') as $k )
            unset( $data[$k] );

        if( $type === 'nat-rules' )
        {
            if( $sub->natRules->find($object['name']) !== null )
                return;
            // SCM: translated_address / translated_port / dns_rewrite at the rule = PAN-OS destination-translation
            $dt = array();
            foreach( array('translated_address', 'translated_port', 'dns_rewrite') as $k )
                if( isset($data[$k]) )
                {
                    $dt[$k] = $data[$k];
                    unset( $data[$k] );
                }
            if( count($dt) > 0 )
                $data['destination_translation'] = $dt;
            if( isset($data['disabled']) )
                $data['disabled'] = $data['disabled'] ? 'yes' : 'no';
            if( isset($data['source_translation']['static_ip']['bi_directional']) )
            {
                $b = $data['source_translation']['static_ip']['bi_directional'];
                $data['source_translation']['static_ip']['bi_directional'] = ( $b === true || $b === 'yes' ) ? 'yes' : 'no';
            }
            if( isset($data['translated_port']) )
                $data['translated_port'] = (string)$data['translated_port'];
        }
        elseif( $type === 'decryption-rules' )
        {
            if( !isset($sub->decryptionRules) || $sub->decryptionRules === null || $sub->decryptionRules->find($object['name']) !== null )
                return;
            // booleans of the rule (disabled, log_success, negate_source, …): yes / no
            foreach( $data as $k => $v )
                if( is_bool($v) )
                    $data[$k] = $v ? 'yes' : 'no';
        }
        elseif( $type === 'external-dynamic-lists' )
        {
            if( $sub->EDLStore->find($object['name'], null, false) !== null )
                return;
            // the API answers some lists without 'type' (or with an empty one): loaded without type, reported
            if( !isset($data['type']) || !is_array($data['type']) || $data['type'] === array() )
                PH::print_stdout( "   - external dynamic list '" . $object['name'] . "'" . ( isset($object['folder']) ? " (" . $object['folder'] . ")" : "" )
                    . ": the SCM API answer has no type - loaded without type" );
        }

        $dom = null;
        $root = null;
        $this->SCM_API_prepareMethodForImport( $object, $dom, $root );
        $this->SCM_API_arrayToXml( $dom, $root, $data );
        if( isset($object['description']) && ( $tmp_desc = self::scmText( $object['description'] ) ) !== null && $tmp_desc !== '' )
            DH::createElement( $root, 'description', $tmp_desc );
        // the description of a list is a field of its type (type/ip/description), as on PAN-OS
        if( $type === 'external-dynamic-lists' && is_array( $data['type'] ?? null ) && ( $tmp_type = DH::findFirstElement( 'type', $root ) ) !== FALSE )
            foreach( $data['type'] as $k => $v )
                if( is_array($v) && isset($v['description']) && ( $tmp_desc = self::scmText( $v['description'] ) ) !== null && $tmp_desc !== ''
                    && ( $tmp_kind = DH::findFirstElement( str_replace( '_', '-', $k ), $tmp_type ) ) !== FALSE )
                    $tmp_kind->appendChild( $dom->createElement( 'description' ) )->appendChild( $dom->createTextNode( $tmp_desc ) );
        $node = $sub->xmlroot->ownerDocument->importNode( $root, TRUE );

        if( $type === 'nat-rules' )
        {
            $post = isset($object['position']) && $object['position'] === 'post';
            $rule = new NatRule( $sub->natRules );
            $rule->load_from_domxml( $node );
            $rule->owner = null;
            $sub->natRules->addRule( $rule, $post );
        }
        elseif( $type === 'decryption-rules' )
        {
            $post = isset($object['position']) && $object['position'] === 'post';
            $rule = new DecryptionRule( $sub->decryptionRules );
            $rule->load_from_domxml( $node );
            $rule->owner = null;
            $sub->decryptionRules->addRule( $rule, $post );
        }
        else
        {
            SCMCommon::markOverridesPredefined( $node, $object, $sub );
            $edl = new EDL( $object['name'], $sub->EDLStore );
            $edl->xmlroot = $node;
            $edl->load_from_domxml( $node );
            $edl->owner = null;
            $sub->EDLStore->addEDL( $edl );
        }
    }

    /**
     * security profile from the internal UI API (complete PAN-OS structure), matched by id = @uuid
     * @return string|bool|null "continue" (already loaded), TRUE (imported), null (not available - use the public API)
     */
    private function SCM_API_internal_profile_import( $type, $object, $sub, $profileStoreName )
    {
        if( !isset($object['id']) || !isset($object['name']) )
            return null;
        $entry = $this->SCM_API_internal_profile_lookup( $type, $object['id'] );
        if( $entry === null )
            return null;

        if( self::SCM_profileAlreadyLoaded( $sub, $profileStoreName, $object['name'] ) )
            return "continue";

        // virus-and-wildfire-analysis without decoder (e.g. created through the public API): SCM applies the
        // default action per protocol - written explicitly, so the checks see the actions SCM uses
        if( $type === 'wildfire-anti-virus-profiles' && !isset($entry['decoder']) )
        {
            $decoder = array();
            foreach( self::SCM_AV_DECODERS as $protocol )
                $decoder[] = array( '@name' => $protocol, 'action' => 'default', 'wildfire-action' => 'default', 'mlav-action' => 'default' );
            $entry['decoder'] = array( 'entry' => $decoder );
        }

        $dom = self::SCM_internalEntryToDom( $entry, $object['name'], $object['id'] );
        $this->SCM_API_SP_object_import( $dom, $sub, $profileStoreName, $object );
        return TRUE;
    }

    /** @var string|null host of the internal UI API of this tenant (uiApiHost()), null: not asked yet */
    private $uiApiHostFound = null;
    /**
     * @var string where the host comes from: 'given' (shadow-scmuiapihost=), 'tenant' (Subscription Service), 'found' (one
     * of the known hosts answers with the configuration of the tenant), 'default'
     */
    public $uiApiHostSource = 'default';
    /** @var string why the Subscription Service gave no host (refused with HTTP code / names none), '' = it gave one */
    public $uiApiHostNote = '';
    /**
     * hosts asked when the Subscription Service gives none: prefix => highest number (paas-<n>.<prefix>.panorama...).
     * A fixed list: the token of the service account is sent there. A number that does not exist only fails to resolve.
     */
    const UI_API_HOST_RANGES = array( 'prod.eu' => 10, 'prod' => 15, 'prod.aus' => 3 );

    /**
     * host of the internal UI API of the tenant: the one given (shadow-scmuiapihost=), else the one the Subscription
     * Service names (GET /subscription/v1/instances: runtime_attributes.paas_api_url of the instance - the pages of
     * Strata Cloud Manager read the same field), else the default host. It belongs to the tenant, not only to its
     * region (seen: paas-2, paas-3 and paas-5 of prod.eu, paas-1 of prod.aus). The Subscription Service gives none: the
     * known hosts are asked (uiApiHostProbe()) - only the one of the tenant has its configuration. Asked once per run.
     */
    public function uiApiHost(): string
    {
        if( PH::$shadow_scm_ui_api_host !== null )
        {
            $this->uiApiHostSource = 'given';
            return PH::$shadow_scm_ui_api_host;
        }
        if( $this->uiApiHostFound === null )
        {
            $api = strpos( (string)$this->url_api, '://qa.' ) !== FALSE ? rtrim( $this->url_api, '/' ) : 'https://api.sase.paloaltonetworks.com';
            $r = $this->sendSCMAPIRequest( "GET", $api . "/subscription/v1/instances", false, FALSE );
            $host = $r['errors'] === null && $r['http_code'] < 400 && is_array( $r['json'] ) ? self::uiApiHostOfInstances( $r['json'] ) : null;
            $this->uiApiHostSource = 'tenant';
            if( $host === null )
            {
                $this->uiApiHostNote = $r['errors'] !== null || $r['http_code'] >= 400
                    ? "the Subscription Service refused the question: " . substr( $r['errors'] !== null ? self::errorText( $r['errors'] ) : 'HTTP ' . $r['http_code'], 0, 200 )
                    : "the Subscription Service names none for this tenant";
                $host = self::uiApiHostOfProbe( $this->uiApiHostProbe( self::uiApiHostCandidates() ) );
                $this->uiApiHostSource = $host !== null ? 'found' : 'default';
            }
            $this->uiApiHostFound = $host ?? self::UI_API_HOST_DEFAULT;
        }
        return $this->uiApiHostFound;
    }

    /** where the host comes from, as text for the log */
    public function uiApiHostText(): string
    {
        if( $this->uiApiHostSource === 'found' )
            return "found: it has the configuration of this tenant; " . $this->uiApiHostNote;
        if( $this->uiApiHostSource === 'default' )
            return "default, probably not the host of this tenant - " . $this->uiApiHostNote . ", none of the " . count( self::uiApiHostCandidates() ) . " known hosts has its configuration";
        return $this->uiApiHostSource === 'tenant' ? "named by the Subscription Service" : $this->uiApiHostSource;
    }

    /** @return string[] the known hosts, the default host first */
    public static function uiApiHostCandidates(): array
    {
        $hosts = array( self::UI_API_HOST_DEFAULT );
        foreach( self::UI_API_HOST_RANGES as $prefix => $max )
            for( $n = 1; $n <= $max; $n++ )
                $hosts[] = "paas-" . $n . "." . $prefix . ".panorama.paloaltonetworks.com";
        return array_values( array_unique( $hosts ) );
    }

    /**
     * the host whose answer holds entries: anti-spyware profiles of folder All, every tenant has the predefined ones.
     * Another host answers HTTP 500 (it does not find the configuration service of the tenant), an empty list proves nothing.
     * @param array $answers host => array( http_code, json )
     */
    public static function uiApiHostOfProbe( array $answers ): ?string
    {
        foreach( $answers as $host => $a )
            if( (int)$a['http_code'] === 200 && is_array( $a['json'] ) && ( $a['json']['@status'] ?? '' ) === 'success'
                && is_array( $a['json']['result']['entry'] ?? null ) && count( $a['json']['result']['entry'] ) > 0 )
                return $host;
        return null;
    }

    /**
     * one read (GET) per host, all at the same time, each at most 20 seconds. Not sendSCMAPIRequest(): a host that is not
     * the one of the tenant may refuse the token - that must neither stop the run nor renew the token.
     * @return array host => array( http_code, json )
     */
    protected function uiApiHostProbe( array $hosts ): array
    {
        $this->getAccessToken();
        $mh = curl_multi_init();
        $handles = array();
        foreach( $hosts as $host )
        {
            $ch = curl_init( "https://" . $host . "/api/config/v9.2/Objects/" . self::INTERNAL_PROFILE_TYPES['anti-spyware-profiles'] . "?folder=All&type=container" );
            curl_setopt_array( $ch, array( CURLOPT_HTTPHEADER => array( "Authorization: Bearer " . $this->access_token ), CURLOPT_RETURNTRANSFER => TRUE,
                CURLOPT_SSL_VERIFYPEER => FALSE, CURLOPT_FOLLOWLOCATION => FALSE, CURLOPT_CONNECTTIMEOUT => 5, CURLOPT_TIMEOUT => 20 ) );
            curl_multi_add_handle( $mh, $ch );
            $handles[$host] = $ch;
        }
        do
        {
            $status = curl_multi_exec( $mh, $active );
            if( $active && curl_multi_select( $mh, 1.0 ) === -1 )
                usleep( 50000 );
        }
        while( $active && $status === CURLM_OK );
        $answers = array();
        foreach( $handles as $host => $ch )
        {
            $answers[$host] = array( 'http_code' => (int)curl_getinfo( $ch, CURLINFO_HTTP_CODE ), 'json' => json_decode( (string)curl_multi_getcontent( $ch ), TRUE ) );
            curl_multi_remove_handle( $mh, $ch );
        }
        curl_multi_close( $mh );
        return $answers;
    }

    /**
     * the host of the internal UI API an answer of GET /subscription/v1/instances names, null: none. prisma_access
     * first, then strata_cloud_manager, then any other product. Only hosts of paloaltonetworks.com: the token of the
     * service account is sent there.
     */
    public static function uiApiHostOfInstances( array $answer ): ?string
    {
        $list = is_array( $answer['items'] ?? null ) ? $answer['items'] : ( is_array( $answer['data'] ?? null ) ? $answer['data'] : $answer );
        $found = array();
        foreach( $list as $i )
        {
            if( !is_array( $i ) )
                continue;
            $ra = $i['runtime_attributes'] ?? null;
            if( is_string( $ra ) )
                $ra = json_decode( $ra, TRUE );
            $url = is_array( $ra ) ? ( $ra['paas_api_url'] ?? null ) : null;
            if( !is_string( $url ) || $url === '' )
                continue;
            $host = strtolower( (string)parse_url( strpos( $url, '://' ) === FALSE ? 'https://' . $url : $url, PHP_URL_HOST ) );
            if( !preg_match( '/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+paloaltonetworks\.com$/', $host ) )
                continue;
            $app = is_string( $i['app_id'] ?? null ) ? $i['app_id'] : '';
            $rank = $app === 'prisma_access' ? 0 : ( $app === 'strata_cloud_manager' ? 1 : 2 );
            if( !isset( $found[$rank] ) )
                $found[$rank] = $host;
        }
        ksort( $found );
        return count( $found ) > 0 ? reset( $found ) : null;
    }

    /**
     * internal entry of a security profile by uuid; the internal answer of the folder being loaded is read once per
     * type and folder
     */
    protected function SCM_API_internal_profile_lookup( $type, $uuid )
    {
        if( PH::$shadow_scm_no_internal_api || !isset(self::INTERNAL_PROFILE_TYPES[$type]) || $this->internalLookupFolder === null )
            return null;

        list( $folderName, $folderType ) = $this->internalLookupFolder;
        $cacheKey = $folderName . "|" . $folderType;
        if( !isset($this->internalProfileCache[$type][$cacheKey]) )
        {
            $host = $this->uiApiHost();
            $url = "https://" . $host . "/api/config/v9.2/Objects/" . self::INTERNAL_PROFILE_TYPES[$type]
                . "?" . http_build_query( array( $folderType === 'snippet' ? 'snippet' : 'folder' => $folderName, 'type' => $folderType ), '', '&', PHP_QUERY_RFC3986 );
            $r = $this->sendSCMAPIRequest( "GET", $url, false, FALSE );
            $byUuid = FALSE;
            if( $r['errors'] === null && $r['http_code'] < 400 && is_array($r['json'])
                && ( !isset($r['json']['@status']) || $r['json']['@status'] === 'success' ) )
            {
                $byUuid = array();
                $entries = isset($r['json']['result']['entry']) && is_array($r['json']['result']['entry']) ? $r['json']['result']['entry'] : array();
                if( isset($entries['@name']) )
                    $entries = array( $entries );
                foreach( $entries as $e )
                    if( isset($e['@uuid']) )
                        $byUuid[$e['@uuid']] = $e;
            }
            elseif( !$this->internalApiWarned )
            {
                $this->internalApiWarned = true;
                PH::print_stdout( " ! SCM internal UI API not available (HTTP " . $r['http_code'] . ", host " . $host . ") - "
                    . "security profiles only from the public API (decoder / inline ML / inline cloud analysis missing); "
                    . "region specific host: shadow-scmuiapihost=<host>" );
            }
            $this->internalProfileCache[$type][$cacheKey] = $byUuid;
        }

        $byUuid = $this->internalProfileCache[$type][$cacheKey];
        if( $byUuid === FALSE || !isset($byUuid[$uuid]) )
            return null;
        return $byUuid[$uuid];
    }

    /**
     * internal UI API entry (PAN-OS XML structure as JSON) -> DOMDocument <entry name="" uuid="">...</entry>
     * - "@name" -> attribute name; other "@..." keys (loc, snippet-loc, type, uuid, plugin-predefined) are meta data
     * - "entry": [ {...} ] -> <entry name="..."> per element, "member": [ ... ] -> <member> per element
     * - empty object / empty list -> empty element (e.g. action reset-both)
     */
    public static function SCM_internalEntryToDom( $entry, $name, $uuid = null )
    {
        $dom = new DOMDocument('1.0', 'utf-8');
        $dom->formatOutput = true;
        $root = $dom->createElement('entry');
        $root->setAttribute('name', $name);
        if( $uuid !== null )
            $root->setAttribute('uuid', $uuid);
        $dom->appendChild($root);
        self::SCM_internalArrayToXml( $dom, $root, $entry );
        return $dom;
    }

    private static function SCM_internalArrayToXml( $dom, $parent, $data )
    {
        foreach( $data as $key => $value )
        {
            $key = (string)$key;
            if( $key !== '' && $key[0] === '@' )
                continue;

            if( ( $key === 'entry' || $key === 'member' ) && is_array($value) )
            {
                $items = ( $value === array() || array_keys($value) === range(0, count($value) - 1) ) ? $value : array( $value );
                foreach( $items as $item )
                {
                    $el = $dom->createElement($key);
                    $parent->appendChild($el);
                    if( is_array($item) )
                    {
                        if( isset($item['@name']) )
                            $el->setAttribute('name', $item['@name']);
                        self::SCM_internalArrayToXml( $dom, $el, $item );
                    }
                    else
                        $el->appendChild( $dom->createTextNode( (string)$item ) );
                }
                continue;
            }

            $el = $dom->createElement($key);
            $parent->appendChild($el);
            if( is_array($value) )
                self::SCM_internalArrayToXml( $dom, $el, $value );
            elseif( is_bool($value) )
                $el->appendChild( $dom->createTextNode( $value ? 'yes' : 'no' ) );
            elseif( $value !== null )
                $el->appendChild( $dom->createTextNode( (string)$value ) );
        }
    }

    /**
     * a profile of this name is already loaded in this location. A profile of the same name in a parent folder does not
     * count (inherited objects in the answer of a folder are left out by their owner before): SCM allows the same name
     * in a parent and a child folder, the nearer one is used - before, the one of the child folder was not loaded and
     * its rules showed the profile of the parent. A pan-os-php predefined profile (predefined.xml) does not count either.
     */
    public static function SCM_profileAlreadyLoaded( $sub, $profileStoreName, $name )
    {
        return $sub->$profileStoreName->find( $name, null, FALSE ) !== null;
    }

    private function SCM_API_object_import_preperation($object, $sub, $profileStoreName, $internalType = null)
    {
        if( isset( $object['id'] ) )
        {
            if( self::SCM_profileAlreadyLoaded( $sub, $profileStoreName, $object['name'] ) )
                return "continue";


            $dom = null;
            $rootEntry = null;
            $this->SCM_API_prepareMethodForImport( $object, $dom, $rootEntry );

            // Start the conversion
            $this->SCM_API_arrayToXml($dom, $rootEntry, $object);

            // no answer of the internal UI API for this profile: its sections are unknown, not default values
            if( $internalType !== null )
                SCMCommon::markNotRead( $rootEntry, $internalType );

            $this->SCM_API_SP_object_import($dom, $sub, $profileStoreName, $object);

            return true;
        }

        return false;
    }
    private function SCM_API_SP_object_import($dom, $sub, $storeType, $object)
    {
        #print "STORE: ".$storeType."\n";

        if( $storeType == 'zoneProtectionProfileStore' )
        {}
        else
        {
            if( $sub->$storeType->xmlroot == null)
            {
                if( $sub->$storeType->xmlroot == null)
                    $sub->$storeType->createXmlRoot();
            }
        }

        if( $storeType == 'zoneProtectionProfileStore' )
            $ownerDocument = $sub->network->$storeType->owner->xmlroot->ownerDocument;
        else
            $ownerDocument = $sub->$storeType->xmlroot->ownerDocument;

        $tmpNode = $ownerDocument->importNode($dom->firstChild, true);
        // the description of a security profile is no tag of the generic conversion (URL categories: below)
        if( in_array( $storeType, self::PROFILE_STORES_DESCRIPTION, TRUE ) && isset($object['description']) && ( $d = self::scmText( $object['description'] ) ) !== null
            && $d !== '' && DH::findFirstElement( 'description', $tmpNode ) === FALSE )
            $tmpNode->appendChild( $ownerDocument->createElement( 'description' ) )->appendChild( $ownerDocument->createTextNode( $d ) );

        if( $storeType == 'AntiSpywareProfileStore' )
            $newProf = new AntiSpywareProfile('dummy', $sub->$storeType);
        elseif( $storeType == 'DNSSecurityProfileStore' )
            $newProf = new DNSSecurityProfile('dummy', $sub->$storeType);
        elseif( $storeType == 'FileBlockingProfileStore' )
            $newProf = new FileBlockingProfile('dummy', $sub->$storeType);
        elseif( $storeType == 'VulnerabilityProfileStore' )
            $newProf = new VulnerabilityProfile('dummy', $sub->$storeType);
        elseif( $storeType == 'VirusAndWildfireProfileStore' )
            $newProf = new VirusAndWildfireProfile('dummy', $sub->$storeType);
        elseif( $storeType == 'URLProfileStore' )
            $newProf = new URLProfile('dummy', $sub->$storeType);
        elseif( $storeType == 'customURLProfileStore' )
        {
            $newProf = new customURLProfile('dummy', $sub->$storeType);
            // the description is no tag of the generic conversion
            if( isset($object['description']) && ( $d = self::scmText( $object['description'] ) ) !== null && $d !== '' )
                DH::createElement( $tmpNode, 'description', $d );
            if( DH::findFirstElement( 'type', $tmpNode ) === FALSE )
                DH::createElement( $tmpNode, 'type', 'URL List' );
        }


        elseif( $storeType == 'securityProfileGroupStore' )
            // SecurityProfileGroup::load_from_domxml() does not read the name: given here (every group was 'dummy')
            $newProf = new SecurityProfileGroup( (string)$object['name'], $sub->$storeType );

        elseif( $storeType == 'zoneStore' )
            $newProf = new Zone('dummy', $sub->$storeType);

        elseif( $storeType == 'zoneProtectionProfileStore' )
            $newProf = new ZoneProtectionProfile('dummy', $sub->network->$storeType);
        elseif( $storeType == 'LogProfileStore' )
            $newProf = new LogProfile( 'dummy', $sub->$storeType);
        else
        {
            print "StoreType: '".$storeType."\n";
            derr("implementation needed");
        }

        #print "CLASS: ".get_class($newProf)."\n";

        /** @var Container|DeviceCloud|DeviceOnPrem $sub */

        if( get_class($newProf) == 'SecurityProfileGroup' )
        {
            $newProf->load_from_domxml($tmpNode, $sub->securityProfileGroupStore);

            $newProf->owner = null;
            $sub->securityProfileGroupStore->addSecurityProfileGroup($newProf);
        }

        elseif( get_class($newProf) == 'Zone' )
        {
            $newProf->load_from_domxml($tmpNode);

            $newProf->owner = null;
            $sub->zoneStore->addZone($newProf);
        }
        elseif( get_class($newProf) == 'ZoneProtectionProfile' )
        {
            $newProf->load_from_domxml($tmpNode);

            $newProf->owner = null;
            $sub->network->zoneProtectionProfileStore->addProfil($newProf);
        }
        elseif( get_class($newProf) == 'LogProfile' )
        {
            $newProf->load_from_domxml($tmpNode);

            $newProf->owner = null;
            $sub->LogProfileStore->addLogProfile($newProf);
        }
        else
        {
            $newProf->load_from_domxml($tmpNode);

            $newProf->owner = null;
            $sub->$storeType->addSecurityProfile($newProf);
        }

        if( isset($object['id']) )
            $newProf->setSaseID( $object['id'] ?? null );
    }

}
