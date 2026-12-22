<?php


class SecurityProfileStore extends ObjStore
{

    /** @var VirtualSystem|DeviceGroup|PanoramaConf|PANConf|null|Container|DeviceOnPrem|DeviceCloud */
    public $owner;
    public $name = 'temporaryname';

    public $type = '**needsomethinghere**';

    protected $fastMemToIndex = null;
    protected $fastNameToIndex = null;

    public $nameIndex = array();

    /** @var URLProfile[] */
    public $_all = array();

    /** @var URLProfile[] */
    public $_SecurityProfiles = array();


    /** @var null|SecurityProfileStore */
    public $parentCentralStore = null;

    public $threatRuleStore = array();

    public static $childn = 'SecurityProfile';

    private $secprof_array = array('virus', 'spyware', 'vulnerability', 'file-blocking', 'wildfire-analysis', 'url-filtering', 'custom-url-category', 'predefined-url', 'data-filtering', 'predefined-data-filtering');
    private $secprof_fawkes_array = array('virus-and-wildfire-analysis', 'spyware', 'vulnerability', 'file-blocking', 'dns-security', 'url-filtering', 'custom-url-category', 'predefined-url', 'saas-security');
    /** @var DOMElement */
    public $securityProfileRoot;

    public $bp_json_file = null;
    public $bp_details_array = null;



    static private $storeNameByType = array(
        'URLProfile' => array('name' => 'URL', 'varName' => 'urlSecProf', 'xpathRoot' => 'url-filtering'),
        'SaasSecurityProfile' => array('name' => 'SaasSecurity', 'varName' => 'saasSecProf', 'xpathRoot' => 'saas-security'),

        'AntiVirusProfile' => array('name' => 'Virus', 'varName' => 'avSecProf', 'xpathRoot' => 'virus'),

        'VirusAndWildfireProfile' => array('name' => 'VirusAndWildfire', 'varName' => 'avawfSecProf', 'xpathRoot' => 'virus-and-wildfire-analysis'),
        'DNSSecurityProfile' => array('name' => 'DNSSecurity', 'varName' => 'dnsSecProf', 'xpathRoot' => 'dns-security'),

        'AntiSpywareProfile' => array('name' => 'AntiSpyware', 'varName' => 'asSecProf', 'xpathRoot' => 'spyware'),
        'VulnerabilityProfile' => array('name' => 'Vulnerability', 'varName' => 'fbSecProf', 'xpathRoot' => 'vulnerability'),
        'FileBlockingProfile' => array('name' => 'FileBlocking', 'varName' => 'fbSecProf', 'xpathRoot' => 'file-blocking'),
        'WildfireProfile' => array('name' => 'Wildfire', 'varName' => 'wfSecProf', 'xpathRoot' => 'wildfire-analysis'),
        'DataFilteringProfile' => array('name' => 'DataFiltering', 'varName' => 'dfSecProf', 'xpathRoot' => 'data-filtering'),
        'DoSProtectionProfile' => array('name' => 'DoSProtection', 'varName' => 'dosSecProf', 'xpathRoot' => 'XYZ'),

        'customURLProfile' => array('name' => 'customURL', 'varName' => 'customUrlSecProf', 'xpathRoot' => 'custom-url-category'),
        'PredefinedSecurityProfileURL' => array('name' => 'predefinedURL', 'varName' => 'predefinedUrlSecProf', 'xpathRoot' => 'predefined-url-category'),

        'PredefinedSecurityProfileVirus' => array('name' => 'predefinedVirus', 'varName' => 'predefinedVirusSecProf', 'xpathRoot' => 'predefined-Virus'),
        'PredefinedSecurityProfileSpyware' => array('name' => 'predefinedSpyware', 'varName' => 'predefinedSpywareSecProf', 'xpathRoot' => 'predefined-Spyware'),
        'PredefinedSecurityProfileVulnerability' => array('name' => 'predefinedVulnerability', 'varName' => 'predefinedVulnerabilitySecProf', 'xpathRoot' => 'predefined-Vulnerability'),
        'PredefinedSecurityProfileFileBlocking' => array('name' => 'predefinedFileblocking', 'varName' => 'predefinedFileblockingSecProf', 'xpathRoot' => 'predefined-Fileblocking'),
        'PredefinedSecurityProfileWildfire' => array('name' => 'predefinedWildfire', 'varName' => 'predefinedWildfireSecProf', 'xpathRoot' => 'predefined-Wildfire'),
        'PredefinedSecurityProfileUrlFiltering' => array('name' => 'predefinedURLProfile', 'varName' => 'predefinedUrlFilteringSecProfiles', 'xpathRoot' => 'predefined-url-filtering'),
        'PredefinedSecurityProfileDataFiltering' => array('name' => 'predefinedDataProfile', 'varName' => 'predefinedDataFilteringSecProfiles', 'xpathRoot' => 'predefined-data-filtering'),
        'PredefinedSecurityProfileVirusAndWildfire' => array('name' => 'predefinedVirusAndWildfire', 'varName' => 'predefinedVirusAndWildfireSecProf', 'xpathRoot' => 'predefined-VirusAndWildfire'),


        'DecryptionProfile' => array('name' => 'Decryption', 'varName' => 'decryptProf', 'xpathRoot' => 'decryption'),
        'HipObjectsProfile' => array('name' => 'HIP-Objects', 'varName' => 'hipObjProf', 'xpathRoot' => 'hip-objects'),
        'HipProfilesProfile' => array('name' => 'HIP-Profiles', 'varName' => 'hipProfProf', 'xpathRoot' => 'hip-profiles'),

        'GTPProfile' => array('name' => 'GTP-Profiles', 'varName' => 'gtpProf', 'xpathRoot' => 'gtp'),
        'SCEPProfile' => array('name' => 'SCEP-Profiles', 'varName' => 'scepProf', 'xpathRoot' => 'scep'),
        'PacketBrokerProfile' => array('name' => 'PacketBroker-Profiles', 'varName' => 'packetBrokerProf', 'xpathRoot' => 'packet-broker'),

        'SDWanErrorCorrectionProfile' => array('name' => 'SDWan-Error-Correction-Profiles', 'varName' => 'sdwanErrorCorrectionProf', 'xpathRoot' => 'sdwan-error-correction'),
        'SDWanPathQualityProfile' => array('name' => 'SDWan-Path-Quality-Profiles', 'varName' => 'sdwanPathQualityProf', 'xpathRoot' => 'sdwan-path-quality'),
        'SDWanSaasQualityProfile' => array('name' => 'SDWan-Saas-Quality-Profiles', 'varName' => 'sdwanSaasQualityProf', 'xpathRoot' => 'sdwan-saas-quality'),
        'SDWanTrafficDistributionProfile' => array('name' => 'SDWan-Traffic-Distribution-Profiles', 'varName' => 'sdwanTrafficDistributionProf', 'xpathRoot' => 'sdwan-traffic-distribution'),

        'DataObjectsProfile' => array('name' => 'Data-Objects-Profiles', 'varName' => 'dataObjectsProf', 'xpathRoot' => 'data-objects')
    );


    public function name()
    {
        return $this->name;
    }

    /** the stores of the predefined security profiles / URL categories (predefined.xml) - read only */
    public static function predefinedStores(): array
    {
        return array_values( array_filter( array( self::$predefinedURLStore, self::$predefinedVirusStore, self::$predefinedSpywareStore,
            self::$predefinedVulnerabilityStore, self::$predefinedFileblockingStore, self::$predefinedWildfireStore, self::$predefinedUrlFitleringStore,
            self::$predefinedDataFilteringStore, self::$predefinedVirusAndWildfireStore ), 'is_object' ) );
    }

    public function __construct($owner, $profileType)
    {
        $this->bp_json_file = dirname(__FILE__)."/../../utils/api/v1/bp/scm_bp_sp_panw.json";
        if( PH::$shadow_bp_jsonfilename == null )
            PH::$shadow_bp_jsonfilename = $this->bp_json_file;

        $this->classn = &self::$childn;

        $this->owner = $owner;
        $this->o = array();

        $allowedTypes = array_keys(self::$storeNameByType);
        if( !in_array($profileType, $allowedTypes) )
            derr("Error : type '$profileType' is not a valid one");

        $this->type = $profileType;

        $this->name = self::$storeNameByType[$this->type]['name'];

        $storeType = $profileType."Store";

        $this->setParentCentralStore( $storeType );

        $this->_SecurityProfiles = array();



    }

    public $predefinedStore_appid_version = null;

    /** @var null|SecurityProfileStore */
    public static $predefinedURLStore = null;
    public static $predefinedVirusStore = null;
    public static $predefinedSpywareStore = null;
    public static $predefinedVulnerabilityStore = null;
    public static $predefinedFileblockingStore = null;
    public static $predefinedWildfireStore = null;
    public static $predefinedUrlFitleringStore = null;

    public static $predefinedDataFilteringStore = null;

    public static $predefinedVirusAndWildfireStore = null;

    /**
     * @return SecurityProfileStore|null
     */
    public static function getURLPredefinedStore( $owner )
    {
        // a static store belongs to the configuration it was made for: another one (the next step of a playbook in the
        // same process, the second configuration of a merger) gets its own - with its PAN-OS version, and the old one
        // may be cleaned up already (its stores null: clone-predefined-and-change-references failed)
        if( self::$predefinedURLStore !== null && self::$predefinedURLStore->owner === $owner )
            return self::$predefinedURLStore;


        self::$predefinedURLStore = new SecurityProfileStore( $owner, "PredefinedSecurityProfileURL");
        self::$predefinedURLStore->setName('predefined URL');
        self::$predefinedURLStore->load_url_categories_from_predefinedfile();

        return self::$predefinedURLStore;
    }

    public static function getUrlFilteringPredefinedStore( $owner )
    {
        // only for the configuration it was made for (see SecurityProfileStore::getURLPredefinedStore())
        if( self::$predefinedUrlFitleringStore !== null && self::$predefinedUrlFitleringStore->owner === $owner )
            return self::$predefinedUrlFitleringStore;


        self::$predefinedUrlFitleringStore = new SecurityProfileStore( $owner, "PredefinedSecurityProfileUrlFiltering");
        self::$predefinedUrlFitleringStore->setName('predefined UrlFiltering');
        self::$predefinedUrlFitleringStore->load_url_filtering_from_predefinedfile();

        return self::$predefinedUrlFitleringStore;
    }

    public static function getDataFilteringPredefinedStore( $owner )
    {
        /** @VAR PanoramaConf $owner **/
        // only for the configuration it was made for (see SecurityProfileStore::getURLPredefinedStore())
        if( self::$predefinedDataFilteringStore !== null && self::$predefinedDataFilteringStore->owner === $owner )
            return self::$predefinedDataFilteringStore;


        self::$predefinedDataFilteringStore = new SecurityProfileStore( $owner, "PredefinedSecurityProfileDataFiltering");
        self::$predefinedDataFilteringStore->setName('predefined DataFiltering');
        self::$predefinedDataFilteringStore->load_data_filtering_from_config($owner );

        return self::$predefinedDataFilteringStore;
    }

    /**
     * @return SecurityProfileStore|null
     */
    /**
     * profile store name => name of the matching predefined store on PANConf / PanoramaConf
     * (VirusAndWildfireProfileStore has no predefined store)
     */
    public static $predefinedStoreByStoreName = array(
        'AntiVirusProfileStore' => 'AntiVirusPredefinedStore',
        'AntiSpywareProfileStore' => 'AntiSpywarePredefinedStore',
        'VulnerabilityProfileStore' => 'VulnerabilityPredefinedStore',
        'FileBlockingProfileStore' => 'FileBlockingPredefinedStore',
        'WildfireProfileStore' => 'WildfirePredefinedStore',
        'URLProfileStore' => 'UrlFilteringPredefinedStore',
        'DataFilteringProfileStore' => 'DataFilteringPredefinedStore',
    );

    /**
     * Predefined store for a profile store name, seen from the location of the referencing object
     * (security rule, default security rule, security profile group).
     * @param object $location  owner of the referencing object's store: DeviceGroup, VirtualSystem, Container,
     *                          DeviceCloud, DeviceOnPrem, Snippet, PANConf, PanoramaConf, FawkesConf, BuckbeakConf
     * @param string $storeName  e.g. 'AntiVirusProfileStore'
     * @return SecurityProfileStore|null  null if the location has no such predefined store
     */
    public static function getPredefinedStore( $location, $storeName )
    {
        if( !is_object($location) || !isset(self::$predefinedStoreByStoreName[$storeName]) )
            return null;

        $class = get_class( $location );
        if( in_array( $class, array("DeviceGroup", "VirtualSystem", "Container", "DeviceCloud", "DeviceOnPrem", "Snippet") ) )
            $sub = $location->owner;
        elseif( in_array( $class, array("PANConf", "PanoramaConf", "FawkesConf", "BuckbeakConf") ) )
            $sub = $location;
        else
            return null;

        $predefinedStoreName = self::$predefinedStoreByStoreName[$storeName];
        // a firewall loads them with its version (PANConf::load_from_domxml()); one built without loading: now
        if( $sub instanceof PANConf && !isset($sub->$predefinedStoreName) )
            $sub->loadPredefinedSecurityProfileStores();
        if( !is_object($sub) || !isset($sub->$predefinedStoreName) )
            return null;

        return $sub->$predefinedStoreName;
    }

    public static function getVirusPredefinedStore( $owner )
    {
        // only for the configuration it was made for (see SecurityProfileStore::getURLPredefinedStore())
        if( self::$predefinedVirusStore !== null && self::$predefinedVirusStore->owner === $owner )
            return self::$predefinedVirusStore;


        self::$predefinedVirusStore = new SecurityProfileStore( $owner, "PredefinedSecurityProfileVirus");
        self::$predefinedVirusStore->setName('predefined Virus');
        self::$predefinedVirusStore->load_virus_rules_from_predefinedfile();

        return self::$predefinedVirusStore;
    }

    public static function getVirusAndWildfirePredefinedStore( $owner )
    {
        // only for the configuration it was made for (see SecurityProfileStore::getURLPredefinedStore())
        if( self::$predefinedVirusAndWildfireStore !== null && self::$predefinedVirusAndWildfireStore->owner === $owner )
            return self::$predefinedVirusAndWildfireStore;


        self::$predefinedVirusAndWildfireStore = new SecurityProfileStore( $owner, "PredefinedSecurityProfileVirusAndWildfire");
        self::$predefinedVirusAndWildfireStore->setName('predefined VirusAndWildfire');
        self::$predefinedVirusAndWildfireStore->load_virusAndWildfire_rules_from_predefinedfile();

        return self::$predefinedVirusAndWildfireStore;
    }

    public static function getSpywarePredefinedStore( $owner )
    {
        // only for the configuration it was made for (see SecurityProfileStore::getURLPredefinedStore())
        if( self::$predefinedSpywareStore !== null && self::$predefinedSpywareStore->owner === $owner )
            return self::$predefinedSpywareStore;


        self::$predefinedSpywareStore = new SecurityProfileStore( $owner, "PredefinedSecurityProfileSpyware");
        self::$predefinedSpywareStore->setName('predefined Spyware');
        self::$predefinedSpywareStore->load_spyware_rules_from_predefinedfile();

        return self::$predefinedSpywareStore;
    }

    public static function getVulnerabilityPredefinedStore( $owner )
    {
        // only for the configuration it was made for (see SecurityProfileStore::getURLPredefinedStore())
        if( self::$predefinedVulnerabilityStore !== null && self::$predefinedVulnerabilityStore->owner === $owner )
            return self::$predefinedVulnerabilityStore;


        self::$predefinedVulnerabilityStore = new SecurityProfileStore( $owner, "PredefinedSecurityProfileVulnerability");
        self::$predefinedVulnerabilityStore->setName('predefined Vulnerability');
        self::$predefinedVulnerabilityStore->load_vulnerability_rules_from_predefinedfile();

        return self::$predefinedVulnerabilityStore;
    }

    public static function getFileBlockingPredefinedStore( $owner )
    {
        // only for the configuration it was made for (see SecurityProfileStore::getURLPredefinedStore())
        if( self::$predefinedFileblockingStore !== null && self::$predefinedFileblockingStore->owner === $owner )
            return self::$predefinedFileblockingStore;


        self::$predefinedFileblockingStore = new SecurityProfileStore( $owner, "PredefinedSecurityProfileFileBlocking");
        self::$predefinedFileblockingStore->setName('predefined FileBlocking');
        self::$predefinedFileblockingStore->load_fileblocking_rules_from_predefinedfile();

        return self::$predefinedFileblockingStore;
    }

    public static function getWildfirePredefinedStore( $owner )
    {
        // only for the configuration it was made for (see SecurityProfileStore::getURLPredefinedStore())
        if( self::$predefinedWildfireStore !== null && self::$predefinedWildfireStore->owner === $owner )
            return self::$predefinedWildfireStore;


        self::$predefinedWildfireStore = new SecurityProfileStore( $owner, "PredefinedSecurityProfileWildfire");
        self::$predefinedWildfireStore->setName('predefined Wildfire-Analysis');
        self::$predefinedWildfireStore->load_wildfire_rules_from_predefinedfile();

        return self::$predefinedWildfireStore;
    }

    public function load_from_domxml(DOMElement $xml )
    {
        $this->securityProfileRoot = $xml;

        $duplicatesRemoval = array();


        if( $xml !== null )
        {
            $this->xmlroot = $xml;

            foreach( $xml->childNodes as $node )
            {
                if( $node->nodeType != XML_ELEMENT_NODE )
                    continue;
                if( $node->tagName != 'entry' )
                {
                    mwarning("A SecurityProfile entry with tag '{$node->tagName}' was found and ignored");
                    continue;
                }
                $tmp_name = DH::findAttribute('name', $node);
                /** @var URLProfile|customURLProfile $nr */
                $nr = new $this->type($tmp_name, $this);
                $nr->load_from_domxml($node);
                if( PH::$enableXmlDuplicatesDeletion )
                {
                    if( isset($this->nameIndex[$nr->name()]) )
                    {
                        mwarning("SecProf named '{$nr->name()}' is present twice on the config and was cleaned by PAN-OS-PHP");
                        $duplicatesRemoval[] = $node;
                        continue;
                    }
                }

                $this->nameIndex[$nr->name()] = $nr;
                $this->fastNameToIndex[$nr->name()] = $nr;

                //
                $this->_SecurityProfiles[ $nr->name() ] = $nr;
                #$this->_SecurityProfiles[$this->name] = $nr;
                $this->_all[] = $nr;
                #$this->_all[$this->name] = $nr;
                $this->o[] = $nr;
            }

            // HIP profiles can name HIP profiles defined after them
            if( $this->type === 'HipProfilesProfile' )
                foreach( $this->o as $hipProfile )
                    $hipProfile->resolveMatchReferences();
        }
    }

    public function load_url_categories_from_predefinedfile($filename = null)
    {
        if( $filename === null )
        {
            $filename = PH::predefinedXmlPath();
        }

        //predefined.xml is parsed once per process and shared by all predefined stores (~280 MB per parse)
        $xmlDoc = PH::getPredefinedXmlDoc($filename, array('pan-url-categories'));


        $cursor = DH::findXPathSingleEntryOrDie('/predefined/pan-url-categories', $xmlDoc);
        $this->load_predefined_url_categories_from_domxml($cursor);

    }

    public function load_url_filtering_from_predefinedfile($filename = null)
    {
        if( $filename === null )
        {
            $filename = PH::predefinedXmlPath();
        }

        //predefined.xml is parsed once per process and shared by all predefined stores (~280 MB per parse)
        $xmlDoc = PH::getPredefinedXmlDoc($filename, array('profiles'));


        $cursor = DH::findXPathSingleEntryOrDie('/predefined/profiles/url-filtering', $xmlDoc);
        $this->load_predefined_url_filtering_from_domxml($cursor);

    }

    public function load_data_filtering_from_config($owner)
    {
        if( isset( $owner->localhostroot ) )
        {
            $pluginRoot = DH::findFirstElement('plugins', $owner->localhostroot);

            if( $pluginRoot !== FALSE )
            {
                $dataFilteringRoot = DH::findFirstElement('dlp', $pluginRoot);

                if( $dataFilteringRoot !== FALSE )
                {
                    $internalRoot = DH::findFirstElement('internal', $dataFilteringRoot);
                    if( $internalRoot !== FALSE )
                    {
                        $dlp_data_profile_Root = DH::findFirstElement('dlp-data-profiles', $internalRoot);

                        if( $dlp_data_profile_Root !== FALSE )
                            $this->load_predefined_data_filtering_from_domxml($dlp_data_profile_Root);
                    }
                }
            }
        }
    }

    public function load_virus_rules_from_predefinedfile($filename = null)
    {
        if( $filename === null )
        {
            $filename = PH::predefinedXmlPath();
        }

        //predefined.xml is parsed once per process and shared by all predefined stores (~280 MB per parse)
        $xmlDoc = PH::getPredefinedXmlDoc($filename, array('profiles'));


        $cursor = DH::findXPathSingleEntryOrDie('/predefined/profiles/virus', $xmlDoc);

        $this->load_predefined_virus_rules_from_domxml( $cursor );
    }

    public function load_virusAndWildfire_rules_from_predefinedfile($filename = null)
    {
        if( $filename === null )
        {
            $filename = PH::predefinedXmlPath();
        }

        //predefined.xml is parsed once per process and shared by all predefined stores (~280 MB per parse)
        $xmlDoc = PH::getPredefinedXmlDoc($filename, array('profiles'));


        $cursor = DH::findXPathSingleEntryOrDie('/predefined/profiles/virus', $xmlDoc);

        $this->load_predefined_virusAndWildfire_rules_from_domxml( $cursor );
    }
    //
    public function load_spyware_rules_from_predefinedfile($filename = null)
    {
        if( $filename === null )
        {
            $filename = PH::predefinedXmlPath();
        }

        //predefined.xml is parsed once per process and shared by all predefined stores (~280 MB per parse)
        $xmlDoc = PH::getPredefinedXmlDoc($filename, array('profiles'));


        $cursor = DH::findXPathSingleEntryOrDie('/predefined/profiles/spyware', $xmlDoc);

        $this->load_predefined_spyware_rules_from_domxml( $cursor );
    }

    public function load_vulnerability_rules_from_predefinedfile($filename = null)
    {
        if( $filename === null )
        {
            $filename = PH::predefinedXmlPath();
        }

        //predefined.xml is parsed once per process and shared by all predefined stores (~280 MB per parse)
        $xmlDoc = PH::getPredefinedXmlDoc($filename, array('profiles'));


        $cursor = DH::findXPathSingleEntryOrDie('/predefined/profiles/vulnerability', $xmlDoc);

        $this->load_predefined_vulnerability_rules_from_domxml( $cursor );
    }

    public function load_fileblocking_rules_from_predefinedfile($filename = null)
    {
        if( $filename === null )
        {
            $filename = PH::predefinedXmlPath();
        }

        //predefined.xml is parsed once per process and shared by all predefined stores (~280 MB per parse)
        $xmlDoc = PH::getPredefinedXmlDoc($filename, array('profiles'));


        $cursor = DH::findXPathSingleEntryOrDie('/predefined/profiles/file-blocking', $xmlDoc);

        $this->load_predefined_fileblocking_rules_from_domxml( $cursor );
    }

    public function load_wildfire_rules_from_predefinedfile($filename = null)
    {
        if( $filename === null )
        {
            $filename = PH::predefinedXmlPath();
        }

        //predefined.xml is parsed once per process and shared by all predefined stores (~280 MB per parse)
        $xmlDoc = PH::getPredefinedXmlDoc($filename, array('profiles'));


        $cursor = DH::findXPathSingleEntryOrDie('/predefined/profiles/wildfire-analysis', $xmlDoc);

        $this->load_predefined_wildfire_rules_from_domxml( $cursor );
    }

    /**
     * Look for a rule named $name. Return NULL if not found
     * @param string $name
     * @return null|URLProfile|AntiVirusProfile|customURLProfile
     */
    /*public function find($name)
    {
        if( !is_string($name) )
            derr("String was expected for rule name");

        if( isset($this->fastNameToIndex[$name]) )
            return $this->_SecurityProfiles[ $name ];

        return null;
    }*/

    /**
     * Should only be called from a CentralStore or give unpredictable results
     * @param string $objectName
     * @param ReferenceableObject $ref
     * @param bool $nested
     * @return null|URLProfile|AntiVirusProfile|customURLProfile
     */
    public function find($objectName, $ref = null, $nested = TRUE)
    {
        $f = null;

        if( isset($this->fastNameToIndex[$objectName]) )
        {
            $foundObject = $this->_SecurityProfiles[ $objectName ];
            $foundObject->addReference($ref);
            return $foundObject;
        }


        if( $nested )
        {
            if( get_class($this->owner) == "Container"
                || get_class($this->owner) == "DeviceOnPrem"
                || get_class($this->owner) == "DeviceCloud"
                || get_class($this->owner) == "Snippet" )
            {
                // the property of the location, as in the constructor ('name' of a type is another spelling, e.g. HIP-Profiles)
                $storeType = $this->type."Store";

                if( get_class($this->owner) !== "Snippet" )
                {
                    $attachedSnippets = $this->owner->getAttachedSnippets();
                    if (count($attachedSnippets) > 0)
                    {
                        foreach ($attachedSnippets as $snippet)
                        {
                            if (!isset($snippet->$storeType))
                            {
                                PH::print_stdout( "STORE: ".$storeType." NOT set");
                                continue;
                            }

                            // find(): the profiles of this store are not in the name index findByName() looks at
                            $f = $snippet->$storeType->find($objectName, null, false);
                            if ($f !== null && !$f->isTmp())
                            {
                                $f->addReference($ref);
                                return $f;
                            }
                            $f = null;
                        }
                    }
                }
                else
                {
                    $snippet = $this->owner->owner->findSnippet("predefined-snippet");
                    if ($snippet !== null && isset($snippet->$storeType))
                        $f = $snippet->$storeType->find($objectName, $ref, false);
                    if ($f !== null)
                        return $f;
                }
            }

            if( $this->parentCentralStore !== null )
                $f = $this->parentCentralStore->find($objectName, $ref, $nested);
        }

        return $f;
    }

    public function findOrCreate($fn, $ref = null, $nested = TRUE)
    {
        $f = $this->find($fn, $ref, $nested);

        if( $f !== null )
            return $f;

        $f = $this->createTmp($fn, $ref);

        return $f;
    }

    /**
     * @param URLProfile|AntiVirusProfile|customURLProfile
     * @return bool
     */
    function inStore($SecurityProfile)
    {
        $serial = panos_object_hash($SecurityProfile);

        if( isset($this->fastMemToIndex[$serial]) )
            return TRUE;

        return FALSE;
    }

    /**
     * Returns an Array with all SecurityProfiles inside this store
     * @param null|string|string[] $withFilter
     * @return CustomProfileURL[]|URLProfile
     */
    public function &securityProfiles($withFilter = null)
    {
        $query = null;

        if( $withFilter !== null && $withFilter !== '' )
        {
            $queryContext = array();

            if( is_array($withFilter) )
            {
                $filter = &$withFilter['query'];
                $queryContext['nestedQueries'] = &$withFilter;
            }
            else
                $filter = &$withFilter;

            $errMesg = '';
            $query = new RQuery('securityprofile');
            if( $query->parseFromString($filter, $errMsg) === FALSE )
                derr("error while parsing query: {$errMesg}");

            $res = array();

            foreach( $this->o as $securityProfile )
            {
                $queryContext['object'] = $securityProfile;
                if( $query->matchSingleObject($queryContext) )
                    $res[] = $securityProfile;
            }

            return $res;
        }

        $res = $this->o;

        return $res;
    }

    /**
     * Counts the number of SecurityProfiles in this store
     *
     */
    public function count()
    {
        return count($this->_SecurityProfiles);
    }

    public function removeAllSecurityProfiles()
    {
        $this->removeAll();
        $this->rewriteXML();
    }


    /**
     * @param string $base
     * @param string $suffix
     * @param integer|string $startCount
     * @return string
     */
    public function findAvailableSecurityProfileName($base, $suffix, $startCount = '')
    {
        $maxl = 31;
        $basel = strlen($base);
        $suffixl = strlen($suffix);
        $inc = $startCount;
        $basePlusSuffixL = $basel + $suffixl;

        while( TRUE )
        {
            $incl = strlen(strval($inc));

            if( $basePlusSuffixL + $incl > $maxl )
            {
                $newname = substr($base, 0, $basel - $suffixl - $incl) . $suffix . $inc;
            }
            else
                $newname = $base . $suffix . $inc;

            if( $this->find($newname) === null )
                return $newname;

            if( $startCount == '' )
                $startCount = 0;
            $inc++;
        }
    }


    /**
     * return tags in this store
     * @return SecurityProfile[]
     */
    public function tags()
    {
        return $this->o;
    }


    /**
     * @param URLProfile|customURLProfile|AntiVirusProfile|AntiSpywareProfile|FileBlockingProfile|VulnerabilityProfile|WildfireProfile|VirusAndWildfireProfile|DNSSecurityProfile|DecryptionProfile|HipObjectsProfile|HipProfilesProfile|SaasSecurityProfile $rule
     * @return bool
     */
    public function addSecurityProfile($rule)
    {

        if( !is_object($rule) )
            derr('this function only accepts Rule class objects');

        if( $rule->owner !== null )
            derr('Trying to add a rule that has a owner already !');


        $ser = panos_object_hash($rule);


        if( !isset($this->fastMemToIndex[$ser]) )
        {
            $rule->owner = $this;

            $this->_SecurityProfiles[ $rule->name() ] = $rule;
            $this->_all[] = $rule;
            $this->o[] = $rule;

            $index = lastIndex($this->_SecurityProfiles);
            $this->fastMemToIndex[$ser] = $index;
            $this->fastNameToIndex[$rule->name()] = $index;

            if( $this->xmlroot === null )
                $this->createXmlRoot();

            $this->xmlroot->appendChild($rule->xmlroot);

            return TRUE;
        }
        else
            derr('You cannot add a SecurityProfiles that is already here :)');


        return FALSE;

    }


    /**
     * Creates a new URLProfileStore in this store. It will be placed at the end of the list.
     * @param string $name name of the new Rule
     * @param bool $inPost create it in post or pre (if applicable)
     * @return URLProfile
     */
    public function newSecurityProfileURL($name)
    {
        $rule = new URLProfile($name, $this);

        $xmlElement = DH::importXmlStringOrDie($this->owner->xmlroot->ownerDocument, URLProfile::$templatexml);
        $rule->load_from_domxml($xmlElement);

        $rule->owner = null;
        $rule->setName($name);

        $this->addSecurityProfile($rule);

        return $rule;
    }

    /**
     * Creates a new customURLProfileStore in this store. It will be placed at the end of the list.
     * @param string $name name of the new Rule
     * @param bool $inPost create it in post or pre (if applicable)
     * @return customURLProfile
     */
    public function newCustomSecurityProfileURL($name)
    {
        $rule = new customURLProfile($name, $this);

        if( $this->owner->version < 90 )
            $xmlElement = DH::importXmlStringOrDie($this->owner->xmlroot->ownerDocument, customURLProfile::$templatexml);
        else
            $xmlElement = DH::importXmlStringOrDie($this->owner->xmlroot->ownerDocument, customURLProfile::$templatexml_v9);

        $rule->load_from_domxml($xmlElement);

        $rule->owner = null;
        $rule->setName($name);

        $this->addSecurityProfile($rule);

        return $rule;
    }

    /**
     * Creates a new PredefinedSecurityProfileURL in this store. It will be placed at the end of the list.
     * @param string $name name of the new Rule
     * @param bool $inPost create it in post or pre (if applicable)
     * @return customURLProfile
     */
    public function newPredefinedSecurityProfileURL($name)
    {
        $rule = new PredefinedSecurityProfileURL($this);

        #$xmlElement = DH::importXmlStringOrDie($this->owner->xmlroot->ownerDocument, PredefinedSecurityProfileURL::$templatexml);
        #$rule->load_from_domxml($xmlElement);

        $rule->owner = null;
        $rule->setName($name);

        #$this->addSecurityProfile($rule);

        return $rule;
    }

    public function load_predefined_url_categories_from_domxml(DOMElement $xml)
    {
        foreach( $xml->childNodes as $appx )
        {
            if( $appx->nodeType != XML_ELEMENT_NODE )
                continue;


            $nodeName1 = $appx->nodeName;
            if( $nodeName1 == "hidden-entries" )
                continue;

            $appName = DH::findAttribute('name', $appx);
            if( $appName === FALSE )
                derr("Predefined URL category name not found\n");

            $app = $this->newPredefinedSecurityProfileURL($appName);
            #$app->type = 'predefined';

            $this->add($app);
            // the index find() uses - without it no predefined URL category was found (rule URL categories lost
            // their predefined members on rewriteXML(), checks saw them as unknown)
            $this->fastNameToIndex[$app->name()] = $app;
            $this->_SecurityProfiles[ $app->name() ] = $app;
        }

        sort($this->o);
    }

    public function newPredefinedSecurityProfileVirus($name)
    {
        $rule = new PredefinedSecurityProfileURL($this);

        #$xmlElement = DH::importXmlStringOrDie($this->owner->xmlroot->ownerDocument, PredefinedSecurityProfileURL::$templatexml);
        #$rule->load_from_domxml($xmlElement);

        $rule->owner = null;
        $rule->setName($name);

        #$this->addSecurityProfile($rule);

        return $rule;
    }

    public function load_predefined_url_filtering_from_domxml(DOMElement $xml)
    {
        foreach( $xml->childNodes as $appx )
        {
            if( $appx->nodeType != XML_ELEMENT_NODE )
                continue;


            $nodeName1 = $appx->nodeName;
            if( $nodeName1 == "hidden-entries" )
                continue;

            $appName = DH::findAttribute('name', $appx);
            if( $appName === FALSE )
                derr("Predefined Virus rule name not found\n");

            #DH::DEBUGprintDOMDocument($appx);
            $app = new URLProfile( $appName, $this );
            $app->load_from_domxml($appx);

            #$app = $this->newPredefinedSecurityProfileURL($appName);
            ##$app->type = 'predefined';

            $this->nameIndex[$app->name()] = $app;
            $this->fastNameToIndex[$app->name()] = $app;

            //
            $this->_SecurityProfiles[ $app->name() ] = $app;
            #$this->_SecurityProfiles[$this->name] = $app;
            $this->_all[] = $app;
            #$this->_all[$this->name] = $app;
            $this->o[] = $app;

            $this->add($app);
        }

        sort($this->o);
    }

    public function load_predefined_data_filtering_from_domxml(DOMElement $xml)
    {
        foreach( $xml->childNodes as $appx )
        {
            if( $appx->nodeType != XML_ELEMENT_NODE )
                continue;


            $nodeName1 = $appx->nodeName;
            if( $nodeName1 == "hidden-entries" )
                continue;

            $appName = DH::findAttribute('name', $appx);
            if( $appName === FALSE )
                derr("Predefined Data Filtering name not found\n");

            #DH::DEBUGprintDOMDocument($appx);
            $app = new DataFilteringProfile( $appName, $this );
            $app->load_from_domxml($appx);

            #$app = $this->newPredefinedSecurityProfileURL($appName);
            ##$app->type = 'predefined';

            $this->nameIndex[$app->name()] = $app;
            $this->fastNameToIndex[$app->name()] = $app;

            //
            $this->_SecurityProfiles[ $app->name() ] = $app;
            #$this->_SecurityProfiles[$this->name] = $app;
            $this->_all[] = $app;
            #$this->_all[$this->name] = $app;
            $this->o[] = $app;

            $this->add($app);
        }

        sort($this->o);
    }

    public function load_predefined_virus_rules_from_domxml(DOMElement $xml)
    {
        foreach( $xml->childNodes as $appx )
        {
            if( $appx->nodeType != XML_ELEMENT_NODE )
                continue;


            $nodeName1 = $appx->nodeName;
            if( $nodeName1 == "hidden-entries" )
                continue;

            $appName = DH::findAttribute('name', $appx);
            if( $appName === FALSE )
                derr("Predefined Virus rule name not found\n");

            #DH::DEBUGprintDOMDocument($appx);
            $app = new AntiVirusProfile( $appName, $this );
            $app->load_from_domxml($appx);

            #$app = $this->newPredefinedSecurityProfileURL($appName);
            ##$app->type = 'predefined';

            $this->nameIndex[$app->name()] = $app;
            $this->fastNameToIndex[$app->name()] = $app;

            //
            $this->_SecurityProfiles[ $app->name() ] = $app;
            #$this->_SecurityProfiles[$this->name] = $app;
            $this->_all[] = $app;
            #$this->_all[$this->name] = $app;
            $this->o[] = $app;

            $this->add($app);
        }

        sort($this->o);
    }

    public function load_predefined_virusAndWildfire_rules_from_domxml(DOMElement $xml)
    {
        foreach( $xml->childNodes as $appx )
        {
            if( $appx->nodeType != XML_ELEMENT_NODE )
                continue;


            $nodeName1 = $appx->nodeName;
            if( $nodeName1 == "hidden-entries" )
                continue;

            $appName = DH::findAttribute('name', $appx);
            if( $appName === FALSE )
                derr("Predefined VirusAndWildfire rule name not found\n");

            #DH::DEBUGprintDOMDocument($appx);
            $app = new VirusAndWildfireProfile( $appName, $this );
            $app->load_from_domxml($appx);

            #$app = $this->newPredefinedSecurityProfileURL($appName);
            ##$app->type = 'predefined';

            $this->nameIndex[$app->name()] = $app;
            $this->fastNameToIndex[$app->name()] = $app;

            //
            $this->_SecurityProfiles[ $app->name() ] = $app;
            #$this->_SecurityProfiles[$this->name] = $app;
            $this->_all[] = $app;
            #$this->_all[$this->name] = $app;
            $this->o[] = $app;

            $this->add($app);
        }

        sort($this->o);
    }

    public function load_predefined_spyware_rules_from_domxml(DOMElement $xml)
    {
        foreach( $xml->childNodes as $appx )
        {
            if( $appx->nodeType != XML_ELEMENT_NODE )
                continue;


            $nodeName1 = $appx->nodeName;
            if( $nodeName1 == "hidden-entries" )
                continue;

            $appName = DH::findAttribute('name', $appx);
            if( $appName === FALSE )
                derr("Predefined Spyware rule name not found\n");

            #DH::DEBUGprintDOMDocument($appx);
            $app = new AntiSpywareProfile( $appName, $this );
            $app->load_from_domxml($appx);

            #$app = $this->newPredefinedSecurityProfileURL($appName);
            ##$app->type = 'predefined';

            $this->nameIndex[$app->name()] = $app;
            $this->fastNameToIndex[$app->name()] = $app;

            //
            $this->_SecurityProfiles[ $app->name() ] = $app;
            #$this->_SecurityProfiles[$this->name] = $app;
            $this->_all[] = $app;
            #$this->_all[$this->name] = $app;
            $this->o[] = $app;

            $this->add($app);
        }

        sort($this->o);
    }

    public function load_predefined_vulnerability_rules_from_domxml(DOMElement $xml)
    {
        foreach( $xml->childNodes as $appx )
        {
            if( $appx->nodeType != XML_ELEMENT_NODE )
                continue;


            $nodeName1 = $appx->nodeName;
            if( $nodeName1 == "hidden-entries" )
                continue;

            $appName = DH::findAttribute('name', $appx);
            if( $appName === FALSE )
                derr("Predefined Spyware rule name not found\n");

            #print "VP name predefined: ".$appName."\n";
            #DH::DEBUGprintDOMDocument($appx);
            $app = new VulnerabilityProfile( $appName, $this );
            $app->load_from_domxml($appx);

            #$app = $this->newPredefinedSecurityProfileURL($appName);
            ##$app->type = 'predefined';

            $this->nameIndex[$app->name()] = $app;
            $this->fastNameToIndex[$app->name()] = $app;

            //
            $this->_SecurityProfiles[ $app->name() ] = $app;
            #$this->_SecurityProfiles[$this->name] = $app;
            $this->_all[] = $app;
            #$this->_all[$this->name] = $app;
            $this->o[] = $app;

            $this->add($app);
        }

        sort($this->o);
    }

    public function load_predefined_fileblocking_rules_from_domxml(DOMElement $xml)
    {
        foreach( $xml->childNodes as $appx )
        {
            if( $appx->nodeType != XML_ELEMENT_NODE )
                continue;


            $nodeName1 = $appx->nodeName;
            if( $nodeName1 == "hidden-entries" )
                continue;

            $appName = DH::findAttribute('name', $appx);
            if( $appName === FALSE )
                derr("Predefined Spyware rule name not found\n");

            #DH::DEBUGprintDOMDocument($appx);
            $app = new FileBlockingProfile( $appName, $this );
            $app->load_from_domxml($appx);

            #$app = $this->newPredefinedSecurityProfileURL($appName);
            ##$app->type = 'predefined';

            $this->nameIndex[$app->name()] = $app;
            $this->fastNameToIndex[$app->name()] = $app;

            //
            $this->_SecurityProfiles[ $app->name() ] = $app;
            #$this->_SecurityProfiles[$this->name] = $app;
            $this->_all[] = $app;
            #$this->_all[$this->name] = $app;
            $this->o[] = $app;

            $this->add($app);
        }

        #sort($this->o);
    }

    public function load_predefined_wildfire_rules_from_domxml(DOMElement $xml)
    {
        foreach( $xml->childNodes as $appx )
        {
            if( $appx->nodeType != XML_ELEMENT_NODE )
                continue;


            $nodeName1 = $appx->nodeName;
            if( $nodeName1 == "hidden-entries" )
                continue;

            $appName = DH::findAttribute('name', $appx);
            if( $appName === FALSE )
                derr("Predefined Spyware rule name not found\n");

            #DH::DEBUGprintDOMDocument($appx);
            $app = new WildfireProfile( $appName, $this );
            $app->load_from_domxml($appx);

            #$app = $this->newPredefinedSecurityProfileURL($appName);
            ##$app->type = 'predefined';

            $this->nameIndex[$app->name()] = $app;
            $this->fastNameToIndex[$app->name()] = $app;

            //
            $this->_SecurityProfiles[ $app->name() ] = $app;
            #$this->_SecurityProfiles[$this->name] = $app;
            $this->_all[] = $app;
            #$this->_all[$this->name] = $app;
            $this->o[] = $app;

            $this->add($app);
        }

        sort($this->o);
    }

    /**
     * @param SecurityProfile| URLProfile | AntiSpywareProfile | AntiVirusProfile | VulnerabilityProfile | FileBlockingProfile | WildfireProfile | customURLProfile $tag
     *
     * @return bool  True if Zone was found and removed. False if not found.
     */
    public function removeSecurityProfile( $tag)
    {
        // a removed HIP profile no longer uses the HIP objects / profiles of its match expression
        if( $tag instanceof HipProfilesProfile )
            $tag->dropMatchReferences();

        $ret = $this->remove($tag);

        // remove() of ObjStore does not know the indexes of this store: without this, find() still
        // returned the removed profile (owner null)
        if( $ret )
        {
            $name = $tag->name();
            if( isset($this->_SecurityProfiles[$name]) && $this->_SecurityProfiles[$name] === $tag )
            {
                unset($this->_SecurityProfiles[$name]);
                unset($this->fastNameToIndex[$name]);
            }
            unset($this->fastMemToIndex[panos_object_hash($tag)]);
            $pos = array_search($tag, $this->_all, TRUE);
            if( $pos !== FALSE )
                unset($this->_all[$pos]);
        }

        #if( $ret && !$tag->isTmpSecProf() && $this->xmlroot !== null )
        if( $ret && $this->xmlroot !== null )
        {
            $this->xmlroot->removeChild($tag->xmlroot);
        }

        return $ret;
    }

    /**
     * addSecurityProfile() and the profile on the device ( move of a security profile in API mode - before: "Call to
     * undefined method SecurityProfileStore::API_addSecurityProfile()" )
     * @return bool
     */
    public function API_addSecurityProfile( $securityProfile )
    {
        $ret = $this->addSecurityProfile( $securityProfile );

        if( $ret && $securityProfile->xmlroot instanceof DOMElement )
        {
            $con = findConnectorOrDie($this);
            if( $con->isAPI() )
                $con->sendEditRequest( DH::elementToPanXPath( $securityProfile->xmlroot ), $securityProfile->getXmlText_inline() );
        }

        return $ret;
    }

    /**
     * @param SecurityProfile| URLProfile | AntiSpywareProfile | AntiVirusProfile | VulnerabilityProfile | FileBlockingProfile | WildfireProfile | customURLProfile $securityProfile
     * @return bool
     */
    public function API_removeSecurityProfile( $securityProfile)
    {
        $xpath = null;

        #if( !$securityProfile->isTmp() )
        $xpath = $securityProfile->owner->getXPath();
        $xpath .= "/entry[@name='".$securityProfile->name()."']";

        $ret = $this->removeSecurityProfile($securityProfile);

        #if( $ret && !$securityProfile->isTmp() )
        if( $ret )
        {
            $con = findConnectorOrDie($this);
            if( $con->isAPI() )
                $con->sendDeleteRequest($xpath);
        }

        return $ret;
    }

    public function &getXPath()
    {
        $str = '';

        if( $this->owner->isDeviceGroup() || $this->owner->isVirtualSystem() || $this->owner->isContainer() || $this->owner->isDeviceCloud() )
            $str = $this->owner->getXPath();
        elseif( $this->owner->isPanorama() )
            $str = '/config/shared';
        elseif( $this->owner->isFirewall() )
        {
            $str = $this->owner->getSharedXPath();
        }
        else
            derr('unsupported');

        $str = $str . '/profiles/'.self::$storeNameByType[$this->type]['xpathRoot'];

        return $str;
    }


    private function &getBaseXPath()
    {
        if( $this->owner->isPanorama() || $this->owner->isFirewall() )
        {
            $str = "/config/shared";
            if( $this->owner->isFirewall() )
                $str = $this->owner->getSharedXPath();
            $str = $str . '/profiles/'.self::$storeNameByType[$this->type]['xpathRoot'];
        }
        else
            #$str = $this->owner->getXPath();
            $str = $this->getXPath();


        return $str;
    }

    public function &getSecurityProfileStoreXPath()
    {
        $path = $this->getBaseXPath();
        return $path;
    }

    /**
     * @return * @param SecurityProfile| URLProfile | AntiSpywareProfile | AntiVirusProfile | VulnerabilityProfile | FileBlockingProfile | WildfireProfile | customURLProfile []
     */
    /** name of the property of the owner (device group / vsys / shared) that holds this store */
    public function ownStoreProperty()
    {
        if( is_object($this->owner) )
            foreach( get_object_vars($this->owner) as $prop => $value )
                if( $value === $this )
                    return $prop;

        return "customURLProfileStore";
    }

    public function nestedPointOfView()
    {
        $current = $this;

        $objects = array();

        while( TRUE )
        {
            if( get_class( $current->owner ) == "PanoramaConf" )
                $location = "shared";
            else
                $location = $current->owner->name();

            foreach( $current->o as $o )
            {
                if( !isset($objects[$o->name()]) )
                    $objects[$o->name()] = $o;
                else
                {
                    $tmp_o = &$objects[ $o->name() ];
                    $tmp_ref_count = $tmp_o->countReferences();

                    if( $tmp_ref_count == 0 )
                    {
                        //Todo: check if object value is same; if same to not add ref
                        if( $location != "shared" )
                            ObjStore::adoptNestedReferences( $this, $tmp_o, $o );
                    }
                }
            }

            // the same store type one level up (was always customURLProfileStore)
            $storeType = $this->ownStoreProperty();
            if( isset($current->owner->parentDeviceGroup) && $current->owner->parentDeviceGroup !== null )
                $current = $current->owner->parentDeviceGroup->$storeType;
            elseif( isset($current->owner->parentContainer) && $current->owner->parentContainer !== null )
                $current = $current->owner->parentContainer->$storeType;
            elseif( isset($current->owner->owner) && $current->owner->owner !== null && !$current->owner->owner->isFawkes() && !$current->owner->owner->isBuckbeak() )
                $current = $current->owner->owner->$storeType;
            else
                break;
        }

        return $objects;
    }

    public function rewriteXML()
    {
        if( count($this->o) > 0 )
        {
            if( $this->xmlroot === null )
                return;

            $this->xmlroot->parentNode->removeChild($this->xmlroot);
            $this->xmlroot = null;
        }

        if( $this->xmlroot === null )
        {
            if( count($this->o) > 0 )
                DH::findFirstElementOrCreate('profiles', $this->owner->xmlroot);
        }

        DH::clearDomNodeChilds($this->xmlroot);
        foreach( $this->o as $o )
        {
            if( !$o->isTmpSecProf() )
                $this->xmlroot->appendChild($o->xmlroot);
        }
    }

    function createSPTmp($name, $ref = null)
    {

        $f = new $this->classn($name, $this);
        /** @var AntiSpywareProfile|AntiVirusProfile|WildfireProfile|VirusAndWildfireProfile|VulnerabilityProfile|URLProfile|FileBlockingProfile $f */

        $this->o[] = $f;
        $this->nameIndex[$name] = $f;
        // isTmp() / isTmpSecProf() compare with the type name 'tmp' (the constant TypeTmp is its index)
        $f->type = 'tmp';
        $f->addReference($ref);

        //Todo: 20260627 - swaschkut  needed for SASE API implementation - but NOT for SCM
        /*
        if( $f->xmlroot == null )
        {
            if( $this->xmlroot == null )
            {
                $this->createXmlRoot();
            }
            $f->xmlroot = DH::createElement( $this->xmlroot, 'entry');
            $f->xmlroot->setAttribute("name", $name);
        }
        */

        return $f;
    }

    /**
     * @param AntiVirusProfile|AntiSpywareProfile|VulnerabilityProfile|WildfireProfile|VirusAndWildfireProfile|FileBlockingProfile|URLProfile $rule
     * @param string $newName
     * @return AntiVirusProfile|AntiSpywareProfile|VulnerabilityProfile|WildfireProfile|VirusAndWildfireProfile|FileBlockingProfile|URLProfile
     */
    public function cloneSecurityProfile($object, $newName = null )
    {
        if( $newName !== null )
        {
            if( !$this->isSPObjectNameAvailable($newName) )
                derr('this SecurityProfile name is not available: ' . $newName);
        }
        else
            $newName = $this->findAvailableName($object->name(), '', 0);


        /** @var AntiVirusProfile|AntiSpywareProfile|VulnerabilityProfile|WildfireProfile|VirusAndWildfireProfile|FileBlockingProfile|URLProfile $newRule */
        $newObject = new $this->type($newName, $this);

        // make sure the target store has an XML root and know its document
        if( $this->xmlroot === null )
            $this->createXmlRoot();

        $xml = $object->xmlroot->cloneNode(TRUE);

        // the source may belong to another DOMDocument (e.g. predefined.xml)
        if( $xml->ownerDocument !== $this->xmlroot->ownerDocument )
            $xml = $this->xmlroot->ownerDocument->importNode($xml, TRUE);


        $newObject->load_from_domxml($xml);

        //trick to avoid name change propagation and errors
        $newObject->owner = null;

        $newObject->setName($newName);

        // finally add it to the store
        $this->addSecurityProfile($newObject);

        return $newObject;
    }

    /**
     * @param string $base
     * @param string $suffix
     * @param integer|string $startCount
     * @return string
     */
    public function findAvailableName($base, $suffix = '', $startCount = 0, $nested = TRUE)
    {
        //Todo based on PAN-OS rule name was extended
        if( $this->owner->version >= 81 )
            $maxl = 63;
        else
            $maxl = 31;


        $basel = strlen($base);
        $suffixl = strlen($suffix);
        $inc = $startCount;
        $basePlusSuffixL = $basel + $suffixl;

        while( TRUE )
        {
            if( $inc == 0 )
            {
                if( $basePlusSuffixL > $maxl )
                    $newname = substr($base, 0, $basel - $suffixl) . $suffix;
                else
                    $newname = $base . $suffix;
            }
            else
            {
                $incl = strlen(strval($inc));

                if( $basePlusSuffixL + $incl > $maxl )
                    $newname = substr($base, 0, $basel - $suffixl - $incl) . $suffix . $inc;
                else
                    $newname = $base . $suffix . $inc;
            }

            if( $this->isSPObjectNameAvailable($newname, $nested) )
                return $newname;

            $inc++;
        }
    }

    /**
     * Check if this name is available (for new rule for example)
     * @param string $name
     * @param bool $nested
     * @return bool
     */
    public function isSPObjectNameAvailable($name, $nested = FALSE): bool
    {
        if (isset($this->fastNameToIndex[$name])) {
            return FALSE;
        }

        return true;
    }

    public function createXmlRoot()
    {
        if( $this->xmlroot === null )
        {
            $xml = $this->findCreateXmlRoot();

            $SecurityProfileTypeForXml = self::$storeNameByType[$this->type]['xpathRoot'];
            $xml = DH::findFirstElementOrCreate('profiles', $xml);

            $this->xmlroot = DH::findFirstElementOrCreate($SecurityProfileTypeForXml, $xml);
        }
    }

}