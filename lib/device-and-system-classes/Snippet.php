<?php
/**
 * ISC License
 *
 * Copyright (c) 2014-2018, Palo Alto Networks Inc.
 * Copyright (c) 2019, Palo Alto Networks Inc.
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

class Snippet
{
    //Todo:
    //optimisation to all parts where snippets can be used
    //e.g. snippet store for all object types as parent
    use PathableName;
    use PanSubHelperTrait;
    use StatCollectorTrait;
    use ReferenceableObject;


    /** @var DOMElement */
    public $devicesRoot;

    /** @var AddressStore */
    public $addressStore = null;
    /** @var ServiceStore */
    public $serviceStore = null;


    /** @var TagStore|null */
    public $tagStore = null;

    /** @var AppStore|null */
    public $appStore = null;

    /** @var ThreatStore|null */
    public $threatStore = null;

    protected $securityProfilebaseroot;

    /** @var SecurityProfileStore */
    public $URLProfileStore = null;

    /** @var SecurityProfileStore */
    public $customURLProfileStore = null;

    /** @var SecurityProfileStore */
    public $VirusAndWildfireProfileStore = null;

    /** @var SecurityProfileStore */
    public $DNSSecurityProfileStore = null;

    /** @var SecurityProfileStore */
    public $SaasSecurityProfileStore = null;

    /** @var ThreatPolicyStore */
    public $ThreatPolicyStore = null;

    /** @var DNSPolicyStore */
    public $DNSPolicyStore = null;

    /** @var SecurityProfileStore */
    public $VulnerabilityProfileStore = null;

    /** @var SecurityProfileStore */
    public $AntiSpywareProfileStore = null;

    /** @var SecurityProfileStore */
    public $FileBlockingProfileStore = null;

    /** @var SecurityProfileStore */
    #public $AntiVirusProfileStore = null;

    /** @var SecurityProfileStore */
    #public $WildfireProfileStore = null;

    /** @var SecurityProfileStore */
    public $DataFilteringProfileStore = null;

    /** @var SecurityProfileGroupStore */
    public $securityProfileGroupStore = null;

    /** @var SecurityProfileStore */
    public $DecryptionProfileStore = null;

    /** @var SecurityProfileStore */
    public $HipObjectsProfileStore = null;

    /** @var SecurityProfileStore */
    public $HipProfilesProfileStore = null;

    /** @var SecurityProfileStore */
    public $GTPProfileStore = null;

    /** @var SecurityProfileStore */
    public $SCEPProfileStore = null;

    /** @var SecurityProfileStore */
    public $PacketBrokerProfileStore = null;

    /** @var SecurityProfileStore */
    public $SDWanErrorCorrectionProfileStore = null;

    /** @var SecurityProfileStore */
    public $SDWanPathQualityProfileStore = null;

    /** @var SecurityProfileStore */
    public $SDWanSaasQualityProfileStore = null;

    /** @var SecurityProfileStore */
    public $SDWanTrafficDistributionProfileStore = null;

    /** @var SecurityProfileStore */
    public $DataObjectsProfileStore = null;

    /** @var ScheduleStore */
    public $scheduleStore = null;

    /** @var EDLStore */
    public $EDLStore = null;

    /** @var LogProfileStore */
    public $LogProfileStore = null;

    /** @var VariableStore|null the variables defined here (VariableUses::bind, once the configuration is loaded) */
    public $variableStore = null;

    /** @var CertificateStore */
    public $certificateStore = null;

    /** @var CertificateProfileStore */
    public $certificateProfileStore = null;

    /** @var GPGatewayStore */
    public $GPGatewayStore = null;

    /** @var GPPortalStore */
    public $GPPortalStore = null;

    /** @var SSL_TLSServiceProfileStore */
    public $SSL_TLSServiceProfileStore = null;


    public static $templateSnippetxml = '<entry name="**Need a Name**"></entry>';

    /** @var string */
    //already defined in ReferencableObject
    #public $name;

    /** @var string */
    protected $_alternativeName = '';

    /** @var FawkesConf|Buckbeak|null */
    public $owner = null;

    /** @var DOMElement */
    public $xmlroot;


    protected $rulebaseroot;

    /** @var RuleStore */
    public $securityRules;

    /** @var RuleStore */
    public $natRules;

    /** @var RuleStore */
    public $decryptionRules;

    /** @var RuleStore */
    public $appOverrideRules;

    /** @var RuleStore */
    public $captivePortalRules;

    /** @var RuleStore */
    public $authenticationRules;

    /** @var RuleStore */
    public $pbfRules;

    /** @var RuleStore */
    public $qosRules;

    /** @var RuleStore */
    public $dosRules;

    /** @var RuleStore */
    public $tunnelInspectionRules;

    /** @var RuleStore */
    public $defaultSecurityRules = null;

    /** @var RuleStore */
    public $networkPacketBrokerRules;

    /** @var RuleStore */
    public $sdWanRules;


    /** @var ZoneStore */
    public $zoneStore = null;

    /** @var InterfaceContainer */
    public $importedInterfaces;

    /** @var VirtualRouterContainer */
    public $importedVirtualRouter;

    /** @var Container parentContainer in case it load as part of Panorama */
    public $parentContainer = null;

    public $version = null;

    /** @var Array */
    public $devices = array();

    public $sizeArray = array();


    /** @var NetworkPropertiesContainer */
    public $network;

    private $predefined = false;


    /** @var FawkesConf|BuckbeakConf|null $owner */
    public function __construct( $owner, Container|null $applicableDG = null)
    {
        $this->owner = $owner;

        $this->parentContainer = $applicableDG;

        $this->version = &$owner->version;

        $this->tagStore = new TagStore($this);
        $this->tagStore->name = 'tags';

        #$this->importedInterfaces = new InterfaceContainer($this, $owner->network);
        #$this->importedVirtualRouter = new VirtualRouterContainer($this, $owner->network);

        #$this->appStore = $owner->appStore;
        $this->appStore = new AppStore($this);
        $this->appStore->name = 'customApplication';

        $this->threatStore = $owner->threatStore;

        $this->zoneStore = new ZoneStore($this);
        $this->zoneStore->setName('zoneStore');


        $this->serviceStore = new ServiceStore($this);
        $this->serviceStore->name = 'services';

        $this->addressStore = new AddressStore($this);
        $this->addressStore->name = 'addresses';


        $this->customURLProfileStore = new SecurityProfileStore($this, "customURLProfile");
        $this->customURLProfileStore->name = 'CustomURL';

        $this->URLProfileStore = new SecurityProfileStore($this, "URLProfile");
        $this->URLProfileStore->name = 'URL';

        #$this->AntiVirusProfileStore = new SecurityProfileStore($this, "AntiVirusProfile");
        #$this->AntiVirusProfileStore->name = 'AntiVirus';

        $this->VirusAndWildfireProfileStore = new SecurityProfileStore($this, "VirusAndWildfireProfile");
        $this->VirusAndWildfireProfileStore->name = 'VirusAndWildfire';

        $this->DNSSecurityProfileStore = new SecurityProfileStore($this, "DNSSecurityProfile");
        $this->DNSSecurityProfileStore->name = 'DNSSecurity';

        $this->SaasSecurityProfileStore = new SecurityProfileStore($this, "SaasSecurityProfile");
        $this->SaasSecurityProfileStore->name = 'SaasSecurity';

        $this->ThreatPolicyStore = new ThreatPolicyStore($this, "ThreatPolicy");
        $this->ThreatPolicyStore->name = 'ThreatPolicy';

        $this->DNSPolicyStore = new DNSPolicyStore($this, "DNSPolicy");
        $this->DNSPolicyStore->name = 'DNSPolicy';

        $this->VulnerabilityProfileStore = new SecurityProfileStore($this, "VulnerabilityProfile");
        $this->VulnerabilityProfileStore->name = 'Vulnerability';

        $this->AntiSpywareProfileStore = new SecurityProfileStore($this, "AntiSpywareProfile");
        $this->AntiSpywareProfileStore->name = 'AntiSpyware';

        $this->FileBlockingProfileStore = new SecurityProfileStore($this, "FileBlockingProfile");
        $this->FileBlockingProfileStore->name = 'FileBlocking';

        $this->DataFilteringProfileStore = new SecurityProfileStore($this, "DataFilteringProfile");
        $this->DataFilteringProfileStore->name = 'DataFiltering';

        #$this->WildfireProfileStore = new SecurityProfileStore($this, "SecurityProfileWildFire");
        #$this->WildfireProfileStore->name = 'WildFire';


        $this->securityProfileGroupStore = new SecurityProfileGroupStore($this);
        $this->securityProfileGroupStore->name = 'SecurityProfileGroups';


        $this->DecryptionProfileStore = new SecurityProfileStore($this, "DecryptionProfile");
        $this->DecryptionProfileStore->name = 'Decryption';

        $this->HipObjectsProfileStore = new SecurityProfileStore($this, "HipObjectsProfile");
        $this->HipObjectsProfileStore->name = 'HipObjects';

        $this->HipProfilesProfileStore = new SecurityProfileStore($this, "HipProfilesProfile");
        $this->HipProfilesProfileStore->name = 'HipProfiles';


        $this->GTPProfileStore = new SecurityProfileStore($this, "GTPProfile");
        $this->GTPProfileStore->name = 'GTPProfiles';

        $this->SCEPProfileStore = new SecurityProfileStore($this, "SCEPProfile");
        $this->SCEPProfileStore->name = 'SCEPProfiles';

        $this->PacketBrokerProfileStore = new SecurityProfileStore($this, "PacketBrokerProfile");
        $this->PacketBrokerProfileStore->name = 'PacketBrokerProfiles';

        $this->SDWanErrorCorrectionProfileStore = new SecurityProfileStore($this, "SDWanErrorCorrectionProfile");
        $this->SDWanErrorCorrectionProfileStore->name = 'SDWanErrorCorrectionProfiles';

        $this->SDWanPathQualityProfileStore = new SecurityProfileStore($this, "SDWanPathQualityProfile");
        $this->SDWanPathQualityProfileStore->name = 'SDWanPathQualityProfiles';

        $this->SDWanSaasQualityProfileStore = new SecurityProfileStore($this, "SDWanSaasQualityProfile");
        $this->SDWanSaasQualityProfileStore->name = 'SDWanSaasQualityProfiles';

        $this->SDWanTrafficDistributionProfileStore = new SecurityProfileStore($this, "SDWanTrafficDistributionProfile");
        $this->SDWanTrafficDistributionProfileStore->name = 'SDWanTrafficDistributionProfiles';

        $this->DataObjectsProfileStore = new SecurityProfileStore($this, "DataObjectsProfile");
        $this->DataObjectsProfileStore->name = 'DataObjectsProfileStoreProfiles';


        $this->scheduleStore = new ScheduleStore($this);
        $this->scheduleStore->setName('scheduleStore');

        $this->EDLStore = new EDLStore($this);
        $this->EDLStore->setName('EDLStore');

        $this->LogProfileStore = new LogProfileStore($this);
        $this->LogProfileStore->setName('LogProfileStore');

        $this->certificateStore = new CertificateStore($this);
        $this->certificateStore->setName('certificateStore');

        $this->certificateProfileStore = new CertificateProfileStore($this);
        $this->certificateProfileStore->setName('certificateProfileStore');

        $this->GPGatewayStore = new GPGatewayStore($this);
        $this->GPGatewayStore->setName('GPGatewayStore');

        $this->GPPortalStore = new GPPortalStore($this);
        $this->GPPortalStore->setName('GPPortalStore');

        $this->SSL_TLSServiceProfileStore = new SSL_TLSServiceProfileStore($this);
        $this->SSL_TLSServiceProfileStore->setName('SSL_TLSServiceStore');



        // pre and post rule bases ( as a folder ) - before only the pre rules of a snippet were loaded, its post rules were
        // in no store
        $this->securityRules = new RuleStore($this, 'SecurityRule', TRUE);
        $this->securityRules->name = 'Security';

        $this->natRules = new RuleStore($this, 'NatRule', TRUE);
        $this->natRules->name = 'NAT';

        $this->decryptionRules = new RuleStore($this, 'DecryptionRule', TRUE);
        $this->decryptionRules->name = 'Decryption';

        $this->appOverrideRules = new RuleStore($this, 'AppOverrideRule', TRUE);
        $this->appOverrideRules->name = 'AppOverride';

        $this->captivePortalRules = new RuleStore($this, 'CaptivePortalRule', TRUE);
        $this->captivePortalRules->name = 'CaptivePortal';

        $this->authenticationRules = new RuleStore($this, 'AuthenticationRule', TRUE);
        $this->authenticationRules->name = 'Authentication';

        $this->pbfRules = new RuleStore($this, 'PbfRule', TRUE);
        $this->pbfRules->name = 'PBF';

        $this->qosRules = new RuleStore($this, 'QoSRule', TRUE);
        $this->qosRules->name = 'QoS';

        $this->dosRules = new RuleStore($this, 'DoSRule', TRUE);
        $this->dosRules->name = 'DoS';

        $this->tunnelInspectionRules = new RuleStore($this, 'TunnelInspectionRule', TRUE);
        $this->tunnelInspectionRules->name = 'TunnelInspection';

        $this->defaultSecurityRules = new RuleStore($this, 'DefaultSecurityRule', TRUE);
        $this->defaultSecurityRules->name = 'DefaultSecurity';

        $this->networkPacketBrokerRules = new RuleStore($this, 'NetworkPacketBrokerRule', TRUE);
        $this->networkPacketBrokerRules->name = 'NetworkPacketBroker';

        $this->sdWanRules = new RuleStore($this, 'SDWanRule', TRUE);
        $this->sdWanRules->name = 'SDWan';

        #$this->dosRules->_networkStore = $this->owner->network;
        #$this->pbfRules->_networkStore = $this->owner->network;

        $this->network = new NetworkPropertiesContainer($this);
    }

    public function load_from_templateSnippetXml( )
    {
        if( $this->owner === null )
            derr('cannot be used if owner === null');

        $fragment = $this->owner->xmlroot->ownerDocument->createDocumentFragment();

        if( !$fragment->appendXML(self::$templateSnippetxml) )
            derr('error occured while loading device group template xml');

        $element = $this->owner->snippetroot->appendChild($fragment);

        $this->load_from_domxml($element);
    }


    /**
     * SCM: the names a snippet uses, resolved once the whole configuration is loaded (a snippet is loaded before the
     * folders; file, in=scm-api://, in=scm-export:// alike - SCMCommon::resolveSnippetReferences).
     * A snippet can use its own objects, the objects of 'All' and of the snippets attached to 'All' (global snippets) -
     * wherever it is attached, also when it is attached nowhere (PH::scmObjectLevels). The placeholder (TMP object, name
     * only) is replaced by that object. A name that exists only in another folder or snippet is not available to it:
     * the placeholder stays and a warning names where it exists - also when the snippet is attached there.
     * A folder can override the object: the reference stays with the object of the snippet / 'All' / the global snippet
     * (it has to exist there), the value a firewall gets is effectiveObject().
     *
     * @param array $places all folders, devices and snippets of the configuration (for the warning)
     * @return int TMP objects replaced
     */
    public function resolveReferences( array $places = array() ): int
    {
        $levels = array();
        foreach( PH::scmObjectLevels( $this ) as $level )
            if( $level !== $this )
                $levels[] = $level;

        $replaced = 0;
        $onlyIn = array();   // where it exists => names the snippet uses but cannot use from there
        $storeClasses = self::inheritableStoreClasses();
        foreach( get_object_vars($this) as $property => $store )
        {
            if( !is_object($store) || !in_array(get_class($store), $storeClasses, TRUE) )
                continue;
            if( !isset($store->owner) || $store->owner !== $this )
                continue;

            $objects = method_exists($store, 'all') ? $store->all() : $store->getAll();
            // the service store keeps its placeholders apart (not in all())
            if( method_exists($store, 'serviceTmpObjects') )
                foreach( $store->serviceTmpObjects() as $t )
                    if( !in_array($t, $objects, TRUE) )
                        $objects[] = $t;
            foreach( $objects as $tmp )
            {
                if( !self::isTmpObject($tmp) )
                    continue;

                $real = self::findOnLevels( $levels, $property, $tmp->name(), get_class($store) ) ?? $this->overriddenPredefinedList( $property, $tmp->name() );
                if( $real === null )
                {
                    $where = $this->existsOnlyIn( $places, $levels, $property, $tmp );
                    if( $where !== '' )
                        $onlyIn[$where][] = $tmp->name();
                    continue;
                }
                if( !method_exists($real, 'addReference') )
                    continue;

                $tmp->replaceMeGlobally( $real );
                $replaced++;

                // the store may already have dropped the unused TMP object
                if( $tmp->owner !== $store || $tmp->countReferences() > 0 )
                    continue;
                if( method_exists($store, 'removeSecurityProfile') )
                    $store->removeSecurityProfile( $tmp );
                elseif( $store instanceof TagStore )
                    $store->removeTag( $tmp );
                elseif( is_callable( array($store, 'remove') ) )
                    $store->remove( $tmp );
            }
        }

        foreach( $levels as $level )
        {
            // security profile groups naming a profile of 'All' / a global snippet
            if( $this->securityProfileGroupStore !== null )
                foreach( $this->securityProfileGroupStore->getAll() as $securityProfileGroup )
                    $securityProfileGroup->resolveNameOnlyProfiles( $level );

            // security rules naming a profile group of 'All' / a global snippet
            if( $this->securityRules !== null )
                foreach( $this->securityRules->rules() as $rule )
                    if( method_exists( $rule, 'resolveNameOnlySecurityProfileGroup' ) )
                        $rule->resolveNameOnlySecurityProfileGroup( $level );
        }

        // HIP profiles named by the rules have no placeholder
        if( $this->securityRules !== null )
            foreach( $this->securityRules->rules() as $rule )
                if( method_exists( $rule, 'extract_hip_references_from_domxml' ) )
                    $rule->extract_hip_references_from_domxml( $levels );

        // CA certificates of the certificate profiles can be in 'All' / a global snippet
        if( $this->certificateProfileStore !== null )
            foreach( $this->certificateProfileStore->getAll() as $certificateProfile )
                $certificateProfile->resolveCACertificates();

        foreach( $onlyIn as $where => $names )
            mwarning( "Snippet '" . $this->name . "': " . self::nameList( $names ) . " exists only in " . $where . " - a snippet can use its own objects, the objects of 'All' and of snippets attached to 'All'; left unresolved", null, FALSE );
        $this->warnDifferentOverrides();
        return $replaced;
    }

    /** an external dynamic list of 'predefined-snippet' that a predefined snippet overrides (an address store finds lists too) */
    private function overriddenPredefinedList( string $property, string $name )
    {
        return $property === 'addressStore' || $property === 'EDLStore' ? SCMCommon::overriddenPredefined( $this->owner, 'EDLStore', $name ) : null;
    }

    /** the first real object (no placeholder) of this name on the levels, or null */
    private static function findOnLevels( array $levels, string $property, string $name, ?string $storeClass = null )
    {
        foreach( $levels as $level )
        {
            if( !isset($level->$property) || !is_object($level->$property) || !method_exists($level->$property, 'find') )
                continue;
            if( $storeClass !== null && get_class($level->$property) !== $storeClass )
                continue;
            $o = $level->$property->find( $name, null, FALSE );
            if( is_object($o) && !self::isTmpObject($o) )
                return $o;
        }
        return null;
    }

    /** the names for a warning: 'a', 'b', … - not more than 20 (all of them: filter 'object is.tmp') */
    private static function nameList( array $names ): string
    {
        $names = array_values( array_unique( $names ) );
        $text = "'" . implode( "', '", array_slice( $names, 0, 20 ) ) . "'";
        return count($names) > 20 ? $text . " and " . ( count($names) - 20 ) . " more" : $text;
    }

    /** a placeholder left: the places that have the object, which the snippet cannot use ('': none; a value or a variable is no missing object) */
    private function existsOnlyIn( array $places, array $levels, string $property, $tmp ): string
    {
        $name = $tmp->name();
        if( $name === '' || $name[0] === '$' || preg_match( '/^[0-9.\-\/]+$/', $name ) || strpos( $name, ':' ) !== FALSE || $tmp->countReferences() === 0 )
            return '';
        $where = array();
        foreach( $places as $place )
            if( $place !== $this && !in_array( $place, $levels, TRUE ) && self::findOnLevels( array( $place ), $property, $name, get_class($this->$property) ) !== null )
                $where[] = ( $place instanceof Snippet ? 'snippet ' : '' ) . $place->name();
        return implode( ', ', $where );
    }

    /**
     * the snippet is attached to several places and refers to an object they override differently: a report of the
     * snippet can show one value only - warning with the places
     */
    private function warnDifferentOverrides(): void
    {
        $attached = $this->attachedLevels();
        if( count($attached) < 2 )
            return;
        $base = PH::scmObjectLevels( $this );
        $below = array();   // the levels that can override
        foreach( $attached as $levels )
            foreach( $levels as $level )
                if( !in_array( $level, $base, TRUE ) && !in_array( $level, $below, TRUE ) )
                    $below[] = $level;

        $differs = array();   // object the snippet refers to / the places => names
        foreach( get_object_vars($this) as $property => $store )
        {
            if( !is_object($store) || !in_array(get_class($store), self::inheritableStoreClasses(), TRUE) || !isset($store->owner) || $store->owner !== $this )
                continue;
            $names = array();
            foreach( $below as $level )
                if( isset($level->$property) && is_object($level->$property) )
                    foreach( method_exists($level->$property, 'all') ? $level->$property->all() : $level->$property->getAll() as $o )
                        if( is_object($o) && !self::isTmpObject($o) )
                            $names[$o->name()] = TRUE;
            foreach( array_keys($names) as $name )
            {
                $name = (string)$name;
                $e = $this->effectiveObjects( $property, $name );
                if( $e === null || !method_exists( $e['base'], 'getReferences' ) )
                    continue;
                $where = array();
                $ids = array();
                foreach( $e['at'] as $placeName => $o )
                {
                    $ids[spl_object_id($o)] = TRUE;
                    $where[] = $placeName . " -> " . PH::getLocationString( $o );
                }
                if( count($ids) < 2 )
                    continue;
                foreach( $e['base']->getReferences() as $ref )
                    if( $e['base']::findLocationOwner( $ref ) === $this )
                    {
                        $differs[implode( ', ', $where ) . ') - a report of the snippet shows the object of ' . PH::getLocationString( $e['base'] )][] = $name;
                        break;
                    }
            }
        }
        foreach( $differs as $where => $names )
            mwarning( "Snippet '" . $this->name . "': " . self::nameList( $names ) . " is overridden differently where the snippet is attached (" . $where, null, FALSE );
    }

    /** @var int counts the attachments made: the levels kept in $attachedLevels are read again after a new one */
    public static $attachments = 0;
    /** @var array|null array( 'state' => $attachments, 'levels' => place name => levels, nearest first ) */
    private $attachedLevels = null;

    /**
     * for every folder / device this snippet is attached to: the levels its firewalls take a name from
     * (PH::scmResolutionLevels), this snippet before the other snippets attached to the same place
     * @return array place name => array of locations
     */
    private function attachedLevels(): array
    {
        if( $this->attachedLevels !== null && $this->attachedLevels['state'] === self::$attachments )
            return $this->attachedLevels['levels'];
        $out = array();
        foreach( array( 'getContainers', 'getDeviceClouds', 'getDeviceOnPrems' ) as $m )
        {
            if( !is_object($this->owner) || !method_exists( $this->owner, $m ) )
                continue;
            foreach( $this->owner->$m() as $place )
            {
                if( !in_array( $this, (array)$place->getAttachedSnippets(), TRUE ) )
                    continue;
                $levels = array( $place, $this );
                foreach( PH::scmResolutionLevels( $place ) as $level )
                    if( !in_array( $level, $levels, TRUE ) )
                        $levels[] = $level;
                $out[$place->name()] = $levels;
            }
        }
        $this->attachedLevels = array( 'state' => self::$attachments, 'levels' => $out );
        return $out;
    }

    /**
     * the object the firewalls get for a name this snippet uses. The name has to exist in the snippet itself, in 'All'
     * or in a snippet attached to 'All' (else null: not available); a folder the snippet is attached to, or one
     * above it, can override it.
     * @return array|null array( 'base' => the object the snippet refers to, 'at' => place name => the object there )
     */
    public function effectiveObjects( string $property, string $name ): ?array
    {
        $base = self::findOnLevels( PH::scmObjectLevels( $this ), $property, $name ) ?? $this->overriddenPredefinedList( $property, $name );
        if( $base === null )
            return null;
        $at = array();
        foreach( $this->attachedLevels() as $placeName => $levels )
            $at[$placeName] = self::findOnLevels( $levels, $property, $name ) ?? $base;
        return array( 'base' => $base, 'at' => $at );
    }

    /**
     * one object for a report of the snippet: the overriding object when all places the snippet is attached to get the
     * same one; places with different objects (or attached nowhere): the object the snippet refers to
     */
    public function effectiveObject( string $property, string $name )
    {
        $e = $this->effectiveObjects( $property, $name );
        if( $e === null )
            return null;
        $first = null;
        foreach( $e['at'] as $o )
        {
            if( $first !== null && $o !== $first )
                return $e['base'];
            $first = $o;
        }
        return $first ?? $e['base'];
    }

    private static function isTmpObject( $o ): bool
    {
        if( !is_object($o) )
            return FALSE;
        if( method_exists($o, 'isTmpAddr') )
            return $o->isTmpAddr();
        if( method_exists($o, 'isTmpSrv') )
            return $o->isTmpSrv();
        if( method_exists($o, 'isTmp') )
            return $o->isTmp();
        return FALSE;
    }

    public function load_from_domxml($xml, $debugLoadTime = false)
    {
        $this->xmlroot = $xml;

        // a snippet has no snippets attached ( only a folder, a cloud device or an on-prem device has ) - the reading of a
        // <snippets> list here was removed


        // this VirtualSystem has a name ?
        $this->name = DH::findAttribute('name', $xml);
        if( $this->name === FALSE )
            derr("VirtualSystem name not found\n");


        // "predefined-snippet" is predefined by its name - also in a file written before it was marked
        $tmp_predefined = DH::findAttribute('predefined', $xml);
        if( ( $tmp_predefined !== FALSE && $tmp_predefined == 1 ) || $this->name === 'predefined-snippet' )
            $this->predefined = TRUE;
        else
            $this->predefined = False;
        //
        // Extract Tag objects
        //

        $tmp = DH::findFirstElement('tag', $xml);
        if( $tmp !== FALSE )
            $this->tagStore->load_from_domxml($tmp);
        // End of Tag objects extraction


        //
        // Extract region objects
        //
        $tmp = DH::findFirstElement('region', $xml);
        if( $tmp !== FALSE )
            $this->addressStore->load_regions_from_domxml($tmp);
        // End of region objects extraction

        //
        // Extract address objects
        //
        $tmp = DH::findFirstElement('address', $xml);
        if( $tmp !== FALSE )
            $this->addressStore->load_addresses_from_domxml($tmp);
        // End of address objects extraction


        //
        // Extract EDL objects
        //
        $tmp = DH::findFirstElement('external-list', $xml);
        if( $tmp !== FALSE )
            $this->EDLStore->load_from_domxml($tmp);
        // End of EDL extraction (before the address groups and profiles: both can name a list)

        //
        // Extract address groups in this DV
        //
        $tmp = DH::findFirstElement('address-group', $xml);
        if( $tmp !== FALSE )
            $this->addressStore->load_addressgroups_from_domxml($tmp);
        // End of address groups extraction


        //												//
        // Extract service objects in this VirtualSystem			//
        //												//
        $tmp = DH::findFirstElement('service', $xml);
        if( $tmp !== FALSE )
            $this->serviceStore->load_services_from_domxml($tmp);
        // End of <service> extraction


        //												//
        // Extract service groups in this VirtualSystem			//
        //												//
        $tmp = DH::findFirstElement('service-group', $xml);
        if( $tmp !== FALSE )
            $this->serviceStore->load_servicegroups_from_domxml($tmp);
        // End of <service-group> extraction

        //
        // Extract application
        //
        $tmp = DH::findFirstElement('application', $xml);
        if( $tmp !== FALSE )
            $this->appStore->load_application_custom_from_domxml($tmp);
        // End of application extraction

        //
        // Extract application filter
        //
        $tmp = DH::findFirstElement('application-filter', $xml);
        if( $tmp !== FALSE )
            $this->appStore->load_application_filter_from_domxml($tmp);
        // End of application filter groups extraction

        //
        // Extract application groups
        //
        $tmp = DH::findFirstElement('application-group', $xml);
        if( $tmp !== FALSE )
            $this->appStore->load_application_group_from_domxml($tmp);
        // End of application groups extraction


        // Extract SecurityProfiles objects
        //
        $this->securityProfilebaseroot = DH::findFirstElement('profiles', $xml);
        if( $this->securityProfilebaseroot === FALSE )
            $this->securityProfilebaseroot = null;

        if( $this->securityProfilebaseroot !== null )
        {
            //
            // custom URL category extraction
            //
            $tmproot = DH::findFirstElement('custom-url-category', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->customURLProfileStore->load_from_domxml($tmproot);
            }

            //
            // URL Profile extraction
            //
            $tmproot = DH::findFirstElement('url-filtering', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->URLProfileStore->load_from_domxml($tmproot);
            }

            //
            // AntiVirus Profile extraction
            //
            $tmproot = DH::findFirstElement('virus-and-wildfire-analysis', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->VirusAndWildfireProfileStore->load_from_domxml($tmproot);
            }

            //
            // FileBlocking Profile extraction
            //
            $tmproot = DH::findFirstElement('file-blocking', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->FileBlockingProfileStore->load_from_domxml($tmproot);
            }

            //
            // DataFiltering Profile extraction
            //
            $tmproot = DH::findFirstElement('data-filtering', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
                $this->DataFilteringProfileStore->load_from_domxml($tmproot);

            //
            // vulnerability Profile extraction
            //
            $tmproot = DH::findFirstElement('vulnerability', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->VulnerabilityProfileStore->load_from_domxml($tmproot);
            }

            //
            // spyware Profile extraction
            //
            $tmproot = DH::findFirstElement('spyware', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->AntiSpywareProfileStore->load_from_domxml($tmproot);
            }

            //
            // DNSSecurity Profile extraction
            //
            $tmproot = DH::findFirstElement('dns-security', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->DNSSecurityProfileStore->load_from_domxml($tmproot);
            }

            //
            // SaasSecurity Profile extraction
            //
            $tmproot = DH::findFirstElement('saas-security', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->SaasSecurityProfileStore->load_from_domxml($tmproot);
            }

            //
            // Decryption Profile extraction
            //
            $tmproot = DH::findFirstElement('decryption', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->DecryptionProfileStore->load_from_domxml($tmproot);
            }

            //
            // HipObjects Profile extraction
            //
            $tmproot = DH::findFirstElement('hip-objects', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->HipObjectsProfileStore->load_from_domxml($tmproot);
            }

            //
            // HipProfiles Profile extraction
            //
            $tmproot = DH::findFirstElement('hip-profiles', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->HipProfilesProfileStore->load_from_domxml($tmproot);
            }

            //
            // GTP Profile extraction
            //
            $tmproot = DH::findFirstElement('gtp', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->GTPProfileStore->load_from_domxml($tmproot);
            }

            //
            // SCEP Profile extraction
            //
            $tmproot = DH::findFirstElement('scep', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->SCEPProfileStore->load_from_domxml($tmproot);
            }

            //
            // PacketBroker Profile extraction
            //
            $tmproot = DH::findFirstElement('packet-broker', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->PacketBrokerProfileStore->load_from_domxml($tmproot);
            }

            //
            // SDWan Error Correction Profile extraction
            //
            $tmproot = DH::findFirstElement('sdwan-error-correction', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->SDWanErrorCorrectionProfileStore->load_from_domxml($tmproot);
            }

            //
            // SDWan Path Quality Profile extraction
            //
            $tmproot = DH::findFirstElement('sdwan-path-quality', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->SDWanPathQualityProfileStore->load_from_domxml($tmproot);
            }

            //
            // SDWan Saas Quality Profile extraction
            //
            $tmproot = DH::findFirstElement('sdwan-saas-quality', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->SDWanSaasQualityProfileStore->load_from_domxml($tmproot);
            }

            //
            // SDWan Traffic Distribution Profile extraction
            //
            $tmproot = DH::findFirstElement('sdwan-traffic-distribution', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->SDWanTrafficDistributionProfileStore->load_from_domxml($tmproot);
            }

            //
            // DataObjects Profile extraction
            //
            $tmproot = DH::findFirstElement('data-objects', $this->securityProfilebaseroot);
            if( $tmproot !== FALSE )
            {
                $this->DataObjectsProfileStore->load_from_domxml($tmproot);
            }
        }


        //
        // Extract SecurityProfile groups in this DV
        //
        $tmp = DH::findFirstElement('profile-group', $xml);
        if( $tmp !== FALSE )
            $this->securityProfileGroupStore->load_securityprofile_groups_from_domxml($tmp);
        // End of address groups extraction

        //
        // Extract schedule objects
        //
        $tmp = DH::findFirstElement('schedule', $xml);
        if( $tmp !== FALSE )
            $this->scheduleStore->load_from_domxml($tmp);
        // End of address groups extraction


        //
        // Extract LogProfile objects
        //
        $tmp2 = DH::findFirstElement('log-settings', $xml);
        if( $tmp2 !== FALSE )
            $tmp = DH::findFirstElement('profiles', $tmp2);
        if( $tmp2 !== FALSE && $tmp !== FALSE )
            $this->LogProfileStore->load_from_domxml($tmp);
        // End of LogProfile extraction

        //
        // Extract Certificate objects
        //
        $tmp = DH::findFirstElement('certificate', $xml);
        if( $tmp !== FALSE )
        {
            $this->certificateStore->load_from_domxml($tmp);
        }
        // End of Certificate objects extraction

        //
        // Extract certificate-profile objects
        //
        $tmp = DH::findFirstElement('certificate-profile', $xml);
        if( $tmp !== FALSE )
            $this->certificateProfileStore->load_from_domxml($tmp);
        // End of certificate-profile extraction




        //
        // Extract ssl-tls-service-profile objects
        //
        $tmp = DH::findFirstElement('ssl-tls-service-profile', $xml);
        if( $tmp !== FALSE )
        {
            $this->SSL_TLSServiceProfileStore->load_from_domxml($tmp);
        }
        // End of SSL_TLSServiceProfile objects extraction


        //
        // Extract network related configs - before the zones (their interfaces and zone protection profiles)
        //
        $tmp = SCMCommon::networkNode($xml); // SCM: devices/entry[@name='localhost.localdomain']/network
        if( $tmp !== FALSE )
        {
            if( $debugLoadTime )
                PH::print_DEBUG_loadtime("network");
            $this->network->load_from_domxml($tmp);
            // part 2: IKE / IPsec crypto profiles and gateways, tunnels, GlobalProtect, ... (as PANConf does)
            $this->network->load_from_domxml_2($tmp);
        }

        //
        // Extract GlobalProtect gateway / portal objects
        //
        $tmp_globalprotect = DH::findFirstElement('global-protect', $xml);
        if( $tmp_globalprotect !== FALSE )
        {
            $tmp = DH::findFirstElement('global-protect-gateway', $tmp_globalprotect);
            if( $tmp !== FALSE )
                $this->GPGatewayStore->load_from_domxml($tmp);
            $tmp = DH::findFirstElement('global-protect-portal', $tmp_globalprotect);
            if( $tmp !== FALSE )
                $this->GPPortalStore->load_from_domxml($tmp);
        }
        // End of GlobalProtect extraction

        //
        // Extract Zone objects (SCM: zones are folder / snippet configuration; load them before the rules
        // reference them, otherwise every zone becomes a temporary placeholder) - once (they were read a second time
        // after the policies: every zone of a snippet was there twice)
        //
        $tmp = DH::findFirstElement('zone', $xml);
        if( $tmp !== FALSE )
            $this->zoneStore->load_from_domxml($tmp);
        // End of Zone objects extraction


        //
        // Extracting policies
        //
        $prerulebase = DH::findFirstElement('pre-rulebase', $xml);
        $postrulebase = DH::findFirstElement('post-rulebase', $xml);

        if( $prerulebase === FALSE )
            $tmp = null;
        else
        {
            $tmp = DH::findFirstElement('security', $prerulebase);
            if( $tmp !== FALSE )
                $tmp = DH::findFirstElement('rules', $tmp);

            if( $tmp === FALSE )
                $tmp = null;
        }
        if( $postrulebase === FALSE )
            $tmpPost = null;
        else
        {
            $tmpPost = DH::findFirstElement('security', $postrulebase);
            if( $tmpPost !== FALSE )
                $tmpPost = DH::findFirstElement('rules', $tmpPost);

            if( $tmpPost === FALSE )
                $tmpPost = null;
        }
        $this->securityRules->load_from_domxml($tmp, $tmpPost);


        if( $prerulebase === FALSE )
            $tmp = null;
        else
        {
            $tmp = DH::findFirstElement('nat', $prerulebase);
            if( $tmp !== FALSE )
                $tmp = DH::findFirstElement('rules', $tmp);

            if( $tmp === FALSE )
                $tmp = null;
        }
        if( $postrulebase === FALSE )
            $tmpPost = null;
        else
        {
            $tmpPost = DH::findFirstElement('nat', $postrulebase);
            if( $tmpPost !== FALSE )
                $tmpPost = DH::findFirstElement('rules', $tmpPost);

            if( $tmpPost === FALSE )
                $tmpPost = null;
        }
        $this->natRules->load_from_domxml($tmp, $tmpPost);


        if( $prerulebase === FALSE )
            $tmp = null;
        else
        {
            $tmp = DH::findFirstElement('decryption', $prerulebase);
            if( $tmp !== FALSE )
                $tmp = DH::findFirstElement('rules', $tmp);

            if( $tmp === FALSE )
                $tmp = null;
        }
        if( $postrulebase === FALSE )
            $tmpPost = null;
        else
        {
            $tmpPost = DH::findFirstElement('decryption', $postrulebase);
            if( $tmpPost !== FALSE )
                $tmpPost = DH::findFirstElement('rules', $tmpPost);

            if( $tmpPost === FALSE )
                $tmpPost = null;
        }
        $this->decryptionRules->load_from_domxml($tmp, $tmpPost);


        if( $prerulebase === FALSE )
            $tmp = null;
        else
        {
            $tmp = DH::findFirstElement('application-override', $prerulebase);
            if( $tmp !== FALSE )
                $tmp = DH::findFirstElement('rules', $tmp);

            if( $tmp === FALSE )
                $tmp = null;
        }
        if( $postrulebase === FALSE )
            $tmpPost = null;
        else
        {
            $tmpPost = DH::findFirstElement('application-override', $postrulebase);
            if( $tmpPost !== FALSE )
                $tmpPost = DH::findFirstElement('rules', $tmpPost);

            if( $tmpPost === FALSE )
                $tmpPost = null;
        }
        $this->appOverrideRules->load_from_domxml($tmp, $tmpPost);


        if( $prerulebase === FALSE )
            $tmp = null;
        else
        {
            $tmp = DH::findFirstElement('captive-portal', $prerulebase);
            if( $tmp !== FALSE )
                $tmp = DH::findFirstElement('rules', $tmp);

            if( $tmp === FALSE )
                $tmp = null;
        }
        if( $postrulebase === FALSE )
            $tmpPost = null;
        else
        {
            $tmpPost = DH::findFirstElement('captive-portal', $postrulebase);
            if( $tmpPost !== FALSE )
                $tmpPost = DH::findFirstElement('rules', $tmpPost);

            if( $tmpPost === FALSE )
                $tmpPost = null;
        }
        $this->captivePortalRules->load_from_domxml($tmp, $tmpPost);


        if( $prerulebase === FALSE )
            $tmp = null;
        else
        {
            $tmp = DH::findFirstElement('authentication', $prerulebase);
            if( $tmp !== FALSE )
                $tmp = DH::findFirstElement('rules', $tmp);

            if( $tmp === FALSE )
                $tmp = null;
        }
        if( $postrulebase === FALSE )
            $tmpPost = null;
        else
        {
            $tmpPost = DH::findFirstElement('authentication', $postrulebase);
            if( $tmpPost !== FALSE )
                $tmpPost = DH::findFirstElement('rules', $tmpPost);

            if( $tmpPost === FALSE )
                $tmpPost = null;
        }
        $this->authenticationRules->load_from_domxml($tmp, $tmpPost);


        if( $prerulebase === FALSE )
            $tmp = null;
        else
        {
            $tmp = DH::findFirstElement('pbf', $prerulebase);
            if( $tmp !== FALSE )
                $tmp = DH::findFirstElement('rules', $tmp);

            if( $tmp === FALSE )
                $tmp = null;
        }
        if( $postrulebase === FALSE )
            $tmpPost = null;
        else
        {
            $tmpPost = DH::findFirstElement('pbf', $postrulebase);
            if( $tmpPost !== FALSE )
                $tmpPost = DH::findFirstElement('rules', $tmpPost);

            if( $tmpPost === FALSE )
                $tmpPost = null;
        }
        $this->pbfRules->load_from_domxml($tmp, $tmpPost);


        if( $prerulebase === FALSE )
            $tmp = null;
        else
        {
            $tmp = DH::findFirstElement('qos', $prerulebase);
            if( $tmp !== FALSE )
                $tmp = DH::findFirstElement('rules', $tmp);

            if( $tmp === FALSE )
                $tmp = null;
        }
        if( $postrulebase === FALSE )
            $tmpPost = null;
        else
        {
            $tmpPost = DH::findFirstElement('qos', $postrulebase);
            if( $tmpPost !== FALSE )
                $tmpPost = DH::findFirstElement('rules', $tmpPost);

            if( $tmpPost === FALSE )
                $tmpPost = null;
        }
        $this->qosRules->load_from_domxml($tmp, $tmpPost);


        if( $prerulebase === FALSE )
            $tmp = null;
        else
        {
            $tmp = DH::findFirstElement('dos', $prerulebase);
            if( $tmp !== FALSE )
                $tmp = DH::findFirstElement('rules', $tmp);

            if( $tmp === FALSE )
                $tmp = null;
        }
        if( $postrulebase === FALSE )
            $tmpPost = null;
        else
        {
            $tmpPost = DH::findFirstElement('dos', $postrulebase);
            if( $tmpPost !== FALSE )
                $tmpPost = DH::findFirstElement('rules', $tmpPost);

            if( $tmpPost === FALSE )
                $tmpPost = null;
        }
        $this->dosRules->load_from_domxml($tmp, $tmpPost);

        if( $prerulebase === FALSE )
            $tmp = null;
        else
        {
            $tmp = DH::findFirstElement('tunnel-inspect', $prerulebase);
            if( $tmp !== FALSE )
                $tmp = DH::findFirstElement('rules', $tmp);

            if( $tmp === FALSE )
                $tmp = null;
        }
        if( $postrulebase === FALSE )
            $tmpPost = null;
        else
        {
            $tmpPost = DH::findFirstElement('tunnel-inspect', $postrulebase);
            if( $tmpPost !== FALSE )
                $tmpPost = DH::findFirstElement('rules', $tmpPost);

            if( $tmpPost === FALSE )
                $tmpPost = null;
        }
        $this->tunnelInspectionRules->load_from_domxml($tmp, $tmpPost);

        //default-security-Rules are only available on POST
        if( $prerulebase === FALSE )
            $tmp = null;
        else
            $tmp = null;
        if( $postrulebase === FALSE )
            $tmpPost = null;
        else
        {
            $tmpPost = DH::findFirstElement('default-security-rules', $postrulebase);
            if( $tmpPost !== FALSE )
                $tmpPost = DH::findFirstElement('rules', $tmpPost);

            if( $tmpPost === FALSE )
            {
                $sub = new Sub();
                $sub->owner = $this;
                $sub->rulebaseroot = $postrulebase;
                $sub->defaultSecurityRules = $this->defaultSecurityRules;
                $tmpPost = $sub->load_defaultSecurityRule( );
            }
        }
        if( $tmpPost !== FALSE )
            $this->defaultSecurityRules->load_from_domxml($tmp, $tmpPost);

        //network-packet-broker
        $xmlTagName = "network-packet-broker";
        $var = "networkPacketBrokerRules";
        if( $prerulebase === FALSE )
            $tmp = null;
        else
        {
            $tmp = DH::findFirstElement($xmlTagName, $prerulebase);
            if( $tmp !== FALSE )
                $tmp = DH::findFirstElement('rules', $tmp);

            if( $tmp === FALSE )
                $tmp = null;
        }
        if( $postrulebase === FALSE )
            $tmpPost = null;
        else
        {
            $tmpPost = DH::findFirstElement($xmlTagName, $postrulebase);
            if( $tmpPost !== FALSE )
                $tmpPost = DH::findFirstElement('rules', $tmpPost);

            if( $tmpPost === FALSE )
                $tmpPost = null;
        }
        $this->$var->load_from_domxml($tmp, $tmpPost);

        //sdwan
        $xmlTagName = "sdwan";
        $var = "sdWanRules";
        if( $prerulebase === FALSE )
            $tmp = null;
        else
        {
            $tmp = DH::findFirstElement($xmlTagName, $prerulebase);
            if( $tmp !== FALSE )
                $tmp = DH::findFirstElement('rules', $tmp);

            if( $tmp === FALSE )
                $tmp = null;
        }
        if( $postrulebase === FALSE )
            $tmpPost = null;
        else
        {
            $tmpPost = DH::findFirstElement($xmlTagName, $postrulebase);
            if( $tmpPost !== FALSE )
                $tmpPost = DH::findFirstElement('rules', $tmpPost);

            if( $tmpPost === FALSE )
                $tmpPost = null;
        }
        $this->$var->load_from_domxml($tmp, $tmpPost);
        //
        // end of policies extraction
        //


        // Devices extraction
        $this->devicesRoot = DH::findFirstElement('devices', $xml);

        /*
        foreach( $this->devicesRoot->childNodes as $device )
        {
            if( $device->nodeType != 1 ) continue;
            $devname = DH::findAttribute('name', $device);
            $vsyslist = array();

            $vsysChild = DH::firstChildElement($device);

            if( $vsysChild !== FALSE )
            {
                foreach( $vsysChild->childNodes as $vsysentry )
                {
                    if( $vsysentry->nodeType != 1 ) continue;
                    $vname = DH::findAttribute('name', $vsysentry);
                    $vsyslist[$vname] = $vname;
                }
            }
            else
            {
                $vsyslist['vsys1'] = 'vsys1';
            }

            $this->devices[$devname] = array('serial' => $devname, 'vsyslist' => $vsyslist);
            foreach( $this->devices as $serial => $array )
            {
                $managedFirewall = $this->owner->managedFirewallsStore->find($serial);
                if( $managedFirewall !== null )
                    $managedFirewall->addDeviceGroup($this->name);
            }
        }
        */

        $this->addressStore->nestedPointOfView();
        $this->serviceStore->nestedPointOfView();
        $this->tagStore->nestedPointOfView();
        $this->scheduleStore->nestedPointOfView();
        $this->EDLStore->nestedPointOfView();
        $this->LogProfileStore->nestedPointOfView();
        $this->appStore->nestedPointOfView();

        // (network part and zones: read before the policies, see above)
    }

    public function &getXPath()
    {
        $str = "/config/devices/entry[@name='localhost.localdomain']/snippet/entry[@name='" . $this->name . "']";

        return $str;
    }

    public function isSnippet()
    {
        return TRUE;
    }


    /**
     * @return string
     */
    public function name()
    {
        return $this->name;
    }


    public function setName($newName)
    {
        $this->xmlroot->setAttribute('name', $newName);
        $this->name = $newName;
    }

    /**
     * @return string
     */
    public function alternativeName()
    {
        return $this->_alternativeName;
    }

    public function setAlternativeName($newName)
    {
        if( $newName == $this->_alternativeName )
            return FALSE;

        if( $newName === null || strlen($newName) == 0 )
        {
            $node = DH::findFirstElement('display-name', $this->xmlroot);
            if( $node === FALSE )
                return FALSE;

            $this->xmlroot->removeChild($node);
            return TRUE;
        }

        if( $this->owner->owner != null && get_class($this->owner->owner) ==  "Template")
        {
        }
        else
        {
            $node = DH::findFirstElementOrCreate('display-name', $this->xmlroot);
            DH::setDomNodeText($node, $newName);
        }

        $this->_alternativeName = $newName;

        return TRUE;
    }

    public function setPredefined($bool)
    {
        $this->xmlroot->setAttribute('predefined', $bool);
        $this->predefined = $bool;
    }

    public function isPredefined()
    {
        return $this->predefined;
    }

    /** the folders this snippet is attached to (names) */
    public function attachedToFolders(): array
    {
        $names = array();
        $root = $this->owner ?? null;
        if( is_object($root) && method_exists($root, 'getContainers') )
            foreach( $root->getContainers() as $container )
                if( method_exists($container, 'getAttachedSnippetNames') && isset($container->getAttachedSnippetNames()[$this->name]) )
                    $names[] = $container->name();
        return $names;
    }

    /** "predefined snippet 'default' (Global-Default) - attached to All": where a predefined object of SCM is */
    public function predefinedLabel(): string
    {
        $label = "predefined snippet '" . $this->name . "'";
        $display = SCMCommon::displayName( $this );
        if( $display !== null )
            $label .= " (" . $display . ")";
        $folders = $this->attachedToFolders();
        if( count($folders) > 0 )
            $label .= " - attached to " . implode(", ", $folders);
        return $label;
    }

    static public $templateXml = '<entry name="temporarynamechangemeplease"></entry>';

    /**
     * the locations below this one, the same for every kind of location ( DeviceGroup of Panorama, Container /
     * DeviceCloud / DeviceOnPrem of SCM / Prisma Access, VirtualSystem, Snippet ): code that walks a hierarchy calls
     * this one and not childDeviceGroups() / childContainers(), which only one kind of location knows
     * @param bool $nested TRUE: also the locations below the children
     * @return array name => location
     */
    public function childLocations( $nested = FALSE )
    {
        // a snippet is attached to folders, it has no location below it
        return array();
    }

    /**
     * this location and the locations above it, nearest first ( the same for every kind of location, see
     * childLocations() )
     * @return array name => location
     */
    public function parentLocations()
    {
        return array( $this->name() => $this );
    }
}
