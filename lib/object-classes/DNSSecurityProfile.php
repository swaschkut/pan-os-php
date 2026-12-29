<?php


/**
 * @property $_ip4Map IP4Map cached ip start and end value for fast optimization
 */
class DNSSecurityProfile extends SecurityProfile2
{
    /** the threat exceptions (trait sp_action_spyware writes them); declared as in AntiSpywareProfile */
    public $threatException = array();

    use ReferenceableObject;
    use PathableName;
    use XmlConvertible;
    use ObjectWithDescription;

    use sp_action_spyware;

    /** @var string|null */
    protected $value;

    public $_all;

    /** @var SecurityProfileStore|null */
    public $owner;

    public $secprof_type;

    public $rules_obj = array();
    public $dns_rules_obj = array();

    public $lists_obj = array();
    public $additional = array();

    /** set by the shared spyware actions (sp_action_spyware) */
    public $cloud_inline_analysis_enabled = false;

    /**
     * you should not need this one for normal use
     * @param string $name
     * @param SecurityProfileStore $owner
     * @param bool $fromXmlTemplate
     */
    function __construct($name, $owner, $fromXmlTemplate = FALSE)
    {
        $this->owner = $owner;

        if( $fromXmlTemplate )
        {
            $doc = new DOMDocument();
            $doc->loadXML(self::$templatexml, XML_PARSE_BIG_LINES);

            $node = DH::findFirstElementOrDie('entry', $doc);

            if( is_object( $owner->xmlroot ) )
                $rootDoc = $owner->xmlroot->ownerDocument;
            else
            {
                $owner->createXmlRoot();
                $rootDoc = $owner->xmlroot->ownerDocument;
            }
            #$rootDoc = $this->owner->securityProfileRoot->ownerDocument;
            $this->xmlroot = $rootDoc->importNode($node, TRUE);
            $this->load_from_domxml($this->xmlroot);

            $this->name = $name;
            $this->xmlroot->setAttribute('name', $name);
        }

        $this->name = $name;
    }

    /**
     * @param string $newName
     * @return bool
     */
    public function setName($newName)
    {
        $ret = $this->setRefName($newName);

        if( $this->xmlroot === null )
            return $ret;

        $this->xmlroot->setAttribute('name', $newName);

        return $ret;
    }

    /**
     * @param string $newName
     */
    public function API_setName($newName)
    {
        $c = findConnectorOrDie($this);
        $xpath = $this->getXPath();

        $this->setName($newName);

        if( $c->isAPI() )
            $c->sendRenameRequest($xpath, $newName);
    }

    /**
     * @param DOMElement $xml
     * @return bool TRUE if loaded ok, FALSE if not
     * @ignore
     */
    public function load_from_domxml(DOMElement $xml, $withoutname = false)
    {
        $this->secprof_type = "dns-security";
        $this->xmlroot = $xml;

        if( !$withoutname )
        {
            $this->name = DH::findAttribute('name', $xml);
            if( $this->name === FALSE )
                derr("DNS-Security SecurityProfile name not found\n");
        }


        $this->load_from_domxml_spyware_botnet( $xml );


        return TRUE;
    }

    public function display()
    {
        PH::print_stdout(  "     * " . get_class($this) . " '" . $this->name() . "'    " );
        PH::$JSON_TMP['sub']['object'][$this->name()]['name'] = $this->name();
        PH::$JSON_TMP['sub']['object'][$this->name()]['type'] = get_class($this);

        $this->display_as_additional();

    }

    public function is_best_practice(): ?bool
    {
        return $this->bpCombineRead( function() { return array( $this->spyware_dnslist_best_practice(), $this->spyware_dns_security_best_practice(), $this->spyware_advanced_dns_security_best_practice() ); } );
    }

    public function is_visibility(): ?bool
    {
        return $this->bpCombineRead( function() { return array( $this->spyware_dnslist_visibility(), $this->spyware_dns_security_visibility(), $this->spyware_advanced_dns_security_visibility() ); } );
    }

    /**
     * SCM: the DNS part of a PAN-OS anti-spyware profile - a DNS security profile attached to a group is adoption
     */
    public function is_adoption(): bool
    {
        return true;
    }

    /**
     * a DNS security profile only has the DNS part of PAN-OS anti-spyware (botnet-domains: lists, DNS security
     * categories, sinkhole) - the anti-spyware parts of sp_action_spyware (inline ML / mica-engine-spyware-enabled,
     * cloud-inline-analysis, rules) are not added (SCM refuses them: unknown to the dns-security-profiles schema)
     */
    public function AlertOnlySet(): void
    {
        $this->dns_AlertOnlySet();
        $this->botnet_AlertOnlySet();
    }

    public function BestPracticeSet(): void
    {
        $this->dns_BestPracticeSet();
        $this->botnet_BestPracticeSet();
    }

    /** @deprecated typo, use is_adoption() */
    public function is_adaption(): bool
    {
        return $this->is_adoption();
    }

    static $templatexml = '<entry name="**temporarynamechangeme**"></entry>';


    /**
     * Base XML of the iron-skillet profile 'Alert-Only-DNSSEC'
     * (iron-skillet panos_v11.1 templates/panorama/snippets/profiles_dns_security.xml):
     * the 'botnet-domains' part of 'Alert-Only-AS'.
     *
     * @param string $version iron-skillet PAN-OS version folder, only "11.1"
     * @return string
     */
    public static function ironSkilletXml( $version )
    {
        // versions: PH::IRONSKILLET_VERSIONS / IRONSKILLET_SNIPPETS (newer PAN-OS: snippet of the newest version below)
        if( ( $version = PH::ironSkilletVersion( $version, 'DNS security profiles' ) ) === null )
            return null;

        return '<root><entry name="Alert-Only-DNSSEC">'
            . AntiSpywareProfile::ironSkilletBotnetDomainsXml( $version, 'alert' )
            . '</entry></root>';
    }
}

