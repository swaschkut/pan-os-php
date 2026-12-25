<?php


/**
 * @property $_ip4Map IP4Map cached ip start and end value for fast optimization
 */
class SaasSecurityProfile
{
    use ReferenceableObject;
    use PathableName;
    use XmlConvertible;
    use ObjectWithDescription;

    /** @var string|null */
    protected $value;

    public $_all;

    /** @var SecurityProfileStore|null */
    public $owner;

    public $secprof_type;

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
     * the kind of the profile - the profile type of type=profile / type=securityprofile (e.g. decryption, hip-objects,
     * hip-profiles, gtp, sdwan-path-quality): the type the class sets, else the name of the XML element the profile is
     * in, else the class name. Used by the actions of actions-profile.php (exportToHtml, display).
     * @return string
     */
    public function type()
    {
        if( is_string( $this->secprof_type ) && $this->secprof_type !== '' )
            return $this->secprof_type;
        if( isset( $this->xmlroot ) && $this->xmlroot !== null && $this->xmlroot->parentNode !== null && $this->xmlroot->parentNode->nodeType == XML_ELEMENT_NODE )
            return $this->xmlroot->parentNode->nodeName;
        return strtolower( preg_replace( '/Profile$/', '', get_class( $this ) ) );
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

    // the XPath of the profile in its store, as every other security profile has it (API_setName() and
    // API_setDescription() call it - before: "Call to undefined method SaasSecurityProfile::getXPath()")
    /**
     * @return string
     */
    public function &getXPath()
    {
        $str = $this->owner->getSecurityProfileStoreXPath() . "/entry[@name='" . $this->name . "']";

        return $str;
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
        $this->secprof_type = "saas-security";
        $this->xmlroot = $xml;

        if( !$withoutname )
        {
            $this->name = DH::findAttribute('name', $xml);
            if( $this->name === FALSE )
                derr("Saas-Security SecurityProfile name not found\n");
        }


        return TRUE;
    }

    public function display()
    {
        PH::print_stdout(  "     * " . get_class($this) . " '" . $this->name() . "'    ");
        PH::$JSON_TMP['sub']['object'][$this->name()]['name'] = $this->name();
        PH::$JSON_TMP['sub']['object'][$this->name()]['type'] = get_class($this);
        //Todo: continue for PH::print_stdout( ); out
    }


    static $templatexml = '<entry name="**temporarynamechangeme**"></entry>';

}

