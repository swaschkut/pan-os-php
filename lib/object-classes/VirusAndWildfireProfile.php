<?php


/**
 * @property $_ip4Map IP4Map cached ip start and end value for fast optimization
 */
class VirusAndWildfireProfile extends SecurityProfile2
{
    use ReferenceableObject;
    use PathableName;
    use XmlConvertible;
    use ObjectWithDescription;

    use sp_action_wildfire;
    use sp_action_virus;

    /** @var string|null */
    protected $value;

    public $_all;

    /** @var SecurityProfileStore|null */
    public $owner;

    public $secprof_type;

    public $ftp = array();
    public $http = array();
    public $http2 = array();
    public $imap = array();
    public $pop3 = array();
    public $smb = array();
    public $smtp = array();

    public $rules_obj = array();

    public $rule_coverage = array();

    public $cloud_inline_analysis_enabled = false;

    public $threatException = array();
    public $additional = array();

    public $tmp_virus_prof_array = array('http', 'http2','smtp', 'imap', 'pop3', 'ftp', 'smb');

    public $tmp_virus_prof_mica_array = array('Windows Executables', 'PowerShell Script 1', 'PowerShell Script 2', 'Executable Linked Format', 'MSOffice', 'Shell', 'OOXML', 'MachO');

    /**
     * you should not need this one for normal use
     * @param string $name
     * @param SecurityProfileStore $owner
     * @param bool $fromXmlTemplate
     */
    function __construct( $name, $owner, $fromXmlTemplate = FALSE)
    {
        $this->owner = $owner;

        if( $fromXmlTemplate )
        {
            $doc = new DOMDocument();
            $doc->loadXML(self::$templatexml, XML_PARSE_BIG_LINES);

            $node = DH::findFirstElementOrDie('entry', $doc);

            $rootDoc = $this->owner->securityProfileRoot->ownerDocument;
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

        if( $c->isAPI())
            $c->sendRenameRequest($xpath, $newName);
    }

    /**
     * @param DOMElement $xml
     * @return bool TRUE if loaded ok, FALSE if not
     * @ignore
     */
    public function load_from_domxml(DOMElement $xml): bool
    {
        $this->secprof_type = "virus-and-wildfire-analysis";
        $this->xmlroot = $xml;

        $this->name = DH::findAttribute('name', $xml);
        if( $this->name === FALSE )
            derr("VirusAndWildFire SecurityProfile name not found\n");


        $this->load_from_domxml_virus_decoder($xml);

        $this->load_from_domxml_wf_rules($xml);

        $this->load_from_domxml_wf_inlineml($xml);


        $this->load_from_domxml_virus_threat_exception($xml);

        $this->load_from_domxml_virus_inlineml($xml);


        return TRUE;
    }

    public function display(): void
    {
        PH::print_stdout(  "     * " . get_class($this) . " '" . $this->name() . "'    ");
        PH::$JSON_TMP['sub']['object'][$this->name()]['name'] = $this->name();
        PH::$JSON_TMP['sub']['object'][$this->name()]['type'] = get_class($this);
        //Todo: continue for PH::print_stdout( ); out

        $this->display_virus_decoder();

        PH::print_stdout();

        $this->display_virus_threat_exception();

        $this->display_virus_inlineml();

        PH::print_stdout();
        PH::print_stdout();
        $this->display_wildfire();
    }

    /**
     * inline checks of one part: the BP JSON has no section 'virus-and-wildfire-analysis' - the antivirus part
     * (WildFire inline ML models, mlav-engine-filebased-enabled) is checked with the section 'virus', the WildFire part
     * (inline cloud analysis, mica-engine-wildfire-rules) with 'wildfire'; the section of the other part is left out
     * @param string $method cloud_inline_analysis_visibility | cloud_inline_analysis_best_practice
     */
    private function inlinePart( $method, $part )
    {
        $jsonType = $part == 'av' ? 'virus' : 'wildfire';
        $hide = $part == 'av' ? 'mica-engine-wildfire-rules' : 'mlav-engine-filebased-enabled';
        $savedType = $this->secprof_type;
        $savedSection = array_key_exists($hide, $this->additional) ? $this->additional[$hide] : null;
        unset( $this->additional[$hide] );
        $this->secprof_type = $jsonType;
        try
        {
            $ret = $this->$method( $this->owner->bp_json_file );
        }
        finally
        {
            $this->secprof_type = $savedType;
            if( $savedSection !== null )
                $this->additional[$hide] = $savedSection;
        }
        return $ret;
    }

    public function av_inline_ml_visibility(): ?bool
    {
        return $this->inlinePart( 'cloud_inline_analysis_visibility', 'av' );
    }

    public function av_inline_ml_best_practice(): ?bool
    {
        return $this->inlinePart( 'cloud_inline_analysis_best_practice', 'av' );
    }

    public function wf_inline_ml_visibility(): ?bool
    {
        return $this->inlinePart( 'cloud_inline_analysis_visibility', 'wf' );
    }

    public function wf_inline_ml_best_practice(): ?bool
    {
        return $this->inlinePart( 'cloud_inline_analysis_best_practice', 'wf' );
    }

    /**
     * the antivirus part of the profile (as AntiVirusProfile::is_*): decoder actions (action, wildfire-action,
     * mlav-action), WildFire inline ML models (mlav-engine-filebased-enabled) - the filters 'av ...' and the AV columns
     * of the reports use it, so a WildFire finding does not count against antivirus and vice versa
     */
    public function av_is_best_practice(): ?bool
    {
        return $this->bpCombineRead( function() { return array( $this->av_action_best_practice(), $this->av_wildfireaction_best_practice(), $this->av_mlavaction_best_practice(), $this->av_inline_ml_best_practice() ); } );
    }

    public function av_is_visibility(): ?bool
    {
        return $this->bpCombineRead( function() { return array( $this->av_action_visibility(), $this->av_wildfireaction_visibility(), $this->av_mlavaction_visibility(), $this->av_inline_ml_visibility() ); } );
    }

    /** as AntiVirusProfile: every antivirus profile used in a rule is adoption */
    public function av_is_adoption(): bool
    {
        return true;
    }

    /** the WildFire part of the profile (as WildfireProfile::is_*): rules, inline cloud analysis (mica-engine-wildfire-rules) */
    public function wf_is_best_practice(): ?bool
    {
        return $this->bpCombineRead( function() { return array( $this->wildfire_rules_best_practice(), $this->wf_inline_ml_best_practice() ); } );
    }

    public function wf_is_visibility(): ?bool
    {
        return $this->bpCombineRead( function() { return array( $this->wildfire_rules_visibility(), $this->wf_inline_ml_visibility() ); } );
    }

    public function wf_is_adoption(): bool
    {
        return count($this->rules_obj) > 0;
    }

    /** whole profile: antivirus part and WildFire part (av_is_* / wf_is_*) */
    public function is_best_practice(): ?bool
    {
        return $this->bpCombineRead( function() { return array( $this->av_is_best_practice(), $this->wf_is_best_practice() ); } );
    }

    public function is_visibility(): ?bool
    {
        return $this->bpCombineRead( function() { return array( $this->av_is_visibility(), $this->wf_is_visibility() ); } );
    }

    public function is_adoption(): bool
    {
        //Todo - swaschkut 20260629
        $bp = false;

        //virus is always true

        #if at least one spyware rule is set -> adoption, if not false
        if( count($this->rules_obj) > 0 )
            $bp = true;
        else
            return false;

        return $bp;
    }

    static $templatexml = '<entry name="**temporarynamechangeme**"></entry>';


    /**
     * Base XML of the iron-skillet profile 'Alert-Only-AVWF'
     * (iron-skillet panos_v11.1 templates/panorama/snippets/profiles_virus_and_wildfire.xml):
     * the antivirus part of 'Alert-Only-AV' and the WildFire rule 'Forward-All'.
     *
     * @param string $version iron-skillet PAN-OS version folder, only "11.1"
     * @return string
     */
    public static function ironSkilletXml( $version )
    {
        // versions: PH::IRONSKILLET_VERSIONS / IRONSKILLET_SNIPPETS (newer PAN-OS: snippet of the newest version below)
        if( ( $version = PH::ironSkilletVersion( $version, 'antivirus and WildFire profiles' ) ) === null )
            return null;

        return '<root><entry name="Alert-Only-AVWF">'
            . AntiVirusProfile::ironSkilletContentXml( $version, 'alert' )
            . '<rules>' . WildfireProfile::ironSkilletForwardAllRuleXml() . '</rules>'
            . '</entry></root>';
    }

    public function AlertOnlySet(): void
    {
        $this->av_decoder_AlertOnlySet();

        $this->av_inlineML_AlertOnlySet();

        //////////
        $this->wf_inlineML_AlertOnlySet();

        $add_WF_alert = true;
        $this->wf_rules_AlertOnlySet($add_WF_alert);
    }

    public function BestPracticeSet(): void
    {
        $this->av_decoder_BestPracticeSet();

        $this->av_inlineML_BestPracticeSet();

        ////////
        $this->wf_inlineML_BestPracticeSet();

        //nothing todo
        //$this->wf_rules_BestPracticeSet();
    }
}

