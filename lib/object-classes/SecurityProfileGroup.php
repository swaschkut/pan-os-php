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

class SecurityProfileGroup
{
    use ReferenceableObject;
    use PathableName;
    use XmlConvertible;

    /** @var SecurityProfileGroupStore|null */
    public $owner = null;

    /*
     * FAWKES
     *    <dns-security>    <spyware>   <vulnerability> <url-filtering> <file-blocking> <saas-security> <virus-and-wildfire-analysis>
     */
    private $secprof_array = array('virus', 'spyware', 'vulnerability', 'file-blocking', 'wildfire-analysis', 'url-filtering', 'data-filtering');
    private $secprof_fawkes_array = array('virus-and-wildfire-analysis', 'spyware', 'vulnerability', 'file-blocking', 'dns-security', 'url-filtering', 'saas-security', 'data-filtering');

    /*
     * FAWKES
     * define new ProfileStore:
     * ->VirusWildfireProfileStore; DnsSecurityProfileStore; SaasSecurityProfileStore
     */
    private $secprof_store = array( 'AntiVirusProfileStore', 'AntiSpywareProfileStore', 'VulnerabilityProfileStore', 'FileBlockingProfileStore', 'WildfireProfileStore', 'URLProfileStore', 'DataFilteringProfileStore' );
    private $secprof_fawkes_store = array( 'VirusAndWildfireProfileStore', 'AntiSpywareProfileStore', 'VulnerabilityProfileStore', 'FileBlockingProfileStore', 'DNSSecurityProfileStore', 'URLProfileStore', 'SaasSecurityProfileStore', 'DataFilteringProfileStore' );


    public $secprofiles = array();
    public $secprofProfiles_obj = array();

    /** @var string|null */
    public $comments;

    public $hash = null;

    /** set by the mergers: same-name group in a parent / child device group */
    public $ancestor;
    public $childancestor;

    /**
     * @param string $name
     * @param SecurityProfileGroupStore|null $owner
     * @param bool $fromXmlTemplate
     */
    public function __construct($name, $owner, $fromXmlTemplate = FALSE)
    {
        $this->name = $name;


        if( $fromXmlTemplate )
        {
            $doc = new DOMDocument();
            $doc->loadXML(self::$templatexml, XML_PARSE_BIG_LINES);

            $node = DH::findFirstElement('entry', $doc);

            if( $owner->xmlroot === null )
                $owner->createXmlRoot();

            $rootDoc = $owner->xmlroot->ownerDocument;

            $this->xmlroot = $rootDoc->importNode($node, TRUE);
            $this->load_from_domxml($this->xmlroot, $owner);

            $this->setName($name);
        }

        //Panorama
        if( get_class( $owner->owner ) == "FawkesConf"
            || get_class( $owner->owner ) == "BuckbeakConf"
            || get_class( $owner->owner ) == "Container"
            || get_class( $owner->owner ) == "DeviceCloud"
            || get_class( $owner->owner ) == "DeviceOnPrem"
            || get_class( $owner->owner ) == "Snippet"
        )
            $used_secprof_array = $this->secprof_fawkes_array;
        else
            $used_secprof_array = $this->secprof_array;

        foreach( $used_secprof_array as $secprof )
        {
            $this->secprofiles[$secprof] = null;
            $this->secprofProfiles_obj[$secprof] = null;
        }

        $this->owner = $owner;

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
     * @return string
     */
    public function &getXPath()
    {
        $str = $this->owner->getSecurityProfileGroupStoreXPath() . "/entry[@name='" . $this->name . "']";

        return $str;
    }



    public function load_from_domxml(DOMElement $xml, $owner)
    {
        $this->xmlroot = $xml;
        $this->owner = $owner;

        $str = '';

        if( get_class( $owner->owner ) == "FawkesConf"
            || get_class( $owner->owner ) == "BuckbeakConf"
            || get_class( $owner->owner ) == "Container"
            || get_class( $owner->owner ) == "DeviceCloud"
            || get_class( $owner->owner ) == "DeviceOnPrem"
            || get_class( $owner->owner ) == "Snippet"
        )
            $used_secprof_array = $this->secprof_fawkes_array;
        else
            $used_secprof_array = $this->secprof_array;


        $counter = count( $used_secprof_array );
        $i = 1;
        foreach( $used_secprof_array as $key => $secprof_type )
        {
            $tmp_type = DH::findFirstElement($secprof_type, $xml);
            if( $tmp_type != FALSE )
            {
                $tmp_type = DH::findFirstElement('member', $tmp_type);
                if( $tmp_type != null )
                {
                    //Panorama
                    if(
                        get_class( $this->owner->owner ) == "FawkesConf"
                        || get_class( $this->owner->owner ) == "BuckbeakConf"
                        || get_class( $this->owner->owner ) == "Container"
                        || get_class( $this->owner->owner ) == "DeviceCloud"
                        || get_class( $this->owner->owner ) == "DeviceOnPrem"
                        || get_class( $this->owner->owner ) == "Snippet"
                    )
                        $used_secprof_store = $this->secprof_fawkes_store;
                    else
                        $used_secprof_store = $this->secprof_store;

                    $tmp_store_name = $used_secprof_store[$key];
                    $profile = $this->owner->owner->$tmp_store_name->find( $tmp_type->nodeValue );
                    if( $profile != false )
                    {
                        #PH::print_stdout( "SecurityProfileGroup: ".$this->name()." - proftype: ".$secprof_type." - PROFILE: ".$tmp_type->nodeValue." used");
                        $this->secprofProfiles_obj[ $secprof_type ] = $profile;
                        $profile->addReference( $this );
                    }
                    else
                    {
                        if( get_class( $this->owner->owner ) == "DeviceGroup"
                            || get_class( $this->owner->owner ) == "VirtualSystem"
                            || get_class( $this->owner->owner ) == "Container"
                            || get_class( $this->owner->owner ) == "DeviceCloud"
                            || get_class( $this->owner->owner ) == "DeviceOnPrem"
                            || get_class( $this->owner->owner ) == "Snippet"
                        )
                            $sub = $this->owner->owner->owner;

                        elseif( get_class( $this->owner->owner ) == "PANConf"
                            || get_class( $this->owner->owner ) == "PanoramaConf"
                            || get_class( $this->owner->owner ) == "FawkesConf"
                            || get_class( $this->owner->owner ) == "BuckbeakConf"
                        )
                            $sub = $this->owner->owner;


                        // predefined profiles: only where the configuration has such a store (not on SCM roots,
                        // where e.g. a profile of a sibling folder or a predefined-snippet profile is named)
                        $predefinedStore = SecurityProfileStore::getPredefinedStore( $this->owner->owner, $tmp_store_name );
                        //Todo: is there not a AV/WF predeifned store available??? BUG 20261016
                        if( $predefinedStore === null && $tmp_store_name == 'VirusAndWildfireProfileStore' && isset($sub->VirusAndWildfireProfileStore) )
                            $predefinedStore = $sub->VirusAndWildfireProfileStore;
                        if( $predefinedStore === null )
                        {
                            $this->secprofiles[$secprof_type] = $tmp_type->nodeValue;
                            goto spgSlotNameOnly;
                        }

                        $profile = $predefinedStore->find( $tmp_type->nodeValue );

                        if( $profile != null )
                        {
                            $this->secprofProfiles_obj[$secprof_type] = $profile;

                            $profile->addReference( $this );
                        }
                        else
                        {
                            // SCM snippet: the profile can be in 'All', which is loaded later (Snippet::resolveReferences())
                            if( get_class( $this->owner->owner ) !== "Snippet" )
                                mwarning( "SecProfGroup: '".$this->name()."' SecurityProfile: '".$tmp_type->nodeValue."' of StoreName: '".$tmp_store_name."' not found.", null, false );

                            //Todo: not a profile - default profile
                            $profile = $predefinedStore->createSPTmp( $tmp_type->nodeValue, $this );

                            #PH::print_stdout( "SecurityProfileGroup: ".$this->name()." - proftype: ".$secprof_type." - PROFILE: ".$tmp_type->nodeValue." not found");
                            if( $profile !== null )
                            {
                                $this->secprofProfiles_obj[$secprof_type] = $profile;
                                $profile->addReference( $this );
                            }
                            else
                            {
                                //this can happen for DataFilteringProfileStore / DLP Plugin
                                $this->secprofiles[$secprof_type] = $tmp_type->nodeValue;
                            }
                        }
                    }

                    spgSlotNameOnly:
                    $str .= $secprof_type.':'.$tmp_type->nodeValue;
                    if( $i < $counter )
                    {
                        $str .= ',';
                        $i++;
                    }
                }
            }
        }

        $this->hash = md5( $str );

    }

    public function securityProfiles()
    {
        return $this->secprofProfiles_obj;
    }

    /**
     * @return string
     */
    public function getComments()
    {
        $ret = $this->comments;

        return $ret;
    }

    /**
     * * @param string $newComment
     * * @param bool $rewriteXml
     * @return bool
     */
    public function addComments($newComment, $rewriteXml = TRUE)
    {
        $oldComment = $this->comments;
        $newComment = $oldComment . $newComment;


        if( $this->xmlroot === null )
            return FALSE;

        if( $rewriteXml )
        {
            $commentsRoot = DH::findFirstElement('comments', $this->xmlroot);
            if( $commentsRoot === FALSE )
            {
                $child = new DOMElement('comments');
                $this->xmlroot->appendChild($child);
                $commentsRoot = DH::findFirstElement('comments', $this->xmlroot);
            }

            DH::setDomNodeText($commentsRoot, $newComment);
        }


        return TRUE;
    }

    /**
     * @param string $newComment
     * @return bool
     */
    public function API_addComments($newComment)
    {
        if( !$this->addComments($newComment) )
            return FALSE;

        $c = findConnectorOrDie($this);
        $xpath = $this->getXPath();

        $commentsRoot = DH::findFirstElement('comments', $this->xmlroot);

        if( $c->isAPI() )
            $c->sendEditRequest($xpath . "/comments", DH::dom_to_xml($commentsRoot, -1, FALSE));

        return TRUE;
    }

    /**
     * @return bool
     */
    public function deleteComments()
    {
        if( $this->xmlroot === null )
            return FALSE;

        $commentsRoot = DH::findFirstElement('comments', $this->xmlroot);
        $valueRoot = DH::findFirstElement('color', $this->xmlroot);
        if( $commentsRoot !== FALSE )
            $this->xmlroot->removeChild($commentsRoot);

        if( $valueRoot === FALSE )
            $this->xmlroot->nodeValue = "";

        return TRUE;
    }

    /**
     * @return bool
     */
    public function API_deleteComments()
    {
        if( !$this->deleteComments() )
            return FALSE;

        $c = findConnectorOrDie($this);
        $xpath = $this->getXPath();

        if( $c->isAPI() )
            $c->sendEditRequest($xpath, DH::dom_to_xml($this->xmlroot, -1, FALSE));

        return TRUE;
    }

    public function removeSecurityProfile()
    {
        $this->secprofiles = array();
        $this->secprofProfiles_obj = array();

        $this->rewriteXML();

        return TRUE;
    }

    public function API_removeSecurityProfile()
    {
        $ret = $this->removeSecurityProfile();

        if( $ret )
        {
            $xpath = $this->getXPath();
            $con = findConnectorOrDie($this);

            if( $con->isAPI() )
                $con->sendDeleteRequest($xpath);
        }

        return $ret;
    }

    /**
     * SCM (Strata Cloud Manager / Prisma Access): no antivirus and no wildfire profiles - one
     * virus-and-wildfire-analysis profile; the DNS part of anti-spyware is a dns-security profile
     */
    public function isSCM()
    {
        $sub = $this->owner->owner;
        return is_object($sub) && property_exists($sub, 'VirusAndWildfireProfileStore') && !property_exists($sub, 'AntiVirusProfileStore');
    }

    public function setSecProf_AV($newAVprof)
    {
        if( $this->isSCM() )
            return $this->setSecProf_AVWF($newAVprof);

        if( $newAVprof == null )
        {
            unset($this->secprofiles['virus']);
            unset($this->secprofProfiles_obj['virus']);
        }
        else
        {
            $newAVproftxt = $newAVprof;
            $newAVprof = $this->owner->owner->AntiVirusProfileStore->find( $newAVproftxt );
            if( $newAVprof !== null )
                $this->secprofProfiles_obj['virus'] = $newAVprof;
            else
                $this->secprofiles['virus'] = $newAVproftxt;
        }


        $this->rewriteXML();

        return TRUE;
    }

    public function setSecProf_AVWF($newAVWFprof)
    {
        if( $newAVWFprof == null )
        {
            unset($this->secprofiles['virus-and-wildfire-analysis']);
            unset($this->secprofProfiles_obj['virus-and-wildfire-analysis']);
        }
        else
        {
            $newAVWFproftxt = $newAVWFprof;
            $newAVWFprof = $this->owner->owner->VirusAndWildfireProfileStore->find( $newAVWFproftxt );
            if( $newAVWFprof !== null )
                $this->secprofProfiles_obj['virus-and-wildfire-analysis'] = $newAVWFprof;
            else
                $this->secprofiles['virus-and-wildfire-analysis'] = $newAVWFproftxt;
        }


        $this->rewriteXML();

        return TRUE;
    }
    public function setSecProf_DNSSEC($newDNSSECprof)
    {
        if( $newDNSSECprof == null )
        {
            unset($this->secprofiles['dns-security']);
            unset($this->secprofProfiles_obj['dns-security']);
        }
        else
        {
            $newDNSSEcproftxt = $newDNSSECprof;
            $newDNSSECprof = $this->owner->owner->DNSSecurityProfileStore->find( $newDNSSEcproftxt );
            if( $newDNSSECprof !== null )
                $this->secprofProfiles_obj['dns-security'] = $newDNSSECprof;
            else
            {
                PH::print_stdout("object DNSSECURITY not found");
                $this->secprofiles['dns-security'] = $newDNSSEcproftxt;
            }

        }


        $this->rewriteXML();

        return TRUE;
    }

    public function setSecProf_Vuln($newAVprof)
    {
        if( $newAVprof == null )
        {
            unset($this->secprofiles['vulnerability']);
            unset($this->secprofProfiles_obj['vulnerability']);
        }
        else
        {
            $newAVproftxt = $newAVprof;
            $newAVprof = $this->owner->owner->VulnerabilityProfileStore->find( $newAVproftxt );
            if( $newAVprof !== null )
                $this->secprofProfiles_obj['vulnerability'] = $newAVprof;
            else
                $this->secprofiles['vulnerability'] = $newAVproftxt;
        }


        $this->rewriteXML();

        return TRUE;
    }

    public function setSecProf_URL($newAVprof)
    {
        if( $newAVprof == null )
        {
            unset($this->secprofiles['url-filtering']);
            unset($this->secprofProfiles_obj['url-filtering']);
        }
        else
        {
            $newAVproftxt = $newAVprof;
            $newAVprof = $this->owner->owner->URLProfileStore->find( $newAVproftxt );
            if( $newAVprof !== null )
                $this->secprofProfiles_obj['url-filtering'] = $newAVprof;
            else
                $this->secprofiles['url-filtering'] = $newAVproftxt;
        }


        $this->rewriteXML();

        return TRUE;
    }

    public function setSecProf_DataFilt($newAVprof)
    {
        if( $newAVprof == null )
        {
            unset($this->secprofiles['data-filtering']);
            unset($this->secprofProfiles_obj['data-filtering']);
        }
        else
        {
            $newAVproftxt = $newAVprof;
            #$newAVprof = $this->owner->owner->DataProfileStore->find( $newAVproftxt );
            $newAVprof = null;
            if( $newAVprof !== null )
                $this->secprofProfiles_obj['data-filtering'] = $newAVprof;
            else
                $this->secprofiles['data-filtering'] = $newAVproftxt;
        }


        $this->rewriteXML();

        return TRUE;
    }

    public function setSecProf_FileBlock($newAVprof)
    {
        if( $newAVprof == null )
        {
            unset($this->secprofiles['file-blocking']);
            unset($this->secprofProfiles_obj['file-blocking']);
        }
        else
        {
            $newAVproftxt = $newAVprof;
            $newAVprof = $this->owner->owner->FileBlockingProfileStore->find( $newAVproftxt );
            if( $newAVprof !== null )
                $this->secprofProfiles_obj['file-blocking'] = $newAVprof;
            else
                $this->secprofiles['file-blocking'] = $newAVproftxt;
        }


        $this->rewriteXML();

        return TRUE;
    }

    public function setSecProf_Spyware($newAVprof)
    {
        if( $newAVprof == null )
        {
            unset($this->secprofiles['spyware']);
            unset($this->secprofProfiles_obj['spyware']);
        }
        else
        {
            $newAVproftxt = $newAVprof;
            $newAVprof = $this->owner->owner->AntiSpywareProfileStore->find( $newAVproftxt );
            if( $newAVprof !== null )
                $this->secprofProfiles_obj['spyware'] = $newAVprof;
            else
                $this->secprofiles['spyware'] = $newAVproftxt;
        }


        $this->rewriteXML();

        return TRUE;
    }

    public function setSecProf_Wildfire($newAVprof)
    {
        if( $this->isSCM() )
            return $this->setSecProf_AVWF($newAVprof);

        if( $newAVprof == null )
        {
            unset($this->secprofiles['wildfire-analysis']);
            unset($this->secprofProfiles_obj['wildfire-analysis']);
        }
        else
        {
            $newAVproftxt = $newAVprof;
            $newAVprof = $this->owner->owner->WildfireProfileStore->find( $newAVproftxt );
            if( $newAVprof !== null )
                $this->secprofProfiles_obj['wildfire-analysis'] = $newAVprof;
            else
                $this->secprofiles['wildfire-analysis'] = $newAVproftxt;
        }


        $this->rewriteXML();

        return TRUE;
    }

    public function countDisabledRefRule()
    {
        $counter = 0;
        foreach( $this->refrules as $refrule )
        {
            /** @var Rule $refrule */
            if( $refrule->isDisabled() )
                $counter++;
        }
        return $counter;
    }

    /**
     * profile slots a group needs for the BP / visibility / adoption checks: PAN-OS antivirus, anti-spyware,
     * vulnerability, url-filtering, file-blocking, wildfire-analysis; SCM virus-and-wildfire-analysis (antivirus +
     * wildfire), anti-spyware + dns-security (the DNS part of PAN-OS anti-spyware), vulnerability, url-filtering,
     * file-blocking
     * @return string[] slot => label
     */
    public function checkSlots()
    {
        if( $this->isSCM() )
            return array( 'virus-and-wildfire-analysis' => 'AVWF', 'spyware' => 'AS', 'dns-security' => 'DNSSEC',
                'vulnerability' => 'VP', 'url-filtering' => 'URL', 'file-blocking' => 'FB' );
        return array( 'virus' => 'AV', 'spyware' => 'AS', 'vulnerability' => 'VP', 'url-filtering' => 'URL',
            'file-blocking' => 'FB', 'wildfire-analysis' => 'WF' );
    }

    /**
     * @param string $method is_best_practice | is_visibility | is_adoption
     * @return bool|null TRUE: every slot set and passed; null: every slot set, every profile N/A (not for adoption);
     *                   FALSE: a slot not set, a profile not found or failed
     */
    private function checkProfiles( $method, $label )
    {
        $checked = FALSE;
        $unknown = FALSE;       // a section of a profile that was not read from SCM: never compliant
        foreach( $this->checkSlots() as $slot => $short )
        {
            if( !isset($this->secprofProfiles_obj[$slot]) )
                return FALSE;
            $profile = $this->secprofProfiles_obj[$slot];
            if( !is_object($profile) )
            {
                $name = isset($this->secprofiles[$slot]) ? $this->secprofiles[$slot] : $profile;
                mwarning( $label . " SPG check not possible - profile " . $short . " " . $name . " not found", null, false );
                return FALSE;
            }
            if( !method_exists($profile, $method) )
                return FALSE;
            $ret = $profile->$method();
            if( $ret === FALSE )
                return FALSE;
            if( $ret === TRUE )     // null: N/A, does not fail
                $checked = TRUE;
            elseif( $profile instanceof SecurityProfile2 && count( $profile->scmNotRead() ) > 0 )
                $unknown = TRUE;
        }
        if( $method == 'is_adoption' )
            return TRUE;
        return $checked && !$unknown ? TRUE : null;     // every profile N/A, or one not completely read: N/A
    }

    public function is_best_practice()
    {
        return $this->checkProfiles( 'is_best_practice', 'BP' );
    }

    public function is_visibility()
    {
        return $this->checkProfiles( 'is_visibility', 'Visibility' );
    }

    public function is_adoption()
    {
        return $this->checkProfiles( 'is_adoption', 'Adoption' );
    }

    /*
    public function rewriteSecProfXML()
    {

        if( $this->secprofroot !== null )
            DH::clearDomNodeChilds($this->secprofroot);
        if( $this->secproftype == 'group' )
        {
            if( $this->secprofroot === null || $this->secprofroot === FALSE )
                $this->secprofroot = DH::createElement($this->xmlroot, 'profile-setting');
            else
                $this->xmlroot->appendChild($this->secprofroot);

            $tmp = $this->secprofroot->ownerDocument->createElement('group');
            $tmp = $this->secprofroot->appendChild($tmp);
            $tmp = $tmp->appendChild($this->secprofroot->ownerDocument->createElement('member'));
            $tmp->appendChild($this->secprofroot->ownerDocument->createTextNode($this->secprofgroup));
        }
        else if( $this->secproftype == 'profile' )
        {
            if( $this->secprofroot === null || $this->secprofroot === FALSE )
                $this->secprofroot = DH::createElement($this->xmlroot, 'profile-setting');
            else
                $this->xmlroot->appendChild($this->secprofroot);

            $tmp = $this->secprofroot->ownerDocument->createElement('profiles');
            $tmp = $this->secprofroot->appendChild($tmp);

            foreach( $this->secprofProfiles as $index => $value )
            {
                $type = $tmp->appendChild($this->secprofroot->ownerDocument->createElement($index));
                $ntmp = $type->appendChild($this->secprofroot->ownerDocument->createElement('member'));
                $ntmp->appendChild($this->secprofroot->ownerDocument->createTextNode($value));
            }
        }
    }
    */

    /**
     * @param SecurityProfile $h
     * ** This is for internal use only **
     *
     * @ignore
     */
    public function referencedObjectRenamed($h)
    {
        $this->rewriteXML();
    }

    /**
     * Replaces the security profile $old by $new in every profile type slot that holds it
     * (used by ReferenceableObject::replaceMeGlobally()).
     * @return bool TRUE if $old was used by this group
     */
    public function replaceReferencedObject($old, $new)
    {
        if( $old === $new || !is_object($new) )
            return FALSE;

        $replaced = FALSE;
        foreach( $this->secprofProfiles_obj as $type => $profile )
        {
            if( $profile !== $old )
                continue;
            $this->secprofProfiles_obj[$type] = $new;
            if( array_key_exists($type, $this->secprofiles) )
                $this->secprofiles[$type] = $new->name();
            $replaced = TRUE;
        }
        if( !$replaced )
            return FALSE;

        $old->removeReference($this);
        $new->addReference($this);
        $this->rewriteXML();

        return TRUE;
    }

    public function API_replaceReferencedObject($old, $new)
    {
        $ret = $this->replaceReferencedObject($old, $new);
        if( $ret )
        {
            $con = findConnectorOrDie($this);
            if( $con->isAPI() )
                $con->sendEditRequest($this->getXPath(), DH::dom_to_xml($this->xmlroot, -1, FALSE));
        }
        return $ret;
    }

    /**
     * Slots that only hold a profile name (the profile was not found while loading): look the name up
     * again from $location, e.g. SCM 'All' for a group in a snippet, once 'All' is loaded.
     * @return int number of slots now pointing to a profile object
     */
    public function resolveNameOnlyProfiles( $location ): int
    {
        if( $location === null || $this->owner === null )
            return 0;

        $ownerClass = get_class( $this->owner->owner );
        $isScm = in_array( $ownerClass, array( 'FawkesConf', 'BuckbeakConf', 'Container', 'DeviceCloud', 'DeviceOnPrem', 'Snippet' ), TRUE );
        $types = $isScm ? $this->secprof_fawkes_array : $this->secprof_array;
        $stores = $isScm ? $this->secprof_fawkes_store : $this->secprof_store;

        $resolved = 0;
        foreach( $types as $i => $type )
        {
            // unresolved: only the name, or a TMP profile created while loading (e.g. in the predefined store)
            $tmpProfile = null;
            if( isset($this->secprofProfiles_obj[$type]) && is_object($this->secprofProfiles_obj[$type]) )
            {
                $current = $this->secprofProfiles_obj[$type];
                if( !method_exists($current, 'isTmp') || !$current->isTmp() )
                    continue;
                $tmpProfile = $current;
                $name = $current->name();
            }
            elseif( isset($this->secprofiles[$type]) && is_string($this->secprofiles[$type]) && $this->secprofiles[$type] !== '' )
                $name = $this->secprofiles[$type];
            else
                continue;

            $storeProp = $stores[$i];
            if( !isset($location->$storeProp) || $location->$storeProp === null )
                continue;

            $profile = $location->$storeProp->find( $name, null, FALSE );
            if( !is_object($profile) || $profile === $tmpProfile || ( method_exists($profile, 'isTmp') && $profile->isTmp() ) )
                continue;

            if( $tmpProfile !== null )
                $tmpProfile->removeReference( $this );
            $this->secprofProfiles_obj[$type] = $profile;
            $this->secprofiles[$type] = null;
            $profile->addReference( $this );
            $resolved++;
        }
        return $resolved;
    }

    public function rewriteXML()
    {
        if( $this->xmlroot !== null )
            DH::clearDomNodeChilds($this->xmlroot);

        foreach( $this->secprofProfiles_obj as $key => $secprof)
        {
            // a slot that only holds a profile name (profile not found while loading) keeps its name
            if( $secprof == null && isset($this->secprofiles[$key]) && is_string($this->secprofiles[$key]) && $this->secprofiles[$key] !== '' )
                $secprof = $this->secprofiles[$key];

            if( $secprof != null )
            {
                $tmp = $this->owner->xmlroot->ownerDocument->createElement($key);
                $tmp1 = $this->xmlroot->appendChild( $tmp );

                $tmp = $this->owner->xmlroot->ownerDocument->createElement('member');
                $tmp1 = $tmp1->appendChild( $tmp );

                if( is_object( $secprof ) )
                {
                    $tmp = $this->owner->xmlroot->ownerDocument->createTextNode( $secprof->name() );
                }
                else
                {
                    if( !isset($this->secprofiles[$key]) || $this->secprofiles[$key] !== $secprof )
                        mwarning("SecurityProfileGroup contains a string in a variable which should be an object");
                    $tmp = $this->owner->xmlroot->ownerDocument->createTextNode( $secprof );
                }

                $tmp1->appendChild( $tmp );
            }
        }

        if( count($this->secprofProfiles_obj) !== count( $this->secprofiles ) )
        {
            foreach( $this->secprofiles as $key => $value )
            {
                if( !isset($this->secprofProfiles_obj[$key]) )
                    mwarning("SecurityProfileGroup: '". $this->name() ."' contains a key in secprofiles array which is not in secprofProfiles_obj array: '".$key."'", null, false);
            }
        }
    }

    // <editor-fold desc=" ***** edits of the profile slots (actions securityProfile-Set / -Remove, config viewer) *****" defaultstate="collapsed" >

    /**
     * the profile slots of the group in XML order: slot => store (PAN-OS / SCM)
     * @return string[]
     */
    public function slotStores(): array
    {
        $isScm = in_array( get_class( $this->owner->owner ), array( 'FawkesConf', 'BuckbeakConf', 'Container', 'DeviceCloud', 'DeviceOnPrem', 'Snippet' ), TRUE );
        return $isScm ? array_combine( $this->secprof_fawkes_array, $this->secprof_fawkes_store ) : array_combine( $this->secprof_array, $this->secprof_store );
    }

    /**
     * the slot of a profile type as the actions name it: wildfire -> wildfire-analysis, virus-and-wildfire ->
     * virus-and-wildfire-analysis; SCM: virus / wildfire -> virus-and-wildfire-analysis
     * @return string|null null: the group has no such slot
     */
    public function slotOf( string $type ): ?string
    {
        $slots = $this->slotStores();
        $map = array( 'wildfire' => 'wildfire-analysis', 'virus-and-wildfire' => 'virus-and-wildfire-analysis' );
        if( isset( $slots['virus-and-wildfire-analysis'] ) )
            $map += array( 'virus' => 'virus-and-wildfire-analysis', 'wildfire-analysis' => 'virus-and-wildfire-analysis' );
        $slot = $map[$type] ?? $type;
        return isset( $slots[$slot] ) ? $slot : null;
    }

    /**
     * the name in a slot ('' = none)
     */
    public function slotProfileName( string $slot ): string
    {
        $p = $this->secprofProfiles_obj[$slot] ?? null;
        if( is_object( $p ) )
            return $p->name();
        $t = $this->secprofiles[$slot] ?? null;
        return is_string( $t ) ? $t : '';
    }

    /**
     * a profile of the slot's type as seen from the group: its location and above, then the predefined profiles
     * @return object|null
     */
    public function findSlotProfile( string $slot, string $name )
    {
        $slots = $this->slotStores();
        $storeName = $slots[$slot];
        $sub = $this->owner->owner;
        if( isset( $sub->$storeName ) && is_object( $sub->$storeName ) )
        {
            $p = $sub->$storeName->find( $name, null, TRUE );
            if( $p !== null && $p !== FALSE && !( method_exists( $p, 'isTmp' ) && $p->isTmp() ) )
                return $p;
        }
        $pre = SecurityProfileStore::getPredefinedStore( $sub, $storeName );
        if( $pre !== null )
        {
            $p = $pre->find( $name );
            if( $p !== null && $p !== FALSE && !( method_exists( $p, 'isTmp' ) && $p->isTmp() ) )
                return $p;
        }
        return null;
    }

    /**
     * set the profile of a type (an Exception with the reason if refused)
     */
    public function editProfileSet( string $type, string $name ): void
    {
        $slot = $this->slotOf( $type );
        if( $slot === null )
            throw new Exception( "a profile group of this configuration has no profile type '" . $type . "' (" . implode( ', ', array_keys( $this->slotStores() ) ) . ")" );
        $name = trim( $name );
        if( $name === '' )
            throw new Exception( 'no profile name' );
        $profile = $this->findSlotProfile( $slot, $name );
        if( $profile === null )
            throw new Exception( "no " . $slot . " profile '" . $name . "' at the location of the group, above it or predefined" );
        $old = $this->secprofProfiles_obj[$slot] ?? null;
        if( $old === $profile )
            throw new Exception( $slot . " is '" . $name . "' already" );
        if( is_object( $old ) )
            $old->removeReference( $this );
        $this->secprofProfiles_obj[$slot] = $profile;
        $this->secprofiles[$slot] = null;
        $profile->addReference( $this );
        $this->rewriteXML();
    }

    /**
     * remove the profile of a type ('any': every profile)
     */
    public function editProfileRemove( string $type ): void
    {
        if( $type === 'any' )
        {
            $slots = array_filter( array_keys( $this->slotStores() ), function( $s ) { return $this->slotProfileName( $s ) !== ''; } );
            if( count( $slots ) == 0 )
                throw new Exception( 'the group has no profile' );
        }
        else
        {
            $slot = $this->slotOf( $type );
            if( $slot === null )
                throw new Exception( "a profile group of this configuration has no profile type '" . $type . "' (" . implode( ', ', array_keys( $this->slotStores() ) ) . ")" );
            if( $this->slotProfileName( $slot ) === '' )
                throw new Exception( 'no ' . $slot . ' profile in the group' );
            $slots = array( $slot );
        }
        foreach( $slots as $slot )
        {
            $old = $this->secprofProfiles_obj[$slot] ?? null;
            if( is_object( $old ) )
                $old->removeReference( $this );
            $this->secprofProfiles_obj[$slot] = null;
            $this->secprofiles[$slot] = null;
        }
        $this->rewriteXML();
    }

    /**
     * name-rename: the group and every rule that uses it
     * @return int the number of rules
     */
    public function editRename( string $newName ): int
    {
        $newName = trim( $newName );
        if( !preg_match( '/^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$/', $newName ) )
            throw new Exception( "name '" . $newName . "': 1-63 characters, letters, digits, blank, . _ -" );
        if( $newName === $this->name() )
            throw new Exception( 'the name is the same' );
        if( $this->owner->find( $newName, null, FALSE ) !== null )
            throw new Exception( "'" . $newName . "' exists already" );
        $this->setName( $newName );
        return count( $this->getReferences() );
    }

    // </editor-fold>

    static public $templatexml = '<entry name="**temporarynamechangeme**"></entry>';

}

