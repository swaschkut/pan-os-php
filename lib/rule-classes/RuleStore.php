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

class RuleStore
{
    use PathableName;
    use XmlConvertible;

    /**
     * @var Rule[]|SecurityRule[]|NatRule[]|DecryptionRule[]|AppOverrideRule[]|CaptivePortalRule[]|PbfRule[]|QoSRule|DoSRule[]|TunnelInspectionRule[]
     */
    protected $_rules = array();


    /**
     * @var Rule[]|SecurityRule[]|NatRule[]|DecryptionRule[]|AppOverrideRule[]|CaptivePortalRule[]|PbfRule[]|QoSRule|DoSRule[]|TunnelInspectionRule[]
     */
    protected $_postRules = array();

    /** @var VirtualSystem|DeviceGroup|PanoramaConf|PANConf|FawkesConf|BuckbeakConf|Container|DeviceCloud */
    public $owner = null;
    public $name = 'temporaryname';

    public $xpath = null;

    /** @var string[]|DOMElement */
    public $postRulesRoot = null;


    protected $type = '**needsomethinghere**';

    protected $fastMemToIndex = null;
    protected $fastNameToIndex = null;
    protected $fastUUIDToIndex = null;

    protected $fastMemToIndex_forPost = null;
    protected $fastNameToIndex_forPost = null;
    protected $fastUUIDToIndex_forPost = null;

    /** @var NetworkPropertiesContainer|null */
    public $_networkStore = null;

    /** @var  int */
    public $version;


    protected $isPreOrPost = FALSE;

    /**
     * SCM ( Strata Cloud Manager / Prisma Access ): the entries of a rule base of a folder / cloud device / on-prem
     * device that carry the name of a snippet attached there - they are no rules: each one is the place of the rules of
     * that snippet in the rule order ( pre rule base: its pre rules, post rule base: its post rules ). They stay in the
     * XML as they are ( saving / upload keep the order ) and are not rules of this store; resultingRuleSet() puts the
     * rules of the snippet there.
     * @var DOMElement[]
     */
    protected $snippetPlaceNodes = array();


    static private $storeNameByType = array(

        'SecurityRule' => array('name' => 'Security', 'varName' => 'securityRules', 'xpathRoot' => 'security'),
        'NatRule' => array('name' => 'NAT', 'varName' => 'natRules', 'xpathRoot' => 'nat'),
        'DecryptionRule' => array('name' => 'Decryption', 'varName' => 'decryptionRules', 'xpathRoot' => 'decryption'),
        'AppOverrideRule' => array('name' => 'AppOverride', 'varName' => 'appOverrideRules', 'xpathRoot' => 'application-override'),
        'CaptivePortalRule' => array('name' => 'CaptivePortal', 'varName' => 'captivePortalRules', 'xpathRoot' => 'captive-portal'),
        'AuthenticationRule' => array('name' => 'Authentication', 'varName' => 'authenticationRules', 'xpathRoot' => 'authentication'),
        'PbfRule' => array('name' => 'Pbf', 'varName' => 'pbfRules', 'xpathRoot' => 'pbf'),
        'QoSRule' => array('name' => 'QoS', 'varName' => 'qosRules', 'xpathRoot' => 'qos'),
        'DoSRule' => array('name' => 'DoS', 'varName' => 'dosRules', 'xpathRoot' => 'dos'),
        'TunnelInspectionRule' => array('name' => 'TunnelInspection', 'varName' => 'tunnelInspectionRules', 'xpathRoot' => 'tunnel-inspect'),
        'DefaultSecurityRule' => array('name' => 'DefaultSecurity', 'varName' => 'defaultSecurityRules', 'xpathRoot' => 'default-security-rules'),
        'NetworkPacketBrokerRule' => array('name' => 'NetworkPacketBroker', 'varName' => 'networkPacketBrokerRules', 'xpathRoot' => 'network-packet-broker'),
        'SDWanRule' => array('name' => 'SDWan', 'varName' => 'sdWanRules', 'xpathRoot' => 'sdwan')
    );

    public function __construct($owner, $ruleType, $isPreOrPost = FALSE)
    {
        $this->owner = $owner;
        $this->version = &$owner->version;

        $this->isPreOrPost = $isPreOrPost;

        $allowedTypes = array_keys(self::$storeNameByType);
        if( !in_array($ruleType, $allowedTypes) )
            derr("Error : type '$ruleType' is not a valid one");

        $this->type = $ruleType;

        $this->name = self::$storeNameByType[$this->type]['name'];
    }


    /**
     * Counts how many NAT rules in this Store are DIPP. If $countDisabledRules=true then it also count disabled rules
     * @param bool $countDisabledRules
     * @return bool
     */
    public function countDyn_IP_and_Port_SNat($countDisabledRules = FALSE): bool|int
    {
        if( $this->type != 'NatRule' )
        {
            derr('this function cannot be called on type = "' . $this->type . '"');
        }

        $count = 0;

        foreach( $this->_rules as $rule )
        {
            if( $rule->SourceNat_Type() == 'dynamic-ip-and-port' )
            {
                if( $rule->isDisabled() && $countDisabledRules || !$rule->isDisabled() )
                {
                    $count++;
                }
            }
        }

        return $count;
    }


    /**
     * For developer use only
     * @param DOMElement|null $xml
     * @param DOMElement|null $xmlPost
     */
    public function load_from_domxml($xml, $xmlPost = null): void
    {
        global $PANC_DEBUG;

        $duplicatesRemoval = array();
        $nameIndex = array();

        if( $xml !== null )
        {
            $this->xmlroot = $xml;

            foreach( $xml->childNodes as $node )
            {
                if( $node->nodeType != XML_ELEMENT_NODE )
                    continue;
                if( $node->tagName != 'entry' )
                {
                    mwarning("A rule entry with tag '{$node->tagName}' was found and ignored");
                    continue;
                }

                if( $this->isSnippetPlaceEntry($node) )
                {
                    $this->snippetPlaceNodes[] = $node;
                    continue;
                }

                /** @var SecurityRule|NatRule|DecryptionRule|DefaultSecurityRule|Rule $nr */
                $nr = new $this->type($this);
                $nr->load_from_domxml($node);
                if( PH::$enableXmlDuplicatesDeletion )
                {
                    if( isset($nameIndex[$nr->name()]) )
                    {
                        mwarning("rule named '{$nr->name()}' is present twice on the config and was cleaned by PAN-OS-PHP");
                        $duplicatesRemoval[] = $node;
                        continue;
                    }
                }

                $nameIndex[$nr->name()] = TRUE;
                $this->_rules[] = $nr;
            }
        }

        if( $this->isPreOrPost && $xmlPost !== null )
        {
            $this->postRulesRoot = $xmlPost;

            foreach( $xmlPost->childNodes as $node )
            {
                if( $node->nodeType != XML_ELEMENT_NODE )
                    continue;

                if( $node->tagName != 'entry' )
                {
                    mwarning("A rule entry with tag '{$node->tagName}' was found and ignored");
                    continue;
                }
                if( $this->isSnippetPlaceEntry($node) )
                {
                    $this->snippetPlaceNodes[] = $node;
                    continue;
                }
                $nr = new $this->type($this);
                $nr->load_from_domxml($node);
                if( PH::$enableXmlDuplicatesDeletion )
                {
                    if( isset($nameIndex[$nr->name()]) )
                    {
                        mwarning("rule named '{$nr->name()}' is present twice on the config and was cleaned by PAN-OS-PHP");
                        $duplicatesRemoval[] = $node;
                        continue;
                    }
                }

                $nameIndex[$nr->name()] = TRUE;
                $this->_postRules[] = $nr;
            }
        }

        foreach( $duplicatesRemoval as $node )
        {
            $node->parentNode->removeChild($node);
        }

        $this->regen_Indexes();
    }


    /**
     * the location of this store can have snippets attached: an SCM / Prisma Access folder, cloud device or on-prem
     * device ( not a firewall vsys, a Panorama device group / shared, a snippet itself )
     */
    public function hasSnippetPlaces(): bool
    {
        return is_object($this->owner) && in_array(get_class($this->owner), array('Container', 'DeviceCloud', 'DeviceOnPrem'), TRUE);
    }

    /**
     * an <entry> of a rule base that is the place of an attached snippet ( SCM: its name is the name of a snippet
     * attached to the location of this store ) - no rule
     */
    protected function isSnippetPlaceEntry(DOMElement $node): bool
    {
        if( !$this->hasSnippetPlaces() || !isset($this->owner->attachedSnippets) || !is_array($this->owner->attachedSnippets) )
            return FALSE;
        $name = $node->getAttribute('name');

        return $name !== '' && isset($this->owner->attachedSnippets[$name]);
    }

    /**
     * adds the place of an attached snippet at the end of a rule base of this store ( SCM import: the API lists the
     * snippets attached to a folder / device in its rule list, in the rule order - an element with id, name and no
     * rule content ). Written as <entry name="<snippet>" uuid="<id>"/> - no rule.
     * @param string $snippetName
     * @param bool $post the post rule base
     * @param string|null $uuid
     * @return bool FALSE: the location has no such snippet attached / the place is there already
     */
    public function addSnippetPlace(string $snippetName, bool $post = FALSE, ?string $uuid = null): bool
    {
        if( !$this->hasSnippetPlaces() || !isset($this->owner->attachedSnippets[$snippetName]) )
            return FALSE;
        if( !$this->isPreOrPost )
            $post = FALSE;
        if( in_array($snippetName, $this->snippetPlaces($post), TRUE) )
            return FALSE;

        if( $post )
        {
            $this->createPostXmlRoot();
            $root = $this->postRulesRoot;
        }
        else
        {
            $this->createXmlRoot();
            $root = $this->xmlroot;
        }
        $node = $root->ownerDocument->createElement('entry');
        $node->setAttribute('name', $snippetName);
        if( $uuid !== null && $uuid !== '' )
            $node->setAttribute('uuid', $uuid);
        $root->appendChild($node);
        $this->snippetPlaceNodes[] = $node;

        return TRUE;
    }

    /**
     * the names of the snippets that have their place in a rule base of this store, in the rule order
     * @param bool $post the post rule base
     * @return string[]
     */
    public function snippetPlaces(bool $post = FALSE): array
    {
        $root = $post ? $this->postRulesRoot : $this->xmlroot;
        $names = array();
        if( !($root instanceof DOMElement) )
            return $names;
        foreach( $root->childNodes as $node )
            if( $node instanceof DOMElement && in_array($node, $this->snippetPlaceNodes, TRUE) )
                $names[] = $node->getAttribute('name');

        return $names;
    }

    /**
     * the rules of one rule base of this store in their order with the rules of the snippets at their places ( SCM ):
     * pre rule base - the pre rules of the snippet, post rule base - its post rules; the single rule base of a cloud /
     * on-prem device - all rules of the snippet. Without snippet places: the rules of the store.
     * @param bool $post the post rule base
     * @return Rule[]
     */
    public function rulesWithSnippetRules(bool $post = FALSE): array
    {
        $rules = $post ? $this->_postRules : $this->_rules;
        $root = $post ? $this->postRulesRoot : $this->xmlroot;
        if( count($this->snippetPlaceNodes) == 0 || !($root instanceof DOMElement) )
            return array_values($rules);

        $byNode = array();
        foreach( $rules as $rule )
            if( $rule->xmlroot instanceof DOMElement )
                $byNode[spl_object_id($rule->xmlroot)] = $rule;

        $varName = $this->getStoreVarName();
        $res = array();
        foreach( $root->childNodes as $node )
        {
            if( !($node instanceof DOMElement) )
                continue;
            if( in_array($node, $this->snippetPlaceNodes, TRUE) )
            {
                $snippet = $this->owner->attachedSnippets[$node->getAttribute('name')] ?? null;
                if( $snippet === null || !isset($snippet->$varName) || !is_object($snippet->$varName) )
                    continue;
                /** @var RuleStore $store */
                $store = $snippet->$varName;
                if( $this->isPreOrPost )
                    $res = array_merge($res, array_values($post ? $store->_postRules : $store->_rules));
                else
                    $res = array_merge($res, array_values($store->_rules), array_values($store->_postRules));
                continue;
            }
            $id = spl_object_id($node);
            if( isset($byNode[$id]) )
            {
                $res[] = $byNode[$id];
                unset($byNode[$id]);
            }
        }
        // a rule without its node in this rule base ( not expected ): at the end, as in the store
        foreach( $byNode as $rule )
            $res[] = $rule;

        return $res;
    }

    /**
     * empties a rule base node - the places of snippets ( SCM ) stay
     */
    protected function clearRuleNodesKeepSnippetPlaces(DOMElement $root): void
    {
        if( count($this->snippetPlaceNodes) == 0 )
        {
            DH::clearDomNodeChilds($root);
            return;
        }
        foreach( iterator_to_array($root->childNodes) as $node )
            if( !in_array($node, $this->snippetPlaceNodes, TRUE) )
                $root->removeChild($node);
    }

    /**
     * writes the rules into a rule base node in their order, the places of snippets ( SCM ) before the rule they were
     * before ( the place at the end stays at the end )
     * @param Rule[] $rules
     */
    protected function writeRuleNodesKeepSnippetPlaces(DOMElement $root, array $rules): void
    {
        if( count($this->snippetPlaceNodes) == 0 )
        {
            DH::clearDomNodeChilds($root);
            foreach( $rules as $rule )
                $root->appendChild($rule->xmlroot);
            return;
        }
        // which places are before which rule node now
        $before = array();
        $pending = array();
        foreach( $root->childNodes as $node )
        {
            if( !($node instanceof DOMElement) )
                continue;
            if( in_array($node, $this->snippetPlaceNodes, TRUE) )
                $pending[] = $node;
            elseif( count($pending) > 0 )
            {
                $before[spl_object_id($node)] = $pending;
                $pending = array();
            }
        }
        DH::clearDomNodeChilds($root);
        foreach( $rules as $rule )
        {
            foreach( $before[spl_object_id($rule->xmlroot)] ?? array() as $place )
                $root->appendChild($place);
            unset($before[spl_object_id($rule->xmlroot)]);
            $root->appendChild($rule->xmlroot);
        }
        // the places before a rule that is not here any more, and the ones at the end
        foreach( $before as $places )
            foreach( $places as $place )
                $root->appendChild($place);
        foreach( $pending as $place )
            $root->appendChild($place);
    }

    /**
     * @param NatRule|DecryptionRule|DoSRule|CaptivePortalRule|SecurityRule|QoSRule|PbfRule|AuthenticationRule|AppOverrideRule|TunnelInspectionRule|NetworkPacketBrokerRule|SDWanRule $rule
     * @param bool $inPost
     * @return bool
     */
    public function addRule(NatRule|DecryptionRule|DoSRule|CaptivePortalRule|SecurityRule|QoSRule|PbfRule|AuthenticationRule|AppOverrideRule|TunnelInspectionRule|NetworkPacketBrokerRule|SDWanRule $rule, bool $inPost = FALSE): bool
    {

        if( !is_object($rule) )
            derr('this function only accepts Rule class objects');

        if( $rule->owner !== null )
            derr('Trying to add a rule that has a owner already !');

        if( $rule->owner !== $this )
        {
            $rule->from->findParentCentralStore('zoneStore');
            if( !$rule->isPbfRule() )
                $rule->to->findParentCentralStore('zoneStore');
        }

        $ser = panos_object_hash($rule);

        if( $inPost !== TRUE )
        {
            if( !isset($this->fastMemToIndex[$ser]) )
            {
                $rule->owner = $this;

                $this->_rules[] = $rule;
                $index = lastIndex($this->_rules);
                $this->fastMemToIndex[$ser] = $index;
                $this->fastNameToIndex[$rule->name()] = $index;

                if( $rule->uuid() !== null )
                    $this->fastUUIDToIndex[$rule->uuid()] = $index;

                if( $this->xmlroot === null )
                    $this->createXmlRoot();

                $this->xmlroot->appendChild($rule->xmlroot);

                return TRUE;
            }
            else
                derr('You cannot add a Rule that is already here :)');
        }
        else
        {
            if( !isset($this->fastMemToIndex_forPost[$ser]) )
            {
                $rule->owner = $this;

                $this->_postRules[] = $rule;
                $index = lastIndex($this->_postRules);
                $this->fastMemToIndex_forPost[$ser] = $index;
                $this->fastNameToIndex_forPost[$rule->name()] = $index;
                $this->fastUUIDToIndex_forPost[$rule->uuid()] = $index;

                if( $this->postRulesRoot === null )
                    $this->createPostXmlRoot();

                $this->postRulesRoot->appendChild($rule->xmlroot);

                return TRUE;
            }
            else
                derr('You cannot add a Rule that is already here :)');
        }

        return FALSE;

    }


    /**
     * @param SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $rule
     * @param bool $inPost
     * @return bool
     */
    public function API_addRule($rule, $inPost = FALSE): bool
    {
        if( !$this->addRule($rule, $inPost) )
            return FALSE;

        $xpath = $this->getXPath($rule);
        $con = findConnectorOrDie($this);

        $con->sendSetRequest($xpath, DH::dom_to_xml($rule->xmlroot, -1, FALSE));

        return TRUE;
    }

    /**
     * @param SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $rule
     * @return bool
     */
    function inStore($rule): bool
    {
        $serial = panos_object_hash($rule);

        if( isset($this->fastMemToIndex[$serial]) )
            return TRUE;
        if( isset($this->fastMemToIndex_forPost[$serial]) )
            return TRUE;

        return FALSE;
    }

    /**
     * @param SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $rule
     * @return bool
     */
    public function moveRuleToPostRulebase($rule): bool
    {
        if( !$this->isPreOrPost )
            derr('unsupported');

        if( !$this->inStore($rule) )
            derr('cannot move an object that is not part of this store: ' . $rule->toString());

        $serial = panos_object_hash($rule);

        if( !isset($this->fastMemToIndex[$serial]) )
            return FALSE;

        $this->remove($rule);
        $this->addRule($rule, TRUE);

        return TRUE;
    }

    /**
     * @param SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $rule
     * @return bool
     */
    public function API_moveRuleToPostRulebase($rule): bool
    {
        if( !$this->isPreOrPost )
            derr('unsupported');

        if( !$this->inStore($rule) )
            derr('cannot move an object that is not part of this store: ' . $rule->toString());

        $serial = panos_object_hash($rule);

        if( !isset($this->fastMemToIndex[$serial]) )
            return FALSE;

        $this->API_remove($rule);
        $this->API_addRule($rule, TRUE);

        return TRUE;
    }


    /**
     * @param SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $rule
     * @return bool
     */
    public function moveRuleToPreRulebase($rule): bool
    {
        if( !$this->isPreOrPost )
            derr('unsupported');

        if( !$this->inStore($rule) )
            derr('cannot move an object that is not part of this store: ' . $rule->toString());

        $serial = panos_object_hash($rule);

        if( !isset($this->fastMemToIndex_forPost[$serial]) )
            return FALSE;

        $this->remove($rule);
        $this->addRule($rule, FALSE);

        return TRUE;
    }

    /**
     * @param SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $rule
     * @return bool
     */
    public function API_moveRuleToPreRulebase($rule): bool
    {
        if( !$this->isPreOrPost )
            derr('unsupported');

        if( !$this->inStore($rule) )
            derr('cannot move an object that is not part of this store: ' . $rule->toString());

        $serial = panos_object_hash($rule);

        if( !isset($this->fastMemToIndex_forPost[$serial]) )
            return FALSE;

        $this->API_remove($rule);
        $this->API_addRule($rule, FALSE);

        return TRUE;
    }


    /**
     * Check if this name is available (for new rule for example)
     * @param string $name
     * @param bool $nested
     * @return bool
     */
    public function isRuleNameAvailable($name, $nested = TRUE): bool
    {
        if( isset($this->fastNameToIndex[$name]) )
        {
            return FALSE;
        }
        if( $this->isPreOrPost )
        {
            if( isset($this->fastNameToIndex_forPost[$name]) )
            {
                return FALSE;
            }
        }

        if( !$nested )
            return TRUE;

        $ownerC = get_class($this->owner);

        if( $ownerC == 'VirtualSystem' )
        {
            // do nothing
        }
        else if( $ownerC == 'PanoramaConf' )
        {
            foreach( $this->owner->deviceGroups as $dg )
            {
                $varName = $this->getStoreVarName();
                if( !$dg->$varName->isRuleNameAvailable($name, FALSE) )
                    return FALSE;
            }
        }
        else if( $ownerC == 'DeviceGroup' )
        {
            $varName = $this->getStoreVarName();

            if( !$this->owner->owner->$varName->isRuleNameAvailable($name, FALSE) )
                return FALSE;

            $dgToInspect = $this->owner->_childDeviceGroups;

            while( count($dgToInspect) != 0 )
            {
                $nextDgToInspect = array();

                // the level being inspected - before always the direct children: with a device group two levels
                // below ( grandchild ) the loop never ended ( rule copy / clone to a device group hung )
                foreach( $dgToInspect as $dg )
                {
                    if( !$dg->$varName->isRuleNameAvailable($name, FALSE) )
                        return FALSE;

                    $nextDgToInspect = array_merge($nextDgToInspect, $dg->_childDeviceGroups);
                }

                $dgToInspect = $nextDgToInspect;
            }
        }
        else if( in_array($ownerC, array('Container', 'DeviceCloud', 'DeviceOnPrem', 'Snippet'), TRUE) )
        {
            // SCM / Prisma Access: the rule name must be free in the folders above ( a firewall gets their rules ) and
            // below ( folders and device folders that get the rules of this one ) - before: derr('unsupported'), rule
            // copy / clone / rename on SCM stopped
            $varName = $this->getStoreVarName();
            $location = $this->owner;
            $toInspect = array_merge(array_values($location->parentLocations()), array_values($location->childLocations(TRUE)));
            $root = $location->owner;
            if( $ownerC == 'Container' && is_object($root) )
                foreach( array('getDeviceClouds', 'getDeviceOnPrems') as $getter )
                    if( method_exists($root, $getter) )
                        foreach( $root->$getter() as $device )
                            if( in_array($location, $device->parentLocations(), TRUE) )
                                $toInspect[] = $device;

            foreach( $toInspect as $sub )
            {
                if( $sub === $location || !isset($sub->$varName) || !is_object($sub->$varName) )
                    continue;
                if( !$sub->$varName->isRuleNameAvailable($name, FALSE) )
                    return FALSE;
            }
        }
        else
            derr('unsupported');

        return TRUE;
    }

    /**
     * @return string
     */
    function &getStoreVarName(): string
    {
        $varName = self::$storeNameByType[$this->type]['varName'];

        return $varName;
    }

    /**
     * @return string
     */
    function &getStoreXpathName(): string
    {
        $varName = self::$storeNameByType[$this->type]['xpathRoot'];

        return $varName;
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

            if( $this->isRuleNameAvailable($newname, $nested) )
                return $newname;

            $inc++;
        }
    }

    /**
     * Only used internally when a rule is renamed to check for it unicity and accurate indexing
     * @param SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $rule
     * @param string $oldName
     */
    public function ruleWasRenamed($rule, $oldName)
    {
        if( $rule === null )
            derr("Rule cannot be null");
        if( !$this->isRuleNameAvailable($rule->name()) )
            derr("Rule '" . $rule->name() . "' previously named '" . $oldName . "' cannot be renamed because this name is already in use");

        if( $this->isPreOrPost )
        {
            if( $rule->isPreRule() )
            {
                $this->fastNameToIndex[$rule->name()] = $this->fastNameToIndex[$oldName];
                unset($this->fastNameToIndex[$oldName]);
            }
            elseif( $rule->isPostRule() )
            {
                $this->fastNameToIndex_forPost[$rule->name()] = $this->fastNameToIndex_forPost[$oldName];
                unset($this->fastNameToIndex_forPost[$oldName]);
            }
            else
                derr('unsupported');
        }
        else
        {
            $this->fastNameToIndex[$rule->name()] = $this->fastNameToIndex[$oldName];
            unset($this->fastNameToIndex[$oldName]);
        }
    }


    /**
     * @param Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $rule
     * @param string $newName
     * @param null|bool $inPostRuleBase
     * @return Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule
     */
    public function cloneRule($rule, $newName = null, $inPostRuleBase = null, $nested = TRUE )
    {
        if( $newName !== null )
        {
            if( !$this->isRuleNameAvailable($newName, $nested) )
                derr('this rule name is not available: ' . $newName);
        }
        else
            $newName = $this->findAvailableName($rule->name(), '', 0, $nested);

        if( $inPostRuleBase === null )
            $inPostRuleBase = $rule->isPostRule();

        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $newRule */
        $newRule = new $this->type($this);
        $xml = $rule->xmlroot->cloneNode(TRUE);
        $newRule->load_from_domxml($xml);

        //trick to avoid name change propagation and errors
        $newRule->owner = null;

        $newRule->setName($newName);

        // finally add it to the store
        $this->addRule($newRule, $inPostRuleBase);

        return $newRule;
    }

    /**
     * @param SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $rule
     * @param string $newName
     * @param $inPostRuleBase null|bool
     * @return NatRule|SecurityRule
     */
    public function API_cloneRule($rule, $newName, $inPostRuleBase = null, $nested = TRUE)
    {
        $nr = $this->cloneRule($rule, $newName, $inPostRuleBase, $nested);

        $con = findConnectorOrDie($this);

        $xpath = $this->getXPath($rule);
        $element = $nr->getXmlText_inline();

        // where the clone went ( null: the rule base of the rule - before null meant the pre rule base on the device,
        // a clone of a post rule was sent to the pre rule base while it stayed a post rule in memory )
        if( $inPostRuleBase === null )
            $inPostRuleBase = $nr->isPostRule();
        if( $inPostRuleBase )
            $xpath = str_replace( "pre-rulebase", "post-rulebase", $xpath );
        else
            $xpath = str_replace( "post-rulebase", "pre-rulebase", $xpath );

        $con->sendSetRequest($xpath, $element);

        return $nr;
    }

    public function API_moveRule($rule, $targetRuleStore, $newName, $inPostRuleBase = null, $nested = TRUE, $where = "bottom")
    {
        $nr = $this->cloneRule($rule, $newName, $inPostRuleBase, $nested);

        $con = findConnectorOrDie($this);

        $xpath = $this->getXPath($rule);


        $tmp_ruletype_xpath = $this->getStoreXpathName();

        if( get_class($targetRuleStore->owner) == 'PanoramaConf' )
        {
            if($inPostRuleBase)
                $targetXpath = "/config/shared/post-rulebase/".$tmp_ruletype_xpath."/rules";
            else
                $targetXpath = "/config/shared/pre-rulebase/".$tmp_ruletype_xpath."/rules";
        }
        elseif( get_class($targetRuleStore->owner) == 'DeviceGroup' )
        {
            if($inPostRuleBase)
                $targetXpath = "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='" . $targetRuleStore->owner->name() . "']/post-rulebase/".$tmp_ruletype_xpath."/rules";
            else
                $targetXpath = "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='" . $targetRuleStore->owner->name() . "']/pre-rulebase/".$tmp_ruletype_xpath."/rules";
        }
        else
            $targetXpath = $targetRuleStore->owner->getXPath()."/rulebase/".$tmp_ruletype_xpath."/rules";


        $con->sendMoveRequest($xpath, $targetXpath, $rule);

        return $nr;
    }


    /**
     * this function will move $ruleToBeMoved after $ruleRef.
     * @param SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $ruleToBeMoved
     * @param SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule|QoSRule|DoSRule $ruleRef
     * @param bool $rewriteXml
     */
    public function moveRuleAfter($ruleToBeMoved, $ruleRef, $rewriteXml = TRUE)
    {
        if( $ruleToBeMoved === $ruleRef )
        {
            mwarning("Tried to move rule '{$ruleToBeMoved->name()}' after itself!");
            return null;
        }

        // TODO fix after pre/post suppression
        if( is_string($ruleToBeMoved) )
        {
            $tmpRule = $this->find($ruleToBeMoved);
            if( $tmpRule === null )
                derr("cannot find rule named '$ruleToBeMoved'");
            return $this->moveRuleAfter($tmpRule, $ruleRef, $rewriteXml);
        }

        if( is_string($ruleRef) )
        {
            $tmpRule = $this->find($ruleRef);
            if( $tmpRule === null )
                derr("cannot find rule named '$tmpRule'");
            return $this->moveRuleAfter($ruleToBeMoved, $tmpRule, $rewriteXml);
        }

        $rtbmSerial = panos_object_hash($ruleToBeMoved);
        $refSerial = panos_object_hash($ruleRef);
        $refIsPost = FALSE;

        if( !$this->isPreOrPost )
        {
            if( !isset($this->fastMemToIndex[$rtbmSerial]) )
                derr('Cannot move a rule that is not part of this Store');

            if( !isset($this->fastMemToIndex[$refSerial]) )
                derr('Cannot move after a rule that is not part of this Store');
        }
        else
        {
            $refIsPost = null;
            $moveIsPost = null;

            if( isset($this->fastMemToIndex[$rtbmSerial]) )
                $moveIsPost = FALSE;
            elseif( isset($this->fastMemToIndex_forPost[$rtbmSerial]) )
                $moveIsPost = TRUE;
            else
                derr("Rule '{$ruleToBeMoved->name()}' is not part of this store");

            if( isset($this->fastMemToIndex[$refSerial]) )
                $refIsPost = FALSE;
            elseif( isset($this->fastMemToIndex_forPost[$refSerial]) )
                $refIsPost = TRUE;
            else
                derr("Rule '{$ruleRef->name()}' is not part of this store");

            if( $refIsPost != $moveIsPost )
            {
                $this->remove($ruleToBeMoved);
                $this->addRule($ruleToBeMoved, $refIsPost);
            }
        }

        if( !$this->isPreOrPost || ($this->isPreOrPost && !$refIsPost) )
        {
            $i = 0;
            $newArray = array();

            foreach( $this->_rules as $rule )
            {
                if( $rule === $ruleToBeMoved )
                    continue;

                $newArray[$i] = $rule;

                $i++;

                if( $rule === $ruleRef )
                {
                    $newArray[$i] = $ruleToBeMoved;
                    $i++;
                }
            }

            $this->_rules = &$newArray;
        }
        else
        {
            $i = 0;
            $newArray = array();
            foreach( $this->_postRules as $rule )
            {
                if( $rule === $ruleToBeMoved )
                    continue;

                $newArray[$i] = $rule;

                $i++;

                if( $rule === $ruleRef )
                {
                    $newArray[$i] = $ruleToBeMoved;
                    $i++;
                }
            }
            $this->_postRules = &$newArray;
        }

        $this->regen_Indexes();

        // SCM with places of snippets: the node of the rule moved in the XML, directly after the other one ( the places
        // stay where they are in the rule order )
        if( $rewriteXml && count($this->snippetPlaceNodes) > 0 && $ruleRef->xmlroot instanceof DOMElement && $ruleRef->xmlroot->parentNode !== null )
            $ruleRef->xmlroot->parentNode->insertBefore($ruleToBeMoved->xmlroot, $ruleRef->xmlroot->nextSibling);
        elseif( $rewriteXml )
            $this->rewriteXML();
    }

    /**
     * @param SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule $ruleToBeMoved
     * @param SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule $ruleRef
     * @param bool $rewritexml
     */
    public function API_moveRuleAfter($ruleToBeMoved, $ruleRef, $rewritexml = TRUE)
    {
        if( $ruleToBeMoved === $ruleRef )
        {
            PH::print_stdout();
            PH::print_stdout( "   - skip object '" . PH::boldText($ruleToBeMoved->name()) . "' can't move after self!" );
            return;
        }

        $this->moveRuleAfter($ruleToBeMoved, $ruleRef, $rewritexml);

        $con = findConnectorOrDie($this);

        $params = array();

        $params['type'] = 'config';
        $params['action'] = 'move';
        $params['xpath'] = $ruleToBeMoved->getXPath();
        $params['where'] = 'after';
        $params['dst'] = $ruleRef->name();

        $con->sendRequest($params);
    }

    public function removeAll()
    {
        foreach( $this->_rules as $rule )
        {
            $rule->cleanForDestruction();
            $rule->owner = null;
        }

        if( $this->xmlroot !== null )
            $this->clearRuleNodesKeepSnippetPlaces($this->xmlroot);
        if( $this->postRulesRoot instanceof DOMElement )
            $this->clearRuleNodesKeepSnippetPlaces($this->postRulesRoot);

        $this->_rules = array();
        $this->fastMemToIndex = array();
        $this->fastMemToIndex_forPost = array();
        $this->fastNameToIndex = array();
        $this->fastNameToIndex_forPost = array();
        $this->fastUUIDToIndex = array();
        $this->fastUUIDToIndex_forPost = array();

        $this->_postRules = array();
    }

    /**
     * this function will move $ruleToBeMoved before $ruleRef.
     * @param SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule $ruleToBeMoved
     * @param SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule $ruleRef
     * @param bool $rewriteXml
     */
    public function moveRuleBefore($ruleToBeMoved, $ruleRef, $rewriteXml = TRUE)
    {
        if( $ruleToBeMoved === $ruleRef )
        {
            PH::print_stdout();
            PH::print_stdout( "   - skipp object '" . PH::boldText($ruleToBeMoved->name()) . "' can't move before self!" );
            return null;
        }

        // TODO fix after pre/post suppression
        if( is_string($ruleToBeMoved) )
        {
            $tmpRule = $this->find($ruleToBeMoved);
            if( $tmpRule === null )
                derr("cannot find rule named '$ruleToBeMoved'");
            return $this->moveRuleBefore($tmpRule, $ruleRef, $rewriteXml);
        }

        if( is_string($ruleRef) )
        {
            $tmpRule = $this->find($ruleRef);
            if( $tmpRule === null )
                derr("cannot find rule named '$tmpRule'");
            return $this->moveRuleBefore($ruleToBeMoved, $tmpRule, $rewriteXml);
        }

        $rtbmSerial = panos_object_hash($ruleToBeMoved);
        $refSerial = panos_object_hash($ruleRef);
        $refIsPost = FALSE;

        if( !$this->isPreOrPost )
        {
            if( !isset($this->fastMemToIndex[$rtbmSerial]) )
                derr('Cannot move a rule that is not part of this Store');

            if( !isset($this->fastMemToIndex[$refSerial]) )
                derr('Cannot move after a rule that is not part of this Store');
        }
        else
        {
            $refIsPost = null;
            $moveIsPost = null;

            if( isset($this->fastMemToIndex[$rtbmSerial]) )
                $moveIsPost = FALSE;
            elseif( isset($this->fastMemToIndex_forPost[$rtbmSerial]) )
                $moveIsPost = TRUE;
            else
                derr("Rule '{$ruleToBeMoved->name()}' is not part of this store");

            if( isset($this->fastMemToIndex[$refSerial]) )
                $refIsPost = FALSE;
            elseif( isset($this->fastMemToIndex_forPost[$refSerial]) )
                $refIsPost = TRUE;
            else
                derr("Rule '{$ruleRef->name()}' is not part of this store");

            if( $refIsPost != $moveIsPost )
            {
                $this->remove($ruleToBeMoved);
                $this->addRule($ruleToBeMoved, $refIsPost);
            }
        }

        if( !$this->isPreOrPost || ($this->isPreOrPost && !$refIsPost) )
        {
            $i = 0;
            $newArray = array();

            foreach( $this->_rules as $rule )
            {
                if( $rule === $ruleToBeMoved )
                {
                    continue;
                }

                if( $rule === $ruleRef )
                {
                    $newArray[$i] = $ruleToBeMoved;
                    $i++;
                }

                $newArray[$i] = $rule;

                $i++;
            }

            $this->_rules = &$newArray;
        }
        else
        {
            $i = 0;
            $newArray = array();
            foreach( $this->_postRules as $rule )
            {
                if( $rule === $ruleToBeMoved )
                {
                    continue;
                }

                if( $rule === $ruleRef )
                {
                    $newArray[$i] = $ruleToBeMoved;
                    $i++;
                }

                $newArray[$i] = $rule;

                $i++;
            }
            $this->_postRules = &$newArray;
        }

        $this->regen_Indexes();

        // SCM with places of snippets: the node of the rule moved in the XML, directly before the other one
        if( $rewriteXml && count($this->snippetPlaceNodes) > 0 && $ruleRef->xmlroot instanceof DOMElement && $ruleRef->xmlroot->parentNode !== null )
            $ruleRef->xmlroot->parentNode->insertBefore($ruleToBeMoved->xmlroot, $ruleRef->xmlroot);
        elseif( $rewriteXml )
            $this->rewriteXML();
    }

    /**
     * @param SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule $ruleToBeMoved
     * @param SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|AuthenticationRule|PbfRule $ruleRef
     * @param bool $rewritexml
     */
    public function API_moveRuleBefore($ruleToBeMoved, $ruleRef, $rewritexml = TRUE)
    {
        if( $ruleToBeMoved === $ruleRef )
        {
            PH::print_stdout();
            PH::print_stdout( "   - skipp object '" . PH::boldText($ruleToBeMoved->name()) . "' can't move befor self!" );
            return;
        }
        $this->moveRuleBefore($ruleToBeMoved, $ruleRef, $rewritexml);

        $con = findConnectorOrDie($this);

        $params['type'] = 'config';
        $params['action'] = 'move';
        $params['xpath'] = $ruleToBeMoved->getXPath();
        $params['where'] = 'before';
        $params['dst'] = $ruleRef->name();

        $con->sendRequest($params);
    }


    /**
     * Returns an Array with all Rules inside this store
     * @param null|string|string[] $withFilter
     * @return SecurityRule[]|NatRule[]|DecryptionRule[]|AppOverrideRule[]|CaptivePortalRule[]|AuthenticationRule[]|PbfRule[]
     */
    public function &rules($withFilter = null)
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
            $query = new RQuery('rule');
            if( $query->parseFromString($filter, $errMsg) === FALSE )
                derr("error while parsing query: {$errMesg}");

            $res = array();

            foreach( $this->_rules as $rule )
            {
                $queryContext['object'] = $rule;
                if( $query->matchSingleObject($queryContext) )
                    $res[] = $rule;
            }
            if( $this->isPreOrPost )
            {
                foreach( $this->_postRules as $rule )
                {
                    $queryContext['object'] = $rule;
                    if( $query->matchSingleObject($queryContext) )
                        $res[] = $rule;
                }
            }
            return $res;
        }

        if( !$this->isPreOrPost )
        {
            $res = $this->_rules;
            return $res;
        }

        $res = array_merge($this->_rules, $this->_postRules);

        return $res;
    }


    /**
     * Returns an Array with all Rules inside this store
     * @return SecurityRule[]|NatRule[]|DecryptionRule[]|AppOverrideRule[]|CaptivePortalRule[]|AuthenticationRule[]|PbfRule[]
     */
    public function &resultingRuleSet()
    {

        $res = array();

        // SCM / Prisma Access: the folders from All down to this location ( pre rules ), its own rules, then the post
        // rules from this location up to All - in every rule base the rules of the attached snippets at their places
        if( $this->hasSnippetPlaces() && method_exists($this->owner, 'parentLocations') )
        {
            $varName = $this->getStoreVarName();
            $chain = array();
            foreach( array_values($this->owner->parentLocations()) as $location )
                if( isset($location->$varName) && $location->$varName instanceof RuleStore )
                    $chain[] = $location->$varName;

            foreach( array_reverse($chain) as $store )
                $res = array_merge($res, $store->rulesWithSnippetRules(FALSE));
            foreach( $chain as $store )
                if( $store->isPreOrPost )
                    $res = array_merge($res, $store->rulesWithSnippetRules(TRUE));

            return $res;
        }

        if( isset($this->owner->parentDeviceGroup) )
        {
            $varName = $this->getStoreVarName();
            /** @var RuleStore $var */
            if( isset($this->owner->parentDeviceGroup->$varName) )
            {
                $var = $this->owner->parentDeviceGroup->$varName;
                $res = $var->resultingPreRuleSet();
            }
        }

        $res = array_merge($res, $this->_rules);

        if( $this->owner->isPanorama() || $this->owner->isDeviceGroup() || $this->owner->isContainer() )
        {
            $res = array_merge($res, $this->_postRules);
        }

        if( isset($this->owner->parentDeviceGroup) )
        {
            $varName = $this->getStoreVarName();
            /** @var RuleStore $var */
            if( isset($this->owner->parentDeviceGroup->$varName) )
            {
                $var = $this->owner->parentDeviceGroup->$varName;
                $res = array_merge($res, $var->resultingPostRuleSet());
            }
        }

        return $res;
    }

    /**
     * Returns an Array with all Rules inside this store
     * @return SecurityRule[]|NatRule[]|DecryptionRule[]|AppOverrideRule[]|CaptivePortalRule[]|AuthenticationRule[]|PbfRule[]
     */
    public function &resultingPreRuleSet()
    {

        $res = array();

        if( isset($this->owner->parentDeviceGroup) )
        {
            $varName = $this->getStoreVarName();
            /** @var RuleStore $var */
            $var = $this->owner->parentDeviceGroup->$varName;
            $res = $var->resultingPreRuleSet();
        }
        elseif( $this->owner->isPanorama() )
        {
            $varName = $this->getStoreVarName();
            /** @var RuleStore $var */
            $var = $this->owner->$varName;
            $res = $var->preRules();
        }

        if( !$this->owner->isPanorama() )
            $res = array_merge($res, $this->_rules);

        return $res;
    }

    /**
     * Returns an Array with all Rules inside this store
     * @return SecurityRule[]|NatRule[]|DecryptionRule[]|AppOverrideRule[]|CaptivePortalRule[]|CaptivePortalRule[]|PbfRule[]
     */
    public function &resultingPostRuleSet()
    {
        if( $this->owner->isPanorama() )
            $res = array();
        else
            $res = $this->_postRules;

        if( isset($this->owner->parentDeviceGroup) )
        {
            $varName = $this->getStoreVarName();
            /** @var RuleStore $var */
            $var = $this->owner->parentDeviceGroup->$varName;
            $res = array_merge($var->resultingPostRuleSet(), $res);
        }
        elseif( $this->owner->isPanorama() )
        {
            $varName = $this->getStoreVarName();
            /** @var RuleStore $var */
            $var = $this->owner->$varName;
            $res = array_merge($var->postRules(), $res);
        }


        return $res;
    }

    /**
     * Counts the number of rules in this store
     *
     */
    public function count()
    {
        return count($this->_rules) + count($this->_postRules);
    }


    /**
     * Displays all rules inside this store in a more less readable format :)
     *
     */
    public function display()
    {
        foreach( $this->_rules as $r )
        {
            $r->display();
        }
        foreach( $this->_postRules as $r )
        {
            $r->display();
        }
    }

    /**
     * Look for a rule named $name. Return NULL if not found
     * @param string $name
     * @return Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|CaptivePortalRule[]|PbfRule|QoSRule|DoSRule
     */
    public function find($name)
    {
        if( !is_string($name) )
            derr("String was expected for rule name");

        if( isset($this->fastNameToIndex[$name]) )
            return $this->_rules[$this->fastNameToIndex[$name]];

        if( isset($this->fastNameToIndex_forPost[$name]) )
            return $this->_postRules[$this->fastNameToIndex_forPost[$name]];

        return null;
    }

    /**
     * Look for a rule named $name. Return NULL if not found
     * @param string $name
     * @return Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|CaptivePortalRule[]|PbfRule|QoSRule|DoSRule
     */
    public function findByUUID($uuid)
    {
        if( !is_string($uuid) )
            derr("String was expected for rule uuid");

        if( isset($this->fastUUIDToIndex[$uuid]) )
            #return $this->fastUUIDToIndex[$uuid];
            return $this->_rules[$this->fastUUIDToIndex[$uuid]];

        if( isset($this->fastUUIDToIndex_forPost[$uuid]) )
            #return $this->fastUUIDToIndex_forPost[$uuid];
            return $this->_postRules[$this->fastUUIDToIndex_forPost[$uuid]];

        return null;
    }

    /**
     * Creates a new SecurityRule in this store. It will be placed at the end of the list.
     * @param string $name name of the new Rule
     * @param bool $inPost create it in post or pre (if applicable)
     * @return SecurityRule
     */
    public function newSecurityRule($name, $inPost = FALSE)
    {
        $rule = new SecurityRule($this);

        if( $this->owner->version < 100 )
            $xmlElement = DH::importXmlStringOrDie($this->owner->xmlroot->ownerDocument, SecurityRule::$templatexml);
        else
            $xmlElement = DH::importXmlStringOrDie($this->owner->xmlroot->ownerDocument, SecurityRule::$templatexml100);

        $rule->load_from_domxml($xmlElement);

        $rule->owner = null;
        $rule->setName($name);

        $this->addRule($rule, $inPost);

        return $rule;
    }

    /**
     * Creates a new SecurityRule in this store. It will be placed at the end of the list.
     * @param string $name name of the new Rule
     * @param bool $inPost create it in post or pre (if applicable)
     * @return CaptivePortalRule
     */
    public function newCaptivePortalRule($name, $inPost = FALSE)
    {
        $rule = new CaptivePortalRule($this);

        $xmlElement = DH::importXmlStringOrDie($this->owner->xmlroot->ownerDocument, CaptivePortalRule::$templatexml);
        $rule->load_from_domxml($xmlElement);

        $rule->owner = null;
        $rule->setName($name);

        $this->addRule($rule, $inPost);

        return $rule;
    }

    /**
     * Creates a new AuthenticationRule in this store. It will be placed at the end of the list.
     * @param string $name name of the new Rule
     * @param bool $inPost create it in post or pre (if applicable)
     * @return AuthenticationRule
     */
    public function newAuthenticationRule($name, $inPost = FALSE)
    {
        $rule = new AuthenticationRule($this);

        $xmlElement = DH::importXmlStringOrDie($this->owner->xmlroot->ownerDocument, AuthenticationRule::$templatexml);
        $rule->load_from_domxml($xmlElement);

        $rule->owner = null;
        $rule->setName($name);

        $this->addRule($rule, $inPost);

        return $rule;
    }

    /**
     * Creates a new NatRule in this store. It will be placed at the end of the list.
     * @param String $name name of the new Rule
     * @param bool $inPost create it in post or pre (if applicable)
     * @return NatRule
     */
    public function newNatRule($name, $inPost = FALSE)
    {
        $rule = new NatRule($this);

        $xmlElement = DH::importXmlStringOrDie($this->owner->xmlroot->ownerDocument, NatRule::$templatexml);
        $rule->load_from_domxml($xmlElement);

        $rule->owner = null;
        $rule->setName($name);

        $this->addRule($rule, $inPost);

        return $rule;
    }


    /**
     * Creates a new PBFRule in this store. It will be placed at the end of the list.
     * @param String $name name of the new Rule
     * @param bool $inPost create it in post or pre (if applicable)
     * @return PBFRule
     */
    public function newPbfRule($name, $inPost = FALSE)
    {
        $rule = new PbfRule($this);

        $xmlElement = DH::importXmlStringOrDie($this->owner->xmlroot->ownerDocument, PbfRule::$templatexml);
        $rule->load_from_domxml($xmlElement);

        $rule->owner = null;
        $rule->setName($name);

        $this->addRule($rule, $inPost);

        return $rule;
    }


    /**
     * Creates a new QoSRule in this store. It will be placed at the end of the list.
     * @param String $name name of the new Rule
     * @param bool $inPost create it in post or pre (if applicable)
     * @return QoSRule
     */
    public function newQoSRule($name, $inPost = FALSE)
    {
        $rule = new QoSRule($this);

        $xmlElement = DH::importXmlStringOrDie($this->owner->xmlroot->ownerDocument, QoSRule::$templatexml);
        $rule->load_from_domxml($xmlElement);

        $rule->owner = null;
        $rule->setName($name);

        $this->addRule($rule, $inPost);

        return $rule;
    }


    /**
     * Creates a new DoSRule in this store. It will be placed at the end of the list.
     * @param String $name name of the new Rule
     * @param bool $inPost create it in post or pre (if applicable)
     * @return DoSRule
     */
    public function newDoSRule($name, $inPost = FALSE)
    {
        $rule = new DoSRule($this);

        $xmlElement = DH::importXmlStringOrDie($this->owner->xmlroot->ownerDocument, DoSRule::$templatexml);
        $rule->load_from_domxml($xmlElement);

        $rule->owner = null;
        $rule->setName($name);

        $this->addRule($rule, $inPost);

        return $rule;
    }


    /**
     * Creates a new AppOverrideRule in this store. It will be placed at the end of the list.
     * @param String $name name of the new Rule
     * @param bool $inPostRulebase create it in post or pre (if applicable)
     * @return AppOverrideRule
     */
    public function newAppOverrideRule($name, $inPostRulebase = FALSE)
    {
        $rule = new AppOverrideRule($this);

        $xmlElement = DH::importXmlStringOrDie($this->owner->xmlroot->ownerDocument, AppOverrideRule::$templatexml);
        $rule->load_from_domxml($xmlElement);

        $rule->owner = null;
        $rule->setName($name);

        $this->addRule($rule, $inPostRulebase);

        return $rule;
    }


    /**
     * Removes a rule from this store (must be passed an object, not string/name). Returns TRUE if found.
     * @param $rule SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|PbfRule|QoSRule|DoSRule
     * @param bool $deleteForever
     * @return bool
     */
    public function remove($rule, $deleteForever = FALSE)
    {

        $found = FALSE;
        $serial = panos_object_hash($rule);

        if( isset($this->fastMemToIndex[$serial]) )
        {
            $found = TRUE;
            unset($this->fastNameToIndex[$rule->name()]);
            unset($this->_rules[$this->fastMemToIndex[$serial]]);
            unset($this->fastMemToIndex[$serial]);

            if( count($this->_rules) > 0 )
                $this->xmlroot->removeChild($rule->xmlroot);
            else
                $this->clearRuleNodesKeepSnippetPlaces($this->xmlroot);

            $rule->owner = null;

            if( $deleteForever )
                $rule->cleanForDestruction();
        }
        elseif( $this->isPreOrPost )
        {
            if( isset($this->fastMemToIndex_forPost[$serial]) )
            {
                $found = TRUE;
                unset($this->fastNameToIndex_forPost[$rule->name()]);
                unset($this->_postRules[$this->fastMemToIndex_forPost[$serial]]);
                unset($this->fastMemToIndex_forPost[$serial]);

                // the last post rule: the post rule base is emptied - before the pre rule base ( xmlroot ) was: every pre
                // rule was gone from the XML and the post rule stayed
                if( count($this->_postRules ) > 0 )
                    $this->postRulesRoot->removeChild($rule->xmlroot);
                elseif( $this->postRulesRoot instanceof DOMElement )
                    $this->clearRuleNodesKeepSnippetPlaces($this->postRulesRoot);


                $rule->owner = null;

                if( $deleteForever )
                    $rule->cleanForDestruction();
            }
        }

        return $found;
    }


    /**
     * Removes a rule from this store (must be passed an object, not string/name). Returns TRUE if found.
     * @param $rule SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|PbfRule|QoSRule|DoSRule
     * @param bool $deleteForever
     * @return bool
     */
    public function API_remove($rule, $deleteForever = FALSE)
    {
        $xpath = $rule->getXPath();
        $ret = $this->remove($rule, $deleteForever);

        if( $ret )
        {
            $con = findConnectorOrDie($this);

            $con->sendDeleteRequest($xpath);
        }

        return $ret;
    }


    /**
     * Rewrite XML for this object, useful after a batch editing to save computing time.
     * You should not need to call it by yourself in normal situations
     *
     */
    public function rewriteXML()
    {
        // the places of snippets ( SCM ) stay before the rule they are before
        if( $this->xmlroot === null )
            $this->createXmlRoot();
        $this->writeRuleNodesKeepSnippetPlaces($this->xmlroot, $this->_rules);

        if( $this->isPreOrPost )
        {
            if( $this->postRulesRoot === null )
                $this->createPostXmlRoot();
            $this->writeRuleNodesKeepSnippetPlaces($this->postRulesRoot, $this->_postRules);
        }
    }

    protected function regen_Indexes()
    {
        $this->fastMemToIndex = array();
        $this->fastNameToIndex = array();
        $this->fastUUIDToIndex = array();

        foreach( $this->_rules as $i => $rule )
        {
            if( !empty(panos_object_hash($rule)) )
                $this->fastMemToIndex[panos_object_hash($rule)] = $i;
            if( !empty($rule->name()) )
                $this->fastNameToIndex[$rule->name()] = $i;
            if( !empty($rule->uuid()) )
                $this->fastUUIDToIndex[$rule->uuid()] = $i;
        }

        if( !$this->isPreOrPost )
            return;

        $this->fastMemToIndex_forPost = array();
        $this->fastNameToIndex_forPost = array();
        $this->fastUUIDToIndex_forPost = array();

        foreach( $this->_postRules as $i => $rule )
        {
            if( !empty(panos_object_hash($rule)) )
                $this->fastMemToIndex_forPost[panos_object_hash($rule)] = $i;
            if( !empty($rule->name()) )
                $this->fastNameToIndex_forPost[$rule->name()] = $i;
            if( !empty($rule->uuid()) )
                $this->fastUUIDToIndex_forPost[$rule->uuid()] = $i;
        }
    }

    /**
     * @return string
     */
    public function name()
    {
        return $this->name;
    }

    /**
     * @param SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|PbfRule|QoSRule|DoSRule $contextRule
     * @return string
     * @throws Exception
     */
    public function &getXPath($contextRule)
    {

        $class = get_class($this->owner);
        $serial = panos_object_hash($contextRule);

        $str = '';

        if( $class == 'VirtualSystem' || $class == "DeviceCloud" )
        {
            $str = $this->owner->getXPath() . '/rulebase';
        }
        else if( $class == 'DeviceGroup' || $class == "Container" )
        {
            if( $contextRule->isPreRule() )
                $str = $this->owner->getXPath() . '/pre-rulebase';
            elseif( $contextRule->isPostRule() )
                $str = $this->owner->getXPath() . '/post-rulebase';
            else
                derr('unsupported mode');
        }
        else if( $class == 'PANConf' )
        {
            derr('unsupported');
        }
        else if( $class == 'PanoramaConf' )
        {
            if( $contextRule->isPreRule() )
                $str = "/config/shared/pre-rulebase";
            elseif( $contextRule->isPostRule() )
                $str = "/config/shared/post-rulebase";
            else
                derr('unsupported mode');
        }
        else if( $class == 'FawkesConf' )
        {
            derr('Fawkes not implemented corretly');

            if( $contextRule->isPreRule() )
                $str = "/config/shared/pre-rulebase";
            else if( $contextRule->isPostRule() )
                $str = "/config/shared/post-rulebase";
            else
                derr('unsupported mode');
        }
        else
            derr('unsupported mode');


        $str .= '/' . self::$storeNameByType[$this->type]['xpathRoot'] . '/rules';

        return $str;
    }


    /**
     * @return Rule[]|SecurityRule[]|NatRule[]|DecryptionRule[]|AppOverrideRule[]|CaptivePortalRule[]|PbfRule[]|QoSRule|DoSRule[]||DoSRule[]
     */
    public function preRules()
    {
        if( !$this->isPreOrPost )
            derr('This is not a panorama/devicegroup based RuleStore');

        return $this->_rules;
    }


    /**
     * @return Rule[]|SecurityRule[]|NatRule[]|DecryptionRule[]|AppOverrideRule[]|CaptivePortalRule[]|PbfRule[]|QoSRule|DoSRule[]||DoSRule[]
     */
    public function postRules()
    {
        if( !$this->isPreOrPost )
            derr('This is not a panorama/devicegroup based RuleStore');

        return $this->_postRules;
    }

    /**
     * @param $rule
     * @return bool
     * @throws Exception
     */
    public function ruleIsPreRule(Rule $rule): bool
    {
        if( !$this->isPreOrPost )
            return FALSE;

        if( $rule === null )
            derr('null value is not supported');

        $serial = panos_object_hash($rule);

        if( isset($this->fastMemToIndex[$serial]) )
            return TRUE;

        return FALSE;
    }

    /**
     * @param $rule
     * @return bool
     * @throws Exception
     */
    public function ruleIsPostRule($rule): bool
    {
        if( !$this->isPreOrPost )
            return FALSE;

        if( $rule === null )
            derr('null value is not supported');

        $serial = panos_object_hash($rule);

        if( isset($this->fastMemToIndex_forPost[$serial]) )
            return TRUE;

        return FALSE;
    }

    /**
     * @return int
     * @throws Exception
     */
    public function countPreRules()
    {
        if( !$this->isPreOrPost )
            derr('unsupported');

        return count($this->_rules);
    }

    /**
     * @return int
     * @throws Exception
     */
    public function countPostRules()
    {
        if( !$this->isPreOrPost )
            derr('unsupported');

        return count($this->_postRules);
    }

    /**
     * @param string|Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|PbfRule|QoSRule|DoSRule $rule
     * @return int
     */
    public function getRulePosition($rule)
    {
        if( is_string($rule) )
        {
            $name = $rule;
            $rule = $this->find($rule);
            /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|PbfRule|QoSRule|DoSRule $rule */
            // the name that was asked for (before: $rule->name() on the null that find() returned)
            if( $rule === null )
                derr("cannot find a rule named '{$name}'");
            return $this->getRulePosition($rule);
        }
        elseif( !is_object($rule) )
            derr("unsupported object type");

        /** @var Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|PbfRule|QoSRule|DoSRule $rule */

        if( !$this->isPreOrPost || $this->ruleIsPreRule($rule) )
        {
            $count = 0;
            foreach( $this->_rules as $lrule )
            {
                if( $rule === $lrule )
                    return $count;
                $count++;
            }
            derr("rule '{$rule->name()}' not found");
        }
        elseif( $this->ruleIsPostRule($rule) )
        {
            $count = 0;
            foreach( $this->_postRules as $lrule )
            {
                if( $rule === $lrule )
                    return $count;
                $count++;
            }
            derr("rule '{$rule->name()}' not found");
        }
        else
            derr("rule '{$rule->name()}' not found");

    }

    /**
     * @param null|bool $lookInPreRules
     * @return null|Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|PbfRule|QoSRule|DoSRule null if not found
     */
    public function getRuleOnTop($lookInPreRules = TRUE)
    {
        if( !$this->isPreOrPost || $lookInPreRules === TRUE )
        {
            if( count($this->_rules) == 0 )
                return null;

            return reset($this->_rules);
        }

        if( count($this->_postRules) == 0 )
            return null;

        return reset($this->_postRules);
    }

    /**
     * @param null|bool $lookInPreRules
     * @return null|Rule|SecurityRule|NatRule|DecryptionRule|AppOverrideRule|CaptivePortalRule|PbfRule|QoSRule|DoSRule null if not found
     */
    public function getRuleAtBottom($lookInPreRules = TRUE)
    {
        if( !$this->isPreOrPost || $lookInPreRules === TRUE )
        {
            if( count($this->_rules) == 0 )
                return null;

            return end($this->_rules);
        }

        if( count($this->_postRules) == 0 )
            return null;

        return end($this->_postRules);
    }


    public function createXmlRoot()
    {
        if( $this->xmlroot === null )
        {
            $ruleTypeForXml = self::$storeNameByType[$this->type]['xpathRoot'];
            if( $this->owner->isVirtualSystem() || $this->owner->isDeviceCloud() )
                $xml = DH::findFirstElementOrCreate('rulebase', $this->owner->xmlroot);
            elseif( $this->owner->isDeviceGroup() )
                $xml = DH::findFirstElementOrCreate('pre-rulebase', $this->owner->xmlroot);
            elseif( $this->owner->isContainer() || $this->owner->isDeviceCloud() )
                $xml = DH::findFirstElementOrCreate('pre-rulebase', $this->owner->xmlroot);
            elseif( $this->owner->isPanorama() )
                $xml = DH::findFirstElementOrCreate('pre-rulebase', $this->owner->sharedroot);
            elseif( $this->owner->isSnippet() )
                $xml = DH::findFirstElementOrCreate('pre-rulebase', $this->owner->xmlroot);
            elseif( $this->owner->isDeviceOnPrem() )
            {
                $xml = DH::findFirstElementOrCreate('rulebase', $this->owner->xmlroot);
            }

            $xml = DH::findFirstElementOrCreate($ruleTypeForXml, $xml);
            $this->xmlroot = DH::findFirstElementOrCreate('rules', $xml);
        }
    }

    public function createPostXmlRoot()
    {
        if( $this->postRulesRoot === null )
        {
            $ruleTypeForXml = self::$storeNameByType[$this->type]['xpathRoot'];
            $xml = DH::findFirstElementOrCreate('post-rulebase', $this->owner->xmlroot);

            $xml = DH::findFirstElementOrCreate($ruleTypeForXml, $xml);
            $this->postRulesRoot = DH::findFirstElementOrCreate('rules', $xml);
        }
    }

}


