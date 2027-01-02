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

/**
 * Class EDLStore
 * @property EDL[] $o
 * @property VirtualSystem|DeviceGroup|PanoramaConf|PANConf|Container|DeviceCloud $owner
 * @method EDL[] getAll()
 */
class EDLStore extends ObjStore
{
    /** @var null|EDLStore */
    public $parentCentralStore = null;

    public static $childn = 'EDL';


    public function __construct($owner)
    {
        $this->classn = &self::$childn;

        $this->owner = $owner;
        $this->o = array();

        if( isset($owner->parentDeviceGroup) && $owner->parentDeviceGroup !== null )
            $this->parentCentralStore = $owner->parentDeviceGroup->EDLStore;
        elseif( isset($owner->parentContainer) && $owner->parentContainer !== null )
        {
            $this->parentCentralStore = $owner->parentContainer->EDLStore;
        }
        else
            $this->findParentCentralStore( 'EDLStore' );

    }

    /**
     * @param $name
     * @param null $ref
     * @param bool $nested
     * @return null|EDL
     */
    public function find($name, $ref = null, $nested = TRUE)
    {
        $f = $this->findByName($name, $ref, $nested);

        if( $f !== null )
            return $f;

        #if( $nested && $this->parentCentralStore !== null )
        #    return $this->parentCentralStore->find($name, $ref, $nested);
        if( $nested )
        {
            if( get_class($this->owner) == "Container"
                || get_class($this->owner) == "DeviceOnPrem"
                || get_class($this->owner) == "DeviceCloud"
                || get_class($this->owner) == "Snippet" )
            {
                $storeType = get_class($this);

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

                            $f = $snippet->$storeType->findbyName($name, $ref, false);
                            if ($f !== null)
                                return $f;
                        }
                    }
                }
                else
                {
                    $snippet = $this->owner->owner->findSnippet("predefined-snippet");
                    if ($snippet !== null)
                        $f = $snippet->$storeType->find($name, $ref, false);
                    if ($f !== null)
                        return $f;
                }
            }

            if( $this->parentCentralStore !== null )
                return $this->parentCentralStore->find($name, $ref, $nested);

            // SCM: a list of 'predefined-snippet' that a predefined snippet overrides ('office365'), attached elsewhere
            if( !$this->isPredefinedStore() && is_object( $this->owner ) )
            {
                $f = SCMCommon::overriddenPredefined( PH::predefinedStoreRoot( $this->owner ), 'EDLStore', (string)$name );
                if( $f !== null )
                {
                    if( $ref !== null )
                        $f->addReference( $ref );
                    return $f;
                }
            }

            // top of the hierarchy: a predefined list of Palo Alto Networks (panw-…) - not a temporary address
            if( !$this->isPredefinedStore() && isset( self::predefinedEDLNames()[$name] ) )
                return self::getPredefinedStore( $this->owner )->findByName( $name, $ref, FALSE );
        }

        return null;
    }

    /** @var EDLStore|null the predefined lists of Palo Alto Networks */
    protected static $predefinedEDLStore = null;

    /** @var WeakMap|null configuration => its store of this kind (kept only while the configuration lives) */
    protected static $predefinedEDLStoreByRoot = null;

    /** @var bool TRUE for a store made by the predefined store function */
    protected $predefinedEDLStoreMarker = FALSE;

    /** @var array|null name => array( 'type' => predefined-ip|predefined-url, 'display' => display name, 'description' => text ) */
    protected static $predefinedEDLNames = null;

    /**
     * the predefined lists of predefined.xml: ip-block-list-v2 (type predefined-ip) and url-predefined (predefined-url)
     * @return array
     */
    public static function predefinedEDLNames(): array
    {
        if( self::$predefinedEDLNames !== null )
            return self::$predefinedEDLNames;
        self::$predefinedEDLNames = array();
        $file = PH::predefinedXmlPath();
        if( !is_string( $file ) || !is_file( $file ) )
            return self::$predefinedEDLNames;
        // from the small sections of predefined.xml, which are read once per process (no pass over the file of its own)
        $xmlDoc = PH::getPredefinedXmlDoc( null, array( 'ip-block-list-v2', 'url-predefined' ) );
        foreach( array( 'ip-block-list-v2' => 'predefined-ip', 'url-predefined' => 'predefined-url' ) as $section => $type )
        {
            $cursor = DH::findFirstElement( $section, $xmlDoc->documentElement );
            if( $cursor === FALSE )
                continue;
            foreach( $cursor->childNodes as $node )
            {
                if( $node->nodeType != XML_ELEMENT_NODE || $node->nodeName != 'entry' )
                    continue;
                $name = $node->getAttribute( 'name' );
                if( !is_string( $name ) || $name === '' )
                    continue;
                $d = DH::findFirstElement( 'display-name', $node );
                $t = DH::findFirstElement( 'description', $node );
                self::$predefinedEDLNames[$name] = array( 'type' => $type, 'display' => $d === FALSE ? '' : trim( $d->textContent ),
                    'description' => $t === FALSE ? '' : trim( $t->textContent ) );
            }
        }
        return self::$predefinedEDLNames;
    }

    /**
     * the store of the predefined lists (read only, location 'predefined'); one per configuration, owned by the
     * configuration itself - a second configuration in the same process (a playbook step without subprocess) gets its
     * own, the lists never point to the configuration of an earlier step (location filters)
     * @param object|null $owner a configuration or a location of it; null: the store there is
     * @return EDLStore
     */
    public static function getPredefinedStore( $owner = null ): EDLStore
    {
        $conf = PH::predefinedStoreRoot( $owner );
        if( self::$predefinedEDLStore !== null && ( $conf === null || self::$predefinedEDLStore->owner === $conf ) )
            return self::$predefinedEDLStore;
        if( self::$predefinedEDLStoreByRoot === null )
            self::$predefinedEDLStoreByRoot = new WeakMap();
        if( $conf !== null && isset( self::$predefinedEDLStoreByRoot[$conf] ) )
            return self::$predefinedEDLStore = self::$predefinedEDLStoreByRoot[$conf];
        $store = new EDLStore( null );
        $store->owner = $conf;
        $store->name = 'predefined';
        $store->predefinedEDLStoreMarker = TRUE;
        $doc = new DOMDocument();
        $root = $doc->createElement( 'external-list' );
        $doc->appendChild( $root );
        foreach( self::predefinedEDLNames() as $name => $d )
        {
            $entry = $doc->createElement( 'entry' );
            $entry->setAttribute( 'name', $name );
            $type = DH::createElement( DH::createElement( $entry, 'type' ), $d['type'] );
            DH::createElement( $type, 'url', $name );
            if( $d['display'] !== '' )
                DH::createElement( $type, 'description', $d['display'] );
            $root->appendChild( $entry );
            $edl = new EDL( $name, $store );
            $edl->load_from_domxml( $entry );
            $edl->setPredefined();
            $store->add( $edl );
        }
        self::$predefinedEDLStore = $store;
        if( $conf !== null )
            self::$predefinedEDLStoreByRoot[$conf] = $store;
        return $store;
    }

    /** @return bool TRUE for the store of the predefined lists */
    public function isPredefinedStore(): bool
    {
        return $this->predefinedEDLStoreMarker;
    }

    public function removeAllEDLs()
    {
        $this->removeAll();
        $this->rewriteXML();
    }

    /**
     * add a EDL to this store. Use at your own risk.
     * @param EDL $Obj
     * @param bool
     * @return bool
     */

    public function addEDL( $Obj, $rewriteXML = TRUE)
    {
        $ret = $this->add($Obj);
        if( $ret && $rewriteXML )
        {
            if( $this->xmlroot === null )
            {
                $xml = $this->findCreateXmlRoot();

                $this->xmlroot = DH::findFirstElementOrCreate('external-list', $xml);
            }

            $this->xmlroot->appendChild($Obj->xmlroot);
        }
        return $ret;
    }

    /**
     * @param EDL $edl
     * @return bool
     */
    public function API_addEDL(EDL $edl)
    {
        $ret = $this->addEDL($edl);

        if( $ret && !$edl->isTmp() )
        {
            // the xpath in this store: after addEDL() - before, an EDL taken from another store had no owner yet
            // ( move in API mode: "Call to a member function getEDLStoreXPath() on null" )
            $xpath = $edl->getXPath();
            $con = findConnectorOrDie($this);

            if( $con->isAPI() )
                $con->sendSetRequest($xpath, DH::domlist_to_xml($edl->xmlroot->childNodes, -1, FALSE));
        }

        return $ret;
    }

    /**
     * @param string $base
     * @param string $suffix
     * @param integer|string $startCount
     * @return string
     */
    public function findAvailableEDLName($base, $suffix, $startCount = '')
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
     * return edls in this store
     * @return EDL[]
     */
    public function edls()
    {
        return $this->o;
    }

    function createEDL($name, $ref = null)
    {
        if( $this->find($name, null, FALSE) !== null )
            derr('EDL named "' . $name . '" already exists, cannot create');

        if( $this->xmlroot === null )
        {
            $xml = $this->findCreateXmlRoot();

            $this->xmlroot = DH::findFirstElementOrCreate('external-list', $xml);
        }

        $newEDL = new EDL($name, $this, TRUE);

        if( $ref !== null )
            $newEDL->addReference($ref);

        $this->addEDL($newEDL);

        return $newEDL;
    }

    function findOrCreate($name, $ref = null, $nested = TRUE)
    {
        $f = $this->find($name, $ref, $nested);

        if( $f !== null )
            return $f;

        return $this->createEDL($name, $ref);
    }

    function API_createEDL($name, $ref = null)
    {
        $newEDL = $this->createEDL($name, $ref);

        if( !$newEDL->isTmp() )
        {
            $xpath = $this->getXPath();
            $con = findConnectorOrDie($this);
            $element = $newEDL->getXmlText_inline();

            if( $con->isAPI() )
                $con->sendSetRequest($xpath, $element);
        }

        return $newEDL;
    }


    /**
     * @param EDL $edl
     *
     * @return bool  True if Zone was found and removed. False if not found.
     */
    public function removeEDL(EDL $edl)
    {
        $ret = $this->remove($edl);

        if( $ret && !$edl->isTmp() && $this->xmlroot !== null )
        {
            if( $this->count() > 0 )
                $this->xmlroot->removeChild($edl->xmlroot);
            else
                DH::clearDomNodeChilds($this->xmlroot);
        }

        return $ret;
    }

    /**
     * @param EDL $edl
     * @return bool
     */
    public function API_removeEDL(EDL $edl)
    {
        $xpath = null;

        if( !$edl->isTmp() )
            $xpath = $edl->getXPath();

        $ret = $this->removeEDL($edl);

        if( $ret && !$edl->isTmp() )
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

        $str = $str . '/external-list';

        return $str;
    }


    private function &getBaseXPath()
    {
        if( $this->owner->isPanorama() )
            $str = '/config/shared';
        elseif( $this->owner->isFirewall() )
        {
            $str = $this->owner->getSharedXPath();
        }
        else
            $str = $this->owner->getXPath();


        return $str;
    }

    public function &getEDLStoreXPath()
    {
        $path = $this->getBaseXPath() . '/external-list';
        return $path;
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
                $this->xmlroot = DH::findFirstElementOrCreate('external-list', $this->owner->xmlroot);
        }

        // ( no node and nothing to write: done - before: clearDomNodeChilds( null ), a TypeError )
        if( $this->xmlroot === null )
            return;

        DH::clearDomNodeChilds($this->xmlroot);
        foreach( $this->o as $o )
        {
            if( !$o->isTmp() )
                $this->xmlroot->appendChild($o->xmlroot);
        }
    }



    /**
     * @return EDL[]
     */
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

            if( isset($current->owner->parentDeviceGroup) && $current->owner->parentDeviceGroup !== null )
                $current = $current->owner->parentDeviceGroup->EDLStore;
            elseif( isset($current->owner->parentContainer) && $current->owner->parentContainer !== null )
                $current = $current->owner->parentContainer->EDLStore;
            elseif( isset($current->owner->owner) && $current->owner->owner !== null && !$current->owner->owner->isFawkes() && !$current->owner->owner->isBuckbeak() )
                $current = $current->owner->owner->EDLStore;
            else
                break;
        }

        return $objects;
    }

    public function storeName()
    {
        return "EDLStore";
    }

}


