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

class ObjStore
{

    /**
     * store of a SCM snippet / container by the store property name; network stores (zone protection profiles,
     * interface management profiles ...) live below ->network with a lower case first letter
     */
    static public function scmStoreOf( $sub, $storeType )
    {
        if( isset($sub->$storeType) )
            return $sub->$storeType;
        $net = lcfirst($storeType);
        if( isset($sub->network) && is_object($sub->network) && isset($sub->network->$net) )
            return $sub->network->$net;
        return null;
    }

    use PathableName;
    use XmlConvertible;


    public $owner = null;
    public $name = '';

    /** @var null|ReferenceableObject[] */
    public $o = array();

    /** @var null|ReferenceableObject[] */
    protected $nameIndex = array();

    protected $classn = null;

    protected $skipEmptyXmlObjects = FALSE;

    public $type = 'tmp';

    public function count()
    {
        return count($this->o);
    }

    public function countUnused()
    {
        $count = 0;
        foreach( $this->o as $o )
        {
            if( $o->countReferences() == 0 )
                $count++;
        }

        return $count;
    }

    public function setName($newname)
    {
        $this->name = $newname;
    }

    public function name()
    {
        return $this->name;
    }

    //Todo: check if $nested = false; must be set
    #NEW - protected function findByName($name, $ref = null, $nested = FALSE)
    protected function findByName($name, $ref = null, $nested = TRUE)
    {
        if($name == null)
            return null;

        if( isset($this->nameIndex[$name]) )
        {
            $o = $this->nameIndex[$name];
            if( $ref !== null )
                $o->addReference($ref);
            return $o;
        }

        if( get_class( $this ) == "EthernetIfStore" || get_class( $this ) == "AggregateEthernetIfStore" || get_class( $this ) == "VirtuelWireStore" )
            return null;


        if( $nested )
        {
            if( get_class($this->owner) == "Container"
                || get_class($this->owner) == "DeviceOnPrem"
                || get_class($this->owner) == "DeviceCloud"
                || get_class($this->owner) == "Snippet" )
            {
                $storeType = get_class($this);
                if( $storeType == "SecurityProfileGroupStore" )
                    $storeType = "securityProfileGroupStore";
                elseif( $storeType == "AppStore" )
                    $storeType = "appStore";
                elseif( $storeType == "ZoneStore" )
                    $storeType = "zoneStore";
                elseif( $storeType == "TagStore" )
                    $storeType = "tagStore";
                elseif( $storeType == "ServiceStore" )
                    $storeType = "serviceStore";
                elseif( $storeType == "ScheduleStore" )
                    $storeType = "scheduleStore";

                if( get_class($this->owner) !== "Snippet" )
                {
                    $attachedSnippets = $this->owner->getAttachedSnippets();
                    if (count($attachedSnippets) > 0)
                    {
                        foreach ($attachedSnippets as $snippet)
                        {
                            $snippetStore = self::scmStoreOf( $snippet, $storeType );
                            if( $snippetStore === null )
                            {
                                PH::print_stdout( "STORE: ".$storeType." NOT set");
                                continue;
                            }

                            $f = $snippetStore->findbyName($name, $ref, false);
                            if ($f !== null)
                                return $f;
                        }
                    }
                }
                else
                {
                    $f = null;
                    $snippet = $this->owner->owner->findSnippet("predefined-snippet");
                    if( $snippet !== null && $snippet !== $this->owner && self::scmStoreOf($snippet, $storeType) !== null )
                    {
                        $f = self::scmStoreOf($snippet, $storeType)->findbyName($name, $ref, false);
                        if( $f !== null )
                            return $f;
                    }
                }
            }

            if( isset($this->parentCentralStore) && $this->parentCentralStore !== null )
            {
                $f = $this->parentCentralStore->findbyName($name, $ref, $nested);
                if( $f !== null )
                    return $f;
            }
        }

        return null;
    }

    public function find($name, $ref = null, $nested = TRUE )
    {
        $f = $this->findByName( $name, null, $nested );

        if( $f !== null )
            return $f;

        return null;
    }

    /**
     * true when this store holds an object of that name - hasZoneNamed(), hasCertificateNamed(), … of the stores call it
     * (they called a method no store had: "Call to undefined method ZoneStore::has()")
     * @param object|string $obj an object (its name is taken) or a name
     */
    public function has($obj, $caseSensitive = TRUE)
    {
        $name = is_object($obj) ? (string)$obj->name() : (string)$obj;
        if( $caseSensitive && isset($this->nameIndex[$name]) )
            return TRUE;
        foreach( $this->o as $o )
        {
            if( !is_object($o) || !method_exists($o, 'name') )
                continue;
            if( $caseSensitive ? $o->name() === $name : strtolower((string)$o->name()) === strtolower($name) )
                return TRUE;
        }
        return FALSE;
    }

    /**
     * Returns 'true' if this object is in the store
     *
     */
    public function inStore($Obj)
    {
        if( in_array($Obj, $this->o, TRUE) )
        {
            return TRUE;
        }

        return FALSE;
    }


    /**
     * search for object with its name and returns it. If it doesn't exist, create it and return it.
     *
     */
    public function findOrCreate($name, $ref = null)
    {
        $f = $this->findByName($name, $ref);

        if( $f !== null )
            return $f;

        $f = $this->createTmp($name, $ref);

        return $f;
    }

    function createTmp($name, $ref = null)
    {

        $f = new $this->classn($name, $this);
        /** @var ReferenceableObject $f */

        $this->o[] = $f;
        $this->nameIndex[$name] = $f;
        $f->type = 'tmp';
        $f->addReference($ref);

        return $f;
    }


    /**
     *
     *
     */
    public function display($indentSpace = 0)
    {

        $indent = str_repeat(' ', $indentSpace);

        $c = count($this->o);
        $k = array_keys($this->o);

        PH::print_stdout( "$indent" );
        PH::print_stdout( "Displaying the $c " . $this->classn . "(s) in " . $this->toString() );

        for( $i = 0; $i < $c; $i++ )
        {
            PH::print_stdout( $indent . $this->o[$k[$i]]->name() );
        }
    }

    /**
     * @param ReferenceableObject $h
     * @param string $oldName
     * @throws Exception
     */
    public function referencedObjectRenamed($h, $oldName)
    {
        if( isset($this->nameIndex[$h->name()]) )
        {
            derr("an object with this name already exists in this store");
        }

        if( $oldName !== null && isset($this->nameIndex[$oldName]) )
        {
            $o = $this->nameIndex[$oldName];
            if( $o === $h )
            {
                unset($this->nameIndex[$oldName]);
                $this->nameIndex[$h->name()] = $h;
            }
            else
                mwarning("tried to broadcast name change to a Store that doesnt own this object");
        }
        else
        {
            #mwarning("object with name '{$oldName}' was not part of this store/index");
        }

    }


    /**
     * @param ReferenceableObject $Obj
     * @return bool
     * @ignore
     */
    protected function add($Obj)
    {
        if( !in_array($Obj, $this->o, TRUE) )
        {
            $this->o[] = $Obj;
            $this->nameIndex[$Obj->name()] = $Obj;
            $Obj->owner = $this;

            return TRUE;
        }

        return FALSE;
    }

    protected function removeAll()
    {
        foreach( $this->o as $o )
        {
            $o->owner = null;
        }

        $this->o = array();
        $this->nameIndex = array();
    }

    /**
     * @param ReferenceableObject $Obj
     * @return bool
     */
    protected function remove($Obj)
    {
        $pos = array_search($Obj, $this->o, TRUE);
        if( $pos !== FALSE )
        {
            unset($this->o[$pos]);
            unset($this->nameIndex[$Obj->name()]);
            $Obj->owner = null;

            return TRUE;
        }

        return FALSE;
    }

    /**
     * Returns an array with all objects in store
     * @return array
     */
    public function getAll()
    {
        return $this->o;
    }


    public function rewriteXML()
    {
        if( $this->xmlroot !== null )
        {
            DH::clearDomNodeChilds($this->xmlroot);
            foreach( $this->o as $o )
            {
                $this->xmlroot->appendChild($o->xmlroot);
            }
        }
    }


    /**
     * should only be called from a store constructor
     * @ignore
     */
    public function load_from_domxml(DOMElement $xml)
    {
        $this->xmlroot = $xml;

        foreach( $this->xmlroot->childNodes as $node )
        {
            if( $node->nodeType != XML_ELEMENT_NODE )
                continue;

            /** @var DOMElement $node */

            if( $this->skipEmptyXmlObjects && !$node->hasChildNodes() )
            {
                mwarning('XML element had no child, it was skipped', $node);
                continue;
            }


            $newObj = new $this->classn('**tmp**', $this);
            $newObj->load_from_domxml($node);


            $this->o[] = $newObj;
            $this->nameIndex[$newObj->name()] = $newObj;
        }
    }

    /**
     * the name of this store at its owner ("zoneStore", "securityProfileGroupStore", …): the property of the owner
     * that holds it. resultingObjectSet() asks every store for it and only six store classes had the method ("Call to
     * undefined method SecurityProfileGroupStore::storeName()", e.g. type=securityprofilegroup with
     * loadpanoramapushedconfig)
     */
    public function storeName()
    {
        if( is_object($this->owner) )
            foreach( get_object_vars($this->owner) as $property => $value )
                if( $value === $this )
                    return $property;
        return lcfirst(get_class($this));
    }

    /**
     * Returns an Array with all Address|AddressGroup inside this store
     * @return Tag[]|Schedule[]
     */
    public function &resultingObjectSet()
    {

        $res = array();

        if( isset($this->owner->parentDeviceGroup) )
        {
            $varName = $this->storeName();
            /** @var ServiceStore $var */
            $var = $this->owner->parentDeviceGroup->$varName;
            #$var = $this->owner->parentDeviceGroup->serviceStore;
            $res = $var->resultingObjectSet();
        }
        elseif( $this->owner->isPanorama() )
        {
            $varName = $this->storeName();
            /** @var ServiceStore $var */
            $var = $this->owner->$varName;
            #$var = $this->owner->serviceStore;
            $res = $var->all();
        }

        if( !$this->owner->isPanorama() )
        {
            $varName = $this->storeName();
            if( $varName == "tagStore" )
                $res = array_merge($res, $this->getAll());
            elseif( $varName == "scheduleStore" )
                $res = array_merge($res, $this->getAll());
        }


        return $res;
    }

    /**
     * nestedPointOfView(): a same-name copy $target in the device group of $store has no references of its own;
     * the users of the ancestor copy $source that sit in this device group's ancestor chain reach this device
     * group's firewalls and use $target there (ancestor-objects-take-precedence off: the lowest copy wins).
     * Users in other branches (sibling device groups and their descendants) are not taken over: their firewalls
     * never get $target. With ancestor-objects-take-precedence yes the lowest copy is never used, nothing is taken
     * over. Outside Panorama device groups (SCM containers / snippets) all users are taken over as before.
     */
    public static function adoptNestedReferences( $store, $target, $source )
    {
        $location = isset($store->owner) ? $store->owner : null;

        if( !( $location instanceof DeviceGroup ) )
        {
            foreach( $source->refrules as $ref )
                $target->adoptReference( $ref );
            return;
        }

        $panorama = $location->owner;
        if( is_object($panorama) && method_exists($panorama, 'ancestorObjectsTakePrecedence') && $panorama->ancestorObjectsTakePrecedence() )
            return;

        $chain = array( spl_object_id($panorama) => TRUE );
        for( $dg = $location; $dg !== null; $dg = $dg->parentDeviceGroup )
            $chain[spl_object_id($dg)] = TRUE;

        foreach( $source->refrules as $ref )
        {
            // static method of the trait ReferenceableObject, called through a class that uses it
            $refLocation = Address::findLocationOwner( $ref );
            if( $refLocation === null || isset($chain[spl_object_id($refLocation)]) )
                $target->adoptReference( $ref );
        }
    }

    protected function findParentCentralStore( $storeType )
    {
        $this->parentCentralStore = null;

        if( $this->owner )
        {
            $currentObject = $this;
            while( isset($currentObject->owner) && $currentObject->owner !== null )
            {
                if( isset($currentObject->owner->$storeType) && $currentObject->owner->$storeType !== null )
                {
                    $this->parentCentralStore = $currentObject->owner->$storeType;
                    return;
                }
                $currentObject = $currentObject->owner;
            }
        }
        #mwarning('no parent store found for: '.$storeType.'! :'.get_class($this->owner), null, false);
    }

    protected function setParentCentralStore( $storeType )
    {
        if( isset($this->owner->parentDeviceGroup) && $this->owner->parentDeviceGroup !== null )
            $this->parentCentralStore = $this->owner->parentDeviceGroup->$storeType;

        elseif( isset($this->owner->parentContainer) && $this->owner->parentContainer !== null )
            $this->parentCentralStore = $this->owner->parentContainer->$storeType;

        else
            $this->findParentCentralStore( $storeType );
    }

    protected function findCreateXmlRoot(): DOMNode
    {
        $xml = new DOMNode();
        if ($this->xmlroot === null)
        {
            if ($this->owner->isPanorama())
                $xml = $this->owner->sharedroot;
            elseif ($this->owner->isFirewall())
            {
                /*
                //Todo: multi-vsys => I assume shared!!!!!
                //search vsys1 - if single vsys
                $vsys = $this->owner->findVirtualSystem('vsys1');
                $xml = $vsys->xmlroot;
                */

                // PANConf-owned stores belong to "shared"
                if( isset($this->owner->sharedroot) && $this->owner->sharedroot instanceof DOMElement )
                    $xml = $this->owner->sharedroot;
                else
                {
                    // fallback, e.g. PANConf inside a Template has no sharedroot
                    $vsys = $this->owner->findVirtualSystem('vsys1');
                    $xml = $vsys->xmlroot;
                }
            }
            else
                $xml = $this->owner->xmlroot;
        }
        return $xml;
    }
}

