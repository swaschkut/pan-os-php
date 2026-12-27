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
 * Class IPsecCryptoProfilStore
 * @property $o IPsecCryptoProfil[]
 * @property PANConf $owner
 */
class IPSecCryptoProfileStore extends ObjStore
{
    public $owner;

    public static $childn = 'IPSecCryptoProfil';

    /** @var IPSecCryptoProfil[] */
    protected $_all = array();

    protected $fastMemToIndex = null;
    protected $fastNameToIndex = null;

    public function __construct($name, $owner)
    {
        $this->name = $name;
        $this->owner = $owner;
        $this->classn = &self::$childn;
    }

    /**
     * @return IPSecCryptoProfil[]
     */
    public function ipsecCryptoProfil()
    {
        return $this->o;
    }

    /**
     * Creates a new IPsecCryptoProfil in this store. It will be placed at the end of the list.
     * @param string $name name of the new IPsecCryptoProfil
     * @return IPSecCryptoProfil
     */
    public function newIPsecCryptoProfil($name)
    {
        $CryptoProfile = new IPSecCryptoProfil($name, $this);
        $xmlElement = DH::importXmlStringOrDie($this->owner->xmlroot->ownerDocument, IPSecCryptoProfil::$templatexml);

        $CryptoProfile->load_from_domxml($xmlElement);

        $CryptoProfile->owner = null;
        $CryptoProfile->setName($name);

        $this->addProfil($CryptoProfile);

        $this->_all[$CryptoProfile->name()] = $CryptoProfile;

        return $CryptoProfile;
    }

    /**
     * @param IPSecCryptoProfil $CryptoProfile
     * @return bool
     */
    public function addProfil($CryptoProfile)
    {
        if( !is_object($CryptoProfile) )
            derr('this function only accepts IPsecCryptoProfile class objects');

        if( $CryptoProfile->owner !== null )
            derr('Trying to add a IPsecCryptoProfile that has a owner already !');


        $ser = panos_object_hash($CryptoProfile);

        if( !isset($this->fastMemToIndex[$ser]) )
        {
            $CryptoProfile->owner = $this;

            if( $this->xmlroot === null )
                $this->createXmlRoot();

            $this->xmlroot->appendChild($CryptoProfile->xmlroot);

            $ret = $this->add($CryptoProfile);

            return TRUE;
        }
        else
            derr('You cannot add a CryptoProfile that is already here :)');

        return FALSE;
    }

    public function createXmlRoot()
    {
        if( $this->xmlroot === null )
        {
            // SCM folder / snippet / device: devices/entry[@name='localhost.localdomain']/network (SCMCommon)
            $xml = SCMCommon::storeNetworkRoot( $this->owner );
            $xml = DH::findFirstElementOrCreate('ike', $xml);
            $xml = DH::findFirstElementOrCreate('crypto-profiles', $xml);

            $this->xmlroot = DH::findFirstElementOrCreate('ipsec-crypto-profiles', $xml);
        }
    }

    /**
     * remove a IPSecCryptoProfil from this store.
     * @param IPSecCryptoProfil
     *
     * @return bool  True if IPSecCryptoProfil was found and removed. False if not found.
     */
    public function removeProfile(IPSecCryptoProfil $object)
    {
        $ret = $this->remove($object);

        if( $ret && $this->xmlroot !== null )
        {
            $this->xmlroot->removeChild($object->xmlroot);
        }

        return $ret;
    }

    /**
     * removeProfile() and the same on the device ( actions delete / delete-force in API mode - before: "Call to
     * undefined method IPSecCryptoProfileStore::API_removeProfile()" )
     * @param IPSecCryptoProfil $object
     * @return bool
     */
    public function API_removeProfile(IPSecCryptoProfil $object)
    {
        // ( the place of the profile, taken before it leaves the configuration )
        $xpath = $object->xmlroot !== null ? DH::elementToPanXPath($object->xmlroot) : null;

        $ret = $this->removeProfile($object);

        if( $ret && $xpath !== null )
        {
            $con = findConnectorOrDie($this);
            if( $con->isAPI() )
                $con->sendDeleteRequest($xpath);
        }

        return $ret;
    }

    /**
     * @param $IPSecCryptoProfileName string
     * @return null|IPsecTunnel
     */
    public function findIpsecCryptoProfil($IPSecCryptoProfileName)
    {
        return $this->findByName($IPSecCryptoProfileName);
    }
} 