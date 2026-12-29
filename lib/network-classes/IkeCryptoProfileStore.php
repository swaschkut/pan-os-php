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
 * Class IkeCryptoProfilStore
 * @property $o IkeCryptoProfil[]
 * @property PANConf $owner
 */
class IkeCryptoProfileStore extends ObjStore
{
    public $owner;

    public static $childn = 'IkeCryptoProfil';

    protected $fastMemToIndex = null;
    protected $fastNameToIndex = null;

    public function __construct($name, $owner)
    {
        $this->name = $name;
        $this->owner = $owner;
        $this->classn = &self::$childn;
    }

    /**
     * @return IkeCryptoProfil[]
     */
    public function ikeCryptoProfil()
    {
        return $this->o;
    }


    /**
     * Creates a new IkeCryptoProfil in this store. It will be placed at the end of the list.
     * @param string $name name of the new IkeCryptoProfil
     * @return IkeCryptoProfil
     */
    public function newIkeCryptoProfil($name)
    {
        $CryptoProfile = new IkeCryptoProfil($name, $this);
        $xmlElement = DH::importXmlStringOrDie($this->owner->xmlroot->ownerDocument, IkeCryptoProfil::$templatexml);

        $CryptoProfile->load_from_domxml($xmlElement);

        $CryptoProfile->owner = null;
        $CryptoProfile->setName($name);

        $this->addProfil($CryptoProfile);

        return $CryptoProfile;
    }


    /**
     * @param IkeCryptoProfil $CryptoProfile
     * @return bool
     */
    public function addProfil($CryptoProfile)
    {
        if( !is_object($CryptoProfile) )
            derr('this function only accepts IKEGateway class objects');

        if( $CryptoProfile->owner !== null )
            derr('Trying to add a gateway that has a owner already !');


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
            derr('You cannot add a Gateway that is already here :)');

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

            $this->xmlroot = DH::findFirstElementOrCreate('ike-crypto-profiles', $xml);
        }
    }

    /**
     * remove a IkeCryptoProfil from this store.
     * @param IkeCryptoProfil
     *
     * @return bool  True if IPsecCryptoProfile was found and removed. False if not found.
     */
    public function removeProfile(IkeCryptoProfil $object)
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
     * undefined method IkeCryptoProfileStore::API_removeProfile()" )
     * @param IkeCryptoProfil $object
     * @return bool
     */
    public function API_removeProfile(IkeCryptoProfil $object)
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
     * @param $IKeCryptoProfileName string
     * @return null|IKECryptoProfil
     */
    public function findIKECryptoProfil($IKECryptoProfileName)
    {
        return $this->findByName($IKECryptoProfileName);
    }

}
