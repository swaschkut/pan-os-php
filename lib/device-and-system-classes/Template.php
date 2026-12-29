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

class Template
{
    use ReferenceableObject;
    use PathableName;
    use PanSubHelperTrait;
    use XmlConvertible;

    /** @var PanoramaConf */
    public $owner;


    /** @var  PANConf */
    public $deviceConfiguration;

    /** @var VariableStore|null the variables defined here (made when they are asked for: VariableUses::placesOf / chainOf / usedAt) */
    public $variableStore = null;

    protected $FirewallsSerials = array();

    /** @var CertificateStore */
    public $certificateStore = null;

    /** @var SSL_TLSServiceProfileStore */
    public $SSL_TLSServiceProfileStore = null;

    /** @var CertificateProfileStore */
    public $certificateProfileStore = null;

    public $debugLoadTime = false;
    /**
     * Template constructor.
     * @param string $name
     * @param PanoramaConf $owner
     */
    public function __construct($name, $owner)
    {
        $this->name = $name;
        $this->owner = $owner;
        $this->deviceConfiguration = new PANConf(null, null, $this);

        $this->certificateStore = new CertificateStore($this);
        $this->certificateStore->setName('certificateStore');

        $this->SSL_TLSServiceProfileStore = new SSL_TLSServiceProfileStore($this);
        $this->SSL_TLSServiceProfileStore->setName('SSL_TLSServiceStore');

        $this->certificateProfileStore = new CertificateProfileStore($this);
        $this->certificateProfileStore->setName('certificateProfileStore');
    }

    public function __destruct()
    {
        $this->cleanupMemory();
    }

    /**
     * Cleans up memory by setting all object references to null.
     * This helps PHP's garbage collector handle circular references.
     */
    public function cleanupMemory()
    {
        // Clear DOM reference
        $this->xmlroot = null;

        // Clear device configuration
        if( isset($this->deviceConfiguration) && method_exists($this->deviceConfiguration, 'cleanupMemory') )
        {
            $this->deviceConfiguration->cleanupMemory();
        }
        $this->deviceConfiguration = null;

        // Clear stores
        $this->certificateStore = null;
        $this->SSL_TLSServiceProfileStore = null;
        $this->certificateProfileStore = null;

        // Clear other references
        $this->owner = null;
    }
    public function load_from_domxml(DOMElement $xml, $debugLoadTime = false)
    {
        $this->debugLoadTime = $debugLoadTime;

        $this->xmlroot = $xml;

        $this->name = DH::findAttribute('name', $xml);
        if( $this->name === FALSE )
            derr("template name not found\n", $xml);

        $tmp = DH::findFirstElementOrCreate('config', $xml);

        $this->deviceConfiguration->load_from_domxml($tmp);

        if( $this->owner->version <= 80 )
        {
            $xml = DH::findFirstElement('devices', $this->xmlroot);
            if( $xml !== false )
            {
                $this->FirewallsSerials = $this->owner->managedFirewallsStore->get_serial_from_xml($xml);
                foreach( $this->FirewallsSerials as $serial )
                {
                    $managedFirewall = $this->owner->managedFirewallsStore->find($serial);
                    if( $managedFirewall !== null )
                    {
                        $managedFirewall->addTemplate($this->name);
                        $managedFirewall->addReference( $this );
                        $this->addReference( $managedFirewall );
                    }

                }
            }
        }

        $shared = DH::findFirstElement('shared', $tmp);
        if( $shared !== false )
        {
            //
            // Extract Certificate objects
            //
            $tmp = DH::findFirstElement('certificate', $shared);
            if( $tmp !== FALSE )
            {
                $this->certificateStore->load_from_domxml($tmp);
            }
            // End of Certificate objects extraction

            //
            // Extract ssl-tls-service-profile objects
            //
            $tmp = DH::findFirstElement('ssl-tls-service-profile', $shared);
            if( $tmp !== FALSE )
            {
                $this->SSL_TLSServiceProfileStore->load_from_domxml($tmp);
            }
            // End of SSL_TLSServiceProfile objects extraction

            //
            // Extract certificate-profile objects
            //
            $tmp = DH::findFirstElement('certificate-profile', $shared);
            if( $tmp !== FALSE )
            {
                $this->certificateProfileStore->load_from_domxml($tmp);
            }
            // End of CertificateProfile objects extraction
        }

        // certificate profiles of the vsys were loaded before the shared level: resolve their CA certificates again
        // (vsys -> shared -> templates of a stack, see PH::templateScopeLevels())
        if( $this->deviceConfiguration !== null )
            foreach( $this->deviceConfiguration->getVirtualSystems() as $vsys )
                if( isset($vsys->certificateProfileStore) && $vsys->certificateProfileStore !== null )
                    foreach( $vsys->certificateProfileStore->getAll() as $certificateProfile )
                        $certificateProfile->resolveCACertificates();

        // who uses the certificates / certificate profiles (SSL/TLS service profiles, GlobalProtect, IKE, …)
        CertificateUsage::link( $this );
    }

    public function name()
    {
        return $this->name;
    }

    //Todo: setName();
    //Problem is that this Template part is never used and can not written in XML yet, how to continue????
    //or can it????
    public function setName($newName)
    {
        $this->xmlroot->setAttribute('name', $newName);

        $this->name = $newName;
    }

    public function &getXPath()
    {
        $str = "/config/devices/entry[@name='localhost.localdomain']/template/entry[@name='" . $this->name . "']";

        return $str;
    }

    public function isTemplate()
    {
        return TRUE;
    }

    /**
     * The firewalls this template reaches: those of every template stack that holds it.
     * @return ManagedDevice[]  serial => ManagedDevice
     */
    public function managedDevices()
    {
        $devices = array();
        foreach( $this->getReferences() as $ref )
            if( get_class( $ref ) == "TemplateStack" )
                $devices += $ref->managedDevices();
        return $devices;
    }



    public function load_from_templateXml()
    {
        if( $this->owner === null )
            derr('cannot be used if owner === null');

        $fragment = $this->owner->xmlroot->ownerDocument->createDocumentFragment();

        if( !$fragment->appendXML(self::$templatexml) )
            derr('error occured while loading TEMPLATE template xml');

        $element = $this->owner->templateroot->appendChild($fragment);

        $this->load_from_domxml($element);
    }

    public function createVsys( $vsysName )
    {
        #<config><devices><entry name="localhost.localdomain"><vsys><entry name="vsys3">
        $settings_node = DH::findFirstElement('settings', $this->xmlroot);
        if($settings_node === FALSE)
        {
            $settings_node = DH::findFirstElementOrCreate('settings', $this->xmlroot);
            $default_node = DH::findFirstElementOrCreate('default-vsys', $settings_node);
            $default_node->textContent = $vsysName;
        }

        $config_node = DH::findFirstElementOrCreate('config', $this->xmlroot);
        $devices_node = DH::findFirstElementOrCreate('devices', $config_node);
        $entry_node = DH::findFirstElementByNameAttrOrCreate("entry","localhost.localdomain", $devices_node, $this->xmlroot->ownerDocument);
        $vsys_node = DH::findFirstElementOrCreate('vsys', $entry_node);
        $vsysName_node = DH::findFirstElementByNameAttrOrCreate("entry", $vsysName, $vsys_node, $this->xmlroot->ownerDocument);

    }

    public static $templatexml = '<entry name="**Need a Name**">
                                        <settings><default-vsys>vsys1</default-vsys></settings>
                                        <config><devices>
                                            <entry name="localhost.localdomain"><vsys><entry name="vsys1"/></vsys></entry>
                                        </devices></config>
									</entry>';

    public static $templateVSYSxml = '<entry name="**Need a Name**"/>';


}

