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

class ManagedDevice
{
    use ReferenceableObject;
    use PathableName;
    use XmlConvertible;
    use PanSubHelperTrait;

    /** @var  ManagedDeviceStore */
    public $owner;

    # Todo: that does not reflect multi-vsys for managed-device
    public $devicegroup = array();
    public $template;
    public $template_stack;

    /** @var VariableStore|null its override of variables in its template stack (VariableUses::bindPanorama) */
    public $variableStore = null;

    public $deviceContainer;
    public $vsysContainer;


    public $isConnected = false;
    public $mgmtIP;
    public $version;
    public $model;
    public $hostname;

    /**
     * attributes of the entry of a firewall ( mgt-config/devices/entry ): host name, model and PAN-OS version, as Panorama
     * lists the device - the same attributes as a firewall of SCM has ( SCMCommon::setFirewallFacts() ). Nothing else in the
     * configuration of Panorama says them. attribute => field of "show devices"
     */
    const FACT_ATTRIBUTES = array( 'display-name' => 'hostname', SCMCommon::MODEL_ATTRIBUTE => 'model', SCMCommon::SOFTWARE_VERSION_ATTRIBUTE => 'sw-version' );
    /** attribute => property of this class */
    const FACT_PROPERTIES = array( 'display-name' => 'hostname', SCMCommon::MODEL_ATTRIBUTE => 'model', SCMCommon::SOFTWARE_VERSION_ATTRIBUTE => 'version' );

    /** @param array $fw one firewall of PanAPIConnector::panorama_get…FirewallsSerials(): what it does not say stays as it is */
    public static function setFacts( DOMElement $entry, array $fw ): void
    {
        foreach( self::FACT_ATTRIBUTES as $attribute => $field )
            if( is_string( $fw[$field] ?? null ) && trim( $fw[$field] ) !== '' )
                $entry->setAttribute( $attribute, trim( $fw[$field] ) );
    }

    /** setFacts() for every managed firewall of a downloaded configuration of Panorama; @return int firewalls that were found */
    public static function setFactsOfConfig( DOMDocument $config, array $firewalls ): int
    {
        $known = 0;
        foreach( DH::findXPath( '/config/mgt-config/devices/entry', $config ) as $entry )
            if( isset( $firewalls[$entry->getAttribute( 'name' )] ) )
            {
                self::setFacts( $entry, $firewalls[$entry->getAttribute( 'name' )] );
                $known++;
            }
        return $known;
    }

    function __construct($name, $owner )
    {
        $this->owner = $owner;
        $this->name = $name;
    }

    public function load_from_domxml(DOMElement $xml)
    {
        $this->xmlroot = $xml;
        foreach( self::FACT_ATTRIBUTES as $attribute => $field )
            if( $xml->getAttribute( $attribute ) !== '' )
                $this->{ self::FACT_PROPERTIES[$attribute] } = $xml->getAttribute( $attribute );

        if( $this->owner->owner->isFawkes() || $this->owner->owner->isBuckbeak() )
        {
            #DH::DEBUGprintDOMDocument( $xml );

            $tmp = DH::findFirstElement('device-container', $xml);
            if( $tmp != false )
                $this->deviceContainer = $tmp->textContent;

            $deviceOnPrem = $this->owner->owner->findDeviceOnPrem( $this->deviceContainer );
            if( $deviceOnPrem !== null )
            {
                $deviceOnPrem->devices[$this->name()] = $this;
                $this->addReference( $deviceOnPrem );
            }

            $tmp = DH::findFirstElement('vsys', $xml);
            if( $tmp != false )
            {
                $vsysEntry = DH::findFirstElement('entry', $tmp);
                $this->vsysContainer = DH::findAttribute('name', $vsysEntry);

                $tmp = DH::findFirstElement('vsys-container', $vsysEntry);
                if( $tmp != false )
                {
                    if( $tmp->textContent !== $this->deviceContainer )
                        mwarning( "manageddevice: ".$this->name()." has device-container: ".$this->deviceContainer." but vsys-container: ".$tmp->textContent );
                }
            }
        }
    }

    public function addDeviceGroup($devicegroup)
    {
        $this->devicegroup[$devicegroup] = $devicegroup;
    }

    public function addTemplate($template)
    {
        $this->template = $template;
    }

    public function addTemplateStack($template_stack)
    {
        $this->template_stack = $template_stack;
    }

    /** the firewall is no longer in this device group (DeviceGroup::removeDevice) */
    public function removeDeviceGroup($devicegroup)
    {
        unset( $this->devicegroup[$devicegroup] );
    }

    /** the firewall is no longer in this template stack (TemplateStack::removeDevice) */
    public function removeTemplateStack($template_stack)
    {
        if( $this->template_stack === $template_stack )
            $this->template_stack = null;
    }

    public function getDeviceGroup()
    {
        return $this->devicegroup;
    }

    /**
     * TRUE when this firewall is not assigned to any device group
     * @return bool
     */
    public function hasNoDeviceGroup()
    {
        if( empty( $this->devicegroup ) )
            return TRUE;

        foreach( $this->devicegroup as $DG )
            if( $DG === "" )
                return TRUE;

        return FALSE;
    }

    public function getTemplate()
    {
        return $this->template;
    }

    public function getTemplateStack()
    {
        return $this->template_stack;
    }

    public function getDeviceContainer()
    {
        return $this->deviceContainer;
    }

    public function getDeviceVsysContainer()
    {
        return $this->vsysContainer;
    }

    public function isManagedDevice()
    {
        return TRUE;
    }
}