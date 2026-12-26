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

class TemplateStack
{
    use ReferenceableObject;
    use PathableName;
    use PanSubHelperTrait;
    use XmlConvertible;

    /** @var PanoramaConf */
    public $owner;

    /** @var  array */
    public $templates = array();

    protected $templateRoot = null;

    /** @var DOMElement */
    public $devicesRoot;
    public $userGroupSourceRoot;

    public $xmlroot = null;

    /** @var VariableStore|null the variables defined here (made when they are asked for: VariableUses::placesOf / chainOf / usedAt) */
    public $variableStore = null;

    public $FirewallsSerials = array();

    /** @var CertificateStore */
    public $certificateStore = null;

    /** @var CertificateProfileStore */
    public $certificateProfileStore = null;

    /** @var SSL_TLSServiceProfileStore */
    public $SSL_TLSServiceProfileStore = null;

    /** @var  PANConf */
    public $deviceConfiguration;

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

        $this->certificateProfileStore = new CertificateProfileStore($this);
        $this->certificateProfileStore->setName('certificateProfileStore');

        $this->SSL_TLSServiceProfileStore = new SSL_TLSServiceProfileStore($this);
        $this->SSL_TLSServiceProfileStore->setName('SSL_TLSServiceProfileStore');
    }

    public function load_from_domxml(DOMElement $xml)
    {
        $this->xmlroot = $xml;

        $this->name = DH::findAttribute('name', $xml);
        if( $this->name === FALSE )
            derr("templatestack name not found\n", $xml);

        #print "template-stack: ".$this->name."\n";
        $this->templateRoot = DH::findFirstElement('templates', $xml);

        if( $this->templateRoot !== FALSE )
        {
            foreach( $this->templateRoot->childNodes as $node )
            {
                if( $node->nodeType != XML_ELEMENT_NODE ) continue;

                $ldv = $node->textContent;

                $template = $this->owner->findTemplate( $ldv );
                if( $template === null )
                {
                    // a member that is no template of this configuration ( a partial or broken configuration )
                    mwarning("template stack '" . $this->name() . "': its template '" . $ldv . "' is not found - ignored", $node, FALSE);
                    continue;
                }
                $this->templates[] = $template;

                $template->addReference( $this );
            }
        }

        $this->devicesRoot = DH::findFirstElement('devices', $xml);
        if( $this->devicesRoot !== false )
        {
            $this->FirewallsSerials = $this->owner->managedFirewallsStore->get_serial_from_xml($this->devicesRoot, TRUE);
            #$this->FirewallsSerials = $this->owner->managedFirewallsStore->get_serial_from_xml($tmp);
            foreach( $this->FirewallsSerials as $serial => $managedFirewall )
            {
                if( $managedFirewall !== null )
                {
                    $managedFirewall->addTemplateStack($this->name);
                    $managedFirewall->addReference( $this );
                    $this->addReference( $managedFirewall );
                }
            }
        }

        $this->userGroupSourceRoot = DH::findFirstElement('user-group-source', $xml);
        if( $this->userGroupSourceRoot !== false )
        {
            $master_devide_node = DH::findFirstElement('master-device', $this->userGroupSourceRoot);
            if( $master_devide_node !== FALSE )
            {
                $device_node = DH::findFirstElement('device', $master_devide_node);
                if( $device_node !== FALSE )
                {
                    $serial = $device_node->textContent;
                    //Todo: is there a need to set a references??? already done above
                }
            }
        }

        //Todo: how common it is to have device config inside templateStack???
        $tmp = DH::findFirstElement('config', $xml);

        if( $tmp !== false )
        {
            $this->deviceConfiguration->load_from_domxml($tmp);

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
                // Extract certificate-profile objects
                //
                $tmp = DH::findFirstElement('certificate-profile', $shared);
                if( $tmp !== FALSE )
                {
                    $this->certificateProfileStore->load_from_domxml($tmp);
                }
                // End of CertificateProfile objects extraction

                //
                // Extract ssl-tls-service-profile objects (template stack, shared level)
                //
                $tmp = DH::findFirstElement('ssl-tls-service-profile', $shared);
                if( $tmp !== FALSE )
                {
                    $this->SSL_TLSServiceProfileStore->load_from_domxml($tmp);
                }
                // End of SSL_TLSServiceProfile objects extraction
            }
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

    public function setName($newName)
    {
        $this->xmlroot->setAttribute('name', $newName);

        $this->name = $newName;
    }

    public function isTemplateStack()
    {
        return TRUE;
    }

    /**
     * The firewalls this template stack is pushed to.
     * @return ManagedDevice[]  serial => ManagedDevice
     */
    public function managedDevices()
    {
        $devices = array();
        foreach( $this->getReferences() as $ref )
            if( get_class( $ref ) == "ManagedDevice" )
                $devices[$ref->name()] = $ref;
        return $devices;
    }

    /**
     * Add a member to this group, it must be passed as an object
     * @param Template $newObject Object to be added
     * @param bool $rewriteXml
     * @return bool
     */
    public function addTemplate($newObject, $position, $rewriteXml = TRUE)
    {
        if( !is_object($newObject) )
            derr("Only objects can be passed to this function");

        if( get_class( $newObject ) !== "Template" )
        {
            mwarning("only objects of class Template can be added to a Template-Stack!");
            return FALSE;
        }

        if( $position !== 'bottom' )
        {
            mwarning("Template position only bottom is supported right now!");
            return null;
        }


        if( !in_array($newObject, $this->templates, TRUE) )
        {
            $this->templates[] = $newObject;
            $newObject->addReference($this);
            if( $rewriteXml && $this->owner !== null )
            {
                // a stack without <templates> yet
                if( !$this->templateRoot instanceof DOMElement )
                    $this->templateRoot = DH::findFirstElementOrCreate( 'templates', $this->xmlroot );
                DH::createElement($this->templateRoot, 'member', $newObject->name());
            }

            return TRUE;
        }

        return FALSE;
    }

    /**
     * Add a member to this group, it must be passed as an object
     * @param Template $newObject Object to be added
     * @return bool
     */
    /**
     * a template out of this stack (<templates><member>); the template no longer references the stack
     * @param Template $template
     * @return bool TRUE when it was in the stack
     */
    public function removeTemplate( $template, $rewriteXml = TRUE )
    {
        $pos = array_search( $template, $this->templates, TRUE );
        if( $pos === FALSE )
            return FALSE;
        unset( $this->templates[$pos] );
        $this->templates = array_values( $this->templates );
        $template->removeReference( $this );
        if( $rewriteXml && $this->templateRoot instanceof DOMElement )
            foreach( iterator_to_array( $this->templateRoot->childNodes ) as $node )
                if( $node instanceof DOMElement && $node->textContent === $template->name() )
                    $this->templateRoot->removeChild( $node );
        return TRUE;
    }

    public function API_removeTemplate( $template )
    {
        $ret = $this->removeTemplate( $template );
        if( $ret )
        {
            $con = findConnector( $this );
            if( $con->isAPI() )
                $con->sendDeleteRequest( $this->getXPath() . "/templates/member[text()='" . $template->name() . "']" );
        }
        return $ret;
    }

    public function API_addTemplate($newObject, $position)
    {
        $ret = $this->addTemplate($newObject, $position);

        if( $ret )
        {
            $con = findConnector($this);
            $xpath = $this->getXPath();
            if( $con->isAPI() )
                $con->sendSetRequest($xpath."/templates", "<member>".PH::panosphp_htmlspecialchars($newObject->name() )."</member>");
        }

        return $ret;
    }

    public function &getXPath()
    {
        $str = "/config/devices/entry[@name='localhost.localdomain']/template-stack/entry[@name='" . $this->name . "']";

        return $str;
    }

    public function load_from_templatestackXml()
    {
        if( $this->owner === null )
            derr('cannot be used if owner === null');

        $fragment = $this->owner->xmlroot->ownerDocument->createDocumentFragment();

        if( !$fragment->appendXML(self::$templatestackxml) )
            derr('error occured while loading TEMPLATE-STACK template xml');

        $element = $this->owner->templatestackroot->appendChild($fragment);

        $this->load_from_domxml($element);
    }

    /*
    public static $templatestackxml = '<entry name="**Need a Name**">
                                        <user-group-source><master-device/></user-group-source>
                                        <settings/>
                                        <devices/>
									</entry>';
    */

    public static $templatestackxml = '<entry name="**Need a Name**">
                                        <devices/>
									</entry>';

    /**
     * a firewall (serial) into this template stack: <devices><entry name="serial"/>; FirewallsSerials holds the
     * firewall (ManagedDevice, as when the configuration is loaded) and the firewall knows its stack. Before: an array
     * instead of the firewall (display of the stack: fatal error), no <devices> - fatal error, the entry added twice.
     */
    public function addDevice( $serial, $vsys = "vsys1" )
    {
        if( !$this->devicesRoot instanceof DOMElement )
            $this->devicesRoot = DH::findFirstElementOrCreate( 'devices', $this->xmlroot );
        $found = FALSE;
        foreach( $this->devicesRoot->childNodes as $node )
            if( $node instanceof DOMElement && $node->getAttribute( 'name' ) === (string)$serial )
                $found = TRUE;
        if( !$found )
        {
            $entry = $this->xmlroot->ownerDocument->createElement( 'entry' );
            $entry->setAttribute( 'name', (string)$serial );
            $this->devicesRoot->appendChild( $entry );
        }

        $managedFirewall = $this->owner->managedFirewallsStore->find( $serial );
        $this->FirewallsSerials[$serial] = $managedFirewall;
        if( $managedFirewall !== null )
        {
            $managedFirewall->addTemplateStack( $this->name );
            $managedFirewall->addReference( $this );
            $this->addReference( $managedFirewall );
        }
    }


    public function removeDevice( $serial, $debug = false )
    {
        if( array_key_exists( $serial, $this->FirewallsSerials ) )
        {
            $managedFirewall = $this->FirewallsSerials[$serial];
            unset( $this->FirewallsSerials[$serial] );
            // the firewall: no longer in this stack
            if( is_object( $managedFirewall ) )
            {
                $managedFirewall->removeTemplateStack( $this->name );
                $managedFirewall->removeReference( $this );
                $this->removeReference( $managedFirewall );
            }

            $user_group_source_node = DH::findFirstElement("user-group-source", $this->xmlroot);
            if( $user_group_source_node !== false )
            {
                if( $debug )
                    DH::DEBUGprintDOMDocument($user_group_source_node);
                $master_device_node = DH::findFirstElement("master-device", $user_group_source_node);
                if($master_device_node !== false)
                {
                    $device_node = DH::findFirstElement("device", $master_device_node);
                    if($device_node->textContent == $serial)
                        DH::removeChild( $user_group_source_node, $master_device_node );
                }
            }

            if( $this->devicesRoot !== FALSE )
            {
                foreach( $this->devicesRoot->childNodes as $device )
                {
                    if( $device->nodeType != 1 ) continue;
                    $devname = DH::findAttribute('name', $device);

                    if( $devname === $serial )
                    {
                        if( count($this->FirewallsSerials) > 0 )
                            DH::removeChild( $this->devicesRoot, $device );
                        else
                            DH::clearDomNodeChilds($this->devicesRoot);
                        return true;
                    }
                }
            }
        }

        return null;
    }

    public function removeDeviceAny( )
    {
        foreach( $this->FirewallsSerials as $managedFirewall )
            if( is_object( $managedFirewall ) )
            {
                $managedFirewall->removeTemplateStack( $this->name );
                $managedFirewall->removeReference( $this );
                $this->removeReference( $managedFirewall );
            }
        $this->FirewallsSerials = array();

        if( $this->devicesRoot !== FALSE )
            $this->devicesRoot->parentNode->removeChild( $this->devicesRoot );

        return null;
    }

}

