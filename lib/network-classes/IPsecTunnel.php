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
 * Class IPsecTunnel
 * @property IPsecTunnelStore $owner
 */
class IPsecTunnel
{
    use InterfaceType;
    use XmlConvertible;
    use PathableName;
    use ReferenceableObject;
    use NetworkObjectEdit;

    public $owner;

    /** @var null|string[]|DOMElement */
    public $typeRoot = null;
    /** @var null|string[]|DOMElement */
    public $proxyIdRoot = null;

    /** @var null|string[]|DOMElement */
    public $proxyIdRootv6 = null;

    public $type = 'notfound';

    /** @var null|string[]|DOMElement */
    public $gateway = 'notfound';

    /** @var null|string[]|DOMElement */
    public $protocol = 'notfound';
    /** @var null|string[]|DOMElement */
    public $protocol_local = 'notfound';
    /** @var null|string[]|DOMElement */
    public $protocol_remote = 'notfound';

    public $proxys = array();

    public $proposal = null;
    public $interface = null;
    public $localIP = null;
    public $remoteIP = null;

    public $disabled = "no";

    /**
     * IPsecTunnel constructor.
     * @param string $name
     * @param IPsecTunnelStore $owner
     */
    public function __construct($name, $owner)
    {
        $this->owner = $owner;
        $this->name = $name;
    }

    /**
     * @param DOMElement $xml
     */
    public function load_from_domxml($xml)
    {
        $this->xmlroot = $xml;

        $this->name = DH::findAttribute('name', $xml);
        if( $this->name === FALSE )
            derr("tunnel name not found\n");

        foreach( $xml->childNodes as $node )
        {
            if( $node->nodeType != 1 )
                continue;

            if( $node->nodeName == 'auto-key' )
            {
                $this->type = 'auto-key';
                $this->typeRoot = $node;
                //print "found type auto key\n";

                // now extracts IPSEC tunnel name
                $tmp_gateway = DH::findFirstElement('ike-gateway', $node);
                if( $tmp_gateway !== FALSE )
                {
                    $tmp_gateway_entry = DH::findFirstElement('entry', $tmp_gateway);
                    if( $tmp_gateway_entry !== FALSE )
                    {
                        $this->gateway = DH::findAttribute('name', $tmp_gateway_entry);
                        //it is possible to set no gateway, if flag is disabled in GUI
                        #if( $this->gateway === FALSE )
                        #    mwarning("ike-gateway not found", null, False);

                        // also of a template of the stack / a parent folder or snippet of SCM (PH::networkScope)
                        $tmp_ike_gateway = PH::findInNetworkScope( $this->owner->owner, 'ikeGatewayStore', $this->gateway, 'findIKEGateway' );
                        if( $tmp_ike_gateway != NULL )
                            $tmp_ike_gateway->addReference($this);
                    }
                }



                $tmp_proposal = DH::findFirstElement('ipsec-crypto-profile', $node);
                if( $tmp_proposal != null )
                {
                    $this->proposal = $tmp_proposal->textContent;

                    $tmp_ipsec_profile = PH::findInNetworkScope( $this->owner->owner, 'ipsecCryptoProfileStore', $this->proposal, 'findIpsecCryptoProfil' );
                    if( $tmp_ipsec_profile != NULL )
                        $tmp_ipsec_profile->addReference($this);
                }

                // now extracts ProxyID
                $this->proxyIdRoot = DH::findFirstElement('proxy-id', $node);

                if( $this->proxyIdRoot != null )
                {
                    foreach( $this->proxyIdRoot->childNodes as $proxyNode )
                    {
                        if( $proxyNode->nodeType != 1 )
                            continue;

                        $proxyName = DH::findAttribute('name', $proxyNode);

                        $local = DH::findFirstElement('local', $proxyNode);
                        if( $local !== FALSE )
                            $local = $local->nodeValue;
                        else
                            $local = '0.0.0.0/0';

                        $remote = DH::findFirstElement('remote', $proxyNode);
                        if( $remote !== FALSE )
                            $remote = $remote->nodeValue;
                        else
                            $remote = '0.0.0.0/0';

                        $protocolNode = DH::findFirstElement('protocol', $proxyNode);
                        if( $protocolNode )
                        {
                            $protocol_tcp = DH::findFirstElement('tcp', $protocolNode);
                            $protocol_udp = DH::findFirstElement('udp', $protocolNode);
                            $protocol_number = DH::findFirstElement('number', $protocolNode);
                            $protocol_any = DH::findFirstElement('any', $protocolNode);
                        }
                        else
                        {
                            $protocol_any = FALSE;
                            $protocol_tcp = FALSE;
                            $protocol_udp = FALSE;
                            $protocol_number = FALSE;
                        }


                        $protocol_ports = null;
                        $protocol = "any";
                        $localport = '';
                        $remoteport = '';


                        if( $protocol_tcp !== FALSE )
                        {
                            $protocol = "tcp";
                            $protocol_ports = $protocol_tcp;
                        }
                        elseif( $protocol_udp !== FALSE )
                        {
                            $protocol = "udp";
                            $protocol_ports = $protocol_udp;
                        }
                        elseif( $protocol_number !== FALSE )
                        {
                            $protocol = "number";


                            $localport = $protocol_number->nodeValue;
                            $remoteport = $localport;

                        }
                        elseif( $protocol_any !== FALSE )
                        {
                            $protocol = "any";

                            $localport = '';
                            $remoteport = '';
                        }

                        if( $protocol_ports !== null )
                        {
                            $localport = DH::findFirstElement('local-port', $protocol_ports);
                            if( $localport !== FALSE )
                                $localport = $localport->nodeValue;
                            else
                                $localport = '';

                            $remoteport = DH::findFirstElement('remote-port', $protocol_ports);
                            if( $remoteport !== FALSE )
                                $remoteport = $remoteport->nodeValue;
                            else
                                $remoteport = '';
                        }


                        $protocol_array = array();
                        $protocol_array['type'] = $protocol;
                        $protocol_array['localport'] = $localport;
                        $protocol_array['remoteport'] = $remoteport;


                        $record = array('name' => $proxyName, 'local' => $local, 'remote' => $remote, 'xmlroot' => $proxyNode, 'protocol' => $protocol_array, 'type' => 'IPv4');

                        $this->proxys[] = &$record;
                        unset($record);
                    }
                }
                // now extracts ProxyID for IPv6
                $this->proxyIdRootv6 = DH::findFirstElement('proxy-id-v6', $node);


                if( $this->proxyIdRootv6 != null )
                {
                    foreach( $this->proxyIdRootv6->childNodes as $proxyNode )
                    {
                        if( $proxyNode->nodeType != 1 )
                            continue;

                        $proxyName = DH::findAttribute('name', $proxyNode);

                        $local = DH::findFirstElement('local', $proxyNode);
                        if( $local !== FALSE )
                            $local = $local->nodeValue;
                        else
                            $local = '::';

                        $remote = DH::findFirstElement('remote', $proxyNode);
                        if( $remote !== FALSE )
                            $remote = $remote->nodeValue;
                        else
                            $remote = '::';

                        $protocolNode = DH::findFirstElement('protocol', $proxyNode);
                        if( $protocolNode )
                        {
                            $protocol_tcp = DH::findFirstElement('tcp', $protocolNode);
                            $protocol_udp = DH::findFirstElement('udp', $protocolNode);
                            $protocol_number = DH::findFirstElement('number', $protocolNode);
                            $protocol_any = DH::findFirstElement('any', $protocolNode);
                        }
                        else
                        {
                            $protocolNode = DH::findFirstElementOrCreate('protocol', $proxyNode);
                            $protocol_any = DH::findFirstElementOrCreate('any', $protocolNode);
                            $protocol_tcp = FALSE;
                            $protocol_udp = FALSE;
                            $protocol_number = FALSE;
                        }


                        if( $protocol_tcp !== FALSE )
                        {
                            $protocol = "tcp";
                            $protocol_ports = $protocol_tcp;
                        }
                        elseif( $protocol_udp !== FALSE )
                        {
                            $protocol = "udp";
                            $protocol_ports = $protocol_udp;
                        }
                        elseif( $protocol_number !== FALSE )
                        {
                            $protocol = "number";
                            $protocol_ports = null;

                            $localport = $protocol_number->nodeValue;
                            $remoteport = $localport;

                        }
                        else
                        {
                            // ( <any>, or a <protocol> without one of the known kinds: any )
                            $protocol = "any";
                            $protocol_ports = null;
                            $localport = '';
                            $remoteport = '';
                        }

                        if( $protocol_ports !== null )
                        {
                            $localport = DH::findFirstElement('local-port', $protocol_ports);
                            if( $localport !== FALSE )
                                $localport = $localport->nodeValue;
                            else
                                $localport = '';

                            $remoteport = DH::findFirstElement('remote-port', $protocol_ports);
                            if( $remoteport !== FALSE )
                                $remoteport = $remoteport->nodeValue;
                            else
                                $remoteport = '';
                        }

                        $protocol_array = array();
                        $protocol_array['type'] = $protocol;
                        $protocol_array['localport'] = $localport;
                        $protocol_array['remoteport'] = $remoteport;


                        $record = array('name' => $proxyName, 'local' => $local, 'remote' => $remote, 'xmlroot' => $proxyNode, 'protocol' => $protocol_array, 'type' => 'IPv6');

                        $this->proxys[] = &$record;
                        unset($record);
                    }
                }
            }


            if( $node->nodeName == 'tunnel-interface' )
            {
                $this->interface = $node->textContent;

                $tmp_interface = PH::findInNetworkScope( $this->owner->owner, null, $this->interface, 'findInterface' );
                if( $tmp_interface != NULL )
                    $tmp_interface->addReference($this);
            }

            if( $node->nodeName == 'disabled' )
            {
                $this->disabled = $node->textContent;
            }
        }
    }

    /**
     * line structure: Array('local' => $local->nodeValue, 'remote' => $remote->nodeValue, 'xmlroot' => $proxyNode );
     * @return string[][]
     */
    public function proxyIdList()
    {
        return $this->proxys;
    }

    /**
     * @param string $local
     * @param string $remote
     * @return string[]|null
     */
    public function searchProxyIdLine($local, $remote)
    {
        foreach( $this->proxys as &$proxy )
        {
            if( $proxy['local'] == $local && $proxy['remote'] == $remote )
                return $proxy;
        }

        return null;
    }

    /**
     * @param string $local
     * @param string $remote
     * @return bool
     */
    public function hasProxyId($local, $remote)
    {
        $ret = $this->searchProxyIdLine($local, $remote);

        if( $ret === null )
            return FALSE;

        return TRUE;
    }

    /**
     * @param string $baseName
     * @return string
     */
    public function findAvailableProxyIdName($baseName)
    {
        $tmp_proxy = $this->proxys;
        for( $i = 0; $i < 10000; $i++ )
        {
            $newName = $baseName . $i;

            if( count($tmp_proxy) == 0 )
                return $newName;

            foreach( $tmp_proxy as $id => $proxy )
            {
                if( $proxy['name'] == $newName )
                {
                    unset($tmp_proxy[$id]);
                    break;
                }
            }
        }

        derr("this should never happen");
        return false;
    }


    /**
     * @param string $local
     * @param string $remote
     * @return bool
     */
    function removeProxyId($local, $remote)
    {
        foreach( $this->proxys as $index => &$proxy )
        {
            if( $proxy['local'] == $local && $proxy['remote'] == $remote )
            {
                unset($this->proxys[$index]);
                $this->proxyIdRoot->removeChild($proxy['xmlroot']);
                return TRUE;
            }
        }
        return FALSE;
    }


    /**
     * @param string $local
     * @param string $remote
     * @param null|string $name
     * @return bool
     */
    public function addProxyId($local, $remote, $name = null)
    {
        if( $name === null )
            $name = $this->findAvailableProxyIdName('proxy-');

        foreach( $this->proxys as &$proxy )
        {
            if( $proxy['local'] == $local && $proxy['remote'] == $remote )
                return FALSE;
        }

        $newRoot = DH::createElement($this->proxyIdRoot, 'entry');
        $newRoot->setAttribute('name', $name);

        DH::createElement($newRoot, 'local', $local);
        DH::createElement($newRoot, 'remote', $remote);

        $tmp_protocol = DH::createElement($newRoot, 'protocol');
        DH::createElement($tmp_protocol, 'any');

        $protocol_array = array();
        $protocol_array['type'] = $tmp_protocol->firstChild->nodeName;
        $protocol_array['localport'] = '';
        $protocol_array['remoteport'] = '';


        $record = array('name' => $name, 'local' => $local, 'remote' => $remote, 'xmlroot' => $newRoot, 'protocol' => $protocol_array, 'type' => 'IPv4');

        $this->proxys[] = &$record;
        unset($record);


        return TRUE;
    }

    /**
     * return true if change was successful false if not (duplicate IPsectunnel name?)
     * @param string $name new name for the IPsecTunnel
     * @return bool
     */
    public function setName($name)
    {
        if( $this->name == $name )
            return TRUE;

        if( preg_match('/[^0-9a-zA-Z_\-\s]/', $name) )
        {
            $name = preg_replace('/[^0-9a-zA-Z_\-\s]/', "", $name);
            PH::print_stdout( " *** new name: " . $name );
            #mwarning( 'Name will be replaced with: '.$name."\n" );
        }


        /* TODO: 20180331 finalize needed
        if( isset($this->owner) && $this->owner !== null )
        {
            if( $this->owner->isRuleNameAvailable($name) )
            {
                $oldname = $this->name;
                $this->name = $name;
                $this->owner->ruleWasRenamed($this,$oldname);
            }
            else
                return false;
        }
*/
        if( $this->name != "**temporarynamechangeme**" )
            $this->setRefName($name);

        $this->name = $name;
        $this->xmlroot->setAttribute('name', $name);

        return TRUE;
    }

    public function setIKEGateway($gateway_name)
    {
        if( $this->gateway == $gateway_name )
            return TRUE;

        if( preg_match('/[^0-9a-zA-Z_\-\s]/', $gateway_name) )
        {
            $gateway_name = preg_replace('/[^0-9a-zA-Z_\-\s]/', "", $gateway_name);
            PH::print_stdout(  " *** new Gateway name: " . $gateway_name );
            #mwarning( 'Name will be replaced with: '.$gateway_name."\n" );
        }

        $this->gateway = $gateway_name;

        $tmp_ipsec_entry = DH::findFirstElementOrCreate('auto-key', $this->xmlroot);
        $tmp_gateway = DH::findFirstElementOrCreate('ike-gateway', $tmp_ipsec_entry);
        $tmp_gateway_entry = DH::findFirstElementOrCreate('entry', $tmp_gateway);
        $tmp_gateway_entry->setAttribute('name', $gateway_name);

        return TRUE;
    }

    public function setProposal($proposal)
    {
        if( $this->proposal == $proposal )
            return TRUE;

        if( preg_match('/[^0-9a-zA-Z_\-\s]/', $proposal) )
        {
            $proposal = preg_replace('/[^0-9a-zA-Z_\-\s]/', "", $proposal);
            PH::print_stdout(  " *** new proposal name: " . $proposal );
            mwarning('Name will be replaced with: ' . $proposal);
        }

        $this->proposal = $proposal;

        $tmp_ipsec_entry = DH::findFirstElementOrCreate('auto-key', $this->xmlroot);
        $tmp_gateway = DH::findFirstElementOrCreate('ipsec-crypto-profile', $tmp_ipsec_entry);
        DH::setDomNodeText($tmp_gateway, $proposal);

        return TRUE;
    }

    public function setInterface($interface)
    {
        if( $this->interface == $interface )
            return TRUE;

        $this->interface = $interface;

        $tmp_ipsec_entry = DH::findFirstElementOrCreate('tunnel-interface', $this->xmlroot);
        DH::setDomNodeText($tmp_ipsec_entry, $interface);

        $tmp_interface = $this->owner->owner->network->findInterface($interface);
        $tmp_interface->addReference($this);

        return TRUE;
    }

    public function referencedObjectRenamed($h, $old, $replaceType = 'name')
    {
        // a renamed network object this one names (profile, IKE gateway, virtual router): NetworkObjectEdit
        if( is_object( $h ) && $replaceType == 'name' && method_exists( $this, 'editReferenceRenamed' ) )
            $this->editReferenceRenamed( $h, $old );
        if( is_object($h) )
        {
            if( get_class( $h ) == "Address" )
            {
                //Text replace
                $qualifiedNodeName = '//*[text()="'.$old.'"]';
                $xpathResult = DH::findXPath( $qualifiedNodeName, $this->xmlroot);
                foreach( $xpathResult as $node )
                {
                    if( $replaceType == "name" )
                        $node->textContent = $h->name();
                    elseif( $replaceType == "value" )
                        $node->textContent = $h->value();
                }


                //attribute replace
                $nameattribute = $old;
                $qualifiedNodeName = "entry";
                $nodeList = $this->xmlroot->getElementsByTagName($qualifiedNodeName);
                $nodeArray = iterator_to_array($nodeList);

                $templateEntryArray = array();
                foreach( $nodeArray as $item )
                {
                    if ($nameattribute !== null)
                    {
                        $XMLnameAttribute = DH::findAttribute("name", $item);
                        if ($XMLnameAttribute === FALSE)
                            continue;

                        if ($XMLnameAttribute !== $nameattribute)
                            continue;
                    }
                    if( $replaceType == "name" )
                        $item->setAttribute('name', $h->name());
                    elseif( $replaceType == "value" )
                        $item->setAttribute('name', $h->value());
                }
            }

            return;
        }

        mwarning("object is not part of this Tunnel Interface : {$h->toString()}");
    }

    public function rewriteInterface_XML()
    {
        $tmp_ipsec_entry = DH::findFirstElementOrCreate('tunnel-interface', $this->xmlroot);
        DH::setDomNodeText($tmp_ipsec_entry, $this->interface);
        #DH::createOrResetElement( $this->xmlroot, 'interface', $this->_interface->name());
    }
    public function getInterface()
    {
        return $this->interface;
    }

    public function setDisabled($bool)
    {
        if( $bool )
            $disabled = "yes";
        else
            $disabled = "no";

        if( $this->disabled == $disabled )
            return TRUE;

        $this->disabled = $disabled;

        $tmp_disable_entry = DH::findFirstElementOrCreate('disabled', $this->xmlroot);
        DH::setDomNodeText($tmp_disable_entry, $disabled);

        return TRUE;
    }

    public function getDisabled()
    {
        return $this->disabled;
    }

    // ---- changes of the actions (ipsec-tunnel …-set): XML, object and references together; an invalid value: Exception

    /** the IKE gateway (auto key) - it must exist in the location / its scope */
    public function editIkeGateway( string $gateway ): void
    {
        $gateway = self::editName( $gateway, 'IKE gateway' );
        $new = $this->editLookup( 'ikeGatewayStore', $gateway, 'findIKEGateway' );
        if( $new === null )
            throw new Exception( "IKE gateway '" . $gateway . "' not found in the location of the tunnel or above it" );
        $old = is_string( $this->gateway ) && $this->gateway !== 'notfound' && $this->gateway !== '' ? $this->editLookup( 'ikeGatewayStore', $this->gateway, 'findIKEGateway' ) : null;
        $node = $this->editNode( array( 'auto-key', 'ike-gateway' ) );
        foreach( iterator_to_array( $node->childNodes ) as $c )
            $node->removeChild( $c );
        $e = $node->ownerDocument->createElement( 'entry' );
        $e->setAttribute( 'name', $gateway );
        $node->appendChild( $e );
        $this->gateway = $gateway;
        $this->editSwapReference( $old, $new );
    }

    /** the IPsec crypto profile (auto key) - it must exist in the location / its scope (or be the predefined "default") */
    public function editIpsecCryptoProfile( string $profile ): void
    {
        $profile = self::editName( $profile, 'IPsec crypto profile' );
        $new = $this->editLookup( 'ipsecCryptoProfileStore', $profile, 'findIpsecCryptoProfil' );
        if( $new === null && $profile !== 'default' )
            throw new Exception( "IPsec crypto profile '" . $profile . "' not found in the location of the tunnel or above it" );
        $old = is_string( $this->proposal ) && $this->proposal !== '' ? $this->editLookup( 'ipsecCryptoProfileStore', $this->proposal, 'findIpsecCryptoProfil' ) : null;
        $this->editText( array( 'auto-key', 'ipsec-crypto-profile' ), $profile );
        $this->proposal = $profile;
        $this->editSwapReference( $old, $new );
    }

    /** the tunnel interface; FALSE: no interface of this name in the location / its scope (set all the same - e.g. an SCM variable) */
    public function editTunnelInterface( string $interface ): bool
    {
        $interface = self::editName( $interface, 'tunnel interface' );
        $old = is_string( $this->interface ) && $this->interface !== '' ? $this->editLookup( null, $this->interface, 'findInterface' ) : null;
        $new = $this->editLookup( null, $interface, 'findInterface' );
        $this->editText( array( 'tunnel-interface' ), $interface );
        $this->interface = $interface;
        $this->editSwapReference( $old, $new );
        return $new !== null;
    }

    /** anti-replay, copy-tos, disabled */
    public function editFlag( string $flag, bool $value ): void
    {
        if( !in_array( $flag, array( 'anti-replay', 'copy-tos', 'disabled' ), TRUE ) )
            throw new Exception( "anti-replay, copy-tos or disabled" );
        $this->editText( array( $flag ), self::editYesNo( $value ) );
        if( $flag === 'disabled' )
            $this->disabled = self::editYesNo( $value );
    }

    /** tunnel monitor: on with a destination IP, or off */
    public function editTunnelMonitor( bool $enable, string $destination = '' ): void
    {
        $destination = trim( $destination );
        if( $enable && ( $destination === '' || preg_match( '/[\s<>]/', $destination ) ) )
            throw new Exception( "tunnel monitor: a destination IP" );
        $this->editText( array( 'tunnel-monitor', 'enable' ), self::editYesNo( $enable ) );
        if( $enable )
            $this->editText( array( 'tunnel-monitor', 'destination-ip' ), $destination );
    }

    /** a proxy ID (auto key): name, local, remote (protocol any) */
    public function editProxyIdAdd( string $name, string $local, string $remote ): void
    {
        $name = self::editName( $name, 'proxy ID' );
        foreach( array( 'local' => $local, 'remote' => $remote ) as $k => $v )
            if( trim( $v ) === '' || preg_match( '/[\s<>]/', trim( $v ) ) )
                throw new Exception( "proxy ID " . $k . ": an IP / network" );
        foreach( $this->proxys as $p )
            if( $p['name'] === $name )
                throw new Exception( "proxy ID '" . $name . "' exists" );
        if( $this->proxyIdRoot === null || $this->proxyIdRoot === FALSE )
            $this->proxyIdRoot = $this->editNode( array( 'auto-key', 'proxy-id' ) );
        if( !$this->addProxyId( trim( $local ), trim( $remote ), $name ) )
            throw new Exception( "a proxy ID with local " . $local . " / remote " . $remote . " exists" );
    }

    public function editProxyIdRemove( string $name ): void
    {
        foreach( $this->proxys as $index => $p )
            if( $p['name'] === $name )
            {
                $p['xmlroot']->parentNode->removeChild( $p['xmlroot'] );
                unset( $this->proxys[$index] );
                $this->proxys = array_values( $this->proxys );
                return;
            }
        throw new Exception( "proxy ID '" . $name . "' not found" );
    }

    public function isIPsecTunnelType()
    {
        return TRUE;
    }

    static public $templatexml = '<entry name="**temporarynamechangeme**">
              <auto-key>
                <ike-gateway>
                  <entry name="**temporaryIKEGateway**"/>
                </ike-gateway>
                <ipsec-crypto-profile>default</ipsec-crypto-profile>
                <proxy-id></proxy-id>
              </auto-key>
              <tunnel-monitor>
                <enable>no</enable>
              </tunnel-monitor>
              <tunnel-interface></tunnel-interface>
              <anti-replay>yes</anti-replay>
              <copy-tos>no</copy-tos>
              <disabled>no</disabled>
    </entry>';

}