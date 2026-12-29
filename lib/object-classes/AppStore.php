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

class AppStore extends ObjStore
{
    public $name;

    /** @var array|App[] */
    public $apps = array();

    /** @var array|App[] */
    public $apps_custom = array();

    /** @var array|App[] */
    public $app_filters = array();

    /** @var array|App[] */
    public $app_groups = array();

    public $parentCentralStore = null;

    public static $childn = 'App';

    public $predefinedStore_appid_version = null;

    /** @var null|AppStore */
    public static $predefinedStore = null;

    /** @var DOMElement */
    public $appCustomRoot;

    /** @var DOMElement */
    public $appFilterRoot;

    /** @var DOMElement */
    public $appGroupRoot;


    /**
     * @return AppStore|null
     */
    public static function getPredefinedStore( $owner )
    {
        if( self::$predefinedStore !== null )
            return self::$predefinedStore;

        self::$predefinedStore = new AppStore( $owner );
        self::$predefinedStore->setName('predefined Apps');
        self::$predefinedStore->load_from_predefinedfile();

        return self::$predefinedStore;
    }


    public function __construct($owner)
    {
        $this->classn = &self::$childn;

        $this->owner = $owner;
        #$this->o = &$this->apps;
        $this->o = array();

        $this->setParentCentralStore( 'appStore' );
    }

    /**
     * @param $name string
     * @param $ref
     * @return null|App
     */
    public function find($name, $ref = null, $nested = TRUE )
    {
        $f = $this->findByName($name, $ref, $nested);
        if( $f !== null )
            return $f;

        if( $nested )
        {
            if( get_class($this->owner) == "Container"
                || get_class($this->owner) == "DeviceOnPrem"
                || get_class($this->owner) == "DeviceCloud"
                || get_class($this->owner) == "Snippet" )
            {
                #$storeType = get_class($this);
                $storeType = "appStore";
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

                            $f = $snippet->$storeType->find($name, $ref, false);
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
        }


        return null;
    }

    /**
     * @param $name string
     * @param $ref
     * @return null|App
     */
    public function findorCreate($name, $ref = null, $nested = TRUE)
    {
        #$f = $this->findByName($name, $ref, $nested);
        $f = $this->find($name, $ref, $nested);

        if( $f !== null )
            return $f;

        $f = $this->createTmp($name, $ref);

        return $f;
    }


    /**
     * return an array with all Apps in this store
     *
     */
    public function apps()
    {
        return $this->o;
    }


    /**
     * @return App[]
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
                $current = $current->owner->parentDeviceGroup->appStore;
            elseif( isset($current->owner->parentContainer) && $current->owner->parentContainer !== null )
                $current = $current->owner->parentContainer->appStore;
            elseif( isset($current->owner->owner) && $current->owner->owner !== null && !$current->owner->owner->isFawkes() && !$current->owner->owner->isBuckbeak() )
                $current = $current->owner->owner->appStore;
            else
                break;
        }

        return $objects;
    }

    public function load_from_domxml(DOMElement $xml)
    {
        foreach( $xml->childNodes as $appx )
        {
            if( $appx->nodeType != XML_ELEMENT_NODE )
                continue;

            $appName = DH::findAttribute('name', $appx);
            if( $appName === FALSE )
                derr("app name not found\n");

            $app = new App($appName, $this);
            $app->type = 'predefined';
            $app->xmlroot = $appx;
            $this->add($app);
        }

        foreach( $xml->childNodes as $appx )
        {

            if( $appx->nodeType != XML_ELEMENT_NODE )
                continue;

            $appName = DH::findAttribute('name', $appx);
            if( $appName === FALSE )
                derr("app name not found\n");

            if( !isset($this->nameIndex[$appName]) )
                derr("Inconsistency problem : cannot match an application to its XML", $appx);

            $app = $this->nameIndex[$appName];

            $this->load_predefined_app_details( $app, $appx );
        }
    }

    /**
     * Reads the properties of one predefined application from its XML entry (second pass of load_from_domxml();
     * also used when predefined.xml is streamed entry by entry, see load_from_predefinedfile()).
     */
    /** @ignore used by load_from_predefinedfile() (add() is protected) */
    public function addPredefinedApp( App $app ): void
    {
        $this->add($app);
    }

    public function load_predefined_app_details( App $app, DOMElement $appx ): void
    {
        // the first child element per tag name, indexed in one walk: ~35 properties are read per app and DOM child
        // lists are slow to walk - this is most of the time of loading the predefined apps
        $first = array();
        foreach( $appx->childNodes as $child )
            if( $child->nodeType == XML_ELEMENT_NODE && !isset( $first[$child->nodeName] ) )
                $first[$child->nodeName] = $child;

        #xpath /predefined/default
        $timeoutcur = ( $first['timeout'] ?? FALSE );
        if( $timeoutcur !== FALSE )
        {
            $app->timeout = $timeoutcur->textContent;
        }
        $tcptimeoutcur = ( $first['tcp-timeout'] ?? FALSE );
        if( $tcptimeoutcur !== FALSE )
        {
            $app->tcp_timeout = $tcptimeoutcur->textContent;
        }
        $udptimeoutcur = ( $first['udp-timeout'] ?? FALSE );
        if( $udptimeoutcur !== FALSE )
        {
            $app->udp_timeout = $udptimeoutcur->textContent;
        }
        $tcp_half_timeoutcur = ( $first['tcp-half-closed-timeout'] ?? FALSE );
        if( $tcp_half_timeoutcur !== FALSE )
        {
            $app->tcp_half_closed_timeout = $tcp_half_timeoutcur->textContent;
        }
        $tcp_wait_timeoutcur = ( $first['tcp-time-wait-timeout'] ?? FALSE );
        if( $tcp_wait_timeoutcur !== FALSE )
        {
            $app->tcp_time_wait_timeout = $tcp_wait_timeoutcur->textContent;
        }

        $obsolete = ( $first['obsolete'] ?? FALSE );
        if( $obsolete !== FALSE )
        {
            $app->obsolete = $obsolete->textContent;

            if( $app->obsolete == "yes" )
            {
                //Todo: 20211116 - not all obsolete apps are disabled on applipedia, WHY?
                #$this->remove( $app );
                #continue;
            }
        }


        #xpath /predefined
        $tmp = ( $first['category'] ?? FALSE );
        if( $tmp !== FALSE )
        {
            $app->category = $tmp->textContent;
        }

        $tmp = ( $first['subcategory'] ?? FALSE );
        if( $tmp !== FALSE )
        {
            $app->subCategory = $tmp->textContent;
        }

        $tmp = ( $first['technology'] ?? FALSE );
        if( $tmp !== FALSE )
        {
            $app->technology = $tmp->textContent;
        }


        $tmp = ( $first['tag'] ?? FALSE );
        if( $tmp !== FALSE )
        {
            $tag_array = array();
            foreach( $tmp->childNodes as $tag )
            {
                if( $tag->nodeType != XML_ELEMENT_NODE )
                    continue;

                /** @var  $tag DOMElement */
                $tag_text = str_replace( "[", "", $tag->textContent);
                $tag_text = str_replace( "]", "", $tag_text);

                $tag_array[$tag_text] = $tag_text;
            }
            $app->apptag = $tag_array;
        }

        // <parent-app>writesonic-base</parent-app>
        $tmp = ( $first['parent-app'] ?? FALSE );
        if( $tmp !== FALSE )
            $app->parent_app = $tmp->textContent;

        $tmp = ( $first['evasive-behavior'] ?? FALSE );
        if( $tmp !== FALSE )
        {
            if( $tmp->textContent == 'yes' )
                $app->_characteristics['evasive'] = TRUE;
        }
        $tmp = ( $first['consume-big-bandwidth'] ?? FALSE );
        if( $tmp !== FALSE )
        {
            if( $tmp->textContent == 'yes' )
                $app->_characteristics['excessive-bandwidth'] = TRUE;
        }
        $tmp = ( $first['used-by-malware'] ?? FALSE );
        if( $tmp !== FALSE )
        {
            if( $tmp->textContent == 'yes' )
                $app->_characteristics['used-by-malware'] = TRUE;
        }
        $tmp = ( $first['able-to-transfer-file'] ?? FALSE );
        if( $tmp !== FALSE )
        {
            if( $tmp->textContent == 'yes' )
                $app->_characteristics['transfers-files'] = TRUE;
        }
        $tmp = ( $first['has-known-vulnerability'] ?? FALSE );
        if( $tmp !== FALSE )
        {
            if( $tmp->textContent == 'yes' )
                $app->_characteristics['vulnerabilities'] = TRUE;
        }
        $tmp = ( $first['tunnel-other-application'] ?? FALSE );
        if( $tmp !== FALSE )
        {
            if( $tmp->textContent == 'yes' )
                $app->_characteristics['tunnels-other-apps'] = TRUE;
        }
        $tmp = ( $first['prone-to-misuse'] ?? FALSE );
        if( $tmp !== FALSE )
        {
            if( $tmp->textContent == 'yes' )
                $app->_characteristics['prone-to-misuse'] = TRUE;
        }
        $tmp = ( $first['is-saas'] ?? FALSE );
        if( $tmp !== FALSE )
        {
            if( $tmp->textContent == 'yes' )
                $app->_characteristics['saas'] = TRUE;
        }
        $tmp = ( $first['pervasive-use'] ?? FALSE );
        if( $tmp !== FALSE )
        {
            if( $tmp->textContent == 'yes' )
                $app->_characteristics['widely-used'] = TRUE;
        }


        $tmp = ( $first['risk'] ?? FALSE );
        if( $tmp !== FALSE )
        {
            $app->risk = $tmp->textContent;
        }
        $tmp = ( $first['virusident-ident'] ?? FALSE );
        if( $tmp !== FALSE )
        {
            if( $tmp->textContent == 'yes' )
                $app->virusident = TRUE;
        }
        $tmp = ( $first['filetype-ident'] ?? FALSE );
        if( $tmp !== FALSE )
        {
            if( $tmp->textContent == 'yes' )
                $app->filetypeident = TRUE;
        }
        $tmp = ( $first['file-forward'] ?? FALSE );
        if( $tmp !== FALSE )
        {
            if( $tmp->textContent == 'yes' )
                $app->fileforward = TRUE;
        }


        $cursor = ( $first['use-applications'] ?? FALSE );
        if( $cursor !== FALSE )
        {
            foreach( $cursor->childNodes as $depNode )
            {
                if( $depNode->nodeType != XML_ELEMENT_NODE )
                    continue;

                $depName = $depNode->textContent;
                if( strlen($depName) < 1 )
                    derr("dependency name length is < 0");
                $depApp = $this->findOrCreate($depName);
                $app->explicitUse[] = $depApp;
            }
        }

        $cursor = ( $first['implicit-use-applications'] ?? FALSE );
        if( $cursor !== FALSE )
        {
            foreach( $cursor->childNodes as $depNode )
            {
                if( $depNode->nodeType != XML_ELEMENT_NODE )
                    continue;

                $depName = $depNode->textContent;
                if( strlen($depName) < 1 )
                    derr("dependency name length is < 0");
                $depApp = $this->findOrCreate($depName);
                $app->implicitUse[] = $depApp;
            }
        }

        $cursor = ( $first['tunnel-applications'] ?? FALSE );
        if( $cursor !== FALSE )
        {
            foreach( $cursor->childNodes as $depNode )
            {
                if( $depNode->nodeType != XML_ELEMENT_NODE )
                    continue;

                $depName = $depNode->textContent;
                if( strlen($depName) < 1 )
                    derr("dependency name length is < 0");
                $depApp = $this->findOrCreate($depName);
                $app->tunnelApp[] = $depApp;
            }
        }

        $cursor = ( $first['applicable-decoders'] ?? FALSE );
        if( $cursor !== FALSE )
        {
            foreach( $cursor->childNodes as $depNode )
            {
                if( $depNode->nodeType != XML_ELEMENT_NODE )
                    continue;

                $depName = $depNode->textContent;
                if( strlen($depName) < 1 )
                    derr("dependency name length is < 0");

                $app->decoder[$depName] = $depName;
            }
        }
        $cursor = ( $first['default'] ?? FALSE );
        if( $cursor === FALSE )
            return;

        $protocur = DH::findFirstElement('ident-by-ip-protocol', $cursor);
        if( $protocur !== FALSE )
        {
            $app->proto = $protocur->textContent;
        }

        $icmpcur = DH::findFirstElement('ident-by-icmp-type', $cursor);
        if( $icmpcur !== FALSE )
        {
            $icmptype = DH::findFirstElement('type', $icmpcur);
            if( $icmptype !== FALSE )
            {
                $app->icmpsub = $icmptype->textContent;
            }
            //TODO: <code>0</code>
            $icmpcode = DH::findFirstElement('code', $icmpcur);
            if( $icmpcode !== FALSE )
            {
                $app->icmpcode = $icmpcode->textContent;
            }
        }

        $icmp6cur = DH::findFirstElement('ident-by-icmp6-type', $cursor);
        if( $icmp6cur !== FALSE )
        {
            $icmp6type = DH::findFirstElement('type', $icmp6cur);
            if( $icmp6type !== FALSE )
            {
                $app->icmp6sub = $icmp6type->textContent;
            }
            //TODO: <code>0</code>
            $icmp6code = DH::findFirstElement('code', $icmp6cur);
            if( $icmp6code !== FALSE )
            {
                $app->icmp6code = $icmp6code->textContent;
            }

        }

        $portcur = DH::findFirstElement('port', $cursor);
        if( $portcur !== FALSE )
        {
            foreach( $portcur->childNodes as $portx )
            {
                if( $portx->nodeType != XML_ELEMENT_NODE )
                    continue;

                /** @var  $portx DOMElement */

                $ex = explode('/', $portx->textContent);

                if( count($ex) != 2 )
                    derr('unsupported port description: ' . $portx->textContent);

                if( $ex[0] == 'tcp' )
                {
                    $exports = explode(',', $ex[1]);
                    $ports = array();

                    if( count($exports) < 1 )
                        derr('unsupported port description: ' . $portx->textContent);

                    foreach( $exports as &$sport )
                    {
                        if( $sport == 'dynamic' )
                        {
                            $ports[] = array(0 => 'dynamic');
                            continue;
                        }
                        $tmpex = explode('-', $sport);
                        if( count($tmpex) < 2 )
                        {
                            $ports[] = array(0 => 'single', 1 => $sport);
                            continue;
                        }

                        $ports[] = array(0 => 'range', 1 => $tmpex[0], 2 => $tmpex[1]);

                    }
                    //print_r($ports);

                    if( $app->tcp === null )
                        $app->tcp = $ports;
                    else
                        $app->tcp = array_merge($app->tcp, $ports);
                }
                elseif( $ex[0] == 'udp' )
                {
                    $exports = explode(',', $ex[1]);
                    $ports = array();

                    if( count($exports) < 1 )
                        derr('unsupported port description: ' . $portx->textContent);

                    foreach( $exports as &$sport )
                    {
                        if( $sport == 'dynamic' )
                        {
                            $ports[] = array(0 => 'dynamic');
                            continue;
                        }
                        $tmpex = explode('-', $sport);
                        if( count($tmpex) < 2 )
                        {
                            $ports[] = array(0 => 'single', 1 => $sport);
                            continue;
                        }

                        $ports[] = array(0 => 'range', 1 => $tmpex[0], 2 => $tmpex[1]);

                    }
                    //print_r($ports);

                    if( $app->udp === null )
                        $app->udp = $ports;
                    else
                        $app->udp = array_merge($app->udp, $ports);
                }
                elseif( $ex[0] == 'icmp' )
                {
                    $app->icmp = $ex[1];
                }
                elseif( $ex[0] == 'icmp6' )
                {
                    $app->icmp6 = $ex[1];
                }
                else
                    derr('unsupported port description: ' . $portx->textContent);
            }
        }

        $ext_portcur = DH::findFirstElement('extended-port', $cursor);
        if( $ext_portcur !== FALSE )
        {
            foreach( $ext_portcur->childNodes as $portx )
            {
                $port_secure = FALSE;

                if( $portx->nodeType != XML_ELEMENT_NODE )
                    continue;

                /** @var  $portx DOMElement */

                $ex = explode('/', $portx->textContent);

                if( count($ex) == 3 )
                {
                    $port_secure = TRUE;
                    unset($ex[2]);
                }
                else
                {
                    //not interested in the same ports as under <ports>
                    continue;
                }

                if( count($ex) != 2 )
                    derr('unsupported port description: ' . $portx->textContent);

                if( $ex[0] == 'tcp' )
                {
                    $exports = explode(',', $ex[1]);
                    $ports = array();

                    if( count($exports) < 1 )
                        derr('unsupported port description: ' . $portx->textContent);

                    foreach( $exports as &$sport )
                    {
                        if( $sport == 'dynamic' )
                        {
                            $ports[] = array(0 => 'dynamic');
                            continue;
                        }
                        $tmpex = explode('-', $sport);
                        if( count($tmpex) < 2 )
                        {
                            $ports[] = array(0 => 'single', 1 => $sport);
                            continue;
                        }

                        $ports[] = array(0 => 'range', 1 => $tmpex[0], 2 => $tmpex[1]);

                    }
                    //print_r($ports);
                    if( !$port_secure )
                    {
                        if( $app->tcp === null )
                            $app->tcp = $ports;
                        else
                            $app->tcp = array_merge($app->tcp, $ports);
                    }
                    else
                    {
                        if( $app->tcp_secure === null )
                            $app->tcp_secure = $ports;
                        else
                            $app->tcp_secure = array_merge($app->tcp_secure, $ports);
                    }

                }
                elseif( $ex[0] == 'udp' )
                {
                    $exports = explode(',', $ex[1]);
                    $ports = array();

                    if( count($exports) < 1 )
                        derr('unsupported port description: ' . $portx->textContent);

                    foreach( $exports as &$sport )
                    {
                        if( $sport == 'dynamic' )
                        {
                            $ports[] = array(0 => 'dynamic');
                            continue;
                        }
                        $tmpex = explode('-', $sport);
                        if( count($tmpex) < 2 )
                        {
                            $ports[] = array(0 => 'single', 1 => $sport);
                            continue;
                        }

                        $ports[] = array(0 => 'range', 1 => $tmpex[0], 2 => $tmpex[1]);

                    }
                    //print_r($ports);
                    if( !$port_secure )
                    {
                        if( $app->udp === null )
                            $app->udp = $ports;
                        else
                            $app->udp = array_merge($app->udp, $ports);
                    }
                    else
                    {
                        if( $app->udp_secure === null )
                            $app->udp_secure = $ports;
                        else
                            $app->udp_secure = array_merge($app->udp_secure, $ports);
                    }

                }
                elseif( $ex[0] == 'icmp' )
                {
                    if( !$port_secure )
                    {
                        $app->icmp = $ex[1];
                    }
                    else
                    {
                        $app->icmp_secure = $ex[1];
                    }
                }
                elseif( $ex[0] == 'icmp6' )
                {
                    if( !$port_secure )
                    {
                        $app->icmp6 = $ex[1];
                    }
                    else
                    {
                        $app->icmp6_secure = $ex[1];
                    }
                }
                else
                    derr('unsupported port description: ' . $portx->textContent);
            }
        }

        $tmp = DH::findFirstElement('alg-disable-capability', $appx);
        if( $tmp !== FALSE )
        {
            $app->alg_disable_capability = TRUE;
        }

    }

    public function load_containers_from_domxml(&$xmlDom)
    {
        foreach( $xmlDom->childNodes as $appx )
        {
            if( $appx->nodeType != XML_ELEMENT_NODE ) continue;

            $appName = DH::findAttribute('name', $appx);
            if( $appName === FALSE )
                derr("ApplicationContainer name not found in XML: ", $appx);

            $app = new App($appName, $this);
            $app->xmlroot = $appx;
            $app->type = 'predefined';
            $this->add($app);

            $app->subapps = array();

            $cursor = DH::findFirstElement('functions', $appx);
            if( $cursor === FALSE )
                continue;

            foreach( $cursor->childNodes as $function )
            {
                if( $function->nodeType != XML_ELEMENT_NODE )
                    continue;

                $subapp = $this->findOrCreate($function->textContent);
                $app->subapps[] = $subapp;
                $subapp->addReference( $app );
            }

        }
    }

    public function load_application_group_from_domxml($xmlDom)
    {
        $this->appGroupRoot = $xmlDom;

        $groups = array();
        foreach( $xmlDom->childNodes as $appx )
        {
            if( $appx->nodeType != XML_ELEMENT_NODE ) continue;

            $appName = DH::findAttribute('name', $appx);
            if( $appName === FALSE )
                derr("ApplicationGroup name not found in XML: ", $appx);

            $app = new AppGroup($appName, $this);
            $app->xmlroot = $appx;
            $app->type = 'application-group';

            $this->app_groups[ $app->name() ] = $app;
            $this->add($app);
            $groups[] = $app;
        }

        // the members once every group is known: a group defined further down was found as the group of the same name in
        // a parent location ( shared )
        foreach( $groups as $app )
            $app->load_from_domxml( $app->xmlroot );
    }

    public function load_application_custom_from_domxml($xmlDom)
    {
        $this->appCustomRoot = $xmlDom;

        foreach( $xmlDom->childNodes as $appx )
        {
            if( $appx->nodeType != XML_ELEMENT_NODE ) continue;

            $appName = DH::findAttribute('name', $appx);
            if( $appName === FALSE )
                derr("ApplicationCustom name not found in XML: ", $appx);

            $app = new AppCustom($appName, $this);
            $app->xmlroot = $appx;
            $app->type = 'application-custom';
            $this->add($app);

            $this->apps_custom[ $app->name() ] = $app;

            $app->load_from_domxml( $app->xmlroot );
        }
    }


    public function load_application_filter_from_domxml($xmlDom)
    {
        $this->appFilterRoot = $xmlDom;

        foreach( $xmlDom->childNodes as $appx )
        {
            if( $appx->nodeType != XML_ELEMENT_NODE ) continue;

            $appName = DH::findAttribute('name', $appx);
            if( $appName === FALSE )
                derr("ApplicationFilter name not found in XML: ", $appx);

            $app = new AppFilter($appName, $this);
            $app->xmlroot = $appx;
            $app->type = 'application-filter';
            $this->add($app);

            $this->app_filters[ $app->name() ] = $app;

            $app->load_from_domxml( $app->xmlroot );
        }
    }


    public function load_from_predefinedfile($filename = null)
    {
        if( $filename === null )
        {
            $filename = PH::predefinedXmlPath();
        }

        $isDefaultFile = realpath($filename) === realpath(PH::predefinedXmlPath());

        // stage B of the cache: the apps as plain data (made by the first call from the XML), App objects built from it
        $dataFile = $isDefaultFile ? PH::predefinedCacheDataFile( 'apps', $filename ) : null;
        $restored = $isDefaultFile && $this->predefinedAppsRestore( PH::predefinedCacheDataRead( $dataFile ) );

        if( $restored )
            $xmlDoc = PH::getPredefinedXmlDoc($filename, array('application-container', 'application-version'));
        elseif( $isDefaultFile )
        {
            // streamed entry by entry: the 'application' section (~13 MB XML, ~110 MB as DOM) is never held as a whole.
            // Same two passes as load_from_domxml(): first every name (dependencies refer to apps read later), then the details.
            $store = $this;
            $found = PH::eachPredefinedEntry( array('application'), function( $appName, $appx ) use ( $store )
            {
                if( $appName === null || $appName === '' )
                    derr("app name not found\n");
                $app = new App($appName, $store);
                $app->type = 'predefined';
                $store->addPredefinedApp($app);
            }, FALSE );
            if( !$found )
                derr( "cannot find /predefined/application in '".$filename."'", null, FALSE );

            PH::eachPredefinedEntry( array('application'), function( $appName, $appx ) use ( $store )
            {
                $app = $store->nameIndex[$appName];
                $store->load_predefined_app_details( $app, $appx );
            } );

            $snapshot = $dataFile !== null ? $this->predefinedAppsSnapshot() : null;
            if( $snapshot !== null )
                PH::predefinedCacheDataWrite( $dataFile, $snapshot );

            $xmlDoc = PH::getPredefinedXmlDoc($filename, array('application-container', 'application-version'));
        }
        else
        {
            $xmlDoc = PH::getPredefinedXmlDoc($filename);

            $cursor = DH::findXPathSingleEntryOrDie('/predefined/application', $xmlDoc);

            $this->load_from_domxml($cursor);
        }

        $cursor = DH::findXPathSingleEntryOrDie('/predefined/application-container', $xmlDoc);

        $this->load_containers_from_domxml($cursor);


        $appid_version = DH::findXPathSingleEntryOrDie('/predefined/application-version', $xmlDoc);
        self::$predefinedStore->predefinedStore_appid_version = $appid_version->nodeValue;

        // fixing someone mess ;)
        $app = $this->findOrCreate('ftp');
        $app->tcp[] = array(0 => 'dynamic');

        // the predefined apps are completely parsed into their properties; dropping the node pointers frees the
        // DOM of the 'application' section (~110 MB). Custom apps of a configuration keep their xmlroot.
        foreach( $this->o as $predefinedApp )
            $predefinedApp->xmlroot = null;
    }

    /** format of the cache of the predefined apps as plain data (predefinedAppsSnapshot() / predefinedAppsRestore()) */
    const PREDEFINED_APPS_DATA_FORMAT = 1;

    /** App properties that are not data of predefined.xml: the store, the XML, references, containers (set later) */
    private static $predefinedAppsDataSkip = array( 'owner', 'xmlroot', 'refrules', 'refcomphash', 'ancestor', 'childancestor', 'subapps', 'saseID' );

    /**
     * the predefined apps as plain data (JSON): per app, in the order of the store, its name and every property that is
     * not the default of App - an App in a property as array('@app' => name). null: something that is no plain data
     * (then nothing is cached)
     */
    private function predefinedAppsSnapshot(): ?string
    {
        $defaults = ( new ReflectionClass( 'App' ) )->getDefaultProperties();
        $plain = function( $v ) use ( &$plain ) {
            if( $v instanceof App )
                return array( '@app' => $v->name() );
            if( is_object( $v ) )
                throw new Exception( 'no plain data' );
            if( is_array( $v ) )
            {
                $out = array();
                foreach( $v as $k => $x )
                    $out[$k] = $plain( $x );
                return $out;
            }
            return $v;
        };
        $apps = array();
        try
        {
            foreach( $this->o as $app )
            {
                if( get_class( $app ) !== 'App' )
                    return null;
                $props = array();
                foreach( get_object_vars( $app ) as $k => $v )
                {
                    if( in_array( $k, self::$predefinedAppsDataSkip, TRUE ) || $k === 'name' || !array_key_exists( $k, $defaults ) || $v === $defaults[$k] )
                        continue;
                    $props[$k] = $plain( $v );
                }
                $apps[] = array( $app->name(), (object)$props );
            }
        }
        catch( Exception $e )
        {
            return null;
        }
        $json = json_encode( array( 'format' => self::PREDEFINED_APPS_DATA_FORMAT, 'apps' => $apps ), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION );
        return $json === FALSE ? null : $json;
    }

    /**
     * the predefined apps from the plain data of predefinedAppsSnapshot(); FALSE: no / broken / other data - then
     * nothing is added and the apps are read from predefined.xml. Only public properties of App are set, App
     * references are resolved by name; no object is made from the data itself (no unserialize()).
     */
    private function predefinedAppsRestore( ?string $json ): bool
    {
        if( $json === null || count( $this->o ) )
            return FALSE;
        $d = json_decode( $json, TRUE );
        if( !is_array( $d ) || ( $d['format'] ?? null ) !== self::PREDEFINED_APPS_DATA_FORMAT || !is_array( $d['apps'] ?? null ) || !count( $d['apps'] ) )
            return FALSE;
        $defaults = ( new ReflectionClass( 'App' ) )->getDefaultProperties();
        $apps = array();
        // every app first (references point to apps later in the list)
        foreach( $d['apps'] as $row )
        {
            if( !is_array( $row ) || !is_string( $row[0] ?? null ) || $row[0] === '' || !is_array( $row[1] ?? null ) || isset( $apps[$row[0]] ) )
                return FALSE;
            $apps[$row[0]] = new App( $row[0], $this );
        }
        $resolve = function( $v ) use ( &$resolve, $apps ) {
            if( is_array( $v ) )
            {
                if( count( $v ) === 1 && isset( $v['@app'] ) )
                {
                    if( !is_string( $v['@app'] ) || !isset( $apps[$v['@app']] ) )
                        throw new Exception( 'unknown app' );
                    return $apps[$v['@app']];
                }
                foreach( $v as $k => $x )
                    $v[$k] = $resolve( $x );
            }
            return $v;
        };
        try
        {
            foreach( $d['apps'] as $row )
            {
                $app = $apps[$row[0]];
                foreach( $row[1] as $k => $v )
                {
                    if( !is_string( $k ) || in_array( $k, self::$predefinedAppsDataSkip, TRUE ) || $k === 'name' || !array_key_exists( $k, $defaults ) )
                        throw new Exception( 'unknown property' );
                    $app->$k = $resolve( $v );
                }
            }
        }
        catch( Exception $e )
        {
            return FALSE;
        }
        // in the order of the store, as reading the XML adds them (without add(): it compares every app - slow for 6000)
        foreach( $apps as $name => $app )
        {
            $this->o[] = $app;
            $this->nameIndex[(string)$name] = $app;
        }
        return TRUE;
    }

    /**
     * @param App $Obj
     * @return bool if object was added. wrong if it was already there or another object with same name.
     *
     * @throws Exception
     */
    public function addApp( $Obj )
    {
        $objectName = $Obj->name();

        if( !in_array($Obj, $this->o, TRUE) )
        {
            $this->o[] = $Obj;
            $this->nameIndex[$Obj->name()] = $Obj;
        }
        else
        {
            derr('You cannot add object with same name in a store');
        }

        // shared (Panorama / firewall): /config/shared, otherwise the device group / vsys entry
        $locationRoot = ( ( $this->owner instanceof PanoramaConf || $this->owner instanceof PANConf ) && isset($this->owner->sharedroot) && $this->owner->sharedroot !== null )
            ? $this->owner->sharedroot : $this->owner->xmlroot;

        if( $Obj->isApplicationCustom() )
        {
            $this->apps_custom[$objectName] = $Obj;
            if( $this->appCustomRoot === null )
                $this->appCustomRoot = DH::findFirstElementOrCreate("application", $locationRoot);
            $this->appCustomRoot->appendChild($Obj->xmlroot);
        }
        elseif( $Obj->isApplicationFilter() )
        {
            $this->app_filters[$objectName] = $Obj;
            if( $this->appFilterRoot === null )
                $this->appFilterRoot = DH::findFirstElementOrCreate("application-filter", $locationRoot);
            $this->appFilterRoot->appendChild($Obj->xmlroot);
        }
        elseif( $Obj->isApplicationGroup() )
        {
            $this->app_groups[$objectName] = $Obj;
            if( $this->appGroupRoot === null )
                $this->appGroupRoot = DH::findFirstElementOrCreate("application-group", $locationRoot);

            $this->appGroupRoot->appendChild($Obj->xmlroot);
        }
        else
            derr('invalid app type found');


        $Obj->owner = $this;


        return TRUE;

    }


    /**
     * @param App $s
     * @param bool $cleanInMemory
     * @return bool
     */
    public function API_remove($s, $cleanInMemory = FALSE)
    {
        $xpath = null;

        if( !$s->isTmp() )
            $xpath = $s->getXPath();

        $ret = $this->remove($s, $cleanInMemory);

        if( $ret && !$s->isTmp() )
        {
            $con = findConnectorOrDie($this);
            if( $con->isAPI() )
                $con->sendDeleteRequest($xpath);
        }

        return $ret;
    }

    /**
     * @param App $Obj
     * @return bool if object was added. wrong if it was already there or another object with same name.
     *
     * @throws Exception
     */
    public function remove( $Obj )
    {
        // a placeholder (name only): nothing in the XML
        if( $Obj->isTmp() )
            return parent::remove( $Obj );

        if( $Obj->isApplicationCustom() || $Obj->isApplicationFilter() || $Obj->isApplicationGroup() )
        {
            $ret = parent::remove( $Obj );


            $tmp_xmlroot = null;
            $tmp_count = 0;
            if( $Obj->isApplicationCustom() )
            {
                unset( $this->apps_custom[$Obj->name()] );
                $tmp_xmlroot = $this->appCustomRoot;
                $tmp_count = count($this->apps_custom);
            }
            elseif( $Obj->isApplicationFilter() )
            {
                unset( $this->app_filters[$Obj->name()] );
                $tmp_xmlroot = $this->appFilterRoot;
                $tmp_count = count($this->app_filters);
            }
            elseif( $Obj->isApplicationGroup() )
            {
                unset( $this->app_groups[$Obj->name()] );
                $tmp_xmlroot = $this->appGroupRoot;
                $tmp_count = count($this->app_groups);
            }

            if( $ret && !$Obj->isTmp() && $tmp_xmlroot !== null )
            {
                if( $tmp_count > 0 )
                {
                    if( $Obj->xmlroot !== null && $Obj->xmlroot->parentNode === $tmp_xmlroot )
                        $tmp_xmlroot->removeChild($Obj->xmlroot);
                }
                else
                    DH::clearDomNodeChilds($tmp_xmlroot);
            }

            return True;
        }
        else
            return FALSE;

    }

    public function get_app_by_ipprotocol($protocol)
    {
        if( !is_numeric($protocol) )
            return null;

        foreach( $this->apps() as $app )
        {
            if( $app->proto == $protocol )
                return $app;
        }

        return null;
    }

    public function get_app_by_icmptype( $version, $type, $code )
    {
        foreach( $this->apps() as $app )
        {
            #
            #$app->icmpcode
            #$app->icmp6sub
            #$app->icmp6code
            if( $version == "ipv6" && $app->icmp6sub == $type )
            {
                if( $code != '' )
                {
                    if( $app->icmp6code != $code )
                        return null;
                }
                return $app;
            }
            elseif( $app->icmpsub == $type )
            {
                if( $code != '' )
                {
                    if( $app->icmpcode != $code )
                        return null;
                }
                return $app;
            }
        }

        return null;
    }

    public function countAppCustom()
    {
        return count( $this->apps_custom );
    }

    public function countAppFilters()
    {
        return count( $this->app_filters );
    }

    public function countAppGroups()
    {
        return count( $this->app_groups );
    }

    private function &getBaseXPath()
    {
        $class = get_class($this->owner);

        if( $class == 'PanoramaConf' )
            $str = "/config/shared";
        elseif( $class == 'PANConf' )
            $str = $this->owner->getSharedXPath();
        else
            $str = $this->owner->getXPath();

        return $str;
    }

    public function &getAppCustomStoreXPath()
    {
        $path = $this->getBaseXPath() . '/application';
        return $path;
    }

    public function &getAppFilterStoreXPath()
    {
        $path = $this->getBaseXPath() . '/application-filter';
        return $path;
    }

    public function &getAppGroupStoreXPath()
    {
        $path = $this->getBaseXPath() . '/application-group';
        return $path;
    }
}





