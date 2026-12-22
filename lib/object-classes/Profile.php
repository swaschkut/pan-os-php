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

class Profile
{
    use ReferenceableObject;
    use PathableName;
    use XmlConvertible;
    use ObjectWithDescription;

    /** @var SecurityProfileStore|null */
    public $owner = null;

    public $secprof_type;

    /**
     * @param SecurityProfileStore|null $owner
     * @param bool $fromXmlTemplate
     */
    public function __construct($name, $owner, $fromXmlTemplate = FALSE)
    {
        #$this->name = $name;


        if( $fromXmlTemplate )
        {
            $doc = new DOMDocument();
            $doc->loadXML(self::$templatexml, XML_PARSE_BIG_LINES);

            $node = DH::findFirstElement('entry', $doc);

            $rootDoc = $owner->xmlroot->ownerDocument;

            $this->xmlroot = $rootDoc->importNode($node, TRUE);
            $this->load_from_domxml($this->xmlroot);

            $this->setName($name);
        }

        $this->owner = $owner;

    }

    /**
     * the kind of the profile - the profile type of type=profile / type=securityprofile (e.g. decryption, hip-objects,
     * hip-profiles, gtp, sdwan-path-quality): the type the class sets, else the name of the XML element the profile is
     * in, else the class name. Used by the actions of actions-profile.php (exportToHtml, display).
     * @return string
     */
    public function type()
    {
        if( is_string( $this->secprof_type ) && $this->secprof_type !== '' )
            return $this->secprof_type;
        if( isset( $this->xmlroot ) && $this->xmlroot !== null && $this->xmlroot->parentNode !== null && $this->xmlroot->parentNode->nodeType == XML_ELEMENT_NODE )
            return $this->xmlroot->parentNode->nodeName;
        return strtolower( preg_replace( '/Profile$/', '', get_class( $this ) ) );
    }

    /**
     * @param string $newName
     * @return bool
     */
    public function setName($newName)
    {
        $ret = $this->setRefName($newName);

        if( $this->xmlroot === null )
            return $ret;

        $this->xmlroot->setAttribute('name', $newName);

        return $ret;
    }

    /**
     * @param string $newName
     */
    public function API_setName($newName)
    {
        $c = findConnectorOrDie($this);
        $xpath = $this->getXPath();

        $this->setName($newName);

        if( $c->isAPI() )
            $c->sendRenameRequest($xpath, $newName);
    }

    /**
     * @return string
     */
    public function &getXPath()
    {
        $str = $this->owner->getSecurityProfileStoreXPath() . "/entry[@name='" . $this->name . "']";

        return $str;
    }


    public function isTmp()
    {
        if( $this->xmlroot === null )
            return TRUE;
        return FALSE;
    }

    /**
     * @param DOMElement $xml
     * @return bool TRUE if loaded ok, FALSE if not
     * @ignore
     */
    public function load_from_domxml(DOMElement $xml)
    {
        $this->xmlroot = $xml;

        $this->name = DH::findAttribute('name', $xml);
        if( $this->name === FALSE )
            derr( get_class($this)." name not found\n", $xml);

        if( strlen($this->name) < 1 )
            derr( get_class($this)." name '" . $this->name . "' is not valid.", $xml);

        return TRUE;
    }

    public function display()
    {
        PH::print_stdout( "     * " . get_class($this) . " '" . $this->name() . "'" );
        PH::$JSON_TMP['sub']['object'][$this->name()]['name'] = $this->name();
        PH::$JSON_TMP['sub']['object'][$this->name()]['type'] = get_class($this);
        self::displaySettings( $this->name(), $this->settings() );

        PH::print_stdout();
    }

    /**
     * the settings of the profile as in its XML: element below the entry => value, or for an element with settings
     * below it a list "path: value" (e.g. ssl-forward-proxy => ["block-expired-certificate: yes", …], vendor =>
     * ["Vendor A/product: Product 1, Product 2"]). Shown by display (type=profile, config viewer).
     * @return array
     */
    public function settings(): array
    {
        return self::settingsOf( $this->xmlroot );
    }

    /** @see settings() */
    public static function settingsOf( $entry ): array
    {
        if( !$entry instanceof DOMElement )
            return array();
        $children = function( DOMElement $n ) {
            $c = array();
            foreach( $n->childNodes as $x )
                if( $x instanceof DOMElement )
                    $c[] = $x;
            return $c;
        };
        $walk = function( DOMElement $n, string $path ) use ( &$walk, $children ) {
            $kids = $children( $n );
            if( count( $kids ) === 0 )
                return array( array( $path, trim( $n->textContent ) ) );
            $out = array();
            $members = array();
            foreach( $kids as $k )
            {
                if( $k->nodeName === 'member' )
                {
                    $members[] = trim( $k->textContent );
                    continue;
                }
                $name = $k->nodeName === 'entry' ? $k->getAttribute( 'name' ) : $k->nodeName;
                foreach( $walk( $k, $path === '' ? $name : $path . '/' . $name ) as $x )
                    $out[] = $x;
            }
            if( count( $members ) > 0 )
                array_unshift( $out, array( $path, implode( ', ', $members ) ) );
            return $out;
        };
        $ret = array();
        foreach( $children( $entry ) as $c )
        {
            $rows = $walk( $c, '' );
            if( count( $rows ) === 1 && $rows[0][0] === '' )
                $ret[$c->nodeName] = $rows[0][1];
            else
                $ret[$c->nodeName] = array_map( function( $r ) { return $r[1] === '' ? $r[0] : ( $r[0] === '' ? $r[1] : $r[0] . ': ' . $r[1] ); }, $rows );
        }
        return $ret;
    }

    /** the settings for display: text and JSON (an element named as a key display uses gets the prefix "setting-") */
    public static function displaySettings( string $objectName, array $settings ): void
    {
        foreach( $settings as $k => $v )
        {
            PH::print_stdout( "       " . $k . ": " . ( is_array( $v ) ? "" : $v ) );
            if( is_array( $v ) )
                foreach( $v as $line )
                    PH::print_stdout( "         - " . $line );
            PH::$JSON_TMP['sub']['object'][$objectName][ in_array( $k, array( 'name', 'type' ), TRUE ) ? 'setting-' . $k : $k ] = $v;
        }
    }

    static public $templatexml = '<entry name="**temporarynamechangeme**"></entry>';
}

