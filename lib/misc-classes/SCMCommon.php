<?php
/**
 * ISC License
 *
 * Copyright (c) 2026, Sven Waschkut - pan-os-php@waschkut.net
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
 * SCM knowledge that does not belong to one tool: used by the import of a Panorama / firewall configuration, by
 * scm_pa_xml_to_change.php (pan-os-php on an SCM export of one tenant) and by the SCM best-practice actions.
 * (The Panorama / firewall import itself belongs to the plug-in scm-migration.)
 */
class SCMCommon
{
    /**
     * sections of security profiles (XML type => paths) the public SCM API does not have - written through the
     * internal UI API (_internal); also: rules with action 'default' (vulnerability / spyware), see stripInternalGaps()
     */
    const INTERNAL_GAPS = array(
        'vulnerability' => array('mica-engine-vulnerability-enabled', 'cloud-inline-analysis'),
        'spyware' => array('mica-engine-spyware-enabled/entry/local-deep-learning'),
        'dns-security' => array('botnet-domains/advanced-dns-security-categories'),
        'virus-and-wildfire-analysis' => array('decoder', 'mlav-engine-filebased-enabled', 'cloud-inline-analysis', 'mica-engine-wildfire-rules'),
    );

    /**
     * SCM resource => sections of the profile XML only the internal UI API returns. A profile loaded without its internal
     * answer (host refused, firewall folder, snippet attached nowhere) names the missing ones in the attribute
     * scm-not-read of its entry: they are unknown - not PAN-OS default values (SecurityProfile2::isScmNotRead())
     */
    const INTERNAL_ONLY_SECTIONS = array(
        'vulnerability-protection-profiles' => array('mica-engine-vulnerability-enabled'),
        'anti-spyware-profiles' => array('local-deep-learning'),
        'dns-security-profiles' => array('advanced-dns-security-categories'),
        'wildfire-anti-virus-profiles' => array('decoder', 'mlav-engine-filebased-enabled', 'mica-engine-wildfire-rules'),
    );
    const NOT_READ_ATTRIBUTE = 'scm-not-read';

    /** marks the sections of INTERNAL_ONLY_SECTIONS the entry does not have */
    public static function markNotRead( DOMElement $entry, string $resource ): void
    {
        $missing = array();
        foreach( self::INTERNAL_ONLY_SECTIONS[$resource] ?? array() as $section )
            if( $entry->getElementsByTagName( $section )->length === 0 )
                $missing[] = $section;
        if( count( $missing ) > 0 )
            $entry->setAttribute( self::NOT_READ_ATTRIBUTE, implode( ' ', $missing ) );
    }

    /** XML profile type => SCM resource / internal UI API prefix */
    const INTERNAL_GAP_RESOURCES = array(
        'vulnerability' => 'vulnerability-protection-profiles',
        'spyware' => 'anti-spyware-profiles',
        'dns-security' => 'dns-security-profiles',
        'virus-and-wildfire-analysis' => 'wildfire-anti-virus-profiles',
    );

    /**
     * removes the sections of INTERNAL_GAPS[$type] from the profile entry; rule action 'default': the public API
     * refuses an empty action (live: "action is missing") and has no 'default' -> the whole rules element goes
     * through the internal UI API only
     * @return string[] removed sections (empty: nothing to complete through the internal UI API)
     */
    public static function stripInternalGaps( DOMXPath $xp, DOMElement $prof, $type )
    {
        $removed = array();
        if( $type == 'vulnerability' || $type == 'spyware' )
        {
            if( $xp->query("rules/entry/action/default", $prof)->length > 0 && ($rulesNode = DH::findFirstElement('rules', $prof)) !== FALSE )
            {
                $prof->removeChild($rulesNode);
                $removed['rules (action default)'] = TRUE;
            }
        }
        foreach( isset(self::INTERNAL_GAPS[$type]) ? self::INTERNAL_GAPS[$type] : array() as $path )
            foreach( $xp->query($path, $prof) as $n )
            {
                $n->parentNode->removeChild($n);
                $removed[$path] = TRUE;
            }
        return array_keys($removed);
    }

    /**
     * PAN-OS XML entry -> JSON structure of the internal UI API (/api/config/v9.2): name attribute -> "@name",
     * <entry> children -> {"entry": [...]}, <member> children -> {"member": [...]}, text -> string, empty -> {}
     */
    static public function domToInternal(DOMElement $node, $top = TRUE)
    {
        $out = array();
        if( $node->hasAttribute('name') )
            $out['@name'] = $node->getAttribute('name');
        $children = array();
        foreach( $node->childNodes as $c )
            if( $c->nodeType == XML_ELEMENT_NODE )
                $children[] = $c;
        if( empty($children) && !$node->hasAttribute('name') )
        {
            $text = trim($node->textContent);
            return $text === '' ? new stdClass() : $text;
        }
        $tags = array();
        foreach( $children as $c )
            $tags[$c->tagName][] = $c;
        foreach( $tags as $tag => $list )
        {
            if( $tag == 'entry' || $tag == 'member' )
            {
                $items = array();
                foreach( $list as $c )
                    $items[] = $tag == 'member' ? trim($c->textContent) : self::domToInternal($c, FALSE);
                $out[$tag] = $items;
            }
            else
                $out[$tag] = self::domToInternal($list[0], FALSE);
        }
        return $out;
    }
    /** log types of the match lists added to log forwarding profiles without match list (Strata Logging Service) */
    /** the device entry below a folder / snippet / device that holds its network part (as SCM writes its XML) */
    const NETWORK_DEVICE = 'localhost.localdomain';

    /**
     * the <network> of a folder / snippet / device of an SCM configuration: SCM keeps it below
     * devices/entry[@name='localhost.localdomain']/network (as a template does); a <network> directly below the entry
     * is read as well. FALSE: none.
     */
    public static function networkNode( DOMElement $xml )
    {
        self::repairNetworkDevice( $xml );
        $direct = DH::findFirstElement( 'network', $xml );
        if( $direct !== FALSE )
            return $direct;
        $devices = DH::findFirstElement( 'devices', $xml );
        if( $devices === FALSE )
            return FALSE;
        foreach( $devices->childNodes as $e )
            if( $e instanceof DOMElement && $e->nodeName === 'entry' && $e->getAttribute( 'name' ) === self::NETWORK_DEVICE )
                return DH::findFirstElement( 'network', $e );
        return FALSE;
    }

    /**
     * a folder / snippet / device of SCM: its devices/entry without a name (as pan-os-php wrote it before 2.1.63 for a
     * network object of a folder that had no network part yet - the zone protection profiles of the SCM import) gets
     * the name SCM uses, localhost.localdomain; is there one of that name already, the content of the entry without a
     * name is moved into it (an entry of the same tag and name that is there already stays, the other one is dropped).
     * Done once while loading, so the next save writes the place of SCM. TRUE: something was repaired.
     */
    public static function repairNetworkDevice( DOMElement $xml ): bool
    {
        $devices = DH::findFirstElement( 'devices', $xml );
        if( $devices === FALSE )
            return FALSE;
        $named = null;
        $unnamed = array();
        foreach( $devices->childNodes as $e )
            if( $e instanceof DOMElement && $e->nodeName === 'entry' )
            {
                if( !$e->hasAttribute( 'name' ) )
                    $unnamed[] = $e;
                elseif( $named === null && $e->getAttribute( 'name' ) === self::NETWORK_DEVICE )
                    $named = $e;
            }
        if( count( $unnamed ) === 0 )
            return FALSE;
        foreach( $unnamed as $e )
        {
            if( $named === null )
            {
                $e->setAttribute( 'name', self::NETWORK_DEVICE );
                $named = $e;
                continue;
            }
            self::mergeXml( $named, $e );
            $devices->removeChild( $e );
        }
        $where = $xml->getAttribute( 'name' );
        mwarning( "SCM '" . $where . "': devices/entry without a name - read as '" . self::NETWORK_DEVICE . "' (written so on the next save)", null, false );
        return TRUE;
    }

    /**
     * the children of $from into $into: an element with a name attribute is added unless $into has one of the same tag and
     * name (that one stays); an element without a name is merged into the first one of the same tag of $into, or added
     */
    private static function mergeXml( DOMElement $into, DOMElement $from ): void
    {
        foreach( iterator_to_array( $from->childNodes ) as $c )
        {
            if( !$c instanceof DOMElement )
                continue;
            $same = null;
            foreach( $into->childNodes as $t )
                if( $t instanceof DOMElement && $t->nodeName === $c->nodeName
                    && ( $c->hasAttribute( 'name' ) ? $t->getAttribute( 'name' ) === $c->getAttribute( 'name' ) : !$t->hasAttribute( 'name' ) ) )
                {
                    $same = $t;
                    break;
                }
            if( $same === null )
                $into->appendChild( $c );
            elseif( !$c->hasAttribute( 'name' ) )
                self::mergeXml( $same, $c );
        }
    }

    /**
     * every zone of an SCM configuration (folders, snippets, cloud / on-prem devices) is bound to the zone protection profile
     * it names (Zone::bindZoneProtectionProfile); a profile that is not found is warned once. Run when the whole
     * configuration is there: at the end of loading a file, after an import from the SCM API.
     * @return int zones whose profile is not found
     */
    public static function bindZoneProtectionProfiles( $pan ): int
    {
        $missing = 0;
        $places = array();
        foreach( array( 'getContainers', 'getSnippets', 'getDeviceClouds', 'getDeviceOnPrems' ) as $m )
            if( method_exists( $pan, $m ) )
                foreach( (array)$pan->$m() as $l )
                    $places[] = $l;
        foreach( $places as $l )
            if( isset($l->zoneStore) && is_object( $l->zoneStore ) )
                foreach( $l->zoneStore->zones() as $zone )
                    if( !$zone->isTmp() && !$zone->bindZoneProtectionProfile( TRUE ) )
                        $missing++;
        return $missing;
    }

    /** a location of an SCM configuration that keeps its own network part: folder, snippet, cloud / on-prem device */
    /**
     * The name the pages of Strata Cloud Manager show for a folder / snippet / device (display_name of
     * /config/setup/v1/folders and /snippets: 'Global' for All, 'Global-Default' for the snippet default, ...). Kept as
     * attribute display-name of its entry (saved with the configuration); none when it is the name itself.
     */
    public static function setDisplayName( $location, $displayName ): void
    {
        if( !is_object( $location ) || !isset( $location->xmlroot ) || !( $location->xmlroot instanceof DOMElement ) )
            return;
        if( !is_string( $displayName ) || $displayName === '' || $displayName === $location->name() )
        {
            if( $location->xmlroot->hasAttribute( 'display-name' ) )
                $location->xmlroot->removeAttribute( 'display-name' );
            return;
        }
        $location->xmlroot->setAttribute( 'display-name', $displayName );
    }

    public static function displayName( $location ): ?string
    {
        if( !is_object( $location ) || !isset( $location->xmlroot ) || !( $location->xmlroot instanceof DOMElement ) )
            return null;
        $d = $location->xmlroot->getAttribute( 'display-name' );
        return $d !== '' ? $d : null;
    }

    /**
     * SCM: the names a snippet could not resolve while loading, resolved where the snippet is attached
     * (Snippet::resolveAttachedReferences) - once the whole configuration is loaded (file, scm-api://, scm-export://).
     * @return int TMP objects replaced
     */
    public static function resolveSnippetReferences( $pan ): int
    {
        if( !is_object( $pan ) || !method_exists( $pan, 'getSnippets' ) )
            return 0;
        $holders = array();
        foreach( array( 'getContainers', 'getDeviceClouds', 'getDeviceOnPrems' ) as $m )
            if( method_exists( $pan, $m ) )
                foreach( $pan->$m() as $h )
                    $holders[] = $h;
        $n = 0;
        foreach( $pan->getSnippets() as $snippet )
        {
            if( method_exists( $snippet, 'resolveAttachedReferences' ) )
                $n += $snippet->resolveAttachedReferences( $holders );
            // HIP profiles named by the rules of the snippet have no placeholder: looked up where it is attached
            if( isset( $snippet->securityRules ) && is_object( $snippet->securityRules ) )
            {
                $places = array();
                foreach( $holders as $h )
                    if( method_exists( $h, 'getAttachedSnippets' ) && in_array( $snippet, (array)$h->getAttachedSnippets(), TRUE ) )
                        $places[] = $h;
                foreach( $snippet->securityRules->rules() as $rule )
                    if( count( $places ) > 0 && method_exists( $rule, 'extract_hip_references_from_domxml' ) )
                        $rule->extract_hip_references_from_domxml( $places );
            }
        }
        return $n;
    }

    public static function isNetworkLocation( $owner ): bool
    {
        return $owner instanceof Container || $owner instanceof Snippet || $owner instanceof DeviceCloud || $owner instanceof DeviceOnPrem;
    }

    /**
     * the <network> a network store of $owner writes into (createXmlRoot of the network stores): SCM folder / snippet /
     * device - devices/entry[@name='localhost.localdomain']/network (networkNodeOrCreate); else (firewall, template) the
     * first devices/entry of the configuration, as before
     */
    public static function storeNetworkRoot( $owner ): DOMElement
    {
        if( self::isNetworkLocation( $owner ) )
            return self::networkNodeOrCreate( $owner->xmlroot );
        $xml = DH::findFirstElementOrCreate( 'devices', $owner->xmlroot );
        $xml = DH::findFirstElementOrCreate( 'entry', $xml );
        return DH::findFirstElementOrCreate( 'network', $xml );
    }

    /** the <network> of a folder / snippet / device to write into (SCM place), created if missing */
    public static function networkNodeOrCreate( DOMElement $xml ): DOMElement
    {
        $n = self::networkNode( $xml );
        if( $n !== FALSE )
            return $n;
        $devices = DH::findFirstElementOrCreate( 'devices', $xml );
        $entry = DH::findFirstElementByNameAttrOrCreate( 'entry', self::NETWORK_DEVICE, $devices, $xml->ownerDocument );
        return DH::findFirstElementOrCreate( 'network', $entry );
    }

    const SLS_LOG_TYPES = array('traffic', 'threat', 'wildfire', 'url', 'data', 'tunnel', 'auth', 'decryption');
}
