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

    /**
     * attribute of an object of a predefined snippet that overrides the object of the same name of 'predefined-snippet'
     * (API: override_loc 'predefined-snippet', override_type 'snippet' - e.g. the lists 'Worldwide Any IPv4' of
     * 'office365', attached to 'Prisma Access'): SCM does not list the original any more, but the name exists everywhere.
     * Part of the file only, never sent to SCM (as scm-not-read)
     */
    const OVERRIDES_ATTRIBUTE = 'scm-overrides';
    const PREDEFINED_SNIPPET = 'predefined-snippet';

    /** marks $entry, an object of $location, when the API answer $object says that it overrides a predefined one */
    public static function markOverridesPredefined( DOMElement $entry, array $object, $location ): void
    {
        if( $location instanceof Snippet && $location->isPredefined() && $location->name() !== self::PREDEFINED_SNIPPET
            && ( $object['override_loc'] ?? '' ) === self::PREDEFINED_SNIPPET && ( $object['override_type'] ?? '' ) === 'snippet' )
            $entry->setAttribute( self::OVERRIDES_ATTRIBUTE, self::PREDEFINED_SNIPPET );
    }

    /**
     * the object $name of a predefined snippet that overrides the one of 'predefined-snippet' - what a place uses that
     * finds the name on none of its own levels; null: there is none
     * @param object|null $pan the configuration
     */
    public static function overriddenPredefined( $pan, string $property, string $name )
    {
        if( !is_object( $pan ) || !method_exists( $pan, 'getSnippets' ) )
            return null;
        foreach( $pan->getSnippets() as $snippet )
        {
            if( !$snippet->isPredefined() || !isset( $snippet->$property ) || !is_object( $snippet->$property ) )
                continue;
            $o = $snippet->$property->find( $name, null, FALSE );
            if( is_object( $o ) && isset( $o->xmlroot ) && $o->xmlroot instanceof DOMElement && $o->xmlroot->hasAttribute( self::OVERRIDES_ATTRIBUTE ) )
                return $o;
        }
        return null;
    }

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

    /**
     * attribute of the entry of a Prisma Access deployment ( device/cloud/entry ): "yes" set up, "no" not set up; without
     * it nothing says it. Part of the file only, never sent to SCM ( as scm-not-read )
     */
    const DEPLOYED_ATTRIBUTE = 'scm-deployed';

    /** @param bool|null $deployed null: not known */
    public static function setDeployed( DeviceCloud $cloud, ?bool $deployed ): void
    {
        if( $deployed === null )
            $cloud->xmlroot->removeAttribute( self::DEPLOYED_ATTRIBUTE );
        else
            $cloud->xmlroot->setAttribute( self::DEPLOYED_ATTRIBUTE, $deployed ? 'yes' : 'no' );
    }

    /** is a Prisma Access deployment set up? null: nothing says it */
    public static function deployed( DeviceCloud $cloud ): ?bool
    {
        return array( 'yes' => TRUE, 'no' => FALSE )[$cloud->xmlroot->getAttribute( self::DEPLOYED_ATTRIBUTE )] ?? null;
    }

    /** the folder below 'All' that holds the firewalls: folder_level 0 */
    const NGFW_FOLDER = 'ngfw-shared';
    /** the folder below 'All' that holds the Prisma Access deployments */
    const PRISMA_ACCESS_FOLDER = 'Prisma Access';

    /**
     * a Prisma Access deployment that is not set up, or a folder of the Prisma Access part with none in it or below it that
     * is. FALSE when nothing says it ( deployed() is null ), and for every other place
     */
    public static function isNotDeployed( $location ): bool
    {
        if( $location instanceof DeviceCloud )
            return self::deployed( $location ) === FALSE;
        if( !( $location instanceof Container ) )
            return FALSE;
        $top = $location;
        for( $i = 0; $i < 100 && $top->name() !== self::PRISMA_ACCESS_FOLDER; $i++ )
        {
            $top = $top->parentContainer ?? null;
            if( !is_object( $top ) )
                return FALSE;
        }
        foreach( $location->childLocations( TRUE ) as $child )
            if( $child instanceof DeviceCloud && self::deployed( $child ) !== FALSE )
                return FALSE;
        return TRUE;
    }

    /**
     * the folders, Prisma Access deployments and firewalls of an SCM configuration as a tree, in the order of the
     * Configuration Scope of Strata Cloud Manager: a folder, then what is in it - below the top Prisma Access first, then
     * the firewalls by host name ( without one: the serial number ), then the folders and deployments by name
     * @return array spl_object_id => array( 'depth' => 0 for 'All', 'path' => names from the top to this one,
     *               'folder_level' => 0 for ngfw-shared, 1 for a folder in it, …; null: any other place,
     *               'firewalls' => list of DeviceOnPrem directly in this folder ( a firewall: itself ) ), in the order of the tree
     */
    public static function folderTree( $pan ): array
    {
        $children = array();
        $roots = array();
        foreach( array( 'getContainers', 'getDeviceClouds', 'getDeviceOnPrems' ) as $m )
            if( is_object( $pan ) && method_exists( $pan, $m ) )
                foreach( $pan->$m() as $place )
                {
                    $parent = $place->parentContainer ?? null;
                    if( is_object( $parent ) && $parent !== $place )
                        $children[spl_object_id( $parent )][] = $place;
                    else
                        $roots[] = $place;
                }
        $rank = function( $p ) { return $p instanceof DeviceOnPrem ? 0 : ( $p instanceof Container && $p->name() === self::PRISMA_ACCESS_FOLDER ? 1 : 2 ); };
        $sortName = function( $p ) { return $p instanceof DeviceOnPrem ? self::screenName( $p ) : $p->name(); };
        $byName = function( $a, $b ) use ( $rank, $sortName ) {
            return $rank( $a ) <=> $rank( $b ) ?: strnatcasecmp( $sortName( $a ), $sortName( $b ) ) ?: strcmp( $a->name(), $b->name() );
        };
        $tree = array();
        $add = function( $place, array $path, ?int $level ) use ( &$add, &$tree, $children, $byName ) {
            $id = spl_object_id( $place );
            if( isset( $tree[$id] ) )
                return;
            $below = $children[$id] ?? array();
            usort( $below, $byName );
            $isFolder = $place instanceof Container;
            $level = !$isFolder ? null : ( $place->name() === self::NGFW_FOLDER ? 0 : ( $level === null ? null : $level + 1 ) );
            $path[] = $place->name();
            $tree[$id] = array( 'depth' => count( $path ) - 1, 'path' => $path, 'folder_level' => $level,
                'firewalls' => $place instanceof DeviceOnPrem ? array( $place ) : array_values( array_filter( $below, function( $p ) { return $p instanceof DeviceOnPrem; } ) ) );
            foreach( $below as $p )
                $add( $p, $path, $level );
        };
        usort( $roots, $byName );
        foreach( $roots as $place )
            $add( $place, array(), null );
        return $tree;
    }

    /**
     * attributes of the entry of a firewall ( device/on-prem/entry ), as SCM lists the device: model and PAN-OS version it
     * runs. Without them nothing says it. Part of the file only, never sent to SCM
     */
    const MODEL_ATTRIBUTE = 'model';
    const SOFTWARE_VERSION_ATTRIBUTE = 'software-version';

    /** @param array $entry the firewall in the folder / device list of SCM: what it does not say stays as it is */
    public static function setFirewallFacts( DeviceOnPrem $firewall, array $entry ): void
    {
        foreach( array( 'model' => self::MODEL_ATTRIBUTE, 'software_version' => self::SOFTWARE_VERSION_ATTRIBUTE ) as $field => $attribute )
            if( is_string( $entry[$field] ?? null ) && trim( $entry[$field] ) !== '' )
                $firewall->xmlroot->setAttribute( $attribute, trim( $entry[$field] ) );
    }

    /** the model of a firewall ( PA-440 ); null: nothing says it */
    public static function firewallModel( DeviceOnPrem $firewall ): ?string
    {
        $v = $firewall->xmlroot->getAttribute( self::MODEL_ATTRIBUTE );
        return $v !== '' ? $v : null;
    }

    /** the PAN-OS version a firewall runs; null: nothing says it */
    public static function firewallSoftwareVersion( DeviceOnPrem $firewall ): ?string
    {
        $v = $firewall->xmlroot->getAttribute( self::SOFTWARE_VERSION_ATTRIBUTE );
        return $v !== '' ? $v : null;
    }

    /**
     * attribute of the entry of a snippet: "readonly", the type the snippet list of SCM gives it - the tenant can not edit it,
     * e.g. a snippet another tenant shares. Its objects are not predefined. Part of the file only, never sent to SCM
     */
    const SNIPPET_TYPE_ATTRIBUTE = 'scm-type';

    /** @param mixed $type the type of the snippet list; only "readonly" is kept ( predefined: Snippet::setPredefined() ) */
    public static function setSnippetType( Snippet $snippet, $type ): void
    {
        if( $type === 'readonly' )
            $snippet->xmlroot->setAttribute( self::SNIPPET_TYPE_ATTRIBUTE, $type );
        else
            $snippet->xmlroot->removeAttribute( self::SNIPPET_TYPE_ATTRIBUTE );
    }

    /** can the tenant not edit this snippet, as the snippet list of SCM says? */
    public static function isReadonlySnippet( Snippet $snippet ): bool
    {
        return $snippet->xmlroot->getAttribute( self::SNIPPET_TYPE_ATTRIBUTE ) === 'readonly';
    }

    public static function displayName( $location ): ?string
    {
        if( !is_object( $location ) || !isset( $location->xmlroot ) || !( $location->xmlroot instanceof DOMElement ) )
            return null;
        $d = $location->xmlroot->getAttribute( 'display-name' );
        return $d !== '' ? $d : null;
    }

    /** names of the Configuration Scope of Strata Cloud Manager the API does not give: class and API name => name on the screen */
    const SCREEN_NAMES = array(
        'Container' => array( 'All' => 'Global', self::NGFW_FOLDER => 'All Firewalls' ),
        'DeviceCloud' => array( 'Mobile Users' => 'GlobalProtect' ),
    );

    /** the name Strata Cloud Manager shows for a folder, deployment, firewall ( host name ) or snippet; without one its name */
    public static function screenName( $location ): string
    {
        return self::displayName( $location ) ?? self::SCREEN_NAMES[get_class( $location )][$location->name()] ?? $location->name();
    }

    /** a configuration of Strata Cloud Manager / Prisma Access? */
    public static function isSCM( $pan ): bool
    {
        return $pan instanceof BuckbeakConf || $pan instanceof FawkesConf;
    }

    /**
     * SCM: the object a rule / group of $sub names, while the configuration is loaded: the object of the name $sub can
     * use, else a placeholder of $sub itself. Never the placeholder another place made for the same name: the name
     * would be shown at that place, and a variable ("$name") would get the value it has there. The same for scm-api://,
     * scm-export:// and sase-api:// as for a file, where every place has its own.
     * @param string $storeName addressStore, serviceStore, appStore
     * @param bool $created TRUE: no object of this name, it is a placeholder
     */
    public static function memberObject( $sub, string $storeName, $name, &$created = FALSE )
    {
        $created = FALSE;
        $store = $sub->$storeName;
        $o = $store->find( $name, null, TRUE );
        if( $o !== null && !PH::isPlaceholder( $o ) )
            return $o;
        // a placeholder on the way hides the object of a place further up
        if( $o !== null )
            foreach( PH::scmObjectLevels( $sub ) as $level )
                if( $level !== $sub && isset( $level->$storeName ) && is_object( $level->$storeName )
                    && ( $real = $level->$storeName->find( $name, null, FALSE ) ) !== null && !PH::isPlaceholder( $real ) )
                    return $real;
        $created = TRUE;
        return $store->find( $name, null, FALSE ) ?? $store->createTmp( $name );
    }

    /** SCM: the predefined objects are available everywhere: predefined-snippet attached to 'All' in memory only, as a file is loaded (Container::load_from_domxml) */
    public static function attachPredefinedSnippet( $pan ): void
    {
        if( !is_object( $pan ) || !method_exists( $pan, 'findSnippet' ) || !method_exists( $pan, 'findContainer' ) )
            return;
        $all = $pan->findContainer( 'All' );
        $predefined = $pan->findSnippet( 'predefined-snippet' );
        if( $all !== null && $predefined !== null && !in_array( $predefined, (array)$all->getAttachedSnippets(), TRUE ) )
            $all->addSnippet( $predefined, FALSE );
    }

    /**
     * SCM: the names the snippets use, resolved once the whole configuration is loaded (Snippet::resolveReferences) -
     * the same for a file, scm-api:// and scm-export://.
     * @return int TMP objects replaced
     */
    public static function resolveSnippetReferences( $pan ): int
    {
        if( !is_object( $pan ) || !method_exists( $pan, 'getSnippets' ) )
            return 0;
        $places = array();
        foreach( array( 'getContainers', 'getDeviceClouds', 'getDeviceOnPrems', 'getSnippets' ) as $m )
            if( method_exists( $pan, $m ) )
                foreach( $pan->$m() as $h )
                    $places[] = $h;
        Snippet::$attachments++;
        $n = 0;
        foreach( $pan->getSnippets() as $snippet )
            $n += $snippet->resolveReferences( $places );
        self::resolveLogSettings( $places );
        self::resolveUrlCategories( $places );
        return $n;
    }

    /** the URL categories ( custom ones, lists, predefined ) the rules name */
    private static function resolveUrlCategories( array $places ): void
    {
        foreach( $places as $place )
            foreach( get_object_vars( $place ) as $store )
                if( $store instanceof RuleStore )
                    foreach( $store->rules() as $rule )
                        if( isset( $rule->urlCategories ) && $rule->urlCategories instanceof UrlCategoryRuleContainer )
                            $rule->urlCategories->resolveNames();
    }

    /** the log forwarding profiles the rules and zones name - a profile can be loaded after them ( the snippets come first ) */
    private static function resolveLogSettings( array $places ): void
    {
        foreach( $places as $place )
        {
            foreach( get_object_vars( $place ) as $store )
                if( $store instanceof RuleStore )
                    foreach( $store->rules() as $rule )
                        if( method_exists( $rule, 'resolveLogSetting' ) )
                            $rule->resolveLogSetting();
            if( isset( $place->zoneStore ) && is_object( $place->zoneStore ) )
                foreach( $place->zoneStore->getAll() as $zone )
                    $zone->resolveLogSetting();
        }
    }

    /** the places a location's objects go to: a folder / device itself, a snippet the places it is attached to */
    private static function placesOf( $location ): array
    {
        return $location instanceof Snippet ? array_values( ReachedDevices::placesOfSnippet( $location ) ) : array( $location );
    }

    /**
     * the own line of a location: from where a name can reach the firewalls below it - the folders above with their
     * snippets, the location with its snippets, and everything below it with its snippets; of a snippet the line of
     * every place it is attached to, and what its own rules can use (PH::scmObjectLevels)
     * @return array spl_object_id( location ) => TRUE
     */
    public static function ownLine( $location ): array
    {
        static $cache = array();
        $key = spl_object_id( $location ) . '|' . Snippet::$attachments;
        if( isset( $cache[$key] ) && $cache[$key]['of'] === $location )
            return $cache[$key]['line'];
        $line = array();
        foreach( PH::scmObjectLevels( $location ) as $level )
            $line[spl_object_id( $level )] = TRUE;
        foreach( self::placesOf( $location ) as $place )
        {
            foreach( PH::scmResolutionLevels( $place ) as $level )
                $line[spl_object_id( $level )] = TRUE;
            foreach( method_exists( $place, 'childLocations' ) ? $place->childLocations( TRUE ) : array() as $child )
            {
                // the snippets are listed below 'All' as well: only the ones attached to a place count
                if( $child instanceof Snippet )
                    continue;
                foreach( PH::scmResolutionLevels( $child ) as $level )
                    $line[spl_object_id( $level )] = TRUE;
            }
        }
        $cache[$key] = array( 'of' => $location, 'line' => $line );
        return $line;
    }

    /**
     * SCM: what uses an object of the same name further up in the own line of $object - the firewalls below get $object
     * for that name (Panorama: usedVia of ReferenceableObject::getSameNameOverrideInfo). Every level, not the nearest
     * copy only.
     * @return array the referencers
     */
    public static function usesOfUpperCopies( $object ): array
    {
        $location = $object::findLocationOwner( $object );
        if( $location === null || !( self::isNetworkLocation( $location ) ) )
            return array();
        $property = null;
        foreach( get_object_vars( $location ) as $k => $v )
            if( $v === $object->owner )
                $property = $k;
        if( $property === null )
            return array();
        $refs = array();
        foreach( self::placesOf( $location ) as $place )
        {
            $line = null;
            $above = FALSE;
            foreach( PH::scmResolutionLevels( $place ) as $level )
            {
                if( $level === $location )
                {
                    $above = TRUE;
                    continue;
                }
                if( !$above || !isset( $level->$property ) || !is_object( $level->$property ) )
                    continue;
                $copy = $level->$property->find( $object->name(), null, FALSE );
                if( !is_object( $copy ) || $copy === $object || !method_exists( $copy, 'getReferences' ) || PH::isPlaceholder( $copy ) )
                    continue;
                $line = $line ?? self::ownLine( $place );
                foreach( $copy->getReferences() as $ref )
                {
                    $user = $object::findLocationOwner( $ref );
                    if( $user !== null && isset( $line[spl_object_id( $user )] ) )
                        $refs[spl_object_id( $ref )] = $ref;
                }
            }
        }
        return array_values( $refs );
    }

    /**
     * is this object of a folder / device used by a snippet that refers to another object of the same name: the folder
     * overrides the object of the snippet, of 'All' or of a global snippet (Snippet::effectiveObjects)
     * @param callable|null $counts (referencer) => bool: does this use count (null: every use)
     */
    public static function overridesObjectOfSnippet( $object, ?callable $counts = null ): bool
    {
        $location = $object::findLocationOwner( $object );
        if( $location === null || $location instanceof Snippet || !isset( $location->owner ) || !is_object( $location->owner ) || !method_exists( $location->owner, 'getSnippets' ) )
            return FALSE;
        $property = null;
        foreach( get_object_vars( $location ) as $k => $v )
            if( $v === $object->owner )
                $property = $k;
        if( $property === null )
            return FALSE;

        $all = $location->owner->findContainer( 'All' );
        $snippets = array();   // the snippets that refer to an object of this name
        foreach( array_merge( $all !== null ? array( $all ) : array(), $location->owner->getSnippets() ) as $place )
        {
            if( $place === $location || !isset( $place->$property ) || !is_object( $place->$property ) )
                continue;
            $base = $place->$property->find( $object->name(), null, FALSE );
            if( !is_object( $base ) || $base === $object || !method_exists( $base, 'getReferences' ) )
                continue;
            foreach( $base->getReferences() as $ref )
            {
                $user = $object::findLocationOwner( $ref );
                if( $user instanceof Snippet && ( $counts === null || $counts( $ref ) ) )
                    $snippets[spl_object_id( $user )] = $user;
            }
        }
        foreach( $snippets as $snippet )
        {
            $e = $snippet->effectiveObjects( $property, $object->name() );
            if( $e !== null && in_array( $object, $e['at'], TRUE ) )
                return TRUE;
        }
        return FALSE;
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
