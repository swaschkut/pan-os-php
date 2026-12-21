<?php
/**
 * ISC License
 *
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
 * Where a variable is used, and which definition gives a firewall its value.
 *
 * A name starting with "$" in a rule, a group or as the value of an address object is a variable: the import makes a
 * placeholder (TMP address / zone / service) for it in the place of the rule / group, an address object keeps it as
 * its value. bind() (once the configuration is loaded) gives every folder / snippet / device a VariableStore and binds
 * each use to the definitions that serve it:
 *   SCM - a use at place L serves every folder / device whose chain (PH::scmResolutionLevels: itself, its snippets,
 *         the parent folders with their snippets up to 'All') holds L. For each of them the nearest definition of the
 *         name in its chain gives the value (as DeviceVariables::effective). Those definitions get the users as
 *         references (where used, unused filter).
 *   A use with no definition for any place: undefined. A firewall / deployment (device) under it without one:
 *   missing for that device. A use in a snippet attached nowhere: unattached (no firewall gets a value).
 * The placeholders stay what they are (TMP) - VariableUses::of() tells they are a variable and how it resolves.
 */
class VariableUses
{
    /** members that stand for objects - their "$…" are placeholders (usesOf), not text */
    const OBJECT_LISTS = array( 'from', 'to', 'source', 'destination', 'service', 'static', 'source-user', 'application',
        'category', 'tag', 'members', 'translated-address' );
    /** the values of an address object - the object itself is the use */
    const ADDRESS_VALUES = array( 'ip-netmask', 'ip-range', 'ip-wildcard', 'fqdn' );

    /** @var WeakMap|null object (placeholder / address object) => array( 'name', 'location', 'definitions', 'missing' ) */
    private static $uses = null;
    /** @var WeakMap|null place => array( name => list of the objects that use it there ) */
    private static $usesAt = null;
    /** @var WeakMap|null configuration => array( 'holders' => [], 'chains' => [spl => levels] ) */
    private static $scope = null;

    /** a name of a variable in a text: "$x", "$x/24" -> "$x"; null when it is not one */
    public static function variableName( $text ): ?string
    {
        if( !is_string( $text ) )
            return null;
        $text = trim( $text );
        if( $text === '' || $text[0] !== '$' || strlen( $text ) < 2 )
            return null;
        return preg_match( '/^(\$[^\s\/]+)/', $text, $m ) ? $m[1] : null;
    }

    /** the use of a variable this object stands for: array( 'name', 'location', 'definitions' => Variable[], 'missing' => names of devices, 'unattached' => bool ) or null */
    public static function of( $object ): ?array
    {
        if( self::$uses === null || !is_object( $object ) || !isset( self::$uses[$object] ) )
            return null;
        return self::$uses[$object];
    }

    /** undefined: used where a firewall / folder takes it, and no definition serves any of them */
    public static function isUndefined( $object ): bool
    {
        $u = self::of( $object );
        return $u !== null && !$u['unattached'] && count( $u['definitions'] ) === 0;
    }

    /** the variable names used at a place: name => objects */
    public static function usedAt( $location ): array
    {
        if( self::$usesAt === null || !is_object( $location ) || !isset( self::$usesAt[$location] ) )
            return array();
        return self::$usesAt[$location];
    }

    /** the folders / devices (SCM) of the configuration of $object, as bind() saw them */
    public static function holders( $pan ): array
    {
        return ( self::$scope !== null && is_object( $pan ) && isset( self::$scope[$pan] ) ) ? self::$scope[$pan]['holders'] : array();
    }

    /**
     * the devices (firewalls / deployments) that take the value of $variable, and for each the definition it uses:
     * array( array( 'device' => name, 'variable' => Variable ), … ) - for the definitions of a folder / snippet
     */
    public static function devicesServedBy( Variable $variable ): array
    {
        $location = $variable->location();
        $pan = self::rootOf( $location );
        if( $pan === null || self::$scope === null || !isset( self::$scope[$pan] ) )
            return array();
        $out = array();
        foreach( self::$scope[$pan]['holders'] as $h )
        {
            if( !self::isDevice( $h ) )
                continue;
            $def = self::nearest( self::$scope[$pan]['chains'][spl_object_id( $h )], $variable->name() );
            if( $def === $variable )
                $out[] = $h->name();
        }
        return $out;
    }

    /**
     * SCM: stores of the variables, uses bound to their definitions. Again after a change of variables
     * (variable-set / variable-remove): the stores are read again, the references made anew.
     * @return int uses found
     */
    public static function bind( $pan ): int
    {
        if( !is_object( $pan ) || !method_exists( $pan, 'getSnippets' ) || !method_exists( $pan, 'getContainers' ) )
            return 0;
        if( self::$uses === null )
        {
            self::$uses = new WeakMap();
            self::$usesAt = new WeakMap();
            self::$scope = new WeakMap();
        }

        $holders = array();
        foreach( array( 'getContainers', 'getDeviceClouds', 'getDeviceOnPrems' ) as $m )
            if( method_exists( $pan, $m ) )
                foreach( $pan->$m() as $h )
                    $holders[] = $h;
        $places = array_merge( $holders, $pan->getSnippets() );

        foreach( $places as $place )
            if( property_exists( $place, 'variableStore' ) )
                $place->variableStore = new VariableStore( $place, isset( $place->xmlroot ) && $place->xmlroot instanceof DOMElement ? $place->xmlroot : null );

        $chains = array();
        foreach( $holders as $h )
            $chains[spl_object_id( $h )] = PH::scmResolutionLevels( $h );
        self::$scope[$pan] = array( 'holders' => $holders, 'chains' => $chains );

        // the folders / devices each place serves (its chain holds the place)
        $servedBy = array();
        foreach( $holders as $h )
            foreach( $chains[spl_object_id( $h )] as $level )
                $servedBy[spl_object_id( $level )][] = $h;

        $count = 0;
        foreach( $places as $place )
        {
            $at = array();
            foreach( array_merge( self::usesOf( $place ), self::xmlUsesOf( $place ) ) as list( $name, $object ) )
            {
                $definitions = array();
                $missing = array();
                $served = $servedBy[spl_object_id( $place )] ?? array();
                foreach( $served as $h )
                {
                    $def = self::nearest( $chains[spl_object_id( $h )], $name );
                    if( $def !== null )
                        $definitions[spl_object_id( $def )] = $def;
                    elseif( self::isDevice( $h ) )
                        $missing[] = $h->name();
                }
                // a place that serves nobody (a snippet attached nowhere): only its own definition
                if( count( $served ) === 0 && isset( $place->variableStore ) && $place->variableStore !== null )
                {
                    $own = $place->variableStore->find( $name );
                    if( $own !== null )
                        $definitions[spl_object_id( $own )] = $own;
                }

                // 'unattached': a snippet attached to no folder / device - no firewall gets a value, nothing is missing
                self::$uses[$object] = array( 'name' => $name, 'location' => $place, 'definitions' => array_values( $definitions ),
                    'missing' => $missing, 'unattached' => count( $served ) === 0 );
                $at[$name][] = $object;
                $count++;

                $users = self::isPlaceholder( $object ) ? $object->getReferences() : array( $object );
                foreach( $definitions as $def )
                    foreach( $users as $u )
                        if( is_object( $u ) )
                            $def->addReference( $u );
            }
            self::$usesAt[$place] = $at;
        }
        return $count;
    }

    /**
     * the text uses of a place: every element of its XML (not <variable>) whose text is "$…" and that no placeholder /
     * address object stands for - NAT (to-interface, interface), network, device settings. One VariableXmlUse each.
     */
    private static function xmlUsesOf( $place ): array
    {
        $out = array();
        if( !isset( $place->xmlroot ) || !$place->xmlroot instanceof DOMElement )
            return $out;
        $xp = new DOMXPath( $place->xmlroot->ownerDocument );
        foreach( $xp->query( './/*[starts-with(normalize-space(text()), "$")]', $place->xmlroot ) as $el )
        {
            if( !$el instanceof DOMElement || DH::firstChildElement( $el ) !== FALSE )
                continue;
            $name = self::variableName( $el->textContent );
            if( $name === null )
                continue;
            $parent = $el->parentNode;
            if( $el->nodeName === 'member' && $parent instanceof DOMElement && in_array( $parent->nodeName, self::OBJECT_LISTS, TRUE ) )
                continue;
            $skip = FALSE;
            for( $p = $el; $p instanceof DOMElement && $p !== $place->xmlroot; $p = $p->parentNode )
            {
                if( $p->nodeName === 'variable' )
                    $skip = TRUE;
                if( $p->nodeName === 'address' && in_array( $el->nodeName, self::ADDRESS_VALUES, TRUE ) )
                    $skip = TRUE;
                // the entry of another place inside this one (not in an SCM export - safety)
                if( $p !== $el && $p->nodeName === 'entry' && $p->parentNode instanceof DOMElement && in_array( $p->parentNode->nodeName, array( 'snippet', 'container', 'device' ), TRUE ) )
                    $skip = TRUE;
            }
            if( !$skip )
                $out[] = array( $name, new VariableXmlUse( $place, $el ) );
        }
        return $out;
    }

    /** a variable set / removed at $location: the stores and the references of its configuration made anew (SCM) */
    public static function rebindFor( $location ): void
    {
        $pan = self::rootOf( $location );
        if( $pan instanceof BuckbeakConf || $pan instanceof FawkesConf )
            self::bind( $pan );
    }

    /** a text for a reference of a variable: the rule / group / address object, or the place in the XML */
    public static function referenceLabel( $ref ): string
    {
        if( $ref instanceof VariableXmlUse )
            return $ref->name() . " [" . PH::getLocationString( $ref->owner ) . "]";
        // the rule of a rule container (source / destination / from / to / service)
        $o = ( is_object( $ref ) && isset( $ref->owner ) && is_object( $ref->owner ) && $ref->owner instanceof Rule ) ? $ref->owner : $ref;
        $where = is_object( $o ) ? PH::getLocationString( $o ) : FALSE;
        $kind = is_object( $o ) ? get_class( $o ) : gettype( $o );
        $name = is_object( $o ) && method_exists( $o, 'name' ) ? $o->name() : '';
        $field = ( $o !== $ref && is_object( $ref ) && isset( $ref->name ) && is_string( $ref->name ) ) ? " (" . $ref->name . ")" : '';
        return $kind . " '" . $name . "'" . $field . ( $where !== FALSE ? " [" . $where . "]" : '' );
    }

    /** list of array( name, object ) of a place: placeholders "$…" of addresses / zones / services, address objects with a variable as value */
    private static function usesOf( $place ): array
    {
        $out = array();
        if( isset( $place->addressStore ) && is_object( $place->addressStore ) )
            foreach( $place->addressStore->all() as $a )
            {
                if( !$a instanceof Address )
                    continue;
                if( $a->isTmpAddr() )
                {
                    $n = self::variableName( $a->name() );
                    if( $n !== null && $n === $a->name() )
                        $out[] = array( $n, $a );
                    continue;
                }
                $n = self::variableName( $a->value() );
                if( $n !== null )
                    $out[] = array( $n, $a );
            }
        if( isset( $place->zoneStore ) && is_object( $place->zoneStore ) )
            foreach( $place->zoneStore->getAll() as $z )
                if( is_object( $z ) && method_exists( $z, 'isTmp' ) && $z->isTmp() && self::variableName( $z->name() ) === $z->name() )
                    $out[] = array( $z->name(), $z );
        if( isset( $place->serviceStore ) && is_object( $place->serviceStore ) )
        {
            $services = $place->serviceStore->all();
            if( method_exists( $place->serviceStore, 'serviceTmpObjects' ) )
                foreach( $place->serviceStore->serviceTmpObjects() as $t )
                    if( !in_array( $t, $services, TRUE ) )
                        $services[] = $t;
            foreach( $services as $s )
                if( $s instanceof Service && $s->isTmpSrv() && self::variableName( $s->name() ) === $s->name() )
                    $out[] = array( $s->name(), $s );
        }
        return $out;
    }

    private static function isPlaceholder( $object ): bool
    {
        if( $object instanceof Address )
            return $object->isTmpAddr();
        if( $object instanceof Service )
            return $object->isTmpSrv();
        return is_object( $object ) && method_exists( $object, 'isTmp' ) && $object->isTmp();
    }

    private static function isDevice( $h ): bool
    {
        return $h instanceof DeviceOnPrem || $h instanceof DeviceCloud;
    }

    /** the first definition of $name in a chain of places, nearest first */
    private static function nearest( array $chain, string $name ): ?Variable
    {
        foreach( $chain as $level )
            if( isset( $level->variableStore ) && $level->variableStore !== null )
            {
                $v = $level->variableStore->find( $name );
                if( $v !== null )
                    return $v;
            }
        return null;
    }

    public static function rootOf( $location )
    {
        for( $cur = $location, $i = 0; is_object( $cur ) && $i < 10; $i++ )
        {
            if( $cur instanceof BuckbeakConf || $cur instanceof FawkesConf || $cur instanceof PanoramaConf )
                return $cur;
            $cur = $cur->owner ?? null;
        }
        return null;
    }
}

/**
 * A use of a variable in the XML of a place that is no object of its own (NAT to-interface, an interface address, a
 * device setting, …): the element and where it is. The reference a Variable gets for it.
 */
class VariableXmlUse
{
    /** the folder / snippet / device (template / template stack) */
    public $owner;
    /** @var DOMElement */
    public $element;

    public function __construct( $owner, DOMElement $element )
    {
        $this->owner = $owner;
        $this->element = $element;
    }

    /** e.g. "nat rule 'r1' / destination-translation / to-interface" */
    public function name(): string
    {
        $parts = array();
        for( $p = $this->element; $p instanceof DOMElement && $p !== ( $this->owner->xmlroot ?? null ); $p = $p->parentNode )
        {
            if( $p->nodeName === 'entry' && $p->hasAttribute( 'name' ) )
            {
                $kind = $p->parentNode instanceof DOMElement ? $p->parentNode->nodeName : 'entry';
                if( $kind === 'rules' && $p->parentNode->parentNode instanceof DOMElement )
                    $kind = $p->parentNode->parentNode->nodeName . ' rule';
                array_unshift( $parts, $kind . " '" . $p->getAttribute( 'name' ) . "'" );
                if( count( $parts ) >= 4 )
                    break;
                continue;
            }
            if( in_array( $p->nodeName, array( 'rules', 'rulebase', 'pre-rulebase', 'post-rulebase', 'security', 'nat' ), TRUE ) && $p !== $this->element )
                continue;
            array_unshift( $parts, $p->nodeName );
        }
        return implode( ' / ', $parts );
    }

    public function xpath(): string
    {
        return DH::elementToPanXPath( $this->element );
    }
}
