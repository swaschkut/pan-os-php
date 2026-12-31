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

    /** @var WeakMap|null place => array( name => servedBy() ) - made anew with every bind */
    private static $served = null;

    /** @var WeakMap|null Panorama loaded / changed, its variables not bound yet: needed() does it */
    private static $pending = null;

    /**
     * Panorama: the variables are bound when something asks for them, not with every load - nothing else than
     * type=variable, the variable check and "where used" of a variable needs them (its uses are places in the XML, no
     * object of a rule), and a Panorama can have thousands of firewalls with overrides
     */
    private static function later( PanoramaConf $pan ): int
    {
        if( self::$pending === null )
            self::$pending = new WeakMap();
        self::$pending[$pan] = TRUE;
        return 0;
    }

    /** the variables of a Panorama are asked for: bound now, when bind() has left it for later */
    private static function needed( $pan ): void
    {
        if( self::$pending === null || !is_object( $pan ) || !isset( self::$pending[$pan] ) )
            return;
        unset( self::$pending[$pan] );
        self::bindPanorama( $pan );
    }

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

    /** the use of a variable this object stands for: array( 'name', 'location', 'definitions' => Variable[], 'taken' => Variable[], 'missing' => names of devices, 'unattached' => bool ) or null */
    public static function of( $object ): ?array
    {
        if( self::$uses === null || !is_object( $object ) || !isset( self::$uses[$object] ) )
            return null;
        return self::$uses[$object];
    }

    /**
     * SCM: who takes the placeholder of a variable ("$name" of a rule in a folder / snippet), and the definition each
     * of them uses - the firewalls / deployments whose chain holds the place of the use; a place that serves no device:
     * the lowest folders it serves (those with no served folder below them). Prisma Access (PH::scmInPrismaAccess: its
     * folders and deployments) is left out - it has no zone protection profile and no zones of its own to name.
     * @return null|array list of array( 'holder' => folder / device, 'chain' => its places nearest first,
     *                    'variable' => Variable|null ) - null: no use of a variable, or no SCM configuration
     */
    public static function servedBy( $object ): ?array
    {
        $u = self::of( $object );
        if( $u === null || !is_object( $u['location'] ) )
            return null;
        $place = $u['location'];
        if( self::$served !== null && isset( self::$served[$place][$u['name']] ) )
            return self::$served[$place][$u['name']];
        $pan = self::rootOf( $place );
        if( !( $pan instanceof BuckbeakConf || $pan instanceof FawkesConf ) || self::$scope === null || !isset( self::$scope[$pan] ) )
            return null;
        $chains = self::$scope[$pan]['chains'];
        $served = array();
        foreach( self::$scope[$pan]['holders'] as $h )
            if( in_array( $place, $chains[spl_object_id( $h )], TRUE ) && !PH::scmInPrismaAccess( $h ) )
                $served[] = $h;
        $takers = array_values( array_filter( $served, function( $h ) { return self::isDevice( $h ); } ) );
        if( count( $takers ) === 0 )
        {
            $above = array();
            foreach( $served as $h )
                foreach( $chains[spl_object_id( $h )] as $level )
                    if( $level !== $h )
                        $above[spl_object_id( $level )] = TRUE;
            $takers = array_values( array_filter( $served, function( $h ) use ( $above ) { return !isset( $above[spl_object_id( $h )] ); } ) );
        }
        $out = array();
        foreach( $takers as $h )
            $out[] = array( 'holder' => $h, 'chain' => $chains[spl_object_id( $h )], 'variable' => self::nearest( $chains[spl_object_id( $h )], $u['name'] ) );
        if( self::$served === null )
            self::$served = new WeakMap();
        $list = isset( self::$served[$place] ) ? self::$served[$place] : array();
        $list[$u['name']] = $out;
        self::$served[$place] = $list;
        return $out;
    }

    /** undefined: used where a firewall / deployment (a place without one: a folder) takes it, and no definition serves any of them */
    public static function isUndefined( $object ): bool
    {
        $u = self::of( $object );
        return $u !== null && !$u['unattached'] && count( $u['taken'] ) === 0 && !self::notLoaded( $u );
    }

    /**
     * the placeholder of a variable (TMP address / zone / service "$name" of a rule / group): shown and filtered as type
     * "variable", not "tmp" - is.tmp means a missing object. Inside it stays the placeholder it is (no value to compute
     * with, not saved).
     */
    public static function isVariablePlaceholder( $object ): bool
    {
        return self::of( $object ) !== null && self::isPlaceholder( $object );
    }

    /**
     * the value a use gets, for display: "10.0.0.1 (from folder-a)"; several values: "differs per firewall: v1 (from
     * A), v2 (from B)"; none: "UNDEFINED" / "unattached". Only values a firewall / deployment takes; for a place no
     * device gets, the values of the folders it serves.
     */
    public static function valueText( $object ): string
    {
        $u = self::of( $object );
        if( $u === null )
            return '';
        $byValue = array();
        foreach( $u['taken'] as $d )
            $byValue[$d->value()][] = self::placeLabel( $d->location() );
        if( count( $byValue ) === 0 )
            return self::notLoaded( $u ) ? 'variables not loaded' : ( $u['unattached'] ? 'unattached' : 'UNDEFINED' );
        $parts = array();
        foreach( $byValue as $v => $from )
            $parts[] = $v . " (from " . implode( ', ', array_unique( $from ) ) . ")";
        $text = count( $parts ) === 1 ? $parts[0] : 'differs per firewall: ' . implode( ', ', $parts );
        if( count( $u['missing'] ) > 0 )
            $text .= "; no value on " . implode( ', ', $u['missing'] );
        return $text;
    }

    /**
     * The value to show wherever a report shows the value of an object:
     *  - the placeholder of a variable ("$name" of a rule / group): the value it gets and where from (valueText())
     *  - an address object whose value is a variable: "$name = " and that text - the object keeps the name of its variable
     *  - anything else: null (the caller shows the value of the object)
     */
    public static function shownValue( $object ): ?string
    {
        $u = self::of( $object );
        if( $u === null )
            return null;
        $text = self::valueText( $object );
        if( $text === '' )
            return null;
        return self::isPlaceholder( $object ) ? $text : $u['name'] . ' = ' . $text;
    }

    /**
     * the values a use of a variable gets - one per definition that serves it, each once (several: it differs per
     * firewall): value => type of the variable (ip-netmask, ip-range, fqdn, zone, …). null: no use of a variable;
     * array(): no definition (undefined, unattached, variables not loaded)
     */
    public static function definedValues( $object ): ?array
    {
        $u = self::of( $object );
        if( $u === null )
            return null;
        $values = array();
        foreach( $u['taken'] as $d )
            if( trim( (string)$d->value() ) !== '' )
                $values[(string)$d->value()] = (string)$d->type();
        return $values;
    }

    /**
     * the addresses of a use of a variable for a report: the IP map of every value it gets (ip-netmask / ip-range), any
     * other value (FQDN, …) by its text in $other. null: no use of a variable, or none with a value
     */
    public static function definedIP4Map( $object, array &$other = array() ): ?IP4Map
    {
        $values = self::definedValues( $object );
        if( $values === null || count( $values ) === 0 )
            return null;
        $map = new IP4Map();
        foreach( $values as $value => $type )
        {
            if( in_array( $type, array( 'ip-netmask', 'ip-range' ), TRUE ) && preg_match( '#^[0-9a-fA-F:.]+(/[0-9]{1,3}|-[0-9a-fA-F:.]+)?$#', $value ) )
                $map->addMap( IP4Map::mapFromText( $value ), TRUE );
            else
                $other[] = $value;
        }
        return $map;
    }

    /** the export the configuration was read from holds no variables: no statement about the value */
    private static function notLoaded( array $u ): bool
    {
        return ( self::rootOf( $u['location'] )->variablesNotLoaded ?? FALSE ) === TRUE;
    }

    /** the variable names used at a place: name => objects */
    public static function usedAt( $location ): array
    {
        self::needed( self::rootOf( $location ) );
        if( self::$usesAt === null || !is_object( $location ) || !isset( self::$usesAt[$location] ) )
            return array();
        return self::$usesAt[$location];
    }

    /** the folders / devices (SCM) of the configuration of $object, as bind() saw them */
    public static function holders( $pan ): array
    {
        self::needed( $pan );
        return ( self::$scope !== null && is_object( $pan ) && isset( self::$scope[$pan] ) ) ? self::$scope[$pan]['holders'] : array();
    }

    /**
     * the devices (firewalls / deployments) that take the value of $variable, and for each the definition it uses:
     * array( array( 'device' => name, 'variable' => Variable ), … ) - for the definitions of a folder / snippet.
     * A Prisma Access deployment as in ReachedDevices: left out when it is not set up, "(not known)" when nothing says it
     */
    public static function devicesServedBy( Variable $variable ): array
    {
        $location = $variable->location();
        $pan = self::rootOf( $location );
        self::needed( $pan );
        if( $pan === null || self::$scope === null || !isset( self::$scope[$pan] ) )
            return array();
        $out = array();
        foreach( self::$scope[$pan]['holders'] as $h )
        {
            if( !self::isDevice( $h ) )
                continue;
            $def = self::nearest( self::$scope[$pan]['chains'][spl_object_id( $h )], $variable->name() );
            if( $def !== $variable )
                continue;
            if( $h instanceof DeviceCloud )
                array_push( $out, ...ReachedDevices::names( ReachedDevices::ofLocation( $h ) ) );
            else
                $out[] = $h->name();
        }
        return $out;
    }

    /**
     * SCM: stores of the variables, uses bound to their definitions. Again after a change of variables
     * (variable-set / variable-remove): the stores are read again, the references made anew. Panorama: later().
     * @return int uses found (Panorama: 0, they are looked for when they are needed)
     */
    public static function bind( $pan ): int
    {
        if( $pan instanceof PanoramaConf )
            return self::later( $pan );
        if( !is_object( $pan ) || !method_exists( $pan, 'getSnippets' ) || !method_exists( $pan, 'getContainers' ) )
            return 0;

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

        return self::bindWith( $pan, $places, $holders, $chains, function( $place ) {
            return array_merge( self::usesOf( $place ), self::xmlUsesOf( $place, FALSE ) );
        } );
    }

    /**
     * Panorama: the variables of the templates, template stacks and the overrides of a firewall in its stack
     * (template-stack/entry/devices/entry[@name=serial]/variable - its ManagedDevice). A firewall takes the nearest of
     * its chain: its override, its stack, the templates of the stack in their order (DeviceVariables::effective); a
     * stack: itself, its templates; a template: itself. Uses: every "$…" in the XML of a template / stack (text, or the
     * name of an entry - an interface address <ip><entry name="$ip"/>); a template in no stack serves no firewall
     * (unattached).
     */
    public static function bindPanorama( PanoramaConf $pan ): int
    {
        $templates = method_exists( $pan, 'getTemplates' ) ? $pan->getTemplates() : array();
        $stacks = method_exists( $pan, 'getTemplatesStacks' ) ? $pan->getTemplatesStacks() : array();
        $devices = array();
        if( isset( $pan->managedFirewallsStore ) && is_object( $pan->managedFirewallsStore ) )
            foreach( $pan->managedFirewallsStore->getAll() as $d )
                if( $d instanceof ManagedDevice && DeviceVariables::stackOf( $d ) !== null )
                    $devices[] = $d;

        foreach( $templates as $t )
            $t->variableStore = new VariableStore( $t, $t->xmlroot instanceof DOMElement ? $t->xmlroot : null );
        foreach( $stacks as $st )
            $st->variableStore = new VariableStore( $st, $st->xmlroot instanceof DOMElement ? $st->xmlroot : null );
        foreach( $devices as $d )
            $d->variableStore = new VariableStore( $d, DeviceVariables::holder( $d ) );

        $chainOfStack = function( TemplateStack $st ) {
            $c = array( $st );
            foreach( array_values( $st->templates ) as $t )
                if( is_object( $t ) )
                    $c[] = $t;
            return $c;
        };
        $chains = array();
        foreach( $devices as $d )
            $chains[spl_object_id( $d )] = array_merge( array( $d ), $chainOfStack( DeviceVariables::stackOf( $d ) ) );
        foreach( $stacks as $st )
            $chains[spl_object_id( $st )] = $chainOfStack( $st );
        foreach( $templates as $t )
            $chains[spl_object_id( $t )] = array( $t );
        $holders = array_merge( $devices, $stacks, $templates );

        return self::bindWith( $pan, array_merge( $templates, $stacks, $devices ), $holders, $chains, function( $place ) {
            return $place instanceof ManagedDevice ? array() : self::xmlUsesOf( $place, TRUE );
        } );
    }

    /**
     * the common part: each use of each place bound to the nearest definition of every holder whose chain holds the
     * place. $usesOf( place ) -> list of array( name, object ).
     */
    private static function bindWith( $pan, array $places, array $holders, array $chains, callable $usesOf ): int
    {
        if( self::$uses === null )
        {
            self::$uses = new WeakMap();
            self::$usesAt = new WeakMap();
            self::$scope = new WeakMap();
        }
        self::$scope[$pan] = array( 'holders' => $holders, 'chains' => $chains );
        self::$served = new WeakMap();

        // the holders each place serves (their chain holds the place)
        $servedBy = array();
        foreach( $holders as $h )
            foreach( $chains[spl_object_id( $h )] as $level )
                $servedBy[spl_object_id( $level )][] = $h;

        $count = 0;
        foreach( $places as $place )
        {
            // per name, not per use: a template with thousands of "$..." uses only some names, and serves up to every firewall
            $at = array();
            foreach( $usesOf( $place ) as list( $name, $object ) )
                $at[$name][] = $object;

            $served = $servedBy[spl_object_id( $place )] ?? array();
            $deploying = FALSE;
            foreach( $served as $h )
                if( self::isDeploying( $h ) )
                {
                    $deploying = TRUE;
                    break;
                }

            foreach( $at as $name => $objects )
            {
                $name = (string)$name;
                $definitions = array();
                $missing = array();
                // what a firewall / deployment takes - not what a folder without one would take
                $taken = array();
                $device = FALSE;
                foreach( $served as $h )
                {
                    $def = self::nearest( $chains[spl_object_id( $h )], $name );
                    $device = $device || self::isDevice( $h );
                    if( $def !== null )
                    {
                        $definitions[spl_object_id( $def )] = $def;
                        if( self::isDevice( $h ) )
                            $taken[spl_object_id( $def )] = $def;
                    }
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

                // 'unattached': no firewall can get a value (a snippet attached nowhere, a template in no stack)
                // 'definitions': every one that serves the place (what counts as a use of a definition); 'taken': the ones a
                // firewall / deployment takes - the values to show; a place no device gets: all of them
                $use = array( 'name' => $name, 'location' => $place, 'definitions' => array_values( $definitions ),
                    'taken' => array_values( $device ? $taken : $definitions ),
                    'missing' => $missing, 'unattached' => !$deploying );
                $users = array();
                foreach( $objects as $object )
                {
                    self::$uses[$object] = $use;
                    $count++;
                    foreach( self::isPlaceholder( $object ) ? $object->getReferences() : array( $object ) as $u )
                        if( is_object( $u ) )
                            $users[] = $u;
                }
                // one list for all definitions (Variable::addUsers): not a reference per use and firewall
                if( count( $users ) > 0 )
                    foreach( $definitions as $def )
                        $def->addUsers( $users );
            }
            self::$usesAt[$place] = $at;
        }
        return $count;
    }

    /** the holders (SCM: folders / devices; Panorama: firewalls / stacks / templates) of a configuration, as bind() saw them */
    public static function placesOf( $pan ): array
    {
        return self::holders( $pan );
    }

    /** the chain of a holder (nearest first), as bind() saw it; the place itself for one that is no holder */
    public static function chainOf( $object ): array
    {
        $pan = self::rootOf( $object );
        self::needed( $pan );
        if( $pan !== null && self::$scope !== null && isset( self::$scope[$pan] ) && isset( self::$scope[$pan]['chains'][spl_object_id( $object )] ) )
            return self::$scope[$pan]['chains'][spl_object_id( $object )];
        return array( $object );
    }

    /**
     * the text uses of a place: every element of its XML (not <variable>) whose text is "$…" and that no placeholder /
     * address object stands for - NAT (to-interface, interface), network, device settings. One VariableXmlUse each.
     */
    private static function xmlUsesOf( $place, bool $all ): array
    {
        $out = array();
        if( !isset( $place->xmlroot ) || !$place->xmlroot instanceof DOMElement )
            return $out;
        $xp = new DOMXPath( $place->xmlroot->ownerDocument );
        // text "$…"; Panorama also the name of an entry ("$…": <ip><entry name="$ip"/> of an interface)
        $q = './/*[starts-with(normalize-space(text()), "$")]' . ( $all ? ' | .//entry[starts-with(@name, "$")]' : '' );
        foreach( $xp->query( $q, $place->xmlroot ) as $el )
        {
            if( !$el instanceof DOMElement )
                continue;
            $byName = $el->nodeName === 'entry' && strpos( $el->getAttribute( 'name' ), '$' ) === 0 && trim( $el->textContent ) === '';
            if( !$byName && DH::firstChildElement( $el ) !== FALSE )
                continue;
            $name = self::variableName( $byName ? $el->getAttribute( 'name' ) : $el->textContent );
            if( $name === null )
                continue;
            $parent = $el->parentNode;
            // SCM: a member of a rule / group stands for an object - its placeholder is the use (usesOf)
            if( !$all && $el->nodeName === 'member' && $parent instanceof DOMElement && in_array( $parent->nodeName, self::OBJECT_LISTS, TRUE ) )
                continue;
            $skip = FALSE;
            for( $p = $el; $p instanceof DOMElement && $p !== $place->xmlroot; $p = $p->parentNode )
            {
                if( $p->nodeName === 'variable' )
                    $skip = TRUE;
                if( !$all && $p->nodeName === 'address' && in_array( $el->nodeName, self::ADDRESS_VALUES, TRUE ) )
                    $skip = TRUE;
                // Panorama: the overrides of the firewalls in a stack are definitions (<devices><entry><variable>)
                if( $p->nodeName === 'devices' && $place instanceof TemplateStack && $p->parentNode === $place->xmlroot )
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
        if( $pan instanceof BuckbeakConf || $pan instanceof FawkesConf || $pan instanceof PanoramaConf )
            self::bind( $pan );
    }

    /** where a definition / use is: SCM the folder / snippet / device; Panorama "template T1", "template stack TS1", "firewall 0011…" */
    public static function placeLabel( $place ): string
    {
        if( $place instanceof Template )
            return "template " . $place->name();
        if( $place instanceof TemplateStack )
            return "template stack " . $place->name();
        if( $place instanceof ManagedDevice )
            return "firewall " . $place->name();
        $l = is_object( $place ) ? PH::getLocationString( $place ) : FALSE;
        return $l !== FALSE ? (string)$l : '-';
    }

    /** a text for a reference of a variable: the rule / group / address object, or the place in the XML */
    public static function referenceLabel( $ref ): string
    {
        if( $ref instanceof VariableXmlUse )
            return $ref->name() . " [" . self::placeLabel( $ref->owner ) . "]";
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
        return $h instanceof DeviceOnPrem || $h instanceof DeviceCloud || $h instanceof ManagedDevice;
    }

    /** a holder a value reaches a firewall through: SCM every folder / device; Panorama a stack or a firewall */
    private static function isDeploying( $h ): bool
    {
        return !( $h instanceof Template );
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
