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
 * The source / destination / application / service of a rule as a tree: every member of the rule, a group with its members, nested as
 * deep as the configuration is - which object belongs to which group is kept (the ..._resolved_nested_* columns of
 * exportToExcel list the objects of all groups together, each once). Every name is resolved as the firewalls of the
 * rule's location receive it (PH::resolveNameForFirewalls()). The same for an address / service group: objectRows().
 */
class RuleMemberTree
{
    /** node: 'name', 'type', 'value', 'location', 'note', 'children' (null: no group) */
    private static function node( string $name, string $type, string $value = '', string $location = '', string $note = '', ?array $children = null ): array
    {
        return array( 'name' => $name, 'type' => $type, 'value' => $value, 'location' => $location, 'note' => $note, 'children' => $children );
    }

    /** the groups already resolved: location => object => node (a group is used by many rules) */
    private $groups = array();
    /** a group that contains itself was met: the node depends on where it was reached from and is not kept */
    private $loop = FALSE;

    /** @return array side ('source', 'destination', 'application', 'service', NAT: 'source-translation', 'destination-translation') => nodes */
    public function of( $rule ): array
    {
        $location = $rule->owner->owner;
        $out = array();
        foreach( array( 'source', 'destination' ) as $side )
        {
            if( !isset( $rule->$side ) || !is_object( $rule->$side ) )
                continue;
            if( $rule->$side->isAny() )
                $out[$side] = array( self::node( 'any', 'any', 'any' ) );
            else
                $out[$side] = $this->nodes( $rule->$side->getAll(), 'addressStore', $location );
        }
        $apps = isset( $rule->apps ) && is_object( $rule->apps );
        if( $apps )
            $out['application'] = $rule->apps->isAny() ? array( self::node( 'any', 'any', 'any' ) ) : $this->nodes( $rule->apps->getAll(), 'appStore', $location );
        if( isset( $rule->services ) && is_object( $rule->services ) )
        {
            if( $rule->services->isAny() )
                $out['service'] = array( self::node( 'any', 'any', 'any' ) );
            elseif( $rule->services->isApplicationDefault() )
            {
                // the ports of the applications of the rule, each port once with the applications it is for (any: no list)
                $ports = array();
                if( $apps && !$rule->apps->isAny() )
                    self::defaultPorts( $out['application'], $ports );
                ksort( $ports, SORT_NATURAL );
                $children = array();
                foreach( $ports as $port => $names )
                    $children[] = self::node( (string)$port, 'default port', (string)$port, '', ( count( $names ) === 1 ? 'application: ' : count( $names ) . ' applications: ' ) . implode( ', ', $names ) );
                $out['service'] = array( count( $children ) > 0 ? self::node( 'application-default', 'application-default', '', '', '', $children )
                    : self::node( 'application-default', 'application-default', 'application-default' ) );
            }
            else
                $out['service'] = $this->nodes( $rule->services->getAll(), 'serviceStore', $location );
        }
        if( $rule->isAppOverrideRule() )
        {
            if( is_object( $rule->application() ) )
                $out['application'] = $this->nodes( array( $rule->application() ), 'appStore', $location );
            $out['service'] = array( self::node( $rule->protocol() . '/' . $rule->ports(), 'port in the rule', $rule->protocol() . '/' . $rule->ports() ) );
        }
        if( $rule->isNatRule() )
        {
            $out['service'] = is_object( $rule->service ) ? $this->nodes( array( $rule->service ), 'serviceStore', $location ) : array( self::node( 'any', 'any', 'any' ) );
            if( is_object( $rule->snathosts ) && count( $rule->snathosts->getAll() ) > 0 )
                $out['source-translation'] = $this->nodes( $rule->snathosts->getAll(), 'addressStore', $location );
            if( is_object( $rule->dnathost ) )
                $out['destination-translation'] = $this->nodes( array( $rule->dnathost ), 'addressStore', $location );
        }
        return $out;
    }

    private function nodes( array $members, string $store, $location ): array
    {
        $out = array();
        foreach( $members as $member )
            $out[] = $this->resolve( PH::resolveNameForFirewalls( $store, $member->name(), $location ) ?? $member, $store, $location, array() );
        return $out;
    }

    private function resolve( $object, string $store, $location, array $path ): array
    {
        $where = self::placeOf( $object );

        $isApp = $object instanceof App;
        if( $isApp ? !$object->isApplicationGroup() && !$object->isApplicationFilter() && !$object->isContainer() : !method_exists( $object, 'isGroup' ) || !$object->isGroup() )
            return $this->leaf( $object, $where );
        if( $isApp && $object->isPredefined() )
            $where = 'predefined';

        $id = spl_object_id( $object );
        $dynamic = method_exists( $object, 'isDynamic' ) && $object->isDynamic();
        $type = $isApp ? ( $object->isApplicationGroup() ? 'application-group' : ( $object->isApplicationFilter() ? 'application-filter' : 'application-container' ) ) : ( $store === 'serviceStore' ? 'service-group' : ( $dynamic ? 'dynamic address-group' : 'address-group' ) );
        if( isset( $path[$id] ) )
        {
            $this->loop = TRUE;
            return self::node( $object->name(), $type, '', $where, 'group contains itself', array() );
        }
        $at = spl_object_id( $location );
        if( isset( $this->groups[$at][$id] ) )
            return $this->groups[$at][$id];

        $path[$id] = TRUE;
        $before = $this->loop;
        $this->loop = FALSE;
        $children = array();
        foreach( $isApp ? self::appMembers( $object, $location ) : $object->membersForLocation( $location ) as $member )
            $children[] = $this->resolve( $member, $store, $location, $path );
        $note = $dynamic ? 'filter: ' . trim( (string)$object->filter ) : '';
        if( count( $children ) === 0 )
            $note = trim( ( $dynamic ? 'no member in the configuration' : 'empty group' ) . '; ' . $note, '; ' );
        $node = self::node( $object->name(), $type, '', $where, $note, $children );
        if( !$this->loop )
            $this->groups[$at][$id] = $node;
        $this->loop = $before || $this->loop;
        return $node;
    }

    /** the members of an application group (resolved again for the location), filter or container (facebook: facebook-base, …) */
    private static function appMembers( App $app, $location ): array
    {
        if( $app->isApplicationGroup() )
            return array_map( function( $a ) use ( $location ) { return PH::resolveNameForFirewalls( 'appStore', $a->name(), $location ) ?? $a; }, array_values( (array)$app->groupApps() ) );
        if( $app->isApplicationFilter() )
            // the applications themselves: the ones of a container match on their own
            return array_filter( $app->filteredApps(), function( $a ) { return !$a->isApplicationGroup() && !$a->isContainer() && !$a->isTmp(); } );
        return array_values( (array)$app->containerApps() );
    }

    /** collects the default ports of the applications of the nodes: port => names */
    private static function defaultPorts( array $nodes, array &$ports ): void
    {
        foreach( $nodes as $n )
            if( $n['children'] !== null )
                self::defaultPorts( $n['children'], $ports );
            elseif( $n['value'] !== '' )
                foreach( explode( ', ', $n['value'] ) as $port )
                    $ports[$port][$n['name']] = $n['name'];
    }

    /** the default ports of an application: "tcp/80, tcp/8080", "icmp type 8", "ip protocol 50" */
    private static function appPorts( App $app ): string
    {
        $ports = array();
        $app->getAppServiceDefault( FALSE, $ports );
        $ports = array_keys( $ports );
        foreach( array( 'icmp', 'icmp6' ) as $k )
            if( isset( $app->$k ) || isset( $app->{$k . 'sub'} ) )
                $ports[] = $k . ( isset( $app->{$k . 'sub'} ) ? ' type ' . $app->{$k . 'sub'} : '' );
        if( isset( $app->proto ) )
            $ports[] = 'ip protocol ' . $app->proto;
        return implode( ', ', $ports );
    }

    private function leaf( $object, string $where ): array
    {
        $name = $object->name();
        if( $object instanceof App )
        {
            if( $object->isTmp() )
                return self::node( $name, 'missing', '', '', 'not in the configuration / App-ID database' );
            $ports = self::appPorts( $object );
            return self::node( $name, $object->isApplicationCustom() ? 'application-custom' : 'application', $ports, $object->isPredefined() ? 'predefined' : $where, $ports === '' ? 'no default port' : '' );
        }
        if( VariableUses::isVariablePlaceholder( $object ) )
            return self::node( $name, 'variable', VariableUses::valueText( $object ), $where );

        if( $object instanceof Service )
        {
            if( $object->isTmpSrv() )
            {
                // service-http / service-https: predefined, known without an object
                $ports = trim( (string)$object->dstPortMapping()->mappingToText() );
                return $ports !== '' && in_array( $name, array( 'service-http', 'service-https' ), TRUE ) ? self::node( $name, 'service', $ports, 'predefined' )
                    : self::node( $name, 'missing', '', '', 'not in the configuration' );
            }
            $sport = (string)$object->getSourcePort();
            return self::node( $name, 'service', $object->protocol() . '/' . $object->getDestPort(), $where, $sport !== '' ? 'source port: ' . $sport : '' );
        }
        if( $object instanceof EDL )
            return $object->isTmp() ? self::node( $name, 'missing', '', '', 'not in the configuration' )
                : self::node( $name, 'edl', (string)$object->url(), $where, 'external dynamic list (' . $object->type() . ')' );
        if( $object instanceof Region )
            return self::node( $name, 'region', trim( (string)$object->value() ), $where, $object->isPredefined() ? 'predefined region' : '' );
        if( $object->isTmpAddr() )
            return $object->nameIsValidRuleIPEntry() ? self::node( $name, 'ip in the rule', $name )
                : self::node( $name, 'missing', '', '', 'not in the configuration' );
        // the value is a variable ("$net", "$net/24"): what it gets, the text of the object as a note
        if( VariableUses::variableName( $object->value() ) !== null && VariableUses::of( $object ) !== null )
            return self::node( $name, (string)$object->type(), VariableUses::valueText( $object ), $where, 'value: ' . trim( (string)$object->value() ) );
        return self::node( $name, (string)$object->type(), trim( (string)$object->value() ), $where );
    }

    const COLUMNS = array( 'ID' => 6, 'location' => 18, 'rulebase' => 9, 'rule type' => 12, 'rule' => 32, 'disabled' => 9, 'action' => 10, 'from' => 18, 'to' => 18,
        'side' => 14, 'negated' => 9, 'rule member' => 28, 'group path' => 40, 'group' => 28, 'level' => 7, 'object' => 30, 'object type' => 16, 'value' => 34,
        'object location' => 18, 'note' => 34 );

    /**
     * the tree as a list, one row per rule, side and object (every way that leads to it): values in the order of COLUMNS
     * - 'rule member' what the rule itself names, 'group path' the groups from there down to the object, 'group' the one
     * it is a member of (empty: named by the rule). A group without members has a row of its own.
     */
    public function rows( $rule, int $id ): Generator
    {
        $o = $rule->owner->owner;
        $zones = function( string $side ) use ( $rule ): string {
            if( !isset( $rule->$side ) || !is_object( $rule->$side ) || !method_exists( $rule->$side, 'getAll' ) )
                return '';
            $names = array_map( function( $z ) { return $z->name(); }, $rule->$side->getAll() );
            return count( $names ) > 0 ? implode( ', ', $names ) : 'any';
        };
        $head = array( $id, self::place( $o ), $rule->isPreRule() ? 'pre' : ( $rule->isPostRule() ? 'post' : '' ),
            $rule->ruleNature(), $rule->name(), $rule->isDisabled() ? 'yes' : 'no', $rule->isSecurityRule() || $rule->isDefaultSecurityRule() ? (string)$rule->action() : '',
            $zones( 'from' ), $zones( 'to' ) );
        foreach( $this->of( $rule ) as $side => $nodes )
        {
            $negated = '';
            if( ( $side === 'source' || $side === 'destination' ) && method_exists( $rule, $side . 'IsNegated' ) )
                $negated = $rule->{$side . 'IsNegated'}() ? 'yes' : 'no';
            foreach( $nodes as $node )
                foreach( self::flat( $node, array() ) as list( $path, $leaf ) )
                    yield array_merge( $head, array( $side, $negated, $node['name'], implode( ' > ', $path ), count( $path ) ? end( $path ) : '', count( $path ),
                        $leaf['name'], $leaf['type'], $leaf['value'], $leaf['location'], $leaf['note'] ) );
        }
    }

    const OBJECT_COLUMNS = array( 'ID' => 6, 'location' => 18, 'name' => 30, 'type' => 20, 'member' => 30, 'member type' => 20, 'group path' => 40, 'group' => 28,
        'level' => 7, 'object' => 30, 'object type' => 16, 'value' => 34, 'object location' => 18, 'note' => 34 );

    /**
     * an address / service object or group as a list, one row per object (every way that leads to it): values in the
     * order of OBJECT_COLUMNS - 'member' what the group itself names, 'group path' the groups from the group down to the
     * object, 'group' the one that holds it. Resolved as the firewalls of the location of the group receive it. An
     * object that is no group, and a group without members: one row.
     * @param string $store addressStore, serviceStore
     */
    public function objectRows( $object, string $store, int $id ): Generator
    {
        $o = $object->owner->owner;
        $node = $this->resolve( $object, $store, $o, array() );
        $head = array( $id, self::placeOf( $object ), $node['name'], $node['type'] );
        foreach( $node['children'] === null || count( $node['children'] ) === 0 ? array( null ) : $node['children'] as $member )
            foreach( $member === null ? array( array( array(), $node ) ) : self::flat( $member, array( $node['name'] ) ) as list( $path, $leaf ) )
                yield array_merge( $head, array( $member['name'] ?? '', $member['type'] ?? '', implode( ' > ', $path ), count( $path ) ? end( $path ) : '', count( $path ),
                    $leaf['name'], $leaf['type'], $leaf['value'], $leaf['location'], $leaf['note'] ) );
    }

    /**
     * the action exportResolvedToExcel of type=rule / address / service: the rows of all objects into one workbook
     * @param callable $rowsOf (object, number) => rows
     */
    public static function writeWorkbook( string $filename, string $sheet, array $columns, array $objects, callable $rowsOf, string $what ): void
    {
        if( strtolower( pathinfo( $filename, PATHINFO_EXTENSION ) ) !== 'xlsx' )
            derr( "exportResolvedToExcel writes an Excel workbook - the file name must end with .xlsx, given: '" . $filename . "'", null, FALSE );
        if( isset( $_SERVER['REQUEST_METHOD'] ) )
            $filename = "project/html/".$filename;

        $xlsx = new XlsxWriter( $filename, $sheet, $columns );
        $rows = 0;
        foreach( array_values( $objects ) as $i => $object )
            foreach( $rowsOf( $object, $i + 1 ) as $row )
            {
                $xlsx->row( $row );
                $rows++;
            }
        $xlsx->close();
        PH::print_stdout( " * " . count( $objects ) . " " . $what . ", " . $rows . " row(s) written to " . $filename );
    }

    /**
     * the groups that lead to every object of $group, as expand() goes through it: a group is visited once, an object two
     * nested groups hold has the first way. For the lists of exportToExcel, which name every object once - objectRows()
     * has every way.
     * @return array name of the object => string[] the groups: $group, …, the one that holds the object
     */
    public static function firstPaths( $group, $location ): array
    {
        $paths = array();
        $seen = array( $group->name() => TRUE );
        $walk = function( $g, array $path ) use ( &$walk, &$paths, &$seen, $location ) {
            $path[] = $g->name();
            foreach( $g->membersForLocation( $location ) as $member )
            {
                $name = $member->name();
                if( !$member->isGroup() )
                    $paths[$name] = $paths[$name] ?? $path;
                elseif( !isset( $seen[$name] ) )
                {
                    $seen[$name] = TRUE;
                    $walk( $member, $path );
                }
            }
        };
        $walk( $group, array() );
        return $paths;
    }

    /**
     * ..._resolved_nested_group of a rule: line for line beside ..._resolved_nested_name the groups an object comes from
     * ("G-ALL > G-WEB"), empty for an object the rule names itself
     * @param array $members address / service objects of the rule
     * @return string[]
     */
    public static function groupLines( array $members, $location ): array
    {
        $lines = array();
        foreach( $members as $member )
        {
            if( !$member->isGroup() )
            {
                $lines[] = '';
                continue;
            }
            $paths = self::firstPaths( $member, $location );
            $visited = array();
            foreach( $member->expand( FALSE, $visited, $location ) as $object )
                $lines[] = implode( ' > ', $paths[$object->name()] ?? array() );
        }
        return $lines;
    }

    /** "parent of nested member" of a group: line for line beside "nested members" the group that holds the object */
    public static function parentLines( $group, $location ): array
    {
        $paths = self::firstPaths( $group, $location );
        $visited = array();
        $lines = array();
        foreach( $group->expand( FALSE, $visited, $location ) as $object )
        {
            $path = $paths[$object->name()] ?? array();
            $lines[] = count( $path ) ? end( $path ) : '';
        }
        return $lines;
    }

    /** "member type" of a group: line for line beside its members address / address-group, service / service-group, region */
    public static function memberTypes( $group ): array
    {
        $types = array();
        foreach( $group->members() as $member )
            $types[] = ( $group instanceof ServiceGroup ? 'service' : ( method_exists( $member, 'isRegion' ) && $member->isRegion() ? 'region' : 'address' ) ) . ( $member->isGroup() ? '-group' : '' );
        return $types;
    }

    /** where an object is defined: the location, shared for the top of a firewall / Panorama, predefined */
    private static function placeOf( $object ): string
    {
        if( !isset( $object->owner->owner ) || !is_object( $object->owner->owner ) )
            return '';
        foreach( array( 'isPredefinedStore', 'isPredefinedRegionStore' ) as $m )
            if( method_exists( $object->owner, $m ) && $object->owner->$m() )
                return 'predefined';
        return self::place( $object->owner->owner );
    }

    private static function place( $o ): string
    {
        return $o->isPanorama() || $o->isFirewall() ? 'shared' : (string)$o->name();
    }

    private static function flat( array $node, array $path ): Generator
    {
        if( $node['children'] === null || count( $node['children'] ) === 0 )
        {
            yield array( $path, $node );
            return;
        }
        $path[] = $node['name'];
        foreach( $node['children'] as $child )
            foreach( self::flat( $child, $path ) as $row )
                yield $row;
    }
}
