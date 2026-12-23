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
 * The source / destination / service of a rule as a tree: every member of the rule, a group with its members, nested as
 * deep as the configuration is - which object belongs to which group is kept (the ..._resolved_nested_* columns of
 * exportToExcel list the objects of all groups together, each once). Every name is resolved as the firewalls of the
 * rule's location receive it (PH::resolveNameForFirewalls()).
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

    /** @return array side ('source', 'destination', 'service', NAT: 'source-translation', 'destination-translation') => nodes */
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
        if( isset( $rule->services ) && is_object( $rule->services ) )
        {
            if( $rule->services->isAny() )
                $out['service'] = array( self::node( 'any', 'any', 'any' ) );
            elseif( $rule->services->isApplicationDefault() )
                $out['service'] = array( self::node( 'application-default', 'application-default', 'application-default' ) );
            else
                $out['service'] = $this->nodes( $rule->services->getAll(), 'serviceStore', $location );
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
        $where = '';
        if( isset( $object->owner->owner ) && is_object( $object->owner->owner ) )
        {
            $o = $object->owner->owner;
            $where = $o->isPanorama() || $o->isFirewall() ? 'shared' : (string)$o->name();
        }

        if( !method_exists( $object, 'isGroup' ) || !$object->isGroup() )
            return $this->leaf( $object, $where );

        $id = spl_object_id( $object );
        $dynamic = method_exists( $object, 'isDynamic' ) && $object->isDynamic();
        $type = $store === 'serviceStore' ? 'service-group' : ( $dynamic ? 'dynamic address-group' : 'address-group' );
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
        foreach( $object->membersForLocation( $location ) as $member )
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

    private function leaf( $object, string $where ): array
    {
        $name = $object->name();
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
        $head = array( $id, $o->isPanorama() || $o->isFirewall() ? 'shared' : (string)$o->name(), $rule->isPreRule() ? 'pre' : ( $rule->isPostRule() ? 'post' : '' ),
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
