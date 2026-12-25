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
 * The groups the members of a rule / group come from: exportToExcel / exportToHtml with ResolveGroupPath (type=rule,
 * address, service) - lists that go line for line with the members expand() gives. Firewall, Panorama and SCM.
 */
class GroupPath
{
    /**
     * the groups that lead to every object of $group, as expand() goes through it: a group is visited once, an object two
     * nested groups hold has the first way.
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
     * ("G-ALL > G-WEB"), "---" for an object the rule names itself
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
                // never empty: a cell drops empty lines, every later group then stood beside the wrong name
                $lines[] = self::NO_GROUP;
                continue;
            }
            $paths = self::firstPaths( $member, $location );
            $visited = array();
            foreach( $member->expand( FALSE, $visited, $location ) as $object )
                $lines[] = implode( ' > ', $paths[$object->name()] ?? array() );
        }
        return $lines;
    }

    /** the line of an entry that comes from no group */
    const NO_GROUP = '---';

    /** "parent of nested member" of a group: line for line beside "nested members" the group that holds the object */
    public static function parentLines( $group, $location ): array
    {
        $paths = self::firstPaths( $group, $location );
        $visited = array();
        $lines = array();
        foreach( $group->expand( FALSE, $visited, $location ) as $object )
        {
            $path = $paths[$object->name()] ?? array();
            $lines[] = count( $path ) ? end( $path ) : self::NO_GROUP;
        }
        return $lines;
    }

    /** "member type" of a group: line for line beside its members what each one is, in the words of typeOf() */
    public static function memberTypes( $group ): array
    {
        $types = array();
        foreach( $group->members() as $member )
            $types[] = self::typeOf( $member ) !== '' ? self::typeOf( $member ) : self::NO_GROUP;
        return $types;
    }

    /**
     * What an entry of a rule / a member of a group is, in the words of the "type" column of the address and service
     * reports:
     *  - address: ip-netmask, ip-range, ip-wildcard, fqdn; address group: group-static, group-dynamic; region; EDL
     *  - service: service-tcp, service-udp (also the predefined service-http / service-https); service group: group
     *  - a variable ($name): variable
     *  - a name no object has: an address written into the rule itself by its form (ip-netmask, ip-range), else tmp;
     *    a service: unknown
     */
    public static function typeOf( $object ): string
    {
        if( !is_object( $object ) )
            return '';
        if( VariableUses::isVariablePlaceholder( $object ) )
            return 'variable';
        if( method_exists( $object, 'isEDL' ) && $object->isEDL() )
            return 'EDL';
        if( method_exists( $object, 'isRegion' ) && $object->isRegion() )
            return 'region';
        if( $object instanceof ServiceGroup )
            return 'group';
        if( $object instanceof AddressGroup )
            return $object->isDynamic() ? 'group-dynamic' : 'group-static';
        if( $object instanceof Service )
        {
            if( $object->isTmpSrv() )
                return in_array( $object->name(), array( 'service-http', 'service-https' ), TRUE ) ? 'service-tcp' : 'unknown';
            return $object->isTcp() ? 'service-tcp' : 'service-udp';
        }
        if( $object instanceof Address )
        {
            if( !$object->isTmpAddr() )
                return (string)$object->type();
            // an address written into the rule itself ("10.0.0.1", "10.0.0.0/24", "10.0.0.1-10.0.0.9")
            $name = $object->name();
            $ip = function( string $t ): bool { return filter_var( $t, FILTER_VALIDATE_IP ) !== FALSE; };
            $range = explode( '-', $name );
            if( count( $range ) === 2 && $ip( $range[0] ) && $ip( $range[1] ) )
                return 'ip-range';
            $net = explode( '/', $name );
            if( $ip( $net[0] ) && ( count( $net ) === 1 || ( count( $net ) === 2 && ctype_digit( $net[1] ) && (int)$net[1] <= 128 ) ) )
                return 'ip-netmask';
            return 'tmp';
        }
        return '';
    }

    /** ..._resolved_type of a rule: line for line beside source / destination / service what each entry is; any, application-default: no line */
    public static function typeLines( $container ): array
    {
        if( !is_object( $container ) || ( method_exists( $container, 'isAny' ) && $container->isAny() )
            || ( method_exists( $container, 'isApplicationDefault' ) && $container->isApplicationDefault() ) )
            return array();
        $lines = array();
        foreach( $container->getAll() as $member )
            $lines[] = self::typeOf( $member ) !== '' ? self::typeOf( $member ) : self::NO_GROUP;
        return $lines;
    }
}
