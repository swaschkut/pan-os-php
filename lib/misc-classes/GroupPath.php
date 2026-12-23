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
}
