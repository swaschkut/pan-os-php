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
 * Where the configuration of a location goes: the firewalls and Prisma Access deployments that get what a folder,
 * a snippet, a device group - or a rule in one of them - holds. One implementation for the filters
 * ( type=device: folder is.unused / snippet is.unused, type=rule: location is.unused ) and the column
 * "reached_devices" of the rule, address and service export ( actions=exportToExcel:…,ReachedDevices ) and of the
 * folders and snippets ( type=device actions=exportToExcel ).
 *
 * Strata Cloud Manager / Prisma Access ( BuckbeakConf, FawkesConf ):
 *  - a firewall ( DeviceOnPrem ) reaches itself
 *  - a Prisma Access deployment ( DeviceCloud: Remote Networks, Service Connections, Mobile Users, … ) reaches
 *    itself when it is set up. Every tenant holds these folders, set up or not; an export with the Prisma Access areas
 *    says it ( PanSCMExportConnector::deploymentStates(), kept in the XML: SCMCommon::deployed() ): set up - reached,
 *    not set up - nothing is reached, not said - counted as reached and marked "(not known)"
 *  - a folder ( Container ) reaches the firewalls and deployments in it and in the folders below it
 *  - a snippet reaches what the folders and devices reach that it is attached to
 * Panorama:
 *  - a device group reaches the firewalls ( serial, with the vsys when not only vsys1 ) in it and in the device
 *    groups below it; 'shared' reaches the firewalls of every device group
 *  - a rule: of these, the ones its target names ( or, negated, does not name )
 * A firewall configuration ( PANConf ) and a template reach nothing here: an empty list.
 */
class ReachedDevices
{
    /** the mark of a Prisma Access deployment: the configuration does not say whether it is set up */
    const NOT_KNOWN = ' (not known)';

    /**
     * @param object|null $location Container, DeviceCloud, DeviceOnPrem, Snippet, DeviceGroup, PanoramaConf ( shared ), …
     * @return array key => array( 'name' => text for a report, 'serial' => serial number or null, 'vsys' => array of
     *               vsys names ( Panorama ) , 'screen' => SCM: 'name' with the host name of a firewall / the name the screen shows, 'known' => FALSE for a Prisma Access deployment nothing says it is set up ), sorted by key
     */
    public static function ofLocation( $location ): array
    {
        $result = array();
        if( !is_object( $location ) )
            return $result;
        $class = get_class( $location );

        if( $class === 'DeviceOnPrem' )
            $result[$location->name()] = array( 'name' => $location->name(), 'serial' => $location->name(), 'vsys' => array(), 'screen' => SCMCommon::screenName( $location ), 'known' => TRUE );
        elseif( $class === 'DeviceCloud' )
        {
            $deployed = SCMCommon::deployed( $location );
            $mark = $deployed === null ? self::NOT_KNOWN : '';
            if( $deployed !== FALSE )
                $result[$location->name()] = array( 'name' => $location->name() . $mark, 'serial' => null, 'vsys' => array(), 'screen' => SCMCommon::screenName( $location ) . $mark, 'known' => $deployed === TRUE );
        }
        elseif( $class === 'Container' )
        {
            // ( the snippets are listed below 'All' as well: they are no place a configuration is pushed to )
            foreach( $location->childLocations( TRUE ) as $child )
                if( in_array( get_class( $child ), array( 'DeviceOnPrem', 'DeviceCloud' ), TRUE ) )
                    $result += self::ofLocation( $child );
        }
        elseif( $class === 'Snippet' )
        {
            foreach( self::placesOfSnippet( $location ) as $place )
                $result += self::ofLocation( $place );
        }
        elseif( $class === 'DeviceGroup' )
            $result = self::ofPanoramaDevices( $location->getDevicesInGroup( TRUE ) );
        elseif( $class === 'PanoramaConf' )
        {
            $devices = array();
            foreach( $location->getDeviceGroups() as $deviceGroup )
                foreach( $deviceGroup->getDevicesInGroup() as $serial => $device )
                {
                    if( !isset( $devices[$serial] ) )
                        $devices[$serial] = array( 'serial' => $serial, 'vsyslist' => array() );
                    foreach( $device['vsyslist'] ?? array() as $vsys )
                        $devices[$serial]['vsyslist'][$vsys] = $vsys;
                }
            $result = self::ofPanoramaDevices( $devices );
        }

        ksort( $result );
        return $result;
    }

    /**
     * the folders and devices a snippet is attached to
     * @param Snippet $snippet
     * @return array name => Container / DeviceCloud / DeviceOnPrem
     */
    public static function placesOfSnippet( $snippet ): array
    {
        $places = array();
        $config = $snippet->owner ?? null;
        if( !is_object( $config ) )
            return $places;
        $all = array();
        foreach( array( 'getContainers', 'getDeviceClouds', 'getDeviceOnPrems' ) as $method )
            if( method_exists( $config, $method ) )
                foreach( $config->$method() as $place )
                    $all[] = $place;
        foreach( $all as $place )
            if( method_exists( $place, 'getAttachedSnippetNames' ) && in_array( $snippet->name(), $place->getAttachedSnippetNames(), TRUE ) )
                $places[$place->name()] = $place;
        return $places;
    }

    /**
     * @param Rule $rule
     * @return array as ofLocation(): what the rule reaches - its location, on Panorama narrowed by its target
     */
    public static function ofRule( $rule ): array
    {
        $location = self::locationOfRule( $rule );
        $result = self::ofLocation( $location );
        if( $location === null || !in_array( get_class( $location ), array( 'DeviceGroup', 'PanoramaConf' ), TRUE ) || !method_exists( $rule, 'targets' ) )
            return $result;

        $targets = $rule->targets();
        if( !is_array( $targets ) || count( $targets ) == 0 )
            return $result;
        $negated = (bool)$rule->target_isNegated();
        $narrowed = array();
        foreach( $result as $key => $device )
        {
            $serial = $device['serial'];
            if( !isset( $targets[$serial] ) )
            {
                if( $negated )
                    $narrowed[$key] = $device;
                continue;
            }
            // a target without vsys: the whole firewall; with vsys: these vsys of it
            $targetVsys = $targets[$serial];
            if( count( $targetVsys ) == 0 )
                $vsys = $negated ? null : $device['vsys'];
            else
                $vsys = $negated ? array_diff_key( $device['vsys'], $targetVsys ) : array_intersect_key( $device['vsys'], $targetVsys );
            if( $vsys === null || ( count( $device['vsys'] ) > 0 && count( $vsys ) == 0 ) )
                continue;
            $narrowed[$key] = self::panoramaDevice( $serial, $vsys );
        }
        return $narrowed;
    }

    /**
     * what the rules reach that use an object ( address, service, a group ), directly or through a group that holds it:
     * every rule "where used" lists, also a disabled one - a rule in a place pushed nowhere adds nothing. A use taken
     * over from an object of the same name further up ( ObjStore::adoptNestedReferences ) counts for the firewalls of
     * the object's own location only: the others get the object further up
     * @param object $object
     * @return array|null as ofLocation(); null: a firewall configuration, nothing to say
     */
    public static function ofObject( $object ): ?array
    {
        $location = $object::findLocationOwner( $object );
        if( $location === null || in_array( get_class( $location ), array( 'PANConf', 'VirtualSystem' ), TRUE ) )
            return null;
        $own = $adopted = array();
        foreach( $object->getReferences() as $ref )
            if( $object->isAdoptedReference( $ref ) )
                $adopted[] = $ref;
            else
                $own[] = $ref;
        $result = self::ofReferences( $object, $own );
        if( count( $adopted ) > 0 )
            $result += array_intersect_key( self::ofLocation( $location ), self::ofReferences( $object, $adopted ) );
        ksort( $result );
        return $result;
    }

    /** what the rules reach that are among $references of $object or use a group that is */
    private static function ofReferences( $object, array $references ): array
    {
        $result = array();
        $locations = array();
        $seen = array( spl_object_id( $object ) => TRUE );
        $open = array( $references );
        while( ( $current = array_pop( $open ) ) !== null )
            foreach( $current as $ref )
            {
                if( isset( $seen[spl_object_id( $ref )] ) )
                    continue;
                $seen[spl_object_id( $ref )] = TRUE;
                if( $ref instanceof AddressGroup || $ref instanceof ServiceGroup )
                {
                    $open[] = $ref->getReferences();
                    continue;
                }
                // the source / destination / services of a rule, or the rule itself ( NAT translation )
                $rule = $ref instanceof Rule ? $ref : ( $ref->owner ?? null );
                if( !( $rule instanceof Rule ) || ( $rule !== $ref && isset( $seen[spl_object_id( $rule )] ) ) )
                    continue;
                $seen[spl_object_id( $rule )] = TRUE;
                // every rule of a location reaches the same ( Panorama: every one without a target ): once per location
                $ruleLocation = self::locationOfRule( $rule );
                if( $ruleLocation === null )
                    continue;
                if( !in_array( get_class( $ruleLocation ), array( 'DeviceGroup', 'PanoramaConf' ), TRUE ) || !method_exists( $rule, 'targets' ) || empty( $rule->targets() ) )
                {
                    if( isset( $locations[spl_object_id( $ruleLocation )] ) )
                        continue;
                    $locations[spl_object_id( $ruleLocation )] = TRUE;
                }
                foreach( self::ofRule( $rule ) as $key => $device )
                    $result[$key] = !isset( $result[$key] ) || count( $device['vsys'] ) == 0 ? $device
                        : self::panoramaDevice( (string)$device['serial'], $result[$key]['vsys'] + $device['vsys'] );
            }
        return $result;
    }

    /**
     * @param Rule $rule
     * @return object|null the location the rule is in ( 'shared' of a Panorama: the PanoramaConf )
     */
    public static function locationOfRule( $rule )
    {
        $store = $rule->owner ?? null;
        $location = is_object( $store ) ? ( $store->owner ?? null ) : null;
        return is_object( $location ) ? $location : null;
    }

    /**
     * @param object|null $location
     * @return bool|null TRUE: nothing is reached ( a folder with no firewall and no Prisma Access deployment in it or
     *                   below it - one that is not set up does not count -, a snippet attached to no such place, a
     *                   device group with no firewall in it or below it ); null: a location that is pushed nowhere by its nature ( firewall, template )
     */
    public static function isUnused( $location )
    {
        if( !is_object( $location ) || !in_array( get_class( $location ), array( 'Container', 'DeviceCloud', 'DeviceOnPrem', 'Snippet', 'DeviceGroup', 'PanoramaConf' ), TRUE ) )
            return null;
        return count( self::ofLocation( $location ) ) == 0;
    }

    /**
     * @param array $reached the result of ofLocation() / ofRule()
     * @return string[] one text per device, for a cell of a report
     */
    public static function names( array $reached ): array
    {
        $names = array();
        foreach( $reached as $device )
            $names[] = $device['name'];
        return $names;
    }

    /**
     * SCM: the same entries as names(), line for line, a firewall by its host name ( without one: the serial number ), a
     * deployment by the name the screen of Strata Cloud Manager shows - column "reached_devices_resolved"
     * @param array $reached the result of ofLocation() / ofRule() / ofObject()
     * @return string[]
     */
    public static function screenNames( array $reached ): array
    {
        $names = array();
        foreach( $reached as $device )
            $names[] = $device['screen'] ?? $device['name'];
        return $names;
    }

    /**
     * @param array $devices serial => array( 'serial' =>, 'vsyslist' => array ) as DeviceGroup::getDevicesInGroup() gives it
     */
    private static function ofPanoramaDevices( array $devices ): array
    {
        $result = array();
        foreach( $devices as $serial => $device )
            $result[(string)$serial] = self::panoramaDevice( (string)$serial, $device['vsyslist'] ?? array() );
        return $result;
    }

    /** one firewall of a Panorama: the serial, with its vsys when it is not only vsys1 */
    private static function panoramaDevice( string $serial, array $vsys ): array
    {
        ksort( $vsys );
        $name = $serial;
        if( count( $vsys ) > 1 || ( count( $vsys ) == 1 && key( $vsys ) !== 'vsys1' ) )
            $name = $serial . '/' . implode( ',', array_keys( $vsys ) );
        return array( 'name' => $name, 'serial' => $serial, 'vsys' => $vsys, 'known' => TRUE );
    }
}
