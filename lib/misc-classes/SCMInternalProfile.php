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
 * Security profile sections of Strata Cloud Manager the public API does not have (SCMCommon::INTERNAL_GAPS: antivirus
 * decoder actions, inline ML models, inline cloud analysis, rule action 'default', advanced DNS security): read and
 * written through the internal UI API - the calls of the SCM web UI.
 *
 * One implementation for both ways to a tenant: type=scm-changes / type=scm-apply (a changed SCM configuration) and
 * scm_pa_xml_to_change.php / scm_pa_change.php (an export folder). What is here: which part of a profile is internal
 * (sides), the comparison of an entry with the live one, the decision what an edit may do (plan: a section changed in
 * SCM since the change was made is a conflict and is not overwritten) and the request of the edit (editBody). The HTTP
 * calls stay with the tools.
 */
class SCMInternalProfile
{
    /** prefix of the profile type => object type of GET /api/config/v9.2/Objects/<type> */
    const TYPES = array(
        'profiles/vulnerability' => 'VulnerabilityProtectionSecurityProfiles',
        'profiles/spyware' => 'AntiSpywareSecurityProfiles',
        'profiles/dns-security' => 'DnsSecurityProfiles',
        'profiles/virus-and-wildfire-analysis' => 'WildFireAndAntivirusSecurityProfiles',
    );
    const EDIT_PATH = '/api/config/v9.2/multiConfigure';
    /** the Prisma Access deployment folders: 'type=cloud' for the internal UI API, every other folder 'container' */
    const CLOUD_FOLDERS = array( 'Mobile Users', 'Mobile Users Explicit Proxy', 'Remote Networks', 'Service Connections',
        'mobile-users-gp', 'mobile-users-ep', 'remote-networks', 'service-connections' );

    public static function folderType( $folder ): string
    {
        return in_array( $folder, self::CLOUD_FOLDERS, TRUE ) ? 'cloud' : 'container';
    }

    /** URL that reads one profile */
    public static function getUrl( string $host, string $prefix, $folder, $name ): string
    {
        return "https://" . $host . "/api/config/v9.2/Objects/" . self::TYPES[$prefix] . "?"
            . http_build_query( array( 'folder' => $folder, 'type' => self::folderType( $folder ), 'name' => $name ), '', '&', PHP_QUERY_RFC3986 );
    }

    /** the entry named $name of an answer of getUrl(), null: not there */
    public static function entryOf( $json, $name )
    {
        $entries = is_array( $json ) && isset( $json['result']['entry'] ) ? $json['result']['entry'] : array();
        if( isset( $entries['@name'] ) )
            $entries = array( $entries );
        foreach( (array)$entries as $en )
            if( is_array( $en ) && isset( $en['@name'] ) && $en['@name'] === $name )
                return $en;
        return null;
    }

    /** differences between the wanted entry and the live entry (sections of the wanted entry only, @ meta data ignored) */
    public static function diff( $want, $live, $path = '' )
    {
        $diffs = array();
        foreach( $want as $k => $v )
        {
            if( is_string($k) && $k !== '' && $k[0] == '@' )
                continue;
            if( !is_array($live) || !array_key_exists($k, $live) )
            {
                $diffs[] = $path . $k . " missing";
                continue;
            }
            if( self::norm($v) !== self::norm($live[$k]) )
                $diffs[] = $path . $k;
        }
        return $diffs;
    }

    public static function norm( $v )
    {
        if( is_object($v) )
            $v = (array)$v;
        if( !is_array($v) )
            return json_encode( (string)$v );
        if( count($v) == 0 )
            return '{}';
        $out = array();
        foreach( $v as $k => $x )
            if( !( is_string($k) && $k !== '' && $k[0] == '@' && $k !== '@name' ) )
                $out[$k] = self::norm($x);
        if( array_keys($out) !== range(0, count($out) - 1) )
            ksort( $out );
        return json_encode( $out );
    }

    /** PHP arrays from JSON: empty [] that stood for an empty XML element -> {} (lists are always entry / member) */
    public static function payload( $v, $key = null )
    {
        if( !is_array($v) )
            return $v;
        if( count($v) == 0 )
            return ( $key === 'entry' || $key === 'member' ) ? array() : new stdClass();
        $out = array();
        foreach( $v as $k => $x )
            $out[$k] = self::payload( $x, is_int($k) ? $key : $k );
        return $out;
    }

    /** internal UI API value without meta data (@loc, @uuid, @type … - @name stays) */
    public static function strip( $v )
    {
        if( !is_array($v) )
            return $v;
        $out = array();
        foreach( $v as $k => $x )
            if( !( is_string($k) && $k !== '' && $k[0] == '@' && $k !== '@name' ) )
                $out[$k] = self::strip($x);
        return $out;
    }

    /** a value for comparing two entries made from XML: objects as arrays, keys of maps sorted, everything else text */
    public static function comparable( $v )
    {
        if( is_object($v) )
            $v = (array)$v;
        if( !is_array($v) )
            return (string)$v;
        $out = array();
        foreach( $v as $k => $x )
            $out[$k] = self::comparable($x);
        if( array_keys($out) !== range(0, count($out) - 1) )
            ksort($out);
        return $out;
    }

    /**
     * The security profiles of an SCM configuration file and their internal part. The sections the public API does not
     * have are removed from the XML, which is written to $strippedFile: the public difference is made on that file.
     * @return array "<resource>|<folder|snippet|device>|<place>|<name>" => array( 'type' (XML type), 'uuid', 'entry'
     *               (the complete profile as the internal UI API writes it), 'gaps' (the top-level sections that are
     *               internal), 'removed' (what was taken out of the XML), 'not_read' (sections the import could not
     *               read from SCM - attribute scm-not-read) )
     */
    public static function sides( $file, $strippedFile ): array
    {
        $doc = new DOMDocument();
        $doc->load($file, XML_PARSE_BIG_LINES);
        $xp = new DOMXPath($doc);
        $profiles = array();
        foreach( SCMCommon::INTERNAL_GAPS as $xmlType => $paths )
            foreach( $xp->query("/config/devices/entry/*/entry/profiles/" . $xmlType . "/entry") as $prof )
            {
                $owner = $prof->parentNode->parentNode->parentNode;
                $kind = $owner->parentNode->nodeName;
                $scopeType = ( $kind == 'container' || $kind == 'cloud' ) ? 'folder' : ( $kind == 'snippet' ? 'snippet' : 'device' );
                $full = SCMCommon::domToInternal( $prof->cloneNode(TRUE) );
                $removed = SCMCommon::stripInternalGaps( $xp, $prof, $xmlType );
                $stripped = SCMCommon::domToInternal( $prof->cloneNode(TRUE) );
                // the internal-only part: top-level sections that differ between complete and stripped entry
                $gaps = array();
                foreach( (array)$full as $k => $v )
                    if( $k !== '@name' && ( !is_array($stripped) || !array_key_exists($k, $stripped) || $stripped[$k] != $v ) )
                        $gaps[$k] = $v;
                $notRead = trim( (string)$prof->getAttribute( SCMCommon::NOT_READ_ATTRIBUTE ) );
                $profiles[SCMCommon::INTERNAL_GAP_RESOURCES[$xmlType] . "|" . $scopeType . "|" . $owner->getAttribute('name') . "|" . $prof->getAttribute('name')] = array(
                    'type' => $xmlType, 'uuid' => $prof->getAttribute('uuid'), 'entry' => $full, 'gaps' => $gaps, 'removed' => $removed,
                    'not_read' => $notRead === '' ? array() : preg_split( '/\s+/', $notRead ) );
            }
        $doc->save($strippedFile);
        return $profiles;
    }

    /** the keys of sides() whose internal part differs between two files (new profiles: those that have one) */
    public static function changed( array $orig, array $new ): array
    {
        $out = array();
        foreach( $new as $k => $np )
        {
            $op = $orig[$k] ?? null;
            if( $op === null ? count($np['gaps']) == 0 : self::comparable($op['gaps']) == self::comparable($np['gaps']) )
                continue;
            $out[] = $k;
        }
        return $out;
    }

    /**
     * What an edit of $in ( 'entry', optional 'base': the entry the change was made on ) does to the live entry.
     * @param array|null $live the entry of the tenant, null: the profile is not there
     * @return array 'status': 'absent' | 'conflict' (a section the change touches differs in SCM from base - not to be
     *               written) | 'unchanged' | 'edit'; 'sections' (those that differ / conflict), 'diff' (section =>
     *               before / after), 'message'
     */
    public static function plan( array $in, $live ): array
    {
        if( !is_array( $live ) )
            return array( 'status' => 'absent', 'sections' => array(), 'diff' => array() );
        $names = function( $list ){ return array_map( function($d){ return preg_replace('/ missing$/', '', $d); }, $list ); };
        if( isset($in['base']) && is_array($in['base']) )
        {
            $touched = $names( array_merge( self::diff( $in['entry'], $in['base'] ), self::diff( $in['base'], $in['entry'] ) ) );
            $drifted = $names( array_merge( self::diff( $in['base'], $live ), self::diff( $live, $in['base'] ) ) );
            $conflict = array_values( array_unique( array_intersect( $touched, $drifted ) ) );
            if( count($conflict) > 0 && count( self::diff( $in['entry'], $live ) ) > 0 )
                return array( 'status' => 'conflict', 'sections' => $conflict, 'diff' => array(),
                    'message' => 'changed in SCM since the change was made: ' . implode(", ", $conflict) . ' - not overwritten' );
        }
        $diffs = self::diff( $in['entry'], $live );
        $r = array( 'status' => count($diffs) == 0 ? 'unchanged' : 'edit', 'sections' => $diffs, 'diff' => array() );
        foreach( $diffs as $d )
        {
            $sec = preg_replace('/ missing$/', '', $d);
            $r['diff'][$sec] = array( 'before' => array_key_exists($sec, $live) ? self::strip($live[$sec]) : null,
                'after' => isset($in['entry'][$sec]) ? self::strip($in['entry'][$sec]) : null );
        }
        return $r;
    }

    /**
     * the body of the edit (POST multiConfigure, command edit - the call of the SCM web UI): the complete entry with the
     * meta data (@uuid, @loc, …) of the live entry
     */
    public static function editBody( array $in, array $live, $name, $folder ): array
    {
        $entry = self::payload( $in['entry'] );
        foreach( $live as $k => $v )
            if( is_string($k) && $k !== '' && $k[0] == '@' )
                $entry[$k] = $v;
        $q = strpos($name, "'") === FALSE ? "'" . $name . "'" : '"' . $name . '"';
        return array( 'operations' => array( array( 'payload' => array( 'entry' => $entry ), 'command' => 'edit',
            'prefix' => $in['prefix'], 'subPath' => "entry[@name=" . $q . "]", 'isNewOnly' => 'no',
            'folder' => $folder, 'type' => self::folderType($folder) ) ) );
    }

    /** did the edit work: the answer of POST multiConfigure */
    public static function editOk( $json ): bool
    {
        return is_array($json) && isset($json['@status']) && $json['@status'] == 'success';
    }
}
