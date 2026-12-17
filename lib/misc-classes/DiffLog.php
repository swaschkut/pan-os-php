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
 * The text output of type=diff read back as data: one entry per "XPATH: …" with the lines that only file2 has ("+")
 * and the lines that only file1 has ("-"), and the "- FinalResult: PASS | FAIL" line at the end (what
 * type=playbook-validation compare-<a>-<b> checks). Used by the config viewer (diff view of a run, the result of a diff
 * run). Reads the file line by line - a run.log of a large configuration is not loaded at once.
 */
class DiffLog
{
    /**
     * @param string $file the output of type=diff (run.log)
     * @param int $maxEntries entries kept (the rest is counted only)
     * @param int $maxLines lines kept per entry (the rest is counted only)
     * @return array{final:?string,entries:array,count:int,truncated:bool,hash:?string}
     *   entries: xpath, location (shared, device-group <name>, template <name>, vsys <name>, …), kind (path below the
     *   location up to the object, e.g. address, pre-rulebase/security/rules), name (the entry names below the location,
     *   ' / ' between them; '' when the XPath has no entry), field (what follows the last entry: a changed value, e.g.
     *   description, local-deep-learning; '' when the XPath ends with the entry), added, removed (number of + / - lines), lines (array of '+…' / '-…'),
     *   lines_cut (lines not kept); hash: fingerprint of all differences (32 hex; the same differences, the same hash)
     */
    public static function read( string $file, int $maxEntries = 5000, int $maxLines = 300 ): array
    {
        $out = array( 'final' => null, 'entries' => array(), 'count' => 0, 'truncated' => FALSE, 'hash' => null );
        $fh = @fopen( $file, 'r' );
        if( $fh === FALSE )
            return $out;
        // the fingerprint of all differences (every XPath and line, also those not kept): the same differences of
        // another diff run have the same hash
        $h = hash_init( 'sha256' );
        $cur = null;
        $flush = function() use ( &$cur, &$out, $maxEntries ) {
            if( $cur === null )
                return;
            $out['count']++;
            if( count( $out['entries'] ) < $maxEntries )
                $out['entries'][] = $cur;
            else
                $out['truncated'] = TRUE;
            $cur = null;
        };
        while( ( $line = fgets( $fh, 1048576 ) ) !== FALSE )
        {
            $line = rtrim( $line, "\r\n" );
            if( preg_match( '/^- FinalResult:\s+(PASS|FAIL)\s*$/', $line, $m ) )
            {
                $flush();
                $out['final'] = $m[1];
                continue;
            }
            if( strpos( $line, 'XPATH: ' ) === 0 )
            {
                $flush();
                $cur = self::entry( substr( $line, 7 ) );
                hash_update( $h, 'X' . substr( $line, 7 ) . "\n" );
                continue;
            }
            // the end of the differences: a line of #, the set commands, the end of the script
            if( $cur !== null && ( $line === '' || preg_match( '/^#{10,}$/', $line ) ) )
            {
                if( $line !== '' )
                    $flush();
                continue;
            }
            if( $cur !== null && ( $line[0] === '+' || $line[0] === '-' ) )
            {
                $cur[$line[0] === '+' ? 'added' : 'removed']++;
                hash_update( $h, $line . "\n" );
                if( count( $cur['lines'] ) < $maxLines )
                    $cur['lines'][] = $line;
                else
                    $cur['lines_cut']++;
            }
        }
        fclose( $fh );
        $flush();
        $out['hash'] = substr( hash_final( $h ), 0, 32 );
        return $out;
    }
    /** "- FinalResult: PASS | FAIL" of the output of type=diff; null: no such line (not finished, failed) */
    public static function finalResult( string $file ): ?string
    {
        $result = null;
        $fh = @fopen( $file, 'r' );
        if( $fh === FALSE )
            return null;
        while( ( $line = fgets( $fh, 1048576 ) ) !== FALSE )
            if( preg_match( '/^- FinalResult:\s+(PASS|FAIL)\s*$/', $line, $m ) )
                $result = $m[1];
        fclose( $fh );
        return $result;
    }

    /** an entry for an XPath: where (location), what (kind), which (name) */
    public static function entry( string $xpath ): array
    {
        $e = array( 'xpath' => $xpath, 'location' => '', 'kind' => '', 'name' => '', 'field' => '', 'added' => 0, 'removed' => 0, 'lines' => array(), 'lines_cut' => 0 );
        // the steps of the XPath: name and the value of [@name='…'] (quotes inside a name are not split)
        preg_match_all( "#/([^/\\[]+)(?:\\[@name='((?:[^']|'(?!\\]))*)'\\])?#", $xpath, $m, PREG_SET_ORDER );
        $steps = array_map( function( $x ) { return array( $x[1], $x[2] ?? null ); }, $m );
        if( count( $steps ) && $steps[0][0] === 'config' )
            array_shift( $steps );
        // /config/shared/… | /config/devices/entry[@name='localhost.localdomain']/(device-group|template|template-stack|vsys)/entry[@name='x']/…
        $device = function( array $steps ) {
            // devices/entry[@name='…'] - the device itself (Panorama, firewall)
            return count( $steps ) >= 2 && $steps[0][0] === 'devices' && $steps[1][0] === 'entry' ? array_slice( $steps, 2 ) : null;
        };
        if( count( $steps ) && $steps[0][0] === 'shared' )
        {
            $e['location'] = 'shared';
            array_shift( $steps );
        }
        elseif( ( $below = $device( $steps ) ) !== null )
        {
            $steps = $below;
            if( count( $steps ) >= 2 && in_array( $steps[0][0], array( 'device-group', 'template', 'template-stack', 'vsys' ), TRUE ) && $steps[1][0] === 'entry' && $steps[1][1] !== null )
            {
                $e['location'] = $steps[0][0] . ' ' . $steps[1][1];
                $steps = array_slice( $steps, 2 );
                // a template / template stack has a configuration of its own: config/shared, config/devices/entry/(vsys/entry | network …)
                if( count( $steps ) && $steps[0][0] === 'config' )
                {
                    $steps = array_slice( $steps, 1 );
                    if( count( $steps ) && $steps[0][0] === 'shared' )
                    {
                        $e['location'] .= ' / shared';
                        $steps = array_slice( $steps, 1 );
                    }
                    elseif( ( $below = $device( $steps ) ) !== null )
                    {
                        $steps = $below;
                        if( count( $steps ) >= 2 && $steps[0][0] === 'vsys' && $steps[1][0] === 'entry' && $steps[1][1] !== null )
                        {
                            $e['location'] .= ' / vsys ' . $steps[1][1];
                            $steps = array_slice( $steps, 2 );
                        }
                    }
                }
            }
            else
                $e['location'] = 'device';
        }
        else
            $e['location'] = 'other';
        // the object: every entry[@name] below the location ('Outbound-AS / HTTP Command and Control detector'); the field:
        // what follows the last entry (a changed value: '…/entry[@name='x']/local-deep-learning' - before '(no name)')
        $lastEntry = null;
        foreach( $steps as $i => $s )
            if( $s[0] === 'entry' && $s[1] !== null )
                $lastEntry = $i;
        if( $lastEntry !== null )
        {
            $e['name'] = implode( ' / ', array_map( function( $s ) { return $s[1]; }, array_values( array_filter( array_slice( $steps, 0, $lastEntry + 1 ), function( $s ) { return $s[0] === 'entry' && $s[1] !== null; } ) ) ) );
            $e['field'] = implode( '/', array_map( function( $s ) { return $s[0]; }, array_slice( $steps, $lastEntry + 1 ) ) );
            $steps = array_slice( $steps, 0, $lastEntry );
        }
        // the kind: the names of the steps up to the object, without entry[@name] (pre-rulebase/security/rules, address,
        // profiles/spyware/mica-engine-spyware-enabled) - a changed value is in the same group as an added entry
        $e['kind'] = implode( '/', array_values( array_filter( array_map( function( $s ) { return $s[0] === 'entry' ? null : $s[0]; }, $steps ) ) ) );
        return $e;
    }

    /** every entry name of an XPath variable: [@name='x'] -> [@name='*'] (as the filter JSON of type=diff writes it) */
    public static function generalize( string $xpath ): string
    {
        return (string)preg_replace( "/\[@name='[^']*'\]/", "[@name='*']", $xpath );
    }

    /**
     * The changes of the entries of read(): an entry is an XPath with the lines only file1 has ("-") and only file2 has
     * ("+"); a line without indent opens an element. One change per element below the XPath:
     *   entry      index of the entry
     *   path       the XPath (the element is its last part: a changed value) or the XPath + the element (added / removed below it)
     *   pattern    path with every entry name variable (generalize())
     *   change     added (+ only), removed (- only), changed (both)
     *   old, new   the value of an element of one line (<x>value</x>; <x/>: ''), null for a larger element
     *   lines      lines of the element (old / new: the larger one)
     *   cut        the entry has lines that were not kept (lines_cut) - its changes are not complete
     * Used by the config viewer (accept changes of a diff run: filter JSON of type=diff) and the release validation.
     */
    public static function changes( array $entries ): array
    {
        $out = array();
        foreach( array_values( $entries ) as $i => $e )
        {
            $xpath = (string)( $e['xpath'] ?? '' );
            $els = array();
            $cur = null;
            foreach( (array)( $e['lines'] ?? array() ) as $line )
            {
                $sign = $line[0] ?? '';
                $text = substr( (string)$line, 1 );
                if( ( $sign === '+' || $sign === '-' ) && preg_match( '/^<([A-Za-z0-9_.:-]+)/', $text, $m ) )
                {
                    if( $cur !== null )
                        $els[] = $cur;
                    $cur = array( 'sign' => $sign, 'tag' => $m[1], 'lines' => array( $text ) );
                }
                elseif( $cur !== null )
                    $cur['lines'][] = $text;
            }
            if( $cur !== null )
                $els[] = $cur;
            $byPath = array();
            foreach( $els as $el )
            {
                $seg = $el['tag'] . ( preg_match( '/^<[^>]*\sname="([^"]*)"/', $el['lines'][0], $m ) ? "[@name='" . $m[1] . "']" : '' );
                $path = substr( $xpath, -strlen( '/' . $seg ) ) === '/' . $seg ? $xpath : $xpath . '/' . $seg;
                $value = null;
                if( count( $el['lines'] ) === 1 && preg_match( '#^<' . preg_quote( $el['tag'], '#' ) . '(\s[^>]*)?>([^<]*)</' . preg_quote( $el['tag'], '#' ) . '>$#', $el['lines'][0], $m ) )
                    $value = html_entity_decode( $m[2], ENT_QUOTES | ENT_XML1 );
                elseif( count( $el['lines'] ) === 1 && preg_match( '#/>$#', $el['lines'][0] ) )
                    $value = '';
                $byPath[$path][$el['sign']][] = array( 'value' => $value, 'lines' => count( $el['lines'] ) );
            }
            foreach( $byPath as $path => $sides )
            {
                $old = $sides['-'][0] ?? null;
                $new = $sides['+'][0] ?? null;
                $out[] = array( 'entry' => $i, 'path' => $path, 'pattern' => self::generalize( $path ),
                    'change' => $old !== null && $new !== null ? 'changed' : ( $new !== null ? 'added' : 'removed' ),
                    'old' => $old['value'] ?? null, 'new' => $new['value'] ?? null, 'lines' => max( $old['lines'] ?? 0, $new['lines'] ?? 0 ),
                    'cut' => ( $e['lines_cut'] ?? 0 ) > 0 );
            }
        }
        return $out;
    }

    /** the keys of the filter JSON of type=diff (utils/lib/DIFF.php, filter=<file>.json) */
    const FILTER_LISTS = array( 'include', 'exclude', 'added', 'deleted', 'empty' );

    /**
     * What the filter JSON of type=diff needs so that a change of changes() is not reported any more:
     *   ignore     'exclude' of the XPath (the element is left out of both files)
     *   expected   added: 'added' of the XPath; removed: 'deleted'; a changed value: 'added' with the new value
     *              (XPath[text()[contains(.,'value')]] - another new value is still reported); a changed larger element: 'exclude'
     * $anyName: every entry name * (the same change in every device group / profile / …)
     * @return array key of the filter JSON => list of XPaths
     */
    public static function filterRules( array $change, string $mode, bool $anyName ): array
    {
        $x = $anyName ? $change['pattern'] : $change['path'];
        $with = function( $v ) use ( $x ) {
            // the value of a one-line element, when it can be written (no ' )
            return is_string( $v ) && $v !== '' && strpos( $v, "'" ) === FALSE && !preg_match( '/[\x00-\x1F]/', $v ) ? $x . "[text()[contains(.,'" . $v . "')]]" : $x;
        };
        if( $mode !== 'expected' )
            return array( 'exclude' => array( $x ) );
        if( $change['change'] === 'added' )
            return array( 'added' => array( $with( $change['new'] ) ) );
        if( $change['change'] === 'removed' )
            return array( 'deleted' => array( $with( $change['old'] ) ) );
        // a changed value: "added" with the new value (type=diff: a changed element is not reported when its new value
        // matches "added" - or its old value "deleted"; the old value is not written: another new value stays reported)
        if( is_string( $change['new'] ) && $with( $change['new'] ) !== $x )
            return array( 'added' => array( $with( $change['new'] ) ) );
        return array( 'exclude' => array( $x ) );
    }

    /** $rules (filterRules()) added to the filter JSON $filter - every XPath once, the order kept */
    public static function filterMerge( array $filter, array $rules ): array
    {
        foreach( $rules as $k => $list )
            foreach( $list as $x )
                if( !in_array( $x, $filter[$k] ?? array(), TRUE ) )
                    $filter[$k][] = $x;
        return $filter;
    }

    /**
     * What is wrong with a filter JSON of type=diff (null: nothing): only the keys of DIFF.php - include, exclude, added,
     * deleted, empty (lists of XPaths), move (from / to), combinedruleordercheck (pre / post); an XPath starts with /, at
     * most 2000 characters, no control character; at most 5000 entries
     */
    public static function filterCheck( $j ): ?string
    {
        if( !is_array( $j ) || ( count( $j ) && array_keys( $j ) === range( 0, count( $j ) - 1 ) ) )
            return 'a JSON object with include, exclude, added, deleted, empty, move, combinedruleordercheck';
        $xp = function( $v ) { return is_string( $v ) && $v !== '' && $v[0] === '/' && strlen( $v ) <= 2000 && !preg_match( '/[\x00-\x1F\x7F]/', $v ); };
        $n = 0;
        foreach( $j as $k => $v )
        {
            if( !is_array( $v ) || ( count( $v ) && array_keys( $v ) !== range( 0, count( $v ) - 1 ) ) )
                return '"' . substr( (string)$k, 0, 40 ) . '": a list';
            $n += count( $v );
            if( in_array( $k, self::FILTER_LISTS, TRUE ) )
            {
                foreach( $v as $x )
                    if( !$xp( $x ) )
                        return '"' . $k . '": XPaths of the configuration (starting with /, at most 2000 characters)';
            }
            elseif( $k === 'move' || $k === 'combinedruleordercheck' )
            {
                $keys = $k === 'move' ? array( 'from', 'to' ) : array( 'pre', 'post' );
                foreach( $v as $x )
                    if( !is_array( $x ) || array_keys( $x ) != $keys && array_keys( $x ) != array_reverse( $keys ) || !$xp( $x[$keys[0]] ?? null ) || !$xp( $x[$keys[1]] ?? null ) )
                        return '"' . $k . '": a list of { "' . $keys[0] . '": XPath, "' . $keys[1] . '": XPath }';
            }
            else
                return 'unknown key "' . substr( (string)$k, 0, 40 ) . '" (include, exclude, added, deleted, empty, move, combinedruleordercheck)';
        }
        if( $n > 5000 )
            return 'at most 5000 entries';
        return null;
    }
}
