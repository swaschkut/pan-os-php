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
 * PAN-OS and content of the firewalls of one Panorama (show devices all - one call for all of them), set against the
 * PANW data: per firewall the security advisories that affect its version and the version that fixes all of them in
 * its release (the hotfix), end of life of the release, whether the version is a preferred release (and which one is,
 * from the Updates of the support portal), the newest version of its release, the content (Apps + Threats, Antivirus,
 * WildFire) against the newest of the portal, HA peers with other versions - and the files an offline Panorama needs
 * (software per platform, content), as a table, HTML and CSV.
 * One implementation: type=panw-data fleet in=api://<panorama> | in=<show devices all.xml> and the config viewer (a
 * Panorama project: PAN-OS and content of its firewalls). Read only.
 */
class PanwFleetReport
{
    /** the content kinds: field of show devices all => label, the label of the type on the Updates page (regex) */
    const CONTENT = array(
        'app-version' => array( 'Apps + Threats', '/^Apps \+ Threats$/i' ),
        'av-version' => array( 'Antivirus', '/^Antivirus$/i' ),
        'wildfire-version' => array( 'WildFire', '/^WildFire\b.*(9\.2|higher)/i' ),
    );
    const FIELDS = array( 'serial', 'hostname', 'model', 'family', 'sw-version', 'app-version', 'threat-version', 'av-version', 'wildfire-version',
        'connected', 'ip-address', 'uptime', 'operational-mode' );

    /**
     * the firewalls of show devices all (the answer of the XML API, or a file of it): list of serial, hostname, model,
     * sw-version, content versions, connected, ha_state, ha_peer
     */
    public static function devices( string $xml ): array
    {
        $doc = new DOMDocument();
        if( trim( $xml ) === '' || !@$doc->loadXML( trim( $xml ), LIBXML_NONET ) )
            throw new InvalidArgumentException( 'show devices all: no XML' );
        $x = new DOMXPath( $doc );
        $out = array();
        // only the devices themselves (their vsys are entries as well)
        foreach( $x->query( '//devices/entry[serial]' ) as $e )
        {
            $d = array();
            foreach( self::FIELDS as $f )
            {
                $n = $x->query( './' . $f, $e )->item( 0 );
                $d[$f] = $n !== null ? trim( $n->textContent ) : '';
            }
            if( $d['serial'] === '' )
                $d['serial'] = trim( $e->getAttribute( 'name' ) );
            // no content of a kind installed: 0
            foreach( array_keys( self::CONTENT ) as $f )
                if( $d[$f] === '0' )
                    $d[$f] = '';
            $d['ha_state'] = trim( (string)( $x->query( './ha/state', $e )->item( 0 )->textContent ?? '' ) );
            $d['ha_peer'] = trim( (string)( $x->query( './ha/peer/serial', $e )->item( 0 )->textContent ?? '' ) );
            if( preg_match( '/^[A-Za-z0-9._-]{1,64}$/', $d['serial'] ) )
                $out[$d['serial']] = $d;
        }
        if( $out === array() && $x->query( '//devices' )->length === 0 )
            throw new InvalidArgumentException( 'show devices all: no <devices> in the answer' );
        return array_values( $out );
    }

    /** the numbers of a version for comparing (11.1.6-h2: 11, 1, 6, 2; 11.1.6: 11, 1, 6, 0; 8783-9149: 8783, 9149) */
    public static function key( string $v ): array
    {
        if( preg_match( '/^(\d+)\.(\d+)(?:\.(\d+))?(?:-h(\d+))?/i', trim( $v ), $m ) )
            return array( (int)$m[1], (int)$m[2], (int)( $m[3] ?? 0 ), (int)( $m[4] ?? 0 ) );
        preg_match_all( '/\d+/', $v, $m );
        return array_map( 'intval', $m[0] );
    }

    public static function cmp( string $a, string $b ): int
    {
        $x = self::key( $a );
        $y = self::key( $b );
        for( $i = 0; $i < max( count( $x ), count( $y ) ); $i++ )
            if( ( $x[$i] ?? 0 ) !== ( $y[$i] ?? 0 ) )
                return ( $x[$i] ?? 0 ) <=> ( $y[$i] ?? 0 );
        return 0;
    }

    /** x.y of a version */
    public static function release( string $v ): string
    {
        return preg_match( '/^(\d+)\.(\d+)/', trim( $v ), $m ) ? $m[1] . '.' . $m[2] : '';
    }

    /**
     * the version of release $rel that fixes an advisory for $current: its column fixed ("PAN-OS 11.1: >= 11.1.4-h14,
     * >= 11.1.7-h12") - the smallest fixed version of the release that is not below $current. Null: no fix in the
     * release (another release is needed).
     */
    public static function fixFor( string $fixed, string $current ): ?string
    {
        $rel = self::release( $current );
        $best = null;
        foreach( preg_split( '/\n/', $fixed ) as $line )
        {
            if( !preg_match( '/PAN-OS\s+' . preg_quote( $rel, '/' ) . '\s*:/i', $line ) )
                continue;
            if( preg_match_all( '/(\d+\.\d+\.\d+(?:-h\d+)?)/', $line, $m ) )
                foreach( $m[1] as $v )
                    if( self::release( $v ) === $rel && self::cmp( $v, $current ) >= 0 && ( $best === null || self::cmp( $v, $best ) < 0 ) )
                        $best = $v;
        }
        // a fix below the current maintenance release (>= 11.1.4-h14 for 11.1.6): the current one fixes it already
        // (the advisory says so with its affected list) - then the next one of the line is no "fix"
        return $best;
    }

    /**
     * the software of the portal per platform, read with $query (a live query of support-updates: in => table):
     * model => array( type (label, value), versions: list of version, release_type, file ) - and the newest content
     * per kind: field => array( version, file, type, label ). Errors become notes (the report works without the portal).
     */
    public static function portal( array $models, callable $query, array &$notes ): array
    {
        $soft = array();
        foreach( array_unique( array_filter( $models ) ) as $model )
            try
            {
                $t = $query( array( 'kind' => 'software', 'model' => $model, 'release' => 'all', 'limit' => 500 ) );
                $soft[$model] = array( 'type' => array( 'value' => (string)( $t['info']['content'] ?? '' ), 'label' => (string)( $t['info']['content_label'] ?? '' ) ),
                    'versions' => array_map( function( $r ) { return array( 'version' => (string)$r['version'], 'release_type' => (string)( $r['release_type'] ?? '' ),
                        'file' => (string)( $r['file'] ?? '' ), 'mark' => (string)( $r['mark'] ?? '' ) ); }, (array)( $t['rows'] ?? array() ) ) );
            }
            catch( Throwable $e )
            {
                $notes[] = 'support portal, software of ' . $model . ': ' . $e->getMessage();
            }
        $content = array();
        try
        {
            $first = $query( array( 'kind' => 'dynamic', 'limit' => 1 ) );
            foreach( self::CONTENT as $field => list( $label, $re ) )
            {
                $type = null;
                foreach( (array)( $first['choices']['content'] ?? array() ) as $c )
                    if( preg_match( $re, (string)( $c['label'] ?? '' ) ) )
                    {
                        $type = $c;
                        break;
                    }
                if( $type === null )
                {
                    $notes[] = 'support portal: no content type ' . $label;
                    continue;
                }
                $t = $query( array( 'kind' => 'dynamic', 'content' => (string)$type['value'], 'release' => 'latest', 'limit' => 5 ) );
                $r = $t['rows'][0] ?? null;
                if( $r !== null )
                    $content[$field] = array( 'version' => (string)$r['version'], 'file' => (string)( $r['file'] ?? '' ), 'type' => (string)$type['value'], 'label' => (string)$type['label'] );
            }
        }
        catch( Throwable $e )
        {
            $notes[] = 'support portal, content: ' . $e->getMessage();
        }
        return array( 'software' => $soft, 'content' => $content );
    }

    /**
     * the report: $devices (devices()), $dirOf (source => folder of the cached PANW data or null), $portal (portal() or
     * null) - array( rows, ha (pairs with other versions), package (files the firewalls need), summary, notes, columns )
     */
    public static function build( array $devices, callable $dirOf, ?array $portal = null, array $notes = array() ): array
    {
        $advDir = $dirOf( 'security-advisories' );
        $eolDir = $dirOf( 'eol-software' );
        if( $advDir === null )
            $notes[] = 'no security advisories - PANW data: security-advisories update';
        if( $eolDir === null )
            $notes[] = 'no end-of-life data of software - PANW data: eol-software update';
        $eol = array();
        if( $eolDir !== null )
            foreach( PanwData::source( 'eol-software' )->allRows( $eolDir ) as $r )
                if( preg_match( '/^PAN-OS/i', (string)$r['product'] ) && ( $rel = self::release( (string)$r['version'] ) ) !== '' && !isset( $eol[$rel] ) )
                    $eol[$rel] = $r;
        $advCache = array();
        $rows = array();
        $package = array();
        $bySerial = array();
        $filesOf = array();
        foreach( $devices as $d )
            $bySerial[$d['serial']] = $d;
        foreach( $devices as $d )
        {
            $v = $d['sw-version'];
            $rel = self::release( $v );
            $r = array( 'hostname' => $d['hostname'], 'serial' => $d['serial'], 'model' => $d['model'], 'connected' => $d['connected'],
                'ha' => $d['ha_state'] !== '' ? $d['ha_state'] . ( $d['ha_peer'] !== '' ? ' (peer ' . $d['ha_peer'] . ')' : '' ) : '', 'version' => $v );
            // advisories that affect the version - and the version of its release that fixes all of them
            $adv = array();
            $fixAll = null;
            $noFix = array();
            if( $advDir !== null && $v !== '' )
            {
                if( !isset( $advCache[$v] ) )
                    $advCache[$v] = PanwData::table( dirname( $advDir ), 'security-advisories', array( 'affects' => 'PAN-OS ' . $v ), 0, 500, $dirOf )['rows'];
                foreach( $advCache[$v] as $a )
                {
                    $fix = self::fixFor( (string)$a['fixed'], $v );
                    $adv[] = array( 'id' => $a['id'], 'severity' => $a['severity'], 'score' => $a['score'], 'fix' => $fix, 'url' => $a['url'] );
                    if( $fix === null )
                        $noFix[] = $a['id'];
                    elseif( $fixAll === null || self::cmp( $fix, $fixAll ) > 0 )
                        $fixAll = $fix;
                }
            }
            $sev = array( 'CRITICAL' => 4, 'HIGH' => 3, 'MEDIUM' => 2, 'LOW' => 1 );
            usort( $adv, function( $a, $b ) use ( $sev ) { return ( $sev[$b['severity']] ?? 0 ) <=> ( $sev[$a['severity']] ?? 0 ); } );
            $r['advisories'] = count( $adv );
            $r['advisory_list'] = $adv;
            $r['worst'] = $adv[0]['severity'] ?? '';
            $r['fix'] = $fixAll ?? '';
            $r['fix_note'] = $noFix !== array() ? 'no fix in ' . $rel . ' for ' . implode( ', ', $noFix ) . ' - another release' : '';
            // end of life of the release
            $e = $eol[$rel] ?? null;
            $r['eol'] = $e !== null ? trim( (string)$e['end_of_life'] ) : '';
            $r['eol_state'] = $e !== null ? (string)$e['state'] : ( $eolDir !== null && $rel !== '' ? 'not in the list' : '' );
            // preferred / newest of the release (the Updates of the portal for the platform of the model)
            $soft = $portal['software'][$d['model']] ?? null;
            $r['preferred'] = '';
            $r['preferred_of_release'] = '';
            $r['latest_of_release'] = '';
            $r['recommended'] = '';
            $files = array();
            if( $soft !== null )
            {
                foreach( $soft['versions'] as $sv )
                    $filesOf[$d['model']][$sv['version']] = $sv['file'];
                foreach( $soft['versions'] as $sv )
                {
                    $files[$sv['version']] = $sv['file'];
                    if( self::release( $sv['version'] ) !== $rel )
                        continue;
                    if( $r['latest_of_release'] === '' || self::cmp( $sv['version'], $r['latest_of_release'] ) > 0 )
                        $r['latest_of_release'] = $sv['version'];
                    if( preg_match( '/^Preferred$/i', trim( $sv['release_type'] ) ) && ( $r['preferred_of_release'] === '' || self::cmp( $sv['version'], $r['preferred_of_release'] ) > 0 ) )
                        $r['preferred_of_release'] = $sv['version'];
                    if( $sv['version'] === $v )
                        $r['preferred'] = preg_match( '/^Preferred$/i', trim( $sv['release_type'] ) ) ? 'yes' : ( trim( $sv['release_type'] ) !== '' ? $sv['release_type'] : 'no' );
                }
                if( $r['preferred'] === '' )
                    $r['preferred'] = 'not offered any more';
                // the recommendation: the preferred release of the line if it fixes everything, else the fix, else
                // the newest of the line
                $target = $fixAll;
                if( $r['preferred_of_release'] !== '' && ( $target === null || self::cmp( $r['preferred_of_release'], $target ) >= 0 ) && self::cmp( $r['preferred_of_release'], $v ) > 0 )
                    $target = $r['preferred_of_release'];
                if( $target !== null && self::cmp( $target, $v ) > 0 )
                {
                    // the smallest offered version not below the target (a fix ">= 11.1.7-h12" may be offered as 11.1.7-h13)
                    $offered = null;
                    foreach( array_keys( $files ) as $ov )
                        if( self::release( $ov ) === $rel && self::cmp( $ov, $target ) >= 0 && ( $offered === null || self::cmp( $ov, $offered ) < 0 ) )
                            $offered = (string)$ov;
                    $r['recommended'] = $offered ?? $target;
                    if( $offered !== null && $files[$offered] !== '' )
                    {
                        $k = 'software:' . $soft['type']['value'] . ':' . $files[$offered];
                        if( !isset( $package[$k] ) )
                            $package[$k] = array( 'kind' => 'software', 'content' => $soft['type']['value'], 'label' => $soft['type']['label'], 'version' => $offered,
                                'file' => $files[$offered], 'for' => array() );
                        $package[$k]['for'][] = $d['hostname'] !== '' ? $d['hostname'] : $d['serial'];
                    }
                }
            }
            elseif( $fixAll !== null && self::cmp( $fixAll, $v ) > 0 )
                $r['recommended'] = $fixAll;
            // content against the newest of the portal
            $outdated = array();
            foreach( self::CONTENT as $field => list( $label ) )
            {
                $r[$field] = $d[$field];
                $new = $portal['content'][$field] ?? null;
                $r[$field . '_latest'] = $new['version'] ?? '';
                if( $new !== null && $d[$field] !== '' && $d[$field] !== '0' && self::cmp( $d[$field], $new['version'] ) < 0 )
                {
                    $outdated[] = $label;
                    $k = 'content:' . $new['type'] . ':' . $new['file'];
                    if( !isset( $package[$k] ) )
                        $package[$k] = array( 'kind' => 'dynamic', 'content' => $new['type'], 'label' => $new['label'], 'version' => $new['version'], 'file' => $new['file'], 'for' => array() );
                    $package[$k]['for'][] = $d['hostname'] !== '' ? $d['hostname'] : $d['serial'];
                }
            }
            $r['content_outdated'] = implode( ', ', $outdated );
            $rows[] = $r;
        }
        // HA pairs with different versions
        $ha = array();
        foreach( $devices as $d )
        {
            $p = $bySerial[$d['ha_peer']] ?? null;
            if( $p === null || strcmp( $d['serial'], $p['serial'] ) > 0 )
                continue;
            $diff = array();
            foreach( array( 'sw-version' => 'PAN-OS', 'app-version' => 'Apps + Threats', 'av-version' => 'Antivirus', 'wildfire-version' => 'WildFire' ) as $f => $l )
                if( $d[$f] !== $p[$f] )
                    $diff[] = $l . ': ' . $d[$f] . ' / ' . $p[$f];
            if( $diff !== array() )
                $ha[] = array( 'pair' => ( $d['hostname'] ?: $d['serial'] ) . ' / ' . ( $p['hostname'] ?: $p['serial'] ), 'differences' => implode( '; ', $diff ),
                    'serials' => array( $d['serial'], $p['serial'] ) );
        }
        foreach( $rows as &$r )
        {
            $r['ha_note'] = '';
            foreach( $ha as $h )
                if( in_array( $r['serial'], $h['serials'], TRUE ) )
                    $r['ha_note'] = 'HA peer differs: ' . $h['differences'];
        }
        unset( $r );
        // HA peers run the same PAN-OS: both get the higher of their targets (the recommendation, else the version)
        $idx = array_flip( array_column( $rows, 'serial' ) );
        foreach( $ha as $h )
        {
            list( $a, $b ) = array( $idx[$h['serials'][0]], $idx[$h['serials'][1]] );
            $ta = $rows[$a]['recommended'] !== '' ? $rows[$a]['recommended'] : $rows[$a]['version'];
            $tb = $rows[$b]['recommended'] !== '' ? $rows[$b]['recommended'] : $rows[$b]['version'];
            $t = self::cmp( $ta, $tb ) >= 0 ? $ta : $tb;
            if( self::release( $t ) === '' )
                continue;
            foreach( array( $a, $b ) as $i )
                if( self::release( $rows[$i]['version'] ) === self::release( $t ) && self::cmp( $rows[$i]['version'], $t ) < 0 && $rows[$i]['recommended'] !== $t )
                {
                    $before = $rows[$i]['recommended'];
                    $rows[$i]['recommended'] = $t;
                    $rows[$i]['ha_note'] .= ' - recommended ' . $t . ' as its HA peer' . ( $before !== '' ? ' (instead of ' . $before . ')' : '' );
                    $who = $rows[$i]['hostname'] !== '' ? $rows[$i]['hostname'] : $rows[$i]['serial'];
                    // the package: the file of the new target for this firewall, not the one of the old
                    foreach( $package as $k => $p )
                        if( $p['kind'] === 'software' && $before !== '' && $p['version'] === $before )
                        {
                            $package[$k]['for'] = array_values( array_diff( $p['for'], array( $who ) ) );
                            if( $package[$k]['for'] === array() )
                                unset( $package[$k] );
                        }
                    $file = $filesOf[$rows[$i]['model']][$t] ?? '';
                    $type = $portal['software'][$rows[$i]['model']]['type'] ?? null;
                    if( $file !== '' && $type !== null )
                    {
                        $k = 'software:' . $type['value'] . ':' . $file;
                        if( !isset( $package[$k] ) )
                            $package[$k] = array( 'kind' => 'software', 'content' => $type['value'], 'label' => $type['label'], 'version' => $t, 'file' => $file, 'for' => array() );
                        $package[$k]['for'][] = $who;
                    }
                }
        }
        foreach( $package as &$p )
            $p['for'] = implode( ', ', array_unique( $p['for'] ) );
        unset( $p );
        $summary = array( 'firewalls' => count( $rows ), 'connected' => count( array_filter( $rows, function( $r ) { return $r['connected'] === 'yes'; } ) ),
            'with_advisories' => count( array_filter( $rows, function( $r ) { return $r['advisories'] > 0; } ) ),
            'critical_high' => count( array_filter( $rows, function( $r ) { return in_array( $r['worst'], array( 'CRITICAL', 'HIGH' ), TRUE ); } ) ),
            'update_recommended' => count( array_filter( $rows, function( $r ) { return $r['recommended'] !== ''; } ) ),
            'content_outdated' => count( array_filter( $rows, function( $r ) { return $r['content_outdated'] !== ''; } ) ),
            'release_eol' => count( array_filter( $rows, function( $r ) { return $r['eol'] !== '' && preg_match( '/^\d{4}-\d{2}-\d{2}$/', $r['eol'] ) && $r['eol'] < gmdate( 'Y-m-d' ); } ) ),
            'ha_differences' => count( $ha ) );
        return array( 'columns' => self::columns(), 'rows' => $rows, 'ha' => $ha, 'package' => array_values( $package ), 'summary' => $summary, 'notes' => $notes,
            'portal' => $portal !== null );
    }

    public static function columns(): array
    {
        return array( 'hostname' => 'Firewall', 'serial' => 'Serial number', 'model' => 'Model', 'connected' => 'Connected', 'ha' => 'HA', 'version' => 'PAN-OS',
            'advisories' => 'Advisories', 'worst' => 'Worst', 'fix' => 'Fixes all in its release', 'preferred' => 'Preferred release',
            'preferred_of_release' => 'Preferred of its release', 'latest_of_release' => 'Newest of its release', 'recommended' => 'Recommended',
            'eol' => 'Release end of life', 'app-version' => 'Apps + Threats', 'app-version_latest' => 'newest', 'av-version' => 'Antivirus',
            'av-version_latest' => 'newest', 'wildfire-version' => 'WildFire', 'wildfire-version_latest' => 'newest', 'content_outdated' => 'Content outdated',
            'ha_note' => 'HA peer' );
    }

    /** the report as CSV (one row per firewall; advisories as ids) */
    public static function csv( array $rep ): string
    {
        $h = fopen( 'php://temp', 'w+' );
        $cols = $rep['columns'] + array( 'advisory_ids' => 'Advisory ids' );
        fputcsv( $h, array_values( $cols ), ',', '"', '\\' );
        foreach( $rep['rows'] as $r )
        {
            $r['advisory_ids'] = implode( ' ', array_map( function( $a ) { return $a['id'] . ( $a['fix'] ? ' (fixed ' . $a['fix'] . ')' : '' ); }, $r['advisory_list'] ) );
            $line = array();
            foreach( array_keys( $cols ) as $k )
                $line[] = self::csvCell( (string)( $r[$k] ?? '' ) );
            fputcsv( $h, $line, ',', '"', '\\' );
        }
        rewind( $h );
        return (string)stream_get_contents( $h );
    }

    /** a cell that a spreadsheet does not run as a formula */
    private static function csvCell( string $v ): string
    {
        return preg_match( '/^[=+\-@\t\r]/', $v ) && !preg_match( '/^-?\d/', $v ) ? "'" . $v : $v;
    }

    /** the report as one HTML page (tables, no script, no external file) */
    public static function html( array $rep, string $title, string $meta ): string
    {
        $e = function( $s ) { return htmlspecialchars( (string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' ); };
        $o = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>' . $e( $title ) . '</title><style>'
            . 'body{font-family:system-ui,sans-serif;font-size:13px;margin:20px;color:#222}h1{font-size:20px}h2{font-size:16px;margin-top:24px}'
            . 'table{border-collapse:collapse;margin:8px 0}th,td{border:1px solid #ccc;padding:4px 6px;text-align:left;vertical-align:top}th{background:#f3f4f6}'
            . '.bad{background:#fdeeee}.warn{background:#fff7e0}.ok{background:#eef8ee}.muted{color:#666}a{color:#0a58ca}'
            . '</style></head><body><h1>' . $e( $title ) . '</h1><p class="muted">' . $e( $meta ) . '</p><table><tr>';
        foreach( $rep['summary'] as $k => $v )
            $o .= '<th>' . $e( str_replace( '_', ' ', $k ) ) . '</th>';
        $o .= '</tr><tr>';
        foreach( $rep['summary'] as $v )
            $o .= '<td>' . $e( $v ) . '</td>';
        $o .= '</tr></table>';
        foreach( $rep['notes'] as $n )
            $o .= '<p class="muted">' . $e( $n ) . '</p>';
        $o .= '<h2>Firewalls</h2><table><tr>';
        foreach( $rep['columns'] as $l )
            $o .= '<th>' . $e( $l ) . '</th>';
        $o .= '<th>Advisories (fixed in)</th></tr>';
        foreach( $rep['rows'] as $r )
        {
            $cls = in_array( $r['worst'], array( 'CRITICAL', 'HIGH' ), TRUE ) ? 'bad' : ( $r['recommended'] !== '' || $r['content_outdated'] !== '' ? 'warn' : 'ok' );
            $o .= '<tr class="' . $cls . '">';
            foreach( array_keys( $rep['columns'] ) as $k )
                $o .= '<td>' . $e( $r[$k] ?? '' ) . '</td>';
            $o .= '<td>' . implode( '<br>', array_map( function( $a ) use ( $e ) {
                return '<a href="' . $e( $a['url'] ) . '">' . $e( $a['id'] ) . '</a> ' . $e( $a['severity'] ) . ( $a['fix'] ? ' - ' . $e( $a['fix'] ) : ' - no fix in the release' );
            }, $r['advisory_list'] ) ) . ( $r['fix_note'] !== '' ? '<br>' . $e( $r['fix_note'] ) : '' ) . '</td></tr>';
        }
        $o .= '</table>';
        if( $rep['ha'] !== array() )
        {
            $o .= '<h2>HA peers with other versions</h2><table><tr><th>Pair</th><th>Differences</th></tr>';
            foreach( $rep['ha'] as $h )
                $o .= '<tr class="warn"><td>' . $e( $h['pair'] ) . '</td><td>' . $e( $h['differences'] ) . '</td></tr>';
            $o .= '</table>';
        }
        $o .= '<h2>Offline update package</h2>';
        if( $rep['package'] === array() )
            $o .= '<p class="muted">' . ( $rep['portal'] ? 'nothing to update' : 'needs the sign-in of the support portal (software and content of the portal)' ) . '</p>';
        else
        {
            $o .= '<table><tr><th>Kind</th><th>Type</th><th>Version</th><th>File</th><th>For</th></tr>';
            foreach( $rep['package'] as $p )
                $o .= '<tr><td>' . $e( $p['kind'] ) . '</td><td>' . $e( $p['label'] ) . '</td><td>' . $e( $p['version'] ) . '</td><td>' . $e( $p['file'] ) . '</td><td>' . $e( $p['for'] ) . '</td></tr>';
            $o .= '</table>';
        }
        return $o . '</body></html>';
    }
}
