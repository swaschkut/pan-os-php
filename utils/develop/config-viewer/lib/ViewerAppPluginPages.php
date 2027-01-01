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
 * Part of ViewerApp (trait: the same class - $this, private methods and self:: are those of ViewerApp):
 * the pages of plug-ins (viewer plug-in interface 2): forms, tables and approval steps described as data.
 */
trait ViewerAppPluginPages
{
    // ------------------------------------------------------------------ pages of plug-ins (interface 2)

    // ---- reports (block kind report) and global pages: read only - what the plug-in builds from the data of the viewer
    // for the user who looks at it (ViewerPluginContext); actions change only what belongs to the user

    /**
     * a report block of a page: the project (project page: read permission) or the parameters (global page: checked
     * against the patterns of the page) - list( project or null, page, block, ViewerPluginPage, params )
     */
    private function pluginReportBlock( array $user, ?string $pid, $key, $block, array $q ): array
    {
        $pg = $this->pluginPage( $key );
        if( ( $pg['scope'] ?? 'project' ) === 'global' )
        {
            if( $pid !== null || isset( $user['token'] ) )
                throw new ViewerException( 'not found', 404 );
            $p = null;
        }
        else
        {
            if( $pid === null )
                throw new ViewerException( 'not found', 404 );
            $p = $this->projectGet( $user, $pid, 'read' );
            self::needUnlimited( $p, 'pages of plug-ins' );
            self::pageForProject( $p, $pg );
        }
        $params = array();
        foreach( $pg['params'] ?? array() as $n => $re )
        {
            $v = $q[$n] ?? '';
            if( !is_string( $v ) || ( $v !== '' && !preg_match( $re, $v ) ) )
                throw new ViewerException( $n . ': not a value of this page', 400 );
            $params[$n] = $v;
        }
        $b = $block === null ? null : ( is_string( $block ) ? ( $pg['blocks'][$block] ?? null ) : null );
        if( $block !== null && ( $b === null || $b['kind'] !== 'report' ) )
            throw new ViewerException( 'not found', 404 );
        if( $p !== null )
        {
            $saved = array_map( function( $s ) { return $s['values']; }, $this->pluginPageStored( $p, (string)$key, $pg ) );
            $view = new ViewerPluginPage( $saved, $this->pluginReader( $p, $pg, $saved ) );
        }
        else
            $view = new ViewerPluginPage( array(), function( string $what, ...$a ) {
                return $what === 'panw-data' && count( $a ) >= 1 && count( $a ) <= 3 ? $this->pagePanwData( $a[0], $a[1] ?? array(), $a[2] ?? 0 ) : null;
            } );
        return array( $p, $pg, $b, $view, $params );
    }

    /** the state of a plug-in for a user: <data>/plugin-state/<plugin>/<user id>/<name>.json */
    private function pluginStateFile( array $user, array $pg, string $name ): string
    {
        if( !preg_match( '/^[a-z0-9][a-z0-9-]{0,80}$/', $name ) )
            throw new ViewerException( 'plug-in: a state name is [a-z0-9-]', 500 );
        return $this->dataDir . '/plugin-state/' . $pg['plugin'] . '/' . (int)$user['id'] . '/' . $name . '.json';
    }

    /** the newest version of a project: cid, name, created, platform, file (the configuration) - null: none */
    private function pluginNewestConfig( array $p ): ?array
    {
        $c = $this->q( 'SELECT cid, name, file, created FROM configs WHERE project_id = ? ORDER BY created DESC, id DESC LIMIT 1', array( $p['id'] ) )->fetch();
        if( !$c || !preg_match( '/^[0-9a-f]{32}\.xml$/', (string)$c['file'] ) )
            return null;
        $file = $this->projectDir( $p['pid'] ) . '/' . $c['file'];
        if( !is_file( $file ) )
            return null;
        return array( 'cid' => $c['cid'], 'name' => $c['name'], 'created' => (int)$c['created'], 'platform' => self::configPlatform( $file ), 'file' => $file );
    }

    /** what a report / action / export of a plug-in may read for this user (ViewerPluginContext) */
    private function pluginContext( array $user, ?array $p, array $pg, array $params, ?array $key = null ): ViewerPluginContext
    {
        // the classes of PANW data and of the support portal for the plug-in (PanwData, PanwSupportStore)
        $this->panwSupportLoad();
        return new ViewerPluginContext( $params, function( string $what, ...$a ) use ( $user, $p, $pg, $key ) {
            switch( $what )
            {
                case 'project':
                    return $p === null ? null : array( 'pid' => $p['pid'], 'name' => $p['name'], 'platform' => $this->pluginNewestConfig( $p )['platform'] ?? 'unknown' );
                case 'user':
                    return (string)$user['name'];
                case 'support-store':
                    if( isset( $user['token'] ) )
                        throw new ViewerException( 'not with an API token', 403 );
                    $this->panwSupportUser( $user );
                    return $this->panwSupportStore( $user );
                case 'panw-dir':
                    $w = $this->panwRoot( (string)$a[0] );
                    return PanwData::meta( $w['root'], (string)$a[0] ) !== null ? $w['root'] . '/' . $a[0] : null;
                case 'signed-in':
                    return !isset( $user['token'] ) && $this->panwKey( $user, PanwData::source( (string)$a[0] ) ) !== null;
                case 'panw-live':
                    if( isset( $user['token'] ) )
                        throw new ViewerException( 'not with an API token', 403 );
                    return $this->panwLive( $user, PanwData::source( (string)$a[0] ), (array)$a[1] );
                case 'projects':
                    return array_values( array_map( function( $x ) { return array( 'pid' => $x['pid'], 'name' => $x['name'] ); },
                        array_filter( $this->projectList( $user ), function( $x ) { return $x['pid'] !== self::SYSTEM_PID; } ) ) );
                case 'project-config':
                    try
                    {
                        $pr = $this->projectGet( $user, (string)$a[0], 'read' );
                    }
                    catch( ViewerException $e )
                    {
                        return null;
                    }
                    return $this->pluginNewestConfig( $pr );
                case 'keys':
                    return $this->panwProjectKeys( $user, $a[0] ?? null );
                case 'key':
                    return $key === null ? null : array( 'kid' => $key['kid'], 'label' => $key['label'], 'target' => $key['target'], 'port' => $key['port'] !== null ? (int)$key['port'] : null );
                case 'panos-op':
                    if( $key === null )
                        throw new ViewerException( 'plug-in: panosOp only in an action with an API key', 500 );
                    if( !is_string( $a[0] ) || !preg_match( '#^<show>.*</show>$#s', trim( $a[0] ) ) )
                        throw new ViewerException( 'plug-in: panosOp runs read-only commands (<show>…</show>) only', 500 );
                    return $this->panosOp( $user, $key, trim( $a[0] ) );
                case 'state':
                    $j = json_decode( (string)@file_get_contents( $this->pluginStateFile( $user, $pg, (string)$a[0] ) ), TRUE );
                    return is_array( $j ) ? $j : null;
                case 'set-state':
                    $f = $this->pluginStateFile( $user, $pg, (string)$a[0] );
                    if( $a[1] === null )
                    {
                        @unlink( $f );
                        return null;
                    }
                    if( !is_dir( dirname( $f ) ) )
                        @mkdir( dirname( $f ), 0700, TRUE );
                    file_put_contents( $f . '.tmp', json_encode( $a[1], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) );
                    rename( $f . '.tmp', $f );
                    return null;
            }
            return null;
        } );
    }

    /** a report block as the browser gets it: the report (checked: ViewerPlugins::report), the actions, the formats, the keys for actions with a key */
    private function pluginReportPublic( array $user, ?array $p, array $pg, array $b, ViewerPluginPage $view, array $params ): array
    {
        $rep = ViewerPlugins::report( array() );
        $error = null;
        try
        {
            $rep = ViewerPlugins::report( ( $b['report'] )( $view, $this->pluginContext( $user, $p, $pg, $params ) ) );
        }
        catch( ViewerException $e )
        {
            $error = $e->getMessage();
        }
        catch( Throwable $e )
        {
            $error = 'report of the plug-in: ' . substr( $e->getMessage(), 0, 300 );
        }
        $withKey = count( array_filter( $b['actions'], function( $a ) { return $a['key'] !== null; } ) ) > 0;
        return array( 'name' => $b['name'], 'kind' => 'report', 'title' => $b['title'], 'text' => $b['text'], 'report' => $rep, 'error' => $error,
            'actions' => array_values( array_map( function( $a ) { return array( 'name' => $a['name'], 'label' => $a['label'], 'title' => $a['title'], 'key' => $a['key'],
                'fields' => (object)$a['fields'], 'confirm' => $a['confirm'] ); }, $b['actions'] ) ),
            'formats' => $b['formats'], 'keys' => $withKey && !isset( $user['token'] ) ? $this->panwProjectKeys( $user, $p['pid'] ?? null ) : array() );
    }

    /** GET plugin-pages/<plugin>-<page>?<params>: a global page (its report blocks) */
    public function pluginGlobalPageGet( array $user, $key, array $q ): array
    {
        list( , $pg, , $view, $params ) = $this->pluginReportBlock( $user, null, $key, null, $q );
        $blocks = array();
        foreach( $pg['blocks'] as $b )
            $blocks[] = $this->pluginReportPublic( $user, null, $pg, $b, $view, $params );
        return array( 'key' => $key, 'plugin' => $pg['plugin'], 'title' => $pg['title'], 'text' => $pg['text'], 'blocks' => $blocks, 'params' => (object)$params, 'write' => FALSE );
    }

    /**
     * POST …/pages/<plugin>-<page>/blocks/<report>/action {action, kid, values} (project page; a global page:
     * plugin-pages/<plugin>-<page>/blocks/<report>/action?<params>): runs an action of the plug-in - with one of the
     * user's API keys when the action asks for one (the plug-in gets the answers, never the key). Not with an API token.
     */
    public function pluginReportAction( array $user, ?string $pid, $key, $block, array $in, array $q ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        list( $p, $pg, $b, $view, $params ) = $this->pluginReportBlock( $user, $pid, $key, $block, $q );
        $a = is_string( $in['action'] ?? null ) ? ( $b['actions'][$in['action']] ?? null ) : null;
        if( $a === null )
            throw new ViewerException( 'action: not an action of this report', 404 );
        $k = null;
        if( $a['key'] === 'panos' )
        {
            $k = $this->q( "SELECT * FROM user_keys WHERE kid = ? AND user_id = ? AND kind = 'panos'", array( is_string( $in['kid'] ?? null ) ? $in['kid'] : '', $user['id'] ) )->fetch();
            if( !$k )
                throw new ViewerException( 'kid: one of your API keys of a firewall / Panorama (Account, My API keys)', 400 );
        }
        $values = array();
        foreach( array_keys( $a['fields'] ) as $fn )
            $values[$fn] = is_string( $in['values'][$fn] ?? null ) ? mb_substr( $in['values'][$fn], 0, 200 ) : '';
        try
        {
            $r = ( $a['call'] )( $view, $this->pluginContext( $user, $p, $pg, $params, $k ?: null ), $values );
        }
        catch( ViewerException $e )
        {
            throw $e;
        }
        catch( Throwable $e )
        {
            throw new ViewerException( substr( $e->getMessage(), 0, 500 ), 400 );
        }
        return array( 'message' => is_array( $r ) && is_scalar( $r['message'] ?? null ) ? mb_substr( (string)$r['message'], 0, 500 ) : 'done' );
    }

    /** GET …/blocks/<matrix>/export?format=html: the overview of a matrix as a file to review (ViewerMatrixReport) */
    private function pluginMatrixExport( array $user, string $pid, string $key, array $pg, array $b, array $q ): array
    {
        $p = $this->projectGet( $user, $pid, 'read' );
        self::needUnlimited( $p, 'pages of plug-ins' );
        self::pageForProject( $p, $pg );
        if( ( $q['format'] ?? null ) !== 'html' )
            throw new ViewerException( 'format: html', 400 );
        $saved = array_map( function( $s ) { return $s['values']; }, $this->pluginPageStored( $p, $key, $pg ) );
        $r = array();
        $m = $this->matrixBlockPublic( $p, $b, new ViewerPluginPage( $saved, $this->pluginReader( $p, $pg, $saved ) ), $r );
        if( $m['error'] !== null )
            throw new ViewerException( $m['error'], 500 );
        if( !$m['report'] )
            throw new ViewerException( 'not found: nothing to export (yet)', 404 );
        // what the plug-in says: text only
        $txt = function( $v, int $max ) { return is_scalar( $v ) ? mb_strcut( preg_replace( '/[\x00-\x1f]/', ' ', (string)$v ), 0, $max, 'UTF-8' ) : ''; };
        $rep = array( 'title' => $txt( $r['title'] ?? $pg['title'], 120 ), 'release' => $txt( $r['release'] ?? '', 120 ), 'facts' => array(), 'sections' => array() );
        foreach( array_slice( (array)( $r['facts'] ?? array() ), 0, 30, TRUE ) as $k => $v )
            if( $txt( $v, 2000 ) !== '' )
                $rep['facts'][] = array( $txt( $k, 80 ), $txt( $v, 2000 ) );
        foreach( array_slice( (array)( $r['sections'] ?? array() ), 0, 20 ) as $s )
            if( is_array( $s ) && count( (array)( $s['rows'] ?? array() ) ) )
            {
                $cols = array_map( function( $c ) use ( $txt ) { return $txt( $c, 80 ); }, array_values( (array)( $s['columns'] ?? array() ) ) );
                $rows = array();
                foreach( array_slice( (array)$s['rows'], 0, 5000 ) as $x )
                    $rows[] = array( 'state' => in_array( $x['state'] ?? 'none', self::MATRIX_STATES, TRUE ) ? $x['state'] ?? 'none' : 'none',
                        'cells' => array_map( function( $i ) use ( $x, $txt ) { return $txt( $x['cells'][$i] ?? '', 1000 ); }, array_keys( $cols ) ) );
                $rep['sections'][] = array( 'title' => $txt( $s['title'] ?? '', 200 ), 'text' => $txt( $s['text'] ?? '', 1000 ), 'columns' => $cols, 'rows' => $rows );
            }
        $at = time();
        $file = trim( preg_replace( '/[^A-Za-z0-9.]+/', '-', strtolower( $rep['title'] . '-' . $rep['release'] ) ), '-.' ) . '-' . date( 'Y-m-d', $at );
        return array( 'type' => ViewerPlugins::REPORT_FORMATS['html'], 'name' => $file . '.html', 'body' => ViewerMatrixReport::html( $m, $rep,
            array( 'project' => $p['name'], 'by' => $user['name'], 'at' => $at, 'version' => PH::frameworkVersion(), 'file' => $file ) ) );
    }

    /** GET …/blocks/<report>/export?format=html|csv|json: the report as a file - type, name, body */
    public function pluginReportExport( array $user, ?string $pid, $key, $block, array $q ): array
    {
        if( $pid !== null )
        {
            $pg = $this->pluginPage( $key );
            if( is_string( $block ) && ( $pg['blocks'][$block]['kind'] ?? null ) === 'matrix' )
                return $this->pluginMatrixExport( $user, $pid, $key, $pg, $pg['blocks'][$block], $q );
        }
        list( $p, $pg, $b, $view, $params ) = $this->pluginReportBlock( $user, $pid, $key, $block, $q );
        $format = is_string( $q['format'] ?? null ) ? $q['format'] : '';
        if( !in_array( $format, $b['formats'], TRUE ) )
            throw new ViewerException( 'format: ' . implode( ', ', $b['formats'] ), 400 );
        try
        {
            $r = ( $b['export'] )( $view, $this->pluginContext( $user, $p, $pg, $params ), $format );
        }
        catch( ViewerException $e )
        {
            throw $e;
        }
        catch( Throwable $e )
        {
            throw new ViewerException( substr( $e->getMessage(), 0, 500 ), 400 );
        }
        if( !is_array( $r ) || !is_string( $r['body'] ?? null ) )
            throw new ViewerException( 'not found: nothing to export (yet)', 404 );
        $name = preg_replace( '/[^A-Za-z0-9._-]+/', '_', (string)( $r['name'] ?? $key ) );
        if( !preg_match( '/\.' . $format . '$/', $name ) )
            $name .= '.' . $format;
        return array( 'type' => ViewerPlugins::REPORT_FORMATS[$format], 'name' => $name, 'body' => $r['body'] );
    }

    /** a page of a plug-in that is switched on (an encrypted package only while licensed) */
    private function pluginPage( $key ): array
    {
        $pg = is_string( $key ) ? ( $this->plugins->pages()[$key] ?? null ) : null;
        if( $pg === null )
            throw new ViewerException( 'not found', 404 );
        $plugin = $this->plugins->plugins[$pg['plugin']] ?? array();
        if( isset( $plugin['package'] ) && !$this->featureOn( $pg['feature'] ) )
            throw new ViewerException( 'not licensed (any more): ' . $pg['feature'], 403 );
        return $pg;
    }

    /** a page of project types: only in a project of one of them */
    private static function pageForProject( array $p, array $pg ): void
    {
        // a global page belongs to no project
        if( ( $pg['scope'] ?? 'project' ) === 'global' )
            throw new ViewerException( 'not found', 404 );
        if( count( $pg['types'] ?? array() ) > 0 && !in_array( $p['ptype'] ?? null, $pg['types'], TRUE ) )
            throw new ViewerException( 'not found', 404 );
    }

    private function pluginPageDir( array $p, string $key ): string
    {
        return $this->projectDir( $p['pid'] ) . '/plugin-pages/' . $key;
    }

    /** stored values of every block of a page: block => ['values', 'saved_by', 'saved_at'] */
    private function pluginPageStored( array $p, string $key, array $pg ): array
    {
        $out = array();
        foreach( array_keys( $pg['blocks'] ) as $b )
        {
            $j = json_decode( (string)@file_get_contents( $this->pluginPageDir( $p, $key ) . '/' . $b . '.json' ), TRUE );
            $out[$b] = is_array( $j ) ? $j : array( 'values' => array(), 'saved_by' => null, 'saved_at' => null );
        }
        return $out;
    }

    /** depth of rows() of the plug-in calling rows() of a table (a table can build on another one, not on itself) */
    private $pluginRowsDepth = 0;

    /**
     * what a plug-in may read of a project: the data of one endpoint of the newest state of an SCM tab page; the rows of
     * a table block of the page (with the stored changes)
     */
    private function pluginReader( array $p, ?array $pg = null, array $saved = array() ): callable
    {
        $reader = null;
        $reader = function( string $what, ...$args ) use ( $p, $pg, $saved, &$reader ) {
            if( $what === 'rows' && $pg !== null && count( $args ) === 1 && ( $pg['blocks'][$args[0]]['kind'] ?? null ) === 'table' )
            {
                if( $this->pluginRowsDepth > 3 )
                    throw new ViewerException( 'plug-in: tables build on each other too deep', 500 );
                $this->pluginRowsDepth++;
                try
                {
                    $b = $pg['blocks'][$args[0]];
                    return self::tableMerge( $b, $this->tableSource( $b, new ViewerPluginPage( $saved, $reader ) ), $saved[$args[0]] ?? array() );
                }
                finally
                {
                    $this->pluginRowsDepth--;
                }
            }
            // the secret store of the plug-in of the page: when, by which run, the names and sizes of its files - no content
            if( $what === 'store' && $pg !== null && count( $args ) === 0 )
                return $this->pluginStoreInfo( $p['pid'], $pg['plugin'] );
            // runs, versions, files of the project and the images of the installation (read only)
            if( in_array( $what, array( 'runs', 'versions', 'files', 'images', 'image-ids', 'viewer-release' ), TRUE ) && count( $args ) === 0 )
                return $this->pluginProjectData( $p, $what );
            // the figures of two runs with a stats result compared, the visibility not 100 % of one (read only)
            if( $what === 'stats-compare' && count( $args ) === 2 )
                return $this->pageStatsCompare( $p, $args[0], $args[1] );
            if( $what === 'not-full' && count( $args ) === 1 )
                return $this->pageNotFull( $p, $args[0] );
            // the rows of a source of PANW data (read only; no live source)
            if( $what === 'panw-data' && count( $args ) >= 1 && count( $args ) <= 3 )
                return $this->pagePanwData( $args[0], $args[1] ?? array(), $args[2] ?? 0 );
            // the figures of a finished run with a stats result, every statistics block (read only)
            if( $what === 'stats' && count( $args ) === 1 )
                return $this->pageStats( $p, $args[0] );
            // the differences of a finished diff run, one entry per XPath (read only)
            if( $what === 'diff-entries' && count( $args ) === 1 )
                return $this->pageDiffEntries( $p, $args[0] );
            $roles = self::rolesOf( $p );
            if( $what === 'role' && count( $args ) === 1 )
                return $roles[$args[0]] ?? null;
            // a small JSON result file of a run of a run type of this plug-in (ViewerPluginPage::runJson)
            if( $what === 'run-json' && count( $args ) === 2 && $pg !== null )
            {
                if( !is_string( $args[0] ) || !preg_match( '/^[0-9a-f]{32}$/', $args[0] ) || !is_string( $args[1] )
                    || !preg_match( '#^[A-Za-z0-9][A-Za-z0-9._-]{0,80}(/[A-Za-z0-9][A-Za-z0-9._-]{0,80})?\.json$#', $args[1] ) )
                    return null;
                $j = $this->q( 'SELECT type FROM jobs WHERE project_id = ? AND jid = ?', array( $p['id'], $args[0] ) )->fetch();
                if( $j === FALSE || ( $this->pluginRuns()[$j['type']]['plugin'] ?? null ) !== $pg['plugin'] )
                    return null;
                $f = $this->jobDir( $p, $args[0] ) . '/' . $args[1];
                if( !is_file( $f ) || is_link( $f ) || is_link( dirname( $f ) ) || filesize( $f ) > 2097152 )
                    return null;
                $d = json_decode( (string)file_get_contents( $f ), TRUE );
                return is_array( $d ) ? $d : null;
            }
            // the newest import of the tenant of a role that still has its JSON export (read only; never a path)
            if( $what === 'role-export' && count( $args ) === 1 )
            {
                $e = is_string( $args[0] ) ? $this->roleExport( $p, $args[0] ) : null;
                return $e === null ? null : array( 'jid' => $e['jid'], 'tsg' => $e['tsg'], 'finished' => $e['finished'], 'by' => $e['by'], 'created_at' => $e['created_at'], 'areas' => $e['areas'] );
            }
            if( $what !== 'scm-pa' || count( $args ) < 2 || !isset( self::SCM_PA_PAGES[$args[0]] ) )
                return null;
            // a role: only the states of its tenant (not bound yet: none)
            $tsg = null;
            if( ( $args[2] ?? null ) !== null )
            {
                $tsg = $roles[$args[2]]['target'] ?? null;
                if( $tsg === null )
                    return null;
            }
            $newest = null;
            foreach( glob( $this->paDir( $p, $args[0] ) . '/*/state.json' ) ?: array() as $f )
            {
                $s = $this->paState( $p, $args[0], basename( dirname( $f ) ) );
                if( $tsg !== null && (string)$s['tsg'] !== (string)$tsg )
                    continue;
                if( $newest === null || $s['time'] > $newest['time'] )
                    $newest = $s;
            }
            if( $newest === null )
                return null;
            $file = $newest['endpoints'][$args[1]]['file'] ?? null;
            if( $file === null || !is_file( $newest['dir'] . '/' . $file ) )
                return null;
            $j = json_decode( (string)file_get_contents( $newest['dir'] . '/' . $file ), TRUE );
            return is_array( $j ) ? ( $j['data'] ?? null ) : null;
        };
        return $reader;
    }

    /** what a page of a plug-in reads of the project: its runs, versions, files; the images of the installation */
    private function pluginProjectData( array $p, string $what )
    {
        if( $what === 'viewer-release' )
            return PH::frameworkRelease()[0];
        if( $what === 'images' )
            return array_merge( array( ViewerPlugins::IMAGE_VIEWER ), $this->runImages() );
        if( $what === 'image-ids' )
            return $this->runImageIds();
        if( $what === 'files' )
            return array_map( function( $f ) { return array( 'fid' => $f['fid'], 'kind' => $f['kind'], 'name' => $f['name'], 'size' => (int)$f['size'], 'created' => (int)$f['created'] ); },
                $this->q( 'SELECT fid, kind, name, size, created FROM files WHERE project_id = ? ORDER BY id DESC', array( $p['id'] ) )->fetchAll() );
        if( $what === 'versions' )
        {
            $out = array();
            foreach( $this->q( 'SELECT * FROM configs WHERE project_id = ? ORDER BY id DESC', array( $p['id'] ) )->fetchAll() as $c )
            {
                $from = $c['from_run'] ?? null;
                // versions made before from_run existed: the run named in the note ("<type> run <8 hex>…")
                if( $from === null && preg_match( '/^[a-z0-9-]+ run ([0-9a-f]{8})(,|$)/', (string)$c['note'], $m ) )
                {
                    $j = $this->q( 'SELECT jid FROM jobs WHERE project_id = ? AND jid LIKE ?', array( $p['id'], $m[1] . '%' ) )->fetch();
                    $from = $j ? $j['jid'] : substr( $m[1], 0, 8 );
                }
                $out[] = array( 'cid' => $c['cid'], 'name' => $c['name'], 'note' => (string)$c['note'], 'created' => (int)$c['created'], 'size' => (int)$c['size'], 'from_run' => $from,
                    'platform' => $this->configPlatformOf( $p, $c ) );
            }
            return $out;
        }
        $out = array();
        foreach( $this->q( 'SELECT j.*, c.cid FROM jobs j LEFT JOIN configs c ON c.id = j.config_id WHERE j.project_id = ? ORDER BY j.id DESC LIMIT 1000', array( $p['id'] ) )->fetchAll() as $j )
        {
            $meta = json_decode( (string)( $j['meta'] ?? '' ), TRUE );
            // a diff run: what it compared (two run results / another version), its result (PASS / FAIL) and the fingerprint of
            // its differences; every finished run: the pan-os-php version it ran with
            $out[] = array( 'jid' => $j['jid'], 'type' => $j['type'], 'cid' => $j['cid'], 'image' => $j['image'] ?? null, 'image_id' => $j['image_id'] ?? null, 'state' => $j['state'],
                'created' => (int)$j['created'], 'started' => $j['started'] !== null ? (int)$j['started'] : null, 'finished' => $j['finished'] !== null ? (int)$j['finished'] : null,
                'error' => $j['error'], 'playbook' => $meta['playbook'] ?? null, 'then' => $meta['then'] ?? null, 'bp' => $meta['bp'] ?? null )
                + $this->diffInputs( $p, $j ) + array( 'diff' => ( $dr = $this->diffResult( $p, $j ) )['result'], 'diff_hash' => $dr['hash'],
                    'panosphp' => $this->runPanosphpVersion( $p, $j ), 'failed_steps' => $this->runFailedSteps( $p, $j ) ) + $this->jobHas( $p, $j );
        }
        return $out;
    }

    /**
     * the steps of a finished playbook run with continue-on-error that failed (playbook-failed-steps.json of pan-os-php):
     * list of step (number), command (type and arguments, without in= / out=), exit (code) - at most 500; null: not a run
     * with continue-on-error (or not finished)
     */
    private function runFailedSteps( array $p, array $j ): ?array
    {
        if( $j['type'] !== 'playbook' || $j['state'] !== 'done' )
            return null;
        $f = $this->jobDir( $p, $j['jid'] ) . '/playbook-failed-steps.json';
        if( !is_file( $f ) || is_link( $f ) || filesize( $f ) > 4000000 )
            return null;
        $d = json_decode( (string)file_get_contents( $f ), TRUE );
        if( !is_array( $d ) || !is_array( $d['failed'] ?? null ) )
            return null;
        $out = array();
        foreach( array_slice( $d['failed'], 0, 500 ) as $x )
            if( is_array( $x ) )
                $out[] = array( 'step' => (int)( $x['step'] ?? 0 ), 'command' => substr( preg_replace( '/[\x00-\x1F]/', ' ', (string)( $x['command'] ?? '' ) ), 0, 2000 ),
                    'exit' => (int)( $x['exit'] ?? 0 ) );
        return $out;
    }

    /** lines of one detail of a matrix row the page gets */
    const MATRIX_DETAIL_LINES = 100;
    /** … the report file gets */
    const MATRIX_REPORT_LINES = 5000;
    /** states of a cell of a matrix block */
    const MATRIX_STATES = array( 'none', 'ok', 'warn', 'fail', 'running', 'old' );

    /**
     * a matrix block for the page, from cells() of the plug-in: columns, rows (key, label, sub, at), cells (state, text,
     * title, at, run, files, compare) - checked: plain text, runs of this project, plain file names, a time as a number
     */
    private function matrixBlockPublic( array $p, array $b, ViewerPluginPage $view, ?array &$report = null ): array
    {
        // $report: an array = the matrix for the report file - more lines of a row, and what the plug-in says for the report
        $full = $report !== null;
        $maxLines = $full ? self::MATRIX_REPORT_LINES : self::MATRIX_DETAIL_LINES;
        $out = array( 'name' => $b['name'], 'kind' => 'matrix', 'title' => $b['title'], 'text' => $b['text'], 'note' => null, 'columns' => array(), 'rows' => array(), 'actions' => array(), 'overview' => null, 'report' => FALSE, 'error' => null );
        try
        {
            $m = ( $b['cells'] )( $view );
            if( !is_array( $m ) )
                throw new Exception( 'cells: an array with columns, rows, cells' );
            // actions of the block: name, label and how many runs they start now (the runs are not sent to the browser)
            foreach( self::matrixActions( $m ) as $name => $a )
                $out['actions'][] = array( 'name' => $name, 'label' => $a['label'], 'title' => $a['title'], 'kind' => $a['kind'],
                    'count' => count( $a['kind'] === 'delete' ? $a['delete'] : ( $a['kind'] === 'files' ? $a['files'] : $a['runs'] ) ) );
            // a note of the plug-in above the matrix (e.g. a newer file than the one of the settings)
            $out['note'] = isset( $m['note'] ) && is_scalar( $m['note'] ) && (string)$m['note'] !== '' ? substr( preg_replace( '/[\x00-\x1f]/', ' ', (string)$m['note'] ), 0, 500 ) : null;
            $txt = function( $v, int $max ) { return is_scalar( $v ) ? substr( preg_replace( '/[\x00-\x1f]/', ' ', (string)$v ), 0, $max ) : ''; };
            $key = function( $v ) { if( !is_scalar( $v ) || (string)$v === '' || strlen( (string)$v ) > 200 ) throw new Exception( 'a key: text of 1 to 200 characters' ); return (string)$v; };
            // the runs of the project: jid => a finished diff run (its cell links to the diff view)
            $jids = array();
            foreach( $this->q( 'SELECT jid, type, state FROM jobs WHERE project_id = ?', array( $p['id'] ) )->fetchAll() as $x )
                $jids[$x['jid']] = $x['type'] === 'diff' && in_array( $x['state'], array( 'done', 'failed' ), TRUE );
            // a time: shown in the time of the browser (as everywhere in the viewer)
            $at = function( $v ) { return is_int( $v ) && $v > 0 ? $v : null; };
            foreach( (array)( $m['columns'] ?? array() ) as $c )
                $out['columns'][] = array( 'key' => $key( $c['key'] ?? null ), 'label' => $txt( $c['label'] ?? $c['key'], 80 ), 'title' => $txt( $c['title'] ?? '', 300 ) );
            if( count( $out['columns'] ) > 30 )
                throw new Exception( 'at most 30 columns' );
            $cols = array_column( $out['columns'], 'key' );
            // overview: the column with the result of a row - the matrix is drawn as an overview (counts, one line per row,
            // everything else of a row when it is opened); the word of a state
            if( is_array( $m['overview'] ?? null ) && in_array( $m['overview']['result'] ?? null, $cols, TRUE ) )
            {
                $out['overview'] = array( 'result' => $m['overview']['result'], 'rows' => $txt( $m['overview']['rows'] ?? '', 40 ), 'labels' => array() );
                foreach( array( 'ok' => 'ok', 'warn' => 'changed', 'fail' => 'failed', 'running' => 'running', 'none' => 'open' ) as $st => $word )
                    $out['overview']['labels'][$st] = $txt( $m['overview']['labels'][$st] ?? $word, 30 );
                // report: the overview as a file to download (ViewerMatrixReport)
                $out['report'] = is_array( $m['report'] ?? null ) && count( (array)( $m['rows'] ?? array() ) ) > 0;
                if( $full && $out['report'] )
                    $report = $m['report'];
            }
            foreach( (array)( $m['rows'] ?? array() ) as $r )
            {
                $row = array( 'key' => $key( $r['key'] ?? null ), 'label' => $txt( $r['label'] ?? $r['key'], 200 ), 'sub' => $txt( $r['sub'] ?? '', 300 ), 'at' => $at( $r['at'] ?? null ), 'cells' => array(), 'details' => array() );
                // what an opened row says: title, state, text, lines
                foreach( $out['overview'] === null ? array() : array_slice( (array)( $r['details'] ?? array() ), 0, $full ? 400 : 40 ) as $d )
                    if( is_array( $d ) )
                    {
                        $lines = array_values( array_filter( (array)( $d['lines'] ?? array() ), 'is_scalar' ) );
                        $row['details'][] = array( 'title' => $txt( $d['title'] ?? '', 200 ), 'text' => $txt( $d['text'] ?? '', 1000 ), 'state' => in_array( $d['state'] ?? 'none', self::MATRIX_STATES, TRUE ) ? $d['state'] ?? 'none' : 'none',
                            'lines' => array_map( function( $l ) use ( $txt ) { return $txt( $l, 500 ); }, array_slice( $lines, 0, $maxLines ) ), 'more' => max( 0, count( $lines ) - $maxLines ) );
                    }
                foreach( $cols as $ck )
                {
                    $c = $m['cells'][$row['key']][$ck] ?? null;
                    if( !is_array( $c ) )
                    {
                        $row['cells'][] = array( 'confirm' => null, 'state' => 'none', 'text' => '', 'short' => null, 'title' => '', 'at' => null, 'run' => null, 'files' => array(), 'compare' => null, 'action' => null, 'diff' => FALSE );
                        continue;
                    }
                    $state = in_array( $c['state'] ?? 'none', self::MATRIX_STATES, TRUE ) ? $c['state'] ?? 'none' : 'none';
                    $run = isset( $c['run'] ) && is_string( $c['run'] ) && isset( $jids[$c['run']] ) ? $c['run'] : null;
                    $files = array();
                    foreach( (array)( $c['files'] ?? array() ) as $f )
                        if( $run !== null && is_string( $f ) && preg_match( '#^[A-Za-z0-9][A-Za-z0-9._-]{0,80}(/[A-Za-z0-9][A-Za-z0-9._-]{0,80})?$#', $f ) && count( $files ) < 10 )
                            $files[] = $f;
                    // compare: two runs of this project whose figures "Compare stats" shows (a link of the cell)
                    $cmp = $c['compare'] ?? null;
                    $cmp = is_array( $cmp ) && count( $cmp ) === 2 && is_string( $cmp[0] ?? null ) && is_string( $cmp[1] ?? null ) && isset( $jids[$cmp[0]], $jids[$cmp[1]] ) && $cmp[0] !== $cmp[1]
                        ? array( $cmp[0], $cmp[1] ) : null;
                    // action: a run the viewer starts for this cell (the browser gets the label only - POST …/run names the cell)
                    $act = self::matrixRun( $c['action']['run'] ?? null ) !== null ? $txt( $c['action']['label'] ?? 'start', 40 ) : null;
                    // confirm: a question the page asks before it starts the run of the cell (a run that sends)
                    $ask = $act !== null && isset( $c['action']['confirm'] ) ? $txt( $c['action']['confirm'], 400 ) : '';
                    $row['cells'][] = array( 'confirm' => $ask !== '' ? $ask : null, 'state' => $state, 'text' => $txt( $c['text'] ?? '', 200 ), 'short' => isset( $c['short'] ) ? $txt( $c['short'], 40 ) : null, 'title' => $txt( $c['title'] ?? '', 1000 ), 'at' => $at( $c['at'] ?? null ),
                        'run' => $run, 'files' => $files, 'compare' => $cmp, 'action' => $act, 'diff' => $run !== null && $jids[$run] );
                }
                $out['rows'][] = $row;
                if( count( $out['rows'] ) > 2000 )
                    throw new Exception( 'at most 2000 rows' );
            }
        }
        catch( Throwable $e )
        {
            $out['columns'] = array(); $out['rows'] = array(); $out['actions'] = array(); $out['overview'] = null; $out['report'] = FALSE;
            $out['error'] = 'cells of the plug-in: ' . substr( $e->getMessage(), 0, 300 );
        }
        return $out;
    }

    /** runs one action may start at most (the queue of a project holds JOB_QUEUE_MAX anyway) */
    const MATRIX_ACTION_RUNS = 500;
    /** runs one action may delete at most (the list of runs of a page holds the newest 1000) */
    const MATRIX_ACTION_DELETE = 1000;
    /** project files one action of a matrix saves */
    const MATRIX_ACTION_FILES = 20;

    /**
     * a run a matrix describes: type (a run type of the viewer), cid (the version; null: a run type without one), values
     * (what the form of that run sends) - null: not such a description. Checked again in full when it is started.
     */
    private static function matrixRun( $r ): ?array
    {
        if( !is_array( $r ) || !is_string( $r['type'] ?? null ) || !preg_match( '/^[a-z][a-z0-9-]{0,60}$/', $r['type'] ) )
            return null;
        $cid = $r['cid'] ?? null;
        if( $cid !== null && !( is_string( $cid ) && preg_match( '/^[0-9a-f]{32}$/', $cid ) ) )
            return null;
        $values = $r['values'] ?? array();
        if( !is_array( $values ) || strlen( (string)json_encode( $values ) ) > 20000 )
            return null;
        return array( 'type' => $r['type'], 'cid' => $cid, 'values' => $values );
    }

    /** the actions of a matrix (cells() 'actions'): name => label, title, runs (valid ones only) */
    private static function matrixActions( array $m ): array
    {
        $out = array();
        foreach( array_slice( (array)( $m['actions'] ?? array() ), 0, 10 ) as $a )
        {
            $name = $a['name'] ?? null;
            if( !is_string( $name ) || !preg_match( '/^[a-z][a-z0-9-]{0,40}$/', $name ) || isset( $out[$name] ) )
                continue;
            $runs = array();
            foreach( (array)( $a['runs'] ?? array() ) as $r )
                if( ( $r = self::matrixRun( $r ) ) !== null && count( $runs ) < self::MATRIX_ACTION_RUNS )
                    $runs[] = $r;
            // an action that deletes runs of the project (e.g. the ones the matrix does not use any more): their ids
            $delete = array();
            foreach( (array)( $a['delete'] ?? array() ) as $jid )
                if( is_string( $jid ) && preg_match( '/^[0-9a-f]{32}$/', $jid ) && count( $delete ) < self::MATRIX_ACTION_DELETE )
                    $delete[$jid] = TRUE;
            // an action that saves project files (e.g. a diff filter made of what is accepted on the page): kind, name, the JSON
            // (null: the file of that name and kind is removed) - checked and written by the viewer when the action is clicked
            $files = array();
            foreach( array_slice( (array)( $a['files'] ?? array() ), 0, self::MATRIX_ACTION_FILES ) as $f )
                if( is_array( $f ) && is_string( $f['kind'] ?? null ) && is_string( $f['name'] ?? null ) && preg_match( '/^[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.json$/', $f['name'] )
                    && ( !isset( $f['json'] ) || is_array( $f['json'] ) ) )
                    $files[$f['kind'] . ' ' . $f['name']] = array( 'kind' => $f['kind'], 'name' => $f['name'], 'json' => $f['json'] ?? null );
            $txt = function( $v, int $max ) { return is_scalar( $v ) ? substr( preg_replace( '/[\x00-\x1f]/', ' ', (string)$v ), 0, $max ) : ''; };
            $kind = isset( $a['delete'] ) ? 'delete' : ( isset( $a['files'] ) ? 'files' : 'run' );
            $out[$name] = array( 'label' => $txt( $a['label'] ?? $name, 60 ), 'title' => $txt( $a['title'] ?? '', 300 ), 'kind' => $kind,
                'runs' => $kind === 'run' ? $runs : array(), 'delete' => array_keys( $delete ), 'files' => $kind === 'files' ? array_values( $files ) : array() );
        }
        return $out;
    }

    /**
     * an action of a matrix that saves project files ('files' of the action): each file replaces the project files of the
     * same kind and name (json null: they are removed). As an upload: write permission, a member without limits, the
     * checks of the kind - difffilter (DiffLog::filterCheck), playbook (the steps the viewer allows), bp, or a JSON kind
     * of a plug-in (its check). The plug-in only describes the content; the viewer writes it.
     * @return array saved, removed (count), files (fid, kind, name of the new ones), errors (at most 10 texts)
     */
    private function pluginFilesSave( array $user, array $p, array $files ): array
    {
        $p = $this->projectGet( $user, $p['pid'], 'write' );
        self::needUnlimited( $p, 'saving project files' );
        $pluginKinds = $this->pluginKinds();
        $out = array( 'saved' => 0, 'removed' => 0, 'files' => array(), 'errors' => array() );
        foreach( $files as $f )
        {
            try
            {
                $kind = $f['kind'];
                if( !in_array( $kind, self::FILE_KINDS, TRUE ) && ( !isset( $pluginKinds[$kind] ) || ( $pluginKinds[$kind]['format'] ?? 'json' ) !== 'json' ) )
                    throw new ViewerException( 'kind "' . substr( $kind, 0, 40 ) . '" is no JSON kind of project files', 400 );
                $old = $this->q( 'SELECT fid FROM files WHERE project_id = ? AND kind = ? AND name = ?', array( $p['id'], $kind, $f['name'] ) )->fetchAll();
                if( $f['json'] !== null )
                {
                    if( $kind === 'playbook' )
                        $this->playbookCheck( $f['json'] );
                    if( $kind === 'difffilter' && ( $why = DiffLog::filterCheck( $f['json'] ) ) !== null )
                        throw new ViewerException( 'diff filter: ' . $why, 400 );
                    if( isset( $pluginKinds[$kind]['check'] ) && is_string( $why = ( $pluginKinds[$kind]['check'] )( $f['json'] ) ) && $why !== '' )
                        throw new ViewerException( substr( $why, 0, 300 ), 400 );
                    $new = $this->fileCreate( $p, $user, $kind, $f['name'], (string)json_encode( $f['json'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) );
                    $out['files'][] = $new;
                    $out['saved']++;
                }
                // the file of that name before (a new one has a new id: what used the old one can tell)
                foreach( $old as $o )
                {
                    $this->fileDelete( $user, $p['pid'], $o['fid'] );
                    if( $f['json'] === null )
                        $out['removed']++;
                }
            }
            catch( ViewerException $e )
            {
                if( count( $out['errors'] ) < 10 )
                    $out['errors'][] = $f['name'] . ': ' . $e->getMessage();
            }
        }
        return $out;
    }

    /**
     * POST …/projects/<pid>/pages/<plugin>-<page>/blocks/<matrix>/run {action} | {row, column}: starts the runs of an
     * action of the matrix, or the run of one cell. The matrix is computed again here - the browser names only the
     * action / the cell, never a run. Every run is started as from the list of runs (jobCreate: the rights of the user,
     * every check of the run type); when the queue of the project is full a playbook / stats / diff run waits (state
     * 'waiting': the job runner queues it when there is room), any other run type is not started.
     * An action that deletes runs ('delete': run ids) deletes each finished one as "Delete" in the list of runs; an
     * action that saves project files ('files') writes them as pluginFilesSave().
     * @return array started (run ids, the waiting ones too), waiting (count), not_started (count), errors (at most 10 texts);
     *               an action that deletes: deleted, kept (count), errors; an action that saves files: saved, removed, files, errors
     */
    public function pluginMatrixRun( array $user, $pid, $key, $block, array $in ): array
    {
        $p = $this->projectGet( $user, $pid, 'read' );
        self::needUnlimited( $p, 'pages of plug-ins' );
        $pg = $this->pluginPage( $key );
        self::pageForProject( $p, $pg );
        $b = is_string( $block ) ? ( $pg['blocks'][$block] ?? null ) : null;
        if( $b === null || $b['kind'] !== 'matrix' )
            throw new ViewerException( 'not found', 404 );
        $stored = $this->pluginPageStored( $p, $key, $pg );
        $saved = array_map( function( $s ) { return $s['values']; }, $stored );
        try
        {
            $m = ( $b['cells'] )( new ViewerPluginPage( $saved, $this->pluginReader( $p, $pg, $saved ) ) );
        }
        catch( Throwable $e )
        {
            throw new ViewerException( 'cells of the plug-in: ' . substr( $e->getMessage(), 0, 300 ), 500 );
        }
        $m = is_array( $m ) ? $m : array();
        if( isset( $in['action'] ) )
        {
            $a = is_string( $in['action'] ) ? ( self::matrixActions( $m )[$in['action']] ?? null ) : null;
            if( $a === null )
                throw new ViewerException( 'action: not an action of this matrix', 404 );
            // delete runs: each as "Delete" in the list of runs (the rights of the user); only finished ones - a run that
            // is still open is left as it is
            if( $a['kind'] === 'files' )
                return $this->pluginFilesSave( $user, $p, $a['files'] );
            if( $a['kind'] === 'delete' )
            {
                $out = array( 'deleted' => 0, 'kept' => 0, 'errors' => array() );
                foreach( $a['delete'] as $jid )
                {
                    try
                    {
                        $j = $this->jobRow( $p, $jid );
                        if( !in_array( $j['state'], array( 'done', 'failed', 'cancelled' ), TRUE ) )
                        {
                            $out['kept']++;
                            continue;
                        }
                        $this->jobDelete( $user, $p['pid'], $jid );
                        $out['deleted']++;
                    }
                    catch( ViewerException $e )
                    {
                        $out['kept']++;
                        if( count( $out['errors'] ) < 10 && $e->getCode() !== 404 )
                            $out['errors'][] = $e->getMessage();
                    }
                }
                return $out;
            }
            $runs = $a['runs'];
        }
        else
        {
            $row = $in['row'] ?? null; $col = $in['column'] ?? null;
            $c = is_string( $row ) && is_string( $col ) ? ( $m['cells'][$row][$col] ?? null ) : null;
            $r = is_array( $c ) ? self::matrixRun( $c['action']['run'] ?? null ) : null;
            if( $r === null )
                throw new ViewerException( 'this cell has nothing to start (any more)', 409 );
            $runs = array( $r );
        }
        $out = array( 'started' => array(), 'waiting' => 0, 'not_started' => 0, 'errors' => array() );
        foreach( $runs as $i => $r )
        {
            try
            {
                // a full queue: the run waits (checked now, queued by the job runner when there is room)
                $j = $this->jobCreate( $user, $p['pid'], $r['cid'], $r['type'], $r['values'], TRUE );
                $out['started'][] = $j['jid'];
                if( $j['state'] === 'waiting' )
                    $out['waiting']++;
            }
            catch( ViewerException $e )
            {
                if( $e->getCode() === 429 )
                {
                    $out['not_started'] = count( $runs ) - $i;
                    $out['errors'][] = $e->getMessage();
                    break;
                }
                $out['not_started']++;
                if( count( $out['errors'] ) < 10 )
                    $out['errors'][] = $r['type'] . ': ' . $e->getMessage();
            }
        }
        return $out;
    }

    /** the rows of a table block from the plug-in: key => row (known columns, scalar values / lists of them) */
    private function tableSource( array $b, ViewerPluginPage $view ): array
    {
        $out = array();
        foreach( (array)( $b['rows'] )( $view ) as $r )
        {
            if( !is_array( $r ) || !isset( $r[$b['key']] ) || !is_scalar( $r[$b['key']] ) || (string)$r[$b['key']] === '' )
                throw new ViewerException( 'plug-in: table ' . $b['name'] . ': every row needs a value in ' . $b['key'], 500 );
            $k = (string)$r[$b['key']];
            if( isset( $out[$k] ) )
                throw new ViewerException( 'plug-in: table ' . $b['name'] . ': ' . $b['key'] . ' ' . $k . ' twice', 500 );
            $row = array();
            foreach( $b['fields'] as $name => $f )
            {
                $v = $r[$name] ?? null;
                $row[$name] = is_scalar( $v ) || $v === null || ( is_array( $v ) && count( array_filter( $v, 'is_scalar' ) ) === count( $v ) ) ? $v : null;
            }
            $out[$k] = $row;
            if( count( $out ) > 5000 )
                throw new ViewerException( 'plug-in: table ' . $b['name'] . ': more than 5000 rows', 500 );
        }
        return $out;
    }

    /** the rows with the stored changes (key => column => value) */
    private static function tableMerge( array $b, array $source, array $changes ): array
    {
        foreach( $source as $k => $row )
            foreach( (array)( $changes[$k] ?? array() ) as $col => $v )
                if( isset( $b['fields'][$col] ) && $b['fields'][$col]['edit'] )
                    $source[$k][$col] = $v;
        return $source;
    }

    /** a table block for the page: columns, rows (key, value as it is now, source of the plug-in), stored changes */
    private function tableBlockPublic( array $b, array $stored, ViewerPluginPage $view ): array
    {
        $rows = array();
        $error = null;
        try
        {
            $source = $this->tableSource( $b, $view );
            foreach( self::tableMerge( $b, $source, $stored['values'] ) as $k => $row )
                $rows[] = array( 'key' => (string)$k, 'value' => $row, 'source' => $source[$k],
                    'changed' => array_values( array_filter( array_keys( (array)( $stored['values'][$k] ?? array() ) ), function( $c ) use ( $b ) { return !empty( $b['fields'][$c]['edit'] ); } ) ) );
        }
        catch( Throwable $e )
        {
            $error = 'rows of the plug-in: ' . substr( $e->getMessage(), 0, 300 );
        }
        return array( 'name' => $b['name'], 'kind' => 'table', 'title' => $b['title'], 'text' => $b['text'], 'fields' => array_values( $b['fields'] ), 'key' => $b['key'],
            'rows' => $rows, 'saved_by' => $stored['saved_by'], 'saved_at' => $stored['saved_at'], 'error' => $error );
    }

    /**
     * a project with a project type: the newest finished import of the tenant of a role (kind scm) whose JSON export is
     * still in the folder of its run - what a run type of a plug-in gets with ViewerPluginRun::roleExport() and a page
     * with ViewerPluginPage::roleExport(). Only an import: it reads the configuration and the areas of its scope, "Read
     * live" of the SCM tab reads no configuration.
     * @return array|null jid, tsg, path (relative to the folder of the project), finished, by, created_at, areas
     */
    private function roleExport( array $p, string $role ): ?array
    {
        $r = self::rolesOf( $p )[$role] ?? null;
        if( $r === null || $r['kind'] !== 'scm' || $r['target'] === null || !preg_match( '/^[0-9]{1,20}$/', (string)$r['target'] ) )
            return null;
        $tsg = (string)$r['target'];
        foreach( $this->q( "SELECT j.jid, j.args, j.finished, u.name AS by_name FROM jobs j LEFT JOIN users u ON u.id = j.user_id
            WHERE j.project_id = ? AND j.type = 'import' AND j.state = 'done' ORDER BY j.finished DESC, j.id DESC LIMIT 200", array( $p['id'] ) )->fetchAll() as $j )
        {
            if( !in_array( 'x-import-target=scm:' . $tsg, (array)json_decode( (string)$j['args'], TRUE ), TRUE ) )
                continue;
            $manifests = glob( $this->jobDir( $p, $j['jid'] ) . '/scm-export/' . $tsg . '/*/manifest.json' ) ?: array();
            rsort( $manifests );
            foreach( $manifests as $mf )
            {
                $time = basename( dirname( $mf ) );
                $man = is_link( $mf ) || is_link( dirname( $mf ) ) || !preg_match( '/^[0-9][0-9A-Za-z_-]{0,40}$/', $time ) ? null : json_decode( (string)file_get_contents( $mf ), TRUE );
                if( !is_array( $man ) )
                    continue;
                return array( 'jid' => $j['jid'], 'tsg' => $tsg, 'path' => 'jobs/' . $j['jid'] . '/scm-export/' . $tsg . '/' . $time, 'finished' => (int)$j['finished'], 'by' => $j['by_name'],
                    'created_at' => is_string( $man['created_at'] ?? null ) ? substr( $man['created_at'], 0, 40 ) : null,
                    'areas' => array_values( array_filter( (array)( $man['areas'] ?? array() ), function( $a ) { return is_string( $a ) && preg_match( '/^[a-z][a-z-]{0,40}$/', $a ); } ) ) );
            }
        }
        return null;
    }

    /**
     * what a run type of a plug-in reads of the project when it is queued (ViewerPluginRun): 'role-export' <role> - the
     * JSON export of the newest import of the tenant of that role, 'result' <run> <file> - a JSON result file of the newest
     * finished run of another run type of the same plug-in. Each as the run sees it (%PROJECT%/jobs/…); 409 with what is
     * missing. The job runner checks the argument again (runnerTake).
     */
    private function pluginRunReader( array $p, array $plugin, ?string $approvedJid = null ): callable
    {
        return function( string $what, ...$args ) use ( $p, $plugin, $approvedJid ) {
            // the secret store of the plug-in in this project, as a folder of the run (ViewerPluginRun::store())
            if( $what === 'store' )
            {
                if( ( $plugin['store'] ?? null ) === null )
                    throw new ViewerException( 'plug-in: store() only for a run type with "store"', 500 );
                return '%JOB%/.secret/store';
            }
            // a JSON file built from a page of the plug-in in this project (ViewerPluginRun::pageFile()): written once
            // per content, the run gets %PROJECT%/plugin-pages/<page>/inputs/<sha256>.json
            if( $what === 'page-file' )
            {
                $key = $plugin['plugin'] . '-' . (string)( $args[0] ?? '' );
                $pg = $this->plugins->pages()[$key] ?? null;
                if( $pg === null || !is_callable( $args[1] ?? null ) )
                    throw new ViewerException( 'plug-in: pageFile(): no such page of the plug-in', 500 );
                self::pageForProject( $p, $pg );
                $saved = array_map( function( $x ) { return $x['values']; }, $this->pluginPageStored( $p, $key, $pg ) );
                try
                {
                    $doc = ( $args[1] )( new ViewerPluginPage( $saved, $this->pluginReader( $p, $pg, $saved ) ) );
                }
                catch( ViewerException $e )
                {
                    throw $e;
                }
                catch( Throwable $e )
                {
                    throw new ViewerException( 'plug-in: ' . $pg['title'] . ': ' . substr( $e->getMessage(), 0, 300 ), 500 );
                }
                if( $doc === null )
                    return null;
                $json = is_array( $doc ) ? json_encode( $doc, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) : FALSE;
                if( $json === FALSE || strlen( $json ) > 1048576 )
                    throw new ViewerException( 'plug-in: pageFile(): an array of at most 1 MB as JSON expected', 500 );
                $dir = $this->pluginPageDir( $p, $key ) . '/inputs';
                if( !is_dir( $dir ) )
                    mkdir( $dir, 0700, TRUE );
                $name = substr( hash( 'sha256', $json ), 0, 32 ) . '.json';
                if( !is_file( $dir . '/' . $name ) )
                {
                    file_put_contents( $dir . '/' . $name . '.tmp', $json . "\n" );
                    @chmod( $dir . '/' . $name . '.tmp', 0600 );
                    rename( $dir . '/' . $name . '.tmp', $dir . '/' . $name );
                }
                return '%PROJECT%/plugin-pages/' . $key . '/inputs/' . $name;
            }
            // a file of the run whose result was approved (a review): next to the reviewed file
            if( $what === 'approved-result' )
            {
                $file = (string)( $args[0] ?? '' );
                if( $approvedJid === null )
                    throw new ViewerException( 'plug-in: approvedResult() needs a review block as "approval"', 500 );
                if( !preg_match( '#^[A-Za-z0-9][A-Za-z0-9._-]{0,80}(/[A-Za-z0-9][A-Za-z0-9._-]{0,80})?\.json$#', $file ) )
                    throw new ViewerException( 'plug-in: approvedResult() takes a .json file of the run (at most one folder)', 500 );
                $path = $this->jobDir( $p, $approvedJid ) . '/' . $file;
                if( !is_file( $path ) || is_link( $path ) )
                    throw new ViewerException( 'the run whose result was approved (' . substr( $approvedJid, 0, 8 ) . ') has no ' . $file . ' - start it again and review the new result', 409 );
                return '%PROJECT%/jobs/' . $approvedJid . '/' . $file;
            }
            if( $what === 'role-export' )
            {
                $role = (string)( $args[0] ?? '' );
                $r = self::rolesOf( $p )[$role] ?? null;
                if( $r === null || $r['kind'] !== 'scm' )
                    throw new ViewerException( 'this run needs a project with the role "' . substr( $role, 0, 30 ) . '" (an SCM tenant) - the project type of the plug-in', 409 );
                if( $r['target'] === null )
                    throw new ViewerException( 'the role ' . $r['title'] . ' is not bound to a tenant yet - import the tenant with this role first', 409 );
                $e = $this->roleExport( $p, $role );
                if( $e === null )
                    throw new ViewerException( 'no import of ' . $r['title'] . ' (TSG ' . $r['target'] . ') with its export in this project - run an import of the tenant', 409 );
                return '%PROJECT%/' . $e['path'];
            }
            if( $what === 'result' )
            {
                $run = (string)( $args[0] ?? '' );
                $file = (string)( $args[1] ?? '' );
                $type = $plugin['plugin'] . '-' . $run;
                if( !isset( $this->pluginRuns()[$type] ) || ( $this->pluginRuns()[$type]['plugin'] ?? null ) !== $plugin['plugin'] )
                    throw new ViewerException( 'plug-in: result() of an unknown run type', 500 );
                if( !preg_match( '#^[A-Za-z0-9][A-Za-z0-9._-]{0,80}(/[A-Za-z0-9][A-Za-z0-9._-]{0,80})?\.json$#', $file ) )
                    throw new ViewerException( 'plug-in: result() takes a .json file of the run (at most one folder)', 500 );
                $title = $this->pluginRuns()[$type]['title'];
                // $ended (third argument): also a run that failed - the newest one that ended and has the file
                if( !empty( $args[2] ) )
                {
                    foreach( $this->q( "SELECT jid FROM jobs WHERE project_id = ? AND type = ? AND state IN ('done','failed') ORDER BY finished DESC, id DESC LIMIT 20", array( $p['id'], $type ) )->fetchAll() as $j )
                        if( is_file( $this->jobDir( $p, $j['jid'] ) . '/' . $file ) && !is_link( $this->jobDir( $p, $j['jid'] ) . '/' . $file ) )
                            return '%PROJECT%/jobs/' . $j['jid'] . '/' . $file;
                    throw new ViewerException( 'no run "' . $title . '" of this project has ended with a ' . basename( $file ) . ' - start it first', 409 );
                }
                $j = $this->q( "SELECT jid FROM jobs WHERE project_id = ? AND type = ? AND state = 'done' ORDER BY finished DESC, id DESC LIMIT 1", array( $p['id'], $type ) )->fetch();
                if( $j === FALSE )
                    throw new ViewerException( 'no finished run "' . $title . '" in this project - start it first', 409 );
                $path = $this->jobDir( $p, $j['jid'] ) . '/' . $file;
                if( !is_file( $path ) || is_link( $path ) )
                    throw new ViewerException( 'the newest run "' . $title . '" (' . substr( $j['jid'], 0, 8 ) . ') has no ' . $file . ' - start it again', 409 );
                return '%PROJECT%/jobs/' . $j['jid'] . '/' . $file;
            }
            throw new ViewerException( 'plug-in: not something a run reads', 500 );
        };
    }

    /**
     * the state of an approval block: the newest plan (the result file of the newest finished run of its run type), its
     * areas (from the plug-in), the decisions - only those for this run and this content (sha256) of the plan
     */
    private function approvalState( array $p, array $b, array $stored, ViewerPluginPage $view ): array
    {
        $out = array( 'plan' => null, 'areas' => array(), 'complete' => FALSE, 'planner_id' => null, 'file' => null, 'error' => null );
        $j = $this->q( "SELECT j.jid, j.user_id, j.finished, u.name AS by_name FROM jobs j LEFT JOIN users u ON u.id = j.user_id
            WHERE j.project_id = ? AND j.type = ? AND j.state = 'done' ORDER BY j.finished DESC, j.id DESC LIMIT 1", array( $p['id'], $b['run'] ) )->fetch();
        if( $j === FALSE )
            return $out;
        $file = $this->jobDir( $p, $j['jid'] ) . '/' . $b['file'];
        if( !is_file( $file ) )
        {
            $out['error'] = 'the newest run ' . $b['run'] . ' has no ' . $b['file'];
            return $out;
        }
        $content = (string)file_get_contents( $file );
        $hash = hash( 'sha256', $content );
        $out['plan'] = array( 'jid' => $j['jid'], 'by' => $j['by_name'], 'finished' => (int)$j['finished'], 'hash' => substr( $hash, 0, 12 ) );
        $out['planner_id'] = $j['user_id'] !== null ? (int)$j['user_id'] : null;
        $out['file'] = $file;
        $out['hash'] = $hash;
        $valid = ( $stored['values']['jid'] ?? null ) === $j['jid'] && ( $stored['values']['hash'] ?? null ) === $hash;
        $decisions = $valid ? (array)( $stored['values']['decisions'] ?? array() ) : array();
        try
        {
            $seen = array();
            foreach( (array)( $b['areas'] )( json_decode( $content, TRUE ), $view ) as $a )
            {
                if( !is_array( $a ) || !is_string( $a['id'] ?? null ) || !preg_match( '/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,80}$/', $a['id'] ) || isset( $seen[$a['id']] ) )
                    throw new ViewerException( 'every area needs a unique "id"', 500 );
                $seen[$a['id']] = TRUE;
                $d = $decisions[$a['id']] ?? null;
                $out['areas'][] = array( 'id' => $a['id'], 'title' => substr( (string)( $a['title'] ?? $a['id'] ), 0, 120 ), 'summary' => substr( (string)( $a['summary'] ?? '' ), 0, 1000 ),
                    'count' => isset( $a['count'] ) ? (int)$a['count'] : null, 'decision' => $d['decision'] ?? null, 'by' => $d['by'] ?? null, 'at' => $d['at'] ?? null, 'note' => $d['note'] ?? '' );
                if( count( $out['areas'] ) > 500 )
                    throw new ViewerException( 'more than 500 areas', 500 );
            }
        }
        catch( Throwable $e )
        {
            $out['areas'] = array();
            $out['error'] = 'areas of the plug-in: ' . substr( $e->getMessage(), 0, 300 );
            return $out;
        }
        $out['complete'] = count( $out['areas'] ) > 0 && count( array_filter( $out['areas'], function( $a ) { return $a['decision'] !== 'approve'; } ) ) === 0;
        return $out;
    }

    /** an approval block for the page */
    private function approvalBlockPublic( array $p, array $b, array $stored, ViewerPluginPage $view ): array
    {
        $s = $this->approvalState( $p, $b, $stored, $view );
        $runTitle = $this->pluginRuns()[$b['run']]['title'] ?? $b['run'];
        return array( 'name' => $b['name'], 'kind' => 'approval', 'title' => $b['title'], 'text' => $b['text'], 'run' => $b['run'], 'run_title' => $runTitle,
            'plan' => $s['plan'], 'areas' => $s['areas'], 'complete' => $s['complete'], 'four_eyes' => !empty( $p['approval_four_eyes'] ),
            'saved_by' => $stored['saved_by'], 'saved_at' => $stored['saved_at'], 'error' => $s['error'] );
    }

    /**
     * PUT an approval block {decisions: {<area>: {decision: approve|reject|clear, note}}} - write; with four eyes the
     * person who made the plan can not approve. Bound to the plan (run and content): a new plan starts without decisions.
     */
    private function approvalSave( array $user, array $p, string $key, array $pg, array $b, array $in ): array
    {
        $raw = $in['decisions'] ?? null;
        if( !is_array( $raw ) )
            throw new ViewerException( 'decisions: an object area => {decision, note} expected', 400 );
        $stored = $this->pluginPageStored( $p, $key, $pg );
        $saved = array_map( function( $s ) { return $s['values']; }, $stored );
        $s = $this->approvalState( $p, $b, $stored[$b['name']], new ViewerPluginPage( $saved, $this->pluginReader( $p, $pg, $saved ) ) );
        if( $s['plan'] === null || $s['error'] !== null )
            throw new ViewerException( $s['error'] ?? 'there is no plan yet (run ' . $b['run'] . ')', 409 );
        $valid = ( $stored[$b['name']]['values']['jid'] ?? null ) === $s['plan']['jid'] && ( $stored[$b['name']]['values']['hash'] ?? null ) === $s['hash'];
        $decisions = $valid ? (array)( $stored[$b['name']]['values']['decisions'] ?? array() ) : array();
        $ids = array_column( $s['areas'], 'id' );
        $errors = array();
        foreach( $raw as $id => $d )
        {
            $id = (string)$id;
            $decision = is_array( $d ) ? ( $d['decision'] ?? null ) : null;
            $note = is_array( $d ) ? ( $d['note'] ?? '' ) : '';
            if( !in_array( $id, $ids, TRUE ) )
                $errors[$id] = 'not an area of this plan';
            elseif( !in_array( $decision, array( 'approve', 'reject', 'clear' ), TRUE ) )
                $errors[$id] = 'decision: approve, reject or clear';
            elseif( !is_string( $note ) || strlen( $note ) > 300 || preg_match( '/[\x00-\x1f]/', $note ) )
                $errors[$id] = 'note: text of at most 300 characters';
            elseif( $decision === 'approve' && !empty( $p['approval_four_eyes'] ) && $s['planner_id'] === (int)$user['id'] )
                $errors[$id] = 'four eyes: approved by another person than the one who made the plan';
            elseif( $decision === 'clear' )
                unset( $decisions[$id] );
            else
                $decisions[$id] = array( 'decision' => $decision, 'by' => $user['name'], 'at' => time(), 'note' => $note );
        }
        if( count( $errors ) > 0 )
            throw new ViewerFieldException( 'the decisions have errors', $errors );
        $this->pluginBlockStore( $user, $p, $key, $pg, $b, $stored, array( 'jid' => $s['plan']['jid'], 'hash' => $s['hash'], 'decisions' => $decisions ) );
        $stored = $this->pluginPageStored( $p, $key, $pg );
        $saved = array_map( function( $x ) { return $x['values']; }, $stored );
        return $this->approvalBlockPublic( $p, $b, $stored[$b['name']], new ViewerPluginPage( $saved, $this->pluginReader( $p, $pg, $saved ) ) );
    }

    ####################################################################################################################
    # review block: the single items of the result of a run (the operations of a plan), each approved or not
    ####################################################################################################################

    // the limits of a review (REVIEW_ITEMS, …) are constants of ViewerApp

    /** a text of the plug-in for the page: no control characters, cut */
    private static function reviewText( $v, int $max ): string
    {
        $t = is_scalar( $v ) ? (string)$v : '';
        $t = preg_replace( '/[\x00-\x08\x0b\x0c\x0e-\x1f]/', ' ', $t );
        return strlen( $t ) > $max ? substr( $t, 0, $max - 3 ) . '...' : $t;
    }

    /**
     * a value of a field for the page: null (not set), a text, or a list of texts (a list of plain values - the page
     * marks what leaves and what comes); anything nested as JSON text. Never more than the limits.
     */
    private static function reviewValue( $v )
    {
        if( $v === null )
            return null;
        if( is_bool( $v ) )
            return $v ? 'true' : 'false';
        if( is_scalar( $v ) )
            return self::reviewText( $v, self::REVIEW_VALUE );
        if( is_array( $v ) && array_keys( $v ) === range( 0, count( $v ) - 1 ) && count( array_filter( $v, function( $x ) { return $x !== null && !is_scalar( $x ); } ) ) === 0 )
        {
            $list = array_map( function( $x ) { return self::reviewText( is_bool( $x ) ? ( $x ? 'true' : 'false' ) : ( $x === null ? '(not set)' : $x ), 1000 ); }, array_slice( $v, 0, self::REVIEW_LIST ) );
            if( count( $v ) > self::REVIEW_LIST )
                $list[] = '... ' . ( count( $v ) - self::REVIEW_LIST ) . ' more';
            return $list;
        }
        if( is_array( $v ) && count( $v ) === 0 )
            return array();
        return self::reviewText( json_encode( $v, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ), self::REVIEW_VALUE );
    }

    /**
     * the state of a review block: the newest finished run of its run type, its file, what the plug-in makes of it
     * (checked and cut for the page) and the approvals stored for exactly that result (run and content)
     */
    private function reviewState( array $p, array $b, array $stored, ViewerPluginPage $view ): array
    {
        $out = array( 'plan' => null, 'planner_id' => null, 'hash' => null, 'head' => array(), 'items' => array(), 'excluded' => array(), 'sections' => array(), 'error' => null );
        $j = $this->q( "SELECT j.jid, j.user_id, j.finished, u.name AS by_name FROM jobs j LEFT JOIN users u ON u.id = j.user_id
            WHERE j.project_id = ? AND j.type = ? AND j.state = 'done' ORDER BY j.finished DESC, j.id DESC LIMIT 1", array( $p['id'], $b['run'] ) )->fetch();
        if( $j === FALSE )
            return $out;
        $file = $this->jobDir( $p, $j['jid'] ) . '/' . $b['file'];
        if( !is_file( $file ) || is_link( $file ) || is_link( dirname( $file ) ) )
        {
            $out['error'] = 'the newest run ' . ( $this->pluginRuns()[$b['run']]['title'] ?? $b['run'] ) . ' has no ' . $b['file'] . ' - start it again';
            return $out;
        }
        $content = (string)file_get_contents( $file );
        $hash = hash( 'sha256', $content );
        $out['plan'] = array( 'jid' => $j['jid'], 'by' => $j['by_name'], 'finished' => (int)$j['finished'], 'hash' => substr( $hash, 0, 12 ) );
        $out['planner_id'] = $j['user_id'] !== null ? (int)$j['user_id'] : null;
        $out['hash'] = $hash;
        $valid = ( $stored['values']['jid'] ?? null ) === $j['jid'] && ( $stored['values']['hash'] ?? null ) === $hash;
        $approvals = $valid ? (array)( $stored['values']['approvals'] ?? array() ) : array();
        try
        {
            $data = ( $b['items'] )( json_decode( $content, TRUE ), $view );
            if( !is_array( $data ) || !is_array( $data['items'] ?? null ) )
                throw new ViewerException( '"items" must return an array with "items"', 500 );
            if( count( $data['items'] ) > self::REVIEW_ITEMS )
                throw new ViewerException( 'more than ' . self::REVIEW_ITEMS . ' items', 500 );
            foreach( array_slice( (array)( $data['head'] ?? array() ), 0, 12 ) as $h )
                if( is_array( $h ) )
                    $out['head'][] = array( 'label' => self::reviewText( $h['label'] ?? '', 60 ), 'value' => self::reviewText( $h['value'] ?? '', 200 ), 'sub' => self::reviewText( $h['sub'] ?? '', 200 ) );
            $items = array();
            foreach( $data['items'] as $it )
            {
                if( !is_array( $it ) || !is_string( $it['id'] ?? null ) || !preg_match( '/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,80}$/', $it['id'] ) || isset( $items[$it['id']] ) )
                    throw new ViewerException( 'every item needs a unique "id"', 500 );
                $group = array_values( array_filter( array_map( function( $g ) { return self::reviewText( $g, 120 ); }, array_slice( (array)( $it['group'] ?? array() ), 0, 2 ) ), 'strlen' ) );
                $fields = array();
                foreach( array_slice( (array)( $it['fields'] ?? array() ), 0, self::REVIEW_FIELDS ) as $f )
                    if( is_array( $f ) )
                        $fields[] = array( 'name' => self::reviewText( $f['name'] ?? '', 300 ), 'hint' => self::reviewText( $f['hint'] ?? '', 40 ), 'kept' => !empty( $f['kept'] ),
                            'before' => self::reviewValue( $f['before'] ?? null ), 'after' => self::reviewValue( $f['after'] ?? null ) );
                $values = array();
                foreach( array_slice( (array)( $it['values'] ?? array() ), 0, self::REVIEW_FIELDS ) as $f )
                    if( is_array( $f ) )
                        $values[] = array( 'name' => self::reviewText( $f['name'] ?? '', 300 ), 'value' => self::reviewValue( $f['value'] ?? null ) );
                $items[$it['id']] = array( 'id' => $it['id'], 'group' => count( $group ) > 0 ? $group : array( 'items' ), 'title' => self::reviewText( $it['title'] ?? $it['id'], 300 ),
                    'badge' => self::reviewText( $it['badge'] ?? '', 20 ), 'tone' => in_array( $it['tone'] ?? null, array( 'add', 'change', 'remove' ), TRUE ) ? $it['tone'] : null,
                    'text' => self::reviewText( $it['text'] ?? '', 500 ),
                    'needs' => array_values( array_unique( array_filter( array_slice( (array)( $it['needs'] ?? array() ), 0, 200 ), 'is_string' ) ) ),
                    'locked' => isset( $it['locked'] ) && $it['locked'] !== FALSE && $it['locked'] !== '' ? self::reviewText( $it['locked'] === TRUE ? 'can not be approved' : $it['locked'], 500 ) : null,
                    'notes' => array_values( array_map( function( $n ) { return self::reviewText( $n, 500 ); }, array_slice( (array)( $it['notes'] ?? array() ), 0, 20 ) ) ),
                    'values_title' => self::reviewText( $it['values_title'] ?? 'Value', 60 ), 'fields' => $fields, 'values' => $values, 'approved' => null );
            }
            // an item that needs one that is not part of the review, or one that can not be approved: not approvable either
            do
            {
                $more = FALSE;
                foreach( $items as $id => $it )
                    if( $it['locked'] === null )
                        foreach( $it['needs'] as $n )
                            if( !isset( $items[$n] ) || $items[$n]['locked'] !== null )
                            {
                                $items[$id]['locked'] = 'needs ' . substr( $n, 0, 80 ) . ', which ' . ( isset( $items[$n] ) ? 'can not be approved' : 'is not part of this review' );
                                $more = TRUE;
                                break;
                            }
            } while( $more );
            foreach( $approvals as $id => $a )
                if( is_string( $id ) && isset( $items[$id] ) && $items[$id]['locked'] === null && is_array( $a ) )
                    $items[$id]['approved'] = array( 'by' => (string)( $a['by'] ?? '' ), 'at' => (int)( $a['at'] ?? 0 ) );
            $out['items'] = array_values( $items );
            foreach( array_slice( (array)( $data['excluded'] ?? array() ), 0, 2000 ) as $x )
                if( is_array( $x ) )
                {
                    $names = array_values( array_filter( (array)( $x['names'] ?? array() ), 'is_scalar' ) );
                    $out['excluded'][] = array( 'group' => self::reviewText( $x['group'] ?? '', 200 ), 'badge' => self::reviewText( $x['badge'] ?? '', 20 ), 'reason' => self::reviewText( $x['reason'] ?? '', 1000 ),
                        'count' => count( $names ), 'names' => array_map( function( $n ) { return self::reviewText( $n, 300 ); }, array_slice( $names, 0, 1000 ) ) );
                }
            foreach( array_slice( (array)( $data['sections'] ?? array() ), 0, 10 ) as $sec )
                if( is_array( $sec ) )
                    $out['sections'][] = array( 'title' => self::reviewText( $sec['title'] ?? '', 120 ), 'text' => self::reviewText( $sec['text'] ?? '', 1000 ),
                        'columns' => array_values( array_map( function( $c ) { return self::reviewText( $c, 60 ); }, array_slice( (array)( $sec['columns'] ?? array() ), 0, 12 ) ) ),
                        'rows' => array_values( array_map( function( $r ) { return array_values( array_map( function( $c ) { return self::reviewText( $c, 500 ); }, array_slice( (array)$r, 0, 12 ) ) ); },
                            array_filter( array_slice( (array)( $sec['rows'] ?? array() ), 0, 500 ), 'is_array' ) ) ),
                        'lines' => array_values( array_map( function( $l ) { return self::reviewText( $l, 1000 ); }, array_slice( (array)( $sec['lines'] ?? array() ), 0, 500 ) ) ) );
        }
        catch( Throwable $e )
        {
            $out['head'] = $out['items'] = $out['excluded'] = $out['sections'] = array();
            $out['error'] = 'items of the plug-in: ' . substr( $e->getMessage(), 0, 300 );
        }
        return $out;
    }

    /** a review block for the page */
    private function reviewBlockPublic( array $p, array $b, array $stored, ViewerPluginPage $view ): array
    {
        $s = $this->reviewState( $p, $b, $stored, $view );
        $can = count( array_filter( $s['items'], function( $i ) { return $i['locked'] === null; } ) );
        return array( 'name' => $b['name'], 'kind' => 'review', 'title' => $b['title'], 'text' => $b['text'], 'run' => $b['run'], 'run_title' => $this->pluginRuns()[$b['run']]['title'] ?? $b['run'],
            'plan' => $s['plan'], 'head' => $s['head'], 'items' => $s['items'], 'excluded' => $s['excluded'], 'sections' => $s['sections'],
            'token' => $s['plan'] !== null ? $s['plan']['jid'] . ':' . $s['hash'] : null,
            'counts' => array( 'items' => count( $s['items'] ), 'approvable' => $can, 'approved' => count( array_filter( $s['items'], function( $i ) { return $i['approved'] !== null; } ) ) ),
            'four_eyes' => !empty( $p['approval_four_eyes'] ), 'saved_by' => $stored['saved_by'], 'saved_at' => $stored['saved_at'], 'error' => $s['error'] );
    }

    /**
     * PUT a review block {approve: [<id>, …], clear: [<id>, …]} - write. Approving an item approves the items it needs,
     * taking an approval back takes back those of the items that need it. An item that can not be approved is refused;
     * with four eyes the person who made the result can not approve (take back: yes); an API token never approves. Bound to the result (run and
     * content): a new result starts without approvals. Stored: who approved which item when.
     */
    private function reviewSave( array $user, array $p, string $key, array $pg, array $b, array $in ): array
    {
        $approve = $in['approve'] ?? array();
        $clear = $in['clear'] ?? array();
        foreach( array( 'approve' => $approve, 'clear' => $clear ) as $name => $list )
            if( !is_array( $list ) || count( $list ) > self::REVIEW_ITEMS || count( array_filter( $list, 'is_string' ) ) !== count( $list ) )
                throw new ViewerException( $name . ': a list of item ids expected', 400 );
        if( count( $approve ) + count( $clear ) === 0 )
            throw new ViewerException( 'approve / clear: nothing to do', 400 );
        $stored = $this->pluginPageStored( $p, $key, $pg );
        $saved = array_map( function( $s ) { return $s['values']; }, $stored );
        $s = $this->reviewState( $p, $b, $stored[$b['name']], new ViewerPluginPage( $saved, $this->pluginReader( $p, $pg, $saved ) ) );
        if( $s['plan'] === null || $s['error'] !== null )
            throw new ViewerException( $s['error'] ?? 'there is nothing to review yet (run ' . ( $this->pluginRuns()[$b['run']]['title'] ?? $b['run'] ) . ')', 409 );
        // the page was drawn for another result (a newer run finished since): nothing is approved unseen
        if( isset( $in['plan'] ) && $in['plan'] !== $s['plan']['jid'] . ':' . $s['hash'] )
            throw new ViewerException( 'there is a newer result than the one on your page - reload and review it', 409 );
        // an approval is the act of a person: an API token (script, MCP) can take approvals back, never give one
        if( count( $approve ) > 0 && isset( $user['token'] ) )
            throw new ViewerException( 'an approval is given by a person in the viewer, not by an API token', 403 );
        if( count( $approve ) > 0 && !empty( $p['approval_four_eyes'] ) && $s['planner_id'] === (int)$user['id'] )
            throw new ViewerException( 'four eyes: approved by another person than the one who made the plan', 403 );
        $items = array_column( $s['items'], null, 'id' );
        $errors = array();
        foreach( array_merge( $approve, $clear ) as $id )
            if( !isset( $items[$id] ) )
                $errors[substr( $id, 0, 80 )] = 'not an item of this review';
        foreach( array_intersect( $approve, $clear ) as $id )
            $errors[substr( $id, 0, 80 )] = 'approve and clear at once';
        foreach( $approve as $id )
            if( isset( $items[$id] ) && $items[$id]['locked'] !== null )
                $errors[$id] = 'can not be approved: ' . $items[$id]['locked'];
        if( count( $errors ) > 0 )
            throw new ViewerFieldException( 'the approvals have errors', $errors );
        $approvals = array();
        foreach( $s['items'] as $it )
            if( $it['approved'] !== null )
                $approvals[$it['id']] = $it['approved'];
        // take back: with everything that needs it
        $dependents = array();
        foreach( $s['items'] as $it )
            foreach( $it['needs'] as $n )
                $dependents[$n][] = $it['id'];
        $todo = $clear;
        while( count( $todo ) > 0 )
        {
            $id = array_pop( $todo );
            if( !isset( $approvals[$id] ) && !in_array( $id, $clear, TRUE ) )
                continue;
            unset( $approvals[$id] );
            foreach( $dependents[$id] ?? array() as $d )
                if( isset( $approvals[$d] ) )
                    $todo[] = $d;
        }
        // approve: with everything it needs (none of them is locked - reviewState locks what needs a locked one)
        $todo = $approve;
        while( count( $todo ) > 0 )
        {
            $id = array_pop( $todo );
            if( isset( $approvals[$id] ) )
                continue;
            $approvals[$id] = array( 'by' => $user['name'], 'at' => time() );
            foreach( $items[$id]['needs'] as $n )
                $todo[] = $n;
        }
        $this->pluginBlockStore( $user, $p, $key, $pg, $b, $stored, array( 'jid' => $s['plan']['jid'], 'hash' => $s['hash'], 'approvals' => $approvals ) );
        $stored = $this->pluginPageStored( $p, $key, $pg );
        $saved = array_map( function( $x ) { return $x['values']; }, $stored );
        return $this->reviewBlockPublic( $p, $b, $stored[$b['name']], new ViewerPluginPage( $saved, $this->pluginReader( $p, $pg, $saved ) ) );
    }

    /**
     * a run type with 'approval' that names a review block: refused unless at least one item of the newest result is
     * approved. Then the approval as a file of its own (plugin-pages/<page>/approved/<32 hex>.json: the run of the
     * result, the sha256 of the reviewed file, the approved items, who approved which when) - what the run gets with
     * ViewerPluginRun::approved(); a later change of the approvals does not change what a queued run sends.
     * @return array path (%PROJECT%/…), name (of the file), jid (the run whose result was approved)
     */
    private function reviewGate( array $p, array $plugin ): array
    {
        $key = $plugin['approval']['page'];
        $pg = $this->pluginPage( $key );
        $b = $pg['blocks'][$plugin['approval']['block']];
        $stored = $this->pluginPageStored( $p, $key, $pg );
        $saved = array_map( function( $x ) { return $x['values']; }, $stored );
        $s = $this->reviewState( $p, $b, $stored[$b['name']], new ViewerPluginPage( $saved, $this->pluginReader( $p, $pg, $saved ) ) );
        if( $s['plan'] === null || $s['error'] !== null )
            throw new ViewerException( $s['error'] ?? 'nothing is approved: there is no result to review yet (' . $b['title'] . ')', 409 );
        $approvals = array();
        foreach( $s['items'] as $it )
            if( $it['approved'] !== null )
                $approvals[$it['id']] = $it['approved'];
        if( count( $approvals ) === 0 )
            throw new ViewerException( 'nothing is approved: tick what may be sent and save the approvals first (' . $b['title'] . ')', 409 );
        ksort( $approvals );
        $doc = array( 'schema' => 'pan-os-php-viewer-review-approval', 'version' => 1, 'page' => $key, 'block' => $b['name'],
            'run' => array( 'jid' => $s['plan']['jid'], 'type' => $b['run'], 'by' => $s['plan']['by'], 'finished' => $s['plan']['finished'] ),
            'file' => $b['file'], 'sha256' => $s['hash'], 'items' => array_keys( $approvals ), 'approvals' => $approvals );
        $json = json_encode( $doc, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n";
        $dir = $this->pluginPageDir( $p, $key ) . '/approved';
        if( !is_dir( $dir ) )
            mkdir( $dir, 0700, TRUE );
        $name = substr( hash( 'sha256', $json ), 0, 32 ) . '.json';
        if( !is_file( $dir . '/' . $name ) )
        {
            file_put_contents( $dir . '/' . $name . '.tmp', $json );
            @chmod( $dir . '/' . $name . '.tmp', 0600 );
            rename( $dir . '/' . $name . '.tmp', $dir . '/' . $name );
        }
        return array( 'path' => '%PROJECT%/plugin-pages/' . $key . '/approved/' . $name, 'name' => $name, 'jid' => $s['plan']['jid'] );
    }

    /**
     * a run type with 'approval': refused unless every area of the newest plan is approved; then a copy of exactly that
     * plan (plugin-pages/<page>/approved/<sha256>.json) for the run - %PROJECT%/… of ViewerPluginRun::approved()
     */
    private function approvalGate( array $p, array $plugin ): string
    {
        $key = $plugin['approval']['page'];
        $pg = $this->pluginPage( $key );
        $b = $pg['blocks'][$plugin['approval']['block']];
        $stored = $this->pluginPageStored( $p, $key, $pg );
        $saved = array_map( function( $x ) { return $x['values']; }, $stored );
        $s = $this->approvalState( $p, $b, $stored[$b['name']], new ViewerPluginPage( $saved, $this->pluginReader( $p, $pg, $saved ) ) );
        if( !$s['complete'] )
            throw new ViewerException( 'not approved: every area of the newest plan (' . $b['title'] . ') must be approved first', 409 );
        $dir = $this->pluginPageDir( $p, $key ) . '/approved';
        if( !is_dir( $dir ) )
            mkdir( $dir, 0700, TRUE );
        $name = substr( $s['hash'], 0, 32 ) . '.json';
        if( !is_file( $dir . '/' . $name ) )
        {
            copy( $s['file'], $dir . '/' . $name . '.tmp' );
            @chmod( $dir . '/' . $name . '.tmp', 0600 );
            rename( $dir . '/' . $name . '.tmp', $dir . '/' . $name );
        }
        return '%PROJECT%/plugin-pages/' . $key . '/approved/' . $name;
    }

    /** a block for the page: description (without the callables), stored values, defaults of the plug-in */
    private function pluginBlockPublic( array $b, array $stored, ViewerPluginPage $view, ?array $p = null ): array
    {
        if( $b['kind'] === 'approval' )
            return $this->approvalBlockPublic( $p, $b, $stored, $view );
        if( $b['kind'] === 'review' )
            return $this->reviewBlockPublic( $p, $b, $stored, $view );
        if( $b['kind'] === 'table' )
            return $this->tableBlockPublic( $b, $stored, $view );
        if( $b['kind'] === 'matrix' )
            return $this->matrixBlockPublic( $p, $b, $view );
        $defaults = array();
        $error = null;
        if( $b['defaults'] !== null )
        {
            try
            {
                foreach( (array)( $b['defaults'] )( $view ) as $name => $d )
                {
                    if( !isset( $b['fields'][$name] ) )
                        continue;
                    $d = is_array( $d ) && ( array_key_exists( 'value', $d ) || array_key_exists( 'hint', $d ) ) ? $d : array( 'value' => $d );
                    $value = $d['value'] ?? null;
                    $hint = isset( $d['hint'] ) && is_scalar( $d['hint'] ) ? substr( (string)$d['hint'], 0, 300 ) : null;
                    $defaults[$name] = array( 'value' => is_scalar( $value ) || ( is_array( $value ) && count( array_filter( $value, 'is_scalar' ) ) === count( $value ) ) ? $value : null,
                        'hint' => $hint );
                }
            }
            catch( Throwable $e )
            {
                $error = 'defaults of the plug-in: ' . substr( $e->getMessage(), 0, 300 );
            }
        }
        $fields = array_values( $b['fields'] );
        // the choices of a field "file" (the files of the project of its kind) and "images" (the images of the installation)
        foreach( $fields as $i => $f )
        {
            // a select whose options come with the page (the callable is never sent)
            if( isset( $f['optionsOf'] ) )
            {
                unset( $fields[$i]['optionsOf'] );
                try
                {
                    $fields[$i]['options'] = (object)ViewerPlugins::pageOptions( $f, $view );
                }
                catch( Throwable $e )
                {
                    $fields[$i]['options'] = (object)array();
                    $error = 'options of ' . $f['name'] . ': ' . substr( $e->getMessage(), 0, 300 );
                }
            }
            if( $f['type'] === 'file' && $p !== null )
            {
                // the files of its kind, the newest first; with the time of the upload (two files can have one name)
                $fields[$i]['options'] = array();
                $fields[$i]['times'] = array();
                foreach( $this->pluginProjectData( $p, 'files' ) as $x )
                    if( $x['kind'] === $f['kind'] )
                    {
                        $fields[$i]['options'][$x['fid']] = $x['name'];
                        $fields[$i]['times'][$x['fid']] = $x['created'];
                    }
                $fields[$i]['options'] = (object)$fields[$i]['options'];
                $fields[$i]['times'] = (object)$fields[$i]['times'];
            }
            if( $f['type'] === 'images' )
            {
                $fields[$i]['options'] = array( ViewerPlugins::IMAGE_VIEWER => 'the image of the viewer' . ( PH::frameworkRelease()[0] !== null ? ' (' . PH::frameworkRelease()[0] . ')' : '' ) );
                foreach( $this->runImages() as $n )
                    $fields[$i]['options'][$n] = $n;
            }
        }
        return array( 'name' => $b['name'], 'kind' => $b['kind'], 'title' => $b['title'], 'text' => $b['text'], 'fields' => $fields,
            'values' => (object)$stored['values'], 'saved_by' => $stored['saved_by'], 'saved_at' => $stored['saved_at'], 'defaults' => (object)$defaults,
            'folded' => !empty( $b['folded'] ), 'presets' => !empty( $b['presets'] ), 'error' => $error );
    }

    /** GET …/projects/<pid>/pages/<plugin>-<page>: the blocks with their stored values and the defaults of the plug-in */
    public function pluginPageGet( array $user, $pid, $key ): array
    {
        $p = $this->projectGet( $user, $pid, 'read' );
        self::needUnlimited( $p, 'pages of plug-ins' );
        $pg = $this->pluginPage( $key );
        self::pageForProject( $p, $pg );
        $stored = $this->pluginPageStored( $p, $key, $pg );
        $saved = array_map( function( $s ) { return $s['values']; }, $stored );
        $view = new ViewerPluginPage( $saved, $this->pluginReader( $p, $pg, $saved ) );
        $blocks = array();
        foreach( $pg['blocks'] as $name => $b )
            $blocks[] = $b['kind'] === 'report' ? $this->pluginReportPublic( $user, $p, $pg, $b, $view, array() ) : $this->pluginBlockPublic( $b, $stored[$name], $view, $p );
        return array( 'key' => $key, 'plugin' => $pg['plugin'], 'title' => $pg['title'], 'text' => $pg['text'], 'blocks' => $blocks,
            'write' => in_array( $p['role'], array( 'owner', 'write' ), TRUE ) );
    }

    /**
     * PUT …/projects/<pid>/pages/<plugin>-<page>/blocks/<block> {values}: every field checked by its type, then by the
     * check of the plug-in; stored with the project (the audit log gets the route, not the values)
     */
    public function pluginPageSave( array $user, $pid, $key, $block, array $in ): array
    {
        $p = $this->projectGet( $user, $pid, 'write' );
        self::needUnlimited( $p, 'pages of plug-ins' );
        $pg = $this->pluginPage( $key );
        self::pageForProject( $p, $pg );
        $b = is_string( $block ) ? ( $pg['blocks'][$block] ?? null ) : null;
        if( $b === null )
            throw new ViewerException( 'not found', 404 );
        if( $b['kind'] === 'table' )
            return $this->tableSave( $user, $p, $key, $pg, $b, $in );
        if( $b['kind'] === 'approval' )
            return $this->approvalSave( $user, $p, $key, $pg, $b, $in );
        if( $b['kind'] === 'review' )
            return $this->reviewSave( $user, $p, $key, $pg, $b, $in );
        if( $b['kind'] === 'matrix' || $b['kind'] === 'report' )
            throw new ViewerException( 'a ' . $b['kind'] . ' is read only', 405 );
        $raw = $in['values'] ?? null;
        if( !is_array( $raw ) )
            throw new ViewerException( 'values: an object field => value expected', 400 );
        $errors = array();
        foreach( array_keys( $raw ) as $k )
            if( !isset( $b['fields'][$k] ) )
                $errors[(string)$k] = 'not a field of this form';
        // a select whose options come with the page: checked against the options of now
        foreach( $b['fields'] as $name => $f )
            if( isset( $f['optionsOf'] ) )
                try
                {
                    $now = array_map( function( $s ) { return $s['values']; }, $this->pluginPageStored( $p, $key, $pg ) );
                    $b['fields'][$name]['options'] = ViewerPlugins::pageOptions( $f, new ViewerPluginPage( $now, $this->pluginReader( $p, $pg, $now ) ) );
                }
                catch( Throwable $e )
                {
                    $errors[$name] = 'options of the plug-in: ' . substr( $e->getMessage(), 0, 300 );
                }
        $values = array();
        foreach( $b['fields'] as $name => $f )
            try
            {
                if( isset( $errors[$name] ) )
                    continue;
                $values[$name] = ViewerPlugins::fieldValue( $f, $raw[$name] ?? null );
            }
            catch( Exception $e )
            {
                $errors[$name] = $e->getMessage();
            }
        foreach( $b['fields'] as $name => $f )
        {
            if( isset( $errors[$name] ) || ( $values[$name] ?? null ) === null )
                continue;
            if( $f['type'] === 'file' )
                try { $this->fileGet( $p, $values[$name], $f['kind'] ); }
                catch( ViewerException $e ) { $errors[$name] = 'not a ' . ( $f['kind'] === 'bp' ? 'BP JSON' : $f['kind'] ) . ' file of this project'; }
            if( $f['type'] === 'images' )
                foreach( $values[$name] as $n )
                    if( $n !== ViewerPlugins::IMAGE_VIEWER && !in_array( $n, $this->runImages(), TRUE ) )
                        $errors[$name] = 'not an image of this installation: ' . $n;
        }
        $stored = $this->pluginPageStored( $p, $key, $pg );
        if( count( $errors ) === 0 && $b['check'] !== null )
        {
            $saved = array_map( function( $s ) { return $s['values']; }, $stored );
            $saved[$block] = $values;
            try
            {
                foreach( (array)( $b['check'] )( $values, new ViewerPluginPage( $saved, $this->pluginReader( $p, $pg, $saved ) ) ) as $k => $msg )
                    if( is_string( $msg ) && $msg !== '' )
                        $errors[isset( $b['fields'][$k] ) ? $k : ''] = substr( $msg, 0, 300 );
            }
            catch( Throwable $e )
            {
                $errors[''] = 'check of the plug-in: ' . substr( $e->getMessage(), 0, 300 );
            }
        }
        if( count( $errors ) > 0 )
            throw new ViewerFieldException( 'the form has errors', $errors );
        return $this->pluginBlockStore( $user, $p, $key, $pg, $b, $stored, $values );
    }

    /** writes the values of a block and returns it as the page shows it */
    private function pluginBlockStore( array $user, array $p, string $key, array $pg, array $b, array $stored, array $values ): array
    {
        $dir = $this->pluginPageDir( $p, $key );
        if( !is_dir( $dir ) )
            mkdir( $dir, 0700, TRUE );
        $doc = array( 'values' => $values, 'saved_by' => $user['name'], 'saved_at' => time() );
        $tmp = $dir . '/' . $b['name'] . '.json.tmp';
        file_put_contents( $tmp, json_encode( $doc, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) );
        @chmod( $tmp, 0600 );
        rename( $tmp, $dir . '/' . $b['name'] . '.json' );
        $stored[$b['name']] = $doc;
        $saved = array_map( function( $s ) { return $s['values']; }, $stored );
        return $this->pluginBlockPublic( $b, $doc, new ViewerPluginPage( $saved, $this->pluginReader( $p, $pg, $saved ) ), $p );
    }

    /**
     * a table: {rows: {<key>: {<column>: value}}} - only editable columns of rows the plug-in gives; a value equal to
     * the one of the plug-in removes the change; rows not sent keep their changes. Errors: '<key>/<column>' => message.
     */
    private function tableSave( array $user, array $p, string $key, array $pg, array $b, array $in ): array
    {
        $raw = $in['rows'] ?? null;
        if( !is_array( $raw ) )
            throw new ViewerException( 'rows: an object key => {column: value} expected', 400 );
        $stored = $this->pluginPageStored( $p, $key, $pg );
        $saved = array_map( function( $s ) { return $s['values']; }, $stored );
        $view = new ViewerPluginPage( $saved, $this->pluginReader( $p, $pg, $saved ) );
        try
        {
            $source = $this->tableSource( $b, $view );
        }
        catch( Throwable $e )
        {
            throw new ViewerException( 'rows of the plug-in: ' . $e->getMessage(), 500 );
        }
        $changes = (array)$stored[$b['name']]['values'];
        foreach( array_keys( $changes ) as $k )
            if( !isset( $source[(string)$k] ) )
                unset( $changes[$k] );      // a row the plug-in does not give any more
        $errors = array();
        foreach( $raw as $k => $cols )
        {
            $k = (string)$k;
            if( !isset( $source[$k] ) )
            {
                $errors[$k] = 'not a row of this table';
                continue;
            }
            if( !is_array( $cols ) )
            {
                $errors[$k] = 'an object column => value expected';
                continue;
            }
            foreach( $cols as $col => $v )
            {
                $f = $b['fields'][$col] ?? null;
                if( $f === null || !$f['edit'] )
                {
                    $errors[$k . '/' . $col] = 'not an editable column';
                    continue;
                }
                try
                {
                    $v = ViewerPlugins::fieldValue( $f, $v );
                }
                catch( Exception $e )
                {
                    $errors[$k . '/' . $col] = $e->getMessage();
                    continue;
                }
                try
                {
                    $orig = ViewerPlugins::fieldValue( array( 'required' => FALSE ) + $f, $source[$k][$col] );
                }
                catch( Exception $e )
                {
                    $orig = $source[$k][$col];
                }
                if( $v === $orig )
                    unset( $changes[$k][$col] );
                else
                    $changes[$k][$col] = $v;
                if( isset( $changes[$k] ) && $changes[$k] === array() )
                    unset( $changes[$k] );
            }
        }
        // a row is stored with its changes only (a row without changes any more: not at all); a table with 'keep': with
        // the other columns of the row as well (the plug-in can give the row again from them)
        foreach( $changes as $k => $c )
        {
            $c = array_intersect_key( (array)$c, array_filter( $b['fields'], function( $f ) { return $f['edit']; } ) );
            if( $c === array() )
            {
                unset( $changes[$k] );
                continue;
            }
            if( !empty( $b['keep'] ) && isset( $source[(string)$k] ) )
                foreach( $b['fields'] as $col => $f )
                    if( !$f['edit'] && array_key_exists( $col, $source[(string)$k] ) && ( is_scalar( $source[(string)$k][$col] ) || $source[(string)$k][$col] === null ) )
                        $c[$col] = $source[(string)$k][$col];
            $changes[$k] = $c;
        }
        if( count( $errors ) === 0 && $b['check'] !== null )
        {
            $saved[$b['name']] = $changes;
            try
            {
                foreach( (array)( $b['check'] )( self::tableMerge( $b, $source, $changes ), new ViewerPluginPage( $saved, $this->pluginReader( $p, $pg, $saved ) ) ) as $k => $msg )
                {
                    if( is_array( $msg ) )
                    {
                        foreach( $msg as $col => $m )
                            if( is_string( $m ) && $m !== '' )
                                $errors[$k . ( isset( $b['fields'][$col] ) ? '/' . $col : '' )] = substr( $m, 0, 300 );
                    }
                    elseif( is_string( $msg ) && $msg !== '' )
                        $errors[isset( $source[(string)$k] ) ? (string)$k : ''] = substr( $msg, 0, 300 );
                }
            }
            catch( Throwable $e )
            {
                $errors[''] = 'check of the plug-in: ' . substr( $e->getMessage(), 0, 300 );
            }
        }
        if( count( $errors ) > 0 )
            throw new ViewerFieldException( 'the table has errors', $errors );
        return $this->pluginBlockStore( $user, $p, $key, $pg, $b, $stored, $changes );
    }
}
