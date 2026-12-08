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
 * the tab "PANW data" - public data of Palo Alto Networks (PanwData of pan-os-php: release notes, …), the same for
 * every user. Read: every user. A live source (Threat Vault): every query asks Palo Alto Networks with the user's own
 * key (named entry of My API keys, never sent to the browser) - from this process, with the network rules of the user. Update (a run of the project of the installation: type=panw-data update, network for
 * runs, the hosts of the source on the allow list), upload (a zip of type=panw-data pack - without internet), back to
 * the data shipped with pan-os-php: administrators.
 * Where: <data>/central/panw-data/<source>; nothing there: the data of the image (lib/resources/panw-data).
 */
trait ViewerAppPanwData
{
    const PANW_UPLOAD_MAX = 104857600;
    /** an export of all sources (pictures of the hardware): the upload limit of the viewer decides as well (PANOSPHP_VIEWER_MAX_UPLOAD_MB) */
    const PANW_IMPORT_MAX = 1073741824;

    private function panwLoad(): void
    {
        if( !class_exists( 'PanwData' ) )
            require_once $this->repoDir . '/lib/misc-classes/PanwData.php';
    }

    private function panwCentral(): string
    {
        return $this->dataDir . '/central/panw-data';
    }

    /** the cache a source is read from: the installation's, else the one of the image */
    private function panwRoot( string $id ): array
    {
        if( PanwData::meta( $this->panwCentral(), $id ) !== null )
            return array( 'root' => $this->panwCentral(), 'where' => 'installation' );
        return array( 'root' => PanwData::path(), 'where' => 'image' );
    }

    private function panwSource( $id ): PanwDataSource
    {
        $this->panwLoad();
        try
        {
            return PanwData::source( is_string( $id ) ? $id : '' );
        }
        catch( InvalidArgumentException $e )
        {
            throw new ViewerException( 'not found', 404 );
        }
    }

    /**
     * may this user update the data of PANW data (update run, upload, back to the image): an administrator, or a user an
     * administrator allows it (Account, Users: PANW data - apart from Update, the update of the viewer); never with an
     * API token
     */
    public function panwMayUpdate( array $user ): bool
    {
        if( isset( $user['token'] ) )
            return FALSE;
        if( !empty( $user['is_admin'] ) )
            return TRUE;
        $u = isset( $user['id'] ) ? $this->q( 'SELECT can_panw FROM users WHERE id = ?', array( $user['id'] ) )->fetch() : FALSE;
        return $u && !empty( $u['can_panw'] );
    }

    private function panwAdmin( array $user ): void
    {
        if( !$this->panwMayUpdate( $user ) )
            throw new ViewerException( 'only an administrator or a user allowed to update PANW data (Account, Users: PANW data) - not with an API token', 403 );
    }

    /**
     * POST panw-data/runs {full}: "Update all" - an update run of every source with a local copy (live sources have none).
     * A source already queued / running, or whose host is not allowed, is skipped and named. @return queued (source, jid),
     * skipped (source, why)
     */
    public function panwUpdateAll( array $user, array $in ): array
    {
        $runUser = $this->panwRunUser( $user );
        $this->panwLoad();
        $this->systemProject( $runUser );
        $queued = array();
        $skipped = array();
        foreach( PanwData::sources() as $id => $s )
        {
            if( $s->mode() !== 'cache' )
                continue;
            try
            {
                $j = $this->jobCreate( $runUser, self::SYSTEM_PID, null, 'panw-data', array( 'source' => $id, 'full' => !empty( $in['full'] ) ) );
                $queued[] = array( 'source' => $id, 'title' => $s->title(), 'jid' => $j['jid'] ?? null );
            }
            catch( ViewerException $e )
            {
                $skipped[] = array( 'source' => $id, 'title' => $s->title(), 'why' => $e->getMessage() );
            }
        }
        return array( 'queued' => $queued, 'skipped' => $skipped );
    }

    /**
     * the update of PANW data is a run of the project of the installation, which only administrators open: a user allowed
     * to update starts it (and sees its runs) as the installation - for PANW data runs only. @return the user for that
     */
    public function panwRunUser( array $user ): array
    {
        $this->panwAdmin( $user );
        return array( 'is_admin' => 1 ) + $user;
    }

    /** GET panw-data: every source with the state of its data; administrators: the last runs, the hosts and their network state */
    public function panwList( array $user ): array
    {
        $this->panwLoad();
        $admin = $this->panwMayUpdate( $user );
        $runs = array();
        if( $admin && $this->q( 'SELECT 1 FROM projects WHERE pid = ?', array( self::SYSTEM_PID ) )->fetch() )
            foreach( $this->jobList( $this->panwRunUser( $user ), self::SYSTEM_PID ) as $r )
                if( ( $r['type'] ?? '' ) === 'panw-data' )
                    $runs[] = $r;
        $out = array();
        foreach( PanwData::sources() as $id => $s )
        {
            if( $s->mode() === 'live' )
            {
                $hosts = array();
                foreach( $s->hosts() as $h )
                    $hosts[] = array( 'host' => $h, 'refused' => $this->networkRefusal( 'panos', $h, $user ) );
                $out[] = array( 'id' => $id, 'title' => $s->title(), 'group' => $s->group(), 'label' => $s->label(), 'description' => $s->description(),
                    'columns' => $s->columns(), 'filters' => $s->filters(), 'facets' => $s->facets(), 'live' => TRUE, 'key' => $s->keyName(), 'key_ok' => !isset( $user['token'] ) && $this->panwKey( $user, $s ) !== null, 'hosts' => $hosts,
                    // the support portal: shown from the copy of the user (synced), not asked on every query
                    'store' => isset( self::PANW_SUPPORT[$id] ) );
                continue;
            }
            $where = $this->panwRoot( $id );
            $meta = PanwData::meta( $where['root'], $id );
            $src = array( 'id' => $id, 'title' => $s->title(), 'group' => $s->group(), 'label' => $s->label(), 'description' => $s->description(),
                'columns' => $s->columns(), 'filters' => $s->filters(), 'facets' => $s->facets(), 'layout' => $s->layout(),
                // a calculator (e.g. the credits estimators): its fields as data, the choices from the data
                'calc' => $meta === null || $s->calcForm( null ) === array() ? null : $s->calcForm( $where['root'] . '/' . $id ),
                'where' => $meta === null ? null : $where['where'], 'meta' => $meta === null ? null : array_intersect_key( $meta,
                    array_flip( array( 'updated', 'origin', 'by', 'installed', 'releases', 'issues', 'rows', 'warnings', 'versions', 'families', 'pictures' ) ) ) );
            if( $admin )
            {
                // the lists of the installation decide (the data is the installation's, not a user's)
                $src['hosts'] = array();
                foreach( $s->hosts() as $h )
                    $src['hosts'][] = array( 'host' => $h, 'refused' => $this->networkRefusal( 'panos', $h ) );
                $src['runs'] = array_values( array_slice( array_filter( $runs, function( $r ) use ( $id ) { return in_array( 'x-panw-source=' . $id, (array)$r['args'], TRUE ); } ), 0, 3 ) );
            }
            $out[] = $src;
        }
        // admin: may update (administrator or user allowed to update); is_admin: may open the run.log of a run
        return array( 'sources' => $out, 'admin' => $admin, 'is_admin' => !empty( $user['is_admin'] ) && !isset( $user['token'] ), 'pid' => self::SYSTEM_PID );
    }

    /**
     * for a page of a plug-in: the rows of a source of PANW data as the tab shows them (PanwData::table: columns, rows,
     * total, meta, choices), at most 500 from $offset; null: no such source, a live source (it asks the internet) or no
     * data. Read only - the data of the installation, else the one of the image.
     */
    private function pagePanwData( $id, $filter, $offset = 0 ): ?array
    {
        try
        {
            $s = $this->panwSource( $id );
        }
        catch( ViewerException $e )
        {
            return null;
        }
        if( $s->mode() === 'live' )
            return null;
        $f = array();
        foreach( $s->filters() as $k => $x )
            if( is_array( $filter ) && isset( $filter[$k] ) && is_string( $filter[$k] ) && $filter[$k] !== '' )
                $f[$k] = mb_substr( $filter[$k], 0, ( $x['kind'] ?? '' ) === 'multi' ? 2000 : 200 );
        $where = $this->panwRoot( $s->id() );
        $t = PanwData::table( $where['root'], $s->id(), $f, is_int( $offset ) && $offset > 0 ? $offset : 0, 500, function( string $other ): ?string {
            $w = $this->panwRoot( $other );
            return PanwData::meta( $w['root'], $other ) !== null ? $w['root'] . '/' . $other : null;
        } );
        return $t['meta'] === null ? null : $t;
    }

    /** GET panw-data/<source>?<filter>=…&offset=&limit= - the rows */
    public function panwTable( array $user, $id, array $q ): array
    {
        $s = $this->panwSource( $id );
        if( isset( self::PANW_SUPPORT[$s->id()] ) )
            return $this->panwSupportTable( $user, $s, $q );
        if( $s->mode() === 'live' )
            return $this->panwLive( $user, $s, $q );
        $filter = array();
        foreach( $s->filters() as $k => $f )
            if( isset( $q[$k] ) && is_string( $q[$k] ) && $q[$k] !== '' )
                $filter[$k] = mb_substr( $q[$k], 0, ( $f['kind'] ?? '' ) === 'multi' ? 2000 : 200 );
        $offset = isset( $q['offset'] ) && is_string( $q['offset'] ) && ctype_digit( $q['offset'] ) ? (int)$q['offset'] : 0;
        $limit = isset( $q['limit'] ) && is_string( $q['limit'] ) && ctype_digit( $q['limit'] ) ? (int)$q['limit'] : 100;
        $where = $this->panwRoot( $s->id() );
        // a source that shows the data of others (the comparison: hardware, vm-series) reads each where it is
        $t = PanwData::table( $where['root'], $s->id(), $filter, $offset, min( 500, max( 1, $limit ) ), function( string $other ): ?string {
            $w = $this->panwRoot( $other );
            return PanwData::meta( $w['root'], $other ) !== null ? $w['root'] . '/' . $other : null;
        } );
        $t['where'] = $t['meta'] === null ? null : $where['where'];
        return $t;
    }

    /**
     * POST panw-data/<source>/calc {input: {field: value}} - the calculator of a source (PanwData::calculate, the same as
     * type=panw-data source=<id> calc): rows, summary, warnings. Every user; the data of the installation, else of the image.
     */
    public function panwCalc( array $user, $id, array $in ): array
    {
        $s = $this->panwSource( $id );
        if( $s->mode() === 'live' || $s->calcForm( null ) === array() )
            throw new ViewerException( 'PANW data ' . $s->id() . ': no calculator', 400 );
        $input = $in['input'] ?? array();
        if( !is_array( $input ) || count( $input ) > 50 )
            throw new ViewerException( 'input: an object of the fields of the calculator', 400 );
        foreach( $input as $k => $v )
            if( !is_string( $k ) || !( is_scalar( $v ) || $v === null || ( is_array( $v ) && count( $v ) <= 500 ) ) || ( is_string( $v ) && strlen( $v ) > 2000 ) )
                throw new ViewerException( 'input: ' . ( is_string( $k ) ? $k : 'a field' ) . ' - a value, a list or a map of counts', 400 );
        $where = $this->panwRoot( $s->id() );
        try
        {
            $t = PanwData::calculate( $where['root'], $s->id(), $input );
        }
        catch( InvalidArgumentException $e )
        {
            throw new ViewerException( $e->getMessage(), 400 );
        }
        unset( $t['meta'] );
        $t['where'] = $where['where'];
        return $t;
    }

    /** an export of a table has at most this many rows */
    const PANW_EXPORT_MAX = 10000;

    /**
     * GET panw-data/<source>/export?format=csv|json&<filter>=… - every row of the query (the same filters as the
     * table; a live source asked with the user's own sign-in / key), as CSV (PanwData::csv) or JSON: array( name, type,
     * body ). The same rows as the table and the command line (csv-out= / json-out=).
     */
    public function panwTableExport( array $user, $id, array $q ): array
    {
        $format = ( $q['format'] ?? 'csv' ) === 'json' ? 'json' : 'csv';
        $all = null;
        for( $offset = 0; $offset < self::PANW_EXPORT_MAX; $offset += 500 )
        {
            $t = $this->panwTable( $user, $id, array( 'offset' => (string)$offset, 'limit' => '500' ) + array_diff_key( $q, array( 'offset' => 1, 'limit' => 1, 'format' => 1 ) ) );
            if( $all === null )
                $all = $t;
            else
                $all['rows'] = array_merge( $all['rows'], $t['rows'] );
            if( count( $t['rows'] ) < 500 || count( $all['rows'] ) >= (int)$t['total'] )
                break;
        }
        $all['offset'] = 0;
        $all['rows'] = array_slice( $all['rows'], 0, self::PANW_EXPORT_MAX );
        $name = preg_replace( '/[^a-z0-9-]/', '', (string)$id ) . '-' . gmdate( 'Y-m-d-His' ) . 'Z.' . $format;
        if( $format === 'json' )
            return array( 'name' => $name, 'type' => 'application/json', 'body' => json_encode( array( 'source' => $id, 'exported' => time(), 'columns' => $all['columns'],
                'total' => $all['total'], 'rows' => $all['rows'] ), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n" );
        return array( 'name' => $name, 'type' => 'text/csv; charset=utf-8', 'body' => PanwData::csv( $all ) );
    }

    /**
     * GET panw-data/<source>/images/<name> - a picture of the cache (png / jpg / gif, checked by its bytes): array( path, mime );
     * every user (the data is the same for everybody)
     */
    public function panwImage( array $user, $id, $name ): array
    {
        $s = $this->panwSource( $id );
        if( $s->mode() !== 'cache' || !is_string( $name ) )
            throw new ViewerException( 'not found', 404 );
        $img = PanwData::image( $this->panwRoot( $s->id() )['root'], $s->id(), $name );
        if( $img === null )
            throw new ViewerException( 'not found', 404 );
        return $img;
    }

    /** the user's API key of a live source (named entry of My API keys), null: none / can not be read */
    private function panwKey( array $user, PanwDataSource $s ): ?string
    {
        $k = $this->q( "SELECT secret FROM user_keys WHERE user_id = ? AND kind = 'named' AND lower(target) = ?", array( $user['id'], (string)$s->keyName() ) )->fetch();
        if( !$k )
            return null;
        $secret = $this->unseal( $k['secret'] );
        return $secret === null || $secret === '' ? null : $secret;
    }

    /** a query of a live source with the user's own key (no API token: the key is personal) */
    private function panwLive( array $user, PanwDataSource $s, array $q ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( $s->title() . ' is asked with your own key - not with an API token', 403 );
        foreach( $s->hosts() as $h )
            if( ( $why = $this->networkRefusal( 'panos', $h, $user ) ) !== null )
                throw new ViewerException( $why, 403 );
        $key = $this->panwKey( $user, $s );
        if( $key === null )
            throw new ViewerException( $s->keyName() === self::SSO_SESSION ? $s->title() . ': sign in first - Account, Palo Alto Networks sign-in'
                : $s->title() . ': your API key is missing - Account, My API keys: named entry ' . $s->keyName(), 400 );
        $in = array();
        foreach( array_keys( $s->filters() ) as $k )
            if( isset( $q[$k] ) && is_string( $q[$k] ) )
                $in[$k] = mb_substr( $q[$k], 0, 300 );
        $offset = isset( $q['offset'] ) && is_string( $q['offset'] ) && ctype_digit( $q['offset'] ) ? (int)$q['offset'] : 0;
        $limit = isset( $q['limit'] ) && is_string( $q['limit'] ) && ctype_digit( $q['limit'] ) ? (int)$q['limit'] : 100;
        // troubleshooting: the requests of the query (PanwSso::$trace - no secrets, no values), kept for the user; also when the
        // query ends with an error or PHP stops (time limit, fatal error)
        PanwData::source( 'threat-vault-web' );   // PanwSso (also for the sources with an API key: nothing noted there)
        PanwSso::$trace = array();
        $t0 = microtime( TRUE );
        $done = FALSE;
        register_shutdown_function( function() use ( &$done, $user, $s, $in, $t0 ) {
            if( $done )
                return;
            $e = error_get_last();
            $this->panwTraceSave( $user, $s, $in, $t0, 'stopped: ' . ( is_array( $e ) ? $e['message'] . ' (' . basename( (string)$e['file'] ) . ':' . $e['line'] . ')' : 'no answer' ) );
        } );
        try
        {
            $t = PanwData::live( $s->id(), $in, $key, null, $offset, min( 500, max( 1, $limit ) ) );
        }
        catch( InvalidArgumentException $e )
        {
            $done = TRUE;
            $this->panwTraceSave( $user, $s, $in, $t0, 'error: ' . $e->getMessage() );
            throw new ViewerException( $e->getMessage(), 400 );
        }
        catch( Throwable $e )
        {
            $done = TRUE;
            $this->panwTraceSave( $user, $s, $in, $t0, 'error: ' . $e->getMessage() . ( $e instanceof RuntimeException ? '' : ' (' . get_class( $e ) . ', ' . basename( $e->getFile() ) . ':' . $e->getLine() . ')' ) );
            throw new ViewerException( $e->getMessage(), 502 );
        }
        $done = TRUE;
        $this->panwTraceSave( $user, $s, $in, $t0, 'ok: ' . count( $t['rows'] ) . ' of ' . $t['total'] . ' rows' );
        // the key changed by the query (the session of the sign-in: new cookies) - kept, never shown
        if( isset( $t['key'] ) && is_string( $t['key'] ) && $t['key'] !== '' )
            $this->keyStore( $user, 'named', (string)$s->keyName(), null, 'Palo Alto Networks sign-in (session)', $t['key'] );
        unset( $t['key'] );
        $t['live'] = TRUE;
        return $t;
    }

    // ------------------------------------------------------------------ the support portal: the copy of each user

    /** the sources of the support portal shown from the copy of the user: source => part of the copy */
    const PANW_SUPPORT = array( 'support-accounts' => 'accounts', 'support-assets' => 'assets', 'support-members' => 'members', 'support-devices' => 'devices' );
    /** the files of the Updates page downloaded into the installation: <data>/panw-downloads/<software|content>/<file> (+ .json) */
    const PANW_DOWNLOADS = 'panw-downloads';
    /** the host of the files of the Updates page */
    const PANW_DOWNLOAD_HOST = 'downloads.paloaltonetworks.com';
    /** the automatic sync of a CSP account (when the user turned it on): this long after the last one */
    const PANW_SUPPORT_EVERY = 86400;

    /** the copy of the support portal of a user (PanwSupportStore), encrypted with the key of the installation */
    private function panwSupportStore( array $user ): PanwSupportStore
    {
        $this->panwSupportLoad();
        return new PanwSupportStore( $this->dataDir . '/support-portal/' . (int)$user['id'],
            function( string $plain ): string { return $this->seal( $plain ); },
            function( string $sealed ): ?string { return $this->unseal( $sealed ); } );
    }

    /** the classes of the support portal: PanwData, PanwSso, the sources, PanwSupportStore */
    private function panwSupportLoad(): void
    {
        $this->panwLoad();
        PanwData::source( 'threat-vault-web' );
        PanwData::source( 'support-assets' );
        PanwData::source( 'support-updates' );
        if( !class_exists( 'PanwSupportStore', FALSE ) )
            require_once $this->repoDir . '/lib/misc-classes/panw-data/PanwSupportStore.php';
    }

    /** the support portal is personal: never with an API token */
    private function panwSupportUser( array $user ): void
    {
        $this->panwSupportLoad();
        if( isset( $user['token'] ) )
            throw new ViewerException( 'the copy of the support portal is personal - not with an API token', 403 );
    }

    /** GET panw-data/support-<part>?csp=&serial=&q=&offset=&limit= - the rows of the copy (fast, no portal) */
    private function panwSupportTable( array $user, PanwDataSource $s, array $q ): array
    {
        $this->panwSupportUser( $user );
        $csp = is_string( $q['csp'] ?? null ) ? trim( $q['csp'] ) : '';
        if( $csp !== '' && !preg_match( '/^[0-9]{1,15}$/', $csp ) )
            throw new ViewerException( 'csp: the number of a CSP account', 400 );
        $offset = isset( $q['offset'] ) && is_string( $q['offset'] ) && ctype_digit( $q['offset'] ) ? (int)$q['offset'] : 0;
        $limit = isset( $q['limit'] ) && is_string( $q['limit'] ) && ctype_digit( $q['limit'] ) ? (int)$q['limit'] : 100;
        $t = $this->panwSupportStore( $user )->table( self::PANW_SUPPORT[$s->id()], $csp, array( 'serial' => is_string( $q['serial'] ?? null ) ? mb_substr( $q['serial'], 0, 64 ) : '',
            'q' => is_string( $q['q'] ?? null ) ? mb_substr( $q['q'], 0, 200 ) : '' ), $offset, min( 500, max( 1, $limit ) ) );
        $t['source'] = $s->id();
        $t['title'] = $s->title();
        $t['store'] = TRUE;
        $t['info'] = array( 'csp' => $t['csp'] );
        return $t;
    }

    /** the runs of the sync of the user (queued / running first, then the last ones): jid, csp, state, times, error */
    private function panwSupportRuns( array $user, int $max = 10 ): array
    {
        $out = array();
        if( !$this->q( 'SELECT 1 FROM projects WHERE pid = ?', array( self::SYSTEM_PID ) )->fetch() )
            return $out;
        foreach( $this->q( "SELECT j.jid, j.state, j.created, j.started, j.finished, j.error, j.args FROM jobs j JOIN projects p ON p.id = j.project_id WHERE p.pid = ? AND j.type = 'panw-support' AND j.user_id = ? ORDER BY j.id DESC LIMIT " . (int)$max,
            array( self::SYSTEM_PID, $user['id'] ) )->fetchAll() as $r )
        {
            $csp = '';
            foreach( (array)json_decode( $r['args'], TRUE ) as $a )
                if( is_string( $a ) && preg_match( '/^x-panws-csp=([0-9]*)$/', $a, $m ) )
                    $csp = $m[1];
            $file = '';
            foreach( (array)json_decode( $r['args'], TRUE ) as $a )
                if( is_string( $a ) && preg_match( '/^x-panws-download=(.+)$/', $a, $m ) )
                    $file = $m[1];
            $out[] = array( 'jid' => $r['jid'], 'csp' => $csp, 'what' => $file !== '' ? 'download' : 'sync', 'file' => $file !== '' ? $file : null,
                'full' => in_array( 'x-panws-full=yes', (array)json_decode( $r['args'], TRUE ), TRUE ), 'state' => $r['state'],
                'created' => (int)$r['created'], 'started' => $r['started'] !== null ? (int)$r['started'] : null, 'finished' => $r['finished'] !== null ? (int)$r['finished'] : null,
                'error' => $r['error'] );
        }
        return $out;
    }

    /** GET panw-data/support - the copy of the user: accounts, per CSP account its state (meta), the runs of the sync */
    public function panwSupportStatus( array $user ): array
    {
        $this->panwSupportUser( $user );
        $st = $this->panwSupportStore( $user );
        $acc = $st->accounts();
        $copies = array();
        foreach( $st->csps() as $c )
            $copies[$c] = $st->meta( $c );
        $hosts = array();
        foreach( array( PanwSso::SSO_HOST, 'support.paloaltonetworks.com' ) as $h )
            $hosts[] = array( 'host' => $h, 'refused' => $this->networkRefusal( 'panos', $h, $user ) );
        return array( 'accounts' => $acc['accounts'] ?? array(), 'accounts_at' => $acc['at'] ?? null, 'default' => $acc['default'] ?? '', 'copies' => (object)$copies,
            'runs' => $this->panwSupportRuns( $user ), 'signed_in' => $this->panwSecret( $user, self::SSO_SESSION ) !== null, 'hosts' => $hosts,
            'every' => self::PANW_SUPPORT_EVERY );
    }

    /**
     * POST panw-data/support/sync {csp, full} - a run of the sync (job runner, project of the installation) for the user:
     * the copy of the CSP account ('' : the default account) from the portal, with the user's sign-in
     */
    public function panwSupportSync( array $user, array $in ): array
    {
        $this->panwSupportUser( $user );
        $csp = is_string( $in['csp'] ?? null ) ? trim( $in['csp'] ) : '';
        if( $csp !== '' && !preg_match( '/^[0-9]{1,15}$/', $csp ) )
            throw new ViewerException( 'csp: the number of a CSP account', 400 );
        return $this->jobCreate( $this->panwSupportRunUser( $user ), self::SYSTEM_PID, null, 'panw-support', array( 'csp' => $csp, 'full' => !empty( $in['full'] ) ) );
    }

    /**
     * a run of the sync is a run of the project of the installation for every user (not only administrators): it reads only
     * the user's own copy with the user's own sign-in (user_id of the run: the user himself)
     */
    private function panwSupportRunUser( array $user ): array
    {
        $this->panwSupportUser( $user );
        $run = array( 'is_admin' => 1 ) + $user;
        $this->systemProject( $run );
        return $run;
    }

    /** the checks of a run of the sync (when it is queued and when it starts): signed in, the hosts allowed for the user */
    private function panwSupportCheck( array $user, bool $download = FALSE ): void
    {
        $this->panwSupportUser( $user );
        if( $this->panwSecret( $user, self::SSO_SESSION ) === null )
            throw new ViewerException( 'support portal: sign in first - Palo Alto Networks sign-in, Sign in for: Customer support portal', 400 );
        foreach( array_merge( array( PanwSso::SSO_HOST, 'support.paloaltonetworks.com' ), $download ? array( self::PANW_DOWNLOAD_HOST ) : array() ) as $h )
            if( ( $why = $this->networkRefusal( 'panos', $h, $user ) ) !== null )
                throw new ViewerException( $why, 403 );
    }

    /** jobCreate of a run of the sync: its arguments (no secret); the copy of the account into the run (to go on from it) */
    private function panwSupportJobArgs( array $user, array $p, array $in ): array
    {
        $csp = is_string( $in['csp'] ?? null ) ? trim( $in['csp'] ) : '';
        // a file of the Updates page into the installation (panwSupportDownload)
        if( isset( $in['download'] ) )
        {
            $this->panwSupportCheck( $user, TRUE );
            $d = $in['download'];
            if( $this->q( "SELECT 1 FROM jobs WHERE project_id = ? AND type = 'panw-support' AND state IN ('waiting', 'queued', 'running') AND args LIKE ?",
                array( $p['id'], '%"x-panws-download=' . $d['file'] . '"%' ) )->fetch() )
                throw new ViewerException( 'a download of ' . $d['file'] . ' is queued / running already', 409 );
            return array( 'x-panws-csp=' . $csp, 'x-panws-download=' . $d['file'], 'x-panws-kind=' . $d['kind'], 'x-panws-content=' . $d['content'] );
        }
        $this->panwSupportCheck( $user );
        if( $this->q( "SELECT 1 FROM jobs WHERE project_id = ? AND type = 'panw-support' AND user_id = ? AND state IN ('waiting', 'queued', 'running') AND args LIKE ? AND args NOT LIKE '%x-panws-download=%'",
            array( $p['id'], $user['id'], '%"x-panws-csp=' . $csp . '"%' ) )->fetch() )
            throw new ViewerException( 'a sync of this account is queued / running already', 409 );
        // a sync of a shared CSP account (or with a token): who started it (cspSync)
        $by = isset( $in['by'] ) && is_int( $in['by'] ) ? array( 'x-panws-by=' . $in['by'] . ( isset( $in['by_token'] ) && is_string( $in['by_token'] ) ? ':' . $in['by_token'] : '' ) ) : array();
        return array_merge( array( 'x-panws-csp=' . $csp ), !empty( $in['full'] ) ? array( 'x-panws-full=yes' ) : array(), $by );
    }

    /** the copy of the user into the run (plain, in .sensitive of the run - removed when the run ends) */
    private function panwSupportSeed( array $user, string $jobDir, string $csp ): void
    {
        $from = $this->panwSupportStore( $user );
        $to = new PanwSupportStore( $jobDir . '/.sensitive/support-store' );
        $to->copyFrom( $from, $csp );
    }

    /** the steps of a run of the sync: pan-os-php type=panw-data sync into the copy of the run; the key store: the session */
    private function panwSupportSteps( array $j, array $args, string $jobDir, callable $step ): array
    {
        $u = $this->userById( (int)$j['user_id'] );
        if( !$u )
            throw new ViewerException( 'the user of the run does not exist any more' );
        $download = null;
        foreach( $args as $a )
            if( preg_match( '/^x-panws-(download|kind|content)=(.+)$/', $a, $m ) )
                $download[$m[1]] = $m[2];
        $this->panwSupportCheck( $u, $download !== null );
        $session = $this->panwSecret( $u, self::SSO_SESSION );
        $old = umask( 0077 );
        $ok = file_put_contents( $jobDir . '/.panconfkeystore', self::keystoreLine( 'named', self::SSO_SESSION, null, (string)$session ) . "\n" ) !== FALSE;
        umask( $old );
        if( !$ok )
            throw new ViewerException( 'the key store of the run can not be written' );
        $csp = '';
        foreach( $args as $a )
            if( preg_match( '/^x-panws-csp=([0-9]*)$/', $a, $m ) )
                $csp = $m[1];
        if( $download !== null )
            return array( $step( 'panw-data', array_merge( array( 'source=support-updates', 'download', 'file=' . $download['download'], 'kind=' . ( $download['kind'] ?? 'software' ),
                'content=' . ( $download['content'] ?? '' ), 'outdir=%JOB%/download' ), $csp !== '' ? array( 'csp=' . $csp ) : array() ), TRUE ) );
        return array( $step( 'panw-data', array_merge( array( 'source=support-assets', 'sync', 'store=%JOB%/.sensitive/support-store' ), $csp !== '' ? array( 'csp=' . $csp ) : array(),
            in_array( 'x-panws-full=yes', $args, TRUE ) ? array( 'full' ) : array() ), TRUE ) );
    }

    /**
     * the end of a run of the sync: the session afterwards (its cookies) back to the user, the copy of the run into the copy
     * of the user (also of a run that stopped - what it has; the error into the state), the files of the run away
     */
    private function panwSupportFinish( array $j, string $dir, ?string $session ): void
    {
        $u = $this->userById( (int)$j['user_id'] );
        if( !$u )
        {
            self::rmTree( $dir . '/.sensitive' );
            return;
        }
        if( $session !== null && strpos( $session, 'sso1.' ) === 0 )
            $this->keyStore( $u, 'named', self::SSO_SESSION, null, 'Palo Alto Networks sign-in (session)', $session );
        // a download: the file into the installation (with what it is and who fetched it)
        $dl = array();
        foreach( (array)json_decode( $j['args'], TRUE ) as $a )
            if( is_string( $a ) && preg_match( '/^x-panws-(download|kind|content|csp)=(.*)$/', $a, $m ) )
                $dl[$m[1]] = $m[2];
        if( isset( $dl['download'] ) )
        {
            $f = $dir . '/download/' . basename( $dl['download'] );
            if( $j['state'] === 'done' && is_file( $f ) )
            {
                $folder = ( $dl['kind'] ?? '' ) === 'dynamic' ? 'content' : 'software';
                $to = $this->dataDir . '/' . self::PANW_DOWNLOADS . '/' . $folder;
                if( !is_dir( $to ) )
                    @mkdir( $to, 0750, TRUE );
                $sha = (string)hash_file( 'sha256', $f );
                if( @rename( $f, $to . '/' . basename( $f ) ) )
                    file_put_contents( $to . '/' . basename( $f ) . '.json', json_encode( array( 'file' => basename( $f ), 'kind' => $dl['kind'] ?? 'software',
                        'content' => $dl['content'] ?? '', 'sha256' => $sha, 'bytes' => (int)filesize( $to . '/' . basename( $f ) ), 'at' => time(), 'by' => (int)$u['id'],
                        'by_name' => $u['name'] ?? '', 'jid' => $j['jid'] ), JSON_UNESCAPED_SLASHES ) );
            }
            self::rmTree( $dir . '/download' );
            self::rmTree( $dir . '/.sensitive' );
            return;
        }
        $st = $this->panwSupportStore( $u );
        $from = new PanwSupportStore( $dir . '/.sensitive/support-store' );
        $csps = $from->csps();
        foreach( $csps as $c )
            $st->copyFrom( $from, $c );
        $log = is_file( $dir . '/run.log' ) ? (string)file_get_contents( $dir . '/run.log' ) : '';
        preg_match_all( '/^ - (.{1,200})$/m', $log, $lines );
        $tail = array_slice( $lines[1], -12 );
        $x = '';
        foreach( (array)json_decode( $j['args'], TRUE ) as $a )
            if( is_string( $a ) && preg_match( '/^x-panws-csp=([0-9]*)$/', $a, $m ) )
                $x = $m[1];
        foreach( count( $csps ) ? $csps : ( $x !== '' ? array( $x ) : array() ) as $c )
            $st->setMeta( $c, array( 'last_run' => $j['jid'], 'last_run_state' => $j['state'], 'last_run_at' => time(), 'log' => $tail )
                + ( $j['state'] !== 'done' ? array( 'state' => 'failed', 'error' => mb_substr( (string)( $j['error'] ?? 'the run failed' ) . ( count( $tail ) ? ' - ' . end( $tail ) : '' ), 0, 500 ) ) : array() ) );
        self::rmTree( $dir . '/.sensitive' );
    }

    /**
     * POST panw-data/support/licences {csp, serial} - the licence files of a device of the copy from the portal, now (kept
     * in the copy, sealed): what was fetched - names and dates, never the content
     */
    public function panwSupportLicences( array $user, array $in ): array
    {
        $this->panwSupportCheck( $user );
        $csp = is_string( $in['csp'] ?? null ) ? trim( $in['csp'] ) : '';
        $serial = is_string( $in['serial'] ?? null ) ? trim( $in['serial'] ) : '';
        if( !preg_match( '/^[0-9]{1,15}$/', $csp ) || !preg_match( '/^[A-Za-z0-9._-]{1,64}$/', $serial ) )
            throw new ViewerException( 'csp and serial of a device of the copy', 400 );
        $sso = new PanwSso( (string)$this->panwSecret( $user, self::SSO_SESSION ) );
        PanwSso::$trace = array();
        $t0 = microtime( TRUE );
        $s = PanwData::source( 'support-devices' );
        try
        {
            $l = $this->panwSupportStore( $user )->fetchLicences( $sso, $csp, $serial );
        }
        catch( InvalidArgumentException $e )
        {
            $this->panwTraceSave( $user, $s, array( 'csp' => $csp, 'licences' => 'one device' ), $t0, 'error: ' . $e->getMessage() );
            throw new ViewerException( $e->getMessage(), 400 );
        }
        catch( RuntimeException $e )
        {
            $this->panwTraceSave( $user, $s, array( 'csp' => $csp, 'licences' => 'one device' ), $t0, 'error: ' . $e->getMessage() );
            throw new ViewerException( $e->getMessage(), 502 );
        }
        finally
        {
            $this->keyStore( $user, 'named', self::SSO_SESSION, null, 'Palo Alto Networks sign-in (session)', $sso->session() );
        }
        $ok = count( array_filter( $l['files'], function( $f ) { return isset( $f['content'] ); } ) );
        $this->panwTraceSave( $user, $s, array( 'csp' => $csp, 'licences' => 'one device' ), $t0, 'ok: ' . $ok . ' licence files' );
        return array( 'serial' => $l['serial'], 'at' => $l['at'], 'files' => array_map( function( $f ) {
            return array( 'name' => $f['name'], 'until' => $f['until'], 'file' => $f['file'], 'error' => $f['error'] ?? null ); }, $l['files'] ) );
    }

    /** GET panw-data/support/licences?csp=&serial= - the licence files of a device from the copy as a zip (no portal) */
    public function panwSupportLicenceZip( array $user, array $q ): array
    {
        $this->panwSupportUser( $user );
        $csp = is_string( $q['csp'] ?? null ) ? trim( $q['csp'] ) : '';
        $serial = is_string( $q['serial'] ?? null ) ? trim( $q['serial'] ) : '';
        if( !preg_match( '/^[0-9]{1,15}$/', $csp ) || !preg_match( '/^[A-Za-z0-9._-]{1,64}$/', $serial ) )
            throw new ViewerException( 'csp and serial of a device of the copy', 400 );
        $zip = $this->panwSupportStore( $user )->licenceZip( $csp, $serial );
        if( $zip === null )
            throw new ViewerException( 'not found: no licence files of ' . $serial . ' in your copy - fetch them first', 404 );
        return array( 'name' => 'licences-' . $serial . '.zip', 'body' => $zip );
    }

    /**
     * GET panw-data/support/device?csp=&serial= - the device page: everything about one device of the copy (PanwDeviceOverview,
     * the same as type=panw-data source=support-devices device serial=) plus the projects of the user it is in: the
     * project linked by hand and the newest version of each project the user can read that names its serial (Panorama:
     * a managed device) or its device name as host name. No request to the portal.
     */
    public function panwSupportDevice( array $user, array $q ): array
    {
        $this->panwSupportUser( $user );
        $csp = is_string( $q['csp'] ?? null ) ? trim( $q['csp'] ) : '';
        $serial = is_string( $q['serial'] ?? null ) ? trim( $q['serial'] ) : '';
        if( !preg_match( '/^[0-9]{1,15}$/', $csp ) || !preg_match( '/^[A-Za-z0-9._-]{1,64}$/', $serial ) )
            throw new ViewerException( 'csp and serial of a device of the copy', 400 );
        $store = $this->panwSupportStore( $user );
        require_once $this->repoDir . '/lib/misc-classes/panw-data/PanwDeviceOverview.php';
        $dev = null;
        foreach( $store->devices( $csp ) as $sn => $r )
            if( strcasecmp( (string)$sn, $serial ) === 0 )
                $dev = $r;
        if( $dev === null )
            throw new ViewerException( 'not found: ' . $serial . ' is not in your copy of account ' . $csp . ' (Devices: Sync now)', 404 );
        $asset = null;
        foreach( $store->assets( $csp ) as $sn => $r )
            if( strcasecmp( (string)$sn, $serial ) === 0 )
                $asset = $r;
        $o = PanwDeviceOverview::build( $dev, function( string $other ): ?string {
            $w = $this->panwRoot( $other );
            return PanwData::meta( $w['root'], $other ) !== null ? $w['root'] . '/' . $other : null;
        }, $asset, $store->licences( $csp, (string)$dev['serial'] ), $store->deviceLive( $csp, (string)$dev['serial'] ) );
        // the projects: linked by hand, found in the newest version of every project the user can read
        $linked = null;
        if( ( $pid = $store->projectLink( $csp, (string)$dev['serial'] ) ) !== null )
        {
            try
            {
                $p = $this->projectGet( $user, $pid );
                $linked = array( 'pid' => $p['pid'], 'name' => $p['name'] );
            }
            catch( ViewerException $e )
            {
                $linked = array( 'pid' => $pid, 'name' => null, 'gone' => TRUE );
            }
        }
        // the user's API keys of firewalls / Panorama for the check of the serial (never the key); first those the linked
        // project used (its imports / device runs)
        $keys = $this->panwProjectKeys( $user, $linked !== null && empty( $linked['gone'] ) ? (string)$linked['pid'] : null );
        $o['projects'] = array( 'linked' => $linked, 'keys' => $keys, 'found' => $this->panwDeviceInProjects( $user, (string)$dev['serial'], (string)( $dev['name'] ?? '' ) ),
            'list' => array_map( function( $p ) { return array( 'pid' => $p['pid'], 'name' => $p['name'] ); },
                array_values( array_filter( $this->projectList( $user ), function( $p ) { return $p['pid'] !== self::SYSTEM_PID; } ) ) ) );
        return $o;
    }

    /** the newest version of each project of the user that names the serial (or the device name as host name) */
    private function panwDeviceInProjects( array $user, string $serial, string $name ): array
    {
        $found = array();
        $needles = array( 'serial' => array( '<entry name="' . $serial . '"', '>' . $serial . '<' ) );
        if( preg_match( '/^[A-Za-z0-9._-]{1,63}$/', $name ) )
            $needles['host name'] = array( '<hostname>' . $name . '</hostname>' );
        foreach( array_slice( $this->projectList( $user ), 0, 200 ) as $pr )
        {
            if( $pr['pid'] === self::SYSTEM_PID )
                continue;
            try
            {
                $p = $this->projectGet( $user, $pr['pid'] );
            }
            catch( ViewerException $e )
            {
                continue;
            }
            $c = $this->q( 'SELECT cid, name, file, created FROM configs WHERE project_id = ? ORDER BY created DESC, id DESC LIMIT 1', array( $p['id'] ) )->fetch();
            if( !$c || !preg_match( '/^[0-9a-f]{32}\.xml$/', (string)$c['file'] ) )
                continue;
            $file = $this->projectDir( $p['pid'] ) . '/' . $c['file'];
            if( !is_file( $file ) )
                continue;
            $how = self::fileHas( $file, $needles );
            if( $how !== null )
                $found[] = array( 'pid' => $p['pid'], 'project' => $p['name'], 'cid' => $c['cid'], 'version' => $c['name'], 'created' => (int)$c['created'],
                    'how' => $how === 'serial' ? ( self::configPlatform( $file ) === 'panorama' ? 'serial (Panorama: managed device)' : 'serial' ) : 'device name = host name' );
        }
        return $found;
    }

    /** which group of needles a file contains first (read in parts, no whole file in memory) - null: none */
    private static function fileHas( string $file, array $needles ): ?string
    {
        $h = fopen( $file, 'rb' );
        if( $h === FALSE )
            return null;
        $keep = 0;
        foreach( $needles as $list )
            foreach( $list as $n )
                $keep = max( $keep, strlen( $n ) );
        $tail = '';
        $hit = array();
        while( !feof( $h ) )
        {
            $chunk = $tail . (string)fread( $h, 1 << 20 );
            foreach( $needles as $what => $list )
                foreach( $list as $n )
                    if( strpos( $chunk, $n ) !== FALSE )
                        $hit[$what] = TRUE;
            if( isset( $hit['serial'] ) )
                break;
            $tail = substr( $chunk, -$keep );
        }
        fclose( $h );
        return isset( $hit['serial'] ) ? 'serial' : ( $hit ? (string)array_key_first( $hit ) : null );
    }

    /**
     * the user's API keys of firewalls / Panorama (never the key itself): label, target, port - first those the project
     * used (its imports / device runs: x-import-key / x-device-key of its jobs)
     */
    private function panwProjectKeys( array $user, ?string $pid ): array
    {
        if( isset( $user['token'] ) )
            return array();
        $used = array();
        if( $pid !== null )
        {
            $pr = $this->q( 'SELECT id FROM projects WHERE pid = ?', array( $pid ) )->fetch();
            foreach( $pr ? $this->q( "SELECT args FROM jobs WHERE project_id = ? AND (args LIKE '%x-import-key=%' OR args LIKE '%x-device-key=%')", array( $pr['id'] ) )->fetchAll() : array() as $j )
                if( preg_match_all( '/x-(?:import|device)-key=([A-Za-z0-9]+)/', (string)$j['args'], $m ) )
                    foreach( $m[1] as $kid )
                        $used[$kid] = TRUE;
        }
        $keys = array();
        foreach( $this->q( "SELECT kid, label, target, port FROM user_keys WHERE user_id = ? AND kind = 'panos' ORDER BY label, target", array( $user['id'] ) )->fetchAll() as $k )
            $keys[] = array( 'kid' => $k['kid'], 'label' => $k['label'], 'target' => $k['target'], 'port' => $k['port'] !== null ? (int)$k['port'] : null, 'project' => isset( $used[$k['kid']] ) );
        usort( $keys, function( $a, $b ) { return (int)$b['project'] <=> (int)$a['project']; } );
        return $keys;
    }

    // ------------------------------------------------------------------ PAN-OS and content of the firewalls of a Panorama

    /** the last report of a project (per user: it is read with his key): <data>/panw-fleet/<user>/<pid>.json */
    private function panwFleetFile( array $user, string $pid ): string
    {
        return $this->dataDir . '/panw-fleet/' . (int)$user['id'] . '/' . $pid . '.json';
    }

    private function panwFleetLoad(): void
    {
        $this->panwSupportLoad();
        if( !class_exists( 'PanwFleetReport', FALSE ) )
            require_once $this->repoDir . '/lib/misc-classes/panw-data/PanwFleetReport.php';
    }

    /**
     * GET panw-data/fleet?pid= - the last report of the project (null: none yet) and the user's API keys for a new one
     * (those of the project first)
     */
    public function panwFleet( array $user, array $q ): array
    {
        $p = $this->projectGet( $user, is_string( $q['pid'] ?? null ) ? $q['pid'] : '' );
        $f = $this->panwFleetFile( $user, $p['pid'] );
        $rep = is_file( $f ) ? json_decode( (string)file_get_contents( $f ), TRUE ) : null;
        return array( 'pid' => $p['pid'], 'project' => $p['name'], 'report' => is_array( $rep ) ? $rep : null, 'keys' => $this->panwProjectKeys( $user, $p['pid'] ) );
    }

    /**
     * POST panw-data/fleet {pid, kid} - PAN-OS and content of the firewalls of a Panorama: one show devices all with one of
     * the user's API keys (read only), against the PANW data (advisories and the version that fixes them, end of life) and,
     * when the user is signed in to the support portal, its Updates (preferred release, newest content, offline package).
     * Kept as the last report of the project (per user); the PAN-OS versions are kept for the devices of the user's copy
     * of the support portal (the device page). Not with an API token.
     */
    public function panwFleetRead( array $user, array $in ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $p = $this->projectGet( $user, is_string( $in['pid'] ?? null ) ? $in['pid'] : '' );
        $k = $this->q( "SELECT * FROM user_keys WHERE kid = ? AND user_id = ? AND kind = 'panos'", array( self::str( $in['kid'] ?? '' ), $user['id'] ) )->fetch();
        if( !$k )
            throw new ViewerException( 'kid: one of your API keys of a Panorama (Account, My API keys)', 400 );
        $this->panwFleetLoad();
        $all = $this->panosOp( $user, $k, '<show><devices><all></all></devices></show>' );
        try
        {
            $devices = PanwFleetReport::devices( (string)$all->saveXML() );
        }
        catch( InvalidArgumentException $e )
        {
            throw new ViewerException( $k['target'] . ': ' . $e->getMessage() . ' - the key of a Panorama?', 400 );
        }
        $notes = array();
        $portal = null;
        $sso = PanwData::source( 'support-updates' );
        if( $this->panwKey( $user, $sso ) !== null )
        {
            $query = function( array $q ) use ( $user, $sso ): array {
                $q = array_map( 'strval', $q );
                return $this->panwLive( $user, $sso, $q );
            };
            $portal = PanwFleetReport::portal( array_column( $devices, 'model' ), $query, $notes );
        }
        else
            $notes[] = 'not signed in to the support portal (PANW data, Support portal): no preferred release, newest content and offline package';
        $rep = PanwFleetReport::build( $devices, function( string $id ): ?string {
            $w = $this->panwRoot( $id );
            return PanwData::meta( $w['root'], $id ) !== null ? $w['root'] . '/' . $id : null;
        }, $portal, $notes );
        $rep['from'] = array( 'target' => (string)$k['target'], 'key' => (string)$k['label'], 'at' => time() );
        // the versions of the devices: kept in the user's copy of the support portal (newer than the portal's)
        try
        {
            $this->panwSupportUser( $user );
            $store = $this->panwSupportStore( $user );
            $bySerial = array_column( $devices, null, 'serial' );
            $kept = 0;
            foreach( $store->csps() as $csp )
                foreach( array_keys( $store->devices( (string)$csp ) ) as $sn )
                    foreach( $bySerial as $serial => $d )
                        if( strcasecmp( (string)$sn, (string)$serial ) === 0 && $d['sw-version'] !== '' )
                        {
                            $store->setDeviceLive( (string)$csp, (string)$sn, array( 'sw-version' => $d['sw-version'], 'hostname' => $d['hostname'], 'model' => $d['model'],
                                'ip-address' => $d['ip-address'], 'at' => time(), 'target' => (string)$k['target'], 'how' => 'managed' ) );
                            $kept++;
                        }
            $rep['kept'] = $kept;
        }
        catch( ViewerException $e )
        {
            $rep['kept'] = 0;
        }
        $f = $this->panwFleetFile( $user, $p['pid'] );
        if( !is_dir( dirname( $f ) ) )
            @mkdir( dirname( $f ), 0700, TRUE );
        file_put_contents( $f . '.tmp', json_encode( $rep, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) );
        rename( $f . '.tmp', $f );
        return array( 'pid' => $p['pid'], 'project' => $p['name'], 'report' => $rep, 'keys' => $this->panwProjectKeys( $user, $p['pid'] ) );
    }

    /** GET panw-data/fleet/export?pid=&format=html|csv - the last report of the project as a file */
    public function panwFleetExport( array $user, array $q ): array
    {
        $r = $this->panwFleet( $user, $q );
        if( $r['report'] === null )
            throw new ViewerException( 'not found: no report of this project yet (Read from Panorama)', 404 );
        $this->panwFleetLoad();
        $format = ( $q['format'] ?? 'html' ) === 'csv' ? 'csv' : 'html';
        $name = 'panos-content-' . preg_replace( '/[^A-Za-z0-9._-]+/', '_', (string)$r['project'] ) . '-' . gmdate( 'Ymd-Hi', (int)( $r['report']['from']['at'] ?? time() ) );
        $meta = 'Project ' . $r['project'] . ', Panorama ' . ( $r['report']['from']['target'] ?? '?' ) . ', read ' . gmdate( 'Y-m-d H:i', (int)( $r['report']['from']['at'] ?? 0 ) ) . ' UTC';
        return $format === 'csv'
            ? array( 'type' => 'text/csv; charset=utf-8', 'name' => $name . '.csv', 'body' => PanwFleetReport::csv( $r['report'] ) )
            : array( 'type' => 'text/html; charset=utf-8', 'name' => $name . '.html', 'body' => PanwFleetReport::html( $r['report'], 'PAN-OS and content of the firewalls', $meta ) );
    }

    /**
     * GET panw-data/support/expiry?csp=&days=90[&pid=] - the registered devices of the user's copy with their licences
     * and when they end (PanwLicenceReport, the same as type=panw-data source=support-devices expiry); with pid= the
     * managed devices of the project's Panorama (its last PAN-OS and content report, else its newest configuration
     * version): which devices it does not manage, which managed devices are not registered. From the copy, no request to
     * the portal; personal (not with an API token).
     */
    public function panwSupportExpiry( array $user, array $q ): array
    {
        $this->panwSupportUser( $user );
        $csp = is_string( $q['csp'] ?? null ) ? trim( $q['csp'] ) : '';
        if( !preg_match( '/^[0-9]{1,15}$/', $csp ) )
            throw new ViewerException( 'csp: the CSP account of your copy', 400 );
        $store = $this->panwSupportStore( $user );
        $devices = $store->devices( $csp );
        if( $devices === array() )
            throw new ViewerException( 'not found: no devices in your copy of account ' . $csp . ' (Devices: Sync now)', 404 );
        if( !class_exists( 'PanwLicenceReport', FALSE ) )
            require_once $this->repoDir . '/lib/misc-classes/panw-data/PanwLicenceReport.php';
        $managed = null;
        $from = '';
        $pid = is_string( $q['pid'] ?? null ) ? trim( $q['pid'] ) : '';
        if( $pid !== '' )
        {
            $p = $this->projectGet( $user, $pid );
            $f = $this->panwFleetFile( $user, $p['pid'] );
            $fleet = is_file( $f ) ? json_decode( (string)file_get_contents( $f ), TRUE ) : null;
            if( is_array( $fleet ) && isset( $fleet['rows'] ) )
            {
                $managed = array_column( $fleet['rows'], 'hostname', 'serial' );
                $from = 'project ' . $p['name'] . ': show devices all of ' . ( $fleet['from']['target'] ?? '?' ) . ', ' . gmdate( 'Y-m-d H:i', (int)( $fleet['from']['at'] ?? 0 ) ) . ' UTC';
            }
            else
            {
                $c = $this->q( 'SELECT name, file FROM configs WHERE project_id = ? ORDER BY created DESC, id DESC LIMIT 1', array( $p['id'] ) )->fetch();
                $file = $c && preg_match( '/^[0-9a-f]{32}\.xml$/', (string)$c['file'] ) ? $this->projectDir( $p['pid'] ) . '/' . $c['file'] : '';
                if( $file === '' || !is_file( $file ) )
                    throw new ViewerException( 'project ' . $p['name'] . ': no configuration and no PAN-OS and content report yet', 400 );
                if( self::configPlatform( $file ) !== 'panorama' )
                    throw new ViewerException( 'project ' . $p['name'] . ': its newest configuration is not one of a Panorama', 400 );
                $managed = PanwLicenceReport::managed( $file );
                $from = 'project ' . $p['name'] . ': configuration ' . $c['name'];
            }
        }
        $live = array();
        foreach( array_keys( $devices ) as $sn )
            if( ( $l = $store->deviceLive( $csp, (string)$sn ) ) !== null )
                $live[(string)$sn] = $l;
        $days = isset( $q['days'] ) && is_string( $q['days'] ) && ctype_digit( $q['days'] ) ? (int)$q['days'] : 90;
        $rep = PanwLicenceReport::build( $devices, $store->assets( $csp ), $live, $managed, gmdate( 'Y-m-d' ), $days, ( $q['expired'] ?? '1' ) !== '0' );
        $meta = $store->meta( $csp );
        return $rep + array( 'csp' => $csp, 'managed_from' => $from, 'synced_at' => (int)( $meta['synced_at'] ?? 0 ) );
    }

    /** GET panw-data/support/expiry/export?csp=&days=&pid=&format=html|csv - the licence report as a file */
    public function panwSupportExpiryExport( array $user, array $q ): array
    {
        $rep = $this->panwSupportExpiry( $user, $q );
        $name = 'licences-' . $rep['csp'] . '-' . gmdate( 'Ymd' );
        $meta = 'CSP account ' . $rep['csp'] . ', copy of ' . ( $rep['synced_at'] ? gmdate( 'Y-m-d H:i', $rep['synced_at'] ) . ' UTC' : '?' ) . ', as of ' . $rep['today']
            . ', warning ' . $rep['warn'] . ' days' . ( $rep['managed_from'] !== '' ? ', Panorama: ' . $rep['managed_from'] : '' );
        return ( $q['format'] ?? 'html' ) === 'csv'
            ? array( 'type' => 'text/csv; charset=utf-8', 'name' => $name . '.csv', 'body' => PanwLicenceReport::csv( $rep ) )
            : array( 'type' => 'text/html; charset=utf-8', 'name' => $name . '.html', 'body' => PanwLicenceReport::html( $rep, 'Registered devices and their licences', $meta ) );
    }

    /**
     * POST panw-data/support/device/check {csp, serial, kid} - is it this device? With one of the user's API keys of a
     * firewall / Panorama (its management address): show system info - the serial of the device against the one of the
     * portal; a Panorama: show devices all - whether it manages the device (connected, host name, PAN-OS). Read only;
     * only to hosts the user may reach (network for runs); the key never leaves the server. Not with an API token.
     */
    public function panwSupportDeviceCheck( array $user, array $in ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $this->panwSupportUser( $user );
        $csp = is_string( $in['csp'] ?? null ) ? trim( $in['csp'] ) : '';
        $serial = is_string( $in['serial'] ?? null ) ? trim( $in['serial'] ) : '';
        if( !preg_match( '/^[0-9]{1,15}$/', $csp ) || !preg_match( '/^[A-Za-z0-9._-]{1,64}$/', $serial ) )
            throw new ViewerException( 'csp and serial of a device of the copy', 400 );
        if( !isset( array_change_key_case( $this->panwSupportStore( $user )->devices( $csp ), CASE_UPPER )[strtoupper( $serial )] ) )
            throw new ViewerException( 'not found: ' . $serial . ' is not in your copy of account ' . $csp, 404 );
        $k = $this->q( "SELECT * FROM user_keys WHERE kid = ? AND user_id = ? AND kind = 'panos'", array( self::str( $in['kid'] ?? '' ), $user['id'] ) )->fetch();
        if( !$k )
            throw new ViewerException( 'kid: one of your API keys of a firewall / Panorama (Account, My API keys)', 400 );
        $info = $this->panosOp( $user, $k, '<show><system><info></info></system></show>' );
        $sys = array();
        foreach( array( 'hostname', 'model', 'serial', 'sw-version', 'ip-address', 'family' ) as $f )
            foreach( $info->getElementsByTagName( $f ) as $e )
            {
                $sys[$f] = trim( $e->textContent );
                break;
            }
        $out = array( 'target' => $k['target'], 'key' => $k['label'], 'at' => time(), 'device' => $sys, 'serial' => $serial );
        $store = $this->panwSupportStore( $user );
        // it is the device: what it said is kept in the copy (its PAN-OS version is newer than the portal's)
        $keep = function( array $info, string $how ) use ( $store, $csp, $serial, $k ) {
            $store->setDeviceLive( $csp, $serial, array_intersect_key( $info, array_flip( array( 'sw-version', 'hostname', 'model', 'ip-address' ) ) )
                + array( 'at' => time(), 'target' => (string)$k['target'], 'how' => $how ) );
        };
        if( strcasecmp( $sys['serial'] ?? '', $serial ) === 0 )
        {
            $keep( $sys, 'device' );
            return $out + array( 'match' => 'device', 'text' => 'it is this device: ' . $k['target'] . ' has the serial ' . $serial . ' - PAN-OS ' . ( $sys['sw-version'] ?? '?' ) . ' kept' );
        }
        // a Panorama: does it manage the device?
        if( preg_match( '/^(Panorama|M-)/i', $sys['model'] ?? '' ) || strcasecmp( $sys['family'] ?? '', 'm' ) === 0 )
        {
            $all = $this->panosOp( $user, $k, '<show><devices><all></all></devices></show>' );
            foreach( $all->getElementsByTagName( 'entry' ) as $e )
                if( strcasecmp( $e->getAttribute( 'name' ), $serial ) === 0 )
                {
                    $m = array();
                    foreach( array( 'hostname', 'model', 'connected', 'sw-version', 'ip-address' ) as $f )
                        foreach( $e->getElementsByTagName( $f ) as $x )
                        {
                            $m[$f] = trim( $x->textContent );
                            break;
                        }
                    if( ( $m['sw-version'] ?? '' ) !== '' )
                        $keep( $m, 'managed' );
                    return $out + array( 'match' => 'managed', 'managed' => $m, 'text' => 'managed by the Panorama ' . $k['target'] . ' (' . ( $sys['serial'] ?? '' ) . ')'
                        . ( isset( $m['connected'] ) ? ', connected: ' . $m['connected'] : '' ) . ( ( $m['sw-version'] ?? '' ) !== '' ? ' - PAN-OS ' . $m['sw-version'] . ' kept' : '' ) );
                }
            return $out + array( 'match' => 'no', 'text' => 'not this device: ' . $k['target'] . ' is the Panorama ' . ( $sys['serial'] ?? '?' ) . ' and does not manage ' . $serial );
        }
        return $out + array( 'match' => 'no', 'text' => 'not this device: ' . $k['target'] . ' has the serial ' . ( $sys['serial'] ?? '?' ) . ', the portal ' . $serial );
    }

    /**
     * GET panw-data/support/project-devices?pid= - the devices of the support portal the user linked to this project (his
     * copy): serial, model, name, PAN-OS (the device's when checked) - for the link from the project to the device page.
     * Empty when the user may not use the support portal or has no copy.
     */
    public function panwSupportProjectDevices( array $user, array $q ): array
    {
        $pid = is_string( $q['pid'] ?? null ) ? $q['pid'] : '';
        $p = $this->projectGet( $user, $pid );
        try
        {
            $this->panwSupportUser( $user );
            $store = $this->panwSupportStore( $user );
        }
        catch( ViewerException $e )
        {
            return array( 'devices' => array() );
        }
        $out = array();
        foreach( $store->projectDevices( $p['pid'] ) as $x )
        {
            $dev = null;
            foreach( $store->devices( $x['csp'] ) as $sn => $r )
                if( strcasecmp( (string)$sn, $x['serial'] ) === 0 )
                    $dev = $r + array( 'serial' => (string)$sn );
            if( $dev === null )
                continue;
            $live = $store->deviceLive( $x['csp'], (string)$dev['serial'] );
            $out[] = array( 'csp' => $x['csp'], 'serial' => (string)$dev['serial'], 'model' => (string)( $dev['model'] ?? '' ), 'name' => (string)( $dev['name'] ?? '' ),
                'panos' => (string)( $live['sw-version'] ?? ( $dev['panos'] ?? '' ) ), 'checked' => $live !== null ? (int)( $live['at'] ?? 0 ) : null );
        }
        return array( 'devices' => $out );
    }

    /** PUT panw-data/support/device/link {csp, serial, pid} - link a device of the copy to a project the user can read (pid null / '': no link) */
    public function panwSupportDeviceLink( array $user, array $in ): array
    {
        $this->panwSupportUser( $user );
        $csp = is_string( $in['csp'] ?? null ) ? trim( $in['csp'] ) : '';
        $serial = is_string( $in['serial'] ?? null ) ? trim( $in['serial'] ) : '';
        $pid = is_string( $in['pid'] ?? null ) && trim( $in['pid'] ) !== '' ? trim( $in['pid'] ) : null;
        if( !preg_match( '/^[0-9]{1,15}$/', $csp ) || !preg_match( '/^[A-Za-z0-9._-]{1,64}$/', $serial ) )
            throw new ViewerException( 'csp and serial of a device of the copy', 400 );
        $store = $this->panwSupportStore( $user );
        if( !isset( array_change_key_case( $store->devices( $csp ), CASE_UPPER )[strtoupper( $serial )] ) )
            throw new ViewerException( 'not found: ' . $serial . ' is not in your copy of account ' . $csp, 404 );
        $name = null;
        if( $pid !== null )
            $name = $this->projectGet( $user, $pid )['name'];
        $store->setProjectLink( $csp, $serial, $pid );
        return array( 'linked' => $pid === null ? null : array( 'pid' => $pid, 'name' => $name ) );
    }

    /**
     * POST panw-data/support/download {csp, kind, content, file} - a file of the Updates page into the installation: a run
     * (job runner) with the user's sign-in; the SHA-256 of the portal checked; afterwards in GET panw-data/support/files
     */
    public function panwSupportDownload( array $user, array $in ): array
    {
        $this->panwSupportUser( $user );
        $csp = is_string( $in['csp'] ?? null ) ? trim( $in['csp'] ) : '';
        $kind = is_string( $in['kind'] ?? null ) ? strtolower( trim( $in['kind'] ) ) : 'software';
        $content = is_string( $in['content'] ?? null ) ? trim( $in['content'] ) : '';
        $file = is_string( $in['file'] ?? null ) ? trim( $in['file'] ) : '';
        if( ( $csp !== '' && !preg_match( '/^[0-9]{1,15}$/', $csp ) ) || !in_array( $kind, array( 'software', 'dynamic' ), TRUE )
            || !preg_match( '/^[0-9A-Za-z]{1,20}$/', $content ) || !preg_match( '/^[A-Za-z0-9._+-]{1,200}$/', $file ) )
            throw new ViewerException( 'csp, kind (software / dynamic), content (the value of the platform / content) and file (column File)', 400 );
        return $this->jobCreate( $this->panwSupportRunUser( $user ), self::SYSTEM_PID, null, 'panw-support',
            array( 'csp' => $csp, 'download' => array( 'file' => $file, 'kind' => $kind, 'content' => $content ) ) );
    }

    /** GET panw-data/support/files - the files of the Updates page downloaded into the installation (every user sees them) */
    public function panwSupportFiles( array $user ): array
    {
        $this->panwSupportUser( $user );
        $out = array();
        foreach( array( 'software', 'content' ) as $folder )
            foreach( glob( $this->dataDir . '/' . self::PANW_DOWNLOADS . '/' . $folder . '/*.json' ) ?: array() as $j )
            {
                $m = json_decode( (string)file_get_contents( $j ), TRUE );
                $f = substr( $j, 0, -5 );
                if( !is_array( $m ) || !is_file( $f ) )
                    continue;
                $out[] = array( 'folder' => $folder, 'file' => basename( $f ), 'bytes' => (int)filesize( $f ), 'sha256' => (string)( $m['sha256'] ?? '' ), 'at' => (int)( $m['at'] ?? 0 ),
                    'by' => (string)( $m['by_name'] ?? '' ), 'mine' => (int)( $m['by'] ?? 0 ) === (int)$user['id'] );
            }
        usort( $out, function( $a, $b ) { return $b['at'] <=> $a['at']; } );
        $free = @disk_free_space( $this->dataDir );
        return array( 'files' => $out, 'free' => $free !== FALSE ? (int)$free : null, 'runs' => array_values( array_filter( $this->panwSupportRuns( $user, 20 ), function( $r ) { return $r['what'] === 'download'; } ) ) );
    }

    /** a downloaded file of the installation (GET / DELETE panw-data/support/files/<folder>/<file>): its path */
    public function panwSupportFile( array $user, string $folder, string $file, bool $delete = FALSE ): array
    {
        $this->panwSupportUser( $user );
        if( !in_array( $folder, array( 'software', 'content' ), TRUE ) || !preg_match( '/^[A-Za-z0-9._+-]{1,200}$/', $file ) || substr( $file, -5 ) === '.json' )
            throw new ViewerException( 'not found', 404 );
        $path = $this->dataDir . '/' . self::PANW_DOWNLOADS . '/' . $folder . '/' . $file;
        if( !is_file( $path ) )
            throw new ViewerException( 'not found', 404 );
        $m = json_decode( (string)@file_get_contents( $path . '.json' ), TRUE );
        if( $delete )
        {
            // who downloaded it or an administrator
            if( empty( $user['is_admin'] ) && (int)( $m['by'] ?? 0 ) !== (int)$user['id'] )
                throw new ViewerException( 'only who downloaded it or an administrator removes it', 403 );
            @unlink( $path );
            @unlink( $path . '.json' );
            return array( 'removed' => $file );
        }
        return array( 'path' => $path, 'name' => $file, 'sha256' => (string)( $m['sha256'] ?? '' ) );
    }

    /** PUT panw-data/support/auto {csp, on} - the automatic sync of a CSP account (every PANW_SUPPORT_EVERY) on / off */
    public function panwSupportAuto( array $user, array $in ): array
    {
        $this->panwSupportUser( $user );
        $csp = is_string( $in['csp'] ?? null ) ? trim( $in['csp'] ) : '';
        if( !preg_match( '/^[0-9]{1,15}$/', $csp ) )
            throw new ViewerException( 'csp: the number of a CSP account', 400 );
        return $this->panwSupportStore( $user )->setMeta( $csp, array( 'auto' => !empty( $in['on'] ) ) );
    }

    /** POST panw-data/support/refresh {csp, serial} - the details of one asset again, now (its licences, address) */
    public function panwSupportRefresh( array $user, array $in ): array
    {
        $this->panwSupportCheck( $user );
        $csp = is_string( $in['csp'] ?? null ) ? trim( $in['csp'] ) : '';
        $serial = is_string( $in['serial'] ?? null ) ? trim( $in['serial'] ) : '';
        if( !preg_match( '/^[0-9]{1,15}$/', $csp ) || !preg_match( '/^[A-Za-z0-9._-]{1,64}$/', $serial ) )
            throw new ViewerException( 'csp and serial of an asset of the copy', 400 );
        $sso = new PanwSso( (string)$this->panwSecret( $user, self::SSO_SESSION ) );
        PanwSso::$trace = array();
        $t0 = microtime( TRUE );
        $s = PanwData::source( 'support-assets' );
        try
        {
            $row = $this->panwSupportStore( $user )->refresh( $sso, $csp, $serial );
        }
        catch( InvalidArgumentException $e )
        {
            $this->panwTraceSave( $user, $s, array( 'csp' => $csp, 'refresh' => 'one asset' ), $t0, 'error: ' . $e->getMessage() );
            throw new ViewerException( $e->getMessage(), 400 );
        }
        catch( RuntimeException $e )
        {
            $this->panwTraceSave( $user, $s, array( 'csp' => $csp, 'refresh' => 'one asset' ), $t0, 'error: ' . $e->getMessage() );
            throw new ViewerException( $e->getMessage(), 502 );
        }
        finally
        {
            $this->keyStore( $user, 'named', self::SSO_SESSION, null, 'Palo Alto Networks sign-in (session)', $sso->session() );
        }
        $this->panwTraceSave( $user, $s, array( 'csp' => $csp, 'refresh' => 'one asset' ), $t0, 'ok: refreshed' );
        return $row;
    }

    /**
     * job runner (every few minutes): the automatic sync - for every user and CSP account with "auto" on whose last sync
     * is older than PANW_SUPPORT_EVERY a run (when none is queued / running). Answers how many were queued.
     */
    public function panwSupportDue(): int
    {
        $n = 0;
        foreach( glob( $this->dataDir . '/support-portal/*/*/meta.json' ) ?: array() as $f )
        {
            if( !preg_match( '#/support-portal/([0-9]+)/([0-9]{1,15})/meta\.json$#', $f, $m ) )
                continue;
            $meta = json_decode( (string)@file_get_contents( $f ), TRUE );
            if( !is_array( $meta ) || empty( $meta['auto'] ) )
                continue;
            $last = max( (int)( $meta['synced_at'] ?? 0 ), (int)( $meta['last_run_at'] ?? 0 ) );
            if( $last > time() - self::PANW_SUPPORT_EVERY )
                continue;
            $u = $this->userById( (int)$m[1] );
            if( !$u )
                continue;
            try
            {
                $this->jobCreate( $this->panwSupportRunUser( $u ), self::SYSTEM_PID, null, 'panw-support', array( 'csp' => $m[2], 'auto' => TRUE ) );
                $n++;
            }
            catch( ViewerException $e )
            {
                // not signed in, network, one running already: noted in the state (the page shows it), again next turn / day
                $this->panwSupportStore( $u )->setMeta( $m[2], array( 'last_run_at' => time(), 'last_run_state' => 'not started', 'error' => 'automatic sync: ' . $e->getMessage() ) );
            }
        }
        return $n;
    }

    /** troubleshooting of the live queries: the last ones of each user */
    const PANW_TRACE_KEEP = 10;

    private function panwTraceFile( array $user ): string
    {
        return $this->dataDir . '/diagnostics/panw-live/' . (int)$user['id'] . '.json';
    }

    /** a live query done (or not): its requests (PanwSso::$trace), the outcome, kept for the user (the last PANW_TRACE_KEEP) */
    private function panwTraceSave( array $user, PanwDataSource $s, array $in, float $t0, string $outcome ): void
    {
        $f = $this->panwTraceFile( $user );
        if( !is_dir( dirname( $f ) ) )
            @mkdir( dirname( $f ), 0700, TRUE );
        $list = json_decode( (string)@file_get_contents( $f ), TRUE );
        $list = is_array( $list ) ? $list : array();
        array_unshift( $list, array( 'at' => time(), 'source' => $s->id(), 'filters' => $in, 'ms' => (int)round( ( microtime( TRUE ) - $t0 ) * 1000 ),
            'outcome' => mb_substr( $outcome, 0, 600 ), 'php' => PHP_VERSION, 'time_limit' => (int)ini_get( 'max_execution_time' ), 'requests' => (array)PanwSso::$trace ) );
        @file_put_contents( $f, json_encode( array_slice( $list, 0, self::PANW_TRACE_KEEP ), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ), LOCK_EX );
        @chmod( $f, 0600 );
        PanwSso::$trace = null;
    }

    /** GET panw-data/trace: the troubleshooting of the user's last live queries (own ones only; not with an API token) */
    public function panwTrace( array $user ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $list = json_decode( (string)@file_get_contents( $this->panwTraceFile( $user ) ), TRUE );
        return array( 'queries' => is_array( $list ) ? $list : array() );
    }

    // ------------------------------------------------------------------ the sign-in at Palo Alto Networks (PanwSso)

    /** key store entries of the sign-in: the session (cookies), the user name + password, the sign-in under way */
    const SSO_SESSION = 'panw-sso-session';
    const SSO_LOGIN = 'panw-sso-login';
    const SSO_PENDING = 'panw-sso-pending';
    /** a sign-in under way (waiting for the second factor) ends after */
    const SSO_PENDING_TTL = 600;

    private function panwSecret( array $user, string $name ): ?string
    {
        $k = $this->q( "SELECT secret FROM user_keys WHERE user_id = ? AND kind = 'named' AND lower(target) = ?", array( $user['id'], $name ) )->fetch();
        if( !$k )
            return null;
        $s = $this->unseal( $k['secret'] );
        return $s === null || $s === '' ? null : $s;
    }

    /**
     * every user signed out of Palo Alto Networks (the session and a sign-in under way of every user) - at every start of
     * the job runner, so after every restart and update of the viewer. User name and password a user chose to keep stay:
     * the next sign-in asks only for the second factor. Answers how many sessions ended (also in the log of the runner).
     */
    public function panwSsoEndAll( string $why ): int
    {
        $n = $this->q( "DELETE FROM user_keys WHERE kind = 'named' AND lower(target) = ?", array( self::SSO_SESSION ) )->rowCount();
        $this->q( "DELETE FROM user_keys WHERE kind = 'named' AND lower(target) = ?", array( self::SSO_PENDING ) );
        if( $n > 0 )
            $this->runnerLog( 'Palo Alto Networks sign-in: ' . $n . ' session(s) ended (' . $why . ')' );
        return $n;
    }

    private function panwSecretDrop( array $user, string $name ): void
    {
        $this->q( "DELETE FROM user_keys WHERE user_id = ? AND kind = 'named' AND lower(target) = ?", array( $user['id'], $name ) );
    }

    /**
     * the sign-in is personal: never with an API token; the host of the sign-in and of the page it is for ($appUrl,
     * default the Threat Vault website) by the network rules of the user
     */
    private function panwSsoCheck( array $user, ?string $appUrl = null ): void
    {
        $this->panwLoad();
        PanwData::source( 'threat-vault-web' );
        if( isset( $user['token'] ) )
            throw new ViewerException( 'the Palo Alto Networks sign-in is personal - not with an API token', 403 );
        foreach( array( PanwSso::SSO_HOST, strtolower( (string)parse_url( $appUrl ?? PanwSso::appUrl( 'threat-vault' ), PHP_URL_HOST ) ) ) as $h )
            if( ( $why = $this->networkRefusal( 'panos', $h, $user ) ) !== null )
                throw new ViewerException( $why, 403 );
    }

    /** the hosts of the sign-in and of the pages it is for */
    private static function panwSsoHosts(): array
    {
        $out = array( PanwSso::SSO_HOST );
        foreach( PanwSso::APPS as $a )
            $out[] = strtolower( (string)parse_url( $a['url'], PHP_URL_HOST ) );
        return $out;
    }

    /** GET panw-sso: the state of the sign-in of the user (the user name only - never the password or the session) */
    public function panwSsoInfo( array $user ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $this->panwLoad();
        PanwData::source( 'threat-vault-web' );
        $login = json_decode( (string)$this->panwSecret( $user, self::SSO_LOGIN ), TRUE );
        $pending = json_decode( (string)$this->panwSecret( $user, self::SSO_PENDING ), TRUE );
        $pendingOk = is_array( $pending ) && time() - (int)( $pending['at'] ?? 0 ) < self::SSO_PENDING_TTL;
        $hosts = array();
        foreach( self::panwSsoHosts() as $h )
            $hosts[] = array( 'host' => $h, 'refused' => $this->networkRefusal( 'panos', $h, $user ) );
        $apps = array();
        foreach( PanwSso::APPS as $k => $a )
            $apps[] = array( 'id' => $k, 'title' => $a['title'] );
        return array( 'user' => is_array( $login ) ? (string)( $login['u'] ?? '' ) : null, 'session' => $this->panwSecret( $user, self::SSO_SESSION ) !== null,
            'pending' => $pendingOk ? self::panwSsoPublic( $pending['st'] ) : null, 'hosts' => $hosts, 'apps' => $apps );
    }

    /** what the page sees of a step: step, options (id / label) or label - never cookies or state handles */
    private static function panwSsoPublic( array $st ): array
    {
        $out = array( 'step' => (string)( $st['step'] ?? '' ) );
        if( isset( $st['options'] ) )
            $out['options'] = array_map( function( $o ) { return array( 'id' => (string)$o['id'], 'label' => (string)$o['label'] ); }, (array)$st['options'] );
        if( isset( $st['label'] ) )
            $out['label'] = (string)$st['label'];
        return $out;
    }

    /** a step done: signed in (session kept, nothing under way) or the next step under way */
    private function panwSsoStep( array $user, PanwSso $sso, array $st ): array
    {
        if( $st['step'] === 'done' )
        {
            $this->keyStore( $user, 'named', self::SSO_SESSION, null, 'Palo Alto Networks sign-in (session)', $sso->session() );
            $this->panwSecretDrop( $user, self::SSO_PENDING );
        }
        else
            $this->keyStore( $user, 'named', self::SSO_PENDING, null, 'Palo Alto Networks sign-in (under way)', json_encode( array( 'at' => time(), 'st' => $st ), JSON_UNESCAPED_SLASHES ) );
        return self::panwSsoPublic( $st );
    }

    /**
     * POST panw-sso {user, password, save, app}: sign in for an application (PanwSso::APPS: threat-vault (default),
     * support-portal - each asks for the sign-in of its own) with the user name / password given, else the ones kept;
     * save (default): they are kept for the next sign-in. Answers step 'done', 'select' (options) or 'code' (label)
     */
    public function panwSsoStart( array $user, array $in ): array
    {
        $this->panwLoad();
        PanwData::source( 'threat-vault-web' );
        $app = is_string( $in['app'] ?? null ) && $in['app'] !== '' ? $in['app'] : 'threat-vault';
        if( !isset( PanwSso::APPS[$app] ) )
            throw new ViewerException( 'sign-in for: ' . implode( ', ', array_keys( PanwSso::APPS ) ), 400 );
        $this->panwSsoCheck( $user, PanwSso::appUrl( $app ) );
        $u = is_string( $in['user'] ?? null ) ? trim( $in['user'] ) : '';
        $p = is_string( $in['password'] ?? null ) ? $in['password'] : '';
        if( $u === '' && $p === '' )
        {
            $kept = json_decode( (string)$this->panwSecret( $user, self::SSO_LOGIN ), TRUE );
            $u = (string)( $kept['u'] ?? '' );
            $p = (string)( $kept['p'] ?? '' );
        }
        if( $u === '' || $p === '' || strlen( $u ) > 254 || strlen( $p ) > 512 )
            throw new ViewerException( 'user name and password of your Palo Alto Networks account', 400 );
        if( !array_key_exists( 'save', $in ) || !empty( $in['save'] ) )
            // the password first: the hint of the key list (last characters) shows a part of the user name, not of the password
            $this->keyStore( $user, 'named', self::SSO_LOGIN, null, 'Palo Alto Networks sign-in (user name, password)', json_encode( array( 'p' => $p, 'u' => $u ), JSON_UNESCAPED_SLASHES ) );
        try
        {
            $sso = new PanwSso( $this->panwSecret( $user, self::SSO_SESSION ) );
            return $this->panwSsoStep( $user, $sso, $sso->start( PanwSso::appUrl( $app ), $u, $p ) );
        }
        catch( RuntimeException $e )
        {
            throw new ViewerException( $e->getMessage(), 400 );
        }
    }

    /** POST panw-sso/select {id} | panw-sso/code {code}: the second factor */
    public function panwSsoNext( array $user, string $what, array $in ): array
    {
        $this->panwSsoCheck( $user );
        $this->panwLoad();
        $pending = json_decode( (string)$this->panwSecret( $user, self::SSO_PENDING ), TRUE );
        if( !is_array( $pending ) || time() - (int)( $pending['at'] ?? 0 ) >= self::SSO_PENDING_TTL )
            throw new ViewerException( 'no sign-in under way (or it took longer than ' . ( self::SSO_PENDING_TTL / 60 ) . ' minutes) - sign in again', 409 );
        // the page the sign-in under way is for (the support portal: its host as well)
        if( is_string( $pending['st']['app'] ?? null ) && preg_match( PanwSso::HOST_RE, $pending['st']['app'] ) )
            $this->panwSsoCheck( $user, $pending['st']['app'] );
        try
        {
            $sso = new PanwSso();
            $st = $what === 'select' ? $sso->select( (array)$pending['st'], is_string( $in['id'] ?? null ) ? $in['id'] : '' )
                : $sso->answer( (array)$pending['st'], is_string( $in['code'] ?? null ) ? $in['code'] : '' );
            return $this->panwSsoStep( $user, $sso, $st );
        }
        catch( RuntimeException $e )
        {
            throw new ViewerException( $e->getMessage(), 400 );
        }
    }

    /** DELETE panw-sso[?all=1]: the session (and the sign-in under way) away; all: also user name and password */
    public function panwSsoForget( array $user, bool $all ): void
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $this->panwSecretDrop( $user, self::SSO_SESSION );
        $this->panwSecretDrop( $user, self::SSO_PENDING );
        if( $all )
            $this->panwSecretDrop( $user, self::SSO_LOGIN );
    }

    /** POST panw-data/<source> (file): a zip of type=panw-data pack into the installation */
    public function panwUpload( array $user, $id, ?array $upload ): array
    {
        $this->panwAdmin( $user );
        $s = $this->panwSource( $id );
        if( $upload === null || ( $upload['error'] ?? 1 ) !== UPLOAD_ERR_OK || !is_uploaded_file( $upload['tmp_name'] ) || filesize( $upload['tmp_name'] ) < 1 )
            throw new ViewerException( 'file: a zip of pan-os-php type=panw-data source=' . $s->id() . ' pack=<file.zip>', 400 );
        if( filesize( $upload['tmp_name'] ) > self::PANW_UPLOAD_MAX )
            throw new ViewerException( 'file: larger than ' . ( self::PANW_UPLOAD_MAX >> 20 ) . ' MB', 413 );
        self::needZip();
        try
        {
            $meta = PanwData::unpack( $upload['tmp_name'], $this->panwCentral(), $s->id(), array( 'by' => $user['name'] ) );
        }
        catch( RuntimeException $e )
        {
            throw new ViewerException( 'file: ' . $e->getMessage(), 400 );
        }
        return array( 'source' => $s->id(), 'meta' => $meta );
    }

    /**
     * GET panw-data/export: every source with a local copy as one zip, with the date of the export (every user - it is the
     * public data the tab shows). The data the viewer reads: the installation's, else the one of the image. Never in it:
     * Threat Vault (asked live), the sign-in, sessions, keys (key store). @return array{path:string,name:string}
     */
    public function panwExport( array $user ): array
    {
        $this->panwLoad();
        self::needZip();
        $at = time();
        $dir = $this->dataDir . '/central/panw-data-export';
        if( !is_dir( $dir ) && !mkdir( $dir, 0700, TRUE ) )
            throw new ViewerException( 'the folder of the export can not be made', 500 );
        // exports of before (a download that was cut off): not kept
        foreach( (array)glob( $dir . '/*.zip' ) as $old )
            if( is_file( $old ) && time() - (int)filemtime( $old ) > 3600 )
                @unlink( $old );
        $path = $dir . '/' . bin2hex( random_bytes( 8 ) ) . '.zip';
        try
        {
            PanwData::export( $path, function( string $id ): string { return $this->panwRoot( $id )['root']; },
                array( 'by' => (string)$user['name'], 'version' => PH::frameworkVersion() ), $at );
        }
        catch( RuntimeException $e )
        {
            @unlink( $path );
            throw new ViewerException( $e->getMessage(), 409 );
        }
        return array( 'path' => $path, 'name' => PanwData::exportName( $at ) );
    }

    /**
     * POST panw-data/import (file, newer, only): an export back into the installation (administrator / user allowed to
     * update PANW data). Every source is checked first; an error changes nothing.
     */
    public function panwImport( array $user, ?array $upload, array $in ): array
    {
        $this->panwAdmin( $user );
        $this->panwLoad();
        if( $upload === null || ( $upload['error'] ?? 1 ) !== UPLOAD_ERR_OK || !is_uploaded_file( $upload['tmp_name'] ) || filesize( $upload['tmp_name'] ) < 1 )
            throw new ViewerException( 'file: an export of PANW data (panw-data-export-<date>.zip)', 400 );
        if( filesize( $upload['tmp_name'] ) > self::PANW_IMPORT_MAX )
            throw new ViewerException( 'file: larger than ' . ( self::PANW_IMPORT_MAX >> 20 ) . ' MB', 413 );
        self::needZip();
        $opt = array( 'newer' => !empty( $in['newer'] ) && $in['newer'] !== 'false' );
        if( isset( $in['only'] ) && is_string( $in['only'] ) && $in['only'] !== '' )
            $opt['only'] = array_values( array_filter( explode( ',', $in['only'] ) ) );
        try
        {
            return PanwData::import( $upload['tmp_name'], $this->panwCentral(), $opt, array( 'by' => (string)$user['name'] ) );
        }
        catch( RuntimeException $e )
        {
            throw new ViewerException( 'file: ' . $e->getMessage(), 400 );
        }
    }

    /** DELETE panw-data/<source>: back to the data of the image */
    public function panwReset( array $user, $id ): void
    {
        $this->panwAdmin( $user );
        $s = $this->panwSource( $id );
        if( $s->mode() !== 'cache' )
            throw new ViewerException( 'not found', 404 );
        PanwData::rmTree( $this->panwCentral() . '/' . $s->id() );
    }

    /** the cache of the installation into the folder of a new update run (the update reuses what does not change) */
    private function panwSeed( string $jobDir, string $id ): void
    {
        $from = $this->panwCentral() . '/' . $id;
        if( PanwData::meta( $this->panwCentral(), $id ) === null )
            return;
        $to = $jobDir . '/panw-data/' . $id;
        if( !is_dir( $to . '/data' ) && !mkdir( $to . '/data', 0700, TRUE ) )
            throw new ViewerException( 'the folder of the run can not be made', 500 );
        copy( $from . '/meta.json', $to . '/meta.json' );
        foreach( PanwData::files( $from . '/data' ) as $f )
            if( preg_match( PanwData::FILE_RE, 'data/' . $f ) && is_file( $from . '/data/' . $f ) )
                copy( $from . '/data/' . $f, $to . '/data/' . $f );
    }

    /** a finished update run: its cache into the installation - checked like an upload (pack, unpack) */
    private function panwInstall( array $j, string $jobDir ): void
    {
        $this->panwLoad();
        $id = '';
        foreach( (array)json_decode( $j['args'], TRUE ) as $a )
            if( is_string( $a ) && preg_match( '/^x-panw-source=([a-z0-9-]+)$/', $a, $m ) )
                $id = $m[1];
        $s = $this->panwSource( $id );
        $u = $this->userById( (int)$j['user_id'] );
        $zip = $jobDir . '/panw-data-' . $s->id() . '.zip';
        try
        {
            PanwData::pack( $jobDir . '/panw-data', $s->id(), $zip );
            PanwData::unpack( $zip, $this->panwCentral(), $s->id(), array( 'origin' => 'download (run ' . substr( $j['jid'], 0, 8 ) . ')', 'by' => $u['name'] ?? '?' ) );
        }
        catch( RuntimeException $e )
        {
            throw new ViewerException( 'the data of the run could not be installed: ' . $e->getMessage() );
        }
        finally
        {
            if( is_file( $zip ) )
                unlink( $zip );
            PanwData::rmTree( $jobDir . '/panw-data' );
        }
    }
}
