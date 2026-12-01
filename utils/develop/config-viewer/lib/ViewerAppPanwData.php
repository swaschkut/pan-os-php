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
     * administrator allows the update (Account, Users: Update - the same permission as the update of the viewer); never
     * with an API token
     */
    public function panwMayUpdate( array $user ): bool
    {
        return !isset( $user['token'] ) && $this->updateAllowed( $user );
    }

    private function panwAdmin( array $user ): void
    {
        if( !$this->panwMayUpdate( $user ) )
            throw new ViewerException( 'only an administrator or a user allowed to update (Account, Users: Update) - not with an API token', 403 );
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
                    'columns' => $s->columns(), 'filters' => $s->filters(), 'facets' => $s->facets(), 'live' => TRUE, 'key' => $s->keyName(), 'key_ok' => !isset( $user['token'] ) && $this->panwKey( $user, $s ) !== null, 'hosts' => $hosts );
                continue;
            }
            $where = $this->panwRoot( $id );
            $meta = PanwData::meta( $where['root'], $id );
            $src = array( 'id' => $id, 'title' => $s->title(), 'group' => $s->group(), 'label' => $s->label(), 'description' => $s->description(),
                'columns' => $s->columns(), 'filters' => $s->filters(), 'facets' => $s->facets(), 'layout' => $s->layout(),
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

    /** GET panw-data/<source>?<filter>=…&offset=&limit= - the rows */
    public function panwTable( array $user, $id, array $q ): array
    {
        $s = $this->panwSource( $id );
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
            throw new ViewerException( $s->title() . ': your API key is missing - Account, My API keys: named entry ' . $s->keyName(), 400 );
        $in = array();
        foreach( array_keys( $s->filters() ) as $k )
            if( isset( $q[$k] ) && is_string( $q[$k] ) )
                $in[$k] = mb_substr( $q[$k], 0, 300 );
        $offset = isset( $q['offset'] ) && is_string( $q['offset'] ) && ctype_digit( $q['offset'] ) ? (int)$q['offset'] : 0;
        $limit = isset( $q['limit'] ) && is_string( $q['limit'] ) && ctype_digit( $q['limit'] ) ? (int)$q['limit'] : 100;
        try
        {
            $t = PanwData::live( $s->id(), $in, $key, null, $offset, min( 500, max( 1, $limit ) ) );
        }
        catch( InvalidArgumentException $e )
        {
            throw new ViewerException( $e->getMessage(), 400 );
        }
        catch( RuntimeException $e )
        {
            throw new ViewerException( $e->getMessage(), 502 );
        }
        $t['live'] = TRUE;
        return $t;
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
