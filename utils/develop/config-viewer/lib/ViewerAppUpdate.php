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
 * Version and update of the viewer (help page "Version and update").
 *
 *  - every user sees the version that runs (pan-os-php version, release, image, built) and whether the registry has a
 *    newer image of the same name (checked every 6 hours by the web part, or by an administrator: "Check now")
 *  - an administrator starts the update: the web part only writes a request into <data>/update/; the job runner (the only
 *    part with the docker socket) waits for the runs that run, pulls the image of the viewer and starts a short-lived
 *    helper container from it that runs ./panosphp-viewer update in the folder of the installation (as on the command
 *    line). The helper restarts the viewer; the job runner that starts again reads the result.
 *
 * Files in <data>/update/: request.json (web -> job runner), state.json (job runner), local.json (the image of the
 * viewer as the runtime has it, job runner), check.json (registry, web part), update.log (pull + helper), exit (helper),
 * maintenance.json (maintenance mode).
 *
 * Maintenance mode (an administrator, Account, Version - or ./panosphp-viewer maintenance on / update): the job runner
 * starts no run from the queue any more; runs can still be started and wait in the queue. The administrator sees the
 * runs that still run, then that all are finished (the update can start). A successful update ends it (also one on
 * the command line); a failed one leaves it on - the administrator turns it off. A restart without update keeps it.
 */
// the version of pan-os-php (PH::frameworkVersion / frameworkRelease) without the whole framework
require_once dirname(__FILE__) . '/../../../../lib/misc-classes/PH.php';

trait ViewerAppUpdate
{
    /** automatic check of the registry: every 6 hours (also after a failed check - an air-gapped installation does not wait at every page) */
    public static int $updateCheckEvery = 21600;
    /** an update that takes longer: failed */
    public static int $updateTimeout = 1800;
    /** the name of the helper container */
    const UPDATE_HELPER = 'panosphp-viewer-update';
    const UPDATE_ACTIVE = array( 'waiting', 'pulling', 'updating' );
    const MAINTENANCE_FILE = 'maintenance.json';
    const MAINTENANCE_KEPT = ' - the maintenance mode stays on (the runs of the queue wait): turn it off when the viewer works';

    private function updateDir(): string
    {
        $d = $this->dataDir . '/update';
        if( !is_dir( $d ) )
            @mkdir( $d, 0700, TRUE );
        return $d;
    }

    private function updateRead( string $name ): ?array
    {
        $f = $this->updateDir() . '/' . $name;
        if( !is_file( $f ) || is_link( $f ) )
            return null;
        $j = json_decode( (string)@file_get_contents( $f ), TRUE );
        return is_array( $j ) ? $j : null;
    }

    private function updateWrite( string $name, array $data ): void
    {
        $f = $this->updateDir() . '/' . $name;
        file_put_contents( $f . '.tmp', json_encode( $data, JSON_UNESCAPED_SLASHES ) );
        rename( $f . '.tmp', $f );
    }

    /** the image of the viewer by name (the setting of the installation) */
    public static function updateImageName(): string
    {
        $i = (string)( getenv( 'PANOSPHP_VIEWER_IMAGE' ) ?: getenv( 'PANOSPHP_VIEWER_CONTAINER_IMAGE' ) ?: '' );
        return preg_match( '#^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$#', $i ) ? $i : '';
    }

    /** PANOSPHP_VIEWER_UPDATE_CHECK=no: no automatic check (an administrator can still check) */
    private static function updateAutoCheck(): bool
    {
        return !in_array( strtolower( (string)getenv( 'PANOSPHP_VIEWER_UPDATE_CHECK' ) ), array( 'no', 'off', '0', 'false' ), TRUE );
    }

    /** a check of the registry by a user who is no administrator: not more often than this (an administrator: any time) */
    public static int $updateCheckUser = 300;

    /** may this user start the update: an administrator, or a user the administrator allows it (Account, Users) */
    public function updateAllowed( array $user ): bool
    {
        if( !empty( $user['is_admin'] ) )
            return TRUE;
        $u = isset( $user['id'] ) ? $this->q( 'SELECT can_update FROM users WHERE id = ?', array( $user['id'] ) )->fetch() : FALSE;
        return $u && !empty( $u['can_update'] );
    }

    /**
     * GET update: what every user sees; an administrator (or a user allowed to update) also whether / how an update can
     * be started, its state and log (the automatic check runs here when the last one is older than 6 hours)
     */
    /**
     * The channels of the config viewer ( channels.json: a channel = a branch of pan-os-php and its image tag; 'viewer'
     * FALSE: the image of that channel does not hold the viewer yet - listed, not selectable ).
     * @return array[] name, branch, tag, viewer, note
     */
    public static function channels(): array
    {
        $j = json_decode( (string)@file_get_contents( dirname( __FILE__, 2 ) . '/channels.json' ), TRUE );
        $out = array();
        foreach( is_array( $j['channels'] ?? null ) ? $j['channels'] : array() as $c )
            if( is_array( $c ) && is_string( $c['name'] ?? null ) && preg_match( '/^[a-z][a-z0-9-]{0,30}$/', $c['name'] )
                && is_string( $c['tag'] ?? null ) && preg_match( '/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/', $c['tag'] ) )
                $out[] = array( 'name' => $c['name'], 'branch' => is_string( $c['branch'] ?? null ) ? $c['branch'] : $c['name'], 'tag' => $c['tag'],
                    'viewer' => !empty( $c['viewer'] ), 'note' => is_string( $c['note'] ?? null ) ? $c['note'] : '' );
        return $out;
    }

    /**
     * The channel of this installation and the ones it could change to ( administrator: Account, Version ).
     *   current   the channel whose tag the image of the installation has ( VIEWER_IMAGE ), null: an image of its own
     *   channels  every channel with 'current' and 'selectable' ( holds the viewer, is not the current one )
     *   schema    the data schema number of this viewer and of the data
     */
    public function channelInfo(): array
    {
        $image = self::updateImageName();
        $tag = null;
        // repository[:tag] - a digest ( @sha256:… ) or no tag is no channel
        if( $image !== '' && strpos( $image, '@' ) === FALSE && preg_match( '#^(.*?)(?::([^:/]+))?$#', $image, $m ) )
            $tag = $m[2] ?? 'latest';
        $current = null;
        $list = array();
        foreach( self::channels() as $c )
        {
            $is = $tag !== null && $c['tag'] === $tag;
            if( $is )
                $current = $c['name'];
            $list[] = $c + array( 'current' => $is, 'selectable' => $c['viewer'] && !$is );
        }
        return array( 'current' => $current, 'image' => $image !== '' ? $image : null, 'channels' => $list,
            'schema' => array( 'viewer' => self::DATA_SCHEMA, 'data' => $this->dataSchema() ) );
    }

    /**
     * The change to a channel ( ./panosphp-viewer channel <name>; todo/config-viewer-channel-switch.md ): its image -
     * the repository of the image of this installation with the tag of the channel - or the reason why not.
     * @return array name, image, from ( channel now, null: an image of its own ), from_image, schema ( of the data )
     */
    public function channelTarget( string $name ): array
    {
        $info = $this->channelInfo();
        $names = array();
        foreach( $info['channels'] as $c )
        {
            $names[] = $c['name'];
            if( $c['name'] !== $name )
                continue;
            if( $c['current'] )
                throw new ViewerException( 'this installation is on the channel ' . $name . ' already (for a newer version of it: ./panosphp-viewer update)', 409 );
            if( !$c['viewer'] )
                throw new ViewerException( 'the channel ' . $name . ' can not be chosen: ' . ( $c['note'] !== '' ? $c['note'] : 'not available yet' ), 409 );
            if( $this->offlineOn() )
                throw new ViewerException( 'offline mode: the image of another channel comes from the registry in the internet - turn the offline mode off (Account, Version), or install an air-gap bundle of the channel ' . $name, 409 );
            $image = (string)$info['image'];
            // the repository: without the digest, without the tag ( a ":" after the last "/" )
            $repo = preg_replace( '#:[^:/]+$#', '', preg_replace( '/@.*$/', '', $image ) );
            if( $repo === '' )
                $repo = 'swaschkut/pan-os-php';
            return array( 'name' => $name, 'image' => $repo . ':' . $c['tag'], 'from' => $info['current'], 'from_image' => $image !== '' ? $image : null, 'schema' => $info['schema']['data'] );
        }
        throw new ViewerException( 'unknown channel: ' . $name . ' (' . implode( ', ', $names ) . ')', 404 );
    }

    public function updateInfo( bool $admin ): array
    {
        $local = $this->updateRead( 'local.json' );
        $check = $this->updateRead( 'check.json' );
        $offline = $this->offlineGet();
        if( !$offline['on'] && self::updateAutoCheck() && time() - (int)( $check['tried'] ?? 0 ) >= self::$updateCheckEvery )
            $check = $this->updateCheck( FALSE ) ?? $check;
        $rel = PH::frameworkRelease();
        $out = array(
            'version' => PH::frameworkVersion(),
            'release' => is_string( $rel[0] ?? null ) ? $rel[0] : null,
            'image' => array( 'name' => self::updateImageName() ?: ( $local['image'] ?? null ),
                'id' => isset( $local['id'] ) && self::isImageId( (string)$local['id'] ) ? substr( preg_replace( '/^sha256:/', '', (string)$local['id'] ), 0, 12 ) : null,
                'created' => $local['created'] ?? null ),
            'check' => $offline['on'] ? array( 'state' => 'offline' ) + $this->updateCheckView( $check, $local ) : $this->updateCheckView( $check, $local ),
            // offline mode (no internet): everybody sees it, an administrator turns it on / off
            'offline' => $offline,
            'auto_check' => self::updateAutoCheck(),
            // maintenance mode: everybody sees that it is on (runs wait); who / which runs run: the administrator
            'maintenance' => $this->maintenanceInfo( $admin ),
        );
        if( $admin )
        {
            $state = $this->updateRead( 'state.json' ) ?? array( 'state' => 'idle' );
            $req = $this->updateRead( 'request.json' );
            if( $req !== null && !in_array( $state['state'] ?? '', self::UPDATE_ACTIVE, TRUE ) )
                $state = array( 'state' => 'requested', 'by' => $req['by'] ?? null, 'at' => $req['at'] ?? null, 'force' => !empty( $req['force'] ) )
                    + ( is_string( $req['channel'] ?? null ) ? array( 'channel' => $req['channel'] ) : array() );
            $fresh = $local !== null && time() - (int)( $local['checked'] ?? 0 ) < 900;
            $out['update'] = array(
                'possible' => !$offline['on'] && $fresh && !empty( $local['possible'] ),
                'why' => $offline['on'] ? 'offline mode - the update needs the registry in the internet (or an air-gap bundle on the command line)' : ( !$fresh ? 'the job runner has not reported for 15 minutes (is it running? ./panosphp-viewer status)' : ( empty( $local['possible'] ) ? (string)( $local['why'] ?? 'not possible' ) : null ) ),
                'state' => $state,
                'log' => self::updateTail( $this->updateDir() . '/update.log', 6000 ),
            );
        }
        return $out;
    }

    private function updateCheckView( ?array $check, ?array $local ): array
    {
        if( $check === null )
            return array( 'state' => self::updateAutoCheck() ? 'unknown' : 'off', 'checked' => null );
        $v = array( 'state' => 'unknown', 'checked' => $check['checked'] ?? null, 'tried' => $check['tried'] ?? null, 'error' => $check['error'] ?? null,
            'remote' => isset( $check['remote'] ) ? array( 'digest' => substr( (string)( $check['remote']['digest'] ?? '' ), 0, 19 ), 'created' => $check['remote']['created'] ?? null ) : null );
        if( isset( $check['remote']['digest'] ) )
        {
            $digests = is_array( $local['digests'] ?? null ) ? $local['digests'] : array();
            if( $local === null )
                $v['error'] = 'the image of the viewer is not known yet (the job runner reports it)';
            elseif( !count( $digests ) )
                $v['error'] = 'the image of the viewer was not pulled from the registry (own build) - it can not be compared';
            elseif( in_array( (string)$check['remote']['digest'], $digests, TRUE ) )
                $v['state'] = 'current';
            else
            {
                $lc = strtotime( (string)( $local['created'] ?? '' ) );
                $rc = strtotime( (string)( $check['remote']['created'] ?? '' ) );
                $v['state'] = $lc && $rc && $rc <= $lc ? 'other' : 'new';
            }
        }
        return $v;
    }

    private static function updateTail( string $f, int $max ): string
    {
        if( !is_file( $f ) || is_link( $f ) )
            return '';
        $s = filesize( $f );
        $t = (string)file_get_contents( $f, FALSE, null, max( 0, $s - $max ) );
        // pull progress lines of docker (carriage returns) and control characters: not for the browser
        $t = preg_replace( '/[^\n]*\r(?!\n)/', '', $t );
        return preg_replace( '/[\x00-\x08\x0B-\x1F\x7F]/', '', $t );
    }

    /**
     * asks the registry for the digest of the image of the viewer (and the date it was built). Not more often than every
     * 6 hours unless $force (an administrator). null: someone else checks right now.
     */
    public function updateCheck( bool $force, int $minAge = 0 ): ?array
    {
        $lock = @fopen( $this->updateDir() . '/check.lock', 'c' );
        if( !$lock || !flock( $lock, LOCK_EX | LOCK_NB ) )
            return null;
        try
        {
            $old = $this->updateRead( 'check.json' );
            // offline mode: no registry (the last result stays)
            if( $this->offlineOn() )
                return $old;
            // $force: now, unless the last check is younger than $minAge (a user who is no administrator: 5 minutes)
            if( $old !== null && time() - (int)( $old['tried'] ?? 0 ) < ( $force ? $minAge : self::$updateCheckEvery ) )
                return $old;
            $image = self::updateImageName();
            $out = array( 'tried' => time(), 'image' => $image );
            try
            {
                if( $image === '' )
                    throw new Exception( 'the image of the viewer is not known (PANOSPHP_VIEWER_IMAGE)' );
                $out['remote'] = self::registryLatest( $image );
                $out['checked'] = time();
            }
            catch( Exception $e )
            {
                $out['error'] = substr( $e->getMessage(), 0, 300 );
                // the last result stays visible
                if( isset( $old['remote'] ) )
                    $out += array( 'remote' => $old['remote'], 'checked' => $old['checked'] ?? null );
            }
            $this->updateWrite( 'check.json', $out );
            return $out;
        }
        finally
        {
            flock( $lock, LOCK_UN );
            fclose( $lock );
        }
    }

    /**
     * registry, repository, tag of an image reference (Docker Hub: docker.io, library/ for official images)
     * @return array{0:string,1:string,2:string}
     */
    public static function registryRef( string $image ): array
    {
        if( strpos( $image, '@' ) !== FALSE )
            throw new Exception( 'the image is pinned by its digest (' . substr( $image, 0, 80 ) . ') - there is no newer one by that name' );
        $tag = 'latest';
        $slash = strrpos( $image, '/' );
        $colon = strrpos( $image, ':' );
        if( $colon !== FALSE && ( $slash === FALSE || $colon > $slash ) )
        {
            $tag = substr( $image, $colon + 1 );
            $image = substr( $image, 0, $colon );
        }
        $parts = explode( '/', $image );
        $host = 'registry-1.docker.io';
        if( count( $parts ) > 1 && ( strpos( $parts[0], '.' ) !== FALSE || strpos( $parts[0], ':' ) !== FALSE || $parts[0] === 'localhost' ) )
        {
            $host = array_shift( $parts );
            if( $host === 'docker.io' || $host === 'index.docker.io' )
                $host = 'registry-1.docker.io';
        }
        if( $host === 'registry-1.docker.io' && count( $parts ) === 1 )
            array_unshift( $parts, 'library' );
        $repo = strtolower( implode( '/', $parts ) );
        if( !preg_match( '#^[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*$#', $repo ) || !preg_match( '/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/', $tag )
            || !preg_match( '/^[A-Za-z0-9.-]+(:[0-9]+)?$/', $host ) )
            throw new Exception( 'not an image reference: ' . substr( $image, 0, 80 ) );
        return array( $host, $repo, $tag );
    }

    const REGISTRY_ACCEPT = 'application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json';

    /**
     * the digest of the tag as the registry has it now (the same that "docker pull" records in RepoDigests) and when the
     * image of this platform was built. Read only (HEAD / GET), anonymous or with the token the registry hands out for pulls.
     * @return array{digest:string,created:?string}
     */
    public static function registryLatest( string $image ): array
    {
        list( $host, $repo, $tag ) = self::registryRef( $image );
        // tests only: another address of the registry (a stand-in on 127.0.0.1)
        $base = rtrim( (string)( getenv( 'PANOSPHP_VIEWER_UPDATE_REGISTRY' ) ?: 'https://' . $host ), '/' ) . '/v2/' . $repo;
        $token = null;
        $r = self::registryCall( 'GET', $base . '/manifests/' . rawurlencode( $tag ), self::REGISTRY_ACCEPT, $token );
        if( $r['code'] === 404 )
            throw new Exception( 'the registry does not have ' . $repo . ':' . $tag );
        if( $r['code'] !== 200 )
            throw new Exception( 'registry ' . $host . ': HTTP ' . $r['code'] );
        $digest = (string)( $r['headers']['docker-content-digest'] ?? '' );
        if( !preg_match( '/^sha256:[0-9a-f]{64}$/', $digest ) )
            $digest = 'sha256:' . hash( 'sha256', $r['body'] );
        $created = null;
        try
        {
            $m = json_decode( $r['body'], TRUE );
            // a list of platforms: the one of this computer
            if( isset( $m['manifests'] ) && is_array( $m['manifests'] ) )
            {
                $arch = array( 'x86_64' => 'amd64', 'amd64' => 'amd64', 'aarch64' => 'arm64', 'arm64' => 'arm64' )[strtolower( php_uname( 'm' ) )] ?? 'amd64';
                $pick = null;
                foreach( $m['manifests'] as $one )
                    if( ( $one['platform']['os'] ?? '' ) === 'linux' && ( $one['platform']['architecture'] ?? '' ) === $arch )
                        $pick = (string)( $one['digest'] ?? '' );
                $m = null;
                if( $pick !== null && preg_match( '/^sha256:[0-9a-f]{64}$/', $pick ) )
                {
                    $r2 = self::registryCall( 'GET', $base . '/manifests/' . $pick, self::REGISTRY_ACCEPT, $token );
                    $m = $r2['code'] === 200 ? json_decode( $r2['body'], TRUE ) : null;
                }
            }
            $cfg = (string)( $m['config']['digest'] ?? '' );
            if( preg_match( '/^sha256:[0-9a-f]{64}$/', $cfg ) )
            {
                $r3 = self::registryCall( 'GET', $base . '/blobs/' . $cfg, '*/*', $token );
                $c = $r3['code'] === 200 ? json_decode( $r3['body'], TRUE ) : null;
                if( is_string( $c['created'] ?? null ) && strtotime( $c['created'] ) )
                    $created = gmdate( 'Y-m-d\TH:i:s\Z', strtotime( $c['created'] ) );
            }
        }
        catch( Exception $e )
        {
            // the date is extra; the digest is what counts
        }
        return array( 'digest' => $digest, 'created' => $created );
    }

    /** one request to the registry; a 401 with "Bearer realm=…" gets the (anonymous) token once and is sent again */
    private static function registryCall( string $method, string $url, string $accept, ?string &$token ): array
    {
        for( $try = 0; $try < 2; $try++ )
        {
            $h = array( 'Accept: ' . $accept, 'User-Agent: pan-os-php-config-viewer' );
            if( $token !== null )
                $h[] = 'Authorization: Bearer ' . $token;
            $r = self::httpCall( $method, $url, $h );
            if( $r['code'] !== 401 || $token !== null )
                return $r;
            $auth = (string)( $r['headers']['www-authenticate'] ?? '' );
            if( !preg_match( '/^Bearer\s+(.*)$/i', $auth, $m ) )
                return $r;
            preg_match_all( '/(\w+)="([^"]*)"/', $m[1], $kv, PREG_SET_ORDER );
            $p = array();
            foreach( $kv as $one )
                $p[strtolower( $one[1] )] = $one[2];
            if( !isset( $p['realm'] ) || !preg_match( '#^https?://#', $p['realm'] ) )
                return $r;
            $q = array();
            foreach( array( 'service', 'scope' ) as $k )
                if( isset( $p[$k] ) )
                    $q[$k] = $p[$k];
            $t = self::httpCall( 'GET', $p['realm'] . ( count( $q ) ? ( strpos( $p['realm'], '?' ) === FALSE ? '?' : '&' ) . http_build_query( $q ) : '' ), array( 'User-Agent: pan-os-php-config-viewer' ) );
            $j = $t['code'] === 200 ? json_decode( $t['body'], TRUE ) : null;
            $token = is_string( $j['token'] ?? null ) ? $j['token'] : ( is_string( $j['access_token'] ?? null ) ? $j['access_token'] : null );
            if( $token === null )
                throw new Exception( 'registry: no token (HTTP ' . $t['code'] . ' from ' . parse_url( $p['realm'], PHP_URL_HOST ) . ')' );
        }
        return $r;
    }

    /** HTTP(S) with curl: short time limits, redirects (blobs: to a CDN - curl does not send the Authorization header there) */
    private static function httpCall( string $method, string $url, array $headers ): array
    {
        if( !function_exists( 'curl_init' ) )
            throw new Exception( 'PHP curl is missing' );
        $ch = curl_init( $url );
        $hdr = array();
        curl_setopt_array( $ch, array( CURLOPT_CUSTOMREQUEST => $method, CURLOPT_RETURNTRANSFER => TRUE, CURLOPT_HTTPHEADER => $headers,
            CURLOPT_CONNECTTIMEOUT => 5, CURLOPT_TIMEOUT => 15, CURLOPT_FOLLOWLOCATION => TRUE, CURLOPT_MAXREDIRS => 3,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS | CURLPROTO_HTTP, CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_HEADERFUNCTION => function( $ch, $line ) use ( &$hdr ) {
                if( preg_match( '/^HTTP\//', $line ) )
                    $hdr = array();
                elseif( strpos( $line, ':' ) !== FALSE )
                {
                    list( $k, $v ) = explode( ':', $line, 2 );
                    $hdr[strtolower( trim( $k ) )] = trim( $v );
                }
                return strlen( $line );
            } ) );
        $body = curl_exec( $ch );
        if( $body === FALSE )
        {
            $err = curl_error( $ch );
            throw new Exception( 'registry not reachable (' . parse_url( $url, PHP_URL_HOST ) . '): ' . $err . ' - without internet: update with an air-gap bundle on the command line' );
        }
        $code = (int)curl_getinfo( $ch, CURLINFO_RESPONSE_CODE );
        if( strlen( (string)$body ) > 4000000 )
            throw new Exception( 'registry: answer too big' );
        return array( 'code' => $code, 'headers' => $hdr, 'body' => (string)$body );
    }

    /** POST update (administrator, or a user allowed to): the request for the job runner; $force: running runs are stopped instead of waited for */
    public function updateRequest( array $user, bool $force ): array
    {
        if( !$this->updateAllowed( $user ) )
            throw new ViewerException( 'not found', 404 );
        $info = $this->updateInfo( TRUE );
        if( !$info['update']['possible'] )
            throw new ViewerException( 'an update from the browser is not possible here: ' . $info['update']['why'], 409 );
        $st = $info['update']['state']['state'] ?? 'idle';
        if( $st === 'requested' || in_array( $st, self::UPDATE_ACTIVE, TRUE ) )
            throw new ViewerException( 'an update is already ' . ( $st === 'requested' ? 'requested' : 'running' ), 409 );
        $this->updateWrite( 'request.json', array( 'id' => bin2hex( random_bytes( 8 ) ), 'by' => (string)$user['name'], 'at' => time(), 'force' => $force ) );
        // the update puts the viewer into maintenance mode (if it is not yet): ended by the update when it worked
        $this->maintenanceStart( (string)$user['name'], 'update of the viewer' );
        return $this->updateInfo( TRUE );
    }

    /**
     * POST update/channel ( an administrator, not with an API token ): the change to another channel - the same request
     * to the job runner as an update; its helper container runs ./panosphp-viewer channel <name> in the folder of the
     * installation ( one implementation: the checks, .env, the files, the update and the way back are the ones of the
     * command line ). Refused here already: unknown / not available / the same channel, offline mode.
     */
    public function channelRequest( array $user, string $name ): array
    {
        if( empty( $user['is_admin'] ) )
            throw new ViewerException( 'only an administrator changes the channel', 403 );
        $t = $this->channelTarget( $name );
        $info = $this->updateInfo( TRUE );
        if( !$info['update']['possible'] )
            throw new ViewerException( 'the change of the channel from the browser is not possible here: ' . $info['update']['why'] . ' - on the computer of the viewer: ./panosphp-viewer channel ' . $name, 409 );
        $st = $info['update']['state']['state'] ?? 'idle';
        if( $st === 'requested' || in_array( $st, self::UPDATE_ACTIVE, TRUE ) )
            throw new ViewerException( 'an update / a change of the channel is already ' . ( $st === 'requested' ? 'requested' : 'running' ), 409 );
        // maintenance mode ( if it is not on yet ): ended when the change worked, and when it was refused before any change
        $maint = $this->maintenanceStart( (string)$user['name'], 'change of the channel to ' . $name );
        $this->updateWrite( 'request.json', array( 'id' => bin2hex( random_bytes( 8 ) ), 'by' => (string)$user['name'], 'at' => time(), 'force' => FALSE,
            'channel' => $name, 'from' => (string)( $t['from'] ?? '' ), 'image' => $t['image'], 'maint' => $maint ) );
        return $this->updateInfo( TRUE );
    }

    // ------------------------------------------------------------------ maintenance mode

    /** is the viewer in maintenance mode (the job runner asks on every turn: a file, no database) */
    public function maintenanceOn(): bool
    {
        clearstatcache( TRUE, $this->updateDir() . '/' . self::MAINTENANCE_FILE );
        return is_file( $this->updateDir() . '/' . self::MAINTENANCE_FILE );
    }

    /** a reason as it is kept and shown: one line, at most 200 characters */
    private static function maintenanceReason( string $r ): string
    {
        $r = trim( (string)preg_replace( '/[\x00-\x1F\x7F]+/u', ' ', $r ) );
        return function_exists( 'mb_substr' ) ? mb_substr( $r, 0, 200 ) : substr( $r, 0, 200 );
    }

    /**
     * maintenance mode on (nothing changes when it is on already - the first one is kept). $by: the user, or
     * '(command line)'. @return TRUE: turned on now
     */
    public function maintenanceStart( string $by, string $reason = '' ): bool
    {
        if( $this->maintenanceOn() )
            return FALSE;
        // the audit log: the request of the page (POST update/maintenance, POST update), the command line (cliDone)
        $this->updateWrite( self::MAINTENANCE_FILE, array( 'by' => $by, 'at' => time(), 'reason' => self::maintenanceReason( $reason ) ) );
        return TRUE;
    }

    /** maintenance mode off: the job runner takes the runs of the queue again on its next turn. @return TRUE: was on */
    public function maintenanceEnd( string $by, string $why = '' ): bool
    {
        if( !$this->maintenanceOn() )
            return FALSE;
        @unlink( $this->updateDir() . '/' . self::MAINTENANCE_FILE );
        // the audit log: the job runner here (the page and the command line log their request themselves)
        if( $by === 'job runner' )
            $this->auditWrite( null, null, 'job runner', null, 'UPDATE', 'maintenance', 200, array( 'maintenance' => 'off', 'reason' => self::maintenanceReason( $why ) ) );
        return TRUE;
    }

    /**
     * the maintenance mode as the page shows it: null when off; else since, reason, the runs that wait (queued); for an
     * administrator also who turned it on and the runs that still run (run, type, user, project, since) - 'idle': none
     */
    public function maintenanceInfo( bool $admin ): ?array
    {
        if( !$this->maintenanceOn() )
            return null;
        $m = $this->updateRead( self::MAINTENANCE_FILE ) ?? array();
        $out = array( 'on' => TRUE, 'at' => (int)( $m['at'] ?? 0 ), 'reason' => (string)( $m['reason'] ?? '' ),
            'queued' => (int)$this->q( "SELECT COUNT(*) AS c FROM jobs WHERE state IN ('queued','waiting')" )->fetch()['c'] );
        if( $admin )
        {
            $out['by'] = (string)( $m['by'] ?? '' );
            $out['running'] = array();
            foreach( $this->q( "SELECT j.jid, j.type, j.started, u.name AS user, p.pid, p.name AS project FROM jobs j JOIN projects p ON p.id = j.project_id
                LEFT JOIN users u ON u.id = j.user_id WHERE j.state = 'running' ORDER BY j.started, j.id" )->fetchAll() as $r )
                $out['running'][] = array( 'jid' => $r['jid'], 'type' => $r['type'], 'user' => $r['user'], 'pid' => $r['pid'], 'project' => $r['project'], 'started' => (int)$r['started'] );
            $out['idle'] = count( $out['running'] ) === 0;
        }
        return $out;
    }

    /** POST update/maintenance {"on": true|false, "reason": "…"} - an administrator (or a user allowed to update) */
    public function maintenanceRequest( array $user, bool $on, string $reason ): array
    {
        if( !$this->updateAllowed( $user ) )
            throw new ViewerException( 'not found', 404 );
        if( $on )
            $this->maintenanceStart( (string)$user['name'], $reason );
        else
        {
            $st = (string)( ( $this->updateRead( 'state.json' ) ?? array() )['state'] ?? 'idle' );
            if( in_array( $st, self::UPDATE_ACTIVE, TRUE ) || $this->updateRead( 'request.json' ) !== null )
                throw new ViewerException( 'an update is running - the maintenance mode ends with it', 409 );
            $this->maintenanceEnd( (string)$user['name'], 'turned off' );
        }
        return $this->updateInfo( TRUE );
    }

    // ------------------------------------------------------------------ job runner side (bin/jobs.php)

    /** the host folder of the installation (./panosphp-viewer exports it): where the helper runs ./panosphp-viewer update */
    public static function updateHostDir(): string
    {
        $d = rtrim( (string)getenv( 'PANOSPHP_VIEWER_HOST_DIR' ), '/' );
        return preg_match( '#^/[A-Za-z0-9._ /@+-]{1,250}$#', $d ) && strpos( $d, '..' ) === FALSE ? $d : '';
    }

    /** job runner, every 5 minutes: the image of the viewer as the runtime has it, and whether an update can be started here */
    public function runnerUpdateLocal( ?ViewerContainer $container ): void
    {
        $out = array( 'checked' => time(), 'possible' => FALSE );
        if( $container === null )
            $out['why'] = 'the viewer does not run in Docker with its job runner (docker-compose.yml)';
        elseif( $container->program !== 'docker' )
            $out['why'] = 'only with Docker (here: ' . $container->program . ')';
        elseif( self::updateHostDir() === '' )
            $out['why'] = 'the viewer was not started with ./panosphp-viewer (it tells the job runner the folder of the installation) - once on the command line: ./panosphp-viewer update';
        else
            $out['possible'] = TRUE;
        if( $container !== null )
            $out = $container->imageInfo() + $out;
        $this->updateWrite( 'local.json', $out );
    }

    private function runnerUpdateState( array $s ): void
    {
        // failed: the maintenance mode stays on - the runs of the queue wait until the administrator turns it off
        if( ( $s['state'] ?? '' ) === 'failed' && $this->maintenanceOn() && strpos( (string)( $s['message'] ?? '' ), self::MAINTENANCE_KEPT ) === FALSE )
            $s['message'] = (string)( $s['message'] ?? '' ) . self::MAINTENANCE_KEPT;
        $this->updateWrite( 'state.json', $s + array( 'changed' => time() ) );
        // a failure before the helper ran: in the audit log as well (the end of the helper is written below)
        if( ( $s['state'] ?? '' ) === 'failed' && !isset( $s['finished'] ) )
        {
            $this->updateLog( 'failed: ' . ( $s['message'] ?? '' ) );
            $this->auditWrite( (string)( $s['by'] ?? '' ) ?: null, null, 'job runner', null, 'UPDATE', 'update', 500, array( 'result' => (string)( $s['message'] ?? '' ) ) );
        }
    }

    /** a line in update.log (with time) */
    private function updateLog( string $line ): void
    {
        file_put_contents( $this->updateDir() . '/update.log', gmdate( 'Y-m-d H:i:s' ) . ' ' . $line . "\n", FILE_APPEND );
    }

    /**
     * job runner, every turn of its loop. Returns '' (normal), 'hold' (start no new runs), 'stop-runs' (stop the runs that
     * run, then 'hold'). $proc: the pull while it runs (kept by the job runner between the turns).
     * @param resource|null $proc
     */
    public function runnerUpdate( ?ViewerContainer $container, int $runningRuns, &$proc ): string
    {
        $s = $this->updateRead( 'state.json' ) ?? array( 'state' => 'idle' );
        $state = (string)( $s['state'] ?? 'idle' );
        if( !in_array( $state, self::UPDATE_ACTIVE, TRUE ) )
        {
            $req = $this->updateRead( 'request.json' );
            if( $req === null )
                return '';
            @unlink( $this->updateDir() . '/request.json' );
            $s = array( 'state' => 'waiting', 'id' => (string)( $req['id'] ?? '' ), 'by' => (string)( $req['by'] ?? '' ), 'at' => (int)( $req['at'] ?? time() ),
                'force' => !empty( $req['force'] ), 'started' => time() );
            // a change of the channel ( channelRequest ): the name, from where, did the request turn the maintenance mode on
            if( is_string( $req['channel'] ?? null ) && preg_match( '/^[a-z][a-z0-9-]{0,30}$/', $req['channel'] ) )
                $s += array( 'channel' => $req['channel'], 'from' => substr( (string)( $req['from'] ?? '' ), 0, 31 ), 'image' => substr( (string)( $req['image'] ?? '' ), 0, 255 ), 'maint' => !empty( $req['maint'] ) );
            foreach( array( 'update.log', 'exit' ) as $f )
                @unlink( $this->updateDir() . '/' . $f );
            if( $container === null || $container->program !== 'docker' || self::updateHostDir() === '' )
            {
                $this->runnerUpdateState( array( 'state' => 'failed', 'message' => 'an update from the browser is not possible here (see Account, Version)' ) + $s );
                return '';
            }
            $this->updateLog( ( isset( $s['channel'] ) ? 'change to the channel ' . $s['channel'] . ' (' . $s['image'] . ')' : 'update' ) . ' requested by ' . $s['by'] . ( $s['force'] ? ' (runs that run are stopped)' : '' ) );
            $this->runnerUpdateState( $s );
            $state = 'waiting';
        }
        if( time() - (int)( $s['started'] ?? time() ) > self::$updateTimeout )
        {
            if( is_resource( $proc ) )
            {
                proc_terminate( $proc, 9 );
                proc_close( $proc );
                $proc = null;
            }
            $this->updateLog( 'stopped: longer than ' . self::$updateTimeout . ' seconds' );
            $this->runnerUpdateState( array( 'state' => 'failed', 'message' => 'the update took longer than ' . ( self::$updateTimeout / 60 ) . ' minutes - see the log; on the command line: ./panosphp-viewer update' ) + $s );
            return '';
        }
        if( $state === 'waiting' )
        {
            if( $runningRuns > 0 )
            {
                if( !empty( $s['force'] ) )
                {
                    $this->updateLog( 'stopping ' . $runningRuns . ' run(s)' );
                    return 'stop-runs';
                }
                if( ( $s['runs'] ?? null ) !== $runningRuns )
                    $this->runnerUpdateState( array( 'runs' => $runningRuns ) + $s );
                return 'hold';
            }
            // a change of the channel: the helper is started from the image that runs ( its docker/update.sh belongs to this
            // job runner ); ./panosphp-viewer channel pulls the image of the channel, checks it and changes - or refuses
            if( isset( $s['channel'] ) )
            {
                unset( $s['runs'] );
                $err = $container->updateHelper( self::updateHostDir(), '', self::UPDATE_HELPER, $s['channel'] );
                if( $err !== null )
                {
                    $this->updateLog( 'helper: ' . $err );
                    $this->runnerUpdateState( array( 'state' => 'failed', 'message' => 'the helper container could not be started: ' . substr( $err, 0, 200 ) ) + $s );
                    return '';
                }
                $this->updateLog( 'helper container started: ./panosphp-viewer channel ' . $s['channel'] . ' in ' . self::updateHostDir() . ' (the viewer restarts)' );
                $this->runnerUpdateState( array( 'state' => 'updating', 'helper_at' => time() ) + $s );
                return 'hold';
            }
            // the image of the viewer first: the helper is started from the new one (so the old one can be removed)
            $s['old'] = $container->imageId( '' );
            $this->updateLog( 'pulling ' . $container->image );
            $proc = proc_open( array( $container->program, 'pull', $container->image ), array( 0 => array( 'file', '/dev/null', 'r' ),
                1 => array( 'file', $this->updateDir() . '/update.log', 'a' ), 2 => array( 'redirect', 1 ) ), $pipes );
            if( !is_resource( $proc ) )
            {
                $proc = null;
                $this->runnerUpdateState( array( 'state' => 'failed', 'message' => 'docker pull could not be started' ) + $s );
                return '';
            }
            unset( $s['runs'] );
            $this->runnerUpdateState( array( 'state' => 'pulling' ) + $s );
            return 'hold';
        }
        if( $state === 'pulling' )
        {
            if( !is_resource( $proc ) )
            {
                // the job runner was started again while it pulled
                $this->runnerUpdateState( array( 'state' => 'failed', 'message' => 'the job runner was restarted during the download - start the update again' ) + $s );
                return '';
            }
            $st = proc_get_status( $proc );
            if( $st['running'] )
                return 'hold';
            $code = proc_close( $proc );
            $proc = null;
            $exit = $st['exitcode'] !== -1 ? (int)$st['exitcode'] : (int)$code;
            if( $exit !== 0 )
            {
                $this->runnerUpdateState( array( 'state' => 'failed', 'message' => 'the new image could not be downloaded (docker pull: exit code ' . $exit . ') - see the log' ) + $s );
                return '';
            }
            $new = $container->imageId( '' );
            $this->updateLog( $new !== null && $new === ( $s['old'] ?? null ) ? 'the image of the viewer is current - the further images and the files of the installation are checked'
                : 'new image of the viewer: ' . substr( preg_replace( '/^sha256:/', '', (string)$new ), 0, 12 ) );
            $err = $container->updateHelper( self::updateHostDir(), ( $s['old'] ?? null ) !== null ? $container->image . ' ' . $s['old'] : '', self::UPDATE_HELPER );
            if( $err !== null )
            {
                $this->updateLog( 'helper: ' . $err );
                $this->runnerUpdateState( array( 'state' => 'failed', 'message' => 'the helper container could not be started: ' . substr( $err, 0, 200 ) ) + $s );
                return '';
            }
            $this->updateLog( 'helper container started: ./panosphp-viewer update in ' . self::updateHostDir() . ' (the viewer restarts)' );
            $this->runnerUpdateState( array( 'state' => 'updating', 'new' => $new, 'helper_at' => time() ) + $s );
            return 'hold';
        }
        // updating: the helper writes its exit code when it is done (the viewer may have been restarted meanwhile)
        $exitFile = $this->updateDir() . '/exit';
        if( !is_file( $exitFile ) )
        {
            if( time() - (int)( $s['helper_at'] ?? 0 ) < 20 || $container->running( self::UPDATE_HELPER ) )
                return 'hold';
            clearstatcache();
            if( !is_file( $exitFile ) )
            {
                $this->runnerUpdateState( array( 'state' => 'failed', 'message' => 'the helper container ended without a result - see the log; on the command line: ./panosphp-viewer update' ) + $s );
                return '';
            }
        }
        $rc = trim( (string)file_get_contents( $exitFile ) );
        @unlink( $exitFile );
        if( isset( $s['channel'] ) )
        {
            // exit code of ./panosphp-viewer channel <name>: 0 changed, 3 refused before any change, else failed
            if( $rc === '0' )
            {
                $msg = 'changed to the channel ' . $s['channel'];
                $this->runnerUpdateState( array( 'state' => 'done', 'message' => $msg, 'finished' => time() ) + $s );
                if( $this->maintenanceEnd( 'job runner', 'change of the channel done' ) )
                    $this->updateLog( 'maintenance mode ended - the runs of the queue go on' );
            }
            elseif( $rc === '3' )
            {
                // nothing was changed: the maintenance mode this request turned on ends ( one that was on before stays )
                if( !empty( $s['maint'] ) && $this->maintenanceEnd( 'job runner', 'change of the channel refused' ) )
                    $this->updateLog( 'maintenance mode ended - the runs of the queue go on' );
                $msg = 'the change to the channel ' . $s['channel'] . ' was refused, nothing was changed - the reason is in the log';
                $this->runnerUpdateState( array( 'state' => 'failed', 'message' => $msg, 'finished' => time() ) + $s );
            }
            else
            {
                $msg = './panosphp-viewer channel ' . $s['channel'] . ' ended with exit code ' . substr( preg_replace( '/[^0-9]/', '', $rc ), 0, 5 ) . ' - see the log';
                $this->runnerUpdateState( array( 'state' => 'failed', 'message' => $msg, 'finished' => time() ) + $s );
            }
            $this->auditWrite( (string)( $s['by'] ?? '' ) ?: null, null, 'job runner', null, 'UPDATE', 'update/channel', $rc === '0' ? 200 : ( $rc === '3' ? 409 : 500 ),
                array( 'source' => (string)( $s['from'] ?? '' ), 'target' => $s['channel'], 'result' => $msg ) );
            $this->runnerUpdateLocal( $container );
            return '';
        }
        if( $rc === '0' )
        {
            $now = $container->imageId( '' );
            $msg = $now !== null && $now === ( $s['old'] ?? null ) ? 'no newer image of the viewer - files and further images checked' : 'updated';
            $this->runnerUpdateState( array( 'state' => 'done', 'message' => $msg, 'finished' => time() ) + $s );
            // the update worked: the runs of the queue go on (a failed one leaves the maintenance mode on)
            if( $this->maintenanceEnd( 'job runner', 'update done' ) )
                $this->updateLog( 'maintenance mode ended - the runs of the queue go on' );
        }
        else
        {
            $msg = './panosphp-viewer update ended with exit code ' . substr( preg_replace( '/[^0-9]/', '', $rc ), 0, 5 ) . ' - see the log';
            $this->runnerUpdateState( array( 'state' => 'failed', 'message' => $msg, 'finished' => time() ) + $s );
        }
        // the audit log: who started it, and how it ended
        $this->auditWrite( (string)( $s['by'] ?? '' ) ?: null, null, 'job runner', null, 'UPDATE', 'update', $rc === '0' ? 200 : 500, array( 'result' => $msg ) );
        $this->runnerUpdateLocal( $container );
        return '';
    }
}
