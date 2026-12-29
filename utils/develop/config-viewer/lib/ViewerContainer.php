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
 * One container per run (todo/config-viewer-api.md, decision 2). Used by bin/jobs.php only - the web part never
 * starts a container and needs no access to the container runtime.
 *
 * The call is built here from fixed parts; from the job come only: project id, job id, version file name (all
 * checked against [0-9a-f]{32}) and the pan-os-php arguments, which run inside the container:
 *   - no network, read-only root file system, no capabilities, no new privileges, limits for memory / CPU / processes
 *   - the project folder read-only at /project (version files, playbooks, BP JSON), the folder of the run
 *     read-write at /job (working directory, result files) - nothing else of the data directory, no other project
 *
 * Environment:
 *   PANOSPHP_VIEWER_CONTAINER         docker | podman (empty: no container, a run is a process of the job runner)
 *   PANOSPHP_VIEWER_CONTAINER_IMAGE   image with pan-os-php (same version as the viewer), e.g. swaschkut/pan-os-php:develop
 *   PANOSPHP_VIEWER_CONTAINER_DATA    where the runtime finds the data directory: an absolute path on the host of
 *                                     the runtime, or the name of the volume that holds it (job runner in a container).
 *                                     Default: PANOSPHP_VIEWER_DATA as the job runner sees it (job runner on the host).
 *   PANOSPHP_VIEWER_CONTAINER_IMAGES  further images a run may use, by name: "main=swaschkut/pan-os-php:latest,beta=…"
 *                                     (a run type of a plug-in with a field of kind "image" - e.g. the same playbook
 *                                     with another release). A run names the NAME; the image comes from this list only
 *   PANOSPHP_VIEWER_CONTAINER_TOOL    pan-os-php.php in the image (default /tools/pan-os-php/utils/pan-os-php.php)
 *   PANOSPHP_VIEWER_CONTAINER_MEMORY  default 2g      PANOSPHP_VIEWER_CONTAINER_CPUS  default 2
 *   PANOSPHP_VIEWER_CONTAINER_NETWORK default bridge  only for a step that may reach the network (import)
 *   PANOSPHP_VIEWER_CONTAINER_USER    uid:gid in the container (default: the one of the job runner)
 *   PANOSPHP_VIEWER_CONTAINER_PLUGINS absolute path on the host of the runtime of the folder that holds plug-ins which
 *                                     are not in the image (a run of such a plug-in gets its folder read-only at /plugin)
 */
class ViewerContainer
{
    public string $program, $image, $data, $tool, $memory, $cpus, $user, $label, $plugins, $network;
    /** @var string[] DNS servers of a run with network (empty: the ones of the runtime) */
    public array $dns = array();
    /** @var array<string,string> name => image: the further images a run may name (PANOSPHP_VIEWER_CONTAINER_IMAGES) */
    public array $images = array();

    /**
     * PANOSPHP_VIEWER_CONTAINER_IMAGES: "name=image" separated by "," or space. The web part reads only the names (what
     * a form offers, what a request may name); the job runner the images.
     * @return array<string,string> name => image
     */
    public static function imagesFromEnv(): array
    {
        $out = array();
        foreach( preg_split( '/[\s,]+/', trim( (string)getenv( 'PANOSPHP_VIEWER_CONTAINER_IMAGES' ) ), -1, PREG_SPLIT_NO_EMPTY ) as $one )
        {
            if( !preg_match( '#^([a-z][a-z0-9-]{0,20})=([A-Za-z0-9][A-Za-z0-9._/:@-]{0,254})$#', $one, $m ) || isset( $out[$m[1]] ) )
                throw new Exception( 'PANOSPHP_VIEWER_CONTAINER_IMAGES: <name>=<image> separated by "," - a name (lower case letters, digits, -) once (' . substr( $one, 0, 60 ) . ')' );
            $out[$m[1]] = $m[2];
        }
        if( count( $out ) > 20 )
            throw new Exception( 'PANOSPHP_VIEWER_CONTAINER_IMAGES: at most 20 images' );
        return $out;
    }

    /** null when PANOSPHP_VIEWER_CONTAINER is not set */
    public static function fromEnv( string $dataDir ): ?ViewerContainer
    {
        $program = (string)getenv( 'PANOSPHP_VIEWER_CONTAINER' );
        if( $program === '' )
            return null;
        if( $program !== 'docker' && $program !== 'podman' )
            throw new Exception( 'PANOSPHP_VIEWER_CONTAINER must be docker or podman' );
        $c = new ViewerContainer();
        $c->program = $program;
        $c->image = (string)getenv( 'PANOSPHP_VIEWER_CONTAINER_IMAGE' );
        if( !preg_match( '#^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$#', $c->image ) )
            throw new Exception( 'PANOSPHP_VIEWER_CONTAINER_IMAGE must be set to the pan-os-php image' );
        $c->images = self::imagesFromEnv();
        $c->data = rtrim( (string)( getenv( 'PANOSPHP_VIEWER_CONTAINER_DATA' ) ?: $dataDir ), '/' );
        if( !preg_match( '#^(/[A-Za-z0-9._ /-]+|[A-Za-z0-9][A-Za-z0-9_.-]*)$#', $c->data ) || strpos( $c->data, '..' ) !== FALSE )
            throw new Exception( 'PANOSPHP_VIEWER_CONTAINER_DATA must be an absolute path or a volume name' );
        // plug-ins that are not part of the image: where the runtime finds the folder that holds them (absolute path on its host)
        $c->plugins = rtrim( (string)getenv( 'PANOSPHP_VIEWER_CONTAINER_PLUGINS' ), '/' );
        if( $c->plugins !== '' && ( !preg_match( '#^/[A-Za-z0-9._ /-]+$#', $c->plugins ) || strpos( $c->plugins, '..' ) !== FALSE ) )
            throw new Exception( 'PANOSPHP_VIEWER_CONTAINER_PLUGINS must be an absolute path' );
        $c->tool = (string)( getenv( 'PANOSPHP_VIEWER_CONTAINER_TOOL' ) ?: '/tools/pan-os-php/utils/pan-os-php.php' );
        $c->memory = (string)( getenv( 'PANOSPHP_VIEWER_CONTAINER_MEMORY' ) ?: '2g' );
        // the network of a run that may reach the network (import): a docker / podman network name
        $c->network = (string)( getenv( 'PANOSPHP_VIEWER_CONTAINER_NETWORK' ) ?: 'bridge' );
        if( !preg_match( '/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/', $c->network ) || in_array( strtolower( $c->network ), array( 'host', 'none' ), TRUE ) )
            throw new Exception( 'PANOSPHP_VIEWER_CONTAINER_NETWORK: the name of a network (not host / none)' );
        // DNS servers of a run with network (internal names: AD domain controllers, firewalls) - otherwise the runtime
        // decides (Docker: the resolver of the host, or 8.8.8.8 when the host has only a local one like systemd-resolved)
        foreach( preg_split( '/[\s,]+/', trim( (string)getenv( 'PANOSPHP_VIEWER_CONTAINER_DNS' ) ), -1, PREG_SPLIT_NO_EMPTY ) as $ip )
        {
            if( filter_var( $ip, FILTER_VALIDATE_IP ) === FALSE )
                throw new Exception( 'PANOSPHP_VIEWER_CONTAINER_DNS: IP addresses of DNS servers (' . $ip . ')' );
            $c->dns[] = $ip;
        }
        $c->cpus = (string)( getenv( 'PANOSPHP_VIEWER_CONTAINER_CPUS' ) ?: '2' );
        $c->user = (string)( getenv( 'PANOSPHP_VIEWER_CONTAINER_USER' ) ?: ( function_exists( 'posix_getuid' ) ? posix_getuid() . ':' . posix_getgid() : '' ) );
        if( !preg_match( '#^/[A-Za-z0-9._/-]+\.php$#', $c->tool ) || !preg_match( '/^[0-9]+[bkmg]?$/', $c->memory ) || !preg_match( '/^[0-9]+(\.[0-9]+)?$/', $c->cpus )
            || !preg_match( '/^([0-9]+:[0-9]+)?$/', $c->user ) )
            throw new Exception( 'PANOSPHP_VIEWER_CONTAINER_TOOL / _MEMORY / _CPUS / _USER: not a valid value' );
        // the containers of this installation (clean up after a stop of the job runner)
        $c->label = 'panosphp-viewer=' . substr( hash( 'sha256', $dataDir ), 0, 16 );
        return $c;
    }

    public static function name( string $jid ): string
    {
        return 'panosphp-run-' . $jid;
    }

    private function mount( string $sub, string $target, bool $readOnly ): string
    {
        if( $this->data[0] === '/' )
            $m = 'type=bind,src=' . $this->data . '/' . $sub . ',dst=' . $target;
        else
            $m = 'type=volume,src=' . $this->data . ',dst=' . $target . ',volume-subpath=' . $sub;
        return $m . ( $readOnly ? ',readonly' : '' );
    }

    /**
     * @param array $job from ViewerApp::runnerTake(): pid, jid, file, tool (pan-os-php type; default: type), rawArgs (with %FILES% / %JOB%),
     *                   image (a NAME of PANOSPHP_VIEWER_CONTAINER_IMAGES; '' / not set: the image of the viewer)
     * @return string[] argument array for proc_open (no shell)
     */
    public function runCommand( array $job ): array
    {
        foreach( array( 'pid', 'jid' ) as $k )
            if( !preg_match( '/^[0-9a-f]{32}$/', (string)$job[$k] ) )
                throw new Exception( 'container: invalid ' . $k );
        if( ( $job['file'] !== null && !preg_match( '/^[0-9a-f]{32}\.xml$/', (string)$job['file'] ) ) || !preg_match( '/^[a-z-]+$/', (string)( $job['tool'] ?? $job['type'] ) ) )
            throw new Exception( 'container: invalid job' );
        // another image: only by its name in the list of the administrator - a job never carries an image reference
        $image = $this->image;
        $name = (string)( $job['image'] ?? '' );
        if( $name !== '' )
        {
            if( !isset( $this->images[$name] ) )
                throw new Exception( 'image "' . substr( preg_replace( '/[^a-z0-9-]/', '', $name ), 0, 21 ) . '" is not in the list of this installation (PANOSPHP_VIEWER_CONTAINER_IMAGES)' );
            $image = $this->images[$name];
        }
        $args = array();
        foreach( $job['rawArgs'] as $a )
            $args[] = str_replace( array( '%FILES%', '%JOB%', '%PROJECT%' ), array( '/project/files', '/job', '/project' ), $a );

        $cmd = array( $this->program, 'run', '--rm', '--name', self::name( $job['jid'] ), '--label', $this->label,
            // a network only for a step that must reach a firewall / Panorama / SCM (import; allowed by the administrator)
            '--network', !empty( $job['network'] ) ? $this->network : 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
            '--pids-limit', '256', '--memory', $this->memory, '--cpus', $this->cpus,
            '--tmpfs', '/tmp:rw,noexec,nosuid,size=256m',
            '--mount', $this->mount( 'projects/' . $job['pid'], '/project', TRUE ),
            '--mount', $this->mount( 'projects/' . $job['pid'] . '/jobs/' . $job['jid'], '/job', FALSE ),
            '--workdir', '/job', '--env', 'HOME=/job', '--env', 'TMPDIR=/job', '--env', 'PANOSPHP_LOG_DIR=/job/log',
            // the cache of predefined.xml (PH::predefinedCacheDir()) in the tmpfs of the run: shared by the calls of the
            // run (the steps of a playbook), gone with the container - not in TMPDIR (/job: it would stay in the project)
            '--env', 'PANOSPHP_CACHE_DIR=/tmp/pan-os-php-cache' );
        if( !empty( $job['network'] ) )
            foreach( $this->dns as $ip )
                array_push( $cmd, '--dns', $ip );
        // a run type of a plug-in that needs its files: the folder of the plug-in read-only at /plugin (a plug-in shipped in
        // the image is there already)
        if( !empty( $job['pluginPackage'] ) )
        {
            // an encrypted plug-in: the package file read-only, the licence as environment; the run decrypts in memory
            if( !preg_match( '/^[a-z][a-z0-9]{1,30}$/', (string)( $job['plugin'] ?? '' ) ) || !preg_match( '#^[A-Za-z0-9+/=: _.-]{40,20000}$#', (string)( $job['licence'] ?? '' ) ) )
                throw new Exception( 'container: invalid plug-in package' );
            if( $this->plugins === '' )
                throw new Exception( 'PANOSPHP_VIEWER_CONTAINER_PLUGINS is not set (the folder of the plug-ins on the host)' );
            array_push( $cmd, '--mount', 'type=bind,src=' . $this->plugins . '/' . $job['plugin'] . '.ppp,dst=/plugins/' . $job['plugin'] . '.ppp,readonly',
                '--env', 'PANOSPHP_PLUGIN_PACKAGES=/plugins/' . $job['plugin'] . '.ppp', '--env', 'PANOSPHP_LICENSE=' . $job['licence'] );
            foreach( $job['rawEnv'] ?? array() as $k => $v )
                if( preg_match( '/^PANOSPHP_[A-Z0-9_]{1,40}$/', (string)$k ) && strpos( (string)$k, 'PANOSPHP_VIEWER_' ) !== 0 )
                    array_push( $cmd, '--env', $k . '=' . str_replace( '%PLUGIN%', 'ppp://' . $job['plugin'], (string)$v ) );
        }
        elseif( count( $job['rawEnv'] ?? array() ) )
        {
            if( !preg_match( '/^[a-z][a-z0-9]{1,30}$/', (string)( $job['plugin'] ?? '' ) ) )
                throw new Exception( 'container: invalid plug-in' );
            if( !empty( $job['pluginBuiltin'] ) )
                $where = dirname( $this->tool ) . '/develop/config-viewer/plugins/' . $job['plugin'];
            else
            {
                if( $this->plugins === '' )
                    throw new Exception( 'PANOSPHP_VIEWER_CONTAINER_PLUGINS is not set (the folder of the plug-ins on the host)' );
                array_push( $cmd, '--mount', 'type=bind,src=' . $this->plugins . '/' . $job['plugin'] . ',dst=/plugin,readonly' );
                $where = '/plugin';
            }
            foreach( $job['rawEnv'] as $k => $v )
                if( preg_match( '/^PANOSPHP_[A-Z0-9_]{1,40}$/', (string)$k ) && strpos( (string)$k, 'PANOSPHP_VIEWER_' ) !== 0 )
                    array_push( $cmd, '--env', $k . '=' . str_replace( '%PLUGIN%', $where, (string)$v ) );
        }
        // App-ID database / MaxMind data (PANOSPHP_PREDEFINED_XML, PANOSPHP_GEOIP_DIR): the data of the installation
        // read-only at /central, of the project in /project; a run that fetches them writes into /job
        $central = FALSE;
        foreach( $job['runEnv'] ?? array() as $k => $v )
        {
            if( !in_array( $k, array( 'PANOSPHP_PREDEFINED_XML', 'PANOSPHP_GEOIP_DIR' ), TRUE ) || !preg_match( '#^%(JOB|PROJECT|CENTRAL)%/[a-z0-9._/-]{1,80}$#', (string)$v ) || strpos( (string)$v, '..' ) !== FALSE )
                throw new Exception( 'container: invalid environment of the run' );
            $central = $central || strpos( (string)$v, '%CENTRAL%' ) === 0;
            array_push( $cmd, '--env', $k . '=' . str_replace( array( '%JOB%', '%PROJECT%', '%CENTRAL%' ), array( '/job', '/project', '/central' ), (string)$v ) );
        }
        if( $central )
            array_push( $cmd, '--mount', $this->mount( 'central', '/central', TRUE ) );
        if( $this->user !== '' )
            array_push( $cmd, '--user', $this->user );
        array_push( $cmd, '--entrypoint', 'php', $image, $this->tool, 'type=' . ( $job['tool'] ?? $job['type'] ) );
        // a run type of a plug-in without a version has no in=
        if( $job['file'] !== null )
            $cmd[] = 'in=/project/' . $job['file'];
        return array_merge( $cmd, $args );
    }

    /**
     * the id of an image as the runtime has it now (docker / podman image inspect); null: not there (not pulled yet)
     * @param string $name a name of PANOSPHP_VIEWER_CONTAINER_IMAGES, '' / '@viewer': the image of the viewer
     */
    public function imageId( string $name ): ?string
    {
        $image = $name === '' || $name === '@viewer' ? $this->image : ( $this->images[$name] ?? null );
        if( $image === null )
            return null;
        $id = trim( self::quiet( array( $this->program, 'image', 'inspect', '--format', '{{.Id}}', $image ) ) );
        return preg_match( '/^(sha256:)?[0-9a-f]{64}$/', $id ) ? $id : null;
    }

    /** @return array<string,?string> the ids of all images: '@viewer' and the names of PANOSPHP_VIEWER_CONTAINER_IMAGES */
    public function imageIds(): array
    {
        $out = array( '@viewer' => $this->imageId( '' ) );
        foreach( array_keys( $this->images ) as $n )
            $out[$n] = $this->imageId( $n );
        return $out;
    }

    /**
     * the image of the viewer as the runtime has it: id, when it was built, the digests it was pulled with (RepoDigests -
     * compared with the registry for "a new version"), the name
     * @return array{image:string,id:?string,created:?string,digests:string[]}
     */
    public function imageInfo(): array
    {
        $raw = trim( self::quiet( array( $this->program, 'image', 'inspect', '--format', '{{.Id}}|{{.Created}}|{{json .RepoDigests}}', $this->image ) ) );
        $p = explode( '|', $raw, 3 );
        $out = array( 'image' => $this->image, 'id' => null, 'created' => null, 'digests' => array() );
        if( preg_match( '/^(sha256:)?[0-9a-f]{64}$/', $p[0] ?? '' ) )
            $out['id'] = $p[0];
        if( ( $t = strtotime( (string)( $p[1] ?? '' ) ) ) )
            $out['created'] = gmdate( 'Y-m-d\TH:i:s\Z', $t );
        foreach( (array)json_decode( (string)( $p[2] ?? '' ), TRUE ) as $d )
            if( is_string( $d ) && preg_match( '/@(sha256:[0-9a-f]{64})$/', $d, $m ) )
                $out['digests'][] = $m[1];
        $out['digests'] = array_values( array_unique( $out['digests'] ) );
        return $out;
    }

    /** is a container of this name running ? */
    public function running( string $name ): bool
    {
        return trim( self::quiet( array( $this->program, 'inspect', '--format', '{{.State.Running}}', $name ) ) ) === 'true';
    }

    /**
     * the command of the helper container of an update from the browser: the image of the viewer (just pulled) runs
     * docker/update.sh in the folder of the installation on the host (same path inside), with the docker socket and the
     * folder update/ of the data - it runs ./panosphp-viewer update, which restarts the viewer (also this job runner).
     * Not with the label of the runs (cleanup() of a job runner that starts again must not remove it).
     * @param string $old "<image> <id>" of the image before the pull: removed by the update when it is replaced
     * @return string[]
     */
    public function updateCommand( string $hostDir, string $old, string $name, string $channel = '' ): array
    {
        if( $channel !== '' && !preg_match( '/^[a-z][a-z0-9-]{0,30}$/', $channel ) )
            throw new Exception( 'not the name of a channel' );
        if( !preg_match( '#^/[A-Za-z0-9._ /@+-]{1,250}$#', $hostDir ) || strpos( $hostDir, '..' ) !== FALSE )
            throw new Exception( 'the folder of the installation is not a valid path' );
        if( $old !== '' && !preg_match( '#^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254} (sha256:)?[0-9a-f]{64}$#', $old ) )
            throw new Exception( 'not an image id' );
        $sock = (string)( getenv( 'PANOSPHP_VIEWER_HOST_SOCKET' ) ?: '/var/run/docker.sock' );
        if( !preg_match( '#^/[A-Za-z0-9._/-]{1,200}$#', $sock ) || strpos( $sock, '..' ) !== FALSE )
            throw new Exception( 'PANOSPHP_VIEWER_HOST_SOCKET: an absolute path' );
        // root: the helper reads .env of the installation (mode 600) and uses the docker socket - as ./panosphp-viewer on the host
        $cmd = array( $this->program, 'run', '--detach', '--rm', '--name', $name, '--label', 'panosphp-viewer-update=1', '--user', '0:0',
            '--network', $this->network,
            '--mount', 'type=bind,src=' . $sock . ',dst=/var/run/docker.sock',
            '--mount', 'type=bind,src=' . $hostDir . ',dst=' . $hostDir,
            '--mount', $this->mount( 'update', '/update', FALSE ),
            '--workdir', $hostDir, '--env', 'VIEWER_HOST_DIR=' . $hostDir, '--env', 'VIEWER_UPDATE_OLD=' . $old );
        // a proxy of the host for the download (the daemon pulls with its own settings; this is for anything else)
        foreach( array( 'HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY' ) as $k )
            if( ( $v = (string)getenv( $k ) ) !== '' && preg_match( '#^[A-Za-z0-9._:/@,*%+-]{1,500}$#', $v ) )
                array_push( $cmd, '--env', $k . '=' . $v );
        // the change of the channel (Account, Version): the helper runs ./panosphp-viewer channel <name> instead of update
        if( $channel !== '' )
            array_push( $cmd, '--env', 'VIEWER_UPDATE_CHANNEL=' . $channel );
        array_push( $cmd, '--entrypoint', '/bin/bash', $this->image, dirname( $this->tool ) . '/develop/config-viewer/docker/update.sh' );
        return $cmd;
    }

    /** starts the helper container; null: started, else the error */
    public function updateHelper( string $hostDir, string $old, string $name, string $channel = '' ): ?string
    {
        try
        {
            $cmd = $this->updateCommand( $hostDir, $old, $name, $channel );
        }
        catch( Exception $e )
        {
            return $e->getMessage();
        }
        // a helper left over from an earlier try
        self::quiet( array( $this->program, 'rm', '--force', $name ) );
        $p = @proc_open( $cmd, array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'pipe', 'w' ) ), $pipes );
        if( !is_resource( $p ) )
            return $this->program . ' can not be started';
        $err = trim( (string)stream_get_contents( $pipes[2] ) );
        return proc_close( $p ) === 0 ? null : ( $err !== '' ? $err : $this->program . ' run failed' );
    }

    /** stop the container of a run (cancel, time limit, delete) */
    public function kill( string $jid ): void
    {
        if( preg_match( '/^[0-9a-f]{32}$/', $jid ) )
            self::quiet( array( $this->program, 'rm', '--force', self::name( $jid ) ) );
    }

    /** containers left from a stopped job runner */
    public function cleanup(): void
    {
        $out = self::quiet( array( $this->program, 'ps', '--all', '--quiet', '--filter', 'label=' . $this->label ) );
        foreach( preg_split( '/\s+/', trim( $out ), -1, PREG_SPLIT_NO_EMPTY ) as $id )
            if( preg_match( '/^[0-9a-f]{6,64}$/', $id ) )
                self::quiet( array( $this->program, 'rm', '--force', $id ) );
    }

    /** is the runtime reachable ? - error text or null */
    public function check(): ?string
    {
        $p = @proc_open( array( $this->program, 'version' ), array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'pipe', 'w' ) ), $pipes );
        if( !is_resource( $p ) )
            return $this->program . ' can not be started';
        $err = trim( (string)stream_get_contents( $pipes[2] ) );
        return proc_close( $p ) === 0 ? null : ( $err !== '' ? $err : $this->program . ' version failed' );
    }

    private static function quiet( array $cmd ): string
    {
        $p = @proc_open( $cmd, array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'pipe', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) ), $pipes );
        if( !is_resource( $p ) )
            return '';
        $out = (string)stream_get_contents( $pipes[1] );
        proc_close( $p );
        return $out;
    }
}
