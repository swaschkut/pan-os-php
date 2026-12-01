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
 * Diagnostics of the installation (help page "Support file"): is the job runner alive, why do runs wait in the queue,
 * maintenance / update / offline mode, the last connection tests, errors of the web part, disk space.
 *
 *  - made by the web part itself (or bin/diagnostics.php), never as a run: it works while the queue is stuck
 *  - the job runner reports into <data>/diagnostics/: jobs-status.json (every few seconds, also a failed start) and
 *    jobs.log (its own log: start, runs started / finished, errors - next to "docker logs")
 *  - Account, Diagnostics (administrators): the problems found, the details, an encrypted file for the support
 *    (the support key of the support file); a support file of a project has the part of it that is no other project's
 *  - never in it: API keys, secrets, passwords, sessions, the key store, names of users (only their id)
 */
trait ViewerAppDiagnostics
{
    /** the job runner has not reported for longer than this: it does not run */
    public static int $diagRunnerStale = 60;
    /** jobs.log is moved to jobs.log.1 at this size */
    const DIAG_LOG_MAX = 1048576;
    /** the last connection tests kept */
    const DIAG_CONNTEST_KEEP = 20;

    private function diagDir(): string
    {
        $d = $this->dataDir . '/diagnostics';
        if( !is_dir( $d ) )
            @mkdir( $d, 0700, TRUE );
        return $d;
    }

    private function diagRead( string $name ): ?array
    {
        $f = $this->diagDir() . '/' . $name;
        $j = is_file( $f ) && !is_link( $f ) ? json_decode( (string)@file_get_contents( $f ), TRUE ) : null;
        return is_array( $j ) ? $j : null;
    }

    private function diagWrite( string $name, array $data ): void
    {
        $f = $this->diagDir() . '/' . $name;
        $tmp = $f . '.' . getmypid();
        if( @file_put_contents( $tmp, json_encode( $data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE ) . "\n" ) !== FALSE )
            @rename( $tmp, $f );
    }

    // ------------------------------------------------------------------ the job runner reports (bin/jobs.php)

    /** the state of the job runner (bin/jobs.php: every few seconds and when it changes; 'failed': it could not start) */
    public function runnerStatus( array $s ): void
    {
        $this->diagWrite( 'jobs-status.json', array( 'at' => time(), 'pid' => getmypid() ) + $s );
    }

    /** a line in the log of the job runner (diagnostics/jobs.log, with time; the folders of the installation hidden) */
    public function runnerLog( string $line ): void
    {
        $f = $this->diagDir() . '/jobs.log';
        if( is_file( $f ) && filesize( $f ) > self::DIAG_LOG_MAX )
            @rename( $f, $f . '.1' );
        @file_put_contents( $f, gmdate( 'Y-m-d H:i:s' ) . 'Z ' . $this->hidePaths( preg_replace( '/[\x00-\x08\x0B-\x1F\x7F]/', ' ', $line ) ) . "\n", FILE_APPEND );
    }

    /** a connection test (Account): its result without the trace - the last DIAG_CONNTEST_KEEP */
    private function diagConnTest( array $user, string $target, ?int $port, string $mode, bool $ok, array $summary ): void
    {
        $all = $this->diagRead( 'conntest.json' ) ?? array();
        array_unshift( $all, array( 'at' => time(), 'user_id' => isset( $user['id'] ) ? (int)$user['id'] : null, 'target' => $target, 'port' => $port,
            'mode' => $mode, 'ok' => $ok, 'summary' => array_map( function( $s ) { return substr( (string)$s, 0, 400 ); }, array_slice( $summary, 0, 10 ) ) ) );
        $this->diagWrite( 'conntest.json', array_slice( $all, 0, self::DIAG_CONNTEST_KEEP ) );
    }

    private static function diagTail( string $f, int $lines ): array
    {
        if( !is_file( $f ) || is_link( $f ) )
            return array();
        $s = (int)filesize( $f );
        $t = (string)file_get_contents( $f, FALSE, null, max( 0, $s - 200000 ) );
        $all = preg_split( '/\r?\n/', rtrim( $t, "\n" ) );
        if( $s > 200000 )
            array_shift( $all );
        return array_slice( $all, -$lines );
    }

    // ------------------------------------------------------------------ the diagnostics

    /**
     * the diagnostics: $project null - the whole installation (administrator); a project row - only what is no other
     * project's (counts of the queue, the state of the job runner, the runs of this project) for its support file
     * @return array{created:string,problems:array,...}
     */
    public function diagnostics( ?array $project = null ): array
    {
        $now = time();
        $rel = PH::frameworkRelease();
        $out = array( 'format' => 1, 'created' => gmdate( 'Y-m-d\TH:i:s\Z', $now ), 'scope' => $project === null ? 'installation' : 'project',
            'viewer' => array( 'version' => PH::frameworkVersion(), 'release' => is_string( $rel[0] ?? null ) ? $rel[0] : null,
                'git' => trim( (string)@shell_exec( 'git -C ' . escapeshellarg( $this->repoDir ) . ' log -1 --format=%H%x20%cs 2>/dev/null' ) ) ?: null,
                'image' => self::updateImageName() ?: null, 'php' => PHP_VERSION, 'os' => php_uname( 's' ) . ' ' . php_uname( 'r' ) . ' ' . php_uname( 'm' ),
                'container' => getenv( 'PANOSPHP_VIEWER_CONTAINER' ) ?: null,
                'extensions' => array_values( array_filter( array( 'curl', 'zip', 'sodium', 'pdo_sqlite', 'pcntl', 'openssl', 'mbstring' ), function( $e ) { return !extension_loaded( $e ); } ) ) ),
            'problems' => array() );
        $problem = function( string $level, string $text ) use ( &$out ) { $out['problems'][] = array( 'level' => $level, 'text' => $text ); };
        foreach( $out['viewer']['extensions'] as $e )
            $problem( in_array( $e, array( 'curl', 'zip', 'sodium', 'pdo_sqlite' ), TRUE ) ? 'error' : 'info', 'PHP extension ' . $e . ' is missing' );
        $out['viewer']['missing_extensions'] = $out['viewer']['extensions'];
        unset( $out['viewer']['extensions'] );

        // the job runner
        $st = $this->diagRead( 'jobs-status.json' );
        $local = $this->updateRead( 'local.json' );
        $runner = array( 'reported' => $st !== null, 'age' => $st !== null ? $now - (int)( $st['at'] ?? 0 ) : null );
        if( $st !== null )
            foreach( array( 'state', 'started', 'pid', 'parallel', 'timeout', 'container', 'image', 'running', 'hold', 'error', 'error_at', 'db_errors' ) as $k )
                if( array_key_exists( $k, $st ) )
                    $runner[$k] = $st[$k];
        if( $local !== null )
            $runner['image_check'] = array( 'age' => $now - (int)( $local['checked'] ?? 0 ), 'update_possible' => !empty( $local['possible'] ), 'why' => $local['why'] ?? null );
        if( $st === null )
            $problem( 'error', $local !== null && $now - (int)( $local['checked'] ?? 0 ) < 900
                ? 'the job runner runs, but is an older one (it reports no state) - ./panosphp-viewer restart'
                : 'the job runner has never reported - does the container "jobs" run? ./panosphp-viewer status, ./panosphp-viewer logs jobs' );
        elseif( ( $st['state'] ?? '' ) === 'failed' )
            $problem( 'error', 'the job runner could not start: ' . ( $st['error'] ?? '?' ) . ' (' . self::diagAgo( $runner['age'] ) . ') - runs stay in the queue' );
        elseif( ( $st['state'] ?? '' ) === 'stopped' )
            $problem( 'error', 'the job runner was stopped ' . self::diagAgo( $runner['age'] ) . ' and has not started again - runs stay in the queue' );
        elseif( $runner['age'] > self::$diagRunnerStale )
            $problem( 'error', 'the job runner has not reported for ' . self::diagAgo( $runner['age'], FALSE ) . ' - it does not run (./panosphp-viewer status, ./panosphp-viewer logs jobs)' );
        elseif( !empty( $st['error'] ) && $now - (int)( $st['error_at'] ?? 0 ) < 3600 )
            $problem( 'warning', 'the job runner: ' . $st['error'] . ' (' . self::diagAgo( $now - (int)$st['error_at'] ) . ')' );
        $out['runner'] = $runner;

        // maintenance, update, offline, network
        $m = $this->maintenanceInfo( FALSE );
        $state = $this->updateRead( 'state.json' ) ?? array( 'state' => 'idle' );
        $req = $this->updateRead( 'request.json' );
        $offline = $this->offlineGet();
        $net = $this->networkGet();
        $out['modes'] = array( 'maintenance' => $m !== null ? array( 'at' => $m['at'], 'reason' => $m['reason'] ) : null,
            'update' => array( 'state' => $req !== null && !in_array( $state['state'] ?? '', self::UPDATE_ACTIVE, TRUE ) ? 'requested' : ( $state['state'] ?? 'idle' ),
                'changed' => $state['changed'] ?? ( $req['at'] ?? null ), 'message' => isset( $state['message'] ) ? substr( (string)$state['message'], 0, 500 ) : null ),
            'offline' => array( 'on' => $offline['on'], 'fixed' => $offline['fixed'], 'at' => $offline['at'] ),
            'network' => array( 'enabled' => $net['enabled'], 'users' => $net['users'], 'conntest' => $net['conntest'], 'allow' => count( $net['allow'] ), 'deny' => count( $net['deny'] ) ) );
        if( $m !== null )
            $problem( 'warning', 'maintenance mode is on since ' . gmdate( 'Y-m-d H:i', (int)$m['at'] ) . 'Z' . ( $m['reason'] !== '' ? ' (' . $m['reason'] . ')' : '' ) . ' - runs wait in the queue until it ends' );
        if( in_array( $out['modes']['update']['state'], array_merge( array( 'requested' ), self::UPDATE_ACTIVE ), TRUE ) )
            $problem( 'warning', 'an update of the viewer is ' . $out['modes']['update']['state'] . ' - no new runs start meanwhile' );
        if( $offline['on'] )
            $problem( 'info', 'offline mode is on - nothing goes to the internet (SCM, PANW data, update check); firewalls as before' );
        if( !$net['enabled'] )
            $problem( 'info', 'network for runs is off - imports from devices are refused' );

        // the queue: counts of the installation; the runs - of the installation (administrator) or of the project
        $counts = array();
        foreach( $this->q( "SELECT state, COUNT(*) AS c FROM jobs WHERE state IN ('waiting','queued','running') GROUP BY state" )->fetchAll() as $r )
            $counts[$r['state']] = (int)$r['c'];
        $oldest = $this->q( "SELECT MIN(created) AS t FROM jobs WHERE state = 'queued'" )->fetch();
        $out['queue'] = array( 'counts' => $counts + array( 'waiting' => 0, 'queued' => 0, 'running' => 0 ),
            'oldest_queued' => $oldest && $oldest['t'] !== null ? $now - (int)$oldest['t'] : null );
        $where = $project === null ? '' : ' AND j.project_id = ' . (int)$project['id'];
        $runs = array();
        foreach( $this->q( "SELECT j.jid, j.type, j.state, j.created, j.started, j.user_id, p.pid FROM jobs j JOIN projects p ON p.id = j.project_id
            WHERE j.state IN ('waiting','queued','running')" . $where . " ORDER BY j.state = 'running' DESC, j.id LIMIT 100" )->fetchAll() as $r )
            $runs[] = array( 'jid' => $r['jid'], 'type' => $r['type'], 'state' => $r['state'], 'pid' => $r['pid'], 'user_id' => $r['user_id'] !== null ? (int)$r['user_id'] : null,
                'waits' => $now - (int)$r['created'], 'runs_for' => $r['started'] !== null && $r['state'] === 'running' ? $now - (int)$r['started'] : null );
        $out['queue']['runs'] = $runs;
        $parallel = (int)( $st['parallel'] ?? 0 );
        $timeout = (int)( $st['timeout'] ?? 3600 );
        if( $out['queue']['oldest_queued'] !== null && $out['queue']['oldest_queued'] > 600 )
        {
            if( $parallel > 0 && (int)( $counts['running'] ?? 0 ) >= $parallel )
                $problem( 'warning', 'all ' . $parallel . ' places of the job runner are taken by running runs - the oldest queued run waits for ' . self::diagAgo( $out['queue']['oldest_queued'], FALSE ) );
            $problem( 'warning', ( $counts['queued'] ?? 0 ) . ' run(s) in the queue, the oldest for ' . self::diagAgo( $out['queue']['oldest_queued'], FALSE ) );
        }
        foreach( $this->q( "SELECT jid, type, started FROM jobs WHERE state = 'running' AND started < ?", array( $now - $timeout - 300 ) )->fetchAll() as $r )
            $problem( 'warning', 'run ' . substr( $r['jid'], 0, 8 ) . ' (' . $r['type'] . ') runs for ' . self::diagAgo( $now - (int)$r['started'], FALSE ) . ' - longer than the time limit of the job runner (is it stuck?)' );

        // failed runs of the last 24 hours (errors with the folders hidden)
        $out['failed_runs'] = array();
        foreach( $this->q( "SELECT j.jid, j.type, j.error, j.finished, p.pid FROM jobs j JOIN projects p ON p.id = j.project_id WHERE j.state = 'failed' AND j.finished > ?" . $where
            . ' ORDER BY j.finished DESC LIMIT 30', array( $now - 86400 ) )->fetchAll() as $r )
            $out['failed_runs'][] = array( 'jid' => $r['jid'], 'type' => $r['type'], 'pid' => $r['pid'], 'finished' => (int)$r['finished'], 'error' => $this->hidePaths( substr( (string)$r['error'], 0, 500 ) ) );

        // disk of the data folder, size of the database
        $free = @disk_free_space( $this->dataDir );
        $total = @disk_total_space( $this->dataDir );
        $out['disk'] = array( 'free' => $free !== FALSE ? (int)$free : null, 'total' => $total !== FALSE ? (int)$total : null,
            'database' => is_file( $this->dataDir . '/viewer.sqlite' ) ? (int)filesize( $this->dataDir . '/viewer.sqlite' ) : null );
        if( $free !== FALSE && ( $free < 1073741824 || ( $total && $free / $total < 0.05 ) ) )
            $problem( 'error', 'the disk of the data folder is almost full: ' . round( $free / 1048576 ) . ' MB free' );

        if( $project !== null )
            return $out;

        // administrator: the last connection tests, errors of the web part (audit), the log of the job runner
        $out['conntests'] = $this->diagRead( 'conntest.json' ) ?? array();
        $out['web_errors'] = array();
        foreach( $this->q( 'SELECT ts, method, route, status FROM audit WHERE status >= 500 AND ts > ? ORDER BY id DESC LIMIT 30', array( $now - 7 * 86400 ) )->fetchAll() as $a )
            $out['web_errors'][] = array( 'ts' => (int)$a['ts'], 'method' => $a['method'], 'route' => $a['route'], 'status' => (int)$a['status'] );
        $out['users'] = array( 'users' => (int)$this->q( 'SELECT COUNT(*) AS c FROM users' )->fetch()['c'], 'admins' => (int)$this->q( 'SELECT COUNT(*) AS c FROM users WHERE is_admin = 1' )->fetch()['c'] );
        $out['jobs_log'] = self::diagTail( $this->diagDir() . '/jobs.log', 300 );
        return $out;
    }

    private static function diagAgo( ?int $s, bool $ago = TRUE ): string
    {
        if( $s === null )
            return '?';
        $t = $s < 120 ? $s . ' s' : ( $s < 7200 ? round( $s / 60 ) . ' min' : ( $s < 172800 ? round( $s / 3600, 1 ) . ' h' : round( $s / 86400, 1 ) . ' days' ) );
        return $ago ? $t . ' ago' : $t;
    }

    /**
     * the diagnostics as an encrypted file for the support (support key of the support file; support-file-read opens
     * it). $host: what the command line adds from outside the containers (docker compose ps, logs).
     * @return array{name:string,data:string}
     */
    public function diagnosticsFile( string $note = '', string $host = '' ): array
    {
        if( !class_exists( 'SupportFile' ) )
            require_once $this->repoDir . '/lib/misc-classes/SupportFile.php';
        $d = $this->diagnostics();
        $texts = array( 'diagnostics.json' => json_encode( $d, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE ) . "\n" );
        if( $host !== '' )
            // secrets of a command line or address in a log line: masked
            $texts['host.txt'] = preg_replace( '/((?:password|passwd|secret|token|apikey|api_key|key)=)[^&\s"\']+/i', '$1********', $this->hidePaths( substr( $host, -2000000 ) ) );
        try
        {
            $data = SupportFile::build( $texts, array( 'note' => substr( $note, 0, 4000 ), 'kind' => 'diagnostics' ) );
        }
        catch( Exception $e )
        {
            throw new ViewerException( $e->getMessage(), 400 );
        }
        return array( 'name' => 'diagnostics-' . gmdate( 'Y-m-d-His' ) . 'Z.tsf', 'data' => $data );
    }
}
