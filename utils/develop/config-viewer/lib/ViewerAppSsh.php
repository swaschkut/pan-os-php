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
 * the SSH console (tab SSH, docs/14-ssh-console.md) - an interactive CLI session of a person on a firewall / Panorama.
 *
 * - Only a person in the browser (session); never an API token, never MCP. On for every user; an administrator can
 *   switch it off per user (Account, Users: column SSH).
 * - The device must be allowed for this user by the network rules of the viewer (allow / deny list, own hosts) - the
 *   same check as the runs that reach a device.
 * - Credentials: a saved SSH login of the key manager (kind ssh: user@host, port, password - encrypted, personal), or
 *   host / user / password typed in: saved for the user after a successful login. The password never goes back to the
 *   browser and never into a file or the audit log.
 * - Host key: the fingerprint of the first login is kept per user, host and port; another one later stops the
 *   connection before the password is sent.
 * - The session runs in a process of its own (bin/ssh-session.php, started by bin/service.php); the browser sends the
 *   keys (input) and fetches the output (long poll). The CLI of the device does completion, configure mode, … itself.
 *   This console writes to the device directly (configure / commit) - as the user's own terminal would.
 * - Audit log: start and end of a session (target, user name, saved login), not the keys typed.
 * - Transcript (optional, per session): the output of the device in a file only the user sees, until he deletes it.
 */
trait ViewerAppSsh
{
    /** why this user can not use the console now (null: he can) */
    public function sshRefusal( array $user ): ?string
    {
        if( isset( $user['token'] ) )
            return 'not available with an API token';
        $u = $this->q( 'SELECT ssh_off FROM users WHERE id = ?', array( $user['id'] ) )->fetch();
        if( !$u || !empty( $u['ssh_off'] ) )
            return 'the SSH console is switched off for your account (an administrator switches it on: Account, Users)';
        return null;
    }

    private function sshNeed( array $user ): void
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $why = $this->sshRefusal( $user );
        if( $why !== null )
            throw new ViewerException( $why, 403 );
    }

    private static function sshIdleSeconds(): int
    {
        return max( 1, (int)( getenv( 'PANOSPHP_VIEWER_SSH_IDLE_MIN' ) ?: self::SSH_IDLE_MIN ) ) * 60;
    }

    private function sshFiles( string $sid ): array
    {
        return array( 'sock' => $this->dataDir . '/run/ssh-' . $sid . '.sock', 'pid' => $this->dataDir . '/ssh/' . $sid . '.pid' );
    }

    private function sshTranscriptPath( array $user, string $sid ): string
    {
        return $this->dataDir . '/ssh/transcripts/' . (int)$user['id'] . '/' . $sid . '.log';
    }

    /** sessions whose process has ended (device closed it, idle, crash, restart) are marked ended */
    private function sshReap(): void
    {
        foreach( $this->q( 'SELECT id, sid, started FROM ssh_sessions WHERE ended IS NULL' )->fetchAll() as $s )
        {
            $f = $this->sshFiles( $s['sid'] );
            // a session being started has no process for a moment
            if( !is_file( $f['pid'] ) && !file_exists( $f['sock'] ) && (int)$s['started'] < time() - 60 )
                $this->q( 'UPDATE ssh_sessions SET ended = ? WHERE id = ?', array( time(), $s['id'] ) );
        }
    }

    private static function sshSessionPublic( array $s ): array
    {
        return array( 'sid' => $s['sid'], 'host' => $s['host'], 'port' => (int)$s['port'], 'user' => $s['username'], 'kid' => $s['kid'],
            'fingerprint' => $s['fingerprint'], 'transcript' => (bool)$s['transcript'], 'started' => (int)$s['started'],
            'ended' => $s['ended'] !== null ? (int)$s['ended'] : null );
    }

    /** the SSH tab: may the user, his saved SSH logins, his sessions (running first), transcripts, known host keys */
    public function sshInfo( array $user ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $this->sshReap();
        $logins = array();
        foreach( $this->keyList( $user ) as $k )
            if( $k['kind'] === 'ssh' )
            {
                $at = strrpos( $k['target'], '@' );
                $logins[] = array( 'kid' => $k['kid'], 'label' => $k['label'], 'user' => substr( $k['target'], 0, $at ), 'host' => substr( $k['target'], $at + 1 ),
                    'port' => $k['port'] ?? 22, 'last_used' => $k['last_used'], 'refused' => $this->networkRefusal( 'panos', substr( $k['target'], $at + 1 ), $user ) );
            }
        $sessions = array();
        $transcripts = array();
        foreach( $this->q( 'SELECT * FROM ssh_sessions WHERE user_id = ? ORDER BY (ended IS NULL) DESC, started DESC LIMIT 200', array( $user['id'] ) )->fetchAll() as $s )
        {
            if( $s['ended'] === null )
                $sessions[] = self::sshSessionPublic( $s );
            $f = $this->sshTranscriptPath( $user, $s['sid'] );
            if( !empty( $s['transcript'] ) && is_file( $f ) )
                $transcripts[] = self::sshSessionPublic( $s ) + array( 'size' => (int)filesize( $f ) );
        }
        $hostkeys = array();
        foreach( $this->q( 'SELECT host, port, fingerprint, created FROM ssh_hostkeys WHERE user_id = ? ORDER BY host, port', array( $user['id'] ) )->fetchAll() as $h )
            $hostkeys[] = array( 'host' => $h['host'], 'port' => (int)$h['port'], 'fingerprint' => $h['fingerprint'], 'created' => (int)$h['created'] );
        return array( 'allowed' => $this->sshRefusal( $user ) === null, 'why' => $this->sshRefusal( $user ), 'logins' => $logins, 'sessions' => $sessions,
            'transcripts' => $transcripts, 'hostkeys' => $hostkeys, 'max' => self::sshMaxUser(), 'idle_min' => (int)( self::sshIdleSeconds() / 60 ) );
    }

    private static function sshMaxUser(): int
    {
        return max( 1, (int)( getenv( 'PANOSPHP_VIEWER_SSH_MAX' ) ?: self::SSH_MAX_USER ) );
    }

    private static function sshUserName( $v ): string
    {
        if( !is_string( $v ) || !preg_match( '/^[A-Za-z0-9][A-Za-z0-9._@\\\\-]{0,63}$/', $v ) )
            throw new ViewerFieldException( 'user: 1-64 characters, letters, digits and . _ @ \\ -', array( 'user' => 'letters, digits and . _ @ \\ -' ) );
        return $v;
    }

    /**
     * a new console: {kid} (a saved SSH login) or {host, port, user, password} (saved after a successful login), and
     * transcript (bool), cols, rows. Answers the session (sid) - or why it did not connect.
     */
    public function sshOpen( array $user, array $in ): array
    {
        $this->sshNeed( $user );
        $kid = null;
        $save = FALSE;
        if( isset( $in['kid'] ) && $in['kid'] !== '' && $in['kid'] !== null )
        {
            $k = $this->q( 'SELECT * FROM user_keys WHERE kid = ? AND user_id = ? AND kind = ?', array( self::str( $in['kid'] ), $user['id'], 'ssh' ) )->fetch();
            if( !$k )
                throw new ViewerException( 'saved SSH login not found', 404 );
            $at = strrpos( $k['target'], '@' );
            $username = substr( $k['target'], 0, $at );
            $host = substr( $k['target'], $at + 1 );
            $port = $k['port'] !== null ? (int)$k['port'] : 22;
            $password = $this->unseal( $k['secret'] );
            if( $password === null )
                throw new ViewerException( 'the password of this SSH login can not be read (key of the installation changed?) - enter it again', 400 );
            $kid = $k['kid'];
        }
        else
        {
            try
            {
                $host = self::keyTarget( 'panos', $in['host'] ?? null );
            }
            catch( ViewerException $e )
            {
                throw new ViewerFieldException( 'host: host name or IP address of the firewall / Panorama', array( 'host' => 'host name or IP address' ) );
            }
            $username = self::sshUserName( $in['user'] ?? null );
            $port = 22;
            if( isset( $in['port'] ) && $in['port'] !== '' && $in['port'] !== null )
            {
                if( !ctype_digit( self::str( $in['port'] ) ) || (int)$in['port'] < 1 || (int)$in['port'] > 65535 )
                    throw new ViewerFieldException( 'port: 1-65535', array( 'port' => '1-65535' ) );
                $port = (int)$in['port'];
            }
            $password = $in['password'] ?? null;
            if( !is_string( $password ) || $password === '' || strlen( $password ) > 1000 || preg_match( '/[\x00-\x1F\x7F]/', $password ) )
                throw new ViewerFieldException( 'password: 1-1000 characters, no control characters', array( 'password' => 'needed' ) );
            // the label of the login that is saved: checked now, not after the login
            if( trim( self::str( $in['label'] ?? '' ) ) !== '' )
                self::checkLabel( trim( self::str( $in['label'] ) ), 'label' );
            $save = TRUE;
        }
        $why = $this->networkRefusal( 'panos', $host, $user );
        if( $why !== null )
            throw new ViewerException( $why, 403 );

        $this->sshReap();
        if( (int)$this->q( 'SELECT COUNT(*) AS c FROM ssh_sessions WHERE user_id = ? AND ended IS NULL', array( $user['id'] ) )->fetch()['c'] >= self::sshMaxUser() )
            throw new ViewerException( 'at most ' . self::sshMaxUser() . ' SSH consoles at a time - close one first', 409 );
        $maxAll = max( 1, (int)( getenv( 'PANOSPHP_VIEWER_SSH_MAX_TOTAL' ) ?: self::SSH_MAX_TOTAL ) );
        if( (int)$this->q( 'SELECT COUNT(*) AS c FROM ssh_sessions WHERE ended IS NULL' )->fetch()['c'] >= $maxAll )
            throw new ViewerException( 'the viewer has ' . $maxAll . ' SSH consoles open (its limit) - try again later', 503 );

        $known = $this->q( 'SELECT fingerprint FROM ssh_hostkeys WHERE user_id = ? AND host = ? AND port = ?', array( $user['id'], $host, $port ) )->fetch();
        $sid = self::randomId( 16 );
        $transcript = !empty( $in['transcript'] ) && $in['transcript'] !== 'false';
        $this->q( 'INSERT INTO ssh_sessions (sid, user_id, kid, host, port, username, transcript, started) VALUES (?,?,?,?,?,?,?,?)',
            array( $sid, $user['id'], $kid, $host, $port, $username, $transcript ? 1 : 0, time() ) );
        $tfile = null;
        if( $transcript )
        {
            $tfile = $this->sshTranscriptPath( $user, $sid );
            @mkdir( dirname( $tfile ), 0700, TRUE );
        }
        $fail = function( string $msg, int $code = 400 ) use ( $sid ) {
            $this->q( 'UPDATE ssh_sessions SET ended = ? WHERE sid = ?', array( time(), $sid ) );
            throw new ViewerException( $msg, $code );
        };

        // a service starts the session process (the web part starts no process): the SSH service (Docker: container
        // "ssh", with network) when it runs, else the service of the workers (an installation without Docker)
        $svc = @stream_socket_client( 'unix://' . $this->dataDir . '/ssh-service.sock', $errno, $errstr, 5 )
            ?: @stream_socket_client( 'unix://' . $this->dataDir . '/service.sock', $errno, $errstr, 5 );
        if( !$svc )
            $fail( 'the config-viewer service is not running (bin/service.php)', 503 );
        fwrite( $svc, json_encode( array( 'cmd' => 'ssh', 'sid' => $sid ) ) . "\n" );
        stream_set_timeout( $svc, 10 );
        $r = json_decode( (string)stream_get_contents( $svc ), TRUE );
        fclose( $svc );
        if( ( $r['error'] ?? '' ) === 'no-network' )
            $fail( 'the SSH console needs the container "ssh" of the viewer (the service of the workers has no network): update the viewer '
                . '(Account, Version: Update now - or ./panosphp-viewer update; both bring the new docker-compose.yml, not with VIEWER_UPDATE_FILES=no) '
                . 'or start it: ./panosphp-viewer restart', 503 );
        if( empty( $r['ok'] ) )
            $fail( 'the SSH session could not be started', 500 );
        $f = $this->sshFiles( $sid );
        for( $i = 0; $i < 100 && !file_exists( $f['sock'] ); $i++ )
            usleep( 50000 );
        $a = $this->sshSocketCall( $sid, array( 'cmd' => 'connect', 'host' => $host, 'port' => $port, 'user' => $username, 'password' => $password,
            'cols' => (int)( $in['cols'] ?? 80 ), 'rows' => (int)( $in['rows'] ?? 24 ), 'hostkey' => $known ? $known['fingerprint'] : null,
            'transcript' => $tfile, 'idle' => self::sshIdleSeconds() ), 45 );
        $password = null;
        if( $a === null )
            $fail( 'no answer of the SSH session', 504 );
        if( empty( $a['ok'] ) )
            $fail( (string)( $a['error'] ?? 'not connected' ) );
        $fp = is_string( $a['fingerprint'] ?? null ) ? $a['fingerprint'] : null;
        if( !$known && $fp !== null )
            $this->q( 'INSERT OR IGNORE INTO ssh_hostkeys (user_id, host, port, fingerprint, created) VALUES (?,?,?,?,?)', array( $user['id'], $host, $port, $fp, time() ) );
        // typed in: saved for the user after the successful login (an existing login of user@host is updated)
        if( $save )
        {
            $this->keyStore( $user, 'ssh', $username . '@' . $host, $port === 22 ? null : $port, self::str( $in['label'] ?? '' ), (string)$in['password'] );
            $kid = $this->q( 'SELECT kid FROM user_keys WHERE user_id = ? AND kind = ? AND target = ?', array( $user['id'], 'ssh', $username . '@' . $host ) )->fetch()['kid'];
        }
        $this->q( 'UPDATE user_keys SET last_used = ? WHERE kid = ?', array( time(), $kid ) );
        $this->q( 'UPDATE ssh_sessions SET kid = ?, fingerprint = ? WHERE sid = ?', array( $kid, $fp, $sid ) );
        return self::sshSessionPublic( $this->q( 'SELECT * FROM ssh_sessions WHERE sid = ?', array( $sid ) )->fetch() ) + array( 'saved' => $save );
    }

    /** one request to the session process: one JSON line, one JSON answer (null: no process / no answer) */
    private function sshSocketCall( string $sid, array $cmd, int $timeout ): ?array
    {
        $conn = @stream_socket_client( 'unix://' . $this->sshFiles( $sid )['sock'], $errno, $errstr, 5 );
        if( !$conn )
            return null;
        stream_set_timeout( $conn, $timeout );
        fwrite( $conn, json_encode( $cmd ) . "\n" );
        $line = fgets( $conn, 4194304 );
        fclose( $conn );
        $a = json_decode( (string)$line, TRUE );
        return is_array( $a ) ? $a : null;
    }

    /** a running session of the user (else 404 / 410) */
    private function sshOwn( array $user, $sid ): array
    {
        $this->sshNeed( $user );
        $s = is_string( $sid ) && preg_match( '/^[0-9a-f]{32}$/', $sid ) ? $this->q( 'SELECT * FROM ssh_sessions WHERE sid = ? AND user_id = ?', array( $sid, $user['id'] ) )->fetch() : FALSE;
        if( !$s )
            throw new ViewerException( 'not found', 404 );
        return $s;
    }

    private function sshCall( array $user, $sid, array $cmd, int $timeout = 10 ): array
    {
        $s = $this->sshOwn( $user, $sid );
        if( $s['ended'] !== null )
            throw new ViewerException( 'the SSH session has ended', 410 );
        $a = $this->sshSocketCall( $s['sid'], $cmd, $timeout );
        if( $a === null )
        {
            $this->q( 'UPDATE ssh_sessions SET ended = ? WHERE id = ?', array( time(), $s['id'] ) );
            throw new ViewerException( 'the SSH session has ended', 410 );
        }
        return $a;
    }

    /** the output from position since on; waits up to wait seconds (0-20) for new output */
    public function sshRead( array $user, $sid, $since, $wait ): array
    {
        $wait = is_numeric( $wait ) ? max( 0, min( 20, (float)$wait ) ) : 0;
        $a = $this->sshCall( $user, $sid, array( 'cmd' => 'read', 'since' => is_numeric( $since ) ? max( 0, (int)$since ) : 0, 'wait' => $wait ), (int)$wait + 10 );
        // ended: this answer holds the output up to the end
        if( !empty( $a['ended'] ) )
            $this->q( 'UPDATE ssh_sessions SET ended = COALESCE(ended, ?) WHERE sid = ?', array( time(), $sid ) );
        return array( 'data' => (string)( $a['data'] ?? '' ), 'pos' => (int)( $a['pos'] ?? 0 ), 'ended' => !empty( $a['ended'] ), 'lost' => !empty( $a['lost'] ) );
    }

    /** the keys of the user as they are (UTF-8 text with control characters: Tab, Ctrl-C, escape sequences) */
    public function sshWrite( array $user, $sid, $data ): array
    {
        if( !is_string( $data ) || $data === '' || strlen( $data ) > 65536 )
            throw new ViewerException( 'data: 1-65536 characters', 400 );
        $a = $this->sshCall( $user, $sid, array( 'cmd' => 'write', 'data' => base64_encode( $data ) ) );
        return array( 'ok' => !empty( $a['ok'] ), 'ended' => !empty( $a['ended'] ) );
    }

    public function sshResize( array $user, $sid, $cols, $rows ): array
    {
        if( !is_numeric( $cols ) || !is_numeric( $rows ) )
            throw new ViewerException( 'cols, rows: numbers', 400 );
        $this->sshCall( $user, $sid, array( 'cmd' => 'resize', 'cols' => (int)$cols, 'rows' => (int)$rows ) );
        return array( 'ok' => TRUE );
    }

    public function sshClose( array $user, $sid ): void
    {
        $s = $this->sshOwn( $user, $sid );
        if( $s['ended'] === null )
            $this->sshSocketCall( $s['sid'], array( 'cmd' => 'close' ), 5 );
        $this->q( 'UPDATE ssh_sessions SET ended = COALESCE(ended, ?) WHERE id = ?', array( time(), $s['id'] ) );
    }

    /** the transcript of a session of the user (download) */
    public function sshTranscript( array $user, $sid ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $s = is_string( $sid ) && preg_match( '/^[0-9a-f]{32}$/', $sid ) ? $this->q( 'SELECT * FROM ssh_sessions WHERE sid = ? AND user_id = ?', array( $sid, $user['id'] ) )->fetch() : FALSE;
        $f = $s ? $this->sshTranscriptPath( $user, $s['sid'] ) : '';
        if( !$s || !is_file( $f ) )
            throw new ViewerException( 'not found', 404 );
        return array( 'type' => 'text/plain; charset=utf-8', 'name' => 'ssh-' . preg_replace( '/[^A-Za-z0-9._-]/', '_', $s['host'] ) . '-' . date( 'Ymd-His', (int)$s['started'] ) . '.log',
            'body' => (string)file_get_contents( $f ) );
    }

    public function sshTranscriptDelete( array $user, $sid ): void
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $s = is_string( $sid ) && preg_match( '/^[0-9a-f]{32}$/', $sid ) ? $this->q( 'SELECT * FROM ssh_sessions WHERE sid = ? AND user_id = ?', array( $sid, $user['id'] ) )->fetch() : FALSE;
        if( !$s || !is_file( $this->sshTranscriptPath( $user, $s['sid'] ) ) )
            throw new ViewerException( 'not found', 404 );
        if( $s['ended'] === null )
            throw new ViewerException( 'the session is still running - close it first', 409 );
        @unlink( $this->sshTranscriptPath( $user, $s['sid'] ) );
    }

    /** forget the known host key of a device (it was replaced on purpose): the next login keeps the new one */
    public function sshHostkeyDelete( array $user, $host, $port ): void
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $st = $this->q( 'DELETE FROM ssh_hostkeys WHERE user_id = ? AND host = ? AND port = ?', array( $user['id'], strtolower( self::str( $host ) ), (int)$port ) );
        if( $st->rowCount() === 0 )
            throw new ViewerException( 'not found', 404 );
    }
}
