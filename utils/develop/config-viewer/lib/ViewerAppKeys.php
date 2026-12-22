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
 * the network allowed for runs, the API keys of a user (key store, generate, import, connection test).
 */
trait ViewerAppKeys
{
    // ------------------------------------------------------------------ network for runs, API keys of a user, import

    /**
     * Network for runs (administrator): off by default. 'allow' / 'deny': one entry per line - a host name, *.domain,
     * an IP address, a network (10.0.0.0/8), tsg:<id> / tsg:* for SCM tenants, * for everything. A target is allowed
     * when it matches 'allow' and does not match 'deny' (deny wins; an empty allow list allows nothing).
     */
    public function networkGet(): array
    {
        $row = $this->q( "SELECT value FROM settings WHERE name = 'network'" )->fetch();
        $n = $row ? json_decode( $row['value'], TRUE ) : null;
        return array( 'enabled' => !empty( $n['enabled'] ), 'allow' => array_values( (array)( $n['allow'] ?? array() ) ), 'deny' => array_values( (array)( $n['deny'] ?? array() ) ),
            // who: 'all' users or the 'selected' ones (Account, Users; administrators always) - before: all
            'users' => in_array( $n['users'] ?? 'all', array( 'all', 'selected' ), TRUE ) ? ( $n['users'] ?? 'all' ) : 'all',
            // the connection test: 'all' users or the 'selected' ones (administrators and the users allowed per user)
            'conntest' => ( $n['conntest'] ?? 'selected' ) === 'all' ? 'all' : 'selected' );
    }

    // ------------------------------------------------------------------ offline mode (no internet)

    /**
     * the hosts of the internet the viewer itself talks to (besides the SCM tenants, kind scm = TSG): PANW data, Threat
     * Vault, the sign-in at Palo Alto Networks, MaxMind. Firewalls / Panoramas, LDAP servers and the hosts of users are no
     * internet here - the offline mode does not touch them.
     */
    const INTERNET_HOSTS = array( '*.paloaltonetworks.com', '*.prismaaccess.com', 'download.maxmind.com', 'webobjects2.cdw.com' );
    const OFFLINE_WHY = 'offline mode: the viewer does not use the internet (an administrator turns it off: the button "offline" at the top)';

    /**
     * offline mode: nothing goes to the internet (update check of the image, PANW data, Threat Vault, SCM / TSG, MaxMind),
     * so the viewer does not wait for time-outs without internet. Firewalls / Panoramas stay reachable as before.
     * An administrator turns it on / off; PANOSPHP_VIEWER_OFFLINE=yes (.env VIEWER_OFFLINE=yes) keeps it on.
     */
    public function offlineGet(): array
    {
        $fixed = in_array( strtolower( (string)getenv( 'PANOSPHP_VIEWER_OFFLINE' ) ), array( 'yes', 'on', '1', 'true' ), TRUE );
        $row = $this->q( "SELECT value FROM settings WHERE name = 'offline'" )->fetch();
        $o = $row ? json_decode( $row['value'], TRUE ) : null;
        return array( 'on' => $fixed || !empty( $o['on'] ), 'fixed' => $fixed,
            'by' => is_string( $o['by'] ?? null ) ? $o['by'] : null, 'at' => isset( $o['at'] ) ? (int)$o['at'] : null );
    }

    public function offlineOn(): bool
    {
        return $this->offlineGet()['on'];
    }

    /** PUT offline (administrator) */
    public function offlineSet( array $user, $on ): array
    {
        $on = !empty( $on ) && $on !== 'false';
        if( !$on && $this->offlineGet()['fixed'] )
            throw new ViewerException( 'the offline mode is set on the computer of the viewer (VIEWER_OFFLINE=yes in .env)', 409 );
        $this->q( "INSERT INTO settings (name, value) VALUES ('offline', ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            array( json_encode( array( 'on' => $on, 'by' => (string)$user['name'], 'at' => time() ) ) ) );
        return $this->offlineGet();
    }

    /** is this target in the internet (offline mode): an SCM tenant, or one of INTERNET_HOSTS */
    public static function internetTarget( string $kind, string $target ): bool
    {
        if( $kind === 'scm' || $kind === 'egressip' )
            return TRUE;
        $target = strtolower( $target );
        foreach( self::INTERNET_HOSTS as $e )
            if( self::networkMatch( $e, 'panos', $target, array() ) )
                return TRUE;
        return FALSE;
    }

    public function networkSet( array $in ): array
    {
        $lists = array();
        foreach( array( 'allow', 'deny' ) as $k )
        {
            $v = $in[$k] ?? array();
            if( is_string( $v ) )
                $v = preg_split( '/[\r\n,]+/', $v );
            if( !is_array( $v ) )
                throw new ViewerException( $k . ': a list of hosts / networks', 400 );
            $lists[$k] = array();
            foreach( $v as $e )
            {
                $e = strtolower( trim( self::str( $e ) ) );
                if( $e === '' )
                    continue;
                if( !self::networkPattern( $e ) )
                    throw new ViewerException( $k . ': "' . substr( $e, 0, 80 ) . '" is no host, *.domain, IP address, network (a.b.c.d/n), tsg:<id> or *', 400 );
                $lists[$k][] = $e;
            }
            $lists[$k] = array_values( array_unique( $lists[$k] ) );
        }
        $old = $this->networkGet();
        $users = $in['users'] ?? $old['users'];
        if( !in_array( $users, array( 'all', 'selected' ), TRUE ) )
            throw new ViewerException( 'users: all or selected', 400 );
        $ct = $in['conntest'] ?? $old['conntest'];
        if( !in_array( $ct, array( 'all', 'selected' ), TRUE ) )
            throw new ViewerException( 'conntest: all or selected', 400 );
        $n = array( 'enabled' => !empty( $in['enabled'] ) && $in['enabled'] !== 'false', 'allow' => $lists['allow'], 'deny' => $lists['deny'], 'users' => $users, 'conntest' => $ct );
        $this->q( "INSERT INTO settings (name, value) VALUES ('network', ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value", array( json_encode( $n ) ) );
        return $n;
    }

    private static function networkPattern( string $e ): bool
    {
        return $e === '*' || $e === 'tsg:*' || preg_match( '/^tsg:[0-9]{1,20}$/', $e ) || filter_var( $e, FILTER_VALIDATE_IP ) !== FALSE
            || ( preg_match( '#^([0-9a-f:.]+)/([0-9]{1,3})$#', $e, $m ) && filter_var( $m[1], FILTER_VALIDATE_IP ) !== FALSE )
            || preg_match( '/^(\*\.)?[a-z0-9]([a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}$/', $e );
    }

    private static function ipInNet( string $ip, string $net ): bool
    {
        list( $base, $bits ) = explode( '/', $net );
        $a = @inet_pton( $ip );
        $b = @inet_pton( $base );
        if( $a === FALSE || $b === FALSE || strlen( $a ) !== strlen( $b ) )
            return FALSE;
        $bits = (int)$bits;
        if( $bits > strlen( $a ) * 8 )
            return FALSE;
        $bytes = intdiv( $bits, 8 );
        if( substr( $a, 0, $bytes ) !== substr( $b, 0, $bytes ) )
            return FALSE;
        if( $bits % 8 === 0 )
            return TRUE;
        $mask = chr( ( 0xff << ( 8 - $bits % 8 ) ) & 0xff );
        return ( $a[$bytes] & $mask ) === ( $b[$bytes] & $mask );
    }

    /** does one entry of a list match the target (kind panos: host / IP; scm: TSG id)? $ips: the addresses of a host name */
    private static function networkMatch( string $e, string $kind, string $target, array $ips ): bool
    {
        if( $e === '*' )
            return TRUE;
        if( $kind === 'scm' )
            return $e === 'tsg:*' || $e === 'tsg:' . $target;
        if( strpos( $e, 'tsg:' ) === 0 )
            return FALSE;
        if( strpos( $e, '/' ) !== FALSE )
        {
            $cand = filter_var( $target, FILTER_VALIDATE_IP ) !== FALSE ? array( $target ) : $ips;
            foreach( $cand as $ip )
                if( self::ipInNet( $ip, $e ) )
                    return TRUE;
            return FALSE;
        }
        if( strpos( $e, '*.' ) === 0 )
            return substr( $target, -strlen( $e ) + 1 ) === substr( $e, 1 ) && strlen( $target ) > strlen( $e ) - 1;
        if( $e === $target )
            return TRUE;
        // an IP entry and a host name that resolves to it
        return filter_var( $e, FILTER_VALIDATE_IP ) !== FALSE && in_array( $e, $ips, TRUE );
    }

    /**
     * may runs reach this target? null = yes, else the reason why not. With $user (whoever starts it): the deny list of
     * the administrator wins; allowed is what the user's own entries cover (granted by the administrator, e.g. on a
     * request) and - when the user may use the network at all (all users, or this one selected) - the allow list
     */
    public function networkRefusal( string $kind, string $target, ?array $user = null ): ?string
    {
        // offline mode: the internet first - without a DNS query (that waits without internet)
        if( self::internetTarget( $kind, $target ) && $this->offlineOn() )
            return self::OFFLINE_WHY;
        $n = $this->networkGet();
        if( !$n['enabled'] )
            return 'network for runs is off (an administrator turns it on: Account, Network for runs)';
        $target = strtolower( $target );
        $ips = array();
        if( $kind === 'panos' && filter_var( $target, FILTER_VALIDATE_IP ) === FALSE )
        {
            $needIps = FALSE;
            foreach( array_merge( $n['allow'], $n['deny'] ) as $e )
                $needIps = $needIps || strpos( $e, '/' ) !== FALSE || filter_var( $e, FILTER_VALIDATE_IP ) !== FALSE;
            if( $needIps )
                $ips = @gethostbynamel( $target ) ?: array();
        }
        $own = $user !== null ? $this->userHosts( $user ) : array();
        if( $kind === 'panos' && $ips === array() && filter_var( $target, FILTER_VALIDATE_IP ) === FALSE )
            foreach( $own as $e )
                if( strpos( $e, '/' ) !== FALSE || filter_var( $e, FILTER_VALIDATE_IP ) !== FALSE )
                    $ips = @gethostbynamel( $target ) ?: array();
        foreach( $n['deny'] as $e )
            if( self::networkMatch( $e, $kind, $target, $ips ) )
                return $target . ' is on the deny list of the administrator';
        foreach( $own as $e )
            if( self::networkMatch( $e, $kind, $target, $ips ) )
                return null;
        $userWhy = $user !== null ? $this->networkUserRefusal( $user ) : null;
        if( $userWhy === null )
            foreach( $n['allow'] as $e )
                if( self::networkMatch( $e, $kind, $target, $ips ) )
                    return null;
        return $userWhy !== null ? $target . ': ' . $userWhy . ' - or request this host: Account, Requests'
            : $target . ' is not on the allow list of the administrator' . ( $user !== null ? ' - request it: Account, Requests' : '' );
    }

    /** the owner turns network for the runs of the project on / off (works only while the administrator allows it) */
    public function projectNetworkSet( array $user, $pid, $enabled ): array
    {
        $p = $this->projectGet( $user, $pid, 'owner' );
        $this->q( 'UPDATE projects SET network = ? WHERE id = ?', array( !empty( $enabled ) && $enabled !== 'false' ? 1 : 0, $p['id'] ) );
        return self::projectPublic( $this->projectGet( $user, $pid, 'owner' ) );
    }

    // ------------------------------------------------------------------ API keys through API tokens (todo/mcp-server.md, step 4)

    /** a stored comma list of permissions as a list (only known ones, in the order of TOKEN_KEY_PERMS) */
    public static function permList( $stored ): array
    {
        $have = array_filter( array_map( 'trim', explode( ',', is_string( $stored ) ? $stored : '' ) ), 'strlen' );
        return array_values( array_intersect( self::TOKEN_KEY_PERMS, $have ) );
    }

    /** permissions of a request (list of names): checked, in the order of TOKEN_KEY_PERMS */
    private static function permArg( $in, string $what ): array
    {
        if( $in === null || $in === '' )
            return array();
        if( !is_array( $in ) )
            throw new ViewerException( $what . ': a list of ' . implode( ', ', self::TOKEN_KEY_PERMS ), 400 );
        foreach( $in as $x )
            if( !is_string( $x ) || !in_array( $x, self::TOKEN_KEY_PERMS, TRUE ) )
                throw new ViewerException( $what . ': a list of ' . implode( ', ', self::TOKEN_KEY_PERMS ), 400 );
        // the chain read -> write -> commit -> push -> push-unapproved: each needs the one before it
        foreach( self::TOKEN_KEY_PERMS as $i => $perm )
            if( $i > 0 && in_array( $perm, $in, TRUE ) && !in_array( self::TOKEN_KEY_PERMS[$i - 1], $in, TRUE ) )
                throw new ViewerException( $what . ': "' . $perm . '" needs "' . self::TOKEN_KEY_PERMS[$i - 1] . '" (read -> write -> commit -> push -> push-unapproved)', 400 );
        return array_values( array_intersect( self::TOKEN_KEY_PERMS, $in ) );
    }

    /** what the user unlocks for this key: its own setting, else the general one of the user */
    private function keyUnlocked( array $user, array $k ): array
    {
        if( !in_array( $k['kind'], self::TOKEN_KEY_KINDS, TRUE ) )
            return array();
        if( $k['token_perms'] !== null )
            return self::permList( $k['token_perms'] );
        $u = $this->q( 'SELECT token_key_perms FROM users WHERE id = ?', array( $user['id'] ) )->fetch();
        return self::permList( $u ? $u['token_key_perms'] : '' );
    }

    /**
     * the permissions and keys of a new token: only what the user unlocks (in general or for one of the keys), keys of
     * the user only. The use is checked again every time (tokenKeyCheck): what the user takes back stops at once.
     * @return array( perms, kids|null )
     */
    private function tokenKeyArgs( array $user, $perms, $kids ): array
    {
        $perms = self::permArg( $perms, 'key_perms' );
        if( count( $perms ) === 0 )
            return array( array(), null );
        $keys = $this->q( 'SELECT * FROM user_keys WHERE user_id = ?', array( $user['id'] ) )->fetchAll();
        if( $kids !== null )
        {
            if( !is_array( $kids ) || count( $kids ) === 0 || count( $kids ) > 100 )
                throw new ViewerException( 'key_kids: a list of your keys (kid), or none for every key', 400 );
            $mine = array_column( $keys, null, 'kid' );
            foreach( $kids as $kid )
                if( !is_string( $kid ) || !isset( $mine[$kid] ) || !in_array( $mine[$kid]['kind'], self::TOKEN_KEY_KINDS, TRUE ) )
                    throw new ViewerException( 'key_kids: ' . ( is_string( $kid ) ? substr( $kid, 0, 40 ) : '?' ) . ' is not one of your keys of a firewall / Panorama / SCM tenant', 400 );
            $kids = array_values( array_unique( $kids ) );
            $keys = array_values( array_filter( $keys, function( $k ) use ( $kids ) { return in_array( $k['kid'], $kids, TRUE ); } ) );
        }
        foreach( $perms as $perm )
        {
            $ok = FALSE;
            foreach( $keys as $k )
                if( in_array( $perm, $this->keyUnlocked( $user, $k ), TRUE ) )
                    $ok = TRUE;
            if( !$ok )
                throw new ViewerException( 'key_perms: "' . $perm . '" is not unlocked for ' . ( $kids === null ? 'any' : 'these' ) . ' of your keys (Account, My API keys: API tokens)', 403 );
        }
        return array( $perms, $kids );
    }

    /**
     * may the caller use the API key $k for $perm? A person: yes (his own key - the query found it by his user). A token:
     * the permission of the token, the key in its list (when it has one), and the user unlocks it for this key now.
     */
    public function tokenKeyCheck( array $user, array $k, string $perm ): void
    {
        if( !isset( $user['token'] ) )
            return;
        $t = $user['token'];
        if( !in_array( $perm, (array)( $t['key_perms'] ?? array() ), TRUE ) )
            throw new ViewerException( 'not allowed with this API token: it may not use your API keys for "' . $perm . '" (a new token with key permission)', 403 );
        if( isset( $t['key_kids'] ) && is_array( $t['key_kids'] ) && !in_array( $k['kid'], $t['key_kids'], TRUE ) )
            throw new ViewerException( 'not allowed with this API token: the key ' . $k['kid'] . ' is not one of the keys of the token', 403 );
        if( !in_array( $perm, $this->keyUnlocked( $user, $k ), TRUE ) )
            throw new ViewerException( 'not allowed with an API token: you have not unlocked "' . $perm . '" of this key for API tokens (Account, My API keys)', 403 );
    }

    /** PUT keys/token-access {perms}: what API tokens may do with the keys of the user in general (a key can have its own) */
    public function keyTokenAccessSet( array $user, $perms ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $this->q( 'UPDATE users SET token_key_perms = ? WHERE id = ?', array( implode( ',', self::permArg( $perms, 'perms' ) ), $user['id'] ) );
        return array( 'token_access' => $this->keyTokenAccess( $user ) );
    }

    public function keyTokenAccess( array $user ): array
    {
        $u = $this->q( 'SELECT token_key_perms FROM users WHERE id = ?', array( $user['id'] ) )->fetch();
        return array( 'perms' => self::permList( $u ? $u['token_key_perms'] : '' ), 'known' => self::TOKEN_KEY_PERMS, 'kinds' => self::TOKEN_KEY_KINDS );
    }

    /**
     * for an API token (MCP list_keys): the keys of its user it may use - kid, kind, target, port, label and what the token
     * may do with each (empty: nothing; why). Never the secret, not its last characters.
     */
    public function tokenKeys( array $user ): array
    {
        $out = array();
        foreach( $this->q( 'SELECT * FROM user_keys WHERE user_id = ? ORDER BY kind, target', array( $user['id'] ) )->fetchAll() as $k )
        {
            if( !in_array( $k['kind'], self::TOKEN_KEY_KINDS, TRUE ) )
                continue;
            $perms = array();
            $why = null;
            foreach( self::TOKEN_KEY_PERMS as $perm )
            {
                try
                {
                    $this->tokenKeyCheck( $user, $k, $perm );
                    $perms[] = $perm;
                }
                catch( ViewerException $e )
                {
                    $why = $why ?? $e->getMessage();
                }
            }
            $out[] = array( 'kid' => $k['kid'], 'kind' => $k['kind'], 'target' => $k['target'], 'port' => $k['port'] !== null ? (int)$k['port'] : null, 'label' => $k['label'],
                'perms' => $perms, 'why' => count( $perms ) > 0 ? null : $why, 'network_refused' => $this->networkRefusal( $k['kind'], $k['target'], $user ) );
        }
        return $out;
    }

    /** MCP (AI assistants, api.php/mcp) for this project on / off: the owner (a token is never the owner) */
    public function projectMcpSet( array $user, $pid, $enabled ): array
    {
        $p = $this->projectGet( $user, $pid, 'owner' );
        $this->q( 'UPDATE projects SET mcp = ? WHERE id = ?', array( $enabled === TRUE || $enabled === 1 || $enabled === '1' || $enabled === 'true' ? 1 : 0, $p['id'] ) );
        return self::projectPublic( $this->projectGet( $user, $pid, 'owner' ) );
    }

    /** the key of the installation for the secrets of the API keys (data directory, readable only by the viewer) */
    private function secretKey(): string
    {
        $f = $this->dataDir . '/keys.secret';
        $k = @file_get_contents( $f );
        if( !is_string( $k ) || strlen( $k ) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES )
        {
            $k = random_bytes( SODIUM_CRYPTO_SECRETBOX_KEYBYTES );
            $old = umask( 0177 );
            $tmp = $f . '.' . getmypid();
            file_put_contents( $tmp, $k );
            umask( $old );
            // two requests at the same time: the first file wins
            if( !@link( $tmp, $f ) )
                $k = (string)file_get_contents( $f );
            @unlink( $tmp );
        }
        return $k;
    }

    private function seal( string $plain ): string
    {
        $nonce = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
        return base64_encode( $nonce . sodium_crypto_secretbox( $plain, $nonce, $this->secretKey() ) );
    }

    private function unseal( string $sealed ): ?string
    {
        $raw = base64_decode( $sealed, TRUE );
        if( $raw === FALSE || strlen( $raw ) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES )
            return null;
        $p = sodium_crypto_secretbox_open( substr( $raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), substr( $raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), $this->secretKey() );
        return $p === FALSE ? null : $p;
    }

    /** the target of an entry: host name / IP (panos), TSG id (scm, egressip), the entry name (named, other) */
    private static function keyTarget( string $kind, $target ): string
    {
        $t = is_string( $target ) ? trim( $target ) : '';
        if( $kind === 'scm' || $kind === 'egressip' )
        {
            if( !preg_match( '/^[0-9]{1,20}$/', $t ) )
                throw new ViewerException( 'target: the TSG id of the tenant (digits)', 400 );
            return $t;
        }
        if( $kind === 'ldap' )
        {
            // the bind user of the key store entry ldap_user<user>: UPN or DOMAIN\user; pan-os-php reads the entry names in
            // lower case and ':' / '%' / '/' have a meaning there; ',' separates the arguments of user-check-ldap
            if( $t === '' || strlen( $t ) > 200 || preg_match( '#[\x00-\x20\x7F:%/,]#', $t ) )
                throw new ViewerException( 'target: the LDAP bind user (UPN or DOMAIN\\user; no spaces, ":", "%", "/", ",")', 400 );
            return strtolower( $t );
        }
        if( $kind === 'named' )
        {
            if( !in_array( strtolower( $t ), self::KEY_NAMED, TRUE ) )
                throw new ViewerException( 'target: one of ' . implode( ', ', self::KEY_NAMED ), 400 );
            return strtolower( $t );
        }
        // SSH console: user@host (the user may contain '@' - the host is after the last one)
        if( $kind === 'ssh' )
        {
            $at = strrpos( $t, '@' );
            $u = $at !== FALSE ? substr( $t, 0, $at ) : '';
            $h = $at !== FALSE ? strtolower( substr( $t, $at + 1 ) ) : '';
            if( !preg_match( '/^[A-Za-z0-9][A-Za-z0-9._@\\\\-]{0,63}$/', $u ) || ( filter_var( $h, FILTER_VALIDATE_IP ) === FALSE && !preg_match( '/^[a-z0-9]([a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}$/', $h ) ) )
                throw new ViewerException( 'target: user@host of the firewall / Panorama (user: letters, digits . _ @ \\ -)', 400 );
            return $u . '@' . $h;
        }
        if( $kind === 'other' )
        {
            if( !preg_match( '/^[A-Za-z0-9][A-Za-z0-9._@-]{0,99}$/', $t ) || self::keyKindOf( $t ) !== 'other' )
                throw new ViewerException( 'target: an entry name (letters, digits, . _ @ -) that is no host, TSG or named entry', 400 );
            return $t;
        }
        $t = strtolower( $t );
        if( filter_var( $t, FILTER_VALIDATE_IP ) === FALSE && !preg_match( '/^[a-z0-9]([a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}$/', $t ) )
            throw new ViewerException( 'target: host name or IP address of the firewall / Panorama', 400 );
        return $t;
    }

    /** the kind of a key store entry name (without the port) */
    private static function keyKindOf( string $name ): string
    {
        // the key store of the command line (SshKeyStore): SSH logins ssh_<user>@<host>, host keys sshhostkey_<host>
        if( strpos( $name, 'sshhostkey_' ) === 0 && strlen( $name ) > 11 )
            return 'sshhostkey';
        if( strpos( $name, 'ssh_' ) === 0 && strpos( $name, '@' ) !== FALSE )
            return 'ssh';
        if( preg_match( '/^tsg_id[0-9]{1,20}$/', $name ) )
            return 'scm';
        if( preg_match( '/^egressip_tsg_id[0-9]{1,20}$/', $name ) )
            return 'egressip';
        if( stripos( $name, 'ldap_user' ) === 0 && strlen( $name ) > 9 )
            return 'ldap';
        if( in_array( strtolower( $name ), self::KEY_NAMED, TRUE ) )
            return 'named';
        $l = strtolower( $name );
        if( filter_var( $l, FILTER_VALIDATE_IP ) !== FALSE || ( strpos( $l, '.' ) !== FALSE && preg_match( '/^[a-z0-9]([a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}$/', $l ) ) )
            return 'panos';
        return 'other';
    }

    /** the line of the key store of pan-os-php for an entry */
    private static function keystoreLine( string $kind, string $target, ?int $port, string $secret ): string
    {
        if( $kind === 'scm' )
            return 'tsg_id' . $target . ':' . $secret;
        if( $kind === 'egressip' )
            return 'egressip_tsg_id' . $target . ':' . $secret;
        if( $kind === 'ldap' )
            return 'ldap_user' . $target . ':' . $secret;
        // as the command line keeps it (SshKeyStore): the password in base64, the port always
        if( $kind === 'ssh' )
            return 'ssh_' . $target . '%' . ( $port ?? 22 ) . ':' . base64_encode( $secret );
        if( $kind === 'panos' && $port !== null && $port !== 443 )
            return $target . '%' . $port . ':' . $secret;
        return $target . ':' . $secret;
    }

    /**
     * the secret of an entry, as the key store loader of pan-os-php reads it: after the first ":" of the line, with at
     * most one more ":" (PAN-OS keys of the newer algorithm); no line breaks. Keys: no spaces; passwords may have them.
     */
    private static function keySecret( $v, string $what, bool $spaces ): string
    {
        if( !is_string( $v ) || $v === '' || strlen( $v ) > 4000 || preg_match( '/[\x00-\x1F\x7F]/', $v ) || substr_count( $v, ':' ) > 1
            || ( !$spaces && strpos( $v, ' ' ) !== FALSE ) )
            throw new ViewerException( $what . ': 1-4000 characters, at most one ":", no line breaks' . ( $spaces ? '' : ', no spaces' ), 400 );
        return $v;
    }

    /** the API keys / entries of the user - never the secret, only its last 4 characters; 'refused': why an import can not use it now */
    /**
     * the host of the internal UI API of an SCM tenant (region specific, e.g. paas-3.prod.eu.panorama.paloaltonetworks.com):
     * a host name of paloaltonetworks.com only - the token of the service account is sent to it. Empty: null (default host)
     */
    public static function uiHost( $v ): ?string
    {
        if( $v === null )
            return null;
        if( !is_string( $v ) )
            throw new ViewerException( 'ui_host: a host name', 400 );
        // the address of a whole request as copied from the browser: its host only
        $v = strtolower( (string)preg_replace( '#^(?:https?://)?([^/?\#]*).*$#is', '$1', trim( $v ) ) );
        if( $v === '' )
            return null;
        if( strlen( $v ) > 200 || !preg_match( '/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+paloaltonetworks\.com$/', $v ) )
            throw new ViewerException( 'ui_host: a host name of paloaltonetworks.com (the host of the requests to /api/config/v9.2/... in the browser developer tools, e.g. paas-3.prod.eu.panorama.paloaltonetworks.com) - the token of the service account is sent to it', 400 );
        return $v;
    }

    public function keyList( array $user ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $out = array();
        foreach( $this->q( 'SELECT kid, kind, target, port, label, hint, created, last_used, token_perms, ui_host FROM user_keys WHERE user_id = ? ORDER BY kind, target', array( $user['id'] ) )->fetchAll() as $k )
            $out[] = array( 'kid' => $k['kid'], 'kind' => $k['kind'], 'target' => $k['target'], 'port' => $k['port'] !== null ? (int)$k['port'] : null, 'label' => $k['label'],
                // SCM: the host of the internal UI API (null: the default host)
                'ui_host' => $k['kind'] === 'scm' ? ( $k['ui_host'] ?? null ) : null,
                'hint' => '…' . $k['hint'], 'created' => (int)$k['created'], 'last_used' => $k['last_used'] !== null ? (int)$k['last_used'] : null,
                'import' => in_array( $k['kind'], array( 'panos', 'scm' ), TRUE ),
                'refused' => in_array( $k['kind'], array( 'panos', 'scm' ), TRUE ) ? $this->networkRefusal( $k['kind'], $k['target'], $user ) : null,
                // API tokens: the setting of this key (null: the general one) and what it gives
                'token_perms' => $k['token_perms'] !== null ? self::permList( $k['token_perms'] ) : null,
                'token_unlocked' => $this->keyUnlocked( $user, $k ) );
        return $out;
    }

    private function keyStore( array $user, string $kind, string $target, ?int $port, string $label, string $secret ): void
    {
        $label = trim( $label );
        $label = $label === '' ? $target : self::checkLabel( $label, 'label' );
        $this->q( 'INSERT INTO user_keys (kid, user_id, kind, target, port, label, secret, hint, created) VALUES (?,?,?,?,?,?,?,?,?)
            ON CONFLICT(user_id, kind, target) DO UPDATE SET secret = excluded.secret, hint = excluded.hint, label = excluded.label, port = excluded.port, created = excluded.created',
            // an SSH password: no part of it is shown
            array( self::randomId( 8 ), $user['id'], $kind, $target, $port, $label, $this->seal( $secret ), $kind === 'ssh' ? '' : substr( $secret, -4 ), time() ) );
    }

    /**
     * a new entry of the user (or a new secret for the same one): panos - target, port (optional), key; scm - target
     * (TSG), client_id, client_secret, ui_host (optional, uiHost()); egressip - target (TSG), key; named / other - target (the entry name), key
     */
    public function keyAdd( array $user, array $in ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $kind = $in['kind'] ?? '';
        if( !is_string( $kind ) || !isset( self::KEY_KINDS[$kind] ) )
            throw new ViewerException( 'kind: ' . implode( ', ', array_keys( self::KEY_KINDS ) ), 400 );
        $target = self::keyTarget( $kind, $in['target'] ?? null );
        $port = null;
        if( ( $kind === 'panos' || $kind === 'ssh' ) && isset( $in['port'] ) && $in['port'] !== '' && $in['port'] !== null )
        {
            if( !ctype_digit( self::str( $in['port'] ) ) || (int)$in['port'] < 1 || (int)$in['port'] > 65535 )
                throw new ViewerException( 'port: 1-65535', 400 );
            $port = (int)$in['port'];
        }
        if( $kind === 'scm' )
        {
            $id = self::keySecret( $in['client_id'] ?? null, 'client_id', FALSE );
            $sec = self::keySecret( $in['client_secret'] ?? null, 'client_secret', FALSE );
            if( strpos( $id . $sec, '%' ) !== FALSE || strpos( $id . $sec, ':' ) !== FALSE )
                throw new ViewerException( 'client_id / client_secret: no "%" or ":"', 400 );
            $secret = $id . '%' . $sec;
        }
        elseif( $kind === 'ssh' )
        {
            // the password of the SSH login (any character but control characters; ':' is fine - it is no key store line)
            $secret = $in['key'] ?? $in['password'] ?? null;
            if( !is_string( $secret ) || $secret === '' || strlen( $secret ) > 1000 || preg_match( '/[\x00-\x1F\x7F]/', $secret ) )
                throw new ViewerException( 'password: 1-1000 characters, no control characters', 400 );
        }
        else
            $secret = self::keySecret( $in['key'] ?? null, 'key', in_array( $kind, array( 'named', 'other', 'ldap' ), TRUE ) );
        if( !in_array( $kind, array( 'named', 'other', 'ldap', 'ssh' ), TRUE ) && strlen( $secret ) < 8 )
            throw new ViewerException( 'key: at least 8 characters', 400 );
        $uiHost = $kind === 'scm' && array_key_exists( 'ui_host', $in ) ? self::uiHost( $in['ui_host'] ) : null;
        $this->keyStore( $user, $kind, $target, $port, self::str( $in['label'] ?? '' ), $secret );
        if( $kind === 'scm' && array_key_exists( 'ui_host', $in ) )
            $this->q( 'UPDATE user_keys SET ui_host = ? WHERE user_id = ? AND kind = ? AND target = ?', array( $uiHost, $user['id'], $kind, $target ) );
        foreach( $this->keyList( $user ) as $k )
            if( $k['kind'] === $kind && $k['target'] === $target )
                return $k;
        throw new ViewerException( 'key not stored', 500 );
    }

    /**
     * one HTTP(S) call to a device with a trace for the user (key from a device, connection test): the connection
     * (IP, time, HTTP status), TLS (verify result, the certificates: subject, issuer, validity, SAN, SHA-256), the
     * curl log (TLS handshake, request / answer headers - keys, cookies and authorization masked; the request body is
     * never in it) and a hint for the usual errors. $o: post (body), headers, verify, tls ('1.2' / '1.3' / ''), proxy
     * (FALSE: no proxy of the environment), connect (IP to connect to while the URL keeps the name: TLS name / SNI).
     * Only http(s), no redirects, at most 1 MB.
     */
    private function curlTraced( string $url, array $o, array &$trace ): array
    {
        $verify = !empty( $o['verify'] );
        $verbose = fopen( 'php://temp', 'w+' );
        $ch = curl_init( $url );
        $opt = array(
            CURLOPT_RETURNTRANSFER => TRUE, CURLOPT_FOLLOWLOCATION => FALSE, CURLOPT_CONNECTTIMEOUT => 7, CURLOPT_TIMEOUT => 30,
            CURLOPT_SSL_VERIFYPEER => $verify, CURLOPT_SSL_VERIFYHOST => $verify ? 2 : 0,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS | CURLPROTO_HTTP, CURLOPT_MAXFILESIZE => 1000000,
            CURLOPT_HEADER => TRUE, CURLOPT_CERTINFO => TRUE, CURLOPT_VERBOSE => TRUE, CURLOPT_STDERR => $verbose,
        );
        if( isset( $o['post'] ) )
        {
            $opt[CURLOPT_POST] = TRUE;
            $opt[CURLOPT_POSTFIELDS] = $o['post'];
        }
        if( !empty( $o['headers'] ) )
            $opt[CURLOPT_HTTPHEADER] = $o['headers'];
        if( ( $o['tls'] ?? '' ) === '1.2' )
            $opt[CURLOPT_SSLVERSION] = CURL_SSLVERSION_TLSv1_2 | ( defined( 'CURL_SSLVERSION_MAX_TLSv1_2' ) ? CURL_SSLVERSION_MAX_TLSv1_2 : 0 );
        elseif( ( $o['tls'] ?? '' ) === '1.3' )
            $opt[CURLOPT_SSLVERSION] = CURL_SSLVERSION_TLSv1_3;
        if( array_key_exists( 'proxy', $o ) && $o['proxy'] === FALSE )
            $opt[CURLOPT_PROXY] = '';
        if( !empty( $o['connect'] ) )
            $opt[CURLOPT_CONNECT_TO] = array( $o['connect'] );
        curl_setopt_array( $ch, $opt );
        $raw = curl_exec( $ch );
        $r = array( 'raw' => $raw, 'err' => curl_error( $ch ), 'errno' => curl_errno( $ch ), 'code' => (int)curl_getinfo( $ch, CURLINFO_RESPONSE_CODE ) );
        $hsize = (int)curl_getinfo( $ch, CURLINFO_HEADER_SIZE );
        $ip = (string)curl_getinfo( $ch, CURLINFO_PRIMARY_IP );
        $time = (float)curl_getinfo( $ch, CURLINFO_TOTAL_TIME );
        $sslv = curl_getinfo( $ch, CURLINFO_SSL_VERIFYRESULT );
        $certs = curl_getinfo( $ch, CURLINFO_CERTINFO );
        $https = stripos( $url, 'https:' ) === 0;
        rewind( $verbose );
        $vlog = (string)stream_get_contents( $verbose, 64000 );
        fclose( $verbose );
        // the connection as curl saw it - secrets masked (the request body is not in it)
        $vlog = preg_replace( array( '/(password=)[^&\s]*/i', '/(key=)[^&\s]*/i', '/^([<>]? *(x-pan-key|authorization|cookie|set-cookie|x-auth-token): *).*$/mi' ),
            array( '$1********', '$1********', '$1********' ), $vlog );
        $trace[] = 'connection: ' . ( $ip !== '' ? $ip : '-' ) . ', ' . sprintf( '%.2f', $time ) . 's, HTTP ' . ( $r['code'] ?: '-' )
            . ( $https && $sslv !== FALSE ? ', certificate verify result ' . (int)$sslv . ( (int)$sslv === 0 ? ' (ok)' : ( $verify ? ' (not trusted)' : ' (not trusted - ignored, check off)' ) ) : '' );
        foreach( is_array( $certs ) ? $certs : array() as $i => $c )
            if( is_array( $c ) )
            {
                $fp = '';
                if( isset( $c['Cert'] ) && function_exists( 'openssl_x509_fingerprint' ) )
                    $fp = (string)@openssl_x509_fingerprint( $c['Cert'], 'sha256' );
                $trace[] = 'certificate ' . $i . ': subject ' . ( $c['Subject'] ?? '?' ) . ' | issuer ' . ( $c['Issuer'] ?? '?' )
                    . ' | valid ' . ( $c['Start date'] ?? '?' ) . ' - ' . ( $c['Expire date'] ?? '?' )
                    . ( isset( $c['X509v3 Subject Alternative Name'] ) ? ' | SAN ' . $c['X509v3 Subject Alternative Name'] : '' )
                    . ( $fp !== '' ? ' | SHA-256 ' . strtoupper( implode( ':', str_split( $fp, 2 ) ) ) : '' );
            }
        $trace[] = '--- curl ---';
        foreach( preg_split( '/\r?\n/', trim( $vlog ) ) as $l )
            if( $l !== '' && !preg_match( '/^[<>] *$/', $l ) )
                // the list of hosts without proxy is long and says little: only that it is set
                $trace[] = substr( preg_replace( "/^(\* Uses proxy env variable no_proxy) == .*/i", '$1 (set)', $l ), 0, 300 );
        $trace[] = '---';
        // what usually helps with the error of curl
        $hint = array( 6 => 'the name does not resolve on the server of the viewer (DNS) - try the IP address',
            7 => 'connection refused / no route - management IP, port, the interface management profile (HTTPS) and permitted IPs of the device, firewalls between',
            28 => 'timeout - the device does not answer: routing, a firewall between, the permitted IPs of the management interface',
            35 => 'TLS handshake failed - TLS version / ciphers of the device (SSL/TLS service profile of the management) and of the server, or not HTTPS on that port',
            51 => 'the certificate does not match the name / IP - use the name of the certificate or turn the certificate check off',
            60 => 'the certificate is not trusted by the server of the viewer (self-signed / own CA) - turn the certificate check off or add the CA on the server',
            56 => 'the connection was closed - proxy, TLS inspection between, or the device', 52 => 'empty answer - not the XML API on that port?' )[$r['errno']] ?? null;
        if( $hint !== null )
            $trace[] = 'hint: ' . $hint;
        $r['headers'] = $raw === FALSE ? '' : substr( (string)$raw, 0, $hsize );
        $r['body'] = $raw === FALSE ? '' : substr( (string)$raw, $hsize );
        return $r;
    }

    /**
     * the connection test (Account): one call to a firewall / Panorama as curl -v would show it - DNS, TCP, TLS
     * (version, cipher, certificate chain, verify result), HTTP status / headers / answer - for the hosts this user may
     * reach (network rules), by the users the administrator allows (conntest). Fixed fields instead of a command line:
     * only http(s), no files, no other options. mode 'reach': GET <path>; 'api': with an own API key (kid) the XML API
     * call show system info (the key in the header X-PAN-KEY, never shown). Returns ok, a summary, the trace and the
     * curl command line to do the same elsewhere.
     */
    public function connTest( array $user, array $in ): array
    {
        if( ( $why = $this->conntestRefusal( $user ) ) !== null )
            throw new ViewerException( $why, 403 );
        $target = self::keyTarget( 'panos', $in['target'] ?? null );
        $port = null;
        if( isset( $in['port'] ) && $in['port'] !== '' && $in['port'] !== null )
        {
            if( !ctype_digit( self::str( $in['port'] ) ) || (int)$in['port'] < 1 || (int)$in['port'] > 65535 )
                throw new ViewerException( 'port: 1-65535', 400 );
            $port = (int)$in['port'];
        }
        $mode = $in['mode'] ?? 'reach';
        if( !in_array( $mode, array( 'reach', 'api' ), TRUE ) )
            throw new ViewerException( 'mode: reach or api', 400 );
        $path = $in['path'] ?? '/api/';
        if( !in_array( $path, array( '/api/', '/', '/php/login.php' ), TRUE ) )
            throw new ViewerException( 'path: /api/, / or /php/login.php', 400 );
        $tls = self::str( $in['tls'] ?? '' );
        if( !in_array( $tls, array( '', '1.2', '1.3' ), TRUE ) )
            throw new ViewerException( 'tls: empty (auto), 1.2 or 1.3', 400 );
        $verify = !empty( $in['verify'] ) && $in['verify'] !== 'false';
        $proxy = !( isset( $in['proxy'] ) && ( $in['proxy'] === FALSE || $in['proxy'] === 'false' ) );
        $sni = trim( strtolower( self::str( $in['servername'] ?? '' ) ) );
        if( $sni !== '' && ( strlen( $sni ) > 253 || !preg_match( '/^[a-z0-9]([a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}$/', $sni ) ) )
            throw new ViewerException( 'servername: the host name of the certificate (only the name is sent, the connection goes to the target)', 400 );
        if( ( $why = $this->networkRefusal( 'panos', $target, $user ) ) !== null )
            throw new ViewerException( 'can not reach ' . $target . ': ' . $why, 403 );
        $secret = null;
        if( $mode === 'api' )
        {
            $k = $this->q( "SELECT * FROM user_keys WHERE kid = ? AND user_id = ? AND kind = 'panos'", array( self::str( $in['kid'] ?? '' ), $user['id'] ) )->fetch();
            if( !$k )
                throw new ViewerException( 'kid: one of your API keys of a firewall / Panorama (Account, My API keys)', 400 );
            $secret = $this->unseal( $k['secret'] );
            if( $secret === null )
                throw new ViewerException( 'the API key can not be read (key of the installation changed?) - store it again', 400 );
            $path = '/api/';
        }
        if( !function_exists( 'curl_init' ) )
            throw new ViewerException( 'the PHP curl extension is missing on the server', 500 );

        $scheme = getenv( 'PANOSPHP_VIEWER_TEST_KEYGEN_PLAIN_HTTP' ) === '1' ? 'http' : 'https';
        $hostOf = function( string $h ) { return filter_var( $h, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) !== FALSE ? '[' . $h . ']' : $h; };
        $p = $port ?? ( $scheme === 'https' ? 443 : 80 );
        $url = $scheme . '://' . $hostOf( $sni !== '' ? $sni : $target ) . ( $port !== null ? ':' . $port : '' ) . $path;
        $post = $mode === 'api' ? 'type=op&cmd=' . rawurlencode( '<show><system><info></info></system></show>' ) : null;
        // the same with curl on another computer
        $cmd = 'curl -v' . ( $verify ? '' : ' -k' ) . ( $tls === '1.2' ? ' --tlsv1.2 --tls-max 1.2' : ( $tls === '1.3' ? ' --tlsv1.3' : '' ) )
            . ( $proxy ? '' : " --noproxy '*'" ) . ( $sni !== '' ? ' --connect-to ' . $sni . ':' . $p . ':' . $hostOf( $target ) . ':' . $p : '' )
            . ( $mode === 'api' ? " -H 'X-PAN-KEY: <your API key>' --data '" . $post . "'" : '' ) . " '" . $url . "'";
        $trace = array( ' * connection test to ' . $target . ( $port !== null ? ' port ' . $port : '' ) . ( $sni !== '' ? ' as ' . $sni : '' ) . ' ...',
            'same with curl: ' . $cmd,
            'TLS certificate check: ' . ( $scheme === 'http' ? 'plain HTTP (test simulation)' : ( $verify ? 'on' : 'off' ) ) . ', TLS version: ' . ( $tls === '' ? 'auto' : $tls )
                . ', proxy of the server environment: ' . ( $proxy ? 'yes (if set)' : 'no' ) );
        $c = $this->curlTraced( $url, array( 'post' => $post, 'verify' => $verify, 'tls' => $tls, 'proxy' => $proxy ? null : FALSE,
            'connect' => $sni !== '' ? $sni . ':' . $p . ':' . $target . ':' . $p : null, 'headers' => $secret !== null ? array( 'X-PAN-KEY: ' . $secret ) : array() ), $trace );
        $mask = function( string $t ) use ( $secret ) {
            if( $secret !== null && $secret !== '' )
                $t = str_replace( $secret, '********', $t );
            $t = preg_replace( '#(<key>)(.*?)(</key>)#s', '$1********$3', $t );
            return preg_replace( '/^(set-cookie|x-pan-key|authorization): *.*$/mi', '$1: ********', $t );
        };
        $summary = array();
        $ok = $c['raw'] !== FALSE;
        if( $ok )
        {
            $trace[] = 'answer headers: ' . trim( preg_replace( '/\r?\n/', ' | ', $mask( $c['headers'] ) ) );
            $trace[] = 'answer (' . strlen( $c['body'] ) . ' bytes): ' . substr( preg_replace( '/\s+/', ' ', $mask( $c['body'] ) ), 0, 4000 );
            $summary[] = 'reached ' . $target . ', HTTP ' . $c['code'];
            if( $mode === 'api' )
            {
                $doc = new DOMDocument();
                $resp = trim( $c['body'] ) !== '' && @$doc->loadXML( trim( $c['body'] ), LIBXML_NONET ) ? $doc->documentElement : null;
                if( $resp !== null && $resp->nodeName === 'response' && $resp->getAttribute( 'status' ) === 'success' )
                {
                    $info = array();
                    foreach( array( 'hostname', 'model', 'serial', 'sw-version', 'ip-address' ) as $f )
                        foreach( $doc->getElementsByTagName( $f ) as $e )
                        {
                            $info[] = $f . ' ' . trim( $e->textContent );
                            break;
                        }
                    $summary[] = 'XML API with your key: ok' . ( $info ? ' - ' . implode( ', ', $info ) : '' );
                }
                else
                {
                    $ok = FALSE;
                    $summary[] = 'XML API with your key: ' . ( $resp !== null && $resp->nodeName === 'response' ? substr( trim( preg_replace( '/\s+/', ' ', $mask( $resp->textContent ) ) ), 0, 200 ) ?: 'refused' : 'no XML API answer' );
                }
            }
        }
        else
            $summary[] = 'no answer: ' . ( $c['errno'] ? '[' . $c['errno'] . '] ' : '' ) . substr( $c['err'], 0, 200 );
        foreach( $trace as $l )
            if( strpos( $l, 'hint: ' ) === 0 )
                $summary[] = $l;
        unset( $secret );
        // for the diagnostics (Account, Diagnostics): the result without the trace
        $this->diagConnTest( $user, $target, $port, $mode, $ok, $summary );
        return array( 'ok' => $ok, 'summary' => $summary, 'curl' => $cmd, 'debug' => $mask( implode( "\n", $trace ) ) );
    }

    /**
     * one read-only operational command with an own API key of a firewall / Panorama (XML API type=op, the key in the
     * header X-PAN-KEY, never shown) - the answer as XML; only to hosts the user may reach. TLS as pan-os-php (the
     * certificate of the device is not checked). An error of the device or of the connection: ViewerException.
     */
    private function panosOp( array $user, array $k, string $cmd ): DOMDocument
    {
        if( ( $why = $this->networkRefusal( 'panos', (string)$k['target'], $user ) ) !== null )
            throw new ViewerException( 'can not reach ' . $k['target'] . ': ' . $why, 403 );
        $secret = $this->unseal( $k['secret'] );
        if( $secret === null )
            throw new ViewerException( 'the API key can not be read (key of the installation changed?) - store it again', 400 );
        if( !function_exists( 'curl_init' ) )
            throw new ViewerException( 'the PHP curl extension is missing on the server', 500 );
        $scheme = getenv( 'PANOSPHP_VIEWER_TEST_KEYGEN_PLAIN_HTTP' ) === '1' ? 'http' : 'https';
        $host = filter_var( $k['target'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) !== FALSE ? '[' . $k['target'] . ']' : $k['target'];
        $url = $scheme . '://' . $host . ( $k['port'] !== null && $k['port'] !== '' ? ':' . (int)$k['port'] : '' ) . '/api/';
        $trace = array();
        $c = $this->curlTraced( $url, array( 'post' => 'type=op&cmd=' . rawurlencode( $cmd ), 'verify' => FALSE, 'headers' => array( 'X-PAN-KEY: ' . $secret ) ), $trace );
        unset( $secret );
        if( $c['raw'] === FALSE )
            throw new ViewerException( $k['target'] . ': no answer' . ( $c['err'] !== '' ? ' - ' . substr( $c['err'], 0, 200 ) : '' ), 502 );
        $doc = new DOMDocument();
        if( trim( $c['body'] ) === '' || !@$doc->loadXML( trim( $c['body'] ), LIBXML_NONET ) || $doc->documentElement->nodeName !== 'response' )
            throw new ViewerException( $k['target'] . ': no XML API answer (HTTP ' . $c['code'] . ')', 502 );
        if( $doc->documentElement->getAttribute( 'status' ) !== 'success' )
            throw new ViewerException( $k['target'] . ': ' . ( substr( trim( (string)preg_replace( '/\s+/', ' ', $doc->documentElement->textContent ) ), 0, 200 ) ?: 'refused' ), 400 );
        $this->q( 'UPDATE user_keys SET last_used = ? WHERE kid = ?', array( time(), $k['kid'] ) );
        return $doc;
    }

    /**
     * the API key of a firewall / Panorama from its management address with user name + password (as pan-os-php
     * type=key-manager add=<host>: the XML API type=keygen), stored as an own entry of kind panos (personal, encrypted;
     * an entry of the same host is replaced). The password is only sent to the device (POST, never in the URL) - it is
     * not stored, not logged and not in the audit log (fields 'username' / 'password' are not kept there). Only to hosts
     * the administrator allows for runs (Account, Network for runs). TLS: the certificate is checked only with
     * 'verify' (firewalls mostly have their own certificate - as pan-os-php, which does not check it).
     * Returns the entry as keyList (never the key).
     */
    public function keyGenerate( array $user, array $in ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $target = self::keyTarget( 'panos', $in['target'] ?? null );
        $port = null;
        if( isset( $in['port'] ) && $in['port'] !== '' && $in['port'] !== null )
        {
            if( !ctype_digit( self::str( $in['port'] ) ) || (int)$in['port'] < 1 || (int)$in['port'] > 65535 )
                throw new ViewerException( 'port: 1-65535', 400 );
            $port = (int)$in['port'];
        }
        $name = $in['username'] ?? null;
        if( !is_string( $name ) || trim( $name ) === '' || strlen( $name ) > 200 || preg_match( '/[\x00-\x1F\x7F]/', $name ) )
            throw new ViewerException( 'username: the administrator of the firewall / Panorama', 400 );
        $password = $in['password'] ?? null;
        if( !is_string( $password ) || $password === '' || strlen( $password ) > 1000 )
            throw new ViewerException( 'password: the password of the administrator', 400 );
        $why = $this->networkRefusal( 'panos', $target, $user );
        if( $why !== null )
            throw new ViewerException( 'can not reach ' . $target . ': ' . $why, 403 );
        if( !function_exists( 'curl_init' ) )
            throw new ViewerException( 'the PHP curl extension is missing on the server', 500 );

        $host = filter_var( $target, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) !== FALSE ? '[' . $target . ']' : $target;
        // tests only: a plain HTTP device simulation (never set in an installation - the password would go unencrypted)
        $scheme = getenv( 'PANOSPHP_VIEWER_TEST_KEYGEN_PLAIN_HTTP' ) === '1' ? 'http' : 'https';
        $verify = !empty( $in['verify'] ) && $in['verify'] !== 'false';
        $url = $scheme . '://' . $host . ( $port !== null ? ':' . $port : '' ) . '/api/';
        // the debug trace for the user (as pan-os-php debugapi): the call, TLS, the answer - never the password, the key
        // only shortened as pan-os-php prints it
        $trace = array( " * generating an API key from '" . $target . "'" . ( $port !== null ? ' port ' . $port : '' ) . '...',
            'API call through POST: "' . $url . '?type=keygen"',
            'RAW HTTP POST Content: user=' . rawurlencode( $name ) . '&password=********',
            'TLS certificate check: ' . ( $scheme === 'http' ? 'plain HTTP (test simulation)' : ( $verify ? 'on' : 'off (as pan-os-php)' ) ) );
        // as pan-os-php (12 ... 12) for a key of usual length, a short one less (never more than a third of it)
        $short = function( string $k ) { $n = strlen( $k ) >= 72 ? 12 : ( strlen( $k ) >= 24 ? 4 : 0 );
            return $n > 0 ? substr( $k, 0, $n ) . '...' . substr( $k, -$n ) : str_repeat( '*', strlen( $k ) ); };
        $fail = function( string $msg, int $code ) use ( &$trace ) {
            $trace[] = ' FAILED: ' . $msg;
            throw new ViewerDetailException( $msg, $code, implode( "\n", $trace ) );
        };
        $c = $this->curlTraced( $url, array( 'post' => 'type=keygen&user=' . rawurlencode( $name ) . '&password=' . rawurlencode( $password ), 'verify' => $verify ), $trace );
        unset( $password, $in['password'] );
        $raw = $c['raw']; $errno = $c['errno']; $err = $c['err']; $code = $c['code'];
        if( $raw === FALSE )
            $fail( 'no answer from ' . $target . ( $port !== null ? ':' . $port : '' ) . ': ' . ( $errno ? '[' . $errno . '] ' : '' ) . substr( $err, 0, 200 ), 502 );
        $body = $c['body'];
        // the answer for the trace: the key shortened, at most 4000 characters
        $shown = preg_replace_callback( '#(<key>)(.*?)(</key>)#s', function( $m ) use ( $short ) { return $m[1] . $short( trim( $m[2] ) ) . $m[3]; }, $body );
        $trace[] = 'answer (' . strlen( $body ) . ' bytes): ' . substr( preg_replace( '/\s+/', ' ', $shown ), 0, 4000 );
        $doc = new DOMDocument();
        $ok = trim( $body ) !== '' && @$doc->loadXML( trim( $body ), LIBXML_NONET );
        $resp = $ok ? $doc->documentElement : null;
        if( $resp === null || $resp->nodeName !== 'response' )
            $fail( $target . ' did not answer as a PAN-OS XML API (HTTP ' . $code . ')', 502 );
        if( $resp->getAttribute( 'status' ) !== 'success' )
        {
            // the message of the device (e.g. "Invalid Credentials.") - a little pause against guessing passwords
            usleep( 1000000 );
            $msg = trim( preg_replace( '/\s+/', ' ', $resp->textContent ) );
            $fail( $target . ': ' . ( $msg !== '' ? substr( $msg, 0, 200 ) : 'key generation refused' ), 400 );
        }
        // as pan-os-php: response / result / key
        $key = null;
        foreach( $resp->childNodes as $r )
            if( $r instanceof DOMElement && $r->nodeName === 'result' )
                foreach( $r->childNodes as $k )
                    if( $k instanceof DOMElement && $k->nodeName === 'key' && $key === null )
                        $key = trim( $k->textContent );
        if( $key === null || $key === '' )
            $fail( $target . ' answered without <result><key> - see the answer in the debug output', 502 );
        if( preg_match( '/[\x00-\x20\x7F]/', $key ) || substr_count( $key, ':' ) > 1 || strlen( $key ) > 4000 )
            $fail( $target . ' answered a key the key store can not hold (' . strlen( $key ) . ' characters'
                . ( preg_match( '/[\x00-\x20\x7F]/', $key ) ? ', with spaces / line breaks' : '' ) . ( substr_count( $key, ':' ) > 1 ? ', more than one ":"' : '' ) . ')', 502 );
        $trace[] = ' OK, key is ' . $short( $key );
        try
        {
            $this->keyStore( $user, 'panos', $target, $port, self::str( $in['label'] ?? '' ), $key );
        }
        catch( ViewerException $e )
        {
            $fail( 'key received, but not stored: ' . $e->getMessage(), $e->getCode() ?: 400 );
        }
        foreach( $this->keyList( $user ) as $k )
            if( $k['kind'] === 'panos' && $k['target'] === $target )
                return $k + array( 'debug' => implode( "\n", $trace ) );
        $fail( 'key not stored', 500 );
    }

    /**
     * takes the entries of an existing .panconfkeystore (the text of the file) as entries of the user: every line
     * "<name>[%<port>]:<value>" by its kind; an entry of the same kind and target is replaced. Lines that do not fit are
     * skipped - with the line number and the reason, never their content.
     */
    public function keyImport( array $user, $text ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        if( !is_string( $text ) || $text === '' || strlen( $text ) > 1048576 )
            throw new ViewerException( 'keystore: the content of a .panconfkeystore file (at most 1 MB)', 400 );
        $lines = preg_split( '/\r?\n/', $text );
        if( count( $lines ) > 5000 )
            throw new ViewerException( 'keystore: at most 5000 lines', 400 );
        $done = array();
        $skipped = array();
        foreach( $lines as $i => $line )
        {
            if( trim( $line ) === '' || $line[0] === '#' )
                continue;
            $pos = strpos( $line, ':' );
            if( $pos === FALSE || $pos === 0 )
            {
                $skipped[] = array( 'line' => $i + 1, 'reason' => 'no "<name>:<value>"' );
                continue;
            }
            $name = substr( $line, 0, $pos );
            $value = substr( $line, $pos + 1 );
            $port = null;
            if( strpos( $name, '%' ) !== FALSE )
            {
                list( $name, $p ) = explode( '%', $name, 2 );
                if( ctype_digit( $p ) && (int)$p >= 1 && (int)$p <= 65535 )
                    $port = (int)$p;
            }
            $kind = self::keyKindOf( $name );
            // a host key of the command line: the known host key of this user for the SSH console
            if( $kind === 'sshhostkey' )
            {
                $h = strtolower( substr( $name, 11 ) );
                if( ( filter_var( $h, FILTER_VALIDATE_IP ) !== FALSE || preg_match( '/^[a-z0-9]([a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}$/', $h ) ) && preg_match( '#^SHA256:[A-Za-z0-9+/]{20,64}$#', $value ) )
                {
                    $this->q( 'INSERT OR IGNORE INTO ssh_hostkeys (user_id, host, port, fingerprint, created) VALUES (?,?,?,?,?)', array( $user['id'], $h, $port ?? 22, $value, time() ) );
                    $done[] = array( 'kind' => 'sshhostkey', 'target' => $h . ':' . ( $port ?? 22 ) );
                }
                else
                    $skipped[] = array( 'line' => $i + 1, 'reason' => 'sshhostkey: no host / SHA256 fingerprint' );
                continue;
            }
            try
            {
                $in = array( 'kind' => $kind, 'port' => $kind === 'panos' || $kind === 'ssh' ? $port : null );
                if( $kind === 'scm' )
                {
                    $in['target'] = substr( $name, 6 );
                    list( $in['client_id'], $in['client_secret'] ) = array_pad( explode( '%', $value, 2 ), 2, '' );
                }
                elseif( $kind === 'ssh' )
                {
                    // ssh_<user>@<host>%<port>:<password base64>
                    $in['target'] = substr( $name, 4 );
                    $pw = base64_decode( $value, TRUE );
                    if( $pw === FALSE || $pw === '' )
                        throw new ViewerException( 'the password is not base64 (as type=key-manager add=ssh_… writes it)', 400 );
                    $in['key'] = $pw;
                    if( $in['port'] === 22 )
                        $in['port'] = null;
                }
                else
                {
                    $in['target'] = $kind === 'egressip' ? substr( $name, 15 ) : ( $kind === 'ldap' ? substr( $name, 9 ) : $name );
                    $in['key'] = $value;
                }
                $k = $this->keyAdd( $user, $in );
                $done[] = array( 'kind' => $k['kind'], 'target' => $k['target'] );
            }
            catch( ViewerException $e )
            {
                $skipped[] = array( 'line' => $i + 1, 'reason' => $kind . ': ' . $e->getMessage() );
            }
        }
        return array( 'imported' => $done, 'skipped' => $skipped );
    }

    /** change an entry of the user: the label, and - when given - a new secret (as keyAdd: key / client_id + client_secret) */
    public function keyUpdate( array $user, $kid, array $in ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $k = $this->q( 'SELECT * FROM user_keys WHERE kid = ? AND user_id = ?', array( (string)$kid, $user['id'] ) )->fetch();
        if( !$k )
            throw new ViewerException( 'not found', 404 );
        $newSecret = ( isset( $in['key'] ) && $in['key'] !== '' ) || ( $k['kind'] === 'ssh' && isset( $in['password'] ) && $in['password'] !== '' ) || ( isset( $in['client_id'] ) && $in['client_id'] !== '' ) || ( isset( $in['client_secret'] ) && $in['client_secret'] !== '' );
        if( $newSecret )
            // the same checks as a new entry; it replaces the secret of this kind and target
            return $this->keyAdd( $user, array( 'kind' => $k['kind'], 'target' => $k['target'], 'port' => $in['port'] ?? $k['port'], 'label' => $in['label'] ?? $k['label'] ) + $in );
        // not given (e.g. only token_perms): the label stays
        $label = trim( self::str( array_key_exists( 'label', $in ) ? $in['label'] : $k['label'] ) );
        $label = $label === '' ? $k['target'] : self::checkLabel( $label, 'label' );
        $port = $k['port'];
        if( ( $k['kind'] === 'panos' || $k['kind'] === 'ssh' ) && array_key_exists( 'port', $in ) )
        {
            if( $in['port'] === '' || $in['port'] === null )
                $port = null;
            elseif( !ctype_digit( self::str( $in['port'] ) ) || (int)$in['port'] < 1 || (int)$in['port'] > 65535 )
                throw new ViewerException( 'port: 1-65535', 400 );
            else
                $port = (int)$in['port'];
        }
        $uiHost = $k['kind'] === 'scm' && array_key_exists( 'ui_host', $in ) ? self::uiHost( $in['ui_host'] ) : ( $k['ui_host'] ?? null );
        $this->q( 'UPDATE user_keys SET label = ?, port = ?, ui_host = ? WHERE id = ?', array( $label, $port, $uiHost, $k['id'] ) );
        // API tokens: this key's own setting (a list) or null = the general setting of the user
        if( array_key_exists( 'token_perms', $in ) )
        {
            if( !in_array( $k['kind'], self::TOKEN_KEY_KINDS, TRUE ) && $in['token_perms'] !== null && $in['token_perms'] !== array() )
                throw new ViewerException( 'token_perms: only keys of a firewall / Panorama / SCM tenant can be used by API tokens', 400 );
            $this->q( 'UPDATE user_keys SET token_perms = ? WHERE id = ?', array( $in['token_perms'] === null ? null : implode( ',', self::permArg( $in['token_perms'], 'token_perms' ) ), $k['id'] ) );
        }
        foreach( $this->keyList( $user ) as $x )
            if( $x['kid'] === $k['kid'] )
                return $x;
        throw new ViewerException( 'not found', 404 );
    }
}
