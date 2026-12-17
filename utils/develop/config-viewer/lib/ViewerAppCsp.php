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
 * CSP data (the copy of the support portal of a user) shared with other users per CSP account id, and the API tokens
 * of a user without a project (todo/mcp-server.md, step 4b).
 *
 * - A share: owner + CSP account id + one user (or every user: grantee 0) + rights read / sync + the parts of the copy
 *   (accounts, assets, members, devices). Made and removed by the owner only. A sync of a shared account runs with the sign-in of
 *   the owner and writes into the copy of the owner - the sign-in itself is never shared.
 * - A user token (no project): reads the public PANW data and the CSP data of its user (own and shared with him) - at
 *   most csp_perms (read / sync), optionally only some CSP accounts. Never a project, never an API key.
 */
trait ViewerAppCsp
{
    /** the rights of a share / a user token, in the order of the chain (sync needs read) */
    const CSP_PERMS = array( 'read', 'sync' );
    /** the parts of the copy of the support portal */
    const CSP_PARTS = array( 'accounts', 'assets', 'members', 'devices' );
    /** a share without parts: these (members are people - only when given) */
    const CSP_PARTS_DEFAULT = array( 'accounts', 'assets' );

    /** the tables (called by the migrations of ViewerApp) */
    private function cspSchema(): void
    {
        $this->db->exec( 'CREATE TABLE IF NOT EXISTS csp_shares (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            csp TEXT NOT NULL, grantee_id INTEGER NOT NULL, perms TEXT NOT NULL, parts TEXT NOT NULL, created INTEGER NOT NULL, UNIQUE(owner_id, csp, grantee_id))' );
        $this->db->exec( 'CREATE TABLE IF NOT EXISTS user_tokens (id INTEGER PRIMARY KEY, tid TEXT NOT NULL UNIQUE, hash TEXT NOT NULL,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, label TEXT NOT NULL, csp_perms TEXT NOT NULL, csp_ids TEXT,
            expires INTEGER NOT NULL, created INTEGER NOT NULL, last_used INTEGER)' );
    }

    /** a list of rights: known ones only, each with the one before it in the chain */
    private static function cspPermArg( $perms, string $field ): array
    {
        if( !is_array( $perms ) )
            throw new ViewerException( $field . ': a list of ' . implode( ', ', self::CSP_PERMS ), 400 );
        $out = array();
        foreach( self::CSP_PERMS as $i => $perm )
            if( in_array( $perm, $perms, TRUE ) )
            {
                if( $i > 0 && !in_array( self::CSP_PERMS[$i - 1], $perms, TRUE ) )
                    throw new ViewerException( $field . ': ' . $perm . ' needs ' . self::CSP_PERMS[$i - 1], 400 );
                $out[] = $perm;
            }
        if( count( $out ) !== count( array_unique( $perms ) ) )
            throw new ViewerException( $field . ': a list of ' . implode( ', ', self::CSP_PERMS ), 400 );
        return $out;
    }

    private static function cspId( $csp ): string
    {
        $csp = is_scalar( $csp ) ? trim( (string)$csp ) : '';
        if( !preg_match( '/^[0-9]{1,15}$/', $csp ) )
            throw new ViewerException( 'csp: the number of a CSP account', 400 );
        return $csp;
    }

    private static function cspList( string $s ): array
    {
        return $s === '' ? array() : array_values( array_filter( explode( ',', $s ), 'strlen' ) );
    }

    // ------------------------------------------------------------------ shares (the owner, session only)

    /** GET csp/shares - what I share (with whom) and what is shared with me */
    public function cspShareList( array $user ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $mine = array();
        foreach( $this->q( 'SELECT s.*, u.name AS grantee FROM csp_shares s LEFT JOIN users u ON u.id = s.grantee_id WHERE s.owner_id = ? ORDER BY s.csp, s.id',
            array( $user['id'] ) )->fetchAll() as $s )
            $mine[] = array( 'id' => (int)$s['id'], 'csp' => $s['csp'], 'user' => (int)$s['grantee_id'] === 0 ? '*' : (string)$s['grantee'],
                'perms' => self::cspList( $s['perms'] ), 'parts' => self::cspList( $s['parts'] ), 'created' => (int)$s['created'] );
        return array( 'mine' => $mine, 'with_me' => array_values( array_filter( $this->cspAccounts( $user ), function( $a ) { return !$a['own']; } ) ),
            'perms' => self::CSP_PERMS, 'parts' => self::CSP_PARTS );
    }

    /**
     * POST csp/shares {csp, user ('*': every user), perms, parts} - share one CSP account of my copy (made or changed:
     * one share per account and user)
     */
    public function cspShareSet( array $user, array $in ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $csp = self::cspId( $in['csp'] ?? null );
        $st = $this->panwSupportStore( $user );
        $known = array_merge( $st->csps(), array_map( function( $a ) { return (string)( $a['id'] ?? '' ); }, (array)( ( $st->accounts() ?? array() )['accounts'] ?? array() ) ) );
        if( !in_array( $csp, $known, TRUE ) )
            throw new ViewerException( 'csp: one of the CSP accounts of your copy of the support portal (sync it first)', 400 );
        $name = is_string( $in['user'] ?? null ) ? trim( $in['user'] ) : '';
        if( $name === '*' )
            $grantee = 0;
        else
        {
            $g = $name !== '' ? $this->userByName( $name ) : null;
            if( $g === null )
                throw new ViewerException( 'user: a user of the viewer, or * for every user', 400 );
            if( (int)$g['id'] === (int)$user['id'] )
                throw new ViewerException( 'user: not yourself', 400 );
            $grantee = (int)$g['id'];
        }
        $perms = self::cspPermArg( $in['perms'] ?? array( 'read' ), 'perms' );
        if( count( $perms ) === 0 )
            throw new ViewerException( 'perms: at least read (to take a share back: delete it)', 400 );
        $parts = $in['parts'] ?? self::CSP_PARTS_DEFAULT;
        if( !is_array( $parts ) || count( $parts ) === 0 || count( array_diff( $parts, self::CSP_PARTS ) ) > 0 )
            throw new ViewerException( 'parts: a list of ' . implode( ', ', self::CSP_PARTS ), 400 );
        $parts = array_values( array_intersect( self::CSP_PARTS, $parts ) );
        $this->q( 'INSERT INTO csp_shares (owner_id, csp, grantee_id, perms, parts, created) VALUES (?,?,?,?,?,?)
            ON CONFLICT(owner_id, csp, grantee_id) DO UPDATE SET perms = excluded.perms, parts = excluded.parts',
            array( $user['id'], $csp, $grantee, implode( ',', $perms ), implode( ',', $parts ), time() ) );
        foreach( $this->cspShareList( $user )['mine'] as $s )
            if( $s['csp'] === $csp && $s['user'] === ( $grantee === 0 ? '*' : $name ) )
                return $s;
        throw new ViewerException( 'not found', 404 );
    }

    /** DELETE csp/shares/<id> - the owner takes a share back (works at once, also for the tokens of the other user) */
    public function cspShareDelete( array $user, $id ): void
    {
        if( isset( $user['token'] ) || !ctype_digit( (string)$id )
            || $this->q( 'DELETE FROM csp_shares WHERE id = ? AND owner_id = ?', array( (int)$id, $user['id'] ) )->rowCount() === 0 )
            throw new ViewerException( 'not found', 404 );
    }

    // ------------------------------------------------------------------ the CSP accounts a user / token reaches

    /** what a token may do with CSP data: a user token its csp_perms (and accounts), a project token nothing */
    private static function cspTokenLimit( array $user ): ?array
    {
        if( !isset( $user['token'] ) )
            return null;
        return array( 'perms' => ( $user['token']['kind'] ?? 'project' ) === 'user' ? (array)( $user['token']['csp_perms'] ?? array() ) : array(),
            'ids' => $user['token']['csp_ids'] ?? null );
    }

    /**
     * GET csp/accounts - the CSP accounts of my copy (own: every right, every part) and the ones shared with me (owner,
     * rights, parts); with a token at most what the token may (rights, accounts). Per account: name, state of the copy.
     */
    public function cspAccounts( array $user ): array
    {
        $limit = self::cspTokenLimit( $user );
        if( $limit !== null && count( $limit['perms'] ) === 0 )
            throw new ViewerException( 'not allowed with this API token: CSP data need an API token of the user (Account, API tokens without project) with the right read', 403 );
        $this->panwSupportLoad();
        $out = array();
        $add = function( array $owner, string $csp, array $perms, array $parts, bool $own, ?string $name ) use ( &$out, $limit ) {
            if( $limit !== null )
            {
                $perms = array_values( array_intersect( $perms, $limit['perms'] ) );
                if( count( $perms ) === 0 || ( $limit['ids'] !== null && !in_array( $csp, $limit['ids'], TRUE ) ) )
                    return;
            }
            $meta = $this->panwSupportStore( $owner )->meta( $csp );
            $key = $owner['id'] . ':' . $csp;
            // the same account shared directly and with every user: the more of both
            if( isset( $out[$key] ) )
            {
                $out[$key]['perms'] = array_values( array_intersect( self::CSP_PERMS, array_merge( $out[$key]['perms'], $perms ) ) );
                $out[$key]['parts'] = array_values( array_intersect( self::CSP_PARTS, array_merge( $out[$key]['parts'], $parts ) ) );
                return;
            }
            $out[$key] = array( 'csp' => $csp, 'name' => $name, 'owner' => $owner['name'], 'own' => $own, 'perms' => $perms, 'parts' => $parts,
                'synced_at' => $meta['synced_at'] ?? null, 'state' => $meta['state'] ?? null, 'assets' => isset( $meta['assets'] ) ? (int)$meta['assets'] : null );
        };
        $names = function( array $owner ): array {
            $n = array();
            foreach( (array)( ( $this->panwSupportStore( $owner )->accounts() ?? array() )['accounts'] ?? array() ) as $a )
                if( isset( $a['id'] ) )
                    $n[(string)$a['id']] = (string)( $a['name'] ?? '' );
            return $n;
        };
        $own = $names( $user );
        foreach( array_unique( array_merge( array_keys( $own ), $this->panwSupportStore( $user )->csps() ) ) as $c )
            $add( $user, (string)$c, self::CSP_PERMS, self::CSP_PARTS, TRUE, $own[(string)$c] ?? null );
        foreach( $this->q( 'SELECT * FROM csp_shares WHERE grantee_id IN (0, ?) AND owner_id != ? ORDER BY owner_id, csp', array( $user['id'], $user['id'] ) )->fetchAll() as $s )
        {
            $owner = $this->userById( (int)$s['owner_id'] );
            if( $owner === null )
                continue;
            $add( $owner, $s['csp'], self::cspList( $s['perms'] ), self::cspList( $s['parts'] ), FALSE, $names( $owner )[$s['csp']] ?? null );
        }
        return array_values( $out );
    }

    /**
     * one CSP account for $perm (and $part): the owner of the copy and the entry of cspAccounts - else 403 / 404.
     * $owner: the user name of the owner when two users share the same account id (default: my own, then the first).
     */
    private function cspAccess( array $user, $csp, string $perm, ?string $part = null, $owner = null ): array
    {
        $csp = self::cspId( $csp );
        $match = array_values( array_filter( $this->cspAccounts( $user ), function( $a ) use ( $csp, $owner ) {
            return $a['csp'] === $csp && ( !is_string( $owner ) || $owner === '' || $a['owner'] === $owner );
        } ) );
        usort( $match, function( $a, $b ) { return (int)$b['own'] <=> (int)$a['own']; } );
        if( count( $match ) === 0 )
            throw new ViewerException( 'not found: the CSP account ' . $csp . ' is neither in your copy of the support portal nor shared with you' . ( isset( $user['token'] ) ? ' (or not for this API token)' : '' ), 404 );
        $a = $match[0];
        if( !in_array( $perm, $a['perms'], TRUE ) )
            throw new ViewerException( 'not allowed: ' . $perm . ' of the CSP account ' . $csp . ( $a['own'] ? ' with this API token' : ' (shared by ' . $a['owner'] . ' with ' . implode( ', ', $a['perms'] ) . ')' ), 403 );
        if( $part !== null && !in_array( $part, $a['parts'], TRUE ) )
            throw new ViewerException( 'not allowed: the part ' . $part . ' of the CSP account ' . $csp . ' is not shared (' . implode( ', ', $a['parts'] ) . ')', 403 );
        // the owner as a user of his own (without the token: the copy and a sync are his)
        $o = $a['own'] ? array_diff_key( $user, array( 'token' => 1 ) ) : $this->userByName( $a['owner'] );
        if( $o === null )
            throw new ViewerException( 'not found', 404 );
        return array( $o, $a );
    }

    /**
     * GET csp/<csp>/<part>?serial=&q=&offset=&limit=&owner= - the rows of one part of a CSP account (own or shared), from
     * the copy (no portal); accounts: only this account
     */
    public function cspQuery( array $user, $csp, $part, array $q ): array
    {
        if( !in_array( $part, self::CSP_PARTS, TRUE ) )
            throw new ViewerException( 'part: ' . implode( ', ', self::CSP_PARTS ), 400 );
        list( $owner, $a ) = $this->cspAccess( $user, $csp, 'read', $part, $q['owner'] ?? null );
        $offset = isset( $q['offset'] ) && ctype_digit( (string)$q['offset'] ) ? (int)$q['offset'] : 0;
        $limit = isset( $q['limit'] ) && ctype_digit( (string)$q['limit'] ) ? (int)$q['limit'] : 100;
        $filter = array( 'serial' => is_string( $q['serial'] ?? null ) ? mb_substr( $q['serial'], 0, 64 ) : '', 'q' => is_string( $q['q'] ?? null ) ? mb_substr( $q['q'], 0, 200 ) : '' );
        if( $part === 'accounts' )
        {
            // the other accounts of the owner are not shared: only this one
            $t = $this->panwSupportStore( $owner )->table( 'accounts', $a['csp'], $filter, 0, 100000 );
            $rows = array_values( array_filter( $t['rows'], function( $r ) use ( $a ) { return (string)( $r['id'] ?? '' ) === $a['csp']; } ) );
            $t['total'] = count( $rows );
            $t['rows'] = array_slice( $rows, $offset, min( 500, max( 1, $limit ) ) );
            $t['offset'] = $offset;
        }
        else
            $t = $this->panwSupportStore( $owner )->table( $part, $a['csp'], $filter, $offset, min( 500, max( 1, $limit ) ) );
        unset( $t['choices']['csp'] );
        return array( 'csp' => $a['csp'], 'owner' => $a['owner'], 'own' => $a['own'], 'part' => $part ) + $t;
    }

    /**
     * POST csp/<csp>/sync {full, owner} - a sync of a CSP account (right sync): a run with the sign-in of the owner of
     * the copy, into his copy; the run notes who started it (x-panws-by)
     */
    public function cspSync( array $user, $csp, array $in ): array
    {
        list( $owner, $a ) = $this->cspAccess( $user, $csp, 'sync', null, $in['owner'] ?? null );
        $by = (int)$owner['id'] !== (int)$user['id'] || isset( $user['token'] ) ? array( 'by' => (int)$user['id'], 'by_token' => $user['token']['tid'] ?? null ) : array();
        return $this->jobCreate( $this->panwSupportRunUser( $owner ), self::SYSTEM_PID, null, 'panw-support', array( 'csp' => $a['csp'], 'full' => !empty( $in['full'] ) ) + $by );
    }

    // ------------------------------------------------------------------ API tokens of a user without a project

    /** POST user-tokens {label, days, csp_perms, csp_ids} - session only; the secret is shown once */
    public function userTokenCreate( array $user, array $in ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        $label = self::checkLabel( $in['label'] ?? null, 'label' );
        $days = $in['days'] ?? null;
        if( !is_int( $days ) || $days < 1 || $days > self::TOKEN_MAX_DAYS )
            throw new ViewerException( 'days: 1-' . self::TOKEN_MAX_DAYS, 400 );
        $perms = self::cspPermArg( $in['csp_perms'] ?? array(), 'csp_perms' );
        $ids = null;
        if( isset( $in['csp_ids'] ) )
        {
            if( !is_array( $in['csp_ids'] ) || count( $in['csp_ids'] ) === 0 || count( $in['csp_ids'] ) > 100 )
                throw new ViewerException( 'csp_ids: a list of CSP account ids (left out: every account the user reaches)', 400 );
            $ids = array_values( array_unique( array_map( array( 'self', 'cspId' ), $in['csp_ids'] ) ) );
        }
        // one id for both kinds of token (userByToken looks in both)
        do
            $tid = self::randomId( 8 );
        while( $this->q( 'SELECT 1 FROM tokens WHERE tid = ? UNION SELECT 1 FROM user_tokens WHERE tid = ?', array( $tid, $tid ) )->fetch() );
        $secret = self::randomId( 32 );
        $expires = time() + $days * 86400;
        $this->q( 'INSERT INTO user_tokens (tid, hash, user_id, label, csp_perms, csp_ids, expires, created) VALUES (?,?,?,?,?,?,?,?)',
            array( $tid, hash( 'sha256', $secret ), $user['id'], $label, implode( ',', $perms ), $ids === null ? null : json_encode( $ids ), $expires, time() ) );
        return array( 'tid' => $tid, 'label' => $label, 'csp_perms' => $perms, 'csp_ids' => $ids, 'expires' => $expires, 'token' => 'pvt_' . $tid . '_' . $secret );
    }

    /** GET user-tokens - my tokens without project (never the secret) */
    public function userTokenList( array $user ): array
    {
        if( isset( $user['token'] ) )
            throw new ViewerException( 'not found', 404 );
        return array( 'tokens' => array_map( function( $t ) {
            return array( 'tid' => $t['tid'], 'label' => $t['label'], 'csp_perms' => self::cspList( $t['csp_perms'] ),
                'csp_ids' => $t['csp_ids'] === null ? null : array_values( (array)json_decode( $t['csp_ids'], TRUE ) ),
                'expires' => (int)$t['expires'], 'created' => (int)$t['created'], 'last_used' => $t['last_used'] !== null ? (int)$t['last_used'] : null );
        }, $this->q( 'SELECT * FROM user_tokens WHERE user_id = ? ORDER BY id', array( $user['id'] ) )->fetchAll() ), 'perms' => self::CSP_PERMS );
    }

    public function userTokenDelete( array $user, $tid ): void
    {
        if( isset( $user['token'] ) || !is_string( $tid )
            || $this->q( 'DELETE FROM user_tokens WHERE tid = ? AND user_id = ?', array( $tid, $user['id'] ) )->rowCount() === 0 )
            throw new ViewerException( 'not found', 404 );
    }

    /** userByToken for a user token: the user with token kind user, or null */
    private function userByUserToken( string $tid, string $secret ): ?array
    {
        $t = $this->q( 'SELECT * FROM user_tokens WHERE tid = ?', array( $tid ) )->fetch();
        if( !$t || !hash_equals( $t['hash'], hash( 'sha256', $secret ) ) || (int)$t['expires'] < time() )
            return null;
        $u = $this->userById( (int)$t['user_id'] );
        if( $u === null )
            return null;
        if( (int)$t['last_used'] < time() - 60 )
            $this->q( 'UPDATE user_tokens SET last_used = ? WHERE id = ?', array( time(), $t['id'] ) );
        // no project (project_id 0 is none): projectGet refuses every project; no API key
        $u['token'] = array( 'kind' => 'user', 'project_id' => 0, 'role' => 'read', 'tid' => $t['tid'], 'key_perms' => array(), 'key_kids' => array(),
            'csp_perms' => self::cspList( $t['csp_perms'] ), 'csp_ids' => $t['csp_ids'] === null ? null : array_values( (array)json_decode( $t['csp_ids'], TRUE ) ) );
        return $u;
    }
}
