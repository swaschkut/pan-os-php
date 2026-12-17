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

require_once __DIR__ . '/../PanwSso.php';
require_once __DIR__ . '/PanwSupportPortal.php';

/**
 * PANW data source: the members (users) of a CSP account of the support portal (Members → Manage Users) with the user's
 * own sign-in - name, email, roles, state, MFA, activation, last sign-in. Read only, live, shown to the user only. See
 * PanwSupportPortal.
 */
class PanwDataSupportMembers extends PanwDataSource
{
    public function id(): string
    {
        return 'support-members';
    }

    public function title(): string
    {
        return 'Support portal: members';
    }

    public function group(): string
    {
        return 'Support portal (sign-in)';
    }

    public function label(): string
    {
        return 'Members';
    }

    public function description(): string
    {
        return 'Who has access to a CSP account of the customer support portal (Members, Manage Users) with your Palo Alto Networks sign-in: '
            . 'name, email, roles, state, MFA, activation, last sign-in. Read only; shown to you only.';
    }

    public function hosts(): array
    {
        return array( PanwSupportPortal::HOST, PanwSso::SSO_HOST );
    }

    public function mode(): string
    {
        return 'live';
    }

    public function keyName(): ?string
    {
        return 'panw-sso-session';
    }

    public function columns(): array
    {
        return array( 'name' => 'Name', 'email' => 'Email', 'roles' => 'Roles', 'state' => 'State', 'mfa' => 'MFA', 'activated' => 'Activated',
            'last_login' => 'Last sign-in', 'description' => 'Description', 'default' => 'Default account', 'csp' => 'CSP account' );
    }

    public function filters(): array
    {
        return array(
            'csp' => array( 'label' => 'CSP account', 'kind' => 'text', 'list' => TRUE, 'empty' => 'your default account' ),
            'q' => array( 'label' => 'Search (name, email, role)', 'kind' => 'text' ),
        );
    }

    public function update( string $dir, callable $fetch, array $opt, callable $log, ?array $old ): array
    {
        throw new RuntimeException( 'the support portal is asked live (with your sign-in) - nothing to update' );
    }

    public function allRows( string $dir ): array
    {
        return array();
    }

    public function query( array $q, string $key, callable $request, int $offset, int $limit ): array
    {
        $csp = trim( is_string( $q['csp'] ?? null ) ? $q['csp'] : '' );
        $search = mb_strtolower( trim( is_string( $q['q'] ?? null ) ? $q['q'] : '' ) );
        $sso = new PanwSso( $key );
        $p = PanwSupportPortal::open( $sso, $csp !== '' ? PanwSupportPortal::cspId( $csp ) : '' );
        $list = self::fetch( $p );
        $rows = array();
        foreach( $list as $m )
            if( is_array( $m ) )
            {
                $r = self::row( $m, $p->supportAccountId );
                if( $search === '' || strpos( mb_strtolower( $r['name'] . ' ' . $r['email'] . ' ' . $r['roles'] ), $search ) !== FALSE )
                    $rows[] = $r;
            }
        return array( 'total' => count( $rows ), 'rows' => array_slice( $rows, $offset, $limit ), 'key' => $p->session(),
            'choices' => array( 'csp' => $p->accountChoices() ), 'info' => array( 'csp' => $p->supportAccountId, 'accounts' => $p->accounts ) );
    }

    /** every member of the account as the page asks for them (ManageUsers action=Get, requestParameters; pages from 0) */
    public static function fetch( PanwSupportPortal $p ): array
    {
        $list = array();
        for( $page = 0; $page < 100; $page++ )
        {
            $j = $p->api( 'POST', '/api/UserProfile/ManageUsers', array( 'supportAccountId' => $p->supportAccountId, 'userAccountId' => $p->userAccountId, 'action' => 'Get' ),
                array( 'requestParameters' => array( 'search_field' => null, 'search_value' => null, 'page' => $page, 'size' => 100, 'sort' => null ) ) );
            $part = $j['data']['membership'] ?? null;
            if( !is_array( $part ) )
                throw new RuntimeException( 'support portal: the member list has no members (the portal may have changed)' );
            $list = array_merge( $list, $part );
            if( count( $part ) === 0 || $page + 1 >= (int)( $j['data']['totalPages'] ?? 1 ) )
                break;
        }
        return $list;
    }

    /** one member as a row */
    public static function row( array $m, string $csp ): array
    {
        $t = array( 'PanwSupportPortal', 'text' );
        $roles = array();
        foreach( (array)( $m['membershipRoles'] ?? array() ) as $r )
            $roles[] = is_array( $r ) ? $t( $r['roleName'] ?? $r['name'] ?? $r['role'] ?? '' ) : $t( $r );
        $name = $t( $m['displayName'] ?? '' );
        if( $name === '' )
            $name = trim( $t( $m['firstName'] ?? '' ) . ' ' . $t( $m['lastName'] ?? '' ) );
        return array( 'name' => $name, 'email' => $t( $m['email'] ?? '' ), 'roles' => implode( "\n", array_filter( $roles, 'strlen' ) ),
            'state' => $t( $m['membershipStatus'] ?? '' ), 'mfa' => array_key_exists( 'isMfaEnabled', $m ) ? ( !empty( $m['isMfaEnabled'] ) ? 'yes' : 'no' ) : '',
            'activated' => PanwSupportPortal::day( $m['activationDate'] ?? '' ), 'last_login' => PanwSupportPortal::day( $m['lastLoginDate'] ?? '' ),
            'description' => $t( $m['description'] ?? '' ), 'default' => !empty( $m['isDefaultAccount'] ) ? 'yes' : '', 'csp' => $csp );
    }
}
