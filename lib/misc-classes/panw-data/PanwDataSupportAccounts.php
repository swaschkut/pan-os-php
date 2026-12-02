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
 * PANW data source: the CSP accounts of the user in the support portal (Account, My Accounts - the Account Selector):
 * account id, name, type, the user's roles, MFA. Read only, live, shown to the user only. See PanwSupportPortal.
 */
class PanwDataSupportAccounts extends PanwDataSource
{
    public function id(): string
    {
        return 'support-accounts';
    }

    public function title(): string
    {
        return 'Support portal: my accounts';
    }

    public function group(): string
    {
        return 'Support portal (sign-in)';
    }

    public function label(): string
    {
        return 'My accounts';
    }

    public function description(): string
    {
        return 'The CSP accounts you can open in the customer support portal (Account, My Accounts) with your Palo Alto Networks sign-in: '
            . 'account id, name, type, your roles, MFA. Read only; shown to you only.';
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
        return array( 'id' => 'Account id', 'name' => 'Account name', 'type' => 'Type', 'roles' => 'Your roles', 'mfa' => 'MFA' );
    }

    public function filters(): array
    {
        return array( 'q' => array( 'label' => 'Search (id, name, role)', 'kind' => 'text' ) );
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
        $search = mb_strtolower( trim( is_string( $q['q'] ?? null ) ? $q['q'] : '' ) );
        $p = PanwSupportPortal::open( new PanwSso( $key ), '' );
        $rows = array_values( array_filter( $p->accountList(), function( $a ) use ( $search ) {
            return $search === '' || strpos( mb_strtolower( $a['id'] . ' ' . $a['name'] . ' ' . $a['roles'] ), $search ) !== FALSE; } ) );
        return array( 'total' => count( $rows ), 'rows' => array_slice( $rows, $offset, $limit ), 'key' => $p->session(),
            'info' => array( 'csp' => $p->supportAccountId ) );
    }
}
