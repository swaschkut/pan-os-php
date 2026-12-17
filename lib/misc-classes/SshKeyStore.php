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
 * SSH logins and SSH host keys in the key store of pan-os-php (.panconfkeystore, PanAPIConnector), used by
 * type=ssh-connector, type=url-check lookup=ssh, gratuitous-arp (RUNSSH) and type=key-manager:
 *
 *   ssh_<user>@<host>%<port>:<password, base64>      the password of an SSH login (base64: any character, no ':' in it)
 *   sshhostkey_<host>%<port>:<SHA-256 fingerprint>    the host key seen at the first login (trust on first use)
 *
 * Both are named entries (no XML API behind them). The key store is a plain file in the home folder - base64 is no
 * encryption: the file is written with mode 600 (only its owner can read it).
 * The password of a login is saved after a successful login (ssh-connector, url-check) - a wrong one never.
 * A host key that differs from the stored one stops the connection before the password is sent.
 */
class SshKeyStore
{
    const LOGIN_PREFIX = 'ssh_';
    const HOSTKEY_PREFIX = 'sshhostkey_';

    /** user and host of "user@host" (the host after the last '@') - null when it is not that form */
    public static function splitUserHost( string $userAtHost ): ?array
    {
        $at = strrpos( $userAtHost, '@' );
        if( $at === FALSE || $at === 0 || $at === strlen( $userAtHost ) - 1 )
            return null;
        return array( substr( $userAtHost, 0, $at ), substr( $userAtHost, $at + 1 ) );
    }

    /** the name of the entry of a login; the user keeps its case, the host is in lower case */
    public static function loginEntry( string $user, string $host ): string
    {
        self::check( $user, 'user' );
        self::check( $host, 'host' );
        return self::LOGIN_PREFIX . $user . '@' . strtolower( $host );
    }

    public static function hostKeyEntry( string $host ): string
    {
        self::check( $host, 'host' );
        return self::HOSTKEY_PREFIX . strtolower( $host );
    }

    /** no characters that have a meaning in a line of the key store (':' '%' whitespace '/'); an IPv6 address: no */
    private static function check( string $v, string $what ): void
    {
        if( $v === '' || strlen( $v ) > 200 || preg_match( '#[\x00-\x20\x7F:%/]#', $v ) )
            throw new RuntimeException( "SSH key store: " . $what . " '" . $v . "' - no spaces, ':', '%' or '/' (an IPv6 address: use the host name)" );
    }

    private static function find( string $name, int $port ): ?PanAPIConnector
    {
        PanAPIConnector::loadConnectorsFromUserHome();
        foreach( PanAPIConnector::$savedConnectors as $c )
            if( (string)$c->apihost === $name && (int)$c->port === $port )
                return $c;
        return null;
    }

    private static function put( string $name, int $port, string $value ): void
    {
        PanAPIConnector::loadConnectorsFromUserHome();
        foreach( PanAPIConnector::$savedConnectors as $i => $c )
            if( (string)$c->apihost === $name && (int)$c->port === $port )
                unset( PanAPIConnector::$savedConnectors[$i] );
        PanAPIConnector::$savedConnectors[] = new PanAPIConnector( $name, $value, 'panos', null, $port );
        PanAPIConnector::saveConnectorsToUserHome();
    }

    private static function remove( string $name, int $port ): bool
    {
        PanAPIConnector::loadConnectorsFromUserHome();
        $hit = FALSE;
        foreach( PanAPIConnector::$savedConnectors as $i => $c )
            if( (string)$c->apihost === $name && (int)$c->port === $port )
            {
                unset( PanAPIConnector::$savedConnectors[$i] );
                $hit = TRUE;
            }
        if( $hit )
            PanAPIConnector::saveConnectorsToUserHome();
        return $hit;
    }

    /** the stored password of user@host:port, null when there is none */
    public static function password( string $user, string $host, int $port = 22 ): ?string
    {
        $c = self::find( self::loginEntry( $user, $host ), $port );
        if( $c === null )
            return null;
        $p = base64_decode( (string)$c->apikey, TRUE );
        return $p === FALSE ? null : $p;
    }

    public static function savePassword( string $user, string $host, int $port, string $password ): void
    {
        self::put( self::loginEntry( $user, $host ), $port, base64_encode( $password ) );
    }

    public static function deletePassword( string $user, string $host, int $port = 22 ): bool
    {
        return self::remove( self::loginEntry( $user, $host ), $port );
    }

    public static function knownFingerprint( string $host, int $port = 22 ): ?string
    {
        $c = self::find( self::hostKeyEntry( $host ), $port );
        return $c === null ? null : (string)$c->apikey;
    }

    public static function saveFingerprint( string $host, int $port, string $fingerprint ): void
    {
        self::put( self::hostKeyEntry( $host ), $port, $fingerprint );
    }

    public static function deleteFingerprint( string $host, int $port = 22 ): bool
    {
        return self::remove( self::hostKeyEntry( $host ), $port );
    }

    /** SHA256:<base64> of the host key of a connection (phpseclib SSH2: getServerPublicHostKey() connects) */
    public static function fingerprintOf( $ssh ): string
    {
        $key = $ssh->getServerPublicHostKey();
        if( !is_string( $key ) || strpos( $key, ' ' ) === FALSE )
            throw new RuntimeException( 'SSH: no connection (the device is not reachable, or it has no SSH server on this port)' );
        $raw = base64_decode( substr( $key, strpos( $key, ' ' ) + 1 ), TRUE );
        return 'SHA256:' . rtrim( base64_encode( hash( 'sha256', (string)$raw, TRUE ) ), '=' );
    }

    /**
     * before the login: the host key of the device against the stored one. Another one: an exception (the password is
     * not sent). Answers the fingerprint and whether it is new (to be stored with rememberHostKey after the login).
     */
    public static function verifyHostKey( $ssh, string $host, int $port ): array
    {
        $fp = self::fingerprintOf( $ssh );
        $known = self::knownFingerprint( $host, $port );
        if( $known !== null && !hash_equals( $known, $fp ) )
            throw new RuntimeException( 'SSH: the host key of ' . $host . ':' . $port . ' has changed (known ' . $known . ', now ' . $fp
                . ') - not connected, the password was not sent. If the device was replaced on purpose: pan-os-php type=key-manager delete='
                . self::hostKeyEntry( $host ) . ( $port !== 22 ? ' (the entry of port ' . $port . ')' : '' ) . ' - then connect again.' );
        return array( $fp, $known === null );
    }

    /** after a successful login: a new host key is kept (trust on first use) */
    public static function rememberHostKey( string $host, int $port, array $verified ): void
    {
        if( !empty( $verified[1] ) )
        {
            self::saveFingerprint( $host, $port, $verified[0] );
            PH::print_stdout( " - host key of " . $host . ":" . $port . " stored: " . $verified[0] );
        }
    }
}
