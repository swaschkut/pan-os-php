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
 * An interactive CLI session through SSH (PAN-OS and the other vendors of type=ssh-connector): a command is answered
 * as soon as the prompt of the device is back - no fixed pause, no waiting for the timeout.
 *
 * After the login the prompt is learnt from the banner (e.g. "admin@PA-VM> ", "admin@PA-VM(active)# ", "FGT # ",
 * "asa> "); every answer ends with that prompt in any mode (> # $ %, configure mode, HA state, "(console)" …) or with a
 * password question (enable). The timeout is the time without any data: a long answer (show config) is read as long
 * as data comes.
 *
 * Used by RUNSSH (type=ssh-connector, garp-send) and by type=url-check (lookup=ssh).
 */
require_once dirname(__FILE__) . '/SshKeyStore.php';

class SshCliSession
{
    /** a prompt at the end of the output: up to 80 characters, then > # $ or %, optionally a space */
    const PROMPT_ANY = '/(?:^|[\r\n])([^\r\n]{1,80}?)[>#$%] ?$/';
    /** read() up to a regular expression (phpseclib SSH2::READ_REGEX) */
    const READ_REGEX = 2;
    /** a question for a password (enable) - answered like a prompt */
    const PASSWORD = '(?:password|passphrase)[^\r\n]{0,40}: ?';

    /** @var \phpseclib3\Net\SSH2|object read() / write() / isTimeout() / setTimeout() as phpseclib SSH2 */
    public $ssh;
    /** the prompt learnt after the login (without the mode character) */
    public $promptBase = null;
    /** @var string the regular expression of the end of an answer */
    public $promptRegex;
    /** the last read ended because nothing came within the timeout (no prompt) */
    public $timedOut = FALSE;
    private $timeout;

    /**
     * @param \phpseclib3\Net\SSH2|object $ssh a logged in session
     * @param int $timeout seconds without data until a read gives up
     */
    public function __construct( $ssh, int $timeout = 10 )
    {
        $this->ssh = $ssh;
        $this->timeout = max( 1, $timeout );
        $this->ssh->setTimeout( $this->timeout );
        $this->promptRegex = '/(?:(?:^|[\r\n])[^\r\n]{1,80}?[>#$%] ?|' . self::PASSWORD . ')$/i';
    }

    /** phpseclib 3 is there (composer install in the pan-os-php folder) - else a message how to get it */
    public static function requirePhpseclib(): void
    {
        if( !class_exists( '\phpseclib3\Net\SSH2' ) )
            throw new RuntimeException( 'SSH needs phpseclib 3: run "composer install" in the pan-os-php folder (' . realpath( dirname(__FILE__) . '/../..' ) . ')' );
    }

    /** a new SSH connection (not logged in yet) */
    public static function newSsh( string $host, int $port = 22, int $timeout = 10 )
    {
        self::requirePhpseclib();
        return new \phpseclib3\Net\SSH2( $host, $port, $timeout );
    }

    /** a private key file for the login (OpenSSH, PuTTY, PKCS#1 / #8; optionally with a passphrase) */
    public static function loadKey( string $file, ?string $passphrase = null )
    {
        self::requirePhpseclib();
        if( !is_file( $file ) || !is_readable( $file ) )
            throw new RuntimeException( "SSH: private key file '" . $file . "' not found / not readable" );
        try
        {
            return \phpseclib3\Crypt\PublicKeyLoader::loadPrivateKey( (string)file_get_contents( $file ), $passphrase === null ? FALSE : $passphrase );
        }
        catch( Exception $e )
        {
            throw new RuntimeException( "SSH: '" . $file . "' is no private key that can be read (" . $e->getMessage() . ")" );
        }
    }

    /**
     * login with a password or a private key (loadKey) - the secret is not kept. The host key is checked against the
     * key store first (SshKeyStore: another one stops before the password is sent; a new one is kept after the login).
     */
    public static function connect( string $host, string $user, $passwordOrKey, int $timeout = 10, int $port = 22 ): self
    {
        $ssh = self::newSsh( $host, $port, $timeout );
        try
        {
            $verified = SshKeyStore::verifyHostKey( $ssh, $host, $port );
            $ok = $ssh->login( $user, $passwordOrKey );
        }
        catch( RuntimeException $e )
        {
            throw $e;
        }
        catch( Exception $e )
        {
            throw new RuntimeException( 'SSH: ' . $host . ': ' . $e->getMessage() );
        }
        if( !$ok )
            throw new RuntimeException( 'SSH: login as ' . $user . ' on ' . $host . ' failed' );
        SshKeyStore::rememberHostKey( $host, $port, $verified );
        $s = new self( $ssh, $timeout );
        $s->detectPrompt();
        return $s;
    }

    /** the banner up to the first prompt; the prompt is learnt from it */
    public function detectPrompt(): string
    {
        $out = $this->readUntil( self::PROMPT_ANY );
        if( preg_match( self::PROMPT_ANY, $out, $m ) )
            $this->setPrompt( $m[1] );
        return $out;
    }

    /** the prompt of the device, e.g. "admin@PA-VM" of "admin@PA-VM(active)> " */
    public function setPrompt( string $line ): void
    {
        $base = rtrim( $line, " >#$%" );
        // HA state / mode in brackets is not part of the base: admin@fw(active) -> admin@fw, FGT (console) -> FGT
        $base = rtrim( preg_replace( '/\s*\([^()]*\)\s*$/', '', $base ) );
        if( $base === '' )
            return;
        $this->promptBase = $base;
        $this->promptRegex = '/(?:(?:^|[\r\n])' . preg_quote( $base, '/' ) . '[^\r\n]{0,60}?[>#$%] ?|' . self::PASSWORD . ')$/i';
    }

    /**
     * the output until the regular expression matches the end of the output; with a timeout: as long as data comes
     * ($this->timedOut: nothing came for the timeout and there was no match)
     */
    public function readUntil( string $regex ): string
    {
        $this->timedOut = FALSE;
        $out = '';
        while( TRUE )
        {
            $chunk = $this->ssh->read( $regex, self::READ_REGEX );
            if( $chunk === FALSE )
                throw new RuntimeException( 'SSH: the session was closed' );
            $out .= (string)$chunk;
            if( !$this->ssh->isTimeout() )
                return $out;
            if( (string)$chunk === '' )
            {
                $this->timedOut = TRUE;
                return $out;
            }
        }
    }

    /**
     * lines sent at once (e.g. set commands in configure mode); the raw output (echo, answers, prompts) of all of
     * them - one prompt per line is awaited
     * @param string[] $lines
     */
    public function sendLines( array $lines ): string
    {
        $this->ssh->write( implode( "\n", $lines ) . "\n" );
        $out = '';
        foreach( $lines as $l )
        {
            $out .= $this->readUntil( $this->promptRegex );
            if( $this->timedOut )
                break;
        }
        return $out;
    }

    /** the answer of one command: without the echo of the command and without the prompt */
    public function command( string $cmd ): string
    {
        $out = str_replace( "\r", '', $this->sendLines( array( $cmd ) ) );
        $lines = explode( "\n", $out );
        if( count( $lines ) > 0 && strpos( $lines[0], $cmd ) !== FALSE )
            array_shift( $lines );
        if( !$this->timedOut && count( $lines ) > 0 )
            array_pop( $lines );
        return implode( "\n", $lines );
    }

    public function close(): void
    {
        if( method_exists( $this->ssh, 'disconnect' ) )
            $this->ssh->disconnect();
    }
}
