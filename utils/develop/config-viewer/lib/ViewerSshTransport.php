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
 * SSH console of the config-viewer (docs/14-ssh-console.md): the connection to the device, used by bin/ssh-session.php.
 * The console passes every key to an interactive shell with a terminal (PTY) - the CLI of the firewall / Panorama does
 * the completion (Tab, ?), configure mode, the pager, … itself; nothing of it is rebuilt here.
 *
 *   open()   TCP + SSH key exchange: the fingerprint of the host key (SHA256:…), before any credential is sent
 *   login()  user name + password
 *   start()  shell with a terminal of cols x rows
 *   read()   what the device sent since the last call ('' = nothing yet), null = the session has ended
 *   write(), resize(), close(), stream() (the socket, for stream_select)
 */
interface ViewerSshTransport
{
    public function open( string $host, int $port, int $timeout ): string;

    public function login( string $user, string $password ): bool;

    public function start( int $cols, int $rows ): void;

    public function read(): ?string;

    public function write( string $data ): void;

    public function resize( int $cols, int $rows ): void;

    public function close(): void;

    /** @return resource|null */
    public function stream();
}

if( class_exists( '\phpseclib3\Net\SSH2' ) )
{
    /** phpseclib 3 with what the console needs beyond its public methods: the socket, the window-change request */
    class ViewerSshClient extends \phpseclib3\Net\SSH2
    {
        /** @return resource|null */
        public function socketOf()
        {
            return is_resource( $this->fsock ) ? $this->fsock : null;
        }

        /** RFC 4254 6.7: the size of the terminal changed (no reply wanted) */
        public function windowChange( int $cols, int $rows ): void
        {
            if( !$this->isShellOpen() || !isset( $this->server_channels[self::CHANNEL_SHELL] ) )
                return;
            $this->send_binary_packet( \phpseclib3\Common\Functions\Strings::packSSH2( 'CNsbNNNN', NET_SSH2_MSG_CHANNEL_REQUEST,
                $this->server_channels[self::CHANNEL_SHELL], 'window-change', FALSE, $cols, $rows, 0, 0 ) );
        }
    }
}

/** the real connection: phpseclib 3 (composer install) */
class ViewerSshPhpseclib implements ViewerSshTransport
{
    /** @var ViewerSshClient|null */
    private $ssh = null;
    private $ended = FALSE;

    public function open( string $host, int $port, int $timeout ): string
    {
        if( !class_exists( 'ViewerSshClient' ) )
            throw new RuntimeException( 'SSH needs phpseclib 3: run "composer install" in the pan-os-php folder' );
        $this->ssh = new ViewerSshClient( $host, $port, $timeout );
        $key = $this->ssh->getServerPublicHostKey();
        if( !is_string( $key ) || strpos( $key, ' ' ) === FALSE )
            throw new RuntimeException( 'no SSH connection to ' . $host . ':' . $port . ' (not reachable, or no SSH server)' );
        $raw = base64_decode( substr( $key, strpos( $key, ' ' ) + 1 ), TRUE );
        return 'SHA256:' . rtrim( base64_encode( hash( 'sha256', (string)$raw, TRUE ) ), '=' );
    }

    public function login( string $user, string $password ): bool
    {
        return $this->ssh !== null && $this->ssh->login( $user, $password );
    }

    public function start( int $cols, int $rows ): void
    {
        $this->ssh->setTerminal( 'xterm' );
        $this->ssh->setWindowSize( $cols, $rows );
        $this->ssh->setTimeout( 10 );
        $this->ssh->openShell();
    }

    public function read(): ?string
    {
        if( $this->ended || $this->ssh === null )
            return null;
        $out = '';
        // everything that is there now: a short wait per packet, until a wait ends without data
        $this->ssh->setTimeout( 0.02 );
        for( $i = 0; $i < 256; $i++ )
        {
            try
            {
                $r = $this->ssh->read( '', \phpseclib3\Net\SSH2::READ_NEXT );
            }
            catch( Throwable $e )
            {
                $this->ended = TRUE;
                break;
            }
            if( is_string( $r ) )
            {
                $out .= $r;
                continue;
            }
            // TRUE: a timeout (nothing more now) or the channel was closed
            if( !$this->ssh->isTimeout() || !$this->ssh->isShellOpen() || !$this->ssh->isConnected() )
                $this->ended = TRUE;
            break;
        }
        return $out === '' && $this->ended ? null : $out;
    }

    public function write( string $data ): void
    {
        if( $this->ended || $this->ssh === null )
            return;
        $this->ssh->setTimeout( 10 );
        try
        {
            $this->ssh->write( $data );
        }
        catch( Throwable $e )
        {
            $this->ended = TRUE;
        }
    }

    public function resize( int $cols, int $rows ): void
    {
        if( !$this->ended && $this->ssh !== null )
            try
            {
                $this->ssh->windowChange( $cols, $rows );
            }
            catch( Throwable $e )
            {
                $this->ended = TRUE;
            }
    }

    public function close(): void
    {
        if( $this->ssh !== null )
            try
            {
                $this->ssh->disconnect();
            }
            catch( Throwable $e )
            {
            }
        $this->ended = TRUE;
    }

    public function stream()
    {
        return $this->ssh !== null ? $this->ssh->socketOf() : null;
    }
}

/**
 * For the tests of the viewer only (PANOSPHP_VIEWER_SSH_FAKE=1 in the environment of bin/service.php - never in an
 * installation): a small CLI in memory, no network. Password "right-password"; Tab completes "sh" -> "show ";
 * "configure" / "exit" switch the mode as a firewall does; "exit" in operational mode ends the session.
 */
class ViewerSshFake implements ViewerSshTransport
{
    private $out = '';
    private $line = '';
    private $config = FALSE;
    private $ended = FALSE;
    private $user = 'admin';
    private $host = '';
    public $size = array( 80, 24 );

    public function open( string $host, int $port, int $timeout ): string
    {
        if( $host === 'unreachable.example' )
            throw new RuntimeException( 'no SSH connection to ' . $host . ':' . $port . ' (not reachable, or no SSH server)' );
        $this->host = $host;
        return 'SHA256:' . rtrim( base64_encode( hash( 'sha256', 'fake-host-key-' . $host . ':' . $port, TRUE ) ), '=' );
    }

    public function login( string $user, string $password ): bool
    {
        $this->user = $user;
        return $password === 'right-password';
    }

    private function prompt(): string
    {
        return $this->user . '@PA-VM' . ( $this->config ? '# ' : '> ' );
    }

    public function start( int $cols, int $rows ): void
    {
        $this->size = array( $cols, $rows );
        $this->out .= "Welcome " . $this->user . ".\r\n" . $this->prompt();
    }

    public function read(): ?string
    {
        if( $this->ended && $this->out === '' )
            return null;
        $o = $this->out;
        $this->out = '';
        return $o;
    }

    public function write( string $data ): void
    {
        foreach( str_split( $data ) as $c )
        {
            if( $this->ended )
                return;
            if( $c === "\t" )
            {
                if( $this->line === 'sh' )
                {
                    $this->line = 'show ';
                    $this->out .= 'ow ';
                }
                else
                    $this->out .= "\x07";
            }
            elseif( $c === "\r" || $c === "\n" )
            {
                $cmd = trim( $this->line );
                $this->line = '';
                $this->out .= "\r\n";
                if( $cmd === 'configure' && !$this->config )
                {
                    $this->config = TRUE;
                    $this->out .= "Entering configuration mode\r\n[edit]\r\n";
                }
                elseif( $cmd === 'exit' && $this->config )
                    $this->config = FALSE;
                elseif( $cmd === 'exit' )
                {
                    $this->ended = TRUE;
                    return;
                }
                elseif( $cmd === 'show terminal size' )
                    $this->out .= 'columns ' . $this->size[0] . ' rows ' . $this->size[1] . "\r\n";
                elseif( $cmd !== '' )
                    $this->out .= 'you typed: ' . $cmd . "\r\n";
                $this->out .= $this->prompt();
            }
            elseif( $c === "\x7f" || $c === "\x08" )
            {
                if( $this->line !== '' )
                {
                    $this->line = substr( $this->line, 0, -1 );
                    $this->out .= "\x08 \x08";
                }
            }
            elseif( $c === "\x03" )
            {
                $this->line = '';
                $this->out .= "^C\r\n" . $this->prompt();
            }
            elseif( ord( $c ) >= 32 )
            {
                $this->line .= $c;
                $this->out .= $c;
            }
        }
    }

    public function resize( int $cols, int $rows ): void
    {
        $this->size = array( $cols, $rows );
    }

    public function close(): void
    {
        $this->ended = TRUE;
    }

    public function stream()
    {
        return null;
    }
}
