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
 * SshCliSession (type=ssh-connector, garp-send, url-check lookup=ssh) against a simulated device: the read() of
 * phpseclib 3 SSH2 (regular expression on the end of the buffer, the buffer up to the first occurrence returned,
 * on timeout the rest) with a PAN-OS like CLI that answers in small pieces:
 *  - the prompt is learnt from the banner (HA state in brackets), op and configure mode
 *  - an answer is complete at the prompt - also a long one (XML lines end with '>'), also in pieces
 *  - set commands as one block: one prompt per line
 *  - a command without prompt: timedOut, the output so far
 *  - with phpseclib 3 (composer install): its READ_REGEX, a private key file (loadKey), the message without it
 *   php tests/test_ssh_cli_session.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/misc-classes/SshCliSession.php';
// phpseclib 3 of composer install, if there (else the checks with the real library are skipped)
if( is_file( $repo . '/vendor/autoload.php' ) )
    require_once $repo . '/vendor/autoload.php';
elseif( getenv( 'PHPSECLIB_AUTOLOAD' ) )
    require_once getenv( 'PHPSECLIB_AUTOLOAD' );
$checks = 0;
$failed = array();
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok  " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
        $failed[] = " - " . $what . "\n      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got );
}

/** a PAN-OS like CLI behind the interface of phpseclib SSH2 (read / write / isTimeout / setTimeout) */
class FakeDevice
{
    public $buffer = '';
    private $packets = array();
    private $timeout = FALSE;
    private $mode = '>';
    public $reads = 0;
    const HOST = 'admin@PA-VM(active)';

    public function __construct()
    {
        $this->queue( "Last login: Tue Dec 15 10:00:00 2026 from 192.0.2.1\n\nNumber of failed attempts since last successful login: 0\n\n\n" . $this->prompt() );
    }
    private function prompt() { return self::HOST . $this->mode . ' '; }
    private function queue( string $s ) { foreach( str_split( $s, 7 ) as $p ) $this->packets[] = $p; }
    public function setTimeout( $t ) {}
    public function isTimeout() { return $this->timeout; }
    public function disconnect() {}
    public function write( string $s )
    {
        foreach( explode( "\n", rtrim( $s, "\n" ) ) as $cmd )
        {
            $out = '';
            if( $cmd === 'configure' ) { $out = "Entering configuration mode\n[edit]\n"; $this->mode = '#'; }
            elseif( $cmd === 'exit' ) { $out = "Exiting configuration mode\n"; $this->mode = '>'; }
            elseif( strpos( $cmd, 'set ' ) === 0 && $this->mode === '#' ) $out = "[edit]\n";
            elseif( strpos( $cmd, 'test url ' ) === 0 ) { $u = substr( $cmd, 9 ); $out = "$u search-engines,low-risk (Base db) expires in 20 seconds\n$u search-engines,low-risk (Cloud db)\n"; }
            elseif( $cmd === 'show config candidate' )
            {
                $out = "<config version=\"11.1.0\">\n";
                for( $i = 0; $i < 3000; $i++ )
                    $out .= "  <entry name=\"a$i\"><ip-netmask>192.0.2.$i</ip-netmask></entry>\n";
                $out .= "</config>\n";
            }
            elseif( $cmd === 'hang' ) { $this->queue( $cmd . "\nworking..." ); continue; }
            $this->queue( $cmd . "\n" . $out . "\n" . $this->prompt() );
        }
    }
    /** as SSH2::read of phpseclib 3 */
    public function read( $expect = '', $mode = 1 )
    {
        $this->timeout = FALSE;
        $match = $expect;
        while( TRUE )
        {
            if( $mode == SshCliSession::READ_REGEX )
            {
                preg_match( $expect, substr( $this->buffer, -1024 ), $matches );
                $match = isset( $matches[0] ) ? $matches[0] : '';
            }
            $pos = strlen( $match ) ? strpos( $this->buffer, $match ) : FALSE;
            if( $pos !== FALSE )
            {
                $r = substr( $this->buffer, 0, $pos + strlen( $match ) );
                $this->buffer = substr( $this->buffer, $pos + strlen( $match ) );
                return $r;
            }
            $this->reads++;
            if( count( $this->packets ) == 0 )
            {
                $this->timeout = TRUE;
                $r = $this->buffer;
                $this->buffer = '';
                return $r;
            }
            $this->buffer .= array_shift( $this->packets );
        }
    }
}

$dev = new FakeDevice();
$s = new SshCliSession( $dev, 10 );
$banner = $s->detectPrompt();
eq( array( $s->promptBase, strpos( $banner, 'Last login' ) !== FALSE, $s->command( 'set cli pager off' ), $s->timedOut ),
    array( 'admin@PA-VM', TRUE, '', FALSE ), 'prompt learnt from the banner (HA state not part of it), a command without output' );

$t = $s->command( 'test url www.example.com' );
eq( array( $t, $s->timedOut ),
    array( "www.example.com search-engines,low-risk (Base db) expires in 20 seconds\nwww.example.com search-engines,low-risk (Cloud db)\n", FALSE ),
    'test url: the answer without echo and prompt, at once at the prompt' );

$start = microtime( TRUE );
$cfg = $s->command( 'show config candidate' );
eq( array( substr_count( $cfg, '<entry ' ), substr( rtrim( $cfg ), -9 ), $s->timedOut, microtime( TRUE ) - $start < 5 ),
    array( 3000, '</config>', FALSE, TRUE ), 'a long answer in small pieces (lines end with ">"): complete up to the prompt, not cut at a line' );

$s->command( 'configure' );
$block = $s->sendLines( array( 'set address a1 ip-netmask 192.0.2.1', 'set address a2 ip-netmask 192.0.2.2', 'set address a3 ip-netmask 192.0.2.3' ) );
$after = $s->command( 'exit' );
eq( array( substr_count( $block, FakeDevice::HOST . '# ' ), strpos( $after, 'Exiting configuration mode' ) !== FALSE, $s->timedOut ),
    array( 3, TRUE, FALSE ), 'configure mode (#): a block of set commands, one prompt per line; the next command gets its own answer' );

$h = $s->command( 'hang' );
eq( array( $s->timedOut, strpos( $h, 'working...' ) !== FALSE ), array( TRUE, TRUE ), 'no prompt: timedOut, the output so far' );

if( class_exists( '\phpseclib3\Net\SSH2' ) )
{
    $dir = sys_get_temp_dir() . '/sshkey-' . getmypid();
    @mkdir( $dir, 0700, TRUE );
    $key = \phpseclib3\Crypt\RSA::createKey( 2048 );
    file_put_contents( $dir . '/id_rsa', $key->toString( 'OpenSSH' ) );
    file_put_contents( $dir . '/id_rsa_pw', $key->withPassword( 'synthetic' )->toString( 'PKCS8' ) );
    file_put_contents( $dir . '/nokey', 'no key' );
    $loaded = SshCliSession::loadKey( $dir . '/id_rsa' );
    $pw = SshCliSession::loadKey( $dir . '/id_rsa_pw', 'synthetic' );
    $bad = null;
    try { SshCliSession::loadKey( $dir . '/nokey' ); } catch( RuntimeException $e ) { $bad = $e->getMessage(); }
    exec( 'rm -rf ' . escapeshellarg( $dir ) );
    eq( array( \phpseclib3\Net\SSH2::READ_REGEX, $loaded instanceof \phpseclib3\Crypt\Common\PrivateKey, $pw instanceof \phpseclib3\Crypt\Common\PrivateKey,
            is_string( $bad ) && strpos( $bad, 'is no private key' ) !== FALSE, get_class( SshCliSession::newSsh( '192.0.2.1', 22, 1 ) ) ),
        array( SshCliSession::READ_REGEX, TRUE, TRUE, TRUE, 'phpseclib3\Net\SSH2' ), 'phpseclib 3: READ_REGEX, private key files (OpenSSH, PKCS#8 with passphrase), a file that is no key, a new connection object' );
}
else
{
    $msg = null;
    try { SshCliSession::newSsh( '192.0.2.1' ); } catch( RuntimeException $e ) { $msg = $e->getMessage(); }
    eq( is_string( $msg ) && strpos( $msg, 'composer install' ) !== FALSE, TRUE, 'without phpseclib 3: the message says composer install (checks with phpseclib 3 skipped)' );
}

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $x )
    echo $x . "\n";
exit( count( $failed ) ? 1 : 0 );
