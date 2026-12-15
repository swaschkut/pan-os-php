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
 * SSH logins and host keys in the key store (.panconfkeystore, lib/misc-classes/SshKeyStore.php), type=key-manager
 * add= / delete= ssh_<user>@<host>. Synthetic values, a key store in a temporary home folder - nothing of the real one.
 *
 *   php tests/test_ssh_keystore.php
 */
$repo = dirname( __DIR__ );
$home = sys_get_temp_dir() . '/sshkeystore-' . getmypid();
@mkdir( $home, 0700, TRUE );
putenv( 'HOME=' . $home );
$store = $home . '/.panconfkeystore';
// an API key and an LDAP password of the user are there already: they stay
file_put_contents( $store, "fw9.lab.example:LUFRPT1apikeyexample==\nldap_useralice@example.com:ldap-secret\n" );
chmod( $store, 0644 );

require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/lib/misc-classes/SshKeyStore.php';

$checks = 0; $failed = array();
$ok = function( $cond, $msg ) use ( &$checks, &$failed ) { $checks++; print ( $cond ? "ok   " : "FAIL " ) . $msg . "\n"; if( !$cond ) $failed[] = $msg; };
$lines = function() use ( $store ) { return array_values( array_filter( explode( "\n", (string)file_get_contents( $store ) ) ) ); };

// ---- logins: any password (':' spaces '%'), the host in lower case, the user as it is, port per entry
SshKeyStore::savePassword( 'Admin', 'FW1.lab.example', 22, 'pa:ss w%rd' );
SshKeyStore::savePassword( 'Admin', 'fw1.lab.example', 2222, 'other' );
$ok( in_array( 'ssh_Admin@fw1.lab.example%22:' . base64_encode( 'pa:ss w%rd' ), $lines(), TRUE ) && in_array( 'ssh_Admin@fw1.lab.example%2222:' . base64_encode( 'other' ), $lines(), TRUE ),
    'login entries: ssh_<user>@<host>%<port>:<password base64>' );
$ok( in_array( 'fw9.lab.example:LUFRPT1apikeyexample==', $lines(), TRUE ) && in_array( 'ldap_useralice@example.com:ldap-secret', $lines(), TRUE ), 'the other entries stay' );
$ok( ( fileperms( $store ) & 0777 ) === 0600, 'the key store is written with mode 600 (it was 644)' );
// a new process reads them again (no cache)
$code = 'putenv("HOME=' . $home . '"); require "' . $repo . '/lib/pan_php_framework.php"; require_once "' . $repo . '/lib/misc-classes/SshKeyStore.php";'
    . 'echo json_encode( array( SshKeyStore::password( "Admin", "fw1.lab.example", 22 ), SshKeyStore::password( "Admin", "fw1.lab.example", 2222 ), SshKeyStore::password( "admin", "fw1.lab.example", 22 ),'
    . ' PanAPIConnector::isNamedEntry( "ssh_Admin@fw1.lab.example" ), PanAPIConnector::isNamedEntry( "sshhostkey_fw1.lab.example" ), PanAPIConnector::isNamedEntry( "fw1.lab.example" ) ) );';
exec( escapeshellarg( PHP_BINARY ) . ' -r ' . escapeshellarg( $code ) . ' 2>&1', $o );
$ok( json_decode( (string)end( $o ), TRUE ) === array( 'pa:ss w%rd', 'other', null, TRUE, TRUE, FALSE ),
    'read again: the password per port, the user is case-sensitive; ssh_ / sshhostkey_ are named entries (no XML API, no key generation)' );
$err = null;
try { SshKeyStore::savePassword( 'admin', '2001:db8::1', 22, 'x' ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
$ok( $err !== null && strpos( $err, 'IPv6' ) !== FALSE, 'an IPv6 address can not be an entry name (":" separates the line) - the message says to use the host name' );
$ok( SshKeyStore::deletePassword( 'Admin', 'fw1.lab.example', 2222 ) && SshKeyStore::password( 'Admin', 'fw1.lab.example', 2222 ) === null && SshKeyStore::password( 'Admin', 'fw1.lab.example', 22 ) !== null,
    'delete one port, the other stays' );

// ---- host keys: trust on first use, another key stops before the login
class FakeHostKey { public $key; public function __construct( $k ) { $this->key = $k; } public function getServerPublicHostKey() { return 'ssh-ed25519 ' . base64_encode( $this->key ); } }
$v = SshKeyStore::verifyHostKey( new FakeHostKey( 'key-one' ), 'fw1.lab.example', 22 );
$ok( $v[1] === TRUE && strpos( $v[0], 'SHA256:' ) === 0 && SshKeyStore::knownFingerprint( 'fw1.lab.example', 22 ) === null, 'first connection: new host key, not stored before the login' );
ob_start(); SshKeyStore::rememberHostKey( 'fw1.lab.example', 22, $v ); ob_end_clean();
$ok( SshKeyStore::knownFingerprint( 'fw1.lab.example', 22 ) === $v[0] && in_array( 'sshhostkey_fw1.lab.example%22:' . $v[0], $lines(), TRUE ), 'after the login: sshhostkey_<host>%<port>:<fingerprint>' );
$ok( SshKeyStore::verifyHostKey( new FakeHostKey( 'key-one' ), 'fw1.lab.example', 22 ) === array( $v[0], FALSE ), 'the same host key again: accepted, not new' );
$err = null;
try { SshKeyStore::verifyHostKey( new FakeHostKey( 'key-two' ), 'FW1.lab.example', 22 ); } catch( RuntimeException $e ) { $err = $e->getMessage(); }
$ok( $err !== null && strpos( $err, 'has changed' ) !== FALSE && strpos( $err, 'delete=sshhostkey_fw1.lab.example' ) !== FALSE, 'another host key: stopped, the message names the entry to delete' );
$ok( SshKeyStore::verifyHostKey( new FakeHostKey( 'key-two' ), 'fw1.lab.example', 2222 )[1] === TRUE, 'host keys are per port' );

// ---- type=key-manager: add= with pw=, delete=
$km = function( array $args ) use ( $repo, $home ) {
    $cmd = 'HOME=' . escapeshellarg( $home ) . ' ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=key-manager';
    foreach( $args as $a ) $cmd .= ' ' . escapeshellarg( $a );
    exec( $cmd . ' 2>&1 </dev/null', $out, $rc );
    return array( $rc, implode( "\n", $out ) );
};
list( $rc, $out ) = $km( array( 'add=ssh_op@fw2.lab.example', 'pw=my pw:1', 'ssh-port=2200' ) );
$ok( $rc === 0 && in_array( 'ssh_op@fw2.lab.example%2200:' . base64_encode( 'my pw:1' ), $lines(), TRUE ) && strpos( $out, 'my pw:1' ) === FALSE,
    'key-manager add=ssh_op@fw2.lab.example pw= ssh-port=: stored, the password is not printed' );
list( $rc, $out ) = $km( array( 'test=ssh_nobody@fw2.lab.example' ) );
$ok( strpos( $out, 'no SSH login ssh_nobody@fw2.lab.example in the key store' ) !== FALSE, 'key-manager test= of a login that is not there: says how to add it' );
list( $rc, $out ) = $km( array( 'delete=sshhostkey_fw1.lab.example' ) );
$ok( $rc === 0 && strpos( (string)file_get_contents( $store ), 'sshhostkey_fw1.lab.example' ) === FALSE, 'key-manager delete=sshhostkey_<host>: the host key is forgotten (every port)' );
list( $rc, $out ) = $km( array( 'delete=ssh_op@fw2.lab.example' ) );
$ok( strpos( (string)file_get_contents( $store ), 'ssh_op@fw2.lab.example' ) === FALSE && strpos( (string)file_get_contents( $store ), 'fw9.lab.example:LUFRPT1apikeyexample==' ) !== FALSE,
    'key-manager delete=ssh_<user>@<host>: the login is gone, the API key stays' );

exec( 'rm -rf ' . escapeshellarg( $home ) );
print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
exit( count( $failed ) ? 1 : 0 );
