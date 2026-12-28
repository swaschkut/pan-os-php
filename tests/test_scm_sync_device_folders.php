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
 * Plan of a sync (SCMPrismaAccessSync) and the folders of devices: the folder of a device is never created / turned
 * into one by the config API (it comes with the onboarding of the device), nothing is sent into a folder that is the
 * folder of a device in the source and not in the target, and a rule the API lists at the positions pre and post with
 * the same id (one rule base) is planned once. Synthetic exports only.
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/develop/sase/scm/lib/SCMPrismaAccessSync.php';
PH::$useExceptions = TRUE;

$dir = sys_get_temp_dir() . '/scmdev-' . getmypid();
// $eps: name, container (null: none), data
$export = function( $tsg, array $eps ) use ( $dir ) {
    $d = $dir . '/' . $tsg . '/20261228-100000'; $list = array();
    @mkdir( $d . '/config', 0700, TRUE );
    foreach( $eps as $i => $e )
    {
        list( $name, $container, $data ) = $e;
        $f = sprintf( 'config/%03d_%s.json', $i, $name );
        file_put_contents( $d . '/' . $f, json_encode( array( 'endpoint' => $name, 'area' => 'config', 'status' => 'ok', 'data' => $data ) ) );
        $pos = preg_match( '/^(.+)-(pre|post)$/', $name, $m ) ? '&position=' . $m[2] : '';
        $list[] = array( 'area' => 'config', 'order' => $i, 'name' => $name, 'file' => $f, 'status' => 'ok', 'count' => count( $data ),
            'url' => '/config/x/v1/' . ( $pos !== '' ? $m[1] : $name ) . ( $container !== null ? '?folder=' . rawurlencode( $container ) . $pos : '' ) )
            + ( $container !== null ? array( 'container' => $container, 'container_kind' => 'folder' ) : array() );
    }
    file_put_contents( $d . '/manifest.json', json_encode( array( 'format_version' => 8, 'tsg_id' => $tsg, 'areas' => array( 'config' ), 'created_at' => '2026-12-28T10:00:00+01:00', 'endpoints' => $list ) ) );
    return $d;
};
$plain = function( $name ) { return array( 'id' => 'f-' . $name, 'name' => $name, 'parent' => 'All Firewalls', 'type' => 'container' ); };
$device = function( $serial, $display ) { return array( 'id' => 'f-' . $serial, 'name' => $serial, 'parent' => 'Branches', 'type' => 'on-prem', 'serial_number' => $serial, 'model' => 'PA-440',
    'display_name' => $display, 'device_only' => TRUE ); };
$rule = function( $id, $name, $to = 'trust' ) { return array( 'id' => $id, 'name' => $name, 'action' => 'allow', 'from' => array( 'any' ), 'to' => array( $to ), 'source' => array( 'any' ),
    'destination' => array( 'any' ), 'application' => array( 'any' ), 'service' => array( 'any' ) ); };
$var = function( $name, $value ) { return array( 'id' => 'v-' . $name, 'name' => $name, 'type' => 'ip-netmask', 'value' => $value ); };

// tenant A: a plain folder, three folders of devices (onboarded in B / a plain folder in B / not in B)
$a = $export( '1111111111', array(
    array( 'folders', null, array( $plain( 'Branches' ), $device( '000000000001', 'FW-ONE' ), $device( '000000000002', 'FW-TWO' ), $device( '000000000003', 'FW-THREE' ) ) ),
    // the folder of a device: the API answers pre and post with the same rules (same id)
    array( 'security-rules-pre', '000000000001', array( $rule( 'r1', 'allow-printer' ), $rule( 'r2', 'allow-dns', 'dmz' ) ) ),
    array( 'security-rules-post', '000000000001', array( $rule( 'r1', 'allow-printer' ), $rule( 'r2', 'allow-dns', 'dmz' ) ) ),
    // a plain folder: a rule of the same name at pre and at post is two rules (two ids)
    array( 'security-rules-pre', 'Branches', array( $rule( 'p1', 'same-name' ) ) ),
    array( 'security-rules-post', 'Branches', array( $rule( 'p2', 'same-name' ) ) ),
    array( 'variables', '000000000001', array( $var( '$wan-ip', '192.0.2.1' ) ) ),
    array( 'variables', '000000000002', array( $var( '$wan-ip', '192.0.2.2' ) ) ),
    array( 'variables', '000000000003', array( $var( '$wan-ip', '192.0.2.3' ) ) ),
) );
$b = $export( '2222222222', array(
    array( 'folders', null, array( $plain( 'Branches' ), $device( '000000000001', 'FW-ONE-B' ), $plain( '000000000002' ) ) ),
    array( 'security-rules-pre', '000000000001', array( $rule( 'x2', 'allow-dns', 'trust' ) ) ),
    array( 'security-rules-post', '000000000001', array( $rule( 'x2', 'allow-dns', 'trust' ) ) ),
    array( 'security-rules-pre', 'Branches', array() ),
    array( 'security-rules-post', 'Branches', array() ),
    array( 'variables', '000000000001', array() ),
    array( 'variables', '000000000002', array() ),
) );

$c = new SCMPrismaAccessCompare( $a, $b );
$c->run();
$diff = $c->write( $dir . '/cmp' );
$plan = function( $from, array $opt = array() ) use ( $diff ) {
    return ( new SCMPrismaAccessSync( $diff, $opt + array( 'source' => $from, 'allow_network' => TRUE, 'cross_tenant' => TRUE ) ) )->buildPlans()[0];
};
$ops = function( array $plan, $endpoint, $container = null ) {
    $out = array();
    foreach( $plan['operations'] as $o )
        if( $o['endpoint'] === $endpoint && $o['container'] === $container )
            $out[$o['action'] . ' ' . $o['name']] = $o;
    ksort( $out );
    return $out;
};
$checks = 0; $failed = array();
$eq = function( $got, $want, $msg ) use ( &$checks, &$failed ) {
    $checks++; $ok = $got === $want;
    print ( $ok ? "ok   " : "FAIL " ) . $msg . ( $ok ? "" : "\n     got:  " . json_encode( $got ) . "\n     want: " . json_encode( $want ) ) . "\n";
    if( !$ok ) $failed[] = $msg;
};
$has = function( $text, $part ) { return is_string( $text ) && strpos( $text, $part ) !== FALSE; };
$short = function( array $ops ) { return array_map( function( $o ) { return $o['blocked'] === null ? 'sent' : substr( $o['blocked'], 0, 40 ); }, $ops ); };

$p = $plan( 'left' );

// 1) config/folders: the folder of a device is not created, a plain folder is not turned into one; other fields follow
$f = $ops( $p, 'folders' );
$eq( $short( $f ), array( 'create 000000000003' => 'device folder: it comes with the onboard', 'update 000000000001' => 'sent', 'update 000000000002' => 'device folder: it comes with the onboard' ),
    'folders: the folder of a device is not created and a plain folder is not turned into one (blocked); a changed display name of a device folder both tenants have is sent' );

// 2) what lies in the folder of a device of the source: sent only when the target has it as the folder of a device
$eq( array( $short( $ops( $p, 'variables', 'folder:000000000001' ) ), $short( $ops( $p, 'variables', 'folder:000000000002' ) ), $short( $ops( $p, 'variables', 'folder:000000000003' ) ) ),
    array( array( 'create $wan-ip' => 'sent' ), array( 'create $wan-ip' => "'000000000002' is the folder of a device" ), array( 'create $wan-ip' => "the folder of the device '000000000003' " ) ),
    'variables of a device: sent into the folder of the onboarded device - blocked for a plain folder of that name and for a device the target does not have' );

// 3) a rule listed at pre and at post with one id: planned once, at pre, and says so
$pre = $ops( $p, 'security-rules-pre', 'folder:000000000001' );
$post = $ops( $p, 'security-rules-post', 'folder:000000000001' );
$eq( array( array_keys( $pre ), array_keys( $post ), $pre['create allow-printer']['blocked'], $pre['create allow-printer']['position'],
        $has( implode( ' ', $pre['create allow-printer']['notes'] ), 'planned once, at pre' ), $has( implode( ' ', $pre['update allow-dns']['notes'] ), 'planned once, at pre' ),
        $pre['update allow-dns']['body']['to'] ),
    array( array( 'create allow-printer', 'update allow-dns' ), array(), null, 'pre', TRUE, TRUE, array( 'dmz' ) ),
    'a device folder: the rules the API lists at pre and at post with the same id are created / updated once (at pre), nothing is planned at post' );

// 4) a plain folder: the same name at pre and at post with two ids stays two rules
$eq( array( array_keys( $ops( $p, 'security-rules-pre', 'folder:Branches' ) ), array_keys( $ops( $p, 'security-rules-post', 'folder:Branches' ) ),
        $ops( $p, 'security-rules-post', 'folder:Branches' )['create same-name']['notes'] ),
    array( array( 'create same-name' ), array( 'create same-name' ), array() ),
    'a plain folder: a rule at pre and a rule of the same name at post (two ids) are two operations as before' );

// 5) the other direction, mirror with delete: the folder of a device is not deleted, a rule listed twice is deleted once
$m = $plan( 'right', array( 'mode' => 'mirror', 'allow_delete' => TRUE ) );
$mf = $ops( $m, 'folders' );
$eq( array( $short( $mf )['delete 000000000003'] ?? null, array_keys( $ops( $m, 'security-rules-pre', 'folder:000000000001' ) ), array_keys( $ops( $m, 'security-rules-post', 'folder:000000000001' ) ) ),
    array( 'device folder: it comes with the onboard', array( 'delete allow-printer', 'update allow-dns' ), array() ),
    'mirror with delete: the folder of a device is never deleted; a rule listed at pre and post is deleted once' );

exec( 'rm -rf ' . escapeshellarg( $dir ) );
print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
exit( count( $failed ) > 0 ? 1 : 0 );
