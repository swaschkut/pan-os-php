<?php

/**
 * ISC License
 *
 * Copyright (c) 2024, Sven Waschkut - pan-os-php@waschkut.net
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
 */

/**
 * Every action of every type in API mode ( in=api://<device> ) against a stand-in PAN-OS XML API ( tests/pan_api_mock.php:
 * Panorama and firewall with the synthetic configurations of tests/platform_test_configs.php ), and the same action
 * offline on the same configuration. The stand-in applies the configuration requests ( set, edit, delete, rename,
 * move, clone, multi-move ) to its candidate configuration as the device does - afterwards it must be the same as the
 * configuration the offline run saved. The code of an action in API mode ( the API_… methods ) differs from the offline
 * code; tests/test_actions_platforms.php runs only the offline code.
 *
 * Result per action and platform:
 *   ok        API and offline end without error and give the same configuration
 *   CRASH     a PHP error in API mode ( as tests/test_actions_platforms.php ) - the test fails
 *   DIFFERS   both end without error, but the device has another configuration than the offline run saved ( a request
 *             missing, a wrong xpath, … ) - the test fails; the first differences are listed
 *   API-ERROR the API run ended with an error of the device answer ( a request the device refuses ) while the offline
 *             run worked - the test fails
 *   live data the action reads data of a live device ( counters, sessions, routes, … ): the stand-in answers such an
 *             operational command empty - listed, not checked
 *   refused   an error of pan-os-php in API mode that the offline run has as well ( argument values of this test, … ),
 *             or "only offline" / "only API" - listed, not a failure ( strict: a failure )
 * The requests the stand-in does not simulate ( operational commands of a live device: counters, sessions, … ) are
 * listed at the end.
 *
 *   php tests/test_actions_api.php                         both platforms, all types
 *   php tests/test_actions_api.php platform=firewall       panorama, firewall
 *   php tests/test_actions_api.php type=address,rule       only these types
 *   php tests/test_actions_api.php action=move             only actions of this name
 *   php tests/test_actions_api.php verbose                 every action, with the output of the runs
 *   php tests/test_actions_api.php strict                  refused counts as failure as well
 *   php tests/test_actions_api.php jobs=4 timeout=120      stand-in devices per platform ( parallel runs )
 *
 * SCM / Prisma Access ( in=api://scm-api/… ) use the REST API of SCM, not the XML API - not covered here. No real
 * device, no network: the stand-in listens on 127.0.0.1 only. No customer data.
 */

set_include_path( dirname( __FILE__ ) . '/../' . PATH_SEPARATOR . get_include_path() );
require_once dirname( __FILE__ ) . "/../lib/pan_php_framework.php";
require_once dirname( __FILE__ ) . "/cli_test_runner.php";
require_once dirname( __FILE__ ) . "/platform_test_configs.php";

PH::processCliArgs();

foreach( array( 'openssl', 'curl' ) as $ext )
    if( !extension_loaded( $ext ) )
    {
        PH::print_stdout( "SKIPPED: PHP extension " . $ext . " missing" );
        exit( 0 );
    }

$onlyTypes = isset( PH::$args['type'] ) ? array_map( 'trim', explode( ',', PH::$args['type'] ) ) : null;
$onlyActions = isset( PH::$args['action'] ) ? array_map( 'strtolower', array_map( 'trim', explode( ',', PH::$args['action'] ) ) ) : null;
$verbose = isset( PH::$args['verbose'] );
$strict = isset( PH::$args['strict'] );
$jobs = isset( PH::$args['jobs'] ) ? max( 1, (int)PH::$args['jobs'] ) : 2;
$timeout = isset( PH::$args['timeout'] ) ? max( 10, (int)PH::$args['timeout'] ) : 120;
$platforms = array( 'panorama', 'firewall' );
if( isset( PH::$args['platform'] ) )
{
    $only = array_map( 'trim', explode( ',', PH::$args['platform'] ) );
    foreach( $only as $p )
        if( !in_array( $p, $platforms, TRUE ) )
            derr( "platform '{$p}' unknown - supported: " . implode( ',', $platforms ), null, FALSE );
    $platforms = $only;
}

// actions that are not run, with the reason
$skippedActions = array(
    'address' => array(
        'value-set-reverse-dns' => 'asks a DNS server',
        'value-set-ip-for-fqdn' => 'asks a DNS server',
    ),
    'device' => array(
        'system-restart' => 'restarts the device',
    ),
);

//
// the stand-in devices: $jobs per platform, each with its own state folder and port
//
$base = sys_get_temp_dir() . '/pan-os-php-test-actions-api-' . getmypid();
if( !mkdir( $base . '/home', 0700, TRUE ) )
    derr( "cannot create " . $base );
$configs = array( 'panorama' => platformTestPanoramaXml(), 'firewall' => platformTestFirewallXml() );
$locationOf = array( 'panorama' => 'DG-TOP', 'firewall' => 'shared' );
// the configuration of the stand-in: the synthetic configuration as pan-os-php saves it without a change ( it adds e.g.
// the default security rules when it loads - the device has them as well ); the changes of an action are compared
// against it: device - this file, offline - this file saved once more without a change
$startFile = array();
$baseline = array();
foreach( $platforms as $pl )
{
    file_put_contents( $base . '/raw-' . $pl . '.xml', $configs[$pl] );
    foreach( array( 'raw' => 'start', 'start' => 'again' ) as $from => $to )
    {
        $o = array();
        exec( apiTestCli( 'address', 'display', $base . '/' . $from . '-' . $pl . '.xml', $base . '/' . $to . '-' . $pl . '.xml', $base . '/home', $timeout ) . ' 2>&1', $o, $rc );
        if( $rc !== 0 )
            derr( "offline run without change failed on {$pl}: " . implode( "\n", array_slice( $o, -10 ) ), null, FALSE );
    }
    $startFile[$pl] = $base . '/start-' . $pl . '.xml';
    $baseline[$pl] = array( 'device' => apiTestCanonical( $startFile[$pl] ), 'offline' => apiTestCanonical( $base . '/again-' . $pl . '.xml' ) );
}
$mocks = array();
$keystore = '';
$port = 20000 + getmypid() % 20000;
foreach( $platforms as $pl )
    for( $j = 0; $j < $jobs; $j++ )
    {
        $state = $base . '/' . $pl . '-' . $j;
        mkdir( $state . '/work', 0700, TRUE );
        copy( $startFile[$pl], $state . '/config.xml' );
        file_put_contents( $state . '/key', 'TESTKEY-' . $pl . '-' . $j );
        for( $try = 0; $try < 20; $try++ )
        {
            $port++;
            $proc = proc_open( array( PHP_BINARY, dirname( __FILE__ ) . '/pan_api_mock.php', (string)$port, $state ),
                array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', $state . '/mock.log', 'w' ), 2 => array( 'file', $state . '/mock.log', 'a' ) ), $pipes );
            for( $i = 0; $i < 100 && !is_file( $state . '/ready' ); $i++ )
            {
                usleep( 50000 );
                if( !proc_get_status( $proc )['running'] )
                    break;
            }
            if( is_file( $state . '/ready' ) )
                break;
            proc_close( $proc );
        }
        if( !is_file( $state . '/ready' ) )
            derr( "the stand-in device did not start: " . file_get_contents( $state . '/mock.log' ), null, FALSE );
        $mocks[$pl][] = array( 'state' => $state, 'port' => $port, 'proc' => $proc );
        $keystore .= '127.0.0.1%' . $port . ':TESTKEY-' . $pl . '-' . $j . "\n";
    }
// the key store of the runs: HOME of the runs is this folder ( never the key store of the user )
file_put_contents( $base . '/home/.panconfkeystore', $keystore );
chmod( $base . '/home/.panconfkeystore', 0600 );
register_shutdown_function( function() use ( &$mocks, $base ) {
    foreach( $mocks as $list )
        foreach( $list as $m )
            if( is_resource( $m['proc'] ) )
            {
                proc_terminate( $m['proc'], 9 );
                proc_close( $m['proc'] );
            }
    if( !isset( PH::$args['keep'] ) )
        cliTestRemoveFolder( $base );
} );

//
// the actions with their argument values
//
$json = json_decode( (string)file_get_contents( dirname( __FILE__ ) . "/../utils/lib/util_action_filter.json" ), TRUE );
$calls = array();
$skipped = array();
foreach( $json as $type => $util )
{
    if( !isset( $util['action'] ) || !is_array( $util['action'] ) || count( $util['action'] ) == 0 )
        continue;
    if( $onlyTypes !== null && !in_array( $type, $onlyTypes, TRUE ) )
        continue;
    foreach( $util['action'] as $actionName => $action )
    {
        if( $onlyActions !== null && !in_array( strtolower( $actionName ), $onlyActions, TRUE ) )
            continue;
        if( isset( $skippedActions[$type][$actionName] ) )
        {
            $skipped[] = "{$type} / {$actionName}: {$skippedActions[$type][$actionName]}";
            continue;
        }
        $call = $actionName;
        if( isset( $action['args'] ) && is_array( $action['args'] ) && count( $action['args'] ) > 0 )
        {
            $values = array();
            foreach( $action['args'] as $argName => $def )
            {
                $default = $def['default'] ?? '*nodefault*';
                if( $default !== '*nodefault*' && $default !== null )
                    $values[] = is_bool( $default ) ? ( $default ? 'true' : 'false' ) : (string)$default;
                else
                {
                    $v = platformTestArgValue( (string)$argName, (array)$def );
                    if( $v === null )
                        continue 2;
                    $values[] = $v;
                }
            }
            $call .= ':' . implode( ',', $values );
        }
        $calls[] = array( 'type' => $type, 'action' => $call );
    }
}

/** removes a file if it is there ( the framework turns every warning into an error, also with @ ) */
function apiTestUnlink( string $file ): void
{
    if( is_file( $file ) )
        unlink( $file );
}

/** the command of a run ( API: the stand-in, offline: its configuration file ) */
function apiTestCli( string $type, string $action, string $in, ?string $out, string $home, int $timeout ): string
{
    static $timeoutCmd = null;
    if( $timeoutCmd === null )
        $timeoutCmd = trim( (string)shell_exec( 'command -v timeout 2>/dev/null' ) );
    $cli = ( $timeoutCmd !== '' ? escapeshellarg( $timeoutCmd ) . ' ' . $timeout . ' ' : '' ) . escapeshellarg( PHP_BINARY ) . ' '
        . escapeshellarg( dirname( __FILE__ ) . '/../utils/pan-os-php.php' ) . ' ' . escapeshellarg( 'type=' . $type ) . ' ' . escapeshellarg( 'in=' . $in )
        . ( $out !== null ? ' ' . escapeshellarg( 'out=' . $out ) : '' ) . ' location=any ' . escapeshellarg( 'actions=' . $action ) . ' shadow-ignoreinvalidaddressobjects';
    if( $type == 'rule' )
        $cli .= ' ruletype=any';
    return 'HOME=' . escapeshellarg( $home ) . ' ' . $cli;
}

/** a configuration as canonical lines ( without blanks between elements ) - for the compare */
function apiTestCanonical( string $file ): array
{
    $d = new DOMDocument();
    $d->preserveWhiteSpace = FALSE;
    if( !is_file( $file ) || !@$d->load( $file ) )
        return array( '(not readable: ' . basename( $file ) . ')' );
    $lines = array();
    $walk = function( DOMNode $n, string $path ) use ( &$walk, &$lines ) {
        foreach( $n->childNodes as $c )
        {
            if( $c instanceof DOMElement )
            {
                $p = $path . '/' . $c->nodeName . ( $c->hasAttribute( 'name' ) ? "[@name='" . $c->getAttribute( 'name' ) . "']" : '' );
                $attrs = array();
                foreach( $c->attributes as $a )
                    if( $a->name !== 'name' && !( $c->nodeName === 'config' && in_array( $a->name, array( 'version', 'urldb', 'detail-version' ), TRUE ) ) )
                        $attrs[] = $a->name . '=' . $a->value;
                sort( $attrs );
                $hasElements = FALSE;
                foreach( $c->childNodes as $cc )
                    if( $cc instanceof DOMElement )
                        $hasElements = TRUE;
                // an empty element is no difference ( the device and pan-os-php leave empty containers differently )
                if( !$hasElements && trim( $c->textContent ) === '' && count( $attrs ) == 0 )
                    continue;
                // source-user any: the default of a rule ( the device writes it, pan-os-php may leave the element out )
                if( !$hasElements && $c->nodeName === 'member' && $c->parentNode->nodeName === 'source-user' && trim( $c->textContent ) === 'any' )
                    continue;
                if( !$hasElements )
                    $lines[] = $p . ( count( $attrs ) ? ' {' . implode( ',', $attrs ) . '}' : '' ) . ' = ' . trim( $c->textContent );
                else
                {
                    if( count( $attrs ) )
                        $lines[] = $p . ' {' . implode( ',', $attrs ) . '}';
                    $walk( $c, $p );
                }
            }
        }
    };
    $walk( $d, '' );
    return $lines;
}

//
// run: one stand-in per slot, its actions one after the other ( the stand-in starts every action from its config.xml )
//
PH::print_stdout( "\n***** ACTIONS IN API MODE AGAINST A STAND-IN DEVICE: " . implode( ', ', $platforms ) . " - " . count( $calls ) . " actions *****\n" );
$queues = array();
foreach( $platforms as $pl )
{
    foreach( $mocks[$pl] as $j => $m )
        $queues[$pl . '-' . $j] = array();
    foreach( $calls as $i => $c )
        $queues[$pl . '-' . ( $i % $jobs )][] = $c + array( 'platform' => $pl );
}
$all = array();
$notSimulated = array();
$running = array();
$start = time();
while( TRUE )
{
    foreach( $queues as $slot => &$queue )
    {
        if( isset( $running[$slot] ) || count( $queue ) == 0 )
            continue;
        $c = array_shift( $queue );
        list( $pl, $j ) = explode( '-', $slot );
        $m = $mocks[$pl][(int)$j];
        $action = str_replace( '%LOCATION%', $locationOf[$pl], $c['action'] );
        apiTestUnlink( $m['state'] . '/candidate.xml' );
        apiTestUnlink( $m['state'] . '/requests.jsonl' );
        touch( $m['state'] . '/reset' );
        $work = $m['state'] . '/work';
        // every action in an empty folder ( a file another action wrote must not become the input of this one )
        foreach( glob( $work . '/*' ) ?: array() as $f )
            if( is_file( $f ) )
                unlink( $f );
        $api = apiTestCli( $c['type'], $action, 'api://127.0.0.1:' . $m['port'], null, $base . '/home', $timeout );
        // a -FastAPI action ( only in API mode: the changes of all rules in one request ) against the same action
        // without -FastAPI offline
        $offAction = preg_replace( '/-fastapi(?=:|$)/i', '', $action );
        $off = apiTestCli( $c['type'], $offAction, $m['state'] . '/config.xml', $m['state'] . '/offline.xml', $base . '/home', $timeout );
        apiTestUnlink( $m['state'] . '/offline.xml' );
        $sh = 'cd ' . escapeshellarg( $work ) . ' && ' . $api . ' > ../api.out 2>&1; echo $? > ../api.rc; ' . $off . ' > ../off.out 2>&1; echo $? > ../off.rc';
        $proc = proc_open( array( '/bin/sh', '-c', $sh ), array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) ), $pipes );
        $running[$slot] = array( 'proc' => $proc, 'call' => $c + array( 'run' => $action ), 'mock' => $m, 'api' => $api, 'off' => $off, 'start' => time() );
    }
    unset( $queue );
    if( count( $running ) == 0 )
        break;
    usleep( 20000 );
    foreach( $running as $slot => $r )
    {
        if( proc_get_status( $r['proc'] )['running'] )
        {
            if( time() - $r['start'] <= 2 * $timeout + 30 )
                continue;
            proc_terminate( $r['proc'], 9 );
        }
        proc_close( $r['proc'] );
        unset( $running[$slot] );
        $all[] = apiTestResult( $r, $timeout, $notSimulated );
        if( count( $all ) % 100 == 0 )
            PH::print_stdout( " ... " . count( $all ) . " of " . ( count( $calls ) * count( $platforms ) ) . " ( " . ( time() - $start ) . " s )" );
    }
}

/** the class of one action: ok / crash / differs / api-error / refused */
function apiTestResult( array $r, int $timeout, array &$notSimulated ): array
{
    $st = $r['mock']['state'];
    $read = function( $f ) { return is_file( $f ) ? explode( "\n", rtrim( (string)file_get_contents( $f ) ) ) : array(); };
    $apiOut = $read( $st . '/api.out' );
    $offOut = $read( $st . '/off.out' );
    $rc = function( $f ) { $v = is_file( $f ) ? trim( (string)file_get_contents( $f ) ) : ''; return $v === '' ? 'timeout' : ( $v === '124' ? 'timeout' : (int)$v ); };
    $api = platformTestClassify( $rc( $st . '/api.rc' ), $apiOut, $timeout );
    $off = platformTestClassify( $rc( $st . '/off.rc' ), $offOut, $timeout );
    $requests = array();
    foreach( $read( $st . '/requests.jsonl' ) as $line )
        if( is_array( $q = json_decode( $line, TRUE ) ) )
        {
            $requests[] = $q;
            if( strpos( (string)$q['message'], 'not simulated' ) !== FALSE )
                $notSimulated[$q['message']][] = $r['call']['platform'] . ' | ' . $r['call']['type'] . ' / ' . $r['call']['run'];
        }
    $title = $r['call']['platform'] . ' | ' . $r['call']['type'] . ' / ' . $r['call']['run'];
    // the stand-in not reachable / stopped: a failure of the test itself, never a refusal
    foreach( $apiOut as $line )
        if( preg_match( '/device not reachable|Empty reply from server|Could not retrieve URL|stand-in: /', $line ) )
            return array( 'title' => $title, 'cli' => $r['api'], 'output' => $apiOut, 'offline' => $offOut, 'requests' => $requests,
                'class' => 'api-error', 'message' => 'stand-in device: ' . platformTestCleanMessage( $line ) );
    $out = array( 'title' => $title, 'cli' => $r['api'], 'output' => $apiOut, 'offline' => $offOut, 'requests' => $requests );
    $simulated = TRUE;
    foreach( $requests as $q )
        if( strpos( (string)$q['message'], 'not simulated' ) !== FALSE )
            $simulated = FALSE;
    // an action that reads live data of the device ( counters, sessions, routes, … ) gets an empty answer of the
    // stand-in - what it does with it is not tested here
    if( !$simulated && in_array( $api['class'], array( 'crash', 'refused' ), TRUE ) )
        return $out + array( 'class' => 'live-data', 'message' => $api['message'] );
    if( $api['class'] === 'crash' )
        return $out + $api;
    $deviceError = null;
    foreach( $requests as $q )
        if( $q['status'] === 'error' && $q['message'] !== 'key' )
            $deviceError = $q['message'];
    if( $api['class'] === 'ok' && $off['class'] === 'ok' )
    {
        // the change on the device and the change offline, each against its configuration before
        global $baseline;
        $b = $baseline[$r['call']['platform']];
        $device = apiTestCanonical( is_file( $st . '/candidate.xml' ) ? $st . '/candidate.xml' : $st . '/config.xml' );
        $offline = apiTestCanonical( $st . '/offline.xml' );
        $deviceChange = array_merge( array_map( function( $l ) { return '+ ' . $l; }, array_diff( $device, $b['device'] ) ),
            array_map( function( $l ) { return '- ' . $l; }, array_diff( $b['device'], $device ) ) );
        $offlineChange = array_merge( array_map( function( $l ) { return '+ ' . $l; }, array_diff( $offline, $b['offline'] ) ),
            array_map( function( $l ) { return '- ' . $l; }, array_diff( $b['offline'], $offline ) ) );
        $onlyDevice = array_values( array_diff( $deviceChange, $offlineChange ) );
        $onlyOffline = array_values( array_diff( $offlineChange, $deviceChange ) );
        if( count( $onlyDevice ) == 0 && count( $onlyOffline ) == 0 )
            return $out + array( 'class' => 'ok', 'message' => '' );
        // the action skips objects in API mode on purpose ( e.g. "offline only", a -FastAPI action only for security
        // rules ): every difference is in an object the API run skipped - the reason listed, no failure
        $skippedNames = array();
        $current = null;
        foreach( $apiOut as $line )
        {
            if( preg_match( "/- object '([^']+)'/", $line, $m ) )
                $current = $m[1];
            elseif( $current !== null && preg_match( '/\*\*\* SKIPPED : (.*)$/', $line, $m ) )
                $skippedNames[$current] = preg_replace( '/^because /', '', $m[1] );
        }
        // nothing sent at all and every object skipped ( e.g. "offline only" )
        if( count( $deviceChange ) == 0 && count( $skippedNames ) > 0 )
            return $out + array( 'class' => 'refused', 'message' => 'skipped in API mode: ' . platformTestCleanMessage( implode( '; ', array_unique( $skippedNames ) ) ) );
        if( count( $onlyDevice ) == 0 && count( $skippedNames ) > 0 )
        {
            $reasons = array();
            foreach( $onlyOffline as $l )
            {
                $hit = null;
                foreach( $skippedNames as $n => $reason )
                    if( strpos( $l, "[@name='" . $n . "']" ) !== FALSE )
                        $hit = $reason;
                if( $hit === null )
                {
                    $reasons = null;
                    break;
                }
                $reasons[$hit] = TRUE;
            }
            if( $reasons !== null )
                return $out + array( 'class' => 'refused', 'message' => 'skipped in API mode: ' . platformTestCleanMessage( implode( '; ', array_keys( $reasons ) ) ) );
        }
        $out['diff'] = array_merge( array_map( function( $l ) { return 'device only:  ' . $l; }, array_slice( $onlyDevice, 0, 8 ) ),
            array_map( function( $l ) { return 'offline only: ' . $l; }, array_slice( $onlyOffline, 0, 8 ) ) );
        return $out + array( 'class' => 'differs', 'message' => 'changes: ' . count( $onlyDevice ) . ' only on the device, ' . count( $onlyOffline ) . ' only offline' );
    }
    if( $api['class'] === 'refused' && $off['class'] === 'ok' )
    {
        if( $deviceError !== null )
            return $out + array( 'class' => 'api-error', 'message' => 'device refused: ' . platformTestCleanMessage( $deviceError ) );
        return $out + array( 'class' => 'refused', 'message' => 'only offline - API: ' . $api['message'] );
    }
    if( $api['class'] === 'ok' )
        return $out + array( 'class' => 'refused', 'message' => 'only API - offline: ' . $off['message'] );
    return $out + array( 'class' => 'refused', 'message' => $api['message'] );
}

//
// report
//
$count = array( 'ok' => 0, 'crash' => 0, 'differs' => 0, 'api-error' => 0, 'refused' => 0, 'live-data' => 0 );
$groups = array( 'crash' => array(), 'differs' => array(), 'api-error' => array(), 'refused' => array(), 'live-data' => array() );
usort( $all, function( $a, $b ) { return strcmp( $a['title'], $b['title'] ); } );
foreach( $all as $r )
{
    $count[$r['class']]++;
    if( $r['class'] !== 'ok' )
        $groups[$r['class']][$r['message']][] = $r['title'];
    $fail = in_array( $r['class'], array( 'crash', 'differs', 'api-error' ), TRUE );
    if( !$verbose && !$fail )
        continue;
    PH::print_stdout( sprintf( " %-9s %s%s", strtoupper( $r['class'] === 'refused' ? 'refused' : $r['class'] ), $r['title'], $r['message'] !== '' ? '  -  ' . $r['message'] : '' ) );
    if( $fail || $verbose )
    {
        PH::print_stdout( "   * CLI: " . $r['cli'] );
        foreach( $r['diff'] ?? array() as $line )
            PH::print_stdout( '   ~~ ' . $line );
        foreach( array_slice( $r['requests'], 0, 12 ) as $q )
            if( $q['type'] === 'config' )
                PH::print_stdout( '   >> ' . $q['action'] . ' ' . $q['xpath'] . ( ( $q['element'] ?? '' ) !== '' ? ' element=' . substr( preg_replace( '/\s+/', ' ', $q['element'] ), 0, 200 ) : '' )
                    . ( ( $q['where'] ?? '' ) !== '' ? ' where=' . $q['where'] . ' dst=' . $q['dst'] : '' ) . ( ( $q['newname'] ?? '' ) !== '' ? ' newname=' . $q['newname'] : '' )
                    . ' - ' . $q['status'] . ( $q['message'] !== '' ? ': ' . $q['message'] : '' ) );
        if( $r['class'] === 'crash' || $verbose )
            foreach( array_slice( $r['output'], -15 ) as $line )
                PH::print_stdout( '   ##  ' . $line );
        PH::print_stdout();
    }
}

PH::print_stdout( "\n***** SUMMARY *****" );
PH::print_stdout( " - actions: " . count( $calls ) . " x platforms " . implode( ', ', $platforms ) . " = " . count( $all ) . " runs ( " . ( time() - $start ) . " s )" );
PH::print_stdout( " - not run: " . count( $skipped ) );
foreach( $skipped as $s )
    PH::print_stdout( "    {$s}" );
PH::print_stdout( " - ok: {$count['ok']}, CRASH: {$count['crash']}, DIFFERS: {$count['differs']}, API-ERROR: {$count['api-error']}, refused: {$count['refused']}, live data: {$count['live-data']}" );
foreach( array( 'crash' => 'CRASH - PHP errors in API mode', 'differs' => 'DIFFERS - the device has another configuration than the offline run',
             'api-error' => 'API-ERROR - the device refused a request, offline the action works', 'refused' => 'refused, grouped by message',
             'live-data' => 'live data - the action reads data of a live device ( the stand-in answers empty ), not checked' ) as $class => $title )
{
    if( count( $groups[$class] ) == 0 )
        continue;
    uasort( $groups[$class], function( $a, $b ) { return count( $b ) - count( $a ); } );
    PH::print_stdout( "\n - {$title}:" );
    foreach( $groups[$class] as $message => $titles )
    {
        PH::print_stdout( "   [" . count( $titles ) . "] {$message}" );
        $short = in_array( $class, array( 'refused', 'live-data' ), TRUE );
        foreach( array_slice( $titles, 0, $verbose || !$short ? 1000 : 4 ) as $t )
            PH::print_stdout( "        {$t}" );
        if( !$verbose && $short && count( $titles ) > 4 )
            PH::print_stdout( "        … " . ( count( $titles ) - 4 ) . " more" );
    }
}
if( count( $notSimulated ) > 0 )
{
    PH::print_stdout( "\n - requests the stand-in does not simulate ( answered empty ):" );
    foreach( $notSimulated as $message => $titles )
        PH::print_stdout( "   [" . count( $titles ) . "] {$message}" );
}
$failed = $count['crash'] + $count['differs'] + $count['api-error'] + ( $strict ? $count['refused'] : 0 );
PH::print_stdout( "\n" . ( $failed > 0 ? "FAILED: {$failed}" : "no failure" ) . "\n" );
exit( $failed > 0 ? 1 : 0 );
