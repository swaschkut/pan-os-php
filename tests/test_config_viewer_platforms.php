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
 * The config viewer on a project of each platform ( SCM, Panorama, firewall - the synthetic configurations of
 * tests/platform_test_configs.php, the SCM export saved as XML as the SCM import of the viewer does ). The same
 * methods the pages call ( ViewerApp: locations, objects, object window, references, candidates, change, undo, save,
 * discard ) with the load-once worker of bin/service.php - not the CLI. tests/test_actions_platforms.php runs every
 * action on a fresh configuration with the CLI; here the changes are made one after the other on the configuration in
 * memory, written to the history after each change, saved as a version and loaded again.
 *
 *   1. SCM project: move objects up / down the folder hierarchy ( All > ngfw-shared > OBJ > RULES ), into a snippet
 *      ( refused ), rename of a rule and its copy into another folder, references / candidates / object window of a moved object, undo, save,
 *      the saved version loaded again, the change list as playbook
 *   2. reads: every type of the viewer at every location of each platform ( also "<location>:effective", Panorama: the
 *      templates ) - and the object window, references and candidates of the first objects of each list
 *   3. changes: every action the viewer offers ( argument values as tests/test_actions_platforms.php ) on each
 *      platform, location any; per type the version is opened fresh, the changes of the type are saved and the saved
 *      version is loaded again
 *
 * Result of a read / change: ok, refused ( an error of pan-os-php or of the viewer: 4xx with its message - listed
 * grouped by message, not a failure ) or CRASH ( a PHP error: "Call to undefined method …", "Died on user notice or
 * warning", a run that stopped without answer, a 5xx, a PHP error in the log of the worker - the test fails ).
 *
 *   php tests/test_config_viewer_platforms.php                        everything
 *   php tests/test_config_viewer_platforms.php platform=scm           reads / changes only on these platforms
 *   php tests/test_config_viewer_platforms.php part=scm,reads,changes  only these parts
 *   php tests/test_config_viewer_platforms.php type=address,rule      reads / changes only of these types
 *   php tests/test_config_viewer_platforms.php verbose                every read / change, also the ok ones
 *   php tests/test_config_viewer_platforms.php strict                 refused counts as failure as well
 *
 * Needs the PHP extensions pdo_sqlite, pcntl, posix. No customer data. Exit code 0 = all passed.
 */
$here = dirname( __FILE__ );
$repo = realpath( $here . '/..' );
$viewer = $repo . '/utils/develop/config-viewer';
foreach( array( 'pdo_sqlite', 'pcntl', 'posix' ) as $ext )
    if( !extension_loaded( $ext ) )
    {
        print "SKIPPED: PHP extension " . $ext . " missing\n";
        exit( 0 );
    }
require_once $here . '/platform_test_configs.php';
require_once $viewer . '/lib/ViewerApp.php';

$opt = array();
foreach( array_slice( $argv, 1 ) as $a )
{
    $kv = explode( '=', $a, 2 );
    $opt[$kv[0]] = $kv[1] ?? TRUE;
}
$list = function( $k, array $all ) use ( $opt ) {
    if( !isset( $opt[$k] ) || $opt[$k] === TRUE )
        return $all;
    $want = array_map( 'trim', explode( ',', $opt[$k] ) );
    foreach( $want as $w )
        if( $all !== array() && !in_array( $w, $all, TRUE ) )
        {
            fwrite( STDERR, $k . " '" . $w . "' unknown - supported: " . implode( ',', $all ) . "\n" );
            exit( 2 );
        }
    return $want;
};
$platforms = $list( 'platform', array( 'scm', 'panorama', 'firewall' ) );
$parts = $list( 'part', array( 'scm', 'reads', 'changes' ) );
$onlyTypes = isset( $opt['type'] ) ? $list( 'type', array() ) : null;
$verbose = isset( $opt['verbose'] );
$strict = isset( $opt['strict'] );

$failed = array();
$checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
    else
        print "ok   " . $msg . "\n";
}

//
// the configurations, the viewer ( data directory, user, service with the workers )
//
$data = sys_get_temp_dir() . '/pan-os-php-test-viewer-platforms-' . getmypid();
$base = $data . '-configs';
mkdir( $data, 0700, TRUE );
mkdir( $base, 0700, TRUE );
$configs = platformTestConfigs( $base );
// the SCM export as the XML of the SCM import ( the viewer loads a version = one XML file )
$out = array();
exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=tag ' . escapeshellarg( 'in=' . $configs['scm']['in'] )
    . ' ' . escapeshellarg( 'out=' . $base . '/scm.xml' ) . ' location=any actions=display 2>&1', $out, $rc );
if( $rc !== 0 || !is_file( $base . '/scm.xml' ) )
{
    print "FAILED: the synthetic SCM export could not be saved as XML:\n" . implode( "\n", array_slice( $out, -20 ) ) . "\n";
    exit( 1 );
}
$files = array( 'scm' => $base . '/scm.xml', 'panorama' => $configs['panorama']['in'], 'firewall' => $configs['firewall']['in'] );

$env = array( 'PANOSPHP_VIEWER_DATA' => $data, 'PATH' => getenv( 'PATH' ) );
$app = new ViewerApp( $data );
$app->userCreate( 'alice', 'alice-secret-1', TRUE );
$alice = $app->userByName( 'alice' );
$null = array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) );
$service = proc_open( array( PHP_BINARY, $viewer . '/bin/service.php' ), $null, $pipes, $viewer, $env );
for( $i = 0; $i < 100 && !file_exists( $data . '/service.sock' ); $i++ )
    usleep( 100000 );
register_shutdown_function( function() use ( $service, $data, $base ) {
    foreach( glob( $data . '/projects/*/work/*.pid' ) ?: array() as $f )
        @posix_kill( (int)file_get_contents( $f ), SIGKILL );
    if( is_resource( $service ) )
    {
        proc_terminate( $service );
        proc_close( $service );
    }
    exec( 'rm -rf ' . escapeshellarg( $data ) . ' ' . escapeshellarg( $base ) );
} );

$project = array();
$first = array();
foreach( array( 'scm', 'panorama', 'firewall' ) as $pl )
{
    $project[$pl] = $app->projectCreate( $alice, 'platform ' . $pl )['pid'];
    $first[$pl] = $app->configAddFile( $alice, $project[$pl], $files[$pl], $pl . '.xml' )['cid'];
}

/**
 * the PHP errors the workers wrote to their logs since the last call ( a fatal error that is no exception reaches
 * only the log )
 */
function workerLogErrors(): array
{
    global $data;
    static $seen = array();
    $out = array();
    foreach( glob( $data . '/projects/*/work/*.log' ) ?: array() as $f )
    {
        clearstatcache( TRUE, $f );
        $size = (int)@filesize( $f );
        $from = $seen[$f] ?? 0;
        if( $size > $from )
            foreach( explode( "\n", (string)file_get_contents( $f, FALSE, null, $from ) ) as $line )
                if( preg_match( '/PHP (Parse error|Fatal error|Warning|Deprecated|Notice): +(.*)$/', $line, $m ) )
                    $out[] = $m[1] . ': ' . platformTestCleanMessage( $m[2] );
        $seen[$f] = $size;
    }
    return $out;
}

/** a message of the viewer / pan-os-php that is a PHP error of the code ( not a refusal ) */
function viewerCrashMessage( string $m ): bool
{
    if( strpos( $m, 'Failed to open stream' ) !== FALSE )
        return FALSE;
    return (bool)preg_match( '/Died on user notice or warning|Call to undefined (method|function)|Call to a member function|Undefined (variable|property|array key|index|offset|constant)'
        . '|must be of type|Argument #\d+|Cannot (access|use|redeclare|unset)|Uncaught|TypeError|ValueError|ArgumentCountError|DivisionByZero|Attempt to (read|assign)'
        . '|Array to string|Too few arguments|stopped without an answer|the run stopped|took longer than|is not reachable|could not be (read|written)|did not write/', $m );
}

/** runs one call of the viewer: array( 'class' => ok|crash|refused, 'message', 'result' ) */
function viewerTry( callable $fn ): array
{
    $result = null;
    try
    {
        $result = $fn();
        $r = array( 'class' => 'ok', 'message' => '' );
    }
    catch( ViewerException $e )
    {
        $m = platformTestCleanMessage( $e->getMessage() );
        $r = array( 'class' => $e->getCode() >= 500 || viewerCrashMessage( $m ) ? 'crash' : 'refused', 'message' => $m );
    }
    catch( Throwable $e )
    {
        $r = array( 'class' => 'crash', 'message' => get_class( $e ) . ': ' . platformTestCleanMessage( $e->getMessage() ) );
    }
    $log = workerLogErrors();
    if( $log !== array() )
        $r = array( 'class' => 'crash', 'message' => 'worker log: ' . $log[0] );
    return $r + array( 'result' => $result );
}

$all = array();
$record = function( string $part, string $title, array $r ) use ( &$all, $verbose ) {
    $all[] = array( 'part' => $part, 'title' => $title ) + $r;
    if( $verbose || $r['class'] === 'crash' )
        printf( " %-7s %s%s\n", $r['class'] === 'ok' ? 'ok' : ( $r['class'] === 'crash' ? 'CRASH' : 'refused' ), $title, $r['message'] !== '' ? '  -  ' . $r['message'] : '' );
};

//
// 1. SCM project: changes on the folder hierarchy
//
if( in_array( 'scm', $parts, TRUE ) )
{
    print "\n***** 1. SCM PROJECT: CHANGES ON THE FOLDER HIERARCHY *****\n";
    $P = $project['scm'];
    $C = $first['scm'];
    $at = function( string $type, string $loc, array $extra = array() ) use ( $app, $alice, $P, &$C ) {
        $names = array();
        foreach( $app->objects( $alice, $P, $C, array( 'type' => $type, 'location' => $loc ) + $extra )['rows'] as $row )
            $names[] = $row['name'] . '@' . ( $row['location'] ?? '?' );
        sort( $names );
        return $names;
    };
    $where = function( string $type, string $name, array $extra = array() ) use ( $at ) {
        $locs = array();
        foreach( $at( $type, 'any', $extra ) as $x )
            if( strpos( $x, $name . '@' ) === 0 )
                $locs[] = substr( $x, strlen( $name ) + 1 );
        return $locs;
    };
    $change = function( string $type, string $loc, string $filter, string $actions, array $extra = array() ) use ( $app, $alice, $P, &$C ) {
        $r = viewerTry( function() use ( $app, $alice, $P, &$C, $type, $loc, $filter, $actions, $extra ) {
            return $app->change( $alice, $P, $C, array( 'type' => $type, 'location' => $loc, 'filter' => $filter, 'actions' => $actions ) + $extra );
        } );
        return $r['class'] === 'ok' ? 'ok' : $r['class'] . ': ' . $r['message'];
    };

    $l = $app->locations( $alice, $P, $C );
    $tree = array();
    foreach( $l['locations'] as $x )
        if( in_array( $x['name'], array( 'All', 'ngfw-shared', 'OBJ', 'RULES', 'snip-obj' ), TRUE ) )
            $tree[$x['name']] = $x['kind'] . ( isset( $x['parent'] ) ? ' < ' . $x['parent'] : '' );
    eq( array( $l['config'], $tree ), array( 'scm', array( 'All' => 'container', 'ngfw-shared' => 'container', 'OBJ' => 'container < ngfw-shared', 'RULES' => 'container < OBJ',
        'snip-obj' => 'snippet' ) ), 'SCM: the locations of the project - folders with their parent, the snippet' );

    // up: a tag, then the address that uses it ( before: refused, the tag is not visible in the target folder )
    $refusedFirst = $change( 'address', 'OBJ', '(name eq h-1)', 'move:ngfw-shared' );
    eq( array( strpos( $refusedFirst, "has a tag named 'tag-obj" ) !== FALSE, $where( 'address', 'h-1' ) ), array( TRUE, array( 'OBJ' ) ),
        'SCM: move of an address up is refused while its tag is not visible in the target folder' );
    eq( array( $change( 'tag', 'OBJ', '(name eq tag-obj)', 'move:ngfw-shared' ), $where( 'tag', 'tag-obj' ) ), array( 'ok', array( 'ngfw-shared' ) ),
        'SCM: move of a tag up ( OBJ -> ngfw-shared )' );
    eq( array( $change( 'address', 'OBJ', '(name eq h-1)', 'move:ngfw-shared' ), $where( 'address', 'h-1' ), $at( 'address', 'ngfw-shared' ) ),
        array( 'ok', array( 'ngfw-shared' ), array( 'h-1@ngfw-shared' ) ), 'SCM: move of an address up ( OBJ -> ngfw-shared ), listed at the new folder' );
    // the object window, references and candidates of the moved object ( the hierarchy above ngfw-shared )
    $win = viewerTry( function() use ( $app, $alice, $P, &$C ) { return $app->objectGet( $alice, $P, $C, array( 'type' => 'address', 'location' => 'ngfw-shared', 'name' => 'h-1' ) ); } );
    $refs = viewerTry( function() use ( $app, $alice, $P, &$C ) { return $app->references( $alice, $P, $C, array( 'type' => 'address', 'location' => 'ngfw-shared', 'name' => 'h-1' ) ); } );
    $refNames = array();
    foreach( (array)( $refs['result']['objects'] ?? array() ) as $o )
        foreach( (array)( $o['references'] ?? array() ) as $x )
            $refNames[] = ( $x['name'] ?? '?' ) . '@' . ( $x['location'] ?? '?' );
    sort( $refNames );
    $cand = viewerTry( function() use ( $app, $alice, $P, &$C ) { return $app->candidates( $alice, $P, $C, array( 'type' => 'address', 'location' => 'ngfw-shared', 'name' => 'h-1', 'kind' => 'tag' ) ); } );
    $candLocs = array_column( (array)( $cand['result']['groups'] ?? array() ), 'location' );
    eq( array( $win['class'], $win['result']['name'] ?? ( $win['result']['row']['name'] ?? null ) !== null, $refs['class'], in_array( 'ag-1@OBJ', $refNames, TRUE ), $cand['class'],
        in_array( 'ngfw-shared', $candLocs, TRUE ), in_array( 'All', $candLocs, TRUE ), in_array( 'OBJ', $candLocs, TRUE ) ),
        array( 'ok', TRUE, 'ok', TRUE, 'ok', TRUE, TRUE, FALSE ),
        'SCM: object window, references ( the group in the folder below ) and tag candidates ( the folder and the ones above, not below ) of the moved address' );

    // into a snippet: refused ( a snippet is attached to folders ), the object stays
    $snip = $change( 'address', 'OBJ', '(name eq n-1)', 'move:snip-obj' );
    eq( array( strpos( $snip, 'is a snippet' ) !== FALSE, $where( 'address', 'n-1' ) ), array( TRUE, array( 'OBJ' ) ), 'SCM: move into a snippet is refused, the object stays' );
    // down: refused while a group of the folder uses the service; a service without users goes down
    $down = $change( 'service', 'OBJ', '(name eq svc-tcp)', 'move:RULES' );
    eq( array( strpos( $down, 'references on higher' ) !== FALSE, $where( 'service', 'svc-tcp' ) ), array( TRUE, array( 'OBJ' ) ),
        'SCM: move of a service down is refused while a group of the folder uses it' );
    eq( array( $change( 'address', 'RULES', '(name eq h-rules)', 'move:OBJ' ), $where( 'address', 'h-rules' ) ), array( 'ok', array( 'OBJ' ) ),
        'SCM: move of an address up from the lowest folder ( RULES -> OBJ )' );
    // a group with its members: the members first ( the group needs them in the target folder )
    eq( array( $change( 'address', 'OBJ', '(name eq n-1)', 'move:ngfw-shared' ), $change( 'address', 'OBJ', '(name eq ag-1)', 'move:ngfw-shared' ), $where( 'address', 'ag-1' ) ),
        array( 'ok', 'ok', array( 'ngfw-shared' ) ), 'SCM: move of an address group up after its members' );
    // addtogroup: only a group of the location of the object or below
    eq( $change( 'address', 'OBJ', '(name eq f-1)', 'addtogroup:ag-nested,OBJ' ), 'ok', 'SCM: addtogroup with a group in the folder of the object' );
    // a rule: rename, then copy into the folder above ( the rule name must be free along the hierarchy: before,
    // RuleStore::isRuleNameAvailable() stopped with "unsupported" on SCM )
    $ruleNames = function( $loc ) use ( $at ) { return $at( 'rule', $loc, array( 'ruletype' => 'security' ) ); };
    eq( array( $change( 'rule', 'RULES', '(name eq r-pre-3)', 'name-rename:r-renamed', array( 'ruletype' => 'security' ) ),
        $change( 'rule', 'RULES', '(name eq r-pre-2)', 'name-rename:r-obj-1', array( 'ruletype' => 'security' ) ), in_array( 'r-renamed@RULES', $ruleNames( 'RULES' ), TRUE ) ),
        array( 'ok', "refused: not changed: name 'r-obj-1' is not available", TRUE ), 'SCM: rename of a rule; a name of a rule in the folder above is not available' );
    $objBefore = $ruleNames( 'OBJ' );
    $rulesBefore = $ruleNames( 'RULES' );
    $copy = $change( 'rule', 'RULES', '(name eq r-pre-1)', 'copy:OBJ', array( 'ruletype' => 'security' ) );
    eq( array( $copy, array_values( array_diff( $ruleNames( 'OBJ' ), $objBefore ) ), $ruleNames( 'RULES' ) === $rulesBefore ), array( 'ok', array( 'r-pre-11@OBJ' ), TRUE ),
        'SCM: copy of a security rule into the folder above - a new name, the name is used in the folder below' );

    // undo of the last change: the copied rule is gone, the earlier changes stay
    $st = $app->status( $alice, $P, $C );
    $n = count( $st['changes'] );
    $u = viewerTry( function() use ( $app, $alice, $P, &$C, $n ) { return $app->undo( $alice, $P, $C, array( 'index' => $n - 1 ) ); } );
    eq( array( $n, $u['class'], $ruleNames( 'OBJ' ) === $objBefore, $where( 'address', 'h-1' ), $where( 'tag', 'tag-obj' ) ), array( 8, 'ok', TRUE, array( 'ngfw-shared' ), array( 'ngfw-shared' ) ),
        'SCM: undo of the last change ( the rule copy ), the changes before it stay' );

    // save: a new version; loaded again ( a new worker ) the objects are where they were moved to
    $s = viewerTry( function() use ( $app, $alice, $P, &$C ) { return $app->save( $alice, $P, $C ); } );
    $saved = $s['result']['cid'] ?? null;
    $pb = viewerTry( function() use ( $app, $alice, $P, $saved ) { return $app->playbook( $alice, $P, $saved, 'version' ); } );
    $steps = array_column( (array)( $pb['result']['command'] ?? array() ), 'actions' );
    eq( array( $s['class'], is_string( $saved ) && $saved !== $C, $pb['class'], in_array( 'actions=move:ngfw-shared', $steps, TRUE ), in_array( 'actions=copy:OBJ', $steps, TRUE ), in_array( 'actions=name-rename:r-renamed', $steps, TRUE ) ),
        array( 'ok', TRUE, 'ok', TRUE, FALSE, TRUE ), 'SCM: save as a new version, its change list as playbook ( the undone copy not in it )' );
    $app->discard( $alice, $P, $saved );
    $C = $saved;
    $l2 = viewerTry( function() use ( $app, $alice, $P, &$C ) { return $app->locations( $alice, $P, $C ); } );
    eq( array( $l2['class'], count( $l2['result']['locations'] ?? array() ) === count( $l['locations'] ), $where( 'address', 'h-1' ), $where( 'address', 'ag-1' ),
        $where( 'address', 'h-rules' ), $where( 'tag', 'tag-obj' ), $where( 'address', 'n-1' ), $where( 'rule', 'r-renamed', array( 'ruletype' => 'security' ) ) ),
        array( 'ok', TRUE, array( 'ngfw-shared' ), array( 'ngfw-shared' ), array( 'OBJ' ), array( 'ngfw-shared' ), array( 'ngfw-shared' ), array( 'RULES' ) ),
        'SCM: the saved version loaded again - same folders, the objects in the folders they were moved to' );
    // the original version is unchanged
    $C = $first['scm'];
    eq( array( $where( 'address', 'h-1' ), $where( 'tag', 'tag-obj' ) ), array( array( 'OBJ' ), array( 'OBJ' ) ), 'SCM: the version the changes started from is unchanged' );
}

//
// 2. reads: every type at every location
//
if( in_array( 'reads', $parts, TRUE ) )
{
    print "\n***** 2. READS: EVERY TYPE AT EVERY LOCATION ( " . implode( ', ', $platforms ) . " ) *****\n";
    $metaTypes = $app->meta()['types'];
    $types = array_keys( $metaTypes );
    if( $onlyTypes !== null )
        $types = array_values( array_intersect( $types, $onlyTypes ) );
    $extra = array( 'rule' => array( 'ruletype' => 'any' ), 'securityprofile' => array( 'securityprofiletype' => 'any' ), 'device' => array( 'devicetype' => 'any' ) );
    foreach( $platforms as $pl )
    {
        $P = $project[$pl];
        $C = $first[$pl];
        $l = $app->locations( $alice, $P, $C );
        $locations = array( 'any' => array() );
        foreach( $l['locations'] as $x )
        {
            $locations[$x['name']] = array();
            if( $pl !== 'firewall' )
                $locations[$x['name'] . ':effective'] = array();
        }
        foreach( (array)( $l['templates'] ?? array() ) as $t )
            $locations['any / template ' . $t['name']] = array( 'template' => $t['name'], 'location' => 'any' );
        foreach( $types as $type )
        {
            $detailsDone = 0;
            foreach( $locations as $loc => $q )
            {
                $in = $q + array( 'type' => $type, 'location' => $loc ) + ( $extra[$type] ?? array() );
                $r = viewerTry( function() use ( $app, $alice, $P, $C, $in ) { return $app->objects( $alice, $P, $C, $in ); } );
                $record( 'reads', "{$pl} | {$type} @ {$loc}", $r );
                // the object window, references and candidates of the first objects of a location ( not "any" )
                if( $r['class'] !== 'ok' || $loc === 'any' || strpos( $loc, ':' ) !== FALSE || $detailsDone >= 3 )
                    continue;
                foreach( array_slice( (array)( $r['result']['rows'] ?? array() ), 0, 2 ) as $row )
                {
                    if( !is_string( $row['name'] ?? null ) || !is_string( $row['location'] ?? null ) || $row['location'] === 'predefined' || preg_match( '/[()]/', $row['name'] ) )
                        continue;
                    $detailsDone++;
                    $one = array( 'type' => $type, 'location' => $row['location'], 'name' => $row['name'] ) + ( isset( $row['template'] ) && $row['template'] !== '' ? array( 'template' => $row['template'] ) : array() )
                        + ( $extra[$type] ?? array() );
                    // references: only for a type the page offers them for
                    foreach( array( 'window' => 'objectGet' ) + ( !empty( $metaTypes[$type]['references'] ) ? array( 'references' => 'references' ) : array() ) as $what => $method )
                        $record( 'reads', "{$pl} | {$type} @ {$row['location']} / {$row['name']} - {$what}",
                            viewerTry( function() use ( $app, $alice, $P, $C, $one, $method ) { return $app->$method( $alice, $P, $C, $one ); } ) );
                    foreach( array( 'address', 'service', 'tag' ) as $kind )
                        $record( 'reads', "{$pl} | {$type} @ {$row['location']} / {$row['name']} - candidates {$kind}",
                            viewerTry( function() use ( $app, $alice, $P, $C, $one, $kind ) { return $app->candidates( $alice, $P, $C, $one + array( 'kind' => $kind ) ); } ) );
                }
            }
        }
        $app->discard( $alice, $P, $C );
    }
}

//
// 3. changes: every action the viewer offers, one after the other on the configuration in memory
//
if( in_array( 'changes', $parts, TRUE ) )
{
    print "\n***** 3. CHANGES: EVERY ACTION OF THE VIEWER ( " . implode( ', ', $platforms ) . " ) *****\n";
    $meta = $app->meta()['types'];
    $extra = array( 'rule' => array( 'ruletype' => 'any' ), 'securityprofile' => array( 'securityprofiletype' => 'any' ), 'device' => array( 'devicetype' => 'any' ) );
    // the actions the viewer offers, the argument values as tests/test_actions_platforms.php ( from the definition of
    // the argument: default, choices, type )
    $defs = array();
    foreach( (array)json_decode( (string)file_get_contents( $repo . '/utils/lib/util_action_filter.json' ), TRUE ) as $type => $util )
        foreach( (array)( $util['action'] ?? array() ) as $name => $a )
            $defs[$type][strtolower( (string)$name )] = (array)( $a['args'] ?? array() );
    // actions that need a device ( API ) - the same as tests/test_actions_platforms.php skips
    $skipped = array( 'rule' => array( 'display-app-seen' => TRUE, 'display-app-id-change' => TRUE ) );
    $calls = array();
    foreach( $meta as $type => $m )
    {
        if( $onlyTypes !== null && !in_array( $type, $onlyTypes, TRUE ) )
            continue;
        foreach( $m['actions'] as $name => $args )
        {
            $values = array();
            foreach( $args as $a )
            {
                $def = (array)( $defs[$type][strtolower( (string)$name )][$a['name']] ?? array() );
                $default = $def['default'] ?? '*nodefault*';
                $v = $default !== '*nodefault*' && $default !== null ? ( is_bool( $default ) ? ( $default ? 'true' : 'false' ) : (string)$default )
                    : platformTestArgValue( $a['name'], $def );
                if( $v === null )
                    continue 2;
                // "/" separates actions - a "/" in a value is written "//" ( as on the command line )
                $values[] = str_replace( '/', '//', $v );
            }
            if( isset( $skipped[$type][$name] ) )
                continue;
            $calls[$type][] = $name . ( count( $values ) > 0 ? ':' . implode( ',', $values ) : '' );
        }
    }
    foreach( $platforms as $pl )
    {
        $P = $project[$pl];
        foreach( $calls as $type => $list )
        {
            // the version opened fresh for each type
            $C = $first[$pl];
            $app->discard( $alice, $P, $C );
            $made = 0;
            foreach( $list as $call )
            {
                $call = str_replace( '%LOCATION%', $configs[$pl]['location'], $call );
                $in = array( 'type' => $type, 'location' => 'any', 'actions' => $call ) + ( $extra[$type] ?? array() );
                $r = viewerTry( function() use ( $app, $alice, $P, $C, $in ) { return $app->change( $alice, $P, $C, $in ); } );
                $record( 'changes', "{$pl} | {$type} / {$call}", $r );
                if( $r['class'] === 'ok' )
                    $made++;
            }
            // the changes of the type saved as a version, that version loaded again
            $st = viewerTry( function() use ( $app, $alice, $P, $C ) { return $app->status( $alice, $P, $C ); } );
            if( $made === 0 || empty( $st['result']['dirty'] ) )
                continue;
            $s = viewerTry( function() use ( $app, $alice, $P, $C ) { return $app->save( $alice, $P, $C ); } );
            $record( 'changes', "{$pl} | {$type}: save of the changes", $s );
            if( $s['class'] !== 'ok' || !is_string( $s['result']['cid'] ?? null ) )
                continue;
            $saved = $s['result']['cid'];
            $app->discard( $alice, $P, $saved );
            $record( 'changes', "{$pl} | {$type}: saved version loaded again",
                viewerTry( function() use ( $app, $alice, $P, $saved, $type, $extra ) {
                    $app->locations( $alice, $P, $saved );
                    return $app->objects( $alice, $P, $saved, array( 'type' => $type, 'location' => 'any' ) + ( $extra[$type] ?? array() ) );
                } ) );
            $app->discard( $alice, $P, $saved );
        }
    }
}

//
// summary
//
$count = array( 'ok' => 0, 'crash' => 0, 'refused' => 0 );
$groups = array( 'crash' => array(), 'refused' => array() );
foreach( $all as $r )
{
    $count[$r['class']]++;
    if( $r['class'] !== 'ok' )
        $groups[$r['class']][$r['message']][] = $r['title'];
}
if( count( $all ) > 0 )
{
    print "\n***** SUMMARY OF READS / CHANGES *****\n";
    printf( " - runs: %d, ok: %d, CRASH: %d, refused: %d\n", count( $all ), $count['ok'], $count['crash'], $count['refused'] );
    foreach( array( 'crash' => 'CRASH - PHP errors, grouped by cause', 'refused' => 'refused, grouped by message' ) as $class => $title )
    {
        if( count( $groups[$class] ) == 0 )
            continue;
        uasort( $groups[$class], function( $a, $b ) { return count( $b ) - count( $a ); } );
        print "\n - {$title}:\n";
        foreach( $groups[$class] as $message => $titles )
        {
            print "   [" . count( $titles ) . "] {$message}\n";
            foreach( array_slice( $titles, 0, $verbose || $class === 'crash' ? 1000 : 5 ) as $t )
                print "        {$t}\n";
            if( !$verbose && $class !== 'crash' && count( $titles ) > 5 )
                print "        … " . ( count( $titles ) - 5 ) . " more\n";
        }
    }
    foreach( $groups['crash'] as $message => $titles )
        $failed[] = 'CRASH [' . count( $titles ) . ']: ' . $message;
    if( $strict )
        foreach( $groups['refused'] as $message => $titles )
            $failed[] = 'refused [' . count( $titles ) . ']: ' . $message;
}

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    print "FAIL " . $f . "\n";
exit( count( $failed ) > 0 ? 1 : 0 );
