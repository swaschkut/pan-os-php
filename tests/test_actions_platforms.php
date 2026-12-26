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
 * Every action of every type - also the ones with arguments - against a synthetic configuration of each platform
 * ( SCM export, Panorama, firewall; the same objects and rules: tests/platform_test_configs.php ):
 *
 *   php pan-os-php.php type=<type> in=<config> out=/dev/null location=any actions=<action>[:<args>]
 *
 * tests/test_actions.php runs the actions without arguments against tests/input/panorama-8.0.xml only; the code
 * behind arguments ( move:<location>, tag-add:<tag>, addtogroup:<group>,<location>, … ) and the locations of SCM
 * ( folders, snippets, devices ) were not run before. An argument without default gets a value by its name
 * ( location: a location above the objects of the platform, tagName: a tag of the configuration, file names: a file in
 * the working folder, … ).
 *
 * Result per action and platform:
 *   ok        the CLI ends without error
 *   CRASH     a PHP error (Fatal / Uncaught / Warning / Deprecated / Notice, also one pan-os-php ends with "Died on
 *             user notice or warning") or the run was stopped (timeout) - the test fails; the list at the end is
 *             grouped by the PHP message (one cause, many actions)
 *   refused   the CLI ends with an error of pan-os-php (derr: "not supported", argument not valid, …) - listed grouped
 *             by message, not a failure (strict: a failure as well)
 * A type that does not load the configuration of a platform at all ( 'display' refused with "do not yet support this
 * UTIL type" ) is listed once and its actions are not run on that platform.
 *
 *   php tests/test_actions_platforms.php                         all platforms, all types
 *   php tests/test_actions_platforms.php platform=scm,firewall   only these platforms ( scm, panorama, firewall )
 *   php tests/test_actions_platforms.php type=address,rule       only these types
 *   php tests/test_actions_platforms.php action=move             only actions of this name
 *   php tests/test_actions_platforms.php verbose                 print the CLI output of every action (default: of CRASH only)
 *   php tests/test_actions_platforms.php strict                  refused counts as failure as well
 *   php tests/test_actions_platforms.php jobs=4 timeout=300
 *   php tests/test_actions_platforms.php keep                    keep the synthetic configurations (path is printed)
 */

set_include_path(dirname(__FILE__) . '/../' . PATH_SEPARATOR . get_include_path());
require_once dirname(__FILE__) . "/../lib/pan_php_framework.php";
require_once dirname(__FILE__) . "/cli_test_runner.php";
require_once dirname(__FILE__) . "/platform_test_configs.php";

PH::processCliArgs();

$onlyTypes = isset(PH::$args['type']) ? array_map('trim', explode(',', PH::$args['type'])) : null;
$onlyActions = isset(PH::$args['action']) ? array_map('strtolower', array_map('trim', explode(',', PH::$args['action']))) : null;
$verbose = isset(PH::$args['verbose']);
$strict = isset(PH::$args['strict']);
$jobs = isset(PH::$args['jobs']) ? max(1, (int)PH::$args['jobs']) : 4;
$timeout = isset(PH::$args['timeout']) ? max(1, (int)PH::$args['timeout']) : 300;

// actions that are not run, with the reason ( same reasons as tests/test_actions.php )
$skippedActions = array(
    '*' => array(),
    'address' => array(
        'value-set-reverse-dns' => 'asks a DNS server',
        'value-set-ip-for-fqdn' => 'asks a DNS server',
    ),
    'device' => array(
        'authkey-display-all' => 'needs a device ( API )',
        'authkey-display-default' => 'needs a device ( API )',
        'system-restart' => 'needs a device ( API )',
    ),
    'routing' => array(
        'display-route-table-fast' => 'needs a device ( API )',
    ),
    'rule' => array(
        'display-app-seen' => 'needs a device ( API )',
    ),
);

// argument values of actions for which the value by argument name ( platformTestArgValue() ) is refused before the
// action does anything: an object, a type, a file … that exists in the synthetic configurations.
// type => action => 'values' | array( 'args' => 'values' or platform => 'values' ( '*' = the others ), 'cli' => more CLI arguments )
$actionValues = array(
    'address' => array(
        // ( an object of a static group: the two actions refuse an object a dynamic group uses )
        'addobjectwhereused' => array( 'args' => 'h-all,false', 'cli' => 'filter=(name eq n-1)' ),
        'replacewithobject' => array( 'args' => 'h-all', 'cli' => 'filter=(name eq n-1)' ),
        'create-address' => 'h-new,192.0.2.77,ip-netmask,-',
        'create-address-from-file' => 'test-addresses.txt,false,false',
    ),
    'schedule' => array( 'replacewithobject' => 'sched-1' ),
    'service' => array(
        // ( one object: the other object is looked up from the location of each object )
        'addobjectwhereused' => array( 'args' => 'svc-udp', 'cli' => 'filter=(name eq svc-tcp)' ),
        'replacewithobject' => array( 'args' => 'svc-udp', 'cli' => 'filter=(name eq svc-tcp)' ),
        'create-service' => 'svc-new,tcp,8443,1024,---',
    ),
    'tag' => array( 'replace-with-object' => 'tag-all' ),
    'zone' => array( 'replacewithobject' => 'zone-2' ),
    'rule' => array(
        'src-remove-objects-matching-filter' => array( 'args' => 'subquery1', 'cli' => 'subquery1=(name eq h-1)' ),
        'dst-remove-objects-matching-filter' => array( 'args' => 'subquery1', 'cli' => 'subquery1=(name eq h-all)' ),
        'from-remove-objects-matching-filter' => array( 'args' => 'subquery1', 'cli' => 'subquery1=(name eq zone-9)' ),
        'to-remove-objects-matching-filter' => array( 'args' => 'subquery1', 'cli' => 'subquery1=(name eq zone-9)' ),
        'service-remove-objects-matching-filter' => array( 'args' => 'subquery1,false', 'cli' => 'subquery1=(name eq svc-udp)' ),
        'target-add-device' => '001234567890,*NULL*',
        'target-remove-device' => '001234567890,*NULL*',
        'action-set' => 'deny',
        'dnat-set' => 'static,h-all,8080',
        'snat-set' => 'dynamic-ip-and-port,h-all,-,no',
        // ( '$$' stands for '/' in an interface name: '/' separates the actions of the CLI )
        'snat-set-interface' => array( 'args' => array( 'firewall' => 'ethernet1$$1', '*' => 'scm-test' ) ),
        'src-add-from-file' => 'test-members.txt',
        'dst-add-from-file' => 'test-members.txt',
        'dst-remove-force-any' => 'ag-1',
        'user-replace-from-file' => 'test-users.txt',
        'qosmarking-set' => 'ip-dscp,af11',
        'ruletype-change' => 'intrazone',
        'from-calculate-zones' => array( 'args' => array( 'panorama' => 'append,*autodetermine*,TPL,*autodetermine*', '*' => 'append,*autodetermine*,*notPanorama*,*autodetermine*' ) ),
        'to-calculate-zones' => array( 'args' => array( 'panorama' => 'append,*autodetermine*,TPL,*autodetermine*', '*' => 'append,*autodetermine*,*notPanorama*,*autodetermine*' ) ),
        'src-calculate-by-zones' => array( 'args' => array( 'panorama' => 'append,*autodetermine*,TPL,*autodetermine*', '*' => 'append,*autodetermine*,*notPanorama*,*autodetermine*' ) ),
        'dst-calculate-by-zones' => array( 'args' => array( 'panorama' => 'append,*autodetermine*,TPL,*autodetermine*', '*' => 'append,*autodetermine*,*notPanorama*,*autodetermine*' ) ),
    ),
    'securityprofile' => array(
        'url.credential-enforcement.log-severity' => 'high',
        'url.credential-enforcement.mode' => 'ip-user',
        'custom-url-category-add-member' => 'a.example.com,*none*',
        'custom-url-category-remove-member' => 'www.example.com,*none*',
        // the default '/' cannot be written as an argument: '/' separates the actions of the CLI
        'custom-url-category-add-ending-token' => '',
        'custom-url-category-remove-ending-token' => '',
    ),
    'device' => array(
        'find-zone-from-ip' => array( 'args' => array( 'firewall' => '10.0.0.5,*autodetermine*,*notPanorama*,*autodetermine*', '*' => '*noDefault*,*autodetermine*,*notPanorama*,*autodetermine*' ) ),
    ),
);
// the files these values name, written into the folder the CLI runs in
$actionFiles = array(
    'test-addresses.txt' => "h-file-1,192.0.2.81\nh-file-2,192.0.2.82\n",
    'test-members.txt' => "h-all\n",
    'test-users.txt' => "example\\olduser,example\\newuser\n",
);

//
// the synthetic configurations
//
$base = sys_get_temp_dir() . '/pan-os-php-test-actions-platforms-' . getmypid();
if( !mkdir($base, 0700, TRUE) )
    derr("cannot create " . $base);
if( !isset(PH::$args['keep']) )
    register_shutdown_function(function() use ($base) { cliTestRemoveFolder($base); });
$configs = platformTestConfigs($base);
if( isset(PH::$args['platform']) )
{
    $only = array_map('trim', explode(',', PH::$args['platform']));
    foreach( $only as $p )
        if( !isset($configs[$p]) )
            derr("platform '{$p}' unknown - supported: " . implode(',', array_keys($configs)), null, FALSE);
    $configs = array_intersect_key($configs, array_flip($only));
}

//
// the actions with their argument values ( %LOCATION% per platform )
//
$json = json_decode((string)file_get_contents(dirname(__FILE__) . "/../utils/lib/util_action_filter.json"), TRUE);
if( $json === null )
    derr("utils/lib/util_action_filter.json is not valid JSON", null, FALSE);

$calls = array();
$skipped = array();
$noValue = array();
$total = 0;
foreach( $json as $type => $util )
{
    if( !isset($util['action']) || !is_array($util['action']) || count($util['action']) == 0 )
        continue;
    if( $onlyTypes !== null && !in_array($type, $onlyTypes, TRUE) )
        continue;
    foreach( $util['action'] as $actionName => $action )
    {
        if( $onlyActions !== null && !in_array(strtolower($actionName), $onlyActions, TRUE) )
            continue;
        $total++;
        $reason = $skippedActions[$type][$actionName] ?? $skippedActions['*'][$actionName] ?? ( strpos($actionName, '-FastAPI') !== FALSE ? 'needs a device ( API )' : null );
        if( $reason !== null )
        {
            $skipped[] = "{$type} / {$actionName}: {$reason}";
            continue;
        }
        $call = $actionName;
        if( isset($action['args']) && is_array($action['args']) && count($action['args']) > 0 )
        {
            $values = array();
            foreach( $action['args'] as $argName => $def )
            {
                $default = $def['default'] ?? '*nodefault*';
                if( $default !== '*nodefault*' && $default !== null )
                    $values[] = is_bool($default) ? ( $default ? 'true' : 'false' ) : (string)$default;
                else
                {
                    $v = platformTestArgValue((string)$argName, (array)$def);
                    if( $v === null )
                    {
                        $noValue[] = "{$type} / {$actionName}";
                        continue 2;
                    }
                    $values[] = $v;
                }
            }
            $call .= ':' . implode(',', $values);
        }
        $more = '';
        if( isset($actionValues[$type][$actionName]) )
        {
            $over = $actionValues[$type][$actionName];
            $call = array('name' => $actionName, 'args' => is_array($over) ? $over['args'] : $over);
            $more = is_array($over) ? ( $over['cli'] ?? '' ) : '';
        }
        $calls[$type][] = array('call' => $call, 'cli' => $more);
    }
}

$cliOf = function( $platform, $type, $action, $more = '' ) use ( $configs ) {
    $cli = escapeshellarg(PHP_BINARY) . " " . escapeshellarg(dirname(__FILE__) . "/../utils/pan-os-php.php") . " type=" . escapeshellarg($type)
        . " " . escapeshellarg("in=" . $configs[$platform]['in']) . " out=/dev/null location=any " . escapeshellarg("actions=" . $action);
    if( $type == 'rule' )
        $cli .= " ruletype=any";
    if( $more !== '' )
        $cli .= " " . escapeshellarg($more);
    return $cli . ' shadow-ignoreinvalidaddressobjects 2>&1';
};

//
// run: per platform and type first 'display' ( does the type load the configuration at all? ), then the rest
//
$workDir = $base . '/work';
mkdir($workDir, 0700, TRUE);
foreach( $actionFiles as $fileName => $fileText )
    file_put_contents($workDir . '/' . $fileName, $fileText);
PH::print_stdout("\n***** ACTIONS AGAINST SYNTHETIC CONFIGURATIONS: " . implode(', ', array_keys($configs)) . " *****\n");

$byKey = array();
foreach( $configs as $platform => $config )
    foreach( $calls as $type => $list )
    {
        $location = $config['location'];
        $entries = array();
        foreach( $list as $item )
        {
            $call = $item['call'];
            if( is_array($call) )
            {
                $argText = is_array($call['args']) ? ( $call['args'][$platform] ?? $call['args']['*'] ) : $call['args'];
                $call = $call['name'] . ( $argText !== '' ? ':' . $argText : '' );
            }
            $call = str_replace('%LOCATION%', $location, $call);
            $entries[] = array('title' => "{$platform} | {$type} / {$call}", 'cli' => $cliOf($platform, $type, $call, $item['cli']), 'first' => $call === 'display');
        }
        // 'display' first ( an action with argument values of this test may be refused for its values, not for the
        // configuration )
        usort($entries, function( $a, $b ) { return (int)$b['first'] - (int)$a['first']; });
        $byKey[$platform . '|' . $type] = $entries;
    }

$all = array();
$notLoaded = array();
$probe = array();
foreach( $byKey as $key => $entries )
    $probe[$key] = $entries[0];
$probeResult = platformTestRun(array_values($probe), $jobs, $timeout, $workDir);
$rest = array();
$i = 0;
foreach( $byKey as $key => $entries )
{
    $r = $probeResult[$i++];
    $all[] = array('title' => $entries[0]['title'], 'cli' => $entries[0]['cli']) + $r;
    if( $r['class'] === 'refused' && strpos($r['message'], 'do not yet support this UTIL type') !== FALSE )
    {
        $notLoaded[$key] = $r['message'];
        continue;
    }
    foreach( array_slice($entries, 1) as $entry )
        $rest[] = $entry;
}
foreach( platformTestRun($rest, $jobs, $timeout, $workDir) as $k => $r )
    $all[] = array('title' => $rest[$k]['title'], 'cli' => $rest[$k]['cli']) + $r;

$exit = platformTestReport($all, $verbose, $strict, array(
    " - actions: {$total} per platform, platforms: " . implode(', ', array_keys($configs)) . ", runs: " . count($all),
    " - not run: " . count($skipped) . " ( reason listed ), " . count($noValue) . " ( no value for an argument ), types that do not load a platform: " . count($notLoaded),
), $notLoaded);
if( isset(PH::$args['keep']) )
    PH::print_stdout("\n - synthetic configurations kept: {$base}");
exit( $exit );
