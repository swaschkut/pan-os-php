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
        $calls[$type][] = $call;
    }
}

$cliOf = function( $platform, $type, $action ) use ( $configs ) {
    $cli = escapeshellarg(PHP_BINARY) . " " . escapeshellarg(dirname(__FILE__) . "/../utils/pan-os-php.php") . " type=" . escapeshellarg($type)
        . " " . escapeshellarg("in=" . $configs[$platform]['in']) . " out=/dev/null location=any " . escapeshellarg("actions=" . $action);
    if( $type == 'rule' )
        $cli .= " ruletype=any";
    return $cli . ' shadow-ignoreinvalidaddressobjects 2>&1';
};

//
// run: per platform and type first 'display' ( does the type load the configuration at all? ), then the rest
//
$workDir = $base . '/work';
mkdir($workDir, 0700, TRUE);
PH::print_stdout("\n***** ACTIONS AGAINST SYNTHETIC CONFIGURATIONS: " . implode(', ', array_keys($configs)) . " *****\n");

$byKey = array();
foreach( $configs as $platform => $config )
    foreach( $calls as $type => $list )
    {
        $location = $config['location'];
        $entries = array();
        foreach( $list as $call )
        {
            $call = str_replace('%LOCATION%', $location, $call);
            $entries[] = array('title' => "{$platform} | {$type} / {$call}", 'cli' => $cliOf($platform, $type, $call), 'first' => $call === 'display');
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
