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
 * Every filter with a CI example against a synthetic configuration of each platform ( SCM export, Panorama, firewall;
 * the same objects and rules: tests/platform_test_configs.php ):
 *
 *   php pan-os-php.php type=<type> in=<config> out=/dev/null location=any actions=display 'filter=<example>'
 *
 * tests/test_filters.php runs the examples against the configuration each example names ( Panorama / firewall files of
 * tests/input ); the filters on SCM locations ( folders, snippets, devices: location filters, references, … ) were
 * not run before. In the example a location name of tests/input is not one of these configurations - the filter
 * then finds nothing or is refused, both fine: only PHP errors count.
 *
 * Result per filter and platform: ok / CRASH ( PHP error - the test fails ) / refused ( error of pan-os-php - listed )
 * as tests/test_actions_platforms.php; a type that does not load a platform is listed once.
 *
 *   php tests/test_filters_platforms.php                         all platforms, all types
 *   php tests/test_filters_platforms.php platform=scm            only these platforms ( scm, panorama, firewall )
 *   php tests/test_filters_platforms.php type=address,rule       only these types
 *   php tests/test_filters_platforms.php verbose / strict / jobs=4 / timeout=300 / keep
 */

set_include_path(dirname(__FILE__) . '/../' . PATH_SEPARATOR . get_include_path());
require_once dirname(__FILE__) . "/../lib/pan_php_framework.php";
require_once dirname(__FILE__) . "/cli_test_runner.php";
require_once dirname(__FILE__) . "/platform_test_configs.php";

PH::processCliArgs();

$onlyTypes = isset(PH::$args['type']) ? array_map('trim', explode(',', PH::$args['type'])) : null;
$verbose = isset(PH::$args['verbose']);
$strict = isset(PH::$args['strict']);
$jobs = isset(PH::$args['jobs']) ? max(1, (int)PH::$args['jobs']) : 4;
$timeout = isset(PH::$args['timeout']) ? max(1, (int)PH::$args['timeout']) : 300;

// filter type => type of the CLI, where the names differ ( as tests/test_filters.php )
$cliTypeOf = array(
    'app' => 'application',
);

$base = sys_get_temp_dir() . '/pan-os-php-test-filters-platforms-' . getmypid();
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

// the filters with a CI example, and the operators without one ( an example is made )
$filters = array();
$total = 0;
$generated = 0;
foreach( RQuery::$defaultFilters as $type => $filtersByField )
{
    if( $onlyTypes !== null && !in_array($type, $onlyTypes, TRUE) )
        continue;
    foreach( $filtersByField as $fieldName => $filtersByOperator )
    {
        if( !isset($filtersByOperator['operators']) || !is_array($filtersByOperator['operators']) )
            continue;
        foreach( $filtersByOperator['operators'] as $operator => $filter )
        {
            if( !isset($filter['ci']) )
            {
                // no example: one is made here, so that the operator runs at all ( a value that fits no object is
                // fine - only PHP errors count ). '>,<,=,!' without example is left out.
                if( $operator == '>,<,=,!' )
                    continue;
                $total++;
                $generated++;
                if( empty($filter['arg']) )
                    $filters[$type][] = "({$fieldName} {$operator})";
                elseif( strpos($operator, 'from.query') !== FALSE )
                    $filters[$type][] = "({$fieldName} {$operator} subquery1)";
                elseif( strpos($operator, 'file') !== FALSE )
                    $filters[$type][] = "({$fieldName} {$operator} " . ( preg_match('/included|ip4|ip6/', $operator) ? 'test-filter-ips.txt' : 'test-filter-names.txt' ) . ")";
                elseif( strpos($operator, 'included.in.list') !== FALSE )
                    $filters[$type][] = "({$fieldName} {$operator} 192.0.2.0/24)";
                elseif( strpos($operator, 'regex') !== FALSE )
                    $filters[$type][] = "({$fieldName} {$operator} /test/)";
                else
                    $filters[$type][] = "({$fieldName} {$operator} " . ( preg_match('/count|\.size|days|timeout|port\.count|length/', $fieldName . ' ' . $operator) ? '1' : 'scm-test' ) . ")";
                continue;
            }
            $total++;
            if( $operator == '>,<,=,!' )
                $operator = '<';
            $filters[$type][] = str_replace('%PROP%', "{$fieldName} {$operator}", $filter['ci']['fString']);
        }
    }
}

$cliOf = function( $platform, $type, $filterString ) use ( $configs, $cliTypeOf ) {
    $cliType = $cliTypeOf[$type] ?? $type;
    $cli = escapeshellarg(PHP_BINARY) . " " . escapeshellarg(dirname(__FILE__) . "/../utils/pan-os-php.php") . " type=" . escapeshellarg($cliType)
        . " " . escapeshellarg("in=" . $configs[$platform]['in']) . " out=/dev/null location=any actions=display";
    if( $filterString !== null )
        $cli .= " " . escapeshellarg("filter=" . $filterString);
    // the nested query of the '….from.query subquery1' examples made by this test
    if( $filterString !== null && strpos($filterString, 'from.query subquery1') !== FALSE )
        $cli .= " " . escapeshellarg("subquery1=(name regex /-1$/)");
    if( $type == 'rule' )
        $cli .= " ruletype=any";
    return $cli . ' shadow-ignoreinvalidaddressobjects 2>&1';
};

$workDir = $base . '/work';
mkdir($workDir, 0700, TRUE);
file_put_contents($workDir . '/test-filter-names.txt', "h-1\nsvc-tcp\ntag-obj\nr-pre-1\n");
file_put_contents($workDir . '/test-filter-ips.txt', "192.0.2.0/24\n198.51.100.0/24\n");
PH::print_stdout("\n***** FILTERS AGAINST SYNTHETIC CONFIGURATIONS: " . implode(', ', array_keys($configs)) . " *****\n");

// per platform and type first a run without filter: does the type load the configuration at all?
$probe = array();
foreach( $configs as $platform => $config )
    foreach( $filters as $type => $list )
        $probe[$platform . '|' . $type] = array('title' => "{$platform} | {$type} / ( no filter )", 'cli' => $cliOf($platform, $type, null));
$all = array();
$notLoaded = array();
$rest = array();
$i = 0;
$probeResult = platformTestRun(array_values($probe), $jobs, $timeout, $workDir);
foreach( $probe as $key => $entry )
{
    $r = $probeResult[$i++];
    $all[] = $entry + $r;
    list( $platform, $type ) = explode('|', $key);
    if( $r['class'] === 'refused' && strpos($r['message'], 'do not yet support this UTIL type') !== FALSE )
    {
        $notLoaded[$key] = $r['message'];
        continue;
    }
    foreach( $filters[$type] as $filterString )
    {
        // a location filter of an example names a location of tests/input: the location of this configuration instead
        // ( so the location filters run on SCM folders, Panorama device groups, the vsys ); a regex stays as it is
        if( preg_match('/^\(\s*location\s+\S+\s+[^\/\s]/', $filterString) )
            $filterString = preg_replace('/^(\(\s*location\s+\S+\s+)\S+(\s*\))$/', '${1}' . $configs[$platform]['location'] . '${2}', $filterString);
        $rest[] = array('title' => "{$platform} | {$type} / {$filterString}", 'cli' => $cliOf($platform, $type, $filterString));
    }
}
foreach( platformTestRun($rest, $jobs, $timeout, $workDir) as $k => $r )
    $all[] = $rest[$k] + $r;

$exit = platformTestReport($all, $verbose, $strict, array(
    " - filters: {$total} per platform ( " . ( $total - $generated ) . " with a CI example, {$generated} with an example made by this test ), platforms: " . implode(', ', array_keys($configs)) . ", runs: " . count($all),
    " - types that do not load a platform: " . count($notLoaded),
), $notLoaded);
if( isset(PH::$args['keep']) )
    PH::print_stdout("\n - synthetic configurations kept: {$base}");
exit( $exit );
