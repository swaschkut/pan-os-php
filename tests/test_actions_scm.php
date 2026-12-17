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
 * Every action of every type against an SCM configuration (BuckbeakConf) - finds the code that only knows Panorama /
 * firewall locations (e.g. "Call to undefined method Container::childDeviceGroups()" when an object is moved in a
 * configuration from an SCM import):
 *
 *   php pan-os-php.php type=<type> in=scm-export://<synthetic export> out=/dev/null location=any actions=<action>[:<args>]
 *
 * The configuration is synthetic (written by this test, scm_pa_export.php layout): folders All > ngfw-shared > OBJ >
 * RULES, Prisma Access, a snippet attached to All; tags, addresses (ip / range / fqdn / duplicate), address groups
 * (static / nested / dynamic), services, service groups, schedule, EDL, application group / filter, log forwarding
 * profile, profile group, URL category, security rules (pre / post, in two folders), decryption rule, NAT rule.
 *
 * Actions with arguments run as well: an argument without default gets a value by its name (location: a parent
 * folder, tagName: a tag of the configuration, file names: a file in the working folder, …).
 *
 * Result per action:
 *   ok        the CLI ends without error
 *   CRASH     a PHP error (Fatal / Uncaught / Warning / Deprecated / Notice, also one pan-os-php ends with "Died on
 *             user notice or warning") or the run was stopped (timeout) -
 *             the test fails; the list at the end is grouped by the PHP message (one cause, many actions)
 *   refused   the CLI ends with an error of pan-os-php (derr: "not supported on SCM", argument not valid, …) - listed
 *             grouped by message, not a failure (strict: a failure as well)
 * A type whose first action cannot load the SCM configuration at all is listed once and its actions are not run.
 *
 *   php tests/test_actions_scm.php                     all types
 *   php tests/test_actions_scm.php type=address,rule   only these types
 *   php tests/test_actions_scm.php action=move         only actions of this name
 *   php tests/test_actions_scm.php verbose             print the CLI output of every action (default: of CRASH only)
 *   php tests/test_actions_scm.php strict              refused counts as failure as well
 *   php tests/test_actions_scm.php jobs=4 timeout=300
 *   php tests/test_actions_scm.php keep                keep the synthetic export (path is printed)
 */

set_include_path(dirname(__FILE__) . '/../' . PATH_SEPARATOR . get_include_path());
require_once dirname(__FILE__) . "/../lib/pan_php_framework.php";
require_once dirname(__FILE__) . "/cli_test_runner.php";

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
// the synthetic SCM export
//
$base = sys_get_temp_dir() . '/pan-os-php-test-actions-scm-' . getmypid();
$exp = $base . '/1234567890/20261217-000000';
if( !isset(PH::$args['keep']) )
    register_shutdown_function(function() use ($base) { cliTestRemoveFolder($base); });
scmTestWriteExport($exp);

function scmTestWriteExport(string $exp): void
{
    $w = function( $file, $data ) use ( $exp ) {
        $p = $exp . '/' . $file;
        if( !is_dir(dirname($p)) )
            mkdir(dirname($p), 0700, TRUE);
        file_put_contents($p, json_encode($data, JSON_PRETTY_PRINT));
    };
    $id = 0;
    $o = function( array $a ) use ( &$id ) { $a['id'] = 'id-' . (++$id); return $a; };
    $folder = function( $c, $file, $data ) use ( $w ) { $w('config/folders/' . $c . '/' . $file . '.json', array('container' => $c, 'data' => $data)); };
    $snippet = function( $c, $file, $data ) use ( $w ) { $w('config/snippets/' . $c . '/' . $file . '.json', array('container' => $c, 'data' => $data)); };

    $w('manifest.json', array('tsg_id' => '1234567890', 'areas' => array('config')));
    $w('config/01_folders.json', array('data' => array(
        array('id' => 'f-all', 'name' => 'All', 'parent' => '', 'type' => 'container', 'snippets' => array('snip-obj')),
        array('id' => 'f-ngfw', 'name' => 'ngfw-shared', 'parent' => 'All', 'type' => 'container'),
        array('id' => 'f-obj', 'name' => 'OBJ', 'parent' => 'ngfw-shared', 'type' => 'container'),
        array('id' => 'f-rules', 'name' => 'RULES', 'parent' => 'OBJ', 'type' => 'container'),
        array('id' => 'f-pa', 'name' => 'Prisma Access', 'parent' => 'All', 'type' => 'container'),
    )));
    $w('config/02_snippets.json', array('data' => array(array('id' => 's-obj', 'name' => 'snip-obj'))));
    $w('config/03_devices.json', array('data' => array()));

    $folder('All', '10_tags', array($o(array('name' => 'tag-all', 'folder' => 'All', 'color' => 'Red'))));
    $folder('OBJ', '10_tags', array($o(array('name' => 'tag-obj', 'folder' => 'OBJ'))));
    $folder('All', '20_addresses', array($o(array('name' => 'h-all', 'folder' => 'All', 'ip_netmask' => '192.0.2.1/32'))));
    $folder('OBJ', '20_addresses', array(
        $o(array('name' => 'h-1', 'folder' => 'OBJ', 'ip_netmask' => '192.0.2.10/32', 'tag' => array('tag-obj'))),
        $o(array('name' => 'n-1', 'folder' => 'OBJ', 'ip_netmask' => '198.51.100.0/24', 'description' => 'a network')),
        $o(array('name' => 'r-1', 'folder' => 'OBJ', 'ip_range' => '203.0.113.1-203.0.113.9')),
        $o(array('name' => 'f-1', 'folder' => 'OBJ', 'fqdn' => 'www.example.com')),
        $o(array('name' => 'h-dup', 'folder' => 'OBJ', 'ip_netmask' => '192.0.2.10/32')),
    ));
    $folder('RULES', '20_addresses', array($o(array('name' => 'h-rules', 'folder' => 'RULES', 'ip_netmask' => '192.0.2.20/32'))));
    $folder('OBJ', '21_address-groups', array(
        $o(array('name' => 'ag-1', 'folder' => 'OBJ', 'static' => array('h-1', 'n-1'))),
        $o(array('name' => 'ag-nested', 'folder' => 'OBJ', 'static' => array('ag-1', 'r-1'))),
        $o(array('name' => 'ag-dyn', 'folder' => 'OBJ', 'dynamic' => array('filter' => "'tag-obj'"))),
    ));
    $snippet('snip-obj', '20_addresses', array($o(array('name' => 'h-snip', 'snippet' => 'snip-obj', 'ip_netmask' => '192.0.2.30/32'))));
    $folder('OBJ', '23_services', array(
        $o(array('name' => 'svc-tcp', 'folder' => 'OBJ', 'protocol' => array('tcp' => array('port' => '8080')))),
        $o(array('name' => 'svc-udp', 'folder' => 'OBJ', 'protocol' => array('udp' => array('port' => '53')))),
        $o(array('name' => 'svc-range', 'folder' => 'OBJ', 'protocol' => array('tcp' => array('port' => '1000-2000', 'source_port' => '1024')))),
    ));
    $folder('OBJ', '24_service-groups', array($o(array('name' => 'sg-1', 'folder' => 'OBJ', 'members' => array('svc-tcp', 'svc-udp')))));
    $folder('OBJ', '30_schedules', array($o(array('name' => 'sched-1', 'folder' => 'OBJ', 'schedule_type' => array('recurring' => array('daily' => array('08:00-17:00')))))));
    $folder('OBJ', '31_external-dynamic-lists', array($o(array('name' => 'edl-1', 'folder' => 'OBJ',
        'type' => array('ip' => array('url' => 'https://edl.example.com/list.txt', 'recurring' => array('hourly' => new stdClass())))))));
    $folder('OBJ', '35_application-groups', array($o(array('name' => 'appg-1', 'folder' => 'OBJ', 'members' => array('ssl', 'web-browsing')))));
    $folder('OBJ', '36_application-filters', array($o(array('name' => 'appf-1', 'folder' => 'OBJ', 'category' => array('networking')))));
    $folder('OBJ', '40_log-forwarding-profiles', array($o(array('name' => 'lfp-1', 'folder' => 'OBJ'))));
    $folder('OBJ', '50_profile-groups', array($o(array('name' => 'pg-1', 'folder' => 'OBJ'))));
    $folder('OBJ', '51_url-categories', array($o(array('name' => 'urlcat-1', 'folder' => 'OBJ', 'type' => 'URL List', 'list' => array('www.example.com')))));

    $rule = function( $n, $f, $src, $dst, $svc, $extra = array() ) use ( $o ) {
        return $o(array_merge(array('name' => $n, 'folder' => $f, 'from' => array('any'), 'to' => array('any'), 'source' => $src, 'destination' => $dst,
            'service' => $svc, 'application' => array('any'), 'category' => array('any'), 'source_user' => array('any'), 'action' => 'allow'), $extra));
    };
    $folder('RULES', '60_security-rules-pre', array(
        $rule('r-pre-1', 'RULES', array('h-1'), array('ag-1'), array('svc-tcp'), array('tag' => array('tag-obj'), 'log_setting' => 'lfp-1')),
        $rule('r-pre-2', 'RULES', array('any'), array('h-snip', 'h-all'), array('sg-1'), array('application' => array('ssl', 'web-browsing'))),
        $rule('r-pre-3', 'RULES', array('n-1'), array('f-1'), array('application-default'), array('disabled' => TRUE, 'action' => 'deny')),
    ));
    $folder('RULES', '60_security-rules-post', array($rule('r-post-1', 'RULES', array('any'), array('any'), array('any'), array('action' => 'deny'))));
    $folder('OBJ', '60_security-rules-pre', array($rule('r-obj-1', 'OBJ', array('h-1'), array('any'), array('svc-udp'))));
    $folder('RULES', '61_decryption-rules-pre', array($o(array('name' => 'd-1', 'folder' => 'RULES', 'from' => array('any'), 'to' => array('any'),
        'source' => array('any'), 'destination' => array('any'), 'service' => array('any'), 'category' => array('any'), 'source_user' => array('any'), 'action' => 'no-decrypt'))));
    $folder('RULES', '62_nat-rules-pre', array($o(array('name' => 'nat-1', 'folder' => 'RULES', 'from' => array('any'), 'to' => array('any'),
        'source' => array('h-1'), 'destination' => array('any'), 'service' => 'any'))));
}

/**
 * value of an action argument without default, by its name ( null: no value known - the action is not run )
 */
function scmTestArgValue(string $name, array $def)
{
    if( isset($def['choices']) && is_array($def['choices']) && count($def['choices']) > 0 )
        return (string)$def['choices'][0];
    if( ($def['type'] ?? '') === 'bool' )
        return 'false';
    $n = strtolower($name);
    if( in_array($n, array('location', 'targetlocation', 'dg_name', 'devicegroupname', 'newlocation', 'sublocation'), TRUE) )
        return 'ngfw-shared';
    if( strpos($n, 'file') !== FALSE )
        return 'scm-test-' . preg_replace('/[^a-z0-9]+/', '-', $n) . '.html';
    if( strpos($n, 'tag') !== FALSE )
        return 'tag-all';
    if( in_array($n, array('ip', 'address', 'source', 'destination', 'entry'), TRUE) )
        return '192.0.2.99';
    if( strpos($n, 'zone') !== FALSE )
        return 'zone-1';
    if( strpos($n, 'prof') !== FALSE )
        return 'pg-1';
    if( strpos($n, 'app') !== FALSE )
        return 'ssl';
    if( strpos($n, 'svc') !== FALSE || strpos($n, 'service') !== FALSE )
        return 'svc-tcp';
    if( strpos($n, 'timeout') !== FALSE || in_array($n, array('range', 'unit', 'value'), TRUE) )
        return '30';
    if( in_array($n, array('enable', 'disabled', 'yesorno'), TRUE) )
        return 'yes';
    if( in_array($n, array('prefix', 'suffix'), TRUE) )
        return 'p-';
    if( in_array($n, array('regex', 'search'), TRUE) )
        return '1';
    return 'scm-test';
}

//
// the queue
//
$json = json_decode((string)file_get_contents(dirname(__FILE__) . "/../utils/lib/util_action_filter.json"), TRUE);
if( $json === null )
    derr("utils/lib/util_action_filter.json is not valid JSON", null, FALSE);

$cliOf = function( $type, $action ) use ( $exp ) {
    $cli = escapeshellarg(PHP_BINARY) . " " . escapeshellarg(dirname(__FILE__) . "/../utils/pan-os-php.php") . " type=" . escapeshellarg($type)
        . " " . escapeshellarg("in=scm-export://" . $exp) . " out=/dev/null location=any " . escapeshellarg("actions=" . $action);
    if( $type == 'rule' )
        $cli .= " ruletype=any";
    return $cli . ' shadow-ignoreinvalidaddressobjects 2>&1';
};

$byType = array();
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
            $missing = FALSE;
            foreach( $action['args'] as $argName => $def )
            {
                $default = $def['default'] ?? '*nodefault*';
                if( $default !== '*nodefault*' && $default !== null )
                    $values[] = is_bool($default) ? ( $default ? 'true' : 'false' ) : (string)$default;
                else
                {
                    $v = scmTestArgValue((string)$argName, (array)$def);
                    if( $v === null )
                    {
                        $missing = TRUE;
                        break;
                    }
                    $values[] = $v;
                }
            }
            if( $missing )
            {
                $noValue[] = "{$type} / {$actionName}";
                continue;
            }
            $call .= ':' . implode(',', $values);
        }
        $byType[$type][] = array('title' => "{$type} / {$call}", 'cli' => $cliOf($type, $call));
    }
}

/**
 * runs the queue ( parallel ), result per entry: array( 'class' => ok|crash|refused, 'message' => first error line, 'output' => lines )
 */
function scmTestRun(array $queue, int $jobs, int $timeout, string $workDir): array
{
    $queue = array_values($queue);
    $running = array();
    $results = array();
    $next = 0;
    while( $next < count($queue) || count($running) > 0 )
    {
        while( count($running) < $jobs && $next < count($queue) )
        {
            $tmp = tempnam(sys_get_temp_dir(), 'pan-os-php-scm-test-');
            $pipes = array();
            $process = proc_open('exec ' . $queue[$next]['cli'], array(0 => array('file', '/dev/null', 'r'), 1 => array('file', $tmp, 'w'), 2 => array('file', $tmp, 'a')), $pipes, $workDir);
            if( $process === FALSE )
                derr("cannot start: " . $queue[$next]['cli']);
            $running[$next] = array('process' => $process, 'file' => $tmp, 'start' => time());
            $next++;
        }
        foreach( $running as $index => $run )
        {
            $status = proc_get_status($run['process']);
            $timedOut = FALSE;
            if( $status['running'] )
            {
                if( time() - $run['start'] <= $timeout )
                    continue;
                proc_terminate($run['process'], 9);
                $timedOut = TRUE;
            }
            proc_close($run['process']);
            $output = explode("\n", rtrim((string)file_get_contents($run['file'])));
            unlink($run['file']);
            unset($running[$index]);
            $results[$index] = scmTestClassify($timedOut ? 'timeout' : $status['exitcode'], $output, $timeout) + array('output' => $output);
        }
        if( count($running) > 0 )
            usleep(20000);
    }
    ksort($results);
    return $results;
}

/** ok / crash / refused and the message that names the cause ( paths and line numbers of the run removed ) */
function scmTestClassify($exit, array $output, int $timeout): array
{
    if( $exit === 'timeout' )
        return array('class' => 'crash', 'message' => "stopped after {$timeout} seconds");
    foreach( $output as $line )
        if( preg_match('/^(?:PHP )?(Parse error|Fatal error|Warning|Deprecated|Notice): +(.*)$/', $line, $m) )
            return array('class' => 'crash', 'message' => $m[1] . ': ' . scmTestCleanMessage($m[2]));
    if( $exit === 0 )
        return array('class' => 'ok', 'message' => '');
    $message = 'exit code ' . $exit;
    foreach( $output as $i => $line )
        if( strpos($line, '** ERROR **') !== FALSE )
        {
            $text = trim(str_replace('** ERROR **', '', $line));
            if( $text === '' && isset($output[$i + 1]) )
                $text = trim($output[$i + 1]);
            $message = scmTestCleanMessage($text);
            break;
        }
    // a PHP notice / warning that pan-os-php turns into its own error ( "Died on user notice or warning" ): a PHP error
    // of the code - except a file of an argument that does not exist ( the values of this test )
    if( strpos($message, 'Died on user notice or warning') !== FALSE && strpos($message, 'Failed to open stream') === FALSE )
        return array('class' => 'crash', 'message' => $message);
    return array('class' => 'refused', 'message' => $message);
}

function scmTestCleanMessage(string $m): string
{
    $m = preg_replace('# in /\S+ on line \d+#', '', $m);
    $m = preg_replace('#/\S*/(lib|utils|tests)/#', '$1/', $m);
    $m = preg_replace('#(Stack trace:).*#', '', $m);
    $m = preg_replace('#^[*\s]+#', '', $m);
    return trim(mb_substr($m, 0, 220));
}

//
// run: per type first one action ( does the type load an SCM configuration at all? ), then the rest
//
$workDir = $base . '/work';
mkdir($workDir, 0700, TRUE);
PH::print_stdout("\n***** ACTIONS AGAINST AN SCM CONFIGURATION ( synthetic export: {$exp} ) *****\n");

$all = array();
$notLoaded = array();
$probe = array();
foreach( $byType as $type => $queue )
{
    // the probe: 'display' if the type has it ( an action with argument values of this test may be refused for its
    // values, not for the configuration ), it is not run again
    foreach( $queue as $k => $entry )
        if( $entry['title'] === $type . ' / display' )
        {
            $byType[$type] = array_merge(array($entry), array_values(array_diff_key($queue, array($k => 1))));
            break;
        }
    $probe[$type] = $byType[$type][0];
}
$probeResult = scmTestRun(array_values($probe), $jobs, $timeout, $workDir);
$i = 0;
$rest = array();
foreach( $byType as $type => $queue )
{
    $r = $probeResult[$i++];
    $all[] = array('title' => $queue[0]['title'], 'cli' => $queue[0]['cli']) + $r;
    if( $r['class'] === 'refused' && strpos($r['message'], 'do not yet support this UTIL type') !== FALSE )
    {
        $notLoaded[$type] = $r['message'];
        continue;
    }
    foreach( array_slice($byType[$type], 1) as $entry )
        $rest[] = $entry;
}
foreach( scmTestRun($rest, $jobs, $timeout, $workDir) as $k => $r )
    $all[] = array('title' => $rest[$k]['title'], 'cli' => $rest[$k]['cli']) + $r;

$count = array('ok' => 0, 'crash' => 0, 'refused' => 0);
$groups = array('crash' => array(), 'refused' => array());
foreach( $all as $r )
{
    $count[$r['class']]++;
    $cut = $r['class'] === 'ok' ? '' : ( $r['class'] === 'crash' ? 'CRASH ' : 'refused' );
    if( $r['class'] === 'ok' && !$verbose )
        continue;
    PH::print_stdout(sprintf(" %-7s %s%s", $r['class'] === 'ok' ? 'ok' : $cut, $r['title'], $r['class'] === 'ok' ? '' : '  -  ' . $r['message']));
    if( $r['class'] !== 'ok' )
        $groups[$r['class']][$r['message']][] = $r['title'];
    if( $verbose || $r['class'] === 'crash' )
    {
        PH::print_stdout("   * CLI: " . $r['cli']);
        foreach( array_slice($r['output'], -25) as $line )
            PH::print_stdout('   ##  ' . $line);
        PH::print_stdout();
    }
}

PH::print_stdout("\n***** SUMMARY *****");
PH::print_stdout(" - actions: {$total}, run: " . count($all) . " - ok: {$count['ok']}, CRASH: {$count['crash']}, refused: {$count['refused']}");
PH::print_stdout(" - not run: " . count($skipped) . " ( reason listed ), " . count($noValue) . " ( no value for an argument ), types that do not load SCM: " . count($notLoaded));
foreach( $notLoaded as $type => $message )
    PH::print_stdout("    type {$type}: {$message}");
foreach( array('crash' => 'CRASH - PHP errors, grouped by cause', 'refused' => 'refused by pan-os-php, grouped by message') as $class => $title )
{
    if( count($groups[$class]) == 0 )
        continue;
    uasort($groups[$class], function( $a, $b ) { return count($b) - count($a); });
    PH::print_stdout("\n - {$title}:");
    foreach( $groups[$class] as $message => $titles )
    {
        PH::print_stdout("   [" . count($titles) . "] {$message}");
        foreach( $titles as $t )
            PH::print_stdout("        {$t}");
    }
}
if( isset(PH::$args['keep']) )
    PH::print_stdout("\n - synthetic export kept: {$exp}");

$failedCount = $count['crash'] + ( $strict ? $count['refused'] : 0 );
PH::print_stdout("\n" . ( $failedCount > 0 ? "FAILED: {$failedCount}" : "no failure" ) . "\n");
exit( $failedCount > 0 ? 1 : 0 );
