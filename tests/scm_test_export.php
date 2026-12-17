<?php
/**
 * A synthetic SCM configuration as scm_pa_export.php writes it ( for in=scm-export://<folder> ), shared by the tests
 * ( tests/test_actions_platforms.php, tests/test_location_hierarchy.php ). No customer data:
 *   folders All > ngfw-shared > OBJ > RULES, Prisma Access; snippet 'snip-obj' attached to All
 *   tags, addresses (ip / range / fqdn / duplicate), address groups (static / nested / dynamic), services, service
 *   groups, schedule, EDL, application group / filter, log forwarding profile, profile group, URL category,
 *   security rules (pre / post, in RULES and OBJ), decryption rule, NAT rule
 */

/**
 * writes the export below $exp ( <outdir>/<TSG>/<timestamp> )
 */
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
