<?php
/**
 * Copyright (c) 2024, Sven Waschkut - pan-os-php@waschkut.net
 *
 * Which Prisma Access deployments are set up: read from the Prisma Access areas of an export (in=scm-export://), kept in
 * the XML file (attribute scm-deployed), used by ReachedDevices - the column reached_devices and the filters
 * (folder / snippet / location is.unused). Synthetic data.
 *
 *   php tests/test_scm_deployed.php
 */
$repo = dirname( __DIR__ );
set_include_path( $repo . PATH_SEPARATOR . get_include_path() );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';

$checks = 0;
$failed = 0;
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok   " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
    {
        $failed++;
        echo "      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got ) . "\n";
    }
}
$dir = sys_get_temp_dir() . '/pan-os-php-scm-deployed-' . getmypid();
mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );

$folder = function( $name, $parent, $type = 'container', $snippets = array() ) {
    return array( 'id' => 'id-' . $name, 'name' => $name, 'parent' => $parent, 'type' => $type, 'snippets' => $snippets );
};
$rule = array( 'id' => 'r1', 'name' => 'r-rn', 'folder' => 'Remote Networks', 'from' => array( 'any' ), 'to' => array( 'any' ), 'source' => array( 'any' ), 'destination' => array( 'any' ),
    'service' => array( 'any' ), 'application' => array( 'any' ), 'category' => array( 'any' ), 'source_user' => array( 'any' ), 'action' => 'allow' );

/** an export; $areas: "area/NN_endpoint" => data, or array( 'status' => …, 'data' => … ) with other fields of the file */
$export = function( string $name, array $areas, array $manifest = array() ) use ( $dir, $folder, $rule ) {
    $to = $dir . '/' . $name;
    $write = function( $file, $doc ) use ( $to ) {
        if( !is_dir( dirname( $to . '/' . $file ) ) )
            mkdir( dirname( $to . '/' . $file ), 0700, TRUE );
        file_put_contents( $to . '/' . $file, json_encode( $doc ) );
    };
    $write( 'manifest.json', $manifest + array( 'tsg_id' => '1234567890' ) );
    $write( 'config/01_folders.json', array( 'data' => array( $folder( 'All', '' ), $folder( 'Prisma Access', 'All' ), $folder( 'Mobile Users Container', 'Prisma Access' ),
        $folder( 'Mobile Users', 'Mobile Users Container', 'cloud' ), $folder( 'Mobile Users Explicit Proxy', 'Mobile Users Container', 'cloud', array( 'S-EP' ) ),
        $folder( 'Remote Networks', 'Prisma Access', 'cloud' ), $folder( 'Service Connections', 'Prisma Access', 'cloud' ), $folder( 'Colo Connect', 'Prisma Access', 'cloud' ),
        $folder( 'ngfw-shared', 'All' ), $folder( '001122334455', 'ngfw-shared', 'on-prem' ) ) ) );
    $write( 'config/02_snippets.json', array( 'data' => array( array( 'id' => 's1', 'name' => 'S-EP' ) ) ) );
    $write( 'config/folders/Remote_Networks/84_security-rules-pre.json', array( 'data' => array( $rule ) ) );
    foreach( $areas as $file => $doc )
        $write( $file . '.json', isset( $doc['status'] ) ? $doc : array( 'status' => 'ok', 'data' => $doc ) );
    return $to;
};
$states = function( string $export ) {
    return array_values( ( new PanSCMExportConnector( $export ) )->deploymentStates() );
};
$enable = array( array( 'enabled' => TRUE ) );
$portal = array( array( 'name' => 'portal.example.com' ) );
$mu = 'mobile-users/27_mobile-agent-enable';
$infra = 'mobile-users/20_mobile-agent-infrastructure-settings';

// ---- the states: Mobile Users, Explicit Proxy, Remote Networks, Service Connections, Colo Connect
$full = $export( 'full', array( $mu => $enable, $infra => $portal, 'explicit-proxy/01_ep-settings' => array(), 'remote-networks/01_ike-crypto-profiles' => array( array( 'name' => 'default' ) ),
    'remote-networks/07_remote-networks' => array(), 'service-connections/06_service-connections' => array( array( 'name' => 'SC1' ) ) ),
    array( 'config' => array( 'folders_without_configuration' => array( 'Colo Connect' ) ) ) );
eq( $states( $full ), array( TRUE, FALSE, FALSE, TRUE, FALSE ), 'an export with the Prisma Access areas: set up / not set up; crypto profiles alone are no remote network' );
$none = $export( 'none', array() );
eq( $states( $none ), array( null, null, null, null, null ), 'an export without the areas says nothing' );
eq( $states( $export( 'failed', array( $mu => array( 'status' => 'error', 'data' => null ), 'explicit-proxy/01_ep-settings' => array( 'status' => 'unavailable', 'data' => null ),
    'remote-networks/07_remote-networks' => array( 'status' => 'error', 'data' => array() ), 'service-connections/06_service-connections' => array( 'status' => 'ok', 'data' => null ) ) ) ),
    array( null, null, null, null, null ), 'an endpoint that did not answer: not known, never "not set up"' );
eq( $states( $export( 'incomplete', array( 'remote-networks/07_remote-networks' => array() ),
    array( 'endpoints' => array( array( 'area' => 'remote-networks', 'name' => 'remote-networks', 'incomplete' => '0 entries received' ) ) ) ) )[2], null, 'a list the API did not give completely: not known' );
$mobile = array();
foreach( array( 'off' => array( $mu => array( array( 'enabled' => FALSE ) ), $infra => $portal ), 'no-portal' => array( $mu => $enable, $infra => array() ), 'only-enabled' => array( $mu => $enable ),
    'only-portal' => array( $infra => $portal ), 'one-object' => array( $mu => array( 'status' => 'ok', 'data' => array( 'enabled' => TRUE ) ), $infra => $portal ) ) as $n => $areas )
    $mobile[$n] = $states( $export( 'mu-' . $n, $areas ) )[0];
eq( $mobile, array( 'off' => FALSE, 'no-portal' => FALSE, 'only-enabled' => null, 'only-portal' => null, 'one-object' => TRUE ), 'Mobile Users: enabled and with a portal; one of the two alone: not known' );

// ---- the reports: from the export and from its XML file
$run = function( string $arguments ) use ( $repo, $dir ) {
    $out = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $arguments . ' 2>&1 < /dev/null', $out );
    return implode( "\n", $out );
};
/** name => "reached_devices (count)" of type=device */
$reached = function( string $in ) use ( $run, $dir ) {
    if( is_file( $dir . '/o.html' ) )
        unlink( $dir . '/o.html' );
    $run( 'type=device ' . $in . ' devicetype=container,snippet,devicecloud actions=exportToHtml:o.html' );
    preg_match_all( '#<tr[^>]*>(.*?)</tr>#s', is_file( $dir . '/o.html' ) ? file_get_contents( $dir . '/o.html' ) : '', $rows );
    $result = array();
    $head = null;
    foreach( $rows[1] as $row )
    {
        preg_match_all( '#<t[hd][^>]*>(.*?)</t[hd]>#s', $row, $cells );
        $cells = array_map( function( $c ) { return trim( strip_tags( preg_replace( '#<br\s*/?>#', ', ', $c ) ) ); }, $cells[1] );
        if( $head === null )
            $head = $cells;
        elseif( count( $cells ) === count( $head ) )
        {
            $l = array_combine( $head, $cells );
            $result[$l['name']] = $l['reached_devices'] . ' (' . $l['reached_devices_count'] . ')';
        }
    }
    return $result;
};
$run( 'type=scm-export-xml in=scm-export://full out=full.xml' );
$run( 'type=scm-export-xml in=scm-export://none out=none.xml' );
$pick = function( array $t ) { return array( $t['Prisma Access'] ?? null, $t['All'] ?? null, $t['S-EP'] ?? null, $t['Service Connections'] ?? null, $t['Remote Networks'] ?? null ); };
$want = array( 'Mobile Users, Service Connections (2)', '001122334455, Mobile Users, Service Connections (3)', '--- (0)', 'Service Connections (1)', '--- (0)' );
eq( $pick( $reached( 'in=scm-export://full' ) ), $want, 'reached_devices from the export: only what is set up, without "(not known)"' );
eq( $pick( $reached( 'in=full.xml' ) ), $want, 'reached_devices from the XML file of the export: the same' );
$old = array( 'Colo Connect (not known), Mobile Users (not known), Mobile Users Explicit Proxy (not known), Remote Networks (not known), Service Connections (not known) (5)',
    '001122334455, Colo Connect (not known), Mobile Users (not known), Mobile Users Explicit Proxy (not known), Remote Networks (not known), Service Connections (not known) (6)',
    'Mobile Users Explicit Proxy (not known) (1)', 'Service Connections (not known) (1)', 'Remote Networks (not known) (1)' );
eq( array( $pick( $reached( 'in=scm-export://none' ) ), $pick( $reached( 'in=none.xml' ) ) ), array( $old, $old ), 'an export without the areas: as before' );
eq( array( substr_count( (string)file_get_contents( $dir . '/none.xml' ), 'scm-deployed' ), substr_count( (string)file_get_contents( $dir . '/full.xml' ), 'scm-deployed' ) ), array( 0, 5 ), 'the attribute is in the file only when the export says it' );

$unused = array();
foreach( array( 'full', 'none' ) as $n )
{
    $unused[$n]['snippet'] = strpos( $run( "type=device in=$n.xml devicetype=snippet 'filter=(snippet is.unused)' actions=display" ), "Snippet 'S-EP'" ) !== FALSE;
    $unused[$n]['rule'] = strpos( $run( "type=rule in=$n.xml location=any 'filter=(location is.unused)' actions=display" ), "'r-rn'" ) !== FALSE;
}
eq( $unused, array( 'full' => array( 'snippet' => TRUE, 'rule' => TRUE ), 'none' => array( 'snippet' => FALSE, 'rule' => FALSE ) ), 'the filters is.unused: a snippet / rule that reaches only a deployment that is not set up' );

// ---- the folder report with the deployments that are set up: filter is.not.deployed
$shown = function( string $in ) use ( $run, $dir ) {
    $run( "type=device in=$in devicetype=container,devicecloud 'filter=!(folder is.not.deployed)' actions=exportToHtml:s.html" );
    preg_match_all( '#<tr[^>]*>\s*<td[^>]*>\d+</td>\s*<td[^>]*>(.*?)</td>\s*<td[^>]*>(.*?)</td>#s', (string)@file_get_contents( $dir . '/s.html' ), $m );
    return array( array_map( 'strip_tags', $m[1] ), $m[2] );
};
eq( $shown( 'full.xml' ), array( array( 'All', 'Prisma Access', 'Mobile Users Container', 'Mobile Users', 'Service Connections', 'ngfw-shared' ),
    array( 'Global', 'Prisma Access', 'Mobile Users Container', 'GlobalProtect', 'Service Connections', 'All Firewalls' ) ), 'filter is.not.deployed: only the deployments that are set up, and the names of the screen' );
eq( count( $shown( 'none.xml' )[0] ), 9, 'nothing says it: every deployment stays' );
$export( 'nothing-set-up', array( $mu => array( array( 'enabled' => FALSE ) ), $infra => array(), 'explicit-proxy/01_ep-settings' => array(), 'remote-networks/07_remote-networks' => array(), 'service-connections/06_service-connections' => array() ),
    array( 'config' => array( 'folders_without_configuration' => array( 'Colo Connect' ) ) ) );
eq( $shown( 'scm-export://nothing-set-up' )[0], array( 'All', 'ngfw-shared' ), 'no deployment set up: no folder of the Prisma Access part' );

// ---- type=variable: the deployments that take a value, by the same rule
$variables = function( string $in ) use ( $run ) {
    return preg_match( '/value of the firewalls \/ deployments: (.*)/', $run( "type=variable in=$in location=any 'filter=(name eq \$v)' actions=display" ), $m ) ? $m[1] : null;
};
$serving = function( string $in ) use ( $run ) {
    return strpos( $run( "type=variable in=$in location=any 'filter=(object is.serving.no.device)' actions=display" ), "Variable '\$rn'" ) !== FALSE;
};
foreach( array( 'full', 'none' ) as $n )
{
    mkdir( "$dir/$n/config/folders/All", 0700, TRUE );
    file_put_contents( "$dir/$n/config/folders/All/10_variables.json", json_encode( array( 'data' => array( array( 'id' => 'v1', 'name' => '$v', 'type' => 'ip-netmask', 'value' => '192.0.2.1', 'folder' => 'All' ) ) ) ) );
    file_put_contents( "$dir/$n/config/folders/Remote_Networks/10_variables.json", json_encode( array( 'data' => array( array( 'id' => 'v2', 'name' => '$rn', 'type' => 'ip-netmask', 'value' => '192.0.2.2', 'folder' => 'Remote Networks' ) ) ) ) );
    $run( "type=scm-export-xml in=scm-export://$n out=v-$n.xml" );
}
$sorted = function( ?string $names ) { $l = explode( ', ', (string)$names ); sort( $l ); return $l; };
eq( array( $sorted( $variables( 'scm-export://full' ) ), $sorted( $variables( 'v-full.xml' ) ) ), array_fill( 0, 2, array( '001122334455', 'Mobile Users', 'Service Connections' ) ), 'type=variable: a deployment that is not set up takes no value' );
eq( $sorted( $variables( 'v-none.xml' ) ), array( '001122334455', 'Colo Connect (not known)', 'Mobile Users (not known)', 'Mobile Users Explicit Proxy (not known)', 'Remote Networks (not known)', 'Service Connections (not known)' ), 'type=variable: marked when the export does not say it' );
eq( array( $serving( 'v-full.xml' ), $serving( 'v-none.xml' ) ), array( TRUE, FALSE ), 'filter is.serving.no.device: a definition only a deployment that is not set up would take' );

// ---- the attribute is no change of the configuration
$xml = (string)file_get_contents( $dir . '/full.xml' );
file_put_contents( $dir . '/plain.xml', preg_replace( '/ scm-deployed="[a-z]+"/', '', $xml ) );
$load = function( $file ) { $d = new DOMDocument(); $d->load( $file ); return $d; };
$g = new SCMChangeGenerator();
$g->run( $load( $dir . '/plain.xml' ), $load( $dir . '/full.xml' ) );
eq( array( array_sum( $g->result()['summary'] ), $g->result()['warnings'] ), array( 0, array() ), 'no change request for the attribute' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed > 0 ? 1 : 0 );
