<?php
/**
 * SCM import (type=scm-export-xml, config viewer): fields of the objects that have to be in the XML - users / groups of
 * a security rule, source port / timeouts / tags of a service, tags / description of an address group, subcategory of
 * an application filter, description of security profiles and external dynamic lists, web security rules; and the
 * fields an update of a service / address group sends back to SCM. Synthetic data.
 *
 *   php tests/test_scm_import_fields.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/tests/scm_test_export.php';
$checks = 0;
$failed = array();
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok   " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
        $failed[] = " - " . $what . "\n      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got );
}
$dir = sys_get_temp_dir() . '/scmfields-' . getmypid();
mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$export = $dir . '/export';
scmTestWriteExport( $export );
$w = function( string $file, array $data ) use ( $export ) {
    foreach( $data as $i => $o )
        $data[$i] = $o + array( 'id' => 'id-f-' . $file . '-' . $i, 'folder' => 'OBJ' );
    foreach( glob( $export . '/config/folders/OBJ/*_' . substr( $file, 3 ) . '.json' ) as $old )
        unlink( $old );
    file_put_contents( $export . '/config/folders/OBJ/' . $file . '.json', json_encode( array( 'container' => 'OBJ', 'data' => $data ) ) );
};
$rule = function( string $name, array $more ) {
    return $more + array( 'name' => $name, 'policy_type' => 'Security', 'from' => array( 'any' ), 'to' => array( 'any' ), 'source' => array( 'any' ), 'destination' => array( 'any' ),
        'service' => array( 'any' ), 'application' => array( 'any' ), 'category' => array( 'any' ), 'action' => 'allow' );
};
$group = 'cn=Vertrieb & Büro,ou=groups,dc=example,dc=com';
$w( '60_security-rules-pre', array( $rule( 'r-group', array( 'source_user' => array( $group, 'example\\user1' ) ) ), $rule( 'r-known', array( 'source_user' => array( 'known-user' ) ) ),
    $rule( 'r-any', array( 'source_user' => array( 'any' ) ) ), $rule( 'r-none', array() ),
    array( 'name' => 'web-block', 'policy_type' => 'Internet', 'source' => array( 'any' ), 'source_user' => array( 'any' ), 'block_url_category' => array( 'gambling' ) ),
    array( 'name' => 'web-allow', 'policy_type' => 'Internet', 'source' => array( 'any' ), 'source_user' => array( 'any' ), 'allow_url_category' => array( array( 'name' => 'news' ) ),
        'block_url_category' => array( 'gambling' ) ) ) );
$w( '23_services', array( array( 'name' => 'svc-src', 'tag' => array( 'tag-obj' ), 'description' => 'with source port',
        'protocol' => array( 'tcp' => array( 'port' => '443', 'source_port' => '1024-65535', 'override' => array( 'timeout' => 100, 'halfclose_timeout' => 60, 'timewait_timeout' => 10 ) ) ) ),
    array( 'name' => 'svc-plain', 'protocol' => array( 'udp' => array( 'port' => '53' ) ) ) ) );
$w( '21_address-groups', array( array( 'name' => 'ag-static', 'static' => array( 'h-1' ), 'description' => 'static one', 'tag' => array( 'tag-obj' ) ),
    array( 'name' => 'ag-dynamic', 'dynamic' => array( 'filter' => "'tag-obj'" ), 'description' => 'dynamic one', 'tag' => array( 'tag-obj' ) ) ) );
$w( '29_application-filters', array( array( 'name' => 'af-sub', 'subcategory' => array( 'photo-video' ) ) ) );
$w( '26_external-dynamic-lists', array( array( 'name' => 'edl-1', 'type' => array( 'ip' => array( 'url' => 'https://lists.example.com/a', 'description' => 'list <one>', 'recurring' => array( 'daily' => array( 'at' => '03' ) ) ) ) ) ) );
$w( '78_file-blocking-profiles', array( array( 'name' => 'fb-1', 'description' => 'profile text', 'rules' => array( array( 'name' => 'r1', 'application' => array( 'any' ), 'file_type' => array( 'any' ),
    'direction' => 'both', 'action' => 'alert' ) ) ) ) );
$w( '79_url-access-profiles', array( array( 'name' => 'url-1', 'description' => 'url text', 'block' => array( 'gambling' ) ) ) );

exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=scm-export-xml in=scm-export://'
    . escapeshellarg( $export ) . ' out=' . escapeshellarg( $dir . '/out.xml' ) . ' 2>&1', $out, $rc );
$log = implode( "\n", $out );
eq( $rc, 0, 'the conversion works' );
$doc = new DOMDocument();
$doc->load( $dir . '/out.xml' );
$xp = new DOMXPath( $doc );
$all = function( string $path ) use ( $xp ) {
    $l = array();
    foreach( $xp->query( "//entry[@name='OBJ']/" . $path ) as $n )
        $l[] = $n->textContent;
    return $l;
};
$user = function( string $r ) use ( $all ) { return $all( "pre-rulebase/security/rules/entry[@name='" . $r . "']/source-user/member" ); };
eq( $user( 'r-group' ), array( $group, 'example\\user1' ), 'security rule: group and user, with special characters' );
eq( array( $user( 'r-known' ), $user( 'r-any' ), $user( 'r-none' ) ), array( array( 'known-user' ), array( 'any' ), array( 'any' ) ), 'security rule: known-user, any, no field' );
eq( array( $all( "service/entry[@name='svc-src']/protocol/tcp/source-port" ), $all( "service/entry[@name='svc-src']/protocol/tcp/override/yes/*" ), $all( "service/entry[@name='svc-src']/tag/member" ),
    $all( "service/entry[@name='svc-src']/description" ), $all( "service/entry[@name='svc-plain']/protocol/udp/*" ) ),
    array( array( '1024-65535' ), array( '100', '60', '10' ), array( 'tag-obj' ), array( 'with source port' ), array( '53' ) ), 'service: source port, timeouts, tag, description' );
eq( array( $all( "address-group/entry[@name='ag-static']/description" ), $all( "address-group/entry[@name='ag-static']/tag/member" ), $all( "address-group/entry[@name='ag-dynamic']/description" ),
    $all( "address-group/entry[@name='ag-dynamic']/tag/member" ) ), array( array( 'static one' ), array( 'tag-obj' ), array( 'dynamic one' ), array( 'tag-obj' ) ), 'address group, static and dynamic: description, tag' );
eq( $all( "application-filter/entry[@name='af-sub']/subcategory/member" ), array( 'photo-video' ), 'application filter: subcategory' );
eq( array( $all( "external-list/entry[@name='edl-1']/type/ip/description" ), $all( "profiles/file-blocking/entry[@name='fb-1']/description" ), $all( "profiles/url-filtering/entry[@name='url-1']/description" ) ),
    array( array( 'list <one>' ), array( 'profile text' ), array( 'url text' ) ), 'description: external dynamic list, file blocking and URL access profile' );
eq( array( $all( "pre-rulebase/security/rules/entry[@name='web-block']/action" ), $all( "pre-rulebase/security/rules/entry[@name='web-allow']/action" ), substr_count( $log, 'web security rule ' ) ),
    array( array( 'deny' ), array( 'allow' ), 2 ), 'web security rule: only blocks = deny; what is not in the XML is reported' );

// the way back: an update sends the whole object
$conf = new BuckbeakConf();
$conf->load_from_domxml( $doc );
$obj = $conf->findContainer( 'OBJ' );
$con = new PanSCMAPIConnector( '1234567890' );
$body = $con->getDataFromObject( $obj->serviceStore->find( 'svc-src' ) );
eq( $body['protocol'] ?? null, array( 'tcp' => array( 'port' => '443', 'source_port' => '1024-65535', 'override' => array( 'timeout' => 100, 'halfclose_timeout' => 60, 'timewait_timeout' => 10 ) ) ),
    'update of a service: source port and timeouts are sent' );
eq( $con->getDataFromObject( $obj->serviceStore->find( 'svc-plain' ) )['protocol'] ?? null, array( 'udp' => array( 'port' => '53' ) ), 'update of a service without them: only the port' );
eq( $con->getDataFromObject( $obj->addressStore->find( 'ag-static' ) )['tag'] ?? null, array( 'tag-obj' ), 'update of an address group: its tags are sent' );
echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n" . implode( "\n", $failed ) . ( count( $failed ) ? "\n" : '' );
exit( count( $failed ) ? 1 : 0 );
