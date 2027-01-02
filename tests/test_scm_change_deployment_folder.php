<?php
/**
 * Changes in the folders of the Prisma Access deployments (device/cloud in the XML: Mobile Users, Remote Networks, ...) -
 * for the SCM API they are folders, not devices. Synthetic configuration only:
 *  - type=scm-xml-to-change: URL category, tag and address with "folder": "Mobile Users", nothing under not_imported; a
 *    changed rule gives a warning (the XML has one rulebase for these folders, pre / post is not in it); no change -> nothing; an object a rule of the folder still names is not deleted
 *  - SCMChangeGenerator (type=scm-changes): the scope of the requests, a deployment is never created or moved, a firewall
 *    stays a device
 *   php tests/test_scm_change_deployment_folder.php
 */
$repo = dirname( __DIR__ );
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
$dir = sys_get_temp_dir() . '/scmdepl-' . getmypid();
mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$run = function( string ...$args ) use ( $repo, $dir ): array {
    $o = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . implode( ' ', array_map( 'escapeshellarg', $args ) ) . ' 2>&1', $o, $rc );
    return array( $rc, implode( "\n", $o ) );
};
$change = function( string $file2 ) use ( $run, $dir ): array {
    @unlink( $dir . '/change.json' );
    list( $rc, $o ) = $run( 'type=scm-xml-to-change', 'in=scm-export://exp/1234567890', 'file2=' . $file2, 'out=change.json' );
    $j = json_decode( (string)@file_get_contents( $dir . '/change.json' ), TRUE );
    if( $rc !== 0 || !is_array( $j ) )
        return array( 'rc' => $rc, 'output' => substr( $o, -1500 ) );
    unset( $j['format'], $j['description'], $j['source'] );
    return $j;
};

// ---- an export with the folder tree SCM has: Mobile Users is of type cloud, below Mobile Users Container
$exp = $dir . '/exp/1234567890/20270102-010000';
$w = function( $p, $d ) use ( $exp ) { @mkdir( dirname( $exp . '/' . $p ), 0700, TRUE ); file_put_contents( $exp . '/' . $p, json_encode( $d ) ); };
$w( 'manifest.json', array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) );
$w( 'config/01_folders.json', array( 'data' => array( array( 'id' => 'f1', 'name' => 'All', 'parent' => '', 'type' => 'container' ),
    array( 'id' => 'f2', 'name' => 'Prisma Access', 'parent' => 'All', 'type' => 'container' ),
    array( 'id' => 'f3', 'name' => 'Mobile Users Container', 'parent' => 'Prisma Access', 'type' => 'container' ),
    array( 'id' => 'f4', 'name' => 'Mobile Users', 'parent' => 'Mobile Users Container', 'type' => 'cloud' ) ) ) );
$w( 'config/02_snippets.json', array( 'data' => array() ) );
$w( 'config/03_devices.json', array( 'data' => array() ) );
$mu = function( string $file, array $rows ) use ( $w ) {
    $w( 'config/folders/Mobile_Users/' . $file, array( 'container' => 'Mobile Users', 'data' => array_map( function( $r ) { return $r + array( 'folder' => 'Mobile Users' ); }, $rows ) ) );
};
$mu( '10_addresses.json', array( array( 'id' => 'a1', 'name' => 'app', 'fqdn' => 'app.example.com' ), array( 'id' => 'a2', 'name' => 'spare', 'fqdn' => 'spare.example.com' ) ) );
$mu( '40_url-categories.json', array( array( 'id' => 'u1', 'name' => 'Custom', 'type' => 'URL List', 'list' => array( 'old.example.com' ) ) ) );
$any = array( 'any' );
$mu( '84_security-rules-pre.json', array( array( 'id' => 'r1', 'name' => 'mu-web', 'from' => $any, 'to' => $any, 'source' => $any, 'destination' => array( 'app' ), 'service' => $any, 'application' => $any, 'action' => 'allow' ) ) );

$run( 'type=scm-export-xml', 'in=scm-export://exp/1234567890', 'out=scm.xml' );
eq( $change( 'scm.xml' ), array(), 'no change: an empty change request' );

// ---- the steps of "Custom URL Categories Adjuster": entries, a new tag with a color, the tag on an address
file_put_contents( $dir . '/urls.txt', "new.example.com\nold.example.com\n" );
$l = 'location=Mobile Users';
$run( 'type=securityprofile', 'securityprofiletype=custom-url-category', 'in=scm.xml', $l, 'filter=(name eq Custom)', 'actions=custom-url-category-add-member:*none*,urls.txt', 'out=s1.xml' );
$run( 'type=tag', 'in=s1.xml', $l, 'actions=create:FQDN', 'out=s2.xml' );
$run( 'type=tag', 'in=s2.xml', $l, 'filter=(name eq FQDN)', 'actions=color-set:orange', 'out=s3.xml' );
$run( 'type=address', 'in=s3.xml', $l, 'filter=(name eq app)', 'actions=tag-Add:FQDN', 'out=s4.xml' );
$run( 'type=rule', 'in=s4.xml', $l, 'filter=(name eq mu-web)', 'actions=disabled-Set:TRUE', 'out=changed.xml' );
$f = array( 'folder' => 'Mobile Users' );
eq( $change( 'changed.xml' ), array( 'tags' => array( $f + array( 'name' => 'FQDN', 'color' => 'Orange' ) ), 'addresses' => array( $f + array( 'name' => 'app', 'tag' => array( 'FQDN' ) ) ),
    'url-categories' => array( $f + array( 'name' => 'Custom', 'list' => array( 'old.example.com', 'new.example.com' ) ) ),
    'warnings' => array( "folder 'Mobile Users': changes below <rulebase> are not translated to SCM API requests" ) ),
    'Mobile Users: tag, address and URL category are in the change request with the folder, nothing under not_imported; the changed rule is named in a warning' );

// ---- deleted objects: one nobody names, one the rule of the folder still names
$load = function( string $file ) use ( $dir ) { $d = new DOMDocument(); $d->load( $dir . '/' . $file ); return $d; };
$cloud = "/config/devices/entry/device/cloud/entry[@name='Mobile Users']";
$d = $load( 'scm.xml' );
$n = ( new DOMXPath( $d ) )->query( $cloud . "/address/entry[@name='app']" )->item( 0 );
$n->parentNode->removeChild( $n );
$d->save( $dir . '/del1.xml' );
$c1 = $change( 'del1.xml' );
$d = $load( 'scm.xml' );
$n = ( new DOMXPath( $d ) )->query( $cloud . "/address/entry[@name='spare']" )->item( 0 );
$n->parentNode->removeChild( $n );
$d->save( $dir . '/del2.xml' );
eq( array( $c1['addresses'] ?? null, $c1['not_imported'][0]['name'] ?? null, strpos( $c1['not_imported'][0]['reasons'][0] ?? '', 'not deleted: the name is still referenced 1x' ), $change( 'del2.xml' ) ),
    array( null, 'app', 0, array( 'addresses' => array( $f + array( 'name' => 'spare', '_delete' => TRUE ) ) ) ), 'delete: only the object no rule of the folder names' );

// ---- the requests of type=scm-changes
require_once $repo . '/lib/pan_php_framework.php';
$xml = function( string $cloud, string $fw ) {
    $d = new DOMDocument();
    $d->loadXML( '<config><devices><entry name="localhost.localdomain"><container><entry name="All"/><entry name="Prisma Access"><parent>All</parent></entry></container><snippet><entry name="S1"/></snippet>'
        . '<device><cloud>' . $cloud . '</cloud><on-prem><entry name="001122334455"><parent>All</parent>' . $fw . '</entry></on-prem></device></entry></devices></config>' );
    return $d;
};
$requests = function( DOMDocument $a, DOMDocument $b ) {
    $g = new SCMChangeGenerator();
    $g->run( $a, $b );
    $r = $g->result();
    return array( array_map( function( $q ) { return $q['method'] . ' ' . $q['object']['resource'] . ' ' . json_encode( $q['lookup'] ); }, $r['requests'] ), $r['warnings'] );
};
$tag = '<tag><entry name="T"/></tag>';
$rn = function( string $in, string $parent = 'Prisma Access' ) { return '<entry name="Remote Networks"><parent>' . $parent . '</parent>' . $in . '</entry>'; };
eq( $requests( $xml( $rn( '' ), '' ), $xml( $rn( $tag ), $tag ) ), array( array( 'POST tags {"name":"T","device":"001122334455"}', 'POST tags {"name":"T","folder":"Remote Networks"}' ), array() ),
    'scm-changes: the deployment is a folder, the firewall a device' );
$snippet = '<snippets><member>S1</member></snippets>';
eq( array( $requests( $xml( $rn( '' ), '' ), $xml( $rn( $snippet ), '' ) ), $requests( $xml( '', '' ), $xml( $rn( '' ), '' ) ), $requests( $xml( $rn( '' ), '' ), $xml( $rn( '', 'All' ), '' ) ) ),
    array( array( array( 'PUT folders {"name":"Remote Networks"}' ), array() ), array( array(), array() ),
        array( array(), array( "folder 'Remote Networks' (Prisma Access deployment): another parent is not translated, SCM does not move it" ) ) ),
    'scm-changes: a snippet is attached to the folder; a deployment is not created, not moved' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed > 0 ? 1 : 0 );
