<?php
/**
 * ISC License
 *
 * Copyright (c) 2027, Sven Waschkut - pan-os-php@waschkut.net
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
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/**
 * SCM: the log forwarding profile 'Cortex Data Lake' of the folder 'Prisma Access' is in the configuration only when the
 * tenant has it there - it came from the base configuration ( utils/develop/buckbeak_baseconfig.xml ) before: the warning
 * "is overridden differently" for a tenant with one profile, and the values of the tenant were not read. A file written
 * before against a new one: no request for SCM. Synthetic tenants.
 *
 *   php tests/test_scm_base_log_profile.php
 */
$repo = dirname( __DIR__ );
$dir = sys_get_temp_dir() . '/scmlfp-' . getmypid();
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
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
$cli = function( array $args ) use ( $repo ): string {
    $out = array();
    exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . implode( ' ', array_map( 'escapeshellarg', $args ) ) . ' 2>&1', $out );
    return implode( "\n", $out );
};
$name = 'Cortex Data Lake';
$folder = function( $id, $name, $parent, $type, $snippets ) { return array( 'id' => $id, 'name' => $name, 'parent' => $parent, 'type' => $type, 'snippets' => $snippets ); };
$lfp = function( $id, $key, $place, $filter ) use ( $name ) { return array( 'id' => $id, 'name' => $name, $key => $place, 'match_list' => array( array( 'name' => 'own', 'log_type' => 'traffic', 'filter' => $filter, 'send_to_panorama' => TRUE ) ) ); };
/** $own: the tenant has a profile of its own in 'Prisma Access' */
$tenant = function( string $to, bool $own ) use ( $dir, $folder, $lfp, $name ) {
    $w = function( string $file, array $data ) use ( $dir, $to ) {
        $p = $dir . '/' . $to . '/' . $file;
        if( !is_dir( dirname( $p ) ) )
            mkdir( dirname( $p ), 0700, TRUE );
        file_put_contents( $p, json_encode( $data ) );
    };
    $w( 'manifest.json', array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) );
    $w( 'config/01_folders.json', array( 'data' => array( $folder( 'f1', 'All', '', 'container', array( 'default' ) ), $folder( 'f2', 'Prisma Access', 'All', 'container', array() ), $folder( 'f3', 'Mobile Users Container', 'Prisma Access', 'container', array() ),
        $folder( 'f4', 'Mobile Users', 'Mobile Users Container', 'cloud', array( 'SNIP' ) ), $folder( 'f5', 'SITE', 'All', 'container', array( 'SNIP' ) ) ) ) );
    $w( 'config/02_snippets.json', array( 'data' => array( array( 'id' => 's1', 'name' => 'SNIP', 'type' => 'custom' ), array( 'id' => 's2', 'name' => 'default', 'type' => 'predefined' ) ) ) );
    $w( 'config/03_devices.json', array( 'data' => array() ) );
    $w( 'config/snippets/default/72_log-forwarding-profiles.json', array( 'container' => 'default', 'data' => array( $lfp( 'l1', 'snippet', 'default', 'All Logs' ) ) ) );
    if( $own )
        $w( 'config/folders/Prisma Access/72_log-forwarding-profiles.json', array( 'container' => 'Prisma Access', 'data' => array( $lfp( 'l2', 'folder', 'Prisma Access', '(action eq deny)' ) ) ) );
    $w( 'config/snippets/SNIP/84_security-rules-pre.json', array( 'container' => 'SNIP', 'data' => array( array( 'id' => 'r1', 'name' => 'r1', 'snippet' => 'SNIP', 'from' => array( 'any' ), 'to' => array( 'any' ), 'source' => array( 'any' ),
        'destination' => array( 'any' ), 'service' => array( 'any' ), 'application' => array( 'any' ), 'category' => array( 'any' ), 'action' => 'allow', 'log_setting' => $name ) ) ) );
};
/** the filters of the profile in 'Prisma Access', null: no profile */
$inFile = function( string $file ) use ( $name ) {
    $doc = new DOMDocument();
    if( !is_file( $file ) || !$doc->load( $file ) )
        return 'no file';
    $x = new DOMXPath( $doc );
    $e = $x->query( "//container/entry[@name='Prisma Access']/log-settings/profiles/entry[@name='" . $name . "']" );
    if( $e->length === 0 )
        return null;
    return array_map( function( $n ) { return $n->textContent; }, iterator_to_array( $x->query( './/filter', $e->item( 0 ) ) ) );
};
foreach( array( 'none' => FALSE, 'own' => TRUE ) as $t => $own )
{
    $tenant( $t, $own );
    $cli( array( 'type=scm-export-xml', 'in=' . $dir . '/' . $t, 'out=' . $dir . '/' . $t . '.xml' ) );
    eq( $inFile( $dir . '/' . $t . '.xml' ), $own ? array( '(action eq deny)' ) : null, $own ? "the profile of the tenant in 'Prisma Access', with its own values" : "no profile in 'Prisma Access' when the tenant has none" );
    foreach( array( 'XML file' => $dir . '/' . $t . '.xml', 'export' => 'scm-export://' . $dir . '/' . $t ) as $from => $in )
    {
        $log = $cli( array( 'type=rule', 'in=' . $in, 'location=any', 'actions=display', 'filter=(name eq r1)' ) );
        // ( from an XML file the log settings are bound after this check: no warning there )
        if( !$own || $from === 'export' )
            eq( substr_count( $log, "'" . $name . "' is overridden differently" ), $own ? 1 : 0, $from . ': ' . ( $own ? 'two profiles of the tenant: the warning stays' : 'one profile: no warning' ) );
        eq( strpos( $log, $name ) !== FALSE, TRUE, $from . ': the rule names its profile' );
        // where used: the one of the tenant
        $log = $cli( array( 'type=log-profile', 'in=' . $in, 'location=any', 'actions=displayReferences', 'filter=(name regex /^Cortex/)' ) );
        eq( strpos( $log, 'SecurityRule:r1' ) !== FALSE, TRUE, $from . ': the profile knows the rule' );
    }
}
// files written before: the profile of the base configuration in both of them
$former = '<log-settings><profiles><entry name="' . $name . '"><match-list>';
foreach( array( 'traffic', 'threat', 'wildfire', 'url', 'data', 'tunnel', 'auth' ) as $type )
    $former .= '<entry name="' . $type . '-enhanced-app-logging"><log-type>' . $type . '</log-type><filter>All Logs</filter><send-to-panorama>yes</send-to-panorama></entry>';
$former .= '</match-list><enhanced-application-logging>yes</enhanced-application-logging></entry></profiles></log-settings>';
$withFormer = function( string $file, string $to, string $xml ) {
    $doc = new DOMDocument();
    $doc->load( $file );
    $pa = ( new DOMXPath( $doc ) )->query( "//container/entry[@name='Prisma Access']" )->item( 0 );
    foreach( iterator_to_array( $pa->childNodes ) as $n )
        if( $n->nodeName === 'log-settings' )
            $pa->removeChild( $n );
    $f = $doc->createDocumentFragment();
    $f->appendXML( $xml );
    $pa->appendChild( $f );
    $doc->save( $to );
};
$requests = function( string $a, string $b ) use ( $cli, $dir ) {
    @unlink( $dir . '/c.json' );
    $cli( array( 'type=scm-changes', 'file1=' . $a, 'file2=' . $b, 'out=' . $dir . '/c.json' ) );
    $j = json_decode( (string)@file_get_contents( $dir . '/c.json' ), TRUE );
    return is_array( $j ) ? array_map( function( $r ) { return $r['method'] . ' ' . $r['object']['name']; }, $j['requests'] ) : 'no result';
};
foreach( array( 'none', 'own' ) as $t )
{
    $new = $dir . '/' . $t . '.xml';
    $old = $dir . '/' . $t . '-before.xml';
    $withFormer( $new, $old, $former );
    eq( $requests( $old, $new ), array(), 'tenant "' . $t . '": a file written before against a new one - no request' );
    eq( $requests( $new, $old ), array(), 'tenant "' . $t . '": the other way round - no request' );
    eq( $requests( $old, $old ), array(), 'tenant "' . $t . '": two files written before - no request' );
}
$withFormer( $dir . '/none.xml', $dir . '/edited.xml', str_replace( '<filter>All Logs</filter><send-to-panorama>yes</send-to-panorama></entry></match-list>', '<filter>(action eq deny)</filter><send-to-panorama>yes</send-to-panorama></entry></match-list>', $former ) );
eq( $requests( $dir . '/none-before.xml', $dir . '/edited.xml' ) !== array(), TRUE, 'a profile somebody changed stays a change' );

echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed === 0 ? 0 : 1 );
