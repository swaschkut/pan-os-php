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
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/**
 * Faults found by the survey of 2026-12-27:
 *  - with one object of every kind per type ( platforms firewall-allkinds / panorama-allkinds of
 *    tests/platform_test_configs.php - the whole list runs with tests/test_actions_platforms.php and
 *    tests/test_filters_platforms.php platform=firewall-allkinds,panorama-allkinds )
 *  - by the static analysis at level 1 and 2 ( variables that are not set on every path, methods that do not exist )
 * Each one ended in a PHP error before, or wrote a wrong value. Synthetic data only.
 *
 *   php tests/test_survey_kinds_level1.php
 */
$repo = dirname( __DIR__ );
set_include_path( $repo . PATH_SEPARATOR . get_include_path() );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/tests/platform_test_configs.php';
require_once $repo . '/tests/cli_test_runner.php';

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
$dir = sys_get_temp_dir() . '/pan-os-php-survey-kinds-' . getmypid();
mkdir( $dir, 0700, TRUE );
platformTestConfigs( $dir );
$more = platformTestMoreConfigs( $dir, array( 'firewall-allkinds' ) );
$firewall = $dir . '/firewall.xml';
$allKinds = $more['firewall-allkinds']['in'];
file_put_contents( $dir . '/empty.txt', '' );

/**
 * one run of pan-os-php in $dir
 * @return array( 'php' => the PHP message of the run or '', 'out' => its output )
 */
$run = function( string $arguments ) use ( $repo, $dir ) {
    $out = array();
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $arguments . ' 2>&1 < /dev/null', $out );
    $text = implode( "\n", $out );
    $php = '';
    if( preg_match( '/^(?:PHP )?(?:Fatal error|Warning|Deprecated|Notice): +(.*)$/m', $text, $m ) || preg_match( '/Died on user notice or warning!! Error: (.*)/', $text, $m ) )
        $php = $m[1];
    return array( 'php' => $php, 'out' => $text );
};

// ---- a filter / an action that reads a list from a file, and the file has no line ( before: foreach() over null )
foreach( array( 'rule' => array( '(from is.in.file empty.txt)', '(to is.in.file empty.txt)', '(user is.in.file empty.txt)', '(src is.fully.included.in.file empty.txt)' ),
             'address' => array( '(member.name is.in.file empty.txt)' ) ) as $type => $filters )
    foreach( $filters as $filter )
    {
        $r = $run( 'type=' . $type . ' in=' . escapeshellarg( $firewall ) . ' location=any actions=display ' . escapeshellarg( 'filter=' . $filter ) );
        eq( $r['php'], '', "type=$type filter=$filter with a file without a line" );
    }

// ---- type=xml-issue: a zone type that is not written in lower case ( before: "Undefined variable $text1" )
$xml = file_get_contents( $firewall );
$broken = preg_replace( '#<network><layer3>(.{0,200}?)</layer3></network>#', '<network><Layer3>$1</Layer3></network>', $xml, 1, $n );
file_put_contents( $dir . '/zone-type.xml', $broken );
$r = $run( 'type=xml-issue in=' . escapeshellarg( $dir . '/zone-type.xml' ) );
eq( array( $n, $r['php'], strpos( $r['out'], "'Layer3' at XML line" ) !== FALSE && strpos( $r['out'], 'not written in lower case' ) !== FALSE ), array( 1, '', TRUE ),
    'type=xml-issue names a zone type that is not written in lower case' );

// ---- exportToExcel of IPsec / IKE crypto profiles: a profile without lifesize / lifetime has an empty cell
//      ( before: the lifetime once more in the lifesize column; "Undefined variable $text" for a profile without any )
foreach( array( 'ipsec-profile', 'ike-profile' ) as $type )
{
    $r = $run( 'type=' . $type . ' in=' . escapeshellarg( $allKinds ) . ' location=any actions=exporttoexcel:' . $type . '.html' );
    $html = is_file( "$dir/$type.html" ) ? file_get_contents( "$dir/$type.html" ) : '';
    preg_match_all( '#<td[^>]*>([^<]*)</td>#', $html, $cells );
    $twice = FALSE;
    foreach( $cells[1] as $i => $cell )
        if( $i > 0 && preg_match( '/^\d+ (seconds|minutes|hours|days)$/', $cell ) && $cells[1][$i - 1] === $cell )
            $twice = TRUE;
    eq( array( $r['php'], count( $cells[1] ) > 5, $twice ), array( '', TRUE, FALSE ), "type=$type actions=exportToExcel: no lifetime written twice, no PHP message" );
}

// ---- an object that is used where a rename cannot be followed: said so ( before: "Call to undefined method …::referencedObjectRenamed()" )
$r = $run( 'type=profile in=' . escapeshellarg( $allKinds ) . ' location=any actions=name-addprefix:p- ' . escapeshellarg( 'filter=(name eq hipo-1)' ) );
eq( array( $r['php'], strpos( $r['out'], 'cannot be renamed: it is used by' ) !== FALSE ), array( '', TRUE ),
    'rename of an object used by a class that cannot follow it: a message of pan-os-php' );

// ---- SCM: the checks of a list of entries of the API / an export ( each entry left out is a warning )
$warn = PH::$PANC_WARN;
PH::$PANC_WARN = FALSE;
$clean = PanSCMAPIConnector::cleanEntries( array( 'x', null, array( 'name' => 'a', 'id' => array( 1 ), 'tag' => null ), array( 'name' => array( 'b' ) ), array( 'name' => 'c', 'folder' => 7 ), array( 'name' => 'd', 'folder' => 'F' ) ), 'test' );
PH::$PANC_WARN = $warn;
eq( $clean, array( array( 'name' => 'a' ), array( 'name' => 'd', 'folder' => 'F' ) ),
    'PanSCMAPIConnector::cleanEntries(): only entries that are an object with a name as text; null values and an id that is no text are left out' );
eq( array( PanSCMAPIConnector::entryList( array( 'tag' => 'one' ), 'tag' ), PanSCMAPIConnector::entryList( array( 'tag' => array( 'a', 5, array( 'x' ), 'b' ) ), 'tag' ), PanSCMAPIConnector::entryList( array(), 'tag' ) ),
    array( array( 'one' ), array( 'a', 'b' ), array() ), 'PanSCMAPIConnector::entryList(): a list of names - one name as text is a list of one, what is no text is left out' );

// ---- in the library
PH::enableExceptionSupport();
$call = function( callable $f ) {
    try { return $f(); }
    catch( Throwable $e ) { return get_class( $e ) . ': ' . $e->getMessage(); }
};
$doc = new DOMDocument();
$doc->load( $allKinds );
$pan = new PANConf();
ob_start();
$pan->load_from_domxml( $doc );
ob_end_clean();
$vsys = $pan->findVirtualSystem( 'vsys1' );

// a store without its XML node: rewriteXML() has nothing to do ( before: DH::clearDomNodeChilds( null ), a TypeError )
foreach( array( 'tagStore', 'EDLStore', 'scheduleStore', 'LogProfileStore' ) as $property )
{
    $store = new ( get_class( $vsys->$property ) )( $vsys );
    eq( $call( function() use ( $store ) { $store->rewriteXML(); return 'done'; } ), 'done', get_class( $store ) . '::rewriteXML() of a store without objects and without XML node' );
}

// removing an IPv6 address of an interface that has none ( before: "Undefined variable $tmp_IPv6" )
$interface = null;
foreach( array( $pan->network->tunnelIfStore, $pan->network->loopbackIfStore ) as $ifStore )
    foreach( $ifStore->getInterfaces() as $if )
        if( $interface === null && count( $if->getIPv6Addresses() ) == 0 )
            $interface = $if;
ob_start();
$result = $interface === null ? 'no tunnel / loopback interface without IPv6 in the test configuration' : $call( function() use ( $interface ) { return $interface->removeIPv6Address( '2001:db8::1/64' ); } );
ob_end_clean();
eq( $result, FALSE, 'removeIPv6Address() on an interface without an IPv6 address: FALSE' );

// delete of an IKE / IPsec crypto profile in API mode ( before: "Call to undefined method …::API_removeProfile()" )
eq( array( method_exists( 'IkeCryptoProfileStore', 'API_removeProfile' ), method_exists( 'IPSecCryptoProfileStore', 'API_removeProfile' ) ), array( TRUE, TRUE ),
    'IkeCryptoProfileStore / IPSecCryptoProfileStore have API_removeProfile() ( actions delete / delete-force in API mode )' );

eq( PH::panosphp_htmlspecialchars( null ), '', 'PH::panosphp_htmlspecialchars( null ) is an empty text ( before: a PHP deprecation )' );

cliTestRemoveFolder( $dir );
echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
