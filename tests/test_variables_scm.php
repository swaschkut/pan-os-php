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
 * SCM variables as objects: Variable / VariableStore per folder / snippet / device, the uses ("$name" in rules,
 * groups, as the value of an address object, NAT to-interface) bound to the definitions that serve them
 * (VariableUses), type=variable, the filters is.unused / is.variable* and type=device actions=display-variable-check
 * (the value each folder / device gets - DeviceVariables::effective).
 * Synthetic tenant: All > F1 (snippet S attached) > firewall 001122334455; All > F2 (no device); snippet U attached
 * nowhere.
 *
 *   php tests/test_variables_scm.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';
PH::$args = array(); PH::$argv = array();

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

$rule = function( $id, $name, $where, array $from, array $src, array $dst ) {
    return array( 'id' => $id, 'name' => $name ) + $where + array( 'from' => $from, 'to' => array( 'any' ), 'source' => $src, 'destination' => $dst,
        'service' => array( 'any' ), 'application' => array( 'any' ), 'category' => array( 'any' ), 'source_user' => array( 'any' ), 'action' => 'allow' );
};
$setup = array(
    'folders' => array(
        array( 'id' => 'f-all', 'name' => 'All', 'parent' => '', 'type' => 'container' ),
        array( 'id' => 'f-1', 'name' => 'F1', 'parent' => 'All', 'type' => 'container', 'snippets' => array( 'S' ) ),
        array( 'id' => 'f-2', 'name' => 'F2', 'parent' => 'All', 'type' => 'container' ),
        array( 'id' => 'd-1', 'name' => '001122334455', 'parent' => 'F1', 'type' => 'on-prem', 'serial_number' => '001122334455' ),
    ),
    'snippets' => array( array( 'id' => 's-1', 'name' => 'S' ), array( 'id' => 's-2', 'name' => 'U' ) ),
    'variables' => array(
        array( 'id' => 'v1', 'name' => '$z', 'type' => 'zone', 'value' => 'zone-all', 'folder' => 'All' ),
        array( 'id' => 'v2', 'name' => '$h', 'type' => 'ip-netmask', 'value' => '192.0.2.1', 'folder' => 'All' ),
        array( 'id' => 'v3', 'name' => '$z', 'type' => 'zone', 'value' => 'zone-f1', 'folder' => 'F1' ),
        array( 'id' => 'v4', 'name' => '$h', 'type' => 'ip-netmask', 'value' => '192.0.2.9', 'device' => '001122334455' ),
        array( 'id' => 'v5', 'name' => '$spare', 'type' => 'fqdn', 'value' => 'spare.example.com', 'folder' => 'All' ),
    ),
);
// the objects of each place (owner field as the API answers)
$objects = array(
    'security-rules' => array(
        'snippet:S' => array( $rule( 'r1', 'r1', array( 'snippet' => 'S' ), array( '$z' ), array( '$h' ), array( '$nowhere' ) ) ),
        'folder:F2' => array( $rule( 'r2', 'r2', array( 'folder' => 'F2' ), array( 'any' ), array( '$h' ), array( 'any' ) ) ),
        'snippet:U' => array( $rule( 'r3', 'r3', array( 'snippet' => 'U' ), array( 'any' ), array( '$h' ), array( 'any' ) ) ),
    ),
    'addresses' => array(
        'folder:F1' => array( array( 'id' => 'a1', 'name' => 'a-var', 'folder' => 'F1', 'ip_netmask' => '$h' ) ),
    ),
);

class MockVariableUsesConnector extends PanSCMAPIConnector
{
    public $setup;
    public $objects;
    public function getAccessToken() { $this->access_token = "mock"; }
    function curl_request_SCM( $url )
    {
        $p = parse_url( $url );
        parse_str( (string)( $p['query'] ?? '' ), $q );
        $type = basename( $p['path'] );
        if( strpos( $p['path'], '/config/setup/' ) !== FALSE )
            $data = $this->setup[$type] ?? array();
        else
        {
            $key = isset( $q['snippet'] ) ? 'snippet:' . $q['snippet'] : ( isset( $q['device'] ) ? 'device:' . $q['device'] : 'folder:' . ( $q['folder'] ?? '' ) );
            $data = $this->objects[$type][$key] ?? array();
        }
        if( $type === 'variables' )
            $data = array_values( array_filter( $data, function( $v ) use ( $q ) {
                foreach( array( 'folder', 'snippet', 'device' ) as $k )
                    if( isset( $q[$k] ) )
                        return ( $v[$k] ?? null ) === $q[$k];
                return FALSE;
            } ) );
        return array( 'data' => $data, 'total' => count( $data ), 'limit' => 10000, 'offset' => 0 );
    }
}

$doc = new DOMDocument();
$doc->load( $repo . "/utils/develop/buckbeak_baseconfig.xml", XML_PARSE_BIG_LINES );
$pan = new BuckbeakConf();
$pan->load_from_domxml( $doc );
$c = new MockVariableUsesConnector( "1234567890" );
$c->setup = $setup;
$c->objects = $objects;
$places = array_values( array_unique( array_merge( PanSCMAPIConnector::$folderArray, $c->getSnippetsavailable( $pan ), $c->getFolderavailable( $pan ) ) ) );
ob_start();
foreach( PanSCMAPIConnector::loadOrder( $pan, $places ) as $place )
{
    $sub = $pan->findContainer( $place ) ?? $pan->findSnippet( $place ) ?? $pan->findDeviceCloud( $place ) ?? $pan->findDeviceOnPrem( $place );
    if( $sub !== null )
        $c->loadSCMConfig( $place, $sub, 'variable' );
}
ob_end_clean();
$dir = sys_get_temp_dir() . '/scmvaruse-' . getmypid();
mkdir( $dir, 0700, TRUE );
register_shutdown_function( function() use ( $dir ) { exec( 'rm -rf ' . escapeshellarg( $dir ) ); } );
$xml = $dir . '/scm.xml';
ob_start(); $pan->save_to_file( $xml ); ob_end_clean();

// NAT to-interface with a variable (a text use - no placeholder): added to the XML of F1
$d = new DOMDocument();
$d->load( $xml );
$xp = new DOMXPath( $d );
$f1 = $xp->query( "//container/entry[@name='F1']" )->item( 0 );
$natXml = '<rulebase><nat><rules><entry name="n1"><from><member>any</member></from><to><member>any</member></to>'
    . '<source><member>any</member></source><destination><member>any</member></destination><service>any</service>'
    . '<to-interface>$if</to-interface></entry></rules></nat></rulebase>';
$frag = $d->createDocumentFragment();
$frag->appendXML( $natXml );
$rb = $xp->query( "pre-rulebase", $f1 )->item( 0 ) ?? $f1->appendChild( $d->createElement( 'pre-rulebase' ) );
$existingNat = $xp->query( "nat", $rb )->item( 0 );
if( $existingNat !== null )
    $rb->removeChild( $existingNat );
$rb->appendChild( $d->importNode( $frag->firstChild->firstChild, TRUE ) );
$d->save( $xml );

// 1. the configuration loaded (as the config viewer): definitions and their uses
$cfg = new BuckbeakConf();
ob_start(); $cfg->load_from_file( $xml ); ob_end_clean();
$def = function( $place, $name ) use ( $cfg ) {
    $l = $cfg->findContainer( $place ) ?? $cfg->findSnippet( $place ) ?? $cfg->findDeviceOnPrem( $place );
    return ( $l !== null && $l->variableStore !== null ) ? $l->variableStore->find( $name ) : null;
};
$refs = function( $v ) {
    if( $v === null )
        return null;
    $out = array_map( array( 'VariableUses', 'referenceLabel' ), $v->getReferences() );
    sort( $out );
    return $out;
};
eq( array( $def( 'All', '$z' ) !== null, $def( 'F1', '$z' ) !== null, $def( '001122334455', '$h' ) !== null, $def( 'All', '$h' )->type(), $def( 'All', '$h' )->value() ),
    array( TRUE, TRUE, TRUE, 'ip-netmask', '192.0.2.1' ), 'a VariableStore per folder / device with its definitions' );
eq( $refs( $def( 'F1', '$z' ) ), array( "SecurityRule 'r1' (from) [S]" ), 'F1 $z: the rule of snippet S (attached to F1) - F1 and its firewall take $z from F1' );
eq( $refs( $def( 'All', '$z' ) ), array(), 'All $z: hidden by F1 for everything that uses it - unused' );
eq( $refs( $def( '001122334455', '$h' ) ), array( "Address 'a-var' [F1]", "SecurityRule 'r1' (source) [S]" ), 'device $h: what its chain uses (rule of S, address object of F1)' );
eq( $refs( $def( 'All', '$h' ) ), array( "Address 'a-var' [F1]", "SecurityRule 'r1' (source) [S]", "SecurityRule 'r2' (source) [F2]" ),
    'All $h: folder F1 (no own value) and F2 take it from All' );
// (the base configuration brings the Prisma Access deployments - they take $h from All)
eq( array( in_array( '001122334455', VariableUses::devicesServedBy( $def( 'All', '$h' ) ), TRUE ), VariableUses::devicesServedBy( $def( '001122334455', '$h' ) ),
    in_array( 'Mobile Users (not known)', VariableUses::devicesServedBy( $def( 'All', '$h' ) ), TRUE ) ),
    array( FALSE, array( '001122334455' ), TRUE ), 'the firewall takes $h from its own definition, the deployments below All from All - nothing says whether they are set up' );

$ph = function( $place, $store, $name ) use ( $cfg ) {
    $l = $cfg->findContainer( $place ) ?? $cfg->findSnippet( $place );
    return $store === 'zone' ? $l->zoneStore->find( $name ) : $l->addressStore->find( $name, null, FALSE );
};
$u = VariableUses::of( $ph( 'S', 'address', '$nowhere' ) );
eq( array( $u['name'] ?? null, count( $u['definitions'] ?? array( 1 ) ), $u['missing'] ?? null, VariableUses::isUndefined( $ph( 'S', 'address', '$nowhere' ) ) ),
    array( '$nowhere', 0, array( '001122334455' ), TRUE ), 'a name no place defines: undefined, missing on the firewall' );
$u3 = VariableUses::of( $ph( 'U', 'address', '$h' ) );
eq( array( $u3['unattached'] ?? null, VariableUses::isUndefined( $ph( 'U', 'address', '$h' ) ) ), array( TRUE, FALSE ), 'a snippet attached nowhere: unattached, not undefined' );
eq( VariableUses::of( $ph( 'S', 'zone', '$z' ) )['name'] ?? null, '$z', 'a zone variable: its placeholder zone is a use' );

// 2. NAT to-interface (text): a use of the place - no definition of $if: undefined
$xmlUses = array_values( array_filter( VariableUses::usedAt( $cfg->findContainer( 'F1' ) )['$if'] ?? array(), function( $o ) { return $o instanceof VariableXmlUse; } ) );
eq( array( count( $xmlUses ), count( $xmlUses ) ? $xmlUses[0]->name() : null, count( $xmlUses ) ? VariableUses::isUndefined( $xmlUses[0] ) : null ),
    array( 1, "nat rule 'n1' / to-interface", TRUE ), 'NAT to-interface $if: a use in the XML of F1, undefined' );

// 3. type=variable and the filters
$run = function( string $args ) use ( $repo, $dir ) {
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $args . ' 2>&1', $out, $rc );
    return array( $rc, preg_replace( '/\x1b\[[0-9;]*m/', '', implode( "\n", $out ) ) );
};
$names = function( string $out ) {
    preg_match_all( "/- object '([^']+)'/", $out, $m );
    return $m[1];
};
list( $rc, $out ) = $run( 'type=variable in=' . escapeshellarg( $xml ) . ' location=any ' . escapeshellarg( 'filter=(object is.unused)' ) . ' actions=display' );
eq( array( $rc, $names( $out ) ), array( 0, array( '$z', '$spare' ) ), 'type=variable (object is.unused): All $z (hidden by F1) and $spare' );
eq( preg_match( "/Variable '\\\$spare' \\[fqdn\\] = spare\\.example\\.com/", $out ), 1, 'type=variable actions=display: type and value' );
list( $rc, $out ) = $run( 'type=address in=' . escapeshellarg( $xml ) . ' location=any ' . escapeshellarg( 'filter=(object is.variable.undefined)' ) . ' actions=display' );
eq( array( $rc, $names( $out ) ), array( 0, array( '$nowhere' ) ), 'type=address (object is.variable.undefined)' );
list( $rc, $out ) = $run( 'type=address in=' . escapeshellarg( $xml ) . ' location=any ' . escapeshellarg( 'filter=(object is.variable)' ) . ' actions=display' );
$n = $names( $out );
sort( $n );
eq( $n, array( '$h', '$h', '$h', '$nowhere', 'a-var' ), 'type=address (object is.variable): the placeholders and the address object with a variable value' );

// type "variable" instead of "tmp": the value each use gets and where from; is.tmp only the missing objects
list( $rc, $out ) = $run( 'type=address in=' . escapeshellarg( $xml ) . ' location=F2 ' . escapeshellarg( 'filter=(object is.variable)' ) . ' actions=display' );
eq( preg_match( "/Address '\\\$h'  type: 'variable'  value: '192\\.0\\.2\\.1 \\(from All\\)'/", $out ), 1, 'display: type variable, the value of F2 and where from' );
list( $rc, $out ) = $run( 'type=address in=' . escapeshellarg( $xml ) . ' location=S ' . escapeshellarg( 'filter=(object is.variable)' ) . ' actions=display' );
eq( array( preg_match( "/Address '\\\$h'  type: 'variable'  value: '192\\.0\\.2\\.9 \\(from 001122334455\\)'/", $out ),
    preg_match( "/Address '\\\$nowhere'  type: 'variable'  value: 'UNDEFINED'/", $out ) ), array( 1, 1 ),
    'display: the value the one firewall of the snippet takes (its own, not the one of All its folder would give), an undefined one' );
list( $rc, $out ) = $run( 'type=zone in=' . escapeshellarg( $xml ) . ' location=S ' . escapeshellarg( 'filter=(object is.variable)' ) . ' actions=display' );
eq( preg_match( "/Zone '\\\$z'   \\( type: variable = zone-f1 \\(from F1\\) \\)/", $out ), 1, 'zone variable: the zone it gets and where from' );
foreach( array( 'address', 'zone' ) as $t )
{
    list( $rc, $out ) = $run( 'type=' . $t . ' in=' . escapeshellarg( $xml ) . ' location=any ' . escapeshellarg( 'filter=(object is.tmp)' ) . ' actions=display' );
    eq( array( $rc, preg_grep( '/^\$/', $names( $out ) ) ), array( 0, array() ), 'type=' . $t . ' (object is.tmp): a variable is no missing object' );
}

// 4. type=device actions=display-variable-check: the value the firewall gets for each name its chain uses
list( $rc, $out ) = $run( 'type=device devicetype=deviceonprem in=' . escapeshellarg( $xml ) . ' ' . escapeshellarg( 'filter=(name eq 001122334455)' ) . ' actions=display-variable-check' );
eq( array( preg_match( '/\$h \[ip-netmask\] = 192\.0\.2\.9\s+\(from this deviceonprem\)/', $out ), preg_match( '/\$z \[zone\] = zone-f1\s+\(from folder F1\)/', $out ),
    preg_match( '/\$nowhere = UNDEFINED/', $out ), preg_match( '/not used by its chain: \$spare/', $out ) ), array( 1, 1, 1, 1 ),
    'display-variable-check: own value, the value of the folder, UNDEFINED, the unused one' );

// 5. variable-remove on the firewall: the references follow (All $h serves it now)
$xml2 = $dir . '/scm2.xml';
$run( 'type=device devicetype=deviceonprem in=' . escapeshellarg( $xml ) . ' out=' . escapeshellarg( $xml2 ) . ' ' . escapeshellarg( 'filter=(name eq 001122334455)' ) . ' ' . escapeshellarg( 'actions=variable-remove:$h' ) );
$cfg2 = new BuckbeakConf();
ob_start(); $cfg2->load_from_file( $xml2 ); ob_end_clean();
eq( in_array( '001122334455', VariableUses::devicesServedBy( $cfg2->findContainer( 'All' )->variableStore->find( '$h' ) ), TRUE ), TRUE, 'after variable-remove on the firewall: it takes $h from All' );

// 6. the configuration is not changed by binding: saved again identical
$a = new DOMDocument(); $a->preserveWhiteSpace = FALSE; $a->load( $xml );
ob_start(); $cfg->save_to_file( $dir . '/again.xml' ); ob_end_clean();
$b = new DOMDocument(); $b->preserveWhiteSpace = FALSE; $b->load( $dir . '/again.xml' );
eq( $a->C14N() === $b->C14N(), TRUE, 'the configuration saved again is unchanged' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
