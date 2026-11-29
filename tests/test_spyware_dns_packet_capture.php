<?php
/**
 * The PAN-OS default of packet-capture in the DNS security categories of an Anti-Spyware profile
 * (botnet-domains -> dns-security-categories), trait sp_action_spyware: dns_AlertOnlySet() / dns_BestPracticeSet().
 *   - a category without packet-capture, or with an empty one, gets 'disable' - whatever the BP JSON lists
 *     (as 2.1.62 and before; the BP JSON spyware -> dns -> visibility lists no packet-capture)
 *   - alert-only-set keeps a packet-capture that is set (single-packet stays)
 *   - best-practice-set: the BP JSON value where it lists one, 'disable' in the other categories
 *   - advanced DNS security categories have no packet-capture: none is written there
 *
 *   cd tests && php test_spyware_dns_packet_capture.php
 *
 * Input: input/panorama-10.0-merger.xml with a profile added to shared at runtime (synthetic). Exit code 0 = all passed.
 */

$here = dirname(__FILE__);
$cli = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($here . '/../utils/pan-os-php.php') . ' type=securityprofile securityprofiletype=spyware location=shared';
$work = sys_get_temp_dir() . '/pan-os-php-test-spyware-dns-pcap-' . getmypid();
@mkdir( $work, 0700, TRUE );

$failed = array();
$checks = 0;

function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode($expected) . "\n      got      " . json_encode($actual);
    else
        print "ok   " . $msg . "\n";
}

// categories: only an action, only a log-level, single-packet, an empty packet-capture
$categories = '<entry name="pan-dns-sec-cc"><action>default</action></entry>'
    . '<entry name="pan-dns-sec-malware"><log-level>high</log-level></entry>'
    . '<entry name="pan-dns-sec-ddns"><log-level>default</log-level><action>default</action><packet-capture>single-packet</packet-capture></entry>'
    . '<entry name="pan-dns-sec-adtracking"><log-level>default</log-level><action>default</action><packet-capture/></entry>';
$xml = '<profiles><spyware><entry name="AS-DNS"><botnet-domains><dns-security-categories>' . $categories . '</dns-security-categories>'
    . '<sinkhole><ipv4-address>pan-sinkhole-default-ip</ipv4-address><ipv6-address>::1</ipv6-address></sinkhole></botnet-domains></entry></spyware></profiles>';

$d = new DOMDocument();
$d->load( $here . '/input/panorama-10.0-merger.xml' );
$f = new DOMDocument();
$f->loadXML( $xml );
$shared = ( new DOMXPath( $d ) )->query( '/config/shared' )->item( 0 );
$shared->appendChild( $d->importNode( $f->documentElement, TRUE ) );
$in = $work . '/in.xml';
$d->save( $in );

/** runs one action, returns category => packet-capture ('-' = no element) of the profile AS-DNS */
function run( $action )
{
    global $cli, $in, $work;
    $out = $work . '/out-' . $action . '.xml';
    @unlink( $out );
    exec( $cli . ' in=' . escapeshellarg( $in ) . ' out=' . escapeshellarg( $out ) . ' actions=' . $action . ' 2>&1', $o, $rc );
    if( $rc !== 0 || !file_exists( $out ) )
        return array( 'error' => $rc, 'log' => implode( "\n", array_slice( $o, -5 ) ) );
    $doc = new DOMDocument();
    $doc->load( $out );
    $x = new DOMXPath( $doc );
    $r = array();
    foreach( $x->query( "/config/shared/profiles/spyware/entry[@name='AS-DNS']/botnet-domains/dns-security-categories/entry" ) as $e )
    {
        $p = $x->query( 'packet-capture', $e );
        $r[$e->getAttribute( 'name' )] = $p->length ? $p->item( 0 )->textContent : '-';
    }
    $adv = $x->query( "/config/shared/profiles/spyware/entry[@name='AS-DNS']/botnet-domains/advanced-dns-security-categories/entry/packet-capture" );
    $r['advanced with packet-capture'] = $adv->length;
    return $r;
}

$a = run( 'spyware.alert-only-set' );
eq( array( $a['pan-dns-sec-cc'] ?? $a, $a['pan-dns-sec-malware'] ?? null, $a['pan-dns-sec-adtracking'] ?? null ), array( 'disable', 'disable', 'disable' ),
    'alert-only-set: a category without packet-capture / with an empty one gets the PAN-OS default disable' );
eq( $a['pan-dns-sec-ddns'] ?? null, 'single-packet', 'alert-only-set: a packet-capture that is set stays (single-packet)' );
eq( count( array_filter( $a, function( $v ) { return $v === '-' || $v === ''; } ) ), 0, 'alert-only-set: no category without packet-capture (also the ones pan-os-php adds)' );
eq( $a['advanced with packet-capture'] ?? null, 0, 'alert-only-set: no packet-capture in advanced DNS security categories' );

$b = run( 'spyware.best-practice-set' );
eq( count( array_filter( $b, function( $v ) { return $v === '-' || $v === ''; } ) ), 0, 'best-practice-set: no category without packet-capture' );
eq( array( $b['pan-dns-sec-cc'] ?? $b, $b['pan-dns-sec-malware'] ?? null ), array( 'extended-capture', 'single-packet' ),
    'best-practice-set: the value of the BP JSON where it lists one' );

array_map( 'unlink', glob( $work . '/*' ) ?: array() );
@rmdir( $work );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
if( count( $failed ) )
{
    foreach( $failed as $m ) print " - " . $m . "\n";
    exit( 1 );
}
exit( 0 );
