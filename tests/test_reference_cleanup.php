<?php
/**
 * ISC License
 *
 * Copyright (c) 2026, Sven Waschkut - pan-os-php@waschkut.net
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
 * Releasing a configuration and loading the next one in the same process (playbook steps, the config viewer worker):
 * PHP destroys the objects of a released configuration later, during a next load. Their rule containers then take
 * themselves off the objects they used - references that cleanupMemory() / PH::dropPredefinedReferences() removed
 * already. That is not a warning ("tried to unreference an object that is not referenced", once per rule, from the
 * third load on). A reference that is really missing while a configuration is in use still warns.
 * Synthetic configuration only (written by this test).
 *   php tests/test_reference_cleanup.php
 */
$repo = dirname( __DIR__ );
$tmp = sys_get_temp_dir() . '/panosphp-refclean-' . getmypid();
@mkdir( $tmp, 0700, TRUE );
$failed = 0;
$checks = 0;
function check( bool $ok, string $what ): void
{
    global $failed, $checks;
    $checks++;
    print ( $ok ? 'ok   ' : 'FAIL ' ) . $what . "\n";
    if( !$ok )
        $failed++;
}

// a Panorama with enough rules that PHP collects the released objects during the next loads
$rules = 4000;
$xml = '<?xml version="1.0"?>' . "\n" . '<config version="11.1.0" urldb="paloaltonetworks"><mgt-config><devices><entry name="007900000001"/></devices></mgt-config>' . "\n<shared><address>";
for( $i = 0; $i < 50; $i++ )
    $xml .= '<entry name="h-' . $i . '"><ip-netmask>192.0.2.' . $i . '/32</ip-netmask></entry>';
$xml .= '</address><service><entry name="tcp-8443"><protocol><tcp><port>8443</port></tcp></protocol></entry></service>'
    . '<profiles><virus><entry name="AV-1"/></virus><spyware><entry name="AS-1"/></spyware></profiles>'
    . '<profile-group><entry name="SPG-1"><virus><member>AV-1</member></virus><spyware><member>AS-1</member></spyware></entry></profile-group></shared>' . "\n"
    . '<devices><entry name="localhost.localdomain"><device-group><entry name="DG-1"><devices><entry name="007900000001"/></devices><pre-rulebase><security><rules>' . "\n";
$apps = array( 'dns', 'ssl', 'ssh', 'web-browsing' );
for( $i = 0; $i < $rules; $i++ )
    $xml .= '<entry name="rule ' . $i . '"><from><member>z' . ( $i % 4 ) . '</member></from><to><member>z' . ( ( $i + 1 ) % 4 ) . '</member></to><source><member>h-' . ( $i % 50 ) . '</member></source><destination><member>h-' . ( ( $i * 7 ) % 50 ) . '</member></destination>'
        . '<source-user><member>any</member></source-user><category><member>any</member></category><application><member>' . $apps[$i % 4] . '</member></application>'
        . '<service><member>' . ( $i % 3 ? 'application-default' : 'tcp-8443' ) . '</member></service><action>allow</action>'
        . ( $i % 2 ? '<profile-setting><group><member>SPG-1</member></group></profile-setting>' : '<profile-setting><profiles><virus><member>AV-1</member></virus></profiles></profile-setting>' ) . '</entry>' . "\n";
$xml .= '</rules></security></pre-rulebase></entry></device-group>'
    . '<template><entry name="T-1"><config><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1"><zone><entry name="z0"><network><layer3/></network></entry><entry name="z1"><network><layer3/></network></entry>'
    . '<entry name="z2"><network><layer3/></network></entry><entry name="z3"><network><layer3/></network></entry></zone></entry></vsys></entry></devices></config></entry></template>'
    . '<template-stack><entry name="TS-1"><templates><member>T-1</member></templates><devices><entry name="007900000001"/></devices></entry></template-stack></entry></devices>' . "\n"
    . '<readonly><devices><entry name="localhost.localdomain"><device-group><entry name="DG-1"><id>11</id></entry></device-group></entry></devices></readonly></config>' . "\n";
file_put_contents( $tmp . '/panorama.xml', $xml );

// five times: load, use, release - as the steps of a playbook in one process do
file_put_contents( $tmp . '/cycles.php', '<?php
require_once ' . var_export( $repo . '/lib/pan_php_framework.php', TRUE ) . ';
require_once ' . var_export( $repo . '/utils/lib/UTIL.php', TRUE ) . ';
$argc = 0; $PHP_FILE = __FILE__;
$counts = array();
for( $n = 1; $n <= 5; $n++ )
{
    PH::resetCliArgs( array( "", "in=' . $tmp . '/panorama.xml", "out=/dev/null", "location=any", "actions=display", "filter=(name eq nothing-of-this-name)" ) );
    $u = PH::callPANOSPHP( "rule", PH::$argv, $argc, $PHP_FILE );
    $dg = $u->pan->findDeviceGroup( "DG-1" );
    $counts[] = array( count( $dg->securityRules->rules() ), count( $u->pan->appStore->find( "dns" )->getReferences() ), count( $u->pan->addressStore->find( "h-0" )->getReferences() ) );
    if( $n === 5 )
    {
        // a reference that is really missing, on a configuration in use: still a warning
        fwrite( STDOUT, "\nMARK-LIVE\n" );
        $u->pan->addressStore->find( "h-1" )->removeReference( $u->pan->addressStore->find( "h-2" ) );
        fwrite( STDOUT, "\nMARK-LIVE-END\n" );
    }
    $u->pan->cleanupMemory();
    unset( $u, $dg );
    PH::clearGlobalMemory( TRUE, FALSE );
}
fwrite( STDOUT, "\nCOUNTS " . json_encode( $counts ) . "\n" );
' );
$out = array();
exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $tmp . '/cycles.php' ) . ' 2>&1', $out, $rc );
$text = implode( "\n", $out );
$live = preg_match( '/MARK-LIVE\n(.*?)MARK-LIVE-END/s', $text, $m ) ? $m[1] : '';
$rest = str_replace( $live, '', $text );
$counts = preg_match( '/COUNTS (\[.*\])/', $text, $c ) ? json_decode( $c[1], TRUE ) : array();
check( $rc === 0 && count( $counts ) === 5, 'five load / release cycles in one process end without error' );
check( substr_count( $rest, 'tried to unreference' ) === 0, 'no "tried to unreference" warning for the objects of a released configuration (' . substr_count( $rest, 'tried to unreference' ) . ' found)' );
check( count( $counts ) === 5 && count( array_unique( array_map( 'json_encode', $counts ) ) ) === 1 && $counts[0][0] === $rules && $counts[0][1] === $rules / 4 && $counts[0][2] > 0,
    'every load sees the same configuration: rules, references of a predefined application and of an address (' . json_encode( $counts[0] ?? null ) . ')' );
check( substr_count( $live, 'tried to unreference' ) === 1, 'a reference that is really missing on a configuration in use still warns' );

exec( 'rm -rf ' . escapeshellarg( $tmp ) );
print "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
