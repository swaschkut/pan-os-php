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
 * Broken input (stage 4 of the survey of 2026-12-25): what pan-os-php does with a configuration or with arguments
 * that are not what it expects. Synthetic data only.
 *
 * Part 1 - broken configurations: a small firewall / Panorama configuration with ONE defect each ( an object without
 * value, a group that contains itself, a rule that names what does not exist, an empty or unknown section, a file
 * that is empty / cut off / no XML, … ), loaded with type=stats and displayed with the types that read the broken
 * part.
 * Part 2 - broken arguments: a valid configuration, called with arguments that are missing, unknown or wrong ( type,
 * in / out, location, actions and their arguments, filters, files an action or filter reads ).
 *
 * Every run is one of
 *   ok        ends without an error ( the defect is ignored, or said with a warning )
 *   refused   ends with a message of pan-os-php ( derr / usage ): fine - listed grouped by message
 *   CRASH     a PHP message ( Fatal error, Warning, Deprecated, Notice - also as "Died on user notice or warning" ),
 *             or the run does not end within the time limit. Only this fails the test.
 *
 *   php tests/test_broken_input.php
 *   php tests/test_broken_input.php types=all        part 1 with every type of the list ( about 20 minutes )
 *   php tests/test_broken_input.php case=addr-,pano- only the configurations whose name starts with one of these
 *   php tests/test_broken_input.php part=2           only part 1 or 2
 *   php tests/test_broken_input.php jobs=8 verbose   runs at the same time ( default 4 ); verbose lists every refused run
 */
$repo = dirname( __DIR__ );
set_include_path( $repo . PATH_SEPARATOR . get_include_path() );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/tests/platform_test_configs.php';
require_once $repo . '/tests/cli_test_runner.php';

$opt = array();
foreach( array_slice( $argv, 1 ) as $arg )
{
    $pair = explode( '=', $arg, 2 );
    $opt[$pair[0]] = $pair[1] ?? TRUE;
}
$jobsAtOnce = isset( $opt['jobs'] ) ? max( 1, (int)$opt['jobs'] ) : 4;
$verbose = isset( $opt['verbose'] );
$dir = sys_get_temp_dir() . '/pan-os-php-broken-input-' . getmypid();
mkdir( $dir, 0700, TRUE );
$cli = escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' );

/**
 * @return array( class, message ) of one run: its output, its exit code, stopped for the time limit
 */
function brokenInputClass( string $out, int $exit ): array
{
    if( preg_match( '/^(?:PHP )?(?:Fatal error|Warning|Deprecated|Notice): +(.*)$/m', $out, $m ) )
        return array( 'CRASH', $m[1] );
    if( preg_match( '/Died on user notice or warning!! Error: (.*)/', $out, $m ) )
        return array( 'CRASH', $m[1] );
    if( $exit == 124 || $exit == 137 )
        return array( 'CRASH', 'not finished within the time limit ( or stopped for its memory )' );
    if( preg_match( '/\*\* ?ERROR ?\*\* ?\*? ?(.*)/', $out, $m ) || preg_match( '/^ERROR: (.*)/m', $out, $m ) )
        return array( 'refused', $m[1] );
    if( $exit != 0 )
        return array( 'refused', 'usage ( exit code ' . $exit . ' )' );
    return array( 'ok', '' );
}

/**
 * runs the commands ( title => command line ), some at the same time, in $dir
 * @return array title => array( class, message )
 */
function brokenInputRun( array $commands, string $dir, int $jobsAtOnce, int $limit ): array
{
    $titles = array_keys( $commands );
    $running = array();
    $results = array();
    $next = 0;
    while( $next < count( $titles ) || count( $running ) > 0 )
    {
        while( count( $running ) < $jobsAtOnce && $next < count( $titles ) )
        {
            $outFile = $dir . '/out-' . $next . '.txt';
            $running[$next] = proc_open( 'cd ' . escapeshellarg( $dir ) . ' && timeout ' . $limit . ' ' . $commands[$titles[$next]] . ' < /dev/null > ' . escapeshellarg( $outFile ) . ' 2>&1',
                array(), $pipes );
            $next++;
        }
        foreach( $running as $index => $process )
        {
            $status = proc_get_status( $process );
            if( $status['running'] )
                continue;
            proc_close( $process );
            unset( $running[$index] );
            $outFile = $dir . '/out-' . $index . '.txt';
            $results[$titles[$index]] = brokenInputClass( (string)file_get_contents( $outFile ), $status['exitcode'] );
            unlink( $outFile );
        }
        usleep( 20000 );
    }
    return $results;
}

/** prints the summary of one part; @return int the number of CRASH */
function brokenInputSummary( string $name, array $results, bool $verbose ): int
{
    $count = array( 'ok' => 0, 'refused' => 0, 'CRASH' => 0 );
    $groups = array();
    foreach( $results as $title => $r )
    {
        $count[$r[0]]++;
        if( $r[0] != 'ok' )
            $groups[$r[0]][preg_replace( array( '/\'[^\']{0,120}\'/', '/"[^"]{0,120}"/', '#/\S+/#' ), array( "'…'", '"…"', '…/' ), substr( $r[1], 0, 160 ) )][] = $title;
    }
    echo "\n" . $name . ': ' . count( $results ) . ' runs - ok: ' . $count['ok'] . ', refused: ' . $count['refused'] . ', CRASH: ' . $count['CRASH'] . "\n";
    foreach( array( 'CRASH', 'refused' ) as $class )
    {
        if( !isset( $groups[$class] ) )
            continue;
        ksort( $groups[$class] );
        foreach( $groups[$class] as $message => $titles )
        {
            echo '   ' . $class . ' [' . count( $titles ) . '] ' . $message . "\n";
            if( $class == 'CRASH' || $verbose )
                foreach( $titles as $title )
                    echo '        ' . $title . "\n";
        }
    }
    return $count['CRASH'];
}

$crashes = 0;

//
// part 1: broken configurations
//
if( !isset( $opt['part'] ) || $opt['part'] == '1' )
{
    $a = function( $n, $v ) { return '<entry name="' . $n . '">' . $v . '</entry>'; };
    $fw = function( $vsys, $shared = '<shared/>', $net = '' ) { return '<config version="11.1.0">' . $shared . '<devices><entry name="localhost.localdomain">' . $net . '<vsys><entry name="vsys1">' . $vsys . '</entry></vsys></entry></devices></config>'; };
    $rule = function( $n, $more ) { return '<entry name="' . $n . '">' . $more . '</entry>'; };
    $full = '<from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination><service><member>any</member></service><application><member>any</member></application><action>allow</action>';
    $sec = function( $rules ) { return '<rulebase><security><rules>' . $rules . '</rules></security></rulebase>'; };
    // single defects: name => array( part of vsys1, network part of the firewall )
    $one = array();
    $addr = function( $v ) use ( $a ) { return '<address>' . $a( 'ok1', '<ip-netmask>10.1.1.1/32</ip-netmask>' ) . $v . '</address>'; };
    $src = function( ...$n ) use ( $sec, $rule, $full ) { return $sec( $rule( 'r1', str_replace( '<source><member>any</member></source>', '<source><member>' . implode( '</member><member>', $n ) . '</member></source>', $full ) ) ); };
    $svc = function( ...$n ) use ( $sec, $rule, $full ) { return $sec( $rule( 'r1', str_replace( '<service><member>any</member></service>', '<service><member>' . implode( '</member><member>', $n ) . '</member></service>', $full ) ) ); };
    foreach( array( 'novalue' => '', 'twotypes' => '<ip-netmask>10.0.0.1/32</ip-netmask><fqdn>a.example.com</fqdn>', 'ip999' => '<ip-netmask>999.1.1.1/40</ip-netmask>', 'range-reversed' => '<ip-range>10.0.0.9-10.0.0.1</ip-range>', 'range-one' => '<ip-range>10.0.0.9</ip-range>',
        'empty-netmask' => '<ip-netmask></ip-netmask>', 'empty-fqdn' => '<fqdn></fqdn>', 'text-ip' => '<ip-netmask>abc</ip-netmask>', 'wildcard-short' => '<ip-wildcard>10.0.0.0</ip-wildcard>', 'mask-99' => '<ip-netmask>10.0.0.0/99</ip-netmask>',
        'v6-bad' => '<ip-netmask>fe80::zz/64</ip-netmask>', 'unknown-type' => '<bogus>1</bogus>', 'tag-missing' => '<ip-netmask>10.0.0.1/32</ip-netmask><tag><member>nope</member></tag>', 'tag-empty' => '<ip-netmask>10.0.0.1/32</ip-netmask><tag><member></member></tag>' ) as $k => $v )
        $one['addr-' . $k] = array( $addr( $a( 'h1', $v ) ) . $src( 'h1', 'ok1' ) );
    $one['addr-duplicate'] = array( $addr( $a( 'h1', '<ip-netmask>10.0.0.1/32</ip-netmask>' ) . $a( 'h1', '<ip-netmask>10.0.0.2/32</ip-netmask>' ) ) . $src( 'h1' ) );
    $one['addr-noname'] = array( $addr( '<entry><ip-netmask>10.0.0.1/32</ip-netmask></entry>' ) );
    $one['addr-emptyname'] = array( $addr( $a( '', '<ip-netmask>10.0.0.1/32</ip-netmask>' ) ) );
    foreach( array( 'missing-member' => $a( 'g1', '<static><member>nope</member></static>' ), 'loop2' => $a( 'g1', '<static><member>g2</member></static>' ) . $a( 'g2', '<static><member>g1</member></static>' ), 'self' => $a( 'g1', '<static><member>g1</member></static>' ),
        'bare' => $a( 'g1', '' ), 'static-empty' => $a( 'g1', '<static/>' ), 'dynamic-empty' => $a( 'g1', '<dynamic/>' ), 'dynamic-nofilter' => $a( 'g1', '<dynamic><filter></filter></dynamic>' ), 'dynamic-badfilter' => $a( 'g1', '<dynamic><filter>\'a\' and and (</filter></dynamic>' ),
        'empty-member' => $a( 'g1', '<static><member></member></static>' ), 'same-name-as-address' => $a( 'ok1', '<static><member>ok1</member></static>' ), 'both' => $a( 'g1', '<static><member>ok1</member></static><dynamic><filter>\'x\'</filter></dynamic>' ) ) as $k => $v )
        $one['agroup-' . $k] = array( $addr( '' ) . '<address-group>' . $v . '</address-group>' . $src( 'g1' ) );
    foreach( array( 'bare' => '', 'protocol-empty' => '<protocol/>', 'tcp-empty' => '<protocol><tcp/></protocol>', 'port-text' => '<protocol><tcp><port>abc</port></tcp></protocol>', 'port-reversed' => '<protocol><tcp><port>90-80</port></tcp></protocol>',
        'icmp' => '<protocol><icmp><port>1</port></icmp></protocol>', 'port-70000' => '<protocol><tcp><port>70000</port></tcp></protocol>', 'port-commas' => '<protocol><tcp><port>80,,443,</port></tcp></protocol>', 'port-empty' => '<protocol><tcp><port></port></tcp></protocol>',
        'sport-text' => '<protocol><udp><port>53</port><source-port>x-y</source-port></udp></protocol>', 'two-protocols' => '<protocol><tcp><port>1</port></tcp><udp><port>2</port></udp></protocol>', 'timeout-text' => '<protocol><tcp><port>1</port><override><yes><timeout>abc</timeout></yes></override></tcp></protocol>' ) as $k => $v )
        $one['svc-' . $k] = array( '<service>' . $a( 's1', $v ) . '</service>' . $svc( 's1' ) );
    foreach( array( 'missing-member' => $a( 'sg1', '<members><member>nope</member></members>' ), 'self' => $a( 'sg1', '<members><member>sg1</member></members>' ), 'bare' => $a( 'sg1', '' ), 'members-empty' => $a( 'sg1', '<members/>' ) ) as $k => $v )
        $one['sgroup-' . $k] = array( '<service-group>' . $v . '</service-group>' . $svc( 'sg1' ) );
    $r1 = function( $m ) use ( $sec, $rule ) { return $sec( $rule( 'r1', $m ) ); };
    foreach( array( 'bare' => '', 'action-bogus' => '<action>bogus</action>', 'empty-lists' => '<from/><to/><source/><destination/><service/><application/>', 'empty-member' => '<source><member></member></source>', 'zone-missing' => '<from><member>znope</member></from>' . $full,
        'addr-missing' => str_replace( '>any</member></source>', '>anope</member></source>', $full ), 'dst-ip' => str_replace( '>any</member></destination>', '>10.0.0.1</member><member>10.0.0.0/33</member><member>1.1.1.1-1.1.1.0</member></destination>', $full ),
        'svc-missing' => str_replace( '>any</member></service>', '>snope</member></service>', $full ), 'app-missing' => str_replace( '>any</member></application>', '>appnope</member></application>', $full ), 'tag-missing' => $full . '<tag><member>tnope</member></tag>',
        'group-missing' => $full . '<profile-setting><group><member>pgnope</member></group></profile-setting>', 'profile-missing' => $full . '<profile-setting><profiles><virus><member>nope</member></virus><spyware/></profiles></profile-setting>',
        'profile-setting-empty' => $full . '<profile-setting/>', 'profile-group-empty' => $full . '<profile-setting><group/></profile-setting>', 'log-missing' => $full . '<log-setting>lnope</log-setting>', 'schedule-missing' => $full . '<schedule>schnope</schedule>',
        'any-and-more' => str_replace( '>any</member></source>', '>any</member><member>ok1</member></source>', $full ), 'twice-member' => str_replace( '>any</member></source>', '>ok1</member><member>ok1</member></source>', $full ),
        'negate-bogus' => $full . '<negate-source>maybe</negate-source><disabled>perhaps</disabled>', 'user-empty' => $full . '<source-user/>', 'category-empty' => $full . '<category/>', 'hip-empty' => $full . '<hip-profiles/><source-hip/>',
        'target-empty' => $full . '<target/>', 'target-device-noname' => $full . '<target><devices><entry/></devices></target>', 'rule-type-bogus' => $full . '<rule-type>bogus</rule-type>', 'description-long' => $full . '<description>' . str_repeat( 'd', 5000 ) . '</description>' ) as $k => $v )
        $one['rule-' . $k] = array( $addr( '' ) . $r1( $v ) );
    $one['rule-duplicate'] = array( $sec( $rule( 'r1', $full ) . $rule( 'r1', $full ) ) );
    $one['rule-noname'] = array( $sec( '<entry>' . $full . '</entry>' ) );
    foreach( array( 'security' => '<security/>', 'security-rules-empty' => '<security><rules/></security>', 'nat' => 'nat', 'decryption' => 'decryption', 'pbf' => 'pbf', 'qos' => 'qos', 'dos' => 'dos', 'authentication' => 'authentication', 'application-override' => 'application-override',
        'tunnel-inspect' => 'tunnel-inspect', 'sdwan' => 'sdwan', 'network-packet-broker' => 'network-packet-broker', 'captive-portal' => 'captive-portal', 'default-security-rules' => 'default-security-rules', 'unknown' => '<bogus-rules><rules><entry name="x"/></rules></bogus-rules>' ) as $k => $v )
        $one['barerule-' . $k] = array( '<rulebase>' . ( $v[0] == '<' ? $v : "<$v><rules><entry name=\"x1\"/></rules></$v>" ) . '</rulebase>' );
    foreach( array( 'both-empty' => '<source-translation/><destination-translation/>', 'dipp-empty' => '<source-translation><dynamic-ip-and-port/></source-translation>', 'dnat-missing' => '<destination-translation><translated-address>nope</translated-address><translated-port>abc</translated-port></destination-translation>',
        'service-missing' => '<service>nope</service>', 'static-missing' => '<source-translation><static-ip><translated-address>nope</translated-address><bi-directional>maybe</bi-directional></static-ip></source-translation>',
        'interface-empty' => '<source-translation><dynamic-ip-and-port><interface-address/></dynamic-ip-and-port></source-translation>', 'dip-empty' => '<source-translation><dynamic-ip/></source-translation>', 'static-empty' => '<source-translation><static-ip/></source-translation>',
        'dnat-empty' => '<destination-translation/>', 'dynamic-dnat-empty' => '<dynamic-destination-translation/>', 'unknown-snat' => '<source-translation><bogus/></source-translation>', 'service-empty' => '<service></service>',
        'interface-missing' => '<source-translation><dynamic-ip-and-port><interface-address><interface>ethernet9/9</interface><ip>10.0.0.1</ip></interface-address></dynamic-ip-and-port></source-translation>' ) as $k => $v )
        $one['nat-' . $k] = array( '<rulebase><nat><rules>' . $rule( 'n1', '<from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination>' . $v ) . '</rules></nat></rulebase>' );
    foreach( array( 'bare' => '', 'network-empty' => '<network/>', 'interface-missing' => '<network><layer3><member>ethernet9/9</member></layer3></network>', 'type-bogus' => '<network><bogus/></network>', 'refs-missing' => '<network><layer3/><zone-protection-profile>nope</zone-protection-profile><log-setting>nope</log-setting></network>',
        'two-types' => '<network><layer3/><layer2/></network>', 'member-empty' => '<network><layer3><member></member></layer3></network>', 'external-empty' => '<network><external/></network>' ) as $k => $v )
        $one['zone-' . $k] = array( '<zone>' . $a( 'z1', $v ) . '</zone>' . $r1( '<from><member>z1</member></from>' . str_replace( '<from><member>any</member></from>', '', $full ) ) );
    $eth = function( $v ) { return '<network><interface><ethernet>' . $v . '</ethernet></interface></network>'; };
    $net = array( 'eth-bare' => $eth( $a( 'ethernet1/1', '' ) ), 'eth-ip-noname' => $eth( $a( 'ethernet1/2', '<layer3><ip><entry/></ip></layer3>' ) ), 'eth-unit-noname' => $eth( $a( 'ethernet1/2', '<layer3><units><entry name="ethernet1/2.1"/><entry/></units></layer3>' ) ),
        'eth-type-bogus' => $eth( $a( 'ethernet1/3', '<bogus/>' ) ), 'eth-ae-missing' => $eth( $a( 'ethernet1/4', '<aggregate-group>ae9</aggregate-group>' ) ), 'eth-noname' => $eth( '<entry/>' ), 'eth-ip-text' => $eth( $a( 'ethernet1/2', '<layer3><ip><entry name="abc"/><entry name="10.0.0.1/99"/></ip></layer3>' ) ),
        'eth-two-types' => $eth( $a( 'ethernet1/2', '<layer3/><layer2/>' ) ), 'eth-unit-tag-text' => $eth( $a( 'ethernet1/2', '<layer3><units><entry name="ethernet1/2.1"><tag>abc</tag></entry></units></layer3>' ) ),
        'if-empty-kinds' => '<network><interface><tunnel/><loopback><units/></loopback><vlan><units><entry name="vlan"/></units></vlan><aggregate-ethernet><entry name="ae1"/></aggregate-ethernet></interface></network>',
        'vr-bare' => '<network><virtual-router>' . $a( 'vr1', '' ) . '</virtual-router></network>', 'vr-if-missing' => '<network><virtual-router>' . $a( 'vr2', '<interface><member>ethernet9/9</member></interface>' ) . '</virtual-router></network>' );
    foreach( array( 'bare' => '', 'text' => '<destination>abc</destination><nexthop><ip-address>xyz</ip-address></nexthop>', 'nexthop-empty' => '<destination>10.0.0.0/8</destination><nexthop/>', 'object-missing' => '<destination>nope-object</destination><interface>ethernet9/9</interface>',
        'metric-text' => '<destination>10.0.0.0/8</destination><nexthop><ip-address>10.0.0.1</ip-address></nexthop><metric>abc</metric>', 'nexthop-vr-missing' => '<destination>10.0.0.0/8</destination><nexthop><next-vr>nope</next-vr></nexthop>', 'discard' => '<destination>10.0.0.0/8</destination><nexthop><discard/></nexthop>' ) as $k => $v )
        $net['route-' . $k] = '<network><virtual-router>' . $a( 'vr1', '<routing-table><ip><static-route>' . $a( 'r1', $v ) . '</static-route></ip></routing-table>' ) . '</virtual-router></network>';
    $net += array( 'vr-table-empty' => '<network><virtual-router>' . $a( 'vr1', '<routing-table/>' ) . '</virtual-router></network>', 'vr-ipv6-bare' => '<network><virtual-router>' . $a( 'vr1', '<routing-table><ipv6><static-route>' . $a( 'r1', '' ) . '</static-route></ipv6></routing-table>' ) . '</virtual-router></network>',
        'lr-bare' => '<network><logical-router>' . $a( 'lr1', '' ) . $a( 'lr2', '<vrf><entry name="default"/><entry/></vrf>' ) . '</logical-router></network>',
        'vwire-bare' => '<network><virtual-wire>' . $a( 'vw1', '' ) . '</virtual-wire></network>', 'vwire-one-missing' => '<network><virtual-wire>' . $a( 'vw2', '<interface1>ethernet9/8</interface1>' ) . '</virtual-wire></network>',
        'ike-gw-bare' => '<network><ike><gateway>' . $a( 'gw1', '' ) . '</gateway></ike></network>', 'ike-gw-refs' => '<network><ike><gateway>' . $a( 'gw1', '<local-address><interface>ethernet9/9</interface></local-address><protocol><ikev1><ike-crypto-profile>nope</ike-crypto-profile></ikev1></protocol><peer-address/><authentication/>' ) . '</gateway></ike></network>',
        'ike-profiles-bare' => '<network><ike><crypto-profiles><ike-crypto-profiles>' . $a( 'c1', '' ) . '</ike-crypto-profiles><ipsec-crypto-profiles>' . $a( 'c2', '' ) . $a( 'c3', '<esp/>' ) . $a( 'c4', '<ah/>' ) . '</ipsec-crypto-profiles></crypto-profiles></ike></network>',
        'ipsec-bare' => '<network><tunnel><ipsec>' . $a( 't1', '' ) . '</ipsec></tunnel></network>', 'ipsec-refs' => '<network><tunnel><ipsec>' . $a( 't2', '<auto-key><ike-gateway><entry name="nope"/></ike-gateway><proxy-id><entry name="p1"/><entry/></proxy-id><ipsec-crypto-profile>nope</ipsec-crypto-profile></auto-key><tunnel-interface>tunnel.9</tunnel-interface>' ) . '</ipsec></tunnel></network>',
        'ipsec-manual' => '<network><tunnel><ipsec>' . $a( 't3', '<manual-key/>' ) . $a( 't4', '<global-protect-satellite/>' ) . '</ipsec></tunnel></network>', 'gre-bare' => '<network><tunnel><gre>' . $a( 'g1', '' ) . '</gre></tunnel></network>', 'gp-gateway-bare' => '<network><tunnel><global-protect-gateway>' . $a( 'g1', '' ) . '</global-protect-gateway></tunnel></network>',
        'dhcp' => '<network><dhcp><interface>' . $a( 'ethernet9/9', '' ) . $a( 'ethernet1/1', '<server/>' ) . $a( 'ethernet1/2', '<server><ip-pool><member>abc</member></ip-pool><reserved><entry/></reserved></server><relay/>' ) . '</interface></dhcp></network>',
        'net-profiles-bare' => '<network><profiles><zone-protection-profile>' . $a( 'zp1', '' ) . '</zone-protection-profile><interface-management-profile>' . $a( 'm1', '' ) . $a( 'm2', '<permitted-ip><entry/><entry name="abc"/></permitted-ip>' ) . '</interface-management-profile></profiles></network>',
        'shared-gateway' => '<network><shared-gateway>' . $a( 'sg1', '' ) . '<entry/></shared-gateway></network>', 'network-empty' => '<network/>', 'network-unknown' => '<network><bogus><entry name="x"/></bogus></network>' );
    foreach( $net as $k => $v ) $one['net-' . $k] = array( '', $v );
    $prof = function( $v ) { return '<profiles>' . $v . '</profiles>'; };
    foreach( array( 'virus-bare' => '<virus>' . $a( 'p1', '' ) . '</virus>', 'virus-decoder' => '<virus>' . $a( 'p1', '<decoder/>' ) . $a( 'p2', '<decoder><entry/><entry name="bogus"><action>x</action></entry></decoder><mlav-engine-filebased-enabled><entry/></mlav-engine-filebased-enabled><threat-exception><entry/></threat-exception>' ) . '</virus>',
        'spyware-bare' => '<spyware>' . $a( 'p1', '' ) . '</spyware>', 'spyware-empty-parts' => '<spyware>' . $a( 'p1', '<rules/><botnet-domains/><threat-exception/>' ) . '</spyware>', 'spyware-rule-bare' => '<spyware>' . $a( 'p1', '<rules><entry name="x"/><entry/></rules>' ) . '</spyware>',
        'spyware-dns' => '<spyware>' . $a( 'p1', '<botnet-domains><lists><entry name="nope"/><entry/></lists><dns-security-categories><entry/><entry name="bogus"/></dns-security-categories><sinkhole/><whitelist><entry/></whitelist></botnet-domains>' ) . '</spyware>',
        'spyware-exception' => '<spyware>' . $a( 'p1', '<threat-exception><entry name="abc"/><entry name="1"><action/><exempt-ip><entry/></exempt-ip></entry></threat-exception>' ) . '</spyware>',
        'vuln-bare' => '<vulnerability>' . $a( 'p1', '' ) . '</vulnerability>', 'vuln-rule' => '<vulnerability>' . $a( 'p1', '<rules><entry name="x"><severity/><action/><cve/><vendor-id><member/></vendor-id></entry><entry/></rules><threat-exception><entry name="abc"/></threat-exception>' ) . '</vulnerability>',
        'url-bare' => '<url-filtering>' . $a( 'p1', '' ) . '</url-filtering>', 'url-empty-parts' => '<url-filtering>' . $a( 'p1', '<block/><alert><member/></alert><allow><member>nope-category</member></allow><credential-enforcement/><override/><continue/>' ) . '</url-filtering>',
        'url-cred' => '<url-filtering>' . $a( 'p1', '<credential-enforcement><mode/><log-severity>bogus</log-severity><block><member>nope</member></block></credential-enforcement><local-inline-cat>maybe</local-inline-cat><http-header-insertion><entry/></http-header-insertion>' ) . '</url-filtering>',
        'fb-bare' => '<file-blocking>' . $a( 'p1', '' ) . '</file-blocking>', 'fb-rule' => '<file-blocking>' . $a( 'p1', '<rules><entry name="x"/><entry name="y"><application/><file-type><member/></file-type><direction>sideways</direction><action/></entry><entry/></rules>' ) . '</file-blocking>',
        'wf-bare' => '<wildfire-analysis>' . $a( 'p1', '' ) . '</wildfire-analysis>', 'wf-rule' => '<wildfire-analysis>' . $a( 'p1', '<rules><entry name="x"/><entry/></rules>' ) . '</wildfire-analysis>',
        'customurl-bare' => '<custom-url-category>' . $a( 'p1', '' ) . '</custom-url-category>', 'customurl-odd' => '<custom-url-category>' . $a( 'p1', '<list/><type>bogus</type>' ) . $a( 'p2', '<list><member></member></list>' ) . '</custom-url-category>',
        'data-bare' => '<data-filtering>' . $a( 'p1', '' ) . $a( 'p2', '<rules><entry name="x"/></rules>' ) . '</data-filtering>', 'dnssec-bare' => '<dns-security>' . $a( 'p1', '' ) . $a( 'p2', '<botnet-domains/>' ) . '</dns-security>',
        'decryption-bare' => '<decryption>' . $a( 'p1', '' ) . $a( 'p2', '<ssl-forward-proxy/><ssl-inbound-proxy/><ssl-no-proxy/><ssl-protocol-settings/><ssh-proxy/>' ) . '</decryption>', 'hip' => '<hip-objects>' . $a( 'h1', '' ) . '</hip-objects><hip-profiles>' . $a( 'hp1', '' ) . $a( 'hp2', '<match></match>' ) . '</hip-profiles>',
        'saas-ai' => '<saas-security>' . $a( 'p1', '' ) . '</saas-security><ai-security>' . $a( 'p2', '' ) . '</ai-security><sdwan-path-quality>' . $a( 'p3', '' ) . '</sdwan-path-quality>', 'profiles-unknown' => '<bogus-profile>' . $a( 'p1', '' ) . '</bogus-profile>', 'profiles-noname' => '<virus><entry/></virus>' ) as $k => $v )
        $one['prof-' . $k] = array( $prof( $v ) );
    foreach( array( 'bare' => '', 'missing' => '<virus><member>nope</member></virus>', 'empty-kinds' => '<virus/><spyware/><vulnerability/><url-filtering><member/></url-filtering><file-blocking/><wildfire-analysis/><data-filtering/>', 'unknown-kind' => '<bogus><member>x</member></bogus>', 'two-members' => '<virus><member>default</member><member>strict</member></virus>' ) as $k => $v )
        $one['pgroup-' . $k] = array( '<profile-group>' . $a( 'pg1', $v ) . '</profile-group>' . $r1( $full . '<profile-setting><group><member>pg1</member></group></profile-setting>' ) );
    foreach( array( 'tag-color99' => '<tag>' . $a( 't1', '<color>color99</color>' ) . '</tag>', 'tag-color-empty' => '<tag>' . $a( 't1', '<color></color>' ) . '</tag>', 'tag-color-text' => '<tag>' . $a( 't1', '<color>red</color>' ) . '</tag>', 'tag-noname' => '<tag><entry/></tag>',
        'sched-bare' => '<schedule>' . $a( 's1', '' ) . '</schedule>', 'sched-type-empty' => '<schedule>' . $a( 's1', '<schedule-type/>' ) . '</schedule>', 'sched-recurring-empty' => '<schedule>' . $a( 's1', '<schedule-type><recurring/></schedule-type>' ) . '</schedule>',
        'sched-nonrec-bogus' => '<schedule>' . $a( 's1', '<schedule-type><non-recurring><member>bogus</member></non-recurring></schedule-type>' ) . '</schedule>', 'sched-daily-bad' => '<schedule>' . $a( 's1', '<schedule-type><recurring><daily><member>25:99-00:00</member></daily></recurring></schedule-type>' ) . '</schedule>',
        'sched-weekly-empty' => '<schedule>' . $a( 's1', '<schedule-type><recurring><weekly/></recurring></schedule-type>' ) . '</schedule>', 'sched-nonrec-past' => '<schedule>' . $a( 's1', '<schedule-type><non-recurring><member>2001/01/01@00:00-2001/01/02@00:00</member></non-recurring></schedule-type>' ) . '</schedule>',
        'app-bare' => '<application>' . $a( 'a1', '' ) . '</application>', 'app-default-empty' => '<application>' . $a( 'a1', '<default/>' ) . '</application>', 'app-port-text' => '<application>' . $a( 'a1', '<default><port><member>abc</member><member>tcp/</member><member>/80</member></port></default>' ) . '</application>',
        'app-signature' => '<application>' . $a( 'a1', '<signature><entry/><entry name="s"><and-condition/></entry></signature><category/><risk>abc</risk><parent-app>nope</parent-app>' ) . '</application>',
        'appgroup-bare' => '<application-group>' . $a( 'ag1', '' ) . '</application-group>', 'appgroup-missing-self' => '<application-group>' . $a( 'ag2', '<members><member>nope</member><member>ag2</member></members>' ) . '</application-group>',
        'appfilter-bare' => '<application-filter>' . $a( 'af1', '' ) . $a( 'af2', '<category/><risk><member>9</member></risk><tagging/>' ) . '</application-filter>', 'region-bare' => '<region>' . $a( 'R1', '' ) . '</region>', 'region-text' => '<region>' . $a( 'R2', '<address><member>abc</member></address><geo-location/>' ) . '</region>',
        'edl-bare' => '<external-list>' . $a( 'e1', '' ) . '</external-list>', 'edl-type-empty' => '<external-list>' . $a( 'e2', '<type/>' ) . '</external-list>', 'edl-ip-empty' => '<external-list>' . $a( 'e3', '<type><ip/></type>' ) . '</external-list>',
        'edl-recurring-odd' => '<external-list>' . $a( 'e4', '<type><url><url></url><recurring><bogus/></recurring><certificate-profile>nope</certificate-profile></url></type>' ) . '</external-list>', 'edl-unknown-type' => '<external-list>' . $a( 'e5', '<type><bogus/></type>' ) . '</external-list>',
        'log-profile-bare' => '<log-settings><profiles>' . $a( 'l1', '' ) . $a( 'l2', '<match-list><entry/><entry name="m"/></match-list>' ) . '</profiles></log-settings>', 'log-settings-empty' => '<log-settings/>',
        'threats-custom' => '<threats><vulnerability>' . $a( '41000', '' ) . $a( 'abc', '' ) . '</vulnerability><spyware>' . $a( '15000', '<severity>bogus</severity>' ) . '</spyware></threats>', 'authentication-object' => '<authentication-object>' . $a( 'a1', '' ) . '</authentication-object>',
        'gp' => '<global-protect><global-protect-portal>' . $a( 'p1', '' ) . '</global-protect-portal><global-protect-gateway>' . $a( 'g1', '' ) . '</global-protect-gateway></global-protect>', 'certificate' => '<certificate>' . $a( 'c1', '' ) . '</certificate><certificate-profile>' . $a( 'cp1', '' ) . '</certificate-profile><ssl-tls-service-profile>' . $a( 's1', '' ) . '</ssl-tls-service-profile>',
        'dynamic-user-group' => '<dynamic-user-group>' . $a( 'd1', '' ) . '</dynamic-user-group>', 'import-missing' => '<import><network><interface><member>ethernet9/9</member><member></member></interface><virtual-router><member>nope</member></virtual-router></network></import>', 'import-empty' => '<import/>', 'unknown-section' => '<unknown-thing><entry name="x"/></unknown-thing>' ) as $k => $v )
        $one['obj-' . $k] = array( $v );
    $cases = array();
    foreach( $one as $k => $v )
        $cases[$k] = $fw( $v[0], '<shared/>', $v[1] ?? '' );
    $cases += array(
     'file-empty' => '', 'file-not-xml' => "hello\nworld\n", 'file-truncated' => substr( $fw( '<address>' . $a( 'h1', '<ip-netmask>10.0.0.1/32</ip-netmask>' ) . '</address>' ), 0, 150 ), 'file-other-root' => '<foo><bar/></foo>', 'file-json' => '{"config":{}}',
     'file-config-empty' => '<config/>', 'file-config-version-only' => '<config version="11.1.0"/>', 'file-devices-empty' => '<config version="11.1.0"><devices/></config>', 'file-device-entry-empty' => '<config version="11.1.0"><devices><entry name="localhost.localdomain"/></devices></config>',
     'file-shared-only' => '<config version="11.1.0"><shared/></config>', 'file-no-shared' => $fw( '<address>' . $a( 'h1', '<ip-netmask>10.0.0.1/32</ip-netmask>' ) . '</address>', '' ), 'file-vsys-empty' => $fw( '' ), 'file-no-version' => str_replace( ' version="11.1.0"', '', $fw( '' ) ),
     'file-version-text' => str_replace( '11.1.0', 'abc', $fw( '' ) ), 'file-version-old' => str_replace( '11.1.0', '6.1.0', $fw( '<address>' . $a( 'h1', '<ip-netmask>10.0.0.1/32</ip-netmask>' ) . '</address>' ) ), 'file-version-future' => str_replace( '11.1.0', '99.9.9', $fw( '' ) ),
     'file-vsys-noname' => '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><vsys><entry/></vsys></entry></devices></config>', 'file-vsys-twice' => '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1"/><entry name="vsys1"/></vsys></entry></devices></config>',
     'file-vsys-list-empty' => '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><vsys/></entry></devices></config>', 'file-two-devices' => '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1"/></vsys></entry><entry name="other"/></devices></config>',
     'file-bom-comment-cdata' => "\xEF\xBB\xBF" . $fw( '<!-- c --><address>' . $a( 'h &amp; &lt;1&gt;', '<ip-netmask>10.0.0.1/32</ip-netmask><description><![CDATA[ a <b> ]]></description>' ) . $a( 'h &quot;q&quot; \'s\'', '<ip-netmask>10.0.0.2/32</ip-netmask>' ) . $a( 'ü-ä-日本', '<ip-netmask>10.0.0.3/32</ip-netmask>' )
         . $a( ' lead trail ', '<ip-netmask> 10.0.0.4/32 </ip-netmask>' ) . $a( str_repeat( 'x', 300 ), '<ip-netmask>10.0.0.5/32</ip-netmask>' ) . $a( 'a/b', '<ip-netmask>10.0.0.6/32</ip-netmask>' ) . $a( '$var', '<ip-netmask>10.0.0.7/32</ip-netmask>' ) . '</address>' ),
     'file-latin1' => '<?xml version="1.0" encoding="ISO-8859-1"?>' . $fw( '<address>' . $a( "h-\xFC", '<ip-netmask>10.0.0.1/32</ip-netmask>' ) . '</address>' ), 'file-whitespace' => "\n\n  " . str_replace( '><', ">\n   <", $fw( '<address>' . $a( 'h1', "\n<ip-netmask>\n10.0.0.1/32\n</ip-netmask>\n" ) . '</address>' ) ),
     'file-response-wrapper' => '<response status="success"><result>' . $fw( '' ) . '</result></response>',
     'pano-broken-dg' => '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><device-group><entry name="A"/><entry name="B"><devices><entry name="0099"/><entry/></devices></entry></device-group></entry></devices><readonly><devices><entry name="localhost.localdomain"><device-group><entry name="A"><parent-dg>nope</parent-dg></entry><entry name="B"><parent-dg>B</parent-dg></entry><entry name="C"><parent-dg>A</parent-dg></entry></device-group></entry></devices></readonly></config>',
     'pano-dg-noname' => '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><device-group><entry name="A"/><entry/></device-group></entry></devices></config>',
     'pano-template-bare' => '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><device-group/><template><entry name="T"/><entry name="T2"><config/></entry><entry name="T3"><config><devices/></config></entry><entry name="T4"><config><devices><entry name="localhost.localdomain"/></devices></config></entry></template></entry></devices></config>',
     'pano-stack-missing-template' => '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><device-group/><template><entry name="T"><config><devices><entry name="localhost.localdomain"/></devices></config></entry></template><template-stack><entry name="S"><templates><member>nope</member><member>T</member></templates></entry></template-stack></entry></devices></config>',
     'pano-stack-bare' => '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><device-group/><template/><template-stack><entry name="S2"/><entry name="S3"><templates/><devices><entry/></devices></entry><entry/></template-stack></entry></devices></config>',
     'pano-variable-odd' => '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><device-group/><template><entry name="T"><variable><entry name="$a"/><entry name="novar"><type><ip-netmask>abc</ip-netmask></type></entry><entry name="$b"><type/></entry><entry name="$c"><type><bogus>1</bogus></type></entry><entry/></variable><config><devices><entry name="localhost.localdomain"><network><interface><ethernet><entry name="ethernet1/1"><layer3><ip><entry name="$nope"/><entry name="$a"/></ip></layer3></entry></ethernet></interface></network></entry></devices></config></entry></template></entry></devices></config>',
     'pano-dg-loop' => '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><device-group><entry name="A"/><entry name="B"/></device-group></entry></devices><readonly><devices><entry name="localhost.localdomain"><device-group><entry name="A"><parent-dg>B</parent-dg></entry><entry name="B"><parent-dg>A</parent-dg></entry></device-group></entry></devices></readonly></config>',
     'pano-no-readonly' => '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><device-group><entry name="A"><address>' . $a( 'h1', '<ip-netmask>10.0.0.1/32</ip-netmask>' ) . '</address></entry></device-group></entry></devices></config>',
     'pano-empty-parts' => '<config version="11.1.0"><mgt-config/><shared><address/><pre-rulebase/><post-rulebase><security/></post-rulebase></shared><devices><entry name="localhost.localdomain"><device-group/><template/><template-stack/><log-collector-group/></entry></devices><readonly/></config>',
     'pano-dg-rules-odd' => '<config version="11.1.0"><shared/><devices><entry name="localhost.localdomain"><device-group><entry name="A"><pre-rulebase><security><rules><entry name="r1"><target><devices><entry name="nope"><vsys><entry/></vsys></entry></devices><negate>maybe</negate></target>' . $full . '</entry></rules></security></pre-rulebase><post-rulebase/><devices><entry name="0001"><vsys><entry name="vsys9"/></vsys></entry></devices></entry></device-group></entry></devices></config>',
     'pano-mgt-devices-odd' => '<config version="11.1.0"><mgt-config><devices><entry/><entry name="0001"><hostname/></entry></devices></mgt-config><shared/><devices><entry name="localhost.localdomain"><device-group><entry name="A"><devices><entry name="0002"/></devices></entry></device-group></entry></devices></config>',
    );

    // the types that read the broken part, by the first word of the name of the configuration; type=stats loads all
    $allTypes = array( 'address', 'service', 'tag', 'rule', 'zone', 'securityprofile', 'securityprofilegroup', 'schedule', 'application', 'device', 'interface', 'routing',
        'virtualwire', 'static-route', 'ike-gateway', 'ike-profile', 'ipsec-profile', 'ipsec-tunnel', 'gre-tunnel', 'dhcp', 'edl' );
    $typesOf = array( 'addr' => array( 'address', 'rule' ), 'agroup' => array( 'address', 'rule' ), 'svc' => array( 'service', 'rule' ), 'sgroup' => array( 'service', 'rule' ), 'rule' => array( 'rule' ),
        'barerule' => array( 'rule' ), 'nat' => array( 'rule' ), 'zone' => array( 'zone', 'rule' ), 'net' => array( 'interface', 'routing', 'virtualwire', 'static-route', 'ike-gateway', 'ike-profile', 'ipsec-profile', 'ipsec-tunnel', 'gre-tunnel', 'dhcp', 'zone' ),
        'prof' => array( 'securityprofile' ), 'pgroup' => array( 'securityprofilegroup', 'rule' ), 'obj' => array( 'tag', 'schedule', 'application', 'edl', 'address' ), 'file' => array( 'address' ), 'pano' => array( 'address', 'rule', 'device', 'interface' ) );
    $only = isset( $opt['case'] ) ? explode( ',', $opt['case'] ) : null;
    $commands = array();
    foreach( $cases as $case => $xml )
    {
        if( $only !== null && count( array_filter( $only, function( $start ) use ( $case ) { return strpos( $case, $start ) === 0; } ) ) == 0 )
            continue;
        file_put_contents( $dir . '/' . $case . '.xml', $xml );
        $types = ( $opt['types'] ?? '' ) === 'all' ? $allTypes : $typesOf[explode( '-', $case )[0]];
        foreach( array_merge( array( 'stats' ), $types ) as $type )
            $commands[$case . ' | type=' . $type] = $cli . ' type=' . $type . ' in=' . escapeshellarg( $case . '.xml' )
                . ( $type == 'stats' ? '' : ' location=any actions=display' ) . ( $type == 'rule' ? ' ruletype=any' : '' ) . ' shadow-ignoreinvalidaddressobjects';
    }
    echo count( $cases ) . ' broken configurations, ' . count( $commands ) . " runs\n";
    $crashes += brokenInputSummary( 'broken configurations', brokenInputRun( $commands, $dir, $jobsAtOnce, 120 ), $verbose );
}

//
// part 2: broken arguments
//
if( !isset( $opt['part'] ) || $opt['part'] == '2' )
{
    file_put_contents( $dir . '/fw.xml', platformTestFirewallXml() );
    file_put_contents( $dir . '/pano.xml', platformTestPanoramaXml() );
    file_put_contents( $dir . '/empty.txt', '' );
    file_put_contents( $dir . '/bin.txt', random_bytes( 300 ) );
    @mkdir( $dir . '/sub' );
    $calls = array(
     'no arguments' => '', 'type only' => 'type=address', 'unknown type' => 'type=nope in=fw.xml', 'type empty' => 'type= in=fw.xml', 'type twice' => 'type=address type=rule in=fw.xml actions=display',
     'no in' => 'type=address actions=display', 'in missing file' => 'type=address in=nope.xml actions=display', 'in is a folder' => 'type=address in=. actions=display', 'in empty' => 'type=address in= actions=display',
     'in api without host' => 'type=address in=api:// actions=display', 'in scm-export missing' => 'type=address in=scm-export://nope-folder actions=display', 'in unknown scheme' => 'type=address in=bogus://x actions=display',
     'out in a new folder' => 'type=address in=fw.xml out=new/dir/o.xml actions=display', 'out is a folder' => 'type=address in=fw.xml out=sub actions=display', 'out same as in' => 'type=address in=fw.xml out=fw.xml actions=display',
     'unknown argument' => 'type=address in=fw.xml bogus=1 actions=display', 'argument without value' => 'type=address in=fw.xml location actions=display', 'unknown action' => 'type=address in=fw.xml actions=nope', 'actions empty' => 'type=address in=fw.xml actions=',
     'action missing argument' => 'type=address in=fw.xml actions=name-rename', 'action too many arguments' => 'type=address in=fw.xml actions=display:a,b,c,d,e,f,g', 'action empty argument' => 'type=address in=fw.xml actions=name-addprefix:', 'two actions second unknown' => 'type=address in=fw.xml actions=display/nope',
     'actions trailing slash' => 'type=address in=fw.xml actions=display/', 'actions double slash' => 'type=address in=fw.xml actions=display//display', 'action colon only' => 'type=address in=fw.xml actions=:', 'action bool text' => 'type=address in=fw.xml actions=delete-force:maybe',
     'location missing' => 'type=address in=fw.xml location=nope actions=display', 'location empty' => 'type=address in=fw.xml location= actions=display', 'location list with missing' => 'type=address in=fw.xml location=vsys1,nope actions=display', 'location on panorama child' => 'type=address in=pano.xml location=DG-TOP:nope actions=display',
     'filter unknown field' => 'type=address in=fw.xml actions=display "filter=(nope eq 1)"', 'filter unknown operator' => 'type=address in=fw.xml actions=display "filter=(name nope x)"', 'filter unbalanced' => 'type=address in=fw.xml actions=display "filter=((name eq x)"',
     'filter unbalanced close' => 'type=address in=fw.xml actions=display "filter=(name eq x))"', 'filter empty' => 'type=address in=fw.xml actions=display "filter="', 'filter empty parens' => 'type=address in=fw.xml actions=display "filter=()"', 'filter no parens' => 'type=address in=fw.xml actions=display "filter=name eq x"',
     'filter dangling and' => 'type=address in=fw.xml actions=display "filter=(name eq x) and"', 'filter double operator' => 'type=address in=fw.xml actions=display "filter=(name eq x) and or (name eq y)"', 'filter not alone' => 'type=address in=fw.xml actions=display "filter=!"',
     'filter bad regex' => 'type=address in=fw.xml actions=display "filter=(name regex /[/)"', 'filter regex no slashes' => 'type=address in=fw.xml actions=display "filter=(name regex abc)"', 'filter number text' => 'type=address in=fw.xml actions=display "filter=(refcount > abc)"',
     'filter missing value' => 'type=address in=fw.xml actions=display "filter=(name eq)"', 'filter extra value' => 'type=address in=fw.xml actions=display "filter=(name eq a b c)"', 'filter ip text' => 'type=address in=fw.xml actions=display "filter=(value ip4.included-in abc)"',
     'filter file missing' => 'type=address in=fw.xml actions=display "filter=(name is.in.file nope.txt)"', 'filter file empty' => 'type=address in=fw.xml actions=display "filter=(name is.in.file empty.txt)"', 'filter file binary' => 'type=address in=fw.xml actions=display "filter=(name is.in.file bin.txt)"',
     'filter subquery missing' => 'type=rule in=fw.xml actions=display "filter=(src has.from.query subquery9)"', 'filter subquery broken' => 'type=rule in=fw.xml actions=display "filter=(src has.from.query subquery1)" "subquery1=(nope"', 'filter very long' => 'type=address in=fw.xml actions=display "filter=' . implode( ' or ', array_fill( 0, 400, '(name eq x)' ) ) . '"',
     'filter deep nesting' => 'type=address in=fw.xml actions=display "filter=' . str_repeat( '(', 60 ) . 'name eq x' . str_repeat( ')', 60 ) . '"', 'filter date text' => 'type=rule in=fw.xml actions=display "filter=(timestamp-last-hit.fast > abc)"', 'filter object missing' => 'type=rule in=fw.xml actions=display "filter=(src has nope)"',
     'ruletype unknown' => 'type=rule in=fw.xml ruletype=nope actions=display', 'ruletype empty' => 'type=rule in=fw.xml ruletype= actions=display', 'ruletype list with unknown' => 'type=rule in=fw.xml ruletype=security,nope actions=display',
     'export empty name' => 'type=address in=fw.xml actions=exporttoexcel:', 'export unknown option' => 'type=address in=fw.xml actions=exporttoexcel:x.html,Nope',
     'from-file missing' => 'type=address in=fw.xml actions=create-address-from-file:nope.txt', 'from-file empty' => 'type=address in=fw.xml actions=create-address-from-file:empty.txt', 'from-file binary' => 'type=address in=fw.xml actions=create-address-from-file:bin.txt',
     'rename to existing' => 'type=address in=fw.xml location=vsys1 actions=name-rename:h-1 "filter=(name eq n-1)"', 'rename to empty' => 'type=address in=fw.xml actions=name-rename:', 'rename with slash' => 'type=address in=fw.xml actions=name-rename:a$$b "filter=(name eq n-1)"',
     'value-set text' => 'type=address in=fw.xml actions=value-set:abc "filter=(name eq h-1)"', 'value-set on group' => 'type=address in=fw.xml actions=value-set:10.0.0.1 "filter=(name eq ag-1)"', 'move to missing' => 'type=address in=fw.xml actions=move:nope "filter=(name eq h-1)"',
     'move to itself' => 'type=address in=fw.xml location=vsys1 actions=move:vsys1 "filter=(name eq h-1)"', 'replace with itself' => 'type=address in=fw.xml actions=replacewithobject:h-1 "filter=(name eq h-1)"', 'delete used' => 'type=address in=fw.xml actions=delete "filter=(name eq h-1)"',
     'rule move after itself' => 'type=rule in=fw.xml actions=position-move-after:r-pre-1 "filter=(name eq r-pre-1)"', 'rule move after missing' => 'type=rule in=fw.xml actions=position-move-after:nope "filter=(name eq r-pre-1)"', 'rule clone to existing name' => 'type=rule in=fw.xml actions=clone:yes, "filter=(name eq r-pre-1)"',
     'rule src-add missing' => 'type=rule in=fw.xml actions=src-add:nope "filter=(name eq r-pre-1)"', 'rule service-add on nat' => 'type=rule in=fw.xml ruletype=nat actions=service-add:svc-tcp', 'rule tag-add missing' => 'type=rule in=fw.xml actions=tag-add:nope "filter=(name eq r-pre-1)"',
     'stats with actions' => 'type=stats in=fw.xml actions=nope', 'stats location missing' => 'type=stats in=fw.xml location=nope', 'help' => 'type=address help', 'listactions' => 'type=address listactions', 'listfilters' => 'type=rule listfilters', 'version' => 'version',
     'debugapi without api' => 'type=address in=fw.xml debugapi actions=display', 'shadow-json' => 'type=address in=fw.xml shadow-json actions=nope', 'shadow-json bad filter' => 'type=address in=fw.xml shadow-json actions=display "filter=(nope"', 'outputformatset' => 'type=address in=fw.xml outputformatset=set.txt actions=display',
     'loadplugin missing' => 'type=address in=fw.xml loadplugin=nope.php actions=display', 'apitimeout text' => 'type=address in=fw.xml apitimeout=abc actions=display', 'template missing' => 'type=zone in=pano.xml template=nope actions=display', 'merger bad location' => 'type=address-merger in=fw.xml location=nope',
     'merger bad dupalgorithm' => 'type=address-merger in=fw.xml location=any dupalgorithm=nope', 'merger pickfilter broken' => 'type=address-merger in=fw.xml location=any "pickfilter=(nope"', 'diff one file' => 'type=diff file1=fw.xml', 'diff missing file' => 'type=diff file1=fw.xml file2=nope.xml',
     'diff not xml' => 'type=diff file1=fw.xml file2=empty.txt', 'upload without out' => 'type=upload in=fw.xml', 'playbook missing' => 'type=playbook in=fw.xml json=nope.json', 'playbook not json' => 'type=playbook in=fw.xml json=empty.txt', 'playbook binary' => 'type=playbook in=fw.xml json=bin.txt',
     'xml-issue' => 'type=xml-issue in=fw.xml', 'config-size' => 'type=config-size in=fw.xml', 'override-finder on firewall' => 'type=override-finder in=fw.xml', 'appid-enabler' => 'type=appid-enabler in=fw.xml',
    );
    $commands = array();
    foreach( $calls as $title => $arguments )
        $commands[$title . ' | ' . substr( $arguments, 0, 110 )] = $cli . ' ' . $arguments;
    echo "\n" . count( $commands ) . " calls with broken arguments\n";
    $crashes += brokenInputSummary( 'broken arguments', brokenInputRun( $commands, $dir, $jobsAtOnce, 90 ), $verbose );
}

cliTestRemoveFolder( $dir );
echo "\n" . ( $crashes == 0 ? 'no PHP error' : $crashes . ' runs with a PHP error' ) . "\n";
exit( $crashes == 0 ? 0 : 1 );
