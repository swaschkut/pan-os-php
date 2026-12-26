<?php
/**
 * Shared by tests/test_actions_platforms.php and tests/test_filters_platforms.php: the synthetic configurations of the
 * three platforms ( SCM export, Panorama, firewall - the same objects and rules ) and the parallel CLI runner that
 * sorts every run into ok / crash ( PHP error ) / refused ( error of pan-os-php ). No customer data.
 */
require_once __DIR__ . '/scm_test_export.php';

/**
 * the configurations, written below $dir; per platform: 'in' ( argument in= ), 'location' ( a location above the
 * one of the objects, for arguments like move:<location> ), 'ruletype'
 * @return array platform => array( 'in' => …, 'location' => … )
 */
function platformTestConfigs(string $dir): array
{
    scmTestWriteExport($dir . '/scm/1234567890/20261217-000000');
    file_put_contents($dir . '/panorama.xml', platformTestPanoramaXml());
    file_put_contents($dir . '/firewall.xml', platformTestFirewallXml());
    return array(
        'scm' => array('in' => 'scm-export://' . $dir . '/scm/1234567890/20261217-000000', 'location' => 'ngfw-shared'),
        'panorama' => array('in' => $dir . '/panorama.xml', 'location' => 'DG-TOP'),
        'firewall' => array('in' => $dir . '/firewall.xml', 'location' => 'shared'),
    );
}

/**
 * the configurations a test runs on, by its argument platform=: not given - scm, panorama, firewall; 'all' - these
 * and the further ones; else the names given
 * @return array platform => array( 'in' => …, 'location' => …, 'like' => the one of the three it is a kind of )
 */
function platformTestSelectedConfigs(string $dir): array
{
    $configs = platformTestConfigs($dir);
    foreach( $configs as $name => $config )
        $configs[$name]['like'] = $name;
    if( !isset(PH::$args['platform']) )
        return $configs;
    $more = platformTestMoreNames();
    $only = array_map('trim', explode(',', PH::$args['platform']));
    if( in_array('all', $only) )
        $only = array_merge(array_keys($configs), $more);
    foreach( $only as $p )
        if( !isset($configs[$p]) && !in_array($p, $more) )
            derr("platform '{$p}' unknown - supported: " . implode(',', array_merge(array_keys($configs), $more)) . ",all", null, FALSE);
    $configs += platformTestMoreConfigs($dir, array_intersect($more, $only));
    return array_intersect_key($configs, array_flip($only));
}

/** the names of the further platforms of platformTestMoreConfigs() */
function platformTestMoreNames(): array
{
    return array('panorama-stack', 'firewall-multivsys', 'fawkes');
}

/**
 * Further configurations, run only when asked for ( platform=all or by name ): what the three above do not hold.
 *  - panorama-stack: a Panorama with a managed firewall, two templates, a template stack, template variables ( also
 *    overridden per device ), interfaces / virtual router / zones in the template, a rule with a target
 *  - firewall-multivsys: a firewall with two vsys ( the second one with an object that shadows a shared one ),
 *    layer3 and virtual-wire interfaces, a virtual router with a static route, a virtual wire
 *  - fawkes: the SCM tenant as a configuration in the Fawkes format ( the XML of type=scm-export-xml with the Fawkes
 *    version attribute )
 * @param string[] $names the platforms to write
 * @return array platform => array( 'in' => …, 'location' => … )
 */
function platformTestMoreConfigs(string $dir, array $names): array
{
    $configs = array();
    if( in_array('panorama-stack', $names) )
    {
        file_put_contents($dir . '/panorama-stack.xml', platformTestPanoramaXml(TRUE));
        $configs['panorama-stack'] = array('in' => $dir . '/panorama-stack.xml', 'location' => 'DG-TOP', 'like' => 'panorama');
    }
    if( in_array('firewall-multivsys', $names) )
    {
        file_put_contents($dir . '/firewall-multivsys.xml', platformTestFirewallMultiVsysXml());
        $configs['firewall-multivsys'] = array('in' => $dir . '/firewall-multivsys.xml', 'location' => 'shared', 'like' => 'firewall');
    }
    if( in_array('fawkes', $names) )
    {
        $export = $dir . '/scm/1234567890/20261217-000000';
        if( !is_dir($export) )
            scmTestWriteExport($export);
        $out = array();
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(dirname(__DIR__) . '/utils/pan-os-php.php') . ' type=scm-export-xml in=' . escapeshellarg('scm-export://' . $export)
            . ' out=' . escapeshellarg($dir . '/scm.xml') . ' 2>&1', $out, $exit);
        if( $exit !== 0 || !is_file($dir . '/scm.xml') )
            derr("the SCM tenant could not be written as XML for the platform 'fawkes': " . implode(' ', array_slice($out, -3)), null, FALSE);
        $xml = preg_replace('/<config ([^>]*)buckbeak="[^"]*"/', '<config $1fawkes-config-version="3"', file_get_contents($dir . '/scm.xml'), 1, $count);
        if( $count !== 1 )
            derr("the XML of the SCM tenant has no version attribute to turn into the one of Fawkes", null, FALSE);
        file_put_contents($dir . '/fawkes.xml', $xml);
        $configs['fawkes'] = array('in' => $dir . '/fawkes.xml', 'location' => 'ngfw-shared', 'like' => 'scm');
    }
    return $configs;
}

/** the objects of a location as PAN-OS XML ( the same objects as the SCM export ) */
function platformTestObjectsXml(string $kind): string
{
    if( $kind == 'top' )
        return '<tag><entry name="tag-all"><color>color1</color></entry></tag>'
            . '<address><entry name="h-all"><ip-netmask>192.0.2.1/32</ip-netmask></entry></address>';
    if( $kind == 'obj' )
        return '<tag><entry name="tag-obj"/></tag>'
            . '<address><entry name="h-1"><ip-netmask>192.0.2.10/32</ip-netmask><tag><member>tag-obj</member></tag></entry>'
            . '<entry name="n-1"><ip-netmask>198.51.100.0/24</ip-netmask><description>a network</description></entry>'
            . '<entry name="r-1"><ip-range>203.0.113.1-203.0.113.9</ip-range></entry>'
            . '<entry name="f-1"><fqdn>www.example.com</fqdn></entry>'
            . '<entry name="h-dup"><ip-netmask>192.0.2.10/32</ip-netmask></entry></address>'
            . '<address-group><entry name="ag-1"><static><member>h-1</member><member>n-1</member></static></entry>'
            . '<entry name="ag-nested"><static><member>ag-1</member><member>r-1</member></static></entry>'
            . '<entry name="ag-dyn"><dynamic><filter>\'tag-obj\'</filter></dynamic></entry></address-group>'
            . '<service><entry name="svc-tcp"><protocol><tcp><port>8080</port></tcp></protocol></entry>'
            . '<entry name="svc-udp"><protocol><udp><port>53</port></udp></protocol></entry>'
            . '<entry name="svc-range"><protocol><tcp><port>1000-2000</port><source-port>1024</source-port></tcp></protocol></entry></service>'
            . '<service-group><entry name="sg-1"><members><member>svc-tcp</member><member>svc-udp</member></members></entry></service-group>'
            . '<schedule><entry name="sched-1"><schedule-type><recurring><daily><member>08:00-17:00</member></daily></recurring></schedule-type></entry></schedule>'
            . '<external-list><entry name="edl-1"><type><ip><url>https://edl.example.com/list.txt</url><recurring><hourly/></recurring></ip></type></entry></external-list>'
            . '<application-group><entry name="appg-1"><members><member>ssl</member><member>web-browsing</member></members></entry></application-group>'
            . '<application-filter><entry name="appf-1"><category><member>networking</member></category></entry></application-filter>'
            . '<log-settings><profiles><entry name="lfp-1"/></profiles></log-settings>'
            . '<profile-group><entry name="pg-1"/></profile-group>'
            . '<profiles><custom-url-category><entry name="urlcat-1"><type>URL List</type><list><member>www.example.com</member></list></entry></custom-url-category></profiles>';
    return '';
}

/** security rules ( + decryption, NAT ) as PAN-OS XML */
function platformTestRulesXml(string $zoneFrom, string $zoneTo): string
{
    $rule = function( $n, $src, $dst, $svc, $extra = '' ) use ( $zoneFrom, $zoneTo ) {
        return '<entry name="' . $n . '"><from><member>' . $zoneFrom . '</member></from><to><member>' . $zoneTo . '</member></to>'
            . '<source>' . $src . '</source><destination>' . $dst . '</destination><service>' . $svc . '</service>'
            . '<application><member>any</member></application><category><member>any</member></category><source-user><member>any</member></source-user>'
            . '<action>allow</action>' . $extra . '</entry>';
    };
    $m = function( ...$names ) { return implode('', array_map(function( $x ) { return '<member>' . $x . '</member>'; }, $names)); };
    // a rule of another rule type: zones ( or $zones ), source h-1, destination any, and what the type needs
    $other = function( $type, $n, $more, $zones = null ) use ( $zoneFrom, $zoneTo ) {
        if( $zones === null )
            $zones = '<from><member>' . $zoneFrom . '</member></from><to><member>' . $zoneTo . '</member></to>';
        return '<' . $type . '><rules><entry name="' . $n . '">' . $zones
            . '<source><member>h-1</member></source><destination><member>any</member></destination>' . $more . '</entry></rules></' . $type . '>';
    };
    return '<security><rules>'
        . $rule('r-pre-1', $m('h-1'), $m('ag-1'), $m('svc-tcp'), '<tag><member>tag-obj</member></tag><log-setting>lfp-1</log-setting>')
        . $rule('r-pre-2', $m('any'), $m('h-all'), $m('sg-1'))
        . $rule('r-pre-3', $m('n-1'), $m('f-1'), $m('application-default'), '<disabled>yes</disabled>')
        . '</rules></security>'
        . '<decryption><rules><entry name="d-1"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source>'
        . '<destination><member>any</member></destination><service><member>any</member></service><category><member>any</member></category>'
        . '<source-user><member>any</member></source-user><action>no-decrypt</action><type><ssl-forward-proxy/></type></entry></rules></decryption>'
        . '<nat><rules><entry name="nat-1"><from><member>' . $zoneFrom . '</member></from><to><member>' . $zoneTo . '</member></to>'
        . '<source><member>h-1</member></source><destination><member>any</member></destination><service>any</service></entry></rules></nat>'
        // one rule of every other rule type: an action / a filter of type=rule runs with ruletype=any and meets all of
        // them ( a property that only security rules have must not be read without a check of the rule type )
        . $other('application-override', 'ao-1', '<port>8443</port><protocol>tcp</protocol><application>web-browsing</application>')
        . $other('captive-portal', 'cp-1', '<service><member>any</member></service><category><member>any</member></category><action>no-captive-portal</action>')
        . $other('authentication', 'auth-1', '<service><member>any</member></service><category><member>any</member></category><source-user><member>any</member></source-user>'
            . '<authentication-enforcement>default-web-form</authentication-enforcement>')
        . $other('pbf', 'pbf-1', '<service><member>any</member></service><application><member>any</member></application><source-user><member>any</member></source-user>'
            . '<action><discard/></action>', '<from><zone><member>' . $zoneFrom . '</member></zone></from>')
        . $other('qos', 'qos-1', '<service><member>any</member></service><application><member>any</member></application><category><member>any</member></category>'
            . '<source-user><member>any</member></source-user><action><class>4</class></action>')
        . $other('dos', 'dos-1', '<service><member>any</member></service><source-user><member>any</member></source-user><action><deny/></action>',
            '<from><zone><member>' . $zoneFrom . '</member></zone></from><to><zone><member>' . $zoneTo . '</member></zone></to>')
        . $other('tunnel-inspect', 'ti-1', '<application><member>any</member></application><source-user><member>any</member></source-user>')
        . $other('network-packet-broker', 'npb-1', '<service><member>any</member></service><application><member>any</member></application><category><member>any</member></category>'
            . '<source-user><member>any</member></source-user>')
        . $other('sdwan', 'sdwan-1', '<service><member>any</member></service><application><member>any</member></application><source-user><member>any</member></source-user>');
}

/** Panorama: shared ( tag-all, h-all ) > DG-TOP > DG-OBJ ( objects ) > DG-RULES ( rules ), a template with zones */
function platformTestPanoramaXml(bool $stack = FALSE): string
{
    if( $stack )
        return platformTestPanoramaStackXml();
    return '<config version="11.1.0"><mgt-config><devices/></mgt-config>'
        . '<shared>' . platformTestObjectsXml('top') . '</shared>'
        . '<devices><entry name="localhost.localdomain"><device-group>'
        . '<entry name="DG-TOP"/>'
        . '<entry name="DG-OBJ">' . platformTestObjectsXml('obj') . '<pre-rulebase><security><rules><entry name="r-obj-1"><from><member>any</member></from><to><member>any</member></to>'
        . '<source><member>h-1</member></source><destination><member>any</member></destination><service><member>svc-udp</member></service><application><member>any</member></application>'
        . '<action>allow</action></entry></rules></security></pre-rulebase></entry>'
        . '<entry name="DG-RULES"><pre-rulebase>' . platformTestRulesXml('zone-1', 'zone-2') . '</pre-rulebase>'
        . '<post-rulebase><security><rules><entry name="r-post-1"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source>'
        . '<destination><member>any</member></destination><service><member>any</member></service><application><member>any</member></application><action>deny</action></entry></rules></security></post-rulebase></entry>'
        . '</device-group><template><entry name="TPL"><config><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">'
        . '<zone><entry name="zone-1"><network><layer3/></network></entry><entry name="zone-2"><network><layer3/></network></entry></zone>'
        . '</entry></vsys></entry></devices></config></entry></template></entry></devices>'
        . '<readonly><devices><entry name="localhost.localdomain"><device-group><entry name="DG-TOP"><id>11</id></entry>'
        . '<entry name="DG-OBJ"><id>12</id><parent-dg>DG-TOP</parent-dg></entry><entry name="DG-RULES"><id>13</id><parent-dg>DG-OBJ</parent-dg></entry>'
        . '</device-group></entry></devices></readonly></config>';
}

/**
 * Panorama with a managed firewall: the device groups of platformTestPanoramaXml() ( the firewall in DG-RULES, a rule
 * with this firewall as target ), template TPL ( variables, interfaces, virtual router, zones on interfaces ),
 * template TPL2, template stack STACK ( TPL2, TPL; the firewall with its own value of a variable )
 */
function platformTestPanoramaStackXml(): string
{
    $serial = '001234567890';
    return '<config version="11.1.0"><mgt-config><devices><entry name="' . $serial . '"/></devices></mgt-config>'
        . '<shared>' . platformTestObjectsXml('top') . '</shared>'
        . '<devices><entry name="localhost.localdomain"><device-group>'
        . '<entry name="DG-TOP"/>'
        . '<entry name="DG-OBJ">' . platformTestObjectsXml('obj') . '<pre-rulebase><security><rules><entry name="r-obj-1"><from><member>any</member></from><to><member>any</member></to>'
        . '<source><member>h-1</member></source><destination><member>any</member></destination><service><member>svc-udp</member></service><application><member>any</member></application>'
        . '<action>allow</action></entry></rules></security></pre-rulebase></entry>'
        . '<entry name="DG-RULES"><devices><entry name="' . $serial . '"/></devices><pre-rulebase>' . platformTestRulesXml('zone-1', 'zone-2') . '</pre-rulebase>'
        . '<post-rulebase><security><rules><entry name="r-post-1"><target><devices><entry name="' . $serial . '"/></devices><negate>no</negate></target>'
        . '<from><member>any</member></from><to><member>any</member></to><source><member>any</member></source>'
        . '<destination><member>any</member></destination><service><member>any</member></service><application><member>any</member></application><action>deny</action></entry></rules></security></post-rulebase></entry>'
        . '</device-group><template>'
        . '<entry name="TPL"><variable><entry name="$ip-inside"><type><ip-netmask>10.0.0.1/24</ip-netmask></type></entry>'
        . '<entry name="$gw"><type><ip-netmask>10.0.1.254</ip-netmask></type></entry></variable>'
        . '<config><devices><entry name="localhost.localdomain"><network><interface><ethernet>'
        . '<entry name="ethernet1/1"><layer3><ip><entry name="$ip-inside"/></ip></layer3></entry>'
        . '<entry name="ethernet1/2"><layer3><ip><entry name="10.0.1.1/24"/></ip></layer3></entry></ethernet></interface>'
        . '<virtual-router><entry name="vr1"><interface><member>ethernet1/1</member><member>ethernet1/2</member></interface><routing-table><ip><static-route>'
        . '<entry name="default"><destination>0.0.0.0/0</destination><nexthop><ip-address>$gw</ip-address></nexthop><interface>ethernet1/2</interface></entry>'
        . '</static-route></ip></routing-table></entry></virtual-router></network>'
        . '<vsys><entry name="vsys1"><import><network><interface><member>ethernet1/1</member><member>ethernet1/2</member></interface>'
        . '<virtual-router><member>vr1</member></virtual-router></network></import>'
        . '<zone><entry name="zone-1"><network><layer3><member>ethernet1/1</member></layer3></network></entry>'
        . '<entry name="zone-2"><network><layer3><member>ethernet1/2</member></layer3></network></entry></zone>'
        . '</entry></vsys></entry></devices></config></entry>'
        . '<entry name="TPL2"><config><devices><entry name="localhost.localdomain"><deviceconfig><system><timezone>UTC</timezone></system></deviceconfig>'
        . '<vsys><entry name="vsys1"/></vsys></entry></devices></config></entry>'
        . '</template><template-stack><entry name="STACK"><templates><member>TPL2</member><member>TPL</member></templates>'
        . '<devices><entry name="' . $serial . '"><variable><entry name="$ip-inside"><type><ip-netmask>10.9.0.1/24</ip-netmask></type></entry></variable></entry></devices>'
        . '</entry></template-stack></entry></devices>'
        . '<readonly><devices><entry name="localhost.localdomain"><device-group><entry name="DG-TOP"><id>11</id></entry>'
        . '<entry name="DG-OBJ"><id>12</id><parent-dg>DG-TOP</parent-dg></entry><entry name="DG-RULES"><id>13</id><parent-dg>DG-OBJ</parent-dg></entry>'
        . '</device-group></entry></devices></readonly></config>';
}

/**
 * firewall with two vsys: shared ( tag-all, h-all ), vsys1 ( objects, zones on layer3 interfaces, rules ), vsys2 ( an
 * address that shadows the shared h-all, zones on virtual-wire interfaces, one rule ); virtual router with a static
 * route, a virtual wire, a tunnel interface
 */
function platformTestFirewallMultiVsysXml(): string
{
    return '<config version="11.1.0"><shared>' . platformTestObjectsXml('top') . '</shared>'
        . '<devices><entry name="localhost.localdomain"><deviceconfig><system><hostname>fw-multi</hostname></system></deviceconfig>'
        . '<network><interface><ethernet>'
        . '<entry name="ethernet1/1"><layer3><ip><entry name="10.0.0.1/24"/></ip></layer3></entry>'
        . '<entry name="ethernet1/2"><layer3><ip><entry name="10.0.1.1/24"/></ip></layer3></entry>'
        . '<entry name="ethernet1/3"><virtual-wire/></entry><entry name="ethernet1/4"><virtual-wire/></entry></ethernet>'
        . '<tunnel><units><entry name="tunnel.1"/></units></tunnel></interface>'
        . '<virtual-router><entry name="vr1"><interface><member>ethernet1/1</member><member>ethernet1/2</member><member>tunnel.1</member></interface><routing-table><ip><static-route>'
        . '<entry name="default"><destination>0.0.0.0/0</destination><nexthop><ip-address>10.0.1.254</ip-address></nexthop><interface>ethernet1/2</interface></entry>'
        . '</static-route></ip></routing-table></entry></virtual-router>'
        . '<virtual-wire><entry name="vw1"><interface1>ethernet1/3</interface1><interface2>ethernet1/4</interface2></entry></virtual-wire></network>'
        . '<vsys><entry name="vsys1"><display-name>first</display-name><import><network><interface><member>ethernet1/1</member><member>ethernet1/2</member><member>tunnel.1</member></interface>'
        . '<virtual-router><member>vr1</member></virtual-router></network></import>'
        . platformTestObjectsXml('obj')
        . '<zone><entry name="zone-1"><network><layer3><member>ethernet1/1</member></layer3></network></entry>'
        . '<entry name="zone-2"><network><layer3><member>ethernet1/2</member><member>tunnel.1</member></layer3></network></entry></zone>'
        . '<rulebase>' . platformTestRulesXml('zone-1', 'zone-2') . '</rulebase></entry>'
        . '<entry name="vsys2"><display-name>second</display-name><import><network><interface><member>ethernet1/3</member><member>ethernet1/4</member></interface>'
        . '<virtual-wire><member>vw1</member></virtual-wire></network></import>'
        . '<address><entry name="h-all"><ip-netmask>192.0.2.200/32</ip-netmask></entry><entry name="h-2"><ip-netmask>192.0.2.20/32</ip-netmask></entry></address>'
        . '<zone><entry name="zone-1"><network><virtual-wire><member>ethernet1/3</member></virtual-wire></network></entry>'
        . '<entry name="zone-2"><network><virtual-wire><member>ethernet1/4</member></virtual-wire></network></entry></zone>'
        . '<rulebase><security><rules><entry name="r2-1"><from><member>zone-1</member></from><to><member>zone-2</member></to><source><member>h-2</member></source>'
        . '<destination><member>h-all</member></destination><service><member>any</member></service><application><member>any</member></application><action>allow</action></entry>'
        . '</rules></security></rulebase></entry></vsys></entry></devices></config>';
}

/** firewall: shared ( tag-all, h-all ), vsys1 ( objects, zones, rules ) */
function platformTestFirewallXml(): string
{
    return '<config version="11.1.0"><shared>' . platformTestObjectsXml('top') . '</shared>'
        . '<devices><entry name="localhost.localdomain"><network><interface><ethernet><entry name="ethernet1/1"><layer3><ip><entry name="10.0.0.1/24"/></ip></layer3></entry></ethernet></interface>'
        . '<virtual-router><entry name="default"><interface><member>ethernet1/1</member></interface></entry></virtual-router></network>'
        . '<vsys><entry name="vsys1">' . platformTestObjectsXml('obj')
        . '<zone><entry name="zone-1"><network><layer3><member>ethernet1/1</member></layer3></network></entry><entry name="zone-2"><network><layer3/></network></entry></zone>'
        . '<import><network><interface><member>ethernet1/1</member></interface></network></import>'
        . '<rulebase>' . platformTestRulesXml('zone-1', 'zone-2') . '</rulebase></entry></vsys></entry></devices></config>';
}

/**
 * value of an action argument without default, by its name ( null: no value known - the action is not run )
 */
function platformTestArgValue(string $name, array $def)
{
    if( isset($def['choices']) && is_array($def['choices']) && count($def['choices']) > 0 )
        return (string)$def['choices'][0];
    if( ($def['type'] ?? '') === 'bool' )
        return 'false';
    $n = strtolower($name);
    // a location above the one of the objects - replaced per platform ( platformTestConfigs() 'location' )
    if( in_array($n, array('location', 'targetlocation', 'dg_name', 'devicegroupname', 'newlocation', 'sublocation'), TRUE) )
        return '%LOCATION%';
    if( strpos($n, 'file') !== FALSE )
        return 'scm-test-' . preg_replace('/[^a-z0-9]+/', '-', $n) . '.html';
    if( strpos($n, 'tag') !== FALSE )
        return 'tag-all';
    if( in_array($n, array('ip', 'address', 'source', 'destination', 'entry'), TRUE) )
        return '192.0.2.99';
    if( strpos($n, 'zone') !== FALSE )
        return 'zone-1';
    if( strpos($n, 'prof') !== FALSE )
        return 'pg-1';
    if( strpos($n, 'app') !== FALSE )
        return 'ssl';
    if( strpos($n, 'svc') !== FALSE || strpos($n, 'service') !== FALSE )
        return 'svc-tcp';
    if( strpos($n, 'timeout') !== FALSE || in_array($n, array('range', 'unit', 'value'), TRUE) )
        return '30';
    if( in_array($n, array('enable', 'disabled', 'yesorno'), TRUE) )
        return 'yes';
    if( in_array($n, array('prefix', 'suffix'), TRUE) )
        return 'p-';
    if( in_array($n, array('regex', 'search'), TRUE) )
        return '1';
    return 'scm-test';
}

/**
 * runs the queue ( parallel ), result per entry: array( 'class' => ok|crash|refused, 'message' => first error line, 'output' => lines )
 */
function platformTestRun(array $queue, int $jobs, int $timeout, string $workDir): array
{
    $queue = array_values($queue);
    $running = array();
    $results = array();
    $next = 0;
    while( $next < count($queue) || count($running) > 0 )
    {
        while( count($running) < $jobs && $next < count($queue) )
        {
            $tmp = tempnam(sys_get_temp_dir(), 'pan-os-php-platform-test-');
            $pipes = array();
            $process = proc_open('exec ' . $queue[$next]['cli'], array(0 => array('file', '/dev/null', 'r'), 1 => array('file', $tmp, 'w'), 2 => array('file', $tmp, 'a')), $pipes, $workDir);
            if( $process === FALSE )
                derr("cannot start: " . $queue[$next]['cli']);
            $running[$next] = array('process' => $process, 'file' => $tmp, 'start' => time());
            $next++;
        }
        foreach( $running as $index => $run )
        {
            $status = proc_get_status($run['process']);
            $timedOut = FALSE;
            if( $status['running'] )
            {
                if( time() - $run['start'] <= $timeout )
                    continue;
                proc_terminate($run['process'], 9);
                $timedOut = TRUE;
            }
            proc_close($run['process']);
            $output = explode("\n", rtrim((string)file_get_contents($run['file'])));
            unlink($run['file']);
            unset($running[$index]);
            $results[$index] = platformTestClassify($timedOut ? 'timeout' : $status['exitcode'], $output, $timeout) + array('output' => $output);
        }
        if( count($running) > 0 )
            usleep(20000);
    }
    ksort($results);
    return $results;
}

/** ok / crash / refused and the message that names the cause ( paths and line numbers of the run removed ) */
function platformTestClassify($exit, array $output, int $timeout): array
{
    if( $exit === 'timeout' )
        return array('class' => 'crash', 'message' => "stopped after {$timeout} seconds");
    foreach( $output as $line )
        if( preg_match('/^(?:PHP )?(Parse error|Fatal error|Warning|Deprecated|Notice): +(.*)$/', $line, $m) )
            return array('class' => 'crash', 'message' => $m[1] . ': ' . platformTestCleanMessage($m[2]));
    if( $exit === 0 )
        return array('class' => 'ok', 'message' => '');
    $message = 'exit code ' . $exit;
    foreach( $output as $i => $line )
        if( strpos($line, '** ERROR **') !== FALSE )
        {
            $text = trim(str_replace('** ERROR **', '', $line));
            if( $text === '' && isset($output[$i + 1]) )
                $text = trim($output[$i + 1]);
            $message = platformTestCleanMessage($text);
            break;
        }
    // a PHP notice / warning that pan-os-php turns into its own error ( "Died on user notice or warning" ): a PHP error
    // of the code - except a file of an argument that does not exist ( the values of this test )
    if( strpos($message, 'Died on user notice or warning') !== FALSE && strpos($message, 'Failed to open stream') === FALSE )
        return array('class' => 'crash', 'message' => $message);
    return array('class' => 'refused', 'message' => $message);
}

function platformTestCleanMessage(string $m): string
{
    $m = preg_replace('# in /\S+ on line \d+#', '', $m);
    $m = preg_replace('#/\S*/(lib|utils|tests)/#', '$1/', $m);
    $m = preg_replace('#(Stack trace:).*#', '', $m);
    $m = preg_replace('#^[*\s]+#', '', $m);
    return trim(mb_substr($m, 0, 220));
}

/**
 * prints the runs and the summary ( CRASH / refused grouped by message ), returns the exit code: 1 if a run crashed
 * ( strict: also refused )
 * @param array $all array( 'title', 'cli', 'class', 'message', 'output' )
 * @param string[] $head lines of the summary
 * @param array $notLoaded key => message ( listed once )
 */
function platformTestReport(array $all, bool $verbose, bool $strict, array $head, array $notLoaded): int
{
    $count = array('ok' => 0, 'crash' => 0, 'refused' => 0);
    $groups = array('crash' => array(), 'refused' => array());
    foreach( $all as $r )
    {
        $count[$r['class']]++;
        if( $r['class'] !== 'ok' && !isset($notLoaded[$r['title']]) )
            $groups[$r['class']][$r['message']][] = $r['title'];
        if( $r['class'] === 'ok' && !$verbose )
            continue;
        PH::print_stdout(sprintf(" %-7s %s%s", $r['class'] === 'ok' ? 'ok' : ( $r['class'] === 'crash' ? 'CRASH' : 'refused' ), $r['title'],
            $r['class'] === 'ok' ? '' : '  -  ' . $r['message']));
        if( $verbose || $r['class'] === 'crash' )
        {
            PH::print_stdout("   * CLI: " . $r['cli']);
            foreach( array_slice($r['output'], -25) as $line )
                PH::print_stdout('   ##  ' . $line);
            PH::print_stdout();
        }
    }

    PH::print_stdout("\n***** SUMMARY *****");
    foreach( $head as $line )
        PH::print_stdout($line);
    PH::print_stdout(" - ok: {$count['ok']}, CRASH: {$count['crash']}, refused: {$count['refused']}");
    foreach( $notLoaded as $key => $message )
        PH::print_stdout("    {$key}: {$message}");
    foreach( array('crash' => 'CRASH - PHP errors, grouped by cause', 'refused' => 'refused by pan-os-php, grouped by message') as $class => $title )
    {
        if( count($groups[$class]) == 0 )
            continue;
        uasort($groups[$class], function( $a, $b ) { return count($b) - count($a); });
        PH::print_stdout("\n - {$title}:");
        foreach( $groups[$class] as $message => $titles )
        {
            PH::print_stdout("   [" . count($titles) . "] {$message}");
            foreach( $titles as $t )
                PH::print_stdout("        {$t}");
        }
    }
    $failed = $count['crash'] + ( $strict ? $count['refused'] : 0 );
    PH::print_stdout("\n" . ( $failed > 0 ? "FAILED: {$failed}" : "no failure" ) . "\n");
    return $failed > 0 ? 1 : 0;
}
