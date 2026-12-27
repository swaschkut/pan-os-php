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
    return array('panorama-stack', 'firewall-multivsys', 'fawkes', 'firewall-allkinds', 'panorama-allkinds');
}

/**
 * Further configurations, run only when asked for ( platform=all or by name ): what the three above do not hold.
 *  - panorama-stack: a Panorama with a managed firewall, two templates, a template stack, template variables ( also
 *    overridden per device ), interfaces / virtual router / zones in the template, a rule with a target
 *  - firewall-multivsys: a firewall with two vsys ( the second one with an object that shadows a shared one ),
 *    layer3 and virtual-wire interfaces, a virtual router with a static route, a virtual wire
 *  - fawkes: the SCM tenant as a configuration in the Fawkes format ( the XML of type=scm-export-xml with the Fawkes
 *    version attribute )
 *  - firewall-allkinds / panorama-allkinds: one object of every kind a type has ( platformTestAllKindsXml() ) - an
 *    action or a filter of a type runs for all of them and must not read what only one kind has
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
    if( in_array('firewall-allkinds', $names) )
    {
        file_put_contents($dir . '/firewall-allkinds.xml', platformTestAllKindsXml(FALSE));
        $configs['firewall-allkinds'] = array('in' => $dir . '/firewall-allkinds.xml', 'location' => 'shared', 'like' => 'firewall');
    }
    if( in_array('panorama-allkinds', $names) )
    {
        file_put_contents($dir . '/panorama-allkinds.xml', platformTestAllKindsXml(TRUE));
        $configs['panorama-allkinds'] = array('in' => $dir . '/panorama-allkinds.xml', 'location' => 'DG-TOP', 'like' => 'panorama');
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

/**
 * One object of every kind a type has - as the rules of platformTestRulesXml() are one rule of every rule type:
 *  - address: netmask, host, range, FQDN, wildcard, IPv6 netmask / range; groups static, nested, dynamic; a region
 *  - service: TCP, UDP, a port list, a source port, a timeout override; groups, one nested ( no SCTP service: pan-os-php
 *    does not load a configuration that has one )
 *  - tag with / without colour and comment; schedule recurring ( daily, weekly ) and non-recurring
 *  - application: custom ( ports, timeouts, no ports ), group ( nested ), filter
 *  - external lists of every type; security profiles of every kind ( bare and with rules ); profile groups; custom
 *    URL categories of both types; HIP object / profile; log forwarding profile with a match list
 *  - network: ethernet layer3 ( IPv4, IPv6, sub interface ) / layer2 / virtual wire / tap / HA / member of an
 *    aggregate, aggregate, loopback, tunnel, VLAN; virtual router with IPv4 / IPv6 static routes of every next hop;
 *    virtual wire; IKE / IPsec crypto profiles, IKE gateway, IPsec tunnel with proxy IDs, GRE tunnel; DHCP server and
 *    relay; zone protection and interface management profile
 *  - zones of every type; rules that use the objects ( profiles one by one, a profile group, schedule, log profile )
 * @param bool $panorama FALSE: a firewall ( shared, vsys1 ); TRUE: a Panorama ( shared, DG-TOP > DG-OBJ > DG-RULES,
 *     the network part and the zones in template TPL )
 */
function platformTestAllKindsXml(bool $panorama): string
{
    $e = function( $n, $v = '' ) { return '<entry name="' . $n . '">' . $v . '</entry>'; };
    $m = function( ...$names ) { return implode('', array_map(function( $x ) { return '<member>' . $x . '</member>'; }, $names)); };

    $objects = '<tag>' . $e('tag-obj') . $e('tag-colour', '<color>color3</color><comments>a comment</comments>') . '</tag>'
        . '<address>' . $e('h-1', '<ip-netmask>192.0.2.10/32</ip-netmask><tag><member>tag-obj</member></tag>')
        . $e('h-plain', '<ip-netmask>192.0.2.11</ip-netmask>')
        . $e('n-1', '<ip-netmask>198.51.100.0/24</ip-netmask><description>a network</description>')
        . $e('r-1', '<ip-range>203.0.113.1-203.0.113.9</ip-range>')
        . $e('f-1', '<fqdn>www.example.com</fqdn>')
        . $e('w-1', '<ip-wildcard>10.0.0.0/0.0.255.0</ip-wildcard>')
        . $e('n6-1', '<ip-netmask>2001:db8:1::/64</ip-netmask>')
        . $e('h6-1', '<ip-netmask>2001:db8:1::10/128</ip-netmask>')
        . $e('r6-1', '<ip-range>2001:db8:2::1-2001:db8:2::ff</ip-range>')
        . $e('h-dup', '<ip-netmask>192.0.2.10/32</ip-netmask>') . '</address>'
        . '<address-group>' . $e('ag-1', '<static>' . $m('h-1', 'n-1') . '</static><description>a group</description><tag><member>tag-colour</member></tag>')
        . $e('ag-nested', '<static>' . $m('ag-1', 'r-1', 'n6-1') . '</static>')
        . $e('ag-dyn', '<dynamic><filter>\'tag-obj\' and \'tag-colour\'</filter></dynamic>')
        . $e('ag-all', '<static>' . $m('f-1', 'w-1', 'h6-1', 'r6-1', 'ag-nested') . '</static>') . '</address-group>'
        . '<region>' . $e('REG-1', '<address>' . $m('198.51.100.0/24', '203.0.113.0-203.0.113.255') . '</address><geo-location><latitude>48.1</latitude><longitude>11.5</longitude></geo-location>') . '</region>'
        . '<service>' . $e('svc-tcp', '<protocol><tcp><port>8080</port></tcp></protocol>')
        . $e('svc-udp', '<protocol><udp><port>53</port></udp></protocol><description>dns</description><tag><member>tag-obj</member></tag>')
        . $e('svc-range', '<protocol><tcp><port>1000-2000</port><source-port>1024</source-port></tcp></protocol>')
        . $e('svc-list', '<protocol><tcp><port>80,443,8000-8010</port></tcp></protocol>')
        . $e('svc-timeout', '<protocol><tcp><port>4455</port><override><yes><timeout>900</timeout><halfclose-timeout>60</halfclose-timeout><timewait-timeout>10</timewait-timeout></yes></override></tcp></protocol>')
        . $e('svc-udp-timeout', '<protocol><udp><port>4456</port><override><yes><timeout>60</timeout></yes></override></udp></protocol>') . '</service>'
        . '<service-group>' . $e('sg-1', '<members>' . $m('svc-tcp', 'svc-udp') . '</members><tag><member>tag-obj</member></tag>')
        . $e('sg-nested', '<members>' . $m('sg-1', 'svc-list', 'svc-timeout') . '</members>') . '</service-group>'
        . '<schedule>' . $e('sched-1', '<schedule-type><recurring><daily><member>08:00-17:00</member></daily></recurring></schedule-type>')
        . $e('sched-weekly', '<schedule-type><recurring><weekly><monday><member>08:00-12:00</member></monday><friday><member>13:00-17:00</member><member>18:00-19:00</member></friday></weekly></recurring></schedule-type>')
        . $e('sched-once', '<schedule-type><non-recurring><member>2027/01/01@00:00-2027/01/31@23:59</member></non-recurring></schedule-type>')
        . $e('sched-past', '<schedule-type><non-recurring><member>2020/01/01@00:00-2020/01/31@23:59</member></non-recurring></schedule-type>') . '</schedule>'
        . '<external-list>' . $e('edl-1', '<type><ip><url>https://edl.example.com/list.txt</url><recurring><hourly/></recurring><description>ip list</description></ip></type>')
        . $e('edl-domain', '<type><domain><url>https://edl.example.com/domains.txt</url><recurring><daily><at>03</at></daily></recurring><expand-domain>yes</expand-domain></domain></type>')
        . $e('edl-url', '<type><url><url>https://edl.example.com/urls.txt</url><recurring><five-minute/></recurring><certificate-profile>None</certificate-profile></url></type>')
        . $e('edl-weekly', '<type><ip><url>https://edl.example.com/w.txt</url><recurring><weekly><day-of-week>monday</day-of-week><at>02</at></weekly></recurring></ip></type>')
        . $e('edl-monthly', '<type><ip><url>https://edl.example.com/m.txt</url><recurring><monthly><day-of-month>1</day-of-month><at>02</at></monthly></recurring></ip></type>')
        . $e('edl-predefined', '<type><predefined-ip><url>panw-known-ip-list</url></predefined-ip></type>') . '</external-list>'
        . '<application>' . $e('app-custom', '<category>networking</category><subcategory>infrastructure</subcategory><technology>client-server</technology><risk>2</risk>'
            . '<default><port>' . $m('tcp/8081', 'udp/5000-5010') . '</port></default><timeout>3600</timeout><tcp-timeout>900</tcp-timeout><udp-timeout>30</udp-timeout><description>custom</description>')
        . $e('app-custom-noport', '<category>general-internet</category><subcategory>internet-utility</subcategory><technology>browser-based</technology><risk>1</risk>')
        . $e('app-custom-icmp', '<category>networking</category><subcategory>ip-protocol</subcategory><technology>network-protocol</technology><risk>1</risk><default><ident-by-icmp-type><type>8</type></ident-by-icmp-type></default>')
        . $e('app-custom-proto', '<category>networking</category><subcategory>ip-protocol</subcategory><technology>network-protocol</technology><risk>1</risk><default><ident-by-ip-protocol>47</ident-by-ip-protocol></default>') . '</application>'
        . '<application-group>' . $e('appg-1', '<members>' . $m('ssl', 'web-browsing', 'app-custom') . '</members>') . $e('appg-nested', '<members>' . $m('appg-1', 'dns', 'appf-1') . '</members>') . '</application-group>'
        . '<application-filter>' . $e('appf-1', '<category><member>networking</member></category>')
        . $e('appf-2', '<subcategory><member>file-sharing</member></subcategory><technology><member>peer-to-peer</member></technology><risk><member>5</member></risk><evasive>yes</evasive>') . '</application-filter>'
        . '<log-settings><profiles>' . $e('lfp-1') . $e('lfp-match', '<match-list>' . $e('traffic-all', '<log-type>traffic</log-type><filter>All Logs</filter><send-to-panorama>yes</send-to-panorama>')
            . $e('threat-high', '<log-type>threat</log-type><filter>(severity geq high)</filter><send-to-panorama>no</send-to-panorama>') . '</match-list>') . '</profiles></log-settings>'
        . '<profiles>'
        . '<custom-url-category>' . $e('urlcat-1', '<type>URL List</type><list><member>www.example.com</member></list>') . $e('urlcat-match', '<type>Category Match</type><list>' . $m('hacking', 'high-risk') . '</list>')
            . $e('urlcat-empty', '<type>URL List</type>') . '</custom-url-category>'
        . '<virus>' . $e('av-bare') . $e('av-1', '<decoder>' . $e('http', '<action>reset-both</action><wildfire-action>reset-both</wildfire-action><mlav-action>reset-both</mlav-action>')
            . $e('smtp', '<action>alert</action><wildfire-action>default</wildfire-action>') . '</decoder><mlav-engine-filebased-enabled>' . $e('Windows Executables', '<mlav-policy-action>enable</mlav-policy-action>') . '</mlav-engine-filebased-enabled>'
            . '<threat-exception>' . $e('123456') . '</threat-exception><description>av</description>') . '</virus>'
        . '<spyware>' . $e('as-bare') . $e('as-1', '<rules>' . $e('crit', '<severity>' . $m('critical', 'high') . '</severity><category>any</category><threat-name>any</threat-name><action><reset-both/></action><packet-capture>single-packet</packet-capture>')
            . $e('low', '<severity>' . $m('low', 'informational') . '</severity><category>any</category><threat-name>any</threat-name><action><default/></action>') . '</rules>'
            . '<botnet-domains><lists>' . $e('default-paloalto-dns', '<action><sinkhole/></action><packet-capture>disable</packet-capture>') . '</lists>'
            . '<dns-security-categories>' . $e('pan-dns-sec-malware', '<action>sinkhole</action><log-level>default</log-level><packet-capture>disable</packet-capture>') . '</dns-security-categories>'
            . '<sinkhole><ipv4-address>pan-sinkhole-default-ip</ipv4-address><ipv6-address>::1</ipv6-address></sinkhole></botnet-domains>'
            . '<threat-exception>' . $e('12345', '<action><alert/></action><exempt-ip>' . $e('192.0.2.1') . '</exempt-ip>') . '</threat-exception>') . '</spyware>'
        . '<vulnerability>' . $e('vp-bare') . $e('vp-1', '<rules>' . $e('crit', '<severity>' . $m('critical', 'high') . '</severity><cve><member>any</member></cve><vendor-id><member>any</member></vendor-id><threat-name>any</threat-name>'
            . '<host>any</host><category>any</category><action><reset-both/></action><packet-capture>disable</packet-capture>')
            . $e('rest', '<severity><member>any</member></severity><cve><member>any</member></cve><vendor-id><member>any</member></vendor-id><threat-name>any</threat-name><host>client</host><category>any</category><action><default/></action>') . '</rules>'
            . '<threat-exception>' . $e('30000', '<action><block-ip><track-by>source</track-by><duration>300</duration></block-ip></action>') . '</threat-exception>') . '</vulnerability>'
        . '<url-filtering>' . $e('url-bare') . $e('url-1', '<block>' . $m('hacking', 'malware', 'urlcat-1') . '</block><alert>' . $m('news', 'high-risk') . '</alert><continue><member>gambling</member></continue><override><member>games</member></override>'
            . '<credential-enforcement><mode><ip-user/></mode><log-severity>medium</log-severity><block>' . $m('phishing') . '</block><alert>' . $m('news') . '</alert></credential-enforcement>'
            . '<log-http-hdr-xff>yes</log-http-hdr-xff><log-http-hdr-user-agent>yes</log-http-hdr-user-agent><log-http-hdr-referer>yes</log-http-hdr-referer><log-container-page-only>no</log-container-page-only>'
            . '<local-inline-cat>yes</local-inline-cat><cloud-inline-cat>yes</cloud-inline-cat><safe-search-enforcement>yes</safe-search-enforcement>') . '</url-filtering>'
        . '<file-blocking>' . $e('fb-bare') . $e('fb-1', '<rules>' . $e('exe', '<application><member>any</member></application><file-type>' . $m('exe', 'dll') . '</file-type><direction>both</direction><action>block</action>')
            . $e('rest', '<application><member>web-browsing</member></application><file-type><member>any</member></file-type><direction>download</direction><action>alert</action>') . '</rules>') . '</file-blocking>'
        . '<wildfire-analysis>' . $e('wf-bare') . $e('wf-1', '<rules>' . $e('all', '<application><member>any</member></application><file-type><member>any</member></file-type><direction>both</direction><analysis>public-cloud</analysis>') . '</rules>') . '</wildfire-analysis>'
        . '<data-filtering>' . $e('df-bare') . $e('df-1', '<rules>' . $e('r1', '<application><member>any</member></application><file-type><member>any</member></file-type><direction>both</direction>'
            . '<alert-threshold>1</alert-threshold><block-threshold>5</block-threshold><data-object>dobj-1</data-object><log-severity>high</log-severity>') . '</rules><data-capture>no</data-capture>') . '</data-filtering>'
        . '<data-objects>' . $e('dobj-1', '<pattern-type><predefined><pattern>' . $e('credit-card-numbers', '<file-type><member>any</member></file-type>') . '</pattern></predefined></pattern-type>') . '</data-objects>'
        . '<decryption>' . $e('dec-bare') . $e('dec-1', '<ssl-forward-proxy><block-expired-certificate>yes</block-expired-certificate><block-untrusted-issuer>yes</block-untrusted-issuer></ssl-forward-proxy>'
            . '<ssl-inbound-proxy><block-if-no-resource>yes</block-if-no-resource></ssl-inbound-proxy><ssl-no-proxy><block-expired-certificate>yes</block-expired-certificate></ssl-no-proxy>'
            . '<ssl-protocol-settings><min-version>tls1-2</min-version><max-version>max</max-version><enc-algo-rc4>no</enc-algo-rc4><auth-algo-sha1>no</auth-algo-sha1></ssl-protocol-settings>') . '</decryption>'
        . '<dos-protection>' . $e('dos-bare', '<type>aggregate</type>') . $e('dos-1', '<type>classified</type><flood><tcp-syn><enable>yes</enable><red><alarm-rate>10000</alarm-rate><activate-rate>10000</activate-rate><maximal-rate>40000</maximal-rate></red></tcp-syn></flood>') . '</dos-protection>'
        . '<hip-objects>' . $e('hipo-1', '<host-info><criteria><os><contains><Microsoft>All</Microsoft></contains></os></criteria></host-info>') . '</hip-objects>'
        . '<hip-profiles>' . $e('hipp-1', '<match>"hipo-1"</match><description>hip</description>') . '</hip-profiles>'
        . '</profiles>'
        . '<profile-group>' . $e('pg-1') . $e('pg-full', '<virus><member>av-1</member></virus><spyware><member>as-1</member></spyware><vulnerability><member>vp-1</member></vulnerability><url-filtering><member>url-1</member></url-filtering>'
            . '<file-blocking><member>fb-1</member></file-blocking><wildfire-analysis><member>wf-1</member></wildfire-analysis><data-filtering><member>df-1</member></data-filtering>')
        . $e('pg-part', '<virus><member>av-bare</member></virus><url-filtering><member>url-bare</member></url-filtering>') . '</profile-group>';

    $eth = '<ethernet>'
        . $e('ethernet1/1', '<layer3><ip>' . $e('10.0.0.1/24') . $e('10.0.9.1/24') . '</ip><ipv6><enabled>yes</enabled><address>' . $e('2001:db8:10::1/64') . '</address></ipv6><interface-management-profile>mgmt-1</interface-management-profile><mtu>1500</mtu>'
            . '<units>' . $e('ethernet1/1.100', '<tag>100</tag><ip>' . $e('10.0.100.1/24') . '</ip><comment>sub</comment>') . $e('ethernet1/1.200', '<tag>200</tag>') . '</units></layer3><comment>inside</comment><link-speed>auto</link-speed>')
        . $e('ethernet1/2', '<layer3><ip>' . $e('10.0.1.1/24') . '</ip><dhcp-client><enable>no</enable></dhcp-client></layer3>')
        . $e('ethernet1/3', '<virtual-wire/>') . $e('ethernet1/4', '<virtual-wire><units>' . $e('ethernet1/4.1', '<tag>1</tag>') . '</units></virtual-wire>')
        . $e('ethernet1/5', '<layer2><units>' . $e('ethernet1/5.10', '<tag>10</tag>') . '</units></layer2>')
        . $e('ethernet1/6', '<tap/>') . $e('ethernet1/7', '<ha/>') . $e('ethernet1/8', '<aggregate-group>ae1</aggregate-group>') . $e('ethernet1/9', '<aggregate-group>ae1</aggregate-group>')
        . $e('ethernet1/10', '<layer3><dhcp-client><enable>yes</enable><create-default-route>yes</create-default-route></dhcp-client></layer3>')
        . $e('ethernet1/11', '<decrypt-mirror/>') . $e('ethernet1/12') . '</ethernet>'
        . '<aggregate-ethernet>' . $e('ae1', '<layer3><ip>' . $e('10.0.20.1/24') . '</ip><lacp><enable>yes</enable></lacp><units>' . $e('ae1.30', '<tag>30</tag><ip>' . $e('10.0.30.1/24') . '</ip>') . '</units></layer3>') . $e('ae2', '<layer2/>') . '</aggregate-ethernet>'
        . '<loopback><units>' . $e('loopback.1', '<ip>' . $e('10.255.0.1/32') . '</ip><comment>lo</comment>') . $e('loopback.2') . '</units></loopback>'
        . '<tunnel><units>' . $e('tunnel.1', '<ip>' . $e('169.254.1.1/30') . '</ip>') . $e('tunnel.2') . $e('tunnel.3') . '</units></tunnel>'
        . '<vlan><units>' . $e('vlan.10', '<ip>' . $e('10.0.40.1/24') . '</ip>') . '</units></vlan>';
    $route = function( $n, $dst, $hop, $more = '' ) use ( $e ) { return $e($n, '<destination>' . $dst . '</destination><nexthop>' . $hop . '</nexthop>' . $more); };
    $network = '<network><interface>' . $eth . '</interface>'
        . '<profiles><interface-management-profile>' . $e('mgmt-1', '<https>yes</https><ssh>yes</ssh><ping>yes</ping><permitted-ip>' . $e('192.0.2.0/24') . '</permitted-ip>') . $e('mgmt-bare') . '</interface-management-profile>'
        . '<zone-protection-profile>' . $e('zpp-1', '<flood><tcp-syn><enable>yes</enable><red><alarm-rate>10000</alarm-rate><activate-rate>10000</activate-rate><maximal-rate>40000</maximal-rate></red></tcp-syn></flood>'
            . '<scan>' . $e('8001', '<action><alert/></action><interval>2</interval><threshold>100</threshold>') . '</scan><discard-ip-spoof>yes</discard-ip-spoof>') . $e('zpp-bare') . '</zone-protection-profile></profiles>'
        . '<virtual-router>' . $e('vr1', '<interface>' . $m('ethernet1/1', 'ethernet1/1.100', 'ethernet1/2', 'ae1', 'loopback.1', 'tunnel.1', 'vlan.10') . '</interface><routing-table><ip><static-route>'
            . $route('default', '0.0.0.0/0', '<ip-address>10.0.1.254</ip-address>', '<interface>ethernet1/2</interface><metric>10</metric>')
            . $route('to-vr2', '172.16.0.0/16', '<next-vr>vr2</next-vr>') . $route('blackhole', '192.168.99.0/24', '<discard/>') . $route('by-object', 'n-route', '<ip-address>10.0.0.254</ip-address>')
            . $route('tunnel', '172.17.0.0/16', '', '<interface>tunnel.1</interface>') . $route('fqdn-hop', '172.18.0.0/16', '<fqdn>gw.example.com</fqdn>') . $e('no-hop', '<destination>172.19.0.0/16</destination><interface>ethernet1/1</interface>')
            . '</static-route></ip><ipv6><static-route>' . $route('default6', '::/0', '<ipv6-address>2001:db8:10::fe</ipv6-address>', '<interface>ethernet1/1</interface>') . $route('discard6', '2001:db8:99::/48', '<discard/>') . '</static-route></ipv6></routing-table>')
            . $e('vr2', '<interface>' . $m('tunnel.2') . '</interface>') . $e('vr-empty') . '</virtual-router>'
        . '<virtual-wire>' . $e('vw1', '<interface1>ethernet1/3</interface1><interface2>ethernet1/4</interface2><tag-allowed>0-4094</tag-allowed>') . '</virtual-wire>'
        . '<vlan>' . $e('vlan-10', '<interface>' . $m('ethernet1/5.10') . '</interface><virtual-interface><interface>vlan.10</interface></virtual-interface>') . '</vlan>'
        . '<ike><crypto-profiles><ike-crypto-profiles>' . $e('ike-1', '<hash><member>sha256</member></hash><dh-group><member>group14</member></dh-group><encryption><member>aes-256-cbc</member></encryption><lifetime><hours>8</hours></lifetime>') . $e('ike-bare') . '</ike-crypto-profiles>'
            . '<ipsec-crypto-profiles>' . $e('ipsec-1', '<esp><authentication><member>sha256</member></authentication><encryption><member>aes-256-cbc</member></encryption></esp><lifetime><hours>1</hours></lifetime><dh-group>group14</dh-group>')
            . $e('ipsec-ah', '<ah><authentication><member>sha512</member></authentication></ah><lifetime><minutes>30</minutes></lifetime><dh-group>no-pfs</dh-group>') . $e('ipsec-bare') . '</ipsec-crypto-profiles></crypto-profiles>'
        . '<gateway>' . $e('gw-1', '<authentication><pre-shared-key><key>-AQ==synthetic</key></pre-shared-key></authentication><protocol><ikev1><ike-crypto-profile>ike-1</ike-crypto-profile><dpd><enable>yes</enable></dpd></ikev1><version>ikev1</version></protocol>'
            . '<local-address><interface>ethernet1/2</interface><ip>10.0.1.1/24</ip></local-address><peer-address><ip>203.0.113.50</ip></peer-address><local-id><type>fqdn</type><id>fw.example.com</id></local-id>')
            . $e('gw-v2', '<authentication><certificate><local-certificate><name>cert-1</name></local-certificate></certificate></authentication><protocol><ikev2><ike-crypto-profile>ike-1</ike-crypto-profile></ikev2><version>ikev2</version></protocol>'
            . '<local-address><interface>ethernet1/2</interface></local-address><peer-address><dynamic/></peer-address><protocol-common><nat-traversal><enable>yes</enable></nat-traversal><passive-mode>yes</passive-mode></protocol-common>')
            . $e('gw-fqdn', '<authentication><pre-shared-key><key>-AQ==synthetic</key></pre-shared-key></authentication><local-address><interface>loopback.1</interface></local-address><peer-address><fqdn>peer.example.com</fqdn></peer-address><disabled>yes</disabled>') . '</gateway></ike>'
        . '<tunnel><ipsec>' . $e('ipt-1', '<auto-key><ike-gateway>' . $e('gw-1') . '</ike-gateway><ipsec-crypto-profile>ipsec-1</ipsec-crypto-profile><proxy-id>' . $e('p1', '<protocol><any/></protocol><local>10.0.0.0/24</local><remote>172.16.0.0/16</remote>')
            . $e('p2', '<protocol><tcp><local-port>0</local-port><remote-port>443</remote-port></tcp></protocol><local>10.0.1.0/24</local><remote>172.17.0.0/16</remote>') . '</proxy-id></auto-key><tunnel-interface>tunnel.1</tunnel-interface>'
            . '<tunnel-monitor><enable>yes</enable><destination-ip>172.16.0.1</destination-ip></tunnel-monitor>')
            . $e('ipt-2', '<auto-key><ike-gateway>' . $e('gw-v2') . '</ike-gateway><ipsec-crypto-profile>ipsec-ah</ipsec-crypto-profile></auto-key><tunnel-interface>tunnel.2</tunnel-interface><disabled>yes</disabled>')
            . $e('ipt-manual', '<manual-key><peer-address><ip>203.0.113.60</ip></peer-address><local-address><interface>ethernet1/2</interface></local-address><local-spi>00001000</local-spi><remote-spi>00002000</remote-spi></manual-key><tunnel-interface>tunnel.3</tunnel-interface>') . '</ipsec>'
        . '<gre>' . $e('gre-1', '<local-address><interface>ethernet1/2</interface><ip>10.0.1.1/24</ip></local-address><peer-address><ip>203.0.113.70</ip></peer-address><tunnel-interface>tunnel.3</tunnel-interface><keep-alive><enable>yes</enable></keep-alive><ttl>64</ttl>') . $e('gre-off', '<disabled>yes</disabled>') . '</gre></tunnel>'
        . '<dhcp><interface>' . $e('ethernet1/1', '<server><ip-pool>' . $m('10.0.0.100-10.0.0.200', '10.0.9.0/25') . '</ip-pool><option><gateway>10.0.0.1</gateway><subnet-mask>255.255.255.0</subnet-mask><dns><primary>10.0.0.53</primary></dns><lease><timeout>720</timeout></lease></option>'
            . '<reserved>' . $e('10.0.0.150', '<mac>00:11:22:33:44:55</mac><description>printer</description>') . '</reserved><mode>enabled</mode></server>')
            . $e('ethernet1/2', '<relay><ip><enabled>yes</enabled><server>' . $m('10.0.0.53', '10.0.0.54') . '</server></ip></relay>') . $e('ethernet1/10') . '</interface></dhcp>'
        . '</network>';
    $zones = '<zone>' . $e('zone-1', '<network><layer3>' . $m('ethernet1/1', 'ethernet1/1.100', 'ae1', 'loopback.1', 'vlan.10') . '</layer3><zone-protection-profile>zpp-1</zone-protection-profile><log-setting>lfp-1</log-setting><enable-packet-buffer-protection>yes</enable-packet-buffer-protection></network><enable-user-identification>yes</enable-user-identification>')
        . $e('zone-2', '<network><layer3>' . $m('ethernet1/2', 'tunnel.1') . '</layer3></network>') . $e('zone-vw-a', '<network><virtual-wire>' . $m('ethernet1/3') . '</virtual-wire></network>') . $e('zone-vw-b', '<network><virtual-wire>' . $m('ethernet1/4', 'ethernet1/4.1') . '</virtual-wire></network>')
        . $e('zone-l2', '<network><layer2>' . $m('ethernet1/5.10') . '</layer2></network>') . $e('zone-tap', '<network><tap>' . $m('ethernet1/6') . '</tap></network>') . $e('zone-tunnel', '<network><tunnel/></network>')
        . $e('zone-empty', '<network><layer3/></network>') . $e('zone-bare') . '</zone>';
    $import = '<import><network><interface>' . $m('ethernet1/1', 'ethernet1/1.100', 'ethernet1/2', 'ethernet1/3', 'ethernet1/4', 'ethernet1/4.1', 'ethernet1/5', 'ethernet1/5.10', 'ethernet1/6', 'ae1', 'loopback.1', 'tunnel.1', 'tunnel.2', 'tunnel.3', 'vlan.10')
        . '</interface><virtual-router>' . $m('vr1', 'vr2') . '</virtual-router><virtual-wire>' . $m('vw1') . '</virtual-wire></network></import>';

    $r = function( $n, $src, $dst, $svc, $app, $more = '' ) use ( $m ) {
        return '<entry name="' . $n . '"><from>' . $m('zone-1') . '</from><to>' . $m('zone-2') . '</to><source>' . $src . '</source><destination>' . $dst . '</destination><service>' . $svc . '</service>'
            . '<application>' . $app . '</application><category><member>any</member></category><source-user><member>any</member></source-user><action>allow</action>' . $more . '</entry>';
    };
    $rules = '<security><rules>'
        . $r('k-addr', $m('h-1', 'h-plain', 'n-1', 'r-1', 'f-1', 'w-1'), $m('n6-1', 'h6-1', 'r6-1', 'REG-1', 'DE', '192.0.2.99', '198.51.100.128/25', '203.0.113.20-203.0.113.30'), $m('any'), $m('any'))
        . $r('k-groups', $m('ag-1', 'ag-nested'), $m('ag-dyn', 'ag-all', 'edl-1'), $m('sg-1', 'sg-nested'), $m('appg-1', 'appg-nested', 'appf-1', 'appf-2'))
        . $r('k-svc', $m('any'), $m('any'), $m('svc-tcp', 'svc-udp', 'svc-range', 'svc-list', 'svc-timeout', 'svc-udp-timeout', 'service-http', 'service-https'), $m('app-custom', 'app-custom-noport', 'app-custom-icmp', 'app-custom-proto', 'ssl'))
        . $r('k-appdefault', $m('any'), $m('any'), $m('application-default'), $m('web-browsing', 'dns'), '<category>' . $m('urlcat-1', 'urlcat-match', 'hacking', 'edl-url') . '</category>')
        . $r('k-profiles', $m('any'), $m('any'), $m('any'), $m('any'), '<profile-setting><profiles><virus><member>av-1</member></virus><spyware><member>as-1</member></spyware><vulnerability><member>vp-1</member></vulnerability>'
            . '<url-filtering><member>url-1</member></url-filtering><file-blocking><member>fb-1</member></file-blocking><wildfire-analysis><member>wf-1</member></wildfire-analysis><data-filtering><member>df-1</member></data-filtering></profiles></profile-setting>'
            . '<log-setting>lfp-match</log-setting><log-start>yes</log-start><log-end>yes</log-end><schedule>sched-weekly</schedule><tag>' . $m('tag-obj', 'tag-colour') . '</tag><description>all profiles</description><group-tag>tag-obj</group-tag>')
        . $r('k-group', $m('any'), $m('any'), $m('any'), $m('any'), '<profile-setting><group><member>pg-full</member></group></profile-setting><schedule>sched-once</schedule><source-hip><member>hipp-1</member></source-hip>'
            . '<negate-source>yes</negate-source><negate-destination>yes</negate-destination><disabled>yes</disabled><rule-type>intrazone</rule-type><qos><marking><ip-dscp>af11</ip-dscp></marking></qos><option><disable-server-response-inspection>yes</disable-server-response-inspection></option>')
        . $r('k-user', $m('any'), $m('any'), $m('any'), $m('any'), '<source-user>' . $m('example\\alice', 'cn=grp,dc=example,dc=com', 'known-user') . '</source-user>')
        . str_replace('<action>allow</action>', '<action>deny</action>', $r('k-deny', $m('any'), $m('any'), $m('any'), $m('any'), '<icmp-unreachable>yes</icmp-unreachable><schedule>sched-past</schedule>'))
        . '</rules></security>'
        . '<nat><rules>'
        . $e('k-nat-dipp', '<from>' . $m('zone-1') . '</from><to>' . $m('zone-2') . '</to><source>' . $m('n-1') . '</source><destination>' . $m('any') . '</destination><service>any</service>'
            . '<source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/2</interface><ip>10.0.1.1/24</ip></interface-address></dynamic-ip-and-port></source-translation>')
        . $e('k-nat-dipp-addr', '<from>' . $m('zone-1') . '</from><to>' . $m('zone-2') . '</to><source>' . $m('any') . '</source><destination>' . $m('any') . '</destination><service>svc-tcp</service>'
            . '<source-translation><dynamic-ip-and-port><translated-address>' . $m('h-1', '192.0.2.50') . '</translated-address></dynamic-ip-and-port></source-translation>')
        . $e('k-nat-dip', '<from>' . $m('zone-1') . '</from><to>' . $m('zone-2') . '</to><source>' . $m('any') . '</source><destination>' . $m('any') . '</destination><service>any</service>'
            . '<source-translation><dynamic-ip><translated-address>' . $m('r-1') . '</translated-address><fallback><translated-address>' . $m('h-1') . '</translated-address></fallback></dynamic-ip></source-translation>')
        . $e('k-nat-static', '<from>' . $m('zone-1') . '</from><to>' . $m('zone-2') . '</to><source>' . $m('h-1') . '</source><destination>' . $m('any') . '</destination><service>any</service>'
            . '<source-translation><static-ip><translated-address>h-plain</translated-address><bi-directional>yes</bi-directional></static-ip></source-translation><disabled>yes</disabled><description>static</description><tag>' . $m('tag-obj') . '</tag>')
        . $e('k-nat-dnat', '<from>' . $m('zone-2') . '</from><to>' . $m('zone-2') . '</to><source>' . $m('any') . '</source><destination>' . $m('h-plain') . '</destination><service>svc-tcp</service>'
            . '<destination-translation><translated-address>h-1</translated-address><translated-port>8443</translated-port></destination-translation><to-interface>ethernet1/2</to-interface>')
        . $e('k-nat-dnat-dyn', '<from>' . $m('zone-2') . '</from><to>' . $m('zone-2') . '</to><source>' . $m('any') . '</source><destination>' . $m('192.0.2.60') . '</destination><service>any</service>'
            . '<dynamic-destination-translation><translated-address>f-1</translated-address><translated-port>443</translated-port><distribution>round-robin</distribution></dynamic-destination-translation>')
        . $e('k-nat-both', '<from>' . $m('zone-1') . '</from><to>' . $m('zone-2') . '</to><source>' . $m('any') . '</source><destination>' . $m('h-plain') . '</destination><service>any</service>'
            . '<source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/2</interface></interface-address></dynamic-ip-and-port></source-translation><destination-translation><translated-address>192.0.2.70</translated-address></destination-translation>')
        . $e('k-nat-none', '<from>' . $m('any') . '</from><to>' . $m('zone-2') . '</to><source>' . $m('any') . '</source><destination>' . $m('any') . '</destination><service>any</service><nat-type>ipv4</nat-type>')
        . '</rules></nat>'
        . '<decryption><rules>'
        . $e('k-dec', '<from>' . $m('zone-1') . '</from><to>' . $m('zone-2') . '</to><source>' . $m('any') . '</source><destination>' . $m('any') . '</destination><service>' . $m('service-https') . '</service><category>' . $m('urlcat-1') . '</category>'
            . '<source-user>' . $m('any') . '</source-user><action>decrypt</action><type><ssl-forward-proxy/></type><profile>dec-1</profile>')
        . $e('k-nodec', '<from>' . $m('any') . '</from><to>' . $m('any') . '</to><source>' . $m('any') . '</source><destination>' . $m('any') . '</destination><service>' . $m('any') . '</service><category>' . $m('any') . '</category>'
            . '<source-user>' . $m('any') . '</source-user><action>no-decrypt</action><type><ssl-inbound-inspection>cert-1</ssl-inbound-inspection></type>')
        . '</rules></decryption>'
        . '<dos><rules>' . $e('k-dos', '<from><zone>' . $m('zone-1') . '</zone></from><to><zone>' . $m('zone-2') . '</zone></to><source>' . $m('any') . '</source><destination>' . $m('h-1') . '</destination><service>' . $m('any') . '</service>'
            . '<source-user>' . $m('any') . '</source-user><action><protect/></action><protection><aggregate><profile>dos-bare</profile></aggregate><classified><profile>dos-1</profile><classification-criteria><address>source-ip-only</address></classification-criteria></classified></protection>') . '</rules></dos>'
        . '<pbf><rules>' . $e('k-pbf', '<from><interface>' . $m('ethernet1/1') . '</interface></from><source>' . $m('n-1') . '</source><destination>' . $m('any') . '</destination><service>' . $m('any') . '</service><application>' . $m('any') . '</application>'
            . '<source-user>' . $m('any') . '</source-user><action><forward><egress-interface>ethernet1/2</egress-interface><nexthop><ip-address>10.0.1.254</ip-address></nexthop><monitor><ip-address>10.0.1.254</ip-address></monitor></forward></action>'
            . '<enforce-symmetric-return><enabled>no</enabled></enforce-symmetric-return>') . '</rules></pbf>'
        . '<qos><rules>' . $e('k-qos', '<from>' . $m('zone-1') . '</from><to>' . $m('zone-2') . '</to><source>' . $m('any') . '</source><destination>' . $m('any') . '</destination><service>' . $m('any') . '</service><application>' . $m('ssl') . '</application>'
            . '<category>' . $m('any') . '</category><source-user>' . $m('any') . '</source-user><action><class>2</class></action><dscp-tos><any/></dscp-tos>') . '</rules></qos>'
        . '<application-override><rules>' . $e('k-ao', '<from>' . $m('zone-1') . '</from><to>' . $m('zone-2') . '</to><source>' . $m('h-1') . '</source><destination>' . $m('any') . '</destination><port>8081,9000-9010</port><protocol>tcp</protocol><application>app-custom</application>') . '</rules></application-override>'
        . '<authentication><rules>' . $e('k-auth', '<from>' . $m('zone-1') . '</from><to>' . $m('zone-2') . '</to><source>' . $m('any') . '</source><destination>' . $m('any') . '</destination><service>' . $m('service-http') . '</service><category>' . $m('any') . '</category>'
            . '<source-user>' . $m('unknown') . '</source-user><authentication-enforcement>default-web-form</authentication-enforcement><timeout>60</timeout><log-authentication-timeout>yes</log-authentication-timeout>') . '</rules></authentication>'
        . '<tunnel-inspect><rules>' . $e('k-ti', '<from>' . $m('zone-1') . '</from><to>' . $m('zone-2') . '</to><source>' . $m('any') . '</source><destination>' . $m('any') . '</destination><application>' . $m('any') . '</application><source-user>' . $m('any') . '</source-user>'
            . '<tunnel-inspect><enable>yes</enable></tunnel-inspect>') . '</rules></tunnel-inspect>';

    if( !$panorama )
        return '<config version="11.1.0"><shared>' . platformTestObjectsXml('top') . '<certificate>' . $e('cert-1') . '</certificate></shared>'
            . '<devices><entry name="localhost.localdomain"><deviceconfig><system><hostname>fw-allkinds</hostname></system></deviceconfig>' . $network
            . '<vsys><entry name="vsys1">' . $import . $objects . '<address>' . $e('n-route', '<ip-netmask>172.20.0.0/16</ip-netmask>') . '</address>' . $zones
            . '<rulebase>' . $rules . '</rulebase></entry></vsys></entry></devices></config>';

    // ( the log forwarding profile of a zone of a template is looked up in shared )
    return '<config version="11.1.0"><mgt-config><devices/></mgt-config><shared>' . platformTestObjectsXml('top') . '<certificate>' . $e('cert-1') . '</certificate>'
        . '<log-settings><profiles>' . $e('lfp-1') . '</profiles></log-settings></shared>'
        . '<devices><entry name="localhost.localdomain"><device-group>' . $e('DG-TOP')
        . $e('DG-OBJ', str_replace('<log-settings><profiles>' . $e('lfp-1'), '<log-settings><profiles>', $objects) . '<address>' . $e('n-route', '<ip-netmask>172.20.0.0/16</ip-netmask>') . '</address>')
        . $e('DG-RULES', '<pre-rulebase>' . $rules . '</pre-rulebase><post-rulebase><security><rules>'
            . $r('k-post', $m('any'), $m('any'), $m('any'), $m('any')) . '</rules></security></post-rulebase>') . '</device-group>'
        . '<template>' . $e('TPL', '<config><devices><entry name="localhost.localdomain">' . $network . '<vsys><entry name="vsys1">' . $import . $zones . '</entry></vsys></entry></devices></config>') . '</template></entry></devices>'
        . '<readonly><devices><entry name="localhost.localdomain"><device-group>' . $e('DG-TOP', '<id>11</id>') . $e('DG-OBJ', '<id>12</id><parent-dg>DG-TOP</parent-dg>') . $e('DG-RULES', '<id>13</id><parent-dg>DG-OBJ</parent-dg>')
        . '</device-group></entry></devices></readonly></config>';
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
