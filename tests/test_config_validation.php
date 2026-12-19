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
 * type=config-validation ( utils/common/JsonLogic.php, utils/common/ConfigValidation.php, utils/lib/CONFIG_VALIDATION__.php ):
 *   - JsonLogic: the operators, text / number comparison, an operator that is not known is an error; every check of
 *     Strata Cloud Manager ( lib/resources/scm/scm-bp-checks.json ) uses known operators only
 *   - the rule set of the repository loads; a broken rule set is refused with the id of the rule
 *   - a firewall and Panorama itself: ok / differs / missing, scope, rules that are off, variables of the customer,
 *     checks beyond "equal" ( at least, exists, list ), a rule that can not be evaluated
 *   - the CLI: text, JSON, HTML, rules=list
 *   - the BP JSON editor knows a rule set ( its helpers, with node )
 * Synthetic configurations only.
 *
 *   php tests/test_config_validation.php
 */
$here = dirname( __FILE__ );
require_once $here . '/../utils/common/ConfigValidation.php';

$checks = 0; $failed = 0;
function eq( $got, $expected, $label )
{
    global $checks, $failed;
    $checks++;
    if( $got === $expected )
    {
        print "ok   " . $label . "\n";
        return;
    }
    $failed++;
    print "FAIL " . $label . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $got ) . "\n";
}

// ---- JsonLogic
$J = function( $logic, $data = array() ) { return JsonLogic::apply( json_decode( $logic, TRUE ), $data ); };
$d = array( 'value' => '60', 'exists' => TRUE, 'members' => array( 'a', 'b' ), 'n' => array( 'x' => array( 'y' => 5 ) ), 'list' => array( array( 'k' => 1 ), array( 'k' => 2 ) ), 'empty' => array(), 'zero' => '0' );
eq( array( $J( '{"==":[{"var":"value"},60]}', $d ), $J( '{"!=":[{"var":"value"},"60"]}', $d ), $J( '{">=":[{"var":"value"},12]}', $d ), $J( '{"<":[1,{"var":"n.x.y"},10]}', $d ),
        $J( '{"<=":[1,{"var":"n.x.y"},4]}', $d ), $J( '{"var":["nope","dflt"]}', $d ), $J( '{"var":"nope"}', $d ), $J( '{"===":[{"var":"value"},60]}', $d ) ),
    array( TRUE, FALSE, TRUE, TRUE, FALSE, 'dflt', null, FALSE ),
    'JsonLogic: var ( dotted path, default ), == and != compare "60" and 60 as equal, >= < <= as numbers ( between with three arguments ), === is strict' );
eq( array( $J( '{"!!":[{"var":"empty"}]}', $d ), $J( '{"!!":[{"var":"zero"}]}', $d ), $J( '{"!":[{"var":"nope"}]}', $d ), $J( '{"and":[true,{"var":"value"}]}', $d ), $J( '{"or":[false,"",{"var":"value"}]}', $d ),
        $J( '{"if":[{"==":[{"var":"value"},1]},"a",{"==":[{"var":"value"},60]},"b","c"]}', $d ), $J( '{"if":[false,"a"]}', $d ) ),
    array( FALSE, TRUE, TRUE, '60', '60', 'b', null ),
    'JsonLogic: !! / ! ( an empty list is false, "0" is true ), and / or return the deciding value, if with several branches' );
eq( array( $J( '{"in":["b",{"var":"members"}]}', $d ), $J( '{"notin":["c",{"var":"members"}]}', $d ), $J( '{"contains":[{"var":"members"},"a"]}', $d ), $J( '{"not_contains":[{"var":"members"},"a"]}', $d ),
        $J( '{"in":["ell","hello"]}', $d ), $J( '{"anyin":[["x","b"],{"var":"members"}]}', $d ), $J( '{"len":[{"var":"members"}]}', $d ), $J( '{"len":["abc"]}', $d ),
        $J( '{"some":[{"var":"list"},{"==":[{"var":"k"},2]}]}', $d ), $J( '{"all":[{"var":"list"},{">":[{"var":"k"},0]}]}', $d ), $J( '{"none":[{"var":"list"},{"==":[{"var":"k"},3]}]}', $d ),
        $J( '{"all":[{"var":"empty"},true]}', $d ), $J( '{"like":["Firewall-01","fire*-0?"]}', $d ), $J( '{"missing":["value","nope"]}', $d ), $J( '{"max":[1,"7",3]}', $d ), $J( '{"+":[1,"2"]}', $d ) ),
    array( TRUE, TRUE, TRUE, FALSE, TRUE, TRUE, 2, 3, TRUE, TRUE, TRUE, FALSE, TRUE, array( 'nope' ), 7.0, 3.0 ),
    'JsonLogic: in / notin / contains / not_contains / anyin ( lists and text ), len, some / all / none ( all of an empty list is false ), like, missing, max, +' );
$err = array();
foreach( array( '{"frobnicate":[1]}', '{">":[{"var":"nope"},1]}', '{"/":[1,0]}' ) as $l )
    try { $J( $l, $d ); $err[] = 'no error'; } catch( JsonLogicException $e ) { $err[] = substr( $e->getMessage(), 0, 12 ); }
eq( $err, array( "operator 'fr", "'>' needs nu", 'division by ' ), 'JsonLogic: an operator that is not known, a number comparison with no value, a division by zero: an error - never true or false' );

$scm = json_decode( (string)file_get_contents( $here . '/../lib/resources/scm/scm-bp-checks.json' ), TRUE );
$ops = array(); $ran = 0;
foreach( $scm['checks'] as $c )
{
    JsonLogic::operatorsOf( $c['logic_expression'], $ops );
    try { JsonLogic::apply( $c['logic_expression'], array() ); $ran++; } catch( JsonLogicException $e ) { if( strpos( $e->getMessage(), 'needs numbers' ) !== FALSE ) $ran++; }
}
eq( array( array_values( array_diff( array_keys( $ops ), JsonLogic::OPERATORS ) ), $ran === count( $scm['checks'] ), count( $scm['checks'] ) > 100 ), array( array(), TRUE, TRUE ),
    'every best practice check of Strata Cloud Manager ( scm-bp-checks.json ) uses operators JsonLogic knows and can be evaluated' );

// ---- the rule set of the repository
$rules = ConfigValidation::loadRules( ConfigValidation::defaultRulesFile() );
$on = array_filter( $rules, function( $r ) { return $r['enabled']; } );
eq( array( count( $rules ), count( $on ), count( array_filter( $rules, function( $r ) { return in_array( 'panorama', $r['scope'], TRUE ); } ) ),
        $rules['device.mgt-config.password-complexity.minimum-length']['scope'], $rules['device.setting.tcp.urgent-data']['scope'], ConfigValidation::absolutePath( $rules['device.system.timezone'] ),
        ConfigValidation::absolutePath( $rules['device.mgt-config.password-complexity.enabled'] ) ),
    array( 84, 70, 46, array( 'firewall', 'panorama' ), array( 'firewall' ), "/config/devices/entry[@name='localhost.localdomain']/deviceconfig/system/timezone", '/config/mgt-config/password-complexity/enabled' ),
    'the rule set of the repository: 84 rules, 70 on, 46 also for Panorama itself ( a dataplane setting is a firewall setting ); the path of a rule in the configuration' );
$bad = function( array $r ) { try { ConfigValidation::checkRules( $r ); return 'no error'; } catch( Exception $e ) { return $e->getMessage(); } };
eq( array( $bad( array( array( 'xpath' => 'a' ) ) ), $bad( array( array( 'id' => 'x', 'xpath' => '/config/a' ) ) ), $bad( array( array( 'id' => 'x', 'xpath' => 'a' ), array( 'id' => 'x', 'xpath' => 'b' ) ) ),
        $bad( array( array( 'id' => 'x', 'xpath' => 'a', 'logic' => array( 'frobnicate' => array( 1 ) ) ) ) ), $bad( array( array( 'id' => 'x', 'xpath' => 'a', 'scope' => array( 'template' ) ) ) ),
        $bad( array( array( 'id' => 'x', 'xpath' => 'a', 'severity' => 'huge' ) ) ) ),
    array( 'rule #0: no "id"', "rule 'x': \"xpath\" is missing or not relative (deviceconfig/..., mgt-config/...)", "rule 'x': the id is used twice", "rule 'x': operator(s) not known: frobnicate",
        "rule 'x': \"scope\" is a list of firewall / panorama", "rule 'x': \"severity\" is one of critical / high / medium / low / info" ),
    'a broken rule set is refused, with the rule: no id, an absolute path, an id twice, an operator that is not known, a scope / severity that does not exist' );

// ---- a firewall and Panorama itself
$xml = function( $device, $mgt = '', $more = '' ) {
    $d = new DOMDocument();
    $d->loadXML( '<config version="11.1.0"><mgt-config>' . $mgt . '</mgt-config><devices><entry name="localhost.localdomain"><deviceconfig>' . $device . '</deviceconfig>' . $more . '</entry></devices></config>' );
    return $d;
};
$my = ConfigValidation::checkRules( array(
    array( 'id' => 'tz', 'xpath' => 'deviceconfig/system/timezone', 'expected' => 'Europe/Berlin', 'variable' => '{{ TIMEZONE }}' ),
    array( 'id' => 'banner', 'xpath' => 'deviceconfig/system/login-banner', 'expected' => 'Authorised   users only.' ),
    array( 'id' => 'idle', 'xpath' => 'deviceconfig/setting/management/idle-timeout', 'logic' => array( '<=' => array( 1, array( 'var' => 'value' ), 60 ) ), 'expected' => '1 - 60' ),
    array( 'id' => 'pw-len', 'xpath' => 'mgt-config/password-complexity/minimum-length', 'logic' => array( '>=' => array( array( 'var' => 'value' ), 12 ) ), 'expected' => 'at least 12', 'severity' => 'high' ),
    array( 'id' => 'ntp', 'xpath' => 'deviceconfig/system/ntp-servers/primary-ntp-server/ntp-server-address', 'logic' => array( '!!' => array( array( 'var' => 'exists' ) ) ), 'expected' => 'set' ),
    array( 'id' => 'tcp', 'xpath' => 'deviceconfig/setting/tcp/urgent-data', 'expected' => 'clear', 'scope' => array( 'firewall' ) ),
    array( 'id' => 'dns', 'xpath' => 'deviceconfig/system/dns-setting/servers', 'logic' => array( 'and' => array( array( 'var' => 'exists' ), array( '!' => array( array( 'var' => 'value' ) ) ) ) ), 'expected' => 'servers below it' ),
    array( 'id' => 'permit', 'xpath' => 'deviceconfig/system/permitted-ip', 'logic' => array( 'and' => array( array( '>' => array( array( 'len' => array( array( 'var' => 'entries' ) ) ), 0 ) ),
        array( 'none' => array( array( 'var' => 'entries' ), array( '==' => array( array( 'var' => '' ), '0.0.0.0/0' ) ) ) ) ) ), 'expected' => 'a list without 0.0.0.0/0' ),
    array( 'id' => 'off', 'xpath' => 'deviceconfig/system/motd', 'expected' => 'x', 'enabled' => FALSE ),
    array( 'id' => 'broken', 'xpath' => 'deviceconfig/system/hostname', 'logic' => array( '>' => array( array( 'var' => 'value' ), 5 ) ) ),
) );
$vsys = '<vsys><entry name="vsys1"/></vsys>';
$fw = $xml( '<system><timezone>UTC</timezone><login-banner>Authorised users
   only.</login-banner><hostname>fw1</hostname><dns-setting><servers><primary>192.0.2.1</primary></servers></dns-setting>'
    . '<permitted-ip><entry name="192.0.2.0/24"/><entry name="0.0.0.0/0"/></permitted-ip></system><setting><management><idle-timeout>10</idle-timeout></management><tcp><urgent-data>clear</urgent-data></tcp></setting>',
    '<password-complexity><minimum-length>8</minimum-length></password-complexity>', $vsys );
$r = ConfigValidation::validate( $fw, $my );
$st = array_column( $r['results'], 'status', 'id' ); $val = array_column( $r['results'], 'value', 'id' ); $msg = array_column( $r['results'], 'message', 'id' );
eq( array( $r['kind'], $r['version'], $st, $r['summary'], $val['pw-len'], $val['ntp'], $val['permit'], (bool)preg_match( "/needs numbers/", $msg['broken'] ) ),
    array( 'firewall', '11.1.0', array( 'tz' => 'differs', 'banner' => 'ok', 'idle' => 'ok', 'pw-len' => 'differs', 'ntp' => 'missing', 'tcp' => 'ok', 'dns' => 'ok', 'permit' => 'differs', 'broken' => 'error' ),
        array( 'ok' => 4, 'differs' => 3, 'missing' => 1, 'error' => 1 ), '8', null, '192.0.2.0/24, 0.0.0.0/0', TRUE ),
    'firewall: equal ( white space normalised ), a range, at least, exists, a node with settings below it, a list of entries - ok / differs / missing; a rule that can not be evaluated on the value is an error, not a verdict; a rule that is off is not checked' );

$r2 = ConfigValidation::validate( $fw, $my, array( 'variables' => ConfigValidation::checkRules( array() ) + array( 'TIMEZONE' => 'UTC' ), 'all' => TRUE ) );
$st2 = array_column( $r2['results'], 'status', 'id' ); $rows = array_column( $r2['results'], null, 'id' );
$tmp = sys_get_temp_dir() . '/cfgval-' . getmypid();
@mkdir( $tmp );
file_put_contents( $tmp . '/vars.json', json_encode( array( '{{ TIMEZONE }}' => 'UTC', 'list' => array( 1 ) ) ) );
eq( array( $st2['tz'], $rows['tz']['expected'], $rows['tz']['variable'], $rows['tz']['variable_default'], $st2['off'], array_column( $r['results'], 'variable_default', 'id' )['tz'], ConfigValidation::loadVariables( $tmp . '/vars.json' ) ),
    array( 'ok', 'UTC', 'TIMEZONE', FALSE, 'off', TRUE, array( 'TIMEZONE' => 'UTC' ) ),
    'variables of the customer: the value of {{ TIMEZONE }} replaces the default of the rule; without it the row says that the default was used; with "all" a rule that is off is listed as off' );

$pano = $xml( '<system><timezone>Europe/Berlin</timezone><login-banner>Authorised users only.</login-banner></system><setting><tcp><urgent-data>oobinline</urgent-data></tcp></setting>', '',
    '<device-group><entry name="DG1"/></device-group><template><entry name="T1"><config><devices><entry name="localhost.localdomain"><deviceconfig><system><timezone>UTC</timezone></system></deviceconfig></entry></devices></config></entry></template>' );
$r3 = ConfigValidation::validate( $pano, $my, array( 'all' => TRUE ) );
$st3 = array_column( $r3['results'], 'status', 'id' );
eq( array( $r3['kind'], $st3['tz'], $st3['tcp'], $st3['pw-len'], ConfigValidation::validate( $pano, $my, array( 'kind' => 'firewall' ) )['kind'] ),
    array( 'panorama', 'ok', 'not-applicable', 'missing', 'firewall' ),
    'Panorama: a configuration without virtual systems ( as everywhere in pan-os-php ); its own settings are checked ( not those of a template ), a firewall-only rule is not applicable; the kind can be given' );

// ---- templates and template stacks: the effective value, where it is set, what is shadowed; network rules per object
$tplCfg = function( $device, $network = '', $vsys = '', $mgt = '' ) {
    return '<config>' . ( $mgt !== '' ? '<mgt-config>' . $mgt . '</mgt-config>' : '' ) . '<devices><entry name="localhost.localdomain">' . ( $device !== '' ? '<deviceconfig>' . $device . '</deviceconfig>' : '' )
        . ( $network !== '' ? '<network>' . $network . '</network>' : '' ) . ( $vsys !== '' ? '<vsys><entry name="vsys1">' . $vsys . '</entry></vsys>' : '' ) . '</entry></devices></config>';
};
$zpp = function( $name, $ok ) { return '<entry name="' . $name . '"><scan><entry name="8001"/><entry name="8002"/>' . ( $ok ? '<entry name="8003"/>' : '' ) . '</scan><discard-malformed-option>yes</discard-malformed-option>'
    . '<discard-overlapping-tcp-segment-mismatch>yes</discard-overlapping-tcp-segment-mismatch><discard-tcp-synack-with-data>yes</discard-tcp-synack-with-data><remove-tcp-timestamp>' . ( $ok ? 'yes' : 'no' ) . '</remove-tcp-timestamp></entry>'; };
$pan = new DOMDocument();
$pan->loadXML( '<config version="11.1.0"><devices><entry name="localhost.localdomain"><deviceconfig><system><timezone>Europe/Berlin</timezone></system></deviceconfig>'
    . '<template>'
    . '<entry name="T-GENERAL">' . $tplCfg( '<system><timezone>Europe/Berlin</timezone><login-banner>Authorised users only.</login-banner></system><setting><management><idle-timeout>10</idle-timeout></management></setting>',
        '<profiles><interface-management-profile><entry name="mgmt-only"><https>yes</https><ssh>yes</ssh></entry></interface-management-profile><zone-protection-profile>' . $zpp( 'ZPP-GOOD', TRUE ) . '</zone-protection-profile></profiles>',
        '', '<password-complexity><minimum-length>14</minimum-length></password-complexity>' ) . '</entry>'
    . '<entry name="T-SITE">' . $tplCfg( '<system><timezone>UTC</timezone></system>',
        '<profiles><interface-management-profile><entry name="legacy"><http>yes</http><telnet>no</telnet></entry><entry name="mgmt-only"><http>yes</http></entry></interface-management-profile>'
            . '<zone-protection-profile>' . $zpp( 'ZPP-WEAK', FALSE ) . '</zone-protection-profile></profiles>'
            . '<ike><crypto-profiles><ipsec-crypto-profiles><entry name="strong"><esp><encryption><member>aes-256-gcm</member></encryption></esp></entry>'
            . '<entry name="null-enc"><esp><encryption><member>null</member></encryption></esp></entry><entry name="ah-only"><ah><authentication><member>sha256</member></authentication></ah></entry></ipsec-crypto-profiles></crypto-profiles></ike>',
        '<zone><entry name="trust"><network><layer3><member>ethernet1/1</member></layer3><zone-protection-profile>ZPP-GOOD</zone-protection-profile><enable-packet-buffer-protection>yes</enable-packet-buffer-protection></network></entry>'
            . '<entry name="untrust"><network><layer3><member>ethernet1/2</member></layer3></network></entry></zone>' ) . '</entry>'
    . '</template>'
    . '<template-stack>'
    . '<entry name="STACK-A"><templates><member>T-SITE</member><member>T-GENERAL</member></templates><devices><entry name="0123456789AB"/></devices>'
        . $tplCfg( '<setting><management><idle-timeout>60</idle-timeout></management></setting>' ) . '</entry>'
    . '<entry name="STACK-B"><templates><member>T-GENERAL</member></templates></entry>'
    . '</template-stack></entry></devices></config>' );
$all6 = ConfigValidation::loadRules( ConfigValidation::defaultRulesFiles() );
eq( array( ConfigValidation::templates( $pan ), ConfigValidation::stacks( $pan ), ConfigValidation::parseTarget( $pan, 'firewall:0123456789AB' )['name'], array_column( ConfigValidation::sources( $pan, ConfigValidation::parseTarget( $pan, 'template-stack:STACK-A' ) ), 'label' ) ),
    array( array( 'T-GENERAL', 'T-SITE' ), array( 'STACK-A' => array( 'templates' => array( 'T-SITE', 'T-GENERAL' ), 'devices' => array( '0123456789AB' ) ), 'STACK-B' => array( 'templates' => array( 'T-GENERAL' ), 'devices' => array() ) ),
        'STACK-A', array( 'template stack STACK-A', 'template T-SITE', 'template T-GENERAL' ) ),
    'Panorama: its templates and template stacks ( templates in the order of the stack, firewalls ); a firewall is found by its serial; the sources of a stack: the stack, then its templates in order' );
$ra = ConfigValidation::validate( $pan, $my + $all6, array( 'target' => ConfigValidation::parseTarget( $pan, 'template-stack:STACK-A' ) ) );
$by = array(); foreach( $ra['results'] as $x ) $by[$x['id'] . ( $x['object'] !== null ? ' [' . $x['object'] . ']' : '' )] = $x;
eq( array( $ra['kind'], $by['tz']['status'], $by['tz']['value'], $by['tz']['origin'], $by['tz']['shadowed'], $by['idle']['value'], $by['idle']['origin'], $by['idle']['shadowed'][0]['origin'],
        $by['banner']['status'], $by['banner']['origin'], $by['pw-len']['status'], $by['pw-len']['origin'], $by['ntp']['status'], $by['ntp']['origin'] ),
    array( 'firewall', 'differs', 'UTC', 'template T-SITE', array( array( 'origin' => 'template T-GENERAL', 'value' => 'Europe/Berlin' ) ), '60', 'template stack STACK-A', 'template T-GENERAL',
        'ok', 'template T-GENERAL', 'ok', 'template T-GENERAL', 'missing', null ),
    'template stack: the effective value - the value of the stack itself wins, then the first template of the stack; where it is set, and the later templates that set it without effect ( the site template hides the time zone of the general one ); device settings of different templates add up; mgt-config of a template' );
eq( array( $by['network.interface-management-profile.no-http-telnet [legacy]']['status'], $by['network.interface-management-profile.no-http-telnet [mgmt-only]']['status'],
        $by['network.interface-management-profile.no-http-telnet [mgmt-only]']['origin'], count( $by['network.interface-management-profile.no-http-telnet [mgmt-only]']['shadowed'] ),
        $by['network.zone.zone-protection-profile [vsys1 / trust]']['status'], $by['network.zone.zone-protection-profile [vsys1 / untrust]']['status'], $by['network.zone.packet-buffer-protection [vsys1 / untrust]']['status'],
        $by['network.zone-protection-profile.packet-based-attack-protection [ZPP-GOOD]']['status'], $by['network.zone-protection-profile.packet-based-attack-protection [ZPP-WEAK]']['status'],
        $by['network.zone-protection-profile.reconnaissance-protection [ZPP-GOOD]']['origin'], $by['network.zone-protection-profile.reconnaissance-protection [ZPP-WEAK]']['status'],
        $by['network.ipsec-crypto-profile.encryption [strong]']['status'], $by['network.ipsec-crypto-profile.encryption [null-enc]']['status'], $by['network.ipsec-crypto-profile.encryption [ah-only]']['status'] ),
    array( 'differs', 'differs', 'template T-SITE', 1, 'ok', 'differs', 'differs', 'ok', 'differs', 'template T-GENERAL', 'differs', 'ok', 'differs', 'differs' ),
    'network rules run for every object of the stack: interface management profiles ( one defined in both templates is merged: per setting the first template that has it ), zones, zone protection profiles of both templates, IPSec crypto profiles ( null encryption, AH only )' );
$rb = ConfigValidation::validate( $pan, $my + $all6, array( 'target' => ConfigValidation::parseTarget( $pan, 'template:T-GENERAL' ), 'area' => 'network', 'all' => TRUE ) );
$rp = ConfigValidation::validate( $pan, $all6 );
$tErr = array();
foreach( array( 'template:NOPE', 'template-stack:NOPE', 'firewall:NOPE', 'stack' ) as $t )
    try { ConfigValidation::parseTarget( $pan, $t ); $tErr[] = 'ok'; } catch( Exception $e ) { $tErr[] = substr( $e->getMessage(), 0, 20 ); }
eq( array( array_unique( array_column( $rb['results'], 'area' ) ), count( array_filter( $rb['results'], function( $x ) { return $x['status'] === 'ok'; } ) ),
        count( array_filter( $rb['results'], function( $x ) { return $x['status'] === 'not-applicable' && $x['message'] === 'no object of this kind'; } ) ),
        $rp['kind'], count( array_filter( $rp['results'], function( $x ) { return $x['area'] === 'network'; } ) ), $tErr,
        ConfigValidation::nodeToArray( $pan->getElementsByTagName( 'ipsec-crypto-profiles' )->item( 0 ) )[1],
        ConfigValidation::mergeObjects( array( 'name' => 'p', 'http' => 'yes', 'list' => array( 'a' ), 'scan' => array( array( 'name' => '8001', 'action' => 'block' ) ) ),
            array( 'name' => 'p', 'http' => 'no', 'ssh' => 'yes', 'list' => array( 'b', 'c' ), 'scan' => array( array( 'name' => '8001', 'action' => 'alert', 'interval' => '2' ), array( 'name' => '8002' ) ) ) ) ),
    array( array( 'network' ), 3, 3, 'panorama', 0, array( "template 'NOPE' not ", "template stack 'NOPE", "firewall 'NOPE' is i", 'target= is device | ' ),
        array( 'name' => 'null-enc', 'esp' => array( 'encryption' => array( 'null' ) ) ),
        array( 'name' => 'p', 'http' => 'yes', 'list' => array( 'a' ), 'scan' => array( array( 'name' => '8001', 'action' => 'block', 'interval' => '2' ), array( 'name' => '8002' ) ), 'ssh' => 'yes' ) ),
    'one template, only the network rules: its objects are checked, a rule without an object of its kind is not applicable; Panorama itself has no network rules; a target that does not exist is an error; a node as data; two definitions of an object merged ( per setting the first one, a member list as a whole, entries by name )' );

// ---- the CLI
$fw->save( $tmp . '/fw.xml' );
file_put_contents( $tmp . '/rules.json', json_encode( array( 'schema' => ConfigValidation::SCHEMA, 'version' => 1, 'rules' => array_values( array_map( function( $x ) { return array_diff_key( $x, array( 'title' => 1 ) ); }, $my ) ) ) ) );
$run = function( $args ) use ( $here ) {
    $out = array(); $code = 0;
    exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $here . '/../utils/pan-os-php.php' ) . ' type=config-validation ' . $args . ' 2>&1', $out, $code );
    return array( $code, implode( "\n", $out ) );
};
list( $code, $out ) = $run( 'in=' . escapeshellarg( $tmp . '/fw.xml' ) . ' rules=' . escapeshellarg( $tmp . '/rules.json' ) . ' vars=' . escapeshellarg( $tmp . '/vars.json' )
    . ' actions=' . escapeshellarg( 'validate/exportToJson:' . str_replace( '/', '//', $tmp . '/r.json' ) . '/exportToHtml:' . str_replace( '/', '//', $tmp . '/r.html' ) ) );
$j = json_decode( (string)@file_get_contents( $tmp . '/r.json' ), TRUE ); $html = (string)@file_get_contents( $tmp . '/r.html' );
eq( array( $code, (bool)preg_match( '/firewall, PAN-OS 11\.1\.0: 9 check\(s\) - ok 5 \| differs 2 \| missing 1 \| error 1 \(1 rule\(s\) off/', $out ), (bool)preg_match( '/DIFFERS\s+pw-len\n\s+is: \'8\'\s+expected: \'at least 12\'/', $out ),
        (bool)preg_match( '/MISSING\s+ntp\n\s+is: \(not set\)/', $out ), preg_match( '/ OK\s+banner/', $out ), $j['summary'] ?? null, array_column( $j['results'] ?? array(), 'id' ),
        (bool)preg_match( '#<td>pw-len</td>#', $html ), preg_match( '#<td>banner</td>#', $html ) ),
    array( 0, TRUE, TRUE, TRUE, 0, array( 'ok' => 5, 'differs' => 2, 'missing' => 1, 'error' => 1 ), array( 'pw-len', 'ntp', 'permit', 'broken' ), TRUE, 0 ),
    'CLI: the summary, then what differs / is missing with the value and what is expected ( a fulfilled rule only with "all" ); exportToJson and exportToHtml hold the same rows' );
list( $code, $out ) = $run( 'in=' . escapeshellarg( $tmp . '/fw.xml' ) . ' all' );
list( $code2, $out2 ) = $run( 'rules=list' );
$pan->save( $tmp . '/pan.xml' );
list( $code4, $out4 ) = $run( 'in=' . escapeshellarg( $tmp . '/pan.xml' ) . ' target=template-stack:any area=network' );
list( $code5, $out5 ) = $run( 'in=' . escapeshellarg( $tmp . '/pan.xml' ) );
list( $code6, $out6 ) = $run( 'in=' . escapeshellarg( $tmp . '/fw.xml' ) . ' target=template:T1' );
list( $code3, $out3 ) = $run( 'in=' . escapeshellarg( $tmp . '/fw.xml' ) . ' rules=' . escapeshellarg( $tmp . '/vars.json' ) );
eq( array( $code, (bool)preg_match( '/70 check\(s\)/', $out ), (bool)preg_match( '/without a value of the customer/', $out ), (bool)preg_match( '/ OFF\s+device\.system\.motd-and-banner\.motd-enable/', $out ),
        $code2, (bool)preg_match( '/90 rule\(s\), 76 on/', $out2 ), $code3 !== 0, (bool)preg_match( '/no JSON with "rules"/', $out3 ) ),
    array( 0, TRUE, TRUE, TRUE, 0, TRUE, TRUE, TRUE ),
    'CLI with the rule sets of the repository ( device + network ): 70 checks on a firewall without network objects, the note on variables without a value, "all" lists a rule that is off; rules=list; a file that is no rule set is refused' );

eq( array( $code4, preg_match_all( '/config validation - template stack STACK-[AB]/', $out4 ), (bool)preg_match( '/the first one that sets a value wins: template stack STACK-A > template T-SITE > template T-GENERAL/', $out4 ),
        (bool)preg_match( "/DIFFERS\s+network\.interface-management-profile\.no-http-telnet  \[mgmt-only\]\n\s+is: '\{\"http\":\"yes\",\"https\":\"yes\",\"ssh\":\"yes\"\}'.*set in: template T-SITE\n\s+also defined in template T-GENERAL - merged/", $out4 ),
        $code5, (bool)preg_match( '/config validation - Panorama itself/', $out5 ), (bool)preg_match( '/target=template-stack:any \(2 template stack\(s\)\)/', $out5 ),
        $code6 !== 0, (bool)preg_match( '/part of a Panorama configuration/', $out6 ) ),
    array( 0, 2, TRUE, TRUE, 0, TRUE, TRUE, TRUE, TRUE ),
    'CLI on a Panorama configuration: target=template-stack:any checks every stack ( order of the sources, where a value is set, what is hidden ); without a target Panorama itself, with the note on its template stacks; a template target on a firewall is refused' );

// ---- the BP JSON editor ( utils/common/html/editor/bp_setting/bp_setting-editor.html ) knows a rule set: its helpers
// without a page ( between the marks <rule-set-helpers> ), run with node
$html = (string)file_get_contents( $here . '/../utils/common/html/editor/bp_setting/bp_setting-editor.html' );
$node = trim( (string)shell_exec( 'command -v node 2>/dev/null' ) );
if( !preg_match( '#// <rule-set-helpers>[^\n]*\n(.*?)// </rule-set-helpers>#s', $html, $m ) )
    eq( FALSE, TRUE, 'the editor has the helpers of a rule set' );
elseif( $node === '' )
    print "skip the editor helpers: no node\n";
else
{
    $js = $m[1] . "\n" . 'const fs = require("fs"); const out = [];
        const sets = process.argv.slice(2).map(f => JSON.parse(fs.readFileSync(f, "utf8")));
        out.push(sets.map(isRuleSet), isRuleSet({ virus: {} }), isRuleSet(null));
        out.push(sets.map(s => Object.keys(ruleProblems(s.rules)).length));
        out.push([parseLogic(\'{">=":[{"var":"value"},12]}\').ok, parseLogic("{oops").ok, parseLogic("[1]").ok, parseLogic(\'{"a":1,"b":2}\').ok]);
        const rules = sets[0].rules;
        out.push([rules.filter(r => ruleMatches(r, "all", "password-complexity")).length, rules.filter(r => ruleMatches(r, "network", "")).length, sets[1].rules.filter(r => ruleMatches(r, "network", "ZONE")).length]);
        out.push(ruleProblems([{ id: "a", xpath: "x", scope: ["firewall"] }, { id: "a", xpath: "/config/x", scope: [] }, { xpath: "y", scope: ["firewall"] }]));
        const n = newRule([{ id: "own.rule-1" }], "network"); out.push([n.id, n.area, n.enabled, Object.keys(n.logic)]);
        console.log(JSON.stringify(out));';
    file_put_contents( $tmp . '/helpers.js', $js );
    $files = ConfigValidation::defaultRulesFiles();
    $got = json_decode( (string)shell_exec( escapeshellarg( $node ) . ' ' . escapeshellarg( $tmp . '/helpers.js' ) . ' ' . escapeshellarg( $files[0] ) . ' ' . escapeshellarg( $files[1] ) . ' 2>&1' ), TRUE );
    eq( $got, array( array( TRUE, TRUE ), FALSE, FALSE, array( 0, 0 ), array( TRUE, FALSE, FALSE, FALSE ), array( 11, 0, 4 ),
            array( '1' => array( 'the id is used twice', 'the XPath is missing or not relative (deviceconfig/..., network/..., mgt-config/...)', 'no scope' ), '2' => array( 'no id' ) ),
            array( 'own.rule-2', 'network', TRUE, array( '==' ) ) ),
        'BP JSON editor: it recognises a rule set of type=config-validation ( both files of the repository, without a problem ) and not a BP JSON of the security profiles; the logic field takes a JsonLogic rule only; search and area filter; what pan-os-php would refuse is named per rule; a new rule' );
}

foreach( (array)glob( $tmp . '/*' ) as $f )
    @unlink( $f );
@rmdir( $tmp );

print "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed > 0 ? 1 : 0 );
