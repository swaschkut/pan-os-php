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
 * PANW data: the credits estimators (ngfw-credits, training-credits) with synthetic values (a folder of pages instead of
 * the internet): the update (checks of the file / the script of the page), the table, the calculator (PanwData::calcInput,
 * PanwData::calculate) and the command line (calc). The expected numbers were calculated with the script of the page
 * of Palo Alto Networks on the same synthetic values.
 *   php tests/test_panw_credits.php
 */
require_once dirname( __FILE__ ) . '/../lib/misc-classes/PanwData.php';

$failed = array(); $checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    print ( $actual === $expected ? "ok   " : "FAIL " ) . $msg . "\n";
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
}
function err( callable $f ): string
{
    try { $f(); } catch( InvalidArgumentException | RuntimeException $e ) { return $e->getMessage(); }
    return '';
}
$tmp = sys_get_temp_dir() . '/panw-credits-' . getmypid();
mkdir( $tmp );
register_shutdown_function( function() use ( $tmp ) { PanwData::rmTree( $tmp ); } );
$site = $tmp . '/site';
$put = function( string $url, string $body ) use ( $site ) {
    $u = parse_url( $url );
    $p = $site . '/' . $u['host'] . $u['path'];
    if( !is_dir( dirname( $p ) ) )
        mkdir( dirname( $p ), 0755, TRUE );
    file_put_contents( $p, $body );
};
$fx = PanwData::folderFetcher( $site );
PanwData::source( 'ngfw-credits' );
PanwData::source( 'training-credits' );
$root = $tmp . '/cache';

// ---- Software NGFW credits: a synthetic pricing file (the structure of the page, other values)
$pricing = array(
    'version' => '9.9', 'hours_per_month' => 730,
    'vmseries' => array(
        'vcpu_tiers' => array( array( 'id' => 't1', 'label' => '1-4 vCPUs', 'min' => 1, 'max' => 4, 'multiplier' => 2 ),
            array( 'id' => 't2', 'label' => '5+ vCPUs', 'min' => 5, 'max' => null, 'multiplier' => 3 ) ),
        'subscriptions' => array(
            array( 'id' => 'atp', 'label' => 'Threat A', 'rate' => 0.25, 'default_checked' => TRUE, 'hidden' => FALSE ),
            array( 'id' => 'auf', 'label' => 'URL A', 'rate' => 0.25, 'default_checked' => TRUE, 'hidden' => FALSE ),
            array( 'id' => 'awf', 'label' => 'Sandbox A', 'rate' => 0.25, 'default_checked' => FALSE, 'hidden' => FALSE ),
            array( 'id' => 'dlp', 'label' => 'Data A', 'rate' => 0.5, 'default_checked' => FALSE, 'hidden' => FALSE ),
            array( 'id' => 'tp', 'label' => 'Threat old', 'rate' => 0.1, 'default_checked' => FALSE, 'hidden' => TRUE ),
            array( 'id' => 'mc', 'label' => 'Fabric', 'rate' => 0.1, 'default_checked' => FALSE, 'hidden' => FALSE ),
            array( 'id' => 'atp_plus', 'label' => 'Threat A plus', 'rate' => 0.4, 'default_checked' => FALSE, 'hidden' => FALSE ) ),
        'management' => array(
            array( 'id' => 'panorama', 'label' => 'Mgr', 'rate' => 0.1, 'default_checked' => FALSE, 'hidden' => FALSE ),
            array( 'id' => 'scm_pro', 'label' => 'Cloud mgr', 'rate' => 0.2, 'default_checked' => FALSE, 'hidden' => FALSE ),
            array( 'id' => 'sls', 'label' => 'Logs', 'rate' => 0.05, 'default_checked' => FALSE, 'hidden' => FALSE ) ),
        'support' => array( array( 'id' => 'premium', 'label' => 'Premium', 'rate' => 0.2, 'unavailable_products' => array() ),
            array( 'id' => 'partner', 'label' => 'Partner', 'rate' => 0.15, 'unavailable_products' => array( 'airs', 'airs_firewall' ) ) ),
        'incentive_discounts' => array( array( 'threshold_pct' => 0.5, 'discount' => 0.1 ), array( 'threshold_pct' => 1, 'discount' => 0.2 ) ),
        'dependencies' => array( 'removes' => array( 'atp' => array( 'tp', 'atp_plus' ), 'atp_plus' => array( 'atp' ), 'scm_pro' => array( 'sls' ) ),
            'requires' => new stdClass(), 'always_disabled' => array( 'tp' ), 'auto_enables' => array( 'mc' => array( 'scm_pro' ) ) ),
        'iot_group' => array(), 'airs_uplift_multiplier' => 1.5, 'fedramp_uplift_rate' => 0.1,
        'bundles' => array( array( 'id' => 'basic', 'label' => 'Basic', 'desc' => 'basic bundle', 'subscriptions' => array( 'atp', 'auf' ), 'management' => array() ) ),
        'performance' => array( 'not' => 'kept' ),
    ),
    'aws' => array(
        'tiers' => array( 'base' => array( 'hourly_rate' => 1, 'credits_per_hour' => 100, 'label' => 'Base', 'sw_credits_no_support' => 40 ),
            'premium' => array( 'hourly_rate' => 2, 'credits_per_hour' => 200, 'label' => 'Premium', 'sw_credits_no_support' => 80 ) ),
        'additional_az' => array( 'base' => array( 'hourly_rate' => 0.25, 'credits_per_hour' => 25, 'label' => 'Base AZ', 'sw_credits_no_support' => 10 ),
            'premium' => array( 'hourly_rate' => 0.5, 'credits_per_hour' => 50, 'label' => 'Premium AZ', 'sw_credits_no_support' => 20 ) ),
        'traffic' => array( 'tiers' => array( array( 'rate' => 0.05, 'credits' => 5, 'label' => 'First 10 TB', 'limit_gb' => 10000, 'sw_credits_no_support' => 2 ),
            array( 'rate' => 0.02, 'credits' => 2, 'label' => 'Above 10 TB', 'sw_credits_no_support' => 0.8 ) ) ),
        'subscriptions' => array( 'atp' => array( 'percentage' => 0.25, 'label' => 'Threat A', 'default_checked' => TRUE, 'auto_enables' => null ),
            'dlp' => array( 'percentage' => 0.5, 'label' => 'Data A', 'default_checked' => FALSE, 'auto_enables' => 'panorama' ) ),
        'management' => array( 'panorama' => array( 'percentage' => 0.1, 'label' => 'Mgr' ), 'scm' => array( 'percentage' => 0.2, 'label' => 'Cloud mgr' ) ),
        'egress' => array( 'eip' => array( 'rate' => 0.02, 'credits' => 2, 'label' => 'EIP' ), 'eu-central-1' => array( 'rate' => 0.1, 'credits' => 10, 'label' => 'Europe (Frankfurt)' ) ),
        'support' => array( array( 'id' => 'premium', 'label' => 'Premium', 'rate' => 0.2, 'unavailable_products' => array() ) ),
    ),
    'azure' => array(
        'tiers' => array( 'base' => array( 'hourly_rate' => 1, 'credits_per_hour' => 100, 'label' => 'Standard', 'sw_credits_no_support' => 40 ) ),
        'traffic' => array( 'rate' => 0.01, 'credits' => 1, 'label' => 'flat', 'sw_credits_no_support' => 0.4 ),
        'subscriptions' => array( 'atp' => array( 'percentage' => 0.25, 'label' => 'Threat A' ) ),
        'management' => array( 'panorama' => array( 'percentage' => 0.1, 'label' => 'Mgr' ) ),
        'support' => array( array( 'id' => 'premium', 'label' => 'Premium', 'rate' => 0.2, 'unavailable_products' => array() ) ),
    ),
);
// a file without a part the calculation needs: refused, nothing cached
$bad = $pricing;
unset( $bad['aws']['traffic'] );
$put( PanwDataNgfwCredits::CONFIG_URL, json_encode( $bad ) );
eq( strpos( err( function() use ( $root, $fx ) { PanwData::update( $root, 'ngfw-credits', $fx ); } ), 'aws.traffic is missing' ) !== FALSE && PanwData::meta( $root, 'ngfw-credits' ) === null,
    TRUE, 'ngfw-credits: a file without a needed part is refused (the page may have changed), no cache' );
$put( PanwDataNgfwCredits::CONFIG_URL, json_encode( $pricing ) );
$meta = PanwData::update( $root, 'ngfw-credits', $fx );
$kept = json_decode( file_get_contents( $root . '/ngfw-credits/data/pricing.json' ), TRUE );
eq( array( $meta['rows'], $meta['versions'][0]['version'], isset( $kept['pricing']['vmseries']['performance'] ), $kept['pricing']['hours_per_month'] ),
    array( 37, 'pricing 9.9', FALSE, 730 ), 'ngfw-credits: update - the values (only what the calculation uses)' );
$t = PanwData::table( $root, 'ngfw-credits', array( 'product' => 'VM-Series', 'kind' => 'vCPU tier' ) );
eq( array_map( function( $r ) { return $r['item'] . ' | ' . $r['value'] . ' | ' . $r['detail']; }, $t['rows'] ),
    array( '1-4 vCPUs | 2 credits per vCPU | vCPUs 1 - 4', '5+ vCPUs | 3 credits per vCPU | vCPUs 5 - any' ), 'ngfw-credits: table (product, kind)' );
$t = PanwData::table( $root, 'ngfw-credits', array( 'product' => 'Cloud NGFW for AWS', 'q' => 'frankfurt' ) );
eq( array( $t['total'], $t['rows'][0]['value'] ), array( 1, '$0.1 per GB' ), 'ngfw-credits: table (search)' );

$calc = function( array $in ) use ( $root ) { return PanwData::calculate( $root, 'ngfw-credits', $in ); };
$credits = function( array $t, string $col = 'credits' ) { return array_map( function( $r ) use ( $col ) { return $r['item'] . '=' . json_encode( $r[$col] ); }, $t['rows'] ); };
// VM-Series: the page gives 44.64 (fw 24, subscriptions 10.8 after 10 % discount, management 2.4, support 7.44)
$t = $calc( array( 'product' => 'vmseries', 'instances' => '3', 'vcpus' => '4', 'subscriptions' => 'atp,auf', 'management' => 'panorama' ) );
eq( $credits( $t ), array( 'Firewall=24', 'Subscription: Threat A=6', 'Subscription: URL A=6', 'Incentive discount=-1.2', 'Management: Mgr=2.4', 'Support: Premium=7.44', 'Total=44.64' ),
    'vm-series: firewall, subscriptions, incentive discount, management, support' );
// FedRAMP, the higher discount, a management replaced by another (sls by scm_pro): the page gives 145.68
$t = $calc( array( 'product' => 'vmseries', 'instances' => 2, 'vcpus' => 8, 'subscriptions' => array( 'atp', 'auf', 'awf', 'dlp' ), 'management' => array( 'scm_pro', 'sls' ), 'fedramp' => 'yes' ) );
eq( array( end( $t['rows'] )['credits'], $t['summary'][2]['value'], $t['warnings'] ), array( 145.68, '60', array( 'left out (another choice includes / replaces it): sls' ) ),
    'vm-series: FedRAMP (subscriptions without discount + uplift), dependencies' );
// AI Runtime Security firewall: uplift, a choice that adds the management (mc -> scm_pro): the page gives 133.92
$t = $calc( array( 'product' => 'airs-firewall', 'instances' => 1, 'vcpus' => 16, 'subscriptions' => 'atp,mc', 'fedramp' => TRUE ) );
eq( array( $t['rows'][0]['credits'], end( $t['rows'] )['credits'], $t['warnings'] ), array( 72.0, 133.92, array( 'added (needed by a choice): scm_pro', 'FedRAMP: not for the AI Runtime Security firewall (its uplift is included) - left out' ) ),
    'airs-firewall: uplift x 1.5, auto enabled management, no FedRAMP' );
// Cloud NGFW for AWS: the page gives Software NGFW credits 406, Cloud NGFW credits 845, $6,169.30 a month
$t = $calc( array( 'product' => 'cngfw-aws', 'resources' => 2, 'az' => 4, 'traffic' => 12000, 'sku' => 'premium', 'subscriptions' => 'atp', 'management' => 'scm',
    'egress_region' => 'eu-central-1', 'egress_traffic' => 500, 'eips' => 3 ) );
eq( array( $credits( $t, 'sw' ), $credits( $t, 'legacy' ), $t['summary'][2]['value'] ),
    array( array( 'Deployment: 2 x Premium=160', 'Further availability zones: 1=40', 'Traffic: 12000 GB per month=30', 'Egress NAT: 500 GB per month (eu-central-1)=3', 'Egress NAT: 3 managed EIPs=2',
            'Security services (25 %): atp=57', 'Management (20 %): scm=46', 'Support: Premium (20 %, Software NGFW credits only)=68', 'Total=406' ),
        array( 'Deployment: 2 x Premium=400', 'Further availability zones: 1=100', 'Traffic: 12000 GB per month=74', 'Egress NAT: 500 GB per month (eu-central-1)=7', 'Egress NAT: 3 managed EIPs=6',
            'Security services (25 %): atp=143', 'Management (20 %): scm=115', 'Support: Premium (20 %, Software NGFW credits only)=0', 'Total=845' ),
        '$6,169.30 (deployment $5,336.30, traffic $833.00)' ), 'cngfw-aws: AZ, traffic tiers, egress NAT, EIPs - both kinds of credits, USD per month' );
// Cloud NGFW for Azure: 196 / 409 / $2,990.25
$t = $calc( array( 'product' => 'cngfw-azure', 'resources' => 3, 'traffic' => 2500, 'subscriptions' => 'atp', 'management' => 'panorama' ) );
eq( array( $t['summary'][0]['value'], $t['summary'][1]['value'], $t['summary'][2]['value'] ), array( '196', '409', '$2,990.25 (deployment $2,956.50, traffic $33.75)' ), 'cngfw-azure' );
$t = $calc( array( 'product' => 'cngfw-aws', 'subscriptions' => 'dlp' ) );
eq( $t['warnings'], array( 'added (needed by dlp): panorama' ), 'cngfw-aws: a service that needs a management (as the page)' );
// what is refused
eq( array(
        err( function() use ( $calc ) { $calc( array( 'product' => 'airs-firewall', 'support' => 'partner' ) ); } ),
        err( function() use ( $calc ) { $calc( array( 'product' => 'cngfw-azure', 'subscriptions' => 'awf' ) ); } ),
        err( function() use ( $calc ) { $calc( array( 'product' => 'cngfw-aws', 'management' => 'panorama,scm' ) ); } ),
        err( function() use ( $calc ) { $calc( array( 'product' => 'vmseries', 'subscriptions' => 'tp' ) ); } ),
        err( function() use ( $calc ) { $calc( array( 'product' => 'vmseries', 'vcpus' => '-2' ) ); } ),
        err( function() use ( $calc ) { $calc( array( 'product' => 'cngfw-azure', 'sku' => 'premium' ) ); } ),
        err( function() use ( $calc ) { $calc( array( 'cpu' => 2 ) ); } ),
        err( function() use ( $calc ) { $calc( array( 'fedramp' => 'maybe' ) ); } ),
    ),
    array( 'support: Partner is not offered for the AI Runtime Security firewall', 'subscriptions: awf is not offered for Cloud NGFW for Azure',
        'management: only one for Cloud NGFW (panorama, scm)', 'subscriptions: unknown value "tp" (atp, auf, awf, dlp, mc, atp_plus)', 'vcpus: a number >= 0, not "-2"',
        'sku: base for Cloud NGFW for Azure', 'unknown field "cpu" (product, instances, vcpus, resources, sku, az, traffic, subscriptions, management, support, fedramp, egress_region, egress_traffic, eips)',
        'fedramp: yes or no, not "maybe"' ), 'calculator: what is refused (the field named)' );
$form = PanwData::source( 'ngfw-credits' )->calcForm( $root . '/ngfw-credits' );
eq( array( array_column( $form['product']['choices'], 'value' ), count( $form['subscriptions']['choices'] ), $form['sku']['choices'][2]['for'], $form['az']['for'] ),
    array( array( 'vmseries', 'airs-firewall', 'cngfw-aws', 'cngfw-azure' ), 9, array( 'cngfw-azure' ), array( 'product' => array( 'cngfw-aws' ) ) ),
    'calcForm: the choices from the data, per product (hidden subscriptions not offered)' );

// ---- training credits: a synthetic page with the script of the estimator (an object literal)
$page = '<html><head><script src="x.js"></script></head><body><div x-data="estimatorApp()"></div><script>
    function estimatorApp() {
      return {
        activeTab: \'subs\',
        learningSubscription: { name: \'Learning Subscription (Annual)\', credits: 40, seats: 0 },
        // the courses
        courses: [
          { id: \'k1\', code: \'TST-100\', name: \'Firewall Basics: "Setup"\', family: \'NGFW\', category: \'Network Security\', duration: 4, credits: 32, seats: 0, link: \'https://www.example.com/tst-100\' },
          { id: "k2", code: \'TST-200\', name: \'\', family: \'SASE\', category: \'SASE\', duration: 1, credits: 8, seats: 0, link: \'javascript:alert(1)\' },
        ],
        certificationTiers: [
          { tier: \'Expert\', cost: 2.5, certs: [ { id: \'x1\', family: \'Network Security\', name: \'Firewall Expert\', seats: 0 } ] },
          /* the entry level */
          { tier: \'Entry\', cost: 1, certs: [ { id: \'x2\', family: \'Cybersecurity\', category: \'Foundational\', name: \'Starter\', seats: 0, link: \'https://www.example.com/x2\' } ] }
        ],
        calculateTotalCredits() { return 0; },
        triggerPdfDownload() { const payload = JSON.stringify({ totalCredits: this.calculateTotalCredits(), estimatedUsd: this.calculateTotalCredits() * 90 }); }
      }
    }
</script></body></html>';
$put( PanwDataTrainingCredits::URL, str_replace( 'credits: 32', 'credits: thirty', $page ) );
eq( strpos( err( function() use ( $root, $fx ) { PanwData::update( $root, 'training-credits', $fx ); } ), 'courses - no value at' ) !== FALSE, TRUE,
    'training-credits: a script that is not read - refused (the page may have changed)' );
$put( PanwDataTrainingCredits::URL, $page );
$meta = PanwData::update( $root, 'training-credits', $fx );
$t = PanwData::table( $root, 'training-credits' );
eq( array( $meta['rows'], array_map( function( $r ) { return implode( ' | ', array( $r['kind'], $r['id'], $r['name'], $r['category'], $r['days'], $r['credits'], $r['usd'], $r['url'] ) ); }, $t['rows'] ) ),
    array( 5, array(
        'Learning subscription | learning-subscription | Learning Subscription (Annual) |  |  | 40 | 3600 | ' . PanwDataTrainingCredits::URL,
        'Instructor-led training | k1 | TST-100 Firewall Basics: "Setup" | Network Security | 4 | 32 | 2880 | https://www.example.com/tst-100',
        'Instructor-led training | k2 | TST-200 | SASE | 1 | 8 | 720 | ',
        'Certification voucher | x1 | Firewall Expert (Expert) | Network Security |  | 2.5 | 225 | ' . PanwDataTrainingCredits::CERT_URL,
        'Certification voucher | x2 | Starter (Entry) | Foundational |  | 1 | 90 | https://www.example.com/x2' ) ),
    'training-credits: items of the script (strings, comments, a comma at the end, only https links), the price of a credit' );
$t = PanwData::calculate( $root, 'training-credits', array( 'seats' => 'learning-subscription:5,k1:2,x1:3' ) );
eq( array( array_map( function( $r ) { return $r['item'] . ' ' . $r['seats'] . ' ' . json_encode( $r['credits'] ) . ' ' . json_encode( $r['usd'] ); }, $t['rows'] ), array_column( $t['summary'], 'value' ) ),
    array( array( 'Learning Subscription (Annual) 5 200 18000', 'TST-100 Firewall Basics: "Setup" 2 64 5760', 'Firewall Expert (Expert) 3 7.5 675', 'Total 10 271.5 24435' ),
        array( '271.5', '$24,435.00', 'hybrid: learning subscription and instructor-led training' ) ), 'training-credits: calculator (seats x credits, price, hybrid)' );
eq( array( err( function() use ( $root ) { PanwData::calculate( $root, 'training-credits', array( 'seats' => 'k9:1' ) ); } ),
        err( function() use ( $root ) { PanwData::calculate( $root, 'training-credits', array( 'seats' => 'k1:-1' ) ); } ),
        err( function() use ( $root ) { PanwData::calculate( $root, 'training-credits', array( 'seats' => 'k1' ) ); } ),
        PanwData::calculate( $root, 'training-credits', array( 'seats' => array( 'k2' => 4 ) ) )['rows'][0]['credits'] ),
    array( 'seats: unknown value "k9" (learning-subscription, k1, k2, x1, x2)', 'seats: the count of k1 is a whole number from 0 to 100000', 'seats: "k1" - <value>:<count>, e.g. learning-subscription:2', 32.0 ),
    'training-credits: seats checked (the map of the viewer too)' );
eq( strpos( err( function() use ( $tmp ) { PanwData::calculate( $tmp . '/empty', 'training-credits', array() ); } ), 'no data' ) !== FALSE, TRUE, 'calculator without data: the hint to update' );
eq( err( function() use ( $root ) { PanwData::calculate( $root, 'eol-policy', array() ); } ), 'PANW data eol-policy: no calculator', 'a source without calculator' );
$pos = 0;
eq( PanwJsLiteral::parse( $s = "{a:1,'b':[true,null,-2.5e1,`t`],\"c\":'x\\'y\\u00e4'}", $pos ), array( 'a' => 1, 'b' => array( TRUE, null, -25.0, 't' ), 'c' => "x'yä" ), 'object literal (nothing is run)' );
eq( err( function() { $p = 0; PanwJsLiteral::parse( '{a: foo()}', $p ); } ), 'no value at 4 ("foo()}")', 'object literal: a call is no value' );

// ---- command line
$cli = function( string $args ) {
    exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( dirname( __FILE__ ) . '/../utils/pan-os-php.php' ) . ' type=panw-data ' . $args . ' 2>&1', $out, $rc );
    return array( $rc, implode( "\n", $out ) );
};
list( $rc, $out ) = $cli( 'source=ngfw-credits calc product=vmseries instances=3 vcpus=4 subscriptions=atp,auf management=panorama dir=' . escapeshellarg( $root ) );
eq( array( $rc, strpos( $out, ' - Item: Total | Credits: 44.64' ) !== FALSE, strpos( $out, ' Credits: 44.64' ) !== FALSE ), array( 0, TRUE, TRUE ), 'cli: calc (vm-series)' );
list( $rc, $out ) = $cli( 'source=ngfw-credits calc product=vmseries fedramp instances=2 vcpus=8 subscriptions=atp,auf,awf,dlp management=scm_pro csv-out=' . escapeshellarg( $tmp . '/c.csv' ) . ' dir=' . escapeshellarg( $root ) );
eq( array( $rc, strpos( (string)@file_get_contents( $tmp . '/c.csv' ), "Total,,145.68" ) !== FALSE ), array( 0, TRUE ), 'cli: calc fedramp (a field of kind bool without value), csv-out=' );
list( $rc, $out ) = $cli( 'source=training-credits calc seats=k1:2,x2:1 dir=' . escapeshellarg( $root ) );
eq( array( $rc, strpos( $out, 'Training credits: 65' ) !== FALSE ), array( 0, TRUE ), 'cli: calc (training)' );
list( $rc, $out ) = $cli( 'source=training-credits calc vcpus=2 dir=' . escapeshellarg( $root ) );
eq( strpos( $out, 'vcpus: no field of the calculator of training-credits (seats)' ) !== FALSE, TRUE, 'cli: a field of another calculator' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    print " - " . $f . "\n";
exit( count( $failed ) ? 1 : 0 );
