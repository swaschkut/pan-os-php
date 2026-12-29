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
 * type=scm-report: the as-built data ( report/asbuilt-data.json, read by the document builder ) takes from the export
 *  - the subscriptions from the instances of the tenant ( area tenant )
 *  - the Prisma Access version as values for lines of text ( "texts" )
 *  - the authentication method of GlobalProtect from the kind of the authentication profile
 *  - the Cloud Identity Engine directories ( area cie )
 *  - the Explicit Proxy locations in the form of the internal API ( region.entry[].@name / locations.member )
 *  - no row for a Prisma Access Agent client authentication that is an empty list
 * and scm-export:// gives no warning for the file of an endpoint that did not answer ( status error / unavailable ).
 * Synthetic export.
 *
 *   php tests/test_scm_asbuilt_data.php
 */
$repo = dirname( __DIR__ );
set_include_path( $repo . PATH_SEPARATOR . get_include_path() );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/develop/sase/scm/lib/SCMPrismaAccessExport.php';
require_once $repo . '/utils/develop/sase/scm/lib/SCMPrismaAccessReport.php';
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

$dir = sys_get_temp_dir() . '/pan-os-php-asbuilt-data-' . getmypid();
$exp = $dir . '/1234567890/20261228-000000';
$endpoints = array();
$put = function( string $area, string $name, string $file, $data, string $status = 'ok' ) use ( $exp, &$endpoints ) {
    if( !is_dir( dirname( "$exp/$file" ) ) )
        mkdir( dirname( "$exp/$file" ), 0700, TRUE );
    file_put_contents( "$exp/$file", json_encode( array( 'endpoint' => $name, 'area' => $area, 'status' => $status, 'data' => $data ) ) );
    $endpoints[] = array( 'area' => $area, 'name' => $name, 'file' => $file, 'status' => $status );
};
$put( 'tenant', 'instances', 'tenant/01_instances.json', array(
    array( 'app_id' => 'prisma_access', 'license_name' => 'Prisma Access Edition', 'tenant_instance_name' => 'ACME - Prisma Access', 'support_account_id' => '4711', 'tsg_id' => '1234567890' ),
    array( 'app_id' => 'logging_service', 'license_name' => 'logging_service', 'tenant_instance_name' => 'ACME - Data Lake', 'support_account_id' => '4711', 'tsg_id' => '1234567890' ) ) );
$put( 'tenant', 'prisma-access-version', 'tenant/03_prisma-access-version.json', array( 'dp_curr_version' => '10.2.10', 'dp_curr_version_display' => '6.1.0-Preferred (PAN-OS 10.2.10)' ) );
$put( 'mobile-users', 'authentication-profiles', 'mobile-users/13_authentication-profiles.json', array(
    array( 'name' => 'saml-acme', 'method' => array( 'saml_idp' => array( 'server_profile' => 'idp' ) ) ),
    array( 'name' => 'cie-acme', 'method' => array( 'cloud' => array() ) ),
    array( 'name' => 'odd-acme', 'method' => array( 'some_new_kind' => array() ) ) ) );
$put( 'mobile-users', 'mobile-agent-infrastructure-settings', 'mobile-users/20_mobile-agent-infrastructure-settings.json', array( array( 'name' => 'acme', 'portal_hostname' => array( 'default_domain' => array( 'hostname' => 'acme' ) ) ) ) );
$put( 'mobile-users', 'mobile-agent-global-settings', 'mobile-users/25_mobile-agent-global-settings.json', array( 'agent_version' => '6.3.3' ) );
$put( 'mobile-users', 'mobile-agent-authentication-settings', 'mobile-users/22_mobile-agent-authentication-settings.json', array(
    array( 'name' => 'a1', 'os' => 'Windows', 'authentication_profile' => 'cie-acme' ),
    array( 'name' => 'a2', 'os' => 'Mac', 'authentication_profile' => 'saml-acme' ),
    array( 'name' => 'a3', 'os' => 'Linux', 'authentication_profile' => 'odd-acme' ),
    array( 'name' => 'a4', 'os' => 'iOS', 'authentication_profile' => 'not-exported' ) ) );
$put( 'mobile-users', 'pa-agent-client-auth', 'mobile-users/41_pa-agent-client-auth.json', array() );
$put( 'mobile-users', 'pa-agent-tenant-settings', 'mobile-users/91_pa-agent-tenant-settings.json', array() );
$put( 'explicit-proxy', 'ep-settings', 'explicit-proxy/01_ep-settings.json', array( array( '@name' => 'ep', 'proxy-url' => 'acme.proxy.example.com',
    'deployment' => array( 'region' => array( 'entry' => array( array( '@name' => 'europe', 'locations' => array( 'member' => array( 'germany-central', 'belgium' ) ) ) ) ) ) ) ) );
$put( 'cie', 'domains', 'cie/01_domains.json', array( array( 'primary' => 'acme.example.com', 'vendor' => 'aad', 'provider' => 'scim' ) ) );
// an endpoint that did not answer, as the export writes it
$put( 'tenant', 'scm-version', 'tenant/02_scm-version.json', null, 'error' );
file_put_contents( "$exp/manifest.json", json_encode( array( 'format_version' => 8, 'tsg_id' => '1234567890', 'created_at' => '2026-12-28T00:00:00+00:00',
    'areas' => array( 'tenant', 'mobile-users', 'explicit-proxy', 'cie' ), 'endpoints' => $endpoints ) ) );

ob_start();
$report = new SCMPrismaAccessReport( $exp );
$data = $report->buildAsBuiltData();
ob_end_clean();
$tables = array();
foreach( $data['tables'] as $t )
    $tables[$t['id']] = $t;
$values = function( $id ) use ( $tables ) { return isset( $tables[$id]['values'] ) ? (array)$tables[$id]['values'] : null; };

eq( $tables['subscriptions']['rows'] ?? null, array(
    array( '4711', '1234567890', 'ACME - Prisma Access', 'prisma_access (Prisma Access Edition)' ),
    array( '4711', '1234567890', 'ACME - Data Lake', 'logging_service' ) ),
    'subscriptions: one row per instance of the tenant - account, TSG, instance name, application ( licence when it has another name )' );
eq( $data['texts'] ?? null, array(
    array( 'heading' => 'Prisma Access Version', 'label' => 'Dataplane PAN-OS Version', 'value' => '10.2.10' ),
    array( 'heading' => 'Prisma Access Version', 'label' => 'Prisma Access Version', 'value' => '6.1.0' ),
    array( 'heading' => 'Prisma Access Version', 'label' => 'Release Type', 'value' => 'Preferred' ) ),
    'texts: the Prisma Access version, dataplane PAN-OS version and release type for the lines of text of the template' );
eq( array_map( function( $r ) { return $r[0] . ': ' . $r[1]; }, $tables['gp-auth']['rows'] ?? array() ),
    array( 'Windows: Cloud Identity Engine', 'Mac: SAML', 'Linux: some new kind', 'iOS: not in export' ),
    'GlobalProtect authentication: the method is the kind of the authentication profile; a profile that is not in the export stays "not in export"' );
eq( array( $tables['paa-auth']['rows'] ?? null, $tables['paa-auth']['empty_text'] ?? null ), array( array(), 'No client authentication configured' ),
    'Prisma Access Agent: an empty client authentication is no row ( before: one row "Any / not in export / not in export" )' );
eq( $values( 'mu-general' )['Prisma Access Agent Domain Name'] ?? null, 'Not Configured', 'Prisma Access Agent domain: the endpoint answered without a domain - "Not Configured", not "not in export"' );
eq( $values( 'cie-integration' ), array( 'Cloud Identity Engine Integration' => "Enabled\nacme.example.com (aad, scim)" ), 'Cloud Identity Engine: the directories of the tenant' );
eq( array( $values( 'ep-locations' ), $tables['ep-locations']['parent'] ?? null ), array( array( 'Africa, Europe & Middle East' => "germany-central\nbelgium" ), 'Mobile Users – Explicit Proxy' ),
    'Explicit Proxy locations: region.entry[].@name / locations.member of the internal API' );

// scm-export://: the file of an endpoint that did not answer gives no warning; a file that is no list still does
mkdir( "$exp/config/folders/All", 0700, TRUE );
file_put_contents( "$exp/config/01_folders.json", json_encode( array( 'data' => array( array( 'id' => 'f1', 'name' => 'All', 'parent' => '' ) ) ) ) );
file_put_contents( "$exp/config/02_snippets.json", json_encode( array( 'data' => array() ) ) );
file_put_contents( "$exp/config/folders/All/20_addresses.json", json_encode( array( 'endpoint' => 'addresses', 'status' => 'error', 'http_code' => 500, 'error' => array( array( 'message' => 'x' ) ), 'data' => null ) ) );
file_put_contents( "$exp/config/folders/All/21_address-groups.json", json_encode( array( 'endpoint' => 'address-groups', 'status' => 'ok', 'data' => 'nope' ) ) );
$out = array();
exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' type=address in=' . escapeshellarg( 'scm-export://' . $exp ) . ' location=any actions=display 2>&1 < /dev/null', $out );
$text = implode( "\n", $out );
eq( array( (bool)preg_match( '/PHP (Fatal|Warning|Deprecated|Notice)|Died on user notice/', $text ), strpos( $text, "20_addresses.json' is no JSON" ) !== FALSE, strpos( $text, "21_address-groups.json' is no JSON" ) !== FALSE ),
    array( FALSE, FALSE, TRUE ), 'scm-export://: no warning for the file of an endpoint that did not answer; the warning stays for a file whose data is no list' );

cliTestRemoveFolder( $dir );
echo "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed ? 1 : 0 );
