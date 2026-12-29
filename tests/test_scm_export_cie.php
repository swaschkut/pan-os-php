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
 * type=scm-export area=cie,tenant ( SCMPrismaAccessExport, todo/scm-cie-dlp-iam-coverage.md ) with a stand-in connector
 * and synthetic answers:
 *   - cie: the domains ( directories ), per domain its groups ( a query by POST, page by page ), the categories and the
 *     cloud dynamic user groups - every entry with '_domain' / '_name'
 *   - tenant: the product instances of the TSG ( Subscription Service ); the activation code is not stored; which Cloud
 *     Identity Engine belongs to the TSG
 *   - the compare of two tenants: a directory / group / cloud dynamic user group / product only one of them has; ids of
 *     the tenant are not compared; what no API returns is named as NOT CHECKED
 *
 *   php tests/test_scm_export_cie.php
 */
set_include_path( dirname( __FILE__ ) . '/../' . PATH_SEPARATOR . get_include_path() );
require_once dirname( __FILE__ ) . "/../lib/pan_php_framework.php";
require_once dirname( __FILE__ ) . "/../utils/develop/sase/scm/lib/SCMPrismaAccessExport.php";
require_once dirname( __FILE__ ) . "/../utils/develop/sase/scm/lib/SCMPrismaAccessCompare.php";

class StandInCIEConnector
{
    public $url_api = 'https://api.example.test';
    public $calls = array();
    public $urls = array();
    public $t;
    public $domains = array( 'corp.example', 'lab.example' );
    public $groups = array( 'corp.example' => 2001, 'lab.example' => 1 );      // number of groups per domain ( 2001: three pages )
    public $dugs = array( 'corp.example' => array( 'contractors_cdug', 'sales_cdug' ) );
    public $products = array( 'directory_sync', 'dlp', 'prisma_access', 'strata_cloud_manager' );
    public $noCie = FALSE;
    public $groupRequests = array();
    public $oddGroups = FALSE;
    /** authentication profiles: name => names of its authentication types ( the first one is its default ) */
    public $profiles = array( 'corp-sso' => array( 'entra-saml' ), 'guest' => array( 'entra-saml', 'client-cert' ) );
    public $typeChange = array();
    /** the release of Strata Cloud Manager; Prisma Access version / dataplane / content ( null: the API refuses ) */
    public $scmVersion = '2030.R1.2';
    public $paVersion = array( '9.1.0-Preferred (PAN-OS 13.1.4)', '13.1.4', 'content-1000-2000' );

    public function __construct( $t ) { $this->t = $t; }

    public function sendSCMAPIRequest( $method, $url, $body = false, $exit = TRUE, array $headers = array() )
    {
        $this->calls[] = $method . ' ' . preg_replace( '#^https://[^/]+#', '', $url );
        $this->urls[] = $url;
        $path = (string)parse_url( $url, PHP_URL_PATH );
        parse_str( (string)parse_url( $url, PHP_URL_QUERY ), $q );
        $ok = function( $json ) { return array( 'http_code' => 200, 'response' => '', 'json' => $json, 'errors' => null ); };
        $no = function( $code ) { return array( 'http_code' => $code, 'response' => '', 'json' => array( 'error' => 'x' ), 'errors' => array( array( 'code' => 'HTTP ' . $code, 'message' => 'x' ) ) ); };
        $t = $this->t;
        if( $this->noCie && strpos( $path, '/cie/' ) === 0 )
            return $no( 403 );
        switch( $path )
        {
            case '/config/settings/software-version':
                return $this->scmVersion === null ? $no( 401 ) : $ok( array( 'software_version' => $this->scmVersion ) );
            case '/api/extensions/gpcs/pa-panos-versions/current':
                return $this->paVersion === null ? $no( 401 ) : $ok( array( 'msg' => array( '@status' => 'success', '@code' => '19', '@response' => array( 'tenant_onboarded' => 'yes',
                    'dp_curr_version' => $this->paVersion[1], 'dp_curr_version_major' => substr( $this->paVersion[1], 0, 4 ), 'dp_curr_version_display' => $this->paVersion[0], 'running_content_version' => $this->paVersion[2],
                    'plugin_curr_version' => '9.0.0', 'gpclient_avail_vers' => array( '6.3.0', '6.3.1' ), 'dp_up_request_help' => 'a long help text',
                    'customer_contact_info' => array( 'contact_name' => 'a person of ' . $t, 'email' => 'person@' . $t . '.example', 'phone' => '123' ) ) ) ) );
            // the Cloud Authentication Service: ids, dates and the tenant differ per tenant; names do not
            case '/cie/cas/v1/auth-profiles':
                return $ok( array( array( 'cas_tenant_id' => $t . '-cas', 'display_name' => 'tenant ' . $t, 'profiles' => array_map( function( $n ) use ( $t ) {
                    return array( 'profile_id' => $t . '-p-' . $n, 'display_name' => $n, 'mode' => count( $this->profiles[$n] ) > 1 ? 'multi' : 'single', 'mfa_enforceable' => TRUE, 'client_cert_exists' => in_array( 'client-cert', $this->profiles[$n], TRUE ), 'auth_types' => array( 'saml' ) ); },
                    array_keys( $this->profiles ) ) ) ) );
            case '/cie/cas/v1/detailed-auth-profiles':
                $type = function( $n ) use ( $t ) { return ( $this->typeChange[$n] ?? array() ) + array( '_id' => $t . '-t-' . $n, 'authTypeName' => $n, 'type' => $n === 'client-cert' ? 'cert' : 'saml', 'entityId' => 'https://idp.example/' . $n,
                    'sso' => 'https://idp.example/sso', 'signCert' => array( array( 'cert' => "-----BEGIN CERTIFICATE-----\nMIIB" . $n . "\n-----END CERTIFICATE-----", 'cn' => 'idp.example', 'expiration' => '2030-01-01', 'crl' => array(), 'sn' => '01' ) ),
                    'casTId' => $t . '-cas', 'cspId' => $t . '-csp', 'clientSecret' => 'secret-of-' . $t, 'maxClockSkew' => 60, 'mfaEnabled' => FALSE, 'dateCreated' => 1700000000 + strlen( $t ), 'dateModified' => 1700000000 + strlen( $t ) ); };
                $out = array();
                foreach( $this->profiles as $n => $types )
                    $out[] = array( '_id' => $t . '-p-' . $n, 'casTId' => $t . '-cas', 'cspId' => $t . '-csp', 'profileName' => $n, 'auth_types' => array_map( $type, $types ),
                        'groupMap' => count( $types ) > 1 ? array( array( 'group' => 'cn=guests', 'authType' => $t . '-t-' . $types[1] ) ) : array(), 'defaultAuthType' => $t . '-t-' . $types[0],
                        'dssUsrAttr' => 'userPrincipalName', 'dssGroupAttr' => 'memberOf', 'dateCreated' => 1700000000 + strlen( $t ), 'dateModified' => 1700000000 + strlen( $t ) );
                return $ok( $out );
            case '/cie/directory-sync/v1/domains':
                return $ok( array( 'success' => TRUE, 'result' => array_map( function( $d ) use ( $t ) { return array( 'domain' => $d, 'type' => 'azure', 'id' => $t . '-' . $d, 'lastSync' => time() ); }, $this->domains ) ) );
            case '/cie/directory-sync/v1/cache-groups':
                if( $this->oddGroups )
                    return $ok( array( 'success' => TRUE, 'count' => 7 ) );
                $b = json_decode( (string)$body, TRUE );
                $n = $this->groups[$b['domain']] ?? 0;
                $from = ( $b['pageNum'] - 1 ) * $b['pageSz'];
                $this->groupRequests[] = $b['pageSz'];
                $out = array();
                for( $i = $from; $i < min( $n, $from + $b['pageSz'] ); $i++ )
                    $out[] = array( 'Common-Name' => 'group-' . $i, 'Distinguished Name' => 'CN=group-' . $i . ',DC=' . $b['domain'], 'Unique Identifier' => $t . '-' . $i );
                // the form of the API: result.data.domains[] with the list of the entries, 'remains' after this page
                return $ok( array( 'success' => TRUE, 'result' => array( 'count' => count( $out ), 'data' => array( 'domains' => array( array( 'domain' => $b['domain'], 'objects' => $out ) ) ),
                    'pageNum' => $b['pageNum'], 'pageSz' => $b['pageSz'], 'remains' => max( 0, $n - $from - count( $out ) ) ) ) );
            case '/cie/directory-sync/v1/cloud-dug-definition/category':
                return isset( $q['domain'] ) ? $ok( array( 'values' => array( array( 'category' => 'Attribute Based', 'attributes' => array( 'Department' ) ) ) ) ) : $no( 400 );
            case '/cie/directory-sync/v1/cloud-dug-definition/group':
                // as the API answers: a definition per category with its groups
                $groups = array_map( function( $n ) use ( $t ) { return array( 'name' => $n, 'objectGUID' => $t . '-' . $n, 'constraints' => array( '$and' => array( array( 'Department' => 'Sales' ) ) ) ); },
                    $this->dugs[$q['domain'] ?? ''] ?? array() );
                return $ok( array( 'value' => count( $groups ) ? array( array( 'category' => 'Attribute Based', 'defID' => $t . '-def', 'domain' => $q['domain'], 'groups' => $groups ) ) : array() ) );
            case '/subscription/v1/instances':
                return $ok( array_map( function( $p ) use ( $t ) { return array( 'app_id' => $p, 'tenant_id' => $t . '-tenant-' . $p, 'tsg_id' => $t, 'region' => 'de', 'status' => 'running', 'sku' => 'SKU-' . strtoupper( $p ),
                    'auth_code' => 'CODE-' . $t, 'license_expiration' => '2027-01-0' . strlen( $t ), 'associations' => array( array( 'app_id' => 'directory_sync', 'tenant_id' => $t . '-cie', 'region' => 'de' ) ) ); }, $this->products ) );
        }
        return $no( 404 );
    }
}

$checks = 0; $failed = array();
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    print ( $got === $want ? "ok   " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
        $failed[] = $what . "\n      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got );
}
$tmp = sys_get_temp_dir() . '/scm-export-cie-' . getmypid();
mkdir( $tmp, 0700 );
register_shutdown_function( function() use ( $tmp ) { exec( 'rm -rf ' . escapeshellarg( $tmp ) ); } );
$run = function( StandInCIEConnector $con, $label, $tsg = '1234567890', $groups = TRUE ) use ( $tmp ) {
    $e = new SCMPrismaAccessExport( $con, $tsg, $tmp . '/' . $label, null, array( SCMPrismaAccessExport::AREA_CIE, SCMPrismaAccessExport::AREA_TENANT ) );
    $e->cieGroups = $groups;
    $dir = $e->prepareDirectory( '20260101-000000' );
    ob_start(); $e->exportEndpoints(); $manifest = $e->writeManifest( 'test' ); ob_end_clean();
    return array( $manifest, function( $file ) use ( $dir ) { return json_decode( (string)file_get_contents( $dir . '/' . $file ), TRUE ); }, $dir );
};

// ---- one tenant
$a = new StandInCIEConnector( 'aaaa' );
list( $m, $read, $dirA ) = $run( $a, 'a' );
$groups = $read( 'cie/05_groups.json' )['data'];
eq( array( array_column( $read( 'cie/01_domains.json' )['data'], 'domain' ), count( $groups ), $groups[0]['_domain'] . ' / ' . $groups[0]['_name'], $groups[2001]['_domain'] . ' / ' . $groups[2001]['_name'],
        array_count_values( $a->groupRequests ), $read( 'cie/02_group-counts.json' )['data'] ),
    array( array( 'corp.example', 'lab.example' ), 2002, 'corp.example / group-0', 'lab.example / group-0', array( 1 => 2, 1000 => 4 ),
        array( array( '_domain' => 'corp.example', '_name' => 'corp.example', 'groups' => 2001 ), array( '_domain' => 'lab.example', '_name' => 'lab.example', 'groups' => 1 ) ) ),
    'cie: the domains; the groups of every domain by a query ( POST; answer result.data.domains[].<list>, pages while "remains" > 0: three pages + one ), every group with its domain and name; how many groups a directory has: one request with one entry' );
$dug = $read( 'cie/04_dug-groups.json' )['data']; $cat = $read( 'cie/03_dug-categories.json' )['data'];
eq( array( array_map( function( $x ) { return $x['_domain'] . ' / ' . $x['_name'] . ' (' . $x['_definition']['category'] . ')'; }, $dug ), array_column( $cat, '_domain' ), $cat[0]['values'][0]['category'],
        (bool)preg_grep( '#category\?useNormalizedAttrs=true&domain=corp\.example$#', $a->calls ) ),
    array( array( 'corp.example / contractors_cdug (Attribute Based)', 'corp.example / sales_cdug (Attribute Based)' ), array( 'corp.example', 'lab.example' ), 'Attribute Based', TRUE ),
    'cie: cloud dynamic user groups - the API answers a definition per category with its groups: one entry per group, with its definition; the categories per domain ( the API wants domain= )' );
$inst = $read( 'tenant/01_instances.json' )['data'];
eq( array( array_column( $inst, 'app_id' ), array_unique( array_column( $inst, 'auth_code' ) ), strpos( (string)file_get_contents( $dirA . '/tenant/01_instances.json' ), 'CODE-aaaa' ), $m['tenant'], $m['cie'] ),
    array( array( 'directory_sync', 'dlp', 'prisma_access', 'strata_cloud_manager' ), array( '***REDACTED***' ), FALSE,
        array( 'products' => array( 'directory_sync', 'dlp', 'prisma_access', 'strata_cloud_manager' ), 'cie' => array( 'region' => 'de', 'status' => 'running' ), 'scm_version' => '2030.R1.2',
            'prisma_access' => array( 'version' => '9.1.0-Preferred (PAN-OS 13.1.4)', 'dataplane_panos' => '13.1.4', 'content' => 'content-1000-2000' ) ),
        array( 'domains' => 2, 'groups' => 2002, 'dug_groups' => 2, 'groups_by_domain' => array( 'corp.example' => 2001, 'lab.example' => 1 ), 'group_counts' => array( 'corp.example' => 2001, 'lab.example' => 1 ), 'auth_profiles' => 2, 'auth_types' => 2 ) ),
    'tenant: the product instances of the TSG - the activation code is not stored; manifest: the products, the Cloud Identity Engine of the TSG ( directory_sync ), the counts of cie' );

// ---- the default: the groups are not read ( slow for a large directory ) - only how many a directory has
$q = new StandInCIEConnector( 'qq' );
list( $m, $read, $dirQ ) = $run( $q, 'q', '1234567890', FALSE );
eq( array( is_file( $dirQ . '/cie/05_groups.json' ), array_count_values( $q->groupRequests ), $m['cie']['groups'], $m['cie']['group_counts'], $m['errors'] ),
    array( FALSE, array( 1 => 2 ), null, array( 'corp.example' => 2001, 'lab.example' => 1 ), 0 ),
    'cie without cie-groups ( the default ): no list of the groups - one small request per directory for their number' );

// ---- two tenants: equal ( other ids, dates ); then real differences
$cmp = function( StandInCIEConnector $l, StandInCIEConnector $r, $label ) use ( $run ) {
    list( , , $dl ) = $run( $l, $label . '-l', '1111111111' );
    list( , , $dr ) = $run( $r, $label . '-r', '2222222222' );
    $c = new SCMPrismaAccessCompare( $dl, $dr );
    $c->run();
    $out = array();
    foreach( $c->entries as $en )
        foreach( array( 'changed', 'only_left', 'only_right' ) as $kind )
            foreach( $en[$kind] as $x )
                $out[] = $en['area'] . '/' . $en['endpoint'] . ' ' . $kind . ' ' . $x['key'] . ( isset( $x['changes'] ) ? ' ' . implode( ',', array_column( $x['changes'], 'path' ) ) : '' );
    sort( $out );
    return array( $out, $c );
};
$l = new StandInCIEConnector( 'aaaa' ); $l->groups = array( 'corp.example' => 3, 'lab.example' => 1 );
$r = new StandInCIEConnector( 'bbbbbb' ); $r->groups = array( 'corp.example' => 3, 'lab.example' => 1 );
list( $diff, $c ) = $cmp( $l, $r, 'eq' );
eq( array( $diff, array_keys( $c->notChecked() ), (bool)preg_grep( '/CA chains/', $c->notChecked()['cie'] ) ), array( array(), array( 'cie' ), TRUE ),
    'compare of two tenants with the same directories, groups, cloud dynamic user groups and products ( other ids, dates ): no difference - and the parts no API returns are named as NOT CHECKED' );
$r = new StandInCIEConnector( 'bbbbbb' );
$r->domains = array( 'corp.example', 'new.example' ); $r->groups = array( 'corp.example' => 4, 'new.example' => 0 ); $r->dugs = array( 'corp.example' => array( 'sales_cdug' ) );
$r->products = array( 'directory_sync', 'dlp', 'strata_cloud_manager', 'seb' );
list( $diff ) = $cmp( $l, $r, 'ne' );
$has = function( $re ) use ( $diff ) { return count( preg_grep( $re, $diff ) ); };
eq( array( $has( '#^cie/domains only_left lab\.example$#' ), $has( '#^cie/domains only_right new\.example$#' ), $has( '#^cie/groups only_right corp\.example.*group-3$#' ), $has( '#^cie/groups only_left lab\.example.*group-0$#' ),
        $has( '#^cie/dug-groups only_left corp\.example.*contractors_cdug$#' ), $has( '#^tenant/instances only_left prisma_access$#' ), $has( '#^tenant/instances only_right seb$#' ), $has( '#^cie/dug-categories #' ) ),
    array( 1, 1, 1, 1, 1, 1, 1, 2 ),
    'compare: a directory only one tenant has ( both ways ), a group, a cloud dynamic user group, a product - each named; the categories of a directory only one tenant has' );

// ---- authentication profiles / types ( /cie/cas/v1 ): by name, no id / secret / certificate text of the tenant
$a5 = new StandInCIEConnector( 'aaaa' );
list( $m, $read, $dirA5 ) = $run( $a5, 'auth' );
$prof = $read( 'cie/06_auth-profiles.json' )['data']; $types = $read( 'cie/07_auth-types.json' )['data'];
$text = (string)file_get_contents( $dirA5 . '/cie/06_auth-profiles.json' ) . (string)file_get_contents( $dirA5 . '/cie/07_auth-types.json' );
eq( array( array_column( $prof, '_name' ), $prof[1]['auth_types'], $prof[1]['defaultAuthType'], $prof[1]['groupMap'][0]['authType'], $prof[1]['mode'], $prof[1]['client_cert_exists'],
        array_column( $types, '_name' ), $types[1]['_profiles'], $types[1]['clientSecret'], isset( $types[1]['signCert'][0]['cert'] ), strlen( $types[1]['signCert'][0]['cert_sha256'] ), $types[1]['signCert'][0]['sn'],
        strpos( $text, 'aaaa' ), strpos( $text, 'BEGIN CERTIFICATE' ) ),
    array( array( 'corp-sso', 'guest' ), array( 'client-cert', 'entra-saml' ), '@entra-saml', '@client-cert', 'multi', TRUE,
        array( 'client-cert', 'entra-saml' ), array( 'corp-sso', 'guest' ), '***REDACTED***', FALSE, 64, '01', FALSE, FALSE ),
    'cie: the authentication profiles ( their authentication types, the default one, the group map by NAME; mode ) and the authentication types the profiles use ( with their profiles ) - no id of the tenant, no secret, a certificate as its serial number and SHA-256' );
// two tenants: the same profiles ( other ids / dates / secret ) are equal; a profile only one has, another IdP address: named
$r5 = new StandInCIEConnector( 'bbbbbb' );
list( $diff ) = $cmp( $a5, $r5, 'auth-eq' );
$r6 = new StandInCIEConnector( 'bbbbbb' ); $r6->profiles = array( 'corp-sso' => array( 'entra-saml' ) ); $r6->typeChange = array( 'entra-saml' => array( 'sso' => 'https://other.example/sso' ) );
list( $diff6 ) = $cmp( $a5, $r6, 'auth-ne' );
eq( array( count( preg_grep( '#^cie/auth-#', $diff ) ), array_values( preg_grep( '#^cie/auth-#', $diff6 ) ) ),
    array( 0, array( 'cie/auth-profiles only_left guest', 'cie/auth-types changed entra-saml _profiles,sso', 'cie/auth-types only_left client-cert' ) ),
    'compare: the same authentication profiles in two tenants are equal ( ids, dates, the secret do not count ); a profile / type only one tenant has and a changed address of the IdP are named' );
// a tenant without authentication profiles: empty lists, no error
$e5 = new StandInCIEConnector( 'ee' ); $e5->profiles = array();
list( $m, $read ) = $run( $e5, 'auth-none' );
eq( array( $read( 'cie/06_auth-profiles.json' )['data'], $read( 'cie/07_auth-types.json' )['data'], $m['cie']['auth_profiles'], $m['errors'] ), array( array(), array(), 0, 0 ), 'a tenant without authentication profiles: empty lists, no error' );

// ---- the versions: Strata Cloud Manager, Prisma Access and the PAN-OS of its dataplane
$v1 = new StandInCIEConnector( 'aaaa' );
list( $m, $read, $dirV ) = $run( $v1, 'ver' );
$pa = $read( 'tenant/03_prisma-access-version.json' )['data']; $text = (string)file_get_contents( $dirV . '/tenant/03_prisma-access-version.json' );
eq( array( $read( 'tenant/02_scm-version.json' )['data'], $pa['dp_curr_version'], $pa['dp_curr_version_display'], $pa['gpclient_avail_vers'], isset( $pa['customer_contact_info'] ), strpos( $text, 'person' ), strpos( $text, 'help text' ),
        (bool)preg_grep( '#api\.apps\.paloaltonetworks\.com/config/settings/software-version$#', $v1->urls ), (bool)preg_grep( '#^https://paas-3\.[^/]+/api/extensions/gpcs/pa-panos-versions/current$#', $v1->urls ) ),
    array( array( 'software_version' => '2030.R1.2' ), '13.1.4', '9.1.0-Preferred (PAN-OS 13.1.4)', array( '6.3.0', '6.3.1' ), FALSE, FALSE, FALSE, TRUE, TRUE ),
    'tenant: the release of Strata Cloud Manager; the Prisma Access version with the PAN-OS of its dataplane ( internal UI API, the UI host ) - only the version fields: no contact data of the customer, no help texts' );
$v2 = new StandInCIEConnector( 'bbbbbb' ); $v2->paVersion[2] = 'content-1001-2001';
list( $diff ) = $cmp( $v1, $v2, 'ver-eq' );
$v3 = new StandInCIEConnector( 'bbbbbb' ); $v3->scmVersion = '2030.R2.0'; $v3->paVersion = array( '9.1.0-Innovation (PAN-OS 14.0.1)', '14.0.1', 'content-1000-2000' );
list( $diff3 ) = $cmp( $v1, $v3, 'ver-ne' );
eq( array( count( preg_grep( '#version#', $diff ) ), array_values( preg_grep( '#version#', $diff3 ) ) ),
    array( 0, array( 'tenant/prisma-access-version changed _ dp_curr_version,dp_curr_version_display,dp_curr_version_major', 'tenant/scm-version changed _ software_version' ) ),
    'compare: the same versions are equal ( another content version does not count ); another release of Strata Cloud Manager, another Prisma Access version / dataplane: named' );
// the APIs refuse the token: not read, no error - the rest of the area is there
$v4 = new StandInCIEConnector( 'cc' ); $v4->scmVersion = null; $v4->paVersion = null;
list( $m ) = $run( $v4, 'ver-no' );
eq( array( $m['tenant']['scm_version'], $m['tenant']['prisma_access'], count( $m['tenant']['products'] ), $m['errors'], count( preg_grep( '#^tenant/.*version#', $m['unavailable'] ) ) ), array( null, null, 4, 0, 2 ),
    'the version APIs refuse the token: not read ( unavailable ), no error; the instances are read' );

// ---- an answer of the groups query the export does not understand is an error, not "no groups"
$u = new StandInCIEConnector( 'uu' ); $u->oddGroups = TRUE;
list( $m, $read ) = $run( $u, 'u' );
eq( array( $m['errors'], $m['cie']['groups'], strpos( (string)$read( 'cie/05_groups.json' )['error'][0]['message'], 'holds no list (fields: success, count' ) !== FALSE ), array( 1, null, TRUE ),
    'the answer of cache-groups holds no list: an error that names its fields, the groups are "not read" - not 0 groups' );

// ---- no Cloud Identity Engine / no role: unavailable, no error; the instances still read
$n = new StandInCIEConnector( 'cc' ); $n->noCie = TRUE;
list( $m ) = $run( $n, 'n' );
eq( array( $m['cie'], $m['errors'], count( preg_grep( '#^cie/#', $m['unavailable'] ) ), count( $m['tenant']['products'] ) ), array( null, 0, 7, 4 ), 'the Directory Sync API refuses ( HTTP 403 ): the area is unavailable, no error; the instances are read' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $x )
    print "FAIL " . $x . "\n";
exit( count( $failed ) > 0 ? 1 : 0 );
