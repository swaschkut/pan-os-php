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
    public $t;
    public $domains = array( 'corp.example', 'lab.example' );
    public $groups = array( 'corp.example' => 2001, 'lab.example' => 1 );      // number of groups per domain ( 2001: three pages )
    public $dugs = array( 'corp.example' => array( 'contractors_cdug', 'sales_cdug' ) );
    public $products = array( 'directory_sync', 'dlp', 'prisma_access', 'strata_cloud_manager' );
    public $noCie = FALSE;
    public $groupRequests = array();
    public $oddGroups = FALSE;

    public function __construct( $t ) { $this->t = $t; }

    public function sendSCMAPIRequest( $method, $url, $body = false, $exit = TRUE, array $headers = array() )
    {
        $this->calls[] = $method . ' ' . preg_replace( '#^https://[^/]+#', '', $url );
        $path = (string)parse_url( $url, PHP_URL_PATH );
        parse_str( (string)parse_url( $url, PHP_URL_QUERY ), $q );
        $ok = function( $json ) { return array( 'http_code' => 200, 'response' => '', 'json' => $json, 'errors' => null ); };
        $no = function( $code ) { return array( 'http_code' => $code, 'response' => '', 'json' => array( 'error' => 'x' ), 'errors' => array( array( 'code' => 'HTTP ' . $code, 'message' => 'x' ) ) ); };
        $t = $this->t;
        if( $this->noCie && strpos( $path, '/cie/' ) === 0 )
            return $no( 403 );
        switch( $path )
        {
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
        array( 'products' => array( 'directory_sync', 'dlp', 'prisma_access', 'strata_cloud_manager' ), 'cie' => array( 'region' => 'de', 'status' => 'running' ) ),
        array( 'domains' => 2, 'groups' => 2002, 'dug_groups' => 2, 'groups_by_domain' => array( 'corp.example' => 2001, 'lab.example' => 1 ), 'group_counts' => array( 'corp.example' => 2001, 'lab.example' => 1 ) ) ),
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
eq( array( $diff, array_keys( $c->notChecked() ), (bool)preg_grep( '/authentication types/', $c->notChecked()['cie'] ) ), array( array(), array( 'cie' ), TRUE ),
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

// ---- an answer of the groups query the export does not understand is an error, not "no groups"
$u = new StandInCIEConnector( 'uu' ); $u->oddGroups = TRUE;
list( $m, $read ) = $run( $u, 'u' );
eq( array( $m['errors'], $m['cie']['groups'], strpos( (string)$read( 'cie/05_groups.json' )['error'][0]['message'], 'holds no list (fields: success, count' ) !== FALSE ), array( 1, null, TRUE ),
    'the answer of cache-groups holds no list: an error that names its fields, the groups are "not read" - not 0 groups' );

// ---- no Cloud Identity Engine / no role: unavailable, no error; the instances still read
$n = new StandInCIEConnector( 'cc' ); $n->noCie = TRUE;
list( $m ) = $run( $n, 'n' );
eq( array( $m['cie'], $m['errors'], count( preg_grep( '#^cie/#', $m['unavailable'] ) ), count( $m['tenant']['products'] ) ), array( null, 0, 5, 4 ), 'the Directory Sync API refuses ( HTTP 403 ): the area is unavailable, no error; the instances are read' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $x )
    print "FAIL " . $x . "\n";
exit( count( $failed ) > 0 ? 1 : 0 );
