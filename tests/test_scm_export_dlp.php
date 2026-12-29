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
 * type=scm-export area=dlp ( SCMPrismaAccessExport, todo/scm-cie-dlp-iam-coverage.md ) with a stand-in connector and
 * synthetic answers in the forms of the Enterprise DLP API:
 *   - public API v2: pages ( page / size, "content", "last" ); the API of the DLP pages: "resources" + "page", plain
 *     lists, single objects - with the request headers of the page
 *   - the custom entries in <name>.json, the predefined ones in <name>-predefined.json
 *   - '_refs': a reference by id gets the name ( DLP rule -> data profile -> data pattern )
 *   - the reference of the predefined entries ( dlp_predefined.json ): written from one tenant; another tenant with other
 *     ids is "equal", a changed / unknown / missing entry is named; stored compact
 *   - a list with fewer entries than the API names: incomplete; an area that is not licensed: unavailable
 *
 *   php tests/test_scm_export_dlp.php
 */
set_include_path( dirname( __FILE__ ) . '/../' . PATH_SEPARATOR . get_include_path() );
require_once dirname( __FILE__ ) . "/../lib/pan_php_framework.php";
require_once dirname( __FILE__ ) . "/../utils/develop/sase/scm/lib/SCMPrismaAccessExport.php";

/** the Enterprise DLP API of one synthetic tenant; $t: prefix of its ids ( ids differ per tenant ) */
class StandInDLPConnector
{
    public $url_api = 'https://api.example.test';
    public $calls = array();
    /** the objects created by POST: array( path, body ) */
    public $posts = array();
    public $createdPatterns = array();
    public $noIdInAnswer = FALSE;
    public $postRefused = null;
    /** as the tenant does: with a data profile it creates the DLP rule of that name itself, and refuses a POST of it */
    public $autoRule = FALSE;
    public $createdRules = array();
    public $createdProfiles = array();
    public $t;
    public $change = array();      // name of a predefined pattern => fields this tenant has otherwise
    public $extraPredefined = FALSE; // a predefined pattern the reference does not know
    public $dropPredefined = FALSE;  // the predefined pattern "Pattern B" is not in this tenant
    public $shortBy = 0;             // the data patterns: the API names this many more than it returns
    public $forbidden = FALSE;
    public $sortWorks = TRUE;        // the pages follow the order asked for ( sort= ); FALSE: the API ignores it
    public $sortRefused = FALSE;     // the API answers HTTP 400 to sort=
    public $overlap = FALSE;         // the pages of the API overlap ( each page starts one entry after the one before, two entries per page )
    public $noCustom = FALSE;        // a tenant without the custom data pattern / profile / DLP rule
    public $customChange = array();  // fields of the custom data pattern this tenant has otherwise
    public $twins = FALSE;           // predefined data patterns with the same name ( as the vendor has them ): told apart by a field

    public function __construct( $t ) { $this->t = $t; }

    private function patterns()
    {
        $p = array();
        foreach( array( 'A', 'B', 'C', 'D', 'E' ) as $i => $x )
        {
            if( $x === 'B' && $this->dropPredefined )
                continue;
            $p[] = ( $this->change['Pattern ' . $x] ?? array() ) + array( 'id' => $this->t . 'pat' . $i . 'xx', 'name' => 'Pattern ' . $x, 'type' => 'predefined', 'status' => 'active', 'version' => 1,
                'detection_technique' => 'regex', 'tenant' => $this->t . '-tenant', 'updated_at' => 1700000000 + strlen( $this->t ), 's3Path' => '/' . $this->t . '/x' );
        }
        if( $this->twins )
            foreach( array( 'regex' => 'active', 'ml' => 'disabled' ) as $tech => $st )
                $p[] = array( 'id' => $this->t . 'twin' . $tech, 'name' => 'Pattern Twin', 'type' => 'predefined', 'status' => $this->change['twin-' . $tech] ?? $st, 'version' => 1, 'detection_technique' => $tech, 'license_type' => 'enterprise' );
        if( $this->extraPredefined )
            $p[] = array( 'id' => $this->t . 'patNEW', 'name' => 'Pattern New', 'type' => 'predefined', 'status' => 'active', 'version' => 1 );
        if( !$this->noCustom )
            $p[] = $this->customChange + array( 'id' => $this->t . 'cust1x', 'name' => 'my-pattern', 'type' => 'custom', 'status' => 'active', 'regexes' => array( 'ACME-[0-9]{6}' ) );
        return array_merge( $p, $this->createdPatterns );
    }

    public function sendSCMAPIRequest( $method, $url, $body = false, $exit = TRUE, array $headers = array() )
    {
        $this->calls[] = array( $method, $url, $headers );
        $path = (string)parse_url( $url, PHP_URL_PATH );
        parse_str( (string)parse_url( $url, PHP_URL_QUERY ), $q );
        $ok = function( $json ) { return array( 'http_code' => 200, 'response' => '', 'json' => $json, 'errors' => null ); };
        if( $this->forbidden )
            return array( 'http_code' => 403, 'response' => '', 'json' => array( 'error' => 'no licence' ), 'errors' => array( array( 'code' => 'HTTP 403', 'message' => 'forbidden' ) ) );
        // public API v2: 2 entries per page here, whatever "size" says
        $overlap = $this->overlap;
        $paged = function( array $all, $shortBy = 0 ) use ( $q, $ok, $overlap ) {
            if( isset( $q['sort'] ) && $this->sortWorks )
                usort( $all, function( $x, $y ) { return strcmp( (string)$x['id'], (string)$y['id'] ); } );
            $page = (int)( $q['page'] ?? 0 );
            $pages = max( 1, (int)ceil( count( $all ) / 2 ) );
            // as the API did without an order: the pages repeat some entries and never return the others; "last" / "total_pages" as usual
            if( $this->sortRefused && isset( $q['sort'] ) )
                return array( 'http_code' => 400, 'response' => '', 'json' => array( 'error' => 'sort' ), 'errors' => array( array( 'code' => 'HTTP 400', 'message' => 'sort' ) ) );
            if( $overlap && !( isset( $q['sort'] ) && $this->sortWorks ) )
                return $ok( array( 'content' => array_slice( $all, $page % 2, 2 ), 'number' => $page, 'size' => 2, 'last' => $page + 1 >= $pages, 'total_pages' => $pages, 'total_elements' => count( $all ) ) );
            return $ok( array( 'content' => array_slice( $all, $page * 2, 2 ), 'number' => $page, 'size' => 2, 'last' => $page + 1 >= $pages, 'total_pages' => $pages,
                'total_elements' => count( $all ) + $shortBy ) );
        };
        $t = $this->t;
        if( $method === 'POST' )
        {
            if( $path === $this->postRefused || ( $this->autoRule && $path === '/v2/api/data-filtering-profiles' ) )
                return array( 'http_code' => 400, 'response' => '', 'json' => array( 'message' => 'field version is not allowed' ), 'errors' => array( array( 'code' => 'HTTP 400', 'message' => 'bad request' ) ) );
            $b = json_decode( (string)$body, TRUE );
            $this->posts[] = array( $path, $b );
            $id = $t . 'new' . count( $this->posts );
            if( $path === '/v2/api/data-patterns' )
                $this->createdPatterns[] = array( 'id' => $id ) + $b;
            if( $path === '/v2/api/data-profiles' )
                $this->createdProfiles[] = array( 'id' => $id ) + $b;
            if( $path === '/v2/api/data-profiles' && $this->autoRule )
                $this->createdRules[] = array( 'id' => $t . 'auto1', 'name' => 'my-rule', 'profile_type' => 'custom', 'profile_id' => $id, 'direction' => 'c2s', 'log_severity' => 'low' );
            return $ok( $this->noIdInAnswer ? array( 'name' => $b['name'] ) : array( 'id' => $id, 'name' => $b['name'] ) );
        }
        switch( $path )
        {
            case '/v2/api/data-patterns': return $paged( $this->patterns(), $this->shortBy );
            case '/v2/api/dictionaries': return $paged( array( array( 'id' => $t . 'dict1x', 'name' => 'Dictionary 1', 'type' => 'predefined', 'category' => 'Medical' ) ) );
            case '/v2/api/document-types': return $paged( array() );
            case '/v2/api/edm-datasets': return $paged( array() );
            case '/v2/api/data-profiles': return $paged( array_merge( array_slice( array(
                array( 'id' => 70000 + strlen( $t ), 'name' => 'Profile Predefined', 'profile_type' => 'predefined', 'type' => 'basic', 'tenant_id' => $t,
                    'detection_rules' => array( array( 'data_pattern_id' => $t . 'pat0xx', 'occurrence' => 1 ), array( 'data_pattern_id' => $t . 'pat2xx', 'occurrence' => 3 ),
                        array( 'rule_type' => 'expression_tree', 'expression_tree' => array( 'sub_expressions' => array( array( 'rule_item' => array( 'id' => $t . 'pat1xx', 'name' => 'Pattern B' ) ) ) ) ) ) ),
                array( 'id' => 80000 + strlen( $t ), 'name' => 'my-profile', 'profile_type' => 'custom', 'type' => 'advanced',
                    'detection_rules' => array( array( 'data_pattern_id' => $t . 'cust1x' ), array( 'data_pattern_id' => $t . 'pat0xx' ), array( 'dictionary_ids' => array( $t . 'dict1x' ) ),
                        // the form of the API: the data pattern of a rule is rule_item.id, deep in an expression tree
                        array( 'rule_type' => 'expression_tree', 'expression_tree' => array( 'operator_type' => 'and', 'sub_expressions' => array(
                            array( 'rule_item' => array( 'id' => $t . 'cust1x', 'name' => 'my-pattern', 'confidence_level' => 'high' ), 'sub_expressions' => array() ) ) ) ) ),
                    'audit_metadata' => array( 'created_at' => 1700000000000 + strlen( $t ), 'updated_at' => 1700000000000 + strlen( $t ), 'created_by' => 'user of ' . strlen( $t ) ) ) ), 0, $this->noCustom ? 1 : 2 ), $this->createdProfiles ) );
            case '/v2/api/data-filtering-profiles': return $paged( $this->noCustom ? $this->createdRules : array(
                array( 'id' => $t . 'rule1x', 'name' => 'my-rule', 'profile_type' => 'custom', 'profile_id' => 80000 + strlen( $t ), 'direction' => 'c2s', 'log_severity' => 'low' ) ) );
            case '/v2/api/endpoint-policies': case '/v2/api/peripherals': return $paged( array() );
            case '/v2/api/ocr': return $ok( array( array( 'service_name' => 'prisma-access', 'ocr_enablement' => 'enabled', 'audit_metadata' => array( 'created_at' => 1700000000000 + strlen( $t ), 'updated_by' => null ) ), array( 'service_name' => 'ngfw', 'ocr_enablement' => 'disabled' ) ) );
            case '/v1/api/data-pattern': return $ok( array( 'page' => array( 'total_elements' => count( $this->patterns() ) ), 'resources' => $this->patterns() ) );
            case '/v1/api/data-filtering-profile/setting': return $ok( array( 'file_max_latency' => 20, 'file_action_on_max_latency' => 'allow' ) );
            case '/v1/api/data-filtering-profile/exclusion-apps': return $ok( array( array( 'app_id' => $t . '1', 'app_name' => 'app-one', 'type' => 'predefined' ) ) );
            case '/v1/api/data-filtering-profile/exclusion-urls': return $ok( array( array( 'url_id' => $t . '9', 'url_name' => 'www.example.com', 'type' => 'custom' ) ) );
            case '/v1/api/tenant-common-config/properties': return $ok( array( 'edm_enablement' => 'disabled', 'updated_by' => 'someone@example.com' ) );
            case '/v1/api/icap/configs': case '/v1/api/euc-templates': return $ok( array() );
            case '/v1/api/channels': return $ok( array( 'ngfw' => TRUE, 'access' => TRUE, 'saas' => FALSE ) );
            case '/v1/api/supported-regions': return $ok( array( array( 'region_name' => 'Europe', 'region_code' => 'eu' ) ) );
            case '/v1/api/role': return $ok( array( 'userEmail' => 'svc@1234567890.iam.panserviceaccount.com', 'tsgId' => '1234567890', 'dlpTenantId' => 'x', 'role' => 'READ_ONLY',
                'roles' => array( 'READ_ONLY' ), 'privileges' => array( 'DATA_PATTERN' => 'READ_ONLY' ) ) );
        }
        return array( 'http_code' => 404, 'response' => '', 'json' => null, 'errors' => array( array( 'code' => 'HTTP 404', 'message' => 'not found' ) ) );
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
$tmp = sys_get_temp_dir() . '/scm-export-dlp-' . getmypid();
mkdir( $tmp, 0700 );
register_shutdown_function( function() use ( $tmp ) { exec( 'rm -rf ' . escapeshellarg( $tmp ) ); } );
$refFile = $tmp . '/dlp_predefined.json';

$run = function( StandInDLPConnector $con, $label, $update = FALSE, $full = FALSE ) use ( $tmp, $refFile ) {
    $e = new SCMPrismaAccessExport( $con, '1234567890', $tmp . '/' . $label, null, array( SCMPrismaAccessExport::AREA_DLP ) );
    $e->dlpPredefinedFile = $refFile;
    $e->dlpPredefinedFull = $update || $full;
    $dir = $e->prepareDirectory( '20260101-000000' );
    ob_start();
    $e->exportEndpoints();
    $manifest = $e->writeManifest( 'test' );
    $counts = $update ? $e->dlpPredefinedUpdate( 'test' ) : null;
    ob_end_clean();
    $read = function( $file ) use ( $dir ) { return json_decode( (string)file_get_contents( $dir . '/dlp/' . $file ), TRUE ); };
    return array( $manifest, $read, $counts, $dir );
};
$names = function( $list ) { return array_map( function( $x ) { return $x['name']; }, $list ); };

// ---- tenant A, no reference yet: custom and predefined apart, complete; pages; headers; references by name
$a = new StandInDLPConnector( 'aaaa' );
list( $m, $read ) = $run( $a, 'a' );
$pat = $read( '01_data-patterns.json' ); $pre = $read( '01_data-patterns-predefined.json' );
eq( array( $names( $pat['data'] ), $names( $pre['data'] ), $pre['predefined']['stored'], $pre['predefined']['reference'], isset( $pre['data'][0]['tenant'] ) ),
    array( array( 'my-pattern' ), array( 'Pattern A', 'Pattern B', 'Pattern C', 'Pattern D', 'Pattern E' ), 'complete', null, TRUE ),
    'data patterns: the custom one in 01_data-patterns.json, the 5 predefined ones ( 3 pages of the API ) in 01_data-patterns-predefined.json - complete, there is no reference' );
$urls = array_map( function( $c ) { return preg_replace( '#^https://api\.dlp\.paloaltonetworks\.com#', '', $c[1] ); }, $a->calls );
$hdr = array();
foreach( $a->calls as $c )
    $hdr[strpos( $c[1], '/v1/api/' ) !== FALSE ? 'v1' : 'v2'][json_encode( $c[2] )] = 1;
eq( array( array_slice( $urls, 0, 3 ), array_keys( $hdr['v2'] ), array_keys( $hdr['v1'] ), in_array( '/v2/api/ocr', $urls, TRUE ) ),
    array( array( '/v2/api/data-patterns?page=0&size=50&sort=id%2Casc', '/v2/api/data-patterns?page=1&size=50&sort=id%2Casc', '/v2/api/data-patterns?page=2&size=50&sort=id%2Casc' ), array( '[]' ),
        array( '["client-name: dlp-micro-app","service-name: prisma-access"]' ), TRUE ),
    'requests: the public API v2 page by page, in a fixed order ( sort=id ), until "last"; the API of the DLP pages with the headers client-name / service-name; a single answer without page' );
$prof = $read( '05_data-profiles.json' ); $rule = $read( '06_data-filtering-profiles.json' );
eq( array( $prof['data'][0]['_refs'], $rule['data'][0]['_refs'], $rule['data'][0]['profile_id'] ),
    array( array( 'data-patterns:Pattern A', 'data-patterns:my-pattern', 'dictionaries:Dictionary 1' ), array( 'data-profiles:my-profile' ), 80004 ),
    'references by id get their names in _refs ( profile -> patterns / dictionary, DLP rule -> profile ); the data of the API stay as they are' );
eq( array( $read( '20_data-filtering-settings.json' )['data'], $names( array() ), $read( '09_ocr-settings.json' )['data'][1]['service_name'], $read( '92_role.json' )['data'],
        $read( '21_exclusion-apps.json' )['data'][0]['app_name'] ),
    array( array( 'file_max_latency' => 20, 'file_action_on_max_latency' => 'allow' ), array(), 'ngfw', array( 'role' => 'READ_ONLY', 'roles' => array( 'READ_ONLY' ), 'privileges' => array( 'DATA_PATTERN' => 'READ_ONLY' ) ), 'app-one' ),
    'settings ( one object ), lists of the DLP pages; the role of the service account without its e-mail and ids' );
eq( array( $m['dlp']['endpoints']['data-patterns'], $m['dlp']['predefined_reference'], $m['dlp']['incomplete'], $m['errors'], in_array( 'dlp', $m['areas'], TRUE ) ),
    array( array( 'custom' => 1, 'predefined' => array( 'stored' => 'complete', 'predefined' => 5, 'reference' => null, 'equal' => 0, 'differs' => 0, 'unknown' => 0, 'missing_in_tenant' => 0 ) ), null, array(), 0, TRUE ),
    'manifest: dlp - custom and predefined per endpoint, no reference' );
$meta = array();
foreach( $m['endpoints'] as $e )
    $meta[$e['name']] = $e;
eq( array( isset( $meta['data-patterns-predefined'] ), $meta['data-patterns-predefined']['file'], SCMPrismaAccessExport::endpointMeta( 'dlp', 'dictionaries' )['write'] . '/' . SCMPrismaAccessExport::endpointMeta( 'dlp', 'data-patterns' )['write'],
        SCMPrismaAccessExport::endpointMeta( 'dlp', 'data-filtering-settings' )['singleton'], SCMPrismaAccessExport::endpointMeta( 'dlp', 'role' )['compare'] ),
    array( TRUE, 'dlp/01_data-patterns-predefined.json', 'none/dlp', TRUE, FALSE ),
    'the predefined file is an endpoint of the manifest ( compare ); written by a sync: nothing but the custom data patterns / data profiles / DLP rules ( write dlp: create only ); settings: one object; the role is not compared' );

// ---- the reference: written from tenant A ( the maintainer, on demand ) - no id, tenant or time stamp in it
list( , , $counts ) = $run( new StandInDLPConnector( 'aaaa' ), 'a-update', TRUE );
$ref = json_decode( (string)file_get_contents( $refFile ), TRUE );
$text = (string)file_get_contents( $refFile );
eq( array( $counts, array_keys( $ref['endpoints']['data-patterns'] ), $ref['endpoints']['data-patterns']['Pattern A'], strpos( $text, 'aaaa' ), $ref['endpoints']['data-profiles']['Profile Predefined']['detection_rules'][0]['data_pattern_id'] ),
    array( array( 'data-patterns' => 5, 'dictionaries' => 1, 'document-types' => 0, 'data-profiles' => 1, 'data-filtering-profiles' => 0 ), array( 'Pattern A', 'Pattern B', 'Pattern C', 'Pattern D', 'Pattern E' ),
        array( 'detection_technique' => 'regex', 'name' => 'Pattern A', 'status' => 'active', 'type' => 'predefined', 'version' => 1 ), FALSE, '@data-patterns:Pattern A' ),
    'dlp-predefined-update: the reference holds the predefined entries by name, without ids / tenant / time stamps; a reference by id is stored as @<endpoint>:<name>' );

// ---- nothing of a tenant in the reference: a field of the tenant below the entry is left out; an identifier of the tenant
// inside a value stops the update ( the reference is not written )
$n = SCMPrismaAccessExport::dlpNormalise( array( 'id' => 'x1', 'name' => 'n', 'tenant_id' => 'T', 'meta' => array( 'tenant' => 'T', 'updated_by' => 'u', 'keep' => 1, 'id' => 'ref-1' ), 'list' => array( array( 'created_at' => 1, 'v' => 2 ) ) ) );
eq( $n, array( 'list' => array( array( 'v' => 2 ) ), 'meta' => array( 'id' => 'ref-1', 'keep' => 1 ), 'name' => 'n' ), 'the form of the reference: tenant / time stamp / author fields are left out at every depth ( a nested id is a reference and stays )' );
$before = (string)file_get_contents( $refFile );
$leak = new StandInDLPConnector( 'aaaa' );
$leak->change = array( 'Pattern D' => array( 'description' => 'owned by 1234567890' ) );     // the TSG id of the export inside a value
list( , , $res ) = $run( $leak, 'leak', TRUE );
eq( array( strpos( (string)( $res['error'] ?? '' ), 'the reference was NOT written' ) !== FALSE, (string)file_get_contents( $refFile ) === $before ), array( TRUE, TRUE ),
    'dlp-predefined-update: an identifier of the tenant ( here its TSG id ) inside a predefined entry - stopped, the reference is not written' );

// ---- tenant B ( other ids ) against the reference: equal, compact
$b = new StandInDLPConnector( 'bbbbbb' );
list( $m, $read ) = $run( $b, 'b' );
$pre = $read( '01_data-patterns-predefined.json' ); $preProf = $read( '05_data-profiles-predefined.json' );
eq( array( $pre['predefined']['stored'], $pre['predefined']['equal'], $pre['predefined']['differs'], $pre['data'], $preProf['data'], $preProf['predefined']['equal'], $m['dlp']['predefined_reference'] === date( 'Y-m-d' ),
        $read( '93_predefined-ids.json' )['data'] ),
    array( 'compact', 5, 0, array(), array(), 1, TRUE, array( 'bbbbbbdict1x' => 'dictionaries:Dictionary 1', 'bbbbbbpat0xx' => 'data-patterns:Pattern A' ) ),
    'another tenant ( other ids, tenant, time stamps ): its predefined entries are as the reference ( also the profile that references patterns by id ) - none of them is stored for the tenant, only the count; 93_predefined-ids: the names behind the ids of predefined entries its custom entries reference' );

// ---- a tenant that is not as the reference: changed, unknown, missing
$c = new StandInDLPConnector( 'cc' );
$c->change = array( 'Pattern C' => array( 'status' => 'disabled', 'version' => 2 ) );
$c->extraPredefined = TRUE; $c->dropPredefined = TRUE;
list( $m, $read ) = $run( $c, 'c' );
$pre = $read( '01_data-patterns-predefined.json' );
$by = array();
foreach( $pre['data'] as $row )
    $by[$row['name']] = $row;
eq( array( $by['Pattern C']['reference'], $by['Pattern C']['differs'], $by['Pattern New']['reference'], $by['Pattern New']['entry']['name'], $pre['predefined']['missing_in_tenant'], isset( $by['Pattern A'] ),
        $m['dlp']['endpoints']['data-patterns']['predefined']['missing_in_tenant'] ),
    array( 'differs', array( 'status' => 'disabled', 'version' => 2 ), 'unknown', 'Pattern New', array( 'Pattern B' ), FALSE, 1 ),
    'a predefined entry that differs: the fields with the values of this tenant; one the reference does not know: complete; one of the reference this tenant lacks: named; the ones as the reference are not stored' );
list( , $read ) = $run( $c, 'c-full', FALSE, TRUE );
eq( array( $read( '01_data-patterns-predefined.json' )['predefined']['stored'], isset( $read( '01_data-patterns-predefined.json' )['data'][0]['tenant'] ) ), array( 'complete', TRUE ),
    'dlp-predefined-full: the complete predefined entries although there is a reference' );

// ---- the compare of two tenants: references by id are compared by name; only real differences are left
require_once dirname( __FILE__ ) . "/../utils/develop/sase/scm/lib/SCMPrismaAccessCompare.php";
$compare = function( StandInDLPConnector $l, StandInDLPConnector $r, $label, $withReference ) use ( $tmp, $refFile ) {
    $dirs = array();
    foreach( array( 'l' => $l, 'r' => $r ) as $side => $con )
    {
        $e = new SCMPrismaAccessExport( $con, $side === 'l' ? '1111111111' : '2222222222', $tmp . '/' . $label, null, array( SCMPrismaAccessExport::AREA_DLP ) );
        $e->dlpPredefinedFile = $withReference ? $refFile : $tmp . '/no-reference.json';
        $dirs[$side] = $e->prepareDirectory( '20260101-000000' );
        ob_start(); $e->exportEndpoints(); $e->writeManifest( 'test' ); ob_end_clean();
    }
    $c = new SCMPrismaAccessCompare( $dirs['l'], $dirs['r'] );
    $c->run();
    $out = array();
    foreach( $c->entries as $en )
        foreach( array( 'changed', 'only_left', 'only_right' ) as $kind )
            foreach( $en[$kind] ?? array() as $x )
                $out[] = $en['endpoint'] . ' ' . $kind . ' ' . ( is_array( $x ) ? ( $x['key'] ?? $x['name'] ?? '?' ) . ( isset( $x['changes'] ) ? ' ' . implode( ',', array_map( function( $ch ) { return $ch['path']; }, $x['changes'] ) ) : '' ) : $x );
    sort( $out );
    return $out;
};
foreach( array( 'with the reference ( compact )' => TRUE, 'without a reference ( complete )' => FALSE ) as $what => $withRef )
{
    eq( $compare( new StandInDLPConnector( 'aaaa' ), new StandInDLPConnector( 'bbbbbb' ), 'cmp-eq-' . (int)$withRef, $withRef ), array(),
        'compare of two tenants with the same DLP configuration and other ids, ' . $what . ': no difference' );
    $r = new StandInDLPConnector( 'bbbbbb' );
    $r->change = array( 'Pattern C' => array( 'status' => 'disabled' ) );
    $r->extraPredefined = TRUE;
    $diff = $compare( new StandInDLPConnector( 'aaaa' ), $r, 'cmp-ne-' . (int)$withRef, $withRef );
    eq( array( count( $diff ), (bool)preg_grep( $withRef ? '/^data-patterns-predefined only_right Pattern C/' : '/^data-patterns-predefined changed Pattern C /', $diff ), (bool)preg_grep( '/^data-patterns-predefined only_right Pattern New/', $diff ) ), array( 2, TRUE, TRUE ),
        'compare, ' . $what . ': a predefined pattern with another status and one only the right tenant has - these two and nothing else ( with the reference: both are entries only the right tenant stores = it is not as the reference )' );
}

// ---- predefined entries with the same name ( the vendor has data patterns in pairs ): told apart by a field, none is lost
$refTwin = $tmp . '/dlp_predefined_twin.json';
$runTwin = function( StandInDLPConnector $con, $label, $update = FALSE ) use ( $tmp, $refTwin ) {
    $con->twins = TRUE;
    $e = new SCMPrismaAccessExport( $con, '1234567890', $tmp . '/' . $label, null, array( SCMPrismaAccessExport::AREA_DLP ) );
    $e->dlpPredefinedFile = $refTwin; $e->dlpPredefinedFull = $update;
    $dir = $e->prepareDirectory( '20260101-000000' );
    ob_start(); $e->exportEndpoints(); $e->writeManifest( 'test' ); $counts = $update ? $e->dlpPredefinedUpdate( 'test' ) : null; ob_end_clean();
    return array( json_decode( (string)file_get_contents( $dir . '/dlp/01_data-patterns-predefined.json' ), TRUE ), $counts, $e );
};
list( $pre, $counts ) = $runTwin( new StandInDLPConnector( 'aaaa' ), 'twin-update', TRUE );
$ref = json_decode( (string)file_get_contents( $refTwin ), TRUE );
eq( array( $counts['data-patterns'], $ref['format'], $ref['key_fields']['data-patterns'], array_values( preg_grep( '/^Pattern Twin/', array_keys( $ref['endpoints']['data-patterns'] ) ) ), isset( $ref['endpoints']['data-patterns']['Pattern A'] ) ),
    array( 7, 2, array( 'detection_technique' ), array( 'Pattern Twin {detection_technique=ml}', 'Pattern Twin {detection_technique=regex}' ), TRUE ),
    'two predefined data patterns with the same name: both are in the reference, the key names the field that tells them apart ( key_fields ); a unique name is its own key' );
$t = new StandInDLPConnector( 'bbbbbb' ); $t->change = array( 'twin-ml' => 'active' );
list( $pre ) = $runTwin( $t, 'twin-b' );
eq( array( $pre['predefined']['equal'], array_column( $pre['data'], '_key' ), $pre['data'][0]['differs'] ?? null ), array( 6, array( 'Pattern Twin {detection_technique=ml}' ), array( 'status' => 'active' ) ),
    'another tenant: the one of the two with another status is named, the other one is as the reference' );
file_put_contents( $refTwin, json_encode( array( 'format' => 1, 'endpoints' => array( 'data-patterns' => array( 'Pattern A' => array( 'name' => 'Pattern A' ) ) ) ) ) );
list( $pre, , $e ) = $runTwin( new StandInDLPConnector( 'aaaa' ), 'twin-old' );
eq( array( $pre['predefined']['stored'], $pre['predefined']['reference'], $e->dlpReferenceOld ), array( 'complete', null, TRUE ), 'a reference of the first format ( by name ): not used - said by the export, the predefined entries are stored completely' );

// ---- the pages of the public API have no order ( an entry on two pages, others on none ): an order is asked for; an API
// that ignores / refuses it: the list of the API of the DLP pages
$sorted = function( array $x ) { sort( $x ); return $x; };
$o = new StandInDLPConnector( 'oo' ); $o->overlap = TRUE;
list( $m, $read ) = $run( $o, 'overlap', FALSE, TRUE );
$preNames = $sorted( $names( $read( '01_data-patterns-predefined.json' )['data'] ) );
$metaOf = function( $m, $name ) { foreach( $m['endpoints'] as $e ) if( $e['name'] === $name ) return $e; return null; };
eq( array( $preNames, $names( $read( '01_data-patterns.json' )['data'] ), $m['dlp']['incomplete'], $metaOf( $m, 'data-patterns' )['read_as'] ),
    array( array( 'Pattern A', 'Pattern B', 'Pattern C', 'Pattern D', 'Pattern E' ), array( 'my-pattern' ), array(), 'public API, sort=id,asc' ),
    'pages without an order: read with sort=id - every entry once, complete' );
foreach( array( 'the API ignores sort=' => 'sortWorks', 'the API refuses sort= ( HTTP 400 )' => 'sortRefused' ) as $what => $prop )
{
    $o = new StandInDLPConnector( 'oo' ); $o->overlap = TRUE; $o->$prop = $prop === 'sortRefused';
    list( $m, $read ) = $run( $o, 'overlap-' . $prop, FALSE, TRUE );
    eq( array( $sorted( $names( $read( '01_data-patterns-predefined.json' )['data'] ) ), $m['dlp']['incomplete'], strpos( (string)$metaOf( $m, 'data-patterns' )['read_as'], 'the API of the DLP pages (the public API returned' ) === 0, $m['errors'] ),
        array( array( 'Pattern A', 'Pattern B', 'Pattern C', 'Pattern D', 'Pattern E' ), array(), TRUE, 0 ),
        'pages without an order, ' . $what . ': the data patterns come from the API of the DLP pages ( one answer ), complete - said in the manifest ( read_as )' );
}

// ---- the plan for another tenant ( SCMPrismaAccessSync; two tenants: the plug-in scm-migration sets cross_tenant ): the
// custom DLP objects the target tenant lacks, in the order of their references - nothing of it is sent yet
require_once dirname( __FILE__ ) . "/../utils/develop/sase/scm/lib/SCMPrismaAccessSync.php";
$plan = function( StandInDLPConnector $l, StandInDLPConnector $r, $label, $mode = 'additive', $allowDlp = FALSE, $whole = FALSE ) use ( $tmp, $refFile ) {
    $dirs = array();
    putenv( 'PANOSPHP_DLP_PREDEFINED=' . $refFile );
    foreach( array( 'l' => $l, 'r' => $r ) as $side => $con )
    {
        $e = new SCMPrismaAccessExport( $con, $side === 'l' ? '1111111111' : '2222222222', $tmp . '/' . $label, null, array( SCMPrismaAccessExport::AREA_DLP ) );
        $dirs[$side] = $e->prepareDirectory( '20260101-000000' );
        ob_start(); $e->exportEndpoints(); $e->writeManifest( 'test' ); ob_end_clean();
    }
    $c = new SCMPrismaAccessCompare( $dirs['l'], $dirs['r'] );
    $c->run();
    $c->write( $tmp . '/' . $label . '/cmp' );
    $s = new SCMPrismaAccessSync( $tmp . '/' . $label . '/cmp/diff.json', array( 'source' => 'left', 'mode' => $mode, 'cross_tenant' => TRUE, 'allow_delete' => TRUE, 'allow_dlp' => $allowDlp ) );
    $p = $s->buildPlans()[0];
    putenv( 'PANOSPHP_DLP_PREDEFINED' );
    return $whole ? $p : $p['operations'];
};
// the reference again from tenant A ( the tests above changed nothing in it )
$b = new StandInDLPConnector( 'bbbbbb' ); $b->noCustom = TRUE;
$ops = $plan( new StandInDLPConnector( 'aaaa' ), $b, 'plan' );
$by = array();
foreach( $ops as $o )
    $by[$o['endpoint']] = $o;
$deps = function( $o ) use ( $ops ) { $n = array(); foreach( $ops as $x ) if( in_array( $x['id'], $o['depends_on'], TRUE ) ) $n[] = $x['endpoint']; return $n; };
eq( array( array_map( function( $o ) { return $o['action'] . ' ' . $o['endpoint'] . ' ' . $o['name']; }, $ops ), array_unique( array_column( $ops, 'blocked' ) ), $deps( $by['data-profiles'] ), $deps( $by['data-filtering-profiles'] ),
        $by['data-patterns']['url'] ),
    array( array( 'create data-patterns my-pattern', 'create data-profiles my-profile', 'create data-filtering-profiles my-rule' ), array( SCMPrismaAccessSync::DLP_NOT_ALLOWED ), array( 'data-patterns' ), array( 'data-profiles' ),
        'https://api.dlp.paloaltonetworks.com/v2/api/data-patterns' ),
    'plan A -> B: the custom data pattern, data profile and DLP rule B lacks - created in the order of their references ( profile after pattern, rule after profile ); without allow-dlp every operation is blocked' );
$body = $by['data-profiles']['body']; $rule = $by['data-filtering-profiles']['body'];
eq( array( $body['detection_rules'][0]['data_pattern_id'], $body['detection_rules'][1]['data_pattern_id'], $body['detection_rules'][2]['dictionary_ids'][0], $rule['profile_id'],
        $body['detection_rules'][3]['expression_tree']['sub_expressions'][0]['rule_item']['id'], isset( $body['audit_metadata'] ),
        isset( $body['id'] ) || isset( $body['_refs'] ) || isset( $body['_key'] ) || isset( $body['tenant_id'] ), strpos( json_encode( $ops ), 'aaaa' ),
        (bool)preg_grep( '/^references data-patterns:Pattern A: exists in the target tenant/', $by['data-profiles']['notes'] ) ),
    array( array( '__dlp_ref__' => 'data-patterns:my-pattern' ), array( '__dlp_ref__' => 'data-patterns:Pattern A' ), array( '__dlp_ref__' => 'dictionaries:Dictionary 1' ), array( '__dlp_ref__' => 'data-profiles:my-profile' ),
        array( '__dlp_ref__' => 'data-patterns:my-pattern' ), FALSE,
        FALSE, FALSE, TRUE ),
    'the request bodies: no id / tenant field of the source tenant; a reference by id is a placeholder with the name of the entry ( custom: created before; predefined: the target tenant has it - noted ), also the data pattern of a rule deep in its expression tree ( rule_item.id ); no audit_metadata' );
// an object B has otherwise: not overwritten; an object only B has: not deleted ( also with mode mirror )
$a2 = new StandInDLPConnector( 'aaaa' ); $a2->customChange = array( 'regexes' => array( 'OTHER-[0-9]{4}' ) );
$ops = $plan( $a2, new StandInDLPConnector( 'bbbbbb' ), 'plan-upd' );
$a3 = new StandInDLPConnector( 'aaaa' ); $a3->noCustom = TRUE;
$ops3 = $plan( $a3, new StandInDLPConnector( 'bbbbbb' ), 'plan-del', 'mirror' );
eq( array( array_map( function( $o ) { return $o['action'] . ' ' . $o['endpoint'] . ': ' . substr( (string)$o['blocked'], 0, 66 ); }, $ops ), array_unique( array_map( function( $o ) { return $o['action'] . ': ' . substr( (string)$o['blocked'], 0, 49 ); }, $ops3 ) ), count( $ops3 ) ),
    array( array( 'update data-patterns: Enterprise DLP: an object the target tenant has is not overwritten' ), array( 'delete: Enterprise DLP: nothing is deleted or moved (only' ), 3 ),
    'a custom object the target tenant has otherwise: listed, not overwritten; objects only the target tenant has: never deleted ( mode mirror with allow-delete )' );

// ---- the upload ( apply ): only with a plan made with allow-dlp; dry-run sends nothing; execute creates the three
// objects in the order of their references, each reference with the id of the target tenant
$mk = function( $label, $prep = null ) use ( $plan ) {
    $b = new StandInDLPConnector( 'bbbbbb' ); $b->noCustom = TRUE;
    $p = $plan( new StandInDLPConnector( 'aaaa' ), $b, $label, 'additive', TRUE, TRUE );
    if( $prep !== null )
        $prep( $b );
    return array( $p, $b );
};
$posted = function( StandInDLPConnector $c ) { return count( array_filter( $c->calls, function( $x ) { return $x[0] !== 'GET'; } ) ); };
list( $p, $b ) = $mk( 'apply-dry' );
ob_start(); $log = SCMPrismaAccessSync::apply( $b, $p, array( 'execute' => FALSE, 'cross_tenant' => TRUE ) ); ob_end_clean();
eq( array( array_unique( array_column( $p['operations'], 'blocked' ) ), array_column( $log['results'], 'status' ), $posted( $b ) ), array( array( null ), array( 'dry-run', 'dry-run', 'dry-run' ), 0 ),
    'plan with allow-dlp: the three creates are not blocked; apply without execute: dry-run, no request that writes' );
ob_start(); $log = SCMPrismaAccessSync::apply( $b, $p, array( 'execute' => TRUE, 'cross_tenant' => TRUE ) ); ob_end_clean();
$sent = $b->posts;
eq( array( array_column( $log['results'], 'status' ), array_column( $sent, 0 ),
        $sent[1][1]['detection_rules'][0]['data_pattern_id'], $sent[1][1]['detection_rules'][3]['expression_tree']['sub_expressions'][0]['rule_item']['id'],
        $sent[1][1]['detection_rules'][1]['data_pattern_id'], $sent[1][1]['detection_rules'][2]['dictionary_ids'][0], $sent[2][1]['profile_id'],
        strpos( json_encode( $sent ), '__dlp_ref__' ), strpos( json_encode( $sent ), 'aaaa' ) ),
    array( array( 'done', 'done', 'done' ), array( '/v2/api/data-patterns', '/v2/api/data-profiles', '/v2/api/data-filtering-profiles' ),
        'bbbbbbnew1', 'bbbbbbnew1', 'bbbbbbpat0xx', 'bbbbbbdict1x', 'bbbbbbnew2', FALSE, FALSE ),
    'apply execute: data pattern, data profile, DLP rule - the profile names the new id of its pattern ( also in rule_item.id ), a predefined pattern / dictionary by the id of the target tenant, the rule the new id of its profile; no id of the source tenant' );
// the answer of a create names no id: read from the tenant
list( $p, $b ) = $mk( 'apply-noid', function( $b ) { $b->noIdInAnswer = TRUE; } );
ob_start(); $log = SCMPrismaAccessSync::apply( $b, $p, array( 'execute' => TRUE, 'cross_tenant' => TRUE ) ); ob_end_clean();
eq( array( array_column( $log['results'], 'status' ), $b->posts[1][1]['detection_rules'][0]['data_pattern_id'], $b->posts[2][1]['profile_id'], substr( (string)( $log['results'][2]['message'] ?? '' ), 0, 22 ) ),
    array( array( 'done', 'done', 'failed' ), 'bbbbbbnew1', 'bbbbbbnew2', 'the object was created' ),
    'the answer of a create names no id: read from the tenant ( data pattern and data profile: found, used by what references them ); not found ( the DLP rule here ): said' );
// the API refuses an object: the answer is in the log, what depends on it is not sent
list( $p, $b ) = $mk( 'apply-refused', function( $b ) { $b->postRefused = '/v2/api/data-profiles'; } );
ob_start(); $log = SCMPrismaAccessSync::apply( $b, $p, array( 'execute' => TRUE, 'cross_tenant' => TRUE ) ); ob_end_clean();
eq( array( array_column( $log['results'], 'status' ), $log['results'][1]['requests'][0]['answer'], count( $b->posts ) ),
    array( array( 'done', 'failed', 'skipped' ), '{"message":"field version is not allowed"}', 1 ),
    'the API refuses the data profile: failed with the answer of the API, the DLP rule is not sent' );

// the tenant creates the DLP rule itself with its data profile ( and refuses a POST of it ): found, not sent
list( $p, $b ) = $mk( 'apply-auto', function( $b ) { $b->autoRule = TRUE; } );
ob_start(); $log = SCMPrismaAccessSync::apply( $b, $p, array( 'execute' => TRUE, 'cross_tenant' => TRUE ) ); ob_end_clean();
eq( array( array_column( $log['results'], 'status' ), array_column( $b->posts, 0 ), substr( (string)( $log['results'][2]['message'] ?? '' ), 0, 34 ) ),
    array( array( 'done', 'done', 'done' ), array( '/v2/api/data-patterns', '/v2/api/data-profiles' ), 'exists in the target tenant by now' ),
    'the tenant creates the DLP rule of a data profile itself: the rule is found in the tenant and not sent ( no refused request ); said in the log' );
// a second run of the same plan: nothing is sent again
ob_start(); $log = SCMPrismaAccessSync::apply( $b, $p, array( 'execute' => TRUE, 'cross_tenant' => TRUE ) ); ob_end_clean();
eq( array( array_column( $log['results'], 'status' ), count( $b->posts ) ), array( array( 'done', 'done', 'done' ), 2 ),
    'the same plan a second time: every object is found in the tenant - nothing is sent again' );
// "version" of a custom object ( the count of its edits in its tenant ) is no difference
$a4 = new StandInDLPConnector( 'aaaa' ); $a4->customChange = array( 'version' => 7 );
eq( $plan( $a4, new StandInDLPConnector( 'bbbbbb' ), 'plan-version' ), array(), 'a custom object with another "version" ( the count of its edits ): no difference, nothing planned' );

// ---- the API names more entries than it returns; not licensed
$d = new StandInDLPConnector( 'dd' ); $d->shortBy = 1;
list( $m ) = $run( $d, 'd' );
eq( array( array_keys( $m['dlp']['incomplete'] ), strpos( $m['dlp']['incomplete']['data-patterns'], '6 entries received, the API names 7' ) === 0 ), array( array( 'data-patterns' ), TRUE ),
    'a list with fewer entries than the API names: incomplete, in the manifest' );
$f = new StandInDLPConnector( 'ff' ); $f->forbidden = TRUE;
list( $m ) = $run( $f, 'f' );
eq( array( $m['dlp'], $m['errors'], count( preg_grep( '#^dlp/#', $m['unavailable'] ) ) > 0 ), array( null, 0, TRUE ), 'Enterprise DLP not licensed / no role ( HTTP 403 ): unavailable, no error' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $x )
    print "FAIL " . $x . "\n";
exit( count( $failed ) > 0 ? 1 : 0 );
