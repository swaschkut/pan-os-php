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
 * The best practice checks of Strata Cloud Manager as a reference ( SCMBestPracticeChecks, scm_bp_checks.php ):
 *   - only the definition of the vendor is stored: no state of the tenant, no check of the tenant
 *   - an identifier of the tenant in what would be stored: nothing is written
 *   - the files of the repository hold the checks with their logic and no state of a tenant
 *   - scm_bp_checks.php reads the two answers from a HAR file
 * Synthetic data only.
 *
 *   php tests/test_scm_bp_checks.php
 */
$here = dirname( __FILE__ );
require_once $here . '/../utils/develop/sase/scm/lib/SCMBestPracticeChecks.php';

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

$check = function( $id, $by = 'pre-defined', array $more = array() ) {
    return $more + array( 'id' => $id, 'doc_id' => $id, 'name' => 'check ' . $id, 'title' => 'check ' . $id, 'description' => 'd', 'rationale' => 'r', 'impact' => 'i', 'defined_by' => $by,
        'doc_type' => 'Warning', 'object_type' => 'Security Policy', 'fields_affected' => array( 'service' ),
        'logic_expression' => array( 'if' => array( array( '==' => array( 'allow', array( 'var' => 'action' ) ) ), array( '!=' => array( array( 'any' ), array( 'var' => 'service' ) ) ), TRUE ) ),
        'verdict' => FALSE, 'action' => 'block', 'user_excluded' => TRUE, 'object_config_exclusions' => array( 'a rule of the tenant' ), 'unsupported_panos_versions' => null );
};
$answer = array( 'data' => array( $check( 7 ), $check( 3, '', array( 'new_field' => 1 ) ), $check( 900, 'custom', array( 'name' => 'a check of the tenant' ) ) ), 'incident_settings_status' => 'applied' );
$model = array( 'objectSchemas' => array( 'services' => array( 'type' => 'array', 'fields' => array( 'name' => array( 'type' => 'string' ) ) ), 'addresses' => array( 'type' => 'array' ) ),
    'objectTypes' => array( 'Service' => array( 'schema' => 'services' ) ), 'operators' => array( 'equals' => array( 'code' => '==' ) ), 'dataTypes' => array( 'string' => array( 'operators' => array( 'equals' ) ) ),
    'tenant_settings' => array( 'x' => 1 ) );

$c = SCMBestPracticeChecks::checks( $answer );
$text = (string)json_encode( $c['checks'] );
eq( array( array_column( $c['checks'], 'id' ), $c['custom'], $c['dropped'], isset( $c['checks'][0]['logic_expression']['if'] ), strpos( $text, 'user_excluded' ), strpos( $text, 'verdict' ), strpos( $text, 'a rule of the tenant' ),
        strpos( $text, '"action":"block"' ), strpos( $text, 'a check of the tenant' ) ),
    array( array( 3, 7 ), 1, array( 'new_field' ), TRUE, FALSE, FALSE, FALSE, FALSE, FALSE ),
    'the checks of the vendor with their logic, sorted by id - not stored: excluded / failed / action / object limits of the tenant, a check the tenant defined; a field that is not known is named' );
eq( array( array_keys( SCMBestPracticeChecks::model( $model ) ), array_keys( SCMBestPracticeChecks::model( $model )['objectSchemas'] ), SCMBestPracticeChecks::checks( array( 'x' => 1 ) ), SCMBestPracticeChecks::model( array( 'data' => array() ) ) ),
    array( array( 'dataTypes', 'objectSchemas', 'objectTypes', 'operators' ), array( 'addresses', 'services' ), null, null ),
    'the object model: its four parts, keys sorted; an answer of another form is refused' );

$tmp = sys_get_temp_dir() . '/scm-bp-' . getmypid();
@mkdir( $tmp );
$r = SCMBestPracticeChecks::write( $answer, $model, $tmp, array( 'host' => 'bp.example.test', 'scm_release' => '2030.R1.2' ), array( '1234567890' ) );
$first = array( (string)file_get_contents( $tmp . '/scm-bp-checks.json' ), (string)file_get_contents( $tmp . '/scm-bp-object-model.json.gz' ) );
$j = json_decode( $first[0], TRUE ); $m = json_decode( (string)gzdecode( $first[1] ), TRUE );
SCMBestPracticeChecks::write( $answer, $model, $tmp, array( 'host' => 'bp.example.test', 'scm_release' => '2030.R1.2' ) );
eq( array( $r['checks'], $r['custom'], $r['object_types'], $j['count'], $j['source']['scm_release'], $j['source']['host'], count( $j['checks'] ), array_keys( $m['objectSchemas'] ), isset( $m['tenant_settings'] ),
        $first === array( (string)file_get_contents( $tmp . '/scm-bp-checks.json' ), (string)file_get_contents( $tmp . '/scm-bp-object-model.json.gz' ) ) ),
    array( 2, 1, 2, 2, '2030.R1.2', 'bp.example.test', 2, array( 'addresses', 'services' ), FALSE, TRUE ),
    'write: scm-bp-checks.json and scm-bp-object-model.json.gz with their source; the same answers give the same files' );

$bad = $answer; $bad['data'][0]['description'] = 'see the rule of tenant 1234567890';
$r1 = SCMBestPracticeChecks::write( $bad, null, $tmp . '/none', array(), array( '1234567890' ) );
$bad = $answer; $bad['data'][0]['rationale'] = 'ask jane.doe@customer-company.com';
$r2 = SCMBestPracticeChecks::write( $bad, null, $tmp . '/none', array() );
$ok = $answer; $ok['data'][0]['rationale'] = 'e.g. admin@mycompany.com';
eq( array( isset( $r1['error'] ), isset( $r2['error'] ), (bool)preg_match( '/nothing was written/', $r1['error'] ?? '' ), is_dir( $tmp . '/none' ), SCMBestPracticeChecks::tenantTrace( $ok['data'] ),
        isset( SCMBestPracticeChecks::write( array( 'data' => array( $check( 1, 'custom' ) ) ), null, $tmp )['error'] ) ),
    array( TRUE, TRUE, TRUE, FALSE, null, TRUE ),
    'an identifier of the tenant or an e-mail address in what would be stored: nothing is written ( an example address of the vendor is none ); an answer with checks of the tenant only: nothing is written' );

// ---- the files of the repository
$repo = json_decode( (string)file_get_contents( $here . '/../lib/resources/scm/scm-bp-checks.json' ), TRUE );
$rm = json_decode( (string)gzdecode( (string)file_get_contents( $here . '/../lib/resources/scm/scm-bp-object-model.json.gz' ) ), TRUE );
$all = (string)json_encode( $repo ) . (string)json_encode( $rm );
$fields = array(); $logic = 0;
foreach( $repo['checks'] as $x )
{
    $fields += array_flip( array_keys( $x ) );
    $logic += is_array( $x['logic_expression'] ) && count( $x['logic_expression'] ) > 0 ? 1 : 0;
}
eq( array( $repo['count'] > 100, $repo['count'] === count( $repo['checks'] ), $logic === $repo['count'], array_values( array_intersect( array_keys( $fields ), SCMBestPracticeChecks::TENANT_FIELDS ) ),
        array_values( array_diff( array_keys( $fields ), SCMBestPracticeChecks::CHECK_FIELDS ) ), count( $rm['objectSchemas'] ) > 100, isset( $rm['operators']['equals']['code'] ), SCMBestPracticeChecks::tenantTrace( array( $repo, $rm ) ) ),
    array( TRUE, TRUE, TRUE, array(), array(), TRUE, TRUE, null ),
    'the files of the repository: every check with its logic, only the fields of the definition, the object model with its operators - no state and no trace of a tenant' );

// ---- the script, from a HAR file
$har = array( 'log' => array( 'entries' => array(
    array( 'request' => array( 'method' => 'OPTIONS', 'url' => 'https://bp.example.test/spiffy/v2/bp/metadata?platform=cloud_mgmt&mode=all&location=All' ), 'response' => array( 'content' => array( 'text' => '' ) ) ),
    array( 'request' => array( 'method' => 'GET', 'url' => 'https://bp.example.test/spiffy/v2/bp/metadata?platform=cloud_mgmt&mode=all&location=Prisma%20Access' ), 'response' => array( 'content' => array( 'text' => json_encode( array( 'data' => array( $check( 1 ) ) ) ) ) ) ),
    array( 'request' => array( 'method' => 'GET', 'url' => 'https://bp.example.test/spiffy/v2/bp/metadata?platform=cloud_mgmt&mode=all&location=All' ), 'response' => array( 'content' => array( 'text' => base64_encode( (string)json_encode( $answer ) ), 'encoding' => 'base64' ) ) ),
    array( 'request' => array( 'method' => 'GET', 'url' => 'https://bp.example.test/spiffy/v5/customcheckcontent?manager=cloud' ), 'response' => array( 'content' => array( 'text' => json_encode( $model ) ) ) ),
) ) );
file_put_contents( $tmp . '/page.har', json_encode( $har ) );
@mkdir( $tmp . '/out' );
$out = array(); $code = 0;
exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $here . '/../utils/develop/sase/scm/scm_bp_checks.php' ) . ' checks-file=' . escapeshellarg( $tmp . '/page.har' ) . ' scm-release=2030.R1.2 outdir=' . escapeshellarg( $tmp . '/out' ) . ' 2>&1', $out, $code );
$j = is_file( $tmp . '/out/scm-bp-checks.json' ) ? json_decode( (string)file_get_contents( $tmp . '/out/scm-bp-checks.json' ), TRUE ) : null;
eq( array( $code, $j['count'] ?? null, $j['source']['host'] ?? null, is_file( $tmp . '/out/scm-bp-object-model.json.gz' ), (bool)preg_grep( '/2 check\(s\) of the vendor stored \| 1 check\(s\) of the tenant not stored \| object model: 2 object type/', $out ),
        (bool)preg_grep( '/not known and were not stored: new_field/', $out ) ),
    array( 0, 2, 'bp.example.test', TRUE, TRUE, TRUE ),
    'scm_bp_checks.php checks-file=<HAR>: the answer with location=All and the object model are taken from the file, both reference files are written, what was not stored is said' );

foreach( array_merge( (array)glob( $tmp . '/out/*' ), (array)glob( $tmp . '/*' ) ) as $f )
    if( is_file( $f ) )
        @unlink( $f );
@rmdir( $tmp . '/out' ); @rmdir( $tmp );

print "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed > 0 ? 1 : 0 );
