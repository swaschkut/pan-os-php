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
 * The configuration schema of the pages of Strata Cloud Manager ( lib/resources/scm/scm-ui-config-schema.json.gz,
 * utils/develop/scm/build-scm-ui-schema.py ):
 *   - the stored file: its source, both schemas, a known node, no data of a tenant
 *   - the builder: reads the object literal of a JavaScript file ( one or two schemas ) without executing it, the
 *     same input gives the same file, code in the place of data is refused
 *   - diff: what differs between the schema in use and the next one / between two releases
 *
 *   php tests/test_scm_ui_schema.php
 */
$here = dirname( __FILE__ );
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

// ---- the stored schema
$file = $here . '/../lib/resources/scm/scm-ui-config-schema.json.gz';
$text = (string)gzdecode( (string)file_get_contents( $file ) );
$j = json_decode( $text, TRUE );
$spy = function( $schema ) {
    return $schema['config']['devices']['entry']['container']['entry']['profiles']['spyware']['entry']['mica-engine-spyware-enabled']['entry']['local-deep-learning']['@attr']['type'] ?? null;
};
eq( array( is_array( $j ), (bool)preg_match( '/^20[0-9]{2}\.R[0-9]+(\.[0-9]+)*$/', (string)( $j['source']['scm_release'] ?? '' ) ), strlen( (string)( $j['source']['sha256'] ?? '' ) ),
        (bool)preg_match( '#^https://mfe\.cdn\.apps\.paloaltonetworks\.com/.+/predefined\.[0-9a-f]+\.chunk\.js$#', (string)( $j['source']['url'] ?? '' ) ),
        $j['nodes'] > 100000, $j['nodes_next'] > 100000, $spy( $j['schema'] ), $spy( $j['schema_next'] ) ),
    array( TRUE, TRUE, 64, TRUE, TRUE, TRUE, 'enum', 'enum' ),
    'the stored schema: release of Strata Cloud Manager, source ( public file, its SHA-256 ), the schema in use and the next one - a known node ( anti-spyware profile, inline cloud analysis, local deep learning )' );
eq( array( preg_match( '/"(tsg_id|tenant_id|cas_tenant_id)"\s*:\s*"?[0-9]/', $text ), preg_match( '/[0-9]{10}/', (string)$j['source']['url'] . (string)$j['source']['scm_release'] ) ), array( 0, 0 ),
    'the stored schema holds no id of a tenant' );

// ---- the builder
$py = trim( (string)shell_exec( 'command -v python3 2>/dev/null' ) );
if( $py === '' )
    print "skip the builder: no python3\n";
else
{
    $tmp = sys_get_temp_dir() . '/scm-ui-schema-' . getmypid();
    @mkdir( $tmp );
    $script = escapeshellarg( $here . '/../utils/develop/scm/build-scm-ui-schema.py' );
    $build = function( $js, $name ) use ( $tmp, $script, $py ) {
        file_put_contents( $tmp . '/' . $name . '.js', $js );
        $out = array(); $code = 0;
        exec( $py . ' ' . $script . ' ' . escapeshellarg( $tmp . '/' . $name . '.js' ) . ' 2030.R1.2 ' . escapeshellarg( $tmp . '/' . $name . '.json.gz' ) . ' https://cdn.example/predefined.abc.chunk.js 2>&1', $out, $code );
        return array( $code, is_file( $tmp . '/' . $name . '.json.gz' ) ? json_decode( (string)gzdecode( (string)file_get_contents( $tmp . '/' . $name . '.json.gz' ) ), TRUE ) : null, implode( "\n", $out ) );
    };
    $node = '{config:{"@attr":{"node-type":"sequence",optional:"yes"},shared:{"@attr":{"node-type":"sequence","help-string":\'it\\\'s "x" \\u00e4\',enum:[{value:"a"},{value:"b","prune-on":"fips-mode"}],multi:!0,single:!1,max:255,ratio:-1.5,none:null,undef:void 0}}}}';
    list( $code, $one ) = $build( '(window.w=window.w||[]).push([[51],{3290:function(e,t){t.schema=' . $node . '},4276:function(e,t,n){"use strict";n.r(t);}}]);', 'one' );
    $a = $one['schema']['config']['shared']['@attr'] ?? null;
    eq( array( $code, $one['source']['scm_release'] ?? null, $one['nodes'] ?? null, isset( $one['schema_next'] ), $a ),
        array( 0, '2030.R1.2', 7, FALSE, array( 'enum' => array( array( 'value' => 'a' ), array( 'prune-on' => 'fips-mode', 'value' => 'b' ) ), 'help-string' => "it's \"x\" \u{e4}", 'max' => 255, 'multi' => TRUE,
            'node-type' => 'sequence', 'none' => null, 'ratio' => -1.5, 'single' => FALSE, 'undef' => null ) ),
        'the builder reads the object literal: keys without quotes, both kinds of quotes with escapes, !0 / !1, numbers, null, void 0 - one schema' );
    list( $code, $two ) = $build( 'x.push([[51],{3290:function(e,t){t.schema=' . $node . '},3291:function(e,r){r.schema={config:{"@attr":{},next:{"@attr":{}}}}}}]);', 'two' );
    $first = (string)file_get_contents( $tmp . '/two.json.gz' );
    $build( 'x.push([[51],{3290:function(e,t){t.schema=' . $node . '},3291:function(e,r){r.schema={config:{"@attr":{},next:{"@attr":{}}}}}}]);', 'two' );
    eq( array( $code, array_keys( $two['schema_next']['config'] ?? array() ), $two['nodes_next'] ?? null, $first === (string)file_get_contents( $tmp . '/two.json.gz' ) ), array( 0, array( '@attr', 'next' ), 5, TRUE ),
        'two schemas in the file: the one in use and the next one; the same input gives the same file' );
    list( $code, $bad, $out ) = $build( 'x.push([[51],{3290:function(e,t){t.schema={config:{a:require("child_process").execSync("id")}}}}]);', 'bad' );
    eq( array( $code !== 0, $bad, (bool)preg_match( '/not understood/', $out ) ), array( TRUE, null, TRUE ), 'code in the place of data: refused, nothing is written ( the file is never executed )' );
    // diff: what the next schema has more / less, and nodes whose attributes differ - the scopes folded
    $scope = function( $extra ) { return '{"@attr":{},entry:{"@attr":{},address:{"@attr":{type:"string"}}' . $extra . '}}'; };
    $tree = function( $extra, $type ) use ( $scope ) {
        return '{config:{"@attr":{},devices:{"@attr":{},entry:{"@attr":{},container:' . $scope( $extra ) . ',snippet:' . $scope( $extra ) . ',vsys:{"@attr":{type:"' . $type . '"}}}}}}';
    };
    $build( 'x.push([[51],{1:function(e,t){t.schema=' . $tree( ',old:{"@attr":{}}', 'a' ) . '},2:function(e,r){r.schema='
        . $tree( ',cellular:{"@attr":{"help-string":"a modem"},units:{"@attr":{}}}', 'b' ) . '}}]);', 'diff' );
    $out = array(); $code = 0;
    exec( $py . ' ' . $script . ' diff ' . escapeshellarg( $tmp . '/diff.json.gz' ) . ' 2>&1', $out, $code );
    eq( array( $code, $out ),
        array( 0, array( '## ONLY IN THE NEXT SCHEMA (2030.R1.2): 4 paths, 2 topmost, 1 distinct (scope folded)', '<scope>/cellular   x2   # a modem', '',
            '## ONLY IN THE SCHEMA IN USE (2030.R1.2): 2 paths, 2 topmost, 1 distinct (scope folded)', '<scope>/old   x2', '',
            '## SAME PATH, OTHER ATTRIBUTES: 1 paths, 1 distinct', '/devices/entry/vsys   [type]' ) ),
        'diff of the schema in use and the next one: the topmost new / gone paths once per scope ( x2 ) with their help text, and a node with other attributes' );
    exec( $py . ' ' . $script . ' diff ' . escapeshellarg( $tmp . '/one.json.gz' ) . ' 2>&1', $out1, $code1 );
    exec( $py . ' ' . $script . ' diff ' . escapeshellarg( $tmp . '/one.json.gz' ) . ' ' . escapeshellarg( $tmp . '/diff.json.gz' ) . ' 2>&1', $out2, $code2 );
    eq( array( $code1 !== 0, $code2, substr( (string)( $out2[0] ?? '' ), 0, 35 ) ), array( TRUE, 0, '## ONLY IN THE SCHEMA OF 2030.R1.2:' ),
        'diff: a file with one schema needs a second file; two files: the schemas in use of two releases' );
    foreach( (array)glob( $tmp . '/*' ) as $f )
        @unlink( $f );
    @rmdir( $tmp );
}

print "\n" . $checks . " checks, " . $failed . " failed\n";
exit( $failed > 0 ? 1 : 0 );
