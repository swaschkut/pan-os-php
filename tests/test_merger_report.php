<?php
/**
 * The report of the mergers as data (MergerReport): exportJSON= / shadow-json carry the same report as the HTML of
 * exportCSV= - one source for the command line and the config viewer. Synthetic configurations only.
 *
 *   php tests/test_merger_report.php
 */
$repo = dirname( __DIR__ );
$checks = 0; $failed = array();
$ok = function( $cond, $msg ) use ( &$checks, &$failed ) { $checks++; print ( $cond ? "ok   " : "FAIL " ) . $msg . "\n"; if( !$cond ) $failed[] = $msg; };
$dir = sys_get_temp_dir() . '/mergerreport-' . getmypid();
@mkdir( $dir );
$run = function( $args ) use ( $repo, $dir ) {
    exec( 'cd ' . escapeshellarg( $dir ) . ' && ' . escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $repo . '/utils/pan-os-php.php' ) . ' ' . $args . ' 2>&1', $o, $rc );
    return array( $rc, implode( "\n", $o ) );
};
// the data rows of an exportCSV HTML: a row whose first cell is its number
$rows = function( $file ) { $h = (string)@file_get_contents( $file ); return preg_match_all( '#<tr[^>]*>\s*<td[^>]*>[0-9]+</td>#', $h ); };
$pan = $repo . '/tests/input/panorama-10.0-merger.xml';

// ---- object-merger: the HTML rows and the JSON entries are the same data
list( $rc, $o ) = $run( 'type=object-merger in=' . escapeshellarg( $pan ) . ' out=om.xml objecttype=address,service location=any allowmergingwithupperlevel exportcsv=om.html exportjson=om.json' );
$j = json_decode( (string)@file_get_contents( $dir . '/om.json' ), TRUE );
$ok( $rc === 0 && is_array( $j ) && $j['type'] === 'object-merger', 'object-merger: exportJSON written' );
$ok( count( $j['merged'] ) === $rows( $dir . '/om.html' ) && count( $j['skipped'] ) === $rows( $dir . '/skipped-om.html' ), 'object-merger: as many entries as HTML rows (merged ' . count( $j['merged'] ) . ', skipped ' . count( $j['skipped'] ) . ')' );
$m = $j['merged'][0];
$ok( $m['objecttype'] === 'address' && $m['kept']['location'] !== '' && $m['kept']['name'] !== '' && strpos( (string)file_get_contents( $dir . '/om.html' ), htmlspecialchars( $m['removed'][0]['text'], ENT_QUOTES ) ) !== FALSE,
    'object-merger: kept / removed with location and name; the HTML shows the same text' );
$sk = array_values( array_filter( $j['skipped'], function( $x ) { return count( $x['reason'] ) > 0; } ) );
$ok( count( $sk ) > 0 && strpos( (string)file_get_contents( $dir . '/skipped-om.html' ), htmlspecialchars( trim( $sk[0]['reason'][0] ), ENT_QUOTES ) ) !== FALSE, 'object-merger: the reason of a skipped object, also in the HTML' );
$ok( $j['summary']['address']['merged'] === count( array_filter( $j['merged'], function( $x ) { return $x['objecttype'] === 'address'; } ) ), 'object-merger: summary per object type' );
list( $rc, $o ) = $run( 'type=object-merger in=' . escapeshellarg( $pan ) . ' objecttype=address location=any shadow-json' );
$sj = json_decode( substr( $o, (int)strpos( $o, '{' ) ), TRUE );
$ok( isset( $sj['merger-report']['merged'], $sj['merger-report']['summary']['address'] ), 'object-merger: shadow-json carries the report as data' );

// ---- rule-merger: merged rules, a skipped rule with its reason (also in the HTML), the field values
$fw = $repo . '/tests/input/merger/rule-merger-fw.xml';
list( $rc, $o ) = $run( 'type=rule-merger in=' . escapeshellarg( $fw ) . ' out=rm.xml location=vsys1 method=matchFromToSrcDstApp ' . escapeshellarg( 'filter=!(name eq r3)' ) . ' exportcsv=rm.html exportjson=rm.json' );
$j = json_decode( (string)@file_get_contents( $dir . '/rm.json' ), TRUE );
$ok( $rc === 0 && $j['type'] === 'rule-merger' && $j['summary'] === array( 'merged' => 1, 'removed' => 1, 'skipped' => 1 ), 'rule-merger: summary (1 kept, 1 merged into it, 1 not merged)' );
$ok( $j['merged'][0]['rule'] === 'r1' && $j['merged'][0]['removed'][0]['name'] === 'r2' && $j['merged'][0]['after']['service'] === array( 'tcp-81', 'tcp-82' )
    && $j['merged'][0]['before']['service'] === array( 'tcp-81' ) && $j['merged'][0]['location'] === 'vsys1', 'rule-merger: kept rule, merged rule, fields before / after' );
$n = $j['skipped'][0]['notMergedWith'][0] ?? array();
$ok( ( $n['name'] ?? '' ) === 'r3' && strpos( $n['reason'] ?? '', 'not matchin the filter query' ) !== FALSE, 'rule-merger: not merged with r3 - the reason' );
$ok( strpos( (string)file_get_contents( $dir . '/skipped-rm.html' ), 'not matchin the filter query' ) !== FALSE && strpos( (string)file_get_contents( $dir . '/rm.html' ), 'tcp-82' ) !== FALSE,
    'rule-merger: the HTML from the same values (reason row, field values)' );

// ---- merger-possible-report
list( $rc, $o ) = $run( 'type=merger-possible-report in=' . escapeshellarg( $pan ) . ' objecttype=address mergecheck exportjson=pr.json' );
$j = json_decode( (string)@file_get_contents( $dir . '/pr.json' ), TRUE );
$ok( $rc === 0 && $j['type'] === 'merger-possible-report' && isset( $j['summary']['address'] ) && count( $j['findings'] ) > 0 && isset( $j['findings'][0]['copies'] ), 'merger-possible-report: summary and findings' );
$st = array_count_values( array_column( $j['findings'], 'status' ) );
$conf = array_values( array_filter( $j['findings'], function( $f ) { return $f['kind'] === 'same name, different value'; } ) );
$okf = array_values( array_filter( $j['findings'], function( $f ) { return $f['status'] === 'merge-ok'; } ) );
$ok( isset( $st['conflict'], $st['merge-ok'] ) && ( $conf[0]['status'] ?? '' ) === 'conflict' && ( $okf[0]['keep'] ?? '' ) !== '' && is_array( $okf[0]['blocked'] ?? null ),
    'merger-possible-report: status per finding (conflict, merge-ok, …), the kept copy, the blocked copies with the reason' );
list( $rc, $o ) = $run( 'type=merger-possible-report in=' . escapeshellarg( $pan ) . ' objecttype=address mergecheck exportcsv=pr.html' );
$ok( strpos( (string)@file_get_contents( $dir . '/pr.html' ), '<th>merge</th>' ) !== FALSE && strpos( (string)@file_get_contents( $dir . '/pr.html' ), '<td>conflict</td>' ) !== FALSE,
    'merger-possible-report: the HTML shows the same status' );

// ---- copies with the same name and value in sibling device groups (do not see each other)
$sib = $repo . '/tests/input/merger/siblings-panorama.xml';
$om = function( $opts ) use ( $run, $sib, $dir ) {
    @unlink( $dir . '/sib.json' );
    $run( 'type=object-merger in=' . escapeshellarg( $sib ) . ' out=sib.xml objecttype=address location=any exportjson=sib.json ' . $opts );
    return json_decode( (string)@file_get_contents( $dir . '/sib.json' ), TRUE );
};
$j = $om( '' );
$ok( count( $j['merged'] ) === 0 && strpos( $j['skipped'][0]['reason'][0] ?? '', "common parent 'shared': needs allowMergingWithUpperLevel" ) !== FALSE && ( $j['skipped'][0]['key'] ?? '' ) === 'name: web01',
    'object-merger: sibling copies without allowMergingWithUpperLevel - not merged, with the reason (before: nothing said)' );
$j = $om( 'allowmergingwithupperlevel DupAlgorithm=Identical' );
$ok( count( $j['merged'] ) === 0 && strpos( $j['skipped'][0]['reason'][0] ?? '', "DupAlgorithm 'identical' does not create the object in the common parent 'shared'" ) !== FALSE,
    'object-merger: sibling copies with DupAlgorithm Identical - not merged, with the reason' );
$j = $om( 'allowmergingwithupperlevel' );
$ok( ( $j['merged'][0]['kept']['location'] ?? '' ) === 'shared' && count( $j['merged'][0]['removed'] ?? array() ) === 2 && count( $j['skipped'] ) === 0,
    'object-merger: sibling copies with allowMergingWithUpperLevel - created in the common parent, both removed' );
$run( 'type=merger-possible-report in=' . escapeshellarg( $sib ) . ' objecttype=address mergecheck exportjson=sibpr.json' );
$j = json_decode( (string)@file_get_contents( $dir . '/sibpr.json' ), TRUE );
$f = $j['findings'][0] ?? array();
$ok( ( $f['status'] ?? '' ) === 'merge-into-parent' && ( $f['parent'] ?? '' ) === 'shared' && ( $f['intoParent'] ?? null ) === array( 'DG-B:web01' ) && ( $j['summary']['address']['merge-into-parent'] ?? 0 ) === 1,
    'merger-possible-report: sibling copies - status merge-into-parent with the common parent (before: not-checked)' );

// ---- MergeSafety as data (the Explain of the config viewer): the check that refused a merge, with the resolution
// of the name level by level before / after and the simulated changes
$sh = $repo . '/tests/input/merger/safety-shadowed-panorama.xml';
$run( 'type=object-merger in=' . escapeshellarg( $sh ) . ' out=sh.xml objecttype=address location=DG-P ' . escapeshellarg( 'pickFilter=(name eq web2)' ) . ' exportjson=sh.json' );
$j = json_decode( (string)@file_get_contents( $dir . '/sh.json' ), TRUE );
$d = $j['skipped'][0]['safety'][0] ?? array();
$ok( ( $d['copy'] ?? '' ) === 'DG-P:web' && ( $d['firewalls'] ?? '' ) === 'DG-C' && ( $d['usedBy']['kind'] ?? '' ) === 'group' && ( $d['usedBy']['name'] ?? '' ) === 'G'
    && ( $d['before']['content'] ?? null ) === array( '10.9.9.9' ) && ( $d['after']['content'] ?? null ) === array( '10.1.1.1' ),
    'MergeSafety detail: firewalls, user of the name, content before / after' );
$lv = $d['before']['resolution'][0]['levels'] ?? array();
$ok( array_column( $lv, 'location' ) === array( 'DG-C', 'DG-P', 'shared' ) && array_column( $lv, 'state' ) === array( 'found', 'found', 'none' )
    && ( $d['before']['resolution'][0]['result']['location'] ?? '' ) === 'DG-C' && ( $d['after']['resolution'][0]['result']['location'] ?? '' ) === 'DG-P',
    'MergeSafety detail: resolution level by level - before the copy of DG-C shadows DG-P, after the kept object of DG-P' );
$ok( ( $d['changes']['removed'] ?? null ) === array( 'DG-P:web' ) && ( $d['changes']['memberRenamed'][0] ?? null ) === array( 'group' => 'DG-P:G', 'from' => 'web', 'to' => 'web2' ),
    'MergeSafety detail: the simulated changes (removed, member renamed)' );
$lp = $repo . '/tests/input/merger/safety-group-loop-panorama.xml';
$run( 'type=addressgroup-merger in=' . escapeshellarg( $lp ) . ' out=lp.xml location=DG-P ' . escapeshellarg( 'pickFilter=(name eq G-B)' ) . ' dupalgorithm=sameIP4mapping exportjson=lp.json' );
$j = json_decode( (string)@file_get_contents( $dir . '/lp.json' ), TRUE );
$d = $j['skipped'][0]['safety'][0] ?? array();
$mb = $d['after']['resolution'][0]['result']['members'][0] ?? array();
$ok( strpos( $j['skipped'][0]['reason'][0] ?? '', 'after []' ) !== FALSE && ( $d['after']['content'] ?? null ) === array() && ( $mb['renamedTo'] ?? '' ) === 'G-B' && !empty( $mb['loop'] ),
    'MergeSafety detail: "after []" of a group that would contain itself - the member marked as loop' );
$run( 'type=merger-possible-report in=' . escapeshellarg( $sh ) . ' objecttype=address mergecheck exportjson=shpr.json' );
$j = json_decode( (string)@file_get_contents( $dir . '/shpr.json' ), TRUE );
$bl = array();
foreach( $j['findings'] ?? array() as $f )
    foreach( $f['blocked'] ?? array() as $b )
        $bl[] = $b;
$ok( count( $bl ) > 0 && isset( $bl[0]['detail']['before']['resolution'], $bl[0]['detail']['after']['content'] ), 'merger-possible-report: a blocked copy carries the MergeSafety detail' );

// ---- merger-possible-report: the common parent has the name as an object of the other kind (address group in the
// device groups, address in shared) - a conflict, not a fatal error (before: Address::isDynamic())
$kd = $repo . '/tests/input/merger/parent-other-kind-panorama.xml';
list( $rc, $o ) = $run( 'type=merger-possible-report in=' . escapeshellarg( $kd ) . ' objecttype=addressgroup,address mergecheck exportjson=kd.json' );
$j = json_decode( (string)@file_get_contents( $dir . '/kd.json' ), TRUE );
$g = array_values( array_filter( $j['findings'] ?? array(), function( $f ) { return $f['type'] === 'addressgroup'; } ) )[0] ?? array();
$ok( $rc === 0 && strpos( $o, 'Fatal' ) === FALSE && ( $g['status'] ?? '' ) === 'would-change-policy' && strpos( $g['blocked'][0]['reason'] ?? '', "has 'SRV' as address" ) !== FALSE,
    'merger-possible-report: name in the common parent as another object kind - blocked with the reason, no fatal error' );

// SCM: the common parent of the folders of the copies - found by identity of the folders. (Comparing two folders by
// value ended in the PHP fatal error "Nesting level too deep", which can not be caught: checked in a process of its own.)
$code = 'require ' . var_export( $repo . '/lib/pan_php_framework.php', TRUE ) . '; require_once ' . var_export( $repo . '/utils/lib/UTIL.php', TRUE ) . ';'
    . '$d = new DOMDocument(); $d->load( ' . var_export( $repo . '/tests/input/SCM-import.xml', TRUE ) . ' ); $pan = new BuckbeakConf(); $pan->load_from_domxml( $d );'
    . '$locs = array(); foreach( array( "getContainers", "getDeviceClouds", "getDeviceOnPrems", "getSnippets" ) as $m ) foreach( $pan->$m() as $o ) $locs[$o->name()] = $o;'
    . '$rc = new ReflectionClass( "MERGERPOSSIBLEREPORT" ); $r = $rc->newInstanceWithoutConstructor(); $m = $rc->getMethod( "commonParent" ); $m->setAccessible( TRUE );'
    . '$n = 0; foreach( $locs as $a ) foreach( $locs as $b ) { $m->invoke( $r, array( $a, $b ) ); $n++; }'
    . '$name = function( $p ) { return $p === null ? null : $p->name(); };'
    . 'print json_encode( array( $n, $name( $m->invoke( $r, array( $locs["DE-Berlin Office"], $locs["FR Datacenter"] ) ) ),'
    . ' $name( $m->invoke( $r, array( $locs["Perimeter-FWs"], $locs["Service Connections"], $locs["Perimeter-FWs"] ) ) ),'
    . ' $name( $m->invoke( $r, array( $locs["DE-Berlin Office"], $locs["DE-Berlin Office"] ) ) ),'
    . ' $name( $m->invoke( $r, array( $locs["Panorama-Shared"], $locs["Paris Datacenter"] ) ) ) ) );';
$o = array(); $rc = 0;
exec( escapeshellarg( PHP_BINARY ) . ' -r ' . escapeshellarg( $code ) . ' 2>&1', $o, $rc );
$ok( $rc === 0 && json_decode( (string)end( $o ), TRUE ) === array( 529, 'ngfw-shared', 'All', 'DE-Berlin Office', null ),
    'merger-possible-report on SCM: common parent of every pair of folders / devices / snippets - no "Nesting level too deep"; two snippets have none' );

// ---- merger-possible-report on SCM: copies in two snippets (no common parent) - checked whether one copy in 'All'
// (Global) would do: a suggestion only (suggest-into-all), never done; a group whose member is not in 'All': not
// possible, with the reason. Also: a snippet copy of a name that is in 'All' as well is loaded (before: dropped on import)
$sx = function() use ( $dir ) {
    $exp = $dir . '/scmexp/1234567890/20261215-030000';
    $j = function( $p, $d ) { @mkdir( dirname( $p ), 0700, TRUE ); file_put_contents( $p, json_encode( $d ) ); };
    $j( $exp . '/manifest.json', array( 'tsg_id' => '1234567890', 'areas' => array( 'config' ) ) );
    $j( $exp . '/config/01_folders.json', array( 'data' => array(
        array( 'id' => 'f1', 'name' => 'All', 'parent' => '', 'type' => 'container' ),
        array( 'id' => 'f2', 'name' => 'Prisma Access', 'parent' => 'All', 'type' => 'container' ),
        array( 'id' => 'f3', 'name' => 'Mobile Users', 'parent' => 'Prisma Access', 'type' => 'container', 'snippets' => array( 'S1' ) ) ) ) );
    $j( $exp . '/config/02_snippets.json', array( 'data' => array( array( 'id' => 's1', 'name' => 'S1' ), array( 'id' => 's2', 'name' => 'S2' ) ) ) );
    $j( $exp . '/config/03_devices.json', array( 'data' => array() ) );
    $a = function( $id, $name, $v ) { return array( 'id' => $id, 'name' => $name ) + ( strpos( $v, '/' ) !== FALSE ? array( 'ip_netmask' => $v ) : array( 'fqdn' => $v ) ); };
    foreach( array( 'S1' => 'a', 'S2' => 'b' ) as $sn => $p )
    {
        $j( $exp . '/config/snippets/' . $sn . '/20_addresses.json', array( 'container' => $sn, 'data' => array_map( function( $o ) use ( $sn ) { return $o + array( 'snippet' => $sn ); }, array(
            $a( $p . '1', 'dup-same', 'app.example.com' ),
            $a( $p . '2', 'dup-mid', '192.0.2.5/32' ),
            $a( $p . '3', 'dup-conflict', $sn === 'S1' ? '192.0.2.6/32' : '192.0.2.7/32' ),
            $a( $p . '4', 'member-only', '192.0.2.8/32' ),
            $a( $p . '5', 'member-all', '192.0.2.9/32' ) ) ) ) );
        $j( $exp . '/config/snippets/' . $sn . '/21_address-groups.json', array( 'container' => $sn, 'data' => array(
            array( 'id' => $p . 'g1', 'name' => 'grp-local', 'static' => array( 'member-only' ), 'snippet' => $sn ),
            array( 'id' => $p . 'g2', 'name' => 'grp-all', 'static' => array( 'member-all' ), 'snippet' => $sn ) ) ) );
    }
    $j( $exp . '/config/folders/Prisma_Access/20_addresses.json', array( 'container' => 'Prisma Access', 'data' => array( $a( 'p1', 'dup-mid', '198.51.100.1/32' ) + array( 'folder' => 'Prisma Access' ) ) ) );
    $j( $exp . '/config/folders/All/20_addresses.json', array( 'container' => 'All', 'data' => array( $a( 'x1', 'member-all', '192.0.2.9/32' ) + array( 'folder' => 'All' ) ) ) );
};
$sx();
list( $rc1 ) = $run( 'type=scm-export-xml in=' . escapeshellarg( 'scm-export://' . $dir . '/scmexp/1234567890' ) . ' out=scm-snip.xml' );
list( $rc2, $o ) = $run( 'type=merger-possible-report in=scm-snip.xml objecttype=address,addressgroup mergecheck exportjson=scm-snip.json exportCSV=scm-snip.html' );
$j = json_decode( (string)@file_get_contents( $dir . '/scm-snip.json' ), TRUE );
$by = array();
foreach( $j['findings'] ?? array() as $f )
    $by[$f['type'] . ':' . $f['key']] = $f;
$ok( $rc1 === 0 && $rc2 === 0
    && ( $by['address:dup-same']['status'] ?? '' ) === 'suggest-into-all' && ( $by['address:dup-same']['suggestAll'] ?? null ) === array( 'snippet:S1:dup-same', 'snippet:S2:dup-same' )
    && ( $by['addressgroup:grp-all']['status'] ?? '' ) === 'suggest-into-all'
    && ( $by['addressgroup:grp-local']['status'] ?? '' ) === 'not-checked' && ( $by['addressgroup:grp-local']['allBlocks'] ?? null ) === array( "member 'member-only' is not in 'All' (it would have to be there first)" )
    && ( $by['address:dup-conflict']['status'] ?? '' ) === 'conflict'
    && ( $by['address:member-all']['status'] ?? '' ) === 'merge-ok' && count( $by['address:member-all']['copies'] ?? array() ) === 3
    && ( $j['summary']['address']['suggest-into-all'] ?? null ) === 2 && strpos( (string)@file_get_contents( $dir . '/scm-snip.html' ), "suggestion: into 'All'" ) !== FALSE,
    "merger-possible-report on SCM: snippets without a common parent - suggest-into-all (one copy in 'All', not done), a group with a member not in 'All' not possible, conflicts stay; snippet copies of a name in 'All' are loaded" );

exec( 'rm -rf ' . escapeshellarg( $dir ) );
print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
exit( count( $failed ) ? 1 : 0 );
