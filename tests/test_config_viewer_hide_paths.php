<?php
/**
 * config-viewer: server paths in what a user sees (run.log, errors) are hidden - but only a whole path, and never in a
 * result file. Before: with the data folder /data of a container every "/data" became "<data>" - also in out.xml
 * (http://host/data/…, a description), which broke the XML (the tree of the tab could not read it) and the download.
 *
 *   php tests/test_config_viewer_hide_paths.php
 *
 * Synthetic data in a temporary data directory. Exit code 0 = all passed.
 */
$here = dirname( __FILE__ );
if( !extension_loaded( 'pdo_sqlite' ) )
{
    print "SKIPPED: PHP extension pdo_sqlite missing\n";
    exit( 0 );
}
require_once $here . '/../utils/develop/config-viewer/lib/ViewerApp.php';
$failed = array(); $checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode( $expected ) . "\n      got      " . json_encode( $actual );
    else
        print "ok   " . $msg . "\n";
}
$data = sys_get_temp_dir() . '/viewer-hide-' . getmypid() . '/data';
register_shutdown_function( function() use ( $data ) { exec( 'rm -rf ' . escapeshellarg( dirname( $data ) ) ); } );
@mkdir( $data, 0700, TRUE );
$app = new ViewerApp( $data );
$dd = $app->dataDir;
$hide = new ReflectionMethod( 'ViewerApp', 'hidePaths' );
$h = function( $t ) use ( $hide, $app ) { return $hide->invoke( $app, $t ); };
$pid = str_repeat( 'a', 32 );
eq( array( $h( 'in=' . $dd . '/projects/' . $pid . '/' . $pid . '.xml failed' ), $h( 'folder ' . $dd ), $h( 'file "' . $dd . '/x.log"' ) ),
    array( 'in=<config> failed', 'folder <data>', 'file "<data>/x.log"' ), 'a whole path of the data folder is hidden' );
eq( array( $h( 'http://host' . $dd . '/list.txt' ), $h( 'x' . $dd . '/y' ), $h( $dd . '-other/y' ), $h( '<url>https://example.com' . $dd . '</url>' ) ),
    array( 'http://host' . $dd . '/list.txt', 'x' . $dd . '/y', $dd . '-other/y', '<url>https://example.com' . $dd . '</url>' ),
    'the same letters inside a URL, a word or another path stay' );

// a result file of a run: as it is (XML, HTML, JSON, CSV); a log: paths hidden
$app->userCreate( 'alice', 'alice-secret-1' );
$alice = $app->userByName( 'alice' );
$p = $app->projectCreate( $alice, 'p' );
$jid = str_repeat( 'b', 32 );
$db = new PDO( 'sqlite:' . $data . '/viewer.sqlite' );
$db->prepare( "INSERT INTO jobs (jid, project_id, config_id, user_id, type, args, state, created, finished) VALUES (?, (SELECT id FROM projects WHERE pid = ?), 0, ?, 'playbook', '[]', 'done', 1, 2)" )
    ->execute( array( $jid, $p['pid'], $alice['id'] ) );
$jdir = $data . '/projects/' . $p['pid'] . '/jobs/' . $jid;
@mkdir( $jdir, 0700, TRUE );
$xml = '<config><shared><external-list><entry name="e"><type><ip><url>http://host' . $dd . '/list.txt</url></ip></type></entry></external-list>'
    . '<address><entry name="a"><description>' . $dd . ' in a description</description></entry></address></shared></config>';
file_put_contents( $jdir . '/out.xml', $xml );
file_put_contents( $jdir . '/run.log', 'in=' . $dd . '/projects/' . $p['pid'] . "/x.xml\n" );
$out = $app->jobFile( $alice, $p['pid'], $jid, 'out.xml' )['content'];
$doc = new DOMDocument();
eq( array( $out === $xml, @$doc->loadXML( $out ) ), array( TRUE, TRUE ), 'out.xml of a run: as it is - still XML' );
eq( $app->jobFile( $alice, $p['pid'], $jid, 'run.log' )['content'], 'in=<data>/projects/' . $p['pid'] . "/x.xml\n", 'run.log: the path of the data folder hidden' );

print "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    print "FAIL " . $f . "\n";
exit( count( $failed ) ? 1 : 0 );
