<?php
/**
 * Tests of the config viewer (utils/develop/config-viewer): login, separation between users, project
 * permissions (read / write / owner), CSRF, input checks, load-once worker, change in memory, save, autosave recovery,
 * service stop.
 *
 *   cd tests && php test_config_viewer.php
 *
 * Starts the PHP built-in web server on a free local port with a temporary data directory. Needs the PHP
 * extensions pdo_sqlite, pcntl, posix. Exit code 0 = all passed.
 */
$here = dirname(__FILE__);
$viewer = realpath( $here . '/../utils/develop/config-viewer' );
$data = sys_get_temp_dir() . '/pan-os-php-test-viewer-' . getmypid();
$input = $here . '/input/panorama-10.0-merger.xml';

foreach( array( 'pdo_sqlite', 'pcntl', 'posix' ) as $ext )
    if( !extension_loaded( $ext ) )
    {
        print "SKIPPED: PHP extension " . $ext . " missing\n";
        exit( 0 );
    }

$failed = array();
$checks = 0;
function eq( $actual, $expected, $msg )
{
    global $failed, $checks;
    $checks++;
    if( $actual !== $expected )
        $failed[] = $msg . "\n      expected " . json_encode($expected) . "\n      got      " . json_encode($actual);
}

// ---- plug-ins: the example plug-in and three that must be refused
$plugins = $data . '-plugins';
foreach( array( 'example', 'wrongapi', 'othername', 'badargs', 'mig', 'pg', 'badpage', 'badtable', 'ap', 'badappr', 'sec', 'img', 'badimg', 'badexp', 'mx' ) as $d )
    mkdir( $plugins . '/' . $d, 0700, TRUE );
copy( $viewer . '/examples/plugins/example/plugin.php', $plugins . '/example/plugin.php' );
file_put_contents( $plugins . '/wrongapi/plugin.php', "<?php return array( 'api' => 99, 'name' => 'wrongapi' );" );
file_put_contents( $plugins . '/othername/plugin.php', "<?php return array( 'api' => 1, 'name' => 'stats' );" );
foreach( array( 'badenv' => "'PANOSPHP_VIEWER_DATA' => '/tmp'", 'badenv2' => "'PANOSPHP_X' => '../../etc'" ) as $d => $e )
{
    mkdir( $plugins . '/' . $d );
    file_put_contents( $plugins . '/' . $d . '/plugin.php', "<?php return array( 'api' => 1, 'name' => '" . $d . "', 'runs' => array( 'r' => array( 'tool' => 'address', 'env' => array( " . $e . " ),
        'args' => function( \$run ) { return array(); } ) ) );" );
}
// a run type that can use another pan-os-php image (field of kind "image"); two such fields are refused
file_put_contents( $plugins . '/img/plugin.php', "<?php return array( 'api' => 1, 'name' => 'img', 'runs' => array( 'show' => array( 'tool' => 'address',
    'fields' => array( array( 'name' => 'release', 'kind' => 'image', 'label' => 'Release' ) ),
    // raw data its HTML result may ask for
    'exports' => array( 'spg' => array( 'title' => 'Profile groups', 'type' => 'securityprofilegroup', 'fields' => array( 'TotalUse' ) ), 'defaults' => array( 'type' => 'rule', 'ruletype' => 'defaultsecurity' ) ),
    'args' => function( \$run ) { return array( 'location=shared', 'actions=exportToExcel:addresses-' . ( \$run->image() !== '' ? \$run->image() : 'viewer' ) . '.html' ); } ) ) );" );
file_put_contents( $plugins . '/badimg/plugin.php', "<?php return array( 'api' => 1, 'name' => 'badimg', 'runs' => array( 'r' => array( 'tool' => 'address',
    'fields' => array( array( 'name' => 'a', 'kind' => 'image' ), array( 'name' => 'b', 'kind' => 'image' ) ), 'args' => function( \$run ) { return array(); } ) ) );" );
// an export of a run type names a type and its kind, nothing else gets through (here: a filter hidden in the type)
file_put_contents( $plugins . '/badexp/plugin.php', "<?php return array( 'api' => 1, 'name' => 'badexp', 'runs' => array( 'r' => array( 'tool' => 'address',
    'exports' => array( 'x' => array( 'type' => 'address filter=(name eq a)' ) ), 'args' => function( \$run ) { return array(); } ) ) );" );
file_put_contents( $plugins . '/badargs/plugin.php', "<?php return array( 'api' => 1, 'name' => 'badargs', 'runs' => array(
    'in' => array( 'tool' => 'address', 'args' => function( \$run ) { return array( 'in=/etc/passwd' ); } ),
    'out' => array( 'tool' => 'address', 'args' => function( \$run ) { return array( 'actions=display', 'out=/tmp/x.xml' ); } ) ) );" );
// a run type without a version: its input is a raw project file (a small switch configuration, migrated). The 3rd party
// parsers are not part of pan-os-php: the plug-in brings a parser root - here the stand-in tests/input/migration-stub
$stubFiles = array();
foreach( new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $here . '/input/migration-stub', FilesystemIterator::SKIP_DOTS ) ) as $f )
    $stubFiles[substr( $f->getPathname(), strlen( $here . '/input/migration-stub/' ) )] = file_get_contents( $f->getPathname() );
foreach( $stubFiles as $rel => $content )
{
    @mkdir( dirname( $plugins . '/mig/' . $rel ), 0700, TRUE );
    file_put_contents( $plugins . '/mig/' . $rel, $content );
}
file_put_contents( $plugins . '/mig/plugin.php', "<?php return array( 'api' => 1, 'name' => 'mig',
    'kinds' => array( 'source' => array( 'title' => 'source', 'format' => 'raw', 'max' => 2000,
        'check' => function( \$path ) { if( strpos( file_get_contents( \$path ), 'access-list' ) === FALSE ) return 'no access-list in the file'; } ) ),
    'runs' => array( 'import' => array( 'tool' => 'vendor-migration', 'input' => 'none', 'result' => 'out.xml',
        'fields' => array( array( 'name' => 'vendor', 'kind' => 'select', 'required' => TRUE, 'options' => array( 'ciscoswitch' => 'Cisco switch', 'ciscoisr' => 'Cisco router' ) ),
            array( 'name' => 'kinds', 'kind' => 'multi', 'options' => array( 'address' => 'addresses', 'rule' => 'rules' ) ),
            array( 'name' => 'source', 'kind' => 'file:source', 'required' => TRUE ) ),
        'env' => array( 'PANOSPHP_MIGRATION_PARSERS' => '%PLUGIN%/parser' ),
        'args' => function( \$run ) { return array( 'vendor=' . \$run->choice( 'vendor' ), 'file=' . \$run->file( 'source', 'mig-source' ), 'out=' . \$run->out( 'out.xml' ),
            'shadow-ignoreinvalidaddressobjects', '#kinds=' . implode( '+', \$run->choices( 'kinds' ) ) ); } ) ) );" );

// interface 2: a page with form blocks - defaults from the SCM tab (newest state), check of the plug-in (no overlap)
// a page with a matrix (read only) that reads runs, versions, files and images of the project; a project type without
// roles; form fields "file" (a project file of a kind) and "images" (images of the installation)
file_put_contents( $plugins . '/mx/plugin.php', <<<'MX'
<?php return array( 'api' => 2, 'name' => 'mx', 'title' => 'Matrix',
    'projectTypes' => array( 'check' => array( 'title' => 'Check without devices', 'roles' => array() ) ),
    'pages' => array( 'overview' => array( 'title' => 'Overview', 'blocks' => array(
        array( 'name' => 'settings', 'kind' => 'form', 'title' => 'Settings', 'presets' => TRUE, 'fields' => array(
            array( 'name' => 'playbook', 'type' => 'file', 'kind' => 'playbook', 'label' => 'Playbook', 'required' => TRUE ),
            array( 'name' => 'then', 'type' => 'file', 'kind' => 'playbook', 'label' => 'Then' ),
            array( 'name' => 'bp', 'type' => 'file', 'kind' => 'bp', 'label' => 'BP JSON' ),
            array( 'name' => 'images', 'type' => 'images', 'label' => 'Images', 'required' => TRUE ) ) ),
        array( 'name' => 'pick', 'kind' => 'form', 'title' => 'Options of the page', 'fields' => array(
            array( 'name' => 'model', 'type' => 'select', 'label' => 'Model', 'options' => function( ViewerPluginPage $page ) {
                $o = array( 'pa-1' => 'PA-1', 'v' . count( $page->versions() ) => 'as many as versions' );
                if( ( $page->values( 'pick' )['model'] ?? '' ) === 'pa-1' )
                    $o['pa-2'] = 'PA-2';
                return $o;
            } ) ) ),
        array( 'name' => 'pickbad', 'kind' => 'form', 'title' => 'Options not valid', 'fields' => array(
            array( 'name' => 'broken', 'type' => 'select', 'label' => 'Broken', 'options' => function( ViewerPluginPage $page ) { return array( 'Not Valid' => 'x' ); } ) ) ),
        array( 'name' => 'over', 'kind' => 'matrix', 'title' => 'Overview', 'cells' => function( ViewerPluginPage $page ) {
            return array( 'columns' => array( array( 'key' => 'a' ), array( 'key' => 'res' ) ),
                'rows' => array( array( 'key' => 'r1', 'details' => array( array( 'title' => 'a', 'state' => 'bad', 'text' => "x\ny", 'lines' => array_merge( range( 1, 101 ), array( array( 'no' ) ) ) ), 'no' ) ) ),
                'cells' => array( 'r1' => array( 'a' => array( 'state' => 'ok', 'text' => 'done', 'short' => '' ), 'res' => array( 'state' => 'warn', 'text' => 'differs' ) ) ),
                'overview' => array( 'result' => 'res', 'rows' => 'file', 'labels' => array( 'warn' => 'differs', 'other' => 'x' ) ),
                'report' => array( 'title' => 'Check <i>', 'release' => '9.9', 'facts' => array( 'Playbook' => 'a.json', 'none' => '', 'bad' => array() ),
                    'sections' => array( array( 'title' => 'Changes', 'columns' => array( 'x', 'y' ), 'rows' => array( array( 'state' => 'warn', 'cells' => array( '<script>alert(1)</script>' ) ) ) ), array( 'title' => 'empty', 'rows' => array() ) ) ) );
        } ),
        array( 'name' => 'grid', 'kind' => 'matrix', 'title' => 'Runs', 'cells' => function( ViewerPluginPage $page ) {
            $s = $page->values( 'settings' );
            $out = array( 'columns' => array(), 'rows' => array(), 'cells' => array() );
            foreach( (array)( $s['images'] ?? array() ) as $i )
                $out['columns'][] = array( 'key' => $i, 'label' => $i === '@viewer' ? 'viewer' : $i );
            foreach( $page->versions() as $v )
                if( $v['from_run'] === null )
                    $out['rows'][] = array( 'key' => $v['cid'], 'label' => $v['name'], 'sub' => $v['note'] );
            foreach( array_reverse( $page->runs() ) as $r )
                if( $r['type'] === 'playbook' && $r['playbook'] === ( $s['playbook'] ?? null ) && $r['then'] === ( $s['then'] ?? null ) && $r['bp'] === ( $s['bp'] ?? null ) )
                    $out['cells'][$r['cid']][$r['image'] ?? '@viewer'] = array( 'state' => $r['state'] === 'done' ? 'ok' : ( $r['state'] === 'failed' ? 'fail' : 'running' ),
                        'text' => $r['state'], 'run' => $r['jid'], 'files' => array( 'run.log', '../x', 'json/debugAPI_string.json' ) );
            $out['cells']['injected'] = array( 'x' => array( 'state' => 'ok', 'run' => str_repeat( 'f', 32 ) ) );
            // a cell without a run: the run to start (the viewer starts it as from the list of runs); the same as an action
            $missing = array();
            foreach( $out['rows'] as $row )
                foreach( $out['columns'] as $col )
                    if( !isset( $out['cells'][$row['key']][$col['key']] ) )
                    {
                        $run = array( 'type' => 'playbook', 'cid' => $row['key'], 'values' => array( 'playbook' => $s['playbook'], 'then' => $s['then'] ?? null, 'bp' => $s['bp'] ?? null,
                            'image' => $col['key'] === '@viewer' ? '' : $col['key'] ) );
                        $out['cells'][$row['key']][$col['key']] = array( 'state' => 'none', 'action' => array( 'label' => 'start', 'run' => $run ) );
                        $missing[] = $run;
                    }
            $all = array();
            foreach( $out['rows'] as $row )
                $all[] = array( 'type' => 'stats', 'cid' => $row['key'], 'values' => array() );
            $out['actions'] = array( array( 'name' => 'missing', 'label' => 'Start what is missing', 'runs' => $missing ), array( 'name' => 'stats', 'label' => 'Stats of all', 'runs' => $all ),
                array( 'name' => 'bad', 'label' => 'Not allowed', 'runs' => array( array( 'type' => 'import', 'cid' => $out['rows'][0]['key'] ?? null, 'values' => array() ),
                    array( 'type' => '../x', 'values' => array() ) ) ),
                array( 'name' => 'Bad Name', 'runs' => array() ) );
            // deleting runs: the failed ones (ids of other projects and no ids are left out / kept)
            $failed = array();
            foreach( $page->runs() as $r )
                if( $r['state'] === 'failed' )
                    $failed[] = $r['jid'];
            $out['actions'][] = array( 'name' => 'cleanup', 'label' => 'Delete failed runs', 'delete' => array_merge( $failed, array( str_repeat( 'f', 32 ), '../x' ) ) );
            // saving project files: a diff filter (replaced by name), a wrong filter, a kind that is none, a name that is none (left out)
            $out['actions'][] = array( 'name' => 'filters', 'label' => 'Save diff filters', 'files' => array(
                array( 'kind' => 'difffilter', 'name' => 'accepted-alpha.json', 'json' => array( 'added' => array( "/config/shared/address/entry[@name='*']" ) ) ),
                array( 'kind' => 'difffilter', 'name' => 'wrong.json', 'json' => array( 'nope' => array() ) ),
                array( 'kind' => 'secrets', 'name' => 'x.json', 'json' => array() ),
                array( 'kind' => 'difffilter', 'name' => '../evil.json', 'json' => array() ) ) );
            $out['actions'][] = array( 'name' => 'nofilter', 'label' => 'Remove the diff filter', 'files' => array( array( 'kind' => 'difffilter', 'name' => 'accepted-alpha.json', 'json' => null ) ) );
            $out['note'] = 'a note of the plug-in';
            return $out;
        } ),
        // the compares: diff runs (what they compared, PASS / FAIL), stats compare and not 100 % of runs, the ids of the images;
        // times and a link to "Compare stats" in cells
        // the failed steps of playbook runs with continue-on-error (runs(): failed_steps)
        array( 'name' => 'steps', 'kind' => 'matrix', 'title' => 'Failed steps', 'cells' => function( ViewerPluginPage $page ) {
            $out = array( 'columns' => array( array( 'key' => 'x' ) ), 'rows' => array(), 'cells' => array() );
            foreach( $page->runs() as $r )
                if( ( $r['failed_steps'] ?? null ) !== null )
                    $out['rows'][] = array( 'key' => $r['jid'], 'label' => 'playbook', 'sub' => json_encode( $r['failed_steps'] ) );
            return $out;
        } ),
        array( 'name' => 'cmp', 'kind' => 'matrix', 'title' => 'Compares', 'cells' => function( ViewerPluginPage $page ) {
            $out = array( 'columns' => array( array( 'key' => 'x' ) ), 'rows' => array(), 'cells' => array() );
            foreach( $page->runs() as $r )
            {
                if( $r['type'] !== 'diff' || $r['state'] !== 'done' )
                    continue;
                $out['rows'][] = array( 'key' => $r['jid'], 'label' => 'diff', 'at' => $r['finished'], 'sub' => json_encode( array( $r['run1'], $r['run2'], $r['other'] !== null, $r['diff'] ) ) );
                $sc = $r['run1'] !== null ? $page->statsCompare( $r['run1'], $r['run2'] ) : null;
                $nf = $r['run1'] !== null ? $page->notFull( $r['run1'] ) : null;
                $out['cells'][$r['jid']]['x'] = array( 'state' => 'ok', 'run' => $r['jid'], 'at' => $r['finished'], 'compare' => $r['run1'] !== null ? array( $r['run1'], $r['run2'] ) : null,
                    'text' => json_encode( array( $sc === null ? null : array( is_bool( $sc['equal'] ), is_int( $sc['changed'] ) ), is_array( $nf ),
                        $page->statsCompare( (string)$r['run1'], str_repeat( 'f', 32 ) ), $page->notFull( str_repeat( 'f', 32 ) ), $page->notFull( $r['jid'] ),
                        ( $de = $page->diffEntries( $r['jid'] ) ) === null ? null : array( $de['final'], $de['count'] === count( $de['entries'] ), $de['truncated'],
                            count( $de['entries'] ) === 0 || ( is_string( $de['entries'][0]['xpath'] ) && is_array( $de['entries'][0]['lines'] ) ) ),
                        $r['run1'] !== null ? $page->diffEntries( (string)$r['run1'] ) : 'no run1', $page->diffEntries( str_repeat( 'f', 32 ) ) ) ) );
            }
            $out['rows'][] = array( 'key' => 'ids', 'label' => json_encode( $page->imageIds() ), 'sub' => 'viewer ' . $page->viewerRelease(), 'at' => 'yesterday' );
            $out['cells']['ids']['x'] = array( 'state' => 'ok', 'compare' => array( str_repeat( 'f', 32 ), str_repeat( 'e', 32 ) ), 'at' => -5 );
            return $out;
        } ),
        array( 'name' => 'figs', 'kind' => 'matrix', 'title' => 'Figures', 'cells' => function( ViewerPluginPage $page ) {
            $out = array( 'columns' => array( array( 'key' => 'x' ) ), 'rows' => array(), 'cells' => array() );
            foreach( $page->runs() as $r )
                if( !empty( $r['has_stats'] ) && $r['state'] === 'done' )
                {
                    $st = $page->stats( $r['jid'] );
                    $first = is_array( $st ) ? reset( $st ) : null;
                    $out['rows'][] = array( 'key' => $r['jid'], 'label' => 'stats', 'sub' => json_encode( array( is_array( $st ) && count( $st ) > 0, is_array( $first ),
                        is_array( $first ) && count( array_filter( array_keys( $first ), function( $k ) { return strpos( $k, ' / ' ) !== FALSE; } ) ) > 0,
                        $page->stats( str_repeat( 'f', 32 ) ) ) ) );
                }
            return $out;
        } ),
        array( 'name' => 'broken', 'kind' => 'matrix', 'title' => 'Broken', 'cells' => function( ViewerPluginPage $page ) { throw new Exception( 'plug-in failure' ); } ) ) ) ) );
MX
);
file_put_contents( $plugins . '/pg/plugin.php', "<?php return array( 'api' => 2, 'name' => 'pg', 'title' => 'Pages',
    // run types without a version and without a result configuration: they read the project - the export of the newest
    // import of a role, a result file of the newest run of another run type of the plug-in
    'runs' => array(
        'cmp' => array( 'title' => 'Compare A with B', 'tool' => 'scm-compare', 'input' => 'none',
            'args' => function( \$run ) { return array( 'left=' . \$run->roleExport( 'source' ), 'right=' . \$run->roleExport( 'target' ), 'out=' . \$run->out( 'compare' ) ); } ),
        'next' => array( 'title' => 'Next step', 'tool' => 'scm-compare', 'input' => 'none',
            'args' => function( \$run ) { return array( 'left=' . \$run->roleExport( 'source' ), 'right=' . \$run->roleExport( 'target' ),
                'name-map=' . \$run->result( 'cmp', 'compare/diff.json' ), 'out=' . \$run->out( 'compare' ) ); } ),
        'badres' => array( 'tool' => 'scm-compare', 'input' => 'none', 'args' => function( \$run ) { return array( 'name-map=' . \$run->result( 'cmp', '../diff.json' ) ); } ),
        'badrun' => array( 'tool' => 'scm-compare', 'input' => 'none', 'args' => function( \$run ) { return array( 'name-map=' . \$run->result( 'nosuch', 'diff.json' ) ); } ),
        // runs that reach the tenant of a role with the key of the person, for what was approved in the review block rv:
        // 'dry' reads, 'send' writes (only after a dry of the same approval, once per result)
        'dry' => array( 'title' => 'Dry', 'tool' => 'scm-compare', 'input' => 'none', 'tenant' => array( 'role' => 'target', 'write' => FALSE ), 'approval' => 'mig/rv',
            'args' => function( \$run ) { return array( 'left=' . \$run->roleExport( 'source' ), 'right=' . \$run->roleExport( 'target' ), 'name-map=' . \$run->approved(),
                'ignore-fields=' . basename( \$run->approvedResult( 'compare/diff.json' ) ), 'out=' . \$run->out( 'compare' ) ); } ),
        'send' => array( 'title' => 'Send', 'tool' => 'scm-compare', 'input' => 'none', 'tenant' => array( 'role' => 'target', 'write' => TRUE ), 'approval' => 'mig/rv',
            'needs' => array( 'run' => 'dry', 'max_age' => 600 ), 'once' => TRUE,
            'args' => function( \$run ) { return array( 'left=' . \$run->roleExport( 'source' ), 'right=' . \$run->roleExport( 'target' ), 'out=' . \$run->out( 'compare' ) ); } ),
        // 'fin' finishes what 'send' did (follows): writes without an approval of its own, reads a result of the send run - also of one that failed
        'fin' => array( 'title' => 'Fin', 'tool' => 'scm-compare', 'input' => 'none', 'tenant' => array( 'role' => 'target', 'write' => TRUE ), 'follows' => 'send',
            'args' => function( \$run ) { return array( 'left=' . \$run->roleExport( 'source' ), 'right=' . \$run->roleExport( 'target' ), 'name-map=' . \$run->result( 'send', 'sent/done.json', TRUE ), 'out=' . \$run->out( 'compare' ) ); } ),
        // 'pf' gets a file the viewer builds from the page mig of the project (pageFile); 'pfnone': the page gives nothing
        'pf' => array( 'title' => 'Pf', 'tool' => 'scm-compare', 'input' => 'none',
            'args' => function( \$run ) { return array( 'left=' . \$run->roleExport( 'source' ), 'right=' . \$run->roleExport( 'target' ),
                'name-map=' . \$run->pageFile( 'mig', function( ViewerPluginPage \$page ) { return array( 'schema' => 'test-page-file', 'runs' => count( \$page->runs() ) > 0, 'role' => \$page->role( 'target' )['name'] ?? null ); } ),
                'out=' . \$run->out( 'compare' ) ); } ),
        'pfnone' => array( 'title' => 'Pfnone', 'tool' => 'scm-compare', 'input' => 'none',
            'args' => function( \$run ) { return array( 'left=' . \$run->roleExport( 'source' ), 'right=' . \$run->roleExport( 'target' ),
                'ignore-fields=' . var_export( \$run->pageFile( 'mig', function( \$page ) { return null; } ), TRUE ), 'out=' . \$run->out( 'compare' ) ); } ),
        // 'stw' writes into the secret store of the plug-in in the project (its result folder is the store), 'str' reads it
        'stw' => array( 'title' => 'Stw', 'tool' => 'scm-compare', 'input' => 'none', 'store' => 'write',
            'args' => function( \$run ) { return array( 'left=' . \$run->roleExport( 'source' ), 'right=' . \$run->roleExport( 'target' ), 'out=' . \$run->store() . '/cmp' ); } ),
        'str' => array( 'title' => 'Str', 'tool' => 'scm-compare', 'input' => 'none', 'store' => 'read',
            'args' => function( \$run ) { return array( 'left=' . \$run->roleExport( 'source' ), 'right=' . \$run->roleExport( 'target' ), 'name-map=' . \$run->store() . '/cmp/diff.json', 'out=' . \$run->out( 'compare' ) ); } ),
        'pfbad' => array( 'title' => 'Pfbad', 'tool' => 'scm-compare', 'input' => 'none',
            'args' => function( \$run ) { return array( 'name-map=' . \$run->pageFile( 'nosuch', function( \$page ) { return array(); } ) ); } ) ),
    'projectTypes' => array( 'tmig' => array( 'title' => 'Tenant migration', 'roles' => array(
        'source' => array( 'title' => 'Tenant A', 'kind' => 'scm' ), 'target' => array( 'title' => 'Tenant B', 'kind' => 'scm', 'write' => TRUE ) ) ) ),
    'pages' => array( 'mig' => array( 'title' => 'Migration', 'projectTypes' => array( 'tmig' ), 'blocks' => array(
            // a review: the items of the result of the run cmp, each approved or not (the viewer checks and cuts what the plug-in gives)
            array( 'name' => 'rv', 'kind' => 'review', 'title' => 'Review', 'run' => 'cmp', 'file' => 'compare/diff.json',
                'items' => function( \$d, \$page ) { return array(
                    'head' => array( array( 'label' => 'Left', 'value' => 'TSG ' . \$d['left']['tsg_id'], 'sub' => 'B: ' . ( \$page->role( 'target' )['target'] ?? '-' ) ) ),
                    'items' => array(
                        array( 'id' => 'op-1', 'group' => array( 'area one', 'folder x', 'dropped' ), 'title' => 'first', 'badge' => 'update', 'tone' => 'change', 'text' => 'changed: subnets', 'needs' => array( 'op-2' ),
                            'fields' => array( array( 'name' => 'subnets', 'before' => array( '10.1.0.0/24', '10.2.0.0/24' ), 'after' => array( '10.1.0.0/24' ) ),
                                array( 'name' => 'nested', 'hint' => 'left_only', 'before' => null, 'after' => array( 'a' => array( 'b' => TRUE ) ) ),
                                array( 'name' => 'long', 'kept' => TRUE, 'before' => str_repeat( 'x', 9000 ), 'after' => str_repeat( 'x', 9000 ) ) ) ),
                        array( 'id' => 'op-2', 'group' => array( 'area one', 'folder x' ), 'title' => 'second', 'badge' => 'create', 'tone' => 'add', 'values_title' => 'New', 'values' => array( array( 'name' => 'name', 'value' => 'second' ) ) ),
                        array( 'id' => 'op-3', 'group' => array( 'area two' ), 'title' => 'waits', 'locked' => 'op-9 is blocked: secret missing' ),
                        array( 'id' => 'op-4', 'group' => array( 'area two' ), 'title' => 'needs a locked one', 'needs' => array( 'op-3' ) ),
                        array( 'id' => 'op-5', 'group' => array( 'area two' ), 'title' => 'needs one that is not there', 'needs' => array( 'op-77' ), 'tone' => 'purple', 'notes' => array( 'a note' ) ),
                        array( 'id' => 'op-6', 'title' => 'alone' ) ),
                    'excluded' => array( array( 'group' => 'infra / locations', 'badge' => 'create', 'reason' => 'read-only', 'names' => array( 'one', 'two' ) ) ),
                    'sections' => array( array( 'title' => 'Exceptions', 'columns' => array( 'Rule', 'Field' ), 'rows' => array( array( 'built-in', 'spn_name' ) ) ), array( 'title' => 'Warnings', 'lines' => array( 'w1' ) ) ) ); } ),
            array( 'name' => 'tenants', 'kind' => 'form', 'fields' => array( array( 'name' => 'note', 'type' => 'text' ) ),
                'defaults' => function( \$page ) {
                    \$a = \$page->role( 'source' ); \$b = \$page->role( 'target' );
                    return array( 'note' => array( 'value' => '', 'hint' => 'A: ' . ( \$a['target'] ?? '-' ) . ', B: ' . ( \$b['target'] ?? '-' ) . ', write B: ' . ( !empty( \$b['write'] ) ? 'yes' : 'no' )
                        . ', infra of A: ' . json_encode( \$page->scmPa( 'infra', 'shared-infrastructure-settings', 'source' ) )
                        . ', export of A: ' . json_encode( \$page->roleExport( 'source' ) ) ) );
                } ) ) ),
        'settings' => array( 'title' => 'Settings of tenant B', 'text' => 'new values',
        'blocks' => array(
            array( 'name' => 'infra', 'kind' => 'form', 'title' => 'Infrastructure',
                'fields' => array(
                    array( 'name' => 'subnet', 'type' => 'ipv4-cidr', 'label' => 'Infrastructure subnet', 'required' => TRUE ),
                    array( 'name' => 'subnet6', 'type' => 'ipv6-cidr' ),
                    array( 'name' => 'as', 'type' => 'asn', 'label' => 'Infra BGP AS', 'required' => TRUE ),
                    array( 'name' => 'portal', 'type' => 'hostname' ),
                    array( 'name' => 'pools', 'type' => 'list', 'item' => 'ipv4-cidr' ),
                    array( 'name' => 'mode', 'type' => 'select', 'options' => array( 'same' => 'as tenant A', 'new' => 'new' ) ),
                    array( 'name' => 'flag', 'type' => 'bool' ),
                    array( 'name' => 'count', 'type' => 'int', 'min' => 1, 'max' => 10 ) ),
                'defaults' => function( \$page ) {
                    \$s = \$page->scmPa( 'infra', 'shared-infrastructure-settings' );
                    return array( 'subnet' => array( 'value' => null, 'hint' => 'tenant A: ' . ( \$s['infrastructure_subnet'] ?? '-' ) ),
                        'as' => array( 'value' => isset( \$s['infra_bgp_as'] ) ? (int)\$s['infra_bgp_as'] : null, 'hint' => 'tenant A: ' . ( \$s['infra_bgp_as'] ?? '-' ) ),
                        'nosuch' => 1 );
                },
                'check' => function( \$v, \$page ) {
                    foreach( \$v['pools'] ?? array() as \$pool )
                        if( \$pool === \$v['subnet'] )
                            return array( 'pools' => 'a pool must not be the infrastructure subnet' );
                    return array();
                } ),
            array( 'name' => 'notes', 'kind' => 'form', 'fields' => array( array( 'name' => 'text', 'type' => 'text', 'max' => 20 ) ),
                'check' => function( \$v, \$page ) { return \$page->values( 'infra' ) === array() ? array( '' => 'save Infrastructure first' ) : array(); } ),
            array( 'name' => 'pools', 'kind' => 'table', 'title' => 'MU IP pools', 'key' => 'value', 'keep' => TRUE,
                'columns' => array( array( 'name' => 'value', 'type' => 'text', 'label' => 'Location' ), array( 'name' => 'region', 'type' => 'text', 'lines' => TRUE ),
                    array( 'name' => 'pool', 'type' => 'ipv4-cidr', 'edit' => TRUE ), array( 'name' => 'dns', 'type' => 'list', 'item' => 'ipv4', 'edit' => TRUE ),
                    array( 'name' => 'enabled', 'type' => 'bool', 'edit' => TRUE ) ),
                'rows' => function( \$page ) {
                    \$out = array();
                    foreach( (array)\$page->scmPa( 'infra', 'locations' ) as \$l )
                        \$out[] = array( 'value' => \$l['value'], 'region' => \$l['region'], 'pool' => null, 'dns' => array(), 'enabled' => TRUE );
                    return \$out;
                },
                'check' => function( \$rows, \$page ) {
                    \$seen = array(); \$err = array();
                    foreach( \$rows as \$k => \$r )
                    {
                        if( \$r['pool'] !== null && \$r['pool'] === ( \$page->values( 'infra' )['subnet'] ?? null ) )
                            \$err[\$k] = array( 'pool' => 'the infrastructure subnet' );
                        elseif( \$r['pool'] !== null && isset( \$seen[\$r['pool']] ) )
                            \$err[\$k] = array( 'pool' => 'used by ' . \$seen[\$r['pool']] );
                        \$seen[\$r['pool']] = \$k;
                    }
                    return \$err;
                } ),
            array( 'name' => 'sum', 'kind' => 'form', 'fields' => array( array( 'name' => 'ok', 'type' => 'bool' ) ),
                'defaults' => function( \$page ) { return array( 'ok' => array( 'value' => FALSE, 'hint' => count( array_filter( (array)\$page->rows( 'pools' ), function( \$r ) { return \$r['pool'] !== null; } ) ) . ' pools set' ) ); } ) ) ) ) );" );
file_put_contents( $plugins . '/badtable/plugin.php', "<?php return array( 'api' => 2, 'name' => 'badtable', 'pages' => array( 'x' => array( 'blocks' => array(
    array( 'name' => 't', 'kind' => 'table', 'key' => 'a', 'rows' => function( \$p ) { return array(); }, 'columns' => array( array( 'name' => 'a', 'type' => 'text', 'edit' => TRUE ) ) ) ) ) ) );" );
file_put_contents( $plugins . '/badpage/plugin.php', "<?php return array( 'api' => 1, 'name' => 'badpage', 'pages' => array( 'x' => array() ) );" );

// approval: the areas of the plan of the run "plan" (plan.json); the run "apply" needs every area approved
file_put_contents( $plugins . '/ap/plugin.php', "<?php return array( 'api' => 2, 'name' => 'ap', 'title' => 'Approvals',
    'runs' => array(
        'plan' => array( 'title' => 'Make the plan', 'tool' => 'address', 'args' => function( \$run ) { return array( 'actions=display' ); } ),
        'apply' => array( 'title' => 'Apply the plan', 'tool' => 'address', 'approval' => 'review/plan',
            'args' => function( \$run ) { return array( 'actions=display', 'shadow-bpjsonfile=' . \$run->approved() ); } ) ),
    'pages' => array( 'review' => array( 'title' => 'Review', 'blocks' => array(
        array( 'name' => 'plan', 'kind' => 'approval', 'title' => 'Plan', 'run' => 'plan', 'file' => 'plan.json',
            'areas' => function( \$plan, \$page ) {
                \$out = array();
                foreach( (array)( \$plan['areas'] ?? array() ) as \$a )
                    \$out[] = array( 'id' => \$a['id'], 'title' => \$a['title'], 'summary' => 'create ' . \$a['n'], 'count' => \$a['n'] );
                return \$out;
            } ) ) ) ) );" );
file_put_contents( $plugins . '/badappr/plugin.php', "<?php return array( 'api' => 2, 'name' => 'badappr',
    'runs' => array( 'r' => array( 'tool' => 'address', 'approval' => 'p/f', 'args' => function( \$run ) { return array(); } ) ),
    'pages' => array( 'p' => array( 'blocks' => array( array( 'name' => 'f', 'kind' => 'form', 'fields' => array( array( 'name' => 'x', 'type' => 'text' ) ) ) ) ) ) );" );

// sensitive: a field 'secret' (file only for this run, removed when it ends)
file_put_contents( $plugins . '/sec/plugin.php', "<?php return array( 'api' => 2, 'name' => 'sec', 'title' => 'Sensitive',
    'runs' => array( 'use' => array( 'title' => 'Use the PSK list', 'tool' => 'address',
        'fields' => array( array( 'name' => 'psk', 'kind' => 'secret', 'label' => 'PSK list', 'required' => TRUE ) ),
        'args' => function( \$run ) { return array( 'actions=display', 'x-psk=' . \$run->secret( 'psk' ) ); } ) ) );" );

// an encrypted plug-in package (licensed feature "test-pack"): its run uses the migration base and a vendor parser from the package
require_once $here . '/../lib/misc-classes/PluginLicense.php';
require_once $here . '/../lib/misc-classes/PluginPackage.php';
require_once $here . '/../lib/misc-classes/SupportFile.php';
require_once $here . '/plugin_license_helper.php';
$licKeys = testLicenceKeys();
$pkFiles = array( 'plugin.php' => "<?php return array( 'api' => 1, 'name' => 'pack', 'title' => 'Packed', 'version' => '1.0', 'feature' => 'test-pack',
    'kinds' => array( 'cfg' => array( 'title' => 'router configuration', 'format' => 'raw' ) ),
    'runs' => array( 'import' => array( 'title' => 'Packed import', 'tool' => 'vendor-migration', 'input' => 'none', 'result' => 'out.xml',
        'env' => array( 'PANOSPHP_MIGRATION_PARSERS' => '%PLUGIN%/parser' ),
        'fields' => array( array( 'name' => 'source', 'kind' => 'file:cfg', 'required' => TRUE ) ),
        'args' => function( \$run ) { return array( 'vendor=ciscoisr', 'file=' . \$run->file( 'source', 'pack-cfg' ), 'out=' . \$run->out( 'out.xml' ) ); } ) ) );" );
$pkFiles += $stubFiles;
$pkRel = testPack( $plugins, 'pack', '1.0', 'test-pack', $pkFiles );

// ---- users, server
$env = array( 'PANOSPHP_RELEASE' => 'beta', 'PANOSPHP_VIEWER_DATA' => $data, 'PATH' => getenv('PATH'), 'PANOSPHP_VIEWER_AUTOSAVE_MIN' => '1', 'PANOSPHP_VIEWER_PLUGINS' => $plugins,
    // further images a run may name (web part: the names; this test runs without containers)
    'PANOSPHP_VIEWER_CONTAINER_IMAGES' => 'beta=example.test/pan-os-php:beta,main=example.test/pan-os-php:latest',
    'PANOSPHP_LICENSE_TEST_KEYS' => testTrustedJson( $licKeys ) );
// the support key of the test: support files of the runs are encrypted for it (SupportFile)
$supportKey = SupportFile::keygen( 'test-support' );
$env['PANOSPHP_SUPPORT_TEST_KEYS'] = json_encode( array( 'keys' => array( $supportKey['public'] ) ) );
// the command line makes users only until there is an administrator: alice (admin) last
foreach( array( 'bob' => 'bob-secret-12', 'carol' => 'carol-secret-3', 'alice' => 'alice-secret-1 admin' ) as $name => $spec )
{
    $parts = explode( ' ', $spec );
    $p = proc_open( array( PHP_BINARY, $viewer . '/bin/user.php', 'add', $name, $parts[1] ?? '' ), array( 1 => array( 'pipe', 'w' ), 2 => array( 'pipe', 'w' ) ), $pipes, null,
        $env + array( 'VIEWER_PASSWORD' => $parts[0] ) );
    stream_get_contents( $pipes[1] );
    proc_close( $p );
}
$null = array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', '/dev/null', 'w' ), 2 => array( 'file', '/dev/null', 'w' ) );
$service = proc_open( array( PHP_BINARY, $viewer . '/bin/service.php' ), $null, $pipes, $viewer, $env );
for( $i = 0; $i < 50 && !file_exists( $data . '/service.sock' ); $i++ )
    usleep( 100000 );
$jobs = proc_open( array( PHP_BINARY, $viewer . '/bin/jobs.php' ), $null, $pipes, $viewer, $env + array( 'PANOSPHP_VIEWER_JOBS' => '1' ) );
$sock = stream_socket_server( 'tcp://127.0.0.1:0' );
$port = (int)substr( strrchr( stream_socket_get_name( $sock, FALSE ), ':' ), 1 );
fclose( $sock );
$server = proc_open( array( PHP_BINARY, '-d', 'upload_max_filesize=200M', '-d', 'post_max_size=210M', '-S', '127.0.0.1:' . $port, '-t', $viewer ), array( 0 => array( 'file', '/dev/null', 'r' ), 1 => array( 'file', '/dev/null', 'w' ),
    2 => array( 'file', '/dev/null', 'w' ) ), $pipes, $viewer, $env + array( 'PHP_CLI_SERVER_WORKERS' => '4' ) );
$base = 'http://127.0.0.1:' . $port . '/';
for( $i = 0; $i < 50 && @file_get_contents( $base . 'index.html' ) === FALSE; $i++ )
    usleep( 100000 );

function cleanup()
{
    global $server, $data;
    foreach( glob( $data . '/projects/*/work/*.pid' ) ?: array() as $f )
        @posix_kill( (int)file_get_contents( $f ), SIGKILL );
    foreach( array( $server, $GLOBALS['service'], $GLOBALS['jobs'] ) as $proc )
        if( is_resource( $proc ) )
        {
            proc_terminate( $proc );
            proc_close( $proc );
        }
    exec( 'rm -rf ' . escapeshellarg( $data ) . ' ' . escapeshellarg( $data . '-plugins' ) );
}
register_shutdown_function( 'cleanup' );

/** a browser: keeps the session cookie and the CSRF token of one user */
class Client
{
    public $cookie = '';
    public $csrf = null;
    public $sendCsrf = TRUE;
    public $bearer = null;
    /** the response headers of the last call */
    public $headers = array();

    /** @return array [ status, decoded JSON or raw body ] */
    function call( $method, $path, $body = null, $upload = null )
    {
        global $base;
        $headers = array();
        if( $this->bearer !== null ) $headers[] = 'Authorization: Bearer ' . $this->bearer;
        if( $this->cookie !== '' ) $headers[] = 'Cookie: ' . $this->cookie;
        if( $method !== 'GET' && $this->csrf !== null && $this->sendCsrf ) $headers[] = 'X-CSRF-Token: ' . $this->csrf;
        $content = null;
        if( $upload !== null )
        {
            $b = '----viewertest' . bin2hex( random_bytes( 6 ) );
            $headers[] = 'Content-Type: multipart/form-data; boundary=' . $b;
            $content = "--" . $b . "\r\nContent-Disposition: form-data; name=\"" . ( $upload[2] ?? 'config' ) . "\"; filename=\"" . $upload[0] . "\"\r\nContent-Type: text/xml\r\n\r\n" . $upload[1] . "\r\n--" . $b . "--\r\n";
        }
        elseif( $body !== null )
        {
            $headers[] = 'Content-Type: application/json';
            $content = json_encode( $body );
        }
        $ctx = stream_context_create( array( 'http' => array( 'method' => $method, 'header' => implode( "\r\n", $headers ), 'content' => $content,
            'ignore_errors' => TRUE, 'timeout' => 120 ) ) );
        $raw = file_get_contents( $base . 'api.php/' . $path, FALSE, $ctx );
        $status = 0;
        foreach( $http_response_header ?? array() as $h )
        {
            if( preg_match( '#^HTTP/\S+ (\d+)#', $h, $m ) ) $status = (int)$m[1];
            if( preg_match( '#^Set-Cookie: (PANOSPHPVIEWER=[^;]*)#i', $h, $m ) ) $this->cookie = $m[1];
        }
        $this->headers = $http_response_header ?? array();
        $json = json_decode( (string)$raw, TRUE );
        return array( $status, is_array( $json ) ? $json : $raw );
    }

    function login( $user, $password )
    {
        $r = $this->call( 'POST', 'login', array( 'user' => $user, 'password' => $password ) );
        if( $r[0] === 200 ) $this->csrf = $r[1]['csrf'];
        return $r;
    }
}
function status( $r ) { return $r[0]; }

$xml = file_get_contents( $input );
$anon = new Client();
$alice = new Client();
$bob = new Client();
$carol = new Client();

require_once $viewer . "/lib/ViewerApp.php";
// ---- 0. the platform of a configuration (as pan-os-php: UTIL::determineConfigType), read as a stream
$plat = array();
foreach( array( 'fw-late' => '<config version="11.0.0"><shared><address><entry name="a"><ip-netmask>1.1.1.1</ip-netmask></entry></address></shared><mgt-config/><devices><entry name="localhost.localdomain"><deviceconfig/><network><interface/></network><vsys><entry name="vsys1"/></vsys></entry></devices></config>',
        'panorama' => '<config version="11.0.0"><mgt-config/><devices><entry name="localhost.localdomain"><device-group><entry name="dg"><vsys>not this one</vsys></entry></device-group></entry></devices><shared/></config>',
        'scm' => '<config fawkes-config-version="1.0"><devices><entry name="x"><vsys/></entry></devices></config>',
        'none' => '<other/>', 'broken' => '<config><devices><entry', 'empty-devices' => '<config><devices/><vsys/></config>' ) as $k => $x )
{
    $f = tempnam( sys_get_temp_dir(), 'plat' );
    file_put_contents( $f, $x );
    $plat[$k] = ViewerApp::configPlatform( $f );
    unlink( $f );
}
eq( $plat, array( 'fw-late' => 'firewall', 'panorama' => 'panorama', 'scm' => 'scm', 'none' => 'unknown', 'broken' => 'panorama', 'empty-devices' => 'panorama' ),
    'platform of a configuration: firewall (devices/entry/vsys, also late in the file), panorama (vsys deeper does not count), scm (fawkes / buckbeak attribute), unknown (no <config>)' );

// ---- 1. nothing without login
eq( status( $anon->call( 'GET', 'projects' ) ), 401, 'no login: projects' );
eq( status( $anon->call( 'GET', 'meta' ) ), 401, 'no login: meta' );
eq( status( $anon->call( 'POST', 'projects', array( 'name' => 'x' ) ) ), 401, 'no login: create project' );
eq( status( $anon->call( 'GET', 'projects/' . str_repeat( 'a', 32 ) . '/configs/' . str_repeat( 'b', 32 ) . '/objects?type=address' ) ), 401, 'no login: objects' );
eq( status( $anon->login( 'alice', 'wrong-password' ) ), 401, 'wrong password' );
eq( status( $anon->login( 'nobody', 'wrong-password' ) ), 401, 'unknown user gives the same answer' );
foreach( array( 'bin/worker.php', 'bin/user.php', 'bin/jobs.php' ) as $f )
{
    @file_get_contents( $base . $f );
    eq( (int)substr( $http_response_header[0], 9, 3 ), 404, $f . ' is not callable through the web server' );
}

// ---- 2. login, CSRF
eq( status( $alice->login( 'alice', 'alice-secret-1' ) ), 200, 'alice logs in' );
eq( status( $bob->login( 'bob', 'bob-secret-12' ) ), 200, 'bob logs in' );
eq( status( $carol->login( 'carol', 'carol-secret-3' ) ), 200, 'carol logs in' );
$alice->sendCsrf = FALSE;
eq( status( $alice->call( 'POST', 'projects', array( 'name' => 'no token' ) ) ), 403, 'changing request without CSRF token' );
$alice->sendCsrf = TRUE;

// ---- 3. alice: project, upload
$r = $alice->call( 'POST', 'projects', array( 'name' => 'Alice project' ) );
eq( status( $r ), 201, 'alice creates a project' );
$pid = $r[1]['pid'] ?? '';
$P = 'projects/' . $pid;
eq( status( $alice->call( 'POST', $P . '/configs', null, array( 'notes.xml', 'hello' ) ) ), 400, 'upload: not XML' );
eq( status( $alice->call( 'POST', $P . '/configs', null, array( 'other.xml', '<?xml version="1.0"?><other><config/></other>' ) ) ), 400, 'upload: XML with another root element' );
$r = $alice->call( 'POST', $P . '/configs', null, array( '../../evil name.xml', $xml ) );
eq( status( $r ), 201, 'alice uploads a configuration' );
$cid = $r[1]['cid'] ?? '';
$C = $P . '/configs/' . $cid;
$stored = glob( $data . '/projects/' . $pid . '/*.xml' );
eq( count( $stored ) === 1 && (bool)preg_match( '/^[0-9a-f]{32}\.xml$/', basename( $stored[0] ) ), TRUE, 'the upload is stored under a random name, not the given file name' );

// ---- 4. full separation: bob has no access and can not tell the project exists
eq( $bob->call( 'GET', 'projects' )[1], array( 'projects' => array() ), 'bob: project list is empty' );
foreach( array( array( 'GET', $P ), array( 'GET', $P . '/members' ), array( 'GET', $P . '/configs' ), array( 'GET', $C . '/objects?type=address' ),
             array( 'GET', $C . '/download' ), array( 'GET', $C . '/status' ), array( 'GET', $C . '/search?q=shared' ), array( 'GET', $C . '/review' ), array( 'GET', $C . '/findings' ), array( 'POST', $C . '/change', array( 'type' => 'address', 'actions' => 'delete' ) ),
             array( 'POST', $C . '/save' ), array( 'POST', $C . '/discard' ), array( 'DELETE', $C ), array( 'DELETE', $P ),
             array( 'PUT', $P . '/members', array( 'user' => 'bob', 'role' => 'write' ) ) ) as $t )
    eq( status( $bob->call( $t[0], $t[1], $t[2] ?? null ) ), 404, 'bob without access: ' . $t[0] . ' ' . preg_replace( '/[0-9a-f]{32}/', '…', $t[1] ) . ' -> 404' );
eq( status( $bob->call( 'POST', $P . '/configs', null, array( 'b.xml', $xml ) ) ), 404, 'bob without access: upload -> 404' );
eq( status( $bob->call( 'GET', 'users' ) ), 404, 'bob is no admin: user list' );
eq( status( $bob->call( 'POST', 'users', array( 'user' => 'mallory', 'password' => 'mallory-secret' ) ) ), 404, 'bob is no admin: create user' );

// ---- 5. input checks (alice, owner)
eq( status( $alice->call( 'GET', 'projects/' . str_repeat( '.', 32 ) . '/configs' ) ), 404, 'project id that is not an id (dots)' );
eq( status( $alice->call( 'GET', 'projects/' . $pid . '%00/configs' ) ), 404, 'project id with a NUL byte' );
eq( status( $alice->call( 'GET', 'projects/' . strtoupper( $pid ) . 'x/configs' ) ), 404, 'project id with extra characters' );
eq( status( $alice->call( 'GET', $P . '/configs/' . basename( $stored[0], '.xml' ) . '/download' ) ), 404, 'the file name on disk is not a usable config id' );
eq( status( $alice->call( 'GET', $C . '/objects?type=upload' ) ), 400, 'type outside the whitelist' );
eq( status( $alice->call( 'GET', $C . '/objects?type=address&location=' . urlencode( '../../x' ) ) ), 400, 'location with path characters' );
eq( status( $alice->call( 'GET', $C . '/objects?type=address&filter=' . urlencode( '(name is.in.file /etc/passwd)' ) ) ), 400, 'filter that reads a file' );
eq( status( $alice->call( 'GET', $C . '/objects?type=address&filter=' . urlencode( '(refcount > `id`)' ) ) ), 400, 'filter with a backtick' );
eq( array( status( $alice->call( 'GET', $C . '/objects?type=rule&filter=' . urlencode( '(src is.fully.included.in.list @/etc/hosts)' ) ) ),
    status( $alice->call( 'GET', $C . '/objects?type=rule&filter=' . urlencode( '(name is.in.csv-report-file /etc/hosts)' ) ) ),
    status( $alice->call( 'GET', $C . '/objects?type=rule&filter=' . urlencode( '(nat find.dnat.sec.pair.beta)' ) ) ) ),
    array( 400, 400, 400 ), 'filter: a list read from a file (@file), the csv report file, the filter that writes a file' );
eq( status( $alice->call( 'POST', $C . '/change', array( 'type' => 'address', 'actions' => 'exporttoexcel:/tmp/x.xls' ) ) ), 400, 'action that writes a file' );
eq( status( $alice->call( 'POST', $C . '/change', array( 'type' => 'address', 'actions' => 'display/create-address-from-file:/etc/passwd' ) ) ), 400, 'second action not offered' );

// ---- 6. read: loaded once
$t = microtime( TRUE );
$r = $alice->call( 'GET', $C . '/objects?type=address&location=any' );
$first = microtime( TRUE ) - $t;
eq( status( $r ), 200, 'alice reads addresses' );
eq( $r[1]['total'] ?? null, 27, 'all 27 address objects' );
$t = microtime( TRUE );
$r = $alice->call( 'GET', $C . '/objects?type=rule&location=any' );
$second = microtime( TRUE ) - $t;
eq( status( $r ) === 200 && $r[1]['total'] > 0, TRUE, 'alice reads rules' );
eq( $second < $first, TRUE, 'second request does not load the configuration again (' . round( $first, 2 ) . ' s / ' . round( $second, 2 ) . ' s)' );
eq( count( glob( $data . '/projects/' . $pid . '/work/*.pid' ) ), 1, 'exactly one worker for the version' );
$r = $alice->call( 'GET', $C . '/objects?type=address&location=nosuchlocation' );
eq( status( $r ), 400, 'unknown location is an error (400), not 200' );
eq( strpos( json_encode( $r[1] ), $data ) === FALSE && strpos( json_encode( $r[1] ), dirname( $viewer ) ) === FALSE, TRUE, 'error text without server paths' );
eq( status( $alice->call( 'GET', $C . '/objects?type=address&filter=' . urlencode( '(name nosuchoperator x)' ) ) ), 400, 'bad filter is an error' );
eq( status( $alice->call( 'GET', $C . '/objects?type=tag' ) ), 200, 'the loaded configuration still answers after errors' );

// ---- 7. member with read: sees, can not change
eq( status( $alice->call( 'PUT', $P . '/members', array( 'user' => 'bob', 'role' => 'owner' ) ) ), 400, 'role outside read / write' );
eq( status( $alice->call( 'PUT', $P . '/members', array( 'user' => 'bob', 'role' => 'read' ) ) ), 200, 'alice gives bob read' );
eq( count( $bob->call( 'GET', 'projects' )[1]['projects'] ), 1, 'bob sees the project now' );
$pl = $bob->call( 'GET', 'projects' )[1]['projects'][0] ?? array();
eq( array( $pl['versions'] ?? null, abs( (int)( $pl['updated'] ?? 0 ) - time() ) < 3600 ), array( 1, TRUE ), 'list of projects: number of versions and the last one' );
eq( $bob->call( 'GET', $C . '/objects?type=address&location=any' )[1]['total'] ?? null, 27, 'bob (read) reads addresses' );
eq( status( $bob->call( 'GET', $C . '/download' ) ), 200, 'bob (read) downloads' );
$change = array( 'type' => 'address', 'location' => 'shared', 'filter' => '(name eq shared-host1)', 'actions' => 'description-append:VIEWERTEST' );
foreach( array( array( 'POST', $C . '/change', $change ), array( 'POST', $C . '/save' ), array( 'POST', $C . '/discard' ), array( 'DELETE', $C ),
             array( 'DELETE', $P ), array( 'PUT', $P . '/members', array( 'user' => 'carol', 'role' => 'write' ) ) ) as $t )
    eq( status( $bob->call( $t[0], $t[1], $t[2] ?? null ) ), 403, 'bob (read): ' . $t[0] . ' ' . preg_replace( '/[0-9a-f]{32}/', '…', $t[1] ) . ' -> 403' );
eq( status( $bob->call( 'POST', $P . '/configs', null, array( 'b.xml', $xml ) ) ), 403, 'bob (read): upload -> 403' );
eq( status( $carol->call( 'GET', $C . '/objects?type=address' ) ), 404, 'carol still has no access' );
// the owner chooses a member from the users of the viewer (names; a member with its permission) - only the owner
$cand = $alice->call( 'GET', $P . '/members/candidates' );
eq( array( status( $cand ), $cand[1]['users'] ?? null, status( $bob->call( 'GET', $P . '/members/candidates' ) ), status( $carol->call( 'GET', $P . '/members/candidates' ) ) ),
    array( 200, array( array( 'name' => 'bob', 'role' => 'read' ), array( 'name' => 'carol', 'role' => null ) ), 403, 404 ),
    'members: the owner gets the users to add (not the owner; a member with its permission); a member 403, no access 404' );
// the owner renames the project
$oldName = $alice->call( 'GET', $P )[1]['name'] ?? null;
$rn = $alice->call( 'PUT', $P, array( 'name' => 'Renamed project' ) );
eq( array( status( $rn ), $rn[1]['name'] ?? null, $bob->call( 'GET', 'projects' )[1]['projects'][0]['name'] ?? null, status( $bob->call( 'PUT', $P, array( 'name' => 'x' ) ) ),
        status( $carol->call( 'PUT', $P, array( 'name' => 'x' ) ) ), status( $alice->call( 'PUT', $P, array( 'name' => '' ) ) ) ),
    array( 200, 'Renamed project', 'Renamed project', 403, 404, 400 ), 'rename: the owner (members see the new name); a member 403, no access 404, an empty name 400' );
$alice->call( 'PUT', $P, array( 'name' => $oldName ) );

// ---- 8. member with write: change in memory, nothing written until save
eq( status( $alice->call( 'PUT', $P . '/members', array( 'user' => 'bob', 'role' => 'write' ) ) ), 200, 'alice gives bob write' );
$r = $bob->call( 'POST', $C . '/change', array( 'type' => 'address', 'location' => 'shared', 'actions' => 'tag-add:tag-that-does-not-exist' ) );
eq( status( $r ), 400, 'failing action is an error' );
eq( $bob->call( 'GET', $C . '/status' )[1]['dirty'] ?? null, FALSE, 'a failing action changes nothing' );
// an action that SKIPPED the object (refused, nothing done) is an error of the change, with the reason - not "applied"
$r = $bob->call( 'POST', $C . '/change', array( 'type' => 'address', 'location' => 'shared', 'filter' => '(name eq test-group2)', 'actions' => 'remove-member:shared-host2' ) );
eq( array( status( $r ), strpos( json_encode( $r[1] ), 'last member' ) !== FALSE, $bob->call( 'GET', $C . '/status' )[1]['dirty'] ?? null ),
    array( 400, TRUE, FALSE ), 'a SKIPPED action is an error with its reason (remove-member: last member) and changes nothing' );
// what a field can take (drop down): pan-os-php ObjectCandidates - the location of the object and the ones above it
$r = $bob->call( 'GET', $C . '/candidates?type=address&location=testDG&name=grp-test-1&kind=address' );
$cg = array(); foreach( $r[1]['groups'] ?? array() as $g ) $cg[$g['location']] = $g['names'];
eq( array( status( $r ), array_keys( $cg ), in_array( 'test-addr1', $cg['testDG'] ?? array(), TRUE ), in_array( 'shared-host1', $cg['shared'] ?? array(), TRUE ) ),
    array( 200, array( 'testDG', 'shared' ), TRUE, TRUE ), 'candidates: addresses for a group of a device group - the device group, then shared' );
$r = $bob->call( 'GET', $C . '/candidates?type=rule&ruletype=security&location=testDG&name=' . rawurlencode( 'local dg' ) . '&kind=zone' );
eq( array( status( $r ), count( $r[1]['groups'] ?? array() ) > 0 ), array( 200, TRUE ), 'candidates: zones for a rule of a device group (templates)' );
eq( array( status( $bob->call( 'GET', $C . '/candidates?type=address&location=testDG&name=grp-test-1&kind=nope' ) ),
        status( $bob->call( 'GET', $C . '/candidates?type=address&location=testDG&kind=address' ) ),
        status( $bob->call( 'GET', $C . '/candidates?type=address&location=testDG&name=no-such-object&kind=address' ) ) ),
    array( 400, 400, 400 ), 'candidates: unknown kind, no name, unknown object - 400' );
// read-only objects (pan-os-php CallContext::readOnlyReason): a value used directly in a rule - the row says so, a change
// of the object itself is refused with the reason
$roXml = str_replace( '</service-group>', '</service-group><rulebase><security><rules><entry name="r-ip"><from><member>any</member></from><to><member>any</member></to>'
    . '<source><member>10.9.9.9</member></source><destination><member>any</member></destination><application><member>any</member></application>'
    . '<service><member>any</member></service><action>allow</action></entry></rules></security></rulebase>', file_get_contents( $here . '/input/group-members.xml' ) );
$roP = 'projects/' . ( $alice->call( 'POST', 'projects', array( 'name' => 'read only test' ) )[1]['pid'] ?? '' );
$r = $alice->call( 'POST', $roP . '/configs', null, array( 'readonly.xml', $roXml ) );
$RO = $roP . '/configs/' . ( $r[1]['cid'] ?? '' );
$r = $alice->call( 'GET', $RO . '/object?type=address&location=vsys1&name=10.9.9.9' );
$r2 = $alice->call( 'GET', $RO . '/object?type=address&location=vsys1&name=h-1' );
eq( array( status( $r ), strpos( (string)( $r[1]['row']['readonly'] ?? '' ), 'temporary' ) === 0, array_key_exists( 'readonly', $r2[1]['row'] ?? array() ) ), array( 200, TRUE, FALSE ),
    'read only: the row of a value used directly in a rule says why, an object has no mark' );
$r = $alice->call( 'POST', $RO . '/change', array( 'type' => 'address', 'location' => 'vsys1', 'filter' => '(name eq 10.9.9.9)', 'actions' => 'description-set:x' ) );
eq( array( status( $r ), strpos( json_encode( $r[1] ), 'read-only object' ) !== FALSE ), array( 400, TRUE ), 'read only: a change of the object itself is refused with the reason' );
// an interface: listed in the vsys it is imported into, its XML belongs to the firewall - the window has it
$r = $alice->call( 'POST', $roP . '/configs', null, array( 'network.xml', file_get_contents( $here . '/input/network-edit.xml' ) ) );
$NW = $roP . '/configs/' . ( $r[1]['cid'] ?? '' );
$r = $alice->call( 'GET', $NW . '/object?type=interface&location=vsys1&name=' . rawurlencode( 'ethernet1/1' ) );
eq( array( status( $r ), strpos( (string)( $r[1]['xml'] ?? '' ), '<entry name="ethernet1/1">' ) === 0 ), array( 200, TRUE ), 'interface window: the XML of the interface (listed in vsys1)' );
// a predefined object: listed with location "predefined", its window read only with the XML of predefined.xml
$locsAt = function( string $loc ) use ( $alice, $RO ) {
    $r = $alice->call( 'GET', $RO . '/objects?type=service&location=' . $loc );
    $locs = array(); foreach( $r[1]['rows'] ?? array() as $x ) $locs[$x['name']] = $x['location'] ?? null;
    return array( $locs['service-http'] ?? null, $locs['tcp-shared'] ?? null );
};
eq( array( $locsAt( 'shared' ), $locsAt( 'any' ), $locsAt( 'predefined' ) ), array( array( null, 'shared' ), array( 'predefined', 'shared' ), array( 'predefined', null ) ),
    'predefined: service-http listed with location predefined at any and predefined - not at shared (the CLI lists it there too)' );
$r = $alice->call( 'GET', $RO . '/object?type=securityprofile&securityprofiletype=virus&location=predefined&name=default' );
eq( array( status( $r ), $r[1]['row']['readonly'] ?? null, strpos( (string)( $r[1]['xml'] ?? '' ), '<entry name="default"' ) === 0, array_key_exists( 'history', $r[1] ?? array() ) ? $r[1]['history'] : 'x' ),
    array( 200, 'predefined', TRUE, null ), 'predefined: the window of a predefined virus profile - read only, XML of predefined.xml, no history' );
// the other profiles (type=profile, one menu entry per profiletype): decryption profile, HIP object / profile, data
// pattern - each list holds its kind only, the columns and the window show the settings
$prXml = str_replace( '</service-group>', '</service-group><profiles><decryption><entry name="same"><ssl-protocol-settings><min-version>tls1-2</min-version></ssl-protocol-settings></entry></decryption>'
    . '<hip-objects><entry name="same"><host-info><criteria><managed>yes</managed></criteria></host-info></entry></hip-objects>'
    . '<hip-profiles><entry name="hip-1"><match>"same"</match></entry></hip-profiles>'
    . '<data-objects><entry name="dp-1"><description>synthetic</description></entry></data-objects></profiles>'
    . '<rulebase><decryption><rules><entry name="d-1"><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source>'
    . '<destination><member>any</member></destination><service><member>any</member></service><category><member>any</member></category><source-user><member>any</member></source-user>'
    . '<action>decrypt</action><type><ssl-forward-proxy/></type><profile>same</profile></entry></rules></decryption></rulebase>', file_get_contents( $here . '/input/group-members.xml' ) );
$r = $alice->call( 'POST', $roP . '/configs', null, array( 'profiles.xml', $prXml ) );
$PR = $roP . '/configs/' . ( $r[1]['cid'] ?? '' );
$prList = array();
foreach( array( 'decryption', 'hip-objects', 'hip-profiles', 'data-objects', 'gtp' ) as $pt )
    $prList[$pt] = array_column( $alice->call( 'GET', $PR . '/objects?type=profile&profiletype=' . $pt . '&location=any' )[1]['rows'] ?? array( array( 'name' => 'no answer' ) ), 'type', 'name' );
eq( $prList, array( 'decryption' => array( 'same' => 'DecryptionProfile' ), 'hip-objects' => array( 'same' => 'HipObjectsProfile' ), 'hip-profiles' => array( 'hip-1' => 'HipProfilesProfile' ),
    'data-objects' => array( 'dp-1' => 'DataObjectsProfile' ), 'gtp' => array() ), 'type=profile: every profiletype lists its kind only' );
$r = $alice->call( 'GET', $PR . '/object?type=profile&profiletype=decryption&location=vsys1&name=same' );
$r2 = $alice->call( 'GET', $PR . '/object?type=profile&profiletype=hip-objects&location=vsys1&name=same' );
eq( array( status( $r ), $r[1]['row']['ssl-protocol-settings'] ?? null, status( $r2 ), $r2[1]['row']['host-info'] ?? null, strpos( (string)( $r[1]['xml'] ?? '' ), '<min-version>tls1-2</min-version>' ) !== FALSE ),
    array( 200, array( 'min-version: tls1-2' ), 200, array( 'criteria/managed: yes' ), TRUE ), 'type=profile: the window has the settings and the XML of this kind (the same name in two kinds)' );
$r = $alice->call( 'GET', $PR . '/references?type=profile&profiletype=decryption&location=vsys1&name=same' );
eq( array( status( $r ), strpos( json_encode( $r[1] ), '"d-1"' ) !== FALSE ), array( 200, TRUE ), 'type=profile: the references of a decryption profile name its decryption rule' );
eq( status( $alice->call( 'GET', $PR . '/objects?type=profile&profiletype=nope&location=any' ) ), 400, 'type=profile: unknown profiletype - 400' );
preg_match_all( "/^        '([a-z-]+)' => '\w+ProfileStore',$/m", (string)file_get_contents( $here . '/../utils/lib/PROFILEUTIL.php' ), $prTypes );
eq( array( count( $prTypes[1] ) >= 11, array_values( array_diff( $prTypes[1], ViewerApp::PROFILETYPES ) ), array_values( array_diff( ViewerApp::PROFILECLASSES, ViewerApp::PROFILETYPES ) ),
    array_values( array_filter( $prTypes[1], function( $t ) use ( $viewer ) { return strpos( (string)file_get_contents( $viewer . '/app.js' ), "profiletype: '" . $t . "'" ) === FALSE; } ) ) ),
    array( TRUE, array(), array(), array() ), 'type=profile: the viewer knows every profiletype of pan-os-php and has a menu entry for it' );
eq( status( $alice->call( 'DELETE', $roP ) ), 200, 'read only: the test project removed (its worker stops)' );
for( $i = 0; $i < 50 && count( glob( $data . '/projects/*/work/*.pid' ) ) > 1; $i++ )
    usleep( 100000 );
$r = $bob->call( 'POST', $C . '/change', $change );
eq( status( $r ), 200, 'bob (write) changes an object' );
eq( $r[1]['status']['dirty'] ?? null, TRUE, 'unsaved change is reported' );
$r = $alice->call( 'GET', $C . '/objects?type=address&location=shared&filter=' . urlencode( '(name eq shared-host1)' ) );
eq( $r[1]['rows'][0]['description'] ?? null, 'VIEWERTEST', 'the change is visible in the loaded configuration (also for alice)' );
eq( strpos( file_get_contents( $stored[0] ), 'VIEWERTEST' ), FALSE, 'the file of the version is not touched by a change' );
// the change list: every change as data (time, user, type, location, filter, actions, field) - the object window
$ch = end( $r[1]['status']['changes'] );
eq( array( is_array( $ch ), $ch['user'] ?? null, $ch['type'] ?? null, $ch['location'] ?? null, $ch['actions'] ?? null, is_int( $ch['time'] ?? null ) ),
    array( TRUE, 'bob', 'address', 'shared', 'description-append:VIEWERTEST', TRUE ), 'change list: the change as data' );
// the object window: one object with its fields and its structured model
$r = $bob->call( 'GET', $C . '/object?type=address&location=shared&name=shared-host1' );
eq( array( status( $r ), $r[1]['row']['name'] ?? null, $r[1]['row']['description'] ?? null, $r[1]['model']['ip_netmask'] ?? null, $r[1]['model']['tag'] ?? null, isset( $r[1]['row']['model'] ) ),
    array( 200, 'shared-host1', 'VIEWERTEST', '1.2.2.3/32', array( 'grp.shared-group1' ), FALSE ), 'object window: one object, fields and model' );
eq( array( status( $bob->call( 'GET', $C . '/object?type=address&location=shared&name=nope' ) ), status( $bob->call( 'GET', $C . '/object?type=address&location=any&name=shared-host1' ) ),
    status( $bob->call( 'GET', $C . '/object?type=address&location=shared&name=' . urlencode( 'a) or (name regex /./' ) ) ) ), array( 404, 400, 400 ),
    'object window: not found; a location is needed; no brackets in the name' );
$r = $bob->call( 'POST', $C . '/change', array( 'type' => 'address', 'location' => 'Datacenter-Firewalls', 'filter' => '(name eq new test 1)', 'actions' => 'tag-add:tag-that-does-not-exist', 'field' => 'tag' ) );
eq( status( $r ), 400, 'object window: a name with spaces in the filter, a failing action is an error' );
// address name-rename: offered (its class is "network" only because of $$reverse-dns$$) - that alias is refused
eq( isset( $alice->call( 'GET', 'meta' )[1]['types']['address']['actions']['name-rename'] ), TRUE, 'meta: address name-rename offered (guarded)' );
$r = $bob->call( 'POST', $C . '/change', array( 'type' => 'address', 'location' => 'shared', 'filter' => '(name eq shared-host2)', 'actions' => 'name-rename:$$reverse-dns$$' ) );
eq( array( status( $r ), strpos( $r[1]['error'] ?? '', 'reach the network' ) !== FALSE ), array( 400, TRUE ), 'name-rename with $$reverse-dns$$ refused' );
eq( ( $alice->call( 'GET', 'meta' )[1]['types']['tag']['actions']['color-set'][0]['choices'] ?? array() )[1] ?? null, 'red', 'meta: the choices of an argument (color-set)' );
// the rule window: a rule of a rule type, changed field by field (description with the aliases of pan-os-php)
$r = $bob->call( 'GET', $C . '/object?type=rule&ruletype=security&location=shared&name=' . urlencode( 'shared pre rule 1' ) );
eq( array( status( $r ), $r[1]['model']['rulebase'] ?? null, $r[1]['model']['action'] ?? null, $r[1]['model']['source'] ?? null ), array( 200, 'pre', 'allow', array( 'any' ) ), 'rule window: a security rule with its model' );
eq( status( $bob->call( 'GET', $C . '/object?type=rule&ruletype=nat&location=shared&name=' . urlencode( 'shared pre rule 1' ) ) ), 404, 'rule window: the rule type counts' );
foreach( array( 'description-append:a$$comma$$ b$$colon$$ c', 'src-add:shared-host2', 'action-set:deny', 'disabled-set:true' ) as $a )
    $bob->call( 'POST', $C . '/change', array( 'type' => 'rule', 'ruletype' => 'security', 'location' => 'shared', 'filter' => '(name eq shared pre rule 1)', 'actions' => $a, 'field' => 'x' ) );
$r = $bob->call( 'GET', $C . '/object?type=rule&ruletype=security&location=shared&name=' . urlencode( 'shared pre rule 1' ) );
eq( array( $r[1]['row']['description'] ?? null, $r[1]['model']['source'] ?? null, $r[1]['model']['action'] ?? null, $r[1]['row']['disabled'] ?? null ),
    array( 'a, b: c', array( 'shared-host2' ), 'deny', 'true' ), 'rule window: description (aliases), source, action, disabled changed' );
// NAT translations (snat-set / snat-remove, dnat-set with port / dnat-remove)
$nat = function( $a ) use ( $bob, $C ) {
    $r = $bob->call( 'POST', $C . '/change', array( 'type' => 'rule', 'ruletype' => 'nat', 'location' => 'DE-Berlin Office', 'filter' => '(name eq test)', 'actions' => $a, 'field' => 'snat' ) );
    $o = $bob->call( 'GET', $C . '/object?type=rule&ruletype=nat&location=' . urlencode( 'DE-Berlin Office' ) . '&name=test' )[1]['model'] ?? array();
    return array( status( $r ), $o );
};
list( $st, $o ) = $nat( 'snat-set:dynamic-ip-and-port,shared-host1|shared-host2' );
eq( array( $st, $o['source_translation']['dynamic_ip_and_port']['translated_address'] ?? null ), array( 200, array( 'shared-host1', 'shared-host2' ) ), 'NAT: source translation dynamic IP and port with addresses' );
list( $st, $o ) = $nat( 'snat-set:dynamic-ip-and-port,-,ethernet1//1' );
eq( array( $st, $o['source_translation']['dynamic_ip_and_port']['interface_address']['interface'] ?? null ), array( 200, 'ethernet1/1' ), 'NAT: source translation with the interface address' );
list( $st, $o ) = $nat( 'snat-set:static-ip,shared-host1,-,yes' );
eq( array( $st, $o['source_translation']['static_ip']['translated_address'] ?? null ), array( 200, 'shared-host1' ), 'NAT: static IP source translation' );
eq( $nat( 'snat-set:static-ip,shared-host1|shared-host2' )[0], 400, 'NAT: static IP with two addresses refused' );
list( $st, $o ) = $nat( 'dnat-set:static,shared-host2,8443' );
eq( array( $st, $o['translated_address'] ?? null, (string)( $o['translated_port'] ?? '' ) ), array( 200, 'shared-host2', '8443' ), 'NAT: destination translation with a port' );
list( $st, $o ) = $nat( 'dnat-remove/snat-remove' );
eq( array( $st, isset( $o['translated_address'] ), isset( $o['source_translation'] ) ), array( 200, FALSE, FALSE ), 'NAT: both translations removed' );
// aliases in the descriptions of addresses / services and the comments of tags (PH::textAliases), tag name-rename
$obj = function( $type, $loc, $name ) use ( $bob, $C ) {
    return $bob->call( 'GET', $C . '/object?type=' . $type . '&location=' . urlencode( $loc ) . '&name=' . urlencode( $name ) );
};
$r = $bob->call( 'POST', $C . '/change', array( 'type' => 'service', 'location' => 'shared', 'filter' => '(name eq shrd-sv1)', 'actions' => 'description-delete/description-append:a$$comma$$ b$$colon$$ c$$forwardslash$$d' ) );
$o = $obj( 'service', 'shared', 'shrd-sv1' );
eq( array( status( $r ), $o[1]['row']['description'] ?? null ), array( 200, 'a, b: c/d' ), 'service description with the aliases , : /' );
$r = $bob->call( 'POST', $C . '/change', array( 'type' => 'tag', 'location' => 'testDG', 'filter' => '(name eq test1)', 'actions' => 'comments-add:x$$comma$$y$$colon$$z' ) );
$o = $obj( 'tag', 'testDG', 'test1' );
eq( array( status( $r ), $o[1]['row']['comments'] ?? null ), array( 200, 'x,y:z' ), 'tag comments with the aliases' );
$r = $bob->call( 'POST', $C . '/change', array( 'type' => 'tag', 'location' => 'testDG', 'filter' => '(name eq test1)', 'actions' => 'name-rename:test1-renamed' ) );
$a = $obj( 'address', 'testDG', 'test-addr1' );
eq( array( status( $r ), status( $obj( 'tag', 'testDG', 'test1-renamed' ) ), status( $obj( 'tag', 'testDG', 'test1' ) ), $a[1]['model']['tag'] ?? null ),
    array( 200, 200, 404, array( 'test1-renamed' ) ), 'tag name-rename: the tag and its references renamed' );
// multi-edit: the same action with a wider filter (suggestions of the page: !, and, string.eq) - one line of the change list
$r = $bob->call( 'POST', $C . '/change', array( 'type' => 'address', 'location' => 'any', 'filter' => '!(object is.group) and (value string.eq 1.1.1.1) and !(name eq new test 1)',
    'actions' => 'description-delete/description-append:MULTI', 'field' => 'multi-edit' ) );
$ch = end( $r[1]['status']['changes'] );
$m = $bob->call( 'GET', $C . '/objects?type=address&location=any&filter=' . urlencode( '(description regex /MULTI/)' ) )[1]['rows'] ?? array();
eq( array( status( $r ), ( $r[1]['processed'] ?? 0 ) >= 3 && ( $r[1]['processed'] ?? 0 ) === count( $m ), $ch['field'] ?? null, in_array( 'new test 1', array_column( $m, 'name' ), TRUE ) ), array( 200, TRUE, 'multi-edit', FALSE ),
    'multi-edit: one change on all matches (not the object itself), noted as multi-edit' );
// the change list as a playbook: one step per change (type, location, rule type, filter, actions, comment)
$r = $bob->call( 'GET', $C . '/playbook?source=unsaved' );
$steps = $r[1]['command'] ?? array();
$last = end( $steps );
eq( array( status( $r ), count( $steps ) >= 6, $last['type'] ?? null, $last['location'] ?? null, $last['filter'] ?? null, $last['actions'] ?? null, strpos( $last['comment'] ?? '', 'multi-edit' ) !== FALSE,
    isset( $r[1]['header-comment'] ) ), array( 200, TRUE, 'address', 'location=any', 'filter=!(object is.group) and (value string.eq 1.1.1.1) and !(name eq new test 1)', 'actions=description-delete/description-append:MULTI', TRUE, TRUE ),
    'playbook of the unsaved changes' );
$rs = array_values( array_filter( $steps, function( $x ) { return ( $x['type'] ?? '' ) === 'rule'; } ) );
eq( $rs[0]['ruletype'] ?? null, 'ruletype=security', 'playbook: the rule type of a rule step' );
eq( array( status( $bob->call( 'GET', $C . '/playbook?source=version' ) ), status( $bob->call( 'GET', $C . '/playbook?source=x' ) ) ), array( 400, 400 ), 'playbook: an uploaded version has no changes; source checked' );
// network objects of a template (Panorama): the template in the list, the object window and the change (location=any + template)
$z = $bob->call( 'GET', $C . '/objects?type=zone&location=any' )[1]['rows'] ?? array();
$wan = array_values( array_filter( $z, function( $x ) { return ( $x['name'] ?? '' ) === 'WAN'; } ) )[0] ?? array();
eq( array( $wan['template'] ?? null, $wan['location'] ?? null ), array( 'Datacenter Master Template', 'vsys1' ), 'zones: the template of each zone in the list' );
$r = $bob->call( 'GET', $C . '/object?type=zone&location=vsys1&template=' . urlencode( 'Datacenter Master Template' ) . '&name=WAN' );
eq( array( status( $r ), $r[1]['row']['template'] ?? null, $r[1]['model']['template'] ?? null ), array( 200, 'Datacenter Master Template', 'Datacenter Master Template' ), 'zone window: an object of a template' );
eq( status( $bob->call( 'GET', $C . '/object?type=zone&location=vsys1&template=' . urlencode( 'Internet Perimeter Master' ) . '&name=WAN' ) ), 404, 'zone window: the template counts' );
$r = $bob->call( 'POST', $C . '/change', array( 'type' => 'zone', 'location' => 'any', 'template' => 'Datacenter Master Template', 'filter' => '(name eq WAN)', 'actions' => 'logsetting-set:lfp-viewer', 'field' => 'log' ) );
$ch = end( $r[1]['status']['changes'] );
$r2 = $bob->call( 'GET', $C . '/object?type=zone&location=vsys1&template=' . urlencode( 'Datacenter Master Template' ) . '&name=WAN' );
$st = end( $bob->call( 'GET', $C . '/playbook?source=unsaved' )[1]['command'] );
eq( array( status( $r ), $ch['template'] ?? null, $r2[1]['row']['log'] ?? null, $st['template'] ?? null ), array( 200, 'Datacenter Master Template', 'lfp-viewer', 'template=Datacenter Master Template' ),
    'zone: changed in its template; the template in the change list and the playbook' );
eq( status( $bob->call( 'GET', $C . '/objects?type=zone&location=any&template=' . urlencode( 'a/b' ) ) ), 400, 'template checked' );
eq( count( glob( $data . '/projects/' . $pid . '/*.xml' ) ), 1, 'no new file before save' );
eq( status( $bob->call( 'DELETE', $P ) ), 403, 'bob (write) can not delete the project' );

// ---- 9. save = new version, old version unchanged
$r = $bob->call( 'POST', $C . '/save', array( 'comment' => "cleaned\nup" ) );
eq( status( $r ) === 200 && $r[1]['saved'] === TRUE, TRUE, 'bob saves' );
$cid2 = $r[1]['cid'] ?? '';
$C2 = $P . '/configs/' . $cid2;
eq( $cid2 !== '' && $cid2 !== $cid, TRUE, 'save creates a new version' );
eq( strpos( (string)$alice->call( 'GET', $C2 . '/download' )[1], 'VIEWERTEST' ) !== FALSE, TRUE, 'new version contains the change' );
eq( strpos( (string)$alice->call( 'GET', $C . '/download' )[1], 'VIEWERTEST' ), FALSE, 'old version is unchanged' );
$list = $alice->call( 'GET', $P . '/configs' )[1]['configs'];
eq( count( $list ) === 2 && $list[0]['parent'] === $cid && strpos( $list[0]['note'], "cleaned up\n" ) === 0 && strpos( $list[0]['note'], 'description-append:VIEWERTEST [bob]' ) !== FALSE, TRUE, 'version history: parent, action and user' );
eq( $bob->call( 'POST', $C2 . '/save' )[1]['saved'] ?? null, FALSE, 'save without changes writes nothing' );
eq( status( $bob->call( 'POST', $C2 . '/save', array( 'comment' => str_repeat( 'x', 301 ) ) ) ), 400, 'save: the comment is checked' );
$vl = array_column( $alice->call( 'GET', $P . '/configs' )[1]['configs'] ?? array(), 'playbook', 'cid' );
$r = $alice->call( 'GET', $C2 . '/playbook?source=version' );
eq( array( $vl[$cid2] ?? null, $vl[$cid] ?? null, status( $r ), count( $r[1]['command'] ?? array() ) >= 6 ), array( TRUE, FALSE, 200, TRUE ), 'playbook of a version saved from changes (the list offers it)' );

// ---- 9b. history on object level (git step 2): a commit per change, the saved version = the state of the last commit
require_once $viewer . '/lib/ViewerGit.php';
require_once $here . '/../lib/misc-classes/ConfigObjectSplit.php';
$hg = new ViewerGit( $data . '/projects/' . $pid . '/history.git' );
$gitOut = function( $args ) use ( $hg ) {
    exec( 'GIT_DIR=' . escapeshellarg( $hg->dir() ) . ' git ' . $args . ' 2>&1', $o, $rc );
    return $rc === 0 ? $o : array();
};
$refs = $gitOut( 'for-each-ref ' . escapeshellarg( '--format=%(refname)' ) . ' refs/viewer' );
$saved = null; $first = null;
foreach( glob( $data . '/projects/' . $pid . '/*.xml' ) as $f )
{
    $k = basename( $f, '.xml' );
    $n = count( $hg->log( 'refs/viewer/versions/' . $k, 1000 ) );
    if( $n > 1 ) $saved = $k; elseif( $n === 1 ) $first = $k;
}
eq( array( is_dir( $hg->dir() ), $first !== null, $saved !== null, in_array( 'refs/viewer/work/' . $saved, $refs, TRUE ), in_array( 'refs/viewer/work/' . $first, $refs, TRUE ) ),
    array( TRUE, TRUE, TRUE, TRUE, FALSE ), 'history: a repository per project, a ref per version; the work ref moved to the saved version' );
$log = $hg->log( 'refs/viewer/versions/' . (string)$saved, 1000 );
$pbSteps = count( $alice->call( 'GET', $C2 . '/playbook?source=version' )[1]['command'] ?? array() );
eq( array( count( $log ) - 1, end( $log )['subject'] ?? null ), array( $pbSteps, 'version ' . $first ), 'history: one commit per change, on the first commit of the version it was made on' );
$by = function( $action ) use ( $log ) { foreach( $log as $c ) if( ( $c['change']['actions'] ?? '' ) === $action ) return $c; return null; };
$c1 = $by( 'description-append:VIEWERTEST' );
eq( array( $c1['user'] ?? null, $c1['change']['type'] ?? null, $c1['change']['location'] ?? null, $c1['change']['filter'] ?? null, $c1 ? $hg->changed( $c1['commit'] ) : null ),
    array( 'bob', 'address', 'shared', '(name eq shared-host1)', array( 'shared/address/shared-host1.xml' => 'M' ) ), 'history: the commit of a change - trailers, user, exactly the changed object' );
$c2 = $by( 'name-rename:test1-renamed' );
$TD = 'devices/localhost.localdomain/device-group/testDG/';
eq( $c2 ? $hg->changed( $c2['commit'] ) : null, array( $TD . 'address/test-addr1.xml' => 'M', $TD . 'tag/_order' => 'M', $TD . 'tag/test1-renamed.xml' => 'A', $TD . 'tag/test1.xml' => 'D' ),
    'history: a tag rename - the tag moved, its order, the address that refers to it' );
$tree = array();
foreach( $gitOut( 'ls-tree -r refs/viewer/versions/' . $saved ) as $l )
    if( preg_match( '/^\d+ blob ([0-9a-f]+)\t(.*)$/', $l, $m ) )
        $tree[$m[2]] = $m[1];
$sd = new DOMDocument(); $sd->load( $data . '/projects/' . $pid . '/' . $saved . '.xml' );
$want = array();
foreach( ConfigObjectSplit::split( $sd ) as $p => $t )
    $want[$p] = sha1( 'blob ' . strlen( $t ) . "\0" . $t );
ksort( $tree, SORT_STRING );
$diff = array_merge( array_keys( array_diff_assoc( $tree, $want ) ), array_keys( array_diff_assoc( $want, $tree ) ) );
eq( array( count( $tree ) > 50, array_values( array_unique( $diff ) ) ), array( TRUE, array() ), 'history: the tree of the saved version = the split of the saved file (every object)' );

// ---- 9c. undo of one change (git step 3): taken back on the current state, the later changes stay
$chg = function( $name, $a, $field = 'description' ) use ( $bob, $C2 ) {
    return $bob->call( 'POST', $C2 . '/change', array( 'type' => 'address', 'location' => 'shared', 'filter' => '(name eq ' . $name . ')', 'actions' => $a, 'field' => $field ) );
};
$desc = function( $name ) use ( $bob, $C2 ) {
    return $bob->call( 'GET', $C2 . '/object?type=address&location=shared&name=' . urlencode( $name ) )[1]['row']['description'] ?? null;
};
$d1 = $desc( 'shared-host1' ); $d2 = $desc( 'shared-host2' );
$chg( 'shared-host2', 'description-append:UNDO-A' );
$chg( 'shared-host1', 'description-append:UNDO-B' );
$r = $chg( 'shared-host2', 'description-append:UNDO-C' );
$n0 = count( $r[1]['status']['changes'] ?? array() ) - 3;
eq( array( is_string( $r[1]['status']['changes'][$n0]['commit'] ?? null ), $r[1]['status']['history']['commits'] ?? null ), array( TRUE, 3 ), 'undo: every change carries its commit' );
$r = $bob->call( 'GET', $C2 . '/review' );
$rv = array_column( $r[1]['changes'] ?? array(), null, 'index' );
$f0 = $rv[$n0]['files'][0] ?? array();
eq( array( status( $r ), $f0['path'] ?? null, $f0['status'] ?? null, strpos( (string)( $f0['before'] ?? '' ), 'UNDO-A' ), strpos( (string)( $f0['after'] ?? '' ), 'UNDO-A' ) !== FALSE, strpos( (string)( $f0['after'] ?? '' ), 'UNDO-C' ),
        $rv[$n0 + 1]['paths'] ?? null, strpos( (string)( $rv[$n0 + 2]['files'][0]['before'] ?? '' ), 'UNDO-A' ) !== FALSE ),
    array( 200, 'shared/address/shared-host2.xml', 'M', FALSE, TRUE, FALSE, array( 'shared/address/shared-host1.xml' ), TRUE ), 'review: every change with its entry before and after' );
$r = $bob->call( 'POST', $C2 . '/undo', array( 'index' => $n0 ) );
eq( array( status( $r ), strpos( (string)( $r[1]['error'] ?? '' ), 'shared/address/shared-host2.xml' ) !== FALSE, $desc( 'shared-host2' ) ), array( 400, TRUE, trim( $d2 . ' UNDO-A UNDO-C' ) ),
    'undo: refused when a later change touched the same object (nothing changed)' );
$r = $bob->call( 'POST', $C2 . '/undo', array( 'index' => $n0 + 1 ) );
$st = $r[1]['status']['changes'] ?? array();
eq( array( status( $r ), $desc( 'shared-host1' ), $desc( 'shared-host2' ), !empty( $st[$n0 + 1]['undone'] ), end( $st )['type'] ?? null, end( $st )['index'] ?? null ),
    array( 200, $d1, trim( $d2 . ' UNDO-A UNDO-C' ), TRUE, 'undo', $n0 + 1 ), 'undo: one change taken back, the others stay; marked undone, the undo in the list' );
eq( status( $bob->call( 'POST', $C2 . '/undo', array( 'index' => $n0 + 1 ) ) ), 400, 'undo: twice refused' );
eq( status( $bob->call( 'POST', $C2 . '/undo', array( 'index' => count( $st ) - 1 ) ) ), 404, 'undo: an undo itself can not be undone' );
eq( array( status( $bob->call( 'POST', $C2 . '/undo', array( 'index' => 999 ) ) ), status( $bob->call( 'POST', $C2 . '/undo', array( 'index' => 'x' ) ) ) ), array( 404, 400 ), 'undo: index checked' );
$bob->call( 'POST', $C2 . '/undo', array( 'index' => $n0 + 2 ) );
$r = $bob->call( 'POST', $C2 . '/undo', array( 'index' => $n0 ) );
eq( array( status( $r ), $desc( 'shared-host2' ) ), array( 200, $d2 ), 'undo: the later change undone first, then the earlier one works' );
$log2 = $hg->log( 'refs/viewer/work/' . $saved, 20 );
eq( array( $log2[0]['change']['type'] ?? null, $log2[0]['change']['reverts'] ?? null, $log2[0]['user'] ?? null, $hg->tree( $log2[0]['commit'] ) === $hg->tree( 'refs/viewer/versions/' . $saved ) ),
    array( 'undo', $st[$n0]['commit'], 'bob', TRUE ), 'undo: a commit with Reverts:; all undone = the tree of the version again' );
eq( status( $bob->call( 'GET', $C2 . '/playbook?source=unsaved' ) ), 400, 'undo: undone changes and undos are no playbook steps' );
// a rename undone while a later change uses the new name: the object is used but not there - said
$r = $chg( 'another object', 'name-rename:another-new', 'name' );
$i1 = count( $r[1]['status']['changes'] ) - 1;
$chg( 'test-group2', 'add-member:another-new', 'members' );
$r = $bob->call( 'POST', $C2 . '/undo', array( 'index' => $i1 ) );
eq( array( status( $r ), $r[1]['unresolved'] ?? null ), array( 200, array( 'shared address another-new' ) ), 'undo: an object that is used but not there any more is named' );
// a tag rename undone while a later change uses the new name: pan-os-php creates the missing tag when it loads - said
$r = $bob->call( 'POST', $C2 . '/change', array( 'type' => 'tag', 'location' => 'shared', 'filter' => '(name eq test-shared)', 'actions' => 'name-rename:test-shared-new', 'field' => 'name' ) );
$i2 = count( $r[1]['status']['changes'] ) - 1;
$chg( 'shared-host2', 'tag-add:test-shared-new', 'tag' );
$r = $bob->call( 'POST', $C2 . '/undo', array( 'index' => $i2 ) );
eq( array( status( $r ), strpos( (string)( $r[1]['warning'] ?? '' ), 'added shared/tag/test-shared-new.xml' ) !== FALSE ), array( 200, TRUE ), 'undo: what pan-os-php changed when it loaded the result is said' );
// merge per field (git step 4): undo of a description while a later change added a tag to the same object
$r = $chg( 'shared-host1', 'description-append:UNDO-D' );
$iD = count( $r[1]['status']['changes'] ) - 1;
$chg( 'shared-host1', 'tag-add:test-shared', 'tag' );
$r = $bob->call( 'POST', $C2 . '/undo', array( 'index' => $iD ) );
$o1 = $bob->call( 'GET', $C2 . '/object?type=address&location=shared&name=shared-host1' )[1];
eq( array( status( $r ), $o1['row']['description'] ?? null, in_array( 'test-shared', (array)( $o1['model']['tag'] ?? array() ), TRUE ) ), array( 200, $d1, TRUE ),
    'undo: merged per field - the description back, the later tag stays' );
// the object window: its XML and its history (the commits that changed its entry)
$h1 = $o1['history'] ?? array();
eq( array( strpos( (string)( $o1['xml'] ?? '' ), '<entry name="shared-host1">' ) === 0, $h1['path'] ?? null, $h1['commits'][0]['change']['type'] ?? null,
    $h1['commits'][1]['change']['actions'] ?? null, strpos( (string)( $h1['commits'][1]['text'] ?? '' ), '<member>test-shared</member>' ) !== FALSE ),
    array( TRUE, 'shared/address/shared-host1.xml', 'undo', 'tag-add:test-shared', TRUE ), 'object window: the XML of the object and its history with the entry after each commit' );
$tz = $bob->call( 'GET', $C2 . '/object?type=zone&location=vsys1&template=' . urlencode( 'Datacenter Master Template' ) . '&name=WAN' )[1];
eq( array( strpos( (string)( $tz['xml'] ?? '' ), '<entry name="WAN">' ) === 0, array_key_exists( 'history', (array)$tz ) && $tz['history'] === null ), array( TRUE, TRUE ), 'object window: an object of a template - its XML, no history (in _rest.xml)' );
// rules and address groups have their XML too (before: the rules of a rule read were not taken - no XML / history)
$r1 = $bob->call( 'GET', $C2 . '/objects?type=rule&ruletype=security&location=any' )[1]['rows'][0] ?? array();
$tr = $bob->call( 'GET', $C2 . '/object?' . http_build_query( array( 'type' => 'rule', 'ruletype' => 'security', 'location' => $r1['location'] ?? '', 'name' => $r1['name'] ?? '' ) ) )[1];
$tg = $bob->call( 'GET', $C2 . '/object?type=address&location=shared&name=shared-group1' )[1];
eq( array( strpos( (string)( $tr['xml'] ?? '' ), '<entry name="' . ( $r1['name'] ?? '-' ) . '"' ) === 0, is_array( $tr['history'] ?? null ), strpos( (string)( $tg['xml'] ?? '' ), '<entry name="shared-group1">' ) === 0 ),
    array( TRUE, TRUE, TRUE ), 'object window: a security rule and an address group with XML and history' );
// security profiles: the count of references, the references, XML and history (SECURITYPROFILEUTIL keeps its objects
// under 'rules' - before: "?", "not found", no XML)
$r = $alice->call( 'POST', 'projects', array( 'name' => 'Profiles' ) );
$SP = 'projects/' . $r[1]['pid'];
$r = $alice->call( 'POST', $SP . '/configs', null, array( 'sp.xml', file_get_contents( $here . '/input/securityprofiles-panorama.xml' ) ) );
$SPC = $SP . '/configs/' . $r[1]['cid'];
// security profile groups, extra columns: visibility per profile type (before: every one "visibility" - only one shown)
$r = $alice->call( 'GET', $SPC . '/objects?type=securityprofilegroup&location=any&columns=' . urlencode( 'BestPractice|Visibility|Adoption' ) );
$cols = $r[1]['columns'] ?? array();
eq( array( status( $r ), count( $cols ) === count( array_unique( $cols ) ), in_array( 'AV visibility', $cols, TRUE ), in_array( 'URL visibility', $cols, TRUE ), in_array( 'visibility', $cols, TRUE ),
    $r[1]['rows'][0]['URL adoption'] ?? null ),
    array( 200, TRUE, TRUE, TRUE, FALSE, 'yes' ), 'security profile groups: extra columns best practice / visibility / adoption per profile type' );
$rows = array_column( $alice->call( 'GET', $SPC . '/objects?type=securityprofile&securityprofiletype=any&location=any&' . http_build_query( array( 'filter' => '(name regex /-shared|-dg/)' ) ) )[1]['rows'] ?? array(), null, 'name' );
$refs = $alice->call( 'GET', $SPC . '/references?type=securityprofile&securityprofiletype=any&location=shared&name=AV-shared' );
$av = $alice->call( 'GET', $SPC . '/object?type=securityprofile&location=shared&name=AV-shared' )[1];
eq( array( $rows['AV-shared']['refcount'] ?? null, $rows['AS-dg']['refcount'] ?? null, status( $refs ), count( $refs[1]['objects'][0]['references'] ?? $refs[1]['references'] ?? array() ),
    strpos( (string)( $av['xml'] ?? '' ), '<entry name="AV-shared">' ) === 0, is_array( $av['history'] ?? null ) ),
    array( 2, 1, 200, 2, TRUE, TRUE ), 'security profiles: count of references, references (profile group, rule), XML and history' );
// the fields of the window (pan-os-php 'fields' of display): in the object, not in the list
eq( array( $av['fields']['kind'] ?? null, $av['fields']['type'] ?? null, array_keys( $av['fields']['lists'] ?? array() ), array_key_exists( 'fields', $rows['AV-shared'] ?? array() ) ),
    array( 'securityprofile', 'virus', array( 'decoder', 'application-exception', 'threat-exception', 'mlav-engine' ), FALSE ),
    'security profiles: the fields of the window (lists of the type, values, choices) in the object, not in the list' );
// an object after the first 20 of its location (before: only the first 20 objects of a location had their XML - an
// address group after 30 addresses had none); the first commit of a version is its start (subject "version …")
$r = $alice->call( 'POST', $SP . '/configs', null, array( 'many.xml', file_get_contents( $here . '/input/many-objects-panorama.xml' ) ) );
// (the start of the version is written into the history by the worker, a moment after the upload)
for( $i = 0; $i < 50; $i++ )
{
    $gl = $alice->call( 'GET', $SP . '/configs/' . $r[1]['cid'] . '/object?type=address&location=DG1&name=G-late' )[1];
    if( count( $gl['history']['commits'] ?? array() ) > 0 )
        break;
    usleep( 200000 );
}
eq( array( strpos( (string)( $gl['xml'] ?? '' ), '<entry name="G-late">' ) === 0, count( $gl['history']['commits'] ?? array() ), isset( $gl['history']['commits'][0]['change']['version'] ) ),
    array( TRUE, 1, TRUE ), 'object window: the XML of an object after the first 20 of its location; the only commit is the start of the version' );
// EDL: list type, recurring and URL in the list (before: only in the text output of pan-os-php)
$r = $alice->call( 'POST', $SP . '/configs', null, array( 'edl.xml', file_get_contents( $here . '/input/edl-firewall.xml' ) ) );
$edl = array_column( $alice->call( 'GET', $SP . '/configs/' . $r[1]['cid'] . '/objects?type=edl&location=any' )[1]['rows'] ?? array(), null, 'name' );
eq( array( $edl['EDL1']['edl-type'] ?? null, $edl['EDL1']['recurring'] ?? null, $edl['EDL2']['recurring'] ?? null, $edl['EDL2']['url'] ?? null ),
    array( 'ip', 'hourly', 'daily', 'https://lists.example.com/u.txt' ), 'EDL: list type, recurring, URL' );
// DNS rules: one per entry of a security profile - the same name in several profiles (default-paloalto-dns) is one row
// per profile, with its own count, references and XML (before: one row, "used by" of all of them)
$up = function( string $f ) use ( $alice, $SP, $here ) { $r = $alice->call( 'POST', $SP . '/configs', null, array( $f, file_get_contents( $here . '/input/' . $f ) ) ); return $SP . '/configs/' . ( $r[1]['cid'] ?? '' ); };
// NAT rule -> security rules (NatSecurityMatch): one context per device group / template stack / vsys
$NC = $up( 'nat-security-panorama.xml' );
$ns = $alice->call( 'GET', $NC . '/natsecurity?location=DG1&name=dnat-app' );
$nctx = array();
foreach( $ns[1]['directions'][0]['contexts'] ?? array() as $c )
    $nctx[$c['context']] = array_column( $c['matches'], 'rule' );
eq( array( status( $ns ), $ns[1]['kind'] ?? null, $nctx, $ns[1]['directions'][0]['contexts'][0]['matches'][0]['locationName'] ?? null,
        status( $alice->call( 'GET', $NC . '/natsecurity?location=DG1' ) ) ),
    array( 200, 'destination', array( 'device-group DG1 / template TS-A / vsys1' => array( 'allow-app' ), 'device-group DG1 / template TS-B / vsys1' => array(),
        'device-group DG1-child / template TS-A / vsys1' => array() ), 'DG1', 400 ),
    'natsecurity: the security rules of a NAT rule per firewall context; no name: 400' );
$ns = $alice->call( 'GET', $NC . '/natsecurity?location=DG1&name=dnat-port' )[1];
eq( array( array_column( $ns['directions'][0]['contexts'][0]['mismatches'] ?? array(), 'rule' ), $ns['directions'][0]['contexts'][0]['mismatches'][0]['patterns'] ?? null,
        array_key_exists( '_rule', $ns['directions'][0]['contexts'][0]['mismatches'][0] ?? array() ) ),
    array( array( 'asa-port' ), array( 'post-nat-address', 'translated-port' ), FALSE ), 'natsecurity: the allow rules to adapt (written for the traffic after the NAT), no objects in the answer' );
$DC = $up( 'dns-rules-panorama.xml' );
$dr = $alice->call( 'GET', $DC . '/objects?type=dns-rule&location=any&' . http_build_query( array( 'filter' => '(name eq default-paloalto-dns)' ) ) )[1]['rows'] ?? array();
$byP = array_column( $dr, null, 'profile' );
$ref = $alice->call( 'GET', $DC . '/references?type=dns-rule&location=shared&name=default-paloalto-dns&profile=AS-2' )[1];
$o2 = $alice->call( 'GET', $DC . '/object?type=dns-rule&location=shared&name=default-paloalto-dns&profile=AS-2' )[1];
eq( array( count( $dr ), $byP['AS-1']['action'] ?? null, $byP['AS-2']['action'] ?? null, $byP['AS-3']['location'] ?? null, $byP['AS-2']['refcount'] ?? null,
    count( $ref['objects'] ?? array() ), count( $ref['objects'][0]['references'] ?? array() ), $o2['row']['action'] ?? null, strpos( (string)( $o2['xml'] ?? '' ), '<alert/>' ) !== FALSE ),
    array( 5, 'sinkhole', 'alert', 'DG1', 1, 1, 1, 'alert', TRUE ), 'dns-rule: one row per security profile, its own count / references / XML' );
// devices: device type; a device group with its hierarchy (parents, children)
$GC = $up( 'dg-hierarchy-panorama.xml' );
$dv = array_column( $alice->call( 'GET', $GC . '/objects?type=device&location=any&devicetype=any' )[1]['rows'] ?? array(), 'type', 'name' );
$c1 = $alice->call( 'GET', $GC . '/object?type=device&location=shared&name=C1&devicetype=devicegroup' )[1]['row'] ?? array();
eq( array( $dv['TS1'] ?? null, $dv['T1'] ?? null, count( $alice->call( 'GET', $GC . '/objects?type=device&location=any&devicetype=template' )[1]['rows'] ?? array() ),
    $c1['hierarchy'] ?? null, $c1['children'] ?? null, status( $alice->call( 'GET', $GC . '/objects?type=device&location=any&devicetype=x' ) ) ),
    array( 'TemplateStack', 'Template', 1, array( 'shared', 'P', 'C1' ), array( 'G' ), 400 ), 'devices: device type; the hierarchy of a device group' );
// a certificate of a template: location shared + template (before: location <template> - "not found", count "?")
$TC = $up( 'template-certificate-panorama.xml' );
$ce = $alice->call( 'GET', $TC . '/objects?type=certificate&location=any' )[1]['rows'][0] ?? array();
$cw = $alice->call( 'GET', $TC . '/object?type=certificate&location=shared&template=T1&name=Root-CA' )[1];
eq( array( $ce['location'] ?? null, $ce['template'] ?? null, is_int( $ce['refcount'] ?? null ), strpos( (string)( $cw['xml'] ?? '' ), '<entry name="Root-CA">' ) === 0 ),
    array( 'shared', 'T1', TRUE, TRUE ), 'certificate of a template: location shared + template, count of references, XML' );
// who uses certificates / certificate profiles (CertificateUsage): SSL/TLS service profile, IKE gateway, GlobalProtect,
// SSL decryption; a certificate profile used by a template stack
$CU = $up( 'certificate-usage-firewall.xml' );
$cr = array_column( $alice->call( 'GET', $CU . '/objects?type=certificate&location=any' )[1]['rows'] ?? array(), 'refcount', 'name' );
$pr = array_column( $alice->call( 'GET', $CU . '/objects?type=certificate-profile&location=any' )[1]['rows'] ?? array(), 'refcount', 'name' );
$prr = $alice->call( 'GET', $CU . '/references?type=certificate-profile&location=shared&name=CP-Users' )[1];
$users = array_map( function( $r ) { return ( $r['class'] ?? '' ) . ':' . ( $r['name'] ?? '' ); }, $prr['objects'][0]['references'] ?? array() );
sort( $users );
eq( array( $cr['Srv-Cert'] ?? null, $cr['FWD-Trust'] ?? null, $cr['Root-CA'] ?? null, $pr['CP-Users'] ?? null, $users ),
    array( 2, 1, 1, 2, array( 'GPPortal:GP-Portal', 'IKEGateway:IKE-GW' ) ), 'certificates / certificate profiles: users counted (SSL/TLS service profile, IKE, decryption, GlobalProtect)' );
$CUP = $up( 'certificate-usage-panorama.xml' );
$pp = $alice->call( 'GET', $CUP . '/objects?type=certificate-profile&location=any' )[1]['rows'][0] ?? array();
eq( array( $pp['template'] ?? null, $pp['refcount'] ?? null ), array( 'T1', 3 ), 'certificate profile of a template: also used by a GlobalProtect gateway of a template stack' );
// "Open ↗" of a reference to an object of a template: the reference names location + template, the list of the type
// has the object with the same location + template (before: an IKE gateway of a template was not in the list at all)
$refs = $alice->call( 'GET', $CUP . '/references?type=certificate-profile&location=shared&template=T1&name=CP-Users' )[1]['objects'][0]['references'] ?? array();
$by = array();
foreach( $refs as $x )
    $by[$x['type'] ?? ''] = array( $x['location'] ?? null, $x['template'] ?? null, $x['open'] ?? null );
ksort( $by );
eq( $by, array( 'gp-gateway' => array( 'vsys1', 'TS1', TRUE ), 'gp-portal' => array( 'vsys1', 'T1', TRUE ), 'ike-gateway' => array( 'shared', 'T1', TRUE ) ),
    'references to objects of a template: location + template, each with a window ("Open ↗")' );
$found = array();
foreach( array( 'ike-gateway' => 'IKE-GW', 'gp-portal' => 'GP-Portal', 'gp-gateway' => 'GP-GW' ) as $t => $n )
{
    $rows = $alice->call( 'GET', $CUP . '/objects?type=' . $t . '&location=any&template=' . $by[$t][1] . '&filter=' . urlencode( '(name eq ' . $n . ')' ) )[1]['rows'] ?? array();
    $o = $alice->call( 'GET', $CUP . '/object?type=' . $t . '&location=' . $by[$t][0] . '&template=' . $by[$t][1] . '&name=' . $n );
    $found[$t] = array( $rows[0]['location'] ?? null, $rows[0]['template'] ?? null, status( $o ), strpos( (string)( $o[1]['xml'] ?? '' ), '<entry name="' . $n . '"' ) === 0 );
}
eq( $found, array( 'ike-gateway' => array( 'shared', 'T1', 200, TRUE ), 'gp-portal' => array( 'vsys1', 'T1', 200, TRUE ), 'gp-gateway' => array( 'vsys1', 'TS1', 200, TRUE ) ),
    'objects of a template: in the list (location=any + template) with location + template, the window with XML' );
// devices: connections (template stack: templates + firewalls, firewall: device group + stack + templates, log
// collectors), count of references and XML of device groups / template stacks
$DV = $up( 'devices-panorama.xml' );
$dev = function( $dt ) use ( $alice, $DV ) {
    $r = array();
    foreach( $alice->call( 'GET', $DV . '/objects?type=device&devicetype=' . $dt . '&location=any' )[1]['rows'] ?? array() as $x )
        $r[$x['name']] = $x;
    return $r;
};
$ts = $dev( 'templatestack' );
$md = $dev( 'manageddevice' );
$dg = $dev( 'devicegroup' );
eq( array( $ts['TS1']['templates'] ?? null, $ts['TS1']['devices'] ?? null, isset( $ts['TS1']['template'] ), $ts['TS1']['refcount'] ?? null,
    $md['001122334455']['dg'] ?? null, $md['001122334455']['templatestack'] ?? null, $md['001122334455']['templates'] ?? null, $dg['DG1']['refcount'] ?? null, $dg['DG3']['refcount'] ?? null ),
    array( array( 'T1', 'T2' ), array( '001122334455', '001122334466' ), FALSE, 2, 'DG1', 'TS1', array( 'T1', 'T2' ), 2, 0 ),
    'devices: templates and firewalls of a template stack, device group / stack / templates of a firewall, count of references' );
$one = $alice->call( 'GET', $DV . '/object?type=device&devicetype=devicegroup&location=shared&name=DG1' )[1]['row'] ?? array();
eq( array( $one['templatestacks'] ?? null, $one['stacktemplates'] ?? null ), array( array( '001122334455' => 'TS1' ), array( 'TS1' => array( 'T1', 'T2' ) ) ),
    'device group: the template stack of each firewall and the templates of the stack' );
// the level of devices, counted as the level of objects (shared = 1, top device group = 2): device group its own,
// firewall / template stack / template the levels of their device groups; filter (level …)
eq( array( $dg['DG1']['level'] ?? null, $dg['DG2']['level'] ?? null, $md['001122334466']['dglevels'] ?? null, $ts['TS1']['level'] ?? null, $ts['TS1']['dglevels'] ?? null ),
    array( 2, 3, array( 'DG2 (3)' ), array( '2', '3' ), array( 'DG1 (2)', 'DG2 (3)' ) ), 'devices: level of device groups, firewalls, template stacks' );
$lv = array();
foreach( array( 'devicegroup', 'manageddevice', 'templatestack', 'template' ) as $dt )
    foreach( $alice->call( 'GET', $DV . '/objects?type=device&devicetype=' . $dt . '&location=any&filter=' . urlencode( '(level >= 3)' ) )[1]['rows'] ?? array() as $x )
        $lv[] = $dt . ':' . $x['name'];
eq( $lv, array( 'devicegroup:DG2', 'manageddevice:001122334466', 'templatestack:TS1', 'template:T1', 'template:T2' ), 'devices: filter (level >= 3)' );
$lc = $dev( 'logcollector' );
$lcg = $dev( 'logcollectorgroup' );
eq( array( $lc['009900990099']['collectorgroups'] ?? null, $lc['009900990099']['devices'] ?? null, $lcg['LCG1']['collectors'] ?? null, $lcg['LCG1']['devices'] ?? null ),
    array( array( 'LCG1' ), array( '001122334455', '001122334466' ), array( '009900990099' ), array( '001122334455', '001122334466' ) ),
    'log collectors: collector group and the firewalls that send their logs to it (Device Log Forwarding)' );
$x = array();
foreach( array( 'devicegroup' => 'DG1', 'templatestack' => 'TS1', 'manageddevice' => '001122334455' ) as $dt => $n )
{
    $o = $alice->call( 'GET', $DV . '/object?type=device&devicetype=' . $dt . '&location=shared&name=' . $n );
    $x[$dt] = strpos( (string)( $o[1]['xml'] ?? '' ), '<entry name="' . $n . '"' ) === 0;
}
$refs = $alice->call( 'GET', $DV . '/references?type=device&devicetype=manageddevice&location=shared&name=001122334455' )[1]['objects'][0]['references'] ?? array();
$open = array();
foreach( $refs as $r )
    $open[] = ( $r['devicetype'] ?? '' ) . ':' . $r['name'] . ':' . ( empty( $r['open'] ) ? 'no' : 'open' );
sort( $open );
eq( array( $x, $open ), array( array( 'devicegroup' => TRUE, 'templatestack' => TRUE, 'manageddevice' => TRUE ),
    array( 'devicegroup:DG1:open', 'logcollectorgroup:LCG1:open', 'templatestack:TS1:open' ) ), 'devices: XML of device group / template stack, references with a window' );
// the assignments of Panorama (on the device group / template stack, as PAN-OS keeps them), from the window of the
// device group, template stack and firewall; the device group has a history (its firewalls)
$chg = function( $dt, $name, $actions ) use ( $alice, $DV ) {
    return $alice->call( 'POST', $DV . '/change', array( 'type' => 'device', 'devicetype' => $dt, 'location' => 'shared', 'filter' => '(name eq ' . $name . ')', 'actions' => $actions ) );
};
$meta = $alice->call( 'GET', 'meta' )[1]['types']['device']['actions'] ?? array();
$offered = array_keys( $meta );
sort( $offered );
eq( $offered, array( 'devicegroup-addserial', 'devicegroup-removeserial', 'devicegroup-setparentdg', 'template-add', 'template-remove', 'templatestack-addserial', 'templatestack-removeserial',
    'variable-remove', 'variable-set' ),
    'devices: only the reviewed actions (assignments) can be used in the viewer' );
$r1 = $chg( 'devicegroup', 'DG3', 'devicegroup-addserial:DG3,001122334455' );
$r2 = $chg( 'manageddevice', '001122334466', 'devicegroup-removeserial:DG2,001122334466/devicegroup-addserial:DG3,001122334466' );
$r3 = $chg( 'templatestack', 'TS2', 'template-add:T1/template-remove:T2' );
$r4 = $chg( 'manageddevice', '001122334477', 'templatestack-removeserial:TS2,001122334477/templatestack-addserial:TS1,001122334477' );
$dg = $dev( 'devicegroup' );
$ts = $dev( 'templatestack' );
$md = $dev( 'manageddevice' );
eq( array( status( $r1 ), status( $r2 ), status( $r3 ), status( $r4 ), $dg['DG3']['devices'] ?? null, $dg['DG1']['devices'] ?? null, $md['001122334466']['dg'] ?? null,
    $ts['TS2']['templates'] ?? null, $ts['TS1']['devices'] ?? null, $md['001122334477']['templatestack'] ?? null ),
    array( 200, 200, 200, 200, array( '001122334466' ), array( '001122334455' ), 'DG3', array( 'T1' ), array( '001122334455', '001122334466', '001122334477' ), 'TS1' ),
    'devices: a firewall in one device group / template stack only (moved: out of the old one, into the new one), templates of a stack' );
$h = $alice->call( 'GET', $DV . '/object?type=device&devicetype=devicegroup&location=shared&name=DG3' )[1]['history'] ?? array();
$ht = $alice->call( 'GET', $DV . '/object?type=device&devicetype=templatestack&location=shared&name=TS2' )[1]['history'] ?? array();
eq( array( $h['path'] ?? null, trim( (string)( $h['commits'][0]['text'] ?? '' ) ), count( $ht['commits'] ?? array() ) >= 2 ),
    array( 'devices/localhost.localdomain/device-group/DG3/devices/_order', '001122334466', TRUE ), 'devices: history of a device group (its firewalls) and of a template stack' );
// SCM: containers (folders) with parent, children, devices and snippets; a snippet: where it is attached
$SC = $up( 'SCM-import.xml' );
// SCM: the predefined regions (country codes) are listed at "any" and at "predefined" - not at a folder
$regionsAt = function( string $loc ) use ( $alice, $SC ) {
    $locs = array();
    foreach( $alice->call( 'GET', $SC . '/objects?type=region&location=' . rawurlencode( $loc ) )[1]['rows'] ?? array() as $x )
        $locs[$x['name']] = $x['location'] ?? null;
    return array( $locs['DE'] ?? null, count( $locs ) );
};
// SCM: location predefined as on firewall / Panorama - services, applications, …; a type without predefined objects: an empty list
$preAt = function( string $type ) use ( $alice, $SC ) {
    $r = $alice->call( 'GET', $SC . '/objects?type=' . $type . '&location=predefined' );
    $rows = $r[1]['rows'] ?? array();
    return array( status( $r ), count( $rows ), array_values( array_unique( array_column( $rows, 'location' ) ) ) );
};
eq( array( $preAt( 'service' ), $preAt( 'address' ), in_array( 'service', $alice->call( 'GET', $SC . '/locations' )[1]['predefined'] ?? array(), TRUE ) ),
    array( array( 200, 2, array( 'predefined' ) ), array( 200, 0, array() ), TRUE ),
    'SCM: location predefined lists the predefined services; for addresses an empty list, no error' );
eq( array( $regionsAt( 'any' ), $regionsAt( 'predefined' ), $regionsAt( 'All' ) ), array( array( 'predefined', 260 ), array( 'predefined', 260 ), array( null, 0 ) ),
    'SCM: predefined regions listed with location predefined at any and at predefined, not at a folder' );
$c = array();
foreach( $alice->call( 'GET', $SC . '/objects?type=device&devicetype=container&location=any' )[1]['rows'] ?? array() as $x )
    $c[$x['name']] = $x;
$sn = array();
foreach( $alice->call( 'GET', $SC . '/objects?type=device&devicetype=snippet&location=any' )[1]['rows'] ?? array() as $x )
    $sn[$x['name']] = $x;
eq( array( $c['All']['children'] ?? null, $c['All']['snippets'] ?? null, $c['Prisma Access']['parent'] ?? null, $c['Prisma Access']['clouds'] ?? null, $sn['Panorama-Shared']['containers'] ?? null ),
    array( array( 'Prisma Access', 'ngfw-shared' ), array( 'Panorama-Shared' ), 'All', array( 'Service Connections', 'Remote Networks' ), array( 'All' ) ),
    'SCM: container with child containers, cloud devices, snippets; snippet with its containers' );
$cnt = function( $loc ) use ( $alice, $SC ) { return count( $alice->call( 'GET', $SC . '/objects?type=address&location=' . urlencode( $loc ) )[1]['rows'] ?? array() ); };
eq( array( $cnt( 'ngfw-shared' ), $cnt( 'ngfw-shared:includechilddgs' ) > 0, $cnt( 'ngfw-shared:includechilddgs' ) === $cnt( 'ngfw-shared:excludemaindg' ) ), array( 0, TRUE, TRUE ),
    'SCM: a container with the containers / devices below it' );
$se = $alice->call( 'GET', $SC . '/objects?type=address&location=' . urlencode( 'DE-Berlin Office:effective' ) );
$lv = array_values( array_unique( array_map( function( $x ) { return $x['location']; }, $se[1]['rows'] ?? array() ) ) );
eq( array( status( $se ), $lv[0] ?? null, end( $lv ) ), array( 200, 'Panorama-Shared', 'DE-Berlin Office' ),
    'SCM effective view: from the snippets of All down to the folder' );
// SCM: a virus-and-wildfire-analysis profile and an URL profile of the same name in one folder (synthetic) - the list
// offers virus-and-wildfire-analysis (not virus / wildfire-analysis), the window, the references and a change of a row
// read / change exactly that profile (before: securityprofiletype "any" - the URL profile of the same name)
$sx = str_replace( "        <entry name=\"Mobile Users Container\">\n          <parent>Prisma Access</parent>\n",
    "        <entry name=\"Mobile Users Container\">\n          <parent>Prisma Access</parent>\n          <profiles>\n"
    . "            <virus-and-wildfire-analysis><entry name=\"Same-Name\"/></virus-and-wildfire-analysis>\n"
    . "            <url-filtering><entry name=\"Same-Name\"/></url-filtering>\n          </profiles>\n",
    file_get_contents( $here . '/input/SCM-import.xml' ) );
$SN = $SP . '/configs/' . ( $alice->call( 'POST', $SP . '/configs', null, array( 'SCM-same-name.xml', $sx ) )[1]['cid'] ?? '' );
$mu = urlencode( 'Mobile Users Container' );
$snObj = function( $st ) use ( $alice, $SN, $mu ) {
    $r = $alice->call( 'GET', $SN . '/object?type=securityprofile&securityprofiletype=' . $st . '&location=' . $mu . '&name=Same-Name' );
    return status( $r ) . ' ' . ( $r[1]['row']['type'] ?? '-' );
};
$snRef = $alice->call( 'GET', $SN . '/references?type=securityprofile&securityprofiletype=virus-and-wildfire-analysis&location=' . $mu . '&name=Same-Name' )[1]['objects'] ?? array();
$meta = $alice->call( 'GET', 'meta' )[1] ?? array();
eq( array( count( $alice->call( 'GET', $SN . '/objects?type=securityprofile&securityprofiletype=any&location=' . $mu . '&filter=' . urlencode( '(name eq Same-Name)' ) )[1]['rows'] ?? array() ),
        $snObj( 'virus-and-wildfire-analysis' ), $snObj( 'url-filtering' ), $snObj( 'virus' ), $snObj( 'wildfire-analysis' ),
        array_map( function( $o ) { return $o['class'] ?? null; }, $snRef ),
        in_array( 'virus-and-wildfire-analysis', $meta['securityprofiletypes_scm'] ?? array(), TRUE ), in_array( 'virus', $meta['securityprofiletypes_scm'] ?? array(), TRUE ),
        in_array( 'virus-and-wildfire-analysis', $meta['securityprofiletypes'] ?? array(), TRUE ), $meta['securityprofileclasses']['VirusAndWildfireProfile'] ?? null ),
    array( 2, '200 VirusAndWildfireProfile', '200 URLProfile', '200 VirusAndWildfireProfile', '200 VirusAndWildfireProfile', array( 'VirusAndWildfireProfile' ),
        TRUE, FALSE, FALSE, 'virus-and-wildfire-analysis' ),
    'SCM: virus-and-wildfire-analysis and URL profile of the same name - window and references of exactly the profile type' );
$snc = $alice->call( 'POST', $SN . '/change', array( 'type' => 'securityprofile', 'securityprofiletype' => 'virus-and-wildfire-analysis', 'location' => 'Mobile Users Container',
    'filter' => '(name eq Same-Name)', 'actions' => 'name-addprefix:x-' ) );
$snNames = array_map( function( $x ) { return $x['type'] . ':' . $x['name']; }, $alice->call( 'GET', $SN . '/objects?type=securityprofile&securityprofiletype=any&location=' . $mu
    . '&filter=' . urlencode( '(name contains Same-Name)' ) )[1]['rows'] ?? array() );
sort( $snNames );
eq( array( status( $snc ), $snNames ), array( 200, array( 'URLProfile:Same-Name', 'VirusAndWildfireProfile:x-Same-Name' ) ),
    'SCM: a change of the virus-and-wildfire-analysis profile leaves the URL profile of the same name' );
// security profile details: a change from the window (detail-entry-set / url.category-action-set) and the fields after it
$SD = $up( 'securityprofile-details.xml' );
$sdc = $alice->call( 'POST', $SD . '/change', array( 'type' => 'securityprofile', 'securityprofiletype' => 'spyware', 'location' => 'vsys1',
    'filter' => '(name eq as-1)', 'actions' => 'detail-entry-set:rule,r-critical,severity,critical+high' ) );
$sdu = $alice->call( 'POST', $SD . '/change', array( 'type' => 'securityprofile', 'securityprofiletype' => 'url-filtering', 'location' => 'vsys1',
    'filter' => '(name eq url-1)', 'actions' => 'url.category-action-set:news,block' ) );
$as = $alice->call( 'GET', $SD . '/object?type=securityprofile&securityprofiletype=spyware&location=vsys1&name=as-1' )[1];
$uf = $alice->call( 'GET', $SD . '/object?type=securityprofile&securityprofiletype=url-filtering&location=vsys1&name=url-1' )[1];
eq( array( status( $sdc ), status( $sdu ), $as['fields']['lists']['rule']['entries']['r-critical']['severity'] ?? null, $uf['fields']['categories']['news'] ?? null ),
    array( 200, 200, array( 'critical', 'high' ), 'block' ), 'security profile details: changed from the window, the fields after it' );
// EDL / schedule / log forwarding: changes as from their windows, the fields after it
$ES = $up( 'edl-schedule-logprofile.xml' );
$c1 = $alice->call( 'POST', $ES . '/change', array( 'type' => 'edl', 'location' => 'vsys1', 'filter' => '(name eq edl-domain)', 'actions' => 'recurring-set:weekly,3,monday' ) );
$c2 = $alice->call( 'POST', $ES . '/change', array( 'type' => 'schedule', 'location' => 'vsys1', 'filter' => '(name eq weekend)', 'actions' => 'range-add:weekly,sunday,08$$colon$$00-12$$colon$$00' ) );
$c3 = $alice->call( 'POST', $ES . '/change', array( 'type' => 'log-profile', 'location' => 'vsys1', 'filter' => '(name eq lf-default)', 'actions' => 'match-add:threat-high,threat,(severity geq high)' ) );
$e1 = $alice->call( 'GET', $ES . '/object?type=edl&location=vsys1&name=edl-domain' )[1]['fields'] ?? array();
$e2 = $alice->call( 'GET', $ES . '/object?type=schedule&location=vsys1&name=weekend' )[1]['fields'] ?? array();
$e3 = $alice->call( 'GET', $ES . '/object?type=log-profile&location=vsys1&name=lf-default' )[1]['fields'] ?? array();
eq( array( status( $c1 ), status( $c2 ), status( $c3 ), $e1['recurring'] ?? null, array_column( $e2['ranges'] ?? array(), 'range' ), $e3['matchList']['threat-high']['filter'] ?? null ),
    array( 200, 200, 200, array( 'interval' => 'weekly', 'at' => '03', 'day' => 'monday' ), array( '08:00-12:00', '00:00-23:59' ), '(severity geq high)' ),
    'EDL / schedule / log forwarding: changed as from their windows, the fields after it' );
// variables: the window of a firewall - the value and where it comes from; an override set from there
$VV = $up( 'variables-panorama.xml' );
$vo = $alice->call( 'GET', $VV . '/object?type=device&devicetype=manageddevice&location=shared&name=001122334455' )[1]['row'] ?? array();
$vl = $alice->call( 'GET', $VV . '/objects?type=device&devicetype=manageddevice&location=any' )[1]['rows'][0] ?? array();
$vc = $alice->call( 'POST', $VV . '/change', array( 'type' => 'device', 'devicetype' => 'manageddevice', 'location' => 'shared', 'filter' => '(name eq 001122334455)',
    'actions' => 'variable-set:$gw,ip-netmask,10.55.0.254' ) );
$vo2 = $alice->call( 'GET', $VV . '/object?type=device&devicetype=manageddevice&location=shared&name=001122334455' )[1]['row'] ?? array();
eq( array( $vo['effective']['$gw']['from'] ?? null, $vl['variables'] ?? null, isset( $vl['effective'] ), status( $vc ), $vo2['effective']['$gw']['value'] ?? null, $vo2['effective']['$gw']['own'] ?? null ),
    array( 'template stack TS1', array( '$dns', '$eth1', '$gw' ), FALSE, 200, '10.55.0.254', TRUE ), 'variables: window of a firewall (value + origin), override set; the list only names them' );
// effective view of a location (<location>:effective): the levels above it too, from the top; per name the copy that wins
$EF = $up( 'effective-panorama.xml' );
$eff = function( $base, $loc ) use ( $alice ) {
    $r = $alice->call( 'GET', $base . '/objects?type=address&location=' . urlencode( $loc ) );
    return array( status( $r ), array_map( function( $x ) { return $x['location'] . ':' . $x['name'] . ':' . $x['effective'] . ':' . $x['level']; }, $r[1]['rows'] ?? array() ) );
};
eq( $eff( $EF, 'DG2:effective' ), array( 200, array( 'shared:A1:used:1', 'shared:dup:overridden by DG2:1', 'DG1:A2:used:2', 'DG1:dup:overridden by DG2:2', 'DG2:A3:used:3', 'DG2:dup:used:3' ) ),
    'effective view: shared, parent device group, the device group - the nearest copy of a name wins' );
$axml = str_replace( '<entry name="localhost.localdomain"><log-collector>', '<entry name="localhost.localdomain"><deviceconfig><setting><management><ancestor-objects-take-precedence>yes</ancestor-objects-take-precedence></management></setting></deviceconfig><log-collector>',
    file_get_contents( $here . '/input/effective-panorama.xml' ) );
$r = $alice->call( 'POST', $SP . '/configs', null, array( 'anc.xml', $axml ) );
$AN = $SP . '/configs/' . ( $r[1]['cid'] ?? '' );
// a device group with the ones below: which copy overrides which (pan-os-php getSameNameOverrideInfo), filtered
// with the filters of pan-os-php (both sides: the overriding and the overridden copy)
$ov = $alice->call( 'GET', $EF . '/objects?type=address&location=' . urlencode( 'shared:includechilddgs' ) . '&filter=' . urlencode( '(object is.overriden) or (object is.overriding)' ) );
$ovr = array();
foreach( $ov[1]['rows'] ?? array() as $x )
    $ovr[$x['location'] . ':' . $x['name']] = array( $x['overrides'], $x['overridden in'] );
ksort( $ovr );
eq( array( status( $ov ), $ovr ), array( 200, array( 'DG1:dup' => array( array( 'shared' ), array( 'DG2' ) ), 'DG2:dup' => array( array( 'DG1', 'shared' ), array() ),
    'shared:dup' => array( array(), array( 'DG1', 'DG2' ) ) ) ), 'same name: overriding and overridden copies with the levels (includechilddgs + filters of pan-os-php)' );
// same name as the firewalls of ONE device group see it (filters is.overriden.for / is.overriding.for <location>):
// the hidden copies and the one that is used, of the levels of that device group only
$sf = function( $loc ) use ( $alice, $EF ) {
    $r = $alice->call( 'GET', $EF . '/objects?type=address&location=' . urlencode( $loc . ':effective' ) . '&filter='
        . urlencode( '(object is.overriden.for ' . $loc . ') or (object is.overriding.for ' . $loc . ')' ) );
    return array_map( function( $x ) { return $x['location'] . ':' . $x['name'] . ':' . $x['effective']; }, $r[1]['rows'] ?? array() );
};
eq( array( $sf( 'DG2' ), $sf( 'DG1' ) ), array( array( 'shared:dup:overridden by DG2', 'DG1:dup:overridden by DG2', 'DG2:dup:used' ),
    array( 'shared:dup:overridden by DG1', 'DG1:dup:used' ) ), 'same name for one device group: the hidden copies and the used one (is.overriden.for / is.overriding.for)' );
// the lookup of pan-os-php: an EDL of the same name (here in shared) comes before the address of a device group
$exml = str_replace( '<shared><address>', '<shared><external-list><entry name="A2"><type><ip><url>https://edl.example.com/list.txt</url><recurring><hourly/></recurring></ip></type></entry></external-list><address>',
    file_get_contents( $here . '/input/effective-panorama.xml' ) );
$r = $alice->call( 'POST', $SP . '/configs', null, array( 'edl.xml', $exml ) );
$ED = $SP . '/configs/' . ( $r[1]['cid'] ?? '' );
eq( $eff( $ED, 'DG2:effective' )[1][2] ?? null, 'DG1:A2:overridden by shared (EDL):2', 'effective view: an EDL of the same name wins over an address (lookup of pan-os-php)' );
$locs = $alice->call( 'GET', $AN . '/locations' )[1] ?? array();
eq( array( $locs['ancestor'] ?? null, $eff( $AN, 'DG2:effective' )[1][1] ?? null, $eff( $AN, 'DG2:effective' )[1][5] ?? null ),
    array( TRUE, 'shared:dup:used:1', 'DG2:dup:overridden by shared:3' ), 'effective view: with ancestor precedence the highest copy wins' );
// effective view + predefined (<location>:effective-predefined): the same, with the predefined objects of the type as the
// level above all - each once, 'used' unless a level of the configuration has the name (also with ancestor precedence)
$effp = function( $base, $loc, $type ) use ( $alice ) {
    $r = $alice->call( 'GET', $base . '/objects?type=' . $type . '&location=' . urlencode( $loc ) );
    return array( status( $r ), array_map( function( $x ) { return $x['location'] . ':' . $x['name'] . ':' . $x['effective'] . ':' . $x['level']; }, $r[1]['rows'] ?? array() ) );
};
eq( array( $eff( $EF, 'DG2:effective-predefined' ), $effp( $EF, 'DG2:effective-predefined', 'service' ), $effp( $EF, 'DG2:effective', 'service' ),
        $effp( $AN, 'DG2:effective-predefined', 'service' )[1], $effp( $EF, 'shared:effective-predefined', 'service' )[1] ),
    array( array( 200, array( 'shared:A1:used:2', 'shared:dup:overridden by DG2:2', 'DG1:A2:used:3', 'DG1:dup:overridden by DG2:3', 'DG2:A3:used:4', 'DG2:dup:used:4' ) ),
        array( 200, array( 'predefined:service-http:used:1', 'predefined:service-https:used:1' ) ), array( 200, array() ),
        array( 'predefined:service-http:used:1', 'predefined:service-https:used:1' ), array( 'predefined:service-http:used:1', 'predefined:service-https:used:1' ) ),
    'effective view + predefined: addresses as in the effective view (no predefined ones), services with the predefined ones on top, each once; also at shared' );
$r = $alice->call( 'GET', $SC . '/objects?type=service&location=' . urlencode( 'DE-Berlin Office:effective-predefined' ) );
$pre = array_values( array_filter( $r[1]['rows'] ?? array(), function( $x ) { return ( $x['location'] ?? '' ) === 'predefined'; } ) );
eq( array( status( $r ), array_column( $pre, 'name' ), array_values( array_unique( array_column( $pre, 'effective' ) ) ),
        status( $alice->call( 'GET', $SC . '/objects?type=rule&ruletype=security&location=' . urlencode( 'DE-Berlin Office:effective-predefined' ) ) ) >= 400 ),
    array( 200, array( 'service-http', 'service-https' ), array( 'used' ), TRUE ),
    'effective view + predefined on SCM: the predefined services on top of the folders; not for rules' );
// the effective view also from a cloud folder of Prisma Access, from a firewall and (with predefined) from a snippet - the
// page offers the choice for every location of SCM, not only for the containers
$got = array();
foreach( array( 'Mobile Users', 'Remote Networks', '000007777', 'Panorama-Shared' ) as $loc )
    foreach( array( 'effective', 'effective-predefined' ) as $view )
    {
        $r = $alice->call( 'GET', $SC . '/objects?type=service&location=' . urlencode( $loc . ':' . $view ) );
        $rows = $r[1]['rows'] ?? array();
        $got[$loc][$view] = array( status( $r ), count( array_filter( $rows, function( $x ) { return ( $x['location'] ?? '' ) === 'predefined'; } ) ),
            count( array_filter( $rows, function( $x ) { return !isset( $x['level'] ) || !isset( $x['effective'] ); } ) ) );
    }
$both = array( 'effective' => array( 200, 0, 0 ), 'effective-predefined' => array( 200, 2, 0 ) );
eq( array( $got, status( $alice->call( 'GET', $SC . '/objects?type=rule&ruletype=security&location=' . urlencode( 'Mobile Users:effective' ) ) ) ),
    array( array( 'Mobile Users' => $both, 'Remote Networks' => $both, '000007777' => $both, 'Panorama-Shared' => $both ), 200 ),
    'effective view (+ predefined) on SCM from a cloud folder, a firewall and a snippet: every row with its level, the predefined services only with "+ predefined"' );
// … for every object type of SCM, also the regions (the name lookup of a folder reaches the predefined regions of the
// configuration, which have no EDL store next to them)
$got = array();
foreach( array( 'region', 'edl', 'application', 'securityprofile', 'log-profile', 'address', 'tag', 'schedule', 'securityprofilegroup' ) as $t )
{
    $r = $alice->call( 'GET', $SC . '/objects?type=' . $t . '&location=' . urlencode( 'DE-Berlin Office:effective-predefined' ) . ( $t === 'securityprofile' ? '&securityprofiletype=any' : '' ) );
    $pre = array_values( array_filter( $r[1]['rows'] ?? array(), function( $x ) { return ( $x['location'] ?? '' ) === 'predefined'; } ) );
    $got[$t] = array( status( $r ), count( $pre ) > 0, array_values( array_unique( array_column( $pre, 'effective' ) ) ) );
}
$with = array( 200, TRUE, array( 'used' ) ); $none = array( 200, FALSE, array() );
eq( $got, array( 'region' => $with, 'edl' => $with, 'application' => $with, 'securityprofile' => $with, 'log-profile' => $with, 'address' => $none, 'tag' => $none,
    'schedule' => $none, 'securityprofilegroup' => $none ), 'effective view + predefined on SCM: every object type, the predefined ones "used"' );
// SCM tab, Prisma Access egress IP: import (92_egress-ip.json of an export, a zip of the export, a snapshot), states,
// compare, delete; live only with an egress-IP key of the user
$EG = 'projects/' . $pid;
$egJson = json_encode( array( 'request' => array( 'serviceType' => 'all', 'addrType' => 'all', 'location' => 'all' ), 'status' => 'ok', 'fetched_at' => '2026-11-01',
    'data' => array( array( 'zone' => 'Germany Central', 'address_details' => array( array( 'address' => '198.51.100.10', 'serviceType' => 'gp_gateway', 'addressType' => 'active' ),
        array( 'address' => '198.51.100.11', 'serviceType' => 'remote_network', 'addressType' => 'active' ) ) ) ) ) );
$e1 = $alice->call( 'POST', $EG . '/scm/egress', null, array( '92_egress-ip.json', $egJson, 'file' ) );
$zipf = tempnam( sys_get_temp_dir(), 'egz' );
$z = new ZipArchive();
$z->open( $zipf, ZipArchive::OVERWRITE );
$z->addFromString( '1234567890/infra/92_egress-ip.json', str_replace( '198.51.100.11', '198.51.100.12', $egJson ) );
$z->addFromString( '1234567890/remote-networks/psk-list.csv', 'secret-never-read' );
$z->close();
$e2 = $alice->call( 'POST', $EG . '/scm/egress', null, array( 'export.zip', file_get_contents( $zipf ), 'file' ) );
@unlink( $zipf );
$e3 = $alice->call( 'POST', $EG . '/scm/egress', null, array( 'x.json', '{"nothing": 1}', 'file' ) );
$el = $alice->call( 'GET', $EG . '/scm/egress' );
$ids = array_column( $el[1]['states'] ?? array(), 'id' );
$cmp = $alice->call( 'GET', $EG . '/scm/egress/' . ( $e2[1]['id'] ?? '' ) . '?compare=' . ( $e1[1]['id'] ?? '' ) );
$run = $alice->call( 'POST', $EG . '/egress-ip/runs', array( 'kid' => 'nokey' ) );
$bad = $alice->call( 'GET', $EG . '/scm/egress/' . urlencode( '../x' ) );
$del = $alice->call( 'DELETE', $EG . '/scm/egress/' . ( $e1[1]['id'] ?? '' ) );
$el2 = $alice->call( 'GET', $EG . '/scm/egress' );
eq( array( status( $e1 ), $e1[1]['count'] ?? null, status( $e2 ), status( $e3 ), count( $ids ), array_column( $cmp[1]['compare']['added'] ?? array(), 'address' ),
    array_column( $cmp[1]['compare']['removed'] ?? array(), 'address' ), status( $run ), status( $bad ), status( $del ), count( $el2[1]['states'] ?? array() ),
    in_array( 'gp_gateway', $el[1]['options']['servicetype'] ?? array(), TRUE ) ),
    array( 201, 2, 201, 400, 2, array( '198.51.100.12' ), array( '198.51.100.11' ), 400, 404, 200, 1, TRUE ),
    'SCM tab egress IP: import (JSON, zip of an export), compare of two states, delete; live only with an egress-IP key' );
// SCM tab, Prisma Access > Infrastructure: states from the export of a run (SCM import / read live: paCollect - the
// import reads area=config + the areas of the pages), as the SCM API gave them, compare (SCMPrismaAccessCompare as
// scm_pa_compare.php), delete
$paExport = function( string $jobDir, string $ts, array $shared, array $dns, array $loc ) {
    $d = $jobDir . '/scm-export/1234567890/' . $ts;
    @mkdir( $d . '/infra', 0700, TRUE );
    $eps = array();
    foreach( array( array( 'shared-infrastructure-settings', 1, $shared, FALSE ), array( 'bgp-routing', 2, array( 'backbone_routing' => 'no-asymmetric-routing' ), FALSE ),
        array( 'internal-dns-servers', 3, $dns, TRUE ), array( 'locations', 90, $loc, TRUE ) ) as list( $n, $o, $data, $list ) )
    {
        $f = 'infra/' . sprintf( '%02d', $o ) . '_' . $n . '.json';
        file_put_contents( $d . '/' . $f, json_encode( array( 'endpoint' => $n, 'area' => 'infra', 'status' => 'ok', 'data' => $data ) ) );
        $eps[] = array( 'area' => 'infra', 'order' => $o, 'name' => $n, 'file' => $f, 'status' => 'ok', 'count' => $list ? count( $data ) : 1 );
    }
    $eps[] = array( 'area' => 'config', 'name' => 'addresses', 'file' => 'config/x.json', 'status' => 'ok' );
    file_put_contents( $d . '/manifest.json', json_encode( array( 'format_version' => 6, 'areas' => array( 'config', 'infra' ), 'created_at' => '2026-11-22T20:00:00+01:00', 'endpoints' => $eps ) ) );
};
$loc = array( array( 'value' => 'germany-central', 'display' => 'Germany Central', 'region' => 'europe-west3' ), array( 'value' => 'france-north', 'display' => 'France North', 'region' => 'europe-west9' ) );
$paJob1 = $data . '/pa-job1'; $paJob2 = $data . '/pa-job2';
$paExport( $paJob1, '20261122-100000', array( 'infrastructure_subnet' => '192.0.2.0/24', 'infra_bgp_as' => '65534', 'api_key' => 'as-the-api-gave-it', 'loopback_ips' => array( '192.0.2.10' ) ),
    array( array( 'name' => 'corp', 'primary' => '10.1.1.1', 'secondary' => '10.1.1.2' ) ), $loc );
$paExport( $paJob2, '20261122-110000', array( 'infrastructure_subnet' => '192.0.2.0/24', 'infra_bgp_as' => '65535', 'loopback_ips' => array( '192.0.2.10' ) ),
    array( array( 'name' => 'corp', 'primary' => '10.1.1.1', 'secondary' => '10.1.1.3' ), array( 'name' => 'lab', 'primary' => '10.2.2.2' ) ),
    array( $loc[0], array( 'value' => 'netherlands-central', 'display' => 'Netherlands Central', 'region' => 'europe-west4' ) ) );
require_once $viewer . '/lib/ViewerApp.php';
$va = new ViewerApp( $data );
$collect = new ReflectionMethod( 'ViewerApp', 'paCollect' );
$collect->setAccessible( TRUE );
$made = array( $collect->invoke( $va, array( 'pid' => $pid ), $paJob1, '1234567890', 'aaaa1111', 'import', 'alice', 1000, array( 'infra' ) ),
    $collect->invoke( $va, array( 'pid' => $pid ), $paJob2, '1234567890', 'bbbb2222', 'live', 'alice', 2000, array( 'infra' ) ),
    $collect->invoke( $va, array( 'pid' => $pid ), $paJob2, '1234567890', 'bbbb2222', 'live', 'alice', 2000, array( 'infra' ) ) );
$pl = $alice->call( 'GET', $EG . '/scm/pa/infra' );
$pg = $alice->call( 'GET', $EG . '/scm/pa/infra/aaaa1111' );
$pairs = array();
foreach( $alice->call( 'GET', $EG . '/scm/pa/infra/aaaa1111/data/shared-infrastructure-settings' )[1]['pairs'] ?? array() as $kv )
    $pairs[$kv[0]] = $kv[1];
$pd = $alice->call( 'GET', $EG . '/scm/pa/infra/aaaa1111/data/locations' );
$pc = $alice->call( 'GET', $EG . '/scm/pa/infra/bbbb2222/compare/aaaa1111' );
$byEp = array();
foreach( array_column( $pc[1]['endpoints'] ?? array(), 'endpoint' ) as $epn )
    $byEp[$epn] = $alice->call( 'GET', $EG . '/scm/pa/infra/bbbb2222/compare/aaaa1111?ep=' . $epn )[1];
$prun = $alice->call( 'POST', $EG . '/scm-pa/runs', array( 'kid' => 'nokey', 'page' => 'infra' ) );
$pbad = $alice->call( 'GET', $EG . '/scm/pa/nopage' );
$pdlp = $alice->call( 'GET', $EG . '/scm/pa/dlp' );
eq( array( status( $pdlp ), $pdlp[1]['page'] ?? null, array_key_exists( 'endpoints', (array)$pdlp[1] ) ? $pdlp[1]['endpoints'] : 'x', in_array( 'dlp', $alice->call( 'GET', $EG )[1]['scm_areas'] ?? array(), TRUE ) ), array( 200, 'dlp', null, TRUE ),
    'SCM tab Enterprise DLP: the page of the area dlp of scm_pa_export.php ( all its endpoints ); the SCM import reads the area as well' );
$pcie = $alice->call( 'GET', $EG . '/scm/pa/cie' ); $plic = $alice->call( 'GET', $EG . '/scm/pa/licences' );
eq( array( status( $pcie ), status( $plic ), count( $pcie[1]['not_checked'] ?? array() ) > 0 && (bool)preg_grep( '/CA chains/', $pcie[1]['not_checked'] ), $plic[1]['not_checked'] ?? null,
        count( array_intersect( array( 'cie', 'tenant' ), $alice->call( 'GET', $EG )[1]['scm_areas'] ?? array() ) ) ), array( 200, 200, TRUE, array(), 2 ),
    'SCM tab Cloud Identity Engine / Licences and instances: the pages of the areas cie and tenant; the page of CIE names what no API returns ( not checked ); the SCM import reads both areas' );
$pdel = $alice->call( 'DELETE', $EG . '/scm/pa/infra/aaaa1111' );
eq( array( $made, array_column( $pl[1]['states'] ?? array(), 'id' ), array_column( $pl[1]['states'] ?? array(), 'source' ),
    $pairs['api_key'] ?? null, $pairs['infra_bgp_as'] ?? null,
    ( $pd[1]['total'] ?? null ) . '/' . ( $pg[1]['endpoints']['locations']['count'] ?? null ), isset( $pg[1]['endpoints']['addresses'] ),
    $byEp['shared-infrastructure-settings']['changed'][0]['changes'][0]['path'] ?? null, $byEp['internal-dns-servers']['only_right'] ?? null,
    $byEp['internal-dns-servers']['changed'][0]['key'] ?? null, $byEp['locations']['only_left'] ?? null, $byEp['locations']['only_right'] ?? null,
    $byEp['bgp-routing']['counts']['equal'] ?? null, status( $prun ), status( $pbad ), status( $pdel ), count( $alice->call( 'GET', $EG . '/scm/pa/infra' )[1]['states'] ?? array() ) ),
    array( array( 1, 1, 0 ), array( 'bbbb2222', 'aaaa1111' ), array( 'live', 'import' ), 'as-the-api-gave-it', '65534', '2/2', FALSE,
        'infra_bgp_as', array( 'lab' ), 'corp', array( 'france-north' ), array( 'netherlands-central' ), 1, 400, 404, 200, 1 ),
    'SCM tab Prisma Access infrastructure: states of the export of a run (as the API gave them, only the infra endpoints), compare as scm_pa_compare.php, delete; live only with an SCM key' );
// pages of plug-ins (interface 2): form blocks with defaults from the newest state of the SCM tab (bbbb2222: AS 65535)
$PGP = $EG . '/pages/pg-settings';
$pgv = $alice->call( 'GET', $PGP );
$pgInfra = $pgv[1]['blocks'][0] ?? array();
$pgBad = $alice->call( 'PUT', $PGP . '/blocks/infra', array( 'values' => array( 'subnet' => '10.0.0.1/24', 'subnet6' => 'zz', 'as' => '0', 'portal' => 'a_b',
    'pools' => array( '10.9.0.0/16', 'x' ), 'mode' => 'other', 'flag' => 'maybe', 'count' => 11, 'unknown' => 1 ) ) );
$pgOverlap = $alice->call( 'PUT', $PGP . '/blocks/infra', array( 'values' => array( 'subnet' => '10.0.0.0/24', 'as' => 65000, 'pools' => array( '10.0.0.0/24' ) ) ) );
$pgNotesFirst = $alice->call( 'PUT', $PGP . '/blocks/notes', array( 'values' => array( 'text' => 'x' ) ) );
$pgOk = $alice->call( 'PUT', $PGP . '/blocks/infra', array( 'values' => array( 'subnet' => '10.0.0.0/24', 'subnet6' => '2001:DB8::/32', 'as' => '65000',
    'portal' => 'GP.Example.com', 'pools' => array( '10.9.0.0/16', '', '10.8.0.0/16' ), 'mode' => 'new', 'flag' => TRUE, 'count' => '3' ) ) );
$pgNotes = $alice->call( 'PUT', $PGP . '/blocks/notes', array( 'values' => array( 'text' => 'cut-over on friday' ) ) );
$pgAfter = $alice->call( 'GET', $PGP );
$pgAudit = $alice->call( 'GET', $EG . '/audit' );
// another member: may read the page; saves only with write (bob's role in this project decides)
$bobRole = $bob->call( 'GET', $EG )[1]['role'] ?? 'none';
$bobPut = status( $bob->call( 'PUT', $PGP . '/blocks/notes', array( 'values' => array( 'text' => 'bob' ) ) ) );
// carol as a read member: reads the page, can not save
$alice->call( 'PUT', $EG . '/members', array( 'user' => 'carol', 'role' => 'read' ) );
$carolRw = array( status( $carol->call( 'GET', $PGP ) ), status( $carol->call( 'PUT', $PGP . '/blocks/notes', array( 'values' => array( 'text' => 'carol' ) ) ) ) );
$alice->call( 'DELETE', $EG . '/members/carol' );
$pgAuditHasValue = strpos( json_encode( $pgAudit[1] ?? array() ), 'cut-over on friday' ) !== FALSE || strpos( json_encode( $pgAudit[1] ?? array() ), '10.9.0.0' ) !== FALSE;
eq( array( status( $pgv ), $pgv[1]['title'] ?? null, array_slice( array_column( $pgv[1]['blocks'] ?? array(), 'name' ), 0, 2 ), array_column( $pgInfra['fields'] ?? array(), 'type' ),
        $pgInfra['defaults']['as']['value'] ?? null, $pgInfra['defaults']['subnet']['hint'] ?? null, isset( $pgInfra['defaults']['nosuch'] ), array_key_exists( 'saved_at', $pgInfra ) ? $pgInfra['saved_at'] : 'x',
        isset( $pgInfra['fields'][0]['check'] ) || isset( $pgInfra['check'] ) ),
    array( 200, 'Settings of tenant B', array( 'infra', 'notes' ), array( 'ipv4-cidr', 'ipv6-cidr', 'asn', 'hostname', 'list', 'select', 'bool', 'int' ),
        65535, 'tenant A: 192.0.2.0/24', FALSE, null, FALSE ),
    'plug-in page (interface 2): blocks, field types, defaults / hints of the plug-in from the newest state of the SCM tab, no callables to the browser' );
eq( array( status( $pgBad ), array_keys( (array)( $pgBad[1]['fields'] ?? array() ) ), $pgBad[1]['fields']['subnet'] ?? null, $pgBad[1]['fields']['pools'] ?? null ),
    array( 400, array( 'unknown', 'subnet', 'subnet6', 'as', 'portal', 'pools', 'mode', 'flag', 'count' ), 'not the network address of the subnet (10.0.0.0/24)', 'entry 2: an IPv4 network (a.b.c.d/n)' ),
    'plug-in page: every field checked by its type, unknown fields refused, the messages per field' );
eq( array( status( $pgOverlap ), $pgOverlap[1]['fields']['pools'] ?? null, status( $pgNotesFirst ), $pgNotesFirst[1]['fields'][''] ?? null ),
    array( 400, 'a pool must not be the infrastructure subnet', 400, 'save Infrastructure first' ), 'plug-in page: the check of the plug-in (field / whole form, with the other blocks of the page)' );
eq( array( status( $pgOk ), $pgOk[1]['values'] ?? null, status( $pgNotes ), $pgAfter[1]['blocks'][1]['values']['text'] ?? null, $pgAfter[1]['blocks'][0]['saved_by'] ?? null,
        $pgAuditHasValue, $bobPut === ( $bobRole === 'none' ? 404 : ( in_array( $bobRole, array( 'owner', 'write' ), TRUE ) ? 200 : 403 ) ), $bobRole, $carolRw, status( $alice->call( 'GET', $EG . '/pages/pg-nosuch' ) ), status( $alice->call( 'PUT', $PGP . '/blocks/nosuch', array( 'values' => array() ) ) ) ),
    array( 200, array( 'subnet' => '10.0.0.0/24', 'subnet6' => '2001:db8::/32', 'as' => 65000, 'portal' => 'gp.example.com', 'pools' => array( '10.9.0.0/16', '10.8.0.0/16' ),
        'mode' => 'new', 'flag' => TRUE, 'count' => 3 ), 200, 'cut-over on friday', 'alice', FALSE, TRUE, 'write', array( 200, 403 ), 404, 404 ),
    'plug-in page: saved in normalised form, with user; the audit log has no values; a read member can not save; unknown page / block' );
// table block: rows of the plug-in (locations of the newest SCM tab state), editable columns, stored = the changes per row
$tbl = function() use ( $alice, $PGP ) { foreach( $alice->call( 'GET', $PGP )[1]['blocks'] ?? array() as $b ) if( $b['name'] === 'pools' ) return $b; return array(); };
$t0 = $tbl();
$tBad = $alice->call( 'PUT', $PGP . '/blocks/pools', array( 'rows' => array( 'mars' => array( 'pool' => '10.1.0.0/16' ),
    'germany-central' => array( 'region' => 'x', 'pool' => '10.1.0.1/16' ), 'netherlands-central' => array( 'dns' => array( '10.1.1.1', 'nope' ) ) ) ) );
$tDup = $alice->call( 'PUT', $PGP . '/blocks/pools', array( 'rows' => array( 'germany-central' => array( 'pool' => '10.20.0.0/16' ), 'netherlands-central' => array( 'pool' => '10.20.0.0/16' ) ) ) );
$tInfra = $alice->call( 'PUT', $PGP . '/blocks/pools', array( 'rows' => array( 'germany-central' => array( 'pool' => '10.0.0.0/24' ) ) ) );
$tOk = $alice->call( 'PUT', $PGP . '/blocks/pools', array( 'rows' => array( 'germany-central' => array( 'pool' => '10.20.0.0/16', 'dns' => array( '10.1.1.1', '10.1.1.2' ), 'enabled' => FALSE ),
    'netherlands-central' => array( 'pool' => '10.21.0.0/16', 'dns' => array(), 'enabled' => TRUE ) ) ) );
$t1 = $tbl();
eq( array_column( array_filter( $t1['fields'] ?? array(), function( $f ) { return !empty( $f['lines'] ); } ), 'name' ), array( 'region' ), 'plug-in page, table: a column with "lines" (one entry per line in the page)' );
$poolsFile = function() use ( $data, $EG ) { return json_decode( (string)@file_get_contents( $data . '/projects/' . basename( $EG ) . '/plugin-pages/pg-settings/pools.json' ), TRUE )['values'] ?? null; };
$keep1 = $poolsFile();
$sumHint = null;
foreach( $alice->call( 'GET', $PGP )[1]['blocks'] ?? array() as $b ) if( $b['name'] === 'sum' ) $sumHint = $b['defaults']['ok']['hint'] ?? null;
$tBack = $alice->call( 'PUT', $PGP . '/blocks/pools', array( 'rows' => array( 'germany-central' => array( 'pool' => '', 'enabled' => TRUE ) ) ) );
$t2 = $tbl();
$keep2 = $poolsFile();
eq( array( $keep1['germany-central'] ?? null, $keep2['germany-central'] ?? null ),
    array( array( 'pool' => '10.20.0.0/16', 'dns' => array( '10.1.1.1', '10.1.1.2' ), 'enabled' => FALSE, 'value' => 'germany-central', 'region' => 'europe-west3' ),
        array( 'dns' => array( '10.1.1.1', '10.1.1.2' ), 'value' => 'germany-central', 'region' => 'europe-west3' ) ),
    'plug-in page, table with "keep": a saved row is stored with its other columns (the plug-in can give it again); a change taken back is not stored' );
eq( array( $t0['key'] ?? null, array_column( $t0['rows'] ?? array(), 'key' ), $t0['rows'][1]['value']['region'] ?? null, array_column( array_filter( $t0['fields'] ?? array(), function( $f ) { return $f['edit']; } ), 'name' ),
        status( $tBad ), array_keys( (array)( $tBad[1]['fields'] ?? array() ) ) ),
    array( 'value', array( 'germany-central', 'netherlands-central' ), 'europe-west4', array( 'pool', 'dns', 'enabled' ),
        400, array( 'mars', 'germany-central/region', 'germany-central/pool', 'netherlands-central/dns' ) ),
    'plug-in page, table: rows of the plug-in (SCM tab), editable columns; unknown row / not editable column / type errors per cell' );
eq( array( $tDup[1]['fields']['netherlands-central/pool'] ?? null, $tInfra[1]['fields']['germany-central/pool'] ?? null, status( $tOk ),
        $t1['rows'][0]['value'] ?? null, $t1['rows'][0]['changed'] ?? null, array_key_exists( 'pool', $t1['rows'][0]['source'] ?? array() ) ? $t1['rows'][0]['source']['pool'] : 'x', $t1['rows'][1]['changed'] ?? null, $sumHint ),
    array( 'used by germany-central', 'the infrastructure subnet', 200,
        array( 'value' => 'germany-central', 'region' => 'europe-west3', 'pool' => '10.20.0.0/16', 'dns' => array( '10.1.1.1', '10.1.1.2' ), 'enabled' => FALSE ),
        array( 'pool', 'dns', 'enabled' ), null, array( 'pool' ), '2 pools set' ),
    'plug-in page, table: check of the plug-in per cell (with another block), stored are the changes only, value of the plug-in kept, rows() for other blocks' );
eq( array( status( $tBack ), $t2['rows'][0]['changed'] ?? null, array_key_exists( 'pool', $t2['rows'][0]['value'] ?? array() ) ? $t2['rows'][0]['value']['pool'] : 'x', $t2['rows'][1]['value']['pool'] ?? null ),
    array( 200, array( 'dns' ), null, '10.21.0.0/16' ), 'plug-in page, table: the value of the plug-in again removes the change; rows not sent keep theirs' );
// project type of a plug-in (interface 2): roles, each bound by its first import / read; writing only into a role
// with "write"; pages of a project type only in such a project
$r = $alice->call( 'POST', 'projects', array( 'name' => 'Tenant migration' ) );
$TM = 'projects/' . $r[1]['pid'];
$tmPid = $r[1]['pid'];
$alice->call( 'PUT', $TM . '/members', array( 'user' => 'bob', 'role' => 'write' ) );
$tmMeta = $alice->call( 'GET', 'meta' )[1]['plugins'] ?? array();
$tmNoType = status( $alice->call( 'GET', $TM . '/pages/pg-mig' ) );
$tmBob = status( $bob->call( 'PUT', $TM . '/type', array( 'type' => 'pg-tmig' ) ) );
$tmBad = status( $alice->call( 'PUT', $TM . '/type', array( 'type' => 'pg-nosuch' ) ) );
$tmSet = $alice->call( 'PUT', $TM . '/type', array( 'type' => 'pg-tmig' ) );
$tmPage = $alice->call( 'GET', $TM . '/pages/pg-mig' );
$tmOther = status( $alice->call( 'GET', $EG . '/pages/pg-mig' ) );
// the binding of the roles (as the runs of the import / SCM tab / egress use it)
$vaR = new ViewerApp( $data );
$m = array();
foreach( array( 'bindRole', 'bindSet', 'writeAllowed', 'bindFits' ) as $fn )
{
    $m[$fn] = new ReflectionMethod( 'ViewerApp', $fn );
    $m[$fn]->setAccessible( TRUE );
}
$tmRow = function() use ( $data, $tmPid ) { $db = new PDO( 'sqlite:' . $data . '/viewer.sqlite' ); $st = $db->prepare( 'SELECT * FROM projects WHERE pid = ?' ); $st->execute( array( $tmPid ) ); return $st->fetch( PDO::FETCH_ASSOC ); };
$role = function( $kind, $target, $role ) use ( $m, $tmRow ) {
    try { return $m['bindRole']->invoke( null, $tmRow(), $kind, $target, $role ); }
    catch( ViewerException $e ) { return 'refused: ' . substr( $e->getMessage(), 0, 30 ); }
};
$b1 = array( $role( 'scm', '111', null ), $role( 'scm', '111', 'source' ), $role( 'panos', 'fw1', 'source' ), $role( 'scm', '111', 'nosuch' ) );
$m['bindSet']->invoke( $vaR, $tmPid, 'scm', '111', 'source' );
$b2 = array( $role( 'scm', '111', null ), $role( 'scm', '111', 'target' ), $role( 'scm', '222', null ), $role( 'scm', '222', 'source' ), $role( 'scm', '222', 'target' ) );
$m['bindSet']->invoke( $vaR, $tmPid, 'scm', '111', 'target' );          // the tenant of another role: not bound twice
$m['bindSet']->invoke( $vaR, $tmPid, 'scm', '222', null );              // no role: nothing
$b3r = json_decode( $tmRow()['roles'], TRUE )['target'] ?? array();
$b3 = array_key_exists( 'target', $b3r ) ? $b3r['target'] : 'x';
$m['bindSet']->invoke( $vaR, $tmPid, 'scm', '222', 'target' );
$p3 = $tmRow();
$b4 = array( $role( 'scm', '222', null ), $role( 'scm', '333', 'source' ), $role( 'scm', '333', null ),
    $m['writeAllowed']->invoke( null, $p3, 'scm', '222' ), $m['writeAllowed']->invoke( null, $p3, 'scm', '111' ), $m['writeAllowed']->invoke( null, $p3, 'scm', '333' ),
    $m['bindFits']->invoke( null, $p3, 'scm', '111' ), $m['bindFits']->invoke( null, $p3, 'scm', '333' ) );
$tmProj = $alice->call( 'GET', $TM );
$tmHint = $alice->call( 'GET', $TM . '/pages/pg-mig' )[1]['blocks'][1]['defaults']['note']['hint'] ?? null;
$tmAgain = status( $alice->call( 'PUT', $TM . '/type', array( 'type' => null ) ) );
$tmReset = status( $alice->call( 'DELETE', $TM . '/binding' ) );
$tmAfter = array_column( $alice->call( 'GET', $TM )[1]['type']['roles'] ?? array(), 'target' );
$alice->call( 'DELETE', $TM . '/members/bob' );
eq( array( array_keys( $tmMeta['projectTypes'] ?? array() ), array_column( $tmMeta['projectTypes']['pg-tmig']['roles'] ?? array(), 'name' ), $tmMeta['pages']['pg-mig']['types'] ?? null,
        $tmNoType, $tmBob, $tmBad, status( $tmSet ), $tmSet[1]['type']['key'] ?? null, array_column( $tmSet[1]['type']['roles'] ?? array(), 'target' ), status( $tmPage ), $tmOther ),
    array( array( 'mx-check', 'pg-tmig' ), array( 'source', 'target' ), array( 'pg-tmig' ), 404, 403, 400, 200, 'pg-tmig', array( null, null ), 200, 404 ),
    'project type: in meta; set by the owner (not by a write member, only a known type); its page only in such a project' );
eq( array( $b1, $b2, $b3 ),
    array( array( 'refused: role: this project has the rol', 'source', 'refused: the role source is for an SCM ', 'refused: role: one of source, target' ),
        array( 'source', 'refused: this tenant TSG 111 is bound t', 'refused: role: this project has the rol', 'refused: the role source is bound to 11', 'target' ), null ),
    'project type: a run takes the role bound to its tenant, or a free role chosen for it; one tenant for one role only' );
eq( array( $b4, array_column( $tmProj[1]['type']['roles'] ?? array(), 'target' ), array_column( $tmProj[1]['type']['roles'] ?? array(), 'write' ), $tmHint, $tmAgain, $tmReset, $tmAfter ),
    array( array( 'target', 'refused: the role source is bound to 11', 'refused: this project has no free role ', TRUE, FALSE, FALSE, TRUE, FALSE ),
        array( '111', '222' ), array( FALSE, TRUE ), 'A: 111, B: 222, write B: yes, infra of A: null, export of A: null', 409, 200, array( null, null ) ),
    'project type: writing only into the role with write; keys / files only of the tenants of the roles; the plug-in reads the roles; the type stays once bound; the administrator releases the roles' );
// a run type of a plug-in reads the project (ViewerPluginRun): roleExport() - the JSON export of the newest import of
// the tenant of a role, result() - a JSON result file of the newest finished run of another run type of the plug-in
$syNoType = $alice->call( 'POST', $EG . '/pg-cmp/runs', array() );
$syUnbound = $alice->call( 'POST', $TM . '/pg-cmp/runs', array() );
$m['bindSet']->invoke( $vaR, $tmPid, 'scm', '1234567801', 'source' );
$m['bindSet']->invoke( $vaR, $tmPid, 'scm', '1234567802', 'target' );
$syNoImport = $alice->call( 'POST', $TM . '/pg-cmp/runs', array() );
// an import as the job runner leaves it: the run (done) and its export scm-export/<TSG>/<time> (synthetic)
$syDb = new PDO( 'sqlite:' . $data . '/viewer.sqlite' );
$syProjectId = (int)$syDb->query( "SELECT id FROM projects WHERE pid = '" . $tmPid . "'" )->fetchColumn();
$syAliceId = (int)$syDb->query( "SELECT id FROM users WHERE name = 'alice'" )->fetchColumn();
$syImport = function( string $tsg, int $finished, array $subnets, string $type = 'import' ) use ( $syDb, $syProjectId, $syAliceId, $data, $tmPid ) {
    $jid = bin2hex( random_bytes( 16 ) );
    $syDb->prepare( "INSERT INTO jobs (jid, project_id, config_id, user_id, type, args, state, created, started, finished) VALUES (?,?,?,?,?,?,?,?,?,?)" )
        ->execute( array( $jid, $syProjectId, 0, $syAliceId, $type, json_encode( array( 'x-import-key=k', 'x-import-target=scm:' . $tsg ) ), 'done', $finished - 5, $finished - 5, $finished ) );
    $d = $data . '/projects/' . $tmPid . '/jobs/' . $jid . '/scm-export/' . $tsg . '/20261228-100000';
    mkdir( $d . '/remote-networks', 0700, TRUE );
    file_put_contents( $d . '/remote-networks/07_remote-networks.json', json_encode( array( 'endpoint' => 'remote-networks', 'area' => 'remote-networks', 'status' => 'ok',
        'data' => array( array( 'id' => 'r-' . $tsg, 'name' => 'RN-1', 'folder' => 'Remote Networks', 'region' => 'eu-central-1', 'subnets' => $subnets ) ) ) ) );
    file_put_contents( $d . '/manifest.json', json_encode( array( 'format_version' => 8, 'tsg_id' => $tsg, 'areas' => array( 'remote-networks' ), 'created_at' => '2026-12-28T10:00:00+01:00',
        'endpoints' => array( array( 'area' => 'remote-networks', 'order' => 7, 'name' => 'remote-networks', 'file' => 'remote-networks/07_remote-networks.json', 'status' => 'ok', 'count' => 1,
            'url' => '/sse/config/v1/remote-networks' ) ) ) ) );
    return $jid;
};
$syA1 = $syImport( '1234567801', time() - 300, array( '10.1.0.0/24', '10.2.0.0/24' ) );
$syOnlyA = $alice->call( 'POST', $TM . '/pg-cmp/runs', array() );
$syB1 = $syImport( '1234567802', time() - 200, array( '10.1.0.0/24' ) );
// "Read live" of the SCM tab reads no configuration: its export is not taken, however new
$syImport( '1234567801', time() - 10, array( '10.9.0.0/24' ), 'scm-pa' );
$syHint = $alice->call( 'GET', $TM . '/pages/pg-mig' )[1]['blocks'][1]['defaults']['note']['hint'] ?? '';
$syNoCmp = $alice->call( 'POST', $TM . '/pg-next/runs', array() );
$syRun1 = $alice->call( 'POST', $TM . '/pg-cmp/runs', array() );
$syRun1Done = waitRun( $alice, $TM . '/runs/' . ( $syRun1[1]['jid'] ?? '' ) );
$syFiles1 = array_column( $syRun1Done[1]['files'] ?? array(), 'name' );
$syDiff1 = json_decode( (string)@file_get_contents( $data . '/projects/' . $tmPid . '/jobs/' . ( $syRun1[1]['jid'] ?? '' ) . '/compare/diff.json' ), TRUE );
// a newer import of tenant A: the next run takes it
$syA2 = $syImport( '1234567801', time() - 100, array( '10.1.0.0/24' ) );
$syRun2 = $alice->call( 'POST', $TM . '/pg-cmp/runs', array() );
$syRun2Done = waitRun( $alice, $TM . '/runs/' . ( $syRun2[1]['jid'] ?? '' ) );
$syDiff2 = json_decode( (string)@file_get_contents( $data . '/projects/' . $tmPid . '/jobs/' . ( $syRun2[1]['jid'] ?? '' ) . '/compare/diff.json' ), TRUE );
// the result of the newest compare run for another run type (here as name-map=: the compare refuses a JSON file by its
// path - the job runner let the argument through and gave the run the file of this project)
$syNext = $alice->call( 'POST', $TM . '/pg-next/runs', array() );
$syNextDone = waitRun( $alice, $TM . '/runs/' . ( $syNext[1]['jid'] ?? '' ) );
$syNextLog = (string)$alice->call( 'GET', $TM . '/runs/' . ( $syNext[1]['jid'] ?? '' ) . '/files/run.log' )[1];
$syBadRes = $alice->call( 'POST', $TM . '/pg-badres/runs', array() );
$syBadRun = $alice->call( 'POST', $TM . '/pg-badrun/runs', array() );
// the export of the import is gone before the job runner takes the run: the run fails, nothing else is read
$syGone = $syImport( '1234567801', time() - 50, array( '10.1.0.0/24' ) );
$syArg = function( $r, $name ) { foreach( (array)( $r[1]['args'] ?? array() ) as $a ) if( strpos( $a, $name . '=' ) === 0 ) return substr( $a, strlen( $name ) + 1 ); return null; };
eq( array( status( $syNoType ), substr( $syNoType[1]['error'] ?? '', 0, 46 ), status( $syUnbound ), substr( $syUnbound[1]['error'] ?? '', 0, 44 ), status( $syNoImport ), substr( $syNoImport[1]['error'] ?? '', 0, 37 ),
        status( $syOnlyA ), substr( $syOnlyA[1]['error'] ?? '', 0, 37 ), status( $syNoCmp ), substr( $syNoCmp[1]['error'] ?? '', 0, 34 ) ),
    array( 409, 'this run needs a project with the role "source', 409, 'the role Tenant A is not bound to a tenant y', 409, 'no import of Tenant A (TSG 1234567801',
        409, 'no import of Tenant B (TSG 1234567802', 409, 'no finished run "Compare A with B"' ),
    'plug-in run reads the project: refused with what is missing - no such role, role not bound, no import of a role, no run to take the result of' );
eq( array( status( $syRun1 ), $syArg( $syRun1, 'left' ), $syArg( $syRun1, 'right' ), $syRun1Done[1]['state'] ?? null, in_array( 'compare/diff.json', $syFiles1, TRUE ), in_array( 'compare/DIFF_REPORT.md', $syFiles1, TRUE ),
        $syDiff1['left']['tsg_id'] ?? null, $syDiff1['right']['tsg_id'] ?? null, $syDiff1['summary']['areas']['remote-networks']['changed'] ?? null,
        strpos( $syHint, '"jid":"' . $syA1 . '"' ) !== FALSE && strpos( $syHint, '"areas":["remote-networks"]' ) !== FALSE && strpos( $syHint, 'scm-export' ) === FALSE ),
    array( 202, '%PROJECT%/jobs/' . $syA1 . '/scm-export/1234567801/20261228-100000', '%PROJECT%/jobs/' . $syB1 . '/scm-export/1234567802/20261228-100000', 'done', TRUE, TRUE,
        '1234567801', '1234567802', 1, TRUE ),
    'plug-in run reads the project: the export of the newest import of each role (not of "Read live") for type=scm-compare, its result in the folder of the run; a page reads which import it is, never a path' );
eq( array( $syArg( $syRun2, 'left' ), $syRun2Done[1]['state'] ?? null, $syDiff2['summary']['identical'] ?? null,
        status( $syNext ), $syArg( $syNext, 'name-map' ), $syNextDone[1]['state'] ?? null, strpos( $syNextLog, '/jobs/' . ( $syRun2[1]['jid'] ?? 'x' ) . "/compare/diff.json has no column 'area'" ) !== FALSE,
        status( $syBadRes ), status( $syBadRun ) ),
    array( '%PROJECT%/jobs/' . $syA2 . '/scm-export/1234567801/20261228-100000', 'done', TRUE,
        202, '%PROJECT%/jobs/' . ( $syRun2[1]['jid'] ?? 'x' ) . '/compare/diff.json', 'failed', TRUE, 500, 500 ),
    'plug-in run reads the project: a newer import is taken; result() gives the file of the newest finished run of the named run type (only a .json of a run type of the plug-in)' );
// the job runner checks the argument again: an export that is gone, a path that is not an export / a result file
$syQueue = function( array $args ) use ( $syDb, $syProjectId, $syAliceId ) {
    $jid = bin2hex( random_bytes( 16 ) );
    $syDb->prepare( "INSERT INTO jobs (jid, project_id, config_id, user_id, type, args, state, created) VALUES (?,?,?,?,?,?,?,?)" )
        ->execute( array( $jid, $syProjectId, 0, $syAliceId, 'pg-cmp', json_encode( $args ), 'queued', time() ) );
    return $jid;
};
$syStates = array();
foreach( array( 'gone' => 'left=%PROJECT%/jobs/' . $syGone . '/scm-export/1234567801/20261228-000000', 'hidden' => 'left=%PROJECT%/jobs/' . $syGone . '/.sensitive/psk.json',
    'up' => 'left=%PROJECT%/jobs/' . $syGone . '/scm-export/1234567801/../../x.json', 'db' => 'left=%PROJECT%/../../viewer.sqlite' ) as $k => $a )
{
    $jid = $syQueue( array( $a ) );
    $st = waitRun( $alice, $TM . '/runs/' . $jid );
    $syStates[$k] = array( $st[1]['state'] ?? null, substr( $st[1]['error'] ?? '', 0, 22 ) );
}
eq( $syStates, array_fill_keys( array( 'gone', 'hidden', 'up' ), array( 'failed', 'an input of the run (a' ) ) + array( 'db' => array( 'failed', 'a version of the run d' ) ),
    'plug-in run reads the project: the job runner takes only an export folder of an import / a .json result file of a run of this project - not one that is gone, no hidden file, no path out of the run' );
// a review block (pages of plug-ins): the items of the newest result of a run with before / after, each approved or not
$rvBlock = function( $client ) use ( $TM ) { foreach( $client->call( 'GET', $TM . '/pages/pg-mig' )[1]['blocks'] ?? array() as $b ) if( $b['name'] === 'rv' ) return $b; return null; };
$rvPut = function( $client, array $in ) use ( $TM ) { return $client->call( 'PUT', $TM . '/pages/pg-mig/blocks/rv', $in ); };
$rv0 = $rvBlock( $alice );
$rvItems = array_column( $rv0['items'] ?? array(), null, 'id' );
eq( array( $rv0['kind'] ?? null, $rv0['plan']['jid'] ?? null, $rv0['token'] ?? null, $rv0['head'] ?? null, $rv0['counts'] ?? null, array_keys( $rvItems ),
        $rvItems['op-1']['group'] ?? null, $rvItems['op-6']['group'] ?? null, array_key_exists( 'tone', $rvItems['op-5'] ?? array() ) ? $rvItems['op-5']['tone'] : 'x',
        array_map( function( $i ) { return $i['locked']; }, $rvItems ),
        $rv0['excluded'] ?? null, array_column( $rv0['sections'] ?? array(), 'title' ), $rv0['sections'][0]['rows'] ?? null, $rv0['sections'][1]['lines'] ?? null ),
    array( 'review', $syRun2[1]['jid'] ?? 'x', ( $syRun2[1]['jid'] ?? 'x' ) . ':' . hash_file( 'sha256', $data . '/projects/' . $tmPid . '/jobs/' . ( $syRun2[1]['jid'] ?? 'x' ) . '/compare/diff.json' ),
        array( array( 'label' => 'Left', 'value' => 'TSG 1234567801', 'sub' => 'B: 1234567802' ) ), array( 'items' => 6, 'approvable' => 3, 'approved' => 0 ),
        array( 'op-1', 'op-2', 'op-3', 'op-4', 'op-5', 'op-6' ), array( 'area one', 'folder x' ), array( 'items' ), null,
        array( 'op-1' => null, 'op-2' => null, 'op-3' => 'op-9 is blocked: secret missing', 'op-4' => 'needs op-3, which can not be approved', 'op-5' => 'needs op-77, which is not part of this review', 'op-6' => null ),
        array( array( 'group' => 'infra / locations', 'badge' => 'create', 'reason' => 'read-only', 'count' => 2, 'names' => array( 'one', 'two' ) ) ), array( 'Exceptions', 'Warnings' ),
        array( array( 'built-in', 'spn_name' ) ), array( 'w1' ) ),
    'review block: the newest result of the run, the items of the plug-in checked (groups of two levels, unknown tone dropped); an item that needs a locked or missing one is locked; nothing approved at first' );
$rvF = array_column( $rvItems['op-1']['fields'] ?? array(), null, 'name' );
eq( array( $rvF['subnets']['before'] ?? null, $rvF['subnets']['after'] ?? null, array_key_exists( 'before', $rvF['nested'] ?? array() ) ? $rvF['nested']['before'] : 'x', strpos( (string)( $rvF['nested']['after'] ?? '' ), '"b": true' ) !== FALSE, $rvF['nested']['hint'] ?? null,
        strlen( (string)( $rvF['long']['before'] ?? '' ) ), $rvF['long']['kept'] ?? null, $rvItems['op-2']['values'] ?? null, $rvItems['op-2']['values_title'] ?? null ),
    array( array( '10.1.0.0/24', '10.2.0.0/24' ), array( '10.1.0.0/24' ), null, TRUE, 'left_only', 4000, TRUE, array( array( 'name' => 'name', 'value' => 'second' ) ), 'New' ),
    'review block: a list of plain values stays a list (the page marks what leaves / comes), nested values as text, a long value is cut, a kept field is marked' );
// approve: with what the item needs; refused: locked, unknown, both at once, nothing, a read member, a stale page
$alice->call( 'PUT', $TM . '/members', array( 'user' => 'carol', 'role' => 'read' ) );
$rvRead = $carol->call( 'PUT', $TM . '/pages/pg-mig/blocks/rv', array( 'approve' => array( 'op-6' ) ) );
$alice->call( 'DELETE', $TM . '/members/carol' );
$rvBad = $rvPut( $alice, array( 'approve' => array( 'op-3', 'op-4', 'nope', 'op-6' ), 'clear' => array( 'op-6' ) ) );
$rvNone = $rvPut( $alice, array( 'approve' => array() ) );
$rvStale = $rvPut( $alice, array( 'plan' => 'x:y', 'approve' => array( 'op-6' ) ) );
$rvAfterBad = $rvBlock( $alice )['counts']['approved'] ?? null;
$rv1 = $rvPut( $alice, array( 'plan' => $rv0['token'] ?? '', 'approve' => array( 'op-1' ) ) );
$rv1i = array_column( $rv1[1]['items'] ?? array(), null, 'id' );
$rv2 = $rvPut( $alice, array( 'approve' => array( 'op-6' ) ) );
// taking back what another one needs takes that one back as well
$rv3 = $rvPut( $alice, array( 'clear' => array( 'op-2' ) ) );
$rv3i = array_column( $rv3[1]['items'] ?? array(), null, 'id' );
eq( array( status( $rvRead ), status( $rvBad ), $rvBad[1]['fields'] ?? null, status( $rvNone ), status( $rvStale ), $rvAfterBad ),
    array( 403, 400, array( 'nope' => 'not an item of this review', 'op-6' => 'approve and clear at once', 'op-3' => 'can not be approved: op-9 is blocked: secret missing',
        'op-4' => 'can not be approved: needs op-3, which can not be approved' ), 400, 409, 0 ),
    'review block: a read member approves nothing; locked / unknown items, approve and clear at once, an empty request and a page of an older result are refused - nothing is stored' );
eq( array( status( $rv1 ), $rv1[1]['counts'] ?? null, $rv1i['op-1']['approved']['by'] ?? null, $rv1i['op-2']['approved']['by'] ?? null, abs( ( $rv1i['op-1']['approved']['at'] ?? 0 ) - time() ) < 60, array_key_exists( 'approved', $rv1i['op-6'] ?? array() ) ? $rv1i['op-6']['approved'] : 'x',
        $rv2[1]['counts']['approved'] ?? null, status( $rv3 ), $rv3[1]['counts']['approved'] ?? null, array_key_exists( 'approved', $rv3i['op-1'] ?? array() ) ? $rv3i['op-1']['approved'] : 'x', $rv3i['op-6']['approved']['by'] ?? null, $rv3[1]['saved_by'] ?? null ),
    array( 200, array( 'items' => 6, 'approvable' => 3, 'approved' => 2 ), 'alice', 'alice', TRUE, null, 3, 200, 1, null, 'alice', 'alice' ),
    'review block: approving an item approves what it needs, with name and time; taking back what another item needs takes that one back as well' );
// four eyes (owner): the person who made the result does not approve it, but can take an approval back; another member approves
$alice->call( 'PUT', $TM . '/members', array( 'user' => 'bob', 'role' => 'write' ) );
$alice->call( 'PUT', $TM . '/approvals', array( 'four_eyes' => TRUE ) );
$rvFe = $rvPut( $alice, array( 'approve' => array( 'op-2' ) ) );
$rvFeClear = $rvPut( $alice, array( 'clear' => array( 'op-6' ) ) );
$rvBob = $rvPut( $bob, array( 'approve' => array( 'op-1', 'op-6' ) ) );
$rvBobI = array_column( $rvBob[1]['items'] ?? array(), null, 'id' );
// a new result of the run: the approvals of the older one do not count for it
$syRun3 = $alice->call( 'POST', $TM . '/pg-cmp/runs', array() );
waitRun( $alice, $TM . '/runs/' . ( $syRun3[1]['jid'] ?? '' ) );
$rvNew = $rvBlock( $alice );
$rvOld = $rvPut( $bob, array( 'plan' => $rv0['token'] ?? '', 'approve' => array( 'op-6' ) ) );
eq( array( status( $rvFe ), $rvFe[1]['error'] ?? null, status( $rvFeClear ), $rvFeClear[1]['counts']['approved'] ?? null, $rvFeClear[1]['four_eyes'] ?? null,
        status( $rvBob ), $rvBob[1]['counts']['approved'] ?? null, array( $rvBobI['op-1']['approved']['by'] ?? null, $rvBobI['op-2']['approved']['by'] ?? null, $rvBobI['op-6']['approved']['by'] ?? null ),
        $rvNew['plan']['jid'] ?? null, $rvNew['counts']['approved'] ?? null, status( $rvOld ) ),
    array( 403, 'four eyes: approved by another person than the one who made the plan', 200, 0, TRUE, 200, 3, array( 'bob', 'bob', 'bob' ), $syRun3[1]['jid'] ?? 'x', 0, 409 ),
    'review block: four eyes - the planner takes back but does not approve, another member approves; a new result of the run starts without approvals, a page of the older one is refused' );
$alice->call( 'PUT', $TM . '/approvals', array( 'four_eyes' => FALSE ) );
$alice->call( 'DELETE', $TM . '/members/bob' );
// a run type of a plug-in that reaches the tenant of a role ('tenant') and takes a review block as its approval: the own
// SCM key of the person, the network rules, in= set by the viewer; 'needs' (a run before), 'once' (one run per result)
$tnNothing = $alice->call( 'POST', $TM . '/pg-dry/runs', array() );
$rvPut( $alice, array( 'approve' => array( 'op-6' ) ) );
$tnNoKey = $alice->call( 'POST', $TM . '/pg-dry/runs', array() );
$tnKey = $alice->call( 'POST', 'keys', array( 'kind' => 'scm', 'target' => '1234567802', 'client_id' => 'synthetic-client-0001', 'client_secret' => 'Synthetic-Secret-0001' ) );
$tnNoNet = $alice->call( 'POST', $TM . '/pg-dry/runs', array() );
$alice->call( 'PUT', 'network', array( 'enabled' => TRUE, 'allow' => 'tsg:1234567802' ) );
$tnNoProjectNet = $alice->call( 'POST', $TM . '/pg-dry/runs', array() );
$alice->call( 'PUT', $TM . '/network', array( 'enabled' => TRUE ) );
$tnSendEarly = $alice->call( 'POST', $TM . '/pg-send/runs', array() );
$tnFinEarly = $alice->call( 'POST', $TM . '/pg-fin/runs', array() );
// a file the viewer builds from a page for a run
$pfRun = $alice->call( 'POST', $TM . '/pg-pf/runs', array() );
$pfArg = implode( ' ', array_filter( (array)( $pfRun[1]['args'] ?? array() ), function( $a ) { return strpos( $a, 'name-map=' ) === 0; } ) );
$pfDoc = preg_match( '#^name-map=%PROJECT%/(plugin-pages/pg-mig/inputs/[0-9a-f]{32}\.json)$#', $pfArg, $pfM ) ? json_decode( (string)@file_get_contents( $data . '/projects/' . $tmPid . '/' . $pfM[1] ), TRUE ) : null;
$pfDone = waitRun( $alice, $TM . '/runs/' . ( $pfRun[1]['jid'] ?? '' ) );
$pfNone = $alice->call( 'POST', $TM . '/pg-pfnone/runs', array() );
waitRun( $alice, $TM . '/runs/' . ( $pfNone[1]['jid'] ?? '' ) );
$pfBad = $alice->call( 'POST', $TM . '/pg-pfbad/runs', array() );
// the secret store of a plug-in in a project: what a run with 'store' => 'write' leaves in its store folder is kept
// encrypted with the project; every run with 'store' gets it plain in its hidden folder, which is gone when the run ends
$stBase = $data . '/projects/' . $tmPid . '/plugin-store/pg';
$stW = $alice->call( 'POST', $TM . '/pg-stw/runs', array() );
$stWDone = waitRun( $alice, $TM . '/runs/' . ( $stW[1]['jid'] ?? '' ) );
$stMeta = json_decode( (string)@file_get_contents( $stBase . '.json' ), TRUE );
$stSealed = (string)@file_get_contents( $stBase . '.sealed' );
$stOut = new ReflectionMethod( 'ViewerApp', 'pluginStoreOut' );
$stOut->setAccessible( TRUE );
$stDir = $data . '/store-check';
$stOut->invoke( new ViewerApp( $data ), $tmPid, 'pg', $stDir );
$stDiff = json_decode( (string)@file_get_contents( $stDir . '/cmp/diff.json' ), TRUE );
exec( 'rm -rf ' . escapeshellarg( $stDir ) );
$stR = $alice->call( 'POST', $TM . '/pg-str/runs', array() );
$stRDone = waitRun( $alice, $TM . '/runs/' . ( $stR[1]['jid'] ?? '' ) );
$stRLog = (string)@file_get_contents( $data . '/projects/' . $tmPid . '/jobs/' . ( $stR[1]['jid'] ?? 'x' ) . '/run.log' );
eq( array( status( $stW ), in_array( 'out=%JOB%/.secret/store/cmp', (array)( $stW[1]['args'] ?? array() ), TRUE ), $stWDone[1]['state'] ?? null, isset( $stMeta['files']['cmp/diff.json'] ), $stMeta['run'] ?? null,
        strlen( $stSealed ) > 100 && strpos( $stSealed, 'entries' ) === FALSE && strpos( $stSealed, '1234567' ) === FALSE, is_array( $stDiff['entries'] ?? null ),
        is_dir( $data . '/projects/' . $tmPid . '/jobs/' . ( $stW[1]['jid'] ?? 'x' ) . '/.secret' ), status( $stR ), is_dir( $data . '/projects/' . $tmPid . '/jobs/' . ( $stR[1]['jid'] ?? 'x' ) . '/.secret' ),
        strpos( $stRLog, 'No such file' ) === FALSE && strpos( $stRLog, 'not readable' ) === FALSE ),
    array( 202, TRUE, 'done', TRUE, $stW[1]['jid'] ?? 'x', TRUE, TRUE, FALSE, 202, FALSE, TRUE ),
    'plug-in run with "store": what a writing run leaves in its store folder is kept as one encrypted file of the project (names and sizes next to it, no content); a run gets the files plain, its hidden folder is gone when it ends' );
eq( array( status( $pfRun ), $pfDoc, strpos( (string)( $pfDone[1]['error'] ?? '' ), 'does not exist any more' ) === FALSE, status( $pfNone ), in_array( 'ignore-fields=NULL', (array)( $pfNone[1]['args'] ?? array() ), TRUE ),
        status( $pfBad ), substr( $pfBad[1]['error'] ?? '', 0, 48 ) ),
    array( 202, array( 'schema' => 'test-page-file', 'runs' => TRUE, 'role' => 'target' ), TRUE, 202, TRUE, 500, 'plug-in: pageFile(): no such page of the plug-in' ),
    'plug-in run with pageFile(): a JSON file built from a page of the plug-in in this project (its runs, roles, stored values) - written once per content, read by the run; null: no file' );
$tnDry = $alice->call( 'POST', $TM . '/pg-dry/runs', array() );
$tnDryDone = waitRun( $alice, $TM . '/runs/' . ( $tnDry[1]['jid'] ?? '' ) );
$tnDryDir = $data . '/projects/' . $tmPid . '/jobs/' . ( $tnDry[1]['jid'] ?? 'x' );
$tnDryLog = (string)@file_get_contents( $tnDryDir . '/run.log' );
$tnApproval = null;
foreach( (array)( $tnDry[1]['args'] ?? array() ) as $a )
    if( strpos( $a, 'name-map=%PROJECT%/plugin-pages/pg-mig/approved/' ) === 0 )
        $tnApproval = json_decode( (string)@file_get_contents( $data . '/projects/' . $tmPid . '/' . substr( $a, 19 ) ), TRUE );
// the dry run did not end without an error (the tool refuses the arguments): the send still waits for one that did
$tnSendAfterFailed = $alice->call( 'POST', $TM . '/pg-send/runs', array() );
// a dry run of exactly this approval that finished without an error, by alice
$tnX = array_values( array_filter( (array)( $tnDry[1]['args'] ?? array() ), function( $a ) { return strpos( $a, 'x-approval' ) === 0; } ) );
$syDb->prepare( "INSERT INTO jobs (jid, project_id, config_id, user_id, type, args, state, created, started, finished) VALUES (?,?,?,?,?,?,?,?,?,?)" )
    ->execute( array( bin2hex( random_bytes( 16 ) ), $syProjectId, 0, $syAliceId, 'pg-dry', json_encode( $tnX ), 'done', time() - 20, time() - 20, time() - 10 ) );
// another approval than the one of the dry run: the send needs a dry run of exactly what is approved now
$rvPut( $alice, array( 'approve' => array( 'op-1' ) ) );
$tnSendOther = $alice->call( 'POST', $TM . '/pg-send/runs', array() );
$rvPut( $alice, array( 'clear' => array( 'op-2' ) ) );
$tnSend = $alice->call( 'POST', $TM . '/pg-send/runs', array() );
waitRun( $alice, $TM . '/runs/' . ( $tnSend[1]['jid'] ?? '' ) );
$tnSendAgain = $alice->call( 'POST', $TM . '/pg-send/runs', array() );
// a run that follows the send: after a send ended (done or failed), with a result file of it
$tnFinNoFile = $alice->call( 'POST', $TM . '/pg-fin/runs', array() );
$tnSendDir = $data . '/projects/' . $tmPid . '/jobs/' . ( $tnSend[1]['jid'] ?? 'x' );
@mkdir( $tnSendDir . '/sent', 0700, TRUE );
file_put_contents( $tnSendDir . '/sent/done.json', '{}' );
$tnFin = $alice->call( 'POST', $TM . '/pg-fin/runs', array() );
waitRun( $alice, $TM . '/runs/' . ( $tnFin[1]['jid'] ?? '' ) );
$msg = function( $r, $n ) { return substr( $r[1]['error'] ?? '', 0, $n ); };
eq( array( status( $tnNothing ), $msg( $tnNothing, 19 ), status( $tnNoKey ), $msg( $tnNoKey, 46 ), status( $tnKey ), status( $tnNoNet ), status( $tnNoProjectNet ), $msg( $tnNoProjectNet, 31 ),
        status( $tnSendEarly ), $msg( $tnSendEarly, 11 ) ),
    array( 409, 'nothing is approved', 409, 'you have no SCM key of Tenant B (TSG 123456780', 201, 403, 403, 'network is off for this project', 409, 'first "Dry"' ),
    'plug-in run with a tenant: nothing approved, no own SCM key of the tenant of the role, network off (installation / project), no run before it - refused with the reason' );
eq( array( status( $tnDry ), array_values( array_filter( (array)( $tnDry[1]['args'] ?? array() ), function( $a ) { return strpos( $a, 'x-tenant-' ) === 0 && strpos( $a, 'x-tenant-key=' ) !== 0; } ) ),
        count( array_filter( (array)( $tnDry[1]['args'] ?? array() ), function( $a ) { return strpos( $a, 'in=' ) === 0 || strpos( $a, 'Synthetic-Secret' ) !== FALSE; } ) ),
        in_array( 'ignore-fields=diff.json', (array)( $tnDry[1]['args'] ?? array() ), TRUE ),
        $tnApproval['schema'] ?? null, $tnApproval['items'] ?? null, $tnApproval['approvals']['op-6']['by'] ?? null, $tnApproval['run']['jid'] ?? null, $tnApproval['file'] ?? null,
        in_array( $tnDryDone[1]['state'] ?? null, array( 'done', 'failed' ), TRUE ), is_file( $tnDryDir . '/.panconfkeystore' ), strpos( $tnDryLog, 'Synthetic-Secret' ) === FALSE ),
    array( 202, array( 'x-tenant-target=scm:1234567802', 'x-tenant-role=target', 'x-tenant-write=no' ), 0, TRUE,
        'pan-os-php-viewer-review-approval', array( 'op-6' ), 'alice', $syRun3[1]['jid'] ?? 'x', 'compare/diff.json', TRUE, FALSE, TRUE ),
    'plug-in run with a tenant and a review as approval: queued with the tenant of the role and a reference to the key (no secret, no in= of the plug-in); approved() is the approval as a file, approvedResult() a file of the approved run; the key store of the run is gone when it ends' );
eq( array( status( $tnSendAfterFailed ), status( $tnSendOther ), $msg( $tnSendOther, 11 ), status( $tnSend ),
        count( array_filter( (array)( $tnSend[1]['args'] ?? array() ), function( $a ) { return $a === 'x-tenant-write=yes'; } ) ), status( $tnSendAgain ), $msg( $tnSendAgain, 29 ) ),
    array( 409, 409, 'first "Dry"', 202, 1, 409, 'this result was used already:' ),
    'plug-in run with "needs" and "once": only after a run of the named type that finished without an error for exactly the approvals of now; one run per result - a second one is refused' );
eq( array( status( $tnFinEarly ), $msg( $tnFinEarly, 12 ), status( $tnFinNoFile ), $msg( $tnFinNoFile, 49 ), status( $tnFin ),
        in_array( 'name-map=%PROJECT%/jobs/' . ( $tnSend[1]['jid'] ?? 'x' ) . '/sent/done.json', (array)( $tnFin[1]['args'] ?? array() ), TRUE ),
        count( array_filter( (array)( $tnFin[1]['args'] ?? array() ), function( $a ) { return $a === 'x-tenant-write=yes'; } ) ) ),
    array( 409, 'first "Send"', 409, 'no run "Send" of this project has ended with a do', 202, TRUE, 1 ),
    'plug-in run with "follows": writes without an approval of its own, but only after a run of the named type ended; result( …, TRUE ) is the file of the newest run that ended, also of one that failed' );
$alice->call( 'PUT', $TM . '/network', array( 'enabled' => FALSE ) );
$alice->call( 'PUT', 'network', array( 'enabled' => FALSE ) );
foreach( (array)( $alice->call( 'GET', 'keys' )[1]['keys'] ?? array() ) as $tnK )
    if( ( $tnK['target'] ?? '' ) === '1234567802' )
        $alice->call( 'DELETE', 'keys/' . $tnK['kid'] );
$alice->call( 'DELETE', $TM . '/binding' );
// one area, several pages (mobile-users: Gateway / GlobalProtect / PAA): each page gets the endpoints it shows
$muDir = $data . '/pa-job3/scm-export/1234567890/20261122-120000';
@mkdir( $muDir . '/mobile-users', 0700, TRUE );
$muEps = array();
foreach( array( array( 'mobile-agent-locations', 21, array( array( 'name' => 'europe' ) ), 'ok' ), array( 'certificates', 1, array( array( 'name' => 'gp-cert' ) ), 'ok' ),
    array( 'pa-agent-app-settings', 40, null, 'unavailable' ) ) as list( $n, $o, $d, $st ) )
{
    $f = 'mobile-users/' . sprintf( '%02d', $o ) . '_' . $n . '.json';
    file_put_contents( $muDir . '/' . $f, json_encode( array( 'endpoint' => $n, 'status' => $st, 'data' => $d ) ) );
    $muEps[] = array( 'area' => 'mobile-users', 'order' => $o, 'name' => $n, 'file' => $f, 'status' => $st );
}
file_put_contents( $muDir . '/manifest.json', json_encode( array( 'format_version' => 8, 'areas' => array( 'mobile-users' ), 'endpoints' => $muEps ) ) );
$muMade = $collect->invoke( $va, array( 'pid' => $pid ), $data . '/pa-job3', '1234567890', 'cccc3333', 'live', 'alice', 3000, array( 'mugw', 'mugp', 'mupaa' ) );
eq( array( $muMade, array_keys( $alice->call( 'GET', $EG . '/scm/pa/mugw/cccc3333' )[1]['endpoints'] ?? array() ),
    array_keys( $alice->call( 'GET', $EG . '/scm/pa/mugp/cccc3333' )[1]['endpoints'] ?? array() ), status( $alice->call( 'GET', $EG . '/scm/pa/mupaa/cccc3333' ) ) ),
    array( 2, array( 'mobile-agent-locations' ), array( 'certificates' ), 404 ),
    'SCM tab mobile users: one export, a state per page with its endpoints (a page with nothing read: no state)' );
// a large list (Prisma Browser: 75000 applications): page by page from the server - search, filter per column, sort
$bigDir = $data . '/pa-job5/scm-export/1234567890/20261122-140000';
@mkdir( $bigDir . '/prisma-browser', 0700, TRUE );
$apps = array();
for( $i = 1; $i <= 5000; $i++ )
    $apps[] = array( 'id' => 'u' . $i, 'name' => 'app-' . $i, 'category' => $i % 3 ? 'saas' : 'web', 'domains' => array( 'a' . $i . '.example.com' ) );
file_put_contents( $bigDir . '/prisma-browser/03_applications.json', json_encode( array( 'endpoint' => 'applications', 'status' => 'ok', 'data' => $apps ) ) );
file_put_contents( $bigDir . '/manifest.json', json_encode( array( 'format_version' => 8, 'areas' => array( 'prisma-browser' ),
    'endpoints' => array( array( 'area' => 'prisma-browser', 'order' => 3, 'name' => 'applications', 'file' => 'prisma-browser/03_applications.json', 'status' => 'ok', 'count' => 5000 ) ) ) ) );
$collect->invoke( $va, array( 'pid' => $pid ), $data . '/pa-job5', '1234567890', 'gggg7777', 'live', 'alice', 4000, array( 'pb' ) );
$PB = $EG . '/scm/pa/pb/gggg7777';
$g1 = $alice->call( 'GET', $PB );
$d1 = $alice->call( 'GET', $PB . '/data/applications?limit=50&offset=100' );
$d2 = $alice->call( 'GET', $PB . '/data/applications?' . http_build_query( array( 'f' => json_encode( array( 'category' => 'web' ) ), 'sort' => 'name', 'desc' => '1', 'limit' => 3 ) ) );
$d3 = $alice->call( 'GET', $PB . '/data/applications?' . http_build_query( array( 'q' => 'a4999.example', 'f' => json_encode( array( 'category' => '!web' ) ) ) ) );
eq( array( isset( $g1[1]['endpoints']['applications']['data'] ), $g1[1]['endpoints']['applications']['count'] ?? null, $d1[1]['total'] ?? null, count( $d1[1]['rows'] ?? array() ),
    $d1[1]['rows'][0]['name'] ?? null, $d2[1]['matched'] ?? null, array_column( $d2[1]['rows'] ?? array(), 'name' ), $d3[1]['matched'] ?? null, $d1[1]['values']['category'] ?? null,
    array_key_exists( 'id', $d1[1]['rows'][0] ?? array( 'id' => 1 ) ) ),
    array( FALSE, 5000, 5000, 50, 'app-101', 1666, array( 'app-4998', 'app-4995', 'app-4992' ), 1, array( 'saas', 'web' ), FALSE ),
    'SCM tab large list: the state without data, one endpoint page by page (offset / limit), filter per column, natural sort, search, values of a column' );
// the egress-IP API key the SCM API gives (shared-infrastructure-settings api_key, scm_pa_export.php egressip-key-out=)
// goes into the key store of the user: new, the same (nothing), a new value (label stays); never shown
$ek = new ReflectionMethod( 'ViewerApp', 'egressKeyFromScm' );
$ek->setAccessible( TRUE );
$au = $va->userByName( 'alice' );
$ekr = array( $ek->invoke( $va, $au, '5550001111', 'egress-key-from-scm-1' ), $ek->invoke( $va, $au, '5550001111', 'egress-key-from-scm-1' ),
    $ek->invoke( $va, $au, '5550001111', 'egress-key-from-scm-2' ), $ek->invoke( $va, $au, '5550001111', 'short' ) );
$kl = array_values( array_filter( $alice->call( 'GET', 'keys' )[1]['keys'] ?? array(), function( $k ) { return $k['kind'] === 'egressip' && $k['target'] === '5550001111'; } ) );
eq( array( $ekr, count( $kl ), $kl[0]['label'] ?? null, $kl[0]['hint'] ?? null, strpos( json_encode( $kl ), 'egress-key-from-scm' ) ),
    array( array( 'added', 'same', 'updated', null ), 1, 'TSG 5550001111 (from SCM)', "\u{2026}cm-2", FALSE ),
    'egress-IP API key of the SCM API into the key store of the user (added / same / updated), never shown' );
// the SCM import runs egressip (egressip-env=auto) as well: its infra/92_egress-ip.json becomes a state of Egress IP
@mkdir( $paJob1 . '/scm-export/1234567890/20261122-100000/infra', 0700, TRUE );
file_put_contents( $paJob1 . '/scm-export/1234567890/20261122-100000/infra/92_egress-ip.json', json_encode( array( 'endpoint' => 'egress-ip', 'environment' => 'prod',
    'request' => array( 'serviceType' => 'all', 'addrType' => 'all', 'location' => 'all' ), 'status' => 'ok', 'fetched_at' => '2026-11-22T10:00:00+01:00',
    'data' => array( array( 'zone' => 'Germany Central', 'address_details' => array( array( 'address' => '198.51.100.50', 'serviceType' => 'gp_gateway', 'addressType' => 'active' ) ) ) ) ) ) );
$ef = new ReflectionMethod( 'ViewerApp', 'egressFromExport' );
$ef->setAccessible( TRUE );
$efr = array( $ef->invoke( $va, array( 'pid' => $pid ), $paJob1, '1234567890', 'eeee5555', 'alice' ), $ef->invoke( $va, array( 'pid' => $pid ), $paJob1, '1234567890', 'eeee5555', 'alice' ),
    $ef->invoke( $va, array( 'pid' => $pid ), $paJob2, '1234567890', 'ffff6666', 'alice' ) );
$egs = array_values( array_filter( $alice->call( 'GET', $EG . '/scm/egress' )[1]['states'] ?? array(), function( $x ) { return $x['id'] === 'eeee5555'; } ) );
eq( array( $efr, $egs[0]['source'] ?? null, $egs[0]['name'] ?? null, $egs[0]['count'] ?? null ), array( array( TRUE, FALSE, FALSE ), 'SCM import', 'prod', 1 ),
    'SCM import with egressip: the egress IPs of the export as a state of Egress IP (once; an export without them: none)' );
// binding: an SCM project is fixed to its TSG - no egress IPs / reads of another tenant; a PAN-OS project has no SCM tab
$bs = new ReflectionMethod( 'ViewerApp', 'bindSet' );
$bs->setAccessible( TRUE );
$bs->invoke( $va, $pid, 'scm', '1234567890' );
$ekid = $kl[0]['kid'] ?? '';
$b1 = $alice->call( 'POST', $EG . '/egress-ip/runs', array( 'kid' => $ekid ) );
$b2 = $alice->call( 'POST', $EG . '/scm/egress', null, array( '92_egress-ip.json', json_encode( array( 'tsg_id' => '5550001111', 'status' => 'ok', 'data' => array() ) ), 'file' ) );
$b3 = $alice->call( 'GET', $EG . '/scm/egress' );
$b4 = $alice->call( 'POST', $EG . '/scm/pa-from-runs' );
$pp = $alice->call( 'POST', 'projects', array( 'name' => 'panos bound' ) )[1]['pid'] ?? '';
$bs->invoke( $va, $pp, 'panos', null );
$b5 = $alice->call( 'GET', 'projects/' . $pp . '/scm/pa/infra' );
eq( array( $alice->call( 'GET', $EG )[1]['binding'] ?? null, status( $b1 ), strpos( $b1[1]['error'] ?? '', 'TSG 5550001111 needs a project of its own' ) !== FALSE, status( $b2 ),
    in_array( '5550001111', array_column( $b3[1]['keys'] ?? array(), 'target' ), TRUE ), status( $b4 ), $b4[1]['runs'] ?? null, status( $b5 ) ),
    array( array( 'kind' => 'scm', 'target' => '1234567890' ), 403, TRUE, 400, FALSE, 200, 0, 403 ),
    'binding: SCM project fixed to its TSG (egress run / file of another TSG refused, only its keys), PAN-OS project without SCM tab' );
// System: the settings of Panorama / a template / SCM as type=config-section reads them; secrets never
$SY = $up( 'system-panorama.xml' );
$sy = $alice->call( 'GET', $SY . '/system' );
$bySec = array();
foreach( $sy[1]['sections'] ?? array() as $x )
    $bySec[$x['name']] = $x;
$syt = $alice->call( 'GET', $SY . '/system?template=T1' );
$bySecT = array();
foreach( $syt[1]['sections'] ?? array() as $x )
    $bySecT[$x['name']] = $x;
eq( array( status( $sy ), $sy[1]['ancestor'] ?? null, $sy[1]['choices'] ?? null, $bySec['management-settings']['entries'][0]['fields']['idle-timeout'] ?? null,
    $bySec['administrators']['entries'][0]['fields']['phash'] ?? null, strpos( json_encode( $sy[1] ), 'synthetic' ) === FALSE || strpos( json_encode( $sy[1] ), '$5$' ) === FALSE,
    status( $syt ), $bySecT['management-settings']['entries'][0]['fields']['idle-timeout'] ?? null, isset( $bySecT['access-domains'] ),
    status( $alice->call( 'GET', $SY . '/system?template=' . urlencode( 'a/b' ) ) ) ),
    array( 200, TRUE, array( 'T1' ), '30', '*** hidden ***', TRUE, 200, '15', FALSE, 400 ), 'System: Panorama and a template (config sections), secrets hidden' );
// changes of the system settings (type=config-section on the loaded configuration): reviewed sections only, no secrets
$sch = function( array $b ) use ( $alice, $SY ) { return $alice->call( 'POST', $SY . '/system/change', $b ); };
$c1 = $sch( array( 'section' => 'management-settings', 'action' => 'set', 'path' => 'idle-timeout', 'value' => '45' ) );
$c2 = $sch( array( 'section' => 'system', 'action' => 'set', 'path' => 'hostname', 'value' => 'pano-new', 'template' => 'T1' ) );
$c3 = $sch( array( 'section' => 'permitted-ip', 'action' => 'set', 'entry' => '192.0.2.0/24', 'path' => 'description', 'value' => 'admin net' ) );
$c4 = $sch( array( 'section' => 'administrators', 'action' => 'set', 'entry' => 'admin', 'path' => 'authentication-profile', 'value' => 'x' ) );
$c5 = $sch( array( 'section' => 'system', 'action' => 'set', 'path' => 'snmp-setting.community', 'value' => 'x' ) );
$c6 = $sch( array( 'section' => 'system', 'action' => 'set', 'path' => 'login-banner', 'value' => '*** hidden ***' ) );
$after = array();
foreach( $alice->call( 'GET', $SY . '/system' )[1]['sections'] ?? array() as $x )
    $after[$x['name']] = $x;
$afterT = array();
foreach( $alice->call( 'GET', $SY . '/system?template=T1' )[1]['sections'] ?? array() as $x )
    $afterT[$x['name']] = $x;
$pip = array_column( $after['permitted-ip']['entries'] ?? array(), 'fields', 'name' );
eq( array( status( $c1 ), status( $c2 ), status( $c3 ), status( $c4 ), status( $c5 ), status( $c6 ), $after['management-settings']['entries'][0]['fields']['idle-timeout'] ?? null,
    $afterT['system']['entries'][0]['fields']['hostname'] ?? null, $pip['192.0.2.0/24']['description'] ?? null, $after['management-settings']['editable'] ?? null, $after['administrators']['editable'] ?? null ),
    array( 200, 200, 200, 403, 403, 400, '45', 'pano-new', 'admin net', TRUE, FALSE ), 'System: changes of reviewed sections (also in a template, a new entry), none of others or of secrets' );
$st = $alice->call( 'GET', $SY . '/status' )[1]['changes'] ?? array();
$u = $alice->call( 'POST', $SY . '/undo', array( 'index' => 0 ) );
$after = array();
foreach( $alice->call( 'GET', $SY . '/system' )[1]['sections'] ?? array() as $x )
    $after[$x['name']] = $x;
eq( array( count( $st ), $st[0]['type'] ?? null, $st[0]['section'] ?? null, status( $u ), $after['management-settings']['entries'][0]['fields']['idle-timeout'] ?? null ),
    array( 3, 'config-section', 'management-settings', 200, '30' ), 'System: changes in the change list, undo' );
$sc = $alice->call( 'GET', $SC . '/system?location=' . urlencode( 'Prisma Access' ) );
$bySc = array();
foreach( $sc[1]['sections'] ?? array() as $x )
    $bySc[$x['name']] = $x;
eq( array( status( $sc ), $sc[1]['config'] ?? null, isset( $bySc['scm-general-settings'] ), count( $bySc['log-settings']['entries'] ?? array() ), isset( $bySc['system'] ) ),
    array( 200, 'scm', TRUE, 1, FALSE ), 'System: SCM folder (log settings, NGFW device settings sections)' );
// location=<DG>:includechilddgs / :excludemaindg (pan-os-php): with / only the device groups below
$names = function( $loc ) use ( $alice, $DV ) {
    return array_map( function( $r ) { return $r['location'] . ':' . $r['name']; }, $alice->call( 'GET', $DV . '/objects?type=address&location=' . urlencode( $loc ) )[1]['rows'] ?? array() );
};
eq( array( $names( 'DG1' ), $names( 'DG1:includechilddgs' ), $names( 'DG1:excludemaindg' ) ), array( array( 'DG1:A2' ), array( 'DG1:A2', 'DG2:A3' ), array( 'DG2:A3' ) ),
    'location: a device group with its child device groups / only its child device groups' );
eq( array( $names( 'shared:includechilddgs' ), $names( 'shared:excludemaindg' ) ), array( array( 'shared:A1', 'DG1:A2', 'DG2:A3' ), array( 'DG1:A2', 'DG2:A3' ) ),
    'location: shared with all device groups / only the device groups' );
eq( status( $alice->call( 'DELETE', $SP ) ), 200, 'security profiles: project deleted (its worker stops)' );
// permissions: read only, limited to other locations
$alice->call( 'PUT', $P . '/members', array( 'user' => 'bob', 'role' => 'read' ) );
eq( status( $bob->call( 'POST', $C2 . '/undo', array( 'index' => $n0 ) ) ), 403, 'undo: read only refused' );
$alice->call( 'PUT', $P . '/members', array( 'user' => 'bob', 'role' => 'write', 'scope' => array( 'DE-Berlin Office' ) ) );
eq( status( $bob->call( 'POST', $C2 . '/undo', array( 'index' => $i1 + 1 ) ) ), 403, 'undo: limited to other locations refused' );
$alice->call( 'PUT', $P . '/members', array( 'user' => 'bob', 'role' => 'write' ) );
$bob->call( 'POST', $C2 . '/discard' );

// ---- 9d. extra columns of the list: additional fields of exportToExcel (the same code as the HTML export)
$meta = $alice->call( 'GET', 'meta' )[1]['types'] ?? array();
eq( array( $meta['address']['columns'] ?? null, in_array( 'WhereUsed', $meta['tag']['columns'] ?? array( 'WhereUsed' ), TRUE ), in_array( 'PSKcleartext', $meta['ike-gateway']['columns'] ?? array(), TRUE ),
    in_array( 'ResolveAddressSummary', $meta['rule']['columns'] ?? array(), TRUE ) ),
    array( array( 'ResolveIP', 'NestedMembers', 'ResolveGroupPath', 'ReachedDevices' ), FALSE, FALSE, TRUE ), 'extra columns: the additional fields of exportToExcel per type (no references, no secret, no live device)' );
$r = $bob->call( 'GET', $C2 . '/objects?type=address&location=any&columns=' . urlencode( 'NestedMembers|ResolveIP' ) );
$dyn = array_values( array_filter( $r[1]['rows'] ?? array(), function( $x ) { return ( $x['name'] ?? '' ) === 'test-dynamic'; } ) )[0] ?? array();
eq( array( status( $r ), in_array( 'nested members', $r[1]['columns'] ?? array(), TRUE ), in_array( 'ip resolution', $r[1]['columns'] ?? array(), TRUE ), $dyn['nested members'] ?? null,
    in_array( 'Memberscount', $r[1]['columns'] ?? array(), TRUE ) ),
    array( 200, TRUE, TRUE, array( 'shared-host1', 'shared-host2' ), FALSE ), 'extra columns: NestedMembers / ResolveIP as columns of the list, only the added ones' );
eq( array( status( $bob->call( 'GET', $C2 . '/objects?type=address&location=any&columns=WhereUsed' ) ), status( $bob->call( 'GET', $C2 . '/objects?type=address&location=any&columns=x' ) ) ),
    array( 400, 400 ), 'extra columns: only the offered ones' );
$r = $bob->call( 'GET', $C2 . '/objects?type=rule&ruletype=security&location=any&columns=ResolveAddressSummary' );
eq( array( status( $r ), in_array( 'src_resolved_sum', $r[1]['columns'] ?? array(), TRUE ), in_array( 'action', array_slice( $r[1]['columns'] ?? array(), -6 ), TRUE ) ), array( 200, TRUE, FALSE ),
    'extra columns: rule summaries (only the columns the field adds)' );

// ---- 10. a stopped worker with unsaved changes: recovered as a version
$bob->call( 'POST', $C2 . '/change', array( 'type' => 'address', 'location' => 'shared', 'filter' => '(name eq shared-host2)', 'actions' => 'description-append:RECOVERME' ) );
foreach( glob( $data . '/projects/' . $pid . '/work/*.pid' ) as $f )
    posix_kill( (int)file_get_contents( $f ), SIGTERM );
for( $i = 0; $i < 50 && count( glob( $data . '/projects/' . $pid . '/work/*.pid' ) ) > 0; $i++ )
    usleep( 100000 );
eq( status( $alice->call( 'GET', $C2 . '/objects?type=tag' ) ), 200, 'the version loads again after its worker was stopped' );
$list = $alice->call( 'GET', $P . '/configs' )[1]['configs'];
eq( count( $list ) === 3 && strpos( $list[0]['note'], 'autosave (recovered' ) === 0, TRUE, 'unsaved changes of the stopped worker are a version "autosave (recovered …)"' );
eq( strpos( (string)$alice->call( 'GET', $P . '/configs/' . $list[0]['cid'] . '/download' )[1], 'RECOVERME' ) !== FALSE, TRUE, 'the recovered version contains the unsaved change' );

// ---- 11. discard, remove member, delete
$bob->call( 'POST', $C2 . '/change', array( 'type' => 'address', 'location' => 'shared', 'filter' => '(name eq shared-host2)', 'actions' => 'description-append:DISCARDME' ) );
eq( status( $bob->call( 'POST', $C2 . '/discard' ) ), 200, 'bob discards' );
$r = $alice->call( 'GET', $C2 . '/objects?type=address&location=shared&filter=' . urlencode( '(name eq shared-host2)' ) );
eq( strpos( (string)( $r[1]['rows'][0]['description'] ?? '' ), 'DISCARDME' ), FALSE, 'discarded change is gone' );
eq( status( $alice->call( 'DELETE', $P . '/members/bob' ) ), 200, 'alice removes bob' );
eq( status( $bob->call( 'GET', $C2 . '/objects?type=address' ) ), 404, 'bob has no access any more' );
eq( $bob->call( 'GET', 'projects' )[1], array( 'projects' => array() ), 'bob: project list is empty again' );
eq( status( $alice->call( 'DELETE', $P ) ), 200, 'alice deletes the project' );
eq( is_dir( $data . '/projects/' . $pid ), FALSE, 'project folder is removed' );
eq( status( $alice->call( 'GET', $P ) ), 404, 'deleted project is gone' );

// ---- 12. admin, logout, lockout
eq( status( $alice->call( 'POST', 'users', array( 'user' => 'dave', 'password' => 'short' ) ) ), 400, 'admin: password too short' );
eq( status( $alice->call( 'POST', 'users', array( 'user' => 'dave', 'password' => 'dave-secret-45' ) ) ), 201, 'admin creates a user' );
eq( strpos( file_get_contents( $data . '/viewer.sqlite' ), 'dave-secret-45' ), FALSE, 'the password is not stored in clear text' );
eq( status( $alice->call( 'POST', 'logout' ) ), 200, 'logout' );
eq( status( $alice->call( 'GET', 'projects' ) ), 401, 'the session is gone after logout' );
for( $i = 0; $i < 5; $i++ )
    $anon->login( 'carol', 'wrong-' . $i );
eq( status( $anon->login( 'carol', 'carol-secret-3' ) ), 429, 'too many failed logins block the login for a while' );

// ---- 12r. REST resources per type
$alice = new Client(); $alice->login( 'alice', 'alice-secret-1' );
$r = $alice->call( 'POST', 'projects', array( 'name' => 'REST' ) );
$R = 'projects/' . $r[1]['pid'];
$r = $alice->call( 'POST', $R . '/configs', null, array( 'r.xml', $xml ) );
$RC = $R . '/configs/' . $r[1]['cid'];
$meta = $alice->call( 'GET', 'meta' )[1]['types'];
eq( array( $meta['address']['resource'], $meta['securityprofile']['resource'], $meta['address']['readonly'], $meta['profile']['readonly'] ?? null ),
    array( 'addresses', 'security-profiles', FALSE, TRUE ), 'REST: meta lists resource names; other display types are read only' );
eq( count( $meta ) > 25, TRUE, 'REST: all types with objects are offered (' . count( $meta ) . ')' );
// locations of a version (choice in the page) and the filters with operators (suggestions in the page)
$r = $alice->call( 'GET', $RC . '/locations' );
eq( array( status( $r ), $r[1]['config'] ?? null, $r[1]['any'] ?? null, array_column( $r[1]['locations'] ?? array(), 'name' ), array_values( array_unique( array_column( $r[1]['locations'] ?? array(), 'kind' ) ) ) ),
    array( 200, 'panorama', TRUE, array( 'shared', 'Perimeter-FWs', 'DE-Berlin Office', 'Datacenter-Firewalls', 'FR Datacenter', 'testDG' ), array( 'shared', 'device-group' ) ),
    'locations: Panorama - shared and every device group, a child device group right below its parent' );
eq( array_map( function( $l ) { return str_repeat( '>', $l['depth'] ?? 0 ) . $l['name'] . ( isset( $l['parent'] ) ? '<' . $l['parent'] : '' ); }, $r[1]['locations'] ?? array() ),
    array( 'shared', 'Perimeter-FWs', '>DE-Berlin Office<Perimeter-FWs', 'Datacenter-Firewalls', '>FR Datacenter<Datacenter-Firewalls', 'testDG' ),
    'locations: Panorama - the hierarchy of the device groups (depth, parent)' );
// the numbers of the menu: the same as the lists have (without predefined objects), for every type of the meta
$n = $alice->call( 'GET', $RC . '/counts' );
$counts = $n[1]['counts'] ?? array();
$wrong = array();
foreach( array( 'address/group' => 'type=address&filter=' . rawurlencode( '(object is.group)' ), 'service/group' => 'type=service&filter=' . rawurlencode( '(object is.group)' ),
    'address' => 'type=address&filter=' . rawurlencode( '!(object is.group) and !(object is.region)' ), 'service' => 'type=service&filter=' . rawurlencode( '!(object is.group)' ), 'tag' => 'type=tag',
    'rule/security' => 'type=rule&ruletype=security', 'rule/nat' => 'type=rule&ruletype=nat', 'rule/decryption' => 'type=rule&ruletype=decryption', 'zone' => 'type=zone',
    'interface' => 'type=interface', 'securityprofilegroup' => 'type=securityprofilegroup', 'device' => 'type=device', 'ssl-tls-service-profile' => 'type=ssl-tls-service-profile', 'zone-protection-profile' => 'type=zone-protection-profile' ) as $k => $q )
{
    $l = array_filter( $alice->call( 'GET', $RC . '/objects?location=any&' . $q )[1]['rows'] ?? array( 'no list' ), function( $x ) { return ( $x['location'] ?? '' ) !== 'predefined'; } );
    if( count( $l ) !== ( $counts[$k] ?? 0 ) )
        $wrong[] = $k . ': ' . ( $counts[$k] ?? '-' ) . ' / list ' . count( $l );
}
// "Worth a look" of the project page: every line counts what its list shows; kept with the version, new with unsaved changes
$n2 = $alice->call( 'GET', $RC . '/findings' );
$wrong2 = array();
foreach( $n2[1]['findings'] ?? array() as $f )
{
    $q = array( 'type' => $f['type'], 'location' => 'any', 'filter' => isset( $f['base'] ) ? '(' . $f['base'] . ') and (' . $f['filter'] . ')' : $f['filter'] ) + ( isset( $f['ruletype'] ) ? array( 'ruletype' => $f['ruletype'] ) : array() );
    $l = $alice->call( 'GET', $RC . '/objects?' . http_build_query( $q ) )[1]['total'] ?? 'no list';
    if( $l !== $f['count'] )
        $wrong2[] = $f['id'] . ': ' . json_encode( $f['count'] ) . ' / list ' . json_encode( $l );
}
eq( array( status( $n2 ), $n2[1]['state'] ?? null, count( $n2[1]['findings'] ?? array() ) > 5, $wrong2, array_sum( array_column( $n2[1]['findings'] ?? array(), 'count' ) ) > 0 ), array( 200, 'checked', TRUE, array(), TRUE ),
    'findings: every number is the one of the list it opens' );
$noCount = array_values( array_filter( array_keys( $meta ), function( $t ) use ( $counts ) { return !isset( $counts[$t] ); } ) );
eq( array( status( $n ), $wrong, $noCount, ( $counts['rule/security'] ?? 0 ) > 0 ), array( 200, array(), array( 'threat' ), TRUE ), 'counts: the numbers of the menu are those of the lists, every type but the threat database' );
$tk = array_values( array_unique( array_column( $r[1]['templates'] ?? array(), 'kind' ) ) );
eq( array( is_array( $r[1]['templates'] ?? null ), array_diff( $tk, array( 'template', 'template-stack' ) ),
        count( array_filter( $r[1]['templates'] ?? array(), function( $t ) { return !is_array( $t['vsys'] ?? null ); } ) ) ),
    array( TRUE, array(), 0 ), 'locations: Panorama - templates / template stacks with their vsys (network types, template=)' );
$fw = '<?xml version="1.0"?><config version="10.1.0" urldb="paloaltonetworks"><mgt-config/><shared><address><entry name="h1"><ip-netmask>1.1.1.1</ip-netmask></entry></address></shared>'
    . '<devices><entry name="localhost.localdomain"><deviceconfig><system><hostname>fw1</hostname></system></deviceconfig><vsys><entry name="vsys1"/><entry name="vsys2"/></vsys></entry></devices></config>';
$fwc = $alice->call( 'POST', $R . '/configs', null, array( 'fw.xml', $fw ) )[1]['cid'] ?? '';
$r = $alice->call( 'GET', $R . '/configs/' . $fwc . '/locations' );
eq( array( $r[1]['config'] ?? null, array_column( $r[1]['locations'] ?? array(), 'name' ), $r[1]['templates'] ?? null, $r[1]['version'] ?? null ), array( 'firewall', array( 'shared', 'vsys1', 'vsys2' ), array(), 101 ),
    'locations: firewall - shared and every vsys, no templates, PAN-OS version (authentication / captive portal rules in the menu)' );
// ( with the folder context-collectors, as the API lists it: below ngfw-shared )
$scmXml = str_replace( "        <entry name=\"Mobile Users Container\">\n          <parent>Prisma Access</parent>\n        </entry>\n",
    "        <entry name=\"Mobile Users Container\">\n          <parent>Prisma Access</parent>\n        </entry>\n        <entry name=\"context-collectors\">\n          <parent>ngfw-shared</parent>\n        </entry>\n",
    file_get_contents( $here . '/input/SCM-import.xml' ) );
$scmc = $alice->call( 'POST', $R . '/configs', null, array( 'scm.xml', $scmXml ) )[1]['cid'] ?? '';
$r = $alice->call( 'GET', $R . '/configs/' . $scmc . '/locations' );
if( ( $r[1]['config'] ?? '' ) !== 'scm' ) print "SCM locations: " . json_encode( $r ) . " cid " . json_encode( $scmc ) . "\n";
$kinds = array_values( array_unique( array_column( $r[1]['locations'] ?? array(), 'kind' ) ) );
sort( $kinds );
$scmNames = array_column( $r[1]['locations'] ?? array(), 'name' );
eq( array( $r[1]['config'] ?? null, $kinds, in_array( 'All', $scmNames, TRUE ),
        count( array_intersect( array( 'Mobile Users', 'Mobile Users Explicit Proxy', 'Remote Networks', 'Service Connections' ), $scmNames ) ) ),
    array( 'scm', array( 'cloud', 'container', 'on-prem', 'snippet' ), TRUE, 4 ),
    'locations: SCM - containers (folders), Prisma Access folders (clouds: Mobile Users, Remote Networks, …), on-prem firewalls and snippets' );
// the order and the groups of the location choice: All on its own, the Prisma Access folders (the folder Prisma Access, the
// folders below it, the clouds), then the other containers with their firewalls, the snippets - 'kind' stays what the
// location is. Inside a group the hierarchy: a child right below its parent, with depth and parent
$byGroup = array(); $kindOf = array(); $tree = array();
foreach( $r[1]['locations'] ?? array() as $l )
{
    $byGroup[$l['group'] ?? '-'][] = $l['name'];
    $kindOf[$l['name']] = $l['kind'];
    $tree[$l['group'] ?? '-'][] = str_repeat( '>', $l['depth'] ?? 0 ) . $l['name'] . ( isset( $l['parent'] ) ? '<' . $l['parent'] : '' );
}
eq( array( array_keys( $byGroup ), $byGroup['all'] ?? null,
        count( array_intersect( array( 'Prisma Access', 'Mobile Users Container', 'All' ), $byGroup['container'] ?? array() ) ),
        array( $kindOf['All'] ?? null, $kindOf['Prisma Access'] ?? null, $kindOf['Mobile Users Container'] ?? null, $kindOf['Mobile Users'] ?? null, $kindOf['000007777'] ?? null ) ),
    array( array( 'all', 'prisma-access', 'container', 'snippet' ), array( 'All' ), 0,
        array( 'container', 'container', 'container', 'cloud', 'on-prem' ) ),
    'locations: SCM - order All, Prisma Access folders, containers with their firewalls, snippets' );
eq( array( $tree['prisma-access'] ?? null, $tree['container'] ?? null ),
    array( array( 'Prisma Access', '>Mobile Users Container<Prisma Access', '>>Mobile Users Explicit Proxy<Mobile Users Container', '>>Mobile Users<Mobile Users Container',
            '>Service Connections<Prisma Access', '>Remote Networks<Prisma Access' ),
        array( 'ngfw-shared', '>context-collectors<ngfw-shared', '>Perimeter-FWs<ngfw-shared', '>>DE-Berlin Office<Perimeter-FWs', '>Datacenter-Firewalls<ngfw-shared', '>>FR Datacenter<Datacenter-Firewalls',
            '>>>000007777<FR Datacenter', '>testDG<ngfw-shared', '>>007100000290<testDG', '>007200006721<ngfw-shared' ) ),
    'locations: SCM - the hierarchy inside a group: child folders, clouds and firewalls below their parent (depth, parent)' );
$rn = $alice->call( 'GET', $R . '/configs/' . $scmc . '/objects?type=address&location=' . rawurlencode( 'Remote Networks' ) );
eq( status( $rn ), 200, 'SCM: objects of a Prisma Access folder (Remote Networks)' );
foreach( array( $fwc, $scmc ) as $x )
    $alice->call( 'DELETE', $R . '/configs/' . $x );
$nf = $meta['address']['filters'] ?? array();
eq( array( $nf['name']['eq'] ?? null, $nf['object']['is.unused']['arg'] ?? null, isset( $nf['name']['is.in.file'] ), isset( $nf['value']['ip4.match.exact.from.file'] ) ),
    array( array( 'arg' => TRUE, 'example' => '(name eq new test 1)', 'help' => 'returns TRUE if object name matches the one specified in argument' ), FALSE, FALSE, FALSE ),
    'meta: filters with operators - needs a value, example, help; no operators that read a file' );
$sf = $meta['service']['filters']['object'] ?? array();
eq( array( isset( $nf['object']['is.misconfigured'], $sf['is.misconfigured'] ), isset( $nf['object']['is.missconfigured'] ), isset( $sf['is.missconfigured'] ) ), array( TRUE, FALSE, FALSE ),
    'meta: a deprecated filter is not suggested (is.missconfigured), the new one is' );
// who uses an object (actions=displayreferences): the page shows it below the object and opens the user
eq( array( $meta['address']['references'] ?? null, $meta['service']['references'] ?? null, $meta['rule']['references'] ?? null ), array( TRUE, TRUE, FALSE ),
    'meta: which types have references' );
$r = $alice->call( 'GET', $RC . '/references?type=address&location=any&name=' . rawurlencode( 'new test 2' ) );
$byLoc = array_column( $r[1]['objects'] ?? array(), null, 'location' );
$refs = array_column( $byLoc['shared']['references'] ?? array(), null, 'name' );
eq( array( status( $r ), array_keys( $byLoc ), count( $refs ), $refs['shared post rule 1'] ?? null ),
    array( 200, array( 'shared', 'Datacenter-Firewalls' ), 6, array( 'type' => 'rule', 'ruletype' => 'security', 'securityprofiletype' => null, 'devicetype' => null, 'location' => 'shared', 'template' => null, 'profile' => null,
        'name' => 'shared post rule 1', 'class' => 'SecurityRule', 'rulebase' => 'post', 'fields' => array( 'source' ), 'open' => TRUE ) ),
    'references: every object of the name, its users with type, rule type, location, pre / post, field' );
eq( array( $refs['test']['ruletype'] ?? null, $refs['test']['location'] ?? null, $refs['test']['fields'] ?? null, $refs['group-with-duplicate-child']['type'] ?? null ),
    array( 'nat', 'DE-Berlin Office', array( 'source', 'destination', 'snathosts' ), 'address' ), 'references: NAT rule in a device group with all its fields, an address group' );
$r = $alice->call( 'GET', $RC . '/references?type=address&location=shared&name=nothing-like-this' );
eq( array( status( $r ), $r[1]['objects'] ?? null ), array( 200, array() ), 'references: an unknown name - no object' );
eq( status( $alice->call( 'GET', $RC . '/references?type=rule&location=any&name=x' ) ), 400, 'references: a type without references' );
eq( status( $alice->call( 'GET', $RC . '/references?type=address&location=any' ) ), 400, 'references: the name is needed' );
// the list of the page counts the users of every object (refcount after name) - the same users References shows
$r = $alice->call( 'GET', $RC . '/objects?type=address&location=any' );
$rc = array();
foreach( $r[1]['rows'] ?? array() as $row )
    $rc[$row['location'] . '|' . $row['name']] = $row['refcount'] ?? 'missing';
$cols = $r[1]['columns'] ?? array();
eq( array( $rc['shared|new test 2'] ?? null, $rc['shared|another object'] ?? null, $rc['Datacenter-Firewalls|new test 2'] ?? null, array_search( 'refcount', $cols ) === array_search( 'name', $cols ) + 1 ),
    array( 6, 0, count( array_column( $byLoc['Datacenter-Firewalls']['references'] ?? array(), 'name' ) ), TRUE ), 'list: refcount per object, right after the name' );
eq( array_key_exists( 'refcount', $alice->call( 'GET', $RC . '/addresses?model=display-v0&limit=1' )[1]['items'][0] ?? array() ), FALSE, 'REST: no refcount in the items' );
eq( in_array( 'refcount', $alice->call( 'GET', $RC . '/objects?type=rule&location=any' )[1]['columns'] ?? array(), TRUE ), FALSE, 'list: no refcount for a type without references' );
$r = $alice->call( 'GET', $RC . '/addresses?model=display-v0' );
eq( array( status( $r ), $r[1]['type'] ?? null, $r[1]['total'] ?? null, count( $r[1]['items'] ?? array() ), $r[1]['model'] ?? null ), array( 200, 'address', 27, 27, 'display-v0' ), 'REST: GET addresses, display-v0 (objects and groups)' );
eq( isset( $r[1]['items'][0]['model'] ), FALSE, 'REST: display-v0 items carry no model field' );
$r = $alice->call( 'GET', $RC . '/addresses?model=display-v0&location=shared&limit=5&offset=10' );
eq( array( status( $r ), $r[1]['total'] ?? null, count( $r[1]['items'] ?? array() ), $r[1]['offset'] ?? null ), array( 200, 13, 3, 10 ), 'REST: paging (13 in shared, offset 10, limit 5)' );
// SCM object model (scm-v1): SCM resources and fields
$a = $alice->call( 'GET', $RC . '/addresses' );
$g = $alice->call( 'GET', $RC . '/address-groups' );
eq( array( $a[1]['model'] ?? null, $g[1]['model'] ?? null, ( $a[1]['total'] ?? 0 ) + ( $g[1]['total'] ?? 0 ) ), array( 'scm-v1', 'scm-v1', 27 ), 'scm-v1: addresses + address-groups = the 27 objects of type address' );
$one = $alice->call( 'GET', $RC . '/addresses/shared-host1' )[1]['items'][0] ?? null;
eq( $one, array( 'name' => 'shared-host1', 'ip_netmask' => '1.2.2.3/32', 'tag' => array( 'grp.shared-group1' ), 'device_group' => 'shared' ), 'scm-v1: address as the SCM API (ip_netmask, tag list) + device_group' );
$grp = null;
foreach( $g[1]['items'] ?? array() as $x ) if( isset( $x['static'] ) ) { $grp = $x; break; }
eq( array( is_array( $grp['static'] ?? null ), isset( $grp['device_group'] ) ), array( TRUE, TRUE ), 'scm-v1: static address group with member names' );
$dyn = null;
foreach( $g[1]['items'] ?? array() as $x ) if( isset( $x['dynamic'] ) ) { $dyn = $x; break; }
eq( isset( $dyn['dynamic']['filter'] ), TRUE, 'scm-v1: dynamic address group with filter' );
$sv = $alice->call( 'GET', $RC . '/services' );
$sg = $alice->call( 'GET', $RC . '/service-groups' );
// 17 of the configuration + the predefined service-http / service-https (they belong to shared, read only)
eq( ( $sv[1]['total'] ?? 0 ) + ( $sg[1]['total'] ?? 0 ), 19, 'scm-v1: services + service-groups = the 19 objects of type service (17 + 2 predefined)' );
eq( isset( $sv[1]['items'][0]['protocol'] ), TRUE, 'scm-v1: service with protocol' );
eq( is_array( $sg[1]['items'][0]['members'] ?? null ), TRUE, 'scm-v1: service group with members' );
$tg = $alice->call( 'GET', $RC . '/tags' );
eq( array( $tg[1]['model'] ?? null, $tg[1]['total'] ?? null ), array( 'scm-v1', 6 ), 'scm-v1: tags' );
$locs = array();
foreach( $a[1]['items'] ?? array() as $x ) $locs[ isset( $x['device_group'] ) ? 'device_group' : implode( ',', array_keys( $x ) ) ] = TRUE;
eq( array_keys( $locs ), array( 'device_group' ), 'scm-v1: every Panorama object has device_group' );
foreach( array( 'schedules', 'url-categories', 'external-dynamic-lists', 'log-forwarding-profiles' ) as $res )
{
    $r = $alice->call( 'GET', $RC . '/' . $res );
    eq( array( status( $r ), $r[1]['model'] ?? null, $r[1]['resource'] ?? null ), array( 200, 'scm-v1', $res ), 'scm-v1: ' . $res );
}
$r = $alice->call( 'GET', $RC . '/log-forwarding-profiles' );
eq( array( $r[1]['total'] ?? null, isset( $r[1]['items'][0]['name'] ), isset( $r[1]['items'][0]['device_group'] ) ), array( 1, TRUE, TRUE ), 'scm-v1: the log forwarding profile of the test configuration' );
foreach( array( 'anti-spyware-profiles' => 'rules', 'vulnerability-protection-profiles' => 'rules', 'url-access-profiles' => 'name', 'file-blocking-profiles' => 'rules',
             'antivirus-profiles' => 'decoder', 'wildfire-analysis-profiles' => 'rules' ) as $res => $field )
{
    $r = $alice->call( 'GET', $RC . '/' . $res );
    eq( array( status( $r ), $r[1]['model'] ?? null, ( $r[1]['total'] ?? 0 ) > 0, isset( $r[1]['items'][0][$field] ) ), array( 200, 'scm-v1', TRUE, TRUE ), 'scm-v1: ' . $res );
}
foreach( array( 'dns-security-profiles', 'wildfire-anti-virus-profiles', 'zone-protection-profiles' ) as $res )
    eq( status( $alice->call( 'GET', $RC . '/' . $res ) ), 200, 'scm-v1: ' . $res . ' (none in a Panorama configuration of this test)' );
$r = $alice->call( 'GET', $RC . '/profile-groups' );
eq( array( $r[1]['total'] ?? null, $r[1]['items'][0]['device_group'] ?? null ), array( 1, 'shared' ), 'scm-v1: profile-groups' );
$r = $alice->call( 'GET', $RC . '/zones' );
eq( array( $r[1]['total'] ?? null, isset( $r[1]['items'][0]['template'] ), isset( $r[1]['items'][0]['network'] ) ), array( 3, TRUE, TRUE ), 'scm-v1: zones with their template' );
$r = $alice->call( 'GET', $RC . '/security-rules' );
$rule = $r[1]['items'][0] ?? array();
eq( array( status( $r ), $r[1]['model'] ?? null, $r[1]['total'] ?? null ), array( 200, 'scm-v1', 9 ), 'scm-v1: security-rules' );
eq( array( is_array( $rule['from'] ?? null ), is_array( $rule['source'] ?? null ), isset( $rule['action'] ), (bool)preg_match( '/^[0-9a-f-]{36}$/', $rule['uuid'] ?? '' ),
    in_array( $rule['rulebase'] ?? '', array( 'pre', 'post' ), TRUE ), is_int( $rule['position'] ?? null ), isset( $rule['device_group'] ) ),
    array( TRUE, TRUE, TRUE, TRUE, TRUE, TRUE, TRUE ), 'scm-v1: security rule with SCM fields + uuid, rulebase, position, device_group' );
foreach( array( 'nat-rules', 'decryption-rules', 'authentication-rules', 'default-security-rules' ) as $res )
{
    $r = $alice->call( 'GET', $RC . '/' . $res );
    eq( array( status( $r ), ( $r[1]['total'] ?? 0 ) > 0, isset( $r[1]['items'][0]['name'] ) ), array( 200, TRUE, TRUE ), 'scm-v1: ' . $res );
}
foreach( array( 'app-override-rules', 'pbf-rules', 'qos-policy-rules', 'dos-rules', 'tunnel-inspection-rules', 'captive-portal-rules', 'sdwan-rules', 'network-packet-broker-rules' ) as $res )
    eq( status( $alice->call( 'GET', $RC . '/' . $res ) ), 200, 'scm-v1: ' . $res . ' (none in this test configuration)' );
eq( status( $alice->call( 'GET', $RC . '/security-rules?ruletype=nat' ) ) === 200 && ( $alice->call( 'GET', $RC . '/security-rules?ruletype=nat' )[1]['total'] ?? null ) === 9, TRUE, 'scm-v1: the rule type of a rule resource can not be changed by the request' );
// ?computed=1: the values pan-os-php calculates, as _panosphp
$one = $alice->call( 'GET', $RC . '/addresses/shared-host1?computed=1' )[1]['items'][0] ?? array();
eq( array( $one['_panosphp']['ip_count'] ?? null, ( $one['_panosphp']['references'] ?? 0 ) > 0 ), array( 1, TRUE ), 'computed=1: address with ip_count and references' );
eq( isset( $alice->call( 'GET', $RC . '/addresses/shared-host1' )[1]['items'][0]['_panosphp'] ), FALSE, 'without computed=1: plain SCM shape' );
$r = $alice->call( 'GET', $RC . '/anti-spyware-profiles?computed=1' );
$c = $r[1]['items'][0]['_panosphp'] ?? array();
eq( array( array_key_exists( 'visibility', $c ), array_key_exists( 'best_practice', $c ), isset( $c['checks']['rules'], $c['checks']['inline'] ) ), array( TRUE, TRUE, TRUE ),
    'computed=1: anti-spyware profile with visibility, best_practice and single checks' );
$c = $alice->call( 'GET', $RC . '/profile-groups?computed=1' )[1]['items'][0]['_panosphp'] ?? array();
eq( array_key_exists( 'visibility', $c ), TRUE, 'computed=1: profile group' );
$c = $alice->call( 'GET', $RC . '/security-rules?computed=1' )[1]['items'][0]['_panosphp'] ?? array();
eq( array_key_exists( 'profiles_visibility', $c ), TRUE, 'computed=1: security rule with the verdict of its profiles' );
eq( status( $alice->call( 'GET', $RC . '/addresses?model=display-v0&computed=1' ) ), 400, 'computed=1 only with scm-v1' );
eq( status( $alice->call( 'GET', $RC . '/rules?model=scm-v1' ) ), 400, 'scm-v1: the type resource rules has no scm-v1 model (use security-rules, …)' );

eq( status( $alice->call( 'GET', $RC . '/addresses?model=nosuch' ) ), 400, 'model checked' );
eq( isset( $alice->call( 'GET', 'meta' )[1]['resources']['address-groups'] ), TRUE, 'meta lists the SCM resources' );
eq( status( $alice->call( 'GET', $RC . '/addresses?limit=0' ) ), 400, 'REST: limit checked' );
eq( status( $alice->call( 'GET', $RC . '/addresses?limit=999999' ) ), 400, 'REST: limit maximum' );
$r = $alice->call( 'GET', $RC . '/addresses/shared-host1' );
eq( array( status( $r ), $r[1]['items'][0]['name'] ?? null, $r[1]['items'][0]['device_group'] ?? null ), array( 200, 'shared-host1', 'shared' ), 'REST: GET one address' );
eq( status( $alice->call( 'GET', $RC . '/addresses/no-such-object' ) ), 404, 'REST: unknown object' );
eq( status( $alice->call( 'GET', $RC . '/addresses/' . rawurlencode( 'x) or (name regex /./' ) ) ), 400, 'REST: a name can not change the filter' );
eq( status( $alice->call( 'GET', $RC . '/nosuchresource' ) ), 404, 'REST: unknown resource' );
eq( $alice->call( 'GET', $RC . '/rules?ruletype=security' )[1]['total'] ?? null, 9, 'REST: GET rules' );
eq( status( $alice->call( 'GET', $RC . '/security-profiles' ) ), 200, 'REST: GET security-profiles' );
foreach( array( 'applications', 'devices', 'interfaces', 'log-profiles', 'dns-rules', 'threat-rules' ) as $res )
{
    $r = $alice->call( 'GET', $RC . '/' . $res . '?limit=2' );
    eq( array( status( $r ), ( $r[1]['total'] ?? 0 ) > 0 ), array( 200, TRUE ), 'REST: read only type ' . $res );
}
foreach( array( 'schedules', 'edls', 'zone-protection-profiles', 'ike-gateways', 'static-routes' ) as $res )
    eq( status( $alice->call( 'GET', $RC . '/' . $res ) ), 200, 'REST: type without objects in this configuration: ' . $res );
eq( status( $alice->call( 'POST', $RC . '/applications/actions', array( 'location' => 'any', 'actions' => 'display' ) ) ), 400, 'REST: no actions on a read only type' );
$r = $alice->call( 'POST', $RC . '/addresses/actions', array( 'type' => 'service', 'location' => 'shared', 'filter' => '(name eq shared-host1)', 'actions' => 'description-append:-rest' ) );
eq( array( status( $r ), $r[1]['processed'] ?? null ), array( 200, 1 ), 'REST: POST addresses/actions (the type comes from the resource, not from the body)' );
eq( status( $alice->call( 'GET', $RC . '/addresses', null ) ), 200, 'REST: read after change' );
$anon2 = new Client();
eq( status( $anon2->call( 'GET', $RC . '/addresses' ) ), 401, 'REST: no login' );
eq( status( $bob->call( 'GET', $RC . '/addresses' ) ), 404, 'REST: no access' );
eq( status( $alice->call( 'PUT', $R . '/members', array( 'user' => 'bob', 'role' => 'read', 'types' => array( 'address', 'application' ), 'scope' => array( 'shared' ) ) ) ), 200, 'REST: bob limited' );
eq( status( $bob->call( 'GET', $RC . '/addresses?location=shared' ) ), 200, 'REST limited: granted' );
$r = $bob->call( 'GET', $RC . '/locations' );
eq( array( status( $r ), $r[1]['any'] ?? null, array_column( $r[1]['locations'] ?? array(), 'name' ), $r[1]['templates'] ?? null ), array( 200, FALSE, array( 'shared' ), array() ),
    'locations limited: only the granted ones, no any, no templates' );
$r = $bob->call( 'GET', $RC . '/counts' );
$all = $alice->call( 'GET', $RC . '/counts' )[1]['counts'] ?? array();
eq( array( status( $r ), array_values( array_unique( array_map( function( $k ) { return explode( '/', $k )[0]; }, array_keys( $r[1]['counts'] ?? array() ) ) ) ), ( $r[1]['counts']['address'] ?? 0 ) > 0 && $r[1]['counts']['address'] < ( $all['address'] ?? 0 ) ),
    array( 200, array( 'address' ), TRUE ), 'counts limited: only the types and locations of the member' );
// the search: only what the member may read (types, locations); an IP address finds the objects that contain it
$sr = $alice->call( 'GET', $RC . '/search?q=SHARED-host1' );
$sb = $bob->call( 'GET', $RC . '/search?q=host' );
$sip = $alice->call( 'GET', $RC . '/search?q=10.0.7.7' );
eq( array( status( $sr ), $sr[1]['rows'][0]['name'] ?? null, $sr[1]['rows'][0]['type'] ?? null, $sr[1]['rows'][0]['location'] ?? null, in_array( 'Datacenter Subnet', array_column( $sip[1]['rows'] ?? array(), 'name' ), TRUE ) ),
    array( 200, 'shared-host1', 'address', 'shared', TRUE ), 'search: by name without case, an IP address finds its network' );
eq( array( status( $sb ), array_values( array_unique( array_column( $sb[1]['rows'] ?? array(), 'type' ) ) ), array_values( array_unique( array_column( $sb[1]['rows'] ?? array(), 'location' ) ) ) ),
    array( 200, array( 'address' ), array( 'shared' ) ), 'search limited: only the types and locations of the member' );
eq( array( status( $alice->call( 'GET', $RC . '/search?q=x' ) ), status( $alice->call( 'GET', $RC . '/search?q=' . str_repeat( 'x', 101 ) ) ) ), array( 400, 400 ), 'search: the text is checked' );
eq( status( $bob->call( 'GET', $RC . '/review' ) ), 403, 'review: a member limited to types / locations gets none' );
$r = $bob->call( 'GET', $RC . '/findings' );
eq( array( status( $r ), array_values( array_unique( array_column( $r[1]['findings'] ?? array(), 'type' ) ) ), in_array( null, array_column( $r[1]['findings'] ?? array( array( 'count' => null ) ), 'count' ), TRUE ) ),
    array( 200, array( 'address' ), FALSE ), 'findings limited: only the types of the member' );
// a large version that is not loaded: not without being asked, then kept with the version
$big = $alice->call( 'POST', $R . '/configs', null, array( 'big.xml', str_replace( '<mgt-config/>', '<mgt-config/><!--' . str_repeat( 'x', 5300000 ) . '-->', $fw ) ) )[1]['cid'] ?? '';
$b1 = $alice->call( 'GET', $R . '/configs/' . $big . '/findings' );
$b2 = $alice->call( 'GET', $R . '/configs/' . $big . '/findings?check=1' );
eq( array( $b1[1]['state'] ?? null, $b2[1]['state'] ?? null, array_column( $b2[1]['findings'] ?? array(), 'count', 'id' )['address-unused'] ?? null, $b2[1]['unsaved'] ?? null ), array( 'not-checked', 'checked', 1, FALSE ),
    'findings: a large version only on request' );
eq( status( $alice->call( 'DELETE', $R . '/configs/' . $big ) ), 200, 'findings: the large version removed' );
$r = $bob->call( 'GET', $RC . '/references?type=address&location=shared&name=' . rawurlencode( 'new test 2' ) );
$o = $r[1]['objects'][0] ?? array();
eq( array( status( $r ), array_column( $o['references'] ?? array(), 'name' ), $o['hidden'] ?? null ), array( 200, array( 'group-with-duplicate-child' ), 5 ),
    'references limited: only inside the types / locations of the member, the others counted' );
eq( status( $bob->call( 'GET', $RC . '/references?type=address&name=x' ) ), 403, 'references limited: a location is needed' );
eq( status( $bob->call( 'GET', $RC . '/addresses' ) ), 403, 'REST limited: location needed' );
eq( status( $bob->call( 'GET', $RC . '/addresses/shared-host1' ) ), 403, 'REST limited: one object without location' );
eq( status( $bob->call( 'GET', $RC . '/addresses/shared-host1?location=shared' ) ), 200, 'REST limited: one object in the scope' );
eq( status( $bob->call( 'GET', $RC . '/services?location=shared' ) ), 403, 'REST limited: other type' );
eq( status( $bob->call( 'GET', $RC . '/applications?location=shared' ) ), 403, 'REST limited: type without location objects refused with a scope' );
eq( status( $alice->call( 'DELETE', $R ) ), 200, 'REST project deleted' );

// ---- 12j. runs (jobs): stats
function waitRun( $client, $path )
{
    for( $i = 0; $i < 600; $i++ )
    {
        $r = $client->call( 'GET', $path );
        if( !in_array( $r[1]['state'] ?? '', array( 'waiting', 'queued', 'running' ), TRUE ) )
            return $r;
        usleep( 200000 );
    }
    return $r;
}
$r = $alice->call( 'POST', 'projects', array( 'name' => 'Runs' ) );
$J = 'projects/' . $r[1]['pid'];
$r = $alice->call( 'POST', $J . '/configs', null, array( 'j.xml', $xml ) );
$JC = $J . '/configs/' . $r[1]['cid'];
eq( status( $anon2->call( 'POST', $JC . '/stats/runs', array() ) ), 401, 'runs: no login' );
eq( status( $bob->call( 'POST', $JC . '/stats/runs', array() ) ), 404, 'runs: no access' );
eq( status( $alice->call( 'POST', $JC . '/diff/runs', array() ) ), 404, 'runs: type that is not offered' );
eq( status( $alice->call( 'POST', $JC . '/stats/runs', array( 'location' => '../x' ) ) ), 400, 'runs: location checked' );
$r = $alice->call( 'POST', $JC . '/stats/runs', array( 'location' => 'any', 'in' => '/etc/passwd', 'actions' => 'exportToExcel:/tmp/x', 'out' => '/tmp/y' ) );
eq( array( status( $r ), $r[1]['state'] ?? null, $r[1]['args'] ?? null ), array( 202, 'queued', array( 'location=any', 'actions=display-bpa', 'json-to-folder', 'debugapi' ) ), 'runs: stats queued; arguments of the request are not taken over' );
$run = $J . '/runs/' . $r[1]['jid'];
$r = waitRun( $alice, $run );
eq( $r[1]['state'] ?? null, 'done', 'runs: stats done' );
$names = array_column( $r[1]['files'] ?? array(), 'name' );
eq( array( in_array( 'run.log', $names, TRUE ), in_array( 'json/debugAPI_string.json', $names, TRUE ) ), array( TRUE, TRUE ), 'runs: result files listed (' . implode( ', ', $names ) . ')' );
$r = $alice->call( 'GET', $run . '/files/json/debugAPI_string.json' );
eq( array( status( $r ), is_string( $r[1] ) ? ( strpos( $r[1], 'adoption' ) !== FALSE ) : isset( $r[1] ) ), array( 200, TRUE ), 'runs: result file downloaded' );
$log = $alice->call( 'GET', $run . '/files/run.log' );
eq( array( status( $log ), strpos( is_string( $log[1] ) ? $log[1] : json_encode( $log[1] ), $data ) ), array( 200, FALSE ), 'runs: no server path in the log' );
eq( status( $alice->call( 'GET', $run . '/files/' . rawurlencode( '../../viewer.sqlite' ) ) ), 404, 'runs: no file outside the run (encoded ..)' );
// all files of a run as one zip: here with an SCM export in it; nothing hidden (key store, sensitive), no path of the server
$zipDir = $data . '/projects/' . explode( '/', $run )[1] . '/jobs/' . basename( $run );
$zipOf = function( $body ) use ( $data ) {
    file_put_contents( $data . '/t.zip', (string)$body );
    $z = new ZipArchive();
    $l = array();
    if( $z->open( $data . '/t.zip' ) === TRUE )
        for( $i = 0; $i < $z->numFiles; $i++ )
            $l[$z->getNameIndex( $i )] = $z->getFromIndex( $i );
    ksort( $l );
    unlink( $data . '/t.zip' );
    return $l;
};
$plain = $alice->call( 'GET', $run . '/zip' );
mkdir( $zipDir . '/scm-export/1234567890/20261222-100000/config/folders/All', 0700, TRUE );
mkdir( $zipDir . '/.sensitive', 0700, TRUE );
file_put_contents( $zipDir . '/scm-export/1234567890/20261222-100000/manifest.json', '{"format_version":6}' );
file_put_contents( $zipDir . '/scm-export/1234567890/20261222-100000/config/folders/All/20_addresses.json', '{"data":[]}' );
file_put_contents( $zipDir . '/.sensitive/psk-list.csv', 'secret' );
file_put_contents( $zipDir . '/.panconfkeystore', 'secret' );
file_put_contents( $zipDir . '/extra.log', 'at ' . $zipDir . '/x' );
$zr = $alice->call( 'GET', $run . '/zip' );
$zl = $zipOf( $zr[1] );
$listed = array_column( $alice->call( 'GET', $run )[1]['files'] ?? array(), 'name' );
sort( $listed );
eq( array( status( $plain ), status( $zr ), array_keys( $zl ) === $listed, count( preg_grep( '#(^|/)\.#', array_keys( $zl ) ) ), $zl['scm-export/1234567890/20261222-100000/config/folders/All/20_addresses.json'] ?? null,
    strpos( (string)( $zl['extra.log'] ?? '' ), 'at <data>' ) === 0, glob( $data . '/central/run-zip/*' ) ),
    array( 200, 200, TRUE, 0, '{"data":[]}', TRUE, array() ), 'runs: all files as one zip - the files of the list, nothing hidden, no path of the server, no copy stays' );
eq( array( status( $bob->call( 'GET', $run . '/zip' ) ), status( $alice->call( 'GET', dirname( $run ) . '/' . str_repeat( 'a', 32 ) . '/zip' ) ) ), array( 404, 404 ), 'runs: zip only for members of the project, only of a run of it' );
// a result larger than the limit of the page (JOB_FILE_MAX): downloaded from the disk, of any size - and as a zip of its own
$bigSize = ViewerApp::JOB_FILE_MAX + 1048576;
foreach( array( 'big.html', 'big.log' ) as $bn )
{
    $bh = fopen( $zipDir . '/' . $bn, 'wb' );
    fwrite( $bh, '<html>start' );
    ftruncate( $bh, $bigSize - 3 );
    fseek( $bh, 0, SEEK_END );
    fwrite( $bh, 'end' );
    fclose( $bh );
}
$big = $alice->call( 'GET', $run . '/files/big.html' );
eq( array( status( $big ), is_string( $big[1] ) ? strlen( $big[1] ) : -1, is_string( $big[1] ) ? substr( $big[1], 0, 11 ) . substr( $big[1], -3 ) : '' ), array( 200, $bigSize, '<html>startend' ),
    'runs: a result file larger than ' . ( ViewerApp::JOB_FILE_MAX / 1048576 ) . ' MB is downloaded, complete' );
unset( $big );
eq( status( $alice->call( 'GET', $run . '/view/big.html' ) ), 413, 'runs: … but not shown in the page' );
$bz = $alice->call( 'GET', $run . '/files/big.html?zip=1' );
$bzHead = implode( "\n", $alice->headers );
$bzSize = is_string( $bz[1] ) ? strlen( $bz[1] ) : -1;
$bl = $zipOf( $bz[1] );
eq( array( status( $bz ), array_keys( $bl ), strlen( (string)( $bl['big.html'] ?? '' ) ), $bzSize > 0 && $bzSize < 1048576, (bool)preg_match( '/filename="big\.html\.zip"/', $bzHead ), (bool)preg_match( '#Content-Type: application/zip#i', $bzHead ),
    glob( $data . '/central/run-zip/*' ) ), array( 200, array( 'big.html' ), $bigSize, TRUE, TRUE, TRUE, array() ), 'runs: one result file as a zip (?zip=1) - the file complete, a fraction of the size, no copy stays' );
unset( $bz, $bl );
$lz = $zipOf( $alice->call( 'GET', $run . '/files/extra.log?zip=1' )[1] );
eq( array( array_keys( $lz ), strpos( (string)( $lz['extra.log'] ?? '' ), 'at <data>' ) ), array( array( 'extra.log' ), 0 ), 'runs: a log as a zip - no path of the server' );
eq( array( status( $alice->call( 'GET', $run . '/files/big.log' ) ), status( $alice->call( 'GET', $run . '/files/big.log?zip=1' ) ) ), array( 413, 413 ), 'runs: a log / text larger than the limit stays refused (its server paths are replaced in memory)' );
eq( array( status( $bob->call( 'GET', $run . '/files/big.html?zip=1' ) ), status( $bob->call( 'GET', $run . '/files/big.html' ) ), status( $alice->call( 'GET', $run . '/files/' . rawurlencode( '../../viewer.sqlite' ) . '?zip=1' ) ) ),
    array( 404, 404, 404 ), 'runs: download / zip of a file only for members of the project, no file outside the run' );
unlink( $zipDir . '/big.html' );
unlink( $zipDir . '/big.log' );
exec( 'rm -rf ' . escapeshellarg( $zipDir . '/scm-export' ) . ' ' . escapeshellarg( $zipDir . '/.sensitive' ) . ' ' . escapeshellarg( $zipDir . '/.panconfkeystore' ) . ' ' . escapeshellarg( $zipDir . '/extra.log' ) );
eq( status( $alice->call( 'GET', $run . '/files/nosuchfile' ) ), 404, 'runs: unknown file' );
eq( count( $alice->call( 'GET', $J . '/runs' )[1]['runs'] ?? array() ), 1, 'runs: list' );
eq( status( $bob->call( 'GET', $run ) ), 404, 'runs: other user' );
eq( status( $alice->call( 'PUT', $J . '/members', array( 'user' => 'bob', 'role' => 'read' ) ) ), 200, 'runs: bob read' );
eq( status( $bob->call( 'GET', $run . '/files/run.log' ) ), 200, 'runs: read member reads a result' );
eq( status( $bob->call( 'DELETE', $run ) ), 403, 'runs: read member can not delete the run of another user' );
$r = $bob->call( 'POST', $JC . '/stats/runs', array() );
eq( status( $r ), 202, 'runs: read member starts a run' );
eq( status( $bob->call( 'DELETE', $J . '/runs/' . $r[1]['jid'] ) ), 200, 'runs: cancel the own run' );
eq( in_array( waitRun( $bob, $J . '/runs/' . $r[1]['jid'] )[1]['state'] ?? null, array( 'cancelled' ), TRUE ), TRUE, 'runs: cancelled' );
eq( status( $alice->call( 'PUT', $J . '/members', array( 'user' => 'bob', 'role' => 'read', 'scope' => array( 'shared' ) ) ) ), 200, 'runs: bob limited' );
eq( status( $bob->call( 'POST', $JC . '/stats/runs', array() ) ), 403, 'runs: limited member can not run on the whole configuration' );
eq( status( $bob->call( 'GET', $run ) ), 403, 'runs: limited member can not read results of the whole configuration' );
$r = $alice->call( 'POST', $J . '/tokens', array( 'label' => 'cdss', 'role' => 'read', 'days' => 1 ) );
$tk = new Client(); $tk->bearer = $r[1]['token'];
$r = $tk->call( 'POST', $JC . '/stats/runs', array() );
eq( status( $r ), 202, 'runs: started with an API token' );
eq( waitRun( $tk, $J . '/runs/' . $r[1]['jid'] )[1]['state'] ?? null, 'done', 'runs: done with an API token' );
eq( status( $alice->call( 'DELETE', $run ) ), 200, 'runs: finished run deleted' );
eq( status( $alice->call( 'GET', $run ) ), 404, 'runs: gone' );
eq( status( $alice->call( 'DELETE', $J ) ), 200, 'runs project deleted' );

// ---- 12j2. exports: a list as a file (HTML / Excel / CSV) in the area "Exports" of the project - a run of type export
$m = $alice->call( 'GET', 'meta' )[1]['types'] ?? array();
eq( array( isset( $m['rule']['exports']['exportToExcel'] ) || isset( $m['rule']['exports']['exporttoexcel'] ), count( $m['address']['exports'] ?? array() ) > 0,
    isset( $m['device']['exports']['display-shadowrule'] ), isset( $m['device']['exports']['threat-report-bp-change-plan'] ) ),
    array( TRUE, TRUE, FALSE, FALSE ), 'exports: offered per type; actions that need a live device are no export' );
// the options of a report come from utils/lib/util_action_filter.json (generated) and the allow list action-classes.json:
// both have to be built again with every new action / option - the rule export offers the new option, the variables
// report is an export
$ruleFields = array();
foreach( $m['rule']['exports'] ?? array() as $an => $ad )
    if( strtolower( $an ) === 'exporttoexcel' )
        foreach( $ad['args'] as $aa )
            if( ( $aa['name'] ?? '' ) === 'additionalFields' )
                $ruleFields = $aa['choices'] ?? array();
eq( array( in_array( 'ResolveZoneSummary', $ruleFields, TRUE ), in_array( 'ResolveGroupPath', $ruleFields, TRUE ), in_array( 'ResolveZoneSummary', $m['rule']['export_columns'] ?? $ruleFields, TRUE ) ), array( TRUE, TRUE, TRUE ),
    'exports: the rule export offers ResolveZoneSummary (the generated action list is up to date)' );
exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $here . '/../utils/develop/config-viewer/bin/action-classes.php' ) . ' check 2>&1', $acOut, $acRc );
eq( $acRc, 0, 'action-classes.json is up to date with the actions of pan-os-php' . ( $acRc !== 0 ? ' - ' . implode( ' ', array_slice( $acOut, -3 ) ) : '' ) );
$withExports = count( array_filter( $m, function( $t ) { return count( $t['exports'] ?? array() ) > 0; } ) );
eq( $withExports >= 10, TRUE, 'exports: many types offer exports (' . $withExports . ')' );
$xf = null;
foreach( $m['rule']['exports'] ?? array() as $an => $ad )
    if( strtolower( $an ) === 'exporttoexcel' )
        foreach( $ad['args'] as $aa )
            if( $aa['name'] === 'additionalFields' )
                $xf = $aa['choices'] ?? array();
eq( array( is_array( $xf ), in_array( 'ResolveAddressSummary', (array)$xf, TRUE ), in_array( 'HitCount', (array)$xf, TRUE ), in_array( 'PSKcleartext', (array)$xf, TRUE ) ),
    array( TRUE, TRUE, FALSE, FALSE ), 'exports: no field of a live device and no secret among the choices' );
$r = $alice->call( 'POST', 'projects', array( 'name' => 'Exports' ) );
$X = 'projects/' . $r[1]['pid'];
$r = $alice->call( 'POST', $X . '/configs', null, array( 'x.xml', $xml ) );
$XC = $X . '/configs/' . $r[1]['cid'];
$xcid = $r[1]['cid'];
eq( status( $alice->call( 'POST', $X . '/export/runs', array( 'type' => 'rule', 'action' => 'exporttohtml' ) ) ), 404, 'exports: only of a version' );
eq( status( $alice->call( 'POST', $XC . '/export/runs', array( 'type' => 'rule', 'action' => 'delete' ) ) ), 400, 'exports: an action that changes is no export' );
eq( status( $alice->call( 'POST', $XC . '/export/runs', array( 'type' => 'nosuchtype', 'action' => 'exporttohtml' ) ) ), 400, 'exports: type checked' );
eq( status( $alice->call( 'POST', $XC . '/export/runs', array( 'type' => 'rule', 'action' => 'exporttohtml', 'location' => '../x' ) ) ), 400, 'exports: location checked' );
eq( status( $alice->call( 'POST', $XC . '/export/runs', array( 'type' => 'rule', 'action' => 'exporttohtml', 'args' => array( 'filename' => '/tmp/x.html' ) ) ) ), 400, 'exports: the file name is not given by the request' );
eq( status( $alice->call( 'POST', $XC . '/export/runs', array( 'type' => 'rule', 'action' => 'exporttoexcel', 'args' => array( 'additionalFields' => 'HitCount' ) ) ) ), 400, 'exports: a field of a live device refused' );
eq( status( $alice->call( 'POST', $XC . '/export/runs', array( 'type' => 'rule', 'action' => 'exporttoexcel', 'args' => array( 'additionalFields' => 'WhereUsed,x:/etc' ) ) ) ), 400, 'exports: argument checked' );
eq( status( $alice->call( 'POST', $XC . '/export/runs', array( 'type' => 'rule', 'action' => 'exporttohtml', 'filter' => '(name eq `id`)' ) ) ), 400, 'exports: filter checked' );
$r = $alice->call( 'POST', $XC . '/export/runs', array( 'type' => 'rule', 'action' => 'exportToHtml', 'location' => 'any', 'ruletype' => 'security', 'in' => '/etc/passwd', 'actions' => 'delete' ) );
eq( array( status( $r ), $r[1]['args'] ?? null ), array( 202, array( 'location=any', 'ruletype=security', 'actions=exporttohtml:rule-security-exporttohtml.html' ) ),
    'exports: queued, the file named by the viewer, other fields of the request not taken over' );
$e1 = $X . '/runs/' . $r[1]['jid'];
$r = $alice->call( 'POST', $XC . '/export/runs', array( 'type' => 'address', 'action' => 'exporttoexcel', 'location' => 'any', 'args' => array( 'additionalFields' => array( 'WhereUsed' ) ) ) );
eq( status( $r ), 202, 'exports: Excel with an additional field queued' );
$e2 = $X . '/runs/' . $r[1]['jid'];
$r = waitRun( $alice, $e1 );
if( ( $r[1]['state'] ?? '' ) !== 'done' )
    print "run.log:\n" . substr( (string)$alice->call( 'GET', $e1 . '/files/run.log' )[1], -1500 ) . "\n";
eq( array( $r[1]['state'] ?? null, in_array( 'rule-security-exporttohtml.html', array_column( $r[1]['files'] ?? array(), 'name' ), TRUE ) ), array( 'done', TRUE ), 'exports: HTML written in the folder of the export' );
$r = $alice->call( 'GET', $e1 . '/view/rule-security-exporttohtml.html' );
eq( status( $r ), 200, 'exports: HTML shown in the result view' );
$r = waitRun( $alice, $e2 );
eq( array( $r[1]['state'] ?? null, in_array( 'address-exporttoexcel.html', array_column( $r[1]['files'] ?? array(), 'name' ), TRUE ) ), array( 'done', TRUE ), 'exports: Excel export written' );
$r = $alice->call( 'POST', $XC . '/export/runs', array( 'type' => 'securityprofile', 'action' => 'exportsptohtml', 'location' => 'any', 'securityprofiletype' => 'any' ) );
eq( status( $r ), 202, 'exports: report of the security profiles queued' );
$r = waitRun( $alice, $X . '/runs/' . $r[1]['jid'] );
eq( array( $r[1]['state'] ?? null, in_array( 'securityprofile-exportsptohtml.html', array_column( $r[1]['files'] ?? array(), 'name' ), TRUE ) ), array( 'done', TRUE ), 'exports: report of the security profiles written' );
eq( status( $alice->call( 'DELETE', $X . '/runs/' . $r[1]['jid'] ) ), 200, 'exports: report deleted' );
$r = $alice->call( 'GET', $X . '/exports' );
$ex = $r[1]['exports'] ?? array();
eq( array( count( $ex ), $ex[1]['export']['type'] ?? null, $ex[1]['export']['ruletype'] ?? null, $ex[0]['export']['args']['additionalFields'] ?? null, count( $ex[0]['files'] ?? array() ) > 0, $ex[0]['version'] ?? null ),
    array( 2, 'rule', 'security', 'WhereUsed', TRUE, 'x.xml' ), 'exports: listed newest first with what was exported and their files' );
eq( count( $alice->call( 'GET', $X . '/exports?cid=' . $xcid )[1]['exports'] ?? array() ), 2, 'exports: of one version' );
eq( status( $alice->call( 'GET', $X . '/exports?cid=nosuch' ) ), 404, 'exports: unknown version' );
eq( status( $bob->call( 'GET', $X . '/exports' ) ), 404, 'exports: no access' );
eq( status( $alice->call( 'DELETE', $e1 ) ), 200, 'exports: deleted like a run' );
eq( count( $alice->call( 'GET', $X . '/exports' )[1]['exports'] ?? array() ), 1, 'exports: gone from the list' );
eq( status( $alice->call( 'DELETE', $X ) ), 200, 'exports project deleted' );

// ---- 12p. project files (playbook JSON, BP JSON) and playbook runs
$r = $alice->call( 'POST', 'projects', array( 'name' => 'Playbook' ) );
$PB = 'projects/' . $r[1]['pid'];
$r = $alice->call( 'POST', $PB . '/configs', null, array( 'p.xml', $xml ) );
$PBC = $PB . '/configs/' . $r[1]['cid'];
$steps = array(
    array( 'type' => 'address', 'actions' => 'actions=exportToExcel:addresses.html', 'location' => 'location=any', 'comment' => 'export' ),
    array( 'type' => 'address', 'actions' => 'actions=description-Append:-pb', 'filter' => 'filter=(name eq shared-host1)', 'location' => 'location=shared', 'pie_slice' => 'x' ),
    array( 'type' => 'rule', 'actions' => 'actions=logend-Enable', 'location' => 'location=any', 'outputformatset' => 'outputformatset=rules-set.txt' ),
);
$good = json_encode( array( 'stagename' => 'whatever/x-', 'header-comment' => 'test', 'command' => $steps ) );
$up = function( $client, $path, $kind, $content ) { return $client->call( 'POST', $path . '/files?kind=' . $kind, null, array( 'pb.json', $content, 'file' ) ); };
$badPlaybooks = array(
    'not JSON' => '{',
    'no command list' => json_encode( array( 'x' => 1 ) ),
    'key in' => json_encode( array( 'in' => '/etc/passwd', 'command' => $steps ) ),
    'key projectfolder' => json_encode( array( 'projectfolder' => '/tmp', 'command' => $steps ) ),
    'type not offered' => json_encode( array( 'command' => array( array( 'type' => 'upload', 'actions' => 'actions=display' ) ) ) ),
    'type ssh-connector' => json_encode( array( 'command' => array( array( 'type' => 'ssh-connector' ) ) ) ),
    'argument in=' => json_encode( array( 'command' => array( array( 'type' => 'address', 'x' => 'in=/etc/passwd', 'actions' => 'actions=display' ) ) ) ),
    'argument out=' => json_encode( array( 'command' => array( array( 'type' => 'address', 'x' => 'out=/tmp/x.xml' ) ) ) ),
    'argument shadow-bpjsonfile=' => json_encode( array( 'command' => array( array( 'type' => 'securityprofile', 'x' => 'shadow-bpjsonfile=/etc/passwd' ) ) ) ),
    'export with a path' => json_encode( array( 'command' => array( array( 'type' => 'address', 'actions' => 'actions=exportToExcel:../../x.html' ) ) ) ),
    'export with an absolute path' => json_encode( array( 'command' => array( array( 'type' => 'address', 'actions' => 'actions=exportToExcel:/tmp/x.html' ) ) ) ),
    'second action with a path' => json_encode( array( 'command' => array( array( 'type' => 'address', 'actions' => 'actions=display/exportToExcel:../x.html' ) ) ) ),
    'outputformatset with a path' => json_encode( array( 'command' => array( array( 'type' => 'rule', 'actions' => 'actions=display', 'o' => 'outputformatset=../x.txt' ) ) ) ),
    'exportCSV with a path' => json_encode( array( 'command' => array( array( 'type' => 'html-merger', 'e' => 'exportCSV=/tmp/x.xlsx' ) ) ) ),
    'file filter' => json_encode( array( 'command' => array( array( 'type' => 'address', 'actions' => 'actions=display', 'filter' => 'filter=(name is.in.file /etc/passwd)' ) ) ) ),
    'action that reaches another system' => json_encode( array( 'command' => array( array( 'type' => 'address', 'actions' => 'actions=upload-x' ) ) ) ),
    'file-writing action that is not an export, with a path' => json_encode( array( 'command' => array( array( 'type' => 'device', 'actions' => 'actions=display-shadowrule:../x.xlsx' ) ) ) ),
    'action that reads a file of the server' => json_encode( array( 'command' => array( array( 'type' => 'rule', 'actions' => 'actions=dst-add-from-file:/etc/passwd' ) ) ) ),
    'action that does a DNS lookup' => json_encode( array( 'command' => array( array( 'type' => 'address', 'actions' => 'actions=value-set-reverse-dns' ) ) ) ),
    'action that is not in the allow list' => json_encode( array( 'command' => array( array( 'type' => 'address', 'actions' => 'actions=no-such-action' ) ) ) ),
    'subquery that reads a file' => json_encode( array( 'command' => array( array( 'type' => 'address', 'actions' => 'actions=display', 'filter' => 'filter=(name eq x)', 's' => 'subquery1=(name is.in.file /etc/passwd)' ) ) ) ),
    'argument that is no text' => json_encode( array( 'command' => array( array( 'type' => 'address', 'actions' => array( 'actions=display' ) ) ) ) ),
    'path in the scm variant of a step' => json_encode( array( 'command' => array( array( 'type' => 'address', 'actions' => 'actions=display', 'scm' => array( 'actions' => 'actions=exportToExcel:/tmp/x.html' ) ) ) ) ),
);
foreach( $badPlaybooks as $what => $content )
    eq( status( $up( $alice, $PB, 'playbook', $content ) ), 400, 'playbook refused: ' . $what );
$r = $up( $alice, $PB, 'playbook', json_encode( array( 'command' => array( array( 'type' => 'rule', 'actions' => 'actions=exportToExcel:r.html', 'location' => 'location=any' ),
    array( 'type' => 'html-merger', 'exportCSV' => 'exportCSV=report.xlsx', 'pretty' => 'pretty' ) ) ) ) );
eq( status( $r ), 201, 'playbook accepted: an html-merger step with the option pretty' );
$alice->call( 'DELETE', $PB . '/files/' . ( $r[1]['fid'] ?? 'x' ) );
$r = $up( $alice, $PB, 'playbook', json_encode( array( 'command' => array( array( 'type' => 'variable', 'actions' => 'actions=exportToExcel:variables.html', 'location' => 'location=any' ) ) ) ) );
eq( status( $r ), 201, 'playbook accepted: the variables report (type=variable actions=exportToExcel)' );
$alice->call( 'DELETE', $PB . '/files/' . ( $r[1]['fid'] ?? 'x' ) );
foreach( array( 'the visibility playbook shipped with pan-os-php (with scm variants)' => $here . '/../utils/api/v1/playbook/visibility.json',
             'a shipped playbook with subquery and shadow-ignoreInvalidAddressObjects' => $here . '/../utils/api/v1/playbook/visibility_misconfiguration.json',
             'a shipped playbook with subquery' => $here . '/../utils/api/v1/playbook/best-practice_SP.json' ) as $what => $file )
{
    $r = $up( $alice, $PB, 'playbook', file_get_contents( $file ) );
    eq( status( $r ), 201, 'playbook accepted: ' . $what . ( status( $r ) !== 201 ? ' - ' . json_encode( $r[1] ) : '' ) );
    $alice->call( 'DELETE', $PB . '/files/' . ( $r[1]['fid'] ?? 'x' ) );
}
eq( status( $up( $alice, $PB, 'playbook', json_encode( array( 'command' => array( array( 'type' => 'address', 'scm' => 'x' ) ) ) ) ) ), 400, 'playbook refused: scm that is neither false nor an object' );
eq( status( $up( $alice, $PB, 'playbook', json_encode( array( 'continue-on-error' => 'yes', 'command' => array( array( 'type' => 'address' ) ) ) ) ) ), 400, 'playbook refused: continue-on-error that is not true / false' );
eq( status( $up( $alice, $PB, 'nosuchkind', $good ) ), 400, 'files: kind checked' );
eq( status( $up( $bob, $PB, 'playbook', $good ) ), 404, 'files: no access' );
$r = $up( $alice, $PB, 'playbook', $good );
eq( status( $r ), 201, 'files: playbook uploaded' );
$pbFid = $r[1]['fid'];
$bpJson = file_get_contents( $here . '/../utils/api/v1/bp/scm_bp_sp_panw.json' );
$r = $up( $alice, $PB, 'bp', $bpJson );
eq( status( $r ), 201, 'files: BP JSON uploaded' );
$bpFid = $r[1]['fid'];
eq( count( $alice->call( 'GET', $PB . '/files' )[1]['files'] ?? array() ), 2, 'files: list' );
eq( status( $alice->call( 'GET', $PB . '/files/' . $pbFid . '/download' ) ), 200, 'files: download' );
eq( status( $alice->call( 'POST', $PBC . '/playbook/runs', array() ) ), 400, 'playbook run: playbook file needed' );
eq( status( $alice->call( 'POST', $PBC . '/playbook/runs', array( 'playbook' => $bpFid ) ) ), 400, 'playbook run: a BP JSON is no playbook' );
eq( status( $alice->call( 'POST', $PBC . '/playbook/runs', array( 'playbook' => $pbFid, 'bp' => $pbFid ) ) ), 400, 'playbook run: a playbook is no BP JSON' );
eq( status( $alice->call( 'POST', $PBC . '/playbook/runs', array( 'playbook' => '../../x' ) ) ), 400, 'playbook run: file id checked' );
$r = $alice->call( 'POST', $PBC . '/playbook/runs', array( 'playbook' => $pbFid, 'bp' => $bpFid ) );
eq( status( $r ), 202, 'playbook run: queued' );
$prun = $PB . '/runs/' . $r[1]['jid'];
eq( strpos( json_encode( $r[1] ), $data ), FALSE, 'playbook run: no server path in the answer' );
$r = waitRun( $alice, $prun );
if( ( $r[1]['state'] ?? '' ) !== 'done' )
    print "run.log:\n" . substr( (string)$alice->call( 'GET', $prun . '/files/run.log' )[1], -1500 ) . "\n";
eq( $r[1]['state'] ?? null, 'done', 'playbook run: done' );
$names = array_column( $r[1]['files'] ?? array(), 'name' );
eq( array( in_array( 'out.xml', $names, TRUE ), in_array( 'addresses.html', $names, TRUE ), in_array( 'rules-set.txt', $names, TRUE ), in_array( 'run.log', $names, TRUE ) ),
    array( TRUE, TRUE, TRUE, TRUE ), 'playbook run: result configuration, export and set commands in the folder of the run (' . implode( ', ', $names ) . ')' );
$outside = FALSE;
foreach( $names as $nm ) if( strpos( $nm, '..' ) !== FALSE || $nm[0] === '/' ) $outside = TRUE;
eq( array( $outside, count( glob( $viewer . '/addresses.html' ) ?: array() ) ), array( FALSE, 0 ), 'playbook run: nothing written outside the folder of the run' );
$out = $alice->call( 'GET', $prun . '/files/out.xml' );
eq( array( status( $out ), strpos( (string)$out[1], '-pb' ) !== FALSE ), array( 200, TRUE ), 'playbook run: the result configuration has the change of step 2' );
// continue-on-error: a failing step does not end the run - the steps after it run on the configuration before it; the
// failed steps are in playbook-failed-steps.json (pages of plug-ins: runs() 'failed_steps')
$coe = $up( $alice, $PB, 'playbook', json_encode( array( 'continue-on-error' => TRUE, 'command' => array(
    array( 'type' => 'address', 'location' => 'location=any', 'filter' => 'filter=(name eq shared-host1)', 'actions' => 'actions=description-append:COE1' ),
    array( 'type' => 'address', 'location' => 'location=any', 'filter' => 'filter=(name eq shared-host1)', 'actions' => 'actions=tag-add:tag-that-does-not-exist' ),
    array( 'type' => 'address', 'location' => 'location=any', 'filter' => 'filter=(name eq shared-host1)', 'actions' => 'actions=description-append:COE3' ) ) ) ) );
$rc = $alice->call( 'POST', $PBC . '/playbook/runs', array( 'playbook' => $coe[1]['fid'] ?? 'x' ) );
$rc = waitRun( $alice, $PB . '/runs/' . ( $rc[1]['jid'] ?? 'x' ) );
$coeJid = $rc[1]['jid'] ?? 'x';
$coeOut = (string)$alice->call( 'GET', $PB . '/runs/' . $coeJid . '/files/out.xml' )[1];
$coeFile = $alice->call( 'GET', $PB . '/runs/' . $coeJid . '/files/playbook-failed-steps.json' )[1];
$coeFile = is_array( $coeFile ) ? $coeFile : json_decode( (string)$coeFile, TRUE );
eq( array( $rc[1]['state'] ?? null, strpos( $coeOut, 'COE1 COE3' ) !== FALSE, $coeFile['steps'] ?? null, array_column( $coeFile['failed'] ?? array(), 'step' ) ),
    array( 'done', TRUE, 3, array( 2 ) ), 'playbook with continue-on-error: done, the steps after the failed one ran (on the configuration before it), the failed step listed' );
eq( status( $bob->call( 'POST', $prun . '/save' ) ), 404, 'playbook run: stranger can not save the result' );
$r = $alice->call( 'POST', $prun . '/save' );
eq( array( status( $r ), strpos( $r[1]['note'] ?? '', 'playbook run' ) ), array( 201, 0 ), 'playbook run: result saved as a new version' );
$r2 = $alice->call( 'GET', $PB . '/configs/' . $r[1]['cid'] . '/addresses/shared-host1' );
eq( strpos( $r2[1]['items'][0]['description'] ?? '', '-pb' ) !== FALSE, TRUE, 'playbook run: the new version has the change' );
$r = $alice->call( 'POST', $PBC . '/stats/runs', array( 'bp' => $bpFid ) );
eq( array( status( $r ), in_array( 'shadow-bpjsonfile=%FILES%/' . $bpFid . '.json', $r[1]['args'] ?? array(), TRUE ) ), array( 202, TRUE ), 'stats run with the BP JSON of the project' );
eq( waitRun( $alice, $PB . '/runs/' . $r[1]['jid'] )[1]['state'] ?? null, 'done', 'stats run with the BP JSON: done' );
// BP JSON of the project for reads and changes (?bp=<file id> / body "bp")
$empty = $up( $alice, $PB, 'bp', '{}' )[1]['fid'];
$asName = null;
$def = $alice->call( 'GET', $PBC . '/anti-spyware-profiles?computed=1' );
$withBp = $alice->call( 'GET', $PBC . '/anti-spyware-profiles?computed=1&bp=' . $bpFid );
$withEmpty = $alice->call( 'GET', $PBC . '/anti-spyware-profiles?computed=1&bp=' . $empty );
eq( array( status( $withBp ), $withBp[1]['items'][0]['_panosphp'] ?? null ), array( 200, $def[1]['items'][0]['_panosphp'] ?? 'x' ), 'bp: the same BP JSON as the default gives the same verdicts' );
$pe = $withEmpty[1]['items'][0]['_panosphp'] ?? array();
eq( array( status( $withEmpty ), array_key_exists( 'visibility', $pe ) && $pe['visibility'] === null, array_key_exists( 'best_practice', $pe ) && $pe['best_practice'] === null,
    ( $def[1]['items'][0]['_panosphp']['visibility'] ?? null ) !== null ),
    array( 200, TRUE, TRUE, TRUE ), 'bp: an empty BP JSON of the project - no check, verdicts N/A (null), while the default BP JSON gives a verdict' );
$again = $alice->call( 'GET', $PBC . '/anti-spyware-profiles?computed=1' );
eq( $again[1]['items'][0]['_panosphp'] ?? null, $def[1]['items'][0]['_panosphp'] ?? 'x', 'bp: the next request without bp uses the default BP JSON again' );
eq( status( $alice->call( 'GET', $PBC . '/anti-spyware-profiles?computed=1&bp=' . $pbFid ) ), 400, 'bp: a playbook file is no BP JSON' );
eq( status( $alice->call( 'GET', $PBC . '/anti-spyware-profiles?bp=' . urlencode( '../../../etc/passwd' ) ) ), 400, 'bp: file id checked' );
$r = $alice->call( 'POST', $PBC . '/security-profiles/actions', array( 'location' => 'shared', 'securityprofiletype' => 'spyware', 'actions' => 'alert-only-set', 'bp' => $bpFid ) );
eq( status( $r ), 200, 'bp: change (alert-only-set) with the BP JSON of the project' );
$after = $alice->call( 'GET', $PBC . '/tags?computed=1' );
eq( status( $after ), 200, 'bp: after a change with a BP JSON the loaded configuration still answers (default BP JSON restored)' );
$alice->call( 'POST', $PBC . '/discard' );

// the visibility playbook shipped with pan-os-php, end to end through the API
$r = $up( $alice, $PB, 'playbook', file_get_contents( $here . '/../utils/api/v1/playbook/visibility.json' ) );
$r = $alice->call( 'POST', $PBC . '/playbook/runs', array( 'playbook' => $r[1]['fid'], 'bp' => $bpFid ) );
$vrun = $PB . '/runs/' . $r[1]['jid'];
$r = waitRun( $alice, $vrun );
if( ( $r[1]['state'] ?? '' ) !== 'done' )
    print "run.log:\n" . substr( (string)$alice->call( 'GET', $vrun . '/files/run.log' )[1], -1500 ) . "\n";
$names = array_column( $r[1]['files'] ?? array(), 'name' );
eq( array( $r[1]['state'] ?? null, in_array( 'out.xml', $names, TRUE ), in_array( 'set-commands.txt', $names, TRUE ) ), array( 'done', TRUE, TRUE ),
    'visibility playbook through the API: done, result configuration and set commands' );
$out = (string)$alice->call( 'GET', $vrun . '/files/out.xml' )[1];
eq( array( strpos( $out, 'Alert-Only-AS' ) !== FALSE, strpos( $out, 'Alert_Only_Zone_Protection' ) !== FALSE ), array( TRUE, TRUE ), 'visibility playbook: the result has the alert-only profiles' );

// predefined playbooks (shipped with pan-os-php): visibility.json offered by default, more only by an administrator
$names = function( $r ) { return array_column( $r[1]['playbooks'] ?? array(), 'name' ); };
eq( $names( $bob->call( 'GET', 'playbooks' ) ), array( 'visibility.json' ), 'predefined playbooks: visibility.json offered by default' );
eq( $names( $alice->call( 'GET', 'playbooks' ) ), array( 'visibility.json' ), 'predefined playbooks: also an administrator gets only the offered ones for runs' );
eq( status( $bob->call( 'GET', 'playbooks?all=1' ) ), 404, 'predefined playbooks: the whole list only for an administrator' );
$all = $alice->call( 'GET', 'playbooks?all=1' )[1]['playbooks'] ?? array();
$usable = array_column( array_filter( $all, function( $p ) { return $p['usable']; } ), 'name' );
$notUsable = array_column( array_filter( $all, function( $p ) { return !$p['usable']; } ), 'why', 'name' );
eq( array( count( $all ) === count( glob( $here . '/../utils/api/v1/playbook/*.json' ) ), in_array( 'visibility.json', $usable, TRUE ),
    in_array( 'panorama_rule-merger.json', array_keys( $notUsable ), TRUE ), strpos( $notUsable['panorama_rule-merger.json'] ?? '', 'rule-merger' ) !== FALSE,
    array_column( array_filter( $all, function( $p ) { return $p['on']; } ), 'name' ) ),
    array( TRUE, TRUE, TRUE, TRUE, array( 'visibility.json' ) ), 'predefined playbooks: the administrator sees all, which can run here and why not' );
eq( status( $bob->call( 'PUT', 'playbooks', array( 'enabled' => array( 'best-practice-set.json' ) ) ) ), 404, 'predefined playbooks: only an administrator turns them on' );
eq( status( $alice->call( 'PUT', 'playbooks', array( 'enabled' => array( 'panorama_rule-merger.json' ) ) ) ), 400, 'predefined playbooks: one that can not run here is refused' );
eq( status( $alice->call( 'PUT', 'playbooks', array( 'enabled' => array( '../../etc/passwd' ) ) ) ), 400, 'predefined playbooks: unknown name refused' );
eq( status( $alice->call( 'POST', $PBC . '/playbook/runs', array( 'predefined' => 'best-practice-set.json' ) ) ), 400, 'predefined run: a playbook that is not turned on is refused' );
eq( status( $alice->call( 'POST', $PBC . '/playbook/runs', array( 'predefined' => '../visibility.json' ) ) ), 400, 'predefined run: name checked' );
eq( status( $alice->call( 'POST', $PBC . '/playbook/runs', array( 'predefined' => 'visibility.json', 'playbook' => $pbFid ) ) ), 400, 'predefined run: not together with a playbook file' );
$r = $alice->call( 'PUT', 'playbooks', array( 'enabled' => array( 'best-practice-set.json', 'visibility.json' ) ) );
eq( array( status( $r ), array_column( array_filter( $r[1]['playbooks'] ?? array(), function( $p ) { return $p['on']; } ), 'name' ) ),
    array( 200, array( 'best-practice-set.json', 'visibility.json' ) ), 'predefined playbooks: the administrator turns one more on' );
eq( $names( $bob->call( 'GET', 'playbooks' ) ), array( 'best-practice-set.json', 'visibility.json' ), 'predefined playbooks: offered to every user' );
$r = $alice->call( 'POST', $PBC . '/playbook/runs', array( 'predefined' => 'visibility.json', 'bp' => $bpFid ) );
eq( array( status( $r ), $r[1]['args'][0] ?? null ), array( 202, 'json=$$playbook$$/visibility.json' ), 'predefined run: queued, json=$$playbook$$/<name> as on the command line' );
$prun2 = $PB . '/runs/' . $r[1]['jid'];
$r = waitRun( $alice, $prun2 );
if( ( $r[1]['state'] ?? '' ) !== 'done' )
    print "run.log:\n" . substr( (string)$alice->call( 'GET', $prun2 . '/files/run.log' )[1], -1500 ) . "\n";
$fn = array_column( $r[1]['files'] ?? array(), 'name' );
$out2 = (string)$alice->call( 'GET', $prun2 . '/files/out.xml' )[1];
eq( array( $r[1]['state'] ?? null, in_array( 'set-commands.txt', $fn, TRUE ), strpos( $out2, 'Alert-Only-AS' ) !== FALSE ), array( 'done', TRUE, TRUE ),
    'predefined run: done - same result as the uploaded visibility.json' );
eq( status( $alice->call( 'PUT', 'playbooks', array( 'enabled' => array() ) ) ), 200, 'predefined playbooks: all turned off' );
eq( array( $names( $bob->call( 'GET', 'playbooks' ) ), status( $alice->call( 'POST', $PBC . '/playbook/runs', array( 'predefined' => 'visibility.json' ) ) ) ),
    array( array(), 400 ), 'predefined playbooks: nothing offered, a run is refused (no fall back to the default)' );

// diff: two versions of the project (file1 = this version, file2 = 'other'), set commands file1 -> file2
$xml2 = str_replace( '<ip-netmask>1.2.2.3/32</ip-netmask>', '<ip-netmask>9.9.9.9/32</ip-netmask>', $xml );
$other = $alice->call( 'POST', $PB . '/configs', null, array( 'p-changed.xml', $xml2 ) )[1]['cid'] ?? '';
eq( status( $alice->call( 'POST', $PBC . '/diff/runs', array( 'other' => basename( $PBC ) ) ) ), 400, 'diff: the same version twice is refused' );
eq( status( $alice->call( 'POST', $PBC . '/diff/runs', array( 'other' => str_repeat( 'f', 32 ) ) ) ), 404, 'diff: an unknown version' );
foreach( array( '/etc/passwd', '/config/../../etc', 'files/x.json', "/config/shared\n" ) as $bad )
    eq( status( $alice->call( 'POST', $PBC . '/diff/runs', array( 'other' => $other, 'xpath' => $bad ) ) ), 400, 'diff: xpath that is no XPath of the configuration refused (' . json_encode( $bad ) . ')' );
eq( status( $bob->call( 'POST', $PBC . '/diff/runs', array( 'other' => $other ) ) ), 404, 'diff: no access' );
$r = $alice->call( 'POST', $PBC . '/diff/runs', array( 'other' => $other, 'setcommands' => TRUE ) );
$a = $r[1]['args'] ?? array();
eq( array( status( $r ), count( $a ), (bool)preg_match( '#^file1=%PROJECT%/[0-9a-f]{32}\.xml$#', $a[0] ?? '' ), (bool)preg_match( '#^file2=%PROJECT%/[0-9a-f]{32}\.xml$#', $a[1] ?? '' ),
    ( $a[0] ?? '' ) !== 'file1' . substr( $a[1] ?? '', 5 ), array_slice( $a, 2 ) ), array( 202, 4, TRUE, TRUE, TRUE, array( 'outputformatset=set-commands.txt', 'display-xpath-and-xmlnode' ) ),
    'diff: queued with file1 / file2 (two versions of the project) and the set commands' );
$drun = $PB . '/runs/' . ( $r[1]['jid'] ?? '' );
$r = waitRun( $alice, $drun );
$set = (string)$alice->call( 'GET', $drun . '/files/set-commands.txt' )[1];
$log = (string)$alice->call( 'GET', $drun . '/files/run.log' )[1];
eq( array( $r[1]['state'] ?? null, strpos( $set, 'set shared address "shared-host1" ip-netmask 9.9.9.9/32' ) !== FALSE, strpos( $log, 'in=' ) === FALSE, strpos( $log, $data ) ),
    array( 'done', TRUE, TRUE, FALSE ), 'diff: done - set commands from file1 to file2, no in=' );
// accept the changes of a diff run: a NEW diff filter file (filter JSON of type=diff), the diff again with it is PASS
$dv = $alice->call( 'GET', $drun . '/diff-view' );
eq( array( $dv[1]['inputs']['other'] ?? null, array_key_exists( 'filter', (array)$dv[1] ) ? $dv[1]['filter'] : 'x', $dv[1]['final'] ?? null, count( $dv[1]['entries'] ?? array() ) > 0 ), array( $other, null, 'FAIL', TRUE ),
    'diff view: what was compared (to run it again) and the diff filter it used (none)' );
$items = array_map( function( $i ) { return array( 'entry' => $i, 'mode' => 'expected', 'anyname' => TRUE ); }, array_keys( $dv[1]['entries'] ?? array() ) );
$r = $alice->call( 'POST', $drun . '/diff-filter', array( 'items' => $items, 'name' => 'accepted' ) );
$flt = $r[1]['filter'] ?? array();
$hasValue = function( $list, $v ) { foreach( (array)$list as $x ) if( strpos( $x, "[@name='*']" ) !== FALSE && strpos( $x, "[text()[contains(.,'" . $v . "')]]" ) !== FALSE ) return TRUE; return FALSE; };
eq( array( status( $r ), $r[1]['kind'] ?? null, $r[1]['name'] ?? null, isset( $flt['deleted'] ), $hasValue( $flt['added'] ?? array(), '9.9.9.9/32' ) ),
    array( 201, 'difffilter', 'accepted.json', FALSE, TRUE ), 'diff filter: a changed value is "added" with the new value, every name *' );
$fltFid = $r[1]['fid'] ?? '';
$dl = $alice->call( 'GET', $PB . '/files/' . $fltFid . '/download' );
eq( array( status( $dl ), ( is_array( $dl[1] ) ? $dl[1] : json_decode( (string)$dl[1], TRUE ) ) === $flt ), array( 200, TRUE ), 'diff filter: a project file of the project, as shown' );
eq( array( status( $alice->call( 'POST', $drun . '/diff-filter', array( 'items' => array() ) ) ), status( $alice->call( 'POST', $drun . '/diff-filter', array( 'items' => array( array( 'entry' => 999, 'mode' => 'expected' ) ) ) ) ),
        status( $alice->call( 'POST', $drun . '/diff-filter', array( 'items' => array( array( 'entry' => 0, 'mode' => 'maybe' ) ) ) ) ),
        status( $alice->call( 'POST', $drun . '/diff-filter', array( 'items' => $items, 'base' => str_repeat( 'f', 32 ) ) ) ),
        status( $alice->call( 'POST', $PB . '/runs/' . ( array_values( array_filter( $alice->call( 'GET', $PB . '/runs' )[1]['runs'] ?? array(), function( $x ) { return $x['type'] !== 'diff'; } ) )[0]['jid'] ?? 'x' ) . '/diff-filter', array( 'items' => $items ) ) ) !== 201,
        status( $bob->call( 'POST', $drun . '/diff-filter', array( 'items' => $items ) ) ) ),
    array( 400, 400, 400, 400, TRUE, 404 ), 'diff filter: no items, an entry that is not there, an unknown mode, an unknown base file, a run that is no diff run, no access - refused' );
$r = $alice->call( 'POST', $drun . '/diff-filter', array( 'items' => array( array( 'entry' => 0, 'mode' => 'ignore', 'anyname' => FALSE ) ), 'base' => $fltFid ) );
eq( array( status( $r ), $r[1]['name'] ?? null, count( $r[1]['filter']['exclude'] ?? array() ), ( $r[1]['filter']['added'] ?? null ) === ( $flt['added'] ?? 'x' ), $r[1]['fid'] !== $fltFid ),
    array( 201, 'diff-filter.json', 1, TRUE, TRUE ), 'diff filter: started from another one - a new file with both (the old file stays), ignore = exclude with the names' );
$r = $alice->call( 'POST', $PBC . '/diff/runs', array( 'other' => $other, 'filter' => $fltFid ) );
eq( array( status( $r ), (bool)preg_match( '#^filter=%FILES%/[0-9a-f]{32}\.json$#', end( $r[1]['args'] ) ?: '' ) ), array( 202, TRUE ), 'diff with a diff filter file: filter=%FILES%/<file>' );
$r2 = waitRun( $alice, $PB . '/runs/' . ( $r[1]['jid'] ?? '' ) );
$dv2 = $alice->call( 'GET', $PB . '/runs/' . ( $r[1]['jid'] ?? '' ) . '/diff-view' );
eq( array( $r2[1]['state'] ?? null, $dv2[1]['final'] ?? null, $dv2[1]['filter'] ?? null ), array( 'done', 'PASS', $fltFid ),
    'the diff again with the filter of its accepted changes: PASS, the diff view names the filter' );
eq( array( status( $alice->call( 'POST', $PBC . '/diff/runs', array( 'other' => $other, 'filter' => $fltFid, 'xpath' => '/config/shared' ) ) ),
        status( $alice->call( 'POST', $PBC . '/diff/runs', array( 'other' => $other, 'filter' => str_repeat( 'f', 32 ) ) ) ) ), array( 400, 400 ),
    'diff: a filter file and an XPath at once, an unknown filter file - refused' );
$upF = function( $content ) use ( $alice, $PB ) { return $alice->call( 'POST', $PB . '/files?kind=difffilter', null, array( 'f.json', $content, 'file' ) ); };
eq( array( status( $upF( '{"exclude":["/config/shared/address"],"move":[{"from":"/a","to":"/b"}]}' ) ), status( $upF( '{"exclude":["/config/shared"],"other":[]}' ) ),
        status( $upF( '{"exclude":["config/shared"]}' ) ), status( $upF( '{"move":[{"from":"/a"}]}' ) ), status( $upF( '["/config"]' ) ) ),
    array( 201, 400, 400, 400, 400 ), 'upload of a diff filter: the keys of type=diff only, XPaths starting with /, move with from / to' );

// ---- config validation: a rule set as a project file ( kind validation ), the run type config-validation
$rule = function( array $more = array() ) { return $more + array( 'id' => 'own.hostname', 'xpath' => 'deviceconfig/system/hostname', 'logic' => array( '!!' => array( array( 'var' => 'exists' ) ) ), 'expected' => 'set' ); };
$upV = function( $content ) use ( $alice, $PB ) { return $alice->call( 'POST', $PB . '/files?kind=validation', null, array( 'rules.json', is_string( $content ) ? $content : json_encode( $content ), 'file' ) ); };
$set = function( array $rules ) { return array( 'schema' => 'pan-os-php-config-validation', 'version' => 1, 'rules' => $rules ); };
$rv = $upV( $set( array( $rule(), $rule( array( 'id' => 'own.banner', 'xpath' => 'deviceconfig/system/login-banner', 'severity' => 'high' ) ) ) ) );
$vfid = $rv[1]['fid'] ?? '';
eq( array( status( $rv ), $rv[1]['kind'] ?? null, status( $upV( array( 'rules' => array( $rule() ) ) ) ), status( $upV( $set( array( $rule(), $rule() ) ) ) ),
        status( $upV( $set( array( $rule( array( 'logic' => array( 'frobnicate' => array( 1 ) ) ) ) ) ) ) ), status( $upV( $set( array( $rule( array( 'xpath' => '/config/shared' ) ) ) ) ) ),
        (bool)preg_match( '/operator\(s\) not known: frobnicate/', (string)( $upV( $set( array( $rule( array( 'logic' => array( 'frobnicate' => array( 1 ) ) ) ) ) ) )[1]['error'] ?? '' ) ) ),
    array( 201, 'validation', 400, 400, 400, 400, TRUE ),
    'upload of validation rules: checked as pan-os-php checks a rule set - no schema, an id twice, an operator that is not known, an absolute XPath are refused, with the reason' );
$vd = $alice->call( 'GET', 'validation-default?area=network' ); $vd2 = $alice->call( 'GET', 'validation-default' );
eq( array( status( $vd ), $vd[1]['schema'] ?? null, array_unique( array_column( $vd[1]['rules'] ?? array(), 'area' ) ), array_unique( array_column( $vd2[1]['rules'] ?? array(), 'area' ) ) ),
    array( 200, 'pan-os-php-config-validation', array( 'network' ), array( 'device' ) ), 'the rule sets shipped with pan-os-php ( device, network ): the start of a new rule set in the editor' );
$bpFile = array_values( array_filter( $alice->call( 'GET', $PB . '/files' )[1]['files'] ?? array(), function( $f ) { return $f['kind'] !== 'validation'; } ) )[0]['fid'] ?? str_repeat( 'e', 32 );
eq( array( status( $alice->call( 'POST', $PBC . '/config-validation/runs', array( 'target' => 'template:../x' ) ) ), status( $alice->call( 'POST', $PBC . '/config-validation/runs', array( 'target' => 'device rules=/etc/passwd' ) ) ),
        status( $alice->call( 'POST', $PBC . '/config-validation/runs', array( 'area' => 'policy' ) ) ), status( $alice->call( 'POST', $PBC . '/config-validation/runs', array( 'rules' => str_repeat( 'f', 32 ) ) ) ),
        status( $alice->call( 'POST', $PBC . '/config-validation/runs', array( 'rules' => $bpFile ) ) ), status( $bob->call( 'POST', $PBC . '/config-validation/runs', array() ) ) ),
    array( 400, 400, 400, 400, 400, 404 ),
    'config validation run: a target / area that is none, an unknown rule file, a project file of another kind - refused; no access' );
$r = $alice->call( 'POST', $PBC . '/config-validation/runs', array( 'target' => 'template-stack:My Stack.1', 'area' => 'device', 'rules' => $vfid, 'all' => TRUE, 'bp' => $bpFile ) );
$a = $r[1]['args'] ?? array();
eq( array( status( $r ), $a[0] ?? null, $a[1] ?? null, (bool)preg_match( '#^rules=%FILES%/[0-9a-f]{32}\.json$#', $a[2] ?? '' ), array_slice( $a, 3 ) ),
    array( 202, 'target=template-stack:My Stack.1', 'area=device', TRUE, array( 'all', 'actions=validate/exportToHtml:config-validation.html/exportToJson:config-validation.json' ) ),
    'config validation run: queued with the checked target, the area, the rule file of the project and the report files - no BP JSON argument' );
$r = $alice->call( 'POST', $PBC . '/config-validation/runs', array( 'rules' => $vfid, 'all' => TRUE ) );
$vrun = $PB . '/runs/' . ( $r[1]['jid'] ?? '' );
$r = waitRun( $alice, $vrun );
$rep = $alice->call( 'GET', $vrun . '/files/config-validation.json' )[1];
$rep = is_array( $rep ) ? $rep : json_decode( (string)$rep, TRUE );
$html = (string)$alice->call( 'GET', $vrun . '/files/config-validation.html' )[1];
eq( array( $r[1]['state'] ?? null, $rep['kind'] ?? null, array_column( $rep['results'] ?? array(), 'id' ), array_sum( $rep['summary'] ?? array() ), strpos( $html, 'own.banner' ) !== FALSE ),
    array( 'done', 'panorama', array( 'own.hostname', 'own.banner' ), 2, TRUE ),
    'config validation run: done - the version checked with the rule file of the project, the report as config-validation.json and config-validation.html' );
// with the set commands the XML differences stay in run.log (type=diff alone prints only the set commands then)
// stats compare: the figures of two finished stats runs of the project (two versions: one security rule less in the second)
$xml3 = preg_replace( '#(<security>\s*<rules>\s*)<entry name=.*?</entry>#s', '$1', $xml, 1 );
$more = $alice->call( 'POST', $PB . '/configs', null, array( 'p-less.xml', $xml3 ) )[1]['cid'] ?? '';
$sA = $alice->call( 'POST', $PBC . '/stats/runs', array() )[1]['jid'] ?? '';
$sB = $alice->call( 'POST', $PB . '/configs/' . $more . '/stats/runs', array() )[1]['jid'] ?? '';
waitRun( $alice, $PB . '/runs/' . $sA ); waitRun( $alice, $PB . '/runs/' . $sB );
$r = $alice->call( 'GET', $PB . '/runs/' . $sA . '/stats-compare?other=' . $sB );
$chg = array();
foreach( (array)( $r[1]['blocks'] ?? array() ) as $header => $d )
    foreach( (array)$d['changed'] as $name => $ft )
        if( $name === 'security rules' )
            $chg[] = $ft['to'] - $ft['from'];
eq( array( status( $r ), $xml3 !== $xml, $r[1]['equal'] ?? null, ( $r[1]['changed'] ?? 0 ) > 0, count( $chg ) > 0 && min( $chg ) === -1 && max( $chg ) === -1, $r[1]['a']['jid'] ?? null, $r[1]['b']['version'] ?? null ),
    array( 200, TRUE, FALSE, TRUE, TRUE, $sA, 'p-less.xml' ), 'stats compare: two stats runs - the figure "security rules" is one lower in the second, both runs named with their version' );
$nf = $r[1]['not_full'] ?? null;
eq( array( is_array( $nf ) && count( $nf ) > 0, array_keys( $nf[0] ?? array() ), count( array_intersect( array_column( (array)$nf, 'name' ), (array)( $r[1]['not_full_excluded'] ?? array( 'x' ) ) ) ), in_array( 'App-ID', $r[1]['not_full_excluded'] ?? array(), TRUE ) ),
    array( TRUE, array( 'block', 'name', 'group', 'a', 'b' ), 0, TRUE ), 'stats compare: visibility not 100 % of both runs (component, value in A and B), without the components left out' );
$r = $alice->call( 'GET', $PB . '/runs/' . $sA . '/stats-compare?other=' . $sA );
eq( status( $r ), 400, 'stats compare: the same run twice is refused' );
eq( array( status( $alice->call( 'GET', $PB . '/runs/' . $sA . '/stats-compare?other=' . basename( $drun ) ) ), status( $alice->call( 'GET', $PB . '/runs/' . $sA . '/stats-compare?other=' . str_repeat( 'f', 32 ) ) ),
        status( $alice->call( 'GET', $PB . '/runs/' . $sA . '/stats-compare' ) ), status( $bob->call( 'GET', $PB . '/runs/' . $sA . '/stats-compare?other=' . $sB ) ) ),
    array( 409, 404, 404, 404 ), 'stats compare: a run that is not a stats run / unknown / missing / without access to the project' );
// a playbook run with "then": the steps of a second playbook after the first, in the same run - here the stats and a
// security profile overview of the result. One run gives the result configuration, its figures and the overview.
$visFid = $up( $alice, $PB, 'playbook', file_get_contents( $here . '/../utils/api/v1/playbook/visibility.json' ) )[1]['fid'] ?? '';
$after = $up( $alice, $PB, 'playbook', json_encode( array( 'command' => array(
    array( 'type' => 'stats', 'location' => 'location=any', 'actions' => 'actions=display-bpa', 'json-to-folder' => 'json-to-folder', 'debugapi' => 'debugapi' ),
    array( 'type' => 'securityprofile', 'location' => 'location=any', 'actions' => 'actions=exportSPtoHTML:sp.html' ) ) ) ) )[1]['fid'] ?? '';
eq( array( status( $alice->call( 'POST', $PBC . '/playbook/runs', array( 'playbook' => $visFid, 'then' => $bpFid ) ) ), status( $alice->call( 'POST', $PBC . '/playbook/runs', array( 'playbook' => $visFid, 'then' => str_repeat( 'f', 32 ) ) ) ) ),
    array( 400, 400 ), 'playbook run with "then": a file that is no playbook / an unknown file is refused' );
$tr = array();
foreach( array( basename( $PBC ), $more ) as $i => $cidT )
{
    $r = $alice->call( 'POST', $PB . '/configs/' . $cidT . '/playbook/runs', array( 'playbook' => $visFid, 'then' => $after, 'bp' => $bpFid ) );
    if( $i === 0 )
        eq( array( status( $r ), $r[1]['args'][0] ?? null ), array( 202, 'json=%JOB%/playbook.json' ), 'playbook run with "then": queued with the joined playbook of the run' );
    $tr[] = $r[1]['jid'] ?? '';
}
$r = waitRun( $alice, $PB . '/runs/' . $tr[0] ); waitRun( $alice, $PB . '/runs/' . $tr[1] );
$names = array_column( $r[1]['files'] ?? array(), 'name' );
$joined = $alice->call( 'GET', $PB . '/runs/' . $tr[0] . '/files/playbook.json' )[1];
if( is_string( $joined ) )
    $joined = json_decode( $joined, TRUE );
$visSteps = count( json_decode( file_get_contents( $here . '/../utils/api/v1/playbook/visibility.json' ), TRUE )['command'] );
eq( array( $r[1]['state'] ?? null, in_array( 'out.xml', $names, TRUE ), in_array( 'json/debugAPI_string.json', $names, TRUE ), in_array( 'sp.html', $names, TRUE ),
        count( $joined['command'] ?? array() ), $joined['command'][$visSteps]['type'] ?? null, $r[1]['has_stats'] ?? null, $r[1]['has_result'] ?? null ),
    array( 'done', TRUE, TRUE, TRUE, $visSteps + 2, 'stats', TRUE, TRUE ), 'playbook run with "then": one run - result configuration, stats of the result, overview; playbook.json = first + second' );
// the stats compare takes these runs too (a run with a stats result, not only a stats run)
$r = $alice->call( 'GET', $PB . '/runs/' . $tr[0] . '/stats-compare?other=' . $tr[1] );
eq( array( status( $r ), $r[1]['a']['type'] ?? null, $r[1]['equal'] ?? null ), array( 200, 'playbook', FALSE ), 'stats compare of two playbook runs with a stats step' );
$list = array_column( $alice->call( 'GET', $PB . '/runs' )[1]['runs'] ?? array(), null, 'jid' );
eq( array( $list[$tr[0]]['has_stats'] ?? null, $list[$tr[0]]['has_result'] ?? null, $list[$sA]['has_stats'] ?? null, $list[$sA]['has_result'] ?? null, $list[basename( $drun )]['has_stats'] ?? null ),
    array( TRUE, TRUE, TRUE, FALSE, FALSE ), 'list of runs: which run has figures (stats compare) / a result configuration (diff of results)' );
// "Result as new version": once per run in a project - the list says which version it is; deleted: possible again
$r = $alice->call( 'POST', $PB . '/runs/' . $tr[1] . '/save' );
$savedCid = $r[1]['cid'] ?? '';
$list = array_column( $alice->call( 'GET', $PB . '/runs' )[1]['runs'] ?? array(), null, 'jid' );
$again = $alice->call( 'POST', $PB . '/runs/' . $tr[1] . '/save' );
eq( array( status( $r ), $list[$tr[1]]['saved'] ?? null, array_key_exists( 'saved', $list[$tr[0]] ?? array() ) ? $list[$tr[0]]['saved'] : 'missing', status( $again ), strpos( (string)( $again[1]['error'] ?? '' ), 'is a version of the project already' ) !== FALSE ),
    array( 201, $savedCid, null, 409, TRUE ), 'result as new version: the run names its version (saved), a second time is refused' );
eq( status( $alice->call( 'DELETE', $PB . '/configs/' . $savedCid ) ), 200, 'result as new version: that version deleted' );
$list = array_column( $alice->call( 'GET', $PB . '/runs' )[1]['runs'] ?? array(), null, 'jid' );
$r = $alice->call( 'POST', $PB . '/runs/' . $tr[1] . '/save' );
eq( array( array_key_exists( 'saved', $list[$tr[1]] ?? array() ) ? $list[$tr[1]]['saved'] : 'missing', status( $r ) ), array( null, 201 ), 'result as new version: possible again when the version is gone' );
$alice->call( 'DELETE', $PB . '/configs/' . ( $r[1]['cid'] ?? '' ) );
// diff between the result configurations of two runs - no versions are made of them
$r = $alice->call( 'POST', $PBC . '/diff/runs', array( 'run1' => $tr[0], 'run2' => $tr[1], 'setcommands' => TRUE ) );
eq( array( status( $r ), array_slice( $r[1]['args'] ?? array(), 0, 2 ) ), array( 202, array( 'file1=%PROJECT%/jobs/' . $tr[0] . '/out.xml', 'file2=%PROJECT%/jobs/' . $tr[1] . '/out.xml' ) ),
    'diff of two run results: queued with the result configurations of the two runs' );
$rd = $PB . '/runs/' . ( $r[1]['jid'] ?? '' );
$r = waitRun( $alice, $rd );
$logR = (string)$alice->call( 'GET', $rd . '/files/run.log' )[1];
eq( array( $r[1]['state'] ?? null, strpos( $logR, 'XPATH: ' ) !== FALSE, strpos( $logR, $data ) ), array( 'done', TRUE, FALSE ), 'diff of two run results: done, the differences in run.log, no path of the server' );
eq( array( status( $alice->call( 'POST', $PBC . '/diff/runs', array( 'run1' => $tr[0], 'run2' => $tr[0] ) ) ), status( $alice->call( 'POST', $PBC . '/diff/runs', array( 'run1' => $tr[0], 'run2' => $sA ) ) ),
        status( $alice->call( 'POST', $PBC . '/diff/runs', array( 'run1' => $tr[0] ) ) ), status( $alice->call( 'POST', $PBC . '/diff/runs', array( 'run1' => $tr[1], 'run2' => $tr[0] ) ) ),
        status( $alice->call( 'POST', $PBC . '/diff/runs', array( 'run1' => $tr[0], 'run2' => '../../' . $tr[1] ) ) ) ),
    array( 400, 409, 404, 400, 404 ), 'diff of two run results: the same run twice / a run without a result configuration / one run missing / the version of the request is not the one of run1 / not a run id' );
// a page of a plug-in reads runs, versions, files, images; form fields "file" and "images"; a matrix
$MX = $PB . '/pages/mx-overview';
$bad = $alice->call( 'PUT', $MX . '/blocks/settings', array( 'values' => array( 'playbook' => $bpFid, 'then' => str_repeat( 'a', 32 ), 'bp' => $visFid, 'images' => array( '@viewer', 'alpha' ) ) ) );
eq( array( status( $bad ), array_keys( (array)( $bad[1]['fields'] ?? array() ) ) ), array( 400, array( 'playbook', 'then', 'bp', 'images' ) ),
    'plug-in page: field "file" - a file of another kind / unknown is refused; field "images" - an image the installation does not have is refused' );
$r = $alice->call( 'PUT', $MX . '/blocks/settings', array( 'values' => array( 'playbook' => $visFid, 'then' => $after, 'bp' => $bpFid, 'images' => array( '@viewer', 'beta', 'beta' ) ) ) );
eq( array( status( $r ), $r[1]['values']['images'] ?? null ), array( 200, array( '@viewer', 'beta' ) ), 'plug-in page: settings saved (images once each)' );
// templates of these settings, per user: in another project of the user, as a file to another user
$TP = $MX . '/blocks/settings/presets';
$tp1 = $alice->call( 'POST', $TP, array( 'name' => 'release check' ) );
$tpSid = $tp1[1]['sid'] ?? 'x';
$tpAgain = array( status( $alice->call( 'POST', $TP, array( 'name' => 'release check' ) ) ), status( $tp1 = $alice->call( 'POST', $TP, array( 'name' => 'release check', 'replace' => TRUE ) ) ) );
$tpOld = status( $alice->call( 'GET', $TP . '/' . $tpSid ) );
$tpSid = $tp1[1]['sid'] ?? 'x';
$tpList = $alice->call( 'GET', $TP )[1]['presets'] ?? array();
$P2 = 'projects/' . ( $alice->call( 'POST', 'projects', array( 'name' => 'templates 2' ) )[1]['pid'] ?? 'x' );
$M2 = $P2 . '/pages/mx-overview';
$tpUnsaved = status( $alice->call( 'POST', $M2 . '/blocks/settings/presets', array( 'name' => 'nothing saved' ) ) );
$tpUse = $alice->call( 'POST', $M2 . '/blocks/settings/presets/' . $tpSid );
$tpUse2 = $alice->call( 'POST', $M2 . '/blocks/settings/presets/' . $tpSid );
$set2 = array_column( $alice->call( 'GET', $M2 )[1]['blocks'] ?? array(), null, 'name' )['settings'] ?? array();
$nameOf = function( $b, $field ) { return array_column( $b['fields'], null, 'name' )[$field]['options'][$b['values'][$field] ?? ''] ?? null; };
$set1 = array_column( $alice->call( 'GET', $MX )[1]['blocks'] ?? array(), null, 'name' )['settings'] ?? array();
eq( array( status( $tp1 ), $tpAgain, $tpOld, array_column( $tpList, 'name' ), count( $tpList[0]['files'] ?? array() ), $tpUnsaved, status( $tpUse ), count( $tpUse[1]['added'] ?? array() ), $tpUse2[1]['added'] ?? null,
        $set2['values']['images'] ?? null, $nameOf( $set2, 'playbook' ) === $nameOf( $set1, 'playbook' ) && $nameOf( $set1, 'playbook' ) !== null, ( $set2['values']['playbook'] ?? '' ) !== $visFid, $set2['presets'] ?? null,
        $alice->call( 'GET', $P2 . '/files/' . ( $set2['values']['playbook'] ?? 'x' ) )[1] === $alice->call( 'GET', $PB . '/files/' . $visFid )[1] ),
    array( 201, array( 409, 201 ), 404, array( 'release check' ), 1, 409, 200, 3, array(), array( '@viewer', 'beta' ), TRUE, TRUE, TRUE, TRUE ),
    'settings template: saved with its files, used in another project (files added once, the same content), a name only replaced when asked, nothing saved: nothing to keep' );
$tpFile = $alice->call( 'GET', $TP . '/' . $tpSid );
$tpDoc = $tpFile[1];
$B2 = 'projects/' . ( $bob->call( 'POST', 'projects', array( 'name' => 'templates bob' ) )[1]['pid'] ?? 'x' ) . '/pages/mx-overview/blocks/settings/presets';
$send = function( $doc ) use ( $bob, $B2 ) { return $bob->call( 'POST', $B2 . '/import', null, array( 't.json', is_string( $doc ) ? $doc : json_encode( $doc ), 'file' ) ); };
$foreign = array( status( $bob->call( 'GET', $B2 . '/' . $tpSid ) ), status( $bob->call( 'POST', $B2 . '/' . $tpSid ) ), status( $bob->call( 'DELETE', $B2 . '/' . $tpSid ) ), count( $bob->call( 'GET', $B2 )[1]['presets'] ?? array( 1 ) ) );
$tpOther = $tpDoc; $tpOther['values']['images'][] = 'notthere';
$im1 = $send( $tpOther ); $im2 = $send( $tpOther );
$imUse = $bob->call( 'POST', $B2 . '/' . ( $im1[1]['sid'] ?? 'x' ) );
$evil = $tpDoc;
foreach( $evil['files'] as $i => $f )
    if( $f['kind'] === 'playbook' ) $evil['files'][$i]['content'] = json_encode( array( 'command' => array( array( 'type' => 'upload', 'in' => 'api://x' ) ) ) );
$wrongPage = array( 'page' => 'pg-settings' ) + $tpDoc;
$wrongField = $tpDoc; $wrongField['files'][0]['field'] = 'images';
$badFiles = array( status( $send( $evil ) ), status( $send( $wrongPage ) ), status( $send( $wrongField ) ), status( $send( '{}' ) ), status( $send( 'no json' ) ), status( $send( array( 'values' => array( 'images' => 'x' ) ) + $tpDoc ) ) );
eq( array( status( $tpFile ), $tpDoc['type'] ?? null, $tpDoc['page'] ?? null, count( $tpDoc['files'] ?? array() ), isset( $tpDoc['values']['playbook'] ), $foreign, status( $im1 ), $im1[1]['name'] ?? null, $im2[1]['name'] ?? null,
        status( $imUse ), $imUse[1]['images'] ?? null, $badFiles, count( $bob->call( 'GET', $B2 )[1]['presets'] ?? array() ) ),
    array( 200, 'config viewer settings template', 'mx-overview', 3, FALSE, array( 404, 404, 404, 0 ), 201, 'release check', 'release check (2)', 200, array( 'notthere' ), array( 400, 400, 400, 400, 400, 400 ), 2 ),
    'settings template: exported and imported by another user (an image not installed is left out); the one of another user is not found; a changed file is checked as an upload' );
$tpTok = $alice->call( 'POST', $PB . '/tokens', array( 'label' => 'tpl', 'role' => 'write', 'days' => 1 ) );
$tpClient = new Client(); $tpClient->bearer = $tpTok[1]['token'] ?? 'x';
eq( array( status( $tpClient->call( 'GET', $MX ) ), status( $tpClient->call( 'GET', $TP ) ), status( $tpClient->call( 'POST', $TP, array( 'name' => 't' ) ) ), status( $alice->call( 'DELETE', $TP . '/' . $tpSid ) ), $alice->call( 'GET', $TP )[1]['presets'] ?? null,
        status( $alice->call( 'GET', $PGP . '/blocks/infra/presets' ) ) ),
    array( 200, 403, 403, 200, array(), 404 ), 'settings template: no API token, delete, only for a form that offers it' );
$rb = $alice->call( 'POST', $PBC . '/playbook/runs', array( 'playbook' => $visFid, 'then' => $after, 'bp' => $bpFid, 'image' => 'beta' ) );
waitRun( $alice, $PB . '/runs/' . ( $rb[1]['jid'] ?? '' ) );
// another release: the SCM variants of visibility.json ("scm", "platform") are resolved by the viewer for the version (a
// PAN-OS configuration here) - an older release would pass them on as arguments
$rbj = $alice->call( 'GET', $PB . '/runs/' . ( $rb[1]['jid'] ?? '' ) . '/files/playbook.json' )[1];
$rbj = is_string( $rbj ) ? json_decode( $rbj, TRUE ) : $rbj;
$visCmd = json_decode( file_get_contents( $here . '/../utils/api/v1/playbook/visibility.json' ), TRUE )['command'];
$withKeys = count( array_filter( (array)( $rbj['command'] ?? array() ), function( $st ) { return array_key_exists( 'scm', $st ) || array_key_exists( 'platform', $st ); } ) );
$scmOnly = count( array_filter( $visCmd, function( $st ) { return strtolower( $st['platform'] ?? '' ) === 'scm'; } ) );
eq( array( $rb[1]['args'][0] ?? null, $withKeys, count( $rbj['command'] ?? array() ), $scmOnly > 0 ),
    array( 'json=%JOB%/playbook.json', 0, $visSteps + 2 - $scmOnly, TRUE ),
    'playbook run with another image: SCM variants resolved for the version - no "scm" / "platform" left, the SCM-only steps left out' );
// a select whose options come with the page (a closure): computed when shown, checked again on save; a closure never
// reaches the browser; options that are not valid: the error of the block, the field refused
$pick = array_column( array_column( $alice->call( 'GET', $MX )[1]['blocks'] ?? array(), null, 'name' )['pick']['fields'] ?? array(), null, 'name' );
$nv = count( array_filter( array_keys( (array)( $pick['model']['options'] ?? array() ) ), function( $k ) { return (bool)preg_match( '/^v[1-9][0-9]*$/', $k ); } ) ) === 1
    ? substr( (string)array_keys( (array)$pick['model']['options'] )[1], 1 ) : 'none';
$putPick = function( $b, $v ) use ( $alice, $MX ) { return $alice->call( 'PUT', $MX . '/blocks/' . $b, array( 'values' => $v ) ); };
$p1 = $putPick( 'pick', array( 'model' => 'pa-2' ) );
$p2 = $putPick( 'pick', array( 'model' => 'pa-1' ) );
$p3 = $putPick( 'pickbad', array( 'broken' => 'x' ) );
$blocksNow = array_column( $alice->call( 'GET', $MX )[1]['blocks'] ?? array(), null, 'name' );
$after = array_column( $blocksNow['pick']['fields'] ?? array(), null, 'name' );
eq( array( (array)( $pick['model']['options'] ?? array() ), isset( $pick['model']['optionsOf'] ), status( $p1 ), $p1[1]['fields']['model'] ?? null, status( $p2 ),
        $p3[1]['fields']['broken'] ?? null, array_keys( (array)( $after['model']['options'] ?? array() ) ), $blocksNow['pickbad']['error'] ?? null ),
    array( array( 'pa-1' => 'PA-1', 'v' . $nv => 'as many as versions' ), FALSE, 400, 'not one of the options', 200,
        'options of the plug-in: option values with lower case letters, digits and . _ -: Not Valid', array( 'pa-1', 'v' . $nv, 'pa-2' ),
        'options of broken: option values with lower case letters, digits and . _ -: Not Valid' ),
    'plug-in page: a select with the options of the page (closure, with the data of the project: computed for the page and for the save, never sent; not valid options: refused)' );
$pgm = $alice->call( 'GET', $MX );
$blk = array_column( $pgm[1]['blocks'] ?? array(), null, 'name' );
$opt = array_column( $blk['settings']['fields'] ?? array(), 'options', 'name' );
$grid = $blk['grid'] ?? array();
$ov = $blk['over'] ?? array();
$od = $ov['rows'][0]['details'] ?? array();
eq( array( $ov['overview'] ?? null, count( $od ), $od[0]['state'] ?? null, $od[0]['text'] ?? null, count( $od[0]['lines'] ?? array() ), $od[0]['more'] ?? null, $ov['rows'][0]['cells'][0]['short'] ?? null, $ov['rows'][0]['cells'][1]['short'] ?? 'none',
        array_key_exists( 'overview', $grid ) ? $grid['overview'] : 'missing', $blk['settings']['folded'] ?? null ),
    array( array( 'result' => 'res', 'rows' => 'file', 'labels' => array( 'ok' => 'ok', 'warn' => 'differs', 'fail' => 'failed', 'running' => 'running', 'none' => 'open' ) ), 1, 'none', 'x y', 100, 1, '', 'none', null, FALSE ),
    'plug-in matrix as an overview: the column of the result, the words of the states, the details of a row (plain text, at most 100 lines), a short word per cell; without "overview": as before' );
// … as a file to review: every line, all text escaped, only its own script (by its hash), no address of another site
$rpx = $alice->call( 'GET', $MX . '/blocks/over/export?format=html' );
$rph = (string)( is_string( $rpx[1] ) ? $rpx[1] : '' );
$rps = preg_match( '#<script>(.*)</script></body>#s', $rph, $mm ) ? $mm[1] : '';
eq( array( status( $rpx ), (bool)preg_grep( '#^Content-Disposition: attachment; filename="check-i-9\.9-\d{4}-\d\d-\d\d\.html"#i', $alice->headers ), strpos( $rph, '<h1>Check &lt;i&gt; - 9.9</h1>' ) !== FALSE,
        substr_count( $rph, 'class="done"' ), strpos( $rph, '<li>101</li>' ) !== FALSE, strpos( $rph, '&lt;script&gt;alert(1)' ) !== FALSE, substr_count( $rph, '<script' ), strpos( $rph, "'sha256-" . base64_encode( hash( 'sha256', $rps, TRUE ) ) . "'" ) !== FALSE,
        preg_match( '#(src|href)="(?!\#)|url\(#', $rph ), strpos( $rph, '>empty<' ), $ov['report'] ?? null, $grid['report'] ?? null, isset( $ov['sections'] ) ),
    array( 200, TRUE, TRUE, 2, TRUE, TRUE, 1, TRUE, 0, FALSE, TRUE, FALSE, FALSE ), 'plug-in matrix: the report file - heading, every line, escaped, only its own script' );
eq( array( status( $alice->call( 'GET', $MX . '/blocks/over/export?format=csv' ) ), status( $alice->call( 'GET', $MX . '/blocks/grid/export?format=html' ) ), status( $carol->call( 'GET', $MX . '/blocks/over/export?format=html' ) ) ),
    array( 400, 404, 404 ), 'the report file: html only, only for a matrix that has one, not for another user' );
$rowOf = array_column( $grid['rows'] ?? array(), null, 'key' );
$c0 = $rowOf[basename( $PBC )]['cells'] ?? array();
$c1 = $rowOf[$more]['cells'] ?? array();
eq( array( isset( $opt['playbook'][$visFid] ), isset( $opt['playbook'][$bpFid] ), isset( $opt['bp'][$bpFid] ), array_keys( (array)( $opt['images'] ?? array() ) ) ),
    array( TRUE, FALSE, TRUE, array( '@viewer', 'beta', 'main' ) ), 'plug-in page: a field "file" offers the files of its kind, "images" the images of the installation and the one of the viewer' );
eq( array( array_column( $grid['columns'] ?? array(), 'key' ), isset( $rowOf['injected'] ), count( $grid['rows'] ?? array() ) >= 2,
        $c0[0]['state'] ?? null, $c0[0]['run'] ?? null, $c0[0]['files'] ?? null, $c1[0]['run'] ?? null, $c0[1]['state'] ?? null, $c0[1]['run'] ?? null ),
    array( array( '@viewer', 'beta' ), FALSE, TRUE, 'ok', $tr[0], array( 'run.log', 'json/debugAPI_string.json' ), $tr[1], 'fail', $rb[1]['jid'] ?? 'x' ),
    'plug-in matrix: rows = uploaded versions, columns = images, a cell = the newest run of the settings (run of this project, plain file names; a row the plug-in did not list is not shown)' );
// the compares: a diff of two run results - the runs it compared, its FinalResult; stats compare / not 100 % of those
// runs (null for a run that is no stats run of the project); the ids of the images (no container runtime here: unknown)
$cmp = array_column( $blk['cmp']['rows'] ?? array(), null, 'key' );
$stp = json_decode( (string)( array_column( $blk['steps']['rows'] ?? array(), null, 'key' )[$coeJid]['sub'] ?? '' ), TRUE );
eq( array( count( $blk['steps']['rows'] ?? array() ), array_column( (array)$stp, 'step' ), strpos( (string)( $stp[0]['command'] ?? '' ), 'tag-that-does-not-exist' ) !== FALSE, $stp[0]['exit'] ?? null ),
    array( 1, array( 2 ), TRUE, 1 ), 'plug-in page: runs() has the failed steps of a playbook run with continue-on-error (other runs: none)' );
$dr = $cmp[basename( $rd )] ?? array();
$final = preg_match_all( '/^- FinalResult:\s+(PASS|FAIL)\s*$/m', $logR, $fm ) ? end( $fm[1] ) : 'none';
eq( array( json_decode( $dr['sub'] ?? 'null', TRUE ), json_decode( $dr['cells'][0]['text'] ?? 'null', TRUE ), $dr['at'] === $dr['cells'][0]['at'] && is_int( $dr['at'] ),
        $dr['cells'][0]['compare'] ?? null, $dr['cells'][0]['run'] ?? null ),
    array( array( $tr[0], $tr[1], FALSE, $final ), array( array( TRUE, TRUE ), TRUE, null, null, null, array( $final, TRUE, FALSE, TRUE ), null, null ), TRUE, array( $tr[0], $tr[1] ), basename( $rd ) ),
    'plug-in page: a diff run of two run results - run1 / run2 and its FinalResult (' . $final . '); stats compare and not 100 % of those runs; the entries of the diff (xpath, lines; null for a run that is no finished diff run); a time and a link to the stats compare in the cell' );
eq( is_file( $data . '/projects/' . basename( $PB ) . '/jobs/' . basename( $rd ) . '/.cache/diff-entries.json' ), TRUE, 'page reader: the entries of a diff run are kept in .cache of the run' );
$meta = json_decode( (string)( new PDO( 'sqlite:' . $data . '/viewer.sqlite' ) )->query( "SELECT meta FROM jobs WHERE jid = '" . basename( $rd ) . "'" )->fetchColumn(), TRUE );
eq( array( $meta['result'] ?? null, (bool)preg_match( '/^[0-9a-f]{32}$/', $meta['hash'] ?? '' ) ), array( $final, TRUE ),
    'diff run: the FinalResult and the fingerprint of its differences are kept with the run once read' );
// the pan-os-php version of a run (from run.log), kept with the run; the stats compares of a page are kept in the hidden
// folder of the run (not a result file) and give the same
$logT = (string)$alice->call( 'GET', $PB . '/runs/' . $tr[0] . '/files/run.log' )[1];
$metaT = json_decode( (string)( new PDO( 'sqlite:' . $data . '/viewer.sqlite' ) )->query( "SELECT meta FROM jobs WHERE jid = '" . $tr[0] . "'" )->fetchColumn(), TRUE );
preg_match( '/PAN-OS-PHP version: ([0-9][0-9A-Za-z._-]*?)\.?\s/', $logT, $vm );
$cdir = $data . '/projects/' . basename( $PB ) . '/jobs/' . $tr[0] . '/.cache';
$again = array_column( $alice->call( 'GET', $MX )[1]['blocks'] ?? array(), null, 'name' )['cmp'] ?? array();
eq( array( $metaT['panosphp'] ?? 'missing', is_file( $cdir . '/stats-compare-' . $tr[1] . '.json' ), is_file( $cdir . '/not-full.json' ),
        in_array( '.cache/not-full.json', array_column( $alice->call( 'GET', $PB . '/runs/' . $tr[0] )[1]['files'] ?? array(), 'name' ), TRUE ),
        $again['rows'] ?? null ),
    array( $vm[1] ?? 'none', TRUE, TRUE, FALSE, $blk['cmp']['rows'] ?? 'x' ),
    'page readers: the pan-os-php version of a run; stats compare / not 100 % kept in .cache of the run (not a result file), the same on the next view' );
$figs = array_column( $blk['figs']['rows'] ?? array(), null, 'key' );
eq( array( json_decode( $figs[$tr[0]]['sub'] ?? 'null', TRUE ), is_file( $cdir . '/stats-flat.json' ) ),
    array( array( TRUE, TRUE, TRUE, null ), TRUE ),
    'page reader stats(): the figures of a run with a stats result (here: a playbook run with a stats step), every block as one level (nested names with " / "); null for a run that is no stats run of the project; kept in .cache of the run' );
$has = function( $a, $k ) { return is_array( $a ) && array_key_exists( $k, $a ) ? $a[$k] : 'missing'; };
// the release the viewer is: for the page, and in the list of images
eq( array( $cmp['ids']['sub'] ?? null, array_column( $blk['settings']['fields'] ?? array(), null, 'name' )['images']['options']['@viewer'] ?? null ),
    array( 'viewer beta', 'the image of the viewer (beta)' ), 'plug-in page: the release of the viewer' );
eq( array( json_decode( $cmp['ids']['label'] ?? 'null', TRUE ), $has( $cmp['ids'] ?? null, 'at' ), $has( $cmp['ids']['cells'][0] ?? null, 'compare' ), $has( $cmp['ids']['cells'][0] ?? null, 'at' ) ),
    array( array( '@viewer' => null, 'beta' => null, 'main' => null ), null, null, null ),
    'plug-in page: the ids of the images (unknown without a container runtime); a time that is no number and a compare of runs that are not of the project are dropped' );
// start from the matrix: the browser names the cell / the action, the viewer computes the matrix again and starts the
// runs as from the list of runs (every check of the run type)
$acts = array_column( $grid['actions'] ?? array(), 'count', 'name' );
$open = null;
foreach( $grid['rows'] ?? array() as $row )
    foreach( $row['cells'] as $i => $c )
        if( $open === null && ( $c['action'] ?? null ) === 'start' )
            $open = array( 'row' => $row['key'], 'column' => $grid['columns'][$i]['key'] );
eq( array( array_keys( $acts ), ( $acts['missing'] ?? 0 ) >= 1, $acts['bad'] ?? null, $open !== null, array_key_exists( 'action', $c0[0] ?? array() ) ? $c0[0]['action'] : 'missing' ),
    array( array( 'missing', 'stats', 'bad', 'cleanup', 'filters', 'nofilter' ), TRUE, 1, TRUE, null ),
    'plug-in matrix: actions with the number of runs they start (an invalid run / name left out), a cell without a run has "start"' );
$r = $alice->call( 'POST', $MX . '/blocks/grid/run', $open ?? array() );
$started = $r[1]['started'] ?? array();
$job = $alice->call( 'GET', $PB . '/runs/' . ( $started[0] ?? 'x' ) );
eq( array( status( $r ), count( $started ), $job[1]['type'] ?? null, $job[1]['cid'] ?? null, $job[1]['image'] ?? null, $r[1]['not_started'] ?? null ),
    array( 202, 1, 'playbook', $open['row'] ?? 'x', $open['column'] === '@viewer' ? null : ( $open['column'] ?? 'x' ), 0 ),
    'plug-in matrix: the run of a cell started (type, version and image of the cell)' );
waitRun( $alice, $PB . '/runs/' . ( $started[0] ?? 'x' ) );
$r2 = $alice->call( 'POST', $MX . '/blocks/grid/run', $open ?? array() );
$rb2 = $alice->call( 'POST', $MX . '/blocks/grid/run', array( 'action' => 'bad' ) );
eq( array( status( $r2 ), status( $rb2 ), $rb2[1]['started'] ?? null, $rb2[1]['not_started'] ?? null, count( $rb2[1]['errors'] ?? array() ),
        status( $alice->call( 'POST', $MX . '/blocks/grid/run', array( 'action' => 'nope' ) ) ), status( $alice->call( 'POST', $MX . '/blocks/settings/run', array( 'action' => 'missing' ) ) ),
        status( $alice->call( 'POST', $MX . '/blocks/grid/run', array( 'row' => 'injected', 'column' => 'x' ) ) ), status( $bob->call( 'POST', $MX . '/blocks/grid/run', array( 'action' => 'missing' ) ) ) ),
    array( 409, 200, array(), 1, 1, 404, 404, 409, 404 ),
    'plug-in matrix: a cell that has its run now offers nothing (409); a run the viewer refuses is reported, not started; unknown action / no matrix / a cell the plug-in did not list / no access are refused' );
// a full queue: the runs of a matrix wait (checked now) and start by themselves when there is room; a run from the list
// of runs is still refused
$pdo = new PDO( 'sqlite:' . $data . '/viewer.sqlite' );
$prow = $pdo->query( "SELECT id FROM projects WHERE pid = '" . basename( $PB ) . "'" )->fetch();
$fill = array();
for( $i = 0; $i < 20; $i++ )
{
    $fill[] = $fj = bin2hex( random_bytes( 16 ) );
    $pdo->prepare( "INSERT INTO jobs (jid, project_id, config_id, user_id, type, args, state, created) VALUES (?, ?, 0, 1, 'stats', '[]', 'running', ?)" )->execute( array( $fj, $prow['id'], time() ) );
}
$rw = $alice->call( 'POST', $MX . '/blocks/grid/run', array( 'action' => 'stats' ) );
$w = $rw[1]['started'] ?? array();
$ws = array_map( function( $j ) use ( $alice, $PB ) { return $alice->call( 'GET', $PB . '/runs/' . $j )[1]['state'] ?? null; }, $w );
eq( array( status( $rw ), count( $w ) >= 2, $rw[1]['waiting'] ?? null, array_unique( $ws ), status( $alice->call( 'POST', $PBC . '/stats/runs', array() ) ) ),
    array( 202, TRUE, count( $w ), array( 'waiting' ), 429 ),
    'full queue: the runs of a matrix action wait (state waiting); a run from the list of runs is refused (429)' );
$pdo->exec( "UPDATE jobs SET state = 'failed', finished = " . time() . " WHERE jid IN ('" . implode( "','", $fill ) . "')" );
$done = array_map( function( $j ) use ( $alice, $PB ) { return waitRun( $alice, $PB . '/runs/' . $j )[1]['state'] ?? null; }, $w );
eq( array_unique( $done ), array( 'done' ), 'full queue: the waiting runs are queued by the job runner when there is room, and run' );
$r = $alice->call( 'POST', $MX . '/blocks/grid/run', array( 'action' => 'stats' ) );
$cw = $r[1]['started'][0] ?? 'x';
$pdo->exec( "UPDATE jobs SET state = 'waiting' WHERE jid = '" . $cw . "' AND state = 'queued'" );
$alice->call( 'DELETE', $PB . '/runs/' . $cw );
eq( $alice->call( 'GET', $PB . '/runs/' . $cw )[1]['state'] ?? null, 'cancelled', 'a waiting run can be cancelled' );
foreach( $r[1]['started'] ?? array() as $j )
    waitRun( $alice, $PB . '/runs/' . $j );
// the diff view of a diff run: the differences of run.log by object (DiffLog)
$dv = $alice->call( 'GET', $PB . '/runs/' . basename( $rd ) . '/diff-view' );
$xp = preg_match_all( '/^XPATH: /m', $logR );
eq( array( status( $dv ), $dv[1]['final'] ?? null, $dv[1]['count'] ?? null, count( $dv[1]['entries'] ?? array() ), strpos( $dv[1]['file1']['label'] ?? '', $tr[0] === ( $dv[1]['file1']['run'] ?? '' ) ? 'result of the playbook run' : 'x' ) === 0,
        $dv[1]['file2']['run'] ?? null, $dv[1]['setcommands'] ?? null ),
    array( 200, $final, $xp, min( $xp, 5000 ), TRUE, $tr[1], TRUE ),
    'diff view: one entry per XPath of run.log, the FinalResult, file1 / file2 = the results of the two runs, set commands there' );
$e0 = $dv[1]['entries'][0] ?? array();
eq( array( is_string( $e0['location'] ?? null ), $e0['added'] + $e0['removed'] === count( $e0['lines'] ) + $e0['lines_cut'], strpos( $e0['xpath'] ?? '', '/config/' ) === 0 ),
    array( TRUE, TRUE, TRUE ), 'diff view: an entry has where / what / which and its + / - lines' );
eq( array( status( $alice->call( 'GET', $PB . '/runs/' . $tr[0] . '/diff-view' ) ), status( $bob->call( 'GET', $PB . '/runs/' . basename( $rd ) . '/diff-view' ) ) ), array( 404, 404 ),
    'diff view: only of a diff run, not without access' );
$gridRd = array_column( array_column( $alice->call( 'GET', $MX )[1]['blocks'] ?? array(), null, 'name' )['cmp']['rows'] ?? array(), null, 'key' )[basename( $rd )]['cells'][0]['diff'] ?? null;
eq( $gridRd, TRUE, 'plug-in matrix: a cell of a finished diff run links to the diff view' );
// a field "file" has the time of each upload; a note of the plug-in above the matrix
$ft = array_column( $blk['settings']['fields'] ?? array(), 'times', 'name' );
eq( array( is_int( $ft['playbook'][$visFid] ?? null ), $grid['note'] ?? null ), array( TRUE, 'a note of the plug-in' ), 'plug-in page: a field "file" has the time of each upload; the note of a matrix' );
// an action that deletes runs: each finished one as "Delete" in the list of runs; an id of no run of the project is kept
$pg2 = array_column( $alice->call( 'GET', $MX )[1]['blocks'] ?? array(), null, 'name' )['grid'] ?? array();
$cl = array_column( $pg2['actions'] ?? array(), null, 'name' )['cleanup'] ?? array();
$failedNow = array_values( array_filter( $alice->call( 'GET', $PB . '/runs' )[1]['runs'] ?? array(), function( $r ) { return $r['state'] === 'failed'; } ) );
$rd2 = $alice->call( 'POST', $MX . '/blocks/grid/run', array( 'action' => 'cleanup' ) );
$left = array_values( array_filter( $alice->call( 'GET', $PB . '/runs' )[1]['runs'] ?? array(), function( $r ) { return $r['state'] === 'failed'; } ) );
eq( array( $cl['kind'] ?? null, $cl['count'] ?? null, status( $rd2 ), $rd2[1]['deleted'] ?? null, $rd2[1]['kept'] ?? null, count( $left ), is_dir( $data . '/projects/' . basename( $PB ) . '/jobs/' . ( $failedNow[0]['jid'] ?? 'x' ) ) ),
    array( 'delete', count( $failedNow ) + 1, 200, count( $failedNow ), 1, 0, FALSE ),
    'plug-in matrix: an action deletes runs (with their folder); an id of no run of the project is kept, no id is left out' );
eq( status( $bob->call( 'POST', $MX . '/blocks/grid/run', array( 'action' => 'cleanup' ) ) ), 404, 'plug-in matrix: deleting runs needs access' );
// an action that saves project files: the viewer checks and writes them; the same name and kind again replaces the file
$fa = array_column( $pg2['actions'] ?? array(), null, 'name' )['filters'] ?? array();
$sv = $alice->call( 'POST', $MX . '/blocks/grid/run', array( 'action' => 'filters' ) );
$sv2 = $alice->call( 'POST', $MX . '/blocks/grid/run', array( 'action' => 'filters' ) );
$ff = array_values( array_filter( $alice->call( 'GET', $PB . '/files' )[1]['files'] ?? array(), function( $f ) { return $f['kind'] === 'difffilter' && in_array( $f['name'], array( 'accepted-alpha.json', 'wrong.json', 'x.json' ), TRUE ); } ) );
$dl = $alice->call( 'GET', $PB . '/files/' . ( $ff[0]['fid'] ?? 'x' ) . '/download' );
eq( array( $fa['kind'] ?? null, $fa['count'] ?? null, status( $sv ), $sv[1]['saved'] ?? null, count( $sv[1]['errors'] ?? array() ), array_column( $ff, 'name' ),
        ( $sv2[1]['files'][0]['fid'] ?? null ) === ( $ff[0]['fid'] ?? 'y' ), is_array( $dl[1] ?? null ) ? $dl[1] : json_decode( (string)( $dl[1] ?? '' ), TRUE ) ),
    array( 'files', 3, 200, 1, 2, array( 'accepted-alpha.json' ), TRUE, array( 'added' => array( "/config/shared/address/entry[@name='*']" ) ) ),
    'plug-in matrix: an action saves project files - a diff filter (checked; a wrong one and a kind that is none refused, a bad name left out); again: replaced, one file of that name' );
$rm = $alice->call( 'POST', $MX . '/blocks/grid/run', array( 'action' => 'nofilter' ) );
$ff = array_values( array_filter( $alice->call( 'GET', $PB . '/files' )[1]['files'] ?? array(), function( $f ) { return $f['kind'] === 'difffilter' && in_array( $f['name'], array( 'accepted-alpha.json', 'wrong.json', 'x.json' ), TRUE ); } ) );
eq( array( $rm[1]['removed'] ?? null, $ff, status( $bob->call( 'POST', $MX . '/blocks/grid/run', array( 'action' => 'filters' ) ) ) ), array( 1, array(), 404 ),
    'plug-in matrix: an action removes a project file (json null); saving needs access' );
// storage of the project: versions, files, runs, stage files of finished runs - removed, the results stay
$st = $alice->call( 'GET', $PB . '/storage' );
$stageDir = $data . '/projects/' . basename( $PB ) . '/jobs/' . $tr[0] . '/stage';
eq( array( status( $st ), ( $st[1]['versions_count'] ?? 0 ) > 0, ( $st[1]['stage'] ?? 0 ) > 0, ( $st[1]['runs'] ?? 0 ) >= ( $st[1]['stage'] ?? 0 ), is_dir( $stageDir ),
        status( $bob->call( 'POST', $PB . '/storage/stage-files' ) ) ),
    array( 200, TRUE, TRUE, TRUE, TRUE, 404 ), 'storage: sizes of the project, stage files of finished playbook runs' );
$rs = $alice->call( 'POST', $PB . '/storage/stage-files' );
clearstatcache();
$files0 = array_column( $alice->call( 'GET', $PB . '/runs/' . $tr[0] )[1]['files'] ?? array(), 'name' );
eq( array( status( $rs ), ( $rs[1]['runs'] ?? 0 ) >= 1, ( $rs[1]['bytes'] ?? 0 ) === ( $st[1]['stage'] ?? -1 ), is_dir( $stageDir ), in_array( 'out.xml', $files0, TRUE ),
        $alice->call( 'GET', $PB . '/storage' )[1]['stage'] ?? null ),
    array( 200, TRUE, TRUE, FALSE, TRUE, 0 ), 'storage: the stage files of finished runs removed - the result of a run stays' );
eq( array( $blk['broken']['error'] ?? null, $blk['broken']['rows'] ?? null, status( $alice->call( 'PUT', $MX . '/blocks/grid', array( 'values' => array() ) ) ) ),
    array( 'cells of the plug-in: plug-in failure', array(), 405 ), 'plug-in matrix: an error of the plug-in is shown in its block; a matrix can not be saved' );
// a project type without roles: set like any other, no binding needed
$r = $alice->call( 'POST', 'projects', array( 'name' => 'Check project' ) );
$CK = 'projects/' . $r[1]['pid'];
$r = $alice->call( 'PUT', $CK . '/type', array( 'type' => 'mx-check' ) );
eq( array( status( $r ), $r[1]['type']['key'] ?? null, $r[1]['type']['roles'] ?? null, status( $alice->call( 'GET', $CK . '/pages/mx-overview' ) ) ), array( 200, 'mx-check', array(), 200 ),
    'project type without roles: set by the owner, no roles' );
$alice->call( 'DELETE', $CK );
eq( array( strpos( $log, 'XPATH: ' ) !== FALSE, (bool)preg_match( '/^\+<ip-netmask>9\.9\.9\.9\/32<\/ip-netmask>/m', $log ) ), array( TRUE, TRUE ), 'diff with set commands: run.log shows the XML differences ( XPATH, + / - ) too' );
$r = $alice->call( 'POST', $PBC . '/diff/runs', array( 'other' => $other, 'xpath' => "/config/devices/entry[@name='localhost.localdomain']/device-group", 'noruleordercheck' => TRUE ) );
eq( array( status( $r ), array_slice( $r[1]['args'] ?? array(), 2 ) ), array( 202, array( 'noruleordercheck', "filter=/config/devices/entry[@name='localhost.localdomain']/device-group" ) ),
    'diff: only a part (XPath), without the rule order check' );
waitRun( $alice, $PB . '/runs/' . ( $r[1]['jid'] ?? '' ) );
// two parts of one version by name ({{name}}, name1 = file1, name2 = file2): two device groups
$dgX = "/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='{{name}}']";
$r = $alice->call( 'POST', $PBC . '/diff/runs', array( 'name1' => 'Perimeter-FWs', 'name2' => 'FR Datacenter', 'xpath' => $dgX, 'setcommands' => TRUE ) );
$a = $r[1]['args'] ?? array();
eq( array( status( $r ), (bool)preg_match( '#^file1=%PROJECT%/[0-9a-f]{32}\.xml$#', $a[0] ?? '' ), preg_grep( '/^file2=/', $a ), in_array( 'filter=' . $dgX, $a, TRUE ), in_array( 'name1=Perimeter-FWs', $a, TRUE ), in_array( 'name2=FR Datacenter', $a, TRUE ) ),
    array( 202, TRUE, array(), TRUE, TRUE, TRUE ), 'diff of two device groups of one version: file1 only, filter with {{name}}, name1 / name2' );
$r2 = waitRun( $alice, $PB . '/runs/' . ( $r[1]['jid'] ?? '' ) );
$dv = $alice->call( 'GET', $PB . '/runs/' . ( $r[1]['jid'] ?? '' ) . '/diff-view' );
eq( array( $r2[1]['state'] ?? null, $dv[1]['final'] ?? null, $dv[1]['inputs']['name1'] ?? null, $dv[1]['inputs']['name2'] ?? null, substr( $dv[1]['file1']['label'] ?? '', -16 ), substr( $dv[1]['file2']['label'] ?? '', -16 ) ),
    array( 'done', 'FAIL', 'Perimeter-FWs', 'FR Datacenter', ' - Perimeter-FWs', ' - FR Datacenter' ), 'the diff view: both sides the version, with their name' );
foreach( array( array( 'name1' => 'Perimeter-FWs', 'name2' => 'Perimeter-FWs', 'xpath' => $dgX ), array( 'name1' => 'a', 'name2' => 'b', 'xpath' => '/config/shared' ),
        array( 'name1' => 'a', 'name2' => "b'x", 'xpath' => $dgX ), array( 'name1' => 'a', 'xpath' => $dgX ), array( 'name1' => 'a', 'name2' => 'b', 'xpath' => $dgX, 'other' => $other ),
        array( 'name1' => 'a', 'name2' => 'b', 'xpath' => '/etc/{{name}}' ) ) as $bad )
    eq( status( $alice->call( 'POST', $PBC . '/diff/runs', $bad ) ), 400, 'diff of two names refused: ' . json_encode( $bad ) );
$alice->call( 'DELETE', $PB . '/configs/' . $other );

// App-ID database of the installation (administrator upload): the viewer (worker) uses it - here with one more application
$pre = new DOMDocument();
$pre->load( $here . '/../lib/object-classes/predefined.xml', LIBXML_PARSEHUGE );
$xp = new DOMXPath( $pre );
$app0 = $xp->query( '/predefined/application/entry' )->item( 0 );
$copy = $app0->cloneNode( TRUE );
$copy->setAttribute( 'name', 'zz-viewer-test-app' );
$app0->parentNode->appendChild( $copy );
$xp->query( '/predefined/application-version' )->item( 0 )->nodeValue = '9998-9998';
$preFile = $data . '-predefined.xml';
$pre->save( $preFile );
unset( $pre, $xp );
eq( status( $bob->call( 'POST', 'central/appid', null, array( 'predefined.xml', file_get_contents( $preFile ), 'file' ) ) ), 404, 'installation App-ID: not for a user' );
$r = $alice->call( 'POST', 'central/appid', null, array( 'predefined.xml', file_get_contents( $preFile ), 'file' ) );
eq( array( status( $r ), $r[1]['version'] ?? null, $alice->call( 'GET', 'central' )[1]['appid']['version'] ?? null ), array( 200, '9998-9998', '9998-9998' ), 'installation App-ID: upload (air gap), version shown' );
$r = $alice->call( 'POST', 'projects', array( 'name' => 'AppID' ) );
$AP = 'projects/' . $r[1]['pid'];
$APC = $AP . '/configs/' . ( $alice->call( 'POST', $AP . '/configs', null, array( 'a.xml', $xml ) )[1]['cid'] ?? '' );
$r = $alice->call( 'GET', $APC . '/objects?type=application&location=predefined&filter=' . rawurlencode( '(name eq zz-viewer-test-app)' ) );
eq( array( status( $r ), $r[1]['total'] ?? null, $alice->call( 'GET', $AP . '/appid' )[1]['from'] ?? null ), array( 200, 1, 'installation' ), 'installation App-ID: the viewer uses it (an application only it has)' );
$alice->call( 'DELETE', 'central/appid' );
// the reference of the predefined Enterprise DLP entries of the installation: upload ( format 2 ), used by the runs, back
$dlpRef = json_encode( array( 'format' => 2, 'updated' => '2026-01-02', 'key_fields' => array( 'data-patterns' => array() ),
    'endpoints' => array( 'data-patterns' => array( 'Pattern A' => array( 'name' => 'Pattern A', 'type' => 'predefined' ), 'Pattern B' => array( 'name' => 'Pattern B', 'type' => 'predefined' ) ) ) ) );
$dr0 = $alice->call( 'GET', 'central' )[1];
$dr1 = $bob->call( 'POST', 'central/dlp', null, array( 'dlp_predefined.json', $dlpRef, 'file' ) );
$dr2 = $alice->call( 'POST', 'central/dlp', null, array( 'dlp_predefined.json', json_encode( array( 'format' => 1, 'endpoints' => array() ) ), 'file' ) );
$dr3 = $alice->call( 'POST', 'central/dlp', null, array( 'dlp_predefined.json', $dlpRef, 'file' ) );
$dr4 = $alice->call( 'GET', 'central' )[1];
$dataEnvM = new ReflectionMethod( 'ViewerApp', 'dataEnv' ); $dataEnvM->setAccessible( TRUE );
$dEnv = $dataEnvM->invoke( new ViewerApp( $data ), $pid )['PANOSPHP_DLP_PREDEFINED'] ?? null;
$dr6 = $bob->call( 'POST', 'central/dlp/runs', array( 'kid' => 'nokey' ) );
// the run that reads it from a tenant, when it is done: the reference is put in place, the export of the tenant is not kept
$alice->call( 'DELETE', 'central/dlp' );
// SCM import: the security profiles that could not be read completely are said at the finished run
$nrFile = $data . '/not-read.xml';
file_put_contents( $nrFile, '<config><entry name="a"/><entry name="av-1" scm-not-read="decoder"><x/></entry><entry name="vp-1" scm-not-read="mica-engine-vulnerability-enabled"/></config>' );
$nrNote = (string)ViewerApp::scmNotReadNote( $nrFile );
file_put_contents( $nrFile, '<config><entry name="a"/></config>' );
eq( array( strpos( $nrNote, '2 security profiles not read completely (av-1, vp-1)' ), ViewerApp::scmNotReadNote( $nrFile ) ), array( 0, null ), 'SCM import: profiles not read completely - a text at the run' );
unlink( $nrFile );
$dj = array( 'id' => 0, 'pid' => ViewerApp::SYSTEM_PID, 'jid' => str_repeat( 'd', 32 ), 'type' => 'dlpref', 'state' => 'done', 'user_id' => 1, 'args' => '["x-dlpref-target=1234567890"]' );
$djDir = $data . '/projects/' . ViewerApp::SYSTEM_PID . '/jobs/' . $dj['jid'];
mkdir( $djDir . '/scm-export/1234567890/20260101-000000/dlp', 0700, TRUE );
file_put_contents( $djDir . '/scm-export/1234567890/20260101-000000/dlp/01_data-patterns.json', '{}' );
file_put_contents( $djDir . '/dlp_predefined.json', $dlpRef );
$fin = new ReflectionMethod( 'ViewerApp', 'importFinish' ); $fin->setAccessible( TRUE );
$fin->invoke( new ViewerApp( $data ), $dj );
clearstatcache();
$dr7 = $alice->call( 'GET', 'central' )[1]['dlp'] ?? null;
eq( array( $dr7['entries'] ?? null, strpos( (string)( $dr7['source'] ?? '' ), 'run dddddddd' ) === 0, is_dir( $djDir . '/scm-export' ), is_file( $djDir . '/dlp_predefined.json' ) ), array( array( 'data-patterns' => 2 ), TRUE, FALSE, FALSE ),
    'installation, DLP reference from a tenant ( run dlpref done ): the reference is in place; the export of the tenant the run made is removed' );
$alice->call( 'DELETE', 'central/dlp' );
clearstatcache();
eq( array( array_key_exists( 'dlp', $dr0 ) ? $dr0['dlp'] : 'x', status( $dr1 ), status( $dr2 ), status( $dr3 ), $dr4['dlp']['updated'] ?? null, $dr4['dlp']['entries'] ?? null, $dr4['dlp']['user'] ?? null, $dEnv,
        status( $dr6 ), $alice->call( 'GET', 'central' )[1]['dlp'], is_file( $data . '/central/dlp_predefined.json' ) ),
    array( null, 404, 400, 200, '2026-01-02', array( 'data-patterns' => 2 ), 'alice', '%CENTRAL%/dlp_predefined.json', 404, null, FALSE ),
    'installation, reference of the predefined DLP entries: upload by an administrator only ( a file of the first format is refused ), its date / entries / who; the runs get it ( PANOSPHP_DLP_PREDEFINED ); the update from a tenant: not for a user who is no administrator; back to the image' );
$alice->call( 'DELETE', $AP );
@unlink( $preFile );

// the editors of pan-os-php (playbook, BP JSON): served sandboxed, scripts inline, no network, only in the viewer
$raw = @file_get_contents( $base . 'editor.php?e=playbook', FALSE, stream_context_create( array( 'http' => array( 'ignore_errors' => TRUE ) ) ) );
$hdr = implode( "\n", $http_response_header ?? array() );
eq( array( strpos( $hdr, ' 200' ) !== FALSE, strpos( $hdr, "sandbox allow-scripts" ) !== FALSE, strpos( $hdr, "connect-src 'none'" ) !== FALSE, strpos( $hdr, "frame-ancestors 'self'" ) !== FALSE,
    strpos( (string)$raw, '<script src=' ), strpos( (string)$raw, 'var subjectObject = {' ) !== FALSE, strpos( (string)$raw, 'panosphp-editor-save' ) !== FALSE ),
    array( TRUE, TRUE, TRUE, TRUE, FALSE, TRUE, TRUE ), 'playbook editor: sandboxed, no network, actions / filters of util_action_filter.json inline, save goes to the viewer' );
$raw = @file_get_contents( $base . 'editor.php?e=bp', FALSE, stream_context_create( array( 'http' => array( 'ignore_errors' => TRUE ) ) ) );
eq( array( strpos( (string)$raw, '<script src=' ), strpos( (string)$raw, 'BP_VALIDATION' ) !== FALSE, strpos( (string)$raw, 'panosphp-editor-load' ) !== FALSE ), array( FALSE, TRUE, TRUE ), 'BP JSON editor: d3 and validation inline, load / save through the viewer' );
// its diagram is the chart of pan-os-php (utils/common/html/diagram) with the font Lato: script, stylesheet and font files inline
eq( array( strpos( (string)$raw, '<link rel="stylesheet"' ), strpos( (string)$raw, 'function createCoxcombChart(' ) !== FALSE,
        preg_match_all( "~font-family: 'Lato';[^}]*url\\(data:font/ttf;base64,[A-Za-z0-9+/=]{20000,}\\)~", (string)$raw ), (bool)preg_match( '/url\\(\\s*Lato-/', (string)$raw ),
        strpos( (string)$raw, 'createCoxcombChart(categories)' ) !== FALSE ),
    array( FALSE, TRUE, 5, FALSE, TRUE ), 'BP JSON editor: the chart of pan-os-php and the five Lato fonts inline (no file is loaded)' );
eq( array( strpos( (string)$raw, 'id="listSearch"' ) !== FALSE, strpos( (string)$raw, 'function setAll(' ) !== FALSE, strpos( (string)$raw, 'id="unsavedMark"' ) !== FALSE ),
    array( TRUE, TRUE, TRUE ), 'BP JSON editor: the list of the components with search, all on / off and the mark of unsaved changes' );
// both editors in the look of the viewer: the stylesheet viewer-look.css inline, with the colours of style.css
$look = array();
foreach( array( 'playbook', 'bp' ) as $which )
{
    $page = (string)@file_get_contents( $base . 'editor.php?e=' . $which, FALSE, stream_context_create( array( 'http' => array( 'ignore_errors' => TRUE ) ) ) );
    $look[$which] = array( strpos( $page, '<link rel="stylesheet"' ), strpos( $page, '--accent: #0b6583' ) !== FALSE );
}
preg_match( '/:root \{([^}]*)\}/', (string)file_get_contents( dirname( __DIR__ ) . '/utils/develop/config-viewer/style.css' ), $viewerRoot );
preg_match( '/:root \{([^}]*)\}/', (string)file_get_contents( dirname( __DIR__ ) . '/utils/common/html/editor/viewer-look.css' ), $editorRoot );
eq( array( $look, strpos( preg_replace( '/\s+/', ' ', $editorRoot[1] ?? '' ), trim( preg_replace( '/\s+/', ' ', $viewerRoot[1] ?? 'x' ) ) ) !== FALSE ),
    array( array( 'playbook' => array( FALSE, TRUE ), 'bp' => array( FALSE, TRUE ) ), TRUE ),
    'editors: the look of the viewer inline; viewer-look.css has the colours of style.css' );
// ViewerApp in several files: every part lib/ViewerApp<Part>.php is a trait of the same name, loaded and used by
// ViewerApp (a part that is not used would be methods nobody can call)
$parts = array();
foreach( glob( $viewer . '/lib/ViewerApp?*.php' ) as $file )
    $parts[] = basename( $file, '.php' );
sort( $parts );
$usedParts = array_values( class_uses( 'ViewerApp' ) );
sort( $usedParts );
eq( array( count( $parts ) > 0, $usedParts ), array( TRUE, $parts ), 'ViewerApp: every part lib/ViewerApp<Part>.php is a trait used by ViewerApp' );
// app.js in several files: every part js/<part>.js is loaded by index.html before app.js (the parts hold declarations
// only, app.js starts the page), each in strict mode
$html = (string)file_get_contents( $viewer . '/index.html' );
preg_match_all( '#<script src="([^"]+)"></script>#', $html, $m );
$jsParts = array();
foreach( glob( $viewer . '/js/*.js' ) as $file )
    $jsParts[] = 'js/' . basename( $file );
$loaded = $m[1];
$last = array_pop( $loaded );
sort( $jsParts ); $sortedLoaded = $loaded; sort( $sortedLoaded );
$strict = TRUE;
foreach( $jsParts as $file )
    $strict = $strict && preg_match( "#^/\\*.*?\\*/\\s*'use strict';#s", (string)file_get_contents( $viewer . '/' . $file ) ) === 1;
eq( array( $last, $sortedLoaded, count( $jsParts ) > 0, $strict ), array( 'app.js', $jsParts, TRUE, TRUE ),
    'app.js: every part js/<part>.js is loaded by index.html before app.js, in strict mode' );
// the look: light and dark theme from one set of colours (style.css) - every colour of the light theme that is not the same
// in both has its dark one, a rule uses the variables (fixed: the pins on the white drawings, the terminal, charts); the
// theme is set in the head before the stylesheet; the areas are in the bar on the left
$css = (string)file_get_contents( $viewer . '/style.css' );
preg_match_all( '/^:root(\[data-theme=dark\])? \{([^}]*)\}/m', $css, $roots, PREG_SET_ORDER );
$colours = array( '' => array(), '[data-theme=dark]' => array() );
foreach( $roots as $x )
    if( preg_match_all( '/(--[a-z-]+):/', $x[2], $v ) )
        $colours[$x[1]] = array_merge( $colours[$x[1]], $v[1] );
$rules = preg_replace( array( '/^:root[^}]*\}/m', '#/\* the SSH console.*#s', '/^button\.panw-model-pin \{[^}]*\}/m', '/^progress\.panw-bar.*$/m', '#/\*.*?\*/#s' ), '', $css );
preg_match_all( '/(?:color|background|border[a-z-]*): *(#[0-9a-f]{3,6})\b/i', $rules, $fixed );
preg_match_all( '/var\((--[a-z-]+)/', $rules, $used );
eq( array( array_values( array_diff( $colours[''], $colours['[data-theme=dark]'] ) ), $fixed[1], array_values( array_diff( array_unique( $used[1] ), $colours[''], array( '--mono' ) ) ),
        strpos( $html, 'js/theme.js' ) !== FALSE && strpos( $html, 'js/theme.js' ) < strpos( $html, 'style.css' ) ),
    array( array( '--paper', '--rail-fg', '--rail-strong', '--rail-muted', '--rail-brand' ), array(), array(), TRUE ),
    'look: dark theme for every colour, no fixed colour in a rule, the theme before the stylesheet' );
eq( array( preg_match_all( '#<nav id="navareas".*?</nav>#s', $html, $m ) === 1 ? preg_match_all( '/id="(nav-[a-z]+)"/', $m[0][0], $ids ) : 0, strpos( $html, 'id="navsub"' ) !== FALSE, strpos( $html, 'id="theme"' ) !== FALSE ),
    array( 4, TRUE, TRUE ), 'look: the areas, the place for the menu of a page and the button of the theme in the bar' );
// the filter buttons of the lists (js/viewer-list.js): pan-os-php has every field and operator they use
preg_match_all( "/'(!?\\([a-z]+ [a-z.-]+\\)[^']*)'/", (string)file_get_contents( $viewer . '/js/viewer-list.js' ), $chips );
preg_match_all( '/\\(([a-z]+) ([a-z.-]+)\\)/', implode( ' ', $chips[1] ), $terms, PREG_SET_ORDER );
$filterDefs = json_decode( (string)file_get_contents( dirname( $here ) . '/utils/lib/util_action_filter.json' ), TRUE );
$unknown = array();
foreach( $terms as $x )
{
    $has = FALSE;
    foreach( array( 'rule', 'address', 'service', 'zone', 'schedule', 'securityprofile' ) as $t )
        $has = $has || isset( $filterDefs[$t]['filter'][$x[1]]['operators'][$x[2]] );
    if( !$has )
        $unknown[] = $x[0];
}
eq( array( count( $chips[1] ) > 10, $unknown ), array( TRUE, array() ), 'lists: the filter buttons use filters pan-os-php has' );
// the questions of the page (js/dialog.js) wait for the answer: a call without "await" would go on without asking - and no
// window of the browser (confirm, prompt, alert) is left
$noWait = array(); $asks = 0; $browser = array();
foreach( array_merge( array( $viewer . '/app.js' ), glob( $viewer . '/js/*.js' ) ) as $file )
{
    if( basename( $file ) === 'dialog.js' )
        continue;
    foreach( file( $file ) as $n => $line )
    {
        $asks += preg_match_all( '/(?<![\w.$])(ask|askText|askChoice)\(/', $line, $m, PREG_OFFSET_CAPTURE );
        foreach( $m[0] as $x )
            if( substr( $line, max( 0, $x[1] - 6 ), 6 ) !== 'await ' )
                $noWait[] = basename( $file ) . ':' . ( $n + 1 );
        if( preg_match( '/(?<![\w.$])(confirm|prompt|alert)\(/', $line ) )
            $browser[] = basename( $file ) . ':' . ( $n + 1 );
    }
}
eq( array( $asks > 50, $noWait, $browser ), array( TRUE, array(), array() ), 'questions: every one is waited for, none of the browser' );
// Return answers a question with its button, also a deletion; only what can not be repaired has "Cancel" chosen
$dialogJs = (string)file_get_contents( $viewer . '/js/dialog.js' );
eq( array( substr_count( $dialogJs, "'data-first': careful," ), substr_count( $dialogJs, "'data-first': !careful," ), substr_count( $dialogJs, "'data-first': danger" ) ), array( 1, 1, 0 ), 'questions: Return answers with the button of the question' );
// a table in a window of its own (.tablewrap) keeps its header; "table.plain" alone has none that stays
eq( preg_match( '/^\\.tablewrap table\\.plain thead th \\{ position: sticky; top: 0;/m', (string)file_get_contents( $viewer . '/style.css' ) ), 1, 'tables: the header stays while a long table is scrolled' );
// Account: every card has its section in the menu (a card without one would stand above every section)
$accountJs = (string)file_get_contents( $viewer . '/js/account.js' );
$sec = substr( $accountJs, strpos( $accountJs, 'const ACCOUNT_SECTIONS' ), strpos( $accountJs, '];', strpos( $accountJs, 'const ACCOUNT_SECTIONS' ) ) - strpos( $accountJs, 'const ACCOUNT_SECTIONS' ) );
preg_match_all( "/\\['[a-z-]+', '([^']+)', '[^']+'\\]/", $sec, $titles );
$page = substr( $accountJs, strpos( $accountJs, 'async function showAccount(' ) );
preg_match_all( "/nodes\\.push\\(.*?(?:el\\('h2', \\{ text: |auditCard\\('audit', )'([^']+)'/s", $page, $cards );
$missing = array_values( array_filter( $cards[1], function( $t ) use ( $titles ) { foreach( $titles[1] as $x ) if( $t === $x || strpos( $t, $x . ' (' ) === 0 ) return FALSE; return TRUE; } ) );
eq( array( count( $titles[1] ), count( $cards[1] ) >= 10, $missing ), array( 15, TRUE, array() ), 'account: every card has its section in the menu' );
// a reload stays where the user is: the address names the place (setPlace) and the start reads it
$appJs = (string)file_get_contents( $viewer . '/app.js' );
eq( array( strpos( $appJs, 'function setPlace(' ) !== FALSE, strpos( $appJs, "if (h.get('project'))" ) !== FALSE, strpos( $appJs, "h.get('page') === 'account'" ) !== FALSE,
        strpos( (string)file_get_contents( $viewer . '/js/projects.js' ), 'setPlace(Object.assign({ project: p.pid }' ) !== FALSE, strpos( (string)file_get_contents( $viewer . '/js/project-tools.js' ), 'setPlace({ project: pid, tab: t[0] })' ) !== FALSE ),
    array( TRUE, TRUE, TRUE, TRUE, TRUE ), 'reload: the address keeps project + tab / account / version, the start opens it again' );
// the sections of a long page in the bar on the left: the tabs of a project and the global pages of plug-ins have them
eq( array( strpos( (string)file_get_contents( $viewer . '/js/page-outline.js' ), 'function pageOutline(root)' ) !== FALSE, strpos( (string)file_get_contents( $viewer . '/js/project-tools.js' ), 'pageOutline(panel);' ) !== FALSE,
        strpos( (string)file_get_contents( $viewer . '/js/plugin-pages.js' ), 'pageOutline(card);' ) !== FALSE ),
    array( TRUE, TRUE, TRUE ), 'long pages: the sections stand in the bar on the left' );
// list of runs: the cell with the buttons of a run is not cut off (table cells are at most 420px wide and hide what does
// not fit - with more buttons "Delete", the last one, was not reachable)
$css = (string)file_get_contents( $viewer . '/style.css' );
eq( array( (bool)preg_match( '/td\.runactions \{[^}]*white-space: normal;[^}]*max-width: none;[^}]*overflow: visible;/', $css ), strpos( (string)file_get_contents( $viewer . '/js/projects.js' ), "el('td', { class: 'runactions' }" ) !== FALSE ),
    array( TRUE, TRUE ), 'list of runs: the buttons of a run wrap and are never cut off' );
// playbook editor: steps collapse, action / filter field are searched, checks at the fields, a step is moved by dragging;
// what is only for the page is not written to the file
$raw = (string)file_get_contents( dirname( __DIR__ ) . '/utils/common/html/editor/playbook/playbook-editor.html' );
eq( array( strpos( $raw, 'function toggleCollapse(' ) !== FALSE, strpos( $raw, 'function stepSummary(' ) !== FALSE, strpos( $raw, 'list="dl-action-' ) !== FALSE,
        strpos( $raw, 'list="dl-field-' ) !== FALSE, strpos( $raw, 'function checkCard(' ) !== FALSE, strpos( $raw, 'function dropStep(' ) !== FALSE,
        strpos( $raw, 'delete out._collapsed; delete out._problems;' ) !== FALSE ),
    array( TRUE, TRUE, TRUE, TRUE, TRUE, TRUE, TRUE ),
    'playbook editor: collapse with the line of a step, search for action and filter field, checks, move by dragging' );
@file_get_contents( $base . 'editor.php?e=../../etc', FALSE, stream_context_create( array( 'http' => array( 'ignore_errors' => TRUE ) ) ) );
eq( strpos( implode( "\n", $http_response_header ?? array() ), ' 404' ) !== FALSE, TRUE, 'editor: only the two editors' );
$r = $alice->call( 'GET', 'bp-default' );
eq( array( status( $r ), is_array( $r[1] ) && count( $r[1] ) > 3, status( $anon->call( 'GET', 'bp-default' ) ) ), array( 200, TRUE, 401 ), 'BP JSON shipped with pan-os-php: the start of a new one (login)' );
eq( status( $alice->call( 'DELETE', $PB . '/files/' . $pbFid ) ), 200, 'files: deleted' );
eq( status( $alice->call( 'POST', $PBC . '/playbook/runs', array( 'playbook' => $pbFid ) ) ), 400, 'playbook run: deleted file' );
eq( status( $alice->call( 'DELETE', $PB ) ), 200, 'playbook project deleted' );

// ---- 12m. Merger tab: object-merger / rule-merger / merger-possible-report runs, the report as data (merger.json)
$r = $alice->call( 'POST', 'projects', array( 'name' => 'Merger' ) );
$J = 'projects/' . $r[1]['pid'];
$r = $alice->call( 'POST', $J . '/configs', null, array( 'm.xml', $xml ) );
$JC = $J . '/configs/' . $r[1]['cid'];
eq( status( $alice->call( 'POST', $JC . '/object-merger/runs', array( 'objecttype' => 'address,nosuchtype' ) ) ), 400, 'merger: objecttype checked' );
eq( status( $alice->call( 'POST', $JC . '/object-merger/runs', array( 'dupalgorithm' => 'Whatever' ) ) ), 400, 'merger: DupAlgorithm checked' );
eq( status( $alice->call( 'POST', $JC . '/object-merger/runs', array( 'pickfilter' => 'x; rm -rf /' ) ) ), 400, 'merger: a filter must be a pan-os-php filter' );
eq( status( $alice->call( 'POST', $JC . '/rule-merger/runs', array( 'method' => 'x' ) ) ), 400, 'rule-merger: method checked' );
$r = $alice->call( 'POST', $JC . '/object-merger/runs', array( 'objecttype' => 'address,service', 'location' => 'any', 'allowmergingwithupperlevel' => TRUE, 'out' => '/tmp/x', 'in' => '/etc/passwd' ) );
eq( array( status( $r ), $r[1]['args'] ?? null ), array( 202, array( 'location=any', 'out=%JOB%/out.xml', 'objecttype=address,service', 'allowMergingWithUpperLevel', 'exportjson=merger.json', 'exportcsv=merger.html' ) ),
    'merger: object-merger queued with the checked arguments only' );
$mrun = $J . '/runs/' . $r[1]['jid'];
$r = waitRun( $alice, $mrun );
$names = array_column( $r[1]['files'] ?? array(), 'name' );
eq( array( $r[1]['state'] ?? null, in_array( 'merger.json', $names, TRUE ), in_array( 'merger.html', $names, TRUE ), in_array( 'skipped-merger.html', $names, TRUE ), in_array( 'out.xml', $names, TRUE ) ),
    array( 'done', TRUE, TRUE, TRUE, TRUE ), 'merger: report as JSON and HTML, result configuration' );
$mj = $alice->call( 'GET', $mrun . '/files/merger.json' )[1];
$mj = is_string( $mj ) ? json_decode( $mj, TRUE ) : $mj;
$m0 = $mj['merged'][0] ?? array();
eq( array( $mj['type'] ?? null, isset( $mj['summary']['address'], $mj['summary']['service'] ), $m0['objecttype'] ?? null, isset( $m0['kept']['location'], $m0['kept']['name'] ), count( $m0['removed'] ?? array() ) > 0,
    count( array_filter( $mj['skipped'] ?? array(), function( $x ) { return count( $x['reason'] ?? array() ) > 0; } ) ) > 0 ),
    array( 'object-merger', TRUE, 'address', TRUE, TRUE, TRUE ), 'merger: merged (kept, removed) and skipped with the reason per object type' );
$before = count( $alice->call( 'GET', $J . '/configs' )[1]['configs'] ?? array() );
$sv = $alice->call( 'POST', $mrun . '/save', array() );
eq( array( status( $sv ), count( $alice->call( 'GET', $J . '/configs' )[1]['configs'] ?? array() ) ), array( 201, $before + 1 ), 'merger: result as new version' );
// the history on object level: the result is one commit on the history of the version the run ran on; the kept object
// shows it with what the run did (Merged: removed -> kept) although its own entry did not change
$k = $m0['kept'] ?? array();
$ko = $alice->call( 'GET', $J . '/configs/' . ( $sv[1]['cid'] ?? '' ) . '/object?' . http_build_query( array( 'type' => 'address', 'location' => $k['location'] ?? '', 'name' => $k['name'] ?? '' ) ) )[1];
$kc = $ko['history']['commits'][0] ?? array();
$rem = ( $m0['removed'][0]['location'] ?? '' ) . ':' . ( $m0['removed'][0]['name'] ?? '' );
eq( array( strpos( $kc['subject'] ?? '', 'object-merger run ' ) === 0, $kc['change']['type'] ?? null, isset( $kc['change']['run'] ),
    in_array( 'Merged: ' . $rem . ' -> ' . ( $k['location'] ?? '' ) . ':' . ( $k['name'] ?? '' ), $kc['notes'] ?? array(), TRUE ),
    strpos( json_encode( $kc ), 'out.xml' ) === FALSE, ( end( $ko['history']['commits'] )['subject'] ?? '' ) !== ( $kc['subject'] ?? '' ) ),
    array( TRUE, 'object-merger', TRUE, TRUE, TRUE, TRUE ),
    'merger result: the kept object has the run in its history (Merged: removed -> kept), on top of the history of the version it ran on' );
// ---- support file: the case (this merger run), excerpt, project data, browser errors - encrypted for the support key
$mjid = basename( $mrun );
$r = $alice->call( 'POST', $JC . '/support-file/runs', array( 'run' => $mjid, 'note' => 'web merged wrongly', 'browser' => array( array( 'kind' => 'api', 'text' => 'GET x -> 500' ) ) ) );
eq( array( status( $r ), in_array( 'out=%JOB%/support.tsf', $r[1]['args'] ?? array(), TRUE ), in_array( 'report=%JOB%/.support/merger.json', $r[1]['args'] ?? array(), TRUE ),
    in_array( 'result=%JOB%/.support/out.xml', $r[1]['args'] ?? array(), TRUE ) ), array( 202, TRUE, TRUE, TRUE ), 'support file: queued with the case of the merger run' );
$sr = waitRun( $alice, $J . '/runs/' . $r[1]['jid'] );
$tsf = (string)$alice->call( 'GET', $J . '/runs/' . $r[1]['jid'] . '/files/support.tsf' )[1];
$zipBytes = null;
try { $zipBytes = SupportFile::decrypt( $tsf, $supportKey['secret'] ); } catch( Exception $e ) { echo "   (support file: " . $e->getMessage() . ")
"; }
$zf = tempnam( sys_get_temp_dir(), 'tz' ); file_put_contents( $zf, (string)$zipBytes );
$z = new ZipArchive(); $zin = array();
if( $z->open( $zf ) === TRUE ) { for( $i = 0; $i < $z->numFiles; $i++ ) $zin[$z->getNameIndex( $i )] = $z->getFromIndex( $i ); $z->close(); }
@unlink( $zf );
$man = json_decode( $zin['manifest.json'] ?? '', TRUE );
eq( array( $sr[1]['state'] ?? null, strpos( $tsf, SupportFile::MAGIC ) === 0, isset( $zin['config/excerpt-before.xml'], $zin['config/excerpt-after.xml'], $zin['case/report.json'], $zin['viewer/run.json'], $zin['viewer/project.json'], $zin['viewer/browser.json'], $zin['config/hierarchy.json'] ),
    $man['note'] ?? null, json_decode( $zin['viewer/run.json'] ?? '', TRUE )['type'] ?? null, strpos( implode( '', $zin ), 'alice-secret' ), in_array( '.support/extra/run.json', array_column( $sr[1]['files'] ?? array(), 'name' ), TRUE ) ),
    array( 'done', TRUE, TRUE, 'web merged wrongly', 'object-merger', FALSE, FALSE ), 'support file: encrypted, excerpt before / after, report, run, project, browser errors; the staging is not a file of the run' );
$dg = json_decode( $zin['viewer/diagnostics.json'] ?? '', TRUE );
eq( array( $dg['scope'] ?? null, isset( $dg['runner'], $dg['queue']['counts'], $dg['modes'] ), isset( $dg['jobs_log'] ), isset( $dg['conntests'] ) ), array( 'project', TRUE, FALSE, FALSE ),
    'support file: the diagnostics of the project part (job runner, queue counts, modes) - no log of the job runner, no connection tests' );
$r = $alice->call( 'POST', $JC . '/support-file/runs', array( 'run' => $mjid, 'anonymize' => TRUE, 'full' => TRUE ) );
$sr = waitRun( $alice, $J . '/runs/' . $r[1]['jid'] );
$zipBytes = '';
try { $zipBytes = SupportFile::decrypt( (string)$alice->call( 'GET', $J . '/runs/' . $r[1]['jid'] . '/files/support.tsf' )[1], $supportKey['secret'] ); } catch( Exception $e ) {}
$map = $alice->call( 'GET', $J . '/runs/' . $r[1]['jid'] . '/files/mapping-SENSITIVE.json' )[1];
$map = is_string( $map ) ? json_decode( $map, TRUE ) : $map;
$zf = tempnam( sys_get_temp_dir(), 'tz' ); file_put_contents( $zf, $zipBytes );
$zin = array();
if( $z->open( $zf ) === TRUE ) { for( $i = 0; $i < $z->numFiles; $i++ ) $zin[$z->getNameIndex( $i )] = $z->getFromIndex( $i ); $z->close(); }
@unlink( $zf );
$all = implode( "\n", $zin );
$leak = array_filter( array_keys( (array)( $map['names'] ?? array() ) ), function( $n ) use ( $all ) { return strlen( $n ) >= 4 && preg_match( '/[>"]' . preg_quote( $n, '/' ) . '[<"]/', $all ); } );
eq( array( $sr[1]['state'] ?? null, count( (array)( $map['names'] ?? array() ) ) > 0, isset( $zin['config/full-before.xml'], $zin['config/full-after.xml'] ), count( preg_grep( '/mapping/', array_keys( $zin ) ) ),
    strpos( $all, '"Merger"' ), array_values( $leak ) ), array( 'done', TRUE, TRUE, 0, FALSE, array() ), 'support file anonymised + whole configuration: the mapping is a file of the run (never in the support file), no project name, no original name' );
$r = $alice->call( 'POST', $JC . '/support-file/runs', array( 'run' => 'ffffffffffffffffffffffffffffffff' ) );
eq( status( $r ), 404, 'support file: the run must be one of the project' );
$r = $alice->call( 'POST', $JC . '/rule-merger/runs', array( 'location' => 'any', 'method' => 'matchFromToSrcDstApp', 'rulebase' => 'pre', 'stopmergingifdenyseen' => TRUE, 'additionalmatch' => array( 'tag' ) ) );
eq( $r[1]['args'] ?? null, array( 'location=any', 'out=%JOB%/out.xml', 'method=matchFromToSrcDstApp', 'panoramaPreRules', 'stopMergingIfDenySeen=yes', 'additionalMatch=tag', 'exportjson=merger.json', 'exportcsv=merger.html' ), 'rule-merger: arguments' );
$r = waitRun( $alice, $J . '/runs/' . $r[1]['jid'] );
$rj = $alice->call( 'GET', $J . '/runs/' . $r[1]['jid'] . '/files/merger.json' )[1];
$rj = is_string( $rj ) ? json_decode( $rj, TRUE ) : $rj;
eq( array( $r[1]['state'] ?? null, $rj['type'] ?? null, isset( $rj['summary']['merged'], $rj['merged'], $rj['skipped'] ) ), array( 'done', 'rule-merger', TRUE ), 'rule-merger: done, report as data' );
$r = $alice->call( 'POST', $JC . '/merger-possible-report/runs', array( 'objecttype' => 'address', 'mergecheck' => TRUE ) );
$r = waitRun( $alice, $J . '/runs/' . $r[1]['jid'] );
$pj = $alice->call( 'GET', $J . '/runs/' . $r[1]['jid'] . '/files/merger.json' )[1];
$pj = is_string( $pj ) ? json_decode( $pj, TRUE ) : $pj;
eq( array( $r[1]['state'] ?? null, $pj['type'] ?? null, isset( $pj['summary']['address'] ), count( $pj['findings'] ?? array() ) > 0, status( $alice->call( 'POST', $J . '/runs/' . $r[1]['jid'] . '/save', array() ) ) ),
    array( 'done', 'merger-possible-report', TRUE, TRUE, 409 ), 'merger-possible-report: findings and summary, no result configuration' );
eq( status( $alice->call( 'DELETE', $J ) ), 200, 'merger project deleted' );

// ---- 12c. allow list per action (action-classes.json)
$chk = proc_open( array( PHP_BINARY, $viewer . '/bin/action-classes.php', 'check' ), array( 1 => array( 'pipe', 'w' ), 2 => array( 'pipe', 'w' ) ), $pipes );
stream_get_contents( $pipes[1] );
eq( proc_close( $chk ), 0, 'action-classes.json is up to date with util_action_filter.json and the action sources' );
$meta = $alice->call( 'GET', 'meta' )[1]['types'];
eq( array( isset( $meta['address']['actions']['description-append'] ), isset( $meta['address']['actions']['value-set-reverse-dns'] ), isset( $meta['address']['actions']['exporttoexcel'] ),
    isset( $meta['address']['actions']['create-address-from-file'] ), isset( $meta['rule']['actions']['logend-enable'] ), isset( $meta['rule']['actions']['logend-enable-fastapi'] ) ),
    array( TRUE, FALSE, FALSE, FALSE, TRUE, FALSE ), 'allow list: change actions offered; network / file actions not' );
eq( array( $meta['profile']['readonly'] ?? null, count( $meta['profile']['actions'] ?? array( 1 ) ) ), array( TRUE, 0 ), 'allow list: a type that is not reviewed stays read only' );
eq( array( $meta['application']['readonly'] ?? null, isset( $meta['application']['actions']['detail-option-set'] ), isset( $meta['application']['actions']['move'] ),
    isset( $meta['region']['actions']['address-add'] ), isset( $meta['securityprofilegroup']['actions']['name-rename'] ) ),
    array( FALSE, TRUE, TRUE, TRUE, TRUE ), 'allow list: application (fields and the old actions), region and profile groups reviewed' );
eq( array( $meta['edl']['readonly'] ?? null, isset( $meta['edl']['actions']['type-set'] ), isset( $meta['edl']['actions']['name-addprefix'] ),
        isset( $meta['log-profile']['actions']['match-add'] ), isset( $meta['log-profile']['actions']['delete'] ) ),
    array( FALSE, TRUE, TRUE, TRUE, TRUE ), 'allow list: EDL and log forwarding reviewed - the new field actions and the old ones' );

// ---- 12l. audit log
$r = $alice->call( 'POST', 'projects', array( 'name' => 'Audit' ) );
$AU = 'projects/' . $r[1]['pid'];
$r = $alice->call( 'POST', $AU . '/configs', null, array( 'a.xml', $xml ) );
$AUC = $AU . '/configs/' . $r[1]['cid'];
$alice->call( 'PUT', $AU . '/members', array( 'user' => 'bob', 'role' => 'read' ) );
$alice->call( 'POST', $AUC . '/addresses/actions', array( 'location' => 'shared', 'filter' => '(name eq shared-host1)', 'actions' => 'description-append:-audit' ) );
$alice->call( 'GET', $AUC . '/addresses' );
$bob->call( 'GET', $AUC . '/download' );
$bob->call( 'POST', $AUC . '/addresses/actions', array( 'location' => 'shared', 'actions' => 'description-append:x' ) );
$r = $alice->call( 'POST', $AU . '/tokens', array( 'label' => 'audit token', 'role' => 'read', 'days' => 1 ) );
$atk = new Client(); $atk->bearer = $r[1]['token'];
$atk->call( 'GET', $AUC . '/download' );
$wrong = new Client(); $wrong->login( 'alice', 'this-is-wrong' );
$log = $alice->call( 'GET', $AU . '/audit' );
$lines = $log[1]['audit'] ?? array();
$find = function( $method, $suffix, $status ) use ( &$lines )
{
    foreach( $lines as $l )
        if( $l['method'] === $method && substr( $l['route'], -strlen( $suffix ) ) === $suffix && (int)$l['status'] === $status )
            return $l;
    return null;
};
eq( status( $log ), 200, 'audit: the owner reads the log of the project' );
$l = $find( 'POST', '/addresses/actions', 200 );
eq( array( $l['user'] ?? null, $l['detail']['actions'] ?? null, $l['detail']['filter'] ?? null ), array( 'alice', 'description-append:-audit', '(name eq shared-host1)' ), 'audit: change with user, actions and filter' );
$l = $find( 'PUT', '/members', 200 );
eq( array( $l['detail']['user'] ?? null, $l['detail']['role'] ?? null ), array( 'bob', 'read' ), 'audit: member change' );
eq( $find( 'GET', '/addresses', 200 ), null, 'audit: a plain read is not logged' );
$l = $find( 'GET', '/download', 200 );
eq( in_array( $l['user'] ?? null, array( 'bob', 'alice' ), TRUE ), TRUE, 'audit: download logged' );
eq( ( $find( 'POST', '/addresses/actions', 403 )['user'] ?? null ), 'bob', 'audit: refused change logged with its status' );
$tokenLine = null;
foreach( $lines as $l ) if( $l['token'] !== null && substr( $l['route'], -9 ) === '/download' ) $tokenLine = $l;
eq( array( $tokenLine['user'] ?? null, strlen( (string)( $tokenLine['token'] ?? '' ) ) ), array( 'alice', 16 ), 'audit: a request with an API token names the token id' );
eq( strpos( json_encode( $lines ), 'pvt_' ), FALSE, 'audit: no token secret in the log' );
eq( status( $bob->call( 'GET', $AU . '/audit' ) ), 403, 'audit: a member that is not the owner can not read it' );
eq( status( $atk->call( 'GET', $AU . '/audit' ) ), 404, 'audit: not with an API token' );
eq( status( $bob->call( 'GET', 'audit' ) ), 404, 'audit: the whole log only for an admin' );
$all = $alice->call( 'GET', 'audit?limit=1000' );
$failedLogin = null; $hasPassword = FALSE;
foreach( $all[1]['audit'] ?? array() as $l )
{
    if( $l['route'] === '/login' && (int)$l['status'] === 401 && $l['user'] === 'alice' ) $failedLogin = $l;
    if( strpos( json_encode( $l ), 'this-is-wrong' ) !== FALSE || strpos( json_encode( $l ), 'alice-secret-1' ) !== FALSE ) $hasPassword = TRUE;
}
eq( array( status( $all ), $failedLogin !== null, $hasPassword ), array( 200, TRUE, FALSE ), 'audit: admin reads everything; failed login logged; no password in the log' );
eq( count( $alice->call( 'GET', 'audit?user=bob&limit=5' )[1]['audit'] ?? array() ) <= 5, TRUE, 'audit: filter and limit' );
eq( status( $alice->call( 'DELETE', $AU ) ), 200, 'audit project deleted' );

// ---- 12a. grants per member: types and scope (locations)
$alice = new Client(); $alice->login( 'alice', 'alice-secret-1' );
$dave = new Client(); eq( status( $dave->login( 'dave', 'dave-secret-45' ) ), 200, 'dave logs in' );
$r = $alice->call( 'POST', 'projects', array( 'name' => 'Grants' ) );
$G = 'projects/' . $r[1]['pid'];
$r = $alice->call( 'POST', $G . '/configs', null, array( 'g.xml', $xml ) );
$GC = $G . '/configs/' . $r[1]['cid'];
eq( status( $alice->call( 'PUT', $G . '/members', array( 'user' => 'dave', 'role' => 'write', 'types' => array( 'nosuchtype' ) ) ) ), 400, 'grant: unknown type refused' );
eq( status( $alice->call( 'PUT', $G . '/members', array( 'user' => 'dave', 'role' => 'write', 'scope' => array( 'any' ) ) ) ), 400, 'grant: scope "any" refused' );
eq( status( $alice->call( 'PUT', $G . '/members', array( 'user' => 'dave', 'role' => 'write', 'scope' => array( '../x' ) ) ) ), 400, 'grant: scope with path characters refused' );
$r = $alice->call( 'PUT', $G . '/members', array( 'user' => 'dave', 'role' => 'write', 'types' => array( 'address', 'tag' ), 'scope' => array( 'shared' ) ) );
eq( status( $r ), 200, 'grant: dave write, types address + tag, scope shared' );
$m = null;
foreach( $r[1]['members'] as $x ) if( $x['user'] === 'dave' ) $m = $x;
eq( array( $m['types'] ?? null, $m['scope'] ?? null ), array( array( 'address', 'tag' ), array( 'shared' ) ), 'grant: shown in the member list' );
eq( $dave->call( 'GET', $G )[1]['scope'] ?? null, array( 'shared' ), 'grant: dave sees her own scope' );
eq( status( $dave->call( 'GET', $GC . '/objects?type=address&location=shared' ) ), 200, 'limited: granted type in granted location' );
eq( status( $dave->call( 'GET', $GC . '/objects?type=service&location=shared' ) ), 403, 'limited: other type refused' );
eq( status( $dave->call( 'GET', $GC . '/objects?type=address&location=any' ) ), 403, 'limited: location any refused' );
eq( status( $dave->call( 'GET', $GC . '/objects?type=address' ) ), 403, 'limited: no location (= any) refused' );
eq( status( $dave->call( 'GET', $GC . '/objects?type=address&location=' . urlencode( 'shared,any' ) ) ), 403, 'limited: location list refused' );
eq( status( $dave->call( 'GET', $GC . '/objects?type=address&location=nosuchlocation' ) ), 403, 'limited: other location refused' );
eq( status( $dave->call( 'GET', $GC . '/download' ) ), 403, 'limited: no download of the whole configuration' );
eq( status( $dave->call( 'POST', $G . '/configs', null, array( 'c.xml', $xml ) ) ), 403, 'limited: no upload' );
eq( status( $dave->call( 'DELETE', $GC ) ), 403, 'limited: no delete of a version' );
eq( status( $dave->call( 'POST', $GC . '/change', array( 'type' => 'address', 'location' => 'shared', 'filter' => '(name eq shared-host1)', 'actions' => 'move:shared' ) ) ), 403, 'limited: action that can act outside the scope refused' );
eq( status( $dave->call( 'POST', $GC . '/change', array( 'type' => 'service', 'location' => 'shared', 'actions' => 'description-append:x' ) ) ), 403, 'limited: change of another type refused' );
$r = $dave->call( 'POST', $GC . '/change', array( 'type' => 'address', 'location' => 'shared', 'filter' => '(name eq shared-host1)', 'actions' => 'description-append:-grant' ) );
eq( array( status( $r ), $r[1]['processed'] ?? null ), array( 200, 1 ), 'limited: change of a granted type in the scope' );
eq( status( $alice->call( 'PUT', $G . '/members', array( 'user' => 'dave', 'role' => 'read' ) ) ), 200, 'grant: back to read without limits' );
eq( status( $dave->call( 'GET', $GC . '/objects?type=service&location=any' ) ), 200, 'unlimited again: every type, location any' );
eq( status( $dave->call( 'GET', $GC . '/download' ) ), 200, 'unlimited again: download' );

// ---- 12b. API tokens (scripts): Authorization: Bearer, no cookie, no CSRF token
eq( status( $dave->call( 'POST', $G . '/tokens', array( 'label' => 'x', 'role' => 'write', 'days' => 1 ) ) ), 403, 'token: a read member gets no write token' );
eq( status( $dave->call( 'POST', $G . '/tokens', array( 'label' => 'x', 'role' => 'read', 'days' => 0 ) ) ), 400, 'token: days checked' );
$r = $dave->call( 'POST', $G . '/tokens', array( 'label' => 'dave script', 'role' => 'read', 'days' => 1 ) );
eq( array( status( $r ), (bool)preg_match( '/^pvt_[0-9a-f]{16}_[0-9a-f]{64}$/', $r[1]['token'] ?? '' ) ), array( 201, TRUE ), 'token: created' );
$daveTid = $r[1]["tid"];
$ct = new Client(); $ct->bearer = $r[1]['token'];
$r = $alice->call( 'POST', $G . '/tokens', array( 'label' => 'alice script', 'role' => 'write', 'days' => 1 ) );
$at = new Client(); $at->bearer = $r[1]['token'];
$aliceTid = $r[1]['tid'];
$db = new PDO( 'sqlite:' . $data . '/viewer.sqlite' );
eq( strpos( json_encode( $db->query( 'SELECT * FROM tokens' )->fetchAll( PDO::FETCH_ASSOC ) ), substr( $at->bearer, 21 ) ), FALSE, 'token: the secret is not stored' );
eq( strpos( json_encode( $alice->call( 'GET', $G . '/tokens' )[1] ), 'pvt_' ), FALSE, 'token: the list never shows a secret' );
eq( count( $alice->call( 'GET', $G . '/tokens' )[1]['tokens'] ), 2, 'token: the owner sees all tokens of the project' );
eq( count( $dave->call( 'GET', $G . '/tokens' )[1]['tokens'] ), 1, 'token: a member sees only its own' );
eq( status( $ct->call( 'GET', $GC . '/objects?type=address&location=shared' ) ), 200, 'token: read without cookie' );
eq( status( $ct->call( 'POST', $GC . '/change', array( 'type' => 'address', 'location' => 'shared', 'actions' => 'description-append:x' ) ) ), 403, 'token (read): no change' );
$r = $at->call( 'POST', $GC . '/change', array( 'type' => 'address', 'location' => 'shared', 'filter' => '(name eq shared-host1)', 'actions' => 'description-append:-token' ) );
eq( array( status( $r ), $r[1]['processed'] ?? null ), array( 200, 1 ), 'token (write): change without CSRF token' );
eq( status( $at->call( 'PUT', $G . '/members', array( 'user' => 'bob', 'role' => 'read' ) ) ), 403, 'token of the owner: no member management' );
eq( status( $at->call( 'DELETE', $G ) ), 403, 'token of the owner: no project delete' );
eq( status( $at->call( 'POST', $G . '/tokens', array( 'label' => 'y', 'role' => 'read', 'days' => 1 ) ) ), 403, 'token: can not create tokens' );
eq( status( $at->call( 'POST', 'projects', array( 'name' => 'by token' ) ) ), 403, 'token: can not create projects' );
eq( status( $at->call( 'GET', 'users' ) ), 404, 'token of an admin: no admin routes' );
eq( status( $at->call( 'GET', $C . '/objects?type=address' ) ), 404, 'token: other project of the same user is not reachable' );
eq( count( $at->call( 'GET', 'projects' )[1]['projects'] ?? array() ), 1, 'token: project list shows only its project' );
$bad = new Client(); $bad->bearer = substr( $at->bearer, 0, -1 ) . ( substr( $at->bearer, -1 ) === '0' ? '1' : '0' );
eq( status( $bad->call( 'GET', $GC . '/objects?type=address' ) ), 401, 'token: wrong secret' );
$db->exec( 'UPDATE tokens SET expires = ' . ( time() - 10 ) . " WHERE tid = '" . $aliceTid . "'" );
eq( status( $at->call( 'GET', $GC . '/objects?type=address' ) ), 401, 'token: expired' );
eq( status( $alice->call( 'PUT', $G . '/members', array( 'user' => 'dave', 'role' => 'read', 'types' => array( 'tag' ) ) ) ), 200, 'grant changed while a token exists' );
eq( status( $ct->call( 'GET', $GC . '/objects?type=address&location=shared' ) ), 403, 'token: follows the grant of its user (type removed)' );
eq( status( $ct->call( 'GET', $GC . '/objects?type=tag&location=shared' ) ), 200, 'token: granted type' );
eq( status( $bob->call( 'DELETE', $G . '/tokens/' . $daveTid ) ), 404, 'token: a stranger can not delete it' );
eq( status( $alice->call( 'DELETE', $G . '/members/dave' ) ), 200, 'member removed' );
eq( status( $ct->call( 'GET', $GC . '/objects?type=tag&location=shared' ) ), 401, 'token: gone with the membership' );
eq( status( $alice->call( 'DELETE', $G . '/tokens/' . $aliceTid ) ), 200, 'token: deleted by its user' );
eq( status( $alice->call( 'DELETE', $G ) ), 200, 'grants project deleted' );

// ---- 12p. plug-ins: run types, file kinds
$m = $alice->call( 'GET', 'meta' )[1]['plugins'] ?? array();
eq( array_keys( $m['runs'] ?? array() ), array( 'ap-plan', 'ap-apply', 'badargs-in', 'badargs-out', 'example-export', 'example-tag-rules', 'img-show', 'mig-import', 'pg-cmp', 'pg-next', 'pg-badres', 'pg-badrun', 'pg-dry', 'pg-send', 'pg-fin', 'pg-pf', 'pg-pfnone', 'pg-stw', 'pg-str', 'pg-pfbad', 'sec-use' ), 'plug-ins: run types in meta' );
eq( array( $m['kinds'] ?? null, $m['runs']['example-tag-rules']['fields'][0]['kind'] ?? null, $m['runs']['example-tag-rules']['result'] ?? null ),
    array( array( 'example-taglist' => 'tag list (JSON)', 'mig-source' => 'source' ), 'file:example-taglist', TRUE ), 'plug-ins: file kind and fields in meta' );
eq( array( $m['rawKinds'] ?? null, $m['runs']['mig-import']['input'] ?? null, $m['runs']['mig-import']['fields'][0]['options'] ?? null ), array( array( 'mig-source' ), 'none', array( 'ciscoswitch' => 'Cisco switch', 'ciscoisr' => 'Cisco router' ) ), 'plug-ins: raw kind, run without a version, options in meta' );
eq( array( array_keys( $m['errors'] ?? array() ), strpos( $m['errors']['wrongapi'] ?? '', '"api"' ) !== FALSE ), array( array( 'badappr', 'badenv', 'badenv2', 'badexp', 'badimg', 'badpage', 'badtable', 'othername', 'wrongapi' ), TRUE ), 'plug-ins: refused ones are named to the admin with the reason (also: env of the viewer, path with ..)' );
eq( array_key_exists( 'errors', $bob->call( 'GET', 'meta' )[1]['plugins'] ?? array( 'errors' => 1 ) ), FALSE, 'plug-ins: no reasons for other users' );
$r = $alice->call( 'POST', 'projects', array( 'name' => 'Plug-ins' ) );
$PL = 'projects/' . $r[1]['pid'];
$r = $alice->call( 'POST', $PL . '/configs', null, array( 'p.xml', $xml ) );
$PLC = $PL . '/configs/' . $r[1]['cid'];
$r = $up( $alice, $PL, 'example-taglist', '["bad tag!"]' );
eq( array( status( $r ), $r[1]['error'] ?? null ), array( 400, 'tag list: tag names with letters, digits and . _ - only' ), 'plug-ins: file kind - the check of the plug-in refuses a file' );
eq( status( $up( $alice, $PL, 'nosuch-kind', '[]' ) ), 400, 'plug-ins: unknown file kind' );
$r = $up( $alice, $PL, 'example-taglist', '["plugin-tag-1","plugin-tag-2"]' );
eq( status( $r ), 201, 'plug-ins: file of a plug-in kind uploaded' );
$tagFid = $r[1]['fid'];
$plBp = $up( $alice, $PL, 'bp', '{}' )[1]['fid'];
$r = $alice->call( 'POST', $PLC . '/example-export/runs', array( 'location' => 'shared', 'actions' => 'actions=delete', 'in' => '/etc/passwd' ) );
eq( array( status( $r ), $r[1]['args'] ?? null ), array( 202, array( 'location=shared', 'actions=exportToExcel:addresses.html' ) ), 'plug-ins: run queued with the arguments of the plug-in only' );
$r = waitRun( $alice, $PL . '/runs/' . $r[1]['jid'] );
eq( array( $r[1]['state'] ?? null, in_array( 'addresses.html', array_column( $r[1]['files'] ?? array(), 'name' ), TRUE ) ), array( 'done', TRUE ), 'plug-ins: run done, result file' );
eq( status( $alice->call( 'POST', $PL . '/runs/' . $r[1]['jid'] . '/save' ) ), 409, 'plug-ins: a run type without a result configuration can not become a version' );
eq( status( $alice->call( 'POST', $PLC . '/example-export/runs', array( 'location' => 'a;b' ) ) ), 400, 'plug-ins: field checked' );
// a run with another pan-os-php image: chosen by name from the list of the installation, never an image reference
eq( $m['runs']['img-show']['exports'] ?? null, array(
    'spg' => array( 'title' => 'Profile groups', 'query' => array( 'action' => 'exportToExcel', 'location' => 'any', 'type' => 'securityprofilegroup', 'args' => array( 'additionalFields' => array( 'TotalUse' ) ) ) ),
    'defaults' => array( 'title' => 'rule', 'query' => array( 'action' => 'exportToExcel', 'location' => 'any', 'type' => 'rule', 'ruletype' => 'defaultsecurity', 'args' => array() ) ) ),
    'raw data of a run type: the declared exports in meta, as the export of a version takes them' );
eq( array( $m['images'] ?? null, $m['runs']['img-show']['fields'][0]['kind'] ?? null ), array( array( 'beta', 'main' ), 'image' ), 'another image: the names of the installation and the field in meta (no image reference)' );
foreach( array( array( 'alpha', 'a name that is not in the list' ), array( 'example.test/pan-os-php:beta', 'an image reference' ), array( array( 'beta' ), 'a list' ) ) as $bad )
    eq( status( $alice->call( 'POST', $PLC . '/img-show/runs', array( 'release' => $bad[0] ) ) ), 400, 'another image: ' . $bad[1] . ' is refused' );
// the built-in run types stats and playbook take a name too; other run types ignore it
eq( array( status( $alice->call( 'POST', $PLC . '/stats/runs', array( 'image' => 'alpha' ) ) ), status( $alice->call( 'POST', $PLC . '/stats/runs', array( 'image' => 'example.test/pan-os-php:beta' ) ) ) ),
    array( 400, 400 ), 'another image, built-in stats run: a name that is not in the list / an image reference is refused' );
$r = $alice->call( 'POST', $PLC . '/stats/runs', array( 'image' => 'beta' ) );
eq( array( status( $r ), $r[1]['image'] ?? null ), array( 202, 'beta' ), 'another image, built-in stats run: queued with the name' );
eq( waitRun( $alice, $PL . '/runs/' . $r[1]['jid'] )[1]['state'] ?? null, 'failed', 'another image, built-in stats run without containers: fails (not run with the pan-os-php of the viewer)' );
$r = $alice->call( 'POST', $PLC . '/img-show/runs', array() );
eq( array( status( $r ), array_key_exists( 'image', $r[1] ) ? $r[1]['image'] : 'missing', $r[1]['args'][1] ?? null ), array( 202, null, 'actions=exportToExcel:addresses-viewer.html' ), 'another image: not chosen - the image of the viewer' );
$htmlRun = $PL . '/runs/' . $r[1]['jid'];
eq( waitRun( $alice, $htmlRun )[1]['state'] ?? null, 'done', 'another image: the run without a name runs as every run' );
// an HTML result file shown in the page: …/view/<file> - text/html under a sandbox (no cookies, no API, no network)
$v = $alice->call( 'GET', $htmlRun . '/view/addresses-viewer.html' );
$hv = implode( "\n", $alice->headers );
eq( array( status( $v ), strpos( (string)$v[1], '<html' ) !== FALSE || strpos( (string)$v[1], '<table' ) !== FALSE, (bool)preg_match( '#^Content-Type: text/html#mi', $hv ),
        (bool)preg_match( "#^Content-Security-Policy: sandbox allow-scripts; default-src 'none';.*connect-src 'none'.*frame-ancestors 'self'#mi", $hv ),
        (bool)preg_match( '#^X-Frame-Options: SAMEORIGIN#mi', $hv ), (bool)preg_match( '#^Content-Disposition: inline#mi', $hv ) ),
    array( 200, TRUE, TRUE, TRUE, TRUE, TRUE ), 'HTML result file shown: text/html, sandbox (scripts only, no network), framed by the viewer only, inline' );
eq( array( status( $alice->call( 'GET', $htmlRun . '/view/run.log' ) ), status( $alice->call( 'GET', $htmlRun . '/view/nothere.html' ) ), status( $alice->call( 'GET', $htmlRun . '/view/..%2Frun.log' ) ),
        status( $bob->call( 'GET', $htmlRun . '/view/addresses-viewer.html' ) ) ), array( 404, 404, 404, 404 ),
    'view: only HTML files of the run (not run.log), no file that is not in the run, no access' );
$r = $alice->call( 'POST', $PLC . '/img-show/runs', array( 'release' => 'beta' ) );
eq( array( status( $r ), $r[1]['image'] ?? null, $r[1]['args'][1] ?? null ), array( 202, 'beta', 'actions=exportToExcel:addresses-beta.html' ), 'another image: queued with the name; the plug-in knows the name (ViewerPluginRun::image)' );
$r = waitRun( $alice, $PL . '/runs/' . $r[1]['jid'] );
eq( array( $r[1]['state'] ?? null, strpos( (string)( $r[1]['error'] ?? '' ), 'one container per run' ) !== FALSE ), array( 'failed', TRUE ),
    'another image without containers: the run fails and says why (it does not run with the pan-os-php of the viewer)' );
eq( status( $alice->call( 'POST', $PLC . '/example-tag-rules/runs', array() ) ), 400, 'plug-ins: needed field missing' );
eq( status( $alice->call( 'POST', $PLC . '/example-tag-rules/runs', array( 'tags' => $plBp ) ) ), 400, 'plug-ins: a file of another kind is refused' );
eq( status( $alice->call( 'POST', $PLC . '/example-tag-rules/runs', array( 'tags' => $bpFid ) ) ), 400, 'plug-ins: a file of another project is refused' );
$r = $alice->call( 'POST', $PLC . '/example-tag-rules/runs', array( 'tags' => $tagFid, 'bp' => $plBp ) );
eq( array( status( $r ), $r[1]['args'] ?? null ), array( 202, array( 'location=any', 'actions=tag-Add-Force:plugin-tag-1/tag-Add-Force:plugin-tag-2', 'out=%JOB%/out.xml' ) ), 'plug-ins: changing run queued; bp ignored for a run type that takes none' );
$tagRun = $PL . '/runs/' . $r[1]['jid'];
eq( waitRun( $alice, $tagRun )[1]['state'] ?? null, 'done', 'plug-ins: changing run done' );
$r = $alice->call( 'POST', $tagRun . '/save' );
eq( status( $r ), 201, 'plug-ins: result configuration taken as a new version' );
$r = $alice->call( 'GET', $PL . '/configs/' . ( $r[1]['cid'] ?? 'x' ) . '/objects?type=tag&filter=' . rawurlencode( '(name eq plugin-tag-2)' ) );
eq( array( status( $r ), $r[1]['total'] ?? null ), array( 200, 1 ), 'plug-ins: the new version holds the change of the run' );
eq( status( $alice->call( 'POST', $PLC . '/badargs-in/runs', array() ) ), 500, 'plug-ins: a plug-in can not set in=' );
eq( status( $alice->call( 'POST', $PLC . '/badargs-out/runs', array() ) ), 500, 'plug-ins: a plug-in can not write outside the folder of the run' );
eq( status( $alice->call( 'POST', $PLC . '/wrongapi-x/runs', array() ) ), 404, 'plug-ins: no run type of a refused plug-in' );
eq( status( $alice->call( 'PUT', $PL . '/members', array( 'user' => 'bob', 'role' => 'write', 'scope' => array( 'shared' ) ) ) ), 200, 'plug-ins: bob limited' );
eq( status( $bob->call( 'POST', $PLC . '/example-export/runs', array() ) ), 403, 'plug-ins: no run for a limited member' );
// sensitive (interface 2): a file for a field 'secret' only for its run - never a project file, never downloadable,
// removed when the run ends; sensitive results (.sensitive/ of the run): downloadable once by write members
$r = $alice->call( 'POST', 'projects', array( 'name' => 'Sensitive' ) );
$SE = 'projects/' . $r[1]['pid'];
$sePid = $r[1]['pid'];
$r = $alice->call( 'POST', $SE . '/configs', null, array( 'p.xml', $xml ) );
$SEC = $SE . '/configs/' . $r[1]['cid'];
$alice->call( 'PUT', $SE . '/members', array( 'user' => 'bob', 'role' => 'write' ) );
$alice->call( 'PUT', $SE . '/members', array( 'user' => 'carol', 'role' => 'read' ) );
$pskCsv = "tunnel,psk\nrn-1,synthetic-secret-psk\n";
$seNoFile = status( $alice->call( 'POST', $SE . '/secret-uploads', array() ) );
$seCarol = status( $carol->call( 'POST', $SE . '/secret-uploads', null, array( 'psk.csv', $pskCsv, 'file' ) ) );
$up1 = $alice->call( 'POST', $SE . '/secret-uploads', null, array( 'psk.csv', $pskCsv, 'file' ) );
$tok = $up1[1]['token'] ?? '';
$seBob = status( $bob->call( 'POST', $SEC . '/sec-use/runs', array( 'psk' => $tok ) ) );
$seBad = status( $alice->call( 'POST', $SEC . '/sec-use/runs', array( 'psk' => str_repeat( 'a', 32 ) ) ) );
$seMissing = status( $alice->call( 'POST', $SEC . '/sec-use/runs', array() ) );
$seRun = $alice->call( 'POST', $SEC . '/sec-use/runs', array( 'psk' => $tok ) );
$seAgain = status( $alice->call( 'POST', $SEC . '/sec-use/runs', array( 'psk' => $tok ) ) );
$seDone = waitRun( $alice, $SE . '/runs/' . ( $seRun[1]['jid'] ?? 'x' ) );
$seJobDir = $data . '/projects/' . $sePid . '/jobs/' . ( $seRun[1]['jid'] ?? 'x' );
$seFileGet = status( $alice->call( 'GET', $SE . '/runs/' . ( $seRun[1]['jid'] ?? 'x' ) . '/files/.secret/psk' ) );
$seProjectFiles = count( $alice->call( 'GET', $SE . '/files' )[1]['files'] ?? array( 1 ) );
// an upload no run takes in time
$up2 = $alice->call( 'POST', $SE . '/secret-uploads', null, array( 'psk.csv', $pskCsv, 'file' ) );
$metaF = $data . '/projects/' . $sePid . '/.secret-uploads/' . ( $up2[1]['token'] ?? 'x' ) . '.json';
file_put_contents( $metaF, json_encode( array( 'user' => json_decode( (string)file_get_contents( $metaF ), TRUE )['user'] ?? 0, 'created' => time() - 7200 ) ) );
$seExpired = status( $alice->call( 'POST', $SEC . '/sec-use/runs', array( 'psk' => $up2[1]['token'] ?? '' ) ) );
// a sensitive result, as a plug-in run writes it
@mkdir( $seJobDir . '/.sensitive', 0700, TRUE );
file_put_contents( $seJobDir . '/.sensitive/psk-for-customer.csv', $pskCsv );
file_put_contents( $seJobDir . '/.sensitive/old.csv', 'x' );
touch( $seJobDir . '/.sensitive/old.csv', time() - 8 * 86400 );
$seRunView = $alice->call( 'GET', $SE . '/runs/' . ( $seRun[1]['jid'] ?? 'x' ) );
$seCarolView = $carol->call( 'GET', $SE . '/runs/' . ( $seRun[1]['jid'] ?? 'x' ) );
$seCarolTake = status( $carol->call( 'GET', $SE . '/runs/' . ( $seRun[1]['jid'] ?? 'x' ) . '/sensitive/psk-for-customer.csv' ) );
$seTake = $alice->call( 'GET', $SE . '/runs/' . ( $seRun[1]['jid'] ?? 'x' ) . '/sensitive/psk-for-customer.csv' );
$seTake2 = status( $alice->call( 'GET', $SE . '/runs/' . ( $seRun[1]['jid'] ?? 'x' ) . '/sensitive/psk-for-customer.csv' ) );
$seAudit = json_encode( $alice->call( 'GET', $SE . '/audit' )[1] ?? array() );
$alice->call( 'DELETE', $SE . '/members/bob' );
$alice->call( 'DELETE', $SE . '/members/carol' );
eq( array( $seNoFile, $seCarol, status( $up1 ), strlen( $tok ), $seBob, $seBad, $seMissing, status( $seRun ), $seRun[1]['args'][1] ?? null, $seAgain ),
    array( 400, 403, 201, 32, 400, 400, 400, 202, 'x-psk=%JOB%/.secret/psk', 400 ),
    'sensitive upload: write members only, a token for one run of the same user; the run gets the file in its hidden folder' );
eq( array( in_array( $seDone[1]['state'] ?? '', array( 'done', 'failed' ), TRUE ), is_dir( $seJobDir . '/.secret' ), in_array( '.secret/psk', array_column( $seDone[1]['files'] ?? array(), 'name' ), TRUE ),
        $seFileGet, $seProjectFiles, $seExpired, strpos( $seAudit, 'synthetic-secret-psk' ) ),
    array( TRUE, FALSE, FALSE, 404, 0, 400, FALSE ),
    'sensitive upload: removed when the run ends, never a result / project file; an upload expires after an hour; not in the audit log' );
eq( array( array_column( $seRunView[1]['sensitive'] ?? array(), 'name' ), is_file( $seJobDir . '/.sensitive/old.csv' ), $seCarolView[1]['sensitive'] ?? null, $seCarolTake,
        status( $seTake ), ( $seTake[1] ?? null ) === $pskCsv || ( $seTake[2] ?? null ) === $pskCsv || strpos( json_encode( $seTake ), 'synthetic-secret-psk' ) !== FALSE,
        $seTake2, is_file( $seJobDir . '/.sensitive/psk-for-customer.csv' ), strpos( $seAudit, 'sensitive\\/psk-for-customer.csv' ) !== FALSE,
        in_array( 'psk-for-customer.csv', array_column( $seRunView[1]['files'] ?? array(), 'name' ), TRUE ) ),
    array( array( 'psk-for-customer.csv' ), FALSE, array(), 403, 200, TRUE, 404, FALSE, TRUE, FALSE ),
    'sensitive result: listed for write members only, expired ones removed, downloaded once (then gone), the download in the audit log' );
// PSK list (run psk-list, type=scm-ngfw-psk-list): the IKE gateways of a version - the PSK list with the clear text
// is a sensitive result (download once), the SHA-1 list a result file; never a secret in run.log; with an SCM key the
// firewalls managed by SCM as well (network - not in this test); neither version nor key: refused
require_once $here . '/../lib/helper-classes/PanosCrypto.php';
$pskCrypto = new PanosCrypto();
$pskXml = '<config version="11.1.0" urldb="paloaltonetworks"><mgt-config><users/></mgt-config><shared/><devices><entry name="localhost.localdomain"><network><ike><gateway>'
    . '<entry name="gw-branch"><peer-address><ip>203.0.113.10</ip></peer-address><local-address><interface>ethernet1/1</interface></local-address>'
    . '<authentication><pre-shared-key><key>' . $pskCrypto->encrypt( 'synthetic-viewer-psk' ) . '</key></pre-shared-key></authentication></entry>'
    . '<entry name="gw-other"><peer-address><dynamic/></peer-address><authentication><pre-shared-key><key>' . $pskCrypto->encrypt( 'synthetic-other-psk', 'abcdefghijklmnop' ) . '</key></pre-shared-key></authentication></entry>'
    . '</gateway></ike></network><vsys><entry name="vsys1"/></vsys></entry></devices></config>';
$r = $alice->call( 'POST', 'projects', array( 'name' => 'PSK list' ) );
$PK = 'projects/' . $r[1]['pid'];
$pkPid = $r[1]['pid'];
$r = $alice->call( 'POST', $PK . '/configs', null, array( 'fw.xml', $pskXml ) );
$PKC = $PK . '/configs/' . ( $r[1]['cid'] ?? 'x' );
$alice->call( 'PUT', $PK . '/members', array( 'user' => 'carol', 'role' => 'read' ) );
$pkNothing = status( $alice->call( 'POST', $PK . '/psk-list/runs', array() ) );
$pkCarol = status( $carol->call( 'POST', $PKC . '/psk-list/runs', array() ) );
$pkBadKey = status( $alice->call( 'POST', $PKC . '/psk-list/runs', array( 'kid' => str_repeat( 'a', 32 ) ) ) );
$pkRun = $alice->call( 'POST', $PKC . '/psk-list/runs', array() );
$pkDone = waitRun( $alice, $PK . '/runs/' . ( $pkRun[1]['jid'] ?? 'x' ) );
$pkJobDir = $data . '/projects/' . $pkPid . '/jobs/' . ( $pkRun[1]['jid'] ?? 'x' );
$pkLog = is_file( $pkJobDir . '/run.log' ) ? (string)file_get_contents( $pkJobDir . '/run.log' ) : '';
$pkSha1 = is_file( $pkJobDir . '/psk-sha1-version.csv' ) ? (string)file_get_contents( $pkJobDir . '/psk-sha1-version.csv' ) : '';
$pkCarolView = $carol->call( 'GET', $PK . '/runs/' . ( $pkRun[1]['jid'] ?? 'x' ) );
$pkPerm = decoct( @fileperms( $pkJobDir . '/.sensitive/psk-list-version.csv' ) & 0777 );
$pkTake = $alice->call( 'GET', $PK . '/runs/' . ( $pkRun[1]['jid'] ?? 'x' ) . '/sensitive/psk-list-version.csv' );
$pkTake2 = status( $alice->call( 'GET', $PK . '/runs/' . ( $pkRun[1]['jid'] ?? 'x' ) . '/sensitive/psk-list-version.csv' ) );
$alice->call( 'DELETE', $PK . '/members/carol' );
// network objects in the object window: all values (model) and their change actions (IKE gateway); a value the
// action refuses comes back as an error; the delete of a crypto profile is not offered
$nm = $alice->call( 'GET', 'meta' )[1]['types'] ?? array();
$nwBefore = $alice->call( 'GET', $PKC . '/object?' . http_build_query( array( 'type' => 'ike-gateway', 'location' => 'shared', 'name' => 'gw-branch' ) ) );
$nwChange = $alice->call( 'POST', $PKC . '/change', array( 'type' => 'ike-gateway', 'location' => 'shared', 'filter' => '(name eq gw-branch)', 'actions' => 'peer-address-set:fqdn,vpn.example.net/version-set:ikev2-preferred' ) );
$nwAfter = $alice->call( 'GET', $PKC . '/object?' . http_build_query( array( 'type' => 'ike-gateway', 'location' => 'shared', 'name' => 'gw-branch' ) ) );
$nwBad = $alice->call( 'POST', $PKC . '/change', array( 'type' => 'ike-gateway', 'location' => 'shared', 'filter' => '(name eq gw-branch)', 'actions' => 'ike-crypto-profile-set:nope,ikev2' ) );
$alice->call( 'POST', $PKC . '/discard', array() );
eq( array( isset( $nm['ike-gateway']['actions']['peer-address-set'], $nm['ike-gateway']['actions']['version-set'], $nm['ipsec-tunnel']['actions']['proxy-id-add'], $nm['ike-profile']['actions']['lifetime-set'] ),
        isset( $nm['ike-profile']['actions']['delete'] ), $nwBefore[1]['model']['peer_address']['ip'] ?? null, $nwBefore[1]['model']['local_address']['interface'] ?? null,
        status( $nwChange ), $nwAfter[1]['model']['peer_address'] ?? null, $nwAfter[1]['model']['protocol']['version'] ?? null,
        status( $nwBad ) >= 400, strpos( json_encode( $nwBad[1] ?? '' ), 'not found' ) !== FALSE ),
    array( TRUE, FALSE, '203.0.113.10', 'ethernet1/1', 200, array( 'fqdn' => 'vpn.example.net' ), 'ikev2-preferred', TRUE, TRUE ),
    'network objects: the window gets every value (model), the change actions are offered and applied, a refused value comes back as error' );
eq( array( $pkNothing, $pkCarol, $pkBadKey, status( $pkRun ), $pkDone[1]['state'] ?? null ),
    array( 400, 403, 400, 202, 'done' ), 'PSK list: a version and / or an SCM key of the user; write members only; the run of a version is done' );
eq( array( array_column( $pkDone[1]['sensitive'] ?? array(), 'name' ), in_array( 'psk-sha1-version.csv', array_column( $pkDone[1]['files'] ?? array(), 'name' ), TRUE ),
        in_array( '.sensitive/psk-list-version.csv', array_column( $pkDone[1]['files'] ?? array(), 'name' ), TRUE ), $pkCarolView[1]['sensitive'] ?? null,
        $pkPerm ),
    array( array( 'psk-list-version.csv' ), TRUE, FALSE, array(), '600' ), 'PSK list: the clear text list a sensitive result (chmod 600, not a result file, not for read members), the SHA-1 list a result file' );
eq( array( strpos( $pkLog, 'synthetic-' ), strpos( $pkSha1, 'synthetic-' ) || strpos( $pkSha1, '-AQ==' ), strpos( $pkLog, 'gw-branch' ) !== FALSE, strpos( $pkLog, 'NOT decryptable' ) !== FALSE,
        status( $pkTake ), strpos( json_encode( $pkTake ), 'synthetic-viewer-psk' ) !== FALSE, strpos( json_encode( $pkTake ), 'synthetic-other-psk' ), $pkTake2 ),
    array( FALSE, FALSE, TRUE, TRUE, 200, TRUE, FALSE, 404 ),
    'PSK list: run.log / SHA-1 list without a secret; the download holds the clear text that could be decrypted, once' );
// approvals (interface 2): the areas of the newest plan (result of the run ap-plan), bound to that run and its content;
// ap-apply only with every area approved, it gets a copy of exactly that plan; four eyes (owner): not by the planner
$r = $alice->call( 'POST', 'projects', array( 'name' => 'Approvals' ) );
$AP = 'projects/' . $r[1]['pid'];
$apPid = $r[1]['pid'];
$r = $alice->call( 'POST', $AP . '/configs', null, array( 'p.xml', $xml ) );
$APC = $AP . '/configs/' . $r[1]['cid'];
$alice->call( 'PUT', $AP . '/members', array( 'user' => 'bob', 'role' => 'write' ) );
$alice->call( 'PUT', $AP . '/members', array( 'user' => 'carol', 'role' => 'read' ) );
$APG = $AP . '/pages/ap-review';
$apBlock = function( $c ) use ( $APG ) { return $c->call( 'GET', $APG )[1]['blocks'][0] ?? array(); };
$a0 = $apBlock( $alice );
$apNoPlan = status( $alice->call( 'POST', $APC . '/ap-apply/runs', array() ) );
// the plan run (done, by alice) with its plan.json - as the job runner leaves it
$db = new PDO( 'sqlite:' . $data . '/viewer.sqlite' );
$apProjectId = (int)$db->query( "SELECT id FROM projects WHERE pid = '" . $apPid . "'" )->fetchColumn();
$aliceId = (int)$db->query( "SELECT id FROM users WHERE name = 'alice'" )->fetchColumn();
$planJid = bin2hex( random_bytes( 16 ) );
$db->prepare( "INSERT INTO jobs (jid, project_id, config_id, user_id, type, args, state, created, started, finished) VALUES (?,?,?,?,?,?,?,?,?,?)" )
    ->execute( array( $planJid, $apProjectId, 0, $aliceId, 'ap-plan', '[]', 'done', time(), time(), time() ) );
$planDir = $data . '/projects/' . $apPid . '/jobs/' . $planJid;
mkdir( $planDir, 0700, TRUE );
$plan1 = json_encode( array( 'areas' => array( array( 'id' => 'infra', 'title' => 'Infrastructure', 'n' => 2 ), array( 'id' => 'rn', 'title' => 'Remote networks', 'n' => 5 ) ) ) );
file_put_contents( $planDir . '/plan.json', $plan1 );
$a1 = $apBlock( $alice );
$apHalf = $alice->call( 'PUT', $APG . '/blocks/plan', array( 'decisions' => array( 'infra' => array( 'decision' => 'approve', 'note' => 'ok' ) ) ) );
$apHalfRun = status( $alice->call( 'POST', $APC . '/ap-apply/runs', array() ) );
$apBad = $alice->call( 'PUT', $APG . '/blocks/plan', array( 'decisions' => array( 'mars' => array( 'decision' => 'approve' ), 'rn' => array( 'decision' => 'maybe' ) ) ) );
$apCarol = status( $carol->call( 'PUT', $APG . '/blocks/plan', array( 'decisions' => array( 'rn' => array( 'decision' => 'approve' ) ) ) ) );
$apFeBob = status( $bob->call( 'PUT', $AP . '/approvals', array( 'four_eyes' => TRUE ) ) );
$apFe = $alice->call( 'PUT', $AP . '/approvals', array( 'four_eyes' => TRUE ) );
$apSelf = $alice->call( 'PUT', $APG . '/blocks/plan', array( 'decisions' => array( 'rn' => array( 'decision' => 'approve' ) ) ) );
$apReject = $alice->call( 'PUT', $APG . '/blocks/plan', array( 'decisions' => array( 'rn' => array( 'decision' => 'reject', 'note' => 'check the tunnels' ) ) ) );
$apBob = $bob->call( 'PUT', $APG . '/blocks/plan', array( 'decisions' => array( 'rn' => array( 'decision' => 'approve' ) ) ) );
$a2 = $apBlock( $alice );
$apRun = $alice->call( 'POST', $APC . '/ap-apply/runs', array() );
$apArg = $apRun[1]['args'][1] ?? '';
$apCopy = preg_match( '#^shadow-bpjsonfile=%PROJECT%/(plugin-pages/ap-review/approved/[0-9a-f]{32}\.json)$#', $apArg, $mm ) ? (string)@file_get_contents( $data . '/projects/' . $apPid . '/' . $mm[1] ) : null;
$apDone = waitRun( $alice, $AP . '/runs/' . ( $apRun[1]['jid'] ?? 'x' ) );
// a new plan (other content): the decisions were for the old one
file_put_contents( $planDir . '/plan.json', json_encode( array( 'areas' => array( array( 'id' => 'infra', 'title' => 'Infrastructure', 'n' => 3 ) ) ) ) );
$a3 = $apBlock( $alice );
$apNewRun = status( $alice->call( 'POST', $APC . '/ap-apply/runs', array() ) );
$alice->call( 'DELETE', $AP . '/members/carol' );
eq( array( array_key_exists( 'plan', $a0 ) ? $a0['plan'] : 'x', $a0['complete'] ?? null, $a0['run_title'] ?? null, $apNoPlan,
        $a1['plan']['jid'] ?? null, $a1['plan']['by'] ?? null, array_column( $a1['areas'] ?? array(), 'id' ), array_column( $a1['areas'] ?? array(), 'decision' ), $a1['areas'][1]['count'] ?? null ),
    array( null, FALSE, 'Make the plan', 409, $planJid, 'alice', array( 'infra', 'rn' ), array( null, null ), 5 ),
    'plug-in approval: no plan - the run that needs it is refused; the areas of the newest plan (from the plug-in), open' );
eq( array( status( $apHalf ), $apHalf[1]['areas'][0]['decision'] ?? null, $apHalf[1]['areas'][0]['by'] ?? null, $apHalf[1]['complete'] ?? null, $apHalfRun,
        status( $apBad ), array_keys( (array)( $apBad[1]['fields'] ?? array() ) ), $apCarol, $apFeBob, $apFe[1]['four_eyes'] ?? null ),
    array( 200, 'approve', 'alice', FALSE, 409, 400, array( 'mars', 'rn' ), 403, 403, TRUE ),
    'plug-in approval: one area approved - still refused; unknown area / decision; read member; four eyes only by the owner' );
eq( array( status( $apSelf ), $apSelf[1]['fields']['rn'] ?? null, status( $apReject ), status( $apBob ), $a2['complete'] ?? null,
        array_column( $a2['areas'] ?? array(), 'by' ), $a2['areas'][1]['note'] ?? null ),
    array( 400, 'four eyes: approved by another person than the one who made the plan', 200, 200, TRUE, array( 'alice', 'bob' ), '' ),
    'plug-in approval: four eyes - the planner can reject, not approve; another member approves' );
eq( array( status( $apRun ), $apCopy === $plan1, strpos( (string)( $apDone[1]['error'] ?? '' ), 'does not exist any more' ) === FALSE,
        array_column( $a3['areas'] ?? array(), 'decision' ), $a3['complete'] ?? null, $apNewRun ),
    array( 202, TRUE, TRUE, array( null ), FALSE, 409 ),
    'plug-in approval: the run gets a copy of exactly the approved plan; a new plan starts without decisions and the run is refused again' );
// a raw file kind, a run without a version, the result into this and into another project
$sw = "hostname SW1\nip access-list extended ACL-IN\n permit tcp any host 10.1.1.10 eq 443\n deny ip any any\n";
eq( status( $up( $alice, $PL, 'mig-source', "hostname only\n" ) ), 400, 'plug-ins: raw file - the check of the plug-in refuses it' );
eq( status( $up( $alice, $PL, 'mig-source', $sw . str_repeat( "! filler\n", 300 ) ) ), 413, 'plug-ins: raw file - the size limit of the kind' );
$r = $up( $alice, $PL, 'mig-source', $sw );
eq( status( $r ), 201, 'plug-ins: raw file (not JSON) uploaded' );
$srcFid = $r[1]['fid'];
$r = $alice->call( 'GET', $PL . '/files/' . $srcFid . '/download' );
eq( array( status( $r ), $r[1] ), array( 200, $sw ), 'plug-ins: raw file comes back unchanged' );
eq( status( $bob->call( 'GET', $PL . '/files/' . $srcFid . '/download' ) ), 403, 'plug-ins: no raw file for a limited member' );
eq( status( $alice->call( 'POST', $PLC . '/mig-import/runs', array( 'vendor' => 'ciscoswitch', 'source' => $srcFid ) ) ), 404, 'plug-ins: a run without a version is not started on a version' );
eq( status( $alice->call( 'POST', $PL . '/example-export/runs', array() ) ), 404, 'plug-ins: a run that needs a version is not started without one' );
eq( status( $alice->call( 'POST', $PL . '/mig-import/runs', array( 'vendor' => 'paloalto', 'source' => $srcFid ) ) ), 400, 'plug-ins: select field - only its options' );
eq( status( $alice->call( 'POST', $PL . '/mig-import/runs', array( 'vendor' => 'ciscoswitch', 'source' => $srcFid, 'kinds' => array( 'address', 'x' ) ) ) ), 400, 'plug-ins: multi field - only its options' );
eq( status( $alice->call( 'POST', $PL . '/mig-import/runs', array( 'vendor' => 'ciscoswitch', 'source' => $tagFid ) ) ), 400, 'plug-ins: a JSON file is not a raw source' );
$r = $alice->call( 'POST', $PL . '/mig-import/runs', array( 'vendor' => 'ciscoswitch', 'source' => $srcFid, 'kinds' => array( 'address', 'rule' ) ) );
eq( array( status( $r ), array_key_exists( 'cid', (array)$r[1] ) ? $r[1]['cid'] : 'x', $r[1]['args'][0] ?? null, preg_match( '#^file=%FILES%/[0-9a-f]{32}\.dat$#', $r[1]['args'][1] ?? '' ), $r[1]['args'][4] ?? null ),
    array( 202, null, 'vendor=ciscoswitch', 1, '#kinds=address+rule' ), 'plug-ins: run without a version queued' );
$migRun = $PL . '/runs/' . ( $r[1]['jid'] ?? 'x' );
$r = waitRun( $alice, $migRun );
eq( array( $r[1]['state'] ?? null, in_array( 'out.xml', array_column( $r[1]['files'] ?? array(), 'name' ), TRUE ) ), array( 'done', TRUE ), 'plug-ins: run without a version done, result configuration written' );
$r = $alice->call( 'POST', $migRun . '/save' );
eq( array( status( $r ), $r[1]['pid'] ?? null, $r[1]['note'] ?? null ), array( 201, substr( $PL, 9 ), 'mig-import run ' . substr( $migRun, -32, 8 ) ), 'plug-ins: result as the version of this project' );
$r = $alice->call( 'GET', $PL . '/configs/' . ( $r[1]['cid'] ?? 'x' ) . '/objects?type=rule&location=any' );
eq( array( status( $r ), ( $r[1]['total'] ?? 0 ) >= 2 ), array( 200, TRUE ), 'plug-ins: the migrated version opens in the viewer and holds the rules' );
$r = $alice->call( 'POST', 'projects', array( 'name' => 'Optimise' ) );
$OPT = $r[1]['pid'];
$r = $alice->call( 'POST', $migRun . '/save', array( 'project' => $OPT ) );
eq( array( status( $r ), $r[1]['pid'] ?? null, $r[1]['note'] ?? null ), array( 201, $OPT, 'mig-import run ' . substr( $migRun, -32, 8 ) . ' of project "Plug-ins"' ), 'plug-ins: result as a version of another project, with where it comes from' );
eq( count( $alice->call( 'GET', 'projects/' . $OPT . '/configs' )[1]['configs'] ?? array() ), 1, 'plug-ins: the other project holds the version' );
eq( status( $alice->call( 'POST', $migRun . '/save', array( 'project' => substr( $P, 9 ) === $OPT ? 'x' : str_repeat( '0', 32 ) ) ) ), 404, 'plug-ins: no result into an unknown project' );
eq( status( $alice->call( 'DELETE', 'projects/' . $OPT ) ), 200, 'plug-ins: other project deleted' );
eq( status( $alice->call( 'DELETE', $PL ) ), 200, 'plug-ins: project deleted' );

// ---- 12l. licence and an encrypted plug-in package
$m = $alice->call( 'GET', 'meta' )[1]['plugins'] ?? array();
$pk = array_values( array_filter( $m['plugins'] ?? array(), function( $x ) { return $x['name'] === 'pack'; } ) )[0] ?? array();
eq( array( $pk['on'] ?? null, $pk['form'] ?? null, $pk['why'] ?? null, isset( $m['runs']['pack-import'] ) ), array( FALSE, 'package', 'not licensed: no licence installed', FALSE ),
    'licence: without a licence the package is locked, the admin sees why, no run type' );
eq( status( $bob->call( 'GET', 'license' ) ), 404, 'licence: not for users who are no admin' );
$r = $alice->call( 'GET', 'license' );
eq( array( status( $r ), array_key_exists( 'licence', (array)$r[1] ) ? $r[1]['licence'] : 'x' ), array( 200, null ), 'licence: none installed' );
$licText = testLicence( $licKeys, array( 'id' => 'L-VIEWER', 'customer' => 'Viewer test', 'features' => array( 'test-pack' ), 'keys' => array( $pkRel['kid'] => $pkRel['key'] ) ) );
$r = $alice->call( 'PUT', 'license', array( 'license' => str_replace( 'Viewer test', 'Viewer tesT', $licText ) ) );
eq( status( $r ), 200, 'licence: the text around the block is not part of the licence' );
$forged = testLicence( testLicenceKeys(), array( 'features' => array( 'test-pack' ) ) );
eq( array( status( $r = $alice->call( 'PUT', 'license', array( 'license' => $forged ) ) ), strpos( $r[1]['error'] ?? '', 'licence: signed with an unknown key' ) ), array( 400, 0 ), 'licence: a licence of an unknown key is refused' );
$r = $alice->call( 'PUT', 'license', array( 'license' => $licText ) );
eq( array( status( $r ), $r[1]['licence']['customer'] ?? null, $r[1]['licence']['state'] ?? null, array_key_exists( 'keys', $r[1]['licence'] ?? array( 'keys' => 1 ) ) ),
    array( 200, 'Viewer test', 'valid', FALSE ), 'licence: installed, shown without keys' );
$m = $alice->call( 'GET', 'meta' )[1]['plugins'] ?? array();
eq( array( isset( $m['runs']['pack-import'] ), $m['kinds']['pack-cfg'] ?? null ), array( TRUE, 'router configuration' ), 'licence: the package is loaded, its run type is offered' );
$r = $alice->call( 'POST', 'projects', array( 'name' => 'Licensed' ) );
$LP = 'projects/' . $r[1]['pid'];
$cfgFid = $up( $alice, $LP, 'pack-cfg', "hostname R1\nip access-list extended T1\n permit tcp host 10.1.1.1 host 10.2.0.9 eq 443\n deny ip any any\n" )[1]['fid'] ?? '';
$r = $alice->call( 'POST', $LP . '/pack-import/runs', array( 'source' => $cfgFid ) );
eq( status( $r ), 202, 'licence: run of the package queued' );
$lrun = $LP . '/runs/' . ( $r[1]['jid'] ?? 'x' );
$r = waitRun( $alice, $lrun );
eq( array( $r[1]['state'] ?? null, $r[1]['error'] ?? null ), array( 'done', null ), 'licence: run of the package done' );
$log = (string)( $alice->call( 'GET', $lrun . '/files/run.log' )[1] ?? '' );
eq( array( strpos( $log, 'migration plug-in: ppp://pack/parser' ) !== FALSE, strpos( $log, 'vendor parser: STUB/STUB.php [ppp://pack/parser]' ) !== FALSE ), array( TRUE, TRUE ),
    'licence: the run used the migration base and the parser from the package (decrypted in memory)' );
eq( preg_grep( '/BEGIN PAN-OS-PHP LICENSE|LICENSE-----/', array_column( $r[1]['files'] ?? array(), 'name' ) ), array(), 'licence: no licence among the result files' );
$au = json_encode( $alice->call( 'GET', 'audit?limit=50' )[1] ?? array() );
eq( array( strpos( $au, 'PUT' ) !== FALSE, strpos( $au, 'BEGIN PAN-OS-PHP' ) ), array( TRUE, FALSE ), 'licence: installing is in the audit log, the licence text is not' );
// a clock that is set back locks licensed plug-ins
file_put_contents( $data . '/license-clock', (string)( time() + 86400 * 400 ) );
$m = $alice->call( 'GET', 'meta' )[1]['plugins'] ?? array();
eq( array( isset( $m['runs']['pack-import'] ), $alice->call( 'GET', 'license' )[1]['clock'] ?? null ), array( FALSE, 'set back' ), 'licence: clock set back - package locked' );
unlink( $data . '/license-clock' );
eq( status( $alice->call( 'DELETE', 'license' ) ), 200, 'licence: removed' );
eq( isset( ( $alice->call( 'GET', 'meta' )[1]['plugins']['runs'] ?? array() )['pack-import'] ), FALSE, 'licence: removed - package locked again' );
eq( status( $alice->call( 'DELETE', $LP ) ), 200, 'licence: project deleted' );

// ---- 13. stopping the service stops its workers
$bob->login( 'bob', 'bob-secret-12' );
$r = $bob->call( 'POST', 'projects', array( 'name' => 'Bob project' ) );
$P = 'projects/' . $r[1]['pid'];
$r = $bob->call( 'POST', $P . '/configs', null, array( 'b.xml', $xml ) );
eq( status( $bob->call( 'GET', $P . '/configs/' . $r[1]['cid'] . '/objects?type=tag' ) ), 200, 'bob reads in his own project' );
$pids = array_map( function( $f ) { return (int)file_get_contents( $f ); }, glob( $data . '/projects/*/work/*.pid' ) );
eq( count( $pids ) === 1 && posix_kill( $pids[0], 0 ), TRUE, 'one worker is running' );
// a worker that dies (here: killed) - the service removes its files, the next request starts a new one; the web part
// never looks at process ids (web and service may be separate containers)
$pidFiles = glob( $data . '/projects/*/work/*.pid' );
posix_kill( $pids[0], SIGKILL );
for( $i = 0; $i < 50 && file_exists( $pidFiles[0] ); $i++ )
    usleep( 100000 );
eq( array( file_exists( $pidFiles[0] ), glob( $data . '/run/*.sock' ) ), array( FALSE, array() ), 'killed worker: the service removed its pid file and socket' );
eq( status( $bob->call( 'GET', $P . '/configs/' . $r[1]['cid'] . '/objects?type=tag' ) ), 200, 'killed worker: the next request loads the version again' );
for( $i = 0; $i < 50 && count( glob( $data . '/projects/*/work/*.pid' ) ) === 0; $i++ )
    usleep( 100000 );
$pids = array_map( function( $f ) { return (int)trim( (string)file_get_contents( $f ) ); }, glob( $data . '/projects/*/work/*.pid' ) );
eq( count( $pids ) === 1 && $pids[0] > 1 && posix_kill( $pids[0], 0 ), TRUE, 'a new worker is running' );
// a worker that does not end when it is closed: the web part asks the service to stop it (discard closes the worker)
if( count( $pids ) !== 1 || $pids[0] <= 1 )
{
    fwrite( STDERR, "no worker process id - stop\n" . json_encode( $pids ) . "\n" . implode( "\n", $failed ) . "\n" . json_encode( glob( $data . "/projects/*/work/*" ) ) . "\n" );
    proc_terminate( $service );
    exit( 1 );
}
posix_kill( $pids[0], SIGSTOP );
$t0 = microtime( TRUE );
$bob->call( 'POST', $P . '/configs/' . $r[1]['cid'] . '/discard' );
for( $i = 0; $i < 50 && posix_kill( $pids[0], 0 ); $i++ )
    usleep( 100000 );
eq( posix_kill( $pids[0], 0 ), FALSE, 'a worker that does not answer is stopped by the service' );
eq( status( $bob->call( 'GET', $P . '/configs/' . $r[1]['cid'] . '/objects?type=tag' ) ), 200, 'and the version can be loaded again' );
$pids = array_map( function( $f ) { return (int)file_get_contents( $f ); }, glob( $data . '/projects/*/work/*.pid' ) );
proc_terminate( $service );
for( $i = 0; $i < 50 && posix_kill( $pids[0], 0 ); $i++ )
    usleep( 100000 );
eq( posix_kill( $pids[0], 0 ), FALSE, 'the worker stops with the service' );
eq( status( $bob->call( 'GET', $P . '/configs/' . $r[1]['cid'] . '/objects?type=tag' ) ), 503, 'without the service a version can not be loaded (503)' );

print "\n" . $checks . " checks, " . count($failed) . " failed\n";
if( count($failed) )
{
    foreach( $failed as $m ) print " - " . $m . "\n";
    exit( 1 );
}
exit( 0 );
