<?php
/**
 * scm_pa_export.php area=config - query plan (SCMPrismaAccessExport::exportConfig, synthetic tenant, stand-in API):
 * the answer of a folder is its effective view - an inherited object is left out when a nearer scope has an object of
 * the same name (measured on a live tenant: objects of a snippet attached to All and of a folder in between were
 * missing in the answer of the deepest folder, all shadowed by objects of the same name)
 * - default config-mode=leaf: the deepest folders and every snippet are queried, every folder in between is checked by
 *   count ("total" with one entry per page) and queried directly if its count differs - complete
 * - config-mode=all on request: every container is queried directly - complete as well
 *
 *   php tests/test_scm_export_config_mode.php
 */
$repo = dirname( __DIR__ );
require_once $repo . '/lib/pan_php_framework.php';
require_once $repo . '/utils/lib/UTIL.php';
require_once $repo . '/utils/develop/sase/scm/lib/SCMPrismaAccessExport.php';
PH::$args = array(); PH::$argv = array();

/**
 * stand-in for PanSCMAPIConnector: All (snippet SN) > ngfw-shared > OBJ > RULES and ngfw-shared > OTHER.
 * Answer of a folder: own objects and the inherited ones, a name only once (the nearer scope wins).
 * Answer of a snippet: its own objects.
 */
class StandInSCMConnector
{
    public $url_api = 'https://api.example.test';
    public $parallelRequests = 0;
    public $queried = array();     // [url, limit]
    public $rateLimitedAnswers = 0;
    /** every folder answer also holds predefined entries: one of an owner outside the hierarchy, one without owner */
    public static $predefined = FALSE;
    /** a snippet HD attached to the leaf folder PA (below All) whose objects the answers of All and of the folders in
     *  between show as well, but not those of the other leaf folders (as predefined snippets on a live tenant) */
    public static $hidden = FALSE;
    /** further leaf folders SITE-1 … below ngfw-shared */
    public static $sites = 0;
    /** type not allowed in any folder (HTTP 400 "must be one of [...]"), allowed in snippets */
    public static $notAllowedType = null;
    /** type whose queries all answer HTTP 500 */
    public static $serverErrorType = null;
    /** only this number of them, then the type answers (null: all) */
    public static $serverErrorCount = null;
    /** the firewall 007000000000001 (folder of the type on-prem below ngfw-shared) exists and answers every type */
    public static $firewall = FALSE;
    /** the first services query answers once with HTTP 429 (retried by the connector) */
    public static $rateLimitOnce = FALSE;

    private function folders()
    {
        $f = self::FOLDERS;
        if( self::$hidden )
            $f[] = array( 'id' => 'pa', 'name' => 'PA', 'parent' => 'All', 'type' => 'container', 'snippets' => array( 'HD' ) );
        if( self::$firewall )
            $f[] = array( 'id' => 'fw1', 'name' => '007000000000001', 'parent' => 'ngfw-shared', 'type' => 'on-prem' );
        for( $i = 1; $i <= self::$sites; $i++ )
            $f[] = array( 'id' => 'site' . $i, 'name' => 'SITE-' . $i, 'parent' => 'ngfw-shared', 'type' => 'container' );
        return $f;
    }

    private function chain( $folder )
    {
        if( preg_match( '/^SITE-\d+$/', $folder ) && (int)substr( $folder, 5 ) <= self::$sites )
            return array( 'folder:' . $folder, 'folder:ngfw-shared', 'folder:All', 'snippet:SN' );
        if( self::$hidden && $folder === 'PA' )
            return array( 'folder:PA', 'snippet:HD', 'folder:All', 'snippet:SN' );
        if( self::$hidden && in_array( $folder, array( 'All', 'ngfw-shared', 'OBJ' ), TRUE ) )
            return array_merge( self::CHAIN[$folder], array( 'snippet:HD' ) );
        return self::CHAIN[$folder] ?? null;
    }

    const FOLDERS = array(
        array( 'id' => 'f1', 'name' => 'All', 'parent' => '', 'type' => 'container', 'snippets' => array( 'SN' ) ),
        array( 'id' => 'f2', 'name' => 'ngfw-shared', 'parent' => 'All', 'type' => 'container' ),
        array( 'id' => 'f3', 'name' => 'OBJ', 'parent' => 'ngfw-shared', 'type' => 'container' ),
        array( 'id' => 'f4', 'name' => 'RULES', 'parent' => 'OBJ', 'type' => 'container' ),
        array( 'id' => 'f5', 'name' => 'OTHER', 'parent' => 'ngfw-shared', 'type' => 'container' ),
    );
    const SNIPPETS = array( array( 'id' => 'n1', 'name' => 'SN' ) );
    const OWN = array(
        'folder:All' => array( array( 'id' => 's1', 'name' => 'svc-all' ) ),
        'snippet:SN' => array( array( 'id' => 's2', 'name' => 'svc-sn' ), array( 'id' => 's3', 'name' => 'svc-dup' ) ),
        'folder:OBJ' => array( array( 'id' => 's4', 'name' => 'svc-a' ), array( 'id' => 's5', 'name' => 'svc-b' ) ),
        'folder:RULES' => array( array( 'id' => 's6', 'name' => 'svc-r' ), array( 'id' => 's7', 'name' => 'svc-dup' ),
            array( 'id' => 's8', 'name' => 'svc-b' ) ),
        'folder:OTHER' => array( array( 'id' => 's9', 'name' => 'svc-o' ) ),
    );
    /** nearest scope first */
    const CHAIN = array( 'All' => array( 'folder:All', 'snippet:SN' ), 'ngfw-shared' => array( 'folder:ngfw-shared', 'folder:All', 'snippet:SN' ),
        'OBJ' => array( 'folder:OBJ', 'folder:ngfw-shared', 'folder:All', 'snippet:SN' ),
        'RULES' => array( 'folder:RULES', 'folder:OBJ', 'folder:ngfw-shared', 'folder:All', 'snippet:SN' ),
        'OTHER' => array( 'folder:OTHER', 'folder:ngfw-shared', 'folder:All', 'snippet:SN' ) );

    private function answer( $data, $limit )
    {
        return array( 'http_code' => 200, 'data' => $limit == 1 ? array_slice( $data, 0, 1 ) : $data, 'total' => count( $data ), 'is_list' => TRUE, 'raw' => null, 'errors' => null );
    }

    public function getSCMResourceAll( $url, $limit = 200 )
    {
        $this->parallelRequests++;
        $this->queried[] = array( $url, $limit );
        $path = parse_url( $url, PHP_URL_PATH );
        parse_str( (string)parse_url( $url, PHP_URL_QUERY ), $q );
        if( $path === '/config/setup/v1/folders' )
            return $this->answer( $this->folders(), $limit );
        if( $path === '/config/setup/v1/snippets' )
            return $this->answer( self::$hidden ? array_merge( self::SNIPPETS, array( array( 'id' => 'n2', 'name' => 'HD' ) ) ) : self::SNIPPETS, $limit );
        if( $path === '/config/setup/v1/devices' )
            return $this->answer( array(), $limit );
        if( self::$serverErrorType !== null && basename( $path ) === self::$serverErrorType
            && !( self::$firewall && ( $q['folder'] ?? '' ) === '007000000000001' )
            && ( self::$serverErrorCount === null || self::$serverErrorCount-- > 0 ) )
            return array( 'http_code' => 500, 'data' => null, 'total' => null, 'is_list' => FALSE, 'raw' => null,
                'errors' => array( array( 'code' => 'E500', 'message' => 'Internal Server Error' ) ) );
        if( self::$notAllowedType !== null && basename( $path ) === self::$notAllowedType && isset( $q['folder'] ) )
            return array( 'http_code' => 400, 'data' => null, 'total' => null, 'is_list' => FALSE, 'raw' => null,
                'errors' => array( array( 'code' => 'E400', 'message' => 'folder must be one of [Shared, ngfw-shared]' ) ) );
        if( basename( $path ) !== 'services' )
            return $this->answer( array(), $limit );
        if( self::$rateLimitOnce )
        {
            self::$rateLimitOnce = FALSE;
            $this->rateLimitedAnswers++;
        }
        if( isset( $q['snippet'] ) )
        {
            $data = array();
            $own = $q['snippet'] === 'HD' ? array( array( 'id' => 'h1', 'name' => 'svc-hd1' ), array( 'id' => 'h2', 'name' => 'svc-hd2' ) ) : ( self::OWN['snippet:' . $q['snippet']] ?? array() );
            foreach( $own as $o )
                $data[] = $o + array( 'snippet' => $q['snippet'] );
            return $this->answer( $data, $limit );
        }
        if( !isset( $q['folder'] ) || $this->chain( $q['folder'] ) === null )
            return $this->answer( array(), $limit );
        $byName = array();
        if( self::$predefined )
        {
            $byName['svc-predef'] = array( 'id' => 'p1', 'name' => 'svc-predef', 'snippet' => 'zz-predefined' );
            $byName['svc-noowner'] = array( 'id' => 'p2', 'name' => 'svc-noowner' );
        }
        foreach( $this->chain( $q['folder'] ) as $owner )
            foreach( ( $owner === 'snippet:HD' ? array( array( 'id' => 'h1', 'name' => 'svc-hd1' ), array( 'id' => 'h2', 'name' => 'svc-hd2' ) ) : ( self::OWN[$owner] ?? array() ) ) as $o )
                if( !isset( $byName[$o['name']] ) )
                    $byName[$o['name']] = $o + ( strpos( $owner, 'snippet:' ) === 0 ? array( 'snippet' => substr( $owner, 8 ) ) : array( 'folder' => substr( $owner, 7 ) ) );
        return $this->answer( array_values( $byName ), $limit );
    }
}

$checks = 0;
$failed = array();
function eq( $got, $want, $what )
{
    global $checks, $failed;
    $checks++;
    echo ( $got === $want ? "ok   " : "FAIL " ) . $what . "\n";
    if( $got !== $want )
        $failed[] = " - " . $what . "\n      expected " . json_encode( $want ) . "\n      got      " . json_encode( $got );
}

$tmp = sys_get_temp_dir() . '/scmcfgmode-' . getmypid();
register_shutdown_function( function() use ( $tmp ) { exec( 'rm -rf ' . escapeshellarg( $tmp ) ); } );

/** runs exportConfig with the options of scm_pa_export.php (mode: null = argument not given) */
$run = function( $mode, $label, $types = array( 'services' ), $parallel = 1 ) use ( $tmp ) {
    $con = new StandInSCMConnector();
    $e = new SCMPrismaAccessExport( $con, '1234567890', $tmp . '/' . $label, null, array( SCMPrismaAccessExport::AREA_CONFIG ) );
    $opt = $e->configOptions;
    $opt['types'] = $types;
    $opt['internal'] = FALSE;
    $opt['devices'] = StandInSCMConnector::$firewall;
    $opt['parallel'] = $parallel;
    $e->configServerErrorWait = 0;
    if( $mode !== null )
        $opt['mode'] = $mode;
    $e->configOptions = $opt;
    $e->prepareDirectory( '20261219-000000' );
    ob_start();
    $e->exportConfig();
    $out = ob_get_clean();
    $names = function( $kind, $container ) use ( $e ) {
        $f = glob( $e->exportDir . '/config/' . $kind . 's/' . $container . '/*_services.json' );
        $d = $f ? json_decode( (string)file_get_contents( $f[0] ), TRUE ) : null;
        $n = array_map( function( $o ) { return $o['name']; }, $d['data'] ?? array() );
        sort( $n );
        return $n;
    };
    $full = array(); $counts = array();
    foreach( $con->queried as $u )
        if( preg_match( '#/services\?(folder|snippet)=([^&]+)#', $u[0], $m ) )
        {
            if( $u[1] == 1 )
                $counts[] = urldecode( $m[2] );
            else
                $full[] = $m[1] . ':' . urldecode( $m[2] );
        }
    sort( $full ); sort( $counts );
    return array( 'names' => $names, 'warnings' => $e->warnings, 'mode' => $e->configStats['mode'] ?? null, 'full' => $full, 'counts' => $counts,
        'check' => $e->configStats['leaf_check']['services'] ?? null, 'out' => $out, 'stats' => $e->configStats, 'parallel' => $e->configParallel,
        'queried' => $con->queried, 'export' => $e );
};

$complete = function( $r, $label, $warnings = 0 ) {
    eq( $r['names']( 'folder', 'All' ), array( 'svc-all' ), $label . ': All' );
    eq( $r['names']( 'snippet', 'SN' ), array( 'svc-dup', 'svc-sn' ), $label . ': snippet SN complete (svc-dup shadowed in RULES)' );
    eq( $r['names']( 'folder', 'OBJ' ), array( 'svc-a', 'svc-b' ), $label . ': folder in between OBJ complete (svc-b shadowed in RULES)' );
    eq( $r['names']( 'folder', 'RULES' ), array( 'svc-b', 'svc-dup', 'svc-r' ), $label . ': RULES - own objects, nothing inherited stored twice' );
    eq( $r['names']( 'folder', 'OTHER' ), array( 'svc-o' ), $label . ': OTHER' );
    eq( count( $r['warnings'] ), $warnings, $label . ': ' . $warnings . ' warning(s)' );
};

// default (no config-mode): leaf with count check
$leaf = $run( null, 'default' );
eq( $leaf['mode'], 'leaf', 'default query plan: leaf' );
eq( $leaf['full'], array( 'folder:OBJ', 'folder:OTHER', 'folder:RULES', 'snippet:SN' ),
    'leaf: read: the deepest folders, the snippet, and only the folder in between whose count differs (OBJ)' );
eq( $leaf['counts'], array( 'All', 'OBJ', 'ngfw-shared' ), 'leaf: count check (one entry per page) of every folder in between' );
eq( $leaf['check'], array( 'checked' => 3, 'complete' => 2, 'queried_directly' => array( 'folder:OBJ' ) ), 'leaf: check statistics' );
eq( strpos( $leaf['out'], 'leaf check: 3 folder(s) in between, 2 complete by count, 1 queried directly - count differs: OBJ (5 <> 4)' ) !== FALSE, TRUE, 'leaf: console line of the check' );
$complete( $leaf, 'leaf' );
eq( array_keys( $leaf['stats']['by_group'] ?? array() ), array( 'objects' ), 'what each group costs: config.by_group (services: objects)' );
eq( array( $leaf['stats']['by_group']['objects']['types'] ?? null, $leaf['stats']['by_group']['objects']['objects_received'] > 0, $leaf['stats']['by_group']['objects']['api_queries'] > 0 ),
    array( 1, TRUE, TRUE ), 'config.by_group: types, objects received, API queries' );

// config-mode=all on request: every container directly
$all = $run( 'all', 'all' );
eq( $all['mode'], 'all', 'config-mode=all: all query plan' );
eq( $all['full'], array( 'folder:All', 'folder:OBJ', 'folder:OTHER', 'folder:RULES', 'folder:ngfw-shared', 'snippet:SN' ), 'all: every container is queried directly' );
eq( $all['counts'], array(), 'all: no count check' );
$complete( $all, 'all' );

// predefined entries in every folder answer (owner outside the hierarchy, no owner field): visible everywhere -
// the folders in between stay complete by count
StandInSCMConnector::$predefined = TRUE;
$pre = $run( null, 'predefined' );
StandInSCMConnector::$predefined = FALSE;
eq( $pre['check'], array( 'checked' => 3, 'complete' => 2, 'queried_directly' => array( 'folder:OBJ' ) ),
    'predefined entries in every answer (owner outside the hierarchy, no owner field): counted as visible everywhere - only OBJ queried directly' );
eq( $pre['names']( 'folder', 'OBJ' ), array( 'svc-a', 'svc-b', 'svc-noowner' ), 'predefined: OBJ complete (an entry without owner stays at the queried folder, as before)' );

// objects of a snippet that All and the folders in between show, the other leaf folders not: All is read directly
// first, the folders below it inherit what its answer held - only the topmost folder with another count is read
StandInSCMConnector::$hidden = TRUE;
$hid = $run( null, 'hidden' );
StandInSCMConnector::$hidden = FALSE;
eq( $hid['check'], array( 'checked' => 3, 'complete' => 1, 'queried_directly' => array( 'folder:All', 'folder:OBJ' ) ),
    'snippet seen only above the leaf folders: All read directly, ngfw-shared complete by count with what All held, OBJ read (svc-b)' );
eq( $hid['counts'], array( 'All', 'OBJ', 'ngfw-shared' ), 'rounds: "total" of every folder asked once' );
eq( $hid['names']( 'snippet', 'HD' ), array( 'svc-hd1', 'svc-hd2' ), 'snippet HD complete' );
eq( $hid['names']( 'folder', 'OBJ' ), array( 'svc-a', 'svc-b' ), 'hidden: OBJ complete' );

// a type answering HTTP 500 in every folder: not queried further after the first 8 answers
StandInSCMConnector::$sites = 10;
StandInSCMConnector::$serverErrorType = 'addresses';
$err = $run( null, 'server-error', array( 'addresses' ) );
StandInSCMConnector::$sites = 0;
StandInSCMConnector::$serverErrorType = null;
$addrQueries = count( array_filter( $err['queried'], function( $u ) { return strpos( $u[0], '/addresses?' ) !== FALSE; } ) );
eq( $addrQueries < 13, TRUE, 'HTTP 500 in every folder: not all 13 queries are sent (' . $addrQueries . ')' );
$se = $err['stats']['server_error_types']['addresses'] ?? array();
eq( $se['asked_again'] ?? null, array( 'folder' => 500, 'snippet' => 500 ), 'HTTP 500: a folder and a snippet asked again before the type is given up' );
eq( ( $se['queried'] ?? 0 ) + ( $se['not_queried'] ?? 0 ), 13, 'HTTP 500: statistics - sent and not sent are the 13 leaf / snippet queries' );
eq( strpos( $err['out'], '! the first 8 queries answered HTTP 500, asked again after 0 s (folder: HTTP 500, snippet: HTTP 500) - ' . $se['not_queried'] . ' container(s) not queried' ) !== FALSE, TRUE, 'HTTP 500: console line' );
ob_start(); $mf = $err['export']->writeManifest( 'test' ); ob_end_clean();
$own = array_filter( $mf['endpoints'], function( $e ) { return $e['name'] === 'addresses'; } );
eq( array( $mf['errors'] + $mf['not_queried'], $mf['errors'] ), array( count( $own ), $se['queried'] ), 'HTTP 500: errors = queries sent that failed, the containers left out are counted as not_queried' );
eq( count( array_filter( $own, function( $e ) { return $e['status'] !== 'error'; } ) ), 0, 'HTTP 500: a container left out keeps the status error (no data, compare / sync leave it out)' );
$cl = (string)file_get_contents( $err['export']->exportDir . '/MIGRATION_CHECKLIST.md' );
eq( strpos( $cl, 'Types answering with a server error' ) !== FALSE && strpos( $cl, 'addresses: HTTP 500 (' . $se['queried'] . ' queried, ' . $se['not_queried'] . ' container(s) not queried), asked again: folder, snippet' ) !== FALSE, TRUE,
    'HTTP 500: one checklist item per type' );
eq( strpos( $cl, 'Endpoints failed during export' ), FALSE, 'HTTP 500: the endpoints of that type are not listed one by one as failed' );

// a short fault: the first 8 answers are HTTP 500, then the type answers - everything is read, one type after the other and in parallel
StandInSCMConnector::$sites = 10;
StandInSCMConnector::$serverErrorType = 'services';
foreach( array( 1, 16 ) as $parallel )
{
    StandInSCMConnector::$serverErrorCount = 8;
    $sf = $run( null, 'short-fault-' . $parallel, array( 'services' ), $parallel );
    $complete( $sf, 'short fault, parallel ' . $parallel );
    eq( $sf['stats']['server_error_types'] ?? array(), array(), 'short fault, parallel ' . $parallel . ': type not given up' );
    ob_start(); $mf = $sf['export']->writeManifest( 'test' ); ob_end_clean();
    eq( array( $mf['errors'], $mf['not_queried'] ), array( 0, 0 ), 'short fault, parallel ' . $parallel . ': no failed endpoint left' );
}
// … whatever the number of failed answers is: nothing is missing
$bad = array();
$askedAgain = 0;
foreach( array( 1, 16 ) as $parallel )
    for( $n = 1; $n <= 20; $n++ )
    {
        StandInSCMConnector::$serverErrorCount = $n;
        $sf = $run( null, 'fault-' . $parallel . '-' . $n, array( 'services' ), $parallel );
        ob_start(); $mf = $sf['export']->writeManifest( 'test' ); ob_end_clean();
        if( strpos( $sf['out'], 'answers - the type is read' ) !== FALSE )
            $askedAgain++;
        if( isset( $sf['stats']['server_error_types']['services'] ) )
            continue;   // the queries asked again failed as well: given up, reported
        if( $mf['errors'] + $mf['not_queried'] > 0 || $sf['names']( 'folder', 'RULES' ) !== array( 'svc-b', 'svc-dup', 'svc-r' )
            || $sf['names']( 'folder', 'OBJ' ) !== array( 'svc-a', 'svc-b' ) || $sf['names']( 'folder', 'All' ) !== array( 'svc-all' )
            || $sf['names']( 'snippet', 'SN' ) !== array( 'svc-dup', 'svc-sn' ) || $sf['names']( 'folder', 'OTHER' ) !== array( 'svc-o' ) )
            $bad[] = $parallel . '/' . $n;
    }
eq( $bad, array(), 'short fault of 1 to 20 answers: export complete' );
eq( $askedAgain > 0, TRUE, 'short fault: the type answers when it is asked again (' . $askedAgain . ' of the 40 runs)' );
// folders and snippets answer HTTP 500, the firewall answers: the type is not given up, the answer of the firewall is kept
StandInSCMConnector::$serverErrorType = 'addresses';
StandInSCMConnector::$serverErrorCount = null;
StandInSCMConnector::$firewall = TRUE;
$fw = $run( null, 'firewall-answers', array( 'addresses' ) );
StandInSCMConnector::$firewall = FALSE;
StandInSCMConnector::$sites = 0;
StandInSCMConnector::$serverErrorType = null;
eq( $fw['stats']['server_error_types'] ?? array(), array(), 'only the firewall answers: type not given up' );
ob_start(); $mf = $fw['export']->writeManifest( 'test' ); ob_end_clean();
eq( array_values( array_map( function( $e ) { return $e['container']; }, array_filter( $mf['endpoints'], function( $e ) { return $e['name'] === 'addresses' && $e['status'] === 'ok'; } ) ) ),
    array( '007000000000001' ), 'only the firewall answers: its answer is exported' );

// a type not allowed in the deepest folders: the folders above them are not queried directly either
StandInSCMConnector::$notAllowedType = 'addresses';
$na = $run( null, 'not-allowed', array( 'addresses' ) );
StandInSCMConnector::$notAllowedType = null;
$naFolder = array_values( array_filter( $na['queried'], function( $u ) { return strpos( $u[0], '/addresses?folder=' ) !== FALSE; } ) );
$naNames = array_map( function( $u ) { preg_match( '#folder=([^&]+)#', $u[0], $m ); return urldecode( $m[1] ); }, $naFolder );
sort( $naNames );
eq( array_values( array_diff( $naNames, array( 'OTHER', 'RULES' ) ) ), array(), 'type not allowed in the folders: only the deepest folders asked, no direct query of the folders above (' . implode( ',', $naNames ) . ')' );
eq( strpos( $na['out'], '3 folder(s) not queried: the type is not available in the folders below them' ) !== FALSE, TRUE, 'not allowed: console line' );
eq( strpos( $na['out'], 'direct quer' ), FALSE, 'not allowed: no direct queries' );

// HTTP 429: 16 requests in parallel drop to 8 for the rest of the export
StandInSCMConnector::$rateLimitOnce = TRUE;
$rl = $run( null, 'rate-limit', array( 'services' ), 16 );
eq( array( $rl['parallel'], $rl['stats']['parallel_lowered'] ?? null ), array( 8, array( 'from' => 16, 'to' => 8 ) ), 'HTTP 429: parallel 16 -> 8' );
$complete( $rl, 'after HTTP 429', 1 );
eq( strpos( $rl['warnings'][0] ?? '', 'HTTP 429 (rate limit) - requests in parallel lowered from 16 to 8' ) !== FALSE, TRUE, 'HTTP 429: warning' );

// scm_pa_export.php: defaults leaf and pages of 10000
$cli = (string)file_get_contents( $repo . '/utils/develop/sase/scm/scm_pa_export.php' );
eq( strpos( $cli, "PH::\$args['config-mode'] : 'leaf'," ) !== FALSE, TRUE, 'scm_pa_export.php: config-mode default leaf' );
eq( strpos( $cli, "(int)PH::\$args['config-page-size'] : 10000," ) !== FALSE, TRUE, 'scm_pa_export.php: config-page-size default 10000' );
eq( strpos( $cli, "(int)PH::\$args['config-parallel'] : 16," ) !== FALSE, TRUE, 'scm_pa_export.php: config-parallel default 16' );

// config/devices.csv, and the same list for Excel: the serial number is a text there and keeps its zeros
PH::$JSON_OUT = array( 'before' => 1 );
$err['export']->writeDevicesCSV( array( array( 'serial_number' => '001122334455', 'name' => 'fw <1>', 'software_version' => '12.1.2', 'is_connected' => true, 'labels' => array( 'a', 'b' ), 'ha_peer_serial' => '001122334466' ) ) );
$zip = new ZipArchive();
eq( $zip->open( $err['export']->exportDir . '/config/devices.xlsx' ), TRUE, 'devices.xlsx: a workbook' );
preg_match_all( '/<t [^>]*>([^<]*)</', (string)$zip->getFromName( 'xl/sharedStrings.xml' ), $text );
eq( array_values( array_intersect( array( '001122334455', '12.1.2', '001122334466', 'fw &lt;1&gt;', 'a | b' ), $text[1] ) ), array( '001122334455', '12.1.2', '001122334466', 'fw &lt;1&gt;', 'a | b' ),
    'devices.xlsx: serial numbers and version are text, a list in one cell' );
$csv = file( $err['export']->exportDir . '/config/devices.csv' );
eq( array( count( $csv ), strpos( $csv[1], '001122334455,' ) ), array( 2, 0 ), 'devices.csv: unchanged' );
eq( PH::$JSON_OUT, array( 'before' => 1 ), 'devices.xlsx: nothing of it in the JSON output' );

echo "\n" . $checks . " checks, " . count( $failed ) . " failed\n";
foreach( $failed as $f )
    echo $f . "\n";
exit( count( $failed ) ? 1 : 0 );
