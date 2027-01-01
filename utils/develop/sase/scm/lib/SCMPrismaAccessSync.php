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

require_once(dirname(__FILE__) . "/SCMPrismaAccessCompare.php");

/**
 * Sync of the differences of two exports into a target tenant.
 *
 *   plan  (offline): diff.json + direction + mode -> plan.json (ordered operations, editable) + PLAN_REPORT.md
 *   apply (API)    : plan.json -> target tenant; dry-run by default, "execute" sends; hash check per object;
 *                    optional push + job polling; apply-log.json
 *
 * Modes: additive (create + update), mirror (+ delete, only with allow-delete), merge (two plans, conflicts not sent).
 * plan.json never contains secrets: secret fields are placeholders that apply resolves from the secret lists
 * (psk-list.csv, bgp-secret-list.csv, secret-list.csv) of the source export.
 */
class SCMPrismaAccessSync
{
    const FORMAT_VERSION = 1;
    const SECRET_PLACEHOLDER = '__secret__';

    /** config endpoints whose secret fields come from config/secret-list.csv (endpoint, object, path) */
    const CONFIG_SECRET_ENDPOINTS = array( 'external-dynamic-lists', 'ldap-server-profiles', 'radius-server-profiles',
        'tacacs-server-profiles', 'http-server-profiles' );

    /** phases: order of execution */
    const PHASE_CREATE_UPDATE = 1;
    const PHASE_FOLLOWUP = 2;
    const PHASE_MOVE = 3;
    const PHASE_DELETE = 4;

    public $diff;
    public $options = array( 'source' => 'left', 'mode' => 'additive', 'allow_delete' => false, 'allow_infra' => false, 'allow_network' => false, 'allow_dlp' => false,
        'areas' => null, 'containers' => null, 'types' => null, 'cross_tenant' => false,
        // exceptions of the sync: rules of the caller ( readExceptions() ) and the built-in ones for two different tenants
        'exceptions' => array(), 'default_exceptions' => true, 'default_exceptions_off' => array(),
        // secrets_dir: the folder with the secret lists ( <area>/psk-list.csv, … ) when they are not kept in the source export
        'secrets_dir' => null );

    /** the rules of this plan: [ rule + 'default' => bool, 'used' => count ] */
    private $exceptionRules = array();

    /** side data: ['dir', 'manifest', 'index' => [area|container|endpoint => meta], 'files' => cache] */
    private $src;
    private $tgt;
    /** compare instance oriented source -> target (name map) */
    private $mapper;

    private $ops = array();
    private $opIndex = array();
    public $warnings = array();
    public $conflicts = array();

    /**
     * @param string|array $diff diff.json file or its decoded content
     */
    public function __construct( $diff, $options = array() )
    {
        if( is_array($diff) )
            $this->diff = $diff;
        else
        {
            if( !is_readable($diff) )
                derr( "diff.json not readable: " . $diff, null, FALSE );
            $this->diff = json_decode( file_get_contents($diff), TRUE );
        }
        if( !is_array($this->diff) || !isset($this->diff['entries']) )
            derr( "not a diff.json of scm_pa_compare.php: " . ( is_string($diff) ? $diff : "(array)" ), null, FALSE );
        $this->options = array_merge( $this->options, $options );
        if( !in_array($this->options['source'], array('left', 'right'), TRUE) )
            derr( "source must be left or right", null, FALSE );
        if( !in_array($this->options['mode'], array('additive', 'mirror', 'merge'), TRUE) )
            derr( "mode must be additive, mirror or merge", null, FALSE );
        $msg = self::crossTenant( $this->diff['left']['tsg_id'] ?? null, $this->diff['right']['tsg_id'] ?? null, $this->options['cross_tenant'] );
        if( $msg !== null )
            derr( $msg, null, FALSE );
    }

    /**
     * pan-os-php changes one tenant: a plan between two exports of the same TSG (scm_pa_change.php: as-is → to-be).
     * Two different tenants (TSG a → TSG b: tenant migration / tenant sync) belong to the plug-in scm-migration, which
     * sets 'cross_tenant'.
     * @return string|null why it is refused, null: allowed
     */
    public static function crossTenant( $tsgA, $tsgB, $crossTenant )
    {
        if( $crossTenant || $tsgA === null || $tsgB === null || $tsgA === '' || $tsgB === '' || (string)$tsgA === (string)$tsgB )
            return null;
        return "the exports belong to two different tenants (TSG " . $tsgA . " / TSG " . $tsgB . "): a plan between two tenants "
            . "(tenant migration / sync) belongs to the plug-in scm-migration - pan-os-php changes one tenant";
    }

    ////////////////////////////////////////////////////////////////////////////////
    // plan

    /**
     * @return array plan (merge: array of two plans)
     */
    public function buildPlans()
    {
        if( $this->options['mode'] == 'merge' )
        {
            $plans = array();
            foreach( array('left', 'right') as $source )
                $plans[] = $this->buildPlan( $source, 'merge' );
            return $plans;
        }
        return array( $this->buildPlan( $this->options['source'], $this->options['mode'] ) );
    }

    public function buildPlan( $source, $mode )
    {
        $target = $source == 'left' ? 'right' : 'left';
        $this->ops = array();
        $this->opIndex = array();
        $this->warnings = array();
        $this->conflicts = array();
        $this->exceptionRules = array();
        // two different tenants: the values that belong to a tenant; then the rules of the caller
        if( !empty($this->options['default_exceptions']) && (string)( $this->diff['left']['tsg_id'] ?? '' ) !== (string)( $this->diff['right']['tsg_id'] ?? '' ) )
            foreach( self::defaultExceptions() as $rule )
                // default_exceptions_off: the ids of built-in exceptions that are switched off for this plan
                if( !in_array( $rule['id'], (array)( $this->options['default_exceptions_off'] ?? array() ), TRUE ) )
                    $this->exceptionRules[] = $rule + array( 'default' => TRUE, 'used' => 0 );
        foreach( (array)$this->options['exceptions'] as $rule )
            $this->exceptionRules[] = $rule + array( 'default' => FALSE, 'used' => 0 );

        $this->src = $this->loadSide( $this->diff[$source]['dir'] );
        $this->tgt = $this->loadSide( $this->diff[$target]['dir'] );

        //name map oriented source -> target; entry keys / containers in diff.json use right naming
        $this->mapper = new SCMPrismaAccessCompare( $this->diff['left']['dir'], $this->diff['right']['dir'] );
        $this->mapper->nameMap = $this->diff['options']['name_map'];
        $this->mapper->containerMap = $this->diff['options']['container_map'];
        $rightToLeftContainer = array_flip( $this->mapper->containerMap );
        if( $source == 'right' )
            $this->mapper->invertMaps();

        foreach( $this->diff['entries'] as $entry )
        {
            if( !$this->passesFilter($entry) )
                continue;
            $meta = SCMPrismaAccessExport::endpointMeta( $entry['area'], $entry['endpoint'] );

            //containers: right naming in diff.json
            $rightC = $entry['container'];
            $leftC = $rightC;
            if( $rightC !== null )
            {
                list($kind, $name) = explode(":", $rightC, 2);
                $leftC = $kind . ":" . ( isset($rightToLeftContainer[$name]) ? $rightToLeftContainer[$name] : $name );
            }
            $ctx = array(
                'entry' => $entry, 'meta' => $meta,
                'src_container' => $source == 'left' ? $leftC : $rightC,
                'tgt_container' => $source == 'left' ? $rightC : $leftC,
            );

            $onlySrc = $source == 'left' ? $entry['only_left'] : $entry['only_right'];
            $onlyTgt = $source == 'left' ? $entry['only_right'] : $entry['only_left'];

            foreach( $onlySrc as $item )
            {
                $srcName = $source == 'left' ? ( isset($item['left_name']) ? $item['left_name'] : $item['key'] ) : $item['key'];
                $this->planCreate( $ctx, $srcName, 'only in ' . $source );
            }

            foreach( $entry['changed'] as $item )
            {
                // differences in the internal UI API sections of security profiles ('_internal', compare): not part
                // of the public request - reported, not synced
                $internalChanges = array_filter( $item['changes'], function($c){ return strpos($c['path'], '_internal') === 0; } );
                if( count($internalChanges) > 0 )
                {
                    $this->warnings[] = $entry['endpoint'] . " '" . $item['key'] . "' [" . $ctx['tgt_container'] . "]: internal UI API sections differ ("
                        . implode(", ", array_unique( array_map( function($c){ $p = explode(".", $c['path']); return isset($p[1]) ? $p[1] : $p[0]; }, $internalChanges ) ))
                        . ") - not synced (use scm_pa_xml_to_change.php / scm_pa_change.php _internal)";
                    $item['changes'] = array_values( array_filter( $item['changes'], function($c){ return strpos($c['path'], '_internal') !== 0; } ) );
                    if( count($item['changes']) == 0 )
                        continue;
                }
                $srcName = $source == 'left' ? ( isset($item['left_name']) ? $item['left_name'] : $item['key'] ) : $item['key'];
                $tgtName = $source == 'left' ? $item['key'] : ( isset($item['left_name']) ? $item['left_name'] : $item['key'] );
                if( $mode == 'merge' )
                {
                    $this->conflicts[] = array( 'area' => $entry['area'], 'container' => $ctx['tgt_container'], 'endpoint' => $entry['endpoint'],
                        'name' => $tgtName, 'fields' => array_map( function($c){ return $c['path'] . " (" . $c['type'] . ")"; }, $item['changes'] ) );
                    continue;
                }
                $this->planUpdate( $ctx, $srcName, $tgtName, $item['changes'] );
            }

            foreach( $onlyTgt as $item )
            {
                $tgtName = $target == 'left' ? ( isset($item['left_name']) ? $item['left_name'] : $item['key'] ) : $item['key'];
                if( $mode == 'mirror' )
                    $this->planDelete( $ctx, $tgtName );
            }

            if( $entry['order'] !== null && $mode != 'merge' )
                $this->planMove( $ctx, $entry['order'][$source] );
        }

        $this->resolveDependencies();
        $this->resolveDlpDependencies();
        $this->checkDeletes();
        $this->splitBackupSC();
        $this->sortOps();

        return array(
            'format_version' => self::FORMAT_VERSION,
            'tool' => 'pan-os-php scm_pa_sync.php plan',
            'created_at' => date('c'),
            'diff' => array( 'created_at' => $this->diff['created_at'], 'left' => $this->diff['left'], 'right' => $this->diff['right'] ),
            'source' => array( 'side' => $source ) + $this->diff[$source],
            'target' => array( 'side' => $target ) + $this->diff[$target],
            'mode' => $mode,
            // not in the plan: the rules ( listed as "exceptions" ) and where the secret lists are ( a path of the computer )
            'options' => array_diff_key( $this->options, array( 'exceptions' => 1, 'secrets_dir' => 1 ) ),
            'exceptions' => array_values( $this->exceptionRules ),
            'summary' => $this->planSummary(),
            'operations' => array_values($this->ops),
            'conflicts' => $this->conflicts,
            'warnings' => array_values( array_unique($this->warnings) ),
        );
    }

    private function passesFilter( $entry )
    {
        $f = $this->options;
        if( $f['areas'] !== null && !in_array($entry['area'], $f['areas'], TRUE) )
            return false;
        if( $f['containers'] !== null && $entry['container'] !== null )
        {
            list(, $name) = explode(":", $entry['container'], 2);
            if( !in_array($name, $f['containers'], TRUE) )
                return false;
        }
        if( $f['types'] !== null && $entry['area'] == SCMPrismaAccessExport::AREA_CONFIG && $entry['container'] !== null )
        {
            $base = preg_replace('/-(pre|post)$/', '', $entry['endpoint']);
            if( !in_array($base, $f['types'], TRUE) )
                return false;
        }
        return true;
    }

    private function loadSide( $dir )
    {
        $manifest = SCMPrismaAccessCompare::loadManifest( $dir );
        $index = array();
        foreach( $manifest['endpoints'] as $e )
        {
            if( !isset($e['area']) )
                continue;
            $c = isset($e['container']) ? $e['container_kind'] . ":" . $e['container'] : "";
            $index[ $e['area'] . "|" . $c . "|" . $e['name'] ] = $e;
        }
        return array( 'dir' => rtrim($dir, "/\\"), 'manifest' => $manifest, 'index' => $index, 'files' => array() );
    }

    /**
     * entries of one endpoint file of a side: name => raw object
     */
    private function sideObjects( &$side, $area, $container, $endpoint )
    {
        $k = $area . "|" . ( $container === null ? "" : $container ) . "|" . $endpoint;
        if( isset($side['files'][$k]) )
            return $side['files'][$k];
        $objects = array();
        if( isset($side['index'][$k]) && isset($side['index'][$k]['file']) && is_readable($side['dir'] . "/" . $side['index'][$k]['file']) )
        {
            $content = json_decode( file_get_contents($side['dir'] . "/" . $side['index'][$k]['file']), TRUE );
            $meta = SCMPrismaAccessExport::endpointMeta( $area, $endpoint );
            $data = isset($content['data']) ? SCMInheritedProfiles::ofExport( $side['dir'], $side['index'][$k]['file'], $content['data'] ) : null;
            if( $meta['singleton'] )
            {
                if( is_array($data) && count($data) > 0 )
                    $objects['_'] = ( array_keys($data) === range(0, count($data) - 1) ) ? $data[0] : $data;
            }
            elseif( is_array($data) )
            {
                foreach( $data as $obj )
                {
                    $parts = array();
                    foreach( $meta['key'] as $f )
                    {
                        $v = SCMPrismaAccessExport::get($obj, $f);
                        $parts[] = is_array($v) ? json_encode($v) : (string)$v;
                    }
                    $key = implode("|", $parts);
                    if( !isset($objects[$key]) )
                        $objects[$key] = $obj;
                }
            }
        }
        $side['files'][$k] = $objects;
        return $objects;
    }

    /**
     * path of an endpoint (without query)
     */
    private function endpointUrl( $side, $area, $container, $endpoint )
    {
        $k = $area . "|" . ( $container === null ? "" : $container ) . "|" . $endpoint;
        if( !isset($side['index'][$k]['url']) )
            return null;
        $url = $side['index'][$k]['url'];
        $q = strpos($url, "?");
        return $q === false ? $url : substr($url, 0, $q);
    }

    /**
     * query parameters to keep for write requests: non-config endpoints keep e.g. folder=Mobile Users;
     * config objects carry their owner in the body, rules get position separately
     */
    private function endpointQuery( $area, $endpoint )
    {
        if( $area == SCMPrismaAccessExport::AREA_CONFIG )
            return array();
        foreach( array( $this->tgt, $this->src ) as $side )
        {
            $k = $area . "||" . $endpoint;
            if( isset($side['index'][$k]['url']) && ($q = strpos($side['index'][$k]['url'], "?")) !== false )
            {
                parse_str( substr($side['index'][$k]['url'], $q + 1), $params );
                unset( $params['limit'], $params['offset'] );
                return $params;
            }
        }
        return array();
    }

    ////////////////////////////////////////////////////////////////////////////////
    // operations

    private function opKey( $area, $container, $endpoint, $name )
    {
        return $area . "|" . $container . "|" . $endpoint . "|" . $name;
    }

    private function addOp( $op )
    {
        $k = $this->opKey( $op['area'], $op['container'], $op['endpoint'], $op['name'] . "|" . $op['action'] );
        if( isset($this->opIndex[$k]) )
            return $this->opIndex[$k];
        $op['id'] = sprintf("op-%04d", count($this->ops) + 1);
        $op += array( 'enabled' => true, 'blocked' => null, 'depends_on' => array(), 'notes' => array() );
        $this->ops[$op['id']] = $op;
        $this->opIndex[$k] = $op['id'];
        return $op['id'];
    }

    const DLP_REF_PLACEHOLDER = '__dlp_ref__';
    /** @var array|null "<id>" => "<endpoint>:<key>" of the DLP entries of the source export */
    private $dlpSrcNames = null;

    /** $value with every reference by id that $names knows replaced by {"__dlp_ref__": "<endpoint>:<key>"} */
    public static function dlpRefPlaceholders( $value, array $names, $key = '', $top = TRUE )
    {
        if( is_array($value) )
        {
            $list = array_keys($value) === range(0, count($value) - 1);
            foreach( $value as $k => $x )
                $value[$k] = self::dlpRefPlaceholders( $x, $names, $list ? $key : $k, $list ? $top : FALSE );
            return $value;
        }
        // "id" of the entry itself ( top level ) is no reference; "id" inside the body is one: a data profile names its
        // data patterns as detection_rules[].expression_tree...rule_item.id
        if( is_scalar($value) && !( $top && $key === 'id' ) && preg_match('/(^|_)ids?$|Ids?$/', (string)$key) && isset($names[(string)$value]) )
            return array( self::DLP_REF_PLACEHOLDER => $names[(string)$value] );
        return $value;
    }

    /** the references of a planned DLP body: "<endpoint>:<key>" of every placeholder */
    public static function dlpRefsOf( $value )
    {
        $out = array();
        if( is_array($value) )
        {
            if( isset($value[self::DLP_REF_PLACEHOLDER]) && is_string($value[self::DLP_REF_PLACEHOLDER]) )
                return array( $value[self::DLP_REF_PLACEHOLDER] );
            foreach( $value as $x )
                foreach( self::dlpRefsOf($x) as $ref )
                    $out[$ref] = $ref;
        }
        return array_values($out);
    }

    /**
     * a planned DLP body with every placeholder replaced by the id of that entry in the target tenant.
     * $idOf( "<endpoint>:<key>" ): the id, or null - then the reference is named in $unresolved
     */
    public static function dlpFillRefs( $value, $idOf, &$unresolved )
    {
        if( !is_array($value) )
            return $value;
        if( isset($value[self::DLP_REF_PLACEHOLDER]) && is_string($value[self::DLP_REF_PLACEHOLDER]) )
        {
            $id = call_user_func( $idOf, $value[self::DLP_REF_PLACEHOLDER] );
            if( $id === null )
                $unresolved[$value[self::DLP_REF_PLACEHOLDER]] = $value[self::DLP_REF_PLACEHOLDER];
            return $id === null ? $value : $id;
        }
        foreach( $value as $k => $x )
            $value[$k] = self::dlpFillRefs( $x, $idOf, $unresolved );
        return $value;
    }

    /**
     * "<endpoint>:<key>" => id of the entries of one DLP endpoint, read from the target tenant now ( read only ): for a
     * predefined entry the export of the target does not hold, and for an object just created whose answer names no id
     */
    public static function dlpLiveIds( $connector, $tsg, $endpointName )
    {
        $e = new SCMPrismaAccessExport( $connector, (string)$tsg, sys_get_temp_dir(), null, array( SCMPrismaAccessExport::AREA_DLP ) );
        $ids = array();
        foreach( $e->getAllEndpoints() as $ep )
        {
            if( $ep['area'] !== SCMPrismaAccessExport::AREA_DLP || $ep['name'] !== $endpointName )
                continue;
            $r = $e->fetchDLP( $ep );
            if( $r['errors'] !== null || !is_array($r['data']) )
                return null;
            foreach( $e->dlpKeys( $endpointName, $r['data'] ) as $i => $key )
                if( is_array($r['data'][$i]) && isset($r['data'][$i]['id']) && is_scalar($r['data'][$i]['id']) )
                    $ids[$endpointName . ':' . $key] = $r['data'][$i]['id'];
        }
        return $ids;
    }

    /**
     * Enterprise DLP: what a planned operation waits for. A reference of its body to an entry that
     *   - the target tenant has ( custom, or a predefined one ): nothing to do, noted
     *   - the plan creates: the operation depends on it
     *   - only the source has ( a custom entry ): its create is added to the plan, as a dependency
     *   - neither has: the operation is blocked ( a predefined entry the target tenant lacks )
     */
    private function resolveDlpDependencies()
    {
        $tgtNames = null;
        $queue = array_keys($this->ops);
        while( count($queue) > 0 )
        {
            $id = array_shift($queue);
            $op = $this->ops[$id];
            if( $op['area'] !== SCMPrismaAccessExport::AREA_DLP || $op['action'] !== 'create' || !is_array($op['body']) )
                continue;
            if( $tgtNames === null )
            {
                $tgtNames = array_flip( SCMPrismaAccessExport::dlpNamesOfExport( $this->tgt['dir'] ) );
                // the predefined entries of the target tenant that are as the reference are not in its export: the reference names them
                $e = new SCMPrismaAccessExport( null, '', '' );
                $ref = $e->dlpReference();
                $missing = array();
                foreach( glob( $this->tgt['dir'] . '/' . SCMPrismaAccessExport::AREA_DLP . '/*-predefined.json' ) ?: array() as $file )
                {
                    $j = json_decode( (string)file_get_contents($file), TRUE );
                    $ep = preg_replace( '/-predefined$/', '', (string)( $j['endpoint'] ?? '' ) );
                    foreach( (array)( $j['predefined']['missing_in_tenant'] ?? array() ) as $k )
                        $missing[$ep . ':' . $k] = true;
                    if( ( $j['predefined']['stored'] ?? '' ) === 'compact' && $ref !== null )
                        foreach( array_keys( (array)( $ref['endpoints'][$ep] ?? array() ) ) as $k )
                            if( !isset($missing[$ep . ':' . $k]) )
                                $tgtNames[$ep . ':' . $k] = true;
                }
            }
            foreach( self::dlpRefsOf($op['body']) as $refName )
            {
                list($ep, $key) = explode(':', $refName, 2);
                if( isset($tgtNames[$refName]) )
                {
                    $this->ops[$id]['notes'][] = "references " . $refName . ": exists in the target tenant (its id there is put in by the upload)";
                    continue;
                }
                $dep = $this->plannedCreate( SCMPrismaAccessExport::AREA_DLP, $ep, $key );
                if( $dep === null )
                {
                    $dep = $this->addDependencyFromSource( SCMPrismaAccessExport::AREA_DLP, $ep, $key, $op );
                    if( $dep !== null )
                        $queue[] = $dep;
                }
                if( $dep !== null && $dep !== $id )
                    $this->ops[$id]['depends_on'][] = $dep;
                elseif( $dep === null )
                    $this->ops[$id]['blocked'] = "references " . $refName . ", which neither the target tenant has nor the source export holds as a custom entry (a predefined entry the target tenant lacks?)";
            }
            $this->ops[$id]['depends_on'] = array_values( array_unique( $this->ops[$id]['depends_on'] ) );
        }
    }

    /**
     * request body: source object, translated to target names, without id / derived fields, owner set to target,
     * secrets replaced by placeholders
     */
    private function buildBody( $ctx, $srcObj, &$secrets, &$blocked, &$notes = null )
    {
        $notes = array();
        $meta = $ctx['meta'];
        $area = $ctx['entry']['area'];
        $obj = $this->mapper->translateObject( $srcObj, $meta );
        unset( $obj['id'], $obj['overridden'], $obj['override_id'], $obj['override_loc'], $obj['override_type'] );
        foreach( $meta['ignore'] as $path )
            $obj = self::unsetPath( $obj, explode(".", $path) );
        // Enterprise DLP: without the fields the export added; a reference by id (the id of the source tenant) becomes a
        // placeholder {"__dlp_ref__": "<endpoint>:<key>"} - the upload puts the id of that entry in the target tenant there
        if( $area == SCMPrismaAccessExport::AREA_DLP )
        {
            unset( $obj['_refs'], $obj['_key'] );
            if( $this->dlpSrcNames === null )
                $this->dlpSrcNames = SCMPrismaAccessExport::dlpNamesOfExport( $this->src['dir'] );
            $obj = self::dlpRefPlaceholders( $obj, $this->dlpSrcNames );
        }

        if( $area == SCMPrismaAccessExport::AREA_CONFIG && $ctx['tgt_container'] !== null )
        {
            list($kind, $name) = explode(":", $ctx['tgt_container'], 2);
            //objects of a device folder may carry the owner as "device"
            $ownerField = ( $kind == 'folder' && isset($srcObj['device']) && !isset($srcObj['folder']) ) ? 'device' : $kind;
            unset( $obj['folder'], $obj['snippet'], $obj['device'] );
            $obj[$ownerField] = $name;
        }

        //secrets
        $secrets = array();
        $blocked = null;
        $srcName = (string)SCMPrismaAccessExport::get($srcObj, isset($meta['key'][0]) ? $meta['key'][0] : 'name', '_');
        foreach( $this->secretPaths($obj, $meta) as $path )
        {
            $source = $this->secretSource( $ctx, $path, $srcName );
            if( $source === null )
            {
                $this->warnings[] = $meta['endpoint'] . " " . $srcName . ": secret field " . $path . " has no secret list - the exported (encrypted) value is sent";
                continue;
            }
            $obj = self::setPath( $obj, explode(".", $path), array( self::SECRET_PLACEHOLDER => $source ) );
            $secrets[] = array( 'path' => $path ) + $source;
            if( !$this->secretAvailable($source) )
                $blocked = "secret missing: " . $source['list'] . " " . $source['key'] . " (export the source with psk-list / fill *_new)";
            else
            {
                $v = $this->secretVerified( $source );
                if( $v === false )
                    $notes[] = "secret " . $path . ": the value in " . $source['list'] . " differs from the source tenant (new secret)";
                elseif( $v === true )
                    $notes[] = "secret " . $path . ": verified against the source tenant (SHA1)";
            }
        }
        return $obj;
    }

    /**
     * secret paths present in an object: metadata secret paths + generic secret field names
     */
    private function secretPaths( $obj, $meta )
    {
        $paths = array();
        $walk = function( $v, $path ) use( &$walk, &$paths, $meta ) {
            if( !is_array($v) )
            {
                if( $path !== "" && $v !== null && $v !== "" && !is_bool($v) && SCMPrismaAccessCompare::isSecretPath($path, $meta['secret']) )
                    $paths[] = $path;
                return;
            }
            foreach( $v as $k => $child )
                $walk( $child, $path === "" ? (string)$k : $path . "." . $k );
        };
        $walk( $obj, "" );
        return $paths;
    }

    /**
     * where apply takes the cleartext from: ['list' => file relative to the source export, 'key' => lookup key]
     */
    private function secretSource( $ctx, $path, $srcName )
    {
        $area = $ctx['entry']['area'];
        $ep = $ctx['entry']['endpoint'];
        if( $ep == 'ike-gateways' && $path == 'authentication.pre_shared_key.key' )
            return array( 'list' => $area . '/psk-list.csv', 'kind' => 'psk', 'key' => $srcName );
        // NGFW configuration secrets (Panorama import: decrypted with the master key into secret-list.csv)
        if( $area == SCMPrismaAccessExport::AREA_CONFIG && in_array($ep, self::CONFIG_SECRET_ENDPOINTS, TRUE) )
            return array( 'list' => $area . '/secret-list.csv', 'kind' => 'secret', 'key' => $ep . "|" . $srcName . "|" . $path );
        if( in_array($ep, array('remote-networks', 'service-connections'), TRUE) && in_array($path, array('protocol.bgp.secret', 'bgp_peer.secret'), TRUE) )
            return array( 'list' => $area . '/bgp-secret-list.csv', 'kind' => 'bgp', 'key' => $srcName . "|" . $path );
        if( $area == SCMPrismaAccessExport::AREA_MU )
            return array( 'list' => $area . '/secret-list.csv', 'kind' => 'secret', 'key' => $ep . "|" . $srcName . "|" . $path );
        return null;
    }

    private $secretListCache = array();

    private $secretVerifiedCache = array();

    private function loadSecretListFile( $dir, $source )
    {
        $file = $dir . "/" . $source['list'];
        if( !array_key_exists($file, $this->secretListCache) )
        {
            if( !is_readable($file) )
            {
                $this->secretListCache[$file] = null;
                $this->secretVerifiedCache[$file] = array();
            }
            else
            {
                if( $source['kind'] == 'psk' )
                {
                    $l = SCMPrismaAccessExport::loadPSKList($file);
                    $l['secret'] = $l['psk'];
                }
                elseif( $source['kind'] == 'bgp' )
                    $l = SCMPrismaAccessExport::loadBGPSecretList($file);
                else
                    $l = SCMPrismaAccessExport::loadSecretList($file);
                $this->secretListCache[$file] = $l['secret'];
                $this->secretVerifiedCache[$file] = $l['verified'];
            }
        }
        return $this->secretListCache[$file];
    }

    /**
     * true / false / null: secret of the list matches the SHA1 of the exported value
     */
    private function secretVerified( $source )
    {
        $this->loadSecretListFile( $this->secretsDir(), $source );
        $file = $this->secretsDir() . "/" . $source['list'];
        return isset($this->secretVerifiedCache[$file][$source['key']]) ? $this->secretVerifiedCache[$file][$source['key']] : null;
    }

    private function secretAvailable( $source )
    {
        $list = $this->loadSecretListFile( $this->secretsDir(), $source );
        return $list !== null && isset($list[$source['key']]);
    }

    /** where the secret lists of the source are: the source export, or the folder of the option secrets_dir */
    private function secretsDir()
    {
        return isset($this->options['secrets_dir']) && $this->options['secrets_dir'] !== null ? rtrim( (string)$this->options['secrets_dir'], "/" ) : $this->src['dir'];
    }

    /** the fields of a folder that make it the folder of a device */
    const DEVICE_FOLDER_FIELDS = array( 'type', 'serial_number', 'model', 'device_only' );
    const DEVICE_FOLDER = "device folder: it comes with the onboarding of the device in Strata Cloud Manager device management (not by the config API)";

    /** a folder of a device ( firewall, cloud NGFW ): everything that is not a plain container */
    private static function isDeviceFolder( $folder )
    {
        return is_array($folder) && ( ( isset($folder['type']) && $folder['type'] !== 'container' ) || !empty($folder['serial_number']) || !empty($folder['device_only']) );
    }

    /**
     * an operation on config/folders that would make / change the folder of a device: the config API takes the request,
     * but creates a plain folder ( no serial number, no model ) - the folder of a device comes with its onboarding
     */
    private function deviceFolderOpBlock( $meta, $srcObj, $changes = null )
    {
        if( $meta['endpoint'] != 'config/folders' )
            return null;
        if( $changes === null )
            return self::isDeviceFolder($srcObj) ? self::DEVICE_FOLDER : null;
        foreach( $changes as $c )
            if( in_array( preg_replace('/[.\[].*$/', '', $c['path']), self::DEVICE_FOLDER_FIELDS, TRUE ) )
                return self::DEVICE_FOLDER;
        return null;
    }

    /**
     * an operation in a folder that is the folder of a device in the source: the target must have that folder as the
     * folder of a device as well ( the device is onboarded there ) - else what is sent lands in a plain folder or nowhere
     */
    private function deviceFolderBlock( $ctx )
    {
        if( $ctx['entry']['area'] != SCMPrismaAccessExport::AREA_CONFIG || $ctx['src_container'] === null || strpos($ctx['src_container'], 'folder:') !== 0 )
            return null;
        $srcFolders = $this->sideObjects( $this->src, SCMPrismaAccessExport::AREA_CONFIG, null, 'folders' );
        $name = substr($ctx['src_container'], 7);
        if( !isset($srcFolders[$name]) || !self::isDeviceFolder($srcFolders[$name]) )
            return null;
        $tgtFolders = $this->sideObjects( $this->tgt, SCMPrismaAccessExport::AREA_CONFIG, null, 'folders' );
        $tgtName = substr((string)$ctx['tgt_container'], 7);
        if( !isset($tgtFolders[$tgtName]) )
            return "the folder of the device '" . $name . "' is not in the target: onboard the device there first (Strata Cloud Manager device management)";
        if( !self::isDeviceFolder($tgtFolders[$tgtName]) )
            return "'" . $name . "' is the folder of a device in the source and a plain folder in the target (the device is not onboarded there): nothing is sent into it";
        return null;
    }

    /**
     * a rule the API lists at the position pre and at the position post of one folder with the same id: one rule ( the
     * folder of a device has one rule base, the API answers both positions with it ) - planned once, at pre
     */
    private function atPreAndPost( &$side, $area, $container, $endpoint, $name )
    {
        if( !preg_match('/^(.+)-(pre|post)$/', $endpoint, $m) )
            return false;
        $pre = $this->sideObjects( $side, $area, $container, $m[1] . '-pre' );
        $post = $this->sideObjects( $side, $area, $container, $m[1] . '-post' );
        return isset($pre[$name]['id']) && isset($post[$name]['id']) && (string)$pre[$name]['id'] !== '' && $pre[$name]['id'] === $post[$name]['id'];
    }

    const PRE_AND_POST_NOTE = "the API lists this rule at the positions pre and post with the same id (one rule base, e.g. the folder of a device): planned once, at pre";

    private function planCreate( $ctx, $srcName, $reason )
    {
        $e = $ctx['entry'];
        $meta = $ctx['meta'];
        $srcObjects = $this->sideObjects( $this->src, $e['area'], $ctx['src_container'], $e['endpoint'] );
        if( !isset($srcObjects[$srcName]) )
        {
            $this->warnings[] = $meta['endpoint'] . ": source object '" . $srcName . "' not found in the source export";
            return null;
        }
        $both = $this->atPreAndPost( $this->src, $e['area'], $ctx['src_container'], $e['endpoint'], $srcName );
        if( $both && substr($e['endpoint'], -5) == '-post' )
            return null;
        $tgtName = $meta['singleton'] ? '_' : $this->mapper->mapName( $meta['endpoint'], $srcName );
        $body = $this->buildBody( $ctx, $srcObjects[$srcName], $secrets, $blocked, $secretNotes );
        if( $both )
            $secretNotes[] = self::PRE_AND_POST_NOTE;
        $blocked = $blocked ?: $this->deviceFolderOpBlock( $meta, $srcObjects[$srcName] ) ?: $this->deviceFolderBlock( $ctx );

        $op = array( 'notes' => $secretNotes, 'action' => $meta['singleton'] ? 'update' : 'create', 'phase' => self::PHASE_CREATE_UPDATE,
            'area' => $e['area'], 'endpoint' => $e['endpoint'], 'endpoint_key' => $meta['endpoint'], 'write' => $meta['write'],
            'container' => $ctx['tgt_container'], 'name' => $tgtName, 'source_name' => $srcName,
            'url' => $this->endpointUrl( $this->tgt, $e['area'], $ctx['tgt_container'], $e['endpoint'] ) ?: $this->endpointUrl( $this->src, $e['area'], $ctx['src_container'], $e['endpoint'] ),
            'query' => $this->endpointQuery( $e['area'], $e['endpoint'] ),
            'position' => preg_match('/-(pre|post)$/', $e['endpoint'], $m) ? $m[1] : null,
            'target_id' => null, 'target_hash' => null, 'body' => $body, 'secrets' => $secrets, 'reason' => $reason );
        $op['blocked'] = $blocked ?: $this->writeBlock( $meta, $e['area'] );
        return $this->addOp( $this->applyExceptions( $op ) );
    }

    private function planUpdate( $ctx, $srcName, $tgtName, $changes )
    {
        $e = $ctx['entry'];
        $meta = $ctx['meta'];
        $srcObjects = $this->sideObjects( $this->src, $e['area'], $ctx['src_container'], $e['endpoint'] );
        $tgtObjects = $this->sideObjects( $this->tgt, $e['area'], $ctx['tgt_container'], $e['endpoint'] );
        if( !isset($srcObjects[$srcName]) || !isset($tgtObjects[$tgtName]) )
        {
            $this->warnings[] = $meta['endpoint'] . ": object '" . $srcName . "' / '" . $tgtName . "' not found in the exports";
            return null;
        }
        $both = $this->atPreAndPost( $this->src, $e['area'], $ctx['src_container'], $e['endpoint'], $srcName );
        if( $both && substr($e['endpoint'], -5) == '-post' )
            return null;
        $body = $this->buildBody( $ctx, $srcObjects[$srcName], $secrets, $blocked, $secretNotes );
        if( $both )
            $secretNotes[] = self::PRE_AND_POST_NOTE;
        $blocked = $blocked ?: $this->deviceFolderOpBlock( $meta, $srcObjects[$srcName], $changes ) ?: $this->deviceFolderBlock( $ctx );
        $tgtObj = $tgtObjects[$tgtName];
        $op = array( 'notes' => $secretNotes, 'action' => 'update', 'phase' => self::PHASE_CREATE_UPDATE,
            'area' => $e['area'], 'endpoint' => $e['endpoint'], 'endpoint_key' => $meta['endpoint'], 'write' => $meta['write'],
            'container' => $ctx['tgt_container'], 'name' => $tgtName, 'source_name' => $srcName,
            'url' => $this->endpointUrl( $this->tgt, $e['area'], $ctx['tgt_container'], $e['endpoint'] ),
            'query' => $this->endpointQuery( $e['area'], $e['endpoint'] ),
            'position' => preg_match('/-(pre|post)$/', $e['endpoint'], $m) ? $m[1] : null,
            'target_id' => isset($tgtObj['id']) ? $tgtObj['id'] : null, 'target_hash' => self::objectHash($tgtObj, $meta),
            'body' => $body, 'secrets' => $secrets,
            'reason' => 'changed: ' . implode(", ", array_slice( array_map( function($c){ return $c['path'] === "" ? "(value)" : $c['path']; }, $changes ), 0, 10 ) ) . ( count($changes) > 10 ? ", …" : "" ) );
        $op['blocked'] = $blocked ?: $this->writeBlock( $meta, $e['area'], 'update' );
        if( $op['blocked'] === null && !$meta['singleton'] && $op['target_id'] === null )
            $op['blocked'] = "target object has no id";
        return $this->addOp( $this->applyExceptions( $op, $changes, $tgtObj ) );
    }

    private function planDelete( $ctx, $tgtName )
    {
        $e = $ctx['entry'];
        $meta = $ctx['meta'];
        $tgtObjects = $this->sideObjects( $this->tgt, $e['area'], $ctx['tgt_container'], $e['endpoint'] );
        if( !isset($tgtObjects[$tgtName]) )
            return null;
        $tgtObj = $tgtObjects[$tgtName];
        if( substr($e['endpoint'], -5) == '-post' && $this->atPreAndPost( $this->tgt, $e['area'], $ctx['tgt_container'], $e['endpoint'], $tgtName ) )
            return null;
        $op = array( 'action' => 'delete', 'phase' => self::PHASE_DELETE,
            'area' => $e['area'], 'endpoint' => $e['endpoint'], 'endpoint_key' => $meta['endpoint'], 'write' => $meta['write'],
            'container' => $ctx['tgt_container'], 'name' => $tgtName, 'source_name' => null,
            'url' => $this->endpointUrl( $this->tgt, $e['area'], $ctx['tgt_container'], $e['endpoint'] ),
            'query' => $this->endpointQuery( $e['area'], $e['endpoint'] ),
            'position' => null, 'target_id' => isset($tgtObj['id']) ? $tgtObj['id'] : null, 'target_hash' => self::objectHash($tgtObj, $meta),
            'body' => null, 'secrets' => array(), 'reason' => 'only in target (mirror)' );
        $op['blocked'] = ( $meta['endpoint'] == 'config/folders' && self::isDeviceFolder($tgtObj) ? self::DEVICE_FOLDER : null ) ?: $this->writeBlock( $meta, $e['area'], 'delete' );
        if( $op['blocked'] === null && !$this->options['allow_delete'] )
            $op['blocked'] = "delete not allowed (option allow-delete)";
        if( $op['blocked'] === null && $meta['singleton'] )
            $op['blocked'] = "singleton cannot be deleted";
        if( $op['blocked'] === null && $op['target_id'] === null )
            $op['blocked'] = "target object has no id";
        return $this->addOp( $this->applyExceptions( $op ) );
    }

    private function planMove( $ctx, $sequence )
    {
        $e = $ctx['entry'];
        $meta = $ctx['meta'];
        if( $meta['write'] !== 'collection' )
            return null;
        // the order at post of a rule base the API lists at pre and at post: it is the order at pre
        if( substr($e['endpoint'], -5) == '-post' && count($sequence) > 0 && count( array_filter( $sequence, function($n) use( $e, $ctx ){
                return !$this->atPreAndPost( $this->src, $e['area'], $ctx['src_container'], $e['endpoint'], $n ); } ) ) == 0 )
            return null;
        $op = array( 'action' => 'move', 'phase' => self::PHASE_MOVE,
            'area' => $e['area'], 'endpoint' => $e['endpoint'], 'endpoint_key' => $meta['endpoint'], 'write' => $meta['write'],
            'container' => $ctx['tgt_container'], 'name' => '(order)', 'source_name' => null,
            'url' => $this->endpointUrl( $this->tgt, $e['area'], $ctx['tgt_container'], $e['endpoint'] ),
            'query' => $this->endpointQuery( $e['area'], $e['endpoint'] ),
            'position' => preg_match('/-(pre|post)$/', $e['endpoint'], $m) ? $m[1] : null,
            'target_id' => null, 'target_hash' => null, 'body' => null, 'secrets' => array(),
            'sequence' => array_map( function($n) use( $meta ){ return $this->mapper->mapName( $meta['endpoint'], $n ); }, $sequence ),
            'reason' => 'order differs' );
        $op['blocked'] = $this->deviceFolderBlock( $ctx ) ?: $this->writeBlock( $meta, $e['area'] );
        return $this->addOp( $this->applyExceptions( $op ) );
    }

    ####################################################################################################################
    # exceptions: what a sync leaves alone
    ####################################################################################################################

    const EXCEPTIONS_SCHEMA = 'pan-os-php-scm-sync-exceptions';

    /**
     * values that belong to a tenant and must not follow another tenant - applied when source and target are two
     * different tenants ( option default_exceptions )
     */
    public static function defaultExceptions()
    {
        return array(
            array( 'id' => 'mu-infra-name', 'area' => 'mobile-users', 'endpoint' => 'mobile-agent-infrastructure-settings', 'field' => 'name',
                'note' => 'the GlobalProtect portal name belongs to the tenant' ),
            array( 'id' => 'mu-portal-hostname', 'area' => 'mobile-users', 'endpoint' => 'mobile-agent-infrastructure-settings', 'field' => 'portal_hostname',
                'note' => 'the GlobalProtect portal name belongs to the tenant' ),
            array( 'id' => 'mu-ip-pools', 'area' => 'mobile-users', 'endpoint' => 'mobile-agent-infrastructure-settings', 'field' => 'ip_pools',
                'note' => 'the mobile user IP pools belong to the tenant' ),
            array( 'id' => 'mu-auth-cie-tenant', 'area' => 'mobile-users', 'endpoint' => 'authentication-profiles', 'field' => 'method.cloud.region.tenant.tenant_id',
                'note' => 'the Cloud Identity Engine tenant of the profile belongs to the tenant' ),
            array( 'id' => 'mu-auth-cie-profile', 'area' => 'mobile-users', 'endpoint' => 'authentication-profiles', 'field' => 'method.cloud.region.tenant.profile.profile_id',
                'note' => 'the Cloud Identity Engine profile id belongs to the tenant' ),
            array( 'id' => 'rn-spn-name', 'area' => 'remote-networks', 'endpoint' => 'remote-networks', 'field' => 'spn_name',
                'note' => 'the SPN name is given by the bandwidth allocation of the tenant' ),
            array( 'id' => 'sc-spn-name', 'area' => 'service-connections', 'endpoint' => 'service-connections', 'field' => 'spn_name',
                'note' => 'the SPN name is given by the tenant' ),
        );
    }

    /**
     * the rules of an exceptions file: {"schema": "pan-os-php-scm-sync-exceptions", "version": 1, "exceptions": [ rule, … ]}
     * rule: area, container ( "folder:<name>", "snippet:<name>" or the name ), endpoint, name - each optional, * as
     * wildcard; without "field" every matching entry is left alone ( its operation is blocked ); with "field" ( a path
     * as the plan shows it, e.g. "spn_name", "protocol.bgp", "ip_pools" ) the entry is synced but that field keeps the
     * value of the target; "create": what a field rule does with a new entry - "send" ( default: the value of the
     * source is sent and the operation says so ), "remove" ( the field is left out ), "block"; "note": why
     * @return array rules
     */
    public static function readExceptions( $file )
    {
        $j = is_readable($file) ? json_decode( (string)file_get_contents($file), TRUE ) : null;
        if( !is_array($j) || ( $j['schema'] ?? null ) !== self::EXCEPTIONS_SCHEMA || !isset($j['exceptions']) || !is_array($j['exceptions']) )
            derr( "exceptions=" . $file . " is not an exceptions file ({\"schema\": \"" . self::EXCEPTIONS_SCHEMA . "\", \"exceptions\": [ … ]})", null, FALSE );
        $rules = array();
        foreach( $j['exceptions'] as $n => $r )
        {
            $at = "exceptions=" . $file . ", rule " . ( $n + 1 ) . ": ";
            if( !is_array($r) )
                derr( $at . "not an object", null, FALSE );
            $rule = array();
            foreach( array('area', 'container', 'endpoint', 'name', 'field', 'create', 'note') as $k )
                if( isset($r[$k]) && $r[$k] !== '' )
                {
                    if( !is_string($r[$k]) )
                        derr( $at . "'" . $k . "' must be a text", null, FALSE );
                    $rule[$k] = $r[$k];
                }
            if( count( array_diff( array_keys($r), array('area', 'container', 'endpoint', 'name', 'field', 'create', 'note') ) ) > 0 )
                derr( $at . "unknown key '" . implode( "', '", array_diff( array_keys($r), array('area', 'container', 'endpoint', 'name', 'field', 'create', 'note') ) ) . "'", null, FALSE );
            if( count( array_intersect( array_keys($rule), array('area', 'container', 'endpoint', 'name', 'field') ) ) == 0 )
                derr( $at . "names nothing (area, container, endpoint, name or field)", null, FALSE );
            if( isset($rule['create']) && ( !isset($rule['field']) || !in_array($rule['create'], array('send', 'remove', 'block'), TRUE) ) )
                derr( $at . "'create' is send, remove or block and belongs to a rule with 'field'", null, FALSE );
            $rules[] = $rule;
        }
        return $rules;
    }

    /** * as wildcard, the rest literal ( a path may hold [ ] ) */
    private static function wild( $pattern, $text )
    {
        return (bool)preg_match( '/^' . str_replace( '\\*', '.*', preg_quote( (string)$pattern, '/' ) ) . '$/s', (string)$text );
    }

    /** a field rule covers the path itself and everything below it: "ip_pools" covers "ip_pools[a].ip_pool" */
    private static function fieldCovers( $field, $path )
    {
        return self::wild( $field, $path ) || self::wild( $field . '.*', $path ) || self::wild( $field . '[*', $path );
    }

    private function ruleFor( $rule, $op )
    {
        if( isset($rule['area']) && !self::wild( $rule['area'], $op['area'] ) )
            return FALSE;
        if( isset($rule['endpoint']) && !self::wild( $rule['endpoint'], $op['endpoint'] ) && !self::wild( $rule['endpoint'], $op['endpoint_key'] ) )
            return FALSE;
        if( isset($rule['container']) )
        {
            $c = (string)$op['container'];
            if( !self::wild( $rule['container'], $c ) && !self::wild( $rule['container'], strpos($c, ':') !== FALSE ? substr($c, strpos($c, ':') + 1) : $c ) )
                return FALSE;
        }
        if( isset($rule['name']) && !self::wild( $rule['name'], $op['name'] ) && !self::wild( $rule['name'], (string)( $op['source_name'] ?? '' ) ) )
            return FALSE;
        return TRUE;
    }

    private static function ruleText( $rule )
    {
        return ( !empty($rule['default']) ? "built-in exception" : "exception" ) . ( isset($rule['note']) ? " (" . $rule['note'] . ")" : "" );
    }

    /**
     * an operation after the exceptions: left alone as a whole ( blocked ), or sent with the excepted fields at the
     * value of the target
     * @param array|null $changes the field changes of an update
     * @param array|null $tgtObj the entry of the target of an update
     */
    private function applyExceptions( $op, $changes = null, $tgtObj = null )
    {
        $fieldRules = array();
        foreach( $this->exceptionRules as $i => $rule )
        {
            if( !$this->ruleFor( $rule, $op ) )
                continue;
            if( isset($rule['field']) )
            {
                $fieldRules[$i] = $rule;
                continue;
            }
            $this->exceptionRules[$i]['used']++;
            // exception_hits: which rule ( its place in "exceptions" of the plan ) did what to this operation
            $op['exception_hits'][] = array( 'rule' => $i, 'fields' => array() );
            if( $op['blocked'] === null )
                $op['blocked'] = self::ruleText( $rule ) . ": the entry is left alone";
            return $op;
        }
        if( count($fieldRules) == 0 || $op['blocked'] !== null || !is_array($op['body']) )
            return $op;

        if( $op['action'] === 'update' && is_array($changes) && is_array($tgtObj) )
        {
            $kept = array(); $rest = array(); $why = array();
            foreach( $changes as $c )
            {
                $hit = null;
                foreach( $fieldRules as $i => $rule )
                    if( self::fieldCovers( $rule['field'], $c['path'] ) )
                    {
                        $hit = $i;
                        break;
                    }
                if( $hit === null )
                    $rest[] = $c['path'];
                else
                {
                    $kept[] = $c['path'];
                    $why[$hit][] = $c['path'];
                }
            }
            if( count($kept) == 0 )
                return $op;
            foreach( $why as $i => $paths )
            {
                $this->exceptionRules[$i]['used']++;
                $op['exception_hits'][] = array( 'rule' => $i, 'fields' => $paths );
            }
            $text = self::ruleText( $this->exceptionRules[ array_keys($why)[0] ] );
            $list = implode( ", ", array_slice( $kept, 0, 6 ) ) . ( count($kept) > 6 ? ", …" : "" );
            if( count($rest) == 0 )
            {
                $op['blocked'] = $text . ": only fields that keep the value of the target differ (" . $list . ")";
                return $op;
            }
            // the body is the entry of the source: the excepted fields get the value of the target. A plain path is
            // set where it is; a path inside a list of named entries ( ip_pools[<name>].… ) can only be kept with its
            // whole top field - not when another change of that field is to be sent
            $top = function( $path ) { return preg_split( '/[.\[]/', $path )[0]; };
            foreach( $kept as $path )
            {
                if( strpos( $path, '[' ) === FALSE )
                {
                    $seg = explode( ".", $path ); $found = TRUE; $v = $tgtObj;
                    foreach( $seg as $x )
                    {
                        if( !is_array($v) || !array_key_exists( $x, $v ) )
                        {
                            $found = FALSE;
                            break;
                        }
                        $v = $v[$x];
                    }
                    $op['body'] = $found ? self::setPath( $op['body'], $seg, $v ) : self::unsetPath( $op['body'], $seg );
                    continue;
                }
                $t = $top( $path );
                foreach( $rest as $other )
                    if( $top( $other ) === $t )
                    {
                        $op['blocked'] = $text . ": '" . $path . "' keeps the value of the target, but '" . $other . "' of the same list is to change - "
                            . "this entry can not be sent in parts, change it in the target by hand";
                        return $op;
                    }
                if( array_key_exists( $t, $tgtObj ) )
                    $op['body'][$t] = $tgtObj[$t];
                else
                    unset( $op['body'][$t] );
            }
            $op['notes'][] = $text . ": " . $list . " keep" . ( count($kept) == 1 ? "s" : "" ) . " the value of the target";
            $op['excepted_fields'] = $kept;
            $op['reason'] = 'changed: ' . implode( ", ", array_slice( $rest, 0, 10 ) ) . ( count($rest) > 10 ? ", …" : "" );
            return $op;
        }

        if( $op['action'] === 'create' || $changes === null )
        {
            foreach( $fieldRules as $i => $rule )
            {
                // a rule that names one field ( no wildcard ): is it in the new entry?
                if( strpos( $rule['field'], '*' ) !== FALSE || strpos( $rule['field'], '[' ) !== FALSE )
                    continue;
                $seg = explode( ".", $rule['field'] ); $v = $op['body']; $found = TRUE;
                foreach( $seg as $x )
                {
                    if( !is_array($v) || !array_key_exists( $x, $v ) )
                    {
                        $found = FALSE;
                        break;
                    }
                    $v = $v[$x];
                }
                if( !$found )
                    continue;
                $this->exceptionRules[$i]['used']++;
                $op['exception_hits'][] = array( 'rule' => $i, 'fields' => array( $rule['field'] ) );
                $how = $rule['create'] ?? 'send';
                if( $how === 'block' )
                {
                    $op['blocked'] = self::ruleText( $rule ) . ": a new entry with '" . $rule['field'] . "' is not created";
                    return $op;
                }
                if( $how === 'remove' )
                {
                    $op['body'] = self::unsetPath( $op['body'], $seg );
                    $op['notes'][] = self::ruleText( $rule ) . ": '" . $rule['field'] . "' is left out of the new entry";
                }
                else
                    $op['notes'][] = self::ruleText( $rule ) . ": the new entry is sent with '" . $rule['field'] . "' of the source"
                        . ( is_scalar($v) ? " (" . $v . ")" : "" ) . " - check that it fits the target";
            }
        }
        return $op;
    }

    /**
     * reason why an endpoint is not written, or null
     */
    /** Enterprise DLP: a missing custom object is created only when the plan was made with allow-dlp */
    const DLP_NOT_ALLOWED = "Enterprise DLP: creates a custom object in the target tenant - a data profile can not be deleted any more once it exists (option allow-dlp)";

    private function writeBlock( $meta, $area, $action = 'create' )
    {
        if( $area == SCMPrismaAccessExport::AREA_DLP && $meta['write'] == 'dlp' )
        {
            // only a missing custom object is created: a data profile can not be deleted any more once it exists, and an
            // object of the target tenant is never overwritten by the one of another tenant
            if( $action == 'update' )
                return "Enterprise DLP: an object the target tenant has is not overwritten (only missing objects are created) - compare and change it there";
            if( $action != 'create' )
                return "Enterprise DLP: nothing is deleted or moved (only missing objects are created)";
            return empty($this->options['allow_dlp']) ? self::DLP_NOT_ALLOWED : null;
        }
        if( $meta['endpoint'] == 'config/devices' )
            return "device onboarding / folder assignment is done in Strata Cloud Manager device management (not by the config API)";
        if( $meta['write'] == 'none' )
            return "read-only / documentation endpoint";
        if( $area == SCMPrismaAccessExport::AREA_PB )
            return "Prisma Browser sync not implemented yet (rule / section API, draft publish)";
        if( $area == SCMPrismaAccessExport::AREA_INFRA && $meta['singleton'] && !$this->options['allow_infra'] )
            return "infrastructure setting - changes are disruptive (option allow-infra)";
        if( $area == SCMPrismaAccessExport::AREA_CONFIG && !$this->options['allow_network'] )
        {
            $base = preg_replace('/^config\//', '', $meta['endpoint']);
            foreach( SCMPrismaAccessExport::getConfigTypes() as $t )
                if( $t['name'] == $base && in_array($t['group'], array('network', 'device'), TRUE) )
                    return "NGFW " . $t['group'] . " setting (interfaces, routing, device settings) - changes can interrupt traffic (option allow-network)";
        }
        return null;
    }

    public static function objectHash( $obj, $meta )
    {
        $n = SCMPrismaAccessCompare::normalizeValue( $obj, "", $meta['ignore'], is_array($meta['ordered']) ? $meta['ordered'] : array() );
        return sha1( json_encode($n) );
    }

    ////////////////////////////////////////////////////////////////////////////////
    // dependencies

    /**
     * every create / update: referenced objects must exist in the target, be created by the plan, or be added
     * from the source (dependency); otherwise warning (predefined / inherited objects are not exported)
     */
    private function resolveDependencies()
    {
        $queue = array_keys($this->ops);
        while( count($queue) > 0 )
        {
            $id = array_shift($queue);
            $op = $this->ops[$id];
            if( !in_array($op['action'], array('create', 'update'), TRUE) || !is_array($op['body']) )
                continue;
            $meta = SCMPrismaAccessExport::endpointMeta( $op['area'], $op['endpoint'] );

            //config objects in a folder / snippet that the plan creates
            if( $op['container'] !== null )
            {
                list($kind, $cname) = explode(":", $op['container'], 2);
                $dep = $this->plannedCreate( SCMPrismaAccessExport::AREA_CONFIG, $kind == 'folder' ? 'folders' : 'snippets', $cname );
                if( $dep !== null && $dep !== $id )
                    $this->ops[$id]['depends_on'][] = $dep;
            }
            //folders: parent folder / attached snippets created by the plan
            if( $op['endpoint_key'] == 'config/folders' )
            {
                foreach( array_merge( array( isset($op['body']['parent']) ? $op['body']['parent'] : null ), (array)( isset($op['body']['snippets']) ? $op['body']['snippets'] : array() ) ) as $i => $ref )
                {
                    if( !is_string($ref) )
                        continue;
                    $dep = $this->plannedCreate( SCMPrismaAccessExport::AREA_CONFIG, $i == 0 ? 'folders' : 'snippets', $ref );
                    if( $dep !== null && $dep !== $id )
                        $this->ops[$id]['depends_on'][] = $dep;
                }
            }

            foreach( $meta['refs'] as $path => $targetEndpoint )
            {
                foreach( self::valuesAt( $op['body'], explode(".", $path) ) as $refName )
                {
                    if( !is_string($refName) || $refName === "" )
                        continue;
                    list($rArea, $rEndpoint) = explode("/", $targetEndpoint, 2);
                    //self reference (backup_SC) handled by splitBackupSC
                    if( $this->targetHas($rArea, $rEndpoint, $refName, $op['container']) )
                    {
                        $dep = $this->plannedCreate( $rArea, $rEndpoint, $refName );
                        if( $dep !== null && $dep !== $id )
                            $this->ops[$id]['depends_on'][] = $dep;
                        continue;
                    }
                    $added = $this->addDependencyFromSource( $rArea, $rEndpoint, $refName, $op );
                    if( $added !== null )
                    {
                        $this->ops[$id]['depends_on'][] = $added;
                        $queue[] = $added;
                    }
                    else
                        $this->ops[$id]['notes'][] = "reference " . $path . " = '" . $refName . "' not found in source / target export (predefined or inherited?)";
                }
            }
            $this->ops[$id]['depends_on'] = array_values( array_unique($this->ops[$id]['depends_on']) );
        }
    }

    /**
     * object exists in the target export (any container of the endpoint) or is created / kept by the plan
     */
    private function targetHas( $area, $endpoint, $name, $container )
    {
        if( $this->plannedCreate($area, $endpoint, $name) !== null )
            return true;
        foreach( $this->tgt['index'] as $k => $e )
        {
            list($a, , $ep) = explode("|", $k, 3);
            if( $a !== $area || preg_replace('/-(pre|post)$/', '', $ep) !== $endpoint )
                continue;
            list(, $c, ) = explode("|", $k, 3);
            $objects = $this->sideObjects( $this->tgt, $area, $c === "" ? null : $c, $ep );
            if( isset($objects[$name]) )
            {
                //an object that the plan deletes does not count
                return !isset($this->opIndex[ $this->opKey($area, $c === "" ? null : $c, $ep, $name . "|delete") ]);
            }
        }
        return false;
    }

    private function plannedCreate( $area, $endpoint, $name )
    {
        foreach( $this->ops as $id => $op )
            if( $op['action'] == 'create' && $op['area'] == $area && preg_replace('/-(pre|post)$/', '', $op['endpoint']) == $endpoint && $op['name'] === $name )
                return $id;
        return null;
    }

    private function addDependencyFromSource( $area, $endpoint, $tgtName, $referrer )
    {
        //source name of a target name: reverse name map lookup is not needed for unmapped names
        foreach( $this->src['index'] as $k => $e )
        {
            list($a, $c, $ep) = explode("|", $k, 3);
            if( $a !== $area || preg_replace('/-(pre|post)$/', '', $ep) !== $endpoint )
                continue;
            $objects = $this->sideObjects( $this->src, $area, $c === "" ? null : $c, $ep );
            foreach( $objects as $srcName => $obj )
            {
                if( $this->mapper->mapName( $area . "/" . $endpoint, (string)$srcName ) !== $tgtName )
                    continue;
                $meta = SCMPrismaAccessExport::endpointMeta( $area, $ep );
                $tgtContainer = $c === "" ? null : $c;
                if( $tgtContainer !== null )
                {
                    list($kind, $cname) = explode(":", $tgtContainer, 2);
                    if( isset($this->mapper->containerMap[$cname]) )
                        $tgtContainer = $kind . ":" . $this->mapper->containerMap[$cname];
                }
                $ctx = array( 'entry' => array( 'area' => $area, 'endpoint' => $ep ), 'meta' => $meta,
                    'src_container' => $c === "" ? null : $c, 'tgt_container' => $tgtContainer );
                return $this->planCreate( $ctx, (string)$srcName, 'dependency of ' . $referrer['id'] . ' (' . $referrer['endpoint'] . ' ' . $referrer['name'] . ')' );
            }
        }
        return null;
    }

    /**
     * delete only if no remaining target object references the object
     */
    private function checkDeletes()
    {
        $referenced = array();
        foreach( $this->tgt['index'] as $k => $e )
        {
            list($area, $c, $ep) = explode("|", $k, 3);
            $meta = SCMPrismaAccessExport::endpointMeta( $area, $ep );
            if( count($meta['refs']) == 0 )
                continue;
            foreach( $this->sideObjects( $this->tgt, $area, $c === "" ? null : $c, $ep ) as $name => $obj )
            {
                //deleted objects do not reference anything any more, updated objects reference what their new body says
                if( isset($this->opIndex[ $this->opKey($area, $c === "" ? null : $c, $ep, $name . "|delete") ])
                    || isset($this->opIndex[ $this->opKey($area, $c === "" ? null : $c, $ep, $name . "|update") ]) )
                    continue;
                foreach( $meta['refs'] as $path => $targetEndpoint )
                    foreach( self::valuesAt( $obj, explode(".", $path) ) as $refName )
                        if( is_string($refName) )
                            $referenced[$targetEndpoint][$refName][] = $meta['endpoint'] . " " . $name;
            }
        }
        //objects that the plan creates / updates reference as well
        foreach( $this->ops as $op )
        {
            if( !in_array($op['action'], array('create', 'update'), TRUE) || !is_array($op['body']) )
                continue;
            $meta = SCMPrismaAccessExport::endpointMeta( $op['area'], $op['endpoint'] );
            foreach( $meta['refs'] as $path => $targetEndpoint )
                foreach( self::valuesAt( $op['body'], explode(".", $path) ) as $refName )
                    if( is_string($refName) )
                        $referenced[$targetEndpoint][$refName][] = $op['endpoint_key'] . " " . $op['name'] . " (" . $op['id'] . ")";
        }
        foreach( $this->ops as $id => $op )
        {
            if( $op['action'] != 'delete' || $op['blocked'] !== null )
                continue;
            $ek = preg_replace('/-(pre|post)$/', '', $op['endpoint_key']);
            if( isset($referenced[$ek][$op['name']]) )
                $this->ops[$id]['blocked'] = "still referenced by " . implode(", ", array_slice(array_unique($referenced[$ek][$op['name']]), 0, 5));
        }
    }

    /**
     * service connections created together and referencing each other as backup_SC: create without backup_SC,
     * set it afterwards (phase follow-up)
     */
    private function splitBackupSC()
    {
        foreach( $this->ops as $id => $op )
        {
            if( $op['action'] != 'create' || $op['endpoint_key'] != 'service-connections/service-connections' || empty($op['body']['backup_SC']) )
                continue;
            $backup = $op['body']['backup_SC'];
            if( $this->plannedCreate( 'service-connections', 'service-connections', $backup ) === null )
                continue;
            $follow = $op;
            unset( $follow['id'] );
            $follow['action'] = 'update';
            $follow['phase'] = self::PHASE_FOLLOWUP;
            $follow['name'] = $op['name'];
            $follow['body'] = $op['body'];
            $follow['reason'] = 'set backup_SC after all service connections exist';
            $follow['depends_on'] = array( $id, $this->plannedCreate( 'service-connections', 'service-connections', $backup ) );
            $follow['target_id'] = null;
            $follow['created_by'] = $id;
            unset( $this->ops[$id]['body']['backup_SC'] );
            $this->ops[$id]['notes'][] = "backup_SC '" . $backup . "' is set by a follow-up operation";
            $k = $this->opKey( $follow['area'], $follow['container'], $follow['endpoint'], $follow['name'] . "|followup" );
            $follow['id'] = sprintf("op-%04d", count($this->ops) + 1);
            $follow += array( 'enabled' => true, 'notes' => array() );
            $this->ops[$follow['id']] = $follow;
            $this->opIndex[$k] = $follow['id'];
        }
    }

    /**
     * phase, then area order, folders by hierarchy depth, then endpoint order; deletes in reverse
     */
    private function sortOps()
    {
        $areaPos = array_flip( SCMPrismaAccessExport::AREAS );
        $endpointPos = array();
        $i = 0;
        $exp = new SCMPrismaAccessExport( null, "", "/tmp" );
        foreach( $exp->getAllEndpoints() as $e )
            $endpointPos[$e['area'] . "/" . $e['name']] = $e['order'];
        //snippets before folders: a new folder can be created with new snippets attached
        $endpointPos['config/snippets'] = -0.5;
        $endpointPos['config/folders'] = 0;
        foreach( SCMPrismaAccessExport::getConfigTypes() as $t )
            $endpointPos['config/' . $t['name']] = $t['order'];

        $depth = array();
        $hierarchy = $this->tgtHierarchy();
        foreach( $hierarchy as $name => $d )
            $depth[$name] = $d;

        $rank = function( $op ) use( $areaPos, $endpointPos, $depth ) {
            $ep = preg_replace('/-(pre|post)$/', '', $op['endpoint_key']);
            $r = array(
                isset($areaPos[$op['area']]) ? $areaPos[$op['area']] : 99,
                isset($endpointPos[$ep]) ? $endpointPos[$ep] : 50,
            );
            //folders: parents first
            if( $op['endpoint_key'] == 'config/folders' && is_array($op['body']) )
                $r[] = isset($op['body']['parent']) && isset($depth[$op['body']['parent']]) ? $depth[$op['body']['parent']] + 1 : 0;
            else
                $r[] = 0;
            return $r;
        };
        $ops = array_values($this->ops);
        usort( $ops, function($a, $b) use( $rank ) {
            if( $a['phase'] != $b['phase'] )
                return $a['phase'] - $b['phase'];
            $ra = $rank($a);
            $rb = $rank($b);
            $cmp = $ra <=> $rb;
            if( $a['phase'] == self::PHASE_DELETE )
                $cmp = -$cmp;
            return $cmp != 0 ? $cmp : strcmp($a['id'], $b['id']);
        } );
        //dependencies must come first: move an op behind its dependencies (stable)
        $pos = array();
        foreach( $ops as $i => $op )
            $pos[$op['id']] = $i;
        $changed = true;
        $guard = 0;
        while( $changed && $guard++ < 1000 )
        {
            $changed = false;
            foreach( $ops as $i => $op )
            {
                foreach( $op['depends_on'] as $dep )
                {
                    if( isset($pos[$dep]) && $pos[$dep] > $i )
                    {
                        $moved = $ops[$pos[$dep]];
                        array_splice( $ops, $pos[$dep], 1 );
                        array_splice( $ops, $i, 0, array($moved) );
                        $pos = array();
                        foreach( $ops as $j => $o )
                            $pos[$o['id']] = $j;
                        $changed = true;
                        break 2;
                    }
                }
            }
        }
        $this->ops = array();
        $seq = 1;
        foreach( $ops as $op )
        {
            $op['seq'] = $seq++;
            $this->ops[$op['id']] = $op;
        }
    }

    private function tgtHierarchy()
    {
        $depth = array();
        foreach( array( $this->tgt['dir'], $this->src['dir'] ) as $dir )
        {
            $file = $dir . "/config/hierarchy.json";
            if( !is_readable($file) )
                continue;
            $h = json_decode( file_get_contents($file), TRUE );
            foreach( (array)$h['folders'] as $f )
                if( !isset($depth[$f['name']]) )
                    $depth[$f['name']] = $f['depth'];
        }
        return $depth;
    }

    public function planSummary()
    {
        $s = array( 'operations' => 0, 'enabled' => 0, 'blocked' => 0, 'by_action' => array(), 'by_area' => array() );
        foreach( $this->ops as $op )
        {
            $s['operations']++;
            if( $op['blocked'] !== null )
                $s['blocked']++;
            elseif( $op['enabled'] )
                $s['enabled']++;
            $s['by_action'][$op['action']] = ( isset($s['by_action'][$op['action']]) ? $s['by_action'][$op['action']] : 0 ) + 1;
            $s['by_area'][$op['area']] = ( isset($s['by_area'][$op['area']]) ? $s['by_area'][$op['area']] : 0 ) + 1;
        }
        $s['conflicts'] = count($this->conflicts);
        return $s;
    }

    ////////////////////////////////////////////////////////////////////////////////
    // output

    public static function writePlan( $plan, $outDir, $suffix = "" )
    {
        if( !is_dir($outDir) && !mkdir($outDir, 0700, TRUE) )
            derr( "not possible to create " . $outDir, null, FALSE );
        file_put_contents( $outDir . "/plan" . $suffix . ".json", json_encode( $plan, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) . "\n" );
        file_put_contents( $outDir . "/PLAN_REPORT" . $suffix . ".md", self::planMarkdown($plan, "plan" . $suffix . ".json") );
    }

    private static function cell( $v, $len = 80 )
    {
        $s = str_replace( array("|", "\n"), array("\\|", " "), (string)$v );
        return mb_strlen($s) > $len ? mb_substr($s, 0, $len) . "…" : $s;
    }

    public static function planMarkdown( $plan, $planFile = "plan.json" )
    {
        $md = "# Sync plan – " . $plan['source']['tsg_id'] . " (" . $plan['source']['side'] . ") → " . $plan['target']['tsg_id'] . " (" . $plan['target']['side'] . ")\n\n";
        $md .= "| | |\n|---|---|\n";
        $md .= "| mode | **" . $plan['mode'] . "** |\n";
        $md .= "| source | TSG " . $plan['source']['tsg_id'] . ", export " . $plan['source']['created_at'] . " |\n";
        $md .= "| target | TSG " . $plan['target']['tsg_id'] . ", export " . $plan['target']['created_at'] . " |\n";
        $md .= "| options | allow-delete " . ( $plan['options']['allow_delete'] ? "yes" : "no" ) . ", allow-infra " . ( $plan['options']['allow_infra'] ? "yes" : "no" ) . ", allow-network " . ( !empty($plan['options']['allow_network']) ? "yes" : "no" ) . ", allow-dlp " . ( !empty($plan['options']['allow_dlp']) ? "yes" : "no" ) . " |\n";
        $md .= "| created | " . $plan['created_at'] . " |\n\n";
        $s = $plan['summary'];
        $md .= "**" . $s['operations'] . " operations**: " . $s['enabled'] . " to execute, " . $s['blocked'] . " blocked";
        foreach( $s['by_action'] as $a => $n )
            $md .= " · " . $a . " " . $n;
        $md .= ( $s['conflicts'] > 0 ? " · **" . $s['conflicts'] . " conflicts** (merge, not sent)" : "" ) . "\n\n";
        $md .= "Nothing is sent by creating this plan. Review it, set `\"enabled\": false` in `" . $planFile . "` for operations you do not want, then run `pan-os-php type=scm-sync apply` (dry-run first).\n\n";

        $used = array_filter( $plan['exceptions'] ?? array(), function($r){ return $r['used'] > 0; } );
        if( count($used) > 0 )
        {
            $md .= "## Exceptions that took effect\n\n| rule | area | container | endpoint | name | field | operations | note |\n|---|---|---|---|---|---|---|---|\n";
            foreach( $used as $r )
                $md .= "| " . ( $r['default'] ? "built-in" : "own" ) . " | " . self::cell($r['area'] ?? '') . " | " . self::cell($r['container'] ?? '') . " | " . self::cell($r['endpoint'] ?? '', 40)
                    . " | " . self::cell($r['name'] ?? '', 40) . " | " . self::cell($r['field'] ?? '(whole entry)', 50) . " | " . $r['used'] . " | " . self::cell($r['note'] ?? '', 100) . " |\n";
            $md .= "\n";
        }

        $blocked = array_filter( $plan['operations'], function($o){ return $o['blocked'] !== null; } );
        if( count($blocked) > 0 )
        {
            $md .= "## Blocked operations\n\n| op | action | area | container | endpoint | name | reason |\n|---|---|---|---|---|---|---|\n";
            foreach( $blocked as $o )
                $md .= "| " . $o['id'] . " | " . $o['action'] . " | " . $o['area'] . " | " . self::cell($o['container']) . " | " . $o['endpoint'] . " | " . self::cell($o['name'], 40) . " | " . self::cell($o['blocked'], 120) . " |\n";
            $md .= "\n";
        }
        $md .= "## Operations in execution order\n\n| # | op | action | area | container | endpoint | name | reason | depends on | notes |\n|---|---|---|---|---|---|---|---|---|---|\n";
        foreach( $plan['operations'] as $o )
        {
            if( $o['blocked'] !== null )
                continue;
            $notes = $o['notes'];
            if( count($o['secrets']) > 0 )
                $notes[] = "secrets from " . implode(", ", array_unique(array_map( function($x){ return $x['list']; }, $o['secrets'] )));
            if( isset($o['sequence']) )
                $notes[] = "order: " . implode(" → ", $o['sequence']);
            $md .= "| " . $o['seq'] . " | " . $o['id'] . ( $o['enabled'] ? "" : " (disabled)" ) . " | " . $o['action'] . " | " . $o['area'] . " | " . self::cell($o['container']) . " | " . $o['endpoint']
                . " | " . self::cell($o['name'], 40) . ( $o['source_name'] !== null && $o['source_name'] !== $o['name'] ? " (source: " . self::cell($o['source_name'], 30) . ")" : "" )
                . " | " . self::cell($o['reason'], 60) . " | " . implode(", ", $o['depends_on']) . " | " . self::cell(implode("; ", $notes), 120) . " |\n";
        }
        if( count($plan['conflicts']) > 0 )
        {
            $md .= "\n## Conflicts (merge – changed on both sides, not sent)\n\n| area | container | endpoint | name | fields |\n|---|---|---|---|---|\n";
            foreach( $plan['conflicts'] as $c )
                $md .= "| " . $c['area'] . " | " . self::cell($c['container']) . " | " . $c['endpoint'] . " | " . self::cell($c['name'], 40) . " | " . self::cell(implode(", ", $c['fields']), 120) . " |\n";
        }
        if( count($plan['warnings']) > 0 )
        {
            $md .= "\n## Warnings\n\n";
            foreach( array_slice($plan['warnings'], 0, 100) as $w )
                $md .= "- " . $w . "\n";
        }
        return $md;
    }

    ////////////////////////////////////////////////////////////////////////////////
    // apply

    /**
     * @param PanSCMAPIConnector $connector target tenant
     * @param array $opts execute (bool), continue_on_error, push, ops (null | list of op ids), source_dir (override)
     * @return array apply log
     */
    /** opts['progress']: callable( $result, $n, $total ) after every operation (live output while executing) */
    private static function progress( $opts, $res, $n, $total )
    {
        if( isset($opts['progress']) && is_callable($opts['progress']) )
            call_user_func( $opts['progress'], $res, $n, $total );
    }

    public static function apply( $connector, $plan, $opts )
    {
        $opts += array( 'execute' => false, 'continue_on_error' => false, 'push' => false, 'ops' => null, 'source_dir' => null, 'skip_hash_check' => false,
            'cross_tenant' => false );
        $msg = self::crossTenant( $plan['source']['tsg_id'] ?? null, $plan['target']['tsg_id'] ?? null, $opts['cross_tenant'] );
        if( $msg !== null )
            derr( $msg, null, FALSE );
        $sourceDir = $opts['source_dir'] !== null ? $opts['source_dir'] : $plan['source']['dir'];
        $sync = new SCMPrismaAccessSync( array( 'entries' => array() ) );
        $log = array( 'tool' => 'pan-os-php scm_pa_sync.php apply', 'started_at' => date('c'), 'execute' => $opts['execute'],
            'target_tsg' => $plan['target']['tsg_id'], 'results' => array(), 'push' => null );

        //ids of objects in the target: from the plan + created objects
        $ids = array();
        foreach( $plan['operations'] as $op )
            if( $op['target_id'] !== null )
                $ids[ $op['area'] . "|" . $op['endpoint'] . "|" . $op['container'] . "|" . $op['name'] ] = $op['target_id'];
        foreach( self::targetIdIndex($plan['target']['dir']) as $k => $id )
            if( !isset($ids[$k]) )
                $ids[$k] = $id;

        // Enterprise DLP: "<endpoint>:<key>" => id in the target tenant - of its export, of the objects created in this
        // run, and ( only when neither knows it ) of the tenant itself
        $dlpIds = null;
        $dlpLive = array();
        $dlpIdOf = function( $ref, $live ) use ( &$dlpIds, &$dlpLive, $connector, $plan ) {
            if( $dlpIds === null )
                $dlpIds = array_flip( array_map( 'strval', SCMPrismaAccessExport::dlpNamesOfExport( $plan['target']['dir'] ) ) );
            if( isset($dlpIds[$ref]) )
                return $dlpIds[$ref];
            if( !$live )
                return null;
            list($ep) = explode( ':', $ref, 2 );
            if( !array_key_exists($ep, $dlpLive) )
                $dlpLive[$ep] = self::dlpLiveIds( $connector, $plan['target']['tsg_id'], $ep );
            return is_array($dlpLive[$ep]) && isset($dlpLive[$ep][$ref]) ? $dlpLive[$ep][$ref] : null;
        };

        $done = array();
        $failed = false;
        $folders = array();
        foreach( $plan['operations'] as $op )
        {
            $res = array( 'op' => $op['id'], 'action' => $op['action'], 'endpoint' => $op['endpoint_key'], 'container' => $op['container'], 'name' => $op['name'] );
            if( $op['blocked'] !== null || !$op['enabled'] || ( $opts['ops'] !== null && !in_array($op['id'], $opts['ops'], TRUE) ) )
            {
                $res['status'] = $op['blocked'] !== null ? 'blocked' : 'skipped';
                $log['results'][] = $res;
                self::progress( $opts, $res, count($log['results']), count($plan['operations']) );
                continue;
            }
            foreach( $op['depends_on'] as $dep )
                if( !isset($done[$dep]) )
                {
                    $res['status'] = 'skipped';
                    $res['message'] = 'dependency ' . $dep . ' not executed';
                }
            if( isset($res['status']) || ( $failed && !$opts['continue_on_error'] ) )
            {
                $res['status'] = isset($res['status']) ? $res['status'] : 'skipped';
                $log['results'][] = $res;
                self::progress( $opts, $res, count($log['results']), count($plan['operations']) );
                continue;
            }

            $meta = SCMPrismaAccessExport::endpointMeta( $op['area'], $op['endpoint'] );
            $base = self::absoluteUrl( $connector, $op['url'] );
            $idKey = $op['area'] . "|" . $op['endpoint'] . "|" . $op['container'] . "|" . $op['name'];
            $targetId = isset($ids[$idKey]) ? $ids[$idKey] : $op['target_id'];
            $query = isset($op['query']) ? $op['query'] : array();
            $qs = function( $extra = array() ) use( $query ) {
                $all = array_merge( $query, $extra );
                return count($all) > 0 ? "?" . http_build_query( $all, '', '&', PHP_QUERY_RFC3986 ) : "";
            };

            $body = null;
            $opSecrets = array();
            if( $op['body'] !== null )
            {
                $body = $sync->resolveSecrets( $op['body'], $op['secrets'], $sourceDir, $missing );
                // the cleartext of this operation: never in the log, also not inside an error text of the API
                if( $missing === null )
                    foreach( $op['secrets'] as $x )
                    {
                        $v = $body;
                        foreach( explode( ".", $x['path'] ) as $seg )
                            $v = is_array($v) && array_key_exists( $seg, $v ) ? $v[$seg] : null;
                        if( is_string($v) && strlen($v) >= 4 )
                            $opSecrets[] = $v;
                    }
                if( $missing !== null )
                {
                    $res['status'] = 'failed';
                    $res['message'] = 'secret missing: ' . $missing;
                    $log['results'][] = $res;
                self::progress( $opts, $res, count($log['results']), count($plan['operations']) );
                    $failed = true;
                    continue;
                }
            }

            // Enterprise DLP: the references of the body get the ids of the target tenant
            $isDlp = $op['area'] == SCMPrismaAccessExport::AREA_DLP;
            if( $isDlp && $body !== null )
            {
                if( $op['action'] != 'create' )
                {
                    $res['status'] = 'failed';
                    $res['message'] = 'Enterprise DLP: only missing objects are created';
                }
                else
                {
                    $unresolved = array();
                    $body = self::dlpFillRefs( $body, function( $ref ) use ( $dlpIdOf, $opts ) { return $dlpIdOf( $ref, $opts['execute'] ); }, $unresolved );
                    // dry-run: a reference the export of the target does not hold is looked up by the execute run
                    if( count($unresolved) > 0 && $opts['execute'] )
                    {
                        $res['status'] = 'failed';
                        $res['message'] = 'no id in the target tenant for: ' . implode( ', ', $unresolved ) . ' - nothing was sent for this object';
                    }
                    elseif( count($unresolved) > 0 )
                        $res['message'] = 'id looked up in the target tenant by the execute run: ' . implode( ', ', $unresolved );
                }
            }

            // Enterprise DLP: an object the target tenant has by now is not sent again. The tenant creates the DLP rule of a
            // data profile itself, with the name of the profile ( measured 2026-12-18: the POST of that rule is refused,
            // HTTP 400 ) - and a second run of a plan finds what the first one created
            if( $isDlp && !isset($res['status']) && $op['action'] == 'create' && $opts['execute'] )
            {
                $ref = $op['endpoint'] . ':' . $op['name'];
                if( !array_key_exists($op['endpoint'], $dlpLive) )
                    $dlpLive[$op['endpoint']] = self::dlpLiveIds( $connector, $plan['target']['tsg_id'], $op['endpoint'] );
                if( is_array($dlpLive[$op['endpoint']]) && isset($dlpLive[$op['endpoint']][$ref]) )
                {
                    $dlpIdOf( $ref, FALSE );
                    $dlpIds[$ref] = $ids[$idKey] = $dlpLive[$op['endpoint']][$ref];
                    $res['status'] = 'done';
                    $res['message'] = 'exists in the target tenant by now (created by the tenant with its data profile, or by an earlier run) - nothing sent; the next compare shows whether it is as in the source';
                    $res['requests'] = array();
                }
            }

            $requests = array();
            if( isset($res['status']) )
                $requests = array();
            elseif( $op['action'] == 'create' )
                $requests[] = array( 'POST', $base . $qs( $op['position'] !== null ? array( 'position' => $op['position'] ) : array() ), $body );
            elseif( $op['action'] == 'update' )
            {
                if( $meta['singleton'] )
                    $requests[] = array( 'PUT', $base . $qs(), $body );
                elseif( $targetId === null )
                {
                    $res['status'] = 'failed';
                    $res['message'] = 'no id for ' . $op['name'];
                }
                else
                    $requests[] = array( 'PUT', $base . "/" . rawurlencode($targetId) . $qs(), $body );
            }
            elseif( $op['action'] == 'delete' )
                $requests[] = array( 'DELETE', $base . "/" . rawurlencode($targetId) . $qs(), null );
            elseif( $op['action'] == 'move' )
            {
                $prev = null;
                foreach( $op['sequence'] as $name )
                {
                    $nk = $op['area'] . "|" . $op['endpoint'] . "|" . $op['container'] . "|" . $name;
                    $rid = isset($ids[$nk]) ? $ids[$nk] : null;
                    if( $rid === null )
                        continue;
                    $moveBody = $prev === null ? array( 'destination' => 'top', 'rulebase' => $op['position'] )
                        : array( 'destination' => 'after', 'rulebase' => $op['position'], 'destination_rule' => $prev );
                    //snippet rule base: no pre / post
                    if( $op['position'] === null )
                        unset( $moveBody['rulebase'] );
                    $requests[] = array( 'POST', $base . "/" . rawurlencode($rid) . ":move", $moveBody );
                    $prev = $rid;
                }
            }

            //hash check: the target object must still be as exported
            if( !$opts['skip_hash_check'] && $op['target_hash'] !== null && in_array($op['action'], array('update', 'delete'), TRUE) && !isset($res['status'])
                && ( $meta['singleton'] || ( $targetId !== null && strpos($targetId, "<new ") !== 0 ) ) )
            {
                $current = self::readTarget( $connector, ( $meta['singleton'] ? $base : $base . "/" . rawurlencode($targetId) ) . $qs(), $opts['execute'] );
                //the single GET can return other fields than the list query of the export (live: folders) -
                //read the object the same way as the export before reporting a conflict
                if( $current !== false && $current !== null && !$meta['singleton'] && self::objectHash($current, $meta) !== $op['target_hash'] )
                {
                    $listed = self::readTargetFromList( $connector, $op, $targetId );
                    if( $listed !== null )
                        $current = $listed;
                }
                if( $current !== false && $current !== null && self::objectHash($current, $meta) !== $op['target_hash'] )
                {
                    $res['status'] = 'conflict';
                    $res['message'] = 'target object changed since the export - re-export and re-plan';
                }
            }

            if( !isset($res['status']) )
            {
                $res['requests'] = array();
                foreach( $requests as $r )
                {
                    $line = array( 'method' => $r[0], 'url' => $r[1] );
                    if( !$opts['execute'] )
                    {
                        $line['dry_run'] = true;
                        $res['requests'][] = $line;
                        if( $op['action'] == 'create' )
                        {
                            $ids[$idKey] = "<new " . $op['id'] . ">";
                            if( $isDlp && $dlpIdOf( '', FALSE ) === null )
                                $dlpIds[$op['endpoint'] . ':' . $op['name']] = "<new " . $op['id'] . ">";
                        }
                        continue;
                    }
                    $sendBody = $r[2] === null ? false : json_encode( self::restoreEmptyObjects( $op['endpoint'], $r[2] ) );
                    $answer = $connector->sendSCMAPIRequest( $r[0], $r[1], $sendBody, FALSE );
                    $line['http_code'] = $answer['http_code'];
                    if( $answer['errors'] !== null )
                    {
                        $line['error'] = str_replace( $opSecrets, '(secret)', (string)SCMPrismaAccessExport::errorMessage( $answer['errors'] ) );
                        // Enterprise DLP: the answer as it came ( it names the field the API refuses )
                        if( $isDlp )
                            $line['answer'] = substr( (string)json_encode( isset($answer['json']) && $answer['json'] !== null ? $answer['json'] : $answer['errors'], JSON_UNESCAPED_SLASHES ), 0, 2000 );
                        $res['requests'][] = $line;
                        $res['status'] = 'failed';
                        break;
                    }
                    if( $op['action'] == 'create' && isset($answer['json']['id']) )
                    {
                        $ids[$idKey] = $answer['json']['id'];
                        $line['id'] = $answer['json']['id'];
                    }
                    if( $isDlp && $op['action'] == 'create' )
                    {
                        $ref = $op['endpoint'] . ':' . $op['name'];
                        $line['answer_fields'] = is_array($answer['json']) ? array_keys($answer['json']) : array();
                        // the answer names no id: read from the tenant ( the next object needs it )
                        if( !isset($line['id']) )
                        {
                            $live = self::dlpLiveIds( $connector, $plan['target']['tsg_id'], $op['endpoint'] );
                            if( is_array($live) && isset($live[$ref]) )
                                $line['id'] = $ids[$idKey] = $live[$ref];
                        }
                        // what the tenant creates along with it is read again when it is needed
                        $dlpLive = array();
                        if( isset($line['id']) )
                        {
                            $dlpIdOf( $ref, FALSE );
                            $dlpIds[$ref] = $line['id'];
                        }
                        else
                        {
                            $res['requests'][] = $line;
                            $res['status'] = 'failed';
                            $res['message'] = 'the object was created ( HTTP ' . $answer['http_code'] . ' ), but its id is not known: export the target tenant again and plan again - the objects after it are then created';
                            break;
                        }
                    }
                    $res['requests'][] = $line;
                }
                if( !isset($res['status']) )
                    $res['status'] = $opts['execute'] ? 'done' : 'dry-run';
            }

            if( $res['status'] == 'done' || $res['status'] == 'dry-run' )
            {
                $done[$op['id']] = true;
                $folders[ self::pushFolder($op) ] = true;
            }
            elseif( $res['status'] == 'failed' || $res['status'] == 'conflict' )
                $failed = true;
            $log['results'][] = $res;
                self::progress( $opts, $res, count($log['results']), count($plan['operations']) );
        }

        unset( $folders[""] );
        $log['folders'] = array_keys($folders);
        if( $opts['push'] && count($folders) > 0 )
            $log['push'] = self::push( $connector, array_keys($folders), $opts['execute'] );

        $counts = array();
        foreach( $log['results'] as $r )
            $counts[$r['status']] = ( isset($counts[$r['status']]) ? $counts[$r['status']] : 0 ) + 1;
        $log['summary'] = $counts;
        $log['finished_at'] = date('c');
        return $log;
    }

    /**
     * folder that has to be pushed for an operation
     */
    private static function pushFolder( $op )
    {
        if( $op['container'] !== null )
        {
            list($kind, $name) = explode(":", $op['container'], 2);
            return $kind == 'folder' ? $name : "";
        }
        $byArea = array( SCMPrismaAccessExport::AREA_RN => 'Remote Networks', SCMPrismaAccessExport::AREA_SC => 'Service Connections',
            SCMPrismaAccessExport::AREA_MU => 'Mobile Users', SCMPrismaAccessExport::AREA_INFRA => 'Prisma Access' );
        return isset($byArea[$op['area']]) ? $byArea[$op['area']] : "";
    }

    /** seconds between two questions for the state of a push job */
    public static $pushPollSeconds = 10;

    /**
     * the state of a job of the SCM operations API. Two fields: status_str says how far it is (ACT, PEND, PUSHSENT, FIN,
     * PUSHFAIL), result_str how it ended (OK, FAIL, PEND, WAIT, CANCELLED) - FIN alone is no success.
     * @return array status, result, ok (TRUE: finished without an error, FALSE: failed, null: not finished / not known), text
     */
    public static function jobState( array $job ): array
    {
        $status = strtoupper( trim( (string)SCMPrismaAccessExport::firstOf( $job, array('status_str', 'status') ) ) );
        $result = strtoupper( trim( (string)SCMPrismaAccessExport::firstOf( $job, array('result_str', 'result') ) ) );
        $bad = array( 'FAIL', 'FAILED', 'PUSHFAIL', 'CANCELLED', 'CANCELED', 'ERROR' );
        $good = array( 'OK', 'SUCCESS' );
        $ok = null;
        if( in_array( $status, $bad, TRUE ) || in_array( $result, $bad, TRUE ) )
            $ok = FALSE;
        elseif( in_array( $status, $good, TRUE ) || ( in_array( $result, $good, TRUE ) && in_array( $status, array('FIN', 'COMPLETED', ''), TRUE ) ) )
            $ok = TRUE;
        $text = $result !== '' ? $status . ' / ' . $result : $status;
        foreach( array('summary', 'details', 'description') as $k )
            if( !empty($job[$k]) )
                $text .= ' - ' . substr( is_scalar($job[$k]) ? (string)$job[$k] : (string)json_encode( $job[$k], JSON_UNESCAPED_SLASHES ), 0, 500 );
        return array( 'status' => $status, 'result' => $result, 'ok' => $ok, 'text' => $text );
    }

    /** the jobs a push job started (parent_id): id, device, and the fields of jobState(); empty when the list can not be read */
    private static function childJobs( $connector, $jobId ): array
    {
        $answer = $connector->sendSCMAPIRequest( "GET", $connector->url_api . "/config/operations/v1/jobs?limit=200&offset=0", false, FALSE );
        $children = array();
        if( $answer['errors'] === null && isset($answer['json']['data']) && is_array($answer['json']['data']) )
            foreach( $answer['json']['data'] as $j )
                if( is_array($j) && (string)($j['parent_id'] ?? '') === (string)$jobId && (string)($j['id'] ?? '') !== (string)$jobId )
                    $children[] = array( 'id' => (string)($j['id'] ?? ''), 'device' => is_scalar($j['device_name'] ?? null) ? (string)$j['device_name'] : '' ) + self::jobState( $j );
        return $children;
    }

    /**
     * push the candidate configuration of the given folders and wait for the job: status 'done' only when the job and the
     * jobs below it ended without an error, 'failed' (with "error"), 'check job <id>' when that is not known
     */
    public static function push( $connector, $folders, $execute, $maxWait = 1800 )
    {
        $url = $connector->url_api . "/config/operations/v1/config-versions/candidate:push";
        $result = array( 'folders' => $folders, 'url' => $url );

        //SCM rejects folders without a push target (no firewall below, not a Prisma Access folder):
        //HTTP 400 "push-config -> push-to unexpected node" - in the UI the push button is greyed out
        $pushable = self::pushableFolders( $connector );
        if( $pushable !== null )
        {
            $skipped = array_values( array_diff( $folders, $pushable ) );
            $folders = array_values( array_intersect( $folders, $pushable ) );
            $result['folders'] = $folders;
            if( count($skipped) > 0 )
                $result['not_pushable'] = $skipped;
            if( count($folders) == 0 )
            {
                $result['status'] = 'nothing to push';
                $result['error'] = 'no push target (no firewall below these folders, no Prisma Access folder): ' . implode(", ", $skipped)
                    . ' - the changes stay in the candidate configuration and go out with the next push of a folder with firewalls / Prisma Access';
                return $result;
            }
        }

        if( !$execute )
        {
            $result['status'] = 'dry-run';
            return $result;
        }
        $answer = $connector->sendSCMAPIRequest( "POST", $url, json_encode( array( 'folders' => $folders ) ), FALSE );
        $result['http_code'] = $answer['http_code'];
        if( $answer['errors'] !== null )
        {
            $result['status'] = 'failed';
            $result['error'] = SCMPrismaAccessExport::errorMessage( $answer['errors'] );
            return $result;
        }
        $jobId = isset($answer['json']['job_id']) ? $answer['json']['job_id'] : ( isset($answer['json']['id']) ? $answer['json']['id'] : null );
        $result['job_id'] = $jobId;
        if( $jobId === null )
        {
            $result['status'] = 'submitted';
            return $result;
        }
        $start = time();
        $children = array();
        do
        {
            sleep( self::$pushPollSeconds );
            $job = $connector->sendSCMAPIRequest( "GET", $connector->url_api . "/config/operations/v1/jobs/" . rawurlencode($jobId), false, FALSE );
            $data = isset($job['json']['data'][0]) ? $job['json']['data'][0] : $job['json'];
            // an answer that is no job (server error): asked again
            if( $job['errors'] !== null || !is_array($data) )
                continue;
            $state = self::jobState( $data );
            $result['job_status'] = $state['status'];
            $result['job_result'] = $state['result'];
            if( $state['ok'] === null )
                continue;
            // the job per firewall / Prisma Access deployment below it: the push is done when all of them are
            $children = self::childJobs( $connector, $jobId );
            if( $state['ok'] === FALSE || count( array_filter( $children, function( $c ) { return $c['ok'] === null; } ) ) == 0 )
                break;
        }
        while( time() - $start < $maxWait );
        $bad = array_filter( $children, function( $c ) { return $c['ok'] === FALSE; } );
        $openJobs = array_filter( $children, function( $c ) { return $c['ok'] === null; } );
        $ok = isset($state) ? $state['ok'] : null;
        $result['status'] = $ok === FALSE || count($bad) > 0 ? 'failed' : ( $ok === TRUE && count($openJobs) == 0 ? 'done' : 'check job ' . $jobId );
        if( $result['status'] == 'failed' )
        {
            $why = $ok === FALSE ? array( $state['text'] ) : array();
            foreach( $bad as $c )
                $why[] = 'job ' . $c['id'] . ( $c['device'] !== '' ? ' (' . $c['device'] . ')' : '' ) . ': ' . $c['text'];
            $result['error'] = substr( implode( '; ', array_filter( $why, 'strlen' ) ), 0, 2000 );
        }
        return $result;
    }

    /**
     * folders that can be pushed: folders with a firewall (device folder) and all their parents, the Prisma Access
     * folders and their parents; null if the folder list cannot be read (then nothing is filtered)
     */
    public static function pushableFolders( $connector )
    {
        $f = $connector->getSCMResourceAll( "/config/setup/v1/folders" );
        if( $f['errors'] !== null || !$f['is_list'] )
            return null;
        $d = $connector->getSCMResourceAll( "/config/setup/v1/devices" );
        $devices = ( $d['errors'] === null && $d['is_list'] ) ? $d['data'] : array();
        return self::pushableFromFolders( $f['data'], $devices );
    }

    public static function pushableFromFolders( $folders, $devices = array() )
    {
        $hierarchy = SCMPrismaAccessExport::buildHierarchy( $folders, array(), $devices );
        $pa = array_merge( SCMPrismaAccessExport::PA_DEPLOYMENT_FOLDERS, array( 'Prisma Access', 'Mobile Users Container', 'Shared' ) );
        $out = array();
        foreach( $hierarchy['folders'] as $folder )
        {
            if( !SCMPrismaAccessExport::isDeviceFolder($folder) && !in_array($folder['name'], $pa, TRUE) )
                continue;
            foreach( (array)$folder['path'] as $name )
                $out[$name] = true;
            $out[$folder['name']] = true;
        }
        return array_keys( $out );
    }

    private static function absoluteUrl( $connector, $url )
    {
        return strpos($url, "https://") === 0 ? $url : rtrim($connector->url_api, "/") . $url;
    }

    /**
     * current target object (null on error, false in dry-run without API)
     */
    private static function readTarget( $connector, $url, $execute )
    {
        $answer = $connector->sendSCMAPIRequest( "GET", $url, false, FALSE );
        if( $answer['errors'] !== null || !is_array($answer['json']) )
            return null;
        $json = $answer['json'];
        if( isset($json['data']) && is_array($json['data']) && count($json['data']) == 1 && isset($json['data'][0]) )
            return $json['data'][0];
        return $json;
    }

    private static $schema = null;

    /**
     * exports / change files are decoded as PHP arrays: an empty JSON object {} becomes [] and would be sent as a list
     * (live: "credential_enforcement.mode.ip_user must be of type object"). Where the SCM schema of the resource
     * (lib/resources/scm/scm-ngfw-config-schema.json) has an object, an empty list is sent as {}.
     */
    public static function restoreEmptyObjects( $endpoint, $body )
    {
        if( self::$schema === null )
        {
            $file = dirname(__FILE__) . "/../../../../../lib/resources/scm/scm-ngfw-config-schema.json";
            $j = is_readable($file) ? json_decode( file_get_contents($file), TRUE ) : null;
            self::$schema = isset($j['resources']) ? $j['resources'] : array();
        }
        $resource = preg_replace( '/-(pre|post)$/', '', $endpoint );
        if( !is_array($body) )
            return $body;
        if( !isset(self::$schema[$resource]['schema']) )
            return self::emptyObjectsByKey( $body );
        return self::emptyObjectsBySchema( $body, self::$schema[$resource]['schema'] );
    }

    /** resources without schema (interfaces …): mode / setting keys that are objects in the SCM API */
    const OBJECT_KEYS = array( 'layer2', 'layer3', 'tap', 'dhcp_client', 'arp', 'ddns_config', 'poe', 'pppoe' );

    private static function emptyObjectsByKey( $value )
    {
        foreach( $value as $k => $v )
            if( is_string($k) && in_array($k, self::OBJECT_KEYS, TRUE) && $v === array() )
                $value[$k] = new stdClass();
            elseif( is_array($v) )
                $value[$k] = self::emptyObjectsByKey( $v );
        return $value;
    }

    private static function emptyObjectsBySchema( $value, $schema )
    {
        $type = isset($schema['type']) ? $schema['type'] : 'any';
        if( $type == 'object' && is_array($value) )
        {
            if( count($value) == 0 )
                return new stdClass();
            foreach( $value as $k => $v )
                if( isset($schema['properties'][$k]) )
                    $value[$k] = self::emptyObjectsBySchema( $v, $schema['properties'][$k] );
            return $value;
        }
        if( $type == 'array' && is_array($value) && isset($schema['items']) )
        {
            foreach( $value as $k => $v )
                $value[$k] = self::emptyObjectsBySchema( $v, $schema['items'] );
            return $value;
        }
        return $value;
    }

    /**
     * object by id from the list query the export uses (folder= / snippet= of the container, tenant lists without)
     */
    private static function readTargetFromList( $connector, $op, $id )
    {
        $url = preg_replace( '#^https?://[^/]+#', '', $op['url'] );
        $url = preg_replace( '#\?.*$#', '', $url );
        if( $op['container'] !== null )
        {
            list($kind, $name) = explode(":", $op['container'], 2);
            $url .= "?" . ( $kind == 'snippet' ? 'snippet' : 'folder' ) . "=" . rawurlencode($name);
        }
        $result = $connector->getSCMResourceAll( $url );
        if( $result['errors'] !== null || !is_array($result['data']) )
            return null;
        foreach( $result['data'] as $o )
            if( is_array($o) && isset($o['id']) && $o['id'] === $id )
                return $o;
        return null;
    }

    /**
     * endpoint|container|name => id of all objects in the target export
     */
    private static function targetIdIndex( $dir )
    {
        $ids = array();
        if( !is_readable($dir . "/manifest.json") )
            return $ids;
        $manifest = json_decode( file_get_contents($dir . "/manifest.json"), TRUE );
        foreach( $manifest['endpoints'] as $e )
        {
            if( !isset($e['file']) || !is_readable($dir . "/" . $e['file']) )
                continue;
            $content = json_decode( file_get_contents($dir . "/" . $e['file']), TRUE );
            if( !isset($content['data']) || !is_array($content['data']) || ( $content['data'] !== array() && array_keys($content['data']) !== range(0, count($content['data']) - 1) ) )
                continue;
            $c = isset($e['container']) ? $e['container_kind'] . ":" . $e['container'] : null;
            foreach( $content['data'] as $obj )
                if( isset($obj['name']) && isset($obj['id']) && is_scalar($obj['name']) )
                    $ids[ $e['area'] . "|" . $e['name'] . "|" . $c . "|" . $obj['name'] ] = $obj['id'];
        }
        return $ids;
    }

    /**
     * replaces secret placeholders by the cleartext from the source secret lists
     */
    public function resolveSecrets( $body, $secrets, $sourceDir, &$missing )
    {
        $missing = null;
        foreach( $secrets as $s )
        {
            $list = $this->loadSecretListFile( $sourceDir, $s );
            if( $list === null || !isset($list[$s['key']]) )
            {
                $missing = $s['list'] . " " . $s['key'];
                return null;
            }
            $body = self::setPath( $body, explode(".", $s['path']), $list[$s['key']] );
        }
        return $body;
    }

    ////////////////////////////////////////////////////////////////////////////////
    // path helpers

    /**
     * values at a reference path ("a.b[].c")
     */
    public static function valuesAt( $obj, $segments )
    {
        if( count($segments) == 0 )
            return is_array($obj) ? array() : array( $obj );
        $seg = array_shift($segments);
        $isList = substr($seg, -2) === "[]";
        $field = $isList ? substr($seg, 0, -2) : $seg;
        if( !is_array($obj) || !array_key_exists($field, $obj) )
            return array();
        if( $isList )
        {
            $out = array();
            foreach( (array)$obj[$field] as $el )
                $out = array_merge( $out, self::valuesAt( $el, $segments ) );
            return $out;
        }
        return self::valuesAt( $obj[$field], $segments );
    }

    public static function setPath( $obj, $segments, $value )
    {
        $seg = array_shift($segments);
        if( !is_array($obj) )
            $obj = array();
        $key = ctype_digit((string)$seg) && array_key_exists((int)$seg, $obj) ? (int)$seg : $seg;
        if( count($segments) == 0 )
            $obj[$key] = $value;
        else
            $obj[$key] = self::setPath( isset($obj[$key]) ? $obj[$key] : array(), $segments, $value );
        return $obj;
    }

    public static function unsetPath( $obj, $segments )
    {
        $seg = array_shift($segments);
        if( !is_array($obj) || !array_key_exists($seg, $obj) )
            return $obj;
        if( count($segments) == 0 )
            unset( $obj[$seg] );
        else
            $obj[$seg] = self::unsetPath( $obj[$seg], $segments );
        return $obj;
    }
}
