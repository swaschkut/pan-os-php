<?php
/**
 * ISC License
 *
 * Copyright (c) 2026, Sven Waschkut - pan-os-php@waschkut.net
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

require_once dirname(__FILE__) . '/../../../../lib/misc-classes/McpServer.php';

/**
 * The MCP tools of the config-viewer (POST api.php/mcp, todo/mcp-server.md). Every tool calls the same ViewerApp method
 * as the REST route - with the user of the API token: project access, grants (types / scope), allow list and the worker
 * that holds the version in memory are the ones of the API. Nothing is implemented a second time here.
 *
 * Step 1: read only (projects, versions, locations, types, objects, one object, references).
 * Step 2: runs of the job runner (stats, playbook, diff, merger report), their state and result files.
 */
class ViewerMcp
{
    /** page size of query_objects: an answer must fit into the context of a model */
    const PAGE_DEFAULT = 50;
    const PAGE_MAX = 500;

    const INSTRUCTIONS = 'pan-os-php config-viewer: PAN-OS firewall / Panorama / SCM configurations of a project, held in memory by the viewer. '
        . 'Start with list_projects and list_configs (a config is one version of the configuration), then list_locations '
        . '(shared, device groups, vsys, SCM folders). list_types names the object types; describe_type gives the filters '
        . '(pan-os-php filter language, e.g. "(name contains web)", "(value ip4.included-in 10.0.0.0/8)", combined with and / or / !) '
        . 'and actions of one type. query_objects lists objects with a filter (paged), get_object reads one object with its XML, '
        . 'where_used lists the rules / groups that reference an object. '
        . 'Longer work runs in the job runner: run_stats, run_playbook, run_diff, run_merger_report start a run (wait: seconds to wait for its end), '
        . 'get_run gives its state and result files, get_run_file reads a result file in parts, compare_stats / diff_view read the results. '
        . 'Runs never change a version.';

    public static function server( ViewerApp $app, array $user ): McpServer
    {
        $s = new McpServer( 'pan-os-php-config-viewer', PH::frameworkVersion(), self::INSTRUCTIONS );
        // the text of an error: a ViewerException is meant for the client (as in the REST answer); anything else is logged
        $s->errorText = function( Throwable $e ) use ( $app ) {
            if( $e instanceof ViewerException )
                return $e->getMessage();
            error_log( 'config-viewer mcp: ' . $e->getMessage() . ' @ ' . $e->getFile() . ':' . $e->getLine() );
            return 'internal error';
        };
        $ro = array( 'readOnlyHint' => TRUE, 'openWorldHint' => FALSE );
        $id = array( 'type' => 'string', 'pattern' => '^[0-9a-f]{32}$' );
        $project = array( 'project' => $id + array( 'description' => 'id of the project (list_projects)' ) );
        $config = $project + array( 'config' => $id + array( 'description' => 'id of the version of the configuration (list_configs)' ) );
        $location = array( 'type' => 'string', 'maxLength' => 300 );
        $type = array( 'type' => 'string', 'maxLength' => 64, 'description' => 'pan-os-php object type (list_types), e.g. address, service, tag, rule, zone, securityprofile' );
        $sub = array(
            'ruletype' => array( 'type' => 'string', 'enum' => ViewerApp::RULETYPES, 'description' => 'type rule only: the kind of rule (default any)' ),
            'securityprofiletype' => array( 'type' => 'string', 'enum' => ViewerApp::SPTYPES, 'description' => 'type securityprofile only: the kind of profile (default any)' ),
            'template' => array( 'type' => 'string', 'maxLength' => 300, 'description' => 'Panorama: the template (or template stack) of a network object (zone, interface, ...)' ) );

        $s->addTool( 'list_projects', 'The projects the API token can read (an API token belongs to one project).',
            array( 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                return array( 'projects' => array_map( function( $p ) {
                    return array_intersect_key( $p, array_flip( array( 'pid', 'name', 'role', 'owner', 'created', 'type' ) ) );
                }, $app->projectList( $user ) ) );
            }, $ro, 'Projects' );

        $s->addTool( 'list_configs', 'The versions of the configuration of a project, newest first (cid, name, note, created, parent version).',
            array( 'properties' => $project, 'required' => array( 'project' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                return array( 'configs' => $app->configList( $user, $a['project'] ) );
            }, $ro, 'Versions of the configuration' );

        $s->addTool( 'list_locations', 'The locations of a version: shared, device groups (with their parent), vsys, templates, SCM folders / snippets. '
            . 'The first load of a version can take a while (the viewer loads it into memory once).',
            array( 'properties' => $config, 'required' => array( 'project', 'config' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                return $app->locations( $user, $a['project'], $a['config'] );
            }, $ro, 'Locations' );

        $s->addTool( 'list_types', 'The object types of pan-os-php the viewer offers, with their REST resource name and whether they have references / changes.',
            array( 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app ) {
                $out = array();
                foreach( $app->meta()['types'] as $t => $m )
                    $out[] = array( 'type' => $t, 'resource' => $m['resource'], 'references' => (bool)$m['references'], 'readonly' => (bool)$m['readonly'],
                        'filters' => count( (array)$m['filters'] ), 'actions' => count( (array)$m['actions'] ) );
                return array( 'types' => $out, 'ruletypes' => ViewerApp::RULETYPES, 'securityprofiletypes' => ViewerApp::SPTYPES );
            }, $ro, 'Object types' );

        $s->addTool( 'describe_type', 'The filters (properties with their operators and help) and the actions the viewer allows for one type. '
            . 'A filter is written as "(<property> <operator> <argument>)", e.g. "(name regex /^h-/)", "(object is.unused)"; combine with and / or / !.',
            array( 'properties' => array( 'type' => $type ), 'required' => array( 'type' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app ) {
                $m = $app->meta()['types'][$a['type']] ?? null;
                if( $m === null )
                    throw new McpToolException( 'unknown type: ' . substr( $a['type'], 0, 64 ) . ' (list_types)' );
                return array( 'type' => $a['type'], 'resource' => $m['resource'], 'references' => (bool)$m['references'], 'readonly' => (bool)$m['readonly'],
                    'filters' => $m['filters'], 'actions' => $m['actions'] );
            }, $ro, 'Filters and actions of a type' );

        $s->addTool( 'query_objects', 'Objects of one type in a location, optionally with a pan-os-php filter; paged (total, offset, limit). '
            . 'model display-v0: the fields of the table of the viewer; scm-v1: the object in the shape of the SCM API (types with an SCM resource), '
            . 'computed adds references, visibility / best practice checks (scm-v1 only).',
            array( 'properties' => $config + array(
                    'type' => $type,
                    'location' => $location + array( 'description' => 'a location of list_locations, or "any" (default)' ),
                    'filter' => array( 'type' => 'string', 'maxLength' => 2000, 'description' => 'pan-os-php filter, e.g. "(name contains web)"; empty: all' ),
                    'limit' => array( 'type' => 'integer', 'minimum' => 1, 'maximum' => self::PAGE_MAX, 'description' => 'default ' . self::PAGE_DEFAULT ),
                    'offset' => array( 'type' => 'integer', 'minimum' => 0 ),
                    'model' => array( 'type' => 'string', 'enum' => array( 'display-v0', 'scm-v1' ), 'description' => 'default display-v0' ),
                    'computed' => array( 'type' => 'boolean', 'description' => 'with model scm-v1: add the values pan-os-php computes' ) ) + $sub,
                'required' => array( 'project', 'config', 'type' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                $t = self::type( $app, $a['type'] );
                $model = $a['model'] ?? 'display-v0';
                $resource = $app->meta()['types'][$t]['resource'];
                if( $model === 'scm-v1' )
                {
                    // the SCM resource of the type: its own REST name when that is one, else the first one of the type
                    // (one pan-os-php type can hold several: addresses / address-groups, …)
                    if( ( ViewerApp::SCM_RESOURCES[$resource] ?? null ) !== $t )
                        $resource = array_search( $t, ViewerApp::SCM_RESOURCES, TRUE ) ?: null;
                    if( $resource === null )
                        throw new McpToolException( 'type ' . $t . ' has no scm-v1 model yet - use display-v0' );
                }
                $in = self::subArgs( $a ) + array( 'location' => $a['location'] ?? 'any', 'filter' => $a['filter'] ?? '',
                    'limit' => (string)( $a['limit'] ?? self::PAGE_DEFAULT ), 'offset' => (string)( $a['offset'] ?? 0 ), 'model' => $model );
                if( !empty( $a['computed'] ) )
                    $in['computed'] = '1';
                $r = $app->resourceList( $user, $a['project'], $a['config'], $t, $in, null, $resource );
                unset( $r['status'] );
                return $r;
            }, $ro, 'Query objects' );

        $s->addTool( 'get_object', 'One object with all its fields, its structured form (model) and its XML.',
            array( 'properties' => $config + array( 'type' => $type, 'location' => $location + array( 'description' => 'the location of the object (not "any")' ),
                    'name' => array( 'type' => 'string', 'maxLength' => 300 ) ) + $sub,
                'required' => array( 'project', 'config', 'type', 'location', 'name' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                $t = self::type( $app, $a['type'] );
                return $app->objectGet( $user, $a['project'], $a['config'], self::subArgs( $a ) + array( 'type' => $t, 'location' => $a['location'], 'name' => $a['name'] ) );
            }, $ro, 'One object' );

        $s->addTool( 'where_used', 'Where an object is used: the rules, groups and other objects that reference it (only types with references, see list_types).',
            array( 'properties' => $config + array( 'type' => $type, 'location' => $location + array( 'description' => 'the location of the object' ),
                    'name' => array( 'type' => 'string', 'maxLength' => 300 ) ) + $sub,
                'required' => array( 'project', 'config', 'type', 'location', 'name' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                $t = self::type( $app, $a['type'] );
                return $app->references( $user, $a['project'], $a['config'], self::subArgs( $a ) + array( 'type' => $t, 'location' => $a['location'], 'name' => $a['name'] ) );
            }, $ro, 'Where used' );

        self::runTools( $s, $app, $user, $project, $config );
        return $s;
    }

    /**
     * step 2: runs of the job runner (each in its own container when the viewer is set up so) - start, state, result
     * files. The runs only read the version: a playbook / merger result is a file of the run, a new version only by
     * "save" (step 3). Every argument is checked by ViewerApp::jobCreate as for the REST route.
     */
    private static function runTools( McpServer $s, ViewerApp $app, array $user, array $project, array $config ): void
    {
        $ro = array( 'readOnlyHint' => TRUE, 'openWorldHint' => FALSE );
        // a run is a new entry in the list of runs, the version stays as it is
        $start = array( 'readOnlyHint' => FALSE, 'destructiveHint' => FALSE, 'idempotentHint' => FALSE, 'openWorldHint' => FALSE );
        $id = array( 'type' => 'string', 'pattern' => '^[0-9a-f]{32}$' );
        $run = $project + array( 'run' => $id + array( 'description' => 'id of the run (jid)' ) );
        $bp = array( 'bp' => $id + array( 'description' => 'a BP JSON file of the project (list_project_files, kind bp) instead of the one of pan-os-php' ) );
        $wait = array( 'wait' => array( 'type' => 'integer', 'minimum' => 0, 'maximum' => self::WAIT_MAX, 'description' => 'seconds to wait for the end of the run (default 0: answer at once)' ) );
        $create = function( array $a, string $type, array $in ) use ( $app, $user ) {
            $r = $app->jobCreate( $user, $a['project'], $a['config'] ?? null, $type, $in );
            return self::runWait( $app, $user, $a['project'], $r['jid'], (int)( $a['wait'] ?? 0 ), $r );
        };

        $s->addTool( 'list_project_files', 'The files of the project a run can use: playbooks (kind playbook), BP JSON (kind bp), diff filters (kind difffilter), '
            . 'and the predefined playbooks of pan-os-php an administrator turned on.',
            array( 'properties' => $project, 'required' => array( 'project' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                return array( 'files' => $app->fileList( $user, $a['project'] ), 'predefined_playbooks' => $app->playbooksPredefined() );
            }, $ro, 'Files of the project' );

        $s->addTool( 'run_stats', 'Start a stats run on a version: counts, visibility / adoption / best practice figures per location (type=stats). '
            . 'Result: json/debugAPI_string.json (get_run_file); two stats runs: compare_stats.',
            array( 'properties' => $config + array( 'location' => array( 'type' => 'string', 'maxLength' => 63, 'description' => 'default any' ) ) + $bp + $wait,
                'required' => array( 'project', 'config' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $create ) {
                return $create( $a, 'stats', array_intersect_key( $a, array_flip( array( 'location', 'bp' ) ) ) );
            }, $start, 'Start stats run' );

        $s->addTool( 'run_playbook', 'Start a playbook run on a copy of a version (type=playbook): a playbook file of the project or a predefined one, '
            . 'optionally a second one ("then") appended. Results: out.xml (the changed configuration), set-commands.txt, the files of the steps, run.log. '
            . 'The version itself is not changed.',
            array( 'properties' => $config + array(
                    'playbook' => $id + array( 'description' => 'a playbook file of the project (list_project_files)' ),
                    'predefined' => array( 'type' => 'string', 'maxLength' => 200, 'description' => 'or: the name of a predefined playbook (list_project_files)' ),
                    'then' => $id + array( 'description' => 'a second playbook file of the project, its steps run after the first' ) ) + $bp + $wait,
                'required' => array( 'project', 'config' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $create ) {
                return $create( $a, 'playbook', array_intersect_key( $a, array_flip( array( 'playbook', 'predefined', 'then', 'bp' ) ) ) );
            }, $start, 'Start playbook run' );

        $s->addTool( 'run_diff', 'Start a diff run (type=diff): this version against another version of the project (other), or the result '
            . 'configurations of two finished runs (run1 ran on this version, run2). Results: run.log (XPath + / -), with setcommands the set commands from '
            . 'this version to the other. The differences by object: diff_view.',
            array( 'properties' => $config + array(
                    'other' => $id + array( 'description' => 'the other version (file2)' ),
                    'run1' => $id + array( 'description' => 'or: a finished run with a result configuration (file1)' ),
                    'run2' => $id + array( 'description' => 'and a second one (file2)' ),
                    'setcommands' => array( 'type' => 'boolean', 'description' => 'also the set commands (set-commands.txt)' ),
                    'noruleordercheck' => array( 'type' => 'boolean', 'description' => 'a changed order of the rules is no difference' ),
                    'filter' => $id + array( 'description' => 'a diff filter file of the project (kind difffilter)' ) ) + $wait,
                'required' => array( 'project', 'config' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $create ) {
                return $create( $a, 'diff', array_intersect_key( $a, array_flip( array( 'other', 'run1', 'run2', 'setcommands', 'noruleordercheck', 'filter' ) ) ) );
            }, $start, 'Start diff run' );

        $s->addTool( 'run_merger_report', 'Start a merger-possible-report run: which objects could be merged (duplicates by value / members over all locations). '
            . 'Result: merger.json (the tables), merger.html.',
            array( 'properties' => $config + array(
                    'objecttype' => array( 'type' => 'string', 'maxLength' => 300, 'description' => 'any (default) or object types, comma separated (address, addressgroup, service, servicegroup, tag, …)' ),
                    'mergecheck' => array( 'type' => 'boolean', 'description' => 'also check whether a merge is possible (references, locations)' ) ) + $wait,
                'required' => array( 'project', 'config' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $create ) {
                return $create( $a, 'merger-possible-report', array_intersect_key( $a, array_flip( array( 'objecttype', 'mergecheck' ) ) ) );
            }, $start, 'Start merger report' );

        $s->addTool( 'list_runs', 'The runs of the project, newest first (at most 200): type, version (cid), state (queued, waiting, running, done, failed), times.',
            array( 'properties' => $project, 'required' => array( 'project' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                return array( 'runs' => array_map( array( 'ViewerMcp', 'runPublic' ), $app->jobList( $user, $a['project'] ) ) );
            }, $ro, 'Runs' );

        $s->addTool( 'get_run', 'The state of one run and, when it has ended, its result files (name, size). With wait: waits up to that many seconds for the end.',
            array( 'properties' => $run + $wait, 'required' => array( 'project', 'run' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                return self::runWait( $app, $user, $a['project'], $a['run'], (int)( $a['wait'] ?? 0 ), null );
            }, $ro, 'One run' );

        $s->addTool( 'get_run_file', 'A part of a result file of an ended run (text: logs, JSON, CSV, set commands, XML, HTML). Paged by bytes: offset / length '
            . '(default ' . self::FILE_CHUNK . ', at most ' . self::FILE_CHUNK_MAX . '); next_offset is null at the end.',
            array( 'properties' => $run + array(
                    'name' => array( 'type' => 'string', 'maxLength' => 500, 'description' => 'the name as get_run lists it, e.g. run.log, json/debugAPI_string.json' ),
                    'offset' => array( 'type' => 'integer', 'minimum' => 0 ),
                    'length' => array( 'type' => 'integer', 'minimum' => 1, 'maximum' => self::FILE_CHUNK_MAX ) ),
                'required' => array( 'project', 'run', 'name' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                $f = $app->jobFile( $user, $a['project'], $a['run'], $a['name'] );
                $size = strlen( $f['content'] );
                $offset = min( (int)( $a['offset'] ?? 0 ), $size );
                $part = substr( $f['content'], $offset, (int)( $a['length'] ?? self::FILE_CHUNK ) );
                // never cut a UTF-8 character: the last bytes of an incomplete one go to the next part
                $cut = strlen( $part );
                while( $cut > 0 && $offset + $cut < $size && ( ord( $part[$cut - 1] ) & 0xC0 ) === 0x80 )
                    $cut--;
                if( $cut > 0 && $offset + $cut < $size && ord( $part[$cut - 1] ) >= 0xC0 )
                    $cut--;
                $part = substr( $part, 0, $cut );
                if( strpos( $part, "\0" ) !== FALSE )
                    throw new McpToolException( 'binary file - download it from the viewer' );
                $next = $offset + strlen( $part );
                return array( 'name' => $a['name'], 'size' => $size, 'offset' => $offset, 'next_offset' => $next < $size ? $next : null, 'content' => $part );
            }, $ro, 'Result file of a run' );

        $s->addTool( 'compare_stats', 'The figures of two ended stats runs (or playbook runs with a stats step) side by side.',
            array( 'properties' => $run + array( 'other' => $id + array( 'description' => 'the second run' ) ), 'required' => array( 'project', 'run', 'other' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                return $app->jobStatsCompare( $user, $a['project'], $a['run'], $a['other'] );
            }, $ro, 'Compare stats' );

        $s->addTool( 'diff_view', 'The differences of an ended diff run, by object (added, removed, changed) with their XPath.',
            array( 'properties' => $run, 'required' => array( 'project', 'run' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                return $app->jobDiffView( $user, $a['project'], $a['run'] );
            }, $ro, 'Differences of a diff run' );
    }

    /** waiting for a run: at most this many seconds in one call (the HTTP request stays open that long) */
    const WAIT_MAX = 60;
    const FILE_CHUNK = 65536;
    const FILE_CHUNK_MAX = 262144;

    /** the state of a run - after waiting up to $wait seconds for its end ($first: the answer of the start) */
    private static function runWait( ViewerApp $app, array $user, string $pid, string $jid, int $wait, ?array $first ): array
    {
        $end = microtime( TRUE ) + min( max( 0, $wait ), self::WAIT_MAX );
        $r = $first ?? $app->jobGet( $user, $pid, $jid );
        while( !in_array( $r['state'], array( 'done', 'failed', 'cancelled' ), TRUE ) && microtime( TRUE ) < $end )
        {
            usleep( 500000 );
            $r = $app->jobGet( $user, $pid, $jid );
        }
        return self::runPublic( $r );
    }

    /** a run for the model: without the internal arguments of the runner (x-…) */
    public static function runPublic( array $r ): array
    {
        if( isset( $r['args'] ) && is_array( $r['args'] ) )
            $r['args'] = array_values( array_filter( $r['args'], function( $a ) { return is_string( $a ) && strpos( $a, 'x-' ) !== 0; } ) );
        unset( $r['sensitive'] );
        return $r;
    }

    private static function type( ViewerApp $app, string $type ): string
    {
        if( !isset( $app->meta()['types'][$type] ) )
            throw new McpToolException( 'unknown type: ' . substr( $type, 0, 64 ) . ' (list_types)' );
        return $type;
    }

    /** ruletype / securityprofiletype / template, when given */
    private static function subArgs( array $a ): array
    {
        return array_intersect_key( $a, array_flip( array( 'ruletype', 'securityprofiletype', 'template' ) ) );
    }
}
