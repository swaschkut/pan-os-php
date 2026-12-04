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
        . 'where_used lists the rules / groups that reference an object. Everything is read only.';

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

        return $s;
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
