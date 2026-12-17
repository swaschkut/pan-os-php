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
 * Step 3: changes in memory (change list, undo, discard), save as a new version, merger runs and run results as versions.
 * Step 4c: the public PANW data (no sign-in) - every token.
 * Step 7: the tools of a project only when its owner turned MCP on for it (projects.mcp, off by default).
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
        . 'Runs never change a version. '
        . 'With a token of role write: change runs pan-os-php actions on the version in memory (describe_type lists the allowed ones), '
        . 'pending_changes / undo_change / discard_changes manage the change list, save_version makes a new version of it; '
        . 'run_object_merger / run_rule_merger work on a copy, save_run_result makes a new version of a run result. '
        . 'A version is never overwritten - saving always makes a new one. '
        . 'With a token the user allowed to use API keys: list_keys, run_import reads a firewall / Panorama / SCM configuration as a new version; '
        . 'device_dry_run gives the changes of a version as set commands against the live candidate, device_apply writes them into the candidate, '
        . 'device_commit / device_push commit and push - each with its own permission; a commit / push usually waits for the approval of the user in the viewer. '
        . 'Public data of Palo Alto Networks (end of life, release notes, security advisories, hardware): list_panw_sources, query_panw_data.';

    const INSTRUCTIONS_USER = 'pan-os-php config-viewer, API token of a user without a project: the CSP data (copy of the Palo Alto Networks '
        . 'customer support portal: accounts, assets with their licences, members) of the user and the ones other users share with him, '
        . 'and the public data of Palo Alto Networks. list_csp_accounts lists the CSP accounts with their owner, rights (read, sync) and parts; '
        . 'query_support reads a part of one account (paged, search, serial); sync_support starts a sync of an account (right sync) with the '
        . 'sign-in of its owner. Public data (end of life, release notes, security advisories, hardware): list_panw_sources, query_panw_data. '
        . 'This token reaches no project and no API key.';

    public static function server( ViewerApp $app, array $user ): McpServer
    {
        $userToken = ( $user['token']['kind'] ?? '' ) === 'user';
        $s = new McpServer( 'pan-os-php-config-viewer', PH::frameworkVersion(), $userToken ? self::INSTRUCTIONS_USER : self::INSTRUCTIONS );
        // the text of an error: a ViewerException is meant for the client (as in the REST answer); anything else is logged
        $s->errorText = function( Throwable $e ) use ( $app ) {
            if( $e instanceof ViewerException )
                return $e->getMessage();
            error_log( 'config-viewer mcp: ' . $e->getMessage() . ' @ ' . $e->getFile() . ':' . $e->getLine() );
            return 'internal error';
        };
        // step 7: every tool of a project only when its owner turned MCP on for it (off by default); the public PANW data
        // have no project and are always allowed
        $s->beforeCall = function( string $tool, array $a ) use ( $app, $user ) {
            if( isset( $a['project'] ) )
                self::needMcp( $app, $user, $a['project'] );
        };
        // step 4b: a token of the user without a project - the CSP data and the public PANW data only
        if( $userToken )
        {
            self::cspTools( $s, $app, $user );
            self::panwTools( $s, $app, $user );
            return $s;
        }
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

        $s->addTool( 'list_projects', 'The projects the API token can read (an API token belongs to one project); mcp: whether the owner allows MCP for it - '
            . 'every other tool of a project needs it.',
            array( 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                return array( 'projects' => array_map( function( $p ) {
                    return array_intersect_key( $p, array_flip( array( 'pid', 'name', 'role', 'owner', 'created', 'type', 'mcp' ) ) );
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
        self::changeTools( $s, $app, $user, $project, $config, $type, $location, $sub );
        self::panwTools( $s, $app, $user );
        self::keyTools( $s, $app, $user, $project );
        return $s;
    }

    /**
     * step 4b: the CSP data (copy of the support portal) of the user and the ones shared with him - token of the user
     * without a project, at most its rights (read / sync) and accounts
     */
    private static function cspTools( McpServer $s, ViewerApp $app, array $user ): void
    {
        $ro = array( 'readOnlyHint' => TRUE, 'openWorldHint' => FALSE );
        $csp = array( 'csp' => array( 'type' => 'string', 'pattern' => '^[0-9]{1,15}$', 'description' => 'the CSP account id (list_csp_accounts)' ),
            'owner' => array( 'type' => 'string', 'maxLength' => 254, 'description' => 'only when two users share the same account id: the owner (list_csp_accounts)' ) );

        $s->addTool( 'list_csp_accounts', 'The CSP accounts this token reaches: the ones of the copy of the support portal of the user (own: true) and the ones '
            . 'other users share with him (owner). Per account: name, perms (read, sync - for this token), parts (accounts, assets, members, devices), '
            . 'synced_at (time of the last sync, unix), state, assets (count).',
            array( 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                return array( 'accounts' => $app->cspAccounts( $user ) );
            }, $ro, 'CSP accounts' );

        $s->addTool( 'query_support', 'Rows of one part of a CSP account from the copy (no request to the portal): assets (serial, model, name, licences, '
            . 'support, …), members (people of the account), accounts (the account itself), devices (Products > Devices: per device the licences with their dates, '
            . 'auth codes, address - never the licence files). Paged (offset, limit at most ' . self::PANW_PAGE_MAX . '), '
            . 'search q over every column, serial for one asset.',
            array( 'properties' => $csp + array(
                    'part' => array( 'type' => 'string', 'enum' => ViewerApp::CSP_PARTS ),
                    'q' => array( 'type' => 'string', 'maxLength' => 200, 'description' => 'search text' ),
                    'serial' => array( 'type' => 'string', 'maxLength' => 64, 'description' => 'assets: one serial number' ),
                    'offset' => array( 'type' => 'integer', 'minimum' => 0 ),
                    'limit' => array( 'type' => 'integer', 'minimum' => 1, 'maximum' => self::PANW_PAGE_MAX ) ),
                'required' => array( 'csp', 'part' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                $q = array();
                foreach( array( 'q', 'serial', 'owner' ) as $k )
                    if( isset( $a[$k] ) )
                        $q[$k] = $a[$k];
                $q['offset'] = (string)( $a['offset'] ?? 0 );
                $q['limit'] = (string)( $a['limit'] ?? self::PAGE_DEFAULT );
                $t = $app->cspQuery( $user, $a['csp'], $a['part'], $q );
                return array_intersect_key( $t, array_flip( array( 'csp', 'owner', 'own', 'part', 'columns', 'rows', 'total', 'offset', 'meta' ) ) );
            }, $ro, 'Support portal data' );

        $s->addTool( 'sync_support', 'Start a sync of a CSP account from the support portal (right sync): a run with the sign-in of the owner of the copy; '
            . 'the copy is updated when it ends (minutes for many assets). full: also the details of every asset again.',
            array( 'properties' => $csp + array( 'full' => array( 'type' => 'boolean' ) ), 'required' => array( 'csp' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                $r = $app->cspSync( $user, $a['csp'], array_intersect_key( $a, array_flip( array( 'full', 'owner' ) ) ) );
                return array_intersect_key( self::runPublic( $r ), array_flip( array( 'jid', 'type', 'state', 'created' ) ) );
            }, array( 'readOnlyHint' => FALSE, 'destructiveHint' => FALSE, 'idempotentHint' => FALSE, 'openWorldHint' => TRUE ), 'Sync support portal data' );
    }

    /**
     * step 4: the API keys of the user (firewall / Panorama XML API, SCM) through the token - never the secret. What a token
     * may do with a key: at most what the user unlocks (Account, My API keys: in general and per key) and what the token
     * got when it was made (key_perms, optionally only some keys). Now only "read": a config import as a new version.
     */
    private static function keyTools( McpServer $s, ViewerApp $app, array $user, array $project ): void
    {
        $id = array( 'type' => 'string', 'pattern' => '^[0-9a-f]{32}$' );

        $s->addTool( 'list_keys', 'The API keys of the user behind the token that a token can use: firewall / Panorama (kind panos, XML API) and SCM tenants '
            . '(kind scm). Per key: kid, target, label, perms (what this token may do with it now: read = config import), why (when perms is empty) '
            . 'and network_refused (when the network rules of the administrator refuse the target). Never the secret.',
            array( 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                return array( 'keys' => $app->tokenKeys( $user ) );
            }, array( 'readOnlyHint' => TRUE, 'openWorldHint' => FALSE ), 'API keys' );

        $s->addTool( 'run_import', 'Start an import run (type=import): reads the configuration of a firewall / Panorama (XML API) or an SCM tenant '
            . 'with an API key of the user (list_keys, perms read) and makes it a NEW version of the project when the run ends. '
            . 'Nothing is written to the device. Needs a token of role write, the permission read for the key, network on for the project and '
            . 'the target allowed by the administrator. One import of a project at a time.',
            array( 'properties' => $project + array(
                    'kid' => array( 'type' => 'string', 'pattern' => '^[0-9a-f]{1,64}$', 'description' => 'the API key (list_keys)' ),
                    'source' => array( 'type' => 'string', 'enum' => array( 'candidate', 'running' ), 'description' => 'PAN-OS: candidate (default) or running configuration; SCM: candidate only' ),
                    'role' => array( 'type' => 'string', 'maxLength' => 64, 'description' => 'optional: the role of the target in the project (as in the viewer)' ),
                    'wait' => array( 'type' => 'integer', 'minimum' => 0, 'maximum' => self::WAIT_MAX, 'description' => 'seconds to wait for the end of the run (default 0)' ) ),
                'required' => array( 'project', 'kid' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                $r = $app->jobCreate( $user, $a['project'], null, 'import', array_intersect_key( $a, array_flip( array( 'kid', 'source', 'role' ) ) ) );
                return self::runWait( $app, $user, $a['project'], $r['jid'], (int)( $a['wait'] ?? 0 ), $r );
            }, array( 'readOnlyHint' => FALSE, 'destructiveHint' => FALSE, 'idempotentHint' => FALSE, 'openWorldHint' => TRUE ), 'Start config import' );

        // step 4a: writing to a firewall / Panorama - each its own permission of the key (read -> write -> commit -> push)
        $config = $project + array( 'config' => $id + array( 'description' => 'the version whose changes are written (saved from changes of the viewer: save_version)' ) );
        $kid = array( 'kid' => array( 'type' => 'string', 'pattern' => '^[0-9a-f]{1,64}$', 'description' => 'the API key of the firewall / Panorama (list_keys)' ) );
        $wait = array( 'wait' => array( 'type' => 'integer', 'minimum' => 0, 'maximum' => self::WAIT_MAX, 'description' => 'seconds to wait for the end of the run (default 0)' ) );
        $write = array( 'readOnlyHint' => FALSE, 'destructiveHint' => TRUE, 'idempotentHint' => FALSE, 'openWorldHint' => TRUE );
        $start = function( array $a, ?string $cid, string $type, array $in ) use ( $app, $user ) {
            $r = $app->jobCreate( $user, $a['project'], $cid, $type, $in + array( 'kid' => $a['kid'] ) );
            return self::runWait( $app, $user, $a['project'], $r['jid'], (int)( $a['wait'] ?? 0 ), $r );
        };

        $s->addTool( 'device_dry_run', 'Dry run (type=device-write, mode dry-run, key permission read): downloads the candidate of the firewall / Panorama and '
            . 'runs the changes of the version on that copy. Results: set-commands.txt (the changes as set commands - also for entering them by hand), '
            . 'out.xml, run.log (get_run_file). Nothing is written to the device. device_apply needs it (same version and key, at most 30 minutes old).',
            array( 'properties' => $config + $kid + $wait, 'required' => array( 'project', 'config', 'kid' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $start ) {
                return $start( $a, $a['config'], 'device-write', array( 'mode' => 'dry-run' ) );
            }, array( 'readOnlyHint' => FALSE, 'destructiveHint' => FALSE, 'idempotentHint' => FALSE, 'openWorldHint' => TRUE ), 'Dry run on a device' );

        $s->addTool( 'device_apply', 'Write the changes of the version into the CANDIDATE of the firewall / Panorama (type=device-write, mode apply, key '
            . 'permission write) - pan-os-php API calls, after the dry run dry_run of this version and key. Not committed: device_commit.',
            array( 'properties' => $config + $kid + array( 'dry_run' => $id + array( 'description' => 'the run of device_dry_run' ) ) + $wait,
                'required' => array( 'project', 'config', 'kid', 'dry_run' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $start ) {
                return $start( $a, $a['config'], 'device-write', array( 'mode' => 'apply', 'dry_run' => $a['dry_run'] ) );
            }, $write, 'Write to a device candidate' );

        $s->addTool( 'device_commit', 'Commit the candidate of the firewall / Panorama (type=device-commit, key permission commit). With an API token the user '
            . 'approves it in the viewer first (the run shows running against candidate as set commands, then waits in state "approval" - get_run) '
            . 'unless he unlocked push-unapproved.',
            array( 'properties' => $project + $kid + $wait, 'required' => array( 'project', 'kid' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $start ) {
                return $start( $a, null, 'device-commit', array() );
            }, $write, 'Commit on a device' );

        $s->addTool( 'device_push', 'Panorama: push to the firewalls of device groups (type=device-push, key permission push; commit-all per device group). '
            . 'With an API token it waits for the approval of the user in the viewer (state "approval") unless he unlocked push-unapproved.',
            array( 'properties' => $project + $kid + array( 'devicegroups' => array( 'type' => 'array', 'minItems' => 1, 'maxItems' => 200,
                    'items' => array( 'type' => 'string', 'maxLength' => 63 ), 'description' => 'device group names, or ["all"]' ) ) + $wait,
                'required' => array( 'project', 'kid', 'devicegroups' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $start ) {
                return $start( $a, null, 'device-push', array( 'devicegroups' => $a['devicegroups'] ) );
            }, $write, 'Push from Panorama' );
    }

    /**
     * step 4c: the PANW data that are public without a sign-in (EoL, release notes, security advisories, hardware, …) -
     * always readable with a token (decided 2026-12-05). Only the sources with a local copy (mode cache): a live source
     * asks the internet with the user's own key / sign-in (Threat Vault, support portal) and is never offered here.
     */
    private static function panwTools( McpServer $s, ViewerApp $app, array $user ): void
    {
        $ro = array( 'readOnlyHint' => TRUE, 'openWorldHint' => FALSE );
        $public = function() use ( $app, $user ): array {
            $out = array();
            foreach( $app->panwList( $user )['sources'] as $src )
                if( empty( $src['live'] ) )
                    $out[$src['id']] = $src;
            return $out;
        };

        $s->addTool( 'list_panw_sources', 'The public data of Palo Alto Networks the viewer holds (no sign-in needed): PAN-OS release notes and features, '
            . 'security advisories, end of life (policy, announcements, hardware, software), hardware / VM-Series data, product comparison. '
            . 'Per source: columns, filters (with their choices), when it was updated and how many rows it has (meta null: no data yet).',
            array( 'additionalProperties' => FALSE ),
            function( array $a ) use ( $public ) {
                $out = array();
                foreach( $public() as $src )
                    $out[] = array_intersect_key( $src, array_flip( array( 'id', 'title', 'group', 'label', 'description', 'columns', 'filters', 'facets', 'meta' ) ) );
                return array( 'sources' => $out );
            }, $ro, 'PANW data sources' );

        $s->addTool( 'query_panw_data', 'Rows of one public PANW data source (list_panw_sources), with the filters of the source '
            . '(e.g. eol-hardware: {"q": "PA-3220"}, {"state": "end of life"}); paged (total, offset, limit).',
            array( 'properties' => array(
                    'source' => array( 'type' => 'string', 'maxLength' => 64, 'description' => 'id of the source' ),
                    'filters' => array( 'type' => 'object', 'description' => 'filter name => value (text), as list_panw_sources names them' ),
                    'offset' => array( 'type' => 'integer', 'minimum' => 0 ),
                    'limit' => array( 'type' => 'integer', 'minimum' => 1, 'maximum' => self::PANW_PAGE_MAX, 'description' => 'default ' . self::PAGE_DEFAULT ) ),
                'required' => array( 'source' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user, $public ) {
                $src = $public()[$a['source']] ?? null;
                if( $src === null )
                    throw new McpToolException( 'no public PANW data source: ' . substr( $a['source'], 0, 64 ) . ' (list_panw_sources)' );
                $q = array();
                foreach( (array)( $a['filters'] ?? array() ) as $k => $v )
                {
                    if( !isset( $src['filters'][$k] ) )
                        throw new McpToolException( 'unknown filter of ' . $a['source'] . ': ' . substr( (string)$k, 0, 64 ) . ' (one of ' . implode( ', ', array_keys( (array)$src['filters'] ) ) . ')' );
                    if( !is_scalar( $v ) )
                        throw new McpToolException( 'filter ' . $k . ': a text' );
                    $q[$k] = (string)$v;
                }
                $t = $app->panwTable( $user, $a['source'], $q + array( 'offset' => (string)( $a['offset'] ?? 0 ), 'limit' => (string)( $a['limit'] ?? self::PAGE_DEFAULT ) ) );
                if( ( $t['meta'] ?? null ) === null )
                    throw new McpToolException( 'no data of ' . $a['source'] . ' yet - an administrator updates it in the viewer (tab PANW data)' );
                return array( 'source' => $a['source'], 'total' => $t['total'] ?? null, 'offset' => (int)( $a['offset'] ?? 0 ), 'columns' => $t['columns'] ?? null,
                    'rows' => $t['rows'] ?? array(), 'updated' => $t['meta']['updated'] ?? null );
            }, $ro, 'Query PANW data' );
    }

    /** rows of PANW data in one answer (the viewer allows 500; a model needs fewer) */
    const PANW_PAGE_MAX = 200;

    /**
     * step 3: changes of the version in memory (the same change list as the page: a person in the browser sees them,
     * undoes or saves them as well), save as a new version, merger runs and their result as a new version. Needs the
     * role write of the token (ViewerApp: projectGet 'write'); the actions only from the allow list (actionsArg).
     */
    private static function changeTools( McpServer $s, ViewerApp $app, array $user, array $project, array $config, array $type, array $location, array $sub ): void
    {
        $ro = array( 'readOnlyHint' => TRUE, 'openWorldHint' => FALSE );
        // a change in memory: undoable, nothing is written until save_version
        $edit = array( 'readOnlyHint' => FALSE, 'destructiveHint' => FALSE, 'idempotentHint' => FALSE, 'openWorldHint' => FALSE );
        $id = array( 'type' => 'string', 'pattern' => '^[0-9a-f]{32}$' );
        $wait = array( 'wait' => array( 'type' => 'integer', 'minimum' => 0, 'maximum' => self::WAIT_MAX, 'description' => 'seconds to wait for the end of the run (default 0)' ) );
        $filterProp = array( 'type' => 'string', 'maxLength' => 2000 );

        $s->addTool( 'change', 'Change the version in memory with pan-os-php actions: the objects of a type in a location that match the filter get the '
            . 'actions (e.g. "description-Append:-x", "tag-Add:review", "delete"). Only the actions describe_type lists for the type are allowed. '
            . 'Nothing is written until save_version; every change is one entry of the change list (pending_changes, undo_change). '
            . 'The change list is the one of the version in the viewer - a person in the browser sees it as well. Needs a token with role write.',
            array( 'properties' => $config + array(
                    'type' => $type,
                    'location' => $location + array( 'description' => 'a location of list_locations, or "any"' ),
                    'filter' => $filterProp + array( 'description' => 'pan-os-php filter of the objects to change, e.g. "(name eq h-10.0.0.1)"; empty: all objects of the location' ),
                    'actions' => array( 'type' => 'string', 'maxLength' => 4000, 'description' => 'pan-os-php actions, e.g. "description-Append:-x" or "tag-Add:review/description-Set:test" (several: / separated)' ) ) + $sub,
                'required' => array( 'project', 'config', 'type', 'location', 'actions' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                $t = self::type( $app, $a['type'] );
                $r = $app->change( $user, $a['project'], $a['config'], self::subArgs( $a ) + array( 'type' => $t, 'location' => $a['location'],
                    'filter' => $a['filter'] ?? '', 'actions' => $a['actions'] ) );
                return array( 'processed' => $r['processed'], 'log' => substr( (string)$r['log'], 0, self::FILE_CHUNK ), 'changes' => self::changeList( $r['status'] ?? null ) );
            }, $edit, 'Change objects (in memory)' );

        $s->addTool( 'pending_changes', 'The unsaved changes of a version in memory (numbered from 0, for undo_change) and whether there are any.',
            array( 'properties' => $config, 'required' => array( 'project', 'config' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                $r = $app->status( $user, $a['project'], $a['config'] );
                return array( 'loaded' => (bool)( $r['loaded'] ?? FALSE ), 'dirty' => (bool)( $r['dirty'] ?? FALSE ), 'changes' => self::changeList( $r ) );
            }, $ro, 'Unsaved changes' );

        $s->addTool( 'export_changes_playbook', 'The changes as a pan-os-php playbook (one step per change): source unsaved (the unsaved changes) or version '
            . '(the changes this version was saved from). The playbook can run on another version (run_playbook) or with pan-os-php on the command line.',
            array( 'properties' => $config + array( 'source' => array( 'type' => 'string', 'enum' => array( 'unsaved', 'version' ), 'description' => 'default unsaved' ) ),
                'required' => array( 'project', 'config' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                return $app->playbook( $user, $a['project'], $a['config'], $a['source'] ?? 'unsaved' );
            }, $ro, 'Changes as playbook' );

        $s->addTool( 'undo_change', 'Take back one unsaved change (index of pending_changes). Refused when a later change touched the same objects.',
            array( 'properties' => $config + array( 'index' => array( 'type' => 'integer', 'minimum' => 0 ) ), 'required' => array( 'project', 'config', 'index' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                $r = $app->undo( $user, $a['project'], $a['config'], array( 'index' => (int)$a['index'] ) );
                return array( 'undone' => $r['undone'], 'unresolved' => $r['unresolved'], 'warning' => $r['warning'], 'changes' => self::changeList( $r['status'] ?? null ) );
            }, $edit, 'Undo a change' );

        $s->addTool( 'discard_changes', 'Throw away ALL unsaved changes of the version (the version in memory is closed). Can not be undone.',
            array( 'properties' => $config, 'required' => array( 'project', 'config' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                $app->discard( $user, $a['project'], $a['config'] );
                return array( 'discarded' => TRUE );
            }, array( 'destructiveHint' => TRUE, 'idempotentHint' => TRUE ) + $edit, 'Discard changes' );

        $s->addTool( 'save_version', 'Save the changes in memory as a NEW version of the project (the version itself stays as it is; its note lists the changes). '
            . 'The version in memory continues as the new one: further changes go on from there. Answer: the id of the new version.',
            array( 'properties' => $config, 'required' => array( 'project', 'config' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                $r = $app->save( $user, $a['project'], $a['config'] );
                return array( 'saved' => (bool)$r['saved'], 'config' => $r['cid'] );
            }, $edit, 'Save as new version' );

        $s->addTool( 'save_run_result', 'The result configuration of an ended run (playbook, object merger, rule merger) as a NEW version of the project (once per run).',
            array( 'properties' => $project + array( 'run' => $id + array( 'description' => 'id of the run (jid)' ) ), 'required' => array( 'project', 'run' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                $r = $app->jobSaveConfig( $user, $a['project'], $a['run'] );
                return array( 'config' => $r['cid'] ?? null, 'name' => $r['name'] ?? null, 'note' => $r['note'] ?? null );
            }, $edit, 'Run result as new version' );

        $merger = $config + array( 'location' => array( 'type' => 'string', 'maxLength' => 3200, 'description' => 'any (default) or location names, comma separated' ) );
        $s->addTool( 'run_object_merger', 'Start an object merger run (type=object-merger) on a copy of the version: duplicates merged by the algorithm; '
            . 'result out.xml (save_run_result) and the report merger.json / merger.html. The version itself is not changed. Needs role write.',
            array( 'properties' => $merger + array(
                    'objecttype' => array( 'type' => 'string', 'maxLength' => 500, 'description' => 'any or comma separated: ' . implode( ', ', ViewerApp::MERGER_OBJECTTYPES ) ),
                    'dupalgorithm' => array( 'type' => 'string', 'enum' => ViewerApp::MERGER_DUPALGORITHMS ),
                    'mergecountlimit' => array( 'type' => 'integer', 'minimum' => 0, 'maximum' => 999999 ),
                    'pickfilter' => $filterProp + array( 'description' => 'pan-os-php filter: the object to keep' ),
                    'excludefilter' => $filterProp + array( 'description' => 'pan-os-php filter: objects never merged' ),
                    'allowmergingwithupperlevel' => array( 'type' => 'boolean' ) ) + $wait,
                'required' => array( 'project', 'config' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                $in = array_diff_key( $a, array_flip( array( 'project', 'config', 'wait' ) ) );
                $r = $app->jobCreate( $user, $a['project'], $a['config'], 'object-merger', $in );
                return self::runWait( $app, $user, $a['project'], $r['jid'], (int)( $a['wait'] ?? 0 ), $r );
            }, array( 'readOnlyHint' => FALSE, 'destructiveHint' => FALSE, 'idempotentHint' => FALSE, 'openWorldHint' => FALSE ), 'Start object merger' );

        $s->addTool( 'run_rule_merger', 'Start a rule merger run (type=rule-merger) on a copy of the version: security rules merged by the method; '
            . 'result out.xml (save_run_result) and the report. The version itself is not changed. Needs role write.',
            array( 'properties' => $merger + array(
                    'method' => array( 'type' => 'string', 'enum' => ViewerApp::RULEMERGER_METHODS, 'description' => 'default matchFromToSrcDstApp' ),
                    'rulebase' => array( 'type' => 'string', 'enum' => array( 'pre', 'post' ), 'description' => 'Panorama: pre (default) or post rules' ),
                    'mergedenyrules' => array( 'type' => 'boolean' ),
                    'stopmergingifdenyseen' => array( 'type' => 'boolean' ),
                    'mergeadjacentonly' => array( 'type' => 'boolean' ),
                    'filter' => $filterProp + array( 'description' => 'pan-os-php filter: the rules to look at' ),
                    'additionalmatch' => array( 'type' => 'array', 'items' => array( 'type' => 'string', 'enum' => ViewerApp::RULEMERGER_ADDITIONAL ) ) ) + $wait,
                'required' => array( 'project', 'config' ), 'additionalProperties' => FALSE ),
            function( array $a ) use ( $app, $user ) {
                $in = array_diff_key( $a, array_flip( array( 'project', 'config', 'wait' ) ) );
                $r = $app->jobCreate( $user, $a['project'], $a['config'], 'rule-merger', $in );
                return self::runWait( $app, $user, $a['project'], $r['jid'], (int)( $a['wait'] ?? 0 ), $r );
            }, array( 'readOnlyHint' => FALSE, 'destructiveHint' => FALSE, 'idempotentHint' => FALSE, 'openWorldHint' => FALSE ), 'Start rule merger' );
    }

    /** the change list for the model: number, what, who, when, undone (not the internal arguments) */
    private static function changeList( $status ): array
    {
        $out = array();
        foreach( (array)( is_array( $status ) ? ( $status['changes'] ?? array() ) : array() ) as $i => $c )
        {
            if( !is_array( $c ) )
            {
                $out[] = array( 'index' => $i, 'text' => (string)$c );
                continue;
            }
            $one = array( 'index' => $i, 'text' => ViewerApp::changeText( $c ) );
            foreach( array( 'type', 'location', 'template', 'filter', 'actions', 'user', 'time', 'undone' ) as $k )
                if( isset( $c[$k] ) )
                    $one[$k] = $c[$k];
            $out[] = $one;
        }
        return $out;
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
        // 'approval': a commit / push waits for the user in the viewer - no use waiting here
        while( !in_array( $r['state'], array( 'done', 'failed', 'cancelled', 'approval' ), TRUE ) && microtime( TRUE ) < $end )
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

    /** MCP allowed for the project (its owner turns it on, off by default) - else a tool error that says so */
    private static function needMcp( ViewerApp $app, array $user, $pid ): void
    {
        $p = $app->projectGet( $user, $pid, 'read' );
        if( empty( $p['mcp'] ) )
            throw new McpToolException( 'MCP is off for this project - its owner turns it on (project page, Members, API tokens: "MCP for this project")' );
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
