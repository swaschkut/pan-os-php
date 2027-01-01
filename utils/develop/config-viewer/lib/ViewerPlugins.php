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


/**
 * Plug-ins of the config viewer (interface version 1 and 2). A plug-in adds to the viewer without changing its code:
 *   - run types   POST …/configs/<cid>/<plugin>-<run>/runs: the plug-in builds the pan-os-php arguments of the run;
 *                 with 'input' => 'none' the run needs no version (POST …/projects/<pid>/<plugin>-<run>/runs) - e.g.
 *                 a migration, whose input is a project file and whose result becomes the first version; such a run
 *                 can read the project (ViewerPluginRun::roleExport(): the export of the newest import of a role,
 *                 result(): a result file of the newest run of another run type of the plug-in)
 *   - file kinds  files of a project that its runs use (…/files?kind=<plugin>-<kind>): JSON, or 'format' => 'raw'
 *                 for any other file (a 3rd party configuration), with its own size limit
 *   - step types  pan-os-php types that a playbook may use in addition
 *   - pages       (interface 2) a card of the project with blocks the viewer draws from their description - the
 *                 plug-in brings no script for the page: 'form' (typed fields, values stored with the project,
 *                 defaults / check of the plug-in), 'table' (rows of the plug-in, editable columns - stored are the
 *                 changes per row), 'approval' (the areas of the result of a run - a plan - approved / rejected one by
 *                 one; a run type with 'approval' => '<page>/<block>' starts only when all are approved), 'review'
 *                 (the single items of the result of a run - the operations of a plan - with before / after, each
 *                 approved or not by a person; bound to that result)
 *   - sensitive   (interface 2) a run field 'secret': a file (e.g. a PSK list of the customer) uploaded only for this
 *                 run - never a project file, never downloadable, removed when the run ends; results the run writes
 *                 into %JOB%/.sensitive/ are downloadable once (then removed), by write members
 *   - project types (interface 2) roles of a project, each bound to its own system (e.g. tenant migration: source
 *                 and target SCM tenant), writing only into the roles marked 'write'; pages can belong to project types
 *   - reports     (interface 2) a page block 'report' (read only): the plug-in builds sections - facts, tables, links,
 *                 notes - as data (ViewerPluginContext: the user's copy of the support portal, PANW data, his projects,
 *                 state of the plug-in per user), the viewer draws them; 'actions' (buttons: a callable on the server,
 *                 optionally with one of the user's API keys of a firewall / Panorama - the plug-in gets the answer of a
 *                 read-only operational command, never the key), 'export' (the report as a file: html, csv, json).
 *                 A page with 'scope' => 'global' belongs to no project: its 'params' (name => pattern) come with the
 *                 address of the page; its 'anchor' names where the viewer links to it (support-device: a device of
 *                 the support portal, params csp + serial; support-account: a CSP account of the copy, param csp)
 * A run type can set environment variables for its run ('env', %PLUGIN% = the folder of the plug-in) - so pan-os-php can
 * load files that the plug-in brings (e.g. PANOSPHP_MIGRATION_PARSERS => '%PLUGIN%/parser').
 * The browser page shows the run types with the fields the plug-in declares - a plug-in brings no script for the page.
 *
 * A plug-in is a folder <name>/ with plugin.php, which returns the description as an array (see
 * examples/plugin-example/plugin.php). Folders: <config-viewer>/plugins/ and PANOSPHP_VIEWER_PLUGINS (one folder).
 * A plug-in is PHP code that runs in the web part and the job runner with all their rights: install only what you
 * would install as part of the viewer. What a plug-in may NOT do is decided here, at load time: a description that
 * does not fit is refused as a whole (ViewerPlugins::$errors, shown to admins).
 *
 * 'feature' names the licensed feature the plug-in belongs to (todo/config-viewer-license.md); a plug-in without it
 * belongs to basic.
 *
 * Two forms: a folder <name>/ with plugin.php (the source - development, or a basic plug-in), or an encrypted
 * package <name>.ppp (licensed plug-ins as delivered): loaded only with a licence that holds its feature and the key
 * of its release (lib/misc-classes/PluginPackage.php); its files are read from memory as ppp://<name>/….
 */
class ViewerPlugins
{
    /** the newest interface; plug-ins of interface 1 keep working */
    const API = 2;
    const APIS = array( 1, 2 );
    /** types of the fields of a form block (interface 2) - ViewerPlugins::fieldValue() checks them */
    const FIELD_TYPES = array( 'text', 'int', 'ipv4', 'ipv4-cidr', 'ipv6-cidr', 'asn', 'hostname', 'select', 'bool', 'list', 'file', 'images' );
    /** kinds of project files a form field of type "file" can name */
    const FIELD_FILE_KINDS = array( 'playbook', 'bp' );
    /** the image of the viewer itself in a field of type "images" (the other values are the names of PANOSPHP_VIEWER_CONTAINER_IMAGES) */
    const IMAGE_VIEWER = '@viewer';
    /** types a list may hold */
    const LIST_ITEMS = array( 'text', 'ipv4', 'ipv4-cidr', 'ipv6-cidr', 'hostname' );
    const FIELD_KINDS = '/^(text|location|select|multi|secret|image|file:[a-z][a-z0-9-]{0,40})$/';
    /** largest size limit a file kind may ask for */
    const KIND_MAX = 209715200;

    /** @var array name => description (checked) */
    public $plugins = array();
    /** @var string[] folder => why it was not loaded */
    public $errors = array();

    /** @var array name => header of packages that were not loaded (not licensed) - shown to admins */
    public $locked = array();

    public static function load( string $viewerDir, ?PluginLicense $licence = null, ?callable $featureOn = null ): ViewerPlugins
    {
        $all = new ViewerPlugins();
        $dirs = array( $viewerDir . '/plugins' );
        $extra = (string)getenv( 'PANOSPHP_VIEWER_PLUGINS' );
        if( $extra !== '' )
            $dirs[] = rtrim( $extra, '/' );
        foreach( $dirs as $dir )
        {
            // encrypted packages
            foreach( glob( $dir . '/*.ppp' ) ?: array() as $pkg )
            {
                $folder = basename( $pkg, '.ppp' );
                try
                {
                    $head = PluginPackage::header( $pkg );
                    if( $head['name'] !== $folder )
                        throw new Exception( 'the file name must be ' . $head['name'] . '.ppp' );
                    if( $licence === null )
                        throw new Exception( 'not licensed: no licence installed' );
                    if( $featureOn !== null && !$featureOn( $head['feature'] ) )
                        throw new Exception( 'not licensed: the licence does not hold the feature ' . $head['feature'] . ', ended, or the clock was set back' );
                    PluginPackage::mount( $pkg, $licence );
                    $p = self::check( $folder, self::read( 'ppp://' . $folder . '/plugin.php' ) );
                    if( $p['feature'] !== $head['feature'] )
                        throw new Exception( 'the feature of the package and of plugin.php differ' );
                    if( isset( $all->plugins[$p['name']] ) )
                        throw new Exception( 'a plug-in with this name is loaded already' );
                    $p['dir'] = 'ppp://' . $folder;
                    $p['builtin'] = FALSE;
                    $p['package'] = (string)realpath( $pkg );
                    foreach( $p['runs'] as $k => $r )
                        $p['runs'][$k] += array( 'dir' => $p['dir'], 'builtin' => FALSE, 'package' => $p['package'] );
                    $all->plugins[$p['name']] = $p;
                }
                catch( Throwable $e )
                {
                    if( isset( $head ) && strpos( $e->getMessage(), 'not licensed' ) === 0 )
                        $all->locked[$folder] = array( 'version' => (string)( $head['version'] ?? '' ), 'feature' => $head['feature'], 'why' => $e->getMessage() );
                    else
                        $all->errors[$folder . '.ppp'] = $e->getMessage();
                }
                unset( $head );
            }
            foreach( glob( $dir . '/*/plugin.php' ) ?: array() as $file )
            {
                $folder = basename( dirname( $file ) );
                try
                {
                    $p = self::check( $folder, self::read( $file ) );
                    // where the plug-in is: for %PLUGIN% in the environment of its runs; 'builtin': shipped in the folder plugins/ of the viewer
                    $p['dir'] = (string)realpath( dirname( $file ) );
                    $p['builtin'] = $dir === $viewerDir . '/plugins';
                    foreach( $p['runs'] as $k => $r )
                        $p['runs'][$k] += array( 'dir' => $p['dir'], 'builtin' => $p['builtin'] );
                    if( isset( $all->plugins[$p['name']] ) )
                        throw new Exception( 'a plug-in with this name is loaded already' );
                    foreach( array_keys( $p['runs'] ) as $run )
                        if( isset( $all->runs()[$run] ) )
                            throw new Exception( 'run type ' . $run . ' exists already' );
                    $all->plugins[$p['name']] = $p;
                }
                catch( Throwable $e )
                {
                    $all->errors[$folder] = $e->getMessage();
                }
            }
        }
        return $all;
    }

    /** kept apart so that an encrypted plug-in (decrypted in memory) can come in here later */
    private static function read( string $file )
    {
        return ( static function() use ( $file ) { return require $file; } )();
    }

    private static function check( string $folder, $p ): array
    {
        if( !is_array( $p ) )
            throw new Exception( 'plugin.php must return an array' );
        if( !in_array( $p['api'] ?? null, self::APIS, TRUE ) )
            throw new Exception( '"api" must be ' . implode( ' or ', self::APIS ) );
        $name = $p['name'] ?? null;
        if( !is_string( $name ) || !preg_match( '/^[a-z][a-z0-9]{1,30}$/', $name ) || $name !== $folder )
            throw new Exception( '"name": lower case letters and digits, the same as the folder name' );
        $out = array( 'name' => $name, 'api' => $p['api'], 'version' => self::text( $p['version'] ?? '0', 'version', 40 ), 'title' => self::text( $p['title'] ?? $name, 'title', 80 ),
            'feature' => null, 'runs' => array(), 'kinds' => array(), 'playbookTypes' => array(), 'pages' => array(), 'projectTypes' => array() );
        if( isset( $p['feature'] ) )
        {
            if( !is_string( $p['feature'] ) || !preg_match( '/^[a-z][a-z0-9-]{1,40}$/', $p['feature'] ) )
                throw new Exception( '"feature": lower case letters, digits, -' );
            $out['feature'] = $p['feature'];
        }
        foreach( (array)( $p['kinds'] ?? array() ) as $kind => $k )
        {
            if( !is_string( $kind ) || !preg_match( '/^[a-z][a-z0-9-]{0,30}$/', $kind ) || !is_array( $k ) )
                throw new Exception( 'file kind: lower case name and a description' );
            if( isset( $k['check'] ) && !is_callable( $k['check'] ) )
                throw new Exception( 'file kind ' . $kind . ': "check" must be callable' );
            $format = $k['format'] ?? 'json';
            $max = $k['max'] ?? null;
            if( !in_array( $format, array( 'json', 'raw' ), TRUE ) || ( $max !== null && ( !is_int( $max ) || $max < 1 || $max > self::KIND_MAX ) ) )
                throw new Exception( 'file kind ' . $kind . ': "format" json or raw, "max" bytes up to ' . self::KIND_MAX );
            $out['kinds'][$name . '-' . $kind] = array( 'title' => self::text( $k['title'] ?? $kind, 'title', 80 ), 'check' => $k['check'] ?? null, 'format' => $format, 'max' => $max );
        }
        foreach( (array)( $p['runs'] ?? array() ) as $run => $r )
        {
            if( !is_string( $run ) || !preg_match( '/^[a-z][a-z0-9-]{0,30}$/', $run ) || !is_array( $r ) )
                throw new Exception( 'run type: lower case name and a description' );
            if( !isset( $r['tool'] ) || !is_string( $r['tool'] ) || !preg_match( '/^[a-z][a-z-]{0,40}$/', $r['tool'] ) )
                throw new Exception( 'run ' . $run . ': "tool" must be a pan-os-php type' );
            if( !isset( $r['args'] ) || !is_callable( $r['args'] ) )
                throw new Exception( 'run ' . $run . ': "args" must be callable' );
            $fields = array();
            foreach( (array)( $r['fields'] ?? array() ) as $f )
            {
                if( !is_array( $f ) || !isset( $f['name'], $f['kind'] ) || !is_string( $f['name'] ) || !preg_match( '/^[a-z][a-z0-9_]{0,30}$/', $f['name'] )
                    || !is_string( $f['kind'] ) || !preg_match( self::FIELD_KINDS, $f['kind'] ) || in_array( $f['name'], array( 'bp' ), TRUE ) )
                    throw new Exception( 'run ' . $run . ': a field needs "name" and "kind" (text, location, select, multi, image, file:<kind>)' );
                $kind = $f['kind'];
                $options = array();
                if( $kind === 'select' || $kind === 'multi' )
                {
                    foreach( (array)( $f['options'] ?? array() ) as $value => $label )
                    {
                        if( !preg_match( '/^[a-z0-9][a-z0-9_.-]{0,40}$/', (string)$value ) )
                            throw new Exception( 'run ' . $run . ': field ' . $f['name'] . ': option values with lower case letters, digits and . _ -' );
                        $options[(string)$value] = self::text( $label, 'option', 80 );
                    }
                    if( count( $options ) < 1 || count( $options ) > 200 )
                        throw new Exception( 'run ' . $run . ': field ' . $f['name'] . ' needs "options" (value => label)' );
                }
                // file:<kind> of this plug-in, or the kinds of the viewer
                if( strpos( $kind, 'file:' ) === 0 && !in_array( substr( $kind, 5 ), array( 'playbook', 'bp' ), TRUE ) )
                {
                    if( !isset( $out['kinds'][$name . '-' . substr( $kind, 5 )] ) )
                        throw new Exception( 'run ' . $run . ': field ' . $f['name'] . ' uses an unknown file kind' );
                    $kind = 'file:' . $name . '-' . substr( $kind, 5 );
                }
                $fields[] = array( 'name' => $f['name'], 'kind' => $kind, 'label' => self::text( $f['label'] ?? $f['name'], 'label', 80 ),
                    'default' => self::text( $f['default'] ?? '', 'default', 200 ), 'required' => !empty( $f['required'] ), 'options' => $options );
            }
            // a field of kind "image": the run uses another pan-os-php image, chosen by name from the list of the
            // installation (PANOSPHP_VIEWER_CONTAINER_IMAGES) - the viewer takes the value, the plug-in never an image
            $imageFields = array_values( array_filter( $fields, function( $f ) { return $f['kind'] === 'image'; } ) );
            if( count( $imageFields ) > 1 )
                throw new Exception( 'run ' . $run . ': one field of kind "image" at most' );
            $result = $r['result'] ?? null;
            if( $result !== null && ( !is_string( $result ) || !preg_match( '/^[A-Za-z0-9][A-Za-z0-9._-]{0,60}\.xml$/', $result ) ) )
                throw new Exception( 'run ' . $run . ': "result" must be a plain .xml file name' );
            // environment of the run, e.g. where pan-os-php finds files of the plug-in: %PLUGIN% is the folder of the plug-in
            $env = array();
            foreach( (array)( $r['env'] ?? array() ) as $k => $v )
            {
                if( !is_string( $k ) || !preg_match( '/^PANOSPHP_[A-Z0-9_]{1,40}$/', $k ) || strpos( $k, 'PANOSPHP_VIEWER_' ) === 0
                    || !is_string( $v ) || !preg_match( '#^[A-Za-z0-9_./%-]{1,200}$#', $v ) || strpos( $v, '..' ) !== FALSE )
                    throw new Exception( 'run ' . $run . ': "env" names start with PANOSPHP_ (not PANOSPHP_VIEWER_), values are plain paths / words' );
                $env[$k] = $v;
            }
            $input = $r['input'] ?? 'version';
            if( !in_array( $input, array( 'version', 'none' ), TRUE ) )
                throw new Exception( 'run ' . $run . ': "input" is version or none' );
            $approval = $r['approval'] ?? null;
            if( $approval !== null && ( !is_string( $approval ) || !preg_match( '#^[a-z][a-z0-9-]{0,30}/[a-z][a-z0-9_-]{0,30}$#', $approval ) ) )
                throw new Exception( 'run ' . $run . ': "approval" must be <page>/<block>' );
            // a run that reaches the SCM tenant of a role of the project with the key of the person who starts it:
            // 'tenant' => array( 'role' => <role>, 'write' => bool ) - the viewer adds in=scm-api://<TSG> itself
            $tenant = $r['tenant'] ?? null;
            if( $tenant !== null )
            {
                if( !is_array( $tenant ) || !is_string( $tenant['role'] ?? null ) || !preg_match( '/^[a-z][a-z0-9-]{0,20}$/', $tenant['role'] ) || count( array_diff( array_keys( $tenant ), array( 'role', 'write' ) ) ) > 0 )
                    throw new Exception( 'run ' . $run . ': "tenant" is array( \'role\' => <role of the project type>, \'write\' => bool )' );
                if( $input !== 'none' )
                    throw new Exception( 'run ' . $run . ': a run with "tenant" has no version (\'input\' => \'none\')' );
                $tenant = array( 'role' => $tenant['role'], 'write' => !empty( $tenant['write'] ) );
            }
            // 'needs' => array( 'run' => <run>, 'max_age' => seconds ): only after a finished run of that run type by the
            // same person for the same approval, not older than max_age (a dry run before the run that sends)
            $needs = $r['needs'] ?? null;
            if( $needs !== null )
            {
                if( !is_array( $needs ) || !is_string( $needs['run'] ?? null ) || !isset( $p['runs'][$needs['run']] ) || $needs['run'] === $run
                    || !is_int( $needs['max_age'] ?? null ) || $needs['max_age'] < 60 || $needs['max_age'] > 86400 )
                    throw new Exception( 'run ' . $run . ': "needs" is array( \'run\' => <another run type of the plug-in>, \'max_age\' => 60 … 86400 seconds )' );
                if( $approval === null )
                    throw new Exception( 'run ' . $run . ': "needs" only for a run with "approval"' );
                $needs = array( 'run' => $name . '-' . $needs['run'], 'max_age' => $needs['max_age'] );
            }
            // 'follows' => <run>: a run that finishes what another run type of the plug-in did (a push after an apply):
            // only when a run of that type of this project has ended (done or failed)
            $follows = $r['follows'] ?? null;
            if( $follows !== null )
            {
                if( !is_string( $follows ) || !isset( $p['runs'][$follows] ) || $follows === $run )
                    throw new Exception( 'run ' . $run . ': "follows" names another run type of the plug-in' );
                $follows = $name . '-' . $follows;
            }
            // 'store' => 'read' | 'write': the run gets the secret store of the plug-in in this project (files with
            // secrets, kept encrypted with the project) as a folder - ViewerPluginRun::store(); 'write': what the run
            // leaves there is kept when it finishes without an error
            $store = $r['store'] ?? null;
            if( $store !== null && !in_array( $store, array( 'read', 'write' ), TRUE ) )
                throw new Exception( 'run ' . $run . ': "store" is read or write' );
            // 'once' => TRUE: one run of this run type per approved result (what was sent is not sent again)
            $once = !empty( $r['once'] );
            if( $once && $approval === null )
                throw new Exception( 'run ' . $run . ': "once" only for a run with "approval"' );
            // the raw data an HTML result of the run may ask for (js/run-file.js): name => an export of the version of the run
            $exports = array();
            foreach( (array)( $r['exports'] ?? array() ) as $k => $e )
                $exports[self::exportName( $run, $k )] = self::checkExport( $run . ': export ' . $k, $e );
            if( count( $exports ) > 40 )
                throw new Exception( 'run ' . $run . ': 40 "exports" at most' );
            $out['runs'][$name . '-' . $run] = array( 'plugin' => $name, 'feature' => $out['feature'], 'input' => $input, 'tool' => $r['tool'], 'title' => self::text( $r['title'] ?? $run, 'title', 80 ), 'fields' => $fields,
                'bp' => !empty( $r['bp'] ), 'result' => $result, 'args' => $r['args'], 'env' => $env, 'approval' => $approval, 'tenant' => $tenant, 'needs' => $needs, 'once' => $once, 'follows' => $follows, 'store' => $store, 'exports' => $exports,
                'imageField' => count( $imageFields ) ? $imageFields[0]['name'] : null );
        }
        foreach( (array)( $p['playbookTypes'] ?? array() ) as $t )
        {
            if( !is_string( $t ) || !preg_match( '/^[a-z][a-z-]{0,40}$/', $t ) )
                throw new Exception( '"playbookTypes": pan-os-php type names' );
            $out['playbookTypes'][] = $t;
        }
        if( ( isset( $p['pages'] ) || isset( $p['projectTypes'] ) ) && $p['api'] < 2 )
            throw new Exception( '"pages" / "projectTypes" need "api" 2' );
        foreach( (array)( $p['projectTypes'] ?? array() ) as $type => $t )
            $out['projectTypes'][$name . '-' . $type] = self::checkProjectType( $name, $out['feature'], $type, $t );
        foreach( (array)( $p['pages'] ?? array() ) as $page => $pg )
        {
            $out['pages'][$name . '-' . $page] = self::checkPage( $name, $out['feature'], $page, $pg, $out['runs'] );
            foreach( $out['pages'][$name . '-' . $page]['types'] as $t )
                if( !isset( $out['projectTypes'][$t] ) )
                    throw new Exception( 'page ' . $page . ': project type ' . $t . ' is not one of this plug-in' );
        }
        // a run that needs an approval: the approval block of a page of this plug-in
        foreach( $out['runs'] as $k => $r )
            if( $r['approval'] !== null )
            {
                list( $page, $block ) = explode( '/', $r['approval'] );
                $kind = $out['pages'][$name . '-' . $page]['blocks'][$block]['kind'] ?? null;
                if( $kind !== 'approval' && $kind !== 'review' )
                    throw new Exception( 'run ' . $k . ': "approval" ' . $r['approval'] . ' is not an approval or review block of this plug-in' );
                if( $out['pages'][$name . '-' . $page]['blocks'][$block]['run'] === $k )
                    throw new Exception( 'run ' . $k . ': can not need the approval of its own result' );
                $out['runs'][$k]['approval'] = array( 'page' => $name . '-' . $page, 'block' => $block, 'kind' => $kind );
            }
        // a run that reaches a tenant: a role (kind scm) of a project type of this plug-in; writing only into a role marked 'write'
        foreach( $out['runs'] as $k => $r )
            if( $r['tenant'] !== null )
            {
                $found = FALSE;
                foreach( $out['projectTypes'] as $t )
                    if( isset( $t['roles'][$r['tenant']['role']] ) && $t['roles'][$r['tenant']['role']]['kind'] === 'scm' && ( !$r['tenant']['write'] || !empty( $t['roles'][$r['tenant']['role']]['write'] ) ) )
                        $found = TRUE;
                if( !$found )
                    throw new Exception( 'run ' . $k . ': "tenant" names no SCM role of a project type of this plug-in' . ( $r['tenant']['write'] ? ' that is marked \'write\'' : '' ) );
                if( $r['tenant']['write'] && $r['approval'] === null && $r['follows'] === null )
                    throw new Exception( 'run ' . $k . ': a run that writes into a tenant needs "approval", or "follows" a run that had it' );
                if( $r['follows'] !== null && ( $out['runs'][$r['follows']]['approval'] ?? null ) === null )
                    throw new Exception( 'run ' . $k . ': "follows" must name a run type with "approval"' );
            }
        return $out;
    }

    /** a project type (interface 2): title, roles (name => title, kind panos | scm, write) */
    private static function exportName( string $run, $k ): string
    {
        if( !is_string( $k ) || !preg_match( '/^[a-z][a-z0-9-]{0,30}$/', $k ) )
            throw new Exception( 'run ' . $run . ': "exports" need a lower case name' );
        return $k;
    }

    /**
     * an export a run declares: 'title', 'type' (pan-os-php type), optional 'ruletype' / 'securityprofiletype' /
     * 'devicetype' / 'template', 'fields' (additionalFields of the action). Always exportToExcel on every location; the
     * values themselves are checked when the export is started, as for "Export as file" (ViewerApp::exportArgs).
     * @return array title, query (what POST …/configs/<cid>/export/runs takes)
     */
    private static function checkExport( string $where, $e ): array
    {
        if( !is_array( $e ) || !is_string( $e['type'] ?? null ) )
            throw new Exception( 'run ' . $where . ': "type" and "title" are needed' );
        $query = array( 'action' => 'exportToExcel', 'location' => 'any' );
        foreach( array( 'type', 'ruletype', 'securityprofiletype', 'devicetype', 'template' ) as $k )
            if( isset( $e[$k] ) )
            {
                if( !is_string( $e[$k] ) || !preg_match( '/^[a-z][a-z-]{0,40}$/', $e[$k] ) )
                    throw new Exception( 'run ' . $where . ': "' . $k . '": lower case letters and -' );
                $query[$k] = $e[$k];
            }
        $fields = array();
        foreach( (array)( $e['fields'] ?? array() ) as $f )
        {
            if( !is_string( $f ) || !preg_match( '/^[A-Za-z][A-Za-z-]{0,40}$/', $f ) )
                throw new Exception( 'run ' . $where . ': "fields" are names of additional fields' );
            $fields[] = $f;
        }
        $query['args'] = count( $fields ) ? array( 'additionalFields' => $fields ) : array();
        return array( 'title' => self::text( $e['title'] ?? $e['type'], 'title', 80 ), 'query' => $query );
    }

    private static function checkProjectType( string $plugin, ?string $feature, $type, $t ): array
    {
        if( !is_string( $type ) || !preg_match( '/^[a-z][a-z0-9-]{0,30}$/', $type ) || !is_array( $t ) )
            throw new Exception( 'project type: lower case name and a description' );
        $roles = array();
        foreach( (array)( $t['roles'] ?? array() ) as $role => $r )
        {
            if( !is_string( $role ) || !preg_match( '/^[a-z][a-z0-9-]{0,20}$/', $role ) || !is_array( $r ) )
                throw new Exception( 'project type ' . $type . ': role: lower case name and a description' );
            if( !in_array( $r['kind'] ?? null, array( 'panos', 'scm' ), TRUE ) )
                throw new Exception( 'project type ' . $type . ', role ' . $role . ': "kind" panos or scm' );
            $roles[$role] = array( 'name' => $role, 'title' => self::text( $r['title'] ?? $role, 'title', 80 ), 'kind' => $r['kind'], 'write' => !empty( $r['write'] ) );
        }
        // no role: a project of this type reads from no device / tenant of its own (e.g. a validation of releases on
        // uploaded configurations) - it is bound as a project without a type
        if( count( $roles ) > 8 )
            throw new Exception( 'project type ' . $type . ': at most 8 roles' );
        return array( 'plugin' => $plugin, 'feature' => $feature, 'type' => $type, 'title' => self::text( $t['title'] ?? $type, 'title', 80 ),
            'text' => self::text( $t['text'] ?? '', 'text', 1000 ), 'roles' => $roles );
    }

    /** a page (interface 2): title, text, blocks */
    private static function checkPage( string $plugin, ?string $feature, $page, $pg, array $runs = array() ): array
    {
        if( !is_string( $page ) || !preg_match( '/^[a-z][a-z0-9-]{0,30}$/', $page ) || !is_array( $pg ) )
            throw new Exception( 'page: lower case name and a description' );
        $blocks = array();
        foreach( (array)( $pg['blocks'] ?? array() ) as $b )
        {
            if( !is_array( $b ) || !is_string( $b['name'] ?? null ) || !preg_match( '/^[a-z][a-z0-9_-]{0,30}$/', $b['name'] ) || isset( $blocks[$b['name']] ) )
                throw new Exception( 'page ' . $page . ': a block needs a "name" (lower case, unique)' );
            $kind = $b['kind'] ?? null;
            if( !in_array( $kind, array( 'form', 'table', 'approval', 'review', 'matrix', 'report' ), TRUE ) )
                throw new Exception( 'page ' . $page . ', block ' . $b['name'] . ': "kind" must be form, table, approval, review, matrix or report' );
            if( $kind === 'report' )
            {
                $blocks[$b['name']] = self::checkReport( 'page ' . $page . ', block ' . $b['name'], $b );
                continue;
            }
            if( ( $pg['scope'] ?? 'project' ) === 'global' )
                throw new Exception( 'page ' . $page . ': a page of scope global holds report blocks only' );
            foreach( array( 'defaults', 'check', 'rows', 'areas', 'cells', 'presetFiles' ) as $c )
                if( isset( $b[$c] ) && !is_callable( $b[$c] ) )
                    throw new Exception( 'page ' . $page . ', block ' . $b['name'] . ': "' . $c . '" must be callable' );
            if( $kind === 'table' )
            {
                $blocks[$b['name']] = self::checkTable( 'page ' . $page . ', block ' . $b['name'], $b );
                continue;
            }
            // a matrix: read only - rows x columns, a state per cell, drawn by the viewer (e.g. configurations x releases)
            if( $kind === 'matrix' )
            {
                if( !isset( $b['cells'] ) )
                    throw new Exception( 'page ' . $page . ', block ' . $b['name'] . ': a matrix needs "cells" (callable)' );
                $blocks[$b['name']] = array( 'name' => $b['name'], 'kind' => 'matrix', 'title' => self::text( $b['title'] ?? $b['name'], 'title', 120 ),
                    'text' => self::text( $b['text'] ?? '', 'text', 1000 ), 'fields' => array(), 'cells' => $b['cells'], 'defaults' => null, 'check' => null );
                continue;
            }
            // a review: the single items of the result of a run (the operations of a plan) with before / after, approved
            // one by one - the viewer draws them from the data "items" gives
            if( $kind === 'review' )
            {
                $where = 'page ' . $page . ', block ' . $b['name'];
                $run = $b['run'] ?? null;
                if( !is_string( $run ) || !isset( $runs[$plugin . '-' . $run] ) )
                    throw new Exception( $where . ': "run" must name a run type of this plug-in (its result is reviewed)' );
                if( !is_string( $b['file'] ?? null ) || !preg_match( '#^[A-Za-z0-9][A-Za-z0-9._-]{0,60}(/[A-Za-z0-9][A-Za-z0-9._-]{0,60})?\.json$#', $b['file'] ) )
                    throw new Exception( $where . ': "file" must be a .json file of the run (at most one folder)' );
                if( !isset( $b['items'] ) || !is_callable( $b['items'] ) )
                    throw new Exception( $where . ': "items" (callable: the items of the result) is needed' );
                $blocks[$b['name']] = array( 'name' => $b['name'], 'kind' => 'review', 'title' => self::text( $b['title'] ?? $b['name'], 'title', 120 ),
                    'text' => self::text( $b['text'] ?? '', 'text', 1000 ), 'fields' => array(), 'run' => $plugin . '-' . $run, 'file' => $b['file'],
                    'items' => $b['items'], 'defaults' => null, 'check' => null );
                continue;
            }
            if( $kind === 'approval' )
            {
                $where = 'page ' . $page . ', block ' . $b['name'];
                $run = $b['run'] ?? null;
                if( !is_string( $run ) || !isset( $runs[$plugin . '-' . $run] ) )
                    throw new Exception( $where . ': "run" must name a run type of this plug-in (its result is the plan)' );
                if( !is_string( $b['file'] ?? null ) || !preg_match( '/^[A-Za-z0-9][A-Za-z0-9._-]{0,60}\.json$/', $b['file'] ) )
                    throw new Exception( $where . ': "file" must be a plain .json file name (the plan the run writes)' );
                if( !isset( $b['areas'] ) )
                    throw new Exception( $where . ': "areas" (callable: the areas of the plan) is needed' );
                $blocks[$b['name']] = array( 'name' => $b['name'], 'kind' => 'approval', 'title' => self::text( $b['title'] ?? $b['name'], 'title', 120 ),
                    'text' => self::text( $b['text'] ?? '', 'text', 1000 ), 'fields' => array(), 'run' => $plugin . '-' . $run, 'file' => $b['file'],
                    'areas' => $b['areas'], 'defaults' => null, 'check' => null );
                continue;
            }
            $fields = array();
            foreach( (array)( $b['fields'] ?? array() ) as $f )
            {
                $f = self::checkField( 'page ' . $page . ', block ' . $b['name'], $f );
                if( isset( $fields[$f['name']] ) )
                    throw new Exception( 'page ' . $page . ', block ' . $b['name'] . ': field ' . $f['name'] . ' twice' );
                $fields[$f['name']] = $f;
            }
            if( count( $fields ) < 1 || count( $fields ) > 200 )
                throw new Exception( 'page ' . $page . ', block ' . $b['name'] . ': 1 to 200 fields' );
            $blocks[$b['name']] = array( 'name' => $b['name'], 'kind' => 'form', 'title' => self::text( $b['title'] ?? $b['name'], 'title', 120 ),
                'text' => self::text( $b['text'] ?? '', 'text', 1000 ), 'fields' => $fields, 'defaults' => $b['defaults'] ?? null, 'check' => $b['check'] ?? null,
                // folded once it is saved (settings that are set once)
                'folded' => !empty( $b['folded'] ),
                // templates per user (ViewerAppPresets): presetFiles( values, page ) - files the settings use without a field
                'presets' => !empty( $b['presets'] ), 'presetFiles' => $b['presetFiles'] ?? null );
        }
        if( count( $blocks ) < 1 || count( $blocks ) > 20 )
            throw new Exception( 'page ' . $page . ': 1 to 20 blocks' );
        // the project types the page belongs to (of this plug-in; none: every project)
        $types = array();
        foreach( (array)( $pg['projectTypes'] ?? array() ) as $t )
        {
            if( !is_string( $t ) || !preg_match( '/^[a-z][a-z0-9-]{0,30}$/', $t ) )
                throw new Exception( 'page ' . $page . ': "projectTypes": names of project types of this plug-in' );
            $types[] = $plugin . '-' . $t;
        }
        // global pages: no project - the parameters of the address, where the viewer links to the page
        $scope = $pg['scope'] ?? 'project';
        if( !in_array( $scope, array( 'project', 'global' ), TRUE ) )
            throw new Exception( 'page ' . $page . ': "scope" must be project or global' );
        $params = array();
        foreach( (array)( $pg['params'] ?? array() ) as $n => $re )
        {
            if( $scope !== 'global' || !is_string( $n ) || !preg_match( '/^[a-z][a-z0-9_]{0,20}$/', $n ) || !is_string( $re ) || @preg_match( $re, '' ) === FALSE
                || in_array( $n, array( 'page', 'key', 'format', 'pid' ), TRUE ) )
                throw new Exception( 'page ' . $page . ': "params" (a global page): name => pattern' );
            $params[$n] = $re;
        }
        $anchor = $pg['anchor'] ?? null;
        if( $anchor !== null && ( $scope !== 'global' || !isset( self::ANCHORS[$anchor] ) || array_diff( self::ANCHORS[$anchor], array_keys( $params ) ) !== array() ) )
            throw new Exception( 'page ' . $page . ': "anchor" (a global page): ' . implode( ', ', array_map( function( $a, $p ) { return $a . ' (params ' . implode( ', ', $p ) . ')'; },
                array_keys( self::ANCHORS ), self::ANCHORS ) ) );
        if( $scope === 'global' && $types !== array() )
            throw new Exception( 'page ' . $page . ': a global page has no project types' );
        return array( 'plugin' => $plugin, 'feature' => $feature, 'page' => $page, 'title' => self::text( $pg['title'] ?? $page, 'title', 80 ),
            'text' => self::text( $pg['text'] ?? '', 'text', 1000 ), 'blocks' => $blocks, 'types' => $types, 'scope' => $scope, 'params' => $params,
            'anchor' => $anchor );
    }

    /** where the viewer links to a global page of a plug-in: anchor => the parameters it gives */
    const ANCHORS = array( 'support-device' => array( 'csp', 'serial' ), 'support-account' => array( 'csp' ) );
    /** the formats of the export of a report */
    const REPORT_FORMATS = array( 'html' => 'text/html; charset=utf-8', 'csv' => 'text/csv; charset=utf-8', 'json' => 'application/json' );

    /**
     * a report block: 'report' (callable( ViewerPluginPage, ViewerPluginContext ): the report, ViewerPlugins::report()),
     * 'actions' (name => label, call (callable( ViewerPluginPage, ViewerPluginContext, array $values ): array with
     * 'message'), 'key' => 'panos' (the user picks one of his API keys), 'fields' (select fields: name => label; the
     * options come with the report: options.<name>), 'confirm' (a question before)), 'export' (callable(
     * ViewerPluginPage, ViewerPluginContext, string $format ): array name, body) with 'formats' (html, csv, json)
     */
    private static function checkReport( string $where, array $b ): array
    {
        if( !isset( $b['report'] ) || !is_callable( $b['report'] ) )
            throw new Exception( $where . ': a report needs "report" (callable)' );
        $actions = array();
        foreach( (array)( $b['actions'] ?? array() ) as $n => $a )
        {
            if( !is_string( $n ) || !preg_match( '/^[a-z][a-z0-9-]{0,30}$/', $n ) || !is_array( $a ) || !isset( $a['call'] ) || !is_callable( $a['call'] ) )
                throw new Exception( $where . ': "actions": name => label, call (callable)' );
            if( isset( $a['key'] ) && $a['key'] !== 'panos' )
                throw new Exception( $where . ', action ' . $n . ': "key" can only be panos' );
            $fields = array();
            foreach( (array)( $a['fields'] ?? array() ) as $fn => $fl )
            {
                if( !is_string( $fn ) || !preg_match( '/^[a-z][a-z0-9_]{0,20}$/', $fn ) || in_array( $fn, array( 'action', 'kid' ), TRUE ) )
                    throw new Exception( $where . ', action ' . $n . ': "fields": name => label' );
                $fields[$fn] = self::text( $fl, 'label', 80 );
            }
            $actions[$n] = array( 'name' => $n, 'label' => self::text( $a['label'] ?? $n, 'label', 60 ), 'title' => self::text( $a['title'] ?? '', 'title', 300 ),
                'key' => $a['key'] ?? null, 'fields' => $fields, 'confirm' => self::text( $a['confirm'] ?? '', 'confirm', 300 ), 'call' => $a['call'] );
        }
        $formats = array();
        foreach( (array)( $b['formats'] ?? array() ) as $f )
            if( !is_string( $f ) || !isset( self::REPORT_FORMATS[$f] ) )
                throw new Exception( $where . ': "formats": html, csv, json' );
            else
                $formats[] = $f;
        if( $formats !== array() && ( !isset( $b['export'] ) || !is_callable( $b['export'] ) ) )
            throw new Exception( $where . ': "formats" need "export" (callable)' );
        return array( 'name' => $b['name'], 'kind' => 'report', 'title' => self::text( $b['title'] ?? $b['name'], 'title', 120 ),
            'text' => self::text( $b['text'] ?? '', 'text', 1000 ), 'fields' => array(), 'report' => $b['report'], 'actions' => $actions,
            'formats' => $formats, 'export' => $b['export'] ?? null, 'defaults' => null, 'check' => null );
    }

    /**
     * what the viewer sends to the browser of a report: only known keys, texts as texts, links only to https:// or to a
     * page of the viewer (#…) - sections (title, text, facts: label / value, table: columns / rows, notes), summary,
     * notes, options (of the select fields of actions). A cell is a text or { text, href, title, class, download:
     * { kind, content, file } (a file of the Updates page of the support portal), licences: { csp, serial, at } (the
     * licence files of a device) }; a row may have _class (bad, warn, ok)
     */
    public static function report( $r ): array
    {
        $r = is_array( $r ) ? $r : array();
        $txt = function( $v, int $max = 2000 ) { return is_scalar( $v ) || $v === null ? mb_substr( (string)$v, 0, $max ) : ''; };
        $cls = function( $v ) { return is_string( $v ) && in_array( $v, array( 'bad', 'warn', 'ok', 'muted' ), TRUE ) ? $v : null; };
        $cell = function( $v ) use ( $txt, $cls ) {
            if( !is_array( $v ) )
                return $txt( $v );
            $c = array( 'text' => $txt( $v['text'] ?? '' ) );
            $href = (string)( $v['href'] ?? '' );
            if( $href !== '' && ( preg_match( '#^https://[^\s"<>]+$#', $href ) || preg_match( '#^\#[A-Za-z0-9=&%._~+-]*$#', $href ) ) )
                $c['href'] = $href;
            if( isset( $v['title'] ) )
                $c['title'] = $txt( $v['title'], 300 );
            if( ( $k = $cls( $v['class'] ?? null ) ) !== null )
                $c['class'] = $k;
            if( isset( $v['download'] ) && is_array( $v['download'] ) && in_array( $v['download']['kind'] ?? null, array( 'software', 'dynamic' ), TRUE ) )
                $c['download'] = array( 'kind' => $v['download']['kind'], 'content' => $txt( $v['download']['content'] ?? '', 200 ), 'file' => $txt( $v['download']['file'] ?? '', 200 ),
                    'version' => $txt( $v['download']['version'] ?? '', 80 ), 'csp' => $txt( $v['download']['csp'] ?? '', 20 ) );
            if( isset( $v['licences'] ) && is_array( $v['licences'] ) )
                $c['licences'] = array( 'csp' => $txt( $v['licences']['csp'] ?? '', 20 ), 'serial' => $txt( $v['licences']['serial'] ?? '', 64 ),
                    'at' => $txt( $v['licences']['at'] ?? '', 40 ) );
            return $c;
        };
        $out = array( 'notes' => array(), 'summary' => array(), 'sections' => array(), 'options' => array() );
        foreach( array_slice( (array)( $r['notes'] ?? array() ), 0, 50 ) as $n )
            $out['notes'][] = $txt( $n, 500 );
        foreach( array_slice( (array)( $r['summary'] ?? array() ), 0, 30, TRUE ) as $k => $v )
            $out['summary'][$txt( $k, 80 )] = $txt( $v, 200 );
        foreach( array_slice( (array)( $r['options'] ?? array() ), 0, 20, TRUE ) as $k => $opts )
            foreach( array_slice( (array)$opts, 0, 2000, TRUE ) as $v => $l )
                $out['options'][$txt( $k, 30 )][] = array( 'value' => $txt( $v, 200 ), 'label' => $txt( $l, 200 ) );
        foreach( array_slice( (array)( $r['sections'] ?? array() ), 0, 50 ) as $s )
        {
            if( !is_array( $s ) )
                continue;
            $o = array( 'title' => $txt( $s['title'] ?? '', 200 ), 'text' => $txt( $s['text'] ?? '', 2000 ), 'facts' => array(), 'notes' => array() );
            if( ( $k = $cls( $s['class'] ?? null ) ) !== null )
                $o['class'] = $k;
            foreach( array_slice( (array)( $s['facts'] ?? array() ), 0, 100 ) as $f )
                if( is_array( $f ) )
                    $o['facts'][] = array( 'label' => $txt( $f['label'] ?? '', 120 ), 'value' => $cell( $f['value'] ?? '' ) );
            foreach( array_slice( (array)( $s['notes'] ?? array() ), 0, 50 ) as $n )
                $o['notes'][] = $txt( $n, 500 );
            if( isset( $s['table'] ) && is_array( $s['table'] ) )
            {
                $cols = array();
                foreach( array_slice( (array)( $s['table']['columns'] ?? array() ), 0, 60, TRUE ) as $ck => $cl )
                    $cols[$txt( $ck, 60 )] = $txt( $cl, 120 );
                $rows = array();
                foreach( array_slice( (array)( $s['table']['rows'] ?? array() ), 0, 5000 ) as $row )
                {
                    if( !is_array( $row ) )
                        continue;
                    $x = array();
                    foreach( array_keys( $cols ) as $ck )
                        $x[$ck] = $cell( $row[$ck] ?? '' );
                    if( ( $k = $cls( $row['_class'] ?? null ) ) !== null )
                        $x['_class'] = $k;
                    $rows[] = $x;
                }
                $o['table'] = array( 'columns' => $cols, 'rows' => $rows );
            }
            $out['sections'][] = $o;
        }
        return $out;
    }

    /**
     * a table block: 'columns' (fields; 'edit' => TRUE: editable), 'key' (the column that names a row, not editable),
     * 'rows' (callable: the rows of the plug-in, column => value), 'check' (callable: the rows with the changes),
     * 'keep' => TRUE: a saved row is stored with its other columns as well (values() has them) - the plug-in can give
     * the row again when its source does not have it any more (e.g. an accepted rule whose change is gone)
     */
    private static function checkTable( string $where, array $b ): array
    {
        if( !isset( $b['rows'] ) )
            throw new Exception( $where . ': a table needs "rows" (callable)' );
        $cols = array();
        foreach( (array)( $b['columns'] ?? array() ) as $c )
        {
            $f = self::checkField( $where, $c );
            if( isset( $f['optionsOf'] ) )
                throw new Exception( $where . ': column ' . $f['name'] . ': options of the page only in a form' );
            if( isset( $cols[$f['name']] ) )
                throw new Exception( $where . ': column ' . $f['name'] . ' twice' );
            $f['edit'] = !empty( $c['edit'] );
            $cols[$f['name']] = $f;
        }
        if( count( $cols ) < 1 || count( $cols ) > 50 )
            throw new Exception( $where . ': 1 to 50 columns' );
        $key = $b['key'] ?? null;
        if( !is_string( $key ) || !isset( $cols[$key] ) || $cols[$key]['edit'] )
            throw new Exception( $where . ': "key" must name a column that is not editable' );
        if( count( array_filter( $cols, function( $c ) { return $c['edit']; } ) ) === 0 )
            throw new Exception( $where . ': at least one column with "edit" => TRUE' );
        return array( 'name' => $b['name'], 'kind' => 'table', 'title' => self::text( $b['title'] ?? $b['name'], 'title', 120 ),
            'text' => self::text( $b['text'] ?? '', 'text', 1000 ), 'fields' => $cols, 'key' => $key, 'rows' => $b['rows'], 'defaults' => null, 'check' => $b['check'] ?? null,
            'keep' => !empty( $b['keep'] ) );
    }

    /** a field of a form block: name, type, label, help, required, options (select), min / max (int), max (text), item (list) */
    private static function checkField( string $where, $f ): array
    {
        if( !is_array( $f ) || !is_string( $f['name'] ?? null ) || !preg_match( '/^[a-z][a-z0-9_]{0,40}$/', $f['name'] ) )
            throw new Exception( $where . ': a field needs a "name" (lower case letters, digits, _)' );
        $type = $f['type'] ?? null;
        if( !in_array( $type, self::FIELD_TYPES, TRUE ) )
            throw new Exception( $where . ': field ' . $f['name'] . ': "type" one of ' . implode( ', ', self::FIELD_TYPES ) );
        $out = array( 'name' => $f['name'], 'type' => $type, 'label' => self::text( $f['label'] ?? $f['name'], 'label', 80 ),
            'help' => self::text( $f['help'] ?? '', 'help', 300 ), 'required' => !empty( $f['required'] ) );
        // a select of a form whose options come with the page: 'options' => function( ViewerPluginPage $page ) { … } (value => label,
        // computed when the page is shown and again when the form is saved - e.g. the models of PANW data)
        if( $type === 'select' && ( $f['options'] ?? null ) instanceof Closure )
        {
            $out['options'] = array();
            $out['optionsOf'] = $f['options'];
        }
        elseif( $type === 'select' )
        {
            $out['options'] = array();
            foreach( (array)( $f['options'] ?? array() ) as $value => $label )
            {
                if( !preg_match( '/^[a-z0-9][a-z0-9_.-]{0,40}$/', (string)$value ) )
                    throw new Exception( $where . ': field ' . $f['name'] . ': option values with lower case letters, digits and . _ -' );
                $out['options'][(string)$value] = self::text( $label, 'option', 80 );
            }
            if( count( $out['options'] ) < 1 || count( $out['options'] ) > 200 )
                throw new Exception( $where . ': field ' . $f['name'] . ' needs "options" (value => label)' );
        }
        if( $type === 'int' )
            foreach( array( 'min', 'max' ) as $k )
                if( isset( $f[$k] ) )
                {
                    if( !is_int( $f[$k] ) )
                        throw new Exception( $where . ': field ' . $f['name'] . ': "' . $k . '" must be a number' );
                    $out[$k] = $f[$k];
                }
        if( $type === 'text' )
        {
            $max = $f['max'] ?? 200;
            if( !is_int( $max ) || $max < 1 || $max > 2000 )
                throw new Exception( $where . ': field ' . $f['name'] . ': "max" 1 to 2000' );
            $out['max'] = $max;
        }
        // a project file of a kind (playbook, bp): the form offers the files of the project, stored is the file id
        if( $type === 'file' )
        {
            if( !in_array( $f['kind'] ?? null, self::FIELD_FILE_KINDS, TRUE ) )
                throw new Exception( $where . ': field ' . $f['name'] . ': "kind" one of ' . implode( ', ', self::FIELD_FILE_KINDS ) );
            $out['kind'] = $f['kind'];
        }
        // a column of a table that is shown one entry per line (a list, or a text with line breaks) - not editable
        if( !empty( $f['lines'] ) )
        {
            if( !in_array( $type, array( 'list', 'text' ), TRUE ) || !empty( $f['edit'] ) )
                throw new Exception( $where . ': field ' . $f['name'] . ': "lines" only for a list or text that is not editable' );
            $out['lines'] = TRUE;
        }
        if( $type === 'list' )
        {
            $item = $f['item'] ?? 'text';
            if( !in_array( $item, self::LIST_ITEMS, TRUE ) )
                throw new Exception( $where . ': field ' . $f['name'] . ': "item" one of ' . implode( ', ', self::LIST_ITEMS ) );
            $out['item'] = $item;
        }
        return $out;
    }

    /** options a page gives a select: at most this many */
    const OPTIONS_MAX = 500;

    /**
     * the options of a select whose options come with the page (checkField: 'optionsOf'): value => label, checked as the
     * fixed ones (values: lower case letters, digits, . _ -; at most OPTIONS_MAX). Throws Exception.
     */
    public static function pageOptions( array $f, ViewerPluginPage $page ): array
    {
        $out = array();
        foreach( (array)( $f['optionsOf'] )( $page ) as $value => $label )
        {
            if( !preg_match( '/^[a-z0-9][a-z0-9_.-]{0,40}$/', (string)$value ) )
                throw new Exception( 'option values with lower case letters, digits and . _ -: ' . substr( (string)$value, 0, 40 ) );
            $out[(string)$value] = self::text( $label, 'option', 80 );
            if( count( $out ) > self::OPTIONS_MAX )
                throw new Exception( 'more than ' . self::OPTIONS_MAX . ' options' );
        }
        return $out;
    }

    /**
     * the value of a field, checked by its type: the stored form (int, bool, normalised address, list), null when
     * empty. Throws Exception (the message names the problem, not the field).
     */
    public static function fieldValue( array $f, $v )
    {
        if( $v === null || $v === '' || $v === array() )
        {
            if( $f['required'] )
                throw new Exception( 'is needed' );
            return $f['type'] === 'bool' ? FALSE : null;
        }
        switch( $f['type'] )
        {
            case 'bool':
                if( is_bool( $v ) )
                    return $v;
                if( in_array( $v, array( 'true', '1', 1 ), TRUE ) )
                    return TRUE;
                if( in_array( $v, array( 'false', '0', 0 ), TRUE ) )
                    return FALSE;
                throw new Exception( 'yes or no' );
            case 'int':
            case 'asn':
                if( is_string( $v ) && preg_match( '/^-?[0-9]{1,19}$/', trim( $v ) ) )
                    $v = (int)trim( $v );
                if( !is_int( $v ) )
                    throw new Exception( 'a number' );
                $min = $f['type'] === 'asn' ? 1 : ( $f['min'] ?? null );
                $max = $f['type'] === 'asn' ? 4294967295 : ( $f['max'] ?? null );
                if( ( $min !== null && $v < $min ) || ( $max !== null && $v > $max ) )
                    throw new Exception( $f['type'] === 'asn' ? 'an AS number (1 to 4294967295)' : 'a number from ' . ( $min ?? '…' ) . ' to ' . ( $max ?? '…' ) );
                return $v;
            case 'select':
                if( !is_string( $v ) || !isset( $f['options'][$v] ) )
                    throw new Exception( 'not one of the options' );
                return $v;
            case 'file':
                // the id of a project file - that it is one of this project and of the kind is checked by the viewer
                if( !is_string( $v ) || !preg_match( '/^[0-9a-f]{32}$/', $v ) )
                    throw new Exception( 'a file of the project' );
                return $v;
            case 'images':
                // names of pan-os-php images of the installation (and @viewer) - that they exist is checked by the viewer
                if( !is_array( $v ) || count( $v ) > 21 )
                    throw new Exception( 'a list of images' );
                $out = array();
                foreach( $v as $x )
                    if( !is_string( $x ) || !preg_match( '/^(@viewer|[a-z][a-z0-9-]{0,20})$/', $x ) )
                        throw new Exception( 'a list of images' );
                    elseif( !in_array( $x, $out, TRUE ) )
                        $out[] = $x;
                if( $f['required'] && count( $out ) === 0 )
                    throw new Exception( 'is needed' );
                return $out;
            case 'list':
                if( !is_array( $v ) || count( $v ) > 500 )
                    throw new Exception( 'a list (at most 500 entries)' );
                $out = array();
                foreach( array_values( $v ) as $i => $x )
                {
                    if( $x === '' || $x === null )
                        continue;
                    try
                    {
                        $out[] = self::scalarValue( $f['item'], $x, 200 );
                    }
                    catch( Exception $e )
                    {
                        throw new Exception( 'entry ' . ( $i + 1 ) . ': ' . $e->getMessage() );
                    }
                }
                if( $f['required'] && count( $out ) === 0 )
                    throw new Exception( 'is needed' );
                return $out;
            default:
                return self::scalarValue( $f['type'], $v, $f['max'] ?? 200 );
        }
    }

    /** text / ipv4 / ipv4-cidr / ipv6-cidr / hostname */
    private static function scalarValue( string $type, $v, int $max )
    {
        if( !is_string( $v ) || strlen( $v ) > $max || preg_match( '/[\x00-\x1f]/', $v ) )
            throw new Exception( 'text of at most ' . $max . ' characters' );
        $v = $type === 'text' ? $v : trim( $v );
        switch( $type )
        {
            case 'ipv4':
                if( filter_var( $v, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) === FALSE )
                    throw new Exception( 'an IPv4 address' );
                return $v;
            case 'ipv4-cidr':
                if( !preg_match( '#^([0-9.]+)/([0-9]{1,2})$#', $v, $m ) || filter_var( $m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) === FALSE || (int)$m[2] > 32 )
                    throw new Exception( 'an IPv4 network (a.b.c.d/n)' );
                $len = (int)$m[2];
                $net = long2ip( ip2long( $m[1] ) & ( $len === 0 ? 0 : ( ~0 << ( 32 - $len ) ) & 0xFFFFFFFF ) );
                if( $net !== $m[1] )
                    throw new Exception( 'not the network address of the subnet (' . $net . '/' . $len . ')' );
                return $net . '/' . $len;
            case 'ipv6-cidr':
                if( !preg_match( '#^([0-9a-fA-F:.]+)/([0-9]{1,3})$#', $v, $m ) || filter_var( $m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) === FALSE || (int)$m[2] > 128 )
                    throw new Exception( 'an IPv6 network (x::/n)' );
                $bin = inet_pton( $m[1] );
                $len = (int)$m[2];
                $net = '';
                for( $i = 0; $i < 16; $i++ )
                {
                    $bits = max( 0, min( 8, $len - 8 * $i ) );
                    $net .= chr( ord( $bin[$i] ) & ( ( 0xFF << ( 8 - $bits ) ) & 0xFF ) );
                }
                if( $net !== $bin )
                    throw new Exception( 'not the network address of the subnet (' . inet_ntop( $net ) . '/' . $len . ')' );
                return inet_ntop( $bin ) . '/' . $len;
            case 'hostname':
                if( strlen( $v ) > 253 || !preg_match( '/^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/', $v ) )
                    throw new Exception( 'a host name (letters, digits, -, labels separated by .)' );
                return strtolower( $v );
            default:
                return $v;
        }
    }

    private static function text( $v, string $what, int $max ): string
    {
        if( !is_string( $v ) || strlen( $v ) > $max || preg_match( '/[\x00-\x1f]/', $v ) )
            throw new Exception( '"' . $what . '": text of at most ' . $max . ' characters' );
        return $v;
    }

    /** run type => description, of the plug-ins that are switched on */
    public function runs( ?callable $on = null ): array
    {
        $runs = array();
        foreach( $this->plugins as $p )
            if( $on === null || $on( $p ) )
                $runs += $p['runs'];
        return $runs;
    }

    public function kinds( ?callable $on = null ): array
    {
        $kinds = array();
        foreach( $this->plugins as $p )
            if( $on === null || $on( $p ) )
                $kinds += $p['kinds'];
        return $kinds;
    }

    /** pages (interface 2) of the plug-ins that are switched on: <plugin>-<page> => description */
    public function pages( ?callable $on = null ): array
    {
        $pages = array();
        foreach( $this->plugins as $p )
            if( $on === null || $on( $p ) )
                $pages += $p['pages'] ?? array();
        return $pages;
    }

    /** project types (interface 2) of the plug-ins that are switched on: <plugin>-<type> => description */
    public function projectTypes( ?callable $on = null ): array
    {
        $types = array();
        foreach( $this->plugins as $p )
            if( $on === null || $on( $p ) )
                $types += $p['projectTypes'] ?? array();
        return $types;
    }

    public function playbookTypes( ?callable $on = null ): array
    {
        $types = array();
        foreach( $this->plugins as $p )
            if( $on === null || $on( $p ) )
                $types = array_merge( $types, $p['playbookTypes'] );
        return array_values( array_unique( $types ) );
    }
}

/** what a plug-in gets to build the arguments of a run: checked values and file names, never a path of the server */
class ViewerPluginRun
{
    /** @var array body of the request (not checked) */
    public $in;
    private $file;
    private $fields = array();

    /** the approved plan of a run type with 'approval' (a copy, as it was approved) */
    private $approved;

    /** what the run reads of the project (ViewerApp::pluginRunReader); null: nothing */
    private $project;

    public function __construct( array $in, callable $file, array $fields = array(), ?string $approved = null, ?callable $project = null )
    {
        $this->in = $in;
        $this->file = $file;
        $this->approved = $approved;
        $this->project = $project;
        foreach( $fields as $f )
            $this->fields[$f['name']] = $f;
    }

    /** the chosen value of a "select" field (one of its options); '' when not given */
    public function choice( string $field ): string
    {
        $v = $this->in[$field] ?? '';
        if( $v === '' )
            return '';
        if( !is_string( $v ) || !isset( $this->fields[$field]['options'][$v] ) )
            throw new ViewerException( $field . ': not one of the options', 400 );
        return $v;
    }

    /**
     * the name chosen in the "image" field of the run type ('' = the image of the viewer) - e.g. for the name of a
     * result file. Only the name: the image itself is known to the job runner alone.
     */
    public function image(): string
    {
        foreach( $this->fields as $f )
            if( $f['kind'] === 'image' )
            {
                $v = $this->in[$f['name']] ?? '';
                return is_string( $v ) && preg_match( '/^[a-z][a-z0-9-]{0,20}$/', $v ) ? $v : '';
            }
        return '';
    }

    /** the chosen values of a "multi" field (each one of its options); empty when not given */
    public function choices( string $field ): array
    {
        $v = $this->in[$field] ?? array();
        if( is_string( $v ) )
            $v = $v === '' ? array() : explode( ',', $v );
        if( !is_array( $v ) )
            throw new ViewerException( $field . ': a list of options', 400 );
        foreach( $v as $one )
            if( !is_string( $one ) || !isset( $this->fields[$field]['options'][$one] ) )
                throw new ViewerException( $field . ': not one of the options', 400 );
        return array_values( array_unique( $v ) );
    }

    /** text field: letters, digits, space and . _ - , : / (no quotes, no control characters); '' when not given */
    public function text( string $field, int $max = 200 ): string
    {
        $v = $this->in[$field] ?? '';
        if( !is_string( $v ) || strlen( $v ) > $max || !preg_match( '#^[A-Za-z0-9 _.,:/\-]*$#', $v ) )
            throw new ViewerException( $field . ': letters, digits, space and . _ - , : / only', 400 );
        return $v;
    }

    /** a location name; 'any' when not given */
    public function location( string $field = 'location' ): string
    {
        $v = $this->in[$field] ?? 'any';
        if( !is_string( $v ) || !preg_match( '/^[A-Za-z0-9 _.\-]{1,63}$/', $v ) )
            throw new ViewerException( $field . ': letters, digits, space and . _ - only', 400 );
        return $v;
    }

    /** a project file of the given kind, as the run sees it; null when the field is not given */
    public function file( string $field, string $kind ): ?string
    {
        if( !isset( $this->in[$field] ) || $this->in[$field] === '' )
            return null;
        return '%FILES%/' . ( $this->file )( $this->in[$field], $kind )['file'];
    }

    /**
     * a field 'secret': the file uploaded for this run only (POST …/secret-uploads, the token as value) - in the hidden
     * folder of the run, removed when the run ends; null when the field is not given
     */
    public function secret( string $field ): ?string
    {
        if( ( $this->fields[$field]['kind'] ?? null ) !== 'secret' )
            throw new ViewerException( 'plug-in: ' . $field . ' is not a field "secret"', 500 );
        $v = $this->in[$field] ?? '';
        if( $v === '' )
            return null;
        if( !is_string( $v ) || !preg_match( '/^[0-9a-f]{32}$/', $v ) )
            throw new ViewerException( $field . ': the token of an upload (POST …/secret-uploads)', 400 );
        return '%JOB%/.secret/' . $field;
    }

    /** a run type with 'approval': the plan as it was approved (a copy - a newer plan does not change it) */
    public function approved(): string
    {
        if( $this->approved === null )
            throw new ViewerException( 'plug-in: approved() only for a run type with "approval"', 500 );
        return $this->approved;
    }

    /**
     * a project with a project type: the JSON export (type=scm-export) of the newest import of the tenant of a role, as
     * the run sees it (read only) - e.g. left= / right= of type=scm-compare. Refused (409) with what is missing: the
     * project has no such role, the role is not bound to a tenant yet, or no import of the tenant has its export any more.
     */
    public function roleExport( string $role ): string
    {
        if( $this->project === null || !preg_match( '/^[a-z][a-z0-9-]{0,20}$/', $role ) )
            throw new ViewerException( 'plug-in: roleExport() needs the name of a role', 500 );
        return ( $this->project )( 'role-export', $role );
    }

    /**
     * a JSON result file of the newest finished run of another run type of this plug-in (e.g. the diff.json of its
     * compare run for its plan run), as the run sees it (read only): $run - the name of the run type as the plug-in
     * declares it, $file - a .json file in the folder of that run (at most one folder: plan/plan.json). Refused (409)
     * when there is no finished run or it has no such file. $ended: also a run that failed counts (the newest run that
     * ended and has the file) - for a run that finishes what another one did, also when that one stopped at an error.
     */
    public function result( string $run, string $file, bool $ended = FALSE ): string
    {
        if( $this->project === null || !preg_match( '/^[a-z][a-z0-9-]{0,30}$/', $run ) )
            throw new ViewerException( 'plug-in: result() needs the name of a run type of the plug-in', 500 );
        return $ended ? ( $this->project )( 'result', $run, $file, TRUE ) : ( $this->project )( 'result', $run, $file );
    }

    /**
     * a run type with 'approval' that names a review block: a .json file (at most one folder) of the run whose result
     * was approved - e.g. the plan next to the reviewed file. approved() is then the approval itself: a JSON file
     * {schema: pan-os-php-viewer-review-approval, run {jid}, file, sha256 (of the reviewed file), items [ids],
     * approvals {id: {by, at}}} as it was when the run was queued.
     */
    public function approvedResult( string $file ): string
    {
        if( $this->project === null || $this->approved === null )
            throw new ViewerException( 'plug-in: approvedResult() only for a run type with "approval"', 500 );
        return ( $this->project )( 'approved-result', $file );
    }

    /** the decoded content of a project file (JSON) of the given kind; null when the field is not given */
    public function json( string $field, string $kind )
    {
        if( !isset( $this->in[$field] ) || $this->in[$field] === '' )
            return null;
        return json_decode( (string)file_get_contents( ( $this->file )( $this->in[$field], $kind )['path'] ), TRUE );
    }

    /**
     * a JSON file for this run, built from what a page of the plug-in holds in this project (its stored values, table
     * rows, runs and their results): $build( ViewerPluginPage $page ) returns the content - an array, or null for "no
     * file". The viewer writes it once per content (plugin-pages/<page>/inputs/<sha256>.json, at most 1 MB) and the
     * run reads it (read only). null: the page gave no content.
     */
    public function pageFile( string $page, callable $build ): ?string
    {
        if( $this->project === null || !preg_match( '/^[a-z][a-z0-9-]{0,30}$/', $page ) )
            throw new ViewerException( 'plug-in: pageFile() needs the name of a page of the plug-in', 500 );
        return ( $this->project )( 'page-file', $page, $build );
    }

    /**
     * a run type with 'store': the folder with the files of the secret store of the plug-in in this project, as the
     * run sees it (plain while the run runs, removed when it ends; 'write': kept again when it finishes without an
     * error). The tool decides which files there are; nothing of it belongs into run.log or a result file.
     */
    public function store(): string
    {
        if( $this->project === null )
            throw new ViewerException( 'plug-in: store() only for a run type with "store"', 500 );
        return ( $this->project )( 'store' );
    }

    /** a file in the folder of the run (result files) */
    public function out( string $name ): string
    {
        if( !preg_match( '/^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$/', $name ) )
            throw new ViewerException( 'plug-in: not a plain file name', 500 );
        return '%JOB%/' . $name;
    }
}

/**
 * what the callables of a page (defaults, check) get: the stored values of the page and read access to the data of the
 * project the viewer has (the SCM tab) - never a path of the server, nothing to write
 */
class ViewerPluginPage
{
    /** @var array block => values (stored) */
    private $saved;
    private $reader;

    public function __construct( array $saved, callable $reader )
    {
        $this->saved = $saved;
        $this->reader = $reader;
    }

    /** the stored values of a block of this page (empty: not saved yet); a table: the changes, key => column => value */
    public function values( string $block ): array
    {
        return $this->saved[$block] ?? array();
    }

    /**
     * a table block of this page as it is now: its rows with the stored changes, key => column => value (null:
     * not a table of this page)
     */
    public function rows( string $block ): ?array
    {
        return ( $this->reader )( 'rows', $block );
    }

    /**
     * the data of one endpoint of the newest state of a page of the SCM tab (Prisma Access: infra, sc, rn, mugw, …),
     * as the SCM API gave it ('data' of the export file); null: no such state / endpoint. $role (a project with a
     * project type): only states of the tenant of that role
     */
    public function scmPa( string $page, string $endpoint, ?string $role = null )
    {
        return ( $this->reader )( 'scm-pa', $page, $endpoint, $role );
    }

    /**
     * the secret store of the plug-in in this project, without its content: saved (time), run (the run that wrote it),
     * files (name => size); null: nothing is stored
     */
    public function store(): ?array
    {
        return ( $this->reader )( 'store' );
    }

    /** a project with a project type: a role and its binding - name, title, kind, write, target (null: not bound yet) */
    public function role( string $role ): ?array
    {
        return ( $this->reader )( 'role', $role );
    }

    /**
     * a project with a project type: the newest import of the tenant of a role that still has its JSON export - jid (the
     * run), tsg, finished (seconds since 1970), by (who started it), created_at (of the export) and areas (the areas it
     * read); null: the role is not bound, or there is no such import. What ViewerPluginRun::roleExport() gives a run.
     */
    public function roleExport( string $role ): ?array
    {
        return ( $this->reader )( 'role-export', $role );
    }

    /**
     * a small JSON result file of a run of this plug-in in this project (a jid of runs(), any state - also a failed
     * one): decoded, or null (no such run / file, more than 2 MB, not JSON). $file: a .json in the folder of the run,
     * at most one folder. For a page that shows what a run did (e.g. the result per operation of an apply).
     */
    public function runJson( string $jid, string $file ): ?array
    {
        return ( $this->reader )( 'run-json', $jid, $file );
    }

    /**
     * the runs of the project, newest first (at most 1000): jid, type, cid (the version it ran on), image (name; null:
     * the image of the viewer), image_id (the id of the image it ran with; null: not known), state, created, started,
     * finished, error, has_stats, has_result, saved; for a playbook run 'playbook' (file id, or "predefined:<name>"),
     * 'then' (file id), 'bp' (file id); for a diff run 'run1' / 'run2' (the two run results it compared) or 'other' (the
     * other version), 'diff' (PASS / FAIL: the FinalResult of type=diff) and 'diff_hash' (fingerprint of its differences:
     * the same differences, the same hash); every finished run 'panosphp' (the pan-os-php version from its run.log, e.g.
     * 2.1.62); a finished playbook run with continue-on-error 'failed_steps' (step, command, exit of each step that
     * failed; an empty list: none failed) - null when not set
     */
    public function runs(): array
    {
        return (array)( $this->reader )( 'runs' );
    }

    /**
     * the versions of the project, newest first: cid, name, note, created, size, from_run (the run whose result it is;
     * null: uploaded / imported / changed in the viewer), platform (panorama, firewall, scm, unknown - as pan-os-php
     * tells it from the XML)
     */
    public function versions(): array
    {
        return (array)( $this->reader )( 'versions' );
    }

    /** the project files: fid, kind, name, size, created */
    public function files(): array
    {
        return (array)( $this->reader )( 'files' );
    }

    /** the names of the pan-os-php images of the installation a run can use (PANOSPHP_VIEWER_CONTAINER_IMAGES); the image of the viewer is "@viewer" */
    public function images(): array
    {
        return (array)( $this->reader )( 'images' );
    }

    /** the release the viewer itself is (main, dev, beta, alpha - PH::frameworkRelease()); null: not known */
    public function viewerRelease(): ?string
    {
        $r = ( $this->reader )( 'viewer-release' );
        return is_string( $r ) ? $r : null;
    }

    /**
     * the id each image of images() has now (docker / podman: sha256:…), name => id; null: not known (no container
     * runtime, not pulled yet). A run has the id it ran with (runs(): image_id) - another one now: the image changed.
     */
    public function imageIds(): array
    {
        return (array)( $this->reader )( 'image-ids' );
    }

    /**
     * the figures of two finished runs of the project with a stats result compared ("Compare stats", StatsCompare::compare():
     * equal, same, changed, only_a, only_b, blocks, …); null: one of them is no such run
     */
    public function statsCompare( string $a, string $b ): ?array
    {
        return ( $this->reader )( 'stats-compare', $a, $b );
    }

    /**
     * the visibility not 100 % of a finished run with a stats result (StatsCompare::notFull with the exclusions of
     * compare-stats-not-100), every statistics block: list of block, name, group, value; null: no such run
     */
    public function notFull( string $jid ): ?array
    {
        return ( $this->reader )( 'not-full', $jid );
    }

    /**
     * the figures of a finished run of the project with a stats result (a stats run, or a playbook run with a stats
     * step), every statistics block as one level: header => name => value, nested names with " / " ("address objects /
     * total" => 12, "security rules" => 40); null: no such run
     */
    public function stats( string $jid ): ?array
    {
        return ( $this->reader )( 'stats', $jid );
    }

    /**
     * the rows of a source of PANW data as the tab PANW data shows them (the data of the installation, else of the
     * image): columns, rows, total, meta, choices (the offers of the filters, e.g. every model of product-comparison) -
     * at most 500 rows from $offset; $filter: the filters of the source (product-comparison: 'products' => 'pa-3440,pa-3050').
     * null: no such source, a live source (Threat Vault) or no data
     */
    public function panwData( string $source, array $filter = array(), int $offset = 0 ): ?array
    {
        return ( $this->reader )( 'panw-data', $source, $filter, $offset );
    }

    /**
     * the differences of a finished diff run of the project (what the diff view shows, DiffLog): final (PASS / FAIL),
     * count, truncated (more than 5000 entries), entries: xpath, lines ('+…' only in the second file, '-…' only in the
     * first), lines_cut (lines of the entry not kept, above 300); null: no finished diff run
     */
    public function diffEntries( string $jid ): ?array
    {
        return ( $this->reader )( 'diff-entries', $jid );
    }
}

/**
 * what the report, the actions and the export of a report block get besides the page (interface 2): read access to the
 * data of the viewer for the user who looks at the page - his copy of the support portal, the PANW data, his projects
 * (read permission), his API keys (label and target only), the parameters of a global page - and a state of the plug-in
 * per user (JSON). panosOp(): only in an action with 'key' => 'panos' - a read-only operational command (<show>…) with the
 * key the user picked; the plug-in never gets the key. Nothing here returns a secret.
 */
class ViewerPluginContext
{
    private $params;
    private $reader;

    public function __construct( array $params, callable $reader )
    {
        $this->params = $params;
        $this->reader = $reader;
    }

    /** a parameter of the address of a global page (checked against its pattern); '' when not given */
    public function param( string $name ): string
    {
        return (string)( $this->params[$name] ?? '' );
    }

    /** the project of a project page: pid, name, platform of its newest version (panorama, firewall, scm, unknown); null: a global page */
    public function project(): ?array
    {
        return ( $this->reader )( 'project' );
    }

    /** the user: login name */
    public function user(): string
    {
        return (string)( $this->reader )( 'user' );
    }

    /** the user's copy of the support portal (PanwSupportStore); an exception when he may not use the support portal */
    public function supportStore(): PanwSupportStore
    {
        return ( $this->reader )( 'support-store' );
    }

    /** the folder of a source of PANW data (the installation, else the image); null: no data */
    public function panwDir( string $source ): ?string
    {
        return ( $this->reader )( 'panw-dir', $source );
    }

    /** a live query of a source of PANW data with the user's sign-in (support-updates, …) - in => table */
    public function panwLive( string $source, array $in ): array
    {
        return ( $this->reader )( 'panw-live', $source, array_map( 'strval', $in ) );
    }

    /** whether the user is signed in for a live source (support-updates: the support portal) */
    public function signedIn( string $source ): bool
    {
        return (bool)( $this->reader )( 'signed-in', $source );
    }

    /** the projects the user can read: pid, name */
    public function projects(): array
    {
        return (array)( $this->reader )( 'projects' );
    }

    /**
     * the newest version of a project the user can read: cid, name, created, platform, and 'file' - its configuration,
     * to read (never to change); null: no version / no such project
     */
    public function projectConfig( string $pid ): ?array
    {
        return ( $this->reader )( 'project-config', $pid );
    }

    /** the user's API keys of firewalls / Panorama: kid, label, target, port, project (used by the project of $pid) - never the key */
    public function keys( ?string $pid = null ): array
    {
        return (array)( $this->reader )( 'keys', $pid );
    }

    /** the key the user picked for this action: kid, label, target, port (null: none) */
    public function key(): ?array
    {
        return ( $this->reader )( 'key' );
    }

    /** a read-only operational command (<show>…) with the key the user picked for this action - the answer of the XML API */
    public function panosOp( string $cmd ): DOMDocument
    {
        return ( $this->reader )( 'panos-op', $cmd );
    }

    /** a state of the plug-in for this user (null: none) - per plug-in, $name: [a-z0-9-] */
    public function state( string $name ): ?array
    {
        return ( $this->reader )( 'state', $name );
    }

    public function setState( string $name, ?array $data ): void
    {
        ( $this->reader )( 'set-state', $name, $data );
    }
}
