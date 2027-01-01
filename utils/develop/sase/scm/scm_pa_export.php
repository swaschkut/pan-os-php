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

// Export Prisma Access configuration of one tenant (TSG): infrastructure, Remote Networks (RN / RN-SPN), Service Connections (SC-CAN),
// Mobile Users (GlobalProtect), Prisma Browser, IAM (documentation), config (folders / snippets, objects, security) + migration checklist
// see utils/develop/sase/scm/README_pa_export.md
//
// php utils/develop/sase/scm/scm_pa_export.php in=scm-api://<TSG_ID> [area=infra,config,remote-networks,service-connections,mobile-users,explicit-proxy,prisma-browser,iam,dlp,cie,tenant] [outdir=export] [egressip] [egressip-env=prod8|prod6|prod|prod<N>|auto] [psk-list] [master-key=...] [debugapi]

// the repository root on the include path: the script also starts from another folder and without include_path in php.ini
set_include_path( dirname(__FILE__) . '/../../../../' . PATH_SEPARATOR . get_include_path() );
require_once("lib/pan_php_framework.php");
require_once("utils/lib/UTIL.php");
require_once(dirname(__FILE__) . "/lib/SCMPrismaAccessExport.php");

PH::print_stdout();
PH::print_stdout("***********************************************");
PH::print_stdout("*********** " . basename(__FILE__) . " UTILITY **************");
PH::print_stdout();

PH::print_stdout( "PAN-OS-PHP version: ".PH::frameworkVersion() );

$supportedArguments = Array();
$supportedArguments['in'] = Array('niceName' => 'in', 'shortHelp' => 'SCM tenant. ie: in=scm-api://<TSG_ID>', 'argDesc' => 'scm-api://[TSG_ID]');
$supportedArguments['area'] = Array('niceName' => 'area', 'shortHelp' => 'comma separated areas to export: ' . implode(",", SCMPrismaAccessExport::AREAS) . ' (default: all)', 'argDesc' => '[area1,area2]');
$supportedArguments['deployment-state'] = Array('niceName' => 'deployment-state', 'shortHelp' => 'also read which Prisma Access deployments are set up (Mobile Users, Explicit Proxy, Remote Networks, Service Connections), without exporting their areas: five requests, of every entry only id, name, folder, enabled, portal host name are written - for the reports (reached_devices, filter is.unused / is.not.deployed) with area=config');
$supportedArguments['outdir'] = Array('niceName' => 'outdir', 'shortHelp' => 'base directory for the export; files go to <outdir>/<TSG_ID>/<timestamp>/ (default: export)', 'argDesc' => '[directory]');
$supportedArguments['folder'] = Array('niceName' => 'folder', 'shortHelp' => 'SCM folder for the Remote Network IKE/IPsec objects (default: "Remote Networks")', 'argDesc' => '[folder]');
$supportedArguments['sc-folder'] = Array('niceName' => 'sc-folder', 'shortHelp' => 'SCM folder for the Service Connection IKE/IPsec/QoS objects (default: "Service Connections")', 'argDesc' => '[folder]');
$supportedArguments['mu-folder'] = Array('niceName' => 'mu-folder', 'shortHelp' => 'SCM folder for the Mobile Users identity / mobile-agent objects (default: "Mobile Users")', 'argDesc' => '[folder]');
$supportedArguments['container'] = Array('niceName' => 'container', 'shortHelp' => 'config area: comma separated folder / snippet names to export (default: all containers; the hierarchy is always exported)', 'argDesc' => '[name1,name2]');
$supportedArguments['config-types'] = Array('niceName' => 'config-types', 'shortHelp' => 'config area: comma separated object types, e.g. addresses,security-rules (default: all)', 'argDesc' => '[type1,type2]');
$supportedArguments['config-scope'] = Array('niceName' => 'config-scope', 'shortHelp' => 'config area: comma separated groups ' . implode(",", SCMPrismaAccessExport::CONFIG_GROUPS) . ' (default: all)', 'argDesc' => '[group1,group2]');
$supportedArguments['config-sync'] = Array('niceName' => 'config-sync', 'shortHelp' => 'config area: only the SCM types of one list of pan-os-php / the config viewer: ' . implode(",", array_keys(SCMPrismaAccessExport::CONFIG_SYNC_AREAS)) . '; one rule type: rule:security|' . implode("|", array_slice(array_keys(SCMPrismaAccessExport::CONFIG_SYNC_RULETYPES), 1)) . ' - with config-base= a sync', 'argDesc' => '[type]');
$supportedArguments['config-base'] = Array('niceName' => 'config-base', 'shortHelp' => 'config area, sync: an earlier export folder of the same tenant (<outdir>/<TSG_ID>[/<timestamp>]) - what this run does not read (config-sync= / config-types= / container=) is taken from it, the new export folder holds the whole configuration again', 'argDesc' => '[directory]');
$supportedArguments['config-mode'] = Array('niceName' => 'config-mode', 'shortHelp' => 'config area: leaf (default: the deepest folders and every snippet are queried, every folder in between is checked by count and queried directly if its count differs - complete) | all (every container is queried directly - slow)', 'argDesc' => 'leaf|all');
$supportedArguments['config-devices'] = Array('niceName' => 'config-devices', 'shortHelp' => 'config area: also export device folders (type cloud / on-prem)');
$supportedArguments['config-parallel'] = Array('niceName' => 'config-parallel', 'shortHelp' => 'config area: concurrent API requests (default 16, lowered to 8 after HTTP 429; 1 = sequential)', 'argDesc' => 'N');
$supportedArguments['config-page-size'] = Array('niceName' => 'config-page-size', 'shortHelp' => 'config area: entries per API page (default 10000; the server may cap it)', 'argDesc' => 'N');
$supportedArguments['config-internal'] = Array('niceName' => 'config-internal', 'shortHelp' => 'config area: security profile sections only the internal UI API returns (decoder, inline ML, inline cloud analysis, rule action default, advanced DNS) -> config/internal/<type>.json (default yes; host: ui-api-host=)', 'argDesc' => 'yes|no');
$supportedArguments['config-heavy-types'] = Array('niceName' => 'config-heavy-types', 'shortHelp' => 'config area: also export types whose answers contain the whole predefined catalog per folder (applications) - very slow');
$supportedArguments['config-predefined-snippets'] = Array('niceName' => 'config-predefined-snippets', 'shortHelp' => 'config area: also export predefined snippets (large)');
$supportedArguments['dlp-api-host'] = Array('niceName' => 'dlp-api-host', 'shortHelp' => 'dlp area: host of the Enterprise DLP API (default ' . SCMPrismaAccessExport::DLP_API_HOST_DEFAULT . ')', 'argDesc' => '[host]');
$supportedArguments['dlp-predefined-full'] = Array('niceName' => 'dlp-predefined-full', 'shortHelp' => 'dlp area: store the predefined entries completely (default: compact against the reference dlp_predefined.json of pan-os-php, complete when there is none)');
$supportedArguments['dlp-predefined-update'] = Array('niceName' => 'dlp-predefined-update', 'shortHelp' => 'dlp area: write the reference dlp_predefined.json of pan-os-php from the predefined entries of this tenant (for the maintainer, on demand)');
$supportedArguments['dlp-predefined-out'] = Array('niceName' => 'dlp-predefined-out', 'shortHelp' => 'dlp area, with dlp-predefined-update: write the reference into this file instead (the config viewer: the reference of the installation)', 'argDesc' => '[file]');
$supportedArguments['cie-groups'] = Array('niceName' => 'cie-groups', 'shortHelp' => 'cie area: also read the groups of the directories (cie/05_groups.json) - a large directory takes minutes; default: only how many groups a directory has');
$supportedArguments['ui-api-host'] = Array('niceName' => 'ui-api-host', 'shortHelp' => 'explicit-proxy area and config-internal: internal UI API host of the tenant (default: the one the Subscription Service names for the tenant, else ' . SCMPrismaAccessExport::UI_API_HOST_DEFAULT . '; see browser developer tools: requests to /api/config/v9.2/...)', 'argDesc' => '[host]');
$supportedArguments['egressip'] = Array('niceName' => 'egressip', 'shortHelp' => 'also download the egress IPs via the Prisma Access egress-IP API (API key from .panconfkeystore egressip_tsg_id<TSG_ID>, else api_key of shared-infrastructure-settings, else asked for)');
$supportedArguments['egressip-env'] = Array('niceName' => 'egressip-env', 'shortHelp' => 'egress-IP API host api.<env>.datapath.prismaaccess.com: prod8 (default) | prod6 | prod (older tenants) | another prod<N> | auto (prod8, on HTTP 401 / 403 prod6, then prod)', 'argDesc' => 'prod8|prod6|prod|prod<N>|auto');
$supportedArguments['egressip-key-out'] = Array('niceName' => 'egressip-key-out', 'shortHelp' => 'write the egress-IP API key the SCM API gives in shared-infrastructure-settings (api_key; area infra) into this file (chmod 600, only the key) - e.g. for the key store of the config viewer; the export files keep it redacted', 'argDesc' => '[file]');
$supportedArguments['psk-list'] = Array('niceName' => 'psk-list', 'shortHelp' => 'write the secret lists (chmod 600) with the decrypted current value and an empty *_new column for the import: psk-list.csv + bgp-secret-list.csv (remote-networks, service-connections), secret-list.csv (mobile-users)');
$supportedArguments['master-key'] = Array('niceName' => 'master-key', 'shortHelp' => 'master key to decrypt PSKs and BGP secrets (default: PAN-OS default master key)', 'argDesc' => '[master-key]');
$supportedArguments['debugapi'] = Array('niceName' => 'DebugAPI', 'shortHelp' => 'prints API calls when they happen');
$supportedArguments['help'] = Array('niceName' => 'help', 'shortHelp' => 'this message');

$usageMsg = PH::boldText("USAGE: ")."php ".basename(__FILE__)." in=scm-api://<TSG_ID> [area=infra,config,remote-networks,service-connections,mobile-users,explicit-proxy,prisma-browser,iam,dlp,cie,tenant] [outdir=export] [egressip] [egressip-env=prod8|prod6|prod|prod<N>|auto] [psk-list] [master-key=...]\n".
    "php ".basename(__FILE__)." help          : more help messages\n";
##############

$util = new UTIL( "custom", $argv, $argc, __FILE__, $supportedArguments, $usageMsg );
$util->utilInit();

##########################################

/* @var PanSCMAPIConnector $connector */
$connector = $util->pan->connector;
if( !is_object($connector) || get_class($connector) !== "PanSCMAPIConnector" )
    derr( "argument in=scm-api://<TSG_ID> is required", null, FALSE );

if( isset(PH::$args['debugapi']) )
    $connector->setShowApiCalls( TRUE );

$tsg = $connector->apihost;

//$defaultArea can be set by a wrapper script (scm_rn_export.php)
$areaArg = isset(PH::$args['area']) ? PH::$args['area'] : ( isset($defaultArea) ? $defaultArea : implode(",", SCMPrismaAccessExport::AREAS) );
$areas = array_values( array_filter( array_map('trim', explode(",", $areaArg)) ) );

$outdir = isset(PH::$args['outdir']) ? PH::$args['outdir'] : "export";
$folder = isset(PH::$args['folder']) ? PH::$args['folder'] : "Remote Networks";
$egressEnv = isset(PH::$args['egressip-env']) ? PH::$args['egressip-env'] : "prod8";
if( $egressEnv !== "auto" && !preg_match( '/^prod[0-9]{0,2}$/', $egressEnv ) )
    derr( "egressip-env must be prod8, prod6, prod, another prod<N> or auto", null, FALSE );

########################################################################################################################

$export = new SCMPrismaAccessExport( $connector, $tsg, $outdir, $folder, $areas );
if( isset(PH::$args['sc-folder']) && PH::$args['sc-folder'] !== "" )
    $export->folders[SCMPrismaAccessExport::AREA_SC] = PH::$args['sc-folder'];
if( isset(PH::$args['mu-folder']) && PH::$args['mu-folder'] !== "" )
    $export->folders[SCMPrismaAccessExport::AREA_MU] = PH::$args['mu-folder'];
$export->deploymentState = isset(PH::$args['deployment-state']);

$listArg = function( $name ){
    if( !isset(PH::$args[$name]) || PH::$args[$name] === "" )
        return null;
    return array_values( array_filter( array_map('trim', explode(",", PH::$args[$name])) ) );
};
$export->configOptions = array(
    'containers' => $listArg('container'),
    'types' => $listArg('config-types'),
    'scope' => $listArg('config-scope'),
    'mode' => isset(PH::$args['config-mode']) ? PH::$args['config-mode'] : 'leaf',
    'devices' => isset(PH::$args['config-devices']),
    'predefined_snippets' => isset(PH::$args['config-predefined-snippets']),
    'heavy_types' => isset(PH::$args['config-heavy-types']),
    'internal' => !( isset(PH::$args['config-internal']) && in_array(strtolower((string)PH::$args['config-internal']), array('no', 'false', '0'), TRUE) ),
    'parallel' => isset(PH::$args['config-parallel']) ? (int)PH::$args['config-parallel'] : 16,
    'page_size' => isset(PH::$args['config-page-size']) ? (int)PH::$args['config-page-size'] : 10000,
);
// sync: the types of one list (config-sync=), the rest of the configuration from an earlier export (config-base=)
if( isset(PH::$args['config-sync']) && PH::$args['config-sync'] !== "" )
{
    if( $export->configOptions['types'] !== null )
        derr( "config-sync and config-types: only one of them", null, FALSE );
    $export->configOptions['types'] = SCMPrismaAccessExport::configSyncTypes( PH::$args['config-sync'] );
    // then the types the objects read refer to (the address a rule names), see SCMPrismaAccessExport::CONFIG_TYPE_REFERENCES
    $export->configOptions['follow'] = TRUE;
    if( $export->configOptions['types'] === null )
        derr( "config-sync: unknown type '" . PH::$args['config-sync'] . "' - supported: " . implode(",", array_keys(SCMPrismaAccessExport::CONFIG_SYNC_AREAS))
            . "; rule:" . implode("|", array_keys(SCMPrismaAccessExport::CONFIG_SYNC_RULETYPES)), null, FALSE );
}
$configBase = null;
if( isset(PH::$args['config-base']) && PH::$args['config-base'] !== "" )
{
    if( !in_array( SCMPrismaAccessExport::AREA_CONFIG, $areas, TRUE ) )
        derr( "config-base: needs area=config", null, FALSE );
    $configBase = SCMPrismaAccessExport::configBaseDir( PH::$args['config-base'] );
    if( $configBase === null )
        derr( "config-base: '" . PH::$args['config-base'] . "' is no export folder with a config area (manifest.json, config/)", null, FALSE );
    $export->configOptions['base'] = $configBase;
    // some containers only: the security profile sections of the internal UI API are one file for all folders - the
    // one of the base stays
    if( $export->configOptions['containers'] !== null )
        $export->configOptions['internal'] = FALSE;
}
if( !in_array($export->configOptions['mode'], array('leaf', 'all'), TRUE) )
    derr( "config-mode must be leaf or all", null, FALSE );
if( $export->configOptions['scope'] !== null )
    foreach( $export->configOptions['scope'] as $g )
        if( !in_array($g, SCMPrismaAccessExport::CONFIG_GROUPS, TRUE) )
            derr( "config-scope: unknown group '" . $g . "' - supported: " . implode(",", SCMPrismaAccessExport::CONFIG_GROUPS), null, FALSE );
if( $export->configOptions['types'] !== null )
{
    $known = array_map( function($t){ return $t['name']; }, SCMPrismaAccessExport::getConfigTypes() );
    foreach( $export->configOptions['types'] as $t )
        if( !in_array($t, $known, TRUE) )
            derr( "config-types: unknown type '" . $t . "' - supported: " . implode(",", $known), null, FALSE );
}
if( isset(PH::$args['ui-api-host']) && PH::$args['ui-api-host'] !== "" )
    $export->uiApiHost = preg_replace( '#^https?://#', '', rtrim(PH::$args['ui-api-host'], "/") );
elseif( count(array_intersect( $areas, array( SCMPrismaAccessExport::AREA_EP, SCMPrismaAccessExport::AREA_MU, SCMPrismaAccessExport::AREA_TENANT ) )) > 0
    || $export->deploymentState
    || ( in_array( SCMPrismaAccessExport::AREA_CONFIG, $areas, TRUE ) && $export->configOptions['internal'] ) )
{
    // the host belongs to the tenant: the Subscription Service names it
    $export->uiApiHost = $connector->uiApiHost();
    PH::print_stdout( " * internal UI API host: " . $export->uiApiHost . " (" . $connector->uiApiHostText() . ")"
        . ( $connector->uiApiHostSource === 'default' ? " - enter it: ui-api-host= / 'UI API host' of the SCM key" : "" ) );
}
if( isset(PH::$args['dlp-api-host']) && PH::$args['dlp-api-host'] !== "" )
{
    $export->dlpApiHost = preg_replace( '#^https?://#', '', rtrim(PH::$args['dlp-api-host'], "/") );
    if( !preg_match( '/^[A-Za-z0-9.-]{1,200}$/', $export->dlpApiHost ) )
        derr( "dlp-api-host: a host name", null, FALSE );
}
// the reference of the predefined DLP entries is written from the complete entries
$export->dlpPredefinedFull = isset(PH::$args['dlp-predefined-full']) || isset(PH::$args['dlp-predefined-update']);
if( isset(PH::$args['dlp-predefined-out']) && PH::$args['dlp-predefined-out'] !== '' )
    $export->dlpPredefinedOut = (string)PH::$args['dlp-predefined-out'];
$export->cieGroups = isset(PH::$args['cie-groups']);
$dir = $export->prepareDirectory();

PH::print_stdout();
PH::print_stdout( " * TSG: " . $tsg );
PH::print_stdout( " * areas: " . implode(", ", $export->areas) );
PH::print_stdout( " * export directory: " . $dir );
PH::print_stdout();

$export->exportEndpoints();
if( $export->hasArea(SCMPrismaAccessExport::AREA_CONFIG) )
    $export->exportConfig();

// the egress-IP API key of the tenant (api_key of shared-infrastructure-settings): only into the file asked for
if( isset(PH::$args['egressip-key-out']) && PH::$args['egressip-key-out'] !== '' )
{
    $apiKey = $export->getSecret('shared-infrastructure-settings.api_key');
    if( $apiKey !== null && $apiKey !== '' )
    {
        $old = umask(0077);
        file_put_contents( PH::$args['egressip-key-out'], $apiKey );
        umask($old);
        @chmod( PH::$args['egressip-key-out'], 0600 );
        PH::print_stdout( " * egress-IP API key (api_key of shared-infrastructure-settings) written to " . PH::$args['egressip-key-out'] . " - SECRET" );
    }
    else
        PH::print_stdout( " * egress-IP API key: none in shared-infrastructure-settings (area infra not exported / not set)" );
}

$egressKey = null;
if( isset(PH::$args['egressip']) )
{
    //1) .panconfkeystore  2) api_key of shared-infrastructure-settings (only if exported)  3) ask + store
    $egressKey = $connector->getEgressIPApiKey( $tsg, FALSE );
    if( $egressKey === null && $export->getSecret('shared-infrastructure-settings.api_key') !== null )
    {
        $egressKey = $export->getSecret('shared-infrastructure-settings.api_key');
        PH::print_stdout( " * egress-IP API key: using api_key of shared-infrastructure-settings (not stored)" );
    }
    if( $egressKey === null )
        $egressKey = $connector->getEgressIPApiKey( $tsg, TRUE );
}
//egress IPs belong to infra: no "skipped" entry for exports without infra unless egressip was requested
if( $export->hasArea(SCMPrismaAccessExport::AREA_INFRA) || isset(PH::$args['egressip']) )
    $export->exportEgressIP( $egressKey, $egressEnv );

$mappings = array();
$secretStats = array();
$masterKey = ( isset(PH::$args['master-key']) && PH::$args['master-key'] !== "" ) ? PH::$args['master-key'] : null;
foreach( $export->connectionAreas() as $area )
{
    $mappings[$area] = $export->buildIPMapping( $area );

    if( isset(PH::$args['psk-list']) )
    {
        $psk = $export->writePSKList( $masterKey, $area );
        $bgp = $export->writeBGPSecretList( $masterKey, $area );
        $secretStats[$area] = array( 'psk' => $psk, 'bgp_secret' => $bgp );
        PH::print_stdout( " * " . $area . "/psk-list.csv: " . $psk['gateways'] . " gateway(s), decrypted: " . $psk['decrypted'] . ", failed: " . $psk['decrypt_failed'] );
        PH::print_stdout( " * " . $area . "/bgp-secret-list.csv: " . $bgp['secrets'] . " secret(s), decrypted: " . $bgp['decrypted'] . ", failed: " . $bgp['decrypt_failed'] );
    }
}
if( $export->hasArea(SCMPrismaAccessExport::AREA_MU) )
{
    $mappings[SCMPrismaAccessExport::AREA_MU] = $export->buildMobileUsersMapping();
    if( isset(PH::$args['psk-list']) )
    {
        $sec = $export->writeSecretList( SCMPrismaAccessExport::AREA_MU, $masterKey );
        $secretStats[SCMPrismaAccessExport::AREA_MU] = array( 'secret' => $sec );
        PH::print_stdout( " * " . SCMPrismaAccessExport::AREA_MU . "/secret-list.csv: " . $sec['secrets'] . " secret(s), decrypted: " . $sec['decrypted'] . ", failed: " . $sec['decrypt_failed'] . ", hashed: " . $sec['hashed'] );
    }
}
if( count($secretStats) > 0 )
    PH::print_stdout( PH::boldText("   ! psk-list.csv / bgp-secret-list.csv / secret-list.csv contain cleartext secrets - keep them out of tickets / git") );

$manifest = $export->writeManifest( PH::frameworkVersion(), $mappings, $secretStats );

// sync: what this run did not read, from the earlier export - the folder holds the whole configuration again
$configSync = $configBase !== null ? $export->mergeConfigBase( $configBase ) : null;

########################################################################################################################

PH::print_stdout();
if( $configSync !== null )
{
    PH::print_stdout( " * sync: read now: " . ( $export->configOptions['types'] !== null ? implode( ", ", $export->configOptions['types'] ) : "every type" )
        . ( $export->configOptions['containers'] !== null ? " of " . implode( ", ", $export->configOptions['containers'] ) : " of every folder / snippet" )
        . ( count( $export->configStats['followed'] ) > 0 ? " and what they refer to: " . implode( ", ", $export->configStats['followed'] ) : "" )
        . " - " . $configSync['from_base'] . " file(s) of the rest from the export " . $configSync['base'] );
    if( $configSync['inherited_updated'] > 0 )
        PH::print_stdout( "   - " . $configSync['inherited_updated'] . " inherited object(s) the answers held, changed or new: updated at their owners (" . count( $configSync['inherited_files'] ) . " file(s)); nothing is removed there" );
    if( count( $configSync['kept_on_error'] ) > 0 )
        PH::print_stdout( "   ! " . count( $configSync['kept_on_error'] ) . " file(s) answered with an error now - the ones of the export " . $configSync['base'] . " stay: "
            . implode( ", ", array_slice( $configSync['kept_on_error'], 0, 5 ) ) . ( count( $configSync['kept_on_error'] ) > 5 ? ", …" : "" ) );
    if( count( $configSync['containers_gone'] ) > 0 )
        PH::print_stdout( "   ! not in the tenant any more, left out: " . implode( ", ", $configSync['containers_gone'] ) );
}
if( $manifest['infra'] !== null )
    PH::print_stdout( " * infra: subnet " . json_encode($manifest['infra']['infrastructure_subnet']) . " | AS " . json_encode($manifest['infra']['infra_bgp_as']) . " | internal DNS servers: " . count($manifest['infra']['internal_dns_servers']) );
if( isset($manifest['ip_mapping'][SCMPrismaAccessExport::AREA_RN]) )
    PH::print_stdout( " * remote networks: " . $manifest['ip_mapping'][SCMPrismaAccessExport::AREA_RN]['remote_networks'] . " | egress IPs matched: " . $manifest['ip_mapping'][SCMPrismaAccessExport::AREA_RN]['egress_matched'] );
if( isset($manifest['ip_mapping'][SCMPrismaAccessExport::AREA_SC]) )
    PH::print_stdout( " * service connections: " . $manifest['ip_mapping'][SCMPrismaAccessExport::AREA_SC]['service_connections'] );
if( $manifest['mobile_users'] !== null )
    PH::print_stdout( " * mobile users: portal " . json_encode($manifest['mobile_users']['portal_hostname']) . " | MU locations: " . $manifest['ip_mapping'][SCMPrismaAccessExport::AREA_MU]['locations'] . " | egress IPs matched: " . $manifest['ip_mapping'][SCMPrismaAccessExport::AREA_MU]['egress_matched'] );
foreach( $manifest['import_hints'] as $hint )
    PH::print_stdout( " ! [" . $hint['area'] . "] " . $hint['type'] . ": " . ( isset($hint['total']) ? $hint['total'] . " object(s) of " . count($hint['objects']) . " owner(s) / type(s)" : count($hint['objects']) . " object(s)" ) . " - " . $hint['message'] );
if( $manifest['config'] !== null )
    PH::print_stdout( " * config: " . $manifest['config']['folders'] . " folder(s), " . $manifest['config']['snippets'] . " snippet(s), "
        . count($manifest['config']['containers_exported']) . " container(s) exported, " . array_sum($manifest['config']['owned_objects_by_type']) . " owned object(s) - see config/hierarchy.txt" );
if( $manifest['config'] !== null && $manifest['config']['devices'] !== null )
    PH::print_stdout( " * devices: " . $manifest['config']['devices']['total'] . " (connected " . $manifest['config']['devices']['connected']
        . ", not connected " . count($manifest['config']['devices']['disconnected']) . ", HA pairs " . count($manifest['config']['devices']['ha_pairs']) . ") - see config/devices.csv" );
if( $manifest['prisma_browser'] !== null )
    PH::print_stdout( " * prisma browser: user groups " . $manifest['prisma_browser']['user_groups'] . " | applications " . $manifest['prisma_browser']['applications'] . " | pending changes " . $manifest['prisma_browser']['pending_changes'] );
if( $manifest['iam'] !== null )
    PH::print_stdout( " * iam: access policies " . $manifest['iam']['access_policies'] . " | custom roles " . count($manifest['iam']['custom_roles']) . " | service accounts " . count($manifest['iam']['service_accounts']) );
if( $manifest['dlp'] !== null )
{
    $c = 0; $pre = 0; $diff = 0;
    foreach( $manifest['dlp']['endpoints'] as $e )
    {
        $c += isset($e['custom']) ? (int)$e['custom'] : 0;
        $pre += isset($e['predefined']) ? (int)$e['predefined']['predefined'] : 0;
        $diff += isset($e['predefined']) ? (int)$e['predefined']['differs'] + (int)$e['predefined']['unknown'] + (int)$e['predefined']['missing_in_tenant'] : 0;
    }
    PH::print_stdout( " * dlp: custom objects " . $c . " (data patterns, profiles, DLP rules, ...) | predefined " . $pre . ( $manifest['dlp']['predefined_reference'] === null ? " (no reference dlp_predefined.json - stored completely)"
        : " (reference of " . $manifest['dlp']['predefined_reference'] . ": " . $diff . " not as the reference)" ) . ( count($manifest['dlp']['incomplete']) > 0 ? " | INCOMPLETE: " . implode(", ", array_keys($manifest['dlp']['incomplete'])) : "" )
        . " | settings / lists: " . count( isset($manifest['dlp']['settings']) ? $manifest['dlp']['settings'] : array() ) . " endpoint(s)" );
}
if( $manifest['cie'] !== null )
    PH::print_stdout( " * cie: domains " . $manifest['cie']['domains'] . " | groups " . ( $manifest['cie']['groups'] !== null ? $manifest['cie']['groups'] : ( count($manifest['cie']['group_counts']) > 0 ? array_sum($manifest['cie']['group_counts']) . " (their number only - the groups themselves: cie-groups)" : "not read" ) ) . " | cloud dynamic user groups " . ( $manifest['cie']['dug_groups'] === null ? "not read" : $manifest['cie']['dug_groups'] )
        . " | authentication profiles " . ( ( $manifest['cie']['auth_profiles'] ?? null ) === null ? "not read" : $manifest['cie']['auth_profiles'] . " (authentication types in use: " . (int)( $manifest['cie']['auth_types'] ?? 0 ) . ")" )
        . " - agents, attributes, CA chains: no API for a service account (not exported)" );
if( $manifest['tenant'] !== null )
    PH::print_stdout( " * tenant: " . count($manifest['tenant']['products']) . " product instance(s): " . implode(", ", $manifest['tenant']['products'])
        . ( $manifest['tenant']['cie'] !== null ? " | Cloud Identity Engine: region " . $manifest['tenant']['cie']['region'] : " | Cloud Identity Engine: none" )
        . " | Strata Cloud Manager " . ( ( $manifest['tenant']['scm_version'] ?? null ) !== null ? $manifest['tenant']['scm_version'] : "version not read" )
        . " | Prisma Access " . ( ( $manifest['tenant']['prisma_access'] ?? null ) !== null ? $manifest['tenant']['prisma_access']['version'] . ", dataplane PAN-OS " . $manifest['tenant']['prisma_access']['dataplane_panos']
            : "version not read (internal UI API, host " . $export->uiApiHost . " - another region: ui-api-host=)" ) );
if( $export->dlpReferenceOld && !isset(PH::$args['dlp-predefined-update']) )
    PH::print_stdout( " ! dlp: utils/develop/sase/scm/dlp_predefined.json is of an older format (entries by name - the names of predefined data patterns are not unique) and was NOT used: write it again with dlp-predefined-update" );
if( isset(PH::$args['dlp-predefined-update']) )
{
    $counts = $export->dlpPredefinedUpdate( PH::frameworkVersion() );
    if( isset($counts['error']) )
        derr( "dlp-predefined-update: " . $counts['error'], null, FALSE );
    if( $counts === null )
        PH::print_stdout( " ! dlp-predefined-update: no predefined entries read (area dlp not exported / not available) - the reference was not written" );
    else
        PH::print_stdout( " * dlp-predefined-update: " . ( $export->dlpPredefinedOut !== null ? $export->dlpPredefinedOut : "utils/develop/sase/scm/dlp_predefined.json" ) . " written - " . implode( ", ", array_map( function($k, $v){ return $k . " " . $v; }, array_keys($counts), $counts ) ) );
}
if( count($manifest['unavailable']) > 0 )
    PH::print_stdout( " - not available (licence / permission): " . implode(", ", $manifest['unavailable']) );
$actions = array_filter( $manifest['migration_checklist'], function($i){ return $i['status'] == 'action_required'; } );
PH::print_stdout( " * MIGRATION_CHECKLIST.md: " . count($actions) . " action(s) required, " . count($manifest['migration_checklist']) . " item(s)" );
$serverErrorTypes = !empty($manifest['config']['server_error_types']) ? $manifest['config']['server_error_types'] : array();
if( count($serverErrorTypes) > 0 )
{
    $codes = array_unique( array_column($serverErrorTypes, 'http_code') );
    sort( $codes );
    PH::print_stdout( PH::boldText(" x " . count($serverErrorTypes) . " type(s) answer with a server error (HTTP " . implode(" / ", $codes) . "), not exported: " . implode(", ", array_keys($serverErrorTypes)) ) );
}
if( $manifest['errors'] > 0 )
    PH::print_stdout( PH::boldText(" x " . $manifest['errors'] . " endpoint(s) failed - see manifest.json") );
if( $manifest['not_queried'] > 0 )
    PH::print_stdout( "   " . $manifest['not_queried'] . " endpoint(s) not queried (types with a server error) - data can be missing there" );
PH::print_stdout( " * done: " . $dir );

PH::print_stdout();
PH::print_stdout("************* END OF SCRIPT " . basename(__FILE__) . " ************" );
PH::print_stdout();
########################################################################################################################
