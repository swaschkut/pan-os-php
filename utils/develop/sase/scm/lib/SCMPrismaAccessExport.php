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

// the SHA-1 of an encrypted value (IKEPSKList): also when this file is loaded without the pan-os-php framework (config viewer)
if( !class_exists( 'IKEPSKList', FALSE ) )
    require_once dirname( __FILE__ ) . '/../../../../../lib/misc-classes/IKEPSKList.php';

/**
 * Export of Prisma Access configuration of one tenant (TSG) into a local directory, per area:
 *
 *   <outdir>/<TSG>/<YYYYmmdd-HHMMSS>/
 *       manifest.json
 *       infra/
 *           01_shared-infrastructure-settings.json   (api_key redacted)
 *           02_bgp-routing.json
 *           03_internal-dns-servers.json
 *           90_locations.json                      (context)
 *           92_egress-ip.json                      (optional, egress-IP API, serviceType=all)
 *       remote-networks/
 *           01_ike-crypto-profiles.json ... 06_remote-networks.json
 *           ip-mapping.json / ip-mapping.csv
 *           psk-list.csv / bgp-secret-list.csv      (optional, cleartext, chmod 600)
 *       service-connections/
 *           01_ike-crypto-profiles.json ... 08_traffic-steering-rules.json
 *           ip-mapping.json / ip-mapping.csv
 *           psk-list.csv / bgp-secret-list.csv      (optional, cleartext, chmod 600)
 *       mobile-users/
 *           01_certificates.json ... 14_authentication-sequences.json   (identity dependencies)
 *           20_mobile-agent-infrastructure-settings.json ... 27_mobile-agent-enable.json
 *           ip-mapping.json / ip-mapping.csv
 *           secret-list.csv                         (optional, cleartext, chmod 600)
 *       prisma-browser/
 *           01_user-groups.json ... 09_policy-customization.json, 90_pending-changes.json
 *       config/                                     (folders / snippets, objects, security, zones)
 *           01_folders.json, 02_snippets.json, hierarchy.json, hierarchy.txt
 *           folders/<container>/NN_<type>.json, snippets/<snippet>/NN_<type>.json   (objects owned by that container)
 *       iam/                                        (documentation / compare only, not imported)
 *           01_roles.json ... 06_access-policies.json, access-policies.csv
 *       dlp/                                        (Enterprise DLP, api.dlp.paloaltonetworks.com; documentation / compare only)
 *           01_data-patterns.json ... 09_ocr-settings.json            (public API v2; the custom entries)
 *           NN_<name>-predefined.json                                 (the predefined entries that are not as the
 *                                                                      reference dlp_predefined.json; no reference: all)
 *           20_data-filtering-settings.json ... 25_euc-templates.json (API of the DLP pages, /v1/api/…)
 *           90_channels.json ... 92_role.json                         (context)
 *       cie/                                        (Cloud Identity Engine, public Directory Sync API; documentation / compare only)
 *           01_domains.json, 02_group-counts.json, 03_dug-categories.json, 04_dug-groups.json   (2-4: per domain, '_domain')
 *           05_groups.json                          (the groups of the directories - only with cie-groups: slow)
 *       tenant/                                     (Subscription Service; documentation / compare only)
 *           01_instances.json                       (the product instances of the TSG: licence, status, region, associations)
 *       MIGRATION_CHECKLIST.md
 *
 * Areas are exported/imported in the order of self::AREAS; inside an area the numbered "dependency" endpoints are in
 * import order (an entry only references entries with a lower number or of an earlier area).
 * Every file keeps the API data unmodified, except secrets which are redacted; normalisation happens in compare/import.
 */
class SCMPrismaAccessExport
{
    const FORMAT_VERSION = 8;

    const AREA_INFRA = 'infra';
    const AREA_RN = 'remote-networks';
    const AREA_SC = 'service-connections';
    const AREA_MU = 'mobile-users';
    const AREA_PB = 'prisma-browser';
    const AREA_IAM = 'iam';
    const AREA_CONFIG = 'config';
    const AREA_EP = 'explicit-proxy';
    const AREA_DLP = 'dlp';
    const AREA_CIE = 'cie';
    const AREA_TENANT = 'tenant';
    /** area order == import order (iam, explicit-proxy: documentation / compare only) */
    const AREAS = array( self::AREA_INFRA, self::AREA_CONFIG, self::AREA_RN, self::AREA_SC, self::AREA_MU, self::AREA_EP, self::AREA_PB, self::AREA_IAM, self::AREA_DLP, self::AREA_CIE, self::AREA_TENANT );

    /** internal UI API host (region specific, see browser developer tools: requests to /api/config/v9.2/...) */
    const UI_API_HOST_DEFAULT = 'paas-3.prod.eu.panorama.paloaltonetworks.com';
    public $uiApiHost = self::UI_API_HOST_DEFAULT;
    const EP_FOLDER = 'Mobile Users Explicit Proxy';

    /** config area options, set by the CLI: container / type filter, device folders, predefined snippets */
    public $configOptions = array( 'containers' => null, 'types' => null, 'scope' => null, 'devices' => false, 'predefined_snippets' => false, 'mode' => 'leaf' );

    /** @var array|null config hierarchy (folders, snippets) after exportConfig() */
    public $configHierarchy = null;

    /** host of the IAM and Prisma Browser APIs */
    const SASE_API = 'https://api.sase.paloaltonetworks.com';

    const MU_FOLDER = 'Mobile Users';

    /**
     * areas built on IKE/IPsec tunnels: folder of the network objects, connection endpoint, name of the connection column
     */
    const CONNECTION_AREAS = array(
        self::AREA_RN => array( 'folder' => 'Remote Networks', 'endpoint' => 'remote-networks', 'label' => 'remote_network' ),
        self::AREA_SC => array( 'folder' => 'Service Connections', 'endpoint' => 'service-connections', 'label' => 'service_connection' ),
    );

    const REDACTED = '***REDACTED***';
    /** keys whose values are never written to disk: endpoint => [dotted path, ...] */
    const SECRET_FIELDS = array( 'shared-infrastructure-settings' => array( 'api_key' ) );

    /** BGP secrets (encrypted with the master key) per connection endpoint */
    const BGP_SECRET_FIELDS = array(
        'remote-networks' => array( 'protocol.bgp.secret' ),
        'service-connections' => array( 'protocol.bgp.secret', 'bgp_peer.secret' ),
    );

    /** @var PanSCMAPIConnector */
    public $connector;

    public $tsg;
    public $baseDir;
    public $exportDir;

    /** @var string[] areas selected for this export */
    public $areas = self::AREAS;

    /** @var array folder per connection area, see CONNECTION_AREAS */
    public $folders = array();

    /**
     * the endpoints that say which Prisma Access deployments are set up ( PanSCMExportConnector::deploymentStates() ).
     * TRUE ( argument deployment-state ): also read when their area is not exported, only DEPLOYMENT_STATE_FIELDS of them
     */
    const DEPLOYMENT_STATE = 'deployment-state';
    const DEPLOYMENT_STATE_ENDPOINTS = array( 'mobile-users/mobile-agent-enable', 'mobile-users/mobile-agent-infrastructure-settings',
        'explicit-proxy/ep-settings', 'remote-networks/remote-networks', 'service-connections/service-connections' );
    const DEPLOYMENT_STATE_FIELDS = array( 'id', 'name', '@name', 'folder', 'enabled', 'portal_hostname' );
    public $deploymentState = FALSE;

    /** @var array endpoint result per "area/endpoint": ['meta' => ..., 'data' => ...] */
    public $results = array();
    public $manifest = array();

    /** host of the Enterprise DLP API (public API /v2/api/…, the API of the DLP pages /v1/api/…) */
    const DLP_API_HOST_DEFAULT = 'api.dlp.paloaltonetworks.com';
    public $dlpApiHost = self::DLP_API_HOST_DEFAULT;
    /** the request headers the DLP pages of Strata Cloud Manager send to /v1/api/… */
    const DLP_UI_HEADERS = array( 'client-name: dlp-micro-app', 'service-name: prisma-access' );
    /**
     * fields of a DLP entry that belong to the tenant / the moment, not to the definition: not in the reference of the
     * predefined entries, not in their hash, ignored by the compare
     */
    const DLP_VOLATILE = array( 'id', 'tenant', 'tenant_id', 'tenantId', 'dss_tenant_id', 'dssTenantId', 'created_at', 'createdAt', 'created_by', 'createdBy',
        'updated_at', 'updatedAt', 'updated_by', 'updatedBy', 's3Path', 'checksumFilePath', '_refs', '_key' );
    /** the reference of the predefined DLP entries shipped with pan-os-php (written by dlp-predefined-update) */
    public $dlpPredefinedFile = null;
    /** TRUE: the predefined entries are stored completely also when the reference is there */
    public $dlpPredefinedFull = FALSE;
    private $dlpReference = FALSE;
    /** TRUE: there is a reference file of an older format - it is not used ( said by the export ) */
    public $dlpReferenceOld = FALSE;
    /** @var array identifiers of this tenant (TSG id, DLP tenant id, account) as keys: must never be in the reference */
    private $dlpTenantIdentifiers = array();
    /** @var array "<id>" => true: the ids of the predefined DLP entries of this tenant */
    private $dlpPredefinedIds = array();
    /** @var array endpoint name => number of predefined entries read */
    private $dlpPredefinedCount = array();
    /** @var array endpoint name => the predefined entries of this run (normalised), for dlpPredefinedUpdate() */
    private $dlpPredefinedSeen = array();

    /** @var array secret values kept in memory only, e.g. ['shared-infrastructure-settings.api_key' => '...'] */
    private $secrets = array();

    /**
     * @param string|null $rnFolder folder of the Remote Network IKE/IPsec objects (null: "Remote Networks")
     * @param string[]|null $areas subset of self::AREAS, null = all
     */
    public function __construct( $connector, $tsg, $baseDir, $rnFolder = null, $areas = null )
    {
        $this->connector = $connector;
        $this->tsg = $tsg;
        $this->baseDir = rtrim($baseDir, "/\\");

        foreach( self::CONNECTION_AREAS as $area => $def )
            $this->folders[$area] = $def['folder'];
        $this->folders[self::AREA_MU] = self::MU_FOLDER;
        if( $rnFolder !== null && $rnFolder !== "" )
            $this->folders[self::AREA_RN] = $rnFolder;

        if( $areas !== null )
        {
            foreach( $areas as $area )
            {
                if( !in_array($area, self::AREAS, TRUE) )
                    derr( "unknown area '" . $area . "' - supported: " . implode(", ", self::AREAS), null, FALSE );
            }
            //keep import order
            $this->areas = array_values( array_intersect(self::AREAS, $areas) );
        }
    }

    /**
     * IAM / Prisma Browser host; for QA tenants (url_api qa.*) the connector host is used
     */
    public function saseApiUrl()
    {
        $api = is_object($this->connector) && isset($this->connector->url_api) ? $this->connector->url_api : "";
        if( strpos($api, "://qa.") !== FALSE )
            return rtrim($api, "/");
        return self::SASE_API;
    }

    public function hasArea( $area )
    {
        return in_array($area, $this->areas, TRUE);
    }

    public function connectionAreas()
    {
        return array_values( array_filter( $this->areas, function($a){ return isset(self::CONNECTION_AREAS[$a]); } ) );
    }

    ////////////////////////////////////////////////////////////////////////////////
    // endpoints

    /**
     * all known endpoints, per area in import order
     */
    public function getAllEndpoints()
    {
        $infra = self::AREA_INFRA;
        $rn = self::AREA_RN;
        $sc = self::AREA_SC;
        $rnF = $this->folders[$rn];
        $scF = $this->folders[$sc];
        $mu = self::AREA_MU;
        $muF = $this->folders[$mu];
        $id = "/config/identity/v1/";
        $ma = "/config/mobile-agent/v1/";
        $pb = self::AREA_PB;
        $iam = self::AREA_IAM;
        $seb = $this->saseApiUrl() . "/seb-api/v1/";
        $iamUrl = $this->saseApiUrl() . "/iam/v1/";
        $ep = self::AREA_EP;
        $epF = rawurlencode( self::EP_FOLDER );
        $ui = "https://" . $this->uiApiHost;
        $dlp = self::AREA_DLP;
        $dlp2 = "https://" . $this->dlpApiHost . "/v2/api/";
        $dlp1 = "https://" . $this->dlpApiHost . "/v1/api/";
        // one DLP endpoint: public API v2 (pages: page / size) or the API of the DLP pages ('internal', with its headers)
        $d = function( $order, $name, $url, array $more = array() ) use ( $dlp ) {
            return $more + array( 'area' => $dlp, 'order' => $order, 'name' => $name, 'category' => $order >= 90 ? 'context' : 'documentation', 'scope' => 'tenant',
                'optional' => true, 'pagination' => 'dlp', 'url' => $url, 'depends_on' => array() );
        };

        return array_merge( array(
            //Prisma Access infrastructure - tenant wide, mostly single objects
            array( 'area' => $infra, 'order' => 1, 'name' => 'shared-infrastructure-settings', 'category' => 'dependency', 'scope' => 'tenant', 'url' => "/config/deployment/v1/shared-infrastructure-settings", 'depends_on' => array() ),
            array( 'area' => $infra, 'order' => 2, 'name' => 'bgp-routing', 'category' => 'dependency', 'scope' => 'tenant', 'url' => "/config/deployment/v1/bgp-routing", 'depends_on' => array('infra/shared-infrastructure-settings') ),
            array( 'area' => $infra, 'order' => 3, 'name' => 'internal-dns-servers', 'category' => 'dependency', 'scope' => 'tenant', 'url' => "/config/deployment/v1/internal-dns-servers", 'depends_on' => array() ),
            array( 'area' => $infra, 'order' => 90, 'name' => 'locations', 'category' => 'context', 'scope' => 'tenant', 'url' => "/config/deployment/v1/locations", 'depends_on' => array() ),

            //Remote Networks
            array( 'area' => $rn, 'order' => 1, 'name' => 'ike-crypto-profiles', 'category' => 'dependency', 'scope' => 'folder', 'url' => "/config/network/v1/ike-crypto-profiles?folder=" . $rnF, 'depends_on' => array() ),
            array( 'area' => $rn, 'order' => 2, 'name' => 'ipsec-crypto-profiles', 'category' => 'dependency', 'scope' => 'folder', 'url' => "/config/network/v1/ipsec-crypto-profiles?folder=" . $rnF, 'depends_on' => array() ),
            array( 'area' => $rn, 'order' => 3, 'name' => 'ike-gateways', 'category' => 'dependency', 'scope' => 'folder', 'url' => "/config/network/v1/ike-gateways?folder=" . $rnF, 'depends_on' => array('remote-networks/ike-crypto-profiles') ),
            array( 'area' => $rn, 'order' => 4, 'name' => 'ipsec-tunnels', 'category' => 'dependency', 'scope' => 'folder', 'url' => "/config/network/v1/ipsec-tunnels?folder=" . $rnF, 'depends_on' => array('remote-networks/ike-gateways', 'remote-networks/ipsec-crypto-profiles') ),
            array( 'area' => $rn, 'order' => 5, 'name' => 'qos-profiles', 'category' => 'dependency', 'scope' => 'folder', 'url' => "/config/network/v1/qos-profiles?folder=" . $rnF, 'depends_on' => array() ),
            array( 'area' => $rn, 'order' => 6, 'name' => 'bandwidth-allocations', 'category' => 'dependency', 'scope' => 'tenant', 'url' => "/config/deployment/v1/bandwidth-allocations", 'depends_on' => array('remote-networks/qos-profiles') ),
            array( 'area' => $rn, 'order' => 7, 'name' => 'remote-networks', 'category' => 'dependency', 'scope' => 'tenant', 'url' => "/config/deployment/v1/remote-networks", 'depends_on' => array('remote-networks/ipsec-tunnels', 'remote-networks/bandwidth-allocations', 'infra/shared-infrastructure-settings', 'infra/bgp-routing') ),

            //Service Connections (SC-CAN)
            array( 'area' => $sc, 'order' => 1, 'name' => 'ike-crypto-profiles', 'category' => 'dependency', 'scope' => 'folder', 'url' => "/config/network/v1/ike-crypto-profiles?folder=" . $scF, 'depends_on' => array() ),
            array( 'area' => $sc, 'order' => 2, 'name' => 'ipsec-crypto-profiles', 'category' => 'dependency', 'scope' => 'folder', 'url' => "/config/network/v1/ipsec-crypto-profiles?folder=" . $scF, 'depends_on' => array() ),
            array( 'area' => $sc, 'order' => 3, 'name' => 'ike-gateways', 'category' => 'dependency', 'scope' => 'folder', 'url' => "/config/network/v1/ike-gateways?folder=" . $scF, 'depends_on' => array('service-connections/ike-crypto-profiles') ),
            array( 'area' => $sc, 'order' => 4, 'name' => 'ipsec-tunnels', 'category' => 'dependency', 'scope' => 'folder', 'url' => "/config/network/v1/ipsec-tunnels?folder=" . $scF, 'depends_on' => array('service-connections/ike-gateways', 'service-connections/ipsec-crypto-profiles') ),
            array( 'area' => $sc, 'order' => 5, 'name' => 'qos-profiles', 'category' => 'dependency', 'scope' => 'folder', 'url' => "/config/network/v1/qos-profiles?folder=" . $scF, 'depends_on' => array() ),
            array( 'area' => $sc, 'order' => 6, 'name' => 'service-connections', 'category' => 'dependency', 'scope' => 'tenant', 'url' => "/config/deployment/v1/service-connections", 'depends_on' => array('service-connections/ipsec-tunnels', 'service-connections/qos-profiles', 'infra/shared-infrastructure-settings', 'infra/bgp-routing') ),
            array( 'area' => $sc, 'order' => 7, 'name' => 'service-connection-groups', 'category' => 'dependency', 'scope' => 'tenant', 'url' => "/config/deployment/v1/service-connection-groups", 'depends_on' => array('service-connections/service-connections') ),
            array( 'area' => $sc, 'order' => 8, 'name' => 'traffic-steering-rules', 'category' => 'dependency', 'scope' => 'tenant', 'url' => "/config/deployment/v1/traffic-steering-rules", 'depends_on' => array('service-connections/service-connections') ),

            //Mobile Users - identity dependencies (folder Mobile Users)
            array( 'area' => $mu, 'order' => 1, 'name' => 'certificates', 'category' => 'dependency', 'scope' => 'folder', 'url' => $id . "certificates?folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $mu, 'order' => 2, 'name' => 'trusted-certificate-authorities', 'category' => 'dependency', 'scope' => 'folder', 'url' => $id . "trusted-certificate-authorities?folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $mu, 'order' => 3, 'name' => 'certificate-profiles', 'category' => 'dependency', 'scope' => 'folder', 'url' => $id . "certificate-profiles?folder=" . $muF, 'depends_on' => array('mobile-users/certificates', 'mobile-users/trusted-certificate-authorities') ),
            array( 'area' => $mu, 'order' => 4, 'name' => 'tls-service-profiles', 'category' => 'dependency', 'scope' => 'folder', 'url' => $id . "tls-service-profiles?folder=" . $muF, 'depends_on' => array('mobile-users/certificates') ),
            array( 'area' => $mu, 'order' => 5, 'name' => 'saml-server-profiles', 'category' => 'dependency', 'scope' => 'folder', 'url' => $id . "saml-server-profiles?folder=" . $muF, 'depends_on' => array('mobile-users/certificates') ),
            array( 'area' => $mu, 'order' => 6, 'name' => 'ldap-server-profiles', 'category' => 'dependency', 'scope' => 'folder', 'url' => $id . "ldap-server-profiles?folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $mu, 'order' => 7, 'name' => 'radius-server-profiles', 'category' => 'dependency', 'scope' => 'folder', 'url' => $id . "radius-server-profiles?folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $mu, 'order' => 8, 'name' => 'tacacs-server-profiles', 'category' => 'dependency', 'scope' => 'folder', 'url' => $id . "tacacs-server-profiles?folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $mu, 'order' => 9, 'name' => 'kerberos-server-profiles', 'category' => 'dependency', 'scope' => 'folder', 'url' => $id . "kerberos-server-profiles?folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $mu, 'order' => 10, 'name' => 'mfa-servers', 'category' => 'dependency', 'scope' => 'folder', 'url' => $id . "mfa-servers?folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $mu, 'order' => 11, 'name' => 'local-users', 'category' => 'dependency', 'scope' => 'folder', 'url' => $id . "local-users?folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $mu, 'order' => 12, 'name' => 'local-user-groups', 'category' => 'dependency', 'scope' => 'folder', 'url' => $id . "local-user-groups?folder=" . $muF, 'depends_on' => array('mobile-users/local-users') ),
            array( 'area' => $mu, 'order' => 13, 'name' => 'authentication-profiles', 'category' => 'dependency', 'scope' => 'folder', 'url' => $id . "authentication-profiles?folder=" . $muF, 'depends_on' => array('mobile-users/certificate-profiles', 'mobile-users/saml-server-profiles', 'mobile-users/ldap-server-profiles', 'mobile-users/radius-server-profiles', 'mobile-users/tacacs-server-profiles', 'mobile-users/kerberos-server-profiles', 'mobile-users/mfa-servers', 'mobile-users/local-user-groups') ),
            array( 'area' => $mu, 'order' => 14, 'name' => 'authentication-sequences', 'category' => 'dependency', 'scope' => 'folder', 'url' => $id . "authentication-sequences?folder=" . $muF, 'depends_on' => array('mobile-users/authentication-profiles') ),

            //Mobile Users - GlobalProtect (mobile agent)
            array( 'area' => $mu, 'order' => 20, 'name' => 'mobile-agent-infrastructure-settings', 'category' => 'dependency', 'scope' => 'folder', 'url' => $ma . "infrastructure-settings?folder=" . $muF, 'depends_on' => array('infra/shared-infrastructure-settings', 'mobile-users/tls-service-profiles') ),
            array( 'area' => $mu, 'order' => 21, 'name' => 'mobile-agent-locations', 'category' => 'dependency', 'scope' => 'folder', 'url' => $ma . "locations?folder=" . $muF, 'depends_on' => array('mobile-users/mobile-agent-infrastructure-settings') ),
            array( 'area' => $mu, 'order' => 22, 'name' => 'mobile-agent-authentication-settings', 'category' => 'dependency', 'scope' => 'folder', 'url' => $ma . "authentication-settings?folder=" . $muF, 'depends_on' => array('mobile-users/authentication-profiles', 'mobile-users/authentication-sequences') ),
            array( 'area' => $mu, 'order' => 23, 'name' => 'mobile-agent-tunnel-profiles', 'category' => 'dependency', 'scope' => 'folder', 'url' => $ma . "tunnel-profiles?folder=" . $muF, 'depends_on' => array('mobile-users/certificates') ),
            array( 'area' => $mu, 'order' => 24, 'name' => 'mobile-agent-agent-profiles', 'category' => 'dependency', 'scope' => 'folder', 'url' => $ma . "agent-profiles?folder=" . $muF, 'depends_on' => array('mobile-users/certificates', 'mobile-users/mobile-agent-infrastructure-settings') ),
            array( 'area' => $mu, 'order' => 25, 'name' => 'mobile-agent-global-settings', 'category' => 'dependency', 'scope' => 'folder', 'url' => $ma . "global-settings?folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $mu, 'order' => 26, 'name' => 'mobile-agent-agent-versions', 'category' => 'dependency', 'scope' => 'folder', 'url' => $ma . "agent-versions?folder=" . $muF, 'depends_on' => array() ),
            //GlobalProtect parts without public API (internal UI API, documentation / compare only): portal incl.
            //Clientless VPN settings, clientless applications / groups, trusted zones (Network Services)
            array( 'area' => $mu, 'order' => 30, 'name' => 'gp-portals', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/config/v9.2/Network/GlobalProtectPortals?type=cloud&folder=" . $muF, 'depends_on' => array('mobile-users/certificates', 'mobile-users/authentication-profiles') ),
            array( 'area' => $mu, 'order' => 31, 'name' => 'gp-clientless-apps', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/config/v9.2/Network/GlobalProtectClientlessApps?type=cloud&folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $mu, 'order' => 32, 'name' => 'gp-clientless-app-groups', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/config/v9.2/Network/GlobalProtectClientlessAppGroups?type=cloud&folder=" . $muF, 'depends_on' => array('mobile-users/gp-clientless-apps') ),
            array( 'area' => $mu, 'order' => 33, 'name' => 'gp-trusted-zones', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/config/v9.2/configByPath?type=cloud&folder=" . $muF . "&prefix=plugins/cloud_services&subPath=mobile-users/trusted-zones", 'depends_on' => array() ),
            //Prisma Access Agent (successor of the GlobalProtect agent, internal names ZTNAAgent / jupiter) - no public
            //API: app settings, client authentication, global (authentication) settings, token lifetime, staged
            //rollout; split tunnel is replaced by the forwarding profiles (area explicit-proxy, forwarding-*)
            array( 'area' => $mu, 'order' => 40, 'name' => 'pa-agent-app-settings', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/config/v9.2/Device/ZTNAAgent/AppSettings?type=cloud&folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $mu, 'order' => 41, 'name' => 'pa-agent-client-auth', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/sase/config/v1/jupiter/client-auth?pagination=false&folder=" . $muF, 'depends_on' => array('mobile-users/authentication-profiles') ),
            array( 'area' => $mu, 'order' => 42, 'name' => 'pa-agent-global-settings', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/sase/config/v1/global-settings?pagination=false&ignoreContainer=false&folder=" . $muF, 'depends_on' => array('mobile-users/certificates') ),
            array( 'area' => $mu, 'order' => 43, 'name' => 'pa-agent-token-lifetime', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/config/v9.2/Device/ZTNAAgent/Authentication/EpmTokenLifetime?type=cloud&folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $mu, 'order' => 44, 'name' => 'pa-agent-staged-rollout', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/config/v9.2/Device/ZTNAAgent/StagedRollout?type=cloud&folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $mu, 'order' => 91, 'name' => 'pa-agent-tenant-settings', 'category' => 'context', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/sase/config/v1/jupiter/jupiter-settings?folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $mu, 'order' => 92, 'name' => 'pa-agent-project-based-access', 'category' => 'context', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/sase/config/v1/pba-enabled?folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $mu, 'order' => 27, 'name' => 'mobile-agent-enable', 'category' => 'dependency', 'scope' => 'folder', 'url' => $ma . "enable?folder=" . $muF, 'depends_on' => array('mobile-users/mobile-agent-infrastructure-settings', 'mobile-users/mobile-agent-agent-profiles') ),

            //Prisma Browser (Strata Enterprise Browser) - cursor pagination, draft / publish
            array( 'area' => $pb, 'order' => 1, 'name' => 'user-groups', 'category' => 'dependency', 'scope' => 'tenant', 'pagination' => 'cursor', 'optional' => true, 'url' => $seb . "user-groups", 'depends_on' => array() ),
            array( 'area' => $pb, 'order' => 2, 'name' => 'device-groups', 'category' => 'dependency', 'scope' => 'tenant', 'pagination' => 'cursor', 'optional' => true, 'url' => $seb . "device-groups", 'depends_on' => array() ),
            array( 'area' => $pb, 'order' => 3, 'name' => 'applications', 'category' => 'dependency', 'scope' => 'tenant', 'pagination' => 'cursor', 'optional' => true, 'url' => $seb . "applications", 'depends_on' => array() ),
            array( 'area' => $pb, 'order' => 4, 'name' => 'application-groups', 'category' => 'dependency', 'scope' => 'tenant', 'pagination' => 'cursor', 'optional' => true, 'url' => $seb . "application-groups", 'depends_on' => array('prisma-browser/applications') ),
            array( 'area' => $pb, 'order' => 5, 'name' => 'application-plugins', 'category' => 'dependency', 'scope' => 'tenant', 'pagination' => 'cursor', 'optional' => true, 'url' => $seb . "applications/plugins", 'depends_on' => array('prisma-browser/applications') ),
            array( 'area' => $pb, 'order' => 6, 'name' => 'policy-sign-in', 'category' => 'dependency', 'scope' => 'tenant', 'pagination' => 'cursor', 'optional' => true, 'url' => $seb . "policy/sign-in", 'depends_on' => array('prisma-browser/user-groups', 'prisma-browser/device-groups') ),
            array( 'area' => $pb, 'order' => 7, 'name' => 'policy-access-and-data', 'category' => 'dependency', 'scope' => 'tenant', 'pagination' => 'cursor', 'optional' => true, 'url' => $seb . "policy/access-and-data", 'depends_on' => array('prisma-browser/user-groups', 'prisma-browser/device-groups', 'prisma-browser/applications', 'prisma-browser/application-groups') ),
            array( 'area' => $pb, 'order' => 8, 'name' => 'policy-security', 'category' => 'dependency', 'scope' => 'tenant', 'pagination' => 'cursor', 'optional' => true, 'url' => $seb . "policy/security", 'depends_on' => array('prisma-browser/user-groups', 'prisma-browser/device-groups') ),
            array( 'area' => $pb, 'order' => 9, 'name' => 'policy-customization', 'category' => 'dependency', 'scope' => 'tenant', 'pagination' => 'cursor', 'optional' => true, 'url' => $seb . "policy/customization", 'depends_on' => array('prisma-browser/user-groups', 'prisma-browser/device-groups') ),
            array( 'area' => $pb, 'order' => 90, 'name' => 'pending-changes', 'category' => 'context', 'scope' => 'tenant', 'pagination' => 'cursor', 'optional' => true, 'url' => $seb . "configuration-management/draft/pending-changes", 'depends_on' => array() ),

            //IAM - documentation / compare only (principals, scopes and secrets are tenant specific)
            array( 'area' => $iam, 'order' => 1, 'name' => 'roles', 'category' => 'documentation', 'scope' => 'tenant', 'optional' => true, 'url' => $iamUrl . "roles", 'depends_on' => array() ),
            array( 'area' => $iam, 'order' => 2, 'name' => 'custom-roles', 'category' => 'documentation', 'scope' => 'tenant', 'optional' => true, 'url' => $iamUrl . "custom_roles", 'depends_on' => array() ),
            array( 'area' => $iam, 'order' => 3, 'name' => 'permission-sets', 'category' => 'documentation', 'scope' => 'tenant', 'optional' => true, 'url' => $iamUrl . "permission_sets", 'depends_on' => array() ),
            array( 'area' => $iam, 'order' => 4, 'name' => 'service-accounts', 'category' => 'documentation', 'scope' => 'tenant', 'optional' => true, 'url' => $iamUrl . "service_accounts", 'depends_on' => array() ),
            array( 'area' => $iam, 'order' => 5, 'name' => 'access-policies', 'category' => 'documentation', 'scope' => 'tenant', 'optional' => true, 'url' => $iamUrl . "access_policies", 'depends_on' => array('iam/roles', 'iam/custom-roles', 'iam/service-accounts') ),
            array( 'area' => $iam, 'order' => 90, 'name' => 'permissions', 'category' => 'context', 'scope' => 'tenant', 'optional' => true, 'url' => $iamUrl . "permissions", 'depends_on' => array() ),

            //Enterprise DLP - documentation / compare only. Public API v2 for the objects; what it lacks comes from the API
            //the DLP pages of Strata Cloud Manager use (same host, /v1/api/…, accepts the service account token, not
            //documented: may change without notice). 'predefined': the predefined entries go to <name>-predefined
            $d( 1, 'data-patterns', $dlp2 . "data-patterns", array( 'paging' => 'size', 'predefined' => true, 'fallback' => $dlp1 . "data-pattern" ) ),
            $d( 2, 'dictionaries', $dlp2 . "dictionaries", array( 'paging' => 'size', 'predefined' => true ) ),
            $d( 3, 'document-types', $dlp2 . "document-types", array( 'paging' => 'size', 'predefined' => true ) ),
            $d( 4, 'edm-datasets', $dlp2 . "edm-datasets", array( 'paging' => 'size' ) ),
            $d( 5, 'data-profiles', $dlp2 . "data-profiles", array( 'paging' => 'size', 'predefined' => true,
                'depends_on' => array( 'dlp/data-patterns', 'dlp/dictionaries', 'dlp/document-types', 'dlp/edm-datasets' ) ) ),
            $d( 6, 'data-filtering-profiles', $dlp2 . "data-filtering-profiles", array( 'paging' => 'size', 'predefined' => true, 'depends_on' => array( 'dlp/data-profiles' ) ) ),
            $d( 7, 'endpoint-policies', $dlp2 . "endpoint-policies", array( 'paging' => 'size' ) ),
            $d( 8, 'peripherals', $dlp2 . "peripherals", array( 'paging' => 'size' ) ),
            $d( 9, 'ocr-settings', $dlp2 . "ocr" ),
            $d( 20, 'data-filtering-settings', $dlp1 . "data-filtering-profile/setting", array( 'internal' => true ) ),
            $d( 21, 'exclusion-apps', $dlp1 . "data-filtering-profile/exclusion-apps", array( 'internal' => true ) ),
            $d( 22, 'exclusion-urls', $dlp1 . "data-filtering-profile/exclusion-urls", array( 'internal' => true ) ),
            $d( 23, 'tenant-settings', $dlp1 . "tenant-common-config/properties", array( 'internal' => true ) ),
            $d( 24, 'icap-configs', $dlp1 . "icap/configs", array( 'internal' => true ) ),
            $d( 25, 'euc-templates', $dlp1 . "euc-templates", array( 'internal' => true ) ),
            $d( 90, 'channels', $dlp1 . "channels", array( 'internal' => true ) ),
            $d( 91, 'supported-regions', $dlp1 . "supported-regions", array( 'internal' => true ) ),
            // the DLP role of the service account: what it may read (not its e-mail / ids)
            $d( 92, 'role', $dlp1 . "role", array( 'internal' => true, 'keep' => array( 'role', 'roles', 'privileges', 'managementPlatform', 'service' ) ) ),

            //Cloud Identity Engine - the public Directory Sync API mounted on SCM ( /cie/directory-sync/v1 ); documentation /
            //compare only. The API of the CIE pages ( agents, attributes, CA chains ) does not accept the service account
            //token: SCMPrismaAccessCompare::NOT_CHECKED. 2-5 are read per domain of 1.
            array( 'area' => self::AREA_CIE, 'order' => 1, 'name' => 'domains', 'category' => 'documentation', 'scope' => 'tenant', 'optional' => true, 'pagination' => 'cie', 'url' => "/cie/directory-sync/v1/domains", 'depends_on' => array() ),
            // 2: how many groups a directory has ( one small request per directory ); the groups themselves ( 5 ): only when
            // asked for ( cieGroups / cie-groups ) - a large directory takes minutes
            array( 'area' => self::AREA_CIE, 'order' => 2, 'name' => 'group-counts', 'category' => 'documentation', 'scope' => 'tenant', 'optional' => true, 'pagination' => 'cie', 'per_domain' => 'count', 'url' => "/cie/directory-sync/v1/cache-groups", 'depends_on' => array( 'cie/domains' ) ),
            array( 'area' => self::AREA_CIE, 'order' => 3, 'name' => 'dug-categories', 'category' => 'documentation', 'scope' => 'tenant', 'optional' => true, 'pagination' => 'cie', 'per_domain' => 'object', 'url' => "/cie/directory-sync/v1/cloud-dug-definition/category?useNormalizedAttrs=true", 'depends_on' => array( 'cie/domains' ) ),
            array( 'area' => self::AREA_CIE, 'order' => 4, 'name' => 'dug-groups', 'category' => 'documentation', 'scope' => 'tenant', 'optional' => true, 'pagination' => 'cie', 'per_domain' => 'get', 'url' => "/cie/directory-sync/v1/cloud-dug-definition/group?useNormalizedAttrs=true", 'depends_on' => array( 'cie/domains', 'cie/dug-categories' ) ),

        ), $this->cieGroups ? array(
            array( 'area' => self::AREA_CIE, 'order' => 5, 'name' => 'groups', 'category' => 'documentation', 'scope' => 'tenant', 'optional' => true, 'pagination' => 'cie', 'per_domain' => 'post', 'url' => "/cie/directory-sync/v1/cache-groups", 'depends_on' => array( 'cie/domains' ) ),
        ) : array(), array(
            // 6-7: authentication ( measured 2026-12-18 ): the proxy of the Cloud Authentication Service on the API host,
            // /cie/cas/v1 - named by the Prisma Browser guide of pan.dev, takes the token of the service account. One
            // answer holds the profiles with their authentication types: both files come from it.
            array( 'area' => self::AREA_CIE, 'order' => 6, 'name' => 'auth-profiles', 'category' => 'documentation', 'scope' => 'tenant', 'optional' => true, 'pagination' => 'cie', 'cas' => 'profiles', 'url' => "/cie/cas/v1/detailed-auth-profiles", 'depends_on' => array() ),
            array( 'area' => self::AREA_CIE, 'order' => 7, 'name' => 'auth-types', 'category' => 'documentation', 'scope' => 'tenant', 'optional' => true, 'pagination' => 'cie', 'cas' => 'types', 'url' => "/cie/cas/v1/detailed-auth-profiles", 'depends_on' => array( 'cie/auth-profiles' ) ),
            //the product instances of the TSG ( Subscription Service ): which products, licence, status, region - and which
            //Cloud Identity Engine tenant belongs to the TSG ( app_id directory_sync ). The activation code is not stored.
            array( 'area' => self::AREA_TENANT, 'order' => 1, 'name' => 'instances', 'category' => 'documentation', 'scope' => 'tenant', 'optional' => true, 'pagination' => 'cie', 'url' => $this->saseApiUrl() . "/subscription/v1/instances", 'depends_on' => array() ),
            // 2: the release of Strata Cloud Manager ( "Cloud Management Version" of the overview ) - what its pages / its
            // configuration API know. 3: the Prisma Access version, its release type and the PAN-OS of its dataplane, the
            // content version, the GlobalProtect versions offered - from the internal UI API ( the overview reads it there;
            // host: uiApiHost ). Both seen in the requests of the overview page 2026-12-19; only the version fields are kept.
            array( 'area' => self::AREA_TENANT, 'order' => 2, 'name' => 'scm-version', 'category' => 'documentation', 'scope' => 'tenant', 'optional' => true, 'pagination' => 'cie', 'url' => self::SCM_VERSION_URL, 'keep' => array( 'software_version' ), 'depends_on' => array() ),
            array( 'area' => self::AREA_TENANT, 'order' => 3, 'name' => 'prisma-access-version', 'category' => 'documentation', 'scope' => 'tenant', 'optional' => true, 'internal' => true, 'pagination' => 'cie', 'url' => $ui . self::PA_VERSION_PATH,
                'unwrap' => array( 'msg', '@response' ), 'keep' => self::PA_VERSION_FIELDS, 'depends_on' => array() ),

            //Mobile Users Explicit Proxy - no public API: internal UI API (accepts the service account token,
            //may change without notice); documentation / compare only
            array( 'area' => $ep, 'order' => 1, 'name' => 'ep-settings', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/config/v9.2/Plugins/CloudServices/MobileUsersExplicitProxy?type=cloud&folder=" . $epF, 'depends_on' => array('mobile-users/mobile-agent-infrastructure-settings') ),
            array( 'area' => $ep, 'order' => 2, 'name' => 'ep-auth-settings', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/config/v9.2/Plugins/CloudServices/MobileUsersExplicitProxy/AuthSettings?type=cloud&folder=" . $epF, 'depends_on' => array('explicit-proxy/ep-settings') ),
            array( 'area' => $ep, 'order' => 3, 'name' => 'ep-auth-ip-access', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/config/v9.2/Plugins/CloudServices/MobileUsersExplicitProxy/AuthIPAccess?type=cloud&folder=" . $epF, 'depends_on' => array('explicit-proxy/ep-settings') ),
            array( 'area' => $ep, 'order' => 4, 'name' => 'ep-block-settings', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/config/v9.2/configByPath?type=cloud&folder=" . $epF . "&prefix=plugins/cloud_services/mobile-users-explicit-proxy/block-settings", 'depends_on' => array('explicit-proxy/ep-settings') ),
            array( 'area' => $ep, 'order' => 5, 'name' => 'ep-users', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/config/v9.2/configByPath?type=cloud&folder=" . $epF . "&prefix=plugins/cloud_services&subPath=mobile-users-explicit-proxy/users", 'depends_on' => array() ),
            array( 'area' => $ep, 'order' => 10, 'name' => 'proxy-server-profiles', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/sase/config/v1/device-config/policies/proxy-server-profile?pagination=false&folder=" . $epF, 'depends_on' => array() ),
            array( 'area' => $ep, 'order' => 11, 'name' => 'upstream-proxy-rules', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/sase/config/v1/device-config/policies/upstream-proxy-policy-rule?pagination=false&folder=" . $epF, 'depends_on' => array('explicit-proxy/proxy-server-profiles') ),
            //forwarding profiles (GlobalProtect proxy / PAC) live in the Mobile Users folder
            array( 'area' => $ep, 'order' => 20, 'name' => 'forwarding-destinations', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/sase/config/v1/device-config/sase-forwarding-profiles/destinations?pagination=false&folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $ep, 'order' => 21, 'name' => 'forwarding-proxies', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/sase/config/v1/device-config/sase-forwarding-profiles/regional-and-custom-proxies?pagination=false&folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $ep, 'order' => 22, 'name' => 'forwarding-user-locations', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/sase/config/v1/device-config/sase-forwarding-profiles/user-locations?pagination=false&folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $ep, 'order' => 23, 'name' => 'forwarding-source-applications', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/sase/config/v1/device-config/sase-forwarding-profiles/source-applications?pagination=false&folder=" . $muF, 'depends_on' => array() ),
            array( 'area' => $ep, 'order' => 24, 'name' => 'forwarding-profiles', 'category' => 'dependency', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/sase/config/v1/device-config/sase-forwarding-profiles/forwarding-profile?pagination=false&folder=" . $muF, 'depends_on' => array('explicit-proxy/forwarding-destinations', 'explicit-proxy/forwarding-proxies', 'explicit-proxy/forwarding-user-locations', 'explicit-proxy/forwarding-source-applications') ),
            //Mobile Users plugin settings: context (overlaps the public mobile-agent infrastructure settings)
            array( 'area' => $ep, 'order' => 90, 'name' => 'mu-plugin-settings', 'category' => 'context', 'scope' => 'folder', 'optional' => true, 'internal' => true, 'pagination' => 'none', 'url' => $ui . "/api/config/v9.2/Plugins/CloudServices/MobileUsers?type=cloud&folder=" . $muF, 'depends_on' => array() ),
        ) );
    }

    /**
     * endpoints of the selected areas; endpoints of other areas which are needed as context
     * (remote-networks / service-connections -> infra/locations for the IP mapping) are added with 'fetched_as' => 'context',
     * the ones of deployment-state as an area of this name: nothing that reads the real area takes them for all of it
     */
    public function getEndpoints()
    {
        $needAsContext = array();
        if( count($this->connectionAreas()) > 0 || $this->hasArea(self::AREA_MU) )
            $needAsContext[] = self::AREA_INFRA . '/locations';

        $endpoints = array();
        foreach( $this->getAllEndpoints() as $endpoint )
        {
            if( $this->hasArea($endpoint['area']) )
            {
                $endpoint['fetched_as'] = 'selected';
                $endpoints[] = $endpoint;
            }
            elseif( in_array(self::key($endpoint['area'], $endpoint['name']), $needAsContext, TRUE) )
            {
                $endpoint['fetched_as'] = 'context';
                $endpoints[] = $endpoint;
            }
        }

        //keep area order
        usort( $endpoints, function($a, $b){
            $ai = array_search($a['area'], self::AREAS); $bi = array_search($b['area'], self::AREAS);
            return $ai == $bi ? $a['order'] - $b['order'] : $ai - $bi;
        } );

        if( $this->deploymentState )
            foreach( $this->getAllEndpoints() as $endpoint )
                if( !$this->hasArea($endpoint['area']) && in_array(self::key($endpoint['area'], $endpoint['name']), self::DEPLOYMENT_STATE_ENDPOINTS, TRUE) )
                    $endpoints[] = array( 'area' => self::DEPLOYMENT_STATE, 'fetched_as' => self::DEPLOYMENT_STATE ) + $endpoint;

        return $endpoints;
    }

    public static function key( $area, $name )
    {
        return $area . "/" . $name;
    }

    public function prepareDirectory( $timestamp = null )
    {
        if( $timestamp === null )
            $timestamp = date('Ymd-His');

        $this->exportDir = $this->baseDir . "/" . $this->tsg . "/" . $timestamp;
        $subDirs = array("");
        foreach( $this->getEndpoints() as $endpoint )
            $subDirs[] = $endpoint['area'];
        foreach( array_unique($subDirs) as $sub )
        {
            $dir = $this->exportDir . ( $sub === "" ? "" : "/" . $sub );
            if( !is_dir($dir) && !mkdir($dir, 0700, TRUE) )
                derr("not possible to create export directory: " . $dir, null, FALSE);
        }

        return $this->exportDir;
    }

    public static function fileName( $endpoint )
    {
        return $endpoint['area'] . "/" . sprintf("%02d", $endpoint['order']) . "_" . $endpoint['name'] . ".json";
    }

    /** @var array area => ['seconds' => …, 'endpoints' => …] of exportEndpoints() (manifest.json area_timing) */
    public $areaTiming = array();

    /** time of one endpoint of $area since $start, added to its area */
    private function areaTime( $area, $start )
    {
        if( $area === null || $start === null )
            return;
        if( !isset($this->areaTiming[$area]) )
            $this->areaTiming[$area] = array( 'seconds' => 0.0, 'endpoints' => 0 );
        $this->areaTiming[$area]['seconds'] = round( $this->areaTiming[$area]['seconds'] + microtime(TRUE) - $start, 1 );
        $this->areaTiming[$area]['endpoints']++;
    }

    /** the answer of an endpoint of deployment-state: of every entry only what says that it is there ( no secrets, no addresses ) */
    private static function deploymentStateData( $data )
    {
        if( !is_array($data) )
            return $data;
        $short = function( $entry ) {
            // an entry with none of the fields is an entry as well
            return is_array($entry) && count($entry) > 0 ? array_intersect_key( $entry, array_flip(self::DEPLOYMENT_STATE_FIELDS) ) + array( '_reduced' => TRUE ) : $entry;
        };
        return array_is_list($data) ? array_map( $short, $data ) : $short( $data );
    }

    public function exportEndpoints()
    {
        $endpointStart = null;
        $endpointArea = null;
        foreach( $this->getEndpoints() as $endpoint )
        {
            $this->areaTime( $endpointArea, $endpointStart );
            $endpointArea = $endpoint['area'];
            $endpointStart = microtime(TRUE);
            PH::print_stdout( " - [" . $endpoint['area'] . " " . sprintf("%02d", $endpoint['order']) . "] " . $endpoint['name'] . ( $endpoint['fetched_as'] == 'context' ? " (context)" : "" ) . " ... " );

            if( isset($endpoint['pagination']) && $endpoint['pagination'] == 'dlp' )
                $result = $this->fetchDLP( $endpoint );
            elseif( isset($endpoint['pagination']) && $endpoint['pagination'] == 'cie' )
                $result = $this->fetchCIE( $endpoint );
            elseif( isset($endpoint['pagination']) && $endpoint['pagination'] == 'cursor' )
                $result = $this->connector->getCursorResourceAll( $endpoint['url'] );
            elseif( isset($endpoint['pagination']) && $endpoint['pagination'] == 'none' )
                $result = $this->fetchInternal( $endpoint['url'] );
            else
                $result = $this->connector->getSCMResourceAll( $endpoint['url'] );

            if( $endpoint['fetched_as'] == self::DEPLOYMENT_STATE )
                $result['data'] = self::deploymentStateData( $result['data'] );

            // Enterprise DLP: the references by id get their names ('_refs'); the predefined entries go to a file of their own
            $predefined = null;
            if( $endpoint['area'] == self::AREA_DLP && $result['errors'] === null && $result['is_list'] )
            {
                // the objects: '_key' - the name, made unique where the vendor uses a name more than once
                if( (int)$endpoint['order'] < 9 )
                    foreach( $this->dlpKeys( $endpoint['name'], $result['data'] ) as $i => $k )
                        $result['data'][$i]['_key'] = $k;
                $this->dlpRemember( $endpoint['name'], $result['data'] );
                $result['data'] = $this->dlpAddRefs( $result['data'] );
                if( !empty($endpoint['predefined']) )
                    list( $result['data'], $predefined ) = self::dlpSplit( $result['data'] );
            }

            $meta = $endpoint;
            $meta['file'] = self::fileName($endpoint);
            $meta['http_code'] = $result['http_code'];
            $meta['fetched_at'] = date('c');
            if( isset($result['read_as']) )
            {
                $meta['read_as'] = $result['read_as'];
                if( strpos($result['read_as'], 'public API, sort=id,asc') !== 0 )
                    PH::print_stdout( "     read from: " . $result['read_as'] );
            }
            if( isset($result['repeated']) )
                PH::print_stdout( "     (" . $result['repeated'] . " entries came more than once - the pages of the API overlap: each taken once)" );
            if( isset($result['incomplete']) )
            {
                $meta['incomplete'] = $result['incomplete'];
                PH::print_stdout( "     ! " . $result['incomplete'] );
            }

            if( $result['errors'] !== null && !empty($endpoint['optional']) && in_array($result['http_code'], array(401, 403, 404), TRUE) )
            {
                //product not licensed / no permission for this service account
                $meta['status'] = 'unavailable';
                $meta['count'] = null;
                $meta['error'] = self::errorMessage($result['errors']);
                PH::print_stdout( "     - not available (HTTP " . $result['http_code'] . ")" );
            }
            elseif( $result['errors'] !== null )
            {
                $meta['status'] = 'error';
                $meta['count'] = null;
                $meta['error'] = self::errorMessage($result['errors']);
                PH::print_stdout( "     x ERROR: " . $meta['error'] );
            }
            else
            {
                $meta['status'] = 'ok';
                $meta['count'] = $result['is_list'] ? count($result['data']) : 1;
                $meta['is_list'] = $result['is_list'];
                PH::print_stdout( "     " . $meta['count'] . " entr" . ($meta['count'] == 1 ? "y" : "ies") );
            }

            $fileContent = array(
                'endpoint' => $endpoint['name'],
                'area' => $endpoint['area'],
                'url' => $endpoint['url'],
                'tsg_id' => $this->tsg,
                'fetched_at' => $meta['fetched_at'],
                'http_code' => $result['http_code'],
                'status' => $meta['status'],
                'error' => isset($meta['error']) ? $result['errors'] : null,
                'data' => $this->redactSecrets( $endpoint['name'], $result['data'] ),
            );
            if( array_key_exists($endpoint['name'], self::SECRET_FIELDS) )
                $fileContent['redacted'] = self::SECRET_FIELDS[$endpoint['name']];
            $this->writeJson( $meta['file'], $fileContent );

            $this->results[self::key($endpoint['area'], $endpoint['name'])] = array( 'meta' => $meta, 'data' => $this->redactSecrets( $endpoint['name'], $result['data'], TRUE ) );
            if( $predefined !== null )
                $this->dlpWritePredefined( $endpoint, $meta, $predefined );
        }
        $this->areaTime( $endpointArea, $endpointStart );
        if( $this->hasArea(self::AREA_DLP) )
            $this->dlpWritePredefinedIds();
    }

    ////////////////////////////////////////////////////////////////////////////////
    // Cloud Identity Engine, product instances (todo/scm-cie-dlp-iam-coverage.md)

    /** the list in an answer of the Directory Sync API / Subscription Service: {"result": [...]}, {"value(s)": [...]}, {"result": {"<x>": [...]}}, [...] */
    public static function cieListOf( $json )
    {
        $isList = function( $v ) { return is_array($v) && ( $v === array() || array_keys($v) === range(0, count($v) - 1) ); };
        if( !is_array($json) )
            return null;
        if( $isList($json) )
            return $json;
        foreach( array('result', 'value', 'values', 'data', 'items', 'groups', 'content') as $k )
        {
            if( !isset($json[$k]) || !is_array($json[$k]) )
                continue;
            if( $isList($json[$k]) )
                return $json[$k];
            // one level below: the only list of the object
            $lists = array_filter( $json[$k], $isList );
            if( count($lists) == 1 )
                return reset($lists);
        }
        return null;
    }

    /**
     * the entries in the answer of a query of the Directory Sync API ( cache-groups ):
     * {"result": {"data": {"domains": [ {"domain": …, "<objects>": [...]} ]}}} - the lists of the domain elements; an
     * answer of another form: cieListOf(). null: no list found
     */
    public static function cieQueryEntries( $json )
    {
        $isList = function( $v ) { return is_array($v) && ( $v === array() || array_keys($v) === range(0, count($v) - 1) ); };
        if( is_array($json) && isset($json['result']['data']['domains']) && $isList($json['result']['data']['domains']) )
        {
            $out = array(); $found = false;
            foreach( $json['result']['data']['domains'] as $d )
            {
                if( !is_array($d) )
                    continue;
                foreach( $d as $v )
                    if( $isList($v) )
                    {
                        $found = true;
                        foreach( $v as $e )
                            $out[] = $e;
                    }
            }
            // a domain element without any list and a count of 0: no entries
            if( $found || ( isset($json['result']['count']) && (int)$json['result']['count'] === 0 ) )
                return $out;
            return null;
        }
        return self::cieListOf($json);
    }

    /** the name of a CIE entry for '_name': the first of the usual name attributes; none: a hash of the entry */
    public static function cieNameOf( $entry )
    {
        if( is_array($entry) )
            foreach( array('name', 'Name', 'Common-Name', 'groupName', 'displayName', 'Distinguished Name', 'Unique Identifier') as $k )
                foreach( array( $entry, isset($entry['attrs']) && is_array($entry['attrs']) ? $entry['attrs'] : array() ) as $src )
                    if( isset($src[$k]) && is_scalar($src[$k]) && (string)$src[$k] !== '' )
                        return (string)$src[$k];
        return 'entry-' . substr( sha1( json_encode($entry) ), 0, 12 );
    }

    /**
     * one endpoint of the Cloud Identity Engine ( public Directory Sync API ) or the instances of the Subscription Service.
     * 'per_domain': read once per domain of cie/domains, every entry gets '_domain' and '_name':
     *   'get'    GET <url>&domain=<domain>: a list
     *   'object' GET <url>&domain=<domain>: one object per domain
     *   'post'   POST <url> {"domain", "attrs", "useNormalizedAttrs", "pageNum", "pageSz"} - a query ( it reads ), page by page
     * @return array as PanSCMAPIConnector::getSCMResourceAll()
     */
    public function fetchCIE( $endpoint )
    {
        $out = array( 'http_code' => 0, 'data' => null, 'total' => null, 'is_list' => true, 'raw' => null, 'errors' => null );
        $base = strpos($endpoint['url'], 'https://') === 0 ? '' : rtrim( (string)$this->connector->url_api, '/' );
        $call = function( $method, $url, $body = false ) use ( &$out ) {
            $r = $this->connector->sendSCMAPIRequest( $method, $url, $body, FALSE );
            $out['http_code'] = $r['http_code'];
            if( $r['errors'] !== null || $r['http_code'] >= 400 || !is_array($r['json']) )
            {
                $out['errors'] = $r['errors'] !== null ? $r['errors'] : array( array( 'message' => 'HTTP ' . $r['http_code'] . ( is_array($r['json']) ? '' : ' (no JSON answer)' ) ) );
                return null;
            }
            return $r['json'];
        };

        if( !empty($endpoint['cas']) )
        {
            if( $this->cieCas === null )
            {
                $json = $call( "GET", $base . $endpoint['url'] );
                if( $json === null )
                    return $out;
                // mode / MFA / client certificate of a profile: the short list knows them ( not needed: left out when refused )
                $short = $this->connector->sendSCMAPIRequest( "GET", $base . dirname($endpoint['url']) . "/auth-profiles", false, FALSE );
                $this->cieCas = self::cieCasEntries( $json, $short['errors'] === null && is_array($short['json']) ? $short['json'] : array() );
            }
            $out['http_code'] = 200;
            $out['data'] = $this->cieCas[$endpoint['cas']];
            $out['total'] = count($out['data']);
            return $out;
        }

        if( empty($endpoint['per_domain']) )
        {
            $json = $call( "GET", $base . $endpoint['url'] );
            if( $json === null )
                return $out;
            // one object: a part of the answer ( 'unwrap' ), only the named fields ( 'keep' )
            if( isset($endpoint['unwrap']) || isset($endpoint['keep']) )
            {
                foreach( isset($endpoint['unwrap']) ? $endpoint['unwrap'] : array() as $k )
                    $json = is_array($json) && isset($json[$k]) && is_array($json[$k]) ? $json[$k] : null;
                $json = is_array($json) ? array_intersect_key( $json, array_flip($endpoint['keep']) ) : array();
                if( $json === array() )
                {
                    $out['http_code'] = 0;
                    $out['errors'] = array( array( 'message' => 'the answer holds none of the expected fields (' . implode(', ', array_slice($endpoint['keep'], 0, 3)) . ', ...)' ) );
                    return $out;
                }
                $out['data'] = $json;
                $out['is_list'] = false;
                return $out;
            }
            $list = self::cieListOf($json);
            if( $list === null )
            {
                $out['data'] = $json;
                $out['is_list'] = false;
                return $out;
            }
            // the instances: the activation code of a licence is a secret - not stored
            if( $endpoint['area'] == self::AREA_TENANT )
                foreach( $list as $i => $e )
                    if( is_array($e) && isset($e['auth_code']) && $e['auth_code'] !== '' && $e['auth_code'] !== null )
                        $list[$i]['auth_code'] = self::REDACTED;
            $out['data'] = $list;
            $out['total'] = count($list);
            return $out;
        }

        // per domain: the names of the domains of cie/domains
        $dk = self::key(self::AREA_CIE, 'domains');
        if( isset($this->results[$dk]) && $this->results[$dk]['meta']['status'] !== 'ok' )
        {
            // the domains could not be read: the same answer for what is read per domain
            $out['http_code'] = (int)$this->results[$dk]['meta']['http_code'];
            $out['errors'] = array( array( 'message' => 'the domains could not be read (HTTP ' . $out['http_code'] . ')' ) );
            return $out;
        }
        $domains = array();
        foreach( $this->listData('domains', self::AREA_CIE) as $d )
            if( is_array($d) && isset($d['domain']) && is_scalar($d['domain']) && (string)$d['domain'] !== '' )
                $domains[] = (string)$d['domain'];
        $all = array();
        foreach( array_unique($domains) as $domain )
        {
            if( $endpoint['per_domain'] === 'count' )
            {
                // how many groups the directory has: the query with one entry per page, its "count"
                $json = $call( "POST", $base . $endpoint['url'], json_encode( array( 'domain' => $domain, 'attrs' => array( 'Common-Name' ), 'useNormalizedAttrs' => 'True', 'pageNum' => 1, 'pageSz' => 1 ) ) );
                if( $json === null )
                    return $out;
                $all[] = array( '_domain' => $domain, '_name' => $domain, 'groups' => isset($json['result']['count']) && is_numeric($json['result']['count'])
                    ? (int)$json['result']['count'] + ( isset($json['result']['remains']) && is_numeric($json['result']['remains']) && (int)$json['result']['count'] <= 1 ? (int)$json['result']['remains'] : 0 ) : null );
                continue;
            }
            if( $endpoint['per_domain'] === 'post' )
            {
                // the answer ( seen 2026-12-18 ): {"success", "result": {"count", "data": {"domains": [ {<domain>, <list of
                // the entries>} ]}, "pageNum", "pageSz", "remains"}} - 'remains': entries after this page
                for( $page = 1; $page <= 2000; $page++ )
                {
                    $json = $call( "POST", $base . $endpoint['url'], json_encode( array( 'domain' => $domain, 'attrs' => array( 'Common-Name', 'Distinguished Name', 'Unique Identifier' ),
                        'useNormalizedAttrs' => 'True', 'pageNum' => $page, 'pageSz' => 1000 ) ) );
                    if( $json === null )
                        return $out;
                    $list = self::cieQueryEntries($json);
                    if( $list === null )
                    {
                        // an answer without a list is not "no groups": the export does not know its form
                        $out['http_code'] = 0;
                        $out['errors'] = array( array( 'message' => 'the answer of ' . basename($endpoint['url']) . ' holds no list (fields: ' . implode(', ', array_slice(array_keys($json), 0, 8))
                            . ( isset($json['result']) && is_array($json['result']) ? '; result: ' . implode(', ', array_slice(array_keys($json['result']), 0, 8)) : '' ) . ') - its form is not known to the export' ) );
                        return $out;
                    }
                    foreach( $list as $e )
                        $all[] = ( is_array($e) ? $e : array( 'value' => $e ) ) + array( '_domain' => $domain, '_name' => self::cieNameOf($e) );
                    $remains = isset($json['result']['remains']) && is_numeric($json['result']['remains']) ? (int)$json['result']['remains'] : null;
                    if( count($list) == 0 || ( $remains !== null ? $remains <= 0 : count($list) < 1000 ) )
                        break;
                }
                continue;
            }
            $json = $call( "GET", $base . $endpoint['url'] . ( strpos($endpoint['url'], '?') === FALSE ? '?' : '&' ) . 'domain=' . rawurlencode($domain) );
            if( $json === null )
                return $out;
            if( $endpoint['per_domain'] === 'object' )
            {
                $all[] = array( '_domain' => $domain, '_name' => $domain ) + $json;
                continue;
            }
            foreach( (array)self::cieListOf($json) as $e )
            {
                // cloud dynamic user groups: a definition per category with its groups ( {"category", "defID", "domain",
                // "groups": [...]} ) - one entry per group, the fields of its definition with it
                if( is_array($e) && isset($e['groups']) && is_array($e['groups']) && ( $e['groups'] === array() || array_keys($e['groups']) === range(0, count($e['groups']) - 1) ) )
                {
                    $def = array_diff_key( $e, array( 'groups' => 1 ) );
                    foreach( $e['groups'] as $g )
                        $all[] = ( is_array($g) ? $g : array( 'value' => $g ) ) + array( '_definition' => $def, '_domain' => $domain, '_name' => is_scalar($g) ? (string)$g : self::cieNameOf($g) );
                    continue;
                }
                $all[] = ( is_array($e) ? $e : array( 'value' => $e ) ) + array( '_domain' => $domain, '_name' => self::cieNameOf($e) );
            }
        }
        $out['data'] = $all;
        $out['total'] = count($all);
        return $out;
    }

    /** the release of Strata Cloud Manager: {"software_version": "<year>.R<n>.<n>"} */
    const SCM_VERSION_URL = 'https://api.apps.paloaltonetworks.com/config/settings/software-version';
    /** internal UI API: Prisma Access version / dataplane of the tenant ( {"msg": {"@response": {...}}} ) */
    const PA_VERSION_PATH = '/api/extensions/gpcs/pa-panos-versions/current';
    /** its fields that are versions; not kept: help texts, the contact data of the customer */
    const PA_VERSION_FIELDS = array( 'tenant_onboarded', 'dp_curr_version', 'dp_curr_version_major', 'dp_curr_version_display', 'running_content_version', 'dp_up_avail_version', 'dp_up_version',
        'dp_last_up_version', 'dp_last_up_status', 'plugin_curr_version', 'plugin_up_version', 'panorama_curr_version', 'gpclient_avail_vers' );

    /** the answer of /cie/cas/v1/detailed-auth-profiles, once per export */
    private $cieCas = null;
    /** fields of the Cloud Authentication Service that belong to the tenant / the moment: not stored */
    const CIE_CAS_VOLATILE = array( '_id', 'casTId', 'cspId', 'cas_tenant_id', 'dateCreated', 'dateModified' );

    /**
     * the authentication profiles and types of the Cloud Identity Engine, as they are stored and compared:
     *   profiles: by name ( '_name' = profileName ); their authentication types, the default one and the ones of the group
     *             map by NAME ( the ids differ per tenant ); mode / MFA / client certificate from the short list
     *   types:    one entry per authentication type the profiles use ( '_name' = authTypeName ), with '_profiles'. A
     *             certificate is stored as its subject, serial number, expiry and SHA-256 - not its text. A field that
     *             holds a secret is not stored.
     * No id of the tenant is kept. An authentication type no profile uses is not in the answer of the API.
     * @param array $detailed the answer of detailed-auth-profiles
     * @param array $short the answer of auth-profiles ( [ {cas_tenant_id, profiles: [ {profile_id, mode, ...} ]} ] )
     * @return array( 'profiles' => [...], 'types' => [...] )
     */
    public static function cieCasEntries( $detailed, $short = array() )
    {
        $isList = function( $v ) { return is_array($v) && ( $v === array() || array_keys($v) === range(0, count($v) - 1) ); };
        $extra = array();
        foreach( $isList($short) ? $short : array() as $t )
            foreach( is_array($t) && isset($t['profiles']) && $isList($t['profiles']) ? $t['profiles'] : array() as $p )
                if( is_array($p) && isset($p['profile_id']) && is_scalar($p['profile_id']) )
                    $extra[(string)$p['profile_id']] = array_intersect_key( $p, array( 'mode' => 1, 'mfa_enforceable' => 1, 'client_cert_exists' => 1 ) );

        // the names of the authentication types by their id
        $typeNames = array();
        foreach( $isList($detailed) ? $detailed : array() as $p )
            foreach( is_array($p) && isset($p['auth_types']) && $isList($p['auth_types']) ? $p['auth_types'] : array() as $t )
                if( is_array($t) && isset($t['_id'], $t['authTypeName']) && is_scalar($t['_id']) && is_scalar($t['authTypeName']) )
                    $typeNames[(string)$t['_id']] = (string)$t['authTypeName'];

        $clean = function( $v, $key = '' ) use ( &$clean, $typeNames, $isList ) {
            if( !is_array($v) )
            {
                if( is_string($v) && $v !== '' && preg_match('/secret|passw|private|token|credential/i', (string)$key) )
                    return self::REDACTED;
                // a reference to an authentication type by id: its name
                return is_scalar($v) && isset($typeNames[(string)$v]) ? '@' . $typeNames[(string)$v] : $v;
            }
            if( $isList($v) )
            {
                foreach( $v as $i => $x )
                    $v[$i] = $clean( $x, $key );
                return $v;
            }
            $out = array();
            foreach( array_diff_key( $v, array_flip(self::CIE_CAS_VOLATILE) ) as $k => $x )
            {
                // a certificate: not its text
                if( $k === 'cert' && is_string($x) && $x !== '' )
                {
                    $out['cert_sha256'] = hash( 'sha256', preg_replace('/\s+/', '', $x) );
                    continue;
                }
                $out[ isset($typeNames[(string)$k]) ? '@' . $typeNames[(string)$k] : $k ] = $clean( $x, $k );
            }
            return $out;
        };

        $profiles = array(); $types = array();
        foreach( $isList($detailed) ? $detailed : array() as $p )
        {
            if( !is_array($p) )
                continue;
            $name = isset($p['profileName']) && is_scalar($p['profileName']) ? (string)$p['profileName'] : ( isset($p['_id']) && is_scalar($p['_id']) ? '#' . count($profiles) : '' );
            $used = array();
            foreach( isset($p['auth_types']) && $isList($p['auth_types']) ? $p['auth_types'] : array() as $t )
            {
                if( !is_array($t) )
                    continue;
                $tn = isset($t['authTypeName']) && is_scalar($t['authTypeName']) ? (string)$t['authTypeName'] : '#' . count($types);
                $used[] = $tn;
                if( !isset($types[$tn]) )
                    $types[$tn] = $clean( $t ) + array( '_name' => $tn, '_profiles' => array() );
                $types[$tn]['_profiles'][] = $name;
            }
            sort($used);
            $entry = $clean( array_diff_key( $p, array( 'auth_types' => 1 ) ) );
            $entry['auth_types'] = $used;
            if( isset($p['_id']) && is_scalar($p['_id']) && isset($extra[(string)$p['_id']]) )
                $entry += $extra[(string)$p['_id']];
            $profiles[] = $entry + array( '_name' => $name );
        }
        foreach( $types as $tn => $t )
        {
            $t['_profiles'] = array_values( array_unique($t['_profiles']) );
            sort($t['_profiles']);
            $types[$tn] = $t;
        }
        ksort($types);
        return array( 'profiles' => $profiles, 'types' => array_values($types) );
    }

    /** manifest: the Cloud Identity Engine of the TSG ( domains, groups, cloud dynamic user groups ) */
    public function buildCIESummary()
    {
        if( !$this->hasArea(self::AREA_CIE) || !isset($this->results[self::key(self::AREA_CIE, 'domains')]) || $this->results[self::key(self::AREA_CIE, 'domains')]['meta']['status'] !== 'ok' )
            return null;
        $out = array( 'domains' => count( $this->listData('domains', self::AREA_CIE) ), 'groups' => null, 'dug_groups' => null, 'groups_by_domain' => array(), 'group_counts' => array(), 'auth_profiles' => null, 'auth_types' => null );
        foreach( $this->listData('group-counts', self::AREA_CIE) as $g )
            $out['group_counts'][$g['_domain']] = $g['groups'];
        foreach( array( 'groups' => 'groups', 'dug-groups' => 'dug_groups', 'auth-profiles' => 'auth_profiles', 'auth-types' => 'auth_types' ) as $ep => $k )
            if( isset($this->results[self::key(self::AREA_CIE, $ep)]) && $this->results[self::key(self::AREA_CIE, $ep)]['meta']['status'] === 'ok' )
                $out[$k] = count( $this->listData($ep, self::AREA_CIE) );
        foreach( $this->listData('groups', self::AREA_CIE) as $g )
            $out['groups_by_domain'][$g['_domain']] = ( $out['groups_by_domain'][$g['_domain']] ?? 0 ) + 1;
        return $out;
    }

    /** manifest: the product instances of the TSG - products, and the Cloud Identity Engine that belongs to it ( region; its id is in tenant/01_instances.json ) */
    public function buildTenantSummary()
    {
        $list = $this->listData('instances', self::AREA_TENANT);
        if( !$this->hasArea(self::AREA_TENANT) || count($list) == 0 )
            return null;
        $out = array( 'products' => array(), 'cie' => null, 'scm_version' => null, 'prisma_access' => null );
        $one = function( $ep ) {
            $k = self::key(self::AREA_TENANT, $ep);
            return isset($this->results[$k]) && $this->results[$k]['meta']['status'] === 'ok' && is_array($this->results[$k]['data']) ? $this->results[$k]['data'] : null;
        };
        $v = $one('scm-version');
        if( $v !== null && isset($v['software_version']) && is_scalar($v['software_version']) )
            $out['scm_version'] = (string)$v['software_version'];
        $v = $one('prisma-access-version');
        if( $v !== null )
            $out['prisma_access'] = array( 'version' => isset($v['dp_curr_version_display']) && is_scalar($v['dp_curr_version_display']) ? (string)$v['dp_curr_version_display'] : null,
                'dataplane_panos' => isset($v['dp_curr_version']) && is_scalar($v['dp_curr_version']) ? (string)$v['dp_curr_version'] : null,
                'content' => isset($v['running_content_version']) && is_scalar($v['running_content_version']) ? (string)$v['running_content_version'] : null );
        foreach( $list as $i )
        {
            if( !is_array($i) || !isset($i['app_id']) || !is_scalar($i['app_id']) )
                continue;
            $out['products'][] = (string)$i['app_id'];
            if( $i['app_id'] === 'directory_sync' )
                $out['cie'] = array( 'region' => isset($i['region']) && is_scalar($i['region']) ? (string)$i['region'] : null, 'status' => isset($i['status']) && is_scalar($i['status']) ? (string)$i['status'] : null );
        }
        sort($out['products']);
        return $out;
    }

    ////////////////////////////////////////////////////////////////////////////////
    // Enterprise DLP (todo/scm-cie-dlp-iam-coverage.md)

    /**
     * all entries of one Enterprise DLP endpoint. Answers of the API:
     *   {"content": [...], "number", "size", "last", "total_pages"}                       public API v2 (pages: page, size)
     *   {"page": {"size", "number", "total_elements", "total_pages"}, "resources": [...]} API of the DLP pages
     *   [...] or one object
     * A list that holds fewer entries than the API says it has: 'incomplete' (said, kept in the manifest).
     * @return array as PanSCMAPIConnector::getSCMResourceAll()
     */
    public function fetchDLP( $endpoint )
    {
        if( !isset($endpoint['paging']) )
            return $this->fetchDLPOnce( $endpoint, null );
        // The public API pages its lists without an order ( measured 2026-12-18: 50 entries per page whatever "size"
        // asks for, "sort": unsorted - of 1129 data patterns the pages returned 559, the others never, the rest twice ).
        // So: ask for an order; the first one that returns every entry the API names is used.
        $best = null; $lastError = null;
        foreach( array( 'id,asc', 'name,asc', null ) as $sort )
        {
            $r = $this->fetchDLPOnce( $endpoint, $sort );
            if( $r['errors'] !== null )
            {
                // not licensed / no role: the same answer whatever the order - no further try
                if( in_array( (int)$r['http_code'], array(401, 403, 404), TRUE ) )
                    return $r;
                $lastError = $r;
                continue;
            }
            $r['read_as'] = 'public API' . ( $sort !== null ? ', sort=' . $sort : ', no order' );
            if( $best === null || count($r['data']) > count($best['data']) )
                $best = $r;
            if( !isset($r['incomplete']) )
                break;
        }
        if( $best === null )
            return $lastError;
        // still not every entry: the list of the API of the DLP pages ( one answer ), when it holds more
        if( isset($best['incomplete']) && isset($endpoint['fallback']) )
        {
            $f = $this->fetchDLPOnce( array( 'url' => $endpoint['fallback'], 'internal' => true ) + $endpoint, null, FALSE );
            if( $f['errors'] === null && $f['is_list'] && count($f['data']) > count($best['data']) )
            {
                $f['read_as'] = 'the API of the DLP pages (the public API returned ' . count($best['data']) . ' of ' . $best['total'] . ' entries with every order tried)';
                $best = $f;
            }
        }
        return $best;
    }

    /** one pass over a DLP endpoint; $sort: "field,direction" for the pages of the public API, null: none */
    private function fetchDLPOnce( $endpoint, $sort, $paged = TRUE )
    {
        $out = array( 'http_code' => 0, 'data' => null, 'total' => null, 'is_list' => false, 'raw' => null, 'errors' => null );
        $headers = !empty($endpoint['internal']) ? self::DLP_UI_HEADERS : array();
        $paging = $paged && isset($endpoint['paging']) ? $endpoint['paging'] : null;
        $all = array(); $seen = array(); $repeated = 0; $nothingNew = 0;
        for( $page = 0; $page < 1000; $page++ )
        {
            $url = $endpoint['url'];
            if( $paging !== null )
                $url .= ( strpos($url, '?') === FALSE ? '?' : '&' ) . 'page=' . $page . '&' . $paging . '=50' . ( $sort !== null ? '&sort=' . rawurlencode($sort) : '' );
            $r = $this->connector->sendSCMAPIRequest( "GET", $url, false, FALSE, $headers );
            $out['http_code'] = $r['http_code'];
            $json = $r['json'];
            if( $r['errors'] !== null || $r['http_code'] >= 400 || !is_array($json) )
            {
                $out['errors'] = $r['errors'] !== null ? $r['errors'] : array( array( 'message' => 'HTTP ' . $r['http_code'] . ( is_array($json) ? '' : ' (no JSON answer)' ) ) );
                return $out;
            }
            $isList = function( $v ) { return is_array($v) && ( $v === array() || array_keys($v) === range(0, count($v) - 1) ); };
            $entries = null; $last = true;
            if( isset($json['content']) && $isList($json['content']) )
            {
                $entries = $json['content'];
                foreach( array('total_elements', 'totalElements') as $k )
                    if( isset($json[$k]) && is_numeric($json[$k]) )
                        $out['total'] = (int)$json[$k];
                $pages = isset($json['total_pages']) ? (int)$json['total_pages'] : ( isset($json['totalPages']) ? (int)$json['totalPages'] : null );
                $last = isset($json['last']) ? (bool)$json['last'] : ( $pages === null || $page + 1 >= $pages );
            }
            elseif( isset($json['resources']) && $isList($json['resources']) )
            {
                $entries = $json['resources'];
                if( isset($json['page']['total_elements']) && is_numeric($json['page']['total_elements']) )
                    $out['total'] = (int)$json['page']['total_elements'];
                $last = !isset($json['page']['total_pages']) || $page + 1 >= (int)$json['page']['total_pages'];
            }
            elseif( $isList($json) )
                $entries = $json;
            if( $entries === null )
            {
                // one object (settings)
                // the identifiers of this tenant ( the role answer names them ): kept in memory only - the guard of dlpPredefinedUpdate()
                foreach( array('tsgId', 'dlpTenantId', 'tenantId', 'userEmail') as $k )
                    if( isset($json[$k]) && is_scalar($json[$k]) && strlen((string)$json[$k]) >= 6 )
                        $this->dlpTenantIdentifiers[(string)$json[$k]] = true;
                if( isset($endpoint['keep']) )
                    $json = array_intersect_key( $json, array_flip($endpoint['keep']) );
                $out['data'] = $json;
                return $out;
            }
            // The pages of the public API overlap ( seen 2026-12-18: the same entry on two pages, the sum of the pages
            // equal to the total, only about three quarters of the entries distinct ): an entry is taken once, by its
            // id, and the pages are read on - past the page the API calls the last one - until every entry the API
            // names is there or pages bring nothing new.
            $new = 0;
            foreach( $entries as $e )
            {
                $id = is_array($e) && isset($e['id']) && is_scalar($e['id']) ? (string)$e['id'] : null;
                if( $id !== null && isset($seen[$id]) )
                {
                    $repeated++;
                    continue;
                }
                if( $id !== null )
                    $seen[$id] = true;
                $all[] = $e;
                $new++;
            }
            $nothingNew = $new == 0 ? $nothingNew + 1 : 0;
            if( $paging === null || count($entries) == 0 )
                break;
            $complete = $out['total'] !== null ? count($all) >= $out['total'] : $last;
            if( $complete || $nothingNew >= 2 || ( $last && $repeated == 0 ) )
                break;
        }
        $out['data'] = $all;
        $out['is_list'] = true;
        if( $repeated > 0 )
            $out['repeated'] = $repeated;
        if( $out['total'] !== null && $out['total'] != count($all) )
            $out['incomplete'] = count($all) . " entries received, the API names " . $out['total'] . " - the missing ones are not in its answer"
                . ( $repeated > 0 ? " (" . $repeated . " entries came more than once: the pages of the API overlap)" : "" );
        if( $out['total'] === null )
            $out['total'] = count($all);
        return $out;
    }

    /** is this DLP entry a predefined one of the vendor (a field "…type" with the value predefined) */
    public static function dlpIsPredefined( $entry )
    {
        if( !is_array($entry) )
            return false;
        foreach( $entry as $k => $v )
            if( is_string($v) && strtolower($v) === 'predefined' && preg_match('/type$/i', (string)$k) )
                return true;
        return false;
    }

    /** @return array( custom entries, predefined entries ) */
    public static function dlpSplit( $entries )
    {
        $custom = array(); $predefined = array();
        foreach( $entries as $e )
        {
            if( self::dlpIsPredefined($e) )
                $predefined[] = $e;
            else
                $custom[] = $e;
        }
        return array( $custom, $predefined );
    }

    /** a DLP entry without the fields of the tenant / the moment, keys sorted: what is compared and hashed */
    public static function dlpNormalise( $entry )
    {
        if( !is_array($entry) )
            return $entry;
        $entry = array_diff_key( $entry, array_flip(self::DLP_VOLATILE) );
        // below the entry as well ( there an "id" is a reference to another entry and stays )
        $nested = array_flip( array_diff( self::DLP_VOLATILE, array( 'id' ) ) );
        $sort = function( $v ) use ( &$sort, $nested ) {
            if( !is_array($v) )
                return $v;
            if( array_keys($v) !== range(0, count($v) - 1) )
            {
                $v = array_diff_key( $v, $nested );
                ksort($v);
            }
            foreach( $v as $k => $x )
                $v[$k] = $sort($x);
            return $v;
        };
        return $sort($entry);
    }

    public static function dlpHash( $entry )
    {
        return sha1( json_encode( self::dlpNormalise($entry), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) );
    }

    /** @var array "<id>" => "<endpoint>:<name>" of every DLP entry read so far (ids differ per tenant, names do not) */
    private $dlpNames = array();

    /** @var array the values of the fields 'tenant' / 'tenant_id' / ... of the DLP entries of this tenant, as keys */
    private $dlpTenantValues = array();

    /** @var array endpoint => the fields that make the key of a predefined entry unique next to its name ( dlpKeys ) */
    private $dlpKeyFields = array();
    const DLP_KEY_CANDIDATES = array( 'type', 'profile_type', 'detection_technique', 'technique', 'detection_sub_technique', 'category', 'classification',
        'license_type', 'region_name', 'geography', 'match_type', 'version' );

    /**
     * '_key' of the entries of a DLP endpoint: the name; for a name the vendor uses more than once ( predefined data
     * patterns ) the name with the fields that tell the entries apart: "<name> {<field>=<value>; …}". The fields come
     * from the reference of pan-os-php when it has them, else from the predefined entries read here ( vendor content: the
     * same in every tenant ) - never from the custom entries, so that two tenants build the same keys.
     * @return string[] index => key
     */
    public function dlpKeys( $endpointName, $entries )
    {
        $nameOf = function( $e ) { return is_array($e) && isset($e['name']) && is_scalar($e['name']) ? (string)$e['name'] : null; };
        $ref = $this->dlpReference();
        if( $ref !== null && isset($ref['key_fields'][$endpointName]) && is_array($ref['key_fields'][$endpointName]) )
            $fields = array_values( array_filter( $ref['key_fields'][$endpointName], 'is_string' ) );
        else
        {
            $pre = array_values( array_filter( $entries, array(__CLASS__, 'dlpIsPredefined') ) );
            $names = array_count_values( array_filter( array_map( $nameOf, $pre ), 'is_string' ) );
            $dup = array_values( array_filter( $pre, function( $e ) use ( $names, $nameOf ) { $n = $nameOf($e); return $n !== null && $names[$n] > 1; } ) );
            $fields = array();
            if( count($dup) > 0 )
            {
                $skip = array_flip( array_merge( self::DLP_VOLATILE, array( 'name', 'description', 'status', 'profile_status' ) ) );
                $other = array();
                foreach( $dup as $e )
                    foreach( $e as $k => $v )
                        if( is_scalar($v) && !isset($skip[$k]) && !in_array($k, self::DLP_KEY_CANDIDATES, TRUE) )
                            $other[$k] = true;
                ksort($other);
                $distinct = function( array $f ) use ( $dup, $nameOf ) {
                    $seen = array();
                    foreach( $dup as $e )
                        $seen[ $nameOf($e) . "\0" . json_encode( array_map( function( $k ) use ( $e ) { return isset($e[$k]) && is_scalar($e[$k]) ? $e[$k] : null; }, $f ) ) ] = true;
                    return count($seen);
                };
                $best = $distinct($fields);
                foreach( array_merge( self::DLP_KEY_CANDIDATES, array_keys($other) ) as $k )
                {
                    if( $best >= count($dup) )
                        break;
                    $n = $distinct( array_merge( $fields, array($k) ) );
                    if( $n > $best )
                    {
                        $fields[] = $k;
                        $best = $n;
                    }
                }
            }
        }
        $this->dlpKeyFields[$endpointName] = $fields;

        $all = array_count_values( array_filter( array_map( $nameOf, $entries ), 'is_string' ) );
        $keys = array(); $used = array();
        foreach( $entries as $i => $e )
        {
            $n = $nameOf($e);
            if( $n === null )
                $k = 'entry-' . substr( self::dlpHash($e), 0, 12 );
            elseif( $all[$n] <= 1 || count($fields) == 0 )
                $k = $n;
            else
                $k = $n . ' {' . implode( '; ', array_map( function( $f ) use ( $e ) { return $f . '=' . ( isset($e[$f]) && is_scalar($e[$f]) ? ( is_bool($e[$f]) ? ( $e[$f] ? 'true' : 'false' ) : $e[$f] ) : '' ); }, $fields ) ) . '}';
            // still the same key: the hash of the definition tells them apart ( the same definition twice: numbered )
            if( isset($used[$k]) )
            {
                $k .= ' #' . substr( self::dlpHash($e), 0, 8 );
                for( $n = 2; isset($used[$k . ( $n > 2 ? ' (' . ( $n - 1 ) . ')' : '' )]); $n++ );
                $k .= $n > 2 ? ' (' . ( $n - 1 ) . ')' : '';
            }
            $used[$k] = true;
            $keys[$i] = $k;
        }
        return $keys;
    }

    private function dlpRemember( $endpointName, $entries )
    {
        foreach( $entries as $e )
            foreach( array('tenant', 'tenant_id', 'tenantId', 'dss_tenant_id', 'dssTenantId') as $k )
                if( is_array($e) && isset($e[$k]) && is_scalar($e[$k]) && strlen((string)$e[$k]) >= 6 )
                    $this->dlpTenantValues[(string)$e[$k]] = true;
        foreach( $entries as $e )
            if( is_array($e) && isset($e['name'], $e['id']) && is_scalar($e['name']) && is_scalar($e['id']) && strlen((string)$e['id']) >= 5 )
                $this->dlpNames[(string)$e['id']] = $endpointName . ':' . ( isset($e['_key']) ? $e['_key'] : $e['name'] );
    }

    /** is this the key of a reference by id: id, …_id, …Id, ids, …_ids, …Ids */
    private static function dlpIdKey( $key )
    {
        return (bool)preg_match( '/(^|_)ids?$|Ids?$/', (string)$key );
    }

    /**
     * $value with every reference by id ( a scalar under a key id, …_id, …Id, …ids that $names knows ) replaced by
     * "@<endpoint>:<name>" - ids differ per tenant, names do not. $names: "<id>" => "<endpoint>:<name>"
     */
    public static function dlpResolveIds( $value, array $names, $key = '', $top = TRUE )
    {
        if( is_array($value) )
        {
            $list = array_keys($value) === range(0, count($value) - 1);
            foreach( $value as $k => $x )
                $value[$k] = self::dlpResolveIds( $x, $names, $list ? $key : $k, $list ? $top : FALSE );
            return $value;
        }
        // "id" of the entry itself is no reference; an "id" below it is one ( a data profile names its data patterns as
        // detection_rules ... rule_item.id - measured 2026-12-18: these ids differ per tenant, also for predefined patterns )
        if( is_scalar($value) && !( $top && $key === 'id' ) && self::dlpIdKey($key) && isset($names[(string)$value]) )
            return '@' . $names[(string)$value];
        return $value;
    }

    /** "<id>" => "<endpoint>:<name>" of the DLP entries of an export directory ( for the compare ) */
    public static function dlpNamesOfExport( $dir )
    {
        $names = array();
        foreach( (array)glob( $dir . '/' . self::AREA_DLP . '/*.json' ) as $file )
        {
            $j = json_decode( (string)file_get_contents($file), TRUE );
            if( !is_array($j) || !isset($j['data'], $j['endpoint']) || !is_array($j['data']) )
                continue;
            $endpoint = preg_replace( '/-predefined$/', '', (string)$j['endpoint'] );
            foreach( $j['data'] as $e )
                if( is_array($e) && isset($e['name'], $e['id']) && is_scalar($e['name']) && is_scalar($e['id']) && strlen((string)$e['id']) >= 5 )
                    $names[(string)$e['id']] = $endpoint . ':' . ( isset($e['_key']) ? $e['_key'] : $e['name'] );
            // the predefined entries the stored ones reference ( 93_predefined-ids.json: id => "<endpoint>:<name>" )
            if( $j['endpoint'] === 'predefined-ids' )
                foreach( $j['data'] as $id => $n )
                    if( is_string($n) )
                        $names[(string)$id] = $n;
        }
        return $names;
    }

    /**
     * a DLP entry with every reference by id replaced by its name and without the fields of the tenant: the form of
     * the reference of the predefined entries and of their hash
     */
    private function dlpDefinition( $entry )
    {
        return self::dlpResolveIds( self::dlpNormalise($entry), $this->dlpNames );
    }

    /**
     * the DLP entries with '_refs': the names of the other DLP entries they reference by id (a field "id", "…_id",
     * "…Id", "…ids" somewhere in the entry) - e.g. a DLP rule -> its data profile -> its data patterns. Only entries
     * read before are known: the endpoints are read in the order of their dependencies.
     */
    private function dlpAddRefs( $entries )
    {
        foreach( $entries as $i => $e )
        {
            if( !is_array($e) )
                continue;
            $own = isset($e['id']) && is_scalar($e['id']) ? (string)$e['id'] : null;
            $refs = array();
            $walk = function( $v, $key ) use ( &$walk, &$refs, $own ) {
                if( is_array($v) )
                {
                    $list = array_keys($v) === range(0, count($v) - 1);
                    foreach( $v as $k => $x )
                        $walk( $x, $list ? $key : $k );
                    return;
                }
                if( !is_scalar($v) || !self::dlpIdKey($key) )
                    return;
                $id = (string)$v;
                if( $id !== $own && isset($this->dlpNames[$id]) )
                    $refs[$this->dlpNames[$id]] = true;
            };
            foreach( $e as $k => $v )
                if( $k !== 'id' )
                    $walk( $v, $k );
            if( count($refs) > 0 )
            {
                $names = array_keys($refs);
                sort($names);
                $entries[$i]['_refs'] = $names;
            }
        }
        return $entries;
    }

    /** TRUE: area cie also reads the groups of the directories ( cie/05_groups - a large directory takes minutes ); else only their number */
    public $cieGroups = FALSE;

    /** where dlpPredefinedUpdate() writes; null: over the reference that is read */
    public $dlpPredefinedOut = null;

    /**
     * the file of the reference: the one set here, else PANOSPHP_DLP_PREDEFINED of the environment ( the config viewer:
     * the reference of the installation, kept in its data ), else the one shipped with pan-os-php
     */
    public function dlpPredefinedPath()
    {
        if( $this->dlpPredefinedFile !== null )
            return $this->dlpPredefinedFile;
        $env = (string)getenv('PANOSPHP_DLP_PREDEFINED');
        return $env !== '' && is_file($env) ? $env : dirname(__FILE__) . '/../dlp_predefined.json';
    }

    /** the reference of the predefined DLP entries: endpoint => name => normalised entry; null: there is none */
    public function dlpReference()
    {
        if( $this->dlpReference === FALSE )
        {
            $file = $this->dlpPredefinedPath();
            $j = is_file($file) ? json_decode( (string)file_get_contents($file), TRUE ) : null;
            // format 2: the entries by '_key' with 'key_fields' ( format 1 was by name: names of predefined data patterns are not unique )
            $this->dlpReferenceOld = is_array($j) && isset($j['endpoints']) && (int)( $j['format'] ?? 1 ) < 2;
            $this->dlpReference = is_array($j) && isset($j['endpoints']) && is_array($j['endpoints']) && (int)( $j['format'] ?? 1 ) >= 2 ? $j : null;
        }
        return $this->dlpReference;
    }

    /**
     * the file <name>-predefined of an endpoint. The predefined entries are vendor content, the same in every tenant:
     * with the reference of pan-os-php (dlp_predefined.json) only what is NOT as the reference is stored per tenant -
     * one compact entry: name, id, hash, 'reference' differs (then 'differs': the fields with the values of this
     * tenant) | unknown (not in the reference: the complete 'entry'); the entries of the reference this tenant does not
     * have: 'missing_in_tenant'; how many are equal: the count. Without the reference (or dlpPredefinedFull): all,
     * complete.
     */
    private function dlpWritePredefined( $endpoint, $meta, $predefined )
    {
        $name = $endpoint['name'];
        $normal = array();
        foreach( $predefined as $e )
            if( isset($e['_key']) )
                $normal[(string)$e['_key']] = $this->dlpDefinition($e);
        $this->dlpPredefinedSeen[$name] = $normal;
        $this->dlpPredefinedCount[$name] = count($predefined);
        foreach( $predefined as $e )
            if( isset($e['id']) && is_scalar($e['id']) )
                $this->dlpPredefinedIds[(string)$e['id']] = true;

        $ref = $this->dlpReference();
        $refEntries = $ref !== null && isset($ref['endpoints'][$name]) && is_array($ref['endpoints'][$name]) ? $ref['endpoints'][$name] : null;
        $compact = $refEntries !== null && !$this->dlpPredefinedFull;
        $stats = array( 'predefined' => count($predefined), 'reference' => $refEntries === null ? null : ( isset($ref['updated']) ? (string)$ref['updated'] : 'yes' ),
            'equal' => 0, 'differs' => 0, 'unknown' => 0, 'missing_in_tenant' => array() );
        $data = $predefined;
        if( $refEntries !== null )
        {
            $data = array();
            foreach( $predefined as $e )
            {
                $n = isset($e['_key']) ? (string)$e['_key'] : null;
                // 'id': the id of this tenant - other entries reference it ( the compare resolves it to the name )
                $row = array( 'name' => isset($e['name']) && is_scalar($e['name']) ? (string)$e['name'] : null, '_key' => $n, 'id' => isset($e['id']) && is_scalar($e['id']) ? $e['id'] : null, 'hash' => $n !== null ? sha1( json_encode( $normal[$n], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) ) : self::dlpHash($e) );
                if( $n === null || !isset($refEntries[$n]) )
                {
                    $row['reference'] = 'unknown';
                    $row['entry'] = $e;
                    $stats['unknown']++;
                }
                else
                {
                    $mine = $normal[$n]; $theirs = self::dlpNormalise($refEntries[$n]);
                    $diff = array();
                    foreach( array_unique( array_merge( array_keys($mine), array_keys($theirs) ) ) as $k )
                        if( !array_key_exists($k, $mine) || !array_key_exists($k, $theirs) || $mine[$k] !== $theirs[$k] )
                            $diff[$k] = array_key_exists($k, $mine) ? $mine[$k] : null;
                    $row['reference'] = count($diff) > 0 ? 'differs' : 'equal';
                    if( count($diff) > 0 )
                        $row['differs'] = $diff;
                    $stats[$row['reference']]++;
                }
                // compact: only what is not as the reference is stored per tenant
                if( !$compact )
                    $data[] = $e;
                elseif( $row['reference'] !== 'equal' )
                    $data[] = $row;
            }
            $stats['missing_in_tenant'] = array_values( array_diff( array_keys($refEntries), array_keys($normal) ) );
        }

        $ep = $endpoint;
        $ep['name'] = $name . '-predefined';
        $ep['category'] = 'context';
        $ep['depends_on'] = array();
        unset( $ep['predefined'] );
        $m = array_merge( $meta, $ep );
        $m['file'] = $endpoint['area'] . "/" . sprintf("%02d", $endpoint['order']) . "_" . $ep['name'] . ".json";
        $m['count'] = count($data);
        $m['predefined'] = array( 'stored' => $compact ? 'compact' : 'complete' ) + $stats;
        unset( $m['incomplete'] );
        $this->writeJson( $m['file'], array(
            'endpoint' => $ep['name'], 'area' => $endpoint['area'], 'url' => $endpoint['url'], 'tsg_id' => $this->tsg, 'fetched_at' => $meta['fetched_at'],
            'http_code' => $meta['http_code'], 'status' => 'ok', 'error' => null,
            'predefined' => $m['predefined'], 'data' => $data ) );
        $this->results[self::key($endpoint['area'], $ep['name'])] = array( 'meta' => $m, 'data' => $data );
        PH::print_stdout( "     + " . count($predefined) . " predefined -> " . basename($m['file']) . " (" . ( $refEntries === null ? "no reference dlp_predefined.json: complete"
            : $stats['equal'] . " as the reference, " . $stats['differs'] . " differ, " . $stats['unknown'] . " not in it, " . count($stats['missing_in_tenant']) . " of it not in the tenant" ) . ")" );
    }

    /**
     * dlp/93_predefined-ids.json: "<id of this tenant>" => "<endpoint>:<name>" of the predefined entries the stored
     * entries reference ( a custom data profile with a predefined data pattern, ... ). The predefined entries themselves
     * are not stored per tenant when they are as the reference; the compare needs the names behind these ids.
     */
    private function dlpWritePredefinedIds()
    {
        if( count($this->dlpPredefinedIds) == 0 )
            return;
        $used = array();
        $walk = function( $v, $key ) use ( &$walk, &$used ) {
            if( is_array($v) )
            {
                $list = array_keys($v) === range(0, count($v) - 1);
                foreach( $v as $k => $x )
                    $walk( $x, $list ? $key : $k );
            }
            elseif( is_scalar($v) && $key !== 'id' && self::dlpIdKey($key) && isset($this->dlpPredefinedIds[(string)$v], $this->dlpNames[(string)$v]) )
                $used[(string)$v] = $this->dlpNames[(string)$v];
        };
        foreach( $this->results as $r )
            if( $r['meta']['area'] === self::AREA_DLP && is_array($r['data']) )
                foreach( $r['data'] as $k => $e )
                    $walk( $e, is_int($k) ? '' : $k );
        ksort($used);
        $ep = array( 'area' => self::AREA_DLP, 'order' => 93, 'name' => 'predefined-ids', 'category' => 'context', 'scope' => 'tenant', 'optional' => true, 'url' => null, 'depends_on' => array() );
        $m = $ep + array( 'file' => self::fileName($ep), 'http_code' => 200, 'fetched_at' => date('c'), 'status' => 'ok', 'count' => count($used), 'is_list' => false, 'fetched_as' => 'selected' );
        $this->writeJson( $m['file'], array( 'endpoint' => $ep['name'], 'area' => $ep['area'], 'url' => null, 'tsg_id' => $this->tsg, 'fetched_at' => $m['fetched_at'],
            'http_code' => 200, 'status' => 'ok', 'error' => null, 'data' => $used ) );
        $this->results[self::key($ep['area'], $ep['name'])] = array( 'meta' => $m, 'data' => $used );
    }

    /**
     * writes the reference of the predefined DLP entries (dlp_predefined.json of pan-os-php) from this export: the
     * predefined entries of the endpoints read without an error, without the fields of the tenant (DLP_VOLATILE).
     * For the maintainer of pan-os-php (argument dlp-predefined-update), on demand - e.g. after a content update.
     * @return array|null endpoint => number of entries; null: nothing read; array( 'error' => text ): not written, an
     *                    identifier of the tenant was found inside an entry
     */
    public function dlpPredefinedUpdate( $frameworkVersion )
    {
        if( count($this->dlpPredefinedSeen) == 0 )
            return null;
        $file = $this->dlpPredefinedOut !== null ? $this->dlpPredefinedOut : $this->dlpPredefinedPath();
        $old = $this->dlpReference();
        $endpoints = $old !== null ? $old['endpoints'] : array();
        $counts = array();
        foreach( $this->dlpPredefinedSeen as $name => $entries )
        {
            // every predefined entry read must be in the reference ( a key used twice would drop one )
            if( isset($this->dlpPredefinedCount[$name]) && $this->dlpPredefinedCount[$name] != count($entries) )
                return array( 'error' => $name . ": " . $this->dlpPredefinedCount[$name] . " predefined entries read, " . count($entries) . " keys - the reference was NOT written (the keys are not unique)" );
            ksort($entries);
            $endpoints[$name] = $entries;
            $counts[$name] = count($entries);
        }
        ksort($endpoints);
        // nothing of the tenant may be in the reference ( it is part of pan-os-php ): the values of 'tenant' / 'tenant_id' of
        // the entries, the TSG id, the DLP tenant id, the account - not as a field ( DLP_VOLATILE ) and not inside a value
        $identifiers = $this->dlpTenantIdentifiers + array( (string)$this->tsg => true ) + $this->dlpTenantValues;
        $text = json_encode( $endpoints, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
        foreach( array_keys($identifiers) as $idf )
            if( strlen((string)$idf) >= 6 && strpos( $text, (string)$idf ) !== FALSE )
                return array( 'error' => "an identifier of this tenant (TSG id / DLP tenant id / account) is inside a predefined entry - the reference was NOT written. "
                    . "Please report it (the name of the field): the field has to be added to the fields left out" );
        $keyFields = $old !== null && isset($old['key_fields']) && is_array($old['key_fields']) ? $old['key_fields'] : array();
        foreach( array_keys($this->dlpPredefinedSeen) as $n )
            $keyFields[$n] = isset($this->dlpKeyFields[$n]) ? $this->dlpKeyFields[$n] : array();
        ksort($keyFields);
        $json = json_encode( array( 'format' => 2, 'what' => 'predefined Enterprise DLP entries (vendor content, the same in every tenant) - reference of scm-export area dlp; written by dlp-predefined-update',
            'updated' => date('Y-m-d'), 'pan_os_php_version' => $frameworkVersion, 'key_fields' => $keyFields, 'endpoints' => $endpoints ), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
        if( $json === false || file_put_contents( $file, $json . "\n" ) === FALSE )
            derr( "the reference of the predefined DLP entries could not be written: " . $file, null, FALSE );
        $this->dlpReference = FALSE;
        return $counts;
    }

    /** manifest: Enterprise DLP - per endpoint the custom entries, the predefined ones and how they stand to the reference */
    public function buildDLPSummary()
    {
        if( !$this->hasArea(self::AREA_DLP) )
            return null;
        $out = array( 'api_host' => $this->dlpApiHost, 'endpoints' => array(), 'settings' => array(), 'incomplete' => array(), 'predefined_reference' => null );
        $ref = $this->dlpReference();
        if( $ref !== null )
            $out['predefined_reference'] = isset($ref['updated']) ? (string)$ref['updated'] : 'yes';
        $any = false;
        foreach( $this->results as $key => $r )
        {
            $m = $r['meta'];
            if( $m['area'] !== self::AREA_DLP || ( isset($m['status']) && $m['status'] !== 'ok' ) )
                continue;
            $any = true;
            if( isset($m['incomplete']) )
                $out['incomplete'][$m['name']] = $m['incomplete'];
            if( isset($m['predefined']) && is_array($m['predefined']) )
            {
                $base = preg_replace('/-predefined$/', '', $m['name']);
                $out['endpoints'][$base]['predefined'] = array_diff_key( $m['predefined'], array( 'missing_in_tenant' => 1 ) ) + array( 'missing_in_tenant' => count($m['predefined']['missing_in_tenant']) );
            }
            elseif( (int)$m['order'] < 9 )
                $out['endpoints'][$m['name']]['custom'] = $m['count'];
            elseif( (int)$m['order'] < 90 )
                $out['settings'][$m['name']] = $m['count'];
        }
        return $any ? $out : null;
    }

    /**
     * one GET of the internal UI API (no limit / offset); answers:
     * - /api/config/v9.2/...: {"@status", "@code", "result": {"@total-count", "entry": [...]}} or result fields (configByPath)
     * - /api/sase/config/v1/...: top-level list or object
     */
    public function fetchInternal( $url )
    {
        $r = $this->connector->sendSCMAPIRequest( "GET", $url, false, FALSE );
        $out = array( 'http_code' => $r['http_code'], 'data' => null, 'total' => null, 'is_list' => false, 'raw' => null, 'errors' => $r['errors'] );
        $json = $r['json'];
        if( $r['errors'] !== null || $r['http_code'] >= 400 || !is_array($json) )
        {
            if( $out['errors'] === null )
                $out['errors'] = array( array( 'message' => 'HTTP ' . $r['http_code'] . ( is_array($json) ? '' : ' (no JSON answer)' ) ) );
            return $out;
        }
        if( isset($json['@status']) && $json['@status'] !== 'success' )
        {
            $out['errors'] = array( array( 'message' => 'status ' . $json['@status'] . ( isset($json['@code']) ? ' code ' . $json['@code'] : '' ), 'details' => isset($json['msg']) ? $json['msg'] : null ) );
            return $out;
        }
        if( array_key_exists('result', $json) && is_array($json['result']) )
        {
            $result = $json['result'];
            if( isset($result['entry']) && is_array($result['entry']) )
            {
                $entries = array_keys($result['entry']) === range(0, count($result['entry']) - 1) ? $result['entry'] : array( $result['entry'] );
                $out['data'] = $entries;
                $out['is_list'] = true;
                $out['total'] = isset($result['@total-count']) ? (int)$result['@total-count'] : count($entries);
                return $out;
            }
            foreach( array('@total-count', '@count', '@currentTime') as $k )
                unset( $result[$k] );
            if( $result === array() )
            {
                //nothing configured (default)
                $out['data'] = array();
                $out['is_list'] = true;
                $out['total'] = 0;
                return $out;
            }
            $out['data'] = $result;
            return $out;
        }
        //{"data": [...], "offset", "total", "limit"}
        if( isset($json['data']) && is_array($json['data']) && ( $json['data'] === array() || array_keys($json['data']) === range(0, count($json['data']) - 1) ) )
        {
            $out['data'] = $json['data'];
            $out['is_list'] = true;
            $out['total'] = isset($json['total']) ? (int)$json['total'] : count($json['data']);
            return $out;
        }
        if( $json === array() || array_keys($json) === range(0, count($json) - 1) )
        {
            $out['data'] = $json;
            $out['is_list'] = true;
            $out['total'] = count($json);
            return $out;
        }
        $out['data'] = $json;
        return $out;
    }

    /**
     * replaces secret fields by self::REDACTED; with $remember the original value is kept in memory ($this->getSecret())
     */
    public function redactSecrets( $endpointName, $data, $remember = FALSE )
    {
        if( !array_key_exists($endpointName, self::SECRET_FIELDS) || !is_array($data) )
            return $data;

        foreach( self::SECRET_FIELDS[$endpointName] as $path )
        {
            $keys = explode('.', $path);
            $ref = &$data;
            $found = TRUE;
            foreach( $keys as $key )
            {
                if( !is_array($ref) || !array_key_exists($key, $ref) )
                {
                    $found = FALSE;
                    break;
                }
                $ref = &$ref[$key];
            }
            if( $found && $ref !== null && $ref !== "" && $ref !== self::REDACTED )
            {
                if( $remember )
                    $this->secrets[$endpointName . "." . $path] = $ref;
                $ref = self::REDACTED;
            }
            unset($ref);
        }
        return $data;
    }

    public function getSecret( $name )
    {
        return isset($this->secrets[$name]) ? $this->secrets[$name] : null;
    }

    /**
     * @param string|null $apiKey egress-IP API key; null = skip
     */
    public function exportEgressIP( $apiKey, $environment = "prod8" )
    {
        $meta = array( 'area' => self::AREA_INFRA, 'order' => 92, 'name' => 'egress-ip', 'category' => 'context', 'scope' => 'tenant',
            'url' => 'getPrismaAccessIP/v2', 'depends_on' => array(), 'file' => self::AREA_INFRA . '/92_egress-ip.json', 'fetched_as' => 'selected' );
        $key = self::key(self::AREA_INFRA, 'egress-ip');

        if( $apiKey === null )
        {
            $meta['status'] = 'skipped';
            $this->results[$key] = array( 'meta' => $meta, 'data' => null );
            return;
        }

        if( !is_dir($this->exportDir . "/" . self::AREA_INFRA) )
            mkdir($this->exportDir . "/" . self::AREA_INFRA, 0700, TRUE);

        PH::print_stdout( " - [infra 92] egress-ip (serviceType=all) ... " );
        // auto: prod8, on a login error (HTTP 401 / 403) prod6, then prod (older tenants)
        $tries = $environment === 'auto' ? array( 'prod8', 'prod6', 'prod' ) : array( $environment );
        foreach( $tries as $i => $environment )
        {
            if( $i > 0 )
                PH::print_stdout( "     " . $tries[$i - 1] . ": HTTP " . $result['http_code'] . " - trying " . $environment );
            $result = $this->connector->getPrismaAccessEgressIP( $apiKey, "all", "all", "all", $environment );
            if( $result['errors'] === null || !in_array( (int)$result['http_code'], array( 401, 403 ), TRUE ) )
                break;
        }
        $meta['environment'] = $environment;

        $meta['url'] = $result['url'];
        $meta['http_code'] = $result['http_code'];
        $meta['fetched_at'] = date('c');
        if( $result['errors'] !== null )
        {
            $meta['status'] = 'error';
            $meta['error'] = self::errorMessage($result['errors']);
            // HTTP 401 / 403: wrong key or another environment (prod8 / prod6 / prod)
            if( in_array( (int)$result['http_code'], array( 401, 403 ), TRUE ) )
                $meta['error'] .= ' - login failed: check the egress-IP API key and the environment: now ' . $environment
                    . ', try another egressip-env (prod8 / prod6 / prod / prod<N>) or auto';
            PH::print_stdout( "     x ERROR: " . $meta['error'] );
            $data = null;
        }
        else
        {
            $meta['status'] = 'ok';
            $data = isset($result['json']['result']) ? $result['json']['result'] : array();
            $meta['count'] = count($data);
            PH::print_stdout( "     " . $meta['count'] . " location(s)" );
        }

        $this->writeJson( $meta['file'], array(
            'endpoint' => 'egress-ip', 'area' => self::AREA_INFRA, 'environment' => $environment, 'request' => array( 'serviceType' => 'all', 'addrType' => 'all', 'location' => 'all' ),
            'url' => $meta['url'], 'tsg_id' => $this->tsg, 'fetched_at' => $meta['fetched_at'],
            'http_code' => $meta['http_code'], 'status' => $meta['status'],
            'error' => $result['errors'], 'data' => $data ) );

        $this->results[$key] = array( 'meta' => $meta, 'data' => $data );
    }

    ////////////////////////////////////////////////////////////////////////////////
    // IP mapping (remote-networks, service-connections)

    /**
     * CSV/JSON columns per connection area; order == CSV order
     */
    public static function mappingColumns( $area )
    {
        if( $area == self::AREA_RN )
            return array( 'remote_network', 'region', 'spn_name', 'license_type', 'ipsec_tunnel', 'secondary_ipsec_tunnel',
                'service_ip_address', 'fqdn', 'loopback_ip_address', 'bgp_enabled', 'bgp_peer_ip_address', 'bgp_peer_as',
                'bgp_local_ip_address', 'branch_peer_address', 'location_display', 'egress_ip_addresses', 'egress_match' );

        return array( 'service_connection', 'region', 'onboarding_type', 'ipsec_tunnel', 'secondary_ipsec_tunnel', 'backup_SC',
            'subnets', 'nat_pool', 'source_nat', 'qos_profile', 'no_export_community',
            'bgp_enabled', 'bgp_peer_ip_address', 'bgp_peer_as', 'bgp_local_ip_address',
            'bgp_peer_local_ip_address', 'bgp_peer_peer_ip_address', 'bgp_peer_local_ipv6_address', 'bgp_peer_peer_ipv6_address',
            'peer_address', 'location_display' );
    }

    /**
     * one row per connection (remote network / service connection):
     * Prisma Access side (region, service IP, egress) and peer side (IKE peer address, BGP peer)
     *
     * @param string $area self::AREA_RN (default) or self::AREA_SC
     */
    public function buildIPMapping( $area = self::AREA_RN )
    {
        $def = self::CONNECTION_AREAS[$area];
        $connections = $this->listData($def['endpoint'], $area);
        $tunnels = self::indexByName( $this->listData('ipsec-tunnels', $area) );
        $gateways = self::indexByName( $this->listData('ike-gateways', $area) );
        $locations = $this->listData('locations', self::AREA_INFRA);
        $egress = $this->listData('egress-ip', self::AREA_INFRA);

        //egress result is per zone (display name of a location)
        $egressByZone = array();
        foreach( $egress as $zoneEntry )
        {
            if( isset($zoneEntry['zone']) )
                $egressByZone[$zoneEntry['zone']] = $zoneEntry;
        }

        $rows = array();
        foreach( $connections as $conn )
        {
            $row = array(
                $def['label'] => self::get($conn, 'name'),
                'region' => self::get($conn, 'region'),
                'ipsec_tunnel' => self::get($conn, 'ipsec_tunnel'),
                'secondary_ipsec_tunnel' => self::get($conn, 'secondary_ipsec_tunnel'),
                'bgp_enabled' => self::get($conn, 'protocol.bgp.enable'),
                'bgp_peer_ip_address' => self::get($conn, 'protocol.bgp.peer_ip_address'),
                'bgp_peer_as' => self::get($conn, 'protocol.bgp.peer_as'),
                'bgp_local_ip_address' => self::get($conn, 'protocol.bgp.local_ip_address'),
            );

            if( $area == self::AREA_RN )
            {
                $row['spn_name'] = self::get($conn, 'spn_name');
                $row['license_type'] = self::get($conn, 'license_type');
                $row['service_ip_address'] = self::get($conn, 'details.service_ip_address');
                $row['fqdn'] = self::get($conn, 'details.fqdn');
                $row['loopback_ip_address'] = self::get($conn, 'details.loopback_ip_address');
                $row['egress_ip_addresses'] = array();
                $row['egress_match'] = 'none';
            }
            else
            {
                $row['onboarding_type'] = self::get($conn, 'onboarding_type');
                $row['backup_SC'] = self::get($conn, 'backup_SC');
                $row['subnets'] = self::get($conn, 'subnets', array());
                $row['nat_pool'] = self::get($conn, 'nat_pool');
                $row['source_nat'] = self::get($conn, 'source_nat');
                $row['qos_profile'] = self::get($conn, 'qos.enable') ? self::get($conn, 'qos.qos_profile') : null;
                $row['no_export_community'] = self::get($conn, 'no_export_community');
                $row['bgp_peer_local_ip_address'] = self::get($conn, 'bgp_peer.local_ip_address');
                $row['bgp_peer_peer_ip_address'] = self::get($conn, 'bgp_peer.peer_ip_address');
                $row['bgp_peer_local_ipv6_address'] = self::get($conn, 'bgp_peer.local_ipv6_address');
                $row['bgp_peer_peer_ipv6_address'] = self::get($conn, 'bgp_peer.peer_ipv6_address');
            }

            //peer side: connection -> ipsec tunnel(s) -> ike gateway(s) -> peer_address
            $peerAddresses = array();
            foreach( array($row['ipsec_tunnel'], $row['secondary_ipsec_tunnel']) as $tunnelName )
            {
                if( $tunnelName === null || !isset($tunnels[$tunnelName]) )
                    continue;
                foreach( self::tunnelGatewayNames($tunnels[$tunnelName]) as $gwName )
                {
                    if( !isset($gateways[$gwName]) )
                        continue;
                    foreach( self::peerAddressList($gateways[$gwName]) as $peerText )
                        $peerAddresses[] = $tunnelName . " / " . $gwName . ": " . $peerText;
                }
            }
            $row[ $area == self::AREA_RN ? 'branch_peer_address' : 'peer_address' ] = $peerAddresses;

            $display = self::locationDisplayForRegion( $locations, $row['region'] );
            $row['location_display'] = $display;

            //RN only: Prisma side egress via region -> location display name -> egress zone
            if( $area == self::AREA_RN && $display !== null && isset($egressByZone[$display]) )
            {
                $row['egress_ip_addresses'] = self::egressAddressesForServiceType( $egressByZone[$display], 'remote_network' );
                $row['egress_match'] = 'location';
            }

            //fixed column order
            $ordered = array();
            foreach( self::mappingColumns($area) as $c )
                $ordered[$c] = array_key_exists($c, $row) ? $row[$c] : null;
            $rows[] = $ordered;
        }

        $mapping = array(
            'tsg_id' => $this->tsg,
            'area' => $area,
            'created_at' => date('c'),
        );
        if( $area == self::AREA_RN )
        {
            $mapping['note'] = 'egress_ip_addresses are per Prisma Access location (zone), mapped via remote-network region -> locations[].display; egress_match=none means no automatic match, check infra/92_egress-ip.json manually';
            $mapping['remote_networks'] = $rows;
            $mapping['egress_zones_without_remote_network'] = array_values( array_diff( array_keys($egressByZone), array_filter(array_column($rows, 'location_display')) ) );
        }
        else
        {
            $mapping['note'] = 'peer_address is the data center / CAN side of the IPsec tunnel(s); a new tenant gets new Prisma Access service connection IPs';
            $mapping['service_connections'] = $rows;
        }

        $this->writeJson( $area . '/ip-mapping.json', $mapping );
        $this->writeMappingCSV( $area, $rows );

        return $mapping;
    }

    /** @deprecated use writeMappingCSV() */
    public function writeIPMappingCSV( $rows )
    {
        $this->writeMappingCSV( self::AREA_RN, $rows );
    }

    public function writeMappingCSV( $area, $rows )
    {
        $fh = fopen( $this->exportDir . "/" . $area . "/ip-mapping.csv", "w" );
        $columns = self::mappingColumns($area);
        fputcsv( $fh, $columns, ',', '"', '' );
        foreach( $rows as $row )
        {
            $line = array();
            foreach( $columns as $c )
            {
                $v = $row[$c];
                if( is_array($v) )
                    $v = implode(" | ", $v);
                elseif( is_bool($v) )
                    $v = $v ? "true" : "false";
                $line[] = $v;
            }
            fputcsv( $fh, $line, ',', '"', '' );
        }
        fclose( $fh );
    }

    public static function mappingSummary( $area, $mapping )
    {
        if( $mapping === null )
            return null;
        $summary = array( 'files' => array($area . '/ip-mapping.json', $area . '/ip-mapping.csv') );
        if( $area == self::AREA_RN )
        {
            $summary['remote_networks'] = count($mapping['remote_networks']);
            $summary['egress_matched'] = count( array_filter($mapping['remote_networks'], function($r){ return $r['egress_match'] !== 'none'; }) );
        }
        elseif( $area == self::AREA_SC )
            $summary['service_connections'] = count($mapping['service_connections']);
        else
        {
            $summary['locations'] = count($mapping['locations']);
            $summary['egress_matched'] = count( array_filter($mapping['locations'], function($r){ return $r['egress_match'] !== 'none'; }) );
        }
        return $summary;
    }

    ////////////////////////////////////////////////////////////////////////////////
    // import hints / manifest

    /**
     * hints for later import - nothing secret is written, only counts / names
     */
    public function collectImportHints()
    {
        $hints = array();

        foreach( self::SECRET_FIELDS as $endpointName => $paths )
        {
            foreach( self::AREAS as $area )
            {
                $key = self::key($area, $endpointName);
                if( isset($this->results[$key]) && $this->results[$key]['meta']['status'] == 'ok' )
                    $hints[] = array( 'type' => 'redacted', 'area' => $area, 'endpoint' => $endpointName, 'objects' => $paths,
                        'message' => 'secret fields are not written to disk; they are tenant specific and must not be imported' );
            }
        }

        $readOnly = array();
        foreach( array('loopback_ips', 'tunnel_monitor_ip_address', 'captive_portal_redirect_ip_address', 'egress_ip_notification_url') as $field )
        {
            if( self::get( $this->singleData('shared-infrastructure-settings', self::AREA_INFRA), $field ) !== null )
                $readOnly[] = $field;
        }
        if( count($readOnly) > 0 )
            $hints[] = array( 'type' => 'derived_read_only', 'area' => self::AREA_INFRA, 'endpoint' => 'shared-infrastructure-settings', 'objects' => $readOnly,
                'message' => 'values derived by Prisma Access from infrastructure_subnet / tenant - compare only, do not import' );

        foreach( $this->connectionAreas() as $area )
        {
            $def = self::CONNECTION_AREAS[$area];
            $folder = $this->folders[$area];

            $pskGateways = array();
            foreach( $this->listData('ike-gateways', $area) as $gw )
            {
                if( self::get($gw, 'authentication.pre_shared_key') !== null )
                    $pskGateways[] = self::get($gw, 'name');
            }
            if( count($pskGateways) > 0 )
                $hints[] = array( 'type' => 'pre_shared_key', 'area' => $area, 'objects' => $pskGateways,
                    'message' => 'IKE gateways use pre-shared keys (encrypted with the master key) - create ' . $area . '/psk-list.csv (argument psk-list) to provide them for import' );

            $bgpSecrets = array();
            foreach( $this->listData($def['endpoint'], $area) as $conn )
            {
                foreach( self::BGP_SECRET_FIELDS[$def['endpoint']] as $path )
                {
                    $v = self::get($conn, $path);
                    if( $v !== null && $v !== "" )
                        $bgpSecrets[] = self::get($conn, 'name') . " [" . $path . "]";
                }
            }
            if( count($bgpSecrets) > 0 )
                $hints[] = array( 'type' => 'bgp_secret', 'area' => $area, 'objects' => $bgpSecrets,
                    'message' => 'BGP authentication secrets (encrypted with the master key) - create ' . $area . '/bgp-secret-list.csv (argument psk-list) to provide them for import' );

            foreach( array('ike-crypto-profiles', 'ipsec-crypto-profiles', 'ike-gateways', 'ipsec-tunnels', 'qos-profiles') as $type )
            {
                $inherited = array();
                foreach( $this->listData($type, $area) as $entry )
                {
                    $snippet = self::get($entry, 'snippet');
                    $entryFolder = self::get($entry, 'folder');
                    if( $snippet !== null || ( $entryFolder !== null && $entryFolder !== $folder ) )
                        $inherited[] = self::get($entry, 'name') . " [" . ( $snippet !== null ? "snippet=" . $snippet : "folder=" . $entryFolder ) . "]";
                }
                $inherited = self::compactInherited( $inherited );
                if( count($inherited) > 0 )
                    $hints[] = array( 'type' => 'inherited_or_predefined', 'area' => $area, 'endpoint' => $type, 'objects' => $inherited,
                        'message' => 'entries not defined in folder "' . $folder . '" itself (predefined / snippet / parent folder) - reference only, do not create on import' );
            }
        }

        if( $this->hasArea(self::AREA_MU) )
        {
            $folder = $this->folders[self::AREA_MU];
            foreach( $this->getAllEndpoints() as $endpoint )
            {
                if( $endpoint['area'] !== self::AREA_MU )
                    continue;
                $inherited = array();
                foreach( $this->listData($endpoint['name'], self::AREA_MU) as $entry )
                {
                    $snippet = self::get($entry, 'snippet');
                    $entryFolder = self::get($entry, 'folder');
                    if( $snippet !== null || ( $entryFolder !== null && $entryFolder !== $folder ) )
                        $inherited[] = self::get($entry, 'name') . " [" . ( $snippet !== null ? "snippet=" . $snippet : "folder=" . $entryFolder ) . "]";
                }
                $inherited = self::compactInherited( $inherited );
                if( count($inherited) > 0 )
                    $hints[] = array( 'type' => 'inherited_or_predefined', 'area' => self::AREA_MU, 'endpoint' => $endpoint['name'], 'objects' => $inherited,
                        'message' => 'entries not defined in folder "' . $folder . '" itself (predefined / snippet / parent folder) - reference only, do not create on import' );
            }

            $certs = array();
            foreach( $this->listData('certificates', self::AREA_MU) as $cert )
            {
                $name = self::get($cert, 'name');
                if( $name !== null && self::get($cert, 'snippet') === null )
                    $certs[] = $name;
            }
            if( count($certs) > 0 )
                $hints[] = array( 'type' => 'certificate_private_key', 'area' => self::AREA_MU, 'endpoint' => 'certificates', 'objects' => $certs,
                    'message' => 'private keys are not exported by the API - certificates (portal/gateway, cookie cert, CA) must be imported manually (PKCS12/PEM with key) on the target tenant before the mobile-agent settings' );

            $secrets = $this->collectSecretFields( self::AREA_MU );
            if( count($secrets) > 0 )
                $hints[] = array( 'type' => 'secret', 'area' => self::AREA_MU,
                    'objects' => array_map( function($s){ return $s['endpoint'] . ": " . $s['object'] . " [" . $s['path'] . "]"; }, $secrets ),
                    'message' => 'passwords / shared secrets (encrypted with the master key, or hashed for local users) - create ' . self::AREA_MU . '/secret-list.csv (argument psk-list) to provide them for import; hashed values need secret_new' );
        }

        if( $this->hasArea(self::AREA_PB) )
        {
            $idpGroups = array();
            foreach( $this->listData('user-groups', self::AREA_PB) as $g )
            {
                $src = strtolower( (string)self::firstOf($g, array('source', 'type', 'origin', 'groupType')) );
                if( $src !== "" && $src !== "local" )
                    $idpGroups[] = self::get($g, 'name', self::get($g, 'id')) . " [" . $src . "]";
            }
            if( count($idpGroups) > 0 )
                $hints[] = array( 'type' => 'idp_synced_groups', 'area' => self::AREA_PB, 'endpoint' => 'user-groups', 'objects' => $idpGroups,
                    'message' => 'user groups synced from an identity provider are not created by import - the IdP integration must exist on the target tenant' );

            $catalog = array();
            foreach( $this->listData('applications', self::AREA_PB) as $app )
            {
                $type = strtolower( (string)self::firstOf($app, array('type', 'applicationType', 'kind')) );
                if( $type === 'catalog' )
                    $catalog[] = self::get($app, 'name', self::get($app, 'id'));
            }
            if( count($catalog) > 0 )
                $hints[] = array( 'type' => 'inherited_or_predefined', 'area' => self::AREA_PB, 'endpoint' => 'applications', 'objects' => $catalog,
                    'message' => 'catalog applications are predefined - reference only, do not create on import' );

            $pending = $this->listData('pending-changes', self::AREA_PB);
            if( count($pending) > 0 )
                $hints[] = array( 'type' => 'unpublished_draft', 'area' => self::AREA_PB, 'endpoint' => 'pending-changes',
                    'objects' => array_map( function($c){ return (string)self::firstOf($c, array('entityType', 'type')) . ": " . (string)self::firstOf($c, array('name', 'entityName', 'id')); }, $pending ),
                    'message' => 'the source tenant has unpublished Prisma Browser changes - the export contains the active configuration' );

            $signIn = self::key(self::AREA_PB, 'policy-sign-in');
            if( isset($this->results[$signIn]) && $this->results[$signIn]['meta']['status'] === 'ok' )
                $hints[] = array( 'type' => 'publish_required', 'area' => self::AREA_PB, 'objects' => array('configuration-management/draft/publish'),
                    'message' => 'Prisma Browser changes are written to a draft - publish after import' );
        }

        if( $this->hasArea(self::AREA_IAM) )
        {
            $sa = array_map( function($a){ return (string)self::firstOf($a, array('name', 'client_id', 'id')); }, $this->listData('service-accounts', self::AREA_IAM) );
            if( count($sa) > 0 )
                $hints[] = array( 'type' => 'service_account_secret', 'area' => self::AREA_IAM, 'endpoint' => 'service-accounts', 'objects' => $sa,
                    'message' => 'service account secrets are only shown at creation - create new service accounts on the target tenant and update all tools (.panconfkeystore, automation)' );
            $policies = $this->listData('access-policies', self::AREA_IAM);
            if( count($policies) > 0 )
                $hints[] = array( 'type' => 'iam_documentation', 'area' => self::AREA_IAM, 'endpoint' => 'access-policies', 'objects' => array( count($policies) . " access policies" ),
                    'message' => 'IAM is exported for documentation / compare only; principals and TSG scopes are tenant specific - see iam/access-policies.csv' );
        }

        if( $this->hasArea(self::AREA_CONFIG) && $this->configStats !== null && count($this->configStats['owners_not_exported']) > 0 )
            $hints[] = array( 'type' => 'owner_not_exported', 'area' => self::AREA_CONFIG,
                'total' => array_sum( $this->configStats['owners_not_exported'] ),
                'objects' => array_map( function($k, $v){ return $k . " (" . $v . ")"; }, array_keys($this->configStats['owners_not_exported']), $this->configStats['owners_not_exported'] ),
                'message' => 'objects inherited from containers that are not exported (predefined / filtered) - counted only, reference them on import' );
        if( $this->hasArea(self::AREA_CONFIG) && $this->configStats !== null && !empty($this->configStats['owners_not_in_hierarchy']) )
        {
            $objects = array();
            $total = 0;
            foreach( $this->configStats['owners_not_in_hierarchy'] as $owner => $byType )
                foreach( $byType as $t => $n )
                {
                    $objects[] = $owner . " " . $t . " (" . $n . ")";
                    $total += $n;
                }
            $hints[] = array( 'type' => 'owner_not_in_hierarchy', 'area' => self::AREA_CONFIG, 'total' => $total, 'objects' => $objects,
                'message' => 'objects owned by a folder / snippet that is not in the folder / snippet list - stored in config/owners-not-in-hierarchy.json' );
        }

        //service connection referencing another service connection as backup: create all first, set backup_SC afterwards
        $backup = array();
        foreach( $this->listData('service-connections', self::AREA_SC) as $sc )
        {
            $b = self::get($sc, 'backup_SC');
            if( $b !== null && $b !== "" )
                $backup[] = self::get($sc, 'name') . " -> " . $b;
        }
        if( count($backup) > 0 )
            $hints[] = array( 'type' => 'intra_dependency', 'area' => self::AREA_SC, 'endpoint' => 'service-connections', 'objects' => $backup,
                'message' => 'backup_SC references another service connection - import all service connections without backup_SC first, then set backup_SC' );

        return $hints;
    }

    /**
     * @param array $mappings [area => mapping from buildIPMapping()]
     * @param array $secretStats [area => ['psk' => stats, 'bgp_secret' => stats]]
     */
    public function writeManifest( $frameworkVersion, $mappings = array(), $secretStats = array() )
    {
        //backward compatibility: writeManifest($v, $rnMapping, $pskStats)
        if( is_array($mappings) && isset($mappings['remote_networks']) )
            $mappings = array( self::AREA_RN => $mappings );
        if( is_array($secretStats) && isset($secretStats['gateways']) )
            $secretStats = array( self::AREA_RN => array( 'psk' => $secretStats ) );
        if( $mappings === null )
            $mappings = array();
        if( $secretStats === null )
            $secretStats = array();

        $endpoints = array();
        foreach( $this->results as $r )
            $endpoints[] = $r['meta'];

        $mappingSummary = array();
        foreach( $mappings as $area => $mapping )
            $mappingSummary[$area] = self::mappingSummary($area, $mapping);

        $this->manifest = array(
            'format_version' => self::FORMAT_VERSION,
            'tool' => 'pan-os-php scm_pa_export.php',
            'areas' => $this->areas,
            'pan_os_php_version' => $frameworkVersion,
            'deployment_state' => $this->deploymentState,
            'tsg_id' => $this->tsg,
            'api_url' => $this->connector->url_api,
            'ui_api_host' => $this->hasArea(self::AREA_EP) ? $this->uiApiHost : null,
            'folders' => $this->folders,
            'created_at' => date('c'),
            'import_order' => $this->buildImportOrder(),
            //seconds per area of the endpoint list (config: only its folders / snippets / devices - the configuration
            //itself: config.seconds, config.by_group)
            'area_timing' => $this->areaTiming,
            'endpoints' => $endpoints,
            'infra' => $this->buildInfraSummary(),
            'mobile_users' => $this->buildMobileUsersSummary(),
            'prisma_browser' => $this->buildPrismaBrowserSummary(),
            'iam' => $this->buildIAMSummary(),
            'dlp' => $this->buildDLPSummary(),
            'cie' => $this->buildCIESummary(),
            'tenant' => $this->buildTenantSummary(),
            'config' => $this->buildConfigSummary(),
            'ip_mapping' => count($mappingSummary) > 0 ? $mappingSummary : null,
            'secret_lists' => count($secretStats) > 0 ? $secretStats : null,
            'import_hints' => $this->collectImportHints(),
            //queries sent that failed; containers left out after a type was given up (status error as well: no data): not_queried
            'errors' => count( array_filter($endpoints, function($e){ return isset($e['status']) && $e['status'] == 'error' && empty($e['not_queried']); }) ),
            'not_queried' => count( array_filter($endpoints, function($e){ return !empty($e['not_queried']); }) ),
            'unavailable' => self::unavailableList( $endpoints ),
        );
        $this->manifest['migration_checklist'] = $this->buildMigrationChecklist( $this->manifest );

        $this->writeJson( 'manifest.json', $this->manifest );
        $this->writeMigrationChecklistMarkdown( $this->manifest['migration_checklist'] );

        return $this->manifest;
    }

    ////////////////////////////////////////////////////////////////////////////////
    // secret lists (PSK, BGP secret)

    const PSK_DECRYPT_FAILED = 'DECRYPT_FAILED';
    const PSK_LIST_COLUMNS = array( 'ike_gateway', 'ipsec_tunnel', 'remote_network', 'branch_peer_address', 'psk_current', 'psk_new', 'psk_sha1' );
    const PSK_LIST_COLUMNS_SC = array( 'ike_gateway', 'ipsec_tunnel', 'service_connection', 'peer_address', 'psk_current', 'psk_new', 'psk_sha1' );
    const BGP_SECRET_LIST_COLUMNS = array( 'object', 'field', 'bgp_peer_ip_address', 'secret_current', 'secret_new', 'secret_sha1' );

    /**
     * PAN-OS encrypted value, version 1: "-" + base64(0x01) + base64(sha1(cleartext)) + base64(aes-256-cbc(cleartext))
     * The SHA1 part identifies the cleartext independent of the master key: two tenants with different master keys
     * produce different values for the same secret, but the same SHA1.
     */
    const ENCRYPTED_V1_PATTERN = IKEPSKList::ENCRYPTED_V1_PATTERN;

    /**
     * base64 SHA1 of the cleartext of a PAN-OS encrypted value, or null
     */
    public static function encryptedSha1( $value )
    {
        return IKEPSKList::encryptedSha1( $value );
    }

    /**
     * base64 SHA1 of a cleartext (same format as encryptedSha1())
     */
    public static function cleartextSha1( $cleartext )
    {
        return IKEPSKList::cleartextSha1( $cleartext );
    }

    /**
     * opens a file with mode 0600 for cleartext secrets
     */
    private function openSecretFile( $file )
    {
        $oldUmask = umask(0077);
        $fh = fopen( $file, "w" );
        umask($oldUmask);
        if( $fh === false )
            derr( "not possible to write " . $file, null, FALSE );
        chmod( $file, 0600 );
        return $fh;
    }

    /**
     * @return string cleartext or self::PSK_DECRYPT_FAILED
     */
    private static function decryptValue( PanosCrypto $crypto, $encrypted, $masterKey, &$stats )
    {
        try
        {
            //PanosCrypto::decrypt() returns "" instead of throwing on wrong master key / invalid format
            $cleartext = $crypto->decrypt( (string)$encrypted, $masterKey );
            if( $cleartext === "" )
                throw new Exception("decrypt failed");
            $stats['decrypted']++;
            return $cleartext;
        }
        catch( Exception $e )
        {
            $stats['decrypt_failed']++;
            return self::PSK_DECRYPT_FAILED;
        }
    }

    /**
     * writes <area>/psk-list.csv (one row per IKE gateway) with the decrypted current PSK and an empty psk_new column
     * file permissions 0600 - contains cleartext secrets, never referenced by name in manifest / ip-mapping
     *
     * @param string|null $masterKey null = PAN-OS default master key
     * @param string $area self::AREA_RN (default) or self::AREA_SC
     * @return array statistics ['gateways' => int, 'decrypted' => int, 'decrypt_failed' => int, 'without_psk' => int]
     */
    public function writePSKList( $masterKey = null, $area = self::AREA_RN )
    {
        $def = self::CONNECTION_AREAS[$area];
        $crypto = new PanosCrypto();

        //reverse references: gateway -> tunnels, tunnel -> connections
        $gatewayTunnels = array();
        foreach( $this->listData('ipsec-tunnels', $area) as $tunnel )
        {
            foreach( self::tunnelGatewayNames($tunnel) as $gwName )
                $gatewayTunnels[$gwName][] = self::get($tunnel, 'name');
        }
        $tunnelConnections = array();
        foreach( $this->listData($def['endpoint'], $area) as $conn )
        {
            foreach( array('ipsec_tunnel', 'secondary_ipsec_tunnel') as $field )
            {
                $tunnelName = self::get($conn, $field);
                if( $tunnelName !== null )
                    $tunnelConnections[$tunnelName][] = self::get($conn, 'name');
            }
        }

        $stats = array( 'gateways' => 0, 'decrypted' => 0, 'decrypt_failed' => 0, 'without_psk' => 0, 'sha1_available' => 0 );

        $fh = $this->openSecretFile( $this->exportDir . "/" . $area . "/psk-list.csv" );
        fputcsv( $fh, $area == self::AREA_RN ? self::PSK_LIST_COLUMNS : self::PSK_LIST_COLUMNS_SC, ',', '"', '' );

        foreach( $this->listData('ike-gateways', $area) as $gw )
        {
            $encrypted = self::get($gw, 'authentication.pre_shared_key.key');
            if( $encrypted === null )
            {
                $stats['without_psk']++;
                continue;
            }
            $stats['gateways']++;

            $cleartext = self::decryptValue( $crypto, $encrypted, $masterKey, $stats );

            $gwName = self::get($gw, 'name');
            $tunnels = isset($gatewayTunnels[$gwName]) ? $gatewayTunnels[$gwName] : array();
            $conns = array();
            foreach( $tunnels as $tunnelName )
            {
                if( isset($tunnelConnections[$tunnelName]) )
                    $conns = array_merge( $conns, $tunnelConnections[$tunnelName] );
            }

            $sha1 = self::encryptedSha1( $encrypted );
            if( $sha1 !== null )
                $stats['sha1_available']++;
            fputcsv( $fh, array( $gwName, implode(" | ", $tunnels), implode(" | ", array_unique($conns)), implode(" | ", self::peerAddressList($gw)), $cleartext, "", (string)$sha1 ), ',', '"', '' );
        }
        fclose( $fh );

        return $stats;
    }

    /**
     * writes <area>/bgp-secret-list.csv (one row per connection and BGP secret field), mode 0600
     *
     * @return array statistics ['secrets' => int, 'decrypted' => int, 'decrypt_failed' => int]
     */
    public function writeBGPSecretList( $masterKey = null, $area = self::AREA_RN )
    {
        $def = self::CONNECTION_AREAS[$area];
        $crypto = new PanosCrypto();
        $stats = array( 'secrets' => 0, 'decrypted' => 0, 'decrypt_failed' => 0 );

        $fh = $this->openSecretFile( $this->exportDir . "/" . $area . "/bgp-secret-list.csv" );
        fputcsv( $fh, self::BGP_SECRET_LIST_COLUMNS, ',', '"', '' );

        foreach( $this->listData($def['endpoint'], $area) as $conn )
        {
            foreach( self::BGP_SECRET_FIELDS[$def['endpoint']] as $path )
            {
                $encrypted = self::get($conn, $path);
                if( $encrypted === null || $encrypted === "" )
                    continue;
                $stats['secrets']++;

                $peerPath = ( strpos($path, 'bgp_peer.') === 0 ) ? 'bgp_peer.peer_ip_address' : 'protocol.bgp.peer_ip_address';
                fputcsv( $fh, array( self::get($conn, 'name'), $path, self::get($conn, $peerPath),
                    self::decryptValue( $crypto, $encrypted, $masterKey, $stats ), "", (string)self::encryptedSha1($encrypted) ), ',', '"', '' );
            }
        }
        fclose( $fh );

        return $stats;
    }

    /**
     * reads a psk-list.csv for import: psk_new if filled, otherwise psk_current
     *
     * @return array ['psk' => [gateway => cleartext], 'source' => [gateway => 'new'|'current'], 'errors' => [gateway => message]]
     */
    public static function loadPSKList( $file )
    {
        $list = self::loadSecretCSV( $file, array('ike_gateway'), 'psk_current', 'psk_new', 'psk_sha1' );
        return array( 'psk' => $list['secret'], 'source' => $list['source'], 'errors' => $list['errors'], 'verified' => $list['verified'] );
    }

    /**
     * reads a bgp-secret-list.csv for import: secret_new if filled, otherwise secret_current
     *
     * @return array ['secret' => ["<object>|<field>" => cleartext], 'source' => [...], 'errors' => [...]]
     */
    public static function loadBGPSecretList( $file )
    {
        return self::loadSecretCSV( $file, array('object', 'field'), 'secret_current', 'secret_new', 'secret_sha1' );
    }

    /**
     * generic loader: key columns joined with '|', value = new column if filled, else current column
     * 'verified' [key => true|false|null]: the used value has the SHA1 of the exported (encrypted) value -
     * true = same secret as in the source tenant, false = a different secret, null = no SHA1 in the list
     */
    public static function loadSecretCSV( $file, $keyColumns, $currentColumn, $newColumn, $sha1Column = null )
    {
        if( !is_readable($file) )
            derr( "secret list not readable: " . $file, null, FALSE );

        $fh = fopen( $file, "r" );
        $header = fgetcsv( $fh, 0, ',', '"', '' );
        if( $header === false )
            derr( "secret list is empty: " . $file, null, FALSE );
        $header = array_map( 'trim', $header );
        foreach( array_merge($keyColumns, array($currentColumn, $newColumn)) as $required )
        {
            if( !in_array($required, $header, TRUE) )
                derr( "secret list " . $file . " has no column '" . $required . "'", null, FALSE );
        }

        $result = array( 'secret' => array(), 'source' => array(), 'errors' => array(), 'verified' => array() );
        $hasSha1 = $sha1Column !== null && in_array($sha1Column, $header, TRUE);
        $lineNo = 1;
        while( ($line = fgetcsv( $fh, 0, ',', '"', '' )) !== false )
        {
            $lineNo++;
            if( count($line) == 1 && trim((string)$line[0]) === "" )
                continue;
            $row = array();
            foreach( $header as $i => $col )
                $row[$col] = isset($line[$i]) ? $line[$i] : "";

            $keyParts = array();
            foreach( $keyColumns as $c )
                $keyParts[] = trim( $row[$c] );
            $key = implode( "|", $keyParts );
            if( in_array("", $keyParts, TRUE) )
            {
                $result['errors']["line " . $lineNo] = "empty " . implode("/", $keyColumns);
                continue;
            }
            if( isset($result['secret'][$key]) || isset($result['errors'][$key]) )
            {
                $result['errors'][$key] = "duplicate entry (line " . $lineNo . ")";
                unset( $result['secret'][$key], $result['source'][$key] );
                continue;
            }

            //values are used as written - no trim, whitespace may be part of the key
            if( $row[$newColumn] !== "" )
            {
                $result['secret'][$key] = $row[$newColumn];
                $result['source'][$key] = 'new';
                $result['verified'][$key] = ( $hasSha1 && trim($row[$sha1Column]) !== "" )
                    ? self::cleartextSha1($row[$newColumn]) === trim($row[$sha1Column]) : null;
            }
            elseif( $row[$currentColumn] !== "" && $row[$currentColumn] !== self::PSK_DECRYPT_FAILED && $row[$currentColumn] !== self::SECRET_HASHED )
            {
                $result['secret'][$key] = $row[$currentColumn];
                $result['source'][$key] = 'current';
                $result['verified'][$key] = ( $hasSha1 && trim($row[$sha1Column]) !== "" )
                    ? self::cleartextSha1($row[$currentColumn]) === trim($row[$sha1Column]) : null;
            }
            else
                $result['errors'][$key] = $newColumn . " empty and " . $currentColumn . " not available (" . ( $row[$currentColumn] === "" ? "empty" : $row[$currentColumn] ) . ")";
        }
        fclose( $fh );

        return $result;
    }

    ////////////////////////////////////////////////////////////////////////////////
    // mobile users

    const MU_MAPPING_COLUMNS = array( 'deployment_region', 'location', 'location_display',
        'gp_gateway_active', 'gp_gateway_pre_allocated', 'gp_portal_active', 'gp_portal_pre_allocated', 'egress_match' );

    /**
     * MU locations (mobile-agent-infrastructure-settings deployment.region[].locations[], fallback mobile-agent-locations)
     * with their GlobalProtect gateway / portal egress IPs (active / pre-allocated)
     */
    public function buildMobileUsersMapping()
    {
        $infraSettings = $this->singleData('mobile-agent-infrastructure-settings', self::AREA_MU);
        $locations = $this->listData('locations', self::AREA_INFRA);
        $egressByZone = array();
        foreach( $this->listData('egress-ip', self::AREA_INFRA) as $zoneEntry )
        {
            if( isset($zoneEntry['zone']) )
                $egressByZone[$zoneEntry['zone']] = $zoneEntry;
        }

        //region => [location, ...]
        $regions = array();
        $deployment = self::get($infraSettings, 'deployment.region');
        if( is_array($deployment) )
        {
            foreach( $deployment as $region )
                $regions[ (string)self::get($region, 'name') ] = (array)self::get($region, 'locations', array());
        }
        if( count($regions) == 0 )
        {
            //fallback: mobile-agent/locations (structure to be verified against a live tenant)
            foreach( $this->listData('mobile-agent-locations', self::AREA_MU) as $entry )
            {
                $locList = self::get($entry, 'locations');
                if( is_array($locList) )
                    $regions[ (string)self::get($entry, 'name', self::get($entry, 'region', '')) ] = $locList;
            }
        }

        $rows = array();
        foreach( $regions as $regionName => $locList )
        {
            foreach( $locList as $location )
            {
                $location = is_array($location) ? self::get($location, 'name', json_encode($location)) : (string)$location;
                $display = self::locationDisplayForRegion( $locations, $location );
                $row = array(
                    'deployment_region' => $regionName,
                    'location' => $location,
                    'location_display' => $display,
                    'gp_gateway_active' => array(), 'gp_gateway_pre_allocated' => array(),
                    'gp_portal_active' => array(), 'gp_portal_pre_allocated' => array(),
                    'egress_match' => 'none',
                );
                if( $display !== null && isset($egressByZone[$display]) )
                {
                    foreach( array('gp_gateway', 'gp_portal') as $serviceType )
                    {
                        foreach( self::egressDetails( $egressByZone[$display], $serviceType ) as $detail )
                        {
                            $pre = in_array( self::get($detail, 'addressType'), array('pre_allocated', 'pre-allocated'), TRUE );
                            $row[ $serviceType . ( $pre ? '_pre_allocated' : '_active' ) ][] = $detail['address'];
                        }
                    }
                    $row['egress_match'] = 'location';
                }
                $rows[] = $row;
            }
        }

        $mapping = array(
            'tsg_id' => $this->tsg,
            'area' => self::AREA_MU,
            'created_at' => date('c'),
            'portal_hostname' => self::get($infraSettings, 'name'),
            'note' => 'egress IPs per MU location via location value -> infra/90_locations.json display -> egress zone (serviceType gp_gateway / gp_portal); a new tenant gets new IPs - allow lists of SaaS / partners must be updated',
            'locations' => $rows,
        );

        $this->writeJson( self::AREA_MU . '/ip-mapping.json', $mapping );

        $fh = fopen( $this->exportDir . "/" . self::AREA_MU . "/ip-mapping.csv", "w" );
        fputcsv( $fh, self::MU_MAPPING_COLUMNS, ',', '"', '' );
        foreach( $rows as $row )
        {
            $line = array();
            foreach( self::MU_MAPPING_COLUMNS as $c )
                $line[] = is_array($row[$c]) ? implode(" | ", $row[$c]) : $row[$c];
            fputcsv( $fh, $line, ',', '"', '' );
        }
        fclose( $fh );

        return $mapping;
    }

    /**
     * address_details of one zone for one serviceType; fallback to 'addresses' only if no details exist
     */
    public static function egressDetails( $zoneEntry, $serviceType )
    {
        $list = array();
        if( isset($zoneEntry['address_details']) && is_array($zoneEntry['address_details']) )
        {
            foreach( $zoneEntry['address_details'] as $detail )
            {
                if( self::get($detail, 'serviceType') === $serviceType && self::get($detail, 'address') !== null )
                    $list[] = $detail;
            }
        }
        return $list;
    }

    /**
     * short, comparable MU summary (written to manifest.json)
     */
    public function buildMobileUsersSummary()
    {
        if( !$this->hasArea(self::AREA_MU) )
            return null;

        $infraSettings = $this->singleData('mobile-agent-infrastructure-settings', self::AREA_MU);

        $ipPools = array();
        foreach( (array)self::get($infraSettings, 'ip_pools', array()) as $pool )
            $ipPools[ (string)self::get($pool, 'name') ] = self::get($pool, 'ip_pool');

        $regions = array();
        foreach( (array)self::get($infraSettings, 'deployment.region', array()) as $region )
            $regions[ (string)self::get($region, 'name') ] = count( (array)self::get($region, 'locations', array()) );

        $authProfiles = array();
        foreach( $this->listData('mobile-agent-authentication-settings', self::AREA_MU) as $auth )
            $authProfiles[] = self::get($auth, 'authentication_profile');

        $names = function( $endpoint ){
            return array_values( array_filter( array_map( function($e){ return self::get($e, 'name'); }, $this->listData($endpoint, self::AREA_MU) ) ) );
        };

        return array(
            'portal_hostname' => self::get($infraSettings, 'name'),
            'ip_pools' => $ipPools,
            'deployment_regions' => $regions,
            'dns_servers' => count( (array)self::get($infraSettings, 'dns_servers', array()) ),
            'agent_profiles' => $names('mobile-agent-agent-profiles'),
            'tunnel_profiles' => $names('mobile-agent-tunnel-profiles'),
            'authentication_profiles_used' => array_values( array_unique( array_filter($authProfiles) ) ),
            'authentication_profiles' => $names('authentication-profiles'),
            'certificates' => $names('certificates'),
            'local_users' => count( $this->listData('local-users', self::AREA_MU) ),
        );
    }

    ////////////////////////////////////////////////////////////////////////////////
    // generic secret list (mobile-users: server profile passwords / secrets, local user passwords, GP app passwords)

    const SECRET_HASHED = 'HASHED';
    const SECRET_LIST_COLUMNS = array( 'endpoint', 'object', 'path', 'secret_current', 'secret_new', 'secret_sha1' );
    /** field names treated as secret (last path element) */
    const SECRET_KEY_PATTERN = '/(^|_)(secret|password|passwd|passphrase|key)$/i';
    /** field names matching SECRET_KEY_PATTERN which are not secret */
    const SECRET_KEY_EXCLUDE = '/^(public_key|key_type|key_size|key_usage|api_key_header)$/i';
    /** name/value lists (e.g. gp_app_config.config[]) - entry name treated as secret */
    const SECRET_NAME_PATTERN = '/(password|passcode|override-key|secret)/i';

    /**
     * all secret fields of an area: [['endpoint', 'object', 'path', 'value'], ...]
     */
    public function collectSecretFields( $area )
    {
        $found = array();
        foreach( $this->getAllEndpoints() as $endpoint )
        {
            if( $endpoint['area'] !== $area )
                continue;
            $list = $this->listData($endpoint['name'], $area);
            if( count($list) == 0 && ($single = $this->singleData($endpoint['name'], $area)) !== null )
                $list = array( $single );
            foreach( $list as $entry )
            {
                $object = (string)self::get($entry, 'name', '');
                self::scanSecrets( $entry, "", function( $path, $value ) use( &$found, $endpoint, $object ) {
                    $found[] = array( 'endpoint' => $endpoint['name'], 'object' => $object, 'path' => $path, 'value' => $value );
                } );
            }
        }
        return $found;
    }

    private static function scanSecrets( $data, $prefix, $callback )
    {
        if( !is_array($data) )
            return;

        //name/value pair
        if( isset($data['name']) && is_string($data['name']) && array_key_exists('value', $data)
            && preg_match(self::SECRET_NAME_PATTERN, $data['name']) )
        {
            $value = is_array($data['value']) ? ( count($data['value']) == 1 ? reset($data['value']) : json_encode($data['value']) ) : $data['value'];
            if( $value !== null && $value !== "" )
                $callback( ltrim($prefix . ".value", "."), (string)$value );
            return;
        }

        foreach( $data as $k => $v )
        {
            $path = $prefix === "" ? (string)$k : $prefix . "." . $k;
            if( is_array($v) )
                self::scanSecrets( $v, $path, $callback );
            elseif( is_string($k) && preg_match(self::SECRET_KEY_PATTERN, $k) && !preg_match(self::SECRET_KEY_EXCLUDE, $k)
                && $v !== null && $v !== "" && !is_bool($v) )
                $callback( $path, (string)$v );
        }
    }

    /**
     * writes <area>/secret-list.csv (mode 0600): encrypted values ("-...") are decrypted, hashes ("$...") marked HASHED
     *
     * @return array ['secrets' => int, 'decrypted' => int, 'decrypt_failed' => int, 'hashed' => int, 'cleartext' => int]
     */
    public function writeSecretList( $area, $masterKey = null )
    {
        $crypto = new PanosCrypto();
        $stats = array( 'secrets' => 0, 'decrypted' => 0, 'decrypt_failed' => 0, 'hashed' => 0, 'cleartext' => 0 );

        $fh = $this->openSecretFile( $this->exportDir . "/" . $area . "/secret-list.csv" );
        fputcsv( $fh, self::SECRET_LIST_COLUMNS, ',', '"', '' );

        foreach( $this->collectSecretFields($area) as $secret )
        {
            $stats['secrets']++;
            $value = $secret['value'];
            if( strpos($value, '-') === 0 )
                $current = self::decryptValue( $crypto, $value, $masterKey, $stats );
            elseif( strpos($value, '$') === 0 )
            {
                $current = self::SECRET_HASHED;
                $stats['hashed']++;
            }
            else
            {
                $current = $value;
                $stats['cleartext']++;
            }
            fputcsv( $fh, array( $secret['endpoint'], $secret['object'], $secret['path'], $current, "", (string)self::encryptedSha1($value) ), ',', '"', '' );
        }
        fclose( $fh );

        return $stats;
    }

    /**
     * reads a secret-list.csv for import: secret_new if filled, otherwise secret_current (not HASHED / DECRYPT_FAILED)
     *
     * @return array ['secret' => ["<endpoint>|<object>|<path>" => cleartext], 'source' => [...], 'errors' => [...]]
     */
    public static function loadSecretList( $file )
    {
        return self::loadSecretCSV( $file, array('endpoint', 'object', 'path'), 'secret_current', 'secret_new', 'secret_sha1' );
    }

    ////////////////////////////////////////////////////////////////////////////////
    // endpoint metadata for compare / sync

    /**
     * defaults for every endpoint; overridden per "area/endpoint" in ENDPOINT_META
     *  key       fields forming the identity of an entry inside one container (never the tenant specific id)
     *  singleton the endpoint returns one object (compared as a whole, key "_")
     *  ignore    dotted paths removed before compare (derived / read-only / tenant specific)
     *  secret    dotted paths of secrets - compared, but values masked in every output
     *  ordered   true: the order of the entries matters (rule bases); "list.path" entries inside an object
     *  refs      references to other endpoints: dotted path ("[]" = every list element) => "area/endpoint"
     *  write     collection (POST / PUT {id} / DELETE {id}) | singleton (PUT) | none (read-only / documentation)
     *  compare   false: not compared (pure context / runtime data)
     *  keep_owner true: the folder field is data, not the owner (devices: folder assignment) - compared as assigned_folder
     */
    const ENDPOINT_META_DEFAULT = array( 'key' => array('name'), 'singleton' => false, 'ignore' => array(), 'secret' => array(),
        'ordered' => false, 'refs' => array(), 'write' => 'collection', 'compare' => true, 'keep_owner' => false );

    /** fields removed everywhere before compare */
    const COMPARE_IGNORE_ALWAYS = array( 'id', 'folder', 'snippet', 'device',
        //override information depends on the queried folder (view), not on the object
        'overridden', 'override_id', 'override_loc', 'override_type' );

    /** Enterprise DLP: not compared - the fields of the tenant / the moment ( the ids of references are compared by name: dlpResolveIds ) */
    const DLP_COMPARE_IGNORE = array( 'tenant', 'tenant_id', 'tenantId', 'dss_tenant_id', 'dssTenantId', 'created_at', 'createdAt', 'created_by', 'createdBy',
        'updated_at', 'updatedAt', 'updated_by', 'updatedBy', 'audit_metadata', 's3Path', 'checksumFilePath' );

    /** the custom DLP objects: "version" counts the edits of the object in its tenant ( set by the API, a create starts at 1 ) */
    const DLP_CUSTOM_IGNORE = self::DLP_COMPARE_IGNORE + array( 100 => 'version' );

    /** Cloud Identity Engine: not compared - ids and counters / time stamps of the directory sync */
    const CIE_COMPARE_IGNORE = array( 'objectGUID', 'defID', '_definition.defID', '_definition.domain', 'id', 'Unique Identifier', 'lastSync', 'last_sync', 'lastSyncTime', 'syncTime', 'updatedAt', 'createdAt', 'timestamp' );

    const ENDPOINT_META = array(
        'infra/shared-infrastructure-settings' => array( 'singleton' => true, 'write' => 'singleton',
            'ignore' => array( 'loopback_ips', 'tunnel_monitor_ip_address', 'captive_portal_redirect_ip_address', 'egress_ip_notification_url', 'api_key' ) ),
        'infra/bgp-routing' => array( 'singleton' => true, 'write' => 'singleton' ),
        'infra/locations' => array( 'key' => array('value'), 'write' => 'none' ),
        'infra/egress-ip' => array( 'key' => array('zone'), 'write' => 'none', 'compare' => false ),

        'remote-networks/ike-gateways' => array( 'secret' => array( 'authentication.pre_shared_key.key' ),
            'refs' => array( 'protocol.ikev1.ike_crypto_profile' => 'remote-networks/ike-crypto-profiles', 'protocol.ikev2.ike_crypto_profile' => 'remote-networks/ike-crypto-profiles' ) ),
        'remote-networks/ipsec-tunnels' => array(
            'refs' => array( 'auto_key.ike_gateway[].name' => 'remote-networks/ike-gateways', 'auto_key.ipsec_crypto_profile' => 'remote-networks/ipsec-crypto-profiles' ) ),
        'remote-networks/bandwidth-allocations' => array( 'refs' => array( 'qos.profile' => 'remote-networks/qos-profiles' ) ),
        'remote-networks/remote-networks' => array( 'ignore' => array( 'details' ), 'secret' => array( 'protocol.bgp.secret' ),
            'refs' => array( 'ipsec_tunnel' => 'remote-networks/ipsec-tunnels', 'secondary_ipsec_tunnel' => 'remote-networks/ipsec-tunnels', 'region' => 'remote-networks/bandwidth-allocations' ) ),

        'service-connections/ike-gateways' => array( 'secret' => array( 'authentication.pre_shared_key.key' ),
            'refs' => array( 'protocol.ikev1.ike_crypto_profile' => 'service-connections/ike-crypto-profiles', 'protocol.ikev2.ike_crypto_profile' => 'service-connections/ike-crypto-profiles' ) ),
        'service-connections/ipsec-tunnels' => array(
            'refs' => array( 'auto_key.ike_gateway[].name' => 'service-connections/ike-gateways', 'auto_key.ipsec_crypto_profile' => 'service-connections/ipsec-crypto-profiles' ) ),
        'service-connections/service-connections' => array( 'secret' => array( 'protocol.bgp.secret', 'bgp_peer.secret' ),
            'refs' => array( 'ipsec_tunnel' => 'service-connections/ipsec-tunnels', 'secondary_ipsec_tunnel' => 'service-connections/ipsec-tunnels',
                'qos.qos_profile' => 'service-connections/qos-profiles', 'backup_SC' => 'service-connections/service-connections' ) ),
        'service-connections/service-connection-groups' => array( 'refs' => array( 'target[]' => 'service-connections/service-connections' ) ),
        'service-connections/traffic-steering-rules' => array( 'ordered' => true ),

        'mobile-users/certificates' => array( 'ignore' => array( 'private_key' ) ),
        'mobile-users/ldap-server-profiles' => array( 'secret' => array( 'bind_password' ) ),
        'mobile-users/local-users' => array( 'secret' => array( 'password' ) ),
        'mobile-users/certificate-profiles' => array( 'refs' => array( 'ca_certificates[].name' => 'mobile-users/certificates' ) ),
        'mobile-users/tls-service-profiles' => array( 'refs' => array( 'certificate' => 'mobile-users/certificates' ) ),
        'mobile-users/authentication-profiles' => array( 'refs' => array(
            'method.saml_idp.server_profile' => 'mobile-users/saml-server-profiles', 'method.ldap.server_profile' => 'mobile-users/ldap-server-profiles',
            'method.radius.server_profile' => 'mobile-users/radius-server-profiles', 'method.tacplus.server_profile' => 'mobile-users/tacacs-server-profiles',
            'method.kerberos.server_profile' => 'mobile-users/kerberos-server-profiles', 'certificate_profile' => 'mobile-users/certificate-profiles' ) ),
        'mobile-users/authentication-sequences' => array( 'refs' => array( 'authentication_profiles[]' => 'mobile-users/authentication-profiles' ) ),
        'mobile-users/mobile-agent-infrastructure-settings' => array( 'singleton' => true, 'write' => 'singleton' ),
        'mobile-users/mobile-agent-authentication-settings' => array( 'ordered' => true, 'refs' => array( 'authentication_profile' => 'mobile-users/authentication-profiles' ) ),
        'mobile-users/mobile-agent-agent-profiles' => array( 'ordered' => true,
            'refs' => array( 'authentication_override.cookie_encrypt_decrypt_cert' => 'mobile-users/certificates' ) ),
        'mobile-users/mobile-agent-tunnel-profiles' => array( 'ordered' => true ),
        'mobile-users/mobile-agent-global-settings' => array( 'singleton' => true, 'write' => 'singleton' ),
        'mobile-users/mobile-agent-agent-versions' => array( 'singleton' => true, 'write' => 'none' ),
        'mobile-users/mobile-agent-enable' => array( 'singleton' => true, 'write' => 'singleton' ),
        //internal UI API (PAN-OS style entries)
        'mobile-users/gp-portals' => array( 'key' => array( '@name' ), 'ignore' => array( '@uuid' ), 'write' => 'none' ),
        'mobile-users/gp-clientless-apps' => array( 'key' => array( '@name' ), 'ignore' => array( '@uuid' ), 'write' => 'none' ),
        'mobile-users/gp-clientless-app-groups' => array( 'key' => array( '@name' ), 'ignore' => array( '@uuid' ), 'write' => 'none' ),
        'mobile-users/gp-trusted-zones' => array( 'singleton' => true, 'write' => 'none' ),
        'mobile-users/pa-agent-app-settings' => array( 'key' => array( '@name' ), 'ignore' => array( '@uuid' ), 'write' => 'none' ),
        'mobile-users/pa-agent-client-auth' => array( 'ordered' => true, 'write' => 'none' ),
        'mobile-users/pa-agent-global-settings' => array( 'singleton' => true, 'ignore' => array( 'id' ), 'write' => 'none' ),
        'mobile-users/pa-agent-token-lifetime' => array( 'singleton' => true, 'write' => 'none' ),
        'mobile-users/pa-agent-staged-rollout' => array( 'singleton' => true, 'write' => 'none' ),
        'mobile-users/pa-agent-tenant-settings' => array( 'singleton' => true, 'write' => 'none', 'compare' => false ),
        'mobile-users/pa-agent-project-based-access' => array( 'singleton' => true, 'write' => 'none' ),

        'prisma-browser/policy-sign-in' => array( 'singleton' => true, 'write' => 'singleton', 'ordered' => array( 'rules', 'sections' ) ),
        'prisma-browser/policy-access-and-data' => array( 'singleton' => true, 'write' => 'singleton', 'ordered' => array( 'rules', 'sections' ) ),
        'prisma-browser/policy-security' => array( 'singleton' => true, 'write' => 'singleton', 'ordered' => array( 'rules', 'sections' ) ),
        'prisma-browser/policy-customization' => array( 'singleton' => true, 'write' => 'singleton', 'ordered' => array( 'rules', 'sections' ) ),
        'prisma-browser/application-groups' => array( 'refs' => array( 'applications[]' => 'prisma-browser/applications' ) ),
        'prisma-browser/pending-changes' => array( 'write' => 'none', 'compare' => false ),

        'iam/roles' => array( 'write' => 'none' ),
        'iam/custom-roles' => array( 'write' => 'none' ),
        'iam/permission-sets' => array( 'write' => 'none' ),
        'iam/service-accounts' => array( 'write' => 'none', 'ignore' => array( 'client_id', 'created_at', 'updated_at' ) ),
        'iam/access-policies' => array( 'key' => array( 'principal', 'role', 'resource' ), 'write' => 'none' ),
        //Explicit Proxy (internal UI API): PAN-OS style entries with @name / @uuid; no sync
        'explicit-proxy/ep-settings' => array( 'key' => array( '@name' ), 'ignore' => array( '@uuid' ), 'write' => 'none' ),
        'explicit-proxy/ep-auth-settings' => array( 'singleton' => true, 'write' => 'none' ),
        'explicit-proxy/ep-auth-ip-access' => array( 'singleton' => true, 'write' => 'none' ),
        'explicit-proxy/ep-block-settings' => array( 'singleton' => true, 'write' => 'none' ),
        'explicit-proxy/ep-users' => array( 'singleton' => true, 'write' => 'none' ),
        'explicit-proxy/proxy-server-profiles' => array( 'write' => 'none' ),
        'explicit-proxy/upstream-proxy-rules' => array( 'ordered' => true, 'write' => 'none' ),
        'explicit-proxy/forwarding-destinations' => array( 'write' => 'none' ),
        'explicit-proxy/forwarding-proxies' => array( 'write' => 'none' ),
        'explicit-proxy/forwarding-user-locations' => array( 'write' => 'none' ),
        'explicit-proxy/forwarding-source-applications' => array( 'write' => 'none' ),
        'explicit-proxy/forwarding-profiles' => array( 'write' => 'none' ),
        'explicit-proxy/mu-plugin-settings' => array( 'key' => array( '@name' ), 'ignore' => array( '@uuid' ), 'write' => 'none', 'compare' => false ),
        'iam/permissions' => array( 'write' => 'none', 'compare' => false ),
        //Cloud Identity Engine: never written. '_domain' / '_name' are added by the export ( the entries of a domain by name )
        'cie/domains' => array( 'key' => array( 'domain' ), 'write' => 'none', 'ignore' => self::CIE_COMPARE_IGNORE ),
        'cie/groups' => array( 'key' => array( '_domain', '_name' ), 'write' => 'none', 'ignore' => self::CIE_COMPARE_IGNORE ),
        'cie/group-counts' => array( 'key' => array( '_domain' ), 'write' => 'none' ),
        'cie/dug-categories' => array( 'key' => array( '_domain' ), 'write' => 'none', 'ignore' => self::CIE_COMPARE_IGNORE ),
        'cie/auth-profiles' => array( 'key' => array( '_name' ), 'write' => 'none' ),
        'cie/auth-types' => array( 'key' => array( '_name' ), 'write' => 'none' ),
        'cie/dug-groups' => array( 'key' => array( '_domain', '_name' ), 'write' => 'none', 'ignore' => self::CIE_COMPARE_IGNORE ),
        //the product instances of the TSG: compared by product - the ids, names and dates of the tenant are not
        'tenant/scm-version' => array( 'singleton' => true, 'write' => 'none' ),
        // the content version changes every day: stored, not compared
        'tenant/prisma-access-version' => array( 'singleton' => true, 'write' => 'none', 'ignore' => array( 'running_content_version' ) ),
        'tenant/instances' => array( 'key' => array( 'app_id' ), 'write' => 'none', 'ignore' => array( 'tenant_id', 'csp_tenant_id', 'tsg_id', 'serial_number', 'csp_serial_number',
            'support_account_id', 'support_account_name', 'auth_code', 'created_by', '_internal', 'runtime_attributes', 'attached_tsg_ids', 'url', 'license_expiration',
            'provisioning_message', 'description', 'tenant_instance_name', 'extra', 'associations.tenant_id', 'associations.csp_tenant_id', 'associations.tsg_id', 'associations.serial_number' ) ),
        //Enterprise DLP: 'write' => 'dlp' - the custom data patterns, data profiles and DLP rules can be planned for another
        //tenant ( SCMPrismaAccessSync: only a missing object is created; never an update or a delete ); the rest is never written; ids / tenant / time stamps are not compared ('_refs' holds the references by name)
        'dlp/data-patterns' => array( 'key' => array( '_key' ), 'write' => 'dlp', 'ignore' => self::DLP_CUSTOM_IGNORE ),
        'dlp/dictionaries' => array( 'key' => array( '_key' ), 'write' => 'none', 'ignore' => self::DLP_COMPARE_IGNORE ),
        'dlp/document-types' => array( 'key' => array( '_key' ), 'write' => 'none', 'ignore' => self::DLP_COMPARE_IGNORE ),
        'dlp/edm-datasets' => array( 'key' => array( '_key' ), 'write' => 'none', 'ignore' => self::DLP_COMPARE_IGNORE ),
        'dlp/data-profiles' => array( 'key' => array( '_key' ), 'write' => 'dlp', 'ignore' => self::DLP_CUSTOM_IGNORE ),
        'dlp/data-filtering-profiles' => array( 'key' => array( '_key' ), 'write' => 'dlp', 'ignore' => self::DLP_CUSTOM_IGNORE ),
        'dlp/endpoint-policies' => array( 'key' => array( '_key' ), 'write' => 'none', 'ignore' => self::DLP_COMPARE_IGNORE ),
        'dlp/peripherals' => array( 'key' => array( '_key' ), 'write' => 'none', 'ignore' => self::DLP_COMPARE_IGNORE ),
        'dlp/ocr-settings' => array( 'key' => array( 'service_name' ), 'write' => 'none', 'ignore' => self::DLP_COMPARE_IGNORE ),
        'dlp/data-patterns-predefined' => array( 'key' => array( '_key' ), 'write' => 'none', 'ignore' => self::DLP_COMPARE_IGNORE ),
        'dlp/dictionaries-predefined' => array( 'key' => array( '_key' ), 'write' => 'none', 'ignore' => self::DLP_COMPARE_IGNORE ),
        'dlp/document-types-predefined' => array( 'key' => array( '_key' ), 'write' => 'none', 'ignore' => self::DLP_COMPARE_IGNORE ),
        'dlp/data-profiles-predefined' => array( 'key' => array( '_key' ), 'write' => 'none', 'ignore' => self::DLP_COMPARE_IGNORE ),
        'dlp/data-filtering-profiles-predefined' => array( 'key' => array( '_key' ), 'write' => 'none', 'ignore' => self::DLP_COMPARE_IGNORE ),
        'dlp/data-filtering-settings' => array( 'singleton' => true, 'write' => 'none' ),
        'dlp/exclusion-apps' => array( 'key' => array( 'app_name' ), 'write' => 'none', 'ignore' => array( 'app_id' ) ),
        'dlp/exclusion-urls' => array( 'key' => array( 'url_name' ), 'write' => 'none', 'ignore' => array( 'url_id' ) ),
        'dlp/tenant-settings' => array( 'singleton' => true, 'write' => 'none', 'ignore' => array( 'updated_by' ) ),
        'dlp/icap-configs' => array( 'write' => 'none', 'ignore' => self::DLP_COMPARE_IGNORE ),
        'dlp/euc-templates' => array( 'write' => 'none', 'ignore' => self::DLP_COMPARE_IGNORE ),
        'dlp/channels' => array( 'singleton' => true, 'write' => 'none' ),
        'dlp/supported-regions' => array( 'write' => 'none', 'compare' => false ),
        'dlp/role' => array( 'singleton' => true, 'write' => 'none', 'compare' => false ),
        'dlp/predefined-ids' => array( 'singleton' => true, 'write' => 'none', 'compare' => false ),

        'config/folders' => array( 'write' => 'collection' ),
        'config/devices' => array( 'key' => array('serial_number'), 'write' => 'none', 'secret' => array(), 'keep_owner' => true,
            'ignore' => array( 'is_connected', 'connected_since', 'last_disconnect_time', 'last_device_update_time', 'last_das_update_time',
                'uptime', 'software_version', 'app_version', 'app_release_date', 'anti_virus_version', 'av_release_date', 'threat_version',
                'threat_release_date', 'wf_ver', 'wf_release_date', 'iot_version', 'iot_release_date', 'gp_client_verion', 'gp_data_version',
                'log_db_version', 'url_db_ver', 'url_db_type', 'ha_state', 'ha_peer_state', 'vm_state', 'dev_cert_detail', 'dev_cert_expiry_date',
                'installed_licenses', 'available_licenses', 'license_match', 'deactivate_wait_hrs', 'deactivated_by', 'to_be_deactivated_at' ) ),
        'config/ike-gateways' => array( 'secret' => array( 'authentication.pre_shared_key.key' ),
            'refs' => array( 'protocol.ikev1.ike_crypto_profile' => 'config/ike-crypto-profiles', 'protocol.ikev2.ike_crypto_profile' => 'config/ike-crypto-profiles' ) ),
        'config/ipsec-tunnels' => array(
            'refs' => array( 'auto_key.ike_gateway[].name' => 'config/ike-gateways', 'auto_key.ipsec_crypto_profile' => 'config/ipsec-crypto-profiles' ) ),
        'config/zones' => array( 'refs' => array( 'zone_protection_profile' => 'config/zone-protection-profiles' ) ),
        'config/tls-service-profiles' => array( 'refs' => array( 'certificate' => 'config/certificates' ) ),
        'config/certificates' => array( 'ignore' => array( 'private_key' ) ),
        'config/ldap-server-profiles' => array( 'secret' => array( 'bind_password' ) ),
        'config/local-users' => array( 'secret' => array( 'password' ) ),
        'config/snippets' => array( 'write' => 'collection' ),
        'config/address-groups' => array( 'refs' => array( 'static[]' => 'config/addresses' ) ),
        'config/service-groups' => array( 'refs' => array( 'members[]' => 'config/services' ) ),
        'config/application-groups' => array( 'refs' => array( 'members[]' => 'config/applications' ) ),
        'config/profile-groups' => array( 'refs' => array(
            'spyware[]' => 'config/anti-spyware-profiles', 'vulnerability[]' => 'config/vulnerability-protection-profiles',
            'virus_and_wildfire_analysis[]' => 'config/wildfire-anti-virus-profiles', 'dns_security[]' => 'config/dns-security-profiles',
            'file_blocking[]' => 'config/file-blocking-profiles', 'url_filtering[]' => 'config/url-access-profiles' ) ),
    );

    /**
     * metadata of one endpoint ("area", "endpoint"); config rule bases (-pre / -post) are ordered and resolve to their type
     */
    public static function endpointMeta( $area, $name )
    {
        $meta = self::ENDPOINT_META_DEFAULT;
        $base = $name;
        if( $area == self::AREA_CONFIG )
        {
            $base = preg_replace( '/-(pre|post)$/', '', $name );
            foreach( self::getConfigTypes() as $t )
                if( $t['name'] == $base && !empty($t['position']) )
                    $meta['ordered'] = true;
        }
        $k = $area . "/" . $base;
        if( isset(self::ENDPOINT_META[$k]) )
            $meta = array_merge( $meta, self::ENDPOINT_META[$k] );
        if( $meta['singleton'] )
            $meta['key'] = array();
        $meta['endpoint'] = $k;
        return $meta;
    }

    ////////////////////////////////////////////////////////////////////////////////
    // config: folders / snippets, objects, security, zones

    /** groups of config types (option config-scope) */
    const CONFIG_GROUPS = array( 'identity', 'objects', 'network', 'policies', 'device' );

    /** Prisma Access folders: network / identity / device types are covered by the areas remote-networks,
     *  service-connections and mobile-users, so only objects and policies are exported there */
    const PA_FOLDERS = array( 'Prisma Access', 'Remote Networks', 'Service Connections', 'Mobile Users',
        'Mobile Users Container', 'Mobile Users Explicit Proxy' );

    /**
     * object types per container in import order (an entry only references lower entries or the hierarchy)
     * 'position' => true: rules, fetched as pre and post; 'group': CONFIG_GROUPS
     */
    public static function getConfigTypes()
    {
        $o = "/config/objects/v1/";
        $sec = "/config/security/v1/";
        $net = "/config/network/v1/";
        $set = "/config/setup/v1/";
        $id = "/config/identity/v1/";
        $dev = "/config/device/v1/";
        $g = function( $group, $list ){
            $out = array();
            foreach( $list as $name => $path )
            {
                $position = false;
                if( substr($name, 0, 1) == "@" )
                {
                    $position = true;
                    $name = substr($name, 1);
                }
                $out[] = array( 'name' => $name, 'path' => $path . $name, 'group' => $group ) + ( $position ? array( 'position' => true ) : array() );
            }
            return $out;
        };
        $t = array_merge(
            array( array( 'name' => 'variables', 'path' => $set . 'variables', 'group' => 'objects' ) ),
            $g( 'identity', array(
                'certificates' => $id, 'trusted-certificate-authorities' => $id, 'certificate-profiles' => $id,
                'ocsp-responders' => $id, 'scep-profiles' => $id, 'tls-service-profiles' => $id,
                'saml-server-profiles' => $id, 'ldap-server-profiles' => $id, 'radius-server-profiles' => $id,
                'tacacs-server-profiles' => $id, 'kerberos-server-profiles' => $id, 'mfa-servers' => $id,
                'local-users' => $id, 'local-user-groups' => $id, 'authentication-profiles' => $id,
                'authentication-sequences' => $id, 'authentication-portals' => $id ) ),
            $g( 'objects', array(
                'tags' => $o, 'addresses' => $o, 'address-groups' => $o, 'regions' => $o, 'services' => $o,
                'service-groups' => $o, 'schedules' => $o, 'external-dynamic-lists' => $o, 'dynamic-user-groups' => $o,
                'applications' => $o, 'application-filters' => $o, 'application-groups' => $o, 'url-categories' => $sec,
                'hip-objects' => $o, 'hip-profiles' => $o, 'http-server-profiles' => $o, 'syslog-server-profiles' => $o,
                'log-forwarding-profiles' => $o, 'auto-tag-actions' => $o ) ),
            $g( 'network', array(
                'interface-management-profiles' => $net, 'link-tags' => $net, 'lldp-profiles' => $net,
                'zone-protection-profiles' => $net,
                'ethernet-interfaces' => $net, 'aggregate-interfaces' => $net, 'layer2-subinterfaces' => $net,
                'layer3-subinterfaces' => $net, 'loopback-interfaces' => $net, 'tunnel-interfaces' => $net,
                'vlan-interfaces' => $net, 'dhcp-interfaces' => $net, 'zones' => $net,
                'route-access-lists' => $net, 'route-prefix-lists' => $net, 'route-community-lists' => $net,
                'route-path-access-lists' => $net, 'bgp-route-maps' => $net, 'bgp-route-map-redistributions' => $net,
                'bgp-address-family-profiles' => $net, 'bgp-authentication-profiles' => $net,
                'bgp-filtering-profiles' => $net, 'bgp-redistribution-profiles' => $net,
                'ospf-auth-profiles' => $net, 'logical-routers' => $net, 'virtual-routers' => $net, 'dns-proxies' => $net,
                'ike-crypto-profiles' => $net, 'ipsec-crypto-profiles' => $net, 'ike-gateways' => $net,
                'ipsec-tunnels' => $net, 'qos-profiles' => $net,
                'sdwan-path-quality-profiles' => $net, 'sdwan-saas-quality-profiles' => $net,
                'sdwan-traffic-distribution-profiles' => $net, 'sdwan-error-correction-profiles' => $net ) ),
            $g( 'objects', array(
                'anti-spyware-profiles' => $sec, 'vulnerability-protection-profiles' => $sec,
                'wildfire-anti-virus-profiles' => $sec, 'dns-security-profiles' => $sec, 'file-blocking-profiles' => $sec,
                'url-access-profiles' => $sec, 'decryption-profiles' => $sec, 'saas-security-profiles' => $sec,
                'ai-security-profiles' => $sec, 'profile-groups' => $sec ) ),
            $g( 'policies', array(
                '@security-rules' => $sec, '@decryption-rules' => $sec, '@authentication-rules' => $sec,
                '@app-override-rules' => $sec, '@nat-rules' => $net, '@pbf-rules' => $net, '@qos-policy-rules' => $net,
                '@sdwan-rules' => $net ) ),
            $g( 'device', array(
                'general-settings' => $dev, 'management-interface-settings' => $dev, 'service-settings' => $dev,
                'service-route-settings' => $dev, 'authentication-settings' => $dev, 'session-settings' => $dev,
                'session-timeouts-settings' => $dev, 'tcp-settings' => $dev, 'content-id-settings' => $dev,
                'update-schedule-settings' => $dev, 'vpn-settings' => $dev, 'login-banner-settings' => $dev,
                'system-match-list' => $net, 'config-match-list' => $net, 'userid-match-list' => $net,
                'hipmatch-match-list' => $net, 'globalprotect-match-list' => $net, 'iptag-match-list' => $net ) )
        );
        foreach( $t as $i => &$type )
        {
            $type['order'] = $i + 1;
            if( isset( PanSCMAPIConnector::TYPE_API_NAMES[$type['name']] ) )
                $type['path'] = dirname( $type['path'] ) . '/' . PanSCMAPIConnector::TYPE_API_NAMES[$type['name']];
            $type['heavy'] = in_array( $type['name'], self::CONFIG_HEAVY_TYPES, TRUE );
        }
        return $t;
    }

    /**
     * config types whose answers contain the complete predefined catalog for every queried folder
     * (applications: ~100,000, with SaaS applications ~1,000,000 objects per query) - skipped unless
     * config-heavy-types or named in config-types=
     */
    const CONFIG_HEAVY_TYPES = array( 'applications' );

    /** folders of the folder list that answer "Folder … doesn't exist" for configuration (e.g. "Colo Connect") */
    public $noConfigFolders = array();

    /** config types queried for every container also in leaf mode (per folder overrides hide the parent value) */
    // crypto profiles: no answer names the owner of an inherited one (SCMInheritedObjects) - only the answers of the folders
    // in between show where it starts; the count check can not tell
    const CONFIG_ALL_MODE_TYPES = array( 'variables', 'ike-crypto-profiles', 'ipsec-crypto-profiles' );

    /** owners of predefined content - not in the folder / snippet list, never exported (counted only) */
    const PREDEFINED_OWNERS = array( 'snippet:predefined', 'folder:predefined' );

    /**
     * types whose objects of the owner "predefined" are kept (config/snippets/predefined/, no query of their own): what
     * profile groups and rules of the tenant name, e.g. the profiles "best-practice". The rest (regions, certificate
     * authorities, ...) is counted only.
     */
    const PREDEFINED_KEPT_TYPES = array( 'anti-spyware-profiles', 'vulnerability-protection-profiles', 'wildfire-anti-virus-profiles',
        'dns-security-profiles', 'file-blocking-profiles', 'url-access-profiles', 'decryption-profiles', 'profile-groups' );

    /** leaf count check: names of objects without a folder / snippet field (predefined entries, visible everywhere) */
    const NO_OWNER = '(no owner)';

    /**
     * legacy owner names returned by the API => owner they belong to
     * "Shared" is the former name of the Prisma Access folder (Prisma Access configuration API); seen in a live
     * tenant on url-categories / post security rules, visible only below "Prisma Access"
     */
    const OWNER_ALIASES = array( 'folder:Shared' => 'folder:Prisma Access' );

    /**
     * sync of a part of the config area (config-sync=<area>, with config-base=): pan-os-php type (the list of the config
     * viewer) => the SCM types the list shows. A rule type alone: config-sync=rule:<rule type>.
     */
    const CONFIG_SYNC_AREAS = array(
        'address' => array( 'addresses', 'address-groups' ),
        'service' => array( 'services', 'service-groups' ),
        'tag' => array( 'tags' ),
        'region' => array( 'regions' ),
        'edl' => array( 'external-dynamic-lists' ),
        'schedule' => array( 'schedules' ),
        'application' => array( 'application-filters', 'application-groups' ),
        'securityprofile' => array( 'url-categories', 'anti-spyware-profiles', 'vulnerability-protection-profiles', 'wildfire-anti-virus-profiles',
            'dns-security-profiles', 'file-blocking-profiles', 'url-access-profiles', 'saas-security-profiles', 'ai-security-profiles' ),
        'securityprofilegroup' => array( 'profile-groups' ),
        'profile' => array( 'decryption-profiles', 'hip-objects', 'hip-profiles', 'sdwan-path-quality-profiles', 'sdwan-saas-quality-profiles',
            'sdwan-traffic-distribution-profiles', 'sdwan-error-correction-profiles' ),
        'log-profile' => array( 'log-forwarding-profiles' ),
        'variable' => array( 'variables' ),
        'rule' => array( 'security-rules', 'decryption-rules', 'authentication-rules', 'app-override-rules', 'nat-rules', 'pbf-rules', 'qos-policy-rules', 'sdwan-rules' ),
        'zone' => array( 'zones', 'zone-protection-profiles' ),
        'zone-protection-profile' => array( 'zone-protection-profiles' ),
        'interface' => array( 'interface-management-profiles', 'ethernet-interfaces', 'aggregate-interfaces', 'layer2-subinterfaces', 'layer3-subinterfaces',
            'loopback-interfaces', 'tunnel-interfaces', 'vlan-interfaces' ),
        'interface-management-profile' => array( 'interface-management-profiles' ),
        'routing' => array( 'logical-routers', 'virtual-routers', 'route-access-lists', 'route-prefix-lists', 'route-community-lists', 'route-path-access-lists',
            'bgp-route-maps', 'bgp-route-map-redistributions', 'bgp-address-family-profiles', 'bgp-authentication-profiles', 'bgp-filtering-profiles',
            'bgp-redistribution-profiles', 'ospf-auth-profiles' ),
        'static-route' => array( 'logical-routers', 'virtual-routers' ),
        'ike-gateway' => array( 'ike-crypto-profiles', 'ike-gateways' ),
        'ike-profile' => array( 'ike-crypto-profiles' ),
        'ipsec-profile' => array( 'ipsec-crypto-profiles' ),
        'ipsec-tunnel' => array( 'ipsec-crypto-profiles', 'tunnel-interfaces', 'ike-gateways', 'ipsec-tunnels' ),
        'certificate' => array( 'certificates', 'certificate-profiles' ),
        'certificate-profile' => array( 'certificates', 'certificate-profiles' ),
        'authentication' => array( 'authentication-profiles' ),
        'config-section' => array( 'general-settings', 'management-interface-settings', 'service-settings', 'service-route-settings', 'authentication-settings',
            'session-settings', 'session-timeouts-settings', 'tcp-settings', 'content-id-settings', 'update-schedule-settings', 'vpn-settings', 'login-banner-settings' ),
    );

    /**
     * what an object of an SCM type can name: type => the types of the objects it refers to. A sync (config-sync=) reads
     * the types of its list and then, step by step, the types the objects it read refer to - a rule read again shows the
     * address it names as it is now. Rules: the types their fields name (CONFIG_RULE_TYPE_FIELDS); every other type: these
     * types as soon as it has an object. Zones end the chain (no interfaces: a sync of rules does not read the network).
     */
    const CONFIG_TYPE_REFERENCES = array(
        'addresses' => array( 'tags' ),
        'address-groups' => array( 'addresses', 'address-groups', 'tags' ),
        'services' => array( 'tags' ),
        'service-groups' => array( 'services', 'service-groups', 'tags' ),
        'application-groups' => array( 'application-filters', 'application-groups' ),
        'profile-groups' => array( 'anti-spyware-profiles', 'vulnerability-protection-profiles', 'wildfire-anti-virus-profiles', 'dns-security-profiles',
            'file-blocking-profiles', 'url-access-profiles', 'saas-security-profiles', 'ai-security-profiles' ),
        'url-access-profiles' => array( 'url-categories', 'external-dynamic-lists' ),
        'anti-spyware-profiles' => array( 'external-dynamic-lists' ),
        'dns-security-profiles' => array( 'external-dynamic-lists' ),
        'hip-profiles' => array( 'hip-objects' ),
        'log-forwarding-profiles' => array( 'http-server-profiles', 'syslog-server-profiles' ),
        'zones' => array( 'zone-protection-profiles', 'log-forwarding-profiles' ),
        'ethernet-interfaces' => array( 'interface-management-profiles' ),
        'aggregate-interfaces' => array( 'interface-management-profiles' ),
        'layer3-subinterfaces' => array( 'interface-management-profiles' ),
        'loopback-interfaces' => array( 'interface-management-profiles' ),
        'vlan-interfaces' => array( 'interface-management-profiles' ),
        'tunnel-interfaces' => array( 'interface-management-profiles' ),
        'ike-gateways' => array( 'ike-crypto-profiles' ),
        'ipsec-tunnels' => array( 'ike-gateways', 'ipsec-crypto-profiles', 'tunnel-interfaces' ),
        'certificate-profiles' => array( 'certificates' ),
    );

    /** the fields of a rule (every rule type) that name objects: field => the SCM types of what it can name */
    const CONFIG_RULE_FIELDS = array(
        'from' => array( 'zones' ), 'to' => array( 'zones' ),
        'source' => array( 'addresses', 'address-groups', 'regions', 'external-dynamic-lists' ),
        'destination' => array( 'addresses', 'address-groups', 'regions', 'external-dynamic-lists' ),
        'source_translation' => array( 'addresses', 'address-groups' ), 'destination_translation' => array( 'addresses', 'address-groups' ),
        'service' => array( 'services', 'service-groups' ),
        'application' => array( 'application-filters', 'application-groups' ),
        'category' => array( 'url-categories', 'external-dynamic-lists' ),
        'tag' => array( 'tags' ),
        'profile_setting' => array( 'profile-groups' ),
        'profile' => array( 'decryption-profiles' ),
        'log_setting' => array( 'log-forwarding-profiles' ),
        'schedule' => array( 'schedules' ),
        'source_hip' => array( 'hip-profiles' ), 'destination_hip' => array( 'hip-profiles' ),
    );

    /** the fields of CONFIG_RULE_FIELDS a rule type has */
    const CONFIG_RULE_TYPE_FIELDS = array(
        'security-rules' => array( 'from', 'to', 'source', 'destination', 'source_hip', 'destination_hip', 'application', 'service', 'category', 'tag', 'profile_setting', 'log_setting', 'schedule' ),
        'nat-rules' => array( 'from', 'to', 'source', 'destination', 'service', 'tag', 'source_translation', 'destination_translation' ),
        'decryption-rules' => array( 'from', 'to', 'source', 'destination', 'source_hip', 'destination_hip', 'service', 'category', 'tag', 'profile', 'log_setting' ),
        'authentication-rules' => array( 'from', 'to', 'source', 'destination', 'source_hip', 'destination_hip', 'service', 'category', 'tag', 'log_setting' ),
        'app-override-rules' => array( 'from', 'to', 'source', 'destination', 'tag' ),
        'pbf-rules' => array( 'from', 'source', 'destination', 'application', 'service', 'tag', 'schedule' ),
        'qos-policy-rules' => array( 'from', 'to', 'source', 'destination', 'application', 'service', 'category', 'tag', 'schedule' ),
        'sdwan-rules' => array( 'from', 'to', 'source', 'destination', 'application', 'service', 'tag' ),
    );

    /** values of a rule field that name no object */
    const CONFIG_RULE_NO_OBJECT = array( '', 'any', 'none', 'application-default', 'service-http', 'service-https', 'default', 'best-practice', 'yes', 'no' );

    /**
     * the types a sync of config-sync=$area can read besides the ones of its list: everything its objects can refer to
     * (CONFIG_TYPE_REFERENCES / CONFIG_RULE_FIELDS, followed to the end). What a sync really reads of them: only the
     * types the objects it read refer to (configUsedReferences()) and that the base export has. null: no such area.
     * @return string[]|null
     */
    public static function configSyncFollows( $area )
    {
        $own = self::configSyncTypes( $area );
        if( $own === null )
            return null;
        $all = array();
        $todo = $own;
        while( count( $todo ) > 0 )
        {
            $t = array_shift( $todo );
            $refs = isset( self::CONFIG_TYPE_REFERENCES[$t] ) ? self::CONFIG_TYPE_REFERENCES[$t] : array();
            foreach( isset( self::CONFIG_RULE_TYPE_FIELDS[$t] ) ? self::CONFIG_RULE_TYPE_FIELDS[$t] : array() as $field )
                $refs = array_merge( $refs, self::CONFIG_RULE_FIELDS[$field] );
            foreach( array_unique( $refs ) as $r )
                if( !isset( $all[$r] ) && !in_array( $r, $own, TRUE ) )
                {
                    $all[$r] = TRUE;
                    $todo[] = $r;
                }
        }
        return array_keys( $all );
    }

    /**
     * the types the objects just read ($typeNames, owned objects in $this->results) refer to: a rule by its fields
     * (a field with a value that names an object), every other type by CONFIG_TYPE_REFERENCES when it has an object
     * @return string[]
     */
    public function configUsedReferences( array $typeNames )
    {
        $used = array();
        $strings = function( $v ) use ( &$strings ) {
            if( is_string( $v ) )
                return in_array( $v, self::CONFIG_RULE_NO_OBJECT, TRUE ) ? array() : array( $v );
            $out = array();
            foreach( is_array( $v ) ? $v : array() as $x )
                $out = array_merge( $out, $strings( $x ) );
            return $out;
        };
        foreach( $this->results as $r )
        {
            if( $r['meta']['area'] !== self::AREA_CONFIG || !isset( $r['meta']['container'] ) || !is_array( $r['data'] ) || count( $r['data'] ) == 0 )
                continue;
            $type = preg_replace( '/-(pre|post)$/', '', $r['meta']['name'] );
            if( !in_array( $type, $typeNames, TRUE ) )
                continue;
            $fields = isset( self::CONFIG_RULE_TYPE_FIELDS[$type] ) ? self::CONFIG_RULE_TYPE_FIELDS[$type] : array();
            foreach( $fields as $field )
            {
                if( isset( $used[$type . "|" . $field] ) )
                    continue;
                foreach( $r['data'] as $rule )
                    if( is_array( $rule ) && isset( $rule[$field] ) && count( $strings( $rule[$field] ) ) > 0 )
                    {
                        $used[$type . "|" . $field] = TRUE;
                        foreach( self::CONFIG_RULE_FIELDS[$field] as $t )
                            $used[$t] = TRUE;
                        break;
                    }
            }
            foreach( isset( self::CONFIG_TYPE_REFERENCES[$type] ) ? self::CONFIG_TYPE_REFERENCES[$type] : array() as $t )
                $used[$t] = TRUE;
        }
        return array_values( array_filter( array_keys( $used ), function( $k ) { return strpos( $k, '|' ) === FALSE; } ) );
    }

    /** the types (file names without number, rule positions as one type) an export folder has in its config area */
    public static function configTypesOfExport( $dir )
    {
        $types = array();
        foreach( array_merge( glob( $dir . "/" . self::AREA_CONFIG . "/folders/*/*.json" ) ?: array(), glob( $dir . "/" . self::AREA_CONFIG . "/snippets/*/*.json" ) ?: array() ) as $f )
            $types[preg_replace( '/-(pre|post)$/', '', preg_replace( '/^\d+_/', '', basename( $f, '.json' ) ) )] = TRUE;
        return array_keys( $types );
    }

    /** sync of some containers: objects of other owners their answers held (owner => type[-position] => id => object) */
    public $configInherited = array();

    /** rule type of pan-os-php (ruletype=) => SCM type */
    const CONFIG_SYNC_RULETYPES = array( 'security' => 'security-rules', 'decryption' => 'decryption-rules', 'authentication' => 'authentication-rules',
        'appoverride' => 'app-override-rules', 'nat' => 'nat-rules', 'pbf' => 'pbf-rules', 'qos' => 'qos-policy-rules', 'sdwan' => 'sdwan-rules' );

    /**
     * the SCM types of config-sync=<area>[:<rule type>]; null: no such area / rule type
     * @return string[]|null
     */
    public static function configSyncTypes( $area )
    {
        $parts = explode( ':', (string)$area, 2 );
        if( !isset( self::CONFIG_SYNC_AREAS[$parts[0]] ) )
            return null;
        if( isset( $parts[1] ) && $parts[1] !== '' )
            return $parts[0] === 'rule' && isset( self::CONFIG_SYNC_RULETYPES[$parts[1]] ) ? array( self::CONFIG_SYNC_RULETYPES[$parts[1]] ) : null;
        return self::CONFIG_SYNC_AREAS[$parts[0]];
    }

    /** the export folder config-base= names: the folder itself (manifest.json) or the newest export below it (<TSG>/<time>) */
    public static function configBaseDir( $dir )
    {
        $dir = rtrim( (string)$dir, "/" );
        for( $i = 0; $i < 2 && is_dir( $dir ) && !is_file( $dir . "/manifest.json" ); $i++ )
        {
            $subs = array();
            foreach( glob( $dir . "/*", GLOB_ONLYDIR ) ?: array() as $d )
                if( is_file( $d . "/manifest.json" ) ? is_dir( $d . "/config" ) : count( glob( $d . "/*/manifest.json" ) ?: array() ) > 0 )
                    $subs[] = $d;
            if( count( $subs ) == 0 )
                break;
            sort( $subs );
            $dir = end( $subs );
        }
        return is_file( $dir . "/manifest.json" ) && is_dir( $dir . "/config" ) ? $dir : null;
    }

    /**
     * sync (config-base=): this export read a part of the config area (some types and / or some containers) - what it
     * did not read is taken from the earlier export $baseDir of the same tenant, so this folder holds the whole
     * configuration again (in=scm-export://). Per file (one container, one type):
     * - read now: the new file, also an empty one (objects deleted in SCM are gone)
     * - read now with an error, in the base without: the file of the base stays (named in kept_on_error)
     * - not read now: the file of the base; not of a container the tenant does not have any more
     * The hierarchy (folders, snippets, devices) is always the new one. manifest.json: the endpoints of the base files
     * are added, config_sync says what was read and what was taken over.
     * A sync of some containers (container=): the objects they inherit are in their answers too - changed and new ones
     * go into the files of their owners (inherited_updated), nothing is removed there.
     * @return array ['base' => …, 'from_base' => n, 'kept_on_error' => [file, …], 'containers_gone' => [name, …], 'inherited_updated' => n, 'inherited_files' => [file, …]]
     */
    public function mergeConfigBase( $baseDir )
    {
        $a = self::AREA_CONFIG;
        $base = json_decode( (string)file_get_contents( $baseDir . "/manifest.json" ), TRUE );
        if( !is_array( $base ) || (string)( isset( $base['tsg_id'] ) ? $base['tsg_id'] : '' ) !== (string)$this->tsg )
            derr( "config-base: '" . $baseDir . "' is no export of the tenant " . $this->tsg, null, FALSE );
        // the containers of the tenant now (a predefined snippet that is not queried keeps its folder as well)
        $now = array( 'folders' => array(), 'snippets' => array( 'predefined' => TRUE ) );
        foreach( isset( $this->configHierarchy['folders'] ) ? $this->configHierarchy['folders'] : array() as $f )
            $now['folders'][self::slug( $f['name'] )] = TRUE;
        foreach( isset( $this->configHierarchy['snippets'] ) ? $this->configHierarchy['snippets'] : array() as $sn )
            $now['snippets'][self::slug( $sn['name'] )] = TRUE;

        $stripped = function( $file ) { return preg_replace( '/^\d+_/', '', basename( $file ) ); };
        $status = function( $file ) {
            $j = json_decode( (string)@file_get_contents( $file ), TRUE );
            return is_array( $j ) && isset( $j['status'] ) ? (string)$j['status'] : null;
        };
        $out = array( 'base' => basename( $baseDir ), 'from_base' => 0, 'kept_on_error' => array(), 'containers_gone' => array() );
        $taken = array();   // file of the base (relative) => file here
        $walk = function( $rel ) use ( &$walk, $baseDir, $a, $now, $stripped, $status, &$out, &$taken )
        {
            $here = $this->exportDir . "/" . $rel;
            $names = array();
            foreach( is_dir( $here ) ? scandir( $here ) : array() as $n )
                if( $n !== '.' && $n !== '..' && is_file( $here . "/" . $n ) )
                    $names[$stripped( $n )] = $n;
            foreach( scandir( $baseDir . "/" . $rel ) as $n )
            {
                if( $n === '.' || $n === '..' || is_link( $baseDir . "/" . $rel . "/" . $n ) )
                    continue;
                $from = $baseDir . "/" . $rel . "/" . $n;
                if( is_dir( $from ) )
                {
                    // config/folders/<container>, config/snippets/<container>: only of a container there is now
                    if( preg_match( '#^' . preg_quote( $a, '#' ) . '/(folders|snippets)$#', $rel, $m ) && !isset( $now[$m[1]][$n] ) )
                    {
                        $out['containers_gone'][] = $n;
                        continue;
                    }
                    $walk( $rel . "/" . $n );
                    continue;
                }
                $key = $stripped( $n );
                if( isset( $names[$key] ) )
                {
                    // read now - with an error and the base has it: the base stays
                    $to = $here . "/" . $names[$key];
                    if( substr( $n, -5 ) !== '.json' || $status( $to ) !== 'error' || $status( $from ) !== 'ok' )
                        continue;
                    $out['kept_on_error'][] = $rel . "/" . $names[$key];
                }
                else
                {
                    if( !is_dir( $here ) && !mkdir( $here, 0700, TRUE ) )
                        derr( "config-base: not possible to create " . $here, null, FALSE );
                    $to = $here . "/" . $n;
                    $out['from_base']++;
                }
                if( !copy( $from, $to ) )
                    derr( "config-base: not possible to copy " . $rel . "/" . $n, null, FALSE );
                $taken[$rel . "/" . $n] = substr( $to, strlen( $this->exportDir ) + 1 );
            }
        };
        if( is_dir( $baseDir . "/" . $a ) )
            $walk( $a );

        // sync of some containers: the objects they inherit, as their answers held them now, into the files of their
        // owners - changed and new ones (by id, else by name). Nothing is removed there: an object that is missing in
        // the answer of a folder below can be hidden by one of the same name, not deleted
        $out['inherited_updated'] = 0;
        $out['inherited_files'] = array();
        $orders = array_column( self::getConfigTypes(), 'order', 'name' );
        foreach( $this->configInherited as $owner => $byName )
        {
            list( $kind, $ownerName ) = explode( ':', $owner, 2 );
            $dir = $this->exportDir . "/" . $a . "/" . $kind . "s/" . self::slug( $ownerName );
            foreach( $byName as $name => $objs )
            {
                $found = glob( $dir . "/*_" . $name . ".json" ) ?: array();
                $type = preg_replace( '/-(pre|post)$/', '', $name );
                $file = count( $found ) > 0 ? $found[0] : $dir . "/" . sprintf( "%02d", isset( $orders[$type] ) ? $orders[$type] : 0 ) . "_" . $name . ".json";
                $j = count( $found ) > 0 ? json_decode( (string)file_get_contents( $file ), TRUE ) : null;
                if( !is_array( $j ) || !isset( $j['data'] ) || !is_array( $j['data'] ) )
                    $j = array( 'endpoint' => $name, 'area' => $a, 'tsg_id' => $this->tsg, 'fetched_at' => date('c'), 'http_code' => 200, 'status' => 'ok', 'error' => null,
                        'container' => $ownerName, 'container_kind' => $kind, 'data' => array() );
                $at = array();
                foreach( $j['data'] as $i => $o )
                {
                    if( isset( $o['id'] ) )
                        $at['i:' . $o['id']] = $i;
                    if( isset( $o['name'] ) && is_scalar( $o['name'] ) )
                        $at['n:' . $o['name']] = $i;
                }
                $n = 0;
                foreach( $objs as $id => $o )
                {
                    $i = isset( $o['id'], $at['i:' . $o['id']] ) ? $at['i:' . $o['id']] : ( isset( $o['name'] ) && is_scalar( $o['name'] ) && isset( $at['n:' . $o['name']] ) ? $at['n:' . $o['name']] : null );
                    if( $i !== null && $j['data'][$i] == $o )
                        continue;
                    if( $i !== null )
                        $j['data'][$i] = $o;
                    else
                        $j['data'][] = $o;
                    $n++;
                }
                if( $n == 0 )
                    continue;
                $j['data'] = array_values( $j['data'] );
                $j['sync_inherited'] = array( 'objects' => $n, 'at' => date('c'), 'seen_from' => isset( $this->configOptions['containers'] ) ? $this->configOptions['containers'] : null );
                if( !is_dir( $dir ) && !mkdir( $dir, 0700, TRUE ) )
                    derr( "config-base: not possible to create " . $dir, null, FALSE );
                file_put_contents( $file, json_encode( $j, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) );
                $out['inherited_updated'] += $n;
                $out['inherited_files'][] = substr( $file, strlen( $this->exportDir ) + 1 );
            }
        }

        // the manifest: the endpoints of the files taken from the base instead of / besides the ones read now
        $file = $this->exportDir . "/manifest.json";
        $manifest = json_decode( (string)file_get_contents( $file ), TRUE );
        if( is_array( $manifest ) )
        {
            $byFile = array();
            foreach( isset( $manifest['endpoints'] ) && is_array( $manifest['endpoints'] ) ? $manifest['endpoints'] : array() as $i => $e )
                if( isset( $e['file'] ) )
                    $byFile[$e['file']] = $i;
            foreach( isset( $base['endpoints'] ) && is_array( $base['endpoints'] ) ? $base['endpoints'] : array() as $e )
            {
                if( !isset( $e['file'], $taken[$e['file']] ) )
                    continue;
                $e['file'] = $taken[$e['file']];
                $e['from_base'] = $out['base'];
                if( isset( $byFile[$e['file']] ) )
                    $manifest['endpoints'][$byFile[$e['file']]] = $e;
                else
                    $manifest['endpoints'][] = $e;
            }
            $manifest['config_sync'] = $out + array(
                'followed' => isset( $this->configStats['followed'] ) ? $this->configStats['followed'] : array(),
                'followed_not_in_base' => isset( $this->configStats['followed_not_in_base'] ) ? $this->configStats['followed_not_in_base'] : array(),
                'types' => isset( $this->configOptions['types'] ) ? $this->configOptions['types'] : null,
                'containers' => isset( $this->configOptions['containers'] ) ? $this->configOptions['containers'] : null,
                'base_created_at' => isset( $base['created_at'] ) ? $base['created_at'] : ( isset( $base['exported_at'] ) ? $base['exported_at'] : null ) );
            file_put_contents( $file, json_encode( $manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) );
        }
        return $out;
    }

    /**
     * config types of the given groups (null = all)
     */
    public static function configTypesForScope( $scope )
    {
        return array_values( array_filter( self::getConfigTypes(), function($t) use( $scope ){
            return $scope === null || in_array($t['group'], $scope, TRUE); } ) );
    }

    public static function slug( $name )
    {
        $slug = preg_replace( '/[^A-Za-z0-9._-]+/', '_', (string)$name );
        return trim( $slug, "_" ) === "" ? "_" : $slug;
    }

    /**
     * folders + snippets -> hierarchy: tree, path root..container, attached snippets in API order, DFS order
     */
    public static function buildHierarchy( $folders, $snippets, $devices = array() )
    {
        $deviceBySerial = array();
        foreach( (array)$devices as $d )
        {
            $serial = (string)self::firstOf($d, array('serial_number', 'name'));
            if( $serial !== "" )
                $deviceBySerial[$serial] = $d;
        }
        $byName = array();
        foreach( $folders as $f )
            $byName[(string)self::get($f, 'name')] = $f;

        $children = array();
        $roots = array();
        foreach( $folders as $f )
        {
            $parent = self::get($f, 'parent');
            if( $parent === null || $parent === "" || !isset($byName[$parent]) )
                $roots[] = (string)self::get($f, 'name');
            else
                $children[$parent][] = (string)self::get($f, 'name');
        }

        $ordered = array();
        $walk = function( $name, $path, $depth ) use( &$walk, &$ordered, $byName, $children, $deviceBySerial ) {
            $f = $byName[$name];
            $path[] = $name;
            $ordered[] = array(
                'name' => $name,
                'id' => self::get($f, 'id'),
                'type' => self::get($f, 'type'),
                'parent' => self::get($f, 'parent'),
                'depth' => $depth,
                'path' => $path,
                'snippets' => array_values( (array)self::get($f, 'snippets', array()) ),
                'children' => isset($children[$name]) ? $children[$name] : array(),
            );
            //device folder (name = serial): device facts from /config/setup/v1/devices
            $serial = (string)self::firstOf($f, array('serial_number', 'name'));
            if( isset($deviceBySerial[$serial]) )
            {
                $dv = $deviceBySerial[$serial];
                $ordered[count($ordered) - 1]['device'] = array( 'serial_number' => $serial,
                    'display_name' => self::get($dv, 'display_name'), 'model' => self::get($dv, 'model'),
                    'is_connected' => self::get($dv, 'is_connected'), 'software_version' => self::get($dv, 'software_version'),
                    'ha_peer_serial' => self::get($dv, 'ha_peer_serial') );
            }
            if( isset($children[$name]) )
                foreach( $children[$name] as $child )
                    if( !in_array($child, $path, TRUE) )
                        $walk( $child, $path, $depth + 1 );
        };
        foreach( $roots as $root )
            $walk( $root, array(), 0 );

        $folderIndex = array();
        foreach( $ordered as $f )
            $folderIndex[$f['name']] = $f;

        //effective chain per folder: for every level root..folder the folder itself and its snippets
        foreach( $ordered as &$f )
        {
            $chain = array();
            foreach( $f['path'] as $level )
            {
                $chain[] = array( 'kind' => 'folder', 'name' => $level );
                foreach( $folderIndex[$level]['snippets'] as $sn )
                    $chain[] = array( 'kind' => 'snippet', 'name' => $sn, 'attached_to' => $level );
            }
            $f['inheritance_chain'] = $chain;
        }
        unset($f);

        $snippetList = array();
        foreach( $snippets as $sn )
        {
            $name = (string)self::get($sn, 'name');
            $attached = array();
            foreach( $ordered as $f )
            {
                $pos = array_search($name, $f['snippets'], TRUE);
                if( $pos !== FALSE )
                    $attached[] = array( 'folder' => $f['name'], 'position' => $pos + 1 );
            }
            $snippetList[] = array( 'name' => $name, 'id' => self::get($sn, 'id'), 'type' => self::get($sn, 'type'), 'attached_to' => $attached );
        }

        //devices that are not a folder of the hierarchy, listed per folder field
        $folderSet = array();
        foreach( $ordered as $f )
            $folderSet[$f['name']] = true;
        $unplaced = array();
        foreach( $deviceBySerial as $serial => $dv )
            if( !isset($folderSet[$serial]) )
                $unplaced[] = array( 'serial_number' => $serial, 'folder' => self::get($dv, 'folder'), 'model' => self::get($dv, 'model'),
                    'display_name' => self::get($dv, 'display_name'), 'is_connected' => self::get($dv, 'is_connected') );

        return array( 'folders' => $ordered, 'snippets' => $snippetList, 'roots' => $roots, 'devices_not_in_folders' => $unplaced );
    }

    public static function hierarchyText( $hierarchy )
    {
        $lines = array();
        foreach( $hierarchy['folders'] as $f )
        {
            $line = str_repeat("    ", $f['depth']) . $f['name'] . " [" . $f['type'] . "]";
            if( isset($f['device']) )
                $line .= "  " . trim( (string)$f['device']['display_name'] . " " . (string)$f['device']['model'] . " " . (string)$f['device']['software_version'] )
                    . ( $f['device']['is_connected'] === true ? " connected" : " NOT connected" )
                    . ( !empty($f['device']['ha_peer_serial']) ? " HA peer " . $f['device']['ha_peer_serial'] : "" );
            if( count($f['snippets']) > 0 )
            {
                $sn = array();
                foreach( $f['snippets'] as $i => $name )
                    $sn[] = ($i + 1) . ":" . $name;
                $line .= "  snippets: " . implode(", ", $sn);
            }
            $lines[] = $line;
        }
        $unattached = array();
        foreach( $hierarchy['snippets'] as $sn )
            if( count($sn['attached_to']) == 0 )
                $unattached[] = $sn['name'] . ( $sn['type'] ? " [" . $sn['type'] . "]" : "" );
        if( count($unattached) > 0 )
            $lines[] = "\n(snippets not attached: " . implode(", ", $unattached) . ")";
        if( isset($hierarchy['devices_not_in_folders']) && count($hierarchy['devices_not_in_folders']) > 0 )
        {
            $lines[] = "\ndevices (folder field):";
            foreach( $hierarchy['devices_not_in_folders'] as $d )
                $lines[] = "    " . $d['serial_number'] . " " . trim((string)$d['display_name'] . " " . (string)$d['model']) . " -> " . ( $d['folder'] === null ? "(no folder)" : $d['folder'] )
                    . ( $d['is_connected'] === true ? " connected" : " NOT connected" );
        }
        return implode("\n", $lines) . "\n";
    }

    /**
     * exports the config area: hierarchy + per container (folder / snippet) all config types;
     * a container query also returns the objects of its parents / snippets, so only objects owned by the queried
     * container (field folder / snippet) are stored there; the others are counted per owner
     */
    public function exportConfig()
    {
        $a = self::AREA_CONFIG;
        $opt = $this->configOptions;
        $configStart = microtime(TRUE);
        if( !property_exists($this->connector, 'parallelRequests') )
            $this->connector->parallelRequests = 0;
        $requestsBefore = $this->connector->parallelRequests;
        if( isset($opt['parallel']) )
            $this->configParallel = max( 1, (int)$opt['parallel'] );
        if( isset($opt['page_size']) )
            $this->configPageSize = max( 1, (int)$opt['page_size'] );

        $setup = array(
            array( 'area' => $a, 'order' => 1, 'name' => 'folders', 'category' => 'dependency', 'scope' => 'tenant', 'url' => "/config/setup/v1/folders", 'depends_on' => array(), 'fetched_as' => 'selected' ),
            array( 'area' => $a, 'order' => 2, 'name' => 'snippets', 'category' => 'dependency', 'scope' => 'tenant', 'url' => "/config/setup/v1/snippets", 'depends_on' => array(), 'fetched_as' => 'selected' ),
            array( 'area' => $a, 'order' => 3, 'name' => 'devices', 'category' => 'context', 'scope' => 'tenant', 'optional' => true, 'url' => "/config/setup/v1/devices", 'depends_on' => array(), 'fetched_as' => 'selected' ),
        );
        $raw = array();
        foreach( $setup as $endpoint )
        {
            PH::print_stdout( " - [config " . sprintf("%02d", $endpoint['order']) . "] " . $endpoint['name'] . " ... " );
            $result = $this->connector->getSCMResourceAll( $endpoint['url'] );
            if( $endpoint['name'] == 'devices' && is_array($result['data']) )
                $result['data'] = self::stripDeviceSecrets( $result['data'] );
            $this->storeConfigResult( $endpoint, $endpoint['area'] . "/" . sprintf("%02d", $endpoint['order']) . "_" . $endpoint['name'] . ".json", $result, $result['data'] );
            $raw[$endpoint['name']] = ( $result['errors'] === null && is_array($result['data']) ) ? $result['data'] : array();
        }

        $this->configDevices = $raw['devices'];
        if( count($raw['devices']) > 0 )
            $this->writeDevicesCSV( $raw['devices'] );

        $hierarchy = self::buildHierarchy( $raw['folders'], $raw['snippets'], $raw['devices'] );
        $this->configHierarchy = $hierarchy;
        $this->writeJson( $a . '/hierarchy.json', $hierarchy );
        file_put_contents( $this->exportDir . "/" . $a . "/hierarchy.txt", self::hierarchyText($hierarchy) );

        //containers to query: folders (type container, optionally devices) in DFS order, then snippets
        $containers = array();
        foreach( $hierarchy['folders'] as $f )
        {
            $isDevice = self::isDeviceFolder( $f );
            if( $isDevice && !$opt['devices'] )
                continue;
            $containers[] = array( 'kind' => 'folder', 'name' => $f['name'], 'device' => $isDevice );
        }
        foreach( $hierarchy['snippets'] as $sn )
        {
            if( $sn['type'] === 'predefined' && !$opt['predefined_snippets'] )
                continue;
            $containers[] = array( 'kind' => 'snippet', 'name' => $sn['name'], 'device' => false );
        }
        if( $opt['containers'] !== null )
            $containers = array_values( array_filter( $containers, function($c) use( $opt ){ return in_array($c['name'], $opt['containers'], TRUE); } ) );
        // a sync of some containers (config-base=): none of them is one of the tenant - nothing would be read
        if( $opt['containers'] !== null && count($containers) == 0 && !empty($opt['base']) )
            derr( "container: none of '" . implode( "', '", $opt['containers'] ) . "' is a folder / snippet / device of the tenant", null, FALSE );

        $types = self::configTypesForScope( isset($opt['scope']) ? $opt['scope'] : null );
        if( $opt['types'] !== null )
            $types = array_values( array_filter( $types, function($t) use( $opt ){ return in_array($t['name'], $opt['types'], TRUE); } ) );
        //types with the whole predefined catalog in every answer: only on request
        $skippedHeavy = array();
        if( empty($opt['heavy_types']) )
            foreach( $types as $i => $t )
                if( !empty($t['heavy']) && ( $opt['types'] === null || !in_array($t['name'], $opt['types'], TRUE) ) )
                {
                    $skippedHeavy[] = $t['name'];
                    unset( $types[$i] );
                    PH::print_stdout( " - [config " . sprintf("%03d", $t['order']) . "] " . $t['name'] . " ... skipped (predefined catalog in every answer - config-heavy-types or config-types=" . $t['name'] . " to export)" );
                }
        $types = array_values( $types );

        $exported = array();
        foreach( $containers as $c )
            $exported[$c['kind'] . ":" . $c['name']] = $c;

        $this->configStats = array( 'containers' => array(), 'owned' => array(), 'inherited_by_owner' => array(), 'owners_not_exported' => array(),
            'mode' => null, 'queries' => 0, 'skipped_unavailable' => 0, 'skipped_heavy' => $skippedHeavy );
        foreach( $containers as $c )
            $this->configStats['containers'][$c['kind'] . ":" . $c['name']] = array();

        //query plan: leaf (default) or all (on request: every container directly); an explicit container filter
        //always queries exactly those containers.
        //leaf: the answer of a folder is its effective view - an object of a parent folder / snippet is left out when a
        //nearer scope has an object of the same name (measured on a live tenant: 4899 addresses and 58 services of a
        //snippet attached to All were shadowed by objects of the same name of a child folder). So leaf queries the
        //deepest folders, every snippet directly (its answer holds its own objects) and checks every folder in between
        //by count: "total" of its answer (one entry per page) against the names of its scopes already read; a folder
        //with another count is queried directly
        $mode = ( isset($opt['mode']) && $opt['mode'] === 'all' ) || $opt['containers'] !== null ? 'all' : 'leaf';
        $this->configStats['mode'] = $mode;
        $this->configStats['leaf_check'] = array();

        $folderInfo = array();
        foreach( $hierarchy['folders'] as $f )
            $folderInfo[$f['name']] = $f;

        $knownOwners = array();
        foreach( $hierarchy['folders'] as $f )
            $knownOwners['folder:' . $f['name']] = true;
        foreach( $hierarchy['snippets'] as $sn )
            $knownOwners['snippet:' . $sn['name']] = true;
        //predefined content: owner is not in the lists, counted as not exported
        foreach( self::PREDEFINED_OWNERS as $po )
            $knownOwners[$po] = true;
        //legacy owner names (only if the legacy name is not a real folder and the target exists)
        $ownerAlias = array();
        foreach( self::OWNER_ALIASES as $from => $to )
            if( !isset($knownOwners[$from]) && isset($knownOwners[$to]) )
                $ownerAlias[$from] = $to;
        $this->configStats['owner_aliases'] = array();
        $orphans = array();          // owner => type => id => object (owner not in the folder / snippet list)
        $orphanSeen = array();       // owner => queried container => true (where the objects are visible)
        $notExportedIds = array();   // owner => type => objects (max. per query: every query that includes the owner returns all its objects)
        //predefined snippets not queried (config-predefined-snippets not set): what the answers of the exported folders
        //hold of them (inherited, e.g. the zone protection profile "best-practice" of the snippet "default" attached to
        //All) is kept and written to snippets/<snippet>/ - no query of its own. Not with a container filter.
        $predefinedKept = array();   // owner key => snippet name
        if( $opt['containers'] === null )
            foreach( $hierarchy['snippets'] as $sn )
                if( isset($sn['type']) && $sn['type'] === 'predefined' && !isset($exported['snippet:' . $sn['name']]) )
                    $predefinedKept['snippet:' . $sn['name']] = $sn['name'];
        if( $opt['containers'] === null )
            $predefinedKept['snippet:predefined'] = 'predefined';
        $this->configStats['predefined_snippets_inherited'] = array();
        $unavailable = array();    // type name|class => first container
        $deviceParam = array();    // device container => 'folder' | 'device'

        // the types are read at the same time (configTypesParallel()), each by this function in a fiber of its own: while it
        // waits for answers the others go on. What it collects is its own; the files, the manifest and the console lines
        // follow in the order of the types (below) - the export is the same as with one type after the other.
        $readType = function( $type ) use ( $containers, $mode, $folderInfo, $hierarchy, $exported, $knownOwners, $ownerAlias, $predefinedKept, &$unavailable, &$deviceParam )
        {
            $collected = array();      // ckey => name => ['objects' => [], 'seen' => [], 'status' => [], 'queries' => [], 'inherited' => 0, 'errors' => []]
            $orphans = array();
            $orphanSeen = array();
            $notExportedIds = array();
            $predefinedObjects = array(); // owner key => name => ['seen' => [], 'objects' => [], 'queries' => []]
            $inherited = array();         // owner key => name => id => object (sync of some containers, no rules)
            $eligible = array();
            foreach( $containers as $c )
                if( self::configTypeEligible($c, $type) && !( $c['kind'] == 'folder' && isset($this->noConfigFolders[$c['name']]) ) )
                    $eligible[$c['kind'] . ":" . $c['name']] = $c;
            if( count($eligible) == 0 )
                return null;

            //leaf plan per type: variables are overridden per folder (an override hides the parent value in the
            //child answer) -> every folder; rule bases of attached snippets are not part of the folder answer
            //(live tenant) -> snippets queried directly
            $typeMode = ( $mode == 'leaf' && in_array($type['name'], self::CONFIG_ALL_MODE_TYPES, TRUE) ) ? 'all' : $mode;
            $queries = $typeMode == 'all' ? self::queryPlanAll($eligible)
                : self::queryPlanLeaf( $eligible, $folderInfo, FALSE );
            $this->configSay( " - [config " . sprintf("%03d", $type['order']) . "] " . $type['name'] . " ... " . count($queries) . " quer" . ( count($queries) == 1 ? "y" : "ies" ) . " for " . count($eligible) . " container(s)" );

            $typeStart = microtime(TRUE);
            $typeObjects = 0;
            $typeQueries = 0;
            $positionIds = array();      // queried container => pre|post => sorted ids
            $positionHasField = array(); // queried container => objects carry a position field
            foreach( self::rulePositions($type) as $position )
            {
                $name = $type['name'] . ( $position !== null ? "-" . $position : "" );
                //rule bases: folders have pre / post, snippets one rule base (queried without position)
                $posQueries = array();
                foreach( $queries as $i => $q )
                    if( in_array( $position, self::rulePositions($type, $q['container']['kind']), TRUE ) )
                        $posQueries[$i] = $q;
                if( count($posQueries) == 0 )
                    continue;

                //URLs of all queries; fetched in parallel: first one query per container class (to learn
                //whether the type is available for that class), then all others
                $jobs = array();
                foreach( $posQueries as $i => $q )
                {
                    $c = $q['container'];
                    $class = $c['kind'] == 'snippet' ? 'snippet' : ( $c['device'] ? 'device' : 'folder' );
                    $paramName = $c['kind'] == 'snippet' ? 'snippet' : ( isset($deviceParam[$c['name']]) ? $deviceParam[$c['name']] : 'folder' );
                    $jobs[$i] = array( 'class' => $class,
                        'url' => $type['path'] . "?" . $paramName . "=" . rawurlencode($c['name']) . ( $position !== null ? "&position=" . $position : "" ) );
                }
                $prefetched = array();
                $probe = array();
                foreach( $jobs as $i => $j )
                    if( !isset($unavailable[$type['name'] . "|" . $j['class']]) && !isset($probe[$j['class']]) )
                        $probe[$j['class']] = $i;
                $probeUrls = array();
                foreach( $probe as $i )
                    $probeUrls[$i] = $jobs[$i]['url'];
                $prefetched = $this->fetchConfigQueries( $probeUrls );
                foreach( $probe as $class => $i )
                    if( $class !== 'device' && $prefetched[$i]['errors'] !== null && in_array($prefetched[$i]['http_code'], array(401, 403, 404), TRUE) )
                        $unavailable[$type['name'] . "|" . $class] = $queries[$i]['container']['name'];
                $restUrls = array();
                foreach( $jobs as $i => $j )
                    if( !isset($prefetched[$i]) && !isset($unavailable[$type['name'] . "|" . $j['class']]) )
                        $restUrls[$i] = $j['url'];
                //queue of the queries; at the end direct queries for containers whose covering (leaf) queries failed
                $queue = array_keys( $posQueries );
                $failedCover = array();      // container => covered only by failed queries so far
                $fallbackDone = false;
                //leaf: names per owner of every answer (for the count check of the folders in between)
                $namesByOwner = array();
                $ownersByQuery = array();    // folder query => owners in its answer (owners every answer holds: global)
                $leafCheckDone = $typeMode !== 'leaf';
                $leafState = array( 'totals' => array(), 'checked' => array(), 'direct' => array(), 'differs' => array() );
                $typeOk = 0;                 // successful queries of this type / position
                $typeServerError = 0;        // queries answered with HTTP 5xx
                $serverErrorQueries = array(); // these queries
                $serverErrorChecked = false; // asked again before the type was given up
                $serverErrorResent = false;
                //queries sent again: their first failure does not count
                $forget = function( $sentAgain ) use ( &$collected, $name, &$posQueries ) {
                    foreach( $sentAgain as $qi )
                    {
                        $sk = $posQueries[$qi]['container']['kind'] . ":" . $posQueries[$qi]['container']['name'];
                        if( isset($collected[$sk][$name]['status']) )
                            $collected[$sk][$name]['status'] = array_values( array_diff( $collected[$sk][$name]['status'], array( 'error' ) ) );
                        unset( $collected[$sk][$name]['errors'] );
                    }
                };
                while( TRUE )
                {
                    if( count($queue) == 0 )
                    {
                        //HTTP 5xx for some containers of a type that answers for others: these queries once more at the end
                        if( $typeOk > 0 && !$serverErrorResent && count($serverErrorQueries) > 0 )
                        {
                            $serverErrorResent = true;
                            $this->configSay( "     " . count($serverErrorQueries) . " quer" . ( count($serverErrorQueries) == 1 ? "y" : "ies" ) . " answered with a server error: sent again, the type answers for other containers" );
                            $this->configWait( $this->configServerErrorWait );
                            $forget( $serverErrorQueries );
                            foreach( $serverErrorQueries as $qi )
                            {
                                $queue[] = $qi;
                                $restUrls[$qi] = $jobs[$qi]['url'];
                            }
                            $serverErrorQueries = array();
                            continue;
                        }
                        //leaf: every folder in between that no query read directly - complete if the count of its
                        //answer is the number of names of its scopes read so far, otherwise queried directly
                        if( !$leafCheckDone )
                        {
                            $check = $this->leafCheckQueries( $type, $position, $name, $eligible, $posQueries, $collected, $namesByOwner, $folderInfo, $hierarchy, $ownersByQuery, $leafState );
                            if( count($check) == 0 )
                                $leafCheckDone = true;
                            foreach( $check as $fck => $direct )
                            {
                                $fi = "check:" . $fck;
                                $jobs[$fi] = array( 'class' => 'folder', 'url' => $direct['url'] );
                                $posQueries[$fi] = array( 'container' => $direct['container'], 'covers' => array( $fck ) );
                                $restUrls[$fi] = $direct['url'];
                                $queue[] = $fi;
                            }
                            if( count($queue) > 0 )
                                continue;
                        }
                        if( $fallbackDone )
                            break;
                        $fallbackDone = true;
                        // every query of this type answered with a server error (e.g. the device setting types of a
                        // tenant without them): direct queries would fail the same way - only cost time
                        if( $typeOk == 0 && $typeServerError > 0 )
                        {
                            if( count($failedCover) > 0 )
                                $this->configSay( "     no direct queries: every query of this type answered HTTP 5xx (server error, not a missing container)" );
                            break;
                        }
                        $notAvailableBelow = 0;
                        foreach( $eligible as $fck => $fc )
                        {
                            if( !isset($failedCover[$fck]) || !in_array( $position, self::rulePositions($type, $fc['kind']), TRUE ) )
                                continue;
                            if( $fc['kind'] == 'folder' && isset($this->noConfigFolders[$fc['name']]) )
                                continue;
                            $st = isset($collected[$fck][$name]['status']) ? $collected[$fck][$name]['status'] : array();
                            if( count($st) > 0 )
                                continue;
                            //every query covering it answered "not available" (e.g. qos-profiles in the Prisma Access
                            //folders: type not allowed): a folder above them is not asked either - its direct queries
                            //answered the same, slowly (measured: 28 queries, 250 s, nothing found)
                            if( $failedCover[$fck] === 'unavailable' && $fc['kind'] == 'folder' && empty($fc['device']) )
                            {
                                $collected[$fck][$name]['status'][] = 'unavailable';
                                $collected[$fck][$name]['errors'][] = "not queried: the type is not available in the folders below it";
                                $notAvailableBelow++;
                                continue;
                            }
                            $fi = "fallback:" . $fck;
                            $fclass = $fc['kind'] == 'snippet' ? 'snippet' : ( $fc['device'] ? 'device' : 'folder' );
                            $fparam = $fc['kind'] == 'snippet' ? 'snippet' : ( isset($deviceParam[$fc['name']]) ? $deviceParam[$fc['name']] : 'folder' );
                            $jobs[$fi] = array( 'class' => $fclass, 'url' => $type['path'] . "?" . $fparam . "=" . rawurlencode($fc['name']) . ( $position !== null ? "&position=" . $position : "" ) );
                            $posQueries[$fi] = array( 'container' => $fc, 'covers' => array( $fck ) );
                            $restUrls[$fi] = $jobs[$fi]['url'];
                            $queue[] = $fi;
                        }
                        if( $notAvailableBelow > 0 )
                            $this->configSay( "     " . $notAvailableBelow . " folder(s) not queried: the type is not available in the folders below them" );
                        if( count($queue) == 0 )
                            break;
                        $this->configSay( "     " . count($queue) . " direct quer" . ( count($queue) == 1 ? "y" : "ies" ) . " (the leaf queries that cover these containers failed)" );
                    }
                    $i = array_shift( $queue );
                    $q = $posQueries[$i];
                    $c = $q['container'];
                    $qkey = $c['kind'] . ":" . $c['name'];
                    $class = $jobs[$i]['class'];

                    if( !isset($prefetched[$i]) && isset($restUrls[$i]) )
                    {
                        //fetched in chunks while processing: only a few answers in memory at a time (every leaf answer
                        //repeats all inherited objects - hundreds of thousands per type); the types read at the same time
                        //share this number
                        $chunkSize = max( 4, (int)ceil( $this->configParallel * 2 / max( 1, $this->configTypesRunning ) ) );
                        //until a query of this type answered: small chunks, so a type that answers HTTP 5xx everywhere
                        //stops after CONFIG_SERVER_ERROR_ABORT queries
                        $chunk = array_slice( $restUrls, 0, $typeOk == 0 ? min( $chunkSize, self::CONFIG_SERVER_ERROR_ABORT ) : $chunkSize, TRUE );
                        foreach( $chunk as $k => $u )
                            unset( $restUrls[$k] );
                        $prefetched = $prefetched + $this->fetchConfigQueries( $chunk );
                    }

                    //type unavailable for this class of container: no further calls
                    if( !isset($prefetched[$i]) )
                    {
                        $this->configStats['skipped_unavailable']++;
                        foreach( $q['covers'] as $ck )
                            $collected[$ck][$name]['status'][] = 'unavailable';
                        continue;
                    }

                    $url = $jobs[$i]['url'];
                    $result = $prefetched[$i];
                    unset( $prefetched[$i] );
                    $this->configStats['queries']++;
                    $typeQueries++;

                    //device folders: "folder=<serial>", fallback "device=<serial>"
                    if( $c['device'] && !isset($deviceParam[$c['name']]) && $result['errors'] !== null && in_array($result['http_code'], array(400, 404), TRUE) )
                    {
                        $altUrl = $type['path'] . "?device=" . rawurlencode($c['name']) . ( $position !== null ? "&position=" . $position : "" );
                        $alt = $this->connector->getSCMResourceAll( $altUrl );
                        $this->configStats['queries']++;
                        $typeQueries++;
                        if( $alt['errors'] === null )
                        {
                            $deviceParam[$c['name']] = 'device';
                            $url = $altUrl;
                            $result = $alt;
                        }
                    }
                    if( $c['device'] && !isset($deviceParam[$c['name']]) && $result['errors'] === null )
                        $deviceParam[$c['name']] = 'folder';

                    if( $result['errors'] !== null && $result['http_code'] >= 500 )
                    {
                        $typeServerError++;
                        $serverErrorQueries[] = $i;
                    }
                    if( $result['errors'] === null )
                        $typeOk++;
                    //the first queries of this type all answered HTTP 5xx: before the others are left out, a folder, a
                    //snippet and a firewall are asked again after a short wait (the first queries run at the same time - a
                    //short fault of the API meets all of them)
                    if( $typeOk == 0 && !$serverErrorChecked && $typeServerError >= self::CONFIG_SERVER_ERROR_ABORT
                        && count( array_filter( $prefetched, function( $p ){ return $p['errors'] === null; } ) ) == 0 )
                    {
                        $serverErrorChecked = true;
                        $again = array();
                        foreach( array_merge( $queue, $serverErrorQueries ) as $qi )
                            if( !isset($again[$jobs[$qi]['class']]) && !isset($prefetched[$qi]) && !isset($unavailable[$type['name'] . "|" . $jobs[$qi]['class']]) )
                                $again[$jobs[$qi]['class']] = $qi;
                        //a class whose only query is answered already, its answer not processed yet: asked again as well
                        foreach( $queue as $qi )
                            if( !isset($again[$jobs[$qi]['class']]) && isset($prefetched[$qi]) && $prefetched[$qi]['http_code'] >= 500 )
                                $again[$jobs[$qi]['class']] = $qi;
                        $this->configWait( $this->configServerErrorWait );
                        $againUrls = array();
                        foreach( $again as $qi )
                            $againUrls[$qi] = $jobs[$qi]['url'];
                        $answers = $this->fetchConfigQueries( $againUrls );
                        $answered = null;
                        foreach( $again as $qi )
                        {
                            //sent a second time (the others are counted when their answer is processed)
                            if( !in_array( $qi, $queue, TRUE ) )
                            {
                                $this->configStats['queries']++;
                                $typeQueries++;
                            }
                            //firewall: "folder=<serial>" refused, "device=<serial>" is the other spelling
                            if( $jobs[$qi]['class'] === 'device' && $answers[$qi]['errors'] !== null && in_array($answers[$qi]['http_code'], array(400, 404), TRUE)
                                && strpos( $jobs[$qi]['url'], "?folder=" ) !== FALSE )
                            {
                                $altUrl = str_replace( "?folder=", "?device=", $jobs[$qi]['url'] );
                                $alt = $this->connector->getSCMResourceAll( $altUrl );
                                $this->configStats['queries']++;
                                $typeQueries++;
                                if( $alt['errors'] === null )
                                {
                                    $deviceParam[$posQueries[$qi]['container']['name']] = 'device';
                                    $jobs[$qi]['url'] = $altUrl;
                                    $answers[$qi] = $alt;
                                }
                            }
                            if( $answers[$qi]['errors'] === null && $answered === null )
                                $answered = $posQueries[$qi]['container']['kind'] . ":" . $posQueries[$qi]['container']['name'];
                        }
                        if( $answered !== null )
                        {
                            //the type answers: everything is read (the failed queries are sent again at the end)
                            $this->configSay( "     the first " . $typeServerError . " queries answered HTTP " . $result['http_code'] . ", asked again " . $answered . " answers - the type is read" );
                            $forget( array_values( array_diff( $again, $queue ) ) );
                            foreach( $again as $qi )
                            {
                                if( !in_array( $qi, $queue, TRUE ) )
                                    $queue[] = $qi;
                                $prefetched[$qi] = $answers[$qi];
                                unset( $restUrls[$qi] );
                            }
                            $serverErrorQueries = array_values( array_diff( $serverErrorQueries, $again ) );
                            //an answer first: the queries after it are fetched in full chunks
                            usort( $queue, function( $x, $y ) use( $prefetched ){
                                return ( isset($prefetched[$y]) && $prefetched[$y]['errors'] === null ? 1 : 0 ) - ( isset($prefetched[$x]) && $prefetched[$x]['errors'] === null ? 1 : 0 ); } );
                            continue;
                        }
                        $rest = array();
                        $skippedNow = 0;
                        foreach( $queue as $qi )
                        {
                            //answered already, or asked again just now: its own answer counts
                            if( in_array( $qi, $again, TRUE ) )
                                $prefetched[$qi] = $answers[$qi];
                            if( isset($prefetched[$qi]) )
                            {
                                $rest[] = $qi;
                                unset( $restUrls[$qi] );
                                continue;
                            }
                            $sq = $posQueries[$qi];
                            $sk = $sq['container']['kind'] . ":" . $sq['container']['name'];
                            $collected[$sk][$name]['status'][] = 'error';
                            $collected[$sk][$name]['errors'][] = "not queried: the first " . $typeServerError . " queries of this type answered HTTP " . $result['http_code'];
                            unset( $restUrls[$qi] );
                            $skippedNow++;
                        }
                        $queue = $rest;
                        $leafCheckDone = true;
                        $asked = array();
                        foreach( $again as $class => $qi )
                            $asked[ $class === 'device' ? 'firewall' : $class ] = $answers[$qi]['http_code'];
                        $this->configStats['server_error_types'][$name] = array( 'http_code' => $result['http_code'], 'queried' => $typeServerError + count($rest), 'asked_again' => $asked, 'not_queried' => $skippedNow );
                        $this->configSay( "     ! the first " . $typeServerError . " queries answered HTTP " . $result['http_code'] . ", asked again after " . $this->configServerErrorWait . " s ("
                            . implode( ", ", array_map( function( $k, $v ){ return $k . ": HTTP " . $v; }, array_keys($asked), $asked ) ) . ") - " . $skippedNow . " container(s) not queried (type answers with a server error)" );
                    }
                    if( $result['errors'] !== null )
                    {
                        $msg = self::errorMessage($result['errors']);
                        $status = in_array($result['http_code'], array(401, 403, 404), TRUE) ? 'unavailable' : 'error';
                        if( $status == 'unavailable' )
                            $unavailable[$type['name'] . "|" . $class] = $c['name'];
                        //folder in the folder list without configuration (e.g. "Colo Connect"): no further queries
                        elseif( $c['kind'] == 'folder' && preg_match( "/Folder .* doesn.t exist/i", $msg ) )
                        {
                            $status = 'unavailable';
                            if( !isset($this->noConfigFolders[$c['name']]) )
                            {
                                $this->noConfigFolders[$c['name']] = $msg;
                                $this->configSay( "     ! folder '" . $c['name'] . "' has no configuration (API: doesn't exist) - not queried any more" );
                            }
                        }
                        //type not allowed in this folder (validation answer of the API)
                        elseif( preg_match( "/must be one of \[|fails to match the required pattern/i", $msg ) )
                            $status = 'unavailable';
                        //only the queried container gets the result; the other containers this (leaf) query covers
                        //are queried directly at the end if no other query covers them
                        $collected[$qkey][$name]['status'][] = $status;
                        $collected[$qkey][$name]['errors'][] = $url . ": " . $msg;
                        $collected[$qkey][$name]['sent'] = true;
                        //per covered container: 'unavailable' while every failed query that covers it answered "not
                        //available" (401/403/404, type not allowed in the folder), 'error' as soon as one failed otherwise
                        foreach( $q['covers'] as $ck )
                            if( $ck !== $qkey )
                                $failedCover[$ck] = ( isset($failedCover[$ck]) && $failedCover[$ck] === 'error' ) || $status !== 'unavailable' ? 'error' : 'unavailable';
                        if( $status == 'error' )
                            $this->configSay( "     x ERROR " . $name . " " . $qkey . ": " . $msg );
                        continue;
                    }

                    foreach( $q['covers'] as $ck )
                    {
                        $collected[$ck][$name]['status'][] = 'ok';
                        $collected[$ck][$name]['queries'][] = $url;
                    }
                    if( !$result['is_list'] || !is_array($result['data']) )
                        continue;

                    $typeObjects += count($result['data']);
                    $notExportedQuery = array();
                    //rule bases: answers that ignore "position" - use the object field if there is one, otherwise
                    //remember the ids to detect identical pre / post answers
                    if( $position !== null )
                    {
                        $ids = array();
                        foreach( $result['data'] as $o )
                            $ids[] = isset($o['id']) ? (string)$o['id'] : md5(json_encode($o));
                        sort($ids);
                        $positionIds[$qkey][$position] = $ids;
                    }
                    foreach( $result['data'] as $obj )
                    {
                        if( $position !== null && isset($obj['position']) && is_string($obj['position'])
                            && in_array(strtolower($obj['position']), array('pre', 'post'), TRUE) && strtolower($obj['position']) !== $position )
                        {
                            $positionHasField[$qkey] = true;
                            continue;
                        }
                        if( $position !== null && isset($obj['position']) )
                            $positionHasField[$qkey] = true;
                        //owner: snippet, folder or device (a device is a folder of type cloud / on-prem)
                        if( isset($obj['snippet']) && $obj['snippet'] !== "" )
                            $ownerKey = "snippet:" . $obj['snippet'];
                        elseif( isset($obj['folder']) && $obj['folder'] !== "" )
                            $ownerKey = "folder:" . $obj['folder'];
                        elseif( isset($obj['device']) && $obj['device'] !== "" )
                            $ownerKey = "folder:" . $obj['device'];
                        else
                        {
                            //no owner field: kept at the queried container (cannot be attributed)
                            $ownerKey = $qkey;
                            // ( a firewall inherits without naming the owner: nothing every folder sees )
                            if( $class !== 'device' )
                                $namesByOwner[self::NO_OWNER][ isset($obj['name']) && is_scalar($obj['name']) ? "n:" . $obj['name'] : "i:" . ( isset($obj['id']) ? (string)$obj['id'] : md5( json_encode($obj) ) ) ] = true;
                            if( $mode == 'leaf' )
                                $this->configWarn( "config " . $name . ": object without folder / snippet field in the answer for " . $qkey . " - stored there" );
                        }
                        if( isset($ownerAlias[$ownerKey]) )
                        {
                            $aliasKey = $ownerKey . " -> " . $ownerAlias[$ownerKey];
                            $this->configStats['owner_aliases'][$aliasKey][$type['name']][ isset($obj['id']) ? (string)$obj['id'] : md5(json_encode($obj)) ] = true;
                            $ownerKey = $ownerAlias[$ownerKey];
                        }
                        $id = isset($obj['id']) ? (string)$obj['id'] : md5( json_encode($obj) );
                        $namesByOwner[$ownerKey][ isset($obj['name']) && is_scalar($obj['name']) ? "n:" . $obj['name'] : "i:" . $id ] = true;
                        if( $class === 'folder' )
                            $ownersByQuery[$qkey][$ownerKey] = true;

                        if( $ownerKey !== $qkey )
                        {
                            $this->configStats['inherited_by_owner'][$ownerKey][$type['name']] = true;
                            if( !isset($collected[$qkey][$name]['inherited']) )
                                $collected[$qkey][$name]['inherited'] = 0;
                            $collected[$qkey][$name]['inherited']++;
                        }
                        if( !isset($exported[$ownerKey]) && !isset($knownOwners[$ownerKey]) )
                        {
                            //owner unknown (e.g. folder "Shared"): keep the objects, they would be lost otherwise
                            $orphans[$ownerKey][$name][$id] = $obj;
                            $orphanSeen[$ownerKey][$qkey] = true;
                            continue;
                        }
                        if( !isset($exported[$ownerKey]) && isset($predefinedKept[$ownerKey])
                            && ( $ownerKey !== 'snippet:predefined' || in_array( $type['name'], self::PREDEFINED_KEPT_TYPES, TRUE ) ) )
                        {
                            $predefinedObjects[$ownerKey][$name]['queries'][$qkey] = true;
                            if( !isset($predefinedObjects[$ownerKey][$name]['seen'][$id]) )
                            {
                                $predefinedObjects[$ownerKey][$name]['seen'][$id] = true;
                                $predefinedObjects[$ownerKey][$name]['objects'][] = $obj;
                            }
                            continue;
                        }
                        if( !isset($exported[$ownerKey]) )
                        {
                            // a sync of some containers: what they inherit is as it is now as well - kept for the
                            // file of its owner (mergeConfigBase()); not rules (the rules of another folder are
                            // no object a rule names, and their order is the one of their own answer)
                            if( !empty($this->configOptions['base']) && $position === null )
                                $inherited[$ownerKey][$name][$id] = $obj;
                            $notExportedQuery[$ownerKey] = ( isset($notExportedQuery[$ownerKey]) ? $notExportedQuery[$ownerKey] : 0 ) + 1;
                            continue;
                        }
                        if( isset($collected[$ownerKey][$name]['seen'][$id]) )
                            continue;
                        $collected[$ownerKey][$name]['seen'][$id] = true;
                        $collected[$ownerKey][$name]['objects'][] = $obj;
                    }
                    foreach( $notExportedQuery as $owner => $n )
                        if( !isset($notExportedIds[$owner][$name]) || $notExportedIds[$owner][$name] < $n )
                            $notExportedIds[$owner][$name] = $n;
                    unset( $result );
                }
            }

            foreach( $positionIds as $qk => $byPos )
                if( isset($byPos['pre'], $byPos['post']) && count($byPos['pre']) > 0 && $byPos['pre'] === $byPos['post'] && !isset($positionHasField[$qk]) )
                {
                    $this->configStats['position_identical'][$type['name']][] = $qk;
                    $this->configWarn( "config " . $type['name'] . ": answers for pre and post of " . $qk . " are identical (" . count($byPos['pre']) . " rules) - the API seems to ignore 'position' here, both files contain the same rules" );
                }
            $this->configSay( "     " . $typeObjects . " objects received, " . round( microtime(TRUE) - $typeStart, 1 ) . "s, peak memory " . round( memory_get_peak_usage(TRUE) / 1048576 ) . " MB" );
            $result = compact( 'eligible', 'collected', 'predefinedObjects', 'orphans', 'orphanSeen', 'notExportedIds', 'typeQueries', 'typeObjects', 'inherited' );
            return $result;
        };

        // one type read: what it cost, its files
        $writeType = function( $type, $read ) use ( $a, &$orphans, &$orphanSeen, &$notExportedIds, &$unavailable, &$deviceParam, $predefinedKept )
        {
            foreach( array( 'orphans' => &$orphans, 'orphanSeen' => &$orphanSeen, 'notExportedIds' => &$notExportedIds ) as $k => &$all )
                foreach( $read[$k] as $owner => $byKey )
                    $all[$owner] = ( isset($all[$owner]) ? $all[$owner] : array() ) + $byKey;
            unset( $all );
            $eligible = $read['eligible'];
            $collected = $read['collected'];
            $predefinedObjects = $read['predefinedObjects'];
            foreach( $read['inherited'] as $owner => $byName )
                foreach( $byName as $n => $objs )
                    $this->configInherited[$owner][$n] = ( isset($this->configInherited[$owner][$n]) ? $this->configInherited[$owner][$n] : array() ) + $objs;

            //what each group of the config area costs (the config viewer shows it at the scope of the SCM import);
            //'seconds': below, when all types are read
            $g = $type['group'];
            if( !isset($this->configStats['by_group'][$g]) )
                $this->configStats['by_group'][$g] = array( 'types' => 0, 'seconds' => 0.0, 'api_queries' => 0, 'objects_received' => 0 );
            $this->configStats['by_group'][$g]['types']++;
            $this->configStats['by_group'][$g]['api_queries'] += $read['typeQueries'];
            $this->configStats['by_group'][$g]['objects_received'] += $read['typeObjects'];

            //one file per exported container and type
            foreach( $eligible as $ck => $c )
            {
                foreach( self::rulePositions($type, $c['kind']) as $position )
                {
                    $name = $type['name'] . ( $position !== null ? "-" . $position : "" );
                    $info = isset($collected[$ck][$name]) ? $collected[$ck][$name] : array();
                    $statuses = isset($info['status']) ? $info['status'] : array();
                    $paramName = $c['kind'] == 'snippet' ? 'snippet' : ( isset($deviceParam[$c['name']]) ? $deviceParam[$c['name']] : 'folder' );
                    $endpoint = array( 'area' => $a, 'order' => $type['order'], 'name' => $name, 'group' => $type['group'], 'container' => $c['name'], 'container_kind' => $c['kind'],
                        'category' => 'dependency', 'scope' => $c['kind'], 'optional' => true,
                        'url' => $type['path'] . "?" . $paramName . "=" . $c['name'] . ( $position !== null ? "&position=" . $position : "" ),
                        'depends_on' => array(), 'fetched_as' => 'selected' );

                    if( in_array('ok', $statuses, TRUE) )
                        $result = array( 'http_code' => 200, 'errors' => null );
                    elseif( count($statuses) > 0 && !in_array('error', $statuses, TRUE) )
                        $result = array( 'http_code' => 404, 'errors' => array( array( 'message' => 'unavailable' . ( isset($unavailable[$type['name'] . "|" . ( $c['kind'] == 'snippet' ? 'snippet' : ( $c['device'] ? 'device' : 'folder' ) )]) ? ' (first answer for ' . $unavailable[$type['name'] . "|" . ( $c['kind'] == 'snippet' ? 'snippet' : ( $c['device'] ? 'device' : 'folder' ) )] . ')' : '' ) ) ) );
                    else
                        $result = array( 'http_code' => 0, 'errors' => array( array( 'message' => count($statuses) == 0 ? 'not covered by a query' : implode("; ", array_slice( isset($info['errors']) ? $info['errors'] : array(), 0, 3 )) ) ) );

                    //status error without a query of its own (the type was given up): counted apart from the failed queries
                    if( $result['http_code'] === 0 && empty($info['sent']) )
                        $endpoint['not_queried'] = true;

                    $owned = $result['errors'] === null ? ( isset($info['objects']) ? $info['objects'] : array() ) : null;
                    $file = $a . "/" . $c['kind'] . "s/" . self::slug($c['name']) . "/" . sprintf("%02d", $type['order']) . "_" . $name . ".json";
                    $this->storeConfigResult( $endpoint, $file, $result, $owned, array( 'container' => $c['name'], 'container_kind' => $c['kind'],
                        'inherited_skipped' => isset($info['inherited']) ? $info['inherited'] : 0,
                        'source_queries' => isset($info['queries']) ? array_values(array_unique($info['queries'])) : array() ), true );

                    if( $owned !== null )
                    {
                        $this->configStats['containers'][$ck][$name] = count($owned);
                        $this->configStats['owned'][$name] = ( isset($this->configStats['owned'][$name]) ? $this->configStats['owned'][$name] : 0 ) + count($owned);
                    }
                }
            }

            //objects of predefined snippets the answers held: not in the manifest (compare / sync / change leave them
            //out - predefined content cannot be changed), read by in=scm-export:// (config viewer, scm_pa_xml_to_change.php)
            foreach( $predefinedObjects as $ownerKey => $byName )
                foreach( $byName as $name => $info )
                {
                    $sn = $predefinedKept[$ownerKey];
                    $this->writeJson( $a . "/snippets/" . self::slug($sn) . "/" . sprintf("%02d", $type['order']) . "_" . $name . ".json", array(
                        'endpoint' => $name, 'area' => $a, 'url' => $type['path'] . "?snippet=" . $sn, 'tsg_id' => $this->tsg,
                        'fetched_at' => date('c'), 'http_code' => 200, 'status' => 'ok', 'error' => null,
                        'container' => $sn, 'container_kind' => 'snippet', 'predefined' => true,
                        'fetched_as' => 'inherited - from the answers of the folders (predefined snippet, not queried)',
                        'source_queries' => array_keys($info['queries']), 'data' => $info['objects'] ) );
                    $this->configStats['predefined_snippets_inherited'][$ownerKey][$name] = count($info['objects']);
                }
        };

        $typesStart = microtime(TRUE);
        $this->configTypesParallel( $types, $readType, $writeType );
        // a sync (config-sync=): then the types the objects just read refer to, and theirs, until nothing new is
        // named - only types the base export has (the scope the tenant was read with)
        $this->configStats['followed'] = array();
        if( !empty($opt['follow']) )
        {
            $byName = array();
            foreach( self::getConfigTypes() as $t )
                $byName[$t['name']] = $t;
            $done = array_column( $types, 'name' );
            $inBase = !empty($opt['base']) ? self::configTypesOfExport( $opt['base'] ) : null;
            $batch = $done;
            $notInBase = array();
            while( count($batch) > 0 )
            {
                $more = array();
                foreach( $this->configUsedReferences( $batch ) as $n )
                {
                    if( in_array($n, $done, TRUE) || !isset($byName[$n]) || !empty($byName[$n]['heavy']) )
                        continue;
                    if( $inBase !== null && !in_array($n, $inBase, TRUE) )
                    {
                        $notInBase[$n] = TRUE;
                        continue;
                    }
                    $more[$byName[$n]['order']] = $byName[$n];
                }
                if( count($more) == 0 )
                    break;
                ksort( $more );
                $more = array_values( $more );
                $batch = array_column( $more, 'name' );
                PH::print_stdout( " - [config] sync: the objects read refer to: " . implode( ", ", $batch ) . " - read as well" );
                $this->configTypesParallel( $more, $readType, $writeType );
                $done = array_merge( $done, $batch );
                $types = array_merge( $types, $more );
                $this->configStats['followed'] = array_merge( $this->configStats['followed'], $batch );
            }
            if( count($notInBase) > 0 )
                PH::print_stdout( " - [config] sync: referred to, but not in the base export (not in the scope it was read with) - not read: " . implode( ", ", array_keys($notInBase) ) );
            $this->configStats['followed_not_in_base'] = array_keys( $notInBase );
        }
        $this->leaveOutInherited( $folderInfo );
        //the types run at the same time: the time of a group is its share of the API queries
        $seconds = microtime(TRUE) - $typesStart;
        foreach( isset($this->configStats['by_group']) ? $this->configStats['by_group'] : array() as $g => $v )
            $this->configStats['by_group'][$g]['seconds'] = round( $seconds * $v['api_queries'] / max( 1, $this->configStats['queries'] ), 1 );
        //in the order of the names, not of the answers
        foreach( array( 'leaf_check', 'server_error_types', 'position_identical', 'owner_aliases', 'inherited_by_owner' ) as $k )
            if( isset($this->configStats[$k]) )
            {
                foreach( $this->configStats[$k] as &$v )
                    if( is_array($v) && in_array( $k, array( 'owner_aliases', 'inherited_by_owner' ), TRUE ) )
                        ksort( $v );
                unset( $v );
                ksort( $this->configStats[$k] );
            }

        $this->configStats['owners_not_in_hierarchy'] = array();
        if( count($orphans) > 0 )
        {
            $out = array();
            foreach( $orphans as $owner => $byType )
            {
                //queried containers whose answer contained objects of this owner: shows where the owner sits
                //in the inheritance (e.g. only below "Prisma Access" or below "All")
                $seen = array_keys($orphanSeen[$owner]);
                sort($seen);
                $out[$owner]['_seen_in'] = $seen;
                foreach( $byType as $t => $objs )
                {
                    $out[$owner][$t] = array_values($objs);
                    $this->configStats['owners_not_in_hierarchy'][$owner][$t] = count($objs);
                }
            }
            $this->writeJson( $a . '/owners-not-in-hierarchy.json', $out );
        }
        if( count($this->configStats['predefined_snippets_inherited']) > 0 )
        {
            $parts = array();
            foreach( $this->configStats['predefined_snippets_inherited'] as $owner => $byType )
                $parts[] = substr($owner, 8) . " (" . array_sum($byType) . ")";
            PH::print_stdout( " - [config] predefined snippets, objects the folder answers hold - kept in snippets/: " . implode(", ", $parts) );
        }
        foreach( $notExportedIds as $owner => $byType )
        {
            $n = 0;
            foreach( $byType as $count )
                $n += $count;
            $this->configStats['owners_not_exported'][$owner] = $n;
        }
        // security profile sections the public API does not return (decoder, inline ML, inline cloud analysis,
        // rule action default, advanced DNS categories): internal UI API, stored in config/internal/<type>.json
        if( !isset($opt['internal']) || $opt['internal'] )
            $this->exportConfigInternal( $containers, $types );

        $this->configStats['http_requests'] = $this->connector->parallelRequests - $requestsBefore;
        $this->configStats['lists_read_again'] = property_exists($this->connector, 'incompleteListsReread') ? $this->connector->incompleteListsReread : 0;
        $this->configStats['parallel'] = $this->configParallel;
        $this->configStats['page_size'] = $this->configPageSize;
        $this->configStats['seconds'] = round( microtime(TRUE) - $configStart, 1 );
        PH::print_stdout( " - [config] " . $this->configStats['queries'] . " API queries (mode " . $mode . ", parallel " . $this->configParallel . ", page size " . $this->configPageSize . "), "
            . $this->configStats['skipped_unavailable'] . " skipped (type unavailable), " . $this->configStats['seconds'] . "s" );
    }

    /**
     * config types whose complete content comes from the internal UI API (/api/config/v9.2/Objects/<name>, PAN-OS
     * structure as JSON) - the public API lacks sections of them (SECURITY_PROFILES_public_vs_internal_api.md)
     */
    const CONFIG_INTERNAL_TYPES = array(
        'vulnerability-protection-profiles' => 'VulnerabilityProtectionSecurityProfiles',
        'wildfire-anti-virus-profiles' => 'WildFireAndAntivirusSecurityProfiles',
        'anti-spyware-profiles' => 'AntiSpywareSecurityProfiles',
        'dns-security-profiles' => 'DnsSecurityProfiles',
    );

    /**
     * internal UI API answers of the security profile types: one query per exported folder (the answer holds the
     * entries of the folder, its parents and attached snippets), then one per snippet with a profile no folder answer
     * holds (not attached to a folder), entries collected by @uuid (= id of the public API)
     * -> config/internal/<type>.json {host, folders, errors, data: [entries]}. Read by in=scm-export:// (the profile
     * is loaded complete) and by scm_pa_xml_to_change.php (changes of these sections -> _internal).
     */
    public function exportConfigInternal( $containers, $types )
    {
        $typeNames = array();
        foreach( $types as $t )
            $typeNames[$t['name']] = TRUE;
        $folders = array();
        foreach( $containers as $c )
            if( $c['kind'] == 'folder' && !$c['device'] && !isset($this->noConfigFolders[$c['name']]) )
                $folders[] = $c['name'];
        $this->configStats['internal'] = array();
        foreach( self::CONFIG_INTERNAL_TYPES as $type => $object )
        {
            if( !isset($typeNames[$type]) )
                continue;
            $start = microtime(TRUE);
            $byUuid = array();
            $errors = array();
            $queried = array();
            foreach( $folders as $folder )
            {
                $url = "https://" . $this->uiApiHost . "/api/config/v9.2/Objects/" . $object . "?" . http_build_query(
                    array( 'folder' => $folder, 'type' => in_array($folder, self::PA_DEPLOYMENT_FOLDERS, TRUE) ? 'cloud' : 'container' ), '', '&', PHP_QUERY_RFC3986 );
                $r = $this->fetchInternal( $url );
                $this->configStats['queries']++;
                if( $r['errors'] !== null )
                {
                    $errors[$folder] = $r['errors'];
                    // not reachable / not accepted (wrong region host, no permission): no further folders
                    if( count($queried) == 0 && in_array($r['http_code'], array(0, 401, 403, 404), TRUE) )
                        break;
                    // the host does not have the configuration of this tenant: the same answer for every folder
                    if( strpos( (string)json_encode( $r['errors'] ), 'ENOTFOUND paas-cfgserv' ) !== FALSE )
                        break;
                    continue;
                }
                $queried[] = $folder;
                foreach( (array)$r['data'] as $e )
                    if( is_array($e) && isset($e['@uuid']) && !isset($byUuid[$e['@uuid']]) )
                        $byUuid[$e['@uuid']] = $e;
            }
            // a snippet attached to no folder (or to a firewall only): its profiles are in no folder answer - asked with
            // snippet=<name> (folder=<name> is refused with HTTP 400), only the snippets with such a profile
            $queriedSnippets = array();
            if( count($queried) > 0 || count($errors) == 0 )
                foreach( $this->results as $res )
                {
                    $m = $res['meta'];
                    if( ( $m['area'] ?? '' ) !== self::AREA_CONFIG || ( $m['name'] ?? '' ) !== $type || ( $m['container_kind'] ?? '' ) !== 'snippet' || !is_array($res['data'] ?? null) )
                        continue;
                    $missing = array_filter( $res['data'], function( $o ) use ( $byUuid ) { return is_array($o) && isset($o['id']) && !isset($byUuid[$o['id']]); } );
                    if( count($missing) == 0 )
                        continue;
                    $r = $this->fetchInternal( "https://" . $this->uiApiHost . "/api/config/v9.2/Objects/" . $object . "?"
                        . http_build_query( array( 'snippet' => $m['container'], 'type' => 'snippet' ), '', '&', PHP_QUERY_RFC3986 ) );
                    $this->configStats['queries']++;
                    if( $r['errors'] !== null )
                    {
                        $errors["snippet " . $m['container']] = $r['errors'];
                        continue;
                    }
                    $queriedSnippets[] = $m['container'];
                    foreach( (array)$r['data'] as $e )
                        if( is_array($e) && isset($e['@uuid']) && !isset($byUuid[$e['@uuid']]) )
                            $byUuid[$e['@uuid']] = $e;
                }
            if( count($queried) + count($queriedSnippets) + count($errors) == 0 )
                continue;
            $this->writeJson( self::AREA_CONFIG . "/internal/" . $type . ".json", array(
                'source' => 'internal UI API', 'host' => $this->uiApiHost, 'object' => $object, 'fetched_at' => date('c'),
                'folders' => $queried, 'snippets' => $queriedSnippets, 'errors' => count($errors) > 0 ? $errors : null, 'data' => array_values($byUuid) ) );
            $this->configStats['internal'][$type] = array( 'entries' => count($byUuid), 'folders' => count($queried), 'snippets' => count($queriedSnippets), 'errors' => count($errors) );
            PH::print_stdout( " - [config internal] " . $type . " ... " . count($byUuid) . " entr" . ( count($byUuid) == 1 ? "y" : "ies" )
                . " from " . count($queried) . " folder(s)" . ( count($queriedSnippets) > 0 ? " and " . count($queriedSnippets) . " snippet(s) in no folder answer" : "" ) . ( count($errors) > 0 ? ", " . count($errors) . " error(s) (host " . $this->uiApiHost
                . " - region specific host: ui-api-host=<host>; config-internal=no to skip): " . substr( PanSCMAPIConnector::errorText( reset( $errors ) ), 0, 300 ) : "" ) . ", " . round( microtime(TRUE) - $start, 1 ) . "s" );
        }
    }

    /** @var int config area: concurrent requests (config-parallel=) */
    public $configParallel = 16;

    /** config area: requests in parallel after HTTP 429 (rate limit) - configParallel drops to this once */
    const CONFIG_PARALLEL_AFTER_429 = 8;

    /** config area: a type whose first queries all answer HTTP 5xx is not queried further */
    const CONFIG_SERVER_ERROR_ABORT = 8;

    /** @var int config area: seconds before such a type is asked again (one folder, one snippet, one firewall) - given up only
     *  if none of them answers */
    public $configServerErrorWait = 5;

    /** waits; the types read at the same time go on meanwhile (fiber of configTypesParallel()) */
    private function configWait( $seconds )
    {
        $until = microtime(TRUE) + $seconds;
        while( microtime(TRUE) < $until )
        {
            usleep( 20000 );
            if( $this->configTypesRunning > 1 && Fiber::getCurrent() !== null )
                Fiber::suspend();
        }
    }

    /** @var int HTTP 429 answers of the connector seen by the config area */
    private $rateLimitSeen = 0;
    /** @var int config area: page size (config-page-size=; the configuration API answers up to 10000 entries per page) */
    public $configPageSize = 10000;

    /**
     * config queries: in parallel (curl_multi) or, with config-parallel=1, one after the other
     * @param string[] $urls key => url
     */
    /**
     * leaf count check of one type / position, in rounds: the folders in between (not device, not read directly,
     * covered by a leaf query that answered) - "total" of their answer (asked once) against the number of names of the
     * owners they see: the folders and snippets of the inheritance chain, the predefined owners, objects without
     * owner, snippets attached nowhere, owners outside the hierarchy every folder answer holds - and every owner the
     * direct answer of a folder above held (what a folder sees, the folders below it inherit: e.g. predefined
     * snippets that only the answers of All and the folders in between show). A name is counted once (the nearer
     * scope shadows the others). Of the folders with another count only the topmost ones are returned (to be read
     * directly); the next round counts again with what they held. An empty answer: the check is done (printed once).
     * Returns key => ['container' => ..., 'url' => ...]
     */
    private function leafCheckQueries( $type, $position, $name, $eligible, $posQueries, $collected, $namesByOwner, $folderInfo, $hierarchy, $ownersByQuery, &$state )
    {
        $read = array();
        foreach( $posQueries as $pq )
            $read[$pq['container']['kind'] . ":" . $pq['container']['name']] = true;
        $global = self::PREDEFINED_OWNERS;
        $global[] = self::NO_OWNER;
        foreach( $hierarchy['snippets'] as $sn )
            if( empty($sn['attached_to']) )
                $global[] = "snippet:" . $sn['name'];
        //owners outside the hierarchy (predefined entries under another owner name) that the answer of every folder
        //query holds: visible everywhere
        $inHierarchy = array();
        foreach( $hierarchy['folders'] as $f )
            $inHierarchy["folder:" . $f['name']] = true;
        foreach( $hierarchy['snippets'] as $sn )
            $inHierarchy["snippet:" . $sn['name']] = true;
        $common = null;
        foreach( $ownersByQuery as $owners )
        {
            $outside = array_diff_key( $owners, $inHierarchy );
            $common = $common === null ? $outside : array_intersect_key( $common, $outside );
        }
        foreach( array_keys( $common !== null ? $common : array() ) as $o )
            $global[] = $o;

        $chainOf = function( $folder ) use ( $folderInfo ) {
            return isset($folderInfo[$folder]) ? $folderInfo[$folder]['inheritance_chain'] : array( array( 'kind' => 'folder', 'name' => $folder ) );
        };

        $candidates = array();
        $expected = array();
        foreach( $eligible as $fck => $fc )
        {
            if( $fc['kind'] !== 'folder' || !empty($fc['device']) || isset($read[$fck]) || isset($this->noConfigFolders[$fc['name']]) )
                continue;
            if( !in_array( $position, self::rulePositions($type, 'folder'), TRUE ) )
                continue;
            $st = isset($collected[$fck][$name]['status']) ? $collected[$fck][$name]['status'] : array();
            if( !in_array('ok', $st, TRUE) )
                continue;
            $owners = $global;
            foreach( $chainOf($fc['name']) as $level )
            {
                $owners[] = $level['kind'] . ":" . $level['name'];
                //what the direct answer of a folder above held, this folder inherits
                $lk = "folder:" . $level['name'];
                if( $level['kind'] === 'folder' && $lk !== $fck && isset($read[$lk]) && isset($ownersByQuery[$lk]) )
                    foreach( array_keys($ownersByQuery[$lk]) as $o )
                        $owners[] = $o;
            }
            $names = array();
            foreach( array_unique($owners) as $o )
                if( isset($namesByOwner[$o]) )
                    $names += $namesByOwner[$o];
            $expected[$fck] = count($names);
            $candidates[$fck] = $type['path'] . "?folder=" . rawurlencode($fc['name']) . ( $position !== null ? "&position=" . $position : "" );
            $state['checked'][$fck] = true;
        }

        //"total" of every folder once
        $ask = array_diff_key( $candidates, $state['totals'] );
        if( count($ask) > 0 )
            foreach( $this->fetchConfigTotals( $ask ) as $fck => $t )
                $state['totals'][$fck] = $t !== null && $t['errors'] === null && $t['total'] !== null ? (int)$t['total'] : FALSE;

        $differ = array();
        foreach( $candidates as $fck => $u )
        {
            $t = isset($state['totals'][$fck]) ? $state['totals'][$fck] : FALSE;
            if( $t !== FALSE && $t === $expected[$fck] )
                continue;
            $differ[$fck] = $t === FALSE ? "no count" : $t . " <> " . $expected[$fck];
        }
        //only the topmost: a folder below another folder with another count is counted again after that one was read
        $direct = array();
        foreach( $differ as $fck => $why )
        {
            $topmost = true;
            foreach( $chainOf($eligible[$fck]['name']) as $level )
                if( $level['kind'] === 'folder' && "folder:" . $level['name'] !== $fck && isset($differ["folder:" . $level['name']]) )
                    $topmost = false;
            if( !$topmost )
                continue;
            $direct[$fck] = array( 'container' => $eligible[$fck], 'url' => $candidates[$fck] );
            $state['direct'][$fck] = true;
            $state['differs'][] = $eligible[$fck]['name'] . " (" . $why . ")";
        }

        if( count($direct) == 0 && count($state['checked']) > 0 )
        {
            $n = count($state['checked']);
            $d = count($state['direct']);
            $this->configStats['leaf_check'][$name] = array( 'checked' => $n, 'complete' => $n - $d, 'queried_directly' => array_keys($state['direct']) );
            $this->configSay( "     leaf check: " . $n . " folder(s) in between, " . ( $n - $d ) . " complete by count"
                . ( $d ? ", " . $d . " queried directly - count differs: " . implode(", ", $state['differs']) : "" ) );
        }
        return $direct;
    }

    /** "total" of list queries: only the first page with one entry */
    private function fetchConfigTotals( $urls )
    {
        if( method_exists($this->connector, 'getSCMResourceAllParallel') )
        {
            $results = $this->connector->getSCMResourceAllParallel( $urls, 1, $this->configParallel, TRUE );
            $this->rateLimitCheck();
            return $results;
        }
        $results = array();
        foreach( $urls as $k => $u )
            $results[$k] = $this->connector->getSCMResourceAll( $u, 1 );
        return $results;
    }

    private function fetchConfigQueries( $urls )
    {
        if( count($urls) == 0 )
            return array();
        if( $this->configParallel > 1 && method_exists($this->connector, 'getSCMResourceAllParallel') )
            $results = $this->connector->getSCMResourceAllParallel( $urls, $this->configPageSize, $this->configParallel );
        else
        {
            $results = array();
            foreach( $urls as $k => $u )
                $results[$k] = $this->connector->getSCMResourceAll( $u, $this->configPageSize );
        }
        $this->rateLimitCheck();
        return $results;
    }

    /** HTTP 429 (rate limit): fewer requests in parallel for the rest of the export (once) */
    private function rateLimitCheck()
    {
        $seen = property_exists($this->connector, 'rateLimitedAnswers') ? (int)$this->connector->rateLimitedAnswers : 0;
        if( $seen > $this->rateLimitSeen && $this->configParallel > self::CONFIG_PARALLEL_AFTER_429 )
        {
            $this->configSay( "     ! HTTP 429 (rate limit): " . $this->configParallel . " -> " . self::CONFIG_PARALLEL_AFTER_429 . " requests in parallel for the rest of the export" );
            $this->configWarn( "config: HTTP 429 (rate limit) - requests in parallel lowered from " . $this->configParallel . " to " . self::CONFIG_PARALLEL_AFTER_429 );
            $this->configStats['parallel_lowered'] = array( 'from' => $this->configParallel, 'to' => self::CONFIG_PARALLEL_AFTER_429 );
            $this->configParallel = self::CONFIG_PARALLEL_AFTER_429;
        }
        $this->rateLimitSeen = $seen;
        $this->configStats['rate_limited_answers'] = $seen;
    }

    /** config area: types read at the same time; the API queries of all of them together stay within configParallel */
    const CONFIG_TYPES_PARALLEL = 8;
    /** config area: types read and not written yet (a slow type before them) - no further ones are started above this */
    const CONFIG_TYPES_WAITING = 24;

    /** @var int config area: types read at the moment */
    private $configTypesRunning = 1;
    /** @var stdClass|null the type that runs at the moment: its console lines and warnings (written in the order of the types) */
    private $configJob = null;

    private function configSay( $text )
    {
        if( $this->configJob !== null )
            $this->configJob->out[] = $text;
        else
            PH::print_stdout( $text );
    }

    private function configWarn( $text )
    {
        if( $this->configJob !== null )
            $this->configJob->warnings[] = $text;
        else
            $this->warnings[] = $text;
    }

    /**
     * reads several types at the same time: $read( type ) runs in a fiber, the connector suspends it while its requests
     * are on the way (PanSCMAPIConnector::getSCMResourceAllParallel()). $write( type, result ) is called in the order of
     * $types. The first type runs alone: it finds the folders without configuration, the others leave them out then.
     * config-parallel=1: one type after the other.
     */
    private function configTypesParallel( $types, $read, $write )
    {
        $types = array_values( $types );
        $jobs = array();
        $next = 0;         // type to start
        $toWrite = 0;      // type to write
        $slots = $this->configParallel > 1 ? self::CONFIG_TYPES_PARALLEL : 1;
        while( $toWrite < count($types) )
        {
            $running = array();
            foreach( $jobs as $i => $job )
                if( !$job->fiber->isTerminated() )
                    $running[$i] = $job;
            while( $next < count($types) && count($running) < ( $toWrite == 0 ? 1 : $slots ) && count($jobs) < $slots + self::CONFIG_TYPES_WAITING )
            {
                $job = new stdClass();
                $job->fiber = new Fiber( $read );
                $job->out = array();
                $job->warnings = array();
                $jobs[$next] = $job;
                $running[$next] = $job;
                $next++;
            }
            $this->configTypesRunning = count($running);
            $ended = FALSE;
            foreach( $running as $i => $job )
            {
                $this->configJob = $job;
                try
                {
                    if( !$job->fiber->isStarted() )
                        $job->fiber->start( $types[$i] );
                    else
                        $job->fiber->resume();
                }
                finally
                {
                    $this->configJob = null;
                }
                if( $job->fiber->isTerminated() )
                    $ended = TRUE;
            }
            while( isset($jobs[$toWrite]) && $jobs[$toWrite]->fiber->isTerminated() )
            {
                $job = $jobs[$toWrite];
                unset( $jobs[$toWrite], $running[$toWrite] );
                foreach( $job->out as $text )
                    PH::print_stdout( $text );
                foreach( $job->warnings as $text )
                    $this->warnings[] = $text;
                $result = $job->fiber->getReturn();
                if( $result !== null )
                    $write( $types[$toWrite], $result );
                unset( $job, $result );
                $toWrite++;
            }
            //every type waits for answers
            if( !$ended && count($running) > 0 && method_exists($this->connector, 'waitForAnswers') )
                $this->connector->waitForAnswers();
        }
        $this->configTypesRunning = 1;
    }

    /** @var string[] warnings of exportConfig() */
    public $warnings = array();

    /**
     * types SCM does not list for a firewall ("ethernet-interface param missing", HTTP 400 for every firewall - the published
     * API description names the parameter "device" nevertheless): only folders and snippets are asked. The subinterfaces of a
     * firewall are in the answer for its ethernet / aggregate interfaces (layer2 / layer3, "units").
     */
    const CONFIG_NOT_FOR_DEVICES = array( 'layer2-subinterfaces', 'layer3-subinterfaces' );

    /**
     * Prisma Access folders: network / identity / device types are exported by the PA areas
     */
    public static function configTypeEligible( $container, $type )
    {
        if( $container['kind'] == 'folder' && in_array($container['name'], self::PA_FOLDERS, TRUE)
            && in_array($type['group'], array('network', 'identity', 'device'), TRUE) )
            return false;
        if( !empty($container['device']) && in_array($type['name'], self::CONFIG_NOT_FOR_DEVICES, TRUE) )
            return false;
        return true;
    }

    /**
     * every container is queried and covers itself
     */
    /**
     * NGFW device folder (name = serial)? Prisma Access deployments (Mobile Users GlobalProtect / Explicit Proxy,
     * Remote Networks, Service Connections) are folders of a type other than "container" as well, but hold
     * configuration and are always exported.
     */
    public static function isDeviceFolder( $f )
    {
        $type = isset($f['type']) ? $f['type'] : null;
        if( $type === null || $type === '' || $type === 'container' )
            return false;
        if( isset($f['device']) )
            return true;    // matched in the device inventory
        if( in_array( $f['name'], self::PA_DEPLOYMENT_FOLDERS, TRUE ) || stripos((string)$type, 'cloud') !== FALSE )
            return false;
        //remaining types (on-prem, ngfw ...): device folder
        return true;
    }

    /** Prisma Access deployment folders (folder type is not "container") */
    const PA_DEPLOYMENT_FOLDERS = array( 'Mobile Users', 'Mobile Users Explicit Proxy', 'Remote Networks', 'Service Connections',
        'mobile-users-gp', 'mobile-users-ep', 'remote-networks', 'service-connections' );

    /**
     * rule base positions of a config type: folders pre / post, snippets have one rule base (null = no position);
     * without container kind: every position used by any container
     */
    public static function rulePositions( $type, $kind = null )
    {
        if( empty($type['position']) )
            return array( null );
        if( $kind === 'snippet' )
            return array( null );
        if( $kind === null )
            return array( 'pre', 'post', null );
        return array( 'pre', 'post' );
    }

    public static function queryPlanAll( $eligible )
    {
        $plan = array();
        foreach( $eligible as $ck => $c )
            $plan[] = array( 'container' => $c, 'covers' => array( $ck ) );
        return $plan;
    }

    /**
     * the answer for a folder contains the objects of its parent folders and of their attached snippets:
     * query only the deepest eligible (non device) folders - they cover their ancestors and the snippets attached
     * on the way; device folders and snippets that are not covered are queried as well
     */
    public static function queryPlanLeaf( $eligible, $folderInfo, $coverSnippets = true )
    {
        $folders = array();
        $devices = array();
        $snippets = array();
        foreach( $eligible as $ck => $c )
        {
            if( $c['kind'] == 'snippet' )
                $snippets[$ck] = $c;
            elseif( $c['device'] )
                $devices[$ck] = $c;
            else
                $folders[$ck] = $c;
        }

        //a folder is a leaf if no other eligible folder has it in its path
        $hasEligibleDescendant = array();
        foreach( $folders as $ck => $c )
        {
            $path = isset($folderInfo[$c['name']]) ? $folderInfo[$c['name']]['path'] : array( $c['name'] );
            foreach( $path as $ancestor )
                if( $ancestor !== $c['name'] )
                    $hasEligibleDescendant[$ancestor] = true;
        }

        $plan = array();
        $covered = array();
        foreach( $folders as $ck => $c )
        {
            if( isset($hasEligibleDescendant[$c['name']]) )
                continue;
            $covers = array();
            $chain = isset($folderInfo[$c['name']]) ? $folderInfo[$c['name']]['inheritance_chain'] : array( array( 'kind' => 'folder', 'name' => $c['name'] ) );
            foreach( $chain as $level )
            {
                $lk = $level['kind'] . ":" . $level['name'];
                if( $level['kind'] == 'snippet' && !$coverSnippets )
                    continue;
                if( isset($eligible[$lk]) && !( $level['kind'] == 'folder' && isset($devices[$lk]) ) )
                {
                    $covers[] = $lk;
                    $covered[$lk] = true;
                }
            }
            $plan[] = array( 'container' => $c, 'covers' => array_values(array_unique($covers)) );
        }
        //folders not covered (should not happen) and device folders: own query
        foreach( $folders as $ck => $c )
            if( !isset($covered[$ck]) )
            {
                $plan[] = array( 'container' => $c, 'covers' => array( $ck ) );
                $covered[$ck] = true;
            }
        foreach( $devices as $ck => $c )
            $plan[] = array( 'container' => $c, 'covers' => array( $ck ) );
        foreach( $snippets as $ck => $c )
            if( !isset($covered[$ck]) )
                $plan[] = array( 'container' => $c, 'covers' => array( $ck ) );
        return $plan;
    }

    /**
     * what a folder or firewall only inherits is no object of it: the copies the answers held without naming the owner are
     * taken out of its files (SCMInheritedObjects) - for every type, when all types are read
     */
    private function leaveOutInherited( array $folderInfo )
    {
        $byType = array();
        $keyOf = array();
        foreach( $this->results as $key => $r )
            if( $r['meta']['area'] === self::AREA_CONFIG && isset( $r['meta']['container'] ) && is_array( $r['data'] ) )
            {
                $c = $r['meta']['container_kind'] . ":" . $r['meta']['container'];
                $byType[$r['meta']['name']][$c] = $r['data'];
                $keyOf[$r['meta']['name']][$c] = $key;
            }
        $subs = array();
        foreach( array( 'layer2-subinterfaces', 'layer3-subinterfaces' ) as $t )
            foreach( $byType[$t] ?? array() as $c => $list )
                $subs[$c] = array_merge( $subs[$c] ?? array(), $list );
        $above = function( $name ) use ( $folderInfo ) {
            $out = array();
            foreach( $folderInfo[$name]['inheritance_chain'] ?? array() as $level )
                if( $level['kind'] === 'folder' && $level['name'] !== $name )
                    $out[] = $level['name'];
            return $out;
        };
        $all = array();
        foreach( $byType as $name => $held )
            foreach( SCMInheritedObjects::inherited( (string)$name, $held, $above, $subs ) as $c => $which )
            {
                $key = $keyOf[$name][$c];
                $data = array_values( array_diff_key( $held[$c], $which ) );
                $this->results[$key]['data'] = $data;
                $this->results[$key]['meta']['count'] = count( $data );
                $this->configStats['containers'][$c][$name] = count( $data );
                $this->configStats['owned'][$name] -= count( $which );
                $all[$name] = ( $all[$name] ?? 0 ) + count( $which );
                $file = $this->results[$key]['meta']['file'];
                $j = json_decode( (string)file_get_contents( $this->exportDir . "/" . $file ), TRUE );
                $j['inherited_skipped'] = (int)( $j['inherited_skipped'] ?? 0 ) + count( $which );
                $j['data'] = $data;
                $this->writeJson( $file, $j );
            }
        $this->configStats['inherited_copies'] = $all;
        if( count( $all ) )
            PH::print_stdout( " - [config] inherited from a folder above, not written again below it: " . array_sum( $all ) . " object(s) of " . count( $all ) . " type(s)" );
    }

    /** @var array statistics of exportConfig() */
    public $configStats = null;

    private function storeConfigResult( $endpoint, $file, $result, $data, $extra = array(), $quiet = false )
    {
        $meta = $endpoint;
        $meta['file'] = $file;
        $meta['http_code'] = $result['http_code'];
        $meta['fetched_at'] = date('c');
        if( $result['errors'] !== null && !empty($endpoint['optional']) && in_array($result['http_code'], array(401, 403, 404), TRUE) )
        {
            $meta['status'] = 'unavailable';
            $meta['error'] = self::errorMessage($result['errors']);
        }
        elseif( $result['errors'] !== null )
        {
            $meta['status'] = 'error';
            $meta['error'] = self::errorMessage($result['errors']);
            if( !$quiet )
                PH::print_stdout( "     x ERROR " . $endpoint['name'] . ": " . $meta['error'] );
        }
        else
        {
            $meta['status'] = 'ok';
            $meta['count'] = is_array($data) ? count($data) : null;
        }

        $this->writeJson( $file, array_merge( array(
            'endpoint' => $endpoint['name'], 'area' => $endpoint['area'], 'url' => $endpoint['url'], 'tsg_id' => $this->tsg,
            'fetched_at' => $meta['fetched_at'], 'http_code' => $result['http_code'], 'status' => $meta['status'],
            'error' => isset($meta['error']) ? $result['errors'] : null ), $extra, array( 'data' => $data ) ) );

        $key = isset($endpoint['container']) ? $endpoint['area'] . "/" . $endpoint['container_kind'] . ":" . $endpoint['container'] . "/" . $endpoint['name'] : self::key($endpoint['area'], $endpoint['name']);
        $this->results[$key] = array( 'meta' => $meta, 'data' => $data );
    }

    public function buildConfigSummary()
    {
        if( !$this->hasArea(self::AREA_CONFIG) || $this->configHierarchy === null )
            return null;
        $owned = $this->configStats['owned'];
        ksort($owned);
        $unavailableTypes = array();
        foreach( $this->results as $r )
        {
            if( $r['meta']['area'] == self::AREA_CONFIG && isset($r['meta']['container']) && $r['meta']['status'] == 'unavailable' )
                $unavailableTypes[$r['meta']['name']] = true;
        }
        return array(
            'files' => array( self::AREA_CONFIG . '/hierarchy.json', self::AREA_CONFIG . '/hierarchy.txt' ),
            'folders' => count($this->configHierarchy['folders']),
            'snippets' => count($this->configHierarchy['snippets']),
            'containers_exported' => array_keys($this->configStats['containers']),
            'owned_objects_by_type' => $owned,
            'owned_objects_by_container' => $this->configStats['containers'],
            'owners_not_exported' => $this->configStats['owners_not_exported'],
            'predefined_snippets_inherited' => isset($this->configStats['predefined_snippets_inherited']) ? $this->configStats['predefined_snippets_inherited'] : array(),
            'types_unavailable' => array_keys($unavailableTypes),
            'folders_without_configuration' => array_keys($this->noConfigFolders),
            'position_identical' => isset($this->configStats['position_identical']) ? $this->configStats['position_identical'] : array(),
            'owner_aliases' => self::countAliases( isset($this->configStats['owner_aliases']) ? $this->configStats['owner_aliases'] : array() ),
            'owners_not_in_hierarchy' => isset($this->configStats['owners_not_in_hierarchy']) ? $this->configStats['owners_not_in_hierarchy'] : array(),
            'types_skipped_heavy' => isset($this->configStats['skipped_heavy']) ? $this->configStats['skipped_heavy'] : array(),
            'devices' => $this->buildDeviceSummary(),
            'mode' => $this->configStats['mode'],
            'leaf_check' => isset($this->configStats['leaf_check']) ? $this->configStats['leaf_check'] : array(),
            'server_error_types' => isset($this->configStats['server_error_types']) ? $this->configStats['server_error_types'] : array(),
            'rate_limited_answers' => isset($this->configStats['rate_limited_answers']) ? $this->configStats['rate_limited_answers'] : 0,
            'parallel_lowered' => isset($this->configStats['parallel_lowered']) ? $this->configStats['parallel_lowered'] : null,
            'lists_read_again' => isset($this->configStats['lists_read_again']) ? $this->configStats['lists_read_again'] : 0,
            'api_queries' => $this->configStats['queries'],
            'skipped_unavailable' => $this->configStats['skipped_unavailable'],
            'http_requests' => isset($this->configStats['http_requests']) ? $this->configStats['http_requests'] : null,
            'parallel' => isset($this->configStats['parallel']) ? $this->configStats['parallel'] : null,
            'page_size' => isset($this->configStats['page_size']) ? $this->configStats['page_size'] : null,
            'seconds' => isset($this->configStats['seconds']) ? $this->configStats['seconds'] : null,
            'by_group' => isset($this->configStats['by_group']) ? $this->configStats['by_group'] : array(),
            'warnings' => array_values( array_unique($this->warnings) ),
            'options' => $this->configOptions,
        );
    }

    /**
     * area/endpoint list in import order; config: hierarchy, then every type (per container)
     */
    public function buildImportOrder()
    {
        $order = array();
        foreach( $this->getEndpoints() as $e )
        {
            if( $e['area'] == self::AREA_CONFIG )
                continue;
            if( $e['category'] == 'dependency' && $e['fetched_as'] == 'selected' )
                $order[] = self::key($e['area'], $e['name']);
        }
        if( $this->hasArea(self::AREA_CONFIG) )
        {
            $config = array( 'config/folders', 'config/snippets' );
            $types = self::configTypesForScope( isset($this->configOptions['scope']) ? $this->configOptions['scope'] : null );
            if( $this->configOptions['types'] !== null )
                $types = array_filter( $types, function($t){ return in_array($t['name'], $this->configOptions['types'], TRUE); } );
            foreach( $types as $t )
            {
                if( !empty($t['position']) )
                {
                    //snippet rule base (no position), then folder pre / post
                    $config[] = 'config/' . $t['name'];
                    $config[] = 'config/' . $t['name'] . '-pre';
                    $config[] = 'config/' . $t['name'] . '-post';
                }
                else
                    $config[] = 'config/' . $t['name'];
            }
            //config right after infra
            $pos = 0;
            foreach( $order as $i => $k )
                if( strpos($k, self::AREA_INFRA . '/') === 0 )
                    $pos = $i + 1;
            array_splice( $order, $pos, 0, $config );
        }
        return array_values($order);
    }

    ////////////////////////////////////////////////////////////////////////////////
    // devices (/config/setup/v1/devices)

    /** @var array devices of the last exportConfig() */
    public $configDevices = array();

    const DEVICE_CSV_COLUMNS = array( 'serial_number', 'name', 'display_name', 'hostname', 'model', 'family', 'type', 'folder',
        'snippets', 'labels', 'is_connected', 'connected_since', 'last_disconnect_time', 'ip_address', 'ipV6_address',
        'mac_address', 'software_version', 'app_version', 'threat_version', 'anti_virus_version', 'wf_ver', 'url_db_ver',
        'ha_state', 'ha_peer_serial', 'ha_peer_state', 'license_match', 'device_only', 'description' );

    /**
     * license authcodes are not written to disk
     */
    public static function stripDeviceSecrets( $devices )
    {
        foreach( $devices as &$d )
        {
            foreach( array('installed_licenses', 'available_licenses') as $f )
            {
                if( !isset($d[$f]) || !is_array($d[$f]) )
                    continue;
                foreach( $d[$f] as &$lic )
                    if( is_array($lic) && array_key_exists('authcode', $lic) && $lic['authcode'] !== null && $lic['authcode'] !== "" )
                        $lic['authcode'] = self::REDACTED;
                unset($lic);
            }
        }
        unset($d);
        return $devices;
    }

    public function writeDevicesCSV( $devices )
    {
        $fh = fopen( $this->exportDir . "/" . self::AREA_CONFIG . "/devices.csv", "w" );
        fputcsv( $fh, self::DEVICE_CSV_COLUMNS, ',', '"', '' );
        $rows = '';
        foreach( $devices as $d )
        {
            $line = array();
            foreach( self::DEVICE_CSV_COLUMNS as $c )
            {
                $v = self::get($d, $c);
                if( is_array($v) )
                    $v = implode(" | ", array_map( function($x){ return is_array($x) ? json_encode($x) : (string)$x; }, $v ));
                elseif( is_bool($v) )
                    $v = $v ? "true" : "false";
                $line[] = $v;
            }
            fputcsv( $fh, $line, ',', '"', '' );
            $rows .= '<tr>';
            foreach( $line as $v )
                $rows .= '<td>' . htmlspecialchars( (string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' ) . '</td>';
            $rows .= "</tr>\n";
        }
        fclose( $fh );

        // the same list for Excel: opened from a CSV file, a serial number loses its leading zeros
        if( !class_exists( 'ZipArchive' ) )
            return;
        require_once dirname(__FILE__) . '/../../../../lib/ExportToHtmlHelper.php';
        $json = PH::$JSON_OUT;
        file_put_contents( $this->exportDir . "/" . self::AREA_CONFIG . "/devices.xlsx",
            ExportToHtmlHelper::fileContent( 'devices.xlsx', '<th>' . implode( '</th><th>', self::DEVICE_CSV_COLUMNS ) . '</th>', $rows ) );
        PH::$JSON_OUT = $json;
    }

    public function buildDeviceSummary()
    {
        $devices = $this->configDevices;
        if( count($devices) == 0 )
            return null;
        $byModel = array();
        $byFolder = array();
        $connected = array();
        $disconnected = array();
        $ha = array();
        $withoutFolder = array();
        $folderNames = array();
        foreach( (array)( $this->configHierarchy !== null ? $this->configHierarchy['folders'] : array() ) as $f )
            $folderNames[$f['name']] = true;
        $serials = array();
        foreach( $devices as $d )
            $serials[(string)self::firstOf($d, array('serial_number', 'name'))] = true;
        foreach( $devices as $d )
        {
            $serial = (string)self::firstOf($d, array('serial_number', 'name'));
            $model = (string)self::get($d, 'model', '?');
            $folder = self::get($d, 'folder');
            $byModel[$model] = ( isset($byModel[$model]) ? $byModel[$model] : 0 ) + 1;
            $fk = $folder === null || $folder === "" ? '(none)' : (string)$folder;
            $byFolder[$fk][] = $serial;
            if( self::get($d, 'is_connected') === true )
                $connected[] = $serial;
            else
                $disconnected[] = $serial;
            $peer = self::get($d, 'ha_peer_serial');
            //standalone devices report "unknown" / "none"
            if( $peer !== null && !in_array( strtolower(trim((string)$peer)), array('', 'unknown', 'none', 'n/a', 'na', '-'), TRUE ) )
            {
                $pair = array( $serial, (string)$peer . ( isset($serials[(string)$peer]) ? '' : ' (not in tenant)' ) );
                sort($pair);
                $ha[ implode(" / ", $pair) ] = true;
            }
            if( $folder === null || $folder === "" || ( count($folderNames) > 0 && !isset($folderNames[$folder]) && !isset($folderNames[$serial]) ) )
                $withoutFolder[] = $serial;
        }
        ksort($byModel);
        ksort($byFolder);
        return array(
            'files' => array( self::AREA_CONFIG . '/03_devices.json', self::AREA_CONFIG . '/devices.csv', self::AREA_CONFIG . '/devices.xlsx' ),
            'total' => count($devices),
            'connected' => count($connected),
            'disconnected' => $disconnected,
            'by_model' => $byModel,
            'by_folder' => $byFolder,
            'ha_pairs' => array_keys($ha),
            'without_folder' => $withoutFolder,
        );
    }

    ////////////////////////////////////////////////////////////////////////////////
    // prisma browser / iam

    public function buildPrismaBrowserSummary()
    {
        if( !$this->hasArea(self::AREA_PB) )
            return null;
        $policy = function( $name ){
            $data = $this->singleData($name, self::AREA_PB);
            if( $data === null )
                return null;
            $rules = self::firstOf($data, array('rules', 'policy.rules'));
            $sections = self::firstOf($data, array('sections', 'policy.sections'));
            return array( 'rules' => is_array($rules) ? count($rules) : null, 'sections' => is_array($sections) ? count($sections) : null );
        };
        return array(
            'user_groups' => count( $this->listData('user-groups', self::AREA_PB) ),
            'device_groups' => count( $this->listData('device-groups', self::AREA_PB) ),
            'applications' => count( $this->listData('applications', self::AREA_PB) ),
            'application_groups' => count( $this->listData('application-groups', self::AREA_PB) ),
            'policy_sign_in' => $policy('policy-sign-in'),
            'policy_access_and_data' => $policy('policy-access-and-data'),
            'policy_security' => $policy('policy-security'),
            'policy_customization' => $policy('policy-customization'),
            'pending_changes' => count( $this->listData('pending-changes', self::AREA_PB) ),
        );
    }

    const IAM_POLICY_COLUMNS = array( 'principal', 'principal_type', 'role', 'resource', 'principal_new', 'resource_new' );

    /**
     * iam/access-policies.csv: one row per access policy, *_new columns to fill in for the target tenant
     */
    /**
     * principal_type of the access policy; if the API does not return one: derived from the principal
     * (service accounts end with .iam.panserviceaccount.com)
     */
    public static function iamPrincipalType( $policy, $principal )
    {
        $t = self::firstOf($policy, array('principal_type', 'type'));
        if( is_string($t) && $t !== '' )
            return $t;
        if( !is_string($principal) || $principal === '' )
            return '';
        if( substr($principal, -strlen('.iam.panserviceaccount.com')) === '.iam.panserviceaccount.com' )
            return 'service_account';
        if( strpos($principal, '@') !== FALSE )
            return 'user';
        return '';
    }

    /**
     * unavailable endpoints, once per area/endpoint; config types with the number of containers
     */
    public static function countAliases( $aliases )
    {
        $out = array();
        foreach( $aliases as $k => $byType )
            foreach( $byType as $t => $ids )
                $out[$k][$t] = count($ids);
        return $out;
    }

    /**
     * inherited entries "name [owner]": entries of predefined owners (e.g. ~340 trusted CAs of snippet=predefined)
     * are summarised as one line "N entries [owner]"; all other entries are kept by name
     */
    public static function compactInherited( $inherited )
    {
        $out = array();
        $predefined = array();
        foreach( $inherited as $line )
        {
            if( preg_match( '/ \[(snippet|folder)=predefined\]$/', $line, $m ) )
            {
                $k = $m[1] . "=predefined";
                $predefined[$k] = ( isset($predefined[$k]) ? $predefined[$k] : 0 ) + 1;
                continue;
            }
            $out[] = $line;
        }
        foreach( $predefined as $k => $n )
            $out[] = $n . " predefined entr" . ( $n == 1 ? "y" : "ies" ) . " [" . $k . "]";
        return $out;
    }

    public static function unavailableList( $endpoints )
    {
        $count = array();
        foreach( $endpoints as $e )
            if( isset($e['status']) && $e['status'] == 'unavailable' )
            {
                $k = self::key($e['area'], $e['name']);
                $count[$k] = ( isset($count[$k]) ? $count[$k] : 0 ) + 1;
            }
        $list = array();
        foreach( $count as $k => $n )
            $list[] = $n > 1 ? $k . " (" . $n . " containers)" : $k;
        return $list;
    }

    public function buildIAMSummary()
    {
        if( !$this->hasArea(self::AREA_IAM) )
            return null;

        $rows = array();
        foreach( $this->listData('access-policies', self::AREA_IAM) as $p )
        {
            $principal = self::firstOf($p, array('principal', 'principal_id', 'email', 'principal_display_name'));
            $role = self::firstOf($p, array('role', 'role_name', 'role.name'));
            $resource = self::firstOf($p, array('resource', 'resource_id', 'scope'));
            $rows[] = array(
                'principal' => is_array($principal) ? json_encode($principal) : $principal,
                'principal_type' => self::iamPrincipalType( $p, $principal ),
                'role' => is_array($role) ? json_encode($role) : $role,
                'resource' => is_array($resource) ? json_encode($resource) : $resource,
                'principal_new' => '', 'resource_new' => '',
            );
        }

        if( $this->exportDir !== null && is_dir($this->exportDir . "/" . self::AREA_IAM) )
        {
            $fh = fopen( $this->exportDir . "/" . self::AREA_IAM . "/access-policies.csv", "w" );
            fputcsv( $fh, self::IAM_POLICY_COLUMNS, ',', '"', '' );
            foreach( $rows as $row )
                fputcsv( $fh, array_values($row), ',', '"', '' );
            fclose( $fh );
        }

        $byRole = array();
        $byType = array();
        foreach( $rows as $row )
        {
            $r = (string)$row['role'];
            $byRole[$r] = ( isset($byRole[$r]) ? $byRole[$r] : 0 ) + 1;
            $t = (string)$row['principal_type'] !== '' ? (string)$row['principal_type'] : 'unknown';
            $byType[$t] = ( isset($byType[$t]) ? $byType[$t] : 0 ) + 1;
        }
        ksort($byRole);
        ksort($byType);

        $names = function( $endpoint ){
            return array_values( array_filter( array_map( function($e){ return self::firstOf($e, array('name', 'role_name', 'client_id', 'id')); }, $this->listData($endpoint, self::AREA_IAM) ) ) );
        };

        return array(
            'access_policies' => count($rows),
            'access_policies_by_role' => $byRole,
            'access_policies_by_principal_type' => $byType,
            'roles' => count( $this->listData('roles', self::AREA_IAM) ),
            'custom_roles' => $names('custom-roles'),
            //names are in iam/03_permission-sets.json - hundreds of entries, only counted here
            'permission_sets' => count( $this->listData('permission-sets', self::AREA_IAM) ),
            'permissions' => count( $this->listData('permissions', self::AREA_IAM) ),
            'service_accounts' => $names('service-accounts'),
            'files' => array( self::AREA_IAM . '/access-policies.csv' ),
        );
    }

    ////////////////////////////////////////////////////////////////////////////////
    // migration checklist

    /**
     * items to do / check for a migration to a new tenant: from the export (hints, counts) plus fixed items
     * status: action_required | check | info
     */
    public function buildMigrationChecklist( $manifest )
    {
        $items = array();
        $add = function( $id, $status, $area, $title, $detail, $objects = array() ) use( &$items ) {
            $items[] = array( 'id' => $id, 'status' => $status, 'area' => $area, 'title' => $title, 'detail' => $detail, 'objects' => array_values($objects) );
        };
        $hint = function( $type, $area = null ) use( $manifest ) {
            $objects = array();
            foreach( $manifest['import_hints'] as $h )
            {
                if( $h['type'] == $type && ( $area === null || $h['area'] == $area ) )
                    $objects = array_merge( $objects, $h['objects'] );
            }
            return $objects;
        };
        $secretList = function( $area ) use( $manifest ) {
            return isset($manifest['secret_lists'][$area]);
        };

        //licence
        $bandwidth = 0;
        foreach( $this->listData('bandwidth-allocations', self::AREA_RN) as $bw )
            $bandwidth += (int)self::get($bw, 'allocated_bandwidth', 0);
        $add( 'license', 'check', 'tenant', 'Prisma Access license / units on the target tenant',
            'allocate the Prisma Access license (units, MU count, RN bandwidth) to the target TSG before importing'
            . ( $bandwidth > 0 ? '; source RN bandwidth allocated: ' . $bandwidth . ' Mbps' : '' ) );

        //types answering HTTP 5xx in every folder queried: one finding per type, not one error per container
        $serverErrorTypes = !empty($manifest['config']['server_error_types']) ? $manifest['config']['server_error_types'] : array();
        if( count($serverErrorTypes) > 0 )
        {
            $lines = array();
            foreach( $serverErrorTypes as $t => $se )
                $lines[] = $t . ": HTTP " . $se['http_code'] . " (" . $se['queried'] . " queried, " . $se['not_queried'] . " container(s) not queried)"
                    . ( !empty($se['asked_again']) ? ", asked again: " . implode( ", ", array_keys($se['asked_again']) ) : "" );
            $add( 'config_server_error_types', 'check', self::AREA_CONFIG, 'Types answering with a server error',
                'the first queries of these types all answered HTTP 5xx, a folder / snippet / firewall asked again after a short wait as well - the other containers were not queried (an API problem of the tenant or of the type, e.g. device settings; run again later or with config-types=<type> to read them)',
                $lines );
        }
        $failedEndpoints = array_filter( $manifest['endpoints'], function($e) use( $serverErrorTypes ){
            return isset($e['status']) && $e['status'] == 'error'
                && !( $e['area'] === self::AREA_CONFIG && isset($serverErrorTypes[$e['name']]) ); } );
        if( count($failedEndpoints) > 0 )
            $add( 'export_errors', 'action_required', 'export', 'Endpoints failed during export', 'check manifest.json endpoints with status error',
                array_map( function($e){ return self::key($e['area'], $e['name']) . ": " . (isset($e['error']) ? $e['error'] : ''); }, $failedEndpoints ) );
        if( count($manifest['unavailable']) > 0 )
            $add( 'unavailable', 'check', 'export', 'Endpoints not available', 'product not licensed or the service account has no permission (HTTP 401/403/404), type not allowed in the folder, folder without configuration', $manifest['unavailable'] );
        if( !empty($manifest['config']['folders_without_configuration']) )
            $add( 'config_no_config_folders', 'info', self::AREA_CONFIG, 'Folders without configuration',
                'listed in the folder list, but the configuration API answers "Folder … doesn\'t exist" (e.g. Colo Connect) - not exported, nothing to migrate there',
                $manifest['config']['folders_without_configuration'] );

        //secrets
        foreach( array( self::AREA_RN, self::AREA_SC ) as $area )
        {
            $psk = $hint('pre_shared_key', $area);
            $pskStats = isset($manifest['secret_lists'][$area]['psk']) ? $manifest['secret_lists'][$area]['psk'] : null;
            if( count($psk) > 0 && $pskStats !== null && $pskStats['decrypt_failed'] > 0 )
                $add( 'psk_' . $area, 'action_required', $area, 'IKE pre-shared keys not decryptable',
                    $pskStats['decrypt_failed'] . ' of ' . $pskStats['gateways'] . ' PSKs are not encrypted with the master key used (default or master-key=) - '
                    . 'fill psk_new in ' . $area . '/psk-list.csv (e.g. from the peer firewalls); check the values with scm_pa_secret_check.php '
                    . '(SHA1 of the exported value: psk_sha1)', $psk );
            elseif( count($psk) > 0 )
                $add( 'psk_' . $area, $secretList($area) ? 'check' : 'action_required', $area, 'IKE pre-shared keys',
                    $secretList($area) ? 'review ' . $area . '/psk-list.csv (psk_new optional)' : 'run the export with psk-list to create ' . $area . '/psk-list.csv', $psk );
            $bgp = $hint('bgp_secret', $area);
            if( count($bgp) > 0 )
                $add( 'bgp_secret_' . $area, $secretList($area) ? 'check' : 'action_required', $area, 'BGP authentication secrets',
                    $secretList($area) ? 'review ' . $area . '/bgp-secret-list.csv' : 'run the export with psk-list to create ' . $area . '/bgp-secret-list.csv', $bgp );
        }
        $muSecrets = $hint('secret', self::AREA_MU);
        if( count($muSecrets) > 0 )
            $add( 'secret_' . self::AREA_MU, 'action_required', self::AREA_MU, 'Passwords / shared secrets (server profiles, local users, GP app)',
                $secretList(self::AREA_MU) ? 'fill secret_new in mobile-users/secret-list.csv for HASHED / DECRYPT_FAILED entries' : 'run the export with psk-list to create mobile-users/secret-list.csv', $muSecrets );

        $certs = $hint('certificate_private_key', self::AREA_MU);
        if( count($certs) > 0 )
            $add( 'certificates', 'action_required', self::AREA_MU, 'Certificates with private key',
                'import the certificates incl. private key (PKCS12 / PEM) on the target tenant before the mobile-agent settings', $certs );

        //new IPs on the target tenant
        if( isset($manifest['ip_mapping'][self::AREA_RN]) && $manifest['ip_mapping'][self::AREA_RN]['remote_networks'] > 0 )
            $add( 'ips_rn', 'action_required', self::AREA_RN, 'Branch firewalls: new Prisma Access IPs',
                'update IKE peer / service IP and allow lists on the branch side - see remote-networks/ip-mapping.csv',
                array( $manifest['ip_mapping'][self::AREA_RN]['remote_networks'] . " remote networks" ) );
        if( isset($manifest['ip_mapping'][self::AREA_SC]) && $manifest['ip_mapping'][self::AREA_SC]['service_connections'] > 0 )
            $add( 'ips_sc', 'action_required', self::AREA_SC, 'Data center / CAN firewalls: new service connection IPs',
                'update IKE peer and BGP on the data center side - see service-connections/ip-mapping.csv',
                array( $manifest['ip_mapping'][self::AREA_SC]['service_connections'] . " service connections" ) );
        if( isset($manifest['ip_mapping'][self::AREA_MU]) && $manifest['ip_mapping'][self::AREA_MU]['locations'] > 0 )
            $add( 'ips_mu', 'action_required', self::AREA_MU, 'Allow lists: new GlobalProtect egress IPs',
                'SaaS / partner allow lists must contain the new gateway / portal egress IPs - see mobile-users/ip-mapping.csv; portal hostname: '
                . json_encode( isset($manifest['mobile_users']['portal_hostname']) ? $manifest['mobile_users']['portal_hostname'] : null ) );

        $intra = $hint('intra_dependency', self::AREA_SC);
        if( count($intra) > 0 )
            $add( 'backup_sc', 'check', self::AREA_SC, 'Service connections with backup_SC', 'create all service connections first, then set backup_SC', $intra );

        $derived = $hint('derived_read_only', self::AREA_INFRA);
        if( count($derived) > 0 )
            $add( 'derived', 'info', self::AREA_INFRA, 'Values derived by Prisma Access', 'loopbacks / tunnel monitor IP etc. are calculated on the target tenant - compare only', $derived );

        if( $this->hasArea(self::AREA_INFRA) )
            $add( 'egress_api_key', 'info', self::AREA_INFRA, 'Egress-IP API key', 'the target tenant has its own egress-IP API key (.panconfkeystore egressip_tsg_id<TSG>)' );

        //not exported
        $sharedInfra = $this->singleData('shared-infrastructure-settings', self::AREA_INFRA);
        $ztna = array();
        foreach( array('connector_connector_blocks', 'connector_application_blocks') as $f )
        {
            $members = self::get($sharedInfra, $f . '.member');
            if( is_array($members) && count($members) > 0 )
                $ztna[] = $f . ": " . implode(", ", $members);
        }
        if( $this->hasArea(self::AREA_INFRA) )
            $add( 'ztna_connector', count($ztna) > 0 ? 'action_required' : 'check', self::AREA_INFRA, 'ZTNA connector (not exported)',
                'ZTNA connector groups / applications use a separate API and are not part of this export', $ztna );
        if( $this->hasArea(self::AREA_MU) )
        {
            $gpInternal = array();
            foreach( array( 'gp-portals' => 'portal / Clientless VPN', 'gp-clientless-apps' => 'clientless applications',
                         'gp-clientless-app-groups' => 'clientless application groups', 'gp-trusted-zones' => 'trusted zones',
                         'pa-agent-app-settings' => 'Prisma Access Agent app settings', 'pa-agent-client-auth' => 'Prisma Access Agent client authentication',
                         'pa-agent-global-settings' => 'Prisma Access Agent authentication timers / override',
                         'pa-agent-token-lifetime' => 'Prisma Access Agent token lifetime', 'pa-agent-staged-rollout' => 'Prisma Access Agent staged rollout' ) as $ep => $label )
            {
                $res = isset($this->results[self::key(self::AREA_MU, $ep)]) ? $this->results[self::key(self::AREA_MU, $ep)] : null;
                if( $res !== null && $res['meta']['status'] == 'ok' && !empty($res['data']) )
                    $gpInternal[] = $label;
            }
            if( count($gpInternal) > 0 )
                $add( 'gp_internal', 'action_required', self::AREA_MU, 'GlobalProtect / Prisma Access Agent settings without public API',
                    'exported from the internal UI API (mobile-users/3x_gp-*.json, 4x_pa-agent-*.json; forwarding profiles: explicit-proxy/2x_forwarding-*.json) for documentation / compare - configure them on the target tenant manually (no sync)', $gpInternal );
        }
        if( $this->hasArea(self::AREA_EP) )
            $add( 'explicit_proxy', 'action_required', self::AREA_EP, 'Mobile Users Explicit Proxy',
                'exported from the internal UI API (explicit-proxy/*.json, host ' . $this->uiApiHost . ') for documentation / compare - configure Explicit Proxy, forwarding profiles and upstream proxies on the target tenant manually (no sync)' );
        elseif( $this->hasArea(self::AREA_MU) )
            $add( 'explicit_proxy', 'check', self::AREA_MU, 'Mobile Users Explicit Proxy (not exported)',
                'export it with area=explicit-proxy (internal UI API, ui-api-host=<region host>)' );
        $add( 'identity_logging', 'check', 'tenant', 'Cloud Identity Engine, Strata Logging Service, log forwarding (not exported)',
            'tenant bound services - set up on the target tenant before the configuration that references them' );
        if( $this->hasArea(self::AREA_CONFIG) && isset($manifest['config']['devices']) && $manifest['config']['devices'] !== null )
        {
            $dv = $manifest['config']['devices'];
            $add( 'devices', 'action_required', self::AREA_CONFIG, 'Devices (NGFW serials)',
                $dv['total'] . ' device(s) - onboarding / license transfer of the serials to the target tenant and the folder assignment are not part of the config sync; see config/devices.csv',
                array_map( function($f, $serials){ return $f . ": " . implode(", ", $serials); }, array_keys($dv['by_folder']), $dv['by_folder'] ) );
            if( count($dv['disconnected']) > 0 )
                $add( 'devices_disconnected', 'check', self::AREA_CONFIG, 'Devices not connected', 'not connected to Strata Cloud Manager at export time', $dv['disconnected'] );
            if( count($dv['ha_pairs']) > 0 )
                $add( 'devices_ha', 'info', self::AREA_CONFIG, 'HA pairs', 'move HA peers together', $dv['ha_pairs'] );
        }
        if( $this->hasArea(self::AREA_CONFIG) && $this->configHierarchy !== null )
        {
            $add( 'objects_policies', 'check', self::AREA_CONFIG, 'Folders, snippets, objects and security policy',
                'exported in config/ (owned objects per container, hierarchy.json with snippet order); compare with scm_pa_compare.php, change with scm_pa_change.php' );
            if( !empty($manifest['config']['owner_aliases']) )
            {
                $o = array();
                foreach( $manifest['config']['owner_aliases'] as $k => $byType )
                    foreach( $byType as $t => $n )
                        $o[] = $k . " " . $t . " (" . $n . ")";
                $add( 'config_owner_alias', 'info', self::AREA_CONFIG, 'Objects with a legacy owner name',
                    'the API returns the former folder name (e.g. "Shared" = Prisma Access); the objects are exported, compared and synced in the folder they belong to', $o );
            }
            if( !empty($manifest['config']['owners_not_in_hierarchy']) )
            {
                $o = array();
                foreach( $manifest['config']['owners_not_in_hierarchy'] as $owner => $byType )
                    foreach( $byType as $t => $n )
                        $o[] = $owner . " " . $t . " (" . $n . ")";
                $add( 'config_owner_unknown', 'check', self::AREA_CONFIG, 'Objects owned by an unknown folder / snippet',
                    'the owner is not in the folder / snippet list of the tenant (e.g. "Shared") - objects stored in config/owners-not-in-hierarchy.json, not part of compare / sync; check where they appear in SCM', $o );
            }
            if( !empty($manifest['config']['types_skipped_heavy']) )
                $add( 'config_heavy', 'check', self::AREA_CONFIG, 'Custom applications not exported',
                    'the applications API returns the complete predefined catalog for every folder - skipped by default; export custom applications with config-types=applications (optionally container=<folders with custom applications>) or config-heavy-types',
                    $manifest['config']['types_skipped_heavy'] );
            $notExported = isset($manifest['config']['owners_not_exported']) ? $manifest['config']['owners_not_exported'] : array();
            if( count($notExported) > 0 )
                $add( 'config_owners', 'info', self::AREA_CONFIG, 'Objects owned by containers not exported',
                    'inherited objects whose owner is predefined or filtered out (container= / config-devices / config-predefined-snippets) - counted only',
                    array_map( function($k, $v){ return $k . " (" . $v . ")"; }, array_keys($notExported), $notExported ) );
        }
        else
            $add( 'objects_policies', 'info', 'tenant', 'Objects and security policy',
                'not part of this export - export them with area=config (config-scope=objects,policies,...)' );

        $pbOk = FALSE;
        foreach( $manifest['endpoints'] as $e )
        {
            if( $e['area'] == self::AREA_PB && isset($e['status']) && $e['status'] == 'ok' )
                $pbOk = TRUE;
        }
        if( $this->hasArea(self::AREA_PB) && $pbOk )
        {
            $idp = $hint('idp_synced_groups', self::AREA_PB);
            if( count($idp) > 0 )
                $add( 'pb_idp_groups', 'check', self::AREA_PB, 'IdP-synced user groups', 'the IdP integration must exist on the target tenant', $idp );
            $draft = $hint('unpublished_draft', self::AREA_PB);
            if( count($draft) > 0 )
                $add( 'pb_draft', 'check', self::AREA_PB, 'Unpublished Prisma Browser changes on the source tenant', 'export contains the active configuration', $draft );
            $add( 'pb_publish', 'info', self::AREA_PB, 'Publish Prisma Browser draft', 'POST /seb-api/v1/configuration-management/draft/publish after import; logos / assets must be uploaded again' );
        }
        if( $this->hasArea(self::AREA_IAM) && isset($manifest['iam'])
            && ( $manifest['iam']['access_policies'] > 0 || count($manifest['iam']['service_accounts']) > 0 ) )
        {
            $sa = $hint('service_account_secret', self::AREA_IAM);
            $roles = array();
            foreach( $manifest['iam']['access_policies_by_role'] as $r => $c )
                $roles[] = $r . " " . $c;
            $add( 'iam', 'action_required', self::AREA_IAM, 'IAM: users, roles, service accounts',
                $manifest['iam']['access_policies'] . ' access policies (' . implode(", ", $roles) . ') - create them on the target TSG (iam/access-policies.csv: principal_new / resource_new); review superuser assignments; service account secrets cannot be exported - create new ones', $sa );
            if( count($manifest['iam']['custom_roles']) > 0 )
                $add( 'iam_custom_roles', 'action_required', self::AREA_IAM, 'IAM custom roles',
                    'create the custom roles before the access policies that use them (iam/02_custom-roles.json)', $manifest['iam']['custom_roles'] );
        }

        $add( 'push', 'info', 'tenant', 'Push configuration', 'after import push the configuration (config-versions candidate:push) and check the jobs' );

        return $items;
    }

    public function writeMigrationChecklistMarkdown( $items )
    {
        if( $this->exportDir === null )
            return;
        $order = array( 'action_required' => 0, 'check' => 1, 'info' => 2 );
        usort( $items, function($a, $b) use( $order ){ return $order[$a['status']] - $order[$b['status']]; } );

        $md = "# Migration checklist - TSG " . $this->tsg . "\n\n";
        $md .= "Generated by scm_pa_export.php on " . date('c') . " for areas: " . implode(", ", $this->areas) . ".\n\n";
        $md .= "| status | area | item | detail |\n|---|---|---|---|\n";
        foreach( $items as $i )
        {
            $detail = $i['detail'];
            if( count($i['objects']) > 0 )
            {
                $shown = array_slice($i['objects'], 0, 10);
                $detail .= "<br>" . implode(", ", $shown) . ( count($i['objects']) > 10 ? " … (+" . (count($i['objects']) - 10) . ")" : "" );
            }
            $md .= "| " . $i['status'] . " | " . $i['area'] . " | " . str_replace("|", "\\|", $i['title']) . " | " . str_replace(array("|", "\n"), array("\\|", " "), $detail) . " |\n";
        }
        file_put_contents( $this->exportDir . "/MIGRATION_CHECKLIST.md", $md );
    }

    /**
     * first non-null of several dotted paths
     */
    public static function firstOf( $array, $paths )
    {
        foreach( $paths as $path )
        {
            $v = self::get($array, $path);
            if( $v !== null )
                return $v;
        }
        return null;
    }

    ////////////////////////////////////////////////////////////////////////////////
    // infra

    /**
     * short, comparable summary of the infrastructure settings (written to manifest.json)
     */
    public function buildInfraSummary()
    {
        if( !$this->hasArea(self::AREA_INFRA) )
            return null;

        $shared = $this->singleData('shared-infrastructure-settings', self::AREA_INFRA);
        $bgp = $this->singleData('bgp-routing', self::AREA_INFRA);

        $dnsServers = array();
        foreach( $this->listData('internal-dns-servers', self::AREA_INFRA) as $dns )
            $dnsServers[] = array(
                'name' => self::get($dns, 'name'),
                'domain_name' => self::get($dns, 'domain_name'),
                'primary' => self::get($dns, 'primary'),
                'secondary' => self::get($dns, 'secondary'),
            );

        return array(
            'infrastructure_subnet' => self::get($shared, 'infrastructure_subnet'),
            'infrastructure_subnet_ipv6' => self::get($shared, 'infrastructure_subnet_ipv6'),
            'ipv6' => self::get($shared, 'ipv6'),
            'infra_bgp_as' => self::get($shared, 'infra_bgp_as'),
            'tunnel_monitor_ip_address' => self::get($shared, 'tunnel_monitor_ip_address'),
            'loopback_ips' => self::get($shared, 'loopback_ips'),
            'bgp_routing' => $bgp === null ? null : array(
                'routing_preference' => self::get($bgp, 'routing_preference'),
                'backbone_routing' => self::get($bgp, 'backbone_routing'),
                'accept_route_over_SC' => self::get($bgp, 'accept_route_over_SC'),
                'outbound_routes_for_services' => self::get($bgp, 'outbound_routes_for_services'),
                'add_host_route_to_ike_peer' => self::get($bgp, 'add_host_route_to_ike_peer'),
                'withdraw_static_route' => self::get($bgp, 'withdraw_static_route'),
            ),
            'internal_dns_servers' => $dnsServers,
            'locations' => count( $this->listData('locations', self::AREA_INFRA) ),
        );
    }

    /**
     * egress addresses of one zone entry for one serviceType (address_details), fallback 'addresses'
     */
    public static function egressAddressesForServiceType( $zoneEntry, $serviceType )
    {
        if( isset($zoneEntry['address_details']) && is_array($zoneEntry['address_details']) && count($zoneEntry['address_details']) > 0 )
        {
            $list = array();
            foreach( $zoneEntry['address_details'] as $detail )
            {
                if( self::get($detail, 'serviceType') === $serviceType && self::get($detail, 'address') !== null )
                    $list[] = $detail['address'];
            }
            return $list;
        }
        return isset($zoneEntry['addresses']) ? $zoneEntry['addresses'] : array();
    }

    ////////////////////////////////////////////////////////////////////////////////
    // helpers

    /**
     * list data of an endpoint; single-object endpoints return an empty list
     */
    public function listData( $name, $area )
    {
        $key = self::key($area, $name);
        if( !isset($this->results[$key]) || !is_array($this->results[$key]['data']) )
            return array();
        $data = $this->results[$key]['data'];
        if( count($data) > 0 && array_keys($data) !== range(0, count($data) - 1) )
            return array();
        return $data;
    }

    /**
     * data of a single-object endpoint (e.g. shared-infrastructure-settings); a list with one entry is unwrapped
     */
    public function singleData( $name, $area )
    {
        $key = self::key($area, $name);
        if( !isset($this->results[$key]) || !is_array($this->results[$key]['data']) )
            return null;
        $data = $this->results[$key]['data'];
        if( count($data) == 0 )
            return null;
        if( array_keys($data) === range(0, count($data) - 1) )
            return count($data) == 1 ? $data[0] : null;
        return $data;
    }

    public function writeJson( $file, $content )
    {
        $dir = dirname( $this->exportDir . "/" . $file );
        if( !is_dir($dir) )
            mkdir( $dir, 0700, TRUE );
        $json = json_encode( $content, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
        if( $json === false )
            derr( "JSON encode failed for " . $file . ": " . json_last_error_msg(), null, FALSE );
        file_put_contents( $this->exportDir . "/" . $file, $json . "\n" );
    }

    public static function indexByName( $list )
    {
        $index = array();
        foreach( $list as $entry )
        {
            if( isset($entry['name']) )
                $index[$entry['name']] = $entry;
        }
        return $index;
    }

    /**
     * IKE gateway names referenced by an IPsec tunnel (auto_key.ike_gateway[].name)
     */
    public static function tunnelGatewayNames( $tunnel )
    {
        $names = array();
        $gwList = self::get($tunnel, 'auto_key.ike_gateway');
        if( !is_array($gwList) )
            return $names;
        foreach( $gwList as $gwRef )
        {
            $gwName = is_array($gwRef) ? self::get($gwRef, 'name') : $gwRef;
            if( $gwName !== null )
                $names[] = $gwName;
        }
        return $names;
    }

    /**
     * peer_address of an IKE gateway as "type=value" strings (ip / fqdn / dynamic)
     */
    public static function peerAddressList( $gateway )
    {
        $list = array();
        $peer = self::get($gateway, 'peer_address');
        if( is_array($peer) )
        {
            foreach( $peer as $peerType => $peerValue )
                $list[] = $peerType . "=" . ( is_array($peerValue) ? json_encode($peerValue) : (string)$peerValue );
        }
        return $list;
    }

    /**
     * dotted path access: get($rn, 'protocol.bgp.peer_as')
     */
    public static function get( $array, $path, $default = null )
    {
        $current = $array;
        foreach( explode('.', $path) as $key )
        {
            if( !is_array($current) || !array_key_exists($key, $current) )
                return $default;
            $current = $current[$key];
        }
        return $current;
    }

    public static function locationDisplayForRegion( $locations, $region )
    {
        if( $region === null )
            return null;
        foreach( $locations as $loc )
        {
            if( self::get($loc, 'value') === $region || self::get($loc, 'region') === $region )
                return self::get($loc, 'display');
        }
        return null;
    }

    public static function errorMessage( $errors )
    {
        // code: message (details) - hint, as PanSCMAPIConnector::errorText (one form for every SCM API error)
        $messages = array();
        foreach( (array)$errors as $error )
        {
            if( !is_array($error) )
            {
                $messages[] = (string)$error;
                continue;
            }
            if( isset($error['details']) && !is_scalar($error['details']) )
                $error['details'] = substr( json_encode($error['details'], JSON_UNESCAPED_SLASHES), 0, 200 );
            elseif( isset($error['details']) )
                $error['details'] = substr( (string)$error['details'], 0, 200 );
            if( !isset($error['message']) && !isset($error['code']) )
                $error = array( 'message' => json_encode($error) );
            $messages[] = PanSCMAPIConnector::errorText( array( $error ) );
        }
        return implode("; ", $messages);
    }
}

//backward compatibility for code written against the first RN-only version
class_alias( 'SCMPrismaAccessExport', 'SCMRemoteNetworkExport' );
