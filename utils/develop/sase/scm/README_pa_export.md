# scm_pa_export.php – Prisma Access export (infrastructure, config, RN, SC, Mobile Users, Prisma Browser, IAM)

Downloads the Prisma Access configuration of one tenant (TSG) into a local directory, per **area**.
The export is the input for the later steps:

1. **export** (this script)
2. **compare** two exports offline (planned)
3. **import** into a new tenant in dependency order (planned)

| area | content |
|---|---|
| `infra` | Prisma Access infrastructure: infrastructure subnet, infra BGP AS, loopbacks, BGP routing, internal DNS servers, locations, egress IPs |
| `config` | complete NGFW / SCM configuration: folder / snippet hierarchy (with snippet order), **devices** (serials, folder, connection, versions, HA), and per folder / snippet / device the groups identity (certificates, auth / server profiles), objects (incl. security profiles), network (interfaces, routing, zones, IKE / IPsec, SD-WAN, QoS), policies (security, decryption, auth, app-override, NAT, PBF, QoS, SD-WAN rules – pre / post) and device settings – stored at the owning container |
| `remote-networks` | IKE/IPsec crypto profiles, IKE gateways, IPsec tunnels, QoS profiles, bandwidth allocations, remote networks (RN / RN-SPN) |
| `service-connections` | IKE/IPsec crypto profiles, IKE gateways, IPsec tunnels, QoS profiles, service connections (SC-CAN), service connection groups, traffic steering rules |
| `mobile-users` | identity dependencies (certificates, trusted CAs, certificate / TLS service profiles, SAML / LDAP / RADIUS / TACACS+ / Kerberos server profiles, MFA servers, local users / groups, authentication profiles / sequences) and GlobalProtect (`/config/mobile-agent/v1/*`) |

| `prisma-browser` | Prisma Browser (`/seb-api/v1`): user / device groups, applications, application groups / plugins, sign-in / access-and-data / security / customization policy, pending draft changes |
| `iam` | IAM (`/iam/v1`): roles, custom roles, permission sets, service accounts, access policies, permissions – **documentation / compare only, not imported** |
| `dlp` | Enterprise DLP (`api.dlp.paloaltonetworks.com`): data patterns, dictionaries, document types, EDM data sets, data profiles, DLP rules (data filtering profiles), endpoint policies, peripherals, OCR; settings of data filtering, exclusion lists, tenant settings, ICAP, end user coaching – **documentation / compare only, not imported**; see [dlp](#dlp) |
| `cie` | Cloud Identity Engine, public Directory Sync API (`/cie/directory-sync/v1`): domains (directories), groups per domain, cloud dynamic user groups and their categories – **documentation / compare only**; see [cie and tenant](#cie-and-tenant) |
| `tenant` | Subscription Service (`/subscription/v1/instances`): the product instances of the TSG - products, licence, status, region, associations; which Cloud Identity Engine belongs to the TSG – **documentation / compare only** |

Every export also writes `MIGRATION_CHECKLIST.md` (see below).

Next steps and the verification list for the first live run: [todo/scm-pa-export-next-steps.md](../../../../todo/scm-pa-export-next-steps.md).
Comparing two exports: [README_pa_compare.md](README_pa_compare.md); changing one tenant: [README_pa_change.md](README_pa_change.md).
Step-by-step guide for consultants:
[CONSULTANT_GUIDE_pa_export_compare.md](CONSULTANT_GUIDE_pa_export_compare.md).

Not covered: Mobile Users Explicit Proxy (no documented public API), ZTNA connector (separate API), license
allocation – all three are listed in the migration checklist.

## Usage

```bash
php utils/develop/sase/scm/scm_pa_export.php in=scm-api://<TSG_ID>
php utils/develop/sase/scm/scm_pa_export.php in=scm-api://<TSG_ID> area=infra egressip
php utils/develop/sase/scm/scm_pa_export.php in=scm-api://<TSG_ID> outdir=/share/export egressip psk-list

# shortcuts
php utils/develop/sase/scm/scm_rn_export.php in=scm-api://<TSG_ID>     # area=remote-networks
php utils/develop/sase/scm/scm_sc_export.php in=scm-api://<TSG_ID>     # area=service-connections
php utils/develop/sase/scm/scm_mu_export.php in=scm-api://<TSG_ID>     # area=mobile-users
php utils/develop/sase/scm/scm_pb_export.php in=scm-api://<TSG_ID>     # area=prisma-browser
php utils/develop/sase/scm/scm_iam_export.php in=scm-api://<TSG_ID>    # area=iam
php utils/develop/sase/scm/scm_config_export.php in=scm-api://<TSG_ID> container="Mobile Users" config-types=addresses,security-rules
```

| argument | description |
|---|---|
| `in=scm-api://<TSG_ID>` | tenant; service account `client_id` / `client_secret` are taken from `~/.panconfkeystore` (`tsg_id<TSG_ID>`) or asked for and stored |
| `area=` | comma separated: `infra`, `config`, `remote-networks`, `service-connections`, `mobile-users`, `prisma-browser`, `iam`, `dlp`, `cie`, `tenant`; default: all |
| `deployment-state` | also read which Prisma Access deployments are set up, without exporting their areas: `area=config deployment-state` instead of `area=config,mobile-users,explicit-proxy,remote-networks,service-connections`. Five requests (`mobile-agent-enable`, `mobile-agent-infrastructure-settings`, `ep-settings` - internal UI API -, `remote-networks`, `service-connections`); of every entry only `id`, `name`, `folder`, `enabled`, `portal_hostname` are written (`_reduced`) into the folder `deployment-state/`, no secrets and certificates. For the reports (`reached_devices`, `is.unused`, `is.not.deployed`), not for a compare or a migration of these areas. An area that is exported anyway stays complete |
| `cie-groups` | cie area: also read the groups of the directories (`cie/05_groups.json`, slow); default: only their number |
| `dlp-api-host=` | dlp area: host of the Enterprise DLP API (default `api.dlp.paloaltonetworks.com`) |
| `dlp-predefined-full` | dlp area: store the predefined entries completely (default: compact against the reference, see [dlp](#dlp)) |
| `dlp-predefined-update` | dlp area: write the reference `dlp_predefined.json` of pan-os-php from this tenant (maintainer, on demand) |
| `dlp-predefined-out=` | with `dlp-predefined-update`: write the reference into this file instead |
| `container=` | config: comma separated folder / snippet names (default: all containers; the hierarchy is always exported) |
| `config-scope=` | config: groups `identity`, `objects`, `network`, `policies`, `device` (default: all) |
| `config-mode=leaf\|all` | config: `leaf` (default) queries the deepest folders and every snippet, checks every folder in between by count and queries it directly if the count differs - complete; `all` queries every container directly (slow: every answer repeats all inherited objects) |
| `config-types=` | config: comma separated types, e.g. `addresses,security-rules` (default: all) |
| `config-sync=` | config: the SCM types of one list of pan-os-php / the config viewer: `address`, `service`, `tag`, `rule`, `rule:nat`, `securityprofile`, `zone`, `interface`, `routing`, … (instead of `config-types=`) - see *Sync* below |
| `config-base=` | config: sync - an earlier export of the same tenant (`<outdir>/<TSG_ID>` = its newest export, or `<outdir>/<TSG_ID>/<timestamp>`); what this run does not read is taken from it |
| `config-parallel=N` | config: concurrent API requests (default `16`, `1` = one after the other); HTTP 429 / 5xx are retried with backoff; after an HTTP 429 the rest of the export runs with 8 |
| `config-page-size=N` | config: entries per API page (default `10000`, the largest page the configuration API answers; if the server returns fewer, the next offsets follow the received count; a page size refused with HTTP 400 is read again with pages of 1000) |
| `config-heavy-types` | config: also export `applications` – skipped by default because every folder answer contains the complete predefined catalog (~100,000 objects, with SaaS applications ~1,000,000); `config-types=applications` (best with `container=`) exports it as well |
| `config-internal=no` | config: skip the internal UI API answers of the security profiles (default: exported, see `config/internal/` below; host of the tenant region: `ui-api-host=`) |
| `config-devices` | config: also the NGFW device folders (Prisma Access deployment folders – Mobile Users GlobalProtect / Explicit Proxy, Remote Networks, Service Connections – are always exported, although their folder type is not `container`) (type `cloud` / `on-prem`): device specific interfaces, routing, settings (recommended for NGFW) |
| `config-predefined-snippets` | config: also predefined snippets (large) |
| `outdir=` | base directory, default `export` |
| `folder=` | SCM folder of the Remote Network IKE/IPsec objects, default `Remote Networks` |
| `sc-folder=` | SCM folder of the Service Connection IKE/IPsec/QoS objects, default `Service Connections` |
| `mu-folder=` | SCM folder of the Mobile Users identity / mobile-agent objects, default `Mobile Users` |
| `egressip` | also download egress IPs via the Prisma Access egress-IP API (`serviceType=all`) |
| `egressip-env=prod8\|prod6\|prod\|prod<N>\|auto` | egress-IP API host `api.<env>.datapath.prismaaccess.com` (`prod8` default, `prod6`, `prod` older tenants, any other `prod<N>`; `auto`: prod8, on HTTP 401 / 403 prod6, then prod) |
| `egressip-key-out=<file>` | the egress-IP API key the SCM API gives in `shared-infrastructure-settings` (`api_key`, area infra) into this file (chmod 600, only the key; e.g. for the key store of the config viewer) - the export files keep it redacted |
| `psk-list` | write the secret lists with the decrypted values: `psk-list.csv` + `bgp-secret-list.csv` (RN, SC), `secret-list.csv` (MU) – see below |
| `master-key=` | master key to decrypt the secrets; default: PAN-OS default master key |
| `debugapi` | print every API call |

### Egress-IP API key

The egress-IP API (`getPrismaAccessIP/v2`) does not use OAuth but its own API key (`header-api-key`).
With `egressip` the key is taken from, in this order:

1. `~/.panconfkeystore` entry `egressip_tsg_id<TSG_ID>`
2. `api_key` of `shared-infrastructure-settings`, if the `infra` area is exported (used, not stored)
3. asked for once and stored as `egressip_tsg_id<TSG_ID>`

## Output

```
<outdir>/<TSG_ID>/<YYYYmmdd-HHMMSS>/
    manifest.json
    infra/
        01_shared-infrastructure-settings.json  /config/deployment/v1/shared-infrastructure-settings  (api_key redacted)
        02_bgp-routing.json                     /config/deployment/v1/bgp-routing
        03_internal-dns-servers.json            /config/deployment/v1/internal-dns-servers
        90_locations.json                       /config/deployment/v1/locations                       (context)
        92_egress-ip.json                       getPrismaAccessIP/v2, serviceType=all               (only with egressip)
    remote-networks/
        01_ike-crypto-profiles.json             /config/network/v1/ike-crypto-profiles?folder=Remote Networks
        02_ipsec-crypto-profiles.json           /config/network/v1/ipsec-crypto-profiles?folder=Remote Networks
        03_ike-gateways.json                    /config/network/v1/ike-gateways?folder=Remote Networks
        04_ipsec-tunnels.json                   /config/network/v1/ipsec-tunnels?folder=Remote Networks
        05_qos-profiles.json                    /config/network/v1/qos-profiles?folder=Remote Networks
        06_bandwidth-allocations.json           /config/deployment/v1/bandwidth-allocations
        07_remote-networks.json                 /config/deployment/v1/remote-networks
        ip-mapping.json / ip-mapping.csv
        psk-list.csv / bgp-secret-list.csv      (only with psk-list, chmod 600, cleartext)
    service-connections/
        01_ike-crypto-profiles.json             /config/network/v1/ike-crypto-profiles?folder=Service Connections
        02_ipsec-crypto-profiles.json           /config/network/v1/ipsec-crypto-profiles?folder=Service Connections
        03_ike-gateways.json                    /config/network/v1/ike-gateways?folder=Service Connections
        04_ipsec-tunnels.json                   /config/network/v1/ipsec-tunnels?folder=Service Connections
        05_qos-profiles.json                    /config/network/v1/qos-profiles?folder=Service Connections
        06_service-connections.json             /config/deployment/v1/service-connections
        07_service-connection-groups.json       /config/deployment/v1/service-connection-groups
        08_traffic-steering-rules.json          /config/deployment/v1/traffic-steering-rules
        ip-mapping.json / ip-mapping.csv
        psk-list.csv / bgp-secret-list.csv      (only with psk-list, chmod 600, cleartext)
    mobile-users/
        01_certificates.json                    /config/identity/v1/certificates?folder=Mobile Users
        02_trusted-certificate-authorities.json /config/identity/v1/trusted-certificate-authorities
        03_certificate-profiles.json            /config/identity/v1/certificate-profiles
        04_tls-service-profiles.json            /config/identity/v1/tls-service-profiles
        05_saml-server-profiles.json            /config/identity/v1/saml-server-profiles
        06_ldap-server-profiles.json            /config/identity/v1/ldap-server-profiles
        07_radius-server-profiles.json          /config/identity/v1/radius-server-profiles
        08_tacacs-server-profiles.json          /config/identity/v1/tacacs-server-profiles
        09_kerberos-server-profiles.json        /config/identity/v1/kerberos-server-profiles
        10_mfa-servers.json                     /config/identity/v1/mfa-servers
        11_local-users.json                     /config/identity/v1/local-users
        12_local-user-groups.json               /config/identity/v1/local-user-groups
        13_authentication-profiles.json         /config/identity/v1/authentication-profiles
        14_authentication-sequences.json        /config/identity/v1/authentication-sequences
        20_mobile-agent-infrastructure-settings.json  /config/mobile-agent/v1/infrastructure-settings?folder=Mobile Users
        21_mobile-agent-locations.json          /config/mobile-agent/v1/locations
        22_mobile-agent-authentication-settings.json  /config/mobile-agent/v1/authentication-settings
        23_mobile-agent-tunnel-profiles.json    /config/mobile-agent/v1/tunnel-profiles
        24_mobile-agent-agent-profiles.json     /config/mobile-agent/v1/agent-profiles
        25_mobile-agent-global-settings.json    /config/mobile-agent/v1/global-settings
        26_mobile-agent-agent-versions.json     /config/mobile-agent/v1/agent-versions
        27_mobile-agent-enable.json             /config/mobile-agent/v1/enable
        ip-mapping.json / ip-mapping.csv
        secret-list.csv                         (only with psk-list, chmod 600, cleartext)
    prisma-browser/                             https://api.sase.paloaltonetworks.com/seb-api/v1/...
        01_user-groups.json                     user-groups
        02_device-groups.json                   device-groups
        03_applications.json                    applications
        04_application-groups.json              application-groups
        05_application-plugins.json             applications/plugins
        06_policy-sign-in.json                  policy/sign-in
        07_policy-access-and-data.json          policy/access-and-data
        08_policy-security.json                 policy/security
        09_policy-customization.json            policy/customization
        90_pending-changes.json                 configuration-management/draft/pending-changes   (context)
    iam/                                        https://api.sase.paloaltonetworks.com/iam/v1/...
        01_roles.json                           roles
        02_custom-roles.json                    custom_roles
        03_permission-sets.json                 permission_sets
        04_service-accounts.json                service_accounts
        05_access-policies.json                 access_policies
        90_permissions.json                     permissions                                      (context)
        access-policies.csv
    config/
        01_folders.json                         /config/setup/v1/folders
        02_snippets.json                        /config/setup/v1/snippets
        03_devices.json / devices.csv / .xlsx   /config/setup/v1/devices   (license authcodes redacted)
        hierarchy.json / hierarchy.txt
        folders/<container>/NN_<type>.json      ?folder=<container>   (only objects owned by <container>;
                                                device folders: ?folder=<serial>, fallback ?device=<serial>)
        snippets/<snippet>/NN_<type>.json       ?snippet=<snippet>
    MIGRATION_CHECKLIST.md
```

All `mobile-users` endpoints are queried with `?folder=Mobile Users` (`mu-folder=`). Identity objects defined in a
parent folder (e.g. `Prisma Access`, `All`) are reported as `inherited_or_predefined`.

* **Import order**: `infra` → `config` → `remote-networks` → `service-connections` → `mobile-users` → `prisma-browser`; `iam` is not imported (category `documentation`); inside an area the files `01`… are in import order
  (an entry only references entries with a lower number or of an earlier area).
  `manifest.json` lists the full order in `import_order` (`area/endpoint`).
* `infra/90_locations.json` is also fetched with `area=remote-networks` / `service-connections` / `mobile-users` alone (needed for the IP mapping);
  `manifest.json` marks it `fetched_as: context`.
* Every endpoint file keeps the API data (`data`) plus `endpoint`, `url`, `tsg_id`, `fetched_at`, `http_code`,
  `status`, `error`. Normalisation (dropping `id`, read-only fields, sorting) is done by compare/import.
* **Secrets are redacted** before writing: `shared-infrastructure-settings.api_key` → `***REDACTED***`
  (listed in the file under `redacted`). The value is only kept in memory for the egress-IP call.
* A failing endpoint does not stop the export; it is recorded with `status: error` in its file and in `manifest.json`.
  Prisma Browser and IAM endpoints are optional: HTTP 401/403/404 (product not licensed, no permission) gives
  `status: unavailable` and is listed under `unavailable`, not counted as error.

### manifest.json

`format_version` (8), `tool`, `areas`, `tsg_id`, `api_url`, `folders` (RN, SC, MU), `created_at`, `import_order`,
per-endpoint `area`/status/count/http_code, `infra` summary, `mobile_users` summary, `ip_mapping` (summary per area),
`secret_lists` (counts per area: `psk`, `bgp_secret`, `secret`), `prisma_browser`, `iam` and `config` summaries, `unavailable`,
`migration_checklist` and `import_hints` (each with `area`).

`mobile_users` summary (null without area `mobile-users`): `portal_hostname`, `ip_pools` per pool name,
`deployment_regions` (number of locations per region), number of `dns_servers`, `agent_profiles`, `tunnel_profiles`,
`authentication_profiles_used` (mobile-agent authentication settings), `authentication_profiles`, `certificates`,
number of `local_users`.

`infra` summary (null without area `infra`): `infrastructure_subnet`, `infrastructure_subnet_ipv6`, `ipv6`,
`infra_bgp_as`, `tunnel_monitor_ip_address`, `loopback_ips`, `bgp_routing` (routing preference, backbone routing,
accept route over SC, outbound routes for services, host route to IKE peer, withdraw static route),
`internal_dns_servers` (name, domain, primary, secondary), number of `locations`.

`import_hints`:

* `redacted` – secret fields not written to disk; tenant specific, never imported.
* `derived_read_only` – `loopback_ips`, `tunnel_monitor_ip_address`, `captive_portal_redirect_ip_address`,
  `egress_ip_notification_url`: derived by Prisma Access, compare only, not imported.
* `pre_shared_key` – IKE gateways using a PSK. No key value is written to the manifest; use `psk-list` for the import.
* `bgp_secret` – remote networks / service connections with a BGP authentication secret
  (`protocol.bgp.secret`, for service connections also `bgp_peer.secret`); see `bgp-secret-list.csv`.
* `intra_dependency` – service connections referencing another service connection as `backup_SC`: import all service
  connections without `backup_SC` first, then set it.
* `certificate_private_key` – certificates of the MU area: private keys are not exported by the API; import them
  manually (PKCS12 / PEM with key) on the target tenant before the mobile-agent settings.
* `secret` – MU passwords / shared secrets (see `secret-list.csv`).
* `owner_not_exported` – config: inherited objects whose owner container is not exported (predefined / filtered).
* `idp_synced_groups` – Prisma Browser user groups from an identity provider (not created by import).
* `unpublished_draft` – the source tenant has unpublished Prisma Browser changes (export = active configuration).
* `publish_required` – Prisma Browser import writes a draft, publish afterwards.
* `service_account_secret` / `iam_documentation` – IAM is documentation only; new service accounts on the target.
* `inherited_or_predefined` – entries not defined in the export folder itself (`snippet` set, e.g. `predefined`, or a
  parent folder). Import references them but does not create them.

### remote-networks/ip-mapping.json / ip-mapping.csv

One row per remote network:

| column | source |
|---|---|
| `region`, `spn_name`, `license_type`, `ipsec_tunnel`, `secondary_ipsec_tunnel` | remote network |
| `service_ip_address`, `fqdn`, `loopback_ip_address` | remote network `details` (Prisma Access side) |
| `bgp_*` | remote network `protocol.bgp` |
| `branch_peer_address` | remote network → IPsec tunnel → IKE gateway `peer_address` (branch side) |
| `location_display`, `egress_ip_addresses`, `egress_match` | region → `infra/90_locations.json` `value/region` → `display` → egress-IP `zone`; only addresses with `serviceType=remote_network` |

`egress_match: none` means no automatic match; check `infra/92_egress-ip.json`.
`egress_zones_without_remote_network` lists egress zones no remote network was mapped to.

A new tenant gets new Prisma Access IPs, so this file is also the checklist for the branch firewall changes
(peer address, allow lists).

### service-connections/ip-mapping.json / ip-mapping.csv

One row per service connection:

| column | source |
|---|---|
| `region`, `onboarding_type`, `ipsec_tunnel`, `secondary_ipsec_tunnel`, `backup_SC` | service connection |
| `subnets`, `nat_pool`, `source_nat`, `qos_profile` (only if `qos.enable`), `no_export_community` | service connection |
| `bgp_*` | service connection `protocol.bgp` |
| `bgp_peer_*` | service connection `bgp_peer` (local / peer IPv4 and IPv6) |
| `peer_address` | service connection → IPsec tunnel → IKE gateway `peer_address` (data center / CAN side) |
| `location_display` | region → `infra/90_locations.json` → `display` |

The egress-IP API has no service type for service connections, so there are no egress columns.

### <area>/psk-list.csv

One row per IKE gateway with a pre-shared key (`remote-networks` and `service-connections`):

| column | content |
|---|---|
| `ike_gateway` | gateway name – key for the import |
| `ipsec_tunnel`, `remote_network` / `service_connection`, `branch_peer_address` / `peer_address` | context only, to find the right key |
| `psk_current` | decrypted PSK from the export (`PanosCrypto`, default or `master-key=`); `DECRYPT_FAILED` if not possible |
| `psk_new` | empty – fill in to set a new PSK on the target tenant, or the existing PSK if `psk_current` is `DECRYPT_FAILED` |
| `psk_sha1` | base64 SHA1 of the PSK, taken from the exported encrypted value – used to verify `psk_new` |

Import rule (`SCMPrismaAccessExport::loadPSKList()`): `psk_new` if filled, otherwise `psk_current`.
`psk_new` is optional. A gateway with empty `psk_new` and empty / `DECRYPT_FAILED` `psk_current`, or a duplicate
gateway name, is reported as error, so the import can stop in dry-run before creating anything.
Values are used exactly as written (no trimming). Gateways using certificates are not listed.

The file holds cleartext secrets: it is created with mode 0600, is not referenced by name in `manifest.json`
(only counts under `psk_list`) and should be kept out of git and tickets. Rotate keys if it leaks.

Note: `PanosCrypto::decrypt()` returns `""` instead of throwing on a wrong master key; the export treats an empty
result as `DECRYPT_FAILED`.

**Strata Cloud Manager tenants do not use the PAN-OS default master key.** The first live run: all PSKs in the
standard PAN-OS format version 1 (`-AQ==` + base64 SHA1 of the cleartext + base64 AES-256-CBC), none decryptable with
the default key → `DECRYPT_FAILED`. The SHA1 part does not depend on the master key, therefore:

* fill `psk_new` with the existing PSKs (e.g. from the peer firewalls) and check them with
  `scm_pa_secret_check.php dir=<export dir>` – it reports per gateway whether the filled value **is** the PSK of the
  source tenant (`OK new = secret of the source tenant`) or a different one (`NEW`), without the master key and
  without printing a secret;
* the compare matches encrypted values by this SHA1: the same PSK in two tenants (different master keys, different
  encrypted values) is **no** difference, another PSK is a `secret` difference;
* the sync plan notes per secret whether the value from the list is verified or a new secret.

### scm_pa_secret_check.php

```bash
php utils/develop/sase/scm/scm_pa_secret_check.php dir=<export dir> [details] [fail-on-missing]
php utils/develop/sase/scm/scm_pa_secret_check.php file=<export dir>/remote-networks/psk-list.csv
```

Offline. Per list: usable entries (decrypted / filled = source secret / filled = different secret / not verifiable)
and missing ones; with `details` one line per entry. Prints keys (gateway names), never secrets. `fail-on-missing`:
exit code 2 if an entry has no usable value.

### <area>/bgp-secret-list.csv

One row per connection and BGP secret field:

| column | content |
|---|---|
| `object` | remote network / service connection name |
| `field` | `protocol.bgp.secret` or `bgp_peer.secret` |
| `bgp_peer_ip_address` | context only |
| `secret_current` | decrypted secret; `DECRYPT_FAILED` if not possible |
| `secret_new` | empty – fill in to set a new secret on the target tenant |
| `secret_sha1` | base64 SHA1 from the exported encrypted value (verification, see `psk-list.csv`) |

Import rule (`SCMPrismaAccessExport::loadBGPSecretList()`, key `object|field`): `secret_new` if filled, otherwise
`secret_current`; same error handling and file protection as `psk-list.csv`.

### mobile-users/ip-mapping.json / ip-mapping.csv

One row per MU location (`mobile-agent-infrastructure-settings` → `deployment.region[].locations[]`, fallback
`mobile-agent-locations`): `deployment_region`, `location`, `location_display`, `gp_gateway_active`,
`gp_gateway_pre_allocated`, `gp_portal_active`, `gp_portal_pre_allocated`, `egress_match`.
The egress IPs come from `infra/92_egress-ip.json` (`address_details` with `serviceType` `gp_gateway` / `gp_portal`,
split by `addressType`); the JSON also holds `portal_hostname`. A new tenant gets new GlobalProtect IPs – allow lists
of SaaS applications and partners have to be updated.

### mobile-users/secret-list.csv

Generic list of all secret fields found in the MU area – one row per value:

| column | content |
|---|---|
| `endpoint`, `object`, `path` | where the value is, e.g. `ldap-server-profiles`, `AD`, `bind_password` |
| `secret_current` | decrypted value (`-…` master-key format), `HASHED` for hashes (`$…`, e.g. local user passwords), `DECRYPT_FAILED`, or the value as returned |
| `secret_new` | empty – fill in for the target tenant |
| `secret_sha1` | base64 SHA1 from the exported encrypted value, if it is one (verification) |

Detected: fields named `secret`, `password`, `passwd`, `passphrase`, `key` or `*_password` / `*_secret` / `*_key`
(except `public_key`, `key_type`, `key_size`, `key_usage`), and name/value entries like
`gp_app_config.config[]` whose name contains `password`, `passcode`, `override-key` or `secret`.

Import rule (`SCMPrismaAccessExport::loadSecretList()`, key `endpoint|object|path`): `secret_new` if filled, otherwise
`secret_current`; `HASHED` and `DECRYPT_FAILED` require `secret_new`. Same file protection as `psk-list.csv`.

### config

**Hierarchy.** `config/hierarchy.json` is built from `/config/setup/v1/folders` and `/config/setup/v1/snippets`:
folders in depth-first order with `parent`, `depth`, `path` (root → folder), `snippets` (attached snippets **in API
order**), `children` and `inheritance_chain` (for every level root → folder: the folder, then its snippets in order).
Snippets list `attached_to` (folder + position). `hierarchy.txt` shows the same as an indented tree. Folders are
ordered by parent, independent of the response order.

**Owned objects only.** A query for a container also returns the objects of its parent folders and attached snippets.
Every object is stored only at its owner (field `snippet`, else `folder` of the object): in
`folders/<container>/` or `snippets/<snippet>/` (`<container>` with unsafe characters replaced by `_`). Each file
contains `container`, `container_kind`, `inherited_skipped` (objects of other owners in that answer) and `data`
(owned objects). Objects without owner field are kept. Objects of a predefined snippet that is not queried (without
`config-predefined-snippets`) that the answers of the exported folders hold (e.g. the zone protection profile
`best-practice` of the predefined snippet `default`, attached to `All`) are kept in `snippets/<snippet>/` (`"predefined":
true`, `fetched_as` inherited; not with `container=`) - read by `in=scm-export://`, not listed in the manifest endpoints
(compare / sync / change leave predefined content out); counted in `manifest.json` → `config.predefined_snippets_inherited`.
The same for the security / decryption profiles and profile groups of the owner `predefined` (e.g. `best-practice`):
`snippets/predefined/`; its other objects (regions, certificate authorities, …) are counted only.
Other inherited objects whose owner is not exported (`container=` filter, device folders) are counted per owner in
`manifest.json` → `config.owners_not_exported` (each object once).

**Internal UI API sections of security profiles (`config/internal/<type>.json`).** The public API returns only part
of vulnerability, virus-and-wildfire, anti-spyware and DNS security profiles (missing: decoder actions, WildFire
inline ML, inline cloud analysis, rule action `default`, advanced DNS categories – SECURITY_PROFILES_public_vs_internal_api.md).
After the public types the export reads `GET /api/config/v9.2/Objects/<VulnerabilityProtectionSecurityProfiles |
WildFireAndAntivirusSecurityProfiles | AntiSpywareSecurityProfiles | DnsSecurityProfiles>?folder=&type=container|cloud`
once per exported folder (the answer contains the folder, its parents and attached snippets) and stores the entries
(PAN-OS structure as JSON, one per `@uuid` = id of the public API) with `host`, `folders`, `errors`. `in=scm-export://`
loads these profiles complete; `scm_pa_xml_to_change.php` turns changes of these sections into `_internal`. If the
first folder is refused (wrong region host, no permission) the type is skipped with a message (`ui-api-host=`).

**Query plan (`config-mode`).** The answer of a folder is its *effective view*: its own objects and the inherited
objects of its parents and their snippets - but an inherited object is left out when a nearer scope has an object of
the same name (measured on a live tenant with `scm_cloud_api_probe.php area=config-pages`: 4899 addresses and 58
services of a snippet attached to `All` were missing in the answer of a child folder, every one of them shadowed by an
object of the same name of a folder in between; the pages themselves were complete).
`leaf` (default): per type the deepest eligible folders are queried, device folders and every snippet directly (the
answer of a snippet holds its own objects). Every folder in between is then checked by count: one request with one
entry per page gives `total` of its answer, compared with the number of names of its scopes already read (the folders
and snippets of its inheritance chain, the predefined owners, snippets attached nowhere; a name counted once). A folder
with another count (or without an answer) is queried directly - then its objects shadowed below are read as well.
The check runs in rounds: only the topmost folders with another count are read directly; the folders below them are
counted again with every owner that direct answer held (what a folder sees, the folders below it inherit - e.g.
predefined snippets whose objects only the answers of `All` and the folders in between show, not the deepest
folders). "total" is asked once per folder. The
console shows per type `leaf check: N folder(s) in between, M complete by count, K queried directly - count differs:
<folder> (<total> <> <names>)`; `manifest.json` → `config.leaf_check`. The check errs only on the safe side: a count
that differs for another reason (rules of the same name in two folders) costs one direct query, nothing is lost.
`all` (on request): every container (folder, device folder with `config-devices`, snippet) is queried directly per
type - complete as well, but slow: every answer repeats all inherited objects.
Both modes: the answers are split by owner and every object is stored once, in its own container.
Both modes: a type that answers 401 / 403 / 404 is not queried again for the same kind of container (folder / device /
snippet). Rule bases: folders have a `pre` and a `post` rule base (files `<nn>_<type>-pre.json` / `-post.json`),
snippets have one rule base, queried without `position` (file `<nn>_<type>.json`); the folder answer does not contain
the rules of attached snippets, so snippets are always queried directly; `variables` (`CONFIG_ALL_MODE_TYPES`) are
queried for every folder in both modes (an override in a child folder hides the parent value).
An explicit `container=` filter always queries exactly those containers.
Every file lists the queries it was built from (`source_queries`); `manifest.json` → `config.mode`, `api_queries`,
`skipped_unavailable`, `http_requests`, `parallel`, `page_size`, `seconds`, `warnings`.

**Speed.** Every leaf answer repeats all inherited objects (e.g. everything in `All` / `Shared` and the predefined
objects), so the volume is roughly *queries × inherited objects*. Per type the queries run in parallel
(`config-parallel`, default 16): first one query per container kind (folder / device / snippet) to find out whether the
type is available, then all others; remaining pages of a query are requested in parallel as soon as the first page
reports `total`. Large pages (`config-page-size`, default 10000) cut the number of requests. A list whose pages hold
fewer different ids than `total` (pages without an order can repeat entries and leave out others) is read again in the
order of the ids (`sort=id`) - console `! … different ids … read again`. The console shows per type
the number of objects received and the time. Measured on a large tenant: the time goes into the number of requests
(about 3 - 4 s per answer), not into the data - an empty type costs as much as a full one.
Up to 8 types are read at the same time; `config-parallel` is the limit of the requests of all of them together. The
files, the manifest and the console follow in the order of the types - the export is the same as with
`config-parallel=1`, a line of the console comes when the types before it are done. The time of a type overlaps with the
others; `config.by_group` holds the share of each group in the whole time.

HTTP 429 (rate limit): the export lowers `config-parallel` once to 8 for the rest of the run (console `! HTTP 429 …`,
warning, `manifest.json` → `config.parallel_lowered`); lower it further by hand if 429 answers stay frequent.
The device setting types, route-access-lists and route-prefix-lists are asked without `limit` / `offset`: with them SCM
answers HTTP 500.
A type whose first 8 queries all answer HTTP 5xx is asked again after 5 seconds: one folder, one snippet, one firewall. If
one of them answers, the type is read as usual; if none does, the other containers are not queried: console `! the first
8 queries answered HTTP 500, asked again after 5 s (folder: HTTP 500, …) - N container(s) not queried`, `manifest.json` →
`config.server_error_types`, one checklist item "Types answering with a server error" instead of one failed endpoint per
container. Read such a type again later with `config-types=<type>`. Until a type answered once, its queries are fetched in
chunks of 8. A type that answers for some containers and with HTTP 5xx for others: the failed queries are sent once more at
the end of the type.
End of the export: `N type(s) answer with a server error (HTTP 500), not exported: …`; `N endpoint(s) failed` counts the
queries sent that failed (`manifest.json` → `errors`), `N endpoint(s) not queried` the containers left out
(`not_queried`; the endpoint has the status `error` and `not_queried: true` - data can be missing there).
A type that is not available in the deepest folders (HTTP 401/403/404, type not allowed in the folder - e.g.
`qos-profiles` in the Prisma Access folders) is not asked directly in the folders above them either (console `N folder(s)
not queried: the type is not available in the folders below them`; measured: 28 such queries cost 250 s and found
nothing). A leaf query that failed otherwise (HTTP 5xx, timeout) still leads to direct queries of the folders above.
Predefined entries every folder answer holds (owners outside the hierarchy, objects without a folder / snippet field)
count as visible everywhere in the leaf check.
Answers are fetched in chunks of 2 × `config-parallel` (of all types together) while they are processed, so memory stays bounded (console:
peak memory per type). Objects of owners that are not exported (predefined, filtered) are only counted
(`owners_not_exported`: per owner the maximum of one answer – every answer that includes an owner contains all of its
objects). Owners `snippet:predefined` / `folder:predefined` (`PREDEFINED_OWNERS`) are predefined content and only counted. The
legacy owner name `folder:Shared` (former name of the Prisma Access folder) is mapped to `folder:Prisma Access`
(`OWNER_ALIASES`, only if `Shared` is not a real folder): the objects are exported, compared and synced there
(`manifest.json` → `config.owner_aliases`, checklist info item).
Objects whose owner is still not in the folder / snippet list are kept in
`config/owners-not-in-hierarchy.json` (`manifest.json` → `config.owners_not_in_hierarchy`, checklist item); they are
not part of compare / sync. `_seen_in` per owner lists the queried containers whose answer contained them – this shows
where the owner sits in the inheritance (only leaves below `Prisma Access` → a Prisma Access level, leaves below
other folders as well → `All` level).
Types in `CONFIG_HEAVY_TYPES` (`applications`) are skipped unless requested
(`manifest.json` → `config.types_skipped_heavy`, checklist item "Custom applications not exported").

**Containers.** Folders of type `container` (device folders of type `cloud` / `on-prem` with `config-devices`), then
snippets (predefined ones with `config-predefined-snippets`). A device folder is queried with `folder=<serial>`; if the
API refuses that (HTTP 400 / 404), `device=<serial>` is used for that device. An owner field `device` is treated like
`folder`.

**Prisma Access folders** (`Prisma Access`, `Remote Networks`, `Service Connections`, `Mobile Users`,
`Mobile Users Container`, `Mobile Users Explicit Proxy`): only the groups `objects` and `policies` are exported in the
config area – their network / identity settings are exported by the areas `remote-networks`, `service-connections`
and `mobile-users`.

**Sync** (`config-base=`) - a part of the configuration read again, the rest from an earlier export. The time of an
export grows with types x containers (a query each, about 7 - 9 queries per second with `config-parallel=16`); a sync
asks only for what changed:

```
# the addresses and address groups of every folder / snippet / device
php utils/develop/sase/scm/scm_pa_export.php in=scm-api://<TSG_ID> area=config outdir=export config-sync=address config-base=export/<TSG_ID>
# the NAT rules of one folder
php utils/develop/sase/scm/scm_pa_export.php in=scm-api://<TSG_ID> area=config outdir=export config-sync=rule:nat container="Branches" config-base=export/<TSG_ID>
```

The new export folder holds the whole configuration again (`in=scm-export://`, `scm_pa_compare.php`, …). Per file
(one container, one type): read now - the new file, also an empty one (objects deleted in SCM are gone); read now with
an error while the base has it - the file of the base stays (console, `config_sync.kept_on_error`); not read now - the
file of the base, but not of a container the tenant does not have any more. The hierarchy (folders, snippets, devices)
is always read. `manifest.json`: `config_sync` (base, types, containers, files taken over), the endpoints of the files
of the base carry `from_base`.

- **What the objects read refer to is read as well** (`config-sync=`): after the types of the list the types its objects
  name, and theirs, until nothing new is named - a rule read again shows the address it names as it is now. Rules: by
  their fields (`source` / `destination`: addresses, address groups, regions, external dynamic lists; `service`;
  `application`; `category`; `tag`; `profile_setting`: profile groups and their profiles; `log_setting`; `schedule`;
  HIP; `from` / `to`: zones) - a field no rule read uses (only `any`) reads nothing. Other types: address groups →
  addresses, tags; service groups → services; profile groups → the profiles; … (`CONFIG_TYPE_REFERENCES`,
  `CONFIG_RULE_TYPE_FIELDS`). Only types the base export has (the scope the tenant was read with); the console and
  `config_sync.followed` / `followed_not_in_base` name them. `config-types=` reads exactly the types given.
- `container=` asks only the named folder / snippet / device. Its answer holds what it **inherits** as well: changed
  and new objects are updated in the files of their owners (`config_sync.inherited_updated`, `sync_inherited` in the
  file). Nothing is removed there - an object missing in the answer of a folder below can be hidden by one of the same
  name. Rules of other folders are not taken over. The security profile sections of the internal UI API (one file for
  all folders) stay as in the base.
- What is not read stays as old as the base: the result is a **mixed state** for every list the sync did not reach
  (e.g. the rules after a sync of the addresses: a rule created since then is missing).

**Types** (pan.dev, not pan-os-php's own list – so the verification can find gaps), in import order, per group
(`config-scope=`):

| group | types |
|---|---|
| `objects` | variables (`/config/setup/v1`), tags, addresses, address groups, regions, services, service groups, schedules, external dynamic lists, dynamic user groups, applications, application filters / groups, URL categories, HIP objects / profiles, HTTP / syslog server profiles, log forwarding profiles, auto-tag actions; security profiles (anti-spyware, vulnerability, WildFire / AV, DNS security, file blocking, URL access, decryption, SaaS, AI) and profile groups |
| `identity` | `/config/identity/v1`: certificates, trusted CAs, certificate profiles, OCSP responders, SCEP profiles, TLS service profiles, SAML / LDAP / RADIUS / TACACS+ / Kerberos server profiles, MFA servers, local users / user groups, authentication profiles / sequences / portals |
| `network` | `/config/network/v1`: interface management profiles, link tags, LLDP profiles, zone protection profiles, ethernet / aggregate interfaces, layer 2 / layer 3 subinterfaces, loopback / tunnel / VLAN interfaces, DHCP interfaces, zones, route access / prefix / community / path access lists, BGP route maps / redistributions / address family / authentication / filtering / redistribution profiles, OSPF auth profiles, logical routers, DNS proxies, IKE / IPsec crypto profiles, IKE gateways, IPsec tunnels, QoS profiles, SD-WAN path quality / SaaS quality / traffic distribution / error correction profiles |
| `policies` | rule bases as `-pre` / `-post`: security, decryption, authentication, app-override (`/config/security/v1`), NAT, PBF, QoS, SD-WAN (`/config/network/v1`) |
| `device` | `/config/device/v1`: general, management interface, service, service route, authentication, session, session timeouts, TCP, content-ID, update schedule, VPN, login banner settings; log match lists (system, config, user-ID, HIP match, GlobalProtect, IP tag – `/config/network/v1`) |

Groups `objects` and `identity` come first, `network` before `policies` (zones / interfaces before rules). A type that
answers 401/403/404 is `unavailable` (`config.types_unavailable`), not an error – several paths of the network /
device groups are derived from the pan.dev navigation and must be confirmed on a live tenant.

**Devices.** `/config/setup/v1/devices` → `config/03_devices.json` (license `authcode` replaced by `***REDACTED***`)
and `config/devices.csv` (serial, name / display name / hostname, model, family, type, folder, snippets, labels,
connected / since / last disconnect, management IP / MAC, software / content versions, HA state / peer, license
match, description) and the same list as `config/devices.xlsx` for Excel / Google Sheets (opened from the CSV file, they drop the
leading zeros of a serial number). `hierarchy.txt` shows each device folder with display name, model, version, connection state
and HA peer; devices that are not a folder of the hierarchy are listed with their `folder` field.

`manifest.json` → `config`: number of folders / snippets, exported containers, owned objects per type and per
container, `owners_not_exported`, `types_unavailable`, `devices` (total, connected, not connected, by model, by
folder, HA pairs, without folder), options.

### prisma-browser

Lists use cursor pagination (`limit=1000`, `cursor` from `pageInfo`); the four policies are single objects with
`rules` and `sections`. The export reads the active configuration. Catalog applications are predefined
(`inherited_or_predefined`), IdP-synced user groups need the IdP integration on the target tenant. After an import the
draft must be published (`POST /seb-api/v1/configuration-management/draft/publish`); logos / assets are not exported.

### iam/access-policies.csv

One row per access policy: `principal`, `principal_type`, `role`, `resource`, plus empty `principal_new` /
`resource_new` to fill in for the target tenant (principals and the TSG in `resource` differ). Service account secrets
cannot be read – create new service accounts on the target tenant and update `.panconfkeystore` / automation.
`principal_type` comes from the API; if missing it is derived from the principal (`*.iam.panserviceaccount.com` →
`service_account`, e-mail address → `user`).

`manifest.json` → `iam`: `access_policies`, `access_policies_by_role`, `access_policies_by_principal_type`, counts of
`roles`, `permission_sets`, `permissions` (names in the `iam/*.json` files), names of `custom_roles` and
`service_accounts`.

### dlp

Enterprise DLP is a service of its own: its configuration is not in the SCM configuration API, the security rules /
profile groups of SCM only reference it. `area=dlp` reads it with the same service account (an account without a DLP
role / a tenant without the licence: the endpoints are `unavailable`, no error).

| File | Source | Content |
|---|---|---|
| `01_data-patterns` … `08_peripherals`, `09_ocr-settings` | public API v2 (`/v2/api/…`, pan.dev) | the **custom** entries; OCR per service |
| `NN_<name>-predefined` | the same answer | the **predefined** entries of the vendor (data patterns, dictionaries, document types, data profiles, DLP rules) |
| `20_data-filtering-settings`, `21_exclusion-apps`, `22_exclusion-urls`, `23_tenant-settings`, `24_icap-configs`, `25_euc-templates` | the API the DLP pages of Strata Cloud Manager use (`/v1/api/…`, not documented - may change without notice) | what the public API lacks |
| `90_channels`, `91_supported-regions`, `92_role` | the same | context: the channels of the tenant, the DLP role of the service account (what it may read) |

Every file keeps the data of the API, plus `_refs` per entry: the names of the DLP entries it references by id
(DLP rule → data profile → data patterns / dictionaries). Ids differ per tenant; `scm_pa_compare.php` compares these
references by name.

**Predefined entries.** They are vendor content, the same in every tenant (more than a thousand data patterns) - so
they are held once in pan-os-php and **not stored per tenant**: `utils/develop/sase/scm/dlp_predefined.json` (by name;
references as `@<endpoint>:<name>`).

* With the reference, `NN_<name>-predefined.json` of a tenant holds only what is **not as the reference**: `name`,
  `id`, `hash`, `reference`: `differs` (then `differs`: the fields with the values of this tenant, e.g. another
  `status`) | `unknown` (not in the reference: the complete `entry`); `predefined.missing_in_tenant`: entries of the
  reference this tenant does not have; `predefined.equal`: how many are as the reference. A tenant that is as the
  reference has an empty list.
* `93_predefined-ids.json`: the names behind the ids of predefined entries the stored entries reference (a custom data
  profile with a predefined data pattern) - ids differ per tenant, the compare needs the names.
* Without the reference, or with `dlp-predefined-full`: all predefined entries, complete.
* The key of an entry is its name (`_key`). Palo Alto Networks uses some names of predefined data patterns more than
  once: there the key is the name with the fields that tell the entries apart (`<name> {detection_technique=…}`); the
  reference names these fields (`key_fields`), so that every tenant builds the same keys. `format` 2 - a file of the
  first format (by name only) is not used, the export says so.
* Which file: `PANOSPHP_DLP_PREDEFINED` of the environment (the config viewer: the reference of the installation,
  Account → App-ID and MaxMind), else the one shipped with pan-os-php. `dlp-predefined-out=<file>` writes the update
  into another file.
* The reference is updated only on demand, by the maintainer: `area=dlp dlp-predefined-update` against a tenant
  writes the file (then commit it). A tenant on a newer content state shows up as `differs` / `unknown` - that is the
  signal to update.

**Nothing of a tenant is in the reference** (it is part of pan-os-php): ids, `tenant` / `tenant_id`, authors and time
stamps are left out at every depth, and before the file is written it is searched for the identifiers of the tenant
(TSG id, DLP tenant id, the account, the values of the `tenant` fields) - one found inside a value: the update stops,
the file is not written.

A list that holds fewer entries than the API names (seen with the data patterns) is said in the output and kept in
`manifest.json` → `dlp.incomplete`. `manifest.json` → `dlp`: per endpoint `custom` and `predefined` (stored, equal,
differs, unknown, missing_in_tenant), `predefined_reference` (date of the reference).

Not exported yet (no path known: pages not read yet): alert settings, syslog / data transfer, API tokens, Email DLP
policies - `todo/scm-cie-dlp-iam-coverage.md`.

### cie and tenant

`area=cie` reads the Cloud Identity Engine of the TSG with the public Directory Sync API (the service account token is
accepted on the SCM API host):

| File | Request | Content |
|---|---|---|
| `01_domains` | `GET domains` | the directories of the tenant |
| `02_group-counts` | `POST cache-groups` per domain, one entry asked for (a query: it reads) | how many groups a directory has |
| `03_dug-categories` | `GET cloud-dug-definition/category?domain=` | categories / attributes of the cloud dynamic user groups, one entry per domain |
| `04_dug-groups` | `GET cloud-dug-definition/group?domain=` | the cloud dynamic user groups, one entry per group with its definition (`_definition`) |
| `05_groups` - **only with `cie-groups`** | `POST cache-groups` per domain, 1000 per page | the groups: common name, distinguished name. A directory with thousands of groups takes minutes |
| `06_auth-profiles` | `GET /cie/cas/v1/detailed-auth-profiles` (+ `auth-profiles` for mode / MFA) | the authentication profiles: name, their authentication types, the default one and the group map **by name**, the directory attributes |
| `07_auth-types` | the same answer | the authentication types the profiles use (SAML, OIDC, client certificate): IdP addresses and settings, `_profiles`. No id of the tenant, no secret; a certificate as subject, serial number, expiry and SHA-256. A type no profile uses is not returned by the API |

The entries of 2-5 get `_domain` and `_name` (added by the export: the key of the compare). Users are not exported
(personal data). **Not exported, because no API returns it to a service account** (the API of the CIE pages works with
the session of the browser only): agents, sync intervals, group filters, the attribute mapping, authentication types /
profiles, CA chains. `scm_pa_compare.php` names these parts as **not checked**.

`area=tenant`: `02_scm-version` - the release of Strata Cloud Manager (`software_version`, e.g. `<year>.R<n>.<n>`: the
"Cloud Management Version" of the overview; `GET https://api.apps.paloaltonetworks.com/config/settings/software-version`).
`03_prisma-access-version` - the Prisma Access version with its release type and the PAN-OS of its dataplane
(`dp_curr_version_display`, `dp_curr_version`), the content version, plugin, the GlobalProtect versions offered
(internal UI API `/api/extensions/gpcs/pa-panos-versions/current` on the UI host of the region: `ui-api-host=`; only the
version fields are stored - not the help texts, not the contact data of the customer). Both are optional: an API that
refuses the token is listed as unavailable. Compared by `type=scm-compare` (the content version is not).
`01_instances` - the product instances of the TSG (`app_id`, licence / `sku`, `status`, `region`,
`associations`, the ids of the tenant). The instance with `app_id` = `directory_sync` is the Cloud Identity Engine of the
TSG (its `tenant_id` is the CIE tenant id). The activation code (`auth_code`) is not stored. `manifest.json` →
`tenant`: the products, region / status of CIE, `scm_version`, `prisma_access` (version, PAN-OS of the dataplane, content); → `cie`: domains, groups (per domain), cloud dynamic user groups.

Enterprise DLP reads the lists of the public API in a fixed order (`sort=id,asc`): without one the API pages without
an order and returns about half of a long list (`todo/scm-cie-dlp-iam-coverage.md`).

### MIGRATION_CHECKLIST.md

Generated from the export (hints, counts, failed / unavailable endpoints) plus fixed items, sorted by status
`action_required` → `check` → `info`. Also in `manifest.json` as `migration_checklist`
(`id`, `status`, `area`, `title`, `detail`, `objects`). Items include: license / units (with the source RN bandwidth),
export errors, secrets (PSK, BGP, MU), certificates with private key, new IPs for branch / DC / allow lists,
`backup_SC`, ZTNA connector, Explicit Proxy, CIE / logging, objects / policies, Prisma Browser publish, IAM, push.

### mobile-users: GlobalProtect parts from the internal UI API

Not available in the public API (status 2026-11): portal settings incl. **Clientless VPN** (`30_gp-portals.json`:
`clientless-vpn` hostname, DNS proxy, security zone, login lifetime, crypto settings), clientless applications /
application groups (`31_`, `32_`) and the trusted zones of Network Services (`33_gp-trusted-zones.json`). Same
mechanism as `explicit-proxy` (`ui-api-host=`, `internal`, `optional`, `write: none`); checklist item "GlobalProtect
settings without public API" when one of them contains data.

### mobile-users: Prisma Access Agent (internal UI API)

The Prisma Access Agent (successor of the GlobalProtect agent; internal names `ZTNAAgent` / `jupiter`) has no public
API: `40_pa-agent-app-settings.json` (app config: connect method, ADEM, MTU, MFA …), `41_pa-agent-client-auth.json`
(client authentication rules → authentication profiles), `42_pa-agent-global-settings.json` (re-authentication timers,
authentication override / cookie certificate), `43_pa-agent-token-lifetime.json`, `44_pa-agent-staged-rollout.json`,
context `91_pa-agent-tenant-settings.json`, `92_pa-agent-project-based-access.json`. Traffic steering of the agent
(replacement of the GlobalProtect split tunnel) and of GlobalProtect with forwarding profiles: the forwarding profiles
in `explicit-proxy/2x_forwarding-*.json` (profile type e.g. `global_protect_proxy`).

### explicit-proxy

There is no documented public API for Mobile Users Explicit Proxy. The area uses the **internal UI API** of Strata
Cloud Manager (calls captured from the UI, see [todo/scm-pa-export-next-steps.md](../../../../todo/scm-pa-export-next-steps.md) §6.1); it accepts
the service account token (`Authorization: Bearer`). The host is region specific: `ui-api-host=` (default
`paas-3.prod.eu.panorama.paloaltonetworks.com`; check with `scm_internal_api_probe.php` or the browser developer
tools – requests to `/api/config/v9.2/...`). Endpoints are marked `internal` in `manifest.json` and may change without
notice; HTTP 401 / 403 / 404 → `unavailable`.

| file | content |
|---|---|
| `01_ep-settings.json` | proxy URL, cookie lifetime, DNS, TLS termination, Prisma Access Browser, deployment / locations |
| `02_ep-auth-settings.json`, `03_ep-auth-ip-access.json`, `04_ep-block-settings.json`, `05_ep-users.json` | authentication, IP based access, block settings, licensed users |
| `10_proxy-server-profiles.json`, `11_upstream-proxy-rules.json` | upstream proxies |
| `20_…` – `24_forwarding-*.json` | forwarding profiles (GlobalProtect proxy / PAC): destinations, regional / custom proxies, user locations, source applications, profiles – folder `Mobile Users` |
| `90_mu-plugin-settings.json` | context: Mobile Users plugin settings (overlap with `mobile-agent-infrastructure-settings`, not compared) |

Answers of `/api/config/v9.2/...` are PAN-OS style: entries with `@name` / `@uuid` (compare key `@name`, `@uuid`
ignored). Documentation / compare only: the sync blocks this area (`write: none`); configure Explicit Proxy on the
target tenant manually (checklist item).

## Connector changes (`lib/misc-classes/PanSCMAPIConnector.php`)

* `sendSCMAPIRequest($method, $url, $body = false, $exitOnError = TRUE)` now returns
  `['http_code', 'response', 'json', 'errors']` and sets `Content-Type: application/json` when a body is sent.
  Default behaviour (derr on `_errors`) is unchanged.
* `getSCMResourceAll($url_config, $limit = 200)` – GET with limit/offset pagination, returns errors instead of exiting;
  handles single-object endpoints (`is_list = false`). If the first page fails with HTTP 400/403, the request is
  repeated once without `limit`/`offset` (some deployment endpoints answer "Access denied" to them).
* `getSCMResourceAll()` also accepts an absolute URL (other host, e.g. `https://api.sase.paloaltonetworks.com/iam/v1/...`).
* `getCursorResourceAll($url, $limit = 1000)` – cursor pagination (list in `data` / `items` / `results`, next cursor in
  `pageInfo.nextCursor` / `endCursor` / `cursor` or `next_cursor`, stops on `hasNextPage = false`).
* `getEgressIPApiKey($TSGid)` / `getPrismaAccessEgressIP($apiKey, $serviceType, $addrType, $location, $environment)`.
* Keystore lookup in `findOrCreateConnectorFromHost()` (SCM and SASE) now matches `tsg_id<TSG>` only at the start of
  the entry, so the `egressip_tsg_id<TSG>` entry is never taken as OAuth credential.

## To verify against a live tenant

* `internal-dns-servers` field names (`domain_name`, `primary`, `secondary`) and `bgp-routing` field names.
* Whether `api_key` of `shared-infrastructure-settings` is accepted by the egress-IP API.
* Which deployment endpoints really need the limit/offset fallback (`debugapi` shows the retry).
* `pre_shared_key` format returned by `ike-gateways`.
* Whether `remote-networks` and `bandwidth-allocations` need a `folder` parameter in your tenant.
* Region → location → egress zone matching (`egress_match`).
* `service-connections` / `service-connection-groups` / `traffic-steering-rules` field names; whether
  `service-connections` needs a `folder` parameter.
* `qos-profiles` endpoint path (`/config/network/v1/qos-profiles`) for folder `Service Connections`.
* BGP secret format (`protocol.bgp.secret`, `bgp_peer.secret`) – same master-key encryption as the PSK?
* `mobile-users`: whether identity endpoints return objects of parent folders with `folder=Mobile Users`;
  whether `agent-versions` / `enable` / `global-settings` accept the `folder` parameter; structure of
  `mobile-agent/locations`; which secret fields the API really returns (bind password, RADIUS secret, GP app passwords).
* Whether egress-IP `addrType=all` includes pre-allocated GlobalProtect addresses.
* `remote-networks/qos-profiles` path for folder `Remote Networks`.
* Prisma Browser: OAuth token of the SCM service account accepted on `api.sase…/seb-api`; `pageInfo` cursor field
  name; whether the policy GETs need `configurationVersion=active`; user group `source` / application `type` values.
* config: which types answer 404 in your tenant; whether objects of the queried container always carry `folder` /
  `snippet`; rule `position` values; how predefined objects are marked.
* IAM: access policy field names `principal` / `principal_type` / `resource`, pagination of the IAM endpoints
  (paths and list format confirmed).

## Endpoint metadata

`ENDPOINT_META` / `endpointMeta()` in `lib/SCMPrismaAccessExport.php` describe per endpoint the identity key,
singleton, ignored / secret fields, ordered lists, references and write mode – used by `scm_pa_compare.php` and the
planned sync, see [README_pa_compare.md](README_pa_compare.md#endpoint-metadata).

## Code

* `scm_pa_export.php` – CLI; `scm_rn_export.php` / `scm_sc_export.php` / `scm_mu_export.php` / `scm_pb_export.php` /
  `scm_iam_export.php` / `scm_config_export.php` – wrappers with one area
* `lib/SCMPrismaAccessExport.php` – export logic; area/endpoint list in `getAllEndpoints()`, connection areas
  (folder, connection endpoint) in `CONNECTION_AREAS`; results are keyed `area/endpoint`
  (`SCMRemoteNetworkExport` remains as class alias)
