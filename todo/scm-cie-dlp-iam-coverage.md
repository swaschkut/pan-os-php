# SCM: Cloud Identity Engine, Enterprise DLP, Identity & Access - coverage for the tenant compare

**Status:** DLP: probe run against a tenant 2026-12-18 (the service account token is accepted by the public API v2 and
by the API of the DLP pages), export and compare built (steps 4, 5) - first export of a tenant open. CIE, IAM gaps:
inventory from the public documentation only.

## Why

pan-os-php compares two tenants (`type=scm-export` of each, then `type=scm-compare`; the sync between two tenants is the
plug-in `scm-migration`). "In sync" can only be said for what the export holds. Three parts of a tenant live outside of
the SCM configuration API:

* **Cloud Identity Engine (CIE)** - directories, groups, cloud dynamic user groups, authentication
* **Enterprise DLP** - data patterns, data profiles, ... (the security rules of SCM only reference them)
* **Identity & Access (IAM)** - roles, access policies, service accounts

Rule (decided 2026-12-18): **what the public API does not return is read from the internal UI API** (the API the web UI
uses; it accepts the service account token for SCM - `PanSCMAPIConnector`, `SCMPrismaAccessExport`, endpoints with
`'internal' => true`). What neither returns is reported by the compare as **not checked** - never as "equal".

Three columns per item:

* **public** - documented on pan.dev
* **internal** - internal UI API: the path comes from the browser (developer tools / HAR of the page); empty = not known yet
* **export** - in `scm-export` today

## 1. Identity & Access (IAM)

Public API: `https://api.sase.paloaltonetworks.com/iam/v1/…`, token of the service account
(https://pan.dev/sase/api/iam/).

| Item | public | internal | export |
|---|---|---|---|
| roles (predefined) | `GET roles` | - | yes: area `iam`, `roles` |
| custom roles | `GET custom_roles` | - | yes: `custom-roles` |
| permission sets | `GET permission_sets` | - | yes: `permission-sets` |
| permissions | `GET permissions` | - | yes: `permissions` (context) |
| service accounts (no secret - the API returns it only when one is created) | `GET service_accounts` | - | yes: `service-accounts` |
| access policies (principal, role, resource) | `GET access_policies` | - | yes: `access-policies`, `access-policies.csv` |
| user accounts | only `GET sso/users` = "verify one user" (by e-mail), no list | ? | no - the users appear as principals of the access policies |
| everything else of the pages Identity & Access (e.g. how administrators log in) | not found | ? (HAR) | no |

Compare: `iam` is an area of `scm-compare` today (key of an access policy: principal + role + resource; principals and
TSG ids are tenant specific - `name-map=`). Open from `todo/scm-pa-export-next-steps.md`: pagination of the IAM lists
(more than 200 access policies).

## 2. Cloud Identity Engine (CIE)

Public API: the Directory Sync Service "mounted on Strata Cloud Manager"
(https://pan.dev/scm/api/config/ciedss/ciedss/), token of the service account. The documentation writes the paths in two
ways (`/cie/directory-sync/v1/…` and `/directory-sync/v1/…`) and names no host - the probe tries both on the SCM and the
SASE host.

Probe against a tenant, 2026-12-18:

* public API: answers the service account token on `api.strata.paloaltonetworks.com` and `api.sase.paloaltonetworks.com`
  with the path `/cie/directory-sync/v1/…` (`/directory-sync/v1/…` without `cie/`: 404). `domains`: 200;
  `cloud-dug-definition/group?domain=`: 200; `cloud-dug-definition/category`: needs `domain=` (400 without), then 200.
* API of the CIE pages with the service account token: with `instance=` HTTP 406 (an error object of the API, no
  redirect), without it a redirect to the login - **not accepted so far**. Open: what the 406 says (the probe prints the
  text of error answers now) and the request with the headers of the page (variant `page`).
* **Which CIE tenant belongs to a TSG**: the public Subscription Service, `GET /subscription/v1/instances` with the
  service account - the instances of the TSG and their associations (`app_id`, `region`, `tenant_id`, `url`; the
  documentation of "create an instance" calls `tenant_id` the CIE tenant id). `scm_cloud_api_probe.php area=instances`
  prints the products and field names and takes host / instance of `area=cie-ui` from it. **Confirmed by a run
  2026-12-18**: the instance with `app_id` = `directory_sync` is the Cloud Identity Engine of the TSG - its `tenant_id`,
  `region` (also `csp_tenant_id`, `serial_number`); it names no `url`: the host of the pages follows the region
  (`directory-sync.<region>.apps.paloaltonetworks.com`, seen for `de`). The same list names the other products of the
  TSG (`dlp`, `logging_service`, `prisma_access`, `strata_cloud_manager`, ...) with licence, status and associations -
  the source for the TODO "licences and instances of the tenant".
  (The pages themselves: `tenantId?tsg_id=` and `instances/<CIE tenant id>/tsg_instances` - behind the session.)

The CIE pages use an API of their own (HAR of the pages, 2026-12-18): **a host per region** - the address of the page,
e.g. `directory-sync.de.apps.paloaltonetworks.com` - paths `/api/v1/…?tsg_id=<TSG>&instance=<id of the CIE instance>`.
The requests go to the host of the page itself and the HAR shows no header with a token: the page works with the
session of the browser. **Whether this API accepts the service account token is open** -
`scm_cloud_api_probe.php area=cie-ui cie-host=… [cie-instance=…]`. If it does not: only the public column can be
exported, the rest is reported as "not checked". The tenant of the HAR had no directory, agent or profile: the paths
are known, the fields of most entries are not.

| Item | public (`directory-sync/v1/`) | internal (`/api/v1/` of the CIE host) | export |
|---|---|---|---|
| domains (the directories of the tenant, with their details) | `GET domains` | `domain/status` | no |
| groups of a domain | `POST cache-groups` (a query: `domain`, filter, `attrs`, `pageNum` / `pageSz` max 1000) | - | no |
| users of a domain | `POST cache-users` (the same) | - | no |
| cloud dynamic user groups: categories and their attributes | `GET cloud-dug-definition/category` | - | no |
| cloud dynamic user groups: the groups (definition, constraints) | `GET cloud-dug-definition/group?domain=` | - | no |
| values of an attribute | `GET user-attr-values` | - | no |
| directories: agents, sync interval of the cloud directories, group filter per domain | not found | `agent`, `agent/latestVersion`, `cloudSyncInterval/<type>`, `groups-filter/list?domain=` | no |
| attributes: mapping, custom attributes | not found | `config` | no |
| authentication types (SAML, OIDC, client certificate) | not found | `authTypes` | no |
| authentication profiles | not found | `profiles` | no |
| CA chains, the service provider data of CIE (entity id, ACS) | not found | `caChains`, `entity/sp`, `sp/certRenew` | no |
| the apps that use the instance | not found | `consumers` | no |
| the instance: tenant id, region, disaster recovery state | not found | `tenantId`, `instances/<id>/tsg_instances`, `internal/dr/status` | no - context |
| user context, risk (sources, groups), secrets vault | not found | pages opened, no request of their own in the HAR (nothing configured) | no |

What is compared (proposal):

* **configuration** - domains, cloud dynamic user group definitions, attributes, authentication: exported completely
* **content of the directories** - it comes from the directory of the customer (AD, Entra ID, Okta), not from the tenant.
  For the compare: the groups per domain (name, number of members). Single users: personal data - only with an argument
  of its own, never by default.
* use in the configuration: `source-user` of the rules of both tenants against the groups of CIE (a group a rule uses
  that the other tenant does not have)

## 3. Enterprise DLP

Public API: `https://api.dlp.paloaltonetworks.com`, DLP API v2 (https://pan.dev/dlp/api/; new in the release notes of
pan.dev 2026). The documentation and the DLP tools of Palo Alto Networks use the SASE service account (client id,
client secret, TSG) - to be confirmed by the probe. Lists: `?page=0&size=…`, entries in `content[]`.

The DLP pages of Strata Cloud Manager use **the same host** with other paths: `https://api.dlp.paloaltonetworks.com/v1/api/…`
and the request headers `client-name: dlp-micro-app`, `service-name: <prisma-access | prisma-saas | email-dlp |
endpoint-dlp | prisma-access-browser | airs>` (from a HAR of the pages, 2026-12-18; lists answer as
`{page:{size, number, total_elements, total_pages}, resources:[…]}` or as a plain array). Column "internal" = these paths
below `/v1/api/`. Whether they accept the service account token: `scm_cloud_api_probe.php area=dlp-ui` - open.

| Item | public (`/v2/api/`) | internal (`/v1/api/`) | export |
|---|---|---|---|
| data patterns (predefined and custom, with status and detection technique) | `data-patterns` | `data-pattern` (all in one answer), `data-pattern/deprecated` | no |
| data profiles | `data-profiles` | `data-profile?profileStatus=all` (the default answer leaves out the ones only displayed) | no |
| DLP rules = data filtering profiles (what the rules / profile groups of SCM reference; action, direction, file types, exception rules, exclusion lists) | `data-filtering-profiles` | `data-filtering-profile?page=&limit=&sort=` | no |
| DLP rules: exclusion lists (applications, URLs) | not found | `data-filtering-profile/exclusion-apps`, `…/exclusion-urls` | no |
| settings of data filtering (max latency / size and the action, non-file inspection, …) | not found | `data-filtering-profile/setting` | no |
| dictionaries | `dictionaries` | `dictionary` | no |
| document types | `document-types` | `document-types` | no |
| EDM data sets (the definition, not the data) | `edm-datasets` | `edm-dataset/status` (on / off); the list: page not in the HAR yet | no |
| tenant settings (EDM on / off, AI conversation log, allowed AI apps) | not found | `tenant-common-config/properties`, `conversation-log/apps` | no |
| OCR, snippets, masking, incident notification - **per service** | `ocr` | `ocr?service-name=<service>` | no |
| ICAP forwarding | not found | `icap/configs` | no |
| end user coaching templates | not found | `euc-templates` | no |
| evidence storage | not found | `/v2/api/evidence` (404 = not set up), `/v2/api/evidence/regions` | no |
| endpoint policies | `endpoint-policies` | `endpoint-policy/types`; the list: page not in the HAR yet | no |
| peripherals | `peripherals` | page not in the HAR yet | no |
| alerts, syslog / data transfer, API tokens, sensitive data, topic / intent patterns, detectors (the privileges of the DLP role name them) | not found | pages not in the HAR yet | no |
| Email DLP (policies) | only incidents (https://pan.dev/email-dlp/api/) | page not in the HAR yet | no |
| which channels the tenant has (NGFW, Prisma Access, SaaS, e-mail, endpoint, browser, AIRS), regions | not found | `channels`, `supported-regions` | no - context for the compare |
| the DLP role of the caller (`role`, privileges per part) | not found | `role` | no - printed by the export as a hint (what the account may read) |
| incidents, reports, audit log, telemetry | `incidents`, … | `/v4/api/incidents…`, `audit` | no - not configuration, not part of the compare |

Not for the export: `POST /v1/api/data-profile/export?ids=…` (the "export" button of the page). It is refused (HTTP 403,
empty answer) for a user with the DLP role `READ_ONLY` although the privilege `CONFIGURATION_EXPORT_IMPORT` is listed as
`READ_ONLY` for him - the export of pan-os-php reads the lists above instead, which a read-only role may read.

Compare: by name (ids differ per tenant); predefined patterns / profiles are the same everywhere - compared to find a
tenant on another content state, reported apart from the custom ones. References are resolved first: rule ->
data filtering profile -> data profile -> data pattern / dictionary / document type.

This also answers the open point of `TODO.md` "SCM: snippets in the rule order" (the DLP snippet without a place): the
DLP rules / profiles come from this API, not from the configuration API.

## 4. Steps

| Step | What | Status |
|---|---|---|
| 1 | this list from the public documentation | done 2026-12-18 |
| 2 | probe with the service account: which of the public endpoints answer (HTTP code, number of entries - no values): `scm_cloud_api_probe.php`; `area=dlp-ui`: the paths of the DLP pages | script built 2026-12-18; **run against a tenant open** |
| 3 | the column "internal": HAR of the pages CIE, Enterprise DLP, Identity & Access of a test tenant - **DLP: first HAR read 2026-12-18**, **CIE: HAR read 2026-12-18** (tables above; CIE probe for the token: `area=cie-ui`; DLP missing pages: EDM data sets, endpoint policies, peripherals, alerts, data transfer, API tokens, Email DLP) (diagnosis only - nothing of it goes into the repository); which host, does it accept the service account token (`scm_internal_api_get.php host=…`) | open |
| 4 | `scm-export`: area `dlp` - **built 2026-12-18** (`SCMPrismaAccessExport`: public API v2 for the objects, the API of the DLP pages for the gaps; custom / predefined apart; reference `dlp_predefined.json` with `dlp-predefined-update`; `_refs`; `tests/test_scm_export_dlp.php` with synthetic answers). **Not run against a tenant yet** - the field names of the v2 answers are not known (the predefined entries are found by a field "…type" = `predefined`, the references by keys `id` / `…_id` / `…Id` / `…ids`). Areas `cie` (domains, groups, cloud dynamic user groups - public API) and `tenant` (product instances) - **built 2026-12-18**, `tests/test_scm_export_cie.php`; the body of `cache-groups` and the field names of its answer are taken from the examples of the documentation, not confirmed by a run. The gaps of IAM: planned |
| 5 | `scm-compare`: area `dlp` - **built 2026-12-18** (by name, references by id resolved to names, tenant fields ignored). "Not checked" for what no API returns: `SCMPrismaAccessCompare::NOT_CHECKED` (report, `diff.json`, the pages of the viewer) - built 2026-12-18. Open: references rule of SCM -> DLP rule / CIE group |
| 6 | DLP from tenant a into tenant b (`type=scm-sync` of the plug-in `scm-migration`; the plan / upload logic is `SCMPrismaAccessSync` here): **6a the plan - built 2026-12-18** (custom data patterns, data profiles, DLP rules; create only, in the order of their references; ids as placeholders; blocked without `allow-dlp`). **6b the upload - built 2026-12-18, not run against a tenant yet** (`SCMPrismaAccessSync::apply`: a plan made with `allow-dlp`; dry run, then `execute`; the placeholders get the ids of the target - of its export, of the objects created in the run, else read from the tenant; a refused request stops what depends on it, the answer of the API is in the apply log; no update, no delete - a data profile can not be deleted once created). **Run against a test tenant 2026-12-18**: data pattern and data profile are created (HTTP 201, the answer names the id; `type`, `is_parent_managed`, `license_type` in the body are accepted, `version` is set by the API). The tenant creates the DLP rule of a data profile itself, with the name of the profile - a POST of it is refused (HTTP 400): apply looks into the tenant before a create and sends nothing for an object that exists. `tags.classification` is set by the tenant (the target added `endpoint`): shown as a difference. **Open**: a DLP rule that differs from the one the tenant creates (an update of it); the predefined entries a tenant has and the reference lacks Dictionaries, document types, EDM, the settings / exclusion lists (internal API): not written. Cloud dynamic user groups: later |

## Open

* **Versions (2026-12-19)**: the overview page of Strata Cloud Manager reads its release from
  `GET https://api.apps.paloaltonetworks.com/config/settings/software-version` and the Prisma Access version / PAN-OS
  of the dataplane / content from the internal UI API `GET /api/extensions/gpcs/pa-panos-versions/current` (seen in a
  HAR of the page; the page sends a session, not a service account token). Built into the export, area `tenant`
  (`02_scm-version`, `03_prisma-access-version`), both optional. **Not measured: whether the two accept the service
  account token**; the UI host differs per tenant (`ui-api-host=`), no API known that names it. Next: which PAN-OS
  syntax / features a release of Strata Cloud Manager can configure (OpenAPI of the configuration API against the
  PAN-OS schema) - for the compare Panorama managed firewall / SCM managed firewall.

* **CIE configuration (authentication profiles / types)**: the Prisma Browser guide of pan.dev ("Require an IdP
  authentication factor") names a proxy of the Cloud Authentication Service on the API host that takes the token of a
  service account: `GET /cie/cas/v1/auth-profiles` (per CAS tenant: profiles with id, display name, mode, auth types)
  and `GET /cie/cas/v1/detailed-auth-profiles` (the IdP configuration per profile). Not listed as an API of its own.
  **Measured 2026-12-18** (`scm_cloud_api_probe.php area=cie-auth`): both answer with HTTP 200 on both API hosts, a
  tenant without profiles with an empty list. **Built 2026-12-18**: `cie/06_auth-profiles`, `cie/07_auth-types`
  (`SCMPrismaAccessExport::cieCasEntries`), compared by name; "not checked" keeps: a type no profile uses, CA chains.
  Not run against a tenant yet (form of `groupMap` / `defaultAuthType` only known by their names).

* **CIE groups are slow** (a directory with about 11000 groups: minutes, also in the config viewer): since 2026-12-18
  the export reads only their number per directory (`group-counts`, one request) - the groups themselves with
  `cie-groups` / the tick on the CIE page of the viewer (Read live); the SCM import of a project never reads them.

* **DLP public API v2, pages - measured 2026-12-18** (`scm_cloud_api_probe.php area=dlp-pages`): 50 entries per page
  whatever `size` asks for (23 pages for 1129 data patterns), `pageable.sort`: unsorted. All pages together: 1129 rows,
  559 distinct ids - 258 ids on two or more pages (identical rows), the other 570 entries on none. The API of the DLP
  pages returns 1128 distinct entries in one answer (same ids). So the entries were rightly taken once by id; what was
  missing is an order. The export asks for `sort=id,asc`, then `sort=name,asc`; if neither returns every entry, the
  data patterns come from the API of the DLP pages (`read_as` in the manifest). **Confirmed 2026-12-18: `sort=id,asc` is
  accepted** - the export of the tenant returned all 1129 data patterns, the reference was written again with 1128
  predefined ones.
* **DLP public API v2, pages**: first `dlp-predefined-update` against a tenant (2026-12-18) stopped - 1128 predefined
  data patterns read, 816 distinct keys, although the number of entries was the total the API names. Assumed: the
  pages overlap (`size=200` asked for, the next page starts earlier than 200 entries on). Since then an entry is
  taken once by its id and the pages are read until the total is there. Not confirmed yet: the next run says
  "entries came more than once" (the assumption holds) or not (then the vendor has entries with the same definition:
  their keys are numbered).

* **DLP reference `dlp_predefined.json`: first file of 2026-12-18 held 558 of 1128 data patterns** - it was keyed by
  name and the vendor uses names more than once. Since format 2 the key is the name plus the fields that tell such
  entries apart (`key_fields`); the update refuses to write when a key is used twice. The file in the repository has
  to be written again (`dlp-predefined-update`); which field tells the entries apart is not known before that run.
* **CIE groups**: answer of `cache-groups` seen 2026-12-18 (probe): `{success, result: {count, data: {domains: [...]},
  pageNum, pageSz, remains}}`; bodies with `domain` (+ `attrs`, `useNormalizedAttrs` "True", `pageNum`, `pageSz`)
  answer 200, `useNormalizedAttrs` without `attrs`: 421, as a boolean: 500. The export reads the lists of the domain
  elements and pages while `remains` > 0 - the fields of a group are not seen yet (the probe prints them now).

* **CIE: authentication types / profiles, agents, attributes of two tenants** - no API for a service account (probe
  2026-12-18: HTTP 406 "Invalid Instance" with every id of the instances, a redirect to the login without). They stay
  "not checked" and are compared by hand. An import from a HAR of the CIE pages was proposed and **rejected
  2026-12-18** (too much work by hand per tenant - then the pages can be compared directly). What is checked
  indirectly: the authentication profiles of the SCM configuration that use CIE name the CIE profile (area
  `mobile-users`). The real fix: these settings in the public API of the vendor.
* **CIE groups: first export of a tenant 2026-12-18** - `domains` 1, `dug-categories`, `dug-groups` read (answer of
  the cloud dynamic user groups: a list of definitions `{category, defID, domain, groups[]}` - one entry per group
  since then); **`cache-groups` answered without a group although the directory has many**: the body / the form of the
  answer are not known. `scm_cloud_api_probe.php area=cie` sends several bodies and prints the form of the answers.

* DLP, to check with the first export of a tenant: the field names of the public API v2 (is every predefined entry found?
  `NN_<name>.json` must hold custom entries only); do the ids of predefined entries differ per tenant; is `status` of a
  predefined data pattern a setting of the tenant or of the content; the data pattern the list leaves out (the API named
  one more than it returned).
* DLP reference `dlp_predefined.json`: it holds vendor content (names, descriptions, the definitions of the patterns) -
  the maintainer decides whether it is committed to the public repository as it is or without the definitions.

* CIE / DLP: does the service account need a role of its own (the CIE use cases name `deployment_admin`,
  `msp_superuser`, `view_only_admin`, `superadmin`)? A 403 of the probe answers it.
* DLP: one host for all regions, or region hosts as Email DLP has them?
* Internal UI API of CIE / DLP: other hosts than the one of SCM - and a UI session only, or the service account token?
