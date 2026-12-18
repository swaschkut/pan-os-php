# SCM: Cloud Identity Engine, Enterprise DLP, Identity & Access - coverage for the tenant compare

**Status:** inventory from the public documentation (2026-12-18) - **not verified against a tenant yet**; step 2 (probe
with the service account) prepared: `utils/develop/sase/scm/scm_cloud_api_probe.php`.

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

| Item | public | internal | export |
|---|---|---|---|
| domains (the directories of the tenant, with their details) | `GET directory-sync/v1/domains` | - | no |
| groups of a domain | `POST directory-sync/v1/cache-groups` (a query: `domain`, filter, `attrs`, `pageNum` / `pageSz` max 1000) | - | no |
| users of a domain | `POST directory-sync/v1/cache-users` (the same) | - | no |
| cloud dynamic user groups: categories and their attributes | `GET directory-sync/v1/cloud-dug-definition/category` | - | no |
| cloud dynamic user groups: the groups (definition, constraints) | `GET directory-sync/v1/cloud-dug-definition/group?domain=` | - | no |
| values of an attribute | `GET directory-sync/v1/user-attr-values` | - | no |
| directories: how they are connected (agent, cloud directory, sync settings) | not found (only the result: `domains`) | ? (HAR) | no |
| attributes: mapping, custom attributes | not found | ? (HAR) | no |
| authentication: authentication types (SAML, OIDC, client certificate), authentication profiles | not found | ? (HAR) | no |
| user context, risk connections, secrets vault | not found | ? (HAR) | no |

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

| Item | public | internal | export |
|---|---|---|---|
| data patterns | `GET /v2/api/data-patterns` | - | no |
| data profiles | `GET /v2/api/data-profiles` | - | no |
| data filtering profiles (what the rules / profile groups of SCM reference) | `GET /v2/api/data-filtering-profiles` | - | no |
| dictionaries | `GET /v2/api/dictionaries` | - | no |
| document types | `GET /v2/api/document-types` | - | no |
| EDM data sets (the definition, not the data) | `GET /v2/api/edm-datasets` | - | no |
| endpoint policies | `GET /v2/api/endpoint-policies` | - | no |
| peripherals | `GET /v2/api/peripherals` | - | no |
| OCR on / off | `GET /v2/api/ocr` | - | no |
| settings of the service (evidence storage, syslog / ICAP forwarding, ...) | not found | ? (HAR) | no |
| Email DLP (policies) | only incidents (https://pan.dev/email-dlp/api/) | ? (HAR) | no |
| incidents, reports | `GET /v2/api/incidents`, ... | - | no - not configuration, not part of the compare |

Compare: by name (ids differ per tenant); predefined patterns / profiles are the same everywhere - compared to find a
tenant on another content state, reported apart from the custom ones. References are resolved first: rule ->
data filtering profile -> data profile -> data pattern / dictionary / document type.

This also answers the open point of `TODO.md` "SCM: snippets in the rule order" (the DLP snippet without a place): the
DLP rules / profiles come from this API, not from the configuration API.

## 4. Steps

| Step | What | Status |
|---|---|---|
| 1 | this list from the public documentation | done 2026-12-18 |
| 2 | probe with the service account: which of the public endpoints answer (HTTP code, number of entries - no values): `scm_cloud_api_probe.php` | script built 2026-12-18; **run against a tenant open** |
| 3 | the column "internal": HAR of the pages CIE, Enterprise DLP, Identity & Access of a test tenant (diagnosis only - nothing of it goes into the repository); which host, does it accept the service account token (`scm_internal_api_get.php host=…`) | open |
| 4 | `scm-export`: areas `dlp` and `cie` (endpoint table of `SCMPrismaAccessExport`, internal ones with `'internal' => true`, each file names its source), IAM: the gaps | planned |
| 5 | `scm-compare`: the new areas (keys by name, tenant specific fields ignored, "not checked" for what no API returns), references rule -> DLP / CIE group | planned |
| 6 | the sync of DLP / cloud dynamic user groups between two tenants: plug-in `scm-migration` (private) | later |

## Open

* CIE / DLP: does the service account need a role of its own (the CIE use cases name `deployment_admin`,
  `msp_superuser`, `view_only_admin`, `superadmin`)? A 403 of the probe answers it.
* DLP: one host for all regions, or region hosts as Email DLP has them?
* Internal UI API of CIE / DLP: other hosts than the one of SCM - and a UI session only, or the service account token?
