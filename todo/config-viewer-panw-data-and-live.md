# config-viewer: public PANW data, support portal, live data of a device

**Status:** list of Sven, 2026-11-21. 2026-12-01: tab **PANW data** built (A2 release notes, A3 security advisories) -
`type=panw-data`, `PanwData` / `PanwDataSource`: every further source of A is a class of its own, the tab shows it. Several topics exist in pan-os-php already (develop scripts or
types not shown in the viewer); the viewer shows their results as tables with filters, like the merger reports
(`MergerReport`, `ExportToHtmlHelper::tableData()`: one code path for command line and viewer).
**Related:** [develop-areas.md](develop-areas.md) (1.1 release notes, 1.2 CVE, 1.4 hardware compare / EoL),
[types-review-logs-xpath.md](types-review-logs-xpath.md) (session-browser, logs, xml-op-json),
[config-viewer-device-access.md](config-viewer-device-access.md) (personal keys, network allow list, read only),
[config-viewer-pandev-api.md](config-viewer-pandev-api.md).

## A. Public data (no login): a tab or an admin area "PANW data"

| # | Wish (Sven) | In pan-os-php today | For the viewer |
|---|---|---|---|
| A1 | **EoL data** as a table with filters | only the URLs (develop-areas 1.4): HW EoL, SW EoL summary on paloaltonetworks.com | download (admin, network allow list) or upload (air gap) → table: product / model / version, EoL date, last order date, …; filter, sort; mark the versions / models of the project's configurations |
| A2 | **release notes (README) of the PANW products** as tables, searchable | start: `utils/develop/panos-release-notes` + `lib/resources/panos_release_notes` (PAN-OS known / addressed issues, cache outdated: newest 11.2.5, no 11.0 / 12.x) | first a `type=` (develop-areas 1.1) with cache update; then per product (PAN-OS, Panorama, GlobalProtect, …): known / addressed issues as tables, search by text, issue ID, version |
| A3 | **CVE** - public, from the viewer | does not exist (develop-areas 1.2): security.paloaltonetworks.com `/json` (stable) or `/api` (BETA) | table of the advisories, filter by product / version / severity; "affects the version of this configuration"; link to the advisory |
| A4 ✅ 2026-12-01 (compare; ports by kind and the platform limits of a configuration open) | **firewall compare**: download the core data of a firewall model, show the comparison | `utils/develop/panos-hw-compare` + `info_json/pan_max_values.json` (2021, newer models missing; page needs JavaScript) | models side by side (table), per model **front panel / back panel** (pictures of the public hardware documentation - check what may be shown / linked), **link to the public documentation** (datasheet, hardware reference); **ports copper / fibre** (count and speed) - e.g. migration PA-3250 → PA-1450 or PA-3410: which target has enough ports of each kind; combine with the platform limits of a configuration (develop-areas 1.4 use cases 1-2) |
| A5 | **IANA protocol numbers** for the administrator | `type=protocoll-number-download` exists | admin run (network allow list) like App-ID / MaxMind; the result used by the runs |

Built 2026-12-01 (A2, A3): tab **PANW data**, data installation-wide in `central/panw-data/<source>`, update on request
(admin run, network allow list), air gap = upload of a zip of `type=panw-data pack`; the PAN-OS versions come from the
version switcher of the release notes (nothing guessed). Help: config-viewer `docs/13-panw-data.md`.

Next sources (each a `PanwDataSource`; Sven, 2026-12-01):

| # | Source | Address | Note |
|---|---|---|---|
| A6 ✅ 2026-12-01 | EoL announcements (`eol-announcements`) | https://www.paloaltonetworks.com/services/support/end-of-life-announcements | public |
| A7 ✅ 2026-12-01 | EoL summary (software, `eol-software`) | https://www.paloaltonetworks.com/services/support/end-of-life-announcements/end-of-life-summary | public; mark the versions of the project's configurations |
| A8 ✅ 2026-12-01 | hardware EoL dates (`eol-hardware`) | https://www.paloaltonetworks.com/services/support/end-of-life-announcements/hardware-end-of-life-dates | public |
| A9 ✅ 2026-12-01 (front panel; back panel open) | hardware documentation: list of every model, front / back panel per model (`hardware`, `vm-series`) | e.g. https://docs.paloaltonetworks.com/hardware/pa-3400-hardware-reference/pa-3400-series-overview/front-panel-3400-series | old series are deleted by PANW (PA-3000 gone, PA-3200 still there) - the local copy keeps them; the list of models has to be found first; pictures: terms of use |
| A10 ✅ 2026-12-01 | **Threat Vault** (signatures: `/threats` - by ID, name, CVE, hash, category) | https://pan.dev/threat-vault/api/ (`api.threatvault.paloaltonetworks.com/service/v1`, header `X-API-KEY`) | **personal** API key per user (Threat Prevention / Advanced TP subscription; each user stores his own, encrypted, never back to the browser); built (live, own key): signatures, CVE coverage, signature history, content release notes, predefined EDLs; open: ATP reports (Advanced Threat Prevention), batch queries (POST, up to 100), IP feed |
| A11 | **DNS Security API** | https://pan.dev/dns-security/api/ (header `X-DNS-API-APIKEY`) | **personal** API key per user, like A10 (Sven has one); domain lookups - live queries |

Built 2026-12-01 (A6-A9): group **Hardware** (firewalls & appliances: families of docs.paloaltonetworks.com/hardware.html →
models, front panel pictures cached and served by the viewer, EoL dates; PA-VM) and group **End of life** (announcements,
hardware, software). Open: back panel / ports per model (A4 compare), mark the models / versions of the project's
configurations (A1, A7). Sven 2026-12-01: only public pages are used - pan-os-php (public) reads them like a browser.

Still to check: the old `lib/resources/panos_release_notes` +
`utils/develop/panos-release-notes` go when the first data of `type=panw-data` is shipped in `lib/resources/panw-data`.

Wish (Sven, 2026-12-02): **NGFW credits estimator** as a source of PANW data -
https://www.paloaltonetworks.com/resources/tools/ngfw-credits-estimator (Software NGFW / Cloud NGFW credits: how many
credits a deployment needs - vCPUs, subscriptions, …). To look at first: is it a page with a table / a calculator in
the browser (its numbers in a script or a JSON of the page?), public (no sign-in); then: the values as data (cache,
update like the other public sources) and the calculation in pan-os-php (one implementation: tab and command line) -
e.g. next to the hardware refresh (VM-Series / software firewall as replacement).
✅ 2026-12-08: source `ngfw-credits` (group Credits estimators). The page (now
https://www.paloaltonetworks.com/resources/tools/swfw-credits-estimator) calculates in the browser (calculator.js) with
the public file `/content/dam/pan/en_US/includes/igw/ngfw-for-aws-azure/js/pricing-config.json` - that file is the
cache (the parts the calculation uses). Calculator (`calc`, tab form): VM-Series, AI Runtime Security firewall
(uplift), Cloud NGFW for AWS / Azure (Software NGFW credits, Cloud NGFW credits, USD per month) - checked against the
script of the page with synthetic values. Open: AI Runtime Security (API intercept: gateway tiers, red teaming, model
security …, in `airs` of the same file - the page calculates it in ui.js); the VM-Series performance per environment
(`vmseries.performance` of the file) next to the hardware refresh; the bundles / presets as a choice in the form.

Wish (Sven, 2026-12-02): **Training credits estimator** as a source of PANW data -
https://www.paloaltonetworks.com/resources/tools/training-credits-estimator (training credits: which courses /
certifications cost how many credits). The same way as the NGFW credits estimator: first look how the page holds its
values (public, no sign-in), then the values as data of PANW data and the calculation in pan-os-php (tab and command
line). The training credits of an account are in the support portal too (Products, Training Credits - B).
✅ 2026-12-08: source `training-credits` - the values are an object literal in a script of the page (Alpine.js
`estimatorApp()`: learningSubscription, courses, certificationTiers; the price: `estimatedUsd = credits x <n>`), read
as data (PanwJsLiteral - nothing is run). Calculator: seats per item -> credits, estimated price. Open: the training
credits of the account from the support portal (B) next to it (what is left).

## B. Support portal (support.paloaltonetworks.com) with the user's login

| # | Wish (Sven) |
|---|---|
| B1 | login of the user, **also 2FA / code by mail** (asked in the page, never stored) |
| B2 | per **CSP account** the user can see (several possible): the **registered firewall serials**; **search** by serial |
| B3 | **register firewalls with auth codes** - also several firewalls / auth codes at once (bundle / batch); the **address** (location of the device) is needed |
| B4 | per serial: **download the licences** (for air-gapped firewalls: upload into the device / a project) |

Sven, 2026-12-01 (later): the sign-in exists now for the Threat Vault website (`lib/misc-classes/PanwSso.php`: Okta
Identity Engine of sso.paloaltonetworks.com - user name, password, the second factor - code by email or of the
authenticator app - typed by the user; session in the key store `panw-sso-session`); the support portal uses the same.
For the support portal (Sven, 2026-12-01):

* a user may reach **several CSP accounts** (customers): switched in the portal under **Resources** (left menu) or the
  **drop-down at the top** - pan-os-php has to list them and to switch
* **every action needs a CSP ID**: the account where software is downloaded from and where a firewall is registered -
  always chosen explicitly, never "the current one"
* **bundle registration is required**: per site address **two firewalls** (HA pair) with **different support licence
  auth codes** and **one or more licence auth codes** - registered together
* **Updates** (left menu, Updates): choose the platform, all releases, filter, **download** (software images into the
  viewer: a project / the installation)
* **Devices** (left menu, Devices): **every registered device** of the chosen CSP account visible in the config viewer;
  the **licences per firewall** to download
* the **location (address) per firewall**: read and changed **in bulk** - first an **export**; later an **import**, compared
  with the portal, and for each difference the firewall updated on support.paloaltonetworks.com
* **everything through the API of pan-os-php in the Docker container** (the viewer API - also for scripts), not only the page

Sven, 2026-12-01: there is no API - the wish is to log in to support.paloaltonetworks.com with the user's own login
(also 2FA) and let pan-os-php do the work: give only serial - address - auth code / CSP ID / login, and the
registration runs by itself; read the registered firewalls for the documentation.

Open / to check first:
* there is no public, documented API of the support portal for this - check what PANW offers (e.g. an official API,
  the licensing API of a firewall `request license fetch` with internet access, the auth code activation of the
  firewall itself) and the **terms of use**; scraping the portal with a user login is fragile and may not be allowed
* the login (password, session) is the user's: personal, never stored, never in the audit log - like the API keys
* registering is a **write** on the PANW side: own switch of the administrator, a confirmation step, audit

### B-store. The copy per user and CSP account (built, 2026-12-02)

Sven: the portal is slow and not made for 500 devices on every view - per user and CSP account a store with a time
stamp, a sync (also automatic every 24 h), reads fast from the store, export from the store. Built:
`lib/misc-classes/panw-data/PanwSupportStore.php` (accounts.json, `<csp>/assets.json`, `<csp>/members.json` sealed;
`<csp>/meta.json` plain - state, times, counts, auto); sync incremental (details older than a day), 8 requests at once
(`PanwSso::requestMany`, curl_multi), saved every 40, resumable; viewer: `<data>/support-portal/<user id>/`, run type
`panw-support` in the project of the installation (every user for himself, the session in the key store of the run,
the copy of the run back into the user's copy), job runner checks the automatic sync every minute.
Sven, 2026-12-02: every restart / update of the viewer signs every user out of Palo Alto Networks (built: runnerReset ->
panwSsoEndAll). Open: the speed against the real portal (8 parallel - the portal may limit it), the Devices page, licence files (B4),
Updates.

### B0. What the portal does (step 0, 2026-12-02: read along in the browser with Sven's login, read only)

Nothing was changed, downloaded or sent. Only addresses, parameters and the form of the answers (field names) were
read - no values of the account. `<user>` = userAccountId (the user), `<csp>` = supportAccountId (the CSP account).

**Sign-in and token**
* `support.paloaltonetworks.com` → `sso.paloaltonetworks.com` (Okta, SAML) - the SSO session of Threat Vault alone is
  not enough: the portal asks for the password again (then the second factor). `PanwSso` has to open the portal as
  an app of its own (its SAML app; `PanwSso::open()` / `start()` as for Threat Vault).
* the pages call JSON endpoints under `/api/...` with **a bearer token**: the page holds
  `jwtTokenResponse = { AccessToken, RefreshToken }` (JWT) and sends `authToken: jwtTokenResponse.AccessToken`. The
  cookie alone gives **401**.
* **where the token comes from** (2026-12-02, second round): **no request of its own** - the server writes it into the
  HTML of every portal page (`/SupportAccount/MyAccount/<csp>` and the others), in an inline script:
  `var result = unescapeHTML('{"AccessToken":"…","RefreshToken":"…"}'); var jwtTokenResponse = JSON.parse(result);`
  (HTML entities), next to `portalData` (e-mail, display name of the user). So pan-os-php: `PanwSso` session (the
  cookies of the portal) → `GET /SupportAccount/MyAccount/<csp>` → read `jwtTokenResponse` from the HTML (and the
  userAccountId / the account list of the page) → `/api/...` with `Authorization: Bearer <AccessToken>` - each time a
  page is loaded a fresh token; lifetime / refresh with `RefreshToken`: still to find (a new page load is enough).
* the SAML app of the portal at sso.paloaltonetworks.com: `app/panw-ciam_csp_1/…/sso/saml` (Threat Vault has an app of
  its own); with the Okta session of Threat Vault only the second factor was asked again, not the password
* every call names `userAccountId` and `supportAccountId` - the CSP account is always explicit (as wished in B).

**Accounts** - the account selector at the top: the list (`<csp> - <name>`, marks `(Default)`, `(Primary)`) comes
with the HTML of the page (no request of its own); switching = a page with the other `<csp>` in the address
(`/SupportAccount/MyAccount/<csp>`). Account → My Accounts: the same list.

**Menu** - `GET /api/ExternalServices/GetSideNavigationMenuItems?userAccountId=&supportAccountId=` (`data.menuItems[]`:
menuId, name, url `{0}/SupportAccount/<Page>/{1}`, hasSubItems), sub entries
`GET .../GetSideNavigationSubMenuItems?...&menuItemId=` (Products 7, Members 4, Account Management 3, Tools 8,
Resources 12). Pages: Products → `Assets`, `Devices`, `AssetHistory`, `BulkRegistration`, `LicensingApi` (API key
management of the licensing API - to check: an official way?), `SiteLicenses`, `VM`, …; Members → `AccountUsers`;
`/Updates/<csp>`.

**Products → Assets** (React page, JSON):
* `GET /api/AssetApi/AssetDataInitialLoad?userAccountId=&supportAccountId=` (status), 
  `GET /api/NetworkSecurity/GetFilters?...&filter=asset_family|asset_filter` (label, filter, quantity),
  `POST /api/NetworkSecurity/GetAssetDashBoardData?userAccountId=` (counters: total, expired, EoL HW / SW, …)
* `POST /api/NetworkSecurity/GetAssetData?userAccountId=` → `data.assets[]`: category_id / _name, type_id / _name,
  model_id, model_name, name, serial_number, support_account_id, sku, entitlement_type, device_id; `data.total_count`
  (paged; the body of the POST: still to read)
* per asset: `GET /api/AssetLicenseApi/GetAssetLicense?userAccountId=&supportAccountId=&categoryId=&serialNumber=` →
  `data.licenses[]`: authorization_code, bundle_authorization_code, license_type, feature_name, sku, status,
  start_date, expiration_date, license_key, is_trial_license, is_perpetual, capacity, quantity, description;
  serial_number, support_type, has_four_hour_support
* the asset page `/SupportAccount/Assets/<csp>/asset/?sn=<serial>&type=details` (tabs: Bootstrap Container, Day 1
  Configuration, Transfer Asset, Licenses & Subscriptions, Edit): `POST /api/NetworkSecurity/GetAssetDetails` (the
  address), writes: `POST /api/commonapi/ValidateAddress`, `PUT /api/AssetApi/UpdateLocation`,
  `POST /api/AssetLicenseApi/ActivateLicense` - **writes, not used before B3**

**Products → Devices** (older page, Kendo grid): the rows come with the HTML of `/SupportAccount/Devices/<csp>`
(serial, model, device name, group, licence, auth code, expiration date, ASC, device tag, OS release, virtual
platform) - read from the HTML, no JSON. Export to CSV: in the browser (`exportProductionAssetsToCsv()`).
* **licence file per licence**: `GET /License/DownloadLicenseKey?licenseId=<id>` (the id is in the link of the row)
* buttons: Register New Device (`/SupportAccount/RegisterDevice/<csp>`), Run Day 1 Config, Deactivate License(s),
  Device Tag, Bulk Device Transfer - **writes, not used**

**Members → Manage Users** - `POST /api/UserProfile/ManageUsers?supportAccountId=&userAccountId=&action=Get`
(`&extension=true`: the members of the extension) → `data.membership[]`: displayName, firstName, lastName, email,
phoneNumber, description, activationDate, membershipStatus, isMfaEnabled, multiFactorAuthType, isDefaultAccount,
membershipRoles[], lastLoginDate; `totalElementsCount`, `totalPages`. Roles: `GET /api/UserProfile/GetAssignableRoles`,
own rights: `GET /api/UserProfile/GetUserPrivileges` (`data.privileges[]`: name, permission). Export to CSV: in the page.

**Updates** - `/Updates/<csp>`: Dynamic Updates, Software Updates, Cellular Updates
* `POST /api/contentupdates/GetContentUpdatesFilters` - the content types (e.g. "PAN-OS for the PA-3200 Platform",
  GlobalProtect, plug-ins); **only the platforms of the account's devices** are offered
* `POST /api/contentupdates/GetContentUpdates` → list: versionNumber, releaseDate, releaseType (Preferred / all),
  releaseNotesLink, platform, product, fileName, displayFileName, fileSize, mD5Checksum, shA256Checksum, sbomFile,
  modelsSupported, contentType, label
* download: a button per file - **not clicked** (0.5 - 0.9 GB); what it calls (a signed link?) still to read
* Dynamic Updates: the same page with other content types - not looked at yet

**Step 1 ✅ 2026-12-02** (read, show, export): `lib/misc-classes/panw-data/PanwSupportPortal.php` (the portal page → token,
userAccountId, CSP account, the accounts of the selector; `api()` with the bearer token), sources `support-assets`
(GetAssetData in pages - from 0 or 1, both read -, per asset GetAssetLicense and GetAssetDetails: licences, auth codes,
first expiry, address) and `support-members` (ManageUsers action=Get); `PanwSso::APPS` (threat-vault, support-portal),
viewer sign-in "Sign in for", CLI `sso=login app=support-portal`; export of every table CSV / JSON (viewer
`GET panw-data/<source>/export`, CLI `csv-out=` / `json-out=`, one implementation `PanwData::csv`). Seen in step 0
(second round): `GetAssetData` body `support_account_id, user_account_id, family_id, sort_by, index, size,
search_text`; `GetAssetDetails` body `support_account_id, user_account_id, serial_number, type_id` → `data.form_fields[]`,
the address in `location.value[]` (country, region, city, zipcode, address1, address2); header
`Authorization: Bearer <AccessToken>`. Third round (2026-12-02, a recorder put into the page before its script runs): `ManageUsers` body
`{"requestParameters": {"search_field": null, "search_value": null, "page": 0, "size": 10, "sort": null}}` (pages
from 0; roles `{roleId, roleName}`); the accounts of the user: page `/Home/AccountSelector/<csp>` (Account, My
Accounts) → `GET /api/AccountApi/ChangeAccount?page=1&pageSize=10&userAccountId=&supportAccountId=` →
`{Data: [{SupportAccountId, CompanyName, Type, AccountTypeId, Roles, IsMfaEnabled, MfaStatus}], Total}` (pages from
1) - source `support-accounts` and the drop-down of the CSP account. `portalData` of every page also holds
`supportAccountId`, `userAccountId`, `hasMultipleAccounts`, `authToken`.

**Step 2 ✅ 2026-12-08** (licence files, Updates - read along in the browser again, values masked): the Devices grid posts
`/SupportAccount/ProductionDevices/<csp>` (form: `__RequestVerificationToken` of the page, searchField, searchValue,
hideExpiredLicenses, sort, page, pageSize, group, filter) → `{Data, Total, Errors}`; per device `Licenses[]` (Id,
AuthorizationCode, LicenseName, ExpirationDate `/Date(ms)/`, HasLicenseKey, AllowDownload, IsPerpetual, IsTrial). The
licence file: a link `GET /License/DownloadLicenseKey?licenseId=<Id>`. Updates: `GetContentUpdatesFilters` body
`{SupportAccountId, UserAccountId, ContentType: SOFTWARE|CONTENT, additionalFilter: null}` → types (label, value,
Platform, Product, ContentType, Min/MaxVersionRequired, hasMultipleReleaseTypes); `GetContentUpdates` body (software:
ContentType SOFTWARE, Platform, Product, hasMultipleReleaseTypes, label, releaseType Preferred|All; dynamic: ContentType of
the type, Min/MaxVersionRequired, label, releaseType All); the download: `POST
/api/ExternalServices/GetDownloadUrl?userAccountId=&supportAccountId=` (corrected 2026-12-08 after a recorded download: the ids in the query, not after an &) body {FileName,
FolderName (software, or the kind of the dynamic update in lower case: content, virus, wildfire - the FolderName of a list entry is empty), Platform, Product, ContentType SOFTWARE | the kind of the entry (contentType: CONTENT, VIRUS, WILDFIRE, …), Label (dynamic)} → `{Success,
DownloadUrl}` - https://downloads.paloaltonetworks.com/<folder>/<file>?__gda__=<signature>. Built: sources
`support-devices` (in the copy), `support-updates` (live), licence files (copy, zip), downloads into the installation
(run, SHA-256). Open: Cellular updates, Register New Device (B3, writes).

**Next (step 0, rest)**: the bodies of the POSTs (GetContentUpdates, GetContentUpdatesFilters, ManageUsers); the download of a software file (Sven clicks one small file, it is read
along); Dynamic Updates. Then decide: how pan-os-php gets the token (PanwSso → the portal page → the token) - the
part that needs the most care, and the terms of use (B "Open / to check first").

## C. Live data of a device (XML API, read only, personal API key)

| # | Type | In pan-os-php today | For the viewer |
|---|---|---|---|
| C1 | `type=session-browser` | API, firewall; `<show><session><all>` with filter; **`actions=delete` clears sessions** | read only: show the running sessions as a table (no delete); **through Panorama as proxy**: the XML API of Panorama forwards op commands to a managed firewall (`target=<serial>`) - check with session-browser |
| C2 | `type=system-log` | API | table with filter, time range |
| C3 | `type=traffic-log` | API | table with filter, time range |
| C4 | `type=threat-log` | API | table with filter, time range |
| C5 | traffic / threat log also with `type=custom-report` | `type=custom-report` | the report as table |
| C6 | `type=xml-op-json` | API: an op command, response XML → JSON | an op command (allow list of read commands: `show …`) → the answer as JSON / table |

Rules (as the device import): personal API key of the user, network allow list of the administrator, network of the
project, **only read commands** (no `clear`, `request`, `set`, no `actions=delete`), the result only in the run;
first the review of these types ([types-review-logs-xpath.md](types-review-logs-xpath.md)).

### C7. PAN-OS and content of the firewalls of a Panorama (built, 2026-12-08)

One `show devices all` (read only, personal key) against PANW data: advisories and the version of the release that fixes
them, end of life, preferred / newest of the release and the recommended version (support portal), content against the
newest, HA peers with other versions (same recommended version), the offline update package; HTML / CSV.
`PanwFleetReport` - CLI `type=panw-data fleet in=api://<panorama>|in=<file>`, viewer `#page=panw-fleet&pid=` (GET / POST
panw-data/fleet, GET panw-data/fleet/export). Licence expiry of the registered devices with the Panorama cross-check
(built, 2026-12-08: `PanwLicenceReport`, `source=support-devices expiry`, `#page=panw-expiry`). Open: a scheduled read
with a notice when a new critical advisory affects a firewall or a licence ends soon.
