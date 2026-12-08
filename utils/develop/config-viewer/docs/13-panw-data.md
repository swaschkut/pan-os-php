# PANW data

The tab **PANW data** shows public data of Palo Alto Networks that the installation keeps as a local copy - the same for
every user, searchable, also without internet:

| Source | What | Downloads from |
|---|---|---|
| PAN-OS release notes - Known & addressed issues | known and addressed issues of every PAN-OS release and hotfix; for a known issue the releases that address it | docs.paloaltonetworks.com |
| PAN-OS release notes - New features & changed defaults | per PAN-OS version (x.y) its **new features** (New Features by version: title, released / updated, text, link) and its **changes to default behavior** (release notes: feature, the release it applies to, e.g. "PAN-OS 11.2.3 and later", the change) - one line per paragraph; filter **Version** and **Kind**. Versions before the New Features site: changed defaults only | docs.paloaltonetworks.com |
| Security advisories | the advisories of every product: severity, score, affected / fixed versions; filter **Affects version** checks one version exactly (e.g. `PAN-OS 11.2.5-h2`) | security.paloaltonetworks.com |
| Hardware - firewalls & appliances | every hardware family (current and old: PA-Series, M, WF, ION) with its models; per model the **front panel** of the hardware reference (pictures kept by the installation, click for the large view), the **data ports** (see below), state (current / announced / end of sale / end of life), end of sale / end of life, last supported PAN-OS, replacement, hardware reference (HTML / PDF), datasheet, quick start. Choose a **family** (buttons), then the model | docs.paloaltonetworks.com, www.paloaltonetworks.com |
| Hardware - Compare | firewalls side by side (up to 8): choose them in the list (search a model or family, grouped by family; Enter / double-click / Add), one column each. The rows of the **product comparison of Palo Alto Networks** (performance, sessions, policies, objects, User-ID, decryption, URL filtering, EDL, interfaces, routing, NAT, HA, VPN, …, with the notes of the page) and of the hardware (family, state, end of sale / end of life, last supported PAN-OS, replacement, front panel, documents, **data ports** with the physical ports by connector); PA-VM: vCPUs, memory, disk. Models no longer in the comparison (VM-Series by vCPU / memory, CN-Series, older hardware) from the copy of 2021 shipped with pan-os-php - the row **Data** says where the values come from; models that are no longer listed keep the values of the last update ("product comparison until <date>"); older firewalls (PA-200, PA-3000, PA-5000, …) from the **archive** of pan-os-php (values and data ports from the public datasheets / hardware references, `lib/resources/panw-archive/firewalls.json`, entered with `utils/develop/panw-archive`); old hardware without any capacity data: its hardware rows only. Rows with different values are marked; **only rows with differences**; the address of the page keeps the models (`#page=panw-data&source=product-comparison&products=pa-3440,pa-3220`) | www.paloaltonetworks.com |
| Hardware - PA-VM (VM-Series) | the fixed vCPU models (VM-50 … VM-1000-HV): vCPUs, memory, disk, sessions, hypervisors, capacity; end of sale / end of life of the fixed models | docs.paloaltonetworks.com, www.paloaltonetworks.com |
| End of life - policy | the end-of-life policy of Palo Alto Networks, one row per section: hardware and software products (notice before the end of sale, years of technical assistance), Panorama / Prisma Access plugins, Cortex XDR, GlobalProtect, SaaS, ION, key terms | www.paloaltonetworks.com |
| End of life - announcements | the end-of-sale / end-of-life announcements, newest first: effective date, the dates named, text, links | www.paloaltonetworks.com |
| End of life - hardware | the hardware end-of-life dates: products, models, end of sale / end of life, last supported OS (end of standard / extended support), replacement | www.paloaltonetworks.com |
| End of life - software | the End-of-Life Summary: every product and version (PAN-OS & Panorama with end of standard and extended support, plugins, GlobalProtect, Cortex XDR agent, Prisma SD-WAN, …); choose a **product** (buttons) | www.paloaltonetworks.com |
| Credits estimators - Software NGFW | the values of the **Software NGFW credits estimator** of Palo Alto Networks (the public JSON file of the page: vCPU tiers, subscriptions, management, support, incentive discounts of the VM-Series; SKU tiers, traffic tiers, security services, egress NAT of Cloud NGFW for AWS / Azure) and its **calculator** (below) | www.paloaltonetworks.com |
| Credits estimators - Training | the **training credits estimator**: the learning subscription, the instructor-led courses (days, credits), the certification vouchers per tier, the estimated price per seat - and its calculator | www.paloaltonetworks.com |
| Threat Vault | **live, with your own key** (below) - **Query**: signatures (by ID, name, CVE, sample hash, category); CVE coverage (the signatures that cover a CVE, or its state: under testing, monitored, can not be covered + reason); signature history (content versions of an antivirus / WildFire signature); content release notes (new / modified / disabled signatures, applications, decoders of a content version, with the notes); predefined EDLs (`panw-known-ip-list`, `panw-highrisk-ip-list`, `panw-torexit-ip-list`, `panw-bulletproof-ip-list`) | api.threatvault.paloaltonetworks.com |

Each source is a tab of its own with its filters (search, version, kind, …) - **Version** of the release notes and
**Product** of the security advisories are drop-downs of what the data holds (a version x.y with all its releases, each
release x.y.z with its hotfixes, each hotfix; the products with their number of advisories); sources of one group (**Hardware**, **End of
life**) share a button with their tabs below it. **open** opens the page of the entry at Palo Alto Networks.

The pictures (front panel, family) are only those of the public hardware documentation: png / jpg / gif (no SVG),
checked by their content, kept with the data and shown by the viewer itself (no request of the browser to Palo Alto
Networks). Old families whose HTML documentation is gone have their PDF only - no picture.

## Data ports of a firewall

Per model (not per family) the data ports of the front panel table of its hardware reference - one line per range:

```
ethernet1/1-1/12: 12x RJ-45 10M/100M/1G
ethernet1/13-1/16: 4x SFP 1G
ethernet1/17-1/20: 4x SFP/SFP+ 10G
ethernet1/21-1/24: 4x QSFP+ 40G
```

* **RJ-45**: copper; **SFP / SFP+ / SFP28 / QSFP+ / QSFP28 / QSFP-DD**: a transceiver (fiber or copper / DAC, as
  installed); the transceivers a port takes as the page names them (SFP/SFP+: 1G or 10G)
* the differences of the models of a family as the page describes them ("PA-3220 firewall - ports 13 through 16 are SFP
  (1Gbps) …", "(PA-3260 only)"); the table of a model group (PA-3410 and PA-3420 / PA-3430 and PA-3440)
* notes: ZTP port, PoE, fail-open, breakout (a QSFP28 range with its breakout interfaces: the physical ports are counted
  once), SFP ports that can be HA1
* **[numbered by order]**: the page gives no port numbers (e.g. "Eight SFP28 ports") - numbered in the order of the
  table; check it against the device (`show interface all`)
* not data ports: MGT, HA1, HSCI, console, USB, log ports. Chassis with line cards (PA-7000 / PA-7500 / PA-5450) and
  families with a PDF only are not covered.

**Compare** has them as rows: **Data ports** (the lines above) and the physical ports per connector (RJ-45 (copper),
SFP (1G), SFP+ (10G), SFP28 (25G), QSFP+ (40G), QSFP28 (100G), QSFP-DD (400G)) - e.g. the old firewall next to the new one
for a migration. On the command line the lines are below the row (`type=panw-data source=hardware search=PA-3260`); the
API has them as a list too (`port_list`: interfaces, from, to, count, physical, types, connector, speed, notes, source
page / derived).

The data ports come with the next **Update** of Hardware.

## Threat Vault website: your Palo Alto Networks sign-in

The Threat Vault **website** (tab Threat Vault, **Website (sign-in)**) offers more than the API: anti-spyware C2 and
DNS signatures, file-format signatures, IP feed, PAN-DB URL category, real-time DNS detection, upcoming CVE coverage. It
needs your customer account at Palo Alto Networks:

* **in the tab itself** (Threat Vault, Website (sign-in)) or under Account, **Palo Alto Networks sign-in**: user name (email) and password - kept encrypted for you only if you want
  (never shown again, never in the audit log) - then the second factor: choose it (email, authenticator app), type the
  code. A push without a code can not be used here
* the session of the sign-in is kept (encrypted, key store entry `panw-sso-session`, never shown) and used by your
  searches; when the website session ends while the sign-in still holds, it is renewed without asking. When the sign-in
  itself has ended, the search says so: sign in again (with the kept user name / password only the code is asked)
* network: `sso.paloaltonetworks.com` and `threatvault.paloaltonetworks.com` allowed for you; not with an API token
* **Sign out** forgets the session; **Forget user name and password** everything
* **every restart and every update of the viewer signs every user out** (the session and a sign-in under way of every
  user end when the job runner starts; the log of the runner says how many). User name and password kept by your choice
  stay - the next sign-in asks only for the second factor. Your copy of the support portal stays readable; the
  automatic sync waits until you are signed in again (the page says so)

Command line: `pan-os-php type=panw-data sso=login [user=<email>]` (password, second factor and code are typed),
`type=panw-data source=threat-vault-web search=CVE-2024-3400 [source_type=vulnerability-protection-signatures]`,
`sso=logout` / `sso=forget`.

## Support portal: assets and members of your CSP account

The tab **Support portal (sign-in)** shows the customer support portal (support.paloaltonetworks.com) from **your own
copy**: a sync reads the portal with your sign-in (read only) and keeps what it read for you - per CSP account, with the
time it was read, encrypted with the key of the installation (`<data>/support-portal/<your user>/`). Showing, searching
and exporting never ask the portal again - also for hundreds of assets. Never kept for other users, not in the export
of PANW data, not with an API token.

* **Your copy** (top of the page): **As of** (when the account was read), the state (ok / partial / failed), how many
  assets, how many with licences and address, members; the log of the last sync
* **Sync now**: a run in the background (job runner): the accounts, the asset list, then licences and address of every
  asset that is new or older than a day (8 at once, saved every 40 - a sync that stops goes on from there next time),
  then the members. **Full sync**: every asset again. The page follows the run
* **Automatic sync every 24 h**: per CSP account, on / off - the job runner starts it when it is due (with your sign-in,
  while it is valid; when it is not, the page says so)
* **Assets**: serial number, model, asset name and type, SKU, support, the licences (one per line: status and until
  when), the auth codes, the first expiry, the address (location), **Details as of**
* **My accounts**: every CSP account you can open (Account, My Accounts of the portal) - account id, name, type, your
  roles, MFA
* **Members**: name, email, roles, state, MFA, activated, last sign-in
* **Devices** (Products → Devices of the portal, in the copy): serial, model, name, group, PAN-OS, the licences with their
  dates (perpetual, trial), how many licence files, auth codes, first expiry, address. At the end of each row (it stays in
  view): **Fetch** - the licence files of the firewall from the portal, now (kept in your copy, encrypted; the row shows
  the state and the number of files) - and **Zip**: its files with `licences.txt` (what each is), for a firewall without
  internet: Device → Licenses → Manually upload license key. **Fetch licence files of all N firewalls shown**: every
  firewall of the list (search / device filter), one after the other. **Serial number / model** (a link): the **device
  page** in a tab of its own - everything about this device: device and licences (state of each: valid, expires within
  90 days, expired), the hardware of exactly its model - its row of Hardware (picture, end of sale / life, last
  supported PAN-OS, replacement, data ports, front panel - only pictures of this model -, documents; a part number of
  the portal such as PAN-PA-3250 is read as PA-3250), PAN-OS (end of life of the release, the
  security advisories that affect the installed version, its known issues), the PAN-OS releases of its platform (base
  images + latest, preferred, all - with the sign-in; **Download** in each row: into this installation, the row shows
  its state as on the Updates page), the licence files (**Fetch**, **Zip**), and the projects: found by its serial in the newest version of
  each of your projects (Panorama: a managed device) or by its device name as host name, plus one project you link by
  hand. **Is it this device?**: with one of your API keys of a firewall / Panorama (Account, My API keys - the management
  address; the keys the linked project used come first) the viewer asks the device (show system info, read only) and
  compares its serial number with the one of the portal; a Panorama: whether it manages the device (show devices all,
  connected or not). Only to hosts allowed for you (network for runs); the key stays on the server. When it is the
  device, what it said is kept in your copy: its PAN-OS version counts from then on (the portal is often behind) - on
  the device page, in the Devices list (Checked on the device, with the portal's version) and for the advisories, known
  issues and releases. The project page shows the devices linked to it, each with a link to its device page. Command line: `type=panw-data source=support-devices device serial=<serial> [csp=] [json-out=]`
* **Updates** (live, the Updates page of the portal): **Software updates** (PAN-OS, GlobalProtect, plug-ins - the platforms
  of the devices of your account) or **Dynamic updates** (Apps + Threats, Antivirus, WildFire, …), per platform / content,
  all releases, the preferred ones, the **base images** (x.y.0 of each release; when x.y.0 is not offered any more the
  first release of x.y, e.g. 9.0.1) and / or the **latest** of each x.y (also for a platform that is end of life - column
  Base / latest): version, date, file, size, SHA-256, release notes. **Download** (first column, to the viewer): the
  file into this installation (a run in the background with your sign-in; the SHA-256 checked against the portal's - a
  wrong file is removed). **Files in this installation**: every user can download them from the viewer (for firewalls and
  Panorama without internet: Device → Software / Dynamic Updates → Upload); removed by who fetched it or an administrator.
  The signed address of the portal is never shown or kept. Network: `downloads.paloaltonetworks.com` allowed
* **CSP account**: a drop-down of the accounts of your copy (first your default account); **Asset**: a drop-down of
  the assets (serial - model - name); **Search**: any field
* **Refresh this asset** (one asset chosen): its licences and address again from the portal, now
* **Troubleshooting: the last queries** (below the table): each request of your last 10 live queries (refresh of an
  asset) - address without values, status, time, size, the field names of the answer; never a password, token, cookie or
  value. **Download** it as a file for the support
* the sign-in: the same card as for the Threat Vault website, **Sign in for: Customer support portal** - the portal asks
  for the sign-in of its own (often only the second factor again)
* network: `sso.paloaltonetworks.com` and `support.paloaltonetworks.com` allowed for you
* **Export**: CSV or JSON of every row of the query, from the copy

Command line (the copy in `~/.pan-os-php/support-portal`, or `store=<folder>`): `pan-os-php type=panw-data sso=login
app=support-portal`, then `type=panw-data source=support-assets sync [csp=<number>] [full] [parallel=8]`; reading the
copy: `type=panw-data source=support-assets [csp=<number>] [serial=<serial>] [search=<text>] [csv-out=assets.csv]`,
`source=support-members`, `source=support-accounts`, `source=support-devices`; the licence files of a device:
`source=support-devices licences serial=<serial> [csp=] [outdir=<folder>]`; the Updates page: `source=support-updates
[kind=software|dynamic] [content=<platform / content>] [release=all|preferred|base|latest|base-latest]`, a file of it: `source=support-updates
download file=<file> [kind=] [content=] [outdir=<folder>]` (SHA-256 checked); one asset again: `source=support-assets refresh csp=<number>
serial=<serial>`; `live` asks the portal directly as before.

The portal has no public API: pan-os-php reads it as its pages do (the token of the page, its JSON endpoints). When
Palo Alto Networks changes the portal, the sync says so - see `todo/config-viewer-panw-data-and-live.md` (B).

## Licence expiry of the registered devices

PANW data, Support portal, Devices, **Licence expiry** (a page of its own): every registered device of your copy of the
CSP account with its licences and when they end - one row per licence (auth code, until, days left, state: expired, ends
within the warning days, ok, perpetual; trial), the licences that end first on top, and per device the first end, the
support of the asset and the PAN-OS version (the one read from the device when kept). Choose a **Panorama** project for
the cross-check: which registered devices the Panorama does not manage and which managed devices are not registered in
the account (from its last PAN-OS and content report, else its newest configuration, `mgt-config/devices`). **Export
HTML** / **Export CSV**. From the copy - no request to the portal (Devices: Sync now for a new copy). Command line:
`pan-os-php type=panw-data source=support-devices expiry [csp=] [days=90] [in=<Panorama configuration | show devices all.xml>] [out=<report.html>] [csv-out=]`.

## PAN-OS and content of the firewalls of a Panorama

A PAN-OS project (Panorama), tab Configuration versions, card **PAN-OS and content of the firewalls**, Open: pick one of your
API keys of the Panorama (those the project used first) and **Read from Panorama**. The viewer sends one
`show devices all` (read only) and sets every firewall against PANW data:

- the security advisories that affect its PAN-OS version, the worst severity, and the version of its release that fixes
  all of them (the hotfix, from the column *fixed* of the advisories) - "no fix in the release" when another release is
  needed;
- end of life of its release (End-of-life software);
- with your sign-in of the support portal: whether the version is a preferred release, the preferred and the newest
  version of its release (Updates of its platform), the **recommended** version (offered by the portal, not below the
  fix, the preferred release of the line when that is higher) - HA peers get the same version;
- Apps + Threats, Antivirus and WildFire against the newest content of the portal (*Content outdated*);
- HA peers with other PAN-OS or content versions.

The **offline update package** lists the files these firewalls need (the recommended PAN-OS per platform, the newest
content) - each with Download into the viewer, as on the Updates page. **Export HTML** / **Export CSV** give the report
as a file (HTML without script). The report is kept per user and project; the versions read are kept for the devices of
your copy of the support portal (device page). Command line, the same report:
`pan-os-php type=panw-data fleet in=api://<panorama>|in=<show devices all.xml> [out=<report.html>] [csv-out=] [json-out=]`.

## Threat Vault: your own key

Threat Vault is not kept by the installation - every **Ask** asks Palo Alto Networks with **your** Threat Vault API key:

* store it under Account, My API keys: kind **named entry**, name `threatvault-apikey` (the key of your Customer
  Support Portal account, Assets, API Key Management; it needs a Threat Prevention / Advanced Threat Prevention
  subscription). It is stored encrypted, never shown again and used only for your queries - nobody else uses it.
* network for runs is on and `api.threatvault.paloaltonetworks.com` is on the allow list (for you)
* Palo Alto Networks allows 200 queries per minute and 2,000 per day per key; the page shows how many are left today
* not with an API token of a project (the key is personal)

## Which PAN-OS versions

The release notes are not guessed: the version switcher of the release notes lists every PAN-OS version with release
notes (also the EoL ones). The table of contents of a book is loaded by JavaScript, so the update follows the book page
by page (previous / next) and the links to the issues pages; it finds the maintenance releases and hotfixes that are
published (a release Palo Alto Networks withdrew, e.g. 12.1.0, is simply not there). A new version (e.g.
13.0) appears as soon as Palo Alto Networks publishes its release notes. If the pages cannot be read any more (the site
changed), the update ends with an error and the data stays as it was.

## Update (administrator, user allowed to update)

In the offline mode (button **offline** at the top, [12-update.md](12-update.md#offline-mode-no-internet)) every
source of this tab is refused - updates, Update all, Threat Vault and the sign-in: they all need the internet.

Administrators and the users an administrator allows it (Account, Users: **PANW data** - not the same as **Update**, the
update of the viewer) see **Update all** at the top (a run for every source with a local copy) and **Update**, upload
and **Back to the image** for every source with a local copy (release notes, security advisories, hardware, PA-VM,
compare, end of life); Threat Vault is asked live and has nothing to update. The run is a run of the installation: the
lists of the installation (allow / deny) decide, not the network permissions of the user; its run.log is for
administrators.

**Update now** downloads a source - a run of the installation, like App-ID and MaxMind:

* network for runs is on (Account, Network for runs) and the host of the source is on the allow list
  (`docs.paloaltonetworks.com`, `security.paloaltonetworks.com`)
* the update reuses what does not change: an EoL version that is already there is not downloaded again, neither are
  addressed issues; known issues of the versions that are not EoL are (Palo Alto Networks adds to them).
  **everything again** downloads all of it.
* the last run with its `run.log` is shown under the button

**Without internet:** on a computer with internet

```
pan-os-php type=panw-data source=panos-release-notes update dir=panw-data
pan-os-php type=panw-data source=panos-release-notes pack=release-notes.zip dir=panw-data
```

and upload the zip (**Upload zip**) - or all sources at once: [Export and import](#export-and-import-of-all-panw-data). Only a zip of this source is taken (its `meta.json` and `data/*.json`, every file
JSON). **Back to the image** removes the data of the installation - then the data shipped with pan-os-php is shown
(if there is any).

## Export and import of all PANW data

**Export** (at the top of the tab, every user) downloads every source with data as one zip:
`panw-data-export-<date>-<time>Z.zip`, e.g. `panw-data-export-2026-12-01-083000Z.zip` (UTC). It holds `export.json` (the
date of the export, who made it, the pan-os-php version, every source with the date of its data) and each source as
**Upload zip** takes it (`<source>/meta.json`, `<source>/data/…`, the pictures of the hardware too). It has the data the
tab shows: the installation's, else the one of the image.

**Never in an export:** Threat Vault (API and website - asked live, there is no data), the Palo Alto Networks sign-in
(user name, password, session) and any API key - those are in the key store of the user, not in PANW data.

**Import** (administrator, user allowed to update PANW data): choose an export and **Import**.

* every source of the export is checked first (only `meta.json`, JSON files and pictures of its own sources, sizes
  limited); one invalid file - nothing is replaced
* **only newer sources** (on by default): a source is taken only when its data is newer than the installed one;
  without it every source of the export replaces the installed one
* the date of the data stays the one of the export; the origin says `import (export of <date>)`
* a source this pan-os-php does not know (an export of a newer release) is skipped and named; a zip of one source
  (`pack=`) is refused - it is uploaded in the tab of its source
* the import works in the offline mode as well (nothing goes to the internet) - the way to bring the data into a viewer
  without internet

Command line, the same files:

```
pan-os-php type=panw-data export=<file.zip | folder> [dir=<folder>]          a folder: panw-data-export-<date>Z.zip in it
pan-os-php type=panw-data import=<file.zip> [newer] [source=<id>] [dir=<folder>]
```

## Credits estimators: the calculator

The tabs **Credits estimators** have a form above the table - the same calculation as the pages of Palo Alto Networks,
with the values of the local copy (an estimate, no offer):

- **Software NGFW**: product **VM-Series** or **AI Runtime Security firewall** (the VM-Series credits with its uplift):
  firewalls x vCPUs x the credits per vCPU of the vCPU tier; subscriptions and management as a share of it, the
  incentive discount of the subscriptions, support as a share of the product credits, FedRAMP (VM-Series only).
  Choices that include / replace others are resolved as on the page (e.g. Strata Cloud Manager Pro replaces Strata
  Logging Service) - the result names what was left out or added.
  **Cloud NGFW for AWS / Azure**: NGFW resources, SKU tier, availability zones (more than 3 are charged), traffic per
  month, security services, one management, egress NAT (AWS: region, traffic, managed EIPs) - the **Software NGFW
  credits** (VM Flex, with support), the **Cloud NGFW credits** (legacy) and the cost per month / year (USD, pay as you go).
- **Training**: seats per item (learning subscription, course, certification voucher) - the training credits and the
  estimated price (credits x the price of a credit of the page).

The fields and their choices come with the data (a new subscription of the page appears after an update). Not yet: AI
Runtime Security (API intercept / red teaming) of the Software NGFW page.

## Command line

```
pan-os-php type=panw-data                                                    the sources and their data
pan-os-php type=panw-data source=panos-release-notes release=11.2 kind=known search=commit
pan-os-php type=panw-data source=security-advisories affects="PAN-OS 11.2.5-h2"
pan-os-php type=panw-data source=panos-features panos=12.1 kind="changed default"     (panos=, not version=: that is an argument of pan-os-php)
pan-os-php type=panw-data source=hardware family="PA-3400 Series" | state="end of sale" | search=PA-3220
pan-os-php type=panw-data source=eol-software product="PAN-OS & Panorama" [version=11.2] [state="extended support"]
pan-os-php type=panw-data source=product-comparison products=pa-3440,pa-3220,vm-series-4-vcpu-9-gb [differences=1] [search=throughput]
pan-os-php type=panw-data source=vm-series | eol-policy | eol-announcements | eol-hardware
pan-os-php type=panw-data source=… update [full] | pack=<zip> | unpack=<zip> | json-out=<file>
pan-os-php type=panw-data source=ngfw-credits calc product=vmseries instances=2 vcpus=8 subscriptions=atp,auf,awf,adns management=panorama [support=platinum] [fedramp]
pan-os-php type=panw-data source=ngfw-credits calc product=cngfw-aws resources=2 sku=premium az=4 traffic=20000 subscriptions=atp,auf management=scm egress_region=eu-central-1 egress_traffic=500 eips=2
pan-os-php type=panw-data source=training-credits calc seats=learning-subscription:5,c1:2      (the IDs: source=training-credits)
pan-os-php type=panw-data export=<zip|folder> | import=<zip> [newer] [source=<id>]       all sources (see above)
pan-os-php type=panw-data source=threat-vault cve=CVE-2024-3400 [category=vulnerability] [threatvault-apikey=<key>]
pan-os-php type=panw-data source=threat-vault what=cve-coverage cve=CVE-2024-3400
pan-os-php type=panw-data source=threat-vault what=history id=<signature> history_type=antivirus|wildfire
pan-os-php type=panw-data source=threat-vault what=release-notes content_version=8446
pan-os-php type=panw-data source=threat-vault what=edl edl=panw-known-ip-list [content_version=latest]
```

Threat Vault on the command line takes the key of the key store entry `threatvault-apikey` (`threatvault-apikey=<key>`
stores it there once).

`dir=` is the folder of the data (default `PANOSPHP_PANW_DATA_DIR`, else `lib/resources/panw-data`).
