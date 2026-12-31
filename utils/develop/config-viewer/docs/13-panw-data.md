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

**Compare, numbers**: a row whose values are all one number of one unit (7.5 Gbps, 2,200,000) shows a bar below each
value - its share of the largest value of the row. **Check a requirement with growth** above the table: choose a limit
(a row of plain numbers: rules, objects, sessions …), what you need today and the growth expected - per model what
remains or how far it is over the limit (calculated in the page, nothing stored). A value that is no single number
("1/11", a text) stays a text, without bar. The API has the numbers per row: `num` (unit `bps` in Mbps, `B` in MB or
none; `max`; `p0` …), `short` ("7.5 Gbps", "2.2M") and `figure` (the label of a key figure).

The data ports come with the next **Update** of Hardware.

**Cards of a chassis** (PA-5450, PA-7000 Series, PA-7500): the update also reads the chapter of the cards of the hardware
reference ("… Module and Interface Card Information", PA-7500: "… Card Descriptions"). In the view of a model every card is a tab of its own next to
product view / front panel / back panel - the drawing of the card and its components (ports, LEDs, levers), with
markers where a marker file exists. The API: `cards` (id `card:<key>`, label, title, files) and the components of a
card as `parts` of panel `card:<key>`. Comes with the next **Update** of Hardware. The cards are shown for the models
the chapter names (PA-5450 of the PA-5400 Series); a drawing of a card in one chassis (SMC of the PA-7080) for that model.

**AC / DC**: a panel the reference draws with AC and with DC power supplies (PA-7050, PA-7080) shows one drawing at a
time - buttons **AC power** / **DC power**. The table of components is the one of the AC model.

**Specifications**: the update reads the pages of the specifications of a hardware reference (electrical - power
supplies, input voltage, power consumption, current -, physical, environmental, miscellaneous, and the power of the
cards of a chassis). A model shows them as a block **Specifications** (electrical opened); where a value is given per
model, only the lines of this model. The API: `specs` (kind, title, page, items: name + lines, or columns + rows) and
`power` ("AC / DC", "AC", "DC" - by the electrical specifications; empty before the first update with them).

**Which drawing belongs to which model**: the reference shows one drawing per group of models and often names only one
of them. A drawing belongs to the models of the component table of its panel - found by the file name of the picture
(`pa-5540-5550-front-view`), the title of its page, the text before it. A drawing named after the family is the one of
every model without a drawing of its own.

**Product pictures**: the vendor shows them on a black background; the update makes the background white and cuts the
picture to the device. This needs the PHP extension GD (`php -m | grep gd`); without it the pictures stay black and the
update says so in its warnings.

### Hardware | Explorer

A second tab of the hardware, next to its table: the **same data** (nothing is downloaded twice, no update of its own),
prepared per model. Address: `#page=panw-data&source=hardware&view=explorer[&model=<key>][&panel=back][&part=front:5]`.

* **Overview**: the families as tiles (picture, number of models, "end of sale announced for some models"), the families
  at their end of sale below; search by model or family. A click on a model opens its page.
* **Model page**: life cycle, key figures, the views (product / front / back panel) with the components next to the
  drawing, the **capacity limits** of the source Compare by group with a filter, **Check a requirement with growth**
  against one limit, the documents of the vendor; "Change model" at the top.
* **Markers on a drawing**: buttons over the drawing, one per component or group of components - a click selects the
  components in the list and shows their description; a click in the list lights the marker. The vendor pages give the
  drawing with numbered call-outs and the table, not the position of a call-out in the picture: positions are files of
  our own in `lib/resources/panw-hardware/drawings/` (see its `README.md`), one per drawing, named after the picture of
  the vendor - a marker sits on the call-out. pan-os-php ships them for the current firewall families; without a file
  the drawing and the list are shown without markers. Administrators: the button **Marker positions** of a model - every click on the drawing prints one
  line (x / y in percent) for that file.
* **Texts of our own, notes, review date** per model: `lib/resources/panw-hardware/models/<key>.json`.
* **Data check** (administrators): the models with gaps - no front panel drawing, no components, a broken file, a marker
  without valid position. The rows of the API carry it as `missing`, the markers as `pins`.

### One model: panels and components

A click on a **model** of the table (or a search that finds one model) opens its view above the table:

* **Product view / Front panel / Back panel**: the picture of the family and the drawings of the hardware reference
  (click: large). A drawing that the reference uses for several models says so (**Shared drawing** · PA-3220 / PA-3250 /
  PA-3260); a drawing without a model in the reference is the one of the family.
* next to the drawing its **components**, numbered as in the drawing - every row of the panel table of the reference, not
  only the data ports: HA1 / HSCI, MGT, console, USB, LEDs on the front; drives, fans, power on the back. Each with a
  short form (`12 × RJ-45 10M/100M/1G`) where the description names number, connector and speed, and a category (data
  port, high availability, management, console, USB, status, power, cooling, storage, wireless, other).
* a click on a component shows the description of the reference below the drawing.
* end of sale / end of life / last supported OS / replacement of the model, the documents.

* the **key figures** of the model above the views (firewall throughput, threat prevention, IPsec VPN, max sessions,
  new sessions per second) - the values of the source Compare, when it has data of the model; **Compare** opens the
  model there.

The numbers are the ones the vendor prints in the drawing; the drawing itself is not changed (no markers of our own).
The API has the same per row: `back`, `back_exact`, `shared`, `shared_back`, `parts` (panel, item, name, category,
summary, text). Families with a PDF only and chassis have no components. Back panel and components come with the next
**Update** of Hardware (more pages are read: the back panel pages of every reference).

## Licences

The group **Licences** shows the part numbers of a public price list of Palo Alto Networks products - prepared so that
the licences of a model can be read:

* view **overview** (default): one row per licence - what it covers, what it replaced (Threat Prevention ->
  Advanced Threat Prevention ...), the bundles it is part of (for a bundle: the licences it holds), the models it is
  sold for and the list price of one year. With the filter **Model** (`PA-440`): the licences of that model. The
  licences of the firewalls / appliances are one row each for all models; every other product line of the list
  (Prisma Access, XSIAM, Cortex XDR, CloudGenix ...) has one row per licence (its part number without term, renewal,
  HA pair, lab) with a short name, the description and its price. The filter **Family** chooses a series of the
  firewalls (PA-400 Series) or a product line (Prisma Access).
* view **part numbers**: every part number with model, licence, kind (subscription, bundle, support, hardware, spare,
  lab, accessory, service), term, renewal, HA pair, lab / NFR, the list prices and its description.
* view **matrix**: model x licence - per model the price of its main product and of every licence and support level for
  one year and one device.
* **Composition**: an offer of your own. Choose the model and its main product (PA-5450: AC or DC system), one device or
  an **HA pair** (the second device gets the HA part numbers of the list - a licence without one: full price and a
  warning), how many, the term (1 / 3 / 5 years) and renewal (existing devices: no hardware). The page then lists what
  can be added to that model - bundles (with what they hold), subscriptions, support levels - with the price of the
  first device and of the HA device; **Add** puts it into the composition, **Remove** takes it out. The licences of a
  chosen bundle are not added a second time. Further part numbers (virtual systems, rack kit ...) by their number. Hardware
  and support count per device, a subscription per firewall / HA pair (first device + HA device). The total in USD and
  CAD; the address of the page keeps the choice (a link to send). A model the list has no main product for (end of sale)
  can still be composed with licences and support.
  **lab unit**: the lab unit of the model (`PAN-PA-410-LAB`) as main product and the lab part numbers of the licences
  (lab bundle, lab subscriptions); support is the one of the device.

The filter **Model** takes the model itself (`PA-410` is not `PA-410R`); `PA-4*` takes every model that starts so.

In **Hardware | Explorer** the page of a model shows a block **Licences** (bundles, subscriptions and support with the
price of one year for one device and for the HA device) with the button **Compose an offer**; a model that is not in the
price list says so.

**Origin of the data**: above the table the page names the price list the data comes from (its address), when it was
downloaded, its effective date (when the list says it) and the number of part numbers; every row names its list and the
day of the download in the column **Source**. The prices are list prices of that list - no offer.

What a subscription covers (column **Includes**) is a summary of pan-os-php (`lib/resources/panw-licences/licences.json`);
what a bundle holds is read from the description of its part number.

The price list is a PDF: the update downloads it and reads it with the Python module `pypdf` (part of the docker
image; without docker: `pip3 install pypdf`). Nothing of a price list is shipped with pan-os-php. An administrator puts the host of the list
(`webobjects2.cdw.com`) on the allow list; in offline mode it counts as internet.

**Price lists of the installation** (administrator): the field **Price lists** of the update takes the addresses, one
per line (`default`: the list of pan-os-php). The first list wins; a second one is compared with it (column / filter
**Lists**). The next update - also **Update all** - reads the same lists again. Every host has to be on the allow list;
in offline mode there is no update.

Command line: `pan-os-php type=panw-data source=licences calc model=PA-440 ha=yes term=3 subscriptions=ATP,AWF support=PREM`
(the composition), `pan-os-php type=panw-data source=licences update`, another list or two lists to compare:
`update start=<url>[,<url>]` - a part number is then taken from the first list that has it, and the column / filter
**Lists** says what differs: only in list 1, only in list 2, price changed.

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
  firewall of the list (search / device filter), one after the other. **Serial number / model**: a link to the page of
  an installed plug-in about the device (anchor support-device), when there is one - e.g. the device page of the
  licensed plug-in **panw-support** (device, hardware of its model, PAN-OS: end of life, advisories, known issues,
  releases; the check of the serial with an own API key; the projects). The same for a CSP account (buttons next to
  Fetch: e.g. **Licence expiry** of panw-support)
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

## Reports on the support portal and the firewalls: plug-in panw-support

The device page, the check of a device with an own API key, the PAN-OS and content report of the firewalls of a
Panorama (show devices all: advisories and the hotfix, end of life, preferred release, content, HA peers, the offline
update package) and the licence expiry of the registered devices are part of the licensed plug-in **panw-support**
(pan-os-php_panw-support). It uses the support portal and the PANW data of pan-os-php as described here, through the
reports of the plug-in interface (4-licences-and-plug-ins.md).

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
