# Security rules report of a Strata Cloud Manager (SCM) tenant

pan-os-php writes the security rules of an SCM tenant as one table – HTML (`exportToHtml`) or Excel (`exportToExcel`) –
with the address and service objects of every rule resolved to their values. The same command works for a PAN-OS
firewall or Panorama configuration (`in=config.xml`, `in=api://<host>`); only the way the configuration is read differs.

Nothing is written to the tenant: every step only reads.

| Step | Command | What it does |
|---|---|---|
| 1. service account (once) | `type=key-manager add=scm-service-account file=…` | stores client id / secret for the TSG |
| 2. export the tenant | `type=scm-export in=scm-api://<TSG> area=config …` | reads the configuration with the SCM API into JSON files |
| 3. report | `type=rule in=scm-export://… location=any 'actions=exportToHtml:…'` | loads the export, resolves the objects, writes the table |

## 1. Service account

### How to do it

```bash
pan-os-php type=key-manager add=scm-service-account file=service-account.csv
```

`service-account.csv` is the file SCM offers for download when the service account is created. A read-only role on
the tenant is enough.

The public address pan-os-php connects from must be in the **Trusted IP List** of the tenant (System Settings > Trusted
IP List; also of its parent tenants), otherwise the API answers `NETWORK_IP_RESTRICTED`.

### What happens

1. The file is read: the first line must be `client_id,client_secret`, the second line holds the values.
2. The TSG id is taken from the client id (the part after `@` up to the first `.`).
3. Client id and secret are stored in the key store of the user (`~/.panconfkeystore`) under the entry `tsg_id<TSG>`.
   Every later `in=scm-api://<TSG>` finds them there; they are not given on the command line again.

## 2. Export the tenant

### How to do it

```bash
pan-os-php type=scm-export in=scm-api://<TSG> area=config config-internal=no outdir=export
```

Smaller and faster – only the types the rules report loads:

```bash
pan-os-php type=scm-export in=scm-api://<TSG> area=config config-internal=no outdir=export \
  config-types=tags,addresses,address-groups,regions,services,service-groups,schedules,log-forwarding-profiles,anti-spyware-profiles,dns-security-profiles,file-blocking-profiles,saas-security-profiles,url-access-profiles,wildfire-anti-virus-profiles,vulnerability-protection-profiles,profile-groups,security-rules,external-dynamic-lists,variables,application-filters,application-groups
```

| Argument | Meaning |
|---|---|
| `area=config` | only the configuration (no infrastructure, Remote Networks, Mobile Users settings, IAM) |
| `config-types=` | only these object types (default: all) |
| `config-heavy-types=applications` | also the custom applications (the API answers the whole catalog for every folder: slow); without them a custom application of a rule is `missing` in `exportResolvedToExcel` |
| `config-internal=no` | without the internal UI answers of the security profiles (not needed for the report) |
| `outdir=` | base folder of the export (default `export`) |
| `container=` | only these folders / snippets – **not recommended for the report**, see below |

### What happens

1. **Sign-in:** pan-os-php gets an OAuth2 access token (client credentials, scope `tsg_id:<TSG>`) from
   `auth.apps.paloaltonetworks.com`. The token is renewed before it expires during a long export.
2. **Hierarchy:** the folders (Global, Prisma Access, Mobile Users, Remote Networks, own folders …) and snippets of the
   tenant are read from `api.strata.paloaltonetworks.com` (`/config/setup/v1/folders`, `/snippets`).
3. **Objects:** for every type one `GET /config/<area>/v1/<type>?folder=<folder>` (or `snippet=`) is sent.
   * Every folder and snippet is queried directly (`config-mode=all`, the default): the answer for a folder also
     contains the objects it inherits from its parent folders, each with the folder / snippet it belongs to. The objects
     are sorted into the folder or snippet they belong to – so every object is stored once, in its own folder.
     (`config-mode=leaf` queries only the deepest folders – faster, but not complete: the SCM API may leave out
     inherited objects of a parent folder in the answer of a child folder.)
   * Security rules are read per folder for `position=pre` and `position=post`.
   * 8 queries run in parallel (`config-parallel=`), 1000 entries per page; HTTP 429 / 5xx are repeated with a pause.
4. **Errors:** an error of the whole tenant (Trusted IP List, wrong secret, no connection) stops the export with the
   reason. An error of one type (not licensed, no permission, type not allowed in a folder) is reported in the output
   and in `manifest.json`; the export continues.
5. **Files:**

   ```
   export/<TSG>/<YYYYMMDD-HHMMSS>/
     manifest.json                                  tenant, time, endpoints with status, errors
     config/01_folders.json, 02_snippets.json      hierarchy
     config/folders/<folder>/NN_<type>.json         objects of a folder (rules: NN_security-rules-pre.json / -post.json)
     config/snippets/<snippet>/NN_<type>.json       objects of a snippet
   ```

   Each run writes a new time stamped folder; older exports stay.

**Why not `container=`:** with `container=<folder>` exactly that folder is queried and only its own objects are kept.
Objects of a parent folder (e.g. Global / Shared) that its rules use are then not in the export and appear as
unresolved in the report.

### Optional: one XML file

```bash
pan-os-php type=scm-export-xml in=scm-export://export/<TSG> out=scm.xml
```

The same loading as in step 3, saved as one PAN-OS like XML file. It can be opened with every pan-os-php utility and in
the config viewer. Not needed for the report.

## 3. The report

### How to do it

```bash
# HTML
pan-os-php type=rule in=scm-export://export/<TSG> location=any \
  'actions=exportToHtml:rules.html,ResolveAddressSummary|ResolveServiceSummary'

# Excel
pan-os-php type=rule in=scm-export://export/<TSG> location=any \
  'actions=exportToExcel:rules.xlsx,ResolveAddressSummary|ResolveServiceSummary'
```

| Argument | Meaning |
|---|---|
| `in=` | `scm-export://export/<TSG>` – the newest export of the TSG (or the folder of one export); `scm.xml` of step 2; `scm-api://<TSG>` – live from the tenant, nothing is kept |
| `location=any` | rules of every folder and snippet; `location=<folder>` for one folder (its parent folders and attached snippets are loaded with it, for their objects) |
| `filter=` | only some rules, e.g. `'filter=(action eq allow)'`, `'filter=(name regex /^web-/)'`, `'filter=(dst has G-Servers)'` |
| `actions=` | `exportToHtml:<file>` or `exportToExcel:<file>`, then options separated by `\|` |

The action name is case insensitive (`exporttohtml` = `exportToHtml`). A `/` in the file name is written `//`.

### Which object belongs to which group: `exportResolvedToExcel`

`ResolveAddressSummary` lists the objects of all groups of a rule together in one cell. For filtering in Excel by group,
object or value there is a list of its own:

```bash
pan-os-php type=rule in=scm-export://export/<TSG> location=any actions=exportResolvedToExcel:rules-resolved.xlsx
```

One row per rule, side (`source`, `destination`, `application`, `service`; NAT also `source-translation`, `destination-translation`) and
object:

| rule | side | rule member | group path | group | object | value |
|---|---|---|---|---|---|---|
| r1 | source | G-ALL | G-ALL > G-WEB | G-WEB | web-2 | 10.1.1.11 |
| r1 | source | G-ALL | G-ALL > G-DB | G-DB | web-2 | 10.1.1.11 |
| r1 | source | mgmt | | | mgmt | 10.9.0.0/24 |
| r1 | application | APPS | APPS > facebook | facebook | facebook-base | tcp/80, tcp/443, udp/443 |
| r1 | service | application-default | application-default | application-default | tcp/443 | tcp/443 |

An object in two groups has two rows. `rule member` is what the rule itself names, `level` the number of groups in
between. `object type` = `missing`: the object is not in the configuration. The file name must end with `.xlsx`.

Applications: an application group, an application filter and a container (`facebook`: `facebook-base`, `facebook-chat`,
…) are groups; the value of an application are its default ports. The applications of a filter come from the App-ID
database of pan-os-php, not from the content version of the firewall. Service `application-default`: one row per default
port of the applications of the rule, the note lists the applications with this port (application `any`: one row
`application-default`). An application override rule shows its application and its protocol / port.

The same for the address and service groups themselves - which member a group has, of which type, and which group holds it:

```bash
pan-os-php type=address in=scm-export://export/<TSG> location=any 'filter=(object is.group)' actions=exportResolvedToExcel:address-groups.xlsx
pan-os-php type=service in=scm-export://export/<TSG> location=any 'filter=(object is.group)' actions=exportResolvedToExcel:service-groups.xlsx
```

| name | member | member type | group path | group | object | value |
|---|---|---|---|---|---|---|
| G-ALL | G-WEB | address-group | G-ALL > G-WEB | G-WEB | web-1 | 10.1.1.10 |
| G-ALL | mgmt | ip-netmask | G-ALL | G-ALL | mgmt | 10.9.0.0/24 |

`member` is what the group itself names, `group` the one that holds the object directly. Without the filter an object that
is no group has one row. Works for firewall and Panorama configurations as well (`in=config.xml`, `in=api://…`).

### Options of the export action

| Option | Adds |
|---|---|
| `ResolveAddressSummary` | `src_*` / `dst_*` columns: the address objects resolved |
| `ResolveServiceSummary` | `service_*` columns: the service objects resolved, number of ports |
| `ResolveServiceAppDefaultSummary` | as `ResolveServiceSummary`, `application-default` resolved to the ports of the applications |
| `ResolveApplicationSummary` | category, sub category and risk of the applications |
| `ResolveScheduleSummary` | expiry of the schedule |
| `ResolveGroupPath` | with `ResolveAddressSummary` / `ResolveServiceSummary`: the groups each object comes from, see below |
| `ResolveAddressSummaryOLD` | as `ResolveAddressSummary`, plus the former summary `src_resolved_sumOLD` / `dst_resolved_sumOLD` – for comparing only |
| `ApplicationSeen`, `HitCount` | firewall / Panorama only (`in=api://`) – not for SCM |

### The groups beside the names: `ResolveGroupPath`

Adds columns to the existing reports that say, line for line, where a member comes from:

```bash
pan-os-php type=rule in=scm-export://export/<TSG> location=any \
  'actions=exportToExcel:rules.html,ResolveAddressSummary|ResolveServiceSummary|ResolveGroupPath'
pan-os-php type=address in=scm-export://export/<TSG> location=any 'filter=(object is.group)' \
  'actions=exportToExcel:address-groups.html,NestedMembers|ResolveGroupPath'
```

| Type | New column | Beside | Content |
|---|---|---|---|
| `rule` | `src_`, `dst_`, `service_resolved_nested_group` | `..._resolved_nested_name` | the groups from the one the rule names down to the one that holds the object (`G-ALL > G-WEB`); empty: named by the rule itself |
| `address`, `service` | `member type` | `value` / `members` | `address` or `address-group`, `service` or `service-group` |
| `address`, `service` | `parent of nested member` (with `NestedMembers`) | `nested members` | the group that holds the object directly |

An object that one group of the rule reaches in two ways is listed once, with the first way. All ways, one row each, has
`exportResolvedToExcel` (above). `type=html-merger` keeps the lines of the columns side by side.

### What happens

1. **Loading the export.** `scm-export://export/<TSG>` takes the newest time stamped folder. The folder hierarchy is
   built first (Global → Prisma Access → Mobile Users / Remote Networks / own folders; snippets beside it). Then, for
   every folder and snippet, the types the rules report needs are read from its JSON files - a folder always after
   the snippets attached to it and after its parent folder, whatever the order of the folder list, so its rules find
   the objects of these while loading:
   tags, addresses, address groups, regions, services, service groups, log forwarding profiles, security profiles,
   profile groups, schedules, security rules (pre and post). Each JSON object becomes the same object pan-os-php uses
   for a firewall or Panorama configuration (an SCM folder behaves like a device group).
2. **Groups.** The members of an address or service group are linked after all groups of the folder are read, so a
   group may contain a group that comes later in the file; nested groups of any depth work. A member that exists
   nowhere is reported (`member '…' not found`).
3. **Dynamic address groups.** The filter of the group (e.g. `'web' and 'prod'`) is kept as configured. Its members
   are the address objects whose tags match the filter – in the group's own folder and in every parent folder up to
   Global (the addresses of a folder are loaded before its groups). A dynamic group that no address matches is named
   in the output (`dynamic address groups without members`).
4. **References.** Each name in a rule (source, destination, service, tag, profile, schedule) is linked to the object
   of that name – in the rule's own folder, otherwise in the nearest parent folder, up to Global. A name that exists
   nowhere (e.g. an external dynamic list, which the report does not load) is kept as a name.
5. **Selecting rules.** `location=` chooses the folders / snippets, `filter=` the rules.
6. **One row per rule**, with these columns computed:
   * `…_resolved_value`: for each object of the rule its value (`192.0.2.10/32`, `app.example.com`); `group` for an
     address group.
   * `…_resolved_sum`: every name of the rule is resolved the way the firewalls of the rule's folder see it (nearest
     folder first, also for members of groups), groups are expanded down to the last member, all IP values are put
     into one list of IP ranges, sorted, overlaps and neighbours merged. Members without an IP range (FQDN, IP
     wildcard) and names that could not be resolved are added by name.
   * `…_resolved_nested_name / _value / _location`: the groups expanded to their members (nested groups and the
     members of dynamic groups too) – one line per member with its name, its value and the folder / snippet it is
     defined in.
   * `service_resolved_sum`: the ports of all service objects, groups expanded, one entry per port or range
     (`tcp/443`, `udp/53`); a source port only of a service that has one, each entry as `sport:tcp/1024-65535`;
     `service_count*`: the number of ports, all / TCP / UDP.
7. **Writing the file.**
   * HTML: one file, no other files needed. Each column has a filter (text and a drop-down of its values), long
     tables are paged, empty columns can be hidden.
   * Excel: one sheet, one row per rule, the same columns.

### The columns

| Column | Content |
|---|---|
| `location`, `rulebase`, `name` | folder / snippet, `pre` / `post`, rule name |
| `from`, `to`, `src`, `dst`, `service`, `application`, `action`, `tag`, profiles, `description`, … | the rule as configured (object names) |
| `src_resolved_value` / `dst_resolved_value` | per object of the rule: its value; `group` for an address group |
| `src_resolved_sum` / `dst_resolved_sum` | all addresses of the rule as IP ranges, groups expanded, overlaps merged; FQDN etc. by name |
| `src_resolved_nested_name` / `dst_…` | every address object after expanding the groups |
| `src_resolved_nested_value` / `dst_…` | the value of each of them (same order) |
| `src_resolved_nested_location` / `dst_…` | the folder / snippet each of them is defined in |
| `service_resolved_sum` | all ports of the rule; source ports (only where configured) as `sport:<protocol>/<ports>` |
| `service_resolved_nested_name` / `_value` / `_location` | the service objects after expanding the groups |
| `service_count`, `service_count_tcp`, `service_count_udp` | number of ports |

Which column for which question:

* "Which networks may reach what, on which ports?" → `src_resolved_sum`, `dst_resolved_sum`, `service_resolved_sum`
* "Which objects are behind a group, and where are they defined?" → `*_resolved_nested_name`, `_value`, `_location`

### `…_resolved_sum` and `…_resolved_sumOLD`

Both summarise the addresses of the rule. They differ only in **which object a name stands for**:

* `…_resolved_sum` resolves each name the way the firewalls of the rule's folder see it: the object of the nearest
  folder wins, also for members of a group defined in a parent folder. This is what is enforced.
* `…_resolved_sumOLD` uses the object the rule was linked to when the configuration was loaded.

With unique object names both give the same result. They differ only when the same name exists in more than one folder
(e.g. `h-web` in Global and, with another address, in a sub folder). The report therefore shows only `…_resolved_sum`;
`ResolveAddressSummaryOLD` adds the former column for checking.

## Presentation

* **HTML** to read and send: one file, filter per column in the browser.
* **Excel** to sort, comment or hand on (e.g. a review with the application owners).
* One report per folder: `location=<folder>`.
* Rules that need attention first: `'filter=(src is.any) or (dst is.any) or (service is.any)'`; disabled rules:
  `'filter=(rule is.disabled)'`.
* Keep the export of step 2 with the report: it is the state the report shows, and the report can be made again from
  it at any time without access to the tenant.

## Limits

* Dynamic address groups show the members **of the configuration** (tagged address objects). Addresses a firewall
  learns at run time – registered IP addresses (User-ID / XML API, VM information sources, cloud identity) – are not
  part of the configuration and therefore not in the report.
* A dynamic group sees the tagged addresses of its own and its parent folders, not those of a sub folder or of a
  snippet.
* External dynamic lists, URL categories and applications are shown by name; they are not resolved.
* `HitCount` / `ApplicationSeen` need a firewall or Panorama (`in=api://`).
