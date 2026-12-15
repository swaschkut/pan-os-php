# Security rules report of a Strata Cloud Manager (SCM) tenant

pan-os-php writes the security rules of an SCM tenant as one table – HTML (`exportToHtml`) or Excel (`exportToExcel`) –
with the address and service objects of every rule resolved to their values. The same command works for a PAN-OS
firewall or Panorama configuration (`in=config.xml`, `in=api://<host>`); only the way the configuration is read differs.

| Step | Command |
|---|---|
| 1. service account (once) | `type=key-manager add=scm-service-account …` |
| 2. export the tenant | `type=scm-export in=scm-api://<TSG> area=config …` |
| 3. report | `type=rule in=scm-export://… location=any 'actions=exportToHtml:rules.html,ResolveAddressSummary\|ResolveServiceSummary'` |

## 1. Service account

The SCM API is used with a service account of the tenant (client id, client secret, TSG id). Store it once in the key
store of pan-os-php:

```bash
pan-os-php type=key-manager add=scm-service-account file=service-account.csv
```

The public address pan-os-php connects from must be in the **Trusted IP List** of the tenant (System Settings > Trusted
IP List), otherwise the API answers `NETWORK_IP_RESTRICTED`. The report only reads; a read-only role is enough.

## 2. Export the tenant

```bash
pan-os-php type=scm-export in=scm-api://<TSG> area=config config-internal=no outdir=export
```

* writes `export/<TSG>/<timestamp>/…` – one JSON file per type and folder / snippet, plus `manifest.json`
* the export is the snapshot the report is made of: it can be archived, compared later (`type=scm-compare`) and the
  report can be made again without access to the tenant
* `config-internal=no`: the internal UI answers of the security profiles are not needed for the report

### Smaller export

The rules reference objects of their own folder **and of every folder above it** (Global / Shared, Prisma Access, …)
and of snippets. Therefore limit the export by type, not by folder:

```bash
pan-os-php type=scm-export in=scm-api://<TSG> area=config config-internal=no outdir=export \
  config-types=tags,addresses,address-groups,regions,services,service-groups,schedules,external-dynamic-lists,dynamic-user-groups,application-groups,application-filters,url-categories,hip-profiles,profile-groups,security-rules
```

`container=<folder>` exports only the objects of that folder – objects of a parent folder used by its rules are then
missing and are shown as unresolved. Use it only when every object is in the same folder.

`applications` (custom applications) is skipped by default, because every answer holds the whole predefined catalog.
The report shows the application names of a rule without it.

### Optional: one XML file

```bash
pan-os-php type=scm-export-xml in=scm-export://export/<TSG> out=scm.xml
```

The XML (folders as device groups, snippets as shared parts) can be opened with every pan-os-php utility and the
config viewer. The report can also read the export directly (`in=scm-export://…`, step 3) or the tenant live
(`in=scm-api://<TSG>`, no export, nothing kept).

## 3. The report

```bash
# HTML: one page, sortable, searchable
pan-os-php type=rule in=scm-export://export/<TSG> location=any \
  'actions=exportToHtml:rules.html,ResolveAddressSummary|ResolveServiceSummary'

# Excel
pan-os-php type=rule in=scm-export://export/<TSG> location=any \
  'actions=exportToExcel:rules.xlsx,ResolveAddressSummary|ResolveServiceSummary'
```

* `in=` – `scm-export://<folder of the export>` (the newest export of the TSG), `scm.xml` of step 2, or `scm-api://<TSG>`
* `location=any` – the rules of every folder and snippet; `location=<folder>` for one folder
* `filter=` – only some rules, e.g. `'filter=(action eq allow)'`, `'filter=(name regex /^web-/)'`,
  `'filter=(dst has G-Servers)'`
* the action name is case insensitive (`exporttohtml` = `exportToHtml`); a `/` in the file name is written `//`

### Options of the export action

| Option | Adds |
|---|---|
| `ResolveAddressSummary` | `src_*` / `dst_*` columns: the address objects resolved (below) |
| `ResolveServiceSummary` | `service_*` columns: the service objects resolved, count of TCP / UDP ports |
| `ResolveServiceAppDefaultSummary` | as `ResolveServiceSummary`, `application-default` resolved to the ports of the applications |
| `ResolveApplicationSummary` | category, sub category, risk of the applications |
| `ResolveScheduleSummary` | expiry of the schedule |
| `ResolveAddressSummaryOLD` | as `ResolveAddressSummary`, plus the former address summary `src_resolved_sumOLD` / `dst_resolved_sumOLD` – for comparing only (below) |
| `ApplicationSeen`, `HitCount` | firewall / Panorama only (`in=api://`) – not for SCM |

Options are separated by `|`.

### The columns

One row per rule. Columns that list several values have one value per line.

| Column | Content |
|---|---|
| `location`, `rulebase`, `name` | folder / snippet, `pre` / `post`, rule name |
| `from`, `to`, `src`, `dst`, `service`, `application`, `action`, … | the rule as configured (object names) |
| `src_resolved_value` / `dst_resolved_value` | per object of the rule: its value; `group` for an address group |
| `src_resolved_sum` / `dst_resolved_sum` | **all addresses of the rule as IP ranges**, groups expanded, overlaps merged; objects without an IP range (FQDN, IP wildcard, external dynamic lists) by name |
| `src_resolved_nested_name` | every address object of the rule after expanding the groups (nested groups too) |
| `src_resolved_nested_value` | the value of each of them (same order) – including FQDNs |
| `src_resolved_nested_location` | the folder / snippet each of them comes from |
| `service_resolved_sum` | all ports of the rule (`tcp/443`, `udp/53`, …), groups expanded |
| `service_resolved_nested_name` / `_value` / `_location` | the service objects after expanding the groups, their value, their folder |
| `service_count`, `service_count_tcp`, `service_count_udp` | number of ports |

Which column for which question:

* "Which networks may reach what?" → `src_resolved_sum`, `dst_resolved_sum`, `service_resolved_sum`
* "Which objects are behind a group?" → `*_resolved_nested_name` with `*_resolved_value` and `*_resolved_nested_location`

### `…_resolved_sum` and `…_resolved_sumOLD`

Both summarise the addresses of the rule. They differ only in **which object a name stands for**:

* `…_resolved_sum` resolves each name the way the firewalls of the rule's folder see it: the object of the nearest
  folder wins (own folder, then the parent folders up to Shared), also for members of a group defined in a parent
  folder. This is what the firewall enforces.
* `…_resolved_sumOLD` uses the object the rule is linked to when the configuration is read.

With unique object names both give the same result. They differ when the same name exists in more than one folder
(e.g. `h-web` in Shared and, with another address, in a sub folder). Since the result is the same in almost every
configuration, the report shows only `…_resolved_sum`; `ResolveAddressSummaryOLD` adds the former column for checking.

## Presentation

* **HTML** for reading and sending: one file, no other files needed; search and sort in the browser.
* **Excel** to filter, comment, or hand on as a table (e.g. for a review with the application owners).
* One report per folder: `location=<folder>` – e.g. one file per Prisma Access part (Mobile Users, Remote Networks).
* Rules that need attention first: `'filter=(src is.any) or (dst is.any) or (service is.any)'`, disabled rules
  `'filter=(rule is.disabled)'`.
* Keep the export (step 2) with the report: it is the state the report shows.

## Notes

* Dynamic address groups (match by tag) are not loaded from SCM yet: the import names them; a rule that uses one shows
  the group name as unresolved.
* A group member that does not exist in the export (e.g. the folder was not exported) is reported during the import
  and is missing in the resolved columns.
