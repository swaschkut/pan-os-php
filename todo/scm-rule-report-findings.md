# SCM rules report – findings of 2026-12-23

**Status:** built 2026-12-23 (`tests/test_scm_rule_load.php`), except the points of section 6
**Code reference:** `beta` `c4f92e0`
**Reproduced with:** a synthetic SCM export (`in=scm-export://`), unless a finding says "read in the code"

Start was an external review of the rules report (`exportToExcel` with `ResolveAddressSummary` /
`ResolveServiceSummary`, group reports with `NestedMembers`, `type=html-merger`). Section 1 lists its points, sections 2
and 3 what the analysis found on top of it.

## 1. Points of the review

| # | Point | Result | See |
|---|---|---|---|
| R1 | `type=html-merger`: the lines of a cell are joined with nothing between them | bug | 2.4 |
| R2 | `type=html-merger`: a cell over 32,767 characters is cut without a mark, the rest of its row stays empty | bug, data loss | 2.4 |
| R3 | `SecurityRule::setUrlCategories()` writes every category into the same `<member>`: only the last one is in the XML | bug, data loss | – |
| R4 | `Service::setSourcePort()` does not set `_sport`: no source port in a report made straight from SCM | bug | 2.1 |
| R5 | rules of a snippet attached to `All` do not find the external dynamic lists of `predefined-snippet` | bug, cause found | 2.2 |
| R6 | `IPcount` (address groups) and `nested members count` (service groups): `$tmp_array` not emptied before `expand()` | bug | – |
| R7 | a name without object is shown at the location of another snippet | bug, more than display | 2.3 |
| R8 | service `application-default` read from SCM becomes a placeholder service | bug, SASE loader as well | 3.1 |
| R9 | `export-template.html` / `default.html`: `#br { mso-data-placement }` never applies (`br`) | bug, not tested in Excel | 5 |
| R10 | `service_resolved_sum`: line `timeout` only for members of a group, not for a service the rule names | inconsistent | 5 |
| R11 | which group a member comes from | `exportToExcel` option `ResolveGroupPath` | 2.5 |
| R12 | `.xls` name: only the first line of a cell is visible (`nowrap`) | request, not tested in Excel | 5 |

## 2. Findings beyond the review

### 2.1 Source port

- **Lost when written to SCM** (read in the code, not run): the PUT body takes `source_port` from `getSourcePort()`
  (`PanSCMAPIConnector.php`, `getDataFromObject()`), which is empty after a load from SCM (R4). A PUT replaces the whole
  object, so the source port would be gone in the tenant.
- **`type=service actions=create-service` without a source port** writes the text `*nodefault*` as `<source-port>`:
  both branches of the offline case in `actions-service.php` pass `$sport` to `ServiceStore::newService()`. The default description `---` is
  written as well: check whether that is wanted.

**To do:** set `_sport` in both writing branches of `setSourcePort()`; `create-service`: no `$sport` in the second
branch. Tests: load from an export → `getSourcePort()` and the PUT body hold the port; `create-service` without source
port → no `<source-port>`.

### 2.2 `predefined-snippet` is not loaded first

`PanSCMAPIConnector::loadOrder()` visits `predefined-snippet` first, but `$visit` goes to `parentContainer` before the
object itself. `BuckbeakConf::createSnippet()` sets `All` as the parent of every snippet, so the order becomes: snippets
attached to `All`, `All`, `predefined-snippet`. The rules of those snippets find no predefined list and make a
placeholder.

`Snippet::resolveReferences()` does not repair it: `predefined-snippet` is no level of the snippet, because only
`PanSCMExportConnector::loadAll()` attaches it to `All` (and `Container::load_from_domxml()` for a file). The way over
`UTIL::location_filter_scm_object()` (every `type=` with `in=scm-export://` / `in=scm-api://`) does not.

**To do** (each one alone made the list found; do both):

1. `loadOrder()`: do not follow `parentContainer` for `predefined-snippet`.
2. `UTIL::location_filter_scm_object()`: attach `predefined-snippet` to `All` in memory, as `loadAll()` does - one
   common method for both.

Test: snippet attached to `All` with a rule naming a list of `predefined-snippet` → `EDL`, no warning "exists only in".

### 2.3 Snippets share the placeholder of a name

`findOrCreate( $name, null, TRUE )` of the rule loader looks through `All` into the snippets attached to it and returns
the **placeholder** a rule of another snippet made. Reading the same configuration from XML, each snippet has its own.

- Location: the name is shown at the other snippet (R7).
- **Value:** a variable defined differently in two snippets gives "differs per firewall: … (from A), … (from B)" for a
  rule of snippet B, instead of the value of B. Hidden today, because `type=rule` does not load variables (3.3); it
  shows as soon as that is changed - **2.3 has to be done before or together with 3.3.**

**To do:** a placeholder found in another location is not used; the rule gets one of its own location (address and
service, source / destination / service of a rule; check the members of groups). One method for the SCM and the SASE
loader. Check: number of placeholders and run time on a large tenant; `resolveReferences()` still replaces them.

### 2.4 `type=html-merger`: more cells that lose data

`HTMLExcelMerge.py` writes rows with xlsxwriter `write_row()`, which **stops at the first cell that returns an error**:
the rest of the row stays empty, without a message. The length of a cell (R2) is one reason only:

- a text that starts with `http://` / `https://` is written as a link; a URL over 2,079 characters is an error: the
  cell and the rest of the row are empty
- a cell with several URLs (one per line) becomes one link with a line break in its target
- a text that starts with `=` becomes a formula

**To do:** workbook options `strings_to_urls: False` and `strings_to_formulas: False`; line breaks kept with wrapped
text (R1); a cell over the limit cut at a line break, marked in the cell and named in the output (R2); check the return
value of every cell. Test with all four kinds of cells.

### 2.5 Which group a member comes from

Built 2026-12-23 as the option `ResolveGroupPath` of `exportToExcel` / `exportToHtml` (`type=rule`, `address`,
`service`; class `GroupPath`). A separate action `exportResolvedToExcel` (one row per object) was built the same day and
taken out again: the result did not read well.

## 3. `type=rule` straight from SCM: objects not resolved

With `in=scm-export://` (same loader as `in=scm-api://`):

| # | Object | Shown | Expected | Cause |
|---|---|---|---|---|
| 3.1 | service `application-default` | `missing` | default ports of the applications | the loader skips only `any` (R8) |
| 3.2 | application group | `missing` | its applications | `getTypeArray( 'rule' )` holds no `application-groups` / `application-filters` / `applications` |
| 3.3 | variable (`$name`) | `UNDEFINED` | its value | `getTypeArray( 'rule' )` holds no `variables` |

**Until then** - over the XML file all three are right:

```bash
pan-os-php type=scm-export-xml in=scm-export://export/<TSG> out=full.xml
pan-os-php type=rule in=full.xml location=any 'actions=exportToExcel:rules.html,ResolveAddressSummary|ResolveServiceSummary'
```

**To do**

- 3.1: `application-default` → `$rule->services->setApplicationDefault()`, in `PanSCMAPIConnector` and
  `PanSaseAPIConnector`. Filters on `application-default` are affected by the same placeholder.
- 3.2 / 3.3: load these types for `type=rule`, before the rules (a rule naming an object not loaded yet makes a
  placeholder). Applications: check that the custom ones are converted (the type is commented out in one list). Only with
  2.3 for the variables. Online (`in=scm-api://`) these are more requests per folder: measure.
- `UNDEFINED` / `missing` must not be shown for a type that was not loaded: say "not loaded" instead.

## 4. Order of work

1. R3, R4 + 2.1, 2.2, 2.3, 3.1, then 3.2 and 3.3 (wrong or lost data)
2. 2.4 (R1, R2) and R6
3. R9, R12
4. 2.5 (new action for address and service groups)

## 5. Decisions (2026-12-23)

- R10: line `timeout` always, also for a service the rule names directly.
- R9 / R12: built; content and columns of `exportToExcel` / `exportToHtml` stay.
- Own implementation with tests, not the patches of the review.

Found while building: `PH::resolveNameForFirewalls()` took the placeholder of an attached snippet before the object of a
parent folder - fixed there, for every report that resolves names.

## 6. Still open

- 2.1: `create-service` writes the default description `---`: wanted?
- 3.2: custom applications with `in=scm-api://`: not loaded, the API answers the whole catalog for every folder. From an
  export with `config-heavy-types=applications` they are read.
- R9 / R12: look at a `.xls` in Excel.
- Run time of `type=rule in=scm-api://`: three more queries per folder / snippet (variables, application filters, groups);
  the other types that load addresses, services or rules: one more (variables). To be measured on a large tenant.
- `is.unused.recursive` on Panorama (found 2026-12-28 while SCM got the same check): an object that overrides one of a
  parent device group with **another value** takes over its users (`ObjStore::adoptNestedReferences()`). A group among
  them that only a rule of another branch uses counts as a use; with the same value it does not. Safe side (never
  "unused" by mistake); SCM does not have it. To decide: the scoped check for Panorama as well.
