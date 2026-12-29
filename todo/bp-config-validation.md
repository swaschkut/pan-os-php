# Device best-practice settings – create and validate (firewall, Panorama, template / template stack)

**Status:** steps 1 and 2 implemented (2026-12-19, `beta`): `type=config-validation` for a firewall, Panorama itself,
templates and template stacks; device and network settings; validate only. Steps 3 and 4 below: open. The rest of
this file is the concept of 2026-11-17.

## Implemented 2026-12-19 (the rule sets in the BP JSON editor)

* own rule files for device and network settings (the logic of the Strata Cloud Manager checks is not usable as it
  is, see step 2): `bp_device_settings_panw.json`, `bp_network_settings_panw.json`
* `utils/common/html/editor/bp_setting/bp_setting-editor.html` recognises such a file (`"schema":
  "pan-os-php-config-validation"`) and shows the view "Rules": a card per rule with every field, search, areas,
  add / remove, the problems pan-os-php would refuse. The security profile BP JSON is edited as before
* tested: the helpers of the view with node (`tests/test_config_validation.php`), the view itself with a stand-in
  for the page (renders both files, edit, add). **Not seen in a browser**
* the operators of the logic are checked by pan-os-php only, not in the editor (one implementation)

## Implemented 2026-12-19 (config viewer)

* project file kind `validation` (checked on upload / save with `ConfigValidation::checkRules()`), `New validation
  rules: device / network (editor)` and `Edit` open the BP JSON editor; `GET validation-default?area=`
* run type `config-validation`: target, area, rules (shipped or a project file), all - result files
  `config-validation.html` / `.json`; the arguments are built from checked values only
* tests: `tests/test_config_viewer.php` (upload, the default rule sets, refused requests, a run to its report).
  **The form of the page (Runs, Project files) is not seen in a browser**
* open: the variables of the customer (`vars=`) as a project file; the target as a list of the templates / stacks of
  the version instead of text; a page that shows the result as a table (today: the result files); the MCP tools

## Implemented 2026-12-19 (step 2)

* `target=template:<name>` | `template-stack:<name>` | `template-stack:any` | `firewall:<serial>`
* template stack: **the effective value** - the stack itself, then its templates in order, the first one that has the
  setting; per result `origin` (where the value is set) and `shadowed` (the templates after it that set it too -
  without effect). Device and network settings of different templates add up
* rules for every object: `"each": true` - the check sees the object as data (`object`, `nodeToArray()`); an object
  several templates define is merged per setting (`mergeObjects()`)
* `utils/api/v1/bp/bp_network_settings_panw.json`: 6 network rules (interface management profile, zone, zone
  protection profile, IPSec crypto profile), written from Strata Cloud Manager checks 228, 60, 212, 87, 86, 82 in terms
  of the PAN-OS XML. The logic of the Strata Cloud Manager checks is **not** used as it is: some of them state the
  violation (60: profile == ""), others the good state (87) - their polarity is not known
* `area=device|network`
* the paths inside a template (`config/devices/entry[@name='localhost.localdomain']/deviceconfig|network|vsys`,
  `config/mgt-config`) are those of `utils/develop/bp_config_validation/day1config-Panorama.xml` (template
  `iron-skillet`, stack `sample_stack`: 74 checks run). **To verify with a real Panorama configuration**: a stack of
  several templates, and the merge of an object several templates define ("per setting the first template that has
  it") against what a firewall gets - built with a synthetic configuration only
* overlap: zones / zone protection profiles are also objects of pan-os-php with their own filters (visibility
  playbooks) - to decide whether these rules stay here or use those filters (one implementation per feature)
* not done: the GlobalProtect checks of Strata Cloud Manager (76-78, 384-387: they reference other objects), values
  set locally on a firewall (`in=api://<serial>@<panorama>`)

## Implemented 2026-12-19 (step 1)

* `type=config-validation` (`utils/lib/CONFIG_VALIDATION__.php`), library `utils/common/ConfigValidation.php`,
  documentation `utils/README_config-validation.md`, tests `tests/test_config_validation.php`
* **checks are JsonLogic** (`utils/common/JsonLogic.php`) - the form of the best practice checks of Strata Cloud
  Manager (`lib/resources/scm/scm-bp-checks.json`, `todo/scm-bp-checks.md`); one evaluator for both. Beyond "equal":
  at least / at most / range / exists / one of / lists
* rule set `utils/api/v1/bp/bp_device_settings_panw.json`: the 84 rules of `validate_xpath.json` (70 on) with `id`,
  `title`, `scope`, `logic`, `expected`, `variable`, `severity`, `source`, `enabled`. Every rule is still "equal to
  expected", every severity `medium` - as the source had neither
* **firewall and Panorama itself** (the empty Panorama branch of the old script). `scope` of a rule: `mgt-config/*`,
  `deviceconfig/system/*` (not `system/panorama`) and `deviceconfig/setting/management/*` (not the policy / dataplane
  ones: `rule-*`, `appusage-policy`, `wildcard-topdown-match-mode`, `enable-log-high-dp-load`, `device-monitoring`,
  `*commit-recovery*`) are also settings of Panorama (46 rules); `setting/application|ctd|tcp|wildfire` and `vsys` are
  firewall only (38). **This split is a first classification - to review** (the 10.0 schema files name nearly every
  path for both; `day1config-Panorama.xml` has 23 of the paths)
* variables: `vars=customer.json`; a rule whose variable has no value is checked against the default of the rule set
  and the report says so
* reports: text, `exportToJson`, `exportToHtml`, `shadow-json`
* only the XML is read (no object model): a day-1 file with device settings only can be checked

Not done in step 1: `create` / `fix`; a page of the config viewer; `utils/develop/bp_config_validation/` is still
there (the old script and `validate_xpath*.json` are superseded, the day-1 XML files stay as reference).

## Next

3. **Strata Cloud Manager NGFW folders**: the same rules on folders / snippets (effective value along the folder
   hierarchy); the 53 device and 13 network checks of `scm-bp-checks.json` run next to the own rules - needs the
   mapping of their field names (`objectSchemas`) to the XML paths.
4. `create` / `fix`, the day-1 playbook, the page of the config viewer; `min-version` per rule from the version
   checks of pan-os-php.

**Code reference:** `alpha` `5aaf3f1`; today `utils/develop/bp_config_validation/` (standalone, firewall only)
**Related:** [panorama-config-sections.md](panorama-config-sections.md) (`type=config-section`, shared class
`ConfigSection`), best-practice rows of the Done table in [TODO.md](../TODO.md) (iron-skillet / BP security profiles),
[scm-gap-remediation.md](scm-gap-remediation.md), [scm-prisma-access-lifecycle.md](scm-prisma-access-lifecycle.md)
(maturity report)

## Goal

Some device settings are Palo Alto Networks best practice and should be on **every** firewall: login banner, idle
timeout, admin lockout, password complexity, API key lifetime / certificate, commit lock, rule settings
(`rule-require-tag`, …), log settings, … The same two steps as for security profiles:

1. **create** – deliver the settings with the initial configuration, like `type=device actions=sp_spg-create-bp` /
   `sp_spg-create-alert-only-bp` do for security profiles (iron-skillet snippets in the profile classes)
2. **validate** – check an existing configuration against the rules and report / fix the differences

for every kind of configuration:

| target | where the settings live |
|---|---|
| standalone firewall | `/config/devices/entry[@name='localhost.localdomain']/deviceconfig/…`, `/config/mgt-config/…` |
| Panorama itself | the same paths in the Panorama configuration (Panorama's own management settings) |
| template | `…/template/entry[@name=T]/config/devices/entry/deviceconfig/…` (and `config/mgt-config/…` – to verify) |
| **template stack** | effective value = stack-level value (stack `config`) first, then the templates in stack order – first match wins. Typical: a **shared / general template** in every stack carries the best-practice settings |

## Current state (`utils/develop/bp_config_validation/`)

* `validate_xpath.json`: 84 rules (70 active, 14 off: audit tracking, MOTD, SNMP v3), each with `xpath` (relative),
  `value` (expected), `variable-name` (iron-skillet placeholder, e.g. `{{ TIMEZONE }}`, 72 rules), `comment`;
  areas: `deviceconfig/setting` (46), `deviceconfig/system` (26), `mgt-config/password-complexity` (11), one vsys
  rule. `validate_xpath_old.json` is an older copy.
* `bp_config_validation.php`: copy of the script template (`argument1` / `optional_argument2` still there);
  `actions=display` (default) | `compare` | `implement`; own HTML table output
* **firewall only** – the Panorama branch is empty (`$mainXpath` is never set), no template / template stack
* `implement` only sets **missing** values; differing values are not changed (empty branch); API mode with
  `sendSetRequest` per value
* comparison: text after whitespace normalisation – no "at least" / "at most" (e.g. minimum password length ≥ 12),
  no member lists, no "exists"
* placeholders (`{{ … }}`) are documentation only – no variables file per customer
* day-1 reference configurations: `day1config-firewall.xml`, `day1config-firewall2.xml`, `day1_firewall_final.xml`,
  `day1config-Panorama.xml`

## Proposal

### Rule set

Move the rules next to the other best-practice data (e.g. `utils/api/v1/bp/bp_device_settings_panw.json`, like
`bp_sp_panw.json`) and extend each rule:

| field | |
|---|---|
| `id`, `title`, `comment`, `source` | stable id for reports / exceptions; source: iron-skillet, PANW BP doc, own |
| `xpath` | relative to the device entry (`deviceconfig/…`) or to the config root (`mgt-config/…`) – as today |
| `scope` | `firewall`, `panorama`, `template` (Panorama-only settings vs. firewall settings that come from a template) |
| `check` | `equals` (default) \| `min` \| `max` \| `exists` \| `absent` \| `members-include` \| `one-of` |
| `value` / `variable` | expected value, or a variable (`{{ TIMEZONE }}`) taken from a variables file with a default |
| `severity` | `high` / `medium` / `low` / `info` |
| `create` | yes / no – part of the initial configuration (step 1) or check only |
| `min-version` | PAN-OS version from which the setting exists |
| `enabled` | replaces `"check": "true"` |

Customer variables: `vars=customer.json` (`{"TIMEZONE": "Europe/Berlin", "LOGIN-BANNER-TEXT": "…"}`).

### Where it runs

Own type `type=device-bp` (name open) instead of more actions in `type=device` (already ~5600 lines, see
[panorama-config-sections.md](panorama-config-sections.md)); reuses `ConfigSection` (node paths, create along the
path, set commands, HTML via `ExportToHtmlHelper`).

| argument | |
|---|---|
| `in=` / `out=` | firewall or Panorama, offline or `in=api://` |
| `rules=` / `vars=` | rule set (default: the PANW file) / customer variables |
| `target=` | `device` (firewall / Panorama itself, default) \| `template:<name>` \| `template-stack:<name>` \| `template-stack:any` |
| `actions=` | `validate` (default) \| `create` \| `fix` \| `exportToHtml:FILE` \| `exportToJson:FILE` |
| `fix-into=` | template stack: template that receives fixes / created values (default: the general template, see below) |

Actions:

* `validate` – per rule: ok / differs / missing / not applicable (version, scope); for a template stack also **where
  the effective value comes from** (stack override, template name) and whether a later template is hidden by an
  earlier one
* `create` – step 1: write all rules with `create: yes` (missing **and** differing) into the target – the device-level
  counterpart of `sp_spg-create-bp`; for a new Panorama: into the general template
* `fix` – like `create`, but only the rules that failed `validate` (and only with `overwrite` for values that
  differ, otherwise only missing ones)
* reports: text, JSON (`shadow-json`), HTML (one row per rule: id, title, expected, actual, source of the value,
  result, severity)

### Template stack and the general template

* effective value per rule: stack `config` → template 1 → template 2 → … (first one that has the xpath)
* **general template**: `general-template=<name>` or detected automatically (template that is part of every / of
  the selected stacks); report per rule whether the value comes from the general template, from another template or
  from a stack override – an override of a best-practice value in a site template is a finding
* `fix-into` default: the general template; a rule that is overridden by an earlier template / the stack is reported,
  not silently "fixed" in the general template (the fix would have no effect)
* values set locally on the firewall (not in Panorama) are not visible offline – API on the firewall:
  `type=device-bp in=api://<serial>@<panorama>` validates the merged / running configuration

### Day-1 / initial configuration

* `create` on an empty / new configuration = the device part of a day-1 configuration; together with
  `sp_spg-create-bp`, `logforwardingprofile-create-bp`, `zpp-create-bp`, `cleanuprule-create-bp`,
  `defaultsecurityRule-create-bp` → one playbook "day-1 best practice" (`type=playbook`, JSON in
  `utils/api/v1/playbook/`) for firewall and Panorama (general template + device groups)
* the `day1*.xml` files of the folder become test fixtures (expected result of `create`)

## Steps

1. rule set: convert `validate_xpath.json` to the new format (ids, checks, scope, create, variables); remove
   `validate_xpath_old.json`
2. `validate` for firewall and Panorama (`target=device`) + reports
3. template and template stack (effective value, general template, overrides)
4. `create` / `fix` (offline, API), set commands output
5. playbook "day-1 best practice"; tests with the day-1 fixtures
6. remove `utils/develop/bp_config_validation/` (or keep only the reference XML as fixtures)

## Open decisions

1. Name / place: own type (`type=device-bp`, `type=config-validation`) or part of `type=config-section`
   (mode for single settings, open item 3 there).
2. Rule set ownership: PANW best-practice default + customer file (override / disable rules by id)?
3. General template: argument only, or automatic detection.
4. `fix` on differing values: always, or only with `overwrite`.
5. SCM: same rules for SCM device settings (folders / snippets) later – mapping xpath ↔ SCM API.
