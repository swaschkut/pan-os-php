# type=config-validation - the settings of a configuration against a rule set

Checks the device and network settings of a **firewall**, of **Panorama itself**, of a **template** or a **template
stack** against rules: login banner, idle timeout, admin lockout, password complexity, commit lock, API key lifetime,
rule settings, TCP / content / WildFire settings, interface management profiles, zones, zone protection profiles, IPSec
crypto profiles, ... Read only - nothing is changed.

    pan-os-php type=config-validation in=firewall.xml
    pan-os-php type=config-validation in=api://192.168.1.1 vars=customer.json all
    pan-os-php type=config-validation in=panorama.xml actions=validate/exportToHtml:report.html
    pan-os-php type=config-validation in=panorama.xml target=template-stack:any
    pan-os-php type=config-validation in=panorama.xml target=firewall:0123456789AB area=network
    pan-os-php type=config-validation rules=list

| argument | |
|---|---|
| `in=` | a firewall or Panorama configuration (file or `api://`). Only the XML is read - a part of a configuration (a day-1 file) works too |
| `target=` | Panorama: `device` (Panorama itself, default) \| `template:<name>` \| `template-stack:<name>` \| `template-stack:any` (every stack) \| `firewall:<serial>` (the stack the firewall is in) |
| `area=` | only the rules of this area: `device` \| `network` |
| `rules=` | the rule set(s), default `utils/api/v1/bp/bp_device_settings_panw.json` and `bp_network_settings_panw.json`; several files separated by `,`; `rules=list` shows the rules |
| `vars=` | the values of the customer for the variables of the rules: `{"TIMEZONE": "Europe/Berlin", "MGMT-DNS-PRIMARY": "192.0.2.53"}` |
| `actions=` | `validate` (default) \| `exportToHtml:FILE` \| `exportToJson:FILE`, separated by `/` (a `/` of a path is written `//`) |
| `all` | also the rules that are fulfilled, off, or not a setting of this kind of device |

Result per rule: **ok**, **differs** (the setting is there, the check fails), **missing** (the setting is not there and
the check fails), **error** (the check can not be evaluated on the value - the rule is wrong, no verdict). With `all`
also **off** and **not-applicable**.

Firewall or Panorama: as everywhere in pan-os-php - a configuration with virtual systems is a firewall. For Panorama
without `target=` the settings of **Panorama itself** are checked; the output names the template stacks.

## Templates and template stacks

A template configures firewalls: the firewall rules apply (device and network).

* `target=template:<name>` - what this one template sets.
* `target=template-stack:<name>` / `firewall:<serial>` - **the effective value**, as the firewall gets it: the value of
  the stack itself first, then its templates in the order of the stack - the first one that has the setting wins. Device
  settings of one template and network settings of another add up.
* per result: `set in` (`origin`) - the stack or the template the checked value comes from - and the templates after
  it that set the same setting (`shadowed`): their value has no effect. A best practice value of a general template
  that a site template overrides is found this way.
* an object (`each`) that several templates of the stack define - e.g. the same interface management profile - is
  **merged**: per setting the first template that has it, a list of members as a whole, entries by their name.

Not visible offline: what is set locally on the firewall. The merge of an object over several templates follows the
rule "the first template that has a setting wins"; it is not compared with a firewall yet.

## The rule set

* `utils/api/v1/bp/bp_device_settings_panw.json`: 84 rules (70 on), from the iron-skillet day-1 settings - one
  setting each.
* `utils/api/v1/bp/bp_network_settings_panw.json`: 6 rules that run **for every object** (`"each": true`): interface
  management profiles (no HTTP / Telnet), zones (a zone protection profile, packet buffer protection), zone protection
  profiles (packet based attack protection, reconnaissance protection), IPSec crypto profiles (ESP with encryption).
  Written from six network best practice checks of Strata Cloud Manager, in terms of the PAN-OS XML.

```json
{
  "id": "device.mgt-config.password-complexity.minimum-length",
  "title": "password-complexity / minimum-length",
  "area": "device",
  "scope": ["firewall", "panorama"],
  "xpath": "mgt-config/password-complexity/minimum-length",
  "logic": {">=": [{"var": "value"}, 12]},
  "expected": "at least 12",
  "variable": "PW-MIN-LENGTH",
  "severity": "medium",
  "source": "iron-skillet",
  "enabled": true,
  "comment": ""
}
```

| field | |
|---|---|
| `id` | stable, unique - for reports and exceptions |
| `xpath` | relative to the device entry (`deviceconfig/...`, `vsys/...`); `mgt-config/...` is relative to `/config` |
| `area` | `device` \| `network` |
| `each` | `true`: the XPath names many objects (`network/profiles/interface-management-profile/entry`) - the check runs for each one, the result names the object |
| `scope` | which kind of device has the setting: `firewall` (also: a template), `panorama` (Panorama itself) |
| `logic` | the check, [JsonLogic](https://jsonlogic.com). Without it: equal to `expected` |
| `expected` | what the report shows as expected - and the value `{"var": "expected"}` of the check |
| `variable` | a value of the customer (`vars=`) replaces `expected`. Without a value the default of the rule set is used and the report says so |
| `severity` | `critical` / `high` / `medium` / `low` / `info` |
| `enabled` | `false`: the rule is off |

What a check sees:

| `var` | |
|---|---|
| `value` | the text of the node, white space normalised; `null` when it is not there; `""` for a node with settings below it |
| `exists` | `true` / `false` |
| `members` | the `<member>` values of a list setting |
| `entries` | the names of its `<entry>` children |
| `expected` | `expected` of the rule, or the value of its variable |
| `version` | the PAN-OS version of the configuration (`11.1.0`) |
| `object` | the node as data: its children by name (`object.http`, `object.network.zone-protection-profile`), `<member>` lists (`object.esp.encryption`), `<entry>` lists as objects with `name` (`object.scan`) |

Examples: at least `{">=": [{"var": "value"}, 12]}` - a range `{"<=": [1, {"var": "value"}, 60]}` - is set
`{"!!": [{"var": "exists"}]}` - one of `{"in": [{"var": "value"}, ["tls1-2", "tls1-3"]]}` - a list without an entry
`{"none": [{"var": "entries"}, {"==": [{"var": ""}, "0.0.0.0/0"]}]}` - an object
`{"and": [{"!=": [{"var": "object.http"}, "yes"]}, {"!=": [{"var": "object.telnet"}, "yes"]}]}`.

`"60"` and `60` are equal; `<`, `<=`, `>`, `>=` compare numbers. An operator that is not known, or a number comparison
with text, is an error - never silently true or false. The operators are those of the best practice checks of Strata
Cloud Manager (`lib/resources/scm/scm-bp-checks.json`): the same evaluator (`utils/common/JsonLogic.php`) runs both.

## Editing a rule set

The BP JSON editor (`utils/common/html/editor/bp_setting/bp_setting-editor.html`, open it in a browser) also edits a
rule set of `type=config-validation`: load `bp_device_settings_panw.json`, `bp_network_settings_panw.json` or an own
copy. It shows one card per rule - on / off, id, severity, area, scope (firewall / Panorama), each object, title,
XPath, expected, variable, the logic (JsonLogic as text: a text that is no JsonLogic rule is marked and does not
change the rule), comment, source - with a search, the areas as tabs, `+ rule` and remove. What pan-os-php would
refuse (an id twice, no or an absolute XPath, no scope) is marked on the rule. `Export JSON` gives the file for
`rules=<file>`; pan-os-php checks the whole file - also the operators of the logic - when it is used.

The security profile BP JSON (`bp_sp_panw.json`) opens in the editor as before (diagram, BP settings).

## In the config viewer

* **Project files**, kind *validation rules JSON*: upload a rule set, or `New validation rules: device / network
  (editor)` - a copy of the rule set shipped with pan-os-php, in the BP JSON editor; `Edit` opens a copy of a project
  file. A file is checked when it is stored, as pan-os-php checks a rule set (schema, ids, XPath, scope, the operators
  of the logic) - a broken one is refused with the reason.
* **Runs**, type *config validation*: a version, the target (`device`, `template:<name>`, `template-stack:<name>`,
  `template-stack:any`, `firewall:<serial>`), the area, the rules (shipped, or a project file) and "also list what is
  fulfilled / off". Result files of the run: `config-validation.html`, `config-validation.json`, `run.log`.
* API: `POST projects/<pid>/configs/<cid>/config-validation/runs`, `GET validation-default?area=device|network`
  (`utils/develop/config-viewer/README.md`).

The values of the customer for the variables (`vars=`) are not offered in the viewer yet.

## Code

`utils/common/JsonLogic.php` (the evaluator), `utils/common/ConfigValidation.php` (rules, the check of a
configuration - used by the CLI and the config viewer), `utils/lib/CONFIG_VALIDATION__.php` (the CLI),
`tests/test_config_validation.php`. Next steps (folders of Strata Cloud Manager, create / fix, a page of the config
viewer): `todo/bp-config-validation.md`.
