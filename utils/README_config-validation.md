# type=config-validation - the settings of a configuration against a rule set

Checks the device settings of a **firewall** or of **Panorama itself** against rules: login banner, idle timeout, admin
lockout, password complexity, commit lock, API key lifetime, rule settings, TCP / content / WildFire settings, ... Read
only - nothing is changed.

    pan-os-php type=config-validation in=firewall.xml
    pan-os-php type=config-validation in=api://192.168.1.1 vars=customer.json all
    pan-os-php type=config-validation in=panorama.xml actions=validate/exportToHtml:report.html
    pan-os-php type=config-validation rules=list

| argument | |
|---|---|
| `in=` | a firewall or Panorama configuration (file or `api://`). Only the XML is read - a part of a configuration (a day-1 file) works too |
| `rules=` | the rule set, default `utils/api/v1/bp/bp_device_settings_panw.json`; `rules=list` shows the rules |
| `vars=` | the values of the customer for the variables of the rules: `{"TIMEZONE": "Europe/Berlin", "MGMT-DNS-PRIMARY": "192.0.2.53"}` |
| `actions=` | `validate` (default) \| `exportToHtml:FILE` \| `exportToJson:FILE`, separated by `/` (a `/` of a path is written `//`) |
| `all` | also the rules that are fulfilled, off, or not a setting of this kind of device |

Result per rule: **ok**, **differs** (the setting is there, the check fails), **missing** (the setting is not there and
the check fails), **error** (the check can not be evaluated on the value - the rule is wrong, no verdict). With `all`
also **off** and **not-applicable**.

Firewall or Panorama: as everywhere in pan-os-php - a configuration with virtual systems is a firewall. For Panorama
the settings of **Panorama itself** are checked, not those of its templates.

## The rule set

`utils/api/v1/bp/bp_device_settings_panw.json`: 84 rules (70 on), from the iron-skillet day-1 settings.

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
| `scope` | which kind of device has the setting: `firewall`, `panorama` (Panorama itself) |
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

Examples: at least `{">=": [{"var": "value"}, 12]}` - a range `{"<=": [1, {"var": "value"}, 60]}` - is set
`{"!!": [{"var": "exists"}]}` - one of `{"in": [{"var": "value"}, ["tls1-2", "tls1-3"]]}` - a list without an entry
`{"none": [{"var": "entries"}, {"==": [{"var": ""}, "0.0.0.0/0"]}]}`.

`"60"` and `60` are equal; `<`, `<=`, `>`, `>=` compare numbers. An operator that is not known, or a number comparison
with text, is an error - never silently true or false. The operators are those of the best practice checks of Strata
Cloud Manager (`lib/resources/scm/scm-bp-checks.json`): the same evaluator (`utils/common/JsonLogic.php`) runs both.

## Code

`utils/common/JsonLogic.php` (the evaluator), `utils/common/ConfigValidation.php` (rules, the check of a
configuration - used by the CLI and the config viewer), `utils/lib/CONFIG_VALIDATION__.php` (the CLI),
`tests/test_config_validation.php`. Next steps (templates / template stacks and network settings, folders of Strata
Cloud Manager, create / fix): `todo/bp-config-validation.md`.
