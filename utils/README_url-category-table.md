# URL category table: categories × URL filtering profiles × SSL decryption

`actions=url-category-table` of `type=securityprofile` writes one HTML table:

* **rows:** every predefined URL category of PAN-DB, then every custom URL category the selected profiles can use
* **columns:** the selected URL filtering profiles (URL access management profiles in Strata Cloud Manager)
* **cells:** the action of the profile for the category – `block`, `override`, `continue`, `alert`, `allow`
* **first row "used by":** where each profile is used
* **last column "SSL decryption":** `not decrypted` when an enabled no-decrypt decryption rule lists the category,
  else `decrypted`

Nothing is changed.

## Commands

```bash
# Strata Cloud Manager (export or live), the profiles of one folder and its parents
pan-os-php type=securityprofile securityprofiletype=url-filtering in=scm-export://export/<TSG> location=any \
  'filter=(name eq <profile-1>) or (name eq <profile-2>)' actions=url-category-table:url-categories.html
pan-os-php type=securityprofile securityprofiletype=url-filtering in=scm-api://<TSG> location="Mobile Users" \
  actions=url-category-table:url-categories.html

# firewall / Panorama
pan-os-php type=securityprofile securityprofiletype=url-filtering in=config.xml location=any actions=url-category-table:url-categories.html
pan-os-php type=securityprofile securityprofiletype=url-filtering in=api://<host> location=<device group> actions=url-category-table:url-categories.html
```

| Argument | Meaning |
|---|---|
| `securityprofiletype=url-filtering` | only URL filtering profiles (other profile types are ignored by the action) |
| `location=` | the profiles of these locations (`any`: all) |
| `filter=` | only some profiles, e.g. `'filter=(name eq Strict)'` |
| `actions=url-category-table:<file>` | the HTML file (a `/` in a path written as `//`) |
| `shadow-json` | the table also as JSON (`url-category-table`: `headers`, `rows`) |

## What happens

1. **Loading.** The configuration is loaded with the profiles, custom URL categories, profile groups, security rules
   and decryption rules. For SCM these are the types `url-categories`, `url-access-profiles`, `profile-groups`,
   `security-rules`, `decryption-rules` of every folder and snippet.
2. **Profiles (columns).** These are the URL filtering profiles that `location=` and `filter=` select, in the order they
   are processed. Each header shows the profile name and its location.
3. **Categories (rows).**
   * First every predefined category pan-os-php knows: the PAN-DB categories with the risk categories, in alphabetical
     order.
   * Then every custom URL category that one of the profiles can use: those of its location, of the snippets of that
     location, and of the parents (Panorama: parent device groups and shared; firewall: shared; SCM: parent folders up
     to `All`). The label shows the type (URL List / Category Match) and the location.
4. **Cells.**
   * A predefined category: the action the profile has for it. A category the profile does not list is `allow`, as on
     PAN-OS.
   * A custom category: the action the profile has for it. A category the profile does not list is `none` (no influence).
     A category the profile cannot see (another branch of the hierarchy) is `n/a`.
5. **"used by" (first row).** These are the references of the profile:
   * `group <location>/<group> - rules: …`: a security profile group with this profile, and the security rules that
     use the group (`not used by a rule` when none does);
   * `rule <location>/<rule>`: a security rule that has the profile itself;
   * `not used`: no group and no rule.
6. **SSL decryption (last column).** Every decryption rule with the action `no-decrypt` of every location (shared,
   device groups, vsys; SCM folders, devices, snippets) is read.
   * An **enabled** rule: each URL category it lists is `not decrypted`, with the rule(s) below. This includes custom
     categories: they are listed by name.
   * A rule with URL category **any** applies to every category its other match fields allow. It is listed in the first
     row of this column, not in every row.
   * A **disabled** rule is listed in the first row as well and does not count.
   * Every other category is `decrypted`. This means: no no-decrypt rule lists it. Whether a decrypt rule exists for
     the traffic is not checked.
7. **Writing.** The result is one HTML file with no other files needed. Each column can be filtered; cells with several
   lines (rules, references) have one entry per line.

## Notes

* The table shows the configuration, not the traffic. Zones, addresses, users and the order of the decryption rules
  are not evaluated. A category is "not decrypted" as soon as an enabled no-decrypt rule lists it.
* SCM: for the type `securityprofile`, profile groups, security rules and decryption rules are loaded as well. This makes
  an `in=scm-api://` run with `type=securityprofile` take longer than before.
