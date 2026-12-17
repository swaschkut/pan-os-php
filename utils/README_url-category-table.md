# URL category table: categories × URL filtering profiles × SSL decryption

pan-os-php writes one HTML table that shows, for every URL category, what each URL filtering profile does with it and
whether the category is excluded from SSL decryption:

* **rows:** every predefined URL category of PAN-DB, then every custom URL category the selected profiles can use
* **columns:** the selected URL filtering profiles (URL access management profiles in Strata Cloud Manager)
* **cells:** the action of the profile for the category – `block`, `override`, `continue`, `alert`, `allow`
* **first row "used by":** where each profile is used (profile groups, security rules)
* **last column "SSL decryption":** `not decrypted` when an enabled no-decrypt decryption rule lists the category,
  else `decrypted`

Nothing is changed – neither in the configuration nor on a device or tenant. Every step only reads.

| Step | Command | What it does |
|---|---|---|
| 1. get the configuration | SCM: `type=key-manager` + `type=scm-export`; firewall / Panorama: XML file or `api://` | the configuration the table is made of |
| 2. choose the profiles | `type=securityprofile … actions=display` | lists the URL filtering profiles and their locations |
| 3. write the table | `type=securityprofile … actions=url-category-table:<file>.html` | the HTML table |
| 4. read the table | open the file in a browser | filter per column |

## 1. Get the configuration

### Strata Cloud Manager

Once per tenant, store the service account (a read-only role on the tenant is enough):

```bash
pan-os-php type=key-manager add=scm-service-account file=service-account.csv
```

`service-account.csv` is the file SCM offers for download when the service account is created. The public address
pan-os-php connects from must be in the **Trusted IP List** of the tenant (and of its parent tenants), otherwise the
API answers `NETWORK_IP_RESTRICTED`. Details: [README_scm-rule-report.md](README_scm-rule-report.md), step 1.

Then export the configuration – only the types the table needs (smaller and faster than everything):

```bash
pan-os-php type=scm-export in=scm-api://<TSG> area=config config-internal=no outdir=export \
  config-types=url-categories,url-access-profiles,profile-groups,security-rules,decryption-rules
```

Export all folders and snippets (no `container=`): a profile of a folder can use the custom URL categories of its
parent folders and snippets, and the decryption rules can be anywhere.

Without an export, step 3 can also read the tenant live with `in=scm-api://<TSG>` – every run then asks the API again.

### Firewall / Panorama

* A configuration file: `in=config.xml` (e.g. a saved or exported running configuration).
* Live, read only, with the XML API: `in=api://<host>`. The API key comes from the key store; the first time it is
  asked for (user / password) and stored. Once in advance: `pan-os-php type=key-manager add=<host>`.

## 2. Choose the profiles

```bash
pan-os-php type=securityprofile securityprofiletype=url-filtering in=scm-export://export/<TSG> location=any actions=display
pan-os-php type=securityprofile securityprofiletype=url-filtering in=config.xml location=any actions=display
```

The list shows each URL filtering profile with its location (folder / snippet, device group, vsys). Decide:

* **all profiles:** `location=any` and no filter;
* **the profiles of one place:** `location=<folder / device group>` – e.g. `location="Mobile Users"`;
* **some profiles by name:** `'filter=(name eq Strict) or (name eq Default-URL)'`.

## 3. Write the table

```bash
# Strata Cloud Manager, from the export of step 1
pan-os-php type=securityprofile securityprofiletype=url-filtering in=scm-export://export/<TSG> location=any \
  'filter=(name eq <profile-1>) or (name eq <profile-2>)' actions=url-category-table:url-categories.html

# Strata Cloud Manager, live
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
| `actions=url-category-table:<file>` | the HTML file. A plain file name is written to the current folder; a `/` in a path is written as `//` (an action argument is split at `/`) |
| `shadow-json` | the table also as JSON on the output (`url-category-table`: `headers`, `rows`), e.g. for a script |

**Config viewer:** a run of kind **playbook** in the project, with a playbook of one step: `type=securityprofile`,
`securityprofiletype=url-filtering`, `location=any`, `actions=url-category-table:url-categories.html`. The HTML file is
a result file of the run (download).

### What happens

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

## 4. Read the table

Open the HTML file in a browser.

* **Filter per column.** Typical questions:
  * which categories does a profile block? – `block` in the column of the profile;
  * what do all profiles do with one category? – the category in the first column;
  * which categories are not decrypted? – `not decrypted` in the last column.
* **First row:** check that each profile is really used (`not used`: the profile has no effect).
* **Different actions in one row:** the profiles treat the category differently – the "used by" row shows which
  rules are affected.
* **Custom categories at the end:** `none` – the profile does not list the category (no influence); `n/a` – the profile
  cannot use it (another branch of the hierarchy).

## Limits

* The table shows the configuration, not the traffic. Zones, addresses, users and the order of the decryption rules
  are not evaluated. A category is "not decrypted" as soon as an enabled no-decrypt rule lists it.
* The predefined categories are the ones pan-os-php knows; a category PAN-DB adds later appears once pan-os-php is
  updated.
* SCM: for the type `securityprofile`, profile groups, security rules and decryption rules are loaded as well. This
  makes an `in=scm-api://` run with `type=securityprofile` take longer than before.
