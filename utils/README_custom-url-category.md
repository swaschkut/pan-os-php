# Custom URL categories: add and remove entries

pan-os-php adds entries to (and removes entries from) custom URL categories of type **URL List** on a PAN-OS firewall,
on Panorama and in Strata Cloud Manager (SCM). One implementation for all of them: the actions of
`type=securityprofile securityprofiletype=custom-url-category`.

| Target | How | Check before writing |
|---|---|---|
| Firewall / Panorama, offline | `in=config.xml out=new.xml` | the new XML |
| Firewall / Panorama, live | `in=api://<host>` (the changed category is sent with the XML API; commit yourself) | – |
| SCM, way (a): change request | export → action on the export → change request → `type=scm-change` | dry-run, diff, then `execute` |
| SCM, way (b): directly | `in=scm-api://<TSG>` (each changed category is sent at once with PUT) | – |

## The actions

| Action | Arguments |
|---|---|
| `custom-url-category-add-member` | `members` (entries separated by `\|`), `file` (one entry per line) |
| `custom-url-category-remove-member` | `members`, `file` |

* `members` and `file` can be combined; `*none*` leaves one of them out:
  `actions=custom-url-category-add-member:*none*,urls.txt`
* Only categories of type **URL List**. A category of type **Category Match** (its entries are PAN-DB categories, not
  URLs) is skipped with a message.
* Entries are written as PAN-OS keeps them: `http://` / `https://` removed, the host in lower case (the path stays as
  it is), no duplicates. Lines that are no URL entry (spaces inside, control characters) are reported and skipped.
* The log of `custom-url-category-add-member` names every added entry and every duplicate that was not added, with the
  reason, and ends with the numbers (`shadow-json`: `added`, `duplicates`):

  ```
  - added: new.example.com
  - duplicate, not added: old.example.com (already in the category)
  - duplicate, not added: new.example.com (more than once in the input: 'https://NEW.example.com')
  * 1 added, 2 duplicate(s) not added, 2 entries
  ```
* Use `filter=(name eq <category>)` to change one category only.
* The actions change existing categories; they do not create one.

### Syntax of action arguments

In `actions=` the character `/` separates actions and `:` separates the action from its arguments. Therefore, in an
action argument:

* write `/` as `//` – `*.example.org//path` means `*.example.org/path`
* `:` is not possible – no `https://` in the argument

The **file** has none of these limits (one entry per line, `#` starts a comment, `https://` is removed). Give the file
relative to the working folder (`urls.txt`), or write every `/` of its path as `//`.

Example `urls.txt`:

```
# entries for the category "dummy"
www.google.com
*.google.com/
https://www.example.net/Some/Path
```

## Firewall / Panorama

Offline (XML file):

```
pan-os-php type=securityprofile securityprofiletype=custom-url-category in=config.xml out=new.xml location=vsys1 \
    'filter=(name eq Allow-List)' 'actions=custom-url-category-add-member:*none*,urls.txt'
```

Live (XML API, the key in the pan-os-php key store; commit afterwards):

```
pan-os-php type=securityprofile securityprofiletype=custom-url-category in=api://<firewall> location=vsys1 \
    'filter=(name eq Allow-List)' 'actions=custom-url-category-add-member:www.example.com|*.example.org'
```

Panorama: `location=shared` or `location=<device group>` (`location=any` for all).

Remove entries:

```
pan-os-php type=securityprofile securityprofiletype=custom-url-category in=api://<firewall> location=vsys1 \
    'filter=(name eq Allow-List)' 'actions=custom-url-category-remove-member:www.example.com'
```

## SCM

Prerequisite: the service account of the tenant in the pan-os-php key store (once):

```
pan-os-php type=key-manager add=scm-service-account file=<service-account>.csv
```

`location=` is the folder or snippet of the category, e.g. `location=test-custom-url` (snippet) or
`location='Prisma Access'` (folder).

### Way (a): change request (dry-run, diff, approval)

The change is made on an export (offline), turned into a change request and uploaded with `type=scm-change`, which
compares with the live tenant before it writes.

1. Export only what is needed – the container and the URL categories:

   ```
   pan-os-php type=scm-export in=scm-api://<TSG> area=config container=test-custom-url config-types=url-categories \
       config-internal=no outdir=export
   ```

   The export is written to `export/<TSG>/<timestamp>/`; the category is in
   `config/snippets/test-custom-url/NN_url-categories.json` (folders: `config/folders/<folder>/`).

2. Add the entries on the export (offline, writes a new XML):

   ```
   pan-os-php type=securityprofile securityprofiletype=custom-url-category in=scm-export://export/<TSG> \
       location=test-custom-url 'filter=(name eq dummy)' 'actions=custom-url-category-add-member:*none*,urls.txt' \
       out=changed.xml
   ```

3. The change request (the difference export ↔ `changed.xml`):

   ```
   pan-os-php type=scm-xml-to-change in=scm-export://export/<TSG> file2=changed.xml out=change.json
   ```

   `change.json` holds the category with its container, name and the whole new list:

   ```json
   "url-categories": [ { "snippet": "test-custom-url", "name": "dummy",
                         "list": [ "old.example.com", "www.google.com", "*.google.com/" ] } ]
   ```

4. Dry-run with the differences against the live tenant, then execute:

   ```
   pan-os-php type=scm-change in=scm-api://<TSG> changes=change.json diff=diff.json
   pan-os-php type=scm-change in=scm-api://<TSG> changes=change.json execute
   ```

With a **full** export (rules included) write the XML first and change that file: `type=scm-export-xml
in=scm-export://export/<TSG> out=scm.xml`, then step 2 with `in=scm.xml`. Directly on `in=scm-export://` the change
request can hold an additional `tags` entry: a tag of a parent folder that a rule uses would be created again in the
folder of the rule.

Use the same export for steps 2 and 3 (`in=scm-export://export/<TSG>` takes the newest export of the TSG).

### Way (b): directly

One command; pan-os-php reads the security profiles and URL categories of the container from the SCM API, changes the
category and sends it at once:

```
pan-os-php type=securityprofile securityprofiletype=custom-url-category in=scm-api://<TSG> location=test-custom-url \
    'filter=(name eq dummy)' 'actions=custom-url-category-add-member:*none*,urls.txt'
```

The request (one per changed category):

```
PUT /config/security/v1/url-categories/<id of the category>
{ "snippet": "test-custom-url", "name": "dummy", "description": "…", "type": "URL List",
  "list": [ "old.example.com", "www.google.com", "*.google.com/" ] }
```

* A PUT replaces the whole object: the description, the type and all existing entries are sent with it and kept.
* No dry-run and no approval step – use way (a) to see the change before it is written.

### After both ways

The change is in the candidate configuration of SCM; push it in Strata Cloud Manager as usual.

## Errors

* `NETWORK_IP_RESTRICTED`: the public IP address this host reaches the API from is not in the Trusted IP List of the
  tenant (Strata Cloud Manager: System Settings > Trusted IP List; also the lists of parent tenants apply).
* `"actions" argument has illegal syntax`: a `/` or `:` in an action argument – see *Syntax of action arguments*.
* `skipped: type 'Category Match'`: the category is no URL list.
* `no SCM id`: the category was not loaded from SCM (way (b) needs `in=scm-api://`).

Tests (synthetic data): `php tests/test_custom_url_category.php`.
