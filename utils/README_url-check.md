# URL check: categories and actions of a list of URLs

`type=url-check` checks a list of URLs against the custom URL categories and URL filtering profiles (SCM: URL access
management profiles) of one location of a configuration. For each URL it shows:

* the **predefined categories** of PAN-DB, or `uncategorized`
* the **custom URL categories** that match the URL
* the **action of each profile**, or `not matched (allow)` when the profile lists none of the URL's categories

The result is an HTML table: one row per URL, one column per profile. Nothing is changed: the configuration is only
read, and the lookups only ask.

| Configuration (`in=`) | |
|---|---|
| firewall / Panorama, file | `in=config.xml` |
| firewall / Panorama, live | `in=api://<host>` (API key from the key store) |
| SCM, export | `in=scm-export://export/<TSG>` (newest export of the TSG) |
| SCM, live | `in=scm-api://<TSG>` (service account from the key store) |

| Predefined category (`lookup=`) | |
|---|---|
| `firewall` | `test url <url>` on a firewall through the XML API (`lookup-host=`, API key from the key store) |
| `ssh` | `test url <url>` on the CLI of a firewall through SSH (`lookup-host=`, `ssh-user=`; password from the key store or asked) |
| `panw-sso` | the Threat Vault website (PAN-DB URL classifications) with your Palo Alto Networks sign-in |
| `file` | a file with the categories (`lookup-file=`), e.g. the result of an earlier run or for a test |

## Commands

```bash
# SCM export, category from a firewall (XML API)
pan-os-php type=url-check in=scm-export://export/<TSG> location="Mobile Users" \
  profiles=<profile-1>,<profile-2> file=urls.txt lookup=firewall lookup-host=<mgmt IP> html=url-check.html

# the same, category through SSH / CLI
pan-os-php type=url-check in=scm-export://export/<TSG> location="Mobile Users" \
  profiles=<profile-1>,<profile-2> file=urls.txt lookup=ssh lookup-host=<mgmt IP> ssh-user=<user>

# the same, category from the Threat Vault website (sign in once)
pan-os-php type=panw-data sso=login
pan-os-php type=url-check in=scm-api://<TSG> location="Mobile Users" \
  profiles=<profile-1>,<profile-2> file=urls.txt lookup=panw-sso

# firewall: configuration and category from the same firewall
pan-os-php type=url-check in=api://<mgmt IP> location=vsys1 file=urls.txt lookup=firewall

# Panorama: a device group
pan-os-php type=url-check in=panorama.xml location=<device group> file=urls.txt lookup=firewall lookup-host=<mgmt IP>
```

| Argument | Meaning |
|---|---|
| `in=` | the configuration (table above) |
| `location=` | firewall: `vsys1` (default) / `shared`; Panorama: a device group / `shared` (default); SCM: a folder or snippet (default `Prisma Access`) |
| `file=` | the URLs, one per line; `#` starts a comment; `http://` / `https://` are removed; duplicates are checked once |
| `url=` | URLs on the command line, separated by `\|` (with or instead of `file=`) |
| `profiles=` | the profiles to show, separated by `,` (default: every URL filtering profile of the location and its parents) |
| `lookup=` | `firewall` \| `ssh` \| `panw-sso` \| `file` |
| `lookup-host=` | `firewall` / `ssh`: management address of the firewall (with `in=api://<firewall>` and `lookup=firewall`: that firewall) |
| `ssh-user=`, `ssh-key=`, `ssh-port=`, `timeout=`, `nosave-login` | `ssh`: user name (password from the key store, else asked hidden and saved after the login - not with `nosave-login`), or a private key file; port (22); seconds per answer (30) |
| `lookup-file=` | `file`: one line per URL – `url,category\|category` |
| `implicit-asterisk` | URL list entries as on PAN-OS 10.1 and earlier (see below) |
| `html=` | the result table (default `url-check.html`); a name that ends in `.xlsx` gives an Excel workbook |
| `shadow-json` | the result as JSON (`url-check`: one entry per URL) |

## What happens

### 1. The URLs

Each line of `file=` (and of `url=`) becomes a URL:

* `http://` / `https://` are removed;
* the text is changed to lower case, because entries are case-insensitive;
* a port is removed;
* `host/` is the same as `host`.

Lines with spaces, quotes, `|` or control characters are reported and skipped. That also makes sure that nothing but
the URL reaches the CLI of the firewall.

### 2. The configuration

The configuration is loaded completely, with the types of `type=securityprofile`. For SCM these are `url-categories`
and `url-access-profiles` of every folder. Every folder is needed because categories and profiles of the parents count.

Then the location is chosen, and with it what it can see:

* **Custom URL categories:** those of the location, of its attached snippets (SCM) and of every parent: the parent
  device groups and `shared` on Panorama, `shared` on a firewall, the parent folders up to Global in SCM. If the same
  name exists more than once, the nearest one counts.
* **Profiles:** the URL filtering profiles found the same way. With `profiles=`, only these, in this order; a name that
  is not found stops the run and lists the available ones.

### 3. The predefined category (lookup)

The lookup runs once per URL:

* **`firewall`**: sends the operational command `<test><url>URL</url></test>` with the XML API. The API key comes from
  the key store; it is asked once and stored, as for `in=api://`. This is the same command as `test url` on the CLI.
* **`ssh`**: opens one SSH session for all URLs. It logs in with the user name and either the password or the private
  key. The password comes from the key store (entry `ssh_<user>@<host>`, e.g. from `type=key-manager
  add=ssh_admin@192.0.2.10`); when it is not there it is asked (hidden, never printed) and saved there after a
  successful login (`nosave-login`: not saved). The host key of the firewall is kept at the first login
  (`sshhostkey_<host>`); another one stops the connection before the password is sent. Then it runs
  `set cli pager off` and `test url <url>` for each URL, and reads the answer up to the next prompt.
* **`panw-sso`**: searches the Threat Vault website with your Palo Alto Networks sign-in (`type=panw-data sso=login`;
  the session is in the key store as `panw-sso-session` and is renewed). The search type is
  "PAN-DB URL Classifications". This is the same search as Threat Vault > Website (sign-in) in the config viewer.
* **`file`**: reads `url,category|category` from `lookup-file=`.

The answer of `test url` (XML API and CLI) looks like this:

```
www.example.com search-engines,low-risk (Base db) expires in 2000 seconds
www.example.com search-engines,low-risk (Cloud db)
```

The categories of the cloud line are used. If the cloud has none (`cloud-unavailable`, `not-resolved`), the
categories of the firewall's own database are used. If no line has a category, the URL is `uncategorized`. A lookup
that fails is shown in the column `lookup` with the error, and the URL is checked without a predefined category.

`test url` shows how the management plane of the firewall categorizes the URL (local database, then the cloud).

### 4. The custom URL categories

**URL List.** The entries are compared with the URL the way PAN-OS does it:

* Token separators are `. / ? & = ; +`.
* `*` matches one or more tokens; `^` matches exactly one token. A wildcard must be a token on its own;
  `li^.example.com` is not a valid entry and never matches.
* An entry that does not end in `/` or `*` gets a trailing slash. It then matches the domain (or the page) and
  everything below it:
  * `example.com` matches `example.com` and `example.com/docs`;
  * it does not match `example.com.au` or `www.example.com`.
* With `implicit-asterisk` (PAN-OS 10.1 and earlier, or when the trailing slash setting is off), `example.com` also
  matches `example.com.au`.

| Entry | Matches | Does not match |
|---|---|---|
| `example.com` | `example.com`, `example.com/a/b` | `example.com.au`, `www.example.com` |
| `*.example.com` | `www.example.com`, `a.b.example.com` | `example.com` |
| `^.example.com` | `www.example.com` | `a.b.example.com`, `example.com` |
| `example.com/*` | `example.com/photos`, `example.com/a/b` | `example.com` |
| `mail.example.*` | `mail.example.com`, `mail.example.co.uk` | `mail.example` |

**Category Match.** The category matches when **all** of its categories are predefined categories of the URL.

### 5. The action per profile

The categories of the URL are:

* the matching custom categories;
* the predefined categories.

For each profile, the action of each of these categories is taken from the profile: `block`, `override`, `continue`,
`alert` or `allow`. The **most strict** of these actions applies, as on PAN-OS. From most to least strict:
block, override, continue, alert, allow.

The cell shows the action and the categories that set it. `not matched (allow)` means the profile lists none of the
URL's categories:

* a predefined category that is not listed is allowed;
* a custom category that is not listed (`none`) has no influence.

### 6. The table

The HTML file has these columns:

* URL;
* predefined categories (or `uncategorized`);
* lookup (where the category came from, and the error if there was one);
* custom URL categories (name, and the entry or the categories that matched);
* one column per profile.

Each column can be filtered. The file needs no other files.

## Notes

* Use a firewall with a URL filtering licence and a connection to the PAN-DB cloud for `lookup=firewall` / `ssh`. On
  a firewall without a licence, `test url` answers with the firewall's own database only, and that may be outdated.
* The check uses the categories of the URL, not of the traffic. Decryption, the security rule that applies, and the
  categories found inline (real-time detection) are not part of it.
* `lookup=panw-sso` uses the website of Threat Vault. If the website changes, the search reports an error; the other
  lookups still work.
