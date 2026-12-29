# Import from devices

A project can get its configuration directly from a **firewall / Panorama** (XML API) or an **SCM tenant** - read only,
nothing is written to the device. The result becomes a new version of the project.

## What is needed

1. **Network for runs** - an administrator turns it on under **Account → Network for runs (admin)** and keeps the
   **allow list** and the **deny list** (one entry per line):
   - `fw1.example.com`, `*.example.com`, `10.1.1.1`, `10.0.0.0/8` - firewalls / Panoramas
   - `tsg:1234567890`, `tsg:*` - SCM tenants
   - `*` - everything

   The offline mode (button at the top, [12-update.md](12-update.md#offline-mode-no-internet)) refuses SCM tenants and
   the internet hosts of the viewer; firewalls / Panoramas stay reachable.

   A target must be on the allow list and not on the deny list (the deny list wins; an empty allow list allows
   nothing). Off by default.

   **Per user**: *Allow list for* = *all users* (as before) or *selected users* - then only administrators and the
   users with **Network** ticked (Account → Users) use the allow list. Every user can also have **own hosts**
   (Users → Own hosts → Edit, or by approving a request): the user reaches them even when the allow list is not for
   him. The deny list wins always. The rules are checked when a run is started and again when it runs.

   **Requests**: under **Account → Network access and requests** a user sees what he may (network, own hosts,
   connection test) and asks the administrators: *Network to these hosts* (hosts / networks, a reason) or
   *Connection test*. The administrators see them under **Requests (admin)** (the number of open ones in the
   heading), change the hosts if needed and approve (the hosts become own hosts of the user; the connection test is
   allowed for him) or reject - with a note the user sees. Open requests can be withdrawn; at most 10 per user.
2. **Network for the project** - the owner turns it on in the project (tab **Configuration versions**, **Import from a
   device**). It works only while the administrator allows network.
3. **Your own API key** - under **Account → My API keys**:
   - PAN-OS: host name / IP address and the XML API key - or **Get the API key from a firewall / Panorama**: management
     IP / name (port), administrator and password; the viewer asks the device for the key (XML API `type=keygen` by
     POST, as `type=key-manager add=<host>`) and saves it as your PAN-OS key. The password is only sent to the device:
     not saved, not logged, not in the audit log. The host must be on the allow list (step 1). TLS: the certificate is
     checked only with *Check the TLS certificate* (firewalls mostly have their own certificate; pan-os-php does not
     check it either). A wrong password gives the message of the device (e.g. "Invalid Credentials.").
     **Debug output** (below the form, open after an error): the call as pan-os-php shows it with `debugapi`
     (`API call through POST`, `RAW HTTP POST Content: user=…&password=********`), the TLS check, the connection,
     the certificate of the device (subject, issuer, validity, verify result), the curl log (TLS version / cipher,
     HTTP status), the answer of the device (the key shortened as pan-os-php prints it) and a hint for the usual errors
     (name does not resolve, connection refused, timeout, TLS handshake, certificate not trusted / name does not match).
     It contains no password and no complete key - it can be passed on for support.

## Connection test

**Account → Network access and requests → Connection test** (administrators; other users when the administrator
allows it: *Connection test for* all users, or per user *Conn. test* / an approved request). Instead of a command line
a window with fixed fields: firewall / Panorama (IP or name), port, *reach the device* (GET `/api/`, `/` or
`/php/login.php`) or *XML API with my key* (`show system info` with one of your API keys - sent in the header
`X-PAN-KEY`, never shown), TLS certificate check, TLS version (auto / 1.2 / 1.3), proxy of the server on / off,
certificate name (SNI: connect to the IP, check the certificate for the name). Only the hosts you may reach (network
rules above).

The result: OK / FAILED with a summary (HTTP status; with the API key: host name, model, PAN-OS version), the same
call as **curl command line** to repeat it on another computer, and the debug output - DNS / TCP, TLS version and
cipher, every certificate (subject, issuer, validity, SAN, SHA-256 fingerprint), verify result, the curl log, the
answer headers and the answer (keys, cookies and authorization masked), a hint for the usual errors. Why no
command line: curl can read and send files of the server (the key of the installation), write files and reach
internal services - with fixed fields only HTTPS / HTTP to allowed hosts is possible.
   - SCM: TSG id, client id and client secret of a service account

   - LDAP accounts: bind user + password (`ldap_user<bind user>`, see *LDAP*)
   - other entries of the pan-os-php key store: egress-IP key (`egressip_tsg_id<TSG>`), `ldap-password` (old), `bpa-apikey`,
     `license-apikey`, `maxmind-licensekey`, `gcp-mysql-password`, and any other entry name - stored for the runs
     that need them
   - **an existing `.panconfkeystore`**: *Import key store* takes over all its entries (an entry of the same kind and
     target is replaced; lines that do not fit are named with their line number, never their content)

   A key is **personal**: only you use it, in your projects - nobody else, also no administrator. After saving it is
   never shown again (only its last 4 characters). **Edit** in its row changes the label (e.g. after a key store
   import) and, for PAN-OS, the port; a new secret can be given there too - left empty, the stored one stays. It stays until you delete it - for the next import and, later,
   for other work with the same device.
4. **Write permission** in the project.

## Import

Project → **Configuration versions** → **Import from a device**: choose your key and, for PAN-OS, candidate or running
configuration → **Import**. The run is listed under **Runs and project files**; when it is done the configuration is a
new version (`fw1.example.com.xml`, `scm-<TSG>.xml`).

What runs:

- PAN-OS: `type=upload in=api://<host>[/running-config] out=out.xml`
- SCM: `type=scm-export in=scm-api://<TSG> area=config` (read only), then offline `type=scm-export-xml` → `out.xml`

**Scope of an SCM import** (box *SCM import: scope* of the import card) - what the import reads:

- *configuration only* with the groups ticked (`objects`, `policies`, `network`, `identity`, `device`; at least one -
  the form refuses a scope without a group: an empty list read the whole configuration unasked),
  *configuration + selected areas* (Prisma Access areas, egress IPs), *all (the areas of today)*, *all, also future
  areas*.
- **Default: objects + policies of the configuration.** A project without a chosen scope reads only these - the part every
  project needs and the cheap one (measured on a large tenant: about 16 of 60 minutes for the whole configuration). The
  other groups, the areas and the egress IPs are chosen on purpose. Until 2.1.63 an import without a chosen scope read
  everything - such a project now reads objects + policies until its owner chooses more.
- **What each part costs**: next to every group and area the time of the last import (or live read of the SCM tab) that
  read it ("last time 9 min", "not measured yet"); below the boxes what the import reads, what it leaves out and about how
  long it took last time. Taken from `manifest.json` of the export (`config.by_group`, `area_timing`) when the run is
  done; a part not read keeps its older value. An area a newer pan-os-php adds shows as "(new)", not ticked.
- The scope is saved with the first SCM import (or *Save scope*); afterwards the owner changes it.
- **Security profiles: the internal UI API of SCM is read as well.** The public API has no AV decoder actions, inline ML,
  inline cloud analysis, rule action `default` and advanced DNS categories - without them the viewer shows "not set".
  Its host belongs to the tenant; the import asks the Subscription Service for it (`runtime_attributes.paas_api_url`), the
  log says which one (`internal UI API host: ...`). When it gives none, the import asks the known hosts (Europe, Australia,
  hosts without a region) and takes the one that has the configuration of the tenant (`found`). Only if the log says `default`: enter it
  at *Account, My API keys*, SCM key, **UI API host**. To find it: open SCM in the browser, developer tools, Network, filter `v9.2` - paste the address of one request to
  `/api/config/v9.2/...`, the host is taken from it (only hosts of `paloaltonetworks.com`: the token goes there). A wrong
  host does not stop the import; the log of the run then says `[config internal] ... error(s)`.
  Profiles without an answer (host refused, profiles of a firewall folder, of a snippet attached nowhere) are marked: the
  run says how many, the object window and the reports say *not read from SCM*, their checks are N/A - never a default value.
- **The firewalls (device folders) are always read** (`config-devices`), with the groups of the scope: objects and
  policies of a folder use the variables and interfaces of its firewalls (`$ae1` in NAT, zone variables) - without them
  those read as undefined and their definitions as unused (`type=variable`, `display-variable-check`). More API calls:
  one container per firewall.

**Download zip** - all files of an SCM import in one zip: the export as JSON (`scm-export/<TSG>/<time>/`), `run.log` and
`out.xml`. In the list of runs at the run of the import, also for imports of before, as long as the run is not deleted.
Unpacked, the folder of the export can be read again: `in=scm-export://<folder>`. The zip holds the configuration of the
tenant: keep it like a configuration file. Every other run has *Download all as zip* under *Result files*.

**Sync from SCM** - one list read again instead of the whole tenant. An import asks SCM once per type and per folder /
snippet / device; a tenant with some hundred folders takes half an hour. In a version of an SCM tenant the list shown
(Addresses, Services, Tags, a rule base, Security Profiles, Zones, Interfaces, …) has the button *Sync from SCM*: only the
SCM types of this list are read (`type=scm-export config-sync=<type>`), with *only this location* ticked only of the
folder / snippet / device chosen under Location (`container=`). Everything else comes from the export of the newest
import of the project (`config-base=`); the result is converted as an import and becomes a **new version** - its note
says "sync of address of <location>, the rest from run …". API: `POST projects/<pid>/import/runs {sync: true, type,
ruletype?, location?}` (your API key of the tenant is taken when `kid` is not given).

- Needs an SCM import of the project whose run is still there (its export); the next sync builds on the sync before.
- **What the list refers to is read as well**: a sync of the security rules also reads the addresses, services, tags,
  applications, profile groups (and their profiles), log profiles, … the rules read name - only the lists they really
  use, and only lists the last import has (its scope). The line next to the button names what a sync of this list can
  read; the note of the new version and `run.log` name what it did read.
- *only this location* asks only this folder / snippet / device. What it inherits comes with the answer: changed and new
  objects are updated at their owners; nothing is removed there (a whole sync or an import does that).
- The version is a mixed state for the lists the sync did not reach: they are as old as their last import / sync.
- Read only, with network and key as an import; one import or sync of a project at a time. The time a sync takes is not
  shown at the scope of the SCM import (it is not the time of a group).

**Convert again** - the downloaded export stays with the run of an SCM import. *Convert again* in the list of runs
runs only the conversion (`scm-export-xml`) once more on it: no download, no network, no key; the log of the attempt
before stays as `run-1.log`. When it works the configuration becomes a new version. For a failed conversion (keep the
failed run until then - deleting it removes the export), and for a done import when a newer pan-os-php converts more
(e.g. the IKE / IPsec objects of the NGFW folders): the new version notes "converted again"; the Prisma Access states
and egress IPs of the run are not taken over a second time.

Only the download step gets a network; every other run (and the conversion step) has none. The run gets a key store
with only this one key; it is removed when the run ends, and the key is taken out of `run.log`.

## App-ID database and MaxMind data

Every run and every opened version uses the **App-ID database** (`predefined.xml`: applications, threats, regions) and
the **MaxMind GeoLite2** data (countries of IP addresses). By default the ones shipped in the image.

- **Installation** (administrator, **Account → App-ID and MaxMind**):
  - App-ID: **Download** from a firewall with an own API key (`type=download-predefined`, read only), or **Upload** a
    `predefined.xml` (air gap); **Back to the image**.
  - MaxMind: **Download** with the own `maxmind-licensekey` entry (needs `download.maxmind.com` on the allow list), or
    **Upload** the `GeoLite2-Country-CSV` zip of MaxMind (air gap - converted without network).
  - Enterprise DLP - predefined entries (`dlp_predefined.json`): the predefined data patterns, dictionaries, document
    types, data profiles and DLP rules of Palo Alto Networks are the same in every tenant. The installation holds them
    once; an export of a tenant (SCM tab, Enterprise DLP) then stores only what is not as this reference. **Update**
    from a tenant with an own SCM key (a run: `type=scm-export area=dlp dlp-predefined-update`, read only - the export
    of the tenant it makes is removed when the run ends, only the reference stays; no id and nothing of the tenant is
    in it, the update stops when it finds one), or **Upload** a `dlp_predefined.json`; **Back to the image**. Only
    for the installation (one reference for all projects, so that two tenants are compared against the same one). An
    image without a reference: every export stores all predefined entries.
- **Project** (write permission, tab **Configuration versions → App-ID database**): an own App-ID database, e.g. the
  one of the firewall the project is about - download (network of the project, own key) or upload. It wins over the
  one of the installation.

Opened versions use new data after they are opened again.
