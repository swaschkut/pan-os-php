# PANW data

The tab **PANW data** shows public data of Palo Alto Networks that the installation keeps as a local copy - the same for
every user, searchable, also without internet:

| Source | What | Downloads from |
|---|---|---|
| PAN-OS release notes | known and addressed issues of every PAN-OS release and hotfix; for a known issue the releases that address it | docs.paloaltonetworks.com |
| Security advisories | the advisories of every product: severity, score, affected / fixed versions; filter **Affects version** checks one version exactly (e.g. `PAN-OS 11.2.5-h2`) | security.paloaltonetworks.com |
| Threat Vault | **live, with your own key** (below) - **Query**: signatures (by ID, name, CVE, sample hash, category); CVE coverage (the signatures that cover a CVE, or its state: under testing, monitored, can not be covered + reason); signature history (content versions of an antivirus / WildFire signature); content release notes (new / modified / disabled signatures, applications, decoders of a content version, with the notes); predefined EDLs (`panw-known-ip-list`, `panw-highrisk-ip-list`, `panw-torexit-ip-list`, `panw-bulletproof-ip-list`) | api.threatvault.paloaltonetworks.com |

Each source is a tab of its own with its filters (search, version, kind, …); **open** opens the page of the entry at
Palo Alto Networks.

## Threat Vault: your own key

Threat Vault is not kept by the installation - every **Ask** asks Palo Alto Networks with **your** Threat Vault API key:

* store it under Account, My API keys: kind **named entry**, name `threatvault-apikey` (the key of your Customer
  Support Portal account, Assets, API Key Management; it needs a Threat Prevention / Advanced Threat Prevention
  subscription). It is stored encrypted, never shown again and used only for your queries - nobody else uses it.
* network for runs is on and `api.threatvault.paloaltonetworks.com` is on the allow list (for you)
* Palo Alto Networks allows 200 queries per minute and 2,000 per day per key; the page shows how many are left today
* not with an API token of a project (the key is personal)

## Which PAN-OS versions

The release notes are not guessed: the version switcher of the release notes lists every PAN-OS version with release
notes (also the EoL ones). The table of contents of a book is loaded by JavaScript, so the update follows the book page
by page (previous / next) and the links to the issues pages; it finds the maintenance releases and hotfixes that are
published (a release Palo Alto Networks withdrew, e.g. 12.1.0, is simply not there). A new version (e.g.
13.0) appears as soon as Palo Alto Networks publishes its release notes. If the pages cannot be read any more (the site
changed), the update ends with an error and the data stays as it was.

## Update (administrator)

**Update now** downloads a source - a run of the installation, like App-ID and MaxMind:

* network for runs is on (Account, Network for runs) and the host of the source is on the allow list
  (`docs.paloaltonetworks.com`, `security.paloaltonetworks.com`)
* the update reuses what does not change: an EoL version that is already there is not downloaded again, neither are
  addressed issues; known issues of the versions that are not EoL are (Palo Alto Networks adds to them).
  **everything again** downloads all of it.
* the last run with its `run.log` is shown under the button

**Without internet:** on a computer with internet

```
pan-os-php type=panw-data source=panos-release-notes update dir=panw-data
pan-os-php type=panw-data source=panos-release-notes pack=release-notes.zip dir=panw-data
```

and upload the zip (**Upload zip**). Only a zip of this source is taken (its `meta.json` and `data/*.json`, every file
JSON). **Back to the image** removes the data of the installation - then the data shipped with pan-os-php is shown
(if there is any).

## Command line

```
pan-os-php type=panw-data                                                    the sources and their data
pan-os-php type=panw-data source=panos-release-notes release=11.2 kind=known search=commit
pan-os-php type=panw-data source=security-advisories affects="PAN-OS 11.2.5-h2"
pan-os-php type=panw-data source=… update [full] | pack=<zip> | unpack=<zip> | json-out=<file>
pan-os-php type=panw-data source=threat-vault cve=CVE-2024-3400 [category=vulnerability] [threatvault-apikey=<key>]
pan-os-php type=panw-data source=threat-vault what=cve-coverage cve=CVE-2024-3400
pan-os-php type=panw-data source=threat-vault what=history id=<signature> history_type=antivirus|wildfire
pan-os-php type=panw-data source=threat-vault what=release-notes content_version=8446
pan-os-php type=panw-data source=threat-vault what=edl edl=panw-known-ip-list [content_version=latest]
```

Threat Vault on the command line takes the key of the key store entry `threatvault-apikey` (`threatvault-apikey=<key>`
stores it there once).

`dir=` is the folder of the data (default `PANOSPHP_PANW_DATA_DIR`, else `lib/resources/panw-data`).
