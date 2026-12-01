# PANW data

The tab **PANW data** shows public data of Palo Alto Networks that the installation keeps as a local copy - the same for
every user, searchable, also without internet:

| Source | What | Downloads from |
|---|---|---|
| PAN-OS release notes | known and addressed issues of every PAN-OS release and hotfix; for a known issue the releases that address it | docs.paloaltonetworks.com |
| Security advisories | the advisories of every product: severity, score, affected / fixed versions; filter **Affects version** checks one version exactly (e.g. `PAN-OS 11.2.5-h2`) | security.paloaltonetworks.com |

Each source is a tab of its own with its filters (search, version, kind, …); **open** opens the page of the entry at
Palo Alto Networks.

## Which PAN-OS versions

The release notes are not guessed: the version switcher of the release notes lists every PAN-OS version with release
notes (also the EoL ones), and the pages of a version link its maintenance releases and hotfixes. A new version (e.g.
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
```

`dir=` is the folder of the data (default `PANOSPHP_PANW_DATA_DIR`, else `lib/resources/panw-data`).
