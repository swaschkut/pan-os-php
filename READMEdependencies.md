# What pan-os-php needs - and what for

PHP extensions, Python modules and programs, with the part of pan-os-php that uses them. State 2026-12-31. The two tables at the
end are made from the code; `tests/test_dependencies.php` fails when they and the code differ.

## PHP extensions

`core`: nothing runs without it. `part`: only the part named needs it, everything else runs.

| Extension | Ubuntu package | | Used for |
|---|---|---|---|
| `dom`, `libxml` | `php8.5-dom` (`php8.5-xml`) | core | every configuration: reading, changing, writing XML |
| `curl` | `php8.5-curl` | core | PAN-OS / Panorama API (`in=api://`), Strata Cloud Manager and SASE (`in=scm-api://`, `type=scm-…`), `type=panw-data`, `chainguard`, `license`, `software-download`, `bpa-generator`, `gcp`, config viewer (key and update check) |
| `mbstring` | `php8.5-mbstring` | core | names, tags and descriptions with other characters than ASCII, exports to HTML / Excel, `type=panw-data`, config viewer |
| `openssl` | in `php8.5-cli` | core | `.panconfkeystore`, https, `type=certificate`, certificate chain, `chainguard`, `master-key`, `config-anonymize`, `support-file` |
| `iconv` | in `php8.5-common` | core | descriptions with a wrong character set |
| `bcmath` | `php8.5-bcmath` | core | IPv6 addresses and ranges (numbers over 64 bit) |
| `xmlreader`, `simplexml` | `php8.5-dom` (`php8.5-xml`) | part | a look at the head of a large file (platform, version), `type=playbook`, config viewer; `type=xml-op-json`, `chainguard` |
| `zip` | `php8.5-zip` | part | `actions=exportToExcel:<name>.xlsx`, `type=support-file`, `panw-data`, `idmz-onboarding`, `maxmind-update`, `api-replay=<bundle>` (API without a network path), downloads of the config viewer |
| `ldap` | `php8.5-ldap` | part | `type=ldap-query`, user groups in `type=rule` (actions with `ldapUser`), LDAP queries of the config viewer |
| `gd` | `php8.5-gd` | part | `type=panw-data source=hardware`: white background of the product pictures |
| `sodium` | in `php8.5-cli` | part | licensed plug-ins (signature, encrypted package), encrypted support file, secrets of the config viewer |
| `pdo`, `pdo_sqlite` | `php8.5-sqlite3` | part | the database of the config viewer, the local MCP server (`utils/pan-os-php-mcp.php`) |
| `session` | in PHP | part | login of the config viewer |
| `pcntl`, `posix` | in `php8.5-cli` / `php8.5-common` | part | workers, runs and SSH sessions of the config viewer, MCP server; `posix` also for the folder of temporary files. Not on Windows |
| `zlib` | in PHP | part | `chainguard`, best practice checks of SCM, the price list (PDF) of `type=panw-data` |
| `ffi` | in `php8.5-common` | part | gives memory back to Linux after a large configuration, memory figures of `debugLoadTime`; without it: nothing is missing |

phpseclib (`composer.json`) does the SSH connections: `type=ssh-connector`, `gratuitous-arp`, `url-check lookup=ssh`, tab SSH of the
config viewer. A plug-in needs no other extension than these (migration plug-in: also `tokenizer`, in every PHP).

**Not used:** `mysqli` (was in `composer.json`), `yaml`, `intl`, `gmp`, `xsl`, `soap`.

## Python

Only `type=html-merger` starts Python:

| Script | Started by | Modules (Ubuntu package) |
|---|---|---|
| `utils/common/html/HTMLExcelMerge.py` | `type=html-merger` - also as a step of `type=playbook` (visibility, best practice …) and of the config viewer: one Excel file from the HTML exports | `lxml` (`python3-lxml`), `xlsxwriter` (`python3-xlsxwriter`) |
| `utils/common/html/HTML_introduction.py` | `type=html-merger`: the page with the overview | `lxml` |

For development only, by hand: `utils/develop/scm/build-scm-schema.py` (`yaml`; makes `lib/resources/scm/scm-ngfw-config-schema.json`), `build-scm-ui-schema.py`, `scm/test/*.py` (nothing
besides Python).

**Not used, not in the image any more:** `bs4` (BeautifulSoup, brought `soupsieve`; `lxml` reads the tables alone), `pandas` (was imported, never called), `numpy`, `requests`, `netaddr`, `plotly`, `pip`, the program
`pdftotext` (`poppler-utils`, 25 packages) and
`pypdf` (about 50 reported holes in the version of Ubuntu): `lib/misc-classes/PdfText.php` reads the price list, PHP only.
Ubuntu installed about 70 further Python packages with them (matplotlib, scipy, pillow, tables, …), a C compiler and - with the package
`php8.5` instead of `php8.5-cli` - the Apache web server.

## Programs

| Program | Ubuntu package | Used for |
|---|---|---|
| `jq` | `jq` | `type=stats exportcsv=…`, completion of the command line |
| `git` | `git` | argument `git` (versions of a configuration), git-php |
| `tar` | in Ubuntu | `type=tsf`, `device-config-bundle` |
| `docker`, `docker compose` | copied from the image `docker:cli` | config viewer: one container per run, update from the browser |
| `gcloud`, `kubectl` | not in the image | `type=gcp` |
| certificates | `ca-certificates` | https |
| `date` | in Ubuntu, `tzdata` | time zone |
| `bash-completion` | `bash-completion` | completion of `pan-os-php` |
| `vim` (small: without syntax colours and help), `ping`, `traceroute` | `vim-tiny`, `inetutils-ping`, `inetutils-traceroute` | **not used by pan-os-php**, for people who work in the container |

## Scan of the image (Docker Scout, Docker Hub)

A scanner takes the version a Python package names itself (`pypi / pillow / 12.1.1`) and compares it with the fixed version of PyPI.
Ubuntu puts the correction into its own package and keeps the number (`12.1.1-2ubuntu1.6`): the scanner still reports the hole. What
Ubuntu says about a CVE: `https://ubuntu.com/security/<CVE>`. In the container: `dpkg -s python3-<name>` for the version of Ubuntu.
Best is a package that is not there: every new one needs a reason in this file.
Before a new one goes in: what is reported for exactly the version Ubuntu ships (`https://osv.dev`).

What a scan of `docker/Dockerfile` can still report (2026-12-31): the Go libraries inside `docker compose` (`golang …`; corrected only by a
new version of docker compose), the Ubuntu base image, `pypi / lxml` 6.0.2 (corrected by Ubuntu in `6.0.2-1ubuntu0.1`).

## Weight of the packages

`docker/Dockerfile` installs 105 packages (about 185 MB) on top of Ubuntu 26.04. How many go away without one entry of the list, measured
on 2026-12-31 (amd64). Packages two entries need together are not in the table:

| Entry | Packages | Size | Brings |
|---|---|---|---|
| `git` | 9 | 77 MB | Perl |
| `php8.5-gd` | 26 | 19 MB | picture formats (HEIF, AVIF, TIFF, XPM), fonts |
| `php8.5-cli` | 5 | 12 MB | |
| `python3-lxml` | 1 | 6 MB | |
| `vim-tiny` | 2 | 4 MB | instead of `vim` (5 packages, 52 MB) |
| `ca-certificates` | 2 | 3 MB | `openssl` |
| `bash-completion` | 1 | 2 MB | |
| every other entry | 0 - 2 | 0 - 1 MB | |

## Docker images

`docker/Dockerfile` (published, with the config viewer) has everything above. The others have what the command line needs:

| Image | Without |
|---|---|
| `Dockerfile_root_user` | `sqlite3`, `gd`, `docker` |
| `Dockerfile-cli-ubuntu26`, `-main_amd`, `-main_arm64v8`, `Dockerfile_UID_GUI` | the same and `ldap` |
| `Dockerfile-php`, `-php85`, `-php_amd`, `-php_arm64v8` | the same, Python (`type=html-merger`) and `jq`; `ldap` only in `Dockerfile-php` |

A new package goes into this file and into the Dockerfile, with `--no-install-recommends`.

## Made from the code

<!-- made by utils/develop/dependencies/dependencies.php write: do not edit from here -->

### PHP extension → files

| Extension | Files |
|---|---|
| `bcmath` | `lib/helper-classes/cidr.php` |
| `curl` | `lib/misc-classes/ChainGuard.php`, `lib/misc-classes/PH.php`, `lib/misc-classes/PanAPIConnector.php`, `lib/misc-classes/PanSCMAPIConnector.php`, `lib/misc-classes/PanSaseAPIConnector.php`, `lib/misc-classes/PanwData.php`, `lib/misc-classes/PanwSso.php`, `utils/develop/config-viewer/lib/ViewerAppKeys.php`, `utils/develop/config-viewer/lib/ViewerAppUpdate.php`, `utils/develop/grp-static-to-dynamic.php`, `utils/develop/sase/prisma_access/sase.php`, `utils/develop/sase/scm/scm_cloud_api_probe.php`, `utils/develop/sase/scm/scm_internal_api_probe.php`, `utils/develop/wildfire_api.php`, `utils/lib/BPAGENERATOR.php`, `utils/lib/GCP.php`, `utils/lib/LICENSE__.php`, `utils/lib/SCMAPPLY.php`, `utils/lib/SOFTWARE_DOWNLOAD.php` |
| `dom` | many: `examples/outdated/`, `lib/device-and-system-classes/`, `lib/misc-classes/`, `lib/network-classes/`, `lib/object-classes/`, `lib/resources/`, `lib/rule-classes/`, `utils/common/`, `utils/develop/`, `utils/lib/` |
| `ffi` | `lib/misc-classes/PH.php` |
| `gd` | `lib/misc-classes/panw-data/PanwDataHardware.php` |
| `iconv` | `lib/misc-classes/PdfText.php`, `lib/misc-classes/trait/ObjectWithDescription.php` |
| `ldap` | `utils/common/actions-rule.php`, `utils/develop/ldap/ldap_groups.php`, `utils/develop/ldap/ldap_groups_per_users_sort.php`, `utils/develop/ldap/ldap_user_per_group.php`, `utils/develop/ldap/ldap_user_per_group_table.php`, `utils/develop/ldap/ldap_validation.php`, `utils/lib/LDAPQUERY__.php` |
| `libxml` | `lib/misc-classes/ConfigObjectMerge.php`, `lib/misc-classes/ConfigObjectSplit.php`, `lib/misc-classes/DH.php`, `lib/misc-classes/PanwData.php`, `lib/resources/panos_release_notes/classes/panos_release_misc.php`, `lib/rule-classes/Rule.php`, `utils/common/actions-device.php`, `utils/common/actions-rule.php`, `utils/lib/CONFIGSPLIT__.php`, `utils/lib/ExportToHtmlHelper.php` |
| `mbstring` | many: `lib/helper-classes/`, `lib/misc-classes/`, `lib/rule-classes/`, `utils/common/`, `utils/develop/`, `utils/lib/` |
| `openssl` | `lib/helper-classes/PanosCrypto.php`, `lib/misc-classes/ChainGuard.php`, `lib/misc-classes/PH.php`, `lib/network-classes/Certificate.php`, `lib/network-classes/CertificateChain.php`, `utils/common/ConfigAnonymizer.php`, `utils/common/ConfigSecretsScrub.php`, `utils/develop/config-viewer/lib/ViewerAppKeys.php` |
| `pcntl` | `utils/develop/config-viewer/bin/jobs.php`, `utils/develop/config-viewer/bin/service.php`, `utils/develop/config-viewer/bin/ssh-session.php`, `utils/develop/config-viewer/bin/worker.php`, `utils/pan-os-php-mcp.php` |
| `pdo` | `utils/develop/config-viewer/lib/ViewerApp.php`, `utils/develop/config-viewer/lib/ViewerAppLdap.php` |
| `pdo_sqlite` | `utils/develop/config-viewer/lib/ViewerApp.php` |
| `posix` | `lib/misc-classes/PH.php`, `utils/develop/config-viewer/bin/service.php`, `utils/develop/config-viewer/bin/user.php`, `utils/develop/config-viewer/bin/worker.php`, `utils/develop/config-viewer/lib/ViewerContainer.php`, `utils/lib/PANWDATA__.php`, `utils/pan-os-php-mcp.php` |
| `session` | `utils/develop/config-viewer/api.php`, `utils/develop/panw-archive/index.php` |
| `simplexml` | `lib/misc-classes/ChainGuard.php`, `utils/develop/grp-static-to-dynamic.php`, `utils/lib/XMLOPJSON.php` |
| `sodium` | `lib/misc-classes/PluginLicense.php`, `lib/misc-classes/PluginPackage.php`, `lib/misc-classes/SupportFile.php`, `utils/develop/config-viewer/lib/ViewerAppKeys.php` |
| `tokenizer` | `utils/develop/dependencies/dependencies.php` |
| `xmlreader` | `lib/misc-classes/PH.php`, `utils/develop/config-viewer/lib/ViewerApp.php`, `utils/develop/config-viewer/lib/ViewerAppContentData.php`, `utils/lib/PLAYBOOK__.php` |
| `zip` | `lib/misc-classes/PanAPIOffline.php`, `lib/misc-classes/PanwData.php`, `lib/misc-classes/SupportFile.php`, `lib/misc-classes/panw-data/PanwSupportStore.php`, `utils/develop/config-viewer/lib/ViewerAppContentData.php`, `utils/develop/config-viewer/lib/ViewerAppJobs.php`, `utils/develop/config-viewer/lib/ViewerAppScmTab.php`, `utils/lib/IDMZ_ONBOARDING__.php`, `utils/lib/MAXMIND__.php`, `utils/lib/SUPPORTFILE__.php`, `utils/lib/XlsxTable.php` |
| `zlib` | `lib/misc-classes/ChainGuard.php`, `lib/misc-classes/PdfText.php`, `utils/develop/sase/scm/lib/SCMBestPracticeChecks.php` |

### Python module → files

| Module | Files |
|---|---|
| `lxml` | `utils/common/html/HTMLExcelMerge.py`, `utils/common/html/HTML_introduction.py` |
| `xlsxwriter` | `utils/common/html/HTMLExcelMerge.py` |
| `yaml` | `utils/develop/scm/build-scm-schema.py` |

<!-- to here -->
