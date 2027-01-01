# SCM import – open points after the runs of 2026-12-22

**Status:** certificates and certificate profiles built (2026-12-22), the rest documented
**Code reference:** `beta` `f1cdb634`
**Files:** `utils/develop/sase/scm/lib/SCMPrismaAccessExport.php` (export), `lib/misc-classes/PanSCMExportConnector.php`,
`lib/misc-classes/PanSCMAPIConnector.php` (export → XML)

Four points left from the SCM config import of the config viewer (`type=scm-export`, then `type=scm-export-xml`).
"Seen" is what the run logs show; "assumed" has to be checked first.

| # | Point | What is missing for the user | Next step | Order |
|---|---|---|---|---|
| 1 | internal UI API: 0 entries, an error per folder | AV decoder, inline ML, inline cloud analysis, advanced DNS | **built**, open: check with a tenant | 1 |
| 2 | `certificates`, `certificate-profiles` | - | **built**, open: check with a tenant | 2 |
| 3 | `sdwan-rules` not converted | SD-WAN rules in the XML / viewer | **done**: places of snippets, no rules | 3 |
| 4 | subinterfaces of a firewall: `ethernet-interface param missing` | layer 2 / layer 3 subinterfaces of NGFW devices | check the parameter with a probe, then build | 4 |
| 5 | network view: interfaces, routers, BGP, authentication profiles | - | **built**, open: check with a tenant | - |
| 6 | `securityprofiletype=spyware` lists the DNS security profiles as well | config viewer: two kinds of profiles in one list | left as it is (2026-12-22), proposal below | later |

## 1. Internal UI API: 0 entries

**Seen**

- `[config internal] <type> ... 0 entries from 0 folder(s), 9 error(s)` for all four profile types, on two tenants.
- Both runs used the default host: "the Subscription Service names none for this tenant".
- A third tenant, same host, other areas: `API_I00002 ... getaddrinfo ENOTFOUND paas-cfgserv-…`: the host answers,
  but does not find the configuration service of the tenant.

**Consequence:** the sections only this API returns are missing. They are marked as not read
(`scm-not-read`), not shown as "disabled"; best practice checks of them are N/A.

**Reason (checked in the browser 2026-12-22, one tenant):** the pages of SCM ask `paas-5.prod.eu`, the export asked the
default host `paas-3.prod.eu`. The API works, the host was the wrong one.

**Second tenant (run of 2026-12-22, `f1cdb634`, before the host search):** the same answer for all four types,
`HTTP 500 API_I00002 ... ENOTFOUND paas-cfgserv-…`, also from the default host. The token was accepted, no permission error.
Its right host is not known yet.

**To do**

- [x] The line of a type ends with the text of the first error (`f1cdb634`).
- [x] The log says "refused" (with the HTTP code) or "names none" for the Subscription Service.
- [x] No host from it: ask the known hosts (`UI_API_HOST_RANGES`, a fixed list: the token is sent there) for the
      anti-spyware profiles of folder All, take the one that answers with entries.
- [x] `ENOTFOUND paas-cfgserv`: stop after the first folder.
- [x] No host works: the log names the field to set.
- [ ] New import of the three tenants: host `found`, entries in the four lines.
- [ ] Why does the Subscription Service give no host for them: role of the service account, or no `paas_api_url`?
- [ ] Hosts of other regions are not known: add them to the list when seen.

**Done when** the four lines show entries on one of these tenants, or the log names the reason and what to do.

## 2. Certificates

**Seen:** `certificates: 0 / 232` and `0 / 45`, `certificate-profiles: 0 / 1` - exported, not converted.

**There already:** `Certificate` / `CertificateStore` and `CertificateProfile` / `CertificateProfileStore`, the stores in
folder, snippet, cloud and device; the expiry and chain checks work on them.

**To do**

- [x] Look at the fields of the API answer (synthetic copy for the test) and map them to the PAN-OS entry.
- [x] Read the types in `PanSCMAPIConnector`: certificates before certificate profiles, before what names them.
- [ ] Form of `public_key` in a real answer (PEM or base64 - both are read).
- [ ] How many of the 232 are of the tenant, how many predefined? Predefined ones as the other predefined objects.
- [ ] `trusted-certificate-authorities`: decide whether they are needed (thousands of rows, almost all predefined).
- [x] The API returns no private key: the entry must not look as if it had one (upload, migration, report).
- [x] Test: `tests/test_scm_certificates.php`; `type=certificate` lists them with the expiry date.

**Done when** `certificates` and `certificate-profiles` are gone from the list "not converted" and `type=certificate`
works on the XML of an import.

## 3. SD-WAN rules

**Seen:** `sdwan-rules: 0 / 16` on both tenants - the same number.

**Assumed:** the same number on two different tenants points to default rules of SCM, not to rules someone made. Then
converting them brings nothing for a report.

**There already:** class `SDWanRule`; folder, snippet and cloud load a rule base `sdwan` from the XML.

**Checked:** no rules. The list holds the places of the attached snippets (`snippet_ref`) and an element with their number
(`count`). Counted as places now, as in the other rule lists. Real SD-WAN rules are still not converted.

**To do, when real rules are seen**

- [x] Look at the 16 objects in `config/*/*/91_sdwan-rules-pre.json` / `-post.json`: owner (folder / snippet), name,
      place of a snippet or a real rule.
- [ ] Only defaults: count them as predefined in the list, do not convert.
- [ ] Real rules: convert as the decryption rules (`SCM_API_xml_import`), with pre / post and the four SD-WAN profile
      types they name.

PBF, QoS, application override and authentication rules did not occur in these tenants: not before SD-WAN.

## 4. Subinterfaces of a firewall

**Seen:** `layer2-subinterfaces` and `layer3-subinterfaces`, only for the two device folders:
`CH_0001: ethernet-interface param missing`. Folders and snippets answer without it.

**Assumed:** for a device the API wants the parent interface in the query (`ethernet-interface=ethernet1/1`), one query
per parent. The overview of the Network Services API on pan.dev does not mention such a parameter; the pages of the
two list operations are not checked yet.

**To do**

- [ ] Probe (read only), one firewall: the query with `ethernet-interface=<name of an exported ethernet interface>`;
      also `ethernet_interface=`. Which one answers, and is an aggregate interface (`ae1`) accepted?
- [ ] Export: for a device ask per parent interface - after `ethernet-interfaces` and `aggregate-interfaces`, which are
      read before; only layer 2 / layer 3 parents. No parent: no query.
- [ ] One answer per parent: join them by id, one file per type as today.
- [ ] Conversion: the subinterfaces are entries below their parent (`layer3/units/entry`), so together with
      `ethernet-interfaces` (not converted yet, see 5).

**Done when** the export of a tenant with NGFW devices has no `CH_0001` line and lists the subinterfaces.

## 5. Interfaces, routers, routing profiles, authentication profiles

**Built.** The fields of the API follow the PAN-OS XML (compared field by field with the public API description of
pan.dev and the PAN-OS definitions of `pan-os-codegen`), so the entries are written as they come, at the place of PAN-OS:

| SCM type | place |
|---|---|
| `interface-management-profiles` | `network/profiles/interface-management-profile` |
| `ethernet-interfaces`, `aggregate-interfaces` | `network/interface/ethernet`, `…/aggregate-ethernet` |
| `layer2-subinterfaces`, `layer3-subinterfaces` | `…/entry[parent]/layer2 or layer3/units` |
| `loopback-interfaces`, `vlan-interfaces` | `network/interface/loopback/units`, `…/vlan/units` |
| `logical-routers`, `virtual-routers` | `network/logical-router`, `network/virtual-router` |
| BGP, OSPF authentication, route maps, lists | `network/routing-profile/…` |
| `authentication-profiles` | `authentication-profile` of the folder / snippet / device |

- The physical port of an interface that is a variable (`$wan`) stays as `default-value`, a tag PAN-OS does not have.
- `type=routing` reads the VRF `default` of a logical router only (as for a firewall).
- No store for routing profiles and authentication profiles: in the XML, not in a list of the config viewer.

**To do**

- [ ] Check with an import of a tenant that has routers.
- [ ] Not converted: `authentication-sequences`, server profiles (LDAP, RADIUS, TACACS+, Kerberos, SAML), `dhcp-interfaces`,
      `dns-proxies`, `qos-profiles`, `lldp-profiles`.
- [x] Five device settings were asked with a name the API does not have: management interface, service routes, session
      timeouts, update schedules, login banner. The names of the API are in `PanSCMAPIConnector::TYPE_API_NAMES`; the
      types, the files of the export and the sections of the config viewer keep their names. Open: check with a tenant.

## Device settings and route lists: HTTP 500 was ours

**Status:** done, 2027-01-02. The NGFW device settings (`/config/device/v1/*`), `route-access-lists` and
`route-prefix-lists` answer HTTP 500 as soon as the request has `limit` or `offset`, and HTTP 200 without them (tested on a
tenant, all 14 types, folder and firewall). Until now they were never read and this page called it a fault of the API.
`PanSCMAPIConnector::isListWithoutPages()`.

- [ ] Check with an export that has data: inherited settings only at the folder, `type=scm-export-xml`, tenant sync.

## 6. `securityprofiletype=spyware` on SCM: anti-spyware and DNS security

**Status:** documented, stays as it is (decision 2026-12-22)

**Seen:** the config viewer, SCM configuration, security profiles, type `spyware`: the list holds the anti-spyware and the
DNS security profiles.

**Not a fault of the model:** a DNS security profile of SCM has its own class (`DNSSecurityProfile`), its own store and its
own type (`dns-security`). `securityprofiletype=dns-security` lists only them.

**Reason:** `SECURITYPROFILEUTIL::location_filter_object()` adds them on purpose. On Panorama / firewall the DNS part is
inside the anti-spyware profile; the playbooks (`visibility.json`, `best-practice_SP.json`, `best-practice-set.json`, ...)
use `securityprofiletype=spyware` for both. Without the addition they would skip the DNS part of SCM without a message.
The same for `virus` and `wildfire-analysis`: both select `virus-and-wildfire-analysis` on SCM.

**Proposal, when it is changed**

- Config viewer (list, export, actions of the list): `spyware` = anti-spyware only; its SCM list of types has
  `dns-security` as an entry of its own.
- Playbooks and command line: as today.
- Not proposed: exact everywhere and `spyware,dns-security` in the playbooks - playbooks of others would lose the DNS
  checks on SCM without a message.
