# SCM: the configuration schema of its pages (which PAN-OS syntax a release of Strata Cloud Manager supports)

**Status:** the schema is in the repository (2026-12-19); which PAN-OS version it is: open.

**Code reference:** `beta` - `lib/resources/scm/scm-ui-config-schema.json.gz`, `utils/develop/scm/build-scm-ui-schema.py`,
`utils/develop/scm/README.md` ("What Strata Cloud Manager can configure").

## Why

To compare a firewall managed by Panorama with a firewall managed by Strata Cloud Manager, pan-os-php has to know which
PAN-OS syntax / features the release of Strata Cloud Manager can configure - a firewall may run a newer PAN-OS than the
release can configure. The vendor publishes no table "release of Strata Cloud Manager → PAN-OS version" (only the
minimum, PAN-OS 10.2.3), the Panorama schema files are no longer available, and the public configuration API
(`lib/resources/scm/scm-ngfw-config-schema.json`, OpenAPI) is behind the pages.

## What is known

* The pages load their complete configuration schema as a static public file (no cookie, no token,
  `cache-control: public`): `predefined.<hash>.chunk.js` of `management-app-site3` on
  `mfe.cdn.apps.paloaltonetworks.com` - seen in the requests of the overview page 2026-12-19.
* The file holds **two** schemas: the one in use and the next one (`isNextSchemaEnabled`). Release 2026.R4.3:
  275292 / 276019 nodes; the next one has 494 paths the current one lacks and lacks 155 (devices, variables,
  admin roles, predefined of a snippet).
* `build-scm-ui-schema.py diff` lists what differs (in use / next, or two releases). 2026.R4.3: the next schema is
  not another PAN-OS major version - cellular / 5G parts more, some interface fields less; the security profiles are
  the same in both.
* The schema names no PAN-OS version.
* The release of Strata Cloud Manager and the Prisma Access version / PAN-OS of the dataplane: `type=scm-export
  area=tenant` (`02_scm-version`, `03_prisma-access-version`).

## Open

1. **Which PAN-OS version the schema is**: run the version checks of pan-os-php (per feature: from which PAN-OS
   version) against `schema` and `schema_next` - the highest version whose features are all in the schema.
2. Set `version=` of `utils/develop/buckbeak_baseconfig.xml` (today 11.1.0) from the result; for a Prisma Access
   tenant the PAN-OS of its dataplane is the limit.
3. Update with a release: the address of the file changes (`<build>`, `<hash>`); no API known that names it - read
   from the developer tools. An update from the config viewer (as the DLP reference) once the address can be found.
4. The compare Panorama managed firewall / SCM managed firewall on top of it. No access to a firewall managed by
   Strata Cloud Manager yet: what Strata Cloud Manager really writes to a PAN-OS 12.x firewall is not measured.
