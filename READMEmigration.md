# Migration with pan-os-php

**The migration functions need a licence.** They are plug-ins for pan-os-php. pan-os-php itself is open source.

## Functions

| Function | From | To |
|---|---|---|
| Vendor migration | firewall of another vendor | PAN-OS firewall or Panorama |
| Check Point to SCM | Check Point R80 and newer | snippets in Strata Cloud Manager (SCM) |
| Panorama to SCM | PAN-OS firewall or Panorama | SCM |
| SCM tenant sync | SCM tenant A | SCM tenant B, including Prisma Access |

**Vendor migration** converts, depending on the vendor: address and service objects with their groups, security rules,
NAT rules, zones, interfaces and static routes. A report lists errors, warnings and notes.

**SCM tenant sync** compares both tenants and shows every change with its values before and after. You choose what is
sent.

## Vendors

| Vendor | Source |
|---|---|
| Check Point | R80 and newer |
| Cisco | ASA, Firepower Threat Defense (FTD, also managed by FMC), IOS router and switch access lists |
| Fortinet | FortiGate |
| Juniper | SRX (Junos), NetScreen (ScreenOS) |

On request: Check Point before R80, Forcepoint (Stonesoft, Sidewinder), Huawei, pfSense, SonicWall, Sophos (UTM, XG).

## Licence

There is one licence feature per vendor family and one for the migration to SCM and between SCM tenants. A licence is
valid for a limited time.

To ask for a licence, write to pan-os-php@waschkut.net with the source, its software version and the target. Please
send no configuration with the first message.

Installation: [Licences and plug-ins](utils/develop/config-viewer/docs/4-licences-and-plug-ins.md)
