# Security profiles: what is off, and what is only partly on

A configuration can hold thousands of security rules that point to many security profiles and profile groups. pan-os-php
reads the whole configuration and shows, per profile, which settings are on, and how many rules use it.

It works on the configuration file of a PAN-OS firewall or a Panorama, and on Strata Cloud Manager. The reports only read;
nothing is changed.

## Report on the command line

```
pan-os-php type=securityprofile in=config.xml location=any actions=exportsptohtml:sp.html
```

`location=any` reads every device group or virtual system. Without it, a Panorama report has only the profiles of `shared`.

Open `sp.html` in a browser. It shows:

| Part | What you see |
|---|---|
| Security rules | how many rules there are: allow, deny, enabled, disabled |
| Visibility, best practice, adoption | the share of the enabled allow rules that reach each level, per feature |
| One table per profile type | every profile, the number of rules that use it, and the settings that are missing |
| Row `blank` | the enabled allow rules without a profile of this type |

Profile types: antivirus, anti-spyware, vulnerability, URL filtering, file blocking and WildFire. For Strata Cloud Manager:
antivirus and WildFire in one table, and DNS security.

- **Visibility**: the feature is on and writes a log, so you see what happens.
- **Best practice**: the feature is set as recommended and blocks where it should.

## Rules without a security profile

```
pan-os-php type=rule in=config.xml location=any 'filter=(action is.allow) and (rule is.enabled) and !(secprof is.set)' actions=exportToExcel:rules.html
```

## Config viewer

The config viewer shows configurations in the browser. With the licence for CDSS (Cloud-Delivered Security Services) it
adds:

- a graphical report with a detailed analysis
- a change plan with the commands that take the configuration to visibility. Everything it adds only alerts. Profiles that
  would start to block are marked.

To ask for a licence, write to pan-os-php@waschkut.net. Please send no configuration with the first message.

## Installation

- Command line: [README docker](READMEdocker.md)
- Config viewer: [Installation](utils/develop/config-viewer/docs/0-installation.md), then
  [Licences and plug-ins](utils/develop/config-viewer/docs/4-licences-and-plug-ins.md)
