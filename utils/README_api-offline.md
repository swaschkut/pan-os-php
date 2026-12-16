# Live API queries without a network path: `api-plan=` / `api-replay=`

Some live filters and actions of pan-os-php ask the device over the XML API, e.g.

```
pan-os-php type=rule in=api://<panorama> location=any 'filter=(rule is.unused.fast)'
pan-os-php type=rule in=api://<panorama> location=any 'filter=(timestamp-last-hit.fast > -90 days)'
```

When the device is reached only from a jump host where pan-os-php does not run (e.g. a Windows RDP session with SSH /
browser / XML API access to Panorama), the same commands work in three steps. Nothing has to be installed on the jump
host: the script needs Windows PowerShell 5.1 (part of Windows 10 / 11 / Server 2016+) or PowerShell 7.

## 1. Plan (where pan-os-php runs)

You need the configuration as file (e.g. exported from Panorama: `Device > Setup > Operations > Export named
configuration snapshot`, or `show config running` over SSH, or the XML API from the jump host). Run the command on it
with `api-plan=<file.ps1>` instead of `in=api://…`:

```
pan-os-php type=rule in=panorama.xml location=any 'filter=(rule is.unused.fast)' actions=display api-plan=calls.ps1
pan-os-php type=rule in=panorama.xml location=any 'filter=(timestamp-last-hit.fast > -90 days)' actions=display api-plan=calls.ps1
```

pan-os-php sends nothing. Every API request it would send is written into `calls.ps1`; a second command with the same
plan file adds its requests (one script, one bundle for both). What the device would answer first is taken from the
configuration: every managed firewall of Panorama counts as connected, the PAN-OS version is the one of the
configuration. The result of a plan run is a plan only.

- `api-host=<host>`: the host the script calls (default: the management IP of the configuration; the script can change
  it with `-ApiHost`).

## 2. Record (on the jump host)

Copy `calls.ps1` to the jump host and run it:

```
powershell -ExecutionPolicy Bypass -File calls.ps1 [-ApiHost <host>] [-Out bundle.zip] [-UseApiKey]
```

- It asks for the API user and password (Windows dialog) and gets an API key for this run, or with `-UseApiKey` asks for
  an API key. The key and the password stay in memory: neither the script nor the bundle holds them.
- It sends only reading requests (`type=op` with `<show>…`, `type=config` `get` / `show`) - pan-os-php refuses to plan
  anything that changes the device.
- The device certificate is not checked (as pan-os-php does not check it).
- Result: `pan-os-php-api-bundle.zip` - `bundle.json` (host, time, every request with its state) and one file per
  answer (`responses/0001.xml`, …).

If the execution policy of the jump host does not allow scripts at all, open PowerShell, paste the content of the
script and press Enter.

## 3. Replay (where pan-os-php runs)

Copy the zip back and run the same commands with `api-replay=<bundle.zip>` (or the unpacked folder) instead of
`api-plan=`:

```
pan-os-php type=rule in=panorama.xml location=any 'filter=(rule is.unused.fast)' actions=exportToExcel:unused.html api-replay=bundle.zip
pan-os-php type=rule in=panorama.xml location=any 'filter=(timestamp-last-hit.fast > -90 days)' actions=display api-replay=bundle.zip
```

Every API request is answered from the bundle. The real answers count: a firewall that was not connected when the
script ran is reported as not connected, as with a live device. A request the bundle has no answer for (the
configuration changed since the plan, a new firewall, another command) ends the run with that request - make a new
plan.

## Scope

- Every live filter / action that only reads works this way - all of them go through `PanAPIConnector::sendRequest()`:
  `rule is.unused.fast`, `timestamp-last-hit.fast`, `timestamp-first-hit.fast`, `timestamp-rule-creation.fast`,
  `timestamp-rule-modification.fast`, `hit-count.fast`, … Requests that change the device, file uploads, exports
  (`type=export`) and log queries (`type=log` - e.g. `threat-log.occurrence.date.fast`, a job the device answers
  later) are refused.
- PAN-OS firewall and Panorama configurations (`in=<file.xml>`); not SCM / Prisma Access.
- The answers are a snapshot: hit counts and timestamps are those of the time in `bundle.json`.
- A firewall with PAN-OS < 8.1 answers `rule-use` without `highlight` - the plan assumes the version of the
  configuration; with an older firewall the replay reports the missing request.
