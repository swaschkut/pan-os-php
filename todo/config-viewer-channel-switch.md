# Config viewer: change the channel of an installation (alpha / beta / dev / main)

Status: **steps 1, 2 and 4 built 2026-12-18** (channels as data, data schema number, display for the administrator; the
change on the command line; the change in the browser - moved before the backup, decision 2026-12-18: every channel
has the data schema number 1 today, a change in both directions does not touch the data). Steps 3 and 5 planned.
**Step 3 (backup) must be built before `DATA_SCHEMA` is raised for the first time.**

## Goal

An administrator moves an installation of the config viewer from one channel to another - in the browser (Account,
Version) and on the command line - without editing `.env` by hand and without breaking the data.

A channel is a branch of pan-os-php with its image:

| Channel | Branch | Image tag | Config viewer in the image |
|---|---|---|---|
| alpha | alpha | `alpha` | yes |
| beta | beta | `beta` | yes |
| dev | dev | `develop` | not yet |
| main | main | `latest` | not yet |

## What exists (before this topic)

- Update from the browser: Account, Version, "Update now" (`lib/ViewerAppUpdate.php`). The job runner pulls the image
  and starts a helper container (`docker/update.sh`) that takes the files of the installation from the new image and
  runs `./panosphp-viewer update`. Maintenance mode meanwhile, log in `update/update.log`.
- `install-viewer.sh`: `PANOSPHP_CHANNEL` chooses the branch of the files and the image tag - for a new installation
  only; an existing `.env` is never changed.
- By hand: `docs/0-installation.md`, "Change the channel of an installation" (set `VIEWER_IMAGE`, run the installer of
  the new channel).

## Decisions (2026-12-18)

1. **Going back to an older channel** (e.g. alpha -> beta: older code on data a newer viewer wrote): **(a) a data schema
   number** - a channel whose viewer has a smaller number than the data is refused - **and (b) a backup** of the data
   before every change of the channel, as the way back.
2. **Only an administrator** changes the channel (not a user who may update).
3. **dev and main are listed** as "not available yet" until their image holds the viewer.

## Design

### Channels as data

`utils/develop/config-viewer/channels.json`: name, branch, image tag, `viewer` (the image holds the config viewer),
note. `ViewerApp::channels()` reads it. Making dev / main selectable later is a change of this file only.

The channel of an installation is the channel whose tag its image has (`VIEWER_IMAGE`). An image of its own (another
repository tag, a digest) is no channel: shown as such, a change to a channel is still possible.

### Data schema number (a)

- `ViewerApp::DATA_SCHEMA`: the number of the data layout (database, files of the data directory). It goes up by one
  with a change an older viewer can not read (a new column that is only added does not need it - the older viewer
  ignores it; a changed meaning, a removed / renamed table or file does).
- The database keeps the highest number that opened it (SQLite `user_version`). A viewer with a smaller number does not
  open the data (clear message), and changes nothing in them.
- Before a change of the channel the number of the target image is read: `docker run --rm <image> php
  …/bin/channel.php schema`. Smaller than the number of the data: refused before anything is changed. An image without
  `bin/channel.php` (built before step 1) has no number: treated as 0 - a change to it is refused as soon as the data
  have a number above 0, unless the backup of (b) is restored with it.
- Rule for developers: whoever changes the data layout in a way an older viewer can not read raises `DATA_SCHEMA` in
  the same change (CHANGELOG entry names it).

### Backup before the change (b)

- Before `.env` is changed: a copy of the data volume (`panosphp-viewer-data`) as one archive, named with date, the
  channel and the data schema number it was made with. Where: next to the installation (`backup/`), size checked
  before (free space), the last N kept (setting).
- Going back to a channel with a smaller schema number is offered **with** the restore of the newest backup made with a
  number that fits - the changes since then are lost, said clearly before.
- The backup holds secrets (keys of users, encrypted): same permissions as the volume, never in a support file.

### The change itself

One implementation for browser and command line (`./panosphp-viewer channel <name>`; the browser asks the job runner,
as the update does):

1. checks: administrator; channel known and `viewer` true; not offline / air-gap without a bundle; the job runner alive
2. pull the image of the new channel (the old one keeps running)
3. read its data schema number - smaller than the data: stop (or: restore offered, see (b))
4. maintenance mode on, wait for the runs
5. backup of the data
6. write `VIEWER_IMAGE` in `.env`
7. the normal update: files of the installation from the new image, restart
8. check: the viewer answers and names the new channel - else `.env` back, restart with the old image, report
9. maintenance mode off, audit log (who, from, to, when), message to the administrators at the next login

On the command line whoever can run commands on the computer changes the channel (he can edit `.env` as well) - as
with `update`. "Only an administrator" is the rule of the browser (step 4); the change on the command line is written
into the audit log and shown to the administrators after their next login.

### Further points

- **Offline / air-gap:** no registry. The choice is greyed out with the reason; a bundle of the other channel is
  installed on the command line.
- **Plug-ins / licence:** a plug-in package is built for a version. After the change the version page lists the
  plug-ins that do not fit the new channel.
- **Several images of runs** (`VIEWER_RUN_IMAGES`): they are not changed by a change of the channel; the page says so.

## Steps

| Step | What | Status |
|---|---|---|
| 1 | `channels.json`, `ViewerApp::channels()` / `channelInfo()`; `DATA_SCHEMA` with the check when the data are opened; `bin/channel.php` (show, json, schema), `./panosphp-viewer channel`; Account, Version: section "Channel" for the administrator (display); `GET update` with `channel` for the administrator; test `tests/test_config_viewer_channel.php` | built 2026-12-18 |
| 2 | `./panosphp-viewer channel <name> [--now]`: refused before any change (unknown / not available / the same channel, offline mode, air gap, the image can not be pulled, its data schema number smaller than the one of the data - an image without the number counts as 0); maintenance mode, `VIEWER_IMAGE` in `.env` (repository of the installation + tag of the channel), files of the installation from the new image (`VIEWER_UPDATE_FILES=no`: kept), `update`; the viewer does not answer on the new channel: `.env` and the files back, the image before started; audit log (`cli/channel`: changed / refused / failed). `ViewerApp::channelTarget()`, `bin/channel.php target / done`. Without the backup: only to a channel with the same or a higher number. Not covered: the new viewer raised the number of the data and then failed - the image before does not open them (the message says so; step 3) | built 2026-12-18 (tested with a stand-in docker, not on a real installation yet) |
| 3 | backup of the data before the change, restore; going back to a smaller number with the restore | planned |
| 4 | the change in the browser (administrator, not with an API token): `POST update/channel {"channel"}` -> `ViewerApp::channelRequest()` (refused at once: no administrator, unknown / not available / the same channel, offline mode, no update from the browser possible) -> request to the job runner as an update -> the helper container (image that runs, `VIEWER_UPDATE_CHANNEL`) -> `docker/update.sh` runs `./panosphp-viewer channel <name> --now` (one implementation). Exit code 0: done; 3: refused before any change (the maintenance mode of the request ends); else failed. State with `channel`, log, audit log `update/channel` with the administrator. Account, Version: "Change to <name>" per channel that can be chosen. Not built: "stop the runs" for the change (it waits for them), the message to the other administrators at their next login | built 2026-12-18 (tested with a stand-in docker, not on a real installation yet) |
| 5 | offline / air-gap, plug-ins that do not fit, `docs/` (help pages), dev / main when their image holds the viewer | planned |

## Open

- Where the backup is written when the folder of the installation has too little space (setting for another folder?).
- How many backups are kept by default.
- Whether a change of the channel is allowed while another administrator is logged in and works (today the update only
  waits for runs).
