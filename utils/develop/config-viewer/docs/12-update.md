# Version and update

## Which version runs, is there a newer one?

Every user sees it:

- **in the bar on the left**, below the menu: `pan-os-php <version> (<release>)`; a yellow **new version** when the
  registry has a newer image (a click opens Account, Version)
- **Account, Version**: version and release, the image (name and id), when it was built, and the result of the last
  check (with its time)

The check asks the registry of the image (Docker Hub for `swaschkut/pan-os-php:<tag>`) for the digest of the tag. The
viewer only reads (anonymous, like `docker pull`), and nothing is downloaded. The digest is compared with the one the
image on this computer was pulled with. The result is one of:

| Shown | Meaning |
|---|---|
| current | the registry has the image that runs |
| a new version is available (built …) | the registry has another, newer image of this name |
| another image of this name, built before this one | e.g. a tag was moved back |
| not known | no answer (no internet, proxy), or the image was built on this computer (`docker build`) - there is nothing to compare with; the reason is shown |

The check runs **every 6 hours** (at the first page of a user after that time; also after a failed check, so an
air-gapped installation does not wait at every page), and when a user clicks **Check now** (every user; a user who is
no administrator: at most every 5 minutes - a click within that time shows the last result).

`VIEWER_UPDATE_CHECK=no` in `.env` (then `./panosphp-viewer restart`): no automatic check, only Check now.
Without internet: the offline mode (below) - no check at all, no waiting for time-outs.
A proxy for the check: `HTTPS_PROXY` (and `NO_PROXY`) in `.env` - the web part gets it.

## Update now (administrators, and users who may)

An administrator - and every user an administrator allows it: Account, Users, column **Update** - sees the state and the
log of the update and has **Update now**. Account, Version, **Update now** does the same as `./panosphp-viewer update` on the computer of the viewer:

1. maintenance mode on (below): new runs wait; runs that run are waited for ("waiting for the runs that run"). **Update now - stop the runs** stops
   them instead (they have to be started again)
2. the job runner downloads the image of the viewer (`docker pull`)
3. it starts a short helper container from the new image (`panosphp-viewer-update`) with the docker socket in the
   folder of the installation. The helper:
   - takes the files of the installation from the new image: `panosphp-viewer`, `docker-compose.yml`,
     `docker-compose.https.yml`, `docker/Caddyfile` (as `install-viewer.sh` does). Settings (`.env`), plug-ins
     (`plugins/`) and all data stay. `VIEWER_UPDATE_FILES=no` in `.env` keeps your own files
   - runs `./panosphp-viewer update`: the further images (proxy, `VIEWER_RUN_IMAGES`), restart, the old image is removed
     (`VIEWER_KEEP_OLD_IMAGES=yes` keeps it)
4. the viewer restarts - about a minute. The page shows "the viewer restarts …", afterwards **log in again** (the
   sessions end with the restart)

The card shows the state (requested, waiting, downloading, updated / failed) and the **log of the update**. The audit
log has who requested it (`POST /update`) and how it ended (`UPDATE update`, with the result).

## Maintenance mode

Before an update - or any work on the computer of the viewer - an administrator (or a user who may update) turns on
**Maintenance mode** in Account, Version (with a reason, optional):

- the job runner starts **no run from the queue** any more. Runs can still be started (also by scripts and plans): they
  wait in the queue
- the card shows the runs that **still run** (run, type, user, project, since) and then **All runs are finished - the
  update can start**. It is refreshed every few seconds
- every user sees **maintenance** next to the version (runs wait); not who turned it on, not the runs of others
- **a successful update ends it** - the job runner that starts again after the update takes the queue. An update that
  failed leaves it on (the card says so): the runs wait until the administrator turns it off. A restart without update
  keeps it as well
- **Maintenance mode off - the queue goes on**: the job runner takes the runs again within a second, no restart
- **Update now** turns it on as well (if it is not on yet) and ends it the same way. While an update runs it can not be
  turned off

On the computer of the viewer:

```
./panosphp-viewer maintenance on [reason]     no new runs from the queue
./panosphp-viewer maintenance status          on / off, the runs that still run, the runs that wait
./panosphp-viewer maintenance wait [seconds]  waits until no run runs any more (exit code 3: still running after <seconds>)
./panosphp-viewer maintenance off             the queue goes on
./panosphp-viewer update [--now]              turns it on, waits for the runs that run (--now: does not wait), updates,
                                              turns it off when the update worked
```

Ctrl-C while `update` waits stops the update; the maintenance mode stays on. The audit log has every change
(`POST /update/maintenance` with the reason, `UPDATE maintenance` of the job runner, `CLI maintenance` of the command line -
shown to the administrators after their next login).

Only the runs of the queue wait: pages, objects, changes in the browser and live queries go on during maintenance.

**When Update now is not offered**, the card says why:

- the viewer was started with `docker compose` by hand, not with `./panosphp-viewer`: the job runner does not know the
  folder of the installation (`VIEWER_HOST_DIR`, set by `./panosphp-viewer`). Use `./panosphp-viewer start` / `restart`
- the job runner has not reported for 15 minutes: `./panosphp-viewer status`, `./panosphp-viewer logs jobs`
- no Docker (runs without containers, Podman)

**The first update to this version** needs the command line once (`./panosphp-viewer update`, or `install-viewer.sh`
again): the viewer before it has no Update now, and its image has no Compose plugin for the helper.

**Without internet** (air gap): the check shows "not known" and an update fails at the download. Update with a new
bundle on the command line (`./install.sh` of the bundle, or `images.tar.gz` next to the script and
`./panosphp-viewer update`).

**Failed?** The log of the card names the step. The viewer keeps running with the old image when the download fails.
On the computer: `./panosphp-viewer update` shows everything in the terminal; `docker logs panosphp-viewer-update`
works only while the helper runs (it removes itself).

## Channel (administrators)

A channel is a branch of pan-os-php with its image (alpha, beta; dev and main are listed, their image does not hold
the config viewer yet). Account, Version, "Channel" shows the channel of this installation and the other ones;
**"Change to …"** moves the installation to another channel:

1. The job runner waits for the runs that run (maintenance mode, as with an update) and starts the helper container.
2. The helper runs `./panosphp-viewer channel <name>` in the folder of the installation - the same command as on the
   computer of the viewer: it downloads the image of the channel and asks it whether it can read the data of this
   installation (the data schema number). **If not, nothing is changed** - the state says "refused", the reason is in
   the log, the maintenance mode ends.
3. Else: `VIEWER_IMAGE` in `.env` gets the tag of the channel, the files of the installation come from the new image,
   the viewer restarts (you log in again). If it does not answer on the new channel, `.env` and the files are put back
   and the channel before is started again (state "failed", see the log).

Only an administrator, only in the browser (not with an API token); a user who may update may not change the channel.
Not in the offline mode and not for an air-gap installation. The audit log names who changed (or tried to change) to
which channel (`update/channel`). More, and the change by hand: help page "Installation", "Change the channel of an
installation".

Going back to an older channel works as long as the data schema number of its viewer is not smaller than the one of
the data. A backup of the data before the change (the way back after that) is not built yet - make one yourself before
you change to a channel whose viewer has a higher number (the page shows the numbers).

## Offline mode (no internet)

Without internet (only the internal network, e.g. to reach one firewall) the viewer would wait for time-outs where it
talks to the internet. An administrator turns the **offline mode** on with the button **online** at the top (next to
the version; it shows **offline** then, for every user). Nothing goes to the internet any more:

| | in offline mode |
|---|---|
| version check against the registry (automatic and Check now), Update now | not done - an update with an air-gap bundle on the command line |
| PANW data: update, Update all | refused |
| Threat Vault (API and website), the Palo Alto Networks sign-in, later the support portal (`*.paloaltonetworks.com`, `*.prismaaccess.com`) | refused |
| SCM tenants (TSG): import, SCM tab, PSK list, egress IPs | refused |
| MaxMind download (`download.maxmind.com`) | refused - the upload of the zip works |
| firewalls / Panoramas, LDAP servers, own hosts of users (IP address or name) | **as before** (Network for runs, allow / deny lists) |

The internet hosts are refused without a DNS query (that waits as well without internet). Runs in the queue are checked
again when they start. Click **offline** again: the internet is used again.

`VIEWER_OFFLINE=yes` in `.env` (then `./panosphp-viewer restart`): always offline - the button can not turn it off
(e.g. an air-gapped installation). The audit log names who turned it on / off (`/offline`).

## Security

- Only administrators and the users they allow it (Account, Users: Update) may start an update (any other user gets
  "not found"); every user may check now (at most every 5 minutes). The web part only writes the
  request. The job runner - the only part with the docker socket - does the work.
- The helper runs as root with the docker socket, as `./panosphp-viewer` on the computer does (it reads `.env`, mode
  600). It is started only from the image of the viewer, by its name in the settings, and runs only the script of the
  image (`docker/update.sh`) - nothing of the request reaches the command. The one exception: the change of the
  channel gives the helper the name of the channel - only a name of `channels.json` of the image (lower-case letters,
  digits, `-`), checked by the web part and again by the job runner; the image of the channel is derived from it, never
  taken from the request.
- The check of the registry is read only and anonymous; no password of a registry is stored.
