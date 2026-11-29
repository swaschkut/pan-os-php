# Version and update

## Which version runs, is there a newer one?

Every user sees it:

- **in the header**, next to the user name: `pan-os-php <version> (<release>)`; a yellow **new version** when the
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
A proxy for the check: `HTTPS_PROXY` (and `NO_PROXY`) in `.env` - the web part gets it.

## Update now (administrators, and users who may)

An administrator - and every user an administrator allows it: Account, Users, column **Update** - sees the state and the
log of the update and has **Update now**. Account, Version, **Update now** does the same as `./panosphp-viewer update` on the computer of the viewer:

1. new runs wait; runs that run are waited for ("waiting for the runs that run"). **Update now - stop the runs** stops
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

## Security

- Only administrators and the users they allow it (Account, Users: Update) may start an update (any other user gets
  "not found"); every user may check now (at most every 5 minutes). The web part only writes the
  request. The job runner - the only part with the docker socket - does the work.
- The helper runs as root with the docker socket, as `./panosphp-viewer` on the computer does (it reads `.env`, mode
  600). It is started only from the image of the viewer, by its name in the settings, and runs only the script of the
  image (`docker/update.sh`) - nothing of the request reaches the command.
- The check of the registry is read only and anonymous; no password of a registry is stored.
