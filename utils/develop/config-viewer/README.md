# config-viewer

Web UI on top of pan-os-php: upload a PAN-OS / Panorama XML configuration, look at its objects in the browser,
change them with pan-os-php actions and save the result as a new version – with users, projects and project members.

Open points of the viewer, all in one list: [TODO.md](TODO.md). Background: [todo/ui-config-in-browser.md](../../../todo/ui-config-in-browser.md).

## How it works

| Part | File | Function |
|---|---|---|
| browser | `index.html`, `app.js` (helpers, viewer / editor, start), `js/*.js` (the other pages: declarations only, loaded before `app.js`), `js/theme.js` (light / dark, in the head), `js/dialog.js` (the questions: `await ask(…)` instead of `confirm`), `style.css` (every colour is a variable with a light and a dark value) | bar on the left with the areas, the menu of an opened version and the sections of a long project / plug-in page (`js/page-outline.js`: the headings of the page); login, projects, members, versions, object table, change box. Every loaded list is kept in the browser (cache per query); sort, paging and the quick filter run there |
| API | `api.php` → `lib/ViewerApp.php` (parts of the class in `lib/ViewerApp<Part>.php`, traits) | JSON API; users / projects / members / versions in SQLite; every request is checked against the project permission |
| service | `bin/service.php` | the one long running process; starts a worker when a version is opened |
| worker | `bin/worker.php` | one per opened version: loads the configuration **once** and keeps it in memory (`UTIL::$sharedConfig`); reads and changes run on that memory |
| jobs | `bin/jobs.php` | second long running process: executes the queued runs (`stats`, `playbook`), result files in the folder of the run; optional one container per run |
| users | `bin/user.php` | create users on the command line |

**Load once:** the first request for a version loads it (seconds to minutes for a large Panorama configuration), every
further read or change works on the loaded configuration (milliseconds for the test file).

**Change and save:** an action changes the configuration in memory only. **Save** writes the memory into a **new
version** file – an existing version is never overwritten. The version list shows the parent version, who saved and
which actions were run. **Discard** drops the unsaved changes.

**Auto save:** two things –
* the worker writes unsaved changes to a recovery file every `PANOSPHP_VIEWER_AUTOSAVE_MIN` minutes (default 5) and
  when it stops; the next request turns it into a version `autosave (recovered …)`
* in the browser "Auto save as version" (off / 5 / 10 min) saves a new version by itself while there are unsaved
  changes

All members of a project work on the same loaded configuration of a version (one worker per version).

## Security

* **Login required** for everything except `login`. Passwords: `password_hash()`; at least 10 characters; failed
  logins within 15 minutes block: 5 of a user name from one address (that address - the user still logs in from another
  one), 20 of a user name from any address, 30 from one address with any names; same answer for an unknown user and a
  wrong password.
* **The web part serves only the page** (`router.php`: `index.html`, `app.js`, `style.css`, `js/*.js`), the API
  (`api.php`) and the editors (`editor.php`) - nothing else of the folder (library, command line scripts, plug-ins,
  start script, compose files). The page has `X-Frame-Options: DENY`, `nosniff`, `no-referrer`; the API never shows a
  PHP warning (`display_errors` off).
* **Session:** cookie `HttpOnly`, `SameSite=Strict`, `Secure` with HTTPS, new session id at login, idle timeout
  (default 120 min). **HTTPS is required**; plain HTTP only for a client on the same machine (loopback address) or
  with `PANOSPHP_VIEWER_ALLOW_HTTP=1` (lab).
* **CSRF:** every request that is not `GET` needs the header `X-CSRF-Token` of the session.
* **Separation:** a project is visible to its owner and its members only. Without access every route of the project
  answers `404` like a project that does not exist. Project and version ids are random (128 bit).
* **Permissions per project:** `read` (view, download), `write` (upload, change, save, discard, delete versions),
  `owner` (members, delete project). Only the owner adds members, by exact user name.
* **Grants per member** (owner sets them): besides `read` / `write` a member can be limited to some **types**
  (`types`: list of offered types) and to some **locations** (`scope`: device groups, vsys, `shared`, SCM folders /
  snippets). Enforced on the server for every read and change: a limited member must name exactly one location of its
  scope (no `any`, no list), can not use another type, can not download / upload / delete whole versions and can not
  run actions that move or copy objects to another location. Not covered yet: type `zone` with a scope (templates) –
  refused; objects of `shared` / parent device groups referenced from the scope are not shown.
* **API tokens** (scripts, e.g. CDSS): `Authorization: Bearer pvt_…` instead of cookie + CSRF token. A token belongs
  to one user and **one project**, has a role (`read` / `write`, never more than the user) and an expiry (1–365 days);
  only the SHA-256 of the secret is stored, the value is shown once. A token follows the grants of its user, can not
  manage members, tokens, projects or users (also not for an admin) and stops working when the user leaves the project.
* **Audit log:** one line for every login (also a failed one), every request that is not a plain read (changes, save,
  uploads, members, tokens, runs, deletes – also refused ones, with their HTTP status) and every download: time, user,
  token id, client address, project, method, route, status and the request fields that describe it (`actions`,
  `filter`, `user`, `role`, …) – never passwords, token secrets or file content. The owner reads the log of a
  project (`projects/<pid>/audit`), an admin everything (`audit`); not with an API token. Lines are kept
  `PANOSPHP_VIEWER_AUDIT_DAYS` days (default 365).
* **Users:** created by an admin (UI) or with `bin/user.php`; there is no self registration and no default user.
* **Files:** stored under random names in the data directory, which must be **outside the web root** (the API refuses
  to work otherwise). The uploaded file name is only a label. An upload must be XML with the root element `<config>`.
* **pan-os-php calls:** no shell, no file name or path from a request. Whitelist of types (`address`, `service`,
  `tag`, `rule`, `zone`, `schedule`, `securityprofile`, `securityprofilegroup`); `in=` is always the file of the
  version; no `out=`, no `in=api://`. Filters that read a file (`is.in.file` …) and actions that read / write files or
  reach other systems (`export…`, `upload-…`, `…-fastapi`, `…from-file`, …) are rejected.
* **Processes:** the web server process starts no process. The service only accepts paths inside the data directory.
  A failing action is tried in a forked copy first, so it can not stop or half-change the loaded configuration.
* **Browser:** no external scripts, Content-Security-Policy `default-src 'self'`, all text is inserted as text.
* Errors do not contain server paths.

Known limits of the viewer: no OS level isolation between projects (all workers run as the web server user); the
action deny list is a pattern list, not a reviewed allow list per action; an owner can find out whether a user name
exists (adding a member); sessions are PHP file sessions.

## Start it: ./panosphp-viewer

**Installing Docker on macOS / Windows (Docker Desktop or without it):** [docs/0-installation.md](docs/0-installation.md).

**For customers - one command** (computer with internet and Docker; nothing else to download):

```bash
curl -fsSL https://raw.githubusercontent.com/swaschkut/pan-os-php/alpha/utils/develop/config-viewer/install-viewer.sh | bash
```

`install-viewer.sh` names the system (Linux distribution, WSL, macOS, Windows) and checks Docker part by part (the `docker` command, the engine, the permission of the user, `docker compose`); what is missing it names and offers step by step - each step only after a typed `yes` (anything else: the viewer is not installed, nothing more is changed; without a terminal: not installed; `PANOSPHP_INSTALL_DOCKER=yes`: the yes in advance, `no`: never) - without Docker Desktop: Linux / WSL the Engine, CLI and Compose plugin from the repository of Docker (Debian / Ubuntu family, Fedora, RHEL / CentOS / Rocky / Alma; `PANOSPHP_DOCKER_REPO` for a mirror), started with the system, the user in the group `docker` (until the next login the script uses `sg docker`); macOS the Docker CLI, Compose and Colima with Homebrew (`VIEWER_COLIMA_CPUS` / `VIEWER_COLIMA_MEMORY`); Windows outside of WSL: how to get WSL 2. Help page [docs/0-installation.md](docs/0-installation.md). Then it makes the folder `panosphp-viewer`, downloads the start script and the compose files into it and runs `./panosphp-viewer start` (the questions come up in the terminal also through the pipe). Run the same command again to update: files and images are renewed, settings (`.env`), plug-ins and data stay. `PANOSPHP_CHANNEL=beta|dev|main` takes the files of that branch and the matching image (`beta`, `develop`, `latest`); a folder name as argument: `… | bash -s -- /opt/panosphp-viewer`. Without internet: the air-gap bundle.

The script itself - next to the compose files, for Sven and for customers:

```bash
cd utils/develop/config-viewer          # or the unpacked air-gap bundle
./panosphp-viewer start                 # the first time: asks who uses it (this computer / HTTPS) and the port
```

| Command | What it does |
|---|---|
| `start` / `stop` / `restart` | start (questions the first time), stop (data stays), restart |
| `status` | containers, address, licence and plug-ins |
| `logs [web\|service\|jobs\|proxy]` | the last lines of the log |
| `setup` | the questions again (port, HTTPS, name, certificate: own CA / own files / Let's Encrypt) |
| `user add <name> admin` | the first administrator without a browser (password shown once) - only while there is none |
| `user list` / `projects <user>` / `token list <user> <project>` | look only |
| `license <file>` / `license` | install a licence / show it |
| `plugin <file.ppp>` / `plugin` | add a licensed plug-in package to `plugins/` / list them |
| `update` | newer images (`images.tar.gz` next to the script = air gap, else from Docker Hub), restart; an image the update replaced (viewer, proxy, `VIEWER_RUN_IMAGES`) is removed by its old id - no other image of the computer, no `image prune`; one still in use stays (the script names the command for later); `VIEWER_KEEP_OLD_IMAGES=yes` in `.env` keeps them. The same from the browser: Account, Version, **Update now** (administrators) |

**Version and update in the browser:** every user sees the version in the bar on the left and under Account, Version, and a
**new version** when the registry has a newer image of the same name (read-only check of the digest every 6 hours,
`VIEWER_UPDATE_CHECK=no`: only "Check now"; without internet: the button **online** / **offline** at the top - offline mode, nothing to the internet, firewalls as before; `VIEWER_OFFLINE=yes`: always). An administrator starts the update there: the job runner waits for the
runs that run (or stops them), pulls the image of the viewer and starts a helper container from it
(`panosphp-viewer-update`, `docker/update.sh`) that takes the files of the installation from the image
(`VIEWER_UPDATE_FILES=no` keeps them) and runs `./panosphp-viewer update` in the folder of the installation
(`VIEWER_HOST_DIR`, set by `./panosphp-viewer`). Help page [docs/12-update.md](docs/12-update.md). **Checked**
2026-11-29 on a real installation (macOS, Docker Hub); tests: `tests/test_config_viewer_update.php` (stand-in docker and
registry).

**PANW data:** the tab PANW data shows public data of Palo Alto Networks kept by the installation (pan-os-php
`type=panw-data`, `lib/misc-classes/PanwData.php`: PAN-OS release notes - known / addressed issues, security advisories),
the same for every user; Threat Vault is asked live by the API with the user's own key (named entry `threatvault-apikey`
of My API keys, the network rules of the user, never with an API token). An administrator updates a source (a run of the installation: network for runs, its host on the
allow list) or uploads a zip of `type=panw-data pack` (without internet); data in `<data>/central/panw-data/<source>`.
A new source is a class of pan-os-php (`PanwDataSource`) - the tab shows it with its columns and filters without a
change of the page. Help page [docs/13-panw-data.md](docs/13-panw-data.md); tests: `tests/test_panw_data.php`,
`tests/test_config_viewer_panw_data.php`.

**First administrator:** a new installation has no user. `start` (and `status`) show a one-time code; the login page offers "create the administrator" with it. Without a browser: `./panosphp-viewer user add <name> admin`. Installations without questions: `VIEWER_ADMIN_USER` + `VIEWER_ADMIN_PASSWORD` at the first start. After that, **users, passwords, projects and API tokens are changed in the browser only** (admin: Account → Users, with **New password**; tokens: project → API tokens): `bin/user.php` (`add`, `password`, `delete`) and `bin/token.php` (`project-add`, `create`, `delete`) refuse once there is an administrator, so whoever can run commands on the computer can not reset a password or make himself an administrator. Done and refused command line changes go into the audit log (method `CLI`) and are shown once to every administrator after the next login. Whoever can use Docker on the computer can still read the volume - that is the real border. Keep two administrators: when the only one forgets the password, only a new start without the data is left. The login page also shows the help pages of `docs/*.md` (Markdown, no login needed - nothing secret belongs there).

The answers are kept in `.env` next to the script (readable only for the user; the environment wins, as with docker compose, so `VIEWER_HTTPS=yes VIEWER_DOMAIN=viewer.example.com ./panosphp-viewer setup` needs no questions). Plug-ins are in `plugins/` next to the script. `bin/license.php` is the command line for the licence inside the web container (`install <file|->`, `show`, `remove`).

**Not checked yet:** the script was run against a stand-in `docker` (`tests/test_config_viewer_start.php`: calls, settings, password, licence, plug-in, update), not against a real Docker.

## Run it with one command (Docker)

Needs Docker with `docker compose` and the pan-os-php image (`swaschkut/pan-os-php:alpha`; it holds the viewer, since `docker/Dockerfile` installs SQLite for PHP and the docker client). Only `docker-compose.yml` of this folder is needed, not the repository:

```bash
docker compose -f docker-compose.yml up -d
docker compose -f docker-compose.yml exec -u ubuntu -w /tools/pan-os-php/utils/develop/config-viewer web php bin/user.php first-code   # first start: the one-time code
```

Browser: `http://127.0.0.1:8080/` → create the administrator with the one-time code (first start) → create a project → upload a configuration.

* Three containers from the one image: `web`, `service` (workers) and `jobs` (job runner). Runs (`stats`, `playbook`) get their own container each - see "One container per run".
* Data (database, versions, result files) is in the volume `panosphp-viewer-data`. `... down` stops everything and keeps the data, `... down -v` deletes it. New image: `... pull`, then `... up -d`.
* Other image / tag: `VIEWER_IMAGE=swaschkut/pan-os-php:develop`. Own build from the repository root: `docker build -t swaschkut/pan-os-php:alpha -f docker/Dockerfile .`
* Own first user / port: `VIEWER_ADMIN_USER=sven VIEWER_ADMIN_PASSWORD='ten+ characters' VIEWER_PORT=9000 docker compose ... up -d` (the password is used at the first start only).
* The page answers on this computer only (`127.0.0.1`), over HTTP, with the built-in web server of PHP. That fits one person on a notebook; for several people see HTTPS below.
* Only `jobs` gets the Docker socket; `service` and `jobs` have no network. The web part checks workers by their files only (pid file, socket), never by process id - `web` and `service` are separate containers; the service removes the files of a worker that has ended.
* The containers start as root only to hand over the data volume and (jobs) the group of the Docker socket; the PHP processes run as the user `ubuntu` (`docker/start.sh`).
* What a container may do: the file system is read-only (writable: the data volume and `/tmp`, 512 MB in memory), `cap_drop: ALL` with only `CHOWN`, `SETUID`, `SETGID` for the start, `no-new-privileges`. An upload is received in `<data>/uploads`; the logins are in `/tmp`, a restart of `web` ends them. A command in the container needs `-u ubuntu` (root has no right to read the data without `DAC_OVERRIDE`).

## HTTPS (several users, server)

A reverse proxy (Caddy) in front; the web part is then reachable through it only. `VIEWER_DOMAIN` is the name the users type into the browser:

```bash
VIEWER_DOMAIN=viewer.example.com docker compose -f docker-compose.yml -f docker-compose.https.yml up -d
```

| Certificate | Setting | Fits |
|---|---|---|
| Caddy's own CA (default) | nothing (`VIEWER_TLS=internal`) | air gap, first start. Browsers warn until the CA certificate is trusted: `docker compose -f … -f … exec proxy cat /data/caddy/pki/authorities/local/root.crt` |
| your own certificate | `VIEWER_CERTS=/folder` with `cert.pem` + `key.pem`, `VIEWER_TLS="/certs/cert.pem /certs/key.pem"` | company CA, air gap |
| Let's Encrypt | `VIEWER_TLS=name@example.com` | public DNS name, internet access |

**Besides the name**, always with Caddy's own CA (Let's Encrypt gives none for them): `VIEWER_LOCAL_SITES` - `./panosphp-viewer
setup` proposes `localhost, 127.0.0.1` and the IPv4 addresses of the interfaces of the computer (not the bridges of
Docker / VMs; Linux `ip`, macOS `ipconfig`), the list can be changed there or in `.env`. A client that names no server
(an IP address in the browser or in Postman - no SNI) gets the certificate of `VIEWER_DEFAULT_SNI` (setup: the first
interface address of the list, else the name); before, such a client got "SSL alert number 80". `./panosphp-viewer status`
shows the addresses; `start` / `restart` leave the name itself and doubles out of the list (Caddy would not start). For the administrator: help page [docs/11-https.md](docs/11-https.md). Open `https://localhost/` on the computer itself (`https://127.0.0.1/` gets the certificate of
`VIEWER_DEFAULT_SNI` - another name).

Ports: 443 and 80 (redirect), change with `VIEWER_HTTPS_PORT` / `VIEWER_HTTP_PORT`. Behind the proxy the audit log and the login lock use the client address the proxy reports (last entry of `X-Forwarded-For`).

**Air gap (no internet at the customer):** `airgap/make-bundle.sh [image] [platform]` on a computer with internet writes one file `panosphp-viewer-<tag>-<platform>-<date>.tar.gz` with the images (pan-os-php, proxy), both compose files, the proxy settings, `install.sh` and `README.txt`. At the customer: unpack, `./install.sh` (or `VIEWER_DOMAIN=… ./install.sh` for HTTPS). The same again with a newer bundle is the update. One bundle per platform: `linux/amd64` (Intel / AMD) and `linux/arm64` (Apple silicon); `install.sh` refuses the wrong one. Docker itself must already be installed there.

**Checked (Sven, 2026-11-20, Docker Desktop on macOS, image `swaschkut/pan-os-php:alpha`):** start with the published image, opening a version, runs, and HTTPS through the proxy with its own CA (`VIEWER_DOMAIN=localhost`). **Not checked yet:** own certificate and Let's Encrypt; the air-gap bundle on a real installation (`make-bundle.sh` / `install.sh` ran only with a stand-in `docker`: content of the bundle, order of the calls, wrong platform refused); Linux hosts; Podman.

## Run it without Docker (lab)

Needs PHP ≥ 7.4 with `pdo_sqlite`; the PHP **CLI** also needs `pcntl` and `posix` (service / worker). Check:

```bash
php -m | grep -E "pcntl|posix|pdo_sqlite"      # all three must be listed (Homebrew PHP on macOS has them)
```

Two terminals; `PANOSPHP_VIEWER_DATA` must be **the same** in both.

Terminal 1 – data directory, first user, service:

```bash
cd utils/develop/config-viewer
export PANOSPHP_VIEWER_DATA=$HOME/pan-os-php-viewer-data    # outside the web root; path ≤ 60 characters
php bin/user.php add alice admin                            # once - the first administrator; asks for the password (10+ characters)
php bin/service.php                                         # stays in the foreground, prints "running"
php bin/jobs.php                                            # third terminal (or background): runs (stats)
```

Terminal 2 – web server (lab only):

```bash
cd utils/develop/config-viewer
export PANOSPHP_VIEWER_DATA=$HOME/pan-os-php-viewer-data
php -S 127.0.0.1:8080 -t . router.php
```

Browser: `http://127.0.0.1:8080/` → log in → create a project → upload an XML configuration → click the file name.
Stop: `Ctrl-C` in both terminals. Stopping the service stops its workers; a worker with unsaved changes writes its
recovery copy first.

Do not rely on the default data directory (`<parent of the repository>/pan-os-php-viewer-data`): the path must not
be longer than 60 characters (limit of unix socket paths), and it must be outside the web root.

More users and new passwords: as admin in the UI (Account → Users). `bin/user.php` changes users only while there is
no administrator (`add`, `password`, `delete`); `list` always.

Behind Apache / nginx: publish only this folder (or the repository) over HTTPS, set `PANOSPHP_VIEWER_DATA` for the web
server **and** the service, run the service as the web server user. With TLS at a reverse proxy set
`PANOSPHP_VIEWER_TLS_PROXY=1`.

### Using it

1. **Projects** – "Create" makes a project that only you see. Open it by its name.
2. **Members** (owner only) – user name + `read` or `write` → "Add / change"; "Remove" takes the access away at once.
3. **Configuration versions** – upload an XML file (`write`); "Download" any version (`read`); "Delete" (`write`).
   The column "How it was created" shows `upload`, the actions of a save, or `autosave (recovered …)`.
4. **Viewer** (click a version) – choose type (and rule type / profile type), location, optionally a pan-os-php
   filter, "Show". The first "Show" of a version loads it; after that lists come back in milliseconds, and a list
   that was shown before comes from the browser cache ("Reload" asks the server again). Click a column to sort; the
   quick filter searches the shown list in the browser. The filter buttons and the readable columns of a type:
   `js/viewer-list.js` (a button is offered only when pan-os-php has its filter for the type).
5. **Change** (`write`) – choose an action and its arguments, "Run on loaded configuration". The action runs on **all**
   objects of the current type + location + pressed filter buttons + pan-os-php filter (not the quick filter). The badge shows the number of
   unsaved changes, the list below shows them, the log shows the pan-os-php output.
6. **Review and save …** shows what changed; **Save as new version** there writes the loaded configuration to a new version and continues on it. **Discard changes**
   drops them. "Auto save as version" (off / 5 / 10 min) saves by itself while there are unsaved changes.

### Troubleshooting

| Message | Cause |
|---|---|
| `the config-viewer service is not running` | `bin/service.php` is not started, or `PANOSPHP_VIEWER_DATA` differs between service and web server |
| `config-viewer service: PHP CLI extensions pcntl and posix are needed` | PHP CLI without `pcntl` / `posix` |
| `the path of the data directory is too long` | `PANOSPHP_VIEWER_DATA` longer than 60 characters |
| `data directory is inside the web root` | choose a data directory outside the folder the web server publishes |
| `HTTPS required` | plain HTTP from another machine; use HTTPS, or `PANOSPHP_VIEWER_ALLOW_HTTP=1` in a lab |
| `the configuration could not be loaded` | pan-os-php could not load the file; the text after the colon is the end of the worker log (`<data>/projects/<id>/work/*.log`) |
| `the loaded configuration is not reachable - open the version again` | the worker of the version stopped (idle timeout, restart); the next request starts a new one |
| `too many failed logins` | within 15 minutes: 5 failed logins of this user name from this address, 20 of the name from anywhere, or 30 from this address |
| `not found` on a project you expect to see | you are not a member (any more) – this is the answer for "no access" |
| upload fails for a large file | `upload_max_filesize` / `post_max_size` of PHP, `PANOSPHP_VIEWER_MAX_UPLOAD_MB` |

### Settings

| Environment variable | Default | |
|---|---|---|
| `PANOSPHP_VIEWER_DATA` | `<parent of the repository>/pan-os-php-viewer-data` | data directory (SQLite DB, projects, sockets); path ≤ 60 characters |
| `PANOSPHP_VIEWER_AUTOSAVE_MIN` | 5 | recovery copy of unsaved changes (service) |
| `PANOSPHP_VIEWER_IDLE_MIN` | 60 | a worker without requests stops (service) |
| `PANOSPHP_VIEWER_GIT` | (on) | `0`: no history on object level (`<project>/history.git`, one commit per change); without git in the image it is off by itself (service) |
| `PANOSPHP_VIEWER_SESSION_IDLE_MIN` | 120 | login session idle timeout |
| `PANOSPHP_VIEWER_MAX_UPLOAD_MB` | 200 | upload limit (also `upload_max_filesize` / `post_max_size` of PHP) |
| `PANOSPHP_VIEWER_LOAD_TIMEOUT` | 600 | seconds to wait for the first load of a version |
| `PANOSPHP_VIEWER_AUDIT_DAYS` | 365 | days the audit log keeps a line |
| `PANOSPHP_VIEWER_ALLOW_HTTP` | – | `1` allows HTTP from other hosts (lab only) |
| `PANOSPHP_VIEWER_TLS_PROXY` | – | `1` when TLS ends at a reverse proxy in front of PHP (cookie gets `Secure`); the proxy must be the only way in |

## Reference

### Data directory

```
<data>/viewer.sqlite                      users, projects, members, versions, sessions of loaded versions (mode 0600)
<data>/service.sock                       socket of bin/service.php
<data>/run/<id>.sock                      socket of one worker
<data>/projects/<project id>/<id>.xml     one file per version (random name; label and history are in the DB)
<data>/projects/<project id>/work/        per worker: <id>.pid, <id>.log, <id>.autosave.xml (recovery copy)
```

Backup = the whole data directory (stop the service first, or save / discard open changes). Deleting a project or a
user in the UI / CLI removes the files.

### API (`api.php/<route>`, JSON)

Every route except `login` needs the session cookie or `Authorization: Bearer <API token>`; with the cookie every
route that is not `GET` needs the header `X-CSRF-Token` (value from `login` / `me`). Errors: `{"error": "…"}` with HTTP status 400 (input / pan-os-php error), 401 (login
required), 403 (permission, CSRF, HTTPS), 404 (unknown or no access), 409, 413, 429, 5xx.

Postman (also on the help page "API and Postman", without login): [postman/pan-os-php-config-viewer.postman_collection.json](postman/pan-os-php-config-viewer.postman_collection.json)
(Collection v2.1) - every route of this table as a request in folders; set `baseUrl` (`https://<host>/api.php`),
`user` / `password` and start with the folder `00 Quick start` (login → projects → versions → address objects, `pid` /
`cid` set by its scripts; or set `token` to an API token of a project). Step by step, curl and errors: help page
[docs/9-api.md](docs/9-api.md). The collection script sends the
token or the `X-CSRF-Token` and keeps the ids of the answers (`pid`, `cid`, `jid`, `fid`, …) for the next requests.
A self-signed certificate: switch off "SSL certificate verification" in the Postman settings.

| Route | Method | Permission | Function |
|---|---|---|---|
| `docs`, `docs/<name>` | GET | – | help pages (`docs/*.md`): list, Markdown of one page |
| `docs-files/<name>` | GET | – | file of the help pages to download (fixed list: `postman` = the Postman collection, `baseUrl` = the address of the request) |
| `login` | POST | – | body `user`, `password` → `user`, `admin`, `csrf`, `notices` (admin: command line use since the last login) |
| `logout` | POST | login | ends the session |
| `me` | GET | login | `user`, `admin`, `csrf` |
| `password` | POST | login | body `old`, `new` |
| `bp-default` | GET | login | the BP JSON shipped with pan-os-php (`utils/api/v1/bp/scm_bp_sp_panw.json`): start of a new BP JSON in the editor |
| `meta` | GET | login | offered types with their actions (arguments, help) and filters (field → operator → `arg`, `example`, `help`; from `utils/lib/util_action_filter.json`), rule types, profile types |
| `users` | GET / POST | admin | list / create (`user`, `password`, `admin`) |
| `network` | GET / PUT | admin | network for runs (imports): `enabled`, `allow`, `deny` (lists: host, `*.domain`, IP, network, `tsg:<id>`, `*`; deny wins, empty allow list = nothing) |
| `keys` | GET / POST | login (no token) | own API keys (personal): list (`kid`, `kind`, `target`, `label`, `hint` = last 4 characters, `refused` = why not usable now) / store (`kind` `panos`: `target` host, `key`; `scm`: `target` TSG, `client_id`, `client_secret`; `ssh`: `target` user@host, `port`, `key` = password) - the secret is never sent back |
| `ssh`, `ssh/sessions`, `ssh/sessions/<sid>/output` / `input` / `resize`, `ssh/transcripts/<sid>`, `ssh/hostkeys` | GET / POST / DELETE | login (no token) | SSH console (tab SSH, `docs/14-ssh-console.md`): saved SSH logins, running sessions, transcripts, known host keys / open a session (`kid` or `host`, `port`, `user`, `password`; `transcript`, `cols`, `rows`) / output from `since` (long poll `wait` ≤ 20 s), keys (`data`), terminal size, close; administrator: `users/<name>` `ssh` |
| `central` | GET | admin | App-ID database / MaxMind data of the installation (`appid`, `geoip`: version / countries, source, user, time; `image`: App-ID of the image) and their runs (`pid` = the project of the installation, runs under `projects/<pid>/runs`) |
| `central/appid/runs`, `central/geoip/runs` | POST | admin | download with an own key (`kid`: firewall key / `maxmind-licensekey` entry); network rules as for imports, no project switch |
| `central/appid`, `central/geoip` | POST / DELETE | admin | upload (multipart `file`: `predefined.xml` / GeoLite2-Country-CSV zip - converted by a run without network) / back to the image |
| `projects/<pid>/appid` | GET / POST / DELETE | read / write / write | App-ID database the project uses (`from`: project / installation / image) / upload an own one / back to the installation; download: `POST projects/<pid>/appid/runs` (`kid`) |
| `keys/import` | POST | login (no token) | take over an existing `.panconfkeystore` (multipart field `keystore`, or JSON `keystore` = its text): `<host>[%port]`, `tsg_id<TSG>`, `egressip_tsg_id<TSG>`, `ldap_user<user>` (kind `ldap`), `ldap-password`, `bpa-apikey`, `license-apikey`, `maxmind-licensekey`, `gcp-mysql-password`, other names → `imported` (kind, target), `skipped` (line, reason) |
| `keys/<kid>` | PUT / DELETE | login (no token) | change an own key: `label`, `port` (PAN-OS), optionally a new secret (`key` / `client_id` + `client_secret`; empty = the stored one stays) / delete it |
| `ldap` | GET / POST | login (no token) | own saved LDAP queries (personal; `accounts` = my LDAP accounts, key store entries `ldap_user<user>`) / save one: `name`, `domain`, `server` (`ldaps://host[:port]`, empty = automatic: the first domain controller of the domain from DNS that works), `ldaps` (automatic: LDAPS / LDAP), `bind_user`, `base_dn`, `attribute` (default `sAMAccountName`), `mode` (`validation`, `user-groups`, `common-groups`, `group-members`), `users`, `group`, `transitive` |
| `ldap/<qid>` | PUT / DELETE | login (no token) | change / delete an own LDAP query |
| `projects/<pid>/ldap-discover/runs` | POST | write (no token) | help for a first LDAP query: `domain` (AD domain), `ldaps` (default yes) → `type=ldap-query mode=discover` (DNS SRV of the domain controllers, base DN from the RootDSE of the first that answers - no login, no key); the allow list must cover the hosts of the domain (`*.<domain>`) |
| `projects/<pid>/runs/<jid>/ldap-servers` | GET | write | result of such a run: servers with `refused` (network rules now), `rootDse`, `suggestion` (name, server, base DN, my LDAP account of the domain) |
| `projects/<pid>/ldap/runs` | POST | write | run an own LDAP query (`qid`) with `type=ldap-query` → `ldap.json`, `ldap.csv`; network rules as for imports (server on the allow list); see `docs/7-ldap.md` |
| `projects/<pid>/configs/<cid>/ldap-users/runs` | POST | write | users of the security rules of a version against the LDAP of a query (`qid`, `action` `show` / `remove`): `type=rule actions=user-check-ldap`; `remove` → result configuration (`…/save`) |
| `projects/<pid>/runs/<jid>/convert` | POST | write (no token) | a failed SCM import: only the conversion (`scm-export-xml`) again on the export the run has - no network, no key; the run is queued again (old log → `run-<n>.log`), its result becomes a new version |
| `projects/<pid>/network` | PUT | owner | network for the runs of the project (`enabled`); works only while the administrator allows it |
| `projects/<pid>/import/runs` | POST | write | import from a device with an own key: `kid`, `source` (`candidate` / `running`, PAN-OS) → a new version when done; SCM, one list only: `sync: true`, `type`, `ruletype`, `location` (the rest from the newest import); see `docs/6-import-from-devices.md` |
| `users/<name>/password` | POST | admin | a new password for the user, made by the viewer → `password` (shown once) |
| `users/<name>` | DELETE | admin | delete a user and the projects the user owns |
| `users/<name>` | PUT | admin | what the user may beyond projects: `network`, `conntest`, `update` (start the update of the viewer) - true / false; `hosts` (own allow list) |
| `audit` | GET | admin | audit log, newest first; query `user`, `before` (id), `limit` (1–1000) |
| `update` | GET | all | version, release, image (name, id, built), check of the registry (`current` / `new` / `other` / `unknown` / `off`); an admin also `update`: possible / why not, state, log |
| `update/check` | POST | all | check the registry now (a user who is no administrator: at most every 5 minutes) |
| `update` | POST | admin / allowed | start the update (`{"force": true}`: stop the runs that run) - `202`, the job runner does it; a user may when an administrator allows it (`PUT users/<name> {"update": true}`) |
| `projects/<pid>/audit` | GET | owner | audit log of the project |
| `projects` | GET / POST | login | own and shared projects / create (`name`) |
| `projects/<pid>` | GET / PUT / DELETE | read / owner / owner | project with own permission / rename (`name`) / delete |
| `projects/<pid>/members/candidates` | GET | owner | the users of the viewer to add (`name`, `role`: the permission of a member, null: none yet) - not the owner |
| `projects/<pid>/members` | GET / PUT | read / owner | list / add or change (`user`, `role` = `read` or `write`, optional `types`, `scope`) |
| `projects/<pid>/tokens` | GET / POST | read | own tokens (owner: all) / create (`label`, `role`, `days`) → `token` (shown once) |
| `projects/<pid>/tokens/<tid>` | DELETE | own token or owner | delete |
| `projects/<pid>/members/<name>` | DELETE | owner (or the member itself) | remove / leave |
| `projects/<pid>/configs` | GET / POST | read / write | versions / upload (multipart field `config`) |
| `projects/<pid>/configs/<cid>` | DELETE | write | delete a version |
| `…/<cid>/download` | GET | read | the XML file |
| `…/<cid>/references` | GET | read | who uses an object (pan-os-php `displayreferences`): query `type` (one with `references` in `meta`), `location`, `name` (+ `ruletype` / `securityprofiletype`) ; the list of the page (`…/<cid>/objects`) has a `refcount` column after `name` for these types (the same users, counted; not in REST items) → `objects` (every object of that name: `location`, `class`, `references`: `type`, `ruletype`, `securityprofiletype`, `location`, `name`, `class`, `rulebase`, `fields`, `open`; `hidden`: users outside the types / locations of a limited member) |
| `…/<cid>/natsecurity` | GET | read | NAT rule → the security rules its traffic meets (pan-os-php `display-nat-security`, `NatSecurityMatch`): query `location`, `name` of the NAT rule → `nat`, `kind`, `notes`, `directions` (`direction` forward / reverse, `summary`, `hiddenContexts`, `contexts`: `context`, `deviceGroup`, `devices`, `postNatZones`, `zoneNotes`, `summary` (full / partial / missing / blocked / unknown), `matches`: `rule`, `location`, `locationName`, `position`, `state`, `coverage`, `details`, `action`, `notes`; `blockedBy`; `mismatches` (allow rules to adapt: `rule`, `location`, `locationName`, `position`, `patterns`, `scope`, `fix`, `target`, `notes`, `covered`); `hidden`) - a member limited to types / locations: the others counted only |
| `…/<cid>/candidates` | GET | read | what a field of an object can take (drop down of the object window; pan-os-php `ObjectCandidates`): query `type`, `location`, `name`, `kind` (address, service, tag, schedule, application, url-category, securityprofilegroup, log-profile, zone, interface, tunnel-interface, ike-crypto-profile, ipsec-crypto-profile, ike-gateway, interface-management-profile, zone-protection-profile, virtual-router) (+ `template` / `ruletype` / `securityprofiletype` / `profile`) → `groups`: `location`, `names` - the location of the object and the ones above it, nearest first, without what its action would refuse; a member limited to locations gets only those |
| `…/<cid>/search?q=` | GET | read | the search of the page: objects with this text in the name, value (address, service) or description; an IP address: also the address objects that contain it. `rows` (at most 50, the best first: `type`, `ruletype`, `location`, `template`, `name`, `class`, `value`), `total`; without predefined objects, only the types / locations of the member |
| `…/<cid>/review` | GET | write | what each unsaved change did: `changes` (`index` in the change list, `files`: `path`, `status` A / M / D, XML `before` / `after`; `more`: entries left out), `status`; needs access to the whole configuration |
| `…/<cid>/findings` | GET | read | "Worth a look" of the project page: `state` (`checked` / `not-checked`: a version of more than 5 MB that is not loaded - with `?check=1` it is loaded and checked), `checked` (time), `unsaved`, `findings` (`id`, `label`, `type`, `ruletype`, `filter` - the pan-os-php filter, `base` - the filter of the menu entry, `count` or null); kept with the version |
| `…/<cid>/counts` | GET | read | how many objects the version has per type (loads it), for the menu of the page: `counts` (`address`, `address/group`, `service`, `service/group`, `rule/<ruletype>`, `profile/<profiletype>`, `<type>` → number; without predefined objects, no number for `threat`; only the types / locations of the member), `ms` |
| `…/<cid>/locations` | GET | read | locations of the version (loads it): `config` (`panorama` / `firewall` / `scm`), `any`, `locations` (`name`, `kind`: `shared`, `device-group`, `vsys`, `shared-gateway`, `container`, `snippet`), Panorama also `templates` (`name`, `kind`: `template` / `template-stack`, `vsys`) for the network types; Panorama / firewall `version` (PAN-OS, e.g. `101` = 10.1); limited members: only theirs, `any` false, no `templates` |
| `…/<cid>/<resource>` | GET | read | REST per type, e.g. `addresses`, `rules`, `security-profiles` (names: `meta` → `resource`). Query `location`, `filter`, `ruletype`, `securityprofiletype`, `limit` (1–5000, default 1000), `offset` → `type`, `model`, `total`, `offset`, `limit`, `items` |
| `…/<cid>/<resource>/<name>` | GET | read | the object(s) with this name (all locations, or `?location=`); `404` when there is none |
| `…/<cid>/<resource>/actions` | POST | write | body `location`, `filter`, `actions` → like `change`; the type comes from the resource |
| `projects/<pid>/files?kind=playbook\|bp` | GET / POST | read / write | project files: list / upload (multipart field `file`) of a playbook JSON (checked, see below) or a BP JSON |
| `projects/<pid>/files/<fid>[/download]` | DELETE / GET | write / read | delete / download a project file |
| `…/<cid>/stats/runs` | POST | read, whole configuration | queues a run (`type=stats actions=display-bpa json-to-folder`), body `location` (default `any`), optional `bp` (BP JSON of the project) → `202` with `jid`, `state` |
| `…/<cid>/playbook/runs` | POST | read, whole configuration | queues `type=playbook` on this version: body `playbook` (file id) **or** `predefined` (name of an offered predefined playbook, e.g. `visibility.json`), optional `bp` (file id, becomes `shadow-bpjsonfile=`), optional `subprocess`, `memorythreshold`, `debugmemory`, `removestagefiles` |
| `playbooks` | GET | login | the predefined playbooks offered for runs (`name`, `steps`) |
| `playbooks?all=1` / `playbooks` | GET / PUT | admin | all predefined playbooks with `on`, `usable`, `why` / turn them on: body `enabled` (list of names; only usable ones) |
| `…/<cid>/diff/runs` | POST | read, whole configuration | queues `type=diff`: this version = `file1`, body `other` (cid) = `file2`; optional `setcommands` (→ `set-commands.txt`, file1 → file2), `noruleordercheck`, `xpath` (an XPath of the configuration: `/config…`, `/policy…`, `/template…`, `/cloud_services…`; never a file) **or** `filter` (file id of a diff filter of the project → `filter=<file>.json`, checked again); no `in=`. **Two parts of this version:** `name1`, `name2` (e.g. two device groups) and `xpath` with `{{name}}` once (e.g. `/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='{{name}}']`) → `file1=<this version> filter=<xpath> name1= name2=`; no `other`, runs or diff filter |
| `…/runs/<jid>/diff-filter` | POST | write | changes of a finished diff run accepted: body `items` (list of `entry` = index of the diff view, `mode` `expected` / `ignore`, `anyname`), optional `base` (a diff filter file to start from - it stays), `name` → `201` with a **new** project file (kind `difffilter`: `fid`, `name`, `filter`, `changed`) |
| `…/<cid>/config-validation/runs` | POST | read, whole configuration | queues `type=config-validation` (the device / network settings of the version against a rule set, read only): optional `target` (`device` - the firewall / Panorama itself, default - \| `template:<name>` \| `template-stack:<name>` \| `template-stack:any` \| `firewall:<serial>`), `area` (`device` \| `network`), `rules` (fid of a project file of kind `validation`, default: the rule sets shipped with pan-os-php), `all`. Result files: `config-validation.html`, `config-validation.json` |
| `validation-default` | GET | signed in | the rule set shipped with pan-os-php (`?area=device` \| `network`) - the start of a new rule set in the editor |
| `projects/<pid>/runs/<jid>/save` | POST | write | the result configuration (`out.xml`) of a finished playbook run becomes a new version |
| `…/<cid>/export/runs` | POST | read, whole configuration | an export of a list (tab **Exports**): body `type`, `action` (one of `exports` of the type in `meta`), the query of the list (`location`, `filter`, `ruletype`, `securityprofiletype`, `devicetype`, `template` - checked as for the list) and `args` (the other arguments of the action by name: a value of its `choices`, several as a list or with `\|`, or plain text) → `type=<type> … actions=<action>:<file>,…`; the file name is set by the viewer (`<type>[-<rule / profile / device type>]-<action>.html` / `.csv`) |
| `projects/<pid>/exports` | GET | read, whole configuration | the exports (runs of type `export`), newest first, with `export` (type, action, file, format, location, filter, args, …), `version` and the files of a finished one; `?cid=` only of one version. Files, view and delete: as runs |
| `projects/<pid>/runs` | GET | read, whole configuration | the last 200 runs |
| `projects/<pid>/runs/<jid>` | GET / DELETE | read / who started it or write | `state` (`queued`, `running`, `done`, `failed`, `cancelled`), `files` / cancel an open run, delete a finished one with its files |
| `projects/<pid>/runs/<jid>/files/<name>` | GET | read, whole configuration | one result file (e.g. `json/debugAPI_string.json`, `run.log`). A result (XML, HTML, JSON, CSV) is sent from the disk - of any size (an `exportToExcel` of a large Panorama: some hundred MB); a log / text up to 100 MB (its server paths are replaced). `?zip=1`: the file as `<name>.zip` - a fraction of the size; the page offers it ("zip" / "Download as zip") for a file of more than 10 MB. Shown in the page: up to 30 MB |
| `…/<cid>/playbook` | GET | read | the change list as a pan-os-php playbook: `source=unsaved` (the unsaved changes of the loaded version) or `version` (the changes the version was saved from; `configs` lists `playbook: true` for these) → `header-comment`, `command` (one step per change: `comment`, `type`, `location`, `ruletype`, `filter`, `actions`) |
| `…/<cid>/object` | GET | read | one object for the object window: query `type`, `location` (of the object, not `any`), `name` (+ `ruletype` / `securityprofiletype`) → `row` (the fields of the list), `model` (scm-v1 item: values, members, tags as lists) |
| `…/<cid>/objects` | GET | read | query `type`, `location`, `filter`, `ruletype`, `securityprofiletype` → `total`, `columns`, `rows`, `status` (`changes`: the unsaved changes, each `time`, `user`, `type`, `location`, `filter`, `actions`, `field`); starts the worker if needed |
| `…/<cid>/status` | GET | read | `loaded`, `dirty`, `changes`, `saved`, `autosaved` (does not start a worker) |
| `…/<cid>/change` | POST | write | body like `objects` plus `actions` → `processed`, `log`, `status` |
| `…/<cid>/save` | POST | write | optional `comment` (what the version is about, at most 300 characters) → `saved`, `cid` of the new version, `status` |
| `…/<cid>/discard` | POST | write | drops unsaved changes (stops the worker) |

**Object model.** `tags`, `addresses`, `address-groups`, `services`, `service-groups`, `schedules`, `url-categories`,
`external-dynamic-lists`, `log-forwarding-profiles`, the security profile resources (`anti-spyware-profiles`,
`vulnerability-protection-profiles`, `url-access-profiles`, `file-blocking-profiles`, `dns-security-profiles`,
`wildfire-anti-virus-profiles`; Panorama / firewall: own `antivirus-profiles`, `wildfire-analysis-profiles`, and DNS
security inside the anti-spyware profile as `botnet_domains` – SCM has it apart in `dns-security-profiles`),
`profile-groups`, `zones`, `zone-protection-profiles` and the rule resources (`security-rules`, `nat-rules`,
`decryption-rules`, `app-override-rules`, `authentication-rules`, `pbf-rules`, `qos-policy-rules`; own: `dos-rules`,
`tunnel-inspection-rules`, `captive-portal-rules`, `default-security-rules`, `sdwan-rules`,
`network-packet-broker-rules`; rules carry the own fields `uuid`, `rulebase`, `position`) answer in the shape of the
SCM API (`model: scm-v1`, `lib/misc-classes/ApiObjectModel.php`): SCM field names and structure, plus the location of
the object (`device_group` – `"shared"` for shared –, `vsys`, `template` / `template_stack`; SCM input: `folder`, `snippet`, `device`). Example:
`{"name": "shared-host1", "ip_netmask": "1.2.2.3/32", "tag": ["grp.shared-group1"], "device_group": "shared"}`.
`?computed=1` adds what pan-os-php calculates as `_panosphp` (never configuration): `references`, `ip_count`
(address), `visibility` / `best_practice` with the single `checks` (security profiles, profile groups; `null` = N/A),
`profiles_visibility` / `profiles_best_practice` (security rules). The verdicts use the BP JSON shipped with pan-os-php,
or a BP JSON file of the project with `?bp=<file id>` (also for `objects`, and as `bp` in the body of a change, where
`alert-only-set` / `best-practice-set` then set what that file lists). It applies to this one request only.
`?model=display-v0` gives the display fields of the pan-os-php type instead. The other resources follow in the order of
their dependencies ([todo/json-object-model.md](../../../todo/json-object-model.md)).

**Types.** Every pan-os-php type with objects (action `display`, 34 today) has a REST resource. The 8 types of
`ViewerApp::TYPES` can be changed; all others are **read only** until their actions are in a reviewed allow list.
`model` = `display-v0`: an item has the fields of `actions=display`; this is not a stable object model yet. Verified
with objects in the test configuration: address, application, device, dns-rule, interface, log-profile, rule,
securityprofile, securityprofilegroup, service, tag, threat, threat-rule, zone; the other types answer, verified only
with an empty result. Types without objects (`playbook`, `stats`, mergers, …) are not offered yet (jobs).

**Runs (jobs).** A run is queued by the API and executed by `bin/jobs.php` (start it like the service; `PANOSPHP_VIEWER_JOBS`
parallel runs, default 2, compose: `VIEWER_RUN_PARALLEL`; the queue is fair to the users - the oldest run of the user with the fewest running runs, then of the project with the fewest, `ViewerApp::runnerNext()`; `PANOSPHP_VIEWER_JOB_TIMEOUT` seconds, default 3600). The pan-os-php arguments are built on the
server from checked values (`ViewerApp::jobCreate()`); nothing of the request becomes an argument, a file name or a path.
`in=` is the version file, the working directory is `<data>/projects/<pid>/jobs/<jid>/`, where the result files and
`run.log` stay; server paths are replaced when a file is downloaded. At most 20 open runs per project. Run types:
`stats` and `playbook`; not yet: mergers, `diff`, one container per run.

**Playbook runs.** The playbook JSON and the BP JSON are files of the project (`projects/<pid>/files`) - or the playbook
is a **predefined** one shipped with pan-os-php (`utils/api/v1/playbook/*.json`), like the BP JSON shipped with
pan-os-php. Predefined playbooks are offered only when an administrator turned them on (Account → Predefined playbooks,
setting `playbooks` in `viewer.sqlite`); by default only `visibility.json`. Shipped playbooks the check below refuses
(today: the `*-merger` ones, `NGFW_migration_to_Panorama.json` with `in=`, `missconfiguration.json` with
`projectfolder`) are listed with the reason and can not be turned on. A run of a predefined playbook calls
`json=$$playbook$$/<name>`, as on the command line. A playbook is checked when it is uploaded and again before every run
(`ViewerApp::playbookCheck()`):
* no keys `in`, `out`, `projectfolder`, `json` – input, output and folders are set by the run;
* every step: `type` out of `ViewerApp::PLAYBOOK_TYPES` (types that work on the configuration file only), every
  argument out of `PLAYBOOK_ARGS` (`actions`, `filter`, `location`, `template`, `ruletype`, `securityprofiletype`,
  `devicetype`, `outputformatset`, `exportCSV`, `addDefaultHTML`, `pretty`, …) – `in=`, `out=`, `shadow-bpjsonfile=` and anything else is refused;
* file names (`outputformatset=`, `exportCSV=`, first argument of `export…` actions) are plain names without a path;
  filters that read a file and actions that reach other systems are refused; the `scm` variant of a step is checked
  the same way.

The run calls `type=playbook in=<version> json=<playbook> out=out.xml stagename=stage/step- outputformatset=set-commands.txt`
(+ `shadow-bpjsonfile=<BP JSON>`) in the folder of the run; exports, set commands, stage files and `out.xml` are its
result files. `POST …/runs/<jid>/save` takes `out.xml` as a new version.

**Large configurations.** The run body takes the memory options of `type=playbook` (all optional, checked):
`subprocess` (true: every step its own PHP process), `memorythreshold` (MB, 64 - 1048576: a step runs as its own process
when the container uses more), `debugmemory` (true: memory use per step in `run.log`), `removestagefiles` (true),
`inmemory` (true: the configuration is loaded once and stays in memory for every step - faster; not with `subprocess`). The
page offers them under "Options for large configurations". What they do: [utils/api/v1/playbook/README.md](../../api/v1/playbook/README.md).
The memory one run may use is the limit of its container - compose: `VIEWER_RUN_MEMORY` in `.env` (default `2g`; also
`VIEWER_RUN_CPUS`, `VIEWER_RUN_TIMEOUT` in seconds; a comment after the value is fine), then `./panosphp-viewer restart`.
How many runs at the same time: `VIEWER_RUN_PARALLEL` (1-16, default 2) - `VIEWER_RUN_CPUS` is the CPUs of **one** run,
not the number of runs; the host needs memory and CPUs for all of them (sizing for many users: help page
[docs/10-capacity.md](docs/10-capacity.md); `VIEWER_WEB_WORKERS`, default 8: requests of the browsers at the same time);
`./panosphp-viewer status` and `restart` show the limits the job runner really has (and name a `docker-compose.yml` that is
too old for them). Setting them in the browser: idea, [todo/config-viewer-run-limits.md](../../../todo/config-viewer-run-limits.md). With Docker Desktop the VM needs
more memory than that (Settings → Resources).

**Editors** (`editor.php?e=playbook|bp`): the editors of pan-os-php (`utils/common/html/editor`), with their scripts
inline (the playbook editor gets `utils/lib/util_action_filter.json` instead of its copy `json_array.js`), under a policy of
their own - `sandbox allow-scripts` (an origin of their own: no cookies, no API), `connect-src 'none'`,
`frame-ancestors 'self'`. The page sends the file with `postMessage` (`panosphp-editor-load`), the editor answers
`panosphp-editor-save`; the page stores a new project file. Opened on their own the editors work as before.

**App-ID database and MaxMind data.** pan-os-php reads `PANOSPHP_PREDEFINED_XML` (instead of
`lib/object-classes/predefined.xml`) and `PANOSPHP_GEOIP_DIR` (instead of `lib/resources/geoip`). The viewer keeps its
own in the data directory (`central/predefined.xml`, `central/geoip/`, `projects/<pid>/predefined.xml`) and sets them for
every run (container: `/central` read-only, `/project`) and every worker (the service, from the folders, never from the
request); the image stays as it is. `type=download-predefined predefined-out=<file>` and `type=maxmind-update
maxmind-zip=<zip>` (new) make them.

**Cache of `predefined.xml`.** pan-os-php keeps the sections of `predefined.xml` it reads (the apps, the small sections)
in files of their own, made by the first call - every later call reads only these; the predefined apps are kept as
plain data (JSON) and built from it (a call on a small firewall: 0.69 s without the cache, 0.23 s with it). The folder: `PANOSPHP_CACHE_DIR`, else `<temp>/pan-os-php-cache-<uid>`; it is used only when it belongs to the
user and nobody else can write to it; `PANOSPHP_PREDEFINED_CACHE=off` switches it off. A cache file belongs to one
`predefined.xml` (path, size, time, pan-os-php version) - another App-ID database or release has its own; a broken one is
made again. A run in a container has it in its tmpfs (`PANOSPHP_CACHE_DIR=/tmp/pan-os-php-cache`): shared by the steps
of a playbook, gone with the container - not in the job folder (`TMPDIR=/job`), so nothing of it stays in the project.

**Why a run failed** (`reason` of a run): `memory` - the run was killed for memory (exit code 137 / signal 9, a killed
playbook subprocess step, or PHP's `memory_limit` in `run.log`); the page shows **out of memory** with the limit per run;
`timeout` - longer than `PANOSPHP_VIEWER_JOB_TIMEOUT`; `error` - anything else (see `run.log`).


### Processes

```
browser ──HTTPS──> api.php (ViewerApp) ──unix socket──> worker of the version   (configuration in memory)
                         │                                   ▲
                         └──unix socket──> bin/service.php ──┘ fork (only when a version is opened)
```

* `bin/service.php` accepts one request: start a worker for a version file. Every path of the request must be inside
  one project folder of the data directory.
* A worker answers `read`, `change`, `save`, `status`, `close` (one JSON line per connection). `read` runs in a forked
  copy; `change` is tried in a forked copy and, when that worked, run on the real memory; `save` only writes a new
  `<id>.xml` into the folder of its own project.
* A worker stops after `PANOSPHP_VIEWER_IDLE_MIN` minutes without a request, on `discard`, when its version or
  project is deleted, or when the service stops. Unsaved changes are then in `<id>.autosave.xml` and become a version
  on the next request for that version.

### Change in the pan-os-php library

`UTIL::$sharedConfig` (`utils/lib/UTIL.php`): `null` by default = unchanged behaviour. A long running process sets it
to `array( 'xmlDoc' => DOMDocument, 'pan' => null )`; the first `UTIL` run loads the configuration into `'pan'`, every
later run in the same process reuses it instead of reading `in=` again, and `UTIL::__destruct()` leaves it alone.
Used by `bin/worker.php` only.

### Allow list per action

`action-classes.json` (built by `php bin/action-classes.php`; `… check` tells whether it is up to date) holds the risk
class of every pan-os-php action, from its arguments and its source:

| Class | Meaning | Interactive change | Playbook run |
|---|---|---|---|
| `read` | shows objects | offered | offered |
| `change` | changes the configuration in memory | offered | offered |
| `writes-file` | writes a file (`exportToExcel`, `exportToHtml`, `exportSPtoHTML`, `url-category-table`, …); `file_arg` = position of the file name | not offered - **Export as file** in the list instead (an export run, tab **Exports**) | offered, plain file name, folder of the run |
| `reads-file` | reads a file of the server (`…-from-file`, …) | never | never |
| `network` | reaches another system or handles keys (DNS lookup, LDAP, `…-fastapi`, `upload-…`, `authkey-…`, `system-…`; `display-shadowrule` and `threat-report-bp-change-plan` read a live device - `"override"`) | never | never |

An action that is not in the file is never offered. A type can be **changed** only when it is in `"reviewed"` – the 8
types of the viewer today; add a type there after reading its classes (and correct single actions in `"override"`,
which survives a rebuild). All other types stay read only. The classes are generated, not proven: an action can do
more than its name, arguments and the scanned calls show – that is what the review per type is for.

### Extending

* `utils/lib/util_action_filter.json` (in the repository and the image) is written by `pan-os-php type=util_get-action-filter`
  (`utils/lib/UTIL_GET_ACTION_FILTER.php`): per type the actions with their arguments and the filter fields with their
  operators (`arg`, test string `ci.fString`, `help`). The viewer reads it for `meta` - actions (with the allow list),
  and the filter suggestions of the page; run it again after new actions / filters, then `bin/action-classes.php`.
* another type: `ViewerApp::TYPES` (the type must be in `utils/lib/util_action_filter.json` and print its objects
  with `actions=display` in `shadow-json`)
* offered actions: the `read` / `change` actions of `action-classes.json` (except `display`); in addition still the
  name patterns `ViewerApp::ACTION_DENY_NAME` and actions with an argument matching `ViewerApp::ACTION_DENY_ARG`

## Test

```bash
cd tests && php test_config_viewer.php
```

420 checks: login, allow list per action, audit log, project files, playbook runs (own and predefined), SCM object model, REST resources per type, runs (jobs), grants per member (types, locations), API tokens, separation between users (every project route `404` without access), read / write / owner, CSRF,
input checks, load once, change in memory, save as new version, recovery of unsaved changes, discard, delete, service stop.

## Browser pages for the API parts

The project page shows, next to versions and members: **Runs** (start a `stats` / `playbook` run on a version, optional BP JSON, state refreshes while a run is open, result files, "Result as new version"), **Project files** (playbook JSON / BP JSON upload, download, delete), **Members** with the limits per member (types, locations), **API tokens** (create - the token is shown once -, list, delete) and for the owner the **Audit log** of the project. Admins see the audit log of everything under "Account".
A member limited to types or locations sees no runs card and no upload / download / delete of whole versions; the viewer offers only its types and starts with its first location. The page only hides what the server refuses anyway - the checks are in `ViewerApp`.

## One container per run

Without a setting a run is a process of the job runner. With `PANOSPHP_VIEWER_CONTAINER=docker` (or `podman`) for `bin/jobs.php` every run is one container, built in `lib/ViewerContainer.php`:

```
docker run --rm --name panosphp-run-<jid> --label panosphp-viewer=<installation>
  --network none --read-only --cap-drop ALL --security-opt no-new-privileges
  --pids-limit 256 --memory 2g --cpus 2 --tmpfs /tmp:rw,noexec,nosuid,size=256m
  --mount <data>/projects/<pid>             -> /project  (read-only: version files, playbooks, BP JSON)
  --mount <data>/projects/<pid>/jobs/<jid>  -> /job      (read-write: working directory, result files)
  --workdir /job --user <uid:gid> --entrypoint php <image>
  /tools/pan-os-php/utils/pan-os-php.php type=<type> in=/project/<version>.xml <checked arguments>
```

* From the job come only project id, job id, version file name (each checked) and the pan-os-php arguments. They stand after the image, so they are arguments of pan-os-php and can not become options of the runtime.
* A run sees the versions and files of its own project (read-only), no other project, not the database, no network.
* Cancel, time limit and delete remove the container (`rm --force`); at its start the job runner removes containers left over from this installation.
* A wrong setting or a runtime that does not answer stops the job runner. It does not fall back to runs without a container.

| Setting (for `bin/jobs.php`) | Meaning |
|---|---|
| `PANOSPHP_VIEWER_CONTAINER` | `docker` or `podman`; empty: no container |
| `PANOSPHP_VIEWER_CONTAINER_IMAGE` | image with pan-os-php, same version as the viewer (needed) |
| `PANOSPHP_VIEWER_CONTAINER_IMAGES` | further images a run may use, by name: `main=swaschkut/pan-os-php:latest,beta=swaschkut/pan-os-php:beta` (compose: `VIEWER_RUN_IMAGES` in `.env`; set for the web part too - it reads only the names). See "A run with another image" |
| `PANOSPHP_VIEWER_CONTAINER_DATA` | where the **runtime** finds the data directory: absolute path on its host, or the name of the volume that holds it. Default: `PANOSPHP_VIEWER_DATA` (job runner directly on the host) |
| `PANOSPHP_VIEWER_CONTAINER_TOOL` | `pan-os-php.php` in the image (default `/tools/pan-os-php/utils/pan-os-php.php`) |
| `PANOSPHP_VIEWER_CONTAINER_MEMORY`, `_CPUS` | limits per run (default `2g`, `2`; compose: `VIEWER_RUN_MEMORY`, `VIEWER_RUN_CPUS` in `.env`) |
| `PANOSPHP_VIEWER_CONTAINER_DNS` | DNS servers (IP addresses, `,` separated) of a run step with network - for internal names (AD domain controllers, firewalls); compose: `VIEWER_RUN_DNS` in `.env`; empty: the runtime decides (Docker: the resolver of the host, or public ones when the host has only a local one) |
| `PANOSPHP_VIEWER_CONTAINER_USER` | `uid:gid` in the container (default: the one of the job runner, so that it can read the result files) |

**One run per configuration and image.** A playbook run can take a second playbook ("Then"): its steps run after the
first in the same run - e.g. `visibility.json`, then a playbook with a stats step (`json-to-folder`, `debugapi`) and
the security profile exports. The run then has the result configuration, the figures of the result and the overviews.
"Diff result" at two runs of the list compares their result configurations (no versions needed); "Compare stats"
compares their figures.

**A playbook with SCM variants and another image.** Steps of a playbook can have SCM variants (`"scm": false` /
`{ … }`, `"platform": "scm" | "panos"`, e.g. `visibility.json`). A release before them does not know these keys: it
passes their values on as arguments ("unsupported argument provided") and runs the steps of both platforms. A playbook
run with another image therefore gets the steps resolved by the viewer for its version (`PLAYBOOK__::platformCommands`
of the viewer's pan-os-php, `playbook.json` in the folder of the run) - every release runs the same plain steps.

**The image id of a run.** With a container runtime the job runner keeps the id of the image a run ran with (`image_id`
of the run) and the id every image has now (data folder `run-images.json`; at its start, after every run and every 5
minutes) - a page of a plug-in sees from it that an image was pulled again since a run (`ViewerPluginPage::imageIds()`).
`ViewerPluginPage::viewerRelease()` is the release the viewer itself is (main, dev, beta, alpha; null: not known).

**Storage.** "Runs and project files" → Storage: what the project uses on the disk - versions, project files, runs, and
of the runs the stage files (a copy of the configuration after every step of a playbook, `stage/`). "Remove stage
files" removes them for the finished runs; the results stay (out.xml, run.log, set commands, exports, stats). API:
`GET …/projects/<pid>/storage`, `POST …/projects/<pid>/storage/stage-files` (permission write).

**Diff view.** "Diff view" at a finished diff run (list of runs; in a matrix of a plug-in the link "diff view" of a
cell with a diff run) opens a tab with the differences by object: grouped by location (shared, device group,
template / vsys, …) and type (address, pre-rulebase/security/rules, …), per object the lines only file2 has (+) and
only file1 has (-), a filter that marks what it finds, and what was compared (two versions / the results of two runs
with their image). The server reads run.log of the run (`DiffLog` of pan-os-php, also the FinalResult of the run);
at most 5000 objects and 300 lines per object are shown, run.log has all. API: `GET …/runs/<jid>/diff-view` (also `inputs`:
what was compared, `filter`: the diff filter file of the run).

**Accept changes of a diff (diff filter).** In the diff view every XPath can be ticked; "Save as diff filter" makes a
new project file of the kind *diff filter* - the filter JSON of `type=diff` (`include`, `exclude`, `added`, `deleted`,
`empty`, `move`, `combinedruleordercheck`; `DiffLog::filterRules()` of pan-os-php): **expected** - an added element
`added`, a removed one `deleted`, a changed value `added` with the new value
(`…/local-deep-learning[text()[contains(.,'enable')]]` - another new value is still reported), a changed larger element
`exclude`; **ignore** - `exclude` (left out of both files). "every name (*)": `entry[@name='x']` becomes
`entry[@name='*']` - the same change in every device group / profile / template. A filter can start from another one
(that file stays as it is). "Run the diff again with it" starts the same diff with `filter=` - what is left is what was
not expected. The filter can be downloaded and used on the command line
(`pan-os-php type=diff file1=… file2=… filter=diff-filter.json`); a diff filter written by hand is uploaded as a project
file (kind "diff filter JSON") and chosen in the form of a diff run.

**Stats compare.** "Compare stats" at a finished run with a stats result (list of runs, when the project has two of them) opens a
tab that compares the figures of two stats runs: per statistics block what differs (A, B, B - A), and folded what only
one of them has. The lists name each run by its version with the note of the version (which run / pan-os-php image
made it). A card "Visibility not 100 %" lists the components that are not 100 % in one of the two runs, with the value
of both. The compare is `StatsCompare` of pan-os-php - the same code as `type=playbook-validation compare-stats-…`.
API: `GET …/projects/<pid>/runs/<jid>/stats-compare?other=<jid>`. A text result file of a run (run.log, JSON, XML,
set commands) opens in a tab as well instead of a download ("Result files"), up to 30 MB. Its search marks what it
finds (text, or a regular expression; match case), Enter / Shift+Enter step from match to match, "only matching lines"
shows just those lines with their numbers in the file and 0 / 2 / 5 / 20 lines of context. A log has quick searches:
errors & warnings, playbook steps, XPath (diff). The address can hold the search (`#p=…&run=…&file=run.log&q=ERROR`);
the run.log of a failed cell of a matrix opens with the search for errors. At most 5000 marks and 20000 lines with
"only matching lines" - the count goes on.

A configuration version opens the same way ("XML" in the list of versions, `#p=<pid>&version=<cid>`: the download of
the version, as text and tree). An **XML** result file (e.g. `out.xml`) has "Text" / "Tree": the tree opens and closes the first 10 levels (tag with
its `name`, an element of one value in one line), "open to level 1 - 10"; below level 10 the XML of the element as text;
an element with many children draws them 500 at a time; "open to level" opens at most 3000 elements at once (the upper
levels first - the others by a click). An **HTML** result file (`exportToExcel`, `exportSPtoHTML`,
`exporttoHTML`, …) is shown in the tab in a frame with a sandbox - `GET …/runs/<jid>/view/<file>.html`:
`Content-Security-Policy: sandbox allow-scripts` (an origin of its own: no cookies, no API, no access to the viewer),
no network (`connect-src 'none'`, nothing loaded from outside), framed only by the viewer - and answered only for a frame (`Sec-Fetch-Dest: iframe`; alone in a tab the file would be the
top document and its script could send the tab anywhere: 403). The HTML exports of pan-os-php bring everything in the file (inline scripts and styles).

**A run with another image.** A run can use another pan-os-php image - e.g. the same playbook with an older release,
to compare the results (playbook run per release, "Result as new version", then a diff run between the two versions).
The user chooses a **name** from the list of the installation (`PANOSPHP_VIEWER_CONTAINER_IMAGES`); empty = the image
of the viewer. Where:

* the built-in run types **stats** and **playbook**: field "pan-os-php image" of the Runs card (shown when the
  installation lists images; API: `image` in the request of the run)
* a run type of a plug-in with one field of kind `image`
  (`array( 'name' => 'release', 'kind' => 'image', 'label' => 'Release' )`)

* A request, a job and a plug-in only ever hold the name (`ViewerPluginRun::image()` gives it to the plug-in, e.g.
  for the name of a result file). The image behind a name is known to the job runner alone and comes from the setting
  of the administrator - nobody can start an image that is not in the list.
* Everything else of the run stays as it is: no network, read-only project, own folder, limits, the same arguments.
* The run does not pull: the image must be on the computer (`./panosphp-viewer update` pulls the listed images).
* The other image is another pan-os-php version: it may not know an argument or an action the viewer of today
  builds. The run then fails with the message of that pan-os-php - the plug-in decides which arguments it sends.
* Without one container per run there is only one pan-os-php: a run that names an image fails and says so.

**Viewer itself in containers (Docker).** Three services with the same data volume: web (`api.php`), service (`bin/service.php`), job runner (`bin/jobs.php`). Only the job runner gets the Docker socket (`/var/run/docker.sock`) and the `docker` client; web and service get neither. Who controls the socket controls the host - that is why it stays in the one process that builds the call from fixed parts and takes no request from the network. The run containers are started by the Docker of the host, so `PANOSPHP_VIEWER_CONTAINER_DATA` must be the volume name (as `docker volume ls` shows it, with the compose project prefix) or the host path of the data directory, not the path inside the job runner.

**Checked (Sven, 2026-11-20):** stats and playbook runs in containers with Docker Desktop on macOS, data in the volume (`volume-subpath`), result files readable by the viewer. **Not checked yet:** Docker Engine on Linux (group of the socket, file owner), a host path instead of a volume, Podman. The repository test (`tests/test_config_viewer_container.php`) uses a stand-in `docker` program. The interactive workers (`bin/worker.php`) are not in containers yet.

## Example: a playbook run from a script

`examples/viewer-playbook-run.sh` (needs `curl`, `jq`): log in → new project → upload a Panorama / firewall XML (and the playbook, when it is a file) → run → download `out.xml` (changed configuration), `set-commands.txt` and `run.log`.

```bash
# predefined playbook of pan-os-php (turned on by an administrator; visibility.json is on by default)
VIEWER_PASSWORD='...' utils/develop/config-viewer/examples/viewer-playbook-run.sh panorama.xml visibility.json [bp.json]
VIEWER_PASSWORD='...' utils/develop/config-viewer/examples/viewer-playbook-run.sh panorama.xml '$$playbook$$/visibility.json'
# an own playbook file (uploaded into the project)
VIEWER_PASSWORD='...' utils/develop/config-viewer/examples/viewer-playbook-run.sh panorama.xml ./my-playbook.json [bp.json]
```

Without the third argument the BP JSON shipped with pan-os-php is used (CLI: no `shadow-bpjsonfile=`). The set commands file is always written (CLI: `outputformatset=`); its name is fixed. Settings: `VIEWER_URL`, `VIEWER_USER`, `VIEWER_PROJECT`, `VIEWER_OUT`. It logs in with user and password because an API token belongs to one existing project; for repeated runs in one project use a token (`Authorization: Bearer`, no CSRF header).

## Plug-ins (interface version 1 and 2)

A plug-in adds to the viewer without changing its code (`lib/ViewerPlugins.php`):

| What | How it shows |
|---|---|
| run types | `POST …/configs/<cid>/<plugin>-<run>/runs`; in the page: the "Runs" card with the fields the plug-in declares (`text`, `location`, `select`, `multi`, `file:<kind>`, `image`: another pan-os-php image by name - see "A run with another image") |
| run types without a version (`'input' => 'none'`) | `POST …/projects/<pid>/<plugin>-<run>/runs` - the input is a project file, the result becomes a version (e.g. a migration); or the input is what the project already has (see "A run that reads the project") and the results are the files of the run (`'result'` is optional) |
| file kinds | files of a project for its runs: `…/files?kind=<plugin>-<kind>`, with a check by the plug-in at upload. JSON, or `'format' => 'raw'` for any file (a 3rd party configuration) with its own size limit (`'max'`, up to 200 MB) |
| result into another project | `POST …/runs/<jid>/save` with `{"project": "<pid>"}` (write permission there): the version's note names the run and the project it comes from |
| playbook step types | pan-os-php types a playbook may use in addition |

A plug-in is a folder `<name>/` with `plugin.php` that returns the description as an array - see `examples/plugins/example/plugin.php` (two run types, one file kind). Folders: `plugins/` in this folder, and the folder named by `PANOSPHP_VIEWER_PLUGINS` (set it for web, service and job runner). `GET meta` → `plugins` lists run types, fields and file kinds; admins also see under Account which plug-ins are loaded and why one was refused.

What a plug-in run can do is limited by the viewer, not by the plug-in:

* The plug-in only builds the pan-os-php arguments, from checked values (`ViewerPluginRun`: `text()`, `location()`, `file()`, `json()`, `out()`). It never gets a path of the server.
* `in=` is always the version of the run; `in=`, `type=`, `projectfolder=` and an `out=` outside the folder of the run are refused. Files come from the same project only. The run itself is a normal run (own folder, own container when configured, no network).
* A run type with `'result' => 'out.xml'` can be taken as a new version; a run never changes a version.
* A description that does not fit (interface version, names, fields) is refused as a whole.

A plug-in is PHP code inside the web part and the job runner - install only what you would install as part of the viewer. `'feature' => '<name>'` marks a plug-in as a licensed feature; `ViewerApp::featureOn()` is the one place for that check and says yes to everything until licences are built ([todo/config-viewer-license.md](../../../todo/config-viewer-license.md)).

**A run that reads the project** (steps that build on each other, e.g. compare two tenants → plan → review page):

* `ViewerPluginRun::roleExport( '<role>' )` - a project with a project type: the JSON export (`type=scm-export`) of the
  newest finished import of the tenant of that role, as the run sees it (read only), e.g.
  `'left=' . $run->roleExport( 'a' )` for `type=scm-compare`. Only an import counts ("Read live" of the SCM tab reads no
  configuration). Refused (409) with what is missing: the project has no such role, the role is not bound to a tenant
  yet, no import of the tenant has its export any more.
* `ViewerPluginRun::result( '<run>', '<file>' )` - a `.json` result file of the newest finished run of another run type
  of the same plug-in (`<run>` as the plug-in declares it, `<file>` with at most one folder: `plan/plan.json`); 409 when
  there is no finished run or it has no such file.
* The job runner checks both again when it takes the run (only `jobs/<run>/scm-export/<TSG>/<time>` with its manifest
  and `jobs/<run>/[<folder>/]<name>.json` of this project; no hidden file or folder). The arguments of the run show
  which import / run it used (`%PROJECT%/jobs/<run>/…`).
* A page shows which import that is: `ViewerPluginPage::roleExport( '<role>' )` - jid, tsg, finished, by, created_at,
  areas; null when there is none. Never a path.

**A run that reaches a tenant** (after a review: dry run, send) - a run type without a version declares

```php
'dry'  => array( 'tool' => '…', 'input' => 'none', 'tenant' => array( 'role' => 'b', 'write' => FALSE ), 'approval' => 'sync/review',
    'args' => function( $run ) { return array( 'plan=' . $run->approvedResult( 'plan/plan.json' ), 'approval=' . $run->approved(), 'out=' . $run->out( 'apply' ) ); } ),
'send' => array( 'tool' => '…', 'input' => 'none', 'tenant' => array( 'role' => 'b', 'write' => TRUE ), 'approval' => 'sync/review',
    'needs' => array( 'run' => 'dry', 'max_age' => 1800 ), 'once' => TRUE, 'args' => … ),
```

* `tenant`: the role (kind scm) must be bound. The run uses the **own SCM key of the person** for that tenant - none:
  refused. Network as for an import (installation, project, the tenant allowed for the user), checked when the run is
  queued and again when it starts. The viewer adds `in=scm-api://<TSG>` itself; the run gets a key store with this one
  entry (removed when it ends, the key taken out of `run.log`) and is the only step with network.
* `'write' => TRUE`: only into a role marked `write`, only with `approval`, write members only, **never by an API
  token**, one such run per project at a time.
* `approval` naming a **review block**: refused unless at least one item is approved. `$run->approved()` is the approval
  as a file - `{schema: pan-os-php-viewer-review-approval, run: {jid, …}, file, sha256 (of the reviewed file), items:
  [ids], approvals: {id: {by, at}}}` as it was when the run was queued; `$run->approvedResult( '<file>' )` a `.json` of
  the run whose result was approved (the plan next to the reviewed file). The tool must check that the approval fits
  the plan it gets.
* `needs`: only after a run of that run type that finished **without an error** for exactly these approvals, started
  by the same person, not older than `max_age` seconds (60 … 86400). `once`: one run of this type per approved result,
  also when it failed.
* `'follows' => '<run>'`: a run that finishes what another run type of the plug-in did (a push after a send). It may
  write (`'write' => TRUE`) without an approval of its own - the run it follows must have one - and is refused until
  a run of that type has ended in the project (done or failed). `$run->result( '<run>', '<file>.json', TRUE )` is the
  file of the newest run of that type that **ended** and has it, also of one that failed (without `TRUE`: the newest
  finished run only). Everything else of a writing run holds: the person's own key, write members, never an API token.
  A plug-in sees that the viewer knows `follows` by `defined( 'ViewerApp::PLUGIN_RUN_FOLLOWS' )`.
* **A file built from a page** - `$run->pageFile( '<page>', function( ViewerPluginPage $page ) { return array( … ); } )`:
  what a page of the plug-in holds in this project (stored values, table rows with their changes, runs and their
  results) as a JSON file for the run. The viewer writes it once per content
  (`plugin-pages/<plugin>-<page>/inputs/<sha256>.json`, at most 1 MB, never changed afterwards) and gives the run
  `%PROJECT%/…` (read only); the callable returns `null` for "no file" and `pageFile()` is `null` then. E.g. the rules
  of a table of the page as the rule file of the tool. A plug-in sees that the viewer knows it by
  `defined( 'ViewerApp::PLUGIN_RUN_PAGE_FILE' )`.
* **A secret store of the plug-in in the project** - `'store' => 'read'` or `'write'` at a run type: files with secrets
  the runs of the plug-in need again and again (e.g. the list of pre-shared keys of a tenant). The run gets them as a
  folder, `$run->store()` (`%JOB%/.secret/store`: plain while the run runs, removed with the hidden folder when it
  ends). `'write'`: what the run leaves there is the store from then on - only when it finishes without an error; no
  file left: no store any more. Kept as **one file encrypted with the key of the installation**
  (`projects/<pid>/plugin-store/<plugin>.sealed`; at most 200 files, 16 MB), next to it the names and sizes
  (`ViewerPluginPage::store()`: saved, run, files - no content). A run with `store` is started by a write member in the
  viewer, **never by an API token**; one run that can change the store at a time. The tool decides what the files are;
  the plug-in writes nothing of them into `run.log` or a result file. A plug-in sees that the viewer knows it by
  `defined( 'ViewerApp::PLUGIN_RUN_STORE' )`.
* A page shows what a run did: `ViewerPluginPage::runJson( <jid of runs()>, '<file>.json' )` (at most 2 MB, any state of
  the run). A cell action of a matrix may ask first: `'action' => array( 'label', 'run', 'confirm' => '…' )`.
* Arguments named `x-tenant-…` / `x-approval…` are the notes of the viewer for the job runner: a plug-in can not give
  them, and they never reach the tool.

**Files of a plug-in in its runs:** a run type can set environment variables for pan-os-php (`'env' => array( 'PANOSPHP_MIGRATION_PARSERS' => '%PLUGIN%/parser' )`; names `PANOSPHP_…`, not `PANOSPHP_VIEWER_…`; `%PLUGIN%` is the folder of the plug-in). With one container per run that folder is mounted read-only at `/plugin`. Actions of a plug-in: `'env' => array( 'PANOSPHP_LOADPLUGIN' => '%PLUGIN%/actions-<type>.php' )` - pan-os-php loads these files as with `loadplugin=` (a licensed package: `ppp://<name>/…`, only when the licence holds its feature).

**Raw data for an HTML result:** a run type can declare exports of the version it ran on - `'exports' => array( 'av' => array( 'title' => 'Antivirus profiles', 'type' => 'securityprofile', 'securityprofiletype' => 'virus', 'fields' => array( 'BestPractice', 'Visibility' ) ) )` (also `ruletype`, `devicetype`, `template`; always `exportToExcel`, every location). The page in the sandbox shows a button per name next to its data and can only send that name (`postMessage`: `hello`, `export`, `open`); the viewer starts the export as "Export as file" does (same checks, tab "Exports"), answers with its state and opens the file in a tab of its own. An export that is there already is used again. No access to the API or the network for the page; outside of the viewer nobody answers and the page hides its buttons (js/run-file.js, `runFileSourceData()`). A page can also hand over a JPEG it made (`save`) - the sandbox may not download, the viewer saves it (`runFileSave()`).

**Install a plug-in that is not in the image (Docker):** put its folder (e.g. `migrationcisco/` with `plugin.php`) into a folder on the host and start with that folder:

```bash
VIEWER_PLUGINS_DIR=/path/to/plugins docker compose -f docker-compose.yml up -d
```

The compose file mounts it read-only into web, service and job runner (`/plugins`) and tells the job runner the host path (`PANOSPHP_VIEWER_CONTAINER_PLUGINS`), so that a run of the plug-in gets its folder. Without Docker: `PANOSPHP_VIEWER_PLUGINS=/path/to/plugins` for web part, service and job runner. Account → Plug-ins shows whether it was loaded.

### Interface 2: pages (data driven)

A plug-in with `'api' => 2` can describe **pages**: a card per page in a project tab of its own (the title of the
plug-in, e.g. "Release validation"; the setting "four eyes" of approvals is in the tab of the members). The viewer draws
them from the description - a plug-in brings no script for the page. Plug-ins of interface 1 keep working.

```php
'pages' => array( 'settings' => array( 'title' => 'Migration settings', 'text' => '…',
    'blocks' => array(
        array( 'name' => 'infra', 'kind' => 'form', 'title' => 'Infrastructure of tenant B',
            'fields' => array(
                array( 'name' => 'subnet', 'type' => 'ipv4-cidr', 'label' => 'Infrastructure subnet', 'required' => TRUE ),
                array( 'name' => 'pools', 'type' => 'list', 'item' => 'ipv4-cidr', 'help' => 'one per line' ) ),
            // value and hint per field; ViewerPluginPage: values( <block> ), scmPa( <SCM tab page>, <endpoint> )
            'defaults' => function( ViewerPluginPage $page ) { … return array( 'subnet' => array( 'value' => null, 'hint' => 'tenant A: …' ) ); },
            // field => message ('' : the form as a whole); runs after the type checks, sees the other blocks of the page
            'check' => function( array $values, ViewerPluginPage $page ) { return array(); } ) ) ) ),
```

| Field type | Stored as |
|---|---|
| `text` (`max` up to 2000), `hostname` (lower case) | string |
| `int` (`min`, `max`), `asn` (1 - 4294967295) | number |
| `ipv4`, `ipv4-cidr` (network address), `ipv6-cidr` (network address, short form) | string |
| `select` (`options` value => label; in a form also a closure `function( ViewerPluginPage $page ) { return array( value => label ); }` - computed when the page is shown and again on Save, at most 500, e.g. the models of PANW data; not in a table), `bool` | string / true, false |
| `list` (`item`: text, ipv4, ipv4-cidr, ipv6-cidr, hostname; at most 500) | list of strings |
| `file` (`kind`: playbook, bp) - a project file of that kind; the form offers the files of the project | file id |
| `images` - pan-os-php images of the installation (`PANOSPHP_VIEWER_CONTAINER_IMAGES`) and `@viewer` (the image of the viewer), a check box each | list of names |

**Matrix blocks** - read only: rows x columns, a state per cell, drawn by the viewer (e.g. configurations x pan-os-php
images of a release validation):

```php
array( 'name' => 'grid', 'kind' => 'matrix', 'title' => 'Runs', 'cells' => function( ViewerPluginPage $page ) {
    return array( 'columns' => array( array( 'key' => '@viewer', 'label' => 'alpha' ) ),
        'rows' => array( array( 'key' => '<cid>', 'label' => 'fw.xml', 'sub' => 'upload' ) ),
        'cells' => array( '<cid>' => array( '@viewer' => array( 'state' => 'ok', 'text' => 'done', 'title' => '…',
            'run' => '<jid>', 'files' => array( 'run.log', 'json/debugAPI_string.json' ) ) ) ) );
} ),
```

`state`: none, ok, warn, fail, running, old. `run` must be a run of the project, `files` plain names of its result files
(they open in a tab); at most 30 columns, 2000 rows. A row or column the plug-in does not list is not shown. A cell and
a row can have `at` (a time, seconds since 1970): the viewer shows it in the time of the browser. A cell can have
`compare` (two runs of the project with a stats result): a link "stats" opens "Compare stats" of the two in a tab.

**A matrix as an overview.** cells() can return `overview` - `array( 'result' => '<key of the column with the result of a
row>', 'rows' => 'configuration', 'labels' => array( 'warn' => 'changed', … ) )`: the page then shows how many rows are ok /
changed / failed / running / open (a click shows only these), one line per row with its result first and only a sign and
a short word per cell (`short` of the cell; not given: its `text`, nothing for ok), and only the actions that have
something to start. A click on a row opens it: every cell in full with its time and files, then `details` of the row -
`array( array( 'title' => '…', 'state' => 'warn', 'text' => '…', 'lines' => array( … ) ), … )` (at most 40, 100 lines
each). A row with a failed cell counts as failed. A **form block** with `'folded' => TRUE` is folded once it is saved
(settings that are set once).

**A matrix as a report file.** With an overview, cells() can return `report` - `array( 'title' => '…', 'release' => '…',
'facts' => array( 'label' => 'text' ), 'sections' => array( array( 'title', 'text', 'columns' => array( '…' ), 'rows' =>
array( array( 'state' => 'warn', 'cells' => array( … ) ) ) ) ) )` (text only): the page offers "Download report", `GET
…/pages/<plugin>-<page>/blocks/<matrix>/export?format=html`. One HTML file (`lib/ViewerMatrixReport.php`) that works
without the viewer and loads nothing: date, release, counts, table, one section per row (up to 5000 lines per detail), the
tables of the plug-in. For a review it has check boxes, remarks and "Save reviewed report", which writes a copy of the
file with the marks.

**Settings templates of a form, per user.** A form block with `'presets' => TRUE` offers "My templates": the saved values
of the form with the content of their project files (fields `file`: playbook, BP JSON; more files with `'presetFiles' =>
function( array $values, ViewerPluginPage $page ) { return array( '<fid>', … ); }`) - to be used in any project of this
user with the same page. Load: a file the project has (kind, name, content) is used, another one is added to the project
files (checked as an upload); images the installation does not have are left out and named; then every check of the
form. Export / import: one JSON file, for another user or another installation. A template is personal (deleted with the
user, no API token); at most 50 per form, 200 files and 8 MB each. Routes below `…/pages/<plugin>-<page>/blocks/<form>/`:
`presets` GET, POST `{name, replace}`; `presets/import` POST (multipart, `file`); `presets/<sid>` GET (the file), POST
(load), DELETE.

**Starting runs from a matrix.** A cell can have `action` - `array( 'label' => 'start', 'run' => array( 'type' =>
'playbook', 'cid' => '<cid>', 'values' => array( … ) ) )` - and cells() can return `actions` for the block -
`array( array( 'name' => 'missing', 'label' => 'Generate what is missing', 'title' => '…', 'runs' => array( <run>, … ) ) )`.
A run is a run type of the viewer with the version and the values its form sends (playbook: playbook, then, bp, image;
diff: run1, run2, setcommands; …). The browser gets the labels and how many runs an action starts, never the runs:
`POST …/pages/<plugin>-<page>/blocks/<block>/run {action}` or `{row, column}` - the viewer computes the matrix again and
starts what it offers now, each run as from the list of runs (the rights of the user, every check of the run type).
Answer: `started` (run ids), `waiting`, `not_started`, `errors`. When the queue of the project is full (20 queued /
running runs), a playbook, stats or diff run waits - state `waiting`, checked like any other run, at most 2000 per
project - and the job runner queues it as soon as there is room (a waiting run can be cancelled); another run type is
not started. A run started from the list of runs is refused as before when the queue is full. A cell that has its run
by now offers nothing (409). While a cell is running the viewer draws the page again every 10 seconds. A cell whose run
is a finished diff run gets the link "diff view".

An action can **delete** runs instead: `array( 'name' => 'cleanup', 'label' => '…', 'delete' => array( '<jid>', … ) )` -
the viewer deletes each finished one as "Delete" in the list of runs (the rights of the user; an open run is kept, an id
of no run of the project is ignored) and asks before. An action can **save project files**:
`array( 'name' => 'filters', 'label' => 'Save as diff filters', 'files' => array( array( 'kind' => 'difffilter', 'name' =>
'validation-alpha.json', 'json' => array( … ) ), … ) )` (at most 20; `json` null removes the file) - the plug-in only
describes the content, the viewer writes it as an upload is written (write permission, a member without limits, the
check of the kind: `difffilter` - the filter JSON of type=diff, `playbook`, `bp`, a JSON kind of a plug-in) and
replaces the project files of the same kind and name (a new file id: a run that used the old one can tell); it asks
before. Answer: `saved`, `removed`, `files` (fid, kind, name), `errors`. cells() can return `note` - a text shown above the matrix. A
form field `file` offers the files of its kind with the time of their upload (an upload is always a new file: two
can have one name).

**A column shown line by line** (`'lines' => TRUE`, a `list` or `text` column that is not editable): one entry (or line
of the text) per line - in the table the first 8, every line under "details" (e.g. the XML changes of a configuration).

**A table that keeps its rows** (`'keep' => TRUE`): a saved row is stored with its other (not editable) columns as
well, and `values( '<block>' )` has them - the plug-in can give the row again when its own source does not have it any
more (e.g. an accepted rule whose change does not come up any more because a diff filter leaves it out). A row the
plug-in does not give is dropped at the next save, as before.

**What a page reads of the project** (`ViewerPluginPage`, read only): `runs()` - newest first, at most 1000: jid, type,
cid (the version), image (name; null: the image of the viewer), state, created / started / finished, error, has_stats,
has_result, saved, and for a playbook run `playbook` (file id or `predefined:<name>`), `then`, `bp` (file ids);
`versions()` - cid, name, note, created, size, from_run (the run whose result it is; null: uploaded / imported),
platform (`panorama`, `firewall`, `scm`, `unknown` - from the XML as pan-os-php tells it, found once per version);
a finished playbook run with `"continue-on-error": true` has `failed_steps` in `runs()` (step, command, exit code of each
failed step - from `playbook-failed-steps.json` of the run; empty: none failed);
`files()` - fid, kind, name, size, created; `images()` - `@viewer` and the names of the installation.
A run also has `image_id` (the id of the image it ran with; null: not known), a diff run `run1` / `run2` (the two run
results it compared) or `other` (the other version), `diff`: `PASS` / `FAIL` (the FinalResult of type=diff) and
`diff_hash` (fingerprint of its differences - the same differences in another diff run, the same hash); every finished
run `panosphp` (the pan-os-php version from its run.log, e.g. `2.1.62`). These are read once and kept with the run.
`imageIds()` - name => the id of the image now (null: not known); `statsCompare( <jid>, <jid> )` - the figures of two
runs with a stats result compared (`StatsCompare::compare()`: equal, same, changed, only_a, only_b, blocks, …);
`notFull( <jid> )` - the visibility not 100 % of a run (block, name, group, value; the exclusions of
compare-stats-not-100); `stats( <jid> )` - the figures of a run, every statistics block as one level (header =>
name => value, nested names with ` / `: `address objects / total`, `security rules`). Null for a run that is no
stats run of the project. They are kept in the hidden folder
of the run (`.cache/`, not a result file): the stats result of a finished run does not change, a page computes them once.
`panwData( <source>, <filter> )` - the rows of a source of PANW data as the tab shows them (columns, rows, total, meta,
choices of its filters; at most 500 rows; product-comparison: `array( 'products' => 'pa-3440,pa-3050' )`), the data
of the installation, else of the image; null for a live source (Threat Vault), an unknown one or no data.
`diffEntries( <jid> )` - the differences of a finished diff run as the diff view has them (`DiffLog`): final, count,
truncated, entries (xpath, lines `+…` / `-…`, lines_cut); null for a run that is no finished diff run of the project; kept
in `.cache/diff-entries.json` of the run.

**Reports** (`'kind' => 'report'`, read only): the plug-in builds sections from the data of the viewer, the viewer
draws them - a plug-in brings no script. `'report' => function( ViewerPluginPage $page, ViewerPluginContext $ctx )`
returns `summary` (name => value), `notes`, `options` (of the select fields of actions: name => value => label) and
`sections` - each `title`, `text`, `facts` (label / value), `table` (`columns` key => label, `rows`; a row may have
`_class` bad / warn / ok / muted), `notes`. A value is a text or `array( 'text', 'href', 'title', 'class', 'download',
'licences' )`: `href` only `https://…` or `#…` (a page of the viewer; others are dropped), `download` (`kind` software /
dynamic, `content`, `file`, `version`: the download button of the Updates page of the support portal), `licences`
(`csp`, `serial`, `at`: Fetch / Zip of the licence files of a device). `'actions' => array( '<name>' => array( 'label',
'title', 'confirm', 'key' => 'panos', 'fields' => array( '<name>' => '<label>' ), 'call' => function( $page, $ctx,
array $values ) ) )` - a button; `key` => panos: the user picks one of his API keys and the plug-in may run read-only
operational commands (`$ctx->panosOp( '<show>…</show>' )`, only to hosts allowed for him) - it never gets the key; the
answer `message` is shown. `'formats' => array( 'html', 'csv', 'json' )` with `'export' => function( $page, $ctx,
string $format )` (array name, body; null: nothing yet) - the report as a file (an attachment, sandboxed). Routes:
`POST …/pages/<plugin>-<page>/blocks/<block>/action {action, kid, values}`, `GET …/blocks/<block>/export?format=`.

**What a report reads** (`ViewerPluginContext`, for the user who looks at the page): `project()` (pid, name, platform;
null: a global page), `user()`, `supportStore()` (his copy of the support portal: PanwSupportStore), `panwDir( $source )`
(the folder of cached PANW data), `panwLive( $source, $in )` / `signedIn( $source )` (live queries with his sign-in),
`projects()` / `projectConfig( $pid )` (the newest version of a project he can read: cid, name, platform, file - to
read), `keys( $pid )` (his API keys: kid, label, target, port, project - never the key), `key()` (the key picked for
an action), `state( $name )` / `setState( $name, $data )` (JSON of the plug-in per user). Not with an API token.

**Global pages** (`'scope' => 'global'`, report blocks only): no project - `'params' => array( '<name>' => '<pattern>' )`
come with the address (`#page=plugin&key=<plugin>-<page>&<params>`; `GET plugin-pages/<plugin>-<page>?<params>`,
`…/blocks/<block>/action`, `…/blocks/<block>/export`), checked against their pattern. `'anchor'` names where the viewer
links to the page: `support-device` (params csp, serial: serial number / model in PANW data, Support portal, Devices),
`support-account` (param csp: a button next to the devices of a CSP account).

**Table blocks** - rows of the plug-in (e.g. every MU IP pool, every tunnel), some columns editable; stored are the
changes per row, the value of the plug-in stays visible below a changed cell:

```php
array( 'name' => 'pools', 'kind' => 'table', 'title' => 'MU IP pools', 'key' => 'location',
    'columns' => array( array( 'name' => 'location', 'type' => 'text' ),
        array( 'name' => 'pool', 'type' => 'ipv4-cidr', 'edit' => TRUE ), array( 'name' => 'dns', 'type' => 'list', 'item' => 'ipv4', 'edit' => TRUE ) ),
    'rows' => function( ViewerPluginPage $page ) { return array( array( 'location' => 'germany-central', 'pool' => '10.20.0.0/16', 'dns' => array() ) ); },
    // the rows with the changes: key => column => message (or key => message, '' => message)
    'check' => function( array $rows, ViewerPluginPage $page ) { return array(); } ),
```

`key` names the column that identifies a row (not editable); at most 5000 rows, 50 columns. `ViewerPluginPage::rows(
<block> )` gives another block the table with its changes.

API: `GET …/projects/<pid>/pages/<plugin>-<page>` (blocks, stored values, defaults, table rows - never the callables),
`PUT …/projects/<pid>/pages/<plugin>-<page>/blocks/<block>` `{values}` for a form, `{rows: {<key>: {<column>: value}}}`
for a table (only rows sent change; the value of the plug-in again removes the change) - write; 400 with `fields` =
field (form) / `<key>/<column>` (table) → message. Values are stored with the project
(`plugin-pages/<plugin>-<page>/<block>.json`, with user and time); the audit log gets the route, not the values.

**Approval blocks** - the areas of a plan (the result file of a run type of the plug-in) approved or rejected one by
one; a run type with `'approval' => '<page>/<block>'` starts only when every area of the newest plan is approved:

```php
'runs' => array(
    'plan'  => array( 'tool' => '…', 'args' => function( $run ) { return array( …, 'out=' . $run->out( 'plan.json' ) ); } ),
    'apply' => array( 'tool' => '…', 'approval' => 'review/plan',
        'args' => function( $run ) { return array( 'plan=' . $run->approved(), … ); } ) ),     // a copy of the approved plan
'pages' => array( 'review' => array( 'blocks' => array(
    array( 'name' => 'plan', 'kind' => 'approval', 'run' => 'plan', 'file' => 'plan.json',
        // the areas of the plan: id, title, summary, count
        'areas' => function( $plan, ViewerPluginPage $page ) { return array( array( 'id' => 'infra', 'title' => 'Infrastructure', 'count' => 2 ) ); } ) ) ) ),
```

* The plan is the result file of the newest finished run of `run`; decisions are bound to that run **and** its content
  (sha256) - a new plan starts without decisions.
* `PUT …/blocks/<block>` `{decisions: {<area>: {decision: approve|reject|clear, note}}}` (write members).
* **Four eyes** per project (owner: `PUT …/projects/<pid>/approvals {four_eyes}`, in the page: tab Plug-ins): the person
  who started the plan run can reject, not approve.
* The run that needs the approval gets a copy of exactly the approved plan (`ViewerPluginRun::approved()`,
  `plugin-pages/<page>/approved/<sha256>.json`); without all areas approved: 409.


**Review blocks** - the single items of the result of a run (the operations of a plan), each with before / after and
approved or not by a person. Where an approval block decides on whole areas, a review decides item by item; the viewer
draws everything from the data of the plug-in:

```php
'pages' => array( 'sync' => array( 'blocks' => array(
    array( 'name' => 'review', 'kind' => 'review', 'run' => 'plan', 'file' => 'plan/review.json',   // a .json of the run
        'items' => function( $data, ViewerPluginPage $page ) { return array(
            'head' => array( array( 'label' => 'Target', 'value' => 'TSG …', 'sub' => 'export …' ) ),
            'items' => array( array( 'id' => 'op-0001', 'group' => array( 'remote-networks', 'ike-gateways' ),   // area, group
                'title' => 'gw-1', 'badge' => 'update', 'tone' => 'change',          // tone: add | change | remove
                'text' => 'changed: subnets', 'needs' => array( 'op-0002' ),          // approved together with what it needs
                'locked' => null,                                                     // a text: can not be approved, and why
                'notes' => array( '…' ),
                'fields' => array( array( 'name' => 'subnets', 'before' => array( … ), 'after' => array( … ), 'kept' => FALSE, 'hint' => '' ) ),
                'values' => array( array( 'name' => 'name', 'value' => '…' ) ), 'values_title' => 'New in the target' ) ),   // a new entry
            'excluded' => array( array( 'group' => 'infra / locations', 'badge' => 'create', 'reason' => 'read-only', 'names' => array( … ) ) ),
            'sections' => array( array( 'title' => 'Warnings', 'lines' => array( … ) ), array( 'title' => '…', 'columns' => array( … ), 'rows' => array( … ) ) ) ); } ) ) ) ),
```

* The newest finished run of `run` gives the result; approvals are bound to that run and the content of `file` - a new
  result starts without approvals. Stored per item: who approved it and when (never a value of the result).
* The page: areas and groups to fold, a tick per item / group / area, a filter, lists of plain values with what leaves
  and what comes marked, a kept field, what is not part of the review by reason. Ticks are changes on the page until
  **Save approvals** (`PUT …/pages/<page>/blocks/<block> {plan, approve: [ids], clear: [ids]}`, write members).
* Approving an item approves the items it `needs`; taking an approval back takes back those of the items that need it.
  An item that is `locked`, or needs a locked or missing one, can not be approved. A page drawn for an older result is
  refused (409).
* Four eyes of the project: the person who made the result does not approve it. An API token never approves.
* Limits: 5000 items, 300 fields per item, 4000 characters per value, 500 entries per list (`ViewerApp::REVIEW_…`; a
  plug-in sees by `defined( 'ViewerApp::REVIEW_ITEMS' )` that the viewer knows the block).
* A run type may name a review block as its `'approval'` (see "A run that reaches a tenant"): it starts with at least
  one approved item and gets the approval as a file.

**Project types** - a project with roles, each bound to its own device / tenant (e.g. a tenant migration: source and
target SCM tenant in one project); pages can belong to project types:

```php
'projectTypes' => array( 'tenant-migration' => array( 'title' => 'SCM tenant migration', 'roles' => array(
    'source' => array( 'title' => 'Tenant A (source)', 'kind' => 'scm' ),
    'target' => array( 'title' => 'Tenant B (target)', 'kind' => 'scm', 'write' => TRUE ) ) ) ),
'pages' => array( 'settings' => array( 'projectTypes' => array( 'tenant-migration' ), 'blocks' => … ) ),
```

* A project type can have no roles (`'roles' => array()`): its projects read from no device / tenant of their own (e.g.
  a release validation on uploaded configurations) and are bound as a project without a type.
* The owner sets the type (`PUT …/projects/<pid>/type {type: <plugin>-<type> | null}`, in the page: project header)
  while the project has read nothing from a device / tenant yet; it stays once a role is bound.
* Import, SCM tab read live and egress IPs take the role bound to the tenant / device of the key; a free role is
  chosen for a new one (`role` in the request, "Role" in the page) and bound when the run is done. One tenant for one
  role only. Keys and egress files are offered / taken only for the tenants of the roles (or a free role).
* Writing (e.g. an upload into an SCM tenant): only into a role with `'write' => TRUE` (`ViewerApp::writeAllowed()`).
* The plug-in reads the roles: `ViewerPluginPage::role( <role> )` (name, title, kind, write, target),
  `scmPa( <page>, <endpoint>, <role> )` (the newest state of the tenant of that role), `roleExport( <role> )` (the
  newest import of the tenant of that role); a run gets that export with `ViewerPluginRun::roleExport( <role> )`.
* The administrator releases the binding of all roles (Release binding), as for a project without a type.

**Sensitive files** (e.g. the PSK list of a customer):

* A run field `'kind' => 'secret'`: the file is uploaded for this run only - `POST …/projects/<pid>/secret-uploads`
  (multipart `file`, write members, not with an API token) gives a token (kept for the user who uploaded it, one hour),
  the token is the value of the field. When the run is queued the file moves into the hidden folder of the run
  (`%JOB%/.secret/<field>`, `ViewerPluginRun::secret( <field> )`); it is removed when the run ends. Never a project
  file, never in the result files / support file, never in the audit log.
* Sensitive results: a run writes them into `%JOB%/.sensitive/`. `GET …/runs/<jid>` lists them under `sensitive`
  (write members, not with a token); `GET …/runs/<jid>/sensitive/<name>` downloads one **once** - it is removed then
  (the download is in the audit log). Not downloaded: removed after `PANOSPHP_VIEWER_SENSITIVE_DAYS` (default 7).
* The plug-in writes no secret into run.log or a normal result file.

A raw file is not given to members limited to types / locations. **Not yet:** own PHP code of a plug-in inside the run (today a run is one pan-os-php call), own API routes, a result page from a JSON of the run (estimate of a migration), a link between projects that offers a newer import, encrypted plug-ins. In Docker a plug-in folder must be mounted into `web`, `service` and `jobs` (not in the compose file yet).

## Licence and licensed plug-ins

Basic is everything without a licence. Licensed plug-ins (e.g. migration) are delivered as encrypted packages `<name>.ppp`: put the file into the plug-in folder (`VIEWER_PLUGINS_DIR` / `PANOSPHP_VIEWER_PLUGINS`) and install the licence under Account → Licence (admin; paste the text or choose the file). Account → Plug-ins shows each package as on or locked, with the reason (no licence, feature missing, licence ended, key of this release missing, clock set back).

* The licence is signed (Ed25519) by the maker; the public keys pan-os-php trusts are in `lib/resources/license/keys.json`, withdrawn licence ids in `lib/resources/license/revoked.json` (ship with every release - the way to withdraw without an online check).
* A package is decrypted only in memory (`ppp://<name>/…`); its key is in the licence, a new key per release - a licence that is not renewed does not open newer releases.
* After the end date: 14 days grace (default), then the packages are locked. Basic and all data stay.
* The licence is stored in the data directory (`license.txt`); `GET license` shows it without keys; the audit log notes the change, not the text.
* What it does not do: stop a customer who changes pan-os-php on his own computer. It does stop everyone without a licence from having the code at all.

Licences and packages are made with the licence tool in the private repository (`license/license.php`).
