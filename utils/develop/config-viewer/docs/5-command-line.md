# Command line

On the computer the viewer runs on, in the folder of `panosphp-viewer`:

| Command | What it does |
|---|---|
| `./panosphp-viewer start` | start; the first time: questions (port, HTTPS) and the one-time code |
| `./panosphp-viewer stop` / `restart` | stop (data stays) / restart |
| `./panosphp-viewer status` | containers, address, licence, plug-ins |
| `./panosphp-viewer logs [web\|service\|jobs\|proxy]` | the last lines of the log |
| `./panosphp-viewer setup` | the questions again, then `restart` |
| `./panosphp-viewer update [--now]` | newer version (from the internet, or `images.tar.gz` of an air-gap bundle) - maintenance mode meanwhile: waits for the runs that run (`--now`: does not wait), the queue goes on after the update; an administrator can do the same in the browser: [Version and update](12-update.md) |
| `./panosphp-viewer maintenance [on [reason] \| off \| status \| wait]` | maintenance mode: no new runs from the queue (they wait), the runs that still run; `off`: the queue goes on - [Maintenance mode](12-update.md#maintenance-mode) |
| `./panosphp-viewer diagnostics [note]` | why runs wait, is the job runner alive, maintenance / update / offline, disk - shown in the terminal, and `diagnostics-<date>Z.tsf` for the support (encrypted, with `docker compose ps` and the last log lines of the containers); works also when the web part or the job runner does not run - [Diagnostics](8-support-file.md#diagnostics-when-runs-wait-or-nothing-happens) |
| `./panosphp-viewer user add <name> admin` | the first administrator without a browser - only while there is none |
| `./panosphp-viewer user list` | users |
| `./panosphp-viewer projects <user>` | projects of a user |
| `./panosphp-viewer token list <user> <project>` | API tokens of a project (never the secret) |
| `./panosphp-viewer license [<file>]` | show / install the licence |
| `./panosphp-viewer plugin [<file.ppp>]` | list / add licensed plug-ins |

**Users, passwords, projects and API tokens are changed only in the browser** - by an administrator (Account → Users)
or, for tokens, by the user in the project. Whoever can run commands on this computer can not reset a password or make
himself an administrator. A try is refused, written into the audit log and shown to the administrators after their
next login.

Large configurations: the memory of one run is `VIEWER_RUN_MEMORY` in `.env` (default `2g`, e.g. `VIEWER_RUN_MEMORY=6g`;
also `VIEWER_RUN_CPUS`, `VIEWER_RUN_TIMEOUT` in seconds), then `./panosphp-viewer restart`. How many runs at the same
time: `VIEWER_RUN_PARALLEL` (1-16, default 2) - `VIEWER_RUN_CPUS` is for **one** run, not the number of runs. How much for many users: [Many users: CPU and memory](10-capacity.md). `./panosphp-viewer status`
shows the limits the viewer really uses.

Settings are in `.env` next to the script, plug-ins in `plugins/`. All data (users, projects, versions, licence) is in
the Docker volume `panosphp-viewer-data` - `stop` and `update` keep it.
