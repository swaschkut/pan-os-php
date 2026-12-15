# SSH console

The tab **SSH** opens an SSH session on a **firewall or Panorama** in the browser. Every key goes as it is to the CLI
of the device - the device itself answers and completes:

- **Tab** and **?** complete commands and show the help of the CLI
- **configure** switches to configuration mode (`set`, `edit`, `top`, `show`, `commit`, …), **exit** goes back
- **Ctrl-C**, the arrow keys (command history), Home / End, the pager (`--more--`, space / q)
- Panorama: `set system setting target …` and every other command

Nothing of the CLI is rebuilt by the viewer: what works in your own SSH client works here.

**Changes are made on the device at once.** In configuration mode you change the candidate configuration of the
device, `commit` makes it running - as in your own terminal. There is no dry run and no approval as for the runs of a
project (see [6-import-from-devices.md](6-import-from-devices.md)): the console is for a person, never for automation
(an API token and MCP can not use it).

## Connect

1. **Login** - a saved **SSH login**, or **new login …**: host name / IP address, port (default 22), user, password,
   optionally a label.
2. **Transcript of this session** (optional) - the output of the session is written to a file only you can see.
3. **Connect**.

A login typed in is **saved for you after a successful login** (Account → My API keys: kind **SSH login**,
`user@host`). The password is stored encrypted, is never shown again and never written to the audit log - only you
can use it. A wrong password saves nothing. You can also add, change or delete SSH logins under **Account → My API
keys**. **Import key store** there takes over the SSH logins and host keys of the command line
(`ssh_<user>@<host>`, `sshhostkey_<host>` - written by `type=key-manager`, `type=ssh-connector`, `url-check lookup=ssh`).

The **viewer** connects to the device, not your computer: the device must be reachable from the viewer and allowed by
the **network rules** of the viewer - the same as for an import (**Account → Network for runs**: allow list, deny
list, own hosts; a request under **Account → Network access and requests**).

### Host key

At the first login to a device (host and port) its host key (SHA-256 fingerprint) is kept for you. When a device
later shows another host key, the viewer does **not** connect and the password is not sent - someone could stand in
between. When the device was replaced on purpose (new hardware, new installation): **Known host keys → Forget**, then
connect again.

## Sessions

- A session keeps running when you go to another tab or reload the page: **SSH** shows your running sessions, a
  click shows the terminal again (the last 512 kB of the output are kept).
- A session ends when the device ends it (`exit`), with **Close session**, or after **30 minutes without a key**
  (reading the output does not keep it open). The device may end it earlier (its own idle timeout).
- At most **3 sessions** per user at a time, **6** for the whole viewer (every open terminal keeps one request of the
  web part waiting - see `VIEWER_WEB_WORKERS` in `docker-compose.yml`, default 8).
- Copy: select the text and Ctrl+Shift+C (Cmd+C on macOS). Paste: Ctrl+Shift+V (Cmd+V).
- The terminal size follows the window.

## Transcripts

With **Transcript of this session** the viewer writes the output of the device (what you see, including the commands
the device echoes) to a file of yours: **Transcripts → Download** / **Delete**. A password the device asks for at a
prompt is not echoed by it and is not in the transcript; a password or hash written into a command line is.

## Administrator

- The console is **on for every user**. **Account → Users**, column **SSH**: switch it off (or on again) per user.
- The network rules apply to every session (checked when it starts).
- Audit log: the start of a session (host, port, user name, saved login, transcript) and its end - never the
  password, never the keys typed.

Settings (environment of the viewer): `PANOSPHP_VIEWER_SSH_MAX` (sessions per user, default 3),
`PANOSPHP_VIEWER_SSH_MAX_TOTAL` (sessions of the viewer, default 6), `PANOSPHP_VIEWER_SSH_IDLE_MIN` (minutes without a
key, default 30).

## Technical

The session runs in a process of its own, started by a service of the viewer (`bin/service.php` →
`bin/ssh-session.php`, phpseclib 3 with a terminal of the size of the window). In Docker this is the container
**ssh** (`php bin/service.php ssh`, network as the container web): the service of the configuration workers has no
network on purpose. An installation from before the SSH console has no container ssh - the console then says so:
an update brings the new `docker-compose.yml` and starts the container - in the browser (**Account → Version →
Update now**) or `./panosphp-viewer update`. Not with `VIEWER_UPDATE_FILES=no` in `.env` (the files of the
installation are kept): then take `docker-compose.yml` of the new version by hand.

The connection starts in the Docker network of the viewer: a device your computer reaches (e.g. a lab VM on a network
of VMware / Parallels / UTM on the Mac) is not always reachable from a container ("Network is unreachable", "No route
to host"). Check from the container: `docker compose exec ssh php -r 'var_dump(@fsockopen("<device>", 22, $e, $s, 5), $s);'`. The browser sends the keys
(`POST ssh/sessions/<sid>/input`) and fetches the output by long poll (`GET ssh/sessions/<sid>/output`). API: see
the route list in `api.php` (routes `ssh…`, session of a person only).
