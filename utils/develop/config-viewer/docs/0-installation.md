# Installation (macOS, Windows, Linux)

The config viewer runs in **Docker**; the viewer and everything it needs come as Docker images. Docker is the
requirement: **without Docker the viewer is not installed.** One command installs and starts the viewer (step 3). When a
part of Docker is missing, the installer names it and **asks before every step** (install packages, start the engine,
add you to the group `docker`, …) and shows the commands of the step. Only `yes` allows a step - Enter, `y`, `no` or
anything else stops the installation: nothing more is changed, the viewer is not installed, and it says what was done
so far and how to set up Docker by hand.

| System | What the installer offers (each step only after your `yes`) |
|---|---|
| Linux (Debian, Ubuntu, Mint, Fedora, RHEL, CentOS, Rocky, AlmaLinux) | Docker Engine, CLI and Compose plugin from the repository of Docker (`sudo`), Docker started with the system, you in the group `docker` |
| Windows | in the **Ubuntu of WSL 2**: as Linux. In Git Bash it only says how to get WSL (step "Windows" below, 1.) |
| macOS | Docker CLI, Compose and **Colima** (the engine in a small Linux VM) with Homebrew; Colima with half of the CPUs and memory of the Mac (`VIEWER_COLIMA_CPUS`, `VIEWER_COLIMA_MEMORY` in GB) |
| other Linux (Arch, SUSE, Amazon Linux, …) | nothing - it names the missing part and the page of Docker |

It checks one part after the other - the `docker` command, the engine running, you may use it, `docker compose` - and
offers only what is missing; a Docker that works (also Docker Desktop) is used as it is, without a question. Without a
terminal (a script): nothing is installed - the viewer is not installed. `PANOSPHP_INSTALL_DOCKER=yes` is the `yes` to
every step given in advance (scripted installations); `PANOSPHP_INSTALL_DOCKER=no` never installs. A mirror of
download.docker.com: `PANOSPHP_DOCKER_REPO=<url>`. Docker Desktop is never installed (licence, see below) - install it
yourself if you want it (A below).

By hand instead - the steps below.

| | macOS | Windows |
|---|---|---|
| 1. Docker | Docker Desktop **or** Colima + Docker CLI | WSL 2 + Docker Desktop **or** WSL 2 + Docker Engine in Ubuntu |
| 2. Check | `docker version`, `docker compose version` in the Terminal | the same in the **Ubuntu** window (WSL) |
| 3. Viewer | `curl … install-viewer.sh \| bash` in the Terminal | the same in the **Ubuntu** window (WSL) |

**Which Docker?** Docker Desktop is the easiest way (an app with a window, updates itself). It is free for personal
use, education, non-commercial open source and small companies (fewer than 250 employees **and** less than
USD 10 million annual revenue); a larger company needs a paid Docker subscription per user - see the
[Docker Desktop license agreement](https://docs.docker.com/subscription/desktop-license/). Without Docker Desktop:
the Docker command line with a free engine - Colima on macOS, Docker Engine in WSL on Windows (below).

---

## macOS

Apple silicon (M1 …) and Intel both work; the images exist for both.

### A) Docker Desktop

1. Download: <https://docs.docker.com/desktop/setup/install/mac-install/> - choose **Apple silicon** or **Intel**
   (Apple menu → About This Mac → Chip / Processor).
2. Open the `.dmg`, drag **Docker** to **Applications**, start Docker from Applications.
3. Accept the terms, sign in or skip, wait until the whale in the menu bar says **Docker Desktop is running**.
4. Memory: Docker Desktop → Settings → Resources - large configurations: **8 GB** memory or more, then
   **Apply & restart**.
5. Docker Desktop must be running whenever the viewer runs (Settings → General → **Start Docker Desktop when you sign
   in** starts it with the Mac).

### B) Without Docker Desktop: Colima + Docker CLI

Colima runs the Docker engine in a small Linux VM; the `docker` command is the normal Docker CLI. Needs
[Homebrew](https://brew.sh) (install it first if `brew` is missing:
`/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"`).

```bash
# Docker CLI, Compose and Colima
brew install colima docker docker-compose

# make "docker compose" find the Compose plugin of Homebrew
mkdir -p ~/.docker/cli-plugins
ln -sfn "$(brew --prefix)/opt/docker-compose/bin/docker-compose" ~/.docker/cli-plugins/docker-compose

# start the engine (CPU, memory in GB, disk in GB) - large configurations: 8 GB memory or more
colima start --cpu 4 --memory 8 --disk 60

# optional: start Colima with the Mac
brew services start colima
```

Colima must be running whenever the viewer runs (`colima status`; after a restart of the Mac without
`brew services`: `colima start`). Change memory later: `colima stop` then `colima start --memory 12`.

### C) Podman Desktop (not checked yet)

Podman Desktop with its Docker compatibility (`/var/run/docker.sock` points to the socket of the Podman machine) is not
checked yet - Docker Desktop or Colima are. Known: the Podman machine has SELinux; the job runner (container `jobs`)
runs with `label=disable` so that it can open the socket (before: `permission denied while trying to connect to the
docker API`, runs stayed queued - `./panosphp-viewer logs jobs`). Something else does not work: `./panosphp-viewer
diagnostics` and the `run.log` of the run tell what.

---

## Windows

The viewer runs in **WSL 2** (Windows Subsystem for Linux) with Ubuntu - with Docker Desktop and without. All commands
of step 2 and 3 are typed in the **Ubuntu** window, not in PowerShell. Windows 10 (version 2004 or newer) or
Windows 11; virtualisation switched on in the BIOS / UEFI (most computers have it on).

### WSL 2 with Ubuntu (both ways)

1. **PowerShell as administrator** (Start → type *PowerShell* → right click → *Run as administrator*):

   ```powershell
   wsl --install -d Ubuntu
   ```

2. Restart Windows when asked. Ubuntu opens and asks for a **user name and password** (for Linux, not your Windows
   password - remember it, `sudo` asks for it).
3. Check in PowerShell: `wsl -l -v` shows **Ubuntu** with **VERSION 2**. Already installed before: `wsl --update`,
   and for an old distribution `wsl --set-version Ubuntu 2`.
4. The Ubuntu window: Start → **Ubuntu** (or Windows Terminal → Ubuntu).

### A) Docker Desktop

1. Download: <https://docs.docker.com/desktop/setup/install/windows-install/> and run the installer; keep
   **Use WSL 2 instead of Hyper-V** switched on. Sign out / restart when asked.
2. Start Docker Desktop, accept the terms, wait for **Docker Desktop is running**.
3. Docker Desktop → Settings → Resources → **WSL integration**: switch on **Ubuntu**, **Apply & restart**.
4. Memory: with WSL 2 Docker Desktop takes the memory of WSL - large configurations: give WSL **8 GB** or more in
   `%UserProfile%\.wslconfig`:

   ```ini
   [wsl2]
   memory=8GB
   ```

   then `wsl --shutdown` in PowerShell and start Ubuntu again.
5. Docker Desktop must be running whenever the viewer runs (Settings → General → **Start Docker Desktop when you sign
   in**).

### B) Without Docker Desktop: Docker Engine in Ubuntu (WSL)

The Docker engine runs inside Ubuntu, started by systemd. In the **Ubuntu** window:

```bash
# 1. systemd in WSL (Ubuntu of "wsl --install" has it on already - check: ps -p 1 -o comm= says "systemd")
printf '[boot]\nsystemd=true\n' | sudo tee /etc/wsl.conf
```

Then in **PowerShell**: `wsl --shutdown`, and open Ubuntu again.

```bash
# 2. Docker Engine, CLI and Compose from the Docker repository (https://docs.docker.com/engine/install/ubuntu/)
sudo apt-get update
sudo apt-get install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}") stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

# 3. start Docker with Ubuntu, and use it without sudo
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
```

Close the Ubuntu window and open it again (the group `docker` counts from the next login). Memory: as in A) step 4
(`%UserProfile%\.wslconfig`).

---

## 2. Check Docker

In the Terminal (macOS) or the Ubuntu window (Windows):

```bash
docker version            # shows "Client" and "Server" - no "Cannot connect to the Docker daemon"
docker compose version    # shows "Docker Compose version v2…"
docker run --rm hello-world
```

| Message | Cause |
|---|---|
| `Cannot connect to the Docker daemon` | Docker Desktop / Colima is not running; WSL without Desktop: `sudo systemctl start docker` |
| `permission denied … docker.sock` | WSL without Desktop: the group `docker` is missing - `sudo usermod -aG docker $USER`, open Ubuntu again |
| `'compose' is not a docker command` | macOS with Colima: the link of step B is missing; WSL: `docker-compose-plugin` is missing |
| `docker: command not found` in Ubuntu | Windows with Docker Desktop: WSL integration for Ubuntu is off (A step 3) |

## 3. Install and start the viewer

```bash
curl -fsSL https://raw.githubusercontent.com/swaschkut/pan-os-php/alpha/utils/develop/config-viewer/install-viewer.sh | bash
```

It names the computer (e.g. `macOS 15.1 (arm64)`, `Linux (Ubuntu 24.04 LTS, x86_64)`), installs what is missing of
Docker (see the top of this page), makes the folder `panosphp-viewer` in the current folder, downloads the images and
starts the viewer; the first time it asks: only this computer, or HTTPS for several users. Then open the address it shows (only this computer:
<http://127.0.0.1:8080/>) - on Windows in the normal Windows browser - and create the administrator with the one-time
code (see [First steps](1-first-steps.md)).
HTTPS: the name, the further addresses (localhost, 127.0.0.1, the IP of the computer) and their certificates -
[HTTPS and addresses](11-https.md).

- **Windows:** run it in the Ubuntu window in the Linux home folder (`cd ~` first), not under `/mnt/c/…`.
- Next time: `cd panosphp-viewer && ./panosphp-viewer start | stop | status | help`.
- Update: the same `curl … | bash` again - settings, plug-ins and data stay.
- Another channel: `curl … | PANOSPHP_CHANNEL=beta bash` - for an installation that exists already see
  [Change the channel of an installation](#change-the-channel-of-an-installation).
- No internet at the computer: the air-gap bundle (one file with the images) - Docker must be installed there as
  above.

### Change the channel of an installation

A channel is a branch of pan-os-php. It decides two things: the files of the viewer (start script, Compose files) and
the image the viewer runs with.

| Channel (`PANOSPHP_CHANNEL`) | Branch | Image |
|---|---|---|
| `alpha` (default) | alpha | `swaschkut/pan-os-php:alpha` |
| `beta` | beta | `swaschkut/pan-os-php:beta` |
| `dev` | dev | `swaschkut/pan-os-php:develop` |
| `main` | main | `swaschkut/pan-os-php:latest` |

**In the browser** (an administrator): Account, Version, "Channel", "Change to beta" - the job runner runs the command
below (help page "Version and update", "Channel").

**With one command** (in the folder of the installation, while the viewer runs) - here to beta:

```
./panosphp-viewer channel beta
```

It pulls the image of the channel and asks it first whether it can read the data of this installation (the data schema
number, see below) - if not, it stops before anything is changed. Then: maintenance mode (the runs that run are
waited for; `--now`: not), `VIEWER_IMAGE` in `.env` (the repository of the installation stays, e.g. a mirror of your
own; only the tag changes), the files of the installation from the new image, the normal update. If the viewer does
not answer on the new channel afterwards, `.env` and the files are put back and the image before is started again.
The change is written into the audit log and shown to the administrators after their next login. Not in the offline
mode and not for an air-gap installation (`images.tar.gz`): there the bundle of the other channel is installed.

**By hand** (an installation whose `panosphp-viewer` does not know `channel <name>` yet, or a viewer that does not
run): the installer writes the image into `.env` only when it makes a new installation; it never changes a `.env` that
is there. So the installation is moved in two steps - here from alpha to beta:

1. In the folder of the installation (`panosphp-viewer`), set the image in `.env`:

   ```
   VIEWER_IMAGE=swaschkut/pan-os-php:beta
   ```

   A `.env` without this line runs the image of alpha: add the line.

2. In the folder above it, run the installer of the new channel (the address and `PANOSPHP_CHANNEL` name the same
   channel):

   ```
   curl -fsSL https://raw.githubusercontent.com/swaschkut/pan-os-php/beta/utils/develop/config-viewer/install-viewer.sh | PANOSPHP_CHANNEL=beta bash
   ```

   It downloads the files of that channel, pulls the image named in `.env` and starts the viewer again
   (`./panosphp-viewer update`, then `start`).

Which channel runs and which ones are available: `./panosphp-viewer channel`, or Account, Version, "Channel" in the
page (administrator).

**Going back to an older channel** (e.g. alpha -> beta): the data keep a schema number of the viewer that wrote them.
A viewer with a smaller number does not open them and says so. `./panosphp-viewer channel <name>` checks this before
it changes anything and refuses; after a change by hand: go back to the channel before (step 1 with its image, step 2
with its channel). The data are not changed by the refusal.

Settings, plug-ins and all data (users, projects, versions, licence - the volume `panosphp-viewer-data`) stay. Only
step 2 without step 1 gives the files of the new channel with the image of the old one. Check afterwards:
`./panosphp-viewer status` names the image, the page shows the version (e.g. `2.1.63.beta`).

A viewer started from a git checkout with `docker compose` (see the README of the viewer): check out the branch and
set `VIEWER_IMAGE` the same way.

---

**Checked:** macOS with Docker Desktop (2026-11-20). **Not checked yet:** the installation of Docker by the
installer on a real system (tested with stand-ins: `tests/test_config_viewer_install.php`), macOS with Colima, Windows (WSL 2 with
Docker Desktop and with Docker Engine), HTTPS for several users on Windows (other computers reach WSL only through
Windows: firewall / port forwarding, or `networkingMode=mirrored` in `.wslconfig`).
