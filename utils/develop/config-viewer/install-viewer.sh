#!/usr/bin/env bash
# pan-os-php config viewer - installation with one file (computer with internet; Docker is installed when it is missing).
#
#   curl -fsSL https://raw.githubusercontent.com/swaschkut/pan-os-php/alpha/utils/develop/config-viewer/install-viewer.sh | bash
#   or:  bash install-viewer.sh [folder]
#
# Makes the folder (default ./panosphp-viewer), downloads the start script and the compose files into it, and starts
# the viewer (asks the first time: only this computer, or HTTPS for several users). Run it again to update: the files
# are downloaded again, settings (.env), plug-ins (plugins/) and all data stay.
#
# Docker: the script finds out the system (Linux, macOS, Windows with WSL) and checks the Docker command line, the
# engine, whether this user may use it, and "docker compose". What is missing it installs - after a question (no
# terminal: only with PANOSPHP_INSTALL_DOCKER=yes), without Docker Desktop:
#   Linux / WSL   Docker Engine, CLI and Compose plugin from the repository of Docker (Debian, Ubuntu and derivatives,
#                 Fedora, RHEL, CentOS, Rocky, AlmaLinux; others: the commands are shown), started with the system,
#                 this user in the group docker - needs sudo
#   macOS         Docker CLI, Compose and Colima (the engine in a small Linux VM) with Homebrew
#   Windows       not here: in the Ubuntu of WSL 2 (the script says how)
# Docker that is there already (also Docker Desktop) is used as it is.
#
# Settings:  PANOSPHP_CHANNEL  alpha (default) | beta | dev | main  - branch of the files and tag of the image
#            VIEWER_HTTPS=yes VIEWER_DOMAIN=<name>                  - HTTPS without questions (see panosphp-viewer setup)
#            PANOSPHP_INSTALL_DOCKER=yes | no                       - install missing Docker parts without a question / never
#            PANOSPHP_DOCKER_REPO=<url>                             - a mirror of https://download.docker.com
#            VIEWER_COLIMA_CPUS / VIEWER_COLIMA_MEMORY (GB)        - the VM of Colima (default: half of the Mac)
# Without internet: the air-gap bundle (one file with images, install.sh inside) - ask for it.
set -euo pipefail

CHANNEL="${PANOSPHP_CHANNEL:-alpha}"
case "$CHANNEL" in
    alpha) TAG=alpha ;; beta) TAG=beta ;; dev) TAG=develop ;; main) TAG=latest ;;
    *) echo "install-viewer: PANOSPHP_CHANNEL must be alpha, beta, dev or main" >&2; exit 1 ;;
esac
BASE="${PANOSPHP_VIEWER_BASE_URL:-https://raw.githubusercontent.com/swaschkut/pan-os-php/$CHANNEL/utils/develop/config-viewer}"
DIR="${1:-panosphp-viewer}"

fail() { echo "install-viewer: $*" >&2; exit 1; }
say()  { echo "install-viewer: $*"; }

command -v curl >/dev/null 2>&1 || fail "curl is missing"

# questions need the terminal also when this script comes through a pipe (curl … | bash)
if [ -t 0 ]; then in=/dev/stdin; elif ( exec < /dev/tty ) 2>/dev/null; then in=/dev/tty; else in=/dev/null; fi

# ---------------------------------------------------------------------------------------------------------- Docker
DOCKER_REPO="${PANOSPHP_DOCKER_REPO:-https://download.docker.com}"
OS_RELEASE="${PANOSPHP_OS_RELEASE:-/etc/os-release}"   # (another file: tests only)
VIA_SG=no      # the group docker is new for this user: the commands with "sg docker" until the next login

# the system: OS = linux | wsl | macos | windows | other; for Linux the family of the distribution (debian, fedora, rhel)
detect_os() {
    ARCH="$(uname -m)"
    case "$(uname -s)" in
        Linux)  OS=linux; grep -qi microsoft /proc/version 2>/dev/null && OS=wsl ;;
        Darwin) OS=macos ;;
        MINGW*|MSYS*|CYGWIN*) OS=windows ;;
        *) OS=other ;;
    esac
    DISTRO=""; DISTRO_LIKE=""; DISTRO_NAME=""; CODENAME=""; UBUNTU_CODE=""; DEBIAN_CODE=""; FAMILY=""
    if [ "$OS" = linux ] || [ "$OS" = wsl ]; then
        DISTRO="$(osr ID)"; DISTRO_LIKE="$(osr ID_LIKE)"; DISTRO_NAME="$(osr PRETTY_NAME)"
        CODENAME="$(osr VERSION_CODENAME)"; UBUNTU_CODE="$(osr UBUNTU_CODENAME)"; DEBIAN_CODE="$(osr DEBIAN_CODENAME)"
        case " $DISTRO $DISTRO_LIKE " in
            # Amazon Linux: not in the repository of Docker (its own package: dnf install docker)
            *" amzn "*) FAMILY="" ;;
            *" ubuntu "*|*" debian "*) FAMILY=debian ;;
            *" fedora "*) if [ "$DISTRO" = fedora ]; then FAMILY=fedora; else FAMILY=rhel; fi ;;
            *" rhel "*|*" centos "*) FAMILY=rhel ;;
        esac
    fi
}
# a value of /etc/os-release
osr() {
    [ -r "$OS_RELEASE" ] || return 0
    sed -n "s/^$1=//p" "$OS_RELEASE" | tail -1 | tr -d '"'
}

os_text() {
    case "$OS" in
        linux) printf 'Linux (%s, %s)' "${DISTRO_NAME:-unknown distribution}" "$ARCH" ;;
        wsl)   printf 'Windows - WSL (%s, %s)' "${DISTRO_NAME:-unknown distribution}" "$ARCH" ;;
        macos) printf 'macOS %s (%s)' "$(sw_vers -productVersion 2>/dev/null || echo '?')" "$ARCH" ;;
        windows) printf 'Windows (%s)' "$(uname -s)" ;;
        *) printf '%s (%s)' "$(uname -s)" "$ARCH" ;;
    esac
}

# what is missing: cli (no docker command), podman (docker is podman), engine (not running), permission (this user may
# not use it), compose (no "docker compose"), ok
docker_state() {
    local out
    if ! command -v docker >/dev/null 2>&1; then STATE=cli; return; fi
    if docker --version 2>/dev/null | grep -qi podman; then STATE=podman; return; fi
    if out="$(docker version --format '{{.Server.Version}}' 2>&1)"; then
        VIA_SG=no
    elif printf '%s' "$out" | grep -qi 'permission denied'; then
        # in the group docker already, but not in this login yet
        if [ "$OS" != macos ] && command -v sg >/dev/null 2>&1 && id -nG "$(id -un)" 2>/dev/null | grep -qw docker \
            && sg docker -c 'docker version' >/dev/null 2>&1; then
            VIA_SG=yes
        else
            STATE=permission; return
        fi
    else
        STATE=engine; return
    fi
    if ! docker compose version >/dev/null 2>&1; then STATE=compose; return; fi
    STATE=ok
}

state_text() {
    case "$1" in
        cli) echo "Docker is not installed (no command docker)" ;;
        podman) echo "\"docker\" is Podman here - the viewer needs Docker" ;;
        engine) echo "the Docker engine is not running" ;;
        permission) echo "this user may not use Docker (group docker)" ;;
        compose) echo "\"docker compose\" (Compose plugin) is missing" ;;
    esac
}

# root: the commands as they are; else with sudo (PANOSPHP_SUDO: a stand-in, tests only)
as_root() {
    if [ "$(id -u)" = 0 ]; then "$@"; else "${PANOSPHP_SUDO:-sudo}" "$@"; fi
}

# ask before installing: PANOSPHP_INSTALL_DOCKER=yes (no question) / no (never); without a terminal: no
want_install() {
    local a=""
    case "$(printf '%s' "${PANOSPHP_INSTALL_DOCKER:-}" | tr 'A-Z' 'a-z')" in
        yes|y|1|true) return 0 ;;
        no|n|0|false) return 1 ;;
    esac
    [ "$in" != /dev/null ] || return 1
    printf 'install-viewer: %s - do it now? [y/N] ' "$1"
    read -r a < "$in" || true
    case "$a" in y|Y|yes|Yes|j|J|ja|Ja) return 0 ;; *) return 1 ;; esac
}

# Debian, Ubuntu and derivatives (Mint, Pop!_OS, …): the apt repository of Docker
install_debian() {
    local repo code
    # derivatives name the release of Ubuntu / Debian they are built on (Mint: UBUNTU_CODENAME, LMDE: DEBIAN_CODENAME)
    if [ "$DISTRO" = ubuntu ] || [ -n "$UBUNTU_CODE" ]; then repo=ubuntu; code="${UBUNTU_CODE:-$CODENAME}"; else repo=debian; code="${DEBIAN_CODE:-$CODENAME}"; fi
    [ -n "$code" ] || fail "the release of $DISTRO_NAME is not known (VERSION_CODENAME in $OS_RELEASE)"
    as_root apt-get update
    as_root apt-get install -y ca-certificates curl
    as_root install -m 0755 -d /etc/apt/keyrings
    as_root curl -fsSL "$DOCKER_REPO/linux/$repo/gpg" -o /etc/apt/keyrings/docker.asc
    as_root chmod a+r /etc/apt/keyrings/docker.asc
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] $DOCKER_REPO/linux/$repo $code stable" \
        | as_root tee /etc/apt/sources.list.d/docker.list > /dev/null
    as_root apt-get update
    as_root apt-get install -y "$@"
}

# Fedora, RHEL, CentOS Stream, Rocky, AlmaLinux: the dnf repository of Docker
install_rpm() {
    local repo=centos
    [ "$FAMILY" = fedora ] && repo=fedora
    [ "$DISTRO" = rhel ] && repo=rhel
    as_root dnf -y install dnf-plugins-core
    # dnf 5 (Fedora 41 and later) / dnf 4
    as_root dnf config-manager addrepo --overwrite --from-repofile="$DOCKER_REPO/linux/$repo/docker-ce.repo" 2>/dev/null \
        || as_root dnf config-manager --add-repo "$DOCKER_REPO/linux/$repo/docker-ce.repo"
    as_root dnf -y install "$@"
}

linux_packages() {   # linux_packages <packages…>
    case "$FAMILY" in
        debian) install_debian "$@" ;;
        fedora|rhel) install_rpm "$@" ;;
        *) return 1 ;;
    esac
}

# start the engine now and with the system (WSL without systemd: the service script, by hand after a restart)
linux_start() {
    if [ "$(ps -p 1 -o comm= 2>/dev/null)" = systemd ] && command -v systemctl >/dev/null 2>&1; then
        as_root systemctl enable --now docker
    else
        as_root service docker start
        if [ "$OS" = wsl ]; then say "WSL without systemd: Docker does not start with Ubuntu - after a restart: sudo service docker start (or systemd on: help page Installation)"; fi
    fi
}

# this user in the group docker; for the rest of this script "sg docker"
linux_group() {
    local me
    me="$(id -un)"
    [ "$me" != root ] || return 0
    as_root usermod -aG docker "$me"
    if command -v sg >/dev/null 2>&1 && sg docker -c 'docker version' >/dev/null 2>&1; then
        VIA_SG=yes
        say "user $me is in the group docker now - in new logins; until then this script uses \"sg docker\""
    fi
}

linux_manual() {
    say "Docker can not be installed automatically on $(os_text). The steps: https://docs.docker.com/engine/install/"
    say "  then: sudo systemctl enable --now docker; sudo usermod -aG docker \$USER; log in again; this command again"
}

macos_docker() {
    local cpus mem ncpu gb
    command -v brew >/dev/null 2>&1 || fail "Homebrew is missing - install it first (https://brew.sh), then this command again"
    case "$STATE" in
        cli|compose)
            brew install docker docker-compose colima
            # "docker compose" finds the Compose plugin of Homebrew
            mkdir -p "$HOME/.docker/cli-plugins"
            ln -sfn "$(brew --prefix)/opt/docker-compose/bin/docker-compose" "$HOME/.docker/cli-plugins/docker-compose"
            ;;
    esac
    docker_state
    if [ "$STATE" = engine ]; then
        if [ -d /Applications/Docker.app ] && ! command -v colima >/dev/null 2>&1; then
            # Docker Desktop is installed: start it and wait
            say "starting Docker Desktop …"
            open -a Docker
        else
            command -v colima >/dev/null 2>&1 || brew install colima
            ncpu="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"; gb=$(( $(sysctl -n hw.memsize 2>/dev/null || echo 8589934592) / 1073741824 ))
            cpus="${VIEWER_COLIMA_CPUS:-$(( ncpu / 2 > 2 ? ncpu / 2 : 2 ))}"; mem="${VIEWER_COLIMA_MEMORY:-$(( gb / 2 > 4 ? gb / 2 : 4 ))}"
            [[ "$cpus" =~ ^[0-9]+$ ]] && [[ "$mem" =~ ^[0-9]+$ ]] || fail "VIEWER_COLIMA_CPUS / VIEWER_COLIMA_MEMORY: numbers (CPUs, GB)"
            say "starting Colima: $cpus CPUs, $mem GB memory (VIEWER_COLIMA_CPUS / VIEWER_COLIMA_MEMORY)"
            colima start --cpu "$cpus" --memory "$mem" --disk 60
            say "Colima must run whenever the viewer runs: colima start after a restart of the Mac, or with the Mac: brew services start colima"
        fi
    fi
}

ensure_docker() {
    local i what round
    detect_os
    say "computer: $(os_text)"
    if [ "$OS" = windows ]; then
        say "on Windows the viewer runs in WSL 2 (Ubuntu). In PowerShell as administrator: wsl --install -d Ubuntu"
        fail "restart Windows, open \"Ubuntu\" and run this command there (Docker is installed there if missing)"
    fi
    docker_state
    [ "$STATE" = ok ] && return 0
    [ "$STATE" = podman ] && fail "$(state_text podman) (Podman's docker command). Remove podman-docker and run this command again - Docker is installed then"
    say "$(state_text "$STATE")"
    if [ "$OS" = wsl ] && [ "$STATE" = cli ]; then
        say "Docker Desktop for Windows is installed? Then do not install here: switch on its WSL integration for this Ubuntu (Settings, Resources, WSL integration) and run this command again"
    fi
    case "$STATE" in
        engine) what="start the Docker engine" ;;
        permission) what="add user $(id -un) to the group docker (sudo)" ;;
        *) if [ "$OS" = macos ]; then what="install Docker CLI, Compose and Colima with Homebrew (no Docker Desktop)"
           else what="install Docker Engine, CLI and Compose from $DOCKER_REPO (no Docker Desktop; sudo)"; fi ;;
    esac
    if ! want_install "$what"; then
        fail "$(state_text "$STATE") - help page Installation (docs/0-installation.md); without a question: PANOSPHP_INSTALL_DOCKER=yes"
    fi
    # one part after the other (e.g. the engine started, then this user into the group docker) - the answer counts for all
    for round in 1 2 3; do
        case "$OS" in
            macos) macos_docker ;;
            linux|wsl)
                case "$STATE" in
                    cli) linux_packages docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin || { linux_manual; exit 1; }
                         linux_start; linux_group ;;
                    compose) linux_packages docker-compose-plugin || { linux_manual; exit 1; } ;;
                    engine) linux_start ;;
                    permission) linux_group ;;
                esac ;;
            *) fail "$(state_text "$STATE") - install Docker for $(os_text) by hand: https://docs.docker.com/engine/install/" ;;
        esac
        # the engine may need a moment (Docker Desktop, Colima, the service)
        for i in $(seq 1 60); do
            docker_state
            [ "$STATE" = engine ] || break
            sleep 2
        done
        if [ "$STATE" = ok ] || [ "$STATE" = podman ]; then break; fi
        say "$(state_text "$STATE")"
    done
    [ "$STATE" = ok ] || fail "after the installation: $(state_text "$STATE") - help page Installation (docs/0-installation.md)"
    say "Docker: $(docker version --format '{{.Server.Version}}' 2>/dev/null || sg docker -c "docker version --format '{{.Server.Version}}'" 2>/dev/null), $(docker compose version --short 2>/dev/null || echo compose)"
}

ensure_docker

mkdir -p "$DIR/docker" "$DIR/plugins"
cd "$DIR"
echo "pan-os-php config viewer ($CHANNEL) in $(pwd)"

# all files first into a temporary folder: a broken download changes nothing
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
for f in panosphp-viewer docker-compose.yml docker-compose.https.yml docker/Caddyfile; do
    mkdir -p "$tmp/$(dirname "$f")"
    curl -fsSL "$BASE/$f" -o "$tmp/$f" || fail "download failed: $BASE/$f"
done
head -1 "$tmp/panosphp-viewer" | grep -Eq '^#!(/bin/bash|/usr/bin/env bash)$' || fail "the download is not the start script - check the address / proxy"
for f in panosphp-viewer docker-compose.yml docker-compose.https.yml docker/Caddyfile; do
    mv "$tmp/$f" "$f"
done
chmod +x panosphp-viewer

# the image of this channel (kept in .env; an existing .env keeps its own value)
if [ ! -f .env ]; then
    printf 'VIEWER_IMAGE=swaschkut/pan-os-php:%s\n' "$TAG" > .env
    chmod 600 .env
    first=yes
else
    first=no
fi

# the start script; a group docker that is new for this user: with "sg docker" until the next login
viewer() {
    if [ "$VIA_SG" = yes ]; then sg docker -c "./panosphp-viewer $*" < "$in"; else ./panosphp-viewer "$@" < "$in"; fi
}
if [ "$first" = yes ]; then
    viewer start
else
    viewer update
    viewer start
fi

echo
echo "Next time: cd $(pwd) && ./panosphp-viewer start | stop | status | help"
