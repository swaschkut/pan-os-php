#!/bin/bash
# Helper container of an update from the browser (Account, Version: "Update now"; lib/ViewerAppUpdate.php).
#
# The job runner of the viewer starts it from the image it has just pulled, with the docker socket, the folder of the
# installation (same path as on the host) and the folder update/ of the data at /update:
#   1. the files of the installation from this image, as install-viewer.sh does (panosphp-viewer, docker-compose*.yml,
#      docker/Caddyfile) - settings (.env), plug-ins (plugins/) and the data stay. VIEWER_UPDATE_FILES=no in .env: kept.
#   2. ./panosphp-viewer update - the same as on the command line (pulls the images, restarts the viewer, removes the
#      image it replaced; VIEWER_UPDATE_OLD names the image of the viewer before the pull)
# A change of the channel (VIEWER_UPDATE_CHANNEL=<name>): ./panosphp-viewer channel <name> instead of 1. and 2.
# Its output goes to /update/update.log, its exit code to /update/exit (read by the job runner that starts again).
set -u
OUT="${VIEWER_UPDATE_OUT:-/update}"
SRC="${VIEWER_UPDATE_SRC:-/tools/pan-os-php/utils/develop/config-viewer}"   # both: other folders in tests only
FILES="panosphp-viewer docker-compose.yml docker-compose.https.yml docker/Caddyfile"

log() { printf '%s %s\n' "$(date -u '+%Y-%m-%d %H:%M:%S')" "$*"; }

main() {
    local dir="${VIEWER_HOST_DIR:-}" f keep
    [ -n "$dir" ] && cd "$dir" 2>/dev/null || { log "the folder of the installation is not there: $dir"; return 2; }
    [ -f panosphp-viewer ] && [ -f docker-compose.yml ] || { log "$dir is not the folder of an installation (no panosphp-viewer / docker-compose.yml)"; return 2; }
    # the change of the channel (Account, Version; VIEWER_UPDATE_CHANNEL from the job runner): the script of the
    # installation does it - the same as on the command line (checks first; .env, the files, the update, the way back).
    # The job runner waited for the runs (--now) and writes the audit log (VIEWER_CHANNEL_RUNNER).
    if [ -n "${VIEWER_UPDATE_CHANNEL:-}" ]; then
        log "./panosphp-viewer channel $VIEWER_UPDATE_CHANNEL"
        VIEWER_CHANNEL_RUNNER=1 ./panosphp-viewer channel "$VIEWER_UPDATE_CHANNEL" --now < /dev/null
        return $?
    fi
    keep="$(sed -n 's/^VIEWER_UPDATE_FILES=//p' .env 2>/dev/null | tail -1 | tr -d '"' | tr 'A-Z' 'a-z')"
    if [ "$keep" = no ]; then
        log "VIEWER_UPDATE_FILES=no: the files of the installation are kept"
    else
        for f in $FILES; do
            [ -f "$SRC/$f" ] || continue
            if [ -f "$f" ] && cmp -s "$SRC/$f" "$f"; then continue; fi
            mkdir -p "$(dirname "$f")"
            if [ -f "$f" ]; then
                # into the existing file: it keeps its owner (the user who installed it) and mode
                cat "$SRC/$f" > "$f" || { log "could not write $f"; return 3; }
            else
                cp "$SRC/$f" "$f" && chown --reference=panosphp-viewer "$f" 2>/dev/null
            fi
            log "new: $f"
        done
        chmod +x panosphp-viewer
    fi
    log "./panosphp-viewer update"
    ./panosphp-viewer update < /dev/null
}

main >> "$OUT/update.log" 2>&1
rc=$?
log "done (exit code $rc)" >> "$OUT/update.log"
# readable for the viewer (it runs as another user than this helper)
chmod 644 "$OUT/update.log" 2>/dev/null
echo "$rc" > "$OUT/exit.tmp" && chmod 644 "$OUT/exit.tmp" && mv "$OUT/exit.tmp" "$OUT/exit"
exit "$rc"
