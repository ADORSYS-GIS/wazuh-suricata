#!/bin/bash
# =============================================================================
# Suricata log rotation (copy and truncate)
#
# Suricata appends to eve.json, fast.log, stats.log and suricata.log for as
# long as it runs. Nothing else limits them, so on a laptop they grow until
# the disk is full. This script is run every hour by launchd (macOS) or a
# systemd timer or cron (Linux), installed by install.sh.
#
# For each log that is larger than the limit it keeps one compressed copy of
# the content (<name>.1.gz) and then empties the file in place. Suricata keeps
# its file handle and goes on appending, so it does not need a restart or a
# signal, and the Wazuh agent sees a truncated file and reads on from the
# start.
#
# A log that has already grown far past the limit is emptied without a copy:
# compressing tens of gigabytes on a disk that is nearly full would make
# things worse.
#
# Environment:
#   SURICATA_LOG_DIR             log directory
#                                (default /opt/wazuh/suricata/var/log/suricata)
#   SURICATA_LOG_MAX_BYTES       rotate a log at this size (default 100 MiB)
#   SURICATA_LOG_COPY_MAX_BYTES  largest log that still gets a compressed copy
#                                (default 4 x SURICATA_LOG_MAX_BYTES)
# =============================================================================

set -u

LOG_DIR="${SURICATA_LOG_DIR:-/opt/wazuh/suricata/var/log/suricata}"
MAX_BYTES="${SURICATA_LOG_MAX_BYTES:-104857600}"
COPY_MAX_BYTES="${SURICATA_LOG_COPY_MAX_BYTES:-$((MAX_BYTES * 4))}"
LOG_NAMES="eve.json fast.log stats.log suricata.log"

file_size() {
    # BSD stat (macOS) first, GNU stat (Linux) second.
    stat -f %z "$1" 2>/dev/null || stat -c %s "$1" 2>/dev/null || echo 0
}

rotate_one() {
    local file="$1" size
    [ -f "$file" ] || return 0
    [ -L "$file" ] && return 0
    size=$(file_size "$file")
    case "$size" in ''|*[!0-9]*) return 0 ;; esac
    [ "$size" -ge "$MAX_BYTES" ] || return 0

    if [ "$size" -le "$COPY_MAX_BYTES" ]; then
        if gzip -c "$file" > "$file.1.gz.tmp" 2>/dev/null; then
            mv -f "$file.1.gz.tmp" "$file.1.gz"
        else
            rm -f "$file.1.gz.tmp"
        fi
    else
        rm -f "$file.1.gz" "$file.1.gz.tmp"
    fi

    : > "$file"
    echo "rotated $file ($size bytes)"
    return 0
}

[ -d "$LOG_DIR" ] || exit 0

for name in $LOG_NAMES; do
    rotate_one "$LOG_DIR/$name"
done

exit 0
