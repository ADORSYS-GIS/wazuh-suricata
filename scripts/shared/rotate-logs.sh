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
LOG_NAMES=("eve.json" "fast.log" "stats.log" "suricata.log")

# Prints the size of a file in bytes, or 0 when it cannot be read.
file_size() {
    local file="$1"
    local size=""
    # BSD stat (macOS) first, GNU stat (Linux) second.
    size=$(stat -f %z "$file" 2>/dev/null) || size=$(stat -c %s "$file" 2>/dev/null) || size="0"
    if [[ ! "$size" =~ ^[0-9]+$ ]]; then
        size="0"
    fi
    echo "$size"
    return 0
}

# Keeps one compressed copy of a log that is over the limit, then empties it.
rotate_one() {
    local file="$1"
    local copy="${file}.1.gz"
    local copy_tmp="${file}.1.gz.tmp"
    local size=""

    # Regular files only: a symlink could point anywhere.
    if [[ ! -f "$file" || -L "$file" ]]; then
        return 0
    fi

    size=$(file_size "$file")
    if [[ "$size" -lt "$MAX_BYTES" ]]; then
        return 0
    fi

    if [[ "$size" -gt "$COPY_MAX_BYTES" ]]; then
        rm -f "$copy" "$copy_tmp"
    elif gzip -c "$file" > "$copy_tmp" 2>/dev/null; then
        mv -f "$copy_tmp" "$copy"
    else
        rm -f "$copy_tmp"
    fi

    : > "$file"
    echo "rotated $file ($size bytes)"
    return 0
}

main() {
    local name=""
    if [[ ! -d "$LOG_DIR" ]]; then
        return 0
    fi
    for name in "${LOG_NAMES[@]}"; do
        rotate_one "${LOG_DIR}/${name}"
    done
    return 0
}

main
exit 0
