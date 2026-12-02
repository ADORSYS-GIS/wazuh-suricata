#!/usr/bin/env bats

# Tests for scripts/shared/rotate-logs.sh and its installation.

REPO_ROOT="$(cd "$(dirname "$BATS_TEST_FILENAME")/.." && pwd)"
ROTATE="$REPO_ROOT/scripts/shared/rotate-logs.sh"

# The script has its directory and limits fixed, so the tests run a copy with
# those three lines replaced: a temporary directory and small limits.
setup() {
    WORK="$(mktemp -d)"
    TOOLS="$(mktemp -d)"
    make_script "$WORK"
}

make_script() {
    sed -e "s|^readonly LOG_DIR=.*|readonly LOG_DIR=\"$1\"|" \
        -e "s|^readonly MAX_BYTES=.*|readonly MAX_BYTES=2000|" \
        -e "s|^readonly COPY_MAX_BYTES=.*|readonly COPY_MAX_BYTES=10000|" \
        "$ROTATE" > "$TOOLS/rotate-logs.sh"
    ROTATE_UNDER_TEST="$TOOLS/rotate-logs.sh"
}

teardown() {
    rm -rf "$WORK" "$TOOLS"
}

fill() {
    # fill <file> <bytes>
    head -c "$2" /dev/zero | tr '\0' 'x' > "$1"
}

size_of() {
    wc -c < "$1" | tr -d ' '
}

@test "rotate-logs: a log under the limit is left alone" {
    fill "$WORK/eve.json" 500
    run bash "$ROTATE_UNDER_TEST"
    [ "$status" -eq 0 ]
    [ "$(size_of "$WORK/eve.json")" -eq 500 ]
    [ ! -e "$WORK/eve.json.1.gz" ]
}

@test "rotate-logs: a log over the limit is emptied and one compressed copy is kept" {
    fill "$WORK/eve.json" 4000
    run bash "$ROTATE_UNDER_TEST"
    [ "$status" -eq 0 ]
    [ "$(size_of "$WORK/eve.json")" -eq 0 ]
    [ "$(gzip -dc "$WORK/eve.json.1.gz" | wc -c | tr -d ' ')" -eq 4000 ]
}

@test "rotate-logs: a log far over the limit is emptied without a copy" {
    fill "$WORK/stats.log" 50000
    echo old > "$WORK/stats.log.1.gz"
    run bash "$ROTATE_UNDER_TEST"
    [ "$status" -eq 0 ]
    [ "$(size_of "$WORK/stats.log")" -eq 0 ]
    [ ! -e "$WORK/stats.log.1.gz" ]
}

@test "rotate-logs: a writer that keeps the file open goes on appending" {
    fill "$WORK/fast.log" 4000
    # bats uses file descriptor 3 itself, so the writer takes 9.
    (
        exec 9>>"$WORK/fast.log"
        bash "$ROTATE_UNDER_TEST" >/dev/null
        echo "after-rotation" >&9
    )
    [ "$(cat "$WORK/fast.log")" = "after-rotation" ]
}

@test "rotate-logs: symlinks and other files are not touched" {
    fill "$WORK/target" 4000
    ln -s "$WORK/target" "$WORK/suricata.log"
    fill "$WORK/other.log" 4000
    run bash "$ROTATE_UNDER_TEST"
    [ "$status" -eq 0 ]
    [ "$(size_of "$WORK/target")" -eq 4000 ]
    [ "$(size_of "$WORK/other.log")" -eq 4000 ]
}

@test "rotate-logs: a missing log directory is not an error" {
    make_script "$WORK/does-not-exist"
    run bash "$ROTATE_UNDER_TEST"
    [ "$status" -eq 0 ]
}

@test "rotate-logs: the copies embedded in the installers match the shared script" {
    for installer in "$REPO_ROOT/scripts/macos/install.sh" "$REPO_ROOT/scripts/linux/install.sh"; do
        run diff <(sed -n "/<<'ROTATE_LOGS_EOF'/,/^ROTATE_LOGS_EOF$/p" "$installer" | sed '1d;$d') "$ROTATE"
        [ "$status" -eq 0 ]
    done
}

@test "rotate-logs: the rotation is installed and scheduled" {
    if [ ! -d /opt/wazuh/suricata/bin ]; then
        skip "Suricata is not installed on this machine"
    fi
    [ -x /opt/wazuh/suricata/bin/rotate-logs.sh ]
    if [ "$(uname)" = "Darwin" ]; then
        [ -f /Library/LaunchDaemons/com.adorsys.suricata-logrotate.plist ]
        run sudo launchctl list com.adorsys.suricata-logrotate
        [ "$status" -eq 0 ]
    elif command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
        run systemctl is-enabled wazuh-suricata-logrotate.timer
        [ "$status" -eq 0 ]
    else
        [ -x /etc/cron.hourly/wazuh-suricata-logrotate ]
    fi
}

@test "rotate-logs: the shipped script uses the fixed directory and limits" {
    run grep -c -E '^readonly (LOG_DIR="/opt/wazuh/suricata/var/log/suricata"|MAX_BYTES=104857600|COPY_MAX_BYTES=419430400)$' "$ROTATE"
    [ "$output" -eq 3 ]
    # Nothing from the environment decides which files the job empties.
    run grep -c -E 'SURICATA_LOG|\$\{[A-Z_]+:-' "$ROTATE"
    [ "$output" -eq 0 ]
}
