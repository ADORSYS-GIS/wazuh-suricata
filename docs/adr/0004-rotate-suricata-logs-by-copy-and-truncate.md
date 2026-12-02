# ADR-0004: Rotate Suricata Logs by Copy and Truncate

> We install an hourly job that empties each Suricata log in place once it passes a size limit and keeps one compressed copy, because rotation by rename needs a signal to Suricata that existing installations cannot receive.

## Metadata

| Field             | Value                                                                                                                              |
| :---------------- | :--------------------------------------------------------------------------------------------------------------------------------- |
| **Document ID**   | ADR-0004                                                                                                                           |
| **Status**        | `Proposed`                                                                                                                         |
| **Date**          | 2026-12-02                                                                                                                         |
| **Deciders**      | Wazuh maintainers                                                                                                                  |
| **Governs**       | `scripts/shared/rotate-logs.sh`, `setup_log_rotation` and `write_rotate_script` in `scripts/{macos,linux}/install.sh`, the uninstallers |
| **Amends**        | N/A                                                                                                                                |
| **Amended by**    | N/A                                                                                                                                |
| **Supersedes**    | N/A                                                                                                                                |
| **Superseded by** | N/A                                                                                                                                |

## Context

Suricata appends to `eve.json`, `fast.log`, `stats.log` and `suricata.log` for as long as it runs. The installers set up no rotation. On macOS and Linux the packages install under `/opt/wazuh/suricata`, so the distribution's logrotate configuration for Suricata does not apply either.

On 2026-12-02 a macOS laptop with Suricata 8.0.2 had 55 GB in `/opt/wazuh/suricata/var/log/suricata` (`eve.json` 48 GB, `fast.log` 3.4 GB, `stats.log` 3.0 GB) and a full disk. Every installation is on the same path.

The forces: the fix has to reach laptops that are already installed and may already be full; Suricata is started by launchd or systemd without a PID file, so it cannot be signalled reliably; and the Wazuh agent reads `eve.json` by a fixed name.

## Decision

We will:

1. Ship `scripts/shared/rotate-logs.sh`. For each of the four logs larger than 100 MiB it writes one compressed copy (`<name>.1.gz`) and then truncates the file in place.
2. Truncate without a copy when a log is larger than four times the limit, so a laptop that is already nearly full is not asked to compress tens of gigabytes.
3. Run it hourly and once at install: a LaunchDaemon `com.adorsys.suricata-logrotate` on macOS, a systemd timer `wazuh-suricata-logrotate.timer` on Linux, with `/etc/cron.hourly` as the fallback.
4. Embed the script in both installers instead of downloading it, and test that the embedded copies match the shared file.
5. Install the rotation also when Suricata is already installed at the current version, so a re-run of the installer repairs existing laptops.

## Options considered

| Option | Verdict | Why (one line) |
| :----- | :------ | :------------- |
| Copy and truncate, hourly job | Adopted | Works without touching the running Suricata, also on existing installations |
| newsyslog (macOS) or logrotate with rename and SIGHUP | Rejected | Needs a PID file; without the signal Suricata keeps writing to the renamed file and the disk keeps filling unseen |
| logrotate `copytruncate` on Linux only | Rejected | Copies the whole file first, which fails on a full disk, and leaves macOS without a solution |
| Suricata's own `rotate-interval` | Rejected | Needs dated file names, but the Wazuh agent reads `eve.json` by a fixed name |
| Turn off `fast.log` and `stats.log` | Not decided | Likely unused, but not verified; rotation bounds them either way |

## Consequences

### Impact

**Benefits**

- The log directory stays near 100 MiB per log plus one compressed copy.
- Laptops that are already full recover on the first run.

**Costs**

- Lines written between the copy and the truncate are not in the compressed copy. The Wazuh agent loses them too if it had not read them yet. The window is the time gzip needs for at most 400 MiB.
- One more scheduled job per laptop.

**Risks**

- If a log is ever opened without append mode, truncation leaves a sparse file. The installed configuration sets `append: yes` for all four logs.

### Accepted limits

- Windows is not covered.
- History on the laptop is one generation. The alerts are in Wazuh; the local copy is for debugging.

### Done when

- [ ] Installer change merged and released
- [ ] `WAZUH_SURICATA_REPO_REF` and the agent installer point at the new release
- [ ] A macOS and a Linux machine show the job scheduled and a log over the limit emptied

### Revisit when

- Suricata is started with a PID file, which would allow rotation by rename and signal.
- An MDM or another agent takes over scheduled maintenance on laptops.

## Rollback

**When.** Suricata alerts stop arriving in Wazuh right after a rotation, or a log shows a sparse file.

**How, in order.**

1. Unload the job: `sudo launchctl unload /Library/LaunchDaemons/com.adorsys.suricata-logrotate.plist` on macOS, `sudo systemctl disable --now wazuh-suricata-logrotate.timer` on Linux.
2. Revert the installer commit and release.
3. The logs grow again from that point; nothing else has to be restored.

## Evidence

| Claim | Where |
| :---- | :---- |
| The installers set up no rotation | `scripts/macos/install.sh` and `scripts/linux/install.sh` at `15ab67b` |
| Suricata is started without a PID file on macOS | `create_launchd_plist_file` in `scripts/macos/install.sh` |
| All four logs are opened in append mode | `append: yes` in the installed `suricata.yaml` (8.0.2) |
| A writer with an open handle continues after the truncate | `tests/test-rotate-logs.bats` |
