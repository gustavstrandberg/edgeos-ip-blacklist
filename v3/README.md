# EdgeOS Blacklist Manager v3.2 (development)

This optional migration builds on the Waterside Consulting EdgeOS blacklist project under the [original MIT license](../LICENSE). The repository root retains the original updater, boot loader and feed list. Use the files in this directory together.

**Development preview:** v3.2 has offline tests. An isolated ER-4 test on 28 December 2026 downloaded all 12 feeds; the initial Spamhaus IPv6 timestamp check rejected the candidate before staging, leaving v3.1.0 active. The corrected timestamp policy still needs live validation. Use [v3.1.0](https://github.com/gustavstrandberg/edgeos-ip-blacklist/tree/v3.1.0/v3) for the tested release. Do not mix v3.2 feed configuration with the legacy updater or v3.1 Python parser.

## Compatibility

The following results are for **v3.1.0**, not v3.2. Verified on an EdgeRouter 4 with EdgeOS 4.0.0-rc.1 and Entware Python 3.14.7 on 22 December 2026:

| Test | Result |
| --- | --- |
| Download, validate and stage 12 HTTPS feeds | Passed, 192.2 s |
| Reviewed activation | Passed, 129.4 s |
| Native boot loader staging test | Passed, 13.4 s |
| Manually invoked automatic update (`--auto`) | Passed, 244.0 s |
| Actual reboot and offline snapshot restore | Passed; 27,665 IPv4 and 160,313 IPv6 prefixes restored |
| Firewall references and two site-to-site IPsec tunnels | Preserved/re-established |

Peak Python RSS during staging was 44,456 kB. Unattended scheduled execution was verified on 28 December 2026. Both scheduled updates completed successfully in 248.9 and 246.2 seconds. The noon update activated 24,939 IPv4 and 159,810 IPv6 prefixes, with matching persistent snapshots and active IPsets. ER-X, ER-Lite and other models have not been tested with this version.

Model names are unrestricted, not an assurance of compatibility with every EdgeRouter. Check each firmware and CPU build for Bash, awk, flock, stat, sha256sum, logger, /usr/sbin/ipset with hash:net for both families and /usr/bin/curl with HTTPS and --max-filesize. Updates require Python 3.10+ with the standard library, preferably /opt/bin/python3 or otherwise /usr/bin/python3. Boot restore needs neither Python nor Internet. Smaller models must have RAM for two generations of sets, feed processing and /run storage. Check `free -h` and `df -h /run /config` during staging. v3.2 additionally uses up to 64 MiB of persistent feed cache plus at most one new feed during atomic replacement; it limits combined downloaded rows to 600,000. Validate memory and disk usage on smaller models before deployment. Legacy firmware may lack these dependencies.

## What changes in v3.2

The existing cron interval (12 hours), scheduler executable path, Python executable path, offline boot loader and `/config/user-data/blacklist-v3` snapshots remain compatible. The Python policy digest includes a new version marker; the old approval does not authorize the new updater. It will refuse automatic updates until a new preview is explicitly approved. No EdgeOS configuration changes or reboot are needed for existing v3.1 installations.

### Feed configuration

The root legacy list still uses one URL per line. The v3 list supports:

```text
https://example.org/list.txt
https://example.org/list.txt interval=11h max-age=48h mode=optional
https://www.nubi-network.com/list.txt mode=monitor interval=11h max-age=24h
```

These are independent examples, not a list to paste with duplicate URLs. Defaults are text format, required mode, 11-hour minimum download interval and 48-hour maximum cache age. An 11-hour minimum lets the usual 12-hour cron cadence tolerate ordinary scheduling jitter. Durations are whole hours (1–168), with max-age strictly greater than interval. A download occurs on the first invocation at or after the interval, not at an exact wall-clock time; on a 12-hour schedule a 24-hour minimum can result in a 36-hour gap. A validated cache is reused until the next due download. Feed URLs must be HTTPS, unique, and must not contain credentials. Do not include secret API keys in URLs.

| Mode | On download or validation failure |
| --- | --- |
| required (default) | Transport failure may use a still-valid cache. A malformed newly downloaded feed rejects that candidate. No valid cache means no activation. |
| optional (explicit opt-in) | Reuse a still-valid cache on transport or validation failure. If none is usable, omit that feed with a logged warning; aggregate auto-change limits still apply. |
| monitor | Fetch and report as for optional, but never include its addresses in the firewall candidate. |

On subsequent invocations, a still-valid cache can be used until the minimum interval elapses, even following a rejected new download. A failed download never renews the cached payload age. **All 12 default sources are required**; optional omission is an explicit policy decision. At least one required source is needed and the normal IPv4/IPv6 candidate minimum and maximum size bounds still apply. The updater does not permit HTTP, ignores no invalid required feed silently, and does not disable TLS checks.

### Spamhaus

The Spamhaus Project provides the [official DROP data and terms](https://www.spamhaus.org/blocklists/do-not-route-or-peer/). The v3.2 examples use [IPv4 NDJSON](https://www.spamhaus.org/drop/drop_v4.json) and [IPv6 NDJSON](https://www.spamhaus.org/drop/drop_v6.json); the provider format is detected by these exact URLs. The parser checks each CIDR family, requires a final timestamp and attribution record, validates the record count if provided, and rejects missing, invalid or future timestamps (allowing five minutes of clock skew). Legacy text URLs are accepted for transition, also with a minimum 24-hour interval. The raw validated cache retains the provider data, including its attribution, date and terms; source reports retain the timestamp, its age in seconds and copyright alongside the combined snapshot. eDROP was incorporated into DROP in 2024 and is not included.

The provider timestamp is the dataset's modification time, not the time of our HTTPS download. DROP data may remain unchanged for several days. The initial ER-4 test exposed a likely false rejection because the parser applied the 48-hour cache age limit to that timestamp. By default, the updater now reports provider data older than 48 hours for review rather than rejecting it solely for age. This does not prove that the provider's data is current. The local cache must still be younger than `max-age` (48 hours by default); fallback use does not renew its age.

Administrators who require a hard maximum provider timestamp age can explicitly set `max-data-age`, independently of cache age, on a Spamhaus JSON feed (whole hours from 1 to 720, for example `max-data-age=336h` for 14 days). This option rejects a payload older than the chosen limit even if just downloaded, and also applies when reading cached data. It is not enabled by default. Changing this option or upgrading from the initial v3.2 development policy requires a new reviewed activation. Do not reset persistent download-attempt markers to retry a rejected feed prematurely.

### Persistent cache and reporting

Caches are stored in the root-owned, mode-0700 directory `/config/user-data/blacklist-feed-cache`. Raw validated bytes are stored with a SHA-256 header in mode-0600 files. The cache's modification time tracks the last successful validation (not fallback use). A separate persistent attempt marker enforces the minimum download interval even after a failure or reboot. Future timestamps are rejected; verify NTP before using the updater. No trusted data is replaced by a failed validation. Cache records for removed URLs are pruned. If cache data is lost or corrupt, the current firewall snapshot remains intact; a due successful download or operator-reviewed recovery is needed. Do not bypass minimum intervals to force retries.

After successful preview or automatic candidate creation, inspect:

```bash
sudo cat /run/edgeos-blacklist/feed-stats.json
```

The report includes the candidate checksum, each source's row count, cache status/age, and IPv4/IPv6 coverage after allowlist exclusions. `exclusive_addresses` counts addresses covered by that active feed alone, including comparison against the local blacklist; `additional_addresses` for monitor feeds counts only coverage not provided by any active source. These are counts of addresses/ranges, not proof of malicious activity or observed blocked packets. Failed sources are labeled unavailable. IPv6 counts can be extremely large. New activations also retain the report in the snapshot directory. Existing v3.1 snapshots do not have a report. A failed preview removes its ready marker and previous runtime report.

The NUBI entry in the example list is commented out. To evaluate [NUBI](https://www.nubi-network.com/faq.php), uncomment the monitor-mode line, run a preview, and examine its extra IPv4 coverage and availability over several scheduled intervals. Evaluate false-positive risk before enabling firewall inclusion. Changing a feed's mode or other policy requires fresh manual approval even for monitor mode.

### Upgrade an existing v3.1 installation

Use a local trusted management session. Review the Git branch and verify downloads before copying. The existing scheduler can remain installed: both generations use the same runtime lock, and the new policy digest prevents unattended activation before review. Work away from the scheduled tick; do not run two updaters concurrently.

1. Back up the full startup configuration, scripts, hook, feed list, whitelist and current/previous snapshots in a root-only directory, preferably with a secure off-router copy. Wait for any updater to finish. Verify your existing v3.1 boot hook and current snapshot. Stage the new Python file and proposed URL list in a private directory; preserve any site-specific edits to the list. Keep the existing whitelist and optional local blacklist.
2. Syntax-check the new script. Review the proposed list with `diff -u` against your current list. For a standard v3.1 list, replace only the two Spamhaus text URLs with their JSON URLs; other old URL-only lines are accepted with defaults. The v3.2 sample has the full list and optional NUBI monitor entry.
3. Under the existing updater lock, install the new Python script (0700) and reviewed URL list (0600), owned by root. Use atomic rename of staged files on the destination filesystem. No wrapper, boot hook or scheduler change is needed for an existing v3.1 installation. Do not modify `config.boot`.
4. Run `sudo /opt/bin/python3 -I /config/scripts/edgeos-blacklist.py --stage-test` (or use the installed Python 3.10+ interpreter). Review both candidate lists, protected ranges, report, counts and resource usage. Confirm the live IPsets and snapshot index are unchanged. Apply only the reviewed checksum with `--apply HASH` within one hour. If a candidate is rejected, the former snapshot remains active. A later successful `--auto` must be verified before treating this as production-ready. Boot restore remains unchanged.
5. To revert to v3.1, restore the backed-up Python file and matching URL list under the shared lock. Keep the backed-up v3.1 snapshot pair and index; the old updater will require policy approval if v3.2 activated a newer snapshot. Review and reapprove v3.1 or restore the complete verified backup pair and index under the lock, then use the offline loader. Do not restore only an index referring to missing snapshots. No scheduler path change is necessary.

The full installation steps below are for migrations from earlier or different implementations.

## Migrate an existing dual-stack installation

Use a local management connection and keep recovery access. This development version expects populated Nets4-BlackList and Nets6-BlackList hash:net sets with 100 to 262144 entries each and plain address or CIDR members. First activation snapshots both live sets. Empty installations need a populated baseline before migration. Existing firewall rule order and references stay under your control.

1. Before changing any scheduler settings, back up the complete startup configuration (`/config/config.boot`), scheduler settings, scripts, boot hook, exclusions and snapshots outside post-config.d. Verify the backup and keep a secure off-router copy. Configuration backups can contain credentials. Disable the old job only after checking the configuration diff; after any commit failure, stop and inspect the active configuration. Never save a failed commit. Wait for any active updater to exit. The old model-specific preview and new runtime directories use different locks. Never run both writers together.
2. Review the 12 example HTTPS feeds and provider terms. Keep your existing LocalWhiteList.txt and optional LocalBlackList.txt. Explicitly add your WAN, VPN endpoints, DNS and delegated prefixes to the whitelist before switching. Earlier private builds embedded site exemptions. This version removes those. Whitelist entries override all feeds. See the feed policy rules below.
3. Copy the v3 files to a private staging directory on the router. Run the following from that directory. Back up the existing URL list before replacing it. Skip the example whitelist install if you already have one.

```bash
sudo install -o root -g root -m 700 edgeos-blacklist.py /config/scripts/
sudo install -o root -g root -m 755 edgeos-blacklist.sh /config/scripts/
sudo install -o root -g root -m 600 fw-BlackList-URLs.txt /config/user-data/
sudo test -e /config/user-data/LocalWhiteList.txt || sudo install -o root -g root -m 600 LocalWhiteList.example.txt /config/user-data/LocalWhiteList.txt
PY=/opt/bin/python3
test -x "$PY" || PY=/usr/bin/python3
sudo "$PY" -I /config/scripts/edgeos-blacklist.py --stage-test
```

The scheduler wrapper must be executable by the CLI configuration user: mode 0755, owned by root, with no group/other write permission. Mode 0700 on the wrapper caused EdgeOS path validation to fail. The Python script can remain 0700 because the root-run wrapper invokes it. Verify the wrapper with `test -x /config/scripts/edgeos-blacklist.sh` before entering configuration mode.

Review /run/edgeos-blacklist/4 and /run/edgeos-blacklist/6, the prefix counts and exclusions. Staging loads temporary sets only. Run without arguments for preview only. Within one hour, replace REVIEWED_HASH with the exact candidate SHA256 you reviewed.

```bash
sudo "$PY" -I /config/scripts/edgeos-blacklist.py --apply REVIEWED_HASH
sudo /config/scripts/edgeos-blacklist.sh --test
```

After both succeed, install the new boot hook and test it. This step swaps live sets. The two swaps are separate operations. If the second fails the loader attempts to revert IPv4. A power loss can interrupt this sequence.

```bash
sudo install -o root -g root -m 755 loadBlackList.sh /config/scripts/post-config.d/loadBlackList.sh
sudo /config/scripts/post-config.d/loadBlackList.sh
sudo ipset -t list Nets4-BlackList
sudo ipset -t list Nets6-BlackList
```

Test automatic mode manually before enabling scheduling (`sudo /config/scripts/edgeos-blacklist.sh --auto`). This can activate a validated new generation. Verify completion, the current/previous index, both live set counts and connectivity.

## Schedule and verify

Take a fresh, secure baseline of the full active configuration from operational mode before making changes. Do not post the baseline or raw configuration logs publicly.

```bash
test -x /config/scripts/edgeos-blacklist.sh
REVIEW=$(sudo mktemp -d /config/user-data/blacklist-review.XXXXXX)
sudo chmod 700 "$REVIEW"
show configuration commands | sudo tee "$REVIEW/active-before.txt" >/dev/null
sudo chmod 600 "$REVIEW/active-before.txt"
show configuration commands | grep update-Blacklists
```

In EdgeOS configuration mode, first run `compare` to confirm that there are no unrelated pending changes. If an existing task already has the desired arguments and interval, change only its path. Otherwise configure all three settings below, one command at a time. Stop on any validation error; do not proceed with an incomplete task.

```text
configure
set system task-scheduler task update-Blacklists executable path /config/scripts/edgeos-blacklist.sh
set system task-scheduler task update-Blacklists executable arguments '--auto'
set system task-scheduler task update-Blacklists interval 12h
compare
```

Only the intended scheduler change should appear. An unexpected top-level configuration change, missing interface/service sections, or a timezone reset is a reason to stop. If the diff is correct, run `commit` separately. **If commit fails, do not save or reboot.** Use `compare` and inspect the active configuration; discard pending changes only if appropriate. Preserve the known-good startup backup.

After a successful commit, exit configuration mode and verify the full active configuration before saving. For example:

```bash
show configuration commands | sudo diff -u "$REVIEW/active-before.txt" -
sudo grep -E 'edgeos-blacklist|er4-boot|updBlackList' /etc/cron.d/vyatta-crontab
```

Expect only your intended scheduler lines in the diff and exactly one blacklist update job pointing at the new wrapper with `--auto`. Check that interfaces, VPN, services and timezone remain intact. Diffs may contain sensitive configuration; review them locally. If verification passes, re-enter configuration mode, confirm `compare` shows no pending changes, then `save` and `exit`. Review the saved `/config/config.boot` against your known-good backup before rebooting; explicit serialization of previously implicit defaults may occur, but all intended configuration must remain present.

Automatic mode checks the input policy and compares each family against the last approved or activated snapshot. More than 25% prefix count change or 10% address count change requires review. Aggregate limits do not catch every bad prefix. Review feed trust independently. After a schedule interval check local logs for Activated or Unchanged and completion. After a planned reboot check for Restored and compare both counts to the current snapshot.

```bash
sudo grep edgeos-blacklist /var/log/messages | tail -30
sudo cat /config/user-data/blacklist-v3/index
sudo ipset save Nets4-BlackList | grep -c '^add '
sudo ipset save Nets6-BlackList | grep -c '^add '
```

## Recovery

Disable scheduling before recovery. Use `sudo /config/scripts/edgeos-blacklist.sh --restore` for the current snapshot. For the previous snapshot run `sudo "$PY" -I /config/scripts/edgeos-blacklist.py --rollback` using the interpreter selected above. Rollback swaps the two index roles and suspends automatic updates until fresh review and approval. A missing ready marker requires a new preview. After a firmware upgrade check Python availability. To revert to legacy operation restore the backed-up hook, scripts, matching feed files and legacy snapshots before restoring its scheduler.

During ER-4 migration, a scheduler path-validation error was followed by an incomplete task commit failure and a subsequent save. The startup configuration was then found to be missing multiple major configuration sections even though runtime interfaces remained present. Restoring the verified full startup backup and performing a controlled local reboot recovered the configuration; the new boot loader restored its current snapshot. Repeating the scheduler change with mode 0755 and verifying the entire active configuration before saving succeeded. The underlying EdgeOS failure mechanism has not been established. If you see similar symptoms, stop configuration writes, preserve logs and the damaged config separately, and seek recovery guidance. Prefer a local console or trusted local management connection and verify the complete startup backup before any controlled reboot. Do not reboot with a known-incomplete startup configuration.

Run `python3 -B v3/test_update.py` from the repository root for offline mock tests.
