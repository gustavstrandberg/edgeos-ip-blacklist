# EdgeOS Blacklist Manager v3.1.0

This optional migration builds on the Waterside Consulting EdgeOS blacklist project under the [original MIT license](../LICENSE). The repository root retains the original updater, boot loader and feed list. Use the files in this directory together.

## Compatibility

Verified on an EdgeRouter 4 with EdgeOS 4.0.0-rc.1 and Entware Python 3.14.7 on 22 December 2026:

| Test | Result |
| --- | --- |
| Download, validate and stage 12 HTTPS feeds | Passed, 192.2 s |
| Reviewed activation | Passed, 129.4 s |
| Native boot loader staging test | Passed, 13.4 s |
| Manually invoked automatic update (`--auto`) | Passed, 244.0 s |
| Actual reboot and offline snapshot restore | Passed; 27,665 IPv4 and 160,313 IPv6 prefixes restored |
| Firewall references and two site-to-site IPsec tunnels | Preserved/re-established |

Peak Python RSS during staging was 44,456 kB. Unattended scheduled execution was verified on 28 December 2026. Both scheduled updates completed successfully in 248.9 and 246.2 seconds. The noon update activated 24,939 IPv4 and 159,810 IPv6 prefixes, with matching persistent snapshots and active IPsets. ER-X, ER-Lite and other models have not been tested with this version.

Model names are unrestricted, not an assurance of compatibility with every EdgeRouter. Check each firmware and CPU build for Bash, awk, flock, stat, sha256sum, logger, /usr/sbin/ipset with hash:net for both families and /usr/bin/curl with HTTPS and --max-filesize. Updates require Python 3.10+ with the standard library, preferably /opt/bin/python3 or otherwise /usr/bin/python3. Boot restore needs neither Python nor Internet. Smaller models must have RAM for two generations of sets, feed processing and /run storage. Check `free -h` and `df -h /run /config` during staging. Legacy firmware may lack these dependencies.

## Migrate an existing dual-stack installation

Use a local management connection and keep recovery access. This release expects populated Nets4-BlackList and Nets6-BlackList hash:net sets with 100 to 262144 entries each and plain address or CIDR members. First activation snapshots both live sets. Empty installations need a populated baseline before migration. Existing firewall rule order and references stay under your control.

1. Before changing any scheduler settings, back up the complete startup configuration (`/config/config.boot`), scheduler settings, scripts, boot hook, exclusions and snapshots outside post-config.d. Verify the backup and keep a secure off-router copy. Configuration backups can contain credentials. Disable the old job only after checking the configuration diff; after any commit failure, stop and inspect the active configuration. Never save a failed commit. Wait for any active updater to exit. The old model-specific preview and new runtime directories use different locks. Never run both writers together.
2. Review the 12 example HTTPS feeds and provider terms. Entries must be addresses or CIDRs with optional # or semicolon comments. A download failure may reuse a validated cache less than 24 hours old. A parse failure rejects the candidate. Keep your existing LocalWhiteList.txt and optional LocalBlackList.txt. Explicitly add your WAN, VPN endpoints, DNS and delegated prefixes to the whitelist before switching. Earlier private builds embedded site exemptions. This version removes those. Whitelist entries override all feeds.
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
