# EdgeOS blacklist v3.1 draft

This optional migration builds on the Waterside Consulting EdgeOS blacklist project under the [original MIT license](../LICENSE). The repository root retains the original updater, boot loader and feed list. Use the files in this directory together.

## Compatibility

The earlier v3 build ran on an ER-4 with EdgeOS 4.0 RC and Entware Python 3.14. A manual native restore took 12.8 seconds for 23,511 IPv4 and 159,626 IPv6 entries. Python restore took 71.1 seconds. These timings predate the rename and optimizations. Unattended activation, reboot and other hardware still need verification.

Model names are unrestricted. Check each firmware and CPU build for Bash, awk, flock, stat, sha256sum, logger, /usr/sbin/ipset with hash:net for both families and /usr/bin/curl with HTTPS and --max-filesize. Updates require Python 3.10+ with the standard library, preferably /opt/bin/python3 or otherwise /usr/bin/python3. Boot restore needs neither Python nor Internet. Smaller models must have RAM for two generations of sets, feed processing and /run storage. Check free -h and df -h /run /config during staging. Legacy firmware may lack these dependencies.

## Migrate an existing dual-stack installation

Use a local management connection and keep recovery access. This draft expects populated Nets4-BlackList and Nets6-BlackList hash:net sets with 100 to 262144 entries each and plain address or CIDR members. First activation snapshots both live sets. Empty installations need a populated baseline before migration. Existing firewall rule order and references stay under your control.

1. Back up the current scheduler settings, scripts, boot hook, exclusions and snapshots outside post-config.d. Disable the old job and wait for any active updater to exit. The old model-specific preview and new runtime directories use different locks. Never run both writers together.
2. Review the 12 example HTTPS feeds and provider terms. Entries must be addresses or CIDRs with optional # or semicolon comments. A download failure may reuse a validated cache less than 24 hours old. A parse failure rejects the candidate. Keep your existing LocalWhiteList.txt and optional LocalBlackList.txt. Explicitly add your WAN, VPN endpoints, DNS and delegated prefixes to the whitelist before switching. Earlier private builds embedded site exemptions. This version removes those. Whitelist entries override all feeds.
3. Copy the v3 files to a private staging directory on the router. Run the following from that directory. Back up the existing URL list before replacing it. Skip the example whitelist install if you already have one.

```bash
sudo install -o root -g root -m 700 edgeos-blacklist.py edgeos-blacklist.sh /config/scripts/
sudo install -o root -g root -m 600 fw-BlackList-URLs.txt /config/user-data/
sudo test -e /config/user-data/LocalWhiteList.txt || sudo install -m 600 LocalWhiteList.example.txt /config/user-data/LocalWhiteList.txt
PY=/opt/bin/python3
test -x "$PY" || PY=/usr/bin/python3
sudo "$PY" -I /config/scripts/edgeos-blacklist.py --stage-test
```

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

## Schedule and verify

In EdgeOS configuration mode review the diff before committing.

```text
configure
set system task-scheduler task update-Blacklists executable path /config/scripts/edgeos-blacklist.sh
set system task-scheduler task update-Blacklists executable arguments '--auto'
set system task-scheduler task update-Blacklists interval 12h
compare
commit
save
exit
```

Automatic mode checks the input policy and compares each family against the last approved or activated snapshot. More than 25% prefix count change or 10% address count change requires review. Aggregate limits do not catch every bad prefix. Review feed trust independently. After a schedule interval check local logs for Activated or Unchanged and completion. After a planned reboot check for Restored and compare both counts to the current snapshot.

```bash
sudo grep edgeos-blacklist /var/log/messages | tail -30
sudo cat /config/user-data/blacklist-v3/index
sudo ipset save Nets4-BlackList | grep -c '^add '
sudo ipset save Nets6-BlackList | grep -c '^add '
```

## Recovery

Disable scheduling before recovery. Use sudo /config/scripts/edgeos-blacklist.sh --restore for the current snapshot. For the previous snapshot run sudo "$PY" -I /config/scripts/edgeos-blacklist.py --rollback using the interpreter selected above. Rollback swaps the two index roles and suspends automatic updates until fresh review and approval. A missing ready marker requires a new preview. After a firmware upgrade check Python availability. To revert to legacy operation restore the backed-up hook, scripts, matching feed files and legacy snapshots before restoring its scheduler.

Run python3 -B v3/test_update.py from the repository root for offline mock tests.
