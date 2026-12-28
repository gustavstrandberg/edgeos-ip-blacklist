# Changes

## v3.1.0 - 2026-12-28

- Add an optional dual-stack updater and offline boot loader under v3. The root scripts retain their original behavior.
- Use model-independent EdgeOS filenames, local log tags and runtime paths. Keep v3 snapshots compatible.
- Move site exemptions to the local whitelist. Reapprove the policy after migration.
- Verify copied bytes with SHA256 and reuse the validated automatic baseline to reduce parsing. Log candidate, staging and completion separately.
- Keep a previous generation for rollback and reject large automatic changes.
- Correct installation permissions: root-owned scheduler wrapper 0755, Python updater 0700. Verify executable access as the CLI user before configuring scheduling.
- Document full startup and active configuration backups, separate commit and save checks, and recovery after an observed incomplete configuration following a failed scheduler commit. The underlying fault is unconfirmed.
- Record ER-4 / EdgeOS 4.0.0-rc.1 validation: successful staging, reviewed activation, manual automatic update, actual reboot and offline snapshot restore. Unattended scheduled updates verified on 28 December 2026. Other EdgeRouter models remain untested.
