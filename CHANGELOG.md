# Changes

## v3.2.0 (development; not released)

- Accept provider-specific feed intervals, bounded cache age, and explicit required, optional or monitor modes. Keep all existing active feeds required by default.
- Use native Spamhaus DROP IPv4/IPv6 NDJSON, validate its metadata and family, retain attribution and enforce a minimum 24-hour download interval.
- Separate provider timestamp age from local cache age after an isolated ER-4 test rejected the IPv6 feed; report provider age, warn above 48 hours, and support an optional JSON-only max-data-age limit. Keep cache expiry and timestamp validity checks and require fresh policy approval.
- Persist checksummed, validated feed caches and download-attempt timestamps across reboots. Retain the previous snapshot on failure; do not renew cache age on fallback.
- Report per-source address coverage after exclusions, exclusive coverage and monitor-only incremental coverage. Keep the optional NUBI feed commented out pending evaluation.
- Preserve the v3 snapshot format, boot loader, scheduler wrapper and policy approval, staging and rollback workflow. Require new manual approval after upgrading.
- Refresh the historical legacy feed catalog without changing its enabled sources.
- Add offline tests for format/metadata validation, caching, failure handling, policy, exclusive address counts and monitor isolation. Initial isolated ER-4 feed test rejected the candidate safely; corrected live staging, activation and unattended validation pending.

## v3.1.0 - 2026-12-28

- Add an optional dual-stack updater and offline boot loader under v3. The root scripts retain their original behavior.
- Use model-independent EdgeOS filenames, local log tags and runtime paths. Keep v3 snapshots compatible.
- Move site exemptions to the local whitelist. Reapprove the policy after migration.
- Verify copied bytes with SHA256 and reuse the validated automatic baseline to reduce parsing. Log candidate, staging and completion separately.
- Keep a previous generation for rollback and reject large automatic changes.
- Correct installation permissions: root-owned scheduler wrapper 0755, Python updater 0700. Verify executable access as the CLI user before configuring scheduling.
- Document full startup and active configuration backups, separate commit and save checks, and recovery after an observed incomplete configuration following a failed scheduler commit. The underlying fault is unconfirmed.
- Record ER-4 / EdgeOS 4.0.0-rc.1 validation: successful staging, reviewed activation, manual automatic update, actual reboot and offline snapshot restore. Unattended scheduled updates verified on 28 December 2026. Other EdgeRouter models remain untested.
