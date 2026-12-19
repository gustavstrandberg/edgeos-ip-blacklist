# Changes

## v3.1 draft

- Add an optional dual-stack updater and offline boot loader under v3. The root scripts retain their original behavior.
- Use model-independent EdgeOS filenames, local log tags and runtime paths. Keep v3 snapshots compatible.
- Move site exemptions to the local whitelist. Reapprove the policy after migration.
- Verify copied bytes with SHA256 and reuse the validated automatic baseline to reduce parsing. Log candidate, staging and completion separately.
- Keep a previous generation for rollback and reject large automatic changes.
