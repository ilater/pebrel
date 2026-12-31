# Gist op-log compaction and 900k capacity recovery

## Status

Proposed on 2026-12-31 as a follow-up design; not implemented yet. The current
release fails closed when a sealed Gist file would exceed 900,000 characters
and reports that automatic compaction is unavailable.

## Context

The Gist backend appends every settings/keybind/history edit to a per-device
hash-chained op-log in `pebrel-log.b64` (`NEBSYNC2`). Replay keeps only the
latest 2,000 history rows, but the uploaded log retains every historical entry.
GitHub caps Gist API file reads at 1 MB, so `check_file_size` rejects a sealed
log above 900,000 base64 characters. Deleting local history does not shrink
the log, and there is no UI action to rebuild a Gist from current state.
[2026-12-28-gist-op-log-sync.md](2026-12-28-gist-op-log-sync.md) already
documented compaction as not implemented.

## Evidence

- `pebrel_app/src/sync_gist/mod.rs` appends local diffs with `push_local`;
  `merge` union-deduplicates `(device, seq)` entries and rejects forks, so
  dropping old entries from only one device would break chain validation.
- `pebrel_app/src/sync_log.rs::replay` produces a bounded canonical
  `LogState` (settings, lists, keybinds, capped history) from the full log.
- A naive "clear local log and push" loses deletions: old entries re-uploaded
  by another device would replay after fresh scalar writes and could resurrect
  removed list/keybind items because no tombstones exist for untouched slots.
- `pebrel-meta.json` currently stores `format`, `generation` and counts; the
  log frame AAD binds `gist_id` and generation (`sync_crypto::log_aad`).

## Decision

Future compaction must be a protocol change, not a truncation:

1. Bump the metadata format and introduce a compacted frame envelope with an
   explicit `epoch` (or `base_generation`) authenticated alongside `gist_id`.
2. Build a snapshot log from `replay()` on a synthetic snapshot device whose
   HLC is greater than every entry in the merged log. Emit explicit
   `DeleteScalar`/tombstone `Element` ops for every key, list item and keybind
   previously touched by the old log but absent from the snapshot state, so
   stale entries uploaded later cannot resurrect deleted values.
3. Record per-device sequence floors in the epoch metadata. When a client
   merges an epoch it does not know, it validates and replaces pre-epoch local
   entries with the snapshot state and starts each device's next local seq
   after its recorded floor; stale pre-epoch uploads fail validation or are
   ignored deterministically instead of forking.
4. Trigger compaction in `push_core` after merging remote entries but before
   sealing, when the encoded log exceeds a soft threshold (for example 700,000
   characters). Re-merge and retry within `MAX_PUSH_ATTEMPTS`; if the snapshot
   still exceeds 900,000 characters, return a diagnostic naming the entry count
   and recommended recovery (export current settings, then recreate/reset the
   Gist) instead of writing a partial file.
5. Offer an explicit, confirmed "reset Gist sync store" recovery action for
   already-full stores: push a fresh snapshot-derived log and meta after the
   user confirms other devices must pull/re-join the new epoch, optionally
   deleting the old Gist to drop revision history if credentials were involved.

## Rejected alternatives

- Silencing the size error or raising the 900,000-character threshold: GitHub
  still truncates API responses above 1 MB and `open_log` must fail closed.
- Dropping oldest entries from `log.entries` alone: breaks per-device
  contiguous `seq`/`prev_hash` chains and lets other devices recreate them.
- Compressing only history entries: settings/keybind churn can still grow the
  log indefinitely, and history alone may exceed the cap in heavy use.
- Clearing the local log and uploading a full state without tombstones/epoch
  metadata: allows deleted values to be resurrected by stale devices and
  creates `(device, seq)` forks on merge.

## Consequences

Compaction requires a format version bump, new validation tests for
cross-epoch merge and stale-device rejection, and release coordination because
older clients cannot read the new envelope. Until implemented, stores that hit
the cap fail closed with an explicit message and require the documented manual
reset/recreate recovery; no data is silently dropped.

## Validation

Current batch: `check_file_size` error text names the missing compaction path
and `sync_gist::tests::oversized_gist_files_are_rejected_before_upload` asserts
it. Future implementation must cover deterministic replay equivalence across
old+compacted logs, tombstones for every previously touched key/item, stale
pre-epoch device merge attacks, epoch AAD binding, threshold trigger, and
failed-compaction rollback leaving local files untouched.

## Supersedes

None. Extends the open limitation in
[2026-12-28-gist-op-log-sync.md](2026-12-28-gist-op-log-sync.md).

## Revisit when

Before a release expects multi-device Gist sync to sustain long-lived history
or settings churn, or when a user reports the 900,000-character failure.
