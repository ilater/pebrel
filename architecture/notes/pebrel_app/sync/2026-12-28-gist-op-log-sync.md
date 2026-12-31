# GitHub Gist encrypted op-log sync

## Status

Accepted by the user on 2026-12-28. Pure log core, frame crypto, the Gist
transport (`pebrel_app/src/sync_gist/`) and the GPUI Settings → Sync page with
startup auto-pull are implemented.

Superseded by [2026-12-28-gist-secret-sync.md](2026-12-28-gist-secret-sync.md)
for the secret-free scope, default-private visibility and single-passphrase
decision; op-log replay, `SyncCheck` and single-active-backend rules remain.

## Context

[`pebrel_app/src/sync.rs`](../../../../pebrel_app/src/sync.rs) synchronizes a
whitelisted settings/keybind/history snapshot over WebDAV with ETag optimistic
locking, Argon2id + AES-256-GCM (`NEBSYNC1`), a weak-passphrase gate and a
background OS-thread model. [Snapshot time](2026-12-12-settings-snapshot-time.md)
and [local input consistency](2026-12-12-local-input-consistency.md) record the
limits of whole-file `mtime` comparison: clock skew and sub-second edits cannot
be distinguished, and per-record deletion is absent.

The user asked for GitHub Gists as an additional sync backend using an
append-only **operation log replay** model to avoid multi-device conflicts,
with encrypted data and a way to **inspect the synchronization result**. Three
scope decisions were confirmed:

1. Only one backend is active at a time; sync completion must be verifiable.
2. Gists may be private or public (user-selectable); E2EE remains mandatory.
3. Gist sync uses a **separate passphrase** from WebDAV.

## Evidence

- Gist REST API (docs.github.com): `POST /gists` creates, `GET /gists/{id}`
  reads, `PATCH /gists/{id}` replaces file content (no atomic append, no
  `If-Match`/CAS); `GET /gists/{id}/commits` and `/{sha}` expose revisions.
  API file content is capped at 1 MB (`truncated: true`), files list at 300.
  Authenticated REST primary limit is 5,000 requests/hour with secondary
  content-creation limits; `gist` scope or "Gists" write permission is
  account-wide, not per gist.
- `pebrel_app/Cargo.toml` and `Cargo.lock` already pin `ureq 3`, `argon2`,
  `aes-gcm`, `base64`, `serde_json`, `sha2`, `hmac`, `zeroize`, `getrandom` and
  `update_proxy`; no new crate or workspace member is required.
- `pebrel_settings` has `zero_production_dependencies = true` in
  `architecture/dependencies.toml`; sync stays in `pebrel_app`.

## Decision

- **Single active backend** in `pebrel_sync.txt` (`backend=webdav|gist`,
  default `webdav`). WebDAV v1 snapshot mode stays intact. Enabling Gist performs
  a one-time genesis import from the local whitelist; the two backends are never
  bridged simultaneously.
- **Gist visibility is configurable** (`public=false` default, `public=true`
  allowed). All payload bytes remain E2EE encrypted; docs and UI must state that
  GitHub still sees gist existence, timestamps, size and account-level token scope.
- **Separate Gist credentials**: `PEBREL_GIST_TOKEN` and
  `PEBREL_GIST_PASSPHRASE`, stored in Windows Credential Manager
  (`Pebrel Gist Token`, `Pebrel Gist Sync Passphrase`) with the existing
  weak-passphrase gate applied to the Gist passphrase.
- **Append-only per-device op log**: entries carry `(device, seq, hlc, op,
  prev_hash, hash)`; `prev_hash` chains each device's own entries so offline
  concurrent writes never fork a single global chain. Op set is restricted to
  the existing whitelist and history tail: scalar set/delete, element-level
  add/remove for list keys and keybinds, and history line addition.
- **Deterministic replay**: `replay(genesis, sort(entries))` is a pure function
  ordered by `(hlc, device, seq)`. Scalars use LWW; list items and keybinds use
  element-level LWW with delete tombstones so older additions cannot resurrect
  removed entries; history is deduplicated, `ts`-ordered and capped at 2,000.
- **Encryption upgrade**: `NEBSYNC2` frame format seals batches of entries with
  Argon2id + AES-256-GCM, fresh salt/nonce per frame and AAD binding
  `gist_id`, frame sequence and previous frame hash. GitHub sees only ciphertext.
- **Sync verification**: a structured `SyncCheck` report (chain validity,
  entry/device counts, duplicates, conflict resolutions and a canonical state
  digest) is produced by the pure core and surfaced after every sync plus an
  explicit inspect action, so two endpoints can compare digests and detect
  truncated, tampered or diverged logs.
- **Convergence without CAS**: before PATCH, re-read the gist, decrypt and merge
  remote entries with local pending entries, replay locally, write local files
  first, then upload; compare `history[0].version` and retry on concurrent
  change. On 1 MB approach, compact to a fresh genesis frame plus recent tail.
- **Unchanged invariants**: background OS-thread network/KDF execution,
  zero encryption/network work when unconfigured, no credentials in the sync
  whitelist, `pebrel_settings` zero production dependencies.

## Rejected alternatives

- Running WebDAV and Gist simultaneously in both directions: doubles conflict
  surface with no user benefit under the single-backend decision.
- Extending the existing whole-file `mtime` merge to Gists: cannot express
  per-record deletion or deterministic multi-device replay.
- Sealing every op with its own Argon2id derivation: repeated ~0.1 s KDF cost
  per edit; frame sealing keeps the same security margin at lower cost.
- Plaintext or unencrypted public gists: rejected; E2EE is non-negotiable even
  when gist visibility is public.
- Treating gist revision SHA as an atomic compare-and-swap: GitHub does not
  provide conditional PATCH; optimistic retry is the strongest available guard.

## Consequences

Gist sync is eventually consistent: a narrow concurrent PATCH race can be
superseded by another revision, but re-read + deterministic merge + retry
converges without discarding entries. Losing the Gist passphrase makes remote
ciphertext unrecoverable. Token scope grants write access to the account's
gists, so UI must explain revocation and blast radius. `SyncCheck` reports are
diagnostics, not cryptographic proof of another device's local file state.

## Implementation notes

- `pebrel_sync.txt` gains `backend=webdav|gist`, `gist_id=`, `gist_public=`
  and `gist_secrets=`; defaults keep WebDAV unchanged. `sync::push`, `sync::pull`
  and `auto_pull_enabled` dispatch by backend, and `auto_pull=1` still requires
  a configured Gist id plus ready credentials before any network work.
- Gist files are `pebrel-log.b64` (`NEBSYNC2`, AAD binds gist id + generation),
  `pebrel-secrets.b64` (`NEBSECR1`) and plaintext `pebrel-meta.json`
  (`format`, `generation`, device, entry count, `has_secrets`). First push
  creates a placeholder gist only to obtain the server id, then deletes the
  placeholder in the first PATCH.
- Push performs local-diff op appends, remote decrypt/merge, local replay
  writeback, sealed generation upload and a read-back verification of the
  exact uploaded file strings. A mismatch (concurrent writer) triggers a
  bounded re-read/merge/retry loop (`MAX_PUSH_ATTEMPTS = 5`). `SyncCheck`
  (`entries`, `devices`, `duplicates`, `conflicts_resolved`, `chains_valid`,
  `state_digest`) is returned in every sync outcome and its summary is stored
  in `pebrel_gist_state.json`.
- Rate-limited `403/429` responses with `retry-after` or exhausted
  `x-ratelimit-remaining` are retried twice with a 60 s cap. Truncated API
  responses, wrong passphrases, tampered ciphertext and non-Pebrel gists fail
  closed. Files exceeding 900,000 characters are rejected before upload;
  automatic compaction to a fresh genesis frame is **not implemented yet**.
- Each installation generates a random device id stored in
  `pebrel_gist_state.json`; local logs persist in `pebrel_gist_log.json`.
- Pull appends the local diff to the local log before merging, so startup
  auto-pull and manual Pull keep unpushed local settings/keybinds while still
  applying remote entries. Push and Pull allocate the local HLC after observing
  the remote log (`max(now, local_max+1, remote_max+1)`), so a remote clock
  ahead cannot make a fresh local edit lose the replay order.
- The GPUI Settings appends a stable `sync` route (last section, grouped under
  connections, searchable via `settings.search.terms.sync`). It edits
  `SyncConfig` (backend, WebDAV URL/username, Gist id, visible/public,
  credential sync, auto-pull) and sends WebDAV/Gist credentials straight to the
  OS credential store; secret inputs are cleared after a successful save and
  never enter settings files. Public Gist visibility is only editable before a
  Gist exists; the switch locks once `gist_id` is set and UI text states the
  GitHub metadata/token-scope and public offline-guessing risks. Push/Pull/
  Check/Remove-secrets run on a dedicated OS thread (not the shared GPUI
  background executor) and save pending fields first; a process-wide mutex
  serializes Gist operations against startup auto-pull and other windows.
  `SyncConfig::save` keeps `allow_http` intact.
- `sync_gist::inspect` is a read-only verification: it checks local log chains,
  compares local settings/keybinds/history against replayed state
  (`local_pending`), fetches and decrypts the remote log, merges without
  writing, and reports `in_sync`, digests and counts via `GistInspection`,
  including local/remote pending credential state when credential sync is on.
  The Check button is shown for the Gist backend only; WebDAV keeps its
  previous behavior.
- GPUI startup spawns a background auto-pull when `auto_pull_enabled()` (gate
  evaluated off the UI thread); success sends `GpuiShellEvent::SyncPulled`,
  which reloads runtime settings and keybindings on all open workspaces. The
  legacy settings pane still exposes only the original WebDAV controls.
- Localized labels use typed `Message` ids in `en-US.json` and `zh-CN.json`;
  additional locales fall back to English. New keys stay within the 256 KiB
  translated-payload budget.

## Validation

`cargo test -p pebrel --bin pebrel sync` (54 tests) covers deterministic replay,
idempotent merge, conflicts, tombstones, chain tamper detection, whitelist
enforcement, history cap, frame crypto, mocked Gist CRUD with auth header
checks and public visibility, a simulated concurrent PATCH retry where both
writes survive, 403 rate-limit retry, truncated-response rejection, oversized
file rejection, multi-device settings round trip, pull preserving pending local
edits, future remote HLC ordering, and read-only inspection of in-sync,
pending-local and pending-credential states. Settings navigation/search tests
cover the new `sync` route and aliases; `cargo test -p pebrel --test
i18n_contract` covers catalogs and allocation contracts. Log compaction and
recovery beyond the 900k file cap remain future work recorded in
[2026-12-31-gist-log-compaction.md](2026-12-31-gist-log-compaction.md).

## Supersedes

None. Addresses the `Revisit when` condition of
[settings snapshot time](2026-12-12-settings-snapshot-time.md) for the new
Gist backend; WebDAV v1 behavior is unchanged.

## Revisit when

GitHub offers conditional gist writes, per-gist token scopes, or the user
requests simultaneous multi-backend bridging.
