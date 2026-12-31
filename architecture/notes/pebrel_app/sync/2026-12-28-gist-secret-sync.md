# Encrypted credential sync over GitHub Gists

## Status

Accepted by the user on 2026-12-28; extends
[2026-12-28-gist-op-log-sync.md](2026-12-28-gist-op-log-sync.md). Local
collection, three-way merge and writeback are implemented in
`pebrel_app/src/sync_credentials.rs`; the GPUI Settings → Sync page exposes the
separate credential passphrase field and the credential-sync toggle.

## Context

The earlier WebDAV sync policy (user decision 2026-07-28) excluded all secrets:
`nebula_settings.txt` and the op-log carry only whitelisted appearance/behavior
keys, SSH address-book hostnames and the recent history tail. Credentials live
in the OS credential manager under `Pebrel/SSH/<destination>`,
`private_key_credential_target(private_key)`, `ai_providers::credential_target`
(with `<target>/auth`), and `proxy_credential_target(destination)`; SSH private
key files live on disk.

The user now requires encrypted synchronization of:
1. SSH host passwords,
2. SSH private-key passphrases,
3. SSH private-key file bodies,
4. API keys / other generic secrets.

The user also decided that public gists remain allowed and that the credential
package uses a **separate high-entropy passphrase** from the Gist settings log.

## Evidence

- `pebrel_app/src/ssh_credentials.rs` exposes `load_stored_password`,
  `load_private_key_passphrase` and `load_generic_secret`, backed by
  `crate::platform::credentials` on all supported platforms.
- GitHub Gist REST API returns public gist content without authentication and
  caps single-file API responses at 1 MB; a public encrypted bundle is still
  downloadable for offline dictionary attacks.
- `pebrel_app/Cargo.toml` already pins `argon2`, `aes-gcm`, `base64`,
  `serde_json` and `zeroize`.

## Decision

- Keep the whitelisted settings/keybind/history op-log (`NEBSYNC2`) strictly
  secret-free. Add a **separate credential ciphertext package** (`NEBSECR1`)
  as a distinct file in the same gist, sealed with its own passphrase, salt,
  nonce and AAD binding `gist_id` and purpose. Never store credentials in the
  append-only op-log: an append-only log cannot replace or delete a rotated
  credential. Replacing or removing `pebrel-secrets.b64` only cleans the
  current Gist revision; GitHub retains earlier revisions, so true revocation
  requires rotating the actual credentials or deleting the Gist.
- Enforce a high-entropy gate for the credential passphrase: the existing weak
  blacklist plus a minimum length and character-class diversity requirement.
  Use stronger Argon2id parameters (64 MiB, t=3, p=4) on the background thread
  only; derive keys into `zeroize::Zeroizing` buffers.
- `SecretBundle` stores base64-encoded entries keyed by credential target, plus
  private-key file entries keyed by a relative path hint and content hash
  fingerprint (never an absolute local path). On writeback, never overwrite an
  existing private key file on the receiving device; report a conflict instead.
- Local plaintext stays in the OS credential manager / original key path;
  `nebula_settings.txt` remains secret-free.
- Public gists remain permitted by explicit user decision. UI/docs must state
  that public encrypted credentials are exposed to offline guessing and that
  compromise of both the GitHub token and either passphrase exposes the
  corresponding data; loss of the credential passphrase makes remote secrets
  unrecoverable.

## Rejected alternatives

- Encoding credentials as op-log operations: append-only history prevents true
  deletion of rotated keys or revoked passwords.
- Reusing the 19 MiB / t=2 / p=1 KDF used for low-sensitivity preferences:
  insufficient margin for private keys and passwords.
- Writing secrets into `nebula_settings.txt` or syncing raw credential-manager
  entries without a separate container: breaks the file-level whitelist and
  cross-platform target mapping.
- Forcing private gists when credentials are enabled: explicitly rejected by
  the user; the risk is documented instead.

## Implementation notes

- Credential sync is opt-in via `gist_secrets=1` plus
  `PEBREL_GIST_SECRET_PASSPHRASE` (or the `Pebrel Gist Secrets Passphrase`
  credential-manager entry); the settings log stays secret-free otherwise.
- Collection discovers only known Pebrel namespaces: SSH profile destination
  and proxy targets (`Pebrel/SSH/...`), private keys listed by profiles (file
  body plus `Pebrel/SSH/KeyPassphrase/<sha512>` passphrase), and AI provider
  key/auth targets (`Pebrel/AI/<id>` and `<id>/auth`). Targets outside these
  namespaces are rejected on merge/apply.
- Remote and baseline target names are used to read the true local OS-store
  state before a three-way merge, because the credential store cannot be
  enumerated. Entry changes and deletions use the HMAC baseline stored in
  `pebrel_gist_state.json`; the HMAC key is a random local secret in the OS
  credential store (`Pebrel Gist Baseline Key`).
- Private-key files are additive-only and content-addressed by fingerprint;
  they are never deleted by sync. Writeback targets `~/.ssh/<name>` and never
  overwrites a differing existing file — conflicts are reported in the sync
  outcome (`key_conflicts=N`). Path hints are `.ssh/<name>` or the bare name.
  Push and pull skip fingerprints already collected from local profiles, so a
  key stored under `~/keys/...` is not duplicated into `~/.ssh`; only
  remote-new keys are written there.
- A missing remote secrets file means "not synced yet", never deletion. Once a
  remote bundle exists, local revocations can replace it with an empty sealed
  bundle and propagate to other devices.
- Turning `gist_secrets` off stops reading/writing the bundle but leaves any
  existing remote file in place; push/pull results warn about it. The explicit
  "remove synced credentials from Gist" action deletes the current file and
  clears the local baseline, and its confirmation plus docs state that Gist
  revision history may retain earlier ciphertext.
- `SyncCheck` (`inspect`) also compares local credential tags and key-file
  fingerprints against the HMAC baseline and the remote bundle digest against
  the last synced digest, so Check reports pending local or remote credential
  changes instead of claiming "in sync".
- Gist visibility is chosen at creation and cannot be changed afterwards; the
  UI locks the Public Gist switch once `gist_id` is set and displays the
  GitHub metadata/token-scope and public-gist offline-guessing warnings.

## Consequences

This supersedes the 2026-07-28 "credentials never enter sync" boundary for the
opt-in Gist backend only. WebDAV remains secret-free. Multi-device credential
recovery requires the separate credential passphrase on each device, and
private-key file placement may need manual resolution when a target already has
a key at the hinted path. Removing a credential file or disabling credential
sync does not revoke GitHub revision history; users must rotate affected
passwords/keys or delete and recreate the Gist.

## Validation

`cargo test -p pebrel --bin pebrel sync` covers `NEBSECR1` round trip, wrong
passphrase, tampered ciphertext, AAD mismatch, weak-passphrase rejection,
base64 integrity, credential discovery, three-way merge (local change, remote
addition, deletion, conflict), target-namespace rejection, non-overwriting key
writeback, skipping already-local key fingerprints, remote-secret removal,
local/remote pending credential inspection, and mocked multi-device Gist
credential round trip with conflict reporting. Explicit key delete propagation
remains intentionally unsupported (private-key files are additive-only);
interactive UI acceptance on a real GitHub account is still pending.

## Supersedes

[2026-12-28-gist-op-log-sync.md](2026-12-28-gist-op-log-sync.md) only for the
secret-free scope, default-private restriction and single-passphrase decision;
its op-log replay, `SyncCheck` and single-active-backend decisions remain in
force.

## Revisit when

The user reverts to settings-only sync, requests forced-private gists, or adds
a platform-neutral secret store that can exchange entries without file hints.
