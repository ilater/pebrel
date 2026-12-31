//! Local credential collection, three-way merge and writeback for Gist sync.
//!
//! Credentials never enter the append-only settings op-log. This module owns
//! the separate replaceable `SecretBundle` side: it discovers which known
//! credential targets exist locally (SSH host passwords, SSH proxy passwords,
//! private-key passphrases and key files, AI provider keys and auth documents),
//! merges local and remote bundles against a per-device hash baseline, and
//! applies the result without ever overwriting a different existing private
//! key file on disk.
//!
//! Decision record: `architecture/notes/pebrel_app/sync/2026-12-28-gist-secret-sync.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use hmac::{Hmac, KeyInit as _, Mac as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::sync_crypto::SecretBundle;

/// Extra credential-manager entry holding the random key that authenticates
/// the local baseline file. It never leaves the machine and is not synced.
const BASELINE_KEY_TARGET: &str = "Pebrel Gist Baseline Key";
const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;

/// Credential-manager adapter. Production uses the OS store; tests use memory.
pub trait CredentialAccess {
    fn load(&self, target: &str) -> Result<Option<Vec<u8>>, String>;
    fn store(&self, target: &str, secret: &[u8]) -> Result<(), String>;
    fn delete(&self, target: &str) -> Result<(), String>;
}

#[derive(Debug, Default)]
pub struct PlatformCredentials;

impl CredentialAccess for PlatformCredentials {
    fn load(&self, target: &str) -> Result<Option<Vec<u8>>, String> {
        crate::ssh_credentials::load_generic_secret(target)
            .map_err(|err| format!("读取系统凭据失败：{err}"))
    }

    fn store(&self, target: &str, secret: &[u8]) -> Result<(), String> {
        crate::ssh_credentials::store_generic_secret(target, secret)
            .map_err(|err| format!("写入系统凭据失败：{err}"))
    }

    fn delete(&self, target: &str) -> Result<(), String> {
        crate::ssh_credentials::delete_generic_secret(target)
            .map_err(|err| format!("删除系统凭据失败：{err}"))
    }
}

/// Baseline of the last synchronized credential state: only keyed tags and
/// path hints, never plaintext secrets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretBaseline {
    #[serde(default)]
    pub entries: BTreeMap<String, String>,
    #[serde(default)]
    pub key_files: BTreeMap<String, String>,
}

impl SecretBaseline {
    pub fn capture(bundle: &SecretBundle, key: &BaselineKey) -> Result<Self, String> {
        let mut entries = BTreeMap::new();
        for target in bundle.entries.keys() {
            validate_target(target)?;
            let value =
                bundle.secret(target)?.ok_or_else(|| format!("凭据包缺少目标：{target}"))?;
            entries.insert(target.clone(), key.tag(target, &value));
        }
        let key_files = bundle
            .key_files
            .iter()
            .map(|(fingerprint, entry)| {
                validate_key_file_hint(&entry.path_hint)?;
                Ok((fingerprint.clone(), entry.path_hint.clone()))
            })
            .collect::<Result<BTreeMap<_, _>, String>>()?;
        Ok(Self { entries, key_files })
    }
}

/// HMAC key used for baseline tags so the local baseline file never exposes
/// plaintext password hashes without access to the OS credential store.
#[derive(Debug, Clone)]
pub struct BaselineKey([u8; 32]);

impl BaselineKey {
    pub fn load_or_create(credentials: &dyn CredentialAccess) -> Result<Self, String> {
        match credentials.load(BASELINE_KEY_TARGET)? {
            Some(bytes) if bytes.len() == 32 => {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                Ok(Self(key))
            },
            Some(_) => Err("本地凭据同步基线密钥损坏".into()),
            None => {
                let mut key = [0u8; 32];
                getrandom::fill(&mut key).map_err(|err| format!("rng: {err}"))?;
                credentials.store(BASELINE_KEY_TARGET, &key)?;
                Ok(Self(key))
            },
        }
    }

    fn tag(&self, target: &str, value: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC 接受任意长度密钥");
        mac.update(&(target.len() as u64).to_be_bytes());
        mac.update(target.as_bytes());
        mac.update(value);
        let bytes = mac.finalize().into_bytes();
        let mut hex = String::with_capacity(64);
        for byte in bytes {
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }
}

/// Only Pebrel's own SSH and AI credential namespaces may be written or
/// deleted through sync; a malicious remote bundle cannot target other apps.
pub fn valid_target(target: &str) -> bool {
    if target.len() > 512 || target.contains(['\r', '\n', '\0']) {
        return false;
    }
    if !(target.starts_with("Pebrel/SSH/") || target.starts_with("Pebrel/AI/")) {
        return false;
    }
    !target.split('/').any(|part| part == "..")
}

fn validate_target(target: &str) -> Result<(), String> {
    if valid_target(target) {
        Ok(())
    } else {
        Err(format!("凭据目标不在允许命名空间内：{target}"))
    }
}

/// Relative path hint for a private-key file. Never includes the user name:
/// `.ssh/<name>` for files under `.ssh`, otherwise the bare file name.
pub fn key_file_hint(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    if name.is_empty()
        || name == "."
        || name == ".."
        || name == ".ssh"
        || name.contains(['/', '\\', '\r', '\n', '\0'])
    {
        return None;
    }
    let parent = path.parent().and_then(|parent| parent.file_name()).and_then(|name| name.to_str());
    if parent.is_some_and(|parent| parent.eq_ignore_ascii_case(".ssh")) {
        Some(format!(".ssh/{name}"))
    } else {
        Some(name.to_owned())
    }
}

pub fn validate_key_file_hint(hint: &str) -> Result<(), String> {
    let parts: Vec<&str> = hint.split('/').collect();
    let name = match parts.as_slice() {
        [name] => *name,
        [".ssh", name] => *name,
        _ => return Err("私钥路径提示必须是 `名字` 或 `.ssh/名字`".into()),
    };
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['\\', ':', '\r', '\n', '\0'])
    {
        return Err("私钥路径提示无效".into());
    }
    Ok(())
}

/// Resolve a remote key hint to a local `~/.ssh/<name>` destination.
pub fn resolve_key_file_destination(home: &Path, hint: &str) -> Result<PathBuf, String> {
    validate_key_file_hint(hint)?;
    let name = hint.rsplit('/').next().expect("validated non-empty");
    Ok(home.join(".ssh").join(name))
}

fn decode_secret(bundle: &SecretBundle, target: &str) -> Result<Option<Vec<u8>>, String> {
    bundle.secret(target)
}

fn collect_target(
    credentials: &dyn CredentialAccess,
    target: &str,
    bundle: &mut SecretBundle,
) -> Result<(), String> {
    validate_target(target)?;
    if let Some(secret) = credentials.load(target)?
        && !secret.is_empty()
    {
        bundle.set_secret(target.to_owned(), &secret);
    }
    Ok(())
}

/// Discover locally stored credentials and private-key files.
pub fn collect(
    credentials: &dyn CredentialAccess,
    data_dir: &Path,
) -> Result<SecretBundle, String> {
    let mut bundle = SecretBundle::new();

    let profiles_path = data_dir.join("ssh_profiles.json");
    if profiles_path.exists() {
        let profiles = crate::ssh_profiles::SshProfiles::load(&profiles_path)
            .map_err(|err| format!("读取 SSH 配置失败：{err}"))?;
        for profile in profiles.profiles() {
            collect_target(
                credentials,
                &crate::ssh_credentials::credential_target(&profile.destination),
                &mut bundle,
            )?;
            if let Some(proxy_target) =
                profile.connection.proxy_credential_target(&profile.destination)
            {
                collect_target(credentials, &proxy_target, &mut bundle)?;
            }
            for key_path in &profile.private_keys {
                collect_key_file(credentials, key_path, &mut bundle)?;
            }
        }
    }

    let providers_path = data_dir.join("pebrel_providers.json");
    if providers_path.exists() {
        let bytes = std::fs::read(&providers_path)
            .map_err(|err| format!("读取 AI 提供商配置失败：{err}"))?;
        if !bytes.is_empty() {
            let store: crate::ai_providers::ProviderStore = serde_json::from_slice(&bytes)
                .map_err(|err| format!("AI 提供商配置损坏：{err}"))?;
            for provider in &store.providers {
                let target = crate::ai_providers::credential_target(&provider.id);
                collect_target(credentials, &target, &mut bundle)?;
                collect_target(credentials, &format!("{target}/auth"), &mut bundle)?;
            }
        }
    }

    Ok(bundle)
}

/// Fill in locally stored credentials for targets already known from the
/// remote bundle or baseline. The OS credential store cannot be enumerated, so
/// target names from the synced view are used to read the true local state for
/// every known entry before a three-way merge.
pub fn augment_local(
    bundle: &mut SecretBundle,
    credentials: &dyn CredentialAccess,
    targets: impl IntoIterator<Item = String>,
) -> Result<(), String> {
    for target in targets {
        if !valid_target(&target) || bundle.entries.contains_key(&target) {
            continue;
        }
        if let Some(secret) = credentials.load(&target)?
            && !secret.is_empty()
        {
            bundle.set_secret(target, &secret);
        }
    }
    Ok(())
}

fn collect_key_file(
    credentials: &dyn CredentialAccess,
    path: &Path,
    bundle: &mut SecretBundle,
) -> Result<(), String> {
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("读取私钥文件失败：{}：{err}", path.display())),
    };
    if !metadata.is_file() {
        return Ok(());
    }
    if metadata.len() > MAX_KEY_FILE_BYTES {
        return Err(format!("私钥文件过大（上限 64 KiB）：{}", path.display()));
    }
    let content = match std::fs::read(path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("读取私钥文件失败：{}：{err}", path.display())),
    };
    let Some(hint) = key_file_hint(path) else { return Ok(()) };
    bundle.set_key_file(hint, &content)?;
    let target = crate::ssh_credentials::private_key_credential_target(&content);
    if let Some(passphrase) = credentials.load(&target)?
        && !passphrase.is_empty()
    {
        bundle.set_secret(target, &passphrase);
    }
    Ok(())
}

fn bundle_key_content(bundle: &SecretBundle, fingerprint: &str) -> Result<Option<Vec<u8>>, String> {
    bundle.key_file_content(fingerprint)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecretMergeReport {
    pub from_remote: usize,
    pub from_local: usize,
    /// Entries absent from the merged result that existed in the baseline.
    pub deletions: usize,
    pub conflicts: usize,
    pub key_files_added: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeOutcome {
    pub bundle: SecretBundle,
    pub report: SecretMergeReport,
}

/// Deterministic three-way merge of credential bundles. Local wins on a true
/// conflict and the conflict is reported; deletions propagate when only one
/// side changed relative to the baseline.
pub fn merge(
    local: &SecretBundle,
    remote: &SecretBundle,
    base: &SecretBaseline,
    key: &BaselineKey,
) -> Result<MergeOutcome, String> {
    for target in local.entries.keys().chain(remote.entries.keys()) {
        validate_target(target)?;
    }
    let mut bundle = SecretBundle::new();
    let mut report = SecretMergeReport::default();

    let mut targets: BTreeSet<&str> = BTreeSet::new();
    targets.extend(local.entries.keys().map(String::as_str));
    targets.extend(remote.entries.keys().map(String::as_str));
    targets.extend(base.entries.keys().map(String::as_str));

    for target in targets {
        let lv = decode_secret(local, target)?;
        let rv = decode_secret(remote, target)?;
        if lv != rv {
            validate_target(target)?;
        }
        let baseline = base.entries.get(target);
        let local_tag = lv.as_deref().map(|value| key.tag(target, value));
        let remote_tag = rv.as_deref().map(|value| key.tag(target, value));

        let from_remote = lv != rv && local_tag.as_ref() == baseline;
        let from_local = lv != rv && !from_remote && remote_tag.as_ref() == baseline;
        let conflict = lv != rv && !from_remote && !from_local;

        let chosen = if from_remote {
            report.from_remote += 1;
            rv
        } else if conflict {
            report.conflicts += 1;
            lv
        } else {
            if from_local {
                report.from_local += 1;
            }
            lv
        };
        match chosen {
            Some(value) => {
                bundle.set_secret(target.to_owned(), &value);
            },
            None => {
                if baseline.is_some() {
                    report.deletions += 1;
                }
            },
        }
    }

    // Private-key files are additive-only: local absence may simply mean the
    // key is not referenced by any local SSH profile, so remote keys are never
    // removed by a merge. Content is addressed by fingerprint, so identical
    // fingerprints carry identical bytes.
    let mut fingerprints: BTreeSet<&str> = BTreeSet::new();
    fingerprints.extend(local.key_files.keys().map(String::as_str));
    fingerprints.extend(remote.key_files.keys().map(String::as_str));

    for fingerprint in fingerprints {
        let l = local.key_files.get(fingerprint);
        let r = remote.key_files.get(fingerprint);
        let chosen = match (l, r) {
            (Some(entry), _) => Some(entry),
            (None, Some(entry)) => {
                report.key_files_added += 1;
                Some(entry)
            },
            (None, None) => None,
        };
        let Some(entry) = chosen else { continue };
        validate_key_file_hint(&entry.path_hint)?;
        let content = bundle_key_content(local, fingerprint)?
            .or(bundle_key_content(remote, fingerprint)?)
            .ok_or_else(|| format!("私钥条目缺失：{fingerprint}"))?;
        bundle.set_key_file(entry.path_hint.clone(), &content)?;
    }

    Ok(MergeOutcome { bundle, report })
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyReport {
    pub stored: usize,
    pub deleted: usize,
    pub key_files_written: usize,
    pub key_files_present: usize,
    pub key_file_conflicts: Vec<String>,
}

/// Apply a merged bundle to the local OS credential store and `~/.ssh`.
/// Existing private-key files are never overwritten; mismatches are reported.
/// `skip_key_files` holds fingerprints already collected from local paths so
/// syncing never duplicates a local key into `~/.ssh`; only remote-new keys are
/// written to the SSH directory.
pub fn apply(
    bundle: &SecretBundle,
    base: &SecretBaseline,
    credentials: &dyn CredentialAccess,
    home: Option<&Path>,
    skip_key_files: &BTreeSet<String>,
) -> Result<ApplyReport, String> {
    let mut report = ApplyReport::default();
    for target in bundle.entries.keys() {
        validate_target(target)?;
        let value = bundle.secret(target)?.ok_or_else(|| format!("凭据包缺少目标：{target}"))?;
        let existing = credentials.load(target)?;
        if existing.as_deref() != Some(value.as_slice()) {
            credentials.store(target, &value)?;
            report.stored += 1;
        }
    }
    for target in base.entries.keys() {
        if !valid_target(target) {
            continue;
        }
        if !bundle.entries.contains_key(target) && credentials.load(target)?.is_some() {
            credentials.delete(target)?;
            report.deleted += 1;
        }
    }

    for entry in bundle.key_files.values() {
        if skip_key_files.contains(&entry.fingerprint) {
            continue;
        }
        validate_key_file_hint(&entry.path_hint)?;
        let Some(home) = home else {
            report.key_file_conflicts.push(format!("{}（无法确定主目录）", entry.path_hint));
            continue;
        };
        let destination = resolve_key_file_destination(home, &entry.path_hint)?;
        let content = bundle
            .key_file_content(&entry.fingerprint)?
            .ok_or_else(|| format!("私钥条目缺失：{}", entry.fingerprint))?;
        if destination.exists() {
            let existing = std::fs::read(&destination)
                .map_err(|err| format!("读取已有私钥失败：{}：{err}", destination.display()))?;
            if existing == content {
                report.key_files_present += 1;
            } else {
                report.key_file_conflicts.push(entry.path_hint.clone());
            }
            continue;
        }
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| format!("创建 SSH 目录失败：{}：{err}", parent.display()))?;
            crate::platform::private_file::restrict_ssh_directory(parent);
        }
        crate::atomic_file::write_private(&destination, &content)
            .map_err(|err| format!("写入私钥失败：{}：{err}", destination.display()))?;
        report.key_files_written += 1;
    }
    Ok(report)
}

/// Short hex digest of a bundle without exposing any values (for reports).
pub fn bundle_digest(bundle: &SecretBundle) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bundle.digest().as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in hasher.finalize() {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MemoryCredentials {
        map: Mutex<BTreeMap<String, Vec<u8>>>,
    }

    impl CredentialAccess for MemoryCredentials {
        fn load(&self, target: &str) -> Result<Option<Vec<u8>>, String> {
            Ok(self.map.lock().unwrap().get(target).cloned())
        }

        fn store(&self, target: &str, secret: &[u8]) -> Result<(), String> {
            self.map.lock().unwrap().insert(target.to_owned(), secret.to_vec());
            Ok(())
        }

        fn delete(&self, target: &str) -> Result<(), String> {
            self.map.lock().unwrap().remove(target);
            Ok(())
        }
    }

    impl MemoryCredentials {
        fn get(&self, target: &str) -> Option<Vec<u8>> {
            self.map.lock().unwrap().get(target).cloned()
        }

        fn insert(&self, target: &str, secret: &[u8]) {
            self.map.lock().unwrap().insert(target.to_owned(), secret.to_vec());
        }
    }

    fn key() -> BaselineKey {
        let credentials = MemoryCredentials::default();
        BaselineKey::load_or_create(&credentials).unwrap()
    }

    #[test]
    fn collect_discovers_ssh_passwords_keys_and_ai_credentials() {
        let root = tempfile::tempdir().unwrap();
        let data_dir = root.path().join("data");
        let home = root.path().join("home");
        let key_dir = home.join(".ssh");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&key_dir).unwrap();
        let key_path = key_dir.join("id_ed25519");
        let key_bytes = b"-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEY\n-----END-----";
        std::fs::write(&key_path, key_bytes).unwrap();

        let profiles = serde_json::json!({
            "version": 1,
            "profiles": [{
                "destination": "alice@example.com",
                "auth": "password",
                "private_keys": [key_path.to_string_lossy()],
            }]
        });
        std::fs::write(data_dir.join("ssh_profiles.json"), profiles.to_string()).unwrap();
        let providers = serde_json::json!({
            "active_id": "preset-openai",
            "providers": [{
                "id": "preset-openai", "name": "OpenAI", "kind": "open_ai",
                "base_url": "https://api.openai.com/v1", "model": "gpt"
            }]
        });
        std::fs::write(data_dir.join("pebrel_providers.json"), providers.to_string()).unwrap();

        let credentials = MemoryCredentials::default();
        credentials.insert("Pebrel/SSH/alice@example.com", b"ssh-pass");
        let passphrase_target = crate::ssh_credentials::private_key_credential_target(key_bytes);
        credentials.insert(&passphrase_target, b"key-passphrase");
        credentials.insert("Pebrel/AI/preset-openai", b"sk-test");
        credentials.insert("Pebrel/AI/preset-openai/auth", b"auth-doc");

        let bundle = collect(&credentials, &data_dir).unwrap();
        assert_eq!(bundle.secret("Pebrel/SSH/alice@example.com").unwrap().unwrap(), b"ssh-pass");
        assert_eq!(bundle.secret(&passphrase_target).unwrap().unwrap(), b"key-passphrase");
        assert_eq!(bundle.secret("Pebrel/AI/preset-openai").unwrap().unwrap(), b"sk-test");
        assert_eq!(bundle.secret("Pebrel/AI/preset-openai/auth").unwrap().unwrap(), b"auth-doc");
        assert_eq!(bundle.key_files.len(), 1);
        let entry = bundle.key_files.values().next().unwrap();
        assert_eq!(entry.path_hint, ".ssh/id_ed25519");
        assert_eq!(bundle.key_file_content(&entry.fingerprint).unwrap().unwrap(), key_bytes);
    }

    #[test]
    fn three_way_merge_handles_local_change_remote_addition_and_deletion() {
        let credentials = MemoryCredentials::default();
        let baseline_key = BaselineKey::load_or_create(&credentials).unwrap();
        let mut base_bundle = SecretBundle::new();
        base_bundle.set_secret("Pebrel/SSH/host-a".into(), b"old-a");
        base_bundle.set_secret("Pebrel/SSH/host-b".into(), b"old-b");
        base_bundle.set_secret("Pebrel/SSH/host-c".into(), b"old-c");
        let base = SecretBaseline::capture(&base_bundle, &baseline_key).unwrap();

        // Local changed host-a; deleted host-c. Remote changed host-b, added host-d.
        let mut local = SecretBundle::new();
        local.set_secret("Pebrel/SSH/host-a".into(), b"new-a");
        local.set_secret("Pebrel/SSH/host-b".into(), b"old-b");
        let mut remote = SecretBundle::new();
        remote.set_secret("Pebrel/SSH/host-a".into(), b"old-a");
        remote.set_secret("Pebrel/SSH/host-b".into(), b"new-b");
        remote.set_secret("Pebrel/SSH/host-c".into(), b"old-c");
        remote.set_secret("Pebrel/SSH/host-d".into(), b"new-d");

        let outcome = merge(&local, &remote, &base, &baseline_key).unwrap();
        assert_eq!(outcome.bundle.secret("Pebrel/SSH/host-a").unwrap().unwrap(), b"new-a");
        assert_eq!(outcome.bundle.secret("Pebrel/SSH/host-b").unwrap().unwrap(), b"new-b");
        assert_eq!(outcome.bundle.secret("Pebrel/SSH/host-c").unwrap(), None);
        assert_eq!(outcome.bundle.secret("Pebrel/SSH/host-d").unwrap().unwrap(), b"new-d");
        assert_eq!(outcome.report.conflicts, 0);
        assert_eq!(outcome.report.deletions, 1);
        assert_eq!(outcome.report.from_remote, 2);
    }

    #[test]
    fn true_conflict_keeps_local_and_is_reported() {
        let credentials = MemoryCredentials::default();
        let baseline_key = BaselineKey::load_or_create(&credentials).unwrap();
        let mut base_bundle = SecretBundle::new();
        base_bundle.set_secret("Pebrel/SSH/host".into(), b"base");
        let base = SecretBaseline::capture(&base_bundle, &baseline_key).unwrap();
        let mut local = SecretBundle::new();
        local.set_secret("Pebrel/SSH/host".into(), b"local");
        let mut remote = SecretBundle::new();
        remote.set_secret("Pebrel/SSH/host".into(), b"remote");
        let outcome = merge(&local, &remote, &base, &baseline_key).unwrap();
        assert_eq!(outcome.bundle.secret("Pebrel/SSH/host").unwrap().unwrap(), b"local");
        assert_eq!(outcome.report.conflicts, 1);
    }

    #[test]
    fn merge_rejects_targets_outside_pebrel_namespaces() {
        let credentials = MemoryCredentials::default();
        let baseline_key = BaselineKey::load_or_create(&credentials).unwrap();
        let mut remote = SecretBundle::new();
        remote.set_secret("OtherApp/Token".into(), b"evil");
        assert!(
            merge(&SecretBundle::new(), &remote, &SecretBaseline::default(), &baseline_key)
                .is_err()
        );
    }

    #[test]
    fn apply_writes_new_keys_keeps_existing_files_and_deletes_revoked_secrets() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        let credentials = MemoryCredentials::default();
        credentials.insert("Pebrel/SSH/host", b"old");
        let baseline_key = BaselineKey::load_or_create(&credentials).unwrap();
        let mut base_bundle = SecretBundle::new();
        base_bundle.set_secret("Pebrel/SSH/host".into(), b"old");
        base_bundle.set_secret("Pebrel/SSH/removed".into(), b"gone");
        let base = SecretBaseline::capture(&base_bundle, &baseline_key).unwrap();
        credentials.insert("Pebrel/SSH/removed", b"gone");

        let existing_key = home.join(".ssh/id_ed25519");
        std::fs::write(&existing_key, b"local-key").unwrap();

        let mut bundle = SecretBundle::new();
        bundle.set_secret("Pebrel/SSH/host".into(), b"new");
        bundle.set_key_file(".ssh/id_ed25519".into(), b"remote-key").unwrap();
        bundle.set_key_file("id_rsa".into(), b"new-key").unwrap();
        let skipped = bundle.set_key_file("already-local".into(), b"local-collected").unwrap();

        let skip: BTreeSet<String> = [skipped].into();
        let report = apply(&bundle, &base, &credentials, Some(&home), &skip).unwrap();
        assert_eq!(credentials.get("Pebrel/SSH/host").unwrap(), b"new");
        assert_eq!(credentials.get("Pebrel/SSH/removed"), None);
        assert_eq!(report.stored, 1);
        assert_eq!(report.deleted, 1);
        assert_eq!(std::fs::read(&existing_key).unwrap(), b"local-key");
        assert_eq!(report.key_file_conflicts, vec![".ssh/id_ed25519".to_owned()]);
        assert_eq!(report.key_files_written, 1);
        assert_eq!(std::fs::read(home.join(".ssh/id_rsa")).unwrap(), b"new-key");
        assert!(!home.join(".ssh/already-local").exists());
    }

    #[test]
    fn key_file_hint_never_leaks_absolute_user_paths() {
        assert_eq!(
            key_file_hint(Path::new("/home/alice/.ssh/id_ed25519")).as_deref(),
            Some(".ssh/id_ed25519")
        );
        assert_eq!(key_file_hint(Path::new("/home/alice/keys/id_rsa")).as_deref(), Some("id_rsa"));
        // Backslashes are ordinary filename characters on Unix, so only a
        // Windows host parses the Windows path into a bare file name. Use a
        // runtime check instead of `#[cfg]` to stay within the platform-cfg budget.
        let windows_hint = key_file_hint(Path::new("C:\\Users\\alice\\keys\\id_rsa"));
        let expected = if std::path::MAIN_SEPARATOR == '\\' { Some("id_rsa") } else { None };
        assert_eq!(windows_hint.as_deref(), expected);
        assert_eq!(key_file_hint(Path::new("/home/alice/.ssh/")), None);
        assert!(validate_key_file_hint("../id_rsa").is_err());
        assert!(validate_key_file_hint("dir/id_rsa").is_err());
        assert!(validate_key_file_hint(".ssh/../id_rsa").is_err());
        assert_eq!(
            resolve_key_file_destination(Path::new("/home/bob"), ".ssh/id_ed25519").unwrap(),
            Path::new("/home/bob/.ssh/id_ed25519")
        );
        assert_eq!(
            resolve_key_file_destination(Path::new("/home/bob"), "id_ed25519").unwrap(),
            Path::new("/home/bob/.ssh/id_ed25519")
        );
    }
}
