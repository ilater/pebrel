//! GitHub Gist encrypted sync backend (append-only op-log + replaceable secrets).
//!
//! Gist transport has no conditional write (`If-Match`/CAS): a push re-reads
//! the gist, merges remote log entries with local pending entries, replays the
//! merged log into local files, uploads the sealed next generation and then
//! re-reads to verify our exact payload won; a concurrent writer triggers a
//! bounded re-read/merge/retry loop. Settings/keybind/history stay in a
//! secret-free op-log (`NEBSYNC2`); credentials live in a separate replaceable
//! bundle (`NEBSECR1`) merged three-way against a local HMAC baseline.
//!
//! Decision records: `architecture/notes/pebrel_app/sync/2026-12-28-gist-op-log-sync.md`
//! and `2026-12-28-gist-secret-sync.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::sync::{self, LIST_KEYS, SYNC_KEYS, SyncBackend, SyncConfig, SyncOutcome, SyncPayload};
use crate::sync_credentials::{
    self, BaselineKey, CredentialAccess, PlatformCredentials, SecretBaseline,
};
use crate::sync_crypto::{self, SecretBundle};
use crate::sync_log::{ElementKind, Log, Op, SyncCheck};

#[cfg(test)]
mod tests;

const DEFAULT_API_BASE: &str = "https://api.github.com";
const LOG_FILE: &str = "pebrel-log.b64";
const SECRETS_FILE: &str = "pebrel-secrets.b64";
const META_FILE: &str = "pebrel-meta.json";
const PLACEHOLDER_FILE: &str = "pebrel-sync-placeholder.txt";
const PLACEHOLDER_TEXT: &str =
    "Pebrel end-to-end encrypted sync store. These files are managed by Pebrel.";
const META_FORMAT: u32 = 1;
const LOCAL_LOG_FILE: &str = "pebrel_gist_log.json";
const LOCAL_STATE_FILE: &str = "pebrel_gist_state.json";

const TOKEN_ENV: &str = "PEBREL_GIST_TOKEN";
const PASSPHRASE_ENV: &str = "PEBREL_GIST_PASSPHRASE";
const SECRETS_PASSPHRASE_ENV: &str = "PEBREL_GIST_SECRET_PASSPHRASE";
const TOKEN_TARGET: &str = "Pebrel Gist Token";
const PASSPHRASE_TARGET: &str = "Pebrel Gist Sync Passphrase";
const SECRETS_PASSPHRASE_TARGET: &str = "Pebrel Gist Secrets Passphrase";

const MAX_FILE_CHARS: usize = 900_000;
const MAX_PUSH_ATTEMPTS: usize = 5;
const MAX_RATE_LIMIT_RETRIES: usize = 2;
const MAX_RETRY_DELAY: Duration = Duration::from_secs(60);
const MAX_HISTORY_LINE_BYTES: usize = 4000;

/// Runtime context for Gist sync. Production builds it from environment and OS
/// credentials; tests inject a mock API base, temp data dir and memory store.
pub(crate) struct GistContext<'a> {
    pub api_base: String,
    pub data_dir: PathBuf,
    pub home: Option<PathBuf>,
    pub token: String,
    pub passphrase: String,
    pub secrets_passphrase: Option<String>,
    pub credentials: &'a dyn CredentialAccess,
    pub on_gist_created: Option<fn(&str) -> Result<(), String>>,
}

#[derive(Debug)]
struct SyncRun {
    outcome: SyncOutcome,
    #[cfg(test)]
    created_gist_id: Option<String>,
}

fn now_millis() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn persist_created_gist(id: &str) -> Result<(), String> {
    let mut cfg = SyncConfig::load();
    if cfg.backend != SyncBackend::Gist {
        return Err("当前同步后端不是 Gist，拒绝写回 Gist id".into());
    }
    cfg.gist_id = id.to_owned();
    cfg.save()
}

fn load_secret(
    credentials: &dyn CredentialAccess,
    env: &str,
    target: &str,
) -> Result<Option<String>, String> {
    if let Ok(value) = std::env::var(env) {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return Ok(Some(trimmed.to_owned()));
        }
    }
    match credentials.load(target)? {
        Some(bytes) => {
            let text =
                String::from_utf8(bytes).map_err(|_| format!("凭据 {target} 不是有效 UTF-8"))?;
            let trimmed = text.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        },
        None => Ok(None),
    }
}

fn gist_passphrase_weakness(passphrase: &str, token: &str) -> Option<&'static str> {
    if passphrase.chars().count() < 8 {
        return Some("Gist 同步口令太短（至少 8 个字符）");
    }
    if passphrase.chars().any(char::is_control) {
        return Some("Gist 同步口令不能包含控制字符");
    }
    if crate::sync::WEAK_PASSPHRASES.contains(&passphrase.to_lowercase().as_str()) {
        return Some("Gist 同步口令在常见弱口令表里，请换一个");
    }
    if !token.is_empty() && passphrase == token {
        return Some("Gist 同步口令不能与 GitHub Token 相同");
    }
    None
}

fn production_context(cfg: &SyncConfig) -> Result<GistContext<'static>, String> {
    static CREDENTIALS: PlatformCredentials = PlatformCredentials;
    let credentials: &'static dyn CredentialAccess = &CREDENTIALS;
    let token = load_secret(credentials, TOKEN_ENV, TOKEN_TARGET)?
        .ok_or("缺少 GitHub Token：设 PEBREL_GIST_TOKEN 环境变量或存入系统凭据")?;
    let passphrase = load_secret(credentials, PASSPHRASE_ENV, PASSPHRASE_TARGET)?
        .ok_or("缺少 Gist 同步口令：设 PEBREL_GIST_PASSPHRASE 环境变量或存入系统凭据")?;
    if let Some(reason) = gist_passphrase_weakness(&passphrase, &token) {
        return Err(format!("已拒绝 Gist 同步：{reason}"));
    }
    let secrets_passphrase = if cfg.gist_secrets {
        let secret = load_secret(credentials, SECRETS_PASSPHRASE_ENV, SECRETS_PASSPHRASE_TARGET)?
            .ok_or(
            "缺少凭据同步口令：设 PEBREL_GIST_SECRET_PASSPHRASE 环境变量或存入系统凭据",
        )?;
        sync_crypto::validate_secret_passphrase(&secret, &token)?;
        Some(secret)
    } else {
        None
    };
    Ok(GistContext {
        api_base: DEFAULT_API_BASE.to_owned(),
        data_dir: crate::display::nebula_data_dir(),
        home: crate::platform::dirs::home_dir(),
        token,
        passphrase,
        secrets_passphrase,
        credentials,
        on_gist_created: Some(persist_created_gist),
    })
}

/// Startup gate: configuration plus all required local secrets are present
/// without touching the network or doing any key derivation.
pub(crate) fn credentials_ready(cfg: &SyncConfig) -> bool {
    static CREDENTIALS: PlatformCredentials = PlatformCredentials;
    let credentials: &dyn CredentialAccess = &CREDENTIALS;
    let Ok(Some(token)) = load_secret(credentials, TOKEN_ENV, TOKEN_TARGET) else {
        return false;
    };
    let Ok(Some(passphrase)) = load_secret(credentials, PASSPHRASE_ENV, PASSPHRASE_TARGET) else {
        return false;
    };
    if gist_passphrase_weakness(&passphrase, &token).is_some() {
        return false;
    }
    if cfg.gist_secrets {
        let Ok(Some(secret)) =
            load_secret(credentials, SECRETS_PASSPHRASE_ENV, SECRETS_PASSPHRASE_TARGET)
        else {
            return false;
        };
        if sync_crypto::validate_secret_passphrase(&secret, &token).is_err() {
            return false;
        }
    }
    true
}

static GIST_SYNC_LOCK: Mutex<()> = Mutex::new(());

/// Serialize Gist operations across startup auto-pull, settings actions and
/// multiple windows so local log/state files cannot lose each other's writes.
fn acquire_sync_lock() -> Result<MutexGuard<'static, ()>, String> {
    GIST_SYNC_LOCK.try_lock().map_err(|_| "另一个 Gist 同步操作正在进行，请稍后再试".to_owned())
}

/// Result of a read-only inspection of local and remote Gist sync state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GistInspection {
    pub gist_id: String,
    pub generation: u64,
    pub local_entries: usize,
    pub remote_entries: Option<usize>,
    pub merged: SyncCheck,
    pub remote_digest: Option<String>,
    pub in_sync: bool,
    pub local_pending: bool,
    pub local_secrets_pending: Option<bool>,
    pub remote_secrets_pending: Option<bool>,
    pub secrets_digest: Option<String>,
    pub has_remote_secrets: bool,
}

impl GistInspection {
    /// Neutral diagnostic summary; UI phrasing is localized separately.
    pub fn report(&self) -> String {
        let mut text = self.merged.report();
        if let Some(remote_entries) = self.remote_entries {
            let _ = write!(
                text,
                " generation={} local_entries={} remote_entries={remote_entries} in_sync={}",
                self.generation, self.local_entries, self.in_sync
            );
        } else {
            let _ = write!(text, " local_entries={}", self.local_entries);
        }
        if self.local_pending {
            let _ = write!(text, " local_pending=true");
        }
        if let Some(pending) = self.local_secrets_pending {
            let _ = write!(text, " local_secrets_pending={pending}");
        }
        if let Some(pending) = self.remote_secrets_pending {
            let _ = write!(text, " remote_secrets_pending={pending}");
        }
        if let Some(digest) = &self.remote_digest {
            let _ = write!(text, " remote_digest={digest}");
        }
        if let Some(digest) = &self.secrets_digest {
            let _ = write!(text, " secrets_digest={digest}");
        }
        text
    }
}

fn save_secret(target: &str, what: &str, value: &str) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("{what}不能为空"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!("{what}不能包含控制字符"));
    }
    if trimmed.len() > 4096 {
        return Err(format!("{what}过长"));
    }
    PlatformCredentials.store(target, trimmed.as_bytes())
}

/// Store the GitHub token in the OS credential manager.
pub fn store_token(token: &str) -> Result<(), String> {
    save_secret(TOKEN_TARGET, "GitHub Token", token)
}

/// Validate and store the Gist settings passphrase.
pub fn store_passphrase(passphrase: &str) -> Result<(), String> {
    let token = load_secret(&PlatformCredentials, TOKEN_ENV, TOKEN_TARGET)?.unwrap_or_default();
    if let Some(reason) = gist_passphrase_weakness(passphrase.trim(), &token) {
        return Err(reason.to_owned());
    }
    save_secret(PASSPHRASE_TARGET, "Gist 同步口令", passphrase)
}

/// Validate and store the separate credential-bundle passphrase.
pub fn store_secrets_passphrase(passphrase: &str) -> Result<(), String> {
    let token = load_secret(&PlatformCredentials, TOKEN_ENV, TOKEN_TARGET)?.unwrap_or_default();
    sync_crypto::validate_secret_passphrase(passphrase.trim(), &token)?;
    save_secret(SECRETS_PASSPHRASE_TARGET, "凭据同步口令", passphrase)
}

/// Read-only verification of the local log and, when a Gist id is set, the
/// remote log. No local files, credentials or remote state are modified.
pub fn inspect(cfg: &SyncConfig) -> Result<GistInspection, String> {
    let _guard = acquire_sync_lock()?;
    let data_dir = crate::display::nebula_data_dir();
    let local_log = load_local_log(&data_dir)?;
    let mut inspection = inspect_local(&data_dir, &local_log)?;
    let gist_id = cfg.gist_id.trim();
    if gist_id.is_empty() {
        return Ok(inspection);
    }
    let ctx = production_context(cfg)?;
    inspect_remote(cfg, &ctx, gist_id, &local_log, &mut inspection)?;
    Ok(inspection)
}

fn inspect_local(data_dir: &Path, local_log: &Log) -> Result<GistInspection, String> {
    let local_check = local_log.inspect()?;
    let local_pending = has_pending_local_changes(data_dir, local_log)?;
    Ok(GistInspection {
        gist_id: String::new(),
        generation: 0,
        local_entries: local_check.entries,
        remote_entries: None,
        merged: local_check,
        remote_digest: None,
        in_sync: false,
        local_pending,
        local_secrets_pending: None,
        remote_secrets_pending: None,
        secrets_digest: None,
        has_remote_secrets: false,
    })
}

/// Whether local settings/keybinds/history differ from the replayed log state.
fn has_pending_local_changes(data_dir: &Path, log: &Log) -> Result<bool, String> {
    let settings_path = data_dir.join("pebrel_settings.txt");
    let (payload, _) = sync::local_payload_at(&settings_path, data_dir)?;
    let mut probe = log.clone();
    Ok(append_local_diff(&mut probe, "inspect", 1, &payload)? > 0)
}

fn inspect_remote(
    cfg: &SyncConfig,
    ctx: &GistContext<'_>,
    gist_id: &str,
    local_log: &Log,
    inspection: &mut GistInspection,
) -> Result<(), String> {
    let client = GistClient::new(&ctx.token, &ctx.api_base);
    let raw = client
        .get_gist(gist_id)?
        .ok_or_else(|| format!("Gist {gist_id} 不存在或 Token 无权访问"))?;
    let remote = read_remote_gist(
        &raw,
        gist_id,
        &ctx.passphrase,
        cfg.gist_secrets.then_some(ctx.secrets_passphrase.as_deref()).flatten(),
    )?;
    let has_remote_secrets = remote.secrets_present;
    let remote_log = if remote.placeholder_only { Log::default() } else { remote.log };
    let remote_check = remote_log.inspect()?;
    let (merged, merged_check) = local_log.merge(&remote_log)?;

    let mut local_secrets_pending = None;
    let mut remote_secrets_pending = None;
    if cfg.gist_secrets && ctx.secrets_passphrase.is_some() {
        let state = LocalState::load(ctx.data_dir.as_path())?;
        let baseline_key = BaselineKey::load_or_create(ctx.credentials)?;
        let mut local_bundle = sync_credentials::collect(ctx.credentials, ctx.data_dir.as_path())?;
        let known = remote
            .secrets
            .iter()
            .flat_map(|bundle| bundle.entries.keys())
            .chain(state.secrets_base.iter().flat_map(|base| base.entries.keys()))
            .cloned();
        sync_credentials::augment_local(&mut local_bundle, ctx.credentials, known)?;
        let local_tags = SecretBaseline::capture(&local_bundle, &baseline_key)?;
        let entries_pending =
            state.secrets_base.as_ref().map(|base| &base.entries) != Some(&local_tags.entries);
        let keys_pending = local_tags.key_files.keys().any(|fingerprint| {
            state.secrets_base.as_ref().is_none_or(|base| !base.key_files.contains_key(fingerprint))
        });
        local_secrets_pending = Some(entries_pending || keys_pending);
        let remote_digest = remote.secrets.as_ref().map(sync_credentials::bundle_digest);
        remote_secrets_pending =
            Some(match (&remote_digest, state.last_secrets_digest.is_empty()) {
                (Some(digest), false) => digest != &state.last_secrets_digest,
                (Some(_), true) => true,
                (None, _) => state
                    .secrets_base
                    .as_ref()
                    .is_some_and(|base| !base.entries.is_empty() || !base.key_files.is_empty()),
            });
    }

    let secrets_ok = local_secrets_pending != Some(true) && remote_secrets_pending != Some(true);
    let in_sync = !inspection.local_pending
        && secrets_ok
        && merged.entries.len() == remote_log.entries.len()
        && merged.entries.len() == local_log.entries.len();
    inspection.gist_id = gist_id.to_owned();
    inspection.generation = remote.generation;
    inspection.remote_entries = Some(remote_check.entries);
    inspection.merged = merged_check;
    inspection.remote_digest = Some(remote_log.replay().digest());
    inspection.in_sync = in_sync;
    inspection.local_secrets_pending = local_secrets_pending;
    inspection.remote_secrets_pending = remote_secrets_pending;
    inspection.secrets_digest = remote.secrets.as_ref().map(sync_credentials::bundle_digest);
    inspection.has_remote_secrets = has_remote_secrets;
    Ok(())
}

/// Push local state to the configured Gist (creating it on first use).
pub(crate) fn push(cfg: &SyncConfig) -> Result<SyncOutcome, String> {
    let _guard = acquire_sync_lock()?;
    let ctx = production_context(cfg)?;
    Ok(push_core(cfg, &ctx)?.outcome)
}

/// Pull remote state from the configured Gist into local files/credentials.
pub(crate) fn pull(cfg: &SyncConfig) -> Result<SyncOutcome, String> {
    let _guard = acquire_sync_lock()?;
    let ctx = production_context(cfg)?;
    Ok(pull_core(cfg, &ctx)?.outcome)
}

/// Remove the credential file from the current Gist and clear the local
/// credential baseline. GitHub revision history may still retain old
/// ciphertext, so this does not revoke the underlying credentials by itself.
pub(crate) fn remove_remote_secrets(cfg: &SyncConfig) -> Result<String, String> {
    let _guard = acquire_sync_lock()?;
    let ctx = production_context(cfg)?;
    remove_remote_secrets_core(cfg, &ctx)
}

fn remove_remote_secrets_core(cfg: &SyncConfig, ctx: &GistContext<'_>) -> Result<String, String> {
    let gist_id = cfg.gist_id.trim();
    if gist_id.is_empty() {
        return Err("尚未创建 Gist".into());
    }
    let client = GistClient::new(&ctx.token, &ctx.api_base);
    let raw = client
        .get_gist(gist_id)?
        .ok_or_else(|| format!("Gist {gist_id} 不存在或 Token 无权访问"))?;
    let meta_file = raw.files.get(META_FILE);
    let Some(meta_file) = meta_file else {
        return Ok("远端还没有 Pebrel 同步数据，无需移除凭据".into());
    };
    if meta_file.truncated {
        return Err("Gist 元数据文件被截断".into());
    }
    let meta_text = meta_file.content.as_deref().ok_or("Gist 元数据文件缺少内容")?;
    let mut meta: GistMeta =
        serde_json::from_str(meta_text).map_err(|err| format!("Gist 元数据损坏：{err}"))?;
    let had_secrets = raw.files.contains_key(SECRETS_FILE) || meta.has_secrets;
    if had_secrets {
        meta.has_secrets = false;
        meta.updated = sync::now_unix();
        let updated_meta =
            serde_json::to_string(&meta).map_err(|err| format!("元数据序列化失败：{err}"))?;
        let files = serde_json::json!({
            SECRETS_FILE: serde_json::Value::Null,
            META_FILE: { "content": updated_meta },
        });
        client.patch_gist(gist_id, files)?;
        let verify =
            client.get_gist(gist_id)?.ok_or_else(|| format!("Gist {gist_id} 在写入后消失"))?;
        let meta_ok = verify
            .files
            .get(META_FILE)
            .and_then(|file| file.content.as_deref())
            .and_then(|text| serde_json::from_str::<GistMeta>(text).ok())
            .is_some_and(|value| !value.has_secrets);
        if verify.files.contains_key(SECRETS_FILE) || !meta_ok {
            return Err("Gist 凭据文件移除未通过校验，请稍后重试".into());
        }
    }
    let data_dir = ctx.data_dir.as_path();
    let mut state = LocalState::load(data_dir)?;
    if state.secrets_base.is_some() || !state.last_secrets_digest.is_empty() {
        state.secrets_base = None;
        state.last_secrets_digest.clear();
        state.save(data_dir)?;
    }
    if had_secrets {
        Ok("已从 Gist 当前版本移除凭据文件；GitHub 修订历史可能仍保留旧密文，请轮换相关密码与密钥，或删除并重建 Gist".into())
    } else {
        Ok("Gist 中没有凭据文件，无需移除".into())
    }
}

// ---- local state files ----

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LocalState {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    device_id: String,
    #[serde(default)]
    generation: u64,
    #[serde(default)]
    secrets_base: Option<SecretBaseline>,
    #[serde(default)]
    last_digest: String,
    #[serde(default)]
    last_entries: usize,
    #[serde(default)]
    last_devices: usize,
    #[serde(default)]
    last_secrets_digest: String,
}

impl LocalState {
    fn load(data_dir: &Path) -> Result<Self, String> {
        let path = data_dir.join(LOCAL_STATE_FILE);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => return Err(format!("读取 Gist 本地状态失败：{err}")),
        };
        let mut state: Self =
            serde_json::from_slice(&bytes).map_err(|err| format!("Gist 本地状态损坏：{err}"))?;
        state.version = 1;
        state.ensure_device_id()?;
        Ok(state)
    }

    fn ensure_device_id(&mut self) -> Result<(), String> {
        if !self.device_id.is_empty() {
            return Ok(());
        }
        let mut raw = [0u8; 8];
        getrandom::fill(&mut raw).map_err(|err| format!("rng: {err}"))?;
        let mut id = String::with_capacity(16);
        for byte in raw {
            let _ = write!(id, "{byte:02x}");
        }
        self.device_id = id;
        Ok(())
    }

    fn save(&self, data_dir: &Path) -> Result<(), String> {
        let path = data_dir.join(LOCAL_STATE_FILE);
        let bytes =
            serde_json::to_vec(self).map_err(|err| format!("序列化 Gist 状态失败：{err}"))?;
        crate::atomic_file::write(&path, &bytes).map_err(|err| format!("写入 Gist 状态失败：{err}"))
    }
}

fn local_log_path(data_dir: &Path) -> PathBuf {
    data_dir.join(LOCAL_LOG_FILE)
}

fn load_local_log(data_dir: &Path) -> Result<Log, String> {
    let path = local_log_path(data_dir);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Log::default()),
        Err(err) => return Err(format!("读取 Gist 本地日志失败：{err}")),
    };
    let log: Log =
        serde_json::from_slice(&bytes).map_err(|err| format!("Gist 本地日志损坏：{err}"))?;
    log.verify_chains()?;
    Ok(log)
}

fn save_local_log(data_dir: &Path, log: &Log) -> Result<(), String> {
    let path = local_log_path(data_dir);
    let bytes = serde_json::to_vec(log).map_err(|err| format!("序列化 Gist 日志失败：{err}"))?;
    crate::atomic_file::write(&path, &bytes).map_err(|err| format!("写入 Gist 日志失败：{err}"))
}

// ---- op-log diff ----

fn split_list(value: &str) -> BTreeSet<&str> {
    value.split(',').map(str::trim).filter(|item| !item.is_empty()).collect()
}

fn next_hlc(local: &Log, remote: Option<&Log>) -> u64 {
    let local_max = local.entries.iter().map(|entry| entry.hlc).max().unwrap_or(0);
    let remote_max =
        remote.map(|log| log.entries.iter().map(|entry| entry.hlc).max().unwrap_or(0)).unwrap_or(0);
    now_millis().max(local_max.saturating_add(1)).max(remote_max.saturating_add(1))
}

/// Append operations describing local edits relative to the last local log
/// replay (which equals the last applied remote state). Returns op count.
fn append_local_diff(
    log: &mut Log,
    device: &str,
    hlc: u64,
    payload: &SyncPayload,
) -> Result<usize, String> {
    log.verify_chains()?;
    let state = log.replay();
    let mut ops: Vec<Op> = Vec::new();

    let mut local_scalars: BTreeMap<&str, &str> = BTreeMap::new();
    for (key, value) in &payload.settings {
        if LIST_KEYS.contains(&key.as_str()) || !SYNC_KEYS.contains(&key.as_str()) {
            continue;
        }
        local_scalars.insert(key.as_str(), value.as_str());
    }
    for (key, value) in &local_scalars {
        if state.settings.get(*key).map(String::as_str) != Some(*value) {
            ops.push(Op::Scalar { key: (*key).to_owned(), value: (*value).to_owned() });
        }
    }
    for key in state.settings.keys() {
        if !local_scalars.contains_key(key.as_str()) {
            ops.push(Op::DeleteScalar { key: key.clone() });
        }
    }

    for container in LIST_KEYS {
        let local: BTreeSet<&str> = payload
            .settings
            .iter()
            .find(|(key, _)| key == container)
            .map(|(_, value)| split_list(value))
            .unwrap_or_default();
        let current: BTreeSet<&str> = state
            .lists
            .get(*container)
            .map(|items| items.iter().map(String::as_str).collect())
            .unwrap_or_default();
        for item in local.difference(&current) {
            ops.push(Op::Element {
                kind: ElementKind::List,
                container: (*container).to_owned(),
                item: (*item).to_owned(),
                value: String::new(),
                present: true,
            });
        }
        for item in current.difference(&local) {
            ops.push(Op::Element {
                kind: ElementKind::List,
                container: (*container).to_owned(),
                item: (*item).to_owned(),
                value: String::new(),
                present: false,
            });
        }
    }

    let local_keybinds: BTreeMap<&str, &str> =
        payload.keybinds.iter().map(|(combo, action)| (combo.as_str(), action.as_str())).collect();
    for (combo, action) in &local_keybinds {
        if state.keybinds.get(*combo).map(String::as_str) != Some(*action) {
            ops.push(Op::Element {
                kind: ElementKind::Keybind,
                container: String::new(),
                item: (*combo).to_owned(),
                value: (*action).to_owned(),
                present: true,
            });
        }
    }
    for combo in state.keybinds.keys() {
        if !local_keybinds.contains_key(combo.as_str()) {
            ops.push(Op::Element {
                kind: ElementKind::Keybind,
                container: String::new(),
                item: combo.clone(),
                value: String::new(),
                present: false,
            });
        }
    }

    let state_history: BTreeSet<&str> = state.history.iter().map(String::as_str).collect();
    for line in &payload.history {
        if !state_history.contains(line.as_str()) && line.len() <= MAX_HISTORY_LINE_BYTES {
            ops.push(Op::History { line: line.clone() });
        }
    }

    let mut count = 0;
    for op in ops {
        log.push_local(device, hlc, op).map_err(|err| format!("生成同步日志失败：{err}"))?;
        count += 1;
    }
    Ok(count)
}

// ---- Gist HTTP transport ----

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawFile {
    content: Option<String>,
    truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawGist {
    files: BTreeMap<String, RawFile>,
}

#[derive(Debug, Deserialize)]
struct GistJson {
    #[serde(default)]
    files: BTreeMap<String, GistFileJson>,
}

#[derive(Debug, Deserialize)]
struct GistFileJson {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GistMeta {
    format: u32,
    generation: u64,
    updated: u64,
    device: String,
    log_entries: usize,
    has_secrets: bool,
}

struct RawResponse {
    status: u16,
    body: Vec<u8>,
}

struct GistClient<'a> {
    token: &'a str,
    api_base: &'a str,
    agent: ureq::Agent,
}

impl<'a> GistClient<'a> {
    fn new(token: &'a str, api_base: &'a str) -> Self {
        let agent = ureq::config::Config::builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            .build()
            .new_agent();
        Self { token, api_base: api_base.trim_end_matches('/'), agent }
    }

    fn send(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<RawResponse, String> {
        let url = format!("{}{path}", self.api_base);
        let mut rate_retries = 0usize;
        loop {
            let mut builder = ureq::http::Request::builder()
                .method(method)
                .uri(&url)
                .header("Authorization", format!("Bearer {}", self.token))
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .header("User-Agent", "Pebrel");
            if body.is_some() {
                builder = builder.header("Content-Type", "application/json");
            }
            let request = builder
                .body(body.map(<[u8]>::to_vec).unwrap_or_default())
                .map_err(|err| format!("构造 GitHub 请求失败：{err}"))?;
            let mut response =
                self.agent.run(request).map_err(|err| format!("连接 GitHub 失败：{err}"))?;
            let status = response.status().as_u16();
            let retry_after = response
                .headers()
                .get("retry-after")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.trim().parse::<u64>().ok());
            let remaining = response
                .headers()
                .get("x-ratelimit-remaining")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let reset = response
                .headers()
                .get("x-ratelimit-reset")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok());
            let body = response
                .body_mut()
                .read_to_vec()
                .map_err(|err| format!("读取 GitHub 响应失败：{err}"))?;
            if matches!(status, 403 | 429)
                && rate_retries < MAX_RATE_LIMIT_RETRIES
                && let Some(delay) = rate_limit_delay(retry_after, remaining.as_deref(), reset)
            {
                if !delay.is_zero() {
                    std::thread::sleep(delay);
                }
                rate_retries += 1;
                continue;
            }
            return Ok(RawResponse { status, body });
        }
    }

    fn get_gist(&self, id: &str) -> Result<Option<RawGist>, String> {
        let response = self.send("GET", &format!("/gists/{id}"), None)?;
        match response.status {
            200 => parse_gist(&response.body).map(Some),
            404 => Ok(None),
            401 => Err("GitHub 认证失败：检查 Gist Token".into()),
            403 => Err(format!(
                "GitHub 拒绝读取 Gist（HTTP 403）：{}",
                response_message(&response.body)
            )),
            status => Err(format!("GitHub 返回 HTTP {status}")),
        }
    }

    fn create_gist(&self, public: bool) -> Result<String, String> {
        let body = serde_json::json!({
            "description": "Pebrel encrypted sync",
            "public": public,
            "files": { PLACEHOLDER_FILE: { "content": PLACEHOLDER_TEXT } }
        });
        let bytes = serde_json::to_vec(&body).map_err(|err| format!("序列化请求失败：{err}"))?;
        let response = self.send("POST", "/gists", Some(&bytes))?;
        match response.status {
            200 | 201 => {
                let value: serde_json::Value = serde_json::from_slice(&response.body)
                    .map_err(|err| format!("GitHub 创建响应损坏：{err}"))?;
                value["id"]
                    .as_str()
                    .filter(|id| !id.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| "GitHub 创建 Gist 未返回 id".to_owned())
            },
            401 => Err("GitHub 认证失败：检查 Gist Token".into()),
            403 => Err(format!(
                "GitHub 拒绝创建 Gist（HTTP 403）：{}",
                response_message(&response.body)
            )),
            422 => Err(format!("GitHub 拒绝创建 Gist：{}", response_message(&response.body))),
            status => Err(format!("GitHub 创建 Gist 返回 HTTP {status}")),
        }
    }

    fn patch_gist(&self, id: &str, files: serde_json::Value) -> Result<(), String> {
        let body = serde_json::json!({ "files": files });
        let bytes = serde_json::to_vec(&body).map_err(|err| format!("序列化请求失败：{err}"))?;
        let response = self.send("PATCH", &format!("/gists/{id}"), Some(&bytes))?;
        match response.status {
            200 | 201 => Ok(()),
            401 => Err("GitHub 认证失败：检查 Gist Token".into()),
            404 => Err(format!("Gist {id} 不存在或 Token 无权访问")),
            403 => Err(format!(
                "GitHub 拒绝更新 Gist（HTTP 403）：{}",
                response_message(&response.body)
            )),
            422 => Err(format!("GitHub 拒绝更新 Gist：{}", response_message(&response.body))),
            status => Err(format!("GitHub 更新 Gist 返回 HTTP {status}")),
        }
    }
}

fn response_message(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let message = serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|value| value["message"].as_str().map(str::to_owned))
        .unwrap_or_else(|| text.trim().to_owned());
    let trimmed: String = message.chars().take(200).collect();
    if trimmed.is_empty() { "无详细信息".into() } else { trimmed }
}

fn rate_limit_delay(
    retry_after: Option<u64>,
    remaining: Option<&str>,
    reset: Option<u64>,
) -> Option<Duration> {
    if let Some(seconds) = retry_after {
        return Some(Duration::from_secs(seconds).min(MAX_RETRY_DELAY));
    }
    if remaining == Some("0") {
        let now = sync::now_unix();
        let seconds = reset.map(|reset| reset.saturating_sub(now)).unwrap_or(1).max(1);
        return Some(Duration::from_secs(seconds).min(MAX_RETRY_DELAY));
    }
    None
}

fn parse_gist(bytes: &[u8]) -> Result<RawGist, String> {
    let json: GistJson =
        serde_json::from_slice(bytes).map_err(|err| format!("GitHub Gist 响应损坏：{err}"))?;
    let files = json
        .files
        .into_iter()
        .map(|(name, file)| (name, RawFile { content: file.content, truncated: file.truncated }))
        .collect();
    Ok(RawGist { files })
}

// ---- remote decoding ----

struct RemoteGist {
    generation: u64,
    log: Log,
    secrets: Option<SecretBundle>,
    meta_has_secrets: bool,
    secrets_present: bool,
    placeholder_only: bool,
}

fn decode_b64(content: &str, what: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(content.trim())
        .map_err(|err| format!("{what} base64 损坏：{err}"))
}

fn read_remote_gist(
    raw: &RawGist,
    gist_id: &str,
    passphrase: &str,
    secrets_passphrase: Option<&str>,
) -> Result<RemoteGist, String> {
    let meta_file = raw.files.get(META_FILE);
    if meta_file.is_none() {
        let placeholder_only = !raw.files.is_empty()
            && raw.files.iter().all(|(name, file)| {
                name == PLACEHOLDER_FILE
                    && file.content.as_deref().is_some_and(|text| text.trim() == PLACEHOLDER_TEXT)
            });
        if raw.files.is_empty() || placeholder_only {
            return Ok(RemoteGist {
                generation: 0,
                log: Log::default(),
                secrets: None,
                meta_has_secrets: false,
                secrets_present: false,
                placeholder_only,
            });
        }
        return Err("该 Gist 不是 Pebrel 同步仓库：缺少元数据文件，拒绝覆盖".into());
    }
    let meta_file = meta_file.expect("checked");
    if meta_file.truncated {
        return Err("Gist 元数据文件被截断".into());
    }
    let meta_text = meta_file.content.as_deref().ok_or("Gist 元数据文件缺少内容")?;
    let meta: GistMeta =
        serde_json::from_str(meta_text).map_err(|err| format!("Gist 元数据损坏：{err}"))?;
    if meta.format != META_FORMAT {
        return Err(format!("不支持的 Gist 同步格式版本：{}", meta.format));
    }
    if meta.generation == 0 {
        return Err("Gist 元数据 generation 无效".into());
    }
    let log_file = raw.files.get(LOG_FILE).ok_or("Gist 缺少同步日志文件")?;
    if log_file.truncated {
        return Err("Gist 日志文件超过 API 返回上限被打断，无法安全读取".into());
    }
    let log_text = log_file.content.as_deref().ok_or("Gist 日志文件缺少内容")?;
    let packet = decode_b64(log_text, "Gist 日志")?;
    let log = sync_crypto::open_log(&packet, passphrase, gist_id, meta.generation)?;
    let secrets = match (raw.files.get(SECRETS_FILE), secrets_passphrase) {
        (Some(file), Some(secret_pass)) => {
            if file.truncated {
                return Err("Gist 凭据文件超过 API 返回上限被打断".into());
            }
            let text = file.content.as_deref().ok_or("Gist 凭据文件缺少内容")?;
            let packet = decode_b64(text, "Gist 凭据")?;
            Some(sync_crypto::open_secrets(&packet, secret_pass, gist_id)?)
        },
        _ => None,
    };
    let secrets_present = raw.files.contains_key(SECRETS_FILE) || meta.has_secrets;
    Ok(RemoteGist {
        generation: meta.generation,
        log,
        secrets,
        meta_has_secrets: meta.has_secrets,
        secrets_present,
        placeholder_only: false,
    })
}

fn encode_b64(packet: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(packet)
}

fn check_file_size(name: &str, chars: usize) -> Result<(), String> {
    if chars > MAX_FILE_CHARS {
        return Err(format!(
            "Gist 文件 {name} 过大（{chars} 字符，上限 {MAX_FILE_CHARS}）；当前版本尚未支持自动压缩，请先导出诊断信息后重建 Gist 同步"
        ));
    }
    Ok(())
}

fn format_secret_report(
    merge: &sync_credentials::SecretMergeReport,
    apply: &sync_credentials::ApplyReport,
    digest: &str,
) -> String {
    format!(
        "；凭据 stored={} deleted={} from_remote={} from_local={} conflicts={} key_files_written={} key_conflicts={} digest={}",
        apply.stored,
        apply.deleted,
        merge.from_remote,
        merge.from_local,
        merge.conflicts,
        apply.key_files_written,
        apply.key_file_conflicts.len(),
        &digest[..digest.len().min(12)],
    )
}

// ---- push ----

fn push_core(cfg: &SyncConfig, ctx: &GistContext<'_>) -> Result<SyncRun, String> {
    let client = GistClient::new(&ctx.token, &ctx.api_base);
    #[cfg(test)]
    let mut created_gist_id = None;
    let gist_id = if cfg.gist_id.trim().is_empty() {
        let id = client.create_gist(cfg.gist_public)?;
        if let Some(callback) = ctx.on_gist_created {
            callback(&id)?;
        }
        #[cfg(test)]
        {
            created_gist_id = Some(id.clone());
        }
        id
    } else {
        cfg.gist_id.trim().to_owned()
    };

    let data_dir = ctx.data_dir.as_path();
    let settings_path = data_dir.join("pebrel_settings.txt");
    let mut state = LocalState::load(data_dir)?;
    state.ensure_device_id()?;
    state.save(data_dir)?;

    let mut local_log = load_local_log(data_dir)?;
    let (initial_payload, mut expected_text) = sync::local_payload_at(&settings_path, data_dir)?;
    let mut expected_history = initial_payload.history.clone();
    let mut local_diff_appended = false;

    let baseline_key =
        if cfg.gist_secrets { Some(BaselineKey::load_or_create(ctx.credentials)?) } else { None };
    let mut local_bundle = if cfg.gist_secrets {
        Some(sync_credentials::collect(ctx.credentials, data_dir)?)
    } else {
        None
    };

    let mut history_changed_any = false;
    let mut last_merge_report = sync_credentials::SecretMergeReport::default();
    let mut last_apply_report = sync_credentials::ApplyReport::default();
    let mut last_secrets_digest = String::new();

    for _attempt in 0..MAX_PUSH_ATTEMPTS {
        let raw = client
            .get_gist(&gist_id)?
            .ok_or_else(|| format!("Gist {gist_id} 不存在或 Token 无权访问"))?;
        let remote = read_remote_gist(
            &raw,
            &gist_id,
            &ctx.passphrase,
            cfg.gist_secrets.then_some(ctx.secrets_passphrase.as_deref()).flatten(),
        )?;
        if !local_diff_appended {
            // Stamp local edits after the observed remote clock so clock skew
            // cannot make a just-made local change lose the replay order.
            let hlc = next_hlc(&local_log, Some(&remote.log));
            append_local_diff(&mut local_log, &state.device_id, hlc, &initial_payload)?;
            local_diff_appended = true;
        }
        let (merged_log, check) = local_log.merge(&remote.log)?;
        let state_payload = merged_log.replay().into_payload(sync::now_unix(), &state.device_id);
        history_changed_any |= sync::apply_local_at(
            data_dir,
            &settings_path,
            &state_payload,
            &expected_text,
            &expected_history,
        )?;
        save_local_log(data_dir, &merged_log)?;
        local_log = merged_log;
        let (after_payload, after_text) = sync::local_payload_at(&settings_path, data_dir)?;
        expected_text = after_text;
        expected_history = after_payload.history;

        let mut secrets_upload: Option<String> = None;
        let mut state_bundle: Option<SecretBundle> = None;
        if cfg.gist_secrets {
            let mut known: BTreeSet<String> = remote
                .secrets
                .as_ref()
                .map(|bundle| bundle.entries.keys().cloned().collect())
                .unwrap_or_default();
            if let Some(base) = &state.secrets_base {
                known.extend(base.entries.keys().cloned());
            }
            if let Some(local) = local_bundle.as_mut() {
                sync_credentials::augment_local(local, ctx.credentials, known)?;
            }
        }
        if let (Some(local), Some(baseline_key), Some(secret_pass)) =
            (local_bundle.as_ref(), baseline_key.as_ref(), ctx.secrets_passphrase.as_deref())
        {
            let local_key_files: BTreeSet<String> = local.key_files.keys().cloned().collect();
            let (merged_bundle, merge_report, apply_report) = match &remote.secrets {
                Some(remote_bundle) => {
                    let base = state.secrets_base.clone().unwrap_or_default();
                    let outcome =
                        sync_credentials::merge(local, remote_bundle, &base, baseline_key)?;
                    let apply_report = sync_credentials::apply(
                        &outcome.bundle,
                        &base,
                        ctx.credentials,
                        ctx.home.as_deref(),
                        &local_key_files,
                    )?;
                    (outcome.bundle, outcome.report, apply_report)
                },
                None => {
                    // Absence of a remote secrets file means "not synced yet", not deletion.
                    // Push uploads local secrets; it must not re-apply local key files to local disk.
                    (
                        local.clone(),
                        sync_credentials::SecretMergeReport::default(),
                        sync_credentials::ApplyReport::default(),
                    )
                },
            };
            let has_content =
                !merged_bundle.entries.is_empty() || !merged_bundle.key_files.is_empty();
            let different = remote.secrets.as_ref() != Some(&merged_bundle);
            let must_clear_remote = remote.secrets.is_some() && !has_content;
            if (different && has_content) || must_clear_remote {
                let packet = sync_crypto::seal_secrets(&merged_bundle, secret_pass, &gist_id)?;
                let encoded = encode_b64(&packet);
                check_file_size(SECRETS_FILE, encoded.len())?;
                secrets_upload = Some(encoded);
            }
            last_merge_report = merge_report;
            last_apply_report = apply_report;
            last_secrets_digest = sync_credentials::bundle_digest(&merged_bundle);
            local_bundle = Some(merged_bundle.clone());
            state_bundle = Some(merged_bundle);
        }

        let generation = remote.generation + 1;
        let packet = sync_crypto::seal_log(&local_log, &ctx.passphrase, &gist_id, generation)?;
        let log_b64 = encode_b64(&packet);
        check_file_size(LOG_FILE, log_b64.len())?;
        let meta = GistMeta {
            format: META_FORMAT,
            generation,
            updated: sync::now_unix(),
            device: state.device_id.clone(),
            log_entries: local_log.entries.len(),
            has_secrets: secrets_upload.is_some()
                || if cfg.gist_secrets {
                    remote.secrets.is_some()
                } else {
                    remote.meta_has_secrets
                },
        };
        let meta_text =
            serde_json::to_string(&meta).map_err(|err| format!("元数据序列化失败：{err}"))?;

        let mut files = serde_json::Map::new();
        files.insert(LOG_FILE.into(), serde_json::json!({ "content": log_b64 }));
        files.insert(META_FILE.into(), serde_json::json!({ "content": meta_text }));
        if let Some(content) = &secrets_upload {
            files.insert(SECRETS_FILE.into(), serde_json::json!({ "content": content }));
        }
        if remote.placeholder_only {
            files.insert(PLACEHOLDER_FILE.into(), serde_json::Value::Null);
        }
        client.patch_gist(&gist_id, serde_json::Value::Object(files))?;

        let verify =
            client.get_gist(&gist_id)?.ok_or_else(|| format!("Gist {gist_id} 在写入后消失"))?;
        let log_ok = verify
            .files
            .get(LOG_FILE)
            .and_then(|file| file.content.as_deref())
            .is_some_and(|content| content == log_b64);
        let meta_ok = verify
            .files
            .get(META_FILE)
            .and_then(|file| file.content.as_deref())
            .is_some_and(|content| content == meta_text);
        let secrets_ok = match &secrets_upload {
            Some(expected) => verify
                .files
                .get(SECRETS_FILE)
                .and_then(|file| file.content.as_deref())
                .is_some_and(|content| content == expected),
            None => true,
        };
        if log_ok && meta_ok && secrets_ok {
            state.generation = generation;
            state.last_digest = check.state_digest.clone();
            state.last_entries = check.entries;
            state.last_devices = check.devices;
            state.last_secrets_digest = last_secrets_digest.clone();
            if let (Some(bundle), Some(baseline_key)) = (&state_bundle, &baseline_key) {
                state.secrets_base = Some(SecretBaseline::capture(bundle, baseline_key)?);
            }
            state.save(data_dir)?;
            let secrets_note = if state_bundle.is_some() {
                format_secret_report(&last_merge_report, &last_apply_report, &last_secrets_digest)
            } else {
                String::new()
            };
            let secrets_warning = if !cfg.gist_secrets && remote.secrets_present {
                "；远端仍保留凭据文件，可在设置页移除"
            } else {
                ""
            };
            let message = format!(
                "Gist 已推送（generation={generation}，{}）{secrets_note}{secrets_warning}",
                check.report()
            );
            return Ok(SyncRun {
                outcome: SyncOutcome { message, history_changed: history_changed_any },
                #[cfg(test)]
                created_gist_id,
            });
        }
        // Another writer won the PATCH between our read and write; loop and merge.
    }
    let _ = (last_apply_report, last_merge_report);
    Err("Gist 远端持续并发变化，稍后再试".into())
}

// ---- pull ----

fn pull_core(cfg: &SyncConfig, ctx: &GistContext<'_>) -> Result<SyncRun, String> {
    if cfg.gist_id.trim().is_empty() {
        return Ok(SyncRun {
            outcome: SyncOutcome {
                message: "尚未创建 Gist：先在这台机器推送一次".into(),
                history_changed: false,
            },
            #[cfg(test)]
            created_gist_id: None,
        });
    }
    let gist_id = cfg.gist_id.trim();
    let client = GistClient::new(&ctx.token, &ctx.api_base);
    let data_dir = ctx.data_dir.as_path();
    let settings_path = data_dir.join("pebrel_settings.txt");

    let mut state = LocalState::load(data_dir)?;
    state.ensure_device_id()?;
    state.save(data_dir)?;
    let mut local_log = load_local_log(data_dir)?;
    let (local_payload, text) = sync::local_payload_at(&settings_path, data_dir)?;
    let local_history = local_payload.history.clone();

    let raw = client
        .get_gist(gist_id)?
        .ok_or_else(|| format!("Gist {gist_id} 不存在或 Token 无权访问"))?;
    let remote = read_remote_gist(
        &raw,
        gist_id,
        &ctx.passphrase,
        cfg.gist_secrets.then_some(ctx.secrets_passphrase.as_deref()).flatten(),
    )?;
    if remote.placeholder_only {
        return Ok(SyncRun {
            outcome: SyncOutcome {
                message: "远端 Gist 为空：先在这台机器推送一次".into(),
                history_changed: false,
            },
            #[cfg(test)]
            created_gist_id: None,
        });
    }

    // Pull merges remote changes without discarding local edits that were not
    // pushed yet (for example settings changed before a startup auto-pull).
    let hlc = next_hlc(&local_log, Some(&remote.log));
    append_local_diff(&mut local_log, &state.device_id, hlc, &local_payload)?;
    let (merged_log, check) = local_log.merge(&remote.log)?;
    let state_payload = merged_log.replay().into_payload(sync::now_unix(), &state.device_id);
    let settings_changed = sync::apply_to_settings_text(&state_payload, &text) != text;
    let history_changed =
        sync::apply_local_at(data_dir, &settings_path, &state_payload, &text, &local_history)?;
    save_local_log(data_dir, &merged_log)?;

    let mut secrets_note = String::new();
    let mut secrets_changed = false;
    if cfg.gist_secrets && ctx.secrets_passphrase.is_some() {
        let baseline_key = BaselineKey::load_or_create(ctx.credentials)?;
        if let Some(remote_bundle) = &remote.secrets {
            let base = state.secrets_base.clone().unwrap_or_default();
            let mut local_bundle = sync_credentials::collect(ctx.credentials, data_dir)?;
            let local_key_files: BTreeSet<String> =
                local_bundle.key_files.keys().cloned().collect();
            let known = remote_bundle
                .entries
                .keys()
                .chain(base.entries.keys())
                .cloned()
                .collect::<BTreeSet<_>>();
            sync_credentials::augment_local(&mut local_bundle, ctx.credentials, known)?;
            let outcome =
                sync_credentials::merge(&local_bundle, remote_bundle, &base, &baseline_key)?;
            let apply = sync_credentials::apply(
                &outcome.bundle,
                &base,
                ctx.credentials,
                ctx.home.as_deref(),
                &local_key_files,
            )?;
            secrets_changed = apply.stored > 0
                || apply.deleted > 0
                || apply.key_files_written > 0
                || outcome.report.conflicts > 0
                || outcome.report.from_remote > 0;
            secrets_note = format_secret_report(
                &outcome.report,
                &apply,
                &sync_credentials::bundle_digest(remote_bundle),
            );
            state.secrets_base = Some(SecretBaseline::capture(remote_bundle, &baseline_key)?);
            state.last_secrets_digest = sync_credentials::bundle_digest(remote_bundle);
        }
    }

    state.generation = remote.generation;
    state.last_digest = check.state_digest.clone();
    state.last_entries = check.entries;
    state.last_devices = check.devices;
    state.save(data_dir)?;

    let secrets_warning = if !cfg.gist_secrets && remote.secrets_present {
        "；远端仍保留凭据文件，可在设置页移除"
    } else {
        ""
    };
    let message = if !settings_changed && !history_changed && !secrets_changed {
        format!(
            "已是最新（generation={}，{}）{secrets_note}{secrets_warning}",
            remote.generation,
            check.report()
        )
    } else {
        format!(
            "已拉取 Gist（generation={}，{}）{secrets_note}{secrets_warning}",
            remote.generation,
            check.report()
        )
    };
    Ok(SyncRun {
        outcome: SyncOutcome { message, history_changed },
        #[cfg(test)]
        created_gist_id: None,
    })
}
