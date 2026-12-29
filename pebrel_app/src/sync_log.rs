//! Append-only operation log and deterministic replay for encrypted Gist sync.
//!
//! This module is pure state logic: no network, no filesystem, no crypto I/O.
//! Each device owns a monotonic sequence with its own hash chain, so offline
//! concurrent edits never fork a single global chain. Merging two logs replays
//! the same total order `(hlc, device, seq)` into one canonical state and
//! produces a `SyncCheck` report that callers can inspect after every sync.
//!
//! Decision record: `architecture/notes/pebrel_app/sync/2026-12-28-gist-op-log-sync.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::sync::{HISTORY_SYNC_CAP, LIST_KEYS, SYNC_KEYS};

const LOG_VERSION: u32 = 2;
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MAX_DEVICE_LEN: usize = 128;
const MAX_FIELD_LEN: usize = 4096;

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElementKind {
    List,
    Keybind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Op {
    Scalar { key: String, value: String },
    DeleteScalar { key: String },
    Element { kind: ElementKind, container: String, item: String, value: String, present: bool },
    History { line: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub v: u32,
    pub device: String,
    pub seq: u64,
    pub hlc: u64,
    pub op: Op,
    pub prev_hash: String,
    pub hash: String,
}

impl Entry {
    pub fn create(
        device: String,
        seq: u64,
        hlc: u64,
        prev_hash: String,
        op: Op,
    ) -> Result<Self, String> {
        validate_device(&device)?;
        validate_op(&op)?;
        if seq == 0 {
            return Err("日志序号必须从 1 开始".into());
        }
        if prev_hash.len() != 64 || !prev_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("前序哈希格式无效".into());
        }
        let hash = canonical_hash(&device, seq, hlc, &op, &prev_hash);
        Ok(Self { v: LOG_VERSION, device, seq, hlc, op, prev_hash, hash })
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.v != LOG_VERSION {
            return Err(format!("不支持的日志版本：{}", self.v));
        }
        validate_device(&self.device)?;
        validate_op(&self.op)?;
        if self.seq == 0 {
            return Err("日志序号必须从 1 开始".into());
        }
        if self.prev_hash.len() != 64 || !self.prev_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("前序哈希格式无效".into());
        }
        let expected = canonical_hash(&self.device, self.seq, self.hlc, &self.op, &self.prev_hash);
        if self.hash != expected {
            return Err(format!("日志条目哈希不匹配：{}/{}", self.device, self.seq));
        }
        Ok(())
    }
}

fn canonical_hash(device: &str, seq: u64, hlc: u64, op: &Op, prev_hash: &str) -> String {
    let input = serde_json::json!({
        "v": LOG_VERSION,
        "device": device,
        "seq": seq,
        "hlc": hlc,
        "op": op,
        "prev_hash": prev_hash,
    })
    .to_string();
    sha256_hex(input.as_bytes())
}

fn validate_device(device: &str) -> Result<(), String> {
    if device.trim().is_empty()
        || device.len() > MAX_DEVICE_LEN
        || device.contains(['\r', '\n', '\0'])
    {
        return Err("设备标识无效".into());
    }
    Ok(())
}

fn safe_field(value: &str) -> Result<(), String> {
    if value.len() > MAX_FIELD_LEN || value.contains(['\r', '\n', '\0']) {
        return Err("同步字段包含非法字符或超出长度上限".into());
    }
    Ok(())
}

fn validate_op(op: &Op) -> Result<(), String> {
    match op {
        Op::Scalar { key, value } => {
            if !SYNC_KEYS.contains(&key.as_str()) || LIST_KEYS.contains(&key.as_str()) {
                return Err(format!("标量键不在同步白名单或属于列表键：{key}"));
            }
            safe_field(value)
        },
        Op::DeleteScalar { key } => {
            if !SYNC_KEYS.contains(&key.as_str()) || LIST_KEYS.contains(&key.as_str()) {
                return Err(format!("标量键不在同步白名单或属于列表键：{key}"));
            }
            Ok(())
        },
        Op::Element { kind, container, item, value, present } => {
            match kind {
                ElementKind::List => {
                    if !LIST_KEYS.contains(&container.as_str()) {
                        return Err(format!("列表键不在同步白名单：{container}"));
                    }
                    if !value.is_empty() {
                        return Err("列表元素不应携带附加值".into());
                    }
                },
                ElementKind::Keybind => {
                    if !container.is_empty() {
                        return Err("键位元素不应指定容器".into());
                    }
                    if item.contains(':') {
                        return Err("键位组合包含非法分隔符".into());
                    }
                    if *present && value.trim().is_empty() {
                        return Err("键位动作不能为空".into());
                    }
                    if !*present && !value.is_empty() {
                        return Err("键位删除不应携带动作".into());
                    }
                },
            }
            safe_field(item)?;
            safe_field(value)
        },
        Op::History { line } => {
            if line.len() > MAX_FIELD_LEN || line.contains(['\r', '\n', '\0']) {
                return Err("历史记录包含非法字符或超出长度上限".into());
            }
            Ok(())
        },
    }
}

fn order_key(entry: &Entry) -> (u64, &str, u64) {
    (entry.hlc, entry.device.as_str(), entry.seq)
}

fn sort_entries(entries: &mut [Entry]) {
    entries.sort_by(|a, b| order_key(a).cmp(&order_key(b)));
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Log {
    pub entries: Vec<Entry>,
}

impl Log {
    /// Append one local operation using the caller's hybrid logical clock.
    pub fn push_local(&mut self, device: &str, hlc: u64, op: Op) -> Result<&Entry, String> {
        validate_device(device)?;
        validate_op(&op)?;
        let (seq, prev_hash) = self
            .entries
            .iter()
            .filter(|entry| entry.device == device)
            .max_by_key(|entry| entry.seq)
            .map(|entry| (entry.seq + 1, entry.hash.clone()))
            .unwrap_or((1, GENESIS_HASH.to_owned()));
        let entry = Entry::create(device.to_owned(), seq, hlc, prev_hash, op)?;
        self.entries.push(entry);
        Ok(self.entries.last().expect("just pushed"))
    }

    /// Verify every device's own chain: contiguous seq from 1 and matching
    /// hash, prev_hash and whitelist.
    pub fn verify_chains(&self) -> Result<(), String> {
        let mut by_device: BTreeMap<&str, Vec<&Entry>> = BTreeMap::new();
        for entry in &self.entries {
            entry.verify()?;
            by_device.entry(entry.device.as_str()).or_default().push(entry);
        }
        for (device, mut entries) in by_device {
            entries.sort_by_key(|entry| entry.seq);
            let mut prev = GENESIS_HASH;
            for (index, entry) in entries.iter().enumerate() {
                if entry.seq != index as u64 + 1 {
                    return Err(format!("设备 {device} 的日志序号不连续：{}", entry.seq));
                }
                if entry.prev_hash != prev {
                    return Err(format!("设备 {device} 的日志哈希链断裂：{}", entry.seq));
                }
                prev = entry.hash.as_str();
            }
        }
        Ok(())
    }

    /// Deterministically merge two logs. Identical entries are deduplicated;
    /// conflicting entries for the same `(device, seq)` fail closed.
    pub fn merge(&self, remote: &Log) -> Result<(Log, SyncCheck), String> {
        self.verify_chains()?;
        remote.verify_chains()?;
        let mut unique: BTreeMap<(String, u64), Entry> = BTreeMap::new();
        let mut duplicates = 0usize;
        for entry in self.entries.iter().chain(remote.entries.iter()) {
            let key = (entry.device.clone(), entry.seq);
            if let Some(existing) = unique.get(&key)
                && existing.hash != entry.hash
            {
                return Err(format!("设备 {} 的序号 {} 出现分叉", entry.device, entry.seq));
            }
            if unique.insert(key, entry.clone()).is_some() {
                duplicates += 1;
            }
        }
        let mut entries: Vec<Entry> = unique.into_values().collect();
        sort_entries(&mut entries);
        let merged = Log { entries };
        let check = merged.inspect_with_duplicates(duplicates)?;
        Ok((merged, check))
    }

    /// Replay the log into canonical state; identical entry sets always yield
    /// the same state regardless of arrival order.
    pub fn replay(&self) -> LogState {
        let mut ordered = self.entries.clone();
        sort_entries(&mut ordered);
        replay_sorted(&ordered)
    }

    /// Check chain integrity and compute a state digest for result inspection.
    pub fn inspect(&self) -> Result<SyncCheck, String> {
        self.inspect_with_duplicates(0)
    }

    fn inspect_with_duplicates(&self, duplicates: usize) -> Result<SyncCheck, String> {
        self.verify_chains()?;
        let state = self.replay();
        let mut devices = BTreeSet::new();
        let mut scalar_writers: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        let mut element_writers: BTreeMap<(&str, &str, &str), BTreeSet<&str>> = BTreeMap::new();
        for entry in &self.entries {
            devices.insert(entry.device.as_str());
            match &entry.op {
                Op::Scalar { key, .. } | Op::DeleteScalar { key } => {
                    scalar_writers.entry(key.as_str()).or_default().insert(entry.device.as_str());
                },
                Op::Element { kind, container, item, .. } => {
                    element_writers
                        .entry((kind_label(*kind), container.as_str(), item.as_str()))
                        .or_default()
                        .insert(entry.device.as_str());
                },
                Op::History { .. } => {},
            }
        }
        let conflicts_resolved = scalar_writers.values().filter(|set| set.len() > 1).count()
            + element_writers.values().filter(|set| set.len() > 1).count();
        Ok(SyncCheck {
            entries: self.entries.len(),
            devices: devices.len(),
            duplicates,
            conflicts_resolved,
            chains_valid: true,
            state_digest: state.digest(),
        })
    }
}

fn kind_label(kind: ElementKind) -> &'static str {
    match kind {
        ElementKind::List => "list",
        ElementKind::Keybind => "keybind",
    }
}

fn history_timestamp(line: &str) -> u64 {
    serde_json::from_str::<serde_json::Value>(line)
        .ok()
        .and_then(|value| value["ts"].as_u64())
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Stamp {
    hlc: u64,
    device: String,
    seq: u64,
    present: bool,
    value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LogState {
    pub settings: BTreeMap<String, String>,
    pub lists: BTreeMap<String, Vec<String>>,
    pub keybinds: BTreeMap<String, String>,
    pub history: Vec<String>,
}

impl LogState {
    /// Canonical digest of the replayed state. Both endpoints can compare this
    /// value to verify that synchronization converged.
    pub fn digest(&self) -> String {
        let canonical = serde_json::json!({
            "settings": self.settings,
            "lists": self.lists,
            "keybinds": self.keybinds,
            "history": self.history,
        })
        .to_string();
        sha256_hex(canonical.as_bytes())
    }

    /// Convert to the existing `SyncPayload` so the WebDAV-era settings
    /// writeback path is reused verbatim.
    pub fn into_payload(&self, modified: u64, device: &str) -> crate::sync::SyncPayload {
        let mut settings: BTreeMap<String, String> =
            self.settings.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        // Touched list containers are kept even when empty so a full deletion
        // clears the local comma list instead of leaving stale hosts behind.
        for (container, items) in &self.lists {
            settings.insert(container.clone(), items.join(","));
        }
        let settings = settings.into_iter().collect();
        let keybinds = self.keybinds.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        crate::sync::SyncPayload {
            modified,
            device: device.to_owned(),
            settings,
            keybinds,
            history: self.history.clone(),
        }
    }
}

fn replay_sorted(entries: &[Entry]) -> LogState {
    let mut settings: BTreeMap<String, String> = BTreeMap::new();
    let mut list_stamps: BTreeMap<(String, String), Stamp> = BTreeMap::new();
    let mut keybind_stamps: BTreeMap<String, Stamp> = BTreeMap::new();
    let mut history: BTreeSet<String> = BTreeSet::new();

    for entry in entries {
        let stamp = Stamp {
            hlc: entry.hlc,
            device: entry.device.clone(),
            seq: entry.seq,
            present: true,
            value: String::new(),
        };
        match &entry.op {
            Op::Scalar { key, value } => {
                // Total replay order `(hlc, device, seq)` already resolves ties.
                settings.insert(key.clone(), value.clone());
            },
            Op::DeleteScalar { key } => {
                settings.remove(key);
            },
            Op::Element { kind, container, item, value, present } => {
                let stamp = Stamp { present: *present, value: value.clone(), ..stamp };
                match kind {
                    ElementKind::List => {
                        let slot = (container.clone(), item.clone());
                        if list_stamps.get(&slot).is_none_or(|prev| stamp > *prev) {
                            list_stamps.insert(slot, stamp);
                        }
                    },
                    ElementKind::Keybind => {
                        if keybind_stamps.get(item).is_none_or(|prev| stamp > *prev) {
                            keybind_stamps.insert(item.clone(), stamp);
                        }
                    },
                }
            },
            Op::History { line } => {
                history.insert(line.clone());
            },
        }
    }

    let mut lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut touched_containers: BTreeSet<String> = BTreeSet::new();
    for entry in entries {
        if let Op::Element { kind: ElementKind::List, container, .. } = &entry.op {
            touched_containers.insert(container.clone());
        }
    }
    for container in touched_containers {
        lists.entry(container).or_default();
    }
    for ((container, item), stamp) in list_stamps {
        if stamp.present {
            lists.entry(container).or_default().push(item);
        }
    }
    let keybinds = keybind_stamps
        .into_iter()
        .filter(|(_, stamp)| stamp.present)
        .map(|(combo, stamp)| (combo, stamp.value))
        .collect();
    let mut history: Vec<String> = history.into_iter().collect();
    history.sort_by(|a, b| (history_timestamp(a), a).cmp(&(history_timestamp(b), b)));
    if history.len() > HISTORY_SYNC_CAP {
        let excess = history.len() - HISTORY_SYNC_CAP;
        history.drain(..excess);
    }
    LogState { settings, lists, keybinds, history }
}

/// Structured result of a sync or explicit inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCheck {
    pub entries: usize,
    pub devices: usize,
    pub duplicates: usize,
    pub conflicts_resolved: usize,
    pub chains_valid: bool,
    pub state_digest: String,
}

impl SyncCheck {
    /// Neutral diagnostic summary; UI phrasing is localized separately.
    pub fn report(&self) -> String {
        format!(
            "entries={} devices={} duplicates={} conflicts_resolved={} chains_valid={} digest={}",
            self.entries,
            self.devices,
            self.duplicates,
            self.conflicts_resolved,
            self.chains_valid,
            self.state_digest
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(entries: Vec<Entry>) -> Log {
        Log { entries }
    }

    fn shuffled(entries: &[Entry]) -> Log {
        let mut reversed: Vec<Entry> = entries.iter().rev().cloned().collect();
        sort_entries(&mut reversed);
        log(reversed)
    }

    #[test]
    fn replay_is_deterministic_under_different_arrival_orders() {
        let mut a = Log::default();
        a.push_local("alpha", 10, Op::Scalar { key: "theme".into(), value: "dark".into() })
            .unwrap();
        a.push_local("beta", 12, Op::Scalar { key: "theme".into(), value: "light".into() })
            .unwrap();
        a.push_local(
            "alpha",
            11,
            Op::Element {
                kind: ElementKind::List,
                container: "saved_hosts".into(),
                item: "host-a".into(),
                value: String::new(),
                present: true,
            },
        )
        .unwrap();
        let b = shuffled(&a.entries);
        assert_eq!(a.replay(), b.replay());
        assert_eq!(a.inspect().unwrap().state_digest, b.inspect().unwrap().state_digest);
        assert_eq!(a.replay().settings["theme"], "light");
        assert_eq!(a.replay().lists["saved_hosts"], vec!["host-a"]);
    }

    #[test]
    fn merge_is_idempotent_and_reports_duplicates() {
        let mut local = Log::default();
        local
            .push_local("alpha", 5, Op::Scalar { key: "language".into(), value: "en".into() })
            .unwrap();
        let mut remote = Log::default();
        remote
            .push_local("beta", 6, Op::Scalar { key: "font_size".into(), value: "14".into() })
            .unwrap();
        let (merged, check) = local.merge(&remote).unwrap();
        assert_eq!(merged.entries.len(), 2);
        assert_eq!(check.duplicates, 0);
        assert_eq!(check.devices, 2);
        assert_eq!(check.conflicts_resolved, 0);
        let (again, check_again) = merged.merge(&local).unwrap();
        assert_eq!(again, merged);
        assert_eq!(check_again.duplicates, 1);
        assert_eq!(check_again.state_digest, check.state_digest);
    }

    #[test]
    fn concurrent_scalar_writes_resolve_by_hlc_then_device() {
        let mut local = Log::default();
        local
            .push_local("zeta", 100, Op::Scalar { key: "theme".into(), value: "dark".into() })
            .unwrap();
        let mut remote = Log::default();
        remote
            .push_local("alpha", 100, Op::Scalar { key: "theme".into(), value: "light".into() })
            .unwrap();
        let (merged, check) = local.merge(&remote).unwrap();
        assert_eq!(merged.replay().settings["theme"], "dark");
        assert_eq!(check.conflicts_resolved, 1);
        let mut remote2 = Log::default();
        remote2
            .push_local("alpha", 101, Op::Scalar { key: "theme".into(), value: "light".into() })
            .unwrap();
        let (merged2, _) = local.merge(&remote2).unwrap();
        assert_eq!(merged2.replay().settings["theme"], "light");
    }

    #[test]
    fn element_delete_tombstone_prevents_older_add_resurrection() {
        let mut local = Log::default();
        local
            .push_local(
                "alpha",
                1,
                Op::Element {
                    kind: ElementKind::List,
                    container: "pinned_hosts".into(),
                    item: "old".into(),
                    value: String::new(),
                    present: true,
                },
            )
            .unwrap();
        local
            .push_local(
                "alpha",
                2,
                Op::Element {
                    kind: ElementKind::List,
                    container: "pinned_hosts".into(),
                    item: "old".into(),
                    value: String::new(),
                    present: false,
                },
            )
            .unwrap();
        let mut remote = Log::default();
        remote
            .push_local(
                "beta",
                1,
                Op::Element {
                    kind: ElementKind::List,
                    container: "pinned_hosts".into(),
                    item: "old".into(),
                    value: String::new(),
                    present: true,
                },
            )
            .unwrap();
        let (merged, check) = local.merge(&remote).unwrap();
        assert!(merged.replay().lists.get("pinned_hosts").is_none_or(Vec::is_empty));
        assert_eq!(check.conflicts_resolved, 1);
    }

    #[test]
    fn keybind_overrides_and_deletions_are_ordered() {
        let mut log = Log::default();
        log.push_local(
            "alpha",
            1,
            Op::Element {
                kind: ElementKind::Keybind,
                container: String::new(),
                item: "ctrl-k".into(),
                value: "old-action".into(),
                present: true,
            },
        )
        .unwrap();
        log.push_local(
            "alpha",
            2,
            Op::Element {
                kind: ElementKind::Keybind,
                container: String::new(),
                item: "ctrl-k".into(),
                value: "new-action".into(),
                present: true,
            },
        )
        .unwrap();
        assert_eq!(log.replay().keybinds["ctrl-k"], "new-action");
        log.push_local(
            "beta",
            3,
            Op::Element {
                kind: ElementKind::Keybind,
                container: String::new(),
                item: "ctrl-k".into(),
                value: String::new(),
                present: false,
            },
        )
        .unwrap();
        assert!(log.replay().keybinds.is_empty());
    }

    #[test]
    fn tampering_or_chain_gap_fails_closed() {
        let mut log = Log::default();
        log.push_local("alpha", 1, Op::Scalar { key: "theme".into(), value: "dark".into() })
            .unwrap();
        log.push_local("alpha", 2, Op::Scalar { key: "theme".into(), value: "light".into() })
            .unwrap();
        let mut tampered = log.clone();
        if let Op::Scalar { value, .. } = &mut tampered.entries[0].op {
            *value = "evil".into();
        }
        assert!(tampered.inspect().is_err());
        let mut gap = log.clone();
        gap.entries.remove(0);
        assert!(gap.inspect().is_err());
        let mut fork = log.clone();
        fork.entries[1].prev_hash = GENESIS_HASH.into();
        fork.entries[1].hash = canonical_hash(
            &fork.entries[1].device,
            fork.entries[1].seq,
            fork.entries[1].hlc,
            &fork.entries[1].op,
            GENESIS_HASH,
        );
        assert!(fork.verify_chains().is_err());
        assert!(log.inspect().is_ok());
    }

    #[test]
    fn same_device_sequence_fork_is_rejected_on_merge() {
        let mut a = Log::default();
        a.push_local("alpha", 1, Op::Scalar { key: "theme".into(), value: "dark".into() }).unwrap();
        let mut b = Log::default();
        b.push_local("alpha", 1, Op::Scalar { key: "theme".into(), value: "light".into() })
            .unwrap();
        assert!(a.merge(&b).is_err());
    }

    #[test]
    fn whitelist_rejects_non_sync_keys_and_illegal_fields() {
        let mut log = Log::default();
        assert!(
            log.push_local(
                "alpha",
                1,
                Op::Scalar { key: "shell".into(), value: "evil.exe".into() }
            )
            .is_err()
        );
        assert!(
            log.push_local(
                "alpha",
                1,
                Op::Scalar { key: "pinned_hosts".into(), value: "a,b".into() }
            )
            .is_err()
        );
        assert!(log.push_local("alpha", 1, Op::History { line: "bad\nline".into() }).is_err());
        assert!(
            log.push_local(
                "alpha",
                1,
                Op::Element {
                    kind: ElementKind::List,
                    container: "shell".into(),
                    item: "x".into(),
                    value: String::new(),
                    present: true,
                }
            )
            .is_err()
        );
        assert!(log.entries.is_empty());
    }

    #[test]
    fn history_is_deduplicated_ordered_and_capped() {
        let mut log = Log::default();
        for seq in 1..=HISTORY_SYNC_CAP + 5 {
            let line = format!(r#"{{"ts":{},"cmd":"cmd-{seq}"}}"#, HISTORY_SYNC_CAP + 5 - seq);
            log.push_local("alpha", seq as u64, Op::History { line }).unwrap();
            if seq == 3 {
                let duplicate = r#"{"ts":10,"cmd":"cmd-3"}"#;
                log.push_local("beta", 1, Op::History { line: duplicate.into() }).unwrap();
            }
        }
        let state = log.replay();
        assert_eq!(state.history.len(), HISTORY_SYNC_CAP);
        assert!(
            state
                .history
                .windows(2)
                .all(|pair| history_timestamp(&pair[0]) <= history_timestamp(&pair[1]))
        );
    }

    #[test]
    fn check_report_exposes_inspectable_fields() {
        let mut log = Log::default();
        log.push_local("alpha", 1, Op::Scalar { key: "language".into(), value: "zh-CN".into() })
            .unwrap();
        let check = log.inspect().unwrap();
        let report = check.report();
        assert!(check.chains_valid);
        assert!(report.contains("entries=1"));
        assert!(report.contains(&check.state_digest));
    }
}
