//! Encrypted containers for GitHub Gist sync.
//!
//! Two independent sealed formats share one private or public gist:
//! - `NEBSYNC2`: whitelisted settings/keybind/history op-log frames, opened
//!   with the Gist settings passphrase and AAD bound to gist id + frame seq.
//! - `NEBSECR1`: a replaceable credential bundle (SSH passwords, private-key
//!   passphrases, private-key file bodies, API keys), opened with a separate
//!   high-entropy passphrase and stronger Argon2id parameters.
//!
//! Credentials never enter the append-only op-log so rotation and revocation
//! can remove old ciphertext. Decision record:
//! `architecture/notes/pebrel_app/sync/2026-12-28-gist-secret-sync.md`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::sync::WEAK_PASSPHRASES;
use crate::sync_log::Log;

const LOG_MAGIC: &[u8; 8] = b"NEBSYNC2";
const SECRET_MAGIC: &[u8; 8] = b"NEBSECR1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

const LOG_KDF_M: u32 = 19_456;
const LOG_KDF_T: u32 = 2;
const LOG_KDF_P: u32 = 1;
const SECRET_KDF_M: u32 = 65_536;
const SECRET_KDF_T: u32 = 3;
const SECRET_KDF_P: u32 = 4;

const BUNDLE_VERSION: u32 = 1;
const MIN_SECRET_PASSPHRASE_LEN: usize = 16;
const MIN_SECRET_PASSPHRASE_CLASSES: usize = 3;
const MIN_SECRET_PASSPHRASE_UNIQUE: usize = 8;

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Validate the high-entropy gate for the credential passphrase.
pub fn validate_secret_passphrase(passphrase: &str, gist_token: &str) -> Result<(), String> {
    if passphrase.chars().count() < MIN_SECRET_PASSPHRASE_LEN {
        return Err(format!("凭据同步口令太短（至少 {MIN_SECRET_PASSPHRASE_LEN} 个字符）"));
    }
    if passphrase.chars().any(char::is_control) {
        return Err("凭据同步口令不能包含控制字符".into());
    }
    let lower = passphrase.to_lowercase();
    if WEAK_PASSPHRASES.contains(&lower.as_str()) {
        return Err("凭据同步口令在常见弱口令表里，请换一个".into());
    }
    if !gist_token.is_empty() && passphrase == gist_token {
        return Err("凭据同步口令不能与 GitHub Token 相同".into());
    }
    let classes = [
        passphrase.chars().any(char::is_lowercase),
        passphrase.chars().any(char::is_uppercase),
        passphrase.chars().any(|ch| ch.is_ascii_digit()),
        passphrase.chars().any(|ch| !ch.is_ascii_alphanumeric()),
    ]
    .into_iter()
    .filter(|present| *present)
    .count();
    if classes < MIN_SECRET_PASSPHRASE_CLASSES {
        return Err("凭据同步口令至少包含大小写字母、数字、符号中的三类".into());
    }
    let unique = passphrase.chars().collect::<std::collections::HashSet<_>>().len();
    if unique < MIN_SECRET_PASSPHRASE_UNIQUE {
        return Err("凭据同步口令字符重复过多，请使用更高熵的口令".into());
    }
    Ok(())
}

fn derive_key(
    passphrase: &str,
    salt: &[u8],
    kdf_m: u32,
    kdf_t: u32,
    kdf_p: u32,
) -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    let params = argon2::Params::new(kdf_m, kdf_t, kdf_p, Some(KEY_LEN))
        .map_err(|err| format!("argon2 params: {err}"))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|err| format!("argon2: {err}"))?;
    Ok(key)
}

fn seal_with_magic(
    magic: &[u8; 8],
    plaintext: &[u8],
    passphrase: &str,
    aad: &[u8],
    kdf_m: u32,
    kdf_t: u32,
    kdf_p: u32,
) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|err| format!("rng: {err}"))?;
    getrandom::fill(&mut nonce).map_err(|err| format!("rng: {err}"))?;
    let key = derive_key(passphrase, &salt, kdf_m, kdf_t, kdf_p)?;
    let cipher = Aes256Gcm::new((&*key).into());
    let payload = Payload { msg: plaintext, aad };
    let ciphertext = cipher
        .encrypt(&Nonce::try_from(&nonce[..]).expect("nonce 长度固定"), payload)
        .map_err(|_| "加密失败".to_owned())?;
    let mut packet = Vec::with_capacity(magic.len() + SALT_LEN + NONCE_LEN + ciphertext.len());
    packet.extend_from_slice(magic);
    packet.extend_from_slice(&salt);
    packet.extend_from_slice(&nonce);
    packet.extend_from_slice(&ciphertext);
    Ok(packet)
}

fn open_with_magic(
    magic: &[u8; 8],
    packet: &[u8],
    passphrase: &str,
    aad: &[u8],
    kdf_m: u32,
    kdf_t: u32,
    kdf_p: u32,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let header_len = magic.len() + SALT_LEN + NONCE_LEN;
    if packet.len() < header_len || &packet[..magic.len()] != magic {
        return Err("远端文件不是 Pebrel Gist 加密包（或版本不兼容）".into());
    }
    let salt = &packet[magic.len()..magic.len() + SALT_LEN];
    let nonce = &packet[magic.len() + SALT_LEN..header_len];
    let ciphertext = &packet[header_len..];
    let key = derive_key(passphrase, salt, kdf_m, kdf_t, kdf_p)?;
    let cipher = Aes256Gcm::new((&*key).into());
    let payload = Payload { msg: ciphertext, aad };
    let plaintext = cipher
        .decrypt(&Nonce::try_from(nonce).expect("nonce 长度已校验"), payload)
        .map_err(|_| "解密失败：口令不一致、文件损坏或用途不匹配".to_owned())?;
    Ok(Zeroizing::new(plaintext))
}

fn log_aad(gist_id: &str, frame_seq: u64) -> Vec<u8> {
    format!("NEBSYNC2|{gist_id}|log|{frame_seq}").into_bytes()
}

fn secret_aad(gist_id: &str) -> Vec<u8> {
    format!("NEBSECR1|{gist_id}|secrets").into_bytes()
}

/// Seal an op-log frame for a specific gist and frame sequence.
pub fn seal_log(
    log: &Log,
    passphrase: &str,
    gist_id: &str,
    frame_seq: u64,
) -> Result<Vec<u8>, String> {
    let json =
        Zeroizing::new(serde_json::to_vec(log).map_err(|err| format!("日志序列化失败：{err}"))?);
    seal_with_magic(
        LOG_MAGIC,
        &json,
        passphrase,
        &log_aad(gist_id, frame_seq),
        LOG_KDF_M,
        LOG_KDF_T,
        LOG_KDF_P,
    )
}

/// Open and validate an op-log frame; frame_seq is authenticated via AAD.
pub fn open_log(
    packet: &[u8],
    passphrase: &str,
    gist_id: &str,
    frame_seq: u64,
) -> Result<Log, String> {
    let json = open_with_magic(
        LOG_MAGIC,
        packet,
        passphrase,
        &log_aad(gist_id, frame_seq),
        LOG_KDF_M,
        LOG_KDF_T,
        LOG_KDF_P,
    )?;
    let log: Log = serde_json::from_slice(&json).map_err(|err| format!("日志内容损坏：{err}"))?;
    log.verify_chains()?;
    Ok(log)
}

/// One private-key file entry: relative hint plus content fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyFileEntry {
    pub path_hint: String,
    pub fingerprint: String,
    pub content: String,
}

/// Replaceable encrypted credential bundle, stored outside the op-log.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretBundle {
    pub version: u32,
    /// Credential-manager target -> base64 secret bytes.
    pub entries: BTreeMap<String, String>,
    /// Fingerprint -> private-key file entry.
    pub key_files: BTreeMap<String, KeyFileEntry>,
}

impl SecretBundle {
    pub fn new() -> Self {
        Self { version: BUNDLE_VERSION, entries: BTreeMap::new(), key_files: BTreeMap::new() }
    }

    pub fn set_secret(&mut self, target: String, secret: &[u8]) {
        self.version = BUNDLE_VERSION;
        self.entries.insert(target, base64::engine::general_purpose::STANDARD.encode(secret));
    }

    pub fn secret(&self, target: &str) -> Result<Option<Vec<u8>>, String> {
        self.entries
            .get(target)
            .map(|value| {
                base64::engine::general_purpose::STANDARD
                    .decode(value)
                    .map_err(|err| format!("凭据包条目损坏：{err}"))
            })
            .transpose()
    }

    /// Store a private-key file by content fingerprint and relative hint.
    /// Absolute local paths are rejected so host usernames never leave the box.
    pub fn set_key_file(&mut self, path_hint: String, content: &[u8]) -> Result<String, String> {
        let absolute = path_hint.starts_with(['/', '\\'])
            || path_hint.contains(':')
            || std::path::Path::new(&path_hint).is_absolute();
        if path_hint.trim().is_empty()
            || absolute
            || path_hint.split(['/', '\\']).any(|part| part == "..")
            || path_hint.contains(['\r', '\n', '\0'])
        {
            return Err("私钥路径提示必须是不含上级目录的相对路径".into());
        }
        let fingerprint = sha256_hex(content);
        self.version = BUNDLE_VERSION;
        self.key_files.insert(
            fingerprint.clone(),
            KeyFileEntry {
                path_hint,
                fingerprint: fingerprint.clone(),
                content: base64::engine::general_purpose::STANDARD.encode(content),
            },
        );
        Ok(fingerprint)
    }

    pub fn key_file_content(&self, fingerprint: &str) -> Result<Option<Vec<u8>>, String> {
        self.key_files
            .get(fingerprint)
            .map(|entry| {
                base64::engine::general_purpose::STANDARD
                    .decode(&entry.content)
                    .map_err(|err| format!("私钥条目损坏：{err}"))
            })
            .transpose()
    }

    /// Digest describing the bundle without exposing any secret value.
    pub fn digest(&self) -> String {
        let mut material = String::new();
        for (target, value) in &self.entries {
            let _ = write!(material, "e:{target}={value}\n");
        }
        for (fingerprint, entry) in &self.key_files {
            let _ = write!(material, "k:{fingerprint}={}:{}\n", entry.path_hint, entry.content);
        }
        sha256_hex(material.as_bytes())
    }
}

/// Seal the credential bundle with the separate high-entropy passphrase.
pub fn seal_secrets(
    bundle: &SecretBundle,
    passphrase: &str,
    gist_id: &str,
) -> Result<Vec<u8>, String> {
    let json = Zeroizing::new(
        serde_json::to_vec(bundle).map_err(|err| format!("凭据包序列化失败：{err}"))?,
    );
    seal_with_magic(
        SECRET_MAGIC,
        &json,
        passphrase,
        &secret_aad(gist_id),
        SECRET_KDF_M,
        SECRET_KDF_T,
        SECRET_KDF_P,
    )
}

/// Open the credential bundle; wrong passphrase, gist or purpose fails closed.
pub fn open_secrets(
    packet: &[u8],
    passphrase: &str,
    gist_id: &str,
) -> Result<SecretBundle, String> {
    let json = open_with_magic(
        SECRET_MAGIC,
        packet,
        passphrase,
        &secret_aad(gist_id),
        SECRET_KDF_M,
        SECRET_KDF_T,
        SECRET_KDF_P,
    )?;
    let bundle: SecretBundle =
        serde_json::from_slice(&json).map_err(|err| format!("凭据包内容损坏：{err}"))?;
    if bundle.version != BUNDLE_VERSION {
        return Err(format!("不支持的凭据包版本：{}", bundle.version));
    }
    for value in bundle.entries.values() {
        base64::engine::general_purpose::STANDARD
            .decode(value)
            .map_err(|err| format!("凭据包 base64 损坏：{err}"))?;
    }
    for (fingerprint, entry) in &bundle.key_files {
        let content = base64::engine::general_purpose::STANDARD
            .decode(&entry.content)
            .map_err(|err| format!("私钥 base64 损坏：{err}"))?;
        if sha256_hex(&content) != entry.fingerprint || fingerprint != &entry.fingerprint {
            return Err("私钥指纹不匹配".into());
        }
    }
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync_log::{ElementKind, Op};

    const STRONG_PASSPHRASE: &str = "V7!mQ2#kL9@rT4zP8wNx";
    const OTHER_PASSPHRASE: &str = "B3$nH6%pW1&sC5vF0qYj";

    fn sample_log() -> Log {
        let mut log = Log::default();
        log.push_local("alpha", 1, Op::Scalar { key: "theme".into(), value: "dark".into() })
            .unwrap();
        log.push_local(
            "alpha",
            2,
            Op::Element {
                kind: ElementKind::List,
                container: "saved_hosts".into(),
                item: "alice@example.com".into(),
                value: String::new(),
                present: true,
            },
        )
        .unwrap();
        log
    }

    #[test]
    fn log_frame_round_trip_is_bound_to_gist_and_sequence() {
        let log = sample_log();
        let packet = seal_log(&log, STRONG_PASSPHRASE, "gist-1", 7).unwrap();
        assert_eq!(open_log(&packet, STRONG_PASSPHRASE, "gist-1", 7).unwrap(), log);
        assert!(open_log(&packet, OTHER_PASSPHRASE, "gist-1", 7).is_err());
        assert!(open_log(&packet, STRONG_PASSPHRASE, "gist-2", 7).is_err());
        assert!(open_log(&packet, STRONG_PASSPHRASE, "gist-1", 8).is_err());
    }

    #[test]
    fn tampered_log_ciphertext_fails_authentication() {
        let mut packet = seal_log(&sample_log(), STRONG_PASSPHRASE, "gist-1", 1).unwrap();
        let last = packet.len() - 1;
        packet[last] ^= 0x01;
        assert!(open_log(&packet, STRONG_PASSPHRASE, "gist-1", 1).is_err());
        assert!(open_log(&[], STRONG_PASSPHRASE, "gist-1", 1).is_err());
    }

    #[test]
    fn credential_bundle_round_trip_preserves_secrets_and_key_files() {
        let mut bundle = SecretBundle::new();
        bundle.set_secret("Pebrel/SSH/alice@host".into(), b"hunter2-secret".as_slice());
        let key = b"-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE\n-----END-----";
        let fingerprint = bundle.set_key_file("ssh/id_ed25519".into(), key).unwrap();
        let packet = seal_secrets(&bundle, STRONG_PASSPHRASE, "gist-1").unwrap();
        let opened = open_secrets(&packet, STRONG_PASSPHRASE, "gist-1").unwrap();
        assert_eq!(opened, bundle);
        assert_eq!(opened.secret("Pebrel/SSH/alice@host").unwrap().unwrap(), b"hunter2-secret");
        assert_eq!(opened.key_file_content(&fingerprint).unwrap().unwrap(), key);
        assert!(!opened.digest().is_empty());
    }

    #[test]
    fn credential_bundle_is_bound_to_passphrase_and_gist() {
        let bundle = SecretBundle::new();
        let packet = seal_secrets(&bundle, STRONG_PASSPHRASE, "gist-1").unwrap();
        assert!(open_secrets(&packet, OTHER_PASSPHRASE, "gist-1").is_err());
        assert!(open_secrets(&packet, STRONG_PASSPHRASE, "gist-2").is_err());
        assert!(open_secrets(&packet, STRONG_PASSPHRASE, "gist-1").is_ok());
    }

    #[test]
    fn secret_and_log_formats_cannot_be_interchanged() {
        let log_packet = seal_log(&sample_log(), STRONG_PASSPHRASE, "gist-1", 1).unwrap();
        assert!(open_secrets(&log_packet, STRONG_PASSPHRASE, "gist-1").is_err());
        let secret_packet =
            seal_secrets(&SecretBundle::new(), STRONG_PASSPHRASE, "gist-1").unwrap();
        assert!(open_log(&secret_packet, STRONG_PASSPHRASE, "gist-1", 1).is_err());
    }

    #[test]
    fn weak_or_short_secret_passphrases_are_rejected() {
        assert!(validate_secret_passphrase("password123", "").is_err());
        assert!(validate_secret_passphrase("Ab1!xy", "").is_err());
        assert!(validate_secret_passphrase("abcdefghijklmnopqrstuvwxyz", "").is_err());
        assert!(validate_secret_passphrase("aaaaaaaaAa1!aaaa", "").is_err());
        assert!(validate_secret_passphrase(STRONG_PASSPHRASE, STRONG_PASSPHRASE).is_err());
        assert!(validate_secret_passphrase(STRONG_PASSPHRASE, "ghp_other_token").is_ok());
    }

    #[test]
    fn key_file_hint_rejects_absolute_and_parent_paths() {
        let mut bundle = SecretBundle::new();
        assert!(bundle.set_key_file("/home/alice/.ssh/id_rsa".into(), b"key").is_err());
        assert!(bundle.set_key_file("ssh/../id_rsa".into(), b"key").is_err());
        assert!(bundle.set_key_file("ssh/id_ed25519".into(), b"key").is_ok());
    }

    #[test]
    fn corrupted_bundle_base64_or_fingerprint_fails_closed() {
        let mut bundle = SecretBundle::new();
        bundle.set_secret("target".into(), b"secret".as_slice());
        let fingerprint = bundle.set_key_file("ssh/id_ed25519".into(), b"key").unwrap();
        let mut bad = bundle.clone();
        bad.entries.insert("target".into(), "not-valid-base64!!!".into());
        let packet = seal_secrets(&bad, STRONG_PASSPHRASE, "gist-1").unwrap();
        assert!(open_secrets(&packet, STRONG_PASSPHRASE, "gist-1").is_err());
        let mut bad_key = bundle.clone();
        bad_key.key_files.get_mut(&fingerprint).unwrap().fingerprint = "0".repeat(64);
        let packet = seal_secrets(&bad_key, STRONG_PASSPHRASE, "gist-1").unwrap();
        assert!(open_secrets(&packet, STRONG_PASSPHRASE, "gist-1").is_err());
    }
}
