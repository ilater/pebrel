use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use serde_json::{Value, json};

use super::*;

const TOKEN: &str = "ghp_fixture_token_123456";
const PASS: &str = "gist-passphrase-123";
const SECRET_PASS: &str = "V7!mQ2#kL9@rT4zP8wNx";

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

struct RecordedRequest {
    method: String,
    path: String,
    authorization: String,
    user_agent: String,
    api_version: String,
    body: Value,
}

struct MockState {
    id: String,
    files: BTreeMap<String, String>,
    public: bool,
    revision: u64,
    requests: Vec<RecordedRequest>,
    rate_limit_once: bool,
    truncated_log: bool,
    on_patch: Option<Box<dyn FnMut(&mut MockState) + Send>>,
}

impl MockState {
    fn new() -> Self {
        Self {
            id: "gist-mock-1".into(),
            files: BTreeMap::new(),
            public: false,
            revision: 0,
            requests: Vec::new(),
            rate_limit_once: false,
            truncated_log: false,
            on_patch: None,
        }
    }
}

struct MockServer {
    addr: SocketAddr,
    base: String,
    state: Arc<Mutex<MockState>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl MockServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(Mutex::new(MockState::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_state = state.clone();
        let thread_stop = stop.clone();
        let thread = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if thread_stop.load(Ordering::SeqCst) {
                            break;
                        }
                        stream.set_nonblocking(false).unwrap();
                        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                        handle_connection(&mut stream, &thread_state);
                    },
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    },
                    Err(_) => break,
                }
            }
        });
        let base = format!("http://{addr}");
        Self { addr, base, state, stop, thread: Some(thread) }
    }

    fn configure(&self, update: impl FnOnce(&mut MockState)) {
        update(&mut self.state.lock().unwrap());
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn respond(stream: &mut TcpStream, status: u16, reason: &str, body: &str, extra: &str) {
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn gist_json(state: &MockState) -> String {
    let mut files = serde_json::Map::new();
    for (name, content) in &state.files {
        let truncated = state.truncated_log && name == LOG_FILE;
        let value = if truncated {
            json!({ "filename": name, "truncated": true })
        } else {
            json!({ "filename": name, "content": content, "truncated": false })
        };
        files.insert(name.clone(), value);
    }
    json!({
        "id": state.id,
        "public": state.public,
        "files": files,
        "history": [{ "version": format!("rev{}", state.revision) }]
    })
    .to_string()
}

fn handle_connection(stream: &mut TcpStream, state: &Arc<Mutex<MockState>>) {
    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    while !raw.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => raw.push(byte[0]),
            _ => return,
        }
        if raw.len() > 65536 {
            return;
        }
    }
    let head = String::from_utf8_lossy(&raw).to_string();
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split_whitespace();
    let method = first.next().unwrap_or("").to_owned();
    let path = first.next().unwrap_or("").to_owned();
    let mut headers = std::collections::HashMap::new();
    for line in lines {
        if let Some((key, value)) = line.split_once(':') {
            headers.insert(key.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    let length =
        headers.get("content-length").and_then(|value| value.parse::<usize>().ok()).unwrap_or(0);
    let mut body = vec![0u8; length];
    if length > 0 && stream.read_exact(&mut body).is_err() {
        return;
    }
    let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let mut guard = state.lock().unwrap();
    guard.requests.push(RecordedRequest {
        method: method.clone(),
        path: path.clone(),
        authorization: headers.get("authorization").cloned().unwrap_or_default(),
        user_agent: headers.get("user-agent").cloned().unwrap_or_default(),
        api_version: headers.get("x-github-api-version").cloned().unwrap_or_default(),
        body: parsed.clone(),
    });
    if guard.rate_limit_once {
        guard.rate_limit_once = false;
        respond(
            stream,
            403,
            "Forbidden",
            r#"{"message":"secondary rate limit"}"#,
            "Retry-After: 0\r\nX-RateLimit-Remaining: 0\r\n",
        );
        return;
    }
    if headers.get("authorization").map(String::as_str) != Some(&format!("Bearer {TOKEN}")) {
        respond(stream, 401, "Unauthorized", r#"{"message":"Bad credentials"}"#, "");
        return;
    }
    match (method.as_str(), path.as_str()) {
        ("POST", "/gists") => {
            guard.public = parsed["public"].as_bool().unwrap_or(false);
            if let Some(files) = parsed["files"].as_object() {
                for (name, value) in files {
                    guard
                        .files
                        .insert(name.clone(), value["content"].as_str().unwrap_or("").to_owned());
                }
            }
            guard.revision += 1;
            let body = gist_json(&guard);
            respond(stream, 201, "Created", &body, "");
        },
        ("GET", path) if path == format!("/gists/{}", guard.id) => {
            let body = gist_json(&guard);
            respond(stream, 200, "OK", &body, "");
        },
        ("PATCH", path) if path == format!("/gists/{}", guard.id) => {
            if let Some(files) = parsed["files"].as_object() {
                for (name, value) in files {
                    if value.is_null() {
                        guard.files.remove(name);
                    } else if let Some(content) = value["content"].as_str() {
                        guard.files.insert(name.clone(), content.to_owned());
                    }
                }
            }
            guard.revision += 1;
            let mut hook = guard.on_patch.take();
            if let Some(hook) = hook.as_mut() {
                hook(&mut guard);
            }
            guard.on_patch = hook;
            let body = gist_json(&guard);
            respond(stream, 200, "OK", &body, "");
        },
        _ => respond(stream, 404, "Not Found", r#"{"message":"Not Found"}"#, ""),
    }
}

fn create_settings(data_dir: &Path, text: &str) {
    std::fs::create_dir_all(data_dir).unwrap();
    std::fs::write(data_dir.join("pebrel_settings.txt"), text).unwrap();
}

fn context<'a>(
    server: &MockServer,
    data_dir: PathBuf,
    home: Option<PathBuf>,
    credentials: &'a dyn CredentialAccess,
    secrets_passphrase: Option<&str>,
) -> GistContext<'a> {
    GistContext {
        api_base: server.base.clone(),
        data_dir,
        home,
        token: TOKEN.into(),
        passphrase: PASS.into(),
        secrets_passphrase: secrets_passphrase.map(str::to_owned),
        credentials,
        on_gist_created: None,
    }
}

#[test]
fn sync_lock_rejects_overlapping_operations() {
    let guard = acquire_sync_lock().unwrap();
    assert!(acquire_sync_lock().is_err());
    drop(guard);
    assert!(acquire_sync_lock().is_ok());
}

#[test]
fn gist_config_parses_backend_and_gist_fields() {
    let cfg = SyncConfig::parse(
        "backend=gist\nurl=\nusername=\nauto_pull=1\ngist_id=abc\ngist_public=1\ngist_secrets=true\n",
    );
    assert_eq!(cfg.backend, SyncBackend::Gist);
    assert_eq!(cfg.gist_id, "abc");
    assert!(cfg.gist_public);
    assert!(cfg.gist_secrets);
    assert!(cfg.auto_pull);
    let legacy = SyncConfig::parse("url=https://dav.example/x\nusername=u\n");
    assert_eq!(legacy.backend, SyncBackend::WebDav);
    assert!(!legacy.gist_public);
    assert!(!legacy.gist_secrets);
    assert!(legacy.configured());
}

#[test]
fn push_creates_private_gist_and_pull_roundtrips_settings() {
    let server = MockServer::start();
    let credentials = MemoryCredentials::default();
    let root = tempfile::tempdir().unwrap();
    let data1 = root.path().join("device1");
    create_settings(
        &data1,
        "theme=dark\nlanguage=zh-CN\nsaved_hosts=alice@example.com,bob@example.com\nkeybind=ctrl+shift+t:CreateNewTab\n",
    );
    std::fs::write(
        data1.join("pebrel_history.jsonl"),
        "{\"ts\":1,\"cmd\":\"ls\"}\n{\"ts\":2,\"cmd\":\"pwd\"}\n",
    )
    .unwrap();
    let cfg = SyncConfig { backend: SyncBackend::Gist, ..Default::default() };
    let ctx1 = context(&server, data1.clone(), None, &credentials, None);
    let run = push_core(&cfg, &ctx1).unwrap();
    let created = run.created_gist_id.clone().expect("new gist id");
    assert!(run.outcome.message.contains("generation=1"));
    assert!(run.outcome.message.contains("chains_valid=true"));
    assert!(run.outcome.message.contains("digest="));
    {
        let state = server.state.lock().unwrap();
        assert!(!state.public);
        assert!(!state.files.contains_key(PLACEHOLDER_FILE));
        assert!(state.files.contains_key(LOG_FILE));
        assert!(state.files.contains_key(META_FILE));
        assert!(!state.files.contains_key(SECRETS_FILE));
        let first = &state.requests[0];
        assert_eq!(first.method, "POST");
        assert_eq!(first.authorization, format!("Bearer {TOKEN}"));
        assert_eq!(first.user_agent, "Pebrel");
        assert_eq!(first.api_version, "2022-11-28");
        assert_eq!(first.body["public"], Value::Bool(false));
        assert_eq!(first.body["files"][PLACEHOLDER_FILE]["content"], PLACEHOLDER_TEXT);
    }

    let data2 = root.path().join("device2");
    std::fs::create_dir_all(&data2).unwrap();
    let credentials2 = MemoryCredentials::default();
    let cfg2 =
        SyncConfig { backend: SyncBackend::Gist, gist_id: created.clone(), ..Default::default() };
    let ctx2 = context(&server, data2.clone(), None, &credentials2, None);
    let pulled = pull_core(&cfg2, &ctx2).unwrap();
    assert!(pulled.outcome.message.contains("已拉取"));
    let text = std::fs::read_to_string(data2.join("pebrel_settings.txt")).unwrap();
    assert!(text.contains("theme=dark"), "{text}");
    assert!(text.contains("language=zh-CN"), "{text}");
    assert!(text.contains("saved_hosts=alice@example.com,bob@example.com"), "{text}");
    assert!(text.contains("keybind=ctrl+shift+t:CreateNewTab"), "{text}");
    let history = std::fs::read_to_string(data2.join("pebrel_history.jsonl")).unwrap();
    assert!(history.contains("\"cmd\":\"ls\"") && history.contains("\"cmd\":\"pwd\""), "{history}");

    let again = pull_core(&cfg2, &ctx2).unwrap();
    assert!(again.outcome.message.starts_with("已是最新"), "{}", again.outcome.message);

    // Device 2 edits theme and pushes; device 1 pulls the change.
    let edited = text.replace("theme=dark", "theme=light");
    std::fs::write(data2.join("pebrel_settings.txt"), &edited).unwrap();
    let pushed2 = push_core(&cfg2, &ctx2).unwrap();
    assert!(pushed2.outcome.message.contains("generation=2"), "{}", pushed2.outcome.message);
    let cfg1 = SyncConfig { gist_id: created.clone(), ..cfg.clone() };
    let pulled1 = pull_core(&cfg1, &ctx1).unwrap();
    assert!(
        pulled1.outcome.message.contains("已拉取")
            || pulled1.outcome.message.starts_with("已是最新"),
        "{}",
        pulled1.outcome.message
    );
    let text1 = std::fs::read_to_string(data1.join("pebrel_settings.txt")).unwrap();
    assert!(text1.contains("theme=light"), "{text1}");
}

fn install_remote_log(
    server: &MockServer,
    gist_id: &str,
    log: &Log,
    generation: u64,
    device: &str,
) {
    let packet = sync_crypto::seal_log(log, PASS, gist_id, generation).unwrap();
    let meta = serde_json::to_string(&GistMeta {
        format: META_FORMAT,
        generation,
        updated: sync::now_unix(),
        device: device.to_owned(),
        log_entries: log.entries.len(),
        has_secrets: false,
    })
    .unwrap();
    let mut state = server.state.lock().unwrap();
    state.files.insert(LOG_FILE.into(), encode_b64(&packet));
    state.files.insert(META_FILE.into(), meta);
    state.revision += 1;
}

#[test]
fn pull_preserves_local_pending_changes_before_merging_remote() {
    let server = MockServer::start();
    let credentials = MemoryCredentials::default();
    let root = tempfile::tempdir().unwrap();
    let data1 = root.path().join("device1");
    create_settings(&data1, "theme=dark\n");
    let cfg = SyncConfig { backend: SyncBackend::Gist, ..Default::default() };
    let ctx1 = context(&server, data1.clone(), None, &credentials, None);
    let gist_id = push_core(&cfg, &ctx1).unwrap().created_gist_id.unwrap();
    let cfg1 = SyncConfig { gist_id: gist_id.clone(), ..cfg.clone() };

    let data2 = root.path().join("device2");
    std::fs::create_dir_all(&data2).unwrap();
    let cfg2 = SyncConfig { gist_id: gist_id.clone(), ..cfg.clone() };
    let ctx2 = context(&server, data2.clone(), None, &credentials, None);
    pull_core(&cfg2, &ctx2).unwrap();
    assert!(
        std::fs::read_to_string(data2.join("pebrel_settings.txt")).unwrap().contains("theme=dark")
    );

    // Another device pushes a different key while device 2 has an unpushed
    // local edit. Pulling must merge the remote key and keep the local edit.
    std::fs::write(data1.join("pebrel_settings.txt"), "theme=dark\nghost=1\n").unwrap();
    let pushed1 = push_core(&cfg1, &ctx1).unwrap();
    assert!(pushed1.outcome.message.contains("generation=2"), "{}", pushed1.outcome.message);

    // A local edit after the last sync but before push (for example before the
    // next startup auto-pull) must survive another pull and reach the remote.
    std::fs::write(data2.join("pebrel_settings.txt"), "theme=light\n").unwrap();
    pull_core(&cfg2, &ctx2).unwrap();

    let text = std::fs::read_to_string(data2.join("pebrel_settings.txt")).unwrap();
    assert!(text.contains("theme=light"), "pull overwrote local pending change: {text}");
    assert!(text.contains("ghost=1"), "pull did not apply remote change: {text}");
    let log = load_local_log(&data2).unwrap();
    assert!(
        log.entries.iter().any(|entry| matches!(
            &entry.op,
            Op::Scalar { key, value } if key == "theme" && value == "light"
        )),
        "pending local edit was not recorded in the local log"
    );

    let pushed = push_core(&cfg2, &ctx2).unwrap();
    assert!(pushed.outcome.message.contains("generation=3"), "{}", pushed.outcome.message);
    pull_core(&cfg1, &ctx1).unwrap();
    let text1 = std::fs::read_to_string(data1.join("pebrel_settings.txt")).unwrap();
    assert!(text1.contains("theme=light"), "{text1}");
    assert!(text1.contains("ghost=1"), "{text1}");
}

#[test]
fn push_allocates_hlc_after_future_remote_timestamp() {
    let server = MockServer::start();
    let credentials = MemoryCredentials::default();
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("device");
    create_settings(&data, "theme=dark\n");
    let cfg = SyncConfig { backend: SyncBackend::Gist, ..Default::default() };
    let ctx = context(&server, data.clone(), None, &credentials, None);
    let gist_id = push_core(&cfg, &ctx).unwrap().created_gist_id.unwrap();

    // Another device with a clock ahead of ours wrote the current value.
    let mut remote_log = load_local_log(&data).unwrap();
    let future = now_millis() + 60_000;
    remote_log
        .push_local("device-b", future, Op::Scalar { key: "theme".into(), value: "light".into() })
        .unwrap();
    install_remote_log(&server, &gist_id, &remote_log, 2, "device-b");

    std::fs::write(data.join("pebrel_settings.txt"), "theme=galaxy\n").unwrap();
    let cfg_with_id = SyncConfig { gist_id: gist_id.clone(), ..cfg.clone() };
    let run = push_core(&cfg_with_id, &ctx).unwrap();
    assert!(run.outcome.message.contains("generation=3"), "{}", run.outcome.message);
    let text = std::fs::read_to_string(data.join("pebrel_settings.txt")).unwrap();
    assert!(text.contains("theme=galaxy"), "local edit reverted by remote HLC: {text}");

    let state = server.state.lock().unwrap();
    let meta: GistMeta = serde_json::from_str(state.files.get(META_FILE).unwrap()).unwrap();
    assert_eq!(meta.generation, 3);
    let packet = decode_b64(state.files.get(LOG_FILE).unwrap(), "log").unwrap();
    let uploaded = sync_crypto::open_log(&packet, PASS, &gist_id, 3).unwrap();
    assert_eq!(uploaded.replay().settings.get("theme").map(String::as_str), Some("galaxy"));
}

#[test]
fn concurrent_gist_patch_is_reread_merged_and_retried() {
    let server = MockServer::start();
    let credentials = MemoryCredentials::default();
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("device");
    create_settings(&data, "theme=dark\n");
    let cfg = SyncConfig { backend: SyncBackend::Gist, ..Default::default() };
    let ctx = context(&server, data.clone(), None, &credentials, None);
    let first = push_core(&cfg, &ctx).unwrap();
    let gist_id = first.created_gist_id.clone().unwrap();

    // Competitor device uploaded generation 2 after reading generation 1.
    let mut competitor = load_local_log(&data).unwrap();
    competitor
        .push_local("device-b", 1000, Op::Scalar { key: "ghost".into(), value: "1".into() })
        .unwrap();
    let competitor_packet = sync_crypto::seal_log(&competitor, PASS, &gist_id, 2).unwrap();
    let competitor_log = encode_b64(&competitor_packet);
    let competitor_meta = serde_json::to_string(&GistMeta {
        format: META_FORMAT,
        generation: 2,
        updated: sync::now_unix(),
        device: "device-b".into(),
        log_entries: competitor.entries.len(),
        has_secrets: false,
    })
    .unwrap();
    let mut injected = false;
    server.configure(move |state| {
        state.on_patch = Some(Box::new(move |state| {
            if !injected {
                injected = true;
                state.files.insert(LOG_FILE.into(), competitor_log.clone());
                state.files.insert(META_FILE.into(), competitor_meta.clone());
                state.revision += 1;
            }
        }));
    });

    std::fs::write(data.join("pebrel_settings.txt"), "theme=light\n").unwrap();
    let cfg_with_id = SyncConfig { gist_id: gist_id.clone(), ..cfg.clone() };
    let run = push_core(&cfg_with_id, &ctx).unwrap();
    assert!(run.outcome.message.contains("generation=3"), "{}", run.outcome.message);
    let text = std::fs::read_to_string(data.join("pebrel_settings.txt")).unwrap();
    assert!(text.contains("theme=light"), "{text}");
    assert!(text.contains("ghost=1"), "{text}");

    let state = server.state.lock().unwrap();
    let meta: GistMeta = serde_json::from_str(state.files.get(META_FILE).unwrap()).unwrap();
    assert_eq!(meta.generation, 3);
    let packet = decode_b64(state.files.get(LOG_FILE).unwrap(), "log").unwrap();
    let final_log = sync_crypto::open_log(&packet, PASS, &gist_id, 3).unwrap();
    assert!(final_log.entries.iter().any(|entry| matches!(
        &entry.op,
        Op::Scalar { key, value } if key == "ghost" && value == "1"
    )));
    assert!(final_log.entries.iter().any(|entry| matches!(
        &entry.op,
        Op::Scalar { key, value } if key == "theme" && value == "light"
    )));
    let patches = state.requests.iter().filter(|req| req.method == "PATCH").count();
    assert!(patches >= 3, "expected a retried PATCH, got {patches}");
}

#[test]
fn secrets_push_pull_roundtrip_and_key_file_conflict() {
    let server = MockServer::start();
    let root = tempfile::tempdir().unwrap();
    let data1 = root.path().join("device1");
    let home1 = root.path().join("home1");
    create_settings(&data1, "theme=dark\n");
    std::fs::create_dir_all(home1.join(".ssh")).unwrap();
    let key_one = b"KEY-ONE-CONTENT";
    let key_two = b"KEY-TWO-CONTENT";
    let key_one_path = home1.join(".ssh/id_ed25519");
    let key_two_path = home1.join(".ssh/id_rsa");
    std::fs::write(&key_one_path, key_one).unwrap();
    std::fs::write(&key_two_path, key_two).unwrap();
    let profiles = json!({
        "version": 1,
        "profiles": [{
            "destination": "alice@example.com",
            "auth": "password",
            "private_keys": [key_one_path.to_string_lossy(), key_two_path.to_string_lossy()],
        }]
    });
    std::fs::write(data1.join("ssh_profiles.json"), profiles.to_string()).unwrap();
    let providers = json!({
        "active_id": "preset-openai",
        "providers": [{
            "id": "preset-openai", "name": "OpenAI", "kind": "open_ai",
            "base_url": "https://api.openai.com/v1", "model": "gpt"
        }]
    });
    std::fs::write(data1.join("pebrel_providers.json"), providers.to_string()).unwrap();
    let credentials1 = MemoryCredentials::default();
    credentials1.insert("Pebrel/SSH/alice@example.com", b"ssh-pass");
    credentials1.insert("Pebrel/AI/preset-openai", b"sk-test");
    credentials1.insert("Pebrel/AI/preset-openai/auth", b"auth-doc");
    let key_one_pass_target = crate::ssh_credentials::private_key_credential_target(key_one);
    credentials1.insert(&key_one_pass_target, b"key-pass");

    let cfg = SyncConfig {
        backend: SyncBackend::Gist,
        gist_public: true,
        gist_secrets: true,
        ..Default::default()
    };
    let ctx1 =
        context(&server, data1.clone(), Some(home1.clone()), &credentials1, Some(SECRET_PASS));
    let run = push_core(&cfg, &ctx1).unwrap();
    let gist_id = run.created_gist_id.clone().unwrap();
    assert!(run.outcome.message.contains("凭据"), "{}", run.outcome.message);
    {
        let state = server.state.lock().unwrap();
        assert!(state.public);
        assert!(state.files.contains_key(SECRETS_FILE));
        let meta: GistMeta = serde_json::from_str(state.files.get(META_FILE).unwrap()).unwrap();
        assert!(meta.has_secrets);
    }

    let data2 = root.path().join("device2");
    let home2 = root.path().join("home2");
    std::fs::create_dir_all(&data2).unwrap();
    std::fs::create_dir_all(home2.join(".ssh")).unwrap();
    std::fs::write(home2.join(".ssh/id_ed25519"), b"LOCAL-DIFFERENT").unwrap();
    let credentials2 = MemoryCredentials::default();
    let cfg2 = SyncConfig { gist_id: gist_id.clone(), ..cfg.clone() };
    let ctx2 =
        context(&server, data2.clone(), Some(home2.clone()), &credentials2, Some(SECRET_PASS));
    let pulled = pull_core(&cfg2, &ctx2).unwrap();
    assert!(pulled.outcome.message.contains("凭据"), "{}", pulled.outcome.message);
    assert!(pulled.outcome.message.contains("key_conflicts=1"), "{}", pulled.outcome.message);
    assert_eq!(credentials2.get("Pebrel/SSH/alice@example.com").unwrap(), b"ssh-pass");
    assert_eq!(credentials2.get("Pebrel/AI/preset-openai").unwrap(), b"sk-test");
    assert_eq!(credentials2.get("Pebrel/AI/preset-openai/auth").unwrap(), b"auth-doc");
    assert_eq!(credentials2.get(&key_one_pass_target).unwrap(), b"key-pass");
    assert_eq!(std::fs::read(home2.join(".ssh/id_ed25519")).unwrap(), b"LOCAL-DIFFERENT");
    assert_eq!(std::fs::read(home2.join(".ssh/id_rsa")).unwrap(), key_two);

    // Second pull is stable: no credential loss, conflict still reported.
    let again = pull_core(&cfg2, &ctx2).unwrap();
    assert!(again.outcome.message.starts_with("已是最新"), "{}", again.outcome.message);
    assert_eq!(credentials2.get("Pebrel/SSH/alice@example.com").unwrap(), b"ssh-pass");
    assert_eq!(std::fs::read(home2.join(".ssh/id_ed25519")).unwrap(), b"LOCAL-DIFFERENT");

    // Wrong secrets passphrase fails closed.
    let wrong = "B3$nH6%pW1&sC5vF0qYj";
    let bad_ctx = context(&server, data2.clone(), Some(home2.clone()), &credentials2, Some(wrong));
    let error = pull_core(&cfg2, &bad_ctx).unwrap_err();
    assert!(error.contains("解密失败"), "{error}");

    // Truncated API content fails closed instead of silently parsing partial data.
    server.configure(|state| state.truncated_log = true);
    let error = pull_core(&cfg2, &ctx2).unwrap_err();
    assert!(error.contains("截断") || error.contains("打断"), "{error}");
}

#[test]
fn gist_secrets_without_content_keeps_meta_has_secrets_false() {
    let server = MockServer::start();
    let credentials = MemoryCredentials::default();
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("device");
    create_settings(&data, "theme=dark\n");
    let cfg = SyncConfig { backend: SyncBackend::Gist, gist_secrets: true, ..Default::default() };
    let ctx = context(&server, data.clone(), None, &credentials, Some(SECRET_PASS));
    let gist_id = push_core(&cfg, &ctx).unwrap().created_gist_id.unwrap();
    {
        let state = server.state.lock().unwrap();
        assert!(!state.files.contains_key(SECRETS_FILE));
        let meta: GistMeta = serde_json::from_str(state.files.get(META_FILE).unwrap()).unwrap();
        assert!(!meta.has_secrets);
    }
    let cfg_with_id = SyncConfig { gist_id: gist_id.clone(), ..cfg.clone() };
    let log = load_local_log(&data).unwrap();
    let mut inspection = inspect_local(&data, &log).unwrap();
    inspect_remote(&cfg_with_id, &ctx, &gist_id, &log, &mut inspection).unwrap();
    assert!(inspection.in_sync, "{}", inspection.report());
    assert_eq!(inspection.local_secrets_pending, Some(false));
    assert_eq!(inspection.remote_secrets_pending, Some(false));
}

#[test]
fn push_and_pull_do_not_copy_local_keys_into_ssh_directory() {
    let server = MockServer::start();
    let root = tempfile::tempdir().unwrap();
    let data1 = root.path().join("device1");
    let home1 = root.path().join("home1");
    create_settings(&data1, "theme=dark\n");
    std::fs::create_dir_all(home1.join("keys")).unwrap();
    let key_path = home1.join("keys/id_rsa");
    let key_bytes = b"LOCAL-KEY-CONTENT";
    std::fs::write(&key_path, key_bytes).unwrap();
    let profiles = json!({
        "version": 1,
        "profiles": [{
            "destination": "alice@example.com",
            "auth": "publickey",
            "private_keys": [key_path.to_string_lossy()],
        }]
    });
    std::fs::write(data1.join("ssh_profiles.json"), profiles.to_string()).unwrap();
    let credentials1 = MemoryCredentials::default();
    let cfg = SyncConfig { backend: SyncBackend::Gist, gist_secrets: true, ..Default::default() };
    let ctx1 =
        context(&server, data1.clone(), Some(home1.clone()), &credentials1, Some(SECRET_PASS));
    let gist_id = push_core(&cfg, &ctx1).unwrap().created_gist_id.unwrap();
    assert!(home1.join("keys/id_rsa").exists());
    assert!(!home1.join(".ssh/id_rsa").exists(), "push copied a local key into ~/.ssh");
    {
        let state = server.state.lock().unwrap();
        assert!(state.files.contains_key(SECRETS_FILE));
        let meta: GistMeta = serde_json::from_str(state.files.get(META_FILE).unwrap()).unwrap();
        assert!(meta.has_secrets);
    }

    let cfg_with_id = SyncConfig { gist_id: gist_id.clone(), ..cfg.clone() };
    pull_core(&cfg_with_id, &ctx1).unwrap();
    assert!(!home1.join(".ssh/id_rsa").exists(), "pull copied a local key into ~/.ssh");

    let data2 = root.path().join("device2");
    let home2 = root.path().join("home2");
    std::fs::create_dir_all(&data2).unwrap();
    std::fs::create_dir_all(&home2).unwrap();
    let credentials2 = MemoryCredentials::default();
    let ctx2 = context(&server, data2, Some(home2.clone()), &credentials2, Some(SECRET_PASS));
    pull_core(&cfg_with_id, &ctx2).unwrap();
    assert_eq!(std::fs::read(home2.join(".ssh/id_rsa")).unwrap(), key_bytes);
}

#[test]
fn remove_remote_secrets_deletes_file_and_updates_meta() {
    let server = MockServer::start();
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("device");
    create_settings(&data, "theme=dark\n");
    let profiles = json!({
        "version": 1,
        "profiles": [{ "destination": "alice@example.com", "auth": "password" }]
    });
    std::fs::write(data.join("ssh_profiles.json"), profiles.to_string()).unwrap();
    let credentials = MemoryCredentials::default();
    credentials.insert("Pebrel/SSH/alice@example.com", b"ssh-pass");
    let cfg = SyncConfig { backend: SyncBackend::Gist, gist_secrets: true, ..Default::default() };
    let ctx = context(&server, data.clone(), None, &credentials, Some(SECRET_PASS));
    let gist_id = push_core(&cfg, &ctx).unwrap().created_gist_id.unwrap();
    let cfg_on = SyncConfig { gist_id: gist_id.clone(), ..cfg.clone() };
    let cfg_off = SyncConfig { gist_id: gist_id.clone(), gist_secrets: false, ..cfg.clone() };

    let pulled = pull_core(&cfg_off, &ctx).unwrap();
    assert!(pulled.outcome.message.contains("远端仍保留凭据文件"), "{}", pulled.outcome.message);
    let log = load_local_log(&data).unwrap();
    let mut inspection = inspect_local(&data, &log).unwrap();
    inspect_remote(&cfg_off, &ctx, &gist_id, &log, &mut inspection).unwrap();
    assert!(inspection.has_remote_secrets);

    let message = remove_remote_secrets_core(&cfg_off, &ctx).unwrap();
    assert!(message.contains("移除"), "{message}");
    {
        let state = server.state.lock().unwrap();
        assert!(!state.files.contains_key(SECRETS_FILE));
        assert!(state.files.contains_key(LOG_FILE));
        let meta: GistMeta = serde_json::from_str(state.files.get(META_FILE).unwrap()).unwrap();
        assert!(!meta.has_secrets);
        assert_eq!(meta.generation, 1);
    }
    let state = LocalState::load(&data).unwrap();
    assert!(state.secrets_base.is_none());
    assert!(state.last_secrets_digest.is_empty());
    let mut after = inspect_local(&data, &log).unwrap();
    inspect_remote(&cfg_off, &ctx, &gist_id, &log, &mut after).unwrap();
    assert!(!after.has_remote_secrets);

    let again = remove_remote_secrets_core(&cfg_off, &ctx).unwrap();
    assert!(again.contains("无需移除"), "{again}");
}

#[test]
fn inspect_reports_pending_local_and_remote_credentials() {
    let server = MockServer::start();
    let root = tempfile::tempdir().unwrap();
    let data1 = root.path().join("device1");
    create_settings(&data1, "theme=dark\n");
    let profiles = json!({
        "version": 1,
        "profiles": [{ "destination": "alice@example.com", "auth": "password" }]
    });
    std::fs::write(data1.join("ssh_profiles.json"), profiles.to_string()).unwrap();
    let credentials1 = MemoryCredentials::default();
    let target = "Pebrel/SSH/alice@example.com";
    credentials1.insert(target, b"old-pass");
    let cfg = SyncConfig { backend: SyncBackend::Gist, gist_secrets: true, ..Default::default() };
    let ctx1 = context(&server, data1.clone(), None, &credentials1, Some(SECRET_PASS));
    let gist_id = push_core(&cfg, &ctx1).unwrap().created_gist_id.unwrap();
    let cfg1 = SyncConfig { gist_id: gist_id.clone(), ..cfg.clone() };
    let log = load_local_log(&data1).unwrap();

    let mut in_sync = inspect_local(&data1, &log).unwrap();
    inspect_remote(&cfg1, &ctx1, &gist_id, &log, &mut in_sync).unwrap();
    assert!(in_sync.in_sync, "{}", in_sync.report());
    assert_eq!(in_sync.local_secrets_pending, Some(false));
    assert_eq!(in_sync.remote_secrets_pending, Some(false));

    credentials1.insert(target, b"new-local-pass");
    let mut local_pending = inspect_local(&data1, &log).unwrap();
    inspect_remote(&cfg1, &ctx1, &gist_id, &log, &mut local_pending).unwrap();
    assert_eq!(local_pending.local_secrets_pending, Some(true));
    assert!(!local_pending.in_sync);

    push_core(&cfg1, &ctx1).unwrap();
    let mut synced = inspect_local(&data1, &log).unwrap();
    inspect_remote(&cfg1, &ctx1, &gist_id, &log, &mut synced).unwrap();
    assert!(synced.in_sync, "{}", synced.report());
    assert_eq!(synced.local_secrets_pending, Some(false));
    assert_eq!(synced.remote_secrets_pending, Some(false));

    // Device 2 pulls and changes the password, then pushes it.
    let data2 = root.path().join("device2");
    std::fs::create_dir_all(&data2).unwrap();
    let credentials2 = MemoryCredentials::default();
    let ctx2 = context(&server, data2, None, &credentials2, Some(SECRET_PASS));
    let cfg2 = SyncConfig { gist_id: gist_id.clone(), ..cfg.clone() };
    pull_core(&cfg2, &ctx2).unwrap();
    assert_eq!(credentials2.get(target).unwrap(), b"new-local-pass");
    credentials2.insert(target, b"remote-newer-pass");
    push_core(&cfg2, &ctx2).unwrap();

    let mut remote_pending = inspect_local(&data1, &log).unwrap();
    inspect_remote(&cfg1, &ctx1, &gist_id, &log, &mut remote_pending).unwrap();
    assert_eq!(remote_pending.local_secrets_pending, Some(false));
    assert_eq!(remote_pending.remote_secrets_pending, Some(true));
    assert!(!remote_pending.in_sync);
}

#[test]
fn rate_limit_403_is_retried_without_failing_sync() {
    let server = MockServer::start();
    server.configure(|state| state.rate_limit_once = true);
    let credentials = MemoryCredentials::default();
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("device");
    create_settings(&data, "theme=dark\n");
    let cfg = SyncConfig { backend: SyncBackend::Gist, ..Default::default() };
    let ctx = context(&server, data.clone(), None, &credentials, None);
    let run = push_core(&cfg, &ctx).unwrap();
    assert!(run.created_gist_id.is_some());
    let state = server.state.lock().unwrap();
    assert!(state.requests.len() >= 4, "requests: {}", state.requests.len());
    assert!(state.requests.iter().filter(|req| req.method == "POST").count() >= 2);
}

#[test]
fn oversized_gist_files_are_rejected_before_upload() {
    assert!(check_file_size(LOG_FILE, MAX_FILE_CHARS).is_ok());
    let error = check_file_size(LOG_FILE, MAX_FILE_CHARS + 1).unwrap_err();
    assert!(error.contains("过大"), "{error}");
    assert!(error.contains("尚未支持自动压缩"), "{error}");
}

#[test]
fn inspect_reports_in_sync_and_pending_local_changes() {
    let server = MockServer::start();
    let credentials = MemoryCredentials::default();
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("device");
    create_settings(&data, "theme=dark\n");
    let cfg = SyncConfig { backend: SyncBackend::Gist, ..Default::default() };
    let ctx = context(&server, data.clone(), None, &credentials, None);
    let run = push_core(&cfg, &ctx).unwrap();
    let gist_id = run.created_gist_id.clone().unwrap();
    let cfg = SyncConfig { gist_id: gist_id.clone(), ..cfg };
    let log = load_local_log(&data).unwrap();

    let mut inspection = inspect_local(&data, &log).unwrap();
    inspect_remote(&cfg, &ctx, &gist_id, &log, &mut inspection).unwrap();
    assert!(inspection.in_sync, "{}", inspection.report());
    assert!(!inspection.local_pending);
    assert_eq!(inspection.remote_entries, Some(log.entries.len()));
    assert!(inspection.report().contains("in_sync=true"));

    std::fs::write(data.join("pebrel_settings.txt"), "theme=light\n").unwrap();
    let mut pending = inspect_local(&data, &log).unwrap();
    inspect_remote(&cfg, &ctx, &gist_id, &log, &mut pending).unwrap();
    assert!(pending.local_pending, "{}", pending.report());
    assert!(!pending.in_sync);
    assert!(pending.report().contains("local_pending=true"));
}
