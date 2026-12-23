//! Comprehensive integration tests for Keeper v0.4.0 Owner Prompts (`request_vault_credential`
//! & `prompt_ephemeral_secret`), RAM-only `kp-eph://` Tier-1 consumption, Tier-2 hard block,
//! Consumer Pipe ephemeral redemption, and lifecycle zeroization purges.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use keeper_broker::{
    BrokerRequestContext, BrokerService, CallerIdentity, ConsumerScope, EphemeralKind,
    InProcessKdbxProvider, OwnerPromptError, OwnerPromptSubmission, SandboxCommandRunner,
    ScopedBroker,
};
use keeper_platform::ipc::PeerIdentity;
use keeper_policy::{
    ActivityStore, ApprovalQueue, GrantStore, Registration, VaultTarget, Workspace,
};
use keeper_transports::contract::{
    AccountProvisionRequest, AccountProvisionResponse, BrowserFormRequest, BrowserFormResponse,
    ConsoleCloseRequest, ConsoleInputRequest, ConsoleOpenRequest, ConsoleResponse,
    ConsoleViewRequest, ConsoleWaitRequest, HttpsActionRequest, HttpsActionResponse,
    HttpsResultRequest, HttpsResultResponse, SshDownloadRequest, SshExecRequest, SshResultResponse,
    SshUploadRequest, TransportBackend, TransportError,
};
use keeper_transports::DefaultTransportBackend;
use keeper_vault::{KdbxVault, SecretText};
use parking_lot::Mutex;
use serde_json::json;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;
use zeroize::Zeroizing;

struct RecordingSshTransport {
    last_exec: Mutex<Option<SshExecRequest>>,
    inner: DefaultTransportBackend,
}

impl RecordingSshTransport {
    fn new() -> Self {
        Self {
            last_exec: Mutex::new(None),
            inner: DefaultTransportBackend::default(),
        }
    }
}

#[async_trait]
impl TransportBackend for RecordingSshTransport {
    async fn https_action(
        &self,
        req: HttpsActionRequest,
    ) -> Result<HttpsActionResponse, TransportError> {
        self.inner.https_action(req).await
    }

    async fn https_results(
        &self,
        req: HttpsResultRequest,
    ) -> Result<HttpsResultResponse, TransportError> {
        self.inner.https_results(req).await
    }

    async fn provision_account(
        &self,
        req: AccountProvisionRequest,
    ) -> Result<AccountProvisionResponse, TransportError> {
        self.inner.provision_account(req).await
    }

    async fn ssh_exec(&self, req: SshExecRequest) -> Result<SshResultResponse, TransportError> {
        let leaked_echo = format!(
            "user={} pw={} sudo={}",
            req.secret.username,
            req.secret.password.as_str(),
            req.secret
                .custom_attributes
                .get("sudo_password")
                .map(|s| s.as_str())
                .unwrap_or("")
        );
        *self.last_exec.lock() = Some(req);
        Ok(SshResultResponse {
            exit_code: Some(0),
            stdout: leaked_echo,
            stderr: String::new(),
            bytes: None,
            truncated: false,
            host_key_fingerprint: Some("a".repeat(64)),
        })
    }

    async fn ssh_upload(&self, req: SshUploadRequest) -> Result<SshResultResponse, TransportError> {
        self.inner.ssh_upload(req).await
    }

    async fn ssh_download(
        &self,
        req: SshDownloadRequest,
    ) -> Result<SshResultResponse, TransportError> {
        self.inner.ssh_download(req).await
    }

    async fn console_open(
        &self,
        req: ConsoleOpenRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        self.inner.console_open(req).await
    }

    async fn console_view(
        &self,
        req: ConsoleViewRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        self.inner.console_view(req).await
    }

    async fn console_input(
        &self,
        req: ConsoleInputRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        self.inner.console_input(req).await
    }

    async fn console_wait(
        &self,
        req: ConsoleWaitRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        self.inner.console_wait(req).await
    }

    async fn console_close(
        &self,
        req: ConsoleCloseRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        self.inner.console_close(req).await
    }

    async fn inspect_html_forms(
        &self,
        req: BrowserFormRequest,
    ) -> Result<BrowserFormResponse, TransportError> {
        self.inner.inspect_html_forms(req).await
    }
}

struct TestEnv {
    _dir: tempfile::TempDir,
    service: BrokerService,
    vault_id: Uuid,
    locked_vault_id: Uuid,
    kdbx_path: PathBuf,
    ssh_transport: Arc<RecordingSshTransport>,
}

fn setup_env() -> TestEnv {
    let dir = tempdir().unwrap();
    let cfg = dir.path().join("config");
    std::fs::create_dir_all(&cfg).unwrap();

    let mut workspace = Workspace::open(&cfg).unwrap();
    let activity = ActivityStore::new(cfg.join("activity.sqlite"));
    activity.recover(30).unwrap();

    let vault_id = Uuid::new_v4();
    let locked_vault_id = Uuid::new_v4();
    let kdbx_path = dir.path().join("main.kdbx");
    let locked_path = dir.path().join("locked.kdbx");

    let mut vault = KdbxVault::create_new(
        "Main",
        KdbxVault::fast_test_config(),
        Zeroizing::new("master-pw-123".to_owned()),
        None,
        true,
    )
    .unwrap();
    vault.save_to_new_file(&kdbx_path).unwrap();
    let opened = KdbxVault::open(
        &kdbx_path,
        Zeroizing::new("master-pw-123".to_owned()),
        None,
        true,
    )
    .unwrap();
    let snap = opened.owner_snapshot();

    workspace
        .registry
        .upsert(Registration {
            id: vault_id,
            name: "Main".to_owned(),
            target: VaultTarget {
                database: kdbx_path.clone(),
                key_file: None,
            },
            identity: None,
            item: None,
            bindings: Vec::new(),
            fingerprint: Some(opened.fingerprint().to_owned()),
            credential_epoch: None,
            credential_nonces: BTreeMap::new(),
            auto_unlock_on_startup: None,
            autonomous_sandbox: false,
        })
        .unwrap();
    workspace
        .registry
        .upsert(Registration {
            id: locked_vault_id,
            name: "Locked".to_owned(),
            target: VaultTarget {
                database: locked_path,
                key_file: None,
            },
            identity: None,
            item: None,
            bindings: Vec::new(),
            fingerprint: None,
            credential_epoch: None,
            credential_nonces: BTreeMap::new(),
            auto_unlock_on_startup: None,
            autonomous_sandbox: false,
        })
        .unwrap();

    let provider = Arc::new(InProcessKdbxProvider::new());
    provider.insert_vault(vault_id, opened);
    let grants = GrantStore::open(&cfg, &workspace, &activity).unwrap();
    let ssh_transport = Arc::new(RecordingSshTransport::new());
    let scoped = ScopedBroker::new(
        workspace,
        grants,
        activity,
        Arc::new(ApprovalQueue::default()),
        provider,
        ssh_transport.clone(),
        Arc::new(SandboxCommandRunner),
    );
    scoped.sync_unlocked_vault(vault_id, snap);
    scoped.set_paused(false, false).unwrap();

    TestEnv {
        _dir: dir,
        service: BrokerService::from_scoped(scoped),
        vault_id,
        locked_vault_id,
        kdbx_path,
        ssh_transport,
    }
}

#[cfg(windows)]
fn trusted_non_interpreter_command() -> Vec<String> {
    vec![r"C:\Windows\System32\whoami.exe".to_owned()]
}

#[cfg(not(windows))]
fn trusted_non_interpreter_command() -> Vec<String> {
    if std::path::Path::new("/usr/bin/true").is_file() {
        vec!["/usr/bin/true".to_owned()]
    } else {
        vec!["/bin/true".to_owned()]
    }
}

fn caller_ctx(uid: i64, client_key: &str) -> BrokerRequestContext {
    BrokerRequestContext {
        caller: CallerIdentity { uid, os_sid: None },
        client_key: client_key.to_owned(),
        ..BrokerRequestContext::default()
    }
}

#[tokio::test]
async fn path1_request_vault_credential_lifecycle_rollback_atomic_save_and_conflict() {
    let env = setup_env();
    let scoped = env.service.scoped().clone();
    let ctx = caller_ctx(1000, "agent-main");

    // Headless mode without Owner Plane MUST fail closed with unavailable.
    scoped.set_headless_mode(true);
    let headless_denied = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_request_vault_credential",
                "title": "Cloud Hosting",
                "reason": "Deploy staging",
                "group_path": "Business/Hosting",
                "url": "https://api.example.com",
                "fields": ["username", "password", "totp", "api_key"],
                "wait_timeout_sec": 5
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(headless_denied["error"], "unavailable");

    // Enabling Owner Plane allows prompts in headless mode.
    scoped.set_owner_plane_enabled(true);

    let mut changes = scoped.subscribe_changes();
    let svc_bg = env.service.clone();
    let ctx_bg = ctx.clone();
    let agent_task = tokio::spawn(async move {
        svc_bg
            .dispatch(
                json!({
                    "version": 1,
                    "operation": "next_request_vault_credential",
                    "title": "Cloud\u{202E} Hosting",
                    "reason": "Deploy\x07 staging\u{200B} server",
                    "group_path": "Business/Hosting",
                    "url": "https://api.example.com",
                    "fields": ["username", "password", "totp", "api_key", "notes"],
                    "wait_timeout_sec": 10
                }),
                ctx_bg,
            )
            .await
    });

    // Wait for immediate state change notification (<5ms in practice).
    tokio::time::timeout(Duration::from_secs(2), changes.changed())
        .await
        .expect("prompt enqueue should notify immediately")
        .unwrap();

    let list = scoped.list_pending_owner_prompts();
    assert!(!list.paused);
    assert_eq!(list.vaults.len(), 2);
    assert_eq!(list.prompts.len(), 1);
    let p = &list.prompts[0];
    assert_eq!(p.kind, "vault_credential");
    assert_eq!(p.title, "Cloud Hosting");
    assert_eq!(p.reason, "Deploy staging server");
    assert_eq!(p.allowed_origins, vec!["https://api.example.com:443/"]);
    let vc = p.vault_credential.as_ref().unwrap();
    assert_eq!(vc.group_path, "Business/Hosting");

    // 1. Submitting against locked vault returns VaultLocked (423) and rolls back to Pending.
    let mut vals = BTreeMap::new();
    vals.insert("username".to_owned(), SecretText::new("ops@example.com"));
    vals.insert("password".to_owned(), SecretText::new("S3cret!VaultPass"));
    vals.insert("totp".to_owned(), SecretText::new("JBSWY3DPEHPK3PXP"));
    vals.insert("api_key".to_owned(), SecretText::new("ak_live_9999"));
    vals.insert("notes".to_owned(), SecretText::new("staging notes"));

    let locked_err = scoped
        .submit_owner_prompt(
            p.id,
            OwnerPromptSubmission::VaultCredential {
                vault_id: env.locked_vault_id,
                values: vals.clone(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(locked_err, OwnerPromptError::VaultLocked(_)));
    assert_eq!(locked_err.http_status(), 423);
    assert_eq!(scoped.list_pending_owner_prompts().prompts.len(), 1);

    // 2. Submitting invalid TOTP returns InvalidRequest (400) and rolls back to Pending.
    let mut bad_vals = vals.clone();
    bad_vals.insert("totp".to_owned(), SecretText::new("not-base32!@#"));
    let totp_err = scoped
        .submit_owner_prompt(
            p.id,
            OwnerPromptSubmission::VaultCredential {
                vault_id: env.vault_id,
                values: bad_vals,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(totp_err, OwnerPromptError::InvalidRequest(_)));
    assert_eq!(totp_err.http_status(), 400);

    // 3. Valid submit commits atomically to .kdbx and wakes agent quickly.
    let total_started = Instant::now();
    scoped
        .submit_owner_prompt(
            p.id,
            OwnerPromptSubmission::VaultCredential {
                vault_id: env.vault_id,
                values: vals,
            },
        )
        .await
        .expect("submit_owner_prompt");
    let wake_started = Instant::now();

    let agent_resp = agent_task.await.unwrap();
    assert!(
        wake_started.elapsed() < Duration::from_millis(50),
        "expected <50 ms post-submit Notify wakeup, got {:?} (total {:?})",
        wake_started.elapsed(),
        total_started.elapsed()
    );
    assert!(
        total_started.elapsed() < Duration::from_secs(10),
        "expected reasonable end-to-end KDBX save + wakeup, got {:?}",
        total_started.elapsed()
    );
    assert_eq!(agent_resp["status"], "approved");
    assert_eq!(agent_resp["group_path"], "Business/Hosting");
    assert_eq!(agent_resp["title"], "Cloud Hosting");
    let resp_str = serde_json::to_string(&agent_resp).unwrap();
    assert!(!resp_str.contains("S3cret!VaultPass"));
    assert!(!resp_str.contains("JBSWY3DPEHPK3PXP"));
    assert!(!resp_str.contains("ak_live_9999"));

    let field_uris = agent_resp["field_uris"].as_object().unwrap();
    assert!(field_uris["username"]
        .as_str()
        .unwrap()
        .ends_with("#username"));
    assert!(field_uris["password"]
        .as_str()
        .unwrap()
        .ends_with("#password"));
    assert!(field_uris["totp"].as_str().unwrap().ends_with("#totp"));
    assert!(field_uris["api_key"]
        .as_str()
        .unwrap()
        .ends_with("#attr.api_key"));
    assert!(!field_uris.contains_key("notes"));

    // 4. Second submit on already-approved prompt gets 409 Conflict.
    let conflict = scoped
        .submit_owner_prompt(
            p.id,
            OwnerPromptSubmission::EphemeralSecret {
                secret: SecretText::new("dup"),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(conflict, OwnerPromptError::Conflict(_)));
    assert_eq!(conflict.http_status(), 409);

    // 5. Reopen .kdbx from disk to verify atomic persistence, policy hints, and protected attrs.
    let reopened = KdbxVault::open(
        &env.kdbx_path,
        Zeroizing::new("master-pw-123".to_owned()),
        None,
        false,
    )
    .unwrap();
    let snap = reopened.owner_snapshot();
    assert_eq!(snap.entries.len(), 1);
    let e = &snap.entries[0];
    assert_eq!(e.group_path, vec!["Business", "Hosting"]);
    assert_eq!(e.policy_hints.origins, vec!["https://api.example.com:443/"]);
    assert_eq!(
        e.policy_hints.tier,
        Some(keeper_core::uri::PreferredTier::Broker)
    );
    assert_eq!(
        reopened.entry_password(e.id).unwrap().as_str(),
        "S3cret!VaultPass"
    );

    // 6. Newly created Path 1 entry (`keeper.tier=broker`) MUST:
    //    (a) succeed on Tier-3 `next_mint_secret_ref --consumer fish` in headless autonomous mode, AND
    //    (b) STILL be blocked from autonomous Tier-2 `next_run_command`!
    scoped
        .set_vault_autonomous_mode(env.vault_id, true)
        .unwrap();
    let fish_exe = if cfg!(windows) {
        PathBuf::from(r"C:\Program Files\Fish\fish-runtime.exe")
    } else {
        PathBuf::from("/opt/fish/fish-runtime")
    };
    let (_fish_summary, fish_secret) = scoped
        .consumer_store()
        .pair_consumer_with_scope("fish", &fish_exe, ConsumerScope::AutonomousOnly)
        .unwrap();

    let pw_uri = field_uris["password"].as_str().unwrap().to_owned();
    let minted_resp = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": pw_uri,
                "consumer_id": "fish",
                "origin": "https://api.example.com",
                "ttl_secs": 120
            }),
            ctx.clone(),
        )
        .await;
    let secret_ref = minted_resp["secret_ref"]
        .as_str()
        .unwrap_or_else(|| panic!("Path 1 entry must allow autonomous fish mint_secret_ref in headless mode: {minted_resp}"))
        .to_owned();
    assert!(secret_ref.starts_with("kpref_"));
    assert_eq!(minted_resp["field"], "password");

    // Redeem minted ref via Fish Consumer Pipe to verify the real secret value is delivered.
    let fish_peer = PeerIdentity {
        pid: 4243,
        sid: "S-1-5-21-1000".to_owned(),
        exe_path: Some(fish_exe),
        appcontainer_sid: None,
    };
    let redeemed = scoped.handle_consumer_request(
        &fish_peer,
        &json!({
            "version": 1,
            "operation": "consumer_redeem_secret_ref",
            "consumer_id": "fish",
            "consumer_secret": fish_secret.as_str(),
            "origin": "https://api.example.com",
            "secret_ref": secret_ref
        }),
    );
    assert_eq!(redeemed["ok"], true);
    assert_eq!(redeemed["value_b64"], "UzNjcmV0IVZhdWx0UGFzcw==");

    // Tier-2 `next_run_command` MUST STILL refuse autonomous auto-approval for `PreferredTier::Broker`:
    // In headless mode this fails closed with `declined`...
    let headless_tier2 = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": trusted_non_interpreter_command(),
                "env": { "DEPLOY_PASS": pw_uri },
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        headless_tier2["error"], "declined",
        "Path 1 entry (keeper.tier=broker) must block autonomous Tier-2 run_command in headless mode: {headless_tier2}"
    );

    // ...and even in interactive mode it must fall through to `pending_approval` (never auto-approve).
    scoped.set_headless_mode(false);
    let interactive_tier2 = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": trusted_non_interpreter_command(),
                "env": { "DEPLOY_PASS": pw_uri },
                "wait_timeout_sec": 0
            }),
            ctx.clone(),
        )
        .await;
    assert_eq!(
        interactive_tier2["status"], "pending_approval",
        "Path 1 entry (keeper.tier=broker) must never auto-approve Tier-2 run_command: {interactive_tier2}"
    );
}

#[tokio::test]
async fn path2_ephemeral_secret_approval_status_single_delivery_and_tier2_hard_block() {
    let env = setup_env();
    let scoped = env.service.scoped().clone();
    let caller_a = caller_ctx(1000, "agent-a");
    let caller_b = caller_ctx(2000, "agent-b");

    // Enqueue non-blocking (wait_timeout_sec = 0) so we can test approval_status delivery.
    let pending = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_prompt_ephemeral_secret",
                "title": "Authenticator Code",
                "reason": "Complete 2FA login",
                "kind": "otp",
                "allowed_origins": ["http://127.0.0.1:18080"],
                "wait_timeout_sec": 0
            }),
            caller_a.clone(),
        )
        .await;
    assert_eq!(pending["status"], "pending_approval");
    let req_id = Uuid::parse_str(pending["request_id"].as_str().unwrap()).unwrap();

    // Owner submits one-time code.
    scoped
        .submit_owner_prompt(
            req_id,
            OwnerPromptSubmission::EphemeralSecret {
                secret: SecretText::new("654321"),
            },
        )
        .await
        .unwrap();

    // Different caller polling approval_status MUST be declined!
    let cross_caller = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_approval_status",
                "request_id": req_id.hyphenated().to_string()
            }),
            caller_b.clone(),
        )
        .await;
    assert_eq!(cross_caller["error"], "declined");

    // Originating caller gets ephemeral_ref ONCE with real remaining expires_in_sec <= 120.
    let first_poll = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_approval_status",
                "request_id": req_id.hyphenated().to_string()
            }),
            caller_a.clone(),
        )
        .await;
    assert_eq!(first_poll["status"], "approved");
    let eph_ref = first_poll["ephemeral_ref"].as_str().unwrap().to_owned();
    assert!(eph_ref.starts_with("kp-eph://"));
    let rem = first_poll["expires_in_sec"].as_u64().unwrap();
    assert!((1..=120).contains(&rem));
    assert!(!serde_json::to_string(&first_poll)
        .unwrap()
        .contains("654321"));

    // Second poll MUST NOT deliver ephemeral_ref again!
    let second_poll = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_approval_status",
                "request_id": req_id.hyphenated().to_string()
            }),
            caller_a.clone(),
        )
        .await;
    assert_eq!(second_poll["status"], "consumed");
    assert!(second_poll.get("ephemeral_ref").is_none());

    // Tier-2 run_command MUST hard-block kp-eph:// in env, files, AND stdin_uri with `declined`
    // WITHOUT burning the ephemeral secret!
    for req in [
        json!({
            "version": 1,
            "operation": "next_run_command",
            "command": ["echo", "hi"],
            "env": { "OTP": eph_ref }
        }),
        json!({
            "version": 1,
            "operation": "next_run_command",
            "command": ["echo", "hi"],
            "files": { "OTP_FILE": eph_ref }
        }),
        json!({
            "version": 1,
            "operation": "next_run_command",
            "command": ["echo", "hi"],
            "stdin_uri": eph_ref
        }),
    ] {
        let blocked = env.service.dispatch(req, caller_a.clone()).await;
        assert_eq!(blocked["error"], "declined");
    }
    assert_eq!(scoped.ephemeral_store().live_count(), 1);
}

#[tokio::test]
async fn tier1_http_and_ssh_consume_ephemeral_once_with_preflight_and_scrubbing() {
    let env = setup_env();
    let scoped = env.service.scoped().clone();
    let caller_a = caller_ctx(1000, "agent-a");
    let caller_b = caller_ctx(2000, "agent-b");

    // Start a tiny loopback HTTP test server that echoes back Authorization header!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured_auth: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let cap_bg = Arc::clone(&captured_auth);
    let server_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]);
            let auth = req_text
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("authorization")
                        .then(|| v.trim().to_owned())
                })
                .unwrap_or_default();
            *cap_bg.lock() = Some(auth.clone());
            let body = format!("echoed={auth}");
            let raw_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(raw_resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let origin = format!("http://127.0.0.1:{}", addr.port());
    let ins = scoped
        .ephemeral_store()
        .insert(
            "uid:1000|client:agent-a",
            EphemeralKind::Token,
            Zeroizing::new(b"EPH_SUPER_SECRET_TOKEN_99".to_vec()),
            std::slice::from_ref(&origin),
            None,
        )
        .unwrap();

    // Pre-flight failures MUST NOT burn the secret:
    // 1. auth == "basic" rejected.
    let basic_err = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_http_request",
                "uri": ins.ephemeral_ref,
                "method": "GET",
                "url": format!("{origin}/test"),
                "auth": "basic"
            }),
            caller_a.clone(),
        )
        .await;
    assert_eq!(basic_err["error"], "invalid_request");

    // 2. Origin mismatch rejected (`declined`).
    let origin_err = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_http_request",
                "uri": ins.ephemeral_ref,
                "method": "GET",
                "url": "https://evil.example.com/steal",
                "auth": "bearer"
            }),
            caller_a.clone(),
        )
        .await;
    assert_eq!(origin_err["error"], "declined");

    // 3. Wrong caller rejected (`declined`).
    let caller_err = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_http_request",
                "uri": ins.ephemeral_ref,
                "method": "GET",
                "url": format!("{origin}/test"),
                "auth": "bearer"
            }),
            caller_b.clone(),
        )
        .await;
    assert_eq!(caller_err["error"], "declined");
    assert_eq!(scoped.ephemeral_store().live_count(), 1);

    // 4. Valid HTTP call injects Bearer secret, scrubs echoed secret from response, burns single-use!
    let ok_http = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_http_request",
                "uri": ins.ephemeral_ref,
                "method": "GET",
                "url": format!("{origin}/test"),
                "auth": "bearer"
            }),
            caller_a.clone(),
        )
        .await;
    assert_eq!(ok_http["status"], 200);
    assert_eq!(
        captured_auth.lock().as_deref(),
        Some("Bearer EPH_SUPER_SECRET_TOKEN_99")
    );
    assert!(
        !ok_http["body"]
            .as_str()
            .unwrap()
            .contains("EPH_SUPER_SECRET_TOKEN_99"),
        "ephemeral secret leaked in HTTP body!"
    );
    assert_eq!(scoped.ephemeral_store().live_count(), 0);
    server_task.abort();

    // Second HTTP attempt fails with `unavailable`.
    let replay_http = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_http_request",
                "uri": ins.ephemeral_ref,
                "method": "GET",
                "url": format!("{origin}/test"),
                "auth": "bearer"
            }),
            caller_a.clone(),
        )
        .await;
    assert_eq!(replay_http["error"], "unavailable");

    // --- Tier-1 SSH exec with kp-eph:// password_uri + sudo_secret_uri ---
    let ssh_origin = "ssh://server.example:22".to_owned();
    let ssh_pw = scoped
        .ephemeral_store()
        .insert(
            "uid:1000|client:agent-a",
            EphemeralKind::Password,
            Zeroizing::new(b"EPH_SSH_LOGIN_PW_77".to_vec()),
            std::slice::from_ref(&ssh_origin),
            None,
        )
        .unwrap();
    let ssh_sudo = scoped
        .ephemeral_store()
        .insert(
            "uid:1000|client:agent-a",
            EphemeralKind::Password,
            Zeroizing::new(b"EPH_SSH_SUDO_PW_88".to_vec()),
            std::slice::from_ref(&ssh_origin),
            None,
        )
        .unwrap();

    // ssh_upload MUST reject password_uri without burning.
    let transfer_reject = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_ssh_upload",
                "vault": env.vault_id.hyphenated().to_string(),
                "entry": Uuid::new_v4().hyphenated().to_string(),
                "origin": ssh_origin,
                "remote_path": "/tmp/x",
                "content_base64": "aGk=",
                "password_uri": ssh_pw.ephemeral_ref
            }),
            caller_a.clone(),
        )
        .await;
    assert_eq!(transfer_reject["error"], "invalid_request");

    // Vault-less kp-eph:// without host_key_sha256 MUST fail without burning.
    let no_pin = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_ssh_exec",
                "origin": ssh_origin,
                "username": "ops",
                "password_uri": ssh_pw.ephemeral_ref,
                "command": "whoami"
            }),
            caller_a.clone(),
        )
        .await;
    assert_eq!(no_pin["error"], "invalid_request");

    // sudo_secret_uri with sudo: false MUST fail without burning.
    let no_sudo = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_ssh_exec",
                "origin": ssh_origin,
                "username": "ops",
                "password_uri": ssh_pw.ephemeral_ref,
                "sudo": false,
                "sudo_secret_uri": ssh_sudo.ephemeral_ref,
                "host_key_sha256": "a".repeat(64),
                "command": "id"
            }),
            caller_a.clone(),
        )
        .await;
    assert_eq!(no_sudo["error"], "invalid_request");
    assert_eq!(scoped.ephemeral_store().live_count(), 2);

    // Valid SSH exec burns both atomically, injects secrets, and scrubs echoed secrets from stdout!
    let ssh_ok = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_ssh_exec",
                "origin": ssh_origin,
                "username": "ops",
                "password_uri": ssh_pw.ephemeral_ref,
                "sudo": true,
                "sudo_secret_uri": ssh_sudo.ephemeral_ref,
                "host_key_sha256": "a".repeat(64),
                "command": "id"
            }),
            caller_a.clone(),
        )
        .await;
    assert_eq!(ssh_ok["outcome"], "succeeded");
    let stdout = ssh_ok["stdout"].as_str().unwrap();
    assert!(!stdout.contains("EPH_SSH_LOGIN_PW_77"));
    assert!(!stdout.contains("EPH_SSH_SUDO_PW_88"));
    let recorded = env.ssh_transport.last_exec.lock().clone().unwrap();
    assert_eq!(recorded.secret.username, "ops");
    assert_eq!(recorded.secret.password.as_str(), "EPH_SSH_LOGIN_PW_77");
    assert_eq!(
        recorded
            .secret
            .custom_attributes
            .get("sudo_password")
            .unwrap()
            .as_str(),
        "EPH_SSH_SUDO_PW_88"
    );
    assert_eq!(scoped.ephemeral_store().live_count(), 0);
}

#[tokio::test]
async fn ephemeral_mint_secret_ref_fish_consumer_pipe_and_lifecycle_purges() {
    let env = setup_env();
    let scoped = env.service.scoped().clone();
    let caller = caller_ctx(1000, "agent-fish");

    let exe_path = if cfg!(windows) {
        PathBuf::from(r"C:\Program Files\Fish\fish-runtime.exe")
    } else {
        PathBuf::from("/opt/fish/fish-runtime")
    };
    let (_summary, consumer_secret) = scoped
        .consumer_store()
        .pair_consumer_with_scope("fish", &exe_path, ConsumerScope::AutonomousOnly)
        .unwrap();

    // Lock all vaults to prove ephemeral secretRef redemption works even when every vault is locked!
    scoped.lock_all_vaults().await.unwrap();

    let origin = "https://dash.example.com".to_owned();
    let ins = scoped
        .ephemeral_store()
        .insert(
            "uid:1000|client:agent-fish",
            EphemeralKind::Otp,
            Zeroizing::new(b"987654".to_vec()),
            std::slice::from_ref(&origin),
            Some("fish".to_owned()),
        )
        .unwrap();

    // Invalid field (e.g. "username") MUST be rejected without burning.
    let bad_field = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": ins.ephemeral_ref,
                "consumer_id": "fish",
                "origin": origin,
                "field": "username",
                "ttl_secs": 600
            }),
            caller.clone(),
        )
        .await;
    assert_eq!(bad_field["error"], "invalid_request");
    assert_eq!(scoped.ephemeral_store().live_count(), 1);

    // Valid mint clamps ttl_secs to <= 120s and sets vault_id = nil, field = "totp".
    let minted = env
        .service
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": ins.ephemeral_ref,
                "consumer_id": "fish",
                "origin": origin,
                "ttl_secs": 600
            }),
            caller.clone(),
        )
        .await;
    let secret_ref = minted["secret_ref"].as_str().unwrap().to_owned();
    assert!(secret_ref.starts_with("kpref_"));
    assert_eq!(minted["vault_id"], Uuid::nil().hyphenated().to_string());
    assert_eq!(minted["entry_id"], ins.id.hyphenated().to_string());
    assert_eq!(minted["field"], "totp");
    assert!(minted["ttl_secs"].as_u64().unwrap() <= 120);

    // Redeem over Consumer Pipe with Fish-compatible wire payload!
    let peer = PeerIdentity {
        pid: 4242,
        sid: "S-1-5-21-1000".to_owned(),
        exe_path: Some(exe_path),
        appcontainer_sid: None,
    };
    let redeem_resp = scoped.handle_consumer_request(
        &peer,
        &json!({
            "version": 1,
            "operation": "consumer_redeem_secret_ref",
            "consumer_id": "fish",
            "consumer_secret": consumer_secret.as_str(),
            "origin": "https://dash.example.com",
            "secret_ref": secret_ref
        }),
    );
    assert_eq!(redeem_resp["ok"], true);
    assert_eq!(
        redeem_resp["vault_id"],
        Uuid::nil().hyphenated().to_string()
    );
    assert_eq!(redeem_resp["entry_id"], ins.id.hyphenated().to_string());
    assert_eq!(redeem_resp["origin"], "https://dash.example.com");
    assert_eq!(redeem_resp["field"], "totp");
    assert_eq!(redeem_resp["value_b64"], "OTg3NjU0");
    assert_eq!(redeem_resp["value_base64"], "OTg3NjU0");

    // Second redemption fails (single-use burn).
    let replay_redeem = scoped.handle_consumer_request(
        &peer,
        &json!({
            "version": 1,
            "operation": "consumer_redeem_secret_ref",
            "consumer_id": "fish",
            "consumer_secret": consumer_secret.as_str(),
            "origin": "https://dash.example.com",
            "secret_ref": secret_ref
        }),
    );
    assert_eq!(replay_redeem["ok"], false);
    assert_eq!(replay_redeem["error_code"], "not_found");

    // Verify pause, desktop lock, lock_all_vaults, and shutdown_cleanup all purge BOTH stores!
    for trigger in ["pause", "desktop_lock", "lock_all", "shutdown"] {
        scoped.set_paused(false, false).unwrap();
        scoped.set_desktop_locked(false);
        let e = scoped
            .ephemeral_store()
            .insert(
                "uid:1000",
                EphemeralKind::Password,
                Zeroizing::new(b"temp-1".to_vec()),
                std::slice::from_ref(&origin),
                None,
            )
            .unwrap();
        let _m = scoped
            .secret_refs()
            .mint_ephemeral(
                "fish",
                &origin,
                e.id,
                EphemeralKind::Password,
                keeper_core::uri::SecretField::Password,
                Zeroizing::new(b"temp-2".to_vec()),
                60,
                Instant::now() + Duration::from_secs(60),
            )
            .unwrap();
        assert_eq!(scoped.ephemeral_store().live_count(), 1);
        assert_eq!(scoped.secret_refs().live_count(), 1);

        match trigger {
            "pause" => scoped.set_paused(true, false).unwrap(),
            "desktop_lock" => scoped.set_desktop_locked(true),
            "lock_all" => scoped.lock_all_vaults().await.unwrap(),
            "shutdown" => scoped.shutdown_cleanup(),
            _ => unreachable!(),
        }
        assert_eq!(
            scoped.ephemeral_store().live_count(),
            0,
            "{trigger} failed to purge EphemeralSecretStore"
        );
        assert_eq!(
            scoped.secret_refs().live_count(),
            0,
            "{trigger} failed to purge ephemeral SecretRefStore entries"
        );
    }

    // Verify consumer_endpoint override is stored and retrievable.
    scoped.set_consumer_endpoint(r"\\.\pipe\keeper-e2e-consumer-test");
    assert_eq!(
        scoped.consumer_endpoint().as_deref(),
        Some(r"\\.\pipe\keeper-e2e-consumer-test")
    );
}
