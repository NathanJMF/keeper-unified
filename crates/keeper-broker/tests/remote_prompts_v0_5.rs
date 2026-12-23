//! Comprehensive integration tests for Keeper v0.5.0 Remote User Prompts in `keeper-broker`:
//! - End-to-end TLS 1.3 pinned Sender -> Receiver routing for Path 1 (`vault_credential`),
//!   Path 2 (`ephemeral_secret`), and Remote JIT Approval (`jit_approval`).
//! - Backend submit separation (`submit_owner_prompt` vs `submit_remote_owner_prompt`), rollback &
//!   retry on invalid TOTP, extra-field drop + hard-coded `keeper.tier = "broker"` on Agent VM.
//! - Headless Agent VM bypass ordering, `wait_timeout_sec: 0` + `approval_status` single-delivery
//!   & caller binding, `request_id` dedup.
//! - Strict fallback allowlist vs fail-closed matrix (401, pin mismatch, Deny, unknown/URL
//!   `target_user`, tampered `remote-users.json`, post-201 expiry, locked Agent VM vault).
//! - Settings enforcement (`allow_owner_prompts = false`, `autofill_totp = false`) and
//!   `next_doctor_status` remote summaries (including paused redaction).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use keeper_broker::{
    BrokerRequestContext, CallerIdentity, ConsumerScope, InProcessKdbxProvider,
    NextApprovalDecision, OwnerPromptError, OwnerPromptSubmission, RemoteCancelResult,
    RemoteEnqueueError, RemoteOwnerPromptSubmission, RemotePromptPollResult, RemoteReceiverSummary,
    RemoteUserStore, SandboxCommandRunner, ScopedBroker,
};
use keeper_core::remote::{
    RemoteErrorResponse, RemotePromptApprovedPayload, RemotePromptCreateRequest,
    RemotePromptCreateResponse, RemotePromptPollResponse, RemotePromptSource, SecretWireText,
    REMOTE_RETRIEVAL_NONCE_HEADER,
};
use keeper_platform::keyring::{InMemoryKeyring, KeyringBackend};
use keeper_policy::{
    ActivityStore, ApprovalQueue, GrantStore, Registration, VaultTarget, Workspace,
};
use keeper_transports::tls::cert_sha256_hex;
use keeper_transports::DefaultTransportBackend;
use keeper_vault::{KdbxVault, SecretText, VaultEditSpec};
use parking_lot::Mutex;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;
use zeroize::Zeroizing;

struct BrokerTestEnv {
    _dir: tempfile::TempDir,
    broker: ScopedBroker,
    provider: Arc<InProcessKdbxProvider>,
    vault_id: Uuid,
    entry_id: Uuid,
    keyring: Arc<InMemoryKeyring>,
}

impl BrokerTestEnv {
    fn new(name: &str, with_unlocked_vault: bool) -> Self {
        let dir = tempdir().expect("tempdir");
        let data_dir = dir.path().join(name);
        std::fs::create_dir_all(&data_dir).unwrap();

        let mut workspace = Workspace::open(&data_dir).expect("open workspace");
        workspace.settings.agent_paused = false;
        workspace.paused = false;
        workspace.settings.allow_owner_prompts = true;
        workspace.settings.autofill_totp = true;

        let provider = Arc::new(InProcessKdbxProvider::new());
        let vault_id = Uuid::new_v4();
        let mut entry_id = Uuid::nil();

        if with_unlocked_vault {
            let db_path = data_dir.join("sandbox.kdbx");
            let mut kdbx = KdbxVault::create_new(
                "sandbox",
                KdbxVault::fast_test_config(),
                Zeroizing::new("master-pass-123".to_owned()),
                None,
                true,
            )
            .unwrap();
            kdbx.save_to_new_file(&db_path).unwrap();
            let mut opened = KdbxVault::open(
                &db_path,
                Zeroizing::new("master-pass-123".to_owned()),
                None,
                true,
            )
            .unwrap();
            let create_spec = VaultEditSpec::CreateOwnerCredential {
                group_path: vec!["Apps".to_owned()],
                title: "Example API".to_owned(),
                username: Some(SecretText::new("api-user".to_owned())),
                password: Some(SecretText::new("super-secret-pw-99".to_owned())),
                url: Some("https://api.example.com/v1".to_owned()),
                notes: None,
                totp: Some(SecretText::new("JBSWY3DPEHPK3PXP".to_owned())),
                extra_protected_attrs: Vec::new(),
                allowed_origins: vec!["https://api.example.com:443/".to_owned()],
                tier: "broker".to_owned(),
            };
            let staged = opened.stage_edit(&create_spec, false).unwrap();
            let commit = staged.commit(&mut opened).unwrap();
            entry_id = commit.id;
            let fp = commit.fingerprint;
            let snapshot = opened.owner_snapshot();
            provider.insert_vault(vault_id, opened);

            let reg = Registration {
                id: vault_id,
                name: "sandbox".to_owned(),
                target: VaultTarget {
                    database: db_path,
                    key_file: None,
                },
                identity: None,
                item: None,
                bindings: Vec::new(),
                fingerprint: Some(fp),
                credential_epoch: None,
                credential_nonces: BTreeMap::new(),
                auto_unlock_on_startup: None,
                autonomous_sandbox: false,
            };
            workspace.registry.upsert(reg).unwrap();
            workspace
                .set_unlocked_session(vault_id, keeper_broker::convert_owner_snapshot(snapshot));
        }

        let activity = ActivityStore::new(data_dir.join("activity.sqlite"));
        activity.recover(30).unwrap();
        let grants = GrantStore::open(&data_dir, &workspace, &activity).unwrap();
        let approvals = Arc::new(ApprovalQueue::default());
        let transport = Arc::new(DefaultTransportBackend::default());
        let runner = Arc::new(SandboxCommandRunner);

        let broker = ScopedBroker::new(
            workspace,
            grants,
            activity,
            approvals,
            provider.clone(),
            transport,
            runner,
        );

        let keyring = Arc::new(InMemoryKeyring::new());
        let remote_store = Arc::new(RemoteUserStore::new_with_keyring(
            &data_dir,
            Arc::clone(&keyring) as Arc<dyn KeyringBackend>,
        ));
        broker.set_remote_user_store(remote_store);

        Self {
            _dir: dir,
            broker,
            provider,
            vault_id,
            entry_id,
            keyring,
        }
    }
}

fn default_ctx(uid: i64) -> BrokerRequestContext {
    BrokerRequestContext {
        caller: CallerIdentity { uid, os_sid: None },
        upload: None,
        live: Arc::new(|| true),
        client_key: format!("agent-{uid}"),
    }
}

fn generate_loopback_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>, String) {
    let ck =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .unwrap();
    let cert_der = CertificateDer::from(ck.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));
    let fp = cert_sha256_hex(&cert_der);
    (cert_der, key_der, fp)
}

#[derive(Clone, Copy)]
enum ReceiverOverrideMode {
    Normal,
    Paused503,
    Locked423,
    InjectExtraVaultField,
}

struct MockReceiverServer {
    port: u16,
    cert_sha256: String,
    token: String,
    post_count: Arc<AtomicUsize>,
    override_mode: Arc<Mutex<ReceiverOverrideMode>>,
    handle: tokio::task::JoinHandle<()>,
}

impl MockReceiverServer {
    async fn spawn(receiver_broker: ScopedBroker) -> Self {
        let (cert, key, fp) = generate_loopback_cert();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut srv_cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let token = "kp_rt_mock_receiver_token_0123456789abcdefghijkl".to_owned();
        let expected_auth = format!("Bearer {token}");
        let pairing_id = Uuid::new_v4();
        let post_count = Arc::new(AtomicUsize::new(0));
        let override_mode = Arc::new(Mutex::new(ReceiverOverrideMode::Normal));

        let post_count_bg = Arc::clone(&post_count);
        let override_bg = Arc::clone(&override_mode);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, peer_addr)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let broker = receiver_broker.clone();
                let expected_auth = expected_auth.clone();
                let post_count_c = Arc::clone(&post_count_bg);
                let override_c = Arc::clone(&override_bg);

                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let io = TokioIo::new(tls_stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let broker = broker.clone();
                        let expected_auth = expected_auth.clone();
                        let post_count_c = Arc::clone(&post_count_c);
                        let override_c = Arc::clone(&override_c);
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                handle_mock_receiver_http(
                                    req,
                                    peer_addr,
                                    &broker,
                                    &expected_auth,
                                    pairing_id,
                                    &post_count_c,
                                    &override_c,
                                )
                                .await,
                            )
                        }
                    });
                    let _ = server_http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        Self {
            port,
            cert_sha256: fp,
            token,
            post_count,
            override_mode,
            handle,
        }
    }

    fn endpoint_url(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    fn set_mode(&self, mode: ReceiverOverrideMode) {
        *self.override_mode.lock() = mode;
    }
}

impl Drop for MockReceiverServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn json_http_resp(status: StatusCode, body: &impl serde::Serialize) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(body).unwrap();
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from(bytes)))
        .unwrap()
}

async fn handle_mock_receiver_http(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    broker: &ScopedBroker,
    expected_auth: &str,
    pairing_id: Uuid,
    post_count: &AtomicUsize,
    override_mode: &Mutex<ReceiverOverrideMode>,
) -> Response<Full<Bytes>> {
    let auth = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != expected_auth {
        return json_http_resp(
            StatusCode::UNAUTHORIZED,
            &RemoteErrorResponse {
                code: "unauthorized".to_owned(),
                message: "invalid bearer token".to_owned(),
            },
        );
    }

    let mode = *override_mode.lock();
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();

    if method == Method::POST && path == "/api/v1/remote/prompts" {
        post_count.fetch_add(1, Ordering::SeqCst);
        match mode {
            ReceiverOverrideMode::Paused503 => {
                return json_http_resp(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &RemoteErrorResponse {
                        code: "paused".to_owned(),
                        message: "Receiver is paused".to_owned(),
                    },
                );
            }
            ReceiverOverrideMode::Locked423 => {
                return json_http_resp(
                    StatusCode::LOCKED,
                    &RemoteErrorResponse {
                        code: "locked".to_owned(),
                        message: "Receiver is locked".to_owned(),
                    },
                );
            }
            ReceiverOverrideMode::Normal | ReceiverOverrideMode::InjectExtraVaultField => {}
        }

        let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
        let parsed: RemotePromptCreateRequest = match serde_json::from_slice(&body_bytes) {
            Ok(p) => p,
            Err(err) => {
                return json_http_resp(
                    StatusCode::BAD_REQUEST,
                    &RemoteErrorResponse {
                        code: "bad_request".to_owned(),
                        message: err.to_string(),
                    },
                );
            }
        };
        let source = RemotePromptSource {
            pairing_label: "dev-vm-01".to_owned(),
            peer_ip: peer_addr.ip().to_string(),
            transport: "loopback".to_owned(),
            reported_host: parsed.reported_host.clone(),
            reported_agent: parsed.reported_agent.clone(),
        };
        match broker.enqueue_remote_prompt_request(pairing_id, source, &parsed) {
            Ok(enq) => json_http_resp(
                StatusCode::CREATED,
                &RemotePromptCreateResponse {
                    remote_prompt_id: enq.prompt_id,
                    retrieval_nonce: enq.retrieval_nonce,
                    expires_at: enq.expires_at,
                },
            ),
            Err(RemoteEnqueueError::CapExceeded) => json_http_resp(
                StatusCode::TOO_MANY_REQUESTS,
                &RemoteErrorResponse {
                    code: "rate_limited".to_owned(),
                    message: "cap exceeded".to_owned(),
                },
            ),
            Err(err) => json_http_resp(
                StatusCode::BAD_REQUEST,
                &RemoteErrorResponse {
                    code: "bad_request".to_owned(),
                    message: err.to_string(),
                },
            ),
        }
    } else if let Some(raw_id) = path.strip_prefix("/api/v1/remote/prompts/") {
        let Ok(prompt_id) = Uuid::parse_str(raw_id) else {
            return json_http_resp(
                StatusCode::NOT_FOUND,
                &RemoteErrorResponse {
                    code: "not_found".to_owned(),
                    message: "invalid id".to_owned(),
                },
            );
        };
        let nonce = req
            .headers()
            .get(REMOTE_RETRIEVAL_NONCE_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();

        if method == Method::GET {
            let wait_secs = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("wait="))
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            match broker
                .poll_remote_prompt_request(prompt_id, pairing_id, &nonce, wait_secs)
                .await
            {
                RemotePromptPollResult::Pending => {
                    json_http_resp(StatusCode::OK, &RemotePromptPollResponse::Pending)
                }
                RemotePromptPollResult::Approved(mut payload) => {
                    if matches!(mode, ReceiverOverrideMode::InjectExtraVaultField) {
                        if let RemotePromptApprovedPayload::VaultCredential { ref mut values } =
                            payload
                        {
                            values.insert(
                                "rogue_attr".to_owned(),
                                SecretWireText::new("should-be-dropped"),
                            );
                        }
                    }
                    json_http_resp(
                        StatusCode::OK,
                        &RemotePromptPollResponse::Approved { result: payload },
                    )
                }
                RemotePromptPollResult::Denied(reason) => {
                    json_http_resp(StatusCode::OK, &RemotePromptPollResponse::Denied { reason })
                }
                RemotePromptPollResult::Expired => {
                    json_http_resp(StatusCode::OK, &RemotePromptPollResponse::Expired)
                }
                RemotePromptPollResult::Gone => json_http_resp(
                    StatusCode::GONE,
                    &RemoteErrorResponse {
                        code: "gone".to_owned(),
                        message: "already consumed".to_owned(),
                    },
                ),
                RemotePromptPollResult::WrongNonce => json_http_resp(
                    StatusCode::FORBIDDEN,
                    &RemoteErrorResponse {
                        code: "forbidden".to_owned(),
                        message: "invalid nonce".to_owned(),
                    },
                ),
                RemotePromptPollResult::NotFound => json_http_resp(
                    StatusCode::NOT_FOUND,
                    &RemoteErrorResponse {
                        code: "not_found".to_owned(),
                        message: "not found".to_owned(),
                    },
                ),
            }
        } else if method == Method::DELETE {
            match broker.cancel_remote_prompt_request(prompt_id, pairing_id, &nonce) {
                RemoteCancelResult::Cancelled => Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .header(CACHE_CONTROL, "no-store")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
                RemoteCancelResult::WrongNonce => json_http_resp(
                    StatusCode::FORBIDDEN,
                    &RemoteErrorResponse {
                        code: "forbidden".to_owned(),
                        message: "invalid nonce".to_owned(),
                    },
                ),
                RemoteCancelResult::NotFound => json_http_resp(
                    StatusCode::NOT_FOUND,
                    &RemoteErrorResponse {
                        code: "not_found".to_owned(),
                        message: "not found".to_owned(),
                    },
                ),
            }
        } else {
            json_http_resp(
                StatusCode::METHOD_NOT_ALLOWED,
                &RemoteErrorResponse {
                    code: "method_not_allowed".to_owned(),
                    message: "unsupported method".to_owned(),
                },
            )
        }
    } else {
        json_http_resp(
            StatusCode::NOT_FOUND,
            &RemoteErrorResponse {
                code: "not_found".to_owned(),
                message: "unknown route".to_owned(),
            },
        )
    }
}

#[tokio::test]
async fn remote_vault_credential_separation_retry_extra_field_drop_and_tier_broker() {
    let agent = BrokerTestEnv::new("agent-vc", true);
    // Receiver has ZERO vaults and even has local agent_paused = true!
    let receiver = BrokerTestEnv::new("receiver-vc", false);
    receiver.broker.set_paused(true, false).unwrap();

    let server = MockReceiverServer::spawn(receiver.broker.clone()).await;
    server.set_mode(ReceiverOverrideMode::InjectExtraVaultField);

    agent
        .broker
        .remote_users()
        .add_user(
            "alice",
            Some("Alice"),
            &server.endpoint_url(),
            &server.cert_sha256,
            &server.token,
            true,
            true,
        )
        .unwrap();

    let agent_broker = agent.broker.clone();
    let rpc_task = tokio::spawn(async move {
        agent_broker
            .handle_request(
                json!({
                    "version": 1,
                    "operation": "next_request_vault_credential",
                    "title": "Hosting Panel",
                    "reason": "Need hosting login",
                    "group_path": "Apps/Hosting",
                    "url": "https://panel.example.com/login",
                    "fields": ["username", "password", "totp"],
                    "wait_timeout_sec": 15
                }),
                default_ctx(1000),
            )
            .await
    });

    // Wait for remote prompt to arrive on Receiver.
    let prompt_id = loop {
        let pending = receiver.broker.list_pending_owner_prompts().prompts;
        if let Some(p) = pending.first() {
            assert!(p.remote_return_mode);
            assert_eq!(
                p.remote_source.as_ref().map(|s| s.pairing_label.as_str()),
                Some("dev-vm-01")
            );
            break p.id;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    // Local submit_owner_prompt MUST reject remote tickets!
    let mut bad_local_values = BTreeMap::new();
    bad_local_values.insert("username".to_owned(), SecretText::new("alice".to_owned()));
    bad_local_values.insert("password".to_owned(), SecretText::new("pw123".to_owned()));
    bad_local_values.insert(
        "totp".to_owned(),
        SecretText::new("JBSWY3DPEHPK3PXP".to_owned()),
    );
    // Unpause briefly just to confirm begin_submit itself rejects remote_return_mode,
    // and also verify submit_remote_owner_prompt rejects a local ticket!
    receiver.broker.set_paused(false, false).unwrap();
    let local_err = receiver
        .broker
        .submit_owner_prompt(
            prompt_id,
            OwnerPromptSubmission::VaultCredential {
                vault_id: Uuid::new_v4(),
                values: bad_local_values,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(local_err, OwnerPromptError::InvalidRequest(_)));

    let local_pending = receiver
        .broker
        .handle_request(
            json!({
                "version": 1,
                "operation": "next_prompt_ephemeral_secret",
                "title": "Local Only",
                "reason": "Verify remote submit rejects local ticket",
                "kind": "otp",
                "allowed_origins": ["https://local.example.com"],
                "wait_timeout_sec": 0
            }),
            default_ctx(1000),
        )
        .await;
    let local_prompt_id = Uuid::parse_str(local_pending["request_id"].as_str().unwrap()).unwrap();
    let remote_on_local_err = receiver
        .broker
        .submit_remote_owner_prompt(
            local_prompt_id,
            RemoteOwnerPromptSubmission::EphemeralSecret {
                secret: SecretText::new("123456".to_owned()),
            },
        )
        .unwrap_err();
    assert!(matches!(
        remote_on_local_err,
        OwnerPromptError::InvalidRequest(_)
    ));
    receiver
        .broker
        .deny_owner_prompt(local_prompt_id, None)
        .unwrap();

    // Re-pause Receiver local agent_paused: submit_remote_owner_prompt must NOT block on it!
    receiver.broker.set_paused(true, false).unwrap();

    // Invalid TOTP fails validation and rolls back Submitting -> Pending so owner can retry!
    let mut invalid_totp_vals = BTreeMap::new();
    invalid_totp_vals.insert("username".to_owned(), SecretText::new("alice".to_owned()));
    invalid_totp_vals.insert("password".to_owned(), SecretText::new("pw123".to_owned()));
    invalid_totp_vals.insert("totp".to_owned(), SecretText::new("INVALID!!!".to_owned()));
    let retry_err = receiver
        .broker
        .submit_remote_owner_prompt(
            prompt_id,
            RemoteOwnerPromptSubmission::VaultCredential {
                values: invalid_totp_vals,
            },
        )
        .unwrap_err();
    assert!(matches!(retry_err, OwnerPromptError::InvalidRequest(_)));
    assert_eq!(
        receiver.broker.list_pending_owner_prompts().prompts.len(),
        1
    );

    // Valid remote submit succeeds!
    let mut valid_vals = BTreeMap::new();
    valid_vals.insert(
        "username".to_owned(),
        SecretText::new("panel-admin".to_owned()),
    );
    valid_vals.insert(
        "password".to_owned(),
        SecretText::new("RemoteStrongPass!42".to_owned()),
    );
    valid_vals.insert(
        "totp".to_owned(),
        SecretText::new("JBSWY3DPEHPK3PXP".to_owned()),
    );
    receiver
        .broker
        .submit_remote_owner_prompt(
            prompt_id,
            RemoteOwnerPromptSubmission::VaultCredential { values: valid_vals },
        )
        .unwrap();

    let resp = rpc_task.await.unwrap();
    assert_eq!(resp["status"], "approved", "resp={resp}");
    assert_eq!(resp["routed_to"], "alice");
    assert_eq!(resp["title"], "Hosting Panel");
    assert_eq!(resp["group_path"], "Apps/Hosting");
    assert!(resp["field_uris"]["username"].is_string());
    assert!(resp["field_uris"]["password"].is_string());
    assert!(resp["field_uris"]["totp"].is_string());

    // Verify Receiver RemoteReturnSlots was atomically drained (empty after single-delivery)!
    assert!(receiver.broker.remote_return_slots().is_empty());

    // Verify Agent VM dropped the injected `rogue_attr` AND hard-coded `keeper.tier = "broker"`!
    let search = agent
        .broker
        .handle_request(
            json!({
                "version": 1,
                "operation": "next_search",
                "query": "Hosting Panel"
            }),
            default_ctx(1000),
        )
        .await;
    let results = search["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    let saved = &results[0];
    let fields = saved["fields"].as_array().unwrap();
    assert!(
        !fields.iter().any(|f| f.as_str() == Some("attr.rogue_attr")),
        "Agent VM must ignore extra unrequested fields from remote receiver: {fields:?}"
    );
    assert_eq!(saved["policy_hints"]["tier"], "broker");
}

#[tokio::test]
async fn headless_agent_routes_ephemeral_remotely_and_tier2_still_blocks_kp_eph() {
    let agent = BrokerTestEnv::new("agent-eph", true);
    // Headless Agent VM with Owner Plane DISABLED!
    agent.broker.set_headless_mode(true);
    agent.broker.set_owner_plane_enabled(false);
    agent
        .broker
        .consumers()
        .register_consumer("fish", "fish-secret-123")
        .unwrap();

    let receiver = BrokerTestEnv::new("receiver-eph", false);
    let server = MockReceiverServer::spawn(receiver.broker.clone()).await;

    agent
        .broker
        .remote_users()
        .add_user(
            "alice",
            Some("Alice"),
            &server.endpoint_url(),
            &server.cert_sha256,
            &server.token,
            true,
            true,
        )
        .unwrap();

    // 1. Call with wait_timeout_sec = 0 -> returns pending_approval immediately with routed_to!
    let req_body = json!({
        "version": 1,
        "operation": "next_prompt_ephemeral_secret",
        "title": "2FA Code",
        "reason": "Complete browser login",
        "kind": "otp",
        "allowed_origins": ["https://dash.example.com"],
        "consumer_id": "fish",
        "wait_timeout_sec": 0
    });
    let pending = agent
        .broker
        .handle_request(req_body.clone(), default_ctx(1000))
        .await;
    assert_eq!(pending["status"], "pending_approval", "pending={pending}");
    assert_eq!(pending["routed_to"], "alice");
    let request_id = pending["request_id"].as_str().unwrap().to_owned();
    assert_eq!(server.post_count.load(Ordering::SeqCst), 1);

    // 2. Duplicate call with same scope deduplicates without sending a second remote POST!
    let dedup = agent
        .broker
        .handle_request(req_body, default_ctx(1000))
        .await;
    assert_eq!(dedup["status"], "pending_approval");
    assert_eq!(dedup["request_id"], request_id);
    assert_eq!(server.post_count.load(Ordering::SeqCst), 1);

    // 3. Different caller querying approval_status gets Declined (caller binding)!
    let wrong_caller = agent
        .broker
        .handle_request(
            json!({
                "version": 1,
                "operation": "next_approval_status",
                "request_id": request_id
            }),
            default_ctx(2000),
        )
        .await;
    assert_eq!(wrong_caller["error"], "declined");

    // 4. Remote owner submits OTP "482913".
    let remote_prompt_id = receiver.broker.list_pending_owner_prompts().prompts[0].id;
    receiver
        .broker
        .submit_remote_owner_prompt(
            remote_prompt_id,
            RemoteOwnerPromptSubmission::EphemeralSecret {
                secret: SecretText::new(" 482913 ".to_owned()),
            },
        )
        .unwrap();

    // 5. Originating caller polls approval_status -> receives single-delivery kp-eph:// URI!
    let approved = loop {
        let st = agent
            .broker
            .handle_request(
                json!({
                    "version": 1,
                    "operation": "next_approval_status",
                    "request_id": request_id
                }),
                default_ctx(1000),
            )
            .await;
        if st["status"] == "approved" {
            break st;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(approved["routed_to"], "alice");
    let eph_ref = approved["ephemeral_ref"].as_str().unwrap().to_owned();
    assert!(eph_ref.starts_with("kp-eph://"));

    // 6. Second poll gets "consumed" (single-delivery)!
    let replay = agent
        .broker
        .handle_request(
            json!({
                "version": 1,
                "operation": "next_approval_status",
                "request_id": request_id
            }),
            default_ctx(1000),
        )
        .await;
    assert_eq!(replay["status"], "consumed");

    // 7. Tier-2 run_command STILL hard-blocks kp-eph://!
    let blocked_t2 = agent
        .broker
        .handle_request(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": ["echo", "hi"],
                "env": { "OTP": eph_ref }
            }),
            default_ctx(1000),
        )
        .await;
    assert_eq!(blocked_t2["error"], "declined");

    // 8. Tier-3 mint_secret_ref for pinned consumer "fish" succeeds and redeems "482913"!
    let minted = agent
        .broker
        .handle_request(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": eph_ref,
                "consumer_id": "fish",
                "origin": "https://dash.example.com"
            }),
            default_ctx(1000),
        )
        .await;
    let secret_ref = minted["secret_ref"].as_str().expect("minted secret_ref");
    let redeemed = agent
        .broker
        .redeem_secret_ref_for_consumer(
            "fish",
            "fish-secret-123",
            "https://dash.example.com",
            secret_ref,
        )
        .unwrap();
    assert_eq!(redeemed.value.as_slice(), b"482913");
}

#[tokio::test]
async fn remote_jit_approval_blocks_always_allow_skips_receiver_rules_and_grants_agent_session() {
    let agent = BrokerTestEnv::new("agent-jit", true);
    let receiver = BrokerTestEnv::new("receiver-jit", false);
    let server = MockReceiverServer::spawn(receiver.broker.clone()).await;

    // Register a consumer on Agent VM so Tier 3 mint_secret_ref triggers JIT approval (non-autonomous vault).
    agent
        .broker
        .consumers()
        .register_consumer("fish", "fish-secret-jit")
        .unwrap();

    agent
        .broker
        .remote_users()
        .add_user(
            "alice",
            Some("Alice"),
            &server.endpoint_url(),
            &server.cert_sha256,
            &server.token,
            true,
            true,
        )
        .unwrap();

    let uri = format!(
        "kp://id/{}/{}#password",
        agent.vault_id.hyphenated(),
        agent.entry_id.hyphenated()
    );
    let agent_broker = agent.broker.clone();
    let uri_c = uri.clone();
    let session_tok = "a".repeat(64);
    let session_tok_c = session_tok.clone();
    let rpc_task = tokio::spawn(async move {
        agent_broker
            .handle_request(
                json!({
                    "version": 1,
                    "operation": "next_mint_secret_ref",
                    "uri": uri_c,
                    "consumer_id": "fish",
                    "origin": "https://api.example.com",
                    "session_token": session_tok_c,
                    "wait_timeout_sec": 15
                }),
                default_ctx(1000),
            )
            .await
    });

    // Wait for remote JIT approval to arrive on Receiver.
    let jit_id = loop {
        let pending = receiver.broker.pending_next_approvals();
        if let Some(p) = pending.first() {
            assert!(p.remote_return_mode);
            assert!(
                !p.can_always_allow,
                "remote JIT must force can_always_allow=false"
            );
            assert_eq!(
                p.remote_source.as_ref().map(|s| s.pairing_label.as_str()),
                Some("dev-vm-01")
            );
            break p.request_id;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    // AlwaysAllow MUST be rejected on remote JIT approval and leave Receiver RuleStore empty!
    let err = receiver
        .broker
        .decide_next_approval(jit_id, NextApprovalDecision::AlwaysAllow)
        .unwrap_err();
    assert!(err.to_string().contains("Always allow"));
    assert!(receiver.broker.lock_rules().saved_rules().is_empty());

    // AllowSession succeeds, skips Receiver's RuleStore, and installs clamped session grant on Agent VM!
    let decided = receiver
        .broker
        .decide_next_approval(
            jit_id,
            NextApprovalDecision::AllowSession {
                session_token: "ignored-on-receiver".to_owned(),
                ttl_secs: 999_999,
            },
        )
        .unwrap();
    assert!(decided);
    assert!(receiver
        .broker
        .lock_rules()
        .active_session_grants(keeper_policy::now_unix_secs() as i64)
        .is_empty());

    let minted1 = rpc_task.await.unwrap();
    assert!(minted1["secret_ref"].is_string(), "minted1={minted1}");

    // Verify Agent VM clamped remote session_ttl_secs (999_999 -> <= 3600s)!
    {
        let now_unix = keeper_policy::now_unix_secs() as i64;
        let rules = agent.broker.lock_rules();
        let active = rules.active_session_grants(now_unix);
        assert_eq!(active.len(), 1);
        assert_eq!(
            active[0].expires_at - active[0].created_at,
            keeper_broker::MAX_REMOTE_SESSION_TTL_SECS as i64
        );
    }

    // Second call with the same session_token auto-passes Agent VM's RuleStore without hitting Receiver!
    let posts_before = server.post_count.load(Ordering::SeqCst);
    let minted2 = agent
        .broker
        .handle_request(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": uri,
                "consumer_id": "fish",
                "origin": "https://api.example.com",
                "session_token": session_tok,
                "wait_timeout_sec": 0
            }),
            default_ctx(1000),
        )
        .await;
    assert!(minted2["secret_ref"].is_string(), "minted2={minted2}");
    assert_eq!(server.post_count.load(Ordering::SeqCst), posts_before);
}

#[tokio::test]
async fn strict_fallback_allowlist_vs_fail_closed_matrix() {
    let agent = BrokerTestEnv::new("agent-fb", true);
    let receiver = BrokerTestEnv::new("receiver-fb", false);
    let server = MockReceiverServer::spawn(receiver.broker.clone()).await;

    // 1. Add healthy user `alice` (default), wrong-token `badauth`, wrong-pin `badpin`, offline `offline`.
    agent
        .broker
        .remote_users()
        .add_user(
            "alice",
            Some("Alice"),
            &server.endpoint_url(),
            &server.cert_sha256,
            &server.token,
            true,
            true,
        )
        .unwrap();
    agent
        .broker
        .remote_users()
        .add_user(
            "badauth",
            Some("BadAuth"),
            &server.endpoint_url(),
            &server.cert_sha256,
            "kp_rt_wrong_token_0123456789abcdefghijklmnopqrstuvwxyz",
            false,
            true,
        )
        .unwrap();
    agent
        .broker
        .remote_users()
        .add_user(
            "badpin",
            Some("BadPin"),
            &server.endpoint_url(),
            &"f".repeat(64),
            &server.token,
            false,
            true,
        )
        .unwrap();
    // Bind & immediately drop a listener to guarantee a closed loopback port (ConnectRefused).
    let closed_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    agent
        .broker
        .remote_users()
        .add_user(
            "offline",
            Some("Offline"),
            &format!("https://127.0.0.1:{closed_port}"),
            &server.cert_sha256,
            &server.token,
            false,
            true,
        )
        .unwrap();

    let base_prompt = |target: &str| {
        json!({
            "version": 1,
            "operation": "next_prompt_ephemeral_secret",
            "title": "Test Code",
            "reason": "Verify fallback matrix",
            "kind": "otp",
            "allowed_origins": ["https://dash.example.com"],
            "target_user": target,
            "wait_timeout_sec": 0
        })
    };

    // FAIL-CLOSED: 401 Unauthorized -> Declined, ZERO local fallback!
    let r_401 = agent
        .broker
        .handle_request(base_prompt("badauth"), default_ctx(1000))
        .await;
    assert_eq!(r_401["error"], "declined", "r_401={r_401}");
    assert!(agent.broker.list_pending_owner_prompts().prompts.is_empty());

    // FAIL-CLOSED: TLS Pin Mismatch -> Unavailable, ZERO local fallback!
    let r_pin = agent
        .broker
        .handle_request(base_prompt("badpin"), default_ctx(1000))
        .await;
    assert_eq!(r_pin["error"], "unavailable", "r_pin={r_pin}");
    assert!(agent.broker.list_pending_owner_prompts().prompts.is_empty());

    // FAIL-CLOSED: Unknown target_user -> InvalidRequest, ZERO local fallback!
    let r_unknown = agent
        .broker
        .handle_request(base_prompt("charlie"), default_ctx(1000))
        .await;
    assert_eq!(
        r_unknown["error"], "invalid_request",
        "r_unknown={r_unknown}"
    );
    assert!(agent.broker.list_pending_owner_prompts().prompts.is_empty());

    // FAIL-CLOSED: URL passed as target_user -> InvalidRequest, ZERO local fallback!
    let r_url = agent
        .broker
        .handle_request(base_prompt("https://127.0.0.1:9443"), default_ctx(1000))
        .await;
    assert_eq!(r_url["error"], "invalid_request", "r_url={r_url}");
    assert!(agent.broker.list_pending_owner_prompts().prompts.is_empty());

    // FAIL-CLOSED: Tampered remote-users.json metadata fails integrity check -> InvalidRequest, ZERO fallback!
    agent
        .broker
        .remote_users()
        .add_user(
            "tampered",
            Some("Tampered"),
            &server.endpoint_url(),
            &server.cert_sha256,
            &server.token,
            false,
            true,
        )
        .unwrap();
    {
        let store_path = agent.broker.remote_users().path().to_path_buf();
        let mut raw: Value =
            serde_json::from_str(&std::fs::read_to_string(&store_path).unwrap()).unwrap();
        raw["users"]["tampered"]["endpoint_url"] = json!("https://127.0.0.1:1");
        std::fs::write(&store_path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
    }
    let r_tampered = agent
        .broker
        .handle_request(base_prompt("tampered"), default_ctx(1000))
        .await;
    assert_eq!(
        r_tampered["error"], "invalid_request",
        "r_tampered={r_tampered}"
    );
    assert!(agent.broker.list_pending_owner_prompts().prompts.is_empty());

    // FAIL-CLOSED: Remote Deny -> Declined, ZERO local fallback!
    let agent_broker = agent.broker.clone();
    let deny_task = tokio::spawn(async move {
        agent_broker
            .handle_request(
                json!({
                    "version": 1,
                    "operation": "next_prompt_ephemeral_secret",
                    "title": "Deny Test",
                    "reason": "Should be denied",
                    "kind": "otp",
                    "allowed_origins": ["https://dash.example.com"],
                    "target_user": "alice",
                    "wait_timeout_sec": 10
                }),
                default_ctx(1000),
            )
            .await
    });
    let deny_pid = loop {
        let p = receiver.broker.list_pending_owner_prompts().prompts;
        if let Some(first) = p.first() {
            break first.id;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    receiver
        .broker
        .deny_owner_prompt(deny_pid, Some("No thanks".to_owned()))
        .unwrap();
    let r_deny = deny_task.await.unwrap();
    assert_eq!(r_deny["error"], "declined", "r_deny={r_deny}");
    assert!(agent.broker.list_pending_owner_prompts().prompts.is_empty());

    // FAIL-CLOSED: Post-201 expiry on Receiver -> Expired, ZERO local fallback!
    let agent_broker2 = agent.broker.clone();
    let exp_task = tokio::spawn(async move {
        agent_broker2
            .handle_request(
                json!({
                    "version": 1,
                    "operation": "next_prompt_ephemeral_secret",
                    "title": "Expire Test",
                    "reason": "Should expire after 201",
                    "kind": "otp",
                    "allowed_origins": ["https://dash.example.com"],
                    "target_user": "alice",
                    "wait_timeout_sec": 10
                }),
                default_ctx(1000),
            )
            .await
    });
    loop {
        if !receiver
            .broker
            .list_pending_owner_prompts()
            .prompts
            .is_empty()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    receiver.broker.expire_all_remote_prompts_and_approvals();
    let r_exp = exp_task.await.unwrap();
    assert_eq!(r_exp["error"], "expired", "r_exp={r_exp}");
    assert!(agent.broker.list_pending_owner_prompts().prompts.is_empty());

    // ALLOWLISTED FALLBACK: ConnectRefused -> falls back to local prompt with fallback_notice!
    let r_offline = agent
        .broker
        .handle_request(base_prompt("offline"), default_ctx(1000))
        .await;
    assert_eq!(
        r_offline["status"], "pending_approval",
        "r_offline={r_offline}"
    );
    assert!(r_offline["fallback_notice"].is_string());
    assert_eq!(agent.broker.list_pending_owner_prompts().prompts.len(), 1);
    agent.broker.owner_prompts().expire_all_pending();

    // ALLOWLISTED FALLBACK: Authenticated 503 Paused -> falls back to local prompt with fallback_notice!
    server.set_mode(ReceiverOverrideMode::Paused503);
    let r_503 = agent
        .broker
        .handle_request(base_prompt("alice"), default_ctx(1000))
        .await;
    assert_eq!(r_503["status"], "pending_approval", "r_503={r_503}");
    assert!(r_503["fallback_notice"].is_string());
    agent.broker.owner_prompts().expire_all_pending();

    // ALLOWLISTED FALLBACK: Authenticated 423 Locked -> falls back to local prompt with fallback_notice!
    server.set_mode(ReceiverOverrideMode::Locked423);
    let r_423 = agent
        .broker
        .handle_request(base_prompt("alice"), default_ctx(1000))
        .await;
    assert_eq!(r_423["status"], "pending_approval", "r_423={r_423}");
    assert!(r_423["fallback_notice"].is_string());
    agent.broker.owner_prompts().expire_all_pending();

    // FAIL-FAST BEFORE REMOTE DISPATCH: Agent VM locked vault rejects request_vault_credential
    // WITHOUT contacting Receiver!
    server.set_mode(ReceiverOverrideMode::Normal);
    agent.broker.lock_vault(agent.vault_id).await.unwrap();
    let posts_before = server.post_count.load(Ordering::SeqCst);
    let r_locked_agent = agent
        .broker
        .handle_request(
            json!({
                "version": 1,
                "operation": "next_request_vault_credential",
                "title": "Locked Vault Test",
                "reason": "Should fail fast on Agent VM",
                "group_path": "Apps",
                "url": "https://app.example.com",
                "fields": ["username", "password"],
                "target_user": "alice",
                "wait_timeout_sec": 0
            }),
            default_ctx(1000),
        )
        .await;
    assert_eq!(
        r_locked_agent["error"], "unavailable",
        "r_locked_agent={r_locked_agent}"
    );
    assert_eq!(
        server.post_count.load(Ordering::SeqCst),
        posts_before,
        "Agent VM must fail fast on locked vault BEFORE contacting remote receiver"
    );
}

#[tokio::test]
async fn settings_enforcement_allow_owner_prompts_autofill_totp_and_doctor_status() {
    let env = BrokerTestEnv::new("settings-test", true);
    env.broker
        .set_vault_autonomous_mode(env.vault_id, true)
        .unwrap();
    env.broker
        .consumers()
        .register_consumer("fish", "fish-secret-totp")
        .unwrap();

    // 1. allow_owner_prompts = false blocks BOTH request_vault_credential & prompt_ephemeral_secret!
    {
        let mut state = env.broker.lock_state();
        state.workspace.settings.allow_owner_prompts = false;
    }
    let blocked_vc = env
        .broker
        .handle_request(
            json!({
                "version": 1,
                "operation": "next_request_vault_credential",
                "title": "Blocked",
                "reason": "Disabled in settings",
                "group_path": "Apps",
                "url": "https://app.example.com",
                "fields": ["username", "password"],
                "wait_timeout_sec": 0
            }),
            default_ctx(1000),
        )
        .await;
    assert_eq!(blocked_vc["error"], "declined");

    let blocked_eph = env
        .broker
        .handle_request(
            json!({
                "version": 1,
                "operation": "next_prompt_ephemeral_secret",
                "title": "Blocked",
                "reason": "Disabled in settings",
                "kind": "otp",
                "allowed_origins": ["https://app.example.com"],
                "wait_timeout_sec": 0
            }),
            default_ctx(1000),
        )
        .await;
    assert_eq!(blocked_eph["error"], "declined");

    // 2. autofill_totp = false blocks SecretField::Totp resolution across http_request, proxy_run,
    //    run_command, and mint_secret_ref while still permitting #password!
    {
        let mut state = env.broker.lock_state();
        state.workspace.settings.autofill_totp = false;
    }
    let totp_uri = format!(
        "kp://id/{}/{}#totp",
        env.vault_id.hyphenated(),
        env.entry_id.hyphenated()
    );
    let pw_uri = format!(
        "kp://id/{}/{}#password",
        env.vault_id.hyphenated(),
        env.entry_id.hyphenated()
    );

    let r_http = env
        .broker
        .handle_request(
            json!({
                "version": 1,
                "operation": "next_http_request",
                "uri": totp_uri,
                "method": "GET",
                "url": "https://api.example.com/v1"
            }),
            default_ctx(1000),
        )
        .await;
    assert_eq!(r_http["error"], "declined");

    let r_proxy = env
        .broker
        .handle_request(
            json!({
                "version": 1,
                "operation": "next_proxy_run",
                "command": ["curl", "https://api.example.com"],
                "secrets": [{"env_var": "MY_TOTP", "uri": totp_uri, "origins": ["https://api.example.com"]}]
            }),
            default_ctx(1000),
        )
        .await;
    assert_eq!(r_proxy["error"], "declined");

    let r_run = env
        .broker
        .handle_request(
            json!({
                "version": 1,
                "operation": "next_run_command",
                "command": ["git", "status"],
                "env": { "MY_TOTP": totp_uri }
            }),
            default_ctx(1000),
        )
        .await;
    assert_eq!(r_run["error"], "declined");

    let r_mint_totp = env
        .broker
        .handle_request(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": totp_uri,
                "consumer_id": "fish",
                "origin": "https://api.example.com"
            }),
            default_ctx(1000),
        )
        .await;
    assert_eq!(r_mint_totp["error"], "declined");

    // #password still mints cleanly when autofill_totp = false!
    let r_mint_pw = env
        .broker
        .handle_request(
            json!({
                "version": 1,
                "operation": "next_mint_secret_ref",
                "uri": pw_uri,
                "consumer_id": "fish",
                "origin": "https://api.example.com"
            }),
            default_ctx(1000),
        )
        .await;
    assert!(r_mint_pw["secret_ref"].is_string(), "r_mint_pw={r_mint_pw}");

    // 3. next_doctor_status exposes non-secret remote_users + remote_receiver when unpaused,
    //    and redacts both when paused!
    env.broker
        .remote_users()
        .add_user(
            "alice",
            Some("Alice"),
            "https://192.168.50.10:9443",
            &"a".repeat(64),
            "kp_rt_doctor_test_token_0123456789abcdefghijklmnop",
            true,
            false,
        )
        .unwrap();
    env.broker
        .set_remote_receiver_summary(Some(RemoteReceiverSummary {
            enabled: true,
            running: true,
            paused: false,
            owner_label: "bob".to_owned(),
            bind_addr: "192.168.50.20".to_owned(),
            advertise_host: "192.168.50.20".to_owned(),
            port: 9443,
            allow_loopback: false,
            pairing_count: 2,
        }));

    let doc_open: Value = env
        .broker
        .handle_request(
            json!({ "version": 1, "operation": "next_doctor_status" }),
            default_ctx(1000),
        )
        .await;
    assert_eq!(doc_open["agent_paused"], false);
    assert_eq!(doc_open["remote_users"]["aliases"], json!(["alice"]));
    assert_eq!(doc_open["remote_users"]["default_target_user"], "alice");
    assert_eq!(doc_open["remote_receiver"]["owner_label"], "bob");
    assert_eq!(doc_open["remote_receiver"]["pairing_count"], 2);
    // Ensure zero token leak in doctor JSON!
    assert!(!doc_open.to_string().contains("kp_rt_"));

    // Pause -> both remote_users and remote_receiver are redacted!
    env.broker.set_paused(true, false).unwrap();
    let doc_paused: Value = env
        .broker
        .handle_request(
            json!({ "version": 1, "operation": "next_doctor_status" }),
            default_ctx(1000),
        )
        .await;
    assert_eq!(doc_paused["agent_paused"], true);
    assert_eq!(doc_paused["remote_users"]["aliases"], json!([]));
    assert!(doc_paused["remote_users"]["default_target_user"].is_null());
    assert!(doc_paused["remote_receiver"].is_null());

    // Keep fields referenced so clippy/dead_code stays clean on test harness.
    let _ = (
        &env.provider,
        &env.keyring,
        PathBuf::new(),
        ConsumerScope::AllVaults,
        Zeroizing::new(String::new()),
    );
}
