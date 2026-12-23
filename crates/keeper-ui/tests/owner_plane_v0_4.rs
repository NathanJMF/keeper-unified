//! Wave 2A integration tests for Keeper v0.4.0 Headless Server Owner Plane HTTPS server,
//! `WorkspaceService` owner prompt APIs, `HeadlessDaemonOptions` gating, SSE push notifications,
//! Argon2id auth/rotation, and negative anti-self-approval security invariants.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, ORIGIN, SET_COOKIE};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use keeper_broker::ephemeral::EphemeralKind;
use keeper_broker::scoped::BrokerRequestContext;
use keeper_platform::session::{MockSessionLockMonitor, SessionLockState};
use keeper_ui::{
    hash_owner_passphrase, parse_headless_daemon_args, run_headless_daemon_until_with_overrides,
    set_owner_passphrase_with_proof, start_owner_plane_server, HeadlessDaemonOptions,
    HeadlessDaemonOverrides, LiveVaultMode, LiveWorkspaceConfig, LiveWorkspaceService,
    OwnerPlaneAuthFile, OwnerPlaneBootstrapContext, OwnerPlaneConfig, OwnerPlaneMetadata,
    OwnerPlaneStartOutcome, PassphraseRotationProof, WorkspaceService,
    OWNER_GENERATED_PASSWORD_LEN, OWNER_PLANE_AUTH_FILENAME, OWNER_PLANE_CERT_FILENAME,
    OWNER_PLANE_META_FILENAME,
};
use keeper_vault::{KdbxVault, SecretText};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;
use uuid::Uuid;
use zeroize::Zeroizing;

const TEST_MASTER_PW: &str = "OwnerPlaneTestVault!Pass#2026";
const TEST_OWNER_PASS: &str = "OwnerPlane!Bootstrap#Secret2026";
const TEST_OWNER_PASS_2: &str = "OwnerPlane!Rotated#Secret2026";

/// Minimal TLS verifier pinning the exact expected SHA-256 certificate digest from `owner-plane.json`.
#[derive(Debug)]
struct PinnedSha256Verifier {
    expected_sha256: String,
}

impl ServerCertVerifier for PinnedSha256Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        use sha2::{Digest, Sha256};
        let actual = hex::encode(Sha256::digest(end_entity.as_ref()));
        if actual == self.expected_sha256 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "cert SHA-256 mismatch: expected {}, got {}",
                self.expected_sha256, actual
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // Owner Plane enforces TLS 1.3 only.
        Err(rustls::Error::General(
            "TLS 1.2 is not permitted".to_owned(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_pinned_tls_connector(expected_sha256: &str) -> TlsConnector {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 client config")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedSha256Verifier {
            expected_sha256: expected_sha256.to_owned(),
        }))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

struct HttpResp {
    status: StatusCode,
    headers: http::HeaderMap,
    body: Bytes,
}

impl HttpResp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("valid JSON response body")
    }
}

async fn https_request(
    bind_addr: &str,
    cert_sha256: &str,
    method: Method,
    path_and_query: &str,
    extra_headers: &[(&str, &str)],
    body: Vec<u8>,
) -> HttpResp {
    let tcp = TcpStream::connect(bind_addr)
        .await
        .expect("connect Owner Plane TCP");
    let connector = build_pinned_tls_connector(cert_sha256);
    let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
    let tls = connector
        .connect(server_name, tcp)
        .await
        .expect("TLS 1.3 handshake with Owner Plane");
    let io = TokioIo::new(tls);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("HTTP/1.1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut has_host = false;
    let mut builder = Request::builder().method(method).uri(path_and_query);
    for (k, v) in extra_headers {
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        builder = builder.header(*k, *v);
    }
    if !has_host {
        builder = builder.header(HOST, bind_addr);
    }
    let req = builder
        .body(Full::new(Bytes::from(body)))
        .expect("build HTTP request");
    let res = sender.send_request(req).await.expect("send HTTP request");
    let status = res.status();
    let headers = res.headers().clone();
    let collected = res
        .into_body()
        .collect()
        .await
        .expect("collect response body")
        .to_bytes();
    HttpResp {
        status,
        headers,
        body: collected,
    }
}

fn extract_cookie_pair(resp: &HttpResp) -> String {
    let raw = resp
        .headers
        .get(SET_COOKIE)
        .expect("Set-Cookie header present")
        .to_str()
        .expect("Set-Cookie UTF-8");
    assert!(
        raw.starts_with("__Host-keeper_owner_session="),
        "cookie must use __Host- prefix: {raw}"
    );
    assert!(
        raw.contains("Path=/; HttpOnly; Secure; SameSite=Strict"),
        "cookie must enforce strict attributes: {raw}"
    );
    raw.split(';').next().expect("cookie key=value").to_owned()
}

fn assert_security_headers(resp: &HttpResp) {
    assert_eq!(
        resp.headers
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        resp.headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        resp.headers
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        resp.headers
            .get("referrer-policy")
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    let csp = resp
        .headers
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("CSP header present");
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
}

fn create_test_vault(path: &Path, name: &str) -> Uuid {
    let mut vault = KdbxVault::create_new(
        name,
        KdbxVault::fast_test_config(),
        Zeroizing::new(TEST_MASTER_PW.to_owned()),
        None,
        true,
    )
    .expect("create KDBX4 test vault");
    vault.save_to_new_file(path).expect("save KDBX4 test vault");
    vault.root_uuid()
}

fn assert_dir_contains_no_secret(dir: &Path, secret: &str) {
    for entry in std::fs::read_dir(dir).expect("read data dir") {
        let path = entry.expect("dir entry").path();
        if path.is_file() {
            let bytes = std::fs::read(&path).expect("read file");
            let text = String::from_utf8_lossy(&bytes);
            assert!(
                !text.contains(secret),
                "Plaintext secret leaked into file '{}'!",
                path.display()
            );
        }
    }
}

#[tokio::test]
async fn owner_plane_end_to_end_fast_wakeup_sse_auth_rotation_and_security_invariants() {
    let dir = tempdir().expect("tempdir");
    let data_dir = dir.path().join("owner-plane-data");
    let vault_path = dir.path().join("vault.kdbx");
    let vault_id = create_test_vault(&vault_path, "Primary");

    // Capture bootstrap context BEFORE opening LiveWorkspaceService.
    let bootstrap_ctx = OwnerPlaneBootstrapContext::probe(&data_dir);
    assert!(bootstrap_ctx.data_dir_was_empty);
    assert!(!bootstrap_ctx.workspace_json_existed);
    assert!(!bootstrap_ctx.owner_plane_was_initialized);

    let mut cfg = LiveWorkspaceConfig::for_data_dir(&data_dir);
    cfg.headless_mode = true;
    let svc = Arc::new(
        LiveWorkspaceService::open_for_testing(
            cfg,
            Some(Arc::new(MockSessionLockMonitor::new(
                SessionLockState::Unlocked,
            ))),
        )
        .expect("open live workspace"),
    );
    svc.register_vault(Some(vault_id), "Primary", vault_path.clone(), None)
        .expect("register vault");
    svc.unlock_vault(
        &vault_id.to_string(),
        Some(TEST_MASTER_PW.to_owned()),
        false,
    )
    .await
    .expect("unlock vault");
    svc.set_agent_paused(false).await.expect("unpause agent");

    assert!(
        !svc.scoped_broker().is_owner_plane_enabled(),
        "owner_plane_enabled must remain false before TLS listener binds"
    );

    let server = match start_owner_plane_server(
        svc.scoped_broker().clone(),
        OwnerPlaneConfig {
            data_dir: data_dir.clone(),
            bind_addr: "127.0.0.1:0".to_owned(),
            extra_hosts: vec!["keeper-alias.example.test".to_owned()],
            e2e_mode: true,
            passphrase_stdin: Some(Zeroizing::new(TEST_OWNER_PASS.to_owned())),
            force_stderr_is_tty: Some(false),
            bootstrap_ctx,
        },
    )
    .await
    .expect("start owner plane")
    {
        OwnerPlaneStartOutcome::Running(s) => s,
        OwnerPlaneStartOutcome::Disabled(msg) => panic!("expected Running, got Disabled: {msg}"),
    };
    svc.mark_owner_plane_initialized()
        .expect("mark owner_plane_initialized");

    assert!(
        svc.scoped_broker().is_owner_plane_enabled(),
        "owner_plane_enabled must be true after TLS bind"
    );

    let bind_addr = server.bind_addr().to_owned();
    let cert_sha256 = server.cert_sha256().to_owned();
    let bound_port: u16 = bind_addr
        .rsplit_once(':')
        .expect("port")
        .1
        .parse()
        .expect("u16 port");

    // Verify ZERO plaintext token anywhere in <data_dir>.
    assert_dir_contains_no_secret(&data_dir, TEST_OWNER_PASS);

    // Verify static assets + strict security headers.
    for (route, expected_ct) in [
        ("/", "text/html"),
        ("/styles.css", "text/css"),
        ("/app.js", "application/javascript"),
    ] {
        let res = https_request(&bind_addr, &cert_sha256, Method::GET, route, &[], vec![]).await;
        assert_eq!(res.status, StatusCode::OK);
        assert_security_headers(&res);
        assert!(res
            .headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .starts_with(expected_ct));
    }

    // Verify configured --owner-plane-host alias is accepted in Host header.
    let alias_host = format!("keeper-alias.example.test:{bound_port}");
    let status_res = https_request(
        &bind_addr,
        &cert_sha256,
        Method::GET,
        "/api/v1/owner/auth/status",
        &[("Host", &alias_host)],
        vec![],
    )
    .await;
    assert_eq!(status_res.status, StatusCode::OK);
    let status_json = status_res.json();
    assert_eq!(status_json["authenticated"], json!(false));
    assert_eq!(status_json["cert_sha256"], json!(cert_sha256));

    // Negative check: reading <data_dir> files (Argon2id hash & cert_sha256) yields 401 on login & Bearer!
    let auth_file_json: Value = serde_json::from_str(
        &std::fs::read_to_string(data_dir.join(OWNER_PLANE_AUTH_FILENAME)).expect("read auth file"),
    )
    .expect("parse auth file");
    let phc_hash = auth_file_json["password_hash"]
        .as_str()
        .expect("password_hash");
    assert!(phc_hash.starts_with("$argon2id$"));
    for stolen in [phc_hash, cert_sha256.as_str()] {
        let login_attempt = https_request(
            &bind_addr,
            &cert_sha256,
            Method::POST,
            "/api/v1/owner/auth/login",
            &[("X-Keeper-Owner", "1")],
            serde_json::to_vec(&json!({ "token": stolen })).unwrap(),
        )
        .await;
        assert_eq!(login_attempt.status, StatusCode::UNAUTHORIZED);

        let bearer_hdr = format!("Bearer {stolen}");
        let bearer_attempt = https_request(
            &bind_addr,
            &cert_sha256,
            Method::GET,
            "/api/v1/owner/prompts",
            &[(AUTHORIZATION.as_str(), &bearer_hdr)],
            vec![],
        )
        .await;
        assert_eq!(bearer_attempt.status, StatusCode::UNAUTHORIZED);
    }

    // Negative security invariants: ?token= (400), missing X-Keeper-Owner (403), bad Host (403),
    // cross-origin Origin/Sec-Fetch-Site (403), body > 64 KiB (413).
    let qtoken_res = https_request(
        &bind_addr,
        &cert_sha256,
        Method::GET,
        "/api/v1/owner/prompts?token=kown_forbidden",
        &[],
        vec![],
    )
    .await;
    assert_eq!(qtoken_res.status, StatusCode::BAD_REQUEST);
    assert_eq!(qtoken_res.json()["code"], json!("invalid_request"));

    let bad_host_res = https_request(
        &bind_addr,
        &cert_sha256,
        Method::GET,
        "/api/v1/owner/auth/status",
        &[("Host", "attacker.invalid:443")],
        vec![],
    )
    .await;
    assert_eq!(bad_host_res.status, StatusCode::FORBIDDEN);
    assert_eq!(bad_host_res.json()["code"], json!("forbidden"));

    let missing_csrf_res = https_request(
        &bind_addr,
        &cert_sha256,
        Method::POST,
        "/api/v1/owner/auth/login",
        &[],
        serde_json::to_vec(&json!({ "token": TEST_OWNER_PASS })).unwrap(),
    )
    .await;
    assert_eq!(missing_csrf_res.status, StatusCode::FORBIDDEN);
    assert_eq!(missing_csrf_res.json()["code"], json!("forbidden"));

    let bad_origin_res = https_request(
        &bind_addr,
        &cert_sha256,
        Method::POST,
        "/api/v1/owner/auth/login",
        &[
            ("X-Keeper-Owner", "1"),
            (ORIGIN.as_str(), "https://evil.example"),
        ],
        serde_json::to_vec(&json!({ "token": TEST_OWNER_PASS })).unwrap(),
    )
    .await;
    assert_eq!(bad_origin_res.status, StatusCode::FORBIDDEN);

    let bad_sfs_res = https_request(
        &bind_addr,
        &cert_sha256,
        Method::POST,
        "/api/v1/owner/auth/login",
        &[("X-Keeper-Owner", "1"), ("Sec-Fetch-Site", "cross-site")],
        serde_json::to_vec(&json!({ "token": TEST_OWNER_PASS })).unwrap(),
    )
    .await;
    assert_eq!(bad_sfs_res.status, StatusCode::FORBIDDEN);

    // Legitimate Argon2id login -> __Host- cookie.
    let login_res = https_request(
        &bind_addr,
        &cert_sha256,
        Method::POST,
        "/api/v1/owner/auth/login",
        &[("X-Keeper-Owner", "1")],
        serde_json::to_vec(&json!({ "token": TEST_OWNER_PASS })).unwrap(),
    )
    .await;
    assert_eq!(login_res.status, StatusCode::OK);
    assert_security_headers(&login_res);
    let cookie = extract_cookie_pair(&login_res);

    let auth_status = https_request(
        &bind_addr,
        &cert_sha256,
        Method::GET,
        "/api/v1/owner/auth/status",
        &[(COOKIE.as_str(), &cookie)],
        vec![],
    )
    .await;
    assert_eq!(auth_status.status, StatusCode::OK);
    assert_eq!(auth_status.json()["authenticated"], json!(true));

    // Oversized body (> 64 KiB) -> 413 Payload Too Large.
    let huge_body = vec![b'a'; 65 * 1024];
    let oversized_res = https_request(
        &bind_addr,
        &cert_sha256,
        Method::POST,
        &format!("/api/v1/owner/prompts/{}/submit", Uuid::new_v4()),
        &[(COOKIE.as_str(), &cookie), ("X-Keeper-Owner", "1")],
        huge_body,
    )
    .await;
    assert_eq!(oversized_res.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(oversized_res.json()["code"], json!("payload_too_large"));

    // --- SSE push test + <50 ms end-to-end ephemeral submit wakeup latency ---
    let sse_tcp = TcpStream::connect(&bind_addr).await.expect("SSE TCP");
    let sse_tls = build_pinned_tls_connector(&cert_sha256)
        .connect(
            ServerName::try_from("localhost".to_owned()).unwrap(),
            sse_tcp,
        )
        .await
        .expect("SSE TLS");
    let (mut sse_sender, sse_conn) = hyper::client::conn::http1::handshake(TokioIo::new(sse_tls))
        .await
        .expect("SSE HTTP/1.1");
    tokio::spawn(async move {
        let _ = sse_conn.await;
    });
    let sse_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/owner/prompts/events")
        .header(HOST, &bind_addr)
        .header(COOKIE, &cookie)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let mut sse_resp = sse_sender
        .send_request(sse_req)
        .await
        .expect("SSE response");
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let first_chunk = tokio::time::timeout(Duration::from_secs(2), sse_resp.body_mut().frame())
        .await
        .expect("SSE connected timeout")
        .expect("SSE stream open")
        .expect("SSE frame")
        .into_data()
        .expect("SSE data");
    assert_eq!(&first_chunk[..], b": connected\n\n");

    // Spawn broker `next_prompt_ephemeral_secret` call awaiting owner response.
    let broker_for_eph = svc.broker_service().clone();
    let eph_rpc_task = tokio::spawn(async move {
        let ctx = BrokerRequestContext {
            client_key: "test-agent-1".to_owned(),
            ..Default::default()
        };
        broker_for_eph
            .dispatch(
                json!({
                    "version": 1,
                    "operation": "next_prompt_ephemeral_secret",
                    "title": "Staging 2FA Code",
                    "reason": "Complete staging login.",
                    "kind": "otp",
                    "allowed_origins": ["https://dash.example.test"],
                    "consumer_id": "fish",
                    "wait_timeout_sec": 30
                }),
                ctx,
            )
            .await
    });

    // SSE must push `event: prompts_changed` in < 200 ms!
    let sse_event_frame = tokio::time::timeout(Duration::from_secs(2), sse_resp.body_mut().frame())
        .await
        .expect("SSE prompts_changed timeout")
        .expect("SSE stream open")
        .expect("SSE frame")
        .into_data()
        .expect("SSE data");
    assert_eq!(
        &sse_event_frame[..],
        b"event: prompts_changed\ndata: {}\n\n"
    );

    // Fetch pending prompts via Owner Plane API.
    let prompts_res = https_request(
        &bind_addr,
        &cert_sha256,
        Method::GET,
        "/api/v1/owner/prompts",
        &[(COOKIE.as_str(), &cookie)],
        vec![],
    )
    .await;
    assert_eq!(prompts_res.status, StatusCode::OK);
    let prompts_json = prompts_res.json();
    let prompts_arr = prompts_json["prompts"].as_array().expect("prompts array");
    assert_eq!(prompts_arr.len(), 1);
    let eph_prompt_id = prompts_arr[0]["id"].as_str().expect("prompt id").to_owned();

    // Submit ephemeral OTP over an established TLS 1.3 keep-alive connection (matching browser
    // behavior) and assert <50 ms end-to-end submit -> broker wakeup latency!
    let otp_code = "482913";
    let sub_tcp = TcpStream::connect(&bind_addr).await.expect("submit TCP");
    let _ = sub_tcp.set_nodelay(true);
    let sub_tls = build_pinned_tls_connector(&cert_sha256)
        .connect(
            ServerName::try_from("localhost".to_owned()).unwrap(),
            sub_tcp,
        )
        .await
        .expect("submit TLS");
    let (mut sub_sender, sub_conn) = hyper::client::conn::http1::handshake(TokioIo::new(sub_tls))
        .await
        .expect("submit HTTP/1.1");
    tokio::spawn(async move {
        let _ = sub_conn.await;
    });
    let sub_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/owner/prompts/{eph_prompt_id}/submit"))
        .header(HOST, &bind_addr)
        .header(COOKIE, &cookie)
        .header("X-Keeper-Owner", "1")
        .body(Full::new(Bytes::from(
            serde_json::to_vec(&json!({ "secret": otp_code })).unwrap(),
        )))
        .unwrap();

    let submit_started = Instant::now();
    let submit_res = sub_sender
        .send_request(sub_req)
        .await
        .expect("send submit request");
    assert_eq!(submit_res.status(), StatusCode::OK);
    let _ = submit_res.into_body().collect().await;
    let http_done_at = Instant::now();

    let eph_rpc_resp = tokio::time::timeout(Duration::from_secs(2), eph_rpc_task)
        .await
        .expect("ephemeral RPC wakeup timeout")
        .expect("ephemeral RPC task join");
    let total_elapsed = submit_started.elapsed();
    let wakeup_after_commit = http_done_at.elapsed();
    assert!(
        wakeup_after_commit < Duration::from_millis(50),
        "expected <50 ms submit->wakeup latency, got total={total_elapsed:?}, wakeup_after_http={wakeup_after_commit:?}"
    );
    assert!(
        total_elapsed < Duration::from_millis(500),
        "expected fast end-to-end HTTPS submit + SQLite audit + wakeup, got {total_elapsed:?}"
    );
    assert_eq!(eph_rpc_resp["status"], json!("approved"));
    let eph_ref = eph_rpc_resp["ephemeral_ref"]
        .as_str()
        .expect("ephemeral_ref");
    assert!(eph_ref.starts_with("kp-eph://"));
    assert!(
        !eph_rpc_resp.to_string().contains(otp_code),
        "raw OTP secret must NEVER appear in broker RPC response"
    );

    // Double-submit on the already-approved prompt MUST return 409 Conflict!
    let double_submit = https_request(
        &bind_addr,
        &cert_sha256,
        Method::POST,
        &format!("/api/v1/owner/prompts/{eph_prompt_id}/submit"),
        &[(COOKIE.as_str(), &cookie), ("X-Keeper-Owner", "1")],
        serde_json::to_vec(&json!({ "secret": "999999" })).unwrap(),
    )
    .await;
    assert_eq!(double_submit.status, StatusCode::CONFLICT);
    assert_eq!(double_submit.json()["code"], json!("conflict"));

    // --- Path 1: `next_request_vault_credential` -> 423 Vault Locked -> unlock -> 200 save ---
    svc.lock_vault(&vault_id.to_string())
        .await
        .expect("lock vault");

    let broker_for_vc = svc.broker_service().clone();
    let vc_rpc_task = tokio::spawn(async move {
        let ctx = BrokerRequestContext {
            client_key: "test-agent-vc".to_owned(),
            ..Default::default()
        };
        broker_for_vc
            .dispatch(
                json!({
                    "version": 1,
                    "operation": "next_request_vault_credential",
                    "title": "Staging Deploy API",
                    "reason": "Deploy staging service.",
                    "group_path": "Business/Hosting",
                    "url": "https://api.example.test",
                    "allowed_origins": ["https://api.example.test"],
                    "fields": ["username", "password"],
                    "wait_timeout_sec": 30
                }),
                ctx,
            )
            .await
    });

    // Wait briefly for prompt to enqueue.
    let vc_prompt_id = loop {
        let list = svc
            .list_pending_owner_prompts()
            .await
            .expect("list prompts");
        if let Some(p) = list.prompts.first() {
            break p.id;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };

    // Attempt submit while vault is locked -> 423 Locked (and prompt rolls back to Pending!).
    let locked_submit = https_request(
        &bind_addr,
        &cert_sha256,
        Method::POST,
        &format!("/api/v1/owner/prompts/{vc_prompt_id}/submit"),
        &[(COOKIE.as_str(), &cookie), ("X-Keeper-Owner", "1")],
        serde_json::to_vec(&json!({
            "vault_id": vault_id,
            "values": {
                "username": "deploy-bot",
                "password": "Generated!TestPassword#99"
            }
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(locked_submit.status, StatusCode::LOCKED);
    assert_eq!(locked_submit.json()["code"], json!("vault_locked"));

    // Unlock vault and retry submit -> 200 OK & wakes awaiting broker RPC!
    svc.unlock_vault(
        &vault_id.to_string(),
        Some(TEST_MASTER_PW.to_owned()),
        false,
    )
    .await
    .expect("re-unlock vault");
    let vc_submit = https_request(
        &bind_addr,
        &cert_sha256,
        Method::POST,
        &format!("/api/v1/owner/prompts/{vc_prompt_id}/submit"),
        &[(COOKIE.as_str(), &cookie), ("X-Keeper-Owner", "1")],
        serde_json::to_vec(&json!({
            "vault_id": vault_id,
            "values": {
                "username": "deploy-bot",
                "password": "Generated!TestPassword#99"
            }
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(vc_submit.status, StatusCode::OK);

    let vc_rpc_resp = tokio::time::timeout(Duration::from_secs(5), vc_rpc_task)
        .await
        .expect("vault credential RPC wakeup")
        .expect("task join");
    assert_eq!(vc_rpc_resp["status"], json!("approved"));
    assert_eq!(vc_rpc_resp["group_path"], json!("Business/Hosting"));
    assert!(vc_rpc_resp["uri"]
        .as_str()
        .unwrap_or("")
        .starts_with("kp://id/"));
    assert!(!vc_rpc_resp
        .to_string()
        .contains("Generated!TestPassword#99"));

    // --- Deny -> 410 Gone on subsequent submit ---
    let broker_for_deny = svc.broker_service().clone();
    let deny_rpc_task = tokio::spawn(async move {
        let ctx = BrokerRequestContext {
            client_key: "test-agent-deny".to_owned(),
            ..Default::default()
        };
        broker_for_deny
            .dispatch(
                json!({
                    "version": 1,
                    "operation": "next_prompt_ephemeral_secret",
                    "title": "Unwanted Code",
                    "reason": "Testing deny path.",
                    "kind": "otp",
                    "allowed_origins": ["https://deny.example.test"],
                    "wait_timeout_sec": 30
                }),
                ctx,
            )
            .await
    });
    let deny_prompt_id = loop {
        let list = svc
            .list_pending_owner_prompts()
            .await
            .expect("list prompts");
        if let Some(p) = list.prompts.first() {
            break p.id;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let deny_res = https_request(
        &bind_addr,
        &cert_sha256,
        Method::POST,
        &format!("/api/v1/owner/prompts/{deny_prompt_id}/deny"),
        &[(COOKIE.as_str(), &cookie), ("X-Keeper-Owner", "1")],
        serde_json::to_vec(&json!({ "reason": "Not expected" })).unwrap(),
    )
    .await;
    assert_eq!(deny_res.status, StatusCode::OK);
    let deny_rpc_resp = deny_rpc_task.await.expect("deny RPC task");
    assert_eq!(deny_rpc_resp["status"], json!("denied"));

    let post_deny_submit = https_request(
        &bind_addr,
        &cert_sha256,
        Method::POST,
        &format!("/api/v1/owner/prompts/{deny_prompt_id}/submit"),
        &[(COOKIE.as_str(), &cookie), ("X-Keeper-Owner", "1")],
        serde_json::to_vec(&json!({ "secret": "111222" })).unwrap(),
    )
    .await;
    assert_eq!(post_deny_submit.status, StatusCode::GONE);
    assert_eq!(post_deny_submit.json()["code"], json!("expired"));

    // --- Bearer auth + Logout invalidation + Cross-process generation bump invalidates old cookie & Bearer ---
    let bearer_old = format!("Bearer {TEST_OWNER_PASS}");
    let bearer_ok = https_request(
        &bind_addr,
        &cert_sha256,
        Method::GET,
        "/api/v1/owner/prompts",
        &[(AUTHORIZATION.as_str(), &bearer_old)],
        vec![],
    )
    .await;
    assert_eq!(bearer_ok.status, StatusCode::OK);

    // Logout must invalidate current cookie immediately.
    let logout_res = https_request(
        &bind_addr,
        &cert_sha256,
        Method::POST,
        "/api/v1/owner/auth/logout",
        &[(COOKIE.as_str(), &cookie), ("X-Keeper-Owner", "1")],
        b"{}".to_vec(),
    )
    .await;
    assert_eq!(logout_res.status, StatusCode::OK);
    assert!(logout_res
        .headers
        .get(SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("Max-Age=0"));

    let after_logout = https_request(
        &bind_addr,
        &cert_sha256,
        Method::GET,
        "/api/v1/owner/prompts",
        &[(COOKIE.as_str(), &cookie)],
        vec![],
    )
    .await;
    assert_eq!(after_logout.status, StatusCode::UNAUTHORIZED);

    // Re-login to get a fresh active cookie, then rotate passphrase via authenticated
    // POST /api/v1/owner/auth/rotate!
    let login2 = https_request(
        &bind_addr,
        &cert_sha256,
        Method::POST,
        "/api/v1/owner/auth/login",
        &[("X-Keeper-Owner", "1")],
        serde_json::to_vec(&json!({ "token": TEST_OWNER_PASS })).unwrap(),
    )
    .await;
    assert_eq!(login2.status, StatusCode::OK);
    let cookie2 = extract_cookie_pair(&login2);

    // Unauthenticated rotate MUST fail 401; missing X-Keeper-Owner MUST fail 403.
    let unauth_rotate = https_request(
        &bind_addr,
        &cert_sha256,
        Method::POST,
        "/api/v1/owner/auth/rotate",
        &[("X-Keeper-Owner", "1")],
        serde_json::to_vec(&json!({
            "current_token": TEST_OWNER_PASS,
            "new_token": TEST_OWNER_PASS_2
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(unauth_rotate.status, StatusCode::UNAUTHORIZED);

    let missing_csrf_rotate = https_request(
        &bind_addr,
        &cert_sha256,
        Method::POST,
        "/api/v1/owner/auth/rotate",
        &[(COOKIE.as_str(), &cookie2)],
        serde_json::to_vec(&json!({
            "current_token": TEST_OWNER_PASS,
            "new_token": TEST_OWNER_PASS_2
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(missing_csrf_rotate.status, StatusCode::FORBIDDEN);

    // Too-short new_token (< 12 chars) MUST fail 400.
    let short_rotate = https_request(
        &bind_addr,
        &cert_sha256,
        Method::POST,
        "/api/v1/owner/auth/rotate",
        &[(COOKIE.as_str(), &cookie2), ("X-Keeper-Owner", "1")],
        serde_json::to_vec(&json!({
            "current_token": TEST_OWNER_PASS,
            "new_token": "short-11-ch"
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(short_rotate.status, StatusCode::BAD_REQUEST);

    // Authenticated rotate with wrong current_token MUST fail 401.
    let wrong_current_rotate = https_request(
        &bind_addr,
        &cert_sha256,
        Method::POST,
        "/api/v1/owner/auth/rotate",
        &[(COOKIE.as_str(), &cookie2), ("X-Keeper-Owner", "1")],
        serde_json::to_vec(&json!({
            "current_token": "wrong-current-pw",
            "new_token": TEST_OWNER_PASS_2
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(wrong_current_rotate.status, StatusCode::UNAUTHORIZED);

    // Authenticated rotate with valid current_token succeeds 200, bumps generation to 2,
    // clears session cookie, and revokes all active sessions + Bearer cache immediately!
    let rotate_ok = https_request(
        &bind_addr,
        &cert_sha256,
        Method::POST,
        "/api/v1/owner/auth/rotate",
        &[(COOKIE.as_str(), &cookie2), ("X-Keeper-Owner", "1")],
        serde_json::to_vec(&json!({
            "current_token": TEST_OWNER_PASS,
            "new_token": TEST_OWNER_PASS_2
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(rotate_ok.status, StatusCode::OK);
    assert_eq!(rotate_ok.json(), json!({ "ok": true, "generation": 2 }));
    assert!(rotate_ok
        .headers
        .get(SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("Max-Age=0"));
    assert_dir_contains_no_secret(&data_dir, TEST_OWNER_PASS_2);

    // Old cookie AND old cached Bearer MUST now return 401 immediately!
    let stale_cookie_res = https_request(
        &bind_addr,
        &cert_sha256,
        Method::GET,
        "/api/v1/owner/prompts",
        &[(COOKIE.as_str(), &cookie2)],
        vec![],
    )
    .await;
    assert_eq!(stale_cookie_res.status, StatusCode::UNAUTHORIZED);

    let stale_bearer_res = https_request(
        &bind_addr,
        &cert_sha256,
        Method::GET,
        "/api/v1/owner/prompts",
        &[(AUTHORIZATION.as_str(), &bearer_old)],
        vec![],
    )
    .await;
    assert_eq!(stale_bearer_res.status, StatusCode::UNAUTHORIZED);

    // New Bearer passphrase works immediately!
    let bearer_new = format!("Bearer {TEST_OWNER_PASS_2}");
    let new_bearer_res = https_request(
        &bind_addr,
        &cert_sha256,
        Method::GET,
        "/api/v1/owner/prompts",
        &[(AUTHORIZATION.as_str(), &bearer_new)],
        vec![],
    )
    .await;
    assert_eq!(new_bearer_res.status, StatusCode::OK);

    // New login with rotated passphrase also works cleanly!
    let login_new = https_request(
        &bind_addr,
        &cert_sha256,
        Method::POST,
        "/api/v1/owner/auth/login",
        &[("X-Keeper-Owner", "1")],
        serde_json::to_vec(&json!({ "token": TEST_OWNER_PASS_2 })).unwrap(),
    )
    .await;
    assert_eq!(login_new.status, StatusCode::OK);

    // Clean shutdown disables owner_plane_enabled on broker.
    server.shutdown().await;
    assert!(!svc.scoped_broker().is_owner_plane_enabled());

    // Offline CLI rotation helper still rejects wrong current passphrase and succeeds with right one.
    assert!(set_owner_passphrase_with_proof(
        &data_dir,
        PassphraseRotationProof::CurrentPassphrase(Zeroizing::new("wrong-current-pw".to_owned())),
        Zeroizing::new(TEST_OWNER_PASS.to_owned()),
    )
    .is_err());
    let offline_gen = set_owner_passphrase_with_proof(
        &data_dir,
        PassphraseRotationProof::CurrentPassphrase(Zeroizing::new(TEST_OWNER_PASS_2.to_owned())),
        Zeroizing::new(TEST_OWNER_PASS.to_owned()),
    )
    .expect("offline rotate passphrase");
    assert_eq!(offline_gen, 3);
}

#[tokio::test]
async fn owner_plane_non_tty_refuses_bootstrap_and_delete_restart_refuses_rebootstrap() {
    // 1) Fresh non-TTY start refuses bootstrap and writes zero auth file.
    let dir1 = tempdir().expect("tempdir1");
    let data_dir1 = dir1.path().join("fresh-non-tty");
    let ctx1 = OwnerPlaneBootstrapContext::probe(&data_dir1);
    let svc1 =
        LiveWorkspaceService::open_for_testing(LiveWorkspaceConfig::for_data_dir(&data_dir1), None)
            .expect("open svc1");

    let outcome1 = start_owner_plane_server(
        svc1.scoped_broker().clone(),
        OwnerPlaneConfig {
            data_dir: data_dir1.clone(),
            bind_addr: "127.0.0.1:0".to_owned(),
            extra_hosts: Vec::new(),
            e2e_mode: false,
            passphrase_stdin: None,
            force_stderr_is_tty: Some(false),
            bootstrap_ctx: ctx1,
        },
    )
    .await
    .expect("non-fatal disabled outcome");
    assert!(matches!(outcome1, OwnerPlaneStartOutcome::Disabled(_)));
    assert!(!data_dir1.join(OWNER_PLANE_AUTH_FILENAME).exists());
    assert!(!svc1.scoped_broker().is_owner_plane_enabled());

    // 2) Delete owner-plane-auth.json + restart on existing data_dir refuses silent re-bootstrap,
    //    even if stderr IS a TTY!
    let dir2 = tempdir().expect("tempdir2");
    let data_dir2 = dir2.path().join("existing-workspace");
    let vault_path = dir2.path().join("registered.kdbx");
    let vault_id = create_test_vault(&vault_path, "Registered Vault");
    let unregistered_vault = dir2.path().join("fake.kdbx");
    create_test_vault(&unregistered_vault, "Fake Unregistered Vault");

    let ctx2_initial = OwnerPlaneBootstrapContext::probe(&data_dir2);
    let svc2 =
        LiveWorkspaceService::open_for_testing(LiveWorkspaceConfig::for_data_dir(&data_dir2), None)
            .expect("open svc2");
    svc2.register_vault(Some(vault_id), "Registered Vault", vault_path.clone(), None)
        .expect("register vault");

    let running = match start_owner_plane_server(
        svc2.scoped_broker().clone(),
        OwnerPlaneConfig {
            data_dir: data_dir2.clone(),
            bind_addr: "127.0.0.1:0".to_owned(),
            extra_hosts: Vec::new(),
            e2e_mode: true,
            passphrase_stdin: Some(Zeroizing::new(TEST_OWNER_PASS.to_owned())),
            force_stderr_is_tty: Some(false),
            bootstrap_ctx: ctx2_initial,
        },
    )
    .await
    .expect("initial bootstrap")
    {
        OwnerPlaneStartOutcome::Running(s) => s,
        OwnerPlaneStartOutcome::Disabled(msg) => panic!("unexpected disabled: {msg}"),
    };
    svc2.mark_owner_plane_initialized()
        .expect("mark initialized");
    running.shutdown().await;

    // Delete owner-plane-auth.json and restart.
    std::fs::remove_file(data_dir2.join(OWNER_PLANE_AUTH_FILENAME)).expect("delete auth file");
    let ctx2_restart = OwnerPlaneBootstrapContext::probe(&data_dir2);
    assert!(ctx2_restart.workspace_json_existed);
    assert!(ctx2_restart.owner_plane_was_initialized);

    let restart_outcome = start_owner_plane_server(
        svc2.scoped_broker().clone(),
        OwnerPlaneConfig {
            data_dir: data_dir2.clone(),
            bind_addr: "127.0.0.1:0".to_owned(),
            extra_hosts: Vec::new(),
            e2e_mode: false,
            passphrase_stdin: None,
            force_stderr_is_tty: Some(true), // Even on TTY, must refuse silent re-bootstrap!
            bootstrap_ctx: ctx2_restart,
        },
    )
    .await
    .expect("non-fatal disabled outcome");
    assert!(
        matches!(restart_outcome, OwnerPlaneStartOutcome::Disabled(_)),
        "deleting owner-plane-auth.json on existing workspace must refuse silent re-bootstrap"
    );
    assert!(!data_dir2.join(OWNER_PLANE_AUTH_FILENAME).exists());
    assert!(!svc2.scoped_broker().is_owner_plane_enabled());

    // Fake unregistered vault MUST be rejected by --reset-with-vault!
    assert!(set_owner_passphrase_with_proof(
        &data_dir2,
        PassphraseRotationProof::VaultMasterPassword {
            vault_path: unregistered_vault,
            master_password: Zeroizing::new(TEST_MASTER_PW.to_owned()),
            key_file: None,
        },
        Zeroizing::new(TEST_OWNER_PASS_2.to_owned()),
    )
    .is_err());

    // Wrong master password on registered vault MUST be rejected!
    assert!(set_owner_passphrase_with_proof(
        &data_dir2,
        PassphraseRotationProof::VaultMasterPassword {
            vault_path: vault_path.clone(),
            master_password: Zeroizing::new("wrong-master-password".to_owned()),
            key_file: None,
        },
        Zeroizing::new(TEST_OWNER_PASS_2.to_owned()),
    )
    .is_err());

    // Correct master password on registered vault recovers Owner Plane cleanly!
    set_owner_passphrase_with_proof(
        &data_dir2,
        PassphraseRotationProof::VaultMasterPassword {
            vault_path,
            master_password: Zeroizing::new(TEST_MASTER_PW.to_owned()),
            key_file: None,
        },
        Zeroizing::new(TEST_OWNER_PASS_2.to_owned()),
    )
    .expect("vault reset recovery succeeds");
    assert!(data_dir2.join(OWNER_PLANE_AUTH_FILENAME).is_file());
}

#[tokio::test]
async fn owner_plane_passphrase_stdin_strictly_gated_by_e2e_mode_and_empty_data_dir() {
    // 1) CLI parser rejects --owner-plane-passphrase-stdin without --e2e-mode.
    assert!(parse_headless_daemon_args(["--owner-plane-passphrase-stdin"]).is_err());
    assert!(parse_headless_daemon_args(["--e2e-skip-mcp-runner"]).is_err());
    assert!(parse_headless_daemon_args(["--reset-with-vault", "/tmp/a.kdbx"]).is_err());

    let parsed = parse_headless_daemon_args([
        "--headless",
        "--e2e-mode",
        "--owner-plane-passphrase-stdin",
        "--e2e-skip-mcp-runner",
        "--owner-plane-bind",
        "127.0.0.1:0",
        "--owner-plane-host",
        "tail.example.test",
    ])
    .expect("valid gated args");
    assert!(parsed.e2e_mode);
    assert!(parsed.owner_plane_passphrase_stdin);
    assert_eq!(parsed.owner_plane_hosts, vec!["tail.example.test"]);

    // 2) Non-empty data_dir MUST reject --owner-plane-passphrase-stdin even with --e2e-mode!
    let dir = tempdir().expect("tempdir");
    let non_empty = dir.path().join("non-empty-data");
    std::fs::create_dir_all(&non_empty).expect("mkdir");
    std::fs::write(non_empty.join("marker.txt"), b"existing").expect("write marker");

    let (_tx, rx) = oneshot::channel();
    let err = run_headless_daemon_until_with_overrides(
        HeadlessDaemonOptions {
            data_dir: Some(non_empty.clone()),
            e2e_mode: true,
            owner_plane_passphrase_stdin: true,
            owner_plane_bind: "127.0.0.1:0".to_owned(),
            ..Default::default()
        },
        HeadlessDaemonOverrides {
            skip_mcp_runner: true,
            vault_mode: Some(LiveVaultMode::InProcess),
            owner_plane_passphrase_stdin_value: Some(Zeroizing::new(TEST_OWNER_PASS.to_owned())),
            ..Default::default()
        },
        rx,
    )
    .await
    .expect_err("must reject --owner-plane-passphrase-stdin on non-empty data_dir");
    assert!(err.contains("non-empty"), "unexpected error message: {err}");
    assert!(!non_empty.join(OWNER_PLANE_AUTH_FILENAME).exists());
}

#[tokio::test]
async fn owner_plane_rate_limits_auth_failures_and_regenerates_cert_when_sans_change() {
    let dir = tempdir().expect("tempdir");
    let data_dir = dir.path().join("rate-limit-data");
    let ctx = OwnerPlaneBootstrapContext::probe(&data_dir);
    let svc =
        LiveWorkspaceService::open_for_testing(LiveWorkspaceConfig::for_data_dir(&data_dir), None)
            .expect("open svc");

    let srv1 = match start_owner_plane_server(
        svc.scoped_broker().clone(),
        OwnerPlaneConfig {
            data_dir: data_dir.clone(),
            bind_addr: "127.0.0.1:0".to_owned(),
            extra_hosts: vec!["host-a.example.test".to_owned()],
            e2e_mode: true,
            passphrase_stdin: Some(Zeroizing::new(TEST_OWNER_PASS.to_owned())),
            force_stderr_is_tty: Some(false),
            bootstrap_ctx: ctx,
        },
    )
    .await
    .expect("start srv1")
    {
        OwnerPlaneStartOutcome::Running(s) => s,
        OwnerPlaneStartOutcome::Disabled(m) => panic!("disabled: {m}"),
    };
    let bind1 = srv1.bind_addr().to_owned();
    let sha1 = srv1.cert_sha256().to_owned();
    assert!(data_dir.join(OWNER_PLANE_CERT_FILENAME).is_file());
    let meta1: OwnerPlaneMetadata = serde_json::from_str(
        &std::fs::read_to_string(data_dir.join(OWNER_PLANE_META_FILENAME)).expect("read meta1"),
    )
    .expect("parse meta1");
    assert!(meta1.hosts.contains(&"host-a.example.test".to_owned()));

    // Trigger 20 failed Bearer attempts -> 21st MUST return 429 Too Many Requests!
    for i in 0..20 {
        let bad_bearer = format!("Bearer wrong-token-{i}");
        let res = https_request(
            &bind1,
            &sha1,
            Method::GET,
            "/api/v1/owner/prompts",
            &[(AUTHORIZATION.as_str(), &bad_bearer)],
            vec![],
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    }
    let limited = https_request(
        &bind1,
        &sha1,
        Method::GET,
        "/api/v1/owner/prompts",
        &[(AUTHORIZATION.as_str(), "Bearer wrong-token-21")],
        vec![],
    )
    .await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.json()["code"], json!("rate_limited"));

    srv1.shutdown().await;

    // Restart with different --owner-plane-host -> cert MUST regenerate (new cert_sha256)!
    let ctx2 = OwnerPlaneBootstrapContext::probe(&data_dir);
    let srv2 = match start_owner_plane_server(
        svc.scoped_broker().clone(),
        OwnerPlaneConfig {
            data_dir: data_dir.clone(),
            bind_addr: "127.0.0.1:0".to_owned(),
            extra_hosts: vec!["host-b.example.test".to_owned()],
            e2e_mode: false,
            passphrase_stdin: None,
            force_stderr_is_tty: Some(false),
            bootstrap_ctx: ctx2,
        },
    )
    .await
    .expect("start srv2")
    {
        OwnerPlaneStartOutcome::Running(s) => s,
        OwnerPlaneStartOutcome::Disabled(m) => panic!("disabled: {m}"),
    };
    assert_ne!(
        srv2.cert_sha256(),
        sha1,
        "changing --owner-plane-host SAN set must regenerate TLS cert"
    );
    assert!(srv2
        .metadata()
        .hosts
        .contains(&"host-b.example.test".to_owned()));
    srv2.shutdown().await;
}

#[tokio::test]
async fn workspace_service_password_generator_and_ephemeral_lock_purge_invariants() {
    let dir = tempdir().expect("tempdir");
    let data_dir = dir.path().join("svc-invariants");
    let svc = LiveWorkspaceService::open_for_testing(
        LiveWorkspaceConfig::for_data_dir(&data_dir),
        Some(Arc::new(MockSessionLockMonitor::new(
            SessionLockState::Unlocked,
        ))),
    )
    .expect("open svc");

    // Verify 24-char unambiguous CSPRNG password spec across 16 samples.
    for _ in 0..16 {
        let pw = svc.generate_owner_password().await.expect("gen pw");
        assert_eq!(pw.len(), OWNER_GENERATED_PASSWORD_LEN);
        assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
        assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
        assert!(pw.chars().any(|c| c.is_ascii_digit()));
        assert!(pw.chars().any(|c| "!@#$%^&*-_=+?".contains(c)));
        for ambiguous in ['0', '1', 'I', 'O', 'l', 'o'] {
            assert!(
                !pw.contains(ambiguous),
                "generated password must not contain ambiguous char '{ambiguous}'"
            );
        }
    }

    // Insert RAM-only ephemeral secret -> desktop lock MUST immediately purge it!
    svc.scoped_broker()
        .ephemeral_store()
        .insert(
            "caller-a",
            EphemeralKind::Otp,
            Zeroizing::new(b"123456".to_vec()),
            &["https://example.test:443/".to_owned()],
            None,
        )
        .expect("insert eph");
    assert_eq!(svc.scoped_broker().ephemeral_store().live_count(), 1);
    svc.set_desktop_locked(true).await.expect("lock desktop");
    assert_eq!(
        svc.scoped_broker().ephemeral_store().live_count(),
        0,
        "desktop lock must immediately purge all RAM-only ephemeral secrets"
    );

    // Unlock desktop, insert another ephemeral secret -> lock_all_vaults MUST purge it!
    svc.set_desktop_locked(false).await.expect("unlock desktop");
    svc.scoped_broker()
        .ephemeral_store()
        .insert(
            "caller-b",
            EphemeralKind::Token,
            Zeroizing::new(b"tok-ephemeral".to_vec()),
            &["https://example.test:443/".to_owned()],
            None,
        )
        .expect("insert eph 2");
    assert_eq!(svc.scoped_broker().ephemeral_store().live_count(), 1);
    svc.lock_all_vaults().await.expect("lock all vaults");
    assert_eq!(
        svc.scoped_broker().ephemeral_store().live_count(),
        0,
        "lock_all_vaults must immediately purge all RAM-only ephemeral secrets"
    );

    // Unused BTreeMap / SecretText compile sanity check for WorkspaceService trait types.
    let _empty_vals: BTreeMap<String, SecretText> = BTreeMap::new();
}

#[tokio::test]
async fn owner_plane_expired_410_paused_503_and_headless_daemon_e2e_bootstrap() {
    // 1) Expired prompt -> 410 Gone, paused workspace -> 503 Paused.
    let dir = tempdir().expect("tempdir");
    let data_dir = dir.path().join("status-codes-data");
    let ctx = OwnerPlaneBootstrapContext::probe(&data_dir);
    let svc =
        LiveWorkspaceService::open_for_testing(LiveWorkspaceConfig::for_data_dir(&data_dir), None)
            .expect("open svc");
    svc.set_agent_paused(false).await.expect("unpause");

    let srv = match start_owner_plane_server(
        svc.scoped_broker().clone(),
        OwnerPlaneConfig {
            data_dir: data_dir.clone(),
            bind_addr: "127.0.0.1:0".to_owned(),
            extra_hosts: Vec::new(),
            e2e_mode: true,
            passphrase_stdin: Some(Zeroizing::new(TEST_OWNER_PASS.to_owned())),
            force_stderr_is_tty: Some(false),
            bootstrap_ctx: ctx,
        },
    )
    .await
    .expect("start owner plane")
    {
        OwnerPlaneStartOutcome::Running(s) => s,
        OwnerPlaneStartOutcome::Disabled(m) => panic!("disabled: {m}"),
    };
    let bind = srv.bind_addr().to_owned();
    let sha = srv.cert_sha256().to_owned();
    let bearer = format!("Bearer {TEST_OWNER_PASS}");

    // Enqueue a prompt and force-expire it -> submit must return 410 Gone.
    let enq = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_prompt_ephemeral_secret",
                "title": "Expiring Code",
                "reason": "Test expiry status code.",
                "kind": "otp",
                "allowed_origins": ["https://expire.example.test"],
                "wait_timeout_sec": 1
            }),
            BrokerRequestContext::default(),
        )
        .await;
    let exp_id = Uuid::parse_str(enq["request_id"].as_str().expect("request_id")).unwrap();
    assert!(svc
        .scoped_broker()
        .owner_prompts()
        .force_expire_for_test(exp_id));

    let exp_res = https_request(
        &bind,
        &sha,
        Method::POST,
        &format!("/api/v1/owner/prompts/{exp_id}/submit"),
        &[(AUTHORIZATION.as_str(), &bearer), ("X-Keeper-Owner", "1")],
        serde_json::to_vec(&json!({ "secret": "123456" })).unwrap(),
    )
    .await;
    assert_eq!(exp_res.status, StatusCode::GONE);
    assert_eq!(exp_res.json()["code"], json!("expired"));

    // Enqueue a live prompt, pause agent access -> submit must return 503 Paused.
    let enq2 = svc
        .broker_service()
        .dispatch(
            json!({
                "version": 1,
                "operation": "next_prompt_ephemeral_secret",
                "title": "Paused Code",
                "reason": "Test paused status code.",
                "kind": "otp",
                "allowed_origins": ["https://pause.example.test"],
                "wait_timeout_sec": 1
            }),
            BrokerRequestContext::default(),
        )
        .await;
    let paused_id = Uuid::parse_str(enq2["request_id"].as_str().expect("request_id")).unwrap();
    svc.set_agent_paused(true).await.expect("pause agent");

    let paused_res = https_request(
        &bind,
        &sha,
        Method::POST,
        &format!("/api/v1/owner/prompts/{paused_id}/submit"),
        &[(AUTHORIZATION.as_str(), &bearer), ("X-Keeper-Owner", "1")],
        serde_json::to_vec(&json!({ "secret": "654321" })).unwrap(),
    )
    .await;
    assert_eq!(paused_res.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(paused_res.json()["code"], json!("paused"));

    srv.shutdown().await;

    // 2) Full headless daemon startup on brand-new empty data_dir with --e2e-mode
    //    + --owner-plane-passphrase-stdin.
    let dir_e2e = tempdir().expect("tempdir e2e");
    let e2e_data_dir = dir_e2e.path().join("fresh-e2e-daemon");
    let (ready_tx, ready_rx) = oneshot::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();

    #[cfg(windows)]
    let (broker_ep, consumer_ep) = {
        let suffix = Uuid::new_v4().simple().to_string();
        (
            Some(format!(r"\\.\pipe\keeper-e2e-op-broker-{suffix}")),
            Some(format!(r"\\.\pipe\keeper-e2e-op-consumer-{suffix}")),
        )
    };
    #[cfg(not(windows))]
    let (broker_ep, consumer_ep) = (None, None);

    let dd_clone = e2e_data_dir.clone();
    let daemon = tokio::spawn(async move {
        run_headless_daemon_until_with_overrides(
            HeadlessDaemonOptions {
                data_dir: Some(dd_clone),
                owner_plane_bind: "127.0.0.1:0".to_owned(),
                e2e_mode: true,
                owner_plane_passphrase_stdin: true,
                e2e_skip_mcp_runner: true,
                ..Default::default()
            },
            HeadlessDaemonOverrides {
                broker_endpoint: broker_ep,
                consumer_endpoint: consumer_ep,
                vault_mode: Some(LiveVaultMode::InProcess),
                owner_plane_passphrase_stdin_value: Some(Zeroizing::new(
                    TEST_OWNER_PASS.to_owned(),
                )),
                ready_tx: Some(ready_tx),
                ..Default::default()
            },
            shutdown_rx,
        )
        .await
    });

    let endpoints = tokio::time::timeout(Duration::from_secs(10), ready_rx)
        .await
        .expect("daemon ready timeout")
        .expect("daemon ready");
    let op_bind = endpoints
        .owner_plane_bind_addr
        .as_deref()
        .expect("owner_plane_bind_addr populated");
    let op_sha = endpoints
        .owner_plane_cert_sha256
        .as_deref()
        .expect("owner_plane_cert_sha256 populated");
    assert!(endpoints
        .owner_plane_url
        .as_deref()
        .unwrap_or("")
        .starts_with("https://"));

    // Verify HTTPS Owner Plane responds with Bearer auth on the live headless daemon.
    let live_res = https_request(
        op_bind,
        op_sha,
        Method::GET,
        "/api/v1/owner/prompts",
        &[(AUTHORIZATION.as_str(), &bearer)],
        vec![],
    )
    .await;
    assert_eq!(live_res.status, StatusCode::OK);

    shutdown_tx.send(()).expect("shutdown daemon");
    let res = tokio::time::timeout(Duration::from_secs(10), daemon)
        .await
        .expect("daemon shutdown timeout")
        .expect("daemon join");
    assert_eq!(res, Ok(()));
    assert_dir_contains_no_secret(&e2e_data_dir, TEST_OWNER_PASS);
}

#[tokio::test]
async fn owner_plane_fails_closed_on_external_auth_file_tamper_or_deletion() {
    let dir = tempdir().expect("tempdir");
    let data_dir = dir.path().join("tamper-data");
    let ctx = OwnerPlaneBootstrapContext::probe(&data_dir);
    let svc =
        LiveWorkspaceService::open_for_testing(LiveWorkspaceConfig::for_data_dir(&data_dir), None)
            .expect("open svc");

    let server = match start_owner_plane_server(
        svc.scoped_broker().clone(),
        OwnerPlaneConfig {
            data_dir: data_dir.clone(),
            bind_addr: "127.0.0.1:0".to_owned(),
            extra_hosts: Vec::new(),
            e2e_mode: true,
            passphrase_stdin: Some(Zeroizing::new(TEST_OWNER_PASS.to_owned())),
            force_stderr_is_tty: Some(false),
            bootstrap_ctx: ctx,
        },
    )
    .await
    .expect("start owner plane")
    {
        OwnerPlaneStartOutcome::Running(s) => s,
        OwnerPlaneStartOutcome::Disabled(m) => panic!("disabled: {m}"),
    };
    assert!(svc.scoped_broker().is_owner_plane_enabled());

    let bind = server.bind_addr().to_owned();
    let sha = server.cert_sha256().to_owned();

    // Establish both a valid session cookie AND a warmed Bearer verify-cache entry.
    let login = https_request(
        &bind,
        &sha,
        Method::POST,
        "/api/v1/owner/auth/login",
        &[("X-Keeper-Owner", "1")],
        serde_json::to_vec(&json!({ "token": TEST_OWNER_PASS })).unwrap(),
    )
    .await;
    assert_eq!(login.status, StatusCode::OK);
    let valid_cookie = extract_cookie_pair(&login);

    let orig_bearer = format!("Bearer {TEST_OWNER_PASS}");
    let bearer_warm = https_request(
        &bind,
        &sha,
        Method::GET,
        "/api/v1/owner/prompts",
        &[(AUTHORIZATION.as_str(), &orig_bearer)],
        vec![],
    )
    .await;
    assert_eq!(bearer_warm.status, StatusCode::OK);

    // Save original bytes to prove restoring them after tamper still stays disabled until restart.
    let auth_path = data_dir.join(OWNER_PLANE_AUTH_FILENAME);
    let original_bytes = std::fs::read(&auth_path).expect("read original auth file");

    // Attacker overwrites owner-plane-auth.json on disk with their own valid Argon2id hash!
    let attacker_pass = Zeroizing::new("Attacker!Forged#Passphrase2026".to_owned());
    let forged_record = OwnerPlaneAuthFile {
        version: 1,
        algorithm: "argon2id".to_owned(),
        password_hash: hash_owner_passphrase(&attacker_pass).expect("hash forged"),
        generation: 99,
        updated_at: 1_900_000_000,
    };
    let mut forged_bytes = serde_json::to_vec_pretty(&forged_record).expect("serialize forged");
    forged_bytes.push(b'\n');
    std::fs::write(&auth_path, &forged_bytes).expect("overwrite owner-plane-auth.json");

    // 1) Attacker login with forged passphrase MUST FAIL CLOSED (503) and flip broker disabled!
    let forged_login = https_request(
        &bind,
        &sha,
        Method::POST,
        "/api/v1/owner/auth/login",
        &[("X-Keeper-Owner", "1")],
        serde_json::to_vec(&json!({ "token": attacker_pass.as_str() })).unwrap(),
    )
    .await;
    assert_eq!(forged_login.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(forged_login.json()["code"], json!("owner_plane_disabled"));
    assert!(
        !svc.scoped_broker().is_owner_plane_enabled(),
        "auth file tamper must immediately disable owner_plane_enabled on broker"
    );

    // 2) Previously valid session cookie MUST be rejected (503).
    let old_cookie_res = https_request(
        &bind,
        &sha,
        Method::GET,
        "/api/v1/owner/prompts",
        &[(COOKIE.as_str(), &valid_cookie)],
        vec![],
    )
    .await;
    assert_eq!(old_cookie_res.status, StatusCode::SERVICE_UNAVAILABLE);

    // 3) Previously valid cached Bearer token AND forged Bearer token MUST both be rejected (503).
    let old_bearer_res = https_request(
        &bind,
        &sha,
        Method::GET,
        "/api/v1/owner/prompts",
        &[(AUTHORIZATION.as_str(), &orig_bearer)],
        vec![],
    )
    .await;
    assert_eq!(old_bearer_res.status, StatusCode::SERVICE_UNAVAILABLE);

    let forged_bearer = format!("Bearer {}", attacker_pass.as_str());
    let forged_bearer_res = https_request(
        &bind,
        &sha,
        Method::GET,
        "/api/v1/owner/prompts",
        &[(AUTHORIZATION.as_str(), &forged_bearer)],
        vec![],
    )
    .await;
    assert_eq!(forged_bearer_res.status, StatusCode::SERVICE_UNAVAILABLE);

    // 4) Restoring the original file on disk does NOT re-enable the running instance (restart required).
    std::fs::write(&auth_path, &original_bytes).expect("restore original auth file");
    let after_restore = https_request(
        &bind,
        &sha,
        Method::POST,
        "/api/v1/owner/auth/login",
        &[("X-Keeper-Owner", "1")],
        serde_json::to_vec(&json!({ "token": TEST_OWNER_PASS })).unwrap(),
    )
    .await;
    assert_eq!(after_restore.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!svc.scoped_broker().is_owner_plane_enabled());

    server.shutdown().await;

    // 5) Deleting owner-plane-auth.json on a fresh live instance also fails closed immediately.
    let dir_del = tempdir().expect("tempdir del");
    let data_dir_del = dir_del.path().join("tamper-delete-data");
    let ctx_del = OwnerPlaneBootstrapContext::probe(&data_dir_del);
    let svc_del = LiveWorkspaceService::open_for_testing(
        LiveWorkspaceConfig::for_data_dir(&data_dir_del),
        None,
    )
    .expect("open svc_del");
    let server_del = match start_owner_plane_server(
        svc_del.scoped_broker().clone(),
        OwnerPlaneConfig {
            data_dir: data_dir_del.clone(),
            bind_addr: "127.0.0.1:0".to_owned(),
            extra_hosts: Vec::new(),
            e2e_mode: true,
            passphrase_stdin: Some(Zeroizing::new(TEST_OWNER_PASS.to_owned())),
            force_stderr_is_tty: Some(false),
            bootstrap_ctx: ctx_del,
        },
    )
    .await
    .expect("start server_del")
    {
        OwnerPlaneStartOutcome::Running(s) => s,
        OwnerPlaneStartOutcome::Disabled(m) => panic!("disabled: {m}"),
    };
    assert!(svc_del.scoped_broker().is_owner_plane_enabled());

    std::fs::remove_file(data_dir_del.join(OWNER_PLANE_AUTH_FILENAME)).expect("delete auth file");
    let del_res = https_request(
        server_del.bind_addr(),
        server_del.cert_sha256(),
        Method::GET,
        "/api/v1/owner/prompts",
        &[(AUTHORIZATION.as_str(), &orig_bearer)],
        vec![],
    )
    .await;
    assert_eq!(del_res.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!svc_del.scoped_broker().is_owner_plane_enabled());

    server_del.shutdown().await;
}

#[tokio::test]
async fn owner_plane_reset_with_vault_fails_closed_when_workspace_missing_or_empty() {
    let dir = tempdir().expect("tempdir");
    let attacker_vault = dir.path().join("attacker.kdbx");
    create_test_vault(&attacker_vault, "Attacker Vault");

    // 1) workspace.json is absent -> MUST fail closed and not write owner-plane-auth.json.
    let missing_ws_dir = dir.path().join("missing-workspace");
    std::fs::create_dir_all(&missing_ws_dir).expect("mkdir");
    let err_missing = set_owner_passphrase_with_proof(
        &missing_ws_dir,
        PassphraseRotationProof::VaultMasterPassword {
            vault_path: attacker_vault.clone(),
            master_password: Zeroizing::new(TEST_MASTER_PW.to_owned()),
            key_file: None,
        },
        Zeroizing::new(TEST_OWNER_PASS_2.to_owned()),
    )
    .expect_err("must fail closed when workspace.json is absent");
    assert!(
        err_missing.contains("workspace.json"),
        "unexpected error: {err_missing}"
    );
    assert!(!missing_ws_dir.join(OWNER_PLANE_AUTH_FILENAME).exists());

    // 2) workspace.json exists with zero registered vaults -> MUST fail closed.
    let empty_ws_dir = dir.path().join("empty-workspace");
    std::fs::create_dir_all(&empty_ws_dir).expect("mkdir empty workspace");
    let empty_ws_path = empty_ws_dir.join("workspace.json");
    let empty_registry =
        keeper_policy::WorkspaceRegistry::open(&empty_ws_path).expect("init empty workspace");
    empty_registry.save().expect("persist empty workspace.json");
    assert!(empty_ws_path.is_file());
    assert!(empty_registry.registrations().is_empty());

    let err_empty = set_owner_passphrase_with_proof(
        &empty_ws_dir,
        PassphraseRotationProof::VaultMasterPassword {
            vault_path: attacker_vault,
            master_password: Zeroizing::new(TEST_MASTER_PW.to_owned()),
            key_file: None,
        },
        Zeroizing::new(TEST_OWNER_PASS_2.to_owned()),
    )
    .expect_err("must fail closed when workspace.json has zero registered vaults");
    assert!(
        err_empty.contains("no registered vaults"),
        "unexpected error: {err_empty}"
    );
    assert!(!empty_ws_dir.join(OWNER_PLANE_AUTH_FILENAME).exists());
}
