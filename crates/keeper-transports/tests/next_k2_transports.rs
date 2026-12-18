//! Integration tests for Keeper Next Sub-Milestone K2 transports:
//! - Tier 1 Hardened Placeholder Egress MITM Proxy (`proxy.rs`)
//! - Tier 1 Simplified `http_request` (`http_next.rs`)
//! - Tier 2 Ergonomic Command Runner (`runner.rs`)

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use flate2::write::GzEncoder;
use flate2::Compression;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, HOST, LOCATION, SET_COOKIE};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use keeper_transports::http_next::{execute_next_http_request, NextHttpAuth, NextHttpRequest};
use keeper_transports::proxy::{
    detect_windows_tls_diagnostic_hint, run_proxy_command, ApprovedOrigin, EgressProxyServer,
    ProxyRunSpec, ProxySecretMapping, MAX_PROXY_REQUEST_BODY_BYTES,
};
use keeper_transports::runner::{
    check_exfil_guardrail, parse_env_file_template, run_tier2_command, RunCommandSpec,
    SecretEnvBinding, SecretFileBinding, SecretStdinBinding,
};
use keeper_transports::tls::{build_tls_client_config, cert_sha256_hex, TlsTrustOptions};
use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::ServerConfig;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
struct CapturedUpstreamRequest {
    _method: String,
    uri: String,
    headers: BTreeMap<String, String>,
    body: String,
}

struct LocalTlsServer {
    addr: SocketAddr,
    ca_cert_der: CertificateDer<'static>,
    leaf_sha256: String,
    captured: Arc<Mutex<Vec<CapturedUpstreamRequest>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for LocalTlsServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_local_tls_server<F>(handler: F) -> LocalTlsServer
where
    F: Fn(CapturedUpstreamRequest) -> Response<Full<Bytes>> + Send + Sync + 'static,
{
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Keeper Test Upstream CA");
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_cert_der = ca_cert.der().clone();

    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut leaf_params = CertificateParams::default();
    leaf_params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
    let leaf_sha256 = cert_sha256_hex(leaf_cert.der());

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_cert.der().clone(), ca_cert_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);
    let handler = Arc::new(handler);

    let task = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(server_cfg);
        while let Ok((stream, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let cap = Arc::clone(&captured_bg);
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(stream).await else {
                    return;
                };
                let service = service_fn(move |req: Request<Incoming>| {
                    let cap = Arc::clone(&cap);
                    let h = Arc::clone(&h);
                    async move {
                        let method = req.method().as_str().to_owned();
                        let uri = req.uri().to_string();
                        let mut headers = BTreeMap::new();
                        for (k, v) in req.headers() {
                            if let Ok(s) = v.to_str() {
                                headers.insert(k.as_str().to_ascii_lowercase(), s.to_owned());
                            }
                        }
                        let body_bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();
                        let body = String::from_utf8_lossy(&body_bytes).into_owned();
                        let record = CapturedUpstreamRequest {
                            _method: method,
                            uri,
                            headers,
                            body,
                        };
                        cap.lock().push(record.clone());
                        Ok::<_, Infallible>(h(record))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });

    LocalTlsServer {
        addr,
        ca_cert_der,
        leaf_sha256,
        captured,
        task,
    }
}

fn parse_proxy_auth_header(proxy_url: &str) -> String {
    let parsed = url::Url::parse(proxy_url).unwrap();
    let user = parsed.username();
    let pass = parsed.password().unwrap();
    format!("Basic {}", B64.encode(format!("{user}:{pass}")))
}

fn pem_to_cert_der(pem: &str) -> CertificateDer<'static> {
    let mut b64 = String::new();
    let mut inside = false;
    for line in pem.lines() {
        let t = line.trim();
        if t.contains("BEGIN CERTIFICATE") {
            inside = true;
            continue;
        }
        if t.contains("END CERTIFICATE") {
            break;
        }
        if inside {
            b64.push_str(t);
        }
    }
    CertificateDer::from(B64.decode(b64).unwrap())
}

/// Opens a CONNECT tunnel through `proxy_addr` using `proxy_auth`, completes TLS against the
/// proxy's ephemeral CA, sends an HTTP/1.1 request, and returns `(status, headers, body)`.
#[allow(clippy::too_many_arguments)]
async fn send_via_connect_proxy(
    proxy_addr: SocketAddr,
    proxy_auth: &str,
    proxy_ca_der: CertificateDer<'static>,
    target_host: &str,
    target_port: u16,
    method: &str,
    path_and_query: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    override_host_header: Option<&str>,
) -> (u16, BTreeMap<String, String>, String) {
    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let connect_req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\nProxy-Authorization: {proxy_auth}\r\n\r\n"
    );
    tcp.write_all(connect_req.as_bytes()).await.unwrap();
    let mut reader = BufReader::new(tcp);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    assert!(
        status_line.contains("200"),
        "expected 200 CONNECT response, got: {status_line}"
    );
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
    }
    let tcp = reader.into_inner();

    let trust = TlsTrustOptions {
        extra_roots: vec![proxy_ca_der],
    };
    let (client_cfg, _) =
        build_tls_client_config(None, vec![b"http/1.1".to_vec()], &trust).unwrap();
    let connector = TlsConnector::from(client_cfg);
    let server_name = ServerName::try_from(target_host.to_owned()).unwrap();
    let tls = connector.connect(server_name, tcp).await.unwrap();

    // Verify ALPN negotiated HTTP/1.1 (never h2).
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"http/1.1".as_slice())
    );

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let host_hdr = override_host_header
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("{target_host}:{target_port}"));

    let mut builder = Request::builder()
        .method(method)
        .uri(path_and_query)
        .header(HOST, host_hdr);
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    if !body.is_empty() {
        builder = builder.header(CONTENT_LENGTH, body.len().to_string());
    }
    let req = builder.body(Full::new(Bytes::from(body.to_vec()))).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let mut headers = BTreeMap::new();
    for (k, v) in resp.headers() {
        if let Ok(s) = v.to_str() {
            headers.insert(k.as_str().to_ascii_lowercase(), s.to_owned());
        }
    }
    let resp_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let resp_body = String::from_utf8_lossy(&resp_bytes).into_owned();
    (status, headers, resp_body)
}

#[tokio::test]
async fn tier1_proxy_swaps_headers_basic_body_blocks_exfil_checks_407_and_scrubs_gzip_responses() {
    let real_secret = "ghp_RealSuperSecretToken9876543210_LongerThanPlaceholderValue";
    let real_user = "octocat";
    let label = "kp://vault/GitHub";

    // Approved local TLS server: echoes secrets back in headers & body (plain, gzip, or br).
    let secret_for_srv = real_secret.to_owned();
    let approved_srv = start_local_tls_server(move |req| {
        if req.uri.starts_with("/unsupported-br") {
            return Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_ENCODING, "br")
                .body(Full::new(Bytes::from_static(b"fake-brotli-bytes")))
                .unwrap();
        }
        let body_json = json!({
            "received_api_key": req.headers.get("x-api-key"),
            "received_auth": req.headers.get("authorization"),
            "received_accept_encoding": req.headers.get("accept-encoding"),
            "received_content_length": req.headers.get("content-length"),
            "received_body": req.body,
            "echo_secret": secret_for_srv,
        })
        .to_string();

        if req.uri.starts_with("/gzip") {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(body_json.as_bytes()).unwrap();
            let gz = enc.finish().unwrap();
            return Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_ENCODING, "gzip")
                .header(
                    LOCATION,
                    format!("https://example.test/cb?tok={secret_for_srv}"),
                )
                .header(SET_COOKIE, format!("sid={secret_for_srv}; HttpOnly"))
                .body(Full::new(Bytes::from(gz)))
                .unwrap();
        }

        Response::builder()
            .status(StatusCode::OK)
            .header(
                LOCATION,
                format!("https://example.test/cb?tok={secret_for_srv}"),
            )
            .header(SET_COOKIE, format!("sid={secret_for_srv}; HttpOnly"))
            .body(Full::new(Bytes::from(body_json)))
            .unwrap()
    })
    .await;

    // Second unapproved local TLS server (must NEVER receive real secrets!).
    let unapproved_srv = start_local_tls_server(|_req| {
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"unapproved-ok")))
            .unwrap()
    })
    .await;

    let approved_origin = ApprovedOrigin::parse(
        &format!("https://127.0.0.1:{}", approved_srv.addr.port()),
        Vec::new(),
        None,
        Some(approved_srv.leaf_sha256.clone()),
    )
    .unwrap();

    let trust = TlsTrustOptions {
        extra_roots: vec![
            approved_srv.ca_cert_der.clone(),
            unapproved_srv.ca_cert_der.clone(),
        ],
    };

    let proxy = EgressProxyServer::start(
        vec![ProxySecretMapping {
            env_var: "GITHUB_TOKEN".to_owned(),
            label: label.to_owned(),
            secret: Zeroizing::new(real_secret.to_owned()),
            username: Some(real_user.to_owned()),
            approved_origins: vec![approved_origin],
        }],
        trust,
    )
    .await
    .unwrap();

    let placeholder = proxy.placeholder_env().get("GITHUB_TOKEN").unwrap().clone();
    assert!(placeholder.starts_with("KP_PH_"));
    assert_ne!(placeholder, real_secret);

    let proxy_auth = parse_proxy_auth_header(proxy.proxy_url());
    let proxy_ca_der = pem_to_cert_der(proxy.ca_cert_pem());

    // 1. Missing Proxy-Authorization -> 407 Proxy Authentication Required.
    {
        let mut raw_tcp = TcpStream::connect(proxy.addr()).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            approved_srv.addr.port(),
            approved_srv.addr.port()
        );
        raw_tcp.write_all(req.as_bytes()).await.unwrap();
        let mut resp_buf = vec![0u8; 512];
        let n = raw_tcp.read(&mut resp_buf).await.unwrap();
        let resp_text = String::from_utf8_lossy(&resp_buf[..n]);
        assert!(
            resp_text.starts_with("HTTP/1.1 407"),
            "expected 407 without Proxy-Authorization, got: {resp_text}"
        );
    }

    // 2. Approved origin: Header swap + Basic Auth decode->swap->re-encode + JSON body swap with
    //    recalculated Content-Length + header & body response scrubbing!
    {
        let basic_with_ph = format!("Basic {}", B64.encode(format!("{real_user}:{placeholder}")));
        let json_payload = format!(r#"{{"token":"{placeholder}"}}"#);
        let (status, resp_headers, resp_body) = send_via_connect_proxy(
            proxy.addr(),
            &proxy_auth,
            proxy_ca_der.clone(),
            "127.0.0.1",
            approved_srv.addr.port(),
            "POST",
            "/v1/check",
            &[
                ("X-Api-Key", &placeholder),
                ("Authorization", &basic_with_ph),
                ("Accept-Encoding", "gzip, br"),
            ],
            json_payload.as_bytes(),
            None,
        )
        .await;

        assert_eq!(status, 200);
        // Verify upstream received REAL secret in header, re-encoded Basic Auth, and body with exact Content-Length!
        let upstream_req = approved_srv.captured.lock().last().unwrap().clone();
        assert_eq!(
            upstream_req.headers.get("x-api-key").map(String::as_str),
            Some(real_secret)
        );
        let expected_real_basic =
            format!("Basic {}", B64.encode(format!("{real_user}:{real_secret}")));
        assert_eq!(
            upstream_req
                .headers
                .get("authorization")
                .map(String::as_str),
            Some(expected_real_basic.as_str())
        );
        let expected_real_body = format!(r#"{{"token":"{real_secret}"}}"#);
        assert_eq!(upstream_req.body, expected_real_body);
        assert_eq!(
            upstream_req
                .headers
                .get("content-length")
                .map(String::as_str),
            Some(expected_real_body.len().to_string().as_str()),
            "Content-Length must be recalculated accurately after body swap"
        );
        assert_eq!(
            upstream_req
                .headers
                .get("accept-encoding")
                .map(String::as_str),
            Some("identity"),
            "proxy must force Accept-Encoding: identity upstream"
        );

        // Verify response headers AND body are scrubbed!
        assert!(!resp_body.contains(real_secret));
        assert!(resp_body.contains(&format!("[REDACTED:{label}]")));
        let loc = resp_headers.get("location").unwrap();
        assert!(!loc.contains(real_secret));
        assert!(loc.contains(&format!("[REDACTED:{label}]")));
        let cookie = resp_headers.get("set-cookie").unwrap();
        assert!(!cookie.contains(real_secret));
        assert!(cookie.contains(&format!("[REDACTED:{label}]")));
        assert!(proxy.redacted_matches() >= 3);
    }

    // 3. Upstream ignores Accept-Encoding: identity and returns gzip -> proxy decompresses & scrubs!
    {
        let (status, resp_headers, resp_body) = send_via_connect_proxy(
            proxy.addr(),
            &proxy_auth,
            proxy_ca_der.clone(),
            "127.0.0.1",
            approved_srv.addr.port(),
            "GET",
            "/gzip",
            &[("X-Api-Key", &placeholder)],
            b"",
            None,
        )
        .await;
        assert_eq!(status, 200);
        assert!(!resp_headers.contains_key("content-encoding"));
        assert!(!resp_body.contains(real_secret));
        assert!(resp_body.contains(&format!("[REDACTED:{label}]")));
    }

    // 4. Upstream returns unsupported Content-Encoding: br -> proxy fails closed with 502 Bad Gateway!
    {
        let (status, _, _) = send_via_connect_proxy(
            proxy.addr(),
            &proxy_auth,
            proxy_ca_der.clone(),
            "127.0.0.1",
            approved_srv.addr.port(),
            "GET",
            "/unsupported-br",
            &[],
            b"",
            None,
        )
        .await;
        assert_eq!(status, 502);
    }

    // 5. Hard Exfil Block (403 Forbidden) on unapproved origin — raw header AND decoded Basic Auth!
    {
        let (status_raw, _, _) = send_via_connect_proxy(
            proxy.addr(),
            &proxy_auth,
            proxy_ca_der.clone(),
            "127.0.0.1",
            unapproved_srv.addr.port(),
            "GET",
            "/steal",
            &[("X-Exfil", &placeholder)],
            b"",
            None,
        )
        .await;
        assert_eq!(status_raw, 403);

        let basic_exfil = format!("Basic {}", B64.encode(format!("{real_user}:{placeholder}")));
        let (status_basic, _, _) = send_via_connect_proxy(
            proxy.addr(),
            &proxy_auth,
            proxy_ca_der.clone(),
            "127.0.0.1",
            unapproved_srv.addr.port(),
            "GET",
            "/steal-basic",
            &[("Authorization", &basic_exfil)],
            b"",
            None,
        )
        .await;
        assert_eq!(status_basic, 403);

        // Unapproved server MUST have received 0 requests!
        assert!(
            unapproved_srv.captured.lock().is_empty(),
            "unapproved upstream must NEVER receive exfil requests"
        );
        assert_eq!(proxy.exfil_events().len(), 2);
    }

    // 6. Host header mismatch -> 421 Misdirected Request; WebSocket Upgrade -> 403 Forbidden.
    {
        let (status_host, _, _) = send_via_connect_proxy(
            proxy.addr(),
            &proxy_auth,
            proxy_ca_der.clone(),
            "127.0.0.1",
            approved_srv.addr.port(),
            "GET",
            "/check",
            &[],
            b"",
            Some("evil.example:443"),
        )
        .await;
        assert_eq!(status_host, 421);

        let (status_ws, _, _) = send_via_connect_proxy(
            proxy.addr(),
            &proxy_auth,
            proxy_ca_der.clone(),
            "127.0.0.1",
            approved_srv.addr.port(),
            "GET",
            "/ws",
            &[("Connection", "Upgrade"), ("Upgrade", "websocket")],
            b"",
            None,
        )
        .await;
        assert_eq!(status_ws, 403);
    }

    let ca_file = proxy.ca_cert_path().to_path_buf();
    assert!(ca_file.exists());
    proxy.shutdown().await;
    assert!(
        !ca_file.exists(),
        "ephemeral CA bundle must be deleted on shutdown"
    );

    // 7. Diagnostic hint detection for Windows Schannel/CryptoAPI TLS errors.
    assert!(detect_windows_tls_diagnostic_hint(
        "curl: (35) schannel: next InitializeSecurityContext failed: SEC_E_UNTRUSTED_ROOT"
    )
    .is_some());
    assert!(detect_windows_tls_diagnostic_hint("normal output").is_none());
}

#[tokio::test]
async fn tier1_proxy_run_enforces_process_guard_timeout_cleanup() {
    #[cfg(windows)]
    let cmd = vec![
        "ping.exe".to_owned(),
        "127.0.0.1".to_owned(),
        "-n".to_owned(),
        "15".to_owned(),
    ];
    #[cfg(not(windows))]
    let cmd = vec!["sleep".to_owned(), "15".to_owned()];

    let res = run_proxy_command(ProxyRunSpec {
        command: cmd,
        cwd: None,
        secrets: vec![ProxySecretMapping {
            env_var: "TEST_TOKEN".to_owned(),
            label: "kp://vault/Test".to_owned(),
            secret: Zeroizing::new("super-secret-value-12345".to_owned()),
            username: None,
            approved_origins: vec![ApprovedOrigin::parse(
                "https://api.example.com",
                Vec::new(),
                None,
                None,
            )
            .unwrap()],
        }],
        extra_env: BTreeMap::new(),
        timeout_secs: 1,
        trust: TlsTrustOptions::default(),
    })
    .await
    .unwrap();

    assert!(res.timed_out, "expected ProcessGuard timeout kill");
    assert_eq!(res.exit_code, None);
}

#[tokio::test]
async fn tier1_http_next_scrubs_headers_and_body_and_handles_redirects_safely() {
    let secret = "keeper_test_NextHttpSuperSecret99999";
    let secret_srv = secret.to_owned();
    let srv = start_local_tls_server(move |req| {
        if req.uri == "/redirect" {
            return Response::builder()
                .status(StatusCode::FOUND)
                .header(LOCATION, "/after-redirect")
                .body(Full::new(Bytes::from_static(b"redirecting")))
                .unwrap();
        }
        let body = json!({
            "auth": req.headers.get("authorization"),
            "leaked": secret_srv,
        })
        .to_string();
        Response::builder()
            .status(StatusCode::OK)
            .header(SET_COOKIE, format!("tok={secret_srv}"))
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    })
    .await;

    let origin = ApprovedOrigin::parse(
        &format!("https://127.0.0.1:{}", srv.addr.port()),
        Vec::new(),
        None,
        Some(srv.leaf_sha256.clone()),
    )
    .unwrap();
    let trust = TlsTrustOptions {
        extra_roots: vec![srv.ca_cert_der.clone()],
    };

    // 1. Default allow_redirects = false returns 302 directly without following.
    let no_redir = execute_next_http_request(NextHttpRequest {
        method: "GET".to_owned(),
        url: format!("https://127.0.0.1:{}/redirect", srv.addr.port()),
        auth: NextHttpAuth::Bearer {
            secret: Zeroizing::new(secret.to_owned()),
            label: "kp://v/ApiKey".to_owned(),
        },
        headers: BTreeMap::new(),
        json: None,
        body: None,
        certificate_sha256: Some(srv.leaf_sha256.clone()),
        allow_redirects: false,
        approved_origins: vec![origin.clone()],
        timeout_secs: 15,
        max_response_bytes: 512 * 1024,
        trust: trust.clone(),
    })
    .await
    .unwrap();
    assert_eq!(no_redir.status, 302);
    assert_eq!(
        no_redir.headers.get("location").map(String::as_str),
        Some("/after-redirect")
    );

    // 2. Opt-in allow_redirects = true strips Authorization on hop 2 and scrubs response!
    let with_redir = execute_next_http_request(NextHttpRequest {
        method: "GET".to_owned(),
        url: format!("https://127.0.0.1:{}/redirect", srv.addr.port()),
        auth: NextHttpAuth::Bearer {
            secret: Zeroizing::new(secret.to_owned()),
            label: "kp://v/ApiKey".to_owned(),
        },
        headers: BTreeMap::new(),
        json: None,
        body: None,
        certificate_sha256: Some(srv.leaf_sha256.clone()),
        allow_redirects: true,
        approved_origins: vec![origin],
        timeout_secs: 15,
        max_response_bytes: 512 * 1024,
        trust,
    })
    .await
    .unwrap();
    assert_eq!(with_redir.status, 200);
    assert!(!with_redir.body.contains(secret));
    assert!(with_redir.body.contains("[REDACTED:kp://v/ApiKey]"));
    assert!(with_redir
        .headers
        .get("set-cookie")
        .unwrap()
        .contains("[REDACTED:kp://v/ApiKey]"));
    assert!(with_redir.redacted_matches >= 2);

    // Verify hop 2 did NOT receive Authorization header!
    let hop2: Value = serde_json::from_str(&with_redir.body).unwrap();
    assert!(
        hop2["auth"].is_null(),
        "Authorization header MUST be stripped on redirect hop"
    );
}

#[tokio::test]
async fn tier2_run_command_env_ephemeral_file_stdin_redaction_and_guardrail() {
    // 1. Exfil-friction guardrail rejects trivial dumps.
    assert!(check_exfil_guardrail(&["printenv".into()], &[], &[]).is_err());
    assert!(check_exfil_guardrail(&["env".into()], &[], &[]).is_err());
    assert!(check_exfil_guardrail(&["set".into()], &[], &[]).is_err());
    assert!(check_exfil_guardrail(
        &[
            "pwsh".into(),
            "-Command".into(),
            "Get-ChildItem Env:".into()
        ],
        &[],
        &[]
    )
    .is_err());
    assert!(check_exfil_guardrail(
        &["cat".into(), "$SECRET_FILE".into()],
        &["SECRET_FILE".into()],
        &[]
    )
    .is_err());
    assert!(check_exfil_guardrail(
        &[
            "powershell".into(),
            "-Command".into(),
            "Get-Content $env:SECRET_FILE".into()
        ],
        &["SECRET_FILE".into()],
        &[]
    )
    .is_err());

    // 2. --env-file template parsing.
    let parsed_env = parse_env_file_template(
        "# comment\nDB_PASS=kp://vault/Prod/DB#password\nexport API_KEY=\"kp://vault/API\"\n",
    )
    .unwrap();
    assert_eq!(parsed_env.len(), 2);
    assert_eq!(parsed_env[0].0, "DB_PASS");
    assert_eq!(parsed_env[1].0, "API_KEY");

    // 3. Real Tier 2 run: verifies --env, --file (exists during run, shredded immediately after),
    //    --stdin, and streaming multi-variant redaction (`redacted_matches > 0`)!
    let env_secret = "Tier2EnvSecret!98765";
    let file_secret = "Tier2FileSecret!54321";
    let stdin_secret = "Tier2StdinSecret!11223";

    #[cfg(windows)]
    let command = vec![
        "powershell.exe".to_owned(),
        "-NoProfile".to_owned(),
        "-Command".to_owned(),
        "$f = $env:SECRET_KEY_FILE; \
         $fexists = Test-Path $f; \
         $fcontent = [System.IO.File]::ReadAllText($f); \
         $sin = [Console]::In.ReadToEnd(); \
         Write-Output ('FILE_PATH=' + $f); \
         Write-Output ('FILE_EXISTS=' + $fexists); \
         Write-Output ('ENV_ECHO=' + $env:MY_API_SECRET); \
         Write-Output ('FILE_ECHO=' + $fcontent); \
         Write-Output ('STDIN_ECHO=' + $sin)"
            .to_owned(),
    ];

    #[cfg(not(windows))]
    let command = vec![
        "sh".to_owned(),
        "-c".to_owned(),
        "read -r sin; \
         fcontent=$(tr -d '\\n' < \"$SECRET_KEY_FILE\"); \
         echo \"FILE_PATH=$SECRET_KEY_FILE\"; \
         echo \"FILE_EXISTS=True\"; \
         echo \"ENV_ECHO=$MY_API_SECRET\"; \
         echo \"FILE_ECHO=$fcontent\"; \
         echo \"STDIN_ECHO=$sin\""
            .to_owned(),
    ];

    let res = run_tier2_command(RunCommandSpec {
        command,
        cwd: None,
        env_secrets: vec![SecretEnvBinding {
            var_name: "MY_API_SECRET".to_owned(),
            label: "kp://v/EnvEntry".to_owned(),
            value: Zeroizing::new(env_secret.to_owned()),
            username: None,
        }],
        extra_env: BTreeMap::new(),
        file_secrets: vec![SecretFileBinding {
            var_name: "SECRET_KEY_FILE".to_owned(),
            filename: "creds.key".to_owned(),
            label: "kp://v/FileEntry".to_owned(),
            bytes: Zeroizing::new(file_secret.as_bytes().to_vec()),
            username: None,
        }],
        stdin_secret: Some(SecretStdinBinding {
            label: "kp://v/StdinEntry".to_owned(),
            bytes: Zeroizing::new(stdin_secret.as_bytes().to_vec()),
            username: None,
        }),
        timeout_secs: 30,
    })
    .await
    .unwrap();

    assert_eq!(res.exit_code, Some(0), "stderr: {}", res.stderr);
    assert!(!res.timed_out);
    assert!(
        res.stdout.contains("FILE_EXISTS=True"),
        "stdout: {}",
        res.stdout
    );

    // Every secret must be completely redacted in stdout!
    assert!(!res.stdout.contains(env_secret));
    assert!(!res.stdout.contains(file_secret));
    assert!(!res.stdout.contains(stdin_secret));
    assert!(res.stdout.contains("ENV_ECHO=[REDACTED:kp://v/EnvEntry]"));
    assert!(res.stdout.contains("FILE_ECHO=[REDACTED:kp://v/FileEntry]"));
    assert!(res
        .stdout
        .contains("STDIN_ECHO=[REDACTED:kp://v/StdinEntry]"));
    assert!(res.redacted_matches >= 3);

    // Extract the ephemeral file path printed by the child and verify it is ALREADY deleted!
    let file_path_line = res
        .stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("FILE_PATH="))
        .expect("expected FILE_PATH= line");
    let ephemeral_path = PathBuf::from(file_path_line);
    assert!(
        !ephemeral_path.exists(),
        "ephemeral file {} must be shredded & deleted immediately after exit!",
        ephemeral_path.display()
    );
    if let Some(parent) = ephemeral_path.parent() {
        assert!(
            !parent.exists(),
            "ephemeral secret directory {} must be deleted immediately after exit!",
            parent.display()
        );
    }
}

#[tokio::test]
async fn tier1_proxy_and_http_next_reject_multi_layer_and_non_utf8_content_encoding() {
    use http::header::HeaderValue;
    use keeper_transports::tls::parse_single_content_encoding;

    // Unit-level RFC 9110 §8.4 checks on HeaderMap.
    let mut hm_multi = http::HeaderMap::new();
    hm_multi.append(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    hm_multi.append(CONTENT_ENCODING, HeaderValue::from_static("deflate"));
    assert!(parse_single_content_encoding(&hm_multi).is_err());

    let mut hm_comma = http::HeaderMap::new();
    hm_comma.append(CONTENT_ENCODING, HeaderValue::from_static("gzip, br"));
    assert!(parse_single_content_encoding(&hm_comma).is_err());

    let mut hm_non_utf8 = http::HeaderMap::new();
    hm_non_utf8.append(
        CONTENT_ENCODING,
        HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
    );
    assert!(parse_single_content_encoding(&hm_non_utf8).is_err());

    let mut hm_identity_plus_gzip = http::HeaderMap::new();
    hm_identity_plus_gzip.append(CONTENT_ENCODING, HeaderValue::from_static("identity"));
    hm_identity_plus_gzip.append(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    assert_eq!(
        parse_single_content_encoding(&hm_identity_plus_gzip).unwrap(),
        "gzip"
    );

    // End-to-end TLS server returning dual Content-Encoding headers (`identity` + `br`, and `gzip, deflate`).
    let srv = start_local_tls_server(|req| {
        if req.uri == "/dual-identity-br" {
            return Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_ENCODING, "identity")
                .header(CONTENT_ENCODING, "br")
                .body(Full::new(Bytes::from_static(b"opaque-br-bytes")))
                .unwrap();
        }
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_ENCODING, "gzip, deflate")
            .body(Full::new(Bytes::from_static(b"multi-encoded")))
            .unwrap()
    })
    .await;

    let origin = ApprovedOrigin::parse(
        &format!("https://127.0.0.1:{}", srv.addr.port()),
        Vec::new(),
        None,
        Some(srv.leaf_sha256.clone()),
    )
    .unwrap();
    let trust = TlsTrustOptions {
        extra_roots: vec![srv.ca_cert_der.clone()],
    };

    // 1. Proxy must fail closed with 502 on both dual-header and comma-separated multi-encoding!
    let proxy = EgressProxyServer::start(
        vec![ProxySecretMapping {
            env_var: "TOK".to_owned(),
            label: "kp://v/Tok".to_owned(),
            secret: Zeroizing::new("secret-token-value-123".to_owned()),
            username: None,
            approved_origins: vec![origin.clone()],
        }],
        trust.clone(),
    )
    .await
    .unwrap();
    let proxy_auth = parse_proxy_auth_header(proxy.proxy_url());
    let proxy_ca_der = pem_to_cert_der(proxy.ca_cert_pem());

    let (st1, _, _) = send_via_connect_proxy(
        proxy.addr(),
        &proxy_auth,
        proxy_ca_der.clone(),
        "127.0.0.1",
        srv.addr.port(),
        "GET",
        "/dual-identity-br",
        &[],
        b"",
        None,
    )
    .await;
    assert_eq!(st1, 502);

    let (st2, _, _) = send_via_connect_proxy(
        proxy.addr(),
        &proxy_auth,
        proxy_ca_der,
        "127.0.0.1",
        srv.addr.port(),
        "GET",
        "/multi-comma",
        &[],
        b"",
        None,
    )
    .await;
    assert_eq!(st2, 502);
    proxy.shutdown().await;

    // 2. http_next must fail closed with Err on both!
    for path in ["/dual-identity-br", "/multi-comma"] {
        let res = execute_next_http_request(NextHttpRequest {
            method: "GET".to_owned(),
            url: format!("https://127.0.0.1:{}{path}", srv.addr.port()),
            auth: NextHttpAuth::None,
            headers: BTreeMap::new(),
            json: None,
            body: None,
            certificate_sha256: Some(srv.leaf_sha256.clone()),
            allow_redirects: false,
            approved_origins: vec![origin.clone()],
            timeout_secs: 15,
            max_response_bytes: 64 * 1024,
            trust: trust.clone(),
        })
        .await;
        assert!(res.is_err(), "expected http_next error on {path}");
    }
}

#[tokio::test]
async fn tier1_proxy_blocks_placeholder_hidden_in_second_authorization_basic_header() {
    let real_secret = "ghp_MultiAuthHeaderExfilSecret_987654321";
    let approved_srv = start_local_tls_server(|_| {
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"ok")))
            .unwrap()
    })
    .await;
    let unapproved_srv = start_local_tls_server(|_| {
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from_static(b"unapproved-ok")))
            .unwrap()
    })
    .await;

    let approved_origin = ApprovedOrigin::parse(
        &format!("https://127.0.0.1:{}", approved_srv.addr.port()),
        Vec::new(),
        None,
        Some(approved_srv.leaf_sha256.clone()),
    )
    .unwrap();
    let trust = TlsTrustOptions {
        extra_roots: vec![
            approved_srv.ca_cert_der.clone(),
            unapproved_srv.ca_cert_der.clone(),
        ],
    };

    let proxy = EgressProxyServer::start(
        vec![ProxySecretMapping {
            env_var: "API_SECRET".to_owned(),
            label: "kp://v/ApiSecret".to_owned(),
            secret: Zeroizing::new(real_secret.to_owned()),
            username: Some("bot".to_owned()),
            approved_origins: vec![approved_origin],
        }],
        trust,
    )
    .await
    .unwrap();

    let placeholder = proxy.placeholder_env().get("API_SECRET").unwrap().clone();
    let proxy_auth = parse_proxy_auth_header(proxy.proxy_url());
    let proxy_ca_der = pem_to_cert_der(proxy.ca_cert_pem());

    // Put a benign first Authorization header and hide the registered placeholder in the SECOND Basic header!
    let second_basic = format!("Basic {}", B64.encode(format!("bot:{placeholder}")));
    let (status_reg, _, _) = send_via_connect_proxy(
        proxy.addr(),
        &proxy_auth,
        proxy_ca_der.clone(),
        "127.0.0.1",
        unapproved_srv.addr.port(),
        "GET",
        "/exfil-multi-auth",
        &[
            ("Authorization", "Bearer decoy-benign-token"),
            ("Authorization", &second_basic),
        ],
        b"",
        None,
    )
    .await;
    assert_eq!(status_reg, 403);

    // Also test an UNKNOWN KP_PH_ placeholder hidden in the SECOND Basic header!
    let unknown_basic = format!(
        "Basic {}",
        B64.encode("bot:KP_PH_0123456789abcdef0123456789abcdef")
    );
    let (status_unk, _, _) = send_via_connect_proxy(
        proxy.addr(),
        &proxy_auth,
        proxy_ca_der,
        "127.0.0.1",
        unapproved_srv.addr.port(),
        "GET",
        "/exfil-multi-auth-unknown",
        &[
            ("Authorization", "Basic ZGVjb3k6YmVuaWdu"),
            ("Authorization", &unknown_basic),
        ],
        b"",
        None,
    )
    .await;
    assert_eq!(status_unk, 403);
    assert!(unapproved_srv.captured.lock().is_empty());
    assert_eq!(proxy.exfil_events().len(), 2);

    proxy.shutdown().await;
}

#[tokio::test]
async fn tier1_http_next_blocks_307_and_308_redirects_carrying_secret_body() {
    let secret = "sk_body_template_secret_307_308";
    let srv = start_local_tls_server(|req| match req.uri.as_str() {
        "/redir-307" => Response::builder()
            .status(StatusCode::TEMPORARY_REDIRECT)
            .header(LOCATION, "/target")
            .body(Full::new(Bytes::from_static(b"temp-redir")))
            .unwrap(),
        "/redir-308" => Response::builder()
            .status(StatusCode::PERMANENT_REDIRECT)
            .header(LOCATION, "/target")
            .body(Full::new(Bytes::from_static(b"perm-redir")))
            .unwrap(),
        "/redir-303" => Response::builder()
            .status(StatusCode::SEE_OTHER)
            .header(LOCATION, "/target")
            .body(Full::new(Bytes::from_static(b"see-other")))
            .unwrap(),
        _ => Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from(format!(
                "received_body={}",
                req.body
            ))))
            .unwrap(),
    })
    .await;

    let origin = ApprovedOrigin::parse(
        &format!("https://127.0.0.1:{}", srv.addr.port()),
        Vec::new(),
        None,
        Some(srv.leaf_sha256.clone()),
    )
    .unwrap();
    let trust = TlsTrustOptions {
        extra_roots: vec![srv.ca_cert_der.clone()],
    };

    // 307 with secret-templated JSON body MUST fail closed!
    let err_307 = execute_next_http_request(NextHttpRequest {
        method: "POST".to_owned(),
        url: format!("https://127.0.0.1:{}/redir-307", srv.addr.port()),
        auth: NextHttpAuth::Template {
            secret: Zeroizing::new(secret.to_owned()),
            username: None,
            label: "kp://v/Template".to_owned(),
        },
        headers: BTreeMap::new(),
        json: Some(json!({"api_key": "{{secret}}"})),
        body: None,
        certificate_sha256: Some(srv.leaf_sha256.clone()),
        allow_redirects: true,
        approved_origins: vec![origin.clone()],
        timeout_secs: 15,
        max_response_bytes: 64 * 1024,
        trust: trust.clone(),
    })
    .await;
    assert!(
        err_307.is_err(),
        "307 redirect with secret body must fail closed"
    );

    // 308 with secret-templated raw body MUST fail closed!
    let err_308 = execute_next_http_request(NextHttpRequest {
        method: "POST".to_owned(),
        url: format!("https://127.0.0.1:{}/redir-308", srv.addr.port()),
        auth: NextHttpAuth::Template {
            secret: Zeroizing::new(secret.to_owned()),
            username: None,
            label: "kp://v/Template".to_owned(),
        },
        headers: BTreeMap::new(),
        json: None,
        body: Some("token={{password}}".to_owned()),
        certificate_sha256: Some(srv.leaf_sha256.clone()),
        allow_redirects: true,
        approved_origins: vec![origin.clone()],
        timeout_secs: 15,
        max_response_bytes: 64 * 1024,
        trust: trust.clone(),
    })
    .await;
    assert!(
        err_308.is_err(),
        "308 redirect with secret body must fail closed"
    );

    // 303 converts POST -> GET and clears the body, so it succeeds without forwarding the secret!
    let ok_303 = execute_next_http_request(NextHttpRequest {
        method: "POST".to_owned(),
        url: format!("https://127.0.0.1:{}/redir-303", srv.addr.port()),
        auth: NextHttpAuth::Template {
            secret: Zeroizing::new(secret.to_owned()),
            username: None,
            label: "kp://v/Template".to_owned(),
        },
        headers: BTreeMap::new(),
        json: Some(json!({"api_key": "{{secret}}"})),
        body: None,
        certificate_sha256: Some(srv.leaf_sha256.clone()),
        allow_redirects: true,
        approved_origins: vec![origin],
        timeout_secs: 15,
        max_response_bytes: 64 * 1024,
        trust,
    })
    .await
    .unwrap();
    assert_eq!(ok_303.status, 200);
    assert_eq!(ok_303.body, "received_body=");
}

#[test]
fn tier2_guardrail_blocks_env_wrappers_arbitrary_shell_flags_and_head_tail() {
    assert!(check_exfil_guardrail(&["env".into(), "printenv".into()], &[], &[]).is_err());
    assert!(check_exfil_guardrail(
        &["env".into(), "-u".into(), "FOO".into(), "printenv".into()],
        &[],
        &[]
    )
    .is_err());
    assert!(
        check_exfil_guardrail(&["env".into(), "A=1".into(), "printenv".into()], &[], &[]).is_err()
    );
    assert!(
        check_exfil_guardrail(&["bash".into(), "-lc".into(), "printenv".into()], &[], &[]).is_err()
    );
    assert!(check_exfil_guardrail(
        &["sh".into(), "-eu".into(), "-c".into(), "env -u FOO".into()],
        &[],
        &[]
    )
    .is_err());
    assert!(check_exfil_guardrail(
        &["sh".into(), "-c".into(), "head $SECRET_FILE".into()],
        &["SECRET_FILE".into()],
        &[]
    )
    .is_err());
    assert!(check_exfil_guardrail(
        &["sh".into(), "-c".into(), "tail -n 10 $SECRET_FILE".into()],
        &["SECRET_FILE".into()],
        &[]
    )
    .is_err());
    assert!(check_exfil_guardrail(
        &[
            "pwsh".into(),
            "-ExecutionPolicy".into(),
            "Unrestricted".into(),
            "-Command".into(),
            "printenv".into()
        ],
        &[],
        &[]
    )
    .is_err());
    // Legitimate wrapped command stays allowed.
    assert!(check_exfil_guardrail(
        &[
            "env".into(),
            "FOO=bar".into(),
            "curl".into(),
            "--version".into()
        ],
        &[],
        &[]
    )
    .is_ok());
}

async fn start_local_streaming_tls_server() -> (
    SocketAddr,
    CertificateDer<'static>,
    String,
    Arc<Mutex<Vec<(String, Option<String>, usize, String)>>>,
    tokio::task::JoinHandle<()>,
) {
    use sha2::{Digest, Sha256};

    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Keeper Streaming Test Upstream CA");
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_cert_der = ca_cert.der().clone();

    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut leaf_params = CertificateParams::default();
    leaf_params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
    let leaf_sha256 = cert_sha256_hex(leaf_cert.der());

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_cert.der().clone(), ca_cert_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let records = Arc::new(Mutex::new(Vec::new()));
    let records_bg = Arc::clone(&records);

    let task = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(server_cfg);
        while let Ok((stream, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let recs = Arc::clone(&records_bg);
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(stream).await else {
                    return;
                };
                let service = service_fn(move |req: Request<Incoming>| {
                    let recs = Arc::clone(&recs);
                    async move {
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let cl = req
                            .headers()
                            .get(CONTENT_LENGTH)
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned);
                        let mut body = req.into_body();
                        let mut hasher = Sha256::new();
                        let mut total_len = 0usize;
                        while let Some(frame_res) = body.frame().await {
                            let Ok(frame) = frame_res else {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::BAD_REQUEST)
                                        .body(Full::new(Bytes::from_static(b"body-err")))
                                        .unwrap(),
                                );
                            };
                            if let Some(data) = frame.data_ref() {
                                total_len += data.len();
                                hasher.update(data);
                            }
                        }
                        let digest = hex::encode(hasher.finalize());
                        recs.lock().push((auth, cl, total_len, digest.clone()));
                        let resp_json = json!({
                            "received_bytes": total_len,
                            "sha256": digest,
                        })
                        .to_string();
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_LENGTH, resp_json.len().to_string())
                                .body(Full::new(Bytes::from(resp_json)))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });

    (addr, ca_cert_der, leaf_sha256, records, task)
}

#[tokio::test]
async fn tier1_proxy_streams_large_20_mib_upload_and_enforces_256_mib_cap_and_streaming_exfil() {
    use sha2::{Digest, Sha256};

    let real_secret = "ghp_streaming_upload_secret_9876543210";
    let (approved_addr, approved_ca, approved_pin, approved_recs, approved_task) =
        start_local_streaming_tls_server().await;
    let (_unapproved_addr, unapproved_ca, _unapproved_pin, unapproved_recs, unapproved_task) =
        start_local_streaming_tls_server().await;

    let approved_origin = ApprovedOrigin::parse(
        &format!("https://127.0.0.1:{}", approved_addr.port()),
        Vec::new(),
        Some("/repos/".to_owned()),
        Some(approved_pin),
    )
    .unwrap();

    let proxy = EgressProxyServer::start(
        vec![ProxySecretMapping {
            env_var: "GH_TOKEN".to_owned(),
            label: "kp://sandbox/GitHub/PAT".to_owned(),
            secret: Zeroizing::new(real_secret.to_owned()),
            username: None,
            approved_origins: vec![approved_origin],
        }],
        TlsTrustOptions {
            extra_roots: vec![approved_ca, unapproved_ca],
        },
    )
    .await
    .unwrap();

    let placeholder = proxy.placeholder_env().get("GH_TOKEN").unwrap().clone();
    let proxy_auth = parse_proxy_auth_header(proxy.proxy_url());
    let proxy_ca_der = pem_to_cert_der(proxy.ca_cert_pem());

    // Helper to open an authenticated CONNECT + TLS tunnel to `(host, port)` through the proxy.
    let open_tunnel = |port: u16| {
        let proxy_addr = proxy.addr();
        let auth = proxy_auth.clone();
        let ca_der = proxy_ca_der.clone();
        async move {
            let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
            let connect_req = format!(
                "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Authorization: {auth}\r\n\r\n"
            );
            tcp.write_all(connect_req.as_bytes()).await.unwrap();
            let mut reader = BufReader::new(tcp);
            let mut status_line = String::new();
            reader.read_line(&mut status_line).await.unwrap();
            assert!(
                status_line.starts_with("HTTP/1.1 200"),
                "CONNECT failed: {status_line}"
            );
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
            }
            let tcp = reader.into_inner();
            let (client_cfg, _) = build_tls_client_config(
                None,
                vec![b"http/1.1".to_vec()],
                &TlsTrustOptions {
                    extra_roots: vec![ca_der],
                },
            )
            .unwrap();
            let connector = TlsConnector::from(client_cfg);
            let server_name = ServerName::try_from("127.0.0.1".to_owned()).unwrap();
            connector.connect(server_name, tcp).await.unwrap()
        }
    };

    // 1. Stream a 20 MiB (> 16 MiB) binary upload with Content-Length preserved and Bearer auth swapped!
    {
        let payload_len: usize = 20 * 1024 * 1024;
        let chunk_block = vec![0x5Au8; 256 * 1024];
        let mut expected_hasher = Sha256::new();
        for _ in 0..(payload_len / chunk_block.len()) {
            expected_hasher.update(&chunk_block);
        }
        let expected_sha256 = hex::encode(expected_hasher.finalize());

        let mut tls = open_tunnel(approved_addr.port()).await;
        let header_block = format!(
            "POST /repos/org/proj/releases/1/assets?name=archive.zip HTTP/1.1\r\n\
             Host: 127.0.0.1:{}\r\n\
             Authorization: Bearer {placeholder}\r\n\
             Content-Type: application/zip\r\n\
             Content-Length: {payload_len}\r\n\
             Connection: close\r\n\r\n",
            approved_addr.port()
        );
        tls.write_all(header_block.as_bytes()).await.unwrap();
        for _ in 0..(payload_len / chunk_block.len()) {
            tls.write_all(&chunk_block).await.unwrap();
        }
        tls.flush().await.unwrap();

        let mut resp_raw = Vec::new();
        tls.read_to_end(&mut resp_raw).await.unwrap();
        let resp_text = String::from_utf8_lossy(&resp_raw);
        assert!(
            resp_text.starts_with("HTTP/1.1 200"),
            "expected 200 OK for 20 MiB streaming upload, got: {resp_text}"
        );
        let body_part = resp_text.split_once("\r\n\r\n").unwrap().1;
        let body_json: Value = serde_json::from_str(body_part).unwrap();
        assert_eq!(body_json["received_bytes"], payload_len);
        assert_eq!(body_json["sha256"], expected_sha256);

        let recs = approved_recs.lock();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].0, format!("Bearer {real_secret}"));
        assert_eq!(recs[0].1.as_deref(), Some(payload_len.to_string().as_str()));
        assert_eq!(recs[0].2, payload_len);
        assert_eq!(recs[0].3, expected_sha256);
    }

    // 2. Reject a request whose Content-Length exceeds 256 MiB immediately with 413 Payload Too Large!
    {
        let over_limit = MAX_PROXY_REQUEST_BODY_BYTES + 1;
        let mut tls = open_tunnel(approved_addr.port()).await;
        let header_block = format!(
            "POST /upload-too-big HTTP/1.1\r\n\
             Host: 127.0.0.1:{}\r\n\
             Content-Length: {over_limit}\r\n\
             Connection: close\r\n\r\n",
            approved_addr.port()
        );
        tls.write_all(header_block.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();

        let mut resp_raw = Vec::new();
        let _ = tls.read_to_end(&mut resp_raw).await;
        let resp_text = String::from_utf8_lossy(&resp_raw);
        assert!(
            resp_text.starts_with("HTTP/1.1 413"),
            "expected 413 Payload Too Large for > 256 MiB Content-Length, got: {resp_text}"
        );
        assert!(resp_text.contains("256 MiB"));
        // Upstream must NOT have received a second request!
        assert_eq!(approved_recs.lock().len(), 1);
    }

    // 3. Reject a chunked stream exceeding 256 MiB cleanly with 413 Payload Too Large (bounded memory)!
    {
        let tls = open_tunnel(approved_addr.port()).await;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let (tx, rx) =
            tokio::sync::mpsc::channel::<Result<hyper::body::Frame<Bytes>, Infallible>>(2);
        let producer = tokio::spawn(async move {
            let one_mib = Bytes::from(vec![b'A'; 1024 * 1024]);
            for _ in 0..257 {
                if tx
                    .send(Ok(hyper::body::Frame::data(one_mib.clone())))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        struct ChanBody(tokio::sync::mpsc::Receiver<Result<hyper::body::Frame<Bytes>, Infallible>>);
        impl hyper::body::Body for ChanBody {
            type Data = Bytes;
            type Error = Infallible;
            fn poll_frame(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>>
            {
                self.0.poll_recv(cx)
            }
        }

        let req = Request::builder()
            .method("POST")
            .uri("/repos/chunked-too-big")
            .header(HOST, format!("127.0.0.1:{}", approved_addr.port()))
            .body(ChanBody(rx))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "expected 413 Payload Too Large for > 256 MiB chunked stream"
        );
        let resp_body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(
            String::from_utf8_lossy(&resp_body).contains("256 MiB"),
            "unexpected 413 body: {}",
            String::from_utf8_lossy(&resp_body)
        );
        producer.abort();
    }

    // 4. Streaming exfil past 1 MiB split across chunk boundaries MUST be blocked (403) & recorded!
    //    Send to `approved_addr` on an UNAPPROVED path (`/exfil-stream`, outside `/repos/`) so
    //    SSRF permits the loopback connection and the mid-stream placeholder scanner is exercised!
    {
        let tls = open_tunnel(approved_addr.port()).await;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let pad_len = 1536 * 1024; // 1.5 MiB before the split placeholder
        let total_len = pad_len + placeholder.len() + 64;
        let ph_owned = placeholder.clone();
        let (tx, rx) =
            tokio::sync::mpsc::channel::<Result<hyper::body::Frame<Bytes>, Infallible>>(4);
        let producer = tokio::spawn(async move {
            let pad_block = Bytes::from(vec![b'B'; 256 * 1024]);
            for _ in 0..(pad_len / pad_block.len()) {
                if tx
                    .send(Ok(hyper::body::Frame::data(pad_block.clone())))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            // Split the 38-byte placeholder across 3 separate body frames!
            let ph_bytes = ph_owned.as_bytes();
            let _ = tx
                .send(Ok(hyper::body::Frame::data(Bytes::copy_from_slice(
                    &ph_bytes[..4],
                ))))
                .await;
            let _ = tx
                .send(Ok(hyper::body::Frame::data(Bytes::copy_from_slice(
                    &ph_bytes[4..19],
                ))))
                .await;
            let _ = tx
                .send(Ok(hyper::body::Frame::data(Bytes::copy_from_slice(
                    &ph_bytes[19..],
                ))))
                .await;
            let _ = tx
                .send(Ok(hyper::body::Frame::data(Bytes::from(vec![b'C'; 64]))))
                .await;
        });

        struct FixedChanBody {
            rx: tokio::sync::mpsc::Receiver<Result<hyper::body::Frame<Bytes>, Infallible>>,
            remaining: u64,
        }
        impl hyper::body::Body for FixedChanBody {
            type Data = Bytes;
            type Error = Infallible;
            fn poll_frame(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>>
            {
                match self.rx.poll_recv(cx) {
                    std::task::Poll::Ready(Some(Ok(frame))) => {
                        if let Some(d) = frame.data_ref() {
                            self.remaining = self.remaining.saturating_sub(d.len() as u64);
                        }
                        std::task::Poll::Ready(Some(Ok(frame)))
                    }
                    other => other,
                }
            }
            fn size_hint(&self) -> hyper::body::SizeHint {
                hyper::body::SizeHint::with_exact(self.remaining)
            }
        }

        let req = Request::builder()
            .method("POST")
            .uri("/exfil-stream")
            .header(HOST, format!("127.0.0.1:{}", approved_addr.port()))
            .header(CONTENT_LENGTH, total_len.to_string())
            .body(FixedChanBody {
                rx,
                remaining: total_len as u64,
            })
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 Forbidden for mid-stream split-placeholder exfil"
        );
        assert!(
            !proxy.exfil_events().is_empty(),
            "expected recorded ExfilBlockedEvent for streaming exfil"
        );
        // Upstream MUST NOT have completed the blocked streaming exfil request (still only Part 1)!
        assert_eq!(
            approved_recs.lock().len(),
            1,
            "upstream must not complete a blocked streaming exfil request"
        );
        assert!(unapproved_recs.lock().is_empty());
        producer.abort();
    }

    // 5. Reject malformed/conflicting framing headers (RFC 9112 §6.3 smuggling defense) with 400!
    {
        let mut tls = open_tunnel(approved_addr.port()).await;
        let bad_te_req = format!(
            "POST /repos/smuggle HTTP/1.1\r\n\
             Host: 127.0.0.1:{}\r\n\
             Transfer-Encoding: gzip, chunked\r\n\
             Connection: close\r\n\r\n\
             0\r\n\r\n",
            approved_addr.port()
        );
        tls.write_all(bad_te_req.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();

        let mut resp_raw = Vec::new();
        let _ = tls.read_to_end(&mut resp_raw).await;
        let resp_text = String::from_utf8_lossy(&resp_raw);
        assert!(
            resp_text.starts_with("HTTP/1.1 400"),
            "expected 400 Bad Request for non-chunked Transfer-Encoding, got: {resp_text}"
        );
    }

    // 6. Happy-path > 1 MiB `Transfer-Encoding: chunked` upload succeeds with exact SHA-256!
    {
        let tls = open_tunnel(approved_addr.port()).await;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let chunk_block = vec![0x3Cu8; 256 * 1024];
        let num_chunks = 8usize; // 2 MiB (> 1 MiB streaming threshold)
        let expected_len = chunk_block.len() * num_chunks;
        let mut hasher = Sha256::new();
        for _ in 0..num_chunks {
            hasher.update(&chunk_block);
        }
        let expected_sha = hex::encode(hasher.finalize());

        let (tx, rx) =
            tokio::sync::mpsc::channel::<Result<hyper::body::Frame<Bytes>, Infallible>>(2);
        let producer = tokio::spawn(async move {
            let b = Bytes::from(chunk_block);
            for _ in 0..num_chunks {
                if tx
                    .send(Ok(hyper::body::Frame::data(b.clone())))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        struct ChunkBody(
            tokio::sync::mpsc::Receiver<Result<hyper::body::Frame<Bytes>, Infallible>>,
        );
        impl hyper::body::Body for ChunkBody {
            type Data = Bytes;
            type Error = Infallible;
            fn poll_frame(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>>
            {
                self.0.poll_recv(cx)
            }
        }

        let req = Request::builder()
            .method("POST")
            .uri("/repos/chunked-2mib")
            .header(HOST, format!("127.0.0.1:{}", approved_addr.port()))
            .header("Authorization", format!("Bearer {placeholder}"))
            .body(ChunkBody(rx))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let body_json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body_json["received_bytes"], expected_len);
        assert_eq!(body_json["sha256"], expected_sha);
        producer.abort();
    }

    approved_task.abort();
    unapproved_task.abort();
    proxy.shutdown().await;
}
