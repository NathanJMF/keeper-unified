//! TLS 1.3-only certificate-pinned HTTPS client for Keeper v0.5.0 Remote User Prompts.
//!
//! Enforces:
//! - Pre-connect DNS resolution with strict all-IP validation via
//!   [`keeper_core::remote::is_private_lan_or_tailscale_ip`] (never filters mixed results).
//! - Direct dialing of validated [`SocketAddr`]s with a bounded TCP connect timeout (default 4s).
//! - TLS 1.3 only + mandatory non-optional SHA-256 leaf certificate pin via [`KeeperCertVerifier`].
//! - Bounded `Zeroizing<Vec<u8>>` response body reading (max 64 KiB).
//! - Explicit distinction between allowlisted offline fallback errors and fail-closed errors.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::header::{ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use keeper_core::origin::Destination;
use keeper_core::protocol::sanitize_error_detail;
use keeper_core::remote::{
    is_private_lan_or_tailscale_ip, validate_cert_pin_sha256, validate_remote_endpoint_url,
    RemoteErrorResponse, RemotePingResponse, RemotePromptCreateRequest, RemotePromptCreateResponse,
    RemotePromptPollResponse, REMOTE_LONG_POLL_MAX_SECS, REMOTE_MAX_BODY_BYTES,
    REMOTE_PROTOCOL_VERSION, REMOTE_RETRIEVAL_NONCE_HEADER,
};
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::tls::KeeperCertVerifier;

/// Default TCP connect and TLS handshake timeout for remote receiver requests (4 seconds).
pub const DEFAULT_REMOTE_CONNECT_TIMEOUT: Duration = Duration::from_secs(4);

/// Default HTTP read timeout for non-long-poll remote requests (`ping`, `create`, `cancel`).
const DEFAULT_REMOTE_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration for connecting to a paired Remote User Prompt Receiver.
#[derive(Clone)]
pub struct RemoteClientConfig {
    /// Strict `https://host:port` origin of the remote receiver.
    pub endpoint_url: String,
    /// Mandatory 64-hex SHA-256 leaf certificate pin (non-optional).
    pub cert_sha256: String,
    /// Per-VM pairing Bearer token (`kp_rt_...`).
    pub token: Zeroizing<String>,
    /// Permits loopback (`127.0.0.0/8`, `::1`) targets (tests / local dev only).
    pub allow_loopback: bool,
    /// TCP connect & TLS handshake timeout (defaults to 4 seconds).
    pub connect_timeout: Duration,
}

impl RemoteClientConfig {
    /// Creates a [`RemoteClientConfig`] with the default 4-second connect timeout.
    pub fn new(
        endpoint_url: impl Into<String>,
        cert_sha256: impl Into<String>,
        token: Zeroizing<String>,
        allow_loopback: bool,
    ) -> Self {
        Self {
            endpoint_url: endpoint_url.into(),
            cert_sha256: cert_sha256.into(),
            token,
            allow_loopback,
            connect_timeout: DEFAULT_REMOTE_CONNECT_TIMEOUT,
        }
    }
}

impl fmt::Debug for RemoteClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteClientConfig")
            .field("endpoint_url", &self.endpoint_url)
            .field("cert_sha256", &self.cert_sha256)
            .field("token", &"[REDACTED]")
            .field("allow_loopback", &self.allow_loopback)
            .field("connect_timeout", &self.connect_timeout)
            .finish()
    }
}

/// Typed errors returned by the pinned Remote User Prompt client.
///
/// Explicitly separates allowlisted offline fallback causes from fail-closed errors
/// via [`RemoteClientError::is_fallback_eligible`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RemoteClientError {
    // Allowlisted offline / paused / locked fallback causes:
    #[error("remote receiver TCP connection timed out")]
    ConnectTimeout,
    #[error("remote receiver refused TCP connection")]
    ConnectRefused,
    #[error("remote receiver network or host is unreachable")]
    NetworkUnreachable,
    #[error("remote receiver hostname could not be resolved")]
    DnsUnreachable,
    #[error("remote receiver is paused")]
    ReceiverPaused,
    #[error("remote receiver is locked")]
    ReceiverLocked,

    // Fail-closed causes (MUST NOT trigger local fallback):
    #[error("remote receiver rejected credentials (401 Unauthorized)")]
    Unauthorized,
    #[error("remote receiver forbade request (403 Forbidden)")]
    Forbidden,
    #[error("remote prompt was not found (404 Not Found)")]
    NotFound,
    #[error("remote prompt is gone or already consumed (410 Gone)")]
    Gone,
    #[error("remote receiver rate limit exceeded (429 Too Many Requests)")]
    RateLimited,
    #[error("invalid remote request: {0}")]
    BadRequest(String),
    #[error("remote TLS error: {0}")]
    TlsError(String),
    #[error("remote receiver TLS certificate pin mismatch")]
    PinMismatch,
    #[error("remote receiver resolved to disallowed IP address: {0}")]
    DisallowedIp(String),
    #[error("remote receiver returned malformed response: {0}")]
    MalformedResponse(String),
    #[error("remote receiver response exceeded maximum allowed size")]
    ResponseTooLarge,
    #[error("remote receiver read timed out")]
    ReadTimeout,
    #[error("remote receiver protocol version mismatch (got {0})")]
    ProtocolMismatch(u32),
    #[error("remote receiver server error ({0}): {1}")]
    ServerError(u16, String),
}

impl RemoteClientError {
    /// Returns `true` ONLY for the strictly allowlisted offline/paused/locked fallback causes.
    ///
    /// Authentication failures, TLS/pin errors, disallowed IPs, rate limits, malformed/oversized
    /// responses, read timeouts after connect, and server errors ALWAYS fail closed (`false`).
    pub const fn is_fallback_eligible(&self) -> bool {
        matches!(
            self,
            Self::ConnectTimeout
                | Self::ConnectRefused
                | Self::NetworkUnreachable
                | Self::DnsUnreachable
                | Self::ReceiverPaused
                | Self::ReceiverLocked
        )
    }
}

/// Validates that EVERY resolved [`SocketAddr`] passes [`is_private_lan_or_tailscale_ip`].
///
/// Fails the entire request with [`RemoteClientError::DisallowedIp`] if ANY address fails
/// (never filters mixed public/private DNS responses).
pub fn validate_resolved_ips(
    addrs: &[SocketAddr],
    allow_loopback: bool,
) -> Result<(), RemoteClientError> {
    if addrs.is_empty() {
        return Err(RemoteClientError::DnsUnreachable);
    }
    for addr in addrs {
        if !is_private_lan_or_tailscale_ip(addr.ip(), allow_loopback) {
            return Err(RemoteClientError::DisallowedIp(addr.ip().to_string()));
        }
    }
    Ok(())
}

/// Reads an HTTP response body into a bounded [`Zeroizing<Vec<u8>>`], failing with
/// [`RemoteClientError::ResponseTooLarge`] if the stream exceeds `max_bytes`.
pub async fn read_bounded_secret_body(
    mut body: Incoming,
    content_length_hint: Option<usize>,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, RemoteClientError> {
    if let Some(cl) = content_length_hint {
        if cl > max_bytes {
            return Err(RemoteClientError::ResponseTooLarge);
        }
    }
    let initial_cap = content_length_hint.unwrap_or(4096).min(max_bytes);
    let mut out = Zeroizing::new(Vec::with_capacity(initial_cap));

    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|err| {
            RemoteClientError::MalformedResponse(format!("failed to read response body: {err}"))
        })?;
        if let Some(chunk) = frame.data_ref() {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(RemoteClientError::ResponseTooLarge);
            }
            out.extend_from_slice(chunk);
        }
    }

    Ok(out)
}

/// Pings a paired Remote User Prompt Receiver (`GET /api/v1/remote/ping`).
///
/// Returns `(RemotePingResponse, latency_ms)` upon a `200 OK` response with matching
/// [`REMOTE_PROTOCOL_VERSION`].
pub async fn ping_remote_user(
    cfg: &RemoteClientConfig,
) -> Result<(RemotePingResponse, u64), RemoteClientError> {
    let started = Instant::now();
    let (status, body) = execute_remote_request(
        cfg,
        Method::GET,
        "/api/v1/remote/ping",
        None,
        None,
        DEFAULT_REMOTE_READ_TIMEOUT,
    )
    .await?;

    if status != StatusCode::OK {
        return Err(map_error_status(status, &body));
    }

    let parsed: RemotePingResponse = serde_json::from_slice(&body).map_err(|err| {
        RemoteClientError::MalformedResponse(format!("invalid ping JSON response: {err}"))
    })?;
    if parsed.protocol_version != REMOTE_PROTOCOL_VERSION {
        return Err(RemoteClientError::ProtocolMismatch(parsed.protocol_version));
    }

    let latency_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    Ok((parsed, latency_ms))
}

/// Submits a new remote prompt to a paired Receiver (`POST /api/v1/remote/prompts`).
pub async fn create_remote_prompt(
    cfg: &RemoteClientConfig,
    req: &RemotePromptCreateRequest,
) -> Result<RemotePromptCreateResponse, RemoteClientError> {
    let payload = Zeroizing::new(serde_json::to_vec(req).map_err(|err| {
        RemoteClientError::BadRequest(format!("failed to serialize prompt request: {err}"))
    })?);
    if payload.len() > REMOTE_MAX_BODY_BYTES {
        return Err(RemoteClientError::BadRequest(
            "prompt request exceeds maximum body size".to_owned(),
        ));
    }

    let (status, body) = execute_remote_request(
        cfg,
        Method::POST,
        "/api/v1/remote/prompts",
        Some(payload),
        None,
        DEFAULT_REMOTE_READ_TIMEOUT,
    )
    .await?;

    if status != StatusCode::CREATED {
        return Err(map_error_status(status, &body));
    }

    let parsed: RemotePromptCreateResponse = serde_json::from_slice(&body).map_err(|err| {
        RemoteClientError::MalformedResponse(format!("invalid create prompt response: {err}"))
    })?;
    if parsed.retrieval_nonce.trim().is_empty() {
        return Err(RemoteClientError::MalformedResponse(
            "receiver returned empty retrieval_nonce".to_owned(),
        ));
    }

    Ok(parsed)
}

/// Long-polls a remote prompt for its outcome (`GET /api/v1/remote/prompts/{id}?wait=...`).
///
/// Clamps `wait_secs` to `0..=REMOTE_LONG_POLL_MAX_SECS` (25s) and enforces a client read
/// timeout of `wait + 5s` so the client does not race the server's long-poll deadline.
pub async fn poll_remote_prompt(
    cfg: &RemoteClientConfig,
    remote_prompt_id: Uuid,
    retrieval_nonce: &str,
    wait_secs: u64,
) -> Result<RemotePromptPollResponse, RemoteClientError> {
    validate_nonce_header_value(retrieval_nonce)?;
    let clamped_wait = wait_secs.min(REMOTE_LONG_POLL_MAX_SECS);
    let path = format!("/api/v1/remote/prompts/{remote_prompt_id}?wait={clamped_wait}");
    let read_timeout = Duration::from_secs(clamped_wait.saturating_add(5));

    let (status, body) = execute_remote_request(
        cfg,
        Method::GET,
        &path,
        None,
        Some(retrieval_nonce),
        read_timeout,
    )
    .await?;

    if status != StatusCode::OK {
        return Err(map_error_status(status, &body));
    }

    serde_json::from_slice(&body).map_err(|err| {
        RemoteClientError::MalformedResponse(format!("invalid poll prompt response: {err}"))
    })
}

/// Cancels an abandoned remote prompt (`DELETE /api/v1/remote/prompts/{id}`).
///
/// Treats `204 No Content`, `200 OK`, `404 Not Found`, and `410 Gone` as clean cancellation.
pub async fn cancel_remote_prompt(
    cfg: &RemoteClientConfig,
    remote_prompt_id: Uuid,
    retrieval_nonce: &str,
) -> Result<(), RemoteClientError> {
    validate_nonce_header_value(retrieval_nonce)?;
    let path = format!("/api/v1/remote/prompts/{remote_prompt_id}");

    let (status, body) = execute_remote_request(
        cfg,
        Method::DELETE,
        &path,
        None,
        Some(retrieval_nonce),
        DEFAULT_REMOTE_READ_TIMEOUT,
    )
    .await?;

    if matches!(
        status,
        StatusCode::NO_CONTENT | StatusCode::OK | StatusCode::NOT_FOUND | StatusCode::GONE
    ) {
        return Ok(());
    }

    Err(map_error_status(status, &body))
}

async fn execute_remote_request(
    cfg: &RemoteClientConfig,
    method: Method,
    path_and_query: &str,
    json_body: Option<Zeroizing<Vec<u8>>>,
    retrieval_nonce: Option<&str>,
    read_timeout: Duration,
) -> Result<(StatusCode, Zeroizing<Vec<u8>>), RemoteClientError> {
    let normalized_url = validate_remote_endpoint_url(&cfg.endpoint_url)
        .map_err(|err| RemoteClientError::BadRequest(err.to_string()))?;
    let normalized_pin = validate_cert_pin_sha256(&cfg.cert_sha256)
        .map_err(|err| RemoteClientError::BadRequest(err.to_string()))?;

    if cfg.token.is_empty() || cfg.token.contains(['\r', '\n', '\0']) {
        return Err(RemoteClientError::BadRequest(
            "remote pairing token is empty or contains illegal header characters".to_owned(),
        ));
    }

    let dest = Destination::parse_https_origin(&normalized_url)
        .map_err(|err| RemoteClientError::BadRequest(err.to_string()))?;

    // 1. Resolve DNS and validate EVERY returned IP before dialing ANY socket.
    let addrs: Vec<SocketAddr> = timeout(
        cfg.connect_timeout,
        tokio::net::lookup_host((dest.host.as_str(), dest.port)),
    )
    .await
    .map_err(|_| RemoteClientError::ConnectTimeout)?
    .map_err(|_| RemoteClientError::DnsUnreachable)?
    .collect();

    validate_resolved_ips(&addrs, cfg.allow_loopback)?;

    // 2. Dial validated SocketAddr directly with bounded TCP connect timeout.
    let tcp = connect_validated_tcp(&addrs, cfg.connect_timeout).await?;
    let _ = tcp.set_nodelay(true);

    // 3. Perform TLS 1.3-only certificate-pinned handshake.
    let (tls_config, verifier) = build_tls13_pinned_config(normalized_pin)?;
    let server_name = ServerName::try_from(dest.host.clone()).map_err(|_| {
        RemoteClientError::BadRequest(format!("invalid TLS server host '{}'", dest.host))
    })?;
    let connector = TlsConnector::from(tls_config);
    let tls = timeout(cfg.connect_timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| RemoteClientError::TlsError("TLS 1.3 handshake timed out".to_owned()))?
        .map_err(|err| map_tls_error(&verifier, &err))?;

    // 4. Construct HTTP/1.1 request with sensitive auth/nonce headers.
    let authority_host = format_host_header(&dest.host, dest.port);
    let mut req_builder = Request::builder().method(method).uri(path_and_query);
    let headers = req_builder.headers_mut().ok_or_else(|| {
        RemoteClientError::BadRequest("failed to construct HTTP request headers".to_owned())
    })?;

    headers.insert(
        HOST,
        HeaderValue::from_str(&authority_host)
            .map_err(|_| RemoteClientError::BadRequest("invalid Host header".to_owned()))?,
    );
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));

    let bearer = Zeroizing::new(format!("Bearer {}", cfg.token.as_str()));
    let mut auth_val = HeaderValue::from_str(bearer.as_str()).map_err(|_| {
        RemoteClientError::BadRequest("remote pairing token contains non-ASCII bytes".to_owned())
    })?;
    auth_val.set_sensitive(true);
    headers.insert(AUTHORIZATION, auth_val);

    if let Some(nonce) = retrieval_nonce {
        let mut nonce_val = HeaderValue::from_str(nonce).map_err(|_| {
            RemoteClientError::BadRequest("invalid retrieval nonce header value".to_owned())
        })?;
        nonce_val.set_sensitive(true);
        headers.insert(
            HeaderName::from_static(REMOTE_RETRIEVAL_NONCE_HEADER),
            nonce_val,
        );
    }

    let body_bytes = if let Some(body) = json_body {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        Bytes::copy_from_slice(&body)
    } else {
        Bytes::new()
    };

    let req = req_builder
        .body(Full::new(body_bytes))
        .map_err(|err| RemoteClientError::BadRequest(format!("invalid HTTP request: {err}")))?;

    // 5. Execute HTTP/1.1 request and read bounded Zeroizing response within read_timeout.
    let io = TokioIo::new(tls);
    let response_fut = async move {
        let (mut sender, conn) = http1::handshake(io).await.map_err(|err| {
            RemoteClientError::MalformedResponse(format!("HTTP/1.1 handshake failed: {err}"))
        })?;
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let response = sender.send_request(req).await.map_err(|err| {
            RemoteClientError::MalformedResponse(format!("HTTP/1.1 request failed: {err}"))
        })?;

        let status = response.status();
        let content_length = parse_content_length(response.headers());
        let body =
            read_bounded_secret_body(response.into_body(), content_length, REMOTE_MAX_BODY_BYTES)
                .await?;
        drop(sender);
        conn_task.abort();
        Ok::<_, RemoteClientError>((status, body))
    };

    timeout(read_timeout, response_fut)
        .await
        .map_err(|_| RemoteClientError::ReadTimeout)?
}

fn build_tls13_pinned_config(
    normalized_pin: String,
) -> Result<(Arc<ClientConfig>, Arc<KeeperCertVerifier>), RemoteClientError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(
        KeeperCertVerifier::new(Some(normalized_pin), &[])
            .map_err(|err| RemoteClientError::TlsError(err.to_string()))?,
    );
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| RemoteClientError::TlsError(format!("TLS 1.3 setup failed: {err}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&verifier) as Arc<dyn ServerCertVerifier>)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((Arc::new(config), verifier))
}

async fn connect_validated_tcp(
    addrs: &[SocketAddr],
    connect_timeout: Duration,
) -> Result<TcpStream, RemoteClientError> {
    let deadline = Instant::now() + connect_timeout;
    let mut last_err: Option<io::Error> = None;

    for addr in addrs {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(RemoteClientError::ConnectTimeout);
        };
        match timeout(remaining, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => last_err = Some(err),
            Err(_) => return Err(RemoteClientError::ConnectTimeout),
        }
    }

    match last_err {
        Some(err) => Err(map_tcp_connect_error(&err)),
        None => Err(RemoteClientError::NetworkUnreachable),
    }
}

fn map_tcp_connect_error(err: &io::Error) -> RemoteClientError {
    match err.kind() {
        io::ErrorKind::ConnectionRefused => RemoteClientError::ConnectRefused,
        io::ErrorKind::TimedOut => RemoteClientError::ConnectTimeout,
        io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::AddrNotAvailable => RemoteClientError::NetworkUnreachable,
        _ => {
            #[cfg(windows)]
            if matches!(err.raw_os_error(), Some(10061)) {
                return RemoteClientError::ConnectRefused;
            }
            #[cfg(windows)]
            if matches!(err.raw_os_error(), Some(10060)) {
                return RemoteClientError::ConnectTimeout;
            }
            RemoteClientError::NetworkUnreachable
        }
    }
}

fn map_tls_error(verifier: &KeeperCertVerifier, err: &io::Error) -> RemoteClientError {
    if verifier.had_pin_mismatch() {
        return RemoteClientError::PinMismatch;
    }
    let detail = sanitize_error_detail(&err.to_string())
        .unwrap_or_else(|| "TLS handshake failed".to_owned());
    RemoteClientError::TlsError(detail)
}

fn map_error_status(status: StatusCode, body: &[u8]) -> RemoteClientError {
    match status {
        StatusCode::UNAUTHORIZED => RemoteClientError::Unauthorized,
        StatusCode::FORBIDDEN => RemoteClientError::Forbidden,
        StatusCode::NOT_FOUND => RemoteClientError::NotFound,
        StatusCode::GONE => RemoteClientError::Gone,
        StatusCode::LOCKED => RemoteClientError::ReceiverLocked,
        StatusCode::TOO_MANY_REQUESTS => RemoteClientError::RateLimited,
        StatusCode::SERVICE_UNAVAILABLE => {
            if let Ok(parsed) = serde_json::from_slice::<RemoteErrorResponse>(body) {
                if parsed.code == "paused" {
                    return RemoteClientError::ReceiverPaused;
                }
                return RemoteClientError::ServerError(
                    status.as_u16(),
                    scrub_body_message(parsed.message.as_bytes()),
                );
            }
            RemoteClientError::ReceiverPaused
        }
        StatusCode::BAD_REQUEST => RemoteClientError::BadRequest(extract_error_message(body)),
        other => RemoteClientError::ServerError(other.as_u16(), extract_error_message(body)),
    }
}

fn extract_error_message(body: &[u8]) -> String {
    if let Ok(parsed) = serde_json::from_slice::<RemoteErrorResponse>(body) {
        let msg = scrub_body_message(parsed.message.as_bytes());
        if !msg.is_empty() {
            return msg;
        }
    }
    let scrubbed = scrub_body_message(body);
    if scrubbed.is_empty() {
        "remote receiver rejected request".to_owned()
    } else {
        scrubbed
    }
}

fn scrub_body_message(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    keeper_core::scrub::scrub_error_text(
        &text,
        std::iter::empty::<&str>(),
        keeper_core::scrub::DEFAULT_SCRUB_MAX_LEN,
    )
}

fn validate_nonce_header_value(nonce: &str) -> Result<(), RemoteClientError> {
    if nonce.is_empty() || nonce.len() > 256 || nonce.contains(['\r', '\n', '\0']) {
        return Err(RemoteClientError::BadRequest(
            "retrieval_nonce is empty or contains illegal characters".to_owned(),
        ));
    }
    Ok(())
}

fn parse_content_length(headers: &HeaderMap) -> Option<usize> {
    headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
}

fn format_host_header(host: &str, port: u16) -> String {
    let bare = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == 443 {
        bare
    } else {
        format!("{bare}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::future::Future;
    use std::net::{IpAddr, Ipv4Addr};

    use chrono::Utc;
    use hyper::server::conn::http1 as server_http1;
    use hyper::service::service_fn;
    use hyper::Response;
    use keeper_core::remote::{
        RemoteJitDecision, RemotePromptApprovedPayload, RemotePromptKindSpec, SecretWireText,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::ServerConfig;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use crate::tls::cert_sha256_hex;

    fn generate_test_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>, String) {
        let ck = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".to_owned(),
            "localhost".to_owned(),
        ])
        .unwrap();
        let cert_der = CertificateDer::from(ck.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));
        let fp = cert_sha256_hex(&cert_der);
        (cert_der, key_der, fp)
    }

    async fn spawn_test_tls_server<F, Fut>(
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
        versions: &[&'static rustls::SupportedProtocolVersion],
        handler: F,
    ) -> (u16, tokio::task::JoinHandle<()>)
    where
        F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Response<Full<Bytes>>> + Send + 'static,
    {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut srv_cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handler = Arc::new(handler);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let io = TokioIo::new(tls_stream);
                    let svc = service_fn(move |req| {
                        let handler = Arc::clone(&handler);
                        async move { Ok::<_, std::convert::Infallible>(handler(req).await) }
                    });
                    let _ = server_http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        (port, handle)
    }

    #[test]
    fn error_fallback_allowlist_is_exact() {
        let fallback_eligible = [
            RemoteClientError::ConnectTimeout,
            RemoteClientError::ConnectRefused,
            RemoteClientError::NetworkUnreachable,
            RemoteClientError::DnsUnreachable,
            RemoteClientError::ReceiverPaused,
            RemoteClientError::ReceiverLocked,
        ];
        for err in &fallback_eligible {
            assert!(
                err.is_fallback_eligible(),
                "expected {err:?} to be fallback-eligible"
            );
        }

        let fail_closed = [
            RemoteClientError::Unauthorized,
            RemoteClientError::Forbidden,
            RemoteClientError::NotFound,
            RemoteClientError::Gone,
            RemoteClientError::RateLimited,
            RemoteClientError::BadRequest("bad".into()),
            RemoteClientError::TlsError("handshake".into()),
            RemoteClientError::PinMismatch,
            RemoteClientError::DisallowedIp("8.8.8.8".into()),
            RemoteClientError::MalformedResponse("bad json".into()),
            RemoteClientError::ResponseTooLarge,
            RemoteClientError::ReadTimeout,
            RemoteClientError::ProtocolMismatch(2),
            RemoteClientError::ServerError(500, "internal".into()),
        ];
        for err in &fail_closed {
            assert!(
                !err.is_fallback_eligible(),
                "expected {err:?} to fail closed (NOT fallback-eligible)"
            );
        }
    }

    #[test]
    fn client_config_debug_redacts_token() {
        let secret_token = "kp_rt_super_secret_token_material_1234567890";
        let cfg = RemoteClientConfig::new(
            "https://192.168.50.10:9443",
            "a".repeat(64),
            Zeroizing::new(secret_token.to_owned()),
            false,
        );
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(secret_token));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn resolved_ip_validation_rejects_any_mixed_public_or_disallowed_ip() {
        let mixed = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)), 9443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 9443),
        ];
        assert_eq!(
            validate_resolved_ips(&mixed, false),
            Err(RemoteClientError::DisallowedIp("8.8.8.8".to_owned()))
        );

        let loopback_only = vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            9443,
        )];
        assert_eq!(
            validate_resolved_ips(&loopback_only, false),
            Err(RemoteClientError::DisallowedIp("127.0.0.1".to_owned()))
        );
        assert!(validate_resolved_ips(&loopback_only, true).is_ok());
    }

    #[tokio::test]
    async fn tls13_pinned_client_handles_success_pin_mismatch_and_status_codes() {
        let (cert, key, fp) = generate_test_cert();
        let prompt_id = Uuid::new_v4();
        let expected_token = "kp_rt_test_token_0123456789abcdefghijklmnopqrstuvwxyz";
        let expected_nonce = "nonce-abc-1234567890";

        let expected_auth = format!("Bearer {expected_token}");
        let (port, srv) = spawn_test_tls_server(
            cert,
            key,
            &[&rustls::version::TLS13],
            move |req: Request<Incoming>| {
                let expected_auth = expected_auth.clone();
                async move {
                    let auth = req
                        .headers()
                        .get(AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth == "Bearer kp_rt_locked_token_0123456789abcdefghijkl" {
                        let body = serde_json::to_vec(&RemoteErrorResponse {
                            code: "locked".to_owned(),
                            message: "Receiver is locked".to_owned(),
                        })
                        .unwrap();
                        return Response::builder()
                            .status(StatusCode::LOCKED)
                            .body(Full::new(Bytes::from(body)))
                            .unwrap();
                    }
                    if auth == "Bearer kp_rt_paused_token_0123456789abcdefghijkl" {
                        let body = serde_json::to_vec(&RemoteErrorResponse {
                            code: "paused".to_owned(),
                            message: "Receiver is paused".to_owned(),
                        })
                        .unwrap();
                        return Response::builder()
                            .status(StatusCode::SERVICE_UNAVAILABLE)
                            .body(Full::new(Bytes::from(body)))
                            .unwrap();
                    }
                    if auth == "Bearer kp_rt_oversize_token_0123456789abcdefghij" {
                        return Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from(vec![
                                b'x';
                                REMOTE_MAX_BODY_BYTES + 1
                            ])))
                            .unwrap();
                    }
                    if auth == "Bearer kp_rt_mismatch_ver_0123456789abcdefghij" {
                        let body = serde_json::to_vec(&RemotePingResponse {
                            protocol_version: 99,
                            owner_label: "alice".to_owned(),
                            keeper_version: "0.9.0".to_owned(),
                            mode: "desktop".to_owned(),
                            pairing_label: "dev-vm-01".to_owned(),
                        })
                        .unwrap();
                        return Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from(body)))
                            .unwrap();
                    }
                    if auth != expected_auth {
                        let body = serde_json::to_vec(&RemoteErrorResponse {
                            code: "unauthorized".to_owned(),
                            message: "Invalid bearer token".to_owned(),
                        })
                        .unwrap();
                        return Response::builder()
                            .status(StatusCode::UNAUTHORIZED)
                            .body(Full::new(Bytes::from(body)))
                            .unwrap();
                    }

                    match (req.method(), req.uri().path()) {
                        (&Method::GET, "/api/v1/remote/ping") => {
                            let body = serde_json::to_vec(&RemotePingResponse {
                                protocol_version: REMOTE_PROTOCOL_VERSION,
                                owner_label: "alice".to_owned(),
                                keeper_version: "0.5.0".to_owned(),
                                mode: "desktop".to_owned(),
                                pairing_label: "dev-vm-01".to_owned(),
                            })
                            .unwrap();
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(body)))
                                .unwrap()
                        }
                        (&Method::POST, "/api/v1/remote/prompts") => {
                            let body = serde_json::to_vec(&RemotePromptCreateResponse {
                                remote_prompt_id: prompt_id,
                                retrieval_nonce: Zeroizing::new(expected_nonce.to_owned()),
                                expires_at: Utc::now() + chrono::Duration::seconds(120),
                            })
                            .unwrap();
                            Response::builder()
                                .status(StatusCode::CREATED)
                                .body(Full::new(Bytes::from(body)))
                                .unwrap()
                        }
                        (&Method::GET, p) if p == format!("/api/v1/remote/prompts/{prompt_id}") => {
                            let nonce = req
                                .headers()
                                .get(REMOTE_RETRIEVAL_NONCE_HEADER)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            if nonce != expected_nonce {
                                return Response::builder()
                                    .status(StatusCode::FORBIDDEN)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap();
                            }
                            let mut values = BTreeMap::new();
                            values.insert(
                                "password".to_owned(),
                                SecretWireText::new("remote-secret-value"),
                            );
                            let body = serde_json::to_vec(&RemotePromptPollResponse::Approved {
                                result: RemotePromptApprovedPayload::VaultCredential { values },
                            })
                            .unwrap();
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(body)))
                                .unwrap()
                        }
                        (&Method::DELETE, p)
                            if p == format!("/api/v1/remote/prompts/{prompt_id}") =>
                        {
                            Response::builder()
                                .status(StatusCode::NO_CONTENT)
                                .body(Full::new(Bytes::new()))
                                .unwrap()
                        }
                        (&Method::DELETE, _) => Response::builder()
                            .status(StatusCode::GONE)
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                        _ => Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    }
                }
            },
        )
        .await;

        let base_url = format!("https://127.0.0.1:{port}");
        let valid_cfg = RemoteClientConfig::new(
            &base_url,
            &fp,
            Zeroizing::new(expected_token.to_owned()),
            true,
        );

        // 1. Valid pin -> ping, create, poll, cancel all succeed.
        let (ping, _latency_ms) = ping_remote_user(&valid_cfg).await.unwrap();
        assert_eq!(ping.owner_label, "alice");
        assert_eq!(ping.pairing_label, "dev-vm-01");

        let create_req = RemotePromptCreateRequest {
            protocol_version: REMOTE_PROTOCOL_VERSION,
            client_request_id: Some(Uuid::new_v4()),
            reported_host: "dev-vm-01".to_owned(),
            reported_agent: "agent-cli".to_owned(),
            spec: RemotePromptKindSpec::JitApproval {
                tier: "tier1_https".to_owned(),
                tier_group: "network".to_owned(),
                tier_label: "HTTPS Request".to_owned(),
                summary: "GET https://api.example.com".to_owned(),
                rule_preview: "Allow HTTPS".to_owned(),
                origins: vec!["https://api.example.com".to_owned()],
                executable_name: None,
                consumer_id: None,
            },
        };
        let created = create_remote_prompt(&valid_cfg, &create_req).await.unwrap();
        assert_eq!(created.remote_prompt_id, prompt_id);
        assert_eq!(created.retrieval_nonce.as_str(), expected_nonce);

        let polled = poll_remote_prompt(&valid_cfg, prompt_id, expected_nonce, 1)
            .await
            .unwrap();
        match polled {
            RemotePromptPollResponse::Approved {
                result: RemotePromptApprovedPayload::VaultCredential { values },
            } => {
                assert_eq!(values["password"].as_str(), "remote-secret-value");
            }
            other => panic!("unexpected poll response: {other:?}"),
        }

        // Wrong nonce -> 403 Forbidden (fail-closed).
        let err = poll_remote_prompt(&valid_cfg, prompt_id, "wrong-nonce", 0)
            .await
            .unwrap_err();
        assert_eq!(err, RemoteClientError::Forbidden);
        assert!(!err.is_fallback_eligible());

        // Cancel returns Ok on 204 and 410 Gone.
        cancel_remote_prompt(&valid_cfg, prompt_id, expected_nonce)
            .await
            .unwrap();
        cancel_remote_prompt(&valid_cfg, Uuid::new_v4(), expected_nonce)
            .await
            .unwrap();

        // 2. Wrong pin -> PinMismatch (fail-closed).
        let wrong_pin = "0".repeat(64);
        let wrong_pin_cfg = RemoteClientConfig::new(
            &base_url,
            if wrong_pin == fp {
                "1".repeat(64)
            } else {
                wrong_pin
            },
            Zeroizing::new(expected_token.to_owned()),
            true,
        );
        let err = ping_remote_user(&wrong_pin_cfg).await.unwrap_err();
        assert_eq!(err, RemoteClientError::PinMismatch);
        assert!(!err.is_fallback_eligible());

        // 3. Wrong token -> 401 Unauthorized (fail-closed).
        let unauth_cfg = RemoteClientConfig::new(
            &base_url,
            &fp,
            Zeroizing::new("kp_rt_wrong_token_0123456789abcdefghijkl".to_owned()),
            true,
        );
        let err = ping_remote_user(&unauth_cfg).await.unwrap_err();
        assert_eq!(err, RemoteClientError::Unauthorized);
        assert!(!err.is_fallback_eligible());

        // 4. 423 -> ReceiverLocked (fallback-eligible).
        let locked_cfg = RemoteClientConfig::new(
            &base_url,
            &fp,
            Zeroizing::new("kp_rt_locked_token_0123456789abcdefghijkl".to_owned()),
            true,
        );
        let err = ping_remote_user(&locked_cfg).await.unwrap_err();
        assert_eq!(err, RemoteClientError::ReceiverLocked);
        assert!(err.is_fallback_eligible());

        // 5. 503 paused -> ReceiverPaused (fallback-eligible).
        let paused_cfg = RemoteClientConfig::new(
            &base_url,
            &fp,
            Zeroizing::new("kp_rt_paused_token_0123456789abcdefghijkl".to_owned()),
            true,
        );
        let err = ping_remote_user(&paused_cfg).await.unwrap_err();
        assert_eq!(err, RemoteClientError::ReceiverPaused);
        assert!(err.is_fallback_eligible());

        // 6. Response > 64 KiB -> ResponseTooLarge (fail-closed).
        let oversize_cfg = RemoteClientConfig::new(
            &base_url,
            &fp,
            Zeroizing::new("kp_rt_oversize_token_0123456789abcdefghij".to_owned()),
            true,
        );
        let err = ping_remote_user(&oversize_cfg).await.unwrap_err();
        assert_eq!(err, RemoteClientError::ResponseTooLarge);
        assert!(!err.is_fallback_eligible());

        // 7. Protocol version mismatch -> ProtocolMismatch(99) (fail-closed).
        let mismatch_cfg = RemoteClientConfig::new(
            &base_url,
            &fp,
            Zeroizing::new("kp_rt_mismatch_ver_0123456789abcdefghij".to_owned()),
            true,
        );
        let err = ping_remote_user(&mismatch_cfg).await.unwrap_err();
        assert_eq!(err, RemoteClientError::ProtocolMismatch(99));
        assert!(!err.is_fallback_eligible());

        // 8. Loopback blocked when allow_loopback == false -> DisallowedIp (fail-closed).
        let no_lo_cfg = RemoteClientConfig::new(
            &base_url,
            &fp,
            Zeroizing::new(expected_token.to_owned()),
            false,
        );
        let err = ping_remote_user(&no_lo_cfg).await.unwrap_err();
        assert_eq!(err, RemoteClientError::DisallowedIp("127.0.0.1".to_owned()));
        assert!(!err.is_fallback_eligible());

        srv.abort();

        // 9. Also verify TLS 1.2-only server is rejected (client enforces TLS 1.3 only!).
        let (cert12, key12, fp12) = generate_test_cert();
        let (port12, srv12) =
            spawn_test_tls_server(cert12, key12, &[&rustls::version::TLS12], |_req| async {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            })
            .await;
        let tls12_cfg = RemoteClientConfig::new(
            format!("https://127.0.0.1:{port12}"),
            &fp12,
            Zeroizing::new(expected_token.to_owned()),
            true,
        );
        let err = ping_remote_user(&tls12_cfg).await.unwrap_err();
        assert!(
            matches!(err, RemoteClientError::TlsError(_)),
            "expected TlsError against TLS 1.2-only server, got {err:?}"
        );
        assert!(!err.is_fallback_eligible());
        srv12.abort();

        // Silence unused import warning for RemoteJitDecision when testing approved payloads.
        let _ = RemoteJitDecision::AllowOnce;
    }

    #[tokio::test]
    async fn closed_port_maps_to_connect_refused_fallback_eligible() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);

        let cfg = RemoteClientConfig::new(
            format!("https://127.0.0.1:{closed_port}"),
            "a".repeat(64),
            Zeroizing::new("kp_rt_closed_port_token_0123456789abcdef".to_owned()),
            true,
        );
        let err = ping_remote_user(&cfg).await.unwrap_err();
        assert_eq!(err, RemoteClientError::ConnectRefused);
        assert!(err.is_fallback_eligible());
    }
}
