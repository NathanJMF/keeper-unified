//! Tier 1 — Zero-knowledge placeholder egress MITM proxy (`proxy_run`).
//!
//! Security invariants:
//! - Real secrets NEVER enter the child process environment, memory, or disk.
//! - Ephemeral ECDSA P-256 session CA generated via `rcgen` (`ring` only); CA private key stays
//!   strictly in RAM (`Zeroizing`), while ONLY the public CA cert PEM is written to a private
//!   temp file inside [`keeper_platform::acl::EphemeralSecretDir`].
//! - ECDSA P-256 leaf certs cached in a bounded in-memory LRU (256 entries), advertising
//!   HTTP/1.1 ALPN ONLY (`b"http/1.1"`); rejects `h2`, WebSocket upgrades, and non-HTTP tunnels.
//! - Binds `127.0.0.1:0` requiring a per-run high-entropy `Proxy-Authorization: Basic ...`
//!   credential (`407 Proxy Authentication Required` if missing/wrong).
//! - Enforces exact `CONNECT` authority == TLS SNI == HTTP `Host` header pinning, single-resolution
//!   DNS + IP SSRF guard, and full upstream TLS verification (including optional `certificate_sha256`).
//! - Rejects plain `http://` everywhere unless explicitly approved as `http://127.0.0.1:<port>`,
//!   `http://localhost:<port>`, or `http://[::1]:<port>`.
//! - Swaps `KP_PH_<32-hex>` -> real secret on approved origins (headers, decoded->swapped->re-encoded
//!   `Authorization: Basic`, request URI query, and buffered bodies up to 16 MiB with exact
//!   `Content-Length` recalculation).
//! - Immediately blocks (`403 Forbidden`) and logs an [`ExfilBlockedEvent`] if ANY placeholder
//!   (raw or inside decoded Basic auth) is sent to an unapproved origin.
//! - Forces `Accept-Encoding: identity` upstream, decompresses `gzip`/`deflate` cleanly or fails
//!   closed with `502 Bad Gateway` on unsupported encodings, and scrubs BOTH response headers and
//!   response bodies via [`keeper_core::redactor::StreamingRedactor`].

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine as _;
use http::header::{
    HeaderName, HeaderValue, ACCEPT_ENCODING, AUTHORIZATION, CONNECTION, CONTENT_ENCODING,
    CONTENT_LENGTH, HOST, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TRANSFER_ENCODING, UPGRADE,
};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use keeper_core::redactor::SecretRedactor;
use keeper_core::uri::validate_policy_origin;
use keeper_platform::acl::EphemeralSecretDir;
use keeper_platform::paths::resolve_executable_on_path;
use keeper_platform::process::{configure_tokio_command, ProcessGuard};
use parking_lot::Mutex;
use rand::RngCore;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, Ia5String, IsCa,
    KeyPair, KeyUsagePurpose, SanType, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::ServerConfig;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

use crate::contract::TransportError;
use crate::tls::{
    build_tls_client_config, decompress_bounded_body, normalize_sha256_pin,
    parse_single_content_encoding, TlsTrustOptions,
};

/// Prefix for every high-entropy Tier 1 placeholder injected into child environments.
pub const PLACEHOLDER_PREFIX: &str = "KP_PH_";
/// Maximum buffered HTTP request body size through the MITM proxy (16 MiB).
pub const MAX_PROXY_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum buffered HTTP response body size through the MITM proxy (16 MiB).
pub const MAX_PROXY_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum leaf certificate entries held in the bounded LRU cache.
pub const MAX_LEAF_CERT_CACHE_ENTRIES: usize = 256;
/// Maximum captured stdout/stderr bytes per stream (256 KiB).
pub const MAX_CHILD_STREAM_BYTES: usize = 256 * 1024;
/// Default child command timeout in seconds.
pub const DEFAULT_PROXY_TIMEOUT_SECS: u64 = 60;
/// Maximum child command timeout in seconds.
pub const MAX_PROXY_TIMEOUT_SECS: u64 = 300;
/// Default upstream request timeout in seconds.
pub const DEFAULT_UPSTREAM_TIMEOUT_SECS: u64 = 30;

/// Validated approved origin rule (host/port/scheme + optional method/path/cert constraints).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedOrigin {
    /// `"https"` or `"http"` (plain `"http"` only permitted for localhost/127.0.0.1/[::1]).
    pub scheme: String,
    /// Normalized lowercase host (IPv6 without brackets).
    pub host: String,
    /// Explicit TCP port.
    pub port: u16,
    /// Optional uppercase HTTP methods allowed (empty = all methods permitted).
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    /// Optional path prefix constraint (e.g. `"/repos/myorg/"`).
    #[serde(default)]
    pub path_prefix: Option<String>,
    /// Optional leaf SHA-256 certificate pin (64 lowercase hex chars).
    #[serde(default)]
    pub certificate_sha256: Option<String>,
}

impl ApprovedOrigin {
    /// Parses and validates an origin string (`https://host[:port]` or localhost `http://...`)
    /// with optional method, path prefix, and certificate pin constraints.
    pub fn parse(
        raw_origin: &str,
        allowed_methods: Vec<String>,
        path_prefix: Option<String>,
        certificate_sha256: Option<String>,
    ) -> Result<Self, TransportError> {
        let normalized = validate_policy_origin(raw_origin).map_err(|err| {
            TransportError::InvalidUsage(format!("invalid approved origin '{raw_origin}': {err}"))
        })?;
        let parsed = url::Url::parse(&normalized).map_err(|err| {
            TransportError::InvalidUsage(format!("invalid origin URL '{raw_origin}': {err}"))
        })?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        if scheme != "https" && scheme != "http" {
            return Err(TransportError::InvalidUsage(format!(
                "proxy origin must be https:// (or localhost http://), got '{raw_origin}'"
            )));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| TransportError::InvalidUsage(format!("missing host in '{raw_origin}'")))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let port = parsed.port_or_known_default().ok_or_else(|| {
            TransportError::InvalidUsage(format!("missing port in '{raw_origin}'"))
        })?;

        let methods = allowed_methods
            .into_iter()
            .map(|m| m.trim().to_ascii_uppercase())
            .filter(|m| !m.is_empty())
            .collect();

        let prefix = path_prefix
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty());
        if let Some(ref p) = prefix {
            if !p.starts_with('/') {
                return Err(TransportError::InvalidUsage(format!(
                    "path_prefix must start with '/': '{p}'"
                )));
            }
        }

        let cert_pin = certificate_sha256
            .as_deref()
            .map(normalize_sha256_pin)
            .transpose()?;

        Ok(Self {
            scheme,
            host,
            port,
            allowed_methods: methods,
            path_prefix: prefix,
            certificate_sha256: cert_pin,
        })
    }

    /// Canonical origin string (`scheme://host:port/`).
    pub fn canonical_origin(&self) -> String {
        let h = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("{}://{}:{}/", self.scheme, h, self.port)
    }

    /// Returns `true` when `(scheme, host, port)` match this origin exactly.
    pub fn matches_endpoint(&self, scheme: &str, host: &str, port: u16) -> bool {
        self.scheme.eq_ignore_ascii_case(scheme)
            && self.host.eq_ignore_ascii_case(host)
            && self.port == port
    }

    /// Returns `true` when endpoint, optional HTTP method, and optional path prefix all match.
    pub fn matches_request(
        &self,
        scheme: &str,
        host: &str,
        port: u16,
        method: &str,
        path: &str,
    ) -> bool {
        if !self.matches_endpoint(scheme, host, port) {
            return false;
        }
        if !self.allowed_methods.is_empty()
            && !self
                .allowed_methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(method))
        {
            return false;
        }
        if let Some(ref prefix) = self.path_prefix {
            if !path.starts_with(prefix) {
                return false;
            }
        }
        true
    }
}

/// One secret binding injected as a placeholder into a Tier 1 `proxy_run` child process.
#[derive(Clone)]
pub struct ProxySecretMapping {
    /// Environment variable name set in the child process (`VAR=KP_PH_...`).
    pub env_var: String,
    /// Human-readable redaction label (typically canonical `kp://...` URI).
    pub label: String,
    /// Real secret value (strictly kept inside broker/proxy RAM, never injected into child).
    pub secret: Zeroizing<String>,
    /// Optional username paired with this secret (used to redact `b64(user:pass)` variants).
    pub username: Option<String>,
    /// Approved origins permitted to receive this secret.
    pub approved_origins: Vec<ApprovedOrigin>,
}

impl std::fmt::Debug for ProxySecretMapping {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxySecretMapping")
            .field("env_var", &self.env_var)
            .field("label", &self.label)
            .field("secret_len", &self.secret.len())
            .field("approved_origins", &self.approved_origins)
            .finish()
    }
}

/// Recorded event whenever Tier 1 blocks a placeholder exfiltration attempt (`403 Forbidden`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExfilBlockedEvent {
    pub target_origin: String,
    pub method: String,
    pub path: String,
    pub secret_label: String,
    pub reason: String,
}

/// Specification for executing a child command behind the Tier 1 placeholder egress proxy.
#[derive(Debug, Clone)]
pub struct ProxyRunSpec {
    pub command: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub secrets: Vec<ProxySecretMapping>,
    pub extra_env: BTreeMap<String, String>,
    pub timeout_secs: u64,
    pub trust: TlsTrustOptions,
}

/// Result returned by [`run_proxy_command`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyRunResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub redacted_matches: usize,
    pub exfil_blocked_count: usize,
    pub exfil_events: Vec<ExfilBlockedEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic_hint: Option<String>,
    pub timed_out: bool,
}

/// Generates a random high-entropy placeholder `KP_PH_<32-hex>`.
pub fn generate_placeholder() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("{PLACEHOLDER_PREFIX}{}", hex::encode(bytes))
}

fn generate_proxy_password() -> Zeroizing<String> {
    let mut bytes = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let s = Zeroizing::new(hex::encode(bytes));
    bytes.fill(0);
    s
}

/// Ephemeral session CA (ECDSA P-256, `ring` only) with private key kept strictly in RAM.
struct EphemeralCa {
    cert: Certificate,
    key_pair: KeyPair,
    _key_pem_zeroized: Zeroizing<String>,
    cert_der: CertificateDer<'static>,
    cert_pem: String,
}

impl EphemeralCa {
    fn generate() -> Result<Self, TransportError> {
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| TransportError::Unavailable(format!("ephemeral CA keygen failed: {e}")))?;
        let key_pem_zeroized = Zeroizing::new(key_pair.serialize_pem());

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Keeper Ephemeral Session CA");
        dn.push(DnType::OrganizationName, "Keeper Local Proxy");
        params.distinguished_name = dn;

        let cert = params.self_signed(&key_pair).map_err(|e| {
            TransportError::Unavailable(format!("ephemeral CA self-sign failed: {e}"))
        })?;
        let cert_der = cert.der().clone();
        let cert_pem = cert.pem();

        Ok(Self {
            cert,
            key_pair,
            _key_pem_zeroized: key_pem_zeroized,
            cert_der,
            cert_pem,
        })
    }

    fn issue_leaf_server_config(&self, host: &str) -> Result<Arc<ServerConfig>, TransportError> {
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| TransportError::Unavailable(format!("leaf cert keygen failed: {e}")))?;

        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host);
        params.distinguished_name = dn;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];

        let san = if let Ok(ip) = host.parse::<IpAddr>() {
            SanType::IpAddress(ip)
        } else {
            let ia5 = Ia5String::try_from(host.to_owned()).map_err(|e| {
                TransportError::InvalidUsage(format!("invalid TLS hostname '{host}': {e}"))
            })?;
            SanType::DnsName(ia5)
        };
        params.subject_alt_names = vec![san];

        let leaf_cert = params
            .signed_by(&leaf_key, &self.cert, &self.key_pair)
            .map_err(|e| TransportError::Unavailable(format!("leaf cert signing failed: {e}")))?;

        let cert_chain = vec![leaf_cert.der().clone(), self.cert_der.clone()];
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| {
                TransportError::Unavailable(format!("MITM TLS server protocol setup failed: {e}"))
            })?
            .with_no_client_auth()
            .with_single_cert(cert_chain, private_key)
            .map_err(|e| {
                TransportError::Unavailable(format!("MITM TLS server cert setup failed: {e}"))
            })?;

        // Strictly advertise HTTP/1.1 ALPN only (reject h2 over MITM).
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(server_config))
    }
}

/// Bounded in-memory LRU cache of leaf TLS [`ServerConfig`]s (max 256 entries).
struct LeafCertCache {
    capacity: usize,
    order: VecDeque<String>,
    entries: HashMap<String, Arc<ServerConfig>>,
}

impl LeafCertCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            order: VecDeque::with_capacity(capacity),
            entries: HashMap::with_capacity(capacity),
        }
    }

    fn get_or_insert_with<F>(
        &mut self,
        host: &str,
        build: F,
    ) -> Result<Arc<ServerConfig>, TransportError>
    where
        F: FnOnce(&str) -> Result<Arc<ServerConfig>, TransportError>,
    {
        let key = host.to_ascii_lowercase();
        if let Some(cfg) = self.entries.get(&key).cloned() {
            if let Some(pos) = self.order.iter().position(|k| k == &key) {
                self.order.remove(pos);
            }
            self.order.push_back(key);
            return Ok(cfg);
        }

        let cfg = build(&key)?;
        if self.entries.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.entries.remove(&evicted);
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, Arc::clone(&cfg));
        Ok(cfg)
    }
}

struct RegisteredPlaceholder {
    placeholder: String,
    env_var: String,
    label: String,
    secret: Zeroizing<String>,
    approved_origins: Vec<ApprovedOrigin>,
}

struct ProxyState {
    ca: EphemeralCa,
    leaf_cache: Mutex<LeafCertCache>,
    expected_proxy_auth_header: Zeroizing<String>,
    placeholders: Vec<RegisteredPlaceholder>,
    redactor: Arc<SecretRedactor>,
    redacted_matches: AtomicUsize,
    exfil_events: Mutex<Vec<ExfilBlockedEvent>>,
    trust: TlsTrustOptions,
    upstream_timeout: Duration,
}

impl ProxyState {
    fn verify_proxy_auth(&self, headers: &http::HeaderMap) -> bool {
        let Some(val) = headers.get(PROXY_AUTHORIZATION) else {
            return false;
        };
        let Ok(raw) = val.to_str() else {
            return false;
        };
        let expected = self.expected_proxy_auth_header.as_bytes();
        let actual = raw.trim().as_bytes();
        actual.len() == expected.len() && bool::from(actual.ct_eq(expected))
    }

    fn leaf_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>, TransportError> {
        let mut cache = self.leaf_cache.lock();
        cache.get_or_insert_with(host, |h| self.ca.issue_leaf_server_config(h))
    }

    fn record_exfil(&self, event: ExfilBlockedEvent) {
        self.exfil_events.lock().push(event);
    }

    fn all_approved_origins(&self) -> Vec<&ApprovedOrigin> {
        let mut out = Vec::new();
        for p in &self.placeholders {
            for o in &p.approved_origins {
                out.push(o);
            }
        }
        out
    }

    fn matching_cert_pin(&self, scheme: &str, host: &str, port: u16) -> Option<String> {
        for p in &self.placeholders {
            for o in &p.approved_origins {
                if o.matches_endpoint(scheme, host, port) {
                    if let Some(ref pin) = o.certificate_sha256 {
                        return Some(pin.clone());
                    }
                }
            }
        }
        None
    }

    fn is_explicit_private_ip_allowed(
        &self,
        scheme: &str,
        host: &str,
        port: u16,
        ip: IpAddr,
    ) -> bool {
        let origins = self.all_approved_origins();
        is_private_ip_explicitly_approved(&origins, scheme, host, port, ip)
    }

    fn is_explicit_plain_http_allowed(&self, host: &str, port: u16) -> bool {
        self.placeholders.iter().any(|p| {
            p.approved_origins
                .iter()
                .any(|o| o.matches_endpoint("http", host, port))
        })
    }
}

/// Running Tier 1 placeholder egress MITM proxy handle.
pub struct EgressProxyServer {
    addr: SocketAddr,
    proxy_url: Zeroizing<String>,
    ca_dir: EphemeralSecretDir,
    ca_cert_path: PathBuf,
    ca_cert_pem: String,
    placeholder_env: BTreeMap<String, String>,
    state: Arc<ProxyState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_task: Option<tokio::task::JoinHandle<()>>,
}

impl EgressProxyServer {
    /// Starts a hardened localhost MITM proxy on `127.0.0.1:0` with ephemeral CA and per-run auth.
    pub async fn start(
        secrets: Vec<ProxySecretMapping>,
        trust: TlsTrustOptions,
    ) -> Result<Self, TransportError> {
        let ca = EphemeralCa::generate()?;
        let ca_dir = EphemeralSecretDir::create().map_err(|e| {
            TransportError::Unavailable(format!("failed to create ephemeral CA dir: {e}"))
        })?;

        let mut bundle_pem = String::new();
        if let Some(sys_bundle) = keeper_platform::paths::discover_ca_bundle() {
            if let Ok(sys_text) = std::fs::read_to_string(&sys_bundle) {
                bundle_pem.push_str(&sys_text);
                if !bundle_pem.ends_with('\n') {
                    bundle_pem.push('\n');
                }
            }
        }
        bundle_pem.push_str(&ca.cert_pem);

        let ca_cert_path = ca_dir
            .write_secret("keeper-session-ca.pem", bundle_pem.as_bytes())
            .map_err(|e| {
                TransportError::Unavailable(format!("failed to write ephemeral CA bundle: {e}"))
            })?;
        let ca_cert_pem = ca.cert_pem.clone();

        let proxy_pass = generate_proxy_password();
        let auth_raw = Zeroizing::new(format!("keeper:{}", proxy_pass.as_str()));
        let expected_proxy_auth_header = Zeroizing::new(format!(
            "Basic {}",
            B64_STANDARD.encode(auth_raw.as_bytes())
        ));

        let mut redactor_builder = SecretRedactor::builder();
        let mut placeholders = Vec::with_capacity(secrets.len());
        let mut placeholder_env = BTreeMap::new();

        for mapping in secrets {
            if mapping.env_var.trim().is_empty() {
                return Err(TransportError::InvalidUsage(
                    "proxy secret env_var must not be empty".to_owned(),
                ));
            }
            if let Some(ref user) = mapping.username {
                redactor_builder.add_secret_with_username(
                    &mapping.label,
                    user,
                    mapping.secret.as_str(),
                );
            } else {
                redactor_builder.add_secret(&mapping.label, mapping.secret.as_str());
            }
            let ph = generate_placeholder();
            placeholder_env.insert(mapping.env_var.clone(), ph.clone());
            placeholders.push(RegisteredPlaceholder {
                placeholder: ph,
                env_var: mapping.env_var,
                label: mapping.label,
                secret: mapping.secret,
                approved_origins: mapping.approved_origins,
            });
        }

        let redactor = Arc::new(redactor_builder.build());
        let state = Arc::new(ProxyState {
            ca,
            leaf_cache: Mutex::new(LeafCertCache::new(MAX_LEAF_CERT_CACHE_ENTRIES)),
            expected_proxy_auth_header,
            placeholders,
            redactor,
            redacted_matches: AtomicUsize::new(0),
            exfil_events: Mutex::new(Vec::new()),
            trust,
            upstream_timeout: Duration::from_secs(DEFAULT_UPSTREAM_TIMEOUT_SECS),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| {
            TransportError::Unavailable(format!("failed to bind localhost MITM proxy: {e}"))
        })?;
        let addr = listener.local_addr().map_err(|e| {
            TransportError::Unavailable(format!("failed to read MITM proxy local_addr: {e}"))
        })?;
        let proxy_url = Zeroizing::new(format!(
            "http://keeper:{}@127.0.0.1:{}",
            proxy_pass.as_str(),
            addr.port()
        ));

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let accept_state = Arc::clone(&state);
        let server_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                let st = Arc::clone(&accept_state);
                                tokio::spawn(async move {
                                    let _ = serve_proxy_connection(stream, st).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(Self {
            addr,
            proxy_url,
            ca_dir,
            ca_cert_path,
            ca_cert_pem,
            placeholder_env,
            state,
            shutdown_tx: Some(shutdown_tx),
            server_task: Some(server_task),
        })
    }

    /// Localhost listening address (`127.0.0.1:<port>`).
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Authenticated proxy URL (`http://keeper:<pass>@127.0.0.1:<port>`).
    pub fn proxy_url(&self) -> &str {
        self.proxy_url.as_str()
    }

    /// Path to the private temporary public CA PEM bundle file.
    pub fn ca_cert_path(&self) -> &Path {
        &self.ca_cert_path
    }

    /// Ephemeral public CA certificate PEM string (useful for test TLS clients).
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Placeholder environment variables (`ENV_VAR -> KP_PH_<32-hex>`).
    pub fn placeholder_env(&self) -> &BTreeMap<String, String> {
        &self.placeholder_env
    }

    /// Shared redactor built from all registered secrets.
    pub fn redactor(&self) -> Arc<SecretRedactor> {
        Arc::clone(&self.state.redactor)
    }

    /// Current count of response secret redactions performed by the proxy.
    pub fn redacted_matches(&self) -> usize {
        self.state.redacted_matches.load(Ordering::SeqCst)
    }

    /// Snapshot of all recorded exfiltration-blocked events.
    pub fn exfil_events(&self) -> Vec<ExfilBlockedEvent> {
        self.state.exfil_events.lock().clone()
    }

    /// Shuts down the proxy listener and cleans up the ephemeral CA bundle file.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.server_task.take() {
            handle.abort();
            let _ = handle.await;
        }
        self.ca_dir.cleanup();
    }
}

impl Drop for EgressProxyServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.server_task.take() {
            handle.abort();
        }
        self.ca_dir.cleanup();
    }
}

async fn serve_proxy_connection(stream: TcpStream, state: Arc<ProxyState>) -> Result<(), String> {
    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);
    let service = service_fn(move |req: Request<Incoming>| {
        let st = Arc::clone(&state);
        async move { Ok::<_, Infallible>(handle_outer_proxy_request(req, st).await) }
    });
    hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(false)
        .serve_connection(io, service)
        .with_upgrades()
        .await
        .map_err(|e| e.to_string())
}

fn plain_response(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(CONTENT_LENGTH, body.len().to_string())
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .expect("valid plain response")
}

fn proxy_auth_required_response() -> Response<Full<Bytes>> {
    let body = "Proxy authentication required";
    Response::builder()
        .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
        .header(PROXY_AUTHENTICATE, "Basic realm=\"keeper-proxy\"")
        .header(CONTENT_LENGTH, body.len().to_string())
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .expect("valid 407 response")
}

async fn handle_outer_proxy_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
) -> Response<Full<Bytes>> {
    if !state.verify_proxy_auth(req.headers()) {
        return proxy_auth_required_response();
    }

    if req.method() == Method::CONNECT {
        return handle_connect_request(req, state).await;
    }

    // Plain HTTP absolute-form proxy request (`http://host[:port]/path`).
    if is_upgrade_request(req.headers()) {
        return plain_response(
            StatusCode::FORBIDDEN,
            "WebSocket and protocol upgrades are forbidden through Keeper proxy",
        );
    }

    let uri = req.uri().clone();
    let Some(scheme) = uri.scheme_str() else {
        return plain_response(
            StatusCode::BAD_REQUEST,
            "Proxy request requires an absolute URI",
        );
    };
    if !scheme.eq_ignore_ascii_case("http") {
        return plain_response(
            StatusCode::FORBIDDEN,
            "Only CONNECT (HTTPS) or approved localhost http:// is permitted",
        );
    }
    let Some(authority) = uri.authority() else {
        return plain_response(StatusCode::BAD_REQUEST, "Missing authority in proxy URI");
    };
    let (target_host, target_port) = match parse_host_port(authority.as_str(), 80) {
        Ok(pair) => pair,
        Err(_) => return plain_response(StatusCode::BAD_REQUEST, "Invalid proxy authority"),
    };

    // Enforce Host header pinning when present.
    if let Some(host_hdr) = req.headers().get(HOST) {
        let Ok(host_str) = host_hdr.to_str() else {
            return plain_response(StatusCode::BAD_REQUEST, "Invalid Host header");
        };
        match parse_host_port(host_str, 80) {
            Ok((h, p)) if h.eq_ignore_ascii_case(&target_host) && p == target_port => {}
            _ => {
                return plain_response(
                    StatusCode::MISDIRECTED_REQUEST,
                    "Host header does not match target authority",
                );
            }
        }
    }

    // Buffer request & check for exfil BEFORE rejecting non-localhost plain http://, so exfil
    // attempts over plain http:// still log an ExfilBlockedEvent!
    let method = req.method().clone();
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());
    let headers = req.headers().clone();
    let body_bytes = match read_bounded_incoming(req.into_body(), MAX_PROXY_REQUEST_BODY_BYTES)
        .await
    {
        Ok(b) => b,
        Err(StatusCode::PAYLOAD_TOO_LARGE) => {
            return plain_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Request body exceeds 16 MiB limit",
            );
        }
        Err(_) => return plain_response(StatusCode::BAD_REQUEST, "Failed reading request body"),
    };

    if !state.is_explicit_plain_http_allowed(&target_host, target_port) {
        // Record exfil event if any placeholder was being sent over plain HTTP!
        let _ = inspect_and_swap_request(
            &state,
            "http",
            &target_host,
            target_port,
            method.as_str(),
            &path_and_query,
            &headers,
            &body_bytes,
        );
        return plain_response(
            StatusCode::FORBIDDEN,
            "Plain http:// is forbidden unless explicitly approved for localhost",
        );
    }

    forward_mitm_http_request(
        &state,
        "http",
        &target_host,
        target_port,
        method,
        path_and_query,
        headers,
        body_bytes,
    )
    .await
}

async fn handle_connect_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
) -> Response<Full<Bytes>> {
    let authority_str = match req.uri().authority() {
        Some(a) => a.as_str().to_owned(),
        None => req.uri().to_string(),
    };
    let (target_host, target_port) = match parse_connect_authority(&authority_str) {
        Ok(pair) => pair,
        Err(_) => return plain_response(StatusCode::BAD_REQUEST, "Invalid CONNECT authority"),
    };

    let server_config = match state.leaf_config_for_host(&target_host) {
        Ok(cfg) => cfg,
        Err(_) => {
            return plain_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Failed to generate ephemeral TLS leaf certificate",
            );
        }
    };

    tokio::spawn(async move {
        let Ok(upgraded) = hyper::upgrade::on(req).await else {
            return;
        };
        let acceptor = TlsAcceptor::from(server_config);
        let Ok(tls_stream) = acceptor.accept(TokioIo::new(upgraded)).await else {
            return;
        };

        // Enforce HTTP/1.1 ALPN only (reject h2 or other negotiated protocols).
        let (_, server_conn) = tls_stream.get_ref();
        if let Some(alpn) = server_conn.alpn_protocol() {
            if alpn != b"http/1.1" {
                return;
            }
        }

        // Enforce strict CONNECT authority == TLS SNI pinning.
        let is_ip = target_host.parse::<IpAddr>().is_ok();
        match server_conn.server_name() {
            Some(sni) => {
                if !sni.eq_ignore_ascii_case(&target_host) {
                    return;
                }
            }
            None => {
                // RFC 6066 omits SNI for IP literals; DNS hostnames MUST send matching SNI.
                if !is_ip {
                    return;
                }
            }
        }

        let host_arc = Arc::new(target_host);
        let inner_service = service_fn(move |inner_req: Request<Incoming>| {
            let st = Arc::clone(&state);
            let h = Arc::clone(&host_arc);
            async move {
                Ok::<_, Infallible>(
                    handle_decrypted_https_request(inner_req, st, &h, target_port).await,
                )
            }
        });

        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(tls_stream), inner_service)
            .await;
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::new()))
        .expect("valid CONNECT 200")
}

async fn handle_decrypted_https_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    connect_host: &str,
    connect_port: u16,
) -> Response<Full<Bytes>> {
    // Reject WebSocket upgrades and non-HTTP tunneling over MITM.
    if is_upgrade_request(req.headers()) || req.method() == Method::CONNECT {
        return plain_response(
            StatusCode::FORBIDDEN,
            "WebSocket upgrades and nested tunnels are forbidden over Keeper MITM proxy",
        );
    }

    // Strictly verify HTTP Host header == CONNECT authority.
    let Some(host_val) = req.headers().get(HOST) else {
        return plain_response(StatusCode::BAD_REQUEST, "Missing HTTP Host header");
    };
    let Ok(host_str) = host_val.to_str() else {
        return plain_response(StatusCode::BAD_REQUEST, "Invalid HTTP Host header");
    };
    match parse_host_port(host_str, 443) {
        Ok((hdr_host, hdr_port))
            if hdr_host.eq_ignore_ascii_case(connect_host) && hdr_port == connect_port => {}
        _ => {
            return plain_response(
                StatusCode::MISDIRECTED_REQUEST,
                "HTTP Host header does not match CONNECT/SNI authority",
            );
        }
    }

    let method = req.method().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());
    let headers = req.headers().clone();
    let body_bytes = match read_bounded_incoming(req.into_body(), MAX_PROXY_REQUEST_BODY_BYTES)
        .await
    {
        Ok(b) => b,
        Err(StatusCode::PAYLOAD_TOO_LARGE) => {
            return plain_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Request body exceeds 16 MiB limit",
            );
        }
        Err(_) => return plain_response(StatusCode::BAD_REQUEST, "Failed reading request body"),
    };

    forward_mitm_http_request(
        &state,
        "https",
        connect_host,
        connect_port,
        method,
        path_and_query,
        headers,
        body_bytes,
    )
    .await
}

struct SwappedRequest {
    path_and_query: String,
    headers: http::HeaderMap,
    body: Zeroizing<Vec<u8>>,
}

#[allow(clippy::too_many_arguments)]
fn inspect_and_swap_request(
    state: &ProxyState,
    scheme: &str,
    target_host: &str,
    target_port: u16,
    method: &str,
    path_and_query: &str,
    headers: &http::HeaderMap,
    body: &[u8],
) -> Result<SwappedRequest, StatusCode> {
    let path_only = path_and_query
        .split_once('?')
        .map(|(p, _)| p)
        .unwrap_or(path_and_query);
    let target_origin = format_origin_string(scheme, target_host, target_port);

    // 1. Detect all registered placeholders present anywhere in headers (raw OR decoded Basic),
    //    URI path/query, or request body.
    let mut detected_indices: Vec<usize> = Vec::new();
    let mut basic_decoded: Vec<Zeroizing<Vec<u8>>> = Vec::new();

    for auth_val in headers.get_all(AUTHORIZATION) {
        if let Ok(auth_str) = auth_val.to_str() {
            if let Some(b64_part) = strip_basic_prefix(auth_str) {
                if let Ok(decoded) = B64_STANDARD.decode(b64_part.trim()) {
                    basic_decoded.push(Zeroizing::new(decoded));
                }
            }
        }
    }

    for (idx, ph) in state.placeholders.iter().enumerate() {
        let needle = ph.placeholder.as_bytes();
        let in_uri = path_and_query.contains(&ph.placeholder);
        let in_body = contains_subslice(body, needle);
        let in_headers = headers
            .values()
            .any(|v| contains_subslice(v.as_bytes(), needle));
        let in_basic = basic_decoded
            .iter()
            .any(|dec| contains_subslice(dec.as_slice(), needle));

        if in_uri || in_body || in_headers || in_basic {
            detected_indices.push(idx);
        }
    }

    // 2. Enforce hard exfil block (403) if ANY detected placeholder is not approved for this
    //    exact (scheme, host, port, method, path). Never touch the real secret on block!
    for &idx in &detected_indices {
        let ph = &state.placeholders[idx];
        let allowed = ph
            .approved_origins
            .iter()
            .any(|o| o.matches_request(scheme, target_host, target_port, method, path_only));
        if !allowed {
            state.record_exfil(ExfilBlockedEvent {
                target_origin: target_origin.clone(),
                method: method.to_owned(),
                path: path_only.to_owned(),
                secret_label: ph.label.clone(),
                reason: format!(
                    "Placeholder for '{}' ({}) blocked on unapproved origin {}",
                    ph.label, ph.env_var, target_origin
                ),
            });
            return Err(StatusCode::FORBIDDEN);
        }
    }

    // Also guard against unknown/tampered `KP_PH_<32-hex>` tokens sent to unapproved origins.
    if detected_indices.is_empty()
        && contains_any_kp_placeholder(path_and_query, headers, body, &basic_decoded)
    {
        let any_approved = state.placeholders.iter().any(|ph| {
            ph.approved_origins
                .iter()
                .any(|o| o.matches_request(scheme, target_host, target_port, method, path_only))
        });
        if !any_approved {
            state.record_exfil(ExfilBlockedEvent {
                target_origin: target_origin.clone(),
                method: method.to_owned(),
                path: path_only.to_owned(),
                secret_label: "unknown-placeholder".to_owned(),
                reason: format!(
                    "Unknown KP_PH_ placeholder blocked on unapproved origin {target_origin}"
                ),
            });
            return Err(StatusCode::FORBIDDEN);
        }
    }

    // 3. Perform placeholder -> real secret swapping for approved placeholders.
    let mut new_path_and_query = path_and_query.to_owned();
    let mut new_body = Zeroizing::new(body.to_vec());
    let mut new_headers = http::HeaderMap::new();

    for &idx in &detected_indices {
        let ph = &state.placeholders[idx];
        if new_path_and_query.contains(&ph.placeholder) {
            new_path_and_query = new_path_and_query.replace(&ph.placeholder, ph.secret.as_str());
        }
        if contains_subslice(new_body.as_slice(), ph.placeholder.as_bytes()) {
            let replaced = replace_bytes(
                new_body.as_slice(),
                ph.placeholder.as_bytes(),
                ph.secret.as_bytes(),
            );
            new_body = Zeroizing::new(replaced);
        }
    }

    for (name, val) in headers {
        let key_lower = name.as_str().to_ascii_lowercase();
        if matches!(
            key_lower.as_str(),
            "proxy-authorization"
                | "proxy-connection"
                | "keep-alive"
                | "transfer-encoding"
                | "content-length"
                | "accept-encoding"
                | "te"
                | "trailer"
                | "upgrade"
        ) {
            continue;
        }

        if name == AUTHORIZATION && !detected_indices.is_empty() {
            if let Ok(auth_str) = val.to_str() {
                if let Some(b64_part) = strip_basic_prefix(auth_str) {
                    if let Ok(mut decoded) = B64_STANDARD.decode(b64_part.trim()) {
                        let mut changed = false;
                        for &idx in &detected_indices {
                            let ph = &state.placeholders[idx];
                            if contains_subslice(&decoded, ph.placeholder.as_bytes()) {
                                decoded = replace_bytes(
                                    &decoded,
                                    ph.placeholder.as_bytes(),
                                    ph.secret.as_bytes(),
                                );
                                changed = true;
                            }
                        }
                        if changed {
                            let re_encoded =
                                Zeroizing::new(format!("Basic {}", B64_STANDARD.encode(&decoded)));
                            decoded.fill(0);
                            if let Ok(hv) = HeaderValue::from_str(re_encoded.as_str()) {
                                new_headers.append(name.clone(), hv);
                                continue;
                            }
                        }
                        decoded.fill(0);
                    }
                }
            }
        }

        if !detected_indices.is_empty() {
            let mut vbytes = val.as_bytes().to_vec();
            let mut changed = false;
            for &idx in &detected_indices {
                let ph = &state.placeholders[idx];
                if contains_subslice(&vbytes, ph.placeholder.as_bytes()) {
                    vbytes =
                        replace_bytes(&vbytes, ph.placeholder.as_bytes(), ph.secret.as_bytes());
                    changed = true;
                }
            }
            if changed {
                let hv = HeaderValue::from_bytes(&vbytes).map_err(|_| StatusCode::BAD_REQUEST)?;
                vbytes.fill(0);
                new_headers.append(name.clone(), hv);
                continue;
            }
        }

        new_headers.append(name.clone(), val.clone());
    }

    // Always force uncompressed upstream responses for reliable scrubbing.
    new_headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));

    // Always set accurate Content-Length (especially critical after body swapping).
    if !new_body.is_empty()
        || matches!(method, "POST" | "PUT" | "PATCH")
        || headers.contains_key(CONTENT_LENGTH)
    {
        if let Ok(cl) = HeaderValue::from_str(&new_body.len().to_string()) {
            new_headers.insert(CONTENT_LENGTH, cl);
        }
    }

    // Ensure Host header matches target authority.
    let authority_host = format_host_header(target_host, target_port, scheme == "https");
    if let Ok(hv) = HeaderValue::from_str(&authority_host) {
        new_headers.insert(HOST, hv);
    }

    Ok(SwappedRequest {
        path_and_query: new_path_and_query,
        headers: new_headers,
        body: new_body,
    })
}

#[allow(clippy::too_many_arguments)]
async fn forward_mitm_http_request(
    state: &ProxyState,
    scheme: &str,
    target_host: &str,
    target_port: u16,
    method: Method,
    path_and_query: String,
    headers: http::HeaderMap,
    body: Vec<u8>,
) -> Response<Full<Bytes>> {
    let swapped = match inspect_and_swap_request(
        state,
        scheme,
        target_host,
        target_port,
        method.as_str(),
        &path_and_query,
        &headers,
        &body,
    ) {
        Ok(s) => s,
        Err(status) => {
            return plain_response(
                status,
                if status == StatusCode::FORBIDDEN {
                    "Keeper proxy blocked secret exfiltration to unapproved origin"
                } else {
                    "Invalid request through Keeper proxy"
                },
            );
        }
    };

    // Single-resolution DNS + IP SSRF check.
    let validated_addr = match resolve_and_validate_socket_addr(
        target_host,
        target_port,
        state.upstream_timeout,
        |ip| state.is_explicit_private_ip_allowed(scheme, target_host, target_port, ip),
    )
    .await
    {
        Ok(addr) => addr,
        Err(TransportError::InvalidUsage(_)) => {
            return plain_response(
                StatusCode::FORBIDDEN,
                "Upstream destination IP blocked by SSRF policy",
            );
        }
        Err(_) => {
            return plain_response(
                StatusCode::BAD_GATEWAY,
                "Failed to resolve upstream destination",
            );
        }
    };

    let tcp = match timeout(state.upstream_timeout, TcpStream::connect(validated_addr)).await {
        Ok(Ok(stream)) => stream,
        _ => {
            return plain_response(
                StatusCode::BAD_GATEWAY,
                "Failed to connect to upstream destination",
            );
        }
    };
    let _ = tcp.set_nodelay(true);

    let uri: Uri = match swapped.path_and_query.parse() {
        Ok(u) => u,
        Err(_) => return plain_response(StatusCode::BAD_REQUEST, "Invalid target URI"),
    };
    let mut req_builder = Request::builder().method(method).uri(uri);
    let Some(hdrs) = req_builder.headers_mut() else {
        return plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Header builder error");
    };
    *hdrs = swapped.headers;

    let body_vec = swapped.body.to_vec();
    let upstream_req = match req_builder.body(Full::new(Bytes::from(body_vec))) {
        Ok(r) => r,
        Err(_) => return plain_response(StatusCode::BAD_REQUEST, "Invalid upstream HTTP request"),
    };

    let upstream_resp = if scheme == "https" {
        let expected_pin = state.matching_cert_pin(scheme, target_host, target_port);
        let (client_cfg, _verifier) =
            match build_tls_client_config(expected_pin, vec![b"http/1.1".to_vec()], &state.trust) {
                Ok(pair) => pair,
                Err(_) => {
                    return plain_response(
                        StatusCode::BAD_GATEWAY,
                        "Upstream TLS configuration failed",
                    );
                }
            };
        let Ok(server_name) = ServerName::try_from(target_host.to_owned()) else {
            return plain_response(StatusCode::BAD_REQUEST, "Invalid upstream TLS SNI host");
        };
        let connector = TlsConnector::from(client_cfg);
        let tls = match timeout(state.upstream_timeout, connector.connect(server_name, tcp)).await {
            Ok(Ok(stream)) => stream,
            _ => {
                return plain_response(
                    StatusCode::BAD_GATEWAY,
                    "Upstream TLS handshake or certificate verification failed",
                );
            }
        };
        let io = TokioIo::new(tls);
        let (mut sender, conn) = match hyper::client::conn::http1::handshake(io).await {
            Ok(pair) => pair,
            Err(_) => {
                return plain_response(
                    StatusCode::BAD_GATEWAY,
                    "Upstream HTTP/1.1 handshake failed",
                );
            }
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });
        match timeout(state.upstream_timeout, sender.send_request(upstream_req)).await {
            Ok(Ok(resp)) => resp,
            _ => return plain_response(StatusCode::BAD_GATEWAY, "Upstream HTTP request failed"),
        }
    } else {
        let io = TokioIo::new(tcp);
        let (mut sender, conn) = match hyper::client::conn::http1::handshake(io).await {
            Ok(pair) => pair,
            Err(_) => {
                return plain_response(
                    StatusCode::BAD_GATEWAY,
                    "Upstream HTTP/1.1 handshake failed",
                );
            }
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });
        match timeout(state.upstream_timeout, sender.send_request(upstream_req)).await {
            Ok(Ok(resp)) => resp,
            _ => return plain_response(StatusCode::BAD_GATEWAY, "Upstream HTTP request failed"),
        }
    };

    scrub_and_build_response(upstream_resp, state).await
}

async fn scrub_and_build_response(
    upstream_resp: Response<Incoming>,
    state: &ProxyState,
) -> Response<Full<Bytes>> {
    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();

    let content_encoding = match parse_single_content_encoding(&resp_headers) {
        Ok(enc) => enc,
        Err(_) => {
            return plain_response(
                StatusCode::BAD_GATEWAY,
                "Upstream returned unsupported, multi-layer, or non-UTF-8 Content-Encoding; failing closed to protect secret redaction",
            );
        }
    };

    let raw_body = match timeout(
        state.upstream_timeout,
        read_bounded_incoming(upstream_resp.into_body(), MAX_PROXY_RESPONSE_BODY_BYTES),
    )
    .await
    {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => {
            return plain_response(
                StatusCode::BAD_GATEWAY,
                "Upstream response exceeded 16 MiB limit",
            );
        }
        Err(_) => {
            return plain_response(
                StatusCode::GATEWAY_TIMEOUT,
                "Timed out reading upstream response body",
            );
        }
    };

    // Compression safety: decompress gzip/deflate cleanly; FAIL CLOSED with 502 on unsupported encodings!
    let plain_body = match decompress_bounded_body(
        &raw_body,
        &content_encoding,
        MAX_PROXY_RESPONSE_BODY_BYTES,
    ) {
        Ok(b) => b,
        Err(_) => {
            return plain_response(
                StatusCode::BAD_GATEWAY,
                "Upstream returned unsupported or corrupted Content-Encoding; failing closed to protect secret redaction",
            );
        }
    };

    // Scrub response body via StreamingRedactor.
    let mut body_stream = state.redactor.streaming();
    let mut scrubbed_body = Vec::with_capacity(plain_body.len());
    let mut total_matches = 0usize;
    for chunk in plain_body.chunks(8192) {
        let step = body_stream.push_bytes(chunk);
        scrubbed_body.extend_from_slice(&step.output);
        total_matches += step.match_count;
    }
    let tail = body_stream.finish_bytes();
    scrubbed_body.extend_from_slice(&tail.output);
    total_matches += tail.match_count;

    // Scrub ALL response headers (`Location`, `Set-Cookie`, `WWW-Authenticate`, `Link`, etc.).
    let mut out_builder = Response::builder().status(status);
    let Some(out_headers) = out_builder.headers_mut() else {
        return plain_response(StatusCode::INTERNAL_SERVER_ERROR, "Response header error");
    };

    for (name, val) in &resp_headers {
        if *name == TRANSFER_ENCODING || *name == CONTENT_LENGTH || *name == CONTENT_ENCODING {
            continue;
        }
        if let Ok(val_str) = val.to_str() {
            let red = state.redactor.redact(val_str);
            total_matches += red.match_count;
            if let Ok(clean_hv) = HeaderValue::from_str(&red.output) {
                out_headers.append(name.clone(), clean_hv);
            }
        } else {
            let red = state.redactor.redact_bytes(val.as_bytes());
            total_matches += red.match_count;
            if let Ok(clean_hv) = HeaderValue::from_bytes(&red.output) {
                out_headers.append(name.clone(), clean_hv);
            }
        }
    }

    if total_matches > 0 {
        state
            .redacted_matches
            .fetch_add(total_matches, Ordering::SeqCst);
    }

    if let Ok(cl) = HeaderValue::from_str(&scrubbed_body.len().to_string()) {
        out_headers.insert(CONTENT_LENGTH, cl);
    }

    out_builder
        .body(Full::new(Bytes::from(scrubbed_body)))
        .unwrap_or_else(|_| plain_response(StatusCode::BAD_GATEWAY, "Failed constructing response"))
}

/// Runs a child command behind a fresh Tier 1 [`EgressProxyServer`] with `ProcessGuard` cleanup
/// and streaming stdout/stderr redaction.
pub async fn run_proxy_command(spec: ProxyRunSpec) -> Result<ProxyRunResult, TransportError> {
    if spec.command.is_empty() {
        return Err(TransportError::InvalidUsage(
            "proxy_run requires a non-empty command".to_owned(),
        ));
    }
    let program = resolve_executable_on_path(&spec.command[0]).ok_or_else(|| {
        TransportError::InvalidUsage(format!(
            "executable '{}' was not found on PATH",
            spec.command[0]
        ))
    })?;

    let timeout_secs = if spec.timeout_secs == 0 {
        DEFAULT_PROXY_TIMEOUT_SECS
    } else {
        spec.timeout_secs.min(MAX_PROXY_TIMEOUT_SECS)
    };

    let proxy = EgressProxyServer::start(spec.secrets, spec.trust).await?;
    let redactor = proxy.redactor();

    let mut cmd = tokio::process::Command::new(&program);
    cmd.args(&spec.command[1..]);
    if let Some(ref cwd) = spec.cwd {
        cmd.current_dir(cwd);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Inject non-secret extra env first (so proxy & placeholder env always take precedence).
    for (k, v) in &spec.extra_env {
        cmd.env(k, v);
    }

    // Inject ONLY placeholders (NEVER real secrets!).
    for (var, placeholder) in proxy.placeholder_env() {
        cmd.env(var, placeholder);
    }

    // Inject authenticated localhost proxy URLs & clear NO_PROXY so proxy cannot be bypassed.
    let proxy_url = proxy.proxy_url().to_owned();
    cmd.env("HTTPS_PROXY", &proxy_url);
    cmd.env("HTTP_PROXY", &proxy_url);
    cmd.env("https_proxy", &proxy_url);
    cmd.env("http_proxy", &proxy_url);
    cmd.env("NO_PROXY", "");
    cmd.env("no_proxy", "");

    // Inject ephemeral public CA bundle path across OpenSSL/curl/Node/Python/Git.
    let ca_path = proxy.ca_cert_path().to_path_buf();
    cmd.env("SSL_CERT_FILE", &ca_path);
    cmd.env("CURL_CA_BUNDLE", &ca_path);
    cmd.env("NODE_EXTRA_CA_CERTS", &ca_path);
    cmd.env("REQUESTS_CA_BUNDLE", &ca_path);
    cmd.env("GIT_SSL_CAINFO", &ca_path);
    #[cfg(windows)]
    {
        cmd.env("GIT_HTTP_SSLBACKEND", "openssl");
    }

    configure_tokio_command(&mut cmd);
    let mut guard = ProcessGuard::new()
        .map_err(|e| TransportError::Unavailable(format!("ProcessGuard init failed: {e}")))?;

    let mut child = cmd
        .spawn()
        .map_err(|e| TransportError::Unavailable(format!("failed to spawn command: {e}")))?;
    if let Some(pid) = child.id() {
        let _ = guard.attach_pid(pid);
    }

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_redactor = Arc::clone(&redactor);
    let stdout_task = tokio::spawn(async move {
        match stdout_pipe {
            Some(pipe) => read_stream_redacted(pipe, out_redactor, MAX_CHILD_STREAM_BYTES).await,
            None => (String::new(), 0usize),
        }
    });

    let err_redactor = Arc::clone(&redactor);
    let stderr_task = tokio::spawn(async move {
        match stderr_pipe {
            Some(pipe) => read_stream_redacted(pipe, err_redactor, MAX_CHILD_STREAM_BYTES).await,
            None => (String::new(), 0usize),
        }
    });

    let mut timed_out = false;
    let exit_code = match timeout(Duration::from_secs(timeout_secs), child.wait()).await {
        Ok(Ok(status)) => status.code(),
        Ok(Err(e)) => {
            guard.terminate();
            proxy.shutdown().await;
            return Err(TransportError::Unavailable(format!(
                "failed waiting for child process: {e}"
            )));
        }
        Err(_) => {
            timed_out = true;
            guard.terminate();
            let _ = child.kill().await;
            let _ = child.wait().await;
            None
        }
    };

    drop(guard);

    let (stdout, out_matches) = stdout_task.await.unwrap_or_default();
    let (stderr, err_matches) = stderr_task.await.unwrap_or_default();

    let proxy_redacted = proxy.redacted_matches();
    let exfil_events = proxy.exfil_events();
    let exfil_blocked_count = exfil_events.len();
    proxy.shutdown().await;

    let diagnostic_hint = detect_windows_tls_diagnostic_hint(&stderr);

    Ok(ProxyRunResult {
        exit_code,
        stdout,
        stderr,
        redacted_matches: proxy_redacted + out_matches + err_matches,
        exfil_blocked_count,
        exfil_events,
        diagnostic_hint,
        timed_out,
    })
}

/// Detects Windows Schannel/CryptoAPI ephemeral-CA rejection patterns in stderr and returns
/// an actionable guidance hint pointing the agent toward `http_request` or Tier 2 `run_command`.
pub fn detect_windows_tls_diagnostic_hint(stderr: &str) -> Option<String> {
    let lower = stderr.to_ascii_lowercase();
    let patterns = [
        "schannel:",
        "sec_e_untrusted_root",
        "crypt_e_no_revocation_check",
        "cert_e_untrustedroot",
        "x509: certificate signed by unknown authority",
        "unable to get local issuer certificate",
        "self-signed certificate in certificate chain",
        "certificate_verify_failed",
    ];
    if patterns.iter().any(|p| lower.contains(p)) {
        Some(
            "Detected TLS trust rejection (e.g. Windows Schannel/CryptoAPI or Go ignoring SSL_CERT_FILE). \
             For single API calls, use `http_request` (Tier 1); for CLIs that ignore custom CA bundles, \
             use `run_command` (Tier 2) or configure OpenSSL TLS."
                .to_owned(),
        )
    } else {
        None
    }
}

pub(crate) async fn read_stream_redacted<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    redactor: Arc<SecretRedactor>,
    max_bytes: usize,
) -> (String, usize) {
    let mut stream = SecretRedactor::streaming_shared(redactor);
    let mut out = Vec::new();
    let mut total_matches = 0usize;
    let mut buf = [0u8; 4096];
    let mut truncated = false;

    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                let step = stream.push_bytes(&buf[..n]);
                total_matches += step.match_count;
                if out.len() < max_bytes {
                    let take = (max_bytes - out.len()).min(step.output.len());
                    out.extend_from_slice(&step.output[..take]);
                    if take < step.output.len() {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }

    let tail = stream.finish_bytes();
    total_matches += tail.match_count;
    if out.len() < max_bytes {
        let take = (max_bytes - out.len()).min(tail.output.len());
        out.extend_from_slice(&tail.output[..take]);
        if take < tail.output.len() {
            truncated = true;
        }
    } else if !tail.output.is_empty() {
        truncated = true;
    }

    let mut text = String::from_utf8_lossy(&out).into_owned();
    if truncated {
        text.push_str("\n...[output truncated]");
    }
    (text, total_matches)
}

/// Resolves DNS ONCE for `(host, port)`, validates every resolved IP against SSRF rules
/// (allowing private/loopback IPs ONLY when `allow_private_ip(ip)` returns `true`), and returns
/// the first validated [`SocketAddr`].
pub(crate) async fn resolve_and_validate_socket_addr<F>(
    host: &str,
    port: u16,
    lookup_timeout: Duration,
    allow_private_ip: F,
) -> Result<SocketAddr, TransportError>
where
    F: Fn(IpAddr) -> bool,
{
    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        timeout(lookup_timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| TransportError::Timeout)?
            .map_err(|e| TransportError::Unavailable(format!("DNS resolution failed: {e}")))?
            .collect()
    };

    if addrs.is_empty() {
        return Err(TransportError::Unavailable(
            "destination resolved to no IP addresses".to_owned(),
        ));
    }

    for addr in &addrs {
        let ip = addr.ip();
        if is_ssrf_blocked_ip(ip) && !allow_private_ip(ip) {
            return Err(TransportError::InvalidUsage(format!(
                "destination IP {ip} is blocked by SSRF policy (not explicitly approved)"
            )));
        }
    }

    Ok(addrs[0])
}

/// Returns `true` when `ip` is a loopback, link-local, RFC1918 private, CGNAT, ULA, unspecified,
/// broadcast, or multicast address that MUST be blocked by SSRF policy unless explicitly approved.
pub fn is_ssrf_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_ssrf_blocked_v4(v4),
        IpAddr::V6(v6) => is_ssrf_blocked_v6(v6),
    }
}

fn is_ssrf_blocked_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        // CGNAT 100.64.0.0/10
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // Benchmarking 198.18.0.0/15
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // Reserved 240.0.0.0/4
        || o[0] >= 240
}

fn is_ssrf_blocked_v6(v6: Ipv6Addr) -> bool {
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_ssrf_blocked_v4(mapped_v4);
    }
    let seg0 = v6.segments()[0];
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        // Unique Local Address fc00::/7
        || (seg0 & 0xfe00) == 0xfc00
        // Link-local unicast fe80::/10
        || (seg0 & 0xffc0) == 0xfe80
}

/// Checks whether a private/loopback `ip` is explicitly permitted by `origins` for `(scheme, host, port)`.
pub(crate) fn is_private_ip_explicitly_approved(
    origins: &[&ApprovedOrigin],
    scheme: &str,
    host: &str,
    port: u16,
    ip: IpAddr,
) -> bool {
    origins.iter().any(|o| {
        if !o.matches_endpoint(scheme, host, port) {
            return false;
        }
        if let Ok(origin_ip) = o.host.parse::<IpAddr>() {
            return origin_ip == ip;
        }
        o.host.eq_ignore_ascii_case("localhost") && ip.is_loopback()
    })
}

fn is_upgrade_request(headers: &http::HeaderMap) -> bool {
    if headers.contains_key(UPGRADE) {
        return true;
    }
    headers.get_all(CONNECTION).iter().any(|v| {
        v.to_str().ok().is_some_and(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        })
    })
}

fn parse_connect_authority(authority: &str) -> Result<(String, u16), ()> {
    let trimmed = authority.trim();
    if trimmed.is_empty() || trimmed.contains('@') || trimmed.contains('/') {
        return Err(());
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (addr, after) = rest.split_once(']').ok_or(())?;
        let ip: Ipv6Addr = addr.parse().map_err(|_| ())?;
        let port_str = after.strip_prefix(':').ok_or(())?;
        let port: u16 = port_str.parse().map_err(|_| ())?;
        if port == 0 {
            return Err(());
        }
        Ok((ip.to_string(), port))
    } else {
        let (host, port_str) = trimmed.rsplit_once(':').ok_or(())?;
        if host.is_empty() || host.contains(':') {
            return Err(());
        }
        let port: u16 = port_str.parse().map_err(|_| ())?;
        if port == 0 {
            return Err(());
        }
        Ok((host.to_ascii_lowercase(), port))
    }
}

pub(crate) fn parse_host_port(raw: &str, default_port: u16) -> Result<(String, u16), ()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('@') || trimmed.contains('/') {
        return Err(());
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (addr, after) = rest.split_once(']').ok_or(())?;
        let ip: Ipv6Addr = addr.parse().map_err(|_| ())?;
        let port = if after.is_empty() {
            default_port
        } else {
            let p: u16 = after.strip_prefix(':').ok_or(())?.parse().map_err(|_| ())?;
            if p == 0 {
                return Err(());
            }
            p
        };
        Ok((ip.to_string(), port))
    } else if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return Err(());
        }
        let port: u16 = port_str.parse().map_err(|_| ())?;
        if port == 0 {
            return Err(());
        }
        Ok((host.to_ascii_lowercase(), port))
    } else {
        Ok((trimmed.to_ascii_lowercase(), default_port))
    }
}

fn format_host_header(host: &str, port: u16, is_https: bool) -> String {
    let bare = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if (is_https && port == 443) || (!is_https && port == 80) {
        bare
    } else {
        format!("{bare}:{port}")
    }
}

fn format_origin_string(scheme: &str, host: &str, port: u16) -> String {
    let h = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    format!("{scheme}://{h}:{port}/")
}

fn strip_basic_prefix(auth_value: &str) -> Option<&str> {
    let trimmed = auth_value.trim();
    let (scheme, rest) = trimmed.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("basic") {
        Some(rest.trim())
    } else {
        None
    }
}

fn contains_any_kp_placeholder(
    path_and_query: &str,
    headers: &http::HeaderMap,
    body: &[u8],
    basic_decoded: &[Zeroizing<Vec<u8>>],
) -> bool {
    let prefix = PLACEHOLDER_PREFIX.as_bytes();
    path_and_query.contains(PLACEHOLDER_PREFIX)
        || contains_subslice(body, prefix)
        || headers
            .values()
            .any(|v| contains_subslice(v.as_bytes(), prefix))
        || basic_decoded
            .iter()
            .any(|b| contains_subslice(b.as_slice(), prefix))
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if i + needle.len() <= haystack.len() && &haystack[i..i + needle.len()] == needle {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

async fn read_bounded_incoming(
    mut body: Incoming,
    max_bytes: usize,
) -> Result<Vec<u8>, StatusCode> {
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Some(data) = frame.data_ref() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            out.extend_from_slice(data);
        }
    }
    Ok(out)
}

// Keep unused-import warning away when HeaderName is used in tests/exports.
#[allow(dead_code)]
fn _assert_header_name(_: HeaderName) {}
