//! TLS 1.3 Remote User Prompt Receiver (`remote-receiver.json`, stable ECDSA P-256 cert,
//! pre-TLS private LAN/Tailscale IP check, per-VM Bearer SHA-256 auth, rate/concurrency caps,
//! lock/pause fail-closed enforcement, and consume-once zeroized secret return).

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use chrono::{DateTime, Utc};
use http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use keeper_broker::{
    RemoteCancelResult, RemoteEnqueueError, RemotePromptPollResult, RemoteReceiverSummary,
    ScopedBroker,
};
use keeper_core::json_guard::{parse_strict_json_bytes, REQUEST_MAX_DEPTH};
use keeper_core::remote::{
    classify_private_transport, is_private_lan_or_tailscale_ip, sanitize_remote_label,
    validate_remote_alias, PairingUri, RemoteErrorResponse, RemotePingResponse,
    RemotePromptCreateRequest, RemotePromptCreateResponse, RemotePromptPollResponse,
    RemotePromptSource, REMOTE_LONG_POLL_MAX_SECS, REMOTE_MAX_BODY_BYTES, REMOTE_PROTOCOL_VERSION,
    REMOTE_RETRIEVAL_NONCE_HEADER, REMOTE_TOKEN_PREFIX,
};
use keeper_platform::write_private_file_atomic;
use keeper_policy::write_private_json;
use parking_lot::{Mutex, RwLock};
use rand::rngs::OsRng;
use rand::RngCore;
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::service::{RemotePairingSummaryDto, RemoteReceiverStatusDto};

/// Default TCP port for the Remote User Prompt Receiver.
pub const DEFAULT_REMOTE_RECEIVER_PORT: u16 = 17435;
/// Persisted non-secret Remote Receiver configuration filename (`0600` / owner-DACL).
pub const REMOTE_RECEIVER_CONFIG_FILENAME: &str = "remote-receiver.json";
/// Persisted stable ECDSA P-256 TLS leaf certificate PEM filename.
pub const REMOTE_RECEIVER_CERT_FILENAME: &str = "remote-receiver-cert.pem";
/// Persisted stable ECDSA P-256 TLS private key PEM filename (`0600` / owner-DACL).
pub const REMOTE_RECEIVER_KEY_FILENAME: &str = "remote-receiver-key.pem";

const CONFIG_SCHEMA_VERSION: u32 = 1;
const MAX_CONCURRENT_CONNECTIONS: usize = 64;
const MAX_CONCURRENT_CONNECTIONS_PER_IP: usize = 16;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const AUTH_RATE_LIMIT_MAX_FAILURES: usize = 20;
const AUTH_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const PAIRING_CREATE_RATE_LIMIT: usize = 10;
const PAIRING_CREATE_RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_IPS: usize = 1024;

/// Persisted per-VM pairing record stored inside `<data_dir>/remote-receiver.json`.
///
/// SECURITY: Stores ONLY the SHA-256 digest of the pairing Bearer token — zero plaintext tokens
/// are ever written to disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemotePairingRecord {
    pub id: Uuid,
    pub label: String,
    pub token_sha256: String,
    pub created_at: DateTime<Utc>,
}

impl RemotePairingRecord {
    /// Converts this record to a non-secret UI/CLI summary DTO.
    pub fn to_summary_dto(&self) -> RemotePairingSummaryDto {
        RemotePairingSummaryDto {
            id: self.id.hyphenated().to_string(),
            label: self.label.clone(),
            created_at: self.created_at.to_rfc3339(),
        }
    }
}

/// Persisted Remote User Prompt Receiver configuration (`<data_dir>/remote-receiver.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteReceiverConfig {
    #[serde(default = "default_config_version")]
    pub version: u32,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_owner_label")]
    pub owner_label: String,
    #[serde(default = "default_receiver_bind_addr")]
    pub bind_addr: String,
    #[serde(default)]
    pub advertise_host: Option<String>,
    #[serde(default)]
    pub allow_loopback: bool,
    #[serde(default)]
    pub pairings: Vec<RemotePairingRecord>,
}

fn default_config_version() -> u32 {
    CONFIG_SCHEMA_VERSION
}

impl Default for RemoteReceiverConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_SCHEMA_VERSION,
            enabled: false,
            owner_label: default_owner_label(),
            bind_addr: default_receiver_bind_addr(),
            advertise_host: None,
            allow_loopback: false,
            pairings: Vec::new(),
        }
    }
}

/// Derives a sanitized `[a-z0-9._-]{1,64}` default owner label from the host OS environment.
pub fn default_owner_label() -> String {
    let raw = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .or_else(|_| std::env::var("HOSTNAME"))
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "owner".to_owned());
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    let trimmed = cleaned.trim_matches(['.', '-']);
    if let Ok(valid) = validate_remote_alias(trimmed) {
        valid
    } else {
        "owner".to_owned()
    }
}

/// Best-effort detection of a local Tailscale (`100.64/10`) or private LAN (RFC 1918) interface IP
/// using OS routing table lookup via non-transmitting UDP `connect`.
pub fn detect_default_private_ip() -> Option<IpAddr> {
    // Prefer Tailscale CGNAT interface first if routed, then standard RFC 1918 LAN route.
    for probe_target in [
        SocketAddr::from((Ipv4Addr::new(100, 64, 0, 1), 80)),
        SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 80)),
    ] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(probe_target).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    let ip = local.ip();
                    if is_private_lan_or_tailscale_ip(ip, false) {
                        return Some(ip);
                    }
                }
            }
        }
    }
    None
}

/// Returns the default Receiver bind address (`<detected-private-ip>:17435`, or `127.0.0.1:17435`
/// only when no private Tailscale/LAN interface is available).
pub fn default_receiver_bind_addr() -> String {
    let ip = detect_default_private_ip().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    format_socket_addr_string(ip, DEFAULT_REMOTE_RECEIVER_PORT)
}

fn format_socket_addr_string(ip: IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

/// Validates a Receiver `bind_addr` string (`IP:PORT`).
///
/// Accepts private LAN/Tailscale IPs, loopback (`127.0.0.1` / `::1`), and explicit wildcard opt-in
/// (`0.0.0.0` / `::`). Strictly rejects public unicast IPs, link-local metadata ranges, multicast,
/// and broadcast addresses.
pub fn validate_receiver_bind_addr(raw: &str) -> Result<SocketAddr, String> {
    let trimmed = raw.trim();
    let addr: SocketAddr = trimmed.parse().map_err(|_| {
        format!(
            "Invalid bind address '{trimmed}'. Expected IP:PORT (e.g. 192.168.50.10:{DEFAULT_REMOTE_RECEIVER_PORT})."
        )
    })?;
    let ip = addr.ip();
    if ip.is_unspecified() || is_private_lan_or_tailscale_ip(ip, true) {
        return Ok(addr);
    }
    Err(format!(
        "Refusing to bind Remote Prompt Receiver on non-private IP address '{ip}'. Use a Tailscale/LAN private IP, loopback, or explicit 0.0.0.0 / [::] opt-in."
    ))
}

/// Validates an optional advertised hostname or IP literal used in generated `keeper-pair://` URIs.
pub fn validate_advertise_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("Advertise host must be between 1 and 253 characters.".to_owned());
    }
    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(
            "Advertise host must be a bare hostname or IP address without scheme, path, or whitespace."
                .to_owned(),
        );
    }
    // Verify it parses cleanly as a host inside an https:// URL.
    let probe = if trimmed.contains(':') {
        format!("https://[{trimmed}]:{DEFAULT_REMOTE_RECEIVER_PORT}")
    } else {
        format!("https://{trimmed}:{DEFAULT_REMOTE_RECEIVER_PORT}")
    };
    let parsed =
        Url::parse(&probe).map_err(|err| format!("Invalid advertise host '{trimmed}': {err}"))?;
    if parsed.host().is_none() {
        return Err(format!("Invalid advertise host '{trimmed}'."));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Computes the effective advertised host and port used in `keeper-pair://v1` URIs and status DTOs.
pub fn effective_advertise_host_and_port(
    cfg: &RemoteReceiverConfig,
    actual_bound: Option<SocketAddr>,
) -> (String, u16) {
    let parsed_cfg = cfg.bind_addr.trim().parse::<SocketAddr>().ok();
    let port = actual_bound
        .map(|a| a.port())
        .or_else(|| parsed_cfg.map(|a| a.port()))
        .unwrap_or(DEFAULT_REMOTE_RECEIVER_PORT);

    if let Some(ref adv) = cfg.advertise_host {
        let trimmed = adv.trim();
        if !trimmed.is_empty() {
            return (trimmed.to_owned(), port);
        }
    }
    if let Some(bound) = actual_bound.or(parsed_cfg) {
        if !bound.ip().is_unspecified() {
            return (bound.ip().to_string(), port);
        }
    }
    let fallback = detect_default_private_ip()
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
        .to_string();
    (fallback, port)
}

/// Builds the canonical `https://<host>:<port>` endpoint URL for pairing URIs.
pub fn build_endpoint_url(host: &str, port: u16) -> String {
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    if bare.contains(':') {
        format!("https://[{bare}]:{port}")
    } else {
        format!("https://{bare}:{port}")
    }
}

/// Loads `<data_dir>/remote-receiver.json`, returning [`RemoteReceiverConfig::default`] when absent.
pub fn load_remote_receiver_config(data_dir: &Path) -> Result<RemoteReceiverConfig, String> {
    let path = data_dir.join(REMOTE_RECEIVER_CONFIG_FILENAME);
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RemoteReceiverConfig::default());
        }
        Err(err) => {
            return Err(format!(
                "Failed reading Remote Receiver config '{}': {err}",
                path.display()
            ));
        }
    };
    let val = parse_strict_json_bytes(&bytes, REQUEST_MAX_DEPTH).map_err(|err| {
        format!(
            "Invalid JSON in Remote Receiver config '{}': {err}",
            path.display()
        )
    })?;
    let mut cfg: RemoteReceiverConfig = serde_json::from_value(val).map_err(|err| {
        format!(
            "Invalid schema in Remote Receiver config '{}': {err}",
            path.display()
        )
    })?;
    if cfg.version != CONFIG_SCHEMA_VERSION {
        return Err(format!(
            "Unsupported Remote Receiver config version {}",
            cfg.version
        ));
    }
    cfg.owner_label = validate_remote_alias(&cfg.owner_label).map_err(|e| e.to_string())?;
    validate_receiver_bind_addr(&cfg.bind_addr)?;
    if let Some(ref adv) = cfg.advertise_host {
        if adv.trim().is_empty() {
            cfg.advertise_host = None;
        } else {
            cfg.advertise_host = Some(validate_advertise_host(adv)?);
        }
    }
    for pairing in &mut cfg.pairings {
        pairing.label = validate_remote_alias(&pairing.label).map_err(|e| e.to_string())?;
        if pairing.token_sha256.len() != 64
            || !pairing.token_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(format!(
                "Corrupt token hash for remote pairing '{}'",
                pairing.label
            ));
        }
        pairing.token_sha256 = pairing.token_sha256.to_ascii_lowercase();
    }
    Ok(cfg)
}

/// Validates and atomically persists `<data_dir>/remote-receiver.json` (`0600` / owner-DACL).
pub fn save_remote_receiver_config(
    data_dir: &Path,
    cfg: &RemoteReceiverConfig,
) -> Result<(), String> {
    let mut normalized = cfg.clone();
    normalized.version = CONFIG_SCHEMA_VERSION;
    normalized.owner_label =
        validate_remote_alias(&normalized.owner_label).map_err(|e| e.to_string())?;
    validate_receiver_bind_addr(&normalized.bind_addr)?;
    normalized.advertise_host = match normalized.advertise_host {
        Some(ref adv) if !adv.trim().is_empty() => Some(validate_advertise_host(adv)?),
        _ => None,
    };
    let path = data_dir.join(REMOTE_RECEIVER_CONFIG_FILENAME);
    write_private_json(&path, &normalized).map_err(|err| {
        format!(
            "Failed persisting Remote Receiver config '{}': {err}",
            path.display()
        )
    })
}

/// Loads the stable ECDSA P-256 TLS certificate and private key from `<data_dir>`, generating
/// them once if absent.
///
/// SECURITY: The certificate is intentionally NEVER regenerated when `advertise_host` or
/// `bind_addr` changes so existing SHA-256 certificate pins on paired Agent VMs never break.
pub fn load_or_generate_receiver_tls(
    data_dir: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, String), String> {
    let cert_path = data_dir.join(REMOTE_RECEIVER_CERT_FILENAME);
    let key_path = data_dir.join(REMOTE_RECEIVER_KEY_FILENAME);

    if cert_path.is_file() && key_path.is_file() {
        if let (Ok(cert_pem), Ok(key_pem)) = (fs::read(&cert_path), fs::read(&key_path)) {
            let key_pem = Zeroizing::new(key_pem);
            if let (Ok(cert_der), Ok(key_der)) = (
                CertificateDer::from_pem_slice(&cert_pem),
                PrivateKeyDer::from_pem_slice(&key_pem),
            ) {
                let sha256 = hex::encode(Sha256::digest(cert_der.as_ref()));
                return Ok((vec![cert_der], key_der, sha256));
            }
        }
    }

    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|err| {
        format!("Failed generating ECDSA P-256 keypair for Remote Receiver: {err}")
    })?;
    let mut params = CertificateParams::new(vec![
        "keeper-remote-receiver".to_owned(),
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
    ])
    .map_err(|err| format!("Failed building Remote Receiver TLS certificate params: {err}"))?;
    params
        .distinguished_name
        .push(DnType::CommonName, "Keeper Remote Prompt Receiver");
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let cert = params
        .self_signed(&key_pair)
        .map_err(|err| format!("Failed self-signing Remote Receiver TLS certificate: {err}"))?;
    let cert_pem = cert.pem();
    let cert_der_bytes = cert.der().to_vec();
    let key_pem = Zeroizing::new(key_pair.serialize_pem());
    let cert_sha256 = hex::encode(Sha256::digest(&cert_der_bytes));

    write_private_file_atomic(&cert_path, cert_pem.as_bytes()).map_err(|err| {
        format!(
            "Failed persisting Remote Receiver TLS cert '{}': {err}",
            cert_path.display()
        )
    })?;
    write_private_file_atomic(&key_path, key_pem.as_bytes()).map_err(|err| {
        format!(
            "Failed persisting Remote Receiver TLS key '{}': {err}",
            key_path.display()
        )
    })?;

    let key_der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|err| format!("Failed parsing generated Remote Receiver TLS key: {err}"))?;
    Ok((
        vec![CertificateDer::from(cert_der_bytes)],
        key_der,
        cert_sha256,
    ))
}

/// Returns the existing Receiver TLS certificate SHA-256 hex digest if present on disk,
/// without generating a new certificate if the Receiver has never been enabled.
pub fn read_existing_receiver_cert_sha256(data_dir: &Path) -> Option<String> {
    let cert_path = data_dir.join(REMOTE_RECEIVER_CERT_FILENAME);
    let cert_pem = fs::read(&cert_path).ok()?;
    let cert_der = CertificateDer::from_pem_slice(&cert_pem).ok()?;
    Some(hex::encode(Sha256::digest(cert_der.as_ref())))
}

/// Generates a 256-bit CSPRNG pairing Bearer token (`kp_rt_<43 base64url chars>`).
pub fn generate_pairing_token() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *raw);
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw.as_slice());
    Zeroizing::new(format!("{REMOTE_TOKEN_PREFIX}{encoded}"))
}

/// Creates a new per-VM pairing, stores ONLY its SHA-256 hash in `<data_dir>/remote-receiver.json`,
/// and returns `(RemotePairingSummaryDto, Zeroizing<String> pairing_uri, updated_config)` ONCE.
pub fn create_pairing(
    data_dir: &Path,
    label: &str,
    actual_bound: Option<SocketAddr>,
) -> Result<
    (
        RemotePairingSummaryDto,
        Zeroizing<String>,
        RemoteReceiverConfig,
    ),
    String,
> {
    let clean_label = validate_remote_alias(label).map_err(|e| e.to_string())?;
    let mut cfg = load_remote_receiver_config(data_dir)?;
    if cfg.pairings.iter().any(|p| p.label == clean_label) {
        return Err(format!(
            "A remote pairing named '{clean_label}' already exists. Revoke it first or choose a different VM label."
        ));
    }

    let (_, _, cert_sha256) = load_or_generate_receiver_tls(data_dir)?;
    let token = generate_pairing_token();
    let token_sha256 = hex::encode(Sha256::digest(token.as_bytes()));

    let record = RemotePairingRecord {
        id: Uuid::new_v4(),
        label: clean_label,
        token_sha256,
        created_at: Utc::now(),
    };
    let summary = record.to_summary_dto();
    cfg.pairings.push(record);
    save_remote_receiver_config(data_dir, &cfg)?;

    let (adv_host, port) = effective_advertise_host_and_port(&cfg, actual_bound);
    let endpoint_url = build_endpoint_url(&adv_host, port);
    let uri = PairingUri::new(
        &cfg.owner_label,
        &endpoint_url,
        &cert_sha256,
        token.as_str(),
    )
    .map_err(|e| e.to_string())?
    .to_uri_string();
    drop(token);

    Ok((summary, uri, cfg))
}

/// Revokes a per-VM pairing by UUID or exact normalized label and persists `remote-receiver.json`.
pub fn revoke_pairing(
    data_dir: &Path,
    id_or_label: &str,
) -> Result<(bool, RemoteReceiverConfig), String> {
    let trimmed = id_or_label.trim();
    if trimmed.is_empty() {
        return Err("Pairing ID or label cannot be empty.".to_owned());
    }
    let mut cfg = load_remote_receiver_config(data_dir)?;
    let before = cfg.pairings.len();
    if let Ok(uuid) = Uuid::parse_str(trimmed) {
        cfg.pairings.retain(|p| p.id != uuid);
    } else {
        let norm = trimmed.to_ascii_lowercase();
        cfg.pairings.retain(|p| p.label != norm);
    }
    let removed = cfg.pairings.len() != before;
    if removed {
        save_remote_receiver_config(data_dir, &cfg)?;
    }
    Ok((removed, cfg))
}

/// Builds a non-secret [`RemoteReceiverStatusDto`] from persisted config when the Receiver is stopped.
pub fn status_dto_from_config(
    data_dir: &Path,
    cfg: &RemoteReceiverConfig,
    running: bool,
    paused: bool,
    actual_bound: Option<SocketAddr>,
    cert_sha256: Option<String>,
    last_error: Option<String>,
) -> RemoteReceiverStatusDto {
    let (advertise_host, port) = effective_advertise_host_and_port(cfg, actual_bound);
    let resolved_sha = cert_sha256
        .or_else(|| read_existing_receiver_cert_sha256(data_dir))
        .unwrap_or_default();
    let bind_addr = actual_bound
        .map(|a| a.to_string())
        .unwrap_or_else(|| cfg.bind_addr.clone());

    RemoteReceiverStatusDto {
        enabled: cfg.enabled,
        running,
        paused,
        owner_label: cfg.owner_label.clone(),
        bind_addr,
        advertise_host,
        port,
        allow_loopback: cfg.allow_loopback,
        cert_sha256: resolved_sha,
        pairings: cfg
            .pairings
            .iter()
            .map(RemotePairingRecord::to_summary_dto)
            .collect(),
        last_error,
    }
}

fn build_tls13_acceptor(
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Result<TlsAcceptor, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| format!("Failed configuring TLS 1.3 for Remote Receiver: {err}"))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key_der)
        .map_err(|err| format!("Failed loading Remote Receiver TLS certificate: {err}"))?;
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

struct SlidingWindowLimiter<K> {
    entries: HashMap<K, VecDeque<Instant>>,
}

impl<K> Default for SlidingWindowLimiter<K> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }
}

impl<K: Eq + std::hash::Hash + Copy> SlidingWindowLimiter<K> {
    fn prune(q: &mut VecDeque<Instant>, cutoff: Instant) {
        while let Some(&front) = q.front() {
            if front <= cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
    }

    fn is_limited(&mut self, key: K, now: Instant, window: Duration, limit: usize) -> bool {
        let cutoff = now.checked_sub(window).unwrap_or(now);
        let Some(q) = self.entries.get_mut(&key) else {
            return false;
        };
        Self::prune(q, cutoff);
        if q.is_empty() {
            self.entries.remove(&key);
            return false;
        }
        q.len() >= limit
    }

    fn record(&mut self, key: K, now: Instant, window: Duration) {
        let cutoff = now.checked_sub(window).unwrap_or(now);
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_TRACKED_IPS {
            self.entries.retain(|_, q| {
                Self::prune(q, cutoff);
                !q.is_empty()
            });
            if self.entries.len() >= MAX_TRACKED_IPS {
                if let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(now))
                    .map(|(k, _)| *k)
                {
                    self.entries.remove(&oldest_key);
                }
            }
        }
        let q = self.entries.entry(key).or_default();
        Self::prune(q, cutoff);
        q.push_back(now);
    }
}

struct PerIpConnGuard {
    map: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl PerIpConnGuard {
    fn try_acquire(map: &Arc<Mutex<HashMap<IpAddr, usize>>>, ip: IpAddr) -> Option<Self> {
        let mut guard = map.lock();
        let count = guard.entry(ip).or_insert(0);
        if *count >= MAX_CONCURRENT_CONNECTIONS_PER_IP {
            return None;
        }
        *count += 1;
        Some(Self {
            map: Arc::clone(map),
            ip,
        })
    }
}

impl Drop for PerIpConnGuard {
    fn drop(&mut self) {
        let mut guard = self.map.lock();
        if let Some(count) = guard.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.ip);
            }
        }
    }
}

struct ReceiverRuntimeState {
    data_dir: PathBuf,
    broker: ScopedBroker,
    mode: String,
    bound_addr: SocketAddr,
    cert_sha256: String,
    config: RwLock<RemoteReceiverConfig>,
    paused: AtomicBool,
    auth_limiter: Mutex<SlidingWindowLimiter<IpAddr>>,
    pairing_create_limiter: Mutex<SlidingWindowLimiter<Uuid>>,
}

impl ReceiverRuntimeState {
    fn sync_broker_summary(&self, running: bool) {
        let cfg = self.config.read().clone();
        let (advertise_host, port) = effective_advertise_host_and_port(&cfg, Some(self.bound_addr));
        let summary = RemoteReceiverSummary {
            enabled: cfg.enabled,
            running,
            paused: self.paused.load(Ordering::SeqCst),
            owner_label: cfg.owner_label,
            bind_addr: self.bound_addr.to_string(),
            advertise_host,
            port,
            allow_loopback: cfg.allow_loopback,
            pairing_count: cfg.pairings.len(),
        };
        self.broker.set_remote_receiver_summary(Some(summary));
    }

    fn authenticate_bearer(&self, auth_header: Option<&str>) -> Option<RemotePairingRecord> {
        let raw = auth_header?.trim();
        let token = raw
            .strip_prefix("Bearer ")
            .or_else(|| raw.strip_prefix("bearer "))?
            .trim();
        if token.is_empty() {
            return None;
        }
        let supplied_hex = Zeroizing::new(hex::encode(Sha256::digest(token.as_bytes())));
        let supplied_bytes = supplied_hex.as_bytes();
        let cfg = self.config.read();
        // Constant-time scan over all pairings without early exit so timing does not leak index.
        let mut matched: Option<RemotePairingRecord> = None;
        for pairing in &cfg.pairings {
            let expected_bytes = pairing.token_sha256.as_bytes();
            let is_eq = expected_bytes.len() == supplied_bytes.len()
                && bool::from(expected_bytes.ct_eq(supplied_bytes));
            if is_eq {
                matched = Some(pairing.clone());
            }
        }
        matched
    }
}

/// Running handle for the TLS 1.3 Remote User Prompt Receiver.
pub struct RemoteReceiverHandle {
    state: Arc<ReceiverRuntimeState>,
    shutdown_tx: watch::Sender<bool>,
    join_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl RemoteReceiverHandle {
    /// Starts the TLS 1.3 Remote User Prompt Receiver bound to `config.bind_addr`.
    pub async fn start(
        data_dir: PathBuf,
        broker: ScopedBroker,
        mode: &str,
        mut config: RemoteReceiverConfig,
        initially_paused: bool,
    ) -> Result<Self, String> {
        let bind_socket = validate_receiver_bind_addr(&config.bind_addr)?;
        config.owner_label =
            validate_remote_alias(&config.owner_label).map_err(|e| e.to_string())?;
        let (cert_chain, key_der, cert_sha256) = load_or_generate_receiver_tls(&data_dir)?;
        let acceptor = build_tls13_acceptor(cert_chain, key_der)?;

        let listener = TcpListener::bind(bind_socket).await.map_err(|err| {
            format!(
                "Failed to bind Remote Prompt Receiver on '{}': {err}",
                config.bind_addr
            )
        })?;
        let bound_addr = listener
            .local_addr()
            .map_err(|err| format!("Failed reading bound Remote Receiver address: {err}"))?;

        let state = Arc::new(ReceiverRuntimeState {
            data_dir,
            broker,
            mode: mode.to_owned(),
            bound_addr,
            cert_sha256,
            config: RwLock::new(config),
            paused: AtomicBool::new(initially_paused),
            auth_limiter: Mutex::new(SlidingWindowLimiter::default()),
            pairing_create_limiter: Mutex::new(SlidingWindowLimiter::default()),
        });
        state.sync_broker_summary(true);

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let global_conns = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
        let per_ip_conns: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let state_loop = Arc::clone(&state);

        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let (stream, peer_addr) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                tracing::warn!(error = %err, "Remote Receiver accept error");
                                continue;
                            }
                        };

                        let peer_ip = peer_addr.ip();
                        let allow_loopback = state_loop.config.read().allow_loopback;

                        // PRE-TLS IP FILTER: drop any non-private/disallowed peer BEFORE TLS handshake!
                        if !is_private_lan_or_tailscale_ip(peer_ip, allow_loopback) {
                            tracing::warn!(
                                peer_ip = %peer_ip,
                                allow_loopback,
                                "Dropped disallowed peer IP before TLS handshake on Remote Receiver"
                            );
                            drop(stream);
                            continue;
                        }

                        let Ok(global_permit) = Arc::clone(&global_conns).try_acquire_owned() else {
                            tracing::warn!(peer_ip = %peer_ip, "Remote Receiver global connection cap reached; dropping connection");
                            drop(stream);
                            continue;
                        };

                        let Some(ip_guard) = PerIpConnGuard::try_acquire(&per_ip_conns, peer_ip) else {
                            tracing::warn!(peer_ip = %peer_ip, "Remote Receiver per-IP connection cap reached; dropping connection");
                            drop(global_permit);
                            drop(stream);
                            continue;
                        };

                        let acceptor_conn = acceptor.clone();
                        let state_conn = Arc::clone(&state_loop);
                        let mut conn_shutdown = shutdown_rx.clone();

                        tokio::spawn(async move {
                            let _global_permit = global_permit;
                            let _ip_guard = ip_guard;
                            let _ = stream.set_nodelay(true);

                            let tls_stream = match timeout(
                                TLS_HANDSHAKE_TIMEOUT,
                                acceptor_conn.accept(stream),
                            )
                            .await
                            {
                                Ok(Ok(s)) => s,
                                Ok(Err(err)) => {
                                    tracing::debug!(peer_ip = %peer_ip, error = %err, "Remote Receiver TLS 1.3 handshake failed");
                                    return;
                                }
                                Err(_) => {
                                    tracing::debug!(peer_ip = %peer_ip, "Remote Receiver TLS 1.3 handshake timed out");
                                    return;
                                }
                            };

                            let io = TokioIo::new(tls_stream);
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let st = Arc::clone(&state_conn);
                                async move {
                                    Ok::<_, Infallible>(handle_remote_request(st, peer_ip, req).await)
                                }
                            });

                            let conn = http1::Builder::new()
                                .timer(TokioTimer::new())
                                .header_read_timeout(HTTP_HEADER_READ_TIMEOUT)
                                .keep_alive(false)
                                .serve_connection(io, svc);
                            tokio::pin!(conn);

                            tokio::select! {
                                _ = &mut conn => {}
                                _ = conn_shutdown.changed() => {
                                    if *conn_shutdown.borrow() {
                                        conn.as_mut().graceful_shutdown();
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            state,
            shutdown_tx,
            join_handle: Mutex::new(Some(join_handle)),
        })
    }

    /// Returns the actual bound [`SocketAddr`] (resolving ephemeral port `0` in tests).
    pub fn bound_addr(&self) -> SocketAddr {
        self.state.bound_addr
    }

    /// Returns the canonical `https://<host>:<port>` endpoint URL for this running Receiver.
    pub fn endpoint_url(&self) -> String {
        let cfg = self.state.config.read();
        let (host, port) = effective_advertise_host_and_port(&cfg, Some(self.state.bound_addr));
        build_endpoint_url(&host, port)
    }

    /// Returns the stable lowercase 64-hex SHA-256 leaf certificate pin.
    pub fn cert_sha256(&self) -> &str {
        &self.state.cert_sha256
    }

    /// Pauses or resumes the Remote Receiver. Pausing immediately expires all pending remote
    /// prompts & approvals and purges/zeroizes all staged `RemoteReturnSlots`.
    pub fn set_paused(&self, paused: bool) {
        self.state.paused.store(paused, Ordering::SeqCst);
        if paused {
            self.state.broker.expire_all_remote_prompts_and_approvals();
        }
        self.state.sync_broker_summary(true);
    }

    /// Returns `true` when the Remote Receiver is currently paused.
    pub fn is_paused(&self) -> bool {
        self.state.paused.load(Ordering::SeqCst)
    }

    /// Desktop-lock hook: immediately expires all pending remote prompts & approvals and
    /// zeroizes all staged `RemoteReturnSlots`.
    pub fn on_locked(&self) {
        self.state.broker.expire_all_remote_prompts_and_approvals();
        self.state.sync_broker_summary(true);
    }

    /// Hot-reloads pairings and metadata without dropping the TLS listener socket.
    pub fn reload_config(&self, next: RemoteReceiverConfig) {
        *self.state.config.write() = next;
        self.state.sync_broker_summary(true);
    }

    /// Returns the live non-secret [`RemoteReceiverStatusDto`].
    pub fn status_dto(&self) -> RemoteReceiverStatusDto {
        let cfg = self.state.config.read().clone();
        status_dto_from_config(
            &self.state.data_dir,
            &cfg,
            true,
            self.state.paused.load(Ordering::SeqCst),
            Some(self.state.bound_addr),
            Some(self.state.cert_sha256.clone()),
            None,
        )
    }

    /// Gracefully shuts down the Receiver, expiring all remote prompts & clearing broker summary.
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.state.broker.expire_all_remote_prompts_and_approvals();
        self.state.broker.set_remote_receiver_summary(None);
        let handle = self.join_handle.lock().take();
        if let Some(h) = handle {
            let _ = h.await;
        }
    }
}

impl Drop for RemoteReceiverHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.state.broker.expire_all_remote_prompts_and_approvals();
        self.state.broker.set_remote_receiver_summary(None);
    }
}

async fn handle_remote_request(
    state: Arc<ReceiverRuntimeState>,
    peer_ip: IpAddr,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let now = Instant::now();

    // 1. Check per-IP auth failure rate limit BEFORE auth (20 / 60s -> 429).
    if state.auth_limiter.lock().is_limited(
        peer_ip,
        now,
        AUTH_RATE_LIMIT_WINDOW,
        AUTH_RATE_LIMIT_MAX_FAILURES,
    ) {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many failed authentication attempts",
        );
    }

    // 2. Authenticate Bearer token BEFORE revealing Receiver lock/pause state.
    let auth_header = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let Some(pairing) = state.authenticate_bearer(auth_header) else {
        state
            .auth_limiter
            .lock()
            .record(peer_ip, now, AUTH_RATE_LIMIT_WINDOW);
        return json_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Invalid or missing pairing bearer token",
        );
    };

    // 3. Authenticated fail-closed lock / pause checks.
    if state.broker.is_desktop_locked() {
        return json_error(StatusCode::LOCKED, "locked", "Receiver desktop is locked");
    }
    if state.paused.load(Ordering::SeqCst) {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "paused",
            "Receiver is paused",
        );
    }

    // 4. Route dispatch.
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);

    match (method, path.as_str()) {
        (Method::GET, "/api/v1/remote/ping") => {
            let owner_label = state.config.read().owner_label.clone();
            let resp = RemotePingResponse {
                protocol_version: REMOTE_PROTOCOL_VERSION,
                owner_label,
                keeper_version: env!("CARGO_PKG_VERSION").to_owned(),
                mode: state.mode.clone(),
                pairing_label: pairing.label,
            };
            json_ok_zeroizing(StatusCode::OK, &resp)
        }
        (Method::POST, "/api/v1/remote/prompts") => {
            handle_create_prompt(state, peer_ip, pairing, req).await
        }
        (Method::GET, p) if p.starts_with("/api/v1/remote/prompts/") => {
            let id_str = &p["/api/v1/remote/prompts/".len()..];
            handle_poll_prompt(state, pairing, id_str, query.as_deref(), req.headers()).await
        }
        (Method::DELETE, p) if p.starts_with("/api/v1/remote/prompts/") => {
            let id_str = &p["/api/v1/remote/prompts/".len()..];
            handle_cancel_prompt(state, pairing, id_str, req.headers())
        }
        _ => json_error(StatusCode::NOT_FOUND, "not_found", "Endpoint not found"),
    }
}

async fn handle_create_prompt(
    state: Arc<ReceiverRuntimeState>,
    peer_ip: IpAddr,
    pairing: RemotePairingRecord,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let now = Instant::now();
    if state.pairing_create_limiter.lock().is_limited(
        pairing.id,
        now,
        PAIRING_CREATE_RATE_WINDOW,
        PAIRING_CREATE_RATE_LIMIT,
    ) {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Per-pairing prompt creation rate limit exceeded",
        );
    }

    let content_length = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok());
    let body = match read_bounded_body(req.into_body(), content_length, REMOTE_MAX_BODY_BYTES).await
    {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "Request body exceeds 64 KiB limit",
            );
        }
        Err(BodyReadError::ReadFailed) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "Failed reading request body",
            );
        }
    };

    let parsed: RemotePromptCreateRequest = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "Invalid remote prompt request JSON",
            );
        }
    };

    if parsed.protocol_version != REMOTE_PROTOCOL_VERSION {
        return json_error(
            StatusCode::BAD_REQUEST,
            "protocol_mismatch",
            "Unsupported remote protocol version",
        );
    }

    let source = RemotePromptSource {
        pairing_label: pairing.label.clone(),
        peer_ip: peer_ip.to_string(),
        transport: classify_private_transport(peer_ip).to_owned(),
        reported_host: sanitize_remote_label(&parsed.reported_host, 64),
        reported_agent: sanitize_remote_label(&parsed.reported_agent, 64),
    };

    match state
        .broker
        .enqueue_remote_prompt_request(pairing.id, source, &parsed)
    {
        Ok(enqueued) => {
            if enqueued.newly_enqueued {
                state.pairing_create_limiter.lock().record(
                    pairing.id,
                    now,
                    PAIRING_CREATE_RATE_WINDOW,
                );
            }
            let resp = RemotePromptCreateResponse {
                remote_prompt_id: enqueued.prompt_id,
                retrieval_nonce: enqueued.retrieval_nonce,
                expires_at: enqueued.expires_at,
            };
            json_ok_zeroizing(StatusCode::CREATED, &resp)
        }
        Err(RemoteEnqueueError::CapExceeded) => json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "cap_exceeded",
            "Pending remote prompt cap exceeded",
        ),
        Err(RemoteEnqueueError::InvalidSpec(msg)) => {
            json_error(StatusCode::BAD_REQUEST, "bad_request", &msg)
        }
        Err(RemoteEnqueueError::Conflict(msg)) => {
            json_error(StatusCode::CONFLICT, "conflict", &msg)
        }
    }
}

async fn handle_poll_prompt(
    state: Arc<ReceiverRuntimeState>,
    pairing: RemotePairingRecord,
    id_str: &str,
    query: Option<&str>,
    headers: &http::HeaderMap,
) -> Response<Full<Bytes>> {
    if id_str.contains('/') {
        return json_error(StatusCode::NOT_FOUND, "not_found", "Endpoint not found");
    }
    let Ok(prompt_id) = Uuid::parse_str(id_str) else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "Prompt ID must be a valid UUID",
        );
    };
    let Some(nonce) = extract_retrieval_nonce(headers) else {
        return json_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Missing or empty retrieval nonce header",
        );
    };
    let wait_secs = parse_wait_query(query).min(REMOTE_LONG_POLL_MAX_SECS);

    let outcome = state
        .broker
        .poll_remote_prompt_request(prompt_id, pairing.id, nonce.as_str(), wait_secs)
        .await;
    drop(nonce);

    match outcome {
        RemotePromptPollResult::Pending => {
            json_ok_zeroizing(StatusCode::OK, &RemotePromptPollResponse::Pending)
        }
        RemotePromptPollResult::Approved(payload) => {
            let resp = RemotePromptPollResponse::Approved { result: payload };
            json_ok_zeroizing(StatusCode::OK, &resp)
        }
        RemotePromptPollResult::Denied(reason) => {
            json_ok_zeroizing(StatusCode::OK, &RemotePromptPollResponse::Denied { reason })
        }
        RemotePromptPollResult::Expired => {
            json_ok_zeroizing(StatusCode::OK, &RemotePromptPollResponse::Expired)
        }
        RemotePromptPollResult::Gone => json_error(
            StatusCode::GONE,
            "gone",
            "Remote prompt result has already been retrieved or expired",
        ),
        RemotePromptPollResult::WrongNonce => json_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Invalid retrieval nonce",
        ),
        RemotePromptPollResult::NotFound => json_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "Remote prompt not found",
        ),
    }
}

fn handle_cancel_prompt(
    state: Arc<ReceiverRuntimeState>,
    pairing: RemotePairingRecord,
    id_str: &str,
    headers: &http::HeaderMap,
) -> Response<Full<Bytes>> {
    if id_str.contains('/') {
        return json_error(StatusCode::NOT_FOUND, "not_found", "Endpoint not found");
    }
    let Ok(prompt_id) = Uuid::parse_str(id_str) else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "Prompt ID must be a valid UUID",
        );
    };
    let Some(nonce) = extract_retrieval_nonce(headers) else {
        return json_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Missing or empty retrieval nonce header",
        );
    };

    let res = state
        .broker
        .cancel_remote_prompt_request(prompt_id, pairing.id, nonce.as_str());
    drop(nonce);

    match res {
        RemoteCancelResult::Cancelled | RemoteCancelResult::NotFound => {
            empty_response(StatusCode::NO_CONTENT)
        }
        RemoteCancelResult::WrongNonce => json_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Invalid retrieval nonce",
        ),
    }
}

fn extract_retrieval_nonce(headers: &http::HeaderMap) -> Option<Zeroizing<String>> {
    let val = headers
        .get(REMOTE_RETRIEVAL_NONCE_HEADER)?
        .to_str()
        .ok()?
        .trim();
    if val.is_empty() || val.len() > 256 {
        return None;
    }
    Some(Zeroizing::new(val.to_owned()))
}

fn parse_wait_query(query: Option<&str>) -> u64 {
    let Some(q) = query else {
        return 0;
    };
    for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
        if k == "wait" {
            if let Ok(parsed) = v.parse::<u64>() {
                return parsed.min(REMOTE_LONG_POLL_MAX_SECS);
            }
        }
    }
    0
}

enum BodyReadError {
    TooLarge,
    ReadFailed,
}

async fn read_bounded_body(
    mut body: Incoming,
    content_length_hint: Option<usize>,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, BodyReadError> {
    if let Some(cl) = content_length_hint {
        if cl > max_bytes {
            return Err(BodyReadError::TooLarge);
        }
    }
    let mut out = Zeroizing::new(Vec::with_capacity(
        content_length_hint.unwrap_or(1024).min(max_bytes),
    ));
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| BodyReadError::ReadFailed)?;
        if let Some(chunk) = frame.data_ref() {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(BodyReadError::TooLarge);
            }
            out.extend_from_slice(chunk);
        }
    }
    Ok(out)
}

fn json_ok_zeroizing<T: Serialize>(status: StatusCode, payload: &T) -> Response<Full<Bytes>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(256));
    if serde_json::to_writer(&mut *buf, payload).is_err() {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "Failed serializing response",
        );
    }
    let bytes = Bytes::copy_from_slice(&buf);
    drop(buf);
    build_json_response(status, bytes)
}

fn json_error(status: StatusCode, code: &str, message: &str) -> Response<Full<Bytes>> {
    let err = RemoteErrorResponse {
        code: code.to_owned(),
        message: message.to_owned(),
    };
    let bytes = serde_json::to_vec(&err).unwrap_or_else(|_| {
        b"{\"code\":\"internal_error\",\"message\":\"Serialization failed\"}".to_vec()
    });
    build_json_response(status, Bytes::from(bytes))
}

fn build_json_response(status: StatusCode, body: Bytes) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(body));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp
}

fn empty_response(status: StatusCode) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::new()));
    *resp.status_mut() = status;
    let headers = resp.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn bind_addr_validation_rejects_public_and_metadata_ips() {
        let cgnat_bind = SocketAddr::from((Ipv4Addr::new(100, 64, 0, 10), 17435)).to_string();
        assert!(validate_receiver_bind_addr(&cgnat_bind).is_ok());
        assert!(validate_receiver_bind_addr("192.168.1.25:17435").is_ok());
        assert!(validate_receiver_bind_addr("127.0.0.1:0").is_ok());
        assert!(validate_receiver_bind_addr("0.0.0.0:17435").is_ok());
        assert!(validate_receiver_bind_addr("[::]:17435").is_ok());
        assert!(validate_receiver_bind_addr("[fd7a:115c:a1e0::1]:17435").is_ok());

        let cloud_meta_bind =
            SocketAddr::from((Ipv4Addr::new(100, 100, 100, 200), 17435)).to_string();
        for bad in [
            "8.8.8.8:17435",
            "1.1.1.1:17435",
            "169.254.169.254:17435",
            cloud_meta_bind.as_str(),
            "224.0.0.1:17435",
            "[fe80::1]:17435",
        ] {
            assert!(
                validate_receiver_bind_addr(bad).is_err(),
                "expected {bad} to be rejected"
            );
        }
    }

    #[test]
    fn pairing_creation_stores_only_sha256_and_keeps_cert_stable() {
        let dir = tempdir().unwrap();
        let cfg = RemoteReceiverConfig {
            owner_label: "alice".to_owned(),
            bind_addr: "127.0.0.1:17435".to_owned(),
            allow_loopback: true,
            ..RemoteReceiverConfig::default()
        };
        save_remote_receiver_config(dir.path(), &cfg).unwrap();

        let (summary, uri, updated) = create_pairing(dir.path(), "dev-vm-01", None).unwrap();
        assert_eq!(summary.label, "dev-vm-01");
        assert_eq!(updated.pairings.len(), 1);

        let parsed = PairingUri::parse(uri.as_str()).unwrap();
        assert_eq!(parsed.owner_label, "alice");
        assert_eq!(parsed.endpoint_url, "https://127.0.0.1:17435");
        assert!(parsed.token.starts_with(REMOTE_TOKEN_PREFIX));

        // Zero plaintext token on disk!
        let on_disk = fs::read_to_string(dir.path().join(REMOTE_RECEIVER_CONFIG_FILENAME)).unwrap();
        assert!(!on_disk.contains(parsed.token.as_str()));
        assert!(on_disk.contains(&updated.pairings[0].token_sha256));

        // Changing advertise_host must NEVER regenerate the TLS cert pin!
        let mut modified = updated.clone();
        modified.advertise_host = Some("desktop.tailnet.ts.net".to_owned());
        save_remote_receiver_config(dir.path(), &modified).unwrap();

        let (_, uri2, _) = create_pairing(dir.path(), "dev-vm-02", None).unwrap();
        let parsed2 = PairingUri::parse(uri2.as_str()).unwrap();
        assert_eq!(parsed2.cert_sha256, parsed.cert_sha256);
        assert_eq!(parsed2.endpoint_url, "https://desktop.tailnet.ts.net:17435");

        // Revoking VM 1 leaves VM 2 intact.
        let (removed, after_revoke) = revoke_pairing(dir.path(), "dev-vm-01").unwrap();
        assert!(removed);
        assert_eq!(after_revoke.pairings.len(), 1);
        assert_eq!(after_revoke.pairings[0].label, "dev-vm-02");
    }
}
