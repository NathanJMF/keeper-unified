//! Headless Server Owner Plane HTTPS Server (`TLS 1.3`, `Argon2id`, `__Host-` session cookies,
//! `Bearer` HMAC verify-cache, `SSE` `<5 ms` push notifications, and anti-self-approval guards).
//!
//! Security invariants:
//! - Stores ONLY an Argon2id PHC hash + `generation: u64` in `<data_dir>/owner-plane-auth.json`
//!   (`0600` on Unix / owner-only DACL on Windows). Never writes a plaintext token to disk or env.
//! - Fresh auto-generated bootstrap tokens (`kown_<64-hex>`) are printed ONLY once to an
//!   interactive stderr TTY (never logged to non-TTY systemd/journald streams).
//! - Refuses silent re-bootstrap whenever `owner_plane_initialized == true` in `installation.json`
//!   or `workspace.json` already exists (closing delete-and-restart self-approval).
//! - Loads `<data_dir>/owner-plane-auth.json` ONCE at startup into authoritative in-memory state
//!   (`password_hash`, `generation`, and canonical file `expected_file_sha256`). Any external
//!   modification, replacement, or deletion of `owner-plane-auth.json` while the daemon is running
//!   triggers immediate fail-closed tamper disablement until daemon restart.
//! - Live passphrase rotation while running uses the authenticated `POST /api/v1/owner/auth/rotate`
//!   endpoint (verifying the current token against in-memory state, persisting atomically, updating
//!   in-memory state + `expected_file_sha256`, and revoking all active sessions and Bearer caches).
//! - Offline CLI rotation/recovery (`keeper-daemon --set-owner-passphrase [--reset-with-vault <path>]`)
//!   requires proving the current passphrase or an already-registered vault in `workspace.json`.
//! - Calls `ScopedBroker::set_owner_plane_enabled(true)` strictly AFTER TLS listener bind succeeds.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::convert::Infallible;
use std::fs;
use std::io::{BufRead, IsTerminal, Write as IoWrite};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use argon2::password_hash::SaltString;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use hmac::{Hmac, Mac};
use http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE,
    HOST, ORIGIN, REFERRER_POLICY, SET_COOKIE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use keeper_broker::prompts::{OwnerPromptError, OwnerPromptSubmission};
use keeper_broker::ScopedBroker;
use keeper_platform::write_private_file_atomic;
use keeper_policy::WorkspaceRegistry;
use keeper_vault::{KdbxVault, SecretText};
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
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::service::current_epoch_secs;
use crate::updates::{
    load_or_init_installation, save_installation, InstallationMetadata,
    INSTALLATION_METADATA_FILENAME,
};

/// Default bind address for the Headless Server Owner Plane HTTPS server.
pub const DEFAULT_OWNER_PLANE_BIND: &str = "127.0.0.1:17430";
/// Filename storing ONLY the Argon2id hash and rotation generation (`0600` / owner-DACL).
pub const OWNER_PLANE_AUTH_FILENAME: &str = "owner-plane-auth.json";
/// Filename storing non-secret Owner Plane discovery metadata (`url`, `bind_addr`, `cert_sha256`).
pub const OWNER_PLANE_META_FILENAME: &str = "owner-plane.json";
/// Filename storing the self-signed ECDSA P-256 TLS certificate PEM.
pub const OWNER_PLANE_CERT_FILENAME: &str = "owner-plane-cert.pem";
/// Filename storing the self-signed ECDSA P-256 TLS private key PEM (`0600` / owner-DACL).
pub const OWNER_PLANE_KEY_FILENAME: &str = "owner-plane-key.pem";

const SESSION_COOKIE_NAME: &str = "__Host-keeper_owner_session";
const HEADER_KEEPER_OWNER: &str = "x-keeper-owner";
const HEADER_SEC_FETCH_SITE: &str = "sec-fetch-site";
const HEADER_X_ACCEL_BUFFERING: &str = "x-accel-buffering";

const MAX_ACTIVE_SESSIONS: usize = 64;
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const SESSION_MAX_LIFETIME: Duration = Duration::from_secs(12 * 60 * 60);
const MAX_SSE_CLIENTS: usize = 16;
const SSE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(25);
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_TRACKED_IPS: usize = 1024;
const RATE_LIMIT_MAX_FAILURES: usize = 20;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const BEARER_CACHE_TTL: Duration = Duration::from_secs(60);
const MIN_OWNER_PASSPHRASE_LEN: usize = 8;
const MIN_ROTATE_PASSPHRASE_LEN: usize = 12;
const MAX_OWNER_PASSPHRASE_LEN: usize = 1024;
const CLEAR_SESSION_COOKIE_HEADER: &str =
    "__Host-keeper_owner_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict";

const CSP_HEADER_VALUE: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; object-src 'none'; frame-ancestors 'none'";

const ASSET_INDEX_HTML: &str = include_str!("owner_plane_assets/index.html");
const ASSET_STYLES_CSS: &str = include_str!("owner_plane_assets/styles.css");
const ASSET_APP_JS: &str = include_str!("owner_plane_assets/app.js");

type HmacSha256 = Hmac<Sha256>;

/// Pre-open snapshot of `<data_dir>` captured BEFORE `workspace.json` or `installation.json`
/// are initialized by `LiveWorkspaceService`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerPlaneBootstrapContext {
    pub data_dir_was_empty: bool,
    pub workspace_json_existed: bool,
    pub owner_plane_was_initialized: bool,
}

impl OwnerPlaneBootstrapContext {
    /// Inspects `data_dir` without creating or mutating any files.
    pub fn probe(data_dir: &Path) -> Self {
        let data_dir_was_empty = match fs::read_dir(data_dir) {
            Ok(mut entries) => entries.next().is_none(),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        };
        let workspace_json_existed = data_dir.join("workspace.json").exists();
        let owner_plane_was_initialized = read_installation_owner_plane_initialized(data_dir);
        Self {
            data_dir_was_empty,
            workspace_json_existed,
            owner_plane_was_initialized,
        }
    }
}

/// Persisted Argon2id authentication record stored in `<data_dir>/owner-plane-auth.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerPlaneAuthFile {
    pub version: u32,
    pub algorithm: String,
    pub password_hash: String,
    pub generation: u64,
    pub updated_at: i64,
}

/// Non-secret discovery metadata written to `<data_dir>/owner-plane.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerPlaneMetadata {
    pub url: String,
    pub bind_addr: String,
    pub cert_sha256: String,
    #[serde(default)]
    pub hosts: Vec<String>,
}

/// Runtime configuration for starting [`OwnerPlaneServer`].
#[derive(Clone)]
pub struct OwnerPlaneConfig {
    pub data_dir: PathBuf,
    pub bind_addr: String,
    pub extra_hosts: Vec<String>,
    pub e2e_mode: bool,
    /// Optional passphrase supplied via `--owner-plane-passphrase-stdin` (only valid with
    /// `e2e_mode == true` on a brand-new empty `data_dir`).
    pub passphrase_stdin: Option<Zeroizing<String>>,
    /// Test hook overriding `std::io::stderr().is_terminal()` deterministically.
    pub force_stderr_is_tty: Option<bool>,
    pub bootstrap_ctx: OwnerPlaneBootstrapContext,
}

impl std::fmt::Debug for OwnerPlaneConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnerPlaneConfig")
            .field("data_dir", &self.data_dir)
            .field("bind_addr", &self.bind_addr)
            .field("extra_hosts", &self.extra_hosts)
            .field("e2e_mode", &self.e2e_mode)
            .field(
                "passphrase_stdin",
                &self.passphrase_stdin.as_ref().map(|_| "[REDACTED]"),
            )
            .field("force_stderr_is_tty", &self.force_stderr_is_tty)
            .field("bootstrap_ctx", &self.bootstrap_ctx)
            .finish()
    }
}

/// Proof required to initialize or rotate `<data_dir>/owner-plane-auth.json`.
pub enum PassphraseRotationProof {
    /// Initial setup on a workspace with no existing `owner-plane-auth.json`,
    /// no `workspace.json`, and `owner_plane_initialized == false`.
    FreshBootstrap,
    /// Proves knowledge of the current Owner Plane passphrase against `owner-plane-auth.json`.
    CurrentPassphrase(Zeroizing<String>),
    /// Proves knowledge of an existing `.kdbx` vault master password (and optional keyfile)
    /// for `--set-owner-passphrase --reset-with-vault <path>` recovery.
    VaultMasterPassword {
        vault_path: PathBuf,
        master_password: Zeroizing<String>,
        key_file: Option<PathBuf>,
    },
}

/// Handle for a running Headless Server Owner Plane HTTPS server.
pub struct RunningOwnerPlaneServer {
    metadata: OwnerPlaneMetadata,
    broker: ScopedBroker,
    shutdown_tx: watch::Sender<bool>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl RunningOwnerPlaneServer {
    /// Returns the non-secret Owner Plane metadata (`url`, `bind_addr`, `cert_sha256`, `hosts`).
    pub fn metadata(&self) -> &OwnerPlaneMetadata {
        &self.metadata
    }

    /// Returns the active HTTPS URL (`https://<host>:<port>`).
    pub fn url(&self) -> &str {
        &self.metadata.url
    }

    /// Returns the bound `ip:port` socket address string.
    pub fn bind_addr(&self) -> &str {
        &self.metadata.bind_addr
    }

    /// Returns the lowercase 64-hex SHA-256 digest of the server TLS certificate DER.
    pub fn cert_sha256(&self) -> &str {
        &self.metadata.cert_sha256
    }

    /// Gracefully stops the Owner Plane server and marks `owner_plane_enabled = false`.
    pub async fn shutdown(mut self) {
        self.broker.set_owner_plane_enabled(false);
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for RunningOwnerPlaneServer {
    fn drop(&mut self) {
        self.broker.set_owner_plane_enabled(false);
        let _ = self.shutdown_tx.send(true);
    }
}

/// Outcome of attempting to start the Owner Plane HTTPS server.
pub enum OwnerPlaneStartOutcome {
    /// Server bound successfully and `broker.set_owner_plane_enabled(true)` has been set.
    Running(RunningOwnerPlaneServer),
    /// Owner Plane was intentionally disabled (non-fatal) with a clear operator guidance message.
    Disabled(String),
}

enum AuthPrepOutcome {
    Ready {
        auth: OwnerPlaneAuthFile,
        expected_file_sha256: [u8; 32],
        /// Present ONLY when a fresh one-time bootstrap token was just generated for a TTY.
        one_time_tty_token: Option<Zeroizing<String>>,
        newly_initialized: bool,
    },
    Disabled(String),
}

#[derive(Clone)]
struct AuthoritativeAuthState {
    auth: OwnerPlaneAuthFile,
    expected_file_sha256: [u8; 32],
    tamper_disabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthIntegrityError {
    TamperDisabled,
}

struct SessionEntry {
    key_hash: Zeroizing<[u8; 32]>,
    generation: u64,
    created_at: Instant,
    last_seen: Instant,
}

struct BearerCacheEntry {
    mac: Zeroizing<[u8; 32]>,
    generation: u64,
    expires_at: Instant,
}

#[derive(Default)]
struct IpRateLimiter {
    entries: HashMap<IpAddr, VecDeque<Instant>>,
}

impl IpRateLimiter {
    fn prune_queue(q: &mut VecDeque<Instant>, cutoff: Instant) {
        while let Some(&front) = q.front() {
            if front <= cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
    }

    fn is_limited(&mut self, ip: IpAddr, now: Instant) -> bool {
        let cutoff = now.checked_sub(RATE_LIMIT_WINDOW).unwrap_or(now);
        let Some(q) = self.entries.get_mut(&ip) else {
            return false;
        };
        Self::prune_queue(q, cutoff);
        if q.is_empty() {
            self.entries.remove(&ip);
            return false;
        }
        q.len() >= RATE_LIMIT_MAX_FAILURES
    }

    fn record_failure(&mut self, ip: IpAddr, now: Instant) {
        let cutoff = now.checked_sub(RATE_LIMIT_WINDOW).unwrap_or(now);
        if !self.entries.contains_key(&ip) && self.entries.len() >= MAX_TRACKED_IPS {
            // First prune stale IPs.
            self.entries.retain(|_, q| {
                Self::prune_queue(q, cutoff);
                !q.is_empty()
            });
            // If still at capacity, evict the IP with the oldest recent failure.
            if self.entries.len() >= MAX_TRACKED_IPS {
                if let Some(evict_ip) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(now))
                    .map(|(k, _)| *k)
                {
                    self.entries.remove(&evict_ip);
                }
            }
        }
        let q = self.entries.entry(ip).or_default();
        Self::prune_queue(q, cutoff);
        q.push_back(now);
    }
}

struct OwnerPlaneState {
    data_dir: PathBuf,
    broker: ScopedBroker,
    allowed_hosts: BTreeSet<String>,
    bound_port: u16,
    cert_sha256: String,
    host_label: String,
    auth_state: RwLock<AuthoritativeAuthState>,
    sessions: Mutex<Vec<SessionEntry>>,
    bearer_hmac_key: Zeroizing<[u8; 32]>,
    bearer_cache: Mutex<Option<BearerCacheEntry>>,
    rate_limiter: Mutex<IpRateLimiter>,
    sse_slots: Arc<Semaphore>,
    shutdown_rx: watch::Receiver<bool>,
}

impl OwnerPlaneState {
    fn revoke_all_sessions(&self) {
        self.sessions.lock().clear();
        *self.bearer_cache.lock() = None;
    }

    fn on_disk_auth_matches_locked(&self, expected_sha256: &[u8; 32]) -> bool {
        let auth_path = self.data_dir.join(OWNER_PLANE_AUTH_FILENAME);
        let Ok(raw_bytes) = fs::read(&auth_path) else {
            return false;
        };
        let actual: [u8; 32] = Sha256::digest(&raw_bytes).into();
        bool::from(actual.ct_eq(expected_sha256))
    }

    /// Tamper-detection integrity check against the in-memory authoritative auth state.
    ///
    /// Never reloads untrusted credentials from disk. If `<data_dir>/owner-plane-auth.json` has
    /// been externally modified, replaced, or deleted (SHA-256 mismatch against
    /// `expected_file_sha256`), immediately fails closed: flips `tamper_disabled = true`, revokes
    /// and zeroizes all in-memory sessions, clears the Bearer verify-cache, disables Owner Plane
    /// on the broker, logs an error, and rejects all requests until daemon restart.
    fn verify_auth_integrity(&self) -> Result<OwnerPlaneAuthFile, AuthIntegrityError> {
        {
            let guard = self.auth_state.read();
            if guard.tamper_disabled {
                return Err(AuthIntegrityError::TamperDisabled);
            }
            if self.on_disk_auth_matches_locked(&guard.expected_file_sha256) {
                return Ok(guard.auth.clone());
            }
        }

        let tripped_now = {
            let mut guard = self.auth_state.write();
            if guard.tamper_disabled {
                return Err(AuthIntegrityError::TamperDisabled);
            }
            if self.on_disk_auth_matches_locked(&guard.expected_file_sha256) {
                return Ok(guard.auth.clone());
            }
            guard.tamper_disabled = true;
            self.revoke_all_sessions();
            true
        };

        if tripped_now {
            self.broker.set_owner_plane_enabled(false);
            tracing::error!(
                path = %self.data_dir.join(OWNER_PLANE_AUTH_FILENAME).display(),
                "Owner Plane disabled due to auth file modification or deletion; restart daemon to recover."
            );
        }
        Err(AuthIntegrityError::TamperDisabled)
    }

    fn verify_cookie_session(
        &self,
        raw_cookie: &str,
        current_gen: u64,
    ) -> Option<Zeroizing<[u8; 32]>> {
        let trimmed = raw_cookie.trim();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let key: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(trimmed.as_bytes()).into());
        let now = Instant::now();
        let mut sessions = self.sessions.lock();
        let idx = sessions
            .iter()
            .position(|entry| bool::from(entry.key_hash[..].ct_eq(&key[..])))?;
        let valid = {
            let entry = &mut sessions[idx];
            if entry.generation == current_gen
                && now.saturating_duration_since(entry.last_seen) <= SESSION_IDLE_TIMEOUT
                && now.saturating_duration_since(entry.created_at) <= SESSION_MAX_LIFETIME
            {
                entry.last_seen = now;
                true
            } else {
                false
            }
        };
        if valid {
            Some(key)
        } else {
            sessions.swap_remove(idx);
            None
        }
    }

    fn is_session_key_still_valid(&self, session_key: &[u8; 32]) -> bool {
        let Ok(auth) = self.verify_auth_integrity() else {
            return false;
        };
        let now = Instant::now();
        let mut sessions = self.sessions.lock();
        let Some(idx) = sessions
            .iter()
            .position(|entry| bool::from(entry.key_hash[..].ct_eq(session_key)))
        else {
            return false;
        };
        let valid = {
            let entry = &sessions[idx];
            entry.generation == auth.generation
                && now.saturating_duration_since(entry.last_seen) <= SESSION_IDLE_TIMEOUT
                && now.saturating_duration_since(entry.created_at) <= SESSION_MAX_LIFETIME
        };
        if !valid {
            sessions.swap_remove(idx);
        }
        valid
    }

    fn mint_session(&self, old_cookie: Option<&str>, generation: u64) -> Zeroizing<String> {
        let mut raw_bytes = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut raw_bytes[..]);
        let token = Zeroizing::new(hex::encode(&raw_bytes[..]));
        let new_key: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(token.as_bytes()).into());
        let now = Instant::now();

        let mut sessions = self.sessions.lock();
        if let Some(old) = old_cookie {
            let old_trimmed = old.trim();
            if !old_trimmed.is_empty() {
                let old_key: Zeroizing<[u8; 32]> =
                    Zeroizing::new(Sha256::digest(old_trimmed.as_bytes()).into());
                sessions.retain(|entry| !bool::from(entry.key_hash[..].ct_eq(&old_key[..])));
            }
        }

        // Prune expired sessions first.
        sessions.retain(|entry| {
            entry.generation == generation
                && now.saturating_duration_since(entry.last_seen) <= SESSION_IDLE_TIMEOUT
                && now.saturating_duration_since(entry.created_at) <= SESSION_MAX_LIFETIME
        });

        // Enforce strict MAX_ACTIVE_SESSIONS cap by evicting least-recently-used entry.
        while sessions.len() >= MAX_ACTIVE_SESSIONS {
            if let Some((evict_idx, _)) =
                sessions.iter().enumerate().min_by_key(|(_, e)| e.last_seen)
            {
                sessions.swap_remove(evict_idx);
            } else {
                break;
            }
        }

        sessions.push(SessionEntry {
            key_hash: new_key,
            generation,
            created_at: now,
            last_seen: now,
        });
        token
    }

    fn revoke_cookie_session(&self, raw_cookie: &str) {
        let trimmed = raw_cookie.trim();
        if trimmed.is_empty() {
            return;
        }
        let key: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(trimmed.as_bytes()).into());
        self.sessions
            .lock()
            .retain(|entry| !bool::from(entry.key_hash[..].ct_eq(&key[..])));
    }

    fn compute_bearer_mac(&self, token_bytes: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut mac = HmacSha256::new_from_slice(&self.bearer_hmac_key[..])
            .expect("HMAC accepts 32-byte key");
        mac.update(token_bytes);
        let result = mac.finalize().into_bytes();
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&result);
        out
    }

    async fn verify_bearer_token(
        &self,
        token: Zeroizing<String>,
        peer_ip: IpAddr,
        auth: &OwnerPlaneAuthFile,
    ) -> Result<u64, StatusCode> {
        let now = Instant::now();
        if self.rate_limiter.lock().is_limited(peer_ip, now) {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }

        let candidate_mac = self.compute_bearer_mac(token.as_bytes());
        {
            let mut cache = self.bearer_cache.lock();
            if let Some(entry) = cache.as_ref() {
                if entry.generation == auth.generation && now < entry.expires_at {
                    if bool::from(entry.mac[..].ct_eq(&candidate_mac[..])) {
                        return Ok(auth.generation);
                    }
                } else {
                    *cache = None;
                }
            }
        }

        let hash_clone = auth.password_hash.clone();
        let verified =
            tokio::task::spawn_blocking(move || verify_owner_passphrase(&token, &hash_clone))
                .await
                .unwrap_or(false);

        if verified {
            let current = match self.verify_auth_integrity() {
                Ok(a) => a,
                Err(AuthIntegrityError::TamperDisabled) => {
                    return Err(StatusCode::SERVICE_UNAVAILABLE);
                }
            };
            if current.generation != auth.generation {
                return Err(StatusCode::UNAUTHORIZED);
            }
            let mut cache = self.bearer_cache.lock();
            *cache = Some(BearerCacheEntry {
                mac: candidate_mac,
                generation: auth.generation,
                expires_at: Instant::now() + BEARER_CACHE_TTL,
            });
            Ok(auth.generation)
        } else {
            self.rate_limiter
                .lock()
                .record_failure(peer_ip, Instant::now());
            Err(StatusCode::UNAUTHORIZED)
        }
    }
}

enum AuthKind {
    Session { key: Zeroizing<[u8; 32]> },
    Bearer { generation: u64 },
}

enum OwnerPlaneBody {
    Full(Full<Bytes>),
    Stream(mpsc::Receiver<Bytes>),
}

impl Body for OwnerPlaneBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Full(inner) => Pin::new(inner).poll_frame(cx),
            Self::Stream(rx) => match rx.poll_recv(cx) {
                Poll::Ready(Some(bytes)) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(inner) => inner.is_end_stream(),
            Self::Stream(_) => false,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(inner) => inner.size_hint(),
            Self::Stream(_) => SizeHint::default(),
        }
    }
}

/// Hashes an Owner Plane token/passphrase using OWASP-recommended Argon2id (`v0x13`).
pub fn hash_owner_passphrase(passphrase: &Zeroizing<String>) -> Result<String, String> {
    let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::default());
    argon2
        .hash_password(passphrase.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|err| format!("Failed hashing Owner Plane passphrase: {err}"))
}

/// Verifies a candidate Owner Plane token/passphrase against a stored Argon2id PHC hash.
pub fn verify_owner_passphrase(passphrase: &Zeroizing<String>, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    if parsed.algorithm != Algorithm::Argon2id.ident() {
        return false;
    }
    Argon2::default()
        .verify_password(passphrase.as_bytes(), &parsed)
        .is_ok()
}

/// Generates a fresh 256-bit random Owner Plane bootstrap token (`kown_<64-hex>`).
pub fn generate_bootstrap_token() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut raw[..]);
    Zeroizing::new(format!("kown_{}", hex::encode(&raw[..])))
}

/// Loads `<data_dir>/owner-plane-auth.json` if present, validating schema and Argon2id hash syntax.
pub fn load_auth_file(path: &Path) -> Result<Option<OwnerPlaneAuthFile>, String> {
    Ok(load_auth_file_with_sha256(path)?.map(|(auth, _)| auth))
}

fn load_auth_file_with_sha256(
    path: &Path,
) -> Result<Option<(OwnerPlaneAuthFile, [u8; 32])>, String> {
    let raw_bytes = match fs::read(path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "Failed reading Owner Plane auth file '{}': {err}",
                path.display()
            ));
        }
    };
    let file_sha256: [u8; 32] = Sha256::digest(&raw_bytes).into();
    let parsed: OwnerPlaneAuthFile = serde_json::from_slice(&raw_bytes)
        .map_err(|err| format!("Corrupt Owner Plane auth file '{}': {err}", path.display()))?;
    if parsed.version != 1 || parsed.algorithm != "argon2id" || parsed.generation == 0 {
        return Err(format!(
            "Unsupported Owner Plane auth file format in '{}'.",
            path.display()
        ));
    }
    let phc = PasswordHash::new(&parsed.password_hash)
        .map_err(|_| format!("Invalid Argon2id hash in '{}'.", path.display()))?;
    if phc.algorithm != Algorithm::Argon2id.ident() {
        return Err(format!(
            "Owner Plane auth file '{}' does not use Argon2id.",
            path.display()
        ));
    }
    Ok(Some((parsed, file_sha256)))
}

fn write_auth_file(data_dir: &Path, auth: &OwnerPlaneAuthFile) -> Result<[u8; 32], String> {
    let path = data_dir.join(OWNER_PLANE_AUTH_FILENAME);
    let mut payload = serde_json::to_vec_pretty(auth)
        .map_err(|err| format!("Failed serializing Owner Plane auth file: {err}"))?;
    payload.push(b'\n');
    let file_sha256: [u8; 32] = Sha256::digest(&payload).into();
    write_private_file_atomic(&path, &payload).map_err(|err| {
        format!(
            "Failed writing Owner Plane auth file '{}': {err}",
            path.display()
        )
    })?;
    Ok(file_sha256)
}

fn write_metadata_file(data_dir: &Path, meta: &OwnerPlaneMetadata) -> Result<(), String> {
    let path = data_dir.join(OWNER_PLANE_META_FILENAME);
    let mut payload = serde_json::to_vec_pretty(meta)
        .map_err(|err| format!("Failed serializing Owner Plane metadata: {err}"))?;
    payload.push(b'\n');
    write_private_file_atomic(&path, &payload).map_err(|err| {
        format!(
            "Failed writing Owner Plane metadata '{}': {err}",
            path.display()
        )
    })
}

fn read_installation_owner_plane_initialized(data_dir: &Path) -> bool {
    let path = data_dir.join(INSTALLATION_METADATA_FILENAME);
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    serde_json::from_str::<InstallationMetadata>(&raw)
        .map(|meta| meta.owner_plane_initialized)
        .unwrap_or(false)
}

fn mark_installation_owner_plane_initialized(data_dir: &Path) -> Result<(), String> {
    let default_id = Uuid::new_v4().to_string();
    let mut meta = load_or_init_installation(data_dir, &default_id, None)
        .map_err(|err| format!("Failed loading installation metadata: {err}"))?;
    if !meta.owner_plane_initialized {
        meta.owner_plane_initialized = true;
        save_installation(data_dir, &meta)
            .map_err(|err| format!("Failed saving installation metadata: {err}"))?;
    }
    Ok(())
}

/// Validates and applies an offline Owner Plane passphrase bootstrap or rotation with explicit proof.
///
/// If a `keeper-daemon` instance is currently running, modifying `owner-plane-auth.json` on disk
/// triggers the daemon's fail-closed tamper detector until the daemon is restarted; for live
/// rotation on a running daemon, use the authenticated `POST /api/v1/owner/auth/rotate` endpoint.
pub fn set_owner_passphrase_with_proof(
    data_dir: &Path,
    proof: PassphraseRotationProof,
    new_passphrase: Zeroizing<String>,
) -> Result<u64, String> {
    let trimmed_new = Zeroizing::new(new_passphrase.trim_end_matches(['\r', '\n']).to_owned());
    drop(new_passphrase);
    if trimmed_new.trim().len() < MIN_OWNER_PASSPHRASE_LEN {
        return Err(format!(
            "New Owner Plane passphrase must be at least {MIN_OWNER_PASSPHRASE_LEN} characters."
        ));
    }
    if trimmed_new.len() > MAX_OWNER_PASSPHRASE_LEN {
        return Err(format!(
            "New Owner Plane passphrase exceeds maximum length ({MAX_OWNER_PASSPHRASE_LEN} bytes)."
        ));
    }

    let auth_path = data_dir.join(OWNER_PLANE_AUTH_FILENAME);
    let existing = load_auth_file(&auth_path)?;
    let workspace_exists = data_dir.join("workspace.json").exists();
    let initialized = read_installation_owner_plane_initialized(data_dir);

    let next_generation = match proof {
        PassphraseRotationProof::FreshBootstrap => {
            if existing.is_some() || workspace_exists || initialized {
                return Err(
                    "Owner Plane or workspace is already initialized; prove the current passphrase or pass --reset-with-vault <vault_path>."
                        .to_owned(),
                );
            }
            1
        }
        PassphraseRotationProof::CurrentPassphrase(current) => {
            let Some(ref auth) = existing else {
                return Err(
                    "owner-plane-auth.json is missing; use --reset-with-vault <vault_path> to recover using a registered vault master password."
                        .to_owned(),
                );
            };
            let current_trimmed = Zeroizing::new(current.trim_end_matches(['\r', '\n']).to_owned());
            drop(current);
            if !verify_owner_passphrase(&current_trimmed, &auth.password_hash) {
                return Err("Current Owner Plane passphrase is incorrect.".to_owned());
            }
            auth.generation.saturating_add(1).max(2)
        }
        PassphraseRotationProof::VaultMasterPassword {
            vault_path,
            master_password,
            key_file,
        } => {
            let resolved_key_file =
                verify_vault_reset_proof(data_dir, &vault_path, master_password, key_file)?;
            let _ = resolved_key_file;
            match existing {
                Some(ref auth) => auth.generation.saturating_add(1).max(2),
                None => (current_epoch_secs().max(2)) as u64,
            }
        }
    };

    fs::create_dir_all(data_dir).map_err(|err| {
        format!(
            "Failed creating Keeper data directory '{}': {err}",
            data_dir.display()
        )
    })?;

    let password_hash = hash_owner_passphrase(&trimmed_new)?;
    drop(trimmed_new);

    let record = OwnerPlaneAuthFile {
        version: 1,
        algorithm: "argon2id".to_owned(),
        password_hash,
        generation: next_generation,
        updated_at: current_epoch_secs(),
    };
    let _ = write_auth_file(data_dir, &record)?;
    mark_installation_owner_plane_initialized(data_dir)?;
    Ok(next_generation)
}

fn verify_vault_reset_proof(
    data_dir: &Path,
    vault_path: &Path,
    master_password: Zeroizing<String>,
    explicit_key_file: Option<PathBuf>,
) -> Result<Option<PathBuf>, String> {
    if !vault_path.is_file() {
        return Err(format!(
            "Vault file '{}' does not exist.",
            vault_path.display()
        ));
    }
    let canonical_target = fs::canonicalize(vault_path).map_err(|err| {
        format!(
            "Failed resolving vault path '{}': {err}",
            vault_path.display()
        )
    })?;

    let mut effective_key_file = explicit_key_file;
    let workspace_path = data_dir.join("workspace.json");
    if !workspace_path.is_file() {
        return Err(format!(
            "Cannot use --reset-with-vault: workspace registry '{}' does not exist. At least one registered vault in workspace.json is required for recovery.",
            workspace_path.display()
        ));
    }
    let registry = WorkspaceRegistry::open(&workspace_path)
        .map_err(|err| format!("Failed reading workspace.json for vault verification: {err}"))?;
    if registry.registrations().is_empty() {
        return Err(format!(
            "Cannot use --reset-with-vault: '{}' has no registered vaults. At least one registered vault in workspace.json is required for recovery.",
            workspace_path.display()
        ));
    }
    let matched = registry.registrations().iter().find(|reg| {
        fs::canonicalize(&reg.target.database)
            .map(|p| p == canonical_target)
            .unwrap_or_else(|_| reg.target.database == vault_path)
    });
    let Some(reg) = matched else {
        return Err(format!(
            "Vault '{}' is not registered in '{}'. Provide a vault registered in this workspace.",
            vault_path.display(),
            workspace_path.display()
        ));
    };
    if effective_key_file.is_none() {
        effective_key_file = reg.target.key_file.clone();
    }

    let mut opened = KdbxVault::open(
        &canonical_target,
        master_password,
        effective_key_file.as_deref(),
        false,
    )
    .map_err(|_| {
        "Failed verifying vault master password; Owner Plane passphrase was NOT changed.".to_owned()
    })?;
    opened.lock();
    drop(opened);
    Ok(effective_key_file)
}

/// Interactive CLI helper for `keeper-daemon --set-owner-passphrase [--reset-with-vault <path>]`.
///
/// Requires an interactive TTY on both stdin and stderr so non-interactive scripts or agents
/// cannot invoke passphrase rotation silently.
pub fn run_set_owner_passphrase_cli(
    data_dir: &Path,
    reset_with_vault: Option<&Path>,
) -> Result<(), String> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(
            "--set-owner-passphrase requires an interactive terminal (TTY) and cannot run non-interactively."
                .to_owned(),
        );
    }

    let auth_path = data_dir.join(OWNER_PLANE_AUTH_FILENAME);
    let auth_exists = auth_path.exists();
    let workspace_exists = data_dir.join("workspace.json").exists();
    let initialized = read_installation_owner_plane_initialized(data_dir);

    let proof = if let Some(vault_path) = reset_with_vault {
        let master = read_tty_secret_line(&format!(
            "Master password for vault '{}': ",
            vault_path.display()
        ))?;
        PassphraseRotationProof::VaultMasterPassword {
            vault_path: vault_path.to_path_buf(),
            master_password: master,
            key_file: None,
        }
    } else if auth_exists {
        let current = read_tty_secret_line("Current Owner Plane passphrase or token: ")?;
        PassphraseRotationProof::CurrentPassphrase(current)
    } else if workspace_exists || initialized {
        return Err(
            "owner-plane-auth.json is missing on an existing workspace. Re-run with --set-owner-passphrase --reset-with-vault <vault_path> to prove ownership."
                .to_owned(),
        );
    } else {
        PassphraseRotationProof::FreshBootstrap
    };

    let new_pw = read_tty_secret_line("New Owner Plane passphrase (min 8 chars): ")?;
    let confirm_pw = read_tty_secret_line("Confirm new Owner Plane passphrase: ")?;
    if !bool::from(new_pw.as_bytes().ct_eq(confirm_pw.as_bytes())) {
        return Err("Passphrases do not match; Owner Plane passphrase was NOT changed.".to_owned());
    }
    drop(confirm_pw);

    let generation = set_owner_passphrase_with_proof(data_dir, proof, new_pw)?;
    let mut stderr = std::io::stderr();
    let _ = writeln!(
        stderr,
        "Owner Plane passphrase updated (generation {generation}). Active sessions have been invalidated."
    );
    Ok(())
}

fn read_tty_secret_line(prompt: &str) -> Result<Zeroizing<String>, String> {
    let mut stderr = std::io::stderr();
    write!(stderr, "{prompt}").map_err(|e| format!("Failed writing TTY prompt: {e}"))?;
    stderr
        .flush()
        .map_err(|e| format!("Failed flushing TTY prompt: {e}"))?;

    let _echo_guard = disable_stdin_echo()?;
    let stdin = std::io::stdin();
    let mut buf = Zeroizing::new(String::new());
    let read_res = stdin.lock().read_line(&mut buf);
    drop(_echo_guard);
    let _ = writeln!(stderr);
    read_res.map_err(|e| format!("Failed reading passphrase from TTY: {e}"))?;
    let trimmed = buf.trim_end_matches(['\r', '\n']).to_owned();
    Ok(Zeroizing::new(trimmed))
}

#[cfg(unix)]
struct EchoGuard {
    fd: libc::c_int,
    original: libc::termios,
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
        }
    }
}

#[cfg(unix)]
fn disable_stdin_echo() -> Result<EchoGuard, String> {
    use std::os::unix::io::AsRawFd;
    let fd = std::io::stdin().as_raw_fd();
    let mut termios: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut termios) } != 0 {
        return Err(format!(
            "Failed reading terminal attributes: {}",
            std::io::Error::last_os_error()
        ));
    }
    let original = termios;
    termios.c_lflag &= !libc::ECHO;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &termios) } != 0 {
        return Err(format!(
            "Failed disabling terminal echo: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(EchoGuard { fd, original })
}

#[cfg(windows)]
struct EchoGuard {
    handle: windows::Win32::Foundation::HANDLE,
    original: windows::Win32::System::Console::CONSOLE_MODE,
}

#[cfg(windows)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        use windows::Win32::System::Console::SetConsoleMode;
        unsafe {
            let _ = SetConsoleMode(self.handle, self.original);
        }
    }
}

#[cfg(windows)]
fn disable_stdin_echo() -> Result<EchoGuard, String> {
    use windows::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, CONSOLE_MODE, ENABLE_ECHO_INPUT,
        STD_INPUT_HANDLE,
    };
    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) }
        .map_err(|e| format!("Failed accessing console stdin handle: {e}"))?;
    let mut mode = CONSOLE_MODE(0);
    unsafe { GetConsoleMode(handle, &mut mode) }
        .map_err(|e| format!("Failed reading console mode: {e}"))?;
    let original = mode;
    let new_mode = CONSOLE_MODE(mode.0 & !ENABLE_ECHO_INPUT.0);
    unsafe { SetConsoleMode(handle, new_mode) }
        .map_err(|e| format!("Failed disabling console echo: {e}"))?;
    Ok(EchoGuard { handle, original })
}

fn prepare_owner_plane_auth(cfg: &OwnerPlaneConfig) -> Result<AuthPrepOutcome, String> {
    let auth_path = cfg.data_dir.join(OWNER_PLANE_AUTH_FILENAME);

    if let Some(ref stdin_pw) = cfg.passphrase_stdin {
        if !cfg.e2e_mode {
            return Err(
                "--owner-plane-passphrase-stdin is strictly forbidden unless --e2e-mode is set."
                    .to_owned(),
            );
        }
        if !cfg.bootstrap_ctx.data_dir_was_empty
            || auth_path.exists()
            || cfg.bootstrap_ctx.workspace_json_existed
            || cfg.bootstrap_ctx.owner_plane_was_initialized
        {
            return Err(
                "Refusing --owner-plane-passphrase-stdin on a non-empty or already-initialized data directory."
                    .to_owned(),
            );
        }
        let trimmed = Zeroizing::new(stdin_pw.trim_end_matches(['\r', '\n']).to_owned());
        if trimmed.trim().is_empty() {
            return Err("Owner Plane passphrase read from stdin must not be empty.".to_owned());
        }
        let password_hash = hash_owner_passphrase(&trimmed)?;
        drop(trimmed);
        let auth = OwnerPlaneAuthFile {
            version: 1,
            algorithm: "argon2id".to_owned(),
            password_hash,
            generation: 1,
            updated_at: current_epoch_secs(),
        };
        let expected_file_sha256 = write_auth_file(&cfg.data_dir, &auth)?;
        return Ok(AuthPrepOutcome::Ready {
            auth,
            expected_file_sha256,
            one_time_tty_token: None,
            newly_initialized: true,
        });
    }

    if auth_path.exists() {
        match load_auth_file_with_sha256(&auth_path) {
            Ok(Some((auth, expected_file_sha256))) => {
                return Ok(AuthPrepOutcome::Ready {
                    auth,
                    expected_file_sha256,
                    one_time_tty_token: None,
                    newly_initialized: false,
                });
            }
            Ok(None) => {}
            Err(err) => {
                let msg = format!(
                    "Owner Plane disabled because existing auth file is unreadable ({err}). Run `keeper-daemon --set-owner-passphrase --reset-with-vault <vault_path>` from an interactive TTY to recover."
                );
                tracing::warn!("{msg}");
                return Ok(AuthPrepOutcome::Disabled(msg));
            }
        }
    }

    // Anti-delete-and-restart guard: never silently re-bootstrap on an existing workspace!
    if cfg.bootstrap_ctx.owner_plane_was_initialized || cfg.bootstrap_ctx.workspace_json_existed {
        let msg = "Owner Plane auth file (owner-plane-auth.json) is missing on an existing workspace; refusing silent re-bootstrap. Run `keeper-daemon --set-owner-passphrase --reset-with-vault <vault_path>` from an interactive TTY to recover.".to_owned();
        tracing::warn!("{msg}");
        return Ok(AuthPrepOutcome::Disabled(msg));
    }

    let stderr_is_tty = cfg
        .force_stderr_is_tty
        .unwrap_or_else(|| std::io::stderr().is_terminal());
    if !stderr_is_tty {
        let msg = "Owner Plane disabled on non-TTY fresh startup to prevent logging bootstrap tokens to journald/logfiles. Run `keeper-daemon --set-owner-passphrase` from an interactive TTY first.".to_owned();
        tracing::warn!("{msg}");
        return Ok(AuthPrepOutcome::Disabled(msg));
    }

    let one_time_token = generate_bootstrap_token();
    let password_hash = hash_owner_passphrase(&one_time_token)?;
    let auth = OwnerPlaneAuthFile {
        version: 1,
        algorithm: "argon2id".to_owned(),
        password_hash,
        generation: 1,
        updated_at: current_epoch_secs(),
    };
    let expected_file_sha256 = write_auth_file(&cfg.data_dir, &auth)?;
    Ok(AuthPrepOutcome::Ready {
        auth,
        expected_file_sha256,
        one_time_tty_token: Some(one_time_token),
        newly_initialized: true,
    })
}

fn normalize_extra_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(format!("Invalid --owner-plane-host value '{raw}'."));
    }
    let unwrapped = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unwrapped.is_empty()
        || unwrapped.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#')
        })
    {
        return Err(format!("Invalid --owner-plane-host value '{raw}'."));
    }
    if unwrapped.parse::<IpAddr>().is_ok() {
        return Ok(unwrapped.to_ascii_lowercase());
    }
    if unwrapped.contains(':') {
        return Err(format!(
            "Invalid --owner-plane-host value '{raw}': do not include a port."
        ));
    }
    Ok(unwrapped.to_ascii_lowercase())
}

fn build_san_and_allowed_hosts(
    bind_addr: SocketAddr,
    extra_hosts: &[String],
) -> Result<(Vec<String>, BTreeSet<String>), String> {
    let mut hosts = BTreeSet::new();
    hosts.insert("localhost".to_owned());
    hosts.insert("127.0.0.1".to_owned());
    hosts.insert("::1".to_owned());

    let bind_ip = bind_addr.ip();
    if !bind_ip.is_unspecified() {
        hosts.insert(bind_ip.to_string().to_ascii_lowercase());
    }
    for raw in extra_hosts {
        hosts.insert(normalize_extra_host(raw)?);
    }
    let sans: Vec<String> = hosts.iter().cloned().collect();
    Ok((sans, hosts))
}

fn load_or_generate_tls_identity(
    data_dir: &Path,
    sans: &[String],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, String), String> {
    let cert_path = data_dir.join(OWNER_PLANE_CERT_FILENAME);
    let key_path = data_dir.join(OWNER_PLANE_KEY_FILENAME);
    let meta_path = data_dir.join(OWNER_PLANE_META_FILENAME);

    let can_reuse = cert_path.is_file()
        && key_path.is_file()
        && fs::read_to_string(&meta_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<OwnerPlaneMetadata>(&raw).ok())
            .map(|meta| meta.hosts == sans)
            .unwrap_or(false);

    if can_reuse {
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

    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|err| format!("Failed generating ECDSA P-256 keypair for Owner Plane: {err}"))?;
    let mut params = CertificateParams::new(sans.to_vec())
        .map_err(|err| format!("Failed building Owner Plane TLS SANs: {err}"))?;
    params
        .distinguished_name
        .push(DnType::CommonName, "Keeper Owner Plane");
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let cert = params
        .self_signed(&key_pair)
        .map_err(|err| format!("Failed self-signing Owner Plane TLS certificate: {err}"))?;
    let cert_pem = cert.pem();
    let cert_der_bytes = cert.der().to_vec();
    let key_pem = Zeroizing::new(key_pair.serialize_pem());
    let cert_sha256 = hex::encode(Sha256::digest(&cert_der_bytes));

    write_private_file_atomic(&cert_path, cert_pem.as_bytes()).map_err(|err| {
        format!(
            "Failed persisting Owner Plane TLS cert '{}': {err}",
            cert_path.display()
        )
    })?;
    write_private_file_atomic(&key_path, key_pem.as_bytes()).map_err(|err| {
        format!(
            "Failed persisting Owner Plane TLS key '{}': {err}",
            key_path.display()
        )
    })?;

    let key_der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|err| format!("Failed parsing generated Owner Plane TLS key: {err}"))?;
    Ok((
        vec![CertificateDer::from(cert_der_bytes)],
        key_der,
        cert_sha256,
    ))
}

fn build_tls13_acceptor(
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Result<TlsAcceptor, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| format!("Failed configuring TLS 1.3 for Owner Plane: {err}"))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key_der)
        .map_err(|err| format!("Failed loading Owner Plane TLS certificate: {err}"))?;
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

fn format_display_host(bind_addr: SocketAddr, extra_hosts: &[String]) -> String {
    let ip = bind_addr.ip();
    if ip.is_unspecified() {
        if let Some(first) = extra_hosts.first() {
            if let Ok(norm) = normalize_extra_host(first) {
                return if norm.contains(':') {
                    format!("[{norm}]")
                } else {
                    norm
                };
            }
        }
        return match ip {
            IpAddr::V4(_) => "127.0.0.1".to_owned(),
            IpAddr::V6(_) => "[::1]".to_owned(),
        };
    }
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

/// Starts the Headless Server Owner Plane HTTPS server if authorized by the bootstrap policy.
///
/// Sets `broker.set_owner_plane_enabled(true)` strictly AFTER the TCP + TLS 1.3 listener binds
/// successfully. Returns [`OwnerPlaneStartOutcome::Disabled`] (non-fatal) when fresh non-TTY
/// startup or anti-re-bootstrap guards intentionally disable the Owner Plane.
pub async fn start_owner_plane_server(
    broker: ScopedBroker,
    cfg: OwnerPlaneConfig,
) -> Result<OwnerPlaneStartOutcome, String> {
    let bind_addr: SocketAddr = cfg.bind_addr.trim().parse().map_err(|err| {
        format!(
            "Invalid --owner-plane-bind address '{}': {err}",
            cfg.bind_addr
        )
    })?;

    // Validate extra hosts before mutating any auth files.
    let (sans, allowed_hosts) = build_san_and_allowed_hosts(bind_addr, &cfg.extra_hosts)?;

    let (auth, expected_file_sha256, one_time_tty_token, newly_initialized) =
        match prepare_owner_plane_auth(&cfg)? {
            AuthPrepOutcome::Ready {
                auth,
                expected_file_sha256,
                one_time_tty_token,
                newly_initialized,
            } => (
                auth,
                expected_file_sha256,
                one_time_tty_token,
                newly_initialized,
            ),
            AuthPrepOutcome::Disabled(reason) => {
                broker.set_owner_plane_enabled(false);
                return Ok(OwnerPlaneStartOutcome::Disabled(reason));
            }
        };

    if newly_initialized {
        mark_installation_owner_plane_initialized(&cfg.data_dir)?;
    }

    let (cert_chain, key_der, cert_sha256) = load_or_generate_tls_identity(&cfg.data_dir, &sans)?;
    let tls_acceptor = build_tls13_acceptor(cert_chain, key_der)?;

    let listener = TcpListener::bind(bind_addr).await.map_err(|err| {
        format!(
            "Failed binding Owner Plane HTTPS listener on '{}': {err}",
            bind_addr
        )
    })?;
    let local_addr = listener
        .local_addr()
        .map_err(|err| format!("Failed querying bound Owner Plane socket address: {err}"))?;

    let display_host = format_display_host(local_addr, &cfg.extra_hosts);
    let url = format!("https://{display_host}:{}", local_addr.port());
    let host_label = format!("Keeper Owner Plane ({display_host})");

    let metadata = OwnerPlaneMetadata {
        url: url.clone(),
        bind_addr: local_addr.to_string(),
        cert_sha256: cert_sha256.clone(),
        hosts: sans,
    };
    write_metadata_file(&cfg.data_dir, &metadata)?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let mut hmac_key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut hmac_key[..]);

    let state = Arc::new(OwnerPlaneState {
        data_dir: cfg.data_dir.clone(),
        broker: broker.clone(),
        allowed_hosts,
        bound_port: local_addr.port(),
        cert_sha256: cert_sha256.clone(),
        host_label,
        auth_state: RwLock::new(AuthoritativeAuthState {
            auth,
            expected_file_sha256,
            tamper_disabled: false,
        }),
        sessions: Mutex::new(Vec::new()),
        bearer_hmac_key: hmac_key,
        bearer_cache: Mutex::new(None),
        rate_limiter: Mutex::new(IpRateLimiter::default()),
        sse_slots: Arc::new(Semaphore::new(MAX_SSE_CLIENTS)),
        shutdown_rx: shutdown_rx.clone(),
    });

    // Print the one-time bootstrap token strictly once to interactive stderr TTY (never via tracing!).
    if let Some(token) = one_time_tty_token {
        let mut stderr = std::io::stderr();
        let _ = writeln!(stderr, "\nKeeper Owner Plane initialized (one-time token — save it now; it is never stored in plaintext):");
        let _ = writeln!(stderr, "  Token:       {}", token.as_str());
        let _ = writeln!(stderr, "  Setup link:  {}/#{}", url, token.as_str());
        let _ = writeln!(stderr, "  Cert SHA256: {}\n", cert_sha256);
        let _ = stderr.flush();
        drop(token);
    }

    // Mark Owner Plane enabled on the broker ONLY AFTER the TLS listener bound successfully.
    broker.set_owner_plane_enabled(true);
    tracing::info!(
        url = %url,
        bind_addr = %local_addr,
        cert_sha256 = %cert_sha256,
        "Keeper Owner Plane HTTPS (TLS 1.3) server started."
    );

    let state_loop = Arc::clone(&state);
    let join_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let (tcp_stream, peer_addr) = match accept_res {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!("Owner Plane TCP accept error: {err}");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let _ = tcp_stream.set_nodelay(true);
                    let acceptor = tls_acceptor.clone();
                    let conn_state = Arc::clone(&state_loop);
                    let mut conn_shutdown = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let tls_stream = match tokio::time::timeout(
                            Duration::from_secs(10),
                            acceptor.accept(tcp_stream),
                        )
                        .await
                        {
                            Ok(Ok(stream)) => stream,
                            Ok(Err(_)) | Err(_) => return,
                        };
                        let io = TokioIo::new(tls_stream);
                        let peer_ip = peer_addr.ip();
                        let service = service_fn(move |req: Request<Incoming>| {
                            let st = Arc::clone(&conn_state);
                            async move { Ok::<_, Infallible>(handle_request(st, peer_ip, req).await) }
                        });
                        let conn = http1::Builder::new()
                            .keep_alive(true)
                            .serve_connection(io, service);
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

    Ok(OwnerPlaneStartOutcome::Running(RunningOwnerPlaneServer {
        metadata,
        broker,
        shutdown_tx,
        join_handle: Some(join_handle),
    }))
}

fn apply_security_headers(resp: &mut Response<OwnerPlaneBody>) {
    let headers = resp.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_HEADER_VALUE),
    );
}

fn json_response(status: StatusCode, body: serde_json::Value) -> Response<OwnerPlaneBody> {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .body(OwnerPlaneBody::Full(Full::new(Bytes::from(bytes))))
        .expect("valid JSON response");
    apply_security_headers(&mut resp);
    resp
}

fn error_response(status: StatusCode, code: &str, message: &str) -> Response<OwnerPlaneBody> {
    json_response(
        status,
        serde_json::json!({
            "ok": false,
            "code": code,
            "message": message,
        }),
    )
}

fn tamper_disabled_response() -> Response<OwnerPlaneBody> {
    error_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "owner_plane_disabled",
        "Owner Plane disabled due to auth file modification; restart daemon to recover.",
    )
}

fn owner_prompt_error_response(err: OwnerPromptError) -> Response<OwnerPlaneBody> {
    let status =
        StatusCode::from_u16(err.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    error_response(status, err.code(), &err.to_string())
}

fn static_asset_response(
    content_type: &'static str,
    body: &'static str,
) -> Response<OwnerPlaneBody> {
    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, content_type)
        .body(OwnerPlaneBody::Full(Full::new(Bytes::from_static(
            body.as_bytes(),
        ))))
        .expect("valid static response");
    apply_security_headers(&mut resp);
    resp
}

fn query_contains_token_param(query: Option<&str>) -> bool {
    let Some(q) = query else {
        return false;
    };
    q.split('&').any(|pair| {
        let key = pair.split('=').next().unwrap_or("").trim();
        key.eq_ignore_ascii_case("token")
    })
}

fn parse_host_header(raw: &str) -> Option<(String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = rest[..end].to_ascii_lowercase();
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Some((host, None));
        }
        let port_str = after.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        return Some((host, Some(port)));
    }
    if let Some((host_part, port_part)) = trimmed.rsplit_once(':') {
        if host_part.contains(':') {
            // Bare IPv6 without brackets is invalid in HTTP Host headers.
            return None;
        }
        let port = port_part.parse::<u16>().ok()?;
        return Some((host_part.to_ascii_lowercase(), Some(port)));
    }
    Some((trimmed.to_ascii_lowercase(), None))
}

fn validate_host_header(state: &OwnerPlaneState, req: &Request<Incoming>) -> Result<String, ()> {
    let Some(raw) = req.headers().get(HOST).and_then(|v| v.to_str().ok()) else {
        return Err(());
    };
    let Some((host, port)) = parse_host_header(raw) else {
        return Err(());
    };
    if !state.allowed_hosts.contains(&host) {
        return Err(());
    }
    let effective_port = port.unwrap_or(443);
    if effective_port != state.bound_port {
        return Err(());
    }
    Ok(host)
}

fn validate_post_csrf(
    state: &OwnerPlaneState,
    req: &Request<Incoming>,
    validated_host: &str,
) -> Result<(), &'static str> {
    let owner_hdr = req
        .headers()
        .get(HEADER_KEEPER_OWNER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    if owner_hdr != Some("1") {
        return Err("Missing required X-Keeper-Owner header.");
    }

    if let Some(sfs_val) = req.headers().get(HEADER_SEC_FETCH_SITE) {
        let Ok(sfs) = sfs_val.to_str() else {
            return Err("Invalid Sec-Fetch-Site header.");
        };
        if !sfs.trim().eq_ignore_ascii_case("same-origin") {
            return Err("Cross-origin request rejected by Sec-Fetch-Site policy.");
        }
    }

    if let Some(origin_val) = req.headers().get(ORIGIN) {
        let Ok(origin_str) = origin_val.to_str() else {
            return Err("Invalid Origin header.");
        };
        let Ok(parsed) = Url::parse(origin_str.trim()) else {
            return Err("Malformed Origin header.");
        };
        if parsed.scheme() != "https"
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err("Untrusted Origin header.");
        }
        let Some(raw_host) = parsed.host_str() else {
            return Err("Origin header missing host.");
        };
        let norm_host = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host)
            .to_ascii_lowercase();
        let origin_port = parsed.port_or_known_default().unwrap_or(443);
        if norm_host != validated_host || origin_port != state.bound_port {
            return Err("Origin header does not match Owner Plane host.");
        }
    }

    Ok(())
}

fn extract_session_cookie(req: &Request<Incoming>) -> Option<Zeroizing<String>> {
    for val in req.headers().get_all(COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some((name, value)) = trimmed.split_once('=') {
                if name.trim() == SESSION_COOKIE_NAME {
                    return Some(Zeroizing::new(value.trim().to_owned()));
                }
            }
        }
    }
    None
}

fn extract_bearer_token(req: &Request<Incoming>) -> Option<Zeroizing<String>> {
    let raw = req.headers().get(AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(Zeroizing::new(trimmed.to_owned()))
}

async fn authenticate_request(
    state: &OwnerPlaneState,
    req: &Request<Incoming>,
    peer_ip: IpAddr,
) -> Result<AuthKind, Box<Response<OwnerPlaneBody>>> {
    let auth = match state.verify_auth_integrity() {
        Ok(a) => a,
        Err(AuthIntegrityError::TamperDisabled) => {
            return Err(Box::new(tamper_disabled_response()));
        }
    };

    if let Some(cookie) = extract_session_cookie(req) {
        if let Some(key) = state.verify_cookie_session(&cookie, auth.generation) {
            return Ok(AuthKind::Session { key });
        }
    }

    if let Some(bearer) = extract_bearer_token(req) {
        return match state.verify_bearer_token(bearer, peer_ip, &auth).await {
            Ok(generation) => Ok(AuthKind::Bearer { generation }),
            Err(StatusCode::SERVICE_UNAVAILABLE) => Err(Box::new(tamper_disabled_response())),
            Err(StatusCode::TOO_MANY_REQUESTS) => Err(Box::new(error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "Too many failed authentication attempts. Wait 60 seconds and try again.",
            ))),
            Err(_) => Err(Box::new(error_response(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "Invalid authentication credentials.",
            ))),
        };
    }

    Err(Box::new(error_response(
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        "Authentication required.",
    )))
}

async fn read_bounded_secret_body(
    req: Request<Incoming>,
) -> Result<Zeroizing<Vec<u8>>, Box<Response<OwnerPlaneBody>>> {
    if let Some(len_hdr) = req.headers().get(CONTENT_LENGTH) {
        if let Ok(len_str) = len_hdr.to_str() {
            if let Ok(declared_len) = len_str.trim().parse::<usize>() {
                if declared_len > MAX_BODY_BYTES {
                    return Err(Box::new(error_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "payload_too_large",
                        "Request body exceeds 64 KiB limit.",
                    )));
                }
            }
        }
    }

    let mut body = req.into_body();
    let mut buf = Zeroizing::new(Vec::new());
    while let Some(frame_res) = body.frame().await {
        let frame = match frame_res {
            Ok(f) => f,
            Err(_) => {
                return Err(Box::new(error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "Failed reading request body.",
                )));
            }
        };
        if let Some(data) = frame.data_ref() {
            if buf.len().saturating_add(data.len()) > MAX_BODY_BYTES {
                return Err(Box::new(error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    "Request body exceeds 64 KiB limit.",
                )));
            }
            buf.extend_from_slice(data);
        }
    }
    Ok(buf)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginRequestBody {
    token: SecretText,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RotateRequestBody {
    current_token: SecretText,
    new_token: SecretText,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DenyRequestBody {
    #[serde(default)]
    reason: Option<String>,
}

async fn handle_request(
    state: Arc<OwnerPlaneState>,
    peer_ip: IpAddr,
    req: Request<Incoming>,
) -> Response<OwnerPlaneBody> {
    if query_contains_token_param(req.uri().query()) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Passing authentication tokens in query parameters is forbidden.",
        );
    }

    let validated_host = match validate_host_header(&state, &req) {
        Ok(host) => host,
        Err(()) => {
            return error_response(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Host header is not permitted.",
            );
        }
    };

    if req.method() == Method::POST {
        if let Err(msg) = validate_post_csrf(&state, &req, &validated_host) {
            return error_response(StatusCode::FORBIDDEN, "forbidden", msg);
        }
    }

    let method = req.method().clone();
    let path = req.uri().path().to_owned();

    match (method, path.as_str()) {
        (Method::GET, "/") => static_asset_response("text/html; charset=utf-8", ASSET_INDEX_HTML),
        (Method::GET, "/styles.css") => {
            static_asset_response("text/css; charset=utf-8", ASSET_STYLES_CSS)
        }
        (Method::GET, "/app.js") => {
            static_asset_response("application/javascript; charset=utf-8", ASSET_APP_JS)
        }
        (Method::GET, "/api/v1/owner/auth/status") => {
            let auth = match state.verify_auth_integrity() {
                Ok(a) => a,
                Err(AuthIntegrityError::TamperDisabled) => return tamper_disabled_response(),
            };
            let authenticated = extract_session_cookie(&req)
                .and_then(|c| state.verify_cookie_session(&c, auth.generation))
                .is_some();
            json_response(
                StatusCode::OK,
                serde_json::json!({
                    "authenticated": authenticated,
                    "cert_sha256": state.cert_sha256,
                    "host_label": state.host_label,
                }),
            )
        }
        (Method::POST, "/api/v1/owner/auth/login") => handle_login(state, peer_ip, req).await,
        (Method::POST, "/api/v1/owner/auth/rotate") => handle_rotate(state, peer_ip, req).await,
        (Method::POST, "/api/v1/owner/auth/logout") => {
            if let Some(cookie) = extract_session_cookie(&req) {
                state.revoke_cookie_session(&cookie);
            }
            let mut resp = json_response(StatusCode::OK, serde_json::json!({ "ok": true }));
            resp.headers_mut().insert(
                SET_COOKIE,
                HeaderValue::from_static(CLEAR_SESSION_COOKIE_HEADER),
            );
            resp
        }
        (Method::GET, "/api/v1/owner/prompts") => {
            if let Err(resp) = authenticate_request(&state, &req, peer_ip).await {
                return *resp;
            }
            let dto = state.broker.list_pending_owner_prompts();
            let val = serde_json::to_value(dto).unwrap_or_else(|_| serde_json::json!({}));
            json_response(StatusCode::OK, val)
        }
        (Method::GET, "/api/v1/owner/prompts/events") => {
            let auth_kind = match authenticate_request(&state, &req, peer_ip).await {
                Ok(kind) => kind,
                Err(resp) => return *resp,
            };
            handle_sse_events(state, auth_kind)
        }
        (Method::POST, p) if p.starts_with("/api/v1/owner/prompts/") => {
            handle_prompt_action(state, peer_ip, req, p).await
        }
        _ => error_response(StatusCode::NOT_FOUND, "not_found", "Endpoint not found."),
    }
}

async fn handle_login(
    state: Arc<OwnerPlaneState>,
    peer_ip: IpAddr,
    req: Request<Incoming>,
) -> Response<OwnerPlaneBody> {
    let old_cookie = extract_session_cookie(&req);
    let body = match read_bounded_secret_body(req).await {
        Ok(b) => b,
        Err(resp) => return *resp,
    };

    let parsed: LoginRequestBody = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Expected JSON body {\"token\": \"...\"}.",
            );
        }
    };
    drop(body);

    let auth = match state.verify_auth_integrity() {
        Ok(a) => a,
        Err(AuthIntegrityError::TamperDisabled) => return tamper_disabled_response(),
    };

    let now = Instant::now();
    if state.rate_limiter.lock().is_limited(peer_ip, now) {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many failed authentication attempts. Wait 60 seconds and try again.",
        );
    }

    let candidate = Zeroizing::new(parsed.token.as_str().trim().to_owned());
    drop(parsed);
    let hash_clone = auth.password_hash.clone();
    let verified =
        tokio::task::spawn_blocking(move || verify_owner_passphrase(&candidate, &hash_clone))
            .await
            .unwrap_or(false);

    if !verified {
        state
            .rate_limiter
            .lock()
            .record_failure(peer_ip, Instant::now());
        return error_response(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Invalid owner token.",
        );
    }

    let current_auth = match state.verify_auth_integrity() {
        Ok(a) => a,
        Err(AuthIntegrityError::TamperDisabled) => return tamper_disabled_response(),
    };
    if current_auth.generation != auth.generation {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Owner token was rotated; retry with the latest token.",
        );
    }

    let session_id = state.mint_session(old_cookie.as_deref().map(String::as_str), auth.generation);
    let cookie_val = Zeroizing::new(format!(
        "{SESSION_COOKIE_NAME}={}; Path=/; HttpOnly; Secure; SameSite=Strict",
        session_id.as_str()
    ));
    drop(session_id);

    let mut resp = json_response(StatusCode::OK, serde_json::json!({ "ok": true }));
    if let Ok(hdr) = HeaderValue::from_str(&cookie_val) {
        resp.headers_mut().insert(SET_COOKIE, hdr);
    }
    resp
}

async fn handle_rotate(
    state: Arc<OwnerPlaneState>,
    peer_ip: IpAddr,
    req: Request<Incoming>,
) -> Response<OwnerPlaneBody> {
    if let Err(resp) = authenticate_request(&state, &req, peer_ip).await {
        return *resp;
    }

    let body = match read_bounded_secret_body(req).await {
        Ok(b) => b,
        Err(resp) => return *resp,
    };

    let parsed: RotateRequestBody = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Expected JSON body {\"current_token\": \"...\", \"new_token\": \"...\"}.",
            );
        }
    };
    drop(body);

    let current_candidate = Zeroizing::new(parsed.current_token.as_str().trim().to_owned());
    let new_candidate = Zeroizing::new(parsed.new_token.as_str().trim().to_owned());
    drop(parsed);

    if new_candidate.len() < MIN_ROTATE_PASSPHRASE_LEN {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "New owner token must be at least 12 characters.",
        );
    }
    if new_candidate.len() > MAX_OWNER_PASSPHRASE_LEN {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "New owner token exceeds maximum allowed length.",
        );
    }

    let auth = match state.verify_auth_integrity() {
        Ok(a) => a,
        Err(AuthIntegrityError::TamperDisabled) => return tamper_disabled_response(),
    };

    let now = Instant::now();
    if state.rate_limiter.lock().is_limited(peer_ip, now) {
        return error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many failed authentication attempts. Wait 60 seconds and try again.",
        );
    }

    let verified_generation = auth.generation;
    let hash_clone = auth.password_hash.clone();
    let verified = tokio::task::spawn_blocking(move || {
        verify_owner_passphrase(&current_candidate, &hash_clone)
    })
    .await
    .unwrap_or(false);

    if !verified {
        state
            .rate_limiter
            .lock()
            .record_failure(peer_ip, Instant::now());
        return error_response(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Current owner token is incorrect.",
        );
    }

    let new_hash =
        match tokio::task::spawn_blocking(move || hash_owner_passphrase(&new_candidate)).await {
            Ok(Ok(hash)) => hash,
            _ => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "Failed hashing new owner token.",
                );
            }
        };

    let (result, tripped_now) = {
        let mut guard = state.auth_state.write();
        if guard.tamper_disabled {
            (Err(tamper_disabled_response()), false)
        } else if !state.on_disk_auth_matches_locked(&guard.expected_file_sha256) {
            guard.tamper_disabled = true;
            state.revoke_all_sessions();
            (Err(tamper_disabled_response()), true)
        } else if guard.auth.generation != verified_generation {
            (
                Err(error_response(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "Owner token was rotated concurrently; re-authenticate and retry.",
                )),
                false,
            )
        } else {
            let next_generation = guard.auth.generation.saturating_add(1).max(2);
            let record = OwnerPlaneAuthFile {
                version: 1,
                algorithm: "argon2id".to_owned(),
                password_hash: new_hash,
                generation: next_generation,
                updated_at: current_epoch_secs(),
            };
            match write_auth_file(&state.data_dir, &record) {
                Ok(new_sha256) => {
                    guard.auth = record;
                    guard.expected_file_sha256 = new_sha256;
                    state.revoke_all_sessions();
                    (Ok(next_generation), false)
                }
                Err(err) => {
                    tracing::error!("Failed persisting rotated Owner Plane auth file: {err}");
                    (
                        Err(error_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "internal_error",
                            "Failed persisting rotated owner token.",
                        )),
                        false,
                    )
                }
            }
        }
    };

    if tripped_now {
        state.broker.set_owner_plane_enabled(false);
        tracing::error!(
            path = %state.data_dir.join(OWNER_PLANE_AUTH_FILENAME).display(),
            "Owner Plane disabled due to auth file modification or deletion; restart daemon to recover."
        );
    }

    let new_generation = match result {
        Ok(gen) => gen,
        Err(resp) => return resp,
    };

    let mut resp = json_response(
        StatusCode::OK,
        serde_json::json!({
            "ok": true,
            "generation": new_generation,
        }),
    );
    resp.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_static(CLEAR_SESSION_COOKIE_HEADER),
    );
    resp
}

fn handle_sse_events(state: Arc<OwnerPlaneState>, auth_kind: AuthKind) -> Response<OwnerPlaneBody> {
    let permit: OwnedSemaphorePermit = match Arc::clone(&state.sse_slots).try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return error_response(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "Maximum concurrent Owner Plane event streams reached.",
            );
        }
    };

    let (tx, rx) = mpsc::channel::<Bytes>(32);
    let mut change_rx = state.broker.subscribe_changes();
    let mut shutdown_rx = state.shutdown_rx.clone();
    let st = Arc::clone(&state);

    tokio::spawn(async move {
        let _permit_guard = permit;
        if tx
            .send(Bytes::from_static(b": connected\n\n"))
            .await
            .is_err()
        {
            return;
        }
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                changed = change_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    if !is_sse_auth_still_valid(&st, &auth_kind) {
                        break;
                    }
                    if tx
                        .send(Bytes::from_static(b"event: prompts_changed\ndata: {}\n\n"))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                _ = tokio::time::sleep(SSE_HEARTBEAT_INTERVAL) => {
                    if !is_sse_auth_still_valid(&st, &auth_kind) {
                        break;
                    }
                    if tx.send(Bytes::from_static(b": heartbeat\n\n")).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .header(
            HeaderName::from_static(HEADER_X_ACCEL_BUFFERING),
            HeaderValue::from_static("no"),
        )
        .body(OwnerPlaneBody::Stream(rx))
        .expect("valid SSE response");
    apply_security_headers(&mut resp);
    resp
}

fn is_sse_auth_still_valid(state: &OwnerPlaneState, auth_kind: &AuthKind) -> bool {
    match auth_kind {
        AuthKind::Session { key } => state.is_session_key_still_valid(key),
        AuthKind::Bearer { generation } => state
            .verify_auth_integrity()
            .map(|auth| auth.generation == *generation)
            .unwrap_or(false),
    }
}

async fn handle_prompt_action(
    state: Arc<OwnerPlaneState>,
    peer_ip: IpAddr,
    req: Request<Incoming>,
    path: &str,
) -> Response<OwnerPlaneBody> {
    if let Err(resp) = authenticate_request(&state, &req, peer_ip).await {
        return *resp;
    }

    let suffix = path.trim_start_matches("/api/v1/owner/prompts/");
    let Some((id_str, action)) = suffix.split_once('/') else {
        return error_response(StatusCode::NOT_FOUND, "not_found", "Endpoint not found.");
    };
    if action != "submit" && action != "deny" {
        return error_response(StatusCode::NOT_FOUND, "not_found", "Endpoint not found.");
    }

    let Ok(prompt_id) = Uuid::parse_str(id_str) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Invalid prompt UUID.",
        );
    };

    let body = match read_bounded_secret_body(req).await {
        Ok(b) => b,
        Err(resp) => return *resp,
    };

    if action == "submit" {
        let submission: OwnerPromptSubmission = match serde_json::from_slice(&body) {
            Ok(s) => s,
            Err(_) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "Invalid prompt submission JSON payload.",
                );
            }
        };
        drop(body);

        match state
            .broker
            .submit_owner_prompt(prompt_id, submission)
            .await
        {
            Ok(_) => json_response(StatusCode::OK, serde_json::json!({ "ok": true })),
            Err(err) => owner_prompt_error_response(err),
        }
    } else {
        let reason = if body.iter().all(|b| b.is_ascii_whitespace()) {
            None
        } else {
            match serde_json::from_slice::<DenyRequestBody>(&body) {
                Ok(parsed) => parsed.reason,
                Err(_) => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        "Invalid deny request JSON payload.",
                    );
                }
            }
        };
        drop(body);

        match state.broker.deny_owner_prompt(prompt_id, reason) {
            Ok(()) => json_response(StatusCode::OK, serde_json::json!({ "ok": true })),
            Err(err) => owner_prompt_error_response(err),
        }
    }
}
