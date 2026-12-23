//! Persistent paired consumer store (`consumers.json`) and owner-only Consumer Pipe RPC handler.
//!
//! Security invariants:
//! - Consumers are persisted atomically in `<data_dir>/consumers.json` (`version: 1`) with
//!   owner-only permissions (`write_private_json`) and scoped as either [`ConsumerScope::AllVaults`]
//!   (owner UI pairing) or [`ConsumerScope::AutonomousOnly`] (agent autonomous pairing).
//! - The in-memory table is authoritative from startup + mutations (NEVER hot-reloaded from disk
//!   on every redeem).
//! - Every consumer MUST pin a non-empty canonical `allowed_exe_path` and MUST NOT point to any
//!   shell/interpreter (`keeper_policy::is_blocked_tier2_interpreter`), Windows LOLBin, `curl`,
//!   `keeper-agent`, `keepassxc-agent`, or script extensions.
//! - [`ScopedBroker::handle_consumer_request`] exposes ONLY `consumer_ping` and
//!   `consumer_redeem_secret_ref` and is strictly excluded from `NEXT_OPERATIONS` and the agent IPC
//!   pipe.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use keeper_core::json_guard::{parse_strict_json_bytes, REQUEST_MAX_DEPTH};
use keeper_core::protocol::{ErrorCode, PROTOCOL_VERSION};
use keeper_core::uri::{validate_policy_origin, SecretField};
use keeper_platform::ipc::{OsPrincipal, PeerIdentity};
use keeper_policy::{
    is_blocked_tier2_interpreter, normalize_executable_name, now_unix_secs, write_private_json,
    Attribution, BeginActivity, FinishActivity,
};
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
#[cfg(all(test, windows))]
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::BrokerError;
use crate::scoped::ScopedBroker;
use crate::secret_ref::{SecretRefError, SecretRefSource};
use crate::util::{encode_base64, reject_unknown_keys, req_nonempty_str, scrub_detail, uuid_str};

/// Filename for persisted paired consumers inside `<data_dir>`.
pub const CONSUMERS_FILE_NAME: &str = "consumers.json";

/// Wire operation name exposed EXCLUSIVELY on the owner-only Consumer Pipe/Socket.
pub const CONSUMER_REDEEM_OPERATION: &str = "consumer_redeem_secret_ref";

/// Lightweight readiness probe exposed on the owner-only Consumer Pipe/Socket.
pub const CONSUMER_PING_OPERATION: &str = "consumer_ping";

/// Blocked script extensions rejected for consumer executable pinning and Tier 2 auto-approval.
const BLOCKED_SCRIPT_EXTENSIONS: &[&str] = &[
    ".bat", ".cmd", ".ps1", ".sh", ".vbs", ".js", ".wsf", ".py", ".rb", ".pl",
];

/// Additional executables prohibited as paired consumers beyond `BLOCKED_TIER2_SAVED_RULE_EXECUTABLES`
/// (including Windows LOLBins capable of arbitrary code execution).
const BLOCKED_CONSUMER_EXECUTABLES: &[&str] = &[
    "curl",
    "keeper-agent",
    "keepassxc-agent",
    "rundll32",
    "regsvr32",
    "msbuild",
    "csc",
    "dotnet",
    "java",
    "javaw",
    "msiexec",
    "cmstp",
    "odbcconf",
    "installutil",
    "regasm",
    "regsvcs",
    "hh",
];

/// Vault scope granted to a paired consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsumerScope {
    /// Owner-paired consumer permitted on any unlocked vault (subject to approval / rules).
    #[default]
    AllVaults,
    /// Agent-paired consumer strictly restricted to unlocked Autonomous Sandbox vaults.
    AutonomousOnly,
}

/// Errors produced by [`ConsumerStore`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConsumerStoreError {
    #[error("invalid consumer_id: {0}")]
    InvalidConsumerId(String),
    #[error("invalid consumer secret: {0}")]
    InvalidConsumerSecret(String),
    #[error("invalid allowed_exe_path: {0}")]
    InvalidExePath(String),
    #[error("blocked consumer executable '{0}': shells, interpreters, LOLBins, curl, and keeper-agent are prohibited")]
    BlockedExecutable(String),
    #[error("consumer store persistence error: {0}")]
    Storage(String),
}

/// Internal pairing error distinguishing `AllVaults` scope conflicts from validation/storage errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AutonomousPairError {
    ScopeConflict(String),
    Store(ConsumerStoreError),
}

/// Exhaustive Fishtank `v0.1.2` Consumer Pipe `error_code` taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsumerErrorCode {
    PeerDenied,
    Unauthorized,
    NotFound,
    Expired,
    ScopeMismatch,
    InvalidRequest,
    InternalError,
}

impl ConsumerErrorCode {
    /// Returns the exact Fishtank `v0.1.2` wire string for this error code.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PeerDenied => "peer_denied",
            Self::Unauthorized => "unauthorized",
            Self::NotFound => "not_found",
            Self::Expired => "expired",
            Self::ScopeMismatch => "scope_mismatch",
            Self::InvalidRequest => "invalid_request",
            Self::InternalError => "internal_error",
        }
    }
}

/// Structured Consumer Pipe error formatting BOTH Fishtank (`ok`, `error_code`, `message`)
/// and Keeper (`error`, `detail`) fields consistently across `consumers.rs` and `server.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumerWireError {
    pub error_code: ConsumerErrorCode,
    pub keeper_code: ErrorCode,
    pub detail: String,
}

impl ConsumerWireError {
    pub fn new(
        error_code: ConsumerErrorCode,
        keeper_code: ErrorCode,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            error_code,
            keeper_code,
            detail: detail.into(),
        }
    }

    pub fn peer_denied(detail: impl Into<String>) -> Self {
        Self::new(ConsumerErrorCode::PeerDenied, ErrorCode::Declined, detail)
    }

    pub fn unauthorized(keeper_code: ErrorCode, detail: impl Into<String>) -> Self {
        Self::new(ConsumerErrorCode::Unauthorized, keeper_code, detail)
    }

    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(
            ConsumerErrorCode::NotFound,
            ErrorCode::InvalidRequest,
            detail,
        )
    }

    pub fn expired(detail: impl Into<String>) -> Self {
        Self::new(ConsumerErrorCode::Expired, ErrorCode::Expired, detail)
    }

    pub fn scope_mismatch(detail: impl Into<String>) -> Self {
        Self::new(
            ConsumerErrorCode::ScopeMismatch,
            ErrorCode::Declined,
            detail,
        )
    }

    pub fn invalid_request(detail: impl Into<String>) -> Self {
        Self::new(
            ConsumerErrorCode::InvalidRequest,
            ErrorCode::InvalidRequest,
            detail,
        )
    }

    pub fn invalid_request_with_code(keeper_code: ErrorCode, detail: impl Into<String>) -> Self {
        Self::new(ConsumerErrorCode::InvalidRequest, keeper_code, detail)
    }

    pub fn internal_error(keeper_code: ErrorCode, detail: impl Into<String>) -> Self {
        Self::new(ConsumerErrorCode::InternalError, keeper_code, detail)
    }

    /// Serializes this error to the canonical Consumer Pipe JSON object without secrets.
    pub fn to_json(&self) -> Value {
        self.to_json_scrubbed(&[])
    }

    /// Serializes this error to the canonical Consumer Pipe JSON object, scrubbing `secrets`.
    pub fn to_json_scrubbed(&self, secrets: &[&str]) -> Value {
        let clean = scrub_detail(&self.detail, secrets);
        json!({
            "ok": false,
            "error_code": self.error_code.as_str(),
            "message": clean,
            "error": self.keeper_code.as_str(),
            "detail": clean,
        })
    }
}

/// Non-secret metadata summary of a paired consumer (safe for UI listing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedConsumerSummary {
    pub consumer_id: String,
    pub allowed_exe_path: PathBuf,
    pub created_at: i64,
    #[serde(default)]
    pub scope: ConsumerScope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedConsumerRecord {
    secret_sha256: String,
    allowed_exe_path: PathBuf,
    created_at: i64,
    #[serde(default)]
    scope: ConsumerScope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConsumersFile {
    version: u32,
    consumers: BTreeMap<String, PersistedConsumerRecord>,
}

#[derive(Debug, Clone)]
struct StoredConsumer {
    secret_sha256: [u8; 32],
    allowed_exe_path: PathBuf,
    created_at: i64,
    scope: ConsumerScope,
}

/// Opaque snapshot of a consumer's prior record so failed fail-closed audits can be rolled back
/// cleanly and callers can detect whether `allowed_exe_path` changed on re-pair.
#[derive(Debug, Clone)]
pub struct ConsumerRollback {
    consumer_id: String,
    previous: Option<StoredConsumer>,
}

impl ConsumerRollback {
    /// Returns the previously registered `allowed_exe_path`, if this consumer existed before.
    pub fn previous_allowed_exe_path(&self) -> Option<&Path> {
        self.previous.as_ref().map(|p| p.allowed_exe_path.as_path())
    }

    /// Returns `true` when this consumer already existed prior to pairing/rotation.
    pub fn existed(&self) -> bool {
        self.previous.is_some()
    }

    /// Returns `true` when this consumer previously existed with a different `allowed_exe_path`.
    pub fn exe_path_changed(&self, new_exe_path: &Path) -> bool {
        self.previous
            .as_ref()
            .is_some_and(|old| !canonical_paths_equal(&old.allowed_exe_path, new_exe_path))
    }
}

/// Persistent paired consumer store (`<data_dir>/consumers.json`), authoritative in memory from
/// startup + owner/autonomous mutations (never hot-reloaded from disk on every redeem).
#[derive(Debug)]
pub struct ConsumerStore {
    path: Option<PathBuf>,
    entries: Mutex<BTreeMap<String, StoredConsumer>>,
}

impl Default for ConsumerStore {
    fn default() -> Self {
        Self::new_in_memory()
    }
}

impl ConsumerStore {
    /// Creates an empty in-memory [`ConsumerStore`] (useful for unit tests without disk persistence).
    pub fn new_in_memory() -> Self {
        Self {
            path: None,
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    /// Creates an empty file-backed [`ConsumerStore`] bound to `path` without reading existing
    /// contents (used after quarantining a corrupt `consumers.json` at startup so subsequent
    /// `pair_consumer` writes still persist).
    pub fn empty_at_path(path: impl Into<PathBuf>) -> Self {
        Self {
            path: Some(path.into()),
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    /// Opens or initializes `<path>` (`consumers.json`).
    ///
    /// Performs syntax and blocklist validation only (NEVER `is_file()` on load) so uninstalled
    /// apps never cause `consumers.json` to be quarantined on startup.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, ConsumerStoreError> {
        let path = path.into();
        let mut entries = BTreeMap::new();
        if path.exists() {
            let bytes = std::fs::read(&path).map_err(|e| {
                ConsumerStoreError::Storage(format!(
                    "failed reading consumers store '{}': {e}",
                    path.display()
                ))
            })?;
            let val = parse_strict_json_bytes(&bytes, REQUEST_MAX_DEPTH).map_err(|e| {
                ConsumerStoreError::Storage(format!("consumers.json parse error: {e}"))
            })?;
            let parsed: ConsumersFile = serde_json::from_value(val).map_err(|e| {
                ConsumerStoreError::Storage(format!("consumers.json schema error: {e}"))
            })?;
            if parsed.version != 1 {
                return Err(ConsumerStoreError::Storage(format!(
                    "unsupported consumers.json version: {}",
                    parsed.version
                )));
            }
            for (raw_id, rec) in parsed.consumers {
                let id = validate_consumer_id(&raw_id)?;
                let digest = decode_sha256_hex(&rec.secret_sha256)?;
                let canonical_exe = validate_and_canonicalize_exe_path(&rec.allowed_exe_path)?;
                entries.insert(
                    id,
                    StoredConsumer {
                        secret_sha256: digest,
                        allowed_exe_path: canonical_exe,
                        created_at: rec.created_at,
                        scope: rec.scope,
                    },
                );
            }
        }
        Ok(Self {
            path: Some(path),
            entries: Mutex::new(entries),
        })
    }

    /// Returns the underlying `consumers.json` path, if file-backed.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Pairs (or rotates) a consumer with [`ConsumerScope::AllVaults`], generating a fresh 256-bit
    /// secret returned ONCE to the caller and persisting only its SHA-256 digest + canonical
    /// `allowed_exe_path`.
    pub fn pair_consumer(
        &self,
        consumer_id: &str,
        allowed_exe_path: &Path,
    ) -> Result<(PairedConsumerSummary, Zeroizing<String>), ConsumerStoreError> {
        self.pair_consumer_with_scope(consumer_id, allowed_exe_path, ConsumerScope::AllVaults)
    }

    /// Pairs (or rotates) a consumer with explicit [`ConsumerScope`], generating a fresh 256-bit
    /// secret returned ONCE and persisting only its SHA-256 digest + canonical `allowed_exe_path`.
    pub fn pair_consumer_with_scope(
        &self,
        consumer_id: &str,
        allowed_exe_path: &Path,
        scope: ConsumerScope,
    ) -> Result<(PairedConsumerSummary, Zeroizing<String>), ConsumerStoreError> {
        let (summary, secret, _rollback) =
            self.pair_consumer_with_scope_and_rollback(consumer_id, allowed_exe_path, scope)?;
        Ok((summary, secret))
    }

    /// Pairs (or rotates) a consumer with explicit [`ConsumerScope`], additionally returning a
    /// [`ConsumerRollback`] snapshot containing the previous `allowed_exe_path` (if any) so
    /// callers can detect executable path changes or roll back on audit failure.
    pub fn pair_consumer_with_scope_and_rollback(
        &self,
        consumer_id: &str,
        allowed_exe_path: &Path,
        scope: ConsumerScope,
    ) -> Result<(PairedConsumerSummary, Zeroizing<String>, ConsumerRollback), ConsumerStoreError>
    {
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let secret = Zeroizing::new(hex::encode(raw));
        raw.fill(0);
        let (summary, rollback) = self
            .register_consumer_inner(consumer_id, secret.as_str(), allowed_exe_path, scope, false)
            .map_err(|e| match e {
                AutonomousPairError::Store(err) => err,
                AutonomousPairError::ScopeConflict(msg) => {
                    ConsumerStoreError::InvalidConsumerId(msg)
                }
            })?;
        Ok((summary, secret, rollback))
    }

    /// Atomically pairs (or rotates) an [`ConsumerScope::AutonomousOnly`] consumer, failing closed
    /// with [`AutonomousPairError::ScopeConflict`] if `consumer_id` is already registered with
    /// [`ConsumerScope::AllVaults`].
    pub(crate) fn pair_autonomous_consumer_with_rollback(
        &self,
        consumer_id: &str,
        allowed_exe_path: &Path,
    ) -> Result<(PairedConsumerSummary, Zeroizing<String>, ConsumerRollback), AutonomousPairError>
    {
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let secret = Zeroizing::new(hex::encode(raw));
        raw.fill(0);
        let (summary, rollback) = self.register_consumer_inner(
            consumer_id,
            secret.as_str(),
            allowed_exe_path,
            ConsumerScope::AutonomousOnly,
            true,
        )?;
        Ok((summary, secret, rollback))
    }

    /// Rolls back a previous consumer pairing/rotation using its [`ConsumerRollback`] snapshot.
    pub fn rollback_consumer(&self, rollback: ConsumerRollback) -> Result<(), ConsumerStoreError> {
        let mut guard = self.entries.lock();
        if let Some(old) = rollback.previous {
            guard.insert(rollback.consumer_id, old);
        } else {
            guard.remove(&rollback.consumer_id);
        }
        self.save_locked(&guard)
    }

    /// Registers or rotates a paired consumer with an explicit secret and [`ConsumerScope::AllVaults`].
    pub fn register_consumer_with_secret(
        &self,
        consumer_id: &str,
        consumer_secret: &str,
        allowed_exe_path: &Path,
    ) -> Result<PairedConsumerSummary, ConsumerStoreError> {
        self.register_consumer_with_secret_and_scope(
            consumer_id,
            consumer_secret,
            allowed_exe_path,
            ConsumerScope::AllVaults,
        )
    }

    /// Registers or rotates a paired consumer with an explicit secret and [`ConsumerScope`].
    pub fn register_consumer_with_secret_and_scope(
        &self,
        consumer_id: &str,
        consumer_secret: &str,
        allowed_exe_path: &Path,
        scope: ConsumerScope,
    ) -> Result<PairedConsumerSummary, ConsumerStoreError> {
        let (summary, _rollback) = self
            .register_consumer_inner(consumer_id, consumer_secret, allowed_exe_path, scope, false)
            .map_err(|e| match e {
                AutonomousPairError::Store(err) => err,
                AutonomousPairError::ScopeConflict(msg) => {
                    ConsumerStoreError::InvalidConsumerId(msg)
                }
            })?;
        Ok(summary)
    }

    fn register_consumer_inner(
        &self,
        consumer_id: &str,
        consumer_secret: &str,
        allowed_exe_path: &Path,
        scope: ConsumerScope,
        reject_all_vaults_overwrite: bool,
    ) -> Result<(PairedConsumerSummary, ConsumerRollback), AutonomousPairError> {
        let id = validate_consumer_id(consumer_id).map_err(AutonomousPairError::Store)?;
        if consumer_secret.len() < 8 {
            return Err(AutonomousPairError::Store(
                ConsumerStoreError::InvalidConsumerSecret(
                    "consumer_secret must be at least 8 bytes".to_owned(),
                ),
            ));
        }
        let canonical_exe = validate_and_canonicalize_exe_path(allowed_exe_path)
            .map_err(AutonomousPairError::Store)?;
        let digest: [u8; 32] = Sha256::digest(consumer_secret.as_bytes()).into();
        let created_at = now_unix_secs() as i64;

        let mut guard = self.entries.lock();
        if reject_all_vaults_overwrite
            && guard
                .get(&id)
                .is_some_and(|existing| existing.scope == ConsumerScope::AllVaults)
        {
            return Err(AutonomousPairError::ScopeConflict(format!(
                "Consumer '{id}' is already paired with all-vaults scope and cannot be overwritten autonomously."
            )));
        }

        let prev = guard.insert(
            id.clone(),
            StoredConsumer {
                secret_sha256: digest,
                allowed_exe_path: canonical_exe.clone(),
                created_at,
                scope,
            },
        );
        if let Err(err) = self.save_locked(&guard) {
            if let Some(old) = prev {
                guard.insert(id, old);
            } else {
                guard.remove(&id);
            }
            return Err(AutonomousPairError::Store(err));
        }

        let summary = PairedConsumerSummary {
            consumer_id: id.clone(),
            allowed_exe_path: canonical_exe,
            created_at,
            scope,
        };
        let rollback = ConsumerRollback {
            consumer_id: id,
            previous: prev,
        };
        Ok((summary, rollback))
    }

    /// Lists all paired consumers (non-secret metadata only).
    pub fn list_consumers(&self) -> Vec<PairedConsumerSummary> {
        let guard = self.entries.lock();
        guard
            .iter()
            .map(|(id, rec)| PairedConsumerSummary {
                consumer_id: id.clone(),
                allowed_exe_path: rec.allowed_exe_path.clone(),
                created_at: rec.created_at,
                scope: rec.scope,
            })
            .collect()
    }

    /// Returns the registered [`ConsumerScope`] for `consumer_id`, if present.
    pub fn consumer_scope(&self, consumer_id: &str) -> Option<ConsumerScope> {
        self.entries
            .lock()
            .get(consumer_id.trim())
            .map(|rec| rec.scope)
    }

    /// Returns the registered canonical `allowed_exe_path` for `consumer_id`, if present.
    pub fn consumer_allowed_exe_path(&self, consumer_id: &str) -> Option<PathBuf> {
        self.entries
            .lock()
            .get(consumer_id.trim())
            .map(|rec| rec.allowed_exe_path.clone())
    }

    /// Revokes a paired consumer by `consumer_id` and persists the updated `consumers.json`.
    pub fn revoke_consumer(&self, consumer_id: &str) -> Result<bool, ConsumerStoreError> {
        let id = consumer_id.trim();
        let mut guard = self.entries.lock();
        let Some(removed) = guard.remove(id) else {
            return Ok(false);
        };
        if let Err(err) = self.save_locked(&guard) {
            guard.insert(id.to_owned(), removed);
            return Err(err);
        }
        Ok(true)
    }

    /// Returns `true` when `consumer_id` is currently registered in memory.
    pub fn has_consumer(&self, consumer_id: &str) -> bool {
        self.entries.lock().contains_key(consumer_id.trim())
    }

    /// Verifies `(consumer_id, consumer_secret, peer_exe_path)` against the in-memory store using
    /// constant-time SHA-256 secret comparison and canonical executable path matching, returning
    /// the consumer's [`ConsumerScope`] on success.
    pub fn verify_peer_consumer_with_scope(
        &self,
        consumer_id: &str,
        consumer_secret: &str,
        peer_exe_path: &Path,
    ) -> Option<ConsumerScope> {
        let presented_digest: [u8; 32] = Sha256::digest(consumer_secret.as_bytes()).into();
        let Ok(normalized_peer_exe) = normalize_peer_exe_path(peer_exe_path) else {
            return None;
        };
        let guard = self.entries.lock();
        let stored = guard.get(consumer_id.trim())?;
        let secret_ok = bool::from(stored.secret_sha256.ct_eq(&presented_digest));
        let exe_ok = canonical_paths_equal(&stored.allowed_exe_path, &normalized_peer_exe);
        if secret_ok && exe_ok {
            Some(stored.scope)
        } else {
            None
        }
    }

    /// Verifies `(consumer_id, consumer_secret, peer_exe_path)` against the in-memory store using
    /// constant-time SHA-256 secret comparison and canonical executable path matching.
    pub fn verify_peer_consumer(
        &self,
        consumer_id: &str,
        consumer_secret: &str,
        peer_exe_path: &Path,
    ) -> bool {
        self.verify_peer_consumer_with_scope(consumer_id, consumer_secret, peer_exe_path)
            .is_some()
    }

    fn save_locked(
        &self,
        entries: &BTreeMap<String, StoredConsumer>,
    ) -> Result<(), ConsumerStoreError> {
        let Some(ref path) = self.path else {
            return Ok(());
        };
        let consumers: BTreeMap<String, PersistedConsumerRecord> = entries
            .iter()
            .map(|(id, rec)| {
                (
                    id.clone(),
                    PersistedConsumerRecord {
                        secret_sha256: hex::encode(rec.secret_sha256),
                        allowed_exe_path: rec.allowed_exe_path.clone(),
                        created_at: rec.created_at,
                        scope: rec.scope,
                    },
                )
            })
            .collect();
        let payload = ConsumersFile {
            version: 1,
            consumers,
        };
        write_private_json(path, &payload).map_err(|e| ConsumerStoreError::Storage(e.to_string()))
    }
}

fn validate_consumer_id(raw: &str) -> Result<String, ConsumerStoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.contains('\0')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(ConsumerStoreError::InvalidConsumerId(
            "consumer_id must be 1..=128 printable characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn decode_sha256_hex(raw: &str) -> Result<[u8; 32], ConsumerStoreError> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ConsumerStoreError::Storage(
            "invalid secret_sha256 digest length or encoding".to_owned(),
        ));
    }
    let bytes = hex::decode(raw).map_err(|e| {
        ConsumerStoreError::Storage(format!("invalid secret_sha256 hex digest: {e}"))
    })?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ConsumerStoreError::Storage("secret_sha256 must be 32 bytes".to_owned()))?;
    Ok(arr)
}

/// Validates and canonicalizes a consumer's mandatory `allowed_exe_path`, rejecting empty paths,
/// relative paths, UNC/device paths, NTFS ADS, script extensions, generic shells/interpreters,
/// Windows LOLBins, `curl`, `keeper-agent`, and `keepassxc-agent`.
///
/// Checks `is_blocked_consumer_executable` on BOTH pre-canonicalized and post-canonicalized
/// basenames, while remaining syntax/blocklist-only for missing files so `ConsumerStore::open`
/// never quarantines `consumers.json` when a previously paired app is uninstalled.
pub fn validate_and_canonicalize_exe_path(path: &Path) -> Result<PathBuf, ConsumerStoreError> {
    let raw_str = path.to_str().ok_or_else(|| {
        ConsumerStoreError::InvalidExePath("allowed_exe_path must be valid UTF-8".to_owned())
    })?;
    let trimmed = raw_str.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must be non-empty".to_owned(),
        ));
    }
    if trimmed.ends_with(['/', '\\']) {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must not end with a directory separator".to_owned(),
        ));
    }
    let pre_exe_name = normalize_executable_name(trimmed).ok_or_else(|| {
        ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must identify an executable filename".to_owned(),
        )
    })?;
    if is_blocked_consumer_executable(&pre_exe_name) {
        return Err(ConsumerStoreError::BlockedExecutable(pre_exe_name));
    }

    let normalized = normalize_peer_exe_path(path)?;
    let Some(norm_str) = normalized.to_str() else {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must be valid UTF-8".to_owned(),
        ));
    };
    let Some(post_exe_name) = normalize_executable_name(norm_str) else {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must identify an executable filename".to_owned(),
        ));
    };
    if is_blocked_consumer_executable(&post_exe_name) {
        return Err(ConsumerStoreError::BlockedExecutable(post_exe_name));
    }
    Ok(normalized)
}

/// Pairing-only strict executable validator called by `next_pair_consumer`.
///
/// Enforces:
/// - Non-empty absolute local path with no NUL bytes, control chars, `.`/`..`, UNC/device prefixes,
///   or Windows `:` alternate data streams (ADS).
/// - Pre-canonicalized AND post-canonicalized basename blocklist (`is_blocked_consumer_executable`).
/// - Existing regular file (NO symlinks or Windows reparse points on leaf or ancestors).
/// - Windows: `.exe` or `.com` file strictly inside `%ProgramFiles%`, `%ProgramFiles(x86)%`
///   (excluding `System32`/`SysWOW64`), or `%LOCALAPPDATA%\Programs\<AppDir>\` (blocking `%TEMP%`,
///   `%TMP%`, `Downloads`, workspaces, etc.).
/// - Unix/Linux: root-owned (`uid == 0`), executable (`mode & 0o111 != 0`), non-group/world-writable
///   (`mode & 0o022 == 0`) regular file with root-owned non-group/world-writable ancestors under
///   `/usr/bin/`, `/usr/lib/`, `/usr/libexec/`, `/usr/local/bin/`, or `/opt/`.
pub fn validate_pairable_autonomous_exe_path(raw: &str) -> Result<String, ConsumerStoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must be non-empty".to_owned(),
        ));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must not contain control characters".to_owned(),
        ));
    }
    if trimmed.ends_with(['/', '\\']) {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must not end with a directory separator".to_owned(),
        ));
    }

    // Reject UNC / device namespace paths before touching the filesystem.
    let stripped = keeper_platform::paths::strip_extended_length_prefix(trimmed).map_err(|e| {
        ConsumerStoreError::InvalidExePath(format!("allowed_exe_path rejected: {e}"))
    })?;

    // Check pre-canonicalized basename against blocklist immediately.
    let pre_name = normalize_executable_name(stripped).ok_or_else(|| {
        ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must identify an executable filename".to_owned(),
        )
    })?;
    if is_blocked_consumer_executable(&pre_name) {
        return Err(ConsumerStoreError::BlockedExecutable(pre_name));
    }

    #[cfg(windows)]
    {
        validate_pairable_autonomous_exe_windows(stripped)
    }

    #[cfg(unix)]
    {
        validate_pairable_autonomous_exe_unix(stripped)
    }

    #[cfg(not(any(windows, unix)))]
    {
        let _ = stripped;
        Err(ConsumerStoreError::InvalidExePath(
            "autonomous consumer pairing is unsupported on this platform".to_owned(),
        ))
    }
}

#[cfg(windows)]
fn validate_pairable_autonomous_exe_windows(stripped: &str) -> Result<String, ConsumerStoreError> {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let normalized_slashes = stripped.replace('/', "\\");
    let bytes = normalized_slashes.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must be an absolute local Windows drive path (e.g. C:\\...)"
                .to_owned(),
        ));
    }

    let rest = &normalized_slashes[3..];
    for comp in rest.split('\\') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(ConsumerStoreError::InvalidExePath(
                "allowed_exe_path must not contain empty, '.', or '..' components".to_owned(),
            ));
        }
        if comp.contains(':') {
            return Err(ConsumerStoreError::InvalidExePath(
                "allowed_exe_path must not contain ':' (NTFS alternate data streams are forbidden)"
                    .to_owned(),
            ));
        }
        if comp.ends_with(' ') || comp.ends_with('.') {
            return Err(ConsumerStoreError::InvalidExePath(
                "allowed_exe_path components must not end with trailing spaces or dots".to_owned(),
            ));
        }
    }

    let lower_pre = normalized_slashes.to_ascii_lowercase();
    if !(lower_pre.ends_with(".exe") || lower_pre.ends_with(".com")) {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path on Windows must be a .exe or .com executable".to_owned(),
        ));
    }

    let candidate = Path::new(&normalized_slashes);
    let leaf_meta = std::fs::symlink_metadata(candidate).map_err(|e| {
        ConsumerStoreError::InvalidExePath(format!(
            "allowed_exe_path does not exist or cannot be inspected: {e}"
        ))
    })?;
    if leaf_meta.file_type().is_symlink()
        || (leaf_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must not be a symlink or reparse point".to_owned(),
        ));
    }
    if !leaf_meta.is_file() {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must point to an existing regular file".to_owned(),
        ));
    }

    // Reject symlinks / junctions / reparse points on every ancestor directory up to volume root.
    for ancestor in candidate.ancestors().skip(1) {
        if ancestor.parent().is_none() {
            // Reached volume root (e.g. C:\).
            break;
        }
        let anc_meta = std::fs::symlink_metadata(ancestor).map_err(|e| {
            ConsumerStoreError::InvalidExePath(format!(
                "failed inspecting ancestor directory '{}': {e}",
                ancestor.display()
            ))
        })?;
        if anc_meta.file_type().is_symlink()
            || (anc_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return Err(ConsumerStoreError::InvalidExePath(format!(
                "ancestor directory '{}' must not be a symlink or reparse point",
                ancestor.display()
            )));
        }
    }

    // Canonicalize and strip \\?\ prefix without ever falling through on UNC/device targets.
    let canon = std::fs::canonicalize(candidate).map_err(|e| {
        ConsumerStoreError::InvalidExePath(format!("failed canonicalizing allowed_exe_path: {e}"))
    })?;
    let clean_path = sanitize_canonical_path(&canon)?;
    let canon_str = clean_path.to_str().ok_or_else(|| {
        ConsumerStoreError::InvalidExePath(
            "canonical allowed_exe_path must be valid UTF-8".to_owned(),
        )
    })?;

    // Re-check post-canonicalized ADS, extension, and blocklist.
    let canon_rest = canon_str.get(3..).ok_or_else(|| {
        ConsumerStoreError::InvalidExePath("canonical path is not a local drive path".to_owned())
    })?;
    if canon_rest.split('\\').any(|c| c.contains(':')) {
        return Err(ConsumerStoreError::InvalidExePath(
            "canonical allowed_exe_path must not contain ':'".to_owned(),
        ));
    }
    let lower_canon = canon_str.to_ascii_lowercase();
    if !(lower_canon.ends_with(".exe") || lower_canon.ends_with(".com")) {
        return Err(ConsumerStoreError::InvalidExePath(
            "canonical allowed_exe_path must have .exe or .com extension".to_owned(),
        ));
    }
    let post_name = normalize_executable_name(canon_str).ok_or_else(|| {
        ConsumerStoreError::InvalidExePath(
            "canonical allowed_exe_path must identify an executable filename".to_owned(),
        )
    })?;
    if is_blocked_consumer_executable(&post_name) {
        return Err(ConsumerStoreError::BlockedExecutable(post_name));
    }

    // Explicitly exclude System32 / SysWOW64.
    let mut blocked_roots: Vec<String> = Vec::new();
    if let Ok(sys_root) = std::env::var("SystemRoot") {
        let base = sys_root.trim_end_matches(['\\', '/']);
        blocked_roots.push(format!(r"{base}\System32"));
        blocked_roots.push(format!(r"{base}\SysWOW64"));
    } else {
        blocked_roots.push(r"C:\Windows\System32".to_owned());
        blocked_roots.push(r"C:\Windows\SysWOW64".to_owned());
    }
    for blocked in &blocked_roots {
        if windows_path_strictly_under(canon_str, blocked) {
            return Err(ConsumerStoreError::InvalidExePath(
                "Windows System32/SysWOW64 executables are not permitted for autonomous consumer pairing"
                    .to_owned(),
            ));
        }
    }

    // Allowed Windows install roots:
    // 1. %ProgramFiles% / %ProgramFiles(x86)%
    // 2. %LOCALAPPDATA%\Programs\<AppDir>\ (at least one app subdirectory required!)
    let mut program_files_roots: Vec<String> = Vec::new();
    let push_canonical_root = |roots: &mut Vec<String>, raw_root: String| {
        let trimmed = raw_root.trim_end_matches(['\\', '/']).replace('/', "\\");
        if trimmed.is_empty() {
            return;
        }
        if let Ok(c) = std::fs::canonicalize(&trimmed) {
            if let Ok(clean) = sanitize_canonical_path(&c) {
                if let Some(s) = clean.to_str() {
                    let s_clean = s.trim_end_matches('\\').to_owned();
                    if !roots.iter().any(|r| r.eq_ignore_ascii_case(&s_clean)) {
                        roots.push(s_clean);
                    }
                    return;
                }
            }
        }
        if !roots.iter().any(|r| r.eq_ignore_ascii_case(&trimmed)) {
            roots.push(trimmed);
        }
    };

    if let Ok(pf) = std::env::var("ProgramFiles") {
        push_canonical_root(&mut program_files_roots, pf);
    } else {
        push_canonical_root(&mut program_files_roots, r"C:\Program Files".to_owned());
    }
    if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
        push_canonical_root(&mut program_files_roots, pf86);
    } else {
        push_canonical_root(
            &mut program_files_roots,
            r"C:\Program Files (x86)".to_owned(),
        );
    }

    let under_program_files = program_files_roots
        .iter()
        .any(|root| windows_path_strictly_under(canon_str, root));

    let under_local_programs_appdir = if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let mut local_roots = Vec::new();
        push_canonical_root(
            &mut local_roots,
            format!(r"{}\Programs", local_app_data.trim_end_matches(['\\', '/'])),
        );
        local_roots.iter().any(|programs_root| {
            windows_relative_under(canon_str, programs_root).is_some_and(|rel| rel.contains('\\'))
        })
    } else {
        false
    };

    if !under_program_files && !under_local_programs_appdir {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must reside under Program Files, Program Files (x86), or %LOCALAPPDATA%\\Programs\\<AppDir>\\"
                .to_owned(),
        ));
    }

    Ok(canon_str.to_owned())
}

#[cfg(windows)]
fn windows_relative_under<'a>(canonical_path: &'a str, root: &str) -> Option<&'a str> {
    let clean_root = root.trim_end_matches('\\');
    if clean_root.is_empty() || canonical_path.len() <= clean_root.len() {
        return None;
    }
    let prefix = canonical_path.get(..clean_root.len())?;
    if !prefix.eq_ignore_ascii_case(clean_root) {
        return None;
    }
    if canonical_path.as_bytes().get(clean_root.len()) != Some(&b'\\') {
        return None;
    }
    canonical_path.get(clean_root.len() + 1..)
}

#[cfg(windows)]
fn windows_path_strictly_under(canonical_path: &str, root: &str) -> bool {
    windows_relative_under(canonical_path, root).is_some_and(|rel| !rel.is_empty())
}

#[cfg(unix)]
fn validate_pairable_autonomous_exe_unix(stripped: &str) -> Result<String, ConsumerStoreError> {
    use std::os::unix::fs::MetadataExt;

    let candidate = Path::new(stripped);
    if !candidate.is_absolute() {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must be an absolute path".to_owned(),
        ));
    }
    for comp in candidate.components() {
        if matches!(comp, Component::CurDir | Component::ParentDir) {
            return Err(ConsumerStoreError::InvalidExePath(
                "allowed_exe_path must not contain '.' or '..' components".to_owned(),
            ));
        }
    }

    let leaf_lmeta = std::fs::symlink_metadata(candidate).map_err(|e| {
        ConsumerStoreError::InvalidExePath(format!(
            "allowed_exe_path does not exist or cannot be inspected: {e}"
        ))
    })?;
    if leaf_lmeta.uid() != 0 {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must be root-owned".to_owned(),
        ));
    }
    if leaf_lmeta.file_type().is_symlink() {
        // Allow root-owned package symlinks (e.g. `/usr/bin/fishtank -> /opt/Fishtank/fishtank`)
        // whose canonical target and all uncanonicalized + canonical ancestors are verified below.
    } else {
        if !leaf_lmeta.is_file() {
            return Err(ConsumerStoreError::InvalidExePath(
                "allowed_exe_path must point to an existing regular file".to_owned(),
            ));
        }
        if (leaf_lmeta.mode() & 0o022) != 0 {
            return Err(ConsumerStoreError::InvalidExePath(
                "allowed_exe_path must not be group/world-writable".to_owned(),
            ));
        }
    }

    // Verify every uncanonicalized ancestor BEFORE `canonicalize` so a user-owned/writable
    // directory symlink (e.g. `/tmp/dirlink/fishtank -> /opt/Fishtank/fishtank`) is rejected.
    let mut checked_raw_ancestor = false;
    for ancestor in candidate.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let anc_lmeta = std::fs::symlink_metadata(ancestor).map_err(|e| {
            ConsumerStoreError::InvalidExePath(format!(
                "failed inspecting ancestor path '{}': {e}",
                ancestor.display()
            ))
        })?;
        if anc_lmeta.uid() != 0 {
            return Err(ConsumerStoreError::InvalidExePath(format!(
                "ancestor path '{}' must be root-owned",
                ancestor.display()
            )));
        }
        if !anc_lmeta.file_type().is_symlink() && (anc_lmeta.mode() & 0o022) != 0 {
            return Err(ConsumerStoreError::InvalidExePath(format!(
                "ancestor directory '{}' must not be group/world-writable",
                ancestor.display()
            )));
        }
        checked_raw_ancestor = true;
    }
    if !checked_raw_ancestor {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must have verified root-owned ancestor directories".to_owned(),
        ));
    }

    let canon = std::fs::canonicalize(candidate).map_err(|e| {
        ConsumerStoreError::InvalidExePath(format!("failed canonicalizing allowed_exe_path: {e}"))
    })?;
    let clean_path = sanitize_canonical_path(&canon)?;
    let canon_str = clean_path.to_str().ok_or_else(|| {
        ConsumerStoreError::InvalidExePath(
            "canonical allowed_exe_path must be valid UTF-8".to_owned(),
        )
    })?;

    let post_name = normalize_executable_name(canon_str).ok_or_else(|| {
        ConsumerStoreError::InvalidExePath(
            "canonical allowed_exe_path must identify an executable filename".to_owned(),
        )
    })?;
    if is_blocked_consumer_executable(&post_name) {
        return Err(ConsumerStoreError::BlockedExecutable(post_name));
    }

    const UNIX_CONSUMER_ROOTS: &[&str] = &[
        "/usr/bin/",
        "/usr/lib/",
        "/usr/libexec/",
        "/usr/local/bin/",
        "/opt/",
    ];
    if !UNIX_CONSUMER_ROOTS
        .iter()
        .any(|root| canon_str.starts_with(root))
    {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must reside under /usr/bin/, /usr/lib/, /usr/libexec/, /usr/local/bin/, or /opt/"
                .to_owned(),
        ));
    }

    let meta = std::fs::symlink_metadata(&clean_path).map_err(|e| {
        ConsumerStoreError::InvalidExePath(format!("failed inspecting allowed_exe_path: {e}"))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(ConsumerStoreError::InvalidExePath(
            "canonical allowed_exe_path must be a non-symlink regular file".to_owned(),
        ));
    }
    if (meta.mode() & 0o111) == 0 {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must be executable".to_owned(),
        ));
    }
    if meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must be root-owned and not group/world-writable".to_owned(),
        ));
    }

    let mut checked_ancestor = false;
    for ancestor in clean_path.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let anc_meta = std::fs::symlink_metadata(ancestor).map_err(|e| {
            ConsumerStoreError::InvalidExePath(format!(
                "failed inspecting ancestor directory '{}': {e}",
                ancestor.display()
            ))
        })?;
        if anc_meta.file_type().is_symlink()
            || anc_meta.uid() != 0
            || (anc_meta.mode() & 0o022) != 0
        {
            return Err(ConsumerStoreError::InvalidExePath(format!(
                "ancestor directory '{}' must be a root-owned non-writable directory",
                ancestor.display()
            )));
        }
        checked_ancestor = true;
    }
    if !checked_ancestor {
        return Err(ConsumerStoreError::InvalidExePath(
            "allowed_exe_path must have verified root-owned ancestor directories".to_owned(),
        ));
    }

    Ok(canon_str.to_owned())
}

/// Returns `true` when `executable` is prohibited as a paired consumer executable.
pub fn is_blocked_consumer_executable(executable: &str) -> bool {
    let Some(base) = normalize_executable_name(executable) else {
        return true;
    };
    if BLOCKED_SCRIPT_EXTENSIONS
        .iter()
        .any(|ext| base.ends_with(ext))
    {
        return true;
    }
    if is_blocked_tier2_interpreter(&base) {
        return true;
    }
    let stem = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".com"))
        .unwrap_or(&base);
    BLOCKED_CONSUMER_EXECUTABLES
        .iter()
        .any(|&blocked| blocked == base || blocked == stem)
}

fn sanitize_canonical_path(canon: &Path) -> Result<PathBuf, ConsumerStoreError> {
    let canon_str = canon.to_str().ok_or_else(|| {
        ConsumerStoreError::InvalidExePath(
            "canonical executable path must be valid UTF-8".to_owned(),
        )
    })?;
    let clean = keeper_platform::paths::strip_extended_length_prefix(canon_str).map_err(|e| {
        ConsumerStoreError::InvalidExePath(format!("canonical executable path rejected: {e}"))
    })?;
    Ok(PathBuf::from(clean))
}

fn normalize_peer_exe_path(path: &Path) -> Result<PathBuf, ConsumerStoreError> {
    let raw = path.to_str().ok_or_else(|| {
        ConsumerStoreError::InvalidExePath("executable path must be valid UTF-8".to_owned())
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(ConsumerStoreError::InvalidExePath(
            "executable path must be non-empty".to_owned(),
        ));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ConsumerStoreError::InvalidExePath(
            "executable path must not contain control characters".to_owned(),
        ));
    }
    if trimmed.ends_with(['/', '\\']) {
        return Err(ConsumerStoreError::InvalidExePath(
            "executable path must not end with a directory separator".to_owned(),
        ));
    }
    // Reject UNC and device namespace paths (while allowing \\?\<Drive>:\... which we strip).
    let stripped = keeper_platform::paths::strip_extended_length_prefix(trimmed).map_err(|e| {
        ConsumerStoreError::InvalidExePath(format!("executable path rejected: {e}"))
    })?;

    let candidate = Path::new(stripped);
    if !candidate.is_absolute() {
        return Err(ConsumerStoreError::InvalidExePath(
            "executable path must be absolute".to_owned(),
        ));
    }
    for comp in candidate.components() {
        match comp {
            Component::Prefix(prefix) => {
                #[cfg(windows)]
                if !matches!(prefix.kind(), std::path::Prefix::Disk(_)) {
                    return Err(ConsumerStoreError::InvalidExePath(
                        "executable path must use a local drive prefix (UNC/device paths forbidden)"
                            .to_owned(),
                    ));
                }
                #[cfg(not(windows))]
                let _ = prefix;
            }
            Component::CurDir | Component::ParentDir => {
                return Err(ConsumerStoreError::InvalidExePath(
                    "executable path must not contain '.' or '..' components".to_owned(),
                ));
            }
            Component::Normal(seg) => {
                #[cfg(windows)]
                if seg.to_str().is_some_and(|s| s.contains(':')) {
                    return Err(ConsumerStoreError::InvalidExePath(
                        "executable path components must not contain ':' (ADS forbidden)"
                            .to_owned(),
                    ));
                }
                #[cfg(not(windows))]
                let _ = seg;
            }
            _ => {}
        }
    }
    if candidate.file_name().is_none() {
        return Err(ConsumerStoreError::InvalidExePath(
            "executable path must include a filename".to_owned(),
        ));
    }

    // If the file exists on disk, canonicalize symlinks / case / short names.
    // NEVER fall through to raw `canon` if `strip_extended_length_prefix` rejects it (e.g. a local
    // symlink resolving to a UNC share `\\?\UNC\server\share\evil.exe`)!
    if let Ok(canon) = std::fs::canonicalize(candidate) {
        return sanitize_canonical_path(&canon);
    }

    Ok(candidate.to_path_buf())
}

fn canonical_paths_equal(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        match (a.to_str(), b.to_str()) {
            (Some(sa), Some(sb)) => sa.eq_ignore_ascii_case(sb),
            _ => a == b,
        }
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

/// Formats a Keeper policy origin into a canonical WHATWG origin string for HTTP(S) consumers
/// (stripping trailing `/`, stripping default `:443` for `https://` and `:80` for `http://`,
/// preserving IPv6 `[...]` brackets, and leaving `ssh://` / `tcp://` origins unchanged).
pub fn format_whatwg_origin(origin: &str) -> String {
    let trimmed = origin.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return trimmed.to_owned();
    };
    if scheme.eq_ignore_ascii_case("https") {
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        let host_port = authority.strip_suffix(":443").unwrap_or(authority);
        return format!("https://{host_port}");
    }
    if scheme.eq_ignore_ascii_case("http") {
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        let host_port = authority.strip_suffix(":80").unwrap_or(authority);
        return format!("http://{host_port}");
    }
    trimmed.to_owned()
}

fn extract_consumer_operation<'a>(
    obj: &'a Map<String, Value>,
) -> Result<&'a str, ConsumerWireError> {
    let parse_field = |key: &str| -> Result<Option<&'a str>, ConsumerWireError> {
        let Some(val) = obj.get(key) else {
            return Ok(None);
        };
        let Some(s) = val.as_str() else {
            return Err(ConsumerWireError::invalid_request(format!(
                "'{key}' must be a non-empty string."
            )));
        };
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(ConsumerWireError::invalid_request(format!(
                "'{key}' must be a non-empty string."
            )));
        }
        Ok(Some(trimmed))
    };

    let op_field = parse_field("op")?;
    let operation_field = parse_field("operation")?;

    match (op_field, operation_field) {
        (Some(a), Some(b)) if a != b => Err(ConsumerWireError::invalid_request(
            "Conflicting 'op' and 'operation' fields in consumer request.",
        )),
        (Some(op), _) | (_, Some(op)) => Ok(op),
        (None, None) => Err(ConsumerWireError::invalid_request(
            "Consumer request requires 'operation' (or 'op').",
        )),
    }
}

fn caller_for_consumer_peer(peer: &PeerIdentity) -> (i64, Option<String>) {
    match peer.principal() {
        Ok(OsPrincipal::UnixUid(uid)) => (uid as i64, None),
        Ok(OsPrincipal::WindowsSid(sid)) => (0, Some(sid)),
        Err(_) => (0, Some(peer.sid.clone())),
    }
}

impl ScopedBroker {
    /// Handles a single JSON request arriving on the dedicated owner-only Consumer Pipe/Socket.
    ///
    /// Strictly exposes ONLY `consumer_ping` and `consumer_redeem_secret_ref`. Enforces:
    /// - `peer.appcontainer_sid.is_none()`, not `KEEPER_RUNNER_SERVICE_SID`, and `peer.exe_path.is_some()`
    /// - For `consumer_redeem_secret_ref`:
    ///   - `!workspace.paused`
    ///   - constant-time `consumer_secret` verification + canonical `allowed_exe_path` match
    ///   - `workspace.owner_session(vault_id).is_some()`
    ///   - `scope == AllVaults || vault.autonomous_sandbox == true`
    ///   - single-use `kpref_...` bound to `origin`
    ///   - fail-closed `consumer_redeem_secret_ref` audit row in `activity.sqlite`
    ///   - immediate zeroization of secret buffers after base64 serialization
    pub fn handle_consumer_request(&self, peer: &PeerIdentity, req: &Value) -> Value {
        let mut secrets: Vec<Zeroizing<String>> = Vec::new();
        match self.handle_consumer_request_inner(peer, req, &mut secrets) {
            Ok(resp) => resp,
            Err(err) => {
                let borrowed: Vec<&str> = secrets.iter().map(|s| s.as_str()).collect();
                err.to_json_scrubbed(&borrowed)
            }
        }
    }

    fn handle_consumer_request_inner(
        &self,
        peer: &PeerIdentity,
        req: &Value,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> Result<Value, ConsumerWireError> {
        let obj = req.as_object().ok_or_else(|| {
            ConsumerWireError::invalid_request("Consumer request must be a JSON object.")
        })?;
        let Some(ver) = obj.get("version").and_then(Value::as_u64) else {
            return Err(ConsumerWireError::invalid_request(
                "Protocol version must be integer 1.",
            ));
        };
        if ver != PROTOCOL_VERSION as u64 {
            return Err(ConsumerWireError::invalid_request(
                "Unsupported protocol version.",
            ));
        }
        let op = extract_consumer_operation(obj)?;
        if op != CONSUMER_PING_OPERATION && op != CONSUMER_REDEEM_OPERATION {
            return Err(ConsumerWireError::invalid_request(format!(
                "Consumer pipe only supports '{CONSUMER_PING_OPERATION}' and '{CONSUMER_REDEEM_OPERATION}'."
            )));
        }

        // Peer identity checks apply to ALL consumer pipe operations (including `consumer_ping`).
        if peer.appcontainer_sid.is_some() {
            return Err(ConsumerWireError::peer_denied(
                "AppContainer peers are prohibited on the consumer pipe.",
            ));
        }
        if peer
            .sid
            .eq_ignore_ascii_case(keeper_platform::paths::KEEPER_RUNNER_SERVICE_SID)
        {
            return Err(ConsumerWireError::peer_denied(
                "KeeperRunner service peers are prohibited on the consumer pipe.",
            ));
        }
        let Some(peer_exe) = peer.exe_path.as_deref() else {
            return Err(ConsumerWireError::peer_denied(
                "Consumer peer executable path could not be verified.",
            ));
        };

        // Lightweight readiness probe (allowed even while paused or unpaired).
        if op == CONSUMER_PING_OPERATION {
            reject_unknown_keys(obj, &["version", "operation", "op"]).map_err(|e| {
                ConsumerWireError::invalid_request(
                    e.detail
                        .unwrap_or_else(|| "Unexpected field in consumer_ping request.".to_owned()),
                )
            })?;
            return Ok(json!({
                "ok": true,
                "keeper_version": env!("CARGO_PKG_VERSION"),
            }));
        }

        reject_unknown_keys(
            obj,
            &[
                "version",
                "operation",
                "op",
                "consumer_id",
                "consumer_secret",
                "origin",
                "secret_ref",
            ],
        )
        .map_err(|e| {
            ConsumerWireError::invalid_request(
                e.detail
                    .unwrap_or_else(|| "Unexpected field in consumer request.".to_owned()),
            )
        })?;

        let consumer_id = req_nonempty_str(obj, "consumer_id").map_err(|e| {
            ConsumerWireError::invalid_request(
                e.detail
                    .unwrap_or_else(|| "consumer_id is required.".to_owned()),
            )
        })?;
        let consumer_secret = Zeroizing::new(
            req_nonempty_str(obj, "consumer_secret")
                .map_err(|e| {
                    ConsumerWireError::invalid_request(
                        e.detail
                            .unwrap_or_else(|| "consumer_secret is required.".to_owned()),
                    )
                })?
                .to_owned(),
        );
        secrets_out.push(consumer_secret.clone());

        let raw_origin = req_nonempty_str(obj, "origin").map_err(|e| {
            ConsumerWireError::invalid_request(
                e.detail.unwrap_or_else(|| "origin is required.".to_owned()),
            )
        })?;
        let secret_ref = req_nonempty_str(obj, "secret_ref").map_err(|e| {
            ConsumerWireError::invalid_request(
                e.detail
                    .unwrap_or_else(|| "secret_ref is required.".to_owned()),
            )
        })?;

        let normalized_origin = validate_policy_origin(raw_origin).map_err(|e| {
            ConsumerWireError::invalid_request(format!("Invalid origin '{raw_origin}': {e}"))
        })?;

        // Fast-fail if agent access is paused before checking consumer credentials.
        {
            let state = self.lock_state();
            if state.workspace.paused {
                return Err(ConsumerWireError::unauthorized(
                    ErrorCode::Paused,
                    "Agent access is paused.",
                ));
            }
        }

        let Some(scope) = self.consumer_store().verify_peer_consumer_with_scope(
            consumer_id,
            consumer_secret.as_str(),
            peer_exe,
        ) else {
            return Err(ConsumerWireError::unauthorized(
                ErrorCode::Declined,
                "Consumer authentication or executable identity verification failed.",
            ));
        };

        // Acquire `BrokerState` BEFORE `secret_refs` (consistent lock ordering across broker)
        // and enforce pause, unlock, autonomous scope, `agent:deny`, and `keeper.origins` atomically.
        let mut scope_rejected = false;
        let mut policy_denied = false;
        let redeemed = {
            let state = self.lock_state();
            if state.workspace.paused {
                return Err(ConsumerWireError::unauthorized(
                    ErrorCode::Paused,
                    "Agent access is paused.",
                ));
            }
            self.secret_refs().redeem_checked(
                consumer_id,
                &normalized_origin,
                secret_ref,
                |meta, norm_origin| match meta.source {
                    SecretRefSource::Vault { vault_id, entry_id } => {
                        if state.workspace.owner_session(vault_id).is_none() {
                            return Err(SecretRefError::VaultLocked);
                        }
                        if scope != ConsumerScope::AllVaults
                            && !state.workspace.is_vault_autonomous(vault_id)
                        {
                            scope_rejected = true;
                            return Err(SecretRefError::VaultLocked);
                        }
                        if ScopedBroker::check_entry_origin_policy(
                            &state.workspace,
                            vault_id,
                            entry_id,
                            Some(norm_origin),
                        )
                        .is_err()
                        {
                            policy_denied = true;
                            return Err(SecretRefError::ScopeMismatch);
                        }
                        Ok(())
                    }
                    SecretRefSource::Ephemeral { .. } => {
                        // Ephemeral secrets were explicitly typed and origin-pinned by the owner,
                        // so vault unlock and AutonomousOnly vault checks do not apply, while
                        // field is strictly restricted to Fish-compatible `password` or `totp`.
                        if !matches!(meta.field, SecretField::Password | SecretField::Totp) {
                            policy_denied = true;
                            return Err(SecretRefError::ScopeMismatch);
                        }
                        Ok(())
                    }
                },
            )
        }
        .map_err(|err| match err {
            SecretRefError::VaultLocked if scope_rejected => ConsumerWireError::scope_mismatch(
                "Autonomous-only consumer cannot redeem secretRefs from a non-autonomous vault.",
            ),
            SecretRefError::VaultLocked => {
                ConsumerWireError::unauthorized(ErrorCode::Unavailable, "Vault is locked.")
            }
            SecretRefError::ScopeMismatch if policy_denied => ConsumerWireError::scope_mismatch(
                "Entry is no longer eligible or origin is no longer permitted by vault policy.",
            ),
            SecretRefError::NotFound => ConsumerWireError::not_found(err.to_string()),
            SecretRefError::Expired => ConsumerWireError::expired("SecretRef has expired."),
            SecretRefError::ScopeMismatch => ConsumerWireError::scope_mismatch(err.to_string()),
            SecretRefError::Unauthorized => {
                ConsumerWireError::unauthorized(ErrorCode::Declined, err.to_string())
            }
            other => ConsumerWireError::invalid_request(other.to_string()),
        })?;

        if let Ok(text) = std::str::from_utf8(&redeemed.value) {
            if !text.is_empty() {
                secrets_out.push(Zeroizing::new(text.to_owned()));
            }
        }

        let (uid, os_sid) = caller_for_consumer_peer(peer);
        let vault_id_str = uuid_str(redeemed.vault_id);
        let entry_id_str = uuid_str(redeemed.entry_id);
        let attribution = Attribution::default();

        // Fail-closed audit logging: if activity.sqlite cannot record the redemption, drop the
        // secret immediately and return AuditUnavailable / internal_error.
        let audit_res: Result<(), BrokerError> = (|| {
            let state = self.lock_state();
            let (vault_name, entry_title) = match redeemed.source {
                SecretRefSource::Vault { vault_id, entry_id } => (
                    state
                        .workspace
                        .registry
                        .get(vault_id)
                        .map(|r| r.name.clone()),
                    state
                        .workspace
                        .owner_session(vault_id)
                        .and_then(|s| s.entries.iter().find(|e| e.id == entry_id))
                        .map(|e| e.title.clone()),
                ),
                SecretRefSource::Ephemeral { .. } => (
                    Some("ephemeral".to_owned()),
                    Some("Ephemeral secret".to_owned()),
                ),
            };
            let event_id = state.activity.begin(BeginActivity {
                uid,
                os_sid: os_sid.as_deref(),
                context: &attribution,
                action: CONSUMER_REDEEM_OPERATION,
                destination: Some(&redeemed.origin),
                entry: Some(&entry_id_str),
                vault: vault_name.as_deref(),
                vault_id: Some(&vault_id_str),
                agent: Some(redeemed.consumer_id.as_str()),
                entry_title: entry_title.as_deref(),
                ..Default::default()
            })?;
            state.activity.authorize(event_id, "Paired consumer pipe")?;
            let detail = match redeemed.source {
                SecretRefSource::Vault { .. } => format!(
                    "Redeemed single-use secretRef for paired consumer '{}' (pid={})",
                    redeemed.consumer_id, peer.pid
                ),
                SecretRefSource::Ephemeral { kind, .. } => format!(
                    "Redeemed single-use ephemeral ({kind}) secretRef for paired consumer '{}' (pid={})",
                    redeemed.consumer_id, peer.pid
                ),
            };
            state.activity.finish(
                event_id,
                FinishActivity {
                    outcome: "Succeeded",
                    detail: Some(&detail),
                    ..Default::default()
                },
            )?;
            Ok(())
        })();
        if let Err(err) = audit_res {
            let proto = err.into_protocol_error(&[]);
            return Err(ConsumerWireError::internal_error(
                proto.error,
                proto
                    .detail
                    .unwrap_or_else(|| "Audit log unavailable for consumer redemption.".to_owned()),
            ));
        }

        let (field_kind, field_name) = match &redeemed.field {
            SecretField::Password => ("password", None),
            SecretField::Username => ("username", None),
            SecretField::Url => ("url", None),
            SecretField::Totp => ("totp", None),
            SecretField::Attr(raw_name) => ("attr", Some(raw_name.as_str())),
            SecretField::File(raw_name) => ("file", Some(raw_name.as_str())),
        };
        let whatwg_origin = format_whatwg_origin(&redeemed.origin);
        let value_b64 = Zeroizing::new(encode_base64(&redeemed.value));

        let mut resp = Map::new();
        resp.insert("ok".to_owned(), Value::Bool(true));
        resp.insert(
            "consumer_id".to_owned(),
            Value::String(redeemed.consumer_id.clone()),
        );
        resp.insert("origin".to_owned(), Value::String(whatwg_origin));
        resp.insert("vault_id".to_owned(), Value::String(vault_id_str));
        resp.insert("entry_id".to_owned(), Value::String(entry_id_str));
        resp.insert("field".to_owned(), Value::String(field_kind.to_owned()));
        if let Some(raw_name) = field_name {
            resp.insert("field_name".to_owned(), Value::String(raw_name.to_owned()));
        }
        resp.insert(
            "value_b64".to_owned(),
            Value::String(value_b64.as_str().to_owned()),
        );
        resp.insert(
            "value_base64".to_owned(),
            Value::String(value_b64.as_str().to_owned()),
        );
        drop(value_b64);
        drop(redeemed);
        Ok(Value::Object(resp))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_whatwg_origin_normalizes_default_ports_slashes_and_ipv6() {
        assert_eq!(
            format_whatwg_origin("https://api.example.com:443/"),
            "https://api.example.com"
        );
        assert_eq!(
            format_whatwg_origin("https://api.example.com:443"),
            "https://api.example.com"
        );
        assert_eq!(
            format_whatwg_origin("https://api.example.com:8443/"),
            "https://api.example.com:8443"
        );
        assert_eq!(format_whatwg_origin("https://[::1]:443/"), "https://[::1]");
        assert_eq!(
            format_whatwg_origin("https://[2001:db8::443]/"),
            "https://[2001:db8::443]"
        );
        assert_eq!(
            format_whatwg_origin("https://[2001:db8::443]:443/"),
            "https://[2001:db8::443]"
        );
        assert_eq!(
            format_whatwg_origin("https://[2001:db8::1]:8443/"),
            "https://[2001:db8::1]:8443"
        );
        assert_eq!(
            format_whatwg_origin("http://localhost:80/"),
            "http://localhost"
        );
        assert_eq!(
            format_whatwg_origin("http://127.0.0.1:80"),
            "http://127.0.0.1"
        );
        assert_eq!(format_whatwg_origin("http://[::1]:80/"), "http://[::1]");
        assert_eq!(
            format_whatwg_origin("http://localhost:3000/"),
            "http://localhost:3000"
        );
        assert_eq!(
            format_whatwg_origin("http://[::1]:9000/"),
            "http://[::1]:9000"
        );
        // Non-HTTP(S) schemes remain completely unchanged.
        assert_eq!(
            format_whatwg_origin("ssh://prod.example:22"),
            "ssh://prod.example:22"
        );
        assert_eq!(
            format_whatwg_origin("tcp://db.internal:5432"),
            "tcp://db.internal:5432"
        );
    }

    #[test]
    fn blocked_consumer_executables_cover_windows_lolbins() {
        for lolbin in [
            "rundll32",
            "rundll32.exe",
            "RUNDLL32.EXE",
            "regsvr32.exe",
            "msbuild.exe",
            "csc.exe",
            "dotnet",
            "dotnet.exe",
            "java.exe",
            "javaw.exe",
            "msiexec.exe",
            "cmstp.exe",
            "odbcconf.exe",
            "installutil.exe",
            "regasm.exe",
            "regsvcs.exe",
            "hh.exe",
            "curl.exe",
            "keeper-agent.exe",
            "keepassxc-agent",
            "bash",
            "pwsh.exe",
            "python3.12",
        ] {
            assert!(
                is_blocked_consumer_executable(lolbin),
                "expected '{lolbin}' to be blocked"
            );
        }
        assert!(!is_blocked_consumer_executable("fishtank.exe"));
        assert!(!is_blocked_consumer_executable("fishtank"));
    }

    #[test]
    fn sanitize_canonical_path_rejects_unc_and_device_targets() {
        assert!(sanitize_canonical_path(Path::new(r"\\?\UNC\evil\share\app.exe")).is_err());
        assert!(sanitize_canonical_path(Path::new(r"\\?\unc\evil\share\app.exe")).is_err());
        assert!(sanitize_canonical_path(Path::new(r"\\evil\share\app.exe")).is_err());
        assert!(sanitize_canonical_path(Path::new(r"\??\C:\Windows\app.exe")).is_err());
        assert_eq!(
            sanitize_canonical_path(Path::new(r"\\?\C:\Program Files\App\app.exe")).unwrap(),
            PathBuf::from(r"C:\Program Files\App\app.exe")
        );
    }

    #[test]
    fn consumers_json_v1_without_scope_defaults_to_all_vaults_and_allows_missing_exe() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONSUMERS_FILE_NAME);
        let missing_exe = if cfg!(windows) {
            r"C:\Program Files\UninstalledApp\uninstalled.exe"
        } else {
            "/opt/uninstalled-app/uninstalled"
        };
        let digest = hex::encode(Sha256::digest(b"legacy-secret-1234"));
        let legacy_json = json!({
            "version": 1,
            "consumers": {
                "legacy-app": {
                    "secret_sha256": digest,
                    "allowed_exe_path": missing_exe,
                    "created_at": 1_700_000_000
                }
            }
        });
        std::fs::write(&path, serde_json::to_vec_pretty(&legacy_json).unwrap()).unwrap();

        let store = ConsumerStore::open(&path).expect("missing exe must NOT fail startup");
        assert_eq!(
            store.consumer_scope("legacy-app"),
            Some(ConsumerScope::AllVaults)
        );
        assert_eq!(
            store.verify_peer_consumer_with_scope(
                "legacy-app",
                "legacy-secret-1234",
                Path::new(missing_exe)
            ),
            Some(ConsumerScope::AllVaults)
        );
    }

    #[test]
    fn validate_pairable_autonomous_exe_path_rejects_temp_unc_ads_and_blocked() {
        // Empty, relative, UNC, device, non-existent paths rejected.
        for bad in [
            "",
            "relative/app.exe",
            r"\\server\share\app.exe",
            r"\\?\UNC\server\share\app.exe",
            r"\??\C:\Program Files\app.exe",
            "bad\0path",
        ] {
            assert!(
                validate_pairable_autonomous_exe_path(bad).is_err(),
                "expected rejection for '{bad}'"
            );
        }

        // Temp directory file MUST be rejected!
        let dir = tempfile::tempdir().unwrap();
        let temp_exe = dir.path().join(if cfg!(windows) {
            "staged.exe"
        } else {
            "staged"
        });
        std::fs::write(&temp_exe, b"fake-binary").unwrap();
        assert!(
            validate_pairable_autonomous_exe_path(temp_exe.to_str().unwrap()).is_err(),
            "temp directory binary must be rejected"
        );

        #[cfg(windows)]
        {
            // Mixed-separator UNC/device prefixes must be rejected by both normalize_peer_exe_path
            // and validate_pairable_autonomous_exe_path.
            for bad in [
                r"/\evil\share\app.exe",
                r"\/evil/share/app.exe",
                "/??/C:/Program Files/App/app.exe",
                r"\?/C:/Program Files/App/app.exe",
            ] {
                assert!(
                    normalize_peer_exe_path(Path::new(bad)).is_err(),
                    "normalize_peer_exe_path must reject mixed UNC/device prefix: {bad}"
                );
                assert!(
                    validate_pairable_autonomous_exe_path(bad).is_err(),
                    "validate_pairable_autonomous_exe_path must reject: {bad}"
                );
            }
            // ADS path rejected.
            assert!(validate_pairable_autonomous_exe_path(
                r"C:\Program Files\Git\bin\git.exe:stream"
            )
            .is_err());
            // System32 binary rejected even if non-blocked.
            assert!(
                validate_pairable_autonomous_exe_path(r"C:\Windows\System32\where.exe").is_err()
            );
            // Blocked LOLBin under Program Files rejected with BlockedExecutable.
            if Path::new(r"C:\Program Files\dotnet\dotnet.exe").is_file() {
                assert!(matches!(
                    validate_pairable_autonomous_exe_path(r"C:\Program Files\dotnet\dotnet.exe"),
                    Err(ConsumerStoreError::BlockedExecutable(_))
                ));
            }
            // Loose file directly inside %LOCALAPPDATA%\Programs\ (no <AppDir>) rejected.
            if let Ok(local) = std::env::var("LOCALAPPDATA") {
                let programs = PathBuf::from(&local).join("Programs");
                if programs.is_dir() {
                    let loose = programs.join(format!("keeper-test-loose-{}.exe", Uuid::new_v4()));
                    if std::fs::write(&loose, b"mz").is_ok() {
                        let res = validate_pairable_autonomous_exe_path(loose.to_str().unwrap());
                        let _ = std::fs::remove_file(&loose);
                        assert!(res.is_err(), "loose file in Programs root must be rejected");
                    }
                    // Valid <AppDir>\app.exe inside %LOCALAPPDATA%\Programs\ accepted!
                    let app_dir = programs.join(format!("keeper-test-app-{}", Uuid::new_v4()));
                    if std::fs::create_dir(&app_dir).is_ok() {
                        let app_exe = app_dir.join("consumer-app.exe");
                        if std::fs::write(&app_exe, b"mz").is_ok() {
                            let res =
                                validate_pairable_autonomous_exe_path(app_exe.to_str().unwrap());
                            let _ = std::fs::remove_file(&app_exe);
                            let _ = std::fs::remove_dir(&app_dir);
                            assert!(
                                res.is_ok(),
                                "expected %LOCALAPPDATA%\\Programs\\<AppDir>\\app.exe to succeed, got: {res:?}"
                            );
                        } else {
                            let _ = std::fs::remove_dir(&app_dir);
                        }
                    }
                }
            }
        }
    }
}
