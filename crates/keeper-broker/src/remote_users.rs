//! Persistent paired Remote User store (`remote-users.json`) with OS keyring token storage,
//! keyring-anchored SHA-256 metadata integrity verification, and live-reload on disk mutations.
//!
//! Security invariants:
//! - `<data_dir>/remote-users.json` stores ONLY non-secret metadata + metadata integrity hashes
//!   and is written atomically via `write_private_json` (`0600` on Unix / owner DACL on Windows).
//! - Pairing Bearer tokens (`kp_rt_...`) NEVER appear in `remote-users.json` or any `Debug` output.
//! - Each alias's keyring entry (`keeper-remote-user:<alias>`) stores BOTH the pairing token AND
//!   the canonical SHA-256 integrity hash over `{alias, endpoint_url, cert_sha256, allow_loopback}`.
//! - On ANY integrity mismatch when resolving an alias, `resolve_client_config` fails closed with
//!   [`RemoteUserError::IntegrityMismatch`] (zero fallback!).
//! - Reads and mutations check on-disk file mtime/len/content so CLI updates from another process
//!   take effect immediately without restarting the daemon.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use chrono::Utc;
use keeper_core::json_guard::{parse_strict_json_bytes, REQUEST_MAX_DEPTH};
use keeper_core::remote::{
    is_private_lan_or_tailscale_ip, sanitize_remote_label, validate_cert_pin_sha256,
    validate_remote_alias, validate_remote_endpoint_url, validate_remote_token, PairingUri,
    RemoteConfigError,
};
use keeper_platform::keyring::KeyringBackend;
use keeper_policy::write_private_json;
use keeper_transports::remote_client::RemoteClientConfig;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

/// Filename for persisted non-secret remote user metadata inside `<data_dir>`.
pub const REMOTE_USERS_FILE_NAME: &str = "remote-users.json";

/// Keyring item-id prefix for per-alias remote user credentials (`keeper-remote-user:<alias>`).
pub const REMOTE_USER_KEYRING_PREFIX: &str = "keeper-remote-user:";

const REMOTE_USERS_SCHEMA_VERSION: u32 = 1;
const KEYRING_ENTRY_VERSION: u32 = 1;

/// Non-secret summary of a paired Remote User Prompt Receiver (safe for UI/CLI/status DTOs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedRemoteUserSummary {
    pub alias: String,
    pub display_name: String,
    pub endpoint_url: String,
    pub cert_sha256: String,
    pub is_default: bool,
    pub allow_loopback: bool,
    pub created_at: String,
}

/// Non-secret status summary of the local Remote Prompt Receiver exposed via `next_doctor_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteReceiverSummary {
    pub enabled: bool,
    pub running: bool,
    pub paused: bool,
    pub owner_label: String,
    pub bind_addr: String,
    pub advertise_host: String,
    pub port: u16,
    pub allow_loopback: bool,
    pub pairing_count: usize,
}

/// Errors produced by [`RemoteUserStore`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RemoteUserError {
    #[error(transparent)]
    Config(#[from] RemoteConfigError),
    #[error("remote user '{0}' is not paired")]
    NotFound(String),
    #[error("remote user '{0}' failed metadata integrity verification")]
    IntegrityMismatch(String),
    #[error("remote user keyring error: {0}")]
    Keyring(String),
    #[error("remote user store persistence error: {0}")]
    Storage(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedRemoteUserRecord {
    alias: String,
    display_name: String,
    endpoint_url: String,
    cert_sha256: String,
    #[serde(default)]
    allow_loopback: bool,
    created_at: String,
    integrity_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedRemoteUsersFile {
    version: u32,
    #[serde(default)]
    default_target_user: Option<String>,
    #[serde(default)]
    users: BTreeMap<String, PersistedRemoteUserRecord>,
}

impl Default for PersistedRemoteUsersFile {
    fn default() -> Self {
        Self {
            version: REMOTE_USERS_SCHEMA_VERSION,
            default_target_user: None,
            users: BTreeMap::new(),
        }
    }
}

/// Secret payload stored inside the OS keyring under `keeper-remote-user:<alias>`.
///
/// Intentionally has no `Clone` and no `Debug` to prevent accidental secret leaks.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyringRemoteUserSecret {
    v: u32,
    #[serde(with = "keeper_core::remote::serde_zeroizing_string")]
    token: Zeroizing<String>,
    meta_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    modified: Option<SystemTime>,
    len: u64,
    content_sha256: [u8; 32],
}

#[derive(Debug, Default)]
struct CachedRemoteUsersState {
    stamp: Option<FileStamp>,
    data: PersistedRemoteUsersFile,
}

/// Returns the default platform OS keyring backend for storing remote user pairing tokens.
pub fn default_remote_user_keyring(data_dir: &Path) -> Arc<dyn KeyringBackend> {
    #[cfg(windows)]
    {
        Arc::new(
            keeper_platform::keyring::windows_keyring::WinCredDpapiKeyring::with_fallback_dir(
                data_dir.to_path_buf(),
            ),
        )
    }
    #[cfg(target_os = "linux")]
    {
        Arc::new(keeper_platform::linux::keyring::LinuxKeyring::with_fallback_dir(data_dir))
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        let _ = data_dir;
        Arc::new(keeper_platform::keyring::InMemoryKeyring::new())
    }
}

/// Computes the canonical lowercase hex SHA-256 metadata integrity hash anchored in the OS keyring
/// over `{alias, endpoint_url, cert_sha256, allow_loopback}`.
pub fn compute_remote_user_integrity_hash(
    alias: &str,
    endpoint_url: &str,
    cert_sha256: &str,
    allow_loopback: bool,
) -> String {
    let canonical = serde_json::json!({
        "alias": alias,
        "allow_loopback": allow_loopback,
        "cert_sha256": cert_sha256,
        "endpoint_url": endpoint_url,
    });
    let encoded = serde_json::to_vec(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(b"keeper-remote-user-meta-v1\0");
    hasher.update(&encoded);
    hex::encode(hasher.finalize())
}

fn keyring_item_id(alias: &str) -> String {
    format!("{REMOTE_USER_KEYRING_PREFIX}{alias}")
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Thread-safe store of paired remote users backed by `<data_dir>/remote-users.json`
/// (non-secret metadata) and `keeper-platform`'s [`KeyringBackend`] (tokens + integrity hashes).
pub struct RemoteUserStore {
    path: PathBuf,
    keyring: Arc<dyn KeyringBackend>,
    cache: Mutex<CachedRemoteUsersState>,
}

impl fmt::Debug for RemoteUserStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.cache.lock().data.users.len();
        f.debug_struct("RemoteUserStore")
            .field("path", &self.path)
            .field("cached_users", &count)
            .finish()
    }
}

impl RemoteUserStore {
    /// Creates a [`RemoteUserStore`] rooted at `data_dir` using the platform's default OS keyring.
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        let dir = data_dir.into();
        let keyring = default_remote_user_keyring(&dir);
        Self::new_with_keyring(dir, keyring)
    }

    /// Creates a [`RemoteUserStore`] rooted at `data_dir` using an explicit [`KeyringBackend`]
    /// (recommended for deterministic unit/integration tests via `InMemoryKeyring`).
    pub fn new_with_keyring(
        data_dir: impl Into<PathBuf>,
        keyring: Arc<dyn KeyringBackend>,
    ) -> Self {
        let path = data_dir.into().join(REMOTE_USERS_FILE_NAME);
        Self {
            path,
            keyring,
            cache: Mutex::new(CachedRemoteUsersState::default()),
        }
    }

    /// Returns the path to `<data_dir>/remote-users.json`.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn reload_locked(&self, state: &mut CachedRemoteUsersState) -> Result<(), RemoteUserError> {
        let meta = match fs::metadata(&self.path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if state.stamp.is_some() || !state.data.users.is_empty() {
                    state.stamp = None;
                    state.data = PersistedRemoteUsersFile::default();
                }
                return Ok(());
            }
            Err(err) => {
                return Err(RemoteUserError::Storage(format!(
                    "could not stat {}: {err}",
                    self.path.display()
                )));
            }
        };

        let bytes = match fs::read(&self.path) {
            Ok(b) => b,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                state.stamp = None;
                state.data = PersistedRemoteUsersFile::default();
                return Ok(());
            }
            Err(err) => {
                return Err(RemoteUserError::Storage(format!(
                    "could not read {}: {err}",
                    self.path.display()
                )));
            }
        };

        let content_sha256: [u8; 32] = Sha256::digest(&bytes).into();
        let new_stamp = FileStamp {
            modified: meta.modified().ok(),
            len: meta.len(),
            content_sha256,
        };
        if state.stamp.as_ref() == Some(&new_stamp) {
            return Ok(());
        }

        let value = parse_strict_json_bytes(&bytes, REQUEST_MAX_DEPTH).map_err(|err| {
            RemoteUserError::Storage(format!("invalid JSON in {}: {err}", self.path.display()))
        })?;
        let parsed: PersistedRemoteUsersFile = serde_json::from_value(value).map_err(|err| {
            RemoteUserError::Storage(format!(
                "invalid remote-users.json schema in {}: {err}",
                self.path.display()
            ))
        })?;
        if parsed.version != REMOTE_USERS_SCHEMA_VERSION {
            return Err(RemoteUserError::Storage(format!(
                "unsupported remote-users.json version {}",
                parsed.version
            )));
        }

        state.stamp = Some(new_stamp);
        state.data = parsed;
        Ok(())
    }

    fn persist_locked(&self, state: &mut CachedRemoteUsersState) -> Result<(), RemoteUserError> {
        state.data.version = REMOTE_USERS_SCHEMA_VERSION;
        write_private_json(&self.path, &state.data)
            .map_err(|err| RemoteUserError::Storage(err.to_string()))?;
        // Refresh cached stamp from disk immediately after persisting.
        if let (Ok(meta), Ok(bytes)) = (fs::metadata(&self.path), fs::read(&self.path)) {
            state.stamp = Some(FileStamp {
                modified: meta.modified().ok(),
                len: meta.len(),
                content_sha256: Sha256::digest(&bytes).into(),
            });
        } else {
            state.stamp = None;
        }
        Ok(())
    }

    /// Lists all paired remote users (non-secret metadata only), live-reloading from disk if changed.
    pub fn list_users(&self) -> Vec<PairedRemoteUserSummary> {
        let mut guard = self.cache.lock();
        if let Err(err) = self.reload_locked(&mut guard) {
            tracing::warn!(error = %err, "Failed reloading remote-users.json during list_users");
        }
        let default_alias = guard.data.default_target_user.as_deref();
        guard
            .data
            .users
            .values()
            .map(|r| PairedRemoteUserSummary {
                alias: r.alias.clone(),
                display_name: r.display_name.clone(),
                endpoint_url: r.endpoint_url.clone(),
                cert_sha256: r.cert_sha256.clone(),
                is_default: default_alias == Some(r.alias.as_str()),
                allow_loopback: r.allow_loopback,
                created_at: r.created_at.clone(),
            })
            .collect()
    }

    /// Returns the sorted list of paired remote user aliases (non-secret; safe for `doctor`).
    pub fn list_non_secret_aliases(&self) -> Vec<String> {
        let mut guard = self.cache.lock();
        if let Err(err) = self.reload_locked(&mut guard) {
            tracing::warn!(
                error = %err,
                "Failed reloading remote-users.json during list_non_secret_aliases"
            );
        }
        guard.data.users.keys().cloned().collect()
    }

    /// Returns the currently configured default remote target user alias, if any.
    pub fn default_target_user(&self) -> Option<String> {
        let mut guard = self.cache.lock();
        if let Err(err) = self.reload_locked(&mut guard) {
            tracing::warn!(
                error = %err,
                "Failed reloading remote-users.json during default_target_user"
            );
        }
        guard
            .data
            .default_target_user
            .as_ref()
            .filter(|alias| guard.data.users.contains_key(*alias))
            .cloned()
    }

    /// Adds or updates a paired remote user, storing the pairing token and keyring-anchored
    /// SHA-256 metadata integrity hash inside the OS keyring (`keeper-remote-user:<alias>`)
    /// and persisting non-secret metadata atomically to `<data_dir>/remote-users.json`.
    #[allow(clippy::too_many_arguments)]
    pub fn add_user(
        &self,
        alias: &str,
        display_name: Option<&str>,
        endpoint_url: &str,
        cert_sha256: &str,
        token: &str,
        set_default: bool,
        allow_loopback: bool,
    ) -> Result<PairedRemoteUserSummary, RemoteUserError> {
        let norm_alias = validate_remote_alias(alias)?;
        let norm_endpoint = validate_remote_endpoint_url(endpoint_url)?;
        if let Ok(parsed_url) = url::Url::parse(&norm_endpoint) {
            let literal_ip = match parsed_url.host() {
                Some(url::Host::Ipv4(v4)) => Some(IpAddr::V4(v4)),
                Some(url::Host::Ipv6(v6)) => Some(IpAddr::V6(v6)),
                _ => None,
            };
            if let Some(ip) = literal_ip {
                if !is_private_lan_or_tailscale_ip(ip, allow_loopback) {
                    return Err(RemoteUserError::Config(
                        RemoteConfigError::InvalidEndpointUrl(format!(
                            "endpoint IP '{ip}' is not an allowed private LAN/Tailscale address{}",
                            if allow_loopback {
                                ""
                            } else {
                                " (pass --allow-loopback for loopback testing)"
                            }
                        )),
                    ));
                }
            }
        }
        let norm_pin = validate_cert_pin_sha256(cert_sha256)?;
        let norm_token = validate_remote_token(token)?;

        let clean_display = display_name
            .map(|d| sanitize_remote_label(d, 64))
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| norm_alias.clone());

        let meta_sha256 = compute_remote_user_integrity_hash(
            &norm_alias,
            &norm_endpoint,
            &norm_pin,
            allow_loopback,
        );

        let secret_payload = KeyringRemoteUserSecret {
            v: KEYRING_ENTRY_VERSION,
            token: norm_token,
            meta_sha256: meta_sha256.clone(),
        };
        let secret_json = Zeroizing::new(serde_json::to_string(&secret_payload).map_err(|_| {
            RemoteUserError::Storage("failed serializing keyring secret payload".to_owned())
        })?);
        drop(secret_payload);

        let kr_id = keyring_item_id(&norm_alias);

        let mut guard = self.cache.lock();
        self.reload_locked(&mut guard)?;
        let existed = guard.data.users.contains_key(&norm_alias);
        let previous_record = guard.data.users.get(&norm_alias).cloned();
        let previous_default = guard.data.default_target_user.clone();

        // Store token + integrity hash in OS keyring first.
        self.keyring
            .remember(&kr_id, secret_json.as_str())
            .map_err(|err| RemoteUserError::Keyring(err.to_string()))?;
        drop(secret_json);

        let created_at = Utc::now().to_rfc3339();
        let record = PersistedRemoteUserRecord {
            alias: norm_alias.clone(),
            display_name: clean_display.clone(),
            endpoint_url: norm_endpoint.clone(),
            cert_sha256: norm_pin.clone(),
            allow_loopback,
            created_at: created_at.clone(),
            integrity_sha256: meta_sha256,
        };
        guard.data.users.insert(norm_alias.clone(), record);
        if set_default {
            guard.data.default_target_user = Some(norm_alias.clone());
        }

        if let Err(err) = self.persist_locked(&mut guard) {
            // Roll back in-memory state and newly created keyring entry on persistence error.
            if let Some(prev) = previous_record {
                guard.data.users.insert(norm_alias.clone(), prev);
            } else {
                guard.data.users.remove(&norm_alias);
            }
            guard.data.default_target_user = previous_default;
            if !existed {
                let _ = self.keyring.remove(&kr_id);
            }
            return Err(err);
        }

        let is_default = guard.data.default_target_user.as_deref() == Some(norm_alias.as_str());
        Ok(PairedRemoteUserSummary {
            alias: norm_alias,
            display_name: clean_display,
            endpoint_url: norm_endpoint,
            cert_sha256: norm_pin,
            is_default,
            allow_loopback,
            created_at,
        })
    }

    /// Convenience helper pairing directly from a validated [`PairingUri`].
    pub fn add_user_from_pairing_uri(
        &self,
        uri: &PairingUri,
        alias_override: Option<&str>,
        display_name: Option<&str>,
        set_default: bool,
        allow_loopback: bool,
    ) -> Result<PairedRemoteUserSummary, RemoteUserError> {
        let alias = alias_override.unwrap_or(&uri.owner_label);
        self.add_user(
            alias,
            display_name,
            &uri.endpoint_url,
            &uri.cert_sha256,
            uri.token.as_str(),
            set_default,
            allow_loopback,
        )
    }

    /// Removes a paired remote user from both `<data_dir>/remote-users.json` and the OS keyring.
    pub fn remove_user(&self, alias: &str) -> Result<bool, RemoteUserError> {
        let norm_alias = validate_remote_alias(alias)?;
        let mut guard = self.cache.lock();
        self.reload_locked(&mut guard)?;

        let removed = guard.data.users.remove(&norm_alias).is_some();
        if !removed {
            return Ok(false);
        }
        if guard.data.default_target_user.as_deref() == Some(norm_alias.as_str()) {
            guard.data.default_target_user = None;
        }
        self.persist_locked(&mut guard)?;

        let kr_id = keyring_item_id(&norm_alias);
        if let Err(err) = self.keyring.remove(&kr_id) {
            tracing::warn!(
                alias = %norm_alias,
                error = %err,
                "Failed removing remote user token from OS keyring after metadata removal"
            );
        }
        Ok(true)
    }

    /// Sets or clears the default remote target user alias.
    pub fn set_default_user(&self, alias: Option<&str>) -> Result<(), RemoteUserError> {
        let norm_alias = match alias {
            Some(raw) => Some(validate_remote_alias(raw)?),
            None => None,
        };
        let mut guard = self.cache.lock();
        self.reload_locked(&mut guard)?;

        if let Some(ref target) = norm_alias {
            if !guard.data.users.contains_key(target) {
                return Err(RemoteUserError::NotFound(target.clone()));
            }
        }
        guard.data.default_target_user = norm_alias;
        self.persist_locked(&mut guard)?;
        Ok(())
    }

    /// Resolves a paired alias into a verified [`RemoteClientConfig`].
    ///
    /// Security invariants:
    /// - Live-reloads `remote-users.json` if modified on disk.
    /// - Re-validates stored `alias`, `endpoint_url`, and `cert_sha256`.
    /// - Retrieves the pairing token + keyring-anchored metadata integrity hash from the OS keyring.
    /// - Verifies BOTH the JSON record's `integrity_sha256` AND the keyring-anchored `meta_sha256`
    ///   in constant time against the freshly computed canonical hash over
    ///   `{alias, endpoint_url, cert_sha256, allow_loopback}`.
    /// - On ANY mismatch or tampered metadata, returns [`RemoteUserError::IntegrityMismatch`]
    ///   (caller MUST fail closed with `ErrorCode::InvalidRequest` and ZERO fallback!).
    pub fn resolve_client_config(
        &self,
        alias: &str,
    ) -> Result<RemoteClientConfig, RemoteUserError> {
        let norm_alias = validate_remote_alias(alias)?;
        let record = {
            let mut guard = self.cache.lock();
            self.reload_locked(&mut guard)?;
            guard
                .data
                .users
                .get(&norm_alias)
                .cloned()
                .ok_or_else(|| RemoteUserError::NotFound(norm_alias.clone()))?
        };

        // Any structural tampering in remote-users.json fails closed as IntegrityMismatch.
        if record.alias != norm_alias {
            return Err(RemoteUserError::IntegrityMismatch(norm_alias));
        }
        let validated_endpoint = validate_remote_endpoint_url(&record.endpoint_url)
            .map_err(|_| RemoteUserError::IntegrityMismatch(norm_alias.clone()))?;
        let validated_pin = validate_cert_pin_sha256(&record.cert_sha256)
            .map_err(|_| RemoteUserError::IntegrityMismatch(norm_alias.clone()))?;
        if validated_endpoint != record.endpoint_url || validated_pin != record.cert_sha256 {
            return Err(RemoteUserError::IntegrityMismatch(norm_alias));
        }

        let computed_hash = compute_remote_user_integrity_hash(
            &record.alias,
            &record.endpoint_url,
            &record.cert_sha256,
            record.allow_loopback,
        );
        if !constant_time_eq_str(&record.integrity_sha256, &computed_hash) {
            return Err(RemoteUserError::IntegrityMismatch(norm_alias));
        }

        let kr_id = keyring_item_id(&norm_alias);
        let raw_secret = self
            .keyring
            .retrieve(&kr_id)
            .map_err(|err| RemoteUserError::Keyring(err.to_string()))?;
        let parsed_secret: KeyringRemoteUserSecret = serde_json::from_str(raw_secret.as_str())
            .map_err(|_| RemoteUserError::IntegrityMismatch(norm_alias.clone()))?;
        drop(raw_secret);

        if parsed_secret.v != KEYRING_ENTRY_VERSION {
            return Err(RemoteUserError::IntegrityMismatch(norm_alias));
        }
        if !constant_time_eq_str(&parsed_secret.meta_sha256, &computed_hash) {
            return Err(RemoteUserError::IntegrityMismatch(norm_alias));
        }
        let validated_token = validate_remote_token(parsed_secret.token.as_str())
            .map_err(|_| RemoteUserError::IntegrityMismatch(norm_alias.clone()))?;

        Ok(RemoteClientConfig::new(
            record.endpoint_url,
            record.cert_sha256,
            validated_token,
            record.allow_loopback,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keeper_platform::keyring::InMemoryKeyring;
    use tempfile::tempdir;

    fn sample_pin() -> String {
        "a".repeat(64)
    }

    fn sample_token() -> &'static str {
        "kp_rt_remote_user_store_test_token_0123456789abcdef"
    }

    #[test]
    fn remote_user_store_crud_default_and_no_plaintext_token_on_disk() {
        let dir = tempdir().unwrap();
        let kr: Arc<dyn KeyringBackend> = Arc::new(InMemoryKeyring::new());
        let store = RemoteUserStore::new_with_keyring(dir.path(), Arc::clone(&kr));

        assert!(store.list_users().is_empty());
        assert_eq!(store.default_target_user(), None);

        let added = store
            .add_user(
                "Alice",
                Some("Alice Desktop"),
                "https://192.168.50.10:9443",
                &sample_pin(),
                sample_token(),
                true,
                false,
            )
            .unwrap();
        assert_eq!(added.alias, "alice");
        assert_eq!(added.display_name, "Alice Desktop");
        assert!(added.is_default);
        assert_eq!(store.default_target_user().as_deref(), Some("alice"));
        assert_eq!(store.list_non_secret_aliases(), vec!["alice".to_owned()]);

        // Zero plaintext tokens on disk or in Debug output!
        let on_disk = fs::read_to_string(store.path()).unwrap();
        assert!(
            !on_disk.contains(sample_token()),
            "token leaked to remote-users.json!"
        );
        let dbg = format!("{store:?}");
        assert!(!dbg.contains(sample_token()));

        let cfg = store.resolve_client_config("alice").unwrap();
        assert_eq!(cfg.endpoint_url, "https://192.168.50.10:9443");
        assert_eq!(cfg.cert_sha256, sample_pin());
        assert_eq!(cfg.token.as_str(), sample_token());
        assert!(!cfg.allow_loopback);

        // Add second user without overriding default.
        let bob = store
            .add_user(
                "bob",
                None,
                "https://192.168.1.25:9443",
                &"b".repeat(64),
                "kp_rt_bob_token_0123456789abcdefghijklmnopqrstuvwxyz",
                false,
                false,
            )
            .unwrap();
        assert_eq!(bob.alias, "bob");
        assert!(!bob.is_default);
        assert_eq!(store.default_target_user().as_deref(), Some("alice"));

        store.set_default_user(Some("bob")).unwrap();
        assert_eq!(store.default_target_user().as_deref(), Some("bob"));
        assert!(store.set_default_user(Some("nonexistent")).is_err());

        // Removing the default user clears default_target_user.
        assert!(store.remove_user("bob").unwrap());
        assert!(!store.remove_user("bob").unwrap());
        assert_eq!(store.default_target_user(), None);
        assert_eq!(store.list_non_secret_aliases(), vec!["alice".to_owned()]);
    }

    #[test]
    fn remote_user_store_live_reloads_external_cli_mutations() {
        let dir = tempdir().unwrap();
        let shared_kr: Arc<dyn KeyringBackend> = Arc::new(InMemoryKeyring::new());
        let daemon_store = RemoteUserStore::new_with_keyring(dir.path(), Arc::clone(&shared_kr));
        let cli_store = RemoteUserStore::new_with_keyring(dir.path(), Arc::clone(&shared_kr));

        assert!(daemon_store.list_users().is_empty());

        // Simulate CLI adding a user from another process without restarting daemon_store.
        cli_store
            .add_user(
                "alice",
                Some("Alice"),
                "https://192.168.50.20:9443",
                &sample_pin(),
                sample_token(),
                true,
                false,
            )
            .unwrap();

        // daemon_store sees it immediately!
        assert_eq!(
            daemon_store.list_non_secret_aliases(),
            vec!["alice".to_owned()]
        );
        assert_eq!(daemon_store.default_target_user().as_deref(), Some("alice"));
        let cfg = daemon_store.resolve_client_config("alice").unwrap();
        assert_eq!(cfg.endpoint_url, "https://192.168.50.20:9443");

        // Simulate CLI updating endpoint & removing user.
        cli_store
            .add_user(
                "alice",
                Some("Alice"),
                "https://192.168.50.21:9443",
                &sample_pin(),
                sample_token(),
                true,
                false,
            )
            .unwrap();
        let cfg2 = daemon_store.resolve_client_config("alice").unwrap();
        assert_eq!(cfg2.endpoint_url, "https://192.168.50.21:9443");

        cli_store.remove_user("alice").unwrap();
        assert!(daemon_store.list_users().is_empty());
        assert!(matches!(
            daemon_store.resolve_client_config("alice"),
            Err(RemoteUserError::NotFound(_))
        ));
    }

    #[test]
    fn remote_user_store_rejects_tampered_metadata_with_integrity_mismatch() {
        let dir = tempdir().unwrap();
        let kr: Arc<dyn KeyringBackend> = Arc::new(InMemoryKeyring::new());
        let store = RemoteUserStore::new_with_keyring(dir.path(), Arc::clone(&kr));

        store
            .add_user(
                "alice",
                Some("Alice"),
                "https://192.168.50.10:9443",
                &sample_pin(),
                sample_token(),
                true,
                false,
            )
            .unwrap();

        // Tamper with endpoint_url AND even recompute the JSON file's integrity_sha256:
        // the keyring-anchored meta_sha256 STILL catches the tampering!
        let mut json_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(store.path()).unwrap()).unwrap();
        let evil_endpoint = "https://192.168.50.99:9443";
        let forged_hash =
            compute_remote_user_integrity_hash("alice", evil_endpoint, &sample_pin(), false);
        json_val["users"]["alice"]["endpoint_url"] = serde_json::json!(evil_endpoint);
        json_val["users"]["alice"]["integrity_sha256"] = serde_json::json!(forged_hash);
        fs::write(store.path(), serde_json::to_vec_pretty(&json_val).unwrap()).unwrap();

        let err = store.resolve_client_config("alice").unwrap_err();
        assert_eq!(err, RemoteUserError::IntegrityMismatch("alice".to_owned()));

        // Tamper with allow_loopback without touching endpoint_url or pin -> also caught!
        let mut json_val2: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(store.path()).unwrap()).unwrap();
        json_val2["users"]["alice"]["endpoint_url"] =
            serde_json::json!("https://192.168.50.10:9443");
        json_val2["users"]["alice"]["allow_loopback"] = serde_json::json!(true);
        let forged_hash2 = compute_remote_user_integrity_hash(
            "alice",
            "https://192.168.50.10:9443",
            &sample_pin(),
            true,
        );
        json_val2["users"]["alice"]["integrity_sha256"] = serde_json::json!(forged_hash2);
        fs::write(store.path(), serde_json::to_vec_pretty(&json_val2).unwrap()).unwrap();

        let err2 = store.resolve_client_config("alice").unwrap_err();
        assert_eq!(err2, RemoteUserError::IntegrityMismatch("alice".to_owned()));
    }

    #[test]
    fn remote_user_store_eagerly_rejects_disallowed_literal_ips_on_add() {
        let dir = tempdir().unwrap();
        let kr: Arc<dyn KeyringBackend> = Arc::new(InMemoryKeyring::new());
        let store = RemoteUserStore::new_with_keyring(dir.path(), Arc::clone(&kr));

        // Public IPv4 rejected regardless of allow_loopback.
        for allow_loopback in [false, true] {
            let err = store
                .add_user(
                    "public",
                    None,
                    "https://8.8.8.8:9443",
                    &sample_pin(),
                    sample_token(),
                    false,
                    allow_loopback,
                )
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    RemoteUserError::Config(RemoteConfigError::InvalidEndpointUrl(_))
                ),
                "expected InvalidEndpointUrl for 8.8.8.8 (allow_loopback={allow_loopback}), got: {err:?}"
            );
        }

        // Loopback IPv4 & IPv6 rejected when allow_loopback == false, accepted when true.
        for loopback_url in ["https://127.0.0.1:9443", "https://[::1]:9443"] {
            let err = store
                .add_user(
                    "loopback",
                    None,
                    loopback_url,
                    &sample_pin(),
                    sample_token(),
                    false,
                    false,
                )
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    RemoteUserError::Config(RemoteConfigError::InvalidEndpointUrl(_))
                ),
                "expected InvalidEndpointUrl for {loopback_url} without allow_loopback, got: {err:?}"
            );
            assert!(
                store
                    .add_user(
                        "loopback",
                        None,
                        loopback_url,
                        &sample_pin(),
                        sample_token(),
                        false,
                        true,
                    )
                    .is_ok(),
                "expected {loopback_url} accepted when allow_loopback=true"
            );
        }

        // Non-literal hostnames remain accepted at add time (resolved and checked on connect).
        assert!(store
            .add_user(
                "named",
                None,
                "https://desktop.tailnet.ts.net:9443",
                &sample_pin(),
                sample_token(),
                false,
                false,
            )
            .is_ok());
    }
}
