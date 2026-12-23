//! Strictly RAM-only ephemeral secret store (`kp-eph://<uuid>`).
//!
//! Security invariants:
//! - Secrets live exclusively in RAM inside `Zeroizing<Vec<u8>>` (`ZeroizeOnDrop`), with
//!   `[REDACTED]` `Debug` formatting, zero disk/temp-file/SQLite/`.kdbx` writes.
//! - 120-second monotonic `Instant` TTL, hard capacity cap of 256 live entries.
//! - Bound to `(caller_key, allowed_origins, optional consumer_id)`.
//! - Atomic multi-item `take_batch`: validates every item (existence, expiry, uniqueness,
//!   caller binding, consumer binding, and every requested origin) under one mutex BEFORE
//!   removing any item, ensuring single-use burn with zero partial-burn bugs.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::str::FromStr;
use std::time::{Duration, Instant};

use keeper_core::protocol::{ErrorCode, ProtocolError};
use keeper_core::uri::{validate_prompt_origin, EphemeralSecretUri, SecretField};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Default TTL for ephemeral RAM-only secrets (2 minutes).
pub const EPHEMERAL_SECRET_TTL_SECS: u64 = 120;

/// Maximum number of live ephemeral secrets held in memory simultaneously.
pub const MAX_LIVE_EPHEMERAL_SECRETS: usize = 256;

/// Kind of one-time ephemeral secret requested by an agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EphemeralKind {
    Otp,
    Password,
    Token,
}

impl EphemeralKind {
    /// Canonical lowercase wire tag.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Otp => "otp",
            Self::Password => "password",
            Self::Token => "token",
        }
    }

    /// Default Fish-compatible [`SecretField`] mapped when minting a `kpref_` token.
    pub const fn default_secret_field(self) -> SecretField {
        match self {
            Self::Otp => SecretField::Totp,
            Self::Password | Self::Token => SecretField::Password,
        }
    }
}

impl fmt::Display for EphemeralKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EphemeralKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "otp" => Ok(Self::Otp),
            "password" => Ok(Self::Password),
            "token" => Ok(Self::Token),
            other => Err(format!(
                "invalid ephemeral secret kind '{other}' (expected otp, password, or token)"
            )),
        }
    }
}

/// Errors produced by [`EphemeralSecretStore`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EphemeralError {
    #[error("ephemeral secret must not be empty")]
    EmptySecret,
    #[error("ephemeral secret requires at least one allowed origin")]
    NoAllowedOrigins,
    #[error("invalid origin '{0}': {1}")]
    InvalidOrigin(String, String),
    #[error("maximum live ephemeral secret capacity ({MAX_LIVE_EPHEMERAL_SECRETS}) reached")]
    CapacityExceeded,
    #[error("duplicate ephemeral secret URI 'kp-eph://{0}' in single request")]
    DuplicateUriInBatch(Uuid),
    #[error("ephemeral secret 'kp-eph://{0}' not found or already consumed")]
    NotFound(Uuid),
    #[error("ephemeral secret 'kp-eph://{0}' has expired")]
    Expired(Uuid),
    #[error("ephemeral secret 'kp-eph://{0}' belongs to a different caller")]
    CallerMismatch(Uuid),
    #[error("ephemeral secret 'kp-eph://{0}' is bound to a different consumer_id")]
    ConsumerMismatch(Uuid),
    #[error("origin '{origin}' is not permitted for ephemeral secret 'kp-eph://{id}'")]
    OriginNotAllowed { id: Uuid, origin: String },
}

impl EphemeralError {
    /// Converts this store error into a sanitized wire [`ProtocolError`].
    pub fn into_protocol_error(self) -> ProtocolError {
        let code = match &self {
            Self::Expired(_) => ErrorCode::Expired,
            Self::NotFound(_) => ErrorCode::Unavailable,
            Self::CallerMismatch(_) | Self::ConsumerMismatch(_) | Self::OriginNotAllowed { .. } => {
                ErrorCode::Declined
            }
            Self::CapacityExceeded => ErrorCode::Busy,
            Self::EmptySecret
            | Self::NoAllowedOrigins
            | Self::InvalidOrigin(_, _)
            | Self::DuplicateUriInBatch(_) => ErrorCode::InvalidRequest,
        };
        ProtocolError::new(code, Some(&self.to_string()))
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct EphemeralEntry {
    secret: Zeroizing<Vec<u8>>,
    #[zeroize(skip)]
    kind: EphemeralKind,
    #[zeroize(skip)]
    allowed_origins: Vec<String>,
    #[zeroize(skip)]
    caller_key: String,
    #[zeroize(skip)]
    consumer_id: Option<String>,
    #[zeroize(skip)]
    created_at: Instant,
    #[zeroize(skip)]
    expires_at: Instant,
}

impl fmt::Debug for EphemeralEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralEntry")
            .field("secret", &"[REDACTED]")
            .field("kind", &self.kind)
            .field("allowed_origins", &self.allowed_origins)
            .field("consumer_id", &self.consumer_id)
            .finish()
    }
}

/// Non-secret metadata returned when an ephemeral secret is inserted into RAM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InsertedEphemeral {
    pub id: Uuid,
    pub ephemeral_ref: String,
    pub kind: EphemeralKind,
    pub allowed_origins: Vec<String>,
    pub expires_at: Instant,
    pub ttl_secs: u64,
}

/// Secret payload returned ONCE upon atomic consumption from [`EphemeralSecretStore`].
pub struct ConsumedEphemeral {
    pub id: Uuid,
    pub secret: Zeroizing<Vec<u8>>,
    pub kind: EphemeralKind,
    pub allowed_origins: Vec<String>,
    pub expires_at: Instant,
}

impl fmt::Debug for ConsumedEphemeral {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsumedEphemeral")
            .field("id", &self.id)
            .field("secret", &"[REDACTED]")
            .field("kind", &self.kind)
            .field("allowed_origins", &self.allowed_origins)
            .finish()
    }
}

/// Strictly RAM-only store for single-use, TTL-enforced, origin- and caller-bound ephemeral secrets.
pub struct EphemeralSecretStore {
    entries: Mutex<HashMap<Uuid, EphemeralEntry>>,
    ttl: Duration,
}

impl Default for EphemeralSecretStore {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for EphemeralSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let live = self.entries.lock().len();
        f.debug_struct("EphemeralSecretStore")
            .field("live_entries", &live)
            .field("ttl_secs", &self.ttl.as_secs())
            .finish()
    }
}

impl EphemeralSecretStore {
    /// Creates an empty [`EphemeralSecretStore`] with the default 120-second TTL.
    pub fn new() -> Self {
        Self::with_ttl(Duration::from_secs(EPHEMERAL_SECRET_TTL_SECS))
    }

    /// Creates an empty [`EphemeralSecretStore`] with an explicit monotonic TTL (useful for tests).
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            ttl,
        }
    }

    /// Inserts a secret into RAM bound to `(caller_key, allowed_origins, consumer_id)`.
    pub fn insert(
        &self,
        caller_key: &str,
        kind: EphemeralKind,
        secret: Zeroizing<Vec<u8>>,
        allowed_origins: &[String],
        consumer_id: Option<String>,
    ) -> Result<InsertedEphemeral, EphemeralError> {
        if secret.is_empty() {
            return Err(EphemeralError::EmptySecret);
        }
        if allowed_origins.is_empty() {
            return Err(EphemeralError::NoAllowedOrigins);
        }
        let mut canonical_origins = Vec::with_capacity(allowed_origins.len());
        for raw in allowed_origins {
            let norm = validate_prompt_origin(raw)
                .map_err(|e| EphemeralError::InvalidOrigin(raw.clone(), e.to_string()))?;
            if !canonical_origins.contains(&norm) {
                canonical_origins.push(norm);
            }
        }
        let clean_consumer = consumer_id
            .map(|c| c.trim().to_owned())
            .filter(|c| !c.is_empty());

        let now = Instant::now();
        let expires_at = now + self.ttl;

        let mut guard = self.entries.lock();
        guard.retain(|_, entry| entry.expires_at > now);
        if guard.len() >= MAX_LIVE_EPHEMERAL_SECRETS {
            return Err(EphemeralError::CapacityExceeded);
        }

        let id = Uuid::new_v4();
        let ephemeral_ref = EphemeralSecretUri::new(id).to_uri_string();
        guard.insert(
            id,
            EphemeralEntry {
                secret,
                kind,
                allowed_origins: canonical_origins.clone(),
                caller_key: caller_key.to_owned(),
                consumer_id: clean_consumer,
                created_at: now,
                expires_at,
            },
        );

        Ok(InsertedEphemeral {
            id,
            ephemeral_ref,
            kind,
            allowed_origins: canonical_origins,
            expires_at,
            ttl_secs: self.ttl.as_secs(),
        })
    }

    /// Atomically validates and consumes a batch of `(ephemeral_id, target_origins)` items
    /// under a single mutex acquisition.
    ///
    /// If ANY item fails validation (duplicate ID, missing, expired, caller mismatch,
    /// consumer_id mismatch, or any target origin outside `allowed_origins`), ZERO items
    /// are consumed.
    pub fn take_batch(
        &self,
        caller_key: &str,
        items: &[(Uuid, &[String])],
        consumer_id: Option<&str>,
    ) -> Result<Vec<ConsumedEphemeral>, EphemeralError> {
        let mut seen = HashSet::with_capacity(items.len());
        let mut normalized_items: Vec<(Uuid, Vec<String>)> = Vec::with_capacity(items.len());
        for (id, raw_origins) in items {
            if !seen.insert(*id) {
                return Err(EphemeralError::DuplicateUriInBatch(*id));
            }
            if raw_origins.is_empty() {
                return Err(EphemeralError::NoAllowedOrigins);
            }
            let mut origins = Vec::with_capacity(raw_origins.len());
            for raw in *raw_origins {
                let norm = validate_prompt_origin(raw)
                    .map_err(|e| EphemeralError::InvalidOrigin(raw.clone(), e.to_string()))?;
                if !origins.contains(&norm) {
                    origins.push(norm);
                }
            }
            normalized_items.push((*id, origins));
        }

        let clean_consumer = consumer_id.map(str::trim).filter(|c| !c.is_empty());
        let now = Instant::now();
        let mut guard = self.entries.lock();

        // Phase 1: validate EVERY item before mutating any non-expired entry.
        // Detect expired requested entries first so callers receive `Expired` instead of `NotFound`.
        let mut first_error: Option<EphemeralError> = None;
        for (id, origins) in &normalized_items {
            let Some(entry) = guard.get(id) else {
                first_error = Some(EphemeralError::NotFound(*id));
                break;
            };
            if entry.expires_at <= now {
                first_error = Some(EphemeralError::Expired(*id));
                break;
            }
            if entry.caller_key != caller_key {
                first_error = Some(EphemeralError::CallerMismatch(*id));
                break;
            }
            if let Some(ref bound_cid) = entry.consumer_id {
                if clean_consumer != Some(bound_cid.as_str()) {
                    first_error = Some(EphemeralError::ConsumerMismatch(*id));
                    break;
                }
            }
            for norm in origins {
                if !entry.allowed_origins.iter().any(|allowed| allowed == norm) {
                    first_error = Some(EphemeralError::OriginNotAllowed {
                        id: *id,
                        origin: norm.clone(),
                    });
                    break;
                }
            }
            if first_error.is_some() {
                break;
            }
        }

        // Always purge expired entries while holding the lock.
        guard.retain(|_, entry| entry.expires_at > now);

        if let Some(err) = first_error {
            return Err(err);
        }

        // Phase 2: all checks passed -> atomically remove and transfer ownership of every entry.
        let mut out = Vec::with_capacity(normalized_items.len());
        for (id, _) in normalized_items {
            let mut entry = guard.remove(&id).ok_or(EphemeralError::NotFound(id))?;
            // Move secret bytes cleanly out before EphemeralEntry drops & zeroizes its placeholder.
            let secret = std::mem::replace(&mut entry.secret, Zeroizing::new(Vec::new()));
            let allowed_origins = std::mem::take(&mut entry.allowed_origins);
            out.push(ConsumedEphemeral {
                id,
                secret,
                kind: entry.kind,
                allowed_origins,
                expires_at: entry.expires_at,
            });
        }
        Ok(out)
    }

    /// Convenience single-item consumer delegating directly to [`Self::take_batch`].
    pub fn take_for_origin(
        &self,
        caller_key: &str,
        id: Uuid,
        target_origin: &str,
        consumer_id: Option<&str>,
    ) -> Result<ConsumedEphemeral, EphemeralError> {
        let origins = [target_origin.to_owned()];
        let mut batch = self.take_batch(caller_key, &[(id, &origins)], consumer_id)?;
        batch.pop().ok_or(EphemeralError::NotFound(id))
    }

    /// Purges and zeroizes all expired entries, returning the number removed.
    pub fn purge_expired(&self) -> usize {
        let now = Instant::now();
        let mut guard = self.entries.lock();
        let before = guard.len();
        guard.retain(|_, entry| entry.expires_at > now);
        before - guard.len()
    }

    /// Immediately purges and zeroizes ALL live ephemeral secrets (pause, lock, shutdown).
    pub fn purge_all(&self) -> usize {
        let mut guard = self.entries.lock();
        let count = guard.len();
        guard.clear();
        count
    }

    /// Returns the number of currently live, unexpired ephemeral secrets.
    pub fn live_count(&self) -> usize {
        let now = Instant::now();
        let mut guard = self.entries.lock();
        guard.retain(|_, entry| entry.expires_at > now);
        guard.len()
    }

    /// Test helper forcing an entry's deadline into the past so expiry paths can be verified
    /// deterministically without sleeping 120 seconds.
    #[doc(hidden)]
    pub fn force_expire_for_test(&self, id: Uuid) -> bool {
        let mut guard = self.entries.lock();
        if let Some(entry) = guard.get_mut(&id) {
            entry.expires_at = Instant::now() - Duration::from_secs(1);
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_store_atomic_batch_caller_origin_consumer_and_redacted_debug() {
        let store = EphemeralSecretStore::new();
        let ins1 = store
            .insert(
                "uid:1000",
                EphemeralKind::Otp,
                Zeroizing::new(b"654321".to_vec()),
                &["https://dash.example.com".to_owned()],
                Some("fish".to_owned()),
            )
            .unwrap();
        let ins2 = store
            .insert(
                "uid:1000",
                EphemeralKind::Token,
                Zeroizing::new(b"tok_ephemeral_xyz".to_vec()),
                &["https://api.example.com:8443".to_owned()],
                None,
            )
            .unwrap();

        // Debug output MUST NEVER contain raw secrets.
        let dbg_store = format!("{store:?}");
        assert!(!dbg_store.contains("654321"));
        assert!(!dbg_store.contains("tok_ephemeral_xyz"));

        // Duplicate UUID in batch -> rejected without burning.
        let o1 = vec!["https://dash.example.com:443/".to_owned()];
        assert!(matches!(
            store.take_batch("uid:1000", &[(ins1.id, &o1), (ins1.id, &o1)], Some("fish")),
            Err(EphemeralError::DuplicateUriInBatch(_))
        ));
        assert_eq!(store.live_count(), 2);

        // Wrong caller -> rejected without burning.
        assert!(matches!(
            store.take_for_origin(
                "uid:2000",
                ins1.id,
                "https://dash.example.com",
                Some("fish")
            ),
            Err(EphemeralError::CallerMismatch(_))
        ));

        // Wrong consumer_id -> rejected without burning.
        assert!(matches!(
            store.take_for_origin("uid:1000", ins1.id, "https://dash.example.com", None),
            Err(EphemeralError::ConsumerMismatch(_))
        ));
        assert!(matches!(
            store.take_for_origin(
                "uid:1000",
                ins1.id,
                "https://dash.example.com",
                Some("other")
            ),
            Err(EphemeralError::ConsumerMismatch(_))
        ));

        // Atomic batch failure on second item MUST NOT burn first item!
        let bad_origin = vec!["https://evil.example.com".to_owned()];
        assert!(matches!(
            store.take_batch(
                "uid:1000",
                &[(ins1.id, &o1), (ins2.id, &bad_origin)],
                Some("fish")
            ),
            Err(EphemeralError::OriginNotAllowed { .. })
        ));
        assert_eq!(store.live_count(), 2);

        // Valid atomic batch burns both and returns secrets with redacted Debug.
        let o2 = vec!["https://api.example.com:8443/".to_owned()];
        let consumed = store
            .take_batch("uid:1000", &[(ins1.id, &o1), (ins2.id, &o2)], Some("fish"))
            .unwrap();
        assert_eq!(consumed.len(), 2);
        assert_eq!(consumed[0].secret.as_slice(), b"654321");
        assert_eq!(consumed[1].secret.as_slice(), b"tok_ephemeral_xyz");
        assert!(!format!("{:?}", consumed[0]).contains("654321"));
        assert_eq!(store.live_count(), 0);

        // Second attempt fails with NotFound.
        assert!(matches!(
            store.take_for_origin(
                "uid:1000",
                ins1.id,
                "https://dash.example.com",
                Some("fish")
            ),
            Err(EphemeralError::NotFound(_))
        ));
    }

    #[test]
    fn ephemeral_store_expiry_and_purge_all() {
        let store = EphemeralSecretStore::new();
        let ins = store
            .insert(
                "uid:1000",
                EphemeralKind::Password,
                Zeroizing::new(b"temp-pass".to_vec()),
                &["https://app.example.com".to_owned()],
                None,
            )
            .unwrap();
        assert!(store.force_expire_for_test(ins.id));
        assert!(matches!(
            store.take_for_origin("uid:1000", ins.id, "https://app.example.com", None),
            Err(EphemeralError::Expired(_))
        ));
        assert_eq!(store.live_count(), 0);

        store
            .insert(
                "uid:1000",
                EphemeralKind::Otp,
                Zeroizing::new(b"111222".to_vec()),
                &["https://app.example.com".to_owned()],
                None,
            )
            .unwrap();
        assert_eq!(store.purge_all(), 1);
        assert_eq!(store.live_count(), 0);
    }
}
