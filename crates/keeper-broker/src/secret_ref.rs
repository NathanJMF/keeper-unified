//! Tier 3 — Consumer-isolated opaque `secretRef` store and out-of-band consumer registry.
//!
//! Critical security invariant:
//! - Agents may call `mint_secret_ref` to obtain an opaque high-entropy `kpref_<64-hex>` token
//!   bound to `(consumer_id, origin, vault_id, entry_id, field, single_use, ttl <= 600s)`.
//! - **`redeem_secret_ref` is strictly NEVER exposed on the agent MCP or CLI wire protocol!**
//!   Only broker-internal / out-of-band consumer-authenticated callers presenting a valid paired
//!   `(consumer_id, consumer_secret, origin, secret_ref)` can redeem once (second attempt fails).

use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use keeper_core::uri::{validate_policy_origin, validate_prompt_origin, SecretField};
use parking_lot::Mutex;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::ephemeral::EphemeralKind;

/// Prefix for every opaque Tier 3 secretRef token (`kpref_<64-hex>`).
pub const SECRET_REF_PREFIX: &str = "kpref_";
/// Default TTL for minted secretRefs (5 minutes).
pub const DEFAULT_SECRET_REF_TTL_SECS: u64 = 300;
/// Maximum allowed TTL for minted secretRefs (10 minutes).
pub const MAX_SECRET_REF_TTL_SECS: u64 = 600;
/// Maximum live unredeemed secretRefs held in memory simultaneously.
pub const MAX_LIVE_SECRET_REFS: usize = 512;

/// Errors produced by [`ConsumerRegistry`] and [`SecretRefStore`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SecretRefError {
    #[error("invalid consumer_id: {0}")]
    InvalidConsumer(String),
    #[error("invalid consumer secret: {0}")]
    InvalidConsumerSecret(String),
    #[error("invalid origin '{0}': {1}")]
    InvalidOrigin(String, String),
    #[error("invalid secretRef TTL {0}s (must be 1..={MAX_SECRET_REF_TTL_SECS}s)")]
    InvalidTtl(u64),
    #[error("maximum live secretRef capacity reached")]
    CapacityExceeded,
    #[error("consumer authentication failed")]
    Unauthorized,
    #[error("secretRef not found or already redeemed")]
    NotFound,
    #[error("secretRef has expired")]
    Expired,
    #[error("secretRef consumer_id or origin mismatch")]
    ScopeMismatch,
    #[error("vault is locked")]
    VaultLocked,
}

/// Out-of-band local consumer credential registry storing ONLY SHA-256 digests of consumer secrets.
#[derive(Debug, Default)]
pub struct ConsumerRegistry {
    // consumer_id -> SHA-256(consumer_secret)
    consumers: Mutex<HashMap<String, [u8; 32]>>,
}

impl ConsumerRegistry {
    /// Creates an empty [`ConsumerRegistry`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or rotates an out-of-band local consumer credential.
    pub fn register_consumer(
        &self,
        consumer_id: impl Into<String>,
        consumer_secret: &str,
    ) -> Result<(), SecretRefError> {
        let id = consumer_id.into();
        let trimmed = id.trim();
        if trimmed.is_empty() || trimmed.len() > 128 || trimmed.contains('\0') {
            return Err(SecretRefError::InvalidConsumer(
                "consumer_id must be 1..=128 non-empty characters".to_owned(),
            ));
        }
        if consumer_secret.len() < 8 {
            return Err(SecretRefError::InvalidConsumerSecret(
                "consumer_secret must be at least 8 bytes".to_owned(),
            ));
        }
        let digest: [u8; 32] = Sha256::digest(consumer_secret.as_bytes()).into();
        self.consumers.lock().insert(trimmed.to_owned(), digest);
        Ok(())
    }

    /// Verifies `(consumer_id, consumer_secret)` using constant-time SHA-256 comparison.
    pub fn verify_consumer(&self, consumer_id: &str, consumer_secret: &str) -> bool {
        let presented: [u8; 32] = Sha256::digest(consumer_secret.as_bytes()).into();
        let guard = self.consumers.lock();
        let Some(expected) = guard.get(consumer_id.trim()) else {
            return false;
        };
        bool::from(expected.ct_eq(&presented))
    }

    /// Removes a registered consumer by `consumer_id`.
    pub fn remove_consumer(&self, consumer_id: &str) -> bool {
        self.consumers.lock().remove(consumer_id.trim()).is_some()
    }

    /// Returns `true` when `consumer_id` is registered.
    pub fn has_consumer(&self, consumer_id: &str) -> bool {
        self.consumers.lock().contains_key(consumer_id.trim())
    }
}

/// Source of a minted opaque `secretRef` (either a `.kdbx` vault entry or a RAM-only ephemeral secret).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "source_type", rename_all = "snake_case")]
pub enum SecretRefSource {
    Vault {
        vault_id: Uuid,
        entry_id: Uuid,
    },
    Ephemeral {
        ephemeral_id: Uuid,
        kind: EphemeralKind,
    },
}

/// Non-secret metadata passed to [`SecretRefStore::redeem_checked`]'s policy check closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRefMeta {
    pub source: SecretRefSource,
    pub vault_id: Uuid,
    pub entry_id: Uuid,
    pub field: SecretField,
}

/// Non-secret receipt returned to the agent upon minting an opaque `secretRef`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintedSecretRef {
    pub secret_ref: String,
    pub consumer_id: String,
    pub origin: String,
    pub vault_id: Uuid,
    pub entry_id: Uuid,
    pub field: SecretField,
    pub ttl_secs: u64,
    pub expires_at_unix: i64,
}

/// Secret payload returned ONCE to an authenticated out-of-band consumer upon redemption.
pub struct RedeemedSecretRef {
    pub source: SecretRefSource,
    pub consumer_id: String,
    pub origin: String,
    pub vault_id: Uuid,
    pub entry_id: Uuid,
    pub field: SecretField,
    pub value: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for RedeemedSecretRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedeemedSecretRef")
            .field("source", &self.source)
            .field("consumer_id", &self.consumer_id)
            .field("origin", &self.origin)
            .field("vault_id", &self.vault_id)
            .field("entry_id", &self.entry_id)
            .field("field", &self.field)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

struct StoredSecretRef {
    source: SecretRefSource,
    consumer_id: String,
    origin: String,
    vault_id: Uuid,
    entry_id: Uuid,
    field: SecretField,
    value: Zeroizing<Vec<u8>>,
    expires_at: Instant,
}

impl std::fmt::Debug for StoredSecretRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredSecretRef")
            .field("source", &self.source)
            .field("consumer_id", &self.consumer_id)
            .field("origin", &self.origin)
            .field("vault_id", &self.vault_id)
            .field("entry_id", &self.entry_id)
            .field("field", &self.field)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// In-memory single-use, TTL-enforced store for opaque Tier 3 `secretRef` tokens.
#[derive(Default)]
pub struct SecretRefStore {
    entries: Mutex<HashMap<String, StoredSecretRef>>,
}

impl SecretRefStore {
    /// Creates an empty [`SecretRefStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Mints an opaque, high-entropy, single-use `kpref_<64-hex>` token bound to
    /// `(consumer_id, origin, vault_id, entry_id, field)` with TTL `1..=600s`.
    #[allow(clippy::too_many_arguments)]
    pub fn mint(
        &self,
        consumer_id: &str,
        origin: &str,
        vault_id: Uuid,
        entry_id: Uuid,
        field: SecretField,
        value: Zeroizing<Vec<u8>>,
        ttl_secs: u64,
    ) -> Result<MintedSecretRef, SecretRefError> {
        let cid = consumer_id.trim();
        if cid.is_empty() || cid.len() > 128 || cid.contains('\0') {
            return Err(SecretRefError::InvalidConsumer(
                "consumer_id must be 1..=128 non-empty characters".to_owned(),
            ));
        }
        let normalized_origin = validate_policy_origin(origin)
            .map_err(|e| SecretRefError::InvalidOrigin(origin.to_owned(), e.to_string()))?;
        if ttl_secs == 0 || ttl_secs > MAX_SECRET_REF_TTL_SECS {
            return Err(SecretRefError::InvalidTtl(ttl_secs));
        }

        let now_instant = Instant::now();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        let mut guard = self.entries.lock();
        guard.retain(|_, v| v.expires_at > now_instant);
        if guard.len() >= MAX_LIVE_SECRET_REFS {
            return Err(SecretRefError::CapacityExceeded);
        }

        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let token = format!("{SECRET_REF_PREFIX}{}", hex::encode(raw));
        raw.fill(0);

        let expires_at = now_instant + Duration::from_secs(ttl_secs);
        let expires_at_unix = now_unix.saturating_add(ttl_secs as i64);

        guard.insert(
            token.clone(),
            StoredSecretRef {
                source: SecretRefSource::Vault { vault_id, entry_id },
                consumer_id: cid.to_owned(),
                origin: normalized_origin.clone(),
                vault_id,
                entry_id,
                field: field.clone(),
                value,
                expires_at,
            },
        );

        Ok(MintedSecretRef {
            secret_ref: token,
            consumer_id: cid.to_owned(),
            origin: normalized_origin,
            vault_id,
            entry_id,
            field,
            ttl_secs,
            expires_at_unix,
        })
    }

    /// Mints an opaque, high-entropy, single-use `kpref_<64-hex>` token backed by a RAM-only
    /// ephemeral secret (`kp-eph://`), strictly clamping `expires_at` and returned `ttl_secs` /
    /// `expires_at_unix` to `min(now + requested_ttl_secs, deadline)` so ephemeral lifetime is
    /// never extended past its 120s monotonic deadline.
    #[allow(clippy::too_many_arguments)]
    pub fn mint_ephemeral(
        &self,
        consumer_id: &str,
        origin: &str,
        ephemeral_id: Uuid,
        kind: EphemeralKind,
        field: SecretField,
        value: Zeroizing<Vec<u8>>,
        requested_ttl_secs: u64,
        deadline: Instant,
    ) -> Result<MintedSecretRef, SecretRefError> {
        let cid = consumer_id.trim();
        if cid.is_empty() || cid.len() > 128 || cid.contains('\0') {
            return Err(SecretRefError::InvalidConsumer(
                "consumer_id must be 1..=128 non-empty characters".to_owned(),
            ));
        }
        let normalized_origin = validate_prompt_origin(origin)
            .map_err(|e| SecretRefError::InvalidOrigin(origin.to_owned(), e.to_string()))?;
        if requested_ttl_secs == 0 || requested_ttl_secs > MAX_SECRET_REF_TTL_SECS {
            return Err(SecretRefError::InvalidTtl(requested_ttl_secs));
        }

        let now_instant = Instant::now();
        if deadline <= now_instant {
            return Err(SecretRefError::Expired);
        }
        let requested_expiry = now_instant + Duration::from_secs(requested_ttl_secs);
        let expires_at = requested_expiry.min(deadline);
        let clamped_remaining = expires_at.saturating_duration_since(now_instant);
        let clamped_ttl_secs = clamped_remaining.as_secs();

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let expires_at_unix = now_unix.saturating_add(clamped_ttl_secs as i64);

        let mut guard = self.entries.lock();
        guard.retain(|_, v| v.expires_at > now_instant);
        if guard.len() >= MAX_LIVE_SECRET_REFS {
            return Err(SecretRefError::CapacityExceeded);
        }

        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let token = format!("{SECRET_REF_PREFIX}{}", hex::encode(raw));
        raw.fill(0);

        let vault_id = Uuid::nil();
        let entry_id = ephemeral_id;
        guard.insert(
            token.clone(),
            StoredSecretRef {
                source: SecretRefSource::Ephemeral { ephemeral_id, kind },
                consumer_id: cid.to_owned(),
                origin: normalized_origin.clone(),
                vault_id,
                entry_id,
                field: field.clone(),
                value,
                expires_at,
            },
        );

        Ok(MintedSecretRef {
            secret_ref: token,
            consumer_id: cid.to_owned(),
            origin: normalized_origin,
            vault_id,
            entry_id,
            field,
            ttl_secs: clamped_ttl_secs,
            expires_at_unix,
        })
    }

    /// Redeems a single-use `secret_ref` exclusively for an authenticated out-of-band consumer.
    ///
    /// Strictly NEVER exposed on the agent MCP or CLI wire protocol!
    pub fn redeem(
        &self,
        registry: &ConsumerRegistry,
        consumer_id: &str,
        consumer_secret: &str,
        origin: &str,
        secret_ref: &str,
    ) -> Result<RedeemedSecretRef, SecretRefError> {
        if !registry.verify_consumer(consumer_id, consumer_secret) {
            return Err(SecretRefError::Unauthorized);
        }
        let normalized_origin = validate_policy_origin(origin)
            .map_err(|e| SecretRefError::InvalidOrigin(origin.to_owned(), e.to_string()))?;

        let now = Instant::now();
        let mut guard = self.entries.lock();
        guard.retain(|_, v| v.expires_at > now);

        let Some(existing) = guard.get(secret_ref) else {
            return Err(SecretRefError::NotFound);
        };
        if existing.expires_at <= now {
            guard.remove(secret_ref);
            return Err(SecretRefError::Expired);
        }
        if existing.consumer_id != consumer_id.trim() || existing.origin != normalized_origin {
            return Err(SecretRefError::ScopeMismatch);
        }

        // Single-use: consume immediately!
        let consumed = guard.remove(secret_ref).ok_or(SecretRefError::NotFound)?;
        Ok(RedeemedSecretRef {
            source: consumed.source,
            consumer_id: consumed.consumer_id,
            origin: consumed.origin,
            vault_id: consumed.vault_id,
            entry_id: consumed.entry_id,
            field: consumed.field,
            value: consumed.value,
        })
    }

    /// Redeems a single-use `secret_ref` after the caller has already verified consumer
    /// credentials and peer identity, evaluating a caller-supplied policy check
    /// `(SecretRefMeta, normalized_origin) -> Result<(), SecretRefError>` BEFORE returning
    /// the secret bytes.
    ///
    /// On policy denial (`ScopeMismatch` / `Unauthorized`), immediately purges and zeroizes the
    /// invalidated `secret_ref` from RAM before returning the error.
    pub fn redeem_checked<F>(
        &self,
        consumer_id: &str,
        origin: &str,
        secret_ref: &str,
        policy_check: F,
    ) -> Result<RedeemedSecretRef, SecretRefError>
    where
        F: FnOnce(SecretRefMeta, &str) -> Result<(), SecretRefError>,
    {
        let normalized_origin = validate_policy_origin(origin)
            .map_err(|e| SecretRefError::InvalidOrigin(origin.to_owned(), e.to_string()))?;

        let now = Instant::now();
        let mut guard = self.entries.lock();
        // Check whether the requested ref exists and expired before pruning so callers receive
        // `Expired` rather than `NotFound` for recently expired tokens.
        if let Some(existing) = guard.get(secret_ref) {
            if existing.expires_at <= now {
                guard.retain(|_, v| v.expires_at > now);
                return Err(SecretRefError::Expired);
            }
        }
        guard.retain(|_, v| v.expires_at > now);

        let Some(existing) = guard.get(secret_ref) else {
            return Err(SecretRefError::NotFound);
        };
        if existing.consumer_id != consumer_id.trim() || existing.origin != normalized_origin {
            return Err(SecretRefError::ScopeMismatch);
        }
        let meta = SecretRefMeta {
            source: existing.source,
            vault_id: existing.vault_id,
            entry_id: existing.entry_id,
            field: existing.field.clone(),
        };
        if let Err(err) = policy_check(meta, &normalized_origin) {
            if matches!(
                err,
                SecretRefError::ScopeMismatch | SecretRefError::Unauthorized
            ) {
                // Immediately purge and zeroize policy-invalidated refs (e.g. agent:deny, origin revoked, entry deleted).
                guard.remove(secret_ref);
            }
            return Err(err);
        }

        // Single-use: consume immediately!
        let consumed = guard.remove(secret_ref).ok_or(SecretRefError::NotFound)?;
        Ok(RedeemedSecretRef {
            source: consumed.source,
            consumer_id: consumed.consumer_id,
            origin: consumed.origin,
            vault_id: consumed.vault_id,
            entry_id: consumed.entry_id,
            field: consumed.field,
            value: consumed.value,
        })
    }

    /// Redeems a single-use `secret_ref` after the caller has already verified consumer
    /// credentials and peer identity (e.g. via [`crate::consumers::ConsumerStore`]).
    ///
    /// Invokes `vault_unlocked(vault_id)` BEFORE consuming the token so a locked vault fails
    /// closed with [`SecretRefError::VaultLocked`].
    pub fn redeem_verified<F>(
        &self,
        consumer_id: &str,
        origin: &str,
        secret_ref: &str,
        vault_unlocked: F,
    ) -> Result<RedeemedSecretRef, SecretRefError>
    where
        F: FnOnce(Uuid) -> bool,
    {
        self.redeem_checked(consumer_id, origin, secret_ref, |meta, _| {
            match meta.source {
                SecretRefSource::Vault { vault_id, .. } => {
                    if vault_unlocked(vault_id) {
                        Ok(())
                    } else {
                        Err(SecretRefError::VaultLocked)
                    }
                }
                SecretRefSource::Ephemeral { .. } => Ok(()),
            }
        })
    }

    /// Purges and zeroizes all live unredeemed secretRefs belonging to `vault_id`.
    ///
    /// Called immediately whenever a vault is locked so no plaintext secret survives in memory.
    pub fn purge_vault(&self, vault_id: Uuid) -> usize {
        let mut guard = self.entries.lock();
        let before = guard.len();
        guard.retain(|_, entry| entry.vault_id != vault_id);
        before - guard.len()
    }

    /// Purges and zeroizes all live unredeemed secretRefs in `vault_id` matching `should_purge(entry_id, origin)`.
    ///
    /// Called immediately on live vault reloads and vault edits so deleted, rotated, `agent:deny`,
    /// or origin-revoked entries never survive un-zeroized in RAM.
    pub fn purge_vault_where<F>(&self, vault_id: Uuid, mut should_purge: F) -> usize
    where
        F: FnMut(Uuid, &str) -> bool,
    {
        let mut guard = self.entries.lock();
        let before = guard.len();
        guard.retain(|_, entry| {
            entry.vault_id != vault_id || !should_purge(entry.entry_id, entry.origin.as_str())
        });
        before - guard.len()
    }

    /// Purges and zeroizes all live unredeemed secretRefs belonging to a specific `(vault_id, entry_id)`.
    ///
    /// Called immediately whenever an entry is deleted, moved out of a vault, or has its
    /// credentials rotated so no cached plaintext secret remains redeemable in RAM.
    pub fn purge_entry(&self, vault_id: Uuid, entry_id: Uuid) -> usize {
        let mut guard = self.entries.lock();
        let before = guard.len();
        guard.retain(|_, entry| !(entry.vault_id == vault_id && entry.entry_id == entry_id));
        before - guard.len()
    }

    /// Purges and zeroizes all live unredeemed secretRefs belonging to `consumer_id`.
    ///
    /// Called immediately whenever a paired consumer is revoked so no plaintext secret survives
    /// in memory or remains redeemable.
    pub fn purge_consumer(&self, consumer_id: &str) -> usize {
        let trimmed = consumer_id.trim();
        let mut guard = self.entries.lock();
        let before = guard.len();
        guard.retain(|_, entry| entry.consumer_id != trimmed);
        before - guard.len()
    }

    /// Purges and zeroizes all live unredeemed ephemeral-sourced secretRefs (`kp-eph://`).
    ///
    /// Called alongside [`crate::ephemeral::EphemeralSecretStore::purge_all`] on pause,
    /// desktop lock, lock-all-vaults, and daemon shutdown.
    pub fn purge_ephemeral(&self) -> usize {
        let mut guard = self.entries.lock();
        let before = guard.len();
        guard.retain(|_, entry| !matches!(entry.source, SecretRefSource::Ephemeral { .. }));
        before - guard.len()
    }

    /// Purges and zeroizes all expired secretRefs, returning the number removed.
    pub fn purge_expired(&self) -> usize {
        let now = Instant::now();
        let mut guard = self.entries.lock();
        let before = guard.len();
        guard.retain(|_, v| v.expires_at > now);
        before - guard.len()
    }

    /// Purges and zeroizes all live unredeemed secretRefs across all vaults.
    pub fn clear(&self) -> usize {
        let mut guard = self.entries.lock();
        let count = guard.len();
        guard.clear();
        count
    }

    /// Returns the count of currently live (unexpired, unredeemed) secretRefs.
    pub fn live_count(&self) -> usize {
        let now = Instant::now();
        let mut guard = self.entries.lock();
        guard.retain(|_, v| v.expires_at > now);
        guard.len()
    }
}
