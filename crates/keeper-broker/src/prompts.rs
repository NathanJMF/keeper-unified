//! Zero-secret-residency Owner Prompt Queue for `request_vault_credential` (Path 1)
//! and `prompt_ephemeral_secret` (Path 2).
//!
//! Security invariants:
//! - `OwnerPromptQueue` NEVER stores raw passwords, tokens, TOTP seeds, or ephemeral secret bytes.
//! - Ticket IDs are ALWAYS broker-minted `Uuid::new_v4()`; unknown client `request_id` values are
//!   never inserted.
//! - Every ticket is bound to `(caller_key, scope_fingerprint)` and enforces single-delivery
//!   (`delivered: bool`) so `ephemeral_ref` is delivered at most once to the originating caller.
//! - Race-free `<5 ms` wakeup via `tokio::sync::Notify` pinned & enabled under the queue mutex
//!   before dropping the lock and invoking `on_enqueued`.
//! - Atomic `Pending -> Submitting -> Approved` transition rejects concurrent double-submits
//!   across Desktop + Owner Plane with `OwnerPromptError::Conflict` (`409`), while rolling back
//!   `Submitting -> Pending` on recoverable commit errors (e.g. `423 VaultLocked`).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use chrono::{DateTime, Utc};
use keeper_core::remote::{
    RemotePromptApprovedPayload, RemotePromptSource, REMOTE_LONG_POLL_MAX_SECS,
};
use keeper_core::uri::{validate_prompt_origin, SecretField, SecretUri, BUILTIN_CREDENTIAL_FIELDS};
use keeper_vault::{SecretText, VaultEditSpec};
use parking_lot::Mutex;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::sync::Notify;
use tokio::time::timeout;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::ephemeral::EphemeralKind;

/// Lifetime of a pending owner prompt ticket (5 minutes).
pub const OWNER_PROMPT_TTL_SECS: u64 = 300;
/// Default wait timeout for `request_vault_credential` and `prompt_ephemeral_secret` (3 minutes).
pub const OWNER_PROMPT_DEFAULT_WAIT_SECS: u64 = 180;
/// Maximum allowed wait timeout for owner prompt RPC calls (5 minutes).
pub const OWNER_PROMPT_MAX_WAIT_SECS: u64 = 300;
/// Maximum simultaneously pending local owner prompts in memory.
pub const MAX_PENDING_OWNER_PROMPTS: usize = 32;
/// Maximum simultaneously pending remote prompts per paired Agent VM (`pairing_id`).
pub const MAX_PENDING_REMOTE_PROMPTS_PER_PAIRING: usize = 4;
/// Maximum simultaneously pending remote prompts globally across all paired Agent VMs.
pub const MAX_PENDING_REMOTE_PROMPTS_GLOBAL: usize = 16;
/// Strict upper bound for post-submit remote payload residency in [`RemoteReturnSlots`] (60s).
pub const REMOTE_RETURN_SLOT_TTL_SECS: u64 = 60;

/// Request specification for Path 1 (`request_vault_credential`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCredentialPromptSpec {
    pub group_path: Vec<String>,
    pub group_path_display: String,
    pub title: String,
    pub reason: String,
    pub url: Option<String>,
    pub allowed_origins: Vec<String>,
    pub fields: Vec<String>,
    pub preferred_vault_id: Option<Uuid>,
}

/// Request specification for Path 2 (`prompt_ephemeral_secret`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralSecretPromptSpec {
    pub title: String,
    pub reason: String,
    pub kind: EphemeralKind,
    pub allowed_origins: Vec<String>,
    pub consumer_id: Option<String>,
    pub ttl_sec: u64,
}

/// Non-secret prompt specification stored in [`OwnerPromptQueue`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OwnerPromptSpec {
    VaultCredential(VaultCredentialPromptSpec),
    EphemeralSecret(EphemeralSecretPromptSpec),
}

impl OwnerPromptSpec {
    pub fn title(&self) -> &str {
        match self {
            Self::VaultCredential(s) => &s.title,
            Self::EphemeralSecret(s) => &s.title,
        }
    }

    pub fn reason(&self) -> &str {
        match self {
            Self::VaultCredential(s) => &s.reason,
            Self::EphemeralSecret(s) => &s.reason,
        }
    }

    pub fn allowed_origins(&self) -> &[String] {
        match self {
            Self::VaultCredential(s) => &s.allowed_origins,
            Self::EphemeralSecret(s) => &s.allowed_origins,
        }
    }
}

/// Non-secret outcome stored after synchronous commit completes.
///
/// SECURITY: Never holds raw secret bytes. Approved remote payloads are stored exclusively in
/// [`RemoteReturnSlots`] while the queue ticket stores only the non-secret [`Self::RemoteDelivered`]
/// marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerPromptOutcome {
    VaultCredential {
        uri: String,
        field_uris: BTreeMap<String, String>,
        group_path: String,
        title: String,
    },
    EphemeralSecret {
        ephemeral_ref: String,
        expires_at: Instant,
        allowed_origins: Vec<String>,
    },
    /// Non-secret marker indicating the approved remote payload was deposited into
    /// [`RemoteReturnSlots`] for single-delivery retrieval by the originating paired VM.
    RemoteDelivered,
}

/// Lifecycle state of an [`OwnerPromptQueue`] ticket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerPromptState {
    Pending,
    Submitting,
    Approved(OwnerPromptOutcome),
    Denied(String),
    Expired,
}

/// Appendix A.1 DTO for `vault_credential` prompt details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerPromptVaultCredentialDto {
    pub group_path: String,
    pub url: Option<String>,
    pub fields: Vec<String>,
    pub preferred_vault_id: Option<Uuid>,
}

/// Appendix A.1 DTO for `ephemeral_secret` prompt details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerPromptEphemeralDto {
    pub secret_kind: EphemeralKind,
    pub ttl_sec: u64,
    pub consumer_id: Option<String>,
}

/// Appendix A.1 DTO for a single pending owner prompt (Tauri + Owner Plane HTTPS).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerPromptDto {
    pub id: Uuid,
    pub kind: String,
    pub title: String,
    pub reason: String,
    pub caller_label: String,
    pub allowed_origins: Vec<String>,
    pub created_at_epoch_ms: i64,
    pub expires_at_epoch_ms: i64,
    pub remaining_sec: u64,
    pub vault_credential: Option<OwnerPromptVaultCredentialDto>,
    pub ephemeral: Option<OwnerPromptEphemeralDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_source: Option<RemotePromptSource>,
    #[serde(default)]
    pub remote_return_mode: bool,
}

/// Appendix A.1 vault status summary returned alongside pending owner prompts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerPromptVaultDto {
    pub id: Uuid,
    pub name: String,
    pub locked: bool,
}

/// Appendix A.1 top-level response for `list_pending_owner_prompts` & `GET /api/v1/owner/prompts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerPromptsListDto {
    pub prompts: Vec<OwnerPromptDto>,
    pub vaults: Vec<OwnerPromptVaultDto>,
    pub paused: bool,
}

/// Appendix A.2 owner submission payload (`SecretText` fields zeroize automatically on drop).
#[derive(Clone)]
pub enum OwnerPromptSubmission {
    VaultCredential {
        vault_id: Uuid,
        values: BTreeMap<String, SecretText>,
    },
    EphemeralSecret {
        secret: SecretText,
    },
}

impl<'de> Deserialize<'de> for OwnerPromptSubmission {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct SubmissionVisitor;

        impl<'de> serde::de::Visitor<'de> for SubmissionVisitor {
            type Value = OwnerPromptSubmission;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(
                    "a vault credential submission {vault_id, values} or ephemeral secret submission {secret}",
                )
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut vault_id: Option<Uuid> = None;
                let mut values: Option<BTreeMap<String, SecretText>> = None;
                let mut secret: Option<SecretText> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "vault_id" => {
                            if vault_id.is_some() {
                                return Err(serde::de::Error::duplicate_field("vault_id"));
                            }
                            vault_id = Some(map.next_value()?);
                        }
                        "values" => {
                            if values.is_some() {
                                return Err(serde::de::Error::duplicate_field("values"));
                            }
                            values = Some(map.next_value()?);
                        }
                        "secret" => {
                            if secret.is_some() {
                                return Err(serde::de::Error::duplicate_field("secret"));
                            }
                            secret = Some(map.next_value()?);
                        }
                        other => {
                            return Err(serde::de::Error::unknown_field(
                                other,
                                &["vault_id", "values", "secret"],
                            ));
                        }
                    }
                }

                match (secret, vault_id, values) {
                    (Some(secret), None, None) => {
                        Ok(OwnerPromptSubmission::EphemeralSecret { secret })
                    }
                    (None, Some(vault_id), Some(values)) => {
                        Ok(OwnerPromptSubmission::VaultCredential { vault_id, values })
                    }
                    (Some(_), _, _) => Err(serde::de::Error::custom(
                        "ephemeral secret submission cannot include vault_id or values",
                    )),
                    (None, None, _) => Err(serde::de::Error::missing_field("vault_id")),
                    (None, Some(_), None) => Err(serde::de::Error::missing_field("values")),
                }
            }
        }

        deserializer.deserialize_map(SubmissionVisitor)
    }
}

impl fmt::Debug for OwnerPromptSubmission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VaultCredential { vault_id, values } => {
                let keys: Vec<&str> = values.keys().map(String::as_str).collect();
                f.debug_struct("VaultCredentialSubmission")
                    .field("vault_id", vault_id)
                    .field("field_keys", &keys)
                    .finish()
            }
            Self::EphemeralSecret { .. } => f
                .debug_struct("EphemeralSecretSubmission")
                .field("secret", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Remote-return owner submission payload (takes NO `vault_id`; intentionally does NOT implement
/// `Clone` and always redacts secret material in `Debug`).
pub enum RemoteOwnerPromptSubmission {
    VaultCredential {
        values: BTreeMap<String, SecretText>,
    },
    EphemeralSecret {
        secret: SecretText,
    },
}

impl fmt::Debug for RemoteOwnerPromptSubmission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VaultCredential { values } => {
                let keys: Vec<&str> = values.keys().map(String::as_str).collect();
                f.debug_struct("RemoteVaultCredentialSubmission")
                    .field("field_keys", &keys)
                    .field("values", &"[REDACTED]")
                    .finish()
            }
            Self::EphemeralSecret { .. } => f
                .debug_struct("RemoteEphemeralSecretSubmission")
                .field("secret", &"[REDACTED]")
                .finish(),
        }
    }
}

impl<'de> Deserialize<'de> for RemoteOwnerPromptSubmission {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct RemoteSubmissionVisitor;

        impl<'de> serde::de::Visitor<'de> for RemoteSubmissionVisitor {
            type Value = RemoteOwnerPromptSubmission;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(
                    "a remote vault credential submission {values} or ephemeral secret submission {secret}",
                )
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut values: Option<BTreeMap<String, SecretText>> = None;
                let mut secret: Option<SecretText> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "values" => {
                            if values.is_some() {
                                return Err(serde::de::Error::duplicate_field("values"));
                            }
                            values = Some(map.next_value()?);
                        }
                        "secret" => {
                            if secret.is_some() {
                                return Err(serde::de::Error::duplicate_field("secret"));
                            }
                            secret = Some(map.next_value()?);
                        }
                        other => {
                            return Err(serde::de::Error::unknown_field(
                                other,
                                &["values", "secret"],
                            ));
                        }
                    }
                }

                match (values, secret) {
                    (Some(values), None) => {
                        Ok(RemoteOwnerPromptSubmission::VaultCredential { values })
                    }
                    (None, Some(secret)) => {
                        Ok(RemoteOwnerPromptSubmission::EphemeralSecret { secret })
                    }
                    (Some(_), Some(_)) => Err(serde::de::Error::custom(
                        "remote submission cannot include both values and secret",
                    )),
                    (None, None) => Err(serde::de::Error::missing_field("values or secret")),
                }
            }
        }

        deserializer.deserialize_map(RemoteSubmissionVisitor)
    }
}

/// Pure validation of a vault credential submission against a [`VaultCredentialPromptSpec`]
/// (required fields, unexpected fields, URL/origin containment, and TOTP validity — zero vault I/O).
///
/// Reused by both local `submit_owner_prompt`, Receiver `submit_remote_owner_prompt`, and the
/// Agent VM broker when re-validating a returned remote credential against its own stored spec.
pub fn validate_vault_credential_submission(
    spec: &VaultCredentialPromptSpec,
    values: &BTreeMap<String, SecretText>,
) -> Result<(), OwnerPromptError> {
    for key in values.keys() {
        if !spec.fields.iter().any(|f| f == key) {
            return Err(OwnerPromptError::InvalidRequest(format!(
                "Unexpected credential field '{key}'."
            )));
        }
    }
    for required_field in &spec.fields {
        if required_field == "notes" {
            continue;
        }
        let Some(val) = values.get(required_field) else {
            return Err(OwnerPromptError::InvalidRequest(format!(
                "Required field '{required_field}' is missing."
            )));
        };
        let empty = if matches!(required_field.as_str(), "username" | "url" | "totp") {
            val.as_str().trim().is_empty()
        } else {
            val.as_str().is_empty()
        };
        if empty {
            return Err(OwnerPromptError::InvalidRequest(format!(
                "Required field '{required_field}' must not be empty."
            )));
        }
    }

    if spec.fields.iter().any(|f| f == "url") {
        let submitted_url = values
            .get("url")
            .map(|v| v.as_str().trim())
            .unwrap_or_default();
        let parsed = url::Url::parse(submitted_url)
            .map_err(|e| OwnerPromptError::InvalidRequest(format!("Invalid URL: {e}")))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| OwnerPromptError::InvalidRequest("URL missing host.".to_owned()))?;
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| OwnerPromptError::InvalidRequest("URL missing port.".to_owned()))?;
        let raw_origin = format!("{}://{}:{}", parsed.scheme(), host, port);
        let norm_origin = validate_prompt_origin(&raw_origin)
            .map_err(|e| OwnerPromptError::InvalidRequest(format!("Invalid URL origin: {e}")))?;
        if !spec.allowed_origins.iter().any(|o| o == &norm_origin) {
            return Err(OwnerPromptError::InvalidRequest(format!(
                "Submitted URL origin '{norm_origin}' is outside the prompt's allowed origins."
            )));
        }
    }

    if spec.fields.iter().any(|f| f == "totp") {
        let raw = values
            .get("totp")
            .map(|v| v.as_str().trim())
            .unwrap_or_default();
        if let Err(err) = keeper_core::totp::compute_totp(raw, Some(0)) {
            return Err(OwnerPromptError::InvalidRequest(format!(
                "Invalid TOTP secret: {err}"
            )));
        }
    }

    Ok(())
}

/// Validates `values` against `spec` and maps them into a [`VaultEditSpec::CreateOwnerCredential`]
/// with hard-coded `keeper.tier = "broker"` (zeroizing the input map immediately).
pub(crate) fn build_vault_credential_edit_spec(
    spec: &VaultCredentialPromptSpec,
    values: BTreeMap<String, SecretText>,
) -> Result<VaultEditSpec, OwnerPromptError> {
    validate_vault_credential_submission(spec, &values)?;

    let final_url = if spec.fields.iter().any(|f| f == "url") {
        values.get("url").map(|v| v.as_str().trim().to_owned())
    } else {
        spec.url.clone()
    };

    let totp_val = if spec.fields.iter().any(|f| f == "totp") {
        values
            .get("totp")
            .map(|v| SecretText::new(v.as_str().trim().to_owned()))
    } else {
        None
    };

    let has_password_field = spec.fields.iter().any(|f| f == "password");
    let has_token_field = spec.fields.iter().any(|f| f == "token");
    let username_val = values.get("username").cloned();
    let notes_val = values
        .get("notes")
        .filter(|n| !n.as_str().is_empty())
        .cloned();
    let password_val = if has_password_field {
        values.get("password").cloned()
    } else if has_token_field {
        values.get("token").cloned()
    } else {
        None
    };

    let mut extra_protected_attrs: Vec<(String, SecretText)> = Vec::new();
    if has_password_field && has_token_field {
        if let Some(tok) = values.get("token").cloned() {
            extra_protected_attrs.push(("token".to_owned(), tok));
        }
    }
    for field_name in &spec.fields {
        if !BUILTIN_CREDENTIAL_FIELDS.contains(&field_name.as_str()) {
            if let Some(val) = values.get(field_name).cloned() {
                extra_protected_attrs.push((field_name.clone(), val));
            }
        }
    }
    drop(values);

    Ok(VaultEditSpec::CreateOwnerCredential {
        group_path: spec.group_path.clone(),
        title: spec.title.clone(),
        username: username_val,
        password: password_val,
        url: final_url,
        notes: notes_val,
        totp: totp_val,
        extra_protected_attrs,
        allowed_origins: spec.allowed_origins.clone(),
        tier: "broker".to_owned(),
    })
}

/// Builds the canonical primary URI and per-field URI map for a newly saved vault credential.
pub(crate) fn build_vault_credential_field_uris(
    vault_id: Uuid,
    entry_id: Uuid,
    spec: &VaultCredentialPromptSpec,
) -> (String, BTreeMap<String, String>) {
    let has_password_field = spec.fields.iter().any(|f| f == "password");
    let uri = SecretUri::id(vault_id, entry_id, SecretField::Password).to_uri_string();
    let mut field_uris = BTreeMap::new();
    for field_name in &spec.fields {
        match field_name.as_str() {
            "username" => {
                field_uris.insert(
                    "username".to_owned(),
                    SecretUri::id(vault_id, entry_id, SecretField::Username)
                        .to_uri_string_with_field(),
                );
            }
            "password" => {
                field_uris.insert(
                    "password".to_owned(),
                    SecretUri::id(vault_id, entry_id, SecretField::Password)
                        .to_uri_string_with_field(),
                );
            }
            "token" => {
                let target_field = if has_password_field {
                    SecretField::Attr("token".to_owned())
                } else {
                    SecretField::Password
                };
                field_uris.insert(
                    "token".to_owned(),
                    SecretUri::id(vault_id, entry_id, target_field).to_uri_string_with_field(),
                );
            }
            "totp" => {
                field_uris.insert(
                    "totp".to_owned(),
                    SecretUri::id(vault_id, entry_id, SecretField::Totp).to_uri_string_with_field(),
                );
            }
            "url" => {
                field_uris.insert(
                    "url".to_owned(),
                    SecretUri::id(vault_id, entry_id, SecretField::Url).to_uri_string_with_field(),
                );
            }
            "notes" => {
                // Notes are intentionally omitted from field_uris per Appendix A.5.
            }
            custom => {
                field_uris.insert(
                    custom.to_owned(),
                    SecretUri::id(vault_id, entry_id, SecretField::Attr(custom.to_owned()))
                        .to_uri_string_with_field(),
                );
            }
        }
    }
    (uri, field_uris)
}

/// Generates a 256-bit cryptographically random base64url retrieval nonce and its SHA-256 digest.
pub(crate) fn generate_retrieval_nonce() -> (Zeroizing<String>, [u8; 32]) {
    let mut raw = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *raw);
    let encoded =
        Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw.as_slice()));
    let digest = sha256_nonce(encoded.as_str());
    (encoded, digest)
}

/// Computes the SHA-256 digest of a retrieval nonce string.
pub(crate) fn sha256_nonce(nonce: &str) -> [u8; 32] {
    Sha256::digest(nonce.as_bytes()).into()
}

/// Result of attempting a single atomic consumption from [`RemoteReturnSlots`].
///
/// Intentionally does NOT implement `Clone` and redacts any secret payload in `Debug`.
pub enum RemoteSlotTakeResult {
    Taken(RemotePromptApprovedPayload),
    NotFound,
    Expired,
    WrongAuth,
}

impl fmt::Debug for RemoteSlotTakeResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Taken(payload) => f.debug_tuple("Taken").field(payload).finish(),
            Self::NotFound => f.write_str("NotFound"),
            Self::Expired => f.write_str("Expired"),
            Self::WrongAuth => f.write_str("WrongAuth"),
        }
    }
}

struct RemoteReturnSlot {
    payload: RemotePromptApprovedPayload,
    pairing_id: Uuid,
    retrieval_nonce_sha256: [u8; 32],
    expires_at: Instant,
}

/// Dedicated zero-Clone, zero-Debug RAM-only staging map holding approved remote prompt payloads
/// for at most [`REMOTE_RETURN_SLOT_TTL_SECS`] (60s) until single-delivery retrieval by the
/// originating paired Agent VM.
pub struct RemoteReturnSlots {
    slots: Mutex<HashMap<Uuid, RemoteReturnSlot>>,
}

impl Default for RemoteReturnSlots {
    fn default() -> Self {
        Self::new()
    }
}

impl RemoteReturnSlots {
    /// Creates an empty [`RemoteReturnSlots`] map.
    pub fn new() -> Self {
        Self {
            slots: Mutex::new(HashMap::new()),
        }
    }

    /// Inserts an approved remote payload bound to `(prompt_id, pairing_id, retrieval_nonce_sha256)`.
    ///
    /// Strictly clamps `ttl` to `<= REMOTE_RETURN_SLOT_TTL_SECS` (60 seconds).
    pub fn insert(
        &self,
        prompt_id: Uuid,
        pairing_id: Uuid,
        retrieval_nonce_sha256: [u8; 32],
        payload: RemotePromptApprovedPayload,
        ttl: Duration,
    ) {
        let clamped_ttl = ttl.min(Duration::from_secs(REMOTE_RETURN_SLOT_TTL_SECS));
        let slot = RemoteReturnSlot {
            payload,
            pairing_id,
            retrieval_nonce_sha256,
            expires_at: Instant::now() + clamped_ttl,
        };
        self.slots.lock().insert(prompt_id, slot);
    }

    /// Atomically verifies `(pairing_id, retrieval_nonce)` and slot expiry under one lock,
    /// returning and removing the payload on success (single-delivery).
    ///
    /// Unauthorized callers (`WrongAuth`) NEVER evict a live slot.
    pub fn take(
        &self,
        prompt_id: Uuid,
        pairing_id: Uuid,
        retrieval_nonce: &str,
    ) -> RemoteSlotTakeResult {
        let now = Instant::now();
        let supplied_hash = sha256_nonce(retrieval_nonce);
        let mut guard = self.slots.lock();
        let Some(slot) = guard.get(&prompt_id) else {
            return RemoteSlotTakeResult::NotFound;
        };
        let auth_ok = slot.pairing_id == pairing_id
            && bool::from(slot.retrieval_nonce_sha256.ct_eq(&supplied_hash));
        if !auth_ok {
            return RemoteSlotTakeResult::WrongAuth;
        }
        if slot.expires_at <= now {
            guard.remove(&prompt_id);
            return RemoteSlotTakeResult::Expired;
        }
        match guard.remove(&prompt_id) {
            Some(taken) => RemoteSlotTakeResult::Taken(taken.payload),
            None => RemoteSlotTakeResult::NotFound,
        }
    }

    /// Immediately removes and zeroizes any staged payload for `prompt_id`.
    pub fn remove(&self, prompt_id: Uuid) -> bool {
        self.slots.lock().remove(&prompt_id).is_some()
    }

    /// Sweeps and zeroizes all expired staged payloads, returning the count removed.
    pub fn purge_expired(&self) -> usize {
        let now = Instant::now();
        let mut guard = self.slots.lock();
        let before = guard.len();
        guard.retain(|_, slot| slot.expires_at > now);
        before - guard.len()
    }

    /// Immediately removes and zeroizes ALL staged payloads (e.g. on Receiver lock/pause/shutdown).
    pub fn purge_all(&self) -> usize {
        let mut guard = self.slots.lock();
        let count = guard.len();
        guard.clear();
        count
    }

    /// Returns the number of currently staged payloads (non-secret count for diagnostics/tests).
    pub fn len(&self) -> usize {
        self.slots.lock().len()
    }

    /// Returns `true` when no staged payloads are currently resident.
    pub fn is_empty(&self) -> bool {
        self.slots.lock().is_empty()
    }

    /// Test helper forcing a slot's deadline into the past without exposing secret bytes.
    #[doc(hidden)]
    pub fn force_expire_for_test(&self, prompt_id: Uuid) -> bool {
        let mut guard = self.slots.lock();
        if let Some(slot) = guard.get_mut(&prompt_id) {
            slot.expires_at = Instant::now() - Duration::from_secs(1);
            true
        } else {
            false
        }
    }
}

/// Receipt returned when enqueuing a remote prompt on a Receiver.
///
/// Intentionally does NOT implement `Clone` and redacts `retrieval_nonce` in `Debug`.
pub struct EnqueuedRemotePrompt {
    pub prompt_id: Uuid,
    pub retrieval_nonce: Zeroizing<String>,
    pub expires_at: DateTime<Utc>,
    pub newly_enqueued: bool,
}

impl fmt::Debug for EnqueuedRemotePrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnqueuedRemotePrompt")
            .field("prompt_id", &self.prompt_id)
            .field("retrieval_nonce", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("newly_enqueued", &self.newly_enqueued)
            .finish()
    }
}

/// Errors returned when enqueuing a remote prompt on a Receiver.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RemoteEnqueueError {
    #[error("remote prompt cap exceeded for pairing or globally")]
    CapExceeded,
    #[error("invalid remote prompt request: {0}")]
    InvalidSpec(String),
    #[error("remote client_request_id conflicts with an existing prompt: {0}")]
    Conflict(String),
}

/// Outcome of polling a remote prompt on the Receiver (`GET /api/v1/remote/prompts/{id}?wait=...`).
///
/// Intentionally does NOT implement `Clone` and redacts any approved payload in `Debug`.
pub enum RemotePromptPollResult {
    Pending,
    Approved(RemotePromptApprovedPayload),
    Denied(Option<String>),
    Expired,
    Gone,
    WrongNonce,
    NotFound,
}

impl fmt::Debug for RemotePromptPollResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending => f.write_str("Pending"),
            Self::Approved(payload) => f.debug_tuple("Approved").field(payload).finish(),
            Self::Denied(reason) => f.debug_tuple("Denied").field(reason).finish(),
            Self::Expired => f.write_str("Expired"),
            Self::Gone => f.write_str("Gone"),
            Self::WrongNonce => f.write_str("WrongNonce"),
            Self::NotFound => f.write_str("NotFound"),
        }
    }
}

/// Outcome of cancelling a remote prompt on the Receiver (`DELETE /api/v1/remote/prompts/{id}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteCancelResult {
    Cancelled,
    WrongNonce,
    NotFound,
}

/// Typed errors returned by owner prompt submission and denial APIs, mapping directly to
/// Appendix A.4 HTTP status codes and wire error codes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OwnerPromptError {
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Expired(String),
    #[error("{0}")]
    VaultLocked(String),
    #[error("{0}")]
    Paused(String),
    #[error("{0}")]
    InvalidRequest(String),
    #[error("{0}")]
    Internal(String),
}

impl OwnerPromptError {
    /// Appendix A.4 wire error code string.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NotFound(_) => "not_found",
            Self::Conflict(_) => "conflict",
            Self::Expired(_) => "expired",
            Self::VaultLocked(_) => "vault_locked",
            Self::Paused(_) => "paused",
            Self::InvalidRequest(_) => "invalid_request",
            Self::Internal(_) => "internal_error",
        }
    }

    /// Appendix A.4 HTTP status code.
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::NotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::Expired(_) => 410,
            Self::VaultLocked(_) => 423,
            Self::Paused(_) => 503,
            Self::InvalidRequest(_) => 400,
            Self::Internal(_) => 500,
        }
    }
}

/// Snapshot of a claimed ticket returned by [`OwnerPromptQueue::begin_submit`] or [`OwnerPromptQueue::deny`].
#[derive(Debug, Clone)]
pub struct ClaimedOwnerPrompt {
    pub id: Uuid,
    pub caller_key: String,
    pub caller_label: String,
    pub spec: OwnerPromptSpec,
    pub remote_return_mode: bool,
    pub remote_pairing_id: Option<Uuid>,
    pub remote_nonce_sha256: Option<[u8; 32]>,
    pub remote_source: Option<RemotePromptSource>,
}

/// Result returned to an awaiting agent call from [`OwnerPromptQueue::submit_or_wait`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerPromptWaitResult {
    Approved(OwnerPromptOutcome),
    AlreadyDelivered,
    ScopeMismatch,
    QueueFull,
    Denied(String),
    Expired,
    Pending {
        request_id: Uuid,
        remaining_sec: u64,
    },
}

/// Caller-scoped lookup result for `next_approval_status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerPromptStatusLookup {
    CallerMismatch,
    Pending {
        remaining_sec: u64,
    },
    Denied {
        reason: String,
    },
    Expired,
    AlreadyDelivered,
    ApprovedVault {
        uri: String,
        field_uris: BTreeMap<String, String>,
        group_path: String,
        title: String,
    },
    ApprovedEphemeral {
        ephemeral_ref: String,
        expires_in_sec: u64,
        allowed_origins: Vec<String>,
    },
}

struct OwnerPromptTicket {
    id: Uuid,
    caller_key: String,
    caller_label: String,
    scope_fingerprint: [u8; 32],
    spec: OwnerPromptSpec,
    state: OwnerPromptState,
    delivered: bool,
    created_at: Instant,
    expires_at: Instant,
    created_at_epoch_ms: i64,
    expires_at_epoch_ms: i64,
    notify: Arc<Notify>,
    remote_source: Option<RemotePromptSource>,
    remote_return_mode: bool,
    remote_pairing_id: Option<Uuid>,
    remote_client_request_id: Option<Uuid>,
    remote_nonce_sha256: Option<[u8; 32]>,
    remote_consumed: bool,
}

/// Thread-safe zero-secret-residency queue of pending owner prompts.
pub struct OwnerPromptQueue {
    tickets: Mutex<HashMap<Uuid, OwnerPromptTicket>>,
    ttl: Duration,
}

impl Default for OwnerPromptQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for OwnerPromptQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.tickets.lock().len();
        f.debug_struct("OwnerPromptQueue")
            .field("tickets", &count)
            .field("ttl_secs", &self.ttl.as_secs())
            .finish()
    }
}

impl OwnerPromptQueue {
    /// Creates an empty [`OwnerPromptQueue`] with the default 300-second prompt TTL.
    pub fn new() -> Self {
        Self::with_ttl(Duration::from_secs(OWNER_PROMPT_TTL_SECS))
    }

    /// Creates an empty [`OwnerPromptQueue`] with a custom TTL (useful for deterministic tests).
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            tickets: Mutex::new(HashMap::new()),
            ttl,
        }
    }

    fn prune_locked(map: &mut HashMap<Uuid, OwnerPromptTicket>, now: Instant) -> Vec<Arc<Notify>> {
        let mut to_notify = Vec::new();
        for ticket in map.values_mut() {
            if matches!(ticket.state, OwnerPromptState::Pending) && ticket.expires_at <= now {
                ticket.state = OwnerPromptState::Expired;
                to_notify.push(Arc::clone(&ticket.notify));
            }
        }
        // Keep decided/expired tickets for 10 minutes so `approval_status` queries see them.
        let hard_cutoff = Duration::from_secs(600);
        map.retain(|_, t| {
            matches!(
                t.state,
                OwnerPromptState::Pending | OwnerPromptState::Submitting
            ) || now.saturating_duration_since(t.expires_at) < hard_cutoff
        });
        to_notify
    }

    /// Prunes expired pending tickets and wakes any waiters on newly expired tickets.
    pub fn prune_expired(&self) -> usize {
        let now = Instant::now();
        let to_notify = {
            let mut guard = self.tickets.lock();
            Self::prune_locked(&mut guard, now)
        };
        let count = to_notify.len();
        for n in to_notify {
            n.notify_waiters();
        }
        count
    }

    /// Expires all currently pending prompts (e.g. during daemon shutdown).
    pub fn expire_all_pending(&self) -> usize {
        let to_notify = {
            let mut guard = self.tickets.lock();
            let mut notifies = Vec::new();
            for ticket in guard.values_mut() {
                if matches!(ticket.state, OwnerPromptState::Pending) {
                    ticket.state = OwnerPromptState::Expired;
                    notifies.push(Arc::clone(&ticket.notify));
                }
            }
            notifies
        };
        let count = to_notify.len();
        for n in to_notify {
            n.notify_waiters();
        }
        count
    }

    /// Lists all currently pending (and unexpired) prompts in FIFO creation order matching
    /// Appendix A.1 [`OwnerPromptDto`].
    pub fn pending_dtos(&self) -> Vec<OwnerPromptDto> {
        let now = Instant::now();
        let (mut rows, to_notify) = {
            let mut guard = self.tickets.lock();
            let to_notify = Self::prune_locked(&mut guard, now);
            let rows: Vec<(Instant, OwnerPromptDto)> = guard
                .values()
                .filter(|t| matches!(t.state, OwnerPromptState::Pending) && t.expires_at > now)
                .map(|t| {
                    let remaining_sec = t
                        .expires_at
                        .checked_duration_since(now)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let (kind, vault_credential, ephemeral) = match &t.spec {
                        OwnerPromptSpec::VaultCredential(vc) => (
                            "vault_credential".to_owned(),
                            Some(OwnerPromptVaultCredentialDto {
                                group_path: vc.group_path_display.clone(),
                                url: vc.url.clone(),
                                fields: vc.fields.clone(),
                                preferred_vault_id: vc.preferred_vault_id,
                            }),
                            None,
                        ),
                        OwnerPromptSpec::EphemeralSecret(eph) => (
                            "ephemeral_secret".to_owned(),
                            None,
                            Some(OwnerPromptEphemeralDto {
                                secret_kind: eph.kind,
                                ttl_sec: eph.ttl_sec,
                                consumer_id: eph.consumer_id.clone(),
                            }),
                        ),
                    };
                    (
                        t.created_at,
                        OwnerPromptDto {
                            id: t.id,
                            kind,
                            title: t.spec.title().to_owned(),
                            reason: t.spec.reason().to_owned(),
                            caller_label: t.caller_label.clone(),
                            allowed_origins: t.spec.allowed_origins().to_vec(),
                            created_at_epoch_ms: t.created_at_epoch_ms,
                            expires_at_epoch_ms: t.expires_at_epoch_ms,
                            remaining_sec,
                            vault_credential,
                            ephemeral,
                            remote_source: t.remote_source.clone(),
                            remote_return_mode: t.remote_return_mode,
                        },
                    )
                })
                .collect();
            (rows, to_notify)
        };
        for n in to_notify {
            n.notify_waiters();
        }
        rows.sort_by_key(|(created, _)| *created);
        rows.into_iter().map(|(_, dto)| dto).collect()
    }

    /// Returns `(pending_for_pairing, pending_global_remote)` counts for unexpired pending/submitting
    /// remote prompts (completely separate from local `MAX_PENDING_OWNER_PROMPTS`).
    pub fn pending_remote_counts(&self, pairing_id: Uuid) -> (usize, usize) {
        let now = Instant::now();
        let (counts, to_notify) = {
            let mut guard = self.tickets.lock();
            let to_notify = Self::prune_locked(&mut guard, now);
            let mut per_pairing = 0usize;
            let mut global = 0usize;
            for ticket in guard.values() {
                if ticket.remote_return_mode
                    && matches!(
                        ticket.state,
                        OwnerPromptState::Pending | OwnerPromptState::Submitting
                    )
                {
                    global += 1;
                    if ticket.remote_pairing_id == Some(pairing_id) {
                        per_pairing += 1;
                    }
                }
            }
            ((per_pairing, global), to_notify)
        };
        for n in to_notify {
            n.notify_waiters();
        }
        counts
    }

    /// Returns `true` if `prompt_id` exists in this queue as a remote-return ticket.
    pub fn has_remote_ticket(&self, prompt_id: Uuid) -> bool {
        self.tickets
            .lock()
            .get(&prompt_id)
            .is_some_and(|t| t.remote_return_mode)
    }

    /// Returns `true` if an active remote ticket already exists for `(pairing_id, client_request_id)`.
    pub fn has_remote_client_request(&self, pairing_id: Uuid, client_request_id: Uuid) -> bool {
        let now = Instant::now();
        let mut guard = self.tickets.lock();
        let _ = Self::prune_locked(&mut guard, now);
        guard.values().any(|t| {
            t.remote_return_mode
                && t.remote_pairing_id == Some(pairing_id)
                && t.remote_client_request_id == Some(client_request_id)
                && matches!(
                    t.state,
                    OwnerPromptState::Pending | OwnerPromptState::Submitting
                )
        })
    }

    /// Enqueues a remote-return prompt ticket (Receiver side) with separate per-pairing (`4`) and
    /// global (`16`) caps and idempotent `client_request_id` deduplication per `pairing_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_remote_prompt(
        &self,
        pairing_id: Uuid,
        client_request_id: Option<Uuid>,
        remote_source: RemotePromptSource,
        scope_fingerprint: [u8; 32],
        spec: OwnerPromptSpec,
        ttl_secs: u64,
    ) -> Result<EnqueuedRemotePrompt, RemoteEnqueueError> {
        let effective_ttl = Duration::from_secs(ttl_secs.clamp(1, OWNER_PROMPT_TTL_SECS));
        let now = Instant::now();
        let now_utc = Utc::now();
        let now_ms = now_utc.timestamp_millis();

        let (result, expired_notifies) = {
            let mut guard = self.tickets.lock();
            let expired_notifies = Self::prune_locked(&mut guard, now);

            // 1. Idempotent retry check for `(pairing_id, client_request_id)`.
            if let Some(req_id) = client_request_id {
                if let Some(existing) = guard.values_mut().find(|t| {
                    t.remote_return_mode
                        && t.remote_pairing_id == Some(pairing_id)
                        && t.remote_client_request_id == Some(req_id)
                }) {
                    if existing.scope_fingerprint != scope_fingerprint {
                        let res = Err(RemoteEnqueueError::Conflict(
                            "client_request_id already used for a different prompt scope"
                                .to_owned(),
                        ));
                        (res, expired_notifies)
                    } else if matches!(existing.state, OwnerPromptState::Pending)
                        && existing.expires_at > now
                    {
                        // Rotate retrieval nonce on idempotent POST retry so zero plaintext nonces
                        // are stored in the queue while avoiding duplicate popups.
                        let (nonce, nonce_hash) = generate_retrieval_nonce();
                        existing.remote_nonce_sha256 = Some(nonce_hash);
                        let rem = existing.expires_at.saturating_duration_since(now);
                        let expires_at = now_utc
                            + chrono::Duration::from_std(rem)
                                .unwrap_or_else(|_| chrono::Duration::seconds(0));
                        let res = Ok(EnqueuedRemotePrompt {
                            prompt_id: existing.id,
                            retrieval_nonce: nonce,
                            expires_at,
                            newly_enqueued: false,
                        });
                        (res, expired_notifies)
                    } else {
                        let res = Err(RemoteEnqueueError::Conflict(
                            "client_request_id has already been handled or expired".to_owned(),
                        ));
                        (res, expired_notifies)
                    }
                } else {
                    let res = Self::insert_remote_ticket_locked(
                        &mut guard,
                        pairing_id,
                        Some(req_id),
                        remote_source,
                        scope_fingerprint,
                        spec,
                        effective_ttl,
                        now,
                        now_utc,
                        now_ms,
                    );
                    (res, expired_notifies)
                }
            } else {
                let res = Self::insert_remote_ticket_locked(
                    &mut guard,
                    pairing_id,
                    None,
                    remote_source,
                    scope_fingerprint,
                    spec,
                    effective_ttl,
                    now,
                    now_utc,
                    now_ms,
                );
                (res, expired_notifies)
            }
        };

        for n in expired_notifies {
            n.notify_waiters();
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_remote_ticket_locked(
        guard: &mut HashMap<Uuid, OwnerPromptTicket>,
        pairing_id: Uuid,
        client_request_id: Option<Uuid>,
        remote_source: RemotePromptSource,
        scope_fingerprint: [u8; 32],
        spec: OwnerPromptSpec,
        ttl: Duration,
        now: Instant,
        now_utc: DateTime<Utc>,
        now_ms: i64,
    ) -> Result<EnqueuedRemotePrompt, RemoteEnqueueError> {
        let mut per_pairing = 0usize;
        let mut global_remote = 0usize;
        for ticket in guard.values() {
            if ticket.remote_return_mode
                && matches!(
                    ticket.state,
                    OwnerPromptState::Pending | OwnerPromptState::Submitting
                )
            {
                global_remote += 1;
                if ticket.remote_pairing_id == Some(pairing_id) {
                    per_pairing += 1;
                }
            }
        }
        if per_pairing >= MAX_PENDING_REMOTE_PROMPTS_PER_PAIRING
            || global_remote >= MAX_PENDING_REMOTE_PROMPTS_GLOBAL
        {
            return Err(RemoteEnqueueError::CapExceeded);
        }

        let prompt_id = Uuid::new_v4();
        let (retrieval_nonce, nonce_sha256) = generate_retrieval_nonce();
        let caller_key = format!("remote-pairing:{}", pairing_id.hyphenated());
        let caller_label = if remote_source.reported_agent.is_empty() {
            remote_source.pairing_label.clone()
        } else {
            format!(
                "{} ({})",
                remote_source.pairing_label, remote_source.reported_agent
            )
        };
        let expires_at = now + ttl;
        let expires_at_epoch_ms = now_ms.saturating_add(ttl.as_millis() as i64);
        let expires_at_utc = now_utc
            + chrono::Duration::from_std(ttl)
                .unwrap_or_else(|_| chrono::Duration::seconds(OWNER_PROMPT_TTL_SECS as i64));

        guard.insert(
            prompt_id,
            OwnerPromptTicket {
                id: prompt_id,
                caller_key,
                caller_label,
                scope_fingerprint,
                spec,
                state: OwnerPromptState::Pending,
                delivered: false,
                created_at: now,
                expires_at,
                created_at_epoch_ms: now_ms,
                expires_at_epoch_ms,
                notify: Arc::new(Notify::new()),
                remote_source: Some(remote_source),
                remote_return_mode: true,
                remote_pairing_id: Some(pairing_id),
                remote_client_request_id: client_request_id,
                remote_nonce_sha256: Some(nonce_sha256),
                remote_consumed: false,
            },
        );

        Ok(EnqueuedRemotePrompt {
            prompt_id,
            retrieval_nonce,
            expires_at: expires_at_utc,
            newly_enqueued: true,
        })
    }

    /// Long-polls a remote prompt ticket up to `wait_secs.min(REMOTE_LONG_POLL_MAX_SECS)` seconds.
    ///
    /// - Wrong `pairing_id` returns [`RemotePromptPollResult::NotFound`] so other VMs cannot
    ///   enumerate prompt IDs.
    /// - Wrong `retrieval_nonce` for the owning pairing returns [`RemotePromptPollResult::WrongNonce`].
    /// - Approved payloads are retrieved once via [`RemoteReturnSlots::take`] and marked consumed
    ///   so any subsequent poll returns [`RemotePromptPollResult::Gone`].
    pub async fn poll_remote_prompt_wait(
        &self,
        slots: &RemoteReturnSlots,
        prompt_id: Uuid,
        pairing_id: Uuid,
        retrieval_nonce: &str,
        wait_secs: u64,
    ) -> RemotePromptPollResult {
        let clamped_wait = Duration::from_secs(wait_secs.min(REMOTE_LONG_POLL_MAX_SECS));
        let supplied_hash = sha256_nonce(retrieval_nonce);

        let notified_opt = {
            let now = Instant::now();
            let mut guard = self.tickets.lock();
            let expired_notifies = Self::prune_locked(&mut guard, now);
            let outcome = Self::check_remote_ticket_locked(
                &mut guard,
                slots,
                prompt_id,
                pairing_id,
                retrieval_nonce,
                &supplied_hash,
                !clamped_wait.is_zero(),
            );
            drop(guard);
            for n in expired_notifies {
                n.notify_waiters();
            }
            match outcome {
                RemotePollCheck::Ready(res) => return res,
                RemotePollCheck::Wait(notified) => Some(notified),
            }
        };

        if let Some(notified) = notified_opt {
            let _ = timeout(clamped_wait, notified).await;
        }

        let now = Instant::now();
        let (final_res, post_notifies) = {
            let mut guard = self.tickets.lock();
            let post_notifies = Self::prune_locked(&mut guard, now);
            let res = match Self::check_remote_ticket_locked(
                &mut guard,
                slots,
                prompt_id,
                pairing_id,
                retrieval_nonce,
                &supplied_hash,
                false,
            ) {
                RemotePollCheck::Ready(res) => res,
                RemotePollCheck::Wait(_) => RemotePromptPollResult::Pending,
            };
            (res, post_notifies)
        };
        for n in post_notifies {
            n.notify_waiters();
        }
        final_res
    }

    fn check_remote_ticket_locked(
        guard: &mut HashMap<Uuid, OwnerPromptTicket>,
        slots: &RemoteReturnSlots,
        prompt_id: Uuid,
        pairing_id: Uuid,
        retrieval_nonce: &str,
        supplied_hash: &[u8; 32],
        enable_wait: bool,
    ) -> RemotePollCheck {
        let Some(ticket) = guard.get_mut(&prompt_id) else {
            return RemotePollCheck::Ready(RemotePromptPollResult::NotFound);
        };
        if !ticket.remote_return_mode || ticket.remote_pairing_id != Some(pairing_id) {
            return RemotePollCheck::Ready(RemotePromptPollResult::NotFound);
        }
        let Some(expected_hash) = ticket.remote_nonce_sha256 else {
            return RemotePollCheck::Ready(RemotePromptPollResult::NotFound);
        };
        if !bool::from(expected_hash.ct_eq(supplied_hash)) {
            return RemotePollCheck::Ready(RemotePromptPollResult::WrongNonce);
        }
        match &ticket.state {
            OwnerPromptState::Pending | OwnerPromptState::Submitting => {
                if enable_wait {
                    let mut notified = Box::pin(Arc::clone(&ticket.notify).notified_owned());
                    notified.as_mut().enable();
                    RemotePollCheck::Wait(notified)
                } else {
                    RemotePollCheck::Ready(RemotePromptPollResult::Pending)
                }
            }
            OwnerPromptState::Approved(OwnerPromptOutcome::RemoteDelivered) => {
                if ticket.remote_consumed {
                    return RemotePollCheck::Ready(RemotePromptPollResult::Gone);
                }
                match slots.take(prompt_id, pairing_id, retrieval_nonce) {
                    RemoteSlotTakeResult::Taken(payload) => {
                        ticket.remote_consumed = true;
                        ticket.delivered = true;
                        RemotePollCheck::Ready(RemotePromptPollResult::Approved(payload))
                    }
                    RemoteSlotTakeResult::Expired => {
                        ticket.remote_consumed = true;
                        RemotePollCheck::Ready(RemotePromptPollResult::Expired)
                    }
                    RemoteSlotTakeResult::NotFound => {
                        ticket.remote_consumed = true;
                        RemotePollCheck::Ready(RemotePromptPollResult::Gone)
                    }
                    RemoteSlotTakeResult::WrongAuth => {
                        RemotePollCheck::Ready(RemotePromptPollResult::WrongNonce)
                    }
                }
            }
            OwnerPromptState::Approved(_) => {
                RemotePollCheck::Ready(RemotePromptPollResult::NotFound)
            }
            OwnerPromptState::Denied(reason) => {
                RemotePollCheck::Ready(RemotePromptPollResult::Denied(Some(reason.clone())))
            }
            OwnerPromptState::Expired => {
                if ticket.remote_consumed {
                    RemotePollCheck::Ready(RemotePromptPollResult::Gone)
                } else {
                    RemotePollCheck::Ready(RemotePromptPollResult::Expired)
                }
            }
        }
    }

    /// Cancels a remote prompt ticket (`DELETE /api/v1/remote/prompts/{id}`), expiring the ticket,
    /// zeroizing any staged [`RemoteReturnSlots`] entry, and waking any waiters.
    pub fn cancel_remote_prompt(
        &self,
        slots: &RemoteReturnSlots,
        prompt_id: Uuid,
        pairing_id: Uuid,
        retrieval_nonce: &str,
    ) -> RemoteCancelResult {
        let supplied_hash = sha256_nonce(retrieval_nonce);
        let (res, notify_opt) = {
            let mut guard = self.tickets.lock();
            let Some(ticket) = guard.get_mut(&prompt_id) else {
                return RemoteCancelResult::NotFound;
            };
            if !ticket.remote_return_mode || ticket.remote_pairing_id != Some(pairing_id) {
                return RemoteCancelResult::NotFound;
            }
            let Some(expected_hash) = ticket.remote_nonce_sha256 else {
                return RemoteCancelResult::NotFound;
            };
            if !bool::from(expected_hash.ct_eq(&supplied_hash)) {
                return RemoteCancelResult::WrongNonce;
            }
            ticket.state = OwnerPromptState::Expired;
            ticket.remote_consumed = true;
            slots.remove(prompt_id);
            (
                RemoteCancelResult::Cancelled,
                Some(Arc::clone(&ticket.notify)),
            )
        };
        if let Some(n) = notify_opt {
            n.notify_waiters();
        }
        res
    }

    /// Expires all pending remote prompts and purges all staged [`RemoteReturnSlots`] entries
    /// (called on Receiver desktop lock, pause, or shutdown). Local prompts are untouched.
    pub fn expire_all_remote_prompts(&self, slots: &RemoteReturnSlots) -> usize {
        let to_notify = {
            let mut guard = self.tickets.lock();
            let mut notifies = Vec::new();
            for ticket in guard.values_mut() {
                if ticket.remote_return_mode {
                    if matches!(
                        ticket.state,
                        OwnerPromptState::Pending | OwnerPromptState::Submitting
                    ) {
                        ticket.state = OwnerPromptState::Expired;
                        notifies.push(Arc::clone(&ticket.notify));
                    }
                    ticket.remote_consumed = true;
                }
            }
            slots.purge_all();
            notifies
        };
        let count = to_notify.len();
        for n in to_notify {
            n.notify_waiters();
        }
        count
    }

    /// Enqueues a new owner prompt (or re-attaches to an existing matching `request_id` /
    /// `(caller_key, scope_fingerprint)` ticket), invokes `on_enqueued` strictly AFTER dropping
    /// the internal mutex whenever a new ticket was inserted, and awaits owner completion up to
    /// `wait_timeout`.
    #[allow(clippy::too_many_arguments)]
    pub async fn submit_or_wait<F>(
        &self,
        requested_id: Option<Uuid>,
        caller_key: String,
        caller_label: String,
        scope_fingerprint: [u8; 32],
        spec: OwnerPromptSpec,
        wait_timeout: Duration,
        on_enqueued: F,
    ) -> OwnerPromptWaitResult
    where
        F: FnOnce(),
    {
        let (ticket_id, notified, newly_enqueued, expired_notifies) = {
            let now = Instant::now();
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as i64;
            let mut guard = self.tickets.lock();
            let expired_notifies = Self::prune_locked(&mut guard, now);

            // 1. Explicit re-attach by request_id (local tickets only).
            if let Some(req_id) = requested_id {
                if let Some(existing) = guard.get_mut(&req_id) {
                    if existing.remote_return_mode
                        || existing.caller_key != caller_key
                        || existing.scope_fingerprint != scope_fingerprint
                    {
                        drop(guard);
                        for n in expired_notifies {
                            n.notify_waiters();
                        }
                        return OwnerPromptWaitResult::ScopeMismatch;
                    }
                    match &existing.state {
                        OwnerPromptState::Approved(outcome) => {
                            let res = deliver_approved_outcome(existing, outcome.clone(), now);
                            drop(guard);
                            for n in expired_notifies {
                                n.notify_waiters();
                            }
                            return res;
                        }
                        OwnerPromptState::Denied(reason) => {
                            let r = reason.clone();
                            drop(guard);
                            for n in expired_notifies {
                                n.notify_waiters();
                            }
                            return OwnerPromptWaitResult::Denied(r);
                        }
                        OwnerPromptState::Expired => {
                            drop(guard);
                            for n in expired_notifies {
                                n.notify_waiters();
                            }
                            return OwnerPromptWaitResult::Expired;
                        }
                        OwnerPromptState::Pending | OwnerPromptState::Submitting => {
                            let mut notified =
                                Box::pin(Arc::clone(&existing.notify).notified_owned());
                            notified.as_mut().enable();
                            (req_id, notified, false, expired_notifies)
                        }
                    }
                } else if let Some((existing_id, existing_notify)) = guard
                    .values()
                    .find(|t| {
                        !t.remote_return_mode
                            && matches!(
                                t.state,
                                OwnerPromptState::Pending | OwnerPromptState::Submitting
                            )
                            && t.caller_key == caller_key
                            && t.scope_fingerprint == scope_fingerprint
                            && t.expires_at > now
                    })
                    .map(|t| (t.id, Arc::clone(&t.notify)))
                {
                    let mut notified = Box::pin(existing_notify.notified_owned());
                    notified.as_mut().enable();
                    (existing_id, notified, false, expired_notifies)
                } else {
                    // NEVER insert an unknown client-supplied UUID; always mint broker UUID!
                    let pending_count = guard
                        .values()
                        .filter(|t| {
                            !t.remote_return_mode
                                && matches!(
                                    t.state,
                                    OwnerPromptState::Pending | OwnerPromptState::Submitting
                                )
                        })
                        .count();
                    if pending_count >= MAX_PENDING_OWNER_PROMPTS {
                        drop(guard);
                        for n in expired_notifies {
                            n.notify_waiters();
                        }
                        return OwnerPromptWaitResult::QueueFull;
                    }
                    let new_id = Uuid::new_v4();
                    let n = Arc::new(Notify::new());
                    let mut notified = Box::pin(Arc::clone(&n).notified_owned());
                    notified.as_mut().enable();
                    let expires_at = now + self.ttl;
                    let expires_at_epoch_ms = now_ms.saturating_add(self.ttl.as_millis() as i64);
                    guard.insert(
                        new_id,
                        OwnerPromptTicket {
                            id: new_id,
                            caller_key,
                            caller_label,
                            scope_fingerprint,
                            spec,
                            state: OwnerPromptState::Pending,
                            delivered: false,
                            created_at: now,
                            expires_at,
                            created_at_epoch_ms: now_ms,
                            expires_at_epoch_ms,
                            notify: n,
                            remote_source: None,
                            remote_return_mode: false,
                            remote_pairing_id: None,
                            remote_client_request_id: None,
                            remote_nonce_sha256: None,
                            remote_consumed: false,
                        },
                    );
                    (new_id, notified, true, expired_notifies)
                }
            } else if let Some((existing_id, existing_notify)) = guard
                .values()
                .find(|t| {
                    !t.remote_return_mode
                        && matches!(
                            t.state,
                            OwnerPromptState::Pending | OwnerPromptState::Submitting
                        )
                        && t.caller_key == caller_key
                        && t.scope_fingerprint == scope_fingerprint
                        && t.expires_at > now
                })
                .map(|t| (t.id, Arc::clone(&t.notify)))
            {
                let mut notified = Box::pin(existing_notify.notified_owned());
                notified.as_mut().enable();
                (existing_id, notified, false, expired_notifies)
            } else {
                let pending_count = guard
                    .values()
                    .filter(|t| {
                        !t.remote_return_mode
                            && matches!(
                                t.state,
                                OwnerPromptState::Pending | OwnerPromptState::Submitting
                            )
                    })
                    .count();
                if pending_count >= MAX_PENDING_OWNER_PROMPTS {
                    drop(guard);
                    for n in expired_notifies {
                        n.notify_waiters();
                    }
                    return OwnerPromptWaitResult::QueueFull;
                }
                let new_id = Uuid::new_v4();
                let n = Arc::new(Notify::new());
                let mut notified = Box::pin(Arc::clone(&n).notified_owned());
                notified.as_mut().enable();
                let expires_at = now + self.ttl;
                let expires_at_epoch_ms = now_ms.saturating_add(self.ttl.as_millis() as i64);
                guard.insert(
                    new_id,
                    OwnerPromptTicket {
                        id: new_id,
                        caller_key,
                        caller_label,
                        scope_fingerprint,
                        spec,
                        state: OwnerPromptState::Pending,
                        delivered: false,
                        created_at: now,
                        expires_at,
                        created_at_epoch_ms: now_ms,
                        expires_at_epoch_ms,
                        notify: n,
                        remote_source: None,
                        remote_return_mode: false,
                        remote_pairing_id: None,
                        remote_client_request_id: None,
                        remote_nonce_sha256: None,
                        remote_consumed: false,
                    },
                );
                (new_id, notified, true, expired_notifies)
            }
        };

        for n in expired_notifies {
            n.notify_waiters();
        }
        // Notify UI / SSE subscribers strictly AFTER dropping the mutex!
        if newly_enqueued {
            on_enqueued();
        }

        if !wait_timeout.is_zero() {
            let _ = timeout(wait_timeout, notified).await;
        }

        let now = Instant::now();
        let (result, post_notifies) = {
            let mut guard = self.tickets.lock();
            let post_notifies = Self::prune_locked(&mut guard, now);
            let res = match guard.get_mut(&ticket_id) {
                None => OwnerPromptWaitResult::Expired,
                Some(ticket) => match &ticket.state {
                    OwnerPromptState::Approved(outcome) => {
                        deliver_approved_outcome(ticket, outcome.clone(), now)
                    }
                    OwnerPromptState::Denied(reason) => {
                        OwnerPromptWaitResult::Denied(reason.clone())
                    }
                    OwnerPromptState::Expired => OwnerPromptWaitResult::Expired,
                    OwnerPromptState::Pending | OwnerPromptState::Submitting => {
                        let remaining_sec = ticket
                            .expires_at
                            .checked_duration_since(now)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        OwnerPromptWaitResult::Pending {
                            request_id: ticket_id,
                            remaining_sec,
                        }
                    }
                },
            };
            (res, post_notifies)
        };
        for n in post_notifies {
            n.notify_waiters();
        }
        result
    }

    /// Atomically transitions a LOCAL ticket from `Pending -> Submitting` to prevent concurrent
    /// double-submits across Desktop UI and Headless Owner Plane.
    ///
    /// Strictly rejects tickets with `remote_return_mode == true` (`OwnerPromptError::InvalidRequest`).
    pub fn begin_submit(&self, id: Uuid) -> Result<ClaimedOwnerPrompt, OwnerPromptError> {
        self.begin_submit_inner(id, false)
    }

    /// Atomically transitions a REMOTE-RETURN ticket from `Pending -> Submitting`.
    ///
    /// Strictly rejects local tickets with `remote_return_mode == false` (`OwnerPromptError::InvalidRequest`).
    pub fn begin_submit_remote(&self, id: Uuid) -> Result<ClaimedOwnerPrompt, OwnerPromptError> {
        self.begin_submit_inner(id, true)
    }

    fn begin_submit_inner(
        &self,
        id: Uuid,
        expect_remote: bool,
    ) -> Result<ClaimedOwnerPrompt, OwnerPromptError> {
        let now = Instant::now();
        let (res, to_notify) = {
            let mut guard = self.tickets.lock();
            let to_notify = Self::prune_locked(&mut guard, now);
            let res = match guard.get_mut(&id) {
                None => Err(OwnerPromptError::NotFound(format!(
                    "Owner prompt '{id}' was not found."
                ))),
                Some(ticket) => {
                    if ticket.remote_return_mode != expect_remote {
                        Err(OwnerPromptError::InvalidRequest(if expect_remote {
                            "Local owner prompt cannot be submitted via the remote submit path."
                                .to_owned()
                        } else {
                            "Remote owner prompt must be submitted via submit_remote_owner_prompt."
                                .to_owned()
                        }))
                    } else {
                        match &ticket.state {
                            OwnerPromptState::Pending => {
                                ticket.state = OwnerPromptState::Submitting;
                                Ok(ClaimedOwnerPrompt {
                                    id: ticket.id,
                                    caller_key: ticket.caller_key.clone(),
                                    caller_label: ticket.caller_label.clone(),
                                    spec: ticket.spec.clone(),
                                    remote_return_mode: ticket.remote_return_mode,
                                    remote_pairing_id: ticket.remote_pairing_id,
                                    remote_nonce_sha256: ticket.remote_nonce_sha256,
                                    remote_source: ticket.remote_source.clone(),
                                })
                            }
                            OwnerPromptState::Submitting | OwnerPromptState::Approved(_) => {
                                Err(OwnerPromptError::Conflict(
                                    "This prompt was already handled on another device.".to_owned(),
                                ))
                            }
                            OwnerPromptState::Denied(_) | OwnerPromptState::Expired => {
                                Err(OwnerPromptError::Expired(
                                    "This prompt has expired or was already declined.".to_owned(),
                                ))
                            }
                        }
                    }
                }
            };
            (res, to_notify)
        };
        for n in to_notify {
            n.notify_waiters();
        }
        res
    }

    /// Rolls back `Submitting -> Pending` (or `Expired` if deadline already elapsed) when a
    /// synchronous commit fails with a recoverable error such as `VaultLocked` or invalid TOTP.
    pub fn rollback_submit(&self, id: Uuid) {
        let now = Instant::now();
        let notify = {
            let mut guard = self.tickets.lock();
            if let Some(ticket) = guard.get_mut(&id) {
                if matches!(ticket.state, OwnerPromptState::Submitting) {
                    if ticket.expires_at <= now {
                        ticket.state = OwnerPromptState::Expired;
                        Some(Arc::clone(&ticket.notify))
                    } else {
                        ticket.state = OwnerPromptState::Pending;
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(n) = notify {
            n.notify_waiters();
        }
    }

    /// Completes a `Submitting` ticket with its non-secret [`OwnerPromptOutcome`] and wakes
    /// awaiting agent callers immediately after dropping the mutex.
    pub fn complete_submit(
        &self,
        id: Uuid,
        outcome: OwnerPromptOutcome,
    ) -> Result<(), OwnerPromptError> {
        let notify = {
            let mut guard = self.tickets.lock();
            let Some(ticket) = guard.get_mut(&id) else {
                return Err(OwnerPromptError::NotFound(format!(
                    "Owner prompt '{id}' was not found."
                )));
            };
            if !matches!(ticket.state, OwnerPromptState::Submitting) {
                return Err(OwnerPromptError::Conflict(
                    "Owner prompt is not in submitting state.".to_owned(),
                ));
            }
            ticket.state = OwnerPromptState::Approved(outcome);
            Arc::clone(&ticket.notify)
        };
        notify.notify_waiters();
        Ok(())
    }

    /// Denies a `Pending` owner prompt and immediately wakes awaiting agent callers.
    pub fn deny(&self, id: Uuid, reason: String) -> Result<ClaimedOwnerPrompt, OwnerPromptError> {
        let now = Instant::now();
        let (res, notify_opt, expired_notifies) = {
            let mut guard = self.tickets.lock();
            let expired_notifies = Self::prune_locked(&mut guard, now);
            let (res, notify_opt) = match guard.get_mut(&id) {
                None => (
                    Err(OwnerPromptError::NotFound(format!(
                        "Owner prompt '{id}' was not found."
                    ))),
                    None,
                ),
                Some(ticket) => match &ticket.state {
                    OwnerPromptState::Pending => {
                        ticket.state = OwnerPromptState::Denied(reason);
                        let claimed = ClaimedOwnerPrompt {
                            id: ticket.id,
                            caller_key: ticket.caller_key.clone(),
                            caller_label: ticket.caller_label.clone(),
                            spec: ticket.spec.clone(),
                            remote_return_mode: ticket.remote_return_mode,
                            remote_pairing_id: ticket.remote_pairing_id,
                            remote_nonce_sha256: ticket.remote_nonce_sha256,
                            remote_source: ticket.remote_source.clone(),
                        };
                        (Ok(claimed), Some(Arc::clone(&ticket.notify)))
                    }
                    OwnerPromptState::Submitting | OwnerPromptState::Approved(_) => (
                        Err(OwnerPromptError::Conflict(
                            "This prompt was already handled on another device.".to_owned(),
                        )),
                        None,
                    ),
                    OwnerPromptState::Denied(_) | OwnerPromptState::Expired => (
                        Err(OwnerPromptError::Expired(
                            "This prompt has expired or was already declined.".to_owned(),
                        )),
                        None,
                    ),
                },
            };
            (res, notify_opt, expired_notifies)
        };
        for n in expired_notifies {
            n.notify_waiters();
        }
        if let Some(n) = notify_opt {
            n.notify_waiters();
        }
        res
    }

    /// Looks up a ticket's status for `approval_status`, enforcing `caller_key` binding and
    /// single-delivery of approved outcomes (`ephemeral_ref` can NEVER be returned twice or to
    /// another caller!).
    pub fn status_for_caller(&self, id: Uuid, caller_key: &str) -> Option<OwnerPromptStatusLookup> {
        let now = Instant::now();
        let (res, expired_notifies) = {
            let mut guard = self.tickets.lock();
            let expired_notifies = Self::prune_locked(&mut guard, now);
            let res = guard.get_mut(&id).and_then(|ticket| {
                if ticket.remote_return_mode {
                    return None;
                }
                if ticket.caller_key != caller_key {
                    return Some(OwnerPromptStatusLookup::CallerMismatch);
                }
                Some(match &ticket.state {
                    OwnerPromptState::Pending | OwnerPromptState::Submitting => {
                        let remaining_sec = ticket
                            .expires_at
                            .checked_duration_since(now)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        OwnerPromptStatusLookup::Pending { remaining_sec }
                    }
                    OwnerPromptState::Denied(reason) => OwnerPromptStatusLookup::Denied {
                        reason: reason.clone(),
                    },
                    OwnerPromptState::Expired => OwnerPromptStatusLookup::Expired,
                    OwnerPromptState::Approved(outcome) => {
                        if ticket.delivered {
                            return Some(OwnerPromptStatusLookup::AlreadyDelivered);
                        }
                        match outcome {
                            OwnerPromptOutcome::VaultCredential {
                                uri,
                                field_uris,
                                group_path,
                                title,
                            } => {
                                ticket.delivered = true;
                                OwnerPromptStatusLookup::ApprovedVault {
                                    uri: uri.clone(),
                                    field_uris: field_uris.clone(),
                                    group_path: group_path.clone(),
                                    title: title.clone(),
                                }
                            }
                            OwnerPromptOutcome::EphemeralSecret {
                                ephemeral_ref,
                                expires_at,
                                allowed_origins,
                            } => {
                                let Some(rem) = expires_at.checked_duration_since(now) else {
                                    ticket.delivered = true;
                                    return Some(OwnerPromptStatusLookup::Expired);
                                };
                                if rem.is_zero() {
                                    ticket.delivered = true;
                                    return Some(OwnerPromptStatusLookup::Expired);
                                }
                                ticket.delivered = true;
                                OwnerPromptStatusLookup::ApprovedEphemeral {
                                    ephemeral_ref: ephemeral_ref.clone(),
                                    expires_in_sec: rem.as_secs().max(1),
                                    allowed_origins: allowed_origins.clone(),
                                }
                            }
                            OwnerPromptOutcome::RemoteDelivered => {
                                OwnerPromptStatusLookup::AlreadyDelivered
                            }
                        }
                    }
                })
            });
            (res, expired_notifies)
        };
        for n in expired_notifies {
            n.notify_waiters();
        }
        res
    }

    /// Test helper forcing a ticket's deadline into the past.
    #[doc(hidden)]
    pub fn force_expire_for_test(&self, id: Uuid) -> bool {
        let mut guard = self.tickets.lock();
        if let Some(ticket) = guard.get_mut(&id) {
            ticket.expires_at = Instant::now() - Duration::from_secs(1);
            true
        } else {
            false
        }
    }
}

enum RemotePollCheck {
    Ready(RemotePromptPollResult),
    Wait(std::pin::Pin<Box<tokio::sync::futures::OwnedNotified>>),
}

fn deliver_approved_outcome(
    ticket: &mut OwnerPromptTicket,
    outcome: OwnerPromptOutcome,
    now: Instant,
) -> OwnerPromptWaitResult {
    if ticket.delivered {
        return OwnerPromptWaitResult::AlreadyDelivered;
    }
    if let OwnerPromptOutcome::EphemeralSecret { expires_at, .. } = &outcome {
        if *expires_at <= now {
            ticket.delivered = true;
            return OwnerPromptWaitResult::Expired;
        }
    }
    ticket.delivered = true;
    OwnerPromptWaitResult::Approved(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_eph_spec() -> OwnerPromptSpec {
        OwnerPromptSpec::EphemeralSecret(EphemeralSecretPromptSpec {
            title: "2FA Code".to_owned(),
            reason: "Complete login".to_owned(),
            kind: EphemeralKind::Otp,
            allowed_origins: vec!["https://dash.example.com:443/".to_owned()],
            consumer_id: Some("fish".to_owned()),
            ttl_sec: 120,
        })
    }

    #[tokio::test]
    async fn prompt_queue_race_free_wakeup_conflict_rollback_and_single_delivery() {
        let queue = Arc::new(OwnerPromptQueue::new());
        let q_wait = Arc::clone(&queue);
        let enqueued_notify = Arc::new(Notify::new());
        let enq_clone = Arc::clone(&enqueued_notify);

        let waiter = tokio::spawn(async move {
            q_wait
                .submit_or_wait(
                    None,
                    "uid:1000".to_owned(),
                    "MCP Agent".to_owned(),
                    [7u8; 32],
                    sample_eph_spec(),
                    Duration::from_secs(5),
                    move || enq_clone.notify_one(),
                )
                .await
        });

        enqueued_notify.notified().await;
        let pending = queue.pending_dtos();
        assert_eq!(pending.len(), 1);
        let id = pending[0].id;

        // First begin_submit succeeds; second concurrent submit gets 409 Conflict!
        let _claimed = queue.begin_submit(id).unwrap();
        assert!(matches!(
            queue.begin_submit(id),
            Err(OwnerPromptError::Conflict(_))
        ));

        // Rollback returns ticket to Pending so owner can retry.
        queue.rollback_submit(id);
        let _claimed2 = queue.begin_submit(id).unwrap();

        let started = Instant::now();
        let eph_deadline = Instant::now() + Duration::from_secs(120);
        queue
            .complete_submit(
                id,
                OwnerPromptOutcome::EphemeralSecret {
                    ephemeral_ref: "kp-eph://550e8400-e29b-41d4-a716-446655440000".to_owned(),
                    expires_at: eph_deadline,
                    allowed_origins: vec!["https://dash.example.com:443/".to_owned()],
                },
            )
            .unwrap();

        let outcome = waiter.await.unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "expected fast notify wakeup"
        );
        assert!(matches!(outcome, OwnerPromptWaitResult::Approved(_)));

        // Single-delivery: approval_status for same caller now sees AlreadyDelivered (no second ref!).
        assert_eq!(
            queue.status_for_caller(id, "uid:1000"),
            Some(OwnerPromptStatusLookup::AlreadyDelivered)
        );
        // Different caller gets CallerMismatch!
        assert_eq!(
            queue.status_for_caller(id, "uid:2000"),
            Some(OwnerPromptStatusLookup::CallerMismatch)
        );
        // Re-attaching after delivery also returns AlreadyDelivered!
        let reattach = queue
            .submit_or_wait(
                Some(id),
                "uid:1000".to_owned(),
                "MCP Agent".to_owned(),
                [7u8; 32],
                sample_eph_spec(),
                Duration::ZERO,
                || {},
            )
            .await;
        assert_eq!(reattach, OwnerPromptWaitResult::AlreadyDelivered);
    }

    #[tokio::test]
    async fn prompt_queue_deny_returns_410_on_subsequent_submit() {
        let queue = OwnerPromptQueue::new();
        let res = queue
            .submit_or_wait(
                None,
                "uid:1000".to_owned(),
                "MCP Agent".to_owned(),
                [1u8; 32],
                sample_eph_spec(),
                Duration::ZERO,
                || {},
            )
            .await;
        let id = match res {
            OwnerPromptWaitResult::Pending { request_id, .. } => request_id,
            other => panic!("expected pending, got {other:?}"),
        };

        queue.deny(id, "Not now".to_owned()).unwrap();
        assert!(matches!(
            queue.begin_submit(id),
            Err(OwnerPromptError::Expired(_))
        ));
        assert_eq!(
            queue.status_for_caller(id, "uid:1000"),
            Some(OwnerPromptStatusLookup::Denied {
                reason: "Not now".to_owned()
            })
        );
    }

    #[test]
    fn owner_prompt_submission_direct_deserialization_validates_strictly() {
        let eph: OwnerPromptSubmission =
            serde_json::from_str(r#"{"secret":"482913"}"#).expect("parse ephemeral");
        match eph {
            OwnerPromptSubmission::EphemeralSecret { secret } => {
                assert_eq!(secret.as_str(), "482913");
            }
            other => panic!("expected EphemeralSecret, got {other:?}"),
        }

        let vid = Uuid::new_v4();
        let vc_json =
            format!(r#"{{"vault_id":"{vid}","values":{{"username":"alice","password":"pw"}}}}"#);
        let vc: OwnerPromptSubmission = serde_json::from_str(&vc_json).expect("parse vault cred");
        match vc {
            OwnerPromptSubmission::VaultCredential { vault_id, values } => {
                assert_eq!(vault_id, vid);
                assert_eq!(
                    values.get("username").map(SecretText::as_str),
                    Some("alice")
                );
                assert_eq!(values.get("password").map(SecretText::as_str), Some("pw"));
            }
            other => panic!("expected VaultCredential, got {other:?}"),
        }

        // Mixed, unknown, incomplete, duplicate, or non-object payloads must fail closed.
        assert!(serde_json::from_str::<OwnerPromptSubmission>(&format!(
            r#"{{"secret":"123","vault_id":"{vid}"}}"#
        ))
        .is_err());
        assert!(
            serde_json::from_str::<OwnerPromptSubmission>(r#"{"secret":"123","extra":true}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<OwnerPromptSubmission>(&format!(
            r#"{{"vault_id":"{vid}"}}"#
        ))
        .is_err());
        assert!(serde_json::from_str::<OwnerPromptSubmission>(r#"{"values":{}}"#).is_err());
        assert!(
            serde_json::from_str::<OwnerPromptSubmission>(r#"{"secret":"1","secret":"2"}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<OwnerPromptSubmission>(r#"["not","an","object"]"#).is_err());
    }

    #[test]
    fn remote_owner_prompt_submission_rejects_vault_id_and_redacts_debug() {
        let secret_val = "s3cr3t-remote-val-999";
        let eph: RemoteOwnerPromptSubmission =
            serde_json::from_str(&format!(r#"{{"secret":"{secret_val}"}}"#)).unwrap();
        let dbg_eph = format!("{eph:?}");
        assert!(!dbg_eph.contains(secret_val));
        assert!(dbg_eph.contains("[REDACTED]"));

        let vc: RemoteOwnerPromptSubmission = serde_json::from_str(&format!(
            r#"{{"values":{{"username":"alice","password":"{secret_val}"}}}}"#
        ))
        .unwrap();
        let dbg_vc = format!("{vc:?}");
        assert!(!dbg_vc.contains(secret_val));
        assert!(dbg_vc.contains("[REDACTED]"));

        // vault_id MUST be rejected on RemoteOwnerPromptSubmission.
        let vid = Uuid::new_v4();
        assert!(
            serde_json::from_str::<RemoteOwnerPromptSubmission>(&format!(
                r#"{{"vault_id":"{vid}","values":{{"password":"pw"}}}}"#
            ))
            .is_err()
        );
        assert!(serde_json::from_str::<RemoteOwnerPromptSubmission>(
            r#"{"secret":"1","values":{"password":"2"}}"#
        )
        .is_err());
    }

    #[test]
    fn pure_validate_vault_credential_submission_checks_fields_url_and_totp() {
        let spec = VaultCredentialPromptSpec {
            group_path: vec!["Cloud".to_owned()],
            group_path_display: "Cloud".to_owned(),
            title: "Example App".to_owned(),
            reason: "Sign in".to_owned(),
            url: None,
            allowed_origins: vec!["https://app.example.com:443/".to_owned()],
            fields: vec![
                "username".to_owned(),
                "password".to_owned(),
                "url".to_owned(),
                "totp".to_owned(),
                "notes".to_owned(),
            ],
            preferred_vault_id: None,
        };

        let mut valid = BTreeMap::new();
        valid.insert("username".to_owned(), SecretText::new("alice".to_owned()));
        valid.insert(
            "password".to_owned(),
            SecretText::new("CorrectHorseBatteryStaple!".to_owned()),
        );
        valid.insert(
            "url".to_owned(),
            SecretText::new("https://app.example.com/login".to_owned()),
        );
        valid.insert(
            "totp".to_owned(),
            SecretText::new("JBSWY3DPEHPK3PXP".to_owned()),
        );
        // Optional notes omitted -> valid!
        assert!(validate_vault_credential_submission(&spec, &valid).is_ok());

        // Unexpected field rejected.
        let mut with_extra = valid.clone();
        with_extra.insert("rogue".to_owned(), SecretText::new("x".to_owned()));
        assert!(matches!(
            validate_vault_credential_submission(&spec, &with_extra),
            Err(OwnerPromptError::InvalidRequest(_))
        ));

        // Disallowed URL origin rejected.
        let mut bad_url = valid.clone();
        bad_url.insert(
            "url".to_owned(),
            SecretText::new("https://evil.example.net/login".to_owned()),
        );
        assert!(matches!(
            validate_vault_credential_submission(&spec, &bad_url),
            Err(OwnerPromptError::InvalidRequest(_))
        ));

        // Invalid TOTP seed rejected.
        let mut bad_totp = valid.clone();
        bad_totp.insert(
            "totp".to_owned(),
            SecretText::new("not-valid-base32!!!".to_owned()),
        );
        assert!(matches!(
            validate_vault_credential_submission(&spec, &bad_totp),
            Err(OwnerPromptError::InvalidRequest(_))
        ));

        // Missing required field rejected.
        let mut missing_pw = valid;
        missing_pw.remove("password");
        assert!(matches!(
            validate_vault_credential_submission(&spec, &missing_pw),
            Err(OwnerPromptError::InvalidRequest(_))
        ));
    }

    #[test]
    fn remote_return_slots_single_delivery_wrong_auth_expiry_and_purge_all() {
        use keeper_core::remote::SecretWireText;

        let slots = RemoteReturnSlots::new();
        let prompt_id = Uuid::new_v4();
        let pairing_a = Uuid::new_v4();
        let pairing_b = Uuid::new_v4();
        let (nonce, nonce_hash) = generate_retrieval_nonce();

        slots.insert(
            prompt_id,
            pairing_a,
            nonce_hash,
            RemotePromptApprovedPayload::EphemeralSecret {
                secret: SecretWireText::new("482913"),
            },
            Duration::from_secs(300), // clamped to <= 60s
        );
        assert_eq!(slots.len(), 1);

        // Wrong pairing and wrong nonce return WrongAuth without evicting the live slot!
        assert!(matches!(
            slots.take(prompt_id, pairing_b, nonce.as_str()),
            RemoteSlotTakeResult::WrongAuth
        ));
        assert!(matches!(
            slots.take(prompt_id, pairing_a, "wrong-nonce"),
            RemoteSlotTakeResult::WrongAuth
        ));
        assert_eq!(slots.len(), 1);

        // Authorized take succeeds once and removes the slot.
        match slots.take(prompt_id, pairing_a, nonce.as_str()) {
            RemoteSlotTakeResult::Taken(RemotePromptApprovedPayload::EphemeralSecret {
                secret,
            }) => {
                assert_eq!(secret.as_str(), "482913");
            }
            other => panic!("expected Taken, got {other:?}"),
        }
        assert!(slots.is_empty());
        assert!(matches!(
            slots.take(prompt_id, pairing_a, nonce.as_str()),
            RemoteSlotTakeResult::NotFound
        ));

        // Expiry check inside take() returns Expired and evicts the slot.
        let prompt_exp = Uuid::new_v4();
        let (nonce2, nonce_hash2) = generate_retrieval_nonce();
        slots.insert(
            prompt_exp,
            pairing_a,
            nonce_hash2,
            RemotePromptApprovedPayload::EphemeralSecret {
                secret: SecretWireText::new("999999"),
            },
            Duration::from_secs(30),
        );
        assert!(slots.force_expire_for_test(prompt_exp));
        assert!(matches!(
            slots.take(prompt_exp, pairing_a, nonce2.as_str()),
            RemoteSlotTakeResult::Expired
        ));
        assert!(slots.is_empty());

        // purge_all clears all resident slots.
        let p1 = Uuid::new_v4();
        let p2 = Uuid::new_v4();
        slots.insert(
            p1,
            pairing_a,
            nonce_hash,
            RemotePromptApprovedPayload::EphemeralSecret {
                secret: SecretWireText::new("a"),
            },
            Duration::from_secs(30),
        );
        slots.insert(
            p2,
            pairing_b,
            nonce_hash2,
            RemotePromptApprovedPayload::EphemeralSecret {
                secret: SecretWireText::new("b"),
            },
            Duration::from_secs(30),
        );
        assert_eq!(slots.purge_all(), 2);
        assert!(slots.is_empty());
    }

    #[tokio::test]
    async fn remote_queue_caps_isolation_idempotency_and_submit_separation() {
        let queue = OwnerPromptQueue::new();
        let slots = RemoteReturnSlots::new();

        let source = RemotePromptSource {
            pairing_label: "dev-vm-01".to_owned(),
            peer_ip: "192.168.50.10".to_owned(),
            transport: "tailscale".to_owned(),
            reported_host: "dev-vm-01".to_owned(),
            reported_agent: "agent".to_owned(),
        };

        // Enqueue 4 remote prompts for pairing 1 -> 5th hits per-pairing cap!
        let pairing_1 = Uuid::new_v4();
        let client_req_id = Uuid::new_v4();
        let first = queue
            .enqueue_remote_prompt(
                pairing_1,
                Some(client_req_id),
                source.clone(),
                [1u8; 32],
                sample_eph_spec(),
                300,
            )
            .unwrap();
        assert!(first.newly_enqueued);

        // Idempotent retry with same client_request_id does NOT open a duplicate popup.
        let retry = queue
            .enqueue_remote_prompt(
                pairing_1,
                Some(client_req_id),
                source.clone(),
                [1u8; 32],
                sample_eph_spec(),
                300,
            )
            .unwrap();
        assert!(!retry.newly_enqueued);
        assert_eq!(retry.prompt_id, first.prompt_id);

        for i in 2..=4u8 {
            queue
                .enqueue_remote_prompt(
                    pairing_1,
                    None,
                    source.clone(),
                    [i; 32],
                    sample_eph_spec(),
                    300,
                )
                .unwrap();
        }
        assert_eq!(
            queue
                .enqueue_remote_prompt(
                    pairing_1,
                    None,
                    source.clone(),
                    [5u8; 32],
                    sample_eph_spec(),
                    300,
                )
                .unwrap_err(),
            RemoteEnqueueError::CapExceeded
        );

        // Fill remaining 12 global remote slots across 3 other pairings (total 16).
        for p_idx in 0..3u8 {
            let pid = Uuid::new_v4();
            for j in 0..4u8 {
                queue
                    .enqueue_remote_prompt(
                        pid,
                        None,
                        source.clone(),
                        [10 + p_idx * 10 + j; 32],
                        sample_eph_spec(),
                        300,
                    )
                    .unwrap();
            }
        }
        // 17th global remote prompt hits global remote cap!
        let pairing_5 = Uuid::new_v4();
        assert_eq!(
            queue
                .enqueue_remote_prompt(
                    pairing_5,
                    None,
                    source.clone(),
                    [99u8; 32],
                    sample_eph_spec(),
                    300,
                )
                .unwrap_err(),
            RemoteEnqueueError::CapExceeded
        );

        // Local prompts are completely unstarved when remote queue is at 16/16!
        let local_res = queue
            .submit_or_wait(
                None,
                "uid:1000".to_owned(),
                "Local Agent".to_owned(),
                [77u8; 32],
                sample_eph_spec(),
                Duration::ZERO,
                || {},
            )
            .await;
        let local_id = match local_res {
            OwnerPromptWaitResult::Pending { request_id, .. } => request_id,
            other => panic!("expected local Pending, got {other:?}"),
        };

        // Backend separation: local begin_submit rejects remote ticket; begin_submit_remote rejects local!
        assert!(matches!(
            queue.begin_submit(first.prompt_id),
            Err(OwnerPromptError::InvalidRequest(_))
        ));
        assert!(matches!(
            queue.begin_submit_remote(local_id),
            Err(OwnerPromptError::InvalidRequest(_))
        ));

        // Wrong pairing polling remote ticket gets NotFound (zero prompt ID enumeration!).
        assert!(matches!(
            queue
                .poll_remote_prompt_wait(
                    &slots,
                    first.prompt_id,
                    pairing_5,
                    retry.retrieval_nonce.as_str(),
                    0
                )
                .await,
            RemotePromptPollResult::NotFound
        ));
        // Wrong nonce for owning pairing gets WrongNonce.
        assert!(matches!(
            queue
                .poll_remote_prompt_wait(&slots, first.prompt_id, pairing_1, "bad-nonce", 0)
                .await,
            RemotePromptPollResult::WrongNonce
        ));

        // expire_all_remote_prompts expires all 16 remote prompts while preserving the local prompt!
        let expired_count = queue.expire_all_remote_prompts(&slots);
        assert_eq!(expired_count, 16);
        let remaining = queue.pending_dtos();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, local_id);
        assert!(!remaining[0].remote_return_mode);
    }
}
