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

use keeper_vault::SecretText;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::Notify;
use tokio::time::timeout;
use uuid::Uuid;

use crate::ephemeral::EphemeralKind;

/// Lifetime of a pending owner prompt ticket (5 minutes).
pub const OWNER_PROMPT_TTL_SECS: u64 = 300;
/// Default wait timeout for `request_vault_credential` and `prompt_ephemeral_secret` (3 minutes).
pub const OWNER_PROMPT_DEFAULT_WAIT_SECS: u64 = 180;
/// Maximum allowed wait timeout for owner prompt RPC calls (5 minutes).
pub const OWNER_PROMPT_MAX_WAIT_SECS: u64 = 300;
/// Maximum simultaneously pending owner prompts in memory.
pub const MAX_PENDING_OWNER_PROMPTS: usize = 32;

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

            // 1. Explicit re-attach by request_id.
            if let Some(req_id) = requested_id {
                if let Some(existing) = guard.get_mut(&req_id) {
                    if existing.caller_key != caller_key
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
                        matches!(
                            t.state,
                            OwnerPromptState::Pending | OwnerPromptState::Submitting
                        ) && t.caller_key == caller_key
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
                            matches!(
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
                        },
                    );
                    (new_id, notified, true, expired_notifies)
                }
            } else if let Some((existing_id, existing_notify)) = guard
                .values()
                .find(|t| {
                    matches!(
                        t.state,
                        OwnerPromptState::Pending | OwnerPromptState::Submitting
                    ) && t.caller_key == caller_key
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
                        matches!(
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

    /// Atomically transitions a ticket from `Pending -> Submitting` to prevent concurrent
    /// double-submits across Desktop UI and Headless Owner Plane.
    pub fn begin_submit(&self, id: Uuid) -> Result<ClaimedOwnerPrompt, OwnerPromptError> {
        let now = Instant::now();
        let (res, to_notify) = {
            let mut guard = self.tickets.lock();
            let to_notify = Self::prune_locked(&mut guard, now);
            let res = match guard.get_mut(&id) {
                None => Err(OwnerPromptError::NotFound(format!(
                    "Owner prompt '{id}' was not found."
                ))),
                Some(ticket) => match &ticket.state {
                    OwnerPromptState::Pending => {
                        ticket.state = OwnerPromptState::Submitting;
                        Ok(ClaimedOwnerPrompt {
                            id: ticket.id,
                            caller_key: ticket.caller_key.clone(),
                            caller_label: ticket.caller_label.clone(),
                            spec: ticket.spec.clone(),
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
                },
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
            let res = guard.get_mut(&id).map(|ticket| {
                if ticket.caller_key != caller_key {
                    return OwnerPromptStatusLookup::CallerMismatch;
                }
                match &ticket.state {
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
                            return OwnerPromptStatusLookup::AlreadyDelivered;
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
                                    return OwnerPromptStatusLookup::Expired;
                                };
                                if rem.is_zero() {
                                    ticket.delivered = true;
                                    return OwnerPromptStatusLookup::Expired;
                                }
                                ticket.delivered = true;
                                OwnerPromptStatusLookup::ApprovedEphemeral {
                                    ephemeral_ref: ephemeral_ref.clone(),
                                    expires_in_sec: rem.as_secs().max(1),
                                    allowed_origins: allowed_origins.clone(),
                                }
                            }
                        }
                    }
                }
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
}
